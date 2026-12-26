$ErrorActionPreference = 'Stop'
$admin = [Security.Principal.WindowsBuiltInRole]::Administrator
$current = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$current.IsInRole($admin)) { throw 'Run this installer in an elevated PowerShell window.' }

$osArch = $null
try {
    $rtArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
    if ($null -ne $rtArch) { $osArch = $rtArch.ToString() }
} catch {}
if (-not $osArch) {
    $osArch = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
}
if (-not $osArch -and [Environment]::Is64BitOperatingSystem) {
    $osArch = 'AMD64'
}
$arch = switch (($osArch + '').Trim().ToUpperInvariant()) {
    'X64'   { 'amd64' }
    'AMD64' { 'amd64' }
    'ARM64' { 'arm64' }
    default { throw "Supported Windows architectures are x64 and ARM64 (detected: $osArch)." }
}

$curl = $null
foreach ($candidate in @(
    (Join-Path $env:WINDIR 'System32\curl.exe'),
    (Join-Path $env:WINDIR 'Sysnative\curl.exe')
)) {
    if (Test-Path -LiteralPath $candidate -PathType Leaf) {
        $curl = $candidate
        break
    }
}

$taskName = 'RelayDock Agent'
$programFiles = if ($env:ProgramW6432) { $env:ProgramW6432 } else { [Environment]::GetFolderPath('ProgramFiles') }
$directory = Join-Path $programFiles 'RelayDock-Agent'
$exe = Join-Path $directory 'agent.exe'
$config = Join-Path $directory 'config.yaml'
$websshPolicy = Join-Path $directory 'webssh.yaml'
$marker = Join-Path $directory 'identity'
$ready = Join-Path $directory 'ready'
$logFile = Join-Path $directory 'agent.log'
$admins = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
$system = New-Object Security.Principal.SecurityIdentifier('S-1-5-18')
$mutex = New-Object Threading.Mutex($false, 'Global\RelayDockAgentInstall')
$locked = $false
$created = $false
$changed = $false
$committed = $false
$previousRunning = $false
$previousTask = $null
$work = $null
$rollbackSucceeded = $true

function Stop-ProbeTask {
    Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    for ($i = 0; $i -lt 30; $i++) {
        $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        if ($null -eq $task -or $task.State -ne 'Running') { break }
        Start-Sleep -Milliseconds 200
    }
    try {
        Get-CimInstance Win32_Process -Filter "Name='agent.exe'" -ErrorAction SilentlyContinue | Where-Object {
            $_.ExecutablePath -and $_.ExecutablePath.Equals($exe, [StringComparison]::OrdinalIgnoreCase)
        } | ForEach-Object {
            Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
        }
    } catch {}
    for ($i = 0; $i -lt 25; $i++) {
        $stillRunning = $false
        try {
            $match = Get-CimInstance Win32_Process -Filter "Name='agent.exe'" -ErrorAction SilentlyContinue | Where-Object {
                $_.ExecutablePath -and $_.ExecutablePath.Equals($exe, [StringComparison]::OrdinalIgnoreCase)
            }
            if ($match) { $stillRunning = $true }
        } catch {}
        if (!$stillRunning) { return }
        Start-Sleep -Milliseconds 200
    }
    throw 'The previous probe did not stop.'
}

function Resolve-GitHubProxy($raw) {
    $trimmed = ($raw + '').Trim()
    if (-not $trimmed) { return '' }
    if ($trimmed -match '[\s''"`]') { throw 'Invalid GitHub proxy URL.' }
    $uriObj = $null
    if (![Uri]::TryCreate($trimmed, [UriKind]::Absolute, [ref]$uriObj) -or $uriObj.Scheme -ne 'https' -or !$uriObj.Host -or $uriObj.UserInfo -or $uriObj.Query -or $uriObj.Fragment) {
        throw 'GitHub proxy must be a valid HTTPS URL.'
    }
    if (!$trimmed.EndsWith('/')) { $trimmed += '/' }
    return $trimmed
}

$githubProxy = Resolve-GitHubProxy $(if ($env:RELAYDOCK_GITHUB_PROXY) { $env:RELAYDOCK_GITHUB_PROXY } else { $DefaultGitHubProxy })

function Get-ReleaseFile($name, $target) {
    $directUri = "$ReleaseURL/$name"
    $uris = if ($githubProxy) { @("$githubProxy$directUri", $directUri) } else { @($directUri) }
    $lastError = $null
    foreach ($uri in $uris) {
        if ($curl) {
            Remove-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue
            & $curl -qfsSL --proto '=https' --proto-redir '=https' --retry 2 --connect-timeout 15 --max-time 240 -o $target $uri
            if ($LASTEXITCODE -eq 0 -and (Test-Path -LiteralPath $target -PathType Leaf)) { return }
            $lastError = "curl exit code $LASTEXITCODE"
            if ($githubProxy -and $uri -ne $directUri) {
                Write-Output "GitHub proxy failed for $name ($lastError); falling back to direct GitHub..."
            }
            continue
        }
        $oldProgress = $ProgressPreference
        $oldTLS = [Net.ServicePointManager]::SecurityProtocol
        try {
            $ProgressPreference = 'SilentlyContinue'
            [Net.ServicePointManager]::SecurityProtocol = $oldTLS -bor [Net.SecurityProtocolType]::Tls12
            for ($attempt = 1; $attempt -le 2; $attempt++) {
                try {
                    Remove-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue
                    Invoke-WebRequest -UseBasicParsing -Uri $uri -OutFile $target -TimeoutSec 240
                    return
                } catch {
                    $lastError = $_
                    if ($attempt -lt 2) { Start-Sleep -Seconds 2 }
                }
            }
            if ($githubProxy -and $uri -ne $directUri) {
                Write-Output "GitHub proxy failed for $name; falling back to direct GitHub..."
            }
        } finally {
            $ProgressPreference = $oldProgress
            [Net.ServicePointManager]::SecurityProtocol = $oldTLS
        }
    }
    throw "Unable to download $name ($lastError)."
}

try {
    try { $locked = $mutex.WaitOne(0) } catch [Threading.AbandonedMutexException] { $locked = $true }
    if (!$locked) { throw 'A probe installation is already running.' }
    $existing = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if ((Test-Path -LiteralPath $directory) -or $existing) {
        foreach ($path in @($directory, $exe, $config, $marker, $ready)) {
            if ((Test-Path -LiteralPath $path) -and ((Get-Item -LiteralPath $path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                throw "Unmanaged probe path: $path"
            }
        }
        if (!(Test-Path -LiteralPath $directory -PathType Container) -or !$existing) {
            throw 'An unmanaged probe installation already exists.'
        }
        $owner = (Get-Acl -LiteralPath $directory).GetOwner([Security.Principal.SecurityIdentifier])
        if (($owner -ne $admins -and $owner -ne $system) -or
            !(Test-Path -LiteralPath $marker -PathType Leaf) -or
            [IO.File]::ReadAllText($marker).Trim() -cne $ProbeID -or
            @($existing.Actions).Count -ne 1 -or $existing.Actions[0].Execute -ne $exe) {
            throw 'An unmanaged installation or a probe registered to a different server already exists.'
        }
        $previousTask = Export-ScheduledTask -TaskName $taskName
        $previousRunning = $existing.State -eq 'Running'
    } else {
        [IO.Directory]::CreateDirectory($directory) | Out-Null
        $created = $true
        $acl = New-Object Security.AccessControl.DirectorySecurity
        $acl.SetAccessRuleProtection($true, $false)
        $acl.SetOwner($admins)
        foreach ($sid in @($admins, $system)) {
            $rule = New-Object Security.AccessControl.FileSystemAccessRule(
                $sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')
            $acl.AddAccessRule($rule)
        }
        Set-Acl -LiteralPath $directory -AclObject $acl
    }

    $work = Join-Path $directory ('.install-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $work | Out-Null
    $checksums = Join-Path $work 'checksums.txt'
    $binary = Join-Path $work 'agent.exe'
    if ($githubProxy) { Write-Output "Using GitHub proxy: $githubProxy" }
    Get-ReleaseFile 'checksums.txt' $checksums
    $asset = "relaydock-portable-windows-$arch.exe"
    if ($InstallMode -eq 'probe') {
        $liteAsset = "relaydock-probe-windows-$arch.exe"
        $litePattern = '^([a-fA-F0-9]{64})\s+\*?' + [regex]::Escape($liteAsset) + '$'
        $liteHashes = @(Get-Content -LiteralPath $checksums | ForEach-Object {
            $line = ($_ + '').Trim()
            if ($line -match $litePattern) { $Matches[1] }
        })
        if ($liteHashes.Count -eq 1) { $asset = $liteAsset }
    }
    Write-Output "Downloading $asset..."
    $pattern = '^([a-fA-F0-9]{64})\s+\*?' + [regex]::Escape($asset) + '$'
    $hashes = @(Get-Content -LiteralPath $checksums | ForEach-Object {
        $line = ($_ + '').Trim()
        if ($line -match $pattern) { $Matches[1] }
    })
    if ($hashes.Count -ne 1) { throw "Missing or ambiguous checksum for $asset." }
    Get-ReleaseFile $asset $binary
    if ((Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash -ne $hashes[0]) {
        throw "Checksum mismatch for $asset."
    }

    if ($previousTask) {
        Copy-Item -LiteralPath $exe -Destination (Join-Path $work 'previous.exe')
        Copy-Item -LiteralPath $config -Destination (Join-Path $work 'previous.yaml')
        if (Test-Path -LiteralPath $websshPolicy -PathType Leaf) {
            Copy-Item -LiteralPath $websshPolicy -Destination (Join-Path $work 'previous-webssh.yaml')
        }
        Stop-ProbeTask
    }
    $changed = $true
    Move-Item -LiteralPath $binary -Destination $exe -Force
    $utf8NoBom = New-Object Text.UTF8Encoding($false)
    [IO.File]::WriteAllText($config, $ProbeConfig, $utf8NoBom)
    $websshEnabled = if (($env:RELAYDOCK_WEBSSH + '').Trim() -match '^(0|false|no|off)$') { 'false' } else { 'true' }
    [IO.File]::WriteAllText($websshPolicy, "webssh_enabled: $websshEnabled`n", $utf8NoBom)
    $policyAcl = New-Object Security.AccessControl.FileSecurity
    $policyAcl.SetAccessRuleProtection($true, $false)
    $policyAcl.SetOwner($admins)
    foreach ($sid in @($admins, $system)) {
        $policyRule = New-Object Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', 'Allow')
        $policyAcl.AddAccessRule($policyRule)
    }
    Set-Acl -LiteralPath $websshPolicy -AclObject $policyAcl
    [IO.File]::WriteAllText($marker, $ProbeID, $utf8NoBom)
    Remove-Item -LiteralPath $ready -Force -ErrorAction SilentlyContinue

    $arguments = '-portable -config "' + $config + '" -ready-file "' + $ready + '"'
    $action = New-ScheduledTaskAction -Execute $exe -Argument $arguments -WorkingDirectory $directory
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
    Start-ScheduledTask -TaskName $taskName
    Write-Output 'Starting RelayDock Agent and waiting for connection...'
    $waitSeconds = if ($InstallMode -eq 'embedded') { 240 } else { 60 }
    for ($i = 0; $i -lt $waitSeconds -and !(Test-Path -LiteralPath $ready -PathType Leaf); $i++) {
        Start-Sleep -Seconds 1
    }
    if (!(Test-Path -LiteralPath $ready -PathType Leaf)) {
        $detail = ''
        if (Test-Path -LiteralPath $logFile -PathType Leaf) {
            $tail = (Get-Content -LiteralPath $logFile -Tail 15 -ErrorAction SilentlyContinue) -join "`n"
            if ($tail) { $detail = "`nRecent agent.log:`n$tail" }
        }
        throw "The Agent did not authenticate within $waitSeconds seconds.$detail"
    }
    $committed = $true
    Write-Output 'Agent connected to RelayDock.'
} finally {
    try {
        if ($changed -and !$committed) {
            Stop-ProbeTask
            if ($previousTask) {
                Move-Item -LiteralPath (Join-Path $work 'previous.exe') -Destination $exe -Force
                Move-Item -LiteralPath (Join-Path $work 'previous.yaml') -Destination $config -Force
                if (Test-Path -LiteralPath (Join-Path $work 'previous-webssh.yaml') -PathType Leaf) {
                    Move-Item -LiteralPath (Join-Path $work 'previous-webssh.yaml') -Destination $websshPolicy -Force
                } else {
                    Remove-Item -LiteralPath $websshPolicy -Force -ErrorAction SilentlyContinue
                }
                Register-ScheduledTask -TaskName $taskName -Xml $previousTask -Force | Out-Null
                if ($previousRunning) { Start-ScheduledTask -TaskName $taskName }
            } else {
                Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
            }
        }
    } catch {
        $rollbackSucceeded = $false
        throw "Unable to restore the previous probe. Staged files are retained at $work. $_"
    } finally {
        if ($work -and $rollbackSucceeded) {
            Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
        }
        if ($created -and !$committed -and $rollbackSucceeded) {
            if ((Test-Path -LiteralPath $directory -PathType Container) -and
                !((Get-Item -LiteralPath $directory -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
                Remove-Item -LiteralPath $directory -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
        if ($locked) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
}
