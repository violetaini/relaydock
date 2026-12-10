$ErrorActionPreference = 'Stop'
$admin = [Security.Principal.WindowsBuiltInRole]::Administrator
$current = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$current.IsInRole($admin)) { throw 'Run this installer in an elevated PowerShell window.' }

$arch = switch ([System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()) {
    'X64' { 'amd64' }
    'Arm64' { 'arm64' }
    default { throw 'Supported Windows architectures are x64 and ARM64.' }
}
$curl = Join-Path $env:WINDIR 'System32\curl.exe'
if (!(Test-Path -LiteralPath $curl -PathType Leaf)) { throw 'This version of Windows requires the system curl.exe.' }
$taskName = 'RelayDock Agent'
$directory = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'RelayDock-Agent'
$exe = Join-Path $directory 'agent.exe'
$config = Join-Path $directory 'config.yaml'
$marker = Join-Path $directory 'identity'
$ready = Join-Path $directory 'ready'
$admins = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
$system = [Security.Principal.SecurityIdentifier]::new('S-1-5-18')
$mutex = [Threading.Mutex]::new($false, 'Global\RelayDockAgentInstall')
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
        if ((Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue).State -ne 'Running') { return }
        Start-Sleep -Milliseconds 200
    }
    throw 'The previous probe did not stop.'
}

function Get-ReleaseFile($name, $target) {
    & $curl -qfsSL --proto '=https' --proto-redir '=https' --retry 2 --connect-timeout 15 --max-time 240 -o $target "$ReleaseURL/$name"
    if ($LASTEXITCODE -ne 0) { throw "Unable to download $name." }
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
        $acl = [Security.AccessControl.DirectorySecurity]::new()
        $acl.SetAccessRuleProtection($true, $false)
        $acl.SetOwner($admins)
        foreach ($sid in @($admins, $system)) {
            $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
                $sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
        }
        [IO.Directory]::CreateDirectory($directory, $acl) | Out-Null
        $created = $true
    }

    $work = Join-Path $directory ('.install-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $work | Out-Null
    $asset = "relaydock-portable-windows-$arch.exe"
    $checksums = Join-Path $work 'checksums.txt'
    $binary = Join-Path $work 'agent.exe'
    Get-ReleaseFile 'checksums.txt' $checksums
    $pattern = '^([a-fA-F0-9]{64})\s+\*?' + [regex]::Escape($asset) + '$'
    $hashes = @(Get-Content -LiteralPath $checksums | ForEach-Object {
        if ($_ -match $pattern) { $Matches[1] }
    })
    if ($hashes.Count -ne 1) { throw "Missing or ambiguous checksum for $asset." }
    Get-ReleaseFile $asset $binary
    if ((Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash -ne $hashes[0]) {
        throw "Checksum mismatch for $asset."
    }

    if ($previousTask) {
        Copy-Item -LiteralPath $exe -Destination (Join-Path $work 'previous.exe')
        Copy-Item -LiteralPath $config -Destination (Join-Path $work 'previous.yaml')
        Stop-ProbeTask
    }
    $changed = $true
    Move-Item -LiteralPath $binary -Destination $exe -Force
    [IO.File]::WriteAllText($config, $ProbeConfig, [Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText($marker, $ProbeID)
    Remove-Item -LiteralPath $ready -Force -ErrorAction SilentlyContinue

    $arguments = '-portable -config "' + $config + '" -ready-file "' + $ready + '"'
    $action = New-ScheduledTaskAction -Execute $exe -Argument $arguments -WorkingDirectory $directory
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
    Start-ScheduledTask -TaskName $taskName
    $waitSeconds = if ($InstallMode -eq 'embedded') { 240 } else { 60 }
    for ($i = 0; $i -lt $waitSeconds -and !(Test-Path -LiteralPath $ready -PathType Leaf); $i++) { Start-Sleep -Seconds 1 }
    if (!(Test-Path -LiteralPath $ready -PathType Leaf)) { throw "The Agent did not authenticate within $waitSeconds seconds." }
    $committed = $true
    Write-Output 'Agent connected to RelayDock.'
} finally {
    try {
        if ($changed -and !$committed) {
            Stop-ProbeTask
            if ($previousTask) {
                Move-Item -LiteralPath (Join-Path $work 'previous.exe') -Destination $exe -Force
                Move-Item -LiteralPath (Join-Path $work 'previous.yaml') -Destination $config -Force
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
            $staged = @('checksums.txt', 'agent.exe', 'previous.exe', 'previous.yaml') | ForEach-Object { Join-Path $work $_ }
            Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $work -Force -ErrorAction SilentlyContinue
        }
        if ($created -and !$committed -and $rollbackSucceeded) {
            Remove-Item -LiteralPath @($exe, $config, $marker, $ready) -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $directory -Force -ErrorAction SilentlyContinue
        }
        if ($locked) { $mutex.ReleaseMutex() }
        $mutex.Dispose()
    }
}
