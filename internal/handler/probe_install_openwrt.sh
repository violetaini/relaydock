set -eu
umask 077

if [ "$(id -u)" != 0 ] || [ ! -r /etc/openwrt_release ] || [ ! -x /sbin/procd ]; then
    echo "Run this installer as root on OpenWrt with procd." >&2
    exit 1
fi
for tool in curl sha256sum; do
    command -v "$tool" >/dev/null || { echo "Missing required command: $tool" >&2; exit 1; }
done

case "$(uname -m)" in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    armv7*|armv8l) arch=armv7 ;;
    mips*)
        case "$(sed -n "s/^DISTRIB_ARCH=['\"]*\([^'\"]*\).*/\1/p" /etc/openwrt_release)" in
            mipsel_*) arch=mipsle ;;
            mips_*) arch=mips ;;
            *) echo "Unsupported OpenWrt MIPS ABI." >&2; exit 1 ;;
        esac ;;
    *) echo "Supported OpenWrt architectures: x86_64, AArch64, ARMv7, MIPS and MIPSel." >&2; exit 1 ;;
esac

directory=/etc/relaydock-portable
service=/etc/init.d/relaydock-portable
lock=/var/lock/relaydock-portable-install
mkdir -p /var/lock
mkdir "$lock" || { echo "A probe installation is already running." >&2; exit 1; }
work=
previous=0
previous_enabled=0
previous_running=0
created=0
changed=0
committed=0

cleanup() {
    result=$?
    trap - EXIT
    set +e
    restored=1
    if [ "$changed" = 1 ] && [ "$committed" = 0 ]; then
        echo "The probe could not connect. Restoring the previous state." >&2
        if [ -f "$directory/agent.log" ]; then
            echo "Recent agent.log:" >&2
            tail -n 15 "$directory/agent.log" >&2
        fi
        "$service" stop
        if [ "$previous_enabled" = 0 ]; then "$service" disable; fi
        if [ "$previous" = 1 ]; then
            if [ -f "$work/previous-agent" ]; then mv -f "$work/previous-agent" "$directory/agent" || restored=0; fi
            mv -f "$work/previous-config" "$directory/config.yaml" || restored=0
            if [ -f "$work/previous-webssh" ]; then mv -f "$work/previous-webssh" "$directory/webssh.yaml" || restored=0; fi
            mv -f "$work/previous-init" "$service" || restored=0
            if [ "$previous_running" = 1 ] && [ "$restored" = 1 ]; then "$service" start || restored=0; fi
        else
            rm -f "$service" "$directory/agent" "$directory/config.yaml" "$directory/webssh.yaml" "$directory/identity" "$directory/ready" "$directory/agent.log"
            rm -rf "$directory/xray" "$directory/wss-site"
        fi
    fi
    if [ "$restored" = 0 ]; then
        echo "Unable to restore the previous probe. Staged files are retained at $work." >&2
    elif [ -n "$work" ]; then
        rm -rf "$work"
    fi
    if [ "$created" = 1 ] && [ "$committed" = 0 ]; then rmdir "$directory" 2>/dev/null || true; fi
    rmdir "$lock" 2>/dev/null || true
    exit "$result"
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM

if [ -e "$directory" ] || [ -L "$directory" ] || [ -e "$service" ] || [ -L "$service" ]; then
    for path in "$directory" "$service" "$directory/identity" "$directory/config.yaml" "$directory/agent" "$directory/ready"; do
        [ ! -L "$path" ] || { echo "Unmanaged probe path: $path" >&2; exit 1; }
    done
    if [ ! -f "$service" ] || [ ! -f "$directory/agent" ] || [ ! -f "$directory/config.yaml" ] ||
       [ ! -f "$directory/identity" ] || [ "$(cat "$directory/identity")" != "$PROBE_ID" ]; then
        echo "An unmanaged installation or a probe registered to a different server already exists." >&2
        exit 1
    fi
    previous=1
    if "$service" enabled; then previous_enabled=1; fi
    if "$service" running; then previous_running=1; fi
else
    mkdir -m 0700 "$directory"
    created=1
fi
work=$(mktemp -d "$directory/.install.XXXXXX")
required_mib=40
wait_seconds=60
if [ "$INSTALL_MODE" = embedded ]; then
    required_mib=96
    wait_seconds=240
fi
free_kb=$( (df -Pk "$directory" 2>/dev/null || df -k "$directory" 2>/dev/null || true) | awk 'END { if (NF >= 4 && $4 ~ /^[0-9]+$/) print $4 }')
if [ -n "$free_kb" ] && [ "$free_kb" -lt "$((required_mib * 1024))" ]; then
    echo "At least $required_mib MiB of free writable storage is required for this installation." >&2
    exit 1
fi

normalize_github_proxy() {
    raw=$1
    [ -n "$raw" ] || return 0
    case "$raw" in
        *[!A-Za-z0-9:/._~-]*|'')
            echo "Invalid GitHub proxy URL." >&2
            return 1 ;;
        https://?*) ;;
        *)
            echo "GitHub proxy must use HTTPS." >&2
            return 1 ;;
    esac
    case "$raw" in
        */) printf '%s\n' "$raw" ;;
        *) printf '%s/\n' "$raw" ;;
    esac
}
GITHUB_PROXY=$(normalize_github_proxy "${RELAYDOCK_GITHUB_PROXY:-${DEFAULT_GITHUB_PROXY:-}}")
if [ -n "$GITHUB_PROXY" ]; then
    echo "Using GitHub proxy: $GITHUB_PROXY"
fi
download_release_file() {
    name=$1
    target=$2
    timeout=$3
    if [ -n "$GITHUB_PROXY" ]; then
        if curl -qfsSL --proto '=https' --proto-redir '=https' --retry 1 --connect-timeout 15 --max-time "$timeout" \
            -o "$target" "${GITHUB_PROXY}${RELEASE_URL}/${name}"; then
            return 0
        fi
        rm -f "$target"
        echo "GitHub proxy download failed for $name; falling back to direct GitHub..." >&2
    fi
    curl -qfsSL --proto '=https' --proto-redir '=https' --retry 2 --connect-timeout 15 --max-time "$timeout" \
        -o "$target" "${RELEASE_URL}/${name}"
}

asset=relaydock-portable-linux-$arch
echo "Downloading $asset..."
download_release_file "checksums.txt" "$work/checksums.txt" 60
checksum=$(awk -v asset="$asset" '{ sub(/\r$/, ""); if ($2 == asset || $2 == "*" asset) print $1 }' "$work/checksums.txt")
case "$checksum" in ''|*[!a-fA-F0-9]*) echo "Missing or ambiguous checksum for $asset." >&2; exit 1 ;; esac
[ "${#checksum}" -eq 64 ] || { echo "Invalid checksum for $asset." >&2; exit 1; }
download_release_file "$asset" "$work/agent" 240
printf '%s  %s\n' "$checksum" "$work/agent" | sha256sum -c - >/dev/null
chmod 0700 "$work/agent"
printf '%s' "$PROBE_CONFIG" > "$work/config.yaml"
case "$(printf '%s' "${RELAYDOCK_WEBSSH:-}" | tr '[:upper:]' '[:lower:]')" in
    0|false|no|off) webssh_enabled=false ;;
    *) webssh_enabled=true ;;
esac
printf 'webssh_enabled: %s\n' "$webssh_enabled" > "$work/webssh.yaml"
chmod 0600 "$work/webssh.yaml"
cat > "$work/init" <<'INIT'
#!/bin/sh /etc/rc.common
START=95
USE_PROCD=1

start_service() {
    procd_open_instance
    procd_set_param command /etc/relaydock-portable/agent -portable -config /etc/relaydock-portable/config.yaml -ready-file /etc/relaydock-portable/ready
    procd_set_param respawn 3600 5 0
    procd_set_param stderr 1
    procd_close_instance
}
INIT
chmod 0755 "$work/init"

if [ "$previous" = 1 ]; then
    cp "$directory/config.yaml" "$work/previous-config"
    if [ -f "$directory/webssh.yaml" ]; then cp -p "$directory/webssh.yaml" "$work/previous-webssh"; fi
    cp -p "$service" "$work/previous-init"
    if [ "$previous_running" = 1 ]; then
        "$service" stop
        stop_wait=0
        while "$service" running && [ "$stop_wait" -lt 10 ]; do
            sleep 1
            stop_wait=$((stop_wait + 1))
        done
    fi
fi
changed=1
if [ "$previous" = 1 ]; then mv "$directory/agent" "$work/previous-agent"; fi
rm -f "$directory/ready"
printf '%s\n' "$PROBE_ID" > "$directory/identity"
mv -f "$work/agent" "$directory/agent"
mv -f "$work/config.yaml" "$directory/config.yaml"
mv -f "$work/webssh.yaml" "$directory/webssh.yaml"
mv -f "$work/init" "$service"
"$service" start
echo "Starting RelayDock Agent and waiting for connection..."
attempts=0
while [ ! -f "$directory/ready" ] && [ "$attempts" -lt "$wait_seconds" ]; do
    sleep 1
    attempts=$((attempts + 1))
done
[ -f "$directory/ready" ] || exit 1
"$service" enable
committed=1
echo "Agent connected to RelayDock."
