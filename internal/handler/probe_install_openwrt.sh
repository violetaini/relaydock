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

pre_cleanup() {
    result=$?
    trap - EXIT
    set +e
    if [ -n "$work" ]; then
        rm -rf "$work"
    fi
    if [ "$created" = 1 ]; then rmdir "$directory" 2>/dev/null || true; fi
    rmdir "$lock" 2>/dev/null || true
    exit "$result"
}
trap pre_cleanup EXIT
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

download_release_file "checksums.txt" "$work/checksums.txt" 60
asset=relaydock-portable-linux-$arch
if [ "$INSTALL_MODE" = probe ]; then
    lite_asset=relaydock-probe-linux-$arch
    lite_checksum=$(awk -v asset="$lite_asset" '{ sub(/\r$/, ""); if ($2 == asset || $2 == "*" asset) print $1 }' "$work/checksums.txt")
    case "$lite_checksum" in
        ''|*[!a-fA-F0-9]*) ;;
        *) [ "${#lite_checksum}" -eq 64 ] && asset=$lite_asset ;;
    esac
fi
echo "Downloading $asset..."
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
cat > "$work/init" <<INIT
#!/bin/sh /etc/rc.common
START=95
USE_PROCD=1

start_service() {
    procd_open_instance
    procd_set_param env "RELAYDOCK_GITHUB_PROXY=$GITHUB_PROXY"
    procd_set_param command /etc/relaydock-portable/agent -portable -config /etc/relaydock-portable/config.yaml -ready-file /etc/relaydock-portable/ready
    procd_set_param respawn 3600 5 0
    procd_set_param stderr 1
    procd_close_instance
}
INIT
chmod 0755 "$work/init"

cat > "$work/switch.sh" <<'SWITCH'
#!/bin/sh
set -eu
umask 077

if [ "${RD_DETACH:-0}" = 1 ]; then
    trap '' HUP
    if [ -w /sys/fs/cgroup/cgroup.procs ]; then
        printf '%s\n' "$$" > /sys/fs/cgroup/cgroup.procs 2>/dev/null || true
    fi
    if [ ! -r /proc/self/cgroup ] || grep -q '/services/relaydock-portable/' /proc/self/cgroup 2>/dev/null; then
        : > "$RD_WORK/escape-failed"
        exit 1
    fi
    : > "$RD_WORK/escaped"
    sleep 2
fi

changed=0
committed=0
cleanup() {
    result=$?
    trap - EXIT
    set +e
    restored=1
    if [ "$changed" = 1 ] && [ "$committed" = 0 ]; then
        echo "The probe could not connect. Restoring the previous state." >&2
        if [ -f "$RD_DIR/agent.log" ]; then
            echo "Recent agent.log:" >&2
            tail -n 15 "$RD_DIR/agent.log" >&2
        fi
        "$RD_SVC" stop
        if [ "$RD_PREV_EN" = 0 ]; then "$RD_SVC" disable; fi
        if [ "$RD_PREV" = 1 ]; then
            if [ -f "$RD_WORK/previous-agent" ]; then mv -f "$RD_WORK/previous-agent" "$RD_DIR/agent" || restored=0; fi
            mv -f "$RD_WORK/previous-config" "$RD_DIR/config.yaml" || restored=0
            if [ -f "$RD_WORK/previous-webssh" ]; then mv -f "$RD_WORK/previous-webssh" "$RD_DIR/webssh.yaml" || restored=0; fi
            mv -f "$RD_WORK/previous-init" "$RD_SVC" || restored=0
            if [ "$RD_PREV_RUN" = 1 ] && [ "$restored" = 1 ]; then "$RD_SVC" start || restored=0; fi
        else
            rm -f "$RD_SVC" "$RD_DIR/agent" "$RD_DIR/config.yaml" "$RD_DIR/webssh.yaml" "$RD_DIR/identity" "$RD_DIR/ready" "$RD_DIR/agent.log"
            rm -rf "$RD_DIR/xray" "$RD_DIR/wss-site"
        fi
    fi
    if [ "$restored" = 0 ]; then
        echo "Unable to restore the previous probe. Staged files are retained at $RD_WORK." >&2
    elif [ -n "$RD_WORK" ]; then
        rm -rf "$RD_WORK"
    fi
    if [ "$RD_CREATED" = 1 ] && [ "$committed" = 0 ]; then rmdir "$RD_DIR" 2>/dev/null || true; fi
    rmdir "$RD_LOCK" 2>/dev/null || true
    exit "$result"
}
trap cleanup EXIT
if [ "${RD_DETACH:-0}" = 1 ]; then
    trap 'exit 130' INT TERM
else
    trap 'exit 130' HUP INT TERM
fi

if [ "$RD_PREV" = 1 ]; then
    cp "$RD_DIR/config.yaml" "$RD_WORK/previous-config"
    if [ -f "$RD_DIR/webssh.yaml" ]; then cp -p "$RD_DIR/webssh.yaml" "$RD_WORK/previous-webssh"; fi
    cp -p "$RD_SVC" "$RD_WORK/previous-init"
    if [ "$RD_PREV_RUN" = 1 ]; then
        "$RD_SVC" stop
        stop_wait=0
        while "$RD_SVC" running && [ "$stop_wait" -lt 10 ]; do
            sleep 1
            stop_wait=$((stop_wait + 1))
        done
    fi
fi
changed=1
if [ "$RD_PREV" = 1 ]; then mv "$RD_DIR/agent" "$RD_WORK/previous-agent"; fi
rm -f "$RD_DIR/ready"
printf '%s\n' "$RD_PROBE_ID" > "$RD_DIR/identity"
mv -f "$RD_WORK/agent" "$RD_DIR/agent"
mv -f "$RD_WORK/config.yaml" "$RD_DIR/config.yaml"
mv -f "$RD_WORK/webssh.yaml" "$RD_DIR/webssh.yaml"
mv -f "$RD_WORK/init" "$RD_SVC"
"$RD_SVC" start
echo "Starting RelayDock Agent and waiting for connection..."
attempts=0
while [ ! -f "$RD_DIR/ready" ] && [ "$attempts" -lt "$RD_WAIT" ]; do
    sleep 1
    attempts=$((attempts + 1))
done
[ -f "$RD_DIR/ready" ] || exit 1
"$RD_SVC" enable
committed=1
echo "Agent connected to RelayDock."
SWITCH
chmod 0700 "$work/switch.sh"

export RD_DIR="$directory" RD_SVC="$service" RD_LOCK="$lock" RD_WORK="$work"
export RD_PROBE_ID="$PROBE_ID" RD_PREV="$previous" RD_PREV_EN="$previous_enabled"
export RD_PREV_RUN="$previous_running" RD_CREATED="$created" RD_WAIT="$wait_seconds"

if [ "$previous_running" = 1 ] && [ -r /proc/self/cgroup ] && grep -q '/services/relaydock-portable/.*/rdssh-' /proc/self/cgroup 2>/dev/null; then
    RD_DETACH=1 sh "$work/switch.sh" </dev/null >"$directory/install.log" 2>&1 &
    switch_pid=$!
    escaped_wait=0
    while [ ! -f "$work/escaped" ] && [ ! -f "$work/escape-failed" ] && [ "$escaped_wait" -lt 5 ]; do
        sleep 1
        escaped_wait=$((escaped_wait + 1))
    done
    if [ ! -f "$work/escaped" ]; then
        kill "$switch_pid" 2>/dev/null || true
        echo "Cannot safely restart RelayDock from inside WebSSH on this system. Run this command from local SSH/terminal or use Upgrade Agent in the panel." >&2
        exit 1
    fi
    echo "Detached installer escaped WebSSH cgroup; WebSSH will disconnect briefly while RelayDock restarts."
    trap - EXIT
    exit 0
fi

export RD_DETACH=0
trap - EXIT
exec sh "$work/switch.sh"
