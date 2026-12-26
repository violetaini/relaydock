set -euo pipefail
umask 077

if [ "$(id -u)" -ne 0 ] || [ ! -d /run/systemd/system ]; then
    echo "The monitoring probe requires root and a running systemd." >&2
    exit 1
fi
for command in curl sha256sum flock; do
    if ! command -v "$command" >/dev/null; then
        echo "Missing required command: $command" >&2
        exit 1
    fi
done

case "$(uname -m)" in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) echo "Supported architectures: amd64 and arm64." >&2; exit 1 ;;
esac

exec 9>/run/relaydock-probe-install.lock
flock -n 9 || { echo "A probe installation is already running." >&2; exit 1; }

unit=relaydock-probe.service
unit_file=/etc/systemd/system/$unit
directory=/opt/relaydock-probe
work=$(mktemp -d)
previous=0
previous_active=0
previous_enabled=0
changed=0
committed=0

cleanup() {
    result=$?
    trap - EXIT
    set +e
    if [ "$changed" = 1 ] && [ "$committed" = 0 ]; then
        journalctl -u "$unit" -n 25 --no-pager >&2 || true
        echo "Probe failed to start or authenticate. Restoring previous state." >&2
        systemctl stop "$unit"
        if [ "$previous_enabled" = 0 ]; then
            systemctl disable "$unit"
        fi
        if [ "$previous" = 1 ]; then
            install -m 0700 "$work/previous-agent" "$directory/agent"
            install -m 0600 "$work/previous-config" "$directory/config.yaml"
            install -m 0644 "$work/previous-unit" "$unit_file"
        else
            rm -f "$unit_file" "$directory/identity" "$directory/agent" "$directory/config.yaml"
            rmdir "$directory"
        fi
        systemctl daemon-reload
        if [ "$previous_active" = 1 ]; then
            systemctl start "$unit"
        fi
    fi
    rm -rf "$work"
    exit "$result"
}
trap cleanup EXIT
trap 'exit 130' HUP INT TERM

if [ -e "$directory" ] || [ -L "$directory" ] || [ -e "$unit_file" ] || [ -L "$unit_file" ]; then
    if [ -L "$directory" ] || [ -L "$unit_file" ] || [ -L "$directory/identity" ] ||
       [ -L "$directory/agent" ] || [ -L "$directory/config.yaml" ] ||
       [ ! -f "$unit_file" ] || [ ! -f "$directory/identity" ] ||
       [ "$(cat "$directory/identity")" != "$PROBE_ID" ]; then
        echo "A different probe or an unmanaged installation already occupies this path." >&2
        exit 1
    fi
    cp "$directory/agent" "$work/previous-agent"
    cp "$directory/config.yaml" "$work/previous-config"
    cp "$unit_file" "$work/previous-unit"
    previous=1
fi

normalize_github_proxy() {
    local raw="${1:-}"
    [ -n "$raw" ] || return 0
    case "$raw" in
        *[!A-Za-z0-9:/._~-]*|'')
            echo "Invalid GitHub proxy URL." >&2
            return 1
            ;;
        https://?*) ;;
        *)
            echo "GitHub proxy must use HTTPS." >&2
            return 1
            ;;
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
    local name="$1" target="$2" timeout="$3"
    if [ -n "$GITHUB_PROXY" ]; then
        if curl -qfsSL --proto '=https' --proto-redir '=https' --retry 1 --connect-timeout 10 --max-time "$timeout" \
            -o "$target" "${GITHUB_PROXY}${RELEASE_URL}/${name}"; then
            return 0
        fi
        rm -f "$target"
        echo "GitHub proxy download failed for $name; falling back to direct GitHub..." >&2
    fi
    curl -qfsSL --proto '=https' --proto-redir '=https' --retry 2 --connect-timeout 10 --max-time "$timeout" \
        -o "$target" "${RELEASE_URL}/${name}"
}

download_release_file "checksums.txt" "$work/checksums.txt" 60
asset=relaydock-probe-linux-$arch
checksum=$(awk -v asset="$asset" '$2 == asset || $2 == "*" asset { print $1 }' "$work/checksums.txt")
if ! [[ "$checksum" =~ ^[a-fA-F0-9]{64}$ ]]; then
    asset=relaydock-agent-linux-$arch
    checksum=$(awk -v asset="$asset" '$2 == asset || $2 == "*" asset { print $1 }' "$work/checksums.txt")
fi
if ! [[ "$checksum" =~ ^[a-fA-F0-9]{64}$ ]]; then
    echo "No unambiguous checksum for $asset." >&2
    exit 1
fi
echo "Downloading $asset..."
download_release_file "$asset" "$work/agent" 180
printf '%s  %s\n' "$checksum" "$work/agent" | sha256sum --check --status
chmod 0700 "$work/agent"
if ! "$work/agent" __supports-probe; then
    echo "This release does not provide a probe-capable Agent." >&2
    exit 1
fi
printf '%s' "$PROBE_CONFIG" > "$work/config.yaml"
cat > "$work/unit" <<UNIT
[Unit]
Description=RelayDock Monitoring Probe
Wants=network-online.target
After=network-online.target

[Service]
Type=notify
Environment="RELAYDOCK_GITHUB_PROXY=$GITHUB_PROXY"
NotifyAccess=main
ExecStart=/opt/relaydock-probe/agent -config /opt/relaydock-probe/config.yaml
TimeoutStartSec=120
Restart=on-failure
RestartSec=5
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
PrivateTmp=yes
# Keep the host PTY namespace for systemd-run versions that pass TTYPath.
DevicePolicy=closed
DeviceAllow=/dev/ptmx rw
DeviceAllow=char-pts rw
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ReadWritePaths=/opt/relaydock-probe
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK

[Install]
WantedBy=multi-user.target
UNIT

if systemctl is-active --quiet "$unit"; then previous_active=1; fi
if systemctl is-enabled --quiet "$unit"; then previous_enabled=1; fi
if [ "$previous" = 0 ]; then
    # Refuse to replace an externally installed unit even if it is in /usr/lib.
    unit_path=$(systemctl show -p FragmentPath --value "$unit")
    if [ -n "$unit_path" ]; then
        echo "An existing systemd unit already uses $unit." >&2
        exit 1
    fi
fi
changed=1
if [ "$previous_active" = 1 ]; then systemctl stop "$unit"; fi
install -d -m 0700 "$directory"
printf '%s\n' "$PROBE_ID" > "$directory/identity"
install -m 0700 "$work/agent" "$directory/agent"
install -m 0600 "$work/config.yaml" "$directory/config.yaml"
case "${RELAYDOCK_WEBSSH:-}" in
    0|false|FALSE|no|NO|off|OFF)
        install -d -m 0700 /etc/relaydock-agent
        printf 'webssh_enabled: false\n' > /etc/relaydock-agent/webssh.yaml
        chmod 0600 /etc/relaydock-agent/webssh.yaml
        ;;
esac
install -m 0644 "$work/unit" "$unit_file"
systemctl daemon-reload
systemctl start "$unit"
systemctl enable "$unit"
committed=1
echo "Monitoring probe connected to RelayDock."
