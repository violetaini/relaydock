set -euo pipefail
umask 077

rm -f -- "$0"
work=$(mktemp -d)
source_stopped="$work/source-stopped"
committed=0
guard_active=0
guard_enabled=0
source_enabled=0
target_enabled=0
commit_attempted=0
notify_result() {
    curl -qfsS --proto '=https' --retry 2 --connect-timeout 5 --max-time 12 \
        -H @"$work/auth" -H "X-RelayDock-Switch-Result: $1" -X POST \
        "$MASTER_URL/api/remote/probe-switch/result" >/dev/null
}
cleanup() {
    code=$?
    trap - EXIT
    set +e
    if [ "$committed" = 0 ]; then
        if [ "$commit_attempted" = 1 ] && ! notify_result failed; then
            echo "Could not resolve the panel commit. Leaving the verified target running." >&2
            rm -rf "$work"
            exit "$code"
        fi
        if [ -e "$source_stopped" ]; then
            systemctl stop "$target_service"
            if [ "$target_enabled" = 0 ]; then systemctl disable "$target_service"; fi
            if [ "$TARGET_MODE" = "embedded" ]; then
                systemctl disable --now arcway-expiry-guard.service
            fi
            if [ "$source_enabled" = 1 ]; then systemctl enable "$source_service"; fi
            systemctl start "$source_service"
            if [ "$guard_enabled" = 1 ]; then systemctl enable arcway-expiry-guard.service; fi
            if [ "$guard_active" = 1 ]; then systemctl start arcway-expiry-guard.service; fi
        fi
        if [ "$commit_attempted" = 0 ]; then notify_result failed; fi
    fi
    rm -rf "$work"
    exit "$code"
}
printf 'Authorization: Bearer %s\n' "$SWITCH_TICKET" > "$work/auth"
trap cleanup EXIT
trap 'exit 130' HUP INT TERM
exec 8>/run/relaydock-mode-switch.lock
flock -n 8

case "$SOURCE_MODE:$TARGET_MODE" in
    embedded:probe) source_service=relaydock-agent.service; target_service=relaydock-probe.service ;;
    probe:embedded) source_service=relaydock-probe.service; target_service=relaydock-agent.service ;;
    *) exit 1 ;;
esac
systemctl is-active --quiet "$source_service"
if systemctl is-active --quiet "$target_service"; then
    echo "Target service is already running; refusing to replace it." >&2
    exit 1
fi
if systemctl is-enabled --quiet "$source_service"; then source_enabled=1; fi
if systemctl is-enabled --quiet "$target_service"; then target_enabled=1; fi
parked_identity=/etc/relaydock-agent/probe-switch.identity
if [ "$SOURCE_MODE" = "probe" ]; then
    if systemctl is-active --quiet xray.service || pgrep -x xray >/dev/null; then
        echo "An independently managed Xray process is already running." >&2
        exit 1
    fi
    if [ -L "$parked_identity" ]; then exit 1; fi
    if [ -f "$parked_identity" ]; then
        [ "$(cat "$parked_identity")" = "$SWITCH_IDENTITY" ] || exit 1
    else
        # A first promotion must not take over another Agent or an unrelated Xray.
        for existing in /etc/relaydock-agent/config.yaml /usr/local/etc/xray/config.json /etc/xray/config.json /opt/xray/config.json; do
            if [ -e "$existing" ] || [ -L "$existing" ]; then
                echo "Refusing to replace an existing Agent or Xray configuration." >&2
                exit 1
            fi
        done
    fi
fi
if [ "$SOURCE_MODE" = "embedded" ]; then
    if systemctl is-active --quiet arcway-expiry-guard.service; then guard_active=1; fi
    if systemctl is-enabled --quiet arcway-expiry-guard.service; then guard_enabled=1; fi
fi

cat > "$work/install.sh" <<'RELAYDOCK_SWITCH_INSTALL_EOF'
# @RELAYDOCK_INSTALLER@
RELAYDOCK_SWITCH_INSTALL_EOF
stop_switch_source() {
    : > "$source_stopped"
    if [ "$guard_active" = 1 ]; then systemctl stop arcway-expiry-guard.service; fi
    systemctl stop "$source_service"
}
export -f stop_switch_source
export source_stopped guard_active source_service
bash "$work/install.sh"
test -e "$source_stopped"
systemctl is-active --quiet "$target_service"
if [ "$SOURCE_MODE" = "embedded" ]; then
    [ ! -L "$parked_identity" ]
    identity_file=$(mktemp /etc/relaydock-agent/.probe-switch-identity.XXXXXX)
    printf '%s\n' "$SWITCH_IDENTITY" > "$identity_file"
    mv -fT "$identity_file" "$parked_identity"
fi
systemctl disable "$source_service"
if [ "$guard_enabled" = 1 ]; then systemctl disable arcway-expiry-guard.service; fi

commit_attempted=1
for attempt in $(seq 1 10); do
    if notify_result success; then
        committed=1
        exit 0
    fi
    sleep 3
done
exit 1
