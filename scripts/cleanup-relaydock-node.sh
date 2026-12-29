#!/bin/sh
# Standalone offline cleanup tool for RelayDock managed nodes.
# Pure POSIX /bin/sh; requires no panel connection, GitHub access, Python, or Bash.
#
# Usage:
#   sh cleanup-relaydock-node.sh status
#   sudo sh cleanup-relaydock-node.sh stop --yes
#   sudo sh cleanup-relaydock-node.sh uninstall --yes

set -eu

SERVICES="arcway-expiry-guard relaydock-expiry-guard relaydock-agent"
MANAGED_PATHS="
/etc/systemd/system/arcway-expiry-guard.service
/etc/systemd/system/relaydock-expiry-guard.service
/etc/systemd/system/relaydock-agent.service
/etc/systemd/system/relaydock-agent.service.d
/etc/arcway-expiry-guard.env
/etc/relaydock-expiry-guard.env
/usr/local/bin/arcway-expiry-guard
/usr/local/bin/relaydock-expiry-guard
/var/lib/arcway-expiry-guard
/var/lib/relaydock-expiry-guard
/opt/relaydock-agent
"

usage() {
  cat <<'EOF'
RelayDock Offline Node Cleanup Tool (POSIX sh)

Usage:
  sh cleanup-relaydock-node.sh status
  sudo sh cleanup-relaydock-node.sh stop --yes
  sudo sh cleanup-relaydock-node.sh uninstall --yes

Commands:
  status      Inspect systemd services, nftables table, and managed paths (read-only).
  stop        Stop and disable RelayDock services and remove arcway_forwarding nftables table.
  uninstall   Stop services and remove all RelayDock managed binaries, units, and state dirs.

Safety:
  - Requires explicit --yes for stop and uninstall.
  - Never kills unrelated processes by fuzzy name matching.
  - Preserves this cleanup script itself; remove it manually when finished.
EOF
}

require_root() {
  if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: root privileges required (run with sudo)." >&2
    exit 1
  fi
}

require_yes() {
  if [ "${1:-}" != "--yes" ]; then
    echo "ERROR: destructive command requires explicit --yes flag." >&2
    usage >&2
    exit 2
  fi
}

cmd_status() {
  echo "=== Systemd Services ==="
  if command -v systemctl >/dev/null 2>&1; then
    for svc in $SERVICES; do
      state="$(systemctl is-active "${svc}.service" 2>/dev/null || true)"
      enabled="$(systemctl is-enabled "${svc}.service" 2>/dev/null || true)"
      echo "  ${svc}.service: active=${state:-unknown} enabled=${enabled:-unknown}"
    done
  else
    echo "  systemctl not found"
  fi

  echo "=== Managed Paths ==="
  for p in $MANAGED_PATHS; do
    if [ -e "$p" ] || [ -L "$p" ]; then
      echo "  PRESENT: $p"
    fi
  done

  echo "=== nftables Table (inet arcway_forwarding) ==="
  if command -v nft >/dev/null 2>&1; then
    if nft list table inet arcway_forwarding >/dev/null 2>&1; then
      echo "  PRESENT: inet arcway_forwarding"
    else
      echo "  ABSENT"
    fi
  else
    echo "  nft not installed"
  fi
}

stop_services() {
  if command -v systemctl >/dev/null 2>&1; then
    for svc in $SERVICES; do
      if systemctl list-unit-files "${svc}.service" >/dev/null 2>&1; then
        echo "Stopping ${svc}.service..."
        if command -v timeout >/dev/null 2>&1; then
          timeout 15 systemctl stop "${svc}.service" 2>/dev/null || systemctl kill -s KILL "${svc}.service" 2>/dev/null || true
        else
          systemctl stop "${svc}.service" 2>/dev/null || true
        fi
        systemctl disable "${svc}.service" 2>/dev/null || true
      fi
    done
  fi

  if command -v nft >/dev/null 2>&1; then
    if nft list table inet arcway_forwarding >/dev/null 2>&1; then
      echo "Removing nftables table inet arcway_forwarding..."
      nft delete table inet arcway_forwarding || true
    fi
  fi
}

cmd_stop() {
  require_root
  require_yes "${1:-}"
  stop_services
  echo "RelayDock node services stopped and disabled."
}

cmd_uninstall() {
  require_root
  require_yes "${1:-}"
  stop_services
  for p in $MANAGED_PATHS; do
    if [ -e "$p" ] || [ -L "$p" ]; then
      echo "Removing $p..."
      rm -rf -- "$p"
    fi
  done
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload 2>/dev/null || true
    systemctl reset-failed 2>/dev/null || true
  fi
  echo "RelayDock node uninstalled cleanly. You may now remove this cleanup script manually."
}

case "${1:-status}" in
  status)
    cmd_status
    ;;
  stop)
    cmd_stop "${2:-}"
    ;;
  uninstall)
    cmd_uninstall "${2:-}"
    ;;
  -h|--help|help)
    usage
    ;;
  *)
    echo "ERROR: unknown command '${1:-}'" >&2
    usage >&2
    exit 2
    ;;
esac
