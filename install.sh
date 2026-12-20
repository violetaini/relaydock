#!/bin/bash

# RelayDock - Xray shared-node control plane installer
# 适用于 Debian/Ubuntu Linux 系统

set -e

# Rename phase 2 (dual recognition): RELAYDOCK_* environment variables are
# accepted everywhere the legacy ARCWAY_* spelling is, and win when both
# are set. Internally the script keeps using the ARCWAY_* names for now.
for _rd_suffix in AGENT_ASSET_DIR ALLOW_DOWNGRADE CONFIG_DIR DATABASE_PATH \
    DATA_DIR GUARD_ASSET_DIR INSTALL_DIR INSTALL_LOCK_FILE KEEP_DATA \
    MIHOMO_WIREGUARD_LOCAL_IPV4 MIHOMO_WIREGUARD_PUBLIC_PORT \
    MIHOMO_WIREGUARD_RELAY_PORT PANEL_IPS SERVICE_NAME \
    SPEEDTESTER_ASSET_DIR SYSTEMD_UNIT SYSTEMD_UNIT_DIR TEST_FAILPOINT; do
    _rd_new="RELAYDOCK_${_rd_suffix}"
    if [ -n "${!_rd_new:-}" ]; then
        printf -v "ARCWAY_${_rd_suffix}" '%s' "${!_rd_new}"
        export "ARCWAY_${_rd_suffix}"
    fi
done
unset _rd_suffix _rd_new

# 配置
GITHUB_REPO="violetaini/relaydock"
VERSION=""  # 将自动获取最新版本
BINARY_NAME=""  # 将根据架构自动设置
INSTALL_DIR="${ARCWAY_INSTALL_DIR:-/usr/local/bin}"
# Rename phase 3: fresh installs default to RelayDock names; existing
# legacy layouts are detected and kept (no forced migration).
SERVICE_NAME="relaydock"
if [ -n "${ARCWAY_DATA_DIR:-}" ]; then
    DATA_DIR="$ARCWAY_DATA_DIR"
elif [ -d /etc/arcway ] && [ ! -d /etc/relaydock ]; then
    DATA_DIR="/etc/arcway"
else
    DATA_DIR="/etc/relaydock"
fi
CONFIG_DIR="${ARCWAY_CONFIG_DIR:-$DATA_DIR}"
if [ -n "${ARCWAY_GUARD_ASSET_DIR:-}" ]; then
    GUARD_ASSET_DIR="$ARCWAY_GUARD_ASSET_DIR"
elif [ -d /usr/local/lib/arcway/guard-assets ] && [ ! -d /usr/local/lib/relaydock/guard-assets ]; then
    GUARD_ASSET_DIR="/usr/local/lib/arcway/guard-assets"
else
    GUARD_ASSET_DIR="/usr/local/lib/relaydock/guard-assets"
fi
SYSTEMD_UNIT_DIR="${ARCWAY_SYSTEMD_UNIT_DIR:-/etc/systemd/system}"
SERVICE_FILE="$SYSTEMD_UNIT_DIR/${SERVICE_NAME}.service"
INSTALL_LOCK_FILE="${ARCWAY_INSTALL_LOCK_FILE:-/run/relaydock-install.lock}"
PANEL_SOURCE_IPS="${ARCWAY_PANEL_IPS:-}"
DATABASE_PATH="${ARCWAY_DATABASE_PATH:-}"
# Rename phase 3: fresh installs use the RelayDock wireguard probe name;
# an existing arcway unit keeps its name (no forced migration).
WIREGUARD_SERVICE_NAME="relaydock-wireguard-probe-egress"
if [ ! -e "$SYSTEMD_UNIT_DIR/relaydock-wireguard-probe-egress.service" ] && [ -e "$SYSTEMD_UNIT_DIR/arcway-wireguard-probe-egress.service" ]; then
    WIREGUARD_SERVICE_NAME="arcway-wireguard-probe-egress"
fi
WIREGUARD_RELAY_PORT="${ARCWAY_MIHOMO_WIREGUARD_RELAY_PORT:-39443}"
WIREGUARD_PUBLIC_PORT="${ARCWAY_MIHOMO_WIREGUARD_PUBLIC_PORT:-443}"
WIREGUARD_LOCAL_IPV4="${ARCWAY_MIHOMO_WIREGUARD_LOCAL_IPV4:-}"
WIREGUARD_EGRESS_SCRIPT="$INSTALL_DIR/$WIREGUARD_SERVICE_NAME"
WIREGUARD_SERVICE_FILE="$SYSTEMD_UNIT_DIR/${WIREGUARD_SERVICE_NAME}.service"
WIREGUARD_DROPIN_DIR="$SYSTEMD_UNIT_DIR/${SERVICE_NAME}.service.d"
WIREGUARD_DROPIN_FILE="$WIREGUARD_DROPIN_DIR/wireguard-probe-relay.conf"
WIREGUARD_CONFIG_FILE="$CONFIG_DIR/wireguard-probe-egress.conf"
WIREGUARD_CONFIG_EXAMPLE_FILE="$CONFIG_DIR/wireguard-probe-egress.conf.example"
TMP_DIR=""
UPDATE_TRANSACTION_ACTIVE=false
UPDATE_BACKUP_DIR=""
OLD_SERVICE_ACTIVE=false
OLD_SERVICE_PRESENT=false
OLD_SERVICE_ENABLE_STATE=""
OLD_WIREGUARD_SERVICE_ACTIVE=false
OLD_WIREGUARD_SERVICE_PRESENT=false
OLD_WIREGUARD_SERVICE_ENABLE_STATE=""
UPDATE_TRACKED_PATHS=()
UPDATE_MANAGED_DIRS=()
UPDATE_MANAGED_DIR_STATES=()
UPDATE_MANAGED_DIR_MODES=()
ATOMIC_STAGE_PATHS=()
GUARD_PARENT_DIR=""
OLD_GUARD_PARENT_PRESENT=false
PRESERVE_TMP_DIR=false

refresh_wireguard_paths() {
    WIREGUARD_EGRESS_SCRIPT="$INSTALL_DIR/$WIREGUARD_SERVICE_NAME"
    WIREGUARD_SERVICE_FILE="$SYSTEMD_UNIT_DIR/${WIREGUARD_SERVICE_NAME}.service"
    WIREGUARD_DROPIN_DIR="$SYSTEMD_UNIT_DIR/${SERVICE_NAME}.service.d"
    WIREGUARD_DROPIN_FILE="$WIREGUARD_DROPIN_DIR/wireguard-probe-relay.conf"
    WIREGUARD_CONFIG_FILE="$CONFIG_DIR/wireguard-probe-egress.conf"
    WIREGUARD_CONFIG_EXAMPLE_FILE="$CONFIG_DIR/wireguard-probe-egress.conf.example"
}

# 颜色输出
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
PURPLE='\033[0;35m'
CYAN='\033[0;36m'
BOLD='\033[1m'
UNDERLINE='\033[4m'
NC='\033[0m' # No Color

echo_info() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

echo_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

echo_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Preserve locations from installations created before the /usr/local layout.

# --- 安全校验：路径/服务名/面板来源 IP ---
# 本脚本以 root 运行且会对这些路径 rm -rf / chmod 700，环境变量与旧 unit
# 回读的值都不可信，必须先过白名单。
validate_managed_path() {
    local path_value=$1
    local path_label=$2
    case "$path_value" in
        /*) ;;
        *) echo_error "$path_label 必须是绝对路径: $path_value"; return 1 ;;
    esac
    case "$path_value" in
        *[!A-Za-z0-9._/-]*)
            echo_error "$path_label 含非法字符: $path_value"; return 1 ;;
        */../*|*/..|*/./*|*/.)
            echo_error "$path_label 不能含 . 或 .. 组件: $path_value"; return 1 ;;
    esac
    case "$path_value" in
        /|/etc|/usr|/usr/local|/var|/var/lib|/home|/root|/opt|/srv|/tmp|/bin|/sbin|/lib|/lib64|/boot|/dev|/proc|/sys|/run)
            echo_error "$path_label 不能是系统目录本身: $path_value"; return 1 ;;
    esac
    local depth
    depth=$(printf '%s' "$path_value" | awk -F/ '{print NF-1}')
    if [ "$depth" -lt 2 ]; then
        echo_error "$path_label 路径过浅，拒绝操作: $path_value"; return 1
    fi
    if [ -L "$path_value" ]; then
        echo_error "$path_label 是符号链接，拒绝操作: $path_value"; return 1
    fi
    return 0
}

validate_panel_source_ips() {
    local token
    for token in $PANEL_SOURCE_IPS; do
        case "$token" in
            *[!0-9./]*)
                echo_error "ARCWAY_PANEL_IPS 含非法条目: $token"; return 1 ;;
        esac
        local addr=${token%%/*}
        local prefix=${token#*/}
        if [ "$prefix" != "$token" ]; then
            case "$prefix" in
                ''|*[!0-9]*) echo_error "ARCWAY_PANEL_IPS 前缀长度非法: $token"; return 1 ;;
            esac
            if [ "$prefix" -gt 32 ]; then
                echo_error "ARCWAY_PANEL_IPS 前缀长度非法: $token"; return 1
            fi
        fi
        local o1 o2 o3 o4 extra
        IFS=. read -r o1 o2 o3 o4 extra <<<"$addr"
        if [ -n "$extra" ] || [ -z "$o1" ] || [ -z "$o2" ] || [ -z "$o3" ] || [ -z "$o4" ]; then
            echo_error "ARCWAY_PANEL_IPS 不是合法 IPv4/CIDR: $token"; return 1
        fi
        local octet
        for octet in "$o1" "$o2" "$o3" "$o4"; do
            case "$octet" in
                ''|*[!0-9]*) echo_error "ARCWAY_PANEL_IPS 不是合法 IPv4/CIDR: $token"; return 1 ;;
            esac
            if [ "$((10#$octet))" -gt 255 ]; then
                echo_error "ARCWAY_PANEL_IPS 不是合法 IPv4/CIDR: $token"; return 1
            fi
        done
    done
    return 0
}

validate_installation_paths() {
    case "$SERVICE_NAME" in
        ''|*[!A-Za-z0-9_.-]*)
            echo_error "服务名非法: $SERVICE_NAME"; return 1 ;;
    esac
    validate_managed_path "$INSTALL_DIR" "安装目录" || return 1
    validate_managed_path "$DATA_DIR" "数据目录" || return 1
    validate_managed_path "$CONFIG_DIR" "配置目录" || return 1
    validate_managed_path "$GUARD_ASSET_DIR" "Guard 资产目录" || return 1
    validate_managed_path "$SYSTEMD_UNIT_DIR" "systemd unit 目录" || return 1
    validate_panel_source_ips || return 1
    return 0
}

valid_port_value() {
    case "$1" in
        ''|*[!0-9]*) return 1 ;;
    esac
    [ "$1" -ge 1 ] && [ "$1" -le 65535 ]
}

detect_existing_installation_paths() {
    command -v sed >/dev/null 2>&1 || return 0

    # 优先检测已存在的 systemd 服务单元
    if [ -f "$SYSTEMD_UNIT_DIR/relaydock.service" ]; then
        SERVICE_NAME="relaydock"
        SERVICE_FILE="$SYSTEMD_UNIT_DIR/relaydock.service"
    elif [ -f "$SYSTEMD_UNIT_DIR/arcway.service" ]; then
        SERVICE_NAME="arcway"
        SERVICE_FILE="$SYSTEMD_UNIT_DIR/arcway.service"
    else
        SERVICE_NAME="${ARCWAY_SERVICE_NAME:-relaydock}"
        SERVICE_FILE="$SYSTEMD_UNIT_DIR/${SERVICE_NAME}.service"
    fi

    [ -f "$SERVICE_FILE" ] || {
        refresh_wireguard_paths
        validate_installation_paths
        return $?
    }

    local existing_exec=""
    local existing_working_dir=""
    local existing_database=""
    local existing_guard_dir=""
    local existing_env_file=""
    local existing_data_dir=""

    existing_exec=$(sed -n 's/^ExecStart=\([^[:space:]]*\).*$/\1/p' "$SERVICE_FILE" | head -n 1)
    existing_working_dir=$(sed -n 's/^WorkingDirectory=\([^[:space:]]*\).*$/\1/p' "$SERVICE_FILE" | head -n 1)
    existing_database=$(sed -n 's/^Environment="DATABASE_PATH=\(.*\)"$/\1/p' "$SERVICE_FILE" | head -n 1)
    existing_guard_dir=$(sed -n 's/^Environment="\(RELAYDOCK\|ARCWAY\)_GUARD_ASSET_DIR=\(.*\)"$/\2/p' "$SERVICE_FILE" | head -n 1)
    existing_data_dir=$(sed -n 's/^Environment="\(RELAYDOCK\|ARCWAY\)_DATA_DIR=\(.*\)"$/\2/p' "$SERVICE_FILE" | head -n 1)
    existing_env_file=$(sed -n 's/^EnvironmentFile=-\{0,1\}\([^[:space:]]*\).*$/\1/p' "$SERVICE_FILE" | head -n 1)

    if [ -n "$existing_env_file" ] && [ -f "$existing_env_file" ]; then
        if [ -z "$existing_database" ]; then
            existing_database=$(sed -n 's/^DATABASE_PATH=\(.*\)$/\1/p' "$existing_env_file" | head -n 1)
        fi
        if [ -z "$existing_guard_dir" ]; then
            existing_guard_dir=$(sed -n 's/^\(RELAYDOCK\|ARCWAY\)_GUARD_ASSET_DIR=\(.*\)$/\2/p' "$existing_env_file" | head -n 1)
        fi
        if [ -z "$existing_data_dir" ]; then
            existing_data_dir=$(sed -n 's/^\(RELAYDOCK\|ARCWAY\)_DATA_DIR=\(.*\)$/\2/p' "$existing_env_file" | head -n 1)
        fi
    fi

    existing_database=${existing_database#\"}
    existing_database=${existing_database%\"}
    existing_guard_dir=${existing_guard_dir#\"}
    existing_guard_dir=${existing_guard_dir%\"}
    existing_data_dir=${existing_data_dir#\"}
    existing_data_dir=${existing_data_dir%\"}

    if [ "${ARCWAY_INSTALL_DIR+x}" != "x" ] && [ -n "$existing_exec" ]; then
        case "$(basename "$existing_exec")" in
            "$SERVICE_NAME"|server|relaydock|arcway)
                INSTALL_DIR=$(dirname "$existing_exec")
                ;;
        esac
    fi
    if [ "${ARCWAY_DATA_DIR+x}" != "x" ]; then
        if [ -n "$existing_data_dir" ]; then
            DATA_DIR="$existing_data_dir"
        elif [ -n "$existing_database" ]; then
            DATA_DIR=$(dirname "$existing_database")
        elif [ -n "$existing_working_dir" ] && [ -d "$existing_working_dir/data" ]; then
            DATA_DIR="$existing_working_dir/data"
        elif [ -n "$existing_working_dir" ] && [ -f "$existing_working_dir/.version" ]; then
            DATA_DIR="$existing_working_dir"
        fi
    fi
    if [ "${ARCWAY_CONFIG_DIR+x}" != "x" ] && [ -n "$existing_env_file" ]; then
        CONFIG_DIR=$(dirname "$existing_env_file")
    fi
    if [ "${ARCWAY_GUARD_ASSET_DIR+x}" != "x" ] && [ -n "$existing_guard_dir" ]; then
        GUARD_ASSET_DIR="$existing_guard_dir"
    fi

    if [ -n "$existing_exec" ]; then
        echo_info "检测到现有安装布局: $INSTALL_DIR（数据目录: $DATA_DIR）"
    fi
    refresh_wireguard_paths
    validate_installation_paths
}

acquire_install_lock() {
    if ! command -v flock >/dev/null 2>&1; then
        echo_error "系统缺少 flock，无法安全执行安装事务"
        return 1
    fi
    if ! { exec 9>"$INSTALL_LOCK_FILE"; }; then
        echo_error "无法打开安装锁: $INSTALL_LOCK_FILE"
        return 1
    fi
    if ! flock -n 9; then
        echo_error "另一个 RelayDock 安装或更新进程正在运行"
        return 1
    fi
}

register_atomic_stage() {
    ATOMIC_STAGE_PATHS+=("$1")
}

new_atomic_stage() {
    target=$1
    suffix=${2:-file}
    target_dir=$(dirname "$target")
    target_base=$(basename "$target")
    ATOMIC_STAGE_PATH="$target_dir/.${target_base}.arcway-stage.$$.$RANDOM.$suffix"
    register_atomic_stage "$ATOMIC_STAGE_PATH"
}

atomic_install_file() {
    source_path=$1
    target_path=$2
    target_mode=$3
    mkdir -p "$(dirname "$target_path")" || return 1
    new_atomic_stage "$target_path" || return 1
    install -m "$target_mode" "$source_path" "$ATOMIC_STAGE_PATH" || return 1
    mv -fT -- "$ATOMIC_STAGE_PATH" "$target_path"
}

atomic_copy_file() {
    source_path=$1
    target_path=$2
    mkdir -p "$(dirname "$target_path")" || return 1
    new_atomic_stage "$target_path" || return 1
    cp -a -- "$source_path" "$ATOMIC_STAGE_PATH" || return 1
    mv -fT -- "$ATOMIC_STAGE_PATH" "$target_path"
}

atomic_write_version() {
    target_path=$1
    mkdir -p "$(dirname "$target_path")" || return 1
    new_atomic_stage "$target_path" || return 1
    if ! printf '%s\n' "$VERSION" > "$ATOMIC_STAGE_PATH"; then
        return 1
    fi
    chmod 0644 "$ATOMIC_STAGE_PATH" || return 1
    mv -fT -- "$ATOMIC_STAGE_PATH" "$target_path"
}

atomic_remove_file() {
    target_path=$1
    if [ ! -e "$target_path" ] && [ ! -L "$target_path" ]; then
        return 0
    fi
    new_atomic_stage "$target_path" removed || return 1
    mv -fT -- "$target_path" "$ATOMIC_STAGE_PATH" || return 1
    rm -f -- "$ATOMIC_STAGE_PATH"
}

arcway_test_failpoint() {
    if [ "${ARCWAY_TEST_FAILPOINT:-}" = "$1" ]; then
        echo_error "触发安装事务测试故障点: $1"
        return 1
    fi
}

# 检查是否为 root 用户
check_root() {
    if [ "$EUID" -ne 0 ]; then
        echo_error "请使用 root 权限运行此脚本"
        echo_info "使用命令: sudo bash install.sh"
        exit 1
    fi
}

# 检查系统架构
check_architecture() {
    ARCH=$(uname -m)
    echo_info "检测到系统架构: $ARCH"

    case "$ARCH" in
        x86_64|amd64)
            BINARY_NAME="relaydock-linux-amd64"
            echo_info "使用 AMD64 版本"
            ;;
        aarch64|arm64)
            BINARY_NAME="relaydock-linux-arm64"
            echo_info "使用 ARM64 版本"
            ;;
        *)
            echo_error "不支持的架构: $ARCH"
            echo_error "支持的架构: x86_64 (amd64), aarch64 (arm64)"
            exit 1
            ;;
    esac
}

# 检测操作系统与包管理器
detect_os() {
    OS_TYPE=""
    PKG_MGR=""
    if [ -f /etc/os-release ]; then
        OS_TYPE=$(sed -n 's/^ID=\(.*\)$/\1/p' /etc/os-release | head -n 1 | tr -d '"'\'' ')
    elif command -v lsb_release >/dev/null 2>&1; then
        OS_TYPE=$(lsb_release -si | tr '[:upper:]' '[:lower:]')
    else
        OS_TYPE="unknown"
    fi

    case "$OS_TYPE" in
        debian|ubuntu|linuxmint|raspbian)
            PKG_MGR="apt"
            ;;
        centos|rhel|rocky|almalinux|fedora|ol)
            if command -v dnf >/dev/null 2>&1; then
                PKG_MGR="dnf"
            else
                PKG_MGR="yum"
            fi
            ;;
        alpine)
            PKG_MGR="apk"
            ;;
        arch|manjaro)
            PKG_MGR="pacman"
            ;;
        *)
            if command -v apt-get >/dev/null 2>&1; then
                PKG_MGR="apt"
            elif command -v dnf >/dev/null 2>&1; then
                PKG_MGR="dnf"
            elif command -v yum >/dev/null 2>&1; then
                PKG_MGR="yum"
            elif command -v apk >/dev/null 2>&1; then
                PKG_MGR="apk"
            elif command -v pacman >/dev/null 2>&1; then
                PKG_MGR="pacman"
            else
                PKG_MGR="unknown"
            fi
            ;;
    esac
}

# 安装依赖
install_dependencies() {
    detect_os
    local packages=()
    command -v wget >/dev/null 2>&1 || packages+=(wget)
    command -v curl >/dev/null 2>&1 || packages+=(curl)
    command -v jq >/dev/null 2>&1 || packages+=(jq)
    command -v systemctl >/dev/null 2>&1 || packages+=(systemd)
    command -v sha256sum >/dev/null 2>&1 || packages+=(coreutils)
    command -v iptables >/dev/null 2>&1 || packages+=(iptables)
    command -v ip >/dev/null 2>&1 || packages+=(iproute2)
    command -v flock >/dev/null 2>&1 || packages+=(util-linux)

    if [ "${#packages[@]}" -eq 0 ]; then
        echo_info "安装依赖已就绪"
        return 0
    fi

    echo_info "安装缺少的依赖: ${packages[*]}"
    case "$PKG_MGR" in
        apt)
            if ! command -v apt-get >/dev/null 2>&1; then
                echo_error "缺少依赖且当前系统没有 apt: ${packages[*]}"
                return 1
            fi
            apt-get update -qq >/dev/null 2>&1 || true
            DEBIAN_FRONTEND=noninteractive apt-get install -y "${packages[@]}" >/dev/null 2>&1
            ;;
        dnf)
            dnf install -y "${packages[@]}" >/dev/null 2>&1
            ;;
        yum)
            yum install -y "${packages[@]}" >/dev/null 2>&1
            ;;
        apk)
            apk update >/dev/null 2>&1 || true
            apk add --no-cache "${packages[@]}" >/dev/null 2>&1
            ;;
        pacman)
            pacman -Sy --noconfirm "${packages[@]}" >/dev/null 2>&1
            ;;
        *)
            echo_error "缺少依赖且未识别的包管理器: ${packages[*]}"
            return 1
            ;;
    esac
}

# 获取最新版本号
get_latest_version() {
    if [ -z "$VERSION" ]; then
        echo_info "获取最新版本..."
        if command -v jq >/dev/null 2>&1; then
            VERSION=$(curl --proto '=https' --tlsv1.2 -fsSL --connect-timeout 10 --max-time 30 "https://api.github.com/repos/${GITHUB_REPO}/releases/latest" 2>/dev/null | jq -r '.tag_name // empty' 2>/dev/null || true)
        fi

        if [ -z "$VERSION" ] || [ "$VERSION" = "null" ]; then
            local redirect_url
            redirect_url=$(curl --proto '=https' --tlsv1.2 -fsSLI --connect-timeout 10 --max-time 30 -o /dev/null -w "%{url_effective}" "https://github.com/${GITHUB_REPO}/releases/latest" 2>/dev/null || true)
            local redirect_tag="${redirect_url##*/}"
            if [ -n "$redirect_tag" ] && [ "$redirect_tag" != "releases" ] && [ "$redirect_tag" != "latest" ]; then
                VERSION="$redirect_tag"
            fi
        fi

        if [ -z "$VERSION" ] || [ "$VERSION" = "null" ]; then
            if [ -f "$DATA_DIR/.version" ]; then
                VERSION=$(cat "$DATA_DIR/.version")
                echo_warn "无法从网络获取最新版本号，使用本地记录版本: $VERSION"
            else
                echo_error "无法获取最新版本号，请检查网络连接"
                exit 1
            fi
        else
            echo_info "最新版本: $VERSION"
        fi
    fi
    case "$VERSION" in
        v[0-9]*.[0-9]*.[0-9]*) ;;
        *)
            echo_error "版本号格式非法，拒绝继续: $VERSION"
            exit 1
            ;;
    esac
    case "$VERSION" in
        *[!A-Za-z0-9._-]*)
            echo_error "版本号含非法字符，拒绝继续: $VERSION"
            exit 1
            ;;
    esac
}

# 下载二进制文件
download_binary() {
    echo_info "下载 $SERVICE_NAME $VERSION..."
    DOWNLOAD_URL="https://github.com/${GITHUB_REPO}/releases/download/${VERSION}/${BINARY_NAME}"

    if [ -z "$TMP_DIR" ]; then
        TMP_DIR=$(mktemp -d)
        chmod 700 "$TMP_DIR"
    fi
    if wget -q --https-only --timeout=30 --tries=3 --show-progress "$DOWNLOAD_URL" -O "$TMP_DIR/$BINARY_NAME"; then
        echo_info "下载完成"
    else
        echo_error "下载失败，请检查网络连接或版本号"
        exit 1
    fi

    for guard in arcway-expiry-guard-linux-amd64 arcway-expiry-guard-linux-arm64; do
        if ! wget -q --https-only --timeout=30 --tries=3 "https://github.com/${GITHUB_REPO}/releases/download/${VERSION}/${guard}" -O "$TMP_DIR/$guard"; then
            echo_error "下载到期守护程序失败: $guard"
            exit 1
        fi
    done

    for asset in \
        relaydock-wireguard-probe-egress \
        relaydock-wireguard-probe-egress.service \
        relaydock-wireguard-probe-relay.conf \
        relaydock-wireguard-probe-egress.conf.example; do
        if ! wget -q --https-only --timeout=30 --tries=3 "https://github.com/${GITHUB_REPO}/releases/download/${VERSION}/${asset}" -O "$TMP_DIR/$asset"; then
            echo_error "下载 WireGuard 延迟探测出口资产失败: $asset"
            exit 1
        fi
    done

    if ! wget -q --https-only --timeout=30 --tries=3 "https://github.com/${GITHUB_REPO}/releases/download/${VERSION}/checksums.txt" -O "$TMP_DIR/checksums.txt"; then
        echo_error "下载校验和失败"
        exit 1
    fi
    for asset in \
        "$BINARY_NAME" \
        arcway-expiry-guard-linux-amd64 \
        arcway-expiry-guard-linux-arm64 \
        relaydock-wireguard-probe-egress \
        relaydock-wireguard-probe-egress.service \
        relaydock-wireguard-probe-relay.conf \
        relaydock-wireguard-probe-egress.conf.example; do
        expected=$(awk -v name="$asset" '$2 == name { print $1; exit }' "$TMP_DIR/checksums.txt")
        actual=$(sha256sum "$TMP_DIR/$asset" | awk '{ print $1 }')
        if [ -z "$expected" ] || [ "$actual" != "$expected" ]; then
            echo_error "SHA-256 校验失败: $asset"
            exit 1
        fi
    done
    echo_info "SHA-256 校验通过"
}

valid_ipv4() {
    value=$1
    first=""
    second=""
    third=""
    fourth=""
    extra=""
    IFS=. read -r first second third fourth extra <<<"$value"
    [ -z "$extra" ] && [ -n "$first" ] && [ -n "$second" ] && [ -n "$third" ] && [ -n "$fourth" ] || return 1
    for octet in "$first" "$second" "$third" "$fourth"; do
        case "$octet" in
            0|[1-9]|[1-9][0-9]|[1-9][0-9][0-9]) ;;
            *) return 1 ;;
        esac
        [ "$((10#$octet))" -le 255 ] || return 1
    done
}

valid_port() {
    value=$1
    case "$value" in
        ''|*[!0-9]*) return 1 ;;
    esac
    [ "$value" -ge 1 ] && [ "$value" -le 65535 ]
}

validate_wireguard_install_path() {
    value=$1
    label=$2
    case "$value" in
        /*) ;;
        *)
            echo_error "$label 必须是绝对路径: $value"
            return 1
            ;;
    esac
    case "$value" in
        */../*|*/..|*/./*|*/.|*[!A-Za-z0-9_./:@+-]*)
            echo_error "$label 包含 systemd unit 不支持的路径字符: $value"
            return 1
            ;;
    esac
}

validate_wireguard_install_paths() {
    validate_wireguard_install_path "$WIREGUARD_EGRESS_SCRIPT" "WireGuard 出口脚本路径"
    validate_wireguard_install_path "$WIREGUARD_SERVICE_FILE" "WireGuard 服务路径"
    validate_wireguard_install_path "$WIREGUARD_DROPIN_FILE" "WireGuard drop-in 路径"
    validate_wireguard_install_path "$WIREGUARD_CONFIG_FILE" "WireGuard 配置路径"
}

resolve_wireguard_local_ipv4() {
    validate_wireguard_install_paths
    if ! valid_port "$WIREGUARD_RELAY_PORT" || ! valid_port "$WIREGUARD_PUBLIC_PORT" ||
        [ "$WIREGUARD_RELAY_PORT" -eq "$WIREGUARD_PUBLIC_PORT" ]; then
        echo_error "WireGuard 探测端口配置无效"
        return 1
    fi

    if [ -z "$WIREGUARD_LOCAL_IPV4" ]; then
        route_output=$(ip -4 route get 1.1.1.1 2>/dev/null | head -n 1 || true)
        WIREGUARD_LOCAL_IPV4=$(printf '%s\n' "$route_output" | awk '{ for (i = 1; i < NF; i++) if ($i == "src") { print $(i + 1); exit } }')
    fi
    if [ -z "$WIREGUARD_LOCAL_IPV4" ]; then
        WIREGUARD_LOCAL_IPV4=$(ip -o -4 addr show scope global 2>/dev/null | awk 'NR == 1 { split($4, address, "/"); print address[1] }' || true)
    fi
    if ! valid_ipv4 "$WIREGUARD_LOCAL_IPV4"; then
        echo_error "无法安全确定 WireGuard 延迟探测使用的本机 IPv4；可通过 ARCWAY_MIHOMO_WIREGUARD_LOCAL_IPV4 显式指定"
        return 1
    fi
    case "$WIREGUARD_LOCAL_IPV4" in
        0.*|127.*|169.254.*|22[4-9].*|23[0-9].*|24[0-9].*|25[0-5].*)
            echo_error "WireGuard 延迟探测出口 IPv4 不可路由: $WIREGUARD_LOCAL_IPV4"
            return 1
            ;;
    esac
    if ! ip -o -4 addr show 2>/dev/null \
        | awk '{ split($4, address, "/"); print address[1] }' \
        | grep -Fqx "$WIREGUARD_LOCAL_IPV4"; then
        echo_error "WireGuard 延迟探测出口 IPv4 未配置在本机接口上: $WIREGUARD_LOCAL_IPV4"
        return 1
    fi
    WIREGUARD_RELAY_PORT=$((10#$WIREGUARD_RELAY_PORT))
    WIREGUARD_PUBLIC_PORT=$((10#$WIREGUARD_PUBLIC_PORT))
    echo_info "WireGuard 延迟探测出口 IPv4: $WIREGUARD_LOCAL_IPV4"
}

install_wireguard_probe_assets() {
    echo_info "安装 WireGuard 延迟探测出口服务..."
    resolve_wireguard_local_ipv4

    atomic_install_file "$TMP_DIR/relaydock-wireguard-probe-egress" "$WIREGUARD_EGRESS_SCRIPT" 0755
    atomic_install_file "$TMP_DIR/relaydock-wireguard-probe-egress.conf.example" "$WIREGUARD_CONFIG_EXAMPLE_FILE" 0644

    new_atomic_stage "$WIREGUARD_CONFIG_FILE" config
    staged_config=$ATOMIC_STAGE_PATH
    {
        printf '%s\n' '# LOCAL_IPV4 RELAY_UDP_PORT PUBLIC_SOURCE_UDP_PORT'
        printf '%s %s %s\n' "$WIREGUARD_LOCAL_IPV4" "$WIREGUARD_RELAY_PORT" "$WIREGUARD_PUBLIC_PORT"
    } >"$staged_config"
    chmod 0600 "$staged_config"
    mv -fT -- "$staged_config" "$WIREGUARD_CONFIG_FILE"

    mkdir -p "$WIREGUARD_DROPIN_DIR"
    new_atomic_stage "$WIREGUARD_SERVICE_FILE" service
    staged_wireguard_unit=$ATOMIC_STAGE_PATH
    cp -- "$TMP_DIR/relaydock-wireguard-probe-egress.service" "$staged_wireguard_unit"
    sed -i \
        -e "s|^ExecStart=.*$|ExecStart=$WIREGUARD_EGRESS_SCRIPT apply $WIREGUARD_CONFIG_FILE|" \
        -e "s|^ExecStartPost=.*$|ExecStartPost=$WIREGUARD_EGRESS_SCRIPT status $WIREGUARD_CONFIG_FILE|" \
        -e "s|^ExecStop=.*$|ExecStop=$WIREGUARD_EGRESS_SCRIPT remove $WIREGUARD_CONFIG_FILE|" \
        "$staged_wireguard_unit"
    chmod 0644 "$staged_wireguard_unit"
    mv -fT -- "$staged_wireguard_unit" "$WIREGUARD_SERVICE_FILE"

    new_atomic_stage "$WIREGUARD_DROPIN_FILE" dropin
    staged_wireguard_dropin=$ATOMIC_STAGE_PATH
    cp -- "$TMP_DIR/relaydock-wireguard-probe-relay.conf" "$staged_wireguard_dropin"
    sed -i \
        -e "s|^Environment=\"ARCWAY_MIHOMO_WIREGUARD_RELAY_PORT=.*\"$|Environment=\"ARCWAY_MIHOMO_WIREGUARD_RELAY_PORT=$WIREGUARD_RELAY_PORT\"|" \
        -e "s|^ExecStartPre=.*$|ExecStartPre=$WIREGUARD_EGRESS_SCRIPT status $WIREGUARD_CONFIG_FILE|" \
        "$staged_wireguard_dropin"
    chmod 0644 "$staged_wireguard_dropin"
    mv -fT -- "$staged_wireguard_dropin" "$WIREGUARD_DROPIN_FILE"

    if ! arcway_test_failpoint after_wireguard_assets_swap; then
        return 1
    fi
    if ! systemd-analyze verify "$SERVICE_FILE" "$WIREGUARD_SERVICE_FILE"; then
        echo_error "RelayDock 与 WireGuard 探测出口 systemd 配置组合校验失败"
        return 1
    fi
    if ! systemctl daemon-reload; then
        echo_error "WireGuard 探测出口服务 daemon-reload 失败"
        return 1
    fi
}

# 安装二进制文件
install_binary() {
    echo_info "安装二进制文件..."
    if ! atomic_install_file "$TMP_DIR/$BINARY_NAME" "$INSTALL_DIR/$SERVICE_NAME" 0755; then
        return 1
    fi
    if ! arcway_test_failpoint after_binary_swap; then
        return 1
    fi
    install -d -m 0755 "$GUARD_ASSET_DIR"
    guard_index=0
    for guard in arcway-expiry-guard-linux-amd64 arcway-expiry-guard-linux-arm64; do
        if ! atomic_install_file "$TMP_DIR/$guard" "$GUARD_ASSET_DIR/$guard" 0755; then
            return 1
        fi
        guard_index=$((guard_index + 1))
        if [ "$guard_index" -eq 1 ]; then
            if ! arcway_test_failpoint after_first_guard_swap; then
                return 1
            fi
        fi
    done
    echo_info "已安装到 $INSTALL_DIR/$SERVICE_NAME"
}

# 创建数据目录
create_directories() {
    echo_info "创建数据目录..."
    mkdir -p "$DATA_DIR"
    mkdir -p "$CONFIG_DIR"
    chmod 700 "$DATA_DIR"
    chmod 700 "$CONFIG_DIR"
}

track_transaction_directory() {
    managed_dir=$1
    for existing_dir in "${UPDATE_MANAGED_DIRS[@]}"; do
        if [ "$existing_dir" = "$managed_dir" ]; then
            return 0
        fi
    done

    UPDATE_MANAGED_DIRS+=("$managed_dir")
    if [ -d "$managed_dir" ]; then
        UPDATE_MANAGED_DIR_STATES+=("directory")
        UPDATE_MANAGED_DIR_MODES+=("$(stat -c '%a' "$managed_dir")")
    elif [ -e "$managed_dir" ] || [ -L "$managed_dir" ]; then
        UPDATE_MANAGED_DIR_STATES+=("other")
        UPDATE_MANAGED_DIR_MODES+=("")
    else
        UPDATE_MANAGED_DIR_STATES+=("missing")
        UPDATE_MANAGED_DIR_MODES+=("")
    fi
}

begin_update_transaction() {
    if [ -z "$TMP_DIR" ] || [ ! -d "$TMP_DIR" ]; then
        echo_error "更新临时目录不存在，拒绝修改当前安装"
        return 1
    fi
    UPDATE_BACKUP_DIR="$TMP_DIR/rollback"
    mkdir -p "$UPDATE_BACKUP_DIR"
    PRESERVE_TMP_DIR=false
    OLD_SERVICE_ACTIVE=false
    OLD_SERVICE_PRESENT=false
    OLD_SERVICE_ENABLE_STATE=""
    OLD_WIREGUARD_SERVICE_ACTIVE=false
    OLD_WIREGUARD_SERVICE_PRESENT=false
    OLD_WIREGUARD_SERVICE_ENABLE_STATE=""
    if systemctl cat "${SERVICE_NAME}.service" >/dev/null 2>&1; then
        OLD_SERVICE_PRESENT=true
        OLD_SERVICE_ENABLE_STATE=$(systemctl is-enabled "${SERVICE_NAME}.service" 2>/dev/null || true)
        case "$OLD_SERVICE_ENABLE_STATE" in
            enabled|enabled-runtime|disabled|static)
                ;;
            *)
                echo_error "服务启用状态不受支持: ${OLD_SERVICE_ENABLE_STATE:-unknown}"
                echo_error "仅允许 enabled、enabled-runtime、disabled 或 static，尚未修改现有安装"
                return 1
                ;;
        esac
        if systemctl is-active --quiet "${SERVICE_NAME}.service" 2>/dev/null; then
            OLD_SERVICE_ACTIVE=true
        fi
    fi
    if systemctl cat "${WIREGUARD_SERVICE_NAME}.service" >/dev/null 2>&1; then
        OLD_WIREGUARD_SERVICE_PRESENT=true
        OLD_WIREGUARD_SERVICE_ENABLE_STATE=$(systemctl is-enabled "${WIREGUARD_SERVICE_NAME}.service" 2>/dev/null || true)
        case "$OLD_WIREGUARD_SERVICE_ENABLE_STATE" in
            enabled|enabled-runtime|disabled|static)
                ;;
            *)
                echo_error "WireGuard 探测出口服务启用状态不受支持: ${OLD_WIREGUARD_SERVICE_ENABLE_STATE:-unknown}"
                echo_error "尚未修改现有安装"
                return 1
                ;;
        esac
        if systemctl is-active --quiet "${WIREGUARD_SERVICE_NAME}.service" 2>/dev/null; then
            OLD_WIREGUARD_SERVICE_ACTIVE=true
        fi
    fi

    UPDATE_TRACKED_PATHS=(
        "$INSTALL_DIR/$SERVICE_NAME"
        "$INSTALL_DIR/${SERVICE_NAME}.bak"
        "$GUARD_ASSET_DIR/arcway-expiry-guard-linux-amd64"
        "$GUARD_ASSET_DIR/arcway-expiry-guard-linux-arm64"
        "$SERVICE_FILE"
        "$WIREGUARD_EGRESS_SCRIPT"
        "$WIREGUARD_SERVICE_FILE"
        "$WIREGUARD_DROPIN_FILE"
        "$WIREGUARD_CONFIG_FILE"
        "$WIREGUARD_CONFIG_EXAMPLE_FILE"
        "$DATA_DIR/.version"
    )
    UPDATE_MANAGED_DIRS=()
    UPDATE_MANAGED_DIR_STATES=()
    UPDATE_MANAGED_DIR_MODES=()
    track_transaction_directory "$DATA_DIR"
    track_transaction_directory "$CONFIG_DIR"
    track_transaction_directory "$GUARD_ASSET_DIR"
    track_transaction_directory "$WIREGUARD_DROPIN_DIR"
    GUARD_PARENT_DIR=$(dirname "$GUARD_ASSET_DIR")
    OLD_GUARD_PARENT_PRESENT=false
    if [ -d "$GUARD_PARENT_DIR" ]; then
        OLD_GUARD_PARENT_PRESENT=true
    fi
    for tracked_path in "${UPDATE_TRACKED_PATHS[@]}"; do
        backup_path="$UPDATE_BACKUP_DIR$tracked_path"
        mkdir -p "$(dirname "$backup_path")"
        if [ -e "$tracked_path" ] || [ -L "$tracked_path" ]; then
            cp -a "$tracked_path" "$backup_path"
        else
            : > "$backup_path.arcway-missing"
        fi
    done
    UPDATE_TRANSACTION_ACTIVE=true
}

stop_unit_for_transaction() {
    service_unit=$1
    service_label=$2
    if ! systemctl cat "$service_unit" >/dev/null 2>&1; then
        echo_info "$service_label 未加载，无需停止"
        return 0
    fi

    echo_info "停止$service_label..."
    if ! systemctl stop "$service_unit"; then
        echo_error "停止$service_label失败，拒绝继续替换文件"
        return 1
    fi

    stop_attempt=0
    while [ "$stop_attempt" -lt 10 ]; do
        if ! active_state=$(systemctl show --property=ActiveState --value "$service_unit" 2>/dev/null); then
            echo_error "无法确认服务停止状态，拒绝继续替换文件"
            return 1
        fi
        case "$active_state" in
            inactive|failed)
                echo_info "$service_label 已停止（状态: $active_state）"
                return 0
                ;;
        esac
        stop_attempt=$((stop_attempt + 1))
        sleep 1
    done

    echo_error "$service_label 停止超时（当前状态: ${active_state:-unknown}），拒绝继续替换文件"
    return 1
}

stop_service_for_transaction() {
    stop_unit_for_transaction "${SERVICE_NAME}.service" "RelayDock 服务"
}

stop_wireguard_service_for_transaction() {
    stop_unit_for_transaction "${WIREGUARD_SERVICE_NAME}.service" "WireGuard 探测出口服务"
}

database_has_state() {
    candidate=$1
    [ -e "$candidate" ] || [ -e "$candidate-wal" ] || [ -e "$candidate-shm" ]
}

resolve_database_path() {
    # ARCWAY_DATABASE_PATH is an explicit operator override and always wins.
    if [ -n "$DATABASE_PATH" ]; then
        return 0
    fi

    service_working_dir=""
    service_database=""
    service_env_file=""
    if [ -f "$SERVICE_FILE" ]; then
        service_working_dir=$(sed -n 's/^WorkingDirectory=\([^[:space:]]*\).*$/\1/p' "$SERVICE_FILE" | head -n 1)
        service_database=$(sed -n 's/^Environment="DATABASE_PATH=\(.*\)"$/\1/p' "$SERVICE_FILE" | head -n 1)
        service_env_file=$(sed -n 's/^EnvironmentFile=-\{0,1\}\([^[:space:]]*\).*$/\1/p' "$SERVICE_FILE" | head -n 1)
    fi
    if [ -z "$service_database" ] && [ -n "$service_env_file" ] && [ -f "$service_env_file" ]; then
        service_database=$(sed -n 's/^DATABASE_PATH=\(.*\)$/\1/p' "$service_env_file" | head -n 1)
    fi
    service_database=${service_database#\"}
    service_database=${service_database%\"}

    # Prefer an existing database (either name) over an unused override.
    for candidate in \
        "${service_working_dir:+$service_working_dir/data/relaydock.db}" \
        "${service_working_dir:+$service_working_dir/data/arcway.db}" \
        "$DATA_DIR/relaydock.db" \
        "$DATA_DIR/arcway.db" \
        "$DATA_DIR/data/relaydock.db" \
        "$DATA_DIR/data/arcway.db" \
        "$service_database"; do
        if [ -n "$candidate" ] && database_has_state "$candidate"; then
            DATABASE_PATH=$candidate
            return 0
        fi
    done

    if [ -n "$service_working_dir" ]; then
        DATABASE_PATH="$service_working_dir/data/relaydock.db"
    elif [ -n "$service_database" ]; then
        DATABASE_PATH=$service_database
    else
        DATABASE_PATH="$DATA_DIR/data/relaydock.db"
    fi
}

snapshot_database_after_stop() {
    resolve_database_path
    case "$DATABASE_PATH" in
        /*) ;;
        *)
            echo_error "数据库路径必须是绝对路径: $DATABASE_PATH"
            return 1
            ;;
    esac
    case "$DATABASE_PATH" in
        *$'\n'*|*$'\r'*)
            echo_error "数据库路径包含非法换行"
            return 1
            ;;
    esac

    echo_info "数据库事务快照: $DATABASE_PATH"

    for tracked_path in "$DATABASE_PATH" "$DATABASE_PATH-wal" "$DATABASE_PATH-shm"; do
        UPDATE_TRACKED_PATHS+=("$tracked_path")
        backup_path="$UPDATE_BACKUP_DIR$tracked_path"
        mkdir -p "$(dirname "$backup_path")" || return 1
        if [ -e "$tracked_path" ] || [ -L "$tracked_path" ]; then
            cp -a -- "$tracked_path" "$backup_path" || return 1
        else
            : > "$backup_path.arcway-missing" || return 1
        fi
    done
}

rollback_update_transaction() {
    echo_error "安装或更新失败，正在恢复原状态..."
    rollback_failed=false
    if systemctl cat "${SERVICE_NAME}.service" >/dev/null 2>&1; then
        if ! stop_service_for_transaction >/dev/null 2>&1; then
            rollback_failed=true
        fi
        # 先移除本次事务可能创建的持久/runtime 链接及 mask，再恢复旧 unit 和精确启用状态。
        if ! systemctl disable "${SERVICE_NAME}.service" >/dev/null 2>&1; then
            rollback_failed=true
        fi
        if ! systemctl disable --runtime "${SERVICE_NAME}.service" >/dev/null 2>&1; then
            rollback_failed=true
        fi
        if ! systemctl unmask "${SERVICE_NAME}.service" >/dev/null 2>&1; then
            rollback_failed=true
        fi
    fi
    if systemctl cat "${WIREGUARD_SERVICE_NAME}.service" >/dev/null 2>&1; then
        if ! stop_wireguard_service_for_transaction >/dev/null 2>&1; then
            rollback_failed=true
        fi
        if ! systemctl disable "${WIREGUARD_SERVICE_NAME}.service" >/dev/null 2>&1; then
            rollback_failed=true
        fi
        if ! systemctl disable --runtime "${WIREGUARD_SERVICE_NAME}.service" >/dev/null 2>&1; then
            rollback_failed=true
        fi
        if ! systemctl unmask "${WIREGUARD_SERVICE_NAME}.service" >/dev/null 2>&1; then
            rollback_failed=true
        fi
    fi
    for tracked_path in "${UPDATE_TRACKED_PATHS[@]}"; do
        backup_path="$UPDATE_BACKUP_DIR$tracked_path"
        if [ -e "$backup_path.arcway-missing" ]; then
            if ! atomic_remove_file "$tracked_path"; then
                rollback_failed=true
            fi
        elif [ -e "$backup_path" ] || [ -L "$backup_path" ]; then
            if ! atomic_copy_file "$backup_path" "$tracked_path"; then
                rollback_failed=true
            fi
        fi
    done

    managed_dir_index=0
    while [ "$managed_dir_index" -lt "${#UPDATE_MANAGED_DIRS[@]}" ]; do
        managed_dir=${UPDATE_MANAGED_DIRS[$managed_dir_index]}
        managed_dir_state=${UPDATE_MANAGED_DIR_STATES[$managed_dir_index]}
        managed_dir_mode=${UPDATE_MANAGED_DIR_MODES[$managed_dir_index]}
        if [ "$managed_dir_state" = "missing" ]; then
            if ! rm -rf "$managed_dir"; then
                rollback_failed=true
            fi
        elif [ "$managed_dir_state" = "directory" ]; then
            if [ ! -d "$managed_dir" ] || ! chmod "$managed_dir_mode" "$managed_dir"; then
                rollback_failed=true
            fi
        fi
        managed_dir_index=$((managed_dir_index + 1))
    done
    if [ "$OLD_GUARD_PARENT_PRESENT" = false ] && [ -n "$GUARD_PARENT_DIR" ]; then
        rmdir "$GUARD_PARENT_DIR" >/dev/null 2>&1 || true
    fi
    if ! systemctl daemon-reload >/dev/null 2>&1; then
        rollback_failed=true
    fi
    if [ "$OLD_WIREGUARD_SERVICE_PRESENT" = true ]; then
        case "$OLD_WIREGUARD_SERVICE_ENABLE_STATE" in
            enabled)
                if ! systemctl enable "${WIREGUARD_SERVICE_NAME}.service" >/dev/null 2>&1; then
                    rollback_failed=true
                fi
                ;;
            enabled-runtime)
                if ! systemctl enable --runtime "${WIREGUARD_SERVICE_NAME}.service" >/dev/null 2>&1; then
                    rollback_failed=true
                fi
                ;;
            disabled|static)
                ;;
            *)
                rollback_failed=true
                ;;
        esac
        restored_wireguard_enable_state=$(systemctl is-enabled "${WIREGUARD_SERVICE_NAME}.service" 2>/dev/null || true)
        if [ "$restored_wireguard_enable_state" != "$OLD_WIREGUARD_SERVICE_ENABLE_STATE" ]; then
            rollback_failed=true
        fi
        if [ "$OLD_WIREGUARD_SERVICE_ACTIVE" = true ]; then
            if ! systemctl start "${WIREGUARD_SERVICE_NAME}.service" >/dev/null 2>&1 ||
                ! systemctl is-active --quiet "${WIREGUARD_SERVICE_NAME}.service" >/dev/null 2>&1; then
                rollback_failed=true
            fi
        elif systemctl is-active --quiet "${WIREGUARD_SERVICE_NAME}.service" >/dev/null 2>&1; then
            rollback_failed=true
        fi
    fi
    if [ "$OLD_SERVICE_PRESENT" = true ]; then
        case "$OLD_SERVICE_ENABLE_STATE" in
            enabled)
                if ! systemctl enable "${SERVICE_NAME}.service" >/dev/null 2>&1; then
                    rollback_failed=true
                fi
                ;;
            enabled-runtime)
                if ! systemctl enable --runtime "${SERVICE_NAME}.service" >/dev/null 2>&1; then
                    rollback_failed=true
                fi
                ;;
            disabled|static)
                ;;
            *)
                rollback_failed=true
                ;;
        esac
        restored_enable_state=$(systemctl is-enabled "${SERVICE_NAME}.service" 2>/dev/null || true)
        if [ "$restored_enable_state" != "$OLD_SERVICE_ENABLE_STATE" ]; then
            rollback_failed=true
        fi
        if [ "$OLD_SERVICE_ACTIVE" = true ]; then
            if ! systemctl start "${SERVICE_NAME}.service" >/dev/null 2>&1 ||
                ! systemctl is-active --quiet "${SERVICE_NAME}.service" >/dev/null 2>&1; then
                rollback_failed=true
            fi
        elif systemctl is-active --quiet "${SERVICE_NAME}.service" >/dev/null 2>&1; then
            rollback_failed=true
        fi
    fi
    UPDATE_TRANSACTION_ACTIVE=false
    if [ "$rollback_failed" = true ]; then
        echo_error "自动恢复未完全成功，请立即检查文件和服务状态"
        return 1
    fi
    echo_error "已恢复原状态；请查看日志: journalctl -u $SERVICE_NAME -n 50"
    return 0
}

commit_update_transaction() {
    UPDATE_TRANSACTION_ACTIVE=false
}

verify_and_commit_systemd_unit() {
    staged_unit=$1
    if ! command -v systemd-analyze >/dev/null 2>&1; then
        echo_error "系统缺少 systemd-analyze，拒绝替换服务 unit"
        return 1
    fi
    if ! systemd-analyze verify "$staged_unit"; then
        echo_error "systemd unit 校验失败，拒绝替换当前 unit"
        return 1
    fi
    chmod 0644 "$staged_unit" || return 1
    mv -fT -- "$staged_unit" "$SERVICE_FILE"
}

# 创建 systemd 服务
create_systemd_service() {
    echo_info "创建 systemd 服务..."

    if [ "${ARCWAY_PANEL_IPS+x}" != "x" ] && [ -z "$PANEL_SOURCE_IPS" ] && [ -f "$SERVICE_FILE" ]; then
        PANEL_SOURCE_IPS=$(sed -n 's/^Environment="ARCWAY_PANEL_IPS=\(.*\)"$/\1/p' "$SERVICE_FILE" | head -n 1)
    fi

    # 覆盖安装时沿用当前端口；显式 PORT 始终优先。
    CURRENT_SERVICE_PORT=""
    if [ -f "$SERVICE_FILE" ]; then
        CURRENT_SERVICE_PORT=$(sed -n 's/^Environment="PORT=\([0-9]*\)"$/\1/p' "$SERVICE_FILE" | head -n 1)
    fi
    DEFAULT_PORT=${CURRENT_SERVICE_PORT:-12889}

    # 询问端口号（支持非交互式环境）
    echo ""
    if [ -n "${PORT:-}" ]; then
        PORT_INPUT=$PORT
        echo_info "使用环境变量指定的端口: $PORT_INPUT"
    elif [ -t 0 ]; then
        # 交互式环境，可以读取用户输入
        read -r -p "请输入端口号（默认 $DEFAULT_PORT，直接回车使用默认值）: " PORT_INPUT
        if [ -z "$PORT_INPUT" ]; then
            PORT_INPUT=$DEFAULT_PORT
        fi
    else
        # 非交互式环境（如管道），使用默认值
        PORT_INPUT=$DEFAULT_PORT
        echo_info "使用端口: $PORT_INPUT"
    fi

    case "$PORT_INPUT" in
        ''|*[!0-9]*)
            echo_error "端口必须是 1 到 65535 之间的整数"
            return 1
            ;;
    esac
    if [ "$PORT_INPUT" -lt 1 ] || [ "$PORT_INPUT" -gt 65535 ]; then
        echo_error "端口必须是 1 到 65535 之间的整数"
        return 1
    fi

    mkdir -p "$(dirname "$SERVICE_FILE")"
    new_atomic_stage "$SERVICE_FILE" service
    staged_unit=$ATOMIC_STAGE_PATH
    cat > "$staged_unit" <<EOF
[Unit]
Description=RelayDock shared-node control plane
After=network.target
Wants=network-online.target

[Service]
Type=simple
User=root
UMask=0077
WorkingDirectory=$DATA_DIR
ExecStart=$INSTALL_DIR/$SERVICE_NAME
Restart=always
RestartSec=5
StandardOutput=journal
StandardError=journal
SyslogIdentifier=$SERVICE_NAME

# 环境变量
Environment="PORT=$PORT_INPUT"
Environment="DATABASE_PATH=${DATABASE_PATH:-$DATA_DIR/data/relaydock.db}"
Environment="LOG_LEVEL=info"
Environment="RELAYDOCK_SYSTEMD_UNIT=$SERVICE_NAME"
Environment="RELAYDOCK_GUARD_ASSET_DIR=$GUARD_ASSET_DIR"
Environment="RELAYDOCK_PANEL_IPS=$PANEL_SOURCE_IPS"

# 安全选项 (面板需要写 nginx/xray/systemd 路径，不启用 ProtectSystem)
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectKernelTunables=true
ProtectControlGroups=true
RestrictSUIDSGID=true
LockPersonality=true

[Install]
WantedBy=multi-user.target
EOF

    if ! verify_and_commit_systemd_unit "$staged_unit"; then
        return 1
    fi
    if ! systemctl daemon-reload; then
        echo_error "systemd daemon-reload 失败"
        return 1
    fi
    echo_info "systemd 服务已创建（端口: $PORT_INPUT）"
}

update_systemd_service_settings() {
    port_value=$1
    if ! valid_port_value "$port_value"; then
        echo_error "端口必须是 1 到 65535 之间的整数: $port_value"
        return 1
    fi
    validate_panel_source_ips || return 1
    if [ ! -f "$SERVICE_FILE" ]; then
        echo_error "现有 systemd unit 不存在: $SERVICE_FILE"
        return 1
    fi

    new_atomic_stage "$SERVICE_FILE" service
    staged_unit=$ATOMIC_STAGE_PATH
    cp -a -- "$SERVICE_FILE" "$staged_unit" || return 1
    sed -i "s/Environment=\"PORT=[0-9]*\"/Environment=\"PORT=$port_value\"/" "$staged_unit" || return 1

    panel_ips_env_exists=false
    if grep -q '^Environment="ARCWAY_PANEL_IPS=' "$staged_unit"; then
        panel_ips_env_exists=true
    fi
    if [ "${ARCWAY_PANEL_IPS+x}" = "x" ] || [ "$panel_ips_env_exists" = false ]; then
        escaped_panel_source_ips=$(printf '%s' "$PANEL_SOURCE_IPS" | sed 's/[&|\\]/\\&/g')
        if [ "$panel_ips_env_exists" = true ]; then
            sed -i "s|^Environment=\"ARCWAY_PANEL_IPS=.*\"$|Environment=\"ARCWAY_PANEL_IPS=$escaped_panel_source_ips\"|" "$staged_unit"
        elif grep -q '^Environment="ARCWAY_GUARD_ASSET_DIR=' "$staged_unit"; then
            sed -i "/^Environment=\"ARCWAY_GUARD_ASSET_DIR=/a Environment=\"ARCWAY_PANEL_IPS=$escaped_panel_source_ips\"" "$staged_unit"
        else
            sed -i "/^\[Install\]/i Environment=\"ARCWAY_PANEL_IPS=$escaped_panel_source_ips\"" "$staged_unit"
        fi
    fi

    # Agent and speedtester binaries are fetched directly from GitHub by their
    # own installers. Drop obsolete panel-local unit settings, but do not
    # touch a legacy asset directory or operator-managed EnvironmentFile.
    sed -i '/^Environment="ARCWAY_AGENT_ASSET_DIR=/d' "$staged_unit"
    sed -i '/^Environment="ARCWAY_SPEEDTESTER_ASSET_DIR=/d' "$staged_unit"

    if ! verify_and_commit_systemd_unit "$staged_unit"; then
        return 1
    fi
    if ! systemctl daemon-reload; then
        echo_error "systemd daemon-reload 失败"
        return 1
    fi
}

# 启动服务
start_wireguard_probe_service() {
    echo_info "启动 WireGuard 延迟探测出口服务..."
    if ! systemctl enable "${WIREGUARD_SERVICE_NAME}.service"; then
        echo_error "设置 WireGuard 探测出口服务开机启动失败"
        return 1
    fi
    if ! systemctl start "${WIREGUARD_SERVICE_NAME}.service"; then
        echo_error "启动 WireGuard 探测出口服务失败"
        return 1
    fi
    if ! systemctl is-active --quiet "${WIREGUARD_SERVICE_NAME}.service"; then
        echo_error "WireGuard 探测出口服务未进入活动状态"
        return 1
    fi
}

start_service() {
    start_wireguard_probe_service
    echo_info "启动 RelayDock 服务..."
    if ! systemctl enable "${SERVICE_NAME}.service"; then
        echo_error "设置服务开机启动失败"
        return 1
    fi
    if ! systemctl start "${SERVICE_NAME}.service"; then
        echo_error "启动服务命令执行失败"
        return 1
    fi
    sleep 2

    if systemctl is-active --quiet "${SERVICE_NAME}.service"; then
        echo_info "服务启动成功！"
        return 0
    else
        echo_error "服务启动失败"
        return 1
    fi
}

get_configured_port() {
    local port=""
    if [ -f "$SERVICE_FILE" ]; then
        port=$(grep "Environment=\"PORT=" "$SERVICE_FILE" 2>/dev/null | sed 's/.*PORT=\([0-9]*\).*/\1/')
    fi
    if [ -z "$port" ] && [ -f "$CONFIG_DIR/config.yaml" ]; then
        port=$(grep "^port:" "$CONFIG_DIR/config.yaml" 2>/dev/null | awk '{print $2}' | tr -d '"'\'' ')
    fi
    if [ -z "$port" ] && [ -f "/opt/relaydock/config.yaml" ]; then
        port=$(grep "^port:" "/opt/relaydock/config.yaml" 2>/dev/null | awk '{print $2}' | tr -d '"'\'' ')
    fi
    echo "${port:-12889}"
}

get_public_ip() {
    if [ -n "${MOCK_STATE_DIR:-}" ]; then
        echo "127.0.0.1"
        return 0
    fi
    local ip=""
    ip=$(curl --proto '=https' --tlsv1.2 -4 -fsS --connect-timeout 2 --max-time 5 https://api.ipify.org 2>/dev/null || true)
    [ -z "$ip" ] && ip=$(curl --proto '=https' --tlsv1.2 -4 -fsS --connect-timeout 2 --max-time 5 https://ifconfig.me 2>/dev/null || true)
    [ -z "$ip" ] && ip=$(curl --proto '=https' --tlsv1.2 -4 -fsS --connect-timeout 2 --max-time 5 https://icanhazip.com 2>/dev/null || true)
    [ -z "$ip" ] && ip=$(curl --proto '=https' --tlsv1.2 -4 -fsS --connect-timeout 2 --max-time 5 https://ip.sb 2>/dev/null || true)
    if [ -z "$ip" ]; then
        ip=$(hostname -I 2>/dev/null | awk '{print $1}')
    fi
    echo "${ip:-127.0.0.1}"
}

get_local_ip() {
    hostname -I 2>/dev/null | awk '{print $1}'
}

check_port_in_use() {
    local port="$1"
    local pid=""
    if command -v ss >/dev/null 2>&1; then
        pid=$(ss -tlpn "sport = :$port" 2>/dev/null | grep -o 'pid=[0-9]*' | head -n 1 | cut -d= -f2 || true)
    elif command -v netstat >/dev/null 2>&1; then
        pid=$(netstat -tlpn 2>/dev/null | grep ":$port " | awk '{print $7}' | cut -d/ -f1 | head -n 1 || true)
    elif command -v lsof >/dev/null 2>&1; then
        pid=$(lsof -i ":$port" -sTCP:LISTEN -t 2>/dev/null | head -n 1 || true)
    fi
    echo "$pid"
}

configure_firewall() {
    [ -n "${MOCK_STATE_DIR:-}" ] && return 0
    local port="$1"
    [ -n "$port" ] || return 0
    echo_info "检查并配置防火墙端口: $port/tcp..."

    # 检查 ufw
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qw "active"; then
        echo_info "检测到 UFW 防火墙正在运行，正在放行端口 $port..."
        ufw allow "${port}/tcp" >/dev/null 2>&1 || true
        echo_info "UFW 防火墙端口 $port 放行完成"
    fi

    # 检查 firewalld
    if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
        echo_info "检测到 Firewalld 正在运行，正在放行端口 $port..."
        firewall-cmd --zone=public --add-port="${port}/tcp" --permanent >/dev/null 2>&1 || true
        firewall-cmd --reload >/dev/null 2>&1 || true
        echo_info "Firewalld 端口 $port 放行完成"
    fi

    # 检查 iptables
    if command -v iptables >/dev/null 2>&1; then
        if ! iptables -C INPUT -p tcp --dport "$port" -j ACCEPT >/dev/null 2>&1; then
            iptables -I INPUT -p tcp --dport "$port" -j ACCEPT >/dev/null 2>&1 || true
        fi
    fi
}

# 审计低危：卸载/改端口时清理 configure_firewall 曾经放行的旧端口，
# 避免服务已移除但防火墙仍长期放行。只删本脚本添加的精确规则。
remove_firewall_port() {
    [ -n "${MOCK_STATE_DIR:-}" ] && return 0
    local port="$1"
    case "$port" in ''|*[!0-9]*) return 0 ;; esac
    echo_info "清理防火墙旧端口放行: $port/tcp..."
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qw "active"; then
        ufw --force delete allow "${port}/tcp" >/dev/null 2>&1 || true
    fi
    if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld 2>/dev/null; then
        firewall-cmd --zone=public --remove-port="${port}/tcp" --permanent >/dev/null 2>&1 || true
        firewall-cmd --reload >/dev/null 2>&1 || true
    fi
    if command -v iptables >/dev/null 2>&1; then
        while iptables -C INPUT -p tcp --dport "$port" -j ACCEPT >/dev/null 2>&1; do
            iptables -D INPUT -p tcp --dport "$port" -j ACCEPT >/dev/null 2>&1 || break
        done
    fi
}

install_cli_shortcut() {
    [ -n "${MOCK_STATE_DIR:-}" ] && return 0
    local bin_link="/usr/local/bin/relaydock"
    local alt_link="/usr/local/bin/arcway"

    echo_info "配置终端快捷管理命令..."
    mkdir -p "/usr/local/bin" 2>/dev/null || true

    if [ -f "$0" ] && head -n 5 "$0" 2>/dev/null | grep -q "RelayDock"; then
        cp -f "$0" "$bin_link" 2>/dev/null || true
        chmod +x "$bin_link" 2>/dev/null || true
        ln -sf "$bin_link" "$alt_link" 2>/dev/null || true
    fi

    if [ -x "$bin_link" ]; then
        echo_info "✓ 快捷命令已就绪！在终端输入 ${BOLD}relaydock${NC} 即可随时打开管理菜单"
    fi
}

# 首次安装生成一次性初始化令牌 (审计 H3)：面板在创建首位管理员前
# 可被公网访问，初始化接口要求该令牌，创建成功后后端自动删除。
# 已有数据库 (覆盖安装/更新) 不生成，避免锁死存量用户。
ensure_setup_token() {
    if [ -f "$DATA_DIR/relaydock.db" ] || [ -f "$DATA_DIR/arcway.db" ]; then
        return 0
    fi
    if [ -s "$DATA_DIR/setup-token" ]; then
        return 0
    fi
    local token=""
    if [ -r /dev/urandom ]; then
        token=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
    fi
    if [ -z "$token" ]; then
        echo_warn "无法生成初始化令牌，首次初始化将不校验令牌"
        return 0
    fi
    ( umask 077 && printf '%s\n' "$token" > "$DATA_DIR/setup-token" )
    chmod 600 "$DATA_DIR/setup-token" 2>/dev/null || true
}

# 显示状态
show_status() {
    local configured_port
    configured_port=$(get_configured_port)
    local public_ip
    public_ip=$(get_public_ip)
    local local_ip
    local_ip=$(get_local_ip)

    echo ""
    echo -e "${GREEN}================================================================${NC}"
    echo -e "              ${BOLD}🎉 RelayDock 控制面板安装完成！${NC}"
    echo -e "${GREEN}================================================================${NC}"
    echo ""
    echo -e "  🌐 ${BOLD}公网访问地址:${NC} ${UNDERLINE}http://${public_ip}:${configured_port}${NC}"
    if [ -n "$local_ip" ] && [ "$local_ip" != "$public_ip" ]; then
        echo -e "  🏠 ${BOLD}内网访问地址:${NC} ${UNDERLINE}http://${local_ip}:${configured_port}${NC}"
    fi
    echo -e "  📦 ${BOLD}程序文件位置:${NC} $INSTALL_DIR/$SERVICE_NAME"
    echo -e "  💾 ${BOLD}数据存储目录:${NC} $DATA_DIR"
    echo -e "  ⚡ ${BOLD}管理快捷命令:${NC} 在终端输入 ${CYAN}${BOLD}relaydock${NC} 随时打开管理菜单"
    echo ""
    echo -e "----------------------------------------------------------------"
    echo -e "  🔔 ${YELLOW}${BOLD}云服务器安全组/防火墙提示:${NC}"
    echo -e "     本机系统防火墙 (UFW / Firewalld / iptables) 已自动放行端口 ${BOLD}${configured_port}${NC}。"
    echo -e "     若您使用的是 ${BOLD}阿里云、腾讯云、华为云、甲骨文、AWS、GCP${NC} 等云服务器，"
    echo -e "     请务必登录云服务商控制台，在【安全组 / 网络入方向规则】中放行 TCP 端口 ${BOLD}${configured_port}${NC}！"
    echo -e "----------------------------------------------------------------"
    echo ""
    if [ -s "$DATA_DIR/setup-token" ]; then
        echo -e "  🔑 ${BOLD}初始化令牌:${NC} $(cat "$DATA_DIR/setup-token")"
        echo -e "     首次创建管理员时需要填写该令牌，创建成功后自动失效。"
    fi
    echo -e "  💡 首次访问请打开浏览器访问上方地址完成管理员初始化设置。"
    echo ""
}

# 更新服务
update_service() {
    echo_info "开始更新 RelayDock..."
    echo ""

    # 检查服务是否已安装
    if [ ! -f "$INSTALL_DIR/$SERVICE_NAME" ]; then
        echo_error "未检测到已安装的服务，请先使用安装模式"
        exit 1
    fi

    # 显示当前版本
    if [ -f "$DATA_DIR/.version" ]; then
        CURRENT_VERSION=$(cat "$DATA_DIR/.version")
        echo_info "当前版本: $CURRENT_VERSION"
    fi
    echo_info "目标版本: $VERSION"
    echo ""
    if [ -n "${CURRENT_VERSION:-}" ] && [ "${ARCWAY_ALLOW_DOWNGRADE:-}" != "true" ]; then
        local newest
        newest=$(printf '%s\n%s\n' "${CURRENT_VERSION#v}" "${VERSION#v}" | sort -V | tail -n 1)
        if [ "$newest" = "${CURRENT_VERSION#v}" ] && [ "${CURRENT_VERSION#v}" != "${VERSION#v}" ]; then
            echo_error "目标版本 $VERSION 低于当前版本 $CURRENT_VERSION，拒绝降级（如确需降级，设置 ARCWAY_ALLOW_DOWNGRADE=true）"
            return 1
        fi
    fi

    # 下载和校验必须先完成，网络失败时保持当前服务运行。
    download_binary
    resolve_wireguard_local_ipv4
    begin_update_transaction

    if ! stop_service_for_transaction; then
        return 1
    fi
    if ! stop_wireguard_service_for_transaction; then
        return 1
    fi
    snapshot_database_after_stop

    # 备份当前二进制文件
    if [ -f "$INSTALL_DIR/$SERVICE_NAME" ]; then
        echo_info "备份当前版本..."
        atomic_copy_file "$INSTALL_DIR/$SERVICE_NAME" "$INSTALL_DIR/${SERVICE_NAME}.bak"
    fi

    # 安装已校验的新版本
    install_binary

    # 保存版本信息
    atomic_write_version "$DATA_DIR/.version"

    # 询问是否修改端口（支持非交互式环境）
    CURRENT_PORT=$(grep "Environment=\"PORT=" "$SERVICE_FILE" 2>/dev/null | sed 's/.*PORT=\([0-9]*\).*/\1/')
    CURRENT_PORT=${CURRENT_PORT:-12889}
    echo ""
    if [ -t 0 ]; then
        # 交互式环境
        read -r -p "请输入端口号（默认 $CURRENT_PORT，直接回车使用默认值）: " PORT_INPUT
        if [ -z "$PORT_INPUT" ]; then
            PORT_INPUT=$CURRENT_PORT
        fi
    else
        # 非交互式环境，保持当前端口或使用环境变量
        PORT_INPUT=${PORT:-$CURRENT_PORT}
        echo_info "使用端口: $PORT_INPUT"
    fi

    # 在同目录暂存并校验 unit 后原子替换。
    update_systemd_service_settings "$PORT_INPUT"
    install_wireguard_probe_assets

    if ! start_service; then
        return 1
    fi
    commit_update_transaction
    
    configure_firewall "$PORT_INPUT"
    install_cli_shortcut

    echo ""
    echo "======================================"
    echo_info "更新完成！"
    echo "======================================"
    echo ""
    echo "📦 版本: $VERSION"
    echo "🌐 访问地址: http://$(hostname -I | awk '{print $1}'):$PORT_INPUT"
    echo ""
    echo "上一版本二进制备份: $INSTALL_DIR/${SERVICE_NAME}.bak"
    echo ""
}

# 卸载服务
uninstall_service() {
    echo_info "开始卸载 RelayDock..."
    echo ""

    # 检查服务是否已安装
    if [ ! -f "$INSTALL_DIR/$SERVICE_NAME" ]; then
        echo_error "未检测到已安装的服务"
        exit 1
    fi

    # 显示当前版本
    if [ -f "$DATA_DIR/.version" ]; then
        CURRENT_VERSION=$(cat "$DATA_DIR/.version")
        echo_info "当前版本: $CURRENT_VERSION"
        echo ""
    fi

    # 停止并禁用服务
    echo_info "停止并禁用服务..."
    if systemctl cat "${WIREGUARD_SERVICE_NAME}.service" >/dev/null 2>&1; then
        if ! systemctl stop "${WIREGUARD_SERVICE_NAME}.service"; then
            echo_error "WireGuard 探测出口规则清理失败，已保留服务文件以便重试"
            return 1
        fi
        if ! systemctl disable "${WIREGUARD_SERVICE_NAME}.service"; then
            echo_error "WireGuard 探测出口服务禁用失败，已保留服务文件以便重试"
            return 1
        fi
    fi
    local uninstall_port
    uninstall_port=$(get_configured_port)
    systemctl stop ${SERVICE_NAME}.service || true
    systemctl disable ${SERVICE_NAME}.service || true
    remove_firewall_port "$uninstall_port"
    echo_info "✓ 服务已停止"
    echo ""

    # 询问是否保留配置和数据
    KEEP_DATA=${ARCWAY_KEEP_DATA:-true}
    if [ -t 0 ]; then
        # 交互式环境
        echo "是否保留配置和数据？"
        echo "  1) 完全删除（删除所有文件和数据）"
        echo "  2) 保留数据（保留 $DATA_DIR 和 $CONFIG_DIR 目录）"
        read -r -p "请选择 (1/2，默认 2): " CHOICE

        if [ "$CHOICE" = "1" ]; then
            KEEP_DATA=false
        else
            KEEP_DATA=true
        fi
    else
        # 非交互式环境默认保留数据；仅显式 ARCWAY_KEEP_DATA=false 时删除。
        if [ "$KEEP_DATA" = "true" ]; then
            echo_info "保留数据模式"
        else
            echo_warn "ARCWAY_KEEP_DATA=false：将删除全部配置和数据"
            echo_info "完全删除模式"
        fi
    fi
    echo ""

    # 删除 systemd 服务文件
    echo_info "删除 systemd 服务..."
    rm -f "$SERVICE_FILE" "$WIREGUARD_SERVICE_FILE" "$WIREGUARD_DROPIN_FILE"
    rmdir "$WIREGUARD_DROPIN_DIR" >/dev/null 2>&1 || true
    systemctl daemon-reload
    echo_info "✓ systemd 服务已删除"
    echo ""

    # 删除二进制文件
    echo_info "删除程序文件..."
    rm -f "$INSTALL_DIR/$SERVICE_NAME" "$INSTALL_DIR/${SERVICE_NAME}.bak" "$WIREGUARD_EGRESS_SCRIPT"
    rm -f "$INSTALL_DIR"/.arcway.arcway-stage.*
    rm -f /usr/local/bin/relaydock /usr/local/bin/arcway 2>/dev/null || true
    rm -rf "$GUARD_ASSET_DIR"
    echo_info "✓ 程序文件已删除"
    echo ""

    # 根据选择删除或保留数据
    if [ "$KEEP_DATA" = "false" ]; then
        echo_info "删除数据和配置..."
        rm -rf "$DATA_DIR" "$CONFIG_DIR"
        echo_info "✓ 数据和配置已删除"
        echo ""
        echo "======================================"
        echo_info "卸载完成！所有文件已删除"
        echo "======================================"
    else
        echo_info "保留数据目录: $DATA_DIR"
        echo_info "保留配置目录: $CONFIG_DIR"
        echo ""
        echo "======================================"
        echo_info "卸载完成！配置和数据已保留"
        echo "======================================"
        echo ""
        echo "如需重新安装:"
        echo "  请查看 https://github.com/${GITHUB_REPO}#快速安装"
    fi
    echo ""
}

# 覆盖安装（全量重装，保留数据）
reinstall_service() {
    echo_info "开始覆盖安装 RelayDock..."
    echo ""

    # 下载和校验必须先完成，网络失败时保持当前服务运行。
    download_binary
    resolve_wireguard_local_ipv4
    begin_update_transaction

    if ! stop_service_for_transaction; then
        return 1
    fi
    if ! stop_wireguard_service_for_transaction; then
        return 1
    fi
    snapshot_database_after_stop

    # 备份当前二进制文件
    if [ -f "$INSTALL_DIR/$SERVICE_NAME" ]; then
        echo_info "备份当前版本..."
        atomic_copy_file "$INSTALL_DIR/$SERVICE_NAME" "$INSTALL_DIR/${SERVICE_NAME}.bak"
    fi

    # 全量覆盖：安装、重建目录和服务
    install_binary
    create_directories
    create_systemd_service
    install_wireguard_probe_assets

    # 保存版本信息
    atomic_write_version "$DATA_DIR/.version"

    if ! start_service; then
        return 1
    fi
    commit_update_transaction

    local port
    port=$(get_configured_port)
    configure_firewall "$port"
    install_cli_shortcut

    show_status
    echo_info "覆盖安装完成！数据已保留。"
    echo ""
    echo "上一版本二进制备份: $INSTALL_DIR/${SERVICE_NAME}.bak"
    echo ""
}

# 全新安装流程
run_install_flow() {
    echo_info "开始安装 RelayDock..."
    echo ""

    check_architecture
    install_dependencies
    get_latest_version
    download_binary
    resolve_wireguard_local_ipv4
    begin_update_transaction
    if ! stop_service_for_transaction; then
        return 1
    fi
    if ! stop_wireguard_service_for_transaction; then
        return 1
    fi
    snapshot_database_after_stop
    install_binary
    create_directories
    ensure_setup_token
    create_systemd_service
    install_wireguard_probe_assets

    # 保存版本信息
    atomic_write_version "$DATA_DIR/.version"

    if ! start_service; then
        echo_error "安装过程中出现错误，请查看日志: journalctl -u $SERVICE_NAME -n 50"
        return 1
    fi
    commit_update_transaction

    local port
    port=$(get_configured_port)
    configure_firewall "$port"
    install_cli_shortcut

    show_status
}

# 服务控制辅助函数
start_service_cmd() {
    check_root
    detect_existing_installation_paths
    echo_info "正在启动 $SERVICE_NAME 服务..."
    systemctl start "$SERVICE_NAME"
    if systemctl is-active --quiet "$SERVICE_NAME"; then
        echo_info "✓ $SERVICE_NAME 服务已成功启动！"
    else
        echo_error "服务启动失败，请使用 journalctl -u $SERVICE_NAME -n 50 查看日志"
    fi
}

stop_service_cmd() {
    check_root
    detect_existing_installation_paths
    echo_info "正在停止 $SERVICE_NAME 服务..."
    systemctl stop "$SERVICE_NAME" || true
    echo_info "✓ $SERVICE_NAME 服务已停止"
}

restart_service_cmd() {
    check_root
    detect_existing_installation_paths
    echo_info "正在重启 $SERVICE_NAME 服务..."
    systemctl restart "$SERVICE_NAME"
    if systemctl is-active --quiet "$SERVICE_NAME"; then
        echo_info "✓ $SERVICE_NAME 服务重启成功！"
    else
        echo_error "服务重启失败，请使用 journalctl -u $SERVICE_NAME -n 50 查看日志"
    fi
}

view_logs_cmd() {
    detect_existing_installation_paths
    echo_info "正在查看 $SERVICE_NAME 服务实时日志 (按 Ctrl+C 退出)..."
    journalctl -u "$SERVICE_NAME" -n 50 -f
}

show_status_cmd() {
    detect_existing_installation_paths
    show_banner
    echo ""
    echo -e "${BOLD}--- systemctl status $SERVICE_NAME ---${NC}"
    systemctl status "$SERVICE_NAME" --no-pager || true
    echo ""
}

# 端口修改功能
change_port() {
    local new_port="${1:-}"
    check_root
    detect_existing_installation_paths
    
    local cur_port
    cur_port=$(get_configured_port)
    echo_info "当前面板监听端口: $cur_port"

    if [ -z "$new_port" ]; then
        if [ ! -t 0 ]; then { exec </dev/tty; } 2>/dev/null || true; fi
        read -r -p "请输入新的监听端口 (1-65535): " new_port || true
        if [ -z "$new_port" ]; then
            echo_error "未输入有效端口"
            return 1
        fi
    fi

    case "$new_port" in
        ''|*[!0-9]*)
            echo_error "无效端口: $new_port（必须是 1 到 65535 之间的整数）"
            return 1
            ;;
    esac
    if [ "$new_port" -lt 1 ] || [ "$new_port" -gt 65535 ]; then
        echo_error "端口超出范围: $new_port（有效范围: 1-65535）"
        return 1
    fi

    if [ "$new_port" -eq "$cur_port" ]; then
        echo_warn "输入的端口与当前端口相同，无需修改"
        return 0
    fi

    local occ_pid
    occ_pid=$(check_port_in_use "$new_port")
    if [ -n "$occ_pid" ]; then
        echo_error "端口 $new_port 已被进程占用 (PID: $occ_pid)，请选择其他端口"
        return 1
    fi

    echo_info "正在将面板端口从 $cur_port 修改为 $new_port..."
    acquire_install_lock

    if [ -f "$SERVICE_FILE" ]; then
        if grep -q 'Environment="PORT=' "$SERVICE_FILE"; then
            sed -i "s/Environment=\"PORT=[0-9]*\"/Environment=\"PORT=$new_port\"/" "$SERVICE_FILE"
        else
            sed -i "/\[Service\]/a Environment=\"PORT=$new_port\"" "$SERVICE_FILE"
        fi
    fi

    for cfg in "$CONFIG_DIR/config.yaml" "/opt/relaydock/config.yaml"; do
        if [ -f "$cfg" ]; then
            sed -i "s/^port: .*/port: \"$new_port\"/" "$cfg" || true
        fi
    done

    systemctl daemon-reload
    if systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then
        echo_info "正在重启 $SERVICE_NAME 服务以应用新端口..."
        systemctl restart "$SERVICE_NAME" || true
    fi

    configure_firewall "$new_port"
    remove_firewall_port "$cur_port"

    local pub_ip
    pub_ip=$(get_public_ip)
    echo ""
    echo -e "${GREEN}================================================================${NC}"
    echo -e "              ${BOLD}✓ 端口修改成功！${NC}"
    echo -e "${GREEN}================================================================${NC}"
    echo -e "  新端口: ${BOLD}$new_port${NC}"
    echo -e "  新访问地址: ${UNDERLINE}http://${pub_ip}:${new_port}${NC}"
    echo -e "  请确保已在云服务商安全组放行 TCP 端口 $new_port！"
    echo -e "${GREEN}================================================================${NC}"
    echo ""
}

# 重置管理员密码
reset_admin_password() {
    check_root
    detect_existing_installation_paths
    resolve_database_path

    echo_info "正在定位数据库文件: $DATABASE_PATH"
    if [ ! -f "$DATABASE_PATH" ]; then
        for cand in /opt/relaydock/data/relaydock.db /opt/relaydock/data/arcway.db "$DATA_DIR/data/relaydock.db" "$DATA_DIR/data/arcway.db" "$DATA_DIR/relaydock.db" "$DATA_DIR/arcway.db"; do
            if [ -f "$cand" ]; then
                DATABASE_PATH="$cand"
                break
            fi
        done
    fi

    if [ ! -f "$DATABASE_PATH" ]; then
        echo_error "找不到数据库文件 ($DATABASE_PATH)，请确认 RelayDock 是否已安装"
        return 1
    fi

    if ! command -v sqlite3 >/dev/null 2>&1; then
        echo_info "正在安装 sqlite3 依赖..."
        install_dependencies
    fi

    if ! command -v sqlite3 >/dev/null 2>&1; then
        echo_error "未找到 sqlite3，请先手动安装"
        return 1
    fi

    local admins=()
    while IFS= read -r line; do
        [ -n "$line" ] && admins+=("$line")
    done < <(sqlite3 "$DATABASE_PATH" "SELECT username FROM users WHERE role='admin' AND is_active=1 ORDER BY username;" 2>/dev/null || true)

    if [ "${#admins[@]}" -eq 0 ]; then
        echo_error "数据库中未找到任何处于激活状态的管理员账号！"
        return 1
    fi

    local target_user=""
    if [ "${#admins[@]}" -eq 1 ]; then
        target_user="${admins[0]}"
        echo_info "检测到唯一管理员: ${BOLD}$target_user${NC}"
    else
        echo ""
        echo -e "${BOLD}检测到以下管理员账号:${NC}"
        for i in "${!admins[@]}"; do
            echo -e "  [$((i + 1))] ${admins[$i]}"
        done
        echo ""
        if [ ! -t 0 ]; then { exec </dev/tty; } 2>/dev/null || true; fi
        read -r -p "请选择要重置的管理员编号 [1-${#admins[@]}]: " admin_idx || true
        if [[ "$admin_idx" =~ ^[0-9]+$ ]] && [ "$admin_idx" -ge 1 ] && [ "$admin_idx" -le "${#admins[@]}" ]; then
            target_user="${admins[$((admin_idx - 1))]}"
        else
            echo_error "无效的选项"
            return 1
        fi
    fi

    if [ ! -t 0 ]; then { exec </dev/tty; } 2>/dev/null || true; fi
    local pass1=""
    local pass2=""
    echo ""
    read -r -s -p "请输入 $target_user 的新密码: " pass1 || true
    echo ""
    if [ ${#pass1} -lt 12 ]; then
        echo_error "密码长度至少需要 12 个字符！"
        return 1
    fi
    read -r -s -p "请再次输入新密码确认: " pass2 || true
    echo ""
    if [ "$pass1" != "$pass2" ]; then
        echo_error "两次输入的密码不一致！"
        return 1
    fi

    echo_info "正在生成密码哈希..."
    local pass_hash=""
    if command -v htpasswd >/dev/null 2>&1; then
        pass_hash=$(printf '%s' "$pass1" | htpasswd -niB dummy | cut -d: -f2)
    elif command -v python3 >/dev/null 2>&1 && python3 -c 'import bcrypt' 2>/dev/null; then
        pass_hash=$(RELAYDOCK_RESET_PASSWORD="$pass1" python3 -c "import bcrypt, os; print(bcrypt.hashpw(os.environ['RELAYDOCK_RESET_PASSWORD'].encode(), bcrypt.gensalt(10)).decode('ascii'))")
    fi

    if [ -z "$pass_hash" ]; then
        case "$PKG_MGR" in
            apt) apt-get update -qq >/dev/null 2>&1 || true; apt-get install -y apache2-utils >/dev/null 2>&1 || true ;;
            dnf|yum) $PKG_MGR install -y httpd-tools >/dev/null 2>&1 || true ;;
            apk) apk add --no-cache apache2-utils >/dev/null 2>&1 || true ;;
            pacman) pacman -Sy --noconfirm apache >/dev/null 2>&1 || true ;;
        esac
        if command -v htpasswd >/dev/null 2>&1; then
            pass_hash=$(printf '%s' "$pass1" | htpasswd -niB dummy | cut -d: -f2)
        fi
    fi

    if [ -z "$pass_hash" ]; then
        echo_error "无法生成 bcrypt 哈希，请安装 apache2-utils (htpasswd) 或 python3-bcrypt"
        return 1
    fi

    acquire_install_lock || return 1
    local db_backup="${DATABASE_PATH}.pre-reset-$(date +%Y%m%d%H%M%S).bak"
    if ! cp -a -- "$DATABASE_PATH" "$db_backup"; then
        echo_error "备份数据库失败，已中止重置"
        return 1
    fi
    chmod 600 "$db_backup" 2>/dev/null || true
    echo_info "已备份数据库: $db_backup"
    echo_info "正在更新数据库..."
    local escaped_hash="${pass_hash//\'/\'\'}"
    local escaped_user="${target_user//\'/\'\'}"
    local update_sql="UPDATE users SET password_hash='$escaped_hash', updated_at=CURRENT_TIMESTAMP WHERE username='$escaped_user';"
    
    if sqlite3 "$DATABASE_PATH" "$update_sql"; then
        echo_info "✓ 数据库管理员密码已更新！"
        if systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then
            echo_info "正在重启服务以生效..."
            systemctl restart "$SERVICE_NAME" || true
        fi
        echo ""
        echo -e "${GREEN}================================================================${NC}"
        echo -e "              ${BOLD}✓ 管理员密码重置成功！${NC}"
        echo -e "${GREEN}================================================================${NC}"
        echo -e "  账号: ${BOLD}$target_user${NC}"
        echo -e "  新密码: ${BOLD}(已生效)${NC}"
        echo -e "${GREEN}================================================================${NC}"
        echo ""
    else
        echo_error "更新数据库失败"
        return 1
    fi
}

# 脚本顶部 Banner 与状态展示
show_banner() {
    detect_existing_installation_paths
    clear 2>/dev/null || true
    echo -e "${CYAN}"
    cat <<'EOF'
  ██████╗ ███████╗██╗      █████╗ ██╗   ██╗██████╗  ██████╗  ██████╗██╗  ██╗
  ██╔══██╗██╔════╝██║     ██╔══██╗╚██╗ ██╔╝██╔══██╗██╔═══██╗██╔════╝██║ ██╔╝
  ██████╔╝█████╗  ██║     ███████║ ╚████╔╝ ██║  ██║██║   ██║██║     █████═╝ 
  ██╔══██╗██╔══╝  ██║     ██╔══██║  ╚██╔╝  ██║  ██║██║   ██║██║     ██╔═██╗ 
  ██║  ██║███████╗███████╗██║  ██║   ██║   ██████╔╝╚██████╔╝╚██████╗██║  ██╗
  ╚═╝  ╚═╝╚══════╝╚══════╝╚═╝  ╚═╝   ╚═╝   ╚═════╝  ╚═════╝  ╚═════╝╚═╝  ╚═╝
EOF
    echo -e "       RelayDock 控制面板一键管理脚本 (RelayDock Manager)${NC}"
    echo -e "${BLUE}================================================================${NC}"

    local os_info=""
    if [ -f /etc/os-release ]; then
        os_info=$(grep -E '^PRETTY_NAME=' /etc/os-release 2>/dev/null | cut -d= -f2 | tr -d '"')
    fi
    [ -z "$os_info" ] && os_info="$(uname -s) $(uname -r)"
    local arch_info
    arch_info=$(uname -m)

    local status_text=""
    if systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; then
        local pid
        pid=$(systemctl show -p MainPID "$SERVICE_NAME" 2>/dev/null | cut -d= -f2)
        status_text="${GREEN}● 运行中 (Active, PID: ${pid:-运行中})${NC}"
    elif [ -f "$SERVICE_FILE" ] || [ -f "$INSTALL_DIR/$SERVICE_NAME" ]; then
        status_text="${RED}○ 已停止 (Stopped)${NC}"
    else
        status_text="${YELLOW}○ 未安装 (Not Installed)${NC}"
    fi

    local cur_ver=""
    for vfile in "$DATA_DIR/.version" "/opt/relaydock/data/.version" "/opt/relaydock/.version"; do
        if [ -f "$vfile" ]; then
            cur_ver=$(cat "$vfile" | tr -d '\r\n ')
            break
        fi
    done
    if [ -z "$cur_ver" ]; then
        local exec_bin="$INSTALL_DIR/$SERVICE_NAME"
        [ -f "$exec_bin" ] || exec_bin="/opt/relaydock/bin/server"
        [ -f "$exec_bin" ] || exec_bin="/opt/relaydock/server"
        if [ -x "$exec_bin" ] && command -v timeout >/dev/null 2>&1; then
            # 只允许 --version 且限时；绝不无参数执行服务本体。
            cur_ver=$(timeout 3 "$exec_bin" --version 2>&1 | grep -oE 'v?[0-9]+\.[0-9]+\.[0-9]+' | head -n 1 || true)
        fi
    fi
    if [ -n "$cur_ver" ]; then
        [ -d "$DATA_DIR" ] && [ ! -f "$DATA_DIR/.version" ] && echo "$cur_ver" > "$DATA_DIR/.version" 2>/dev/null || true
    else
        cur_ver="已就绪"
    fi

    local current_port
    current_port=$(get_configured_port)
    local pub_ip
    pub_ip=$(get_public_ip)

    echo -e "  💻 系统环境: ${BOLD}${os_info} (${arch_info})${NC}"
    echo -e "  🚀 服务状态: ${status_text}"
    echo -e "  📌 当前版本: ${BOLD}${cur_ver}${NC}"
    echo -e "  🔌 监听端口: ${BOLD}${current_port}${NC}"
    echo -e "  🌐 访问地址: ${UNDERLINE}http://${pub_ip}:${current_port}${NC}"
    echo -e "${BLUE}================================================================${NC}"
}

INSTALL_LOCK_HELD=false
acquire_install_lock_once() {
    if [ "$INSTALL_LOCK_HELD" = true ]; then
        return 0
    fi
    acquire_install_lock || return 1
    INSTALL_LOCK_HELD=true
}

# 交互式管理菜单
interactive_menu() {
    while true; do
        show_banner
        echo -e "  ${BOLD}1.${NC} 安装控制面板 (全新安装)"
        echo -e "  ${BOLD}2.${NC} 更新控制面板 (平滑无损升级)"
        echo -e "  ${BOLD}3.${NC} 覆盖/修复控制端 (Reinstall / Repair)"
        echo -e "  ${BOLD}4.${NC} 卸载控制面板 (可选保留数据)"
        echo -e "  --------------------------------------------------------------"
        echo -e "  ${BOLD}5.${NC} 启动控制端"
        echo -e "  ${BOLD}6.${NC} 停止控制端"
        echo -e "  ${BOLD}7.${NC} 重启控制端"
        echo -e "  ${BOLD}8.${NC} 查看运行状态 (systemctl status)"
        echo -e "  ${BOLD}9.${NC} 实时查看运行日志 (journalctl -f)"
        echo -e "  --------------------------------------------------------------"
        echo -e "  ${BOLD}10.${NC} 修改面板监听端口"
        echo -e "  ${BOLD}11.${NC} 重置管理员密码 (本地救急工具)"
        echo -e "  ${BOLD}12.${NC} 配置/修复终端快捷命令 (relaydock)"
        echo -e "  --------------------------------------------------------------"
        echo -e "  ${BOLD}0.${NC} 退出脚本"
        echo -e "${BLUE}================================================================${NC}"

        local choice=""
        if ! read -r -p "请输入选项编号 [0-12]: " choice; then
            echo ""
            echo_info "检测到输入流结束，已退出 RelayDock 管理脚本。"
            exit 0
        fi
        case "$choice" in
            1)
                echo_info "进入安装流程..."
                acquire_install_lock_once || break
                detect_existing_installation_paths || break
                run_install_flow
                break
                ;;
            2)
                echo_info "进入更新流程..."
                acquire_install_lock_once || break
                detect_existing_installation_paths || break
                check_architecture
                install_dependencies
                get_latest_version
                update_service
                break
                ;;
            3)
                echo_info "进入覆盖/修复安装流程..."
                acquire_install_lock_once || break
                detect_existing_installation_paths || break
                check_architecture
                install_dependencies
                get_latest_version
                reinstall_service
                break
                ;;
            4)
                echo_info "进入卸载流程..."
                acquire_install_lock_once || break
                detect_existing_installation_paths || break
                uninstall_service
                break
                ;;
            5)
                start_service_cmd
                ;;
            6)
                stop_service_cmd
                ;;
            7)
                restart_service_cmd
                ;;
            8)
                show_status_cmd
                ;;
            9)
                view_logs_cmd
                ;;
            10)
                change_port
                ;;
            11)
                reset_admin_password
                ;;
            12)
                install_cli_shortcut
                ;;
            0|q|Q)
                echo_info "已退出 RelayDock 管理脚本。"
                exit 0
                ;;
            *)
                echo_warn "无效选项，请重新输入"
                sleep 1
                ;;
        esac
        echo ""
        read -r -p "按回车键返回主菜单..." dummy || true
    done
}

# 主函数
main() {
    case "${1:-}" in
        update|--update)
            check_root
            acquire_install_lock
            detect_existing_installation_paths "${1:-}"
            echo_info "进入更新模式..."
            check_architecture
            install_dependencies
            get_latest_version
            update_service
            ;;
        reinstall|--reinstall)
            check_root
            acquire_install_lock
            detect_existing_installation_paths "${1:-}"
            echo_info "进入覆盖安装模式..."
            check_architecture
            install_dependencies
            get_latest_version
            reinstall_service
            ;;
        uninstall|--uninstall)
            check_root
            acquire_install_lock
            detect_existing_installation_paths "${1:-}"
            echo_info "进入卸载模式..."
            uninstall_service
            ;;
        install|--install)
            check_root
            acquire_install_lock
            detect_existing_installation_paths "${1:-}"
            run_install_flow
            ;;
        start|--start)
            start_service_cmd
            ;;
        stop|--stop)
            stop_service_cmd
            ;;
        restart|--restart)
            restart_service_cmd
            ;;
        status|--status)
            show_status_cmd
            ;;
        log|logs|--log|--logs)
            view_logs_cmd
            ;;
        port|--port)
            change_port "${2:-}"
            ;;
        reset-password|--reset-password|reset_password)
            reset_admin_password
            ;;
        shortcut|--shortcut)
            check_root
            install_cli_shortcut
            ;;
        menu|--menu)
            check_root
            interactive_menu
            ;;
        *)
            if [ $# -eq 0 ]; then
                check_root
                if [ -t 0 ]; then
                    interactive_menu
                elif { exec </dev/tty; } 2>/dev/null; then
                    interactive_menu
                elif [ ! -t 0 ]; then
                    interactive_menu
                else
                    acquire_install_lock
                    detect_existing_installation_paths "${1:-}"
                    run_install_flow
                fi
            else
                echo_error "未知命令: $1"
                echo "可用命令: install | update | reinstall | uninstall | start | stop | restart | status | log | port | reset-password | shortcut | menu"
                exit 1
            fi
            ;;
    esac
}

cleanup() {
    for atomic_stage in "${ATOMIC_STAGE_PATHS[@]}"; do
        if [ -n "$atomic_stage" ]; then
            rm -f -- "$atomic_stage" || true
        fi
    done
    if [ "$PRESERVE_TMP_DIR" = true ]; then
        echo_warn "事务备份已保留: $UPDATE_BACKUP_DIR"
        return 0
    fi
    if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
        rm -rf "$TMP_DIR"
    fi
}

finish() {
    status=$?
    trap - EXIT HUP INT TERM
    if [ "$status" -ne 0 ] && [ "$UPDATE_TRANSACTION_ACTIVE" = true ]; then
        if ! rollback_update_transaction; then
            PRESERVE_TMP_DIR=true
            echo_error "回滚需要人工处理，原始退出状态: $status"
        fi
    fi
    cleanup
    exit "$status"
}

trap finish EXIT
trap 'exit 130' HUP INT TERM
main "$@"
