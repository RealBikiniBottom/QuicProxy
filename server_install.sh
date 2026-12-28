#!/bin/bash
set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

REPO="RealBikiniBottom/QuicProxy"
INSTALL_DIR="/opt/quicproxy"
CONFIG_PATH="${INSTALL_DIR}/server.json5"
BIN_PATH="${INSTALL_DIR}/quicproxy"
SERVICE_NAME="quicproxy"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
API_STATE_FILE="${INSTALL_DIR}/.core_api"
WEB_BASE="${WEB_BASE:-https://web.quicproxy.org}"
CDN_ASSET_BASE="${CDN_ASSET_BASE:-${WEB_BASE}/assets}"
WEB_VERSION_URL="${CDN_ASSET_BASE}/version.txt"
WEB_INTRO_URL="${WEB_BASE}/docs/intro"
MIRROR="${MIRROR:-auto}"
GITHUB_API="https://api.github.com/repos/${REPO}/releases/latest"

TAG_NAME=""
ARCH=""
ARCH_TARGET=""
TMPDIR=""

log_info()  { echo -e "${GREEN}[INFO]${NC}  $*"; }
log_warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
log_error() { echo -e "${RED}[ERROR]${NC} $*"; }
log_step()  { echo -e "\n${BLUE}==>${NC} ${CYAN}$*${NC}"; }

cleanup() {
  if [[ -n "${TMPDIR}" ]] && [[ -d "${TMPDIR}" ]]; then
    rm -rf "${TMPDIR}"
  fi
}
trap cleanup EXIT

check_root() {
  if [[ "$(id -u)" -ne 0 ]]; then
    log_error "请使用 root 权限运行此脚本"
    log_info "用法: sudo bash server_install.sh"
    exit 1
  fi
}

check_deps() {
  local missing=()
  for cmd in curl tar mktemp; do
    if ! command -v "$cmd" &>/dev/null; then
      missing+=("$cmd")
    fi
  done

  if [[ ${#missing[@]} -gt 0 ]]; then
    log_error "缺少依赖: ${missing[*]}"
    log_info "请先安装: apt install -y curl tar   (Debian/Ubuntu)"
    log_info "或:        yum install -y curl tar   (CentOS/RHEL)"
    exit 1
  fi
}

stop_existing_process() {
  log_step "停止已有进程..."

  local stopped=false

  if [[ -f "$SERVICE_FILE" ]]; then
    log_info "发现 systemd 服务, 正在停止..."
    systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
    systemctl disable "${SERVICE_NAME}" 2>/dev/null || true
    stopped=true
  elif systemctl list-unit-files --type=service 2>/dev/null | grep -q "^${SERVICE_NAME}\." 2>/dev/null; then
    log_info "systemd 服务已存在, 正在停止..."
    systemctl stop "${SERVICE_NAME}" 2>/dev/null || true
    systemctl disable "${SERVICE_NAME}" 2>/dev/null || true
    stopped=true
  fi

  local pids
  pids=$(pgrep -f "quicproxy" 2>/dev/null || true)
  if [[ -n "$pids" ]]; then
    log_info "发现运行中的 quicproxy 进程 (PID: $(echo $pids | tr '\n' ' ')), 正在终止..."
    for pid in $pids; do
      kill "$pid" 2>/dev/null || true
    done
    stopped=true
  fi

  if [[ "$stopped" == true ]]; then
    sleep 2

    pids=$(pgrep -f "quicproxy" 2>/dev/null || true)
    if [[ -n "$pids" ]]; then
      log_warn "进程未退出, 强制终止..."
      for pid in $pids; do
        kill -9 "$pid" 2>/dev/null || true
      done
      sleep 1
    fi
    log_info "已有进程已全部停止"
  else
    log_info "未检测到运行中的 quicproxy 进程 (首次安装)"
  fi
}

normalize_mirror() {
  case "$MIRROR" in
    auto|web|github) ;;
    cdn) MIRROR="web" ;;
    gh)  MIRROR="github" ;;
    *)
      log_error "无效的下载源: ${MIRROR}"
      log_info "支持的值: auto, web, github"
      exit 1
      ;;
  esac

  if [[ "$MIRROR" == "web" ]] && [[ -n "${VERSION:-}" ]]; then
    log_error "官网源仅提供最新版本，指定 VERSION=${VERSION} 时请使用 MIRROR=github 或 MIRROR=auto"
    exit 1
  fi
}

detect_arch() {
  log_step "检测 CPU 架构..."

  local machine
  machine=$(uname -m)

  case "$machine" in
    x86_64|amd64)
      ARCH="x64"
      ARCH_TARGET="linux-x64"
      ;;
    aarch64|arm64)
      ARCH="arm64"
      ARCH_TARGET="linux-arm64"
      ;;
    armv7l|armv6l|arm)
      ARCH="arm32"
      ARCH_TARGET="linux-arm32"
      ;;
    *)
      log_error "不支持的 CPU 架构: ${machine}"
      log_info "支持的架构: x86_64, aarch64, armv7l"
      exit 1
      ;;
  esac

  log_info "检测到架构: ${machine} → ${ARCH_TARGET}"
}

detect_version_from_web() {
  local ver
  ver=$(curl -sfL --connect-timeout 10 --max-time 15 "$WEB_VERSION_URL" 2>/dev/null | tr -d '[:space:]' || true)
  if [[ "$ver" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+ ]]; then
    echo "v${ver#v}"
    return 0
  fi

  # Fallback for releases deployed before version.txt existed.
  ver=$(curl -sfL --connect-timeout 10 --max-time 20 "$WEB_INTRO_URL" 2>/dev/null \
    | grep -oE '当前版本[^<]*(<!--[^>]*-->)?[[:space:]]*<code>v[0-9]+\.[0-9]+\.[0-9]+[^<]*</code>' \
    | head -n 1 \
    | sed -n 's/.*<code>\([^<]*\)<\/code>.*/\1/p' || true)
  if [[ -n "$ver" ]]; then
    echo "$ver"
    return 0
  fi

  return 1
}

detect_version_from_github() {
  # Prefer redirect Location over the API to avoid unauthenticated rate limits.
  local location
  location=$(curl -sI --connect-timeout 10 --max-time 20 "https://github.com/${REPO}/releases/latest" 2>/dev/null \
    | tr -d '\r' | awk 'tolower($1)=="location:" {print $2}' | tail -1 || true)
  if [[ "$location" == */releases/tag/* ]]; then
    echo "${location##*/}"
    return 0
  fi

  local api_response tag
  api_response=$(curl -sfL --connect-timeout 10 --max-time 20 "$GITHUB_API" 2>/dev/null || true)
  tag=$(echo "$api_response" | grep -o '"tag_name": *"[^"]*"' | head -1 | sed 's/.*"tag_name": *"\([^"]*\)".*/\1/' || true)
  if [[ -n "$tag" ]]; then
    echo "$tag"
    return 0
  fi

  return 1
}

detect_latest_version() {
  log_step "检测最新版本..."

  if [[ -n "${VERSION:-}" ]]; then
    TAG_NAME="$VERSION"
    log_info "使用指定版本: ${TAG_NAME}"
    return
  fi

  TAG_NAME=""

  case "$MIRROR" in
    web)
      TAG_NAME=$(detect_version_from_web || true)
      ;;
    github)
      TAG_NAME=$(detect_version_from_github || true)
      ;;
    *)
      TAG_NAME=$(detect_version_from_web || true)
      if [[ -z "$TAG_NAME" ]]; then
        TAG_NAME=$(detect_version_from_github || true)
      fi
      ;;
  esac

  if [[ -n "$TAG_NAME" ]]; then
    log_info "最新版本: ${TAG_NAME}"
  else
    log_warn "未能探测到最新版本号，将直接尝试下载最新版本"
  fi
}

build_web_download_url() {
  local asset_name="$1"
  # Official site only hosts the latest release.
  [[ -z "${VERSION:-}" ]] || return 1
  echo "${CDN_ASSET_BASE}/${asset_name}"
}

build_github_download_url() {
  local asset_name="$1"
  if [[ -n "${TAG_NAME:-}" ]]; then
    echo "https://github.com/${REPO}/releases/download/${TAG_NAME}/${asset_name}"
  else
    echo "https://github.com/${REPO}/releases/latest/download/${asset_name}"
  fi
}

build_download_urls() {
  local asset_name="$1"
  local web_url=""
  local gh_url=""
  web_url=$(build_web_download_url "$asset_name" || true)
  gh_url=$(build_github_download_url "$asset_name")

  case "$MIRROR" in
    web)
      [[ -n "$web_url" ]] && echo "$web_url"
      ;;
    github)
      echo "$gh_url"
      ;;
    *)
      [[ -n "$web_url" ]] && echo "$web_url"
      echo "$gh_url"
      ;;
  esac
}

verify_tarball() {
  tar tzf "$1" &>/dev/null
}

download_with_fallback() {
  local output="$1"
  local verify_fn="$2"
  local max_time="$3"
  shift 3

  local url
  for url in "$@"; do
    log_info "下载: ${url}"
    rm -f "$output"
    if curl -fSL --connect-timeout 10 --max-time "$max_time" --retry 2 --retry-delay 1 \
        -o "$output" "$url"; then
      if "$verify_fn" "$output"; then
        return 0
      fi
      log_warn "文件校验失败，换下一个下载源"
    else
      log_warn "下载失败，换下一个下载源"
    fi
  done
  return 1
}

download_and_extract() {
  log_step "下载并解压 (${ARCH_TARGET})..."

  local asset_name="quicproxy-core-${ARCH_TARGET}.tar.gz"
  local tarball="${TMPDIR}/quicproxy.tar.gz"
  local urls=()
  local url
  while IFS= read -r url; do
    [[ -n "$url" ]] && urls+=("$url")
  done < <(build_download_urls "$asset_name")

  if [[ ${#urls[@]} -eq 0 ]]; then
    log_error "没有可用的下载地址 (MIRROR=${MIRROR}, VERSION=${VERSION:-latest})"
    exit 1
  fi

  log_info "正在下载 ${asset_name} (${TAG_NAME:-latest})..."
  if ! download_with_fallback "$tarball" verify_tarball 300 "${urls[@]}"; then
    log_error "所有下载源均失败, 请检查网络或版本号"
    exit 1
  fi

  if [[ -d "$INSTALL_DIR" ]]; then
    log_info "覆盖安装到 ${INSTALL_DIR} ..."
  else
    mkdir -p "$INSTALL_DIR"
    log_info "首次安装到 ${INSTALL_DIR} ..."
  fi

  tar xzf "$tarball" -C "$INSTALL_DIR" --overwrite || {
    log_error "解压失败"
    exit 1
  }

  rm -f "${BIN_PATH}.bak."* 2>/dev/null || true
  chmod +x "$BIN_PATH"

  local installed_version
  installed_version=$("$BIN_PATH" --version 2>/dev/null || echo "unknown")
  log_info "安装完成: ${installed_version}"
}

generate_credentials() {
  if [[ -f "$CONFIG_PATH" ]]; then
    log_info "检测到已有配置文件, 尝试复用凭据..."

    local existing_user existing_pass
    existing_user=$(grep -o '"jls_username": *"[^"]*"' "$CONFIG_PATH" 2>/dev/null | head -1 | sed 's/.*"jls_username": *"\([^"]*\)".*/\1/' || true)
    existing_pass=$(grep -o '"jls_password": *"[^"]*"' "$CONFIG_PATH" 2>/dev/null | head -1 | sed 's/.*"jls_password": *"\([^"]*\)".*/\1/' || true)

    if [[ -n "$existing_user" ]] && [[ -n "$existing_pass" ]]; then
      USERNAME="$existing_user"
      PASSWORD="$existing_pass"
      log_info "已复用现有凭据 (用户名: ${USERNAME})"
      return
    fi

    log_warn "无法解析已有凭据, 将生成新的"
  fi

  USERNAME=$(openssl rand -hex 6 2>/dev/null || cat /dev/urandom 2>/dev/null | tr -dc 'a-z0-9' | head -c 12)
  PASSWORD=$(openssl rand -hex 16 2>/dev/null || cat /dev/urandom 2>/dev/null | tr -dc 'a-zA-Z0-9' | head -c 32)
  log_info "已生成随机用户名: ${USERNAME}"
  log_info "已生成随机密码: ${PASSWORD}"
}

prompt_install_options() {
  log_step "选择要安装的入站协议"

  local choose_anytls="${INSTALL_ANYTLS:-yes}"
  local choose_shadowquic="${INSTALL_SHADOWQUIC:-yes}"
  local choose_trojan="${INSTALL_TROJAN:-yes}"

  if [[ -t 0 ]]; then
    echo ""
    echo -e "  ${GREEN}QuicProxy 支持三种入站协议:${NC}"
    echo ""
    echo -e "  ${CYAN}1) shadowquic (QUIC + JLS)${NC} — 基于 QUIC 的隧道，延迟更低"
    echo -e "  ${CYAN}2) anytls-jls (TCP / JLS)${NC}  — 基于 TCP 的伪装隧道，抗封锁更好"
    echo -e "  ${CYAN}3) trojan (TLS)${NC} — 标准 Trojan 协议，通用性更强"
    echo ""

    echo -ne "  ${YELLOW}安装 shadowquic (QUIC + JLS)? [Y/n]: ${NC}"
    read -r input
    if [[ -n "$input" ]]; then
      input=$(echo "$input" | tr '[:upper:]' '[:lower:]')
      case "$input" in
        n|no|0|false) choose_shadowquic="no" ;;
        *)            choose_shadowquic="yes" ;;
      esac
    fi

    echo -ne "  ${YELLOW}安装 anytls-jls (TCP / JLS)? [Y/n]: ${NC}"
    read -r input
    if [[ -n "$input" ]]; then
      input=$(echo "$input" | tr '[:upper:]' '[:lower:]')
      case "$input" in
        n|no|0|false) choose_anytls="no" ;;
        *)            choose_anytls="yes" ;;
      esac
    fi

    echo -ne "  ${YELLOW}安装 trojan (TLS)? [Y/n]: ${NC}"
    read -r input
    if [[ -n "$input" ]]; then
      input=$(echo "$input" | tr '[:upper:]' '[:lower:]')
      case "$input" in
        n|no|0|false) choose_trojan="no" ;;
        *)            choose_trojan="yes" ;;
      esac
    fi

    echo ""
  fi

  if [[ "$choose_anytls" == "no" ]] && [[ "$choose_shadowquic" == "no" ]] && [[ "$choose_trojan" == "no" ]]; then
    log_error "至少需要选择一种协议"
    exit 1
  fi

  ENABLE_SHADOWQUIC="$choose_shadowquic"
  ENABLE_ANYTLS="$choose_anytls"
  ENABLE_TROJAN="$choose_trojan"

  local parts=()
  [[ "$choose_shadowquic" == "yes" ]] && parts+=("shadowquic")
  [[ "$choose_anytls" == "yes" ]] && parts+=("anytls-jls")
  [[ "$choose_trojan" == "yes" ]] && parts+=("trojan")
  log_info "已选择: ${parts[*]}"
}

check_udp_port_free() {
  local port=$1
  if command -v ss &>/dev/null; then
    ss -uln 2>/dev/null | grep -q ":${port} " && return 1 || return 0
  elif command -v netstat &>/dev/null; then
    netstat -uln 2>/dev/null | grep -q ":${port} " && return 1 || return 0
  fi
  return 0
}

check_tcp_port_free() {
  local port=$1
  if command -v ss &>/dev/null; then
    ss -tln 2>/dev/null | grep -q ":${port} " && return 1 || return 0
  elif command -v netstat &>/dev/null; then
    netstat -tln 2>/dev/null | grep -q ":${port} " && return 1 || return 0
  fi
  return 0
}

find_free_tcp_port() {
  local exclude_a="${1:-}"
  local exclude_b="${2:-}"
  local candidates=(443 8443 5443)
  for port in "${candidates[@]}"; do
    [[ "$port" == "$exclude_a" ]] && continue
    [[ "$port" == "$exclude_b" ]] && continue
    if check_tcp_port_free "$port"; then
      echo "$port"
      return 0
    fi
  done
  local base="${exclude_a:-443}"
  for offset in 1 2 3 11 21 31 41 51 101 201; do
    local candidate=$((base + offset))
    [[ "$candidate" == "$exclude_a" ]] && continue
    [[ "$candidate" == "$exclude_b" ]] && continue
    if check_tcp_port_free "$candidate"; then
      echo "$candidate"
      return 0
    fi
  done
  return 1
}

find_free_udp_port() {
  local candidates=(443 8443 5443)
  for port in "${candidates[@]}"; do
    if check_udp_port_free "$port"; then
      echo "$port"
      return 0
    fi
  done
  return 1
}

find_free_api_port() {
  local exclude_a="${1:-}"
  local exclude_b="${2:-}"
  local candidates=(8080 8081 8443 9090 10080 18080 28080 38080)
  for port in "${candidates[@]}"; do
    [[ "$port" == "$exclude_a" || "$port" == "$exclude_b" ]] && continue
    if check_tcp_port_free "$port"; then
      echo "$port"
      return 0
    fi
  done
  local candidate
  local offset
  for ((offset = 1; offset <= 200; offset++)); do
    candidate=$((8080 + offset))
    [[ "$candidate" == "$exclude_a" || "$candidate" == "$exclude_b" ]] && continue
    if check_tcp_port_free "$candidate"; then
      echo "$candidate"
      return 0
    fi
  done
  return 1
}

setup_core_api() {
  log_step "配置 Core API..."

  local env_api_port="${API_PORT:-}"

  API_PASSWORD=""
  API_PORT=""

  if [[ -f "$API_STATE_FILE" ]]; then
    # shellcheck disable=SC1090
    source "$API_STATE_FILE" 2>/dev/null || true
  fi

  [[ -n "$env_api_port" ]] && API_PORT="$env_api_port"

  if [[ -z "${API_PASSWORD:-}" ]]; then
    API_PASSWORD=$(openssl rand -hex 16 2>/dev/null || cat /dev/urandom 2>/dev/null | tr -dc 'a-zA-Z0-9' | head -c 32)
    log_info "已生成 Core API 密码"
  else
    log_info "已复用 Core API 密码"
  fi

  if [[ -n "${API_PORT:-}" ]] && check_tcp_port_free "$API_PORT"; then
    log_info "Core API(TCP) → ${API_PORT} (复用)"
  else
    API_PORT=$(find_free_api_port "${ANYTLS_PORT:-}" "${TROJAN_PORT:-}") || {
      log_error "未找到空闲 TCP 端口给 Core API, 请手动指定: API_PORT=18080 sudo bash server_install.sh"
      exit 1
    }
    log_info "Core API(TCP) → ${API_PORT}"
  fi

  printf 'API_PASSWORD=%q\nAPI_PORT=%q\n' "$API_PASSWORD" "$API_PORT" > "$API_STATE_FILE"
  chmod 600 "$API_STATE_FILE"
}

detect_available_port() {
  log_step "检测可用端口..."

  SQ_PORT=""
  ANYTLS_PORT=""
  TROJAN_PORT=""

  if [[ -n "${PORT:-}" ]]; then
    # shadowquic uses UDP and can share PORT with one TCP protocol; anytls-jls and trojan need distinct TCP ports.
    if [[ "${ENABLE_SHADOWQUIC:-}" == "yes" ]]; then
      SQ_PORT="$PORT"
      log_info "shadowquic(UDP) → ${SQ_PORT} (手动指定)"
    fi
    if [[ "${ENABLE_ANYTLS:-}" == "yes" ]]; then
      ANYTLS_PORT="$PORT"
      log_info "anytls-jls(TCP) → ${ANYTLS_PORT} (手动指定)"
    fi
    if [[ "${ENABLE_TROJAN:-}" == "yes" ]]; then
      if [[ "${ENABLE_ANYTLS:-}" == "yes" ]]; then
        local trojan_port
        trojan_port=$(find_free_tcp_port "$ANYTLS_PORT") || {
          log_error "无法为 trojan 找到空闲 TCP 端口 (anytls-jls 已占用 ${ANYTLS_PORT})"
          exit 1
        }
        TROJAN_PORT="$trojan_port"
        log_info "trojan(TCP) → ${TROJAN_PORT} (anytls-jls 与 trojan 不能共用 TCP 端口)"
      else
        TROJAN_PORT="$PORT"
        log_info "trojan(TCP) → ${TROJAN_PORT} (手动指定)"
      fi
    fi
  else
    if [[ "${ENABLE_SHADOWQUIC:-}" == "yes" ]]; then
      local sq_port
      sq_port=$(find_free_udp_port) || {
        log_error "未找到空闲 UDP 端口, 请手动指定: PORT=12345 sudo bash server_install.sh"
        exit 1
      }
      SQ_PORT="$sq_port"
      log_info "shadowquic(UDP) → ${SQ_PORT}"
    fi

    if [[ "${ENABLE_ANYTLS:-}" == "yes" ]]; then
      local anytls_port
      anytls_port=$(find_free_tcp_port) || {
        log_error "未找到空闲 TCP 端口给 anytls-jls, 请手动指定: PORT=12345 sudo bash server_install.sh"
        exit 1
      }
      ANYTLS_PORT="$anytls_port"
      log_info "anytls-jls(TCP) → ${ANYTLS_PORT}"
    fi

    if [[ "${ENABLE_TROJAN:-}" == "yes" ]]; then
      local trojan_port
      trojan_port=$(find_free_tcp_port "$ANYTLS_PORT") || {
        log_error "未找到空闲 TCP 端口给 trojan, 请手动指定: PORT=12345 sudo bash server_install.sh"
        exit 1
      }
      TROJAN_PORT="$trojan_port"
      log_info "trojan(TCP) → ${TROJAN_PORT}"
    fi
  fi
}

detect_server_ip() {
  log_step "检测公网 IP..."

  SERVER_IPV4="${SERVER_IPV4:-}"
  SERVER_IPV6="${SERVER_IPV6:-}"

  if [[ -n "${SERVER_IP:-}" ]]; then
    SERVER_IP="${SERVER_IP#[}"
    SERVER_IP="${SERVER_IP%]}"
    if [[ "$SERVER_IP" == *:* ]]; then
      SERVER_IPV6="$SERVER_IP"
    else
      SERVER_IPV4="$SERVER_IP"
    fi
    log_info "使用手动指定的公网 IP: ${SERVER_IP}"
  fi

  local ip=""

  local http_services=(
    "https://api.ipify.org"
    "https://ifconfig.me"
    "https://icanhazip.com"
    "https://checkip.amazonaws.com"
    "https://ipinfo.io/ip"
    "https://api.ip.sb/ip"
    "https://ip.seeip.org"
  )

  if [[ -z "$SERVER_IPV4" ]]; then
    for svc in "${http_services[@]}"; do
      ip=$(curl -sf4 --connect-timeout 5 --max-time 10 "$svc" 2>/dev/null | tr -d '[:space:]' || true)
      if [[ -n "$ip" ]] && [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        SERVER_IPV4="$ip"
        log_info "检测到服务器公网 IPv4: ${SERVER_IPV4} (来源: ${svc})"
        break
      fi
    done
  fi

  if [[ -z "$SERVER_IPV4" ]] && command -v dig &>/dev/null; then
    ip=$(dig +short +timeout=5 myip.opendns.com @resolver1.opendns.com 2>/dev/null | tr -d '[:space:]' || true)
    if [[ -n "$ip" ]] && [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      SERVER_IPV4="$ip"
      log_info "检测到服务器公网 IPv4: ${SERVER_IPV4} (来源: DNS/OpenDNS)"
    fi

    if [[ -z "$SERVER_IPV4" ]]; then
      ip=$(dig +short +timeout=5 whoami.akamai.net @ns1-1.akamaitech.net 2>/dev/null | tr -d '[:space:]' || true)
      if [[ -n "$ip" ]] && [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        SERVER_IPV4="$ip"
        log_info "检测到服务器公网 IPv4: ${SERVER_IPV4} (来源: DNS/Akamai)"
      fi
    fi
  fi

  if [[ -z "$SERVER_IPV4" ]] && command -v nslookup &>/dev/null; then
    ip=$(nslookup myip.opendns.com resolver1.opendns.com 2>/dev/null | grep -A1 "Name:" | grep "Address:" | tail -1 | awk '{print $2}' | tr -d '[:space:]' || true)
    if [[ -n "$ip" ]] && [[ "$ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      SERVER_IPV4="$ip"
      log_info "检测到服务器公网 IPv4: ${SERVER_IPV4} (来源: nslookup/OpenDNS)"
    fi
  fi

  if [[ -z "$SERVER_IPV6" ]]; then
    local ipv6_services=(
      "https://api64.ipify.org"
      "https://ifconfig.me/ip"
      "https://icanhazip.com"
      "https://api.ip.sb/ip"
    )
    for svc in "${ipv6_services[@]}"; do
      ip=$(curl -sf6 --connect-timeout 5 --max-time 10 "$svc" 2>/dev/null | tr -d '[:space:]' || true)
      if [[ -n "$ip" ]] && [[ "$ip" == *:* ]] && [[ "$ip" =~ ^[0-9A-Fa-f:]+$ ]]; then
        SERVER_IPV6="$ip"
        log_info "检测到服务器公网 IPv6: ${SERVER_IPV6} (来源: ${svc})"
        break
      fi
    done
  fi

  if [[ -z "$SERVER_IPV4" ]] && [[ -z "$SERVER_IPV6" ]]; then
    log_error "无法自动检测公网 IPv4 或 IPv6, 请确认服务器能访问外网"
    log_info "将直接退出, 避免生成无效的订阅链接"
    log_info "如果你的服务器有固定公网 IP, 可用以下方式手动指定:"
    log_info "  SERVER_IP=1.2.3.4 sudo bash server_install.sh"
    log_info "  SERVER_IP=2001:db8::1 sudo bash server_install.sh"
    exit 1
  fi

  # Keep SERVER_IP for country detection and backwards compatibility.
  SERVER_IP="${SERVER_IPV4:-$SERVER_IPV6}"
}

detect_server_country() {
  log_step "检测服务器国家..."

  if [[ -n "${SERVER_COUNTRY:-}" ]]; then
    log_info "使用手动指定的国家代码: ${SERVER_COUNTRY}"
    return
  fi

  local country=""

  if [[ -n "${SERVER_IPV4:-}" ]]; then
    country=$(curl -sf4 --connect-timeout 5 --max-time 10 "https://ipinfo.io/${SERVER_IPV4}/country" 2>/dev/null | tr -d '[:space:]' || true)
    if [[ -z "$country" ]]; then
      country=$(curl -sf4 --connect-timeout 5 --max-time 10 "http://ip-api.com/line/${SERVER_IPV4}?fields=countryCode" 2>/dev/null | tr -d '[:space:]' || true)
    fi
  else
    # Query via IPv6 egress directly so a bare IPv6 address is not interpolated into the URL path.
    country=$(curl -sf6 --connect-timeout 5 --max-time 10 "https://ipinfo.io/country" 2>/dev/null | tr -d '[:space:]' || true)
  fi

  if [[ -n "$country" ]] && [[ "$country" =~ ^[A-Z]{2}$ ]]; then
    SERVER_COUNTRY="$country"
    log_info "检测到服务器国家: ${SERVER_COUNTRY}"
    return
  fi

  log_warn "无法自动检测国家代码, 使用 Unknown"
  SERVER_COUNTRY="UN"
}

write_server_config() {
  log_step "生成服务端配置文件..."

  local sni="www.apple.com"

  # Prefer IPv6 before IPv4 when both are available.
  local sub_hosts=""
  if [[ -n "${SERVER_IPV6:-}" ]]; then
    sub_hosts="\"${SERVER_IPV6}\""
  fi
  if [[ -n "${SERVER_IPV4:-}" ]]; then
    [[ -n "$sub_hosts" ]] && sub_hosts="${sub_hosts}, "
    sub_hosts="${sub_hosts}\"${SERVER_IPV4}\""
  fi
  [[ -z "$sub_hosts" ]] && sub_hosts="\"${SERVER_IP}\""

  local sq_enabled=false
  local anytls_enabled=false
  local trojan_enabled=false
  [[ "${ENABLE_SHADOWQUIC:-yes}" == "yes" ]] && sq_enabled=true
  [[ "${ENABLE_ANYTLS:-yes}" == "yes" ]] && anytls_enabled=true
  [[ "${ENABLE_TROJAN:-yes}" == "yes" ]] && trojan_enabled=true

  local port="${SQ_PORT}"

  local enabled=()
  $sq_enabled && enabled+=("sq")
  $anytls_enabled && enabled+=("anytls")
  $trojan_enabled && enabled+=("trojan")
  local total=${#enabled[@]}
  local count=0

  cat > "$CONFIG_PATH" << JSON5EOF
{
  "inbounds": {
JSON5EOF

  if $sq_enabled; then
    count=$((count + 1))
    local trailing=""
    [[ $count -lt $total ]] && trailing=","
    cat >> "$CONFIG_PATH" << JSON5EOF
    "shadowquic_inbound": {
      "type": "shadowquic",
      "address": "::",
      "port": ${port},
      "fec": {
        "tx": { "enable": true },
        "rx": { "enable": true }
      },
      "tls": {
        "enable_jls": true,
        "jls_username": "${USERNAME}",
        "jls_password": "${PASSWORD}",
        "zero_rtt": true,
        "sni": "${sni}"
      }
    }${trailing}
JSON5EOF
  fi

  if $anytls_enabled; then
    count=$((count + 1))
    local trailing=""
    [[ $count -lt $total ]] && trailing=","
    cat >> "$CONFIG_PATH" << JSON5EOF
    "anytls_inbound": {
      "type": "anytls",
      "address": "::",
      "port": ${ANYTLS_PORT},
      "username": "${USERNAME}",
      "password": "${PASSWORD}",
      "tls": {
        "enable": true,
        "sni": "${sni}",
        "enable_jls": true,
        "jls_username": "${USERNAME}",
        "jls_password": "${PASSWORD}"
      }
    }${trailing}
JSON5EOF
  fi

  if $trojan_enabled; then
    count=$((count + 1))
    local trailing=""
    [[ $count -lt $total ]] && trailing=","
    cat >> "$CONFIG_PATH" << JSON5EOF
    "trojan_inbound": {
      "type": "trojan",
      "address": "::",
      "port": ${TROJAN_PORT},
      "username": "${USERNAME}",
      "password": "${PASSWORD}",
      "transport": {
        "type": "tcp"
      },
      "tls": {
        "enable": true,
        "sni": "${sni}",
        "insecure": true
      }
    }${trailing}
JSON5EOF
  fi

  cat >> "$CONFIG_PATH" << JSON5EOF
  },
  "outbounds": {
    "final_outbound": "direct",
    "servers": {
      "direct": {
        "type": "direct"
      },
      "speedtest": {
        "type": "speedtest"
      }
    }
  },
  "cache": {
    "all_cache": {
      "memory_size_mb": 10,
      "path": "${INSTALL_DIR}/server_cache.db"
    }
  },
  "router": {
    "default_mode": "rule",
    "rules": [
      {
        "domain": ["speedtest.quicproxy.internal"],
        "outbound": "speedtest"
      }
    ]
  },
  "observe": {
    "enabled": true,
    "cache": "all_cache",
    "log_interval": 300
  },
  "api": {
    "address": "::",
    "port": ${API_PORT},
    "password": "${API_PASSWORD}"
  },
  "subscription": {
    "host": [${sub_hosts}],
    "name": "${SERVER_COUNTRY}",
    "update_interval": 24,
    "web_page_url": "https://github.com/RealBikiniBottom/QuicProxy"
  },
  "dns": {
    "default_server": "local_dns",
    "servers": {
      "local_dns": {
        "type": "udp",
        "address": "1.1.1.1",
        "port": 53,
        "timeout": 10,
        "outbound": "direct",
        "strategy": "ipv4_only",
        "cache": "all_cache"
      }
    }
  },
  "log": {
    "level": "warn",
    "color": false
  }
}
JSON5EOF

  log_info "配置文件已保存到: ${CONFIG_PATH}"
}

install_systemd_service() {
  log_step "安装 systemd 服务..."

  cat > "$SERVICE_FILE" << UNITEOF
[Unit]
Description=QuicProxy Server
After=network.target

[Service]
Type=simple
WorkingDirectory=${INSTALL_DIR}
ExecStart=${BIN_PATH} -c ${CONFIG_PATH}
Restart=on-failure
RestartSec=5
LimitNOFILE=infinity
LimitNPROC=infinity
TasksMax=infinity

[Install]
WantedBy=multi-user.target
UNITEOF

  systemctl daemon-reload
  systemctl enable "${SERVICE_NAME}"
  systemctl start "${SERVICE_NAME}"

  sleep 2

  if systemctl is-active --quiet "${SERVICE_NAME}" 2>/dev/null; then
    log_info "✓ 服务运行中"
  else
    log_warn "服务可能未正常启动, 请检查: journalctl -u ${SERVICE_NAME} -f"
  fi
}

wait_for_core_api() {
  local i
  for ((i = 0; i < 20; i++)); do
    if curl -sf --connect-timeout 2 --max-time 3 -o /dev/null \
      -H "Authorization: Bearer ${API_PASSWORD}" \
      "http://127.0.0.1:${API_PORT}/version" 2>/dev/null; then
      return 0
    fi
    sleep 0.5
  done
  return 1
}

print_qr_code() {
  local text="$1"
  local BOLD_WHITE='\033[1;37m'
  local qr=""
  echo ""
  echo -e "  ${YELLOW}╔══════════════════════════════════════════════════════════════╗${NC}"
  echo -e "  ${YELLOW}║${NC}  ${BOLD_WHITE}📱 订阅二维码${NC}                                            ${YELLOW}║${NC}"
  echo -e "  ${YELLOW}║${NC}  ${CYAN}由 Core API 生成，扫码即可导入整个订阅${NC}                    ${YELLOW}║${NC}"
  echo -e "  ${YELLOW}╚══════════════════════════════════════════════════════════════╝${NC}"
  echo ""

  qr=$(curl -sf --connect-timeout 5 --max-time 20 \
    -H "Authorization: Bearer ${API_PASSWORD}" \
    --get --data-urlencode "text=${text}" \
    "http://127.0.0.1:${API_PORT}/qr" 2>/dev/null) || {
    log_warn "无法从 Core API 获取二维码, 跳过显示"
    return
  }

  if [[ -z "$qr" ]]; then
    log_warn "Core API 返回空二维码, 跳过显示"
    return
  fi

  printf '%s\n' "$qr"
  echo ""
}

generate_subscription_url() {
  log_step "生成订阅链接..."

  local sni="www.apple.com"

  local anytls_enabled=false
  local sq_enabled=false
  local trojan_enabled=false
  [[ "${ENABLE_ANYTLS:-yes}" == "yes" ]] && anytls_enabled=true
  [[ "${ENABLE_SHADOWQUIC:-yes}" == "yes" ]] && sq_enabled=true
  [[ "${ENABLE_TROJAN:-yes}" == "yes" ]] && trojan_enabled=true

  local node_num=1
  local urls=()
  local addresses=()
  local families=()
  [[ -n "${SERVER_IPV6:-}" ]] && addresses+=("${SERVER_IPV6}") && families+=("IPv6")
  [[ -n "${SERVER_IPV4:-}" ]] && addresses+=("${SERVER_IPV4}") && families+=("IPv4")

  local index host family uri_host tag
  for index in "${!addresses[@]}"; do
    host="${addresses[$index]}"
    family="${families[$index]}"
    uri_host="$host"
    [[ "$host" == *:* ]] && uri_host="[$host]"

    if $sq_enabled; then
      tag=$(printf "%s-%02d-%s" "${SERVER_COUNTRY}" "${node_num}" "$family")
      node_num=$((node_num + 1))
      urls+=("sq://${USERNAME}:${PASSWORD}@${uri_host}:${SQ_PORT}?sni=${sni}&zero_rtt=true&mtu=1400&fec=true#${tag}")
    fi

    if $anytls_enabled; then
      tag=$(printf "%s-%02d-%s" "${SERVER_COUNTRY}" "${node_num}" "$family")
      node_num=$((node_num + 1))
      urls+=("anytls://${PASSWORD}@${uri_host}:${ANYTLS_PORT}/?sni=${sni}&jls_u=${USERNAME}&jls_p=${PASSWORD}#${tag}")
    fi

    if $trojan_enabled; then
      tag=$(printf "%s-%02d-%s" "${SERVER_COUNTRY}" "${node_num}" "$family")
      node_num=$((node_num + 1))
      urls+=("trojan://${PASSWORD}@${uri_host}:${TROJAN_PORT}?sni=${sni}&type=tcp&insecure=true#${tag}")
    fi
  done

  local sub_host="${SERVER_IPV4:-$SERVER_IP}"
  local sub_uri_host="$sub_host"
  [[ "$sub_host" == *:* ]] && sub_uri_host="[$sub_host]"
  local core_sub_url="http://${sub_uri_host}:${API_PORT}/sub?username=${USERNAME}&password=${PASSWORD}"

  {
    echo "${core_sub_url}"
    printf '%s\n' "${urls[@]}"
  } > "${INSTALL_DIR}/subscription.txt"

  local BOLD='\033[1m'
  local WHITE='\033[1;37m'

  echo ""
  echo -e "  ${YELLOW}╔══════════════════════════════════════════════════════════════╗${NC}"
  echo -e "  ${YELLOW}║${NC}  ${BOLD}${WHITE}📋 订 阅 链 接${NC}                                              ${YELLOW}║${NC}"
  echo -e "  ${YELLOW}║${NC}  ${CYAN}请复制下面单独一整行链接，或复制备份文件内容${NC}                ${YELLOW}║${NC}"
  echo -e "  ${YELLOW}╚══════════════════════════════════════════════════════════════╝${NC}"

  echo ""
  echo -e "  ${YELLOW}Core API 订阅（推荐）:${NC}"
  echo -e "${GREEN}${BOLD}${core_sub_url}${NC}"
  echo ""

  echo -e "  ${YELLOW}直连节点链接:${NC}"
  local url
  for url in "${urls[@]}"; do
    echo -e "${GREEN}${BOLD}${url}${NC}"
  done

  echo ""

  if ! wait_for_core_api; then
    log_warn "Core API 暂未就绪, 订阅与二维码可能暂时不可用"
  fi

  local sub_body=""
  if sub_body=$(curl -sf --connect-timeout 5 --max-time 20 "${core_sub_url}" 2>/dev/null); then
    log_info "Core API 订阅已就绪 (${#sub_body} 字节)"
  else
    log_warn "暂时无法从 Core API 获取订阅, 请稍后重试: ${core_sub_url}"
  fi

  print_qr_code "$core_sub_url"

  log_info "以上订阅链接已备份到 ${INSTALL_DIR}/subscription.txt"
  log_info "可以随时用 cat ${INSTALL_DIR}/subscription.txt 查看"
  echo ""
  echo -e "  ${YELLOW}管理命令:${NC}"
  echo -e "    systemctl status   ${SERVICE_NAME}    # 查看状态"
  echo -e "    systemctl restart  ${SERVICE_NAME}    # 重启服务"
  echo -e "    systemctl stop     ${SERVICE_NAME}    # 停止服务"
  echo -e "    journalctl -u ${SERVICE_NAME} -f      # 查看日志"
  echo -e "    cat ${INSTALL_DIR}/subscription.txt   # 查看订阅"
  echo ""
}

print_banner() {
  echo -e "${BLUE}"
  echo "  ╔══════════════════════════════════════════╗"
  echo "  ║        QuicProxy Server Installer        ║"
  echo "  ╚══════════════════════════════════════════╝"
  echo -e "${NC}"
}

main() {
  TMPDIR=$(mktemp -d)

  print_banner

  check_root
  check_deps
  normalize_mirror
  detect_arch

  log_info "安装目录: ${INSTALL_DIR}"
  log_info "架构:     ${ARCH_TARGET}"
  log_info "下载源:   ${MIRROR}"

  stop_existing_process

  prompt_install_options
  detect_latest_version
  download_and_extract
  generate_credentials
  detect_available_port
  setup_core_api
  detect_server_ip
  detect_server_country
  write_server_config
  install_systemd_service
  generate_subscription_url

  log_info "安装成功! 🎉"
}

main "$@"
