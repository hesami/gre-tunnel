#!/usr/bin/env bash
# =====================================================================
#  GRE Tunnel Manager  v3.2.0  (Hardened)     Ubuntu 20.04 / 22.04 / 24.04
#
#  Roles:  Iran = entry/bridge server     Turkey = exit server
#
#  Security model (what changed vs 2.1.0)
#   1. Encryption is MANDATORY (kernel XFRM AES-GCM-128, ESP or ESP-in-UDP).
#      Fail-closed: if encryption cannot be set up, the tunnel is NOT started.
#      The interface is brought UP only after XFRM + firewall are in place.
#   2. One 256-bit shared secret; per-direction keys and SPIs are derived
#      from it with HMAC-SHA256. ESN enabled (no 2^32-packet SA death).
#   3. Raw (non-IPsec) GRE from the peer is dropped by iptables AND by the
#      XFRM input policy. The old "GRE key" (not a security feature) is gone.
#   4. Default-deny on the tunnel interface:
#        Iran   : nothing NEW may enter from Turkey (only replies + ping)
#        Turkey : only the explicitly allowed ports + the proxy port, only
#                 from the Iran tunnel IP. SSH/panel are never reachable.
#      Forwarding through gre1 is restricted to the listed ports.
#      Chains are rebuilt atomically with iptables-restore.
#   5. Proxy (tinyproxy on Turkey): CONNECT only to 443, no access to
#      loopback / private / link-local / metadata addresses (SSRF block),
#      and on Iran only selected Linux users may use it.
#   6. No more root-writes into user home dirs (git backups are kept in a
#      root-only directory). Untrusted text is sanitized before printing.
#   7. Watchdog has a cool-down (no restart loops / DoS amplification).
#   8. Optional apt proxy for the Iran server (package installs).
#
#   9. Tunnel control menu: Start / Stop / Autostart-after-reboot, with an
#      optional "pause proxies" step so apt/Git/CI/Docker don't fail while
#      the tunnel is off.
#  10. Per-port allowlist (IP, CIDR or DDNS hostname) for forwarded ports.
#  11. Security self-test (+ speed test) and a read-only web dashboard that
#      listens on 127.0.0.1 only (reach it through an SSH tunnel).
#  12. (v3.2) Docker proxy for the Iran server: 'docker pull' / compose pull
#      go through the Turkey proxy (systemd drop-in on the Docker daemon).
#
#  Usage:  sudo bash gre-manager.sh   (first time / update)
#          gre-manager                (afterwards)
# =====================================================================

VERSION="3.2.0"

CONF_DIR="/etc/gre-manager"
CONF="$CONF_DIR/gre.conf"
PORTS="$CONF_DIR/ports.list"
PROXY_STATE="$CONF_DIR/proxy.state"
TP_BACKUP="$CONF_DIR/tinyproxy.conf.orig"
IPFWD_ORIG="$CONF_DIR/ip_forward.orig"
BACKUP_DIR="$CONF_DIR/backups"

SERVICE_NAME="gre-manager"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
WD_SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}-watchdog.service"
WD_TIMER_FILE="/etc/systemd/system/${SERVICE_NAME}-watchdog.timer"
WD_STAMP="/run/gre-manager-watchdog.last"
BIN="/usr/local/bin/gre-manager"
SYSCTL_FILE="/etc/sysctl.d/99-gre-manager.conf"
IFACE="gre1"
REQID=7391
UDP_PID_FILE="/run/gre-manager-udp.pid"
PAUSED="$CONF_DIR/proxy.paused"
PAUSED_RUNNER="$CONF_DIR/runner-dropin.paused"
PAUSED_APT="$CONF_DIR/apt.paused"
PAUSED_DOCKER="$CONF_DIR/docker-dropin.paused"
DDNS_CACHE="$CONF_DIR/ddns.cache"
DDNS_SIG="/run/gre-manager-ddns.sig"
DDNS_SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}-ddns.service"
DDNS_TIMER_FILE="/etc/systemd/system/${SERVICE_NAME}-ddns.timer"
LIB_DIR="/usr/local/lib/gre-manager"
DASH_PY="$LIB_DIR/dash.py"
WEB_DIR="/etc/gre-manager-web"
WEB_USER="gre-dash"
DASH_SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}-dash.service"
COLLECT_SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}-collect.service"
COLLECT_TIMER_FILE="/etc/systemd/system/${SERVICE_NAME}-collect.timer"

CH_PRE="GREMGR_PRE"      # nat   PREROUTING  (Iran: DNAT)
CH_IN="GREMGR_IN"        # filter INPUT from gre1
CH_FWD="GREMGR_FWD"      # filter FORWARD via gre1
CH_OUT="GREMGR_OUT"      # filter OUTPUT to proxy (Iran: who may use proxy)
CH_TP="GREMGR_TPOUT"     # filter OUTPUT of tinyproxy (Turkey: SSRF block)
CMT="gre-manager"

TP_CONF="/etc/tinyproxy/tinyproxy.conf"
TP_DROPIN_DIR="/etc/systemd/system/tinyproxy.service.d"
TP_DROPIN="$TP_DROPIN_DIR/gre-manager.conf"
RUNNER_DROPIN_DIR="/etc/systemd/system/gitlab-runner.service.d"
RUNNER_DROPIN="$RUNNER_DROPIN_DIR/zz-gre-proxy.conf"
RUNNER_TOML="/etc/gitlab-runner/config.toml"
APT_CONF="/etc/apt/apt.conf.d/99gre-manager-proxy"
DOCKER_DROPIN_DIR="/etc/systemd/system/docker.service.d"
DOCKER_DROPIN="$DOCKER_DROPIN_DIR/zz-gre-proxy.conf"

MTU_MIN=576
MTU_MAX=1476

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'
ok()   { echo -e "${GREEN}[OK]${NC} $*"; }
err()  { echo -e "${RED}[ERROR]${NC} $*"; }
warn() { echo -e "${YELLOW}[!]${NC} $*"; }
info() { echo -e "${CYAN}[i]${NC} $*"; }
pause() { echo; read -rp "Press Enter to continue..." _; }

# ---------------------------------------------------------------------
#  Generic helpers
# ---------------------------------------------------------------------
require_root() {
  if [[ $EUID -ne 0 ]]; then err "Please run as root (sudo -i)."; exit 1; fi
}

confirm() {
  local def=${2:-n} a hint="[y/N]"
  [[ $def == y ]] && hint="[Y/n]"
  read -rp "$1 $hint: " a
  a=${a:-$def}
  [[ $a =~ ^[Yy]([Ee][Ss])?$ ]]
}

# strip control characters from untrusted text before showing it
sanitize() { tr -cd '[:print:]\n\t'; }

valid_ip() {
  local ip=$1
  [[ $ip =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
  local -a o; IFS=. read -ra o <<< "$ip"
  local x
  for x in "${o[@]}"; do (( 10#$x <= 255 )) || return 1; done
  return 0
}
valid_mtu()      { [[ $1 =~ ^[0-9]+$ ]] && (( $1 >= MTU_MIN && $1 <= MTU_MAX )); }
valid_hex_key()  { [[ $1 =~ ^[0-9a-fA-F]{40}$ ]]; }
valid_secret()   { [[ $1 =~ ^[0-9a-fA-F]{64}$ ]]; }
valid_port_num() { [[ $1 =~ ^[0-9]+$ ]] && (( 10#$1 >= 1024 && 10#$1 <= 65535 )); }
# allowed source: IPv4, IPv4/CIDR, or a DDNS hostname
valid_src() {
  local s=$1 a b
  if [[ $s =~ ^([0-9.]+)/([0-9]{1,2})$ ]]; then
    a=${BASH_REMATCH[1]}; b=${BASH_REMATCH[2]}
    valid_ip "$a" && (( 10#$b <= 32 ))
    return
  fi
  valid_ip "$s" && return 0
  [[ $s =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$ ]] && [[ ! $s =~ ^[0-9.]+$ ]]
}

P_LO=0; P_HI=0
parse_ports() {
  local p=$1
  [[ $p =~ ^([0-9]{1,5})(:([0-9]{1,5}))?$ ]] || return 1
  P_LO=$(( 10#${BASH_REMATCH[1]} ))
  P_HI=${BASH_REMATCH[3]:-${BASH_REMATCH[1]}}
  P_HI=$(( 10#$P_HI ))
  (( P_LO >= 1 && P_HI <= 65535 && P_LO <= P_HI ))
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 && return 0
  warn "'$1' is not installed."
  if confirm "Install it with apt now?" y; then
    apt-get update -qq && apt-get install -y "$1" >/dev/null 2>&1 && command -v "$1" >/dev/null 2>&1 && return 0
  fi
  err "Cannot continue without '$1'."
  return 1
}

load_conf() {
  [[ -f $CONF ]] || return 1
  ROLE=""; LOCAL_IP=""; REMOTE_IP=""; TUN_LOCAL=""; TUN_REMOTE=""
  # shellcheck disable=SC1090
  source "$CONF"
  MTU=${MTU:-1400}
  PROXY_PORT=${PROXY_PORT:-3128}
  ENC_MODE=${ENC_MODE:-""}
  ENC_SECRET=${ENC_SECRET:-""}
  ENC_UDP_PORT=${ENC_UDP_PORT:-41820}
  ENC_ESN=${ENC_ESN:-yes}
  WATCHDOG=${WATCHDOG:-yes}
  PROXY_USERS=${PROXY_USERS:-"root _apt gitlab-runner"}
  WEB_PORT=${WEB_PORT:-8787}
  [[ $ROLE == iran || $ROLE == turkey ]] || return 1
  valid_ip "$LOCAL_IP" && valid_ip "$REMOTE_IP" && valid_ip "$TUN_LOCAL" && valid_ip "$TUN_REMOTE" || return 1
  [[ $ENC_MODE == esp || $ENC_MODE == udp ]] || return 1
  valid_secret "$ENC_SECRET" || return 1
  valid_port_num "$ENC_UDP_PORT" || return 1
  valid_mtu "$MTU" || return 1
  [[ $PROXY_PORT =~ ^[0-9]+$ ]] || return 1
  [[ $ENC_ESN == yes || $ENC_ESN == no ]] || return 1
  [[ $PROXY_USERS =~ ^[A-Za-z0-9_.\ -]*$ ]] || return 1
  valid_port_num "$WEB_PORT" || return 1
  return 0
}

conf_set() {
  local k=$1 v=$2
  install -d -m 700 "$CONF_DIR"
  [[ -f $CONF ]] || install -m 600 /dev/null "$CONF"
  chmod 600 "$CONF"
  if grep -q "^${k}=" "$CONF"; then
    sed -i "s|^${k}=.*|${k}=\"${v}\"|" "$CONF"
  else
    echo "${k}=\"${v}\"" >> "$CONF"
  fi
}

need_role() {
  load_conf || { warn "Not configured yet. Use menu option 1 first."; pause; return 1; }
  if [[ $ROLE != "$1" ]]; then
    warn "This action is only for the ${1^^} server (this server is: ${ROLE^^})."
    pause; return 1
  fi
  return 0
}

tcp_open() { timeout 4 bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null; }

http_code() {
  if [[ -n $2 ]]; then
    curl -s -o /dev/null -w '%{http_code}' --max-time 12 -x "$2" "$1" 2>/dev/null
  else
    curl -s -o /dev/null -w '%{http_code}' --max-time 12 "$1" 2>/dev/null
  fi
}

proxy_url() { echo "http://${TUN_REMOTE}:${PROXY_PORT}"; }

state_add() {
  install -d -m 700 "$CONF_DIR"
  grep -qxF -- "$1" "$PROXY_STATE" 2>/dev/null || echo "$1" >> "$PROXY_STATE"
}
state_del() {
  [[ -f $PROXY_STATE ]] || return 0
  grep -vxF -- "$1" "$PROXY_STATE" > "$PROXY_STATE.tmp" || true
  mv "$PROXY_STATE.tmp" "$PROXY_STATE"
  [[ -s $PROXY_STATE ]] || rm -f "$PROXY_STATE"
}
state_has() { grep -qxF -- "$1" "$PROXY_STATE" 2>/dev/null; }

ufw_active() { command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; }

calc_extra_overhead() {
  case ${ENC_MODE:-udp} in
    esp) echo 36 ;;
    *)   echo 44 ;;
  esac
}

# ---------------------------------------------------------------------
#  Key derivation (one shared secret -> per-direction keys + SPIs)
# ---------------------------------------------------------------------
derive_hex() {
  printf '%s' "$1" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:${ENC_SECRET}" 2>/dev/null | awk '{print $NF}'
}

K_I2T=""; K_T2I=""; S_I2T=""; S_T2I=""
xfrm_params() {
  local h
  h=$(derive_hex "gre-manager/v3/key/iran-to-turkey");   K_I2T=${h:0:40}
  h=$(derive_hex "gre-manager/v3/key/turkey-to-iran");   K_T2I=${h:0:40}
  h=$(derive_hex "gre-manager/v3/spi/iran-to-turkey");   S_I2T="0x1${h:0:7}"
  h=$(derive_hex "gre-manager/v3/spi/turkey-to-iran");   S_T2I="0x1${h:0:7}"
  valid_hex_key "$K_I2T" && valid_hex_key "$K_T2I" && [[ ${#S_I2T} -eq 10 && ${#S_T2I} -eq 10 && $S_I2T != "$S_T2I" ]]
}

gen_secret() { openssl rand -hex 32; }

# ---------------------------------------------------------------------
#  Kernel XFRM (IPsec) & UDP encapsulation
# ---------------------------------------------------------------------
start_udp_encap_socket() {
  local port=$1 i
  stop_udp_encap_socket
  command -v python3 >/dev/null 2>&1 || return 1
  setsid python3 - "$LOCAL_IP" "$port" "$UDP_PID_FILE" >/dev/null 2>&1 <<'PY' &
import os, socket, sys, time
ip, port, pidf = sys.argv[1], int(sys.argv[2]), sys.argv[3]
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((ip, port))
s.setsockopt(socket.IPPROTO_UDP, 100, 2)   # UDP_ENCAP = UDP_ENCAP_ESPINUDP
with open(pidf, "w") as f:
    f.write(str(os.getpid()))
while True:
    time.sleep(3600)
PY
  for i in 1 2 3 4 5 6 7 8 9 10; do
    [[ -s $UDP_PID_FILE ]] && break
    sleep 0.2
  done
  [[ -s $UDP_PID_FILE ]] && kill -0 "$(<"$UDP_PID_FILE")" 2>/dev/null
}

stop_udp_encap_socket() {
  if [[ -f $UDP_PID_FILE ]]; then
    local pid; pid=$(<"$UDP_PID_FILE")
    if [[ $pid =~ ^[0-9]+$ ]] && tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -q python3; then
      kill "$pid" 2>/dev/null || true
    fi
    rm -f "$UDP_PID_FILE"
  fi
}

# remove ONLY the SAs/policies created by this tool (reqid $REQID),
# plus the fixed SPIs used by v2.x if the peer IPs are known.
xfrm_flush_ours() {
  stop_udp_encap_socket
  ip xfrm state deleteall reqid "$REQID" 2>/dev/null || true
  local sel dir
  local -a a
  while IFS='|' read -r sel dir; do
    [[ -z $sel ]] && continue
    read -ra a <<< "$sel"
    ip xfrm policy del "${a[@]}" dir "$dir" 2>/dev/null || true
  done < <(ip xfrm policy 2>/dev/null | awk -v rid="$REQID" '
      /^src /{sel=$0}
      /^[ \t]+dir /{dir=$2}
      $0 ~ ("reqid " rid " ") {print sel "|" dir}')
  if [[ -n ${LOCAL_IP:-} && -n ${REMOTE_IP:-} ]]; then
    ip xfrm policy del src "$LOCAL_IP" dst "$REMOTE_IP" proto gre dir out 2>/dev/null || true
    ip xfrm policy del src "$REMOTE_IP" dst "$LOCAL_IP" proto gre dir in 2>/dev/null || true
    local s
    for s in 0x1001 0x1002; do
      ip xfrm state del src "$LOCAL_IP" dst "$REMOTE_IP" proto esp spi "$s" 2>/dev/null || true
      ip xfrm state del src "$REMOTE_IP" dst "$LOCAL_IP" proto esp spi "$s" 2>/dev/null || true
    done
  fi
}

xfrm_apply() {
  xfrm_flush_ours
  xfrm_params || { err "Key derivation failed (is openssl installed?)."; return 1; }
  modprobe xfrm_user 2>/dev/null || { err "Cannot load xfrm_user module."; return 1; }
  modprobe esp4 2>/dev/null || true
  modprobe af_key 2>/dev/null || true

  local k_out k_in s_out s_in
  if [[ $ROLE == "iran" ]]; then
    k_out=$K_I2T; k_in=$K_T2I; s_out=$S_I2T; s_in=$S_T2I
  else
    k_out=$K_T2I; k_in=$K_I2T; s_out=$S_T2I; s_in=$S_I2T
  fi

  local -a encap=() rw=(replay-window 64)
  if [[ $ENC_MODE == "udp" ]]; then
    start_udp_encap_socket "$ENC_UDP_PORT" || { err "UDP encapsulation socket failed (python3 missing or port $ENC_UDP_PORT busy)."; return 1; }
    encap=(encap espinudp "$ENC_UDP_PORT" "$ENC_UDP_PORT" 0.0.0.0)
  fi
  [[ $ENC_ESN == "yes" ]] && rw=(replay-window 128 flag esn)

  ip xfrm state add src "$LOCAL_IP" dst "$REMOTE_IP" proto esp spi "$s_out" reqid "$REQID" \
    mode transport "${rw[@]}" aead 'rfc4106(gcm(aes))' "0x${k_out}" 128 \
    "${encap[@]}" sel src "$LOCAL_IP" dst "$REMOTE_IP" proto gre || { err "xfrm state (out) failed. If ESN is unsupported set ENC_ESN=\"no\" in $CONF on BOTH servers."; return 1; }
  ip xfrm state add src "$REMOTE_IP" dst "$LOCAL_IP" proto esp spi "$s_in" reqid "$REQID" \
    mode transport "${rw[@]}" aead 'rfc4106(gcm(aes))' "0x${k_in}" 128 \
    "${encap[@]}" sel src "$REMOTE_IP" dst "$LOCAL_IP" proto gre || { err "xfrm state (in) failed."; return 1; }
  ip xfrm policy add src "$LOCAL_IP" dst "$REMOTE_IP" proto gre dir out \
    tmpl src "$LOCAL_IP" dst "$REMOTE_IP" proto esp reqid "$REQID" mode transport || { err "xfrm policy (out) failed."; return 1; }
  ip xfrm policy add src "$REMOTE_IP" dst "$LOCAL_IP" proto gre dir in \
    tmpl src "$REMOTE_IP" dst "$LOCAL_IP" proto esp reqid "$REQID" mode transport || { err "xfrm policy (in) failed."; return 1; }
  K_I2T=""; K_T2I=""
  return 0
}

# ---------------------------------------------------------------------
#  Sysctl tuning
# ---------------------------------------------------------------------
sysctl_apply() {
  install -d -m 700 "$CONF_DIR"
  modprobe tcp_bbr 2>/dev/null || true
  local ipf_line=""
  if [[ $ROLE == "iran" ]]; then
    [[ -f $IPFWD_ORIG ]] || sysctl -n net.ipv4.ip_forward > "$IPFWD_ORIG" 2>/dev/null
    ipf_line="net.ipv4.ip_forward = 1"
  fi
  cat > "$SYSCTL_FILE" <<EOF
# Managed by gre-manager v$VERSION
${ipf_line}
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216
net.core.netdev_max_backlog = 16384
net.ipv4.tcp_slow_start_after_idle = 0
net.ipv4.tcp_mtu_probing = 1
EOF
  chmod 644 "$SYSCTL_FILE"
  sysctl --system >/dev/null 2>&1 || sysctl -p "$SYSCTL_FILE" >/dev/null 2>&1
}

# ---------------------------------------------------------------------
#  iptables helpers
# ---------------------------------------------------------------------
ipt()  { iptables -w 5 "$@"; }
ipt6() { ip6tables -w 5 "$@"; }

ensure() {
  local t=$1 c=$2 p=$3; shift 3
  ipt -t "$t" -C "$c" "$@" 2>/dev/null || ipt -t "$t" -"$p" "$c" "$@"
}
remove() {
  local t=$1 c=$2; shift 2
  while ipt -t "$t" -C "$c" "$@" 2>/dev/null; do ipt -t "$t" -D "$c" "$@"; done
}

RULES=()
# build_rule_list apply|remove  -> fills RULES ("table|chain|I/A|args")
# Insertion order matters for -I (last inserted ends up on top).
build_rule_list() {
  local mode=$1 c="-m comment --comment $CMT"
  RULES=()
  # raw GRE from the peer without IPsec -> DROP ; with IPsec -> ACCEPT
  RULES+=("filter|INPUT|I|-p gre -s $REMOTE_IP $c -j DROP")
  RULES+=("filter|INPUT|I|-p gre -s $REMOTE_IP -m policy --dir in --pol ipsec --proto esp $c -j ACCEPT")
  if [[ $mode == remove || $ENC_MODE == esp ]]; then
    RULES+=("filter|INPUT|I|-p esp -s $REMOTE_IP $c -j ACCEPT")
  fi
  if [[ $mode == remove || $ENC_MODE == udp ]]; then
    RULES+=("filter|INPUT|I|-p udp --dport $ENC_UDP_PORT $c -j DROP")
    RULES+=("filter|INPUT|I|-p udp -s $REMOTE_IP --dport $ENC_UDP_PORT $c -j ACCEPT")
  fi
  RULES+=("filter|INPUT|I|-i $IFACE $c -j $CH_IN")
  RULES+=("filter|FORWARD|I|-i $IFACE $c -j $CH_FWD")
  RULES+=("filter|FORWARD|I|-o $IFACE $c -j $CH_FWD")
  RULES+=("mangle|POSTROUTING|A|-o $IFACE -p tcp --tcp-flags SYN,RST SYN $c -j TCPMSS --clamp-mss-to-pmtu")
  if [[ $mode == remove || $ROLE == iran ]]; then
    RULES+=("nat|POSTROUTING|A|-o $IFACE -m conntrack --ctstate DNAT $c -j SNAT --to-source $TUN_LOCAL")
    RULES+=("nat|PREROUTING|I|$c -j $CH_PRE")
    RULES+=("filter|OUTPUT|I|-d $TUN_REMOTE -p tcp --dport $PROXY_PORT $c -j $CH_OUT")
  fi
  if [[ $mode == remove || $ROLE == turkey ]]; then
    if [[ $mode == remove ]] || { state_has 'tinyproxy|managed' && id tinyproxy >/dev/null 2>&1; }; then
      RULES+=("filter|OUTPUT|I|-m owner --uid-owner tinyproxy $c -j $CH_TP")
    fi
  fi
}

FWTXT=""
_t() { FWTXT+="$*"$'\n'; }

# Atomic (re)build of our own chains with iptables-restore
fw_chains() {
  local port srcs idx s
  local -a plist=() slist=()
  FWTXT=""
  [[ -f $PORTS ]] || touch "$PORTS"
  while read -r port srcs; do
    [[ -z $port ]] && continue
    parse_ports "$port" || continue
    plist+=("$port"); slist+=("$srcs")
  done < "$PORTS"

  _t "*filter"
  _t ":$CH_IN - [0:0]"
  _t ":$CH_FWD - [0:0]"
  _t "-F $CH_IN"
  _t "-F $CH_FWD"
  # --- INPUT from the tunnel ---
  _t "-A $CH_IN -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
  _t "-A $CH_IN -p icmp --icmp-type echo-request -m limit --limit 10/second --limit-burst 20 -j ACCEPT"
  # --- FORWARD through the tunnel ---
  _t "-A $CH_FWD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
  if [[ $ROLE == "turkey" ]]; then
    if state_has 'tinyproxy|managed'; then
      _t "-A $CH_IN -s $TUN_REMOTE -p tcp --dport $PROXY_PORT -m conntrack --ctstate NEW -j ACCEPT"
    fi
    for port in "${plist[@]}"; do
      _t "-A $CH_IN -s $TUN_REMOTE -p tcp --dport $port -m conntrack --ctstate NEW -j ACCEPT"
      _t "-A $CH_IN -s $TUN_REMOTE -p udp --dport $port -m conntrack --ctstate NEW -j ACCEPT"
      # same ports for Docker-published services (DNAT -> FORWARD): match ORIGINAL dst port
      _t "-A $CH_FWD -i $IFACE -s $TUN_REMOTE -p tcp -m conntrack --ctstate NEW --ctorigdst $TUN_LOCAL --ctorigdstport $port -j ACCEPT"
      _t "-A $CH_FWD -i $IFACE -s $TUN_REMOTE -p udp -m conntrack --ctstate NEW --ctorigdst $TUN_LOCAL --ctorigdstport $port -j ACCEPT"
    done
  else
    for idx in "${!plist[@]}"; do
      port=${plist[$idx]}
      expand_sources "${slist[$idx]}"
      for s in "${SRC_LIST[@]}"; do
        _t "-A $CH_FWD ! -i $IFACE -o $IFACE -s $s -d $TUN_REMOTE -p tcp --dport $port -m conntrack --ctstate NEW -j ACCEPT"
        _t "-A $CH_FWD ! -i $IFACE -o $IFACE -s $s -d $TUN_REMOTE -p udp --dport $port -m conntrack --ctstate NEW -j ACCEPT"
      done
    done
  fi
  _t "-A $CH_IN -j DROP"
  _t "-A $CH_FWD -j DROP"

  if [[ $ROLE == "iran" ]]; then
    # Only selected Linux users may talk to the Turkey proxy
    _t ":$CH_OUT - [0:0]"
    _t "-F $CH_OUT"
    local u
    for u in $PROXY_USERS; do
      id "$u" >/dev/null 2>&1 && _t "-A $CH_OUT -m owner --uid-owner $u -j ACCEPT"
    done
    _t "-A $CH_OUT -j REJECT"
  elif state_has 'tinyproxy|managed' && id tinyproxy >/dev/null 2>&1; then
    # tinyproxy must not reach loopback / private / link-local / metadata
    _t ":$CH_TP - [0:0]"
    _t "-F $CH_TP"
    _t "-A $CH_TP -o $IFACE -j ACCEPT"
    _t "-A $CH_TP -p udp --dport 53 -j ACCEPT"
    _t "-A $CH_TP -p tcp --dport 53 -j ACCEPT"
    local net
    for net in 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/4 240.0.0.0/4; do
      _t "-A $CH_TP -d $net -j REJECT"
    done
  fi
  _t "COMMIT"

  if [[ $ROLE == "iran" ]]; then
    _t "*nat"
    _t ":$CH_PRE - [0:0]"
    _t "-F $CH_PRE"
    for idx in "${!plist[@]}"; do
      port=${plist[$idx]}
      expand_sources "${slist[$idx]}"
      for s in "${SRC_LIST[@]}"; do
        _t "-A $CH_PRE ! -i $IFACE -s $s -p tcp --dport $port -j DNAT --to-destination $TUN_REMOTE"
        _t "-A $CH_PRE ! -i $IFACE -s $s -p udp --dport $port -j DNAT --to-destination $TUN_REMOTE"
      done
    done
    _t "COMMIT"
  fi

  if ! printf '%s' "$FWTXT" | iptables-restore -w 5 --noflush 2>/dev/null; then
    printf '%s' "$FWTXT" | iptables-restore --noflush || { err "iptables-restore failed."; return 1; }
  fi

  # IPv6 egress block for tinyproxy (best effort)
  if [[ $ROLE == "turkey" ]] && state_has 'tinyproxy|managed' && id tinyproxy >/dev/null 2>&1 \
     && command -v ip6tables-restore >/dev/null 2>&1; then
    printf '%s\n' "*filter" ":$CH_TP - [0:0]" "-F $CH_TP" \
      "-A $CH_TP -p udp --dport 53 -j ACCEPT" "-A $CH_TP -p tcp --dport 53 -j ACCEPT" \
      "-A $CH_TP -d ::1/128 -j REJECT" "-A $CH_TP -d fc00::/7 -j REJECT" \
      "-A $CH_TP -d fe80::/10 -j REJECT" "-A $CH_TP -d ff00::/8 -j REJECT" "COMMIT" \
      | ip6tables-restore -w 5 --noflush 2>/dev/null || true
    ipt6 -C OUTPUT -m owner --uid-owner tinyproxy -m comment --comment "$CMT" -j "$CH_TP" 2>/dev/null \
      || ipt6 -I OUTPUT -m owner --uid-owner tinyproxy -m comment --comment "$CMT" -j "$CH_TP" 2>/dev/null || true
  fi
  return 0
}

ufw_allow_transport() {
  ufw_active || return 0
  ufw allow from "$REMOTE_IP" proto gre >/dev/null 2>&1
  if [[ $ENC_MODE == "esp" ]]; then
    ufw allow from "$REMOTE_IP" proto esp >/dev/null 2>&1
  else
    ufw allow from "$REMOTE_IP" to any port "$ENC_UDP_PORT" proto udp >/dev/null 2>&1
  fi
}

ufw_cleanup() {
  ufw_active || return 0
  ufw --force delete allow from "$REMOTE_IP" proto gre >/dev/null 2>&1
  ufw --force delete allow from "$REMOTE_IP" proto esp >/dev/null 2>&1
  [[ -n ${ENC_UDP_PORT:-} ]] && ufw --force delete allow from "$REMOTE_IP" to any port "$ENC_UDP_PORT" proto udp >/dev/null 2>&1
  ufw --force delete allow in on "$IFACE" >/dev/null 2>&1   # legacy v2 rule
}

fw_apply() {
  sysctl_apply
  fw_chains || return 1
  build_rule_list apply
  local e t ch pos args
  local -a a
  for e in "${RULES[@]}"; do
    IFS='|' read -r t ch pos args <<< "$e"
    read -ra a <<< "$args"
    if ! ensure "$t" "$ch" "$pos" "${a[@]}"; then
      if [[ $t == mangle ]]; then warn "Optional rule failed (TCPMSS clamp)."; else err "Firewall rule failed: $t $ch $args"; return 1; fi
    fi
  done
  ufw_allow_transport
  return 0
}

fw_remove_legacy_v2() {
  remove filter INPUT -p gre -s "$REMOTE_IP" -j ACCEPT
  remove filter INPUT -p esp -s "$REMOTE_IP" -j ACCEPT
  [[ -n ${ENC_UDP_PORT:-} ]] && remove filter INPUT -p udp -s "$REMOTE_IP" --dport "$ENC_UDP_PORT" -j ACCEPT
  remove filter INPUT -i "$IFACE" -j ACCEPT
  remove filter FORWARD -i "$IFACE" -j ACCEPT
  remove filter FORWARD -o "$IFACE" -j ACCEPT
  remove nat POSTROUTING -o "$IFACE" -j MASQUERADE
  [[ -n ${TUN_LOCAL:-} ]] && remove nat POSTROUTING -o "$IFACE" -j SNAT --to-source "$TUN_LOCAL"
  remove mangle POSTROUTING -o "$IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
  remove mangle FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
}

fw_drop_chains() {
  local c
  for c in "$CH_IN" "$CH_FWD" "$CH_OUT" "$CH_TP"; do
    ipt -F "$c" 2>/dev/null; ipt -X "$c" 2>/dev/null
    ipt6 -F "$c" 2>/dev/null; ipt6 -X "$c" 2>/dev/null
  done
  ipt -t nat -F "$CH_PRE" 2>/dev/null; ipt -t nat -X "$CH_PRE" 2>/dev/null
}

fw_remove() {
  build_rule_list remove
  local e t ch pos args
  local -a a
  for e in "${RULES[@]}"; do
    IFS='|' read -r t ch pos args <<< "$e"
    read -ra a <<< "$args"
    remove "$t" "$ch" "${a[@]}"
  done
  ipt6 -D OUTPUT -m owner --uid-owner tinyproxy -m comment --comment "$CMT" -j "$CH_TP" 2>/dev/null || true
  fw_remove_legacy_v2
  fw_drop_chains
  rm -f "$SYSCTL_FILE"
}

restore_ip_forward() {
  [[ -f $IPFWD_ORIG ]] || return 0
  local orig; orig=$(<"$IPFWD_ORIG")
  rm -f "$IPFWD_ORIG"
  [[ $orig == "0" ]] || return 0
  if systemctl is-active --quiet docker 2>/dev/null; then
    info "Docker is running: net.ipv4.ip_forward left enabled."; return 0
  fi
  if grep -rqsE '^[[:space:]]*net\.ipv4\.ip_forward[[:space:]]*=[[:space:]]*1' /etc/sysctl.conf /etc/sysctl.d /run/sysctl.d 2>/dev/null; then
    info "Another sysctl file enables ip_forward: left enabled."; return 0
  fi
  sysctl -w net.ipv4.ip_forward=0 >/dev/null && ok "net.ipv4.ip_forward restored to 0."
}

# Used when no valid config exists (e.g. upgrading from v2.x): cleanup by name / comment
cleanup_leftovers() {
  info "Removing leftovers by name (interface $IFACE, chains GREMGR_*, comment '$CMT')..."
  stop_udp_encap_socket
  ip link set "$IFACE" down 2>/dev/null
  ip tunnel del "$IFACE" 2>/dev/null
  xfrm_flush_ours
  local pair t ch r
  local -a a
  for pair in "filter INPUT" "filter FORWARD" "filter OUTPUT" "nat PREROUTING" "nat POSTROUTING" "mangle POSTROUTING"; do
    read -r t ch <<< "$pair"
    while read -r r; do
      [[ -z $r ]] && continue
      read -ra a <<< "$r"; a[0]=-D
      ipt -t "$t" "${a[@]}" 2>/dev/null
    done < <(ipt -t "$t" -S "$ch" 2>/dev/null | grep -- "--comment $CMT")
  done
  # v2.x rules (no comment)
  remove filter INPUT -i "$IFACE" -j ACCEPT
  remove filter FORWARD -i "$IFACE" -j ACCEPT
  remove filter FORWARD -o "$IFACE" -j ACCEPT
  remove nat POSTROUTING -o "$IFACE" -j MASQUERADE
  remove nat POSTROUTING -o "$IFACE" -j SNAT --to-source 10.10.10.1
  remove nat POSTROUTING -o "$IFACE" -j SNAT --to-source 10.10.10.2
  remove mangle POSTROUTING -o "$IFACE" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
  remove mangle FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
  remove nat PREROUTING -j GREMGR_PRE
  fw_drop_chains
  rm -f "$SYSCTL_FILE"

  local -a gre_rules=()
  local ip
  mapfile -t gre_rules < <(ipt -S INPUT 2>/dev/null | grep -E -- '^-A INPUT -s [0-9.]+(/32)? -p (gre|esp) -j ACCEPT$')
  for r in "${gre_rules[@]}"; do
    [[ -z $r ]] && continue
    ip=${r#-A INPUT -s }; ip=${ip%% *}
    if confirm "Remove old firewall rule '$r'?" y; then
      read -ra a <<< "$r"; a[0]=-D
      ipt "${a[@]}" && ok "Removed rule for $ip"
      if ufw_active; then
        ufw --force delete allow from "${ip%/32}" proto gre >/dev/null 2>&1
        ufw --force delete allow from "${ip%/32}" proto esp >/dev/null 2>&1
      fi
    fi
  done
  ufw_active && ufw --force delete allow in on "$IFACE" >/dev/null 2>&1
  return 0
}

# ---------------------------------------------------------------------
#  Tunnel up / down / watchdog
# ---------------------------------------------------------------------
tunnel_up() {
  load_conf || { err "Not configured (or config invalid / pre-3.0 config). Run the installer again."; return 1; }
  command -v openssl >/dev/null 2>&1 || { err "openssl is required."; return 1; }
  modprobe ip_gre 2>/dev/null || { err "Cannot load ip_gre module (OpenVZ/LXC VPS?)."; return 1; }
  ip link set "$IFACE" down 2>/dev/null
  ip tunnel del "$IFACE" 2>/dev/null

  ip tunnel add "$IFACE" mode gre local "$LOCAL_IP" remote "$REMOTE_IP" ttl 255 || return 1
  ip addr add "${TUN_LOCAL}/30" dev "$IFACE"

  local extra_oh max_allowed eff_mtu=$MTU
  extra_oh=$(calc_extra_overhead)
  max_allowed=$(( MTU_MAX - extra_oh ))
  (( eff_mtu > max_allowed )) && eff_mtu=$max_allowed
  ip link set "$IFACE" mtu "$eff_mtu"
  ip link set "$IFACE" txqueuelen 1000 2>/dev/null || true

  # 1) encryption FIRST - fail closed
  if ! xfrm_apply; then
    err "Encryption setup failed -> tunnel NOT started (fail-closed)."
    ip tunnel del "$IFACE" 2>/dev/null; xfrm_flush_ours
    return 1
  fi
  # 2) firewall SECOND - fail closed
  if ! fw_apply; then
    err "Firewall setup failed -> tunnel NOT started (fail-closed)."
    fw_remove; ip tunnel del "$IFACE" 2>/dev/null; xfrm_flush_ours
    return 1
  fi
  sysctl -qw "net.ipv4.conf.${IFACE}.rp_filter=1" 2>/dev/null || true
  # 3) interface UP last
  ip link set "$IFACE" up
  if [[ $ROLE == turkey ]] && state_has 'tinyproxy|managed'; then
    systemctl start --no-block tinyproxy >/dev/null 2>&1
  fi
  return 0
}

tunnel_down() {
  load_conf || { cleanup_leftovers; return 0; }
  ip link set "$IFACE" down 2>/dev/null
  ip tunnel del "$IFACE" 2>/dev/null
  fw_remove
  xfrm_flush_ours
  restore_ip_forward
  return 0
}

do_watchdog_check() {
  load_conf || exit 0
  [[ $WATCHDOG == "yes" ]] || exit 0
  systemctl is-active --quiet "$SERVICE_NAME" || exit 0
  local i
  for i in 1 2 3; do
    ping -c 1 -W 2 "$TUN_REMOTE" >/dev/null 2>&1 && exit 0
    sleep 2
  done
  # cool-down: at most one restart every 5 minutes (no restart loops)
  local now last=0
  now=$(date +%s)
  [[ -f $WD_STAMP ]] && last=$(<"$WD_STAMP")
  [[ $last =~ ^[0-9]+$ ]] || last=0
  (( now - last < 300 )) && exit 0
  echo "$now" > "$WD_STAMP"
  logger -t gre-manager "Watchdog: peer $TUN_REMOTE unreachable. Restarting tunnel..."
  systemctl restart "$SERVICE_NAME"
}

# ---------------------------------------------------------------------
#  MTU detection
# ---------------------------------------------------------------------
detect_mtu() {
  local ip=$1 lo=56 hi=1472 mid
  echo -n "    checking connectivity... " >&2
  if ! ping -M do -s 56 -c 2 -W 2 -q "$ip" >/dev/null 2>&1; then echo "no reply" >&2; return 1; fi
  echo "ok" >&2
  echo -n "    searching" >&2
  if ping -M do -s "$hi" -c 2 -W 1 -q "$ip" >/dev/null 2>&1; then
    lo=$hi
  else
    hi=$((hi - 1))
    while (( lo < hi )); do
      mid=$(( (lo + hi + 1) / 2 ))
      if ping -M do -s "$mid" -c 2 -W 1 -q "$ip" >/dev/null 2>&1; then lo=$mid; else hi=$((mid - 1)); fi
      echo -n "." >&2
    done
  fi
  echo " done" >&2
  local extra_oh t
  extra_oh=$(calc_extra_overhead)
  t=$(( lo + 28 - 24 - extra_oh ))
  (( t > MTU_MAX - extra_oh )) && t=$(( MTU_MAX - extra_oh ))
  (( t < MTU_MIN )) && t=$MTU_MIN
  echo "$t"
}

choose_mtu() {
  local cur=${1:-1400} c det m
  echo; echo "Tunnel MTU"
  echo "  1) Auto-detect the best value (recommended)"
  echo "  2) Enter manually"
  echo "  3) Use the safe default ($cur)"
  read -rp "Choice [1]: " c
  c=${c:-1}
  case $c in
    1)
      info "Testing the path to $REMOTE_IP (can take up to ~30 seconds)..."
      if det=$(detect_mtu "$REMOTE_IP"); then
        ok "Best MTU for this direction (including encryption overhead): $det"
        info "Tip: run the detection on the OTHER server too and use the SMALLER value on both."
        read -rp "Press Enter to accept $det, or type another value: " m
        MTU=${m:-$det}
      else
        warn "Auto-detection failed (ICMP blocked?). Using $cur."; MTU=$cur
      fi ;;
    2) read -rp "MTU ($MTU_MIN-$MTU_MAX) [$cur]: " m; MTU=${m:-$cur} ;;
    *) MTU=$cur ;;
  esac
  if ! valid_mtu "$MTU"; then
    warn "Value must be a number between $MTU_MIN and $MTU_MAX. Using $cur."; MTU=$cur
  fi
}

# ---------------------------------------------------------------------
#  systemd units
# ---------------------------------------------------------------------
install_service() {
  cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=GRE Tunnel Manager
After=network-online.target
Wants=network-online.target
StartLimitIntervalSec=600
StartLimitBurst=6

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$BIN --up
ExecStop=$BIN --down
Restart=on-failure
RestartSec=20s

[Install]
WantedBy=multi-user.target
EOF
  cat > "$WD_SERVICE_FILE" <<EOF
[Unit]
Description=GRE Tunnel Manager Watchdog Check
After=${SERVICE_NAME}.service

[Service]
Type=oneshot
ExecStart=$BIN --watchdog
EOF
  cat > "$WD_TIMER_FILE" <<EOF
[Unit]
Description=Periodic GRE Tunnel Health Check

[Timer]
OnBootSec=90s
OnUnitActiveSec=45s
Unit=${SERVICE_NAME}-watchdog.service

[Install]
WantedBy=timers.target
EOF
  cat > "$DDNS_SERVICE_FILE" <<EOF
[Unit]
Description=GRE Tunnel Manager DDNS allowlist refresh
After=${SERVICE_NAME}.service

[Service]
Type=oneshot
ExecStart=$BIN --ddns
EOF
  cat > "$DDNS_TIMER_FILE" <<EOF
[Unit]
Description=Periodic DDNS allowlist refresh

[Timer]
OnBootSec=120s
OnUnitActiveSec=300s
Unit=${SERVICE_NAME}-ddns.service

[Install]
WantedBy=timers.target
EOF
  chmod 644 "$SERVICE_FILE" "$WD_SERVICE_FILE" "$WD_TIMER_FILE" "$DDNS_SERVICE_FILE" "$DDNS_TIMER_FILE"
  # tinyproxy must be started/stopped WITH the tunnel (never bring it up on its own)
  if state_has 'tinyproxy|managed' && [[ -f $TP_DROPIN ]]; then
    tp_write_dropin
    systemctl disable tinyproxy >/dev/null 2>&1
  fi
  # NOTE: enabling/disabling autostart is done only by autostart_set (Tunnel control menu)
  systemctl daemon-reload
}

install_binary() {
  local self=$1
  [[ $self == "$BIN" ]] && return 0
  install -m 0755 -o root -g root "$self" "$BIN"
}

# ---------------------------------------------------------------------
#  Setup
# ---------------------------------------------------------------------
show_secret_once() {
  echo
  echo -e "${YELLOW}================ SHARED SECRET (64 hex) ================${NC}"
  echo -e "${YELLOW}$1${NC}"
  echo -e "${YELLOW}=========================================================${NC}"
  warn "Copy it NOW. Move it to the other server ONLY via SSH/scp or a password manager,"
  warn "never via Telegram/e-mail/chat. It is not shown again unless you ask (menu 10)."
  read -rp "Press Enter after you saved it..." _
}

ask_secret() {   # sets ENC_SECRET ; echoes nothing
  local c s generated=0
  echo
  echo "Shared secret (MUST be identical on both servers)"
  echo "  1) Generate a NEW secret (do this on the FIRST server)"
  echo "  2) Paste the secret from the other server (SECOND server)"
  read -rp "Choice [1]: " c
  c=${c:-1}
  if [[ $c == 2 ]]; then
    read -rsp "Paste secret (hidden): " s; echo
    s=${s// /}
    valid_secret "$s" || { err "Secret must be exactly 64 hex characters."; return 1; }
    ENC_SECRET=${s,,}
  else
    ENC_SECRET=$(gen_secret); generated=1
    valid_secret "$ENC_SECRET" || { err "Could not generate a secret (openssl?)."; return 1; }
  fi
  return $(( generated ? 10 : 0 ))
}

do_setup() {
  clear
  echo "=== Install / Setup GRE tunnel (encrypted) ==="
  local self had_old=0 legacy=0 r rc
  self=$(readlink -f "$0")
  if [[ ! -f $self ]]; then
    err "Please save the script to a file and run it from there (not through a pipe)."; pause; return
  fi
  need_cmd openssl || { pause; return; }
  need_cmd iptables || { pause; return; }
  command -v iptables-restore >/dev/null 2>&1 || { err "iptables-restore missing."; pause; return; }

  if load_conf; then
    had_old=1
    warn "A tunnel is already configured on this server (role: $ROLE)."
    confirm "Overwrite it?" n || return
  elif [[ -f $CONF ]]; then
    legacy=1
    warn "An old (pre-3.0, unencrypted) configuration was found. It will be removed."
    confirm "Continue?" y || return
  fi

  echo; echo "Which server is THIS one?"
  echo "  1) Iran   (bridge)"
  echo "  2) Turkey (exit)"
  read -rp "Choice [1/2]: " r
  local n_role n_tl n_tr
  case $r in
    1) n_role="iran";   n_tl="10.10.10.1"; n_tr="10.10.10.2" ;;
    2) n_role="turkey"; n_tl="10.10.10.2"; n_tr="10.10.10.1" ;;
    *) err "Invalid choice."; pause; return ;;
  esac

  local auto_ip n_lip n_rip
  auto_ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')
  read -rp "Public IP of THIS server [${auto_ip}]: " n_lip
  n_lip=${n_lip:-$auto_ip}
  valid_ip "$n_lip" || { err "Invalid IP."; pause; return; }
  if [[ $n_role == "iran" ]]; then read -rp "Public IP of the TURKEY server: " n_rip
  else read -rp "Public IP of the IRAN server: " n_rip; fi
  valid_ip "$n_rip" || { err "Invalid IP."; pause; return; }
  [[ $n_rip == "$n_lip" ]] && { err "Both IPs are the same."; pause; return; }

  echo; echo "Transport mode (must be the SAME on both servers)"
  echo "  1) ESP-in-UDP  (recommended: passes networks that throttle GRE/ESP)"
  echo "  2) Direct ESP  (protocol 50, lowest overhead)"
  read -rp "Choice [1]: " r
  local n_mode="udp" n_uport=41820
  if [[ ${r:-1} == 2 ]]; then n_mode="esp"
  else
    read -rp "UDP port (1024-65535) [41820]: " n_uport
    n_uport=${n_uport:-41820}
    valid_port_num "$n_uport" || { err "Invalid port."; pause; return; }
  fi

  local n_secret n_gen=0
  ask_secret; rc=$?
  (( rc == 10 )) && n_gen=1
  (( rc != 0 && rc != 10 )) && { pause; return; }
  n_secret=$ENC_SECRET

  # values needed by choose_mtu / calc_extra_overhead
  REMOTE_IP=$n_rip; ENC_MODE=$n_mode
  MTU=1400
  choose_mtu 1400
  local n_mtu=$MTU

  if (( had_old )) || (( legacy )); then
    info "Removing the previous tunnel and its rules..."
    if (( had_old )); then
      ( load_conf && { ufw_cleanup; tunnel_down; restore_ip_forward; } )
    else
      cleanup_leftovers
    fi
  fi
  rm -f "$PORTS"

  if [[ -f /etc/systemd/system/gre-tunnel.service ]]; then
    warn "Old 'gre-tunnel.service' found. Removing it."
    systemctl disable --now gre-tunnel.service >/dev/null 2>&1
    rm -f /etc/systemd/system/gre-tunnel.service
    systemctl daemon-reload
  fi

  install -d -m 700 "$CONF_DIR"
  install -m 600 /dev/null "$CONF"
  cat > "$CONF" <<EOF
ROLE="$n_role"
LOCAL_IP="$n_lip"
REMOTE_IP="$n_rip"
TUN_LOCAL="$n_tl"
TUN_REMOTE="$n_tr"
MTU="$n_mtu"
PROXY_PORT="3128"
ENC_MODE="$n_mode"
ENC_SECRET="$n_secret"
ENC_UDP_PORT="$n_uport"
ENC_ESN="yes"
WATCHDOG="yes"
PROXY_USERS="root _apt gitlab-runner"
EOF
  chmod 600 "$CONF"
  install -m 600 /dev/null "$PORTS"
  install_binary "$self"
  load_conf
  install_service
  autostart_set on
  systemctl restart "$SERVICE_NAME"
  timers_start
  sleep 1

  if ip link show "$IFACE" >/dev/null 2>&1; then
    ok "Tunnel interface $IFACE is up (tunnel IP: $TUN_LOCAL, MTU: $MTU, encryption: $ENC_MODE)."
  else
    err "Tunnel was not created. Check: journalctl -u $SERVICE_NAME"
  fi
  (( n_gen )) && show_secret_once "$n_secret"
  info "Now run this script on the OTHER server with the SAME mode/port/secret."
  info "Tunnel only becomes reachable after BOTH sides are configured."
  pause
}

# ---------------------------------------------------------------------
#  Status
# ---------------------------------------------------------------------
do_status() {
  clear
  echo "=== Status / Test ==="
  load_conf || { warn "Not configured (or old config). Use option 1 first."; pause; return; }
  local eff_mtu nst
  eff_mtu=$(ip -o link show "$IFACE" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="mtu") print $(i+1)}')
  nst=$(ip xfrm state 2>/dev/null | grep -c "reqid $REQID")
  echo "Version        : $VERSION"
  echo "Role           : $ROLE"
  echo "This server IP : $LOCAL_IP"
  echo "Peer server IP : $REMOTE_IP"
  echo "Tunnel IPs     : $TUN_LOCAL (this)  <->  $TUN_REMOTE (peer)"
  echo "MTU (config)   : $MTU (interface active MTU: ${eff_mtu:-N/A})"
  if [[ $ENC_MODE == "esp" ]]; then echo "Encryption     : XFRM AES-GCM-128, direct ESP (proto 50), ESN=$ENC_ESN"
  else echo "Encryption     : XFRM AES-GCM-128, ESP-in-UDP port $ENC_UDP_PORT, ESN=$ENC_ESN"; fi
  echo "XFRM SAs       : $nst (expected 2)"
  echo "TCP Congestion : $(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)"
  echo -n "Tunnel Service : "; systemctl is-active "$SERVICE_NAME"
  echo "Autostart      : $(is_enabled && echo "ON (starts after reboot)" || echo "OFF (stays down after reboot)")"
  echo -n "Watchdog Timer : "; systemctl is-active "${SERVICE_NAME}-watchdog.timer" 2>/dev/null || echo "inactive"
  echo -n "Interface      : "
  if ip link show "$IFACE" >/dev/null 2>&1; then echo "$IFACE exists"; else echo "MISSING"; fi
  echo
  info "Pinging the other end of the tunnel ($TUN_REMOTE)..."
  if ping -c 3 -W 2 "$TUN_REMOTE"; then ok "Tunnel works."
  else err "No reply. Mode, UDP port, secret and ESN must be identical on BOTH servers."; fi
  echo
  if [[ $ROLE == "iran" ]]; then
    echo "Forwarded ports:"
    if [[ -s $PORTS ]]; then sed 's/^/  - /' "$PORTS"; else echo "  (none)"; fi
    echo -n "Proxy on Turkey ($TUN_REMOTE:$PROXY_PORT): "
    if tcp_open "$TUN_REMOTE" "$PROXY_PORT"; then echo "reachable"; else echo "not reachable (optional, see menu 6)"; fi
  else
    echo "Ports allowed from the tunnel:"
    if [[ -s $PORTS ]]; then sed 's/^/  - /' "$PORTS"; else echo "  (none)"; fi
    echo -n "Proxy server (tinyproxy) : "
    if ss -ltnH "sport = :$PROXY_PORT" 2>/dev/null | grep -q "$TUN_LOCAL"; then echo "listening on $TUN_LOCAL:$PROXY_PORT"
    else echo "not running (optional, see menu 6)"; fi
  fi
  pause
}

# ---------------------------------------------------------------------
#  Ports  (Iran: forwarded ports ; Turkey: ports allowed from the tunnel)
# ---------------------------------------------------------------------
ssh_ports() {
  {
    ss -tlnpH 2>/dev/null | awk '/sshd/ {n=split($4,a,":"); print a[n]}'
    sshd -T 2>/dev/null | awk '$1=="port" {print $2}'
    echo 22
  } | grep -E '^[0-9]+$' | sort -un
}

listening_in_range() {
  ss -H -lntup 2>/dev/null | awk -v lo="$1" -v hi="$2" '
    { addr=$5
      if (addr ~ /^127\./ || addr ~ /^\[::1\]/ || addr ~ /^10\.10\.10\./) next
      n=split(addr,a,":"); p=a[n]+0
      if (p>0 && p>=lo && p<=hi) print $1 "/" p "  " $7 }' | sort -u
}

port_add() {
  load_conf || { warn "Not configured."; pause; return; }
  clear
  if [[ $ROLE == "iran" ]]; then
    echo "=== Add forwarded port (Iran) ==="
    echo "Connections to this port on the Iran server are sent through the tunnel"
    echo "to the SAME port on the Turkey server. (Also add it on the Turkey server, menu 4.)"
  else
    echo "=== Allow port from the tunnel (Turkey) ==="
    echo "Only these ports on THIS server can be reached from the Iran server."
    echo "Use the port of your panel INBOUND (e.g. 8443). NEVER the panel/admin or SSH port."
  fi
  echo "A range like 8000:8100 also works."
  echo
  read -rp "Port: " p
  p=${p// /}
  if ! parse_ports "$p"; then
    err "Invalid port. Use a number 1-65535, or a range like 8000:8100."; pause; return
  fi
  local nlo=$P_LO nhi=$P_HI
  if (( nlo == nhi )); then p=$nlo; else p="$nlo:$nhi"; fi

  local s
  for s in $(ssh_ports); do
    if (( s >= nlo && s <= nhi )); then err "This would cover your SSH port ($s). Refused."; pause; return; fi
  done
  if (( PROXY_PORT >= nlo && PROXY_PORT <= nhi )); then
    err "This range covers the proxy port ($PROXY_PORT). Refused (it would create an open proxy)."; pause; return
  fi
  if (( ENC_UDP_PORT >= nlo && ENC_UDP_PORT <= nhi )); then
    err "This range covers the tunnel's own UDP port ($ENC_UDP_PORT). Refused."; pause; return
  fi

  local ex overlap=""
  if [[ -s $PORTS ]]; then
    while read -r ex _rest; do
      [[ -z $ex ]] && continue
      parse_ports "$ex" || continue
      if (( P_LO <= nhi && nlo <= P_HI )); then overlap=$ex; break; fi
    done < "$PORTS"
  fi
  if [[ -n $overlap ]]; then warn "Overlaps with an existing entry ($overlap). Remove it first."; pause; return; fi

  if [[ $ROLE == "iran" ]]; then
    local lst; lst=$(listening_in_range "$nlo" "$nhi")
    if [[ -n $lst ]]; then
      warn "Services on THIS server listen inside this range:"
      echo "$lst" | sed 's/^/     /'
      echo "After forwarding, outside connections to these ports go to Turkey, not to this server."
      confirm "Forward anyway?" n || { pause; return; }
    fi
  else
    warn "Everything listening on these ports will be reachable from the Iran server."
    confirm "Allow port $p?" y || { pause; return; }
  fi

  local srcs="" s
  if [[ $ROLE == "iran" ]]; then
    echo
    echo "Who may connect to this port? (comma separated; Enter = everyone)"
    echo "Examples: 203.0.113.7  |  198.51.100.0/24  |  home.example.net (DDNS)"
    read -rp "Allowed sources: " srcs
    srcs=${srcs// /}
    for s in ${srcs//,/ }; do valid_src "$s" || { err "Invalid source: $s"; pause; return; }; done
  fi
  echo "$p${srcs:+ $srcs}" >> "$PORTS"
  fw_apply || { err "Applying firewall failed."; pause; return; }
  ddns_timer_sync
  ok "Port $p added."
  [[ $ROLE == "iran" ]] && info "Also open it in your Iran VPS provider firewall, if it has one."
  pause
}

port_list() {
  load_conf || { warn "Not configured."; pause; return; }
  clear
  echo "=== Ports (${ROLE}) ==="
  if [[ -s $PORTS ]]; then nl -ba "$PORTS"; else echo "(none)"; fi
  echo; echo "Active tunnel rules:"
  ipt -S "$CH_IN" 2>/dev/null; ipt -S "$CH_FWD" 2>/dev/null
  [[ $ROLE == iran ]] && ipt -t nat -S "$CH_PRE" 2>/dev/null
  pause
}

port_del() {
  load_conf || { warn "Not configured."; pause; return; }
  clear
  echo "=== Remove port ==="
  if ! [[ -s $PORTS ]]; then echo "(none)"; pause; return; fi
  nl -ba "$PORTS"; echo
  read -rp "Line number to remove: " n
  if ! [[ $n =~ ^[0-9]+$ ]] || (( n < 1 )) || (( n > $(wc -l < "$PORTS") )); then err "Invalid number."; pause; return; fi
  sed -i "${n}d" "$PORTS"
  fw_apply && ok "Removed."
  ddns_timer_sync
  pause
}

# ---------------------------------------------------------------------
#  Restart / MTU
# ---------------------------------------------------------------------
do_restart() {
  load_conf || { warn "Not configured."; pause; return; }
  install_service
  systemctl restart "$SERVICE_NAME" && { ok "Restarted."; timers_start; } || err "Restart failed (see journalctl -u $SERVICE_NAME)."
  warn "IPsec sequence counters restart from 0. If the tunnel does not recover within ~2 minutes,"
  warn "restart the tunnel on the OTHER server as well (its watchdog usually does this itself)."
  pause
}

do_mtu() {
  clear
  echo "=== Change MTU ==="
  load_conf || { warn "Not configured."; pause; return; }
  echo "Current MTU: $MTU"
  local old=$MTU
  choose_mtu "$old"
  if [[ $MTU == "$old" ]]; then info "MTU unchanged ($MTU)."; pause; return; fi
  conf_set MTU "$MTU"
  systemctl restart "$SERVICE_NAME"
  ok "MTU set to $MTU (tunnel restarted)."
  warn "Set the SAME value on the other server too (and restart it)."
  pause
}

# =====================================================================
#  SECURITY MENU
# =====================================================================
sec_show_secret() {
  load_conf || return
  clear
  warn "The secret protects your whole tunnel. Anyone who sees it can decrypt/inject traffic."
  confirm "Show it on screen now?" n || return
  echo -e "${YELLOW}${ENC_SECRET}${NC}"
  pause
}

sec_set_secret() {
  load_conf || return
  clear
  echo "=== Set / rotate the shared secret ==="
  warn "You must apply the SAME secret on the other server right after this."
  confirm "Continue?" y || return
  local rc gen=0
  ask_secret; rc=$?
  (( rc == 10 )) && gen=1
  (( rc != 0 && rc != 10 )) && { pause; return; }
  conf_set ENC_SECRET "$ENC_SECRET"
  systemctl restart "$SERVICE_NAME"
  ok "Secret updated and tunnel restarted."
  (( gen )) && show_secret_once "$ENC_SECRET"
  pause
}

sec_mode() {
  load_conf || return
  clear
  echo "=== Transport mode ==="
  echo "Current: $ENC_MODE (UDP port $ENC_UDP_PORT)"
  echo "  1) ESP-in-UDP   2) Direct ESP   0) Back"
  read -rp "Choice: " m
  local mode uport=$ENC_UDP_PORT p
  case $m in
    1) mode=udp
       read -rp "UDP port (1024-65535) [$uport]: " p; uport=${p:-$uport}
       valid_port_num "$uport" || { err "Invalid port."; pause; return; } ;;
    2) mode=esp ;;
    *) return ;;
  esac
  ufw_cleanup
  conf_set ENC_MODE "$mode"; conf_set ENC_UDP_PORT "$uport"
  systemctl restart "$SERVICE_NAME"
  ok "Mode set to $mode. Apply the same mode/port on the other server."
  pause
}

sec_watchdog() {
  load_conf || return
  clear
  echo "=== Tunnel Watchdog ==="
  echo "Checks every 45s; after 3 failed pings it restarts the tunnel (max once per 5 minutes)."
  echo "Current state: ${WATCHDOG:-yes}"
  if confirm "Enable Watchdog timer?" y; then
    conf_set WATCHDOG "yes"; install_service
    systemctl enable --now "${SERVICE_NAME}-watchdog.timer" >/dev/null 2>&1
    ok "Watchdog enabled."
  else
    conf_set WATCHDOG "no"
    systemctl disable --now "${SERVICE_NAME}-watchdog.timer" >/dev/null 2>&1
    ok "Watchdog disabled."
  fi
  pause
}

security_menu() {
  load_conf || { warn "Not configured. Use option 1 first."; pause; return; }
  local c
  while true; do
    load_conf
    clear
    echo "======================================"
    echo "   Security & Stability"
    echo "======================================"
    echo " Encryption : $ENC_MODE $( [[ $ENC_MODE == "udp" ]] && echo "(UDP $ENC_UDP_PORT)" ) ESN=$ENC_ESN"
    echo " Watchdog   : ${WATCHDOG:-yes}"
    echo "--------------------------------------"
    echo " 1) Show shared secret"
    echo " 2) Set / rotate shared secret"
    echo " 3) Change transport mode / UDP port"
    echo " 4) Watchdog"
    echo " 0) Back"
    echo "--------------------------------------"
    read -rp "Choice: " c
    case $c in
      1) sec_show_secret ;;
      2) sec_set_secret ;;
      3) sec_mode ;;
      4) sec_watchdog ;;
      0) return ;;
    esac
  done
}

# =====================================================================
#  GIT / GITLAB-RUNNER / APT / DOCKER PROXY  (Iran)  +  tinyproxy (Turkey)
# =====================================================================
user_home() { getent passwd "$1" | cut -d: -f6; }

git_as() {
  local u=$1 h=$2; shift 2
  if [[ $u == "$(id -un)" ]]; then
    HOME="$h" GIT_TERMINAL_PROMPT=0 git "$@"
  else
    runuser -u "$u" -- env HOME="$h" GIT_TERMINAL_PROMPT=0 git "$@"
  fi
}

git_ls_remote() {
  local u=$1 h=$2 url=$3 errf=$4
  local -a pre=()
  [[ $u != "$(id -un)" ]] && pre=(runuser -u "$u" --)
  timeout 40 "${pre[@]}" env HOME="$h" GIT_TERMINAL_PROMPT=0 GIT_ALLOW_PROTOCOL=https:http \
    git ls-remote -- "$url" HEAD >/dev/null 2>"$errf"
}

DOMAIN=""
ask_domain() {
  local d
  read -rp "GitLab domain [gitlab.com]: " d
  d=${d:-gitlab.com}
  if ! [[ $d =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]]; then err "Invalid domain name."; return 1; fi
  DOMAIN=$d
}

SEL_USERS=()
pick_users() {
  SEL_USERS=()
  local has_runner=0 c u
  id gitlab-runner >/dev/null 2>&1 && has_runner=1
  echo "Which Linux user should be configured?"
  echo "  1) root            (git commands you type yourself)"
  if (( has_runner )); then
    echo "  2) gitlab-runner   (CI/CD pipeline jobs)"
    echo "  3) Both root and gitlab-runner (recommended)"
  fi
  echo "  4) Another user"
  read -rp "Choice: " c
  case $c in
    1) SEL_USERS=(root) ;;
    2) (( has_runner )) && SEL_USERS=(gitlab-runner) ;;
    3) (( has_runner )) && SEL_USERS=(root gitlab-runner) ;;
    4) read -rp "Username: " u
       if [[ $u =~ ^[a-z_][a-z0-9_-]*$ ]] && id "$u" >/dev/null 2>&1; then SEL_USERS=("$u"); else err "No such user."; fi ;;
  esac
  (( ${#SEL_USERS[@]} )) || { warn "Nothing selected."; return 1; }
  return 0
}

git_domain_keys() {
  local u=$1 h=$2 d=$3 line key val re dre=${3//./\\.}
  re="^http\\.https?://${dre}(:[0-9]+)?/?\\.proxy\$"
  while IFS= read -r line; do
    [[ -z $line ]] && continue
    key=${line%% *}; val=${line#* }
    if [[ $key =~ $re ]]; then printf '%s\t%s\n' "$key" "$val"; fi
  done < <(git_as "$u" "$h" config --global --get-regexp '^http\..*proxy$' 2>/dev/null)
  return 0
}

git_enable_user() {
  local u=$1 h=$2 d=$3 url=$4 gf="$2/.gitconfig" key="http.https://$3/.proxy"
  echo; echo "--- user: $u ($h) ---"
  if [[ ! -d $h ]]; then err "Home directory $h does not exist. Skipped."; return 1; fi

  local -a found=()
  mapfile -t found < <(git_domain_keys "$u" "$h" "$d")
  local line k v other=0 canonical=0
  for line in "${found[@]}"; do
    [[ -z $line ]] && continue
    k=${line%%$'\t'*}; v=${line#*$'\t'}
    if [[ $k == "$key" && $v == "$url" && ${#found[@]} -eq 1 ]]; then canonical=1
    elif [[ $v == "$url" ]]; then :
    else other=1; warn "Existing proxy found: $k = $v"; fi
  done
  if (( canonical )); then ok "Already configured: $d -> $url"; state_add "git|$u|$d"; return 0; fi
  if (( other )); then
    echo "The old setting(s) above will be replaced (backup is made first)."
    confirm "Replace them?" n || { info "Skipped $u."; return 0; }
  fi
  # Backup goes to a ROOT-ONLY directory (never write as root inside a user's home).
  if [[ -f $gf ]]; then
    install -d -m 700 "$BACKUP_DIR"
    local bk="$BACKUP_DIR/${u}.gitconfig.$(date +%Y%m%d-%H%M%S)"
    if cat -- "$gf" > "$bk" 2>/dev/null; then chmod 600 "$bk"; info "Backup saved: $bk"; fi
  fi
  for line in "${found[@]}"; do
    [[ -z $line ]] && continue
    k=${line%%$'\t'*}
    git_as "$u" "$h" config --global --unset-all "$k"
  done
  if git_as "$u" "$h" config --global "$key" "$url"; then
    ok "Git proxy set for $u:  $d  ->  $url"; state_add "git|$u|$d"
  else
    err "Failed to write Git config for $u."; return 1
  fi
  if git_as "$u" "$h" config --global --get http.proxy >/dev/null 2>&1; then
    warn "User $u also has a global 'http.proxy' (applies to ALL sites). It was NOT touched."
  fi
  return 0
}

git_disable_user() {
  local u=$1 h=$2 d=$3 url=$4 line k v removed=0
  echo "--- user: $u ($h) ---"
  [[ -d $h ]] || { warn "Home $h missing, nothing to do."; state_del "git|$u|$d"; return 0; }
  local -a found=()
  mapfile -t found < <(git_domain_keys "$u" "$h" "$d")
  for line in "${found[@]}"; do
    [[ -z $line ]] && continue
    k=${line%%$'\t'*}; v=${line#*$'\t'}
    if [[ $v == "$url" ]]; then
      git_as "$u" "$h" config --global --unset-all "$k" && { ok "Removed $k"; removed=1; }
    else
      warn "Left untouched (not set by this tool): $k = $v"
    fi
  done
  (( removed )) || info "No proxy set by this tool for $d."
  state_del "git|$u|$d"
  local b
  b=$(ls -1 "$BACKUP_DIR/${u}.gitconfig."* 2>/dev/null | tail -n1)
  [[ -n $b ]] && info "An older backup exists: $b"
  return 0
}

git_enable() {
  need_role iran || return
  need_cmd git  || { pause; return; }
  need_cmd curl || { pause; return; }
  clear
  echo "=== Enable proxy for Git ==="
  cat <<'EOF'
Git will use the proxy on the Turkey server (through the tunnel) ONLY for the
GitLab domain you choose. HTTPS remotes only (SSH remotes do not use it).
EOF
  echo
  ask_domain || { pause; return; }
  local url code; url=$(proxy_url)
  info "Testing the proxy ($url) against https://$DOMAIN ..."
  code=$(http_code "https://$DOMAIN" "$url")
  if [[ $code =~ ^[23] ]]; then ok "Proxy works (HTTP $code)."
  else
    err "Proxy test failed (HTTP $code)."
    echo "  Did you install the proxy on the Turkey server? (menu 6 on Turkey)"
    confirm "Apply the setting anyway?" n || { pause; return; }
  fi
  echo
  pick_users || { pause; return; }
  local u
  for u in "${SEL_USERS[@]}"; do git_enable_user "$u" "$(user_home "$u")" "$DOMAIN" "$url"; done
  echo
  read -rp "Optional: paste a repo HTTPS URL to test (Enter to skip): " r
  if [[ -n $r ]]; then
    if ! [[ $r =~ ^https?://[^[:space:]]+$ ]]; then err "Only http(s):// URLs without spaces. Test skipped."
    else
      local errf; errf=$(mktemp)
      for u in "${SEL_USERS[@]}"; do
        info "Testing as $u ..."
        if git_ls_remote "$u" "$(user_home "$u")" "$r" "$errf"; then ok "Repository reachable as $u."
        else err "ls-remote failed as $u:"; tail -n 3 "$errf" | sanitize
          info "An authentication error means the proxy works but the repo is private (use a token)."; fi
      done
      rm -f "$errf"
    fi
  fi
  pause
}

git_disable() {
  need_role iran || return
  need_cmd git || { pause; return; }
  clear
  echo "=== Disable proxy for Git ==="
  ask_domain || { pause; return; }
  pick_users || { pause; return; }
  local url u; url=$(proxy_url)
  for u in "${SEL_USERS[@]}"; do git_disable_user "$u" "$(user_home "$u")" "$DOMAIN" "$url"; done
  pause
}

runner_installed() { systemctl cat gitlab-runner >/dev/null 2>&1; }

runner_restart() {
  echo
  warn "Restarting gitlab-runner INTERRUPTS any pipeline job that is running right now."
  if confirm "Restart gitlab-runner now?" n; then
    systemctl restart gitlab-runner && ok "gitlab-runner restarted." || err "Restart failed."
  else
    info "Not restarted. The change applies after:  systemctl restart gitlab-runner"
  fi
}

runner_remove_dropin() {
  if [[ -f $RUNNER_DROPIN ]]; then
    rm -f "$RUNNER_DROPIN"; rmdir "$RUNNER_DROPIN_DIR" 2>/dev/null
    systemctl daemon-reload; ok "Removed $RUNNER_DROPIN"
  else info "No runner proxy file from this tool."; fi
  state_del "runner"
}

runner_enable() {
  need_role iran || return
  need_cmd curl || { pause; return; }
  clear
  echo "=== Enable proxy for GitLab Runner ==="
  if ! runner_installed; then err "gitlab-runner service not found on this server."; pause; return; fi
  cat <<'EOF'
Adds a separate systemd drop-in so the gitlab-runner service (and every job it
runs with the "shell" executor) uses the proxy on the Turkey server.
EOF
  echo
  if [[ -f $RUNNER_TOML ]]; then
    local ex
    ex=$(grep -E '^[[:space:]]*executor[[:space:]]*=' "$RUNNER_TOML" | sort -u | tr -s ' ' | sanitize)
    echo "Detected executor(s):"; echo "$ex" | sed 's/^/   /'
    if echo "$ex" | grep -qE '"(docker|docker\+machine|docker-autoscaler|kubernetes)"'; then
      warn "Docker/Kubernetes executors do NOT inherit the service environment."
      warn "Add the proxy to 'environment' in config.toml or to CI variables instead."
    fi
    local envl
    envl=$(grep -niE '^[[:space:]]*environment[[:space:]]*=.*proxy' "$RUNNER_TOML" | sanitize)
    if [[ -n $envl ]]; then
      warn "config.toml already sets proxy variables for jobs (they override the service setting):"
      echo "$envl" | sed 's/^/   /'
    fi
  fi
  local f others=()
  for f in "$RUNNER_DROPIN_DIR"/*.conf; do
    if [[ -f $f && $f != "$RUNNER_DROPIN" ]] && grep -qi proxy "$f"; then others+=("$f"); fi
  done
  if (( ${#others[@]} )); then
    warn "Other systemd files with proxy settings exist:"
    for f in "${others[@]}"; do echo "   $f"; grep -i proxy "$f" | sanitize | sed 's/^/      /'; done
    info "The file created here is loaded LAST, so it takes priority."
  fi
  echo
  local url code; url=$(proxy_url)
  info "Testing the proxy ($url) ..."
  code=$(http_code "https://gitlab.com" "$url")
  if [[ $code =~ ^[23] ]]; then ok "Proxy works (HTTP $code)."
  else
    err "Proxy test failed (HTTP $code). Is the proxy server installed on Turkey?"
    confirm "Apply anyway?" n || { pause; return; }
  fi
  echo
  echo "Optional: hosts that must NOT use the proxy (comma separated). Enter for none."
  local extra no_proxy="localhost,127.0.0.1,::1"
  read -rp "NO_PROXY extra: " extra
  if [[ -n $extra ]]; then
    if [[ $extra =~ ^[A-Za-z0-9.,_*:/-]*$ ]]; then no_proxy="$no_proxy,$extra"
    else warn "Invalid characters, ignoring the extra list."; fi
  fi
  if ! [[ " $PROXY_USERS " == *" gitlab-runner "* ]]; then
    warn "'gitlab-runner' is not in the allowed proxy users list; adding it."
    PROXY_USERS="$PROXY_USERS gitlab-runner"; conf_set PROXY_USERS "$PROXY_USERS"; fw_apply
  fi
  mkdir -p "$RUNNER_DROPIN_DIR"
  cat > "$RUNNER_DROPIN" <<EOF
# managed by gre-manager
[Service]
Environment="HTTP_PROXY=$url"
Environment="HTTPS_PROXY=$url"
Environment="http_proxy=$url"
Environment="https_proxy=$url"
Environment="NO_PROXY=$no_proxy"
Environment="no_proxy=$no_proxy"
EOF
  chmod 644 "$RUNNER_DROPIN"
  systemctl daemon-reload
  state_add "runner"
  ok "Created $RUNNER_DROPIN"
  runner_restart
  info "Also enable the Git proxy for the 'gitlab-runner' user (menu: Enable proxy for Git)."
  pause
}

runner_disable() {
  need_role iran || return
  clear
  echo "=== Disable proxy for GitLab Runner ==="
  runner_remove_dropin
  runner_installed && runner_restart
  pause
}

# ---- apt (package installs on the Iran server) ----
apt_enable() {
  need_role iran || return
  need_cmd curl || { pause; return; }
  clear
  echo "=== Enable proxy for apt (package installs) ==="
  local url code; url=$(proxy_url)
  info "Testing the proxy ($url) ..."
  code=$(http_code "http://archive.ubuntu.com/ubuntu/" "$url")
  if [[ $code =~ ^[23] ]]; then ok "Proxy works (HTTP $code)."
  else
    err "Proxy test failed (HTTP $code). Is the proxy installed on Turkey and the tunnel up?"
    confirm "Apply anyway?" n || { pause; return; }
  fi
  if ! [[ " $PROXY_USERS " == *" _apt "* ]]; then
    PROXY_USERS="$PROXY_USERS _apt"; conf_set PROXY_USERS "$PROXY_USERS"; fw_apply
  fi
  cat > "$APT_CONF" <<EOF
// managed by gre-manager
Acquire::http::Proxy "$url/";
Acquire::https::Proxy "$url/";
EOF
  chmod 644 "$APT_CONF"
  state_add "apt"
  ok "apt will now use the Turkey proxy ($APT_CONF)."
  info "Test:  apt-get update"
  pause
}

apt_disable() {
  need_role iran || return
  rm -f "$APT_CONF"; state_del "apt"
  ok "apt proxy removed."
  pause
}

# ---- Docker (image pull on the Iran server) ----
docker_installed() { systemctl cat docker >/dev/null 2>&1; }

# returns 0 if docker was restarted, 1 if not
docker_restart() {
  echo
  local live
  live=$(docker info --format '{{.LiveRestoreEnabled}}' 2>/dev/null)
  if [[ $live == true ]]; then
    info "live-restore is ON: running containers keep running during the restart."
  else
    warn "Restarting Docker STOPS and restarts ALL running containers (live-restore is off)."
  fi
  if confirm "Restart docker now?" n; then
    if systemctl restart docker; then ok "Docker restarted."; return 0; fi
    err "Restart failed (journalctl -u docker)."; return 1
  fi
  info "Not restarted. The change applies after:  systemctl restart docker"
  return 1
}

docker_remove_dropin() {
  if [[ -f $DOCKER_DROPIN ]]; then
    rm -f "$DOCKER_DROPIN"; rmdir "$DOCKER_DROPIN_DIR" 2>/dev/null
    systemctl daemon-reload; ok "Removed $DOCKER_DROPIN"
  else info "No Docker proxy file from this tool."; fi
  state_del "docker"
}

docker_enable() {
  need_role iran || return
  need_cmd curl || { pause; return; }
  clear
  echo "=== Enable proxy for Docker (docker pull) ==="
  if ! docker_installed; then err "docker service not found on this server."; pause; return; fi
  cat <<'EOF'
Adds a systemd drop-in so the Docker DAEMON uses the proxy on the Turkey server
(through the tunnel). This makes 'docker pull' / 'docker compose pull' work
(Docker Hub, ghcr.io, quay.io, gcr.io ... all use HTTPS/443).
NOTE: traffic generated INSIDE containers (e.g. RUN apt-get in a Dockerfile)
does not use this setting.
EOF
  echo
  # existing settings that could conflict
  if [[ -f /etc/docker/daemon.json ]] && grep -q '"proxies"' /etc/docker/daemon.json; then
    warn "/etc/docker/daemon.json contains a 'proxies' section. It has PRIORITY over the"
    warn "systemd environment, so this tool's setting would be ignored. Remove it first."
    grep -n -A4 '"proxies"' /etc/docker/daemon.json | sanitize | sed 's/^/   /'
  fi
  local f others=()
  for f in "$DOCKER_DROPIN_DIR"/*.conf; do
    if [[ -f $f && $f != "$DOCKER_DROPIN" ]] && grep -qi proxy "$f"; then others+=("$f"); fi
  done
  if (( ${#others[@]} )); then
    warn "Other systemd files with proxy settings exist:"
    for f in "${others[@]}"; do echo "   $f"; grep -i proxy "$f" | sanitize | sed 's/^/      /'; done
    info "The file created here is loaded LAST, so it takes priority."
  fi
  local duser
  duser=$(ps -o user= -C dockerd 2>/dev/null | head -n1 | tr -d ' ')
  if [[ -n $duser && $duser != root ]]; then
    warn "dockerd runs as '$duser' (rootless Docker?). This drop-in only supports the system-wide docker.service."
  fi

  local url code; url=$(proxy_url)
  info "Testing the proxy ($url) against Docker Hub ..."
  code=$(http_code "https://registry-1.docker.io/v2/" "$url")
  # the registry answers 401 (login required) = reachable and working
  if [[ $code == 401 || $code =~ ^[23] ]]; then ok "Proxy works (HTTP $code)."
  else
    err "Proxy test failed (HTTP $code). Is the proxy installed on Turkey and the tunnel up?"
    confirm "Apply anyway?" n || { pause; return; }
  fi

  echo
  echo "Optional: registries that must NOT use the proxy (e.g. a private registry"
  echo "inside Iran), comma separated. Enter for none."
  local extra no_proxy="localhost,127.0.0.1,::1"
  read -rp "NO_PROXY extra: " extra
  if [[ -n $extra ]]; then
    if [[ $extra =~ ^[A-Za-z0-9.,_*:/-]*$ ]]; then no_proxy="$no_proxy,$extra"
    else warn "Invalid characters, ignoring the extra list."; fi
  fi

  # dockerd's own user must be allowed through the GREMGR_OUT chain
  local need_user=${duser:-root}
  if ! [[ " $PROXY_USERS " == *" $need_user "* ]]; then
    warn "'$need_user' is not in the allowed proxy users list; adding it."
    PROXY_USERS="$PROXY_USERS $need_user"; conf_set PROXY_USERS "$PROXY_USERS"; fw_apply
  fi

  mkdir -p "$DOCKER_DROPIN_DIR"
  cat > "$DOCKER_DROPIN" <<EOF
# managed by gre-manager
[Service]
Environment="HTTP_PROXY=$url"
Environment="HTTPS_PROXY=$url"
Environment="NO_PROXY=$no_proxy"
EOF
  chmod 644 "$DOCKER_DROPIN"
  systemctl daemon-reload
  state_add "docker"
  ok "Created $DOCKER_DROPIN"

  if docker_restart && systemctl is-active --quiet docker; then
    if confirm "Test with 'docker pull hello-world' now?" y; then
      local had=0 errf; errf=$(mktemp)
      docker image inspect hello-world:latest >/dev/null 2>&1 && had=1
      info "Pulling (up to 3 minutes)..."
      if timeout 180 docker pull -q hello-world:latest >/dev/null 2>"$errf"; then
        ok "docker pull works through the proxy."
        (( had )) || docker rmi hello-world:latest >/dev/null 2>&1
      else
        err "docker pull failed:"; tail -n 3 "$errf" | sanitize
      fi
      rm -f "$errf"
    fi
  fi
  pause
}

docker_disable() {
  need_role iran || return
  clear
  echo "=== Disable proxy for Docker ==="
  docker_remove_dropin
  docker_installed && docker_restart
  pause
}

proxy_users_set() {
  need_role iran || return
  clear
  echo "=== Linux users allowed to use the Turkey proxy ==="
  echo "Everyone else on this server (web apps, other users) is blocked from the proxy."
  echo "Current: $PROXY_USERS"
  echo "('_apt' = apt downloads, 'root' = your shell and the Docker daemon, 'gitlab-runner' = CI jobs)"
  local l u
  read -rp "New space-separated list: " l
  [[ $l =~ ^[A-Za-z0-9_.\ -]+$ ]] || { err "Invalid list."; pause; return; }
  for u in $l; do id "$u" >/dev/null 2>&1 || warn "User '$u' does not exist (ignored)."; done
  conf_set PROXY_USERS "$l"
  load_conf; fw_apply && ok "Updated."
  pause
}

proxy_scan() {
  need_role iran || return
  clear
  echo "=== Scan for existing proxy settings ==="
  echo "(read-only: nothing is changed)"
  local tmp u h f
  tmp=$(mktemp)
  {
    for u in root gitlab-runner; do
      id "$u" >/dev/null 2>&1 || continue
      h=$(user_home "$u")
      echo; echo "[Git - user $u]"
      git_as "$u" "$h" config --global --list --show-origin 2>/dev/null | grep -i proxy || echo "  (none)"
    done
    echo; echo "[Git - system /etc/gitconfig]"
    grep -in proxy /etc/gitconfig 2>/dev/null || echo "  (none)"
    echo; echo "[Environment files]"
    grep -in proxy /etc/environment /etc/profile.d/*.sh /root/.bashrc /root/.profile \
      /home/gitlab-runner/.bashrc /home/gitlab-runner/.profile 2>/dev/null || echo "  (none)"
    echo; echo "[apt]"
    grep -Hri proxy /etc/apt/apt.conf /etc/apt/apt.conf.d 2>/dev/null || echo "  (none)"
    echo; echo "[docker]"
    grep -Hi proxy "$DOCKER_DROPIN_DIR"/*.conf /etc/systemd/system/docker.service /etc/docker/daemon.json /root/.docker/config.json 2>/dev/null || echo "  (none)"
    echo; echo "[gitlab-runner systemd files]"
    grep -Hi proxy "$RUNNER_DROPIN_DIR"/*.conf /etc/systemd/system/gitlab-runner.service 2>/dev/null || echo "  (none)"
    echo; echo "[gitlab-runner config.toml]"
    grep -niE 'proxy|executor' "$RUNNER_TOML" 2>/dev/null || echo "  (none)"
  } | sanitize | tee "$tmp"

  echo; echo "--- Analysis ---"
  local p port any=0
  for p in $(grep -oE '(127\.0\.0\.1|localhost):[0-9]+' "$tmp" | sort -u); do
    any=1; port=${p##*:}
    if [[ -n $(ss -ltnH "sport = :$port" 2>/dev/null) ]]; then info "$p : a program is listening (looks alive)."
    else warn "$p : NOTHING is listening. This proxy is dead and makes Git/CI fail with 'Failed to connect'."; fi
  done
  (( any )) || info "No local (127.0.0.1) proxy addresses found."
  rm -f "$tmp"
  pause
}

tp_installed() { command -v tinyproxy >/dev/null 2>&1 && [[ -f $TP_CONF ]]; }

tp_set() {   # tp_set Key "value" : replace every line of the key by ONE line
  sed -i -E "/^#?[[:space:]]*$1[[:space:]]/d" "$TP_CONF"
  echo "$1 $2" >> "$TP_CONF"
}

proxy_server_install() {
  need_role turkey || return
  clear
  echo "=== Install / enable proxy server (Turkey) ==="
  cat <<EOF
Installs 'tinyproxy' and configures it to:
- listen ONLY on the tunnel address  $TUN_LOCAL:$PROXY_PORT
- accept ONLY the Iran server ($TUN_REMOTE)
- allow HTTPS CONNECT only to port 443
- be blocked (firewall, by user 'tinyproxy') from loopback / private / link-local /
  cloud-metadata addresses, so it cannot be abused to reach your panel or databases
EOF
  echo
  local listener
  listener=$(ss -ltnpH "sport = :$PROXY_PORT" 2>/dev/null)
  if [[ -n $listener && $listener != *tinyproxy* ]]; then
    err "Port $PROXY_PORT is already used by another program:"; echo "$listener"; pause; return
  fi
  confirm "Continue?" y || return

  if ! tp_installed; then
    info "Installing tinyproxy..."
    apt-get update -qq && apt-get install -y tinyproxy >/dev/null 2>&1
    if ! tp_installed; then err "tinyproxy installation failed."; pause; return; fi
    state_add "tinyproxypkg|installed"
  fi
  id tinyproxy >/dev/null 2>&1 || { err "System user 'tinyproxy' not found."; pause; return; }

  if ! grep -q '^# gre-manager managed' "$TP_CONF"; then
    [[ -f $TP_BACKUP ]] || cp -a "$TP_CONF" "$TP_BACKUP"
    echo "# gre-manager managed" >> "$TP_CONF"
    info "Original config backed up to $TP_BACKUP"
  fi
  tp_set Port "$PROXY_PORT"
  tp_set Listen "$TUN_LOCAL"
  sed -i -E '/^Allow[[:space:]]/d' "$TP_CONF"; echo "Allow $TUN_REMOTE" >> "$TP_CONF"
  sed -i -E '/^ConnectPort[[:space:]]/d' "$TP_CONF"; echo "ConnectPort 443" >> "$TP_CONF"
  tp_set MaxClients 256
  tp_set Timeout 600
  tp_set DisableViaHeader Yes
  tp_set LogLevel Warning

  tp_write_dropin
  state_add "tinyproxy|managed"
  fw_apply || { err "Firewall apply failed."; pause; return; }
  systemctl daemon-reload
  systemctl disable tinyproxy >/dev/null 2>&1   # it is started by the tunnel, not at boot
  systemctl restart tinyproxy
  sleep 1

  if ss -ltnH "sport = :$PROXY_PORT" 2>/dev/null | grep -q "$TUN_LOCAL"; then
    ok "Proxy server is running on $TUN_LOCAL:$PROXY_PORT (only reachable through the tunnel)."
    info "Next, on the IRAN server: menu 6 -> test, then enable apt / Git / Runner / Docker proxy."
  else
    err "tinyproxy did not start correctly. Details:"
    journalctl -u tinyproxy -n 8 --no-pager 2>/dev/null | sanitize
  fi
  pause
}

proxy_server_status() {
  need_role turkey || return
  clear
  echo "=== Proxy server status (Turkey) ==="
  echo -n "Service   : "; systemctl is-active tinyproxy 2>/dev/null || echo "not installed"
  echo -n "Listening : "
  ss -ltnH "sport = :$PROXY_PORT" 2>/dev/null | awk '{print $4}' | tr '\n' ' '; echo
  if [[ -f $TP_CONF ]]; then
    echo "Config    :"
    grep -E '^(Port|Listen|Allow|ConnectPort|MaxClients|Timeout)[[:space:]]' "$TP_CONF" | sed 's/^/   /'
  fi
  echo "Egress guard chain:"; ipt -S "$CH_TP" 2>/dev/null | sed 's/^/   /' || true
  pause
}

tp_remove_core() {
  rm -f "$TP_DROPIN"
  rmdir "$TP_DROPIN_DIR" 2>/dev/null
  state_del "tinyproxy|managed"
  # drop egress guard
  ipt -D OUTPUT -m owner --uid-owner tinyproxy -m comment --comment "$CMT" -j "$CH_TP" 2>/dev/null
  ipt6 -D OUTPUT -m owner --uid-owner tinyproxy -m comment --comment "$CMT" -j "$CH_TP" 2>/dev/null
  ipt -F "$CH_TP" 2>/dev/null; ipt -X "$CH_TP" 2>/dev/null
  ipt6 -F "$CH_TP" 2>/dev/null; ipt6 -X "$CH_TP" 2>/dev/null
  if state_has 'tinyproxypkg|installed'; then
    systemctl disable --now tinyproxy >/dev/null 2>&1
    apt-get purge -y tinyproxy >/dev/null 2>&1
    ok "tinyproxy removed (it was installed by this tool)."
    state_del "tinyproxypkg|installed"; rm -f "$TP_BACKUP"
  else
    if [[ -f $TP_BACKUP ]]; then
      cp -a "$TP_BACKUP" "$TP_CONF" && ok "Original tinyproxy config restored."; rm -f "$TP_BACKUP"
    fi
    systemctl daemon-reload
    systemctl try-restart tinyproxy >/dev/null 2>&1
  fi
  systemctl daemon-reload
  load_conf && fw_apply >/dev/null 2>&1
}

proxy_server_remove() {
  need_role turkey || return
  clear
  echo "=== Remove proxy server (Turkey) ==="
  confirm "Continue?" n || return
  tp_remove_core
  pause
}

proxy_test() {
  need_role iran || return
  need_cmd curl || { pause; return; }
  clear
  echo "=== Test proxy connection ==="
  ask_domain || { pause; return; }
  local url direct via; url=$(proxy_url)
  echo "Proxy: $url"
  echo -n "Tunnel to proxy port : "
  if tcp_open "$TUN_REMOTE" "$PROXY_PORT"; then echo "open"; else echo "CLOSED"; fi
  direct=$(http_code "https://$DOMAIN")
  via=$(http_code "https://$DOMAIN" "$url")
  echo "Direct    -> https://$DOMAIN : HTTP $direct"
  echo "Via proxy -> https://$DOMAIN : HTTP $via"
  echo
  if [[ $via =~ ^[23] ]]; then
    ok "The proxy works."
    [[ $direct == "403" || $direct == "000" ]] && info "Direct access is blocked/failing, so using the proxy is the right choice."
  elif [[ $via == "403" ]]; then warn "The proxy answered but the site still refused (403)."
  else err "The proxy does not work. Is it installed on Turkey and is the tunnel up?"; fi
  pause
}

proxy_help() {
  clear
  load_conf || { warn "Not configured."; pause; return; }
  echo "=== Proxy - how it works ==="
  cat <<EOF

Goal: apt / Git / CI jobs / Docker pulls on the IRAN server reach the internet
through the TURKEY server, over the encrypted tunnel.

Step 1 (TURKEY): menu 6 -> "Install / enable proxy server"
Step 2 (IRAN)  : menu 6 -> "Test proxy connection"
Step 3 (IRAN)  : menu 6 -> "Enable proxy for apt"
Step 4 (IRAN)  : menu 6 -> "Enable proxy for Git"  (both root and gitlab-runner)
Step 5 (IRAN)  : menu 6 -> "Enable proxy for GitLab Runner"
Step 6 (IRAN)  : menu 6 -> "Enable proxy for Docker"  (docker pull)

Only the Linux users listed in "Allowed proxy users" can use the proxy (default:
root, _apt, gitlab-runner). Web apps on the Iran server cannot.
The Docker daemon runs as root, which is allowed by default.
Proxy address: http://${TUN_REMOTE}:${PROXY_PORT}  (visible only inside the tunnel)

EOF
  pause
}

proxy_menu() {
  load_conf || { warn "Not configured. Use option 1 first."; pause; return; }
  local c
  while true; do
    load_conf
    clear
    echo "======================================"
    echo "   Proxy  ($ROLE)"
    echo "======================================"
    if [[ $ROLE == "turkey" ]]; then
      echo " 1) Install / enable proxy server"
      echo " 2) Proxy server status"
      echo " 3) Remove proxy server"
      echo " 4) Help"
      echo " 0) Back"
      read -rp "Choice: " c
      case $c in
        1) proxy_server_install ;; 2) proxy_server_status ;; 3) proxy_server_remove ;;
        4) proxy_help ;; 0) return ;;
      esac
    else
      echo " 1) Test proxy connection"
      echo " 2) Enable proxy for Git"
      echo " 3) Disable proxy for Git"
      echo " 4) Enable proxy for GitLab Runner"
      echo " 5) Disable proxy for GitLab Runner"
      echo " 6) Enable proxy for apt (package installs)"
      echo " 7) Disable proxy for apt"
      echo " 8) Enable proxy for Docker (docker pull)"
      echo " 9) Disable proxy for Docker"
      echo "10) Allowed proxy users"
      echo "11) Scan for existing proxy settings"
      echo "12) Help"
      echo " 0) Back"
      read -rp "Choice: " c
      case $c in
        1) proxy_test ;; 2) git_enable ;; 3) git_disable ;; 4) runner_enable ;;
        5) runner_disable ;; 6) apt_enable ;; 7) apt_disable ;;
        8) docker_enable ;; 9) docker_disable ;;
        10) proxy_users_set ;; 11) proxy_scan ;; 12) proxy_help ;; 0) return ;;
      esac
    fi
  done
}

proxy_revert_all() {
  [[ -s $PROXY_STATE ]] || return 0
  load_conf || return 0
  info "Reverting proxy settings applied by this tool..."
  local -a lines=()
  mapfile -t lines < "$PROXY_STATE"
  local line type a b url tp_done=0
  url=$(proxy_url)
  for line in "${lines[@]}"; do
    [[ -z $line ]] && continue
    IFS='|' read -r type a b <<< "$line"
    case $type in
      git)    git_disable_user "$a" "$(user_home "$a")" "$b" "$url" ;;
      runner) runner_remove_dropin; runner_installed && runner_restart ;;
      apt)    rm -f "$APT_CONF"; state_del "apt"; ok "apt proxy removed." ;;
      docker) docker_remove_dropin; docker_installed && docker_restart ;;
      tinyproxy|tinyproxypkg) if (( ! tp_done )); then tp_remove_core; tp_done=1; fi ;;
    esac
  done
}

# ---------------------------------------------------------------------
#  Help / uninstall
# ---------------------------------------------------------------------
do_help() {
  clear
  load_conf || { warn "Not configured."; pause; return; }
  echo "=== Panel / client setup help ==="
  cat <<'EOF'

To route your PC's internet through Iran -> tunnel -> Turkey:

1) TURKEY panel (3x-ui): add an inbound (e.g. vless+reality) on a free port, e.g. 8443.
   Do NOT use the panel's own web port for this.

2) TURKEY server : this script -> menu 4 "Allow port from the tunnel" -> 8443
3) IRAN server   : this script -> menu 4 "Add forwarded port"        -> 8443

4) In the client (v2rayN / Nekoray): import the link from the TURKEY panel and change
   ONLY the address to the IRAN IP.
EOF
  if [[ $ROLE == "iran" ]]; then echo "   -> Iran IP: $LOCAL_IP"; else echo "   -> Iran IP: $REMOTE_IP"; fi
  cat <<'EOF'

5) Test: open ifconfig.me -> it should show the TURKEY IP.

Notes
- On Turkey every forwarded client appears as 10.10.10.1 (real client IPs are not visible).
- Keep the 3x-ui panel itself closed to the internet (or bind it to 127.0.0.1 and use an SSH tunnel).
- Packages/Git/CI/Docker on Iran: menu 6 (proxy).  Secret / mode / watchdog: menu 10.
EOF
  pause
}

do_uninstall() {
  clear
  echo "=== Uninstall ==="
  local have_conf=0
  if load_conf; then have_conf=1; else warn "No valid config found; leftovers will be cleaned up by name."; fi
  warn "This removes the tunnel, encryption, watchdog, firewall rules, port list and systemd services."
  read -rp "Type 'yes' to continue: " a
  [[ $a == "yes" ]] || return

  if [[ -s $PROXY_STATE ]]; then
    echo; echo "Proxy settings applied by this tool were found:"
    sed 's/^/   /' "$PROXY_STATE"
    confirm "Remove them too? (recommended)" y && proxy_revert_all
  fi

  systemctl disable --now "${SERVICE_NAME}-watchdog.timer" >/dev/null 2>&1
  systemctl stop "${SERVICE_NAME}-watchdog.service" >/dev/null 2>&1
  if (( have_conf )); then load_conf; ufw_cleanup; tunnel_down; else cleanup_leftovers; fi
  restore_ip_forward
  systemctl disable --now "$SERVICE_NAME" >/dev/null 2>&1
  systemctl disable --now "${SERVICE_NAME}-ddns.timer" >/dev/null 2>&1
  dash_remove_all
  rm -f "$SERVICE_FILE" "$WD_SERVICE_FILE" "$WD_TIMER_FILE" "$DDNS_SERVICE_FILE" "$DDNS_TIMER_FILE" "$WD_STAMP" "$APT_CONF" "$DDNS_SIG"
  systemctl daemon-reload
  rm -rf "$CONF_DIR"
  rm -f "$SYSCTL_FILE"
  ok "Tunnel, encryption, watchdog, and all rules removed."
  if confirm "Also delete the command $BIN ?" n; then rm -f "$BIN" && ok "Removed $BIN"; fi
  pause
}

# ---------------------------------------------------------------------
#  Main
# ---------------------------------------------------------------------
# =====================================================================
#  v3.1: tunnel control, proxy pause/resume, allowlist, self-test, dashboard
# =====================================================================
is_active()  { systemctl is-active --quiet "$SERVICE_NAME"; }
is_enabled() { systemctl is-enabled --quiet "$SERVICE_NAME" 2>/dev/null; }

tp_write_dropin() {
  mkdir -p "$TP_DROPIN_DIR"
  cat > "$TP_DROPIN" <<EOF
[Unit]
After=${SERVICE_NAME}.service
PartOf=${SERVICE_NAME}.service

[Service]
Restart=on-failure
RestartSec=3s
EOF
  chmod 644 "$TP_DROPIN"
}

# ---- allowlist sources: IP / CIDR / DDNS hostname --------------------
resolve_host() {
  local h=$1 out ip
  out=$(timeout 5 getent ahostsv4 "$h" 2>/dev/null | awk '{print $1}' | sort -u | grep -E '^[0-9.]+$')
  if [[ -n $out ]]; then
    install -d -m 700 "$CONF_DIR"
    {
      awk -v h="$h" '$1!=h' "$DDNS_CACHE" 2>/dev/null
      while read -r ip; do echo "$h $ip"; done <<< "$out"
    } > "$DDNS_CACHE.tmp"
    chmod 600 "$DDNS_CACHE.tmp"; mv "$DDNS_CACHE.tmp" "$DDNS_CACHE"
    echo "$out"
  else
    awk -v h="$h" '$1==h {print $2}' "$DDNS_CACHE" 2>/dev/null   # last known IPs
  fi
}

SRC_LIST=()
expand_sources() {   # "a,b,c" -> SRC_LIST (CIDRs). Empty input = everyone.
  local list=$1 s ip
  SRC_LIST=()
  if [[ -z $list ]]; then SRC_LIST=("0.0.0.0/0"); return 0; fi
  for s in ${list//,/ }; do
    if valid_ip "$s" || [[ $s =~ ^[0-9.]+/[0-9]+$ ]]; then
      SRC_LIST+=("$s")
    else
      while read -r ip; do [[ -n $ip ]] && SRC_LIST+=("$ip"); done < <(resolve_host "$s")
    fi
  done
  return 0
}

ddns_in_use() {
  [[ -s $PORTS ]] && awk '{n=split($2,a,","); for(i=1;i<=n;i++) if (a[i] ~ /[A-Za-z]/) f=1} END{exit f?0:1}' "$PORTS"
}

ddns_timer_sync() {
  load_conf || return 0
  local t="${SERVICE_NAME}-ddns.timer"
  if [[ $ROLE == iran ]] && ddns_in_use; then
    if is_enabled; then systemctl enable "$t" >/dev/null 2>&1; else systemctl disable "$t" >/dev/null 2>&1; fi
    is_active && systemctl start "$t" >/dev/null 2>&1
  else
    systemctl disable --now "$t" >/dev/null 2>&1
  fi
  return 0
}

ddns_signature() {
  {
    [[ -s $PORTS ]] && awk '{n=split($2,a,","); for(i=1;i<=n;i++) if (a[i] ~ /[A-Za-z]/) print a[i]}' "$PORTS" | sort -u \
      | while read -r h; do echo "$h:$(resolve_host "$h" | sort | tr '\n' ',')"; done
  } | sha256sum | awk '{print $1}'
}

do_ddns_refresh() {
  load_conf || exit 0
  [[ $ROLE == iran ]] || exit 0
  is_active || exit 0
  local new old=""
  new=$(ddns_signature)
  [[ -f $DDNS_SIG ]] && old=$(<"$DDNS_SIG")
  if [[ $new != "$old" ]]; then
    if fw_apply; then echo "$new" > "$DDNS_SIG"; logger -t gre-manager "DDNS allowlist refreshed"; fi
  fi
}

# ---- timers / autostart ---------------------------------------------
timers_start() {
  load_conf || return 0
  [[ $WATCHDOG == yes ]] && systemctl start "${SERVICE_NAME}-watchdog.timer" >/dev/null 2>&1
  ddns_timer_sync
  return 0
}
timers_stop() {
  systemctl stop "${SERVICE_NAME}-watchdog.timer" "${SERVICE_NAME}-ddns.timer" >/dev/null 2>&1
  return 0
}
autostart_set() {   # on | off
  load_conf || return 1
  local wd="${SERVICE_NAME}-watchdog.timer"
  if [[ $1 == on ]]; then
    systemctl enable "$SERVICE_NAME" >/dev/null 2>&1
    if [[ $WATCHDOG == yes ]]; then systemctl enable "$wd" >/dev/null 2>&1; else systemctl disable "$wd" >/dev/null 2>&1; fi
  else
    systemctl disable "$SERVICE_NAME" "$wd" >/dev/null 2>&1
  fi
  ddns_timer_sync
  return 0
}

# ---- pause / resume proxies (asked every time) -------------------------
proxy_pause() {
  [[ $ROLE == iran && -s $PROXY_STATE ]] || return 0
  local -a lines=()
  local line type a b url
  mapfile -t lines < <(grep -E '^(git\||runner$|apt$|docker$)' "$PROXY_STATE")
  (( ${#lines[@]} )) || return 0
  echo
  warn "These proxy settings point to the tunnel and will FAIL while it is stopped:"
  printf '   %s\n' "${lines[@]}"
  confirm "Pause (remove) them now and offer to restore them when the tunnel starts?" y || return 0
  install -d -m 700 "$CONF_DIR"
  printf '%s\n' "${lines[@]}" > "$PAUSED"; chmod 600 "$PAUSED"
  url=$(proxy_url)
  for line in "${lines[@]}"; do
    IFS='|' read -r type a b <<< "$line"
    case $type in
      git)    git_disable_user "$a" "$(user_home "$a")" "$b" "$url" ;;
      runner) [[ -f $RUNNER_DROPIN ]] && cp -a "$RUNNER_DROPIN" "$PAUSED_RUNNER"
              runner_remove_dropin; runner_installed && runner_restart ;;
      apt)    [[ -f $APT_CONF ]] && cp -a "$APT_CONF" "$PAUSED_APT"
              rm -f "$APT_CONF"; state_del "apt" ;;
      docker) [[ -f $DOCKER_DROPIN ]] && cp -a "$DOCKER_DROPIN" "$PAUSED_DOCKER"
              docker_remove_dropin; docker_installed && docker_restart ;;
    esac
  done
  ok "Proxy settings paused."
}

proxy_resume() {
  [[ -s $PAUSED ]] || return 0
  load_conf || return 0
  local -a lines=()
  local line type a b url
  echo; info "Paused proxy settings found:"; sed 's/^/   /' "$PAUSED"
  if ! tcp_open "$TUN_REMOTE" "$PROXY_PORT"; then
    warn "The Turkey proxy is not reachable yet (start the tunnel on the Turkey server too)."
  fi
  confirm "Restore these proxy settings now?" y || { info "Kept paused (you will be asked again next time you start)."; return 0; }
  mapfile -t lines < "$PAUSED"
  url=$(proxy_url)
  for line in "${lines[@]}"; do
    [[ -z $line ]] && continue
    IFS='|' read -r type a b <<< "$line"
    case $type in
      git)    git_enable_user "$a" "$(user_home "$a")" "$b" "$url" ;;
      runner) if [[ -f $PAUSED_RUNNER ]]; then
                mkdir -p "$RUNNER_DROPIN_DIR"; cp -a "$PAUSED_RUNNER" "$RUNNER_DROPIN"; chmod 644 "$RUNNER_DROPIN"
                systemctl daemon-reload; state_add "runner"; runner_restart
              fi ;;
      apt)    if [[ -f $PAUSED_APT ]]; then cp -a "$PAUSED_APT" "$APT_CONF"; chmod 644 "$APT_CONF"; state_add "apt"; fi ;;
      docker) if [[ -f $PAUSED_DOCKER ]]; then
                mkdir -p "$DOCKER_DROPIN_DIR"; cp -a "$PAUSED_DOCKER" "$DOCKER_DROPIN"; chmod 644 "$DOCKER_DROPIN"
                systemctl daemon-reload; state_add "docker"; docker_restart
              fi ;;
    esac
  done
  rm -f "$PAUSED" "$PAUSED_RUNNER" "$PAUSED_APT" "$PAUSED_DOCKER"
  ok "Proxy settings restored."
}

# ---- tunnel control menu -------------------------------------------------
tunnel_start() {
  load_conf || { warn "Not configured."; pause; return; }
  if is_active; then info "The tunnel is already running."; pause; return; fi
  info "Starting the tunnel..."
  if ! systemctl start "$SERVICE_NAME"; then
    err "Start failed:"; journalctl -u "$SERVICE_NAME" -n 8 --no-pager 2>/dev/null | sanitize; pause; return
  fi
  timers_start
  sleep 2
  if ping -c 2 -W 2 "$TUN_REMOTE" >/dev/null 2>&1; then ok "Tunnel is up and the peer answers."
  else warn "Peer not answering yet. Start the tunnel on the OTHER server too (both within ~1 minute)."; fi
  [[ $ROLE == iran ]] && proxy_resume
  pause
}

tunnel_stop() {
  load_conf || { warn "Not configured."; pause; return; }
  if ! is_active; then info "The tunnel is already stopped."; pause; return; fi
  echo
  warn "Stopping the tunnel will cut:"
  if [[ $ROLE == iran ]]; then
    echo "   - all forwarded ports (your client connections through Iran stop working)"
    echo "   - proxy access to Turkey (apt, Git, Docker pulls and gitlab-runner jobs that use it will fail)"
    echo "   - any gitlab-runner job that is running right now"
  else
    echo "   - the ports used by the Iran server, and the tinyproxy proxy"
  fi
  echo "   Nothing is deleted: settings, secret and port list are kept."
  confirm "Stop the tunnel now?" n || return
  [[ $ROLE == iran ]] && proxy_pause
  timers_stop
  if systemctl stop "$SERVICE_NAME"; then
    ok "Tunnel stopped (interface, firewall rules and encryption removed)."
    info "Autostart after reboot is: $(is_enabled && echo ON || echo OFF)"
  else
    err "Stop failed."
  fi
  pause
}

tunnel_restart() {
  load_conf || { warn "Not configured."; pause; return; }
  install_service
  if systemctl restart "$SERVICE_NAME"; then ok "Restarted."; timers_start; else err "Restart failed (journalctl -u $SERVICE_NAME)."; fi
  warn "IPsec sequence counters restart from 0. If the tunnel does not recover within ~2 minutes,"
  warn "restart it on the OTHER server as well (its watchdog usually does this by itself)."
  pause
}

autostart_toggle() {
  load_conf || { warn "Not configured."; pause; return; }
  if is_enabled; then
    confirm "Turn autostart OFF? After a reboot the tunnel will stay down until you start it here." n || return
    autostart_set off && ok "Autostart is OFF. (A running tunnel keeps running until you stop it.)"
  else
    autostart_set on && ok "Autostart is ON. The tunnel will start by itself after every reboot."
  fi
  pause
}

tunnel_control_menu() {
  load_conf || { warn "Not configured. Use option 1 first."; pause; return; }
  local c st au pz
  while true; do
    load_conf
    clear
    is_active && st="${GREEN}running${NC}" || st="${RED}stopped${NC}"
    is_enabled && au="${GREEN}ON${NC}" || au="${YELLOW}OFF${NC}"
    [[ -s $PAUSED ]] && pz="${YELLOW}yes${NC}" || pz="no"
    echo "======================================"
    echo "   Tunnel control"
    echo "======================================"
    echo -e " State: $st    Autostart after reboot: $au    Proxies paused: $pz"
    echo "--------------------------------------"
    echo " 1) Start tunnel"
    echo " 2) Stop tunnel"
    echo " 3) Restart tunnel"
    echo " 4) Autostart after reboot: turn ON / OFF"
    echo " 0) Back"
    echo "--------------------------------------"
    read -rp "Choice: " c
    case $c in
      1) tunnel_start ;; 2) tunnel_stop ;; 3) tunnel_restart ;; 4) autostart_toggle ;; 0) return ;;
    esac
  done
}

# ---- ports menu ------------------------------------------------------------
port_edit_src() {
  need_role iran || return
  clear
  echo "=== Edit allowed sources of a forwarded port ==="
  [[ -s $PORTS ]] || { echo "(no ports)"; pause; return; }
  nl -ba "$PORTS"; echo
  read -rp "Line number: " n
  if ! [[ $n =~ ^[0-9]+$ ]] || (( n < 1 )) || (( n > $(wc -l < "$PORTS") )); then err "Invalid number."; pause; return; fi
  echo "Examples: 203.0.113.7  |  198.51.100.0/24  |  home.example.net (DDNS)   -  comma separated"
  echo "Enter = everyone."
  local srcs s tmp
  read -rp "Allowed sources: " srcs
  srcs=${srcs// /}
  for s in ${srcs//,/ }; do valid_src "$s" || { err "Invalid source: $s"; pause; return; }; done
  tmp=$(mktemp)
  awk -v n="$n" -v s="$srcs" 'NR==n {print $1 (s != "" ? " " s : ""); next} {print}' "$PORTS" > "$tmp"
  install -m 600 "$tmp" "$PORTS"; rm -f "$tmp"
  fw_apply && ok "Updated."
  ddns_timer_sync
  pause
}

ports_menu() {
  load_conf || { warn "Not configured. Use option 1 first."; pause; return; }
  local c
  while true; do
    load_conf
    clear
    echo "======================================"
    if [[ $ROLE == iran ]]; then echo "   Forwarded ports (Iran)"; else echo "   Allowed ports (Turkey)"; fi
    echo "======================================"
    echo " 1) Add port"
    echo " 2) List ports"
    echo " 3) Remove port"
    [[ $ROLE == iran ]] && echo " 4) Edit allowed sources (IP / range / DDNS) of a port"
    echo " 0) Back"
    read -rp "Choice: " c
    case $c in
      1) port_add ;; 2) port_list ;; 3) port_del ;;
      4) [[ $ROLE == iran ]] && port_edit_src ;;
      0) return ;;
    esac
  done
}

# ---- self-test & speed test -------------------------------------------
ST_P=0; ST_W=0; ST_F=0
t_pass() { echo -e "  ${GREEN}[PASS]${NC} $*"; ST_P=$((ST_P+1)); }
t_warn() { echo -e "  ${YELLOW}[WARN]${NC} $*"; ST_W=$((ST_W+1)); }
t_fail() { echo -e "  ${RED}[FAIL]${NC} $*"; ST_F=$((ST_F+1)); }

self_test() {
  load_conf || { warn "Not configured."; pause; return; }
  ST_P=0; ST_W=0; ST_F=0
  clear
  echo "=== Security self-test ($ROLE) ==="
  local v out dev sp port srcs
  echo; echo "[Files]"
  [[ $(stat -c %a "$CONF_DIR") == 700 ]] && t_pass "$CONF_DIR is 700" || t_fail "$CONF_DIR is $(stat -c %a "$CONF_DIR") (want 700)"
  [[ $(stat -c %a "$CONF") == 600 ]]     && t_pass "gre.conf (holds the secret) is 600" || t_fail "gre.conf is $(stat -c %a "$CONF") (want 600)"

  echo; echo "[Tunnel]"
  if ! is_active; then
    t_warn "Tunnel is stopped (running checks skipped)."
    ip link show "$IFACE" >/dev/null 2>&1 && t_fail "$IFACE exists although the tunnel is stopped" || t_pass "No $IFACE interface (clean stop)"
    v=$(ip xfrm state 2>/dev/null | grep -c "reqid $REQID ")
    (( v == 0 )) && t_pass "No leftover IPsec states" || t_fail "$v leftover IPsec states"
    if iptables-save 2>/dev/null | grep -q -- "--comment $CMT"; then t_fail "Leftover firewall rules of this tool"; else t_pass "No leftover firewall rules"; fi
    echo; echo "Result: $ST_P passed, $ST_W warnings, $ST_F failed"; pause; return
  fi

  ip link show "$IFACE" >/dev/null 2>&1 && t_pass "Interface $IFACE exists (MTU $(cat /sys/class/net/$IFACE/mtu 2>/dev/null))" || t_fail "Interface $IFACE missing"
  v=$(ip xfrm state 2>/dev/null | grep -c "reqid $REQID ")
  (( v == 2 )) && t_pass "2 IPsec states (one per direction)" || t_fail "IPsec states: $v (expected 2)"
  v=$(ip xfrm policy 2>/dev/null | grep -c "reqid $REQID ")
  (( v == 2 )) && t_pass "2 IPsec policies" || t_fail "IPsec policies: $v (expected 2)"
  ipt -C INPUT -p gre -s "$REMOTE_IP" -m comment --comment "$CMT" -j DROP 2>/dev/null \
    && t_pass "Raw (unencrypted) GRE from the peer is dropped" || t_fail "Raw-GRE drop rule is missing"
  [[ $(ipt -S "$CH_IN" 2>/dev/null | tail -n1) == "-A $CH_IN -j DROP" ]] \
    && t_pass "Traffic entering from the tunnel is default-deny" || t_fail "$CH_IN does not end in DROP"
  [[ $(ipt -S "$CH_FWD" 2>/dev/null | tail -n1) == "-A $CH_FWD -j DROP" ]] \
    && t_pass "Forwarding through the tunnel is default-deny" || t_fail "$CH_FWD does not end in DROP"
  [[ $(sysctl -n "net.ipv4.conf.${IFACE}.rp_filter" 2>/dev/null) == 1 ]] \
    && t_pass "Reverse-path filter on $IFACE" || t_warn "rp_filter is not 1 on $IFACE"
  if [[ -r /sys/class/net/gre0/flags ]]; then
    v=$(( $(<"/sys/class/net/gre0/flags") ))
    (( v & 1 )) && t_warn "Fallback interface gre0 is UP (run: ip link set gre0 down)" || t_pass "Fallback interface gre0 is down"
  fi
  out=$(ping -c 3 -W 2 -q "$TUN_REMOTE" 2>&1)
  if grep -q ' 0% packet loss' <<< "$out"; then t_pass "Peer answers ping ($(awk -F/ '/^rtt/{print $5}' <<< "$out") ms avg)"
  else t_fail "Peer does not answer ping reliably"; fi
  v=$(awk '$2>0 && $1 ~ /^Xfrm(In(Error|BufferError|HdrError|NoStates|StateProtoError|StateModeError|StateSeqError|StateExpired|StateMismatch|StateInvalid|TmplMismatch|NoPols|PolBlock|PolError)|Out(Error|BundleGenError|BundleCheckError|NoStates|StateProtoError|StateModeError|StateSeqError|StateExpired|PolBlock|PolDead|PolError))$/ {printf "%s=%s ", $1, $2}' /proc/net/xfrm_stat 2>/dev/null)
  [[ -z $v ]] && t_pass "No IPsec error counters" || t_warn "IPsec counters since boot: $v"
  if command -v tcpdump >/dev/null 2>&1; then
    dev=$(ip -4 route get "$REMOTE_IP" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')
    if [[ -n $dev ]]; then
      ping -c 4 -i 0.5 -W 1 "$TUN_REMOTE" >/dev/null 2>&1 &
      out=$(timeout 6 tcpdump -nn -l -i "$dev" -c 1 "ip proto 47 and host $REMOTE_IP" 2>/dev/null)
      wait
      [[ -z $out ]] && t_pass "No raw GRE leaves $dev (only encrypted traffic)" || t_fail "RAW GRE seen on $dev - encryption is NOT protecting the tunnel!"
    fi
  else
    info "tcpdump not installed: raw-GRE leak test skipped (apt install tcpdump)."
  fi

  echo; echo "[Ports]"
  if [[ -s $PORTS ]]; then
    while read -r port srcs; do
      [[ -z $port ]] && continue
      if ! parse_ports "$port"; then t_fail "Invalid entry '$port' in ports.list"; continue; fi
      for sp in $(ssh_ports); do (( sp >= P_LO && sp <= P_HI )) && t_fail "Entry $port covers the SSH port $sp"; done
      (( PROXY_PORT >= P_LO && PROXY_PORT <= P_HI )) && t_fail "Entry $port covers the proxy port"
      (( ENC_UDP_PORT >= P_LO && ENC_UDP_PORT <= P_HI )) && t_fail "Entry $port covers the tunnel UDP port"
      if [[ $ROLE == iran && -z $srcs ]]; then t_warn "Port $port is open to EVERYONE (restrict it: Ports menu -> edit sources)"
      else t_pass "Port $port ${srcs:+restricted to: $srcs}"; fi
    done < "$PORTS"
  else
    info "No ports configured."
  fi

  echo; echo "[Role: $ROLE]"
  if [[ $ROLE == iran ]]; then
    [[ $(sysctl -n net.ipv4.ip_forward) == 1 ]] && t_pass "IP forwarding enabled (needed for port forwarding)" || t_fail "ip_forward is 0"
    ipt -C OUTPUT -d "$TUN_REMOTE" -p tcp --dport "$PROXY_PORT" -m comment --comment "$CMT" -j "$CH_OUT" 2>/dev/null \
      && t_pass "Only these users may use the Turkey proxy: $PROXY_USERS" || t_fail "Proxy user restriction is missing"
  else
    if state_has 'tinyproxy|managed'; then
      v=$(ss -ltnH "sport = :$PROXY_PORT" 2>/dev/null | awk '{print $4}' | sort -u)
      if [[ -z $v ]]; then t_warn "tinyproxy is not listening"
      elif [[ $v == "$TUN_LOCAL:$PROXY_PORT" ]]; then t_pass "Proxy listens ONLY on the tunnel address ($v)"
      else t_fail "Proxy listens on: $(echo $v) (must be only $TUN_LOCAL:$PROXY_PORT)"; fi
      ipt -C OUTPUT -m owner --uid-owner tinyproxy -m comment --comment "$CMT" -j "$CH_TP" 2>/dev/null \
        && t_pass "tinyproxy cannot reach loopback / private / metadata addresses" || t_fail "tinyproxy egress guard is missing"
      [[ $(systemctl is-enabled tinyproxy 2>/dev/null) == enabled ]] && t_warn "tinyproxy is enabled at boot (re-run Proxy install to fix)"
    else
      info "Proxy server not installed."
    fi
  fi
  if dash_enabled; then
    v=$(ss -ltnH "sport = :$WEB_PORT" 2>/dev/null | awk '{print $4}' | sort -u)
    [[ $v == "127.0.0.1:$WEB_PORT" ]] && t_pass "Dashboard listens only on 127.0.0.1" || t_fail "Dashboard listens on: $(echo $v)"
  fi
  echo; echo "Result: $ST_P passed, $ST_W warnings, $ST_F failed"
  (( ST_F )) && err "Fix the FAIL items above." || ok "No failures."
  pause
}

mbps() { [[ $1 =~ ^[0-9.]+$ ]] && awk -v v="$1" 'BEGIN{printf "%.2f MB/s (%.1f Mbit/s)", v/1048576, v*8/1000000}' || echo "failed"; }

speed_test() {
  need_role iran || return
  need_cmd curl || { pause; return; }
  clear
  echo "=== Speed test (downloads ~25 MB, twice) ==="
  is_active || { warn "The tunnel is stopped."; pause; return; }
  confirm "Continue?" y || return
  local url="https://speed.cloudflare.com/__down?bytes=25000000" via direct
  info "Through the Turkey proxy..."
  via=$(curl -s -o /dev/null -w '%{speed_download}' --max-time 60 -x "$(proxy_url)" "$url" 2>/dev/null)
  info "Direct from this server..."
  direct=$(curl -s -o /dev/null -w '%{speed_download}' --max-time 60 "$url" 2>/dev/null)
  echo
  echo "Via tunnel/proxy : $(mbps "$via")"
  echo "Direct           : $(mbps "$direct")"
  echo "(The proxy test needs the proxy enabled on Turkey. Client speed through port forwarding is not measured here.)"
  pause
}

selftest_menu() {
  local c
  while true; do
    clear
    echo "======================================"
    echo "   Self-test"
    echo "======================================"
    echo " 1) Security self-test"
    echo " 2) Speed test through the proxy (Iran)"
    echo " 0) Back"
    read -rp "Choice: " c
    case $c in 1) self_test ;; 2) speed_test ;; 0) return ;; esac
  done
}

# ---- read-only web dashboard (127.0.0.1 only) --------------------------
dash_enabled() { systemctl is-enabled --quiet gre-manager-dash.service 2>/dev/null; }

dash_write_py() {
  install -d -m 755 "$LIB_DIR"
  cat > "$DASH_PY.tmp" <<'PYEOF'
#!/usr/bin/env python3
"""gre-manager dashboard.
  collect  (root)         : writes /run/gre-manager/status.json (no secrets)
  serve PORT (unprivileged): read-only web UI on 127.0.0.1 only, Basic-auth
"""
import base64, grp, hashlib, hmac, http.server, json, os, re, subprocess, sys, time

CONF = "/etc/gre-manager/gre.conf"
PORTS = "/etc/gre-manager/ports.list"
STATE = "/etc/gre-manager/proxy.state"
RUN = "/run/gre-manager"
STATUS = RUN + "/status.json"
AUTH = "/etc/gre-manager-web/auth.sha256"
IFACE = "gre1"
REQID = "7391"
WEB_GROUP = "gre-dash"


def sh(args, timeout=6):
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout).stdout
    except Exception:
        return ""


def rd(path, default=""):
    try:
        with open(path) as f:
            return f.read().strip()
    except Exception:
        return default


def toint(v, d=0):
    try:
        return int(v)
    except Exception:
        return d


def read_conf():
    d = {}
    for line in rd(CONF).splitlines():
        m = re.match(r'^([A-Z_]+)="(.*)"$', line.strip())
        if m and m.group(1) != "ENC_SECRET":      # the secret is never read
            d[m.group(1)] = m.group(2)
    return d


def svc(name):
    return {"active": sh(["systemctl", "is-active", name]).strip() or "unknown",
            "enabled": sh(["systemctl", "is-enabled", name]).strip() or "unknown"}


def collect(version=""):
    c = read_conf()
    sd = "/sys/class/net/" + IFACE
    iface = {"exists": os.path.isdir(sd)}
    if iface["exists"]:
        iface["up"] = bool(int(rd(sd + "/flags", "0x0"), 16) & 1)
        iface["mtu"] = toint(rd(sd + "/mtu", "0"))
        for k in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets",
                  "rx_errors", "tx_errors", "rx_dropped", "tx_dropped"):
            iface[k] = toint(rd("%s/statistics/%s" % (sd, k), "0"))
    peer = c.get("TUN_REMOTE", "")
    ping = {"ok": False, "ms": None}
    if peer and iface["exists"]:
        m = re.search(r"time[=<]([\d.]+)", sh(["ping", "-c", "1", "-W", "2", peer], 5))
        if m:
            ping = {"ok": True, "ms": float(m.group(1))}
    st = sh(["ip", "xfrm", "state"])
    pol = sh(["ip", "xfrm", "policy"])
    xs = {}
    for line in rd("/proc/net/xfrm_stat").splitlines():
        p = line.split()
        if len(p) == 2 and toint(p[1]) > 0:
            xs[p[0]] = toint(p[1])
    ports = []
    for line in rd(PORTS).splitlines():
        p = line.split()
        if p:
            ports.append({"port": p[0], "sources": p[1] if len(p) > 1 else ""})
    pp = toint(c.get("PROXY_PORT", "3128"), 3128)
    lis = sorted({l.split()[3] for l in sh(["ss", "-ltnH", "sport = :%d" % pp]).splitlines()
                  if len(l.split()) > 3})
    ps = {"git": 0, "runner": False, "apt": False, "docker": False, "server": False}
    for line in rd(STATE).splitlines():
        if line.startswith("git|"):
            ps["git"] += 1
        elif line == "runner":
            ps["runner"] = True
        elif line == "apt":
            ps["apt"] = True
        elif line == "docker":
            ps["docker"] = True
        elif line == "tinyproxy|managed":
            ps["server"] = True
    s = {
        "ts": int(time.time()), "version": version, "role": c.get("ROLE", ""),
        "peer_ip": c.get("REMOTE_IP", ""), "tun_local": c.get("TUN_LOCAL", ""),
        "tun_remote": peer, "mtu_conf": toint(c.get("MTU", "0")),
        "enc_mode": c.get("ENC_MODE", ""), "udp_port": toint(c.get("ENC_UDP_PORT", "0")),
        "esn": c.get("ENC_ESN", ""), "watchdog_conf": c.get("WATCHDOG", ""),
        "tunnel": svc("gre-manager"), "watchdog": svc("gre-manager-watchdog.timer"),
        "iface": iface, "ping": ping,
        "xfrm": {"states": st.count("reqid %s " % REQID), "policies": pol.count("reqid %s " % REQID), "errors": xs},
        "ports": ports,
        "proxy": {"port": pp, "listening": lis, "state": ps,
                  "tinyproxy": svc("tinyproxy")["active"] if c.get("ROLE") == "turkey" else None},
        "sys": {"load": os.getloadavg()[0], "uptime": float(rd("/proc/uptime", "0 0").split()[0]),
                "conntrack": toint(rd("/proc/sys/net/netfilter/nf_conntrack_count", "0")),
                "conntrack_max": toint(rd("/proc/sys/net/netfilter/nf_conntrack_max", "0"))},
    }
    os.makedirs(RUN, exist_ok=True)
    os.chmod(RUN, 0o750)
    gid = -1
    try:
        gid = grp.getgrnam(WEB_GROUP).gr_gid
        os.chown(RUN, 0, gid)
    except KeyError:
        pass
    tmp = STATUS + ".tmp"
    with open(tmp, "w") as f:
        json.dump(s, f)
    os.chmod(tmp, 0o640)
    if gid >= 0:
        os.chown(tmp, 0, gid)
    os.replace(tmp, STATUS)


INDEX = r"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>GRE Manager</title>
<link rel="stylesheet" href="/app.css"></head><body>
<header><h1>GRE Manager</h1><span id="role" class="mut"></span><span id="pill" class="pill">...</span></header>
<main id="grid"></main><footer id="foot" class="mut"></footer><script src="/app.js"></script></body></html>"""

CSS = r""":root{--bg:#f4f5f8;--fg:#1b1f24;--card:#fff;--mut:#6b7380;--bd:#e3e6eb;--ok:#14935a;--warn:#c98a00;--bad:#d03a3a;--acc:#2f6fed}
@media (prefers-color-scheme:dark){:root{--bg:#0e1217;--fg:#e6e9ee;--card:#161b22;--mut:#8b94a3;--bd:#262d37;--ok:#3ccf86;--warn:#f0b429;--bad:#ff6b6b;--acc:#6ea0ff}}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--fg)}
header{display:flex;gap:12px;align-items:center;padding:16px 22px;border-bottom:1px solid var(--bd);background:var(--card)}
h1{font-size:18px;margin:0}h2{font-size:12px;letter-spacing:.08em;text-transform:uppercase;color:var(--mut);margin:0 0 10px}
.mut{color:var(--mut);font-size:13px}.pill{margin-left:auto;padding:4px 14px;border-radius:999px;font-weight:700;font-size:12px;background:var(--bd);color:var(--fg)}
.pill.ok{background:var(--ok);color:#fff}.pill.warn{background:var(--warn);color:#fff}.pill.bad{background:var(--bad);color:#fff}
main{display:grid;grid-template-columns:repeat(auto-fit,minmax(290px,1fr));gap:16px;padding:20px;max-width:1200px;margin:0 auto}
.card{background:var(--card);border:1px solid var(--bd);border-radius:14px;padding:16px 18px}
.row{display:flex;justify-content:space-between;gap:14px;padding:5px 0;border-bottom:1px dashed var(--bd)}.row:last-child{border-bottom:0}
.k{color:var(--mut)}.v{font-variant-numeric:tabular-nums;text-align:right;word-break:break-all}
.v.ok{color:var(--ok)}.v.warn{color:var(--warn)}.v.bad{color:var(--bad)}.mono{font-family:ui-monospace,Menlo,Consolas,monospace}
.spark{width:100%;height:60px;margin-top:8px}.spark polyline{fill:none;stroke-width:2}.spark .rx{stroke:var(--ok)}.spark .tx{stroke:var(--acc)}
.legend{font-size:12px;color:var(--mut);display:flex;gap:14px}footer{padding:14px 22px;text-align:center}"""

JS = r""""use strict";
const $=(id)=>document.getElementById(id);
function el(t,c,x){const e=document.createElement(t);if(c)e.className=c;if(x!==undefined)e.textContent=String(x);return e;}
function card(title){const c=el("section","card");c.appendChild(el("h2",null,title));return c;}
function row(c,k,v,cls){const r=el("div","row");r.appendChild(el("span","k",k));r.appendChild(el("span","v"+(cls?" "+cls:""),v));c.appendChild(r);}
function bytes(n){const u=["B","KB","MB","GB","TB"];let i=0;n=Number(n)||0;while(n>=1024&&i<4){n/=1024;i++;}return n.toFixed(i?1:0)+" "+u[i];}
function rate(b){return bytes(b)+"/s";}
function dur(s){s=Math.floor(s);const d=Math.floor(s/86400),h=Math.floor(s%86400/3600),m=Math.floor(s%3600/60);return (d?d+"d ":"")+h+"h "+m+"m";}
const NS="http://www.w3.org/2000/svg";
function spark(a,b){
  const svg=document.createElementNS(NS,"svg");svg.setAttribute("class","spark");svg.setAttribute("viewBox","0 0 200 60");svg.setAttribute("preserveAspectRatio","none");
  const mx=Math.max(1,...a,...b);
  [[a,"rx"],[b,"tx"]].forEach(([d,cl])=>{
    if(d.length<2)return;const pl=document.createElementNS(NS,"polyline");pl.setAttribute("class",cl);
    pl.setAttribute("points",d.map((v,i)=>(i*200/(d.length-1)).toFixed(1)+","+(58-v/mx*54).toFixed(1)).join(" "));svg.appendChild(pl);});
  return svg;}
let prev=null;const hrx=[],htx=[];let rxr=0,txr=0;
function render(s){
  const g=$("grid");g.replaceChildren();
  const i=s.iface||{},p=s.ping||{},x=s.xfrm||{},t=s.tunnel||{},pr=s.proxy||{};
  const running=t.active==="active",online=running&&i.exists&&i.up&&p.ok;
  const pill=$("pill");
  if(!running){pill.textContent="STOPPED";pill.className="pill warn";}
  else if(online){pill.textContent="ONLINE";pill.className="pill ok";}
  else{pill.textContent="DEGRADED";pill.className="pill bad";}
  $("role").textContent=(s.role||"").toUpperCase()+"  v"+(s.version||"?");
  if(prev&&s.ts>prev.ts){rxr=Math.max(0,(i.rx_bytes-prev.rx)/(s.ts-prev.ts));txr=Math.max(0,(i.tx_bytes-prev.tx)/(s.ts-prev.ts));hrx.push(rxr);htx.push(txr);if(hrx.length>60){hrx.shift();htx.shift();}}
  if(!prev||s.ts>prev.ts)prev={ts:s.ts,rx:i.rx_bytes||0,tx:i.tx_bytes||0};
  let c=card("Tunnel");
  row(c,"Service",t.active,running?"ok":"warn");
  row(c,"Autostart after reboot",t.enabled==="enabled"?"on":"off",t.enabled==="enabled"?"ok":"warn");
  row(c,"Watchdog",(s.watchdog||{}).active||"-");
  row(c,"Peer (public)",s.peer_ip||"-","mono");
  row(c,"Tunnel IPs",(s.tun_local||"-")+" -> "+(s.tun_remote||"-"),"mono");
  row(c,"Peer ping",p.ok?p.ms.toFixed(1)+" ms":(running?"no reply":"-"),p.ok?"ok":(running?"bad":""));
  row(c,"MTU",(i.mtu||"-")+" (config "+(s.mtu_conf||"-")+")");g.appendChild(c);
  c=card("Security");
  row(c,"Encryption","AES-GCM-128 / "+(s.enc_mode==="udp"?"ESP-in-UDP "+s.udp_port:"ESP"));
  row(c,"ESN",s.esn||"-");
  row(c,"IPsec SAs",x.states+" / 2",x.states===2?"ok":(running?"bad":""));
  row(c,"IPsec policies",x.policies+" / 2",x.policies===2?"ok":(running?"bad":""));
  const er=Object.keys(x.errors||{});
  row(c,"XFRM error counters",er.length?er.map(k=>k.replace("Xfrm","")+"="+x.errors[k]).join(", "):"none",er.length?"warn":"ok");g.appendChild(c);
  c=card("Traffic (gre1)");
  row(c,"Download",rate(rxr));row(c,"Upload",rate(txr));
  row(c,"Total received",bytes(i.rx_bytes));row(c,"Total sent",bytes(i.tx_bytes));
  row(c,"Errors / drops",((i.rx_errors||0)+(i.tx_errors||0))+" / "+((i.rx_dropped||0)+(i.tx_dropped||0)));
  c.appendChild(spark(hrx,htx));
  const lg=el("div","legend");lg.appendChild(el("span",null,"green: download"));lg.appendChild(el("span",null,"blue: upload"));c.appendChild(lg);g.appendChild(c);
  c=card(s.role==="iran"?"Forwarded ports":"Allowed ports");
  if(!(s.ports||[]).length)row(c,"(none)","");
  (s.ports||[]).forEach(o=>row(c,o.port,s.role==="iran"?(o.sources||"everyone"):"from tunnel",(s.role==="iran"&&!o.sources)?"warn":""));g.appendChild(c);
  c=card("Proxy");
  row(c,"Port",pr.port);
  row(c,"Listening",(pr.listening||[]).join(", ")||"no");
  if(s.role==="turkey"){row(c,"tinyproxy",pr.tinyproxy||"-",pr.tinyproxy==="active"?"ok":"");}
  else{const st=pr.state||{};row(c,"apt",st.apt?"enabled":"off");row(c,"gitlab-runner",st.runner?"enabled":"off");row(c,"docker",st.docker?"enabled":"off");row(c,"Git users",st.git||0);}
  g.appendChild(c);
  c=card("System");
  const sy=s.sys||{};
  row(c,"Load (1 min)",(sy.load||0).toFixed(2));row(c,"Uptime",dur(sy.uptime||0));
  row(c,"Connections",(sy.conntrack||0)+(sy.conntrack_max?" / "+sy.conntrack_max:""));g.appendChild(c);
  const age=Math.max(0,Math.floor(Date.now()/1000)-s.ts);
  $("foot").textContent="Read-only view. Data age: "+age+"s"+(age>60?"  (STALE: collector not running?)":"");
}
async function tick(){
  try{const r=await fetch("/api/status",{cache:"no-store"});if(!r.ok)throw new Error(r.status);render(await r.json());}
  catch(e){const p=$("pill");p.textContent="NO DATA";p.className="pill bad";}
}
tick();setInterval(tick,5000);"""

ALLOWED_HOSTS = ("127.0.0.1", "localhost")


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "gre-dash"
    sys_version = ""

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="text/plain; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy",
                         "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _authed(self):
        h = self.headers.get("Authorization", "")
        if not h.startswith("Basic "):
            return False
        try:
            user, _, pw = base64.b64decode(h[6:], validate=True).decode("utf-8").partition(":")
        except Exception:
            return False
        want = rd(AUTH).encode()
        got = hashlib.sha256(pw.encode()).hexdigest().encode()
        ok_user = hmac.compare_digest(user.encode(), b"admin")
        ok_pw = bool(want) and hmac.compare_digest(got, want)
        return ok_user and ok_pw

    def do_GET(self):
        host = (self.headers.get("Host") or "").split(":")[0].lower()
        if host not in ALLOWED_HOSTS:                 # DNS-rebinding protection
            return self._send(403, "forbidden")
        if not self._authed():
            time.sleep(1)                            # slow down guessing
            return self._send(401, "authentication required",
                              extra={"WWW-Authenticate": 'Basic realm="gre-manager", charset="UTF-8"'})
        path = self.path.split("?")[0]
        if path == "/":
            return self._send(200, INDEX, "text/html; charset=utf-8")
        if path == "/app.css":
            return self._send(200, CSS, "text/css; charset=utf-8")
        if path == "/app.js":
            return self._send(200, JS, "application/javascript; charset=utf-8")
        if path == "/api/status":
            data = rd(STATUS)
            if not data:
                return self._send(503, '{"error":"no data yet"}', "application/json")
            return self._send(200, data, "application/json")
        return self._send(404, "not found")


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "collect":
        collect(sys.argv[2] if len(sys.argv) > 2 else "")
    elif mode == "serve":
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), Handler)
        srv.daemon_threads = True
        srv.serve_forever()
    else:
        sys.exit("usage: dash.py collect [version] | serve PORT")
PYEOF
  install -m 644 -o root -g root "$DASH_PY.tmp" "$DASH_PY"
  rm -f "$DASH_PY.tmp"
}

dash_write_units() {
  local py; py=$(command -v python3)
  cat > "$DASH_SERVICE_FILE" <<EOF
[Unit]
Description=GRE Manager read-only dashboard (127.0.0.1 only)
After=network.target

[Service]
User=$WEB_USER
Group=$WEB_USER
ExecStart=$py $DASH_PY serve $WEB_PORT
Restart=on-failure
RestartSec=5s
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET
CapabilityBoundingSet=
SystemCallArchitectures=native
IPAddressDeny=any
IPAddressAllow=127.0.0.0/8
MemoryMax=128M

[Install]
WantedBy=multi-user.target
EOF
  cat > "$COLLECT_SERVICE_FILE" <<EOF
[Unit]
Description=GRE Manager status collector (root, writes no secrets)

[Service]
Type=oneshot
ExecStart=$py $DASH_PY collect $VERSION
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
EOF
  cat > "$COLLECT_TIMER_FILE" <<EOF
[Unit]
Description=GRE Manager status collector timer

[Timer]
OnBootSec=20s
OnUnitActiveSec=15s
AccuracySec=1s

[Install]
WantedBy=timers.target
EOF
  chmod 644 "$DASH_SERVICE_FILE" "$COLLECT_SERVICE_FILE" "$COLLECT_TIMER_FILE"
}

DASH_TOKEN=""
dash_set_token() {
  DASH_TOKEN=$(openssl rand -hex 24)
  install -d -m 750 -o root -g "$WEB_USER" "$WEB_DIR"
  printf '%s' "$DASH_TOKEN" | sha256sum | awk '{print $1}' > "$WEB_DIR/auth.sha256"
  chown root:"$WEB_USER" "$WEB_DIR/auth.sha256"; chmod 640 "$WEB_DIR/auth.sha256"
}

dash_show_access() {
  local sshp; sshp=$(ssh_ports | head -n1)
  echo
  echo "How to open the dashboard (from YOUR computer):"
  echo "   1) ssh -N -L ${WEB_PORT}:127.0.0.1:${WEB_PORT} -p ${sshp:-22} root@${LOCAL_IP}"
  echo "   2) open  http://127.0.0.1:${WEB_PORT}   in your browser"
  echo "   3) user: admin     password: the access token"
  echo "It listens on 127.0.0.1 only: nobody can reach it from the internet."
}

dash_enable() {
  load_conf || { warn "Not configured."; pause; return; }
  need_cmd python3 || { pause; return; }
  need_cmd openssl || { pause; return; }
  id "$WEB_USER" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "$WEB_USER"
  dash_write_py
  dash_set_token
  dash_write_units
  systemctl daemon-reload
  systemctl enable --now gre-manager-collect.timer gre-manager-dash.service >/dev/null 2>&1
  systemctl start gre-manager-collect.service >/dev/null 2>&1
  sleep 1
  if systemctl is-active --quiet gre-manager-dash.service; then
    ok "Dashboard is running (read-only, 127.0.0.1:$WEB_PORT)."
    echo -e "Access token (shown once): ${YELLOW}${DASH_TOKEN}${NC}"
    dash_show_access
  else
    err "Dashboard failed to start:"; journalctl -u gre-manager-dash -n 8 --no-pager 2>/dev/null | sanitize
  fi
  DASH_TOKEN=""
  pause
}

dash_remove_all() {
  systemctl disable --now gre-manager-dash.service gre-manager-collect.timer gre-manager-collect.service >/dev/null 2>&1
  rm -f "$DASH_SERVICE_FILE" "$COLLECT_SERVICE_FILE" "$COLLECT_TIMER_FILE" "$DASH_PY"
  rmdir "$LIB_DIR" 2>/dev/null
  rm -rf "$WEB_DIR" /run/gre-manager
  id "$WEB_USER" >/dev/null 2>&1 && userdel "$WEB_USER" >/dev/null 2>&1
  systemctl daemon-reload
}

dash_menu() {
  load_conf || { warn "Not configured. Use option 1 first."; pause; return; }
  local c p
  while true; do
    load_conf
    clear
    echo "======================================"
    echo "   Web dashboard (read-only)"
    echo "======================================"
    if dash_enabled; then
      echo -e " State: $(systemctl is-active gre-manager-dash.service)   Address: 127.0.0.1:$WEB_PORT (SSH tunnel only)"
    else
      echo " State: not installed"
    fi
    echo "--------------------------------------"
    echo " 1) Enable / reinstall dashboard"
    echo " 2) Show how to open it"
    echo " 3) Reset access token"
    echo " 4) Change dashboard port"
    echo " 5) Disable and remove dashboard"
    echo " 0) Back"
    read -rp "Choice: " c
    case $c in
      1) dash_enable ;;
      2) dash_enabled && dash_show_access || warn "Not installed."; pause ;;
      3) if dash_enabled; then
           dash_set_token; systemctl restart gre-manager-dash.service
           echo -e "New access token (shown once): ${YELLOW}${DASH_TOKEN}${NC}"; DASH_TOKEN=""
         else warn "Not installed."; fi; pause ;;
      4) dash_enabled || { warn "Install it first."; pause; continue; }
         read -rp "New port (1024-65535) [$WEB_PORT]: " p; p=${p:-$WEB_PORT}
         if valid_port_num "$p"; then
           conf_set WEB_PORT "$p"; load_conf; dash_write_units; systemctl daemon-reload
           systemctl restart gre-manager-dash.service; ok "Port changed to $p."
         else err "Invalid port."; fi; pause ;;
      5) confirm "Remove the dashboard completely?" n && { dash_remove_all; ok "Removed."; }; pause ;;
      0) return ;;
    esac
  done
}

offer_self_update() {
  local self; self=$(readlink -f "$0")
  [[ -f $BIN && -f $self && $self != "$BIN" ]] || return 0
  cmp -s "$self" "$BIN" && return 0
  warn "The installed command ($BIN) differs from this script (v$VERSION)."
  if confirm "Update the installed command to this version?" y; then
    install_binary "$self"
    if load_conf; then
      install_service
      info "Restart the tunnel (menu 3) on BOTH servers to apply the new firewall model."
    else
      warn "Existing config is pre-3.0 (unencrypted). Run option 1 (Setup) on BOTH servers."
    fi
    ok "Updated binary and systemd units."
    sleep 1
  fi
}

main_menu() {
  local c st au
  while true; do
    clear
    echo "======================================"
    echo "    GRE Tunnel Manager   v$VERSION"
    echo "======================================"
    if load_conf; then
      is_active && st="${GREEN}running${NC}" || st="${RED}stopped${NC}"
      is_enabled && au="on" || au="off"
      echo -e " Role: ${GREEN}$ROLE${NC}   Peer: $REMOTE_IP   MTU: $MTU"
      echo -e " State: $st   Autostart: ${CYAN}$au${NC}   Enc: ${CYAN}${ENC_MODE}${NC}   Watchdog: ${CYAN}${WATCHDOG:-yes}${NC}"
    else
      echo -e " ${YELLOW}Not configured${NC}"
    fi
    echo "--------------------------------------"
    echo " 1) Install / Setup tunnel"
    echo " 2) Status / Test"
    echo " 3) Tunnel control (Start / Stop / Autostart)"
    echo " 4) Ports (forward / allow / sources)"
    echo " 5) Change MTU (auto-detect)"
    echo " 6) Proxy (apt / Git / GitLab Runner / Docker)"
    echo " 7) Self-test (security audit, speed)"
    echo " 8) Web dashboard (read-only)"
    echo " 9) Panel / client setup help"
    echo "10) Security (secret, mode, watchdog)"
    echo "11) Uninstall (remove everything)"
    echo " 0) Exit"
    echo "--------------------------------------"
    read -rp "Choice: " c
    case $c in
      1) do_setup ;; 2) do_status ;; 3) tunnel_control_menu ;; 4) ports_menu ;;
      5) do_mtu ;; 6) proxy_menu ;; 7) selftest_menu ;; 8) dash_menu ;;
      9) do_help ;; 10) security_menu ;; 11) do_uninstall ;; 0) exit 0 ;; *) ;;
    esac
  done
}

usage() {
  cat <<EOF
GRE Tunnel Manager v$VERSION
Usage:
  gre-manager             open the interactive menu
  gre-manager --up        bring the tunnel up   (used by systemd)
  gre-manager --down      take the tunnel down  (used by systemd)
  gre-manager --watchdog  run health check      (used by systemd timer)
  gre-manager --ddns      refresh DDNS allowlist (used by systemd timer)
  gre-manager --version   show version
EOF
}

main() {
  case "$1" in
    --version|-v) echo "gre-manager $VERSION"; exit 0 ;;
    --help|-h)    usage; exit 0 ;;
  esac
  require_root
  case "$1" in
    --up)       tunnel_up;         exit $? ;;
    --down)     tunnel_down;       exit $? ;;
    --watchdog) do_watchdog_check; exit $? ;;
    --ddns)     do_ddns_refresh;   exit $? ;;
  esac
  offer_self_update
  main_menu
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
