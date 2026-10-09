#!/usr/bin/env bash
# =====================================================================
#  GRE Tunnel Manager  v2.0.0          (Ubuntu 20.04 / 22.04 / 24.04)
#
#  One script for BOTH servers. Pick the role when installing:
#    Iran   = entry/bridge server
#    Turkey = exit server (optional proxy server for Git / GitLab Runner)
#
#  Features
#    - GRE tunnel with systemd persistence (survives reboot)
#    - MTU auto-detection (with your confirmation) or manual entry
#    - Port forwarding Iran -> Turkey through the tunnel
#    - Optional proxy for Git and GitLab Runner through the tunnel
#    - Safe by design: backups, confirmations, conflict scanning,
#      and a full uninstall that reverts everything it changed
#
#  Usage:   sudo bash gre-manager.sh        (first time)
#           gre-manager                     (afterwards)
# =====================================================================

VERSION="2.0.0"

CONF_DIR="/etc/gre-manager"
CONF="$CONF_DIR/gre.conf"
PORTS="$CONF_DIR/ports.list"
PROXY_STATE="$CONF_DIR/proxy.state"
TP_BACKUP="$CONF_DIR/tinyproxy.conf.orig"

SERVICE_NAME="gre-manager"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
BIN="/usr/local/bin/gre-manager"
SYSCTL_FILE="/etc/sysctl.d/99-gre-manager.conf"
IFACE="gre1"
CHAIN="GREMGR_PRE"

TP_CONF="/etc/tinyproxy/tinyproxy.conf"
TP_DROPIN_DIR="/etc/systemd/system/tinyproxy.service.d"
TP_DROPIN="$TP_DROPIN_DIR/gre-manager.conf"

RUNNER_DROPIN_DIR="/etc/systemd/system/gitlab-runner.service.d"
RUNNER_DROPIN="$RUNNER_DROPIN_DIR/zz-gre-proxy.conf"
RUNNER_TOML="/etc/gitlab-runner/config.toml"

MTU_MIN=576
MTU_MAX=1476     # 1500 - 24 bytes GRE overhead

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
  if [[ $EUID -ne 0 ]]; then
    err "Please run as root (sudo -i)."
    exit 1
  fi
}

# confirm "question" [y|n]   -> returns 0 for yes
confirm() {
  local def=${2:-n} a hint="[y/N]"
  [[ $def == y ]] && hint="[Y/n]"
  read -rp "$1 $hint: " a
  a=${a:-$def}
  [[ $a =~ ^[Yy]([Ee][Ss])?$ ]]
}

valid_ip() {
  local ip=$1
  [[ $ip =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
  local -a o
  IFS=. read -ra o <<< "$ip"
  local x
  for x in "${o[@]}"; do (( 10#$x <= 255 )) || return 1; done
  return 0
}

valid_mtu() {
  [[ $1 =~ ^[0-9]+$ ]] && (( $1 >= MTU_MIN && $1 <= MTU_MAX ))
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
  # shellcheck disable=SC1090
  source "$CONF"
  MTU=${MTU:-1400}
  PROXY_PORT=${PROXY_PORT:-3128}
  [[ -n $ROLE && -n $LOCAL_IP && -n $REMOTE_IP ]]
}

# conf_set KEY VALUE : update or append a key in the config file
conf_set() {
  local k=$1 v=$2
  mkdir -p "$CONF_DIR"; touch "$CONF"
  if grep -q "^${k}=" "$CONF"; then
    sed -i "s|^${k}=.*|${k}=\"${v}\"|" "$CONF"
  else
    echo "${k}=\"${v}\"" >> "$CONF"
  fi
}

need_role() {   # need_role iran|turkey
  load_conf || { warn "Not configured yet. Use menu option 1 first."; pause; return 1; }
  if [[ $ROLE != "$1" ]]; then
    warn "This action is only for the ${1^^} server (this server is: ${ROLE^^})."
    pause; return 1
  fi
  return 0
}

tcp_open() { timeout 4 bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null; }

# http_code URL [PROXY] -> prints HTTP status code (000 on failure)
http_code() {
  if [[ -n $2 ]]; then
    curl -s -o /dev/null -w '%{http_code}' --max-time 12 -x "$2" "$1" 2>/dev/null
  else
    curl -s -o /dev/null -w '%{http_code}' --max-time 12 "$1" 2>/dev/null
  fi
}

proxy_url() { echo "http://${TUN_REMOTE}:${PROXY_PORT}"; }

state_add() {
  mkdir -p "$CONF_DIR"
  grep -qxF -- "$1" "$PROXY_STATE" 2>/dev/null || echo "$1" >> "$PROXY_STATE"
}
state_del() {
  [[ -f $PROXY_STATE ]] || return 0
  grep -vxF -- "$1" "$PROXY_STATE" > "$PROXY_STATE.tmp" || true
  mv "$PROXY_STATE.tmp" "$PROXY_STATE"
  [[ -s $PROXY_STATE ]] || rm -f "$PROXY_STATE"
}

ufw_active() { command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; }

# ---------------------------------------------------------------------
#  iptables helpers (idempotent)
# ---------------------------------------------------------------------
# ensure <table> <chain> <I|A> <rule...>   add rule only if missing
ensure() {
  local t=$1 c=$2 p=$3; shift 3
  iptables -t "$t" -C "$c" "$@" 2>/dev/null || iptables -t "$t" -"$p" "$c" "$@"
}
# remove <table> <chain> <rule...>        delete every copy of a rule
remove() {
  local t=$1 c=$2; shift 2
  while iptables -t "$t" -C "$c" "$@" 2>/dev/null; do
    iptables -t "$t" -D "$c" "$@"
  done
}

fw_apply() {
  ensure filter INPUT I -p gre -s "$REMOTE_IP" -j ACCEPT
  ensure filter INPUT I -i "$IFACE" -j ACCEPT

  if ufw_active; then
    ufw allow from "$REMOTE_IP" proto gre >/dev/null 2>&1
    ufw allow in on "$IFACE" >/dev/null 2>&1
  fi

  if [[ $ROLE == "iran" ]]; then
    sysctl -w net.ipv4.ip_forward=1 >/dev/null
    echo "net.ipv4.ip_forward=1" > "$SYSCTL_FILE"

    ensure filter FORWARD I -i "$IFACE" -j ACCEPT
    ensure filter FORWARD I -o "$IFACE" -j ACCEPT
    ensure nat POSTROUTING A -o "$IFACE" -j MASQUERADE
    ensure mangle FORWARD A -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu

    iptables -t nat -N "$CHAIN" 2>/dev/null
    iptables -t nat -F "$CHAIN"
    ensure nat PREROUTING I -j "$CHAIN"

    [[ -f $PORTS ]] || touch "$PORTS"
    local port
    while read -r port; do
      [[ -z $port ]] && continue
      iptables -t nat -A "$CHAIN" -p tcp --dport "$port" -j DNAT --to-destination "$TUN_REMOTE"
      iptables -t nat -A "$CHAIN" -p udp --dport "$port" -j DNAT --to-destination "$TUN_REMOTE"
    done < "$PORTS"
  fi
}

fw_remove() {
  remove filter INPUT -p gre -s "$REMOTE_IP" -j ACCEPT
  remove filter INPUT -i "$IFACE" -j ACCEPT
  remove filter FORWARD -i "$IFACE" -j ACCEPT
  remove filter FORWARD -o "$IFACE" -j ACCEPT
  remove nat POSTROUTING -o "$IFACE" -j MASQUERADE
  remove mangle FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu
  remove nat PREROUTING -j "$CHAIN"
  iptables -t nat -F "$CHAIN" 2>/dev/null
  iptables -t nat -X "$CHAIN" 2>/dev/null
  rm -f "$SYSCTL_FILE"
}

# ---------------------------------------------------------------------
#  Tunnel up / down (also called by systemd)
# ---------------------------------------------------------------------
tunnel_up() {
  load_conf || { err "Not configured yet."; return 1; }
  modprobe ip_gre 2>/dev/null || { err "Cannot load ip_gre module (OpenVZ/LXC VPS?)."; return 1; }
  if ip link show "$IFACE" >/dev/null 2>&1; then ip tunnel del "$IFACE" 2>/dev/null; fi
  ip tunnel add "$IFACE" mode gre local "$LOCAL_IP" remote "$REMOTE_IP" ttl 255 || return 1
  ip addr add "${TUN_LOCAL}/30" dev "$IFACE"
  ip link set "$IFACE" mtu "$MTU"
  ip link set "$IFACE" up
  fw_apply
  return 0
}

tunnel_down() {
  load_conf || return 0
  fw_remove
  if ip link show "$IFACE" >/dev/null 2>&1; then ip tunnel del "$IFACE" 2>/dev/null; fi
  return 0
}

# ---------------------------------------------------------------------
#  MTU detection
# ---------------------------------------------------------------------
# detect_mtu <peer public ip>
#   prints the recommended TUNNEL MTU on stdout (progress goes to stderr)
#   returns 1 if the peer does not answer ping
# shellcheck disable=SC1010
# (ping -M do = "do not fragment" flag, not a loop)
detect_mtu() {
  local ip=$1 lo=56 hi=1472 mid
  echo -n "    checking connectivity... " >&2
  if ! ping -M do -s 56 -c 2 -W 2 -q "$ip" >/dev/null 2>&1; then
    echo "no reply" >&2
    return 1
  fi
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
  local t=$(( lo + 28 - 24 ))     # path MTU = payload+28 ; GRE overhead = 24
  (( t > MTU_MAX )) && t=$MTU_MAX
  (( t < MTU_MIN )) && t=$MTU_MIN
  echo "$t"
}

# choose_mtu [default]  -> sets global MTU (needs $REMOTE_IP)
choose_mtu() {
  local cur=${1:-1400} c det m
  echo
  echo "Tunnel MTU"
  echo "  1) Auto-detect the best value (recommended)"
  echo "  2) Enter manually"
  echo "  3) Use the safe default ($cur)"
  read -rp "Choice [1]: " c
  c=${c:-1}
  case $c in
    1)
      info "Testing the path to $REMOTE_IP (can take up to ~30 seconds)..."
      if det=$(detect_mtu "$REMOTE_IP"); then
        ok "Best MTU for this direction: $det"
        info "Tip: run the detection on the OTHER server too and use the SMALLER value on both."
        read -rp "Press Enter to accept $det, or type another value: " m
        MTU=${m:-$det}
      else
        warn "Auto-detection failed (peer not answering ping / ICMP blocked). Using $cur."
        MTU=$cur
      fi ;;
    2)
      read -rp "MTU ($MTU_MIN-$MTU_MAX) [$cur]: " m
      MTU=${m:-$cur} ;;
    *)
      MTU=$cur ;;
  esac
  if ! valid_mtu "$MTU"; then
    warn "Value must be a number between $MTU_MIN and $MTU_MAX. Using $cur."
    MTU=$cur
  fi
}

# ---------------------------------------------------------------------
#  Install / setup
# ---------------------------------------------------------------------
install_service() {
  cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=GRE Tunnel Manager
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$BIN --up
ExecStop=$BIN --down

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable "$SERVICE_NAME" >/dev/null 2>&1
}

do_setup() {
  clear
  echo "=== Install / Setup GRE tunnel ==="
  local self
  self=$(readlink -f "$0")
  if [[ ! -f $self ]]; then
    err "Please save the script to a file and run it from there (not through a pipe)."
    pause; return
  fi

  if load_conf; then
    warn "A tunnel is already configured on this server (role: $ROLE)."
    confirm "Overwrite it?" n || return
  fi

  echo
  echo "Which server is THIS one?"
  echo "  1) Iran   (bridge)"
  echo "  2) Turkey (exit)"
  read -rp "Choice [1/2]: " r
  case $r in
    1) ROLE="iran";   TUN_LOCAL="10.10.10.1"; TUN_REMOTE="10.10.10.2" ;;
    2) ROLE="turkey"; TUN_LOCAL="10.10.10.2"; TUN_REMOTE="10.10.10.1" ;;
    *) err "Invalid choice."; pause; return ;;
  esac

  local auto_ip
  auto_ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}')
  read -rp "Public IP of THIS server [${auto_ip}]: " LOCAL_IP
  LOCAL_IP=${LOCAL_IP:-$auto_ip}
  valid_ip "$LOCAL_IP" || { err "Invalid IP."; pause; return; }

  if [[ $ROLE == "iran" ]]; then
    read -rp "Public IP of the TURKEY server: " REMOTE_IP
  else
    read -rp "Public IP of the IRAN server: " REMOTE_IP
  fi
  valid_ip "$REMOTE_IP" || { err "Invalid IP."; pause; return; }
  if [[ $REMOTE_IP == "$LOCAL_IP" ]]; then err "Both IPs are the same."; pause; return; fi

  MTU=1400
  choose_mtu 1400

  # remove the old manual service from earlier experiments, if present
  if [[ -f /etc/systemd/system/gre-tunnel.service ]]; then
    warn "Old 'gre-tunnel.service' found. Removing it."
    systemctl disable --now gre-tunnel.service >/dev/null 2>&1
    rm -f /etc/systemd/system/gre-tunnel.service
    systemctl daemon-reload
  fi

  mkdir -p "$CONF_DIR"
  cat > "$CONF" <<EOF
ROLE="$ROLE"
LOCAL_IP="$LOCAL_IP"
REMOTE_IP="$REMOTE_IP"
TUN_LOCAL="$TUN_LOCAL"
TUN_REMOTE="$TUN_REMOTE"
MTU="$MTU"
PROXY_PORT="3128"
EOF
  [[ -f $PORTS ]] || touch "$PORTS"

  if [[ $self != "$BIN" ]]; then
    cp "$self" "$BIN" && chmod +x "$BIN"
  fi

  install_service
  systemctl restart "$SERVICE_NAME"
  sleep 1

  if ip link show "$IFACE" >/dev/null 2>&1; then
    ok "Tunnel interface $IFACE is up (tunnel IP: $TUN_LOCAL, MTU: $MTU)."
    ok "It will start automatically after reboot."
    echo
    info "Now run this same script on the OTHER server."
    info "Then come back here and use 'Status / Test'."
    info "From now on you can just type:  gre-manager"
  else
    err "Tunnel was not created. Check: journalctl -u $SERVICE_NAME"
  fi
  pause
}

# ---------------------------------------------------------------------
#  Status / test
# ---------------------------------------------------------------------
do_status() {
  clear
  echo "=== Status / Test ==="
  load_conf || { warn "Not configured. Use option 1 first."; pause; return; }
  echo "Version        : $VERSION"
  echo "Role           : $ROLE"
  echo "This server IP : $LOCAL_IP"
  echo "Peer server IP : $REMOTE_IP"
  echo "Tunnel IPs     : $TUN_LOCAL (this)  <->  $TUN_REMOTE (peer)"
  echo "MTU            : $MTU"
  echo -n "Service        : "; systemctl is-active "$SERVICE_NAME"
  echo -n "Interface      : "
  if ip link show "$IFACE" >/dev/null 2>&1; then echo "$IFACE exists"; else echo "MISSING"; fi
  echo
  info "Pinging the other end of the tunnel ($TUN_REMOTE)..."
  if ping -c 3 -W 2 "$TUN_REMOTE"; then
    ok "Tunnel works."
  else
    err "No reply. Make sure the script is installed on BOTH servers and that GRE (protocol 47) is allowed by the provider firewall."
  fi
  echo
  if [[ $ROLE == "iran" ]]; then
    echo "Forwarded ports:"
    if [[ -s $PORTS ]]; then sed 's/^/  - /' "$PORTS"; else echo "  (none)"; fi
    echo
    echo -n "Proxy on Turkey ($TUN_REMOTE:$PROXY_PORT): "
    if tcp_open "$TUN_REMOTE" "$PROXY_PORT"; then echo "reachable"; else echo "not reachable (optional feature, see menu 8)"; fi
  else
    echo -n "Proxy server (tinyproxy) : "
    if ss -ltnH "sport = :$PROXY_PORT" 2>/dev/null | grep -q "$TUN_LOCAL"; then
      echo "listening on $TUN_LOCAL:$PROXY_PORT"
    else
      echo "not running (optional feature, see menu 8)"
    fi
  fi
  pause
}

# ---------------------------------------------------------------------
#  Port forwarding (Iran only)
# ---------------------------------------------------------------------
port_add() {
  need_role iran || return
  clear
  echo "=== Add forwarded port ==="
  echo "Connections to this port on the Iran server are sent through the tunnel"
  echo "to the SAME port on the Turkey server."
  echo "Use the port of your Turkey panel inbound (e.g. 8443). A range like 8000:8100 also works."
  warn "Do NOT use your SSH port or your Iran panel port, or you will lose access to them."
  echo
  read -rp "Port: " p
  if ! [[ $p =~ ^[0-9]+(:[0-9]+)?$ ]]; then err "Invalid port."; pause; return; fi
  if [[ $p == "22" ]]; then err "Port 22 is blocked in this script to protect your SSH."; pause; return; fi
  local sshp s
  sshp=$(ss -tlnpH 2>/dev/null | awk '/sshd/ {n=split($4,a,":"); print a[n]}' | sort -u)
  for s in $sshp; do
    if [[ $p == "$s" ]]; then err "That is your SSH port ($s). Refused."; pause; return; fi
  done
  if grep -qx "$p" "$PORTS" 2>/dev/null; then warn "Already added."; pause; return; fi
  echo "$p" >> "$PORTS"
  fw_apply
  ok "Port $p (TCP+UDP) is now forwarded to $TUN_REMOTE:$p"
  info "Also open this port in your Iran VPS provider firewall panel, if it has one."
  pause
}

port_list() {
  need_role iran || return
  clear
  echo "=== Forwarded ports ==="
  if [[ -s $PORTS ]]; then nl -ba "$PORTS"; else echo "(none)"; fi
  echo
  echo "Active NAT rules:"
  iptables -t nat -S "$CHAIN" 2>/dev/null || echo "(chain not active)"
  pause
}

port_del() {
  need_role iran || return
  clear
  echo "=== Remove forwarded port ==="
  if ! [[ -s $PORTS ]]; then echo "(none)"; pause; return; fi
  nl -ba "$PORTS"
  echo
  read -rp "Line number to remove: " n
  if ! [[ $n =~ ^[0-9]+$ ]] || (( n < 1 )) || (( n > $(wc -l < "$PORTS") )); then
    err "Invalid number."; pause; return
  fi
  sed -i "${n}d" "$PORTS"
  fw_apply
  ok "Removed."
  pause
}

# ---------------------------------------------------------------------
#  Restart / MTU
# ---------------------------------------------------------------------
do_restart() {
  load_conf || { warn "Not configured."; pause; return; }
  systemctl restart "$SERVICE_NAME" && ok "Restarted." || err "Restart failed."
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
  warn "Set the SAME value on the other server too."
  pause
}

# =====================================================================
#  GIT / GITLAB-RUNNER PROXY
# =====================================================================

# ---------- helpers ----------
user_home() { getent passwd "$1" | cut -d: -f6; }

# git_as <user> <home> <git args...>   run git as a user with that user's HOME
git_as() {
  local u=$1 h=$2; shift 2
  if [[ $u == "$(id -un)" ]]; then
    HOME="$h" GIT_TERMINAL_PROMPT=0 git "$@"
  else
    runuser -u "$u" -- env HOME="$h" GIT_TERMINAL_PROMPT=0 git "$@"
  fi
}

DOMAIN=""
ask_domain() {
  local d
  read -rp "GitLab domain [gitlab.com]: " d
  d=${d:-gitlab.com}
  if ! [[ $d =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]]; then
    err "Invalid domain name."; return 1
  fi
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
       if id "$u" >/dev/null 2>&1; then SEL_USERS=("$u"); else err "No such user."; fi ;;
  esac
  (( ${#SEL_USERS[@]} )) || { warn "Nothing selected."; return 1; }
  return 0
}

# git_domain_keys <user> <home> <domain>  -> prints "key<TAB>value" for every
# per-URL proxy key of that domain (any spelling: with/without trailing slash)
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

git_enable_user() {   # <user> <home> <domain> <proxy-url>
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
    else other=1; warn "Existing proxy found: $k = $v"
    fi
  done

  if (( canonical )); then
    ok "Already configured: $d -> $url"
    state_add "git|$u|$d"
    return 0
  fi
  if (( other )); then
    echo "The old setting(s) above will be replaced (backup is made first)."
    confirm "Replace them?" n || { info "Skipped $u."; return 0; }
  fi
  if [[ -f $gf ]]; then
    local bk
    bk="$gf.gre-backup-$(date +%Y%m%d-%H%M%S)"
    cp -a "$gf" "$bk" && info "Backup saved: $bk"
  fi
  for line in "${found[@]}"; do
    [[ -z $line ]] && continue
    k=${line%%$'\t'*}
    git_as "$u" "$h" config --global --unset-all "$k"
  done
  if git_as "$u" "$h" config --global "$key" "$url"; then
    ok "Git proxy set for $u:  $d  ->  $url"
    state_add "git|$u|$d"
  else
    err "Failed to write Git config for $u."; return 1
  fi
  if git_as "$u" "$h" config --global --get http.proxy >/dev/null 2>&1; then
    warn "User $u also has a global 'http.proxy' (applies to ALL sites). It was NOT touched."
  fi
  return 0
}

git_disable_user() {   # <user> <home> <domain> <proxy-url>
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
  b=$(ls -1 "$h"/.gitconfig.gre-backup-* 2>/dev/null | tail -n1)
  [[ -n $b ]] && info "An older backup exists: $b  (restore with: cp $b $h/.gitconfig)"
  return 0
}

# ---------- Git: enable / disable ----------
git_enable() {
  need_role iran || return
  need_cmd git  || { pause; return; }
  need_cmd curl || { pause; return; }
  clear
  echo "=== Enable proxy for Git ==="
  cat <<'EOF'
This makes Git use the proxy on the Turkey server (through the tunnel),
but ONLY for the GitLab domain you choose. All other Git traffic and the
rest of the server are not affected.

Note: it works for HTTPS remotes (https://gitlab.com/...). SSH remotes
(git@gitlab.com:...) do not use this proxy.
EOF
  echo
  ask_domain || { pause; return; }
  local url code
  url=$(proxy_url)
  info "Testing the proxy ($url) against https://$DOMAIN ..."
  code=$(http_code "https://$DOMAIN" "$url")
  if [[ $code =~ ^[23] ]]; then
    ok "Proxy works (HTTP $code)."
  else
    err "Proxy test failed (HTTP $code)."
    echo "  Did you install the proxy server on the Turkey server? (menu 8 on Turkey)"
    confirm "Apply the setting anyway?" n || { pause; return; }
  fi
  echo
  pick_users || { pause; return; }
  local u
  for u in "${SEL_USERS[@]}"; do
    git_enable_user "$u" "$(user_home "$u")" "$DOMAIN" "$url"
  done
  echo
  read -rp "Optional: paste a repo HTTPS URL to test (Enter to skip): " r
  if [[ -n $r ]]; then
    for u in "${SEL_USERS[@]}"; do
      info "Testing as $u ..."
      if timeout 40 bash -c "$(declare -f git_as); git_as '$u' '$(user_home "$u")' ls-remote '$r' HEAD" 2>/tmp/gre-git-test.err; then
        ok "Repository reachable as $u."
      else
        err "ls-remote failed as $u:"; tail -n 3 /tmp/gre-git-test.err
        info "An authentication error means the proxy works but the repo is private (use a token)."
      fi
    done
    rm -f /tmp/gre-git-test.err
  fi
  pause
}

git_disable() {
  need_role iran || return
  need_cmd git || { pause; return; }
  clear
  echo "=== Disable proxy for Git ==="
  echo "Only settings that point to this tool's proxy are removed."
  echo
  ask_domain || { pause; return; }
  pick_users || { pause; return; }
  local url u; url=$(proxy_url)
  for u in "${SEL_USERS[@]}"; do
    git_disable_user "$u" "$(user_home "$u")" "$DOMAIN" "$url"
  done
  pause
}

# ---------- GitLab Runner ----------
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
    rm -f "$RUNNER_DROPIN"
    rmdir "$RUNNER_DROPIN_DIR" 2>/dev/null
    systemctl daemon-reload
    ok "Removed $RUNNER_DROPIN"
  else
    info "No runner proxy file from this tool."
  fi
  state_del "runner"
}

runner_enable() {
  need_role iran || return
  need_cmd curl || { pause; return; }
  clear
  echo "=== Enable proxy for GitLab Runner ==="
  if ! runner_installed; then
    err "gitlab-runner service not found on this server."; pause; return
  fi
  cat <<'EOF'
This adds a small systemd file so the gitlab-runner service (and every job
it runs with the "shell" executor) uses the proxy on the Turkey server.
It is added as a separate file and never edits your existing config.
EOF
  echo
  if [[ -f $RUNNER_TOML ]]; then
    local ex
    ex=$(grep -E '^[[:space:]]*executor[[:space:]]*=' "$RUNNER_TOML" | sort -u | tr -s ' ')
    echo "Detected executor(s):"; echo "$ex" | sed 's/^/   /'
    if echo "$ex" | grep -qE '"(docker|docker\+machine|docker-autoscaler|kubernetes)"'; then
      warn "Docker/Kubernetes executors do NOT inherit the service environment."
      warn "For those, add the proxy to 'environment' in config.toml or to CI variables (see README)."
    fi
    local envl
    envl=$(grep -niE '^[[:space:]]*environment[[:space:]]*=.*proxy' "$RUNNER_TOML")
    if [[ -n $envl ]]; then
      warn "config.toml already sets proxy variables for jobs (these override the service setting):"
      echo "$envl" | sed 's/^/   /'
      echo "   Edit them manually if they point to an old/dead proxy."
    fi
  fi
  local f others=()
  for f in "$RUNNER_DROPIN_DIR"/*.conf; do
    if [[ -f $f && $f != "$RUNNER_DROPIN" ]] && grep -qi proxy "$f"; then others+=("$f"); fi
  done
  if (( ${#others[@]} )); then
    warn "Other systemd files with proxy settings exist:"
    for f in "${others[@]}"; do echo "   $f"; grep -i proxy "$f" | sed 's/^/      /'; done
    info "The file created here is loaded LAST, so it takes priority."
  fi
  echo
  local url code
  url=$(proxy_url)
  info "Testing the proxy ($url) ..."
  code=$(http_code "https://gitlab.com" "$url")
  if [[ $code =~ ^[23] ]]; then ok "Proxy works (HTTP $code)."
  else
    err "Proxy test failed (HTTP $code). Is the proxy server installed on Turkey?"
    confirm "Apply anyway?" n || { pause; return; }
  fi
  echo
  echo "Optional: hosts that must NOT use the proxy (comma separated, e.g. an internal"
  echo "Iranian site: repo.example.ir,10.0.0.5). Press Enter for none."
  local extra no_proxy="localhost,127.0.0.1,::1"
  read -rp "NO_PROXY extra: " extra
  if [[ -n $extra ]]; then
    if [[ $extra =~ ^[A-Za-z0-9.,_*:/-]*$ ]]; then no_proxy="$no_proxy,$extra"
    else warn "Invalid characters, ignoring the extra list."; fi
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
  systemctl daemon-reload
  state_add "runner"
  ok "Created $RUNNER_DROPIN"
  runner_restart
  echo
  info "Check:  systemctl show gitlab-runner -p Environment"
  info "Also make sure the 'gitlab-runner' Linux user has the Git proxy (menu: Enable proxy for Git)."
  pause
}

runner_disable() {
  need_role iran || return
  clear
  echo "=== Disable proxy for GitLab Runner ==="
  runner_remove_dropin
  if runner_installed; then runner_restart; fi
  pause
}

# ---------- Scan for existing / conflicting settings ----------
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
    echo; echo "[gitlab-runner systemd files]"
    grep -Hi proxy "$RUNNER_DROPIN_DIR"/*.conf /etc/systemd/system/gitlab-runner.service 2>/dev/null || echo "  (none)"
    echo; echo "[gitlab-runner config.toml]"
    grep -niE 'proxy|executor' "$RUNNER_TOML" 2>/dev/null || echo "  (none)"
    h=$(user_home gitlab-runner)
    if [[ -n $h && -d $h/builds ]]; then
      echo; echo "[Repositories in the runner build directory with a proxy]"
      local hit=0
      while IFS= read -r f; do
        if grep -qi proxy "$f" 2>/dev/null; then echo "  $f"; grep -i proxy "$f" | sed 's/^/      /'; hit=1; fi
      done < <(timeout 15 find "$h/builds" -maxdepth 8 -path '*/.git/config' 2>/dev/null)
      (( hit )) || echo "  (none)"
    fi
  } | tee "$tmp"

  echo
  echo "--- Analysis ---"
  local p port any=0
  for p in $(grep -oE '(127\.0\.0\.1|localhost):[0-9]+' "$tmp" | sort -u); do
    any=1
    port=${p##*:}
    if [[ -n $(ss -ltnH "sport = :$port" 2>/dev/null) ]]; then
      info "$p : a program is listening (looks alive)."
    else
      warn "$p : NOTHING is listening. This proxy is dead and will make Git/CI fail with 'Failed to connect'."
      echo "      Use 'Enable proxy for Git' / 'Enable proxy for GitLab Runner' to replace it."
    fi
  done
  (( any )) || info "No local (127.0.0.1) proxy addresses found."
  rm -f "$tmp"
  pause
}

# ---------- Proxy SERVER on Turkey (tinyproxy) ----------
tp_installed() { command -v tinyproxy >/dev/null 2>&1 && [[ -f $TP_CONF ]]; }

proxy_server_install() {
  need_role turkey || return
  clear
  echo "=== Install / enable proxy server (Turkey) ==="
  cat <<EOF
This installs 'tinyproxy' (a tiny HTTP proxy) and configures it to:
  - listen ONLY on the tunnel address  $TUN_LOCAL:$PROXY_PORT
  - accept connections ONLY from the Iran server ($TUN_REMOTE)
So it is invisible and unusable from the public internet.
Your original tinyproxy config (if any) is backed up first.
EOF
  echo
  local listener
  listener=$(ss -ltnpH "sport = :$PROXY_PORT" 2>/dev/null)
  if [[ -n $listener && $listener != *tinyproxy* ]]; then
    err "Port $PROXY_PORT is already used by another program:"
    echo "$listener"; pause; return
  fi
  confirm "Continue?" y || return

  if ! tp_installed; then
    info "Installing tinyproxy..."
    apt-get update -qq && apt-get install -y tinyproxy >/dev/null 2>&1
    if ! tp_installed; then err "tinyproxy installation failed."; pause; return; fi
    state_add "tinyproxypkg|installed"
  fi

  if ! grep -q '^# gre-manager managed' "$TP_CONF"; then
    [[ -f $TP_BACKUP ]] || cp -a "$TP_CONF" "$TP_BACKUP"
    echo "# gre-manager managed" >> "$TP_CONF"
    info "Original config backed up to $TP_BACKUP"
  fi

  if grep -qE '^Port[[:space:]]' "$TP_CONF"; then
    sed -i -E "s/^Port[[:space:]].*/Port ${PROXY_PORT}/" "$TP_CONF"
  else echo "Port ${PROXY_PORT}" >> "$TP_CONF"; fi

  if grep -qE '^#?Listen[[:space:]]' "$TP_CONF"; then
    sed -i -E "s/^#?Listen[[:space:]].*/Listen ${TUN_LOCAL}/" "$TP_CONF"
  else echo "Listen ${TUN_LOCAL}" >> "$TP_CONF"; fi

  if ! grep -qE "^Allow[[:space:]]+${TUN_REMOTE//./\\.}\$" "$TP_CONF"; then
    echo "Allow ${TUN_REMOTE}" >> "$TP_CONF"
  fi

  # start only after the tunnel is up
  mkdir -p "$TP_DROPIN_DIR"
  cat > "$TP_DROPIN" <<EOF
[Unit]
After=${SERVICE_NAME}.service
Requires=${SERVICE_NAME}.service
EOF
  systemctl daemon-reload
  systemctl enable tinyproxy >/dev/null 2>&1
  systemctl restart tinyproxy
  sleep 1

  if ss -ltnH "sport = :$PROXY_PORT" 2>/dev/null | grep -q "$TUN_LOCAL"; then
    state_add "tinyproxy|managed"
    ok "Proxy server is running on $TUN_LOCAL:$PROXY_PORT (only reachable through the tunnel)."
    echo
    info "Next: on the IRAN server open this menu -> 'Test proxy connection',"
    info "then 'Enable proxy for Git' and 'Enable proxy for GitLab Runner'."
  else
    err "tinyproxy did not start correctly. Details:"
    journalctl -u tinyproxy -n 8 --no-pager 2>/dev/null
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
    grep -E '^(Port|Listen|Allow)[[:space:]]' "$TP_CONF" | sed 's/^/   /'
  fi
  pause
}

# non-interactive removal (also used by uninstall)
tp_remove_core() {
  rm -f "$TP_DROPIN"
  if [[ -f $TP_DROPIN_DIR/override.conf ]] && grep -q "${SERVICE_NAME}.service" "$TP_DROPIN_DIR/override.conf"; then
    rm -f "$TP_DROPIN_DIR/override.conf"
  fi
  rmdir "$TP_DROPIN_DIR" 2>/dev/null
  if grep -qxF 'tinyproxypkg|installed' "$PROXY_STATE" 2>/dev/null; then
    systemctl disable --now tinyproxy >/dev/null 2>&1
    apt-get purge -y tinyproxy >/dev/null 2>&1
    ok "tinyproxy removed (it was installed by this tool)."
    state_del "tinyproxypkg|installed"
  else
    if [[ -f $TP_BACKUP ]]; then
      cp -a "$TP_BACKUP" "$TP_CONF" && ok "Original tinyproxy config restored."
      rm -f "$TP_BACKUP"
    fi
    systemctl daemon-reload
    systemctl try-restart tinyproxy >/dev/null 2>&1
  fi
  systemctl daemon-reload
  state_del "tinyproxy|managed"
}

proxy_server_remove() {
  need_role turkey || return
  clear
  echo "=== Remove proxy server (Turkey) ==="
  echo "If tinyproxy was installed by this tool it will be uninstalled; otherwise"
  echo "your original configuration is restored."
  confirm "Continue?" n || return
  tp_remove_core
  pause
}

# ---------- Proxy: test + help + submenu ----------
proxy_test() {
  need_role iran || return
  need_cmd curl || { pause; return; }
  clear
  echo "=== Test proxy connection ==="
  ask_domain || { pause; return; }
  local url direct via
  url=$(proxy_url)
  echo "Proxy: $url"
  echo -n "Tunnel to proxy port : "
  if tcp_open "$TUN_REMOTE" "$PROXY_PORT"; then echo "open"; else echo "CLOSED"; fi
  direct=$(http_code "https://$DOMAIN")
  via=$(http_code "https://$DOMAIN" "$url")
  echo "Direct   -> https://$DOMAIN : HTTP $direct"
  echo "Via proxy-> https://$DOMAIN : HTTP $via"
  echo
  if [[ $via =~ ^[23] ]]; then
    ok "The proxy works."
    [[ $direct == "403" || $direct == "000" ]] && info "Direct access is blocked/failing, so using the proxy is the right choice."
  elif [[ $via == "403" ]]; then
    warn "The proxy answered but the site still refused (403). Try another GitLab domain."
  else
    err "The proxy does not work. Make sure it is installed on the Turkey server and the tunnel is up."
  fi
  pause
}

proxy_help() {
  clear
  load_conf || { warn "Not configured."; pause; return; }
  echo "=== Git / GitLab Runner proxy - how it works ==="
  cat <<EOF

Goal: Git and CI jobs on the IRAN server reach GitLab through the TURKEY
server, over the tunnel, when direct access is blocked (HTTP 403).

Step 1 (TURKEY server):   menu 8 -> "Install / enable proxy server"
Step 2 (IRAN server):     menu 8 -> "Test proxy connection"
Step 3 (IRAN server):     menu 8 -> "Enable proxy for Git"
                          choose "Both root and gitlab-runner"
Step 4 (IRAN server):     menu 8 -> "Enable proxy for GitLab Runner"
Step 5:                   Retry your pipeline.

If Git still says "Failed to connect to 127.0.0.1 port ...":
   an OLD proxy setting exists. Use "Scan for existing proxy settings";
   it shows where the old setting is and replaces it safely.

Notes
 - Use HTTPS repository URLs (SSH remotes do not use this proxy).
 - Everything here can be undone from the same menu or by Uninstall.
 - Proxy address used: http://${TUN_REMOTE}:${PROXY_PORT} (visible only inside the tunnel).
EOF
  pause
}

proxy_menu() {
  load_conf || { warn "Not configured. Use option 1 first."; pause; return; }
  while true; do
    clear
    echo "======================================"
    echo "   Git / GitLab Runner proxy  ($ROLE)"
    echo "======================================"
    if [[ $ROLE == "turkey" ]]; then
      echo " 1) Install / enable proxy server"
      echo " 2) Proxy server status"
      echo " 3) Remove proxy server"
      echo " 4) Help"
      echo " 0) Back"
      echo "--------------------------------------"
      read -rp "Choice: " c
      case $c in
        1) proxy_server_install ;;
        2) proxy_server_status ;;
        3) proxy_server_remove ;;
        4) proxy_help ;;
        0) return ;;
      esac
    else
      echo " 1) Test proxy connection"
      echo " 2) Enable proxy for Git"
      echo " 3) Disable proxy for Git"
      echo " 4) Enable proxy for GitLab Runner"
      echo " 5) Disable proxy for GitLab Runner"
      echo " 6) Scan for existing proxy settings"
      echo " 7) Help"
      echo " 0) Back"
      echo "--------------------------------------"
      read -rp "Choice: " c
      case $c in
        1) proxy_test ;;
        2) git_enable ;;
        3) git_disable ;;
        4) runner_enable ;;
        5) runner_disable ;;
        6) proxy_scan ;;
        7) proxy_help ;;
        0) return ;;
      esac
    fi
  done
}

# revert everything recorded in the state file (used by uninstall)
proxy_revert_all() {
  [[ -s $PROXY_STATE ]] || return 0
  load_conf || return 0
  info "Reverting proxy settings applied by this tool..."
  local type a b url
  url=$(proxy_url)
  while IFS='|' read -r type a b; do
    case $type in
      git)       git_disable_user "$a" "$(user_home "$a")" "$b" "$url" ;;
      runner)    runner_remove_dropin
                 if runner_installed; then runner_restart; fi ;;
      tinyproxy) tp_remove_core ;;
    esac
  done < "$PROXY_STATE"
}

# ---------------------------------------------------------------------
#  Panel / client help
# ---------------------------------------------------------------------
do_help() {
  clear
  load_conf || { warn "Not configured."; pause; return; }
  echo "=== Panel / client setup help ==="
  cat <<'EOF'

To route your Windows PC's internet through the tunnel:

1) On the TURKEY server's panel (3x-ui):
   Add an inbound (e.g. vless + tcp + reality) on a free port, for example 8443.

2) On the IRAN server, run this script -> 'Add forwarded port' -> same port (8443).

3) In the Windows client (v2rayN / Nekoray):
   Import the link from the TURKEY panel, then change ONLY the address to the IRAN IP.
EOF
  if [[ $ROLE == "iran" ]]; then echo "   -> Iran IP: $LOCAL_IP"; else echo "   -> Iran IP: $REMOTE_IP"; fi
  cat <<'EOF'

4) Test: open ifconfig.me in the browser. It should show the TURKEY IP.

For Git / GitLab CI on the Iran server use menu 8 (proxy).
EOF
  pause
}

# ---------------------------------------------------------------------
#  Uninstall
# ---------------------------------------------------------------------
do_uninstall() {
  clear
  echo "=== Uninstall ==="
  load_conf || warn "No config found; cleaning anything left over."
  warn "This removes the tunnel, firewall rules, port list and the systemd service."
  read -rp "Type 'yes' to continue: " a
  [[ $a == "yes" ]] || return

  if [[ -s $PROXY_STATE ]]; then
    echo
    echo "Proxy settings applied by this tool were found:"
    sed 's/^/   /' "$PROXY_STATE"
    if confirm "Remove them too? (recommended, otherwise Git/Runner keep pointing to a dead proxy)" y; then
      proxy_revert_all
    fi
  fi

  tunnel_down
  systemctl disable --now "$SERVICE_NAME" >/dev/null 2>&1
  rm -f "$SERVICE_FILE"
  systemctl daemon-reload
  rm -rf "$CONF_DIR"
  rm -f "$SYSCTL_FILE"
  ok "Tunnel and all rules removed."
  if confirm "Also delete the command $BIN ?" n; then rm -f "$BIN" && ok "Removed $BIN"; fi
  echo "You can run the script file again anytime to reinstall."
  pause
}

# ---------------------------------------------------------------------
#  Main
# ---------------------------------------------------------------------
offer_self_update() {
  local self
  self=$(readlink -f "$0")
  [[ -f $BIN && -f $self && $self != "$BIN" ]] || return 0
  cmp -s "$self" "$BIN" && return 0
  warn "The installed command ($BIN) differs from this script (v$VERSION)."
  if confirm "Update the installed command to this version?" y; then
    cp "$self" "$BIN" && chmod +x "$BIN" && ok "Updated."
    sleep 1
  fi
}

main_menu() {
  local c
  while true; do
    clear
    echo "======================================"
    echo "    GRE Tunnel Manager   v$VERSION"
    echo "======================================"
    if load_conf; then
      echo -e " Role: ${GREEN}$ROLE${NC}   Peer: $REMOTE_IP   MTU: $MTU"
    else
      echo -e " ${YELLOW}Not configured${NC}"
    fi
    echo "--------------------------------------"
    echo " 1) Install / Setup tunnel"
    echo " 2) Status / Test"
    echo " 3) Add forwarded port        (Iran)"
    echo " 4) List forwarded ports      (Iran)"
    echo " 5) Remove forwarded port     (Iran)"
    echo " 6) Restart tunnel"
    echo " 7) Change MTU (auto-detect)"
    echo " 8) Git / GitLab Runner proxy"
    echo " 9) Panel / client setup help"
    echo "10) Uninstall (remove everything)"
    echo " 0) Exit"
    echo "--------------------------------------"
    read -rp "Choice: " c
    case $c in
      1) do_setup ;;
      2) do_status ;;
      3) port_add ;;
      4) port_list ;;
      5) port_del ;;
      6) do_restart ;;
      7) do_mtu ;;
      8) proxy_menu ;;
      9) do_help ;;
      10) do_uninstall ;;
      0) exit 0 ;;
      *) ;;
    esac
  done
}

usage() {
  cat <<EOF
GRE Tunnel Manager v$VERSION
Usage:
  gre-manager            open the interactive menu
  gre-manager --up       bring the tunnel up   (used by systemd)
  gre-manager --down     take the tunnel down  (used by systemd)
  gre-manager --version  show version
EOF
}

main() {
  case "$1" in
    --version|-v) echo "gre-manager $VERSION"; exit 0 ;;
    --help|-h)    usage; exit 0 ;;
  esac
  require_root
  case "$1" in
    --up)   tunnel_up;   exit $? ;;
    --down) tunnel_down; exit $? ;;
  esac
  offer_self_update
  main_menu
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
