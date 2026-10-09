#!/bin/bash
# =====================================================================
#  GRE Tunnel Manager  (Ubuntu)
#  Run the same script on BOTH servers. Choose role: Iran or Turkey.
#  Iran   = bridge server (forwards chosen ports into the tunnel)
#  Turkey = exit server   (runs the panel / Xray)
# =====================================================================

CONF_DIR="/etc/gre-manager"
CONF="$CONF_DIR/gre.conf"
PORTS="$CONF_DIR/ports.list"
SERVICE_NAME="gre-manager"
SERVICE_FILE="/etc/systemd/system/${SERVICE_NAME}.service"
BIN="/usr/local/bin/gre-manager"
SYSCTL_FILE="/etc/sysctl.d/99-gre-manager.conf"
IFACE="gre1"
CHAIN="GREMGR_PRE"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'
ok()   { echo -e "${GREEN}[OK]${NC} $*"; }
err()  { echo -e "${RED}[ERROR]${NC} $*"; }
warn() { echo -e "${YELLOW}[!]${NC} $*"; }
info() { echo -e "${CYAN}[i]${NC} $*"; }
pause() { echo; read -rp "Press Enter to continue..." _; }

if [[ $EUID -ne 0 ]]; then
  err "Please run as root (sudo -i)."
  exit 1
fi

# ---------------------------------------------------------------------
#  Helpers
# ---------------------------------------------------------------------
valid_ip() {
  local ip=$1
  [[ $ip =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
  local IFS=.; local -a o=($ip)
  for x in "${o[@]}"; do (( x <= 255 )) || return 1; done
  return 0
}

load_conf() {
  [[ -f $CONF ]] || return 1
  # shellcheck disable=SC1090
  source "$CONF"
  [[ -n $ROLE && -n $LOCAL_IP && -n $REMOTE_IP ]]
}

# add an iptables rule only if it does not exist yet
# usage: ensure <table> <chain> <I|A> <rule...>
ensure() {
  local t=$1 c=$2 p=$3; shift 3
  iptables -t "$t" -C "$c" "$@" 2>/dev/null || iptables -t "$t" -"$p" "$c" "$@"
}
# remove an iptables rule (all copies) if it exists
remove() {
  local t=$1 c=$2; shift 2
  while iptables -t "$t" -C "$c" "$@" 2>/dev/null; do
    iptables -t "$t" -D "$c" "$@"
  done
}

ufw_active() { command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; }

# ---------------------------------------------------------------------
#  Firewall rules (idempotent)
# ---------------------------------------------------------------------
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
#  Tunnel up / down (also used by systemd)
# ---------------------------------------------------------------------
tunnel_up() {
  load_conf || { err "Not configured yet."; return 1; }
  modprobe ip_gre 2>/dev/null || { err "Cannot load ip_gre module (OpenVZ/LXC VPS?)."; return 1; }
  if ip link show "$IFACE" >/dev/null 2>&1; then ip tunnel del "$IFACE" 2>/dev/null; fi
  ip tunnel add "$IFACE" mode gre local "$LOCAL_IP" remote "$REMOTE_IP" ttl 255 || return 1
  ip addr add "${TUN_LOCAL}/30" dev "$IFACE"
  ip link set "$IFACE" mtu "${MTU:-1400}"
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

# CLI mode for systemd
case "$1" in
  --up)   tunnel_up;   exit $? ;;
  --down) tunnel_down; exit $? ;;
esac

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
  if load_conf; then
    warn "A tunnel is already configured on this server (role: $ROLE)."
    read -rp "Overwrite it? (yes/no): " a
    [[ $a == "yes" ]] || return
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

  read -rp "Tunnel MTU [1400]: " MTU
  MTU=${MTU:-1400}
  [[ $MTU =~ ^[0-9]+$ ]] || { err "Invalid MTU."; pause; return; }

  # remove the old manual service from earlier steps, if present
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
EOF
  [[ -f $PORTS ]] || touch "$PORTS"

  # copy this script to a fixed location so systemd can call it
  local self
  self=$(readlink -f "$0")
  if [[ $self != "$BIN" ]]; then
    cp "$self" "$BIN" && chmod +x "$BIN"
  fi

  install_service
  systemctl restart "$SERVICE_NAME"
  sleep 1

  if ip link show "$IFACE" >/dev/null 2>&1; then
    ok "Tunnel interface $IFACE is up (tunnel IP: $TUN_LOCAL)."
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
  if [[ $ROLE == "iran" ]]; then
    echo
    echo "Forwarded ports:"
    if [[ -s $PORTS ]]; then sed 's/^/  - /' "$PORTS"; else echo "  (none)"; fi
  fi
  pause
}

# ---------------------------------------------------------------------
#  Port forwarding (Iran only)
# ---------------------------------------------------------------------
need_iran() {
  load_conf || { warn "Not configured. Use option 1 first."; pause; return 1; }
  if [[ $ROLE != "iran" ]]; then
    warn "Port forwarding is only used on the IRAN server."
    pause; return 1
  fi
  return 0
}

port_add() {
  need_iran || return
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
  local sshp
  sshp=$(ss -tlnp 2>/dev/null | awk '/sshd/ {n=split($4,a,":"); print a[n]}' | sort -u)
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
  need_iran || return
  clear
  echo "=== Forwarded ports ==="
  if [[ -s $PORTS ]]; then nl -ba "$PORTS"; else echo "(none)"; fi
  echo
  echo "Active NAT rules:"
  iptables -t nat -S "$CHAIN" 2>/dev/null || echo "(chain not active)"
  pause
}

port_del() {
  need_iran || return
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
#  Misc
# ---------------------------------------------------------------------
do_restart() {
  load_conf || { warn "Not configured."; pause; return; }
  systemctl restart "$SERVICE_NAME" && ok "Restarted." || err "Restart failed."
  pause
}

do_mtu() {
  load_conf || { warn "Not configured."; pause; return; }
  read -rp "New MTU (current $MTU): " m
  [[ $m =~ ^[0-9]+$ ]] || { err "Invalid."; pause; return; }
  sed -i "s/^MTU=.*/MTU=\"$m\"/" "$CONF"
  systemctl restart "$SERVICE_NAME"
  ok "MTU set to $m. Do the same on the other server."
  pause
}

do_help() {
  clear
  load_conf || { warn "Not configured."; pause; return; }
  echo "=== Panel / client setup help ==="
  echo
  echo "1) On the TURKEY server's panel (3x-ui):"
  echo "   Add an inbound (e.g. vless + tcp + reality) on a free port, for example 8443."
  echo
  echo "2) On the IRAN server, run this script -> 'Add forwarded port' -> same port (8443)."
  echo
  echo "3) In the Windows client (v2rayN / Nekoray):"
  echo "   Import the link from the TURKEY panel, then change ONLY the address to the IRAN IP."
  if [[ $ROLE == "iran" ]]; then
    echo "   -> Iran IP: $LOCAL_IP"
  else
    echo "   -> Iran IP: $REMOTE_IP"
  fi
  echo
  echo "4) Test: open ifconfig.me in the browser. It should show the TURKEY IP."
  pause
}

do_uninstall() {
  clear
  echo "=== Uninstall ==="
  load_conf || warn "No config found; cleaning anything left over."
  warn "This removes the tunnel, firewall rules, port list, and the systemd service."
  read -rp "Type 'yes' to continue: " a
  [[ $a == "yes" ]] || return
  tunnel_down
  systemctl disable --now "$SERVICE_NAME" >/dev/null 2>&1
  rm -f "$SERVICE_FILE"
  systemctl daemon-reload
  rm -rf "$CONF_DIR"
  rm -f "$SYSCTL_FILE"
  ok "Tunnel and all rules removed."
  read -rp "Also delete the command $BIN ? (y/n): " d
  [[ $d == "y" ]] && rm -f "$BIN" && ok "Removed $BIN"
  echo "You can run the script file again anytime to reinstall."
  pause
}

# ---------------------------------------------------------------------
#  Main menu
# ---------------------------------------------------------------------
main_menu() {
  while true; do
    clear
    echo "======================================"
    echo "         GRE Tunnel Manager"
    echo "======================================"
    if load_conf; then
      echo -e " Role: ${GREEN}$ROLE${NC}   Peer: $REMOTE_IP"
    else
      echo -e " ${YELLOW}Not configured${NC}"
    fi
    echo "--------------------------------------"
    echo " 1) Install / Setup tunnel"
    echo " 2) Status / Test"
    echo " 3) Add forwarded port      (Iran)"
    echo " 4) List forwarded ports    (Iran)"
    echo " 5) Remove forwarded port   (Iran)"
    echo " 6) Restart tunnel"
    echo " 7) Change MTU"
    echo " 8) Panel / client setup help"
    echo " 9) Uninstall (remove everything)"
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
      8) do_help ;;
      9) do_uninstall ;;
      0) exit 0 ;;
      *) ;;
    esac
  done
}

main_menu
