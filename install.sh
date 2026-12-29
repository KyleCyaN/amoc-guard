#!/bin/sh
# One-click zero-hardcode installer for amoc-guard (AdGuardHome + MosDNS + OpenClash on OpenWrt)
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
INSTALL_DIR="/etc/amoc-guard"
IPV6_MODE="cn-only"
CN_DOH="https://223.5.5.5/dns-query,https://223.6.6.6/dns-query"
REMOTE_DOH="https://1.1.1.1/dns-query,https://8.8.8.8/dns-query,https://9.9.9.9/dns-query"
DISABLE_QUIC="1"
DISABLE_FLOW_OFFLOAD="1"
KEEP_LAN_RA="0"
ENABLE_MTU_FIX="1"
ENABLE_CONN_REAPER="1"
TUNE_OC_KEEPALIVE="1"
BLOCK_CLIENT_DOH="1"
ENABLE_PROXY_AUTH="0"
ROTATE_DASH_PASS="0"
CONFIGURE_STACK="1"
MIGRATE_LEGACY="0"
SKIP_VERIFY="0"
DRY_RUN="0"
ASSUME_YES="0"

usage() {
    cat << 'EOF'
amoc-guard — Zero-hardcode, fail-closed anti-leak installer for AdGuardHome + MosDNS + OpenClash

Usage: ./install.sh [options]

Options:
  --install-dir <path>      Install directory (default: /etc/amoc-guard)
  --ipv6-mode <mode>        cn-only (default) | disable | dual-stack
  --cn-doh <urls>           Comma-separated domestic IP-literal DoH URLs
                            (default: https://223.5.5.5/dns-query,https://223.6.6.6/dns-query)
  --remote-doh <urls>       Comma-separated overseas IP-literal DoH URLs
                            (default: https://1.1.1.1/dns-query,https://8.8.8.8/dns-query,https://9.9.9.9/dns-query)
  --keep-quic               Do not set OpenClash disable_udp_quic=1
  --keep-flow-offload       Do not disable firewall/turboacc flow offloading
  --keep-lan-ra             Do not auto-disable dhcp.lan.ra/dhcpv6 on bypass gateways
  --no-mtu-fix              Do not enable LAN zone mtu_fix=1 (TCPMSS clamping)
  --no-conn-reaper          Do not install/enable oc-conn-reaper idle-connection reaper
  --keep-oc-keepalive       Do not shorten OpenClash default keep-alive-idle (600s -> 30s)
  --no-block-client-doh     Allow LAN clients to connect directly to domestic DoH :443
  --enable-proxy-auth       Enable random strong auth on OpenClash HTTP/SOCKS/Mixed ports
  --rotate-dashboard-pass   Rotate OpenClash dashboard secret to a random 20-char password
  --no-stack-config         Deploy firewall/sync guard only; skip MosDNS/OpenClash/AGH config updates
  --migrate-legacy          Stop & disable legacy /etc/net-hardening and quicblock if present
  --skip-verify             Skip post-install live verification
  --dry-run                 Print planned actions without modifying the router
  -y, --yes                 Non-interactive mode (no confirmation prompt)
  -h, --help                Show this help message
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --install-dir)          INSTALL_DIR="$2"; shift 2 ;;
        --ipv6-mode)            IPV6_MODE="$2"; shift 2 ;;
        --cn-doh)               CN_DOH="$2"; shift 2 ;;
        --remote-doh)           REMOTE_DOH="$2"; shift 2 ;;
        --keep-quic)            DISABLE_QUIC="0"; shift ;;
        --keep-flow-offload)    DISABLE_FLOW_OFFLOAD="0"; shift ;;
        --keep-lan-ra)          KEEP_LAN_RA="1"; shift ;;
        --no-mtu-fix)           ENABLE_MTU_FIX="0"; shift ;;
        --no-conn-reaper)       ENABLE_CONN_REAPER="0"; shift ;;
        --keep-oc-keepalive)    TUNE_OC_KEEPALIVE="0"; shift ;;
        --no-block-client-doh)  BLOCK_CLIENT_DOH="0"; shift ;;
        --enable-proxy-auth)    ENABLE_PROXY_AUTH="1"; shift ;;
        --rotate-dashboard-pass) ROTATE_DASH_PASS="1"; shift ;;
        --no-stack-config)      CONFIGURE_STACK="0"; shift ;;
        --migrate-legacy)       MIGRATE_LEGACY="1"; shift ;;
        --skip-verify)          SKIP_VERIFY="1"; shift ;;
        --dry-run)              DRY_RUN="1"; shift ;;
        -y|--yes)               ASSUME_YES="1"; shift ;;
        -h|--help)              usage; exit 0 ;;
        *)                      echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
    esac
done

case "$IPV6_MODE" in
    cn-only|disable|dual-stack) ;;
    *) echo "Invalid --ipv6-mode: $IPV6_MODE (expected cn-only|disable|dual-stack)" >&2; exit 1 ;;
esac

log() { printf '[amoc-guard] %s\n' "$*"; }
die() { printf '[amoc-guard][ERROR] %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "Please run install.sh as root on your OpenWrt router."

# --- 1. Preflight checks (architecture-agnostic: x86_64/arm64/armv7/mips/riscv64) ---
log "Running preflight checks (arch=$(uname -m))..."
MISSING_BINS=""
for bin in python3 ruby ipset iptables nft uci ip; do
    command -v "$bin" >/dev/null 2>&1 || MISSING_BINS="$MISSING_BINS $bin"
done
if [ -n "$MISSING_BINS" ]; then
    if command -v apk >/dev/null 2>&1; then
        PM_HINT="apk add python3 ruby ruby-yaml ipset iptables-nft ip6tables-nft iptables-mod-tproxy kmod-nft-tproxy nftables ip-full"
    else
        PM_HINT="opkg update && opkg install python3 ruby ruby-yaml ipset iptables-nft ip6tables-nft iptables-mod-tproxy kmod-nft-tproxy nftables ip-full"
    fi
    die "Missing required command(s):$MISSING_BINS (hint: $PM_HINT)"
fi
ruby -ryaml -e 'exit 0' >/dev/null 2>&1 || die "Ruby YAML library missing (install ruby-yaml)."
if [ -e /proc/net/if_inet6 ] && ! command -v ip6tables >/dev/null 2>&1; then
    die "Kernel has IPv6 enabled but ip6tables is missing (install ip6tables-nft or ip6tables)."
fi

# Detect AdGuardHome init script case-insensitively (AdGuardHome vs official OpenWrt adguardhome)
AGH_SVC=""
for cand in AdGuardHome adguardhome; do
    if [ -x "/etc/init.d/$cand" ]; then
        AGH_SVC="$cand"
        break
    fi
done
[ -n "$AGH_SVC" ] || die "Missing OpenWrt service: /etc/init.d/AdGuardHome (or /etc/init.d/adguardhome)"
for svc in openclash mosdns firewall; do
    [ -x "/etc/init.d/$svc" ] || die "Missing OpenWrt service: /etc/init.d/$svc"
done
OC_PROFILE="$(uci -q get openclash.config.config_path || true)"
[ -n "$OC_PROFILE" ] && [ -f "$OC_PROFILE" ] || die "OpenClash config_path is missing or not a file: $OC_PROFILE"
PY_BIN="$(command -v python3)"

# Detect legacy net-hardening / quicblock conflicts
if [ -f /etc/net-hardening/enabled ] || [ -x /etc/init.d/quicblock ]; then
    if [ "$MIGRATE_LEGACY" != "1" ]; then
        log "Detected existing legacy net-hardening or quicblock service."
        log "Re-run with --migrate-legacy to cleanly stop/disable them before activating amoc-guard."
        die "Refusing to run competing firewall guards simultaneously."
    fi
fi

# --- 2. Show plan & confirm ---
cat << EOF

=== amoc-guard Deployment Plan ===
  Install root       : $INSTALL_DIR
  OpenClash profile  : $OC_PROFILE (never modified)
  IPv6 mode          : $IPV6_MODE
  Domestic DoH       : $CN_DOH
  Overseas DoH       : $REMOTE_DOH
  Disable QUIC (443) : $DISABLE_QUIC
  Block client DoH   : $BLOCK_CLIENT_DOH
  Disable flowoffload: $DISABLE_FLOW_OFFLOAD
  LAN zone mtu_fix   : $ENABLE_MTU_FIX
  Keep LAN IPv6 RA   : $KEEP_LAN_RA
  Idle conn reaper   : $ENABLE_CONN_REAPER
  Tune OC keep-alive : $TUNE_OC_KEEPALIVE
  Enable proxy auth  : $ENABLE_PROXY_AUTH
  Rotate dash pass   : $ROTATE_DASH_PASS
  Configure stack    : $CONFIGURE_STACK
  Migrate legacy     : $MIGRATE_LEGACY
  Dry run            : $DRY_RUN
==================================
EOF

if [ "$ASSUME_YES" != "1" ] && [ "$DRY_RUN" != "1" ]; then
    printf "Proceed with installation? [y/N]: "
    read -r ans
    case "$ans" in
        y|Y|yes|YES) ;;
        *) log "Cancelled by user."; exit 0 ;;
    esac
fi

if [ "$DRY_RUN" = "1" ]; then
    log "Dry-run mode: previewing native stack changes..."
    if [ "$CONFIGURE_STACK" = "1" ]; then
        STACK_ARGS="--ipv6-mode $IPV6_MODE --cn-doh $CN_DOH --remote-doh $REMOTE_DOH --templates-dir $SCRIPT_DIR/templates --dry-run"
        [ "$DISABLE_QUIC" = "0" ] && STACK_ARGS="$STACK_ARGS --keep-quic"
        [ "$DISABLE_FLOW_OFFLOAD" = "0" ] && STACK_ARGS="$STACK_ARGS --keep-flow-offload"
        [ "$KEEP_LAN_RA" = "1" ] && STACK_ARGS="$STACK_ARGS --keep-lan-ra"
        [ "$ENABLE_MTU_FIX" = "0" ] && STACK_ARGS="$STACK_ARGS --no-mtu-fix"
        [ "$TUNE_OC_KEEPALIVE" = "0" ] && STACK_ARGS="$STACK_ARGS --keep-oc-keepalive"
        [ "$ENABLE_PROXY_AUTH" = "1" ] && STACK_ARGS="$STACK_ARGS --enable-proxy-auth"
        [ "$ROTATE_DASH_PASS" = "1" ] && STACK_ARGS="$STACK_ARGS --rotate-dashboard-pass"
        # shellcheck disable=SC2086
        python3 "$SCRIPT_DIR/scripts/configure_stack.py" $STACK_ARGS
    fi
    log "Dry-run complete. No changes were written."
    exit 0
fi

# --- 3. Full timestamped backup ---
TS="$(date +%Y%m%dT%H%M%S)"
BACKUP_DIR="$INSTALL_DIR/backups/$TS"
log "Creating full backup at $BACKUP_DIR..."
mkdir -p "$BACKUP_DIR/config" "$BACKUP_DIR/mosdns-rule" "$BACKUP_DIR/openclash-custom"
chmod 700 "$INSTALL_DIR"
for cfg in openclash mosdns firewall turboacc network dhcp amoc-guard; do
    [ -f "/etc/config/$cfg" ] && cp -a "/etc/config/$cfg" "$BACKUP_DIR/config/"
done
AGH_CFG="$(uci -q get AdGuardHome.AdGuardHome.configpath || uci -q get adguardhome.config.config_file || true)"
if [ -z "$AGH_CFG" ]; then
    for cand in /etc/AdGuardHome.yaml /etc/adguardhome.yaml /etc/adguardhome/adguardhome.yaml; do
        [ -f "$cand" ] && { AGH_CFG="$cand"; break; }
    done
fi
[ -n "$AGH_CFG" ] && [ -f "$AGH_CFG" ] && cp -a "$AGH_CFG" "$BACKUP_DIR/AdGuardHome.yaml"
[ -d /etc/mosdns/rule ] && cp -a /etc/mosdns/rule/* "$BACKUP_DIR/mosdns-rule/" 2>/dev/null || true
[ -d /etc/openclash/custom ] && cp -a /etc/openclash/custom/* "$BACKUP_DIR/openclash-custom/" 2>/dev/null || true
ln -sfn "$BACKUP_DIR" "$INSTALL_DIR/latest-backup"

# --- 4. Optional legacy migration ---
if [ "$MIGRATE_LEGACY" = "1" ]; then
    log "Migrating away from legacy net-hardening / quicblock..."
    if [ -x /etc/init.d/quicblock ]; then
        /etc/init.d/quicblock stop 2>/dev/null || true
        /etc/init.d/quicblock disable 2>/dev/null || true
        command -v pkill >/dev/null 2>&1 && pkill -f '/usr/share/quicblock/run.sh' 2>/dev/null || true
    fi
    if [ -x /etc/init.d/net-hardening ]; then
        /etc/init.d/net-hardening stop 2>/dev/null || true
        /etc/init.d/net-hardening disable 2>/dev/null || true
    fi
    rm -f /etc/net-hardening/enabled /etc/hotplug.d/iface/99-net-hardening
    uci -q delete firewall.net_hardening || true
    uci commit firewall || true
    nft delete table inet nh_guard 2>/dev/null || true
    if [ -f /etc/crontabs/root ]; then
        grep -v '/etc/net-hardening/adaptive_sync.py' /etc/crontabs/root > /etc/crontabs/root.amoc-tmp || true
        mv /etc/crontabs/root.amoc-tmp /etc/crontabs/root
    fi
fi

# --- 5. Deploy runtime files ---
log "Deploying amoc-guard runtime into $INSTALL_DIR..."
for f in amoc_config.py adaptive_common.py adaptive_sync.py nft_guard.py firewall.py service.py rollback.py conn_reaper.py; do
    cp -f "$SCRIPT_DIR/core/$f" "$INSTALL_DIR/$f"
    sed -i 's/\r$//' "$INSTALL_DIR/$f"
    chmod 700 "$INSTALL_DIR/$f"
done
cp -f "$SCRIPT_DIR/scripts/verify.py" "$INSTALL_DIR/verify.py"
sed -i 's/\r$//' "$INSTALL_DIR/verify.py"
chmod 700 "$INSTALL_DIR/verify.py"

cp -f "$SCRIPT_DIR/hooks/firewall-hook.sh" "$INSTALL_DIR/firewall-hook.sh"
sed -i 's/\r$//' "$INSTALL_DIR/firewall-hook.sh"
chmod 700 "$INSTALL_DIR/firewall-hook.sh"

cp -f "$SCRIPT_DIR/scripts/amoc-guard" /usr/bin/amoc-guard
sed -i 's/\r$//' /usr/bin/amoc-guard
chmod 755 /usr/bin/amoc-guard

cp -f "$SCRIPT_DIR/hooks/99-amoc-guard.hotplug" /etc/hotplug.d/iface/99-amoc-guard
sed -i 's/\r$//' /etc/hotplug.d/iface/99-amoc-guard
chmod 755 /etc/hotplug.d/iface/99-amoc-guard

cp -f "$SCRIPT_DIR/hooks/amoc-guard.init" /etc/init.d/amoc-guard
sed -i 's/\r$//' /etc/init.d/amoc-guard
chmod 755 /etc/init.d/amoc-guard

if [ "$ENABLE_CONN_REAPER" = "1" ]; then
    cp -f "$SCRIPT_DIR/hooks/oc-conn-reaper.init" /etc/init.d/oc-conn-reaper
    sed -i 's/\r$//' /etc/init.d/oc-conn-reaper
    chmod 755 /etc/init.d/oc-conn-reaper
    ln -sf "$INSTALL_DIR/conn_reaper.py" /usr/bin/oc-conn-reaper
fi

# Seed bundled CN IPv4 fallback CIDR list (used only if OpenClash china_ip_route.ipset is absent)
if [ -f "$SCRIPT_DIR/rules/mosdns/CNCIDR.txt" ]; then
    cp -f "$SCRIPT_DIR/rules/mosdns/CNCIDR.txt" "$INSTALL_DIR/cn4-fallback.txt"
    sed -i 's/\r$//' "$INSTALL_DIR/cn4-fallback.txt"
    chmod 600 "$INSTALL_DIR/cn4-fallback.txt"
fi

# Render sysctl dynamically for discovered LAN interface (never hardcode br-lan)
LAN_IF="$("$PY_BIN" "$INSTALL_DIR/amoc_config.py" --get lan_if 2>/dev/null || echo br-lan)"
mkdir -p /etc/sysctl.d
sed "s|__LAN_IF__|$LAN_IF|g" "$SCRIPT_DIR/templates/sysctl-99-amoc-guard.conf" | tr -d '\r' > /etc/sysctl.d/99-amoc-guard.conf
command -v sysctl >/dev/null 2>&1 && sysctl -p /etc/sysctl.d/99-amoc-guard.conf >/dev/null 2>&1 || true

# --- 6. Register UCI, firewall include, OpenClash hook, and cron ---
log "Registering UCI config, firewall include, OpenClash hook, and cron..."
if [ ! -f /etc/config/amoc-guard ]; then
    touch /etc/config/amoc-guard
fi
uci -q get amoc-guard.main >/dev/null 2>&1 || uci set amoc-guard.main='amoc-guard'
uci set "amoc-guard.main.root=$INSTALL_DIR"
uci set "amoc-guard.main.block_client_doh=$BLOCK_CLIENT_DOH"
uci commit amoc-guard

uci set firewall.amoc_guard='include'
uci set firewall.amoc_guard.type='script'
uci set "firewall.amoc_guard.path=$INSTALL_DIR/firewall-hook.sh"
uci set firewall.amoc_guard.family='any'
uci set firewall.amoc_guard.reload='1'
uci commit firewall

cat > /etc/openclash/custom/openclash_custom_firewall_rules.sh << 'EOF'
#!/bin/sh
# Resolve amoc-guard root dynamically from UCI; default path is fallback only.
amoc_root="$(uci -q get amoc-guard.@amoc-guard[0].root 2>/dev/null || uci -q get amoc-guard.main.root 2>/dev/null || true)"
[ -n "$amoc_root" ] || amoc_root="/etc/amoc-guard"
[ -x "$amoc_root/firewall-hook.sh" ] && exec "$amoc_root/firewall-hook.sh"
exit 0
EOF
chmod 700 /etc/openclash/custom/openclash_custom_firewall_rules.sh

# Ensure cron job for 15-min encrypted DoH node endpoint sync
CRON_LINE="*/15 * * * * $PY_BIN $INSTALL_DIR/adaptive_sync.py --apply >> /tmp/amoc_sync.log 2>&1"
touch /etc/crontabs/root
grep -v 'adaptive_sync.py' /etc/crontabs/root > /etc/crontabs/root.amoc-tmp || true
printf '%s\n' "$CRON_LINE" >> /etc/crontabs/root.amoc-tmp
mv /etc/crontabs/root.amoc-tmp /etc/crontabs/root
/etc/init.d/cron reload 2>/dev/null || /etc/init.d/cron restart 2>/dev/null || true

# --- 7. Configure native AMOC stack ---
if [ "$CONFIGURE_STACK" = "1" ]; then
    log "Configuring MosDNS, OpenClash, AdGuardHome, and OpenWrt firewall natively..."
    STACK_ARGS="--ipv6-mode $IPV6_MODE --cn-doh $CN_DOH --remote-doh $REMOTE_DOH --templates-dir $SCRIPT_DIR/templates"
    [ "$DISABLE_QUIC" = "0" ] && STACK_ARGS="$STACK_ARGS --keep-quic"
    [ "$DISABLE_FLOW_OFFLOAD" = "0" ] && STACK_ARGS="$STACK_ARGS --keep-flow-offload"
    [ "$KEEP_LAN_RA" = "1" ] && STACK_ARGS="$STACK_ARGS --keep-lan-ra"
    [ "$ENABLE_MTU_FIX" = "0" ] && STACK_ARGS="$STACK_ARGS --no-mtu-fix"
    [ "$TUNE_OC_KEEPALIVE" = "0" ] && STACK_ARGS="$STACK_ARGS --keep-oc-keepalive"
    [ "$ENABLE_PROXY_AUTH" = "1" ] && STACK_ARGS="$STACK_ARGS --enable-proxy-auth"
    [ "$ROTATE_DASH_PASS" = "1" ] && STACK_ARGS="$STACK_ARGS --rotate-dashboard-pass"
    # shellcheck disable=SC2086
    python3 "$SCRIPT_DIR/scripts/configure_stack.py" $STACK_ARGS
fi

# --- 8. Initial policy sync, activate guard, reload services in safe order ---
log "Resolving initial node policy via encrypted DoH..."
python3 "$INSTALL_DIR/adaptive_sync.py" --refresh
touch "$INSTALL_DIR/enabled"

log "Validating nftables syntax before cutover..."
python3 "$INSTALL_DIR/nft_guard.py" --check

log "Reloading firewall, odhcpd, MosDNS, OpenClash, amoc-guard watchdog, and AdGuardHome..."
/etc/init.d/firewall reload
[ -x /etc/init.d/odhcpd ] && (/etc/init.d/odhcpd reload 2>/dev/null || /etc/init.d/odhcpd restart 2>/dev/null || true)
python3 "$INSTALL_DIR/firewall.py" --refresh-sets
/etc/init.d/mosdns restart
# Clear generated OpenClash runtime YAML cache (never touches source profile) so updated keep-alive/DoH take effect
OC_RUNTIME="/etc/openclash/$(basename "$OC_PROFILE")"
[ "$OC_RUNTIME" != "$OC_PROFILE" ] && rm -f "$OC_RUNTIME"
/etc/init.d/openclash restart
/etc/init.d/amoc-guard enable
/etc/init.d/amoc-guard restart
if [ "$ENABLE_CONN_REAPER" = "1" ] && [ -x /etc/init.d/oc-conn-reaper ]; then
    /etc/init.d/oc-conn-reaper enable
    /etc/init.d/oc-conn-reaper restart
fi
/etc/init.d/"$AGH_SVC" restart

log "Waiting for Clash, MosDNS, and AdGuardHome DNS readiness (up to 120s)..."
"$PY_BIN" - "$INSTALL_DIR" << 'PY'
import socket, struct, sys, time
sys.path.insert(0, sys.argv[1])
import amoc_config

C = amoc_config.cfg()
lan_ip = amoc_config.uci_get('network.lan.ipaddr') or ''
def dns_ok(port):
    pkt = struct.pack('!6H', 0x4321, 0x0100, 1, 0, 0, 0) + b'\x03www\x05baidu\x03com\x00' + struct.pack('!HH', 1, 1)
    for host in [h for h in ('127.0.0.1', lan_ip) if h]:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2)
        try:
            s.sendto(pkt, (host, port))
            d, _ = s.recvfrom(4096)
            if len(d) >= 12 and (struct.unpack('!H', d[2:4])[0] & 15) == 0:
                return True
        except Exception:
            pass
        finally:
            s.close()
    return False

deadline = time.time() + 120
for port, name in [(C['dns_port'], 'Clash'), (C['mosdns_port'], 'MosDNS'), (C['agh_port'], 'AdGuardHome')]:
    while time.time() < deadline:
        if dns_ok(port):
            print(f'[amoc-guard] {name}(:{port}) READY')
            break
        time.sleep(2)
    else:
        raise RuntimeError(f'{name}(:{port}) failed to become ready in time')
PY

log "Final policy sync & firewall enforcement..."
python3 "$INSTALL_DIR/adaptive_sync.py" --apply --refresh

if [ "$SKIP_VERIFY" != "1" ]; then
    log "Running end-to-end anti-leak verification..."
    amoc-guard verify
fi

log "Installation complete! Backup saved at: $BACKUP_DIR"
if [ "$IPV6_MODE" != "disable" ]; then
    LAN_LL6="$(ip -6 -o addr show dev "$LAN_IF" scope link 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | head -n1 || true)"
    if [ -n "$LAN_LL6" ]; then
        log "Bypass-gateway LAN IPv6 link-local (for main router RDNSS / Asuswrt-Merlin dnsmasq.postconf): $LAN_LL6"
    fi
fi
log "Use 'amoc-guard status', 'amoc-guard audit', or 'amoc-guard verify --pcap-check' anytime."
