#!/bin/sh
# Safe uninstaller & rollback tool for amoc-guard
set -eu

ROOT="$(uci -q get amoc-guard.@amoc-guard[0].root 2>/dev/null || uci -q get amoc-guard.main.root 2>/dev/null || true)"
[ -n "$ROOT" ] || ROOT="/etc/amoc-guard"
RESTORE_BACKUP="1"
PURGE_FILES="0"
ASSUME_YES="0"

usage() {
    cat << 'EOF'
Usage: ./uninstall.sh [options]

Options:
  --no-restore   Remove amoc-guard hooks/rules without restoring prior OpenClash/MosDNS/AGH backups
  --purge        Also delete install directory (including backups) after uninstalling
  -y, --yes      Non-interactive confirmation
  -h, --help     Show this help message
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --no-restore) RESTORE_BACKUP="0"; shift ;;
        --purge)      PURGE_FILES="1"; shift ;;
        -y|--yes)     ASSUME_YES="1"; shift ;;
        -h|--help)    usage; exit 0 ;;
        *)            echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
    esac
done

[ "$(id -u)" -eq 0 ] || { echo "Run as root." >&2; exit 1; }

if [ "$ASSUME_YES" != "1" ]; then
    printf "Uninstall amoc-guard from %s (restore_backup=%s, purge=%s)? [y/N]: " "$ROOT" "$RESTORE_BACKUP" "$PURGE_FILES"
    read -r ans
    case "$ans" in
        y|Y|yes|YES) ;;
        *) echo "Cancelled."; exit 0 ;;
    esac
fi

echo "[amoc-guard] Stopping watchdog, conn-reaper & disabling hooks..."
/etc/init.d/amoc-guard stop 2>/dev/null || true
/etc/init.d/amoc-guard disable 2>/dev/null || true
/etc/init.d/oc-conn-reaper stop 2>/dev/null || true
/etc/init.d/oc-conn-reaper disable 2>/dev/null || true
rm -f "$ROOT/enabled" /etc/init.d/amoc-guard /etc/init.d/oc-conn-reaper \
      /etc/hotplug.d/iface/99-amoc-guard /etc/sysctl.d/99-amoc-guard.conf \
      /usr/bin/amoc-guard /usr/bin/oc-conn-reaper /tmp/oc-conn-reaper.status.json

if [ -f /usr/share/openclash/yml_change.sh.bak.amoc-guard ]; then
    mv -f /usr/share/openclash/yml_change.sh.bak.amoc-guard /usr/share/openclash/yml_change.sh
fi

uci -q delete firewall.amoc_guard || true
uci commit firewall || true

if [ -f /etc/crontabs/root ]; then
    grep -v 'adaptive_sync.py' /etc/crontabs/root > /etc/crontabs/root.amoc-tmp || true
    mv /etc/crontabs/root.amoc-tmp /etc/crontabs/root
    /etc/init.d/cron reload 2>/dev/null || true
fi

if [ -f /etc/openclash/custom/openclash_custom_firewall_rules.sh ] && grep -q 'amoc-guard' /etc/openclash/custom/openclash_custom_firewall_rules.sh; then
    printf '#!/bin/sh\nexit 0\n' > /etc/openclash/custom/openclash_custom_firewall_rules.sh
    chmod 700 /etc/openclash/custom/openclash_custom_firewall_rules.sh
fi

if [ -x "$ROOT/rollback.py" ]; then
    if [ "$RESTORE_BACKUP" = "1" ]; then
        python3 "$ROOT/rollback.py"
    else
        python3 - "$ROOT" << 'PY'
import sys
sys.path.insert(0, sys.argv[1])
import rollback
rollback.flush_owned_rules()
PY
        for svc in firewall mosdns openclash AdGuardHome adguardhome; do
            [ -x "/etc/init.d/$svc" ] && /etc/init.d/"$svc" restart 2>/dev/null || true
        done
    fi
fi

# Strip bootstrap hosts block
python3 - << 'PY'
import pathlib, re
p = pathlib.Path('/etc/hosts')
if p.exists():
    txt = p.read_text()
    txt = re.sub(r'\n?# BEGIN AMOC-GUARD NODE BOOTSTRAP\n.*?# END AMOC-GUARD NODE BOOTSTRAP\n?', '\n', txt, flags=re.S)
    p.write_text(txt.rstrip() + '\n')
PY

if [ "$PURGE_FILES" = "1" ]; then
    rm -rf "$ROOT" /etc/config/amoc-guard
fi

echo "[amoc-guard] Uninstall complete."
