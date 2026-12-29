#!/bin/sh
# amoc-guard companion script for Asuswrt-Merlin main routers
# Target path on Asuswrt-Merlin: /jffs/scripts/amoc-v6-lan-guard.sh
# Hook from: /jffs/scripts/firewall-start
#
# Purpose (single-arm bypass gateway + cn-only IPv6):
#   When the main router is the LAN's IPv6 default gateway (::/0), LAN clients
#   (especially mobile devices) that send IPv6 STUN (UDP/TCP 3478, 5349, 19302)
#   or hardcoded IPv6 DNS/DoT (UDP/TCP 53, 853) packets bypass the OpenWrt
#   bypass router completely and go straight out the main router's IPv6 WAN.
#
#   This script installs a dedicated, idempotent `AMOC_V6_BLOCK` chain in the
#   main router's ip6tables `filter` table (`FORWARD`) to immediately REJECT
#   those bypass flows with `icmp6-adm-prohibited` (fast fallback, no hangs),
#   while preserving full-speed native domestic IPv6 HTTPS/HTTP/app traffic.
#
# Usage:
#   /jffs/scripts/amoc-v6-lan-guard.sh            # Apply / refresh rules
#   /jffs/scripts/amoc-v6-lan-guard.sh --status   # Show rule counters
#   /jffs/scripts/amoc-v6-lan-guard.sh --remove   # Cleanly remove rules

set -eu

LAN_IF="${AMOC_MERLIN_LAN_IF:-br0}"
CHAIN="AMOC_V6_BLOCK"
STUN_PORTS="${AMOC_MERLIN_STUN_PORTS:-3478,5349,19302}"
DNS_PORTS="${AMOC_MERLIN_DNS_PORTS:-53,853}"

if ! command -v ip6tables >/dev/null 2>&1; then
    logger -t amoc-merlin "amoc-v6-lan-guard skipped: ip6tables not available"
    exit 0
fi

case "${1:-apply}" in
    --status|status)
        echo "=== ip6tables FORWARD hook ==="
        ip6tables -S FORWARD 2>/dev/null | grep "$CHAIN" || echo "(not attached)"
        echo "=== ip6tables $CHAIN counters ==="
        ip6tables -L "$CHAIN" -vn 2>/dev/null || echo "(chain absent)"
        exit 0
        ;;
    --remove|remove)
        while ip6tables -D FORWARD -i "$LAN_IF" ! -o "$LAN_IF" -j "$CHAIN" 2>/dev/null; do
            :
        done
        ip6tables -F "$CHAIN" 2>/dev/null || true
        ip6tables -X "$CHAIN" 2>/dev/null || true
        logger -t amoc-merlin "amoc-v6-lan-guard removed ($CHAIN)"
        exit 0
        ;;
esac

# Create or flush owned chain idempotently
ip6tables -N "$CHAIN" 2>/dev/null || true
ip6tables -F "$CHAIN"

# Block LAN -> WAN IPv6 STUN / WebRTC reflex discovery
ip6tables -A "$CHAIN" -p udp -m multiport --dports "$STUN_PORTS" -j REJECT --reject-with icmp6-adm-prohibited
ip6tables -A "$CHAIN" -p tcp -m multiport --dports "$STUN_PORTS" -j REJECT --reject-with icmp6-adm-prohibited

# Block LAN -> WAN external IPv6 plaintext DNS (:53) and DoT/DoQ (:853)
ip6tables -A "$CHAIN" -p udp -m multiport --dports "$DNS_PORTS" -j REJECT --reject-with icmp6-adm-prohibited
ip6tables -A "$CHAIN" -p tcp -m multiport --dports "$DNS_PORTS" -j REJECT --reject-with icmp6-adm-prohibited

# Ensure single jump at the top of FORWARD for LAN -> non-LAN IPv6 traffic
while ip6tables -D FORWARD -i "$LAN_IF" ! -o "$LAN_IF" -j "$CHAIN" 2>/dev/null; do
    :
done
ip6tables -I FORWARD 1 -i "$LAN_IF" ! -o "$LAN_IF" -j "$CHAIN"

logger -t amoc-merlin "amoc-v6-lan-guard applied on ${LAN_IF}: blocked IPv6 STUN(${STUN_PORTS}) and DNS/DoT(${DNS_PORTS})"
