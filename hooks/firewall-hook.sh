#!/bin/sh
# amoc-guard firewall entrypoint (registered with OpenWrt firewall & OpenClash custom hook).
# Resolves install directory dynamically; zero hardcoded policy literals.
ROOT="$(cd "$(dirname "$0")" && pwd)"
[ -f "$ROOT/enabled" ] || exit 0
PY_BIN="$(command -v python3 2>/dev/null || echo /usr/bin/python3)"
exec "$PY_BIN" "$ROOT/firewall.py" --refresh-sets >> "$ROOT/service.log" 2>&1
