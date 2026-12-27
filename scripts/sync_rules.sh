#!/bin/sh
# Sync bundled Clash (.yaml) & MosDNS (.txt) rule providers from upstream repository.
# Notes:
# - Upstream Clash rule files (*.txt or *.yaml) are normalized to rules/clash/<name>.yaml (LF).
# - ChatGPT & Claude are consolidated in AI.yaml; Bing is consolidated in Microsoft.yaml.
# - STUN is skipped because openclash_custom_rules.list blocks STUN universally via keyword & ports.
# - MosDNS domain/CIDR lists remain plain-text .txt as required by MosDNS domain_set/ip_set.
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
RULES_REPO_URL="${RULES_REPO_URL:-https://github.com/KyleCyaN/clash-rule-providers.git}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "[amoc-guard] Syncing rules from $RULES_REPO_URL ..."
git clone --depth 1 "$RULES_REPO_URL" "$TMP_DIR/upstream"

mkdir -p "$REPO_ROOT/rules/clash" "$REPO_ROOT/rules/mosdns"
for f in "$TMP_DIR/upstream"/*.txt "$TMP_DIR/upstream"/*.yaml; do
    [ -f "$f" ] || continue
    base="$(basename "$f")"
    stem="${base%.*}"
    case "$stem" in
        ChatGPT|Claude|Bing|STUN)
            echo "[amoc-guard] Skipping $base (consolidated or handled natively)"
            continue
            ;;
    esac
    tr -d '\r' < "$f" > "$REPO_ROOT/rules/clash/${stem}.yaml"
done

for f in "$TMP_DIR/upstream/mosdns"/*.txt; do
    [ -f "$f" ] || continue
    base="$(basename "$f")"
    case "$base" in
        Netflix.txt|Telegram.txt)
            echo "[amoc-guard] Skipping mosdns/$base (handled by OpenClash Fake-IP)"
            continue
            ;;
    esac
    tr -d '\r' < "$f" > "$REPO_ROOT/rules/mosdns/$base"
done

echo "[amoc-guard] Rules synced into $REPO_ROOT/rules/{clash/*.yaml,mosdns/*.txt}"
