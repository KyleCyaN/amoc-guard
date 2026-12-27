#!/bin/sh
# Sync bundled Clash (.yaml) & MosDNS (.txt) rule providers from upstream repository.
# Notes:
# - Upstream Clash rule files (*.txt or *.yaml) are normalized to rules/clash/<name>.yaml (LF).
# - ChatGPT & Claude upstream files are skipped because they are consolidated into rules/clash/AI.yaml.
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
        ChatGPT|Claude)
            echo "[amoc-guard] Skipping $base (consolidated in rules/clash/AI.yaml)"
            continue
            ;;
    esac
    tr -d '\r' < "$f" > "$REPO_ROOT/rules/clash/${stem}.yaml"
done

for f in "$TMP_DIR/upstream/mosdns"/*.txt; do
    [ -f "$f" ] || continue
    tr -d '\r' < "$f" > "$REPO_ROOT/rules/mosdns/$(basename "$f")"
done

echo "[amoc-guard] Rules synced into $REPO_ROOT/rules/{clash/*.yaml,mosdns/*.txt}"
