#!/bin/sh
# Sync bundled Clash & MosDNS rule providers from upstream repository
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
RULES_REPO_URL="${RULES_REPO_URL:-https://github.com/KyleCyaN/clash-rule-providers.git}"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

echo "[amoc-guard] Syncing rules from $RULES_REPO_URL ..."
git clone --depth 1 "$RULES_REPO_URL" "$TMP_DIR/upstream"

mkdir -p "$REPO_ROOT/rules/clash" "$REPO_ROOT/rules/mosdns"
for f in "$TMP_DIR/upstream"/*.txt; do
    [ -f "$f" ] || continue
    tr -d '\r' < "$f" > "$REPO_ROOT/rules/clash/$(basename "$f")"
done
for f in "$TMP_DIR/upstream/mosdns"/*.txt; do
    [ -f "$f" ] || continue
    tr -d '\r' < "$f" > "$REPO_ROOT/rules/mosdns/$(basename "$f")"
done

echo "[amoc-guard] Rules synced into $REPO_ROOT/rules/{clash,mosdns}"
