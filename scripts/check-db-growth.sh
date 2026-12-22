#!/usr/bin/env bash
# Regression test of the light chain (docs/design/M5-light-chain.md §3): a node must
# not store GRANDPA rounds. Runs a throwaway dev chain for SECONDS_UP (default 60),
# then counts the rounds in its database.
#   scripts/check-db-growth.sh [path to qv-node]     (default target/release/qv-node)
set -euo pipefail
cd "$(dirname "$0")/.."
bin=${1:-target/release/qv-node}
dir=$(mktemp -d)
pid=
cleanup() { [ -z "$pid" ] || kill "$pid" 2>/dev/null || true; rm -rf "$dir"; }
trap cleanup EXIT

"$bin" --dev --base-path "$dir" --rpc-port 19944 --port 31444 --no-prometheus > "$dir/log" 2>&1 &
pid=$!
sleep "${SECONDS_UP:-60}"
kill -0 "$pid" 2>/dev/null || { tail -20 "$dir/log"; echo "FAIL: the node stopped" >&2; exit 1; }
finalized=$(grep -o 'finalized #[0-9]*' "$dir/log" | tail -1 | tr -dc 0-9)
kill "$pid"; wait "$pid" 2>/dev/null || true; pid=
[ "${finalized:-0}" -gt 2 ] || { tail -20 "$dir/log"; echo "FAIL: no finality, nothing tested" >&2; exit 1; }

rounds=$("$bin" prune-grandpa-rounds --dev --base-path "$dir" --dry-run 2>/dev/null \
  | sed -n 's/^stored GRANDPA rounds: \([0-9]*\).*/\1/p')
echo "finalized #$finalized, stored rounds: ${rounds:-?}"
[ "$rounds" = 0 ] || { echo "FAIL: GRANDPA rounds are stored" >&2; exit 1; }
echo PASS
