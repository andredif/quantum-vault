#!/usr/bin/env bash
# Send an ML-DSA-signed balance transfer to a running Quantum Vault node.
#
#   scripts/pq-transfer.sh //Alice //Bob 10
#   scripts/pq-transfer.sh "<mnemonic>//quantum-vault//0" 0x<account-id> 1.5
#
# Env: NODE_BIN (default target/release/qv-node), RPC (default http://127.0.0.1:9944)
set -euo pipefail

FROM="${1:?usage: $0 <from-suri> <to> <amount-in-UNIT>}"
TO="${2:?usage: $0 <from-suri> <to> <amount-in-UNIT>}"
AMOUNT_UNIT="${3:?usage: $0 <from-suri> <to> <amount-in-UNIT>}"
NODE_BIN="${NODE_BIN:-target/release/qv-node}"
RPC="${RPC:-http://127.0.0.1:9944}"

rpc() { # method, params-json
  curl -sS -H 'Content-Type: application/json' \
    -d "{\"id\":1,\"jsonrpc\":\"2.0\",\"method\":\"$1\",\"params\":$2}" "$RPC"
}
field() { python3 -c "import json,sys; r=json.load(sys.stdin); print(r['result']) if 'result' in r else sys.exit('RPC error: '+json.dumps(r.get('error')))"; }

# 1 UNIT = 10^12 plancks (python avoids float rounding in bash).
AMOUNT=$(python3 -c "from decimal import Decimal; print(int(Decimal('$AMOUNT_UNIT') * 10**12))")

SS58=$("$NODE_BIN" pq-account --suri "$FROM" | awk -F': ' '/SS58/ {print $2}')
GENESIS=$(rpc chain_getBlockHash '[0]' | field)
NONCE=$(rpc system_accountNextIndex "[\"$SS58\"]" | field)

echo "from:    $SS58 (nonce $NONCE)"
echo "to:      $TO"
echo "amount:  $AMOUNT_UNIT UNIT ($AMOUNT plancks)"

XT=$("$NODE_BIN" pq-transfer --suri "$FROM" --to "$TO" --amount "$AMOUNT" \
      --nonce "$NONCE" --genesis-hash "$GENESIS")
echo "extrinsic: $(( (${#XT} - 2) / 2 )) bytes"

rpc author_submitExtrinsic "[\"$XT\"]" | field | sed 's/^/tx hash: /'
