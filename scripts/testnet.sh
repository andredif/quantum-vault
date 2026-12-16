#!/usr/bin/env bash
# Quantum Vault four-validator Docker testnet. See docker/README.md.
#
#   scripts/testnet.sh build     cargo build --release -p qv-node -p qv-wallet + docker image
#   scripts/testnet.sh up        start the four validators
#   scripts/testnet.sh status    best / finalised block and peers per node, Bitcoin
#                                Ethereum and Solana checkpoints, attestations, health summary
#   scripts/testnet.sh wait N    wait until every running node has finalised block N
#   scripts/testnet.sh fault     fault-tolerance test (1 of 4 down, then 2 of 4 down)
#   scripts/testnet.sh relay     start the relayers: Bitcoin headers (mempool.space -> alice) and
#                                Ethereum finality (beacon light-client API -> alice)
#   scripts/testnet.sh monitoring  start Prometheus + Grafana (http://127.0.0.1:3000, checkpoint dashboard)
#   scripts/testnet.sh health    checkpoint health of every source (exit code 0 ok, 1 warning, 2 critical)
#   scripts/testnet.sh logs [n]  follow the logs (all nodes, or one: alice|bob|charlie|dave|relayer|eth-relayer)
#   scripts/testnet.sh down [-v] stop the testnet (-v also deletes the chain data)
set -euo pipefail
cd "$(dirname "$0")/.."

COMPOSE=(docker compose -f docker/docker-compose.yml)
IMAGE=quantum-vault-node:local
NODES=(alice bob charlie dave)
declare -A PORT=([alice]=9944 [bob]=9945 [charlie]=9946 [dave]=9947)

die() { echo "testnet: $*" >&2; exit 1; }

rpc() { # port method [params-json]
  curl -sf -m 3 -H 'Content-Type: application/json' \
    -d "{\"id\":1,\"jsonrpc\":\"2.0\",\"method\":\"$2\",\"params\":${3:-[]}}" \
    "http://127.0.0.1:$1" 2>/dev/null
}

# Prints "best finalized peers" for a node, or nothing if it does not answer.
node_numbers() {
  local port=$1 best fin_hash fin peers
  best=$(rpc "$port" chain_getHeader) || return 0
  fin_hash=$(rpc "$port" chain_getFinalizedHead) || return 0
  fin_hash=$(python3 -c 'import json,sys; print(json.load(sys.stdin)["result"])' <<<"$fin_hash")
  fin=$(rpc "$port" chain_getHeader "[\"$fin_hash\"]") || return 0
  peers=$(rpc "$port" system_health) || return 0
  python3 - "$best" "$fin" "$peers" <<'PY'
import json, sys
best, fin, health = (json.loads(a)["result"] for a in sys.argv[1:4])
print(int(best["number"], 16), int(fin["number"], 16), health["peers"])
PY
}

finalized_of() { # node -> finalized number, or empty if the node does not answer
  local n; n=$(node_numbers "${PORT[$1]}")
  if [ -n "$n" ]; then echo "$n" | cut -d' ' -f2; fi
}

# Container state (running, exited, …) or "absent". `docker ps` filters by exact name
# and object type, unlike a bare `docker inspect` whose partial output on error
# leaked into the status table.
container_state() { # node
  local s; s=$(docker ps -a --filter "name=^qv-$1\$" --format '{{.State}}' 2>/dev/null | head -1)
  echo "${s:-absent}"
}

cmd_build() {
  echo "testnet: building qv-node and qv-wallet (release)…"
  cargo build --release -p qv-node -p qv-wallet
  echo "testnet: building image $IMAGE…"
  docker build -f docker/Dockerfile -t "$IMAGE" .
}

cmd_up() {
  docker image inspect "$IMAGE" > /dev/null 2>&1 || die "image $IMAGE missing: run 'scripts/testnet.sh build'"
  "${COMPOSE[@]}" up -d
  echo "testnet: started; RPC on 127.0.0.1:9944 (alice) … 9947 (dave). 'scripts/testnet.sh status' to watch."
}

# Bitcoin light client state via the runtime API: "best settled" heights.
bitcoin_numbers() { # port
  local best settled
  best=$(rpc "$1" state_call '["CheckpointsApi_best_tip","0x"]') || return 0
  settled=$(rpc "$1" state_call '["CheckpointsApi_settled_tip","0x"]') || return 0
  python3 - "$best" "$settled" <<'PY'
import json, sys
def height(r):
    b = bytes.fromhex(json.loads(r)["result"][2:])
    return int.from_bytes(b[1:5], "little") if b and b[0] == 1 else "-"
print(height(sys.argv[1]), height(sys.argv[2]))
PY
}

eth_numbers() { # port
  local r
  r=$(rpc "$1" state_call '["CheckpointsApi_eth_sync_state","0x"]') || return 0
  python3 - "$r" <<'PY'
import json, sys
b = bytes.fromhex(json.loads(sys.argv[1])["result"][2:])
if b and b[0] == 1:
    slot, period = int.from_bytes(b[1:9], "little"), int.from_bytes(b[9:17], "little")
    nxt, halted = b[17], b[18]
    print(slot, period, "known" if nxt else "unknown", "HALTED" if halted else "")
PY
}

sol_numbers() { # port
  local r
  r=$(rpc "$1" state_call '["CheckpointsApi_sol_state","0x"]') || return 0
  python3 - "$r" <<'PY'
import json, sys
b = bytes.fromhex(json.loads(sys.argv[1])["result"][2:])
if b and b[0] == 1:
    le = lambda o: int.from_bytes(b[o:o + 8], "little")
    anchor, interval, nxt = le(1), le(9), le(17)
    latest = "none"
    if b[25] == 1:   # Some(SolCheckpoint): target, slot, ...
        latest = str(le(34))
    print(interval, nxt, latest)
PY
}

cmd_status() {
  printf '%-8s %-8s %8s %10s %6s\n' node state best finalized peers
  for n in "${NODES[@]}"; do
    local state numbers
    state=$(container_state "$n")
    numbers=$(node_numbers "${PORT[$n]}")
    if [ -n "$numbers" ]; then
      read -r best fin peers <<<"$numbers"
      printf '%-8s %-8s %8s %10s %6s\n' "$n" "$state" "$best" "$fin" "$peers"
    else
      printf '%-8s %-8s %8s %10s %6s\n' "$n" "$state" - - -
    fi
  done
  local btc; btc=$(bitcoin_numbers "${PORT[alice]}")
  if [ -n "$btc" ]; then
    read -r bbest bsettled <<<"$btc"
    echo "bitcoin light client (alice): best #$bbest, settled #$bsettled"
    local eth; eth=$(eth_numbers "${PORT[alice]}")
    if [ -n "$eth" ]; then
      read -r eslot eperiod enext ehalt <<<"$eth"
      echo "ethereum light client (alice): finalized slot $eslot, period $eperiod, next committee $enext $ehalt"
    fi
    local sol; sol=$(sol_numbers "${PORT[alice]}")
    if [ -n "$sol" ]; then
      read -r sinterval snext slatest <<<"$sol"
      echo "solana observations (alice): every $sinterval slots, next target $snext, latest checkpoint slot $slatest"
    fi
    if [ -x target/release/qv-node ]; then
      target/release/qv-node attestation status --node "http://127.0.0.1:${PORT[alice]}" --last 3 2>/dev/null || true
      target/release/qv-node checkpoints health --node "http://127.0.0.1:${PORT[alice]}" --summary 2>/dev/null || true
    fi
  fi
}

cmd_wait() { # target [timeout-seconds]
  local target=$1 timeout=${2:-180} start=$SECONDS
  echo "testnet: waiting for finalised block #$target on every running node…"
  while :; do
    local ok=1 any=0
    for n in "${NODES[@]}"; do
      [ "$(container_state "$n")" = running ] || continue
      any=1
      local f; f=$(finalized_of "$n")
      { [ -n "$f" ] && [ "$f" -ge "$target" ]; } || ok=0
    done
    [ $any = 1 ] && [ $ok = 1 ] && { cmd_status; return 0; }
    [ $((SECONDS - start)) -ge "$timeout" ] && { cmd_status; die "timeout waiting for #$target"; }
    sleep 3
  done
}

# Finality must advance by at least `min` blocks on `node` within `seconds`.
expect_finality_advances() { # node seconds min label
  local node=$1 seconds=$2 min=$3 label=$4 before after
  before=$(finalized_of "$node"); [ -n "$before" ] || die "$node does not answer"
  sleep "$seconds"
  after=$(finalized_of "$node")
  echo "testnet: [$label] $node finalised #$before -> #$after in ${seconds}s"
  [ $((after - before)) -ge "$min" ] || die "FAIL [$label]: finality did not advance by $min"
}

# Finality must stay put on `node` while blocks keep being produced.
expect_finality_stalls() { # node seconds label
  local node=$1 seconds=$2 label=$3 b0 f0 b1 f1
  sleep 12 # let in-flight rounds conclude
  read -r b0 f0 _ <<<"$(node_numbers "${PORT[$node]}")"
  sleep "$seconds"
  read -r b1 f1 _ <<<"$(node_numbers "${PORT[$node]}")"
  echo "testnet: [$label] $node best #$b0 -> #$b1, finalised #$f0 -> #$f1 in ${seconds}s"
  [ "$b1" -gt "$b0" ] || die "FAIL [$label]: block production stopped"
  [ "$f1" -eq "$f0" ] || die "FAIL [$label]: finality advanced without a 2/3 majority"
}

cmd_fault() {
  echo "testnet: fault-tolerance test (GRANDPA needs 3 of 4 votes)"
  "${COMPOSE[@]}" start > /dev/null
  cmd_wait 3 240

  echo; echo "testnet: 1) stopping dave (3 of 4 validators left)"
  "${COMPOSE[@]}" stop dave > /dev/null
  expect_finality_advances alice 60 3 "3/4 online"

  echo; echo "testnet: 2) stopping charlie too (2 of 4 left: no 2/3 majority)"
  "${COMPOSE[@]}" stop charlie > /dev/null
  expect_finality_stalls alice 48 "2/4 online"

  echo; echo "testnet: 3) restarting charlie and dave"
  local stalled; stalled=$(finalized_of alice)
  "${COMPOSE[@]}" start charlie dave > /dev/null
  cmd_wait $((stalled + 3)) 240

  echo; echo "testnet: PASS: finality survives one validator down, stalls safely with two, recovers"
}

case "${1:-}" in
  build) cmd_build ;;
  up) cmd_up ;;
  status) cmd_status ;;
  wait) cmd_wait "${2:?block number}" "${3:-180}" ;;
  fault) cmd_fault ;;
  monitoring) "${COMPOSE[@]}" --profile monitoring up -d prometheus grafana
         echo "monitoring: Grafana http://127.0.0.1:3000 (dashboard 'Quantum Vault — checkpoints'), Prometheus http://127.0.0.1:9090/alerts" ;;
  health) target/release/qv-node checkpoints health --node "http://127.0.0.1:${PORT[alice]}" ;;
  relay) "${COMPOSE[@]}" --profile relay up -d relayer eth-relayer
         echo "testnet: relayers started; 'scripts/testnet.sh logs relayer eth-relayer' to follow them" ;;
  logs) shift; "${COMPOSE[@]}" --profile relay logs -f --tail=50 "$@" ;;
  down) shift; "${COMPOSE[@]}" --profile relay --profile monitoring down "$@"
         # `down -v` skips volumes whose labels it does not recognise ("Volume was
         # not created by Docker Compose"): remove the project's volumes explicitly.
         if [[ " $* " == *" -v "* || " $* " == *" --volumes "* ]]; then
           vols=$(docker volume ls -q --filter name='^quantum-vault_')
           if [[ -n "$vols" ]]; then docker volume rm $vols; fi
         fi ;;
  *) sed -n '2,15p' "$0"; exit 1 ;;
esac
