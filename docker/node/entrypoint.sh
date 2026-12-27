#!/usr/bin/env bash
# Entry point of the Quantum Vault node image (docker/Dockerfile.release).
#
#   run                          start a node configured by QV_* variables (default)
#   init-validator NAME [ADDR]   create validator keys in /keys and print the descriptor
#   init-node-key [ADDR]         create /keys/node.key (fixed PeerId) and print the bootnode
#   new-account NAME             create an ML-DSA-65 account in /keys/NAME.suri
#   relay-btc | relay-eth        Bitcoin / Ethereum relayer, signer from /keys/relayer.suri
#   faucet                       testnet faucet, account from /keys/faucet.suri, ledger in /data
#   <anything else>              passed to qv-node (e.g. `testnet-spec …`, `--help`)
#
# Variables of `run` (see docker/node/.env.example):
#   QV_CHAIN        chain spec path inside the container (default: the baked-in testnet spec)
#   QV_ROLE         full | validator | archive (default full)
#   QV_NAME         node name shown to peers (default: the container hostname)
#   QV_PUBLIC_ADDR  public P2P address, e.g. /ip4/203.0.113.7/tcp/30333 (recommended)
#   QV_BOOTNODES    extra bootnodes, space separated (the chain spec has its own)
#   QV_SOLANA_RPC_1, QV_SOLANA_RPC_2   Solana providers (validators)
#   QV_EXTRA_ARGS   more qv-node flags, space separated
set -euo pipefail

KEYS=/keys
DEFAULT_CHAIN=/qv/chainspecs/qv-testnet.json

die() { echo "qv-entrypoint: $*" >&2; exit 1; }

new_phrase() {
	qv-node key generate --words 24 --output-type json | jq -er .secretPhrase
}

write_secret() { # path content (no trailing newline: --node-key-file reads 64 hex chars exactly)
	[ -e "$1" ] && die "$1 exists: refusing to overwrite a secret"
	(umask 077; printf '%s' "$2" > "$1")
}

init_validator() {
	local name=${1:-} addr=${2:-}
	[ -n "$name" ] || die "usage: init-validator NAME [/ip4/<public ip>/tcp/30333 | /dns4/<host>/tcp/30333]"
	[ -w "$KEYS" ] || die "$KEYS is not writable (mount ./keys, owned by uid 1000)"
	if [ ! -e "$KEYS/validator.suri" ]; then
		write_secret "$KEYS/validator.suri" "$(new_phrase)//validator"
		echo "created $KEYS/validator.suri (24-word mnemonic + //validator): BACK IT UP OFFLINE" >&2
	else
		echo "keeping existing $KEYS/validator.suri" >&2
	fi
	if [ ! -e "$KEYS/node.key" ]; then
		write_secret "$KEYS/node.key" "$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
		echo "created $KEYS/node.key (P2P identity)" >&2
	fi
	local args=(testnet-validator --name "$name" --key-file "$KEYS/validator.suri" --node-key-file "$KEYS/node.key")
	[ -n "$addr" ] && args+=(--public-addr "$addr")
	qv-node "${args[@]}" > "$KEYS/$name.validator.json"
	echo "descriptor (public, send it to the chain-spec coordinator): $KEYS/$name.validator.json" >&2
	cat "$KEYS/$name.validator.json"
}

init_node_key() {
	local addr=${1:-}
	[ -w "$KEYS" ] || die "$KEYS is not writable (mount ./keys, owned by uid 1000)"
	if [ ! -e "$KEYS/node.key" ]; then
		write_secret "$KEYS/node.key" "$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')"
		echo "created $KEYS/node.key (P2P identity)" >&2
	fi
	local peer
	peer=$(qv-node p2p-peer-id --node-key-file "$KEYS/node.key" | sed -n 's/^PeerId: //p')
	if [ -n "$addr" ]; then
		echo "${addr%/}/p2p/$peer" | tee "$KEYS/bootnode.txt"
	else
		echo "$peer"
	fi
}

new_account() {
	local name=${1:-}
	[ -n "$name" ] || die "usage: new-account NAME"
	[ -w "$KEYS" ] || die "$KEYS is not writable"
	write_secret "$KEYS/$name.suri" "$(new_phrase)"
	echo "created $KEYS/$name.suri (24-word mnemonic): BACK IT UP OFFLINE" >&2
	qv-node pq-account --suri "$(cat "$KEYS/$name.suri")" | tee "$KEYS/$name.account.txt"
}

relayer_suri() {
	[ -r "$KEYS/relayer.suri" ] || die "missing $KEYS/relayer.suri (new-account relayer, then fund it)"
	head -n1 "$KEYS/relayer.suri"
}

run_node() {
	local chain=${QV_CHAIN:-$DEFAULT_CHAIN} role=${QV_ROLE:-full}
	[ -r "$chain" ] || die "chain spec $chain not found (set QV_CHAIN or mount it)"
	local args=(
		--chain="$chain"
		--base-path=/data
		--name="${QV_NAME:-$(hostname)}"
		--listen-addr=/ip4/0.0.0.0/tcp/30333
		# RPC listens on the container interface; the port mappings of docker-compose.yml
		# (127.0.0.1 on the host) decide who reaches it and the metrics. Safe methods only.
		--rpc-methods=safe --rpc-cors=all
		--prometheus-external
	)
	case "$role" in
	full) args+=(--rpc-external) ;;
	archive) args+=(--rpc-external --state-pruning=archive --blocks-pruning=archive) ;;
	validator)
		# Substrate calls any non-loopback RPC listener on a validator "unsafe"; here it is
		# the container's private interface, published only on the host loopback.
		args+=(--unsafe-rpc-external)
		[ -r "$KEYS/validator.suri" ] || die "validator: missing $KEYS/validator.suri (run init-validator)"
		[ -r "$KEYS/node.key" ] || die "validator: missing $KEYS/node.key (run init-validator)"
		args+=(
			--validator
			--validator-key-file="$KEYS/validator.suri"
			--solana-rpc="${QV_SOLANA_RPC_1:-https://api.mainnet-beta.solana.com}"
			--solana-rpc="${QV_SOLANA_RPC_2:-https://solana-rpc.publicnode.com}"
		)
		;;
	*) die "QV_ROLE must be full, validator or archive (got '$role')" ;;
	esac
	# A fixed node key keeps the PeerId stable (bootnodes); otherwise the node creates
	# one in /data on first start.
	[ -r "$KEYS/node.key" ] && args+=(--node-key-file="$KEYS/node.key")
	[ -n "${QV_PUBLIC_ADDR:-}" ] && args+=(--public-addr="$QV_PUBLIC_ADDR")
	local b
	for b in ${QV_BOOTNODES:-}; do args+=(--bootnodes="$b"); done
	# shellcheck disable=SC2206
	[ -n "${QV_EXTRA_ARGS:-}" ] && args+=(${QV_EXTRA_ARGS})
	echo "qv-entrypoint: role=$role chain=$chain" >&2
	exec qv-node "${args[@]}"
}

cmd=${1:-run}
[ $# -gt 0 ] && shift
case "$cmd" in
run) run_node ;;
init-validator) init_validator "$@" ;;
init-node-key) init_node_key "$@" ;;
new-account) new_account "$@" ;;
relay-btc)
	exec qv-node btc-relay --node="${QV_NODE_RPC:-http://node:9944}" \
		--esplora="${QV_ESPLORA:-https://mempool.space/api}" --suri="$(relayer_suri)" --interval=60 ;;
relay-eth)
	exec qv-node eth-relay --node="${QV_NODE_RPC:-http://node:9944}" \
		--beacon="${QV_BEACON:-https://ethereum-beacon-api.publicnode.com}" --suri="$(relayer_suri)" --interval=60 ;;
faucet)
	exec qv-node faucet --node="${QV_NODE_RPC:-http://node:9944}" --behind-proxy \
		--suri-file="$KEYS/faucet.suri" --ledger=/data/faucet-ledger.jsonl \
		--per-ip="${QV_FAUCET_PER_IP:-3}" --per-day="${QV_FAUCET_PER_DAY:-1000}" "$@" ;;
*) exec qv-node "$cmd" "$@" ;;
esac
