#!/usr/bin/env bash
# Create the keys of the four validators of this host and the .env of the compose.
#
#   ./init.sh <public DNS name of this host>      e.g. validators.quantumvault.io
#
# Writes keys/qv-N/{validator.suri,node.key,qv-N.validator.json} (secrets mode 0600,
# owner uid 1000) and .env (host name, internal bootnodes). Existing keys are kept.
# Send the four keys/qv-N/qv-N.validator.json (public) to whoever builds the chain spec.
set -euo pipefail
cd "$(dirname "$0")"

HOST=${1:?usage: ./init.sh <public DNS name of this host>}
mkdir -p chainspec
internal=()
for i in 1 2 3 4; do
	dir="keys/qv-$i"
	mkdir -p "$dir"
	sudo chown 1000:1000 "$dir" 2>/dev/null || chown 1000:1000 "$dir" 2>/dev/null || true
	chmod 700 "$dir"
	if [ ! -s "$dir/qv-$i.validator.json" ]; then
		docker compose run --rm --no-deps -T "qv-$i" init-validator "qv-$i" "/dns4/$HOST/tcp/$((30332 + i))" > /dev/null
	fi
	peer=$(sed -n 's/.*"peer_id": "\(Qm[^"]*\)".*/\1/p' "$dir/qv-$i.validator.json")
	[ -n "$peer" ] || { echo "no PeerId in $dir/qv-$i.validator.json" >&2; exit 1; }
	internal+=("/dns4/qv-$i/tcp/30333/p2p/$peer")
	echo "qv-$i: $peer"
done

touch .env
grep -v '^QV_VALIDATORS_HOST=\|^QV_INTERNAL_BOOTNODES=' .env > .env.tmp || true
{
	cat .env.tmp
	echo "QV_VALIDATORS_HOST=$HOST"
	echo "QV_INTERNAL_BOOTNODES=${internal[*]}"
} > .env
rm -f .env.tmp
echo
echo "Descriptors (public, for testnet-spec): keys/qv-{1,2,3,4}/qv-N.validator.json"
echo "Back up keys/qv-*/validator.suri OFFLINE. Next: docker/LIVE.md, step 4."
