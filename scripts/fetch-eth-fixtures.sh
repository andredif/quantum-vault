#!/usr/bin/env bash
# Download real Ethereum light-client data from a beacon API into
# pallets/checkpoints/fixtures/eth/ (test vectors and the genesis bootstrap for
# M3 step 3, see docs/design/M3-ethereum.md).
#
#   scripts/fetch-eth-fixtures.sh [BEACON_API_URL]
#
# Default: https://ethereum-beacon-api.publicnode.com (any beacon node with the
# light-client server works: Lodestar, Nimbus, Lighthouse, Teku, Prysm).
set -euo pipefail
cd "$(dirname "$0")/.."
BEACON=${1:-https://ethereum-beacon-api.publicnode.com}
OUT=pallets/checkpoints/fixtures/eth
mkdir -p "$OUT"

python3 - "$BEACON" "$OUT" <<'PY'
import json, sys, urllib.request, urllib.error

base, out = sys.argv[1].rstrip("/"), sys.argv[2]
SLOTS_PER_PERIOD = 32 * 256

def get(path):
    req = urllib.request.Request(base + path, headers={
        "Accept": "application/json", "User-Agent": "quantum-vault-fixtures/1"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)

def save(name, obj):
    with open(f"{out}/{name}", "w") as f:
        json.dump(obj, f, indent=1)
        f.write("\n")
    print(f"  wrote {out}/{name}")

def root_of_slot(slot):
    return get(f"/eth/v1/beacon/headers/{slot}")["data"]["root"]

print(f"beacon API: {base}")
save("genesis.json", get("/eth/v1/beacon/genesis"))
save("fork_schedule.json", get("/eth/v1/config/fork_schedule"))

fin = get("/eth/v1/beacon/light_client/finality_update")
slot = int(fin["data"]["finalized_header"]["beacon"]["slot"])
period = slot // SLOTS_PER_PERIOD
print(f"latest finalized slot {slot} (period {period}, fork {fin.get('version')})")

# Preferred: bootstrap in the previous period, so the vectors cross a committee
# rotation. Fallback: bootstrap in the current period.
for start in (period - 1, period):
    try:
        updates = get(f"/eth/v1/beacon/light_client/updates?start_period={start}&count={period - start + 1}")
        first = updates[0]["data"]["finalized_header"]["beacon"]
        root = root_of_slot(first["slot"])
        boot = get(f"/eth/v1/beacon/light_client/bootstrap/{root}")
    except (urllib.error.HTTPError, IndexError, KeyError) as e:
        print(f"  bootstrap in period {start} not available ({e}), trying the next one")
        continue
    save("bootstrap.json", {"block_root": root, **boot})
    save("updates.json", updates)
    # A fresh finality update, fetched after the updates so that it is newer.
    save("finality_update.json", get("/eth/v1/beacon/light_client/finality_update"))
    print(f"bootstrap: slot {first['slot']} (period {start}), root {root}; "
          f"{len(updates)} period update(s)")
    break
else:
    sys.exit("no bootstrap available from this beacon API: try another one")
PY
echo "done. Push them on a side branch, e.g.:"
echo "  git checkout -b eth-fixtures && git add $OUT && git commit -m 'eth fixtures' && git push -u origin eth-fixtures && git checkout -"
