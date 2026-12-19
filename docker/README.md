# Four-validator Docker testnet

(For a network across machines, one node per host, see `docker/node/README.md`.)

Four Quantum Vault validators (Alice, Bob, Charlie, Dave) on one machine, each in
its own container, on the `local4` chain spec. Everything that is post-quantum on
a real network is post-quantum here:

| layer | what runs |
|---|---|
| block production | Aura, blocks sealed with ML-DSA-87 (`--alice` … `--dave` keys) |
| finality | GRANDPA, votes and justifications signed with ML-DSA-87; **3 of 4** votes needed |
| P2P | Noise `XXhfs` (X25519 + ML-KEM-768 + HQC-3), ML-DSA-87 node identities (`Qm…` PeerIds) |
| transactions | ML-DSA-65 / ML-DSA-87 signatures (`qv-node pq-transfer`) |

## Requirements

Docker with the Compose plugin, the usual Rust build environment for `qv-node`
(`docs/DEV-CHAIN.md`), `curl` and `python3` for `scripts/testnet.sh`. About 2 GB of
RAM for the four nodes.

The image copies the binary built on the host (`target/release/qv-node`) into an
Ubuntu 24.04 base, so build on a glibc-compatible Linux (Ubuntu 24.04 or newer).

## Usage

```bash
scripts/testnet.sh build     # cargo build --release -p qv-node, then the image quantum-vault-node:local
scripts/testnet.sh up        # start the four validators
scripts/testnet.sh status    # best / finalised block and peers per node
scripts/testnet.sh logs bob  # follow one node's logs (no name: all nodes)
scripts/testnet.sh fault     # fault-tolerance test, below
scripts/testnet.sh down      # stop; `down -v` also deletes the chain data
```

A healthy network shows every node with **3 peers** and the finalised block a
couple of blocks behind the best block:

```
node     state        best  finalized  peers
alice    running        42         40      3
bob      running        42         40      3
charlie  running        42         40      3
dave     running        42         40      3
```

RPC endpoints on the host (safe methods only): `127.0.0.1:9944` (alice), `9945`
(bob), `9946` (charlie), `9947` (dave). Polkadot.js Apps can connect to
`ws://127.0.0.1:9944`. Prometheus metrics of alice: `127.0.0.1:9615`.

Sending a post-quantum transfer works as on the dev chain (`docs/DEV-CHAIN.md`),
through any node's RPC port, e.g. via charlie:

```bash
RPC=http://127.0.0.1:9946 scripts/pq-transfer.sh //Alice //Bob 10
```

## Bitcoin relayer

```bash
scripts/testnet.sh relay           # start the relayer container (profile `relay`)
scripts/testnet.sh logs relayer    # follow it
scripts/testnet.sh status          # adds "bitcoin light client (alice): best #…, settled #…"
```

The relayer reads Bitcoin mainnet headers from mempool.space and submits them to
alice, signed with the ML-DSA-65 dev account `//Ferdie`. From the genesis start
(977,760) it relays about 200 headers per block until it reaches the tip, then
follows new blocks every minute. On the way it crosses the difficulty retarget at
979,776, which the pallet recomputes on chain. Every node checks every header:
the relayer is untrusted.

`scripts/testnet.sh relay` also starts `eth-relayer`: Ethereum mainnet finality
from a beacon API (`QV_BEACON=<url>` to use another one) to alice, signed by
`//Eve`. It first catches up the sync committee periods since the genesis start
(slot 15,859,712, one update per ~27 h period), then follows finality every epoch;
`scripts/testnet.sh status` adds `ethereum light client (alice): finalized slot …`.

Solana needs no relayer: every validator observes it from two RPC providers
(`QV_SOLANA_RPC_1`, `QV_SOLANA_RPC_2`; defaults: the Solana Foundation's public
endpoint and publicnode) and the chain records a target slot every 150 slots once
3 of 4 validators agree. `status` shows `solana observations (alice): …`. Public
endpoints are rate limited; if the logs show `solana: …` errors, set your own.

### Monitoring

```bash
scripts/testnet.sh monitoring   # Prometheus :9090 + Grafana :3000
scripts/testnet.sh health       # one-shot report, exit code 0 ok / 1 warning / 2 critical
```

Grafana opens on the "Quantum Vault — checkpoints" dashboard: per source the
latest checkpoint, how old its source block is, the signers of the latest due
checkpoint and the health level; alarm events per hour. Prometheus evaluates
`docker/monitoring/alerts.yml` (http://127.0.0.1:9090/alerts); to be notified,
add an Alertmanager of your own. Try it: `docker stop qv-eth-relayer`, and after
~30 minutes the Ethereum source-age warning fires.

Each validator then attests the settled checkpoints with its dual key (ML-DSA-87 +
SLH-DSA). `scripts/testnet.sh status` shows the last three, e.g.
`bitcoin #979984: 4/4 attested`. To export one and check it offline:

```bash
./target/release/qv-node attestation export --height 979984 --out 979984.qvatt
./target/release/qv-node attestation verify 979984.qvatt
```

After pulling a change to the genesis (as with M3 step 2), restart from scratch:
`scripts/testnet.sh down -v && scripts/testnet.sh build && scripts/testnet.sh up`.

## Fault-tolerance test

`scripts/testnet.sh fault` checks GRANDPA's safety/liveness threshold with
post-quantum votes:

1. waits for finalised block #3 on all nodes;
2. stops **dave**: 3 of 4 validators are left (3 > 2/3 × 4), finality must keep
   advancing;
3. stops **charlie** too: 2 of 4 cannot form a 2/3 majority, blocks are still
   produced (Alice's and Bob's Aura slots) but finality must **stall**;
4. restarts charlie and dave: they catch up and finality must resume.

It ends with `PASS` or with the step that failed.

## Network identities

| node | node key (dev only, public) | PeerId |
|---|---|---|
| alice | `0x…01` | `QmagHpu3sArG47y8397JRZdiiXQpMiiTHaeThqMEYqSsrV` |
| bob | `0x…02` | `QmYT5jt8Ui8iL7toaWAEdwnh4QdEC1UCoqGxxEixwqAydq` |
| charlie | `0x…03` | `QmRT38DLxDtxbHQoFHoyWh2xHuZVMVguPfVMDxYqCGQfQD` |
| dave | `0x…04` | `QmYAkgXqeEaCJ4xXXqRq6dWFBzEpXPaKPtx8M6b6Nrmowk` |

Alice and Bob are the bootnodes (`/dns4/alice/tcp/30333/p2p/…`). Check a PeerId with
`qv-node p2p-peer-id --node-key <hex>`. These node keys and the `--alice` …
`--dave` consensus keys are public development keys: never use them outside this
local testnet.

## Files

- `docker/Dockerfile`: runtime image (host-built binary, non-root user, RPC healthcheck).
- `docker/Dockerfile.dockerignore`: only `target/release/qv-node` enters the build context.
- `docker/docker-compose.yml`: the four validators, one volume each.
- `scripts/testnet.sh`: build / up / status / fault / relay / logs / down.

### Key bindings (M4)

`scripts/testnet.sh build` also builds `target/release/qv-wallet`. On the testnet,
fees are paid by a dev account (`--payer //Bob`):

```bash
W=target/release/qv-wallet
$W pq-new                                   # NEW post-quantum mnemonic: write it down
$W addresses --chain btc                    # asks for your wallet's mnemonic
$W bind --chain btc --index 0 --payer //Bob # asks for both mnemonics, binds, shows it
$W show --address bc1q…
```

Air-gapped: `pq-show --export pq.pub` (offline) → `prepare --address … --pq-public
pq.pub --out req.json` (online) → `sign --request req.json --chain … --out
signed.json` (offline; `--external` to paste a signature made by a hardware or
other wallet) → `submit --signed signed.json --payer //Bob` (online). Then
`rotate` / `revoke` with the post-quantum mnemonic only.

Proofs for third parties (no secrets needed):

```bash
$W export-proof --address bc1q… --binding 0 --out bind.qvbind   # needs a node
$W verify-proof bind.qvbind                                     # offline
$W verify-proof bind.qvbind --authorities-hash 0x…              # pin the GRANDPA set
```
