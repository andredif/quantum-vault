# QBind public testnet: one node per machine

(Launch layout with two hosts, validators + gateway with RPC, stats API and website:
`docker/LIVE.md`.)

`docker/node/` runs **one** Quantum Vault node on a Docker host (an AWS t3.small is
enough). The same two files serve everyone:

| file | what it is |
|---|---|
| `docker-compose.yml` | the node, plus the optional `relay` and `public-rpc` profiles |
| `.env.example` | settings (copy to `.env`) |
| `../aws-user-data.sh` | EC2 user data (`QV_LAYOUT=node`): Docker, swap, the two files above, start |
| `entrypoint.sh` | inside the image: node from `QV_*` variables, key helpers |

The image (`docker/Dockerfile.release`) builds `qv-node` and `qv-wallet` from source.
Default image: `ghcr.io/andredif/quantum-vault-node:testnet`. The chain spec is **not** in
the image: the node reads `./chainspec/qv-testnet.json`, next to `docker-compose.yml`.

Everything post-quantum on the local testnet is post-quantum here: ML-DSA-87 Aura seals
and GRANDPA votes, Noise `XXhfs` (X25519 + ML-KEM-768 + HQC-3) with ML-DSA-87 PeerIds,
ML-DSA transactions, dual-signed checkpoint attestations.

## Join the testnet (anyone)

A full node: it follows and verifies the chain, serves RPC to you, cannot author blocks.

```bash
mkdir -p qbind-node/chainspec && cd qbind-node
curl -fsSLO https://raw.githubusercontent.com/andredif/quantum-vault/main/docker/node/docker-compose.yml
curl -fsSL  https://raw.githubusercontent.com/andredif/quantum-vault/main/docker/node/.env.example -o .env
curl -fsSL  https://qbind.network/chainspec/qv-testnet.json -o chainspec/qv-testnet.json
echo "0f76208d02916c23d4abfbac1e4f20ecc4959cbaacb70d509d897d1b7fa86919  chainspec/qv-testnet.json" | sha256sum -c
# edit .env: QV_NAME, and QV_PUBLIC_ADDR if the machine is reachable from the internet
docker compose up -d
docker compose logs -f node        # "Imported #…", "finalized #…", peers > 0
```

Open TCP 30333 inbound if you set `QV_PUBLIC_ADDR` (otherwise the node still works,
dialling out only). RPC stays on `127.0.0.1:9944`:

```bash
curl -s -H 'Content-Type: application/json' -d '{"id":1,"jsonrpc":"2.0","method":"system_health","params":[]}' http://127.0.0.1:9944
ssh -L 9944:127.0.0.1:9944 ubuntu@<host>    # wallet/extension on your laptop -> ws://127.0.0.1:9944
```

Requirements: Docker with Compose, 2 GB RAM + 2 GB swap, 20 GB disk to start.

## On AWS

| setting | value |
|---|---|
| AMI | Ubuntu Server 24.04 LTS (x86_64) |
| type | `t3.small` (2 vCPU, 2 GB). Credit specification **Unlimited**: a validator signs every block, a 20 % CPU baseline is tight |
| disk | 30 GB gp3 |
| IP | Elastic IP (stable bootnode addresses); associate it before the first boot or set `QV_PUBLIC_ADDR` by hand |
| security group | in: TCP 30333 from 0.0.0.0/0; TCP 22 from your IP; TCP 80/443 only on the `public-rpc` host. Never 9944 or 9615 |
| user data | `docker/aws-user-data.sh` (edit `QV_NAME`, `QV_ROLE`, `QV_REF` at the top; `QV_LAYOUT=node`) |

The user data installs Docker, adds a 2 GB swap file, writes
`/opt/quantum-vault/{docker-compose.yml,.env}` with the instance's public IP and starts
the node, except for validators (they need keys first). Logs: `/var/log/cloud-init-output.log`.

## Bootstrapping the network (coordinator)

The validator set is **fixed in the genesis** (ROADMAP M5: validator-set management
comes before a long-lived public network). Choose it before creating the chain spec:

* **4 validators** (recommended): GRANDPA needs more than 2/3 of the votes, i.e. 3 of 4,
  so the network keeps finalising with one machine down.
* 3 validators: 3 of 3 are needed; one machine down stops finality (blocks are still
  produced and are finalised when it comes back).

Other people join as full nodes. Adding a validator later means a new genesis (or a
runtime upgrade through sudo once validator management exists).

### 1. Build and publish the image

On a machine with ≥ 4 cores and 8 GB RAM (not a t3.small), or with the GitHub workflow
`ci/github-actions-node-image.yml` (move it to `.github/workflows/`, push a `v0.1.0` tag):

```bash
docker build -f docker/Dockerfile.release -t ghcr.io/andredif/quantum-vault-node:testnet .
docker push ghcr.io/andredif/quantum-vault-node:testnet
```

Make the GHCR package public so hosts can pull without logging in.

### 2. Validator keys (on each validator machine)

```bash
cd /opt/quantum-vault
docker compose run --rm node init-validator qv-1 /ip4/<elastic ip>/tcp/30333
```

This writes into `./keys` (uid 1000, mode 0600):

* `validator.suri`: a new 24-word mnemonic + `//validator`. Its ML-DSA-87 key is the
  Aura **and** GRANDPA key; the dual attestation key derives from it. **Back it up offline**;
  it never leaves the machine.
* `node.key`: the P2P identity (ML-DSA-87 PeerId), so the bootnode address is stable.
* `qv-1.validator.json`: the **public** descriptor (keys, PeerId, bootnode address). Send it
  to the coordinator.

Use a DNS name instead of the IP if you have one: `/dns4/qv1.example.org/tcp/30333`.

### 3. Accounts (coordinator, any machine with the image)

```bash
mkdir -p keys && docker compose run --rm node new-account sudo      # sudo + faucet
docker compose run --rm node new-account relayer                    # signs relayed headers
```

Each prints the account (`Account (SS58): …`) and keeps the mnemonic in `keys/<name>.suri`.
The public dev accounts (`//Alice` …) have **no funds** on this network (CLAUDE.md rule 10).

### 4. Chain spec

Put the four descriptors in `testnet/validators/` and run, from the repository root:

```bash
docker run --rm -v "$PWD/testnet:/t" ghcr.io/andredif/quantum-vault-node:testnet \
  testnet-spec --name "Quantum Vault Testnet" --id qv_testnet_1 \
  --validator /t/validators/qv-1.validator.json /t/validators/qv-2.validator.json \
              /t/validators/qv-3.validator.json /t/validators/qv-4.validator.json \
  --sudo <sudo SS58> --endow <relayer SS58> --raw > testnet/chainspecs/qv-testnet.json
```

The genesis is the `local_testnet_4` preset (Bitcoin, Ethereum and Solana starts,
attestation interval 1, Solana grid 150) with the validators, attestation set, sudo key and
balances replaced. `testnet-spec` refuses dev accounts and any preset field it does not
know. Bootnodes come from the descriptors (`--bootnode` adds more). Without `--raw` it
prints the readable plain spec.

Copy the file to every host as `chainspec/qv-testnet.json`, next to `docker-compose.yml`,
and publish it with its SHA-256 so others can join (the gateway serves
`https://<domain>/chainspec/qv-testnet.json`). A new genesis changes the checksum in
"Join the testnet" above and in the main README.

### 5. Start

On each validator (`QV_ROLE=validator` in `.env`):

```bash
docker compose pull && docker compose up -d && docker compose logs -f node
```

Expected: `validator keys loaded`, then `Prepared block for proposing`, `Imported #…`, and
`finalized #…` a few blocks behind once 3 of 4 validators are up. Each node should show 3
peers (`system_health`).

On one machine, the relayers (fund `relayer` first if you did not endow it in the genesis):

```bash
docker compose --profile relay up -d
```

Optional public RPC for wallets and the web app (DNS `A` record → this machine, ports
80/443 open, `QV_RPC_DOMAIN` in `.env`; preferably a full or archive node, not a validator):

```bash
docker compose --profile public-rpc up -d      # wss://<QV_RPC_DOMAIN>
```

### 6. Funds for testers

The sudo account is the faucet. With the image's `qv-wallet` or `qv-node pq-transfer`
(`scripts/pq-transfer.sh` with `RPC=` pointing at a node), send units to testers' accounts.

## Operations

```bash
docker compose ps                         # health: healthy = RPC answers
docker compose logs --tail 100 node
docker compose pull && docker compose up -d   # upgrade (same chain spec!)
docker compose down                       # stop, keep the chain data (volume qv-data)
docker compose down -v                    # also delete the chain data (keys/ stays)
```

Prometheus metrics: `127.0.0.1:9615` (the `docker/monitoring/` stack can scrape it through
a tunnel). `qv-node checkpoints health --node http://127.0.0.1:9944` from the image gives the
checkpoint report:

```bash
docker compose exec node qv-node checkpoints health --node http://127.0.0.1:9944
```

## Security notes

* `keys/validator.suri` controls a validator's votes: whoever has it can equivocate in
  its name. Keep the instance patched and SSH restricted; never commit `keys/`.
* RPC is published only on loopback; the `public-rpc` profile exposes safe methods only.
* The genesis sudo key can change anything on this testnet; keep it offline.
* This is a test network: no value, it may be reset with a new genesis.
