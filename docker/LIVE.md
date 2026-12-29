# Going live: two hosts

The launch layout of the public testnet: two AWS instances (validators: c7i-flex.large,
gateway: t3.small). Both run from a clone of this repository in `/opt/quantum-vault`:
updates are `git pull` + `docker compose pull`; keys, chain spec and `.env` stay in the
layout directory, ignored by git.

| host | compose | runs | DNS (A record → Elastic IP) | inbound ports |
|---|---|---|---|---|
| **validators** | `docker/validators/` | the 4 genesis validators (`qv-1`…`qv-4`, started one after the other), BTC/ETH relayers | `validators.<domain>` | 30333–30336/tcp, 22 from your IP |
| **gateway** | `docker/gateway/` | archive node, stats API, Caddy (TLS), website | `<domain>`, `www`, `rpc`, `api` | 80, 443, 30333/tcp, 22 from your IP |

What the outside world sees:

* `https://<domain>`: the website (`docker/gateway/site/`, a live statistics page until you put your build there) and `https://<domain>/chainspec/qv-testnet.json`;
* `wss://rpc.<domain>`: public JSON-RPC (safe methods, rate limited) for wallets, the extension and the Binding page;
* `https://api.<domain>/stats` (JSON) and `/events` (Server-Sent Events): chain statistics, from `qv-node stats-api`;
* P2P: `validators.<domain>:30333-30336` and `rpc.<domain>:30333` are the bootnodes of the chain spec.

No RPC port of a validator is ever public; only the gateway has certificates. Joiners
need no RPC at all: their node syncs over P2P from the bootnodes (`docker/node/README.md`).

**Single point of failure.** All four validators on one host means that if it stops, the
chain stops (no blocks, no finality) until it is back; nothing is lost. Spread them later
with `docker/node/` on separate hosts: same keys (`keys/qv-N/`), same chain spec, only the
bootnode addresses change (a new chain spec is not needed if you keep the DNS names and
ports, e.g. by giving each new host `validators.<domain>`-style names per validator).

Measured on the Docker testnet: ~170 MB of RAM per idle node; attestation signing
(SLH-DSA, ~0.8 s) and Bitcoin catch-up are the CPU peaks. The composes cap each node's
caches (Substrate's defaults allow ~1 GiB per node): validators `--db-cache=128
--trie-cache-size=134217728`, gateway 256 MB each. c7i-flex.large (2 vCPU, 4 GB, no CPU
credits) + 4 GB swap for the validators; t3.small (credit specification Standard) + 2 GB
swap for the gateway.

## 1. Image

Build and push `ghcr.io/andredif/quantum-vault-node:testnet` (≥ 4 cores, ~1 h cold), or use
the GitHub workflow (`ci/github-actions-node-image.yml` → `.github/workflows/`, tag `v0.1.0`).
Make the GHCR package public.

```bash
docker build -f docker/Dockerfile.release -t ghcr.io/andredif/quantum-vault-node:testnet .
docker push ghcr.io/andredif/quantum-vault-node:testnet
```

## 2. Instances and DNS

Two instances: Ubuntu Server 24.04 LTS (x86_64), c7i-flex.large (validators) and t3.small
(gateway), 30 GB gp3 each, an Elastic IP each, the security groups of the table above.
User data: `docker/aws-user-data.sh` with `QV_LAYOUT=validators` and `QV_LAYOUT=gateway`
(edit the top of the script, `QV_REF` = the branch you pushed). It installs Docker, adds swap,
clones the repository into `/opt/quantum-vault` and pulls the images; it starts nothing.

DNS at your registrar (TTL 300 while you set up):

```
validators.<domain>   A  <validators Elastic IP>
<domain>              A  <gateway Elastic IP>
www.<domain>          A  <gateway Elastic IP>
rpc.<domain>          A  <gateway Elastic IP>
api.<domain>          A  <gateway Elastic IP>
```

## 3. Keys

On the **validators** host:

```bash
cd /opt/quantum-vault/docker/validators
./init.sh validators.<domain>
```

It creates `keys/qv-1` … `keys/qv-4` (each: `validator.suri` = 24 words + `//validator`,
`node.key`, the public `qv-N.validator.json`), `keys/relayer/relayer.suri` (prints the relayer
account) and writes `.env`. **Back up the four `validator.suri` and the relayer key offline.**

On the **gateway** host:

```bash
cd /opt/quantum-vault/docker/gateway
cp .env.example .env && nano .env                                     # QV_DOMAIN=<domain>
docker compose run --rm --no-deps node init-node-key /dns4/rpc.<domain>/tcp/30333   # prints the gateway bootnode
```

The sudo key (runtime upgrades, funding the faucet) should not live on a server: create it on your
own machine with the image (`docker run --rm -v "$PWD/keys:/keys" <image> new-account sudo`,
in an empty `keys` directory owned by uid 1000) and keep the mnemonic offline.

## 4. Chain spec

On any machine with the image, with the four descriptors in `validators/`:

```bash
docker run --rm -v "$PWD:/t" ghcr.io/andredif/quantum-vault-node:testnet \
  testnet-spec --name "Quantum Vault Testnet" --id qv_testnet_1 \
  --validator /t/validators/qv-1.validator.json /t/validators/qv-2.validator.json \
              /t/validators/qv-3.validator.json /t/validators/qv-4.validator.json \
  --sudo <sudo SS58> --endow <relayer SS58> \
  --bootnode /dns4/rpc.<domain>/tcp/30333/p2p/<gateway PeerId> \
  --raw > qv-testnet.json
```

Copy `qv-testnet.json` into `docker/validators/chainspec/` and `docker/gateway/chainspec/`
under `/opt/quantum-vault` on the two hosts (`scp`).
Commit it as `testnet/chainspecs/qv-testnet.json` together with the descriptors (public),
and rebuild/push the image (only the last layer changes): from then on joiners get it
inside the image, and the website publishes it at `/chainspec/qv-testnet.json`.

## 5. Start

```bash
# validators host (qv-2 waits for qv-1, and so on: about a minute in all)
docker compose up -d && docker compose logs -f qv-1     # "validator keys loaded", blocks, "finalized #…"

# gateway host
docker compose up -d && docker compose ps               # node + stats healthy, caddy obtains certificates
```

Checks:

```bash
curl -s https://api.<domain>/stats | jq '.blocks, .peers, .bindings'
curl -s -H 'Content-Type: application/json' -d '{"id":1,"jsonrpc":"2.0","method":"system_health","params":[]}' https://rpc.<domain>
docker compose exec node qv-node checkpoints health      # gateway: checkpoint sources
```

Expected: best and finalized advancing (finalized a couple of blocks behind), the gateway
with 4+ peers, Bitcoin and Ethereum checkpoints catching up from the genesis start
(the relayers need a while), Solana every ~1 min, attestations 4/4.

## 6. Website

Until you deploy your web app, `https://<domain>` shows the starter statistics page
(`docker/gateway/site/`). The web app (`andredif/quantum-vault-without-bridges`, a TanStack
Start server with its own Dockerfile) runs as the `webapp` service of the gateway:

```bash
cd /opt/quantum-vault/docker/gateway
nano .env                       # QV_NETWORK_NAME, QV_GENESIS, … (inlined at build time)
./deploy-webapp.sh git@github.com:andredif/quantum-vault-without-bridges.git main
```

It clones the repository into `webapp-src/` (private repository: add a read-only deploy key
first), builds the image on the gateway, starts it and switches Caddy to it (`QV_SITE=webapp`).
Run it again for each new version or after changing a `QV_*` build value. The app gets
`VITE_QV_RPC_URL=https://rpc.<domain>` and `VITE_API_URL=https://api.<domain>`; for
statistics it can also use `https://api.<domain>/events`:

```js
const es = new EventSource('https://api.<domain>/events');
es.addEventListener('stats', e => render(JSON.parse(e.data)));
```

`/stats` fields: `blocks.{best,finalized,avg_block_time_ms}`, `bindings.{addresses,records,
by_chain.{bitcoin,ethereum,solana}}` (counted at the finalized block every 30 s),
`validators.{attestation_members,threshold}`, `peers`, `checkpoints.{health, bitcoin|ethereum|solana:
{height, source_time, recorded_ms, checkpoints, latest_attested:{height,signers,of}}}`,
`recent_blocks[]`, `chain`, `genesis_hash`, `updated_ms`.

## Operations

* Update: `cd /opt/quantum-vault && git pull`, then in the layout directory
  `docker compose pull && docker compose up -d` (gateway and validators one at a time).
  On the gateway name the services, `docker compose pull node stats caddy`: the web app image is
  built there, and a plain `pull` stops on it.
* Disk: a node stops itself below 1 GiB free (`--db-storage-threshold`). Growth should be
  ~0.1 GB a day per node (`docs/design/M5-light-chain.md`); `docker system df -v` shows it.
* Logs: `docker compose logs --tail 100 <service>`; metrics on `127.0.0.1:9615` (qv-1: 9615, qv-2: 9616, …).
* A new genesis (new `--id`) is a new network: `docker compose down -v` on both hosts, new chain spec.

### Ticker (`tokenSymbol`)

The ticker is in the chain spec file (`properties`), outside the genesis state: `testnet-spec`
writes QBND, and editing it in an existing file changes neither the genesis hash nor the
database. Every node answers `system_properties` from its own file, read at start, so the
one that counts for the wallet and the website is the gateway's. For the chain spec of
2026-12-20, which had `"properties": null`, on the gateway:

```bash
cd /opt/quantum-vault/docker/gateway
cp chainspec/qv-testnet.json ~/qv-testnet.json.bak
sed -i 's/^  "properties": null,$/  "properties": { "ss58Format": 42, "tokenDecimals": 12, "tokenSymbol": "QBND" },/' chainspec/qv-testnet.json
sha256sum chainspec/qv-testnet.json   # 0f76208d02916c23d4abfbac1e4f20ecc4959cbaacb70d509d897d1b7fa86919
docker compose restart node
curl -s -H 'content-type: application/json' -d '{"id":1,"jsonrpc":"2.0","method":"system_properties","params":[]}' https://rpc.<domain>
```

The published file changes with it: the checksum is in `README.md` and `docker/node/README.md`.
The validators do not need it (their RPC is private); nodes with the old file stay on the network.

### Faucet

`qv-node faucet` gives each new wallet 1 QBND, once, from an account of its own on the
gateway. The Binding page offers it when the wallet's fee account is empty. On the gateway:

```bash
cd /opt/quantum-vault && git pull && cd docker/gateway
docker compose pull node stats caddy && docker compose up -d   # an image that has `qv-node faucet`
bash init-faucet.sh                              # creates the account, prints its address
bash deploy-webapp.sh                            # only the first time: the web app learns its URL
```

(pass `deploy-webapp.sh` the same URL and branch as always). Then, on **your own machine**,
send the coins from the sudo wallet to the printed address: from QBind Wallet if it holds the
sudo account, or

```bash
RPC=https://rpc.<domain> scripts/pq-transfer.sh "<sudo secret URI>" <faucet address> 100000   # in QBND
```

* State: `curl -s https://api.<domain>/faucet` (balance in plancks, `available`), and
  `docker compose logs faucet` (one line per payment, `EMPTY` when it needs a refill).
* Limits: one payment per account for ever; 3 per IP address and 1,000 in all in 24 hours
  (`QV_FAUCET_PER_IP`, `QV_FAUCET_PER_DAY` in `.env`, then `docker compose up -d faucet`).
  Accounts are free to create, so these two are what stops a script from emptying it.
* The volume `faucet-data` holds the ledger of who was paid: deleting it lets everybody ask again.
  A new genesis needs an empty ledger (`docker compose down -v` does it).
* Nobody else may send transactions from the faucet's account: its nonces tell the faucet
  which payments arrived.
* Off (mainnet): remove `faucet` from `COMPOSE_PROFILES`, `docker compose rm -sf faucet`, set
  `QV_FAUCET_URL=` (empty) and run `deploy-webapp.sh`.

### Database logs before v0.1.2

Up to v0.1.1 RocksDB's own logs take 2-3 GB per node, and part of them grows for ever.
A restart empties them; v0.1.2 limits them to less than 100 MB. Update one validator at a time,
so that finality goes on (gateway: `docker compose pull node stats && docker compose up -d`):

```bash
cd /opt/quantum-vault/docker/validators
docker compose pull
for i in 1 2 3 4; do
  docker compose up -d --no-deps qv-$i
  until [ "$(docker inspect -f '{{.State.Health.Status}}' qv-$i)" = healthy ]; do sleep 5; done
  sleep 60
done
docker compose up -d        # the relayers
```

### Removing the GRANDPA votes stored by v0.1.0 (and recovering from a full disk)

v0.1.0 kept every finality vote forever (~4 GB a day per node). v0.1.1 does not, and
`prune-grandpa-rounds` removes the old ones. Blocks, state, keys and the voters' own
state stay: the chain goes on from its last block. **Never `docker compose down -v`.**

Validators host. If the disk is full, the swap file is the room to work in (step 2):

```bash
cd /opt/quantum-vault/docker/validators
docker compose stop

# only if less than ~2 GB are free (df -h /)
sudo swapoff /swapfile && sudo rm /swapfile

docker compose pull                       # v0.1.1
for i in 1 2 3 4; do
  docker compose run --rm --no-deps qv-$i prune-grandpa-rounds \
    --base-path=/data --chain=/qv/chainspec/qv-testnet.json || break
done
df -h /

# if you removed the swap file
sudo fallocate -l 4G /swapfile && sudo chmod 600 /swapfile && sudo mkswap /swapfile && sudo swapon /swapfile

docker compose up -d && docker compose logs -f --tail 20 qv-1      # best and finalized advancing
```

Gateway host:

```bash
cd /opt/quantum-vault/docker/gateway
docker compose stop node
docker compose pull node stats
docker compose run --rm --no-deps node prune-grandpa-rounds --base-path=/data --chain=/qv/chainspec/qv-testnet.json
docker compose up -d
```

Every line must end with `stored GRANDPA rounds removed`. If one fails, stop there: do not
start that node and do not delete its volume; the others can start without it (3 of 4 are
enough for finality).
