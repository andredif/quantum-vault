# Running a Quantum Vault dev chain

The node is a standard Substrate binary. Build and run it on **Linux, macOS or
WSL2** (Ubuntu recommended on Windows; native Windows builds of Substrate
nodes are not supported upstream).

## 1. Prerequisites (Ubuntu / WSL2)

```bash
sudo apt update
sudo apt install -y build-essential git clang curl libssl-dev llvm libudev-dev protobuf-compiler python3
curl https://sh.rustup.rs -sSf | sh            # if Rust is not installed
rustup component add rust-src
rustup target add wasm32-unknown-unknown wasm32v1-none
```

## 2. Build

```bash
cargo build --release -p qv-node      # first build: 20–60 min, needs ~8 GB RAM
```

The build also compiles the runtime to Wasm (`substrate-wasm-builder`), which is
why `rust-src` and a wasm target are needed. For native-only checks without
Wasm (tests, `cargo check`) set `SKIP_WASM_BUILD=1`.

## 3. Run

```bash
./target/release/qv-node --dev --tmp
```

The `dev` preset endows six **post-quantum** development accounts, derived
with ML-DSA-65 from the standard dev phrase at `//Alice`, `//Bob`, `//Charlie`,
`//Dave`, `//Eve` and `//Ferdie`. Their secret keys are public: dev and test
use only. Sudo is `//Alice`.

**Block production is post-quantum:** Aura authorities are ML-DSA-87 keys
(`//Alice` in `--dev`, `//Alice` + `//Bob` in `local`), and every block header
is sealed with a 4.6 KB ML-DSA-87 signature. `--dev` / `--alice` put the
matching key into the node's keystore automatically, under
`<base-path>/chains/<chain>/keystore/pq/`.

**Finality is post-quantum too:** GRANDPA votes are ML-DSA-87 signatures
(7.3 KB per precommit), so every justification is a post-quantum proof.

### Two validators (`local` chain)

```bash
./target/release/qv-node --chain local --alice --tmp --port 30333 --rpc-port 9944 \
  --node-key 0000000000000000000000000000000000000000000000000000000000000001
./target/release/qv-node --chain local --bob --tmp --port 30334 --rpc-port 9945 \
  --node-key 0000000000000000000000000000000000000000000000000000000000000002 \
  --prometheus-port 9616 \
  --bootnodes /ip4/127.0.0.1/tcp/30333/p2p/QmagHpu3sArG47y8397JRZdiiXQpMiiTHaeThqMEYqSsrV
```

A validator refuses to start without a persistent network key
(`NetworkKeyNotFound`), so both nodes get a fixed `--node-key` (dev only:
these keys are public).

**The P2P layer is post-quantum.** The node key is the seed of an ML-DSA-87
network identity, so PeerIds look like `Qm…` instead of `12D3KooW…`. Every
connection runs Noise `XXhfs` (X25519 + ML-KEM-768 + HQC-3) and then exchanges
ML-DSA-87 identities signed over the handshake transcript; classical libp2p
peers are refused and WebRTC is disabled
([`docs/design/M2-pq-p2p.md`](design/M2-pq-p2p.md)). Print the PeerId of a node
key with:

```bash
./target/release/qv-node p2p-peer-id --node-key 0000000000000000000000000000000000000000000000000000000000000001
# PeerId: QmagHpu3sArG47y8397JRZdiiXQpMiiTHaeThqMEYqSsrV
```

The two nodes alternate slots: each seals only its own blocks with its
ML-DSA-87 key and verifies the other's seals on import. With two GRANDPA
authorities, finality needs **both** votes, so `finalized #N` advances only if
the ML-DSA votes travel over the network and verify on the other side.

### Bitcoin checkpoints (relayer)

Every chain spec starts `pallet-checkpoints` at Bitcoin mainnet block 977,760.
To catch it up with Bitcoin, run the relayer against a running node (it signs
with an ML-DSA-65 account; relaying headers that add work is free):

```bash
# from a public Esplora API
./target/release/qv-node btc-relay --node http://127.0.0.1:9944 \
  --esplora https://mempool.space/api --suri //Ferdie
# or from your own Bitcoin Core node
./target/release/qv-node btc-relay --node http://127.0.0.1:9944 \
  --bitcoind http://127.0.0.1:8332 --bitcoind-cookie ~/.bitcoin/.cookie --suri //Ferdie
```

`--once` syncs and exits; otherwise it follows the tip every `--interval` seconds.
Headers go in batches of 200, each in its own extrinsic. Progress in the node log:
`checkpoints.HeadersImported` / `BlockSettled` events (Polkadot.js Apps, Network →
Explorer), or via the runtime API:

```bash
curl -s -H 'Content-Type: application/json' -d '{"id":1,"jsonrpc":"2.0","method":"state_call","params":["CheckpointsApi_settled_tip","0x"]}' http://127.0.0.1:9944
# result: 0x01 ‖ height (u32 little endian) ‖ block hash (internal byte order)
```

The relayer is untrusted: the pallet checks proof of work, difficulty and
timestamps itself.

### Ethereum checkpoints (relayer)

Every chain spec also starts an Ethereum light client at mainnet slot 15,859,712
(sync committee period 1936). The relayer reads a beacon API with the light-client
endpoints and submits one update per committee period, then the latest finalized
header every epoch:

```bash
./target/release/qv-node eth-relay --node http://127.0.0.1:9944 \
  --beacon https://ethereum-beacon-api.publicnode.com --suri //Eve
```

The node log shows `checkpoints.EthCheckpointRecorded` (execution block number,
hash and state root) and `EthCommitteeRotated` once a day. The pallet checks the
sync committee's BLS signature (≥ 2/3 of 512) and every Merkle branch; the relayer
is untrusted.

### Solana checkpoints (phase 1)

Validators started with two or more `--solana-rpc <url>` observe Solana: every
150 slots on dev chains (9,000 on mainnet), each reads the first finalized block
at or after the target slot from all its providers and, if they agree, signs it
with its dual key. When 2/3 of the validators signed the same block it is recorded
(`checkpoints.SolanaCheckpointRecorded`) with `verification: Attested`: Quantum
Vault does not verify Solana's own consensus yet, it records what its validators
agree they saw. `SolanaConflict` / `SolanaTargetsSkipped` are alarms.

```bash
./target/release/qv-node --dev --solana-rpc https://api.mainnet-beta.solana.com \
  --solana-rpc https://solana-rpc.publicnode.com
```

### Checkpoint attestations

Every validator signs each due checkpoint (dev chains: every settled block; the
runtime default is every 6th) with its dual key, ML-DSA-87 + SLH-DSA-SHAKE-128s,
as a feeless transaction. Once 2/3 of the set has signed, the node log shows
`checkpoints.CheckpointAttested`. Then:

```bash
./target/release/qv-node attestation status --node http://127.0.0.1:9944
./target/release/qv-node attestation export --node http://127.0.0.1:9944 \
  --height 979980 --out 979980.qvatt
./target/release/qv-node attestation verify 979980.qvatt     # offline
# Ethereum checkpoints: --source eth --height <beacon slot>
```

The `.qvatt` file holds the statement (Bitcoin height, hash, MMR root, Quantum
Vault genesis and block), the attestation set and the signatures; anyone can verify
it without a node. Pass `--set-hash 0x…` to also pin the expected set.

### Four validators in Docker

`scripts/testnet.sh build && scripts/testnet.sh up` starts Alice, Bob, Charlie and
Dave on the `local4` chain spec; `scripts/testnet.sh fault` checks that finality
survives one validator down and stalls safely with two. See
[`docker/README.md`](../docker/README.md).

### Consensus keys for other validators

```bash
./target/release/qv-node pq-consensus-key --suri "<mnemonic>//validator//0"
```

prints the ML-DSA-87 Aura public key and the dual checkpoint-attestation key.
Insert them into a running node with `author_insertKey ["aura", "<suri>", "0x<public key>"]`
and `author_insertKey ["qvat", "<suri>", "0x<qvat public key>"]`. `author_rotateKeys`
also works and generates a fresh ML-DSA-87 Aura key.

## 4. Inspect an account

```bash
./target/release/qv-node pq-account --suri //Alice
./target/release/qv-node pq-account --suri "<your 12/24 words>//quantum-vault//0"
```

## 5. Send an ML-DSA-signed transfer

```bash
scripts/pq-transfer.sh //Alice //Bob 10        # 10 UNIT from Alice to Bob
```

The script reads the genesis hash and nonce over RPC, builds and signs the
extrinsic with `qv-node pq-transfer` (about 5.3 KB, most of it the ML-DSA-65
public key and signature), and submits it with `author_submitExtrinsic`.
Check balances with Polkadot.js Apps (Developer → Chain state →
`system.account`) using the SS58 address printed by `pq-account`. Polkadot.js
can **read** the chain but cannot **sign** for it: it does not know the
Quantum Vault signature type.

## 6. What to expect

* Existing chain databases from before M2 are incompatible (the Aura and
  GRANDPA key types changed): start with `--tmp` or purge the chain.

* A tampered or foreign-key extrinsic is rejected with `BadProof`
  (`runtime/tests/pq_transfer.rs` covers this without a running node).
* A PQ transfer costs about 3.1 milli-UNIT. Most of it is the length fee: a
  PQ extrinsic is about 40× larger than an sr25519 one (5.3 KB vs ~140 B),
  and the byte fee is set so that bytes and computation cost the same per
  block.
* The dev preset also endows ML-DSA-87 variants of the dev accounts. Use
  them with `--algorithm ml-dsa87`, e.g.
  `qv-node pq-account --suri //Bob --algorithm ml-dsa87`.

## 7. Calibrate weights on your hardware

```bash
scripts/benchmark-overhead.sh
```

Builds a separate benchmark node (`target/benchmarks/`, with
`runtime-benchmarks`) and regenerates
`runtime/src/weights/{block,extrinsic}_weights.rs` from blocks full of
ML-DSA-87-signed extrinsics. Review the diff, rebuild and commit.

Never run a chain with a binary built with `--features runtime-benchmarks`:
its runtime contains benchmarking code and imports extra host functions
(`ext_benchmarking_*`). The script keeps it out of `target/release/` for
this reason.
