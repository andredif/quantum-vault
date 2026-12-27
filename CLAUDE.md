# Notes for Claude Code sessions

Quantum Vault: post-quantum Substrate chain that stores ownership evidence
(checkpoints, key bindings, later STARK proofs) for Bitcoin, Ethereum and
Solana. Read `docs/ARCHITECTURE.md` and `docs/ROADMAP.md` first; the next
unchecked roadmap item is the default next task. Running the node:
`docs/DEV-CHAIN.md`.

## Commands

```bash
SKIP_WASM_BUILD=1 cargo test                 # everything, runtime e2e included
cargo test -p qv-pq-crypto -p qv-pq-substrate  # fast loop for crypto work (~30 s)
cargo test --release -p qv-pq-p2p             # P2P KEM + identity (release: HQC is slow in debug)
SKIP_WASM_BUILD=1 cargo test -p qv-p2p-tests  # two litep2p nodes over the PQ handshake
scripts/check-db-growth.sh                    # a dev chain must not store GRANDPA rounds (after building qv-node)
scripts/check-vendor.sh [--regen]             # vendored crates = upstream + vendor/<crate>.patch
scripts/testnet.sh build|up|status|fault|relay|down # 4-validator Docker testnet (docker/README.md)
docker build -f docker/Dockerfile.release -t ghcr.io/andredif/quantum-vault-node:testnet .  # public-testnet image (docker/node/README.md)
cargo test -p pallet-checkpoints              # Bitcoin light client, MMR (real mainnet vectors)
SKIP_WASM_BUILD=1 cargo test -p qv-runtime --test pq_transfer
cargo clippy -p qv-pq-crypto --all-targets -- -D warnings   # must be clean
cargo fmt --check -p qv-pq-crypto -p qv-pq-substrate        # runtime/node keep upstream tab style
cargo build --release -p qv-node             # needs rust-src + wasm32 target
cargo build -p qv-pq-crypto --no-default-features --target wasm32-unknown-unknown
cargo build -p qv-binding -p qv-tx -p qv-proof -p qv-wallet-core --target wasm32-unknown-unknown  # wallet crates for the browser
SKIP_WASM_BUILD=1 cargo test -p qv-runtime --test qv_tx   # wallet transactions byte-identical to the runtime's
cargo run --release -p qv-pq-crypto --example sizes_and_timing
python3 tools/derive_reference.py "<mnemonic>" "<passphrase>" "//path" 0x01
```

## Non-negotiable rules

1. **Verification fails closed.** Never return success without the FIPS
   verify call returning true. The 2024 prototype shipped a `verify` that
   always returned `true`; `garbage_signatures_are_rejected` guards this.
2. **Every crypto change keeps the NIST vector tests passing.** New algorithms
   get ACVP vectors (subset into `crates/pq-crypto/tests/vectors/`, keep the
   `source` field) before they are used anywhere.
3. **Algorithm ids are permanent.** Never renumber or reuse an id in
   `algorithm.rs`.
4. **Formats are consensus-critical.** Changing a KDF label, a context string,
   the account-id hash or the dual-signature binding breaks every existing
   key. `mnemonic_derivation_regression_vector` must fail if you do; that
   requires a new `v2` label, not editing the vector.
5. **`pq-crypto` stays `no_std` + `alloc`** and must not pull an RNG or `std`
   into the runtime build.
6. **Signatures always use a context** from `context.rs`. Add a new constant
   for a new signed object; never sign with an empty context in production code.
7. Secrets: no `Clone` on keypairs, no secret bytes in `Debug`, zeroize on drop.
8. **Host functions are consensus-critical.** `qv_crypto::verify` must behave
   identically on every node and forever for existing blocks. To change it,
   add a `#[version(2)]` function, never edit version 1's behaviour.
9. `QvSignature::verify` checks the account binding **before** the signature.
   Keep both checks; the runtime e2e tests (`runtime/tests/pq_transfer.rs`)
   must keep rejecting foreign-key and tampered extrinsics.
10. Dev accounts (`qv_pq_substrate::dev`) use a public phrase: never endow
    them outside `dev`/`local` presets. Public networks get their genesis from
    `qv-node testnet-spec` (node/src/testnet.rs), which replaces every dev field of
    the `local_testnet_4` preset and refuses fields it does not know: when you add
    a genesis field to that preset, teach `testnet_genesis_patch` about it.
11. **One keystore.** The node must pass `QvKeystore` (never the bare
    `keystore_container.keystore()`) to every component, or ML-DSA keys
    become invisible to some of them.
12. **Consensus schemes are separated by crypto id *and* context.** A new
    consensus key type (e.g. GRANDPA) gets a new `consensus_crypto!` module
    with its own `CryptoTypeId` and `context::*` constant, plus an entry in
    `consensus::SCHEMES`.
13. **Weights in `runtime/src/weights/` are provisional** until
    `scripts/benchmark-overhead.sh` has run on reference hardware. Never lower
    `ExtrinsicBaseWeight` below the measured ML-DSA-87 verification cost
    (`cargo run --release -p qv-pq-substrate --example verify_cost`).
14. `TransactionByteFee` is derived from block limits (equal cost to fill a
    block by length or by weight). If you change block length, block weight
    or `WeightToFee`, the fee follows automatically; keep the
    `fees_and_weights` tests passing.
15. **Consensus signatures must stay deterministic** (GRANDPA re-signs stored
    votes). Never switch `QvKeystore` or `consensus_crypto!` to hedged ML-DSA.
16. **`vendor/` holds patched upstream code** (`sp-consensus-grandpa`, `snow`,
    `litep2p`, `sc-network`, `sc-consensus-grandpa`,
    `kvdb-rocksdb`). Mark every change `QUANTUM VAULT PATCH`, regenerate
    the patches with `scripts/check-vendor.sh --regen` and keep the script green
    (see `vendor/README.md`).
17. **The P2P identity is ML-DSA-87 and is bound to the handshake hash.** Never
    sign only the static X25519 key (a quantum attacker recovers it and replays
    the payload), never accept Ed25519 identities, never re-enable WebRTC/QUIC
    without a post-quantum design. Changing a KEM parameter or encoding changes
    the wire: bump `qv_pq_p2p::PROTOCOL_VERSION` (the KAT in `kem.rs` flags it). Validator sets above ~100 need the GRANDPA
    gossip cap raised first (`docs/design/M2-pq-finality.md` §5).
18. **Checkpoint history is append-only.** Never rewrite or delete settled
    Bitcoin blocks, the MMR or `Checkpoints`; a deep reorganisation halts
    settlement, it does not move it. Header fixtures must be real mainnet data,
    verified by the tests (hash, proof of work, linkage) and cross-checked on a
    second explorer.
19. **Wallets and chain share one format.** The binding text, address encodings
    and message hashes live in `qv-binding`; the pallet verifies with the host
    functions, wallets with `qv_binding::pure`. `pallets/key-binding/tests/host_vs_pure.rs`
    must keep both verifiers in agreement, and `runtime/tests/qv_tx.rs` keeps
    `qv-tx` byte-identical to the runtime's extrinsics. A runtime change to a
    pallet index, a call, the transaction extension or `transaction_version`
    needs the matching `qv-tx` change (and a new `TRANSACTION_VERSION`).
    `qv-proof` mirrors the header, GRANDPA justification, storage keys and
    checkpoint layouts; `wallet/src/proof.rs` tests check them against the
    runtime, so changing a storage item, hasher or checkpoint struct breaks them.
    None of these crates may depend on `sp-io` (they must build for wasm32 in a
    browser); `qv-proof` keeps `sp-trie`/`sp-core` without their `std` feature.

## Layout

```
crates/pq-substrate/src/lib.rs   QvSignature, QvSigner, host::qv_crypto, dev accounts
crates/pq-substrate/src/consensus.rs   ML-DSA-87 consensus crypto (block_seal, finality_vote) + aura/grandpa app crypto
crates/pq-p2p/src/kem.rs         composite KEM ML-KEM-768 + HQC-3 (QvKem768h) + combiner, wire KAT
crates/pq-p2p/src/identity.rs    ML-DSA-87 node identity, PeerId, post-handshake identity frame
vendor/sp-consensus-grandpa/     patched upstream crate (ML-DSA GRANDPA keys); vendor/README.md
vendor/snow, vendor/litep2p      Noise XXhfs + QvKem768h, ML-DSA node identity (crypto/mldsa.rs, crypto/noise/)
vendor/sc-consensus-grandpa/     concluded rounds (all votes) are not stored forever
vendor/kvdb-rocksdb/             RocksDB write-ahead logs <= 64 MiB, text log <= 16 MB
node/src/db_prune.rs             `qv-node prune-grandpa-rounds`: remove those of an existing database
vendor/sc-network/               node key -> ML-DSA identity, WebRTC refused
crates/p2p-tests/tests/          end-to-end tests of the PQ handshake through litep2p's API
docker/                          4-validator testnet: Dockerfile, docker-compose.yml (chain spec local4)
docker/node/                     public testnet, one node per machine: compose, .env.example, entrypoint.sh
docker/validators/               launch layout: the 4 genesis validators + BTC/ETH relayers on one host (compose, init.sh)
docker/gateway/                  launch layout: archive node + public RPC + stats API + website (Caddy, site/, webapp service + deploy-webapp.sh)
docker/aws-user-data.sh          EC2 user data, QV_LAYOUT=node|validators|gateway
docker/LIVE.md                   go-live runbook (two t3.medium hosts)
node/src/stats_api.rs            `qv-node stats-api`: cached chain statistics, /stats + /events (SSE)
node/src/faucet.rs               `qv-node faucet`: one payment per account, ledger written before submitting (docker/gateway/init-faucet.sh)
docker/Dockerfile.release        self-contained image (builds qv-node + qv-wallet, bakes testnet/chainspecs/)
node/src/testnet.rs              --validator-key-file, `testnet-validator` descriptors, `testnet-spec` (genesis from local4 preset)
testnet/chainspecs/              raw chain specs of public networks (qv-testnet.json)
pallets/checkpoints/             Bitcoin header light client (btc.rs), MMR (mmr.rs), trusted start (mainnet.rs)
pallets/checkpoints/fixtures/    real mainnet headers, verified by the tests
node/src/btc_relay.rs            `qv-node btc-relay`: Esplora / Bitcoin Core -> submit_headers
pallets/checkpoints/src/attestation.rs  checkpoint statement, `.qvatt` file format + offline verification
node/src/attestation.rs          attestation worker (validators) + `qv-node attestation status|export|verify`
pallets/checkpoints/src/eth.rs   Ethereum sync-committee light client (pure verification + beacon API JSON)
pallets/checkpoints/src/eth_mainnet.rs  genesis start (fixtures/eth/genesis-bootstrap.scale, checked by tests)
pallets/checkpoints/fixtures/eth/  real mainnet light-client data (scripts/fetch-eth-fixtures.sh)
node/src/eth_relay.rs            `qv-node eth-relay`: beacon light-client API -> submit_eth_update
pallets/checkpoints/src/sol.rs   Solana phase 1: observation, grid, checkpoint types
node/src/sol_rpc.rs              Solana RPC providers + agreement (`--solana-rpc`, used by the attestation worker)
pallets/checkpoints/src/monitor.rs  monitoring snapshot (runtime API `monitoring`) + health rules
node/src/monitoring.rs           `qv_*` Prometheus metrics task + `qv-node checkpoints health`
docker/monitoring/               Prometheus config, alert rules, Grafana provisioning + dashboard
pallets/key-binding/             M4 key bindings (binding.rs: re-exports qv-binding + host-function verifier)
crates/binding/                  qv-binding: binding format, encodings, hashes, checks (no_std, no sp-io; `pure` verifier)
crates/tx/                       qv-tx: wallet extrinsics without the runtime, encode + decode (golden test runtime/tests/qv_tx.rs)
crates/proof/                    qv-proof: `.qvbind` assembly (export.rs) and offline verification (CLI, extension, Binding page)
crates/wallet-core/              qv-wallet-core: BIP-39/32, SLIP-10, message signing, independent PQ key (builds for wasm32)
wallet/                          qv-wallet binary (bind, prepare/sign/submit, rotate, revoke, show, export-proof/verify-proof)
runtime/src/dev_attestation_keys.rs  precomputed dev dual keys (checked by runtime/tests/checkpoints.rs)
crates/pq-substrate/src/keystore.rs    QvKeystore (LocalKeystore wrapper for ML-DSA keys)
runtime/src/lib.rs               Signature = QvSignature
runtime/src/genesis_config_presets.rs   PQ dev accounts endowed
runtime/tests/pq_transfer.rs     end-to-end Executive tests
node/src/service.rs              HostFunctions = (SubstrateHostFunctions, qv_crypto)
runtime/src/weights/             base weights (provisional; regenerated by scripts/benchmark-overhead.sh)
node/src/pq_tools.rs             pq-account / pq-transfer / pq-consensus-key + Aura seal test
```

```
crates/pq-crypto/src/
  algorithm.rs   ids and sizes
  context.rs     FIPS 204/205 ctx strings
  kdf.rs         labelled SHAKE256 (public: also used by the P2P KEM combiner)
  keys.rs        PublicKey / Signature / Keypair / verify
  derive.rs      SecretRoot: mnemonic, hard paths, per-algorithm seeds
  dual.rs        ML-DSA + SLH-DSA dual signatures
  account.rs     32-byte account ids
```

## Environment notes

* Dependencies: RustCrypto `ml-dsa 0.1`, `slh-dsa 0.2` (default features
  needed: its `alloc` feature alone does not compile), `shake`, `blake2`,
  `bip39 3` with `alloc`.
* Tests run deps at `opt-level = 3`; SLH-DSA signing is ~0.8 s per signature
  in release, much slower unoptimised.
* polkadot-sdk crates are pinned to **stable2611** in the root `Cargo.toml`
  (versions from the solochain template). Upgrade them all together.
* Some sandboxes cannot install the wasm target: use `SKIP_WASM_BUILD=1` there.
  The node then compiles but cannot start (no runtime blob); run the dev chain on
  a machine with `rust-src` + `wasm32-unknown-unknown`.
* A cold `qv-node` build takes ~1 h on 2 cores. Build the runtime tests first;
  they catch most integration mistakes in a few minutes.
