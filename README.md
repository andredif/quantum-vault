# quantum-vault

A Substrate-based, post-quantum blockchain that acts as a **vault of
ownership evidence** for Bitcoin, Ethereum and Solana.

Quantum Vault does not take custody of assets and does not bridge them. It
records three kinds of evidence, all signed with NIST post-quantum
algorithms and timestamped **before** a cryptographically relevant quantum
computer exists:

1. **Checkpoints** of source chains (block headers, state roots), attested
   with dual ML-DSA + SLH-DSA signatures.
2. **Key bindings**: "classical address *X* is controlled by post-quantum key
   *K*", signed by both keys.
3. **Ownership proofs** (later milestone): STARK proofs that someone knows the
   BIP-39 seed behind an address, which stay sound even after elliptic curves
   are broken.

Exchanges, custodians, insurers, courts and the source chains' own recovery
forks can then use this evidence to tell legitimate owners from quantum
attackers. Rationale and design: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).
Plan: [`docs/ROADMAP.md`](docs/ROADMAP.md).

## Status

**M4 step 2: `.qvbind` proof bundles** ✅ (verified live on the Docker testnet)

* `qv-wallet export-proof` packs a binding, both its signatures, an ML-DSA-87
  GRANDPA justification of a finalized block and a state proof of the address's
  records and anchor checkpoints; `qv-wallet verify-proof` checks it with no
  node, trusting only the (pinnable) GRANDPA authority set.

**M4 step 1: key bindings and the `qv-wallet` command line** ✅ (verified live on the Docker testnet)

* Bind a Bitcoin (`bc1q…`, `1…`), Ethereum or Solana address to an
  **independent post-quantum key** (its own 24-word mnemonic): the address's key
  signs a readable statement in its chain's standard message format, the
  ML-DSA-87 + SLH-DSA key signs it too, and the binding is anchored to the latest
  Bitcoin, Ethereum and Solana checkpoints. Conflicts are kept as disputes;
  rotation and revocation need only the post-quantum key; Root sets a per-chain
  quantum cutoff.
* `qv-wallet`: imports a wallet's BIP-39 seed (never stored), works online,
  air-gapped (`prepare` / `sign` / `submit`) or with a hardware wallet's signature.

**M3 step 5: monitoring** ✅ (verified live: healthy testnet OK, stopped relayer raises the alarm)

* `qv_*` Prometheus metrics from every node (how far behind each source is,
  attestations, alarm events), `qv-node checkpoints health` (exit code 0/1/2),
  and an optional Prometheus + Grafana stack with a dashboard and alert rules.

**M3 step 4: Solana checkpoints, phase 1** ✅ (verified live: mainnet slots recorded and attested 4/4)

* Validators observe finalized Solana blocks at grid slots from at least two
  RPC providers each; 2/3 agreeing records a checkpoint in a Solana MMR, labelled
  **attested by the validator set** (Solana's Alpenglow certificates are not yet
  checkable on chain: no on-chain commitment to its validator set). Phase 2 will
  verify them (`Certified`).

**M3 step 3: Ethereum finalized checkpoints** ✅ (verified live: follows mainnet finality, checkpoints attested 4/4)

* A sync-committee light client in `pallet-checkpoints` records every finalized
  Ethereum checkpoint it is shown, with the execution block number, hash and
  **state root**, in an Ethereum MMR; ≥ 2/3 of the committee must sign. BLS is not
  post-quantum: Root halts the source before Q-day, records stay.
* `qv-node eth-relay` follows a beacon API's light-client endpoints; validators
  attest Ethereum checkpoints like Bitcoin ones (`attestation export --source eth`).

**M3 step 2: dual-signature checkpoint attestations** ✅ (verified live: checkpoints attested 4/4, `.qvatt` verified offline)

* Validators sign each due checkpoint with ML-DSA-87 **and** SLH-DSA-SHAKE-128s
  (lattice + hash-based: one broken assumption is not enough to forge).
  Feeless, validated before the pool; 2/3 of the set attests a checkpoint.
* `qv-node attestation export | verify`: a self-contained `.qvatt` file anyone
  can check offline.

**M3 step 1: Bitcoin checkpoints** ✅ (2,224 mainnet headers relayed live, across a difficulty retarget)

* `pallet-checkpoints` verifies Bitcoin headers on chain (proof of work,
  difficulty retargeting, median time past) from a trusted start at mainnet
  block 977,760, settles blocks 6 deep and appends them to a Merkle Mountain
  Range: the checkpoints that M4's proof bundles will point to.
* `qv-node btc-relay` relays headers from Esplora or Bitcoin Core with an
  ML-DSA-signed extrinsic; useful relaying is free.

**M2 step 5: four-validator Docker testnet** ✅ (fault test PASS: finality with 3/4, safe stall with 2/4, recovery)

* `scripts/testnet.sh up` starts Alice, Bob, Charlie and Dave (`local4`);
  `scripts/testnet.sh fault` checks finality with 3/4 validators and a safe
  stall with 2/4.

**M2 step 4: post-quantum P2P** ✅ (two validators verified live)

* Every connection runs Noise `XXhfs`: X25519 + ML-KEM-768 + HQC-3
  (`crates/pq-p2p`), about 30 KB per handshake.
* Node identities are **ML-DSA-87** (`Qm…` PeerIds), signed over the handshake
  transcript; classical libp2p peers and WebRTC are refused.
* `snow`, `litep2p` and `sc-network` are vendored with marked patches,
  guarded by `scripts/check-vendor.sh`.

**M2 step 3: post-quantum finality** ✅ (two validators verified live)

* GRANDPA votes and justifications are **ML-DSA-87** (deterministic, context
  `FINALITY_VOTE`). A 4-authority justification is 21.8 KB.
* One upstream crate is patched (`vendor/sp-consensus-grandpa`, about 15
  lines), guarded by `scripts/check-vendor.sh`.
* Block production *and* finality are post-quantum.

**M2 step 2: fees and weights** ✅ (weights measured: 846 µs per extrinsic)

* Base extrinsic weight accounts for ML-DSA verification (375 µs, vs
  Substrate's sr25519-based 108 µs).
* Byte fee derived so filling a block by length costs the same as by weight.
  A PQ transfer costs about 3.1 milli-UNIT; a block holds 735 of them
  (about 122 TPS).
* `scripts/benchmark-overhead.sh` measures the real base weights with
  ML-DSA-87-signed extrinsics.

**M2 step 1: post-quantum block production** ✅ (ML-DSA-87 Aura seals confirmed on a dev chain)

* Aura authorities are **ML-DSA-87** keys; every block header carries an
  ML-DSA-87 seal (context `BLOCK_SEAL`).
* `QvKeystore` stores post-quantum consensus keys next to the classical ones;
  `--alice`, `author_insertKey` and `author_rotateKeys` work with them.
* Finality (GRANDPA) is still ed25519 → M2 step 3.

**M1: Substrate integration** ✅ (dev chain + PQ transfer confirmed)
(`crates/pq-substrate`, `runtime/`, `node/`, polkadot-sdk stable2611)

* Transactions are signed with **ML-DSA-65**; the signature carries the public
  key and accounts are 32-byte hashes of it.
* Verification runs natively through the `qv_crypto` host function.
* The dev chain endows post-quantum dev accounts (`//Alice` … `//Ferdie`).
* `qv-node pq-transfer` + `scripts/pq-transfer.sh` send PQ-signed transfers;
  see [`docs/DEV-CHAIN.md`](docs/DEV-CHAIN.md).
* Runtime end-to-end tests: valid transfer applied; replay, foreign key and
  tampered call, signature or algorithm id rejected.

**M0: post-quantum signature layer** ✅ (`crates/pq-crypto`)

| algorithm | public key (B) | signature (B) | sign (ms) | verify (ms) |
|---|---:|---:|---:|---:|
| ML-DSA-65 (FIPS 204) | 1 952 | 3 309 | 0.52 | 0.17 |
| ML-DSA-87 (FIPS 204) | 2 592 | 4 627 | 0.48 | 0.27 |
| SLH-DSA-SHAKE-128s (FIPS 205) | 32 | 7 856 | 792 | 0.79 |
| dual ML-DSA-65 + SLH-DSA-SHAKE-128s | 1 986 | 11 167 | – | 0.90 |

Single core, release build (`cargo run --release -p qv-pq-crypto --example sizes_and_timing`).
Sizes include the 1-byte algorithm id for the dual row only.

* Crypto-agile wire format: every key and signature starts with an algorithm id.
* Conformance against the **NIST ACVP vectors** (keyGen, deterministic and
  hedged sigGen, sigVer) for ML-DSA-65/87 and SLH-DSA-SHAKE-128s.
* Fail-closed verification, with tests for tampered messages, signatures,
  contexts, keys and encodings.
* FIPS 204/205 context strings for every kind of signed object.
* Hard-only key derivation from BIP-39 mnemonics, with algorithm separation,
  cross-checked by an independent Python implementation
  (`tools/derive_reference.py`).
* `no_std` + `alloc`, ready for the Substrate runtime.

## Build and test

```bash
SKIP_WASM_BUILD=1 cargo test     # all crates, runtime e2e tests included (no Wasm needed)
cargo build --release -p qv-node # full node, needs rust-src + wasm target (docs/DEV-CHAIN.md)
./target/release/qv-node --dev --tmp
scripts/pq-transfer.sh //Alice //Bob 10
```

## Repository layout

```
crates/pq-crypto/      post-quantum signatures, derivation, account ids (M0)
  tests/vectors/       NIST ACVP subsets (see each file's `source`)
crates/pq-substrate/   Substrate glue: QvSignature, host function, dev accounts (M1)
crates/pq-p2p/         P2P: composite KEM ML-KEM-768 + HQC-3, ML-DSA node identity (M2)
crates/p2p-tests/      end-to-end tests of the post-quantum P2P handshake (M2)
runtime/               FRAME runtime with PQ transaction signatures (M1)
node/                  node binary, pq-account / pq-transfer commands (M1)
docker/                four-validator Docker testnet (see docker/README.md)
pallets/checkpoints/   Bitcoin and Ethereum light clients, MMRs, dual-signature attestations (M3)
pallets/key-binding/   key bindings: address ↔ post-quantum key, disputes, rotation, cutoff (M4)
crates/wallet-core/    seed import (BIP-39/32, SLIP-10), message signing, post-quantum key (M4)
wallet/                qv-wallet command line (M4)
scripts/               pq-transfer.sh, benchmark-overhead.sh, check-vendor.sh, testnet.sh
vendor/                patched upstream crates (sp-consensus-grandpa, snow, litep2p, sc-network) + patches
docs/                  architecture, roadmap, dev-chain guide
tools/                 independent reference implementations
ci/                    GitHub Actions workflow (move to .github/workflows/)
CLAUDE.md              working notes for Claude Code sessions
```

## License

Apache-2.0. `runtime/` and `node/` started from the polkadot-sdk solochain
template (MIT-0).
