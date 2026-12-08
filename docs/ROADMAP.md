# Roadmap

Each milestone lists its acceptance criteria. A milestone is done only when
all of them pass in CI.

## M0 — Post-quantum signature layer ✅

`crates/pq-crypto`

- [x] ML-DSA-65/87 and SLH-DSA-SHAKE-128s behind a crypto-agile API (algorithm ids)
- [x] NIST ACVP vectors: ML-DSA keyGen, sigGen (deterministic + hedged), sigVer; SLH-DSA keyGen, sigVer
- [x] Fail-closed tests: tampered message/signature/context/key, garbage signatures, oversized context
- [x] FIPS 204/205 contexts for every signed object
- [x] Hard-only BIP-39 derivation, algorithm separation, independent Python reference
- [x] Dual signatures with key binding; mixing and stripping tests
- [x] `no_std` + `alloc`
- [x] wasm32 build verified (developer machine)

## M1 — Substrate integration (code complete, local run pending)

polkadot-sdk **stable2611**, from `paritytech/polkadot-sdk-solochain-template@620fd94`.

- [x] `crates/pq-substrate`: `QvSignature` (carries the PQ public key) implementing
      `sp_runtime::traits::Verify`, `QvSigner` → `AccountId32 = account_id(pk)`
- [x] `#[runtime_interface] qv_crypto::verify`: native verification host function,
      registered in the node executor
- [x] `runtime/` (`qv-runtime`): `Signature = QvSignature`; template pallet removed
- [x] `dev`/`local` presets endow ML-DSA-65 dev accounts (`//Alice` … `//Ferdie`), sudo = `//Alice`
- [x] End-to-end runtime tests (`runtime/tests/pq_transfer.rs`): signed transfer applied by
      `Executive`; nonce replay, foreign key, tampered call/signature/algorithm id rejected
- [x] `node/` (`qv-node`): `pq-account` and `pq-transfer` subcommands + `scripts/pq-transfer.sh`
- [ ] Dev chain run locally with a PQ transfer (`docs/DEV-CHAIN.md`): to be confirmed on a developer machine
- [ ] Extrinsic weights/fees tuned for 5.3 KB signed extrinsics (moved to M2)
- [ ] Benchmark: host function vs in-Wasm verification (moved to M2)
- [ ] `sp_core::crypto::Pair` + keystore support (needed for validator keys, M2)

## M2 — Post-quantum consensus and networking

- [ ] `sp_core::crypto::Pair`/`Public`/`AppCrypto` for ML-DSA-87 + keystore, so validators can hold PQ keys
- [ ] Fee and weight tuning for large signatures; host-function vs Wasm verification benchmark

- [ ] Aura authority keys ML-DSA-87; block seals under `context::BLOCK_SEAL`
- [ ] GRANDPA (or a simpler BFT finality) with ML-DSA votes
- [ ] Hybrid X25519 + ML-KEM-768 handshake; peer identity signed with ML-DSA
- [ ] KEM abstraction with an HQC slot (enable after FIPS 207 is final)
- [ ] 4-node local testnet in Docker

## M3 — Checkpoints

- [ ] `pallet-checkpoints` + relayer for Bitcoin headers (PoW verification on chain)
- [ ] Dual-signature attestations by validators
- [ ] Ethereum finalized checkpoints; Solana slots
- [ ] Monitoring: checkpoint lag, depth

## M4 — Key bindings

- [ ] `pallet-key-binding`: secp256k1 (BTC/ETH) and Ed25519 (SOL) proofs + PQ signature
- [ ] Conflict recording and dispute rules; cutoff policy
- [ ] CLI and browser extension to create bindings
- [ ] Proof bundle export (binding + checkpoint + inclusion proof)

## M5 — Ownership proofs and public testnet

- [ ] STARK proof of BIP-39 seed → BIP-32 key → address (no prior binding needed)
- [ ] STARK aggregation of signatures in blocks/justifications (research)
- [ ] Public testnet, external audit of `pq-crypto`, first custodian pilot
