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
- [ ] wasm32 build verified in CI (workflow in `ci/`, move it to `.github/workflows/`)

## M1 — Substrate integration

- [ ] `crates/pq-sp-core`: `sp_core::crypto::{Pair, Public, Signature, CryptoType}` for ML-DSA-65/87
- [ ] `crates/pq-host`: `#[runtime_interface]` verification host functions + benchmarks vs in-Wasm
- [ ] `node/` + `runtime/` from the polkadot-sdk solochain template (pinned stable release)
- [ ] Runtime `MultiSignature` with PQ variants, `AccountId32` = `account_id()`
- [ ] Dev chain: transfers signed with ML-DSA-65 from a mnemonic
- [ ] Extrinsic weights benchmarked for the larger signatures

## M2 — Post-quantum consensus and networking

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
