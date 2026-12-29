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

## M1 — Substrate integration ✅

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
- [x] Dev chain run locally with a PQ transfer (`docs/DEV-CHAIN.md`), confirmed 2026-12-09
- [ ] Extrinsic weights/fees tuned for 5.3 KB signed extrinsics (moved to M2)
- [ ] Benchmark: host function vs in-Wasm verification (moved to M2)
- [x] `sp_core::crypto::Pair` + keystore support (done in M2)

## M2 — Post-quantum consensus and networking

Step 1: keystore + Aura ✅

- [x] `qv_pq_substrate::consensus::block_seal`: ML-DSA-87 `Public`/`Signature`/`Pair`
      implementing `sp_core::crypto::Pair` (hard-only SURI derivation, PoP), `RuntimePublic`
      via host functions; own crypto id `qvbs` and context `BLOCK_SEAL`
- [x] `qv_pq_substrate::aura`: `app_crypto!` wrapper under the `aura` key type
- [x] Host functions `keystore_public_keys` / `keystore_generate` / `keystore_sign`
- [x] `QvKeystore`: wraps `LocalKeystore`, stores ML-DSA keys (hash-named files under
      `keystore/pq`), routes signing by crypto id → context; used by Aura, GRANDPA, RPC and
      session-key generation
- [x] Runtime: `pallet_aura::AuthorityId` and `AuraApi` use ML-DSA-87; dev/local presets
      derive `//Alice`, `//Bob` Aura keys
- [x] Node: `sc_consensus_aura` with the ML-DSA pair; `pq-consensus-key` command
- [x] Tests: keystore (insert/sign/persist/reject mismatched SURI, classical keys untouched),
      runtime-side generate/sign through `KeystoreExt`, client-side slot claim + seal + seal
      check (tampered header and wrong-slot author rejected), genesis authority = `//Alice`
- [x] Dev chain produces ML-DSA-sealed blocks on a developer machine (`--dev`), confirmed 2026-12-10
- [x] Two-validator `local` chain (`--alice` / `--bob`) cross-verifying seals (2026-12-11)

Step 2: fees and weights ✅

- [x] `verify_cost` example: `QvSignature::verify` costs 181 µs (ML-DSA-65) / 269 µs (ML-DSA-87)
      vs 37 µs for sr25519 on the 2-core cloud VM
- [x] Runtime `ExtrinsicBaseWeight` = 375 µs (provisional, worst case ML-DSA-87) instead of
      Substrate's sr25519-based 108 µs; `RuntimeBlockWeights` built from our own base weights
- [x] Length fee derived so that filling a block by bytes costs the same as by weight
      (~381 000 planck/byte); a PQ transfer pays ~3.1 milli-QBND, length being the main part
- [x] Capacity: 735 PQ transfers per block (length-bound; 1 436 by weight) ≈ 122 TPS
- [x] `benchmark overhead` signs with ML-DSA-87 (worst case); ML-DSA-87 dev accounts endowed
- [x] Chain specs use protocol id `qv` instead of Substrate's default `sup`
- [x] Run `scripts/benchmark-overhead.sh` and commit the measured weights (developer laptop VM, 2026-12-11:
      846 µs per extrinsic, 2.55 ms per block; re-run on the validator reference machine before mainnet)

Step 3: finality and networking (design: [`docs/design/M2-pq-finality.md`](design/M2-pq-finality.md))

- [x] GRANDPA with ML-DSA-87 votes: `finality_vote` scheme (`qvfv`, `FINALITY_VOTE`), `grandpa` app crypto,
      vendored `sp-consensus-grandpa` 32.0.0 + guard script; ML-DSA GRANDPA dev authorities
- [x] Tests: deterministic votes, seal/vote separation, `sign_message` → `check_message_signature`
      (valid / wrong round / outdated set), 3-of-4 justification verified by `sc-consensus-grandpa`
      (21.8 KB), below-threshold / wrong-set / seal-as-vote rejected, genesis authorities
- [x] Dev chain finalises with ML-DSA votes; two-validator `local` chain finalises over gossip (2026-12-11)

Step 4: post-quantum P2P (design: [`docs/design/M2-pq-p2p.md`](design/M2-pq-p2p.md))

- [x] Spike: Noise `XXhfs` + composite KEM in snow; HQC library choice (`hqc-kem`); sizes and timings
- [x] `crates/pq-p2p`: composite KEM ML-KEM-768 + HQC-3 with combiner, ML-DSA-87 identity frames
      bound to the final handshake hash, `Qm…` PeerIds; 17 tests incl. replay/reflection and a wire KAT
- [x] Vendor snow + litep2p: `XXhfs` handshake, identity frames, Ed25519 peers rejected, WebRTC off
- [x] Vendor sc-network: ML-DSA node key, WebRTC addresses refused; `qv-node p2p-peer-id`
- [x] `crates/p2p-tests`: two litep2p nodes over TCP and WebSocket (ML-DSA PeerIds, ping), classical
      libp2p peer rejected, tampered handshake fails, wrong PeerId → `PeerIdMismatch`
- [x] Live test: two-validator `local` chain connects, produces and finalises over the PQ transport
      (2026-12-12: `Qm…` identities, 1 peer each, alternating blocks, finality 2 blocks behind best)
- [ ] HQC: freeze when FIPS 207 is final (bump `qv-p2p/1` if parameters change)
- [x] 4-node local testnet in Docker: chain spec `local4` (Alice, Bob, Charlie, Dave), `docker/`,
      `scripts/testnet.sh` (build / up / status / fault / down)
- [x] `scripts/testnet.sh fault` PASS on the developer machine (2026-12-13): 3/4 online finalised #11 → #19 in 60 s;
      2/4 online best #21 → #25 with finality held at #19; after restart all four finalised #26 with 3 peers

## M3 — Checkpoints

Design: [`docs/design/M3-checkpoints.md`](design/M3-checkpoints.md)

- [x] Step 1: `pallet-checkpoints` with a Bitcoin header light client (PoW, difficulty, chainwork,
      settlement depth 6, MMR of settled headers), trusted start at mainnet 977,760, and
      `qv-node btc-relay` (Esplora / Bitcoin Core)
- [x] Step 1 live (2026-12-13, Docker testnet): relayer submitted 977,761..979,984 (2,224 mainnet headers,
      across the 979,776 retarget) to the 4 validators; best #979,984, settled #979,978
- [ ] Step 1 follow-up: benchmarked weights for `submit_headers` (provisional weights now)
- [x] Step 2: dual-signature attestations by validators (ML-DSA-87 + SLH-DSA-SHAKE-128s):
      `attest` general transaction (feeless, authorized before the pool), 2/3 threshold,
      node worker, `qv-node attestation status | export | verify`, `.qvatt` files;
      design: [`docs/design/M3-attestations.md`](design/M3-attestations.md)
- [x] Step 2 live (2026-12-14, Docker testnet): Bitcoin #980,102 and #980,103 attested 4/4 by the
      validators; `.qvatt` of #980,103 (4 dual signatures, 60,650 bytes) exported and verified offline
- [x] Step 3: Ethereum finalized checkpoints (sync-committee light client, ≥ 2/3 participation,
      execution block number/hash/state root in an Ethereum MMR), `qv-node eth-relay`, attestations
      by source; tested on real mainnet updates (Fulu, committee rotation 1936 → 1937);
      design: [`docs/design/M3-ethereum.md`](design/M3-ethereum.md)
- [x] Step 3 live (2026-12-14, Docker testnet): from the genesis start (slot 15,859,712) through the
      period-1937 rotation to live mainnet finality (slot 15,869,440); Ethereum and Bitcoin checkpoints
      attested 4/4 side by side; `.qvatt` of slot 15,869,440 exported and verified
- [ ] Step 3 follow-up: Gloas (Glamsterdam) light-client format, tested on Hoodi; benchmarked weights
- [x] Step 4: Solana checkpoints, phase 1: finalized blocks at grid slots observed from ≥ 2 RPC
      providers per validator and recorded when 2/3 of the set agree (`Attested`), Solana MMR,
      attestations; design: [`docs/design/M3-solana.md`](design/M3-solana.md)
- [x] Step 4 live (2026-12-14, Docker testnet): Solana mainnet slots 481,478,550 / 700 / 850 observed
      from two public RPC providers, recorded by 2/3 agreement and attested 4/4, alongside Bitcoin and
      Ethereum
- [ ] Step 4 phase 2: Alpenglow finalization certificates verified on chain (`Certified`), once
      Solana commits to its validator set on chain
- [x] Step 5: monitoring: `qv_*` Prometheus metrics from the node (source age, attestations,
      alarms), `qv-node checkpoints health` with exit codes, Docker Prometheus + Grafana + alert rules;
      design: [`docs/design/M3-monitoring.md`](design/M3-monitoring.md)
- [x] Step 5 live (2026-12-15, Docker testnet): healthy testnet reports `health: OK`; with the
      Ethereum relayer stopped, the Ethereum source-age warning fires after 30 minutes

## M4 — Key bindings

Design: [`docs/design/M4-key-bindings.md`](design/M4-key-bindings.md)

- [x] `qv-wallet-core`: BIP-39/BIP-32/SLIP-10 import of BTC/ETH/SOL seeds, address encodings,
      standard message formats (BIP-137, EIP-191, Solana `signMessage`), independent post-quantum
      key with its own 24-word mnemonic
- [x] `pallet-key-binding`: secp256k1 (BTC/ETH) and Ed25519 (SOL) signatures + post-quantum
      signature, anchors to the M3 checkpoints
- [x] Conflict recording and dispute rules; rotation/revocation by the PQ key; cutoff policy
- [x] `qv-wallet` command line: import seed, generate/import PQ key, bind (online, offline,
      external/hardware wallet), rotate, revoke
- [x] Step 1 live (2026-12-15, Docker testnet): online `bind` of an Ethereum address, recorded at
      block #42, anchored to bitcoin #980,288, ethereum #15,877,184, solana #481,870,350
- [x] Step 1 live, more flows (2026-12-15): dispute, rotation, revocation (wrong key refused on
      chain), air-gapped prepare/sign/submit of a P2WPKH address (block #169)
- [x] Step 1 live: `sign --external` with a MetaMask `personal_sign` signature (Ethereum, block #303):
      the EIP-191 format is compatible with a real wallet
- [x] Proof bundle export and offline verification (`.qvbind`: binding + both signatures +
      ML-DSA-87 GRANDPA justification + state proof of the records and anchor checkpoints)
- [x] Step 2 live (2026-12-16, Docker testnet): `.qvbind` of binding #0 of 0x4B77…D0cf exported
      (68.5 KB) and verified offline: EIP-191 + ML-DSA-87 + SLH-DSA signatures, record of block #23
      finalized by block #430 (3 of 4 ML-DSA-87 precommits), rotation to #2 and the current dispute
      visible in the proven state
- [ ] BIP-322 / Taproot addresses
- [ ] Quantum Vault wallet app: desktop and browser extension on `qv-wallet-core` (Wasm),
      Ledger/Trezor message signing
  - [x] Browser extension design approved (W1, `quantum-wallet/docs/design/W1-browser-extension.md`, 2026-12-17)
  - [x] Step 0 spike: dual ML-DSA-87 + SLH-DSA signature in 0.84 s in a Chrome MV3 service worker, 522 KB Wasm
  - [x] Step 1: shared wallet crates without `sp-io`, building for wasm32: `qv-binding` (format + pure
        verifier, host-vs-pure tests), `qv-tx` (extrinsics, byte-identical to the runtime), `qv-proof`
        (offline `.qvbind` verification, now used by `qv-wallet verify-proof`)
  - [x] W2 step 6 (2026-12-18): `qv-tx` decodes extrinsics (signed: signer, extension, call; bare:
        inherents by index; `SignedExtrinsic::verify`), golden test on every call, both eras and
        the runtime's inherents; `qv-proof::export` assembles `.qvbind` bundles from a node's answers
        (`find_bind`, finality proof / justification, header from RPC, `assemble` + verify), used by
        `qv-wallet export-proof` and, in Wasm, by the Binding page
  - [ ] Remaining wallet steps in the `quantum-wallet` repository (W2 §8)

## M5 — Ownership proofs and public testnet

- [ ] STARK proof of BIP-39 seed → BIP-32 key → address (no prior binding needed)
- [ ] STARK aggregation of signatures in blocks/justifications (research)
- [ ] Validator set management before the public testnet: today the GRANDPA/Aura authorities are
      fixed at genesis (no `pallet-session`); add a validator manager under Root (later governance)
      or session/staking, with GRANDPA set changes
- [ ] Authority-set handoff proofs: `qv-proof` verifies the chain of GRANDPA set changes (each new
      set announced in a block finalized by >= 2/3 of the previous one) from a pinned set (the
      genesis set) to the set that finalizes a binding; `.qvbind` v2 carries that chain, so a wallet
      pins one hash per network while validators change
- [x] Public-testnet packaging: self-contained image (`docker/Dockerfile.release`, GHCR workflow
      `ci/github-actions-node-image.yml`), one-node compose for any host (`docker/node/`, EC2 user
      data for t3.small), validator keys from a file (`--validator-key-file`), `qv-node
      testnet-validator` descriptors and `qv-node testnet-spec` (genesis without dev material)
- [x] Launch layout (`docker/LIVE.md`): validators host (4 validators, `docker/validators/`) +
      gateway host (archive node, public RPC, `qv-node stats-api`, relayers, Caddy TLS, website;
      `docker/gateway/`); EC2 user data per layout
- [ ] **Light chain** (proposal: [`docs/design/M5-light-chain.md`](design/M5-light-chain.md)): the first public
      testnet wrote 5.3 GB per node in 23 h and filled the validators' disk (2026-12-22); ~95 MB of it was
      headers, bodies and state
  - [x] Phase 0 (node only, 2026-12-22): GRANDPA rounds are no longer stored forever (vendored
        `sc-consensus-grandpa`), rounds of 4 s instead of 1.35 s, `qv-node prune-grandpa-rounds` for existing
        databases, clean stop before the disk is full, size metrics and alerts, `scripts/check-db-growth.sh`
  - [x] Phase 0 live (2026-12-26): public testnet pruned and restarted on v0.1.1; chain data grows by ~105 MB/day
        per node (53,142 blocks measured)
  - [x] Database logs bounded (v0.1.2): vendored `kvdb-rocksdb`, write-ahead logs up to 64 MiB (were ~2.2 GB per
        node), RocksDB's text log up to 16 MB (was growing without limit)
  - [ ] Phase 1 (node only): blocks only with transactions, plus a heartbeat; finality on the best block;
        Solana observer on its own timer; idle GRANDPA rounds
  - [ ] Phase 2 (Root calls): production cadence of attestations and of the Solana grid. Target ~10 MB/day
  - [ ] Phase 3: evidence export (`.qvatt`/`.qvbind` files + manifest), a second archive node, then body
        pruning on validators
- [x] First public testnet on AWS (4 validators, genesis validator set until validator-set
      management lands): live since 2026-12-22 at `qbind.network`
- [ ] External audit of `pq-crypto`, first custodian pilot
