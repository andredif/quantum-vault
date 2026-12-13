# Quantum Vault — Architecture

## 1. Problem

Bitcoin, Ethereum and Solana authorise spending with ECDSA/Schnorr (secp256k1)
or Ed25519. A cryptographically relevant quantum computer (CRQC) running
Shor's algorithm recovers the private key of any public key it can see. From
that moment, a classical signature no longer tells the owner from the
attacker.

The chains' **data** is not at risk: it is replicated on thousands of archive
nodes. What fails is the **authority of signatures**. So copying chain state
somewhere else protects nothing. What protects owners is **evidence**, created
and timestamped *before* Q-day, that links each classical address to its
legitimate owner with signatures that a CRQC cannot forge.

Migration on the source chains is under way but slow (Bitcoin BIP-360 is a
draft; Ethereum targets full post-quantum readiness around 2029; Solana only
has opt-in vaults). Quantum Vault covers the gap and stays useful afterwards.

## 2. What the chain stores

| object | content | signed by | context |
|---|---|---|---|
| **Checkpoint** | source chain id, height, block hash, state root, observed-at | validators, dual signatures | `quantum-vault/v1/checkpoint` |
| **Key binding** | classical address, PQ public key, timestamp | classical key **and** PQ key | `quantum-vault/v1/key-binding` |
| **Ownership proof** (M5) | STARK: "I know the BIP-39 seed that derives address X" | PQ key of the claimant | `quantum-vault/v1/key-binding` |

The chain **never holds or bridges assets**. This removes bridge risk and
keeps the project outside custody regulation (MiCA CASP custody).

## 3. Threat model (summary)

* **Q-day attacker**: can derive any secp256k1/Ed25519/BLS private key whose
  public key is known. Cannot break SHAKE256/SHA-256 beyond Grover's
  square-root speedup.
* **Silent Q-day**: the attacker may have a CRQC before anyone knows.
  Consequences: (a) checkpoints are taken continuously and deeply finalised;
  (b) a key binding made after the cutoff carries no weight; (c) conflicting
  bindings for the same address are recorded, never overwritten (dispute
  procedure, M4).
* **Lattice cryptanalysis risk**: on 30 Nov 2026 Anthropic published a quantum
  algorithm that solves some Ring-/Module-LWE instances asymptotically faster
  than before. The speedup applies to large ring degrees: ML-KEM and ML-DSA fix
  the degree at 256, so they are not practically affected. Reviewers and
  Anthropic still recommend migrating to them. It is still a signal against
  relying on structured lattices alone. Hence:
  * long-lived objects (checkpoints, key bindings) use **dual signatures**
    (ML-DSA **and** SLH-DSA, whose security rests only on SHAKE256);
  * the key-derivation chain is hash-only, so ownership can later be proven
    with STARKs (hash-based) without any lattice assumption;
  * algorithm ids make it possible to add HQC, FN-DSA or others without format
    changes.
* **Source-chain light clients are classical.** Ethereum's sync committee
  (BLS) and Solana's votes (Ed25519) become forgeable after Q-day. Checkpoints
  must be finalised in Quantum Vault *before* that, which is exactly the
  "weak-subjectivity anchor" role the vault plays for proof-of-stake chains.

## 4. Cryptography (`crates/pq-crypto`)

### 4.1 Algorithm registry

Every encoded public key and signature is `algorithm id (1 byte) ‖ FIPS encoding`.

| id | algorithm | role |
|---|---|---|
| `0x01` | ML-DSA-65 | default account key, transaction signatures |
| `0x02` | ML-DSA-87 | validator keys, long-lived keys |
| `0x10` | SLH-DSA-SHAKE-128s | hash-based half of dual signatures |

Reserved: `0x00` invalid; `0x01–0x0f` lattice (FN-DSA after FIPS 206);
`0x10–0x1f` hash-based; `0x20–0x2f` other families; `0x80–0xff`
experimental. **Ids are permanent and never reused.**

### 4.2 Contexts

FIPS 204/205 `ctx` strings separate every kind of signed object:
`transaction`, `block-seal`, `finality-vote`, `checkpoint`, `key-binding`,
`p2p-identity`, all under `quantum-vault/v1/`. A signature made for one
purpose cannot be replayed for another.

### 4.3 Accounts

`AccountId = BLAKE2b-256("quantum-vault/v1/account" ‖ alg id ‖ raw pk)`.
32 bytes, compatible with Substrate's `AccountId32`. An unused account exposes
only this hash; the full key appears with its first transaction.

### 4.4 Key derivation

```
mnemonic ─BIP-39─▶ seed64 ─KDF(root)─▶ node ─KDF(hard junction)*─▶ node ─KDF(alg id)─▶ 32-byte keygen seed
KDF(label, parts) = SHAKE256( Σ u32le(len) ‖ bytes ) over label and parts
```

* Hard junctions only (`//name`); soft paths are rejected.
* The algorithm id is mixed into the last step: one path gives unrelated
  keys per algorithm.
* All hash-based: suited to STARK ownership proofs (M5).
* Reference implementation: `tools/derive_reference.py`. The regression test
  `mnemonic_derivation_regression_vector` pins the format.

### 4.5 Dual signatures

`M* = KDF("dual-binding", lattice_pk ‖ hash_pk) ‖ M`. Both halves sign `M*`
under the same context, and verification requires both. Binding both keys
prevents stripping a half or mixing halves from different keys.

### 4.6 Signing mode

* `sign`: deterministic (FIPS 204 `rnd = 0`, FIPS 205 `opt_rand = PK.seed`).
* `sign_hedged`: 32 bytes of fresh randomness. Use it on hardware exposed to
  fault or side-channel attacks (validators, wallets).

### 4.7 Libraries

RustCrypto `ml-dsa` 0.1 and `slh-dsa` 0.2 (pure Rust, `no_std`). Both are
validated in CI against NIST ACVP vectors. They are not formally verified;
`libcrux-ml-dsa` (formally verified) is the candidate replacement once its
API is stable. The backend is private, so swapping it does not change the
public API.

## 5. Node and runtime

### 5.1 Implemented (M1)

* Base: polkadot-sdk **stable2611** solochain template, used as crates.io
  dependencies (no fork).
* `crates/pq-substrate` (`qv-pq-substrate`):
  * `QvSignature { public, signature }`, both in wire encoding. Post-quantum
    keys are too large to be account ids, so the **signature carries the key**.
    `Verify::verify(msg, account)` checks (1) `account_id(public) == account`,
    then (2) the signature under `context::TRANSACTION`, in that order.
  * `QvSigner(public)`: `IdentifyAccount` → `AccountId32`. Bytes that are
    not a valid key map into a separate hash domain and can never collide
    with a real account.
  * `host::qv_crypto::verify(pk, msg, ctx, sig) -> bool`: a
    `#[runtime_interface]` host function. Verification runs natively, not in
    Wasm. **Consensus-critical**: any change needs a new interface version.
  * `dev`: ML-DSA-65 development accounts from the standard dev phrase.
* Runtime (`qv-runtime`): `Signature = QvSignature`, `AccountId = AccountId32`,
  standard `TxExtension`s; a signed transfer is ~5.3 KB.
* Node (`qv-node`): executor host functions =
  `(sp_io::SubstrateHostFunctions, qv_crypto::HostFunctions)`; reference
  client commands `pq-account` / `pq-transfer`.

### 5.2 Post-quantum consensus keys (M2, step 1)

* **Scheme.** `consensus::block_seal` is an sp-core-style crypto module for
  ML-DSA-87: fixed-size `Public` (2 592 B) and `Signature` (4 627 B), a `Pair`
  implementing `sp_core::crypto::Pair`, crypto id `qvbs`, and every
  signature made under `context::BLOCK_SEAL`. `consensus::aura` wraps it with
  `app_crypto!` for the `aura` key type. The macro that generates it will
  also generate `finality_vote` for GRANDPA, with a different crypto id and
  context, so a seal key can never sign a vote.
* **Secret URIs.** Consensus pairs follow sp-core SURI semantics
  (`substrate-bip39` seed, sp-core chain codes), with Quantum Vault's
  SHAKE256 hard derivation and no soft junctions. `--alice`, `//Alice` and
  `author_insertKey` therefore behave as operators expect. These keys are
  unrelated to account keys derived from the same phrase.
* **Keystore.** `LocalKeystore` names each key file after its full public
  key, which is far too long for ML-DSA. `QvKeystore` wraps it:
  * ML-DSA keys are stored as `keystore/pq/<key type><blake2(pk)>`, mode
    0600, holding the SURI and public key;
  * the public key is re-derived and checked on load and on insert;
  * `sign_with` picks the FIPS 204 context from the crypto id;
  * everything else is delegated to `LocalKeystore`.
  The node passes this keystore to every component (Aura, GRANDPA, RPC,
  offchain workers, `generate_initial_session_keys`).
* **Runtime side.** `RuntimePublic` for the consensus key calls the
  host functions `keystore_public_keys`, `keystore_generate` and
  `keystore_sign`, which use `KeystoreExt`. This makes
  `SessionKeys::generate`, `author_rotateKeys` and `--alice` work.
  Verification uses `qv_crypto::verify`.
* **Header seal.** The Aura seal digest carries a 4 627-byte ML-DSA-87
  signature over the pre-seal header hash. It is checked natively by
  `sc_consensus_aura` during import.

### 5.3 Fees, weights and capacity (M2, step 2)

* **Verification cost.** `QvSignature::verify` (key decode, account
  binding and native ML-DSA verification) costs 181 µs for ML-DSA-65 and
  269 µs for ML-DSA-87 accounts, against 37 µs for sr25519
  (`crates/pq-substrate/examples/verify_cost.rs`).
* **Base weights.** Substrate's default `ExtrinsicBaseWeight` (108 µs) was
  measured with sr25519, so it would let blocks overrun their time budget.
  `runtime/src/weights/` holds our own values: provisionally 375 µs per
  extrinsic (default + worst-case ML-DSA-87 delta + 10 %). They are replaced
  by `scripts/benchmark-overhead.sh`, which runs `benchmark overhead` with
  ML-DSA-87-signed remarks.
* **Length fee.** With 1 planck/byte, filling a block by length would cost
  about 1/400 000 of filling it by weight, and PQ extrinsics are 40× larger
  than sr25519 ones. That makes length the obvious spam vector. The byte fee
  is therefore derived, not chosen: `fee(normal max weight) / normal max
  length`, about 381 000 planck/byte. Filling a block costs the same either
  way.
* **Result.** A signed ML-DSA-65 transfer (5.3 KB) costs about 3.1
  milli-UNIT: 2.0 for length, 0.67 for dispatch weight, 0.375 base. A block
  holds 735 such transfers (limited by length; 1 436 by weight), about 122
  TPS with 6 s blocks. The Aura seal (4.6 KB) is in the header and does not
  count against block length.

### 5.4 Post-quantum finality (M2, step 3)

Design and trade-offs: [`docs/design/M2-pq-finality.md`](design/M2-pq-finality.md).

* **Scheme.** `consensus::finality_vote` is ML-DSA-87 with crypto id `qvfv`
  and context `FINALITY_VOTE`. `qv_pq_substrate::grandpa` is its `app_crypto!`
  wrapper for the `gran` key type. Signatures are **deterministic**, because
  `sc-consensus-grandpa` re-signs stored votes and expects identical bytes.
* **Vendored `sp-consensus-grandpa` 32.0.0** (`vendor/`, `[patch.crates-io]`):
  its `AuthorityId`/`AuthoritySignature` are our ML-DSA-87 types, and
  `sign_message` goes through `Keystore::sign_with`. `sc-consensus-grandpa`,
  `pallet-grandpa`, warp sync and justifications are unchanged upstream code.
  `scripts/check-vendor.sh` (in CI) guarantees that only the patched copy is
  used and that it equals upstream + `vendor/sp-consensus-grandpa.patch`.
* **Keys.** The same SURI gives the same ML-DSA key for Aura and GRANDPA
  (e.g. `//Alice`). Roles are still separated by crypto id and context: a
  seal never verifies as a vote, and the reverse (tested). Keys created with
  `author_rotateKeys` are random and distinct per role.
* **Sizes.** A precommit is 7 255 B. A justification for 4 authorities is
  21.8 KB (measured), about 50 KiB for 10, about 475 KiB for 100. GRANDPA's
  1 MiB gossip cap limits the validator set to **about 107** (catch-up
  messages). Raising it is a later change to `sc-consensus-grandpa`.

### 5.5 Planned (M2, rest of step 3)

## 6. Upstream version policy

* **Pinned base:** polkadot-sdk **stable2611**. Parity supports each stable
  release for one year with monthly patch releases.
* **Patch releases** (`stable2611-N`): applied with `cargo update` when they
  carry fixes. `scripts/check-vendor.sh` catches the rare case where one
  touches `sp-consensus-grandpa`.
* **Major upgrade:** one planned upgrade per year, before stable2611 leaves
  support (late 2027). The procedure for the vendored crate is in
  `vendor/README.md`; most of the work is the usual FRAME/client API churn
  plus our sp-core trait implementations (`consensus.rs`, `keystore.rs`).

## 7. Vault pallets (M3–M4, planned)

Checkpoints: design in [`docs/design/M3-checkpoints.md`](design/M3-checkpoints.md).
Implemented: Bitcoin header light client and MMR (`pallets/checkpoints`, pallet
index 7), relayer `qv-node btc-relay`.

* `pallet-checkpoints`: relayers submit source-chain headers; validators attest
  with dual signatures; Bitcoin first (PoW header chain, hash only), then
  Ethereum finality, then Solana.
* `pallet-key-binding`: registers `(classical address, PQ key)` with both
  signatures; keeps every conflicting claim with its block timestamp; never
  deletes.
* Export format for custodians and recovery forks: a self-contained proof
  bundle (binding + checkpoint + inclusion proof).
