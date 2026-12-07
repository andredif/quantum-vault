# Notes for Claude Code sessions

Quantum Vault: post-quantum Substrate chain that stores ownership evidence
(checkpoints, key bindings, later STARK proofs) for Bitcoin, Ethereum and
Solana. Read `docs/ARCHITECTURE.md` and `docs/ROADMAP.md` first; the next
unchecked roadmap item is the default next task.

## Commands

```bash
cargo test                                   # all tests (NIST vectors included, ~30 s)
cargo clippy --all-targets -- -D warnings    # must be clean
cargo fmt --check
cargo build -p qv-pq-crypto --no-default-features --target wasm32-unknown-unknown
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

## Layout

```
crates/pq-crypto/src/
  algorithm.rs   ids and sizes
  context.rs     FIPS 204/205 ctx strings
  kdf.rs         labelled SHAKE256 (internal)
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
* M1 will add `polkadot-sdk` crates: pin one stable release tag for every
  `sp-*`/`frame-*`/`sc-*` crate, and expect long first builds.
