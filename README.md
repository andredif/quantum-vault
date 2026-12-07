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
cargo test                       # unit, API and NIST vector tests
cargo clippy --all-targets -- -D warnings
cargo build -p qv-pq-crypto --no-default-features --target wasm32-unknown-unknown
```

## Repository layout

```
crates/pq-crypto/      post-quantum signatures, derivation, account ids (M0)
  tests/vectors/       NIST ACVP subsets (see each file's `source`)
docs/                  architecture and roadmap
tools/                 independent reference implementations
ci/                    GitHub Actions workflow (move to .github/workflows/)
CLAUDE.md              working notes for Claude Code sessions
```

## License

Apache-2.0
