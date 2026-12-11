# Vendored crates

Quantum Vault patches **one** upstream crate. Everything else comes unmodified
from crates.io at polkadot-sdk **stable2611**.

| crate | upstream version | why | patch |
|---|---|---|---|
| `sp-consensus-grandpa` | 32.0.0 (stable2611) | GRANDPA authority keys are ML-DSA-87 instead of ed25519 | [`sp-consensus-grandpa.patch`](sp-consensus-grandpa.patch) |

It is wired in through `[patch.crates-io]` in the root `Cargo.toml`, so
`sc-consensus-grandpa`, `pallet-grandpa` and every other crate that depends on
`sp-consensus-grandpa` use the patched copy.

## What the patch changes

1. `mod app` re-exports `qv_pq_substrate::grandpa::*` instead of running
   `app_crypto!(ed25519, GRANDPA)`. `AuthorityId`, `AuthoritySignature` and
   `AuthorityPair` therefore become ML-DSA-87 (crypto id `qvfv`, FIPS 204 context
   `quantum-vault/v1/finality-vote`).
2. `sign_message` calls `keystore.sign_with(AuthorityId::ID, AuthorityId::CRYPTO_ID, ..)`
   instead of `keystore.ed25519_sign(..)`. `QvKeystore` signs these deterministically,
   which `sc-consensus-grandpa` relies on (it re-signs stored votes).
3. `Cargo.toml`: dependency on `qv-pq-substrate` (path), forwarded `std` feature.

`Cargo.toml.upstream-orig` is the upstream manifest as published, kept for reference.

## Guard

`scripts/check-vendor.sh` (also run in CI) fails if:

* `Cargo.lock` contains a crates.io copy of `sp-consensus-grandpa`. If an
  upstream crate starts requiring a newer patch version, Cargo would silently
  ignore our patch and mix ed25519 and ML-DSA GRANDPA types;
* the vendored `src/` no longer matches upstream 32.0.0 + `sp-consensus-grandpa.patch`.

## Upgrading polkadot-sdk

1. Note the `sp-consensus-grandpa` version of the new stable release
   (the solochain template's `Cargo.lock` lists it).
2. If it is unchanged, there is nothing to do here.
3. Otherwise, replace `vendor/sp-consensus-grandpa/` with the new upstream package
   (`~/.cargo/registry/src/*/sp-consensus-grandpa-<version>/`) and re-apply the
   patch: `patch -p1 -d vendor/sp-consensus-grandpa < vendor/sp-consensus-grandpa.patch`.
   Fix any rejected hunks by hand: there are only three.
4. Update the version in this file and in `scripts/check-vendor.sh`, regenerate the
   `.patch` file, then run `cargo test` and the node tests
   (`grandpa_votes_and_justifications_use_ml_dsa`).
