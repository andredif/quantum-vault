# Vendored crates

Quantum Vault patches **six** upstream crates. Everything else comes unmodified
from crates.io at polkadot-sdk **stable2611**.

| crate | upstream version | why | patch |
|---|---|---|---|
| `sp-consensus-grandpa` | 32.0.0 (stable2611) | GRANDPA authority keys are ML-DSA-87 instead of ed25519 | [`sp-consensus-grandpa.patch`](sp-consensus-grandpa.patch) |
| `snow` | 0.9.7 | Noise library: register the composite KEM `QvKem768h` and raise the KEM buffer limits | [`snow.patch`](snow.patch) |
| `litep2p` | 0.17.0 (stable2611) | P2P handshake `XXhfs` (X25519 + ML-KEM-768 + HQC-3), ML-DSA-87 node identity, WebRTC refused | [`litep2p.patch`](litep2p.patch) |
| `sc-network` | 0.62.0 (stable2611) | node key → ML-DSA-87 identity, WebRTC addresses refused | [`sc-network.patch`](sc-network.patch) |
| `sc-consensus-grandpa` | 0.47.0 (stable2611) | concluded rounds (all the votes) are not stored forever | [`sc-consensus-grandpa.patch`](sc-consensus-grandpa.patch) |
| `kvdb-rocksdb` | 0.21.0 | RocksDB's write-ahead and text logs are bounded | [`kvdb-rocksdb.patch`](kvdb-rocksdb.patch) |

They are wired in through `[patch.crates-io]` in the root `Cargo.toml`, so every
crate that depends on them uses the patched copy. Each vendored directory holds
the published package's `src/`, `build.rs`, `res/`, `Cargo.toml`, licence and
README; tests, benches, examples and docs are left out (and their `[[test]]`,
`[[bench]]`, `[[example]]` sections removed from `Cargo.toml`, which is part of
the patch). `Cargo.toml.upstream-orig` is the upstream manifest as published.
Every changed place in the code is marked `QUANTUM VAULT PATCH`.

Design: [`docs/design/M2-pq-finality.md`](../docs/design/M2-pq-finality.md) (GRANDPA)
and [`docs/design/M2-pq-p2p.md`](../docs/design/M2-pq-p2p.md) (P2P).

## What the patches change

### sp-consensus-grandpa

1. `mod app` re-exports `qv_pq_substrate::grandpa::*` instead of running
   `app_crypto!(ed25519, GRANDPA)`. `AuthorityId`, `AuthoritySignature` and
   `AuthorityPair` therefore become ML-DSA-87 (crypto id `qvfv`, FIPS 204 context
   `quantum-vault/v1/finality-vote`).
2. `sign_message` calls `keystore.sign_with(AuthorityId::ID, AuthorityId::CRYPTO_ID, ..)`
   instead of `keystore.ed25519_sign(..)`. `QvKeystore` signs these deterministically,
   which `sc-consensus-grandpa` relies on (it re-signs stored votes).
3. `Cargo.toml`: dependency on `qv-pq-substrate` (path), forwarded `std` feature.

### snow

1. `KemChoice::QvKem768h` (parsed from the protocol name). snow does not implement
   it: litep2p's resolver supplies it from `qv-pq-p2p`.
2. `MAXKEMPUBLEN` 4096 → 8192 and `MAXKEMCTLEN` 4096 → 12288: the composite public
   key is 5698 bytes and the ciphertext 10066 bytes.

### litep2p

1. `crypto::mldsa` (new file): ML-DSA-87 `Keypair` / `SecretKey` (32-byte seed) /
   `PublicKey`, backed by `qv-pq-p2p::identity`. It replaces `crypto::ed25519::Keypair`
   as the local identity everywhere (config, transport manager, TCP, WebSocket,
   identify). `crypto::PublicKey` and `RemotePublicKey` gain an `MlDsa87` variant;
   `keys.proto` gains `KeyType MlDsa87 = 81`. PeerIds are SHA-256 multihashes (`Qm…`).
2. `crypto::noise`: protocol `Noise_XXhfs_25519+QvKem768h_ChaChaPoly_SHA256`, prologue
   `qv-p2p/1`, handshake buffers sized for the KEM. The handshake payloads no longer
   carry the identity; after the handshake each side sends one transport frame with
   its ML-DSA-87 identity, signed over the final handshake hash, and the remote frame
   is verified before the connection exists. Ed25519 identities are rejected.
   `crypto::noise::protocol`: resolver for `QvKem768h` (adapter to `qv-pq-p2p::kem`).
3. WebRTC: the WebRTC Noise handshake is refused (DTLS is classical).
4. `Cargo.toml`: `snow` feature `hfs`, dependency on `qv-pq-p2p` (path).

Cargo does not run tests of a crate that is not a workspace member, so litep2p's
in-crate tests (including the adapted ones in `crypto/noise/mod.rs`) are not run.
The post-quantum handshake is covered by `crates/p2p-tests`: two litep2p nodes
over TCP and WebSocket, classical libp2p peer rejected, tampered handshake,
wrong PeerId.

### sc-network

1. `Litep2pNetworkBackend::get_keypair`: the 32 secret bytes of the node key
   (`--node-key`, `network/secret_ed25519`) seed the ML-DSA-87 identity. The
   `/p2p/<PeerId>` check on configured listen/public addresses (`config.rs`) uses
   the same identity.
2. `webrtc-direct` listen addresses are refused at start-up.
3. `sign_with_local_identity` returns an ML-DSA-87 public key.

The node key file keeps its upstream name `secret_ed25519` (renaming it would
mean patching `sc-cli` too); its content is a random 32-byte seed either way.

### sc-consensus-grandpa

1. `aux_schema::write_concluded_round` does nothing. Upstream stores every concluded
   round, with its votes, under `grandpa_concluded_rounds ‖ round`, and never reads or
   deletes it: ~58 KB per round with 4 ML-DSA-87 voters, ~3.5 GB a day on the first
   public testnet ([`docs/design/M5-light-chain.md`](../docs/design/M5-light-chain.md)).
   The voter's recovery state (`grandpa_completed_round`) is untouched. When upgrading,
   check that nothing upstream has started to read these keys.

### kvdb-rocksdb

1. `max_total_wal_size` defaults to 64 MiB (upstream: unset, i.e. 4 × all write buffers;
   ~2.2 GB of write-ahead logs per validator measured on the testnet).
2. RocksDB's text log keeps warnings and errors only and is limited to 16 MB (upstream:
   every flush, no limit; ~135 MB a day in a simulation of a validator).

`sc-client-db` gives no way to set either. The on-disk format does not change: nodes
with and without the patch open the same database. Test: `write_ahead_and_text_logs_are_bounded`
(`node/src/db_prune.rs`).

`scripts/check-db-growth.sh` runs a dev chain and fails if rounds are stored again.
`qv-node prune-grandpa-rounds` removes those of older databases.

## Guard

`scripts/check-vendor.sh` (also run in CI) fails if, for any of the crates:

* `Cargo.lock` contains a crates.io copy. If an upstream crate starts requiring a
  newer version, Cargo would silently ignore our patch and mix classical and
  post-quantum types;
* the vendored directory no longer matches the upstream package + `vendor/<crate>.patch`.

`scripts/check-vendor.sh --regen` rewrites the `.patch` files from `vendor/` after
an intentional change.

## Upgrading polkadot-sdk

1. Note the versions of the four crates in the new stable release (the solochain
   template's `Cargo.lock` lists them).
2. For each crate whose version is unchanged, there is nothing to do.
3. Otherwise, replace `vendor/<crate>/` with the new upstream package trimmed the
   same way (`~/.cargo/registry/src/*/<crate>-<version>/`), re-apply the patch
   (`patch -p1 -d vendor/<crate> < vendor/<crate>.patch`) and fix rejected hunks by
   hand, searching for `QUANTUM VAULT PATCH` in the old copy.
4. Update the versions in this file and in `scripts/check-vendor.sh`, run
   `scripts/check-vendor.sh --regen`, then `cargo test` (including
   `cargo test -p qv-p2p-tests` and the node tests).
