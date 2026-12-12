# M2 step 4 — Post-quantum P2P transport and node identity

Status: **implemented and verified live** (12 Dec 2026: two-validator `local` chain over the PQ transport); spike §12, implementation notes §13
Target: polkadot-sdk stable2611 — litep2p 0.17.0, sc-network 0.62.0, snow 0.9.7

## 1. Goal and threat

After step 3 every consensus signature (Aura seals, GRANDPA votes,
justifications) and every transaction is post-quantum. The P2P layer is not:

| What | Today | Broken by |
|---|---|---|
| Session keys | Noise XX, X25519 only | "harvest now, decrypt later": recorded traffic decrypted once a CRQC exists |
| Node identity | Ed25519 key, `PeerId = identity-multihash(pubkey)` | a CRQC forges the identity signature → impersonation, eclipse attacks on validators |

Confidentiality of gossip matters less than for a private channel (blocks
and votes are public), but authenticity does not: an attacker that can
impersonate validators' network identities can eclipse them, partition
GRANDPA and censor. Traffic metadata (who talks to whom, transaction
origin) is also worth protecting for the long term.

Goal: every authenticated P2P connection between Quantum Vault nodes is
secure if **any one** of {X25519, ML-KEM-768, HQC} holds for
confidentiality, and the peer identity is ML-DSA-87 only.

## 2. Decisions already taken (chat, 11 Dec 2026)

1. **Hybrid key exchange X25519 + ML-KEM-768 + HQC.** X25519 is kept: it
   costs 32 bytes and microseconds, it is the only mature and long-audited
   component, and it covers implementation bugs in the two young PQ
   libraries (KyberSlash-style). HQC covers a structural break of lattices
   (the 30 Nov 2026 lattice paper is the motivation). Pure-PQ
   (ML-KEM-1024 + HQC, CNSA-2.0 style) was rejected.
2. **Direct replacement of the node identity**: the Ed25519 network key is
   replaced by an ML-DSA-87 key, not wrapped in a certificate. One key; the
   `PeerId` is the hash of a PQ key; nothing that trusts a `PeerId` stays
   classical. Peers with Ed25519 identities are **rejected** — no
   downgrade, no compatibility mode.

## 3. Where the code is (verified in the cargo sources)

### litep2p 0.17.0
- `src/crypto/noise/mod.rs`
  - `NOISE_PARAMETERS = "Noise_XX_25519_ChaChaPoly_SHA256"`
  - handshake payload `NoiseHandshakePayload { identity_key, identity_sig, extensions }`
  - `identity_sig = sign(id_key, "noise-libp2p-static-key:" || static_x25519_pub)`
  - `MAX_NOISE_MSG_LEN = 65536`
- `src/crypto/noise/protocol.rs`: custom `snow::CryptoResolver` (DH only).
- `src/crypto/mod.rs`: `PublicKey` has only `Ed25519`; `RemotePublicKey`
  also has `Rsa` (verify-only, behind the `rsa` feature) — precedent for a
  large non-Ed25519 remote key.
- `src/schema/keys.proto`: `KeyType { RSA=0, Ed25519=1, Secp256k1=2, ECDSA=3 }`.
- PeerId: keys whose protobuf encoding is > 42 bytes use a SHA-256
  multihash (same rule in `sc-network-types`), so a 2592-byte ML-DSA key
  needs **no new PeerId format**. PeerIds become base58 `Qm…` strings, like
  RSA ones, instead of `12D3KooW…`.

### snow 0.9.7
- Supports Noise **HFS** (hybrid forward secrecy, feature `hfs`): pattern
  `XXhfs` adds a KEM ephemeral `e1` in message 1 and the ciphertext `ekem1`
  in message 2, mixed into the chaining key.
- But `KemChoice` is a closed enum with a single value, `Kyber1024`
  (round-3 Kyber via `pqcrypto-kyber`, **not** FIPS 203 ML-KEM). The `Kem`
  trait itself is pluggable.

### sc-network 0.62.0
- `config.rs`: `NodeKeyConfig { Ed25519(Secret<ed25519::SecretKey>) }`,
  file `network/secret_ed25519`, `--node-key` parsing.
- `litep2p/mod.rs`: converts the node key into the litep2p `Keypair`;
  configures TCP, WebSocket and (for `webrtc-direct` listen addresses) WebRTC.
- `service/signature.rs`: signing with the local identity (used by
  authority-discovery, which this solochain does not run).

## 4. Protocol

### 4.1 Handshake

Noise pattern `XXhfs` with one composite KEM, protocol name

```
Noise_XXhfs_25519+QvKem768h_ChaChaPoly_SHA256
```

(the full name is hashed into the initial handshake hash `h`, so the suite
is domain-separated from libp2p's and from any other Noise use).

```
-> e, e1                       e1 = ML-KEM-768 ek || HQC-3 pk   (fresh per connection)
<- e, ee, ekem1, s, es         ekem1 = ML-KEM ct || HQC-3 ct
-> s, se
== transport mode ==
-> identity_I                  (first transport frame of each side, §4.2)
<- identity_R
```

**Composite KEM `QvKem768h`** (implements `snow::types::Kem`):

```
ss = SHAKE256-KDF(label = "quantum-vault/v1/p2p/kem-combiner",
                  ss_mlkem || ss_hqc || ct_mlkem || ct_hqc || ek_mlkem || pk_hqc, 32)
```

The X25519 component is not in the combiner: Noise already mixes the DH
outputs (`ee`, `es`, `se`) and the KEM output into the same chaining key
with HKDF, which is the X-Wing-style "secure if either holds" argument.
Ciphertexts and public keys are bound in, so the combiner does not rely
on either KEM being ciphertext-binding.

### 4.2 Identity signature bound to the session (the important fix)

Today the identity signature covers only the static X25519 key. With a
CRQC that is **not enough even with a PQ identity key**: the attacker
recovers the victim's static X25519 secret from its public key, replays the
victim's old (validly signed) payload and completes the DH — full
impersonation.

So the signature must cover the session transcript. The spike showed that
signing `h` *inside* a handshake payload does not work cleanly: snow
processes all tokens of a message (`e, ee, ekem1, s, es`) and the payload in
one `write_message` call, so the payload can only sign the hash of the
*previous* message, which does not cover the signer's own ephemerals.

Decision: the identity is sent in the **first transport frame** of each
side, signed over the **final** handshake hash (both ephemerals, KEM public
key and ciphertext, both static keys), with a role label against
reflection:

```
identity_X = 0x01 (frame version)
          || protobuf(PublicKey{MlDsa87, pk_X})          (5 + 2592 bytes)
          || ML-DSA-87.Sign(sk_X, msg = role_X || h_final, ctx = P2P_IDENTITY)   (4627 bytes)
role_X ∈ { "initiator", "responder" }                    total 7225 bytes
```

The Noise payloads of messages 2 and 3 carry only the `extensions`
(stream muxers). The connection is not handed to the upper layers (and the
`PeerId` is not checked against the dialed one) until the peer's identity
frame has verified. Cost: the initiator learns the responder's identity
half a round trip later than today; litep2p's multistream negotiation
after the handshake dominates anyway.

`P2P_IDENTITY` is the FIPS 204 context string already defined in
`qv-pq-crypto::context`. Signatures are hedged (randomised): unlike
GRANDPA there is nothing to re-sign, and hedging is the FIPS default.

A replayed identity frame never verifies, because `h_final` differs on
every connection, and an initiator's frame cannot be reflected back as a
responder's.

### 4.3 Identity key and PeerId

- New `KeyType` value `MlDsa87 = 0x51` in our copy of `keys.proto`
  (private value; libp2p reserves nothing for it). `Data` = 2592-byte public key.
- `PeerId = sha256-multihash(protobuf(PublicKey{MlDsa87, pk}))`.
- Local key: a 32-byte seed ξ, ML-DSA-87 `KeyGen_internal(ξ)` (FIPS 204).
  `--node-key <64 hex>` and the key file keep the same size; the file is
  renamed `network/secret_mldsa87` so an old Ed25519 file is never silently
  reinterpreted.
- `identity_key` of type Ed25519 (or anything but MlDsa87) →
  `NegotiationError`, connection dropped.

### 4.4 Transports

- TCP and WebSocket: use the Noise handshake above.
- **WebRTC is disabled** (DTLS uses classical ECDHE and certificates);
  `webrtc-direct` listen addresses are refused at start-up.
- QUIC is not enabled by sc-network for litep2p; it stays off.

## 5. Sizes and cost (measured in the spike)

| Flight | Content | Bytes |
|---|---|---|
| msg 1 (I→R) | e 32, ML-KEM ek 1184, HQC-3 pk 4514 | 5,730 |
| msg 2 (R→I) | e 32, ct 1088 + 8978 (+16 tag), s 48 | 10,178 |
| msg 3 (I→R) | s 48 + tag | 64 |
| identity_I, identity_R | pk 2593, sig 4628, tag | 7,237 each |
| **Total** | once per connection | **30,446** |

Every flight is well below the Noise limit (65,535). CPU on the cloud
sandbox (2 vCPU, release build): composite keygen 0.45 ms, encapsulation
0.97 ms, decapsulation 1.29 ms; the complete handshake **including both
ML-DSA-87 identities, both sides on one thread: 5.5 ms**. Negligible next to
block import. After the handshake the transport (ChaChaPoly) is unchanged.

## 6. Decision: HQC-1 or HQC-3

- **HQC-3** matches ML-KEM-768 (NIST category 3). +~7 KB per connection.
- **HQC-1** is enough against quantum attackers (category 1 ≈ AES-128)
  and is smaller.

Recommendation: **HQC-3**. It is consistent with the rest of the chain
(ML-KEM-768, ML-DSA-87); the handshake happens once per connection, so the
size difference does not matter.

**Decided: HQC-3** (11 Dec 2026).

## 7. Implementation libraries (decided in the spike)

| Primitive | Crate | Why |
|---|---|---|
| ML-KEM-768 | RustCrypto `ml-kem` 0.3.5 (pinned) | pure Rust, same family as `ml-dsa`; seed-based keys, deterministic encapsulation API. 0.3.6+ would pull module-lattice 0.2.5+, which also moves the ML-DSA backend compiled into the runtime, so it is bumped together with `ml-dsa` |
| HQC-3 | RustCrypto `hqc-kem` 0.1.0-rc.2 | pure Rust; tracks the official HQC reference after v5.0.0 (Feb 2026 sampling update); official KATs for all three levels pass (`cargo test --test kat`: 6/6); ships constant-time check tests |
| ML-DSA-87 | `qv-pq-crypto` | already in place (hedged signing) |
| X25519 | `x25519-dalek` (already used by litep2p) | unchanged |

Rejected: `pqcrypto-hqc` 0.2.2 (PQClean, C) still ships the **old round-4
HQC** (HQC-1 pk 2249 B vs 2241 B in v5) and PQClean is no longer the
reference; liboqs (`oqs`) would add a C/CMake build to every node.

Caveats: `hqc-kem` is a release candidate and not audited, and
**FIPS 207 is not published yet**, not even as an initial public draft
(still the case in early December 2026). Mitigations: HQC sits inside a
composite with ML-KEM and X25519, so a bug in it alone does not break
the channel. HQC is behind a cargo feature, and a **wire version byte**
in the Noise prologue (`qv-p2p/1`). If FIPS 207 changes parameters or
encodings, the version bumps and old and new nodes refuse each other
cleanly. Only ephemeral HQC keys are used, so the expected seed-only
private-key format of FIPS 207 does not affect us.

## 8. Vendoring

Same mechanism as step 3 (`[patch.crates-io]` + `scripts/check-vendor.sh`,
generalised to a list of crates):

| Crate | Change | Patch (lines of diff) |
|---|---|---|
| snow 0.9.7 | `KemChoice::QvKem768h`; `MAXKEMPUBLEN` 4096→8192, `MAXKEMCTLEN` 4096→12288 | 75 |
| litep2p 0.17.0 | `crypto/mldsa.rs` (new), `MlDsa87` key type, `XXhfs` + prologue, identity frames over `h_final`, KEM resolver, WebRTC refused, identity type swapped in config/transports/identify | 1142 (incl. removed `[[test]]`/`[[example]]` sections and adapted tests) |
| sc-network 0.62.0 | node key → ML-DSA seed, `/p2p` address check, WebRTC addresses refused, `sign_with_local_identity` | 134 |

The composite KEM itself lives in our crate (`qv-pq-p2p`), not in the
vendored code, to keep the patches small. sc-network gets frequent
upstream patch releases, so its patch is the one that will need re-applying
most often; `check-vendor.sh` catches drift.

## 9. Tests

- **Unit (qv-pq-p2p):** KEM round trip; combiner known-answer test; a
  tampered ML-KEM or HQC ciphertext → different key; each component
  alone failing does not yield the session key.
- **Handshake (vendored litep2p):**
  - two ML-DSA peers connect and exchange data;
  - Ed25519 peer → rejected;
  - **simulated quantum attacker**: given the victim's static X25519
    secret and a recorded identity frame, the replay must fail;
  - message sizes asserted against §5.
- **Node:** `--node-key` derives a stable `Qm…` PeerId; new tool
  `qv-node p2p-peer-id --node-key <hex>` prints it (for bootnodes).
- **Live (user):** `--chain local` Alice + Bob, peer count 1, blocks and
  finality as in step 3; `docs/DEV-CHAIN.md` bootnode updated to the new
  PeerId.

## 10. Plan

1. ~~Spike~~ — done, §12.
2. ~~`crates/pq-p2p`~~ — done (`qv-pq-p2p` 0.1.0, 17 tests).
3. ~~Vendor snow and litep2p~~ — done.
4. ~~Vendor sc-network, node key, CLI tool, docs, `check-vendor.sh`~~ — done.
5. Live test by the user (two-validator `local` chain, `docs/DEV-CHAIN.md`).

## 11. Out of scope / later

- Authority discovery (not used by this solochain).
- Encrypting/obfuscating PeerIds or traffic analysis resistance.
- The 4-node Docker testnet (next M2 item, after this step).

## 12. Spike results (11 Dec 2026)

Throwaway crate outside the repo: vendored snow 0.9.7 with the §8 patch,
`hfs` feature, a `QvKem768h` implementing `snow::types::Kem`, served by a
`CryptoResolver` chained (`FallbackResolver`) in front of snow's default
resolver. Results:

- `Noise_XXhfs_25519+QvKem768h_ChaChaPoly_SHA256` parses and completes
  between initiator and responder; both sides get the same `h_final`.
- The composite KEM round-trips; flipping one bit in either the ML-KEM or
  the HQC part of the ciphertext yields a different key. This shows both
  components feed the session key.
- Identity frames verify. A frame replayed with another session's
  `h_final`, or reflected with the other role label, is rejected.
- Sizes and timings as in §5.
- Found: the KEM buffer limits in snow (§8) and the payload-signing issue
  that moved the identity to the first transport frame (§4.2).

The spike code becomes the starting point of `crates/pq-p2p` (step 2 of §10).

## 13. Implementation notes (12 Dec 2026)

- **Flow in `litep2p::crypto::noise::handshake`:** msg 1 (`e, e1`, 5730 B),
  msg 2 (`e, ee, ekem1, s, es`, 10178 B), msg 3 (`s, se`); `h_final` is read before
  switching to transport mode; each side writes its identity frame as the first
  transport frame (same `u16` length framing as `NoiseSocket`), reads the peer's,
  and only a verified frame yields the `PeerId`. The upper layers (multistream,
  yamux) start after that, unchanged.
- **Local identity type:** `litep2p::crypto::mldsa::Keypair` replaces
  `ed25519::Keypair` in `ConfigBuilder::with_keypair`, the transport manager, TCP,
  WebSocket and identify. The `ed25519` module stays (sc-network-types uses it for
  conversions), but no connection can be authenticated with it.
- **Node key file name:** kept as `secret_ed25519` (deviation from §4.3, which
  proposed `secret_mldsa87`): renaming means patching `sc-cli` as well. The file is
  32 random bytes either way; on a fresh chain nothing is reinterpreted.
- **Dialing a wrong PeerId:** rejected with `PeerIdMismatch` when the address is
  known (`add_known_address` + `dial`). Upstream litep2p hits a `debug_assert!` in
  the transport manager for a mismatched `dial_address` (release builds reject the
  connection with `InvalidState`); unrelated to this patch.
- **Tests that cannot run:** litep2p is not a workspace member, so cargo does not
  run its in-crate tests; `crates/p2p-tests` covers the handshake through the public
  API: TCP and WebSocket connections with ML-DSA PeerIds and ping traffic, a
  classical `Noise_XX` peer closed without an answer, a bit flipped in message 2
  failing the dial, a wrong PeerId failing with `PeerIdMismatch`.
