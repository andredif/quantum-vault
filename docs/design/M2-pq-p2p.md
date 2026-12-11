# M2 step 4 — Post-quantum P2P transport and node identity

Status: **proposal** (awaiting approval before any code)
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
-> e, e1                       e1 = ML-KEM-768 ek || HQC pk   (fresh per connection)
<- e, ee, ekem1, s, es, payload_R
                               ekem1 = ML-KEM ct || HQC ct
-> s, se, payload_I
```

**Composite KEM `QvKem768h`** (implements `snow::types::Kem`):

```
ss = SHAKE256-KDF(label = "qv/p2p/kem-combiner/v1",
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

So the signed message becomes the Noise handshake hash at the point the
payload is written, which commits to both ephemerals, the KEM public key
and ciphertext, and the static keys:

```
identity_sig = ML-DSA-87.Sign(sk_id, msg = h, ctx = P2P_IDENTITY)
```

`P2P_IDENTITY` is the FIPS 204 context string already defined in
`qv-pq-crypto::context`. Signatures are hedged (randomised): unlike
GRANDPA there is nothing to re-sign, and hedging is the FIPS default.

A replayed payload never verifies, because `h` differs on every connection.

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

## 5. Sizes and cost

Sizes in bytes. HQC sizes are from the round-4 submission and must be
re-checked against the FIPS 207 draft.

| Message | Content | HQC-1 | HQC-3 |
|---|---|---|---|
| 1 (I→R) | e 32, ek 1184, HQC pk | ~3.5 K | ~5.7 K |
| 2 (R→I) | e 32, ct 1088, HQC ct, s 48, payload ~7.3 K | ~12.9 K | ~17.5 K |
| 3 (I→R) | s 48, payload ~7.3 K | ~7.4 K | ~7.4 K |
| **Total** | once per connection | **~24 K** | **~31 K** |

Payload = protobuf(pk 2592) + signature 4627 + Noise tags. Every message is
well below `MAX_NOISE_MSG_LEN` (65536). CPU: one ML-KEM, one HQC and two
ML-DSA-87 operations per side, all sub-millisecond to a few ms; negligible
next to block import. After the handshake the transport (ChaChaPoly) is
unchanged.

## 6. Open decision: HQC-1 or HQC-3

- **HQC-3** matches ML-KEM-768 (NIST category 3). +~7 KB per connection.
- **HQC-1** is enough against quantum attackers (category 1 ≈ AES-128)
  and is smaller.

Recommendation: **HQC-3**. It is consistent with the rest of the chain
(ML-KEM-768, ML-DSA-87); the handshake happens once per connection, so the
size difference does not matter.

## 7. Implementation libraries (to confirm in the spike)

| Primitive | Candidate | Note |
|---|---|---|
| ML-KEM-768 | RustCrypto `ml-kem` | same family as `ml-dsa` already used; pure Rust |
| HQC | `pqcrypto-hqc` (PQClean, C) or liboqs (`oqs`) | no mature pure-Rust HQC; must track FIPS 207 draft parameters; constant-time decoding to be checked |
| ML-DSA-87 | `qv-pq-crypto` | already in place |
| X25519 | `x25519-dalek` (already used by litep2p) | unchanged |

HQC goes behind a cargo feature **and** a protocol version byte in the
Noise prologue: if FIPS 207 final changes the parameters, the wire version
bumps and old/new nodes refuse each other cleanly.

## 8. Vendoring

Same mechanism as step 3 (`[patch.crates-io]` + `scripts/check-vendor.sh`,
generalised to a list of crates):

| Crate | Change | Estimated size |
|---|---|---|
| snow 0.9.7 | add `KemChoice::QvKem768h`, name string | ~20 lines |
| litep2p 0.17.0 | ML-DSA key type, PeerId, payload signing over `h`, `XXhfs` parameters, KEM resolver, Ed25519 rejection, WebRTC off | ~300–500 lines |
| sc-network 0.62.0 | `NodeKeyConfig`, key file name, litep2p keypair conversion, `signature.rs` | ~50–100 lines |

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
    secret and a recorded payload, the replay must fail;
  - message sizes asserted against §5.
- **Node:** `--node-key` derives a stable `Qm…` PeerId; new tool
  `qv-node p2p-peer-id --node-key <hex>` prints it (for bootnodes).
- **Live (user):** `--chain local` Alice + Bob, peer count 1, blocks and
  finality as in step 3; `docs/DEV-CHAIN.md` bootnode updated to the new
  PeerId.

## 10. Plan

1. Spike: HQC library choice and FIPS 207 draft parameters; confirm
   `snow` HFS works with a custom `Kem`.
2. `crates/pq-p2p`: composite KEM + combiner + ML-DSA identity helpers + tests.
3. Vendor snow and litep2p, apply patches, handshake tests.
4. Vendor sc-network, node key, CLI tool, docs, `check-vendor.sh` for
   all three crates.
5. Live test by the user.

## 11. Out of scope / later

- Authority discovery (not used by this solochain).
- Encrypting/obfuscating PeerIds or traffic analysis resistance.
- The 4-node Docker testnet (next M2 item, after this step).
