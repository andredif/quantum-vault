//! ML-DSA-87 node identities and the post-handshake identity frame.
//!
//! **Identity key.** A node's network identity is an ML-DSA-87 key derived
//! from a 32-byte seed ξ (FIPS 204 `KeyGen_internal`), the same size as the
//! Ed25519 `--node-key` it replaces.
//!
//! **PeerId.** `sha256-multihash(protobuf(PublicKey{ type: MlDsa87, data: pk }))`.
//! The encoded key is longer than 42 bytes, so libp2p's rule already picks
//! SHA-256 (no identity multihash); base58 PeerIds start with `Qm`.
//!
//! **Identity frame.** After the Noise `XXhfs` handshake each side sends,
//! as its first transport frame:
//!
//! ```text
//! frame = version (0x01) ‖ protobuf(PublicKey) ‖ ML-DSA-87 signature
//! signature = Sign(sk, role ‖ h_final, ctx = P2P_IDENTITY)        (hedged)
//! role ∈ { "initiator", "responder" }
//! ```
//!
//! `h_final` (the Noise handshake hash at the end of the handshake) commits
//! to both ephemerals, the KEM public key and ciphertext and both static
//! keys, so a frame is valid for exactly one session and one direction.
//! Signing the static X25519 key alone (libp2p's scheme) is not enough
//! against a quantum attacker, who can recover that key's secret and replay
//! an old signed payload (design §4.2).

use crate::{Error, HANDSHAKE_HASH_LEN, check_len, random};
use qv_pq_crypto::{Keypair, PublicKey, SigAlgorithm, Signature, context::P2P_IDENTITY};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Version byte of the identity frame.
pub const FRAME_VERSION: u8 = 0x01;
/// libp2p `KeyType` value for ML-DSA-87 (private value, see design §4.3).
pub const KEY_TYPE_MLDSA87: u8 = 0x51;
/// libp2p `KeyType` value for Ed25519, named only to reject it explicitly.
pub const KEY_TYPE_ED25519: u8 = 0x01;
/// Raw ML-DSA-87 public key length.
pub const PUBLIC_KEY_LEN: usize = 2592;
/// Raw ML-DSA-87 signature length.
pub const SIGNATURE_LEN: usize = 4627;
/// Seed length of an identity key.
pub const SEED_LEN: usize = 32;
/// Prefix of messages signed with [`IdentityKeypair::sign_message`].
const MESSAGE_LABEL: &[u8] = b"message:";

/// `protobuf(PublicKey{ Type = 0x51, Data = 2592 bytes })`:
/// field 1 varint (0x08 0x51), field 2 bytes (0x12, varint 2592 = 0xA0 0x14).
const PROTO_HEADER: [u8; 5] = [0x08, KEY_TYPE_MLDSA87, 0x12, 0xA0, 0x14];
/// Length of the protobuf-encoded public key.
pub const ENCODED_PUBLIC_KEY_LEN: usize = PROTO_HEADER.len() + PUBLIC_KEY_LEN;
/// Length of a complete identity frame.
pub const FRAME_LEN: usize = 1 + ENCODED_PUBLIC_KEY_LEN + SIGNATURE_LEN;
/// Length of a PeerId multihash (`0x12 0x20` ‖ SHA-256).
pub const PEER_ID_LEN: usize = 34;

/// Which side of the handshake a frame comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The dialing side (Noise initiator).
    Initiator,
    /// The listening side (Noise responder).
    Responder,
}

impl Role {
    fn label(self) -> &'static [u8] {
        match self {
            Role::Initiator => b"initiator",
            Role::Responder => b"responder",
        }
    }
}

/// A peer's identity as authenticated by [`verify_frame`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    /// Raw ML-DSA-87 public key.
    pub public_key: Vec<u8>,
    /// PeerId multihash bytes.
    pub peer_id: [u8; PEER_ID_LEN],
}

/// The local node's ML-DSA-87 identity key.
pub struct IdentityKeypair {
    keypair: Keypair,
    seed: Zeroizing<[u8; SEED_LEN]>,
}

impl IdentityKeypair {
    /// Fresh identity from the operating system's RNG.
    pub fn generate() -> Result<Self, Error> {
        Ok(Self::from_seed(&*random::<SEED_LEN>()?))
    }

    /// Identity from a 32-byte seed (the contents of `--node-key` / the node key file).
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        Self {
            keypair: Keypair::from_seed(SigAlgorithm::MlDsa87, seed),
            seed: Zeroizing::new(*seed),
        }
    }

    /// The seed, for persisting the key.
    pub fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }

    /// Raw ML-DSA-87 public key.
    pub fn public_key(&self) -> &[u8] {
        self.keypair.public().raw()
    }

    /// This node's PeerId multihash.
    pub fn peer_id(&self) -> [u8; PEER_ID_LEN] {
        peer_id(self.public_key()).expect("own key has the right length")
    }

    /// Sign an arbitrary message with the identity key (e.g. records the
    /// network layer publishes). Domain-separated from identity frames by the
    /// `"message:"` prefix, which no frame's role label starts with.
    pub fn sign_message(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let rnd = random::<32>()?;
        let sig = self
            .keypair
            .sign_hedged(&[MESSAGE_LABEL, message].concat(), P2P_IDENTITY, &rnd)
            .map_err(|_| Error::BadSignature)?;
        Ok(sig.raw().to_vec())
    }

    /// Build the identity frame for this session.
    pub fn frame(&self, role: Role, handshake_hash: &[u8]) -> Result<Vec<u8>, Error> {
        self.frame_with(role, handshake_hash, &*random::<32>()?)
    }

    /// Deterministic variant of [`Self::frame`] (tests). `rnd` is the hedging
    /// randomness of ML-DSA; never reuse it in production.
    pub fn frame_with(
        &self,
        role: Role,
        handshake_hash: &[u8],
        rnd: &[u8; 32],
    ) -> Result<Vec<u8>, Error> {
        check_len(handshake_hash.len(), HANDSHAKE_HASH_LEN)?;
        let sig = self
            .keypair
            .sign_hedged(&signed_message(role, handshake_hash), P2P_IDENTITY, rnd)
            .map_err(|_| Error::BadSignature)?;
        let mut frame = Vec::with_capacity(FRAME_LEN);
        frame.push(FRAME_VERSION);
        frame.extend_from_slice(&encode_public_key(self.public_key())?);
        frame.extend_from_slice(sig.raw());
        debug_assert_eq!(frame.len(), FRAME_LEN);
        Ok(frame)
    }
}

/// Verify a peer's identity frame for this session. `role` is the role of
/// the **sender** (an initiator checks the responder's frame with
/// `Role::Responder`).
pub fn verify_frame(
    frame: &[u8],
    role: Role,
    handshake_hash: &[u8],
) -> Result<PeerIdentity, Error> {
    check_len(handshake_hash.len(), HANDSHAKE_HASH_LEN)?;
    let (&version, rest) = frame.split_first().ok_or(Error::MalformedFrame)?;
    if version != FRAME_VERSION {
        return Err(Error::UnsupportedVersion(version));
    }
    // Check the key type before the length, so a classical peer gets a clear error.
    if rest.len() >= 2 && rest[0] == 0x08 && rest[1] != KEY_TYPE_MLDSA87 {
        return Err(Error::UnsupportedKeyType(rest[1]));
    }
    check_len(frame.len(), FRAME_LEN)?;
    let (encoded_pk, sig) = rest.split_at(ENCODED_PUBLIC_KEY_LEN);
    let raw_pk = decode_public_key(encoded_pk)?;

    let pk =
        PublicKey::from_raw(SigAlgorithm::MlDsa87, raw_pk).map_err(|_| Error::MalformedFrame)?;
    let sig = Signature::from_raw(SigAlgorithm::MlDsa87, sig).map_err(|_| Error::MalformedFrame)?;
    pk.verify(&signed_message(role, handshake_hash), P2P_IDENTITY, &sig)
        .map_err(|_| Error::BadSignature)?;

    Ok(PeerIdentity {
        public_key: raw_pk.to_vec(),
        peer_id: peer_id(raw_pk)?,
    })
}

/// Verify a signature made with [`IdentityKeypair::sign_message`].
pub fn verify_message(raw_pk: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (
        PublicKey::from_raw(SigAlgorithm::MlDsa87, raw_pk),
        Signature::from_raw(SigAlgorithm::MlDsa87, signature),
    ) else {
        return false;
    };
    pk.verify(&[MESSAGE_LABEL, message].concat(), P2P_IDENTITY, &sig)
        .is_ok()
}

/// `protobuf(PublicKey{ MlDsa87, pk })`, the input of the PeerId hash.
pub fn encode_public_key(raw_pk: &[u8]) -> Result<Vec<u8>, Error> {
    check_len(raw_pk.len(), PUBLIC_KEY_LEN)?;
    let mut out = Vec::with_capacity(ENCODED_PUBLIC_KEY_LEN);
    out.extend_from_slice(&PROTO_HEADER);
    out.extend_from_slice(raw_pk);
    Ok(out)
}

/// Inverse of [`encode_public_key`]. Strict: only the canonical encoding is accepted.
pub fn decode_public_key(encoded: &[u8]) -> Result<&[u8], Error> {
    if encoded.len() >= 2 && encoded[0] == 0x08 && encoded[1] != KEY_TYPE_MLDSA87 {
        return Err(Error::UnsupportedKeyType(encoded[1]));
    }
    check_len(encoded.len(), ENCODED_PUBLIC_KEY_LEN)?;
    if encoded[..PROTO_HEADER.len()] != PROTO_HEADER {
        return Err(Error::MalformedFrame);
    }
    Ok(&encoded[PROTO_HEADER.len()..])
}

/// PeerId multihash of a raw ML-DSA-87 public key: `0x12 0x20 ‖ SHA-256(protobuf(pk))`.
pub fn peer_id(raw_pk: &[u8]) -> Result<[u8; PEER_ID_LEN], Error> {
    let digest = Sha256::digest(encode_public_key(raw_pk)?);
    let mut out = [0u8; PEER_ID_LEN];
    out[0] = 0x12;
    out[1] = 0x20;
    out[2..].copy_from_slice(&digest);
    Ok(out)
}

fn signed_message(role: Role, handshake_hash: &[u8]) -> Vec<u8> {
    [role.label(), handshake_hash].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    const H1: [u8; 32] = [0x11; 32];
    const H2: [u8; 32] = [0x22; 32];

    fn node(n: u8) -> IdentityKeypair {
        IdentityKeypair::from_seed(&[n; 32])
    }

    #[test]
    fn frame_verifies_for_its_session_and_role() {
        let r = node(1);
        let frame = r.frame(Role::Responder, &H1).unwrap();
        assert_eq!(frame.len(), FRAME_LEN);
        assert_eq!(FRAME_LEN, 7225);
        let id = verify_frame(&frame, Role::Responder, &H1).unwrap();
        assert_eq!(id.public_key, r.public_key());
        assert_eq!(id.peer_id, r.peer_id());
    }

    #[test]
    fn replay_into_another_session_is_rejected() {
        // The quantum attacker of design §4.2: it can recover static X25519
        // secrets, but the frame is bound to h_final of the original session.
        let frame = node(1).frame(Role::Responder, &H1).unwrap();
        assert_eq!(
            verify_frame(&frame, Role::Responder, &H2),
            Err(Error::BadSignature)
        );
    }

    #[test]
    fn reflection_is_rejected() {
        let frame = node(1).frame(Role::Initiator, &H1).unwrap();
        assert_eq!(
            verify_frame(&frame, Role::Responder, &H1),
            Err(Error::BadSignature)
        );
    }

    #[test]
    fn tampering_is_rejected() {
        let frame = node(1).frame(Role::Initiator, &H1).unwrap();
        let mut bad_sig = frame.clone();
        bad_sig[FRAME_LEN - 100] ^= 1;
        assert!(verify_frame(&bad_sig, Role::Initiator, &H1).is_err());
        // Swapping in another node's key: signature no longer matches.
        let mut swapped = frame.clone();
        let other = encode_public_key(node(2).public_key()).unwrap();
        swapped[1..1 + ENCODED_PUBLIC_KEY_LEN].copy_from_slice(&other);
        assert_eq!(
            verify_frame(&swapped, Role::Initiator, &H1),
            Err(Error::BadSignature)
        );
    }

    #[test]
    fn classical_identities_and_bad_frames_are_rejected() {
        let mut ed25519 = vec![FRAME_VERSION, 0x08, KEY_TYPE_ED25519, 0x12, 0x20];
        ed25519.extend_from_slice(&[0u8; 32 + 64]);
        assert_eq!(
            verify_frame(&ed25519, Role::Initiator, &H1),
            Err(Error::UnsupportedKeyType(1))
        );

        let mut frame = node(1).frame(Role::Initiator, &H1).unwrap();
        assert!(matches!(
            verify_frame(&frame[..FRAME_LEN - 1], Role::Initiator, &H1),
            Err(Error::InvalidLength { .. })
        ));
        assert_eq!(
            verify_frame(&[], Role::Initiator, &H1),
            Err(Error::MalformedFrame)
        );
        assert!(matches!(
            verify_frame(&frame, Role::Initiator, &[0; 31]),
            Err(Error::InvalidLength { .. })
        ));
        frame[0] = 0x02;
        assert_eq!(
            verify_frame(&frame, Role::Initiator, &H1),
            Err(Error::UnsupportedVersion(2))
        );
        frame[0] = FRAME_VERSION;
        frame[4] = 0x15; // non-canonical length varint
        assert_eq!(
            verify_frame(&frame, Role::Initiator, &H1),
            Err(Error::MalformedFrame)
        );
    }

    #[test]
    fn signatures_are_hedged() {
        let n = node(1);
        assert_ne!(
            n.frame(Role::Initiator, &H1).unwrap(),
            n.frame(Role::Initiator, &H1).unwrap()
        );
        assert_eq!(
            n.frame_with(Role::Initiator, &H1, &[9; 32]).unwrap(),
            n.frame_with(Role::Initiator, &H1, &[9; 32]).unwrap()
        );
    }

    #[test]
    fn peer_ids_are_stable_sha256_multihashes() {
        let a = node(1);
        assert_eq!(a.peer_id(), IdentityKeypair::from_seed(a.seed()).peer_id());
        assert_ne!(a.peer_id(), node(2).peer_id());
        assert_eq!(&a.peer_id()[..2], &[0x12, 0x20]);
        let b58 = bs58::encode(a.peer_id()).into_string();
        assert!(b58.starts_with("Qm"), "{b58}");
        println!("PeerId for seed 0x01..01: {b58}");
        assert_ne!(IdentityKeypair::generate().unwrap().peer_id(), a.peer_id());
    }

    #[test]
    fn message_signatures_are_separated_from_frames() {
        let n = node(1);
        let sig = n.sign_message(b"record").unwrap();
        assert!(verify_message(n.public_key(), b"record", &sig));
        assert!(!verify_message(n.public_key(), b"other", &sig));
        assert!(!verify_message(node(2).public_key(), b"record", &sig));
        // A message signature over `role ‖ h` is not a valid identity frame signature.
        let msg = [&b"initiator"[..], &H1].concat();
        let sig = n.sign_message(&msg).unwrap();
        let mut frame = n.frame(Role::Initiator, &H1).unwrap();
        frame[1 + ENCODED_PUBLIC_KEY_LEN..].copy_from_slice(&sig);
        assert_eq!(
            verify_frame(&frame, Role::Initiator, &H1),
            Err(Error::BadSignature)
        );
    }

    #[test]
    fn protobuf_encoding_matches_libp2p_layout() {
        let enc = encode_public_key(node(1).public_key()).unwrap();
        // field 1 (KeyType), varint
        assert_eq!(&enc[..2], &[0x08, 0x51]);
        // field 2 (Data), length-delimited, varint(2592)
        assert_eq!(enc[2], 0x12);
        assert_eq!(((enc[3] & 0x7f) as usize) | ((enc[4] as usize) << 7), 2592);
        assert_eq!(decode_public_key(&enc).unwrap(), node(1).public_key());
    }
}
