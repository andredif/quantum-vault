// QUANTUM VAULT PATCH: this file is new (not in upstream litep2p).
//
// Permission is hereby granted, free of charge, to any person obtaining a
// copy of this software and associated documentation files (the "Software"),
// to deal in the Software without restriction (MIT, as the rest of litep2p).

//! ML-DSA-87 node identity: the local identity key of a Quantum Vault node.
//!
//! It replaces Ed25519 as the key that defines the local `PeerId` and
//! authenticates the node in the Noise handshake. The cryptography lives in
//! `qv-pq-p2p`; this module adapts it to litep2p's types.

use crate::{error::ParseError, PeerId};

use qv_pq_p2p::identity::{self as qv, IdentityKeypair};
use zeroize::Zeroizing;

use std::{fmt, sync::Arc};

pub use qv::Role as IdentityRole;

/// Length of the secret seed (same as an Ed25519 secret key).
pub const SECRET_KEY_LEN: usize = qv::SEED_LEN;

/// An ML-DSA-87 identity keypair. Cheap to clone (shared).
#[derive(Clone)]
pub struct Keypair(Arc<IdentityKeypair>);

impl Keypair {
    /// Generate a new random keypair.
    pub fn generate() -> Keypair {
        Keypair(Arc::new(
            IdentityKeypair::generate().expect("operating system RNG is available"),
        ))
    }

    /// Get the public key of this keypair.
    pub fn public(&self) -> PublicKey {
        PublicKey(self.0.public_key().to_vec())
    }

    /// Get the secret seed of this keypair.
    pub fn secret(&self) -> SecretKey {
        SecretKey(Zeroizing::new(*self.0.seed()))
    }

    /// Sign a message (hedged ML-DSA-87, domain-separated from identity frames).
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.0.sign_message(msg).expect("operating system RNG is available")
    }

    /// Identity frame for the handshake that ended with `handshake_hash`.
    pub(crate) fn identity_frame(
        &self,
        role: IdentityRole,
        handshake_hash: &[u8],
    ) -> Result<Vec<u8>, qv_pq_p2p::Error> {
        self.0.frame(role, handshake_hash)
    }
}

impl fmt::Debug for Keypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("mldsa::Keypair").field("public", &self.public()).finish()
    }
}

impl From<SecretKey> for Keypair {
    fn from(sk: SecretKey) -> Keypair {
        Keypair(Arc::new(IdentityKeypair::from_seed(&sk.0)))
    }
}

/// The secret seed of an ML-DSA-87 identity (FIPS 204 `ξ`).
#[derive(Clone)]
pub struct SecretKey(Zeroizing<[u8; SECRET_KEY_LEN]>);

impl SecretKey {
    /// Generate a new random seed.
    pub fn generate() -> SecretKey {
        Keypair::generate().secret()
    }

    /// Create a secret key from 32 seed bytes. The input is zeroized.
    pub fn try_from_bytes(mut sk_bytes: impl AsMut<[u8]>) -> crate::Result<SecretKey> {
        let sk_bytes = sk_bytes.as_mut();
        let seed = <[u8; SECRET_KEY_LEN]>::try_from(&*sk_bytes)
            .map_err(|_| crate::Error::from(ParseError::InvalidData));
        zeroize::Zeroize::zeroize(sk_bytes);
        Ok(SecretKey(Zeroizing::new(seed?)))
    }

    /// The seed bytes.
    pub fn to_bytes(&self) -> [u8; SECRET_KEY_LEN] {
        *self.0
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("mldsa::SecretKey")
    }
}

/// An ML-DSA-87 public key (2592 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey(Vec<u8>);

impl PublicKey {
    /// Parse a raw public key.
    pub fn try_from_bytes(k: &[u8]) -> Result<PublicKey, ParseError> {
        if k.len() != qv::PUBLIC_KEY_LEN {
            return Err(ParseError::InvalidPublicKey);
        }
        Ok(PublicKey(k.to_vec()))
    }

    /// Raw public key bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.clone()
    }

    /// Verify a signature made with [`Keypair::sign`].
    #[must_use]
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        qv::verify_message(&self.0, msg, sig)
    }

    /// The `PeerId` of this key (SHA-256 multihash).
    pub fn to_peer_id(&self) -> PeerId {
        crate::crypto::PublicKey::MlDsa87(self.clone()).into()
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "mldsa::PublicKey({})", self.to_peer_id())
    }
}
