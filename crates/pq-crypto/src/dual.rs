//! Dual signatures: ML-DSA **and** SLH-DSA.
//!
//! A dual signature is valid only if **both** components verify, so forging it
//! requires breaking structured lattices (ML-DSA) *and* SHAKE256 (SLH-DSA). It is
//! used where a signature must stay trustworthy for decades: source-chain
//! checkpoints and classical-to-PQ key bindings.
//!
//! Both components sign the same bound message:
//!
//! ```text
//! M* = KDF("quantum-vault/v1/kdf/dual-binding", lattice_pk ‖ hash_pk) ‖ M
//! ```
//!
//! Binding both public keys into `M*` means a component cannot be stripped
//! and passed off as a plain single signature over `M` (the signed bytes
//! differ). It also cannot be recombined with a component made for a
//! different key pair.

use alloc::vec::Vec;

use crate::{
    algorithm::SigAlgorithm,
    derive::SecretRoot,
    error::Error,
    kdf::kdf32,
    keys::{Keypair, PublicKey, Signature},
};

const DUAL_BINDING: &[u8] = b"quantum-vault/v1/kdf/dual-binding";

/// The hash-based algorithm used for the second half of dual keys.
pub const HASH_BASED_ALGORITHM: SigAlgorithm = SigAlgorithm::SlhDsaShake128s;

/// Public half of a dual key.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DualPublicKey {
    lattice: PublicKey,
    hash_based: PublicKey,
}

impl DualPublicKey {
    /// Combine a lattice key and a hash-based key.
    pub fn new(lattice: PublicKey, hash_based: PublicKey) -> Result<Self, Error> {
        if !lattice.algorithm().is_lattice() {
            return Err(Error::AlgorithmNotAllowed(lattice.algorithm()));
        }
        if !hash_based.algorithm().is_hash_based() {
            return Err(Error::AlgorithmNotAllowed(hash_based.algorithm()));
        }
        Ok(Self {
            lattice,
            hash_based,
        })
    }

    /// The ML-DSA half.
    pub fn lattice(&self) -> &PublicKey {
        &self.lattice
    }

    /// The SLH-DSA half.
    pub fn hash_based(&self) -> &PublicKey {
        &self.hash_based
    }

    /// 32-byte fingerprint that binds the two halves.
    pub fn fingerprint(&self) -> [u8; 32] {
        let l = self.lattice.to_bytes();
        let h = self.hash_based.to_bytes();
        *kdf32(DUAL_BINDING, &[&l, &h])
    }

    /// Wire encoding: `lattice.to_bytes() ‖ hash_based.to_bytes()`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.lattice.to_bytes();
        out.extend_from_slice(&self.hash_based.to_bytes());
        out
    }

    /// Decode the wire encoding.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let (first, rest) = split_tagged(bytes, SigAlgorithm::public_key_len)?;
        let lattice = PublicKey::from_bytes(first)?;
        let hash_based = PublicKey::from_bytes(rest)?;
        Self::new(lattice, hash_based)
    }

    /// The message both halves sign: `fingerprint ‖ message`. Lets a verifier
    /// check each half separately (e.g. through a host function).
    pub fn bound_message(&self, message: &[u8]) -> Vec<u8> {
        bind(&self.fingerprint(), message)
    }

    /// Verify a dual signature. Both halves must be valid.
    pub fn verify(
        &self,
        message: &[u8],
        ctx: &[u8],
        signature: &DualSignature,
    ) -> Result<(), Error> {
        let bound = bind(&self.fingerprint(), message);
        // Cheaper ML-DSA check first; both must pass either way.
        self.lattice.verify(&bound, ctx, &signature.lattice)?;
        self.hash_based.verify(&bound, ctx, &signature.hash_based)
    }
}

/// A dual signature (ML-DSA component + SLH-DSA component).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DualSignature {
    lattice: Signature,
    hash_based: Signature,
}

impl DualSignature {
    /// The ML-DSA component.
    pub fn lattice(&self) -> &Signature {
        &self.lattice
    }

    /// The SLH-DSA component.
    pub fn hash_based(&self) -> &Signature {
        &self.hash_based
    }

    /// Wire encoding: `lattice.to_bytes() ‖ hash_based.to_bytes()`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.lattice.to_bytes();
        out.extend_from_slice(&self.hash_based.to_bytes());
        out
    }

    /// Decode the wire encoding. Checks that the two halves belong to the right families.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let (first, rest) = split_tagged(bytes, SigAlgorithm::signature_len)?;
        let lattice = Signature::from_bytes(first)?;
        let hash_based = Signature::from_bytes(rest)?;
        if !lattice.algorithm().is_lattice() {
            return Err(Error::AlgorithmNotAllowed(lattice.algorithm()));
        }
        if !hash_based.algorithm().is_hash_based() {
            return Err(Error::AlgorithmNotAllowed(hash_based.algorithm()));
        }
        Ok(Self {
            lattice,
            hash_based,
        })
    }
}

/// A dual keypair.
#[derive(Debug)]
pub struct DualKeypair {
    lattice: Keypair,
    hash_based: Keypair,
    public: DualPublicKey,
}

impl DualKeypair {
    /// Derive both halves from the same derivation node. `lattice_algorithm`
    /// must be an ML-DSA variant; the hash-based half is [`HASH_BASED_ALGORITHM`].
    pub fn from_root(root: &SecretRoot, lattice_algorithm: SigAlgorithm) -> Result<Self, Error> {
        if !lattice_algorithm.is_lattice() {
            return Err(Error::AlgorithmNotAllowed(lattice_algorithm));
        }
        let lattice = root.keypair(lattice_algorithm);
        let hash_based = root.keypair(HASH_BASED_ALGORITHM);
        let public = DualPublicKey::new(lattice.public().clone(), hash_based.public().clone())?;
        Ok(Self {
            lattice,
            hash_based,
            public,
        })
    }

    /// The public key.
    pub fn public(&self) -> &DualPublicKey {
        &self.public
    }

    /// Produce a dual signature (deterministic variant of both schemes).
    pub fn sign(&self, message: &[u8], ctx: &[u8]) -> Result<DualSignature, Error> {
        let bound = bind(&self.public.fingerprint(), message);
        Ok(DualSignature {
            lattice: self.lattice.sign(&bound, ctx)?,
            hash_based: self.hash_based.sign(&bound, ctx)?,
        })
    }
}

fn bind(fingerprint: &[u8; 32], message: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(32 + message.len());
    m.extend_from_slice(fingerprint);
    m.extend_from_slice(message);
    m
}

/// Split `id ‖ body ‖ rest`, where the body length is given by `len_of(id)`.
fn split_tagged(bytes: &[u8], len_of: fn(SigAlgorithm) -> usize) -> Result<(&[u8], &[u8]), Error> {
    let &id = bytes.first().ok_or(Error::Empty)?;
    let total = 1 + len_of(SigAlgorithm::from_id(id)?);
    if bytes.len() < total {
        return Err(Error::InvalidLength {
            expected: total,
            found: bytes.len(),
        });
    }
    Ok(bytes.split_at(total))
}
