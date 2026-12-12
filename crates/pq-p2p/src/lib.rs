//! Post-quantum P2P primitives for Quantum Vault nodes.
//!
//! Design: `docs/design/M2-pq-p2p.md`. This crate is transport-agnostic:
//! it holds the cryptography, and the vendored snow/litep2p code (next step)
//! only adapts it.
//!
//! - [`kem`]: the composite KEM `QvKem768h` = ML-KEM-768 + HQC-3, used as the
//!   single KEM of the Noise `XXhfs` handshake (X25519 stays in Noise's DH).
//! - [`identity`]: ML-DSA-87 node identities, `PeerId`s, and the identity
//!   frame each side sends first after the handshake, signed over the final
//!   handshake hash.

#![forbid(unsafe_code)]

#[cfg(feature = "hqc")]
pub mod kem;

pub mod identity;

use core::fmt;

/// Wire version of the Quantum Vault P2P handshake, placed in the Noise
/// prologue. Bump it whenever a parameter or encoding changes (e.g. when
/// FIPS 207 is final): nodes with different versions then refuse each other
/// instead of failing obscurely.
pub const PROTOCOL_VERSION: &[u8] = b"qv-p2p/1";

/// Noise protocol name. Hashed into the initial handshake hash, so the suite
/// is domain-separated from libp2p's `Noise_XX_25519_ChaChaPoly_SHA256`.
pub const NOISE_PARAMS: &str = "Noise_XXhfs_25519+QvKem768h_ChaChaPoly_SHA256";

/// Length of the Noise handshake hash with SHA-256.
pub const HANDSHAKE_HASH_LEN: usize = 32;

/// Errors of this crate. They carry no secret data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A public key, ciphertext or frame has the wrong length.
    InvalidLength { expected: usize, got: usize },
    /// The ML-KEM-768 encapsulation key failed the FIPS 203 input check.
    InvalidMlKemKey,
    /// The HQC public key or ciphertext could not be parsed.
    InvalidHqc,
    /// The identity frame has an unknown version byte.
    UnsupportedVersion(u8),
    /// The peer's identity key is not ML-DSA-87 (e.g. a classical Ed25519 key).
    UnsupportedKeyType(u8),
    /// The identity frame is malformed.
    MalformedFrame,
    /// The identity signature does not verify for this session and role.
    BadSignature,
    /// The operating system's random number generator failed.
    Randomness,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidLength { expected, got } => {
                write!(f, "invalid length: expected {expected} bytes, got {got}")
            }
            Error::InvalidMlKemKey => f.write_str("invalid ML-KEM-768 encapsulation key"),
            Error::InvalidHqc => f.write_str("invalid HQC key or ciphertext"),
            Error::UnsupportedVersion(v) => write!(f, "unsupported identity frame version {v}"),
            Error::UnsupportedKeyType(t) => {
                write!(
                    f,
                    "unsupported peer identity key type {t} (only ML-DSA-87 is accepted)"
                )
            }
            Error::MalformedFrame => f.write_str("malformed identity frame"),
            Error::BadSignature => f.write_str("identity signature does not verify"),
            Error::Randomness => f.write_str("system randomness unavailable"),
        }
    }
}

impl std::error::Error for Error {}

pub(crate) fn random<const N: usize>() -> Result<zeroize::Zeroizing<[u8; N]>, Error> {
    let mut buf = zeroize::Zeroizing::new([0u8; N]);
    getrandom::fill(buf.as_mut()).map_err(|_| Error::Randomness)?;
    Ok(buf)
}

pub(crate) fn check_len(got: usize, expected: usize) -> Result<(), Error> {
    if got == expected {
        Ok(())
    } else {
        Err(Error::InvalidLength { expected, got })
    }
}
