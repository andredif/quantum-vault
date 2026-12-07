//! Error type.

use core::fmt;

use crate::algorithm::SigAlgorithm;

/// Errors returned by this crate.
///
/// Verification failures are deliberately not detailed beyond
/// [`Error::InvalidSignature`]: the caller only needs to know that the
/// signature must be rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The algorithm identifier byte is not known to this version.
    UnknownAlgorithm(u8),
    /// The key or signature belongs to a different algorithm than expected.
    AlgorithmMismatch {
        /// Algorithm that was expected.
        expected: SigAlgorithm,
        /// Algorithm that was found.
        found: SigAlgorithm,
    },
    /// A byte string has the wrong length for its algorithm.
    InvalidLength {
        /// Expected length in bytes.
        expected: usize,
        /// Length that was provided.
        found: usize,
    },
    /// Empty input where an encoded key or signature was expected.
    Empty,
    /// FIPS 204/205 context strings must be at most 255 bytes.
    ContextTooLong,
    /// The signature is malformed or does not verify.
    InvalidSignature,
    /// The signing backend failed (for ML-DSA, a rejection-sampling failure;
    /// this has negligible probability).
    SigningFailed,
    /// Invalid BIP-39 mnemonic phrase.
    InvalidMnemonic,
    /// Invalid derivation path. Only hard junctions (`//name`) are supported.
    InvalidPath,
    /// The algorithm is not allowed in this position (for example, a hash-based
    /// key used as the lattice half of a dual key).
    AlgorithmNotAllowed(SigAlgorithm),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::UnknownAlgorithm(id) => write!(f, "unknown signature algorithm id 0x{id:02x}"),
            Error::AlgorithmMismatch { expected, found } => {
                write!(f, "algorithm mismatch: expected {expected}, found {found}")
            }
            Error::InvalidLength { expected, found } => {
                write!(
                    f,
                    "invalid length: expected {expected} bytes, found {found}"
                )
            }
            Error::Empty => f.write_str("empty input"),
            Error::ContextTooLong => f.write_str("context string longer than 255 bytes"),
            Error::InvalidSignature => f.write_str("invalid signature"),
            Error::SigningFailed => f.write_str("signing failed"),
            Error::InvalidMnemonic => f.write_str("invalid BIP-39 mnemonic"),
            Error::InvalidPath => {
                f.write_str("invalid derivation path (only hard junctions `//name` are allowed)")
            }
            Error::AlgorithmNotAllowed(alg) => write!(f, "algorithm {alg} not allowed here"),
        }
    }
}

impl core::error::Error for Error {}
