//! Algorithm identifiers.
//!
//! The identifier is the first byte of every encoded public key and
//! signature. Assigned values are **permanent**: never reuse or renumber them.
//!
//! | id     | algorithm            | standard  | public key | signature |
//! |--------|----------------------|-----------|-----------:|----------:|
//! | `0x01` | ML-DSA-65            | FIPS 204  |      1 952 |     3 309 |
//! | `0x02` | ML-DSA-87            | FIPS 204  |      2 592 |     4 627 |
//! | `0x10` | SLH-DSA-SHAKE-128s   | FIPS 205  |         32 |     7 856 |
//!
//! Reserved ranges: `0x00` invalid; `0x01..=0x0f` lattice signatures (FN-DSA
//! will go here once FIPS 206 is final); `0x10..=0x1f` hash-based signatures;
//! `0x20..=0x2f` other assumption families; `0x80..=0xff` experimental, never
//! accepted on mainnet.

use core::fmt;

use crate::error::Error;

/// A signature algorithm supported by Quantum Vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum SigAlgorithm {
    /// ML-DSA-65 (FIPS 204, NIST security category 3). Default for accounts.
    MlDsa65 = 0x01,
    /// ML-DSA-87 (FIPS 204, NIST security category 5). Validators and long-lived keys.
    MlDsa87 = 0x02,
    /// SLH-DSA-SHAKE-128s (FIPS 205, category 1, small signatures). Security
    /// rests only on SHAKE256; used as the second half of dual signatures.
    SlhDsaShake128s = 0x10,
}

impl SigAlgorithm {
    /// Every algorithm known to this version, in identifier order.
    pub const ALL: [SigAlgorithm; 3] = [
        SigAlgorithm::MlDsa65,
        SigAlgorithm::MlDsa87,
        SigAlgorithm::SlhDsaShake128s,
    ];

    /// The one-byte wire identifier.
    pub const fn id(self) -> u8 {
        self as u8
    }

    /// Parse a wire identifier.
    pub const fn from_id(id: u8) -> Result<Self, Error> {
        match id {
            0x01 => Ok(SigAlgorithm::MlDsa65),
            0x02 => Ok(SigAlgorithm::MlDsa87),
            0x10 => Ok(SigAlgorithm::SlhDsaShake128s),
            other => Err(Error::UnknownAlgorithm(other)),
        }
    }

    /// Encoded public key length in bytes (without the identifier byte).
    pub const fn public_key_len(self) -> usize {
        match self {
            SigAlgorithm::MlDsa65 => 1952,
            SigAlgorithm::MlDsa87 => 2592,
            SigAlgorithm::SlhDsaShake128s => 32,
        }
    }

    /// Encoded signature length in bytes (without the identifier byte).
    pub const fn signature_len(self) -> usize {
        match self {
            SigAlgorithm::MlDsa65 => 3309,
            SigAlgorithm::MlDsa87 => 4627,
            SigAlgorithm::SlhDsaShake128s => 7856,
        }
    }

    /// `true` for algorithms whose security relies on structured lattices.
    pub const fn is_lattice(self) -> bool {
        matches!(self, SigAlgorithm::MlDsa65 | SigAlgorithm::MlDsa87)
    }

    /// `true` for algorithms whose security relies only on hash functions.
    pub const fn is_hash_based(self) -> bool {
        matches!(self, SigAlgorithm::SlhDsaShake128s)
    }

    /// Standard name.
    pub const fn name(self) -> &'static str {
        match self {
            SigAlgorithm::MlDsa65 => "ML-DSA-65",
            SigAlgorithm::MlDsa87 => "ML-DSA-87",
            SigAlgorithm::SlhDsaShake128s => "SLH-DSA-SHAKE-128s",
        }
    }
}

impl fmt::Display for SigAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl TryFrom<u8> for SigAlgorithm {
    type Error = Error;
    fn try_from(id: u8) -> Result<Self, Error> {
        Self::from_id(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_roundtrip() {
        for alg in SigAlgorithm::ALL {
            assert_eq!(SigAlgorithm::from_id(alg.id()), Ok(alg));
        }
    }

    #[test]
    fn zero_and_unassigned_ids_are_rejected() {
        for id in [0x00, 0x03, 0x0f, 0x11, 0x80, 0xff] {
            assert_eq!(SigAlgorithm::from_id(id), Err(Error::UnknownAlgorithm(id)));
        }
    }

    #[test]
    fn families_are_disjoint() {
        for alg in SigAlgorithm::ALL {
            assert!(alg.is_lattice() ^ alg.is_hash_based());
        }
    }
}
