//! Hierarchical, hard-only key derivation.
//!
//! ```text
//! mnemonic ──BIP-39──▶ 64-byte seed ──KDF(root)──▶ SecretRoot (32 B)
//!                                                     │
//!                       KDF(hard-junction, parent, name) per `//name`
//!                                                     ▼
//!                                               SecretRoot (32 B)
//!                                                     │
//!                       KDF(keygen-seed, algorithm id, secret)
//!                                                     ▼
//!                                    Keypair::from_seed(algorithm, seed)
//! ```
//!
//! * Only **hard** derivation exists. Soft (public) derivation is an
//!   elliptic-curve trick with no safe lattice equivalent, so `/name` paths are
//!   rejected instead of being silently treated as hard.
//! * The algorithm id is mixed into the final seed: one path gives unrelated
//!   ML-DSA-65, ML-DSA-87 and SLH-DSA keys, and a key is never reused across
//!   algorithms.
//! * Everything is SHAKE256 (see `kdf`). Because the chain from the mnemonic to the key
//!   uses only hashes, a STARK can later prove "I know the mnemonic behind this
//!   account" without trusting any lattice assumption (Quantum Vault roadmap, M5).
//!
//! This scheme is **not** compatible with Substrate's sr25519/ed25519 derivation:
//! the same mnemonic gives unrelated keys on a classical chain.

use zeroize::Zeroizing;

use crate::{
    algorithm::SigAlgorithm,
    error::Error,
    kdf::{kdf32, labels},
    keys::Keypair,
};

/// A 32-byte derivation secret: the root of a key tree or one of its nodes.
pub struct SecretRoot {
    secret: Zeroizing<[u8; 32]>,
}

impl SecretRoot {
    /// Use 32 bytes of existing high-entropy secret material as the root.
    pub fn from_secret(secret: [u8; 32]) -> Self {
        Self {
            secret: Zeroizing::new(secret),
        }
    }

    /// Root from a BIP-39 mnemonic (English word list) and an optional passphrase
    /// (use `""` for none). The mnemonic checksum is verified.
    #[cfg(feature = "mnemonic")]
    pub fn from_mnemonic(phrase: &str, passphrase: &str) -> Result<Self, Error> {
        let mnemonic = bip39::Mnemonic::parse_in(bip39::Language::English, phrase)
            .map_err(|_| Error::InvalidMnemonic)?;
        let seed = Zeroizing::new(mnemonic.to_seed(passphrase));
        Ok(Self {
            secret: kdf32(labels::ROOT_FROM_BIP39, &[seed.as_ref()]),
        })
    }

    /// The 32-byte secret of this node, for serialisation by key stores.
    /// Handle with care: it is the whole secret of the subtree.
    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(*self.secret)
    }

    /// Derive the child for one hard junction.
    pub fn derive_hard(&self, junction: &[u8]) -> Self {
        Self {
            secret: kdf32(labels::HARD_JUNCTION, &[self.secret.as_ref(), junction]),
        }
    }

    /// Derive along a path such as `//quantum-vault//account//0`.
    ///
    /// The empty path returns a copy of `self`. Every junction must be written
    /// as `//name` with a non-empty name; soft junctions (`/name`) are rejected.
    pub fn derive_path(&self, path: &str) -> Result<Self, Error> {
        let mut node = Self::from_secret(*self.secret);
        if path.is_empty() {
            return Ok(node);
        }
        let rest = path.strip_prefix("//").ok_or(Error::InvalidPath)?;
        for junction in rest.split("//") {
            if junction.is_empty() || junction.contains('/') {
                return Err(Error::InvalidPath);
            }
            node = node.derive_hard(junction.as_bytes());
        }
        Ok(node)
    }

    /// The 32-byte key-generation seed for `algorithm` at this node.
    pub fn keygen_seed(&self, algorithm: SigAlgorithm) -> Zeroizing<[u8; 32]> {
        kdf32(
            labels::KEYGEN_SEED,
            &[&[algorithm.id()], self.secret.as_ref()],
        )
    }

    /// The keypair for `algorithm` at this node.
    pub fn keypair(&self, algorithm: SigAlgorithm) -> Keypair {
        Keypair::from_seed(algorithm, &self.keygen_seed(algorithm))
    }
}

impl core::fmt::Debug for SecretRoot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SecretRoot(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> SecretRoot {
        SecretRoot::from_secret([7u8; 32])
    }

    #[test]
    fn paths_are_deterministic() {
        let a = root().derive_path("//vault//0").unwrap();
        let b = root().derive_path("//vault//0").unwrap();
        assert_eq!(*a.secret, *b.secret);
    }

    #[test]
    fn path_equals_step_by_step() {
        let a = root().derive_path("//vault//0").unwrap();
        let b = root().derive_hard(b"vault").derive_hard(b"0");
        assert_eq!(*a.secret, *b.secret);
    }

    #[test]
    fn different_paths_differ() {
        let a = root().derive_path("//vault//0").unwrap();
        let b = root().derive_path("//vault//1").unwrap();
        let c = root().derive_path("//vault0").unwrap();
        assert_ne!(*a.secret, *b.secret);
        assert_ne!(*a.secret, *c.secret);
    }

    #[test]
    fn empty_path_is_identity() {
        assert_eq!(*root().derive_path("").unwrap().secret, *root().secret);
    }

    #[test]
    fn soft_and_malformed_paths_are_rejected() {
        for bad in ["/soft", "//a/b", "//", "////a", "//a//", "a", "//a///b"] {
            assert_eq!(
                root().derive_path(bad).err(),
                Some(Error::InvalidPath),
                "{bad}"
            );
        }
    }

    #[test]
    fn algorithm_is_mixed_into_seed() {
        let r = root();
        let s65 = r.keygen_seed(SigAlgorithm::MlDsa65);
        let s87 = r.keygen_seed(SigAlgorithm::MlDsa87);
        let slh = r.keygen_seed(SigAlgorithm::SlhDsaShake128s);
        assert_ne!(*s65, *s87);
        assert_ne!(*s65, *slh);
        assert_ne!(*s87, *slh);
    }
}
