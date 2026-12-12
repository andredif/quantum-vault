//! # qv-pq-crypto
//!
//! Post-quantum signature layer of **Quantum Vault**.
//!
//! Design rules (see `docs/ARCHITECTURE.md`):
//!
//! 1. **Crypto-agility.** Every public key and signature carries a one-byte
//!    [`SigAlgorithm`] identifier, so algorithms can be added or retired without
//!    changing address or transaction formats.
//! 2. **Standards only.** ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) through the
//!    RustCrypto implementations, checked against the NIST ACVP vectors in
//!    `tests/vectors`.
//! 3. **Diversified assumptions.** [`dual`] signatures combine ML-DSA (module
//!    lattices) with SLH-DSA (hash functions only). They are used for
//!    checkpoints and key bindings, which must stay valid for decades.
//! 4. **Domain separation everywhere.** Every signature uses a FIPS 204/205
//!    context string from [`context`], and every derived key uses a labelled
//!    SHAKE256 call.
//! 5. **Fail closed.** Verification returns `Result<(), Error>`; there is no
//!    code path that accepts a signature without checking it.
//!
//! The crate is `no_std` + `alloc`, so it can be compiled into a Substrate runtime.

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod account;
pub mod algorithm;
pub mod context;
pub mod derive;
pub mod dual;
pub mod error;
pub mod kdf;
pub mod keys;

pub use account::{AccountId, account_id};
pub use algorithm::SigAlgorithm;
pub use derive::SecretRoot;
pub use dual::{DualKeypair, DualPublicKey, DualSignature};
pub use error::Error;
pub use keys::{Keypair, PublicKey, Signature, verify};

/// Raw backends, exposed so the NIST vector tests can reach FIPS internal
/// functions. Do not use them in application code: go through [`Keypair`]
/// and [`PublicKey`].
#[doc(hidden)]
pub mod backend {
    pub use crate::keys::mldsa_sign;
    pub use ml_dsa;
    pub use slh_dsa;
}
