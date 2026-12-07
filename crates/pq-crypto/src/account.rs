//! Account identifiers.
//!
//! Post-quantum public keys are large (1 952 bytes for ML-DSA-65), so on-chain
//! accounts are identified by a 32-byte hash, like Substrate's `AccountId32`:
//!
//! ```text
//! AccountId = BLAKE2b-256( "quantum-vault/v1/account" ‖ algorithm id ‖ raw public key )
//! ```
//!
//! The algorithm id is hashed too, so the same raw bytes interpreted under two
//! algorithms give two different accounts. The full public key is revealed
//! only in the first transaction signed by the account, so an unused account
//! exposes nothing but a hash.

use blake2::{Blake2b256, Digest};

use crate::keys::PublicKey;

/// 32-byte account identifier.
pub type AccountId = [u8; 32];

const ACCOUNT_DOMAIN: &[u8] = b"quantum-vault/v1/account";

/// Compute the account identifier of a public key.
pub fn account_id(public_key: &PublicKey) -> AccountId {
    let mut h = Blake2b256::new();
    h.update(ACCOUNT_DOMAIN);
    h.update([public_key.algorithm().id()]);
    h.update(public_key.raw());
    h.finalize().into()
}
