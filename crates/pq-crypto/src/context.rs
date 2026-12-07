//! Signature context strings (FIPS 204 / FIPS 205 `ctx`).
//!
//! Each kind of signed object gets its own context, so a signature made for
//! one purpose can never be replayed as another, even with the same key and
//! the same bytes. All contexts share the `quantum-vault/v1/` prefix; a future
//! incompatible encoding must bump the version.

/// Signed extrinsics (user transactions).
pub const TRANSACTION: &[u8] = b"quantum-vault/v1/transaction";

/// Block seals produced by validators.
pub const BLOCK_SEAL: &[u8] = b"quantum-vault/v1/block-seal";

/// Finality votes / justifications.
pub const FINALITY_VOTE: &[u8] = b"quantum-vault/v1/finality-vote";

/// Attestations of a source-chain checkpoint (Bitcoin, Ethereum, Solana header or state root).
pub const CHECKPOINT: &[u8] = b"quantum-vault/v1/checkpoint";

/// Binding between a classical address (ECDSA/Ed25519) and a post-quantum key.
pub const KEY_BINDING: &[u8] = b"quantum-vault/v1/key-binding";

/// Peer identity proofs in the P2P handshake.
pub const P2P_IDENTITY: &[u8] = b"quantum-vault/v1/p2p-identity";

/// Maximum context length allowed by FIPS 204 and FIPS 205.
pub const MAX_CONTEXT_LEN: usize = 255;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contexts_are_distinct_and_short() {
        let all = [
            TRANSACTION,
            BLOCK_SEAL,
            FINALITY_VOTE,
            CHECKPOINT,
            KEY_BINDING,
            P2P_IDENTITY,
        ];
        for (i, a) in all.iter().enumerate() {
            assert!(a.len() <= MAX_CONTEXT_LEN);
            assert!(a.starts_with(b"quantum-vault/v1/"));
            for b in &all[i + 1..] {
                assert_ne!(a, b);
            }
        }
    }
}
