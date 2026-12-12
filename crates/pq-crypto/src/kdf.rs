//! Labelled SHAKE256 key derivation.
//!
//! Public so that other Quantum Vault crates (e.g. the P2P KEM combiner)
//! derive keys with the same domain-separated construction.
//!
//! `kdf(label, parts)` = SHAKE256( len(label) ‖ label ‖ Σ len(part) ‖ part ).
//! Every input is length-prefixed (u32 little-endian), so different
//! `(label, parts)` tuples can never produce the same input to the XOF.

use shake::{ExtendableOutput, Shake256, Update, XofReader};
use zeroize::Zeroizing;

pub(crate) mod labels {
    #[cfg_attr(not(feature = "mnemonic"), allow(dead_code))]
    pub const ROOT_FROM_BIP39: &[u8] = b"quantum-vault/v1/kdf/root-from-bip39";
    pub const HARD_JUNCTION: &[u8] = b"quantum-vault/v1/kdf/hard-junction";
    pub const KEYGEN_SEED: &[u8] = b"quantum-vault/v1/kdf/keygen-seed";
    pub const SLH_DSA_SEEDS: &[u8] = b"quantum-vault/v1/kdf/slh-dsa-seeds";
}

fn absorb(h: &mut Shake256, data: &[u8]) {
    let len = u32::try_from(data.len()).expect("KDF input longer than 4 GiB");
    h.update(&len.to_le_bytes());
    h.update(data);
}

/// Fill `out` with SHAKE256 output over the labelled, length-prefixed inputs.
pub fn kdf_into(label: &[u8], parts: &[&[u8]], out: &mut [u8]) {
    let mut h = Shake256::default();
    absorb(&mut h, label);
    for p in parts {
        absorb(&mut h, p);
    }
    h.finalize_xof().read(out);
}

/// 32-byte output, zeroized on drop.
pub fn kdf32(label: &[u8], parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    kdf_into(label, parts, out.as_mut());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn length_prefix_prevents_ambiguity() {
        // ("ab", "c") and ("a", "bc") would collide with plain concatenation.
        let a = kdf32(b"L", &[b"ab", b"c"]);
        let b = kdf32(b"L", &[b"a", b"bc"]);
        assert_ne!(*a, *b);
    }

    #[test]
    fn label_separates_domains() {
        assert_ne!(*kdf32(b"A", &[b"x"]), *kdf32(b"B", &[b"x"]));
    }
}
