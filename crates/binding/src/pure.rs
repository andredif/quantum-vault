//! [`SignatureVerifier`] in pure Rust, for wallets and offline proof checks.
//!
//! It uses the libraries behind the Substrate host functions where they matter:
//! `ed25519-zebra` (ZIP-215 rules, as `sp_io::crypto::ed25519_verify`), and for
//! secp256k1 recovery the same acceptance rules as `secp256k1_ecdsa_recover`
//! (v 0–3 or 27–30; a high-S signature recovers the same key as its low-S twin).
//! `pallet-key-binding`'s tests run every vector through both implementations.

use super::*;
use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};

/// Pure-Rust signature checks (no host functions).
pub struct PureVerifier;

fn recover(rsv: &[u8; 65], digest: &[u8; 32]) -> Option<VerifyingKey> {
	let v = if rsv[64] > 26 { rsv[64] - 27 } else { rsv[64] };
	if v > 3 {
		return None
	}
	// Rejects r or s equal to zero or not below the group order, like the host.
	let mut sig = Signature::from_slice(&rsv[..64]).ok()?;
	let mut recid = v;
	// libsecp256k1 recovers from high-S signatures; k256 only accepts low S.
	// Negating s negates R as well: flip the y-parity bit of the recovery id.
	if let Some(low) = sig.normalize_s() {
		sig = low;
		recid ^= 1;
	}
	VerifyingKey::recover_from_prehash(digest, &sig, RecoveryId::from_byte(recid)?).ok()
}

impl SignatureVerifier for PureVerifier {
	fn secp256k1_recover(rsv: &[u8; 65], digest: &[u8; 32]) -> Option<[u8; 64]> {
		let p = recover(rsv, digest)?.to_encoded_point(false);
		p.as_bytes()[1..].try_into().ok()
	}

	fn secp256k1_recover_compressed(rsv: &[u8; 65], digest: &[u8; 32]) -> Option<[u8; 33]> {
		let p = recover(rsv, digest)?.to_encoded_point(true);
		p.as_bytes().try_into().ok()
	}

	fn ed25519_verify(signature: &[u8; 64], message: &[u8], public: &[u8; 32]) -> bool {
		let Ok(key) = ed25519_zebra::VerificationKey::try_from(&public[..]) else { return false };
		key.verify(&ed25519_zebra::Signature::from_bytes(signature), message).is_ok()
	}

	fn dual_pq_verify(public: &[u8], message: &[u8], signature: &[u8], context: &[u8]) -> bool {
		let (Ok(pk), Ok(sig)) = (
			qv_pq_crypto::DualPublicKey::from_bytes(public),
			qv_pq_crypto::DualSignature::from_bytes(signature),
		) else {
			return false
		};
		pk.verify(message, context, &sig).is_ok()
	}
}

/// [`verify_classical_with`] with [`PureVerifier`].
pub fn verify_classical(address: &Address, text: &str, sig: &ClassicalSignature) -> Result<(), ClassicalError> {
	verify_classical_with::<PureVerifier>(address, text, sig)
}

/// [`verify_pq_with`] with [`PureVerifier`].
pub fn verify_pq(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
	verify_pq_with::<PureVerifier>(public, message, signature)
}
