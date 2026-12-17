//! What a key binding is, the text the classical key signs, and how both
//! signatures are checked: the shared format crate `qv-binding`, verified here
//! through the Substrate host functions (secp256k1 recovery, Ed25519, and
//! `qv_crypto::verify` for the post-quantum halves).

pub use qv_binding::*;

/// [`SignatureVerifier`] backed by the runtime's host functions.
pub struct HostVerifier;

impl SignatureVerifier for HostVerifier {
	fn secp256k1_recover(rsv: &[u8; 65], digest: &[u8; 32]) -> Option<[u8; 64]> {
		sp_io::crypto::secp256k1_ecdsa_recover(rsv, digest).ok()
	}

	fn secp256k1_recover_compressed(rsv: &[u8; 65], digest: &[u8; 32]) -> Option<[u8; 33]> {
		sp_io::crypto::secp256k1_ecdsa_recover_compressed(rsv, digest).ok()
	}

	fn ed25519_verify(signature: &[u8; 64], message: &[u8], public: &[u8; 32]) -> bool {
		sp_io::crypto::ed25519_verify(
			&sp_core::ed25519::Signature::from_raw(*signature),
			message,
			&sp_core::ed25519::Public::from_raw(*public),
		)
	}

	fn dual_pq_verify(public: &[u8], message: &[u8], signature: &[u8], context: &[u8]) -> bool {
		qv_pq_substrate::consensus::attestation::verify_with_context(public, message, signature, context)
	}
}

/// Check the classical signature of `address` over `text` (host functions).
pub fn verify_classical(address: &Address, text: &str, sig: &ClassicalSignature) -> Result<(), ClassicalError> {
	verify_classical_with::<HostVerifier>(address, text, sig)
}

/// Dual post-quantum signature check (FIPS context `quantum-vault/v1/key-binding`,
/// host functions).
pub fn verify_pq(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
	verify_pq_with::<HostVerifier>(public, message, signature)
}
