//! PROVISIONAL: replace by running `scripts/benchmark-overhead.sh` on reference hardware.
//!
//! Derivation of the provisional value (`cargo run --release -p qv-pq-substrate
//! --example verify_cost`, 2-core cloud VM, December 2026):
//!
//! | check                                   | median µs |
//! |-----------------------------------------|----------:|
//! | sr25519 verify (inside Substrate default)|      37.2 |
//! | `QvSignature::verify`, ML-DSA-65 account |     181.1 |
//! | `QvSignature::verify`, ML-DSA-87 account |     269.3 |
//!
//! Substrate default 108_157 ns + (269.3 − 37.2) µs for the worst-case account
//! algorithm (ML-DSA-87) = 340_257 ns, plus ~10 % for decoding and hashing the
//! ~5–7 KB signed extrinsic ⇒ **375_000 ns**.

use sp_core::parameter_types;
use sp_weights::{constants::WEIGHT_REF_TIME_PER_NANOS, Weight};

parameter_types! {
	/// Weight of executing a NO-OP extrinsic signed with a post-quantum account key.
	/// PROVISIONAL: derived estimate, see the module docs.
	pub const ExtrinsicBaseWeight: Weight =
		Weight::from_parts(WEIGHT_REF_TIME_PER_NANOS.saturating_mul(375_000), 0);
}

#[cfg(test)]
mod test_weights {
	use sp_weights::constants;

	/// Checks that the weight exists and is sane.
	#[test]
	fn sane() {
		let w = super::ExtrinsicBaseWeight::get();
		// A post-quantum extrinsic must never be cheaper than an sr25519 one.
		assert!(
			w.ref_time() >= frame_support::weights::constants::ExtrinsicBaseWeight::get().ref_time(),
			"Base weight below Substrate's sr25519 default."
		);
		assert!(w.ref_time() <= constants::WEIGHT_REF_TIME_PER_MILLIS, "Weight should be at most 1 ms.");
	}
}
