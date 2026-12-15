//! Provisional weights (no benchmarks yet; see the M4 follow-ups in ROADMAP).
//!
//! `bind`: one dual post-quantum verification (ML-DSA-87 + SLH-DSA-SHAKE-128s,
//! measured at ~0.8 ms natively, budgeted at 2.5 ms like `attest`), one secp256k1
//! recovery or Ed25519 verification, the message text and SCALE encoding, the
//! address's records (conflict check) and up to three anchors.

use frame_support::{traits::Get, weights::Weight};

pub trait WeightInfo {
	fn bind() -> Weight;
	fn rotate() -> Weight;
}

const PQ_VERIFY_PS: u64 = 2_500_000_000;
const CLASSICAL_PS: u64 = 500_000_000;
/// Reads: address info, its records (bounded by practice, budget 8), anchors,
/// cutoff, genesis hash; writes: record(s), address info.
const PROOF: u64 = 64_000;

pub struct SubstrateWeight<T>(core::marker::PhantomData<T>);

impl<T: frame_system::Config> WeightInfo for SubstrateWeight<T> {
	fn bind() -> Weight {
		Weight::from_parts(PQ_VERIFY_PS + CLASSICAL_PS, PROOF).saturating_add(T::DbWeight::get().reads_writes(14, 2))
	}
	fn rotate() -> Weight {
		Weight::from_parts(PQ_VERIFY_PS, PROOF).saturating_add(T::DbWeight::get().reads_writes(7, 3))
	}
}

impl WeightInfo for () {
	fn bind() -> Weight {
		Weight::from_parts(PQ_VERIFY_PS + CLASSICAL_PS, PROOF)
	}
	fn rotate() -> Weight {
		Weight::from_parts(PQ_VERIFY_PS, PROOF)
	}
}
