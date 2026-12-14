//! Weights of `pallet-checkpoints`.
//!
//! PROVISIONAL: derived from the storage accesses of the code path (reads and
//! writes priced with the runtime's `DbWeight`) plus a conservative compute term
//! (two SHA-256d, 256-bit arithmetic, events). To be replaced by benchmark
//! results (`frame-benchmarking`), as M2 step 2 did for the base weights.

use core::marker::PhantomData;
use crate::sol;
use frame_support::{traits::Get, weights::Weight};

pub trait WeightInfo {
	/// `submit_headers` with `n` headers, excluding settlement.
	fn submit_headers(n: u32) -> Weight;
	/// Settling `n` blocks (MMR append, checkpoint, pruning).
	fn settle(n: u32) -> Weight;
	/// `attest`: dual signature verification (ML-DSA-87 + SLH-DSA, ~1 ms natively
	/// through the host function) plus the statement derivation.
	fn attest() -> Weight;
	/// `submit_eth_update`: BLS `fast_aggregate_verify` (absent keys aggregated,
	/// 2 pairings), SSZ hashing of headers and up to one sync committee, Merkle
	/// branches, decompression of 512 keys on a committee change.
	fn submit_eth_update() -> Weight;
	/// `observe_solana`: dual-signature verification (as `attest`) plus vote
	/// bookkeeping and, at the threshold, recording and cleanup.
	fn observe_solana() -> Weight;
}

/// Compute of `submit_eth_update`, provisional: Snowbridge benchmarks the same
/// primitives at ~26 ms (finality update) and ~122 ms (with a committee); we take
/// the committee case for every call, rounded up.
const ETH_UPDATE_COMPUTE_PS: u64 = 150_000_000_000; // 150 ms
/// Reads: halted, network, finalized, two committees, MMR peaks/size; writes:
/// committees, finalized, MMR, checkpoint, slot index, events.
const ETH_UPDATE_READS: u64 = 7;
const ETH_UPDATE_WRITES: u64 = 8;
/// Proof size: two prepared committees (~2 × 75 KB) plus the rest.
const ETH_UPDATE_PROOF: u64 = 200_000;

/// Compute of `attest`: two host-function verifications (~0.8 ms measured) with a
/// 2.5x margin, statement derivation and encoding.
const ATTEST_COMPUTE_PS: u64 = 2_500_000_000; // 2.5 ms
/// Reads: settled tip, interval, checkpoint, genesis hash, set info, member key,
/// attestations; writes: attestations, attested-at, events.
const ATTEST_READS: u64 = 8;
const ATTEST_WRITES: u64 = 3;

/// Compute per header: 2 × SHA-256d of 80 bytes, compact/target/work arithmetic,
/// median of 11, SCALE codec. Generous: about 10x the measured native cost.
const HEADER_COMPUTE_PS: u64 = 60_000_000; // 60 µs
/// Compute per settled block: leaf + up to 64 MMR node hashes, root, event.
const SETTLE_COMPUTE_PS: u64 = 80_000_000; // 80 µs
/// Fixed cost of the call.
const BASE_COMPUTE_PS: u64 = 20_000_000; // 20 µs

/// Header: SettledTip, duplicate check, parent, 10 ancestors for the median time
/// past, HashesAtHeight, BestTip, best header, up to 8 ancestors (settled-history
/// check), fork point: 25 reads; HashesAtHeight, Headers, BestTip: 3 writes.
const HEADER_READS: u64 = 25;
const HEADER_WRITES: u64 = 3;
/// Settled block: walk step, MmrPeaks, MmrSize, HashesAtHeight (prune): 4 reads;
/// MmrPeaks, MmrSize, SettledTip, Checkpoints, HashesAtHeight, ~2 pruned headers:
/// 7 writes.
const SETTLE_READS: u64 = 4;
const SETTLE_WRITES: u64 = 7;

pub struct SubstrateWeight<T>(PhantomData<T>);

impl<T: frame_system::Config> WeightInfo for SubstrateWeight<T> {
	fn submit_headers(n: u32) -> Weight {
		let n = n as u64;
		Weight::from_parts(BASE_COMPUTE_PS + n * HEADER_COMPUTE_PS, 0)
			.saturating_add(T::DbWeight::get().reads_writes(2 + n * HEADER_READS, n * HEADER_WRITES))
			// proof size: headers are small (~150 B per entry)
			.saturating_add(Weight::from_parts(0, 2_000 + n * 4_000))
	}

	fn settle(n: u32) -> Weight {
		let n = n as u64;
		Weight::from_parts(n * SETTLE_COMPUTE_PS, 0)
			.saturating_add(T::DbWeight::get().reads_writes(2 + n * SETTLE_READS, n * SETTLE_WRITES))
			.saturating_add(Weight::from_parts(0, n * 3_000))
	}

	fn attest() -> Weight {
		Weight::from_parts(ATTEST_COMPUTE_PS, 0)
			.saturating_add(T::DbWeight::get().reads_writes(ATTEST_READS, ATTEST_WRITES))
			// member key 2.6 KB + statement + attestations list
			.saturating_add(Weight::from_parts(0, 8_000))
	}

	fn submit_eth_update() -> Weight {
		Weight::from_parts(ETH_UPDATE_COMPUTE_PS, ETH_UPDATE_PROOF)
			.saturating_add(T::DbWeight::get().reads_writes(ETH_UPDATE_READS, ETH_UPDATE_WRITES))
	}

	fn observe_solana() -> Weight {
		Weight::from_parts(ATTEST_COMPUTE_PS, 16_000)
			.saturating_add(T::DbWeight::get().reads_writes(12, 2 + 2 * sol::MAX_OPEN_TARGETS as u64 + 8))
	}
}

impl WeightInfo for () {
	fn submit_headers(n: u32) -> Weight {
		Weight::from_parts(BASE_COMPUTE_PS + n as u64 * HEADER_COMPUTE_PS, 0)
	}
	fn settle(n: u32) -> Weight {
		Weight::from_parts(n as u64 * SETTLE_COMPUTE_PS, 0)
	}
	fn attest() -> Weight {
		Weight::from_parts(ATTEST_COMPUTE_PS, 0)
	}
	fn submit_eth_update() -> Weight {
		Weight::from_parts(ETH_UPDATE_COMPUTE_PS, ETH_UPDATE_PROOF)
	}
	fn observe_solana() -> Weight {
		Weight::from_parts(ATTEST_COMPUTE_PS, 16_000)
	}
}
