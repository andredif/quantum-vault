//! Solana checkpoints, phase 1 (M3 step 4, `docs/design/M3-solana.md`):
//! **observations attested by the Quantum Vault validator set.**
//!
//! Solana has no light-client protocol Quantum Vault can check on chain yet (no
//! on-chain commitment to its validator set, certificates not served by RPC).
//! Each validator reads the finalized block at a grid "target" slot from at least
//! two independent RPC providers and dual-signs what it saw; 2/3 of the set
//! signing the *same* observation records it. Every recorded checkpoint carries
//! [`Verification::Attested`], so it is never mistaken for a cryptographically
//! verified one (phase 2: `Certified`, Alpenglow certificates).

use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use scale_info::TypeInfo;
use sp_core::H256;

/// Version of [`Observation`].
pub const OBSERVATION_VERSION: u8 = 1;
/// Default grid of target slots: every 9,000 slots (~1 h at 400 ms).
pub const DEFAULT_INTERVAL: u64 = 9_000;
/// At most this many target slots collect observations at once.
pub const MAX_OPEN_TARGETS: u32 = 8;

/// What a validator saw on Solana for one target slot: the first non-skipped
/// block at or after `target_slot`, at `finalized` commitment.
#[derive(Clone, PartialEq, Eq, Encode, Decode, DecodeWithMemTracking, MaxEncodedLen, TypeInfo, Debug)]
pub struct Observation {
	pub version: u8,
	/// Quantum Vault genesis hash and attestation set: no replay across chains/sets.
	pub qv_genesis: H256,
	pub set_id: u64,
	/// Always [`crate::attestation::SOURCE_SOLANA`].
	pub source: u8,
	pub target_slot: u64,
	pub slot: u64,
	pub parent_slot: u64,
	pub block_height: u64,
	/// Solana `blockhash` / `previousBlockhash` (base58 in RPC, 32 bytes).
	pub blockhash: H256,
	pub previous_blockhash: H256,
	/// `blockTime` (seconds, validator-estimated).
	pub block_time: i64,
}

impl Observation {
	/// Identity of an observation among conflicting ones.
	pub fn id(&self) -> H256 {
		H256(sp_io::hashing::blake2_256(&self.encode()))
	}
}

/// How a Solana checkpoint was verified.
#[derive(Clone, Copy, PartialEq, Eq, Encode, Decode, DecodeWithMemTracking, MaxEncodedLen, TypeInfo, Debug)]
pub enum Verification {
	/// Observed by `signers` members of attestation set `set_id` (2/3 or more),
	/// each from at least two RPC providers. Trust: that 2/3 of the set is honest.
	Attested { set_id: u64, signers: u16 },
	/// Reserved for phase 2: an Alpenglow finalization certificate checked on chain.
	Certified,
}

/// A recorded Solana checkpoint.
#[derive(Clone, PartialEq, Eq, Encode, Decode, DecodeWithMemTracking, MaxEncodedLen, TypeInfo, Debug)]
pub struct SolCheckpoint {
	pub target_slot: u64,
	pub slot: u64,
	pub parent_slot: u64,
	pub block_height: u64,
	pub blockhash: H256,
	pub previous_blockhash: H256,
	pub block_time: i64,
	pub verification: Verification,
	/// Solana MMR root after appending this checkpoint, and the leaf count.
	pub mmr_root: H256,
	pub mmr_size: u64,
	pub observed_at_block: u32,
	pub observed_at_ms: u64,
	pub observed_parent_hash: H256,
}

/// Grid of target slots: `anchor + k * interval`.
#[derive(Clone, Copy, PartialEq, Eq, Encode, Decode, DecodeWithMemTracking, MaxEncodedLen, TypeInfo, Debug)]
pub struct Grid {
	pub anchor: u64,
	pub interval: u64,
}

impl Grid {
	pub fn is_target(&self, slot: u64) -> bool {
		self.interval > 0 && slot >= self.anchor && (slot - self.anchor) % self.interval == 0
	}

	/// The latest target at or before `slot`.
	pub fn target_at_or_before(&self, slot: u64) -> Option<u64> {
		(self.interval > 0 && slot >= self.anchor).then(|| slot - (slot - self.anchor) % self.interval)
	}
}

/// State for relayers, validators and monitoring.
#[derive(Clone, PartialEq, Eq, Encode, Decode, TypeInfo, Debug)]
pub struct SolState {
	pub grid: Grid,
	/// Observations are accepted for grid targets at or after this slot.
	pub next_target: u64,
	pub latest: Option<SolCheckpoint>,
	pub halted: bool,
	/// Targets collecting observations: `(target, [(observation id, signers)])`.
	pub open: alloc::vec::Vec<(u64, alloc::vec::Vec<(H256, u16)>)>,
}
