//! Ethereum sync-committee light client (M3 step 3, `docs/design/M3-ethereum.md`).
//!
//! Pure verification, no storage: the pallet keeps an [`EthStore`] and calls
//! [`verify_update`] / [`apply_update`]. It follows the consensus specs'
//! `altair/light-client/sync-protocol.md` (with the Capella execution header),
//! restricted to *finalized* headers, with one deliberate change: an update
//! needs **2/3 of the sync committee** to sign (the spec only requires one
//! participant for finalized updates).
//!
//! SSZ types, `hash_tree_root`, Merkle branches and BLS come from
//! `snowbridge-beacon-primitives` (same polkadot-sdk release, in production in
//! the Snowbridge bridge).
//!
//! Supported forks: Electra and Fulu (same light-client generalized indices).
//! Gloas changes them; updates signed in Gloas or later are refused until it is
//! added here (`UnsupportedFork`).

use alloc::vec::Vec;
use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use scale_info::TypeInfo;
use snowbridge_beacon_primitives::{
	fast_aggregate_verify, verify_merkle_branch, BeaconHeader, ForkData, PublicKeyPrepared,
	SigningData, SyncAggregate, SyncCommittee, SyncCommitteePrepared,
};
use sp_core::H256;

pub use snowbridge_beacon_primitives::types::deneb::ExecutionPayloadHeader;

pub const SLOTS_PER_EPOCH: u64 = 32;
pub const EPOCHS_PER_PERIOD: u64 = 256;
pub const SLOTS_PER_PERIOD: u64 = SLOTS_PER_EPOCH * EPOCHS_PER_PERIOD;
pub const SECONDS_PER_SLOT: u64 = 12;
pub const COMMITTEE_SIZE: usize = 512;
pub const COMMITTEE_BITS: usize = COMMITTEE_SIZE / 8;
/// 2/3 of the committee, rounded up: `342 * 3 >= 512 * 2`.
pub const MIN_PARTICIPANTS: usize = (COMMITTEE_SIZE * 2).div_ceil(3);
/// `DOMAIN_SYNC_COMMITTEE`.
pub const DOMAIN_SYNC_COMMITTEE: [u8; 4] = [7, 0, 0, 0];
/// Data in an execution header: Ethereum mainnet bounds.
pub const LOGS_BLOOM_LEN: usize = 256;
pub const MAX_EXTRA_DATA: usize = 32;

/// Generalized indices (Electra / Fulu).
pub mod gindex {
	/// `BeaconState.finalized_checkpoint.root`.
	pub const FINALIZED_ROOT: usize = 169;
	/// `BeaconState.current_sync_committee`.
	pub const CURRENT_SYNC_COMMITTEE: usize = 86;
	/// `BeaconState.next_sync_committee`.
	pub const NEXT_SYNC_COMMITTEE: usize = 87;
	/// `BeaconBlockBody.execution_payload` (unchanged since Capella).
	pub const EXECUTION_PAYLOAD: usize = 25;

	pub const fn depth(g: usize) -> usize {
		(usize::BITS - 1 - g.leading_zeros()) as usize
	}
}

pub type Committee = SyncCommittee<COMMITTEE_SIZE>;
pub type CommitteePrepared = SyncCommitteePrepared<COMMITTEE_SIZE>;
pub type Aggregate = SyncAggregate<COMMITTEE_SIZE, COMMITTEE_BITS>;

/// Beacon header with its execution payload header (Capella+ `LightClientHeader`).
#[derive(Clone, PartialEq, Debug, Encode, Decode, DecodeWithMemTracking, TypeInfo)]
pub struct LightClientHeader {
	pub beacon: BeaconHeader,
	pub execution: ExecutionPayloadHeader,
	/// Branch of `execution` in the beacon block body (`body_root`).
	pub execution_branch: Vec<H256>,
}

/// `LightClientUpdate` / `LightClientFinalityUpdate` (the latter has no committee).
#[derive(Clone, PartialEq, Debug, Encode, Decode, DecodeWithMemTracking, TypeInfo)]
pub struct Update {
	pub attested_header: LightClientHeader,
	/// Sync committee of the period after the attested header's, with its branch
	/// in the attested state.
	pub next_sync_committee: Option<(Committee, Vec<H256>)>,
	pub finalized_header: LightClientHeader,
	/// Branch of the finalized block root in the attested state.
	pub finality_branch: Vec<H256>,
	pub sync_aggregate: Aggregate,
	pub signature_slot: u64,
}

/// `LightClientBootstrap`: trusted starting point.
#[derive(Clone, PartialEq, Debug, Encode, Decode, DecodeWithMemTracking, TypeInfo)]
pub struct Bootstrap {
	pub header: LightClientHeader,
	pub current_sync_committee: Committee,
	pub current_sync_committee_branch: Vec<H256>,
}

/// Network constants.
#[derive(Clone, PartialEq, Eq, Debug, Encode, Decode, DecodeWithMemTracking, TypeInfo)]
pub struct Network {
	pub genesis_validators_root: H256,
	/// Unix seconds of slot 0.
	pub genesis_time: u64,
	/// `(activation epoch, fork version)`, ascending.
	pub forks: Vec<(u64, [u8; 4])>,
	/// Epochs where the supported light-client format (Electra / Fulu generalized
	/// indices) starts, and where it ends (Gloas; `u64::MAX` while unscheduled).
	pub supported_from_epoch: u64,
	pub unsupported_from_epoch: u64,
}

/// What a finalized header says about the execution layer.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Encode, Decode, DecodeWithMemTracking, TypeInfo, MaxEncodedLen)]
pub struct Finalized {
	pub slot: u64,
	pub beacon_root: H256,
	pub block_number: u64,
	pub block_hash: H256,
	pub state_root: H256,
	pub timestamp: u64,
}

/// Light-client state the pallet keeps.
#[derive(Clone, PartialEq)]
pub struct EthStore {
	pub finalized: Finalized,
	pub current: CommitteePrepared,
	pub next: Option<CommitteePrepared>,
}

impl core::fmt::Debug for EthStore {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.debug_struct("EthStore")
			.field("finalized", &self.finalized)
			.field("current", &self.current.root)
			.field("next", &self.next.as_ref().map(|c| c.root))
			.finish()
	}
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
	/// Less than 2/3 of the sync committee signed.
	InsufficientParticipation,
	/// Slots out of order, or signature slot in the future.
	InvalidTiming,
	/// Signature period is neither the store's nor (with a known next committee) the next.
	InvalidPeriod,
	/// Nothing new: the finalized header is not newer and no committee is learned.
	Stale,
	BadExecutionBranch,
	BadFinalityBranch,
	BadCommitteeBranch,
	/// Header or committee could not be SSZ-hashed.
	Ssz,
	/// Committee key not on the curve.
	BadKey,
	/// The update's next committee contradicts the one already known.
	CommitteeMismatch,
	BadSignature,
	/// Signed in a fork this client does not support yet (Gloas).
	UnsupportedFork,
	/// Malformed execution header (sizes).
	BadExecutionHeader,
}

pub fn period(slot: u64) -> u64 {
	slot / SLOTS_PER_PERIOD
}

pub fn epoch(slot: u64) -> u64 {
	slot / SLOTS_PER_EPOCH
}

impl LightClientHeader {
	pub fn root(&self) -> Result<H256, Error> {
		self.beacon.hash_tree_root().map_err(|_| Error::Ssz)
	}

	/// The execution header is in the beacon block body.
	pub fn verify(&self) -> Result<(), Error> {
		let e = &self.execution;
		if e.logs_bloom.len() != LOGS_BLOOM_LEN || e.extra_data.len() > MAX_EXTRA_DATA {
			return Err(Error::BadExecutionHeader)
		}
		let leaf = e.hash_tree_root().map_err(|_| Error::Ssz)?;
		let g = gindex::EXECUTION_PAYLOAD;
		if !verify_merkle_branch(leaf, &self.execution_branch, g, gindex::depth(g), self.beacon.body_root) {
			return Err(Error::BadExecutionBranch)
		}
		Ok(())
	}

	pub fn finalized(&self) -> Result<Finalized, Error> {
		Ok(Finalized {
			slot: self.beacon.slot,
			beacon_root: self.root()?,
			block_number: self.execution.block_number,
			block_hash: self.execution.block_hash,
			state_root: self.execution.state_root,
			timestamp: self.execution.timestamp,
		})
	}
}

fn prepare(committee: &Committee) -> Result<CommitteePrepared, Error> {
	CommitteePrepared::try_from(committee).map_err(|_| Error::BadKey)
}

/// Check a bootstrap against the trusted block root and build the store.
pub fn bootstrap(trusted_root: H256, b: &Bootstrap) -> Result<EthStore, Error> {
	b.header.verify()?;
	if b.header.root()? != trusted_root {
		return Err(Error::BadFinalityBranch)
	}
	let leaf = b.current_sync_committee.hash_tree_root().map_err(|_| Error::Ssz)?;
	let g = gindex::CURRENT_SYNC_COMMITTEE;
	if !verify_merkle_branch(
		leaf,
		&b.current_sync_committee_branch,
		g,
		gindex::depth(g),
		b.header.beacon.state_root,
	) {
		return Err(Error::BadCommitteeBranch)
	}
	Ok(EthStore { finalized: b.header.finalized()?, current: prepare(&b.current_sync_committee)?, next: None })
}

impl Network {
	pub fn fork_version(&self, epoch: u64) -> [u8; 4] {
		self.forks.iter().rev().find(|(e, _)| *e <= epoch).map(|(_, v)| *v).unwrap_or([0; 4])
	}

	/// `compute_domain(DOMAIN_SYNC_COMMITTEE, fork_version, genesis_validators_root)`.
	pub fn domain(&self, fork_version: [u8; 4]) -> Result<H256, Error> {
		let fork_data_root = ForkData {
			current_version: fork_version,
			genesis_validators_root: self.genesis_validators_root.0,
		}
		.hash_tree_root()
		.map_err(|_| Error::Ssz)?;
		let mut d = [0u8; 32];
		d[..4].copy_from_slice(&DOMAIN_SYNC_COMMITTEE);
		d[4..].copy_from_slice(&fork_data_root.0[..28]);
		Ok(H256(d))
	}
}

/// Result of a verified update, to be applied with [`apply_update`].
#[derive(Clone, PartialEq)]
pub struct Verified {
	/// New finalized header, if newer than the store's.
	pub finalized: Option<Finalized>,
	/// The store moves to the next period (current := next).
	pub rotate: bool,
	/// Committee to keep as `next` after this update (already checked).
	pub next: Option<CommitteePrepared>,
}

/// Verify an update against the store. `now_secs` bounds the signature slot
/// (no updates from the future, 1 slot of clock drift).
pub fn verify_update(store: &EthStore, net: &Network, u: &Update, now_secs: u64) -> Result<Verified, Error> {
	// 1. Participation.
	let bits = snowbridge_beacon_primitives::decompress_sync_committee_bits::<COMMITTEE_SIZE, COMMITTEE_BITS>(
		u.sync_aggregate.sync_committee_bits,
	);
	if bits.iter().filter(|b| **b == 1).count() < MIN_PARTICIPANTS {
		return Err(Error::InsufficientParticipation)
	}

	// 2. Timing and periods.
	let (fin, att, sig) = (u.finalized_header.beacon.slot, u.attested_header.beacon.slot, u.signature_slot);
	let sig_time = net.genesis_time.saturating_add(sig.saturating_mul(SECONDS_PER_SLOT));
	if !(sig > att && att >= fin) || sig_time > now_secs + SECONDS_PER_SLOT {
		return Err(Error::InvalidTiming)
	}
	if epoch(sig.saturating_sub(1)) >= net.unsupported_from_epoch || epoch(fin) < net.supported_from_epoch {
		return Err(Error::UnsupportedFork)
	}
	let store_period = period(store.finalized.slot);
	let (fin_period, att_period, sig_period) = (period(fin), period(att), period(sig));
	let committee = if sig_period == store_period {
		&store.current
	} else if sig_period == store_period + 1 {
		store.next.as_ref().ok_or(Error::InvalidPeriod)?
	} else {
		return Err(Error::InvalidPeriod)
	};
	if fin_period > store_period + 1 || (fin_period == store_period + 1 && store.next.is_none()) {
		return Err(Error::InvalidPeriod)
	}

	// 3. Headers and branches.
	u.attested_header.verify()?;
	u.finalized_header.verify()?;
	let fin_root = u.finalized_header.root()?;
	let g = gindex::FINALIZED_ROOT;
	if !verify_merkle_branch(fin_root, &u.finality_branch, g, gindex::depth(g), u.attested_header.beacon.state_root) {
		return Err(Error::BadFinalityBranch)
	}
	// A committee is only usable from an update whose attested and finalized
	// headers are in the same period: it is then the committee of the period
	// after the finalized one.
	let learned = match &u.next_sync_committee {
		Some((c, branch)) if att_period == fin_period => {
			let leaf = c.hash_tree_root().map_err(|_| Error::Ssz)?;
			let g = gindex::NEXT_SYNC_COMMITTEE;
			if !verify_merkle_branch(leaf, branch, g, gindex::depth(g), u.attested_header.beacon.state_root) {
				return Err(Error::BadCommitteeBranch)
			}
			Some(c)
		},
		_ => None,
	};

	// 4. Signature over the attested header.
	let domain = net.domain(net.fork_version(epoch(sig.saturating_sub(1))))?;
	let signing_root = SigningData { object_root: u.attested_header.root()?, domain }
		.hash_tree_root()
		.map_err(|_| Error::Ssz)?;
	let absent: Vec<PublicKeyPrepared> =
		bits.iter().zip(committee.pubkeys.iter()).filter(|(b, _)| **b == 0).map(|(_, k)| k.clone()).collect();
	fast_aggregate_verify(
		&committee.aggregate_pubkey,
		&absent,
		signing_root,
		&u.sync_aggregate.sync_committee_signature,
	)
	.map_err(|_| Error::BadSignature)?;

	// 5. What changes.
	let rotate = fin_period == store_period + 1;
	let next = match learned {
		Some(c) => {
			let p = prepare(c)?;
			// Same period as the store: it must agree with a next committee we already know.
			if !rotate {
				if let Some(known) = &store.next {
					if known.root != p.root {
						return Err(Error::CommitteeMismatch)
					}
				}
			}
			Some(p)
		},
		None if rotate => None,
		None => store.next.clone(),
	};
	let newer = fin > store.finalized.slot;
	let learns = !rotate && store.next.is_none() && next.is_some();
	if !newer && !learns {
		return Err(Error::Stale)
	}
	let finalized = if newer { Some(u.finalized_header.finalized()?) } else { None };
	Ok(Verified { finalized, rotate, next })
}

impl core::fmt::Debug for Verified {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		f.debug_struct("Verified")
			.field("finalized", &self.finalized)
			.field("rotate", &self.rotate)
			.field("next", &self.next.as_ref().map(|c| c.root))
			.finish()
	}
}

pub fn apply_update(store: &mut EthStore, v: Verified) {
	if v.rotate {
		store.current = store.next.take().expect("rotation requires a known next committee; checked");
	}
	store.next = v.next;
	if let Some(f) = v.finalized {
		store.finalized = f;
	}
}

/// Conversion from the beacon API's JSON (`/eth/v1/beacon/light_client/*`).
#[cfg(feature = "std")]
pub mod json {
	use super::*;
	use serde_json::Value;
	use snowbridge_beacon_primitives::{PublicKey, Signature};
	use sp_core::{H160, U256};

	type R<T> = Result<T, String>;

	fn s<'a>(v: &'a Value, k: &str) -> R<&'a str> {
		v[k].as_str().ok_or_else(|| format!("missing string field `{k}`"))
	}
	fn bytes(v: &Value, k: &str) -> R<Vec<u8>> {
		hex::decode(s(v, k)?.trim_start_matches("0x")).map_err(|e| format!("{k}: {e}"))
	}
	fn fixed<const N: usize>(v: &Value, k: &str) -> R<[u8; N]> {
		bytes(v, k)?.try_into().map_err(|_| format!("{k}: expected {N} bytes"))
	}
	fn h256(v: &Value, k: &str) -> R<H256> {
		Ok(H256(fixed(v, k)?))
	}
	fn num(v: &Value, k: &str) -> R<u64> {
		s(v, k)?.parse().map_err(|e| format!("{k}: {e}"))
	}
	fn branch(v: &Value, k: &str) -> R<Vec<H256>> {
		v[k].as_array()
			.ok_or_else(|| format!("missing array `{k}`"))?
			.iter()
			.map(|x| {
				let b: [u8; 32] = hex::decode(x.as_str().unwrap_or("").trim_start_matches("0x"))
					.ok()
					.and_then(|b| b.try_into().ok())
					.ok_or_else(|| format!("{k}: bad node"))?;
				Ok(H256(b))
			})
			.collect()
	}

	pub fn beacon(v: &Value) -> R<BeaconHeader> {
		Ok(BeaconHeader {
			slot: num(v, "slot")?,
			proposer_index: num(v, "proposer_index")?,
			parent_root: h256(v, "parent_root")?,
			state_root: h256(v, "state_root")?,
			body_root: h256(v, "body_root")?,
		})
	}

	pub fn execution(v: &Value) -> R<ExecutionPayloadHeader> {
		Ok(ExecutionPayloadHeader {
			parent_hash: h256(v, "parent_hash")?,
			fee_recipient: H160(fixed(v, "fee_recipient")?),
			state_root: h256(v, "state_root")?,
			receipts_root: h256(v, "receipts_root")?,
			logs_bloom: bytes(v, "logs_bloom")?,
			prev_randao: h256(v, "prev_randao")?,
			block_number: num(v, "block_number")?,
			gas_limit: num(v, "gas_limit")?,
			gas_used: num(v, "gas_used")?,
			timestamp: num(v, "timestamp")?,
			extra_data: bytes(v, "extra_data")?,
			base_fee_per_gas: U256::from_dec_str(s(v, "base_fee_per_gas")?).map_err(|e| format!("{e:?}"))?,
			block_hash: h256(v, "block_hash")?,
			transactions_root: h256(v, "transactions_root")?,
			withdrawals_root: h256(v, "withdrawals_root")?,
			blob_gas_used: num(v, "blob_gas_used")?,
			excess_blob_gas: num(v, "excess_blob_gas")?,
		})
	}

	pub fn header(v: &Value) -> R<LightClientHeader> {
		Ok(LightClientHeader {
			beacon: beacon(&v["beacon"])?,
			execution: execution(&v["execution"])?,
			execution_branch: branch(v, "execution_branch")?,
		})
	}

	pub fn committee(v: &Value) -> R<Committee> {
		let keys = v["pubkeys"].as_array().ok_or("missing pubkeys")?;
		if keys.len() != COMMITTEE_SIZE {
			return Err(format!("{} committee keys, expected {COMMITTEE_SIZE}", keys.len()))
		}
		let mut c = Committee::default();
		for (i, k) in keys.iter().enumerate() {
			let b = hex::decode(k.as_str().unwrap_or("").trim_start_matches("0x")).map_err(|e| e.to_string())?;
			c.pubkeys[i] = PublicKey(b.try_into().map_err(|_| "pubkey: expected 48 bytes")?);
		}
		c.aggregate_pubkey = PublicKey(fixed(v, "aggregate_pubkey")?);
		Ok(c)
	}

	/// An update or finality update; accepts `{"version", "data"}` or the bare data.
	pub fn update(v: &Value) -> R<Update> {
		let d = if v.get("data").is_some() { &v["data"] } else { v };
		let agg = &d["sync_aggregate"];
		Ok(Update {
			attested_header: header(&d["attested_header"])?,
			next_sync_committee: if d.get("next_sync_committee").is_some() {
				Some((committee(&d["next_sync_committee"])?, branch(d, "next_sync_committee_branch")?))
			} else {
				None
			},
			finalized_header: header(&d["finalized_header"])?,
			finality_branch: branch(d, "finality_branch")?,
			sync_aggregate: Aggregate {
				sync_committee_bits: fixed(agg, "sync_committee_bits")?,
				sync_committee_signature: Signature(fixed(agg, "sync_committee_signature")?),
			},
			signature_slot: num(d, "signature_slot")?,
		})
	}

	pub fn bootstrap(v: &Value) -> R<Bootstrap> {
		let d = if v.get("data").is_some() { &v["data"] } else { v };
		Ok(Bootstrap {
			header: header(&d["header"])?,
			current_sync_committee: committee(&d["current_sync_committee"])?,
			current_sync_committee_branch: branch(d, "current_sync_committee_branch")?,
		})
	}

	/// Network from `/eth/v1/beacon/genesis` and `/eth/v1/config/fork_schedule`.
	/// Forks are counted from genesis (genesis, Altair, Bellatrix, Capella, Deneb,
	/// Electra, Fulu, Gloas…): the supported format runs from the 6th (Electra) to
	/// the 8th (Gloas), whatever the network's version bytes.
	pub fn network(genesis: &Value, schedule: &Value) -> R<Network> {
		let g = &genesis["data"];
		let mut forks = Vec::new();
		for f in schedule["data"].as_array().ok_or("fork_schedule: missing data")? {
			let e = num(f, "epoch")?;
			let v: [u8; 4] = fixed(f, "current_version")?;
			if forks.last().map(|(_, last)| *last) != Some(v) {
				forks.push((e, v));
			}
		}
		const ELECTRA: usize = 5;
		const GLOAS: usize = 7;
		let supported_from_epoch = forks.get(ELECTRA).map(|f| f.0).ok_or("no Electra in the fork schedule")?;
		let unsupported_from_epoch = forks.get(GLOAS).map(|f| f.0).unwrap_or(u64::MAX);
		Ok(Network {
			genesis_validators_root: h256(g, "genesis_validators_root")?,
			genesis_time: num(g, "genesis_time")?,
			forks,
			supported_from_epoch,
			unsupported_from_epoch,
		})
	}
}
