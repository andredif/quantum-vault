//! # Checkpoints pallet
//!
//! Step 1 of M3 (`docs/design/M3-checkpoints.md`): an on-chain **Bitcoin header
//! light client**. Anyone can relay headers ([`Pallet::submit_headers`]); the
//! pallet checks them against Bitcoin's consensus rules (proof of work, difficulty
//! retargeting, median time past, version), follows the chain with the most
//! work, and **settles** a block once it is [`Config::SettlementDepth`] blocks
//! deep. Settled blocks are appended to a Merkle Mountain Range (MMR) and
//! recorded as [`Checkpoint`]s: the anchors of M4's proof bundles.
//!
//! The MMR is append-only. A heavier fork that reorganises **below** the
//! settlement depth halts settlement ([`Event::DeepReorgDetected`]) instead of
//! rewriting history; Root resumes it ([`Pallet::resume_settlement`]).
//!
//! Bitcoin's proof of work is SHA-256d, which a quantum computer only speeds up
//! quadratically, so this verification stays sound after Q-day.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub mod attestation;
pub mod btc;
pub mod mainnet;
pub mod mmr;
pub mod weights;

#[cfg(test)]
mod mock;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_attestation;

pub use pallet::*;
pub use weights::WeightInfo;

/// Default attestation interval (settled Bitcoin blocks): about hourly.
pub const DEFAULT_ATTESTATION_INTERVAL: u32 = 6;
/// Attestations are accepted for the latest due checkpoint and this many before it.
pub const ATTESTATION_WINDOW: u32 = 4;

use alloc::vec::Vec;
use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use scale_info::TypeInfo;
use sp_core::{H256, U256};

use btc::Header;

/// A header in the unsettled window.
#[derive(Clone, PartialEq, Eq, Encode, Decode, MaxEncodedLen, TypeInfo, Debug)]
pub struct StoredHeader {
	pub header: Header,
	pub height: u32,
	/// Work since the trusted start (relative: only differences matter for fork choice).
	pub chainwork: U256,
	/// Time of the first block of this header's difficulty epoch, 0 if unknown
	/// (headers below the trusted start).
	pub epoch_start_time: u32,
}

/// A block of the Bitcoin chain, by height and hash (internal byte order).
#[derive(
	Clone, Copy, PartialEq, Eq, Encode, Decode, DecodeWithMemTracking, MaxEncodedLen, TypeInfo, Debug,
)]
pub struct Tip {
	pub height: u32,
	pub hash: H256,
}

/// Quantum Vault's record that a Bitcoin block was settled.
#[derive(
	Clone, PartialEq, Eq, Encode, Decode, DecodeWithMemTracking, MaxEncodedLen, TypeInfo, Debug,
)]
pub struct Checkpoint {
	pub height: u32,
	/// Block hash (internal byte order).
	pub block_hash: H256,
	/// MMR root after appending this block, and the leaf count.
	pub mmr_root: H256,
	pub mmr_size: u64,
	/// Quantum Vault block and timestamp (ms) at which the block was settled, and the
	/// hash of that Quantum Vault block's parent (pins Quantum Vault's history).
	pub observed_at_block: u32,
	pub observed_at_ms: u64,
	pub observed_parent_hash: H256,
}

/// Trusted starting point, set at genesis: 11 consecutive mainnet headers (for the
/// median time past), the last one at a difficulty retarget boundary.
#[derive(Clone, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize)]
pub struct GenesisStart {
	/// Height of the last header.
	pub height: u32,
	/// Consecutive 80-byte headers, oldest first.
	pub headers: Vec<sp_core::Bytes>,
}

sp_api::decl_runtime_apis! {
	/// Read access for relayers, indexers and auditors.
	pub trait CheckpointsApi {
		/// Best (most-work) Bitcoin block known to the pallet.
		fn best_tip() -> Option<Tip>;
		/// Last settled Bitcoin block.
		fn settled_tip() -> Option<Tip>;
		/// Hash of the best chain's block at `height`, while it is in the unsettled
		/// window or is the settled tip; `None` otherwise.
		fn canonical_hash(height: u32) -> Option<H256>;
		/// Checkpoint of a settled height.
		fn checkpoint(height: u32) -> Option<Checkpoint>;
		/// Current MMR root and leaf count.
		fn mmr_root() -> (H256, u64);
		/// Whether settlement is halted after a deep reorganisation.
		fn is_halted() -> bool;
		/// Statement the attestation set signs for a checkpoint height.
		fn attestation_statement(height: u32) -> Option<attestation::CheckpointStatement>;
		/// Current attestation set: id and encoded dual public keys by member index.
		fn attestation_set() -> (u64, Vec<Vec<u8>>);
		/// Attestations of a height: `(member, Quantum Vault block that included it)`.
		fn attestations(height: u32) -> Vec<(u16, u32)>;
		/// Attest every this many settled Bitcoin blocks.
		fn attestation_interval() -> u32;
		/// The statement `member` should sign now, if any (latest due checkpoint).
		fn pending_attestation(member: u16) -> Option<attestation::CheckpointStatement>;
	}
}

#[frame_support::pallet]
pub mod pallet {
	use super::*;
	use crate::btc::{self, Network};
	use frame_support::{
		dispatch::{DispatchErrorWithPostInfo, PostDispatchInfo},
		pallet_prelude::*,
		traits::UnixTime,
	};
	use frame_system::pallet_prelude::*;
	use sp_runtime::traits::UniqueSaturatedInto;

	#[pallet::pallet]
	pub struct Pallet<T>(_);

	#[pallet::config]
	pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
		/// Bitcoin network parameters (`btc::Mainnet` in the runtime).
		type Network: btc::Network;
		/// Wall clock, for the "not more than 2 h in the future" rule.
		type UnixTime: UnixTime;
		/// A block is settled when this many blocks are on top of it.
		#[pallet::constant]
		type SettlementDepth: Get<u32>;
		/// Headers per `submit_headers` call.
		#[pallet::constant]
		type MaxHeadersPerCall: Get<u32>;
		/// Competing headers kept per height (spam bound on forks).
		#[pallet::constant]
		type MaxForksPerHeight: Get<u32>;
		/// Largest attestation set.
		#[pallet::constant]
		type MaxAttesters: Get<u32>;
		type WeightInfo: WeightInfo;
	}

	/// Headers of the unsettled window (plus the 11 below the settled tip, for the
	/// median time past), by hash.
	#[pallet::storage]
	pub type Headers<T> = StorageMap<_, Identity, H256, StoredHeader>;

	/// Hashes of the window headers at each height (forks included), for pruning.
	#[pallet::storage]
	pub type HashesAtHeight<T: Config> =
		StorageMap<_, Twox64Concat, u32, BoundedVec<H256, T::MaxForksPerHeight>, ValueQuery>;

	/// Most-work header compatible with the settled history.
	#[pallet::storage]
	pub type BestTip<T> = StorageValue<_, Tip>;

	/// Last settled block.
	#[pallet::storage]
	pub type SettledTip<T> = StorageValue<_, Tip>;

	/// MMR peaks, highest mountain first.
	#[pallet::storage]
	pub type MmrPeaks<T> = StorageValue<_, BoundedVec<H256, ConstU32<64>>, ValueQuery>;

	/// MMR leaf count.
	#[pallet::storage]
	pub type MmrSize<T> = StorageValue<_, u64, ValueQuery>;

	/// Checkpoints by Bitcoin height (one per settled block; never removed).
	#[pallet::storage]
	pub type Checkpoints<T> = StorageMap<_, Twox64Concat, u32, Checkpoint>;

	/// Settlement halted after a deep reorganisation.
	#[pallet::storage]
	pub type Halted<T> = StorageValue<_, bool, ValueQuery>;

	/// Attestation set id and size; members in [`AttestationMembers`].
	#[pallet::storage]
	pub type AttestationSetInfo<T> = StorageValue<_, (u64, u16), ValueQuery>;

	/// Dual public keys of the attestation set, by member index.
	#[pallet::storage]
	pub type AttestationMembers<T> = StorageMap<_, Twox64Concat, u16, attestation::DualPublicKey>;

	/// Attest every this many settled Bitcoin blocks.
	#[pallet::storage]
	pub type AttestationInterval<T> = StorageValue<_, u32, ValueQuery, DefaultInterval>;

	#[pallet::type_value]
	pub fn DefaultInterval() -> u32 {
		DEFAULT_ATTESTATION_INTERVAL
	}

	/// Attestations by Bitcoin height: `(member, Quantum Vault block that included it)`.
	/// The 12.5 KB signatures stay in the block bodies.
	#[pallet::storage]
	pub type Attestations<T: Config> =
		StorageMap<_, Twox64Concat, u32, BoundedVec<(u16, u32), T::MaxAttesters>, ValueQuery>;

	/// Quantum Vault block in which a checkpoint crossed the 2/3 threshold.
	#[pallet::storage]
	pub type AttestedAt<T> = StorageMap<_, Twox64Concat, u32, u32>;

	#[pallet::genesis_config]
	#[derive(frame_support::DefaultNoBound)]
	pub struct GenesisConfig<T: Config> {
		/// Trusted Bitcoin starting point; `None` leaves the pallet empty.
		pub start: Option<GenesisStart>,
		/// Encoded dual public keys of the attestation set (set id 0).
		pub attestation_members: Vec<sp_core::Bytes>,
		/// Attestation interval; 0 means the default ([`DEFAULT_ATTESTATION_INTERVAL`]).
		pub attestation_interval: u32,
		#[serde(skip)]
		pub _config: core::marker::PhantomData<T>,
	}

	#[pallet::genesis_build]
	impl<T: Config> BuildGenesisConfig for GenesisConfig<T> {
		fn build(&self) {
			if let Some(start) = &self.start {
				Pallet::<T>::initialize(start).expect("invalid checkpoints genesis start");
			}
			let members: Vec<attestation::DualPublicKey> = self
				.attestation_members
				.iter()
				.map(|m| m.0.as_slice().try_into().expect("attestation keys are 2626 bytes"))
				.collect();
			Pallet::<T>::put_attestation_set(0, &members).expect("too many attestation members");
			if self.attestation_interval > 0 {
				AttestationInterval::<T>::put(self.attestation_interval);
			}
		}
	}

	#[pallet::event]
	#[pallet::generate_deposit(pub(super) fn deposit_event)]
	pub enum Event<T: Config> {
		/// Headers stored; `best` is the best tip afterwards.
		HeadersImported { count: u32, best: Tip },
		/// A submitted header was rejected; the ones before it were kept.
		HeaderRejected { index: u32, error: DispatchError },
		/// The best chain switched to another branch.
		Reorg { old_best: Tip, new_best: Tip, depth: u32 },
		/// A block reached the settlement depth and was appended to the MMR.
		BlockSettled { checkpoint: Checkpoint },
		/// A heavier fork conflicts with settled history: settlement is halted.
		DeepReorgDetected { fork_tip: Tip, settled: Tip },
		/// Root resumed settlement.
		SettlementResumed,
		/// A member's dual-signed attestation of a checkpoint was recorded.
		Attestation { height: u32, member: u16 },
		/// More than 2/3 of the attestation set signed the checkpoint.
		CheckpointAttested { height: u32, signers: u16 },
		/// Root replaced the attestation set.
		AttestationSetChanged { set_id: u64, members: u16 },
		/// Root changed the attestation interval.
		AttestationIntervalChanged { interval: u32 },
	}

	#[pallet::error]
	pub enum Error<T> {
		/// The pallet has no trusted starting point.
		NotInitialized,
		/// The parent header is unknown (not relayed yet, or below the window).
		UnknownParent,
		/// The header is already stored.
		Duplicate,
		/// `nBits` is malformed or above the proof-of-work limit.
		BadTarget,
		/// The hash does not meet the target.
		InsufficientWork,
		/// `nBits` differs from the difficulty required at this height.
		BadDifficulty,
		/// The difficulty epoch start is unknown (fork below the trusted start).
		UnknownEpochStart,
		/// Time not after the median of the previous 11 blocks.
		TimeTooOld,
		/// Time more than 2 hours in the future.
		TimeTooNew,
		/// Header version below the network minimum.
		BadVersion,
		/// Too many competing headers at this height.
		TooManyForks,
		/// `resume_settlement` without a halt.
		NotHalted,
		/// Attestation of an unknown source chain.
		UnknownSource,
		/// No attestation is due for this height (not settled, not on the interval,
		/// or older than the attestation window).
		NotDue,
		/// The statement differs from the one derived from the checkpoint.
		StatementMismatch,
		/// The member index is not in the current attestation set.
		UnknownMember,
		/// This member already attested this checkpoint.
		AlreadyAttested,
		/// The dual signature does not verify.
		BadAttestationSignature,
		/// More members than `MaxAttesters`, or none.
		BadAttestationSet,
		/// The interval must be at least 1.
		BadInterval,
	}

	#[pallet::call]
	impl<T: Config> Pallet<T> {
		/// Relay Bitcoin headers, oldest first. Processing stops at the first invalid
		/// header (the earlier ones are kept). Free when the call adds work to the best
		/// chain; otherwise the fee is charged.
		#[pallet::call_index(0)]
		#[pallet::weight(
			T::WeightInfo::submit_headers(headers.len() as u32)
				.saturating_add(T::WeightInfo::settle((headers.len() as u32).max(1)))
		)]
		pub fn submit_headers(
			origin: OriginFor<T>,
			headers: BoundedVec<[u8; btc::HEADER_LEN], T::MaxHeadersPerCall>,
		) -> DispatchResultWithPostInfo {
			ensure_signed(origin)?;
			let best_before = Self::best_work();
			let mut imported = 0u32;
			for (index, raw) in headers.iter().enumerate() {
				match Self::import_header(raw) {
					Ok(()) => imported += 1,
					Err(error) if imported == 0 => {
						return Err(DispatchErrorWithPostInfo {
							post_info: PostDispatchInfo {
								actual_weight: Some(T::WeightInfo::submit_headers(1)),
								pays_fee: Pays::Yes,
							},
							error,
						})
					},
					Err(error) => {
						Self::deposit_event(Event::HeaderRejected { index: index as u32, error });
						break
					},
				}
			}
			// At most one settlement per submitted header (bounded weight); a backlog left by
			// a halt is worked off by the following calls.
			let settled = Self::settle((headers.len() as u32).max(1));
			let best = BestTip::<T>::get().ok_or(Error::<T>::NotInitialized)?;
			Self::deposit_event(Event::HeadersImported { count: imported, best });
			let added_work = Self::best_work() > best_before;
			Ok(PostDispatchInfo {
				actual_weight: Some(
					T::WeightInfo::submit_headers(imported.max(1))
						.saturating_add(T::WeightInfo::settle(settled)),
				),
				pays_fee: if added_work { Pays::No } else { Pays::Yes },
			})
		}

		/// Record a member's dual-signed attestation of a checkpoint.
		///
		/// Submitted as a *general* (unsigned) transaction and authorized by
		/// [`Pallet::authorize_attest`] before it enters the pool: an invalid attestation
		/// never reaches a block, and validators pay no fees.
		#[pallet::call_index(2)]
		#[pallet::weight(T::WeightInfo::attest())]
		#[pallet::authorize(Pallet::<T>::authorize_attest)]
		#[pallet::weight_of_authorize(T::WeightInfo::attest())]
		pub fn attest(
			origin: OriginFor<T>,
			statement: attestation::CheckpointStatement,
			member: u16,
			signature: BoundedVec<u8, ConstU32<{ attestation::SIGNATURE_LEN as u32 }>>,
		) -> DispatchResult {
			frame_system::ensure_authorized(origin)?;
			Self::check_attestation(&statement, member, &signature)?;
			let height = statement.source_height as u32;
			let now: u32 = frame_system::Pallet::<T>::block_number().unique_saturated_into();
			let signers = Attestations::<T>::try_mutate(height, |v| {
				v.try_push((member, now)).map(|_| v.len()).map_err(|_| Error::<T>::BadAttestationSet)
			})?;
			Self::deposit_event(Event::Attestation { height, member });
			let (_, size) = AttestationSetInfo::<T>::get();
			if signers == attestation::threshold(size as usize) {
				AttestedAt::<T>::insert(height, now);
				Self::deposit_event(Event::CheckpointAttested { height, signers: signers as u16 });
			}
			Ok(())
		}

		/// Replace the attestation set (Root). The set id increases.
		#[pallet::call_index(3)]
		#[pallet::weight(T::DbWeight::get().reads_writes(2, 2 + 2 * T::MaxAttesters::get() as u64))]
		pub fn set_attestation_set(
			origin: OriginFor<T>,
			members: BoundedVec<attestation::DualPublicKey, T::MaxAttesters>,
		) -> DispatchResult {
			ensure_root(origin)?;
			let (set_id, _) = AttestationSetInfo::<T>::get();
			Self::put_attestation_set(set_id + 1, &members)?;
			Self::deposit_event(Event::AttestationSetChanged {
				set_id: set_id + 1,
				members: members.len() as u16,
			});
			Ok(())
		}

		/// Change the attestation interval (Root).
		#[pallet::call_index(4)]
		#[pallet::weight(T::DbWeight::get().writes(1))]
		pub fn set_attestation_interval(origin: OriginFor<T>, interval: u32) -> DispatchResult {
			ensure_root(origin)?;
			ensure!(interval >= 1, Error::<T>::BadInterval);
			AttestationInterval::<T>::put(interval);
			Self::deposit_event(Event::AttestationIntervalChanged { interval });
			Ok(())
		}

		/// Resume settlement after a deep reorganisation was reviewed. The MMR is never
		/// rewritten: settlement continues on the branch that extends settled history.
		#[pallet::call_index(1)]
		#[pallet::weight(T::DbWeight::get().reads_writes(1, 1))]
		pub fn resume_settlement(origin: OriginFor<T>) -> DispatchResult {
			ensure_root(origin)?;
			ensure!(Halted::<T>::get(), Error::<T>::NotHalted);
			Halted::<T>::put(false);
			Self::deposit_event(Event::SettlementResumed);
			Ok(())
		}
	}

	impl<T: Config> Pallet<T> {
		fn best_work() -> U256 {
			BestTip::<T>::get()
				.and_then(|t| Headers::<T>::get(t.hash))
				.map(|h| h.chainwork)
				.unwrap_or_default()
		}

		/// Store the trusted start (genesis). Checks linkage only: the start is trusted.
		pub fn initialize(start: &GenesisStart) -> Result<(), &'static str> {
			let n = start.headers.len() as u32;
			if n == 0 || n as usize > btc::MEDIAN_TIME_SPAN || start.height < n - 1 {
				return Err("need 1 to 11 headers");
			}
			if start.height % btc::RETARGET_INTERVAL != 0 && !T::Network::no_retargeting() {
				return Err("the last start header must be at a retarget boundary");
			}
			let mut prev: Option<H256> = None;
			let mut chainwork = U256::zero();
			let mut last = None;
			for (i, raw) in start.headers.iter().enumerate() {
				let raw: &[u8; btc::HEADER_LEN] =
					raw.0.as_slice().try_into().map_err(|_| "headers are 80 bytes")?;
				let header = Header::parse(raw);
				if prev.is_some_and(|p| p != header.prev_blockhash) {
					return Err("start headers are not consecutive");
				}
				let target = btc::target_from_compact(header.bits).ok_or("bad bits")?;
				chainwork = chainwork.saturating_add(btc::work(target));
				let height = start.height + 1 + i as u32 - n;
				let hash = header.hash();
				let is_last = i as u32 == n - 1;
				Headers::<T>::insert(
					hash,
					StoredHeader {
						header,
						height,
						chainwork,
						epoch_start_time: if is_last { header.time } else { 0 },
					},
				);
				HashesAtHeight::<T>::mutate(height, |v| v.try_push(hash))
					.map_err(|_| "MaxForksPerHeight is 0")?;
				prev = Some(hash);
				last = Some((Tip { height, hash }, header));
			}
			let (tip, header) = last.expect("n > 0");
			BestTip::<T>::put(tip);
			Self::append_settled(tip, &header);
			Ok(())
		}

		/// Validate and store one header.
		pub(crate) fn import_header(raw: &[u8; btc::HEADER_LEN]) -> Result<(), DispatchError> {
			let settled = SettledTip::<T>::get().ok_or(Error::<T>::NotInitialized)?;
			let header = Header::parse(raw);
			let hash = header.hash();
			ensure!(!Headers::<T>::contains_key(hash), Error::<T>::Duplicate);
			let parent =
				Headers::<T>::get(header.prev_blockhash).ok_or(Error::<T>::UnknownParent)?;
			let height = parent.height + 1;

			// Proof of work.
			let target = btc::target_from_compact(header.bits).ok_or(Error::<T>::BadTarget)?;
			ensure!(target <= T::Network::pow_limit(), Error::<T>::BadTarget);
			ensure!(btc::hash_to_u256(&hash) <= target, Error::<T>::InsufficientWork);

			// Difficulty.
			let expected_bits = if height % btc::RETARGET_INTERVAL == 0 &&
				!T::Network::no_retargeting()
			{
				ensure!(parent.epoch_start_time != 0, Error::<T>::UnknownEpochStart);
				btc::retarget::<T::Network>(
					parent.header.bits,
					parent.epoch_start_time,
					parent.header.time,
				)
			} else {
				parent.header.bits
			};
			ensure!(header.bits == expected_bits, Error::<T>::BadDifficulty);

			// Time: after the median of the previous 11, at most 2 h in the future.
			let mut times = Vec::with_capacity(btc::MEDIAN_TIME_SPAN);
			let mut cursor = Some(parent.clone());
			while let Some(h) = cursor.take() {
				times.push(h.header.time);
				if times.len() < btc::MEDIAN_TIME_SPAN {
					cursor = Headers::<T>::get(h.header.prev_blockhash);
				}
			}
			ensure!(header.time > btc::median_time_past(&mut times), Error::<T>::TimeTooOld);
			let now = T::UnixTime::now().as_secs();
			ensure!(
				now == 0 || (header.time as u64) <= now + btc::MAX_FUTURE_BLOCK_TIME,
				Error::<T>::TimeTooNew
			);

			ensure!(header.version >= T::Network::min_version(), Error::<T>::BadVersion);

			let stored = StoredHeader {
				header,
				height,
				chainwork: parent.chainwork.saturating_add(btc::work(target)),
				epoch_start_time: if height % btc::RETARGET_INTERVAL == 0 {
					header.time
				} else {
					parent.epoch_start_time
				},
			};
			HashesAtHeight::<T>::try_mutate(height, |v| v.try_push(hash))
				.map_err(|_| Error::<T>::TooManyForks)?;
			Headers::<T>::insert(hash, &stored);

			// Fork choice, restricted to branches that extend settled history.
			let best = BestTip::<T>::get().ok_or(Error::<T>::NotInitialized)?;
			let best_work = Headers::<T>::get(best.hash).map(|h| h.chainwork).unwrap_or_default();
			if stored.chainwork > best_work {
				let tip = Tip { height, hash };
				if Self::ancestor_at(hash, height, settled.height) != Some(settled.hash) {
					if !Halted::<T>::get() {
						Halted::<T>::put(true);
						Self::deposit_event(Event::DeepReorgDetected { fork_tip: tip, settled });
					}
				} else {
					if header.prev_blockhash != best.hash {
						let fork_point = Self::fork_height(hash, best.hash);
						Self::deposit_event(Event::Reorg {
							old_best: best,
							new_best: tip,
							depth: best.height.saturating_sub(fork_point),
						});
					}
					BestTip::<T>::put(tip);
				}
			}
			Ok(())
		}

		/// Ancestor hash of `hash` (at `height`) at `target_height`, if in the window.
		pub(crate) fn ancestor_at(hash: H256, height: u32, target_height: u32) -> Option<H256> {
			if target_height > height {
				return None;
			}
			let mut h = hash;
			for _ in 0..(height - target_height) {
				h = Headers::<T>::get(h)?.header.prev_blockhash;
			}
			Some(h)
		}

		/// Height of the last common ancestor of two window headers.
		fn fork_height(a: H256, b: H256) -> u32 {
			let (Some(mut x), Some(mut y)) = (Headers::<T>::get(a), Headers::<T>::get(b)) else {
				return 0;
			};
			let (mut xh, mut yh) = (a, b);
			while xh != yh {
				if x.height >= y.height {
					xh = x.header.prev_blockhash;
					match Headers::<T>::get(xh) {
						Some(s) => x = s,
						None => return x.height.saturating_sub(1),
					}
				} else {
					yh = y.header.prev_blockhash;
					match Headers::<T>::get(yh) {
						Some(s) => y = s,
						None => return y.height.saturating_sub(1),
					}
				}
			}
			x.height
		}

		/// Settle up to `max` best-chain blocks that are `SettlementDepth` deep, lowest
		/// first. Returns how many.
		pub(crate) fn settle(max: u32) -> u32 {
			if Halted::<T>::get() {
				return 0;
			}
			let (Some(best), Some(settled)) = (BestTip::<T>::get(), SettledTip::<T>::get()) else {
				return 0;
			};
			let target = best.height.saturating_sub(T::SettlementDepth::get());
			if target <= settled.height {
				return 0;
			}
			// Walk back from the best tip, collecting the blocks to settle.
			let mut to_settle = Vec::with_capacity((target - settled.height) as usize);
			let mut cursor = best.hash;
			for height in (settled.height + 1..=best.height).rev() {
				let Some(stored) = Headers::<T>::get(cursor) else { return 0 };
				if height <= target {
					to_settle.push((Tip { height, hash: cursor }, stored.header));
				}
				cursor = stored.header.prev_blockhash;
			}
			debug_assert_eq!(cursor, settled.hash, "best chain extends settled history");
			let mut count = 0;
			for (tip, header) in to_settle.into_iter().rev().take(max as usize) {
				Self::append_settled(tip, &header);
				count += 1;
			}
			count
		}

		/// Append a block to the MMR, record its checkpoint, prune the window.
		fn append_settled(tip: Tip, header: &Header) {
			let leaf = crate::mmr::leaf(tip.height, &tip.hash, &header.merkle_root, header.time);
			let mut peaks: Vec<H256> = MmrPeaks::<T>::get().into_inner();
			let size = crate::mmr::append(&mut peaks, MmrSize::<T>::get(), leaf);
			let root = crate::mmr::root(&peaks, size);
			MmrPeaks::<T>::put(BoundedVec::truncate_from(peaks));
			MmrSize::<T>::put(size);
			SettledTip::<T>::put(tip);
			let checkpoint = Checkpoint {
				height: tip.height,
				block_hash: tip.hash,
				mmr_root: root,
				mmr_size: size,
				observed_at_block: frame_system::Pallet::<T>::block_number().unique_saturated_into(),
				observed_at_ms: T::UnixTime::now().as_millis() as u64,
				observed_parent_hash: H256::from_slice(
					frame_system::Pallet::<T>::parent_hash().as_ref(),
				),
			};
			Checkpoints::<T>::insert(tip.height, &checkpoint);
			Self::deposit_event(Event::BlockSettled { checkpoint });
			// Keep the settled tip and the 10 headers below it (median time past of the
			// next blocks); everything lower, forks included, goes.
			if let Some(prune) = tip.height.checked_sub(btc::MEDIAN_TIME_SPAN as u32) {
				for hash in HashesAtHeight::<T>::take(prune) {
					Headers::<T>::remove(hash);
				}
			}
		}

		/// Replace the attestation set members (no event).
		pub(crate) fn put_attestation_set(
			set_id: u64,
			members: &[attestation::DualPublicKey],
		) -> Result<(), Error<T>> {
			ensure!(members.len() <= T::MaxAttesters::get() as usize, Error::<T>::BadAttestationSet);
			let (_, old_size) = AttestationSetInfo::<T>::get();
			for i in 0..old_size {
				AttestationMembers::<T>::remove(i);
			}
			for (i, m) in members.iter().enumerate() {
				AttestationMembers::<T>::insert(i as u16, m);
			}
			AttestationSetInfo::<T>::put((set_id, members.len() as u16));
			Ok(())
		}

		/// Statement for the checkpoint at `height` under the current set.
		pub fn attestation_statement(height: u32) -> Option<attestation::CheckpointStatement> {
			let cp = Checkpoints::<T>::get(height)?;
			let genesis = frame_system::Pallet::<T>::block_hash(BlockNumberFor::<T>::from(0u32));
			let (set_id, _) = AttestationSetInfo::<T>::get();
			Some(attestation::CheckpointStatement {
				version: attestation::STATEMENT_VERSION,
				qv_genesis: H256::from_slice(genesis.as_ref()),
				source: attestation::SOURCE_BITCOIN,
				source_height: cp.height as u64,
				source_block_hash: cp.block_hash,
				accumulator_root: cp.mmr_root,
				accumulator_size: cp.mmr_size,
				qv_block_number: cp.observed_at_block,
				qv_parent_hash: cp.observed_parent_hash,
				qv_timestamp_ms: cp.observed_at_ms,
				set_id,
			})
		}

		/// Latest checkpoint height that is due for attestation.
		pub fn latest_due_height() -> Option<u32> {
			let settled = SettledTip::<T>::get()?.height;
			let interval = AttestationInterval::<T>::get().max(1);
			Some(settled - settled % interval)
		}

		/// Transaction-pool check of `attest` (see the call).
		pub fn authorize_attest(
			_source: TransactionSource,
			statement: &attestation::CheckpointStatement,
			member: &u16,
			signature: &BoundedVec<u8, ConstU32<{ attestation::SIGNATURE_LEN as u32 }>>,
		) -> TransactionValidityWithRefund {
			Self::check_attestation(statement, *member, signature).map_err(|e| {
				let invalid = match e {
					Error::<T>::NotDue | Error::<T>::AlreadyAttested => InvalidTransaction::Stale,
					Error::<T>::BadAttestationSignature => InvalidTransaction::BadProof,
					Error::<T>::StatementMismatch => InvalidTransaction::Custom(1),
					Error::<T>::UnknownMember => InvalidTransaction::Custom(2),
					_ => InvalidTransaction::Custom(3),
				};
				TransactionValidityError::Invalid(invalid)
			})?;
			let validity = ValidTransaction::with_tag_prefix("QvCheckpointAttestation")
				.priority(TransactionPriority::MAX / 2)
				.and_provides((statement.source, statement.source_height, *member))
				.longevity(64)
				.propagate(true)
				.build()?;
			Ok((validity, Weight::zero()))
		}

		/// Checks shared by the authorization and the dispatch.
		pub(crate) fn check_attestation(
			statement: &attestation::CheckpointStatement,
			member: u16,
			signature: &[u8],
		) -> Result<(), Error<T>> {
			ensure!(statement.source == attestation::SOURCE_BITCOIN, Error::<T>::UnknownSource);
			let height: u32 = statement.source_height.try_into().map_err(|_| Error::<T>::NotDue)?;
			let interval = AttestationInterval::<T>::get().max(1);
			let latest = Self::latest_due_height().ok_or(Error::<T>::NotDue)?;
			// Due: on the interval, settled, and among the last ATTESTATION_WINDOW due
			// heights (older checkpoints are covered by later MMR roots).
			ensure!(
				height % interval == 0 &&
					height <= latest &&
					height >= latest.saturating_sub(interval.saturating_mul(ATTESTATION_WINDOW)),
				Error::<T>::NotDue
			);
			let expected = Self::attestation_statement(height).ok_or(Error::<T>::NotDue)?;
			ensure!(*statement == expected, Error::<T>::StatementMismatch);
			let key = AttestationMembers::<T>::get(member).ok_or(Error::<T>::UnknownMember)?;
			ensure!(
				!Attestations::<T>::get(height).iter().any(|(m, _)| *m == member),
				Error::<T>::AlreadyAttested
			);
			ensure!(
				qv_pq_substrate::consensus::attestation::verify(&key, &statement.encode(), signature),
				Error::<T>::BadAttestationSignature
			);
			Ok(())
		}

		/// The statement `member` should sign now, if any.
		pub fn pending_attestation(member: u16) -> Option<attestation::CheckpointStatement> {
			AttestationMembers::<T>::get(member)?;
			let height = Self::latest_due_height()?;
			if Attestations::<T>::get(height).iter().any(|(m, _)| *m == member) {
				return None
			}
			Self::attestation_statement(height)
		}

		/// Current attestation set, as the runtime API returns it.
		pub fn attestation_set() -> (u64, Vec<Vec<u8>>) {
			let (set_id, size) = AttestationSetInfo::<T>::get();
			let members = (0..size)
				.filter_map(|i| AttestationMembers::<T>::get(i).map(|k| k.to_vec()))
				.collect();
			(set_id, members)
		}

		/// Hash of the best chain at `height`, within the window.
		pub fn canonical_hash(height: u32) -> Option<H256> {
			let best = BestTip::<T>::get()?;
			Self::ancestor_at(best.hash, best.height, height)
		}

		/// Current MMR root and size.
		pub fn mmr_root() -> (H256, u64) {
			let size = MmrSize::<T>::get();
			(crate::mmr::root(&MmrPeaks::<T>::get(), size), size)
		}
	}
}
