//! # Key bindings (M4, `docs/design/M4-key-bindings.md`)
//!
//! The owner of a Bitcoin, Ethereum or Solana address binds it to a post-quantum
//! key (dual ML-DSA-87 + SLH-DSA): the address's classical key signs a
//! human-readable statement in its chain's standard message format (BIP-137,
//! EIP-191, Solana `signMessage`), the post-quantum key signs the same statement,
//! and the binding is anchored to the latest M3 checkpoints of the three chains.
//!
//! * Conflicts are recorded, never overwritten: a second key for an address marks
//!   it `disputed` and keeps both, each with its block and anchors.
//! * Rotation and revocation are signed by the bound post-quantum key alone, so
//!   they keep working after Q-day.
//! * Root sets a cutoff per chain, after which classical signatures are no longer
//!   accepted for new bindings of that chain.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub mod binding;
pub mod weights;

pub use binding::{Address, Anchor, Binding, Chain, ClassicalSignature, PqPublicKey, PqSignature};
pub use pallet::*;
pub use weights::WeightInfo;

use alloc::vec::Vec;
use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use scale_info::TypeInfo;
use sp_core::H256;

/// The checkpoints a binding can be anchored to (implemented by the runtime over
/// `pallet-checkpoints`).
pub trait AnchorProvider {
	/// MMR root recorded with the checkpoint of `source` at `height` (or slot).
	fn mmr_root(source: u8, height: u64) -> Option<H256>;
	/// Latest checkpoint of `source`: `(height, MMR root)`.
	fn latest(source: u8) -> Option<(u64, H256)>;
}

#[derive(Clone, Copy, PartialEq, Eq, Encode, Decode, DecodeWithMemTracking, MaxEncodedLen, TypeInfo, Debug)]
pub enum Status {
	Active,
	/// Replaced by binding `to` of the same address (signed by this key).
	Rotated { to: u32 },
	/// Revoked by its own key.
	Revoked,
}

/// One recorded binding of an address.
#[derive(Clone, PartialEq, Eq, Encode, Decode, TypeInfo, Debug)]
pub struct BindingRecord {
	pub pq_public_key: PqPublicKey,
	pub pq_key_id: H256,
	/// Quantum Vault block and time of the binding ("not after").
	pub block: u32,
	pub timestamp_ms: u64,
	/// Checkpoints the binding was anchored to ("not before").
	pub anchors: Vec<Anchor>,
	/// `true` if made with the address's classical key; `false` for a rotation.
	pub classical: bool,
	/// Index of the binding this one rotated from.
	pub rotated_from: Option<u32>,
	pub status: Status,
}

/// Per-address summary.
#[derive(Clone, Copy, PartialEq, Eq, Encode, Decode, MaxEncodedLen, TypeInfo, Debug, Default)]
pub struct AddressInfo {
	/// Records so far (indices `0..count`).
	pub count: u32,
	/// Nonce the next binding, rotation or revocation must carry.
	pub nonce: u32,
	/// A classical binding to a different key was made while one was active. It
	/// stays set (history): whether the address is disputed *now* is whether its
	/// active records carry more than one key.
	pub disputed: bool,
}

sp_api::decl_runtime_apis! {
	pub trait KeyBindingApi {
		/// Summary and every record of an address.
		fn address_info(address: Address) -> AddressInfo;
		fn bindings(address: Address) -> Vec<BindingRecord>;
		/// What a wallet needs to build a binding: Quantum Vault genesis, the
		/// address's nonce, and the latest checkpoint of each source as anchors.
		fn binding_template(address: Address) -> (H256, u32, Vec<Anchor>);
		/// The text the classical key must sign for `binding`.
		fn binding_text(binding: Binding) -> Vec<u8>;
		/// Cutoff block of a chain, if set.
		fn cutoff(chain: Chain) -> Option<u32>;
	}
}

#[frame_support::pallet]
pub mod pallet {
	use super::*;
	use frame_support::pallet_prelude::*;
	use frame_system::pallet_prelude::*;
	use frame_support::traits::UnixTime as _;
	use sp_runtime::traits::UniqueSaturatedInto;

	#[pallet::pallet]
	pub struct Pallet<T>(_);

	#[pallet::config]
	pub trait Config: frame_system::Config<RuntimeEvent: From<Event<Self>>> {
		type Anchors: AnchorProvider;
		type UnixTime: frame_support::traits::UnixTime;
		type WeightInfo: WeightInfo;
	}

	/// Records of an address, by index.
	#[pallet::storage]
	#[pallet::unbounded]
	pub type Bindings<T> = StorageDoubleMap<_, Blake2_128Concat, Address, Twox64Concat, u32, BindingRecord>;

	#[pallet::storage]
	pub type Addresses<T> = StorageMap<_, Blake2_128Concat, Address, AddressInfo, ValueQuery>;

	/// From this Quantum Vault block on, classical signatures of a chain are no
	/// longer accepted for new bindings (quantum cutoff).
	#[pallet::storage]
	pub type Cutoffs<T> = StorageMap<_, Twox64Concat, Chain, u32>;

	#[pallet::event]
	#[pallet::generate_deposit(pub(super) fn deposit_event)]
	pub enum Event<T: Config> {
		/// An address was bound to a post-quantum key.
		Bound { address: Address, index: u32, pq_key_id: H256 },
		/// The address already had an active binding to another key: both are kept.
		Disputed { address: Address, index: u32 },
		Rotated { address: Address, from: u32, to: u32, pq_key_id: H256 },
		Revoked { address: Address, index: u32 },
		CutoffSet { chain: Chain, block: Option<u32> },
	}

	#[pallet::error]
	pub enum Error<T> {
		/// Version or Quantum Vault genesis do not match.
		BadBinding,
		/// The nonce is not the address's current one.
		BadNonce,
		/// The chain's quantum cutoff has passed: no new classical bindings.
		CutoffPassed,
		/// An anchor does not match a recorded checkpoint.
		BadAnchor,
		/// The classical signature is not of the address's kind.
		WrongSignatureScheme,
		/// The classical signature does not verify.
		BadClassicalSignature,
		/// The classical signature is valid but for another address.
		WrongAddress,
		/// The post-quantum signature does not verify (or the key is malformed).
		BadPqSignature,
		/// This key is already actively bound to the address (bind or rotate).
		AlreadyBound,
		/// No such binding, or it is not active.
		NotActive,
	}

	#[pallet::call]
	impl<T: Config> Pallet<T> {
		/// Bind `binding.address` to `binding.pq_public_key`, signed by both keys.
		#[pallet::call_index(0)]
		#[pallet::weight(T::WeightInfo::bind())]
		pub fn bind(
			origin: OriginFor<T>,
			binding: Binding,
			classical_signature: ClassicalSignature,
			pq_signature: PqSignature,
		) -> DispatchResult {
			ensure_signed(origin)?;
			let address = binding.address;
			let info = Addresses::<T>::get(address);
			ensure!(binding.version == binding::VERSION && binding.qv_genesis == Self::genesis(), Error::<T>::BadBinding);
			ensure!(binding.nonce == info.nonce, Error::<T>::BadNonce);
			if let Some(cutoff) = Cutoffs::<T>::get(address.chain()) {
				ensure!(Self::now() < cutoff, Error::<T>::CutoffPassed);
			}
			for (source, height, root) in binding.anchors.iter() {
				ensure!(T::Anchors::mmr_root(*source, *height) == Some(*root), Error::<T>::BadAnchor);
			}
			binding::verify_classical(&address, &binding.text(), &classical_signature).map_err(|e| match e {
				binding::ClassicalError::WrongScheme => Error::<T>::WrongSignatureScheme,
				binding::ClassicalError::BadSignature => Error::<T>::BadClassicalSignature,
				binding::ClassicalError::WrongAddress => Error::<T>::WrongAddress,
			})?;
			ensure!(
				binding::verify_pq(&binding.pq_public_key, &binding.pq_message(), &pq_signature),
				Error::<T>::BadPqSignature
			);
			let key_id = binding.pq_key_id();
			let mut disputed = false;
			for (_, r) in Bindings::<T>::iter_prefix(address) {
				if r.status == Status::Active {
					ensure!(r.pq_key_id != key_id, Error::<T>::AlreadyBound);
					disputed = true;
				}
			}
			let index = info.count;
			Self::insert(address, index, &binding.pq_public_key, binding.anchors.to_vec(), true, None);
			Addresses::<T>::insert(
				address,
				AddressInfo { count: index + 1, nonce: info.nonce + 1, disputed: info.disputed || disputed },
			);
			Self::deposit_event(Event::Bound { address, index, pq_key_id: key_id });
			if disputed {
				Self::deposit_event(Event::Disputed { address, index });
			}
			Ok(())
		}

		/// Replace active binding `index` by `new_key`, signed by the bound key over
		/// [`binding::rotate_message`]. No classical signature: works after Q-day.
		#[pallet::call_index(1)]
		#[pallet::weight(T::WeightInfo::rotate())]
		pub fn rotate(
			origin: OriginFor<T>,
			address: Address,
			index: u32,
			new_key: PqPublicKey,
			signature: PqSignature,
		) -> DispatchResult {
			ensure_signed(origin)?;
			let mut record = Bindings::<T>::get(address, index).ok_or(Error::<T>::NotActive)?;
			ensure!(record.status == Status::Active, Error::<T>::NotActive);
			let info = Addresses::<T>::get(address);
			let msg = binding::rotate_message(&Self::genesis(), &address, index, &new_key, info.nonce);
			ensure!(binding::verify_pq(&record.pq_public_key, &msg, &signature), Error::<T>::BadPqSignature);
			ensure!(new_key.len() == binding::PQ_PUBLIC_LEN as usize, Error::<T>::BadPqSignature);
			// The new key must not already be actively bound to the address (it would
			// leave two active records of one key, e.g. rotating into a disputing key).
			let new_id = binding::key_id(&new_key);
			ensure!(
				!Bindings::<T>::iter_prefix(address).any(|(_, r)| r.status == Status::Active && r.pq_key_id == new_id),
				Error::<T>::AlreadyBound
			);
			let to = info.count;
			record.status = Status::Rotated { to };
			Bindings::<T>::insert(address, index, record);
			let anchors = Self::latest_anchors();
			Self::insert(address, to, &new_key, anchors, false, Some(index));
			Addresses::<T>::insert(address, AddressInfo { count: to + 1, nonce: info.nonce + 1, ..info });
			Self::deposit_event(Event::Rotated { address, from: index, to, pq_key_id: binding::key_id(&new_key) });
			Ok(())
		}

		/// Revoke active binding `index`, signed by its key over
		/// [`binding::revoke_message`].
		#[pallet::call_index(2)]
		#[pallet::weight(T::WeightInfo::rotate())]
		pub fn revoke(origin: OriginFor<T>, address: Address, index: u32, signature: PqSignature) -> DispatchResult {
			ensure_signed(origin)?;
			let mut record = Bindings::<T>::get(address, index).ok_or(Error::<T>::NotActive)?;
			ensure!(record.status == Status::Active, Error::<T>::NotActive);
			let info = Addresses::<T>::get(address);
			let msg = binding::revoke_message(&Self::genesis(), &address, index, info.nonce);
			ensure!(binding::verify_pq(&record.pq_public_key, &msg, &signature), Error::<T>::BadPqSignature);
			record.status = Status::Revoked;
			Bindings::<T>::insert(address, index, record);
			Addresses::<T>::insert(address, AddressInfo { nonce: info.nonce + 1, ..info });
			Self::deposit_event(Event::Revoked { address, index });
			Ok(())
		}

		/// Set (or clear) a chain's quantum cutoff block (Root).
		#[pallet::call_index(3)]
		#[pallet::weight(T::DbWeight::get().writes(1))]
		pub fn set_cutoff(origin: OriginFor<T>, chain: Chain, block: Option<u32>) -> DispatchResult {
			ensure_root(origin)?;
			match block {
				Some(b) => Cutoffs::<T>::insert(chain, b),
				None => Cutoffs::<T>::remove(chain),
			}
			Self::deposit_event(Event::CutoffSet { chain, block });
			Ok(())
		}
	}

	impl<T: Config> Pallet<T> {
		pub fn genesis() -> H256 {
			let h = frame_system::Pallet::<T>::block_hash(BlockNumberFor::<T>::from(0u32));
			H256::from_slice(h.as_ref())
		}

		fn now() -> u32 {
			frame_system::Pallet::<T>::block_number().unique_saturated_into()
		}

		/// The latest checkpoint of each source, as anchors.
		pub fn latest_anchors() -> Vec<Anchor> {
			[1u8, 2, 3]
				.into_iter()
				.filter_map(|s| T::Anchors::latest(s).map(|(h, r)| (s, h, r)))
				.collect()
		}

		fn insert(
			address: Address,
			index: u32,
			key: &PqPublicKey,
			anchors: Vec<Anchor>,
			classical: bool,
			rotated_from: Option<u32>,
		) {
			Bindings::<T>::insert(
				address,
				index,
				BindingRecord {
					pq_public_key: key.clone(),
					pq_key_id: binding::key_id(key),
					block: Self::now(),
					timestamp_ms: T::UnixTime::now().as_millis() as u64,
					anchors,
					classical,
					rotated_from,
					status: Status::Active,
				},
			);
		}

		pub fn bindings(address: Address) -> Vec<BindingRecord> {
			let n = Addresses::<T>::get(address).count;
			(0..n).filter_map(|i| Bindings::<T>::get(address, i)).collect()
		}

		pub fn binding_template(address: Address) -> (H256, u32, Vec<Anchor>) {
			(Self::genesis(), Addresses::<T>::get(address).nonce, Self::latest_anchors())
		}
	}
}
