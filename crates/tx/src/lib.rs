//! Quantum Vault transactions for wallets (W1 §5.2): the calls a wallet sends,
//! the runtime's transaction extension, and signed extrinsics, encoded without
//! `qv-runtime` so the browser extension can build them in Wasm.
//!
//! The layout is the runtime's at [`TRANSACTION_VERSION`]: a wallet must refuse to
//! sign when the node reports another `transaction_version` (it would encode
//! calls the runtime reads differently). `runtime/tests/qv_tx.rs` checks every
//! call and both era kinds byte for byte against `qv-runtime`'s own types.
//!
//! Extrinsic: `Compact(len) ‖ 0x84 ‖ MultiAddress::Id(account) ‖ QvSignature ‖
//! extension ‖ call`; the signer signs `call ‖ extension ‖ implicit` (BLAKE2-256
//! of it when longer than 256 bytes) under the FIPS context
//! `quantum-vault/v1/transaction`.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub mod decode;
pub mod outcome;

pub use decode::{decode_call, decode_extrinsic, DecodeError, Decoded, Extrinsic, SignedExtrinsic};

use alloc::vec::Vec;
use codec::{Compact, Encode, Output};
use qv_binding::{Address, Binding, ClassicalSignature, PqPublicKey, PqSignature, H256};

/// Runtime `transaction_version` this layout belongs to.
pub const TRANSACTION_VERSION: u32 = 1;

/// Pallet indices in `construct_runtime`.
pub mod pallet {
	pub const BALANCES: u8 = 4;
	pub const KEY_BINDING: u8 = 8;
}

/// Signed extrinsic, format version 4.
pub(crate) const SIGNED_V4: u8 = 0b1000_0000 | 4;

/// A Quantum Vault account id (BLAKE2-256 of the signer's public key, as
/// `qv_pq_crypto::account_id`).
pub type AccountId = [u8; 32];

/// The calls a wallet sends.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Call {
	/// `Balances::transfer_keep_alive(dest, value)`.
	TransferKeepAlive { dest: AccountId, value: u128 },
	/// `KeyBinding::bind(binding, classical_signature, pq_signature)`.
	Bind { binding: Binding, classical_signature: ClassicalSignature, pq_signature: PqSignature },
	/// `KeyBinding::rotate(address, index, new_key, signature)`.
	Rotate { address: Address, index: u32, new_key: PqPublicKey, signature: PqSignature },
	/// `KeyBinding::revoke(address, index, signature)`.
	Revoke { address: Address, index: u32, signature: PqSignature },
}

/// `MultiAddress::Id(account)`.
fn multi_address(a: &AccountId, out: &mut impl Output) {
	out.push_byte(0);
	out.write(a);
}

impl Encode for Call {
	fn encode_to<O: Output + ?Sized>(&self, out: &mut O) {
		match self {
			Call::TransferKeepAlive { dest, value } => {
				out.write(&[pallet::BALANCES, 3]);
				out.push_byte(0);
				out.write(dest);
				Compact(*value).encode_to(out);
			},
			Call::Bind { binding, classical_signature, pq_signature } => {
				out.write(&[pallet::KEY_BINDING, 0]);
				binding.encode_to(out);
				classical_signature.encode_to(out);
				pq_signature.encode_to(out);
			},
			Call::Rotate { address, index, new_key, signature } => {
				out.write(&[pallet::KEY_BINDING, 1]);
				address.encode_to(out);
				index.encode_to(out);
				new_key.encode_to(out);
				signature.encode_to(out);
			},
			Call::Revoke { address, index, signature } => {
				out.write(&[pallet::KEY_BINDING, 2]);
				address.encode_to(out);
				index.encode_to(out);
				signature.encode_to(out);
			},
		}
	}
}

/// Transaction lifetime (`sp_runtime::generic::Era`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Era {
	Immortal,
	/// `(period, phase)`, as built by [`Era::mortal`].
	Mortal(u64, u64),
}

impl Era {
	/// Valid for about `period` blocks (rounded to a power of two in 4..=65536)
	/// from block `current`, as `sp_runtime::generic::Era::mortal`.
	pub fn mortal(period: u64, current: u64) -> Self {
		let period = period.checked_next_power_of_two().unwrap_or(1 << 16).clamp(4, 1 << 16);
		let phase = current % period;
		let quantize_factor = (period >> 12).max(1);
		Era::Mortal(period, phase / quantize_factor * quantize_factor)
	}

	/// First block of the era containing `current`: its hash goes into the
	/// signed payload.
	pub fn birth(&self, current: u64) -> u64 {
		match self {
			Era::Immortal => 0,
			Era::Mortal(period, phase) => (current.max(*phase) - phase) / period * period + phase,
		}
	}
}

impl Encode for Era {
	fn encode_to<O: Output + ?Sized>(&self, out: &mut O) {
		match self {
			Era::Immortal => out.push_byte(0),
			Era::Mortal(period, phase) => {
				let quantize_factor = (*period >> 12).max(1);
				let encoded = (period.trailing_zeros() - 1).clamp(1, 15) as u16 |
					((phase / quantize_factor) << 4) as u16;
				encoded.encode_to(out);
			},
		}
	}
}

/// What the wallet reads from the node before signing.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TxParams {
	pub nonce: u32,
	pub tip: u128,
	pub era: Era,
	/// Hash of the era's birth block (the genesis hash when immortal).
	pub era_block_hash: H256,
	pub genesis: H256,
	pub spec_version: u32,
	/// Must equal [`TRANSACTION_VERSION`].
	pub transaction_version: u32,
}

/// Explicit part of the runtime's `TxExtension`: `AuthorizeCall`,
/// `CheckNonZeroSender`, `CheckSpecVersion`, `CheckTxVersion`, `CheckGenesis`
/// (all empty), `CheckEra`, `CheckNonce` (compact), `CheckWeight` (empty),
/// `ChargeTransactionPayment` (compact tip), `CheckMetadataHash` (mode 0:
/// disabled), `WeightReclaim` (empty).
fn extension(p: &TxParams, out: &mut Vec<u8>) {
	p.era.encode_to(out);
	Compact(p.nonce).encode_to(out);
	Compact(p.tip).encode_to(out);
	out.push(0);
}

/// Implicit part: spec and transaction version, genesis, era block hash,
/// metadata hash `None`.
fn implicit(p: &TxParams, out: &mut Vec<u8>) {
	p.spec_version.encode_to(out);
	p.transaction_version.encode_to(out);
	p.genesis.encode_to(out);
	p.era_block_hash.encode_to(out);
	out.push(0);
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
	/// The node's runtime has another transaction layout.
	UnsupportedTransactionVersion(u32),
	Signing,
}

/// The bytes the account key signs.
pub fn signing_payload(call: &Call, p: &TxParams) -> Result<Vec<u8>, Error> {
	if p.transaction_version != TRANSACTION_VERSION {
		return Err(Error::UnsupportedTransactionVersion(p.transaction_version))
	}
	let mut v = call.encode();
	extension(p, &mut v);
	implicit(p, &mut v);
	Ok(if v.len() > 256 { qv_binding::blake2_256(&v).to_vec() } else { v })
}

/// The signed extrinsic, ready for `author_submitExtrinsic` (with its compact
/// length prefix). `public` and `signature` in wire encoding (`id ‖ raw`).
pub fn signed_extrinsic(call: &Call, p: &TxParams, public: &[u8], signature: &[u8]) -> Result<Vec<u8>, Error> {
	if p.transaction_version != TRANSACTION_VERSION {
		return Err(Error::UnsupportedTransactionVersion(p.transaction_version))
	}
	let mut body = Vec::with_capacity(public.len() + signature.len() + 256);
	body.push(SIGNED_V4);
	let pk = qv_pq_crypto::PublicKey::from_bytes(public).map_err(|_| Error::Signing)?;
	multi_address(&qv_pq_crypto::account_id(&pk), &mut body);
	// `QvSignature { public, signature }`
	public.encode_to(&mut body);
	signature.encode_to(&mut body);
	extension(p, &mut body);
	call.encode_to(&mut body);
	let mut out = Compact(body.len() as u32).encode();
	out.extend_from_slice(&body);
	Ok(out)
}

/// Sign `call` with `keypair` (deterministic ML-DSA, context `transaction`) and
/// return the extrinsic.
pub fn sign(keypair: &qv_pq_crypto::Keypair, call: &Call, p: &TxParams) -> Result<Vec<u8>, Error> {
	let payload = signing_payload(call, p)?;
	let sig = keypair.sign(&payload, qv_pq_crypto::context::TRANSACTION).map_err(|_| Error::Signing)?;
	signed_extrinsic(call, p, &keypair.public().to_bytes(), &sig.to_bytes())
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn era_encoding_matches_substrate_examples() {
		// mortal(64, 42) = Mortal(64, 42): 5 | (42 << 4) = 0x2a5, little endian.
		let e = Era::mortal(64, 42);
		assert_eq!(e, Era::Mortal(64, 42));
		assert_eq!(e.encode(), [0xa5, 0x02]);
		assert_eq!(e.birth(42), 42);
		assert_eq!(e.birth(100), 42);
		assert_eq!(e.birth(110), 106);
		// 32768 → factor 8; 14 | (2500 << 4) = 40014 = 0x9c4e.
		assert_eq!(Era::mortal(32768, 20000), Era::Mortal(32768, 20000));
		assert_eq!(Era::mortal(32768, 20000).encode(), [0x4e, 0x9c]);
		assert_eq!(Era::Immortal.encode(), [0]);
	}

	#[test]
	fn another_transaction_version_is_refused() {
		let p = TxParams {
			nonce: 0,
			tip: 0,
			era: Era::Immortal,
			era_block_hash: H256::zero(),
			genesis: H256::zero(),
			spec_version: 100,
			transaction_version: 2,
		};
		let call = Call::TransferKeepAlive { dest: [1; 32], value: 1 };
		assert_eq!(signing_payload(&call, &p), Err(Error::UnsupportedTransactionVersion(2)));
	}
}
