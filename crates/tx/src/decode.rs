//! Decoding of extrinsics, the inverse of the encoder (W2 §7.1): read a block's
//! extrinsics (to find a `bind` for a proof), or show what a signed extrinsic
//! does before relaying it.
//!
//! Signed extrinsics carry the layout of [`TRANSACTION_VERSION`](crate::TRANSACTION_VERSION)
//! (`runtime/tests/qv_tx.rs` checks the decoder on every call, both eras and the
//! runtime's own inherents). Calls the wallets do not send decode as
//! [`Decoded::Other`] with their pallet and call index; extrinsics of an unknown
//! format version are refused.
//!
//! Decoding does **not** verify the signature: [`SignedExtrinsic::verify`] does,
//! given the chain parameters the signature commits to.

use crate::{AccountId, Call, Era, TxParams, SIGNED_V4};
use alloc::vec::Vec;
use codec::{Compact, Decode, Input};
use qv_binding::{Address, Binding, ClassicalSignature, PqPublicKey, PqSignature};

/// Bare (unsigned) extrinsics: format versions 4 and 5. Inherents are bare.
const BARE_V4: u8 = 4;
const BARE_V5: u8 = 5;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DecodeError {
	/// The compact length prefix does not match the bytes.
	Length,
	/// An extrinsic format this decoder does not read (signed v5 "general"
	/// extrinsics, or anything newer).
	Version(u8),
	/// The signer is not `MultiAddress::Id`.
	Address,
	Signature,
	Extension,
	/// A call of the wallets (balances transfer, key binding) whose arguments
	/// do not decode.
	Call,
	/// Bytes left after the call.
	Trailing,
}

impl core::fmt::Display for DecodeError {
	fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
		match self {
			DecodeError::Length => f.write_str("the length prefix does not match"),
			DecodeError::Version(v) => write!(f, "unsupported extrinsic format 0x{v:02x}"),
			DecodeError::Address => f.write_str("the signer is not an account id"),
			DecodeError::Signature => f.write_str("undecodable signature"),
			DecodeError::Extension => f.write_str("undecodable transaction extension"),
			DecodeError::Call => f.write_str("undecodable call"),
			DecodeError::Trailing => f.write_str("bytes left after the call"),
		}
	}
}

/// A call, decoded.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Decoded {
	/// One of the calls the wallets send.
	Known(Call),
	/// Any other call: pallet index, call index, and the call's full encoding.
	Other { pallet: u8, call: u8, bytes: Vec<u8> },
}

/// The extension fields a signer chose (the rest are implied by the chain).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SignedExtrinsic {
	/// The `MultiAddress::Id` of the extrinsic.
	pub signer: AccountId,
	/// `QvSignature::public`, wire encoding (`id ‖ raw`).
	pub public: Vec<u8>,
	/// `QvSignature::signature`, wire encoding (`id ‖ raw`).
	pub signature: Vec<u8>,
	pub era: Era,
	pub nonce: u32,
	pub tip: u128,
	/// `CheckMetadataHash` mode (0: disabled, the only mode the wallets use).
	pub metadata_hash_mode: u8,
	pub call: Decoded,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Extrinsic {
	/// Unsigned: inherents (timestamp, checkpoints…) and unsigned transactions.
	Bare(Decoded),
	Signed(SignedExtrinsic),
}

impl Extrinsic {
	pub fn call(&self) -> &Decoded {
		match self {
			Extrinsic::Bare(c) => c,
			Extrinsic::Signed(s) => &s.call,
		}
	}
}

fn read<T: Decode>(input: &mut &[u8], e: DecodeError) -> Result<T, DecodeError> {
	T::decode(input).map_err(|_| e)
}

/// `sp_runtime::generic::Era`, as `Era::decode` (refuses what it refuses).
pub fn decode_era(input: &mut &[u8]) -> Result<Era, DecodeError> {
	let first = input.read_byte().map_err(|_| DecodeError::Extension)?;
	if first == 0 {
		return Ok(Era::Immortal)
	}
	let encoded = first as u64 + ((input.read_byte().map_err(|_| DecodeError::Extension)? as u64) << 8);
	let period = 2u64 << (encoded % (1 << 4));
	let quantize_factor = (period >> 12).max(1);
	let phase = (encoded >> 4) * quantize_factor;
	if period >= 4 && phase < period {
		Ok(Era::Mortal(period, phase))
	} else {
		Err(DecodeError::Extension)
	}
}

/// A call's encoding (no length prefix): the wallets' calls in full, others by
/// index.
pub fn decode_call(bytes: &[u8]) -> Result<Decoded, DecodeError> {
	use crate::pallet::{BALANCES, KEY_BINDING};
	let (pallet, call) = match bytes {
		[p, c, ..] => (*p, *c),
		_ => return Err(DecodeError::Call),
	};
	let other = || Decoded::Other { pallet, call, bytes: bytes.to_vec() };
	let mut i = &bytes[2..];
	let known = match (pallet, call) {
		(BALANCES, 3) => {
			// `MultiAddress::Id` only; other address kinds are not wallet calls.
			if i.first() != Some(&0) {
				return Ok(other())
			}
			i = &i[1..];
			let dest: AccountId = read(&mut i, DecodeError::Call)?;
			let value = read::<Compact<u128>>(&mut i, DecodeError::Call)?.0;
			Call::TransferKeepAlive { dest, value }
		},
		(KEY_BINDING, 0) => Call::Bind {
			binding: read::<Binding>(&mut i, DecodeError::Call)?,
			classical_signature: read::<ClassicalSignature>(&mut i, DecodeError::Call)?,
			pq_signature: read::<PqSignature>(&mut i, DecodeError::Call)?,
		},
		(KEY_BINDING, 1) => Call::Rotate {
			address: read::<Address>(&mut i, DecodeError::Call)?,
			index: read(&mut i, DecodeError::Call)?,
			new_key: read::<PqPublicKey>(&mut i, DecodeError::Call)?,
			signature: read::<PqSignature>(&mut i, DecodeError::Call)?,
		},
		(KEY_BINDING, 2) => Call::Revoke {
			address: read::<Address>(&mut i, DecodeError::Call)?,
			index: read(&mut i, DecodeError::Call)?,
			signature: read::<PqSignature>(&mut i, DecodeError::Call)?,
		},
		_ => return Ok(other()),
	};
	if !i.is_empty() {
		return Err(DecodeError::Trailing)
	}
	Ok(Decoded::Known(known))
}

/// An extrinsic as found in a block body or given to `author_submitExtrinsic`
/// (with its compact length prefix).
pub fn decode_extrinsic(bytes: &[u8]) -> Result<Extrinsic, DecodeError> {
	let mut i = bytes;
	let len = read::<Compact<u32>>(&mut i, DecodeError::Length)?.0 as usize;
	if len != i.len() {
		return Err(DecodeError::Length)
	}
	let version = i.read_byte().map_err(|_| DecodeError::Length)?;
	match version {
		BARE_V4 | BARE_V5 => Ok(Extrinsic::Bare(decode_call(i)?)),
		SIGNED_V4 => {
			if i.read_byte().map_err(|_| DecodeError::Address)? != 0 {
				return Err(DecodeError::Address)
			}
			let signer: AccountId = read(&mut i, DecodeError::Address)?;
			let public: Vec<u8> = read(&mut i, DecodeError::Signature)?;
			let signature: Vec<u8> = read(&mut i, DecodeError::Signature)?;
			let era = decode_era(&mut i)?;
			let nonce = read::<Compact<u32>>(&mut i, DecodeError::Extension)?.0;
			let tip = read::<Compact<u128>>(&mut i, DecodeError::Extension)?.0;
			let metadata_hash_mode = i.read_byte().map_err(|_| DecodeError::Extension)?;
			if metadata_hash_mode > 1 {
				return Err(DecodeError::Extension)
			}
			let call = decode_call(i)?;
			Ok(Extrinsic::Signed(SignedExtrinsic { signer, public, signature, era, nonce, tip, metadata_hash_mode, call }))
		},
		v => Err(DecodeError::Version(v)),
	}
}

impl SignedExtrinsic {
	/// The runtime's checks of the signature, given the chain parameters it
	/// commits to (`p.nonce`, `p.tip` and `p.era` are taken from the extrinsic):
	/// the signer is the account of the public key, and the ML-DSA signature
	/// verifies over the signing payload (context `transaction`). Only for the
	/// wallets' calls with metadata hash disabled; anything else is `false`.
	pub fn verify(&self, chain: &TxParams) -> bool {
		let Decoded::Known(call) = &self.call else { return false };
		if self.metadata_hash_mode != 0 {
			return false
		}
		let (Ok(pk), Ok(sig)) =
			(qv_pq_crypto::PublicKey::from_bytes(&self.public), qv_pq_crypto::Signature::from_bytes(&self.signature))
		else {
			return false
		};
		if qv_pq_crypto::account_id(&pk) != self.signer {
			return false
		}
		let p = TxParams { nonce: self.nonce, tip: self.tip, era: self.era, ..chain.clone() };
		match crate::signing_payload(call, &p) {
			Ok(payload) => pk.verify(&payload, qv_pq_crypto::context::TRANSACTION, &sig).is_ok(),
			Err(_) => false,
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use codec::Encode;
	use qv_binding::H256;

	#[test]
	fn eras_round_trip() {
		for e in [Era::Immortal, Era::mortal(64, 42), Era::mortal(4, 3), Era::mortal(65_536, 9_999_999), Era::mortal(32768, 20000)] {
			assert_eq!(decode_era(&mut &e.encode()[..]), Ok(e));
		}
		// Period 2 (encoded 0) is refused, as by Substrate.
		assert_eq!(decode_era(&mut &[0x10u8, 0x00][..]).unwrap_err(), DecodeError::Extension);
	}

	#[test]
	fn signed_transfer_round_trips_and_verifies() {
		let kp = qv_pq_crypto::Keypair::from_seed(qv_pq_crypto::SigAlgorithm::MlDsa65, &[7; 32]);
		let p = TxParams {
			nonce: 5,
			tip: 1,
			era: Era::mortal(64, 1000),
			era_block_hash: H256::repeat_byte(2),
			genesis: H256::repeat_byte(1),
			spec_version: 100,
			transaction_version: crate::TRANSACTION_VERSION,
		};
		let call = Call::TransferKeepAlive { dest: [3; 32], value: 1_000_000 };
		let xt = crate::sign(&kp, &call, &p).unwrap();
		let Extrinsic::Signed(s) = decode_extrinsic(&xt).unwrap() else { panic!("signed") };
		assert_eq!(s.call, Decoded::Known(call));
		assert_eq!((s.nonce, s.tip, s.era), (5, 1, p.era));
		assert_eq!(s.signer, qv_pq_crypto::account_id(kp.public()));
		assert!(s.verify(&p));
		assert!(!s.verify(&TxParams { genesis: H256::repeat_byte(9), ..p.clone() }));
		let mut t = s.clone();
		t.signer[0] ^= 1;
		assert!(!t.verify(&p));
		// Truncated, extended, wrong prefix.
		assert_eq!(decode_extrinsic(&xt[..xt.len() - 1]), Err(DecodeError::Length));
		let mut longer = xt.clone();
		longer.push(0);
		assert_eq!(decode_extrinsic(&longer), Err(DecodeError::Length));
	}

	#[test]
	fn other_calls_and_versions() {
		// Timestamp::set(now), bare v4.
		let mut body = vec![BARE_V4, 1, 0];
		Compact(1_797_300_000_000u64).encode_to(&mut body);
		let xt = [Compact(body.len() as u32).encode(), body].concat();
		assert_eq!(decode_extrinsic(&xt).unwrap().call(), &Decoded::Other { pallet: 1, call: 0, bytes: xt[2..].to_vec() });
		// Signed v5 (general) is refused.
		assert_eq!(decode_extrinsic(&[16, 0b0100_0101, 0, 1, 0]), Err(DecodeError::Version(0x45)));
		// A bind with garbage arguments is an error, not "other".
		assert_eq!(decode_call(&[8, 0, 1, 2]), Err(DecodeError::Call));
	}
}
