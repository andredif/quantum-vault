//! Quantum Vault key-binding format (M4, `docs/design/M4-key-bindings.md`): what a
//! binding is, the text the classical key signs, the messages the post-quantum
//! key signs, address encodings, and the signature checks.
//!
//! Shared by `pallet-key-binding` (which re-exports it as `binding` and verifies
//! through the Substrate host functions) and the wallets (CLI, browser extension
//! in Wasm), which verify with [`pure::PureVerifier`]: the same libraries the host
//! functions use, so a wallet and the chain reach the same verdict. Nothing here
//! calls `sp-io`, so the crate builds for `wasm32-unknown-unknown` in a browser.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

use alloc::{format, string::String, vec::Vec};
pub use bounded_collections::{BoundedVec, ConstU32};
use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
pub use primitive_types::H256;
use scale_info::TypeInfo;
use sha2::Digest as _;

#[cfg(feature = "pure")]
pub mod pure;

/// Binding format version.
pub const VERSION: u8 = 1;
/// Dual ML-DSA-87 + SLH-DSA-SHAKE-128s public key and signature sizes.
pub const PQ_PUBLIC_LEN: u32 = 2626;
pub const PQ_SIGNATURE_LEN: u32 = 12485;
/// At most one anchor per checkpoint source.
pub const MAX_ANCHORS: u32 = 3;
/// Domains of the post-quantum messages (the FIPS context is `key-binding`).
pub const BIND_DOMAIN: &[u8] = b"quantum-vault/v1/key-binding";
pub const ROTATE_DOMAIN: &[u8] = b"quantum-vault/v1/key-binding-rotate";
pub const REVOKE_DOMAIN: &[u8] = b"quantum-vault/v1/key-binding-revoke";

pub type PqPublicKey = BoundedVec<u8, ConstU32<PQ_PUBLIC_LEN>>;
pub type PqSignature = BoundedVec<u8, ConstU32<PQ_SIGNATURE_LEN>>;

#[derive(Clone, Copy, PartialEq, Eq, Encode, Decode, DecodeWithMemTracking, MaxEncodedLen, TypeInfo, Debug)]
pub enum Chain {
	Bitcoin,
	Ethereum,
	Solana,
}

impl Chain {
	pub fn name(&self) -> &'static str {
		match self {
			Chain::Bitcoin => "bitcoin",
			Chain::Ethereum => "ethereum",
			Chain::Solana => "solana",
		}
	}
	/// Checkpoint source id (M3).
	pub fn source(&self) -> u8 {
		match self {
			Chain::Bitcoin => 1,
			Chain::Ethereum => 2,
			Chain::Solana => 3,
		}
	}
}

/// A bindable address.
#[derive(Clone, Copy, PartialEq, Eq, Encode, Decode, DecodeWithMemTracking, MaxEncodedLen, TypeInfo, Debug)]
pub enum Address {
	/// Bitcoin P2WPKH (`bc1q…`): HASH160 of the compressed public key.
	BtcP2wpkh([u8; 20]),
	/// Bitcoin P2PKH (`1…`): HASH160 of the public key.
	BtcP2pkh([u8; 20]),
	/// Ethereum externally owned account (`0x…`).
	Eth([u8; 20]),
	/// Solana system account: the Ed25519 public key.
	Sol([u8; 32]),
}

impl Address {
	pub fn chain(&self) -> Chain {
		match self {
			Address::BtcP2wpkh(_) | Address::BtcP2pkh(_) => Chain::Bitcoin,
			Address::Eth(_) => Chain::Ethereum,
			Address::Sol(_) => Chain::Solana,
		}
	}

	/// The address as its chain writes it.
	pub fn to_text(&self) -> String {
		match self {
			Address::BtcP2wpkh(h) => bech32_segwit_v0("bc", h),
			Address::BtcP2pkh(h) => {
				let mut v = Vec::with_capacity(25);
				v.push(0x00);
				v.extend_from_slice(h);
				let check = sha256d(&v);
				v.extend_from_slice(&check[..4]);
				bs58::encode(v).into_string()
			},
			Address::Eth(a) => eip55(a),
			Address::Sol(k) => bs58::encode(k).into_string(),
		}
	}
}

/// Checkpoint a binding is anchored to: `(source, height or slot, MMR root)`.
pub type Anchor = (u8, u64, H256);

/// The statement both keys sign.
#[derive(Clone, PartialEq, Eq, Encode, Decode, DecodeWithMemTracking, TypeInfo, Debug)]
pub struct Binding {
	pub version: u8,
	/// Quantum Vault genesis hash: no replay on another chain.
	pub qv_genesis: H256,
	pub address: Address,
	pub pq_public_key: PqPublicKey,
	/// The address's binding nonce on Quantum Vault (no replay of an old binding).
	pub nonce: u32,
	/// Latest checkpoints known when the binding was made ("not before").
	pub anchors: BoundedVec<Anchor, ConstU32<MAX_ANCHORS>>,
}

// ----- what the chain records (storage of pallet-key-binding) -----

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

/// Signature of the address's classical key over [`Binding::text`].
#[derive(Clone, PartialEq, Eq, Encode, Decode, DecodeWithMemTracking, TypeInfo, Debug)]
pub enum ClassicalSignature {
	/// Bitcoin "Signed Message" (BIP-137): header byte ‖ r ‖ s.
	Bip137([u8; 65]),
	/// Ethereum `personal_sign` (EIP-191): r ‖ s ‖ v.
	Eip191([u8; 65]),
	/// Solana: Ed25519 over the UTF-8 text (wallet `signMessage`).
	Ed25519([u8; 64]),
}

pub fn source_name(source: u8) -> &'static str {
	match source {
		1 => "bitcoin",
		2 => "ethereum",
		3 => "solana",
		_ => "unknown",
	}
}

impl Binding {
	/// Short identifier of the post-quantum key (BLAKE2-256 of the public key).
	pub fn pq_key_id(&self) -> H256 {
		key_id(&self.pq_public_key)
	}

	/// The human-readable text the classical key signs. Deterministic: the chain
	/// rebuilds it from the binding.
	pub fn text(&self) -> String {
		let anchors: Vec<String> = self
			.anchors
			.iter()
			.map(|(s, h, r)| format!("{} {} 0x{}", source_name(*s), h, hex(r.as_bytes())))
			.collect();
		format!(
			"Quantum Vault key binding\n\
			 chain: {}\n\
			 address: {}\n\
			 post-quantum key: 0x{}\n\
			 nonce: {}\n\
			 quantum vault: 0x{}\n\
			 anchors: {}",
			self.address.chain().name(),
			self.address.to_text(),
			hex(self.pq_key_id().as_bytes()),
			self.nonce,
			hex(self.qv_genesis.as_bytes()),
			if anchors.is_empty() { String::from("none") } else { anchors.join(", ") },
		)
	}

	/// The bytes the post-quantum key signs (FIPS context `key-binding`).
	pub fn pq_message(&self) -> Vec<u8> {
		(BIND_DOMAIN, self).encode()
	}
}

pub fn key_id(public: &[u8]) -> H256 {
	H256(blake2_256(public))
}

/// Message signed by the bound key to rotate binding `index` to `new_key`.
pub fn rotate_message(qv_genesis: &H256, address: &Address, index: u32, new_key: &[u8], nonce: u32) -> Vec<u8> {
	(ROTATE_DOMAIN, qv_genesis, address, index, new_key, nonce).encode()
}

/// Message signed by the bound key to revoke binding `index`.
pub fn revoke_message(qv_genesis: &H256, address: &Address, index: u32, nonce: u32) -> Vec<u8> {
	(REVOKE_DOMAIN, qv_genesis, address, index, nonce).encode()
}

/// Signature primitives the checks need. `pallet-key-binding` implements it with
/// the Substrate host functions, wallets with [`pure::PureVerifier`].
pub trait SignatureVerifier {
	/// secp256k1 public-key recovery, `rsv` = r ‖ s ‖ v (v 0–3 or 27–30), as
	/// `sp_io::crypto::secp256k1_ecdsa_recover`: the 64-byte uncompressed key
	/// without its `0x04` prefix.
	fn secp256k1_recover(rsv: &[u8; 65], digest: &[u8; 32]) -> Option<[u8; 64]>;
	/// The same, compressed (33 bytes).
	fn secp256k1_recover_compressed(rsv: &[u8; 65], digest: &[u8; 32]) -> Option<[u8; 33]>;
	/// Ed25519 verification (ZIP-215 rules, as `sp_io::crypto::ed25519_verify`).
	fn ed25519_verify(signature: &[u8; 64], message: &[u8], public: &[u8; 32]) -> bool;
	/// Dual ML-DSA-87 + SLH-DSA verification under the FIPS context `context`.
	fn dual_pq_verify(public: &[u8], message: &[u8], signature: &[u8], context: &[u8]) -> bool;
}

/// Dual post-quantum signature check (FIPS context `quantum-vault/v1/key-binding`).
pub fn verify_pq_with<V: SignatureVerifier>(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
	public.len() == PQ_PUBLIC_LEN as usize &&
		signature.len() == PQ_SIGNATURE_LEN as usize &&
		V::dual_pq_verify(public, message, signature, qv_pq_crypto::context::KEY_BINDING)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ClassicalError {
	/// The signature type does not belong to the address type.
	WrongScheme,
	BadSignature,
	/// The signature is valid, but for another address.
	WrongAddress,
}

/// Check the classical signature of `address` over `text`.
pub fn verify_classical_with<V: SignatureVerifier>(
	address: &Address,
	text: &str,
	sig: &ClassicalSignature,
) -> Result<(), ClassicalError> {
	match (address, sig) {
		(Address::BtcP2wpkh(h) | Address::BtcP2pkh(h), ClassicalSignature::Bip137(s)) => {
			let header = s[0];
			// 27-30: P2PKH uncompressed, 31-34: P2PKH compressed, 35-38: P2SH-P2WPKH,
			// 39-42: P2WPKH (BIP-137). Only the address's own kind is accepted.
			let (recid, compressed) = match (address, header) {
				(Address::BtcP2pkh(_), 27..=30) => (header - 27, false),
				(Address::BtcP2pkh(_), 31..=34) => (header - 31, true),
				(Address::BtcP2wpkh(_), 39..=42) => (header - 39, true),
				// Electrum, Sparrow and others sign P2WPKH messages with the
				// compressed-P2PKH header; the key hash is the same.
				(Address::BtcP2wpkh(_), 31..=34) => (header - 31, true),
				_ => return Err(ClassicalError::WrongScheme),
			};
			let mut rsv = [0u8; 65];
			rsv[..64].copy_from_slice(&s[1..]);
			rsv[64] = recid;
			let digest = bitcoin_message_hash(text.as_bytes());
			let hash = if compressed {
				let pk = V::secp256k1_recover_compressed(&rsv, &digest).ok_or(ClassicalError::BadSignature)?;
				hash160(&pk)
			} else {
				let xy = V::secp256k1_recover(&rsv, &digest).ok_or(ClassicalError::BadSignature)?;
				let mut full = [0u8; 65];
				full[0] = 4;
				full[1..].copy_from_slice(&xy);
				hash160(&full)
			};
			if hash == *h {
				Ok(())
			} else {
				Err(ClassicalError::WrongAddress)
			}
		},
		(Address::Eth(a), ClassicalSignature::Eip191(s)) => {
			let digest = ethereum_message_hash(text.as_bytes());
			let xy = V::secp256k1_recover(s, &digest).ok_or(ClassicalError::BadSignature)?;
			let k = keccak_256(&xy);
			if k[12..] == a[..] {
				Ok(())
			} else {
				Err(ClassicalError::WrongAddress)
			}
		},
		(Address::Sol(k), ClassicalSignature::Ed25519(s)) => {
			if V::ed25519_verify(s, text.as_bytes(), k) {
				Ok(())
			} else {
				Err(ClassicalError::BadSignature)
			}
		},
		_ => Err(ClassicalError::WrongScheme),
	}
}

// ----- encodings and hashes -----

/// BLAKE2b-256 (as `sp_io::hashing::blake2_256`).
pub fn blake2_256(data: &[u8]) -> [u8; 32] {
	use blake2::Digest;
	blake2::Blake2b256::digest(data).into()
}

/// SHA-256 (as `sp_io::hashing::sha2_256`).
pub fn sha2_256(data: &[u8]) -> [u8; 32] {
	sha2::Sha256::digest(data).into()
}

/// Keccak-256, Ethereum's hash (as `sp_io::hashing::keccak_256`).
pub fn keccak_256(data: &[u8]) -> [u8; 32] {
	sha3::Keccak256::digest(data).into()
}

pub fn sha256d(data: &[u8]) -> [u8; 32] {
	sha2_256(&sha2_256(data))
}

pub fn hash160(data: &[u8]) -> [u8; 20] {
	ripemd::Ripemd160::digest(sha2_256(data)).into()
}


fn varint(n: usize, out: &mut Vec<u8>) {
	match n {
		0..=0xfc => out.push(n as u8),
		0xfd..=0xffff => {
			out.push(0xfd);
			out.extend_from_slice(&(n as u16).to_le_bytes());
		},
		_ => {
			out.push(0xfe);
			out.extend_from_slice(&(n as u32).to_le_bytes());
		},
	}
}

/// `SHA256d(varint ‖ "Bitcoin Signed Message:\n" ‖ varint(len) ‖ message)`.
pub fn bitcoin_message_hash(message: &[u8]) -> [u8; 32] {
	const MAGIC: &[u8] = b"Bitcoin Signed Message:\n";
	let mut v = Vec::with_capacity(message.len() + 32);
	varint(MAGIC.len(), &mut v);
	v.extend_from_slice(MAGIC);
	varint(message.len(), &mut v);
	v.extend_from_slice(message);
	sha256d(&v)
}

/// `keccak256("\x19Ethereum Signed Message:\n" ‖ len (decimal) ‖ message)`.
pub fn ethereum_message_hash(message: &[u8]) -> [u8; 32] {
	let mut v = Vec::with_capacity(message.len() + 32);
	v.extend_from_slice(b"\x19Ethereum Signed Message:\n");
	v.extend_from_slice(format!("{}", message.len()).as_bytes());
	v.extend_from_slice(message);
	keccak_256(&v)
}

pub fn hex(bytes: &[u8]) -> String {
	const D: &[u8; 16] = b"0123456789abcdef";
	let mut s = String::with_capacity(bytes.len() * 2);
	for b in bytes {
		s.push(D[(b >> 4) as usize] as char);
		s.push(D[(b & 15) as usize] as char);
	}
	s
}

/// EIP-55 mixed-case checksum address.
pub fn eip55(a: &[u8; 20]) -> String {
	let lower = hex(a);
	let h = keccak_256(lower.as_bytes());
	let mut out = String::from("0x");
	for (i, c) in lower.chars().enumerate() {
		let nibble = (h[i / 2] >> if i % 2 == 0 { 4 } else { 0 }) & 15;
		out.push(if c.is_ascii_alphabetic() && nibble >= 8 { c.to_ascii_uppercase() } else { c });
	}
	out
}

const BECH32_CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn bech32_polymod(values: &[u8]) -> u32 {
	const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
	let mut chk: u32 = 1;
	for v in values {
		let b = chk >> 25;
		chk = ((chk & 0x1ffffff) << 5) ^ (*v as u32);
		for (i, g) in GEN.iter().enumerate() {
			if (b >> i) & 1 == 1 {
				chk ^= g;
			}
		}
	}
	chk
}

/// Segwit v0 address (BIP-173, bech32).
pub fn bech32_segwit_v0(hrp: &str, program: &[u8]) -> String {
	let mut data = Vec::from([0u8]); // witness version 0
	let (mut acc, mut bits) = (0u32, 0u32);
	for b in program {
		acc = (acc << 8) | *b as u32;
		bits += 8;
		while bits >= 5 {
			bits -= 5;
			data.push(((acc >> bits) & 31) as u8);
		}
	}
	if bits > 0 {
		data.push(((acc << (5 - bits)) & 31) as u8);
	}
	let mut values: Vec<u8> = hrp.bytes().map(|c| c >> 5).collect();
	values.push(0);
	values.extend(hrp.bytes().map(|c| c & 31));
	values.extend_from_slice(&data);
	values.extend_from_slice(&[0; 6]);
	let pm = bech32_polymod(&values) ^ 1;
	let mut s = String::from(hrp);
	s.push('1');
	for d in data {
		s.push(BECH32_CHARSET[d as usize] as char);
	}
	for i in 0..6 {
		s.push(BECH32_CHARSET[((pm >> (5 * (5 - i))) & 31) as usize] as char);
	}
	s
}
