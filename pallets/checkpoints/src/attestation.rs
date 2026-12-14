//! Dual-signature checkpoint attestations (M3 step 2, `docs/design/M3-attestations.md`).
//!
//! Each member of the attestation set signs a [`CheckpointStatement`] with a dual
//! ML-DSA-87 + SLH-DSA-SHAKE-128s key (`qv_pq_substrate::consensus::attestation`).
//! A checkpoint is *attested* once more than 2/3 of the members have signed.
//!
//! [`AttestationFile`] (`.qvatt`) packs a statement, the set and the signatures
//! into one self-contained file that [`AttestationFile::verify`] checks offline.

use alloc::vec::Vec;
use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use scale_info::TypeInfo;
use sp_core::H256;

pub use qv_pq_substrate::consensus::attestation::{PUBLIC_LEN, SIGNATURE_LEN};

/// Statement format version.
pub const STATEMENT_VERSION: u8 = 1;
/// Source chain ids: Bitcoin, Ethereum and Solana mainnet.
pub const SOURCE_BITCOIN: u8 = 1;
pub const SOURCE_ETHEREUM: u8 = 2;
pub const SOURCE_SOLANA: u8 = 3;
/// Every source, in id order.
pub const SOURCES: [u8; 3] = [SOURCE_BITCOIN, SOURCE_ETHEREUM, SOURCE_SOLANA];

/// An encoded dual public key.
pub type DualPublicKey = [u8; PUBLIC_LEN];

/// What every attestation-set member signs (SCALE-encoded, FIPS context
/// `quantum-vault/v1/checkpoint`).
#[derive(
	Clone, PartialEq, Eq, Encode, Decode, DecodeWithMemTracking, MaxEncodedLen, TypeInfo, Debug,
)]
pub struct CheckpointStatement {
	pub version: u8,
	/// Genesis hash of the Quantum Vault chain that recorded the checkpoint.
	pub qv_genesis: H256,
	pub source: u8,
	/// Bitcoin height, Ethereum beacon slot, Solana slot.
	pub source_height: u64,
	/// Source block hash (Bitcoin: internal byte order; Ethereum: beacon block root,
	/// the execution block is in the MMR leaf; Solana: blockhash).
	pub source_block_hash: H256,
	/// Accumulator (MMR) root and size after this block.
	pub accumulator_root: H256,
	pub accumulator_size: u64,
	/// Quantum Vault block that settled the checkpoint, its parent hash and timestamp.
	pub qv_block_number: u32,
	pub qv_parent_hash: H256,
	pub qv_timestamp_ms: u64,
	/// Attestation set that signs.
	pub set_id: u64,
}

/// Number of signatures needed: more than 2/3 of `members`.
pub fn threshold(members: usize) -> usize {
	members * 2 / 3 + 1
}

/// How the verifier trusts the attestation set.
#[derive(Clone, PartialEq, Eq, Encode, Decode, TypeInfo, Debug)]
pub enum Provenance {
	/// The set is the one in the genesis of chain `qv_genesis` (or set by Root
	/// later, with this set id); compare [`AttestationFile::set_hash`] with a
	/// published value.
	Genesis,
}

/// File magic of `.qvatt`.
pub const FILE_MAGIC: [u8; 4] = *b"QVAT";
/// `.qvatt` format version.
pub const FILE_VERSION: u8 = 1;

/// A self-contained attestation (`.qvatt`).
#[derive(Clone, PartialEq, Eq, Encode, Decode, TypeInfo, Debug)]
pub struct AttestationFile {
	pub magic: [u8; 4],
	pub version: u8,
	pub statement: CheckpointStatement,
	pub set_id: u64,
	/// Encoded dual public keys of the set, by member index.
	pub members: Vec<Vec<u8>>,
	pub provenance: Provenance,
	/// `(member index, encoded dual signature)`.
	pub signatures: Vec<(u16, Vec<u8>)>,
}

/// Result of an offline verification.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Verified {
	/// Members whose dual signature verifies.
	pub valid_signers: Vec<u16>,
	pub members: usize,
	pub threshold: usize,
	pub set_hash: H256,
}

impl AttestationFile {
	/// Hash identifying the set: SHA-256 of `"quantum-vault/v1/attestation-set" ‖ SCALE(set_id, members)`.
	pub fn set_hash(&self) -> H256 {
		set_hash(self.set_id, &self.members)
	}

	/// Check the file: format, set id, distinct members, and more than 2/3 valid
	/// dual signatures over the statement.
	pub fn verify(&self) -> Result<Verified, &'static str> {
		if self.magic != FILE_MAGIC || self.version != FILE_VERSION {
			return Err("not a version-1 .qvatt file");
		}
		if self.statement.version != STATEMENT_VERSION {
			return Err("unknown statement version");
		}
		if self.statement.set_id != self.set_id {
			return Err("statement signed for another attestation set");
		}
		if self.members.is_empty() || self.members.iter().any(|m| m.len() != PUBLIC_LEN) {
			return Err("malformed attestation set");
		}
		let message = self.statement.encode();
		let mut valid: Vec<u16> = Vec::new();
		for (index, signature) in &self.signatures {
			let Some(member) = self.members.get(*index as usize) else {
				return Err("signature from an unknown member");
			};
			if valid.contains(index) {
				return Err("two signatures from the same member");
			}
			if qv_pq_substrate::consensus::attestation::verify(member, &message, signature) {
				valid.push(*index);
			}
		}
		let needed = threshold(self.members.len());
		let verified = Verified {
			valid_signers: valid,
			members: self.members.len(),
			threshold: needed,
			set_hash: self.set_hash(),
		};
		if verified.valid_signers.len() < needed {
			return Err("fewer than 2/3 + 1 valid dual signatures");
		}
		Ok(verified)
	}
}

/// See [`AttestationFile::set_hash`].
pub fn set_hash(set_id: u64, members: &[Vec<u8>]) -> H256 {
	let mut data = b"quantum-vault/v1/attestation-set".to_vec();
	(set_id, members).encode_to(&mut data);
	H256(sp_io::hashing::sha2_256(&data))
}
