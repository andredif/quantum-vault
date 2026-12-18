//! Assembly of `.qvbind` bundles from what a node serves (W2 §5.4, §7.1): the
//! same algorithm for `qv-wallet export-proof` (native, JSON-RPC) and the
//! Binding page (`@quantum-vault/web`, Wasm). The caller does the RPC calls;
//! everything that reads chain formats is here.
//!
//! For binding `index` of `address`:
//!
//! 1. `KeyBindingApi_bindings(address)` → records; the record must come from
//!    `bind` (`classical`). [`find_bind`] reads the body of the record's block
//!    (`chain_getBlockHash` + `chain_getBlock`) and returns the bind call.
//! 2. A GRANDPA justification of a block F ≥ the record's block:
//!    `grandpa_proveFinality(record.block)` ([`decode_finality_proof`]) or the
//!    next one from `grandpa_subscribeJustifications`; F's header from
//!    `chain_getHeader` ([`Header::from_rpc`]).
//! 3. At F: `GrandpaApi_grandpa_authorities`, `GrandpaApi_current_set_id`,
//!    `KeyBindingApi_address_info(address)` (its `count`), then
//!    `state_getReadProof(proven_keys(address, count, anchors), F)`.
//! 4. [`assemble`] builds the bundle and verifies it before returning.

use crate::{
	proven_keys, verify, Address, AuthorityList, Binding, BindingRecord, ClassicalSignature, DigestItem, Header,
	QvBindFile, H256, MAGIC, VERSION,
};
use alloc::{format, string::String, vec::Vec};
use codec::{Decode, Encode};

/// The `bind` call that created a record.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BindCall {
	pub binding: Binding,
	pub classical_signature: ClassicalSignature,
	pub pq_signature: Vec<u8>,
}

impl BindCall {
	/// Storage keys to request with `state_getReadProof` at the finalized block,
	/// given the address's record count there (`AddressInfo::count`).
	pub fn proven_keys(&self, count: u32) -> Vec<Vec<u8>> {
		proven_keys(self.binding.address, count, &self.binding.anchors)
	}
}

/// The record a bundle can be made for: `records[index]`, created by `bind`.
pub fn exportable_record(records: &[BindingRecord], address: &Address, index: u32) -> Result<BindingRecord, String> {
	let record = records
		.get(index as usize)
		.ok_or_else(|| format!("{} has no binding #{index}", address.to_text()))?;
	if !record.classical {
		return Err(format!(
			"binding #{index} comes from a rotation (signed by the previous post-quantum key only): export the \
			 original binding #{} instead",
			record.rotated_from.unwrap_or(0)
		))
	}
	Ok(record.clone())
}

/// The `bind` of `record` among the extrinsics of its block (each with its
/// compact length prefix, as `chain_getBlock` returns them).
pub fn find_bind(extrinsics: &[Vec<u8>], address: &Address, record: &BindingRecord) -> Result<BindCall, String> {
	extrinsics
		.iter()
		.filter_map(|x| qv_tx::decode_extrinsic(x).ok())
		.find_map(|x| match x.call() {
			qv_tx::Decoded::Known(qv_tx::Call::Bind { binding, classical_signature, pq_signature })
				if binding.address == *address && binding.pq_key_id() == record.pq_key_id =>
				Some(BindCall {
					binding: binding.clone(),
					classical_signature: classical_signature.clone(),
					pq_signature: pq_signature.to_vec(),
				}),
			_ => None,
		})
		.ok_or_else(|| format!("the bind extrinsic is not in block #{}", record.block))
}

/// `sc_consensus_grandpa::FinalityProof`, as `grandpa_proveFinality` encodes it.
#[derive(Clone, PartialEq, Eq, Encode, Decode, Debug)]
pub struct FinalityProof {
	pub block: H256,
	/// Encoded justification of `block`.
	pub justification: Vec<u8>,
	pub unknown_headers: Vec<Header>,
}

pub fn decode_finality_proof(bytes: &[u8]) -> Result<FinalityProof, String> {
	FinalityProof::decode(&mut &bytes[..]).map_err(|e| format!("finality proof: {e}"))
}

/// Target block of an encoded GRANDPA justification (from
/// `grandpa_subscribeJustifications`).
pub fn justification_target(justification: &[u8]) -> Result<(H256, u32), String> {
	let j = crate::Justification::decode(&mut &justification[..]).map_err(|e| format!("justification: {e}"))?;
	Ok((j.commit.target_hash, j.commit.target_number))
}

impl Header {
	/// A header from `chain_getHeader`'s fields (digest logs: each an encoded
	/// `DigestItem`).
	pub fn from_rpc(
		parent_hash: H256,
		number: u32,
		state_root: H256,
		extrinsics_root: H256,
		logs: &[Vec<u8>],
	) -> Result<Header, String> {
		let digest = logs
			.iter()
			.map(|l| DigestItem::decode(&mut &l[..]).map_err(|e| format!("digest item: {e}")))
			.collect::<Result<Vec<_>, _>>()?;
		Ok(Header { parent_hash, number, state_root, extrinsics_root, digest })
	}
}

/// What the node returned for the finalized block F.
#[derive(Clone, PartialEq, Debug)]
pub struct Finality {
	pub header: Header,
	pub justification: Vec<u8>,
	pub set_id: u64,
	pub authorities: AuthorityList,
}

/// The bundle of binding `index`, verified (authority set not pinned: pin it
/// when showing it to a user).
pub fn assemble(index: u32, bind: BindCall, finality: Finality, state_proof: Vec<Vec<u8>>) -> Result<QvBindFile, String> {
	let (target, _) = justification_target(&finality.justification)?;
	if finality.header.hash() != target {
		return Err("the header is not the block the justification finalizes".into())
	}
	let file = QvBindFile {
		magic: MAGIC,
		version: VERSION,
		index,
		binding: bind.binding,
		classical_signature: bind.classical_signature,
		pq_signature: bind.pq_signature,
		header: finality.header,
		justification: finality.justification,
		set_id: finality.set_id,
		authorities: finality.authorities,
		state_proof,
	};
	verify(&file, None).map_err(|e| format!("the assembled bundle does not verify: {e}"))?;
	Ok(file)
}
