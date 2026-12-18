//! Offline verification of `.qvbind` proof bundles (M4 §6), shared by the CLI
//! (`qv-wallet verify-proof`) and the browser extension's proof viewer (W1 §9).
//!
//! A bundle proves that a binding of an address to a post-quantum key was
//! recorded by Quantum Vault:
//!
//! 1. the **binding and both signatures** (the address's classical key over the
//!    readable text, the dual ML-DSA-87 + SLH-DSA key over its encoding);
//! 2. a **finalized header** F with a **GRANDPA justification**: ML-DSA-87
//!    precommits of ≥ 2/3 of the weight of the authority set;
//! 3. a **state proof** against F's state root of the address summary, every
//!    record of the address and the checkpoints the binding is anchored to.
//!
//! The only trust input is the authority set: pin it with [`authorities_hash`].
//! No runtime and no host functions: header, justification and checkpoint
//! layouts are mirrored here and checked against the runtime's own types by the
//! CLI's tests (`wallet/src/proof.rs`). [`export`] assembles bundles from a
//! node's answers.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub mod export;

pub use export::{assemble, find_bind, BindCall, Finality, FinalityProof};

use alloc::{
	collections::BTreeMap,
	format,
	string::{String, ToString},
	vec::Vec,
};
use codec::{Decode, Encode};
pub use qv_binding::{
	pure, Address, AddressInfo, Anchor, Binding, BindingRecord, ClassicalSignature, Status, H256,
};

pub const MAGIC: [u8; 4] = *b"QVBD";
pub const VERSION: u8 = 1;

/// ML-DSA-87 GRANDPA authority key and precommit signature (raw, no id byte).
pub type AuthorityId = [u8; 2592];
pub type AuthoritySignature = [u8; 4627];
pub type AuthorityList = Vec<(AuthorityId, u64)>;

// ----- Quantum Vault header (sp_runtime::generic::Header<u32, BlakeTwo256>) -----

/// `sp_runtime::DigestItem`, kept only to re-encode (and so hash) a header.
#[derive(Clone, PartialEq, Eq, Encode, Decode, Debug)]
pub enum DigestItem {
	#[codec(index = 0)]
	Other(Vec<u8>),
	#[codec(index = 4)]
	Consensus([u8; 4], Vec<u8>),
	#[codec(index = 5)]
	Seal([u8; 4], Vec<u8>),
	#[codec(index = 6)]
	PreRuntime([u8; 4], Vec<u8>),
	#[codec(index = 8)]
	RuntimeEnvironmentUpdated,
}

#[derive(Clone, PartialEq, Eq, Encode, Decode, Debug)]
pub struct Header {
	pub parent_hash: H256,
	#[codec(compact)]
	pub number: u32,
	pub state_root: H256,
	pub extrinsics_root: H256,
	pub digest: Vec<DigestItem>,
}

impl Header {
	/// BLAKE2-256 of the encoding, as `Header::hash`.
	pub fn hash(&self) -> H256 {
		H256(qv_binding::blake2_256(&self.encode()))
	}
}

// ----- GRANDPA justification (sc_consensus_grandpa::GrandpaJustification) -----

#[derive(Clone, PartialEq, Eq, Encode, Decode, Debug)]
pub struct Precommit {
	pub target_hash: H256,
	pub target_number: u32,
}

#[derive(Clone, PartialEq, Eq, Encode, Decode, Debug)]
pub struct SignedPrecommit {
	pub precommit: Precommit,
	pub signature: AuthoritySignature,
	pub id: AuthorityId,
}

#[derive(Clone, PartialEq, Eq, Encode, Decode, Debug)]
pub struct Commit {
	pub target_hash: H256,
	pub target_number: u32,
	pub precommits: Vec<SignedPrecommit>,
}

#[derive(Clone, PartialEq, Eq, Encode, Decode, Debug)]
pub struct Justification {
	pub round: u64,
	pub commit: Commit,
	pub votes_ancestries: Vec<Header>,
}

/// What a precommit signs: `(Message::Precommit(precommit), round, set_id)`
/// (`sp_consensus_grandpa::localized_payload`; `Precommit` is variant 1).
fn localized_precommit(precommit: &Precommit, round: u64, set_id: u64) -> Vec<u8> {
	let mut v = Vec::with_capacity(1 + 36 + 16);
	v.push(1);
	precommit.encode_to(&mut v);
	round.encode_to(&mut v);
	set_id.encode_to(&mut v);
	v
}

// ----- the bundle -----

/// The bundle, SCALE-encoded in a `.qvbind` file (same layout as the CLI's).
#[derive(Clone, PartialEq, Encode, Decode, Debug)]
pub struct QvBindFile {
	pub magic: [u8; 4],
	pub version: u8,
	/// Index of the binding among the address's records.
	pub index: u32,
	pub binding: Binding,
	pub classical_signature: ClassicalSignature,
	pub pq_signature: Vec<u8>,
	pub header: Header,
	/// Encoded [`Justification`] of `header`.
	pub justification: Vec<u8>,
	pub set_id: u64,
	pub authorities: AuthorityList,
	/// Trie nodes proving the storage items of [`proven_keys`] against `header.state_root`.
	pub state_proof: Vec<Vec<u8>>,
}

// ----- storage keys and checkpoint layouts -----

fn map_key(pallet: &str, item: &str, hashed_key: &[u8]) -> Vec<u8> {
	let mut k = Vec::with_capacity(32 + hashed_key.len());
	k.extend_from_slice(&sp_crypto_hashing::twox_128(pallet.as_bytes()));
	k.extend_from_slice(&sp_crypto_hashing::twox_128(item.as_bytes()));
	k.extend_from_slice(hashed_key);
	k
}

fn blake2_128_concat(key: &[u8]) -> Vec<u8> {
	let mut v = sp_crypto_hashing::blake2_128(key).to_vec();
	v.extend_from_slice(key);
	v
}

fn twox_64_concat(key: &[u8]) -> Vec<u8> {
	let mut v = sp_crypto_hashing::twox_64(key).to_vec();
	v.extend_from_slice(key);
	v
}

/// Storage keys a bundle proves: `KeyBinding::Addresses(address)`,
/// `KeyBinding::Bindings(address, 0..count)` and each anchor's checkpoint
/// (`Checkpoints::{Checkpoints, EthCheckpoints, SolCheckpoints}`).
pub fn proven_keys(address: Address, count: u32, anchors: &[Anchor]) -> Vec<Vec<u8>> {
	let a = address.encode();
	let mut keys = Vec::from([map_key("KeyBinding", "Addresses", &blake2_128_concat(&a))]);
	for i in 0..count {
		let mut k = blake2_128_concat(&a);
		k.extend(twox_64_concat(&i.encode()));
		keys.push(map_key("KeyBinding", "Bindings", &k));
	}
	for (source, height, _) in anchors {
		keys.push(match source {
			1 => map_key("Checkpoints", "Checkpoints", &twox_64_concat(&(*height as u32).encode())),
			2 => map_key("Checkpoints", "EthCheckpoints", &twox_64_concat(&height.encode())),
			_ => map_key("Checkpoints", "SolCheckpoints", &twox_64_concat(&height.encode())),
		});
	}
	keys
}

/// Leading fields of `pallet_checkpoints::Checkpoint` (Bitcoin), up to the MMR root.
#[derive(Decode)]
struct BtcCheckpointHead {
	_height: u32,
	_block_hash: H256,
	mmr_root: H256,
}

/// Leading fields of `pallet_checkpoints::EthCheckpoint`: `eth::Finalized` (slot,
/// beacon root, block number, block hash, state root, timestamp), then the root.
#[derive(Decode)]
struct EthCheckpointHead {
	_finalized: (u64, H256, u64, H256, H256, u64),
	mmr_root: H256,
}

/// `pallet_checkpoints::sol::Verification`.
#[derive(Decode)]
#[allow(dead_code)]
enum SolVerification {
	Attested { set_id: u64, signers: u16 },
	Certified,
}

/// Leading fields of `pallet_checkpoints::sol::SolCheckpoint`, up to the MMR root.
#[derive(Decode)]
struct SolCheckpointHead {
	_target_slot: u64,
	_slot: u64,
	_parent_slot: u64,
	_block_height: u64,
	_blockhash: H256,
	_previous_blockhash: H256,
	_block_time: i64,
	_verification: SolVerification,
	mmr_root: H256,
}

/// MMR root of an encoded checkpoint record of `source`.
pub fn checkpoint_mmr_root(source: u8, value: &[u8]) -> Result<H256, String> {
	let r = match source {
		1 => BtcCheckpointHead::decode(&mut &value[..]).map(|c| c.mmr_root),
		2 => EthCheckpointHead::decode(&mut &value[..]).map(|c| c.mmr_root),
		_ => SolCheckpointHead::decode(&mut &value[..]).map(|c| c.mmr_root),
	};
	r.map_err(|e| e.to_string())
}

// ----- verification -----

/// Identifier of an authority set: BLAKE2-256 of
/// `("quantum-vault/v1/grandpa-set", set_id, authorities)`.
pub fn authorities_hash(set_id: u64, authorities: &AuthorityList) -> H256 {
	H256(qv_binding::blake2_256(&(b"quantum-vault/v1/grandpa-set", set_id, authorities).encode()))
}

/// GRANDPA finality check: `justification` finalizes `header` with ≥ 2/3 of the
/// weight of `authorities` (set `set_id`). Returns the signers' positions.
pub fn verify_finality(
	header: &Header,
	justification: &[u8],
	set_id: u64,
	authorities: &AuthorityList,
) -> Result<Vec<usize>, String> {
	let j = Justification::decode(&mut &justification[..]).map_err(|e| format!("justification: {e}"))?;
	let target = header.hash();
	if j.commit.target_hash != target || j.commit.target_number != header.number {
		return Err("the justification is for another block".into())
	}
	let ancestry: BTreeMap<H256, &Header> = j.votes_ancestries.iter().map(|h| (h.hash(), h)).collect();
	let total: u64 = authorities.iter().map(|(_, w)| *w).sum();
	let threshold = total - (total.saturating_sub(1)) / 3;
	let (mut weight, mut signers) = (0u64, Vec::new());
	for signed in &j.commit.precommits {
		let Some(pos) = authorities.iter().position(|(id, _)| *id == signed.id) else {
			return Err("a precommit by a key outside the authority set".into())
		};
		if signers.contains(&pos) {
			return Err("two precommits by the same authority".into())
		}
		let payload = localized_precommit(&signed.precommit, j.round, set_id);
		let ok = match (
			qv_pq_crypto::PublicKey::from_raw(qv_pq_crypto::SigAlgorithm::MlDsa87, &signed.id),
			qv_pq_crypto::Signature::from_raw(qv_pq_crypto::SigAlgorithm::MlDsa87, &signed.signature),
		) {
			(Ok(pk), Ok(sig)) => pk.verify(&payload, qv_pq_crypto::context::FINALITY_VOTE, &sig).is_ok(),
			_ => false,
		};
		if !ok {
			return Err(format!("bad ML-DSA-87 precommit signature of authority {pos}"))
		}
		// The precommit's target must be the commit target or one of its descendants.
		let mut h = signed.precommit.target_hash;
		while h != target {
			h = ancestry
				.get(&h)
				.ok_or("a precommit target does not descend from the finalized block")?
				.parent_hash;
		}
		weight += authorities[pos].1;
		signers.push(pos);
	}
	if weight < threshold {
		return Err(format!("precommits carry weight {weight}, below the threshold {threshold} of {total}"))
	}
	Ok(signers)
}

/// Values of `keys` in the state with root `root`, from the proof's trie nodes
/// (`None`: proven absent). Fails if the proof does not cover a key.
pub fn read_proof(root: H256, nodes: &[Vec<u8>], keys: &[Vec<u8>]) -> Result<Vec<Option<Vec<u8>>>, String> {
	use sp_trie::{LayoutV1, StorageProof};
	let db = StorageProof::new(nodes.iter().cloned()).into_memory_db::<sp_core::Blake2Hasher>();
	keys.iter()
		.map(|k| {
			sp_trie::read_trie_value::<LayoutV1<sp_core::Blake2Hasher>, _>(&db, &root, k, None, None)
				.map_err(|e| format!("state proof: {e:?}"))
		})
		.collect()
}

/// What a valid bundle proves.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Report {
	pub index: u32,
	pub binding: Binding,
	pub classical_signature: ClassicalSignature,
	/// The record of the binding at the finalized block.
	pub record: BindingRecord,
	/// Every record of the address at the finalized block.
	pub records: Vec<BindingRecord>,
	pub address_info: AddressInfo,
	pub finalized_block: u32,
	pub finalized_hash: H256,
	pub set_id: u64,
	pub set_hash: H256,
	pub authorities: usize,
	pub signers: Vec<usize>,
}

impl Report {
	/// More than one key among the active records at the finalized block.
	pub fn disputed_now(&self) -> bool {
		let mut active: Vec<H256> =
			self.records.iter().filter(|r| r.status == Status::Active).map(|r| r.pq_key_id).collect();
		active.sort();
		active.dedup();
		active.len() > 1
	}
}

/// Offline verification of a bundle; `expected_set` pins the authority set.
pub fn verify(file: &QvBindFile, expected_set: Option<H256>) -> Result<Report, String> {
	if file.magic != MAGIC || file.version != VERSION {
		return Err("not a version-1 .qvbind file".into())
	}
	let b = &file.binding;
	// 1. Both signatures.
	pure::verify_classical(&b.address, &b.text(), &file.classical_signature)
		.map_err(|e| format!("the address's classical signature does not verify: {e:?}"))?;
	if !pure::verify_pq(&b.pq_public_key, &b.pq_message(), &file.pq_signature) {
		return Err("the post-quantum signature does not verify".into())
	}
	// 2. Finality.
	let set_hash = authorities_hash(file.set_id, &file.authorities);
	if let Some(expected) = expected_set {
		if expected != set_hash {
			return Err(format!(
				"authority set 0x{} is not the expected 0x{}",
				qv_binding::hex(set_hash.as_bytes()),
				qv_binding::hex(expected.as_bytes())
			))
		}
	}
	let signers = verify_finality(&file.header, &file.justification, file.set_id, &file.authorities)?;
	// 3. State at the finalized block. First the summary, to know how many records.
	let root = file.header.state_root;
	let first = read_proof(root, &file.state_proof, &proven_keys(b.address, 0, &[]))?;
	let info = first[0]
		.as_ref()
		.map(|v| AddressInfo::decode(&mut &v[..]))
		.transpose()
		.map_err(|e| e.to_string())?
		.ok_or("the address has no bindings in the proven state")?;
	let keys = proven_keys(b.address, info.count, &b.anchors);
	let values = read_proof(root, &file.state_proof, &keys)?;
	let records: Vec<BindingRecord> = values[1..1 + info.count as usize]
		.iter()
		.map(|v| {
			v.as_ref()
				.ok_or("a record is missing from the proof")
				.and_then(|v| BindingRecord::decode(&mut &v[..]).map_err(|_| "undecodable record"))
		})
		.collect::<Result<_, _>>()?;
	let record = records.get(file.index as usize).ok_or("no such binding index")?.clone();
	if record.pq_key_id != b.pq_key_id() || !record.classical || record.anchors != b.anchors.to_vec() {
		return Err("the recorded binding is not this binding (key, kind or anchors differ)".into())
	}
	if record.block > file.header.number {
		return Err("the record is newer than the finalized block".into())
	}
	// Anchors: each checkpoint recorded with the claimed MMR root.
	for ((source, height, root), value) in b.anchors.iter().zip(&values[1 + info.count as usize..]) {
		let name = qv_binding::source_name(*source);
		let v = value.as_ref().ok_or(format!("anchor {name} #{height} is not recorded"))?;
		if checkpoint_mmr_root(*source, v)? != *root {
			return Err(format!("anchor {name} #{height}: MMR root differs"))
		}
	}
	Ok(Report {
		index: file.index,
		binding: b.clone(),
		classical_signature: file.classical_signature.clone(),
		record,
		records,
		address_info: info,
		finalized_block: file.header.number,
		finalized_hash: file.header.hash(),
		set_id: file.set_id,
		set_hash,
		authorities: file.authorities.len(),
		signers,
	})
}

/// [`verify`] on a file's bytes.
pub fn verify_bytes(bytes: &[u8], expected_set: Option<H256>) -> Result<Report, String> {
	let f = QvBindFile::decode(&mut &bytes[..]).map_err(|e| format!("not a .qvbind file: {e}"))?;
	verify(&f, expected_set)
}
