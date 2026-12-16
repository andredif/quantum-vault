//! `.qvbind` proof bundles (M4 step 2, `docs/design/M4-key-bindings.md` §6).
//!
//! A bundle proves, offline, that a binding of an address to a post-quantum key
//! was recorded by Quantum Vault:
//!
//! 1. the **binding and both signatures** (the address's classical key over the
//!    readable text, the dual ML-DSA-87 + SLH-DSA key over its encoding);
//! 2. a **finalized Quantum Vault header** F, with a **GRANDPA justification**:
//!    precommits of ≥ 2/3 of the authority set, ML-DSA-87 signed;
//! 3. a **state proof** against F's state root of the address's records, its
//!    summary, and the checkpoints the binding is anchored to.
//!
//! The verifier trusts only the authority set (pin it with `--authorities-hash`).

use codec::{Decode, Encode};
use pallet_key_binding::{
	AddressInfo, BindingRecord, Status,
	binding::{self, Address, Binding, ClassicalSignature},
};
use qv_runtime::{Header, Runtime};
use serde_json::{Value, json};
use sp_consensus_grandpa::{AuthorityList, GrandpaJustification};
use sp_core::H256;
use sp_runtime::traits::{BlakeTwo256, Header as _};

pub const MAGIC: [u8; 4] = *b"QVBD";
pub const VERSION: u8 = 1;

/// The bundle, SCALE-encoded in a `.qvbind` file.
#[derive(Clone, Encode, Decode, Debug, PartialEq)]
pub struct QvBindFile {
	pub magic: [u8; 4],
	pub version: u8,
	/// Index of the binding among the address's records.
	pub index: u32,
	pub binding: Binding,
	pub classical_signature: ClassicalSignature,
	pub pq_signature: Vec<u8>,
	/// Finalized header and its GRANDPA justification (encoded `GrandpaJustification`).
	pub header: Header,
	pub justification: Vec<u8>,
	pub set_id: u64,
	pub authorities: AuthorityList,
	/// Trie nodes proving the storage items below against `header.state_root`.
	pub state_proof: Vec<Vec<u8>>,
}

/// Storage keys a bundle proves: address summary, every record, anchor checkpoints.
pub fn proven_keys(address: Address, count: u32, anchors: &[binding::Anchor]) -> Vec<Vec<u8>> {
	let mut keys = vec![pallet_key_binding::Addresses::<Runtime>::hashed_key_for(
		address,
	)];
	keys.extend(
		(0..count).map(|i| pallet_key_binding::Bindings::<Runtime>::hashed_key_for(address, i)),
	);
	for (source, height, _) in anchors {
		keys.push(match source {
			1 => pallet_checkpoints::Checkpoints::<Runtime>::hashed_key_for(*height as u32),
			2 => pallet_checkpoints::EthCheckpoints::<Runtime>::hashed_key_for(height),
			_ => pallet_checkpoints::SolCheckpoints::<Runtime>::hashed_key_for(height),
		});
	}
	keys
}

/// Identifier of an authority set: BLAKE2-256 of `(set_id, authorities)`.
pub fn authorities_hash(set_id: u64, authorities: &AuthorityList) -> H256 {
	H256(sp_io::hashing::blake2_256(
		&(b"quantum-vault/v1/grandpa-set", set_id, authorities).encode(),
	))
}

/// GRANDPA finality check: `justification` finalizes `header` with ≥ 2/3 of the
/// weight of `authorities` (set `set_id`). Returns the signers.
pub fn verify_finality(
	header: &Header,
	justification: &[u8],
	set_id: u64,
	authorities: &AuthorityList,
) -> Result<Vec<usize>, String> {
	let j = GrandpaJustification::<Header>::decode(&mut &justification[..])
		.map_err(|e| format!("justification: {e}"))?;
	let target = header.hash();
	if j.commit.target_hash != target || j.commit.target_number != *header.number() {
		return Err("the justification is for another block".into());
	}
	let ancestry: std::collections::HashMap<H256, &Header> =
		j.votes_ancestries.iter().map(|h| (h.hash(), h)).collect();
	let total: u64 = authorities.iter().map(|(_, w)| *w).sum();
	let threshold = total - (total.saturating_sub(1)) / 3;
	let (mut weight, mut signers) = (0u64, Vec::new());
	for signed in &j.commit.precommits {
		let Some(pos) = authorities.iter().position(|(id, _)| *id == signed.id) else {
			return Err("a precommit by a key outside the authority set".into());
		};
		if signers.contains(&pos) {
			return Err("two precommits by the same authority".into());
		}
		let message = finality_grandpa::Message::Precommit(signed.precommit.clone());
		if !sp_consensus_grandpa::check_message_signature(
			&message,
			&signed.id,
			&signed.signature,
			j.round,
			set_id,
		)
		.is_valid()
		{
			return Err(format!(
				"bad ML-DSA-87 precommit signature of authority {pos}"
			));
		}
		// The precommit's target must be the commit target or one of its descendants.
		let mut h = signed.precommit.target_hash;
		while h != target {
			h = *ancestry
				.get(&h)
				.ok_or("a precommit target does not descend from the finalized block")?
				.parent_hash();
		}
		weight += authorities[pos].1;
		signers.push(pos);
	}
	if weight < threshold {
		return Err(format!(
			"precommits carry weight {weight}, below the threshold {threshold} of {total}"
		));
	}
	Ok(signers)
}

fn read_proof(
	root: H256,
	nodes: &[Vec<u8>],
	keys: &[Vec<u8>],
) -> Result<Vec<Option<Vec<u8>>>, String> {
	let proof = sp_trie::StorageProof::new(nodes.iter().cloned());
	let map = sp_state_machine::read_proof_check::<BlakeTwo256, _>(root, proof, keys)
		.map_err(|e| format!("state proof: {e:?}"))?;
	Ok(keys.iter().map(|k| map.get(k).cloned().flatten()).collect())
}

/// Offline verification; the report says what is proven.
pub fn verify(file: &QvBindFile, expected_set: Option<H256>) -> Result<Value, String> {
	if file.magic != MAGIC || file.version != VERSION {
		return Err("not a version-1 .qvbind file".into());
	}
	let b = &file.binding;
	// 1. Both signatures.
	binding::verify_classical(&b.address, &b.text(), &file.classical_signature)
		.map_err(|e| format!("the address's classical signature does not verify: {e:?}"))?;
	if !binding::verify_pq(&b.pq_public_key, &b.pq_message(), &file.pq_signature) {
		return Err("the post-quantum signature does not verify".into());
	}
	// 2. Finality.
	let set_hash = authorities_hash(file.set_id, &file.authorities);
	if let Some(expected) = expected_set {
		if expected != set_hash {
			return Err(format!(
				"authority set 0x{} is not the expected 0x{}",
				hex::encode(set_hash),
				hex::encode(expected)
			));
		}
	}
	let signers = verify_finality(
		&file.header,
		&file.justification,
		file.set_id,
		&file.authorities,
	)?;
	// 3. State at the finalized block. First the summary, to know how many records.
	let first = read_proof(
		file.header.state_root,
		&file.state_proof,
		&proven_keys(b.address, 0, &[]),
	)?;
	let info = first[0]
		.as_ref()
		.map(|v| AddressInfo::decode(&mut &v[..]))
		.transpose()
		.map_err(|e| e.to_string())?
		.ok_or("the address has no bindings in the proven state")?;
	let keys = proven_keys(b.address, info.count, &b.anchors);
	let values = read_proof(file.header.state_root, &file.state_proof, &keys)?;
	let records: Vec<BindingRecord> = values[1..1 + info.count as usize]
		.iter()
		.map(|v| {
			v.as_ref()
				.ok_or("a record is missing from the proof")
				.and_then(|v| BindingRecord::decode(&mut &v[..]).map_err(|_| "undecodable record"))
		})
		.collect::<Result<_, _>>()?;
	let record = records
		.get(file.index as usize)
		.ok_or("no such binding index")?;
	if record.pq_key_id != b.pq_key_id()
		|| !record.classical
		|| record.anchors != b.anchors.to_vec()
	{
		return Err("the recorded binding is not this binding (key, kind or anchors differ)".into());
	}
	if record.block > *file.header.number() {
		return Err("the record is newer than the finalized block".into());
	}
	// Anchors: each checkpoint recorded with the claimed MMR root.
	let mut anchors = Vec::new();
	for ((source, height, root), value) in b.anchors.iter().zip(&values[1 + info.count as usize..])
	{
		let v = value.as_ref().ok_or(format!(
			"anchor {} #{height} is not recorded",
			binding::source_name(*source)
		))?;
		let recorded = match source {
			1 => pallet_checkpoints::Checkpoint::decode(&mut &v[..]).map(|c| c.mmr_root),
			2 => pallet_checkpoints::EthCheckpoint::decode(&mut &v[..]).map(|c| c.mmr_root),
			_ => pallet_checkpoints::sol::SolCheckpoint::decode(&mut &v[..]).map(|c| c.mmr_root),
		}
		.map_err(|e| e.to_string())?;
		if recorded != *root {
			return Err(format!(
				"anchor {} #{height}: MMR root differs",
				binding::source_name(*source)
			));
		}
		anchors.push(
			json!({"source": binding::source_name(*source), "height": height,
			"mmr_root": format!("0x{}", hex::encode(root))}),
		);
	}
	let status = |s: &Status| match s {
		Status::Active => "active".to_string(),
		Status::Rotated { to } => format!("rotated to #{to}"),
		Status::Revoked => "revoked".to_string(),
	};
	let mut active: Vec<H256> = records
		.iter()
		.filter(|r| r.status == Status::Active)
		.map(|r| r.pq_key_id)
		.collect();
	active.sort();
	active.dedup();
	let anchor_text: Vec<String> = b
		.anchors
		.iter()
		.map(|(s, h, _)| format!("{} #{h}", binding::source_name(*s)))
		.collect();
	Ok(json!({
		"valid": true,
		"statement": format!(
			"The holder of the {} key of {} and the holder of post-quantum key 0x{} signed this binding; \
			 Quantum Vault recorded it in block #{} (not before {}), and block #{} finalizes that record.",
			b.address.chain().name(), b.address.to_text(), hex::encode(b.pq_key_id()), record.block,
			if anchor_text.is_empty() { "no anchor".to_string() } else { anchor_text.join(", ") },
			file.header.number(),
		),
		"address": b.address.to_text(),
		"chain": b.address.chain().name(),
		"binding_index": file.index,
		"pq_key_id": format!("0x{}", hex::encode(b.pq_key_id())),
		"signatures": format!("{} classical + ML-DSA-87 + SLH-DSA-SHAKE-128s (all verified)",
			match file.classical_signature {
				ClassicalSignature::Bip137(_) => "BIP-137",
				ClassicalSignature::Eip191(_) => "EIP-191",
				ClassicalSignature::Ed25519(_) => "Ed25519",
			}),
		"recorded_in_block": record.block,
		"recorded_at_ms": record.timestamp_ms,
		"anchors": anchors,
		"finalized_block": *file.header.number(),
		"finalized_hash": format!("0x{}", hex::encode(file.header.hash())),
		"grandpa": {
			"set_id": file.set_id,
			"set_hash": format!("0x{}", hex::encode(set_hash)),
			"authorities": file.authorities.len(),
			"signers": signers,
			"signatures": "ML-DSA-87 precommits, >= 2/3 of the set (verified)",
		},
		"status_at_finalized_block": status(&record.status),
		"address_records": records.iter().enumerate().map(|(i, r)| json!({
			"index": i, "pq_key_id": format!("0x{}", hex::encode(r.pq_key_id)), "status": status(&r.status),
			"block": r.block, "classical": r.classical, "rotated_from": r.rotated_from,
		})).collect::<Vec<_>>(),
		"disputed_at_finalized_block": active.len() > 1,
		"disputed_ever": info.disputed,
	}))
}

/// Verify a file's bytes.
pub fn verify_bytes(bytes: &[u8], expected_set: Option<H256>) -> Result<Value, String> {
	let f = QvBindFile::decode(&mut &bytes[..]).map_err(|e| format!("not a .qvbind file: {e}"))?;
	verify(&f, expected_set)
}

/// `sc_consensus_grandpa::FinalityProof`, as `grandpa_proveFinality` encodes it.
#[derive(Decode)]
struct FinalityProof {
	block: H256,
	justification: Vec<u8>,
	#[allow(dead_code)]
	unknown_headers: Vec<Header>,
}

fn header_from_json(v: &Value) -> Result<Header, String> {
	use crate::node::bytes;
	let h256 = |k: &str| bytes(&v[k]).map(|b| H256::from_slice(&b));
	let number = u32::from_str_radix(
		v["number"]
			.as_str()
			.ok_or("header number")?
			.trim_start_matches("0x"),
		16,
	)
	.map_err(|e| e.to_string())?;
	let logs = v["digest"]["logs"]
		.as_array()
		.ok_or("header digest")?
		.iter()
		.map(|l| sp_runtime::DigestItem::decode(&mut &bytes(l)?[..]).map_err(|e| e.to_string()))
		.collect::<Result<Vec<_>, String>>()?;
	Ok(Header::new(
		number,
		h256("extrinsicsRoot")?,
		h256("stateRoot")?,
		h256("parentHash")?,
		sp_runtime::Digest { logs },
	))
}

/// Build the bundle of binding `index` of `address` from a node.
pub fn export(
	node: &crate::node::Node,
	address: Address,
	index: u32,
) -> Result<QvBindFile, String> {
	use crate::node::bytes;
	let records: Vec<BindingRecord> = node.runtime_call("KeyBindingApi_bindings", address)?;
	let record = records
		.get(index as usize)
		.ok_or(format!("{} has no binding #{index}", address.to_text()))?;
	if !record.classical {
		return Err(format!(
			"binding #{index} comes from a rotation (signed by the previous post-quantum key only): \
			 export the original binding #{} instead",
			record.rotated_from.unwrap_or(0)
		));
	}
	// 1. The bind extrinsic, in the block that recorded it.
	let at = node.call("chain_getBlockHash", serde_json::json!([record.block]))?;
	let block = node.call("chain_getBlock", serde_json::json!([at]))?;
	let (binding, classical_signature, pq_signature) = block["block"]["extrinsics"]
		.as_array()
		.ok_or("block without extrinsics")?
		.iter()
		.filter_map(|x| qv_runtime::UncheckedExtrinsic::decode(&mut &bytes(x).ok()?[..]).ok())
		.find_map(|x| match x.function {
			qv_runtime::RuntimeCall::KeyBinding(pallet_key_binding::Call::bind {
				binding,
				classical_signature,
				pq_signature,
			}) if binding.address == address && binding.pq_key_id() == record.pq_key_id => {
				Some((binding, classical_signature, pq_signature.into_inner()))
			}
			_ => None,
		})
		.ok_or(format!(
			"the bind extrinsic is not in block #{}",
			record.block
		))?;
	// 2. A GRANDPA justification of a block >= the record's: a stored one if the
	//    node has it, otherwise the next one the voters produce.
	//    `grandpa_proveFinality` errors ("Block not covered by authority set
	//    changes") when no justification is stored after the block yet: that is
	//    the common case on a young chain, not a failure.
	let stored = match node.call("grandpa_proveFinality", serde_json::json!([record.block])) {
		Ok(v) => v,
		Err(e) => {
			eprintln!("no stored justification covers block #{} ({e})", record.block);
			serde_json::Value::Null
		},
	};
	let (target, justification) = if stored.is_null() {
		eprintln!("waiting for the next GRANDPA justification…");
		let j = node.next_justification(record.block, std::time::Duration::from_secs(180))?;
		let g = GrandpaJustification::<Header>::decode(&mut &j[..]).map_err(|e| e.to_string())?;
		(g.commit.target_hash, j)
	} else {
		let p = FinalityProof::decode(&mut &bytes(&stored)?[..])
			.map_err(|e| format!("finality proof: {e}"))?;
		(p.block, p.justification)
	};
	let header = header_from_json(&node.call(
		"chain_getHeader",
		serde_json::json!([format!("0x{}", hex::encode(target))]),
	)?)?;
	if header.hash() != target {
		return Err("the node returned a header that does not hash to the finalized block".into());
	}
	let authorities: AuthorityList =
		node.runtime_call_at("GrandpaApi_grandpa_authorities", (), target)?;
	let set_id: u64 = node.runtime_call_at("GrandpaApi_current_set_id", (), target)?;
	// 3. Storage proof at the finalized block.
	let info: AddressInfo = node.runtime_call_at("KeyBindingApi_address_info", address, target)?;
	let keys: Vec<String> = proven_keys(address, info.count, &binding.anchors)
		.iter()
		.map(|k| format!("0x{}", hex::encode(k)))
		.collect();
	let proof = node.call(
		"state_getReadProof",
		serde_json::json!([keys, format!("0x{}", hex::encode(target))]),
	)?;
	let state_proof = proof["proof"]
		.as_array()
		.ok_or("state_getReadProof")?
		.iter()
		.map(bytes)
		.collect::<Result<Vec<_>, _>>()?;
	let file = QvBindFile {
		magic: MAGIC,
		version: VERSION,
		index,
		binding,
		classical_signature,
		pq_signature,
		header,
		justification,
		set_id,
		authorities,
		state_proof,
	};
	verify(&file, None).map_err(|e| format!("the exported bundle does not verify: {e}"))?;
	Ok(file)
}

#[cfg(test)]
mod tests {
	use super::*;
	use frame_support::assert_ok;
	use pallet_key_binding::binding::VERSION as BINDING_VERSION;
	use qv_runtime::{
		KeyBinding, RuntimeGenesisConfig, RuntimeOrigin, System, genesis_config_presets,
	};
	use qv_wallet_core::{BtcKind, Chain, PqWallet, SourceWallet};
	use sp_core::Pair as _;
	use sp_runtime::BuildStorage;
	use sp_state_machine::Backend as _;

	const ABANDON: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

	fn merge(a: &mut Value, b: Value) {
		match (a, b) {
			(Value::Object(a), Value::Object(b)) => {
				for (k, v) in b {
					merge(a.entry(k).or_insert(Value::Null), v);
				}
			}
			(a, b) => *a = b,
		}
	}

	/// A chain state with one binding, a finalized header over it, a justification
	/// by 3 of 4 dev authorities, and the bundle.
	fn bundle(signers: &[&str]) -> (QvBindFile, PqWallet) {
		let patch: Value = serde_json::from_slice(
			&genesis_config_presets::get_preset(&sp_genesis_builder::DEV_RUNTIME_PRESET.into())
				.unwrap(),
		)
		.unwrap();
		let mut config = serde_json::to_value(RuntimeGenesisConfig::default()).unwrap();
		merge(&mut config, patch);
		let config: RuntimeGenesisConfig = serde_json::from_value(config).unwrap();
		let mut ext: sp_io::TestExternalities = config.build_storage().unwrap().into();
		let acc = SourceWallet::from_mnemonic(ABANDON, "")
			.unwrap()
			.account(Chain::Bitcoin, BtcKind::P2wpkh, 0)
			.unwrap();
		let pq = PqWallet::from_mnemonic(&PqWallet::generate_mnemonic().unwrap(), "").unwrap();
		let (binding, c, q) = ext.execute_with(|| {
			System::set_block_number(3);
			pallet_timestamp::Now::<Runtime>::put(1_797_300_000_000u64);
			let (qv_genesis, nonce, anchors) = KeyBinding::binding_template(acc.address);
			let b = Binding {
				version: BINDING_VERSION,
				qv_genesis,
				address: acc.address,
				pq_public_key: pq.public_bytes().try_into().unwrap(),
				nonce,
				anchors: anchors.try_into().unwrap(),
			};
			let c = acc.sign(&b.text()).unwrap();
			let q = pq.sign(&b.pq_message()).unwrap();
			assert_ok!(KeyBinding::bind(
				RuntimeOrigin::signed(qv_pq_substrate::dev::account("Bob")),
				b.clone(),
				c.clone(),
				q.clone().try_into().unwrap()
			));
			(b, c, q)
		});
		ext.commit_all().unwrap();
		let backend = ext.as_backend();
		let root = backend
			.storage_root(std::iter::empty(), sp_core::storage::StateVersion::V1)
			.0;
		let keys = proven_keys(binding.address, 1, &binding.anchors);
		let proof = sp_state_machine::prove_read(backend, &keys).unwrap();
		let header = Header::new(
			5,
			H256::repeat_byte(1),
			root,
			H256::repeat_byte(2),
			Default::default(),
		);

		let names = ["//Alice", "//Bob", "//Charlie", "//Dave"];
		let pair = |n: &str| sp_consensus_grandpa::AuthorityPair::from_string(n, None).unwrap();
		let authorities: AuthorityList = names.iter().map(|n| (pair(n).public(), 1)).collect();
		let (round, set_id) = (7u64, 0u64);
		let precommit = finality_grandpa::Precommit {
			target_hash: header.hash(),
			target_number: 5,
		};
		let precommits = signers
			.iter()
			.map(|n| {
				let msg = finality_grandpa::Message::Precommit(precommit.clone());
				let payload = sp_consensus_grandpa::localized_payload(round, set_id, &msg);
				finality_grandpa::SignedPrecommit {
					precommit: precommit.clone(),
					signature: pair(n).sign(&payload),
					id: pair(n).public(),
				}
			})
			.collect();
		let justification = GrandpaJustification::<Header> {
			round,
			commit: finality_grandpa::Commit {
				target_hash: header.hash(),
				target_number: 5,
				precommits,
			},
			votes_ancestries: vec![],
		};
		let file = QvBindFile {
			magic: MAGIC,
			version: VERSION,
			index: 0,
			binding,
			classical_signature: c,
			pq_signature: q,
			header,
			justification: justification.encode(),
			set_id,
			authorities,
			state_proof: proof.into_iter_nodes().collect(),
		};
		(file, pq)
	}

	#[test]
	fn a_bundle_verifies_offline() {
		let (f, pq) = bundle(&["//Alice", "//Charlie", "//Dave"]);
		let bytes = f.encode();
		println!(".qvbind: {} bytes", bytes.len());
		let r = verify_bytes(&bytes, None).unwrap();
		assert_eq!(r["valid"], true);
		assert_eq!(r["address"], "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
		assert_eq!(r["grandpa"]["signers"], json!([0, 2, 3]));
		assert_eq!(r["status_at_finalized_block"], "active");
		assert_eq!(r["pq_key_id"], format!("0x{}", hex::encode(pq.key_id())));
		assert!(
			r["anchors"]
				.as_array()
				.unwrap()
				.iter()
				.any(|a| a["source"] == "ethereum")
		);
		// Pinning the authority set.
		let set = authorities_hash(f.set_id, &f.authorities);
		assert!(verify_bytes(&bytes, Some(set)).is_ok());
		assert!(
			verify_bytes(&bytes, Some(H256::zero()))
				.unwrap_err()
				.contains("authority set")
		);
	}

	#[test]
	fn tampered_bundles_fail() {
		let (f, _) = bundle(&["//Alice", "//Bob", "//Dave"]);
		// Not enough precommits.
		let (two, _) = bundle(&["//Alice", "//Bob"]);
		assert!(
			verify(&two, None)
				.unwrap_err()
				.contains("below the threshold")
		);
		// Another state root: the proof no longer matches.
		let mut g = f.clone();
		g.header.state_root = H256::repeat_byte(9);
		assert!(verify(&g, None).is_err());
		// Another binding (other key): signatures and record both disagree.
		let mut g = f.clone();
		g.binding.nonce += 1;
		assert!(verify(&g, None).unwrap_err().contains("signature"));
		// A precommit signed for another round.
		let mut g = f.clone();
		let mut j = GrandpaJustification::<Header>::decode(&mut &g.justification[..]).unwrap();
		j.round += 1;
		g.justification = j.encode();
		assert!(
			verify(&g, None)
				.unwrap_err()
				.contains("precommit signature")
		);
		// An authority set without one of the signers.
		let mut g = f.clone();
		g.authorities.remove(1);
		assert!(
			verify(&g, None)
				.unwrap_err()
				.contains("outside the authority set")
		);
		// Garbage.
		assert!(verify_bytes(b"QVBD", None).is_err());
	}
}
