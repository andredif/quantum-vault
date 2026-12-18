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
//! Verification is `qv-proof` (no runtime, no host functions); this module builds
//! bundles from a node and checks qv-proof's mirrored layouts against the runtime.

use codec::{Decode, Encode};
use pallet_key_binding::{
	AddressInfo, BindingRecord, Status,
	binding::{self, Address, ClassicalSignature},
};
#[cfg(test)]
use pallet_key_binding::binding::Binding;
#[cfg(test)]
use qv_runtime::Header;
use serde_json::{Value, json};
use sp_consensus_grandpa::AuthorityList;
#[cfg(test)]
use sp_consensus_grandpa::GrandpaJustification;
use sp_core::H256;

#[cfg(test)]
pub const MAGIC: [u8; 4] = *b"QVBD";
#[cfg(test)]
pub const VERSION: u8 = 1;

/// The bundle with the runtime's own types (tests: qv-proof's mirror must encode
/// it byte for byte).
#[cfg(test)]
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

#[cfg(test)]
/// Storage keys a bundle proves: address summary, every record, anchor checkpoints
/// (`qv-proof`; checked against the runtime's `hashed_key_for` by the tests).
pub fn proven_keys(address: Address, count: u32, anchors: &[binding::Anchor]) -> Vec<Vec<u8>> {
	qv_proof::proven_keys(address, count, anchors)
}

/// Identifier of an authority set: BLAKE2-256 of `(set_id, authorities)`.
#[cfg(test)]
pub fn authorities_hash(set_id: u64, authorities: &AuthorityList) -> H256 {
	let list = qv_proof::AuthorityList::decode(&mut &authorities.encode()[..])
		.expect("ML-DSA-87 GRANDPA keys have the layout qv-proof mirrors; qed");
	qv_proof::authorities_hash(set_id, &list)
}

/// Offline verification of a runtime-typed bundle (tests).
#[cfg(test)]
pub fn verify(file: &QvBindFile, expected_set: Option<H256>) -> Result<Value, String> {
	verify_bytes(&file.encode(), expected_set)
}

/// Verify a file's bytes.
pub fn verify_bytes(bytes: &[u8], expected_set: Option<H256>) -> Result<Value, String> {
	qv_proof::verify_bytes(bytes, expected_set).map(|r| report_json(&r))
}

fn report_json(r: &qv_proof::Report) -> Value {
	let b = &r.binding;
	let status = |s: &Status| match s {
		Status::Active => "active".to_string(),
		Status::Rotated { to } => format!("rotated to #{to}"),
		Status::Revoked => "revoked".to_string(),
	};
	let anchors: Vec<Value> = b
		.anchors
		.iter()
		.map(|(source, height, root)| {
			json!({"source": binding::source_name(*source), "height": height,
			"mmr_root": format!("0x{}", hex::encode(root))})
		})
		.collect();
	let anchor_text: Vec<String> = b
		.anchors
		.iter()
		.map(|(s, h, _)| format!("{} #{h}", binding::source_name(*s)))
		.collect();
	json!({
		"valid": true,
		"statement": format!(
			"The holder of the {} key of {} and the holder of post-quantum key 0x{} signed this binding; \
			 Quantum Vault recorded it in block #{} (not before {}), and block #{} finalizes that record.",
			b.address.chain().name(), b.address.to_text(), hex::encode(b.pq_key_id()), r.record.block,
			if anchor_text.is_empty() { "no anchor".to_string() } else { anchor_text.join(", ") },
			r.finalized_block,
		),
		"address": b.address.to_text(),
		"chain": b.address.chain().name(),
		"binding_index": r.index,
		"pq_key_id": format!("0x{}", hex::encode(b.pq_key_id())),
		"signatures": format!("{} classical + ML-DSA-87 + SLH-DSA-SHAKE-128s (all verified)",
			match r.classical_signature {
				ClassicalSignature::Bip137(_) => "BIP-137",
				ClassicalSignature::Eip191(_) => "EIP-191",
				ClassicalSignature::Ed25519(_) => "Ed25519",
			}),
		"recorded_in_block": r.record.block,
		"recorded_at_ms": r.record.timestamp_ms,
		"anchors": anchors,
		"finalized_block": r.finalized_block,
		"finalized_hash": format!("0x{}", hex::encode(r.finalized_hash)),
		"grandpa": {
			"set_id": r.set_id,
			"set_hash": format!("0x{}", hex::encode(r.set_hash)),
			"authorities": r.authorities,
			"signers": r.signers,
			"signatures": "ML-DSA-87 precommits, >= 2/3 of the set (verified)",
		},
		"status_at_finalized_block": status(&r.record.status),
		"address_records": r.records.iter().enumerate().map(|(i, rec)| json!({
			"index": i, "pq_key_id": format!("0x{}", hex::encode(rec.pq_key_id)), "status": status(&rec.status),
			"block": rec.block, "classical": rec.classical, "rotated_from": rec.rotated_from,
		})).collect::<Vec<_>>(),
		"disputed_at_finalized_block": r.disputed_now(),
		"disputed_ever": r.address_info.disputed,
	})
}

fn header_from_json(v: &Value) -> Result<qv_proof::Header, String> {
	use crate::node::bytes;
	let h256 = |k: &str| bytes(&v[k]).map(|b| H256::from_slice(&b));
	let number = u32::from_str_radix(v["number"].as_str().ok_or("header number")?.trim_start_matches("0x"), 16)
		.map_err(|e| e.to_string())?;
	let logs = v["digest"]["logs"].as_array().ok_or("header digest")?.iter().map(bytes).collect::<Result<Vec<_>, _>>()?;
	qv_proof::Header::from_rpc(h256("parentHash")?, number, h256("stateRoot")?, h256("extrinsicsRoot")?, &logs)
}

/// Build the bundle of binding `index` of `address` from a node: the RPC calls of
/// `qv_proof::export` (the Binding page makes the same ones), then its assembly.
pub fn export(node: &crate::node::Node, address: Address, index: u32) -> Result<qv_proof::QvBindFile, String> {
	use crate::node::bytes;
	let records: Vec<BindingRecord> = node.runtime_call("KeyBindingApi_bindings", address)?;
	let record = qv_proof::export::exportable_record(&records, &address, index)?;
	// 1. The bind extrinsic, in the block that recorded it.
	let at = node.call("chain_getBlockHash", serde_json::json!([record.block]))?;
	let block = node.call("chain_getBlock", serde_json::json!([at]))?;
	let extrinsics = block["block"]["extrinsics"]
		.as_array()
		.ok_or("block without extrinsics")?
		.iter()
		.map(bytes)
		.collect::<Result<Vec<_>, _>>()?;
	let bind = qv_proof::find_bind(&extrinsics, &address, &record)?;
	// 2. A GRANDPA justification of a block >= the record's: a stored one if the
	//    node has it, otherwise the next one the voters produce.
	//    `grandpa_proveFinality` errors ("Block not covered by authority set
	//    changes") when no justification is stored after the block yet: that is
	//    the common case on a young chain, not a failure.
	let stored = match node.call("grandpa_proveFinality", serde_json::json!([record.block])) {
		Ok(v) => v,
		Err(e) => {
			eprintln!("no stored justification covers block #{} ({e})", record.block);
			Value::Null
		},
	};
	let justification = if stored.is_null() {
		eprintln!("waiting for the next GRANDPA justification…");
		node.next_justification(record.block, std::time::Duration::from_secs(180))?
	} else {
		qv_proof::export::decode_finality_proof(&bytes(&stored)?)?.justification
	};
	let (target, _) = qv_proof::export::justification_target(&justification)?;
	let header = header_from_json(&node.call("chain_getHeader", serde_json::json!([format!("0x{}", hex::encode(target))]))?)?;
	let authorities: AuthorityList = node.runtime_call_at("GrandpaApi_grandpa_authorities", (), target)?;
	let authorities = qv_proof::AuthorityList::decode(&mut &authorities.encode()[..]).map_err(|e| e.to_string())?;
	let set_id: u64 = node.runtime_call_at("GrandpaApi_current_set_id", (), target)?;
	// 3. Storage proof at the finalized block.
	let info: AddressInfo = node.runtime_call_at("KeyBindingApi_address_info", address, target)?;
	let keys: Vec<String> = bind.proven_keys(info.count).iter().map(|k| format!("0x{}", hex::encode(k))).collect();
	let proof = node.call("state_getReadProof", serde_json::json!([keys, format!("0x{}", hex::encode(target))]))?;
	let state_proof = proof["proof"].as_array().ok_or("state_getReadProof")?.iter().map(bytes).collect::<Result<Vec<_>, _>>()?;
	qv_proof::assemble(index, bind, qv_proof::Finality { header, justification, set_id, authorities }, state_proof)
}

#[cfg(test)]
mod tests {
	use super::*;
	use frame_support::assert_ok;
	use pallet_key_binding::binding::VERSION as BINDING_VERSION;
	use qv_runtime::{
		KeyBinding, Runtime, RuntimeGenesisConfig, RuntimeOrigin, System, genesis_config_presets,
	};
	use qv_wallet_core::{BtcKind, Chain, PqWallet, SourceWallet};
	use sp_core::Pair as _;
	use sp_runtime::traits::Header as _;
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


	/// The storage keys the bundle proves, from the runtime's own storage types.
	fn runtime_proven_keys(address: Address, count: u32, anchors: &[binding::Anchor]) -> Vec<Vec<u8>> {
		let mut keys = vec![pallet_key_binding::Addresses::<Runtime>::hashed_key_for(address)];
		keys.extend((0..count).map(|i| pallet_key_binding::Bindings::<Runtime>::hashed_key_for(address, i)));
		for (source, height, _) in anchors {
			keys.push(match source {
				1 => pallet_checkpoints::Checkpoints::<Runtime>::hashed_key_for(*height as u32),
				2 => pallet_checkpoints::EthCheckpoints::<Runtime>::hashed_key_for(height),
				_ => pallet_checkpoints::SolCheckpoints::<Runtime>::hashed_key_for(height),
			});
		}
		keys
	}

	#[test]
	fn qv_proof_mirrors_match_the_runtime() {
		// Storage keys.
		let anchors = [(1u8, 980_260u64, H256::zero()), (2, 15_875_328, H256::zero()), (3, 481_766_250, H256::zero())];
		for a in [
			Address::BtcP2wpkh([1; 20]),
			Address::BtcP2pkh([2; 20]),
			Address::Eth([3; 20]),
			Address::Sol([4; 32]),
		] {
			for count in [0, 1, 5] {
				assert_eq!(proven_keys(a, count, &anchors), runtime_proven_keys(a, count, &anchors));
			}
		}
		// Header with every digest kind: same encoding, same hash.
		let logs = vec![
			sp_runtime::DigestItem::PreRuntime(*b"aura", vec![1, 2, 3]),
			sp_runtime::DigestItem::Consensus(*b"FRNK", vec![4; 40]),
			sp_runtime::DigestItem::Other(vec![5; 3]),
			sp_runtime::DigestItem::RuntimeEnvironmentUpdated,
			sp_runtime::DigestItem::Seal(*b"aura", vec![6; 4628]),
		];
		let h = Header::new(70_000, H256::repeat_byte(1), H256::repeat_byte(2), H256::repeat_byte(3), sp_runtime::Digest { logs });
		let ours = qv_proof::Header::decode(&mut &h.encode()[..]).unwrap();
		assert_eq!(ours.encode(), h.encode());
		assert_eq!(ours.hash(), h.hash());
		// Checkpoint records: the MMR root is read at the right place.
		let btc = pallet_checkpoints::Checkpoint {
			height: 980_260,
			block_hash: H256::repeat_byte(7),
			mmr_root: H256::repeat_byte(8),
			mmr_size: 9,
			observed_at_block: 10,
			observed_at_ms: 11,
			observed_parent_hash: H256::repeat_byte(12),
		};
		assert_eq!(qv_proof::checkpoint_mmr_root(1, &btc.encode()).unwrap(), btc.mmr_root);
		let eth = pallet_checkpoints::EthCheckpoint {
			finalized: pallet_checkpoints::eth::Finalized {
				slot: 1,
				beacon_root: H256::repeat_byte(2),
				block_number: 3,
				block_hash: H256::repeat_byte(4),
				state_root: H256::repeat_byte(5),
				timestamp: 6,
			},
			mmr_root: H256::repeat_byte(13),
			mmr_size: 14,
			observed_at_block: 15,
			observed_at_ms: 16,
			observed_parent_hash: H256::repeat_byte(17),
		};
		assert_eq!(qv_proof::checkpoint_mmr_root(2, &eth.encode()).unwrap(), eth.mmr_root);
		for verification in [
			pallet_checkpoints::sol::Verification::Attested { set_id: 3, signers: 4 },
			pallet_checkpoints::sol::Verification::Certified,
		] {
			let sol = pallet_checkpoints::sol::SolCheckpoint {
				target_slot: 1,
				slot: 2,
				parent_slot: 3,
				block_height: 4,
				blockhash: H256::repeat_byte(5),
				previous_blockhash: H256::repeat_byte(6),
				block_time: -7,
				verification,
				mmr_root: H256::repeat_byte(18),
				mmr_size: 19,
				observed_at_block: 20,
				observed_at_ms: 21,
				observed_parent_hash: H256::repeat_byte(22),
			};
			assert_eq!(qv_proof::checkpoint_mmr_root(3, &sol.encode()).unwrap(), sol.mmr_root);
		}
	}

	#[test]
	fn a_bundle_verifies_offline() {
		let (f, pq) = bundle(&["//Alice", "//Charlie", "//Dave"]);
		let bytes = f.encode();
		println!(".qvbind: {} bytes", bytes.len());
		// qv-proof reads the same file, justification included, byte for byte.
		let mirrored = qv_proof::QvBindFile::decode(&mut &bytes[..]).unwrap();
		assert_eq!(mirrored.encode(), bytes);
		let j = qv_proof::Justification::decode(&mut &f.justification[..]).unwrap();
		assert_eq!(j.encode(), f.justification);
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
	fn assembly_from_a_block_body_gives_the_same_bundle() {
		let (f, _) = bundle(&["//Alice", "//Bob", "//Charlie"]);
		// The block body as a node serves it: an inherent, a transfer, the bind.
		let p = qv_tx::TxParams {
			nonce: 4,
			tip: 0,
			era: qv_tx::Era::mortal(64, 3),
			era_block_hash: H256::repeat_byte(3),
			genesis: H256::repeat_byte(4),
			spec_version: qv_runtime::VERSION.spec_version,
			transaction_version: qv_runtime::VERSION.transaction_version,
		};
		let kp = qv_pq_substrate::dev::keypair("Bob");
		let timestamp = qv_runtime::UncheckedExtrinsic::new_bare(qv_runtime::RuntimeCall::Timestamp(
			pallet_timestamp::Call::set { now: 1_797_300_000_000 },
		))
		.encode();
		let transfer = qv_tx::sign(&kp, &qv_tx::Call::TransferKeepAlive { dest: [1; 32], value: 5 }, &p).unwrap();
		let bind = qv_tx::Call::Bind {
			binding: f.binding.clone(),
			classical_signature: f.classical_signature.clone(),
			pq_signature: f.pq_signature.clone().try_into().unwrap(),
		};
		let bind = qv_tx::sign(&kp, &bind, &qv_tx::TxParams { nonce: 5, ..p }).unwrap();
		let body = vec![timestamp, transfer, bind];
		let record = qv_proof::verify_bytes(&f.encode(), None).unwrap().record;
		let address = f.binding.address;
		let found = qv_proof::find_bind(&body, &address, &record).unwrap();
		assert!(qv_proof::find_bind(&body[..2], &address, &record).unwrap_err().contains("not in block"));
		// Finality as grandpa_proveFinality returns it.
		let fp = qv_proof::FinalityProof {
			block: f.header.hash(),
			justification: f.justification.clone(),
			unknown_headers: vec![],
		};
		let fp = qv_proof::export::decode_finality_proof(&fp.encode()).unwrap();
		let header = qv_proof::Header::decode(&mut &f.header.encode()[..]).unwrap();
		let logs: Vec<Vec<u8>> = header.digest.iter().map(|d| d.encode()).collect();
		let header =
			qv_proof::Header::from_rpc(header.parent_hash, header.number, header.state_root, header.extrinsics_root, &logs)
				.unwrap();
		assert_eq!(found.proven_keys(1), proven_keys(address, 1, &f.binding.anchors));
		let authorities = qv_proof::AuthorityList::decode(&mut &f.authorities.encode()[..]).unwrap();
		let finality = qv_proof::Finality { header, justification: fp.justification, set_id: f.set_id, authorities };
		let assembled = qv_proof::assemble(0, found.clone(), finality.clone(), f.state_proof.clone()).unwrap();
		assert_eq!(assembled.encode(), f.encode());
		// A header that is not the justification's target is refused.
		let mut other = finality;
		other.header.number += 1;
		assert!(qv_proof::assemble(0, found, other, f.state_proof.clone()).unwrap_err().contains("not the block"));
		// Records that come from a rotation cannot be exported.
		let mut rotated = record;
		rotated.classical = false;
		rotated.rotated_from = Some(0);
		assert!(qv_proof::export::exportable_record(&[rotated], &address, 0).unwrap_err().contains("rotation"));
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
