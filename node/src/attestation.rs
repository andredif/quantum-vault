//! Checkpoint attestations on the node side (M3 step 2,
//! `docs/design/M3-attestations.md`):
//!
//! * [`run_worker`]: on every finalised block, a validator whose dual key
//!   (`qvat` key type) is in the attestation set signs the pending checkpoint
//!   statement (ML-DSA-87 + SLH-DSA, ~0.6 s, on a blocking thread) and submits a
//!   feeless general `checkpoints.attest` transaction to its pool.
//! * `qv-node attestation export | verify`: build a self-contained `.qvatt` file
//!   from a node, and check one offline.

use crate::{btc_relay::NodeRpc, pq_tools::build_general, service::FullClient};
use codec::{Decode, Encode};
use futures::StreamExt;
use pallet_checkpoints::{
	attestation::{AttestationFile, CheckpointStatement, Provenance, FILE_MAGIC, FILE_VERSION},
	btc, CheckpointsApi,
};
use qv_pq_substrate::consensus::attestation::{CRYPTO_ID, KEY_TYPE, PUBLIC_LEN};
use qv_runtime::{opaque::Block, RuntimeCall};
use sc_client_api::{BlockchainEvents, HeaderBackend};
use sc_transaction_pool_api::{TransactionPool, TransactionSource};
use serde_json::{json, Value};
use sp_api::ProvideRuntimeApi;
use sp_keystore::KeystorePtr;
use std::{collections::BTreeSet, path::PathBuf, sync::Arc};

const LOG: &str = "qv-attestation";

/// Insert the dev attestation key of `--alice`, `--bob`, … (same secret URI as the
/// consensus keys; a different key thanks to the attestation derivation junction).
pub fn insert_dev_key(keystore: &KeystorePtr, seed: &str) -> Result<(), String> {
	let kp = qv_pq_substrate::consensus::attestation::keypair_from_suri(seed)?;
	keystore
		.insert(KEY_TYPE, seed, &kp.public().to_bytes())
		.map_err(|_| "keystore refused the attestation key".to_string())
}

/// Sign `msg` with the local dual key `pk` on a separate thread (SLH-DSA signing
/// takes ~0.6 s: keep it off the async executor).
async fn sign_dual(keystore: &KeystorePtr, pk: &[u8], msg: Vec<u8>) -> Option<Vec<u8>> {
	let (ks, pk) = (keystore.clone(), pk.to_vec());
	let (tx, rx) = futures::channel::oneshot::channel();
	std::thread::spawn(move || {
		let _ = tx.send(ks.sign_with(KEY_TYPE, CRYPTO_ID, &pk, &msg));
	});
	rx.await.ok()?.ok()?
}

/// Seconds between Solana polls (target slots are at least a minute apart).
const SOLANA_POLL_SECS: u64 = 20;

/// Attestation worker of a validator. Never returns.
///
/// On every finalized block: sign the pending checkpoint statements of every
/// source; every [`SOLANA_POLL_SECS`], if `solana_rpc` lists providers, observe
/// the latest Solana target slot and sign that observation.
pub async fn run_worker<P>(
	client: Arc<FullClient>,
	pool: Arc<P>,
	keystore: KeystorePtr,
	solana_rpc: Vec<String>,
) where
	P: TransactionPool<Block = Block> + ?Sized + 'static,
{
	if !solana_rpc.is_empty() && solana_rpc.len() < crate::sol_rpc::MIN_PROVIDERS {
		log::warn!(
			target: LOG,
			"Solana observations disabled: {} --solana-rpc provider(s), at least {} needed",
			solana_rpc.len(),
			crate::sol_rpc::MIN_PROVIDERS
		);
	}
	let observe_solana = solana_rpc.len() >= crate::sol_rpc::MIN_PROVIDERS;
	let genesis = client.info().genesis_hash;
	let mut finality = client.finality_notification_stream();
	// Attestations sent, by (source, height, member).
	let mut submitted: BTreeSet<(u8, u64, u16)> = BTreeSet::new();
	// Solana observations sent, by (target slot, member): a separate set, because a
	// Solana checkpoint's slot is often its target slot, and sharing the key made
	// the attestation of that checkpoint look already sent.
	let mut observed: BTreeSet<(u64, u16)> = BTreeSet::new();
	let mut last_solana = std::time::Instant::now() - std::time::Duration::from_secs(SOLANA_POLL_SECS);
	while let Some(notification) = finality.next().await {
		let at = notification.hash;
		let api = client.runtime_api();
		let Ok((set_id, members)) = api.attestation_set(at) else { continue };
		let ours = keystore.keys(KEY_TYPE).unwrap_or_default();
		let mine: Vec<(u16, Vec<u8>)> = members
			.iter()
			.enumerate()
			.filter(|(_, m)| m.len() == PUBLIC_LEN && ours.contains(m))
			.map(|(i, m)| (i as u16, m.clone()))
			.collect();

		// 1. Attestations of recorded checkpoints.
		for (index, member) in &mine {
			let Ok(statements) = api.pending_attestations(at, *index) else { continue };
			for statement in statements {
				let what = format!("{} #{}", source_name(statement.source), statement.source_height);
				if !submitted.insert((statement.source, statement.source_height, *index)) {
					continue // already in the pool, waiting for a block
				}
				let Some(signature) = sign_dual(&keystore, member, statement.encode()).await else {
					log::warn!(target: LOG, "could not sign the attestation of {what}");
					continue
				};
				let call = RuntimeCall::Checkpoints(pallet_checkpoints::Call::attest {
					statement: statement.clone(),
					member: *index,
					signature: signature.try_into().expect("dual signatures are 12485 bytes"),
				});
				let xt = Decode::decode(&mut &build_general(call).encode()[..]).expect("same encoding");
				match pool.submit_one(at, TransactionSource::Local, xt).await {
					Ok(_) => log::info!(
						target: LOG,
						"✍️  attested {what} (set {set_id}, member {index}, ML-DSA-87 + SLH-DSA)"
					),
					Err(e) => log::warn!(target: LOG, "attestation of {what} rejected: {e}"),
				}
			}
		}

		// 2. Solana observations (phase 1: attested by the validator set).
		if observe_solana && !mine.is_empty() && last_solana.elapsed().as_secs() >= SOLANA_POLL_SECS {
			last_solana = std::time::Instant::now();
			if let Ok(Some(state)) = api.sol_state(at) {
				if !state.halted {
					let urls = solana_rpc.clone();
					let (tx, rx) = futures::channel::oneshot::channel();
					std::thread::spawn(move || {
						let ps: Vec<Box<dyn crate::sol_rpc::SolanaSource + Send>> = urls
							.iter()
							.map(|u| Box::new(crate::sol_rpc::SolanaRpc::new(u)) as _)
							.collect();
						let _ = tx.send(crate::sol_rpc::observe(&ps, state.grid, state.next_target));
					});
					match rx.await {
						Ok(Ok(Some((target, b)))) =>
							for (index, member) in &mine {
								if !observed.insert((target, *index)) {
									continue
								}
								let observation = pallet_checkpoints::sol::Observation {
									version: pallet_checkpoints::sol::OBSERVATION_VERSION,
									qv_genesis: sp_core::H256::from_slice(genesis.as_ref()),
									set_id,
									source: pallet_checkpoints::attestation::SOURCE_SOLANA,
									target_slot: target,
									slot: b.slot,
									parent_slot: b.parent_slot,
									block_height: b.block_height,
									blockhash: b.blockhash,
									previous_blockhash: b.previous_blockhash,
									block_time: b.block_time,
								};
								let msg = (pallet_checkpoints::SOL_OBSERVATION_DOMAIN, &observation).encode();
								let Some(signature) = sign_dual(&keystore, member, msg).await else { continue };
								let call = RuntimeCall::Checkpoints(pallet_checkpoints::Call::observe_solana {
									observation,
									member: *index,
									signature: signature.try_into().expect("dual signatures are 12485 bytes"),
								});
								let xt = Decode::decode(&mut &build_general(call).encode()[..]).expect("same encoding");
								match pool.submit_one(at, TransactionSource::Local, xt).await {
									Ok(_) => log::info!(
										target: LOG,
										"👁️  observed solana target {target}: slot {} (member {index})",
										b.slot
									),
									Err(e) => log::warn!(target: LOG, "solana observation of {target} rejected: {e}"),
								}
							},
						Ok(Ok(None)) => {},
						Ok(Err(e)) => log::warn!(target: LOG, "solana: {e}"),
						Err(_) => {},
					}
				}
			}
		}

		// Forget old submissions (only recent heights can still be pending).
		if observed.len() > 64 {
			observed = observed.iter().rev().take(16).copied().collect();
		}
		if submitted.len() > 96 {
			// Keep the 16 latest entries of each source.
			let mut keep = BTreeSet::new();
			for source in pallet_checkpoints::attestation::SOURCES {
				keep.extend(submitted.iter().rev().filter(|e| e.0 == source).take(16).copied());
			}
			submitted = keep;
		}
	}
}

// ---------------------------------------------------------------------------
// qv-node attestation status | export | verify
// ---------------------------------------------------------------------------

/// Source chain of a checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Source {
	/// Bitcoin mainnet (height).
	Btc,
	/// Ethereum mainnet (beacon slot).
	Eth,
	/// Solana mainnet (slot; phase 1: attested by the validator set).
	Sol,
}

impl Source {
	pub fn id(self) -> u8 {
		match self {
			Source::Btc => pallet_checkpoints::attestation::SOURCE_BITCOIN,
			Source::Eth => pallet_checkpoints::attestation::SOURCE_ETHEREUM,
			Source::Sol => pallet_checkpoints::attestation::SOURCE_SOLANA,
		}
	}
}

pub fn source_name(id: u8) -> &'static str {
	match id {
		1 => "bitcoin",
		2 => "ethereum",
		3 => "solana",
		_ => "unknown",
	}
}

/// Export or verify checkpoint attestations (`.qvatt`).
#[derive(Debug, Clone, clap::Parser)]
pub struct AttestationCmd {
	#[command(subcommand)]
	pub action: AttestationAction,
}

#[derive(Debug, Clone, clap::Subcommand)]
pub enum AttestationAction {
	/// Build a self-contained `.qvatt` file for a checkpoint, from a node.
	Export {
		/// Source chain.
		#[arg(long, value_enum, default_value_t = Source::Btc)]
		source: Source,
		/// Bitcoin height, Ethereum beacon slot or Solana slot of the checkpoint.
		#[arg(long)]
		height: u64,
		/// Output file.
		#[arg(long)]
		out: PathBuf,
		/// Quantum Vault node JSON-RPC endpoint (block bodies must still be available).
		#[arg(long, default_value = "http://127.0.0.1:9944")]
		node: String,
	},
	/// Attestation progress of the latest due checkpoints.
	Status {
		/// How many due checkpoints to show.
		#[arg(long, default_value_t = 5)]
		last: u32,
		#[arg(long, default_value = "http://127.0.0.1:9944")]
		node: String,
	},
	/// Verify a `.qvatt` file offline (no network).
	Verify {
		file: PathBuf,
		/// Expected hash of the attestation set (hex), as published for the chain.
		#[arg(long)]
		set_hash: Option<String>,
	},
}

impl AttestationCmd {
	pub fn run(&self) -> sc_cli::Result<()> {
		match &self.action {
			AttestationAction::Export { source, height, out, node } => {
				let file = export(&NodeRpc::new(node), source.id(), *height)?;
				let report = file.verify().map_err(|e| format!("exported file does not verify: {e}"))?;
				std::fs::write(out, file.encode())?;
				println!("{}", serde_json::to_string_pretty(&describe(&file, &report)).unwrap());
				eprintln!("wrote {} ({} bytes)", out.display(), file.encode().len());
				Ok(())
			},
			AttestationAction::Status { last, node } => {
				for line in status(&NodeRpc::new(node), *last)? {
					println!("{line}");
				}
				Ok(())
			},
			AttestationAction::Verify { file, set_hash } => {
				let bytes = std::fs::read(file)?;
				let report = verify_bytes(&bytes, set_hash.as_deref())?;
				println!("{}", serde_json::to_string_pretty(&report).unwrap());
				Ok(())
			},
		}
	}
}

/// Offline verification of `.qvatt` bytes; returns a human-readable report.
pub fn verify_bytes(bytes: &[u8], expected_set_hash: Option<&str>) -> Result<Value, String> {
	let file = AttestationFile::decode(&mut &bytes[..]).map_err(|e| format!("not a .qvatt file: {e}"))?;
	let report = file.verify().map_err(|e| format!("INVALID: {e}"))?;
	if let Some(expected) = expected_set_hash {
		let got = hex::encode(report.set_hash);
		if got != expected.trim_start_matches("0x").to_ascii_lowercase() {
			return Err(format!("INVALID: attestation set hash {got} is not the expected {expected}"))
		}
	}
	Ok(describe(&file, &report))
}

fn describe(file: &AttestationFile, report: &pallet_checkpoints::attestation::Verified) -> Value {
	let st = &file.statement;
	let disp = |h: &sp_core::H256| String::from_utf8(btc::display_hash(h).to_vec()).unwrap();
	let mut v = json!({
		"valid": true,
		"source": format!("{}-mainnet", source_name(st.source)),
		"mmr_root": format!("0x{}", hex::encode(st.accumulator_root)),
		"mmr_size": st.accumulator_size,
		"quantum_vault_genesis": format!("0x{}", hex::encode(st.qv_genesis)),
		"quantum_vault_block": st.qv_block_number,
		"observed_at_ms": st.qv_timestamp_ms,
		"set_id": file.set_id,
		"set_hash": format!("0x{}", hex::encode(report.set_hash)),
		"signers": report.valid_signers,
		"members": report.members,
		"threshold": report.threshold,
		"signatures": "ML-DSA-87 + SLH-DSA-SHAKE-128s (both verified)",
	});
	if st.source == pallet_checkpoints::attestation::SOURCE_BITCOIN {
		v["bitcoin_height"] = json!(st.source_height);
		v["bitcoin_block_hash"] = json!(disp(&st.source_block_hash));
	} else if st.source == pallet_checkpoints::attestation::SOURCE_SOLANA {
		v["solana_slot"] = json!(st.source_height);
		v["solana_blockhash"] = json!(bs58::encode(st.source_block_hash.0).into_string());
		v["note"] = json!(
			"phase 1: the Solana block was observed and attested by 2/3 of the Quantum Vault validator set, \
			 not verified on chain"
		);
	} else {
		v["beacon_slot"] = json!(st.source_height);
		v["beacon_block_root"] = json!(format!("0x{}", hex::encode(st.source_block_hash)));
		v["note"] = json!("execution block number, hash and state root are in the Ethereum MMR leaf");
	}
	v
}

/// Attestation progress: per source, one line per due checkpoint, newest first.
pub fn status(node: &NodeRpc, last: u32) -> Result<Vec<String>, String> {
	let (set_id, members): (u64, Vec<Vec<u8>>) = node.runtime_call("CheckpointsApi_attestation_set", ())?;
	let threshold = pallet_checkpoints::attestation::threshold(members.len());
	let mut lines = vec![format!("attestation set {set_id}: {} members, threshold {threshold}", members.len())];
	for (source, unit) in [
		(Source::Btc, "settled block(s)"),
		(Source::Eth, "finalized checkpoint(s)"),
		(Source::Sol, "observed checkpoint(s), attested by the validator set"),
	] {
		let name = source_name(source.id());
		let interval: u32 = node.runtime_call("CheckpointsApi_attestation_interval", source.id())?;
		let due: Vec<u64> = node.runtime_call("CheckpointsApi_recent_attestation_due", (source.id(), last))?;
		if due.is_empty() {
			lines.push(format!("{name}: no checkpoint yet"));
			continue
		}
		lines.push(format!("{name}: every {interval} {unit}"));
		for height in due {
			let signers: Vec<(u16, u32)> =
				node.runtime_call("CheckpointsApi_attestations", (source.id(), height))?;
			let mark = if signers.len() >= threshold { "attested" } else { "pending" };
			let who: Vec<String> = signers.iter().map(|(m, b)| format!("{m}@#{b}")).collect();
			lines.push(format!("  {name} #{height}: {}/{} {mark}  [{}]", signers.len(), members.len(), who.join(" ")));
		}
	}
	Ok(lines)
}

/// Collect statement, set and signatures (from the block bodies) into a file.
pub fn export(node: &NodeRpc, source: u8, height: u64) -> Result<AttestationFile, String> {
	let statement: Option<CheckpointStatement> =
		node.runtime_call("CheckpointsApi_attestation_statement", (source, height))?;
	let statement = statement.ok_or(format!("no {} checkpoint at #{height}", source_name(source)))?;
	let (set_id, members): (u64, Vec<Vec<u8>>) = node.runtime_call("CheckpointsApi_attestation_set", ())?;
	let attestations: Vec<(u16, u32)> = node.runtime_call("CheckpointsApi_attestations", (source, height))?;
	if attestations.is_empty() {
		return Err(format!("checkpoint #{height} has no attestations (yet)"))
	}
	let mut signatures = Vec::new();
	for (member, qv_block) in attestations {
		let block_hash = node.call("chain_getBlockHash", json!([qv_block]))?;
		let block = node.call("chain_getBlock", json!([block_hash]))?;
		let found = block["block"]["extrinsics"].as_array().into_iter().flatten().find_map(|x| {
			let bytes = hex::decode(x.as_str()?.trim_start_matches("0x")).ok()?;
			let xt = qv_runtime::UncheckedExtrinsic::decode(&mut &bytes[..]).ok()?;
			match xt.function {
				RuntimeCall::Checkpoints(pallet_checkpoints::Call::attest { statement: s, member: m, signature })
					if s == statement && m == member =>
					Some(signature.into_inner()),
				_ => None,
			}
		});
		match found {
			Some(sig) => signatures.push((member, sig)),
			None => eprintln!("warning: attestation of member {member} not found in block #{qv_block} (pruned?)"),
		}
	}
	Ok(AttestationFile {
		magic: FILE_MAGIC,
		version: FILE_VERSION,
		statement,
		set_id,
		members,
		provenance: Provenance::Genesis,
		signatures,
	})
}

#[cfg(test)]
mod tests {
	use super::*;
	use qv_pq_substrate::consensus::attestation::{keypair_from_suri, CONTEXT};

	fn statement() -> CheckpointStatement {
		CheckpointStatement {
			version: 1,
			qv_genesis: sp_core::H256::repeat_byte(7),
			source: 1,
			source_height: 979_978,
			source_block_hash: sp_core::H256::repeat_byte(1),
			accumulator_root: sp_core::H256::repeat_byte(2),
			accumulator_size: 2_219,
			qv_block_number: 130,
			qv_parent_hash: sp_core::H256::repeat_byte(3),
			qv_timestamp_ms: 1_797_170_000_000,
			set_id: 0,
		}
	}

	fn file(signers: &[usize]) -> AttestationFile {
		let names = ["//Alice", "//Bob", "//Charlie", "//Dave"];
		let st = statement();
		AttestationFile {
			magic: FILE_MAGIC,
			version: FILE_VERSION,
			statement: st.clone(),
			set_id: 0,
			members: names.iter().map(|n| keypair_from_suri(n).unwrap().public().to_bytes()).collect(),
			provenance: Provenance::Genesis,
			signatures: signers
				.iter()
				.map(|&i| {
					(i as u16, keypair_from_suri(names[i]).unwrap().sign(&st.encode(), CONTEXT).unwrap().to_bytes())
				})
				.collect(),
		}
	}

	#[test]
	fn offline_verification_of_qvatt_files() {
		let f = file(&[0, 2, 3]);
		let bytes = f.encode();
		let report = verify_bytes(&bytes, None).unwrap();
		assert_eq!(report["signers"], json!([0, 2, 3]));
		assert_eq!(report["threshold"], 3);
		assert_eq!(report["bitcoin_height"], 979_978);
		// The published set hash must match if given.
		let set_hash = report["set_hash"].as_str().unwrap().to_string();
		assert!(verify_bytes(&bytes, Some(&set_hash)).is_ok());
		assert!(verify_bytes(&bytes, Some("0x00")).unwrap_err().contains("set hash"));
		// Not enough signatures, garbage, tampered statement.
		assert!(verify_bytes(&file(&[0, 1]).encode(), None).unwrap_err().contains("2/3"));
		assert!(verify_bytes(b"not a file", None).is_err());
		let mut t = f;
		t.statement.accumulator_size += 1;
		assert!(verify_bytes(&t.encode(), None).is_err());
		println!(".qvatt (4 members, 3 signatures): {} bytes", bytes.len());
	}

	#[test]
	fn export_collects_signatures_from_block_bodies() {
		let f = file(&[1, 2, 3]);
		let st = f.statement.clone();
		let set = (f.set_id, f.members.clone());
		// Member i's attestation sits in QV block 200 + i, next to unrelated extrinsics.
		let blocks: Vec<(u32, Vec<String>)> = f
			.signatures
			.iter()
			.map(|(m, sig)| {
				let call = RuntimeCall::Checkpoints(pallet_checkpoints::Call::attest {
					statement: st.clone(),
					member: *m,
					signature: sig.clone().try_into().unwrap(),
				});
				let other = RuntimeCall::System(frame_system::Call::remark { remark: vec![1, 2, 3] });
				let xts = [build_general(other), build_general(call)]
					.iter()
					.map(|x| format!("0x{}", hex::encode(x.encode())))
					.collect();
				(200 + *m as u32, xts)
			})
			.collect();
		let attestations: Vec<(u16, u32)> = blocks.iter().map(|(n, _)| ((n - 200) as u16, *n)).collect();
		let st2 = st.clone();
		let url = crate::btc_relay::tests::serve(move |body| {
			let req: Value = serde_json::from_str(body).ok()?;
			let p = &req["params"];
			let result = match req["method"].as_str()? {
				"state_call" => {
					let encoded = match p[0].as_str()? {
						"CheckpointsApi_attestation_statement" => Some(st2.clone()).encode(),
						"CheckpointsApi_attestation_set" => set.encode(),
						"CheckpointsApi_attestations" => attestations.encode(),
						"CheckpointsApi_recent_attestation_due" => {
							let (src, _n) = <(u8, u32)>::decode(&mut &hex::decode(&p[1].as_str()?[2..]).ok()?[..]).ok()?;
							if src == 1 { vec![979_978u64] } else { vec![] }.encode()
						},
						"CheckpointsApi_attestation_interval" => 1u32.encode(),
						_ => return None,
					};
					json!(format!("0x{}", hex::encode(encoded)))
				},
				"chain_getBlockHash" => json!(format!("0x{:064x}", p[0].as_u64()?)),
				"chain_getBlock" => {
					let n = u32::from_str_radix(p[0].as_str()?.trim_start_matches("0x"), 16).ok()?;
					let xts = &blocks.iter().find(|b| b.0 == n)?.1;
					json!({"block": {"extrinsics": xts}})
				},
				_ => return None,
			};
			Some(json!({"jsonrpc": "2.0", "id": 1, "result": result}).to_string())
		});
		let exported = export(&NodeRpc::new(&url), 1, st.source_height).unwrap();
		let lines = status(&NodeRpc::new(&url), 1).unwrap();
		assert_eq!(lines[0], "attestation set 0: 4 members, threshold 3");
		assert_eq!(lines[1], "bitcoin: every 1 settled block(s)");
		assert!(lines[2].contains("bitcoin #979978: 3/4 attested"), "{lines:?}");
		assert_eq!(lines[3], "ethereum: no checkpoint yet");
		assert_eq!(exported.encode(), f.encode(), "export rebuilds exactly the signed file");
		assert_eq!(exported.verify().unwrap().valid_signers, vec![1, 2, 3]);
	}
}
