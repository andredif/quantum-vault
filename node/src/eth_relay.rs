//! `qv-node eth-relay`: relay Ethereum light-client updates to `pallet-checkpoints`.
//!
//! Reads the standard beacon light-client API (any beacon node with the
//! light-client server, or a public endpoint that serves it):
//!
//! * `/eth/v1/beacon/light_client/updates?start_period=P&count=N`: one update per
//!   sync committee period, to catch up periods and learn the next committee;
//! * `/eth/v1/beacon/light_client/finality_update`: the latest finalized header.
//!
//! and submits them in ML-DSA-signed `checkpoints.submit_eth_update` extrinsics
//! (free when they record a new finalized checkpoint). The relayer is untrusted:
//! the pallet checks the sync committee's BLS signature and every Merkle branch.
//!
//! Design: `docs/design/M3-ethereum.md` §4.

use crate::{btc_relay::NodeRpc, pq_tools::{build_signed, SuriArgs}};
use codec::Encode;
use pallet_checkpoints::{eth, EthSyncState};
use qv_runtime::RuntimeCall;
use serde_json::Value;
use std::{thread, time::Duration};

/// Periods fetched per `updates` request (the API's usual maximum is 128).
pub const MAX_PERIODS: u64 = 16;

/// Relay Ethereum finalized checkpoints to a Quantum Vault node.
#[derive(Debug, Clone, clap::Parser)]
pub struct EthRelayCmd {
	/// Quantum Vault node JSON-RPC endpoint.
	#[arg(long, default_value = "http://127.0.0.1:9944")]
	pub node: String,
	/// Beacon API base URL with the light-client endpoints.
	#[arg(long, default_value = "https://ethereum-beacon-api.publicnode.com")]
	pub beacon: String,
	/// Signer of the relay extrinsics.
	#[clap(flatten)]
	pub signer: SuriArgs,
	/// Sync once and exit; otherwise keep following finality.
	#[arg(long)]
	pub once: bool,
	/// Seconds between polls in daemon mode (finality moves every 6.4 minutes).
	#[arg(long, default_value_t = 60)]
	pub interval: u64,
}

/// Where light-client data comes from (a beacon API, or a test double).
pub trait BeaconSource {
	fn updates(&self, start_period: u64, count: u64) -> Result<Vec<eth::Update>, String>;
	fn finality_update(&self) -> Result<eth::Update, String>;
}

pub struct BeaconApi {
	base: String,
}

impl BeaconApi {
	pub fn new(base: &str) -> Self {
		BeaconApi { base: base.trim_end_matches('/').to_string() }
	}

	fn get(&self, path: &str) -> Result<Value, String> {
		ureq::get(&format!("{}{path}", self.base))
			.set("Accept", "application/json")
			.timeout(Duration::from_secs(60))
			.call()
			.map_err(|e| format!("beacon API {path}: {e}"))?
			.into_json()
			.map_err(|e| format!("beacon API {path}: {e}"))
	}
}

impl BeaconSource for BeaconApi {
	fn updates(&self, start_period: u64, count: u64) -> Result<Vec<eth::Update>, String> {
		let v = self.get(&format!("/eth/v1/beacon/light_client/updates?start_period={start_period}&count={count}"))?;
		v.as_array().ok_or("updates: not an array")?.iter().map(eth::json::update).collect()
	}

	fn finality_update(&self) -> Result<eth::Update, String> {
		eth::json::update(&self.get("/eth/v1/beacon/light_client/finality_update")?)
	}
}

impl EthRelayCmd {
	pub fn run(&self) -> sc_cli::Result<()> {
		let beacon = BeaconApi::new(&self.beacon);
		let node = NodeRpc::new(&self.node);
		let signer = self.signer.keypair()?;
		loop {
			match sync_once(&beacon, &node, &signer) {
				Ok(0) => {},
				Ok(n) => eprintln!("eth-relay: submitted {n} update(s)"),
				Err(e) if self.once => return Err(e.into()),
				Err(e) => eprintln!("eth-relay: {e} (retrying)"),
			}
			if self.once {
				return Ok(())
			}
			thread::sleep(Duration::from_secs(self.interval));
		}
	}
}

fn sync_state(node: &NodeRpc) -> Result<EthSyncState, String> {
	let s: Option<EthSyncState> = node.runtime_call("CheckpointsApi_eth_sync_state", ())?;
	s.ok_or_else(|| "the Ethereum light client has no trusted start (genesis eth_bootstrap)".into())
}

fn submit(
	node: &NodeRpc,
	signer: &qv_pq_substrate::qv_pq_crypto::Keypair,
	update: eth::Update,
) -> Result<(), String> {
	let nonce = node.next_nonce(signer)?;
	let call = RuntimeCall::Checkpoints(pallet_checkpoints::Call::submit_eth_update { update: Box::new(update) });
	let xt = build_signed(signer, call, nonce, node.genesis_hash()?)?;
	node.submit(&xt.encode())
}

/// Wait until the light client's finalized slot reaches `slot`, or its
/// next-committee flag becomes true when `committee` is set.
fn wait_for(node: &NodeRpc, slot: u64, committee: bool) -> Result<EthSyncState, String> {
	let start = std::time::Instant::now();
	loop {
		let s = sync_state(node)?;
		if s.finalized_slot >= slot && (!committee || s.next_committee_known) {
			return Ok(s)
		}
		if start.elapsed() > Duration::from_secs(120) {
			return Err(format!("update for slot {slot} not applied within 2 minutes (rejected?)"))
		}
		thread::sleep(Duration::from_secs(2));
	}
}

/// One round. Returns the number of updates submitted.
pub fn sync_once(
	beacon: &dyn BeaconSource,
	node: &NodeRpc,
	signer: &qv_pq_substrate::qv_pq_crypto::Keypair,
) -> Result<u32, String> {
	let mut state = sync_state(node)?;
	if state.halted {
		eprintln!("eth-relay: the Ethereum source is halted on chain; nothing to do");
		return Ok(0)
	}
	let head = beacon.finality_update()?;
	let head_slot = head.finalized_header.beacon.slot;
	let head_period = eth::period(head_slot);
	let mut submitted = 0;

	// Catch up committee periods, one update per period (each finalizes a header in
	// its period and carries the next committee).
	while state.period < head_period || !state.next_committee_known {
		let from = if state.next_committee_known { state.period + 1 } else { state.period };
		let count = (head_period + 1 - from).clamp(1, MAX_PERIODS);
		let updates = beacon.updates(from, count)?;
		if updates.is_empty() {
			break
		}
		let mut progressed = false;
		for u in updates {
			let (slot, p) = (u.finalized_header.beacon.slot, eth::period(u.finalized_header.beacon.slot));
			let teaches = !state.next_committee_known && p == state.period && u.next_sync_committee.is_some();
			if slot <= state.finalized_slot && !teaches {
				continue
			}
			eprintln!("eth-relay: period {p} update (finalized slot {slot})");
			submit(node, signer, u)?;
			submitted += 1;
			state = wait_for(node, slot.max(state.finalized_slot), teaches)?;
			progressed = true;
		}
		if !progressed {
			break
		}
	}

	// Then the latest finalized header.
	if head_slot > state.finalized_slot && eth::period(head_slot) <= state.period + 1 {
		eprintln!(
			"eth-relay: finalized slot {head_slot} (execution block #{})",
			head.finalized_header.execution.block_number
		);
		submit(node, signer, head)?;
		submitted += 1;
		wait_for(node, head_slot, false)?;
	}
	Ok(submitted)
}

#[cfg(test)]
mod tests {
	use super::*;
	use codec::Decode;
	use serde_json::json;
	use sp_core::H256;
	use std::sync::{Arc, Mutex};

	fn fx(name: &str) -> Value {
		let path = format!("{}/../pallets/checkpoints/fixtures/eth/{name}", env!("CARGO_MANIFEST_DIR"));
		serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
	}

	/// The beacon API, from the mainnet fixtures.
	struct Fixtures;
	impl BeaconSource for Fixtures {
		fn updates(&self, start: u64, count: u64) -> Result<Vec<eth::Update>, String> {
			Ok(fx("updates.json")
				.as_array()
				.unwrap()
				.iter()
				.map(|u| eth::json::update(u).unwrap())
				.filter(|u| (start..start + count).contains(&eth::period(u.attested_header.beacon.slot)))
				.collect())
		}
		fn finality_update(&self) -> Result<eth::Update, String> {
			eth::json::update(&fx("finality_update.json"))
		}
	}

	#[test]
	fn relayer_catches_up_periods_then_follows_finality() {
		let net = eth::json::network(&fx("genesis.json"), &fx("fork_schedule.json")).unwrap();
		let root: [u8; 32] =
			hex::decode(fx("bootstrap.json")["block_root"].as_str().unwrap().trim_start_matches("0x"))
				.unwrap()
				.try_into()
				.unwrap();
		let boot = eth::json::bootstrap(&fx("bootstrap.json")).unwrap();
		// A node whose "runtime" is the light client itself.
		let store = Arc::new(Mutex::new(eth::bootstrap(H256(root), &boot).unwrap()));
		let submitted = Arc::new(Mutex::new(Vec::<u64>::new()));
		let (st, sub) = (store.clone(), submitted.clone());
		let url = crate::btc_relay::tests::serve(move |body| {
			let req: Value = serde_json::from_str(body).ok()?;
			let p = &req["params"];
			let result = match req["method"].as_str()? {
				"state_call" if p[0] == "CheckpointsApi_eth_sync_state" => {
					let s = st.lock().unwrap();
					let state = EthSyncState {
						finalized_slot: s.finalized.slot,
						period: eth::period(s.finalized.slot),
						next_committee_known: s.next.is_some(),
						halted: false,
					};
					json!(format!("0x{}", hex::encode(Some(state).encode())))
				},
				"chain_getBlockHash" => json!(format!("0x{}", hex::encode([7u8; 32]))),
				"system_accountNextIndex" => json!(sub.lock().unwrap().len()),
				"author_submitExtrinsic" => {
					let bytes = hex::decode(&p[0].as_str()?[2..]).ok()?;
					let xt = qv_runtime::UncheckedExtrinsic::decode(&mut &bytes[..]).ok()?;
					let RuntimeCall::Checkpoints(pallet_checkpoints::Call::submit_eth_update { update }) = xt.function
					else {
						return None
					};
					let mut s = st.lock().unwrap();
					let v = eth::verify_update(&s, &net, &update, 1_800_000_000).ok()?;
					eth::apply_update(&mut s, v);
					sub.lock().unwrap().push(update.finalized_header.beacon.slot);
					json!("0x00")
				},
				_ => return None,
			};
			Some(json!({"jsonrpc": "2.0", "id": 1, "result": result}).to_string())
		});
		let signer = crate::pq_tools::keypair_from_suri(
			"//Ferdie",
			qv_pq_substrate::qv_pq_crypto::SigAlgorithm::MlDsa65,
		)
		.unwrap();
		let node = NodeRpc::new(&url);
		assert_eq!(sync_once(&Fixtures, &node, &signer).unwrap(), 3);
		// Period 1936 (teaches the committee), period 1937 (rotation), then finality.
		assert_eq!(*submitted.lock().unwrap(), vec![15_859_712, 15_867_904, 15_868_608]);
		assert_eq!(store.lock().unwrap().finalized.block_number, 26_628_183);
		// Nothing new: a second round submits nothing.
		assert_eq!(sync_once(&Fixtures, &node, &signer).unwrap(), 0);
	}
}
