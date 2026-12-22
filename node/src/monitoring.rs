//! Checkpoint monitoring (M3 step 5, `docs/design/M3-monitoring.md`).
//!
//! * [`run`]: every [`REFRESH_BLOCKS`] finalized blocks, read the runtime's
//!   monitoring snapshot and the checkpoint events of the blocks since the last
//!   refresh, and update Prometheus metrics (`qv_*`, on the node's existing
//!   endpoint). Not spawned with `--no-prometheus`.
//! * `qv-node checkpoints health`: the same snapshot over RPC, evaluated against
//!   the thresholds, exit code 0 / 1 / 2.

use crate::{btc_relay::NodeRpc, service::FullClient};
use codec::Decode;
use futures::StreamExt;
use pallet_checkpoints::{
	monitor::{self, Level, Monitoring, Thresholds},
	CheckpointsApi,
};
use prometheus_endpoint::{register, CounterVec, GaugeVec, Opts, PrometheusError, Registry, U64};
use qv_pq_substrate::consensus::attestation::KEY_TYPE;
use sc_client_api::{BlockchainEvents, HeaderBackend, StorageProvider};
use sp_api::ProvideRuntimeApi;
use sp_keystore::KeystorePtr;
use std::sync::Arc;

/// Metrics are refreshed every this many finalized blocks (~30 s).
pub const REFRESH_BLOCKS: u32 = 5;
const LOG: &str = "qv-monitoring";
const SOURCES: [&str; 3] = ["bitcoin", "ethereum", "solana"];

pub struct Metrics {
	height: GaugeVec<U64>,
	source_age: GaugeVec<U64>,
	recorded_age: GaugeVec<U64>,
	total: GaugeVec<U64>,
	latest_attested: GaugeVec<U64>,
	signers: GaugeVec<U64>,
	unattested: GaugeVec<U64>,
	halted: GaugeVec<U64>,
	local_attester: GaugeVec<U64>,
	health: GaugeVec<U64>,
	threshold: GaugeVec<U64>,
	chain: GaugeVec<U64>,
	events: CounterVec<U64>,
	db_bytes: GaugeVec<U64>,
	disk_free: GaugeVec<U64>,
}

fn gauge(r: &Registry, name: &str, help: &str, labels: &[&str]) -> Result<GaugeVec<U64>, PrometheusError> {
	register(GaugeVec::new(Opts::new(name, help), labels)?, r)
}

impl Metrics {
	pub fn register(r: &Registry) -> Result<Self, PrometheusError> {
		Ok(Metrics {
			height: gauge(r, "qv_checkpoint_height", "Latest recorded checkpoint (BTC height, ETH/SOL slot)", &["source"])?,
			source_age: gauge(
				r,
				"qv_checkpoint_source_age_seconds",
				"Now minus the latest checkpoint's own timestamp on the source chain",
				&["source"],
			)?,
			recorded_age: gauge(
				r,
				"qv_checkpoint_recorded_age_seconds",
				"Now minus when Quantum Vault recorded the latest checkpoint",
				&["source"],
			)?,
			total: gauge(r, "qv_checkpoints_total", "Leaves in the source's MMR", &["source"])?,
			latest_attested: gauge(
				r,
				"qv_attestation_latest_attested",
				"Latest due checkpoint with 2/3 dual signatures",
				&["source"],
			)?,
			signers: gauge(r, "qv_attestation_signers", "Signers of the latest due checkpoint", &["source"])?,
			unattested: gauge(
				r,
				"qv_attestation_unattested_due",
				"Due checkpoints newer than the latest attested one (the newest excepted)",
				&["source"],
			)?,
			halted: gauge(r, "qv_source_halted", "1 if Root halted the source", &["source"])?,
			local_attester: gauge(r, "qv_local_attester", "1 if this node holds an attestation set key", &[])?,
			health: gauge(r, "qv_health", "Health level of a check: 0 ok, 1 warning, 2 critical", &["source", "check"])?,
			threshold: gauge(r, "qv_attestation_set", "Attestation set: members, threshold, set_id", &["field"])?,
			chain: gauge(
				r,
				"qv_source_state",
				"Source state: btc_best_height, eth_period, eth_next_committee_known, sol_next_target, sol_open_targets, sol_conflicting_targets",
				&["field"],
			)?,
			db_bytes: gauge(r, "qv_db_bytes", "Size of the node's database on disk", &[])?,
			disk_free: gauge(r, "qv_disk_free_bytes", "Free space on the database's filesystem", &[])?,
			events: register(
				CounterVec::new(Opts::new("qv_events_total", "Checkpoint events in finalized blocks"), &["event"])?,
				r,
			)?,
		})
	}

	pub fn update(&self, m: &Monitoring, local_attester: bool) {
		let now = m.now_ms / 1000;
		for (name, s) in [("bitcoin", &m.btc), ("ethereum", &m.eth), ("solana", &m.sol)] {
			let l = [name];
			self.halted.with_label_values(&l).set(s.halted as u64);
			self.total.with_label_values(&l).set(s.total);
			let Some(h) = s.height else { continue };
			self.height.with_label_values(&l).set(h);
			if s.source_time > 0 {
				self.source_age.with_label_values(&l).set(now.saturating_sub(s.source_time as u64));
			}
			self.recorded_age.with_label_values(&l).set(now.saturating_sub(s.recorded_ms / 1000));
			if let Some((_, n)) = s.due.first() {
				self.signers.with_label_values(&l).set(*n as u64);
			}
			if let Some((h, _)) = s.due.iter().find(|(_, n)| *n >= m.threshold) {
				self.latest_attested.with_label_values(&l).set(*h);
			}
			let missing = monitor::unattested(&s.due, m.threshold);
			self.unattested.with_label_values(&l).set(missing as u64);
		}
		self.local_attester.with_label_values(&[]).set(local_attester as u64);
		for (f, v) in [("members", m.members as u64), ("threshold", m.threshold as u64), ("set_id", m.set_id)] {
			self.threshold.with_label_values(&[f]).set(v);
		}
		for (f, v) in [
			("btc_best_height", m.btc_best.unwrap_or(0) as u64),
			("eth_period", m.eth_period.unwrap_or(0)),
			("eth_next_committee_known", m.eth_next_committee_known as u64),
			("sol_next_target", m.sol_next_target),
			("sol_open_targets", m.sol_open_targets as u64),
			("sol_conflicting_targets", m.sol_conflicting_targets as u64),
		] {
			self.chain.with_label_values(&[f]).set(v);
		}
		for f in monitor::evaluate(m, &Thresholds::default()) {
			self.health.with_label_values(&[f.source, f.check]).set(f.level as u64);
		}
	}

	/// Database size and free disk space (M5 light chain: growth must stay visible).
	pub fn update_disk(&self, db: &std::path::Path) {
		self.db_bytes.with_label_values(&[]).set(crate::db_prune::dir_size(db));
		if let Ok(free) = fs4::available_space(db) {
			self.disk_free.with_label_values(&[]).set(free);
		}
	}

	pub fn count_event(&self, name: &str) {
		self.events.with_label_values(&[name]).inc();
	}
}

/// Variant name of a checkpoints event (`SolanaConflict`, …).
pub fn event_name(e: &pallet_checkpoints::Event<qv_runtime::Runtime>) -> String {
	let d = format!("{e:?}");
	// `SolanaConflict { .. }` or `Event::SolanaConflict { .. }`, depending on the derive.
	let head = d.split(|c: char| c == '{' || c == '(' || c == ' ').next().unwrap_or("");
	head.rsplit("::").next().unwrap_or("").to_string()
}

fn events_key() -> Vec<u8> {
	[sp_io::hashing::twox_128(b"System"), sp_io::hashing::twox_128(b"Events")].concat()
}

type EventRecords = Vec<frame_system::EventRecord<qv_runtime::RuntimeEvent, sp_core::H256>>;

/// Monitoring task. Never returns.
pub async fn run(
	client: Arc<FullClient>,
	keystore: KeystorePtr,
	registry: Registry,
	database_path: Option<std::path::PathBuf>,
) {
	let metrics = match Metrics::register(&registry) {
		Ok(m) => m,
		Err(e) => {
			log::warn!(target: LOG, "checkpoint metrics not registered: {e}");
			return
		},
	};
	let mut finality = client.finality_notification_stream();
	let mut counted_up_to: Option<u32> = None;
	let mut since_refresh = REFRESH_BLOCKS;
	while let Some(n) = finality.next().await {
		since_refresh += 1;
		if since_refresh < REFRESH_BLOCKS {
			continue
		}
		since_refresh = 0;
		if let Some(path) = &database_path {
			metrics.update_disk(path);
		}
		let at = n.hash;
		let number = n.header.number;
		let Ok(m) = client.runtime_api().monitoring(at) else { continue };
		let ours = keystore.keys(KEY_TYPE).unwrap_or_default();
		let members = client.runtime_api().attestation_set(at).map(|s| s.1).unwrap_or_default();
		metrics.update(&m, members.iter().any(|k| ours.contains(k)));

		// Events of the finalized blocks since the last refresh.
		let from = counted_up_to.map_or(number, |c| c + 1);
		for b in from..=number {
			let Ok(Some(hash)) = client.hash(b) else { continue };
			let Ok(Some(raw)) = client.storage(hash, &sc_client_api::StorageKey(events_key())) else { continue };
			let Ok(records) = EventRecords::decode(&mut &raw.0[..]) else { continue };
			for r in records {
				if let qv_runtime::RuntimeEvent::Checkpoints(e) = r.event {
					metrics.count_event(&event_name(&e));
				}
			}
		}
		counted_up_to = Some(number);
	}
}

// ---------------------------------------------------------------------------
// qv-node checkpoints health
// ---------------------------------------------------------------------------

/// Health of the checkpoint sources (exit code 0 ok, 1 warning, 2 critical).
#[derive(Debug, Clone, clap::Parser)]
pub struct CheckpointsCmd {
	#[command(subcommand)]
	pub action: CheckpointsAction,
}

#[derive(Debug, Clone, clap::Subcommand)]
pub enum CheckpointsAction {
	/// Evaluate every source against the thresholds.
	Health {
		#[arg(long, default_value = "http://127.0.0.1:9944")]
		node: String,
		/// JSON output.
		#[arg(long)]
		json: bool,
		/// Only the problems and the overall level (one line when healthy).
		#[arg(long)]
		summary: bool,
		#[arg(long, default_value_t = 2 * 3600)]
		btc_age_warn: u64,
		#[arg(long, default_value_t = 4 * 3600)]
		btc_age_crit: u64,
		#[arg(long, default_value_t = 30 * 60)]
		eth_age_warn: u64,
		#[arg(long, default_value_t = 3600)]
		eth_age_crit: u64,
		/// Solana: grid intervals since the latest record.
		#[arg(long, default_value_t = 5)]
		sol_intervals_warn: u64,
		#[arg(long, default_value_t = 15)]
		sol_intervals_crit: u64,
	},
}

pub fn health_lines(findings: &[monitor::Finding], summary: bool) -> Vec<String> {
	let mark = |l: Level| match l {
		Level::Ok => "ok  ",
		Level::Warning => "WARN",
		Level::Critical => "CRIT",
	};
	let mut lines: Vec<String> = findings
		.iter()
		.filter(|f| !summary || f.level != Level::Ok)
		.map(|f| format!("[{}] {}", mark(f.level), f.message))
		.collect();
	let overall = monitor::overall(findings);
	lines.push(format!(
		"health: {}",
		match overall {
			Level::Ok => "OK",
			Level::Warning => "WARNING",
			Level::Critical => "CRITICAL",
		}
	));
	lines
}

impl CheckpointsCmd {
	pub fn run(&self) -> sc_cli::Result<()> {
		let CheckpointsAction::Health {
			node,
			json,
			summary,
			btc_age_warn,
			btc_age_crit,
			eth_age_warn,
			eth_age_crit,
			sol_intervals_warn,
			sol_intervals_crit,
		} = &self.action;
		let m: Monitoring = NodeRpc::new(node).runtime_call("CheckpointsApi_monitoring", ())?;
		let t = Thresholds {
			btc_age_warn: *btc_age_warn,
			btc_age_crit: *btc_age_crit,
			eth_age_warn: *eth_age_warn,
			eth_age_crit: *eth_age_crit,
			sol_intervals_warn: *sol_intervals_warn,
			sol_intervals_crit: *sol_intervals_crit,
			..Default::default()
		};
		let findings = monitor::evaluate(&m, &t);
		if *json {
			let v: Vec<_> = findings
				.iter()
				.map(|f| {
					serde_json::json!({
						"source": f.source, "check": f.check,
						"level": format!("{:?}", f.level).to_lowercase(), "message": f.message,
					})
				})
				.collect();
			println!("{}", serde_json::to_string_pretty(&v).unwrap());
		} else {
			for l in health_lines(&findings, *summary) {
				println!("{l}");
			}
		}
		std::process::exit(monitor::overall(&findings) as i32)
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use pallet_checkpoints::monitor::SourceMonitor;

	fn snapshot() -> Monitoring {
		let now = 1_797_260_000u64;
		let src = |h: u64, t: i64, due: Vec<(u64, u16)>| SourceMonitor {
			height: Some(h),
			source_time: t,
			recorded_ms: (now - 30) * 1000,
			total: 3,
			interval: 1,
			due,
			halted: false,
		};
		Monitoring {
			now_ms: now * 1000,
			set_id: 0,
			members: 4,
			threshold: 3,
			// Catching up: nothing attested yet.
			btc: src(980_153, now as i64 - 3_000, vec![(980_153, 0), (980_152, 0), (980_151, 0)]),
			btc_best: Some(980_159),
			eth: src(15_870_112, now as i64 - 900, vec![(15_870_112, 4)]),
			eth_period: Some(1937),
			eth_next_committee_known: true,
			eth_period_elapsed_secs: Some(10_000),
			sol: src(481_478_850, now as i64 - 60, vec![(481_478_850, 2)]),
			sol_grid_interval: 150,
			sol_next_target: 481_479_000,
			sol_open_targets: 1,
			sol_conflicting_targets: 0,
		}
	}

	#[test]
	fn metrics_reflect_the_snapshot() {
		let r = Registry::new();
		let m = Metrics::register(&r).unwrap();
		m.update(&snapshot(), true);
		m.count_event("SolanaConflict");
		let get = |g: &GaugeVec<U64>, l: &[&str]| g.with_label_values(l).get();
		assert_eq!(get(&m.height, &["ethereum"]), 15_870_112);
		assert_eq!(get(&m.source_age, &["bitcoin"]), 3_000);
		assert_eq!(get(&m.recorded_age, &["solana"]), 30);
		assert_eq!(get(&m.signers, &["solana"]), 2);
		assert_eq!(get(&m.latest_attested, &["ethereum"]), 15_870_112);
		assert_eq!(get(&m.unattested, &["bitcoin"]), 2, "nothing attested behind the newest");
		assert_eq!(get(&m.unattested, &["ethereum"]), 0);
		assert_eq!(get(&m.local_attester, &[]), 1);
		assert_eq!(get(&m.health, &["bitcoin", "attestations"]), Level::Warning as u64);
		assert_eq!(m.events.with_label_values(&["SolanaConflict"]).get(), 1);
		let text = prometheus_endpoint::prometheus::TextEncoder::new()
			.encode_to_string(&r.gather())
			.unwrap();
		assert!(text.contains("qv_checkpoint_height{source=\"solana\"} 481478850"), "{text}");
	}

	#[test]
	fn health_summary_lists_only_problems() {
		let f = monitor::evaluate(&snapshot(), &Thresholds::default());
		let lines = health_lines(&f, true);
		assert_eq!(lines.last().unwrap(), "health: WARNING");
		assert_eq!(lines.len(), 2, "{lines:?}");
		assert!(lines[0].starts_with("[WARN] bitcoin: 2 due checkpoint(s) since"), "{lines:?}");
		// Skipped checkpoints behind an attested one are covered by it: no alarm.
		let mut s = snapshot();
		s.btc.due = vec![(980_153, 4), (980_152, 0), (980_151, 0)];
		assert_eq!(monitor::overall(&monitor::evaluate(&s, &Thresholds::default())), Level::Ok);
	}

	#[test]
	fn event_names_are_variant_names() {
		let e = pallet_checkpoints::Event::<qv_runtime::Runtime>::SolanaConflict { target: 5 };
		assert_eq!(event_name(&e), "SolanaConflict");
	}

	#[test]
	fn health_over_rpc() {
		use codec::Encode;
		let snap = snapshot();
		let url = crate::btc_relay::tests::serve(move |body| {
			let req: serde_json::Value = serde_json::from_str(body).ok()?;
			(req["params"][0] == "CheckpointsApi_monitoring").then(|| {
				serde_json::json!({"jsonrpc": "2.0", "id": 1, "result": format!("0x{}", hex::encode(snap.encode()))})
					.to_string()
			})
		});
		let m: Monitoring = NodeRpc::new(&url).runtime_call("CheckpointsApi_monitoring", ()).unwrap();
		assert_eq!(m, snapshot());
	}
}
