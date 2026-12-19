//! `qv-node stats-api`: public statistics of the chain for the website.
//!
//! Polls a node over JSON-RPC (normally the gateway's own node on the same Docker
//! network) and serves one cached snapshot to any number of browsers:
//!
//! * `GET /stats`  — JSON snapshot (CORS `*`);
//! * `GET /events` — Server-Sent Events: the snapshot again after every change;
//! * `GET /health` — `ok` once a snapshot exists.
//!
//! Browsers never touch the node: thousands of visitors cost one poll per interval.
//! Counting bindings reads only storage keys (the address is in the key), never the
//! records. It pages through the whole map, which is fine up to ~10^5 addresses;
//! beyond that, switch to counting `KeyBinding` events incrementally.

use std::{
	collections::VecDeque,
	io::{BufRead, BufReader, Write},
	net::{SocketAddr, TcpListener, TcpStream},
	sync::{Arc, Condvar, Mutex},
	time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use pallet_checkpoints::monitor::{self, Monitoring, Thresholds};
use serde_json::{json, Value};
use sp_io::hashing::twox_128;

use crate::btc_relay::NodeRpc;

const LOG: &str = "qv-stats";
/// Blocks kept in `recent_blocks`.
const RECENT: usize = 12;
/// Keys per `state_getKeysPaged` call.
const PAGE: u32 = 1000;

/// Serve chain statistics (JSON + Server-Sent Events) for the website.
#[derive(Debug, Clone, clap::Parser)]
pub struct StatsApiCmd {
	/// Node JSON-RPC endpoint (http:// or ws://).
	#[arg(long, default_value = "http://127.0.0.1:9944")]
	pub node: String,
	/// Listen address of the HTTP API.
	#[arg(long, default_value = "0.0.0.0:8080")]
	pub listen: SocketAddr,
	/// Seconds between polls of the node.
	#[arg(long, default_value_t = 3)]
	pub interval: u64,
	/// Seconds between binding counts (they page through storage).
	#[arg(long, default_value_t = 30)]
	pub bindings_interval: u64,
}

/// Latest snapshot and a version counter, shared with the HTTP threads.
struct Shared {
	state: Mutex<(u64, Arc<String>)>,
	changed: Condvar,
}

impl Shared {
	fn publish(&self, snapshot: &Value) {
		let text = Arc::new(snapshot.to_string());
		let mut s = self.state.lock().unwrap();
		if *s.1 != *text {
			*s = (s.0 + 1, text);
			self.changed.notify_all();
		}
	}
	fn get(&self) -> (u64, Arc<String>) {
		self.state.lock().unwrap().clone()
	}
	/// Wait for a version newer than `seen` (or the timeout, for SSE keep-alives).
	fn wait_newer(&self, seen: u64, timeout: Duration) -> (u64, Arc<String>) {
		let s = self.state.lock().unwrap();
		let (s, _) = self.changed.wait_timeout_while(s, timeout, |s| s.0 <= seen).unwrap();
		s.clone()
	}
}

impl StatsApiCmd {
	pub fn run(&self) -> sc_cli::Result<()> {
		let shared = Arc::new(Shared { state: Mutex::new((0, Arc::new(String::new()))), changed: Condvar::new() });
		let listener = TcpListener::bind(self.listen)?;
		eprintln!("stats-api: listening on http://{} (node {})", self.listen, self.node);
		{
			let shared = shared.clone();
			std::thread::spawn(move || {
				for stream in listener.incoming().flatten() {
					let shared = shared.clone();
					std::thread::spawn(move || {
						let _ = serve(stream, &shared);
					});
				}
			});
		}
		let rpc = NodeRpc::new(&self.node);
		let mut poller = Poller::default();
		loop {
			match poller.poll(&rpc, Duration::from_secs(self.bindings_interval)) {
				Ok(snapshot) => shared.publish(&snapshot),
				Err(e) => {
					log::warn!(target: LOG, "{e}");
					eprintln!("stats-api: {e} (retrying)");
				},
			}
			std::thread::sleep(Duration::from_secs(self.interval.max(1)));
		}
	}
}

#[derive(Default)]
struct Poller {
	static_info: Option<Value>,
	recent: VecDeque<Value>,
	/// (block number, when we first saw it): average block time.
	seen: VecDeque<(u64, Instant)>,
	bindings: Option<(Instant, Value)>,
}

fn number(v: &Value) -> Result<u64, String> {
	let s = v["number"].as_str().ok_or("header without number")?;
	u64::from_str_radix(s.trim_start_matches("0x"), 16).map_err(|e| e.to_string())
}

fn unix_ms() -> u64 {
	SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Storage prefix of a FRAME storage item.
fn storage_prefix(pallet: &str, item: &str) -> Vec<u8> {
	[twox_128(pallet.as_bytes()), twox_128(item.as_bytes())].concat()
}

/// All keys under `prefix` (paged).
fn keys(rpc: &NodeRpc, prefix: &[u8], at: &str) -> Result<Vec<Vec<u8>>, String> {
	let prefix_hex = format!("0x{}", hex::encode(prefix));
	let mut out = Vec::new();
	let mut start: Option<String> = None;
	loop {
		let page = rpc.call("state_getKeysPaged", json!([prefix_hex, PAGE, start, at]))?;
		let page = page.as_array().ok_or("state_getKeysPaged: not an array")?;
		for k in page {
			let k = k.as_str().ok_or("state_getKeysPaged: key not a string")?;
			out.push(hex::decode(k.trim_start_matches("0x")).map_err(|e| e.to_string())?);
		}
		if page.len() < PAGE as usize {
			return Ok(out);
		}
		start = page.last().and_then(|k| k.as_str()).map(str::to_string);
	}
}

/// Bound addresses per chain and binding records, at block `at`.
///
/// `Addresses` keys are `prefix ++ blake2_128(address) ++ address`; the first byte
/// of the SCALE-encoded `qv_binding::Address` is its variant (0 BTC P2WPKH,
/// 1 BTC P2PKH, 2 ETH, 3 SOL).
fn count_bindings(rpc: &NodeRpc, at: &str) -> Result<Value, String> {
	let addresses = storage_prefix("KeyBinding", "Addresses");
	let (mut btc, mut eth, mut sol) = (0u64, 0u64, 0u64);
	for k in keys(rpc, &addresses, at)? {
		match k.get(addresses.len() + 16) {
			Some(0 | 1) => btc += 1,
			Some(2) => eth += 1,
			Some(3) => sol += 1,
			_ => {},
		}
	}
	let records = keys(rpc, &storage_prefix("KeyBinding", "Bindings"), at)?.len();
	Ok(json!({
		"addresses": btc + eth + sol,
		"by_chain": { "bitcoin": btc, "ethereum": eth, "solana": sol },
		"records": records,
	}))
}

fn source(m: &monitor::SourceMonitor, members: u16) -> Value {
	json!({
		"height": m.height,
		"source_time": m.source_time,
		"recorded_ms": m.recorded_ms,
		"checkpoints": m.total,
		"halted": m.halted,
		"latest_attested": m.due.first().map(|(h, signers)| json!({
			"height": h, "signers": signers, "of": members,
		})),
	})
}

impl Poller {
	fn poll(&mut self, rpc: &NodeRpc, bindings_every: Duration) -> Result<Value, String> {
		if self.static_info.is_none() {
			self.static_info = Some(json!({
				"chain": rpc.call("system_chain", json!([]))?,
				"genesis_hash": rpc.call("chain_getBlockHash", json!([0]))?,
				"node_version": rpc.call("system_version", json!([]))?,
			}));
		}
		let best_header = rpc.call("chain_getHeader", json!([]))?;
		let best = number(&best_header)?;
		let finalized_hash = rpc.call("chain_getFinalizedHead", json!([]))?;
		let finalized = number(&rpc.call("chain_getHeader", json!([finalized_hash]))?)?;
		let health = rpc.call("system_health", json!([]))?;

		// New blocks since the last poll (at most RECENT), newest first.
		let newest_known = self.recent.front().and_then(|b| b["number"].as_u64());
		let from = newest_known.map(|n| n + 1).unwrap_or(0).max(best.saturating_sub(RECENT as u64 - 1));
		for n in from..=best {
			let hash = rpc.call("chain_getBlockHash", json!([n]))?;
			let block = rpc.call("chain_getBlock", json!([hash]))?;
			let extrinsics = block["block"]["extrinsics"].as_array().map(Vec::len).unwrap_or(0);
			self.recent.push_front(json!({
				"number": n, "hash": hash, "extrinsics": extrinsics, "seen_ms": unix_ms(),
			}));
		}
		self.recent.truncate(RECENT);
		if self.seen.back().map(|(n, _)| *n) != Some(best) {
			self.seen.push_back((best, Instant::now()));
			while self.seen.len() > 50 {
				self.seen.pop_front();
			}
		}
		let block_time_ms = match (self.seen.front(), self.seen.back()) {
			(Some((n0, t0)), Some((n1, t1))) if n1 > n0 =>
				Some((t1.duration_since(*t0).as_millis() as u64) / (n1 - n0)),
			_ => None,
		};

		let m: Monitoring = rpc.runtime_call("CheckpointsApi_monitoring", ())?;
		let findings = monitor::evaluate(&m, &Thresholds::default());
		let level = format!("{:?}", monitor::overall(&findings)).to_lowercase();

		let refresh = self.bindings.as_ref().is_none_or(|(t, _)| t.elapsed() >= bindings_every);
		if refresh {
			let hash = rpc.call("chain_getBlockHash", json!([finalized]))?;
			let at = hash.as_str().ok_or("block hash not a string")?.to_string();
			self.bindings = Some((Instant::now(), count_bindings(rpc, &at)?));
		}

		let mut out = self.static_info.clone().unwrap_or_default();
		let obj = out.as_object_mut().expect("static info is an object");
		obj.insert("updated_ms".into(), json!(unix_ms()));
		obj.insert(
			"blocks".into(),
			json!({ "best": best, "finalized": finalized, "avg_block_time_ms": block_time_ms }),
		);
		obj.insert("peers".into(), health["peers"].clone());
		obj.insert("syncing".into(), health["isSyncing"].clone());
		obj.insert("validators".into(), json!({ "attestation_members": m.members, "threshold": m.threshold }));
		obj.insert(
			"bindings".into(),
			self.bindings.as_ref().map(|(_, v)| v.clone()).unwrap_or(Value::Null),
		);
		obj.insert(
			"checkpoints".into(),
			json!({
				"health": level,
				"bitcoin": source(&m.btc, m.members),
				"ethereum": source(&m.eth, m.members),
				"solana": source(&m.sol, m.members),
			}),
		);
		obj.insert("recent_blocks".into(), Value::Array(self.recent.iter().cloned().collect()));
		Ok(out)
	}
}

fn serve(stream: TcpStream, shared: &Shared) -> std::io::Result<()> {
	stream.set_read_timeout(Some(Duration::from_secs(10)))?;
	let mut reader = BufReader::new(stream.try_clone()?);
	let mut request_line = String::new();
	reader.read_line(&mut request_line)?;
	// Skip the headers.
	loop {
		let mut line = String::new();
		if reader.read_line(&mut line)? == 0 || line == "\r\n" || line == "\n" {
			break;
		}
	}
	let mut parts = request_line.split_whitespace();
	let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
	let path = path.split('?').next().unwrap_or("");
	let mut out = stream;
	const CORS: &str = "Access-Control-Allow-Origin: *\r\nAccess-Control-Allow-Methods: GET, OPTIONS\r\n";
	if method == "OPTIONS" {
		return write!(out, "HTTP/1.1 204 No Content\r\n{CORS}Content-Length: 0\r\n\r\n");
	}
	if method != "GET" {
		return write!(out, "HTTP/1.1 405 Method Not Allowed\r\n{CORS}Content-Length: 0\r\n\r\n");
	}
	match path {
		"/stats" => {
			let (version, body) = shared.get();
			if version == 0 {
				return write!(out, "HTTP/1.1 503 Service Unavailable\r\n{CORS}Retry-After: 3\r\nContent-Length: 0\r\n\r\n");
			}
			write!(
				out,
				"HTTP/1.1 200 OK\r\n{CORS}Content-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\n\r\n{}",
				body.len(),
				body
			)
		},
		"/health" => {
			let ok = shared.get().0 > 0;
			let (status, body) = if ok { ("200 OK", "ok") } else { ("503 Service Unavailable", "starting") };
			write!(out, "HTTP/1.1 {status}\r\n{CORS}Content-Length: {}\r\n\r\n{body}", body.len())
		},
		"/events" => {
			out.set_write_timeout(Some(Duration::from_secs(30)))?;
			write!(
				out,
				"HTTP/1.1 200 OK\r\n{CORS}Content-Type: text/event-stream\r\nCache-Control: no-store\r\nX-Accel-Buffering: no\r\n\r\n"
			)?;
			let mut seen = 0;
			loop {
				let (version, body) = shared.wait_newer(seen, Duration::from_secs(15));
				if version > seen {
					write!(out, "event: stats\ndata: {body}\n\n")?;
					seen = version;
				} else {
					write!(out, ": keep-alive\n\n")?;
				}
				out.flush()?;
			}
		},
		_ => write!(out, "HTTP/1.1 404 Not Found\r\n{CORS}Content-Length: 0\r\n\r\n"),
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use codec::Encode;

	#[test]
	fn address_variant_follows_the_hashed_key() {
		// The byte count_bindings reads is the Address variant.
		let addr = qv_binding::Address::Eth([7; 20]);
		let enc = addr.encode();
		assert_eq!(enc[0], 2);
		assert_eq!(qv_binding::Address::Sol([0; 32]).encode()[0], 3);
		assert_eq!(qv_binding::Address::BtcP2pkh([0; 20]).encode()[0], 1);
		let key = pallet_key_binding::pallet::Addresses::<qv_runtime::Runtime>::hashed_key_for(&addr);
		let prefix = storage_prefix("KeyBinding", "Addresses");
		assert_eq!(&key[..32], &prefix[..]);
		assert_eq!(key[32 + 16], 2);
	}
}
