//! `qv-node btc-relay`: relay Bitcoin headers to `pallet-checkpoints`.
//!
//! Reads headers from an Esplora HTTP API (mempool.space, blockstream.info or a
//! self-hosted instance) or from Bitcoin Core's JSON-RPC, compares them with the
//! pallet's best chain (runtime API `CheckpointsApi`), and submits the missing ones
//! in ML-DSA-signed `checkpoints.submit_headers` extrinsics. Relaying headers that
//! add work is free (`Pays::No`), so one honest relayer is enough.
//!
//! The relayer is untrusted: the pallet verifies proof of work, difficulty and
//! timestamps itself. A lying source can only waste the relayer's own fees.
//!
//! Design: `docs/design/M3-checkpoints.md` §6.

use crate::pq_tools::{build_signed, SuriArgs};
use codec::{Decode, Encode};
use pallet_checkpoints::{btc, Tip};
use qv_runtime::RuntimeCall;
use serde_json::{json, Value};
use sp_core::H256;
use std::{thread, time::Duration};

/// Headers per extrinsic (the runtime's `MaxHeadersPerCall`).
pub const BATCH: u32 = 200;

/// Relay Bitcoin headers to a Quantum Vault node.
#[derive(Debug, Clone, clap::Parser)]
pub struct BtcRelayCmd {
	/// Quantum Vault node JSON-RPC endpoint.
	#[arg(long, default_value = "http://127.0.0.1:9944")]
	pub node: String,
	/// Esplora API base URL (e.g. https://mempool.space/api).
	#[arg(long, conflicts_with = "bitcoind")]
	pub esplora: Option<String>,
	/// Bitcoin Core JSON-RPC URL (e.g. http://127.0.0.1:8332).
	#[arg(long)]
	pub bitcoind: Option<String>,
	/// Bitcoin Core RPC user (with --bitcoind-password), or use --bitcoind-cookie.
	#[arg(long, requires = "bitcoind")]
	pub bitcoind_user: Option<String>,
	#[arg(long, requires = "bitcoind")]
	pub bitcoind_password: Option<String>,
	/// Bitcoin Core `.cookie` file (`__cookie__:<password>`).
	#[arg(long, requires = "bitcoind")]
	pub bitcoind_cookie: Option<std::path::PathBuf>,
	/// Signer of the relay extrinsics.
	#[clap(flatten)]
	pub signer: SuriArgs,
	/// Sync once and exit (scripts, CI); otherwise keep following the tip.
	#[arg(long)]
	pub once: bool,
	/// Seconds between polls in daemon mode.
	#[arg(long, default_value_t = 30)]
	pub interval: u64,
	/// Relay at most this many headers in this run (0 = no limit).
	#[arg(long, default_value_t = 0)]
	pub max_headers: u32,
}

impl BtcRelayCmd {
	pub fn run(&self) -> sc_cli::Result<()> {
		let source: Box<dyn HeaderSource> = match (&self.esplora, &self.bitcoind) {
			(Some(url), None) => Box::new(Esplora::new(url)),
			(None, Some(url)) => {
				let auth = match (&self.bitcoind_cookie, &self.bitcoind_user) {
					(Some(cookie), _) => Some(std::fs::read_to_string(cookie)?.trim().to_string()),
					(None, Some(user)) => {
						Some(format!("{user}:{}", self.bitcoind_password.clone().unwrap_or_default()))
					},
					(None, None) => None,
				};
				Box::new(BitcoinCore::new(url, auth))
			},
			_ => return Err("pass exactly one of --esplora or --bitcoind".into()),
		};
		let node = NodeRpc::new(&self.node);
		let signer = self.signer.keypair()?;
		let mut relayed = 0u32;
		loop {
			match sync_once(source.as_ref(), &node, &signer, self.max_headers.saturating_sub(relayed))
			{
				Ok(n) => {
					relayed += n;
					if n > 0 {
						eprintln!("btc-relay: relayed {n} headers ({relayed} in total)");
					}
				},
				Err(e) if self.once => return Err(e.into()),
				Err(e) => eprintln!("btc-relay: {e} (retrying)"),
			}
			if self.once || (self.max_headers > 0 && relayed >= self.max_headers) {
				return Ok(())
			}
			thread::sleep(Duration::from_secs(self.interval));
		}
	}
}

/// One round: catch the pallet up with the source. Returns the number of headers relayed.
pub fn sync_once(
	source: &dyn HeaderSource,
	node: &NodeRpc,
	signer: &qv_pq_substrate::qv_pq_crypto::Keypair,
	limit: u32,
) -> Result<u32, String> {
	let best = node.best_tip()?.ok_or("pallet-checkpoints has no start (genesis)")?;
	let start = find_common_height(best, source, |h| node.canonical_hash(h))? + 1;
	let tip = source.tip_height()?;
	if tip < start {
		return Ok(0)
	}
	let total = if limit == 0 { tip + 1 - start } else { (tip + 1 - start).min(limit) };
	eprintln!(
		"btc-relay: pallet best #{} , source tip #{tip}; relaying #{start}..=#{}",
		best.height,
		start + total - 1
	);
	let genesis = node.genesis_hash()?;
	let mut done = 0;
	while done < total {
		let from = start + done;
		let count = (total - done).min(BATCH);
		let headers = source.headers(from, count)?;
		if headers.len() as u32 != count {
			return Err(format!("source returned {} headers for #{from}+{count}", headers.len()))
		}
		let nonce = node.next_nonce(signer)?;
		let call = RuntimeCall::Checkpoints(pallet_checkpoints::Call::submit_headers {
			headers: headers.try_into().map_err(|_| "batch larger than MaxHeadersPerCall")?,
		});
		let xt = build_signed(signer, call, nonce, genesis)?;
		node.submit(&xt.encode())?;
		let last = from + count - 1;
		node.wait_best_at_least(last, Duration::from_secs(120))?;
		done += count;
	}
	Ok(total)
}

/// Highest height where the source agrees with the pallet's best chain.
pub fn find_common_height(
	best: Tip,
	source: &dyn HeaderSource,
	canonical: impl Fn(u32) -> Result<Option<H256>, String>,
) -> Result<u32, String> {
	let mut height = best.height;
	let mut ours = Some(best.hash);
	loop {
		let Some(hash) = ours else {
			return Err(format!(
				"the source's chain diverges from the pallet's below #{} (outside the window): \
				 a deep reorganisation or a wrong source",
				height + 1
			))
		};
		if source.hash_at(height)? == Some(hash) {
			return Ok(height)
		}
		height = height.checked_sub(1).ok_or("no common block")?;
		ours = canonical(height)?;
	}
}

// ---------------------------------------------------------------------------
// Header sources
// ---------------------------------------------------------------------------

/// Where Bitcoin headers come from.
pub trait HeaderSource {
	/// Height of the source's best block.
	fn tip_height(&self) -> Result<u32, String>;
	/// Block hash (internal byte order) at `height` on the source's best chain.
	fn hash_at(&self, height: u32) -> Result<Option<H256>, String>;
	/// `count` consecutive raw headers starting at `from`.
	fn headers(&self, from: u32, count: u32) -> Result<Vec<[u8; 80]>, String>;
}

/// Parse a displayed (byte-reversed) block hash.
pub fn parse_displayed_hash(s: &str) -> Result<H256, String> {
	let mut bytes: [u8; 32] = hex::decode(s.trim().trim_matches('"'))
		.map_err(|e| format!("bad hash {s}: {e}"))?
		.try_into()
		.map_err(|_| format!("bad hash length: {s}"))?;
	bytes.reverse();
	Ok(H256(bytes))
}

fn http_get(url: &str) -> Result<String, String> {
	ureq::get(url)
		.timeout(Duration::from_secs(30))
		.call()
		.map_err(|e| format!("GET {url}: {e}"))?
		.into_string()
		.map_err(|e| format!("GET {url}: {e}"))
}

/// Esplora HTTP API (`/blocks/tip/height`, `/block-height/:h`, `/blocks/:h`).
pub struct Esplora {
	base: String,
}

impl Esplora {
	pub fn new(base: &str) -> Self {
		Esplora { base: base.trim_end_matches('/').to_string() }
	}
}

/// Rebuild an 80-byte header from an Esplora block object and check its hash.
pub fn header_from_esplora(block: &Value) -> Result<(u32, [u8; 80]), String> {
	let field = |k: &str| block.get(k).ok_or_else(|| format!("Esplora block without `{k}`"));
	let num = |k: &str| field(k)?.as_u64().ok_or_else(|| format!("`{k}` is not a number"));
	let hash = |k: &str| parse_displayed_hash(field(k)?.as_str().ok_or("hash is not a string")?);
	let header = btc::Header {
		version: num("version")? as u32 as i32,
		prev_blockhash: hash("previousblockhash")?,
		merkle_root: hash("merkle_root")?,
		time: num("timestamp")? as u32,
		bits: num("bits")? as u32,
		nonce: num("nonce")? as u32,
	};
	if header.hash() != hash("id")? {
		return Err(format!("Esplora block {} does not hash to its id", field("id")?))
	}
	Ok((num("height")? as u32, header.to_bytes()))
}

impl HeaderSource for Esplora {
	fn tip_height(&self) -> Result<u32, String> {
		http_get(&format!("{}/blocks/tip/height", self.base))?
			.trim()
			.parse()
			.map_err(|e| format!("tip height: {e}"))
	}

	fn hash_at(&self, height: u32) -> Result<Option<H256>, String> {
		match ureq::get(&format!("{}/block-height/{height}", self.base))
			.timeout(Duration::from_secs(30))
			.call()
		{
			Ok(r) => Ok(Some(parse_displayed_hash(&r.into_string().map_err(|e| e.to_string())?)?)),
			Err(ureq::Error::Status(404, _)) => Ok(None),
			Err(e) => Err(format!("block-height/{height}: {e}")),
		}
	}

	fn headers(&self, from: u32, count: u32) -> Result<Vec<[u8; 80]>, String> {
		// `/blocks/:h` returns up to 10 blocks, from `h` downwards.
		let mut out = Vec::with_capacity(count as usize);
		let mut next = from;
		while next < from + count {
			let top = (next + 9).min(from + count - 1);
			let blocks: Value = serde_json::from_str(&http_get(&format!("{}/blocks/{top}", self.base))?)
				.map_err(|e| format!("blocks/{top}: {e}"))?;
			let mut page: Vec<(u32, [u8; 80])> = blocks
				.as_array()
				.ok_or("blocks: not an array")?
				.iter()
				.map(header_from_esplora)
				.collect::<Result<_, _>>()?;
			page.sort_by_key(|(h, _)| *h);
			for (h, raw) in page {
				if h == next && h <= top {
					out.push(raw);
					next += 1;
				}
			}
			if next <= top {
				return Err(format!("Esplora did not return block #{next}"))
			}
		}
		check_linked(&out)?;
		Ok(out)
	}
}

/// Bitcoin Core JSON-RPC (`getblockcount`, `getblockhash`, `getblockheader`).
pub struct BitcoinCore {
	url: String,
	auth: Option<String>,
}

impl BitcoinCore {
	pub fn new(url: &str, auth: Option<String>) -> Self {
		BitcoinCore { url: url.to_string(), auth }
	}

	fn call(&self, method: &str, params: Value) -> Result<Value, String> {
		let mut req = ureq::post(&self.url).timeout(Duration::from_secs(30));
		if let Some(auth) = &self.auth {
			req = req.set("Authorization", &format!("Basic {}", base64(auth.as_bytes())));
		}
		let body = json!({"jsonrpc": "1.0", "id": "qv", "method": method, "params": params});
		let resp: Value = match req.send_json(body) {
			Ok(r) => r.into_json().map_err(|e| e.to_string())?,
			// Bitcoin Core answers RPC errors with HTTP 404/500 and a JSON body.
			Err(ureq::Error::Status(_, r)) => r.into_json().map_err(|e| e.to_string())?,
			Err(e) => return Err(format!("bitcoind {method}: {e}")),
		};
		if !resp["error"].is_null() {
			return Err(format!("bitcoind {method}: {}", resp["error"]))
		}
		Ok(resp["result"].clone())
	}
}

impl HeaderSource for BitcoinCore {
	fn tip_height(&self) -> Result<u32, String> {
		self.call("getblockcount", json!([]))?.as_u64().map(|h| h as u32).ok_or("getblockcount".into())
	}

	fn hash_at(&self, height: u32) -> Result<Option<H256>, String> {
		match self.call("getblockhash", json!([height])) {
			Ok(v) => Ok(Some(parse_displayed_hash(v.as_str().ok_or("getblockhash")?)?)),
			Err(e) if e.contains("-8") => Ok(None), // height out of range
			Err(e) => Err(e),
		}
	}

	fn headers(&self, from: u32, count: u32) -> Result<Vec<[u8; 80]>, String> {
		let mut out = Vec::with_capacity(count as usize);
		for h in from..from + count {
			let hash = self.call("getblockhash", json!([h]))?;
			let hex = self.call("getblockheader", json!([hash, false]))?;
			let raw: [u8; 80] = hex::decode(hex.as_str().ok_or("getblockheader")?)
				.map_err(|e| e.to_string())?
				.try_into()
				.map_err(|_| "header is not 80 bytes")?;
			if btc::Header::parse(&raw).hash() != parse_displayed_hash(hash.as_str().unwrap_or(""))? {
				return Err(format!("bitcoind header #{h} does not match its hash"))
			}
			out.push(raw);
		}
		check_linked(&out)?;
		Ok(out)
	}
}

fn check_linked(headers: &[[u8; 80]]) -> Result<(), String> {
	for w in headers.windows(2) {
		if btc::Header::parse(&w[1]).prev_blockhash != btc::Header::parse(&w[0]).hash() {
			return Err("source returned headers that are not consecutive".into())
		}
	}
	Ok(())
}

fn base64(input: &[u8]) -> String {
	const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
	for c in input.chunks(3) {
		let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
		for i in 0..4 {
			if i <= c.len() {
				out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
			} else {
				out.push('=');
			}
		}
	}
	out
}

// ---------------------------------------------------------------------------
// Quantum Vault node RPC
// ---------------------------------------------------------------------------

/// Minimal JSON-RPC client for the Quantum Vault node.
pub struct NodeRpc {
	url: String,
}

impl NodeRpc {
	pub fn new(url: &str) -> Self {
		// Accept ws:// URLs too: the node serves HTTP on the same port.
		let url = url.replacen("ws://", "http://", 1).replacen("wss://", "https://", 1);
		NodeRpc { url }
	}

	pub fn call(&self, method: &str, params: Value) -> Result<Value, String> {
		let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
		let resp: Value = ureq::post(&self.url)
			.timeout(Duration::from_secs(30))
			.send_json(body)
			.map_err(|e| format!("node {method}: {e}"))?
			.into_json()
			.map_err(|e| format!("node {method}: {e}"))?;
		if let Some(err) = resp.get("error") {
			return Err(format!("node {method}: {err}"))
		}
		Ok(resp["result"].clone())
	}

	pub fn runtime_call<T: Decode>(&self, method: &str, args: impl Encode) -> Result<T, String> {
		let hex_result = self.call("state_call", json!([method, format!("0x{}", hex::encode(args.encode()))]))?;
		let bytes = hex::decode(hex_result.as_str().unwrap_or("").trim_start_matches("0x"))
			.map_err(|e| e.to_string())?;
		T::decode(&mut &bytes[..]).map_err(|e| format!("{method}: {e}"))
	}

	pub fn best_tip(&self) -> Result<Option<Tip>, String> {
		self.runtime_call("CheckpointsApi_best_tip", ())
	}

	pub fn canonical_hash(&self, height: u32) -> Result<Option<H256>, String> {
		self.runtime_call("CheckpointsApi_canonical_hash", height)
	}

	pub fn genesis_hash(&self) -> Result<H256, String> {
		let v = self.call("chain_getBlockHash", json!([0]))?;
		let bytes = hex::decode(v.as_str().unwrap_or("").trim_start_matches("0x")).map_err(|e| e.to_string())?;
		Ok(H256::from_slice(&bytes))
	}

	pub fn next_nonce(&self, signer: &qv_pq_substrate::qv_pq_crypto::Keypair) -> Result<u32, String> {
		let account = crate::pq_tools::account_of(signer);
		let v = self.call("system_accountNextIndex", json!([account.to_string()]))?;
		v.as_u64().map(|n| n as u32).ok_or_else(|| "system_accountNextIndex".into())
	}

	pub fn submit(&self, extrinsic: &[u8]) -> Result<(), String> {
		self.call("author_submitExtrinsic", json!([format!("0x{}", hex::encode(extrinsic))])).map(|_| ())
	}

	/// Wait until the pallet's best tip reaches `height` (the extrinsic was included).
	pub fn wait_best_at_least(&self, height: u32, timeout: Duration) -> Result<(), String> {
		let start = std::time::Instant::now();
		while start.elapsed() < timeout {
			if self.best_tip()?.is_some_and(|t| t.height >= height) {
				return Ok(())
			}
			thread::sleep(Duration::from_secs(2));
		}
		Err(format!("best tip did not reach #{height} within {timeout:?} (extrinsic dropped?)"))
	}
}

#[cfg(test)]
pub(crate) mod tests {
	use super::*;
	use std::{
		io::{BufRead, BufReader, Read, Write},
		net::TcpListener,
		sync::Arc,
	};

	/// Real mainnet fixtures: (height, displayed hash, raw header).
	fn fixtures() -> Vec<(u32, String, [u8; 80])> {
		include_str!("../../pallets/checkpoints/fixtures/mainnet-headers.txt")
			.lines()
			.filter(|l| !l.starts_with('#') && !l.trim().is_empty())
			.map(|l| {
				let v: Vec<&str> = l.split_whitespace().collect();
				(v[0].parse().unwrap(), v[1].to_string(), hex::decode(v[2]).unwrap().try_into().unwrap())
			})
			.collect()
	}

	fn esplora_json(height: u32, raw: &[u8; 80]) -> Value {
		let h = btc::Header::parse(raw);
		let disp = |x: &H256| String::from_utf8(btc::display_hash(x).to_vec()).unwrap();
		json!({
			"id": disp(&h.hash()), "height": height, "version": h.version as u32,
			"timestamp": h.time, "bits": h.bits, "nonce": h.nonce,
			"merkle_root": disp(&h.merkle_root), "previousblockhash": disp(&h.prev_blockhash),
			"tx_count": 1, "size": 1, "weight": 4
		})
	}

	/// Tiny HTTP server answering GET paths from a handler (one thread, keep-alive off).
	pub(crate) fn serve(handler: impl Fn(&str) -> Option<String> + Send + Sync + 'static) -> String {
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let addr = listener.local_addr().unwrap();
		let handler = Arc::new(handler);
		thread::spawn(move || {
			for stream in listener.incoming() {
				let mut stream = stream.unwrap();
				let mut reader = BufReader::new(stream.try_clone().unwrap());
				let mut line = String::new();
				reader.read_line(&mut line).unwrap();
				let path = line.split_whitespace().nth(1).unwrap_or("/").to_string();
				let mut len = 0;
				loop {
					let mut h = String::new();
					reader.read_line(&mut h).unwrap();
					if h.to_ascii_lowercase().starts_with("content-length:") {
						len = h[15..].trim().parse().unwrap();
					}
					if h == "\r\n" || h.is_empty() {
						break
					}
				}
				let mut body = vec![0; len];
				reader.read_exact(&mut body).unwrap();
				let key = if body.is_empty() { path } else { String::from_utf8(body).unwrap() };
				let (status, resp) = match handler(&key) {
					Some(b) => ("200 OK", b),
					None => ("404 Not Found", "not found".to_string()),
				};
				write!(
					stream,
					"HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp}",
					resp.len()
				)
				.unwrap();
			}
		});
		format!("http://{addr}")
	}

	fn mock_esplora() -> String {
		let fx = fixtures();
		serve(move |path| {
			if path == "/blocks/tip/height" {
				return Some("977770".into())
			}
			if let Some(h) = path.strip_prefix("/block-height/") {
				let h: u32 = h.parse().ok()?;
				return fx.iter().find(|f| f.0 == h).map(|f| f.1.clone())
			}
			if let Some(h) = path.strip_prefix("/blocks/") {
				let top: u32 = h.parse().ok()?;
				let page: Vec<Value> = (top.saturating_sub(9)..=top)
					.rev()
					.filter_map(|h| fx.iter().find(|f| f.0 == h).map(|f| esplora_json(h, &f.2)))
					.collect();
				return Some(Value::Array(page).to_string())
			}
			None
		})
	}

	#[test]
	fn esplora_headers_are_rebuilt_byte_for_byte() {
		let es = Esplora::new(&mock_esplora());
		assert_eq!(es.tip_height().unwrap(), 977_770);
		let headers = es.headers(977_755, 13).unwrap();
		let fx = fixtures();
		for (i, raw) in headers.iter().enumerate() {
			let expected = fx.iter().find(|f| f.0 == 977_755 + i as u32).unwrap().2;
			assert_eq!(*raw, expected);
		}
		assert_eq!(
			es.hash_at(977_760).unwrap().unwrap(),
			btc::Header::parse(&fx.iter().find(|f| f.0 == 977_760).unwrap().2).hash()
		);
		assert_eq!(es.hash_at(999_999).unwrap(), None);
	}

	#[test]
	fn esplora_block_with_wrong_id_is_rejected() {
		let fx = fixtures();
		let mut block = esplora_json(fx[0].0, &fx[0].2);
		block["nonce"] = json!(1);
		assert!(header_from_esplora(&block).unwrap_err().contains("does not hash"));
	}

	#[test]
	fn bitcoin_core_source_with_basic_auth() {
		let fx = fixtures();
		let url = serve(move |body| {
			if !body.starts_with('{') {
				return None
			}
			let req: Value = serde_json::from_str(body).unwrap();
			let result = match req["method"].as_str().unwrap() {
				"getblockcount" => json!(977_770),
				"getblockhash" => {
					let h = req["params"][0].as_u64().unwrap() as u32;
					match fx.iter().find(|f| f.0 == h) {
						Some(f) => json!(f.1),
						None =>
							return Some(json!({"result": null, "error": {"code": -8, "message": "Block height out of range"}, "id": "qv"}).to_string()),
					}
				},
				"getblockheader" => {
					let hash = req["params"][0].as_str().unwrap();
					json!(hex::encode(fx.iter().find(|f| f.1 == hash).unwrap().2))
				},
				_ => return None,
			};
			Some(json!({"result": result, "error": null, "id": "qv"}).to_string())
		});
		let core = BitcoinCore::new(&url, Some("user:pass".into()));
		assert_eq!(core.tip_height().unwrap(), 977_770);
		assert_eq!(core.headers(977_761, 3).unwrap()[2], fixtures().iter().find(|f| f.0 == 977_763).unwrap().2);
		assert_eq!(core.hash_at(1).unwrap(), None);
	}

	#[test]
	fn common_height_follows_source_reorgs() {
		let es = Esplora::new(&mock_esplora());
		let fx = fixtures();
		let hash_of = |h: u32| btc::Header::parse(&fx.iter().find(|f| f.0 == h).unwrap().2).hash();
		// Pallet and source agree at the pallet tip.
		let tip = Tip { height: 977_765, hash: hash_of(977_765) };
		assert_eq!(find_common_height(tip, &es, |h| Ok(Some(hash_of(h)))).unwrap(), 977_765);
		// The pallet's tip and 977764 are on a stale branch: walk back to 977763.
		let stale = Tip { height: 977_765, hash: H256::repeat_byte(1) };
		let canonical = |h: u32| Ok(Some(if h >= 977_764 { H256::repeat_byte(2) } else { hash_of(h) }));
		assert_eq!(find_common_height(stale, &es, canonical).unwrap(), 977_763);
		// No agreement within the window: error, nothing is submitted.
		assert!(find_common_height(stale, &es, |_| Ok(None)).unwrap_err().contains("diverges"));
	}

	/// Full round against a mock node: the relayer reads the pallet tip through the runtime
	/// API, fetches the missing headers from Esplora and submits ML-DSA-signed extrinsics
	/// that decode to `checkpoints.submit_headers` with exactly those headers.
	#[test]
	fn sync_once_submits_signed_batches_to_the_node() {
		use std::sync::Mutex;
		let fx = fixtures();
		let hash_of = {
			let fx = fx.clone();
			move |h: u32| btc::Header::parse(&fx.iter().find(|f| f.0 == h).unwrap().2).hash()
		};
		let tip = Arc::new(Mutex::new(Tip { height: 977_760, hash: hash_of(977_760) }));
		let submitted: Arc<Mutex<Vec<(u32, Vec<[u8; 80]>)>>> = Default::default();
		let (tip2, sub2, hash_of2) = (tip.clone(), submitted.clone(), hash_of.clone());
		let node_url = serve(move |body| {
			let req: Value = serde_json::from_str(body).ok()?;
			let p = &req["params"];
			let result = match req["method"].as_str()? {
				"state_call" => {
					let encoded = match p[0].as_str()? {
						"CheckpointsApi_best_tip" => Some(*tip2.lock().unwrap()).encode(),
						"CheckpointsApi_canonical_hash" => {
							let h = u32::decode(&mut &hex::decode(&p[1].as_str()?[2..]).ok()?[..]).ok()?;
							Some(hash_of2(h)).encode()
						},
						_ => return None,
					};
					json!(format!("0x{}", hex::encode(encoded)))
				},
				"chain_getBlockHash" => json!(format!("0x{}", hex::encode([7u8; 32]))),
				"system_accountNextIndex" => json!(sub2.lock().unwrap().len()),
				"author_submitExtrinsic" => {
					let bytes = hex::decode(&p[0].as_str()?[2..]).ok()?;
					let xt = qv_runtime::UncheckedExtrinsic::decode(&mut &bytes[..]).ok()?;
					let RuntimeCall::Checkpoints(pallet_checkpoints::Call::submit_headers { headers }) =
						xt.function
					else {
						return None
					};
					let headers = headers.into_inner();
					let last = btc::Header::parse(headers.last()?);
					let mut t = tip2.lock().unwrap();
					*t = Tip { height: t.height + headers.len() as u32, hash: last.hash() };
					sub2.lock().unwrap().push((t.height, headers));
					json!("0x00")
				},
				_ => return None,
			};
			Some(json!({"jsonrpc": "2.0", "id": 1, "result": result}).to_string())
		});
		let signer = crate::pq_tools::keypair_from_suri(
			"//Alice",
			qv_pq_substrate::qv_pq_crypto::SigAlgorithm::MlDsa65,
		)
		.unwrap();
		let es = Esplora::new(&mock_esplora());
		let n = sync_once(&es, &NodeRpc::new(&node_url), &signer, 0).unwrap();
		assert_eq!(n, 10);
		let subs = submitted.lock().unwrap();
		assert_eq!(subs.len(), 1);
		assert_eq!(subs[0].0, 977_770);
		for (i, raw) in subs[0].1.iter().enumerate() {
			assert_eq!(*raw, fx.iter().find(|f| f.0 == 977_761 + i as u32).unwrap().2);
		}
		drop(subs);
		// Nothing left: a second round relays nothing.
		assert_eq!(sync_once(&es, &NodeRpc::new(&node_url), &signer, 0).unwrap(), 0);
	}

	#[test]
	fn base64_matches_rfc4648() {
		assert_eq!(base64(b"user:pass"), "dXNlcjpwYXNz");
		assert_eq!(base64(b"f"), "Zg==");
		assert_eq!(base64(b"fo"), "Zm8=");
		assert_eq!(base64(b"foo"), "Zm9v");
	}
}
