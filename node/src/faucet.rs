//! `qv-node faucet`: gives new wallets of a public testnet the coins for their first bindings.
//!
//! Holds its own account (never the sudo key) and serves a small HTTP API, meant to sit
//! behind the gateway's Caddy as `https://api.<domain>/faucet`:
//!
//! * `GET /faucet`  — address, amount per wallet, whether it can pay now;
//! * `POST /faucet` — `{"account": "<SS58>"}`: one transfer of `--amount` to that account;
//! * `GET /health`  — `ok` when the node answers.
//!
//! **One payment per account, ever.** Every payment is written (and synced) to an
//! append-only ledger *before* it is submitted, with the nonce it uses. If the transaction
//! never reaches the chain, the nonces tell so (see [`Previous`]), and only then can the
//! account ask again. Accounts are free to create, so two more limits protect the pot: payments
//! per IP address (in memory only, never written) and payments per 24 hours in all.

use std::{
	collections::HashMap,
	io::{BufRead, BufReader, Read, Write},
	net::{IpAddr, Ipv6Addr, SocketAddr, TcpListener, TcpStream},
	path::{Path, PathBuf},
	sync::{Arc, Mutex},
	time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use codec::{Decode, Encode};
use qv_pq_substrate::qv_pq_crypto::{Keypair, SigAlgorithm};
use qv_runtime::{AccountId, Runtime, UNIT};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sp_core::{
	crypto::{Ss58AddressFormat, Ss58Codec},
	H256,
};

use crate::{
	btc_relay::NodeRpc,
	pq_tools::{account_of, build_transfer, keypair_from_suri},
};

const DAY: Duration = Duration::from_secs(24 * 3600);
/// Kept in the faucet's account for its own fees and the existential deposit.
const RESERVE: u128 = UNIT;
/// Largest request (line and headers, then body) read from a client.
const MAX_HEAD: u64 = 16 * 1024;
const MAX_BODY: usize = 1024;

type AccountInfo = frame_system::AccountInfo<u32, pallet_balances::AccountData<u128>>;

/// Serve a testnet faucet: one payment per account (HTTP API for the website).
#[derive(Debug, Clone, clap::Parser)]
pub struct FaucetCmd {
	/// Node JSON-RPC endpoint (http:// or ws://).
	#[arg(long, default_value = "http://127.0.0.1:9944")]
	pub node: String,
	/// Listen address of the HTTP API.
	#[arg(long, default_value = "0.0.0.0:8081")]
	pub listen: SocketAddr,
	/// File holding the secret URI of the faucet's account (never the sudo key).
	#[arg(long)]
	pub suri_file: PathBuf,
	/// Payments already made (append-only, one JSON object per line). Keep it: it is the
	/// memory of who was paid.
	#[arg(long)]
	pub ledger: PathBuf,
	/// Plancks per account (1 UNIT = 10^12).
	#[arg(long, default_value_t = UNIT)]
	pub amount: u128,
	/// Payments per IP address (IPv6: per /64) in 24 hours; 0 = no limit.
	#[arg(long, default_value_t = 3)]
	pub per_ip: usize,
	/// Payments in 24 hours in all; 0 = no limit.
	#[arg(long, default_value_t = 1000)]
	pub per_day: usize,
	/// Take the client address from the last entry of `X-Forwarded-For`. Only behind a
	/// reverse proxy that sets it (Caddy), otherwise clients choose their own address.
	#[arg(long)]
	pub behind_proxy: bool,
}

/// One payment, as stored in the ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Payment {
	account: String,
	nonce: u32,
	tx: String,
	time_ms: u64,
}

/// What became of an account's last payment.
#[derive(Debug, PartialEq, Eq)]
enum Previous {
	/// Never paid, or its transaction can no longer reach the chain.
	None,
	/// In the node's pool.
	Pending(Payment),
	/// Its nonce was used on chain, by this payment.
	Paid(Payment),
}

struct Ledger {
	file: std::fs::File,
	payments: Vec<Payment>,
	last: HashMap<String, usize>,
}

impl Ledger {
	fn open(path: &Path) -> Result<Self, String> {
		let err = |e: std::io::Error| format!("ledger {}: {e}", path.display());
		let mut file = std::fs::OpenOptions::new()
			.read(true)
			.append(true)
			.create(true)
			.open(path)
			.map_err(err)?;
		let mut text = String::new();
		file.read_to_string(&mut text).map_err(err)?;
		// A crash in the middle of a write leaves a last line without its newline. It was
		// never submitted (the write comes first): cut it. Any other bad line is an error.
		let complete = text.rfind('\n').map_or(0, |i| i + 1);
		if complete < text.len() {
			file.set_len(complete as u64).map_err(err)?;
		}
		let mut ledger = Ledger { file, payments: Vec::new(), last: HashMap::new() };
		for (i, line) in text[..complete].lines().enumerate() {
			let p = serde_json::from_str(line)
				.map_err(|e| format!("ledger {} line {}: {e}", path.display(), i + 1))?;
			ledger.remember(p);
		}
		Ok(ledger)
	}

	fn remember(&mut self, p: Payment) {
		self.last.insert(p.account.clone(), self.payments.len());
		self.payments.push(p);
	}

	fn append(&mut self, p: Payment) -> Result<(), String> {
		let line = serde_json::to_string(&p).map_err(|e| e.to_string())? + "\n";
		let before = self.file.metadata().map_err(|e| e.to_string())?.len();
		let written = self.file.write_all(line.as_bytes()).and_then(|_| self.file.sync_data());
		if let Err(e) = written {
			// Leave no half line for the next payment to be glued to.
			let _ = self.file.set_len(before);
			return Err(format!("ledger: {e}"));
		}
		self.remember(p);
		Ok(())
	}

	/// The fate of the last payment to `account`, from the faucet's nonce at the best block
	/// (`on_chain`) and the next one the node would accept (`next`, pool included).
	///
	/// A transaction with nonce `n` is lost if the node still expects `n` or less, or if a
	/// later payment was given `n` or less. In both cases the new payment takes (or took) its
	/// place in the sequence, so the two can never both be executed.
	fn previous(&self, account: &str, on_chain: u32, next: u32) -> Previous {
		let Some(&i) = self.last.get(account) else { return Previous::None };
		let p = &self.payments[i];
		if next <= p.nonce || self.payments[i + 1..].iter().any(|q| q.nonce <= p.nonce) {
			Previous::None
		} else if on_chain <= p.nonce {
			Previous::Pending(p.clone())
		} else {
			Previous::Paid(p.clone())
		}
	}

	fn since(&self, time_ms: u64) -> usize {
		self.payments.iter().rev().take_while(|p| p.time_ms >= time_ms).count()
	}
}

/// An answer other than a payment: HTTP status, stable code, English text for the user.
#[derive(Debug)]
struct Refusal(u16, &'static str, String);

impl Refusal {
	fn node(e: String) -> Self {
		eprintln!("faucet: {e}");
		Refusal(503, "unavailable", "The faucet cannot reach the network right now. Try again in a minute.".into())
	}
}

struct State {
	ledger: Ledger,
	by_ip: HashMap<IpAddr, Vec<Instant>>,
}

impl State {
	fn forget_old_ips(&mut self) {
		self.by_ip.retain(|_, times| {
			times.retain(|t| t.elapsed() < DAY);
			!times.is_empty()
		});
	}
}

struct Faucet {
	rpc: NodeRpc,
	key: Keypair,
	account: AccountId,
	genesis: H256,
	amount: u128,
	per_ip: usize,
	per_day: usize,
	behind_proxy: bool,
	/// Payments are made one at a time: the lock covers checks, ledger and submission.
	state: Mutex<State>,
	/// `GET /faucet`, recomputed at most every few seconds.
	info: Mutex<Option<(Instant, Value)>>,
}

fn unix_ms() -> u64 {
	SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// The unit the per-IP limit counts: an IPv4 address or an IPv6 /64 (one customer's network).
fn ip_group(ip: IpAddr) -> IpAddr {
	match ip.to_canonical() {
		IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) >> 64 << 64)),
		v4 => v4,
	}
}

/// An SS58 address of this chain (prefix 42).
fn parse_address(s: &str) -> Result<AccountId, Refusal> {
	match AccountId::from_ss58check_with_version(s.trim()) {
		Ok((account, version)) if version == Ss58AddressFormat::custom(42) => Ok(account),
		_ => Err(Refusal(400, "invalid_account", "This is not a QBind address.".into())),
	}
}

impl Faucet {
	fn new(cmd: &FaucetCmd, key: Keypair) -> Result<Self, String> {
		let rpc = NodeRpc::new(&cmd.node);
		let genesis = loop {
			match rpc.genesis_hash() {
				Ok(g) => break g,
				Err(e) => eprintln!("faucet: {e} (waiting for the node)"),
			}
			std::thread::sleep(Duration::from_secs(3));
		};
		Ok(Faucet {
			account: account_of(&key),
			rpc,
			key,
			genesis,
			amount: cmd.amount,
			per_ip: cmd.per_ip,
			per_day: cmd.per_day,
			behind_proxy: cmd.behind_proxy,
			state: Mutex::new(State { ledger: Ledger::open(&cmd.ledger)?, by_ip: HashMap::new() }),
			info: Mutex::new(None),
		})
	}

	/// Nonce and free balance of `account` at the best block.
	fn account_info(&self, account: &AccountId) -> Result<(u32, u128), String> {
		let key = frame_system::Account::<Runtime>::hashed_key_for(account);
		let v = self.rpc.call("state_getStorage", json!([format!("0x{}", hex::encode(key))]))?;
		let Some(hex) = v.as_str() else { return Ok((0, 0)) };
		let bytes = hex::decode(hex.trim_start_matches("0x")).map_err(|e| e.to_string())?;
		let info = AccountInfo::decode(&mut &bytes[..]).map_err(|e| format!("account: {e}"))?;
		Ok((info.nonce, info.data.free))
	}

	fn pay(&self, address: &str, ip: IpAddr) -> Result<Value, Refusal> {
		let to = parse_address(address)?;
		let account = to.to_ss58check();
		if to == self.account {
			return Err(Refusal(400, "invalid_account", "This is the faucet's own address.".into()));
		}
		let answer = |p: &Payment, status: &str| {
			json!({ "status": status, "account": p.account, "amount": self.amount.to_string(), "tx": p.tx })
		};
		let ip = ip_group(ip);
		let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
		let known = state.ledger.last.contains_key(&account);

		// Limits that need no node come first for accounts never seen before.
		let limits = |state: &mut State| {
			if self.per_ip > 0 {
				state.forget_old_ips();
				if state.by_ip.get(&ip).is_some_and(|t| t.len() >= self.per_ip) {
					return Err(Refusal(429, "ip_limit",
						"Too many wallets were funded from your network today. Try again tomorrow.".into()));
				}
			}
			if self.per_day > 0
				&& state.ledger.since(unix_ms().saturating_sub(DAY.as_millis() as u64)) >= self.per_day
			{
				return Err(Refusal(429, "daily_limit",
					"The faucet reached its limit for today. Try again tomorrow.".into()));
			}
			Ok(())
		};
		if !known {
			limits(&mut state)?;
		}

		let (on_chain, balance) = self.account_info(&self.account).map_err(Refusal::node)?;
		let nonce = self.rpc.next_nonce(&self.key).map_err(Refusal::node)?;
		match state.ledger.previous(&account, on_chain, nonce) {
			Previous::Pending(p) => return Ok(answer(&p, "pending")),
			Previous::Paid(p) => {
				return Err(Refusal(409, "already_claimed",
					format!("This wallet already received its testnet coins (tx {}).", p.tx)))
			},
			Previous::None if known => limits(&mut state)?,
			Previous::None => {},
		}
		let (_, free) = self.account_info(&to).map_err(Refusal::node)?;
		if free >= self.amount {
			return Err(Refusal(409, "already_funded",
				"This wallet already has enough coins for its bindings.".into()));
		}
		// Payments still in the pool are not in the balance yet.
		let in_pool = u128::from(nonce.saturating_sub(on_chain));
		if balance < self.amount.saturating_mul(in_pool + 1).saturating_add(RESERVE) {
			eprintln!("faucet: EMPTY, balance {balance} plancks: fund {}", self.account.to_ss58check());
			return Err(Refusal(503, "empty", "The faucet is empty. It will be refilled soon.".into()));
		}

		let xt = build_transfer(&self.key, to, self.amount, nonce, self.genesis)
			.map_err(Refusal::node)?
			.encode();
		let payment = Payment {
			account,
			nonce,
			tx: format!("0x{}", hex::encode(sp_io::hashing::blake2_256(&xt))),
			time_ms: unix_ms(),
		};
		// First the ledger, then the network: a crash in between costs the user a retry,
		// never the faucet a second payment.
		state.ledger.append(payment.clone()).map_err(Refusal::node)?;
		self.rpc.submit(&xt).map_err(Refusal::node)?;
		state.by_ip.entry(ip).or_default().push(Instant::now());
		eprintln!("faucet: paid {} (nonce {nonce}, tx {})", payment.account, payment.tx);
		Ok(answer(&payment, "submitted"))
	}

	fn info(&self) -> Result<Value, Refusal> {
		// Also run by the container's health check: addresses go after 24 hours even when
		// nobody asks for coins (the website's privacy policy says so).
		if let Ok(mut state) = self.state.try_lock() {
			state.forget_old_ips();
		}
		let mut cached = self.info.lock().unwrap_or_else(|e| e.into_inner());
		if let Some((t, v)) = &*cached {
			if t.elapsed() < Duration::from_secs(5) {
				return Ok(v.clone());
			}
		}
		let (_, balance) = self.account_info(&self.account).map_err(Refusal::node)?;
		let v = json!({
			"address": self.account.to_ss58check(),
			"amount": self.amount.to_string(),
			"balance": balance.to_string(),
			"available": balance >= self.amount.saturating_add(RESERVE),
		});
		*cached = Some((Instant::now(), v.clone()));
		Ok(v)
	}

	fn route(&self, req: &Request, ip: IpAddr) -> Result<Value, Refusal> {
		match (req.method.as_str(), req.path.as_str()) {
			("OPTIONS", _) => Ok(Value::Null),
			("GET", "/faucet") => self.info(),
			("GET", "/health") => self.info().map(|_| json!("ok")),
			("POST", "/faucet") => {
				let body: Value = serde_json::from_slice(&req.body).unwrap_or_default();
				let account = body["account"].as_str().ok_or_else(|| {
					Refusal(400, "invalid_request", "Send {\"account\": \"<address>\"}.".into())
				})?;
				self.pay(account, ip)
			},
			_ => Err(Refusal(404, "not_found", "Not found.".into())),
		}
	}

	fn serve(&self, mut stream: TcpStream) -> std::io::Result<()> {
		stream.set_read_timeout(Some(Duration::from_secs(10)))?;
		stream.set_write_timeout(Some(Duration::from_secs(10)))?;
		let peer = stream.peer_addr()?.ip();
		let result = match Request::read(&stream)? {
			Ok(req) => {
				let forwarded = req.forwarded_for.filter(|_| self.behind_proxy);
				self.route(&req, forwarded.unwrap_or(peer))
			},
			Err(refusal) => Err(refusal),
		};
		let (status, body) = match result {
			Ok(Value::Null) => (204, String::new()),
			Ok(v) => (200, v.to_string()),
			Err(Refusal(status, code, message)) =>
				(status, json!({ "error": code, "message": message }).to_string()),
		};
		write!(
			stream,
			"HTTP/1.1 {status} {}\r\nAccess-Control-Allow-Origin: *\r\n\
			 Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n\
			 Access-Control-Allow-Headers: content-type\r\nCache-Control: no-store\r\n\
			 Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
			if status < 400 { "OK" } else { "Refused" },
			body.len(),
		)
	}
}

struct Request {
	method: String,
	path: String,
	forwarded_for: Option<IpAddr>,
	body: Vec<u8>,
}

impl Request {
	fn read(stream: &TcpStream) -> std::io::Result<Result<Self, Refusal>> {
		let mut reader = BufReader::new(stream.take(MAX_HEAD + MAX_BODY as u64));
		let mut line = String::new();
		reader.read_line(&mut line)?;
		let mut parts = line.split_whitespace();
		let method = parts.next().unwrap_or("").to_string();
		let path = parts.next().unwrap_or("").split('?').next().unwrap_or("").to_string();
		let (mut length, mut forwarded_for) = (0usize, None);
		loop {
			let mut h = String::new();
			if reader.read_line(&mut h)? == 0 || h.trim().is_empty() {
				break;
			}
			let Some((name, value)) = h.split_once(':') else { continue };
			match name.to_ascii_lowercase().as_str() {
				"content-length" => length = value.trim().parse().unwrap_or(usize::MAX),
				"x-forwarded-for" =>
					forwarded_for = value.rsplit(',').next().and_then(|ip| ip.trim().parse().ok()),
				_ => {},
			}
		}
		if length > MAX_BODY {
			return Ok(Err(Refusal(413, "invalid_request", "Request too large.".into())));
		}
		let mut body = vec![0; length];
		reader.read_exact(&mut body)?;
		Ok(Ok(Request { method, path, forwarded_for, body }))
	}
}

impl FaucetCmd {
	pub fn run(&self) -> sc_cli::Result<()> {
		let suri = crate::testnet::read_suri_file(&self.suri_file)?;
		let key = keypair_from_suri(&suri, SigAlgorithm::MlDsa65)?;
		let faucet = Arc::new(Faucet::new(self, key)?);
		let listener = TcpListener::bind(self.listen)?;
		eprintln!(
			"faucet: {} pays {} plancks per account on http://{} (node {}, {} payments in the ledger)",
			faucet.account.to_ss58check(),
			self.amount,
			self.listen,
			self.node,
			faucet.state.lock().unwrap().ledger.payments.len(),
		);
		for stream in listener.incoming().flatten() {
			let faucet = faucet.clone();
			std::thread::spawn(move || {
				let _ = faucet.serve(stream);
			});
		}
		Ok(())
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::btc_relay::tests::serve;
	use qv_pq_substrate::dev;
	use qv_runtime::{BalancesCall, RuntimeCall};

	/// The part of a node the faucet sees.
	#[derive(Default)]
	struct Chain {
		balances: HashMap<AccountId, u128>,
		nonce: u32,
		pool: Vec<(AccountId, u128)>,
		reject: bool,
	}

	impl Chain {
		fn block(&mut self) {
			for (to, value) in std::mem::take(&mut self.pool) {
				*self.balances.entry(to).or_default() += value;
				*self.balances.get_mut(&faucet_account()).unwrap() -= value;
				self.nonce += 1;
			}
		}
	}

	fn faucet_key() -> Keypair {
		keypair_from_suri("//Faucet", SigAlgorithm::MlDsa65).unwrap()
	}
	fn faucet_account() -> AccountId {
		account_of(&faucet_key())
	}
	fn user(n: u8) -> AccountId {
		AccountId::new([n; 32])
	}
	fn addr(n: u8) -> String {
		user(n).to_ss58check()
	}
	fn ip(s: &str) -> IpAddr {
		s.parse().unwrap()
	}

	fn node(chain: Arc<Mutex<Chain>>) -> String {
		serve(move |body| {
			let req: Value = serde_json::from_str(body).ok()?;
			let mut c = chain.lock().unwrap();
			let p = &req["params"];
			let result = match req["method"].as_str()? {
				"chain_getBlockHash" => json!(format!("0x{}", hex::encode([7u8; 32]))),
				"system_accountNextIndex" => json!(c.nonce + c.pool.len() as u32),
				"state_getStorage" => {
					let key = hex::decode(&p[0].as_str()?[2..]).ok()?;
					let who = AccountId::new(key[key.len() - 32..].try_into().ok()?);
					let mut info = AccountInfo::default();
					info.data.free = c.balances.get(&who).copied().unwrap_or(0);
					info.nonce = if who == faucet_account() { c.nonce } else { 0 };
					json!(format!("0x{}", hex::encode(info.encode())))
				},
				"author_submitExtrinsic" => {
					if c.reject {
						return Some(json!({"error": {"code": 1010, "message": "Invalid"}}).to_string());
					}
					let bytes = hex::decode(&p[0].as_str()?[2..]).ok()?;
					let xt = qv_runtime::UncheckedExtrinsic::decode(&mut &bytes[..]).ok()?;
					let RuntimeCall::Balances(BalancesCall::transfer_keep_alive { dest, value }) = xt.function
					else {
						return None;
					};
					let sp_runtime::MultiAddress::Id(to) = dest else { return None };
					c.pool.push((to, value));
					json!("0x00")
				},
				_ => return None,
			};
			Some(json!({"jsonrpc": "2.0", "id": 1, "result": result}).to_string())
		})
	}

	fn ledger_path(name: &str) -> PathBuf {
		let p = std::env::temp_dir().join(format!("qv-faucet-{name}-{}", std::process::id()));
		let _ = std::fs::remove_file(&p);
		p
	}

	fn setup(name: &str, units: u128, per_ip: usize, per_day: usize) -> (Faucet, Arc<Mutex<Chain>>, FaucetCmd) {
		let chain = Arc::new(Mutex::new(Chain::default()));
		chain.lock().unwrap().balances.insert(faucet_account(), units * UNIT);
		let cmd = FaucetCmd {
			node: node(chain.clone()),
			listen: "127.0.0.1:0".parse().unwrap(),
			suri_file: PathBuf::new(),
			ledger: ledger_path(name),
			amount: UNIT,
			per_ip,
			per_day,
			behind_proxy: true,
		};
		(Faucet::new(&cmd, faucet_key()).unwrap(), chain, cmd)
	}

	fn code(r: Result<Value, Refusal>) -> &'static str {
		r.unwrap_err().1
	}

	#[test]
	fn an_account_is_paid_once_even_after_a_restart() {
		let (f, chain, cmd) = setup("once", 100, 0, 0);
		assert_eq!(f.pay(&addr(1), ip("1.1.1.1")).unwrap()["status"], "submitted");
		// Asking again before the block: the same payment, not another one.
		assert_eq!(f.pay(&addr(1), ip("1.1.1.1")).unwrap()["status"], "pending");
		assert_eq!(chain.lock().unwrap().pool, vec![(user(1), UNIT)]);
		chain.lock().unwrap().block();
		assert_eq!(code(f.pay(&addr(1), ip("1.1.1.1"))), "already_claimed");
		// The user spends everything, the faucet restarts, others are paid: still once.
		chain.lock().unwrap().balances.insert(user(1), 0);
		let f = Faucet::new(&cmd, faucet_key()).unwrap();
		f.pay(&addr(2), ip("1.1.1.1")).unwrap();
		chain.lock().unwrap().block();
		assert_eq!(code(f.pay(&addr(1), ip("2.2.2.2"))), "already_claimed");
		assert_eq!(chain.lock().unwrap().balances[&user(2)], UNIT);
	}

	#[test]
	fn a_payment_that_never_reached_the_chain_can_be_asked_again() {
		let (f, chain, _) = setup("lost", 100, 0, 0);
		// Refused by the node: the next request pays.
		chain.lock().unwrap().reject = true;
		assert_eq!(code(f.pay(&addr(1), ip("1.1.1.1"))), "unavailable");
		chain.lock().unwrap().reject = false;
		f.pay(&addr(1), ip("1.1.1.1")).unwrap();
		// Dropped from the pool (node restart), and its nonce taken by someone else.
		chain.lock().unwrap().pool.clear();
		f.pay(&addr(2), ip("1.1.1.1")).unwrap();
		chain.lock().unwrap().block();
		f.pay(&addr(1), ip("1.1.1.1")).unwrap();
		chain.lock().unwrap().block();
		assert_eq!(code(f.pay(&addr(1), ip("1.1.1.1"))), "already_claimed");
		assert_eq!(code(f.pay(&addr(2), ip("1.1.1.1"))), "already_claimed");
		let c = chain.lock().unwrap();
		assert_eq!((c.balances[&user(1)], c.balances[&user(2)]), (UNIT, UNIT));
	}

	#[test]
	fn limits_per_network_and_per_day() {
		let (f, chain, _) = setup("limits", 100, 2, 3);
		f.pay(&addr(1), ip("2001:db8::1")).unwrap();
		f.pay(&addr(2), ip("2001:db8::2")).unwrap();
		assert_eq!(code(f.pay(&addr(3), ip("2001:db8::ffff"))), "ip_limit");
		// An account already paid hears so, whatever its network did.
		chain.lock().unwrap().block();
		assert_eq!(code(f.pay(&addr(1), ip("2001:db8::1"))), "already_claimed");
		f.pay(&addr(3), ip("2001:db8:0:1::1")).unwrap();
		assert_eq!(code(f.pay(&addr(4), ip("9.9.9.9"))), "daily_limit");
	}

	#[test]
	fn refuses_bad_addresses_funded_accounts_and_an_empty_pot() {
		// 3 units: one for fees, two to give, counting what is still in the pool.
		let (f, chain, _) = setup("refuse", 3, 0, 0);
		for bad in ["", "0x1234", "bc1qxyz", &user(1).to_ss58check_with_version(Ss58AddressFormat::custom(0))] {
			assert_eq!(code(f.pay(bad, ip("1.1.1.1"))), "invalid_account");
		}
		assert_eq!(code(f.pay(&faucet_account().to_ss58check(), ip("1.1.1.1"))), "invalid_account");
		chain.lock().unwrap().balances.insert(user(9), UNIT);
		assert_eq!(code(f.pay(&addr(9), ip("1.1.1.1"))), "already_funded");
		f.pay(&dev::account("Bob").to_ss58check(), ip("1.1.1.1")).unwrap();
		f.pay(&addr(2), ip("1.1.1.1")).unwrap();
		assert_eq!(code(f.pay(&addr(3), ip("1.1.1.1"))), "empty");
	}

	#[test]
	fn a_half_written_ledger_line_is_cut_and_a_corrupt_one_refused() {
		let path = ledger_path("ledger");
		let p = |n| Payment { account: addr(n), nonce: n as u32, tx: "0x".into(), time_ms: 5 };
		Ledger::open(&path).unwrap().append(p(1)).unwrap();
		std::fs::OpenOptions::new().append(true).open(&path).unwrap().write_all(b"{\"acc").unwrap();
		let mut l = Ledger::open(&path).unwrap();
		l.append(p(2)).unwrap();
		assert_eq!(Ledger::open(&path).unwrap().payments, vec![p(1), p(2)]);
		std::fs::write(&path, "garbage\n").unwrap();
		assert!(Ledger::open(&path).is_err());
	}

	#[test]
	fn http_api() {
		let (f, _, _) = setup("http", 100, 1, 0);
		let f = Arc::new(f);
		let listener = TcpListener::bind("127.0.0.1:0").unwrap();
		let url = format!("http://{}/faucet", listener.local_addr().unwrap());
		std::thread::spawn(move || {
			for s in listener.incoming().flatten() {
				let _ = f.serve(s);
			}
		});
		let info: Value = ureq::get(&url).call().unwrap().into_json().unwrap();
		assert_eq!((&info["available"], &info["amount"]), (&json!(true), &json!(UNIT.to_string())));
		let pre = ureq::request("OPTIONS", &url).call().unwrap();
		assert_eq!((pre.status(), pre.header("access-control-allow-headers")), (204, Some("content-type")));
		// The address the proxy added counts, not the ones a client made up before it.
		let post = |n: u8, xff: &str| {
			let r = ureq::post(&url).set("X-Forwarded-For", xff).send_json(json!({"account": addr(n)}));
			match r {
				Ok(r) => r.status(),
				Err(ureq::Error::Status(s, _)) => s,
				Err(e) => panic!("{e}"),
			}
		};
		assert_eq!(post(1, "5.5.5.5, 8.8.8.8"), 200);
		assert_eq!(post(2, "6.6.6.6, 8.8.8.8"), 429);
		assert_eq!(post(2, "8.8.4.4"), 200);
		let big = ureq::post(&url).send_string(&"x".repeat(2000));
		assert!(matches!(big, Err(ureq::Error::Status(413, _))));
	}
}
