//! `qv-wallet`: bind Bitcoin, Ethereum and Solana addresses to an independent
//! post-quantum key on Quantum Vault (M4, `docs/design/M4-key-bindings.md`).
//!
//! Secrets (the source wallet's mnemonic, the post-quantum mnemonic, their
//! passphrases) are read from the terminal with echo off, or line by line from
//! stdin when it is not a terminal (scripts); never from arguments, never written.
//!
//! Online in one go: `bind`. Air-gapped: `prepare` (online) → `sign` (offline) →
//! `submit` (online). Hardware or external wallets: `sign --external`.
//! Proofs for third parties: `export-proof` → `.qvbind` → `verify-proof` (offline).

mod node;
mod proof;

use clap::{Parser, Subcommand, ValueEnum};
use codec::{Decode, Encode};
use node::Node;
use pallet_key_binding::{
	binding::{self, Address, Binding, ClassicalSignature},
	AddressInfo, BindingRecord, Status,
};
use qv_wallet_core::{parse_address, BtcKind, Chain, PqWallet, SourceWallet};
use serde_json::{json, Value};
use std::io::{BufRead, IsTerminal};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "qv-wallet", version, about = "Quantum Vault wallet: post-quantum key bindings")]
struct Cli {
	#[command(subcommand)]
	cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum ChainArg {
	Btc,
	Eth,
	Sol,
}

impl From<ChainArg> for Chain {
	fn from(c: ChainArg) -> Self {
		match c {
			ChainArg::Btc => Chain::Bitcoin,
			ChainArg::Eth => Chain::Ethereum,
			ChainArg::Sol => Chain::Solana,
		}
	}
}

#[derive(Clone, Copy, ValueEnum)]
enum BtcType {
	/// `bc1q…` (BIP-84)
	P2wpkh,
	/// `1…` (BIP-44)
	P2pkh,
}

impl From<BtcType> for BtcKind {
	fn from(t: BtcType) -> Self {
		match t {
			BtcType::P2wpkh => BtcKind::P2wpkh,
			BtcType::P2pkh => BtcKind::P2pkh,
		}
	}
}

#[derive(clap::Args, Clone)]
struct Account {
	#[arg(long, value_enum)]
	chain: ChainArg,
	/// Address index (Bitcoin/Ethereum) or account index (Solana).
	#[arg(long, default_value_t = 0)]
	index: u32,
	#[arg(long, value_enum, default_value_t = BtcType::P2wpkh)]
	btc_type: BtcType,
}

#[derive(clap::Args, Clone)]
struct Online {
	/// Quantum Vault node JSON-RPC endpoint.
	#[arg(long, default_value = "http://127.0.0.1:9944")]
	node: String,
}

#[derive(clap::Args, Clone)]
struct Payer {
	/// Quantum Vault account paying the fee (secret URI; testnet: //Alice … //Ferdie).
	#[arg(long)]
	payer: String,
}

#[derive(Subcommand)]
enum Cmd {
	/// Generate a NEW post-quantum key: prints its 24-word mnemonic (write it down,
	/// apart from your wallet's seed) and the key id.
	PqNew,
	/// Show the key id of a post-quantum mnemonic; `--export FILE` writes the
	/// public key (for `prepare` on an online machine).
	PqShow {
		#[arg(long)]
		export: Option<String>,
	},
	/// Addresses of a source wallet (reads its mnemonic).
	Addresses {
		#[command(flatten)]
		account: Account,
		#[arg(long, default_value_t = 5)]
		count: u32,
	},
	/// Bind an address of the source wallet to the post-quantum key, online, in one go.
	Bind {
		#[command(flatten)]
		account: Account,
		#[command(flatten)]
		online: Online,
		#[command(flatten)]
		payer: Payer,
	},
	/// Online: build an unsigned binding request (address + post-quantum public key).
	Prepare {
		#[arg(long)]
		address: String,
		/// Public key file written by `pq-show --export`.
		#[arg(long)]
		pq_public: String,
		#[command(flatten)]
		online: Online,
		#[arg(long)]
		out: String,
	},
	/// Offline: sign a request with both keys (or `--external`: paste the classical
	/// signature made by a hardware/external wallet).
	Sign {
		#[arg(long)]
		request: String,
		#[command(flatten)]
		account: Account,
		#[arg(long)]
		external: bool,
		#[arg(long)]
		out: String,
	},
	/// Online: submit a signed binding.
	Submit {
		#[arg(long)]
		signed: String,
		#[command(flatten)]
		online: Online,
		#[command(flatten)]
		payer: Payer,
	},
	/// Rotate an active binding to a new post-quantum key (signed by the current
	/// one; no classical signature).
	Rotate {
		#[arg(long)]
		address: String,
		#[arg(long)]
		binding: u32,
		#[command(flatten)]
		online: Online,
		#[command(flatten)]
		payer: Payer,
	},
	/// Revoke an active binding (signed by its post-quantum key).
	Revoke {
		#[arg(long)]
		address: String,
		#[arg(long)]
		binding: u32,
		#[command(flatten)]
		online: Online,
		#[command(flatten)]
		payer: Payer,
	},
	/// Show the bindings of an address.
	Show {
		#[arg(long)]
		address: String,
		#[command(flatten)]
		online: Online,
	},
	/// Export a `.qvbind` proof of a binding: both signatures, a GRANDPA
	/// justification (ML-DSA-87) of a finalized block, and a state proof of the
	/// record. Anyone can verify it offline with `verify-proof`.
	ExportProof {
		#[arg(long)]
		address: String,
		/// Binding index (see `show`).
		#[arg(long, default_value_t = 0)]
		binding: u32,
		#[arg(long)]
		out: String,
		#[command(flatten)]
		online: Online,
	},
	/// Verify a `.qvbind` proof offline. `--authorities-hash` pins the GRANDPA
	/// authority set you trust (as printed by a previous verification).
	VerifyProof {
		file: String,
		#[arg(long)]
		authorities_hash: Option<String>,
	},
}

// ----- secret input -----

/// Reads secrets with echo off on a terminal, or line by line from piped stdin.
struct Secrets {
	piped: Option<std::io::StdinLock<'static>>,
}

impl Secrets {
	fn new() -> Self {
		let stdin = std::io::stdin();
		Secrets { piped: (!stdin.is_terminal()).then(|| stdin.lock()) }
	}

	fn read(&mut self, prompt: &str) -> Result<Zeroizing<String>, String> {
		match &mut self.piped {
			Some(lock) => {
				let mut line = Zeroizing::new(String::new());
				lock.read_line(&mut line).map_err(|e| e.to_string())?;
				Ok(Zeroizing::new(line.trim_end_matches(['\n', '\r']).to_string()))
			},
			None => rpassword::prompt_password(prompt).map(Zeroizing::new).map_err(|e| e.to_string()),
		}
	}

	fn source(&mut self) -> Result<SourceWallet, String> {
		let words = self.read("Source wallet mnemonic (BIP-39, input hidden): ")?;
		let pass = self.read("Source wallet passphrase (empty for none): ")?;
		SourceWallet::from_mnemonic(&words, &pass)
	}

	fn pq(&mut self, which: &str) -> Result<PqWallet, String> {
		let words = self.read(&format!("{which} post-quantum mnemonic (24 words, input hidden): "))?;
		let pass = self.read(&format!("{which} post-quantum passphrase (empty for none): "))?;
		PqWallet::from_mnemonic(&words, &pass)
	}
}

// ----- files -----

fn write_json(path: &str, v: &Value) -> Result<(), String> {
	std::fs::write(path, serde_json::to_string_pretty(v).unwrap() + "\n").map_err(|e| format!("{path}: {e}"))
}

fn read_json(path: &str) -> Result<Value, String> {
	serde_json::from_str(&std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?)
		.map_err(|e| format!("{path}: {e}"))
}

fn hex_field<T: Decode>(v: &Value, k: &str) -> Result<T, String> {
	let b = hex::decode(v[k].as_str().ok_or(format!("missing {k}"))?.trim_start_matches("0x"))
		.map_err(|e| e.to_string())?;
	T::decode(&mut &b[..]).map_err(|e| format!("{k}: {e}"))
}

// ----- binding steps -----

fn draft(node: &Node, address: Address, pq_public: Vec<u8>) -> Result<Binding, String> {
	let (qv_genesis, nonce, anchors): (sp_core::H256, u32, Vec<binding::Anchor>) =
		node.runtime_call("KeyBindingApi_binding_template", address)?;
	Ok(Binding {
		version: binding::VERSION,
		qv_genesis,
		address,
		pq_public_key: pq_public.try_into().map_err(|_| "post-quantum public key: 2626 bytes expected")?,
		nonce,
		anchors: anchors.try_into().map_err(|_| "too many anchors")?,
	})
}

fn request_json(b: &Binding) -> Value {
	json!({
		"kind": "quantum-vault/key-binding-request/v1",
		"address": b.address.to_text(),
		"binding": format!("0x{}", hex::encode(b.encode())),
		"text": b.text(),
	})
}

/// Parse a classical signature as wallets print it.
fn parse_external(address: &Address, s: &str) -> Result<ClassicalSignature, String> {
	use base64::Engine;
	// Tolerate what consoles print around a value: quotes, spaces, a trailing ';'.
	let s = s.trim().trim_end_matches(';').trim().trim_matches(|c| c == '"' || c == '\'' || c == '`').trim();
	let hex_of = |s: &str, bytes: usize| -> Result<Vec<u8>, String> {
		let h = s.strip_prefix("0x").unwrap_or(s);
		if h.len() != bytes * 2 {
			return Err(format!(
				"expected {} hex characters after 0x, got {} (pasted twice, or another value?)",
				bytes * 2,
				h.len()
			))
		}
		hex::decode(h).map_err(|e| e.to_string())
	};
	match address {
		Address::BtcP2wpkh(_) | Address::BtcP2pkh(_) => {
			let b = base64::engine::general_purpose::STANDARD.decode(s).map_err(|e| format!("base64: {e}"))?;
			Ok(ClassicalSignature::Bip137(b.try_into().map_err(|_| "BIP-137 signatures are 65 bytes")?))
		},
		Address::Eth(_) => {
			let b = hex_of(s, 65)?;
			Ok(ClassicalSignature::Eip191(b.try_into().map_err(|_| "EIP-191 signatures are 65 bytes")?))
		},
		Address::Sol(_) => {
			let b = if s.starts_with("0x") {
				hex_of(s, 64)?
			} else {
				bs58::decode(s).into_vec().map_err(|e| e.to_string())?
			};
			Ok(ClassicalSignature::Ed25519(b.try_into().map_err(|_| "Ed25519 signatures are 64 bytes")?))
		},
	}
}

fn sign_request(
	b: &Binding,
	account: Option<&Account>,
	external: bool,
	secrets: &mut Secrets,
) -> Result<(ClassicalSignature, Vec<u8>), String> {
	let text = b.text();
	let classical = if external {
		eprintln!("\nSign this message with the wallet of {} and paste the signature:\n", b.address.to_text());
		eprintln!("-----BEGIN MESSAGE-----\n{text}\n-----END MESSAGE-----\n");
		let sig = secrets.read("Signature (BTC: base64, ETH: 0x hex, SOL: base58 or 0x hex): ")?;
		parse_external(&b.address, &sig)?
	} else {
		let a = account.ok_or("--chain is required without --external")?;
		let acc = secrets.source()?.account(a.chain.into(), a.btc_type.into(), a.index)?;
		if acc.address != b.address {
			return Err(format!(
				"the source wallet's {} is {}, the request is for {}",
				acc.path,
				acc.address.to_text(),
				b.address.to_text()
			))
		}
		acc.sign(&text)?
	};
	binding::verify_classical(&b.address, &text, &classical)
		.map_err(|e| format!("the classical signature does not verify: {e:?}"))?;
	let pq = secrets.pq("Binding")?;
	if pq.public_bytes() != b.pq_public_key.to_vec() {
		return Err("this post-quantum mnemonic is not the key in the request".into())
	}
	eprintln!("signing with ML-DSA-87 + SLH-DSA (about a second)…");
	let pq_sig = pq.sign(&b.pq_message())?;
	Ok((classical, pq_sig))
}

/// Submit, wait for the block, and report the outcome.
fn submit(node: &Node, payer: &str, call: qv_runtime::RuntimeCall) -> Result<(), String> {
	let hash = node.submit_signed(payer, call)?;
	eprintln!("submitted: {hash}; waiting for inclusion…");
	let block = node.wait_included(&hash)?;
	eprintln!("included in block #{block}: ok");
	Ok(())
}

/// The record a post-quantum mnemonic must match (rotate, revoke): checked before
/// anything is signed or paid.
fn check_key(node: &Node, address: Address, index: u32, key: &PqWallet) -> Result<(), String> {
	let records: Vec<BindingRecord> = node.runtime_call("KeyBindingApi_bindings", address)?;
	let r = records.get(index as usize).ok_or(format!("{} has no binding #{index}", address.to_text()))?;
	if r.status != Status::Active {
		return Err(format!("binding #{index} is not active ({:?})", r.status))
	}
	if r.pq_key_id != key.key_id() {
		return Err(format!(
			"this mnemonic is key 0x{}, but binding #{index} is key 0x{}",
			hex::encode(key.key_id()),
			hex::encode(r.pq_key_id)
		))
	}
	Ok(())
}

fn bind_call(b: Binding, c: ClassicalSignature, q: Vec<u8>) -> Result<qv_runtime::RuntimeCall, String> {
	Ok(qv_runtime::RuntimeCall::KeyBinding(pallet_key_binding::Call::bind {
		binding: b,
		classical_signature: c,
		pq_signature: q.try_into().map_err(|_| "post-quantum signature: 12485 bytes expected")?,
	}))
}

fn show(node: &Node, address: Address) -> Result<(), String> {
	let info: AddressInfo = node.runtime_call("KeyBindingApi_address_info", address)?;
	let records: Vec<BindingRecord> = node.runtime_call("KeyBindingApi_bindings", address)?;
	let mut active: Vec<_> = records.iter().filter(|r| r.status == Status::Active).map(|r| r.pq_key_id).collect();
	active.sort();
	active.dedup();
	let dispute = match (active.len(), info.disputed) {
		(n, _) if n > 1 => format!(", DISPUTED: {n} different active keys"),
		(_, true) => ", disputed in the past (see the records)".to_string(),
		_ => String::new(),
	};
	println!(
		"{} ({}): {} binding(s), nonce {}{dispute}",
		address.to_text(),
		address.chain().name(),
		info.count,
		info.nonce
	);
	for (i, r) in records.iter().enumerate() {
		let status = match r.status {
			Status::Active => "active".to_string(),
			Status::Rotated { to } => format!("rotated to #{to}"),
			Status::Revoked => "revoked".to_string(),
		};
		let anchors: Vec<String> =
			r.anchors.iter().map(|(s, h, _)| format!("{} #{h}", binding::source_name(*s))).collect();
		println!(
			"  #{i}: key 0x{} {status}, Quantum Vault block #{}{}{}, anchors: {}",
			hex::encode(r.pq_key_id),
			r.block,
			if r.classical { ", signed by the address's key" } else { "" },
			r.rotated_from.map(|f| format!(", rotated from #{f}")).unwrap_or_default(),
			if anchors.is_empty() { "none".into() } else { anchors.join(", ") }
		);
	}
	Ok(())
}

fn run(cli: Cli) -> Result<(), String> {
	let mut secrets = Secrets::new();
	match cli.cmd {
		Cmd::PqNew => {
			let words = PqWallet::generate_mnemonic()?;
			let pq = PqWallet::from_mnemonic(&words, "")?;
			println!("Your NEW post-quantum key mnemonic (24 words). Write it down and keep it");
			println!("apart from your wallet's seed: it is the only way to use this key again.\n");
			println!("  {}\n", words.as_str());
			println!("key id: 0x{}", hex::encode(pq.key_id()));
			Ok(())
		},
		Cmd::PqShow { export } => {
			let pq = secrets.pq("Binding")?;
			println!("key id: 0x{}", hex::encode(pq.key_id()));
			if let Some(path) = export {
				std::fs::write(&path, hex::encode(pq.public_bytes()) + "\n").map_err(|e| e.to_string())?;
				println!("public key written to {path}");
			}
			Ok(())
		},
		Cmd::Addresses { account, count } => {
			let w = secrets.source()?;
			for i in account.index..account.index + count {
				let a = w.account(account.chain.into(), account.btc_type.into(), i)?;
				println!("{:<22} {}", a.path, a.address.to_text());
			}
			Ok(())
		},
		Cmd::Bind { account, online, payer } => {
			let node = Node::new(&online.node);
			let acc = secrets.source()?.account(account.chain.into(), account.btc_type.into(), account.index)?;
			let pq = secrets.pq("Binding")?;
			let b = draft(&node, acc.address, pq.public_bytes())?;
			eprintln!("binding {} ({}) to post-quantum key 0x{}", acc.address.to_text(), acc.path, hex::encode(pq.key_id()));
			let classical = acc.sign(&b.text())?;
			eprintln!("signing with ML-DSA-87 + SLH-DSA (about a second)…");
			let pq_sig = pq.sign(&b.pq_message())?;
			submit(&node, &payer.payer, bind_call(b, classical, pq_sig)?)?;
			show(&node, acc.address)
		},
		Cmd::Prepare { address, pq_public, online, out } => {
			let node = Node::new(&online.node);
			let address = parse_address(&address)?;
			let public = hex::decode(std::fs::read_to_string(&pq_public).map_err(|e| e.to_string())?.trim())
				.map_err(|e| e.to_string())?;
			let b = draft(&node, address, public)?;
			write_json(&out, &request_json(&b))?;
			println!("request written to {out}; sign it offline with `qv-wallet sign`");
			Ok(())
		},
		Cmd::Sign { request, account, external, out } => {
			let req = read_json(&request)?;
			let b: Binding = hex_field(&req, "binding")?;
			let (c, q) = sign_request(&b, Some(&account), external, &mut secrets)?;
			write_json(
				&out,
				&json!({
					"kind": "quantum-vault/key-binding-signed/v1",
					"address": b.address.to_text(),
					"binding": format!("0x{}", hex::encode(b.encode())),
					"classical_signature": format!("0x{}", hex::encode(c.encode())),
					"pq_signature": format!("0x{}", hex::encode(&q)),
					"text": b.text(),
				}),
			)?;
			println!("signed binding written to {out}; submit it online with `qv-wallet submit`");
			Ok(())
		},
		Cmd::Submit { signed, online, payer } => {
			let node = Node::new(&online.node);
			let v = read_json(&signed)?;
			let b: Binding = hex_field(&v, "binding")?;
			let c: ClassicalSignature = hex_field(&v, "classical_signature")?;
			let q = hex::decode(v["pq_signature"].as_str().unwrap_or("").trim_start_matches("0x"))
				.map_err(|e| e.to_string())?;
			let address = b.address;
			submit(&node, &payer.payer, bind_call(b, c, q)?)?;
			show(&node, address)
		},
		Cmd::Rotate { address, binding: index, online, payer } => {
			let node = Node::new(&online.node);
			let address = parse_address(&address)?;
			let info: AddressInfo = node.runtime_call("KeyBindingApi_address_info", address)?;
			let old = secrets.pq("Current")?;
			check_key(&node, address, index, &old)?;
			let new = secrets.pq("New")?;
			let records: Vec<BindingRecord> = node.runtime_call("KeyBindingApi_bindings", address)?;
			if records.iter().any(|r| r.status == Status::Active && r.pq_key_id == new.key_id()) {
				return Err("the new key is already actively bound to this address".into())
			}
			let genesis = node.genesis_hash()?;
			let msg = binding::rotate_message(&genesis, &address, index, &new.public_bytes(), info.nonce);
			let sig = old.sign(&msg)?;
			let call = qv_runtime::RuntimeCall::KeyBinding(pallet_key_binding::Call::rotate {
				address,
				index,
				new_key: new.public_bytes().try_into().map_err(|_| "key size")?,
				signature: sig.try_into().map_err(|_| "signature size")?,
			});
			submit(&node, &payer.payer, call)?;
			show(&node, address)
		},
		Cmd::Revoke { address, binding: index, online, payer } => {
			let node = Node::new(&online.node);
			let address = parse_address(&address)?;
			let info: AddressInfo = node.runtime_call("KeyBindingApi_address_info", address)?;
			let key = secrets.pq("Bound")?;
			check_key(&node, address, index, &key)?;
			let msg = binding::revoke_message(&node.genesis_hash()?, &address, index, info.nonce);
			let call = qv_runtime::RuntimeCall::KeyBinding(pallet_key_binding::Call::revoke {
				address,
				index,
				signature: key.sign(&msg)?.try_into().map_err(|_| "signature size")?,
			});
			submit(&node, &payer.payer, call)?;
			show(&node, address)
		},
		Cmd::Show { address, online } => show(&Node::new(&online.node), parse_address(&address)?),
		Cmd::ExportProof { address, binding: index, out, online } => {
			let file = proof::export(&Node::new(&online.node), parse_address(&address)?, index)?;
			let bytes = file.encode();
			std::fs::write(&out, &bytes).map_err(|e| format!("{out}: {e}"))?;
			let report = proof::verify(&file, None)?;
			println!("{}", serde_json::to_string_pretty(&report).unwrap());
			eprintln!("wrote {out} ({} bytes)", bytes.len());
			Ok(())
		},
		Cmd::VerifyProof { file, authorities_hash } => {
			let bytes = std::fs::read(&file).map_err(|e| format!("{file}: {e}"))?;
			let pin = authorities_hash
				.map(|h| {
					hex::decode(h.trim_start_matches("0x"))
						.ok()
						.filter(|b| b.len() == 32)
						.map(|b| sp_core::H256::from_slice(&b))
						.ok_or("--authorities-hash: 32 bytes in hex")
				})
				.transpose()?;
			match proof::verify_bytes(&bytes, pin) {
				Ok(report) => {
					println!("{}", serde_json::to_string_pretty(&report).unwrap());
					if pin.is_none() {
						eprintln!(
							"note: the GRANDPA authority set was not pinned; compare grandpa.set_hash with a source \
							 you trust, then pass it with --authorities-hash"
						);
					}
					Ok(())
				},
				Err(e) => Err(format!("INVALID proof: {e}")),
			}
		},
	}
}

fn main() {
	if let Err(e) = run(Cli::parse()) {
		eprintln!("error: {e}");
		std::process::exit(1);
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn external_signatures_parse_in_wallet_formats() {
		use base64::Engine;
		let btc = parse_address("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu").unwrap();
		let b64 = base64::engine::general_purpose::STANDARD.encode([39u8; 65]);
		assert!(matches!(parse_external(&btc, &b64), Ok(ClassicalSignature::Bip137(_))));
		let eth = parse_address("0x9858EfFD232B4033E47d90003D41EC34EcaEda94").unwrap();
		assert!(matches!(parse_external(&eth, &format!("0x{}", "11".repeat(65))), Ok(ClassicalSignature::Eip191(_))));
		let sol = parse_address("HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk").unwrap();
		let s58 = bs58::encode([5u8; 64]).into_string();
		assert!(matches!(parse_external(&sol, &s58), Ok(ClassicalSignature::Ed25519(_))));
		assert!(parse_external(&eth, "0x1234").is_err());
		// As a browser console prints it, with quotes; and pasted twice.
		let sig = format!("0x{}", "ab".repeat(65));
		assert!(matches!(parse_external(&eth, &format!("'{sig}'")), Ok(ClassicalSignature::Eip191(_))));
		assert!(parse_external(&eth, &format!("{sig}{sig}")).unwrap_err().contains("pasted twice"));
	}
}
