//! Minimal Quantum Vault node client for the wallet: runtime calls, and signed
//! (ML-DSA-65) fee-paying extrinsics from a secret URI.

use codec::{Decode, Encode};
use qv_pq_substrate::{
	dev,
	qv_pq_crypto::{Keypair, SecretRoot, SigAlgorithm},
	QvSignature, QvSigner,
};
use qv_runtime::{Runtime, RuntimeCall, SignedPayload, TxExtension};
use serde_json::{json, Value};
use sp_core::H256;
use sp_runtime::{generic::Era, traits::IdentifyAccount, MultiAddress};
use std::time::Duration;

pub struct Node {
	url: String,
}

impl Node {
	pub fn new(url: &str) -> Self {
		Node { url: url.replacen("ws://", "http://", 1).replacen("wss://", "https://", 1) }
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
		let r = self.call("state_call", json!([method, format!("0x{}", hex::encode(args.encode()))]))?;
		let bytes = hex::decode(r.as_str().unwrap_or("").trim_start_matches("0x")).map_err(|e| e.to_string())?;
		T::decode(&mut &bytes[..]).map_err(|e| format!("{method}: {e}"))
	}

	/// A runtime call in the state of block `at`.
	pub fn runtime_call_at<T: Decode>(&self, method: &str, args: impl Encode, at: H256) -> Result<T, String> {
		let r = self.call(
			"state_call",
			json!([method, format!("0x{}", hex::encode(args.encode())), format!("0x{}", hex::encode(at))]),
		)?;
		T::decode(&mut &bytes(&r)?[..]).map_err(|e| format!("{method}: {e}"))
	}

	/// The `ws://` address of the same endpoint.
	pub fn ws_url(&self) -> String {
		self.url.replacen("http://", "ws://", 1).replacen("https://", "wss://", 1)
	}

	/// Wait (up to `timeout`) for a GRANDPA justification of a block numbered at
	/// least `min`, from `grandpa_subscribeJustifications`. Returns its SCALE bytes.
	pub fn next_justification(&self, min: u32, timeout: Duration) -> Result<Vec<u8>, String> {
		use tungstenite::{stream::MaybeTlsStream, Message};
		let url = self.ws_url();
		let (mut ws, _) = tungstenite::connect(url.as_str()).map_err(|e| format!("websocket {url}: {e}"))?;
		if let MaybeTlsStream::Plain(s) = ws.get_mut() {
			let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
		}
		let req = json!({"jsonrpc": "2.0", "id": 1, "method": "grandpa_subscribeJustifications", "params": []});
		ws.send(Message::text(req.to_string())).map_err(|e| e.to_string())?;
		let deadline = std::time::Instant::now() + timeout;
		while std::time::Instant::now() < deadline {
			let msg = match ws.read() {
				Ok(m) => m,
				Err(tungstenite::Error::Io(e))
					if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) =>
					continue,
				Err(e) => return Err(format!("websocket: {e}")),
			};
			let Ok(text) = msg.to_text() else { continue };
			let Ok(v) = serde_json::from_str::<Value>(text) else { continue };
			if let Some(err) = v.get("error") {
				return Err(format!("grandpa_subscribeJustifications: {err} (node without the GRANDPA RPC? rebuild qv-node)"))
			}
			let Some(j) = v["params"]["result"].as_str() else { continue };
			let j = bytes(&json!(j))?;
			// `GrandpaJustification { round: u64, commit: { target_hash, target_number: u32, .. } }`
			if j.len() >= 44 && u32::from_le_bytes(j[40..44].try_into().unwrap()) >= min {
				return Ok(j)
			}
		}
		Err(format!("no GRANDPA justification for block >= #{min} within {}s (is finality progressing?)", timeout.as_secs()))
	}

	pub fn genesis_hash(&self) -> Result<H256, String> {
		let v = self.call("chain_getBlockHash", json!([0]))?;
		let bytes = hex::decode(v.as_str().unwrap_or("").trim_start_matches("0x")).map_err(|e| e.to_string())?;
		Ok(H256::from_slice(&bytes))
	}

	/// Sign `call` with the ML-DSA-65 account of `suri` and submit it.
	pub fn submit_signed(&self, suri: &str, call: RuntimeCall) -> Result<String, String> {
		let kp = keypair_from_suri(suri)?;
		let account = QvSigner::from(kp.public()).into_account();
		let nonce = self
			.call("system_accountNextIndex", json!([account.to_string()]))?
			.as_u64()
			.ok_or("system_accountNextIndex")? as u32;
		let genesis = self.genesis_hash()?;
		let ext = tx_extension(nonce);
		let payload = SignedPayload::from_raw(
			call.clone(),
			ext.clone(),
			(
				(),
				(),
				qv_runtime::VERSION.spec_version,
				qv_runtime::VERSION.transaction_version,
				genesis,
				genesis,
				(),
				(),
				(),
				None,
				(),
			),
		);
		let signature = payload
			.using_encoded(|bytes| QvSignature::sign_transaction(&kp, bytes))
			.map_err(|e| e.to_string())?;
		let xt = qv_runtime::UncheckedExtrinsic::new_signed(call, MultiAddress::Id(account), signature, ext);
		let r = self.call("author_submitExtrinsic", json!([format!("0x{}", hex::encode(xt.encode()))]))?;
		Ok(r.as_str().unwrap_or("").to_string())
	}

	fn block_number(header: &Value) -> Result<u64, String> {
		let n = header["number"].as_str().ok_or("header without number")?;
		u64::from_str_radix(n.trim_start_matches("0x"), 16).map_err(|e| e.to_string())
	}

	/// Wait until the extrinsic with `hash` is in a block, then report its outcome
	/// from the block's events: `Ok` on success, the pallet error otherwise.
	pub fn wait_included(&self, hash: &str) -> Result<u64, String> {
		let want = hash.trim_start_matches("0x").to_ascii_lowercase();
		let start = std::time::Instant::now();
		let mut next = Self::block_number(&self.call("chain_getHeader", json!([]))?)?;
		loop {
			let best = Self::block_number(&self.call("chain_getHeader", json!([]))?)?;
			while next <= best {
				let block_hash = self.call("chain_getBlockHash", json!([next]))?;
				let block = self.call("chain_getBlock", json!([block_hash]))?;
				let xts = block["block"]["extrinsics"].as_array().cloned().unwrap_or_default();
				for (i, x) in xts.iter().enumerate() {
					let bytes = hex::decode(x.as_str().unwrap_or("").trim_start_matches("0x")).unwrap_or_default();
					if hex::encode(sp_io::hashing::blake2_256(&bytes)) == want {
						self.outcome(&block_hash, i as u32)?;
						return Ok(next)
					}
				}
				next += 1;
			}
			if start.elapsed() > Duration::from_secs(90) {
				return Err("not in a block within 90 s: check the node log".into())
			}
			std::thread::sleep(Duration::from_secs(2));
		}
	}

	/// Success or failure of extrinsic `index` of a block, from `System::Events`.
	fn outcome(&self, block_hash: &Value, index: u32) -> Result<(), String> {
		let key = [sp_io::hashing::twox_128(b"System"), sp_io::hashing::twox_128(b"Events")].concat();
		let raw = self.call("state_getStorage", json!([format!("0x{}", hex::encode(key)), block_hash]))?;
		let bytes = hex::decode(raw.as_str().unwrap_or("").trim_start_matches("0x")).map_err(|e| e.to_string())?;
		let records = Vec::<frame_system::EventRecord<qv_runtime::RuntimeEvent, H256>>::decode(&mut &bytes[..])
			.map_err(|e| format!("events: {e}"))?;
		for r in records {
			if r.phase != frame_system::Phase::ApplyExtrinsic(index) {
				continue
			}
			match r.event {
				qv_runtime::RuntimeEvent::System(frame_system::Event::ExtrinsicSuccess { .. }) => return Ok(()),
				qv_runtime::RuntimeEvent::System(frame_system::Event::ExtrinsicFailed { dispatch_error, .. }) =>
					return Err(format!("included but failed: {}", explain(&dispatch_error))),
				_ => {},
			}
		}
		Err("included, but its outcome is not in the block's events".into())
	}
}

/// `//Alice`, `phrase//path`, or a mnemonic: the ML-DSA-65 account key.
/// A dispatch error in words (key-binding errors by name).
pub fn explain(e: &sp_runtime::DispatchError) -> String {
	// KeyBinding is pallet index 8 in the runtime.
	if let sp_runtime::DispatchError::Module(m) = e.clone().stripped() {
		if m.index != 8 {
			return format!("{e:?}")
		}
		if let Ok(err) = pallet_key_binding::Error::<qv_runtime::Runtime>::decode(&mut &m.error[..]) {
			let hint = match err {
				pallet_key_binding::Error::BadPqSignature => " (wrong post-quantum mnemonic for this binding?)",
				pallet_key_binding::Error::BadNonce => " (another binding change got in first: retry)",
				_ => "",
			};
			return format!("{err:?}{hint}")
		}
	}
	format!("{e:?}")
}

pub fn keypair_from_suri(suri: &str) -> Result<Keypair, String> {
	let suri = suri.trim();
	let (phrase, path) = match suri.find("//") {
		Some(0) => (dev::DEV_PHRASE, suri),
		Some(i) => (suri[..i].trim(), &suri[i..]),
		None => (suri, ""),
	};
	let root = SecretRoot::from_mnemonic(phrase, "").map_err(|e| e.to_string())?;
	Ok(root.derive_path(path).map_err(|e| e.to_string())?.keypair(SigAlgorithm::MlDsa65))
}

pub fn tx_extension(nonce: u32) -> TxExtension {
	(
		frame_system::AuthorizeCall::<Runtime>::new(),
		frame_system::CheckNonZeroSender::<Runtime>::new(),
		frame_system::CheckSpecVersion::<Runtime>::new(),
		frame_system::CheckTxVersion::<Runtime>::new(),
		frame_system::CheckGenesis::<Runtime>::new(),
		frame_system::CheckEra::<Runtime>::from(Era::Immortal),
		frame_system::CheckNonce::<Runtime>::from(nonce),
		frame_system::CheckWeight::<Runtime>::new(),
		pallet_transaction_payment::ChargeTransactionPayment::<Runtime>::from(0),
		frame_metadata_hash_extension::CheckMetadataHash::<Runtime>::new(false),
		frame_system::WeightReclaim::<Runtime>::new(),
	)
}

#[cfg(test)]
mod tests {
	#[test]
	fn failed_bindings_are_explained() {
		use codec::Encode;
		let err = pallet_key_binding::Error::<qv_runtime::Runtime>::BadPqSignature.encode();
		let mut error = [0u8; 4];
		error[..err.len()].copy_from_slice(&err);
		let e = sp_runtime::DispatchError::Module(sp_runtime::ModuleError { index: 8, error, message: None });
		assert_eq!(super::explain(&e), "BadPqSignature (wrong post-quantum mnemonic for this binding?)");
	}
}

/// Bytes of a `"0x…"` JSON string.
pub fn bytes(v: &Value) -> Result<Vec<u8>, String> {
	hex::decode(v.as_str().ok_or("expected a hex string")?.trim_start_matches("0x")).map_err(|e| e.to_string())
}
