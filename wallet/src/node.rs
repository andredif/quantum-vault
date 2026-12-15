//! Minimal Quantum Vault node client for the wallet: runtime calls, and signed
//! (ML-DSA-65) fee-paying extrinsics from a secret URI.

use codec::{Decode, Encode};
use pallet_key_binding::{binding::Address, AddressInfo};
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

	/// Wait until the address's binding nonce reaches `nonce` (the extrinsic applied).
	pub fn wait_nonce(&self, address: Address, nonce: u32) -> Result<(), String> {
		let start = std::time::Instant::now();
		loop {
			let info: AddressInfo = self.runtime_call("KeyBindingApi_address_info", address)?;
			if info.nonce >= nonce {
				return Ok(())
			}
			if start.elapsed() > Duration::from_secs(90) {
				return Err("not applied within 90 s: check the node log (rejected? fee?)".into())
			}
			std::thread::sleep(Duration::from_secs(2));
		}
	}
}

/// `//Alice`, `phrase//path`, or a mnemonic: the ML-DSA-65 account key.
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
