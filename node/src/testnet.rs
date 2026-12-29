//! Public testnet tooling: validator keys from a secret file, validator descriptors
//! and the chain spec of a network whose validators are not the dev accounts.
//!
//! * `--validator-key-file <path>`: the file holds a secret URI (for example
//!   "<24 words>//validator"). At start-up the node inserts the ML-DSA-87 Aura and
//!   GRANDPA keys and the dual checkpoint-attestation key of that URI into its
//!   keystore, like `--alice` does with the dev phrase.
//! * `qv-node testnet-validator`: prints a validator descriptor (public keys,
//!   PeerId, optional bootnode address) as JSON. It holds no secret: operators
//!   send it to whoever assembles the chain spec.
//! * `qv-node testnet-spec`: builds the chain spec from the descriptors. The
//!   genesis is the `local_testnet_4` preset with its dev material replaced:
//!   validators, attestation set, sudo key and endowed accounts. The dev accounts
//!   are never endowed (CLAUDE.md rule 10); if the preset gains a field this tool
//!   does not know, it refuses to build rather than copy dev material.
//!
//! See `docker/node/README.md`.

use std::path::PathBuf;

use qv_pq_substrate::consensus::attestation;
use sc_service::ChainType;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sp_core::crypto::{key_types, Pair as _, Ss58Codec};
use sp_keystore::KeystorePtr;

use crate::chain_spec::ChainSpec;

/// Default endowment of `--endow` accounts: 2^60 plancks (about 1.15 million units).
const DEFAULT_ENDOWMENT: u64 = 1 << 60;

/// Read a secret URI from a file (first non-empty line, surrounding whitespace removed).
pub fn read_suri_file(path: &std::path::Path) -> Result<String, String> {
	let text = std::fs::read_to_string(path)
		.map_err(|e| format!("cannot read secret URI file {}: {e}", path.display()))?;
	let suri = text.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or_default();
	if suri.is_empty() {
		return Err(format!("secret URI file {} is empty", path.display()));
	}
	// The dev phrase is public: `//Alice` & co. stay on `--alice` / `--dev` chains.
	if suri.starts_with("//") {
		return Err(format!(
			"{}: a bare `//Name` URI uses the public dev phrase; use your own mnemonic",
			path.display()
		));
	}
	Ok(suri.to_string())
}

/// Public keys of a validator secret URI.
struct ValidatorKeys {
	/// ML-DSA-87 Aura key; the GRANDPA key is the same ML-DSA key (another context).
	consensus: Vec<u8>,
	/// Dual ML-DSA-87 + SLH-DSA checkpoint-attestation key.
	attestation: Vec<u8>,
}

fn validator_keys(suri: &str) -> Result<ValidatorKeys, String> {
	let aura = qv_pq_substrate::aura::Pair::from_string(suri, None)
		.map_err(|e| format!("invalid secret URI: {e:?}"))?;
	let att = attestation::keypair_from_suri(suri)?;
	Ok(ValidatorKeys {
		consensus: AsRef::<[u8]>::as_ref(&aura.public()).to_vec(),
		attestation: att.public().to_bytes(),
	})
}

/// Insert the Aura, GRANDPA and attestation keys of `suri` (`--validator-key-file`).
pub fn insert_validator_keys(keystore: &KeystorePtr, suri: &str) -> Result<(), String> {
	let keys = validator_keys(suri)?;
	for (key_type, public) in [
		(key_types::AURA, &keys.consensus),
		(key_types::GRANDPA, &keys.consensus),
		(attestation::KEY_TYPE, &keys.attestation),
	] {
		keystore.insert(key_type, suri, public).map_err(|_| {
			format!("keystore refused the {} key", String::from_utf8_lossy(&key_type.0))
		})?;
	}
	log::info!(
		target: "qv-testnet",
		"validator keys loaded: consensus 0x{}…, attestation 0x{}…",
		hex::encode(&keys.consensus[..8]),
		hex::encode(&keys.attestation[..8]),
	);
	Ok(())
}

/// `--prometheus-external` listens on `[::]`, which fails where IPv6 is off (Docker
/// containers on IPv4-only networks, the default): then listen on `0.0.0.0` instead.
pub fn ipv4_fallback(addr: &mut std::net::SocketAddr) {
	if addr.ip() == std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED) &&
		std::net::TcpListener::bind((std::net::Ipv6Addr::UNSPECIFIED, 0)).is_err()
	{
		log::info!(target: "qv-testnet", "IPv6 unavailable: Prometheus listens on 0.0.0.0:{}", addr.port());
		addr.set_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
	}
}

/// What an operator publishes about a validator (no secrets).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ValidatorDescriptor {
	/// Free-form label (shown in logs only).
	pub name: String,
	/// ML-DSA-87 Aura/GRANDPA public key, 0x-hex (2592 bytes).
	pub consensus: String,
	/// Dual checkpoint-attestation public key, 0x-hex (2626 bytes).
	pub attestation: String,
	/// PeerId of the node key, if given.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub peer_id: Option<String>,
	/// Bootnode multiaddress (`<public address>/p2p/<PeerId>`), if given.
	#[serde(default, skip_serializing_if = "Option::is_none")]
	pub bootnode: Option<String>,
}

/// Print the descriptor of a validator (public keys, PeerId, bootnode address) as JSON.
#[derive(Debug, Clone, clap::Parser)]
pub struct TestnetValidatorCmd {
	/// Label of the validator, e.g. `qv-eu-1`.
	#[arg(long)]
	pub name: String,
	/// File holding the validator secret URI (as passed to `--validator-key-file`).
	#[arg(long)]
	pub key_file: PathBuf,
	/// Node key file (as passed to `--node-key-file`): adds the PeerId.
	#[arg(long)]
	pub node_key_file: Option<PathBuf>,
	/// Public P2P address, e.g. `/dns4/v1.example.org/tcp/30333` or
	/// `/ip4/203.0.113.7/tcp/30333` (needs `--node-key-file`): makes this node a bootnode.
	#[arg(long)]
	pub public_addr: Option<String>,
}

impl TestnetValidatorCmd {
	pub fn run(&self) -> sc_cli::Result<()> {
		let suri = read_suri_file(&self.key_file)?;
		let keys = validator_keys(&suri)?;
		let peer_id = match &self.node_key_file {
			Some(path) => Some(crate::pq_tools::p2p_peer_id(&crate::pq_tools::parse_node_key(
				&std::fs::read(path)?,
			)?)),
			None => None,
		};
		let bootnode = match (&self.public_addr, &peer_id) {
			(Some(addr), Some(peer)) => {
				let full = format!("{}/p2p/{peer}", addr.trim_end_matches('/'));
				full.parse::<sc_network::config::MultiaddrWithPeerId>()
					.map_err(|e| format!("invalid --public-addr {addr}: {e}"))?;
				Some(full)
			},
			(Some(_), None) => return Err("--public-addr needs --node-key-file".into()),
			_ => None,
		};
		let descriptor = ValidatorDescriptor {
			name: self.name.clone(),
			consensus: format!("0x{}", hex::encode(&keys.consensus)),
			attestation: format!("0x{}", hex::encode(&keys.attestation)),
			peer_id,
			bootnode,
		};
		println!("{}", serde_json::to_string_pretty(&descriptor).map_err(|e| e.to_string())?);
		Ok(())
	}
}

/// Build the chain spec of a public testnet from validator descriptors.
#[derive(Debug, Clone, clap::Parser)]
pub struct TestnetSpecCmd {
	/// Network name, e.g. "Quantum Vault Testnet".
	#[arg(long, default_value = "Quantum Vault Testnet")]
	pub name: String,
	/// Chain id (also the database directory name), e.g. `qv_testnet_1`.
	#[arg(long, default_value = "qv_testnet")]
	pub id: String,
	/// Validator descriptor files (`testnet-validator` output), in authority order.
	#[arg(long = "validator", required = true, num_args = 1..)]
	pub validators: Vec<PathBuf>,
	/// Sudo account: SS58 or 0x-hex account id (`qv-node pq-account`). Endowed too.
	#[arg(long)]
	pub sudo: String,
	/// Endowed account, `<account>` or `<account>=<plancks>` (default 2^60). Repeat it.
	#[arg(long = "endow")]
	pub endow: Vec<String>,
	/// Extra bootnode (`/dns4/…/tcp/30333/p2p/Qm…`), besides the descriptors' own.
	#[arg(long = "bootnode")]
	pub bootnodes: Vec<String>,
	/// Output the raw chain spec (storage, what nodes load). Without it: the plain spec.
	#[arg(long)]
	pub raw: bool,
}

fn parse_account(s: &str) -> Result<qv_runtime::AccountId, String> {
	if let Some(h) = s.strip_prefix("0x") {
		let bytes: [u8; 32] = hex::decode(h)
			.map_err(|e| format!("invalid account {s}: {e}"))?
			.try_into()
			.map_err(|_| format!("invalid account {s}: not 32 bytes"))?;
		return Ok(bytes.into());
	}
	qv_runtime::AccountId::from_ss58check(s).map_err(|e| format!("invalid account {s}: {e:?}"))
}

fn decode_hex(field: &str, s: &str, len: usize) -> Result<Vec<u8>, String> {
	let bytes = hex::decode(s.trim_start_matches("0x")).map_err(|e| format!("{field}: {e}"))?;
	if bytes.len() != len {
		return Err(format!("{field}: {} bytes, expected {len}", bytes.len()));
	}
	Ok(bytes)
}

/// Replace the value at `path` in `v`; the path must already exist (fail closed).
fn replace(v: &mut Value, path: &[&str], new: Value) -> Result<(), String> {
	let mut cur = v;
	for key in path {
		cur = cur
			.get_mut(*key)
			.ok_or_else(|| format!("genesis preset has no `{}`", path.join(".")))?;
	}
	*cur = new;
	Ok(())
}

/// Genesis patch: the `local_testnet_4` preset with the given validators, sudo key
/// and balances instead of the dev material.
pub fn testnet_genesis_patch(
	validators: &[ValidatorDescriptor],
	sudo: &qv_runtime::AccountId,
	endowed: &[(qv_runtime::AccountId, u64)],
) -> Result<Value, String> {
	use qv_runtime::genesis_config_presets::{get_preset, LOCAL_TESTNET_4_RUNTIME_PRESET};
	if validators.is_empty() {
		return Err("at least one validator is needed".into());
	}
	let preset = get_preset(&LOCAL_TESTNET_4_RUNTIME_PRESET.into())
		.ok_or("runtime has no local_testnet_4 preset")?;
	let mut patch: Value = serde_json::from_slice(&preset).map_err(|e| e.to_string())?;

	// Every field of the preset must be one this tool rewrites or knowingly keeps.
	const KNOWN: &[(&str, &[&str])] = &[
		("balances", &["balances"]),
		("aura", &["authorities"]),
		("grandpa", &["authorities"]),
		("sudo", &["key"]),
		(
			"checkpoints",
			&["start", "attestationMembers", "attestationInterval", "ethBootstrap", "solInterval"],
		),
	];
	let top = patch.as_object().ok_or("genesis preset is not an object")?;
	for (pallet, fields) in top {
		let known = KNOWN
			.iter()
			.find(|(p, _)| p == pallet)
			.ok_or_else(|| format!("genesis preset field `{pallet}` is unknown to testnet-spec"))?;
		for field in fields.as_object().ok_or("genesis preset entry is not an object")?.keys() {
			if !known.1.contains(&field.as_str()) {
				return Err(format!("genesis preset field `{pallet}.{field}` is unknown to testnet-spec"));
			}
		}
	}

	let mut aura = Vec::new();
	let mut grandpa = Vec::new();
	let mut members = Vec::new();
	let mut seen = std::collections::BTreeSet::new();
	for v in validators {
		let consensus = decode_hex(&format!("{}: consensus", v.name), &v.consensus, 2592)?;
		let att =
			decode_hex(&format!("{}: attestation", v.name), &v.attestation, attestation::PUBLIC_LEN)?;
		qv_pq_substrate::qv_pq_crypto::dual::DualPublicKey::from_bytes(&att)
			.map_err(|e| format!("{}: attestation key: {e:?}", v.name))?;
		if !seen.insert(consensus.clone()) {
			return Err(format!("{}: duplicate consensus key", v.name));
		}
		let aura_id = qv_pq_substrate::aura::Public::try_from(consensus.as_slice())
			.map_err(|_| format!("{}: invalid consensus key", v.name))?;
		let grandpa_id = qv_pq_substrate::grandpa::Public::try_from(consensus.as_slice())
			.map_err(|_| format!("{}: invalid consensus key", v.name))?;
		aura.push(serde_json::to_value(aura_id).map_err(|e| e.to_string())?);
		grandpa.push(serde_json::json!([serde_json::to_value(grandpa_id).map_err(|e| e.to_string())?, 1]));
		members.push(serde_json::to_value(sp_core::Bytes(att)).map_err(|e| e.to_string())?);
	}

	let mut balances: Vec<(qv_runtime::AccountId, u64)> = Vec::new();
	for (account, amount) in std::iter::once(&(sudo.clone(), DEFAULT_ENDOWMENT)).chain(endowed) {
		if balances.iter().any(|(a, _)| a == account) {
			continue;
		}
		balances.push((account.clone(), *amount));
	}
	let dev = qv_pq_substrate::dev::endowed_accounts();
	if let Some((a, _)) = balances.iter().find(|(a, _)| dev.contains(a)) {
		return Err(format!("{} is a public dev account: never endow it here", a.to_ss58check()));
	}

	replace(&mut patch, &["aura", "authorities"], Value::Array(aura))?;
	replace(&mut patch, &["grandpa", "authorities"], Value::Array(grandpa))?;
	replace(&mut patch, &["checkpoints", "attestationMembers"], Value::Array(members))?;
	replace(&mut patch, &["sudo", "key"], serde_json::to_value(sudo).map_err(|e| e.to_string())?)?;
	replace(
		&mut patch,
		&["balances", "balances"],
		serde_json::to_value(&balances).map_err(|e| e.to_string())?,
	)?;
	Ok(patch)
}

impl TestnetSpecCmd {
	pub fn run(&self) -> sc_cli::Result<()> {
		let mut validators = Vec::new();
		for path in &self.validators {
			let text = std::fs::read_to_string(path)?;
			let d: ValidatorDescriptor = serde_json::from_str(&text)
				.map_err(|e| format!("{}: {e}", path.display()))?;
			validators.push(d);
		}
		let sudo = parse_account(&self.sudo)?;
		let mut endowed = Vec::new();
		for e in &self.endow {
			let (account, amount) = match e.split_once('=') {
				Some((a, n)) => (a, n.parse::<u64>().map_err(|err| format!("--endow {e}: {err}"))?),
				None => (e.as_str(), DEFAULT_ENDOWMENT),
			};
			endowed.push((parse_account(account)?, amount));
		}
		let patch = testnet_genesis_patch(&validators, &sudo, &endowed)?;

		let mut boot_nodes = Vec::new();
		for addr in validators.iter().filter_map(|v| v.bootnode.as_ref()).chain(&self.bootnodes) {
			boot_nodes.push(
				addr.parse::<sc_network::config::MultiaddrWithPeerId>()
					.map_err(|e| format!("invalid bootnode {addr}: {e}"))?,
			);
		}
		if boot_nodes.is_empty() {
			eprintln!("warning: no bootnode (descriptors without --public-addr and no --bootnode)");
		}

		let spec = ChainSpec::builder(
			qv_runtime::WASM_BINARY.ok_or("runtime Wasm not available (built with SKIP_WASM_BUILD?)")?,
			None,
		)
		.with_name(&self.name)
		.with_id(&self.id)
		.with_protocol_id("qv")
		.with_properties(crate::chain_spec::token_properties())
		.with_chain_type(ChainType::Live)
		.with_boot_nodes(boot_nodes)
		.with_genesis_config_patch(patch)
		.build();
		let json = sc_service::ChainSpec::as_json(&spec, self.raw)?;
		println!("{json}");
		Ok(())
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn descriptor(suri: &str) -> ValidatorDescriptor {
		let k = validator_keys(suri).unwrap();
		ValidatorDescriptor {
			name: suri.into(),
			consensus: format!("0x{}", hex::encode(k.consensus)),
			attestation: format!("0x{}", hex::encode(k.attestation)),
			peer_id: None,
			bootnode: None,
		}
	}

	const PHRASE: &str =
		"bottom drive obey lake curtain smoke basket hold race lonely fit walk";

	#[test]
	fn patch_replaces_all_dev_material() {
		let validators: Vec<_> =
			(0..4).map(|i| descriptor(&format!("{PHRASE}//testnet//{i}"))).collect();
		let sudo = parse_account(&format!("0x{}", "11".repeat(32))).unwrap();
		let patch = testnet_genesis_patch(&validators, &sudo, &[]).unwrap();
		assert_eq!(patch["aura"]["authorities"].as_array().unwrap().len(), 4);
		assert_eq!(patch["grandpa"]["authorities"].as_array().unwrap().len(), 4);
		assert_eq!(patch["checkpoints"]["attestationMembers"].as_array().unwrap().len(), 4);
		assert_eq!(patch["balances"]["balances"].as_array().unwrap().len(), 1);
		// The patch must deserialize into the runtime's genesis config.
		let local4: Value = serde_json::from_slice(
			&qv_runtime::genesis_config_presets::get_preset(
				&qv_runtime::genesis_config_presets::LOCAL_TESTNET_4_RUNTIME_PRESET.into(),
			)
			.unwrap(),
		)
		.unwrap();
		for path in [["aura", "authorities"], ["grandpa", "authorities"], ["sudo", "key"]] {
			assert_ne!(patch[path[0]][path[1]], local4[path[0]][path[1]], "{path:?} unchanged");
		}
		// Merged onto the default config, as the genesis builder does.
		fn merge(base: &mut Value, patch: Value) {
			match (base, patch) {
				(Value::Object(b), Value::Object(p)) =>
					for (k, v) in p {
						merge(b.entry(k).or_insert(Value::Null), v);
					},
				(b, p) => *b = p,
			}
		}
		let mut config = serde_json::to_value(qv_runtime::RuntimeGenesisConfig::default()).unwrap();
		merge(&mut config, patch);
		let full: qv_runtime::RuntimeGenesisConfig = serde_json::from_value(config).unwrap();
		assert_eq!(full.aura.authorities.len(), 4);
		assert_eq!(full.checkpoints.attestation_members.len(), 4);
	}

	#[test]
	fn dev_accounts_and_dev_phrase_are_refused() {
		let validators = vec![descriptor(&format!("{PHRASE}//x"))];
		let alice = qv_pq_substrate::dev::account("Alice");
		assert!(testnet_genesis_patch(&validators, &alice, &[]).is_err());
		let dir = std::env::temp_dir().join(format!("qv-suri-{}", std::process::id()));
		std::fs::write(&dir, "//Alice\n").unwrap();
		assert!(read_suri_file(&dir).is_err());
		std::fs::write(&dir, "\n  word word//validator  \n").unwrap();
		assert_eq!(read_suri_file(&dir).unwrap(), "word word//validator");
		let _ = std::fs::remove_file(dir);
	}
}
