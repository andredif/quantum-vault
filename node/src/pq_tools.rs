//! Offline post-quantum tools: derive ML-DSA accounts and build ML-DSA-signed
//! transfers that can be submitted with `author_submitExtrinsic`.
//!
//! Polkadot.js and other wallets do not know the Quantum Vault signature
//! format yet, so these commands are the reference client for M1.
//! See `scripts/pq-transfer.sh`.

use codec::Encode;
use qv_pq_substrate::{
	dev,
	qv_pq_crypto::{account_id, Keypair, SecretRoot, SigAlgorithm},
	QvSignature, QvSigner,
};
use qv_runtime::{AccountId, BalancesCall, Runtime, RuntimeCall, SignedPayload, TxExtension};
use sp_core::{crypto::Ss58Codec, H256};
use sp_runtime::{generic::Era, traits::IdentifyAccount, MultiAddress};

/// Secret URI: `//Name` (dev phrase), `<mnemonic>`, or `<mnemonic>//path//more`.
#[derive(Debug, Clone, clap::Args)]
pub struct SuriArgs {
	/// Secret URI of the signer, e.g. `//Alice` or "<12/24 words>//quantum-vault//0".
	#[arg(long)]
	pub suri: String,
	/// Signature algorithm.
	#[arg(long, value_enum, default_value_t = Algorithm::MlDsa65)]
	pub algorithm: Algorithm,
}

/// Account signature algorithms.
#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum Algorithm {
	/// ML-DSA-65 (FIPS 204), default.
	MlDsa65,
	/// ML-DSA-87 (FIPS 204).
	MlDsa87,
}

impl From<Algorithm> for SigAlgorithm {
	fn from(a: Algorithm) -> Self {
		match a {
			Algorithm::MlDsa65 => SigAlgorithm::MlDsa65,
			Algorithm::MlDsa87 => SigAlgorithm::MlDsa87,
		}
	}
}

impl SuriArgs {
	pub fn keypair(&self) -> Result<Keypair, String> {
		keypair_from_suri(&self.suri, self.algorithm.into())
	}
}

/// Parse a secret URI into a keypair.
pub fn keypair_from_suri(suri: &str, algorithm: SigAlgorithm) -> Result<Keypair, String> {
	let suri = suri.trim();
	let (phrase, path) = match suri.find("//") {
		Some(0) => (dev::DEV_PHRASE, suri),
		Some(i) => (suri[..i].trim(), &suri[i..]),
		None => (suri, ""),
	};
	let root = SecretRoot::from_mnemonic(phrase, "").map_err(|e| e.to_string())?;
	Ok(root.derive_path(path).map_err(|e| e.to_string())?.keypair(algorithm))
}

pub fn account_of(keypair: &Keypair) -> AccountId {
	QvSigner::from(keypair.public()).into_account()
}

/// Print the account of a secret URI.
#[derive(Debug, Clone, clap::Parser)]
pub struct PqAccountCmd {
	#[clap(flatten)]
	pub suri: SuriArgs,
}

impl PqAccountCmd {
	pub fn run(&self) -> sc_cli::Result<()> {
		let kp = self.suri.keypair()?;
		let account = account_of(&kp);
		debug_assert_eq!(account, AccountId::new(account_id(kp.public())));
		println!("Algorithm:    {}", kp.algorithm());
		println!("Account (hex): 0x{}", hex::encode(account.as_ref() as &[u8]));
		println!("Account (SS58): {}", account.to_ss58check());
		println!("Public key:   {} bytes", kp.public().raw().len());
		Ok(())
	}
}

/// Print the PeerId of a node key.
///
/// The 32 secret bytes of a node key (`--node-key`, or the node key file under
/// `<base-path>/chains/<chain>/network/`) are the seed of the node's ML-DSA-87 network
/// identity; the PeerId is the SHA-256 multihash of that public key
/// (`docs/design/M2-pq-p2p.md` §4.3).
#[derive(Debug, Clone, clap::Parser)]
#[group(required = true, multiple = false)]
pub struct P2pPeerIdCmd {
	/// Node key as 64 hex characters (as passed to `--node-key`).
	#[arg(long)]
	pub node_key: Option<String>,
	/// Node key file (32 raw bytes or 64 hex characters).
	#[arg(long)]
	pub node_key_file: Option<std::path::PathBuf>,
}

impl P2pPeerIdCmd {
	pub fn run(&self) -> sc_cli::Result<()> {
		let seed = match (&self.node_key, &self.node_key_file) {
			(Some(hex), _) => parse_node_key(hex.as_bytes())?,
			(None, Some(path)) => parse_node_key(&std::fs::read(path)?)?,
			(None, None) => return Err("pass --node-key or --node-key-file".into()),
		};
		println!("PeerId: {}", p2p_peer_id(&seed));
		Ok(())
	}
}

/// Parse a node key: 64 hex characters (optionally `0x`-prefixed) or 32 raw bytes.
pub fn parse_node_key(input: &[u8]) -> sc_cli::Result<[u8; 32]> {
	let trimmed = String::from_utf8(input.to_vec())
		.ok()
		.map(|s| s.trim().trim_start_matches("0x").to_string());
	if let Some(hex_str) = trimmed.filter(|s| s.len() == 64) {
		let bytes = hex::decode(&hex_str).map_err(|e| format!("invalid hex node key: {e}"))?;
		return Ok(bytes.try_into().expect("64 hex characters are 32 bytes"));
	}
	input
		.try_into()
		.map_err(|_| "a node key is 32 bytes or 64 hex characters".into())
}

/// Base58 PeerId of the ML-DSA-87 identity derived from a node key.
pub fn p2p_peer_id(seed: &[u8; 32]) -> String {
	let identity = qv_pq_p2p::identity::IdentityKeypair::from_seed(seed);
	bs58::encode(identity.peer_id()).into_string()
}

/// Print the ML-DSA-87 Aura (block-seal) key and the dual checkpoint-attestation
/// (`qvat`) key of a secret URI, for `author_insertKey`.
///
/// Consensus keys use sp-core SURI semantics (`//Alice` = the dev phrase with a hard
/// junction), like the sr25519 keys they replace.
#[derive(Debug, Clone, clap::Parser)]
pub struct PqConsensusKeyCmd {
	/// Secret URI of the validator key, e.g. `//Alice` or "<mnemonic>//validator//0".
	#[arg(long)]
	pub suri: String,
}

impl PqConsensusKeyCmd {
	pub fn run(&self) -> sc_cli::Result<()> {
		use sp_core::crypto::Pair as _;
		let pair = qv_pq_substrate::aura::Pair::from_string(&self.suri, None)
			.map_err(|e| format!("invalid secret URI: {e:?}"))?;
		let public = pair.public();
		println!("Key type:   aura (ML-DSA-87, {} bytes)", AsRef::<[u8]>::as_ref(&public).len());
		println!("Public key: 0x{}", hex::encode(AsRef::<[u8]>::as_ref(&public)));
		println!();
		println!("Insert into a running node with:");
		println!(
			"  author_insertKey [\"aura\", \"{}\", \"0x<public key above>\"]",
			self.suri
		);
		let att = qv_pq_substrate::consensus::attestation::keypair_from_suri(&self.suri)?;
		println!();
		println!("Key type:   qvat (checkpoint attestation, ML-DSA-87 + SLH-DSA-SHAKE-128s, 2626 bytes)");
		println!("Public key: 0x{}", hex::encode(att.public().to_bytes()));
		println!("  author_insertKey [\"qvat\", \"{}\", \"0x<qvat public key above>\"]", self.suri);
		Ok(())
	}
}

/// Build a signed `balances.transfer_keep_alive` extrinsic and print it as hex.
#[derive(Debug, Clone, clap::Parser)]
pub struct PqTransferCmd {
	#[clap(flatten)]
	pub from: SuriArgs,
	/// Recipient: a secret URI (e.g. `//Bob`), a 0x-prefixed 32-byte account id, or an SS58 address.
	#[arg(long)]
	pub to: String,
	/// Amount in plancks (1 UNIT = 10^12).
	#[arg(long)]
	pub amount: u128,
	/// Sender nonce (`system_accountNextIndex`).
	#[arg(long)]
	pub nonce: u32,
	/// Genesis hash (`chain_getBlockHash 0`).
	#[arg(long)]
	pub genesis_hash: H256,
}

impl PqTransferCmd {
	pub fn run(&self) -> sc_cli::Result<()> {
		let sender = self.from.keypair()?;
		let dest = parse_account(&self.to)?;
		let xt = build_transfer(&sender, dest, self.amount, self.nonce, self.genesis_hash)?;
		println!("0x{}", hex::encode(xt.encode()));
		Ok(())
	}
}

fn parse_account(s: &str) -> Result<AccountId, String> {
	if let Some(hex) = s.strip_prefix("0x") {
		let bytes: [u8; 32] = hex::decode(hex)
			.map_err(|e| format!("bad hex account: {e}"))?
			.try_into()
			.map_err(|_| "account id must be 32 bytes".to_string())?;
		return Ok(AccountId::new(bytes));
	}
	if let Ok(account) = AccountId::from_ss58check(s) {
		return Ok(account);
	}
	Ok(account_of(&keypair_from_suri(s, SigAlgorithm::MlDsa65)?))
}

/// Build an immortal, ML-DSA-signed transfer.
pub fn build_transfer(
	sender: &Keypair,
	dest: AccountId,
	amount: u128,
	nonce: u32,
	genesis_hash: H256,
) -> Result<qv_runtime::UncheckedExtrinsic, String> {
	let call = RuntimeCall::Balances(BalancesCall::transfer_keep_alive {
		dest: MultiAddress::Id(dest),
		value: amount,
	});
	build_signed(sender, call, nonce, genesis_hash)
}

/// Sign any runtime call with a post-quantum account key (immortal era).
pub fn build_signed(
	sender: &Keypair,
	call: RuntimeCall,
	nonce: u32,
	genesis_hash: H256,
) -> Result<qv_runtime::UncheckedExtrinsic, String> {
	let tx_ext = tx_extension(nonce);
	let payload = SignedPayload::from_raw(
		call.clone(),
		tx_ext.clone(),
		(
			(),
			(),
			qv_runtime::VERSION.spec_version,
			qv_runtime::VERSION.transaction_version,
			genesis_hash,
			genesis_hash, // immortal era: the "era block" is the genesis block
			(),
			(),
			(),
			None,
			(),
		),
	);
	let signature = payload
		.using_encoded(|bytes| QvSignature::sign_transaction(sender, bytes))
		.map_err(|e| e.to_string())?;
	Ok(qv_runtime::UncheckedExtrinsic::new_signed(
		call,
		MultiAddress::Id(account_of(sender)),
		signature,
		tx_ext,
	))
}

/// A *general* (unsigned) transaction: its call is authorized by the pallet
/// (`#[pallet::authorize]`, run by `AuthorizeCall`), e.g. checkpoint attestations.
pub fn build_general(call: RuntimeCall) -> qv_runtime::UncheckedExtrinsic {
	qv_runtime::UncheckedExtrinsic::new_transaction(call, tx_extension(0))
}

/// The runtime's transaction extensions (immortal era, no tip, no metadata hash).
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
	use super::*;

	#[test]
	fn dev_suri_matches_runtime_dev_accounts() {
		for name in dev::NAMES {
			let kp = keypair_from_suri(&format!("//{name}"), SigAlgorithm::MlDsa65).unwrap();
			assert_eq!(account_of(&kp), dev::account(name), "{name}");
		}
	}

	#[test]
	fn explicit_mnemonic_suri_equals_dev_shortcut() {
		let a = keypair_from_suri("//Bob", SigAlgorithm::MlDsa65).unwrap();
		let b = keypair_from_suri(&format!("{}//Bob", dev::DEV_PHRASE), SigAlgorithm::MlDsa65)
			.unwrap();
		assert_eq!(a.public(), b.public());
	}

	#[test]
	fn recipient_formats_agree() {
		let bob = dev::account("Bob");
		assert_eq!(parse_account("//Bob").unwrap(), bob);
		assert_eq!(parse_account(&bob.to_ss58check()).unwrap(), bob);
		let hex = format!("0x{}", hex::encode(AsRef::<[u8]>::as_ref(&bob)));
		assert_eq!(parse_account(&hex).unwrap(), bob);
	}

	/// The extrinsic produced by `pq-transfer` is accepted by the real runtime
	/// (same implicit data, era and signature path as on a live chain).
	#[test]
	fn pq_transfer_extrinsic_is_applied_by_the_runtime() {
		use qv_runtime::{
			genesis_config_presets::get_preset, Balances, BuildStorage, Executive,
			RuntimeGenesisConfig, System, UNIT,
		};
		use sp_runtime::traits::Header as _;

		fn merge(a: &mut serde_json::Value, b: serde_json::Value) {
			match (a, b) {
				(serde_json::Value::Object(a), serde_json::Value::Object(b)) =>
					for (k, v) in b {
						merge(a.entry(k).or_insert(serde_json::Value::Null), v);
					},
				(a, b) => *a = b,
			}
		}
		let patch: serde_json::Value = serde_json::from_slice(
			&get_preset(&sp_genesis_builder::DEV_RUNTIME_PRESET.into()).unwrap(),
		)
		.unwrap();
		let mut config = serde_json::to_value(RuntimeGenesisConfig::default()).unwrap();
		merge(&mut config, patch);
		let config: RuntimeGenesisConfig = serde_json::from_value(config).unwrap();
		let mut ext: sp_io::TestExternalities = config.build_storage().unwrap().into();

		ext.execute_with(|| {
			let header = qv_runtime::Header::new(
				1,
				Default::default(),
				Default::default(),
				System::parent_hash(),
				Default::default(),
			);
			Executive::initialize_block(&header);
			let genesis = System::block_hash(0);
			let bob = dev::account("Bob");
			let before = Balances::free_balance(&bob);

			let alice = keypair_from_suri("//Alice", SigAlgorithm::MlDsa65).unwrap();
			let xt = build_transfer(&alice, bob.clone(), 3 * UNIT, 0, genesis).unwrap();
			assert!(Executive::apply_extrinsic(xt).unwrap().is_ok());
			assert_eq!(Balances::free_balance(&bob), before + 3 * UNIT);

			// Wrong genesis hash (another chain): the signature no longer matches.
			let xt = build_transfer(&alice, bob, UNIT, 1, H256::repeat_byte(7)).unwrap();
			assert!(Executive::apply_extrinsic(xt).is_err());
		});
	}

	#[test]
	fn p2p_peer_ids_of_node_keys() {
		let mut alice = [0u8; 32];
		alice[31] = 1;
		let hex_key = format!("{:064x}", 1);
		assert_eq!(parse_node_key(hex_key.as_bytes()).unwrap(), alice);
		assert_eq!(parse_node_key(format!("0x{hex_key}\n").as_bytes()).unwrap(), alice);
		assert_eq!(parse_node_key(&alice).unwrap(), alice);
		assert!(parse_node_key(b"too short").is_err());

		let peer = p2p_peer_id(&alice);
		assert!(peer.starts_with("Qm"), "{peer}");
		println!("node key 0x..01 -> {peer}");
		let mut bob = [0u8; 32];
		bob[31] = 2;
		println!("node key 0x..02 -> {}", p2p_peer_id(&bob));
		assert_ne!(peer, p2p_peer_id(&bob));
	}

	#[test]
	fn consensus_key_matches_genesis_authority() {
		use sp_core::crypto::Pair as _;
		let pair = qv_pq_substrate::aura::Pair::from_string("//Alice", None).unwrap();
		let preset: serde_json::Value = serde_json::from_slice(
			&qv_runtime::genesis_config_presets::get_preset(
				&sp_genesis_builder::DEV_RUNTIME_PRESET.into(),
			)
			.unwrap(),
		)
		.unwrap();
		let authority: qv_pq_substrate::aura::Public =
			serde_json::from_value(preset["aura"]["authorities"][0].clone()).unwrap();
		assert_eq!(authority, pair.public());

		// GRANDPA authority: ML-DSA-87 too, derived from the same SURI.
		let grandpa = qv_pq_substrate::grandpa::Pair::from_string("//Alice", None).unwrap();
		let (gran, weight): (sp_consensus_grandpa::AuthorityId, u64) =
			serde_json::from_value(preset["grandpa"]["authorities"][0].clone()).unwrap();
		assert_eq!(gran, grandpa.public());
		assert_eq!(weight, 1);
	}

	/// The Docker testnet preset: four ML-DSA-87 validators matching `--alice` … `--dave`.
	#[test]
	fn four_validator_preset_matches_dev_keys() {
		use sp_core::crypto::Pair as _;
		let preset: serde_json::Value = serde_json::from_slice(
			&qv_runtime::genesis_config_presets::get_preset(
				&qv_runtime::genesis_config_presets::LOCAL_TESTNET_4_RUNTIME_PRESET.into(),
			)
			.expect("local_testnet_4 preset"),
		)
		.unwrap();
		let names = ["//Alice", "//Bob", "//Charlie", "//Dave"];
		assert_eq!(preset["aura"]["authorities"].as_array().unwrap().len(), 4);
		assert_eq!(preset["grandpa"]["authorities"].as_array().unwrap().len(), 4);
		for (i, suri) in names.iter().enumerate() {
			let aura: qv_pq_substrate::aura::Public =
				serde_json::from_value(preset["aura"]["authorities"][i].clone()).unwrap();
			assert_eq!(aura, qv_pq_substrate::aura::Pair::from_string(suri, None).unwrap().public());
			let (gran, weight): (sp_consensus_grandpa::AuthorityId, u64) =
				serde_json::from_value(preset["grandpa"]["authorities"][i].clone()).unwrap();
			assert_eq!(
				gran,
				qv_pq_substrate::grandpa::Pair::from_string(suri, None).unwrap().public()
			);
			assert_eq!(weight, 1);
		}
		assert!(qv_runtime::genesis_config_presets::preset_names()
			.contains(&qv_runtime::genesis_config_presets::LOCAL_TESTNET_4_RUNTIME_PRESET.into()));

		// Node keys 0x..01 … 0x..04 used by docker/docker-compose.yml.
		let expected = [
			"QmagHpu3sArG47y8397JRZdiiXQpMiiTHaeThqMEYqSsrV",
			"QmYT5jt8Ui8iL7toaWAEdwnh4QdEC1UCoqGxxEixwqAydq",
			"QmRT38DLxDtxbHQoFHoyWh2xHuZVMVguPfVMDxYqCGQfQD",
			"QmYAkgXqeEaCJ4xXXqRq6dWFBzEpXPaKPtx8M6b6Nrmowk",
		];
		for (n, peer) in expected.iter().enumerate() {
			let mut key = [0u8; 32];
			key[31] = n as u8 + 1;
			assert_eq!(p2p_peer_id(&key), *peer);
		}
	}

	/// Aura block production with ML-DSA-87 keys, end to end on the client side:
	/// slot claiming via the PQ keystore, sealing, and seal verification by the
	/// import queue's checker.
	#[test]
	fn aura_seals_with_ml_dsa_and_rejects_bad_seals() {
		use qv_pq_substrate::{aura, keystore::QvKeystore};
		use qv_runtime::opaque::Block;
		use sc_consensus_aura::standalone::{
			check_header_slot_and_seal, claim_slot, pre_digest, seal, SealVerificationError,
		};
		use sp_consensus_aura::Slot;
		use sp_core::crypto::{key_types::AURA, Pair as _};
		use sp_keystore::Keystore;
		use sp_runtime::{traits::Header as _, Digest};

		let alice = aura::Pair::from_string("//Alice", None).unwrap().public();
		let bob = aura::Pair::from_string("//Bob", None).unwrap().public();
		let authorities = vec![alice.clone(), bob.clone()];

		let keystore: sp_keystore::KeystorePtr = std::sync::Arc::new(
			QvKeystore::open(std::sync::Arc::new(sp_keystore::testing::MemoryKeystore::new()), None)
				.unwrap(),
		);
		keystore.insert(AURA, "//Alice", alice.as_ref()).unwrap();

		// Slot 0 belongs to Alice (index 0), slot 1 to Bob, whose key we do not hold.
		let block_on = futures::executor::block_on;
		assert_eq!(block_on(claim_slot::<aura::Pair>(Slot::from(0), &authorities, &keystore)), Some(alice.clone()));
		assert_eq!(block_on(claim_slot::<aura::Pair>(Slot::from(1), &authorities, &keystore)), None);

		let make_header = |slot: u64| {
			qv_runtime::Header::new(
				1,
				Default::default(),
				Default::default(),
				Default::default(),
				Digest { logs: vec![pre_digest::<aura::Pair>(Slot::from(slot))] },
			)
		};

		// Valid: Alice seals her own slot.
		let mut header = make_header(0);
		let item = seal::<_, aura::Pair>(&header.hash(), &alice, &keystore).unwrap();
		header.digest_mut().push(item);
		assert!(check_header_slot_and_seal::<Block, aura::Pair>(Slot::from(1), header.clone(), &authorities).is_ok());

		// Tampered header after sealing: rejected.
		let mut tampered = header.clone();
		tampered.set_number(2);
		assert!(matches!(
			check_header_slot_and_seal::<Block, aura::Pair>(Slot::from(1), tampered, &authorities),
			Err(SealVerificationError::BadSignature)
		));

		// Alice sealing Bob's slot: rejected (wrong author for the slot).
		let mut wrong_slot = make_header(1);
		let item = seal::<_, aura::Pair>(&wrong_slot.hash(), &alice, &keystore).unwrap();
		wrong_slot.digest_mut().push(item);
		assert!(check_header_slot_and_seal::<Block, aura::Pair>(Slot::from(2), wrong_slot, &authorities).is_err());

		// The seal really is an ML-DSA-87 signature.
		let sealed = header.digest().logs().last().unwrap().encode();
		assert!(sealed.len() > qv_pq_substrate::consensus::SIGNATURE_LEN);
	}

	/// GRANDPA with ML-DSA-87 votes: signing through the PQ keystore (the patched
	/// `sp_consensus_grandpa::sign_message`), vote verification, and a full
	/// justification verified by `sc-consensus-grandpa`.
	#[test]
	fn grandpa_votes_and_justifications_use_ml_dsa() {
		use finality_grandpa::{Message, Precommit, SignedPrecommit};
		use qv_pq_substrate::{grandpa, keystore::QvKeystore};
		use qv_runtime::opaque::Block;
		use sc_consensus_grandpa::GrandpaJustification;
		use sp_consensus_grandpa::{
			check_message_signature, sign_message, AuthorityId, AuthorityList, SignatureResult,
		};
		use sp_core::crypto::{key_types::GRANDPA, Pair as _};
		use sp_keystore::Keystore;
		use sp_runtime::traits::Header as _;

		// The vendored crate really uses our ML-DSA-87 type.
		assert_eq!(
			std::any::TypeId::of::<AuthorityId>(),
			std::any::TypeId::of::<grandpa::Public>()
		);

		let names = ["//Alice", "//Bob", "//Charlie", "//Dave"];
		let keystore: sp_keystore::KeystorePtr = std::sync::Arc::new(
			QvKeystore::open(std::sync::Arc::new(sp_keystore::testing::MemoryKeystore::new()), None)
				.unwrap(),
		);
		let ids: Vec<AuthorityId> = names
			.iter()
			.map(|s| {
				let id = grandpa::Pair::from_string(s, None).unwrap().public();
				keystore.insert(GRANDPA, s, id.as_ref()).unwrap();
				id
			})
			.collect();
		let authorities: AuthorityList = ids.iter().cloned().map(|id| (id, 1)).collect();

		let header = qv_runtime::Header::new(
			1,
			Default::default(),
			Default::default(),
			Default::default(),
			Default::default(),
		);
		let (hash, number) = (header.hash(), 1u32);
		let (round, set_id) = (1u64, 0u64);
		let precommit = || Message::Precommit(Precommit::new(hash, number));

		// Votes: signed by the keystore, deterministic, bound to round and set.
		let signed = sign_message(keystore.clone(), precommit(), ids[0].clone(), round, set_id).unwrap();
		let again = sign_message(keystore.clone(), precommit(), ids[0].clone(), round, set_id).unwrap();
		assert_eq!(signed.signature, again.signature, "GRANDPA re-signs stored votes");
		assert!(matches!(
			check_message_signature(&signed.message, &signed.id, &signed.signature, round, set_id),
			SignatureResult::Valid
		));
		assert!(matches!(
			check_message_signature(&signed.message, &signed.id, &signed.signature, round + 1, set_id),
			SignatureResult::Invalid
		));
		assert!(matches!(
			check_message_signature(&signed.message, &signed.id, &signed.signature, round, set_id + 1),
			SignatureResult::OutdatedSet
		));

		// Justification with the 2/3+1 threshold (3 of 4).
		let precommits = |n: usize| -> Vec<SignedPrecommit<_, _, _, _>> {
			ids.iter()
				.take(n)
				.map(|id| {
					let s = sign_message(keystore.clone(), precommit(), id.clone(), round, set_id).unwrap();
					SignedPrecommit {
						precommit: Precommit::new(hash, number),
						signature: s.signature,
						id: id.clone(),
					}
				})
				.collect()
		};
		let justification = |precommits| -> GrandpaJustification<Block> {
			sp_consensus_grandpa::GrandpaJustification {
				round,
				commit: finality_grandpa::Commit { target_hash: hash, target_number: number, precommits },
				votes_ancestries: vec![],
			}
			.into()
		};

		let ok = justification(precommits(3));
		ok.verify(set_id, &authorities).expect("3-of-4 ML-DSA justification verifies");
		let size = ok.encode().len();
		println!("GRANDPA justification, 4 authorities (3 precommits): {size} bytes");
		assert!((21_000..23_000).contains(&size), "{size}");

		// Below threshold: rejected.
		assert!(justification(precommits(2)).verify(set_id, &authorities).is_err());
		// Wrong set id: rejected.
		assert!(justification(precommits(3)).verify(set_id + 1, &authorities).is_err());
		// One precommit carrying an Aura *block seal* from the same key: rejected.
		let mut forged = precommits(3);
		let seal = qv_pq_substrate::aura::Pair::from_string(names[2], None)
			.unwrap()
			.sign(&sp_consensus_grandpa::localized_payload(round, set_id, &precommit()));
		forged[2].signature = grandpa::Signature::try_from(AsRef::<[u8]>::as_ref(&seal)).unwrap();
		assert!(justification(forged).verify(set_id, &authorities).is_err());
	}

	#[test]
	fn bad_suris_are_rejected() {
		assert!(keypair_from_suri("not a mnemonic", SigAlgorithm::MlDsa65).is_err());
		assert!(keypair_from_suri("//Alice/soft", SigAlgorithm::MlDsa65).is_err());
	}
}
