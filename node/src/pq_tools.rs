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
	fn keypair(&self) -> Result<Keypair, String> {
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

fn account_of(keypair: &Keypair) -> AccountId {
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
	let tx_ext: TxExtension = (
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
	);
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
	fn bad_suris_are_rejected() {
		assert!(keypair_from_suri("not a mnemonic", SigAlgorithm::MlDsa65).is_err());
		assert!(keypair_from_suri("//Alice/soft", SigAlgorithm::MlDsa65).is_err());
	}
}
