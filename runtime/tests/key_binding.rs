//! Key bindings through the real runtime (M4): a wallet-signed binding of a
//! mainnet-format address, in an ML-DSA-65 signed, fee-paying extrinsic.

use codec::{Decode, Encode};
use frame_support::{
	assert_ok,
	dispatch::{DispatchClass, GetDispatchInfo},
};
use pallet_key_binding::binding::{self, Binding};
use qv_pq_substrate::{dev, QvSignature};
use qv_runtime::{
	genesis_config_presets, Balances, BuildStorage, Executive, KeyBinding, Runtime, RuntimeCall, RuntimeGenesisConfig,
	SignedPayload, System, TxExtension, UncheckedExtrinsic,
};
use qv_wallet_core::{BtcKind, Chain, PqWallet, SourceWallet};
use sp_genesis_builder::DEV_RUNTIME_PRESET;
use sp_runtime::{generic::Era, traits::Header as _, MultiAddress};

const ABANDON: &str =
	"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn dev_ext() -> sp_io::TestExternalities {
	let patch: serde_json::Value = serde_json::from_slice(
		&genesis_config_presets::get_preset(&DEV_RUNTIME_PRESET.into()).expect("dev preset"),
	)
	.unwrap();
	let mut config = serde_json::to_value(RuntimeGenesisConfig::default()).unwrap();
	merge(&mut config, patch);
	let config: RuntimeGenesisConfig = serde_json::from_value(config).unwrap();
	let mut ext: sp_io::TestExternalities = config.build_storage().unwrap().into();
	ext.execute_with(|| {
		let header =
			qv_runtime::Header::new(1, Default::default(), Default::default(), System::parent_hash(), Default::default());
		Executive::initialize_block(&header);
		pallet_timestamp::Now::<Runtime>::put(1_797_300_000_000u64);
	});
	ext
}

fn merge(a: &mut serde_json::Value, b: serde_json::Value) {
	match (a, b) {
		(serde_json::Value::Object(a), serde_json::Value::Object(b)) =>
			for (k, v) in b {
				merge(a.entry(k).or_insert(serde_json::Value::Null), v);
			},
		(a, b) => *a = b,
	}
}

fn signed(signer: &str, call: RuntimeCall, nonce: u32) -> UncheckedExtrinsic {
	let ext: TxExtension = (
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
	let payload = SignedPayload::new(call.clone(), ext.clone()).unwrap();
	let kp = dev::keypair(signer);
	let sig: QvSignature = payload.using_encoded(|b| QvSignature::sign_transaction(&kp, b)).unwrap();
	UncheckedExtrinsic::new_signed(call, MultiAddress::Id(dev::account(signer)), sig, ext)
}

#[test]
fn a_wallet_binding_is_recorded_through_the_runtime() {
	dev_ext().execute_with(|| {
		let acc = SourceWallet::from_mnemonic(ABANDON, "").unwrap().account(Chain::Ethereum, BtcKind::P2wpkh, 0).unwrap();
		let pq = PqWallet::from_mnemonic(&PqWallet::generate_mnemonic().unwrap(), "").unwrap();
		let (qv_genesis, nonce, anchors) = KeyBinding::binding_template(acc.address);
		assert!(anchors.iter().any(|a| a.0 == 2), "anchored to the Ethereum genesis checkpoint: {anchors:?}");
		let b = Binding {
			version: binding::VERSION,
			qv_genesis,
			address: acc.address,
			pq_public_key: pq.public_bytes().try_into().unwrap(),
			nonce,
			anchors: anchors.try_into().unwrap(),
		};
		let call = RuntimeCall::KeyBinding(pallet_key_binding::Call::bind {
			classical_signature: acc.sign(&b.text()).unwrap(),
			pq_signature: pq.sign(&b.pq_message()).unwrap().try_into().unwrap(),
			binding: b,
		});
		let limits = <Runtime as frame_system::Config>::BlockWeights::get();
		assert!(call.get_dispatch_info().call_weight.all_lte(limits.get(DispatchClass::Normal).max_extrinsic.unwrap()));
		let xt = signed("Bob", call, 0);
		println!("binding extrinsic: {} bytes", xt.encode().len());
		let bob = dev::account("Bob");
		let before = Balances::free_balance(&bob);
		let xt = UncheckedExtrinsic::decode(&mut &xt.encode()[..]).unwrap();
		assert_ok!(Executive::apply_extrinsic(xt).unwrap());
		let records = KeyBinding::bindings(acc.address);
		assert_eq!(records.len(), 1);
		assert_eq!(records[0].pq_key_id, pq.key_id());
		assert!(Balances::free_balance(&bob) < before, "bindings pay a fee");
	});
}
