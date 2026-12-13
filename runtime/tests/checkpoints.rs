//! End-to-end runtime test of `pallet-checkpoints`: real Bitcoin mainnet headers
//! relayed by an ML-DSA-65 signed extrinsic through the real `Executive`.
//!
//!     SKIP_WASM_BUILD=1 cargo test -p qv-runtime --test checkpoints

use codec::{Decode, Encode};
use frame_support::assert_ok;
use pallet_checkpoints::{btc, mainnet};
use qv_pq_substrate::{QvSignature, dev};
use qv_runtime::{
    Balances, BuildStorage, Checkpoints, Executive, Runtime, RuntimeCall, RuntimeGenesisConfig,
    SignedPayload, System, TxExtension, UncheckedExtrinsic, genesis_config_presets,
};
use sp_genesis_builder::DEV_RUNTIME_PRESET;
use sp_runtime::{MultiAddress, generic::Era, traits::Header as _};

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
        let header = qv_runtime::Header::new(
            1,
            Default::default(),
            Default::default(),
            System::parent_hash(),
            Default::default(),
        );
        Executive::initialize_block(&header);
        // Wall clock one hour after the last fixture header (2 h future rule).
        pallet_timestamp::Now::<Runtime>::put((1_795_760_622u64 + 3_600) * 1_000);
    });
    ext
}

fn merge(a: &mut serde_json::Value, b: serde_json::Value) {
    match (a, b) {
        (serde_json::Value::Object(a), serde_json::Value::Object(b)) => {
            for (k, v) in b {
                merge(a.entry(k).or_insert(serde_json::Value::Null), v);
            }
        }
        (a, b) => *a = b,
    }
}

fn tx_extension(nonce: u32) -> TxExtension {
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

fn signed(signer: &str, call: RuntimeCall, nonce: u32) -> UncheckedExtrinsic {
    let ext = tx_extension(nonce);
    let payload = SignedPayload::new(call.clone(), ext.clone()).unwrap();
    let keypair = dev::keypair(signer);
    let signature: QvSignature = payload
        .using_encoded(|bytes| QvSignature::sign_transaction(&keypair, bytes))
        .unwrap();
    UncheckedExtrinsic::new_signed(call, MultiAddress::Id(dev::account(signer)), signature, ext)
}

/// Real mainnet headers (height, raw) from the pallet's fixture file.
fn fixtures(from: u32, to: u32) -> Vec<[u8; 80]> {
    include_str!("../../pallets/checkpoints/fixtures/mainnet-headers.txt")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let height: u32 = it.next()?.parse().ok()?;
            let hex = it.nth(1)?;
            let raw: Vec<u8> =
                (0..160).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
            (from..=to).contains(&height).then(|| raw.try_into().unwrap())
        })
        .collect()
}

fn submit_call(headers: Vec<[u8; 80]>) -> RuntimeCall {
    RuntimeCall::Checkpoints(pallet_checkpoints::Call::submit_headers {
        headers: headers.try_into().expect("within MaxHeadersPerCall"),
    })
}

#[test]
fn genesis_starts_at_the_mainnet_retarget_boundary() {
    dev_ext().execute_with(|| {
        let settled = pallet_checkpoints::SettledTip::<Runtime>::get().unwrap();
        assert_eq!(settled.height, mainnet::START_HEIGHT);
        assert_eq!(&btc::display_hash(&settled.hash)[..], mainnet::START_HASH.as_bytes());
        assert_eq!(Checkpoints::mmr_root().1, 1);
    });
}

#[test]
fn ml_dsa_signed_relay_of_real_bitcoin_headers_is_free_and_settles() {
    dev_ext().execute_with(|| {
        let alice = dev::account("Alice");
        let before = Balances::free_balance(&alice);
        let xt = signed("Alice", submit_call(fixtures(977_761, 977_770)), 0);
        let xt = UncheckedExtrinsic::decode(&mut &xt.encode()[..]).unwrap();
        assert_ok!(Executive::apply_extrinsic(xt).unwrap());

        assert_eq!(pallet_checkpoints::BestTip::<Runtime>::get().unwrap().height, 977_770);
        let settled = pallet_checkpoints::SettledTip::<Runtime>::get().unwrap();
        assert_eq!(settled.height, 977_764);
        let cp = pallet_checkpoints::Checkpoints::<Runtime>::get(977_764).unwrap();
        assert_eq!(cp.mmr_size, 5);
        assert_eq!(cp.observed_at_block, 1);
        // Useful relaying is free: Alice paid nothing.
        assert_eq!(Balances::free_balance(&alice), before);
        assert_eq!(System::account_nonce(&alice), 1);
    });
}

#[test]
fn relaying_known_headers_pays_the_fee() {
    dev_ext().execute_with(|| {
        let alice = dev::account("Alice");
        assert_ok!(Executive::apply_extrinsic(signed("Alice", submit_call(fixtures(977_761, 977_765)), 0)).unwrap());
        let before = Balances::free_balance(&alice);
        // Same headers again: the dispatch fails (Duplicate) and the fee is charged.
        let res = Executive::apply_extrinsic(signed("Alice", submit_call(fixtures(977_761, 977_765)), 1)).unwrap();
        assert!(res.is_err());
        assert!(Balances::free_balance(&alice) < before);
    });
}

#[test]
fn every_preset_starts_the_bitcoin_light_client() {
    for preset in genesis_config_presets::preset_names() {
        let patch: serde_json::Value =
            serde_json::from_slice(&genesis_config_presets::get_preset(&preset).unwrap()).unwrap();
        assert_eq!(patch["checkpoints"]["start"]["height"], mainnet::START_HEIGHT, "{preset:?}");
        assert_eq!(patch["checkpoints"]["start"]["headers"].as_array().unwrap().len(), 11);
    }
}

#[test]
fn a_full_relay_call_fits_in_a_block() {
    use frame_support::dispatch::{DispatchClass, GetDispatchInfo};
    use pallet_checkpoints::WeightInfo as _;
    let max = 200u32;
    let worst = <Runtime as pallet_checkpoints::Config>::WeightInfo::submit_headers(max)
        .saturating_add(<Runtime as pallet_checkpoints::Config>::WeightInfo::settle(max));
    let limits = <Runtime as frame_system::Config>::BlockWeights::get();
    let max_extrinsic = limits.get(DispatchClass::Normal).max_extrinsic.unwrap();
    assert!(worst.all_lte(max_extrinsic), "{worst:?} > {max_extrinsic:?}");
    // The declared (pre-dispatch) weight covers the headers; settlement is added post-dispatch
    // only up to the same bound, so a full call is accepted.
    let call = submit_call(fixtures(977_761, 977_770));
    assert!(call.get_dispatch_info().call_weight.all_lte(max_extrinsic));
    println!("worst-case relay call: {worst:?} (limit {max_extrinsic:?})");
}
