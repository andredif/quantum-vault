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
use sp_runtime::{MultiAddress, generic::Era, traits::Header as _, transaction_validity::TransactionSource};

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
fn every_preset_starts_the_ethereum_light_client() {
    let expected = format!("0x{}", hex::encode(pallet_checkpoints::eth_mainnet::GENESIS_BOOTSTRAP));
    for preset in genesis_config_presets::preset_names() {
        let patch: serde_json::Value =
            serde_json::from_slice(&genesis_config_presets::get_preset(&preset).unwrap()).unwrap();
        assert_eq!(patch["checkpoints"]["ethBootstrap"], expected.as_str(), "{preset:?}");
    }
    dev_ext().execute_with(|| {
        let s = Checkpoints::eth_sync_state().expect("started at genesis");
        assert_eq!((s.finalized_slot, s.period, s.next_committee_known), (15_859_712, 1936, false));
    });
}

#[test]
fn presets_enable_solana_observations_and_validators_observe_for_free() {
    use pallet_checkpoints::sol;
    dev_ext().execute_with(|| {
        let state = Checkpoints::sol_state().expect("enabled by the preset");
        assert_eq!(state.grid, sol::Grid { anchor: 0, interval: 150 });
        // The dev chain has one validator (Alice): her observation alone is 1/1 >= 2/3.
        let o = sol::Observation {
            version: sol::OBSERVATION_VERSION,
            qv_genesis: sp_core::H256::from_slice(System::block_hash(0).as_ref()),
            set_id: 0,
            source: 3,
            target_slot: 474_000_150,
            slot: 474_000_151,
            parent_slot: 474_000_150,
            block_height: 452_000_000,
            blockhash: sp_core::H256::repeat_byte(1),
            previous_blockhash: sp_core::H256::repeat_byte(2),
            block_time: 1_797_000_000,
        };
        let msg = Checkpoints::sol_message(&o);
        let sig = att::keypair_from_suri("//Alice").unwrap().sign(&msg, att::CONTEXT).unwrap().to_bytes();
        let call = RuntimeCall::Checkpoints(pallet_checkpoints::Call::observe_solana {
            observation: o,
            member: 0,
            signature: sig.try_into().unwrap(),
        });
        let xt = UncheckedExtrinsic::new_transaction(call, tx_extension(0));
        let parent = System::parent_hash();
        assert!(Executive::validate_transaction(TransactionSource::External, xt.clone(), parent).is_ok());
        assert_ok!(Executive::apply_extrinsic(xt).unwrap());
        let cp = pallet_checkpoints::SolCheckpoints::<Runtime>::get(474_000_151).unwrap();
        assert_eq!(cp.verification, sol::Verification::Attested { set_id: 0, signers: 1 });
    });
}

fn eth_fixture(name: &str) -> serde_json::Value {
    let path = format!("{}/../pallets/checkpoints/fixtures/eth/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn ml_dsa_signed_ethereum_updates_from_mainnet_are_free_and_recorded() {
    use frame_support::dispatch::{DispatchClass, GetDispatchInfo};
    use pallet_checkpoints::eth;
    let mut updates: Vec<eth::Update> = eth_fixture("updates.json")
        .as_array()
        .unwrap()
        .iter()
        .map(|u| eth::json::update(u).unwrap())
        .collect();
    updates.push(eth::json::update(&eth_fixture("finality_update.json")).unwrap());
    dev_ext().execute_with(|| {
        // After the fixtures' slots (the "not from the future" rule).
        pallet_timestamp::Now::<Runtime>::put(1_800_000_000_000u64);
        let bob = dev::account("Bob");
        let before = Balances::free_balance(&bob);
        let limits = <Runtime as frame_system::Config>::BlockWeights::get();
        let max_extrinsic = limits.get(DispatchClass::Normal).max_extrinsic.unwrap();
        for (nonce, u) in updates.into_iter().enumerate() {
            let call = RuntimeCall::Checkpoints(pallet_checkpoints::Call::submit_eth_update { update: Box::new(u) });
            assert!(call.get_dispatch_info().call_weight.all_lte(max_extrinsic));
            let xt = signed("Bob", call, nonce as u32);
            println!("eth update extrinsic: {} bytes", xt.encode().len());
            let xt = UncheckedExtrinsic::decode(&mut &xt.encode()[..]).unwrap();
            assert_ok!(Executive::apply_extrinsic(xt).unwrap());
        }
        let s = Checkpoints::eth_sync_state().unwrap();
        assert_eq!((s.finalized_slot, s.period), (15_868_608, 1937));
        let cp = pallet_checkpoints::EthCheckpoints::<Runtime>::get(15_868_608).unwrap();
        assert_eq!(cp.finalized.block_number, 26_628_183);
        assert_eq!(cp.mmr_size, 3);
        // Useful relaying is free.
        assert_eq!(Balances::free_balance(&bob), before);
    });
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

// ---------------------------------------------------------------------------
// M3 step 2: dual-signature attestations
// ---------------------------------------------------------------------------

use qv_pq_substrate::consensus::attestation as att;

#[test]
fn dev_attestation_keys_match_their_derivation() {
    for (name, hex) in qv_runtime::dev_attestation_keys::DEV_ATTESTATION_KEYS {
        let kp = att::keypair_from_suri(&format!("//{name}")).unwrap();
        assert_eq!(qv_runtime::dev_attestation_keys::decode(hex), kp.public().to_bytes(), "{name}");
    }
}

#[test]
fn presets_make_the_validators_the_attestation_set() {
    for (preset, members) in [("development", 1usize), ("local_testnet", 2), ("local_testnet_4", 4)] {
        let patch: serde_json::Value = serde_json::from_slice(
            &genesis_config_presets::get_preset(&preset.into()).unwrap(),
        )
        .unwrap();
        assert_eq!(patch["checkpoints"]["attestationMembers"].as_array().unwrap().len(), members, "{preset}");
        assert_eq!(patch["checkpoints"]["attestationInterval"], 1);
    }
}

fn attest_xt(statement: pallet_checkpoints::attestation::CheckpointStatement, signer: &str, member: u16) -> UncheckedExtrinsic {
    let sig = att::keypair_from_suri(signer).unwrap().sign(&statement.encode(), att::CONTEXT).unwrap();
    let call = RuntimeCall::Checkpoints(pallet_checkpoints::Call::attest {
        statement,
        member,
        signature: sig.to_bytes().try_into().unwrap(),
    });
    // A general (unsigned) transaction: `AuthorizeCall` runs the pallet's `authorize_attest`.
    UncheckedExtrinsic::new_transaction(call, tx_extension(0))
}

#[test]
fn validator_attestation_is_a_feeless_general_transaction() {
    dev_ext().execute_with(|| {
        assert_ok!(Executive::apply_extrinsic(signed("Alice", submit_call(fixtures(977_761, 977_770)), 0)).unwrap());
        let st = Checkpoints::pending_attestation(0).expect("977764 is due (interval 1)");
        assert_eq!(st.source_height, 977_764);
        let alice = dev::account("Alice");
        let before = Balances::free_balance(&alice);

        // Wrong signer for member 0: rejected before dispatch (never enters a block).
        assert!(Executive::apply_extrinsic(attest_xt(st.clone(), "//Bob", 0)).is_err());

        let xt = attest_xt(st.clone(), "//Alice", 0);
        // The pool's view (TaggedTransactionQueue): valid, tagged per (source, height, member).
        let parent = frame_system::Pallet::<Runtime>::parent_hash();
        let v = Executive::validate_transaction(TransactionSource::Local, xt.clone(), parent)
            .expect("valid for the pool");
        assert_eq!(v.provides.len(), 1);
        assert!(v.requires.is_empty());
        assert!(Executive::validate_transaction(TransactionSource::External, attest_xt(st.clone(), "//Bob", 0), parent)
            .is_err());
        let xt = UncheckedExtrinsic::decode(&mut &xt.encode()[..]).unwrap();
        assert_ok!(Executive::apply_extrinsic(xt).unwrap());
        // Set of one: 1 > 2/3 * 1, attested.
        assert!(pallet_checkpoints::AttestedAt::<Runtime>::get(1, 977_764).is_some());
        assert_eq!(Checkpoints::pending_attestation(0), None);
        // Nobody paid anything.
        assert_eq!(Balances::free_balance(&alice), before);
        // Replays are stale.
        assert!(Executive::apply_extrinsic(attest_xt(st, "//Alice", 0)).is_err());
    });
}
