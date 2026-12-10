//! End-to-end runtime test: a balance transfer signed with ML-DSA-65 goes
//! through the real `Executive`, transaction extensions, fee payment and
//! signature check (`QvSignature::verify` → `qv_crypto` host function).
//!
//! Runs natively (`std`), so it needs no Wasm toolchain:
//!
//!     SKIP_WASM_BUILD=1 cargo test -p qv-runtime --test pq_transfer

use codec::{Decode, Encode};
use frame_support::assert_ok;
use qv_pq_substrate::{QvSignature, dev};
use qv_runtime::{
    Balances, BalancesCall, BuildStorage, Executive, Runtime, RuntimeCall, RuntimeGenesisConfig,
    SignedPayload, System, TxExtension, UNIT, UncheckedExtrinsic, genesis_config_presets,
};
use sp_genesis_builder::DEV_RUNTIME_PRESET;
use sp_runtime::{
    MultiAddress,
    generic::Era,
    traits::Header as _,
    transaction_validity::{InvalidTransaction, TransactionValidityError},
};

/// Genesis storage of the real `dev` preset (default config + preset patch).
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

/// Build an extrinsic signed by dev account `signer`, claiming to come from `from`.
fn signed_transfer(signer: &str, from: &str, to: &str, value: u128, nonce: u32) -> UncheckedExtrinsic {
    signed_transfer_with(signer, from, to, value, nonce, |_| {})
}

/// Like [`signed_transfer`], letting the test alter the signature before it is attached.
fn signed_transfer_with(
    signer: &str,
    from: &str,
    to: &str,
    value: u128,
    nonce: u32,
    tamper: impl FnOnce(&mut QvSignature),
) -> UncheckedExtrinsic {
    let call = RuntimeCall::Balances(BalancesCall::transfer_allow_death {
        dest: MultiAddress::Id(dev::account(to)),
        value,
    });
    let ext = tx_extension(nonce);
    let payload = SignedPayload::new(call.clone(), ext.clone()).unwrap();
    let keypair = dev::keypair(signer);
    let mut signature = payload
        .using_encoded(|bytes| QvSignature::sign_transaction(&keypair, bytes))
        .unwrap();
    tamper(&mut signature);
    UncheckedExtrinsic::new_signed(call, MultiAddress::Id(dev::account(from)), signature, ext)
}

fn bad_proof() -> TransactionValidityError {
    TransactionValidityError::Invalid(InvalidTransaction::BadProof)
}

#[test]
fn dev_preset_endows_post_quantum_accounts() {
    dev_ext().execute_with(|| {
        for name in dev::NAMES {
            assert!(Balances::free_balance(dev::account(name)) > 0, "{name}");
        }
        assert_eq!(pallet_sudo::Key::<Runtime>::get(), Some(dev::account("Alice")));
    });
}

#[test]
fn ml_dsa_signed_transfer_is_applied() {
    dev_ext().execute_with(|| {
        let (alice, bob) = (dev::account("Alice"), dev::account("Bob"));
        let (alice_before, bob_before) = (Balances::free_balance(&alice), Balances::free_balance(&bob));

        let xt = signed_transfer("Alice", "Alice", "Bob", 10 * UNIT, 0);
        // The extrinsic survives an encode/decode round trip, as it would over the network.
        let xt = UncheckedExtrinsic::decode(&mut &xt.encode()[..]).unwrap();
        assert_ok!(Executive::apply_extrinsic(xt).unwrap());

        assert_eq!(Balances::free_balance(&bob), bob_before + 10 * UNIT);
        // Alice paid the amount plus a (non-zero) fee.
        assert!(Balances::free_balance(&alice) < alice_before - 10 * UNIT);
        assert_eq!(System::account_nonce(&alice), 1);
    });
}

#[test]
fn second_transfer_needs_the_next_nonce() {
    dev_ext().execute_with(|| {
        assert_ok!(Executive::apply_extrinsic(signed_transfer("Alice", "Alice", "Bob", UNIT, 0)).unwrap());
        // Replay of nonce 0 is refused...
        assert_eq!(
            Executive::apply_extrinsic(signed_transfer("Alice", "Alice", "Bob", UNIT, 0)),
            Err(TransactionValidityError::Invalid(InvalidTransaction::Stale))
        );
        // ...nonce 1 works.
        assert_ok!(Executive::apply_extrinsic(signed_transfer("Alice", "Alice", "Bob", UNIT, 1)).unwrap());
    });
}

#[test]
fn signature_from_another_key_is_rejected() {
    dev_ext().execute_with(|| {
        // Eve signs a transfer that claims to come from Alice.
        let xt = signed_transfer("Eve", "Alice", "Eve", 10 * UNIT, 0);
        assert_eq!(Executive::apply_extrinsic(xt), Err(bad_proof()));
    });
}

#[test]
fn tampered_extrinsics_are_rejected() {
    dev_ext().execute_with(|| {
        let bob = dev::account("Bob");

        // 1. Change the amount after signing.
        let mut xt = signed_transfer("Alice", "Alice", "Bob", UNIT, 0);
        xt.function = RuntimeCall::Balances(BalancesCall::transfer_allow_death {
            dest: MultiAddress::Id(bob.clone()),
            value: 1_000 * UNIT,
        });
        assert_eq!(Executive::apply_extrinsic(xt), Err(bad_proof()));

        // 2. Flip one bit in the ML-DSA signature, at the start, middle and end.
        for pos in [1, 1_600, 3_309] {
            let xt = signed_transfer_with("Alice", "Alice", "Bob", UNIT, 0, |sig| sig.signature[pos] ^= 1);
            assert_eq!(Executive::apply_extrinsic(xt), Err(bad_proof()), "flip at {pos}");
        }

        // 3. Change the algorithm id of the embedded signature (ML-DSA-65 -> ML-DSA-87).
        let xt = signed_transfer_with("Alice", "Alice", "Bob", UNIT, 0, |sig| sig.signature[0] = 0x02);
        assert_eq!(Executive::apply_extrinsic(xt), Err(bad_proof()));

        // Nothing was transferred.
        assert_eq!(System::account_nonce(dev::account("Alice")), 0);
    });
}

#[test]
fn extrinsic_size_is_reasonable() {
    dev_ext().execute_with(|| {
        let len = signed_transfer("Alice", "Alice", "Bob", UNIT, 0).encode().len();
        // ML-DSA-65: ~1.95 KB key + ~3.3 KB signature + call + extensions.
        assert!((5_200..5_600).contains(&len), "extrinsic is {len} bytes");
    });
}

// ---------------------------------------------------------------- fees and weights (M2 step 2)

mod fees_and_weights {
    use super::*;
    use frame_support::{
        dispatch::{DispatchClass, GetDispatchInfo},
        weights::{WeightToFee, constants::WEIGHT_REF_TIME_PER_MICROS},
    };
    use qv_runtime::{
        MILLI_UNIT, TransactionPayment,
        configs::{RuntimeBlockLength, RuntimeBlockWeights, TransactionByteFee},
        weights::ExtrinsicBaseWeight,
    };

    type LengthToFee = <Runtime as pallet_transaction_payment::Config>::LengthToFee;
    type WeightToFeeT = <Runtime as pallet_transaction_payment::Config>::WeightToFee;

    fn normal_max_len() -> u32 {
        *RuntimeBlockLength::get().max.get(DispatchClass::Normal)
    }

    fn normal_max_weight() -> frame_support::weights::Weight {
        RuntimeBlockWeights::get().get(DispatchClass::Normal).max_total.unwrap()
    }

    #[test]
    fn base_extrinsic_weight_covers_post_quantum_verification() {
        let weights = RuntimeBlockWeights::get();
        for class in DispatchClass::all() {
            assert_eq!(weights.get(*class).base_extrinsic, ExtrinsicBaseWeight::get());
        }
        // Measured ML-DSA-87 account verification alone is ~270 µs.
        assert!(ExtrinsicBaseWeight::get().ref_time() >= 300 * WEIGHT_REF_TIME_PER_MICROS);
    }

    #[test]
    fn filling_a_block_costs_the_same_by_length_or_by_weight() {
        let by_length = LengthToFee::weight_to_fee(&frame_support::weights::Weight::from_parts(
            normal_max_len() as u64,
            0,
        ));
        let by_weight = WeightToFeeT::weight_to_fee(&normal_max_weight());
        let diff = by_length.abs_diff(by_weight);
        assert!(diff * 100 < by_weight, "length {by_length} vs weight {by_weight}");
        assert!(TransactionByteFee::get() > 100_000, "byte fee {}", TransactionByteFee::get());
    }

    #[test]
    fn post_quantum_transfer_fee_is_reasonable() {
        dev_ext().execute_with(|| {
            let xt = signed_transfer("Alice", "Alice", "Bob", UNIT, 0);
            let len = xt.encode().len() as u32;
            let info = xt.get_dispatch_info();
            let details = TransactionPayment::compute_fee_details(len, &info, 0);
            let inclusion = details.inclusion_fee.clone().unwrap();
            let fee = details.final_fee();
            println!(
                "PQ transfer: {len} bytes, fee {fee} planck (base {} + length {} + weight {})",
                inclusion.base_fee, inclusion.len_fee, inclusion.adjusted_weight_fee
            );
            assert!((MILLI_UNIT..10 * MILLI_UNIT).contains(&fee), "fee {fee}");
            // Length is now the dominant, and therefore anti-spam, component.
            assert!(inclusion.len_fee > inclusion.base_fee + inclusion.adjusted_weight_fee);

            // The fee actually charged on-chain matches the computed one.
            let alice = dev::account("Alice");
            let before = Balances::free_balance(&alice);
            assert_ok!(Executive::apply_extrinsic(xt).unwrap());
            assert_eq!(before - Balances::free_balance(&alice), UNIT + fee);
        });
    }

    #[test]
    fn block_capacity_for_post_quantum_transfers() {
        dev_ext().execute_with(|| {
            let xt = signed_transfer("Alice", "Alice", "Bob", UNIT, 0);
            let len = xt.encode().len() as u64;
            let per_tx = xt.get_dispatch_info().total_weight() + ExtrinsicBaseWeight::get();
            let by_length = normal_max_len() as u64 / len;
            let by_weight = normal_max_weight().ref_time() / per_tx.ref_time();
            println!(
                "per block: {by_length} PQ transfers by length, {by_weight} by weight \
                 (~{} TPS at 6 s blocks)",
                by_length.min(by_weight) / 6
            );
            // Length is the binding limit, and a block still holds hundreds of transfers.
            assert!(by_length < by_weight);
            assert!(by_length >= 700, "{by_length}");
        });
    }
}
