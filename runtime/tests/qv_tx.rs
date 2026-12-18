//! `qv-tx` (the wallets' runtime-free transaction encoder, W1 §5.2) against the
//! runtime's own types: same signing payload, same extrinsic bytes, for every
//! call it knows and both era kinds; and its extrinsics are applied by
//! `Executive`. A runtime change that moves a pallet, a call, an extension or the
//! transaction version breaks these tests instead of the wallets.

use codec::{Decode, Encode};
use frame_support::assert_ok;
use pallet_key_binding::binding::{self, Address, Binding};
use qv_pq_substrate::{dev, QvSignature};
use qv_runtime::{
	genesis_config_presets, Balances, BuildStorage, Executive, KeyBinding, Runtime, RuntimeCall, RuntimeGenesisConfig,
	SignedPayload, System, TxExtension, UncheckedExtrinsic,
};
use qv_tx::{Call, Era, TxParams};
use qv_wallet_core::{BtcKind, Chain, PqWallet, SourceWallet};
use sp_core::H256;
use sp_genesis_builder::DEV_RUNTIME_PRESET;
use sp_runtime::{generic, traits::Header as _, MultiAddress};

const ABANDON: &str =
	"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn runtime_extension(era: generic::Era, nonce: u32, tip: u128) -> TxExtension {
	(
		frame_system::AuthorizeCall::<Runtime>::new(),
		frame_system::CheckNonZeroSender::<Runtime>::new(),
		frame_system::CheckSpecVersion::<Runtime>::new(),
		frame_system::CheckTxVersion::<Runtime>::new(),
		frame_system::CheckGenesis::<Runtime>::new(),
		frame_system::CheckEra::<Runtime>::from(era),
		frame_system::CheckNonce::<Runtime>::from(nonce),
		frame_system::CheckWeight::<Runtime>::new(),
		pallet_transaction_payment::ChargeTransactionPayment::<Runtime>::from(tip),
		frame_metadata_hash_extension::CheckMetadataHash::<Runtime>::new(false),
		frame_system::WeightReclaim::<Runtime>::new(),
	)
}

fn to_runtime(c: &Call) -> RuntimeCall {
	match c.clone() {
		Call::TransferKeepAlive { dest, value } =>
			RuntimeCall::Balances(pallet_balances::Call::transfer_keep_alive { dest: MultiAddress::Id(dest.into()), value }),
		Call::Bind { binding, classical_signature, pq_signature } =>
			RuntimeCall::KeyBinding(pallet_key_binding::Call::bind { binding, classical_signature, pq_signature }),
		Call::Rotate { address, index, new_key, signature } =>
			RuntimeCall::KeyBinding(pallet_key_binding::Call::rotate { address, index, new_key, signature }),
		Call::Revoke { address, index, signature } =>
			RuntimeCall::KeyBinding(pallet_key_binding::Call::revoke { address, index, signature }),
	}
}

fn to_runtime_era(e: Era) -> generic::Era {
	match e {
		Era::Immortal => generic::Era::Immortal,
		Era::Mortal(period, phase) => generic::Era::Mortal(period, phase),
	}
}

/// The runtime's extrinsic for `call` under `p`, signed by `signer`.
fn runtime_extrinsic(signer: &str, call: &Call, p: &TxParams) -> (Vec<u8>, Vec<u8>) {
	let call = to_runtime(call);
	let ext = runtime_extension(to_runtime_era(p.era), p.nonce, p.tip);
	let payload = SignedPayload::from_raw(
		call.clone(),
		ext.clone(),
		((), (), p.spec_version, p.transaction_version, p.genesis, p.era_block_hash, (), (), (), None, ()),
	);
	let signing = payload.using_encoded(|b| b.to_vec());
	let kp = dev::keypair(signer);
	let sig = QvSignature::sign_transaction(&kp, &signing).unwrap();
	(signing, UncheckedExtrinsic::new_signed(call, MultiAddress::Id(dev::account(signer)), sig, ext).encode())
}

fn calls() -> Vec<Call> {
	let w = SourceWallet::from_mnemonic(ABANDON, "").unwrap();
	let pq = PqWallet::from_mnemonic(ABANDON, "").unwrap();
	let mut out = vec![
		Call::TransferKeepAlive { dest: [7; 32], value: 0 },
		Call::TransferKeepAlive { dest: [7; 32], value: 1_234_567_890_123_456_789 },
	];
	for (c, k) in [(Chain::Bitcoin, BtcKind::P2wpkh), (Chain::Ethereum, BtcKind::P2wpkh), (Chain::Solana, BtcKind::P2wpkh)]
	{
		let acc = w.account(c, k, 0).unwrap();
		let b = Binding {
			version: binding::VERSION,
			qv_genesis: H256::repeat_byte(9),
			address: acc.address,
			pq_public_key: pq.public_bytes().try_into().unwrap(),
			nonce: 3,
			anchors: vec![(1, 980_260, H256::repeat_byte(1)), (3, 481_766_250, H256::repeat_byte(3))]
				.try_into()
				.unwrap(),
		};
		let sig = pq.sign(&b.pq_message()).unwrap();
		out.push(Call::Bind {
			classical_signature: acc.sign(&b.text()).unwrap(),
			pq_signature: sig.clone().try_into().unwrap(),
			binding: b,
		});
		out.push(Call::Rotate {
			address: acc.address,
			index: 1,
			new_key: pq.public_bytes().try_into().unwrap(),
			signature: sig.clone().try_into().unwrap(),
		});
		out.push(Call::Revoke { address: acc.address, index: 2, signature: sig.try_into().unwrap() });
	}
	out
}

#[test]
fn transaction_version_and_layout_match_the_runtime() {
	assert_eq!(qv_tx::TRANSACTION_VERSION, qv_runtime::VERSION.transaction_version);
	let base = TxParams {
		nonce: 0,
		tip: 0,
		era: Era::Immortal,
		era_block_hash: H256::repeat_byte(0xaa),
		genesis: H256::repeat_byte(0xaa),
		spec_version: qv_runtime::VERSION.spec_version,
		transaction_version: qv_runtime::VERSION.transaction_version,
	};
	let variants = [
		base.clone(),
		TxParams { nonce: 1_000_000, tip: 5, ..base.clone() },
		TxParams { era: Era::mortal(64, 1_234), era_block_hash: H256::repeat_byte(0xbb), nonce: 63, ..base.clone() },
		TxParams { era: Era::mortal(65_536, 9_999_999), era_block_hash: H256::repeat_byte(0xcc), ..base },
	];
	let kp = dev::keypair("Alice");
	for call in calls() {
		assert_eq!(call.encode(), to_runtime(&call).encode(), "call {call:?}");
		for p in &variants {
			let (signing, xt) = runtime_extrinsic("Alice", &call, p);
			assert_eq!(qv_tx::signing_payload(&call, p).unwrap(), signing, "payload {p:?}");
			assert_eq!(qv_tx::sign(&kp, &call, p).unwrap(), xt, "extrinsic {p:?}");
		}
	}
	for (period, current) in [(64u64, 1_234u64), (4, 0), (5, 77), (100, 99_999), (65_536, 9_999_999), (1 << 20, 3)] {
		let ours = Era::mortal(period, current);
		let theirs = generic::Era::mortal(period, current);
		assert_eq!(to_runtime_era(ours), theirs, "{period} {current}");
		assert_eq!(ours.encode(), theirs.encode());
		assert_eq!(ours.birth(current + 10), theirs.birth(current + 10));
	}
}

#[test]
fn decoder_reads_the_runtime_extrinsics() {
	use qv_tx::{decode_extrinsic, Decoded, Extrinsic};
	let base = TxParams {
		nonce: 0,
		tip: 0,
		era: Era::Immortal,
		era_block_hash: H256::repeat_byte(0xaa),
		genesis: H256::repeat_byte(0xaa),
		spec_version: qv_runtime::VERSION.spec_version,
		transaction_version: qv_runtime::VERSION.transaction_version,
	};
	let variants = [
		base.clone(),
		TxParams { nonce: 1_000_000, tip: 5, ..base.clone() },
		TxParams { era: Era::mortal(64, 1_234), era_block_hash: H256::repeat_byte(0xbb), nonce: 63, ..base.clone() },
		TxParams { era: Era::mortal(65_536, 9_999_999), era_block_hash: H256::repeat_byte(0xcc), ..base.clone() },
	];
	for call in calls() {
		for p in &variants {
			let (_, xt) = runtime_extrinsic("Bob", &call, p);
			let Extrinsic::Signed(s) = decode_extrinsic(&xt).expect("decodes") else { panic!("signed") };
			assert_eq!(s.call, Decoded::Known(call.clone()));
			assert_eq!((s.nonce, s.tip, s.era, s.metadata_hash_mode), (p.nonce, p.tip, p.era, 0));
			assert_eq!(s.signer, <[u8; 32]>::from(dev::account("Bob")));
			assert!(s.verify(p), "{p:?}");
			assert!(!s.verify(&TxParams { spec_version: p.spec_version + 1, ..p.clone() }));
		}
	}
	// Inherents and calls the wallets do not send: by index, bytes kept.
	let others = [
		RuntimeCall::Timestamp(pallet_timestamp::Call::set { now: 1_797_300_000_000 }),
		RuntimeCall::System(frame_system::Call::remark { remark: vec![1, 2, 3] }),
		RuntimeCall::Balances(pallet_balances::Call::transfer_allow_death {
			dest: MultiAddress::Id(dev::account("Bob")),
			value: 1,
		}),
		RuntimeCall::Balances(pallet_balances::Call::transfer_keep_alive {
			dest: MultiAddress::Index(()),
			value: 1,
		}),
	];
	for call in others {
		let bare = UncheckedExtrinsic::new_bare(call.clone()).encode();
		let enc = call.encode();
		let expect = Decoded::Other { pallet: enc[0], call: enc[1], bytes: enc.clone() };
		assert_eq!(decode_extrinsic(&bare).unwrap(), Extrinsic::Bare(expect.clone()), "{call:?}");
		let ext = runtime_extension(generic::Era::Immortal, 3, 0);
		let signed = UncheckedExtrinsic::new_signed(
			call,
			MultiAddress::Id(dev::account("Bob")),
			QvSignature::sign_transaction(&dev::keypair("Bob"), b"x").unwrap(),
			ext,
		)
		.encode();
		let Extrinsic::Signed(s) = decode_extrinsic(&signed).unwrap() else { panic!("signed") };
		assert_eq!(s.call, expect);
		assert!(!s.verify(&base));
	}
}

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

#[test]
fn executive_applies_qv_tx_extrinsics() {
	dev_ext().execute_with(|| {
		let genesis = System::block_hash(0);
		let p = |nonce| TxParams {
			nonce,
			tip: 0,
			era: Era::Immortal,
			era_block_hash: genesis,
			genesis,
			spec_version: qv_runtime::VERSION.spec_version,
			transaction_version: qv_runtime::VERSION.transaction_version,
		};
		let apply = |bytes: Vec<u8>| {
			let xt = UncheckedExtrinsic::decode(&mut &bytes[..]).expect("the runtime decodes it");
			Executive::apply_extrinsic(xt)
		};
		let kp = dev::keypair("Bob");
		let dest = dev::account("Charlie");
		let before = Balances::free_balance(&dest);
		let call = Call::TransferKeepAlive { dest: dest.clone().into(), value: 1_000 };
		assert_ok!(apply(qv_tx::sign(&kp, &call, &p(0)).unwrap()).unwrap());
		assert_eq!(Balances::free_balance(&dest), before + 1_000);

		// A binding, signed by the wallet core and sent through qv-tx.
		let acc = SourceWallet::from_mnemonic(ABANDON, "").unwrap().account(Chain::Solana, BtcKind::P2wpkh, 0).unwrap();
		let pq = PqWallet::from_mnemonic(ABANDON, "").unwrap();
		let (qv_genesis, nonce, anchors) = KeyBinding::binding_template(acc.address);
		let b = Binding {
			version: binding::VERSION,
			qv_genesis,
			address: acc.address,
			pq_public_key: pq.public_bytes().try_into().unwrap(),
			nonce,
			anchors: anchors.try_into().unwrap(),
		};
		let call = Call::Bind {
			classical_signature: acc.sign(&b.text()).unwrap(),
			pq_signature: pq.sign(&b.pq_message()).unwrap().try_into().unwrap(),
			binding: b,
		};
		assert_ok!(apply(qv_tx::sign(&kp, &call, &p(1)).unwrap()).unwrap());
		let records = KeyBinding::bindings(acc.address);
		assert_eq!(records.len(), 1);
		assert_eq!(records[0].pq_key_id, pq.key_id());

		// Replayed nonce: refused by the runtime.
		assert!(apply(qv_tx::sign(&kp, &call, &p(1)).unwrap()).is_err());
		let _: Address = acc.address;
	});
}

// ----- dry-run results (qv_tx::outcome) -----

use qv_tx::outcome::{self, DispatchError as QvDispatch, InvalidTransaction as QvInvalid, TransactionValidityError as QvValidity};
use sp_runtime::{
	transaction_validity::{InvalidTransaction, TransactionValidityError, UnknownTransaction},
	ApplyExtrinsicResult, ArithmeticError, DispatchError, ModuleError, TokenError, TransactionalError,
};

fn mirror(r: ApplyExtrinsicResult) -> outcome::ApplyExtrinsicResult {
	let bytes = r.encode();
	outcome::decode_apply_result(&bytes).unwrap_or_else(|e| panic!("{r:?}: {e}"))
}

#[test]
fn dry_run_results_decode_like_the_runtime() {
	use QvDispatch as Q;
	assert_eq!(mirror(Ok(Ok(()))), Ok(Ok(())));
	let cases: Vec<(DispatchError, Q)> = vec![
		(DispatchError::Other("x"), Q::Other),
		(DispatchError::CannotLookup, Q::CannotLookup),
		(DispatchError::BadOrigin, Q::BadOrigin),
		(
			DispatchError::Module(ModuleError { index: 8, error: [3, 0, 0, 0], message: Some("BadAnchor") }),
			Q::Module(outcome::ModuleError { index: 8, error: [3, 0, 0, 0] }),
		),
		(DispatchError::ConsumerRemaining, Q::ConsumerRemaining),
		(DispatchError::NoProviders, Q::NoProviders),
		(DispatchError::TooManyConsumers, Q::TooManyConsumers),
		(DispatchError::Token(TokenError::FundsUnavailable), Q::Token(0)),
		(DispatchError::Token(TokenError::NotExpendable), Q::Token(8)),
		(DispatchError::Token(TokenError::Blocked), Q::Token(9)),
		(DispatchError::Arithmetic(ArithmeticError::Overflow), Q::Arithmetic(1)),
		(DispatchError::Transactional(TransactionalError::NoLayer), Q::Transactional(1)),
		(DispatchError::Exhausted, Q::Exhausted),
		(DispatchError::Corruption, Q::Corruption),
		(DispatchError::Unavailable, Q::Unavailable),
		(DispatchError::RootNotAllowed, Q::RootNotAllowed),
	];
	for (e, q) in cases {
		assert_eq!(mirror(Ok(Err(e))), Ok(Err(q)), "{e:?}");
	}
	let invalid: Vec<(InvalidTransaction, QvInvalid)> = vec![
		(InvalidTransaction::Call, QvInvalid::Call),
		(InvalidTransaction::Payment, QvInvalid::Payment),
		(InvalidTransaction::Future, QvInvalid::Future),
		(InvalidTransaction::Stale, QvInvalid::Stale),
		(InvalidTransaction::BadProof, QvInvalid::BadProof),
		(InvalidTransaction::AncientBirthBlock, QvInvalid::AncientBirthBlock),
		(InvalidTransaction::ExhaustsResources, QvInvalid::ExhaustsResources),
		(InvalidTransaction::Custom(7), QvInvalid::Custom(7)),
		(InvalidTransaction::BadMandatory, QvInvalid::BadMandatory),
		(InvalidTransaction::MandatoryValidation, QvInvalid::MandatoryValidation),
		(InvalidTransaction::BadSigner, QvInvalid::BadSigner),
		(InvalidTransaction::IndeterminateImplicit, QvInvalid::IndeterminateImplicit),
		(InvalidTransaction::UnknownOrigin, QvInvalid::UnknownOrigin),
	];
	for (e, q) in invalid {
		assert_eq!(mirror(Err(TransactionValidityError::Invalid(e))), Err(QvValidity::Invalid(q)), "{e:?}");
	}
	assert_eq!(
		mirror(Err(TransactionValidityError::Unknown(UnknownTransaction::Custom(2)))),
		Err(QvValidity::Unknown(outcome::UnknownTransaction::Custom(2)))
	);
}

#[test]
fn pallet_error_names_match_the_runtime() {
	use pallet_key_binding::Error as K;
	let kb: Vec<K<Runtime>> = vec![
		K::BadBinding,
		K::BadNonce,
		K::CutoffPassed,
		K::BadAnchor,
		K::WrongSignatureScheme,
		K::BadClassicalSignature,
		K::WrongAddress,
		K::BadPqSignature,
		K::AlreadyBound,
		K::NotActive,
	];
	assert_eq!(kb.len(), outcome::KEY_BINDING_ERRORS.len());
	for e in kb {
		let name = format!("{e:?}");
		let d: DispatchError = e.into();
		let text = outcome::describe(&mirror(Ok(Err(d)))).unwrap_err();
		assert!(text.contains(&format!("KeyBinding.{name}:")), "{name}: {text}");
	}
	use pallet_balances::Error as B;
	let b: Vec<B<Runtime>> = vec![
		B::VestingBalance,
		B::LiquidityRestrictions,
		B::InsufficientBalance,
		B::ExistentialDeposit,
		B::Expendability,
		B::ExistingVestingSchedule,
		B::DeadAccount,
		B::TooManyReserves,
		B::TooManyHolds,
		B::TooManyFreezes,
		B::IssuanceDeactivated,
		B::DeltaZero,
	];
	assert_eq!(b.len(), outcome::BALANCES_ERRORS.len());
	for e in b {
		let name = format!("{e:?}");
		let d: DispatchError = e.into();
		let text = outcome::describe(&mirror(Ok(Err(d)))).unwrap_err();
		assert!(text.ends_with(&format!("Balances.{name}")), "{name}: {text}");
	}
}

#[test]
fn dry_runs_of_failing_extrinsics_are_explained() {
	dev_ext().execute_with(|| {
		let genesis = System::block_hash(0);
		let p = |nonce| TxParams {
			nonce,
			tip: 0,
			era: Era::Immortal,
			era_block_hash: genesis,
			genesis,
			spec_version: qv_runtime::VERSION.spec_version,
			transaction_version: qv_runtime::VERSION.transaction_version,
		};
		let apply = |bytes: Vec<u8>| Executive::apply_extrinsic(UncheckedExtrinsic::decode(&mut &bytes[..]).unwrap());
		let kp = dev::keypair("Bob");
		let too_much = Call::TransferKeepAlive { dest: dev::account("Charlie").into(), value: u128::MAX / 2 };
		let r = mirror(apply(qv_tx::sign(&kp, &too_much, &p(0)).unwrap()));
		let text = outcome::describe(&r).unwrap_err();
		println!("transfer beyond the balance: {text}");
		assert!(text.starts_with("would fail: "), "{text}");
		// Its nonce was used (fee paid): replaying it is refused before dispatch.
		let r = mirror(apply(qv_tx::sign(&kp, &too_much, &p(0)).unwrap()));
		assert_eq!(r, Err(QvValidity::Invalid(QvInvalid::Stale)));
		assert_eq!(outcome::describe(&r).unwrap_err(), "refused: the nonce was already used (a transaction got in first)");
		// A binding of the same key twice: KeyBinding.AlreadyBound.
		let acc = SourceWallet::from_mnemonic(ABANDON, "").unwrap().account(Chain::Ethereum, BtcKind::P2wpkh, 0).unwrap();
		let pq = PqWallet::from_mnemonic(ABANDON, "").unwrap();
		let mut nonce = 1;
		for expect_ok in [true, false] {
			let (qv_genesis, bnonce, anchors) = KeyBinding::binding_template(acc.address);
			let b = Binding {
				version: binding::VERSION,
				qv_genesis,
				address: acc.address,
				pq_public_key: pq.public_bytes().try_into().unwrap(),
				nonce: bnonce,
				anchors: anchors.try_into().unwrap(),
			};
			let call = Call::Bind {
				classical_signature: acc.sign(&b.text()).unwrap(),
				pq_signature: pq.sign(&b.pq_message()).unwrap().try_into().unwrap(),
				binding: b,
			};
			let r = mirror(apply(qv_tx::sign(&kp, &call, &p(nonce)).unwrap()));
			nonce += 1;
			if expect_ok {
				assert_eq!(r, Ok(Ok(())));
			} else {
				assert_eq!(
					outcome::describe(&r).unwrap_err(),
					"would fail: KeyBinding.AlreadyBound: this key is already actively bound to the address"
				);
			}
		}
	});
}
