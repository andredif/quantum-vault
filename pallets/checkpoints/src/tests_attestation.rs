//! Attestation tests (M3 step 2): dual-signed statements, threshold, unsigned
//! validation, set changes, and the offline `.qvatt` file.

use crate::{
	attestation::{self, AttestationFile, CheckpointStatement},
	mock::*,
	tests::{extend, last_events, raws, regtest_start, submit, REGTEST_BITS},
	AttestationSetInfo, Attestations, AttestedAt, Call, Error, Event, SettledTip,
};
use codec::Encode;
use frame_support::{assert_noop, assert_ok, pallet_prelude::*, BoundedVec};
use qv_pq_substrate::consensus::attestation::{keypair_from_suri, CONTEXT};
use frame_support::traits::Authorize;
const BTC: u8 = crate::attestation::SOURCE_BITCOIN;

const NAMES: [&str; 4] = ["//Alice", "//Bob", "//Charlie", "//Dave"];

fn member_keys() -> Vec<sp_core::Bytes> {
	NAMES.iter().map(|n| sp_core::Bytes(keypair_from_suri(n).unwrap().public().to_bytes())).collect()
}

fn sign(member: usize, statement: &CheckpointStatement) -> BoundedVec<u8, ConstU32<12485>> {
	let sig = keypair_from_suri(NAMES[member]).unwrap().sign(&statement.encode(), CONTEXT).unwrap();
	sig.to_bytes().try_into().unwrap()
}

/// Regtest chain with 4 attesters, interval 1; 20 blocks relayed (settled up to 24).
fn ext() -> sp_io::TestExternalities {
	set_net(Net::Regtest);
	let (start, hs) = regtest_start();
	let mut ext = new_test_ext_with(Some(start), member_keys(), 1);
	ext.execute_with(|| {
		assert_ok!(submit(raws(&extend(hs.last().unwrap(), 20, REGTEST_BITS, 600, 90))));
		assert_eq!(SettledTip::<Test>::get().unwrap().height, 24);
	});
	ext
}

fn validate(call: &Call<Test>) -> Result<ValidTransaction, TransactionValidityError> {
	call.authorize(TransactionSource::External).expect("attest is authorizable").map(|(v, _)| v)
}

fn authorized() -> RuntimeOrigin {
	frame_system::RawOrigin::Authorized.into()
}

fn attest_call(statement: CheckpointStatement, member: u16, signature: BoundedVec<u8, ConstU32<12485>>) -> Call<Test> {
	Call::attest { statement, member, signature }
}

#[test]
fn statement_is_derived_from_the_checkpoint() {
	ext().execute_with(|| {
		assert_eq!(AttestationSetInfo::<Test>::get(), (0, 4));
		let st = Checkpoints::attestation_statement(24).unwrap();
		let cp = crate::Checkpoints::<Test>::get(24).unwrap();
		assert_eq!(st.source, attestation::SOURCE_BITCOIN);
		assert_eq!(st.source_height, 24);
		assert_eq!((st.source_block_hash, st.accumulator_root, st.accumulator_size), (cp.block_hash, cp.mmr_root, cp.mmr_size));
		assert_eq!(st.qv_block_number, cp.observed_at_block);
		assert_eq!(st.set_id, 0);
		assert_eq!(Checkpoints::pending_attestation(0), Some(st.clone()));
		assert_eq!(Checkpoints::pending_attestation(9), None); // not a member
	});
}

#[test]
fn three_of_four_dual_signatures_attest_a_checkpoint() {
	ext().execute_with(|| {
		let st = Checkpoints::attestation_statement(24).unwrap();
		for m in 0..3u16 {
			let call = attest_call(st.clone(), m, sign(m as usize, &st));
			assert!(validate(&call).is_ok());
			assert_ok!(Checkpoints::attest(authorized(), st.clone(), m, sign(m as usize, &st)));
			assert_eq!(AttestedAt::<Test>::get(BTC, 24).is_some(), m == 2, "threshold is 3 of 4");
		}
		assert!(last_events().iter().any(|e| matches!(e, Event::CheckpointAttested { source: BTC, height: 24, signers: 3 })));
		assert_eq!(Attestations::<Test>::get(BTC, 24).len(), 3);
		assert_eq!(Checkpoints::pending_attestation(0), None);
		assert_eq!(Checkpoints::pending_attestation(3), Some(st));
		// Only the authorized origin.
		let st = Checkpoints::attestation_statement(24).unwrap();
		assert!(Checkpoints::attest(RuntimeOrigin::signed(1), st.clone(), 3, sign(3, &st)).is_err());
	});
}

#[test]
fn invalid_attestations_never_enter_the_pool() {
	ext().execute_with(|| {
		let st = Checkpoints::attestation_statement(24).unwrap();
		let good = sign(0, &st);
		// Signed by Bob but claimed as Alice's.
		assert_eq!(validate(&attest_call(st.clone(), 0, sign(1, &st))), Err(InvalidTransaction::BadProof.into()));
		// SLH-DSA half tampered (ML-DSA half intact).
		let mut bad = good.clone().into_inner();
		bad[12_000] ^= 1;
		assert_eq!(
			validate(&attest_call(st.clone(), 0, bad.try_into().unwrap())),
			Err(InvalidTransaction::BadProof.into())
		);
		// A statement for another chain / set / content.
		let mut other = st.clone();
		other.qv_genesis = sp_core::H256::repeat_byte(1);
		assert_eq!(
			validate(&attest_call(other.clone(), 0, sign(0, &other))),
			Err(InvalidTransaction::Custom(1).into())
		);
		// Unknown member.
		assert_eq!(validate(&attest_call(st.clone(), 7, good.clone())), Err(InvalidTransaction::Custom(2).into()));
		// Duplicate.
		assert_ok!(Checkpoints::attest(authorized(), st.clone(), 0, good.clone()));
		assert_eq!(validate(&attest_call(st.clone(), 0, good.clone())), Err(InvalidTransaction::Stale.into()));
		// Not settled yet / too old.
		let mut future = st.clone();
		future.source_height = 25;
		assert_eq!(validate(&attest_call(future, 1, good.clone())), Err(InvalidTransaction::Stale.into()));
		let old = Checkpoints::attestation_statement(15).unwrap();
		assert_eq!(validate(&attest_call(old.clone(), 1, sign(1, &old))), Err(InvalidTransaction::Stale.into()));
		let recent = Checkpoints::attestation_statement(20).unwrap();
		assert!(validate(&attest_call(recent.clone(), 1, sign(1, &recent))).is_ok());
	});
}

#[test]
fn interval_and_set_changes_are_root_only() {
	ext().execute_with(|| {
		assert!(Checkpoints::set_attestation_interval(RuntimeOrigin::signed(1), BTC, 6).is_err());
		assert_noop!(Checkpoints::set_attestation_interval(RuntimeOrigin::root(), BTC, 0), Error::<Test>::BadInterval);
		assert_ok!(Checkpoints::set_attestation_interval(RuntimeOrigin::root(), BTC, 6));
		// Settled 24 is on the interval; 23 is not.
		assert_eq!(Checkpoints::latest_due_height(), Some(24));
		let st23 = Checkpoints::attestation_statement(23).unwrap();
		assert_eq!(validate(&attest_call(st23.clone(), 0, sign(0, &st23))), Err(InvalidTransaction::Stale.into()));

		// New set (Alice and Bob only): set id 1; set-0 statements no longer match.
		let old = Checkpoints::attestation_statement(24).unwrap();
		let keys: Vec<attestation::DualPublicKey> =
			member_keys()[..2].iter().map(|k| k.0.as_slice().try_into().unwrap()).collect();
		assert!(Checkpoints::set_attestation_set(RuntimeOrigin::signed(1), keys.clone().try_into().unwrap()).is_err());
		assert_ok!(Checkpoints::set_attestation_set(RuntimeOrigin::root(), keys.try_into().unwrap()));
		assert_eq!(AttestationSetInfo::<Test>::get(), (1, 2));
		assert_eq!(validate(&attest_call(old.clone(), 0, sign(0, &old))), Err(InvalidTransaction::Custom(1).into()));
		assert_eq!(Checkpoints::attestation_set().1.len(), 2);
		let new = Checkpoints::attestation_statement(24).unwrap();
		assert_eq!(new.set_id, 1);
		// Threshold of 2 members: both (2/3 of 2 rounds down to 1, +1).
		assert_ok!(Checkpoints::attest(authorized(), new.clone(), 0, sign(0, &new)));
		assert!(AttestedAt::<Test>::get(BTC, 24).is_none());
		assert_ok!(Checkpoints::attest(authorized(), new.clone(), 1, sign(1, &new)));
		assert!(AttestedAt::<Test>::get(BTC, 24).is_some());
	});
}

#[test]
fn qvatt_file_verifies_offline() {
	ext().execute_with(|| {
		let st = Checkpoints::attestation_statement(24).unwrap();
		let (set_id, members) = Checkpoints::attestation_set();
		let mut file = AttestationFile {
			magic: attestation::FILE_MAGIC,
			version: attestation::FILE_VERSION,
			statement: st.clone(),
			set_id,
			members,
			provenance: attestation::Provenance::Genesis,
			signatures: (0..3u16).map(|m| (m, sign(m as usize, &st).into_inner())).collect(),
		};
		// Round trip through bytes, as on disk.
		let bytes = file.encode();
		let decoded = <AttestationFile as codec::Decode>::decode(&mut &bytes[..]).unwrap();
		let ok = decoded.verify().unwrap();
		assert_eq!(ok.valid_signers, vec![0, 1, 2]);
		assert_eq!(ok.threshold, 3);
		assert_eq!(ok.set_hash, attestation::set_hash(0, &Checkpoints::attestation_set().1));
		println!(".qvatt with 4 members and 3 signatures: {} bytes", bytes.len());

		// Two signatures are not enough.
		let mut two = file.clone();
		two.signatures.pop();
		assert!(two.verify().unwrap_err().contains("2/3"));
		// The same member twice does not count twice.
		let mut dup = two.clone();
		dup.signatures.push(dup.signatures[0].clone());
		assert!(dup.verify().is_err());
		// Any change to the statement breaks every signature.
		file.statement.qv_timestamp_ms += 1;
		assert!(file.verify().is_err());
	});
}
