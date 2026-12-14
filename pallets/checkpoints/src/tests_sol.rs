//! Solana phase 1: observations attested by the validator set.

use crate::{
	attestation::{self, SOURCE_SOLANA},
	mock::*,
	sol::{self, Grid, Observation, Verification},
	tests::last_events,
	Error, Event, SolCheckpoints, SolGrid, SolNextTarget, SolOpenTargets, SolVotes,
};
use codec::Encode;
use frame_support::{assert_noop, assert_ok, traits::Authorize, BoundedVec};
use qv_pq_substrate::{
	consensus::attestation::{keypair_from_suri, CONTEXT},
	qv_pq_crypto::dual::DualKeypair,
};
use sp_core::H256;
use sp_runtime::transaction_validity::TransactionSource;

const NAMES: [&str; 4] = ["//Alice", "//Bob", "//Charlie", "//Dave"];

fn keys() -> Vec<DualKeypair> {
	NAMES.iter().map(|n| keypair_from_suri(n).unwrap()).collect()
}

fn ext(keys: &[DualKeypair]) -> sp_io::TestExternalities {
	let members = keys.iter().map(|k| sp_core::Bytes(k.public().to_bytes())).collect();
	let mut e = new_test_ext_with(None, members, 1);
	e.execute_with(|| SolGrid::<Test>::put(Grid { anchor: 0, interval: 150 }));
	e
}

fn genesis() -> H256 {
	H256::from_slice(frame_system::Pallet::<Test>::block_hash(0u64).as_ref())
}

/// A plausible mainnet block observed at `target` (first block at `slot`).
fn obs(target: u64, slot: u64, tag: u8) -> Observation {
	Observation {
		version: sol::OBSERVATION_VERSION,
		qv_genesis: genesis(),
		set_id: 0,
		source: SOURCE_SOLANA,
		target_slot: target,
		slot,
		parent_slot: slot - 1,
		block_height: slot + 1_000,
		blockhash: H256::repeat_byte(tag),
		previous_blockhash: H256::repeat_byte(tag.wrapping_add(1)),
		block_time: 1_797_000_000 + slot as i64 / 3,
	}
}

type Sig = BoundedVec<u8, frame_support::traits::ConstU32<{ attestation::SIGNATURE_LEN as u32 }>>;

fn sign(k: &DualKeypair, o: &Observation) -> Sig {
	k.sign(&Checkpoints::sol_message(o), CONTEXT).unwrap().to_bytes().try_into().unwrap()
}

/// Through the pool check, then the dispatch.
fn observe(k: &DualKeypair, member: u16, o: &Observation) -> Result<(), sp_runtime::DispatchError> {
	let call = crate::Call::<Test>::observe_solana { observation: o.clone(), member, signature: sign(k, o) };
	call.authorize(TransactionSource::External)
		.unwrap()
		.map_err(|_| sp_runtime::DispatchError::Other("not authorized"))?;
	Checkpoints::observe_solana(frame_system::RawOrigin::Authorized.into(), o.clone(), member, sign(k, o))
}

#[test]
fn disabled_without_a_grid() {
	let k = keys();
	let mut e = new_test_ext_with(None, k.iter().map(|k| sp_core::Bytes(k.public().to_bytes())).collect(), 1);
	e.execute_with(|| {
		let o = obs(150, 151, 1);
		assert_noop!(
			Checkpoints::observe_solana(frame_system::RawOrigin::Authorized.into(), o.clone(), 0, sign(&k[0], &o)),
			Error::<Test>::SolNotEnabled
		);
		assert!(Checkpoints::sol_state().is_none());
	});
}

#[test]
fn two_thirds_of_the_set_record_a_checkpoint() {
	let k = keys();
	ext(&k).execute_with(|| {
		let o = obs(150, 152, 7);
		assert_ok!(observe(&k[0], 0, &o));
		assert_ok!(observe(&k[1], 1, &o));
		assert!(SolCheckpoints::<Test>::get(152).is_none(), "2 of 4 is not enough");
		assert_ok!(observe(&k[2], 2, &o));

		let cp = SolCheckpoints::<Test>::get(152).expect("3 of 4 record it");
		assert_eq!((cp.target_slot, cp.blockhash, cp.block_height), (150, o.blockhash, o.block_height));
		assert_eq!(cp.verification, Verification::Attested { set_id: 0, signers: 3 });
		let mut b = crate::mmr::MmrBuilder::new(crate::mmr::SOL);
		b.push(crate::mmr::sol_leaf(&cp));
		assert_eq!((cp.mmr_root, cp.mmr_size), (b.root(), 1));
		assert_eq!(Checkpoints::sol_mmr_root(), (cp.mmr_root, 1));
		assert_eq!(SolNextTarget::<Test>::get(), 300);
		assert!(SolOpenTargets::<Test>::get().is_empty() && SolVotes::<Test>::iter().next().is_none());
		assert!(last_events().iter().any(|e| matches!(e, Event::SolanaCheckpointRecorded { .. })));
		// Dave is late: the target is closed.
		assert_noop!(observe(&k[3], 3, &o), sp_runtime::DispatchError::Other("not authorized"));
		let state = Checkpoints::sol_state().unwrap();
		assert_eq!((state.next_target, state.latest.unwrap().slot), (300, 152));
	});
}

#[test]
fn conflicting_observations_raise_an_alarm_and_only_agreement_counts() {
	let k = keys();
	ext(&k).execute_with(|| {
		let (a, b) = (obs(300, 300, 1), obs(300, 300, 2));
		assert_ok!(observe(&k[0], 0, &a));
		assert_ok!(observe(&k[1], 1, &b));
		assert!(last_events().iter().any(|e| matches!(e, Event::SolanaConflict { target: 300 })));
		// Bob cannot switch to the other observation.
		assert_noop!(
			Checkpoints::observe_solana(frame_system::RawOrigin::Authorized.into(), a.clone(), 1, sign(&k[1], &a)),
			Error::<Test>::SolAlreadyObserved
		);
		let open = Checkpoints::sol_state().unwrap().open;
		assert_eq!(open.len(), 1);
		assert_eq!(open[0].1.len(), 2, "two competing observations for target 300");
		assert_ok!(observe(&k[2], 2, &a));
		assert!(SolCheckpoints::<Test>::get(300).is_none());
		assert_ok!(observe(&k[3], 3, &a));
		assert_eq!(SolCheckpoints::<Test>::get(300).unwrap().blockhash, a.blockhash);
	});
}

#[test]
fn invalid_observations_never_reach_the_pool() {
	let k = keys();
	ext(&k).execute_with(|| {
		let check = |o: &Observation, member: u16, sig: Sig| {
			Checkpoints::check_observation(o, member, &sig).map_err(sp_runtime::DispatchError::from)
		};
		let good = obs(450, 451, 3);
		assert_ok!(check(&good, 0, sign(&k[0], &good)));
		// Off the grid.
		let o = obs(451, 451, 3);
		assert_eq!(check(&o, 0, sign(&k[0], &o)), Err(Error::<Test>::SolNotATarget.into()));
		// Block before the target, or parent not before the block.
		let mut o = obs(450, 451, 3);
		o.slot = 449;
		assert_eq!(check(&o, 0, sign(&k[0], &o)), Err(Error::<Test>::SolBadObservation.into()));
		// Another chain, another set, another source.
		for f in [
			|o: &mut Observation| o.qv_genesis = H256::repeat_byte(9),
			|o: &mut Observation| o.set_id = 1,
			|o: &mut Observation| o.source = 2,
		] {
			let mut o = good.clone();
			f(&mut o);
			assert_eq!(check(&o, 0, sign(&k[0], &o)), Err(Error::<Test>::SolBadObservation.into()));
		}
		// Signed by someone else, or the signature of the attestation statement format.
		assert_eq!(check(&good, 0, sign(&k[1], &good)), Err(Error::<Test>::SolBadSignature.into()));
		let raw = k[0].sign(&good.encode(), CONTEXT).unwrap().to_bytes().try_into().unwrap();
		assert_eq!(check(&good, 0, raw), Err(Error::<Test>::SolBadSignature.into()), "domain-separated message");
		assert_eq!(check(&good, 9, sign(&k[0], &good)), Err(Error::<Test>::UnknownMember.into()));
		// Halted.
		assert_ok!(Checkpoints::set_solana_halted(RuntimeOrigin::root(), true));
		assert_eq!(check(&good, 0, sign(&k[0], &good)), Err(Error::<Test>::SolHalted.into()));
	});
}

#[test]
fn a_later_agreement_skips_unfinished_targets() {
	let k = keys();
	ext(&k).execute_with(|| {
		let first = obs(150, 150, 1);
		for m in 0..3 {
			assert_ok!(observe(&k[m], m as u16, &first));
		}
		// Target 300: only one validator saw it in time.
		assert_ok!(observe(&k[0], 0, &obs(300, 301, 2)));
		// Target 450 reaches 2/3: 300 is skipped and forgotten.
		let later = obs(450, 450, 3);
		for m in 1..4 {
			assert_ok!(observe(&k[m], m as u16, &later));
		}
		assert!(last_events()
			.iter()
			.any(|e| matches!(e, Event::SolanaTargetsSkipped { count: 1, up_to: 450 })));
		assert!(SolOpenTargets::<Test>::get().is_empty());
		assert!(SolVotes::<Test>::iter_prefix(300).next().is_none());
		assert_eq!(Checkpoints::sol_mmr_root().1, 2);
		// Slots only move forward.
		let mut back = obs(600, 600, 4);
		back.slot = 449;
		assert_noop!(observe(&k[0], 0, &back), sp_runtime::DispatchError::Other("not authorized"));
	});
}

#[test]
fn root_moves_the_grid() {
	let k = keys();
	ext(&k).execute_with(|| {
		assert!(Checkpoints::set_solana_interval(RuntimeOrigin::signed(1), 9_000).is_err());
		for m in 0..3 {
			assert_ok!(observe(&k[m], m as u16, &obs(150, 150, 1)));
		}
		assert_ok!(Checkpoints::set_solana_interval(RuntimeOrigin::root(), 9_000));
		assert_eq!(SolGrid::<Test>::get().unwrap(), Grid { anchor: 300, interval: 9_000 });
		assert_eq!(
			Checkpoints::check_observation(&obs(450, 450, 2), 0, &sign(&k[0], &obs(450, 450, 2)))
				.map_err(sp_runtime::DispatchError::from),
			Err(Error::<Test>::SolNotATarget.into())
		);
		let o = obs(9_300, 9_300, 2);
		assert_ok!(Checkpoints::check_observation(&o, 0, &sign(&k[0], &o)));
	});
}

#[test]
fn solana_checkpoints_are_attested_like_the_others() {
	let k = keys();
	ext(&k).execute_with(|| {
		for m in 0..3 {
			assert_ok!(observe(&k[m], m as u16, &obs(150, 151, 5)));
		}
		let pending = Checkpoints::pending_attestations(3);
		assert_eq!(pending.len(), 1);
		let st = pending[0].clone();
		assert_eq!((st.source, st.source_height, st.source_block_hash), (SOURCE_SOLANA, 151, H256::repeat_byte(5)));
		assert_eq!(st.accumulator_root, Checkpoints::sol_mmr_root().0);
		for m in 0..3u16 {
			let sig: Sig = k[m as usize].sign(&st.encode(), CONTEXT).unwrap().to_bytes().try_into().unwrap();
			assert_ok!(Checkpoints::attest(frame_system::RawOrigin::Authorized.into(), st.clone(), m, sig));
		}
		assert!(crate::AttestedAt::<Test>::get(SOURCE_SOLANA, 151).is_some());
		assert_eq!(Checkpoints::recent_due(SOURCE_SOLANA, 3), vec![151]);
	});
}

/// `scripts/testnet.sh status` decodes `CheckpointsApi_sol_state` by offsets.
#[test]
fn sol_state_layout_used_by_the_status_script() {
	let k = keys();
	ext(&k).execute_with(|| {
		for m in 0..3 {
			assert_ok!(observe(&k[m], m as u16, &obs(150, 152, 1)));
		}
		let b = Some(Checkpoints::sol_state().unwrap()).encode();
		let le = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap());
		assert_eq!((b[0], le(1), le(9), le(17), b[25], le(26), le(34)), (1, 0, 150, 300, 1, 150, 152));
	});
}

#[test]
fn monitoring_snapshot_reports_solana() {
	let k = keys();
	ext(&k).execute_with(|| {
		set_now(1_797_000_100);
		for m in 0..3 {
			assert_ok!(observe(&k[m], m as u16, &obs(150, 152, 1)));
		}
		// Two validators disagree on the next target.
		assert_ok!(observe(&k[0], 0, &obs(300, 300, 2)));
		assert_ok!(observe(&k[1], 1, &obs(300, 300, 3)));
		let m = Checkpoints::monitoring();
		assert_eq!((m.members, m.threshold), (4, 3));
		assert_eq!(m.sol.height, Some(152));
		assert_eq!(m.sol.total, 1);
		assert_eq!(m.sol.due, vec![(152, 0)]);
		assert_eq!((m.sol_open_targets, m.sol_conflicting_targets, m.sol_next_target), (1, 1, 300));
		assert_eq!(m.btc.height, None);
		let f = crate::monitor::evaluate(&m, &Default::default());
		assert!(f.iter().any(|x| x.check == "conflicts" && x.level == crate::monitor::Level::Warning));
	});
}
