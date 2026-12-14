//! Ethereum light client on real mainnet data (`fixtures/eth`, Fulu):
//! bootstrap at slot 15,859,712 (period 1936), the period-1936 update (teaches the
//! period-1937 committee), the period-1937 update (rotation) and a later
//! finality update.

use crate::{
	attestation::{self, SOURCE_ETHEREUM},
	eth::{self, Error as E},
	mock::*,
	tests::last_events,
	EthCheckpoints, EthFinalized, EthNextCommittee, Error, Event,
};
use codec::{Decode, Encode};
use frame_support::{assert_noop, assert_ok, dispatch::Pays};
use serde_json::Value;
use sp_core::H256;

fn fx(name: &str) -> Value {
	let s = match name {
		"genesis" => include_str!("../fixtures/eth/genesis.json"),
		"fork_schedule" => include_str!("../fixtures/eth/fork_schedule.json"),
		"bootstrap" => include_str!("../fixtures/eth/bootstrap.json"),
		"updates" => include_str!("../fixtures/eth/updates.json"),
		"finality_update" => include_str!("../fixtures/eth/finality_update.json"),
		_ => unreachable!(),
	};
	serde_json::from_str(s).unwrap()
}

fn network() -> eth::Network {
	eth::json::network(&fx("genesis"), &fx("fork_schedule")).unwrap()
}

fn root() -> H256 {
	let b: [u8; 32] =
		hex::decode(fx("bootstrap")["block_root"].as_str().unwrap().trim_start_matches("0x")).unwrap().try_into().unwrap();
	H256(b)
}

fn bootstrap() -> eth::Bootstrap {
	eth::json::bootstrap(&fx("bootstrap")).unwrap()
}

fn updates() -> Vec<eth::Update> {
	fx("updates").as_array().unwrap().iter().map(|u| eth::json::update(u).unwrap()).collect()
}

fn finality() -> eth::Update {
	eth::json::update(&fx("finality_update")).unwrap()
}

/// A time after every fixture slot.
const NOW: u64 = 1_800_000_000;

#[test]
fn network_of_mainnet() {
	let n = network();
	assert_eq!(n.genesis_time, 1_606_824_023);
	assert_eq!(n.fork_version(eth::epoch(15_859_712)), [6, 0, 0, 0], "Fulu");
	assert_eq!(n.supported_from_epoch, 364_032, "Electra");
	assert_eq!(n.unsupported_from_epoch, u64::MAX, "Gloas not scheduled in the fixture");
}

#[test]
fn bootstrap_verifies_against_the_trusted_root_only() {
	let store = eth::bootstrap(root(), &bootstrap()).unwrap();
	assert_eq!(store.finalized.slot, 15_859_712);
	assert_eq!(eth::period(store.finalized.slot), 1936);
	assert!(store.next.is_none());

	assert!(eth::bootstrap(H256::repeat_byte(1), &bootstrap()).is_err());
	let mut b = bootstrap();
	b.current_sync_committee.pubkeys.swap(0, 1);
	assert_eq!(eth::bootstrap(root(), &b).unwrap_err(), E::BadCommitteeBranch);
	let mut b = bootstrap();
	b.header.execution.state_root = H256::repeat_byte(9);
	assert_eq!(eth::bootstrap(root(), &b).unwrap_err(), E::BadExecutionBranch);
}

#[test]
fn real_updates_teach_rotate_and_finalize() {
	let net = network();
	let mut store = eth::bootstrap(root(), &bootstrap()).unwrap();
	let [u1936, u1937]: [eth::Update; 2] = updates().try_into().unwrap();
	let fin = finality();

	// Before the next committee is known, period 1937 cannot be checked.
	assert_eq!(eth::verify_update(&store, &net, &u1937, NOW).unwrap_err(), E::InvalidPeriod);
	assert_eq!(eth::verify_update(&store, &net, &fin, NOW).unwrap_err(), E::InvalidPeriod);

	// Period 1936's update: same finalized header as the bootstrap, but it teaches
	// the period-1937 committee.
	let v = eth::verify_update(&store, &net, &u1936, NOW).unwrap();
	assert!(v.finalized.is_none() && !v.rotate && v.next.is_some());
	eth::apply_update(&mut store, v);
	assert!(store.next.is_some());
	// Replaying it teaches nothing.
	assert_eq!(eth::verify_update(&store, &net, &u1936, NOW).unwrap_err(), E::Stale);

	// Period 1937's update: signed by the new committee, finalizes the first slot of
	// period 1937 and rotates.
	let v = eth::verify_update(&store, &net, &u1937, NOW).unwrap();
	assert!(v.rotate);
	assert_eq!(v.finalized.unwrap().slot, 15_867_904);
	assert_eq!(v.finalized.unwrap().block_number, 26_627_484);
	eth::apply_update(&mut store, v);
	assert_eq!(eth::period(store.finalized.slot), 1937);

	// The finality update is newer, in the same period.
	let v = eth::verify_update(&store, &net, &fin, NOW).unwrap();
	let f = v.finalized.unwrap();
	assert_eq!(f.slot, 15_868_608);
	assert_eq!(f.block_number, 26_628_183);
	assert_eq!(
		f.block_hash,
		H256(hex::decode("6585d7a9c987d3620da8fa989ef462fad7d3d597db39d049f8b9c051ac3801ba").unwrap().try_into().unwrap())
	);
	assert_eq!(
		f.state_root,
		H256(hex::decode("cdb3c8e713dd0f84a711a05a93fce28cc97100379d66b378a7f0104af0f060ed").unwrap().try_into().unwrap())
	);
	eth::apply_update(&mut store, v);
	assert_eq!(eth::verify_update(&store, &net, &fin, NOW).unwrap_err(), E::Stale);
}

#[test]
fn tampered_updates_are_rejected() {
	let net = network();
	let mut store = eth::bootstrap(root(), &bootstrap()).unwrap();
	let [u1936, u1937]: [eth::Update; 2] = updates().try_into().unwrap();
	let v = eth::verify_update(&store, &net, &u1936, NOW).unwrap();
	eth::apply_update(&mut store, v);
	let check = |u: &eth::Update| eth::verify_update(&store, &net, u, NOW).unwrap_err();

	// Another finalized execution block (the classic attack): its branch breaks.
	let mut u = u1937.clone();
	u.finalized_header.execution.state_root = H256::repeat_byte(1);
	assert_eq!(check(&u), E::BadExecutionBranch);
	// Another finalized beacon header.
	let mut u = u1937.clone();
	u.finalized_header.beacon.proposer_index += 1;
	assert_eq!(check(&u), E::BadFinalityBranch);
	let mut u = u1937.clone();
	u.finality_branch[0] = H256::repeat_byte(2);
	assert_eq!(check(&u), E::BadFinalityBranch);
	// The committee signed another attested header.
	let mut u = u1937.clone();
	u.attested_header.beacon.proposer_index += 1;
	assert_eq!(check(&u), E::BadSignature);
	// A wrong next committee.
	let mut u = u1937.clone();
	if let Some((c, _)) = &mut u.next_sync_committee {
		c.pubkeys.swap(3, 4);
	}
	assert_eq!(check(&u), E::BadCommitteeBranch);
	// Fewer than 342 of 512 signers claimed (the signature then also breaks, but
	// participation is checked first).
	let mut u = u1937.clone();
	u.sync_aggregate.sync_committee_bits = [0xff; 64];
	for byte in u.sync_aggregate.sync_committee_bits.iter_mut().take(22) {
		*byte = 0;
	}
	assert_eq!(check(&u), E::InsufficientParticipation, "512 - 176 = 336 signers");
	// From the future.
	assert_eq!(eth::verify_update(&store, &net, &u1937, net.genesis_time).unwrap_err(), E::InvalidTiming);
	// A fork this client does not know (Gloas scheduled before the signature).
	let mut gloas = net.clone();
	gloas.unsupported_from_epoch = eth::epoch(15_000_000);
	assert_eq!(eth::verify_update(&store, &gloas, &u1937, NOW).unwrap_err(), E::UnsupportedFork);
}

#[test]
fn genesis_bytes_match_the_fixtures() {
	let built = crate::eth_mainnet::genesis_from_json(&fx("genesis"), &fx("fork_schedule"), &fx("bootstrap")).unwrap();
	assert_eq!(built, crate::eth_mainnet::GENESIS_BOOTSTRAP, "run `regenerate_eth_genesis -- --ignored`");
	let (net, r, b): (eth::Network, H256, eth::Bootstrap) =
		Decode::decode(&mut &crate::eth_mainnet::GENESIS_BOOTSTRAP[..]).unwrap();
	assert_eq!(net, network());
	assert!(eth::bootstrap(r, &b).is_ok());
}

#[test]
#[ignore]
fn regenerate_eth_genesis() {
	let built = crate::eth_mainnet::genesis_from_json(&fx("genesis"), &fx("fork_schedule"), &fx("bootstrap")).unwrap();
	std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/eth/genesis-bootstrap.scale"), built).unwrap();
}

fn eth_ext(members: Vec<sp_core::Bytes>) -> sp_io::TestExternalities {
	let mut ext = new_test_ext_with(None, members, 1);
	ext.execute_with(|| {
		set_now(NOW);
		assert_ok!(Checkpoints::eth_initialize(network(), root(), &bootstrap()));
	});
	ext
}

#[test]
fn pallet_records_finalized_checkpoints_for_free() {
	eth_ext(vec![]).execute_with(|| {
		let [u1936, u1937]: [eth::Update; 2] = updates().try_into().unwrap();
		assert_eq!(Checkpoints::eth_mmr_root().1, 1, "the bootstrap is leaf 0");
		// Finality first: not checkable yet.
		assert_noop!(
			Checkpoints::submit_eth_update(RuntimeOrigin::signed(1), Box::new(finality())),
			Error::<Test>::EthInvalidPeriod
		);
		let r = Checkpoints::submit_eth_update(RuntimeOrigin::signed(1), Box::new(u1936.clone())).unwrap();
		assert_eq!(r.pays_fee, Pays::No);
		assert!(EthNextCommittee::<Test>::exists());
		assert!(last_events().iter().any(|e| matches!(e, Event::EthNextCommitteeLearned { period: 1937 })));
		assert_noop!(
			Checkpoints::submit_eth_update(RuntimeOrigin::signed(1), Box::new(u1936)),
			Error::<Test>::EthStale
		);
		assert_ok!(Checkpoints::submit_eth_update(RuntimeOrigin::signed(1), Box::new(u1937)));
		assert!(last_events().iter().any(|e| matches!(e, Event::EthCommitteeRotated { period: 1937 })));
		assert_ok!(Checkpoints::submit_eth_update(RuntimeOrigin::signed(1), Box::new(finality())));
		assert_eq!(EthFinalized::<Test>::get().unwrap().slot, 15_868_608);
		let cp = EthCheckpoints::<Test>::get(15_868_608).unwrap();
		assert_eq!(cp.finalized.block_number, 26_628_183);
		assert_eq!(cp.mmr_size, 3);
		assert_eq!((cp.mmr_root, cp.mmr_size), Checkpoints::eth_mmr_root());
		// The MMR is the documented construction.
		let mut b = crate::mmr::MmrBuilder::new(crate::mmr::ETH);
		for slot in [15_859_712, 15_867_904, 15_868_608] {
			let f = EthCheckpoints::<Test>::get(slot).unwrap().finalized;
			b.push(crate::mmr::eth_leaf(f.slot, &f.beacon_root, f.block_number, &f.block_hash, &f.state_root, f.timestamp));
		}
		assert_eq!(b.root(), cp.mmr_root);
		let state = Checkpoints::eth_sync_state().unwrap();
		assert_eq!((state.period, state.halted), (1937, false));
	});
}

#[test]
fn root_halts_the_ethereum_source() {
	eth_ext(vec![]).execute_with(|| {
		let u = updates().remove(0);
		assert!(Checkpoints::set_eth_halted(RuntimeOrigin::signed(1), true).is_err());
		assert_ok!(Checkpoints::set_eth_halted(RuntimeOrigin::root(), true));
		assert_noop!(
			Checkpoints::submit_eth_update(RuntimeOrigin::signed(1), Box::new(u.clone())),
			Error::<Test>::EthHalted
		);
		assert_ok!(Checkpoints::set_eth_halted(RuntimeOrigin::root(), false));
		assert_ok!(Checkpoints::submit_eth_update(RuntimeOrigin::signed(1), Box::new(u)));
	});
}

#[test]
fn ethereum_checkpoints_are_attested_like_bitcoin_ones() {
	use frame_support::traits::Authorize;
	use qv_pq_substrate::consensus::attestation::{keypair_from_suri, CONTEXT};
	let names = ["//Alice", "//Bob", "//Charlie", "//Dave"];
	let keys: Vec<_> = names.iter().map(|n| keypair_from_suri(n).unwrap()).collect();
	let members = keys.iter().map(|k| sp_core::Bytes(k.public().to_bytes())).collect();
	eth_ext(members).execute_with(|| {
		let [u1936, u1937]: [eth::Update; 2] = updates().try_into().unwrap();
		for u in [u1936, u1937, finality()] {
			assert_ok!(Checkpoints::submit_eth_update(RuntimeOrigin::signed(1), Box::new(u)));
		}
		let pending = Checkpoints::pending_attestations(0);
		assert_eq!(pending.len(), 1, "no Bitcoin checkpoints in this chain");
		let st = pending[0].clone();
		assert_eq!((st.source, st.source_height, st.accumulator_size), (SOURCE_ETHEREUM, 15_868_608, 3));
		assert_eq!(Checkpoints::recent_due(SOURCE_ETHEREUM, 5), vec![15_868_608, 15_867_904, 15_859_712]);
		for (m, k) in keys.iter().enumerate().take(3) {
			let sig = k.sign(&st.encode(), CONTEXT).unwrap().to_bytes();
			let call = crate::Call::<Test>::attest {
				statement: st.clone(),
				member: m as u16,
				signature: sig.try_into().unwrap(),
			};
			assert!(call.authorize(sp_runtime::transaction_validity::TransactionSource::External).unwrap().is_ok());
			assert_ok!(Checkpoints::attest(frame_system::RawOrigin::Authorized.into(), st.clone(), m as u16, call_sig(&call)));
		}
		assert!(crate::AttestedAt::<Test>::get(SOURCE_ETHEREUM, 15_868_608).is_some());
		assert!(last_events()
			.iter()
			.any(|e| matches!(e, Event::CheckpointAttested { source: 2, height: 15_868_608, signers: 3 })));
		// The statement binds the Ethereum MMR root.
		assert_eq!(st.accumulator_root, Checkpoints::eth_mmr_root().0);
		let _ = attestation::threshold(4);
	});
}

fn call_sig(
	call: &crate::Call<Test>,
) -> frame_support::BoundedVec<u8, frame_support::traits::ConstU32<{ attestation::SIGNATURE_LEN as u32 }>> {
	match call {
		crate::Call::attest { signature, .. } => signature.clone(),
		_ => unreachable!(),
	}
}
