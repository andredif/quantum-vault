use crate::{
	btc::{self, Header},
	mainnet, mmr,
	mock::*,
	BestTip, Checkpoints as CheckpointsStorage, Error, Event, GenesisStart, Halted, HashesAtHeight,
	Headers, SettledTip, Tip,
};
use frame_support::{assert_noop, assert_ok, dispatch::Pays, BoundedVec};
use sp_core::{H256, U256};

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

type Raw = [u8; 80];

/// Real mainnet headers from `fixtures/mainnet-headers.txt`: (height, displayed hash, raw).
fn mainnet_fixtures() -> Vec<(u32, String, Raw)> {
	include_str!("../fixtures/mainnet-headers.txt")
		.lines()
		.filter(|l| !l.starts_with('#') && !l.trim().is_empty())
		.map(|l| {
			let mut it = l.split_whitespace();
			let h = it.next().unwrap().parse().unwrap();
			let hash = it.next().unwrap().to_string();
			let raw: Raw = hex::decode(it.next().unwrap()).unwrap().try_into().unwrap();
			(h, hash, raw)
		})
		.collect()
}

fn mainnet_range(from: u32, to: u32) -> Vec<Raw> {
	mainnet_fixtures()
		.into_iter()
		.filter(|(h, _, _)| (from..=to).contains(h))
		.map(|(_, _, r)| r)
		.collect()
}

pub(crate) fn submit(headers: Vec<Raw>) -> frame_support::dispatch::DispatchResultWithPostInfo {
	Checkpoints::submit_headers(
		RuntimeOrigin::signed(1),
		BoundedVec::try_from(headers).expect("within MaxHeadersPerCall"),
	)
}

fn displayed(hash: &H256) -> String {
	String::from_utf8(btc::display_hash(hash).to_vec()).unwrap()
}

/// Mine a header on top of `prev` (bits as given), with a distinct merkle root.
fn mine(prev: &Header, bits: u32, time: u32, salt: u32) -> Header {
	let target = btc::target_from_compact(bits).unwrap();
	let mut h = Header {
		version: 0x2000_0000,
		prev_blockhash: prev.hash(),
		merkle_root: H256(sp_io::hashing::sha2_256(&[&salt.to_le_bytes()[..], prev.hash().as_bytes()].concat())),
		time,
		bits,
		nonce: 0,
	};
	while btc::hash_to_u256(&h.hash()) > target {
		h.nonce += 1;
	}
	h
}

/// A synthetic chain of `n` headers after `first`, `spacing` seconds apart.
pub(crate) fn extend(from: &Header, n: usize, bits: u32, spacing: u32, salt: u32) -> Vec<Header> {
	let mut out: Vec<Header> = Vec::with_capacity(n);
	for i in 0..n {
		let prev = out.last().unwrap_or(from);
		out.push(mine(prev, bits, prev.time + spacing, salt.wrapping_mul(1_000_003) + i as u32));
	}
	out
}

pub(crate) fn raws(h: &[Header]) -> Vec<Raw> {
	h.iter().map(|h| h.to_bytes()).collect()
}

pub(crate) const REGTEST_BITS: u32 = 0x207fffff;
const RETARGET_BITS: u32 = 0x1f7fffff;

/// Regtest start: 11 mined headers, heights 0..=10; returns (start, headers).
pub(crate) fn regtest_start() -> (GenesisStart, Vec<Header>) {
	let genesis = Header {
		version: 1,
		prev_blockhash: H256::zero(),
		merkle_root: H256::repeat_byte(7),
		time: 1_700_000_000,
		bits: REGTEST_BITS,
		nonce: 0,
	};
	let genesis = mine(&genesis, REGTEST_BITS, 1_700_000_000, 0);
	let mut headers = vec![genesis];
	headers.extend(extend(&genesis, 10, REGTEST_BITS, 600, 1));
	(
		GenesisStart {
			height: 10,
			headers: headers.iter().map(|h| sp_core::Bytes(h.to_bytes().to_vec())).collect(),
		},
		headers,
	)
}

pub(crate) fn last_events() -> Vec<Event<Test>> {
	System::events()
		.into_iter()
		.filter_map(|r| match r.event {
			RuntimeEvent::Checkpoints(e) => Some(e),
			_ => None,
		})
		.collect()
}

// ---------------------------------------------------------------------------
// Real Bitcoin mainnet data
// ---------------------------------------------------------------------------

#[test]
fn fixtures_are_real_linked_mainnet_headers() {
	let fx = mainnet_fixtures();
	assert_eq!(fx.len(), 40);
	for (i, (height, hash, raw)) in fx.iter().enumerate() {
		let h = Header::parse(raw);
		assert_eq!(&displayed(&h.hash()), hash, "hash of {height}");
		let target = btc::target_from_compact(h.bits).unwrap();
		assert!(btc::hash_to_u256(&h.hash()) <= target, "proof of work of {height}");
		assert!(target <= <btc::Mainnet as btc::Network>::pow_limit());
		if i > 0 && fx[i - 1].0 + 1 == *height {
			assert_eq!(h.prev_blockhash, Header::parse(&fx[i - 1].2).hash(), "link {height}");
		}
	}
	assert_eq!(mainnet::genesis_start().headers.len(), 11);
	assert_eq!(&displayed(&Header::parse(&mainnet_range(977760, 977760)[0]).hash()), mainnet::START_HASH);
}

#[test]
fn imports_and_settles_real_mainnet_headers() {
	set_net(Net::Mainnet);
	set_now(1_795_760_622 + 3_600);
	new_test_ext(Some(mainnet::genesis_start())).execute_with(|| {
		let start = SettledTip::<Test>::get().unwrap();
		assert_eq!(start.height, 977_760);
		assert_eq!(displayed(&start.hash), mainnet::START_HASH);

		let post = submit(mainnet_range(977761, 977770)).unwrap();
		assert_eq!(post.pays_fee, Pays::No, "useful relaying is free");

		let best = BestTip::<Test>::get().unwrap();
		assert_eq!(best.height, 977_770);
		assert_eq!(displayed(&best.hash), "00000000000000000001b416e0c07920c6b355964f6d5a438527068ec925b21b");
		// Depth 6: 977761..=977764 settled.
		let settled = SettledTip::<Test>::get().unwrap();
		assert_eq!(settled.height, 977_764);
		assert_eq!(displayed(&settled.hash), "00000000000000000000af5dead82a0021241e21a6928135d09cdba77b32ddfd");
		let cp = CheckpointsStorage::<Test>::get(977_764).unwrap();
		assert_eq!(cp.mmr_size, 5); // start + 4
		assert_eq!((cp.mmr_root, cp.mmr_size), Checkpoints::mmr_root());

		// The MMR equals an independent rebuild from the public headers, and every
		// settled block has an inclusion proof against the checkpointed root.
		let mut builder = mmr::MmrBuilder::default();
		for raw in mainnet_range(977760, 977764) {
			let h = Header::parse(&raw);
			let height = 977_760 + builder.leaf_count() as u32;
			builder.push(mmr::leaf(height, &h.hash(), &h.merkle_root, h.time));
		}
		assert_eq!(builder.root(), cp.mmr_root);
		for (i, raw) in mainnet_range(977760, 977764).iter().enumerate() {
			let h = Header::parse(raw);
			let leaf = mmr::leaf(977_760 + i as u32, &h.hash(), &h.merkle_root, h.time);
			assert!(mmr::verify(&cp.mmr_root, &leaf, &builder.proof(i as u64).unwrap()));
		}

		// Re-submitting is a duplicate: rejected, and not free.
		let err = submit(mainnet_range(977770, 977770)).unwrap_err();
		assert_eq!(err.error, Error::<Test>::Duplicate.into());
		assert_eq!(err.post_info.pays_fee, Pays::Yes);
	});
}

#[test]
fn tampered_mainnet_headers_are_rejected() {
	set_net(Net::Mainnet);
	set_now(1_795_760_622);
	new_test_ext(Some(mainnet::genesis_start())).execute_with(|| {
		let good = mainnet_range(977761, 977761)[0];
		// Different nonce: the hash no longer meets the target.
		let mut bad = good;
		bad[76] ^= 1;
		assert_noop!(submit(vec![bad]).map_err(|e| e.error), Error::<Test>::InsufficientWork);
		// Easier bits than required (and above the target the hash meets anyway).
		let mut h = Header::parse(&good);
		h.bits = 0x1800ffff;
		assert!(submit(vec![h.to_bytes()]).is_err());
		// Unknown parent.
		let mut h = Header::parse(&good);
		h.prev_blockhash = H256::repeat_byte(1);
		assert_noop!(submit(vec![h.to_bytes()]).map_err(|e| e.error), Error::<Test>::UnknownParent);
		// The real header still imports.
		assert_ok!(submit(vec![good]));
	});
}

#[test]
fn mainnet_header_from_the_future_is_rejected() {
	set_net(Net::Mainnet);
	// Wall clock 3 hours before the header's time.
	let t = Header::parse(&mainnet_range(977761, 977761)[0]).time as u64;
	set_now(t - 3 * 3600);
	new_test_ext(Some(mainnet::genesis_start())).execute_with(|| {
		assert_noop!(
			submit(mainnet_range(977761, 977761)).map_err(|e| e.error),
			Error::<Test>::TimeTooNew
		);
	});
}

// ---------------------------------------------------------------------------
// Synthetic chains (regtest)
// ---------------------------------------------------------------------------

#[test]
fn partial_batches_keep_the_valid_prefix() {
	set_net(Net::Regtest);
	let (start, hs) = regtest_start();
	new_test_ext(Some(start)).execute_with(|| {
		let chain = extend(hs.last().unwrap(), 5, REGTEST_BITS, 600, 2);
		let mut batch = raws(&chain[..3]);
		let mut broken = chain[3];
		broken.prev_blockhash = H256::repeat_byte(9);
		batch.push(broken.to_bytes());
		batch.push(chain[4].to_bytes());
		assert_ok!(submit(batch));
		assert_eq!(BestTip::<Test>::get().unwrap().height, 13);
		assert!(last_events().iter().any(|e| matches!(
			e,
			Event::HeaderRejected { index: 3, error } if *error == Error::<Test>::UnknownParent.into()
		)));
	});
}

#[test]
fn time_and_version_rules() {
	set_net(Net::Regtest);
	let (start, hs) = regtest_start();
	new_test_ext(Some(start)).execute_with(|| {
		let tip = hs.last().unwrap();
		// Not after the median of the last 11 (= time of height 5).
		let old = mine(tip, REGTEST_BITS, hs[5].time, 1);
		assert_noop!(submit(vec![old.to_bytes()]).map_err(|e| e.error), Error::<Test>::TimeTooOld);
		// Just after the median: fine even if earlier than the tip.
		let ok = mine(tip, REGTEST_BITS, hs[5].time + 1, 2);
		assert_ok!(submit(vec![ok.to_bytes()]));
		// Version 0 is below the minimum.
		let mut v0 = mine(&ok, REGTEST_BITS, ok.time + 600, 3);
		v0.version = 0;
		let v0 = {
			let mut h = v0;
			h.nonce = 0;
			while btc::hash_to_u256(&h.hash()) > btc::target_from_compact(REGTEST_BITS).unwrap() {
				h.nonce += 1;
			}
			h
		};
		assert_noop!(submit(vec![v0.to_bytes()]).map_err(|e| e.error), Error::<Test>::BadVersion);
		// Wrong bits.
		let wrong = mine(&ok, 0x1f7fffff, ok.time + 600, 4);
		assert_noop!(submit(vec![wrong.to_bytes()]).map_err(|e| e.error), Error::<Test>::BadDifficulty);
	});
}

#[test]
fn shorter_fork_is_stored_but_costs_a_fee_and_longer_fork_reorgs() {
	set_net(Net::Regtest);
	let (start, hs) = regtest_start();
	new_test_ext(Some(start)).execute_with(|| {
		let tip = *hs.last().unwrap();
		let a = extend(&tip, 3, REGTEST_BITS, 600, 10);
		assert_eq!(submit(raws(&a)).unwrap().pays_fee, Pays::No);
		// Competing branch from the same parent, 2 blocks: less work.
		let b = extend(&tip, 2, REGTEST_BITS, 601, 20);
		assert_eq!(submit(raws(&b)).unwrap().pays_fee, Pays::Yes);
		assert_eq!(BestTip::<Test>::get().unwrap().hash, a[2].hash());
		assert!(Headers::<Test>::contains_key(b[1].hash()));
		// Branch b grows to 4 blocks: more work, best chain switches (reorg depth 3).
		let b_more = extend(&b[1], 2, REGTEST_BITS, 601, 21);
		assert_eq!(submit(raws(&b_more)).unwrap().pays_fee, Pays::No);
		assert_eq!(BestTip::<Test>::get().unwrap(), Tip { height: 14, hash: b_more[1].hash() });
		assert!(last_events().iter().any(|e| matches!(e, Event::Reorg { depth: 3, .. })));
		assert_eq!(Checkpoints::canonical_hash(12), Some(b[1].hash()));
	});
}

#[test]
fn settlement_depth_mmr_and_pruning() {
	set_net(Net::Regtest);
	let (start, hs) = regtest_start();
	new_test_ext(Some(start)).execute_with(|| {
		let chain = extend(hs.last().unwrap(), 100, REGTEST_BITS, 600, 30);
		assert_ok!(submit(raws(&chain)));
		// Best 110, settled 104: MMR = start (10) + 11..=104.
		assert_eq!(BestTip::<Test>::get().unwrap().height, 110);
		assert_eq!(SettledTip::<Test>::get().unwrap().height, 104);
		let (root, size) = Checkpoints::mmr_root();
		assert_eq!(size, 95);
		let mut b = mmr::MmrBuilder::default();
		for (i, h) in hs.last().into_iter().chain(chain.iter()).take(95).enumerate() {
			b.push(mmr::leaf(10 + i as u32, &h.hash(), &h.merkle_root, h.time));
		}
		assert_eq!(b.root(), root);
		// One checkpoint per settled block, never pruned.
		assert!((10..=104).all(|h| CheckpointsStorage::<Test>::contains_key(h)));
		// The window keeps settled-10 ..= best: 17 heights.
		assert_eq!(Headers::<Test>::iter().count(), 17);
		assert!(HashesAtHeight::<Test>::get(93).is_empty());
		assert_eq!(HashesAtHeight::<Test>::get(94).len(), 1);
	});
}

#[test]
fn deep_reorg_halts_settlement_until_root_resumes() {
	set_net(Net::Regtest);
	let (start, hs) = regtest_start();
	new_test_ext(Some(start)).execute_with(|| {
		let main = extend(hs.last().unwrap(), 10, REGTEST_BITS, 600, 40);
		assert_ok!(submit(raws(&main)));
		let settled = SettledTip::<Test>::get().unwrap();
		assert_eq!(settled.height, 14);
		// A fork from height 12 (below the settled tip 14) with more work.
		let fork = extend(&main[1], 12, REGTEST_BITS, 599, 41);
		assert_ok!(submit(raws(&fork)));
		assert!(Halted::<Test>::get());
		assert!(last_events().iter().any(|e| matches!(e, Event::DeepReorgDetected { .. })));
		// History is not rewritten, and the best tip stays on settled history.
		assert_eq!(SettledTip::<Test>::get().unwrap(), settled);
		assert_eq!(BestTip::<Test>::get().unwrap().hash, main[9].hash());
		// While halted, the honest branch can still grow but nothing settles.
		let more = extend(&main[9], 3, REGTEST_BITS, 600, 42);
		assert_ok!(submit(raws(&more)));
		assert_eq!(SettledTip::<Test>::get().unwrap(), settled);
		// Only Root resumes.
		assert!(Checkpoints::resume_settlement(RuntimeOrigin::signed(1)).is_err());
		assert_ok!(Checkpoints::resume_settlement(RuntimeOrigin::root()));
		assert_noop!(Checkpoints::resume_settlement(RuntimeOrigin::root()), Error::<Test>::NotHalted);
		// Backlog 15..=18 is worked off at most one block per submitted header.
		let next = extend(&more[2], 1, REGTEST_BITS, 600, 43);
		assert_ok!(submit(raws(&next)));
		assert_eq!(SettledTip::<Test>::get().unwrap().height, 15);
		let next2 = extend(&next[0], 3, REGTEST_BITS, 600, 44);
		assert_ok!(submit(raws(&next2)));
		assert_eq!(SettledTip::<Test>::get().unwrap().height, 18);
		let next3 = extend(&next2[2], 3, REGTEST_BITS, 600, 45);
		assert_ok!(submit(raws(&next3)));
		assert_eq!(SettledTip::<Test>::get().unwrap().height, 21);
	});
}

#[test]
fn forks_per_height_are_bounded() {
	set_net(Net::Regtest);
	let (start, hs) = regtest_start();
	new_test_ext(Some(start)).execute_with(|| {
		let tip = hs.last().unwrap();
		for salt in 0..3 {
			assert_ok!(submit(vec![mine(tip, REGTEST_BITS, tip.time + 600 + salt, 50 + salt).to_bytes()]));
		}
		let fourth = mine(tip, REGTEST_BITS, tip.time + 700, 60);
		assert_noop!(submit(vec![fourth.to_bytes()]).map_err(|e| e.error), Error::<Test>::TooManyForks);
	});
}

#[test]
fn uninitialized_pallet_rejects_headers() {
	set_net(Net::Regtest);
	new_test_ext(None).execute_with(|| {
		let (_, hs) = regtest_start();
		assert_noop!(submit(vec![hs[1].to_bytes()]).map_err(|e| e.error), Error::<Test>::NotInitialized);
	});
}

#[test]
#[should_panic(expected = "not consecutive")]
fn genesis_rejects_broken_start() {
	set_net(Net::Regtest);
	let (mut start, _) = regtest_start();
	start.headers.swap(3, 4);
	new_test_ext(Some(start));
}

// ---------------------------------------------------------------------------
// Difficulty retargeting with mined headers
// ---------------------------------------------------------------------------

#[test]
fn retarget_boundary_requires_the_recomputed_difficulty() {
	set_net(Net::Retarget);
	// Start: 11 headers ending at height 2016 (a boundary), mined at RETARGET_BITS.
	let base = Header {
		version: 1,
		prev_blockhash: H256::zero(),
		merkle_root: H256::zero(),
		time: 1_700_000_000,
		bits: RETARGET_BITS,
		nonce: 0,
	};
	let first = mine(&base, RETARGET_BITS, 1_700_000_000, 0);
	let mut start_headers = vec![first];
	start_headers.extend(extend(&first, 10, RETARGET_BITS, 600, 1));
	let start = GenesisStart {
		height: 2016,
		headers: start_headers.iter().map(|h| sp_core::Bytes(h.to_bytes().to_vec())).collect(),
	};
	let epoch_start = *start_headers.last().unwrap();
	new_test_ext(Some(start)).execute_with(|| {
		// 2015 blocks (heights 2017..=4031) every 300 s: the epoch is twice too fast.
		let chain = extend(&epoch_start, 2015, RETARGET_BITS, 300, 70);
		for batch in chain.chunks(300) {
			assert_ok!(submit(raws(batch)));
		}
		let last = chain.last().unwrap();
		assert_eq!(BestTip::<Test>::get().unwrap().height, 4031);
		let expected = btc::retarget::<TestNet>(RETARGET_BITS, epoch_start.time, last.time);
		let t_old = btc::target_from_compact(RETARGET_BITS).unwrap();
		let t_new = btc::target_from_compact(expected).unwrap();
		// Twice as fast -> target halves (within compact rounding).
		assert!(t_new < t_old && t_new > t_old / U256::from(3));
		// Height 4032 with the old bits is rejected; with the recomputed bits it imports.
		let stale = mine(last, RETARGET_BITS, last.time + 300, 1);
		assert_noop!(submit(vec![stale.to_bytes()]).map_err(|e| e.error), Error::<Test>::BadDifficulty);
		let good = mine(last, expected, last.time + 300, 2);
		assert_ok!(submit(vec![good.to_bytes()]));
		assert_eq!(BestTip::<Test>::get().unwrap().height, 4032);
		// The new epoch keeps the new bits.
		let next = mine(&good, expected, good.time + 300, 3);
		assert_ok!(submit(vec![next.to_bytes()]));
	});
}
