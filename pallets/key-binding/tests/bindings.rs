//! Key bindings, with keys from the wallet core (the BIP test mnemonic).
//! (An integration test: the wallet core depends on this pallet, so a unit test
//! would see two copies of its types.)

mod common;

use common::*;
use pallet_key_binding::{
	binding::{self, Address, Binding, ClassicalSignature},
	Addresses, Bindings, Chain, Error, Event, Status,
};
use frame_support::{assert_noop, assert_ok};
use qv_wallet_core::{BtcKind, PqWallet, SourceWallet};
use sp_core::H256;

const ABANDON: &str =
	"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn source() -> SourceWallet {
	SourceWallet::from_mnemonic(ABANDON, "").unwrap()
}

fn pq(n: u8) -> PqWallet {
	// Fixed, distinct test mnemonics for the post-quantum keys.
	let words = [
		"legal winner thank year wave sausage worth useful legal winner thank yellow",
		"letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
		"zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
	];
	PqWallet::from_mnemonic(words[n as usize], "").unwrap()
}

fn draft(address: Address, key: &PqWallet) -> Binding {
	let (genesis, nonce, anchors) = KeyBinding::binding_template(address);
	Binding {
		version: binding::VERSION,
		qv_genesis: genesis,
		address,
		pq_public_key: key.public_bytes().try_into().unwrap(),
		nonce,
		anchors: anchors.try_into().unwrap(),
	}
}

fn bind(chain: Chain, kind: BtcKind, key: &PqWallet) -> Result<(), sp_runtime::DispatchError> {
	let acc = source().account(chain, kind, 0).unwrap();
	let b = draft(acc.address, key);
	let classical = acc.sign(&b.text()).unwrap();
	let pq_sig = key.sign(&b.pq_message()).unwrap().try_into().unwrap();
	KeyBinding::bind(RuntimeOrigin::signed(1), b, classical, pq_sig)
}

fn events() -> Vec<Event<Test>> {
	System::events()
		.into_iter()
		.filter_map(|r| if let RuntimeEvent::KeyBinding(e) = r.event { Some(e) } else { None })
		.collect()
}

#[test]
fn every_address_kind_binds() {
	new_test_ext().execute_with(|| {
		for (chain, kind) in [
			(Chain::Bitcoin, BtcKind::P2wpkh),
			(Chain::Bitcoin, BtcKind::P2pkh),
			(Chain::Ethereum, BtcKind::P2wpkh),
			(Chain::Solana, BtcKind::P2wpkh),
		] {
			assert_ok!(bind(chain, kind, &pq(0)));
			let a = source().account(chain, kind, 0).unwrap().address;
			let r = Bindings::<Test>::get(a, 0).unwrap();
			assert_eq!((r.status, r.classical, r.block), (Status::Active, true, 1));
			assert_eq!(r.anchors.len(), 3, "anchored to the three chains");
			assert_eq!(r.pq_key_id, pq(0).key_id());
			assert_eq!(Addresses::<Test>::get(a).nonce, 1);
		}
	});
}

#[test]
fn the_text_is_what_the_user_reads() {
	new_test_ext().execute_with(|| {
		let a = source().account(Chain::Ethereum, BtcKind::P2wpkh, 0).unwrap().address;
		let text = draft(a, &pq(0)).text();
		let lines: Vec<&str> = text.lines().collect();
		assert_eq!(lines[0], "Quantum Vault key binding");
		assert_eq!(lines[1], "chain: ethereum");
		assert_eq!(lines[2], "address: 0x9858EfFD232B4033E47d90003D41EC34EcaEda94");
		assert!(lines[3].starts_with("post-quantum key: 0x"));
		assert_eq!(lines[4], "nonce: 0");
		assert!(lines[6].starts_with("anchors: bitcoin 980260 0x0101"), "{text}");
	});
}

#[test]
fn forged_or_mismatched_bindings_are_refused() {
	new_test_ext().execute_with(|| {
		let acc = source().account(Chain::Bitcoin, BtcKind::P2wpkh, 0).unwrap();
		let other = source().account(Chain::Bitcoin, BtcKind::P2wpkh, 1).unwrap();
		let key = pq(0);
		let b = draft(acc.address, &key);
		let good_c = acc.sign(&b.text()).unwrap();
		let good_q: pallet_key_binding::PqSignature = key.sign(&b.pq_message()).unwrap().try_into().unwrap();
		let try_bind = |b: Binding, c: ClassicalSignature, q: pallet_key_binding::PqSignature| {
			KeyBinding::bind(RuntimeOrigin::signed(1), b, c, q)
		};
		// Signed by another address's key.
		assert_noop!(
			try_bind(b.clone(), other.sign(&b.text()).unwrap(), good_q.clone()),
			Error::<Test>::WrongAddress
		);
		// The post-quantum key did not sign.
		let q2: pallet_key_binding::PqSignature = pq(1).sign(&b.pq_message()).unwrap().try_into().unwrap();
		assert_noop!(try_bind(b.clone(), good_c.clone(), q2), Error::<Test>::BadPqSignature);
		// The classical signature of a different text (another key in the binding).
		let mut swapped = b.clone();
		swapped.pq_public_key = pq(1).public_bytes().try_into().unwrap();
		let q3: pallet_key_binding::PqSignature = pq(1).sign(&swapped.pq_message()).unwrap().try_into().unwrap();
		assert_noop!(try_bind(swapped, good_c.clone(), q3), Error::<Test>::WrongAddress);
		// Wrong scheme, wrong chain, stale nonce, unknown anchor.
		assert_noop!(
			try_bind(b.clone(), ClassicalSignature::Ed25519([0; 64]), good_q.clone()),
			Error::<Test>::WrongSignatureScheme
		);
		let mut g = b.clone();
		g.qv_genesis = H256::repeat_byte(9);
		assert_noop!(try_bind(g, good_c.clone(), good_q.clone()), Error::<Test>::BadBinding);
		let mut n = b.clone();
		n.nonce = 5;
		assert_noop!(try_bind(n, good_c.clone(), good_q.clone()), Error::<Test>::BadNonce);
		let mut an = b.clone();
		an.anchors = vec![(1, 980_260, H256::repeat_byte(7))].try_into().unwrap();
		assert_noop!(try_bind(an, good_c.clone(), good_q.clone()), Error::<Test>::BadAnchor);
		// The genuine one works once; replaying it fails on the nonce.
		assert_ok!(try_bind(b.clone(), good_c.clone(), good_q.clone()));
		assert_noop!(try_bind(b, good_c, good_q), Error::<Test>::BadNonce);
	});
}

#[test]
fn a_second_key_is_recorded_as_a_dispute_not_an_overwrite() {
	new_test_ext().execute_with(|| {
		assert_ok!(bind(Chain::Solana, BtcKind::P2wpkh, &pq(0)));
		assert_noop!(bind(Chain::Solana, BtcKind::P2wpkh, &pq(0)), Error::<Test>::AlreadyBound);
		assert_ok!(bind(Chain::Solana, BtcKind::P2wpkh, &pq(1)));
		let a = source().account(Chain::Solana, BtcKind::P2wpkh, 0).unwrap().address;
		let info = Addresses::<Test>::get(a);
		assert_eq!((info.count, info.nonce, info.disputed), (2, 2, true));
		let all = KeyBinding::bindings(a);
		assert_eq!(all.len(), 2);
		assert!(all.iter().all(|r| r.status == Status::Active), "both kept");
		assert!(events().contains(&Event::Disputed { address: a, index: 1 }));
	});
}

#[test]
fn rotation_and_revocation_need_only_the_post_quantum_key() {
	new_test_ext().execute_with(|| {
		assert_ok!(bind(Chain::Bitcoin, BtcKind::P2wpkh, &pq(0)));
		let a = source().account(Chain::Bitcoin, BtcKind::P2wpkh, 0).unwrap().address;
		let g = KeyBinding::genesis();
		let new_key: pallet_key_binding::PqPublicKey = pq(1).public_bytes().try_into().unwrap();
		// The new key cannot rotate itself in.
		let msg = binding::rotate_message(&g, &a, 0, &new_key, 1);
		let bad: pallet_key_binding::PqSignature = pq(1).sign(&msg).unwrap().try_into().unwrap();
		assert_noop!(
			KeyBinding::rotate(RuntimeOrigin::signed(1), a, 0, new_key.clone(), bad),
			Error::<Test>::BadPqSignature
		);
		let sig: pallet_key_binding::PqSignature = pq(0).sign(&msg).unwrap().try_into().unwrap();
		assert_ok!(KeyBinding::rotate(RuntimeOrigin::signed(1), a, 0, new_key.clone(), sig.clone()));
		assert_eq!(Bindings::<Test>::get(a, 0).unwrap().status, Status::Rotated { to: 1 });
		let r = Bindings::<Test>::get(a, 1).unwrap();
		assert_eq!((r.classical, r.rotated_from, r.status), (false, Some(0), Status::Active));
		// Rotating into a key already actively bound to the address is refused.
		assert_ok!(bind(Chain::Bitcoin, BtcKind::P2wpkh, &pq(2)));
		let taken: pallet_key_binding::PqPublicKey = pq(2).public_bytes().try_into().unwrap();
		let msg = binding::rotate_message(&g, &a, 1, &taken, 3);
		let s2: pallet_key_binding::PqSignature = pq(1).sign(&msg).unwrap().try_into().unwrap();
		assert_noop!(
			KeyBinding::rotate(RuntimeOrigin::signed(1), a, 1, taken, s2),
			Error::<Test>::AlreadyBound
		);
		// Replay, and rotating a rotated binding, fail.
		assert_noop!(KeyBinding::rotate(RuntimeOrigin::signed(1), a, 0, new_key, sig), Error::<Test>::NotActive);
		// The new key revokes its binding.
		let msg = binding::revoke_message(&g, &a, 1, 3);
		let sig: pallet_key_binding::PqSignature = pq(1).sign(&msg).unwrap().try_into().unwrap();
		assert_ok!(KeyBinding::revoke(RuntimeOrigin::signed(1), a, 1, sig));
		assert_eq!(Bindings::<Test>::get(a, 1).unwrap().status, Status::Revoked);
		// The binding of pq(2) next to the active pq(1) was a dispute: the flag keeps
		// that history even now that only pq(2) is active.
		assert!(Addresses::<Test>::get(a).disputed);
		let active: Vec<_> = KeyBinding::bindings(a).into_iter().filter(|r| r.status == Status::Active).collect();
		assert_eq!(active.len(), 1);
		assert_eq!(active[0].pq_key_id, pq(2).key_id());
	});
}

#[test]
fn after_the_cutoff_classical_bindings_are_refused() {
	new_test_ext().execute_with(|| {
		assert!(KeyBinding::set_cutoff(RuntimeOrigin::signed(1), Chain::Ethereum, Some(5)).is_err());
		assert_ok!(KeyBinding::set_cutoff(RuntimeOrigin::root(), Chain::Ethereum, Some(5)));
		assert_ok!(bind(Chain::Ethereum, BtcKind::P2wpkh, &pq(0)));
		System::set_block_number(5);
		assert_noop!(bind(Chain::Ethereum, BtcKind::P2wpkh, &pq(1)), Error::<Test>::CutoffPassed);
		// Other chains are unaffected; rotation still works after the cutoff.
		assert_ok!(bind(Chain::Solana, BtcKind::P2wpkh, &pq(0)));
		let a = source().account(Chain::Ethereum, BtcKind::P2wpkh, 0).unwrap().address;
		let new_key: pallet_key_binding::PqPublicKey = pq(2).public_bytes().try_into().unwrap();
		let msg = binding::rotate_message(&KeyBinding::genesis(), &a, 0, &new_key, 1);
		let sig: pallet_key_binding::PqSignature = pq(0).sign(&msg).unwrap().try_into().unwrap();
		assert_ok!(KeyBinding::rotate(RuntimeOrigin::signed(1), a, 0, new_key, sig));
	});
}

#[test]
fn electrum_style_p2wpkh_headers_are_accepted() {
	new_test_ext().execute_with(|| {
		let acc = source().account(Chain::Bitcoin, BtcKind::P2wpkh, 0).unwrap();
		let key = pq(0);
		let b = draft(acc.address, &key);
		let ClassicalSignature::Bip137(mut s) = acc.sign(&b.text()).unwrap() else { unreachable!() };
		s[0] -= 8; // 39..42 → 31..34
		let q: pallet_key_binding::PqSignature = key.sign(&b.pq_message()).unwrap().try_into().unwrap();
		assert_ok!(KeyBinding::bind(RuntimeOrigin::signed(1), b, ClassicalSignature::Bip137(s), q));
	});
}
