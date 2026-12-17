//! The wallets verify with `qv_binding::pure::PureVerifier`, the chain with the
//! Substrate host functions (`HostVerifier`). They must reach the same verdict on
//! every input: valid signatures of every kind, high-S and v variants, wrong
//! addresses, wrong schemes, tampered and random bytes. And the pure-Rust hashes
//! must equal `sp_io::hashing`.

use k256::{
	ecdsa::SigningKey,
	elliptic_curve::{ops::Neg, PrimeField},
	Scalar,
};
use pallet_key_binding::binding::{
	self, pure::PureVerifier, verify_classical_with, verify_pq_with, Address, ClassicalSignature, HostVerifier,
};
use qv_wallet_core::{BtcKind, Chain, PqWallet, SourceWallet};

const ABANDON: &str =
	"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

/// Both verifiers, same verdict; returns it.
fn same(address: &Address, text: &str, sig: &ClassicalSignature) -> Result<(), binding::ClassicalError> {
	let host = verify_classical_with::<HostVerifier>(address, text, sig);
	let pure = verify_classical_with::<PureVerifier>(address, text, sig);
	assert_eq!(host, pure, "host and pure differ for {address:?} {sig:?}");
	host
}

/// Deterministic pseudo-random bytes (xorshift), no extra dependency.
fn noise(seed: &mut u64, out: &mut [u8]) {
	for b in out {
		*seed ^= *seed << 13;
		*seed ^= *seed >> 7;
		*seed ^= *seed << 17;
		*b = *seed as u8;
	}
}

/// (r, s, recid) → r ‖ n−s, recid ^ 1: the high-S twin of a signature.
fn high_s(rs: &[u8], recid: u8) -> ([u8; 64], u8) {
	let s = Scalar::from_repr(<[u8; 32]>::try_from(&rs[32..64]).unwrap().into()).unwrap();
	let mut out = [0u8; 64];
	out[..32].copy_from_slice(&rs[..32]);
	out[32..].copy_from_slice(&s.neg().to_bytes());
	(out, recid ^ 1)
}

#[test]
fn hashes_equal_sp_io() {
	let mut seed = 7u64;
	for len in [0usize, 1, 31, 32, 33, 64, 136, 1000, 2626] {
		let mut data = vec![0u8; len];
		noise(&mut seed, &mut data);
		assert_eq!(binding::blake2_256(&data), sp_io::hashing::blake2_256(&data));
		assert_eq!(binding::sha2_256(&data), sp_io::hashing::sha2_256(&data));
		assert_eq!(binding::keccak_256(&data), sp_io::hashing::keccak_256(&data));
	}
}

#[test]
fn wallet_signatures_of_every_kind() {
	let w = SourceWallet::from_mnemonic(ABANDON, "").unwrap();
	let text = "Quantum Vault key binding\nhost vs pure";
	for (c, k) in [
		(Chain::Bitcoin, BtcKind::P2wpkh),
		(Chain::Bitcoin, BtcKind::P2pkh),
		(Chain::Ethereum, BtcKind::P2wpkh),
		(Chain::Solana, BtcKind::P2wpkh),
	] {
		let acc = w.account(c, k, 0).unwrap();
		let other = w.account(c, k, 1).unwrap().address;
		let sig = acc.sign(text).unwrap();
		assert_eq!(same(&acc.address, text, &sig), Ok(()));
		assert!(same(&acc.address, "another text", &sig).is_err());
		assert!(same(&other, text, &sig).is_err());
	}
	// Wrong scheme for the address kind.
	let eth = w.account(Chain::Ethereum, BtcKind::P2wpkh, 0).unwrap();
	let btc = w.account(Chain::Bitcoin, BtcKind::P2wpkh, 0).unwrap();
	let ClassicalSignature::Eip191(e) = eth.sign(text).unwrap() else { unreachable!() };
	assert_eq!(same(&btc.address, text, &ClassicalSignature::Eip191(e)), Err(binding::ClassicalError::WrongScheme));
}

#[test]
fn recovery_variants_high_s_and_v() {
	let w = SourceWallet::from_mnemonic(ABANDON, "").unwrap();
	let text = "variants";
	// Ethereum: v 27/28 and 0/1, high-S twin, out-of-range v.
	let eth = w.account(Chain::Ethereum, BtcKind::P2wpkh, 0).unwrap();
	let ClassicalSignature::Eip191(s) = eth.sign(text).unwrap() else { unreachable!() };
	let recid = s[64] - 27;
	for v in [recid, recid + 27, recid ^ 1, (recid ^ 1) + 27, 2, 3, 4, 26, 29, 30, 31, 255] {
		let mut t = s;
		t[64] = v;
		let _ = same(&eth.address, text, &ClassicalSignature::Eip191(t));
	}
	let (hs, hv) = high_s(&s[..64], recid);
	let mut t = [0u8; 65];
	t[..64].copy_from_slice(&hs);
	t[64] = hv + 27;
	assert_eq!(same(&eth.address, text, &ClassicalSignature::Eip191(t)), Ok(()), "high-S twin recovers the key");

	// Bitcoin P2WPKH, BIP-137 header 39–42 and Electrum-style 31–34, high-S twin.
	let btc = w.account(Chain::Bitcoin, BtcKind::P2wpkh, 0).unwrap();
	let ClassicalSignature::Bip137(b) = btc.sign(text).unwrap() else { unreachable!() };
	let recid = b[0] - 39;
	for header in 0u8..=255 {
		let mut t = b;
		t[0] = header;
		let _ = same(&btc.address, text, &ClassicalSignature::Bip137(t));
	}
	let (hs, hv) = high_s(&b[1..], recid);
	let mut t = [0u8; 65];
	t[0] = 39 + hv;
	t[1..].copy_from_slice(&hs);
	assert_eq!(same(&btc.address, text, &ClassicalSignature::Bip137(t)), Ok(()));
}

#[test]
fn uncompressed_p2pkh() {
	// Old wallets: P2PKH of the uncompressed key, BIP-137 header 27–30.
	let seed = [0x42u8; 64];
	let key = qv_wallet_core::bip32_secp256k1(&seed, "m/44'/0'/0'/0/0").unwrap();
	let address = Address::BtcP2pkh(binding::hash160(key.verifying_key().to_encoded_point(false).as_bytes()));
	let text = "uncompressed";
	let (sig, recid) = SigningKey::sign_prehash_recoverable(&key, &binding::bitcoin_message_hash(text.as_bytes())).unwrap();
	let mut b = [0u8; 65];
	b[0] = 27 + recid.to_byte();
	b[1..].copy_from_slice(&sig.to_bytes());
	assert_eq!(same(&address, text, &ClassicalSignature::Bip137(b)), Ok(()));
	b[0] += 4; // compressed header: another key hash
	assert_eq!(same(&address, text, &ClassicalSignature::Bip137(b)), Err(binding::ClassicalError::WrongAddress));
}

#[test]
fn ed25519_edge_cases() {
	let w = SourceWallet::from_mnemonic(ABANDON, "").unwrap();
	let sol = w.account(Chain::Solana, BtcKind::P2wpkh, 0).unwrap();
	let text = "ed25519";
	let ClassicalSignature::Ed25519(s) = sol.sign(text).unwrap() else { unreachable!() };
	assert_eq!(same(&sol.address, text, &ClassicalSignature::Ed25519(s)), Ok(()));
	// Non-canonical S (S + L), small-order and non-decodable keys, zero signature.
	const L: [u8; 32] = [
		0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
	];
	let mut t = s;
	let mut carry = 0u16;
	for i in 0..32 {
		let v = t[32 + i] as u16 + L[i] as u16 + carry;
		t[32 + i] = v as u8;
		carry = v >> 8;
	}
	let _ = same(&sol.address, text, &ClassicalSignature::Ed25519(t));
	let mut identity = [0u8; 32];
	identity[0] = 1;
	for key in [identity, [0u8; 32], [0xffu8; 32]] {
		let _ = same(&Address::Sol(key), text, &ClassicalSignature::Ed25519(s));
		let _ = same(&Address::Sol(key), text, &ClassicalSignature::Ed25519([0u8; 64]));
	}
}

#[test]
fn random_bytes_never_split_the_verifiers() {
	let w = SourceWallet::from_mnemonic(ABANDON, "").unwrap();
	let addresses: Vec<Address> = [
		(Chain::Bitcoin, BtcKind::P2wpkh),
		(Chain::Bitcoin, BtcKind::P2pkh),
		(Chain::Ethereum, BtcKind::P2wpkh),
		(Chain::Solana, BtcKind::P2wpkh),
	]
	.iter()
	.map(|(c, k)| w.account(*c, *k, 0).unwrap().address)
	.collect();
	let mut seed = 0x9e3779b97f4a7c15u64;
	for i in 0..400 {
		let mut b = [0u8; 65];
		noise(&mut seed, &mut b);
		let mut e = [0u8; 64];
		noise(&mut seed, &mut e);
		let a = &addresses[i % addresses.len()];
		for sig in [ClassicalSignature::Bip137(b), ClassicalSignature::Eip191(b), ClassicalSignature::Ed25519(e)] {
			assert!(same(a, "random", &sig).is_err());
		}
	}
}

#[test]
fn post_quantum_signatures() {
	let key = PqWallet::from_mnemonic(
		"legal winner thank year wave sausage worth useful legal winner thank yellow",
		"",
	)
	.unwrap();
	let pk = key.public_bytes();
	let msg = b"quantum-vault host vs pure".to_vec();
	let sig = key.sign(&msg).unwrap();
	let both = |pk: &[u8], m: &[u8], s: &[u8]| {
		let h = verify_pq_with::<HostVerifier>(pk, m, s);
		assert_eq!(h, verify_pq_with::<PureVerifier>(pk, m, s));
		h
	};
	assert!(both(&pk, &msg, &sig));
	assert!(!both(&pk, b"other", &sig));
	let mut t = sig.clone();
	t[100] ^= 1;
	assert!(!both(&pk, &msg, &t));
	let mut t = sig.clone();
	let n = t.len();
	t[n - 5] ^= 1; // SLH-DSA half
	assert!(!both(&pk, &msg, &t));
	assert!(!both(&pk[..pk.len() - 1], &msg, &sig));
	assert!(!both(&pk, &msg, &sig[..sig.len() - 1]));
}
