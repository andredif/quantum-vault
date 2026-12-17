//! Quantum Vault wallet core (M4, `docs/design/M4-key-bindings.md` §5).
//!
//! * [`SourceWallet`]: a Bitcoin / Ethereum / Solana wallet imported from its
//!   BIP-39 mnemonic (+ optional passphrase): standard derivation paths, addresses,
//!   and signatures in each chain's message format (BIP-137, EIP-191, Solana
//!   `signMessage`), exactly what `pallet-key-binding` verifies.
//! * [`PqWallet`]: the **independent** post-quantum binding key (dual ML-DSA-87 +
//!   SLH-DSA) with its own 24-word mnemonic, never derived from the source seed.
//!
//! Secrets live in zeroizing buffers and are never written anywhere by this crate.

use hmac::{Hmac, Mac};
use k256::ecdsa::SigningKey;
use qv_binding::{self as binding, Address, ClassicalSignature};
use qv_pq_crypto::{
	context,
	derive::SecretRoot,
	dual::{DualKeypair, DualPublicKey},
	SigAlgorithm,
};
use sha2::Sha512;
use zeroize::Zeroizing;

pub use qv_binding::{Chain, H256};

/// Hard junction of the binding key under its mnemonic.
pub const PQ_JUNCTION: &[u8] = b"quantum-vault/v1/binding-key";

type HmacSha512 = Hmac<Sha512>;

/// Bitcoin address kinds the wallet derives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BtcKind {
	/// BIP-84, `bc1q…`.
	P2wpkh,
	/// BIP-44, `1…`.
	P2pkh,
}

/// Derivation path of account `index` (address index for BTC/ETH, account for SOL).
pub fn path(chain: Chain, btc: BtcKind, index: u32) -> String {
	match (chain, btc) {
		(Chain::Bitcoin, BtcKind::P2wpkh) => format!("m/84'/0'/0'/0/{index}"),
		(Chain::Bitcoin, BtcKind::P2pkh) => format!("m/44'/0'/0'/0/{index}"),
		(Chain::Ethereum, _) => format!("m/44'/60'/0'/0/{index}"),
		(Chain::Solana, _) => format!("m/44'/501'/{index}'/0'"),
	}
}

fn parse_path(p: &str) -> Result<Vec<u32>, String> {
	let rest = p.strip_prefix("m/").ok_or("path must start with m/")?;
	rest.split('/')
		.map(|c| {
			let (n, hard) = match c.strip_suffix('\'') {
				Some(n) => (n, true),
				None => (c, false),
			};
			let n: u32 = n.parse().map_err(|_| format!("bad path component {c}"))?;
			Ok(if hard { n | 0x8000_0000 } else { n })
		})
		.collect()
}

fn hmac512(key: &[u8], data: &[u8]) -> Zeroizing<[u8; 64]> {
	let mut m = HmacSha512::new_from_slice(key).expect("any key length");
	m.update(data);
	Zeroizing::new(m.finalize().into_bytes().into())
}

/// BIP-32 secp256k1 private key at `path`.
pub fn bip32_secp256k1(seed: &[u8], path: &str) -> Result<SigningKey, String> {
	let i = hmac512(b"Bitcoin seed", seed);
	let mut key = SigningKey::from_slice(&i[..32]).map_err(|e| e.to_string())?;
	let mut chain = Zeroizing::new([0u8; 32]);
	chain.copy_from_slice(&i[32..]);
	for c in parse_path(path)? {
		let mut data = Zeroizing::new(Vec::with_capacity(37));
		if c & 0x8000_0000 != 0 {
			data.push(0);
			data.extend_from_slice(&key.to_bytes());
		} else {
			data.extend_from_slice(&key.verifying_key().to_encoded_point(true).as_bytes());
		}
		data.extend_from_slice(&c.to_be_bytes());
		let i = hmac512(chain.as_ref(), &data);
		let tweak = k256::NonZeroScalar::try_from(&i[..32]).map_err(|_| "invalid child key")?;
		let child = *key.as_nonzero_scalar().as_ref() + tweak.as_ref();
		key = SigningKey::from(Option::<k256::NonZeroScalar>::from(k256::NonZeroScalar::new(child)).ok_or("zero child key")?);
		chain.copy_from_slice(&i[32..]);
	}
	Ok(key)
}

/// SLIP-10 Ed25519 private key at `path` (hardened components only).
pub fn slip10_ed25519(seed: &[u8], path: &str) -> Result<ed25519_dalek::SigningKey, String> {
	let i = hmac512(b"ed25519 seed", seed);
	let (mut key, mut chain) = (Zeroizing::new([0u8; 32]), Zeroizing::new([0u8; 32]));
	key.copy_from_slice(&i[..32]);
	chain.copy_from_slice(&i[32..]);
	for c in parse_path(path)? {
		if c & 0x8000_0000 == 0 {
			return Err("SLIP-10 Ed25519 supports hardened derivation only".into())
		}
		let mut data = Zeroizing::new(Vec::with_capacity(37));
		data.push(0);
		data.extend_from_slice(key.as_ref());
		data.extend_from_slice(&c.to_be_bytes());
		let i = hmac512(chain.as_ref(), &data);
		key.copy_from_slice(&i[..32]);
		chain.copy_from_slice(&i[32..]);
	}
	Ok(ed25519_dalek::SigningKey::from_bytes(&key))
}

/// A key of the source wallet, ready to sign binding texts.
pub enum ClassicalKey {
	Secp256k1(SigningKey),
	Ed25519(ed25519_dalek::SigningKey),
}

/// One derived account of the source wallet.
pub struct SourceAccount {
	pub path: String,
	pub address: Address,
	key: ClassicalKey,
}

impl SourceAccount {
	/// Sign `text` the way the address's chain signs messages.
	pub fn sign(&self, text: &str) -> Result<ClassicalSignature, String> {
		match (&self.key, &self.address) {
			(ClassicalKey::Secp256k1(k), Address::BtcP2wpkh(_) | Address::BtcP2pkh(_)) => {
				let digest = binding::bitcoin_message_hash(text.as_bytes());
				let (sig, recid) = k.sign_prehash_recoverable(&digest).map_err(|e| e.to_string())?;
				let base = if matches!(self.address, Address::BtcP2wpkh(_)) { 39 } else { 31 };
				let mut out = [0u8; 65];
				out[0] = base + recid.to_byte();
				out[1..].copy_from_slice(&sig.to_bytes());
				Ok(ClassicalSignature::Bip137(out))
			},
			(ClassicalKey::Secp256k1(k), Address::Eth(_)) => {
				let digest = binding::ethereum_message_hash(text.as_bytes());
				let (sig, recid) = k.sign_prehash_recoverable(&digest).map_err(|e| e.to_string())?;
				let mut out = [0u8; 65];
				out[..64].copy_from_slice(&sig.to_bytes());
				out[64] = 27 + recid.to_byte();
				Ok(ClassicalSignature::Eip191(out))
			},
			(ClassicalKey::Ed25519(k), Address::Sol(_)) => {
				use ed25519_dalek::Signer;
				Ok(ClassicalSignature::Ed25519(k.sign(text.as_bytes()).to_bytes()))
			},
			_ => Err("key and address kinds differ".into()),
		}
	}
}

/// A Bitcoin / Ethereum / Solana wallet imported from its BIP-39 mnemonic.
pub struct SourceWallet {
	seed: Zeroizing<[u8; 64]>,
}

impl SourceWallet {
	pub fn from_mnemonic(phrase: &str, passphrase: &str) -> Result<Self, String> {
		let m = bip39::Mnemonic::parse_in(bip39::Language::English, phrase.trim())
			.map_err(|e| format!("invalid mnemonic: {e}"))?;
		Ok(SourceWallet { seed: Zeroizing::new(m.to_seed(passphrase)) })
	}

	/// The account at the standard path for `chain`, index `index`.
	pub fn account(&self, chain: Chain, btc: BtcKind, index: u32) -> Result<SourceAccount, String> {
		let path = path(chain, btc, index);
		let (address, key) = match chain {
			Chain::Bitcoin => {
				let k = bip32_secp256k1(self.seed.as_ref(), &path)?;
				let h = binding::hash160(k.verifying_key().to_encoded_point(true).as_bytes());
				let a = match btc {
					BtcKind::P2wpkh => Address::BtcP2wpkh(h),
					BtcKind::P2pkh => Address::BtcP2pkh(h),
				};
				(a, ClassicalKey::Secp256k1(k))
			},
			Chain::Ethereum => {
				let k = bip32_secp256k1(self.seed.as_ref(), &path)?;
				let xy = k.verifying_key().to_encoded_point(false);
				let h = binding::keccak_256(&xy.as_bytes()[1..]);
				let mut a = [0u8; 20];
				a.copy_from_slice(&h[12..]);
				(Address::Eth(a), ClassicalKey::Secp256k1(k))
			},
			Chain::Solana => {
				let k = slip10_ed25519(self.seed.as_ref(), &path)?;
				(Address::Sol(k.verifying_key().to_bytes()), ClassicalKey::Ed25519(k))
			},
		};
		Ok(SourceAccount { path, address, key })
	}
}

/// The independent post-quantum binding key, from its own 24-word mnemonic.
pub struct PqWallet {
	keypair: DualKeypair,
}

impl PqWallet {
	/// A new random mnemonic (256 bits of OS randomness, 24 words).
	pub fn generate_mnemonic() -> Result<Zeroizing<String>, String> {
		let mut entropy = Zeroizing::new([0u8; 32]);
		getrandom::getrandom(entropy.as_mut()).map_err(|e| e.to_string())?;
		let m = bip39::Mnemonic::from_entropy(entropy.as_ref()).map_err(|e| e.to_string())?;
		Ok(Zeroizing::new(m.to_string()))
	}

	pub fn from_mnemonic(phrase: &str, passphrase: &str) -> Result<Self, String> {
		let root = SecretRoot::from_mnemonic(phrase.trim(), passphrase).map_err(|e| format!("invalid mnemonic: {e:?}"))?;
		let keypair =
			DualKeypair::from_root(&root.derive_hard(PQ_JUNCTION), SigAlgorithm::MlDsa87).map_err(|e| format!("{e:?}"))?;
		Ok(PqWallet { keypair })
	}

	pub fn public(&self) -> &DualPublicKey {
		self.keypair.public()
	}

	pub fn public_bytes(&self) -> Vec<u8> {
		self.keypair.public().to_bytes()
	}

	/// Key identifier shown in the binding text (BLAKE2-256 of the public key).
	pub fn key_id(&self) -> H256 {
		binding::key_id(&self.public_bytes())
	}

	/// Dual signature under the key-binding context.
	pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
		Ok(self.keypair.sign(message, context::KEY_BINDING).map_err(|e| format!("{e:?}"))?.to_bytes())
	}
}

/// Parse an address as its chain writes it (`bc1q…`, `1…`, `0x…`, Solana base58).
pub fn parse_address(s: &str) -> Result<Address, String> {
	let s = s.trim();
	if let Some(h) = s.strip_prefix("0x") {
		let b: [u8; 20] = hex::decode(h).map_err(|e| e.to_string())?.try_into().map_err(|_| "20 bytes")?;
		return Ok(Address::Eth(b))
	}
	if s.to_ascii_lowercase().starts_with("bc1q") {
		let program = bech32_decode_v0(&s.to_ascii_lowercase())?;
		let a = Address::BtcP2wpkh(program);
		return (a.to_text() == s.to_ascii_lowercase()).then_some(a).ok_or_else(|| "bad bech32 checksum".into())
	}
	let raw = bs58::decode(s).into_vec().map_err(|e| e.to_string())?;
	match raw.len() {
		25 if raw[0] == 0 => {
			let mut h = [0u8; 20];
			h.copy_from_slice(&raw[1..21]);
			let a = Address::BtcP2pkh(h);
			(a.to_text() == s).then_some(a).ok_or_else(|| "bad base58check checksum".into())
		},
		32 => Ok(Address::Sol(raw.try_into().expect("32 bytes"))),
		_ => Err(format!("unsupported address {s} (P2WPKH, P2PKH, Ethereum or Solana)")),
	}
}

/// Parse a classical signature as wallets print it (base64 BIP-137, `0x` hex
/// EIP-191, base58 or hex Ed25519), tolerating console quoting.
pub fn parse_external_signature(address: &Address, s: &str) -> Result<ClassicalSignature, String> {
	use base64::Engine;
	// Tolerate what consoles print around a value: quotes, spaces, a trailing ';'.
	let s = s.trim().trim_end_matches(';').trim().trim_matches(|c| c == '"' || c == '\'' || c == '`').trim();
	let hex_of = |s: &str, bytes: usize| -> Result<Vec<u8>, String> {
		let h = s.strip_prefix("0x").unwrap_or(s);
		if h.len() != bytes * 2 {
			return Err(format!(
				"expected {} hex characters after 0x, got {} (pasted twice, or another value?)",
				bytes * 2,
				h.len()
			))
		}
		hex::decode(h).map_err(|e| e.to_string())
	};
	match address {
		Address::BtcP2wpkh(_) | Address::BtcP2pkh(_) => {
			let b = base64::engine::general_purpose::STANDARD.decode(s).map_err(|e| format!("base64: {e}"))?;
			Ok(ClassicalSignature::Bip137(b.try_into().map_err(|_| "BIP-137 signatures are 65 bytes")?))
		},
		Address::Eth(_) => {
			let b = hex_of(s, 65)?;
			Ok(ClassicalSignature::Eip191(b.try_into().map_err(|_| "EIP-191 signatures are 65 bytes")?))
		},
		Address::Sol(_) => {
			let b = if s.starts_with("0x") {
				hex_of(s, 64)?
			} else {
				bs58::decode(s).into_vec().map_err(|e| e.to_string())?
			};
			Ok(ClassicalSignature::Ed25519(b.try_into().map_err(|_| "Ed25519 signatures are 64 bytes")?))
		},
	}
}

fn bech32_decode_v0(s: &str) -> Result<[u8; 20], String> {
	const CHARSET: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
	let data = s.strip_prefix("bc1").ok_or("not a bc1 address")?;
	let values: Vec<u8> = data
		.chars()
		.map(|c| CHARSET.find(c).map(|i| i as u8).ok_or_else(|| format!("bad bech32 character {c}")))
		.collect::<Result<_, _>>()?;
	if values.len() < 7 || values[0] != 0 {
		return Err("not a segwit v0 address".into())
	}
	let (mut acc, mut bits, mut out) = (0u32, 0u32, Vec::new());
	for v in &values[1..values.len() - 6] {
		acc = (acc << 5) | *v as u32;
		bits += 5;
		if bits >= 8 {
			bits -= 8;
			out.push((acc >> bits) as u8);
		}
	}
	out.try_into().map_err(|_| "P2WPKH programs are 20 bytes".into())
}

#[cfg(test)]
mod tests {
	use super::*;

	/// The standard test mnemonic of the BIPs and of every wallet's test suite.
	const ABANDON: &str =
		"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

	#[test]
	fn standard_addresses_of_the_test_mnemonic() {
		let w = SourceWallet::from_mnemonic(ABANDON, "").unwrap();
		let addr = |c, k, i| w.account(c, k, i).unwrap().address.to_text();
		// BIP-84 test vectors.
		assert_eq!(addr(Chain::Bitcoin, BtcKind::P2wpkh, 0), "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu");
		assert_eq!(addr(Chain::Bitcoin, BtcKind::P2wpkh, 1), "bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g");
		// BIP-44 (legacy) first address.
		assert_eq!(addr(Chain::Bitcoin, BtcKind::P2pkh, 0), "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA");
		// Ethereum m/44'/60'/0'/0/0 (MetaMask, Ledger Live).
		assert_eq!(addr(Chain::Ethereum, BtcKind::P2wpkh, 0), "0x9858EfFD232B4033E47d90003D41EC34EcaEda94");
		// Solana m/44'/501'/0'/0' (Phantom, Solflare).
		assert_eq!(addr(Chain::Solana, BtcKind::P2wpkh, 0), "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk");
	}

	#[test]
	fn addresses_parse_back() {
		for s in [
			"bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
			"1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA",
			"0x9858EfFD232B4033E47d90003D41EC34EcaEda94",
			"HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk",
		] {
			let a = parse_address(s).unwrap();
			assert_eq!(a.to_text().to_lowercase(), s.to_lowercase());
		}
		assert!(parse_address("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyv").is_err(), "checksum");
		assert!(parse_address("1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabB").is_err(), "checksum");
	}

	#[test]
	fn the_post_quantum_key_is_independent_and_reproducible() {
		let words = PqWallet::generate_mnemonic().unwrap();
		assert_eq!(words.split(' ').count(), 24);
		let a = PqWallet::from_mnemonic(&words, "").unwrap();
		let b = PqWallet::from_mnemonic(&words, "").unwrap();
		assert_eq!(a.public_bytes(), b.public_bytes(), "the mnemonic restores the key");
		assert_eq!(a.public_bytes().len(), 2626);
		assert_ne!(a.public_bytes(), PqWallet::from_mnemonic(&words, "x").unwrap().public_bytes(), "passphrase");
		assert_ne!(a.public_bytes(), PqWallet::from_mnemonic(ABANDON, "").unwrap().public_bytes());
	}

	#[test]
	fn classical_signatures_verify_like_the_pallet_does() {
		let w = SourceWallet::from_mnemonic(ABANDON, "").unwrap();
		let text = "Quantum Vault key binding\ntest";
		for (c, k) in [
			(Chain::Bitcoin, BtcKind::P2wpkh),
			(Chain::Bitcoin, BtcKind::P2pkh),
			(Chain::Ethereum, BtcKind::P2wpkh),
			(Chain::Solana, BtcKind::P2wpkh),
		] {
			let acc = w.account(c, k, 0).unwrap();
			let sig = acc.sign(text).unwrap();
			assert_eq!(binding::pure::verify_classical(&acc.address, text, &sig), Ok(()), "{c:?} {k:?}");
			assert!(binding::pure::verify_classical(&acc.address, "another text", &sig).is_err());
			let other = w.account(c, k, 1).unwrap().address;
			assert!(binding::pure::verify_classical(&other, text, &sig).is_err());
		}
	}

	/// Signatures made by other software must verify too: web3.js's documented
	/// `accounts.sign("Some data", 0x4c08…2318)` example.
	#[test]
	fn eip191_vector_from_web3js() {
		let a = parse_address("0x2c7536E3605D9C16a7a3D7b1898e529396a65c23").unwrap();
		let sig: [u8; 65] = hex::decode(
			"b91467e570a6466aa9e9876cbcd013baba02900b8979d43fe208a4a4f339f5fd6007e74cd82e037b800186422fc2da167c747ef045e5d18a5f5d4300f8e1a0291c",
		)
		.unwrap()
		.try_into()
		.unwrap();
		assert_eq!(binding::pure::verify_classical(&a, "Some data", &ClassicalSignature::Eip191(sig)), Ok(()));
	}

	#[test]
	fn external_signatures_parse_in_wallet_formats() {
		use base64::Engine;
		let btc = parse_address("bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu").unwrap();
		let b64 = base64::engine::general_purpose::STANDARD.encode([39u8; 65]);
		assert!(matches!(parse_external_signature(&btc, &b64), Ok(ClassicalSignature::Bip137(_))));
		let eth = parse_address("0x9858EfFD232B4033E47d90003D41EC34EcaEda94").unwrap();
		assert!(matches!(parse_external_signature(&eth, &format!("0x{}", "11".repeat(65))), Ok(ClassicalSignature::Eip191(_))));
		let sol = parse_address("HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk").unwrap();
		let s58 = bs58::encode([5u8; 64]).into_string();
		assert!(matches!(parse_external_signature(&sol, &s58), Ok(ClassicalSignature::Ed25519(_))));
		assert!(parse_external_signature(&eth, "0x1234").is_err());
		// As a browser console prints it, with quotes; and pasted twice.
		let sig = format!("0x{}", "ab".repeat(65));
		assert!(matches!(parse_external_signature(&eth, &format!("'{sig}'")), Ok(ClassicalSignature::Eip191(_))));
		assert!(parse_external_signature(&eth, &format!("{sig}{sig}")).unwrap_err().contains("pasted twice"));
	}

	#[test]
	fn bip32_test_vector_1() {
		// BIP-32 test vector 1, chain m/0'/1/2'/2/1000000000: private key.
		let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
		let k = bip32_secp256k1(&seed, "m/0'/1/2'/2/1000000000").unwrap();
		assert_eq!(hex::encode(k.to_bytes()), "471b76e389e528d6de6d816857e012c5455051cad6660850e58372a6c3e6e7c8");
	}

	#[test]
	fn slip10_test_vector_1() {
		// SLIP-10 Ed25519 test vector 1, m/0'/1'/2'/2'/1000000000'.
		let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
		let k = slip10_ed25519(&seed, "m/0'/1'/2'/2'/1000000000'").unwrap();
		assert_eq!(hex::encode(k.to_bytes()), "8f94d394a8e8fd6b1bc2f3f49f5c47e385281d5c17e65324b0f62483e37e8793");
	}

	#[test]
	fn a_full_binding_signed_by_both_keys_verifies() {
		let w = SourceWallet::from_mnemonic(ABANDON, "").unwrap();
		let acc = w.account(Chain::Bitcoin, BtcKind::P2wpkh, 0).unwrap();
		let pq = PqWallet::from_mnemonic(&PqWallet::generate_mnemonic().unwrap(), "").unwrap();
		let b = binding::Binding {
			version: binding::VERSION,
			qv_genesis: H256::repeat_byte(7),
			address: acc.address,
			pq_public_key: pq.public_bytes().try_into().unwrap(),
			nonce: 0,
			anchors: vec![(1, 980_260, H256::repeat_byte(1))].try_into().unwrap(),
		};
		let text = b.text();
		assert!(text.contains("address: bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"), "{text}");
		assert!(text.contains("anchors: bitcoin 980260 0x0101"), "{text}");
		assert_eq!(binding::pure::verify_classical(&b.address, &text, &acc.sign(&text).unwrap()), Ok(()));
		assert!(binding::pure::verify_pq(&pq.public_bytes(), &b.pq_message(), &pq.sign(&b.pq_message()).unwrap()));
	}
}
