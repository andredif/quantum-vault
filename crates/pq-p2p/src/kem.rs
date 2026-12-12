//! Composite KEM `QvKem768h` = ML-KEM-768 (FIPS 203) + HQC-3 (draft FIPS 207).
//!
//! ```text
//! pk = ek_mlkem ‖ pk_hqc                       (1184 + 4514 bytes)
//! ct = ct_mlkem ‖ ct_hqc                       (1088 + 8978 bytes)
//! ss = KDF("quantum-vault/v1/p2p/kem-combiner", ss_mlkem, ss_hqc, ct, pk)   (32 bytes)
//! ```
//!
//! The shared secret stays secret as long as either ML-KEM-768 or HQC-3 is
//! secure (lattices vs. codes). Ciphertexts and public keys are bound into
//! the KDF, so the combiner does not rely on either KEM being
//! ciphertext-binding. X25519 is not part of this KEM: Noise mixes its DH
//! outputs into the same chaining key.
//!
//! Keys are ephemeral: one key pair per handshake, never stored.

use crate::{Error, check_len, random};
use hqc_kem::{Hqc192, Hqc192Params};
use ml_kem::{
    B32, DecapsulationKey, EncapsulationKey, MlKem768, Seed,
    kem::{Decapsulate, KeyExport},
};
use zeroize::Zeroizing;

/// Domain-separation label of the combiner KDF.
pub const COMBINER_LABEL: &[u8] = b"quantum-vault/v1/p2p/kem-combiner";
/// Name of the KEM in the Noise protocol name.
pub const KEM_NAME: &str = "QvKem768h";

/// ML-KEM-768 encapsulation key length.
pub const MLKEM768_EK_LEN: usize = 1184;
/// ML-KEM-768 ciphertext length.
pub const MLKEM768_CT_LEN: usize = 1088;
/// HQC-3 public key length.
pub const HQC3_PK_LEN: usize = 4514;
/// HQC-3 ciphertext length.
pub const HQC3_CT_LEN: usize = 8978;
const HQC3_MSG_LEN: usize = 24;
const HQC_SALT_LEN: usize = 16;

/// Composite public key length.
pub const PUBLIC_KEY_LEN: usize = MLKEM768_EK_LEN + HQC3_PK_LEN;
/// Composite ciphertext length.
pub const CIPHERTEXT_LEN: usize = MLKEM768_CT_LEN + HQC3_CT_LEN;
/// Shared secret length.
pub const SHARED_SECRET_LEN: usize = 32;
/// Seed length for deterministic key generation: 64 (ML-KEM d‖z) + 32 (HQC).
pub const KEYGEN_SEED_LEN: usize = 96;
/// Randomness consumed by one encapsulation: 32 (ML-KEM m) + 24 (HQC m) + 16 (HQC salt).
pub const ENCAPS_RAND_LEN: usize = 32 + HQC3_MSG_LEN + HQC_SALT_LEN;

/// 32-byte shared secret, zeroized on drop.
pub type SharedSecret = Zeroizing<[u8; SHARED_SECRET_LEN]>;

/// Ephemeral decapsulation key of the composite KEM. Both component keys
/// zeroize themselves on drop.
pub struct KemSecretKey {
    mlkem: DecapsulationKey<MlKem768>,
    hqc: hqc_kem::DecapsulationKey<Hqc192Params>,
    public: Vec<u8>,
}

impl KemSecretKey {
    /// Fresh key pair from the operating system's RNG.
    pub fn generate() -> Result<Self, Error> {
        Ok(Self::from_seed(&*random::<KEYGEN_SEED_LEN>()?))
    }

    /// Deterministic key pair (tests, known-answer vectors).
    pub fn from_seed(seed: &[u8; KEYGEN_SEED_LEN]) -> Self {
        let mut mlkem_seed = Seed::default();
        mlkem_seed.copy_from_slice(&seed[..64]);
        let mlkem = DecapsulationKey::<MlKem768>::from_seed(mlkem_seed);
        let hqc_seed: &[u8; 32] = seed[64..].try_into().expect("96 - 64 = 32");
        let (hqc_pk, hqc) = Hqc192::generate_key_deterministic(hqc_seed);

        let mut public = Vec::with_capacity(PUBLIC_KEY_LEN);
        public.extend_from_slice(&mlkem.encapsulation_key().to_bytes());
        public.extend_from_slice(hqc_pk.as_ref());
        debug_assert_eq!(public.len(), PUBLIC_KEY_LEN);
        Self { mlkem, hqc, public }
    }

    /// The composite public key `ek_mlkem ‖ pk_hqc`.
    pub fn public_key(&self) -> &[u8] {
        &self.public
    }

    /// Recover the shared secret. A tampered ciphertext does not fail: both
    /// KEMs use implicit rejection, so the result is an unrelated key and the
    /// Noise handshake fails at the next AEAD check.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<SharedSecret, Error> {
        check_len(ciphertext.len(), CIPHERTEXT_LEN)?;
        let (ct_m, ct_h) = ciphertext.split_at(MLKEM768_CT_LEN);
        let ct_m =
            ml_kem::Ciphertext::<MlKem768>::try_from(ct_m).map_err(|_| Error::MalformedFrame)?;
        let ct_h =
            hqc_kem::Ciphertext::<Hqc192Params>::try_from(ct_h).map_err(|_| Error::InvalidHqc)?;
        let ss_m = Zeroizing::new(self.mlkem.decapsulate(&ct_m));
        let ss_h = self.hqc.decapsulate(&ct_h);
        Ok(combine(&ss_m, ss_h.as_ref(), ciphertext, &self.public))
    }
}

/// Encapsulate to a peer's composite public key with fresh randomness.
/// Returns `(ciphertext, shared_secret)`.
pub fn encapsulate(public_key: &[u8]) -> Result<(Vec<u8>, SharedSecret), Error> {
    encapsulate_with(public_key, &*random::<ENCAPS_RAND_LEN>()?)
}

/// Deterministic encapsulation (tests, known-answer vectors). Never reuse
/// `rand` in production.
pub fn encapsulate_with(
    public_key: &[u8],
    rand: &[u8; ENCAPS_RAND_LEN],
) -> Result<(Vec<u8>, SharedSecret), Error> {
    check_len(public_key.len(), PUBLIC_KEY_LEN)?;
    let (ek_m, pk_h) = public_key.split_at(MLKEM768_EK_LEN);
    let ek_m =
        EncapsulationKey::<MlKem768>::new(ek_m.try_into().map_err(|_| Error::InvalidMlKemKey)?)
            .map_err(|_| Error::InvalidMlKemKey)?;
    let pk_h =
        hqc_kem::EncapsulationKey::<Hqc192Params>::try_from(pk_h).map_err(|_| Error::InvalidHqc)?;

    let m = B32::try_from(&rand[..32]).expect("32 bytes");
    let (ct_m, ss_m) = ek_m.encapsulate_deterministic(&m);
    let ss_m = Zeroizing::new(ss_m);
    let salt: &[u8; HQC_SALT_LEN] = rand[32 + HQC3_MSG_LEN..].try_into().expect("16 bytes");
    let (ct_h, ss_h) = pk_h
        .encapsulate_deterministic(&rand[32..32 + HQC3_MSG_LEN], salt)
        .map_err(|_| Error::InvalidHqc)?;

    let mut ciphertext = Vec::with_capacity(CIPHERTEXT_LEN);
    ciphertext.extend_from_slice(&ct_m);
    ciphertext.extend_from_slice(ct_h.as_ref());
    debug_assert_eq!(ciphertext.len(), CIPHERTEXT_LEN);
    let ss = combine(&ss_m, ss_h.as_ref(), &ciphertext, public_key);
    Ok((ciphertext, ss))
}

/// The combiner: `KDF(COMBINER_LABEL, ss_mlkem, ss_hqc, ct, pk)`, with the
/// length-prefixed SHAKE256 construction of `qv_pq_crypto::kdf`.
pub fn combine(
    ss_mlkem: &[u8],
    ss_hqc: &[u8],
    ciphertext: &[u8],
    public_key: &[u8],
) -> SharedSecret {
    qv_pq_crypto::kdf::kdf32(COMBINER_LABEL, &[ss_mlkem, ss_hqc, ciphertext, public_key])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha256_hex(data: &[u8]) -> String {
        use sha2::Digest;
        hex::encode(sha2::Sha256::digest(data))
    }

    #[test]
    fn sizes_match_the_design() {
        let sk = KemSecretKey::from_seed(&[1; KEYGEN_SEED_LEN]);
        assert_eq!(sk.public_key().len(), 5698);
        let (ct, _) = encapsulate(sk.public_key()).unwrap();
        assert_eq!(ct.len(), 10066);
    }

    #[test]
    fn round_trip() {
        let sk = KemSecretKey::generate().unwrap();
        let (ct, ss) = encapsulate(sk.public_key()).unwrap();
        assert_eq!(*sk.decapsulate(&ct).unwrap(), *ss);
    }

    #[test]
    fn fresh_keys_and_encapsulations_differ() {
        let a = KemSecretKey::generate().unwrap();
        let b = KemSecretKey::generate().unwrap();
        assert_ne!(a.public_key(), b.public_key());
        let (ct1, ss1) = encapsulate(a.public_key()).unwrap();
        let (ct2, ss2) = encapsulate(a.public_key()).unwrap();
        assert_ne!(ct1, ct2);
        assert_ne!(*ss1, *ss2);
    }

    #[test]
    fn both_components_feed_the_key() {
        let sk = KemSecretKey::from_seed(&[2; KEYGEN_SEED_LEN]);
        let (ct, ss) = encapsulate(sk.public_key()).unwrap();
        for pos in [
            10,
            MLKEM768_CT_LEN - 1,
            MLKEM768_CT_LEN,
            MLKEM768_CT_LEN + 4000,
            CIPHERTEXT_LEN - 1,
        ] {
            let mut bad = ct.clone();
            bad[pos] ^= 0x01;
            assert_ne!(
                *sk.decapsulate(&bad).unwrap(),
                *ss,
                "flip at {pos} kept the key"
            );
        }
    }

    #[test]
    fn combiner_binds_every_input() {
        let base = combine(&[1; 32], &[2; 32], b"ct", b"pk");
        assert_ne!(*base, *combine(&[9; 32], &[2; 32], b"ct", b"pk"));
        assert_ne!(*base, *combine(&[1; 32], &[9; 32], b"ct", b"pk"));
        assert_ne!(*base, *combine(&[1; 32], &[2; 32], b"cX", b"pk"));
        assert_ne!(*base, *combine(&[1; 32], &[2; 32], b"ct", b"pX"));
        // Length prefixes: moving a byte between fields changes the key.
        assert_ne!(
            *combine(b"ab", b"c", b"", b""),
            *combine(b"a", b"bc", b"", b"")
        );
    }

    #[test]
    fn ciphertext_for_another_key_gives_an_unrelated_secret() {
        let a = KemSecretKey::from_seed(&[3; KEYGEN_SEED_LEN]);
        let b = KemSecretKey::from_seed(&[4; KEYGEN_SEED_LEN]);
        let (ct, ss) = encapsulate(a.public_key()).unwrap();
        assert_ne!(*b.decapsulate(&ct).unwrap(), *ss);
    }

    #[test]
    fn wrong_lengths_are_rejected() {
        let sk = KemSecretKey::from_seed(&[5; KEYGEN_SEED_LEN]);
        let pk = sk.public_key();
        assert_eq!(
            encapsulate(&pk[..PUBLIC_KEY_LEN - 1]).unwrap_err(),
            Error::InvalidLength {
                expected: PUBLIC_KEY_LEN,
                got: PUBLIC_KEY_LEN - 1
            }
        );
        assert!(matches!(
            sk.decapsulate(&[0; 100]),
            Err(Error::InvalidLength { .. })
        ));
    }

    #[test]
    fn invalid_mlkem_key_is_rejected() {
        // FIPS 203 §7.2 input check: coefficients ≥ q are not a valid key.
        let sk = KemSecretKey::from_seed(&[6; KEYGEN_SEED_LEN]);
        let mut pk = sk.public_key().to_vec();
        pk[..MLKEM768_EK_LEN - 32].fill(0xFF);
        assert_eq!(encapsulate(&pk).unwrap_err(), Error::InvalidMlKemKey);
    }

    /// Wire-format regression vector. If this changes, the bytes on the wire
    /// changed (e.g. an `hqc-kem` update to the final FIPS 207 parameters):
    /// bump `PROTOCOL_VERSION` before shipping.
    #[test]
    fn known_answer_vector() {
        let sk = KemSecretKey::from_seed(&[7; KEYGEN_SEED_LEN]);
        let (ct, ss) = encapsulate_with(sk.public_key(), &[8; ENCAPS_RAND_LEN]).unwrap();
        assert_eq!(*sk.decapsulate(&ct).unwrap(), *ss);
        let got = (
            sha256_hex(sk.public_key()),
            sha256_hex(&ct),
            hex::encode(*ss),
        );
        println!("KAT pk={} ct={} ss={}", got.0, got.1, got.2);
        assert_eq!(got.0, KAT_PK_SHA256);
        assert_eq!(got.1, KAT_CT_SHA256);
        assert_eq!(got.2, KAT_SS);
    }

    const KAT_PK_SHA256: &str = "ecda02599db2e1a05683395b9b4bd745ddfde06ad94480ca1374d28d195cfaf6";
    const KAT_CT_SHA256: &str = "d6f323f444a583538e5824507a8925ce6766d887acb86b9d354f861ffbe2cbe2";
    const KAT_SS: &str = "e69acdab33f3916da98bb5ca8ee02ee5dfe095f4dca6f9dac684f45599738d51";
}
