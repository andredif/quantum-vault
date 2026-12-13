//! Keystore for post-quantum consensus keys.
//!
//! [`QvKeystore`] wraps the node's normal keystore (`LocalKeystore`) and adds
//! ML-DSA-87 consensus keys:
//!
//! * `insert` / `keys` / `has_keys` / `sign_with` handle ML-DSA-87 keys
//!   (recognised by their 2 592-byte public key) and route everything else to
//!   the inner keystore;
//! * signing picks the FIPS 204 context from the crypto id
//!   ([`crate::consensus::SCHEMES`]), so an Aura key can only produce block seals;
//! * keys are kept in memory and, if a directory is given, persisted as one
//!   file per key: `<hex key type><hex blake2_256(public)>`, containing the
//!   secret URI and the public key (mode 0600). The inner `LocalKeystore`
//!   cannot store them because its file names embed the whole public key, and
//!   5 KB of hex is longer than any file-system name limit.
//!
//! The node must use this keystore everywhere (consensus, RPC, session-key
//! generation) so that `author_insertKey`, `author_rotateKeys` and Aura see
//! the same keys.

use std::{collections::BTreeMap, path::PathBuf, sync::Arc};

use parking_lot::RwLock;
#[cfg(feature = "bandersnatch-experimental")]
use sp_core::bandersnatch;
#[cfg(feature = "bls-experimental")]
use sp_core::{bls381, ecdsa_bls381};
use sp_core::{
    crypto::{CryptoTypeId, KeyTypeId, Pair as _},
    ecdsa, ed25519, sr25519,
};
use sp_keystore::{Error, Keystore, KeystorePtr};

use crate::consensus::{ALGORITHM, PUBLIC_LEN, SCHEMES, attestation, block_seal};

/// ML-DSA-87 consensus key or dual checkpoint-attestation key.
fn is_pq(public: &[u8]) -> bool {
    public.len() == PUBLIC_LEN || public.len() == attestation::PUBLIC_LEN
}

/// The public key a secret URI derives, in the format of `public` (single or dual).
fn derive_public(suri: &str, public_len: usize) -> Result<Vec<u8>, String> {
    if public_len == attestation::PUBLIC_LEN {
        Ok(attestation::keypair_from_suri(suri)?.public().to_bytes())
    } else {
        Ok(block_seal::Pair::from_string(suri, None)
            .map_err(|e| format!("{e:?}"))?
            .public()
            .as_ref()
            .to_vec())
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct KeyFile {
    key_type: String,
    public: String,
    suri: String,
}

/// Keystore with ML-DSA-87 consensus key support. See the module docs.
pub struct QvKeystore {
    inner: KeystorePtr,
    pq: RwLock<BTreeMap<(KeyTypeId, Vec<u8>), String>>,
    dir: Option<PathBuf>,
}

impl QvKeystore {
    /// Wrap `inner`. If `dir` is given, ML-DSA keys are loaded from and saved to it.
    pub fn open(inner: KeystorePtr, dir: Option<PathBuf>) -> std::io::Result<Self> {
        let mut keys = BTreeMap::new();
        if let Some(dir) = &dir {
            std::fs::create_dir_all(dir)?;
            for entry in std::fs::read_dir(dir)? {
                let path = entry?.path();
                if !path.is_file() {
                    continue;
                }
                let file: KeyFile = match std::fs::read(&path)
                    .ok()
                    .and_then(|b| serde_json::from_slice(&b).ok())
                {
                    Some(f) => f,
                    None => {
                        log::warn!(target: "qv-keystore", "skipping unreadable key file {path:?}");
                        continue;
                    }
                };
                let (Ok(kt), Ok(public)) = (hex::decode(&file.key_type), hex::decode(&file.public))
                else {
                    continue;
                };
                let Ok(kt): Result<[u8; 4], _> = kt.try_into() else {
                    continue;
                };
                // Never trust the stored public key: re-derive it from the secret.
                match derive_public(&file.suri, public.len()) {
                    Ok(derived) if derived == public => {
                        keys.insert((KeyTypeId(kt), public), file.suri);
                    }
                    _ => {
                        log::warn!(target: "qv-keystore", "key file {path:?} does not match its public key")
                    }
                }
            }
        }
        Ok(Self {
            inner,
            pq: RwLock::new(keys),
            dir,
        })
    }

    /// Convenience: wrap and return as a [`KeystorePtr`].
    pub fn open_ptr(inner: KeystorePtr, dir: Option<PathBuf>) -> std::io::Result<KeystorePtr> {
        Ok(Arc::new(Self::open(inner, dir)?))
    }

    fn insert_pq(&self, key_type: KeyTypeId, suri: &str, public: &[u8]) -> Result<(), String> {
        if derive_public(suri, public.len())? != public {
            return Err("secret URI does not derive the given public key".into());
        }
        if let Some(dir) = &self.dir {
            let file = KeyFile {
                key_type: hex::encode(key_type.0),
                public: hex::encode(public),
                suri: suri.to_string(),
            };
            let name = format!(
                "{}{}",
                hex::encode(key_type.0),
                hex::encode(<blake2::Blake2b256 as blake2::Digest>::digest(public))
            );
            let path = dir.join(name);
            std::fs::write(&path, serde_json::to_vec(&file).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
            }
        }
        self.pq
            .write()
            .insert((key_type, public.to_vec()), suri.to_string());
        Ok(())
    }

    /// Dual (ML-DSA-87 + SLH-DSA) signature with an attestation key; ~0.6 s.
    fn sign_dual(
        &self,
        key_type: KeyTypeId,
        public: &[u8],
        msg: &[u8],
    ) -> Result<Option<Vec<u8>>, Error> {
        let Some(suri) = self.pq.read().get(&(key_type, public.to_vec())).cloned() else {
            return Ok(None);
        };
        let keypair = attestation::keypair_from_suri(&suri).map_err(Error::Other)?;
        if keypair.public().to_bytes() != public {
            return Err(Error::Other(
                "stored key does not match its public key".into(),
            ));
        }
        let sig = keypair
            .sign(msg, attestation::CONTEXT)
            .map_err(|e| Error::Other(format!("dual signing failed: {e}")))?;
        Ok(Some(sig.to_bytes()))
    }

    fn sign_pq(
        &self,
        key_type: KeyTypeId,
        public: &[u8],
        msg: &[u8],
        context: &[u8],
    ) -> Result<Option<Vec<u8>>, Error> {
        let Some(suri) = self.pq.read().get(&(key_type, public.to_vec())).cloned() else {
            return Ok(None);
        };
        let pair = block_seal::Pair::from_string(&suri, None)
            .map_err(|_| Error::Other("stored secret URI is invalid".into()))?;
        let secret: [u8; 32] = pair
            .to_raw_vec()
            .try_into()
            .map_err(|_| Error::Other("unexpected secret length".into()))?;
        let keypair = qv_pq_crypto::SecretRoot::from_secret(secret).keypair(ALGORITHM);
        if keypair.public().raw() != public {
            return Err(Error::Other(
                "stored key does not match its public key".into(),
            ));
        }
        let sig = keypair
            .sign(msg, context)
            .map_err(|e| Error::Other(format!("ML-DSA signing failed: {e}")))?;
        Ok(Some(sig.raw().to_vec()))
    }
}

impl Keystore for QvKeystore {
    // ---- Quantum Vault overrides -------------------------------------------------

    fn insert(&self, key_type: KeyTypeId, suri: &str, public: &[u8]) -> Result<(), ()> {
        if is_pq(public) {
            self.insert_pq(key_type, suri, public).map_err(|e| {
                log::warn!(target: "qv-keystore", "rejected ML-DSA key insert: {e}");
            })
        } else {
            self.inner.insert(key_type, suri, public)
        }
    }

    fn keys(&self, key_type: KeyTypeId) -> Result<Vec<Vec<u8>>, Error> {
        let mut keys = self.inner.keys(key_type)?;
        keys.extend(
            self.pq
                .read()
                .keys()
                .filter(|(kt, _)| *kt == key_type)
                .map(|(_, pk)| pk.clone()),
        );
        Ok(keys)
    }

    fn has_keys(&self, public_keys: &[(Vec<u8>, KeyTypeId)]) -> bool {
        let pq = self.pq.read();
        public_keys.iter().all(|(pk, kt)| {
            if is_pq(pk) {
                pq.contains_key(&(*kt, pk.clone()))
            } else {
                self.inner.has_keys(&[(pk.clone(), *kt)])
            }
        })
    }

    fn sign_with(
        &self,
        id: KeyTypeId,
        crypto_id: CryptoTypeId,
        public: &[u8],
        msg: &[u8],
    ) -> Result<Option<Vec<u8>>, Error> {
        if crypto_id == attestation::CRYPTO_ID {
            return if public.len() == attestation::PUBLIC_LEN {
                self.sign_dual(id, public, msg)
            } else {
                Ok(None)
            };
        }
        match SCHEMES.iter().find(|(cid, _)| *cid == crypto_id) {
            Some((_, context)) if public.len() == PUBLIC_LEN => {
                self.sign_pq(id, public, msg, context)
            }
            Some(_) => Ok(None),
            None => self.inner.sign_with(id, crypto_id, public, msg),
        }
    }

    // ---- Delegated to the inner (classical) keystore -----------------------------

    fn sr25519_public_keys(&self, key_type: KeyTypeId) -> Vec<sr25519::Public> {
        self.inner.sr25519_public_keys(key_type)
    }

    fn sr25519_generate_new(
        &self,
        key_type: KeyTypeId,
        seed: Option<&str>,
    ) -> Result<sr25519::Public, Error> {
        self.inner.sr25519_generate_new(key_type, seed)
    }

    fn sr25519_sign(
        &self,
        key_type: KeyTypeId,
        public: &sr25519::Public,
        msg: &[u8],
    ) -> Result<Option<sr25519::Signature>, Error> {
        self.inner.sr25519_sign(key_type, public, msg)
    }

    fn sr25519_vrf_sign(
        &self,
        key_type: KeyTypeId,
        public: &sr25519::Public,
        data: &sr25519::vrf::VrfSignData,
    ) -> Result<Option<sr25519::vrf::VrfSignature>, Error> {
        self.inner.sr25519_vrf_sign(key_type, public, data)
    }

    fn sr25519_vrf_pre_output(
        &self,
        key_type: KeyTypeId,
        public: &sr25519::Public,
        input: &sr25519::vrf::VrfInput,
    ) -> Result<Option<sr25519::vrf::VrfPreOutput>, Error> {
        self.inner.sr25519_vrf_pre_output(key_type, public, input)
    }

    fn ed25519_public_keys(&self, key_type: KeyTypeId) -> Vec<ed25519::Public> {
        self.inner.ed25519_public_keys(key_type)
    }

    fn ed25519_generate_new(
        &self,
        key_type: KeyTypeId,
        seed: Option<&str>,
    ) -> Result<ed25519::Public, Error> {
        self.inner.ed25519_generate_new(key_type, seed)
    }

    fn ed25519_sign(
        &self,
        key_type: KeyTypeId,
        public: &ed25519::Public,
        msg: &[u8],
    ) -> Result<Option<ed25519::Signature>, Error> {
        self.inner.ed25519_sign(key_type, public, msg)
    }

    fn ecdsa_public_keys(&self, key_type: KeyTypeId) -> Vec<ecdsa::Public> {
        self.inner.ecdsa_public_keys(key_type)
    }

    fn ecdsa_generate_new(
        &self,
        key_type: KeyTypeId,
        seed: Option<&str>,
    ) -> Result<ecdsa::Public, Error> {
        self.inner.ecdsa_generate_new(key_type, seed)
    }

    fn ecdsa_sign(
        &self,
        key_type: KeyTypeId,
        public: &ecdsa::Public,
        msg: &[u8],
    ) -> Result<Option<ecdsa::Signature>, Error> {
        self.inner.ecdsa_sign(key_type, public, msg)
    }

    fn ecdsa_sign_prehashed(
        &self,
        key_type: KeyTypeId,
        public: &ecdsa::Public,
        msg: &[u8; 32],
    ) -> Result<Option<ecdsa::Signature>, Error> {
        self.inner.ecdsa_sign_prehashed(key_type, public, msg)
    }

    #[cfg(feature = "bandersnatch-experimental")]
    fn bandersnatch_public_keys(&self, key_type: KeyTypeId) -> Vec<bandersnatch::Public> {
        self.inner.bandersnatch_public_keys(key_type)
    }

    #[cfg(feature = "bandersnatch-experimental")]
    fn bandersnatch_generate_new(
        &self,
        key_type: KeyTypeId,
        seed: Option<&str>,
    ) -> Result<bandersnatch::Public, Error> {
        self.inner.bandersnatch_generate_new(key_type, seed)
    }

    #[cfg(feature = "bandersnatch-experimental")]
    fn bandersnatch_sign(
        &self,
        key_type: KeyTypeId,
        public: &bandersnatch::Public,
        msg: &[u8],
    ) -> Result<Option<bandersnatch::Signature>, Error> {
        self.inner.bandersnatch_sign(key_type, public, msg)
    }

    #[cfg(feature = "bandersnatch-experimental")]
    fn bandersnatch_vrf_sign(
        &self,
        key_type: KeyTypeId,
        public: &bandersnatch::Public,
        input: &bandersnatch::vrf::VrfSignData,
    ) -> Result<Option<bandersnatch::vrf::VrfSignature>, Error> {
        self.inner.bandersnatch_vrf_sign(key_type, public, input)
    }

    #[cfg(feature = "bandersnatch-experimental")]
    fn bandersnatch_vrf_pre_output(
        &self,
        key_type: KeyTypeId,
        public: &bandersnatch::Public,
        input: &bandersnatch::vrf::VrfInput,
    ) -> Result<Option<bandersnatch::vrf::VrfPreOutput>, Error> {
        self.inner
            .bandersnatch_vrf_pre_output(key_type, public, input)
    }

    #[cfg(feature = "bandersnatch-experimental")]
    fn bandersnatch_ring_vrf_sign(
        &self,
        key_type: KeyTypeId,
        public: &bandersnatch::Public,
        input: &bandersnatch::vrf::VrfSignData,
        prover: &bandersnatch::ring_vrf::RingProver,
    ) -> Result<Option<bandersnatch::ring_vrf::RingVrfSignature>, Error> {
        self.inner
            .bandersnatch_ring_vrf_sign(key_type, public, input, prover)
    }

    #[cfg(feature = "bls-experimental")]
    fn bls381_public_keys(&self, id: KeyTypeId) -> Vec<bls381::Public> {
        self.inner.bls381_public_keys(id)
    }

    #[cfg(feature = "bls-experimental")]
    fn ecdsa_bls381_public_keys(&self, id: KeyTypeId) -> Vec<ecdsa_bls381::Public> {
        self.inner.ecdsa_bls381_public_keys(id)
    }

    #[cfg(feature = "bls-experimental")]
    fn bls381_generate_new(
        &self,
        key_type: KeyTypeId,
        seed: Option<&str>,
    ) -> Result<bls381::Public, Error> {
        self.inner.bls381_generate_new(key_type, seed)
    }

    #[cfg(feature = "bls-experimental")]
    fn ecdsa_bls381_generate_new(
        &self,
        key_type: KeyTypeId,
        seed: Option<&str>,
    ) -> Result<ecdsa_bls381::Public, Error> {
        self.inner.ecdsa_bls381_generate_new(key_type, seed)
    }

    #[cfg(feature = "bls-experimental")]
    fn bls381_sign(
        &self,
        key_type: KeyTypeId,
        public: &bls381::Public,
        msg: &[u8],
    ) -> Result<Option<bls381::Signature>, Error> {
        self.inner.bls381_sign(key_type, public, msg)
    }

    #[cfg(feature = "bls-experimental")]
    fn bls381_generate_proof_of_possession(
        &self,
        key_type: KeyTypeId,
        public: &bls381::Public,
        owner: &[u8],
    ) -> Result<Option<bls381::ProofOfPossession>, Error> {
        self.inner
            .bls381_generate_proof_of_possession(key_type, public, owner)
    }

    #[cfg(feature = "bls-experimental")]
    fn ecdsa_bls381_sign(
        &self,
        key_type: KeyTypeId,
        public: &ecdsa_bls381::Public,
        msg: &[u8],
    ) -> Result<Option<ecdsa_bls381::Signature>, Error> {
        self.inner.ecdsa_bls381_sign(key_type, public, msg)
    }

    #[cfg(feature = "bls-experimental")]
    fn ecdsa_bls381_sign_with_keccak256(
        &self,
        key_type: KeyTypeId,
        public: &ecdsa_bls381::Public,
        msg: &[u8],
    ) -> Result<Option<ecdsa_bls381::Signature>, Error> {
        self.inner
            .ecdsa_bls381_sign_with_keccak256(key_type, public, msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sp_application_crypto::RuntimeAppPublic;
    use sp_core::crypto::key_types::AURA;
    use sp_keystore::testing::MemoryKeystore;

    fn alice() -> block_seal::Pair {
        block_seal::Pair::from_string("//Alice", None).unwrap()
    }

    fn ks(dir: Option<PathBuf>) -> QvKeystore {
        QvKeystore::open(Arc::new(MemoryKeystore::new()), dir).unwrap()
    }

    #[test]
    fn insert_list_and_sign() {
        let ks = ks(None);
        let p = alice();
        assert!(!ks.has_keys(&[(p.public().0.to_vec(), AURA)]));
        ks.insert(AURA, "//Alice", p.public().as_ref()).unwrap();
        assert!(ks.has_keys(&[(p.public().0.to_vec(), AURA)]));
        assert_eq!(ks.keys(AURA).unwrap(), vec![p.public().0.to_vec()]);

        let sig = ks
            .sign_with(AURA, block_seal::CRYPTO_ID, p.public().as_ref(), b"hash")
            .unwrap()
            .unwrap();
        let sig = block_seal::Signature::try_from(&sig[..]).unwrap();
        assert!(block_seal::Pair::verify(&sig, b"hash", &p.public()));
    }

    #[test]
    fn attestation_keys_are_dual_separate_from_consensus_keys_and_persist() {
        let dir = std::env::temp_dir().join(format!("qv-ks-att-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ks = ks(Some(dir.clone()));
        let kp = attestation::keypair_from_suri("//Alice").unwrap();
        let public = kp.public().to_bytes();
        assert_eq!(public.len(), attestation::PUBLIC_LEN);
        // Not the Aura key of the same URI.
        assert_ne!(&public[1..2593], alice().public().as_ref());
        ks.insert(attestation::KEY_TYPE, "//Alice", &public)
            .unwrap();
        assert!(ks.insert(attestation::KEY_TYPE, "//Bob", &public).is_err());

        let sig = ks
            .sign_with(
                attestation::KEY_TYPE,
                attestation::CRYPTO_ID,
                &public,
                b"statement",
            )
            .unwrap()
            .unwrap();
        assert_eq!(sig.len(), attestation::SIGNATURE_LEN);
        assert!(attestation::verify(&public, b"statement", &sig));
        assert!(!attestation::verify(&public, b"other", &sig));
        // Each half alone, or a single-scheme crypto id, does not produce a signature.
        assert_eq!(
            ks.sign_with(attestation::KEY_TYPE, block_seal::CRYPTO_ID, &public, b"x")
                .unwrap(),
            None
        );
        // A tampered SLH-DSA half fails although the ML-DSA half is intact.
        let mut bad = sig.clone();
        bad[attestation::SIGNATURE_LEN - 10] ^= 1;
        assert!(!attestation::verify(&public, b"statement", &bad));

        // Reloaded from disk.
        let reopened = ks_dir(dir.clone());
        assert_eq!(reopened.keys(attestation::KEY_TYPE).unwrap(), vec![public]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn ks_dir(dir: PathBuf) -> QvKeystore {
        QvKeystore::open(Arc::new(MemoryKeystore::new()), Some(dir)).unwrap()
    }

    #[test]
    fn wrong_suri_for_public_is_rejected() {
        let ks = ks(None);
        let bob = block_seal::Pair::from_string("//Bob", None).unwrap();
        assert!(ks.insert(AURA, "//Alice", bob.public().as_ref()).is_err());
        assert!(ks.keys(AURA).unwrap().is_empty());
    }

    #[test]
    fn unknown_key_signs_nothing() {
        let ks = ks(None);
        let p = alice();
        assert_eq!(
            ks.sign_with(AURA, block_seal::CRYPTO_ID, p.public().as_ref(), b"h")
                .unwrap(),
            None
        );
    }

    #[test]
    fn classical_keys_still_work() {
        let ks = ks(None);
        let pk = ks.sr25519_generate_new(AURA, Some("//Alice")).unwrap();
        assert!(ks.has_keys(&[(pk.0.to_vec(), AURA)]));
        let sig = ks.sign_with(AURA, sr25519::CRYPTO_ID, &pk.0, b"m").unwrap();
        assert!(sig.is_some());
    }

    #[test]
    fn keystore_signing_is_deterministic_and_scheme_bound() {
        use sp_core::crypto::key_types::GRANDPA;
        let ks = ks(None);
        let p = crate::consensus::finality_vote::Pair::from_string("//Alice", None).unwrap();
        ks.insert(GRANDPA, "//Alice", p.public().as_ref()).unwrap();
        let id = crate::consensus::finality_vote::CRYPTO_ID;
        let a = ks
            .sign_with(GRANDPA, id, p.public().as_ref(), b"vote")
            .unwrap()
            .unwrap();
        let b = ks
            .sign_with(GRANDPA, id, p.public().as_ref(), b"vote")
            .unwrap()
            .unwrap();
        assert_eq!(a, b, "GRANDPA needs stable signatures");
        let sig = crate::consensus::finality_vote::Signature::try_from(&a[..]).unwrap();
        assert!(crate::consensus::finality_vote::Pair::verify(
            &sig,
            b"vote",
            &p.public()
        ));
        // The key is registered for GRANDPA only: no Aura seal can be produced with it.
        assert_eq!(
            ks.sign_with(AURA, block_seal::CRYPTO_ID, p.public().as_ref(), b"vote")
                .unwrap(),
            None
        );
    }

    #[test]
    fn keys_persist_across_restarts() {
        let dir = std::env::temp_dir().join(format!("qv-ks-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let p = alice();
        ks(Some(dir.clone()))
            .insert(AURA, "//Alice", p.public().as_ref())
            .unwrap();
        let reopened = ks(Some(dir.clone()));
        assert!(reopened.has_keys(&[(p.public().0.to_vec(), AURA)]));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn runtime_side_generate_and_sign_through_keystore_ext() {
        use sp_keystore::KeystoreExt;
        let ks: KeystorePtr = Arc::new(ks(None));
        let mut ext = sp_io::TestExternalities::default();
        ext.register_extension(KeystoreExt(ks.clone()));
        ext.execute_with(|| {
            // What `SessionKeys::generate` does inside the runtime.
            let public = crate::aura::Public::generate_pair(Some(b"//Alice".to_vec()));
            assert_eq!(AsRef::<[u8]>::as_ref(&public), &alice().public().0[..]);
            assert_eq!(crate::aura::Public::all(), vec![public.clone()]);
            let sig = public.sign(&b"hash").unwrap();
            assert!(public.verify(&b"hash", &sig));
            // A random key also works.
            let random = crate::aura::Public::generate_pair(None);
            assert_ne!(random, public);
        });
        assert_eq!(ks.keys(AURA).unwrap().len(), 2);
    }
}
