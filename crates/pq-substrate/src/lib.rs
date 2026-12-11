//! # qv-pq-substrate
//!
//! Substrate glue for Quantum Vault post-quantum signatures.
//!
//! * [`host::qv_crypto`]: a runtime interface (host function). Signature
//!   verification runs natively in the node instead of inside the Wasm
//!   runtime. The node must register [`host::qv_crypto::HostFunctions`] in its
//!   executor.
//! * [`QvSignature`]: the runtime's `Signature` type. Post-quantum public keys
//!   are too large to be account ids, so the signature **carries the public
//!   key** and verification checks `account_id(public key) == signer`.
//! * [`QvSigner`]: the `Verify::Signer`, mapping a public key to its
//!   `AccountId32` with [`qv_pq_crypto::account_id`].
//!
//! Extrinsic signatures are always verified under
//! [`qv_pq_crypto::context::TRANSACTION`].

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

use alloc::vec::Vec;

use codec::{Decode, DecodeWithMemTracking, Encode};
use qv_pq_crypto::{PublicKey, account_id, context};
use scale_info::TypeInfo;
use sp_runtime::{
    AccountId32,
    traits::{IdentifyAccount, Lazy, Verify},
};

pub use qv_pq_crypto;

/// Host functions.
pub mod host {
    use alloc::vec::Vec;
    use sp_core::crypto::KeyTypeId;
    #[cfg(not(substrate_runtime))]
    use sp_externalities::ExternalitiesExt;
    use sp_runtime_interface::{
        pass_by::{
            AllocateAndReturnByCodec, PassFatPointerAndDecode, PassFatPointerAndRead,
            PassPointerAndReadCopy,
        },
        runtime_interface,
    };

    /// Post-quantum crypto host functions.
    ///
    /// **Consensus-critical:** every node must run the same implementation.
    /// Never change the behaviour of an existing function; add a new version.
    #[runtime_interface]
    pub trait QvCrypto {
        /// Verify a Quantum Vault signature.
        ///
        /// `public_key` and `signature` are wire encodings (`algorithm id ‖ raw`).
        /// Returns `true` only if both decode and the signature is valid for
        /// `message` under `context`.
        fn verify(
            public_key: PassFatPointerAndRead<&[u8]>,
            message: PassFatPointerAndRead<&[u8]>,
            context: PassFatPointerAndRead<&[u8]>,
            signature: PassFatPointerAndRead<&[u8]>,
        ) -> bool {
            let Ok(pk) = qv_pq_crypto::PublicKey::from_bytes(public_key) else {
                return false;
            };
            let Ok(sig) = qv_pq_crypto::Signature::from_bytes(signature) else {
                return false;
            };
            pk.verify(message, context, &sig).is_ok()
        }

        /// ML-DSA-87 consensus public keys of `key_type` held by the node's keystore.
        fn keystore_public_keys(
            &mut self,
            key_type: PassPointerAndReadCopy<KeyTypeId, 4>,
        ) -> AllocateAndReturnByCodec<Vec<Vec<u8>>> {
            self.extension::<sp_keystore::KeystoreExt>()
                .expect("No `keystore` associated for the current context!")
                .keys(key_type)
                .unwrap_or_default()
                .into_iter()
                .filter(|k| k.len() == crate::consensus::PUBLIC_LEN)
                .collect()
        }

        /// Generate (or derive from the UTF-8 secret URI `seed`) an ML-DSA-87
        /// consensus key, store it in the keystore under `key_type` and return
        /// its raw public key.
        fn keystore_generate(
            &mut self,
            key_type: PassPointerAndReadCopy<KeyTypeId, 4>,
            seed: PassFatPointerAndDecode<Option<Vec<u8>>>,
        ) -> AllocateAndReturnByCodec<Vec<u8>> {
            use sp_core::crypto::Pair as _;
            let suri = match seed {
                Some(s) => alloc::string::String::from_utf8(s).expect("Seed is valid utf8!"),
                None => {
                    let (_, seed) = crate::consensus::block_seal::Pair::generate();
                    alloc::format!("0x{}", sp_core::hexdisplay::HexDisplay::from(&seed))
                }
            };
            let pair = crate::consensus::block_seal::Pair::from_string(&suri, None)
                .expect("valid secret URI");
            let public = pair.public();
            self.extension::<sp_keystore::KeystoreExt>()
                .expect("No `keystore` associated for the current context!")
                .insert(key_type, &suri, public.as_ref())
                .expect(
                    "keystore accepts ML-DSA-87 keys (is the Quantum Vault keystore installed?)",
                );
            public.0.to_vec()
        }

        /// Sign `msg` with the consensus key `public` of `key_type`, scheme `crypto_id`.
        /// Returns the raw signature, or `None` if the key is not in the keystore.
        fn keystore_sign(
            &mut self,
            key_type: PassPointerAndReadCopy<KeyTypeId, 4>,
            crypto_id: PassFatPointerAndRead<&[u8]>,
            public: PassFatPointerAndRead<&[u8]>,
            msg: PassFatPointerAndRead<&[u8]>,
        ) -> AllocateAndReturnByCodec<Option<Vec<u8>>> {
            let crypto_id: [u8; 4] = crypto_id.try_into().ok()?;
            self.extension::<sp_keystore::KeystoreExt>()
                .expect("No `keystore` associated for the current context!")
                .sign_with(
                    key_type,
                    sp_core::crypto::CryptoTypeId(crypto_id),
                    public,
                    msg,
                )
                .ok()
                .flatten()
        }
    }
}

pub mod consensus;
#[cfg(feature = "std")]
pub mod keystore;

/// Aura and GRANDPA authority keys (ML-DSA-87).
pub use consensus::{aura, grandpa};

/// Well-known **development** accounts. Their secret keys are public: never use them
/// outside local dev/test chains.
pub mod dev {
    use super::*;
    use qv_pq_crypto::{Keypair, SecretRoot, SigAlgorithm};

    /// The standard Substrate development mnemonic, reused so tooling feels familiar.
    /// The derived keys differ from Substrate's sr25519 ones (different derivation and algorithm).
    pub const DEV_PHRASE: &str =
        "bottom drive obey lake curtain smoke basket hold race lonely fit walk";

    /// Names of the development accounts (derivation path `//<name>`).
    pub const NAMES: [&str; 6] = ["Alice", "Bob", "Charlie", "Dave", "Eve", "Ferdie"];

    /// ML-DSA-65 keypair of a development account.
    pub fn keypair(name: &str) -> Keypair {
        keypair_with(name, SigAlgorithm::MlDsa65)
    }

    /// Keypair of a development account for a given account algorithm.
    pub fn keypair_with(name: &str, algorithm: SigAlgorithm) -> Keypair {
        let mut path = alloc::string::String::from("//");
        path.push_str(name);
        SecretRoot::from_mnemonic(DEV_PHRASE, "")
            .and_then(|root| root.derive_path(&path))
            .expect("dev phrase and paths are valid; qed")
            .keypair(algorithm)
    }

    /// Account id of a development account (ML-DSA-65).
    pub fn account(name: &str) -> AccountId32 {
        account_with(name, SigAlgorithm::MlDsa65)
    }

    /// Account id of a development account for a given account algorithm.
    pub fn account_with(name: &str, algorithm: SigAlgorithm) -> AccountId32 {
        QvSigner::from(keypair_with(name, algorithm).public()).into_account()
    }

    /// Every account endowed by the dev/local presets: each name with ML-DSA-65
    /// and with ML-DSA-87 (the latter is the worst case used by `benchmark overhead`).
    pub fn endowed_accounts() -> alloc::vec::Vec<AccountId32> {
        [SigAlgorithm::MlDsa65, SigAlgorithm::MlDsa87]
            .iter()
            .flat_map(|alg| NAMES.iter().map(move |n| account_with(n, *alg)))
            .collect()
    }
}

const INVALID_SIGNER_DOMAIN: &[u8] = b"quantum-vault/v1/invalid-signer";

/// The signer of an extrinsic: a post-quantum public key in wire encoding.
#[derive(
    Clone, Eq, PartialEq, Ord, PartialOrd, Encode, Decode, DecodeWithMemTracking, TypeInfo, Debug,
)]
pub struct QvSigner(pub Vec<u8>);

impl From<&PublicKey> for QvSigner {
    fn from(pk: &PublicKey) -> Self {
        Self(pk.to_bytes())
    }
}

impl IdentifyAccount for QvSigner {
    type AccountId = AccountId32;

    /// `account_id(public key)`. Bytes that are not a valid public key map to
    /// an id under a separate domain, which no valid key can produce.
    fn into_account(self) -> AccountId32 {
        match PublicKey::from_bytes(&self.0) {
            Ok(pk) => AccountId32::new(account_id(&pk)),
            Err(_) => {
                let mut data = INVALID_SIGNER_DOMAIN.to_vec();
                data.extend_from_slice(&self.0);
                use blake2::{Blake2b256, Digest};
                AccountId32::new(Blake2b256::digest(&data).into())
            }
        }
    }
}

/// Extrinsic signature: the signer's public key plus the post-quantum signature
/// (both in wire encoding).
///
/// Size: about 5.3 KB for ML-DSA-65 (1 953 B key + 3 310 B signature + SCALE prefixes).
#[derive(Clone, Eq, PartialEq, Encode, Decode, DecodeWithMemTracking, TypeInfo, Debug)]
pub struct QvSignature {
    /// Public key, `algorithm id ‖ raw`.
    pub public: Vec<u8>,
    /// Signature, `algorithm id ‖ raw`.
    pub signature: Vec<u8>,
}

impl QvSignature {
    /// Sign `payload` as an extrinsic (context [`context::TRANSACTION`]).
    ///
    /// `payload` must be the bytes given by `SignedPayload::using_encoded`
    /// (Substrate hashes payloads longer than 256 bytes before signing).
    #[cfg(feature = "std")]
    pub fn sign_transaction(
        keypair: &qv_pq_crypto::Keypair,
        payload: &[u8],
    ) -> Result<Self, qv_pq_crypto::Error> {
        let sig = keypair.sign(payload, context::TRANSACTION)?;
        Ok(Self {
            public: keypair.public().to_bytes(),
            signature: sig.to_bytes(),
        })
    }

    /// The signer embedded in the signature.
    pub fn signer(&self) -> QvSigner {
        QvSigner(self.public.clone())
    }
}

impl Verify for QvSignature {
    type Signer = QvSigner;

    fn verify<L: Lazy<[u8]>>(&self, mut msg: L, signer: &AccountId32) -> bool {
        // 1. The embedded key must belong to the claimed account.
        let Ok(pk) = PublicKey::from_bytes(&self.public) else {
            return false;
        };
        if AccountId32::new(account_id(&pk)) != *signer {
            return false;
        }
        // 2. The signature must verify (natively, through the host function).
        host::qv_crypto::verify(
            &self.public,
            msg.get(),
            context::TRANSACTION,
            &self.signature,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use qv_pq_crypto::{SecretRoot, SigAlgorithm};

    fn kp(n: u8, alg: SigAlgorithm) -> qv_pq_crypto::Keypair {
        SecretRoot::from_secret([n; 32]).keypair(alg)
    }

    fn account(k: &qv_pq_crypto::Keypair) -> AccountId32 {
        QvSigner::from(k.public()).into_account()
    }

    #[test]
    fn valid_signature_verifies_for_its_account() {
        for alg in [SigAlgorithm::MlDsa65, SigAlgorithm::MlDsa87] {
            let k = kp(1, alg);
            let sig = QvSignature::sign_transaction(&k, b"payload").unwrap();
            assert!(sig.verify(&b"payload"[..], &account(&k)), "{alg}");
            assert_eq!(sig.signer().into_account(), account(&k));
        }
    }

    #[test]
    fn signature_is_bound_to_the_account() {
        let k = kp(2, SigAlgorithm::MlDsa65);
        let other = kp(3, SigAlgorithm::MlDsa65);
        let sig = QvSignature::sign_transaction(&k, b"payload").unwrap();
        assert!(!sig.verify(&b"payload"[..], &account(&other)));
    }

    #[test]
    fn swapped_public_key_is_rejected() {
        // Attacker replaces the embedded key with their own: the account no longer matches.
        let victim = kp(4, SigAlgorithm::MlDsa65);
        let attacker = kp(5, SigAlgorithm::MlDsa65);
        let mut sig = QvSignature::sign_transaction(&attacker, b"payload").unwrap();
        assert!(!sig.verify(&b"payload"[..], &account(&victim)));
        sig.public = victim.public().to_bytes();
        assert!(!sig.verify(&b"payload"[..], &account(&victim)));
    }

    #[test]
    fn tampered_payload_and_signature_are_rejected() {
        let k = kp(6, SigAlgorithm::MlDsa65);
        let sig = QvSignature::sign_transaction(&k, b"payload").unwrap();
        assert!(!sig.verify(&b"payloaD"[..], &account(&k)));
        let mut bad = sig.clone();
        let last = bad.signature.len() - 1;
        bad.signature[last] ^= 1;
        assert!(!bad.verify(&b"payload"[..], &account(&k)));
    }

    #[test]
    fn transaction_context_is_enforced() {
        // A signature made for another purpose (e.g. a checkpoint) is not a transaction signature.
        let k = kp(7, SigAlgorithm::MlDsa65);
        let other = k.sign(b"payload", context::CHECKPOINT).unwrap();
        let sig = QvSignature {
            public: k.public().to_bytes(),
            signature: other.to_bytes(),
        };
        assert!(!sig.verify(&b"payload"[..], &account(&k)));
    }

    #[test]
    fn malformed_inputs_are_rejected() {
        let k = kp(8, SigAlgorithm::MlDsa65);
        let acc = account(&k);
        for (public, signature) in [
            (vec![], vec![]),
            (k.public().to_bytes(), vec![]),
            (vec![0xff; 1953], vec![0x01; 3310]),
            (k.public().to_bytes()[..100].to_vec(), vec![0x01; 3310]),
        ] {
            assert!(!QvSignature { public, signature }.verify(&b"payload"[..], &acc));
        }
    }

    #[test]
    fn invalid_signer_bytes_never_map_to_a_real_account() {
        let k = kp(9, SigAlgorithm::MlDsa65);
        let mut raw = k.public().to_bytes();
        raw[0] = 0x7f; // unknown algorithm id
        assert_ne!(QvSigner(raw).into_account(), account(&k));
    }

    #[test]
    fn scale_roundtrip() {
        let k = kp(10, SigAlgorithm::MlDsa65);
        let sig = QvSignature::sign_transaction(&k, b"payload").unwrap();
        let enc = sig.encode();
        assert_eq!(QvSignature::decode(&mut &enc[..]).unwrap(), sig);
        assert!(enc.len() < 5_300, "{} bytes", enc.len());
    }

    #[test]
    fn dev_accounts_are_distinct_and_stable() {
        let alice = dev::account("Alice");
        assert_eq!(alice, dev::account("Alice"));
        let all: std::collections::BTreeSet<_> =
            dev::NAMES.iter().map(|n| dev::account(n)).collect();
        assert_eq!(all.len(), dev::NAMES.len());
    }

    #[test]
    fn host_function_matches_library() {
        let k = kp(11, SigAlgorithm::MlDsa87);
        let s = k.sign(b"m", context::BLOCK_SEAL).unwrap();
        let pk = k.public().to_bytes();
        assert!(host::qv_crypto::verify(
            &pk,
            b"m",
            context::BLOCK_SEAL,
            &s.to_bytes()
        ));
        assert!(!host::qv_crypto::verify(
            &pk,
            b"m",
            context::TRANSACTION,
            &s.to_bytes()
        ));
    }
}
