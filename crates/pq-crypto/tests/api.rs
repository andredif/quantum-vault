//! Behaviour tests for the public API: round trips, fail-closed verification,
//! encodings, derivation and dual signatures.

use qv_pq_crypto::{
    DualKeypair, DualPublicKey, DualSignature, Error, Keypair, PublicKey, SecretRoot, SigAlgorithm,
    Signature, account_id, context,
};

const MSG: &[u8] = b"transfer 10 QV to 5Grw...";

fn keypair(alg: SigAlgorithm, n: u8) -> Keypair {
    SecretRoot::from_secret([n; 32]).keypair(alg)
}

// ---------------------------------------------------------------- round trips

#[test]
fn sign_and_verify_every_algorithm_and_context() {
    let contexts = [
        context::TRANSACTION,
        context::BLOCK_SEAL,
        context::FINALITY_VOTE,
        context::CHECKPOINT,
        context::KEY_BINDING,
        context::P2P_IDENTITY,
        b"".as_slice(),
    ];
    for alg in SigAlgorithm::ALL {
        let kp = keypair(alg, 1);
        assert_eq!(kp.public().raw().len(), alg.public_key_len());
        for ctx in contexts {
            let sig = kp.sign(MSG, ctx).unwrap();
            assert_eq!(sig.algorithm(), alg);
            assert_eq!(sig.raw().len(), alg.signature_len());
            assert_eq!(
                kp.public().verify(MSG, ctx, &sig),
                Ok(()),
                "{alg} ctx {ctx:?}"
            );
        }
    }
}

#[test]
fn deterministic_signing_is_reproducible_and_hedged_is_not() {
    for alg in SigAlgorithm::ALL {
        let kp = keypair(alg, 2);
        let a = kp.sign(MSG, context::TRANSACTION).unwrap();
        let b = kp.sign(MSG, context::TRANSACTION).unwrap();
        assert_eq!(a, b, "{alg}");

        let h1 = kp.sign_hedged(MSG, context::TRANSACTION, &[1; 32]).unwrap();
        let h2 = kp.sign_hedged(MSG, context::TRANSACTION, &[2; 32]).unwrap();
        assert_ne!(h1, h2, "{alg}");
        assert_ne!(h1, a, "{alg}");
        kp.public().verify(MSG, context::TRANSACTION, &h1).unwrap();
        kp.public().verify(MSG, context::TRANSACTION, &h2).unwrap();
    }
}

// ---------------------------------------------------------------- fail closed

#[test]
fn modified_message_is_rejected() {
    for alg in SigAlgorithm::ALL {
        let kp = keypair(alg, 3);
        let sig = kp.sign(MSG, context::TRANSACTION).unwrap();
        let mut other = MSG.to_vec();
        other[0] ^= 1;
        assert_eq!(
            kp.public().verify(&other, context::TRANSACTION, &sig),
            Err(Error::InvalidSignature),
            "{alg}"
        );
    }
}

#[test]
fn wrong_context_is_rejected() {
    // A transaction signature must not be valid as a checkpoint attestation.
    for alg in SigAlgorithm::ALL {
        let kp = keypair(alg, 4);
        let sig = kp.sign(MSG, context::TRANSACTION).unwrap();
        assert_eq!(
            kp.public().verify(MSG, context::CHECKPOINT, &sig),
            Err(Error::InvalidSignature),
            "{alg}"
        );
    }
}

#[test]
fn wrong_key_is_rejected() {
    for alg in SigAlgorithm::ALL {
        let signer = keypair(alg, 5);
        let other = keypair(alg, 6);
        let sig = signer.sign(MSG, context::TRANSACTION).unwrap();
        assert_eq!(
            other.public().verify(MSG, context::TRANSACTION, &sig),
            Err(Error::InvalidSignature),
            "{alg}"
        );
    }
}

#[test]
fn every_flipped_byte_region_is_rejected() {
    for alg in SigAlgorithm::ALL {
        let kp = keypair(alg, 7);
        let sig = kp.sign(MSG, context::TRANSACTION).unwrap();
        let len = sig.raw().len();
        for pos in [0, 1, len / 4, len / 2, 3 * len / 4, len - 2, len - 1] {
            let mut raw = sig.raw().to_vec();
            raw[pos] ^= 0x01;
            let bad = Signature::from_raw(alg, &raw).unwrap();
            assert!(
                kp.public().verify(MSG, context::TRANSACTION, &bad).is_err(),
                "{alg}: flip at byte {pos} accepted"
            );
        }
    }
}

#[test]
fn garbage_signatures_are_rejected() {
    // Regression for the 2024 prototype, whose `verify` always returned `true`.
    for alg in SigAlgorithm::ALL {
        let kp = keypair(alg, 8);
        for fill in [0x00u8, 0xff, 0x5a] {
            let junk = Signature::from_raw(alg, &vec![fill; alg.signature_len()]).unwrap();
            assert!(
                kp.public()
                    .verify(MSG, context::TRANSACTION, &junk)
                    .is_err(),
                "{alg}"
            );
        }
    }
}

#[test]
fn algorithm_mismatch_is_an_error() {
    let a = keypair(SigAlgorithm::MlDsa65, 9);
    let b = keypair(SigAlgorithm::MlDsa87, 9);
    let sig = b.sign(MSG, context::TRANSACTION).unwrap();
    assert_eq!(
        a.public().verify(MSG, context::TRANSACTION, &sig),
        Err(Error::AlgorithmMismatch {
            expected: SigAlgorithm::MlDsa65,
            found: SigAlgorithm::MlDsa87
        })
    );
}

#[test]
fn oversized_context_is_refused() {
    let kp = keypair(SigAlgorithm::MlDsa65, 10);
    let long = [b'x'; 256];
    assert_eq!(kp.sign(MSG, &long).unwrap_err(), Error::ContextTooLong);
    let sig = kp.sign(MSG, context::TRANSACTION).unwrap();
    assert_eq!(
        kp.public().verify(MSG, &long, &sig),
        Err(Error::ContextTooLong)
    );
    // 255 bytes is the FIPS maximum and must work.
    let max = [b'x'; 255];
    let sig = kp.sign(MSG, &max).unwrap();
    kp.public().verify(MSG, &max, &sig).unwrap();
}

// ---------------------------------------------------------------- encodings

#[test]
fn encodings_roundtrip() {
    for alg in SigAlgorithm::ALL {
        let kp = keypair(alg, 11);
        let pk_bytes = kp.public().to_bytes();
        assert_eq!(pk_bytes[0], alg.id());
        assert_eq!(&PublicKey::from_bytes(&pk_bytes).unwrap(), kp.public());

        let sig = kp.sign(MSG, context::TRANSACTION).unwrap();
        let sig_bytes = sig.to_bytes();
        assert_eq!(sig_bytes.len(), 1 + alg.signature_len());
        assert_eq!(Signature::from_bytes(&sig_bytes).unwrap(), sig);
    }
}

#[test]
fn malformed_encodings_are_rejected() {
    assert_eq!(PublicKey::from_bytes(&[]), Err(Error::Empty));
    assert_eq!(
        PublicKey::from_bytes(&[0x00; 33]),
        Err(Error::UnknownAlgorithm(0x00))
    );
    assert_eq!(
        PublicKey::from_bytes(&[0x7f; 33]),
        Err(Error::UnknownAlgorithm(0x7f))
    );
    assert_eq!(
        PublicKey::from_bytes(&[SigAlgorithm::MlDsa65.id(); 100]),
        Err(Error::InvalidLength {
            expected: 1952,
            found: 99
        })
    );
    assert_eq!(
        Signature::from_raw(SigAlgorithm::SlhDsaShake128s, &[0; 7855]),
        Err(Error::InvalidLength {
            expected: 7856,
            found: 7855
        })
    );
}

// ---------------------------------------------------------------- accounts

#[test]
fn account_ids_are_stable_and_algorithm_specific() {
    let root = SecretRoot::from_secret([12; 32]);
    let a65 = account_id(root.keypair(SigAlgorithm::MlDsa65).public());
    let a65_again = account_id(root.keypair(SigAlgorithm::MlDsa65).public());
    let a87 = account_id(root.keypair(SigAlgorithm::MlDsa87).public());
    assert_eq!(a65, a65_again);
    assert_ne!(a65, a87);
}

// ---------------------------------------------------------------- mnemonics

const TEST_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

#[test]
fn mnemonic_derivation_is_deterministic() {
    let a = SecretRoot::from_mnemonic(TEST_MNEMONIC, "").unwrap();
    let b = SecretRoot::from_mnemonic(TEST_MNEMONIC, "").unwrap();
    let path = "//quantum-vault//account//0";
    let ka = a.derive_path(path).unwrap().keypair(SigAlgorithm::MlDsa65);
    let kb = b.derive_path(path).unwrap().keypair(SigAlgorithm::MlDsa65);
    assert_eq!(ka.public(), kb.public());
}

#[test]
fn mnemonic_derivation_regression_vector() {
    // Self-generated regression vector: it pins the derivation format
    // (labels, length prefixes, algorithm mixing). If this changes, every
    // existing account changes too, so treat a failure as a breaking change.
    //
    // The keygen seed is cross-checked by an independent implementation:
    // `tools/derive_reference.py` (Python hashlib only).
    let root = SecretRoot::from_mnemonic(TEST_MNEMONIC, "").unwrap();
    let node = root.derive_path("//quantum-vault//account//0").unwrap();
    assert_eq!(
        hex::encode(*node.keygen_seed(SigAlgorithm::MlDsa65)),
        "9054cd750a87c2376e632ed441f25e1bd697def147b62ce1b30d1f27925832a2"
    );
    let kp = node.keypair(SigAlgorithm::MlDsa65);
    assert_eq!(
        hex::encode(account_id(kp.public())),
        "b83ccdfb1ee01aa4d551a6c48750c0078752a59c9bf4b428216aa0e8ee381ef3"
    );
}

#[test]
fn passphrase_changes_keys() {
    let a = SecretRoot::from_mnemonic(TEST_MNEMONIC, "").unwrap();
    let b = SecretRoot::from_mnemonic(TEST_MNEMONIC, "vault").unwrap();
    assert_ne!(
        a.keypair(SigAlgorithm::MlDsa65).public(),
        b.keypair(SigAlgorithm::MlDsa65).public()
    );
}

#[test]
fn bad_mnemonics_are_rejected() {
    // Wrong checksum (last word changed).
    let bad = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
    assert_eq!(
        SecretRoot::from_mnemonic(bad, "").unwrap_err(),
        Error::InvalidMnemonic
    );
    assert_eq!(
        SecretRoot::from_mnemonic("not a mnemonic", "").unwrap_err(),
        Error::InvalidMnemonic
    );
}

// ---------------------------------------------------------------- dual signatures

fn dual(n: u8) -> DualKeypair {
    DualKeypair::from_root(&SecretRoot::from_secret([n; 32]), SigAlgorithm::MlDsa65).unwrap()
}

#[test]
fn dual_sign_verify_and_encoding() {
    let kp = dual(20);
    let sig = kp.sign(MSG, context::CHECKPOINT).unwrap();
    kp.public().verify(MSG, context::CHECKPOINT, &sig).unwrap();

    let pk2 = DualPublicKey::from_bytes(&kp.public().to_bytes()).unwrap();
    let sig2 = DualSignature::from_bytes(&sig.to_bytes()).unwrap();
    assert_eq!(&pk2, kp.public());
    pk2.verify(MSG, context::CHECKPOINT, &sig2).unwrap();
}

#[test]
fn dual_rejects_tampering_of_either_half() {
    let kp = dual(21);
    let sig = kp.sign(MSG, context::CHECKPOINT).unwrap();
    let bytes = sig.to_bytes();
    let split = 1 + SigAlgorithm::MlDsa65.signature_len();
    for pos in [10, split + 10] {
        let mut b = bytes.clone();
        b[pos] ^= 1;
        let bad = DualSignature::from_bytes(&b).unwrap();
        assert!(
            kp.public().verify(MSG, context::CHECKPOINT, &bad).is_err(),
            "pos {pos}"
        );
    }
}

#[test]
fn dual_components_cannot_be_mixed_or_stripped() {
    let a = dual(22);
    let b = dual(23);
    let sa = a.sign(MSG, context::CHECKPOINT).unwrap();
    let sb = b.sign(MSG, context::CHECKPOINT).unwrap();

    // Mixing: lattice half from A, hash half from B.
    let mut mixed = sa.lattice().to_bytes();
    mixed.extend_from_slice(&sb.hash_based().to_bytes());
    let mixed = DualSignature::from_bytes(&mixed).unwrap();
    assert!(a.public().verify(MSG, context::CHECKPOINT, &mixed).is_err());

    // Stripping: the lattice half alone is not a plain signature over MSG.
    assert_eq!(
        a.public()
            .lattice()
            .verify(MSG, context::CHECKPOINT, sa.lattice()),
        Err(Error::InvalidSignature)
    );
}

#[test]
fn dual_keys_enforce_algorithm_families() {
    let root = SecretRoot::from_secret([24; 32]);
    assert_eq!(
        DualKeypair::from_root(&root, SigAlgorithm::SlhDsaShake128s).unwrap_err(),
        Error::AlgorithmNotAllowed(SigAlgorithm::SlhDsaShake128s)
    );
    let ml = root.keypair(SigAlgorithm::MlDsa65).public().clone();
    let ml2 = root.keypair(SigAlgorithm::MlDsa87).public().clone();
    assert_eq!(
        DualPublicKey::new(ml, ml2).unwrap_err(),
        Error::AlgorithmNotAllowed(SigAlgorithm::MlDsa87)
    );
}
