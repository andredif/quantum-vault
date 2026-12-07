//! Conformance tests against the NIST ACVP vectors (FIPS 204 / FIPS 205).
//!
//! Vectors in `tests/vectors/` are a subset of
//! <https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files>,
//! restricted to the parameter sets Quantum Vault uses. The `source` field of
//! each file names the original.

#![allow(deprecated)] // ExpandedSigningKey::from_expanded is the only way to load NIST's expanded keys.

use ml_dsa::{ExpandedSigningKey, ExpandedSigningKeyBytes, MlDsa65, MlDsa87, MlDsaParams};
use qv_pq_crypto::{Keypair, PublicKey, SigAlgorithm, Signature, backend::mldsa_sign};
use serde::Deserialize;

#[derive(Deserialize)]
struct File<T> {
    cases: Vec<T>,
}

fn load<T: for<'de> Deserialize<'de>>(name: &str) -> Vec<T> {
    let path = format!("{}/tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_str::<File<T>>(&text).unwrap().cases
}

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

fn ml_dsa_alg(name: &str) -> SigAlgorithm {
    match name {
        "ML-DSA-65" => SigAlgorithm::MlDsa65,
        "ML-DSA-87" => SigAlgorithm::MlDsa87,
        other => panic!("unexpected parameter set {other}"),
    }
}

// ---------------------------------------------------------------- ML-DSA keyGen

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyGenCase {
    tc_id: u32,
    parameter_set: String,
    seed: String,
    pk: String,
}

#[test]
fn ml_dsa_keygen_matches_nist() {
    let cases: Vec<KeyGenCase> = load("mldsa_keygen.json");
    assert_eq!(cases.len(), 50);
    for c in cases {
        let alg = ml_dsa_alg(&c.parameter_set);
        let seed: [u8; 32] = h(&c.seed).try_into().unwrap();
        let kp = Keypair::from_seed(alg, &seed);
        assert_eq!(kp.public().raw(), h(&c.pk).as_slice(), "tcId {}", c.tc_id);
    }
}

// ---------------------------------------------------------------- ML-DSA sigGen

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SigGenCase {
    tc_id: u32,
    parameter_set: String,
    sk: String,
    message: String,
    context: String,
    #[serde(default)]
    rnd: Option<String>,
    signature: String,
}

fn siggen<P: MlDsaParams>(c: &SigGenCase) -> Vec<u8> {
    let sk_bytes = ExpandedSigningKeyBytes::<P>::try_from(h(&c.sk).as_slice()).unwrap();
    let esk = ExpandedSigningKey::<P>::from_expanded(&sk_bytes);
    let rnd: Option<[u8; 32]> = c.rnd.as_ref().map(|r| h(r).try_into().unwrap());
    mldsa_sign(&esk, &h(&c.message), &h(&c.context), rnd.as_ref()).unwrap()
}

fn check_siggen(file: &str) {
    let cases: Vec<SigGenCase> = load(file);
    assert_eq!(cases.len(), 30);
    for c in &cases {
        let sig = match ml_dsa_alg(&c.parameter_set) {
            SigAlgorithm::MlDsa65 => siggen::<MlDsa65>(c),
            SigAlgorithm::MlDsa87 => siggen::<MlDsa87>(c),
            _ => unreachable!(),
        };
        assert_eq!(sig, h(&c.signature), "{file} tcId {}", c.tc_id);
    }
}

#[test]
fn ml_dsa_deterministic_siggen_matches_nist() {
    check_siggen("mldsa_siggen.json");
}

#[test]
fn ml_dsa_hedged_siggen_matches_nist() {
    // Exercises our own FIPS 204 Alg. 2 framing (0x00 ‖ len(ctx) ‖ ctx ‖ M).
    check_siggen("mldsa_siggen_hedged.json");
}

// ---------------------------------------------------------------- sigVer (both)

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SigVerCase {
    tc_id: u32,
    #[serde(default)]
    parameter_set: Option<String>,
    pk: String,
    message: String,
    context: String,
    signature: String,
    test_passed: bool,
    reason: String,
}

/// Runs a sigVer file through the public API. Returns (accepted, rejected) counts.
fn check_sigver(file: &str, alg_of: impl Fn(&SigVerCase) -> SigAlgorithm) -> (usize, usize) {
    let cases: Vec<SigVerCase> = load(file);
    let (mut accepted, mut rejected) = (0, 0);
    for c in &cases {
        let alg = alg_of(c);
        let pk = PublicKey::from_raw(alg, &h(&c.pk)).unwrap();
        // A wrong-length signature must already fail to parse: also a rejection.
        let result = Signature::from_raw(alg, &h(&c.signature))
            .and_then(|sig| pk.verify(&h(&c.message), &h(&c.context), &sig));
        assert_eq!(
            result.is_ok(),
            c.test_passed,
            "{file} tcId {} ({}) -> {result:?}",
            c.tc_id,
            c.reason
        );
        if result.is_ok() {
            accepted += 1
        } else {
            rejected += 1
        }
    }
    (accepted, rejected)
}

#[test]
fn ml_dsa_sigver_matches_nist() {
    let (ok, bad) = check_sigver("mldsa_sigver.json", |c| {
        ml_dsa_alg(c.parameter_set.as_deref().unwrap())
    });
    assert_eq!(ok + bad, 30);
    assert!(
        ok > 0 && bad > 0,
        "vectors must contain valid and invalid cases"
    );
}

// ---------------------------------------------------------------- SLH-DSA

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SlhKeyGenCase {
    tc_id: u32,
    sk_seed: String,
    sk_prf: String,
    pk_seed: String,
    pk: String,
}

#[test]
fn slh_dsa_shake128s_keygen_matches_nist() {
    let cases: Vec<SlhKeyGenCase> = load("slhdsa_shake128s_keygen.json");
    assert_eq!(cases.len(), 10);
    for c in cases {
        let kp = Keypair::slh_dsa_shake128s_from_fips_seeds(
            &h(&c.sk_seed),
            &h(&c.sk_prf),
            &h(&c.pk_seed),
        );
        assert_eq!(kp.public().raw(), h(&c.pk).as_slice(), "tcId {}", c.tc_id);
    }
}

#[test]
fn slh_dsa_shake128s_sigver_matches_nist() {
    let (ok, bad) = check_sigver("slhdsa_shake128s_sigver.json", |_| {
        SigAlgorithm::SlhDsaShake128s
    });
    assert_eq!(ok + bad, 14);
    assert!(
        ok > 0 && bad > 0,
        "vectors must contain valid and invalid cases"
    );
}
