//! Measures the per-extrinsic cost of post-quantum signature checking, to size
//! `ExtrinsicBaseWeight` before the full `benchmark overhead` run.
//!
//!     cargo run --release -p qv-pq-substrate --example verify_cost
//!
//! Prints median microseconds for the complete `QvSignature::verify` path
//! (public key decode + account binding + host-function verification) for
//! ML-DSA-65 and ML-DSA-87 account keys, and sr25519 as the reference that
//! Substrate's default `ExtrinsicBaseWeight` already includes.

use std::time::Instant;

use qv_pq_substrate::{
    QvSignature, QvSigner,
    qv_pq_crypto::{SecretRoot, SigAlgorithm},
};
use sp_core::{Pair, sr25519};
use sp_runtime::traits::{IdentifyAccount, Verify};

const RUNS: usize = 2_000;

fn median_us(mut f: impl FnMut()) -> f64 {
    for _ in 0..50 {
        f();
    }
    let mut samples: Vec<f64> = (0..RUNS)
        .map(|_| {
            let t = Instant::now();
            f();
            t.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    samples[RUNS / 2]
}

fn main() {
    // Substrate hashes signed payloads longer than 256 bytes, so 256 is the worst case.
    let payload = [0x5au8; 256];
    let sr = sr25519::Pair::from_string("//Alice", None).unwrap();
    let sr_sig = sr.sign(&payload);
    let sr_us = median_us(|| assert!(sr25519::Pair::verify(&sr_sig, &payload[..], &sr.public())));
    println!("sr25519 verify (reference)       : {sr_us:8.1} µs");

    for alg in [SigAlgorithm::MlDsa65, SigAlgorithm::MlDsa87] {
        let kp = SecretRoot::from_secret([7; 32]).keypair(alg);
        let account = QvSigner::from(kp.public()).into_account();
        let sig = QvSignature::sign_transaction(&kp, &payload).unwrap();
        let us = median_us(|| assert!(sig.verify(&payload[..], &account)));
        println!(
            "QvSignature::verify {alg:<12}: {us:8.1} µs  (+{:.1} µs vs sr25519)",
            us - sr_us
        );
    }
}
