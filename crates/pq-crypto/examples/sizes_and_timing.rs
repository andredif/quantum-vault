//! Prints key/signature sizes and rough timings.
//!
//!     cargo run --release -p qv-pq-crypto --example sizes_and_timing

use std::time::Instant;

use qv_pq_crypto::{DualKeypair, SecretRoot, SigAlgorithm, context};

fn time<T>(iters: u32, mut f: impl FnMut() -> T) -> f64 {
    let start = Instant::now();
    for _ in 0..iters {
        std::hint::black_box(f());
    }
    start.elapsed().as_secs_f64() * 1000.0 / f64::from(iters)
}

fn main() {
    let root = SecretRoot::from_secret([42; 32]);
    let msg = [0xabu8; 256];
    println!(
        "| algorithm | public key (B) | signature (B) | keygen (ms) | sign (ms) | verify (ms) |"
    );
    println!("|---|---:|---:|---:|---:|---:|");
    for alg in SigAlgorithm::ALL {
        let iters = if alg.is_hash_based() { 5 } else { 200 };
        let keygen = time(iters, || root.keypair(alg));
        let kp = root.keypair(alg);
        let sign = time(iters, || kp.sign(&msg, context::TRANSACTION).unwrap());
        let sig = kp.sign(&msg, context::TRANSACTION).unwrap();
        let verify = time(iters, || {
            kp.public()
                .verify(&msg, context::TRANSACTION, &sig)
                .unwrap()
        });
        println!(
            "| {alg} | {} | {} | {keygen:.2} | {sign:.2} | {verify:.2} |",
            alg.public_key_len(),
            alg.signature_len()
        );
    }
    let dual = DualKeypair::from_root(&root, SigAlgorithm::MlDsa65).unwrap();
    let dsig = dual.sign(&msg, context::CHECKPOINT).unwrap();
    let dverify = time(20, || {
        dual.public()
            .verify(&msg, context::CHECKPOINT, &dsig)
            .unwrap()
    });
    println!(
        "| dual ML-DSA-65 + SLH-DSA-SHAKE-128s | {} | {} | – | – | {dverify:.2} |",
        dual.public().to_bytes().len(),
        dsig.to_bytes().len()
    );
}
