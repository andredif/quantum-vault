//! Runtime base weights.
//!
//! `block_weights.rs` and `extrinsic_weights.rs` have the same shape as the files
//! written by `qv-node benchmark overhead --weight-path runtime/src/weights/`
//! (see `scripts/benchmark-overhead.sh`), so a benchmark run simply overwrites them.
//!
//! The values committed now are **provisional** and deliberately conservative:
//! Substrate's defaults were measured with sr25519 signatures, which are about
//! 7× cheaper to verify than ML-DSA-87 (see `extrinsic_weights.rs`).

pub mod block_weights;
pub mod extrinsic_weights;

pub use block_weights::BlockExecutionWeight;
pub use extrinsic_weights::ExtrinsicBaseWeight;
