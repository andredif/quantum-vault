#!/usr/bin/env bash
# Calibrate the runtime's base weights on THIS machine.
#
# Builds the node with runtime benchmarks and runs `benchmark overhead`, which
# executes blocks full of `system.remark` extrinsics signed with an ML-DSA-87
# account (the most expensive account algorithm) and writes:
#
#   runtime/src/weights/block_weights.rs      BlockExecutionWeight
#   runtime/src/weights/extrinsic_weights.rs  ExtrinsicBaseWeight
#
# Run it on hardware comparable to the validators', then review the diff,
# rebuild and commit. The committed values are provisional until then.
#
# The benchmark binary is built into target/benchmarks/ so that it does not
# overwrite target/release/qv-node: a runtime compiled with `runtime-benchmarks`
# must never be used to run a normal chain.
set -euo pipefail
cd "$(dirname "$0")/.."

BENCH_TARGET=target/benchmarks
cargo build --release -p qv-node --features runtime-benchmarks --target-dir "$BENCH_TARGET"
"$BENCH_TARGET/release/qv-node" benchmark overhead \
  --chain dev \
  --weight-path runtime/src/weights/ \
  --warmup 10 --repeat 100

git --no-pager diff --stat -- runtime/src/weights/ || true
echo "Done. Review runtime/src/weights/*.rs, then: cargo build --release -p qv-node"
