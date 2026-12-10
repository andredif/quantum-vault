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
set -euo pipefail
cd "$(dirname "$0")/.."

cargo build --release -p qv-node --features runtime-benchmarks
./target/release/qv-node benchmark overhead \
  --chain dev \
  --weight-path runtime/src/weights/ \
  --warmup 10 --repeat 100

git --no-pager diff --stat -- runtime/src/weights/ || true
echo "Done. Review runtime/src/weights/*.rs, then: cargo build --release -p qv-node"
