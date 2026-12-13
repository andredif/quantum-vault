# M3 — Checkpoints of Bitcoin, Ethereum and Solana

Status: **step 1 implemented and verified live** (13 Dec 2026: 2,224 mainnet headers
977,761 … 979,984 relayed to the Docker testnet, retarget at 979,776 checked on chain). Implementation notes: §12.
Target: runtime on polkadot-sdk stable2611; pallet `pallet-checkpoints`
(`pallets/checkpoints`), relayer `qv-node btc-relay`.

## 1. Goal

A checkpoint is Quantum Vault's signed, timestamped statement that a block of a
source chain existed and was settled at a given moment. It is the anchor of the
proof bundle of M4:

```
key binding (classical sig + PQ sig)          "this PQ key owns address X"
  + inclusion proof                           "X held / revealed … in source block B"
  + checkpoint of B (this milestone)          "B was final on the source chain at time T,
                                               attested before Q-day"
```

After Q-day a court, exchange or recovery fork must be able to check the
bundle **without trusting classical signatures and without trusting today's
source chain** (a CRQC holder could have rewritten Ethereum's or Solana's
proof-of-stake history with forged validator signatures). So checkpoints must:

1. be taken **continuously** (a silent Q-day can come at any time);
2. be **deeply settled** on the source chain before they are recorded;
3. carry **post-quantum signatures that survive a lattice break**: dual
   signatures, ML-DSA-87 **and** SLH-DSA-SHAKE-128s (ARCHITECTURE §3, §4.5);
4. be **verifiable offline** from a compact bundle.

## 2. Plan of the milestone

| step | content |
|---|---|
| **1** | `pallet-checkpoints` with a **Bitcoin header light client**: permissionless relayers, proof of work and difficulty verified on chain, fork choice by chainwork, settlement depth, a Merkle Mountain Range (MMR) of settled headers. `qv-relayer` for Bitcoin. **This document details step 1.** |
| 2 | **Dual-signature attestations**: validators sign the checkpoint (MMR root) with ML-DSA-87 + SLH-DSA-SHAKE-128s; ≥ 2/3 makes it *attested*; export of a self-contained attestation. |
| 3 | **Ethereum**: finalized beacon checkpoints (§8). |
| 4 | **Solana**: rooted slots (§8). |
| 5 | **Monitoring**: checkpoint lag and depth per source chain (Prometheus via the node, Grafana board in `docker/`). |

Bitcoin goes first because its consensus is **proof of work on SHA-256d**:
Grover gives only a square-root speedup, so a header chain stays verifiable
*after* Q-day, and the pallet can check it completely on chain without
trusting the relayer or any classical signature.

## 3. What is stored (Bitcoin)

Bitcoin has no state root; what proofs need is the **transaction Merkle root**
of each block (inclusion of a transaction, of an output, of a revealed public
key). Storing every header forever would grow state by ~70 MB per 900k blocks,
so the chain keeps two things:

**a) Unsettled window** (bounded): full headers of the last blocks that are not
yet `SETTLEMENT_DEPTH` deep, plus competing forks, for fork choice and
difficulty checks.

```
Headers:      BlockHash → { header (80 B), height, chainwork (U256) }   pruned once settled
BestTip:      BlockHash
EpochStart:   time of the first block of the current and previous retarget epoch
```

**b) Settled history** (constant size): an append-only **MMR** over settled
blocks. Each leaf commits to one block:

```
leaf(h) = SHA-256( "quantum-vault/v1/btc-leaf" ‖ height (u32 le) ‖ block hash ‖ merkle root ‖ time (u32 le) )
```

On chain: the MMR peaks (≤ ~20 × 32 B) and the leaf count; plus, per settled
height, a `Checkpoint { height, block hash, mmr root, mmr size, observed at (QV block, QV timestamp) }`
every `CHECKPOINT_INTERVAL` blocks (§9). The full MMR is never stored on chain:
it is a deterministic function of the Bitcoin header chain, so anyone (the
relayer, an indexer, a court expert) rebuilds it from public headers and
produces inclusion proofs against a checkpointed root. SHA-256 keeps proofs
checkable with standard tools and, if needed later, inside STARK circuits.

## 4. Header verification (on chain)

Every submitted header must satisfy Bitcoin mainnet consensus for headers
(Bitcoin Core `CheckBlockHeader` / `ContextualCheckBlockHeader`):

| rule | check |
|---|---|
| link | `prev_blockhash` is a known header (window or settled tip) |
| proof of work | `SHA256d(header) ≤ target(nBits)` and `target ≤ pow_limit` |
| difficulty | `nBits` = expected: unchanged within an epoch; at heights `% 2016 == 0`, retarget from the previous epoch's timespan (clamped to ×¼…×4, capped at `pow_limit`, Bitcoin Core's off-by-one included) |
| time | `time > median time past` of the 11 previous headers; `time ≤ QV timestamp + 2 h` |
| version | `version ≥ 4` (BIP-34/65/66 are active since height 388,381) |

Chainwork accumulates `2^256 / (target + 1)`; the best tip is the header with
the most chainwork (ties: first seen). Network parameters (`pow_limit`,
retarget rules, genesis checkpoint) are a runtime config type, so tests run on
a regtest-style network with trivial difficulty while the runtime uses
mainnet.

**Starting point.** Relaying 900k+ headers is possible but unnecessary for the
vault (it protects *future* evidence). Genesis sets a **trusted start** at a
recent retarget boundary (height `% 2016 == 0`): its hash, header, chainwork
and the 11 timestamps for median time past. The values are cross-checked
against two independent sources when the genesis is built, and the start can
be moved earlier later by backfilling (§11).

## 5. Settlement and deep reorganisations

A block is **settled** when it is `SETTLEMENT_DEPTH` blocks below the best tip.
Settling appends it to the MMR and prunes it from the window.

The MMR is append-only, so a settled block can never be replaced. If a fork
with more work ever reorganises **below** the settlement depth (it has not
happened on Bitcoin since 2013, and then only 24 blocks deep), the pallet does
not rewrite history: it records the competing branch, emits
`DeepReorgDetected`, and **halts Bitcoin settlement** until governance (Sudo
now, later a council) resumes it. Safety over liveness, like GRANDPA with 2 of
4 validators.

## 6. Relaying

`submit_headers(headers: BoundedVec<[u8; 80], MaxHeadersPerCall>)`, a signed
extrinsic from any post-quantum account:

* headers are processed in order; the call stops at the first invalid header
  (earlier valid ones are kept) and reports it;
* **fee**: `Pays::No` when the call adds work to the best chain (useful
  relaying is free, so one honest relayer is enough), `Pays::Yes` otherwise
  (duplicates, stale forks), so spam costs fees. Forging headers costs real
  proof of work;
* weight per header: two SHA-256d of 80 bytes, a few storage reads and writes,
  amortised settlement; measured with the benchmark framework.

`qv-node btc-relay` (implemented as a node subcommand rather than a separate
`qv-relayer` binary: it reuses the node's ML-DSA extrinsic signing and runtime types):

* reads headers from an **Esplora** HTTP API (mempool.space, Blockstream, or a
  self-hosted one) **or** a **Bitcoin Core** RPC endpoint;
* compares with the pallet's best tip (RPC `state_call` / storage), submits the
  missing headers in batches, follows reorgs, retries;
* signs with an ML-DSA-65 account (the same SURIs as `qv-node pq-transfer`);
* `--once` mode for scripts and CI, daemon mode (`--interval`); Prometheus
  metrics come with step 5 (monitoring).

## 7. Events, queries, errors

* Events: `HeadersImported { first, last, best }`, `BlockSettled { height, hash }`,
  `CheckpointCreated { height, mmr_root }`, `Reorg { old_best, new_best, depth }`,
  `DeepReorgDetected { at_height }`, `SettlementResumed`.
* Runtime API `CheckpointsApi`: best tip, settled height, checkpoint by height,
  MMR root/size, a leaf's MMR position (proofs are built off chain).
* Errors: `UnknownParent`, `InsufficientWork`, `BadDifficulty`, `TimeTooOld`,
  `TimeTooNew`, `BadVersion`, `Duplicate`, `SettlementHalted`.

## 8. Ethereum and Solana (steps 3–4, outline)

Both are proof of stake with classical signatures (BLS, Ed25519), which a CRQC
will forge. Before Q-day they can still be verified; after it, only checkpoints
recorded and attested *before* it count.

* **Ethereum**: record finalized beacon checkpoints (`epoch`, block root,
  execution `state_root`, `block_hash`). Verification options to decide in step
  3: an on-chain sync-committee light client (BLS12-381 host functions exist in
  the SDK) or validator attestation only. The execution `state_root` enables
  account/storage proofs (Merkle-Patricia) in bundles.
* **Solana**: no compact light-client protocol exists; checkpoints are
  rooted slots (`slot`, `blockhash`, `bank hash`) observed by each validator's
  own RPC endpoint and accepted on a 2/3 attestation (step 2 machinery).

## 9. Parameters (decisions needed)

| parameter | proposal | why |
|---|---|---|
| `SETTLEMENT_DEPTH` | **6** | standard confirmation depth; deeper reorgs halt settlement (§5) instead of being missed. Alternative: 100 (coinbase maturity), ~16 h of extra lag |
| `CHECKPOINT_INTERVAL` | **every settled block** for step 1 | checkpoints are tiny (~100 B); step 2 attests every 6th (≈ hourly) to bound SLH-DSA signatures |
| start height | a recent retarget boundary | no 900k-header backfill; earlier evidence via backfill (§11) |
| `MaxHeadersPerCall` | 200 | ~16 KB per call, well under the block limits measured in M2 step 2 |
| relaying fee | `Pays::No` if the call adds work | one honest relayer is enough |

## 10. Tests (step 1)

* **Consensus vectors from real mainnet data**: the genesis header, headers
  around a retarget boundary (difficulty and timespan arithmetic), a block with
  the 2 h / median-time-past edges, chainwork values. Header bytes are fixtures
  in the repository, cross-checked against two explorers.
* **Synthetic regtest chains** (trivial difficulty, generated in the test):
  forks and reorgs below/above the settlement depth, deep-reorg halt and
  resume, pruning, MMR root equal to an independent off-chain MMR
  implementation, fee rules, `MaxHeadersPerCall`.
* **Runtime integration**: the pallet in `qv-runtime`, end to end with a
  post-quantum signed `submit_headers`.
* **Relayer**: against a mock Esplora server; live run by the user on the
  Docker testnet against mainnet Esplora.

## 11. Out of scope / later

* Backfilling older headers (moves the trusted start earlier; same code path in
  reverse needs care with chainwork, so later).
* Transaction/UTXO inclusion proof format and the bundle (M4).
* Relayer incentives beyond free fees.
* Bitcoin testnet4/signet support (the network parameters make it possible).

## 12. Implementation notes (step 1, 13 Dec 2026)

**Code.** `pallets/checkpoints`: `btc.rs` (header parsing, SHA-256d, compact
targets, work, retargeting, median time past), `mmr.rs` (on-chain append/root,
off-chain `MmrBuilder` with proofs, `verify`), `lib.rs` (storage, calls, events,
genesis, `CheckpointsApi`), `mainnet.rs` (trusted start), `weights.rs`.
Runtime: pallet index 7, `SettlementDepth = 6`, `MaxHeadersPerCall = 200`,
`MaxForksPerHeight = 8`, `UnixTime = Timestamp`. Relayer: `node/src/btc_relay.rs`.

**Trusted start.** Mainnet blocks 977,750 … 977,760 (977,760 is the retarget
boundary of epoch 485). Fetched from mempool.space; hashes of 977,760, 977,770 and
975,744 cross-checked on blockstream.info; every fixture header is verified in the
tests (SHA-256d = hash, proof of work, linkage). The retarget of 977,760 is
recomputed from real data (epoch 975,744 … 977,759) and matches the mainnet bits.
Chainwork is relative to the start: only differences matter for fork choice.

**Window.** The pallet keeps the unsettled blocks plus the settled tip and the 10
blocks below it (median time past of the next headers); lower heights, forks
included, are pruned as blocks settle. A fork can attach anywhere in the window;
a heavier fork that does not extend the settled tip halts settlement.

**Bounded settlement.** A call settles at most one block per submitted header,
so its weight is bounded; a backlog left by a halt is worked off by later calls.

**Fees.** Measured end to end: relaying 10 real headers with an ML-DSA-65 signed
extrinsic costs nothing (`Pays::No`); re-submitting known headers fails with
`Duplicate` and pays the fee.

**Weights: provisional.** `weights.rs` prices the storage accesses of the code path
with `RocksDbWeight` plus a generous compute term. A full call (200 headers + 200
settlements) is ~373 ms of the 1.3 s normal-class extrinsic limit. To be replaced by
`frame-benchmarking` results.

**Tests.** Pallet: 24 (consensus vectors from real mainnet headers, real retarget,
genesis header hash, compact/work vectors; synthetic regtest chains for forks,
reorgs, deep-reorg halt and resume, pruning, MMR against an independent rebuild
with proofs for every leaf, fee rules, fork bound; a mined 2016-block epoch for the
retarget boundary). Runtime: 5 (genesis start, ML-DSA-signed relay of real
headers, fees, presets, block fit). Relayer: 6 (Esplora and Bitcoin Core sources
against mock servers, header rebuild byte for byte, reorg walk-back, a full
`sync_once` round against a mock node that decodes the submitted extrinsics).

