# Design: a light chain (storage and traffic)

Status: **proposal** (2026-12-22), nothing implemented. Decisions to take: §8.

A vault must be cheap to keep for decades. On its first day the public testnet
(`QBind Testnet`, 4 validators on one host) wrote **5.3 GB per node** and filled
the validators' 30 GB disk: qv-1 stopped with `No space left on device` at block
#13,690, and with fewer than 3 of 4 validators up finality stopped too.

## 1. What was measured

Read from the public RPC at finalized block #13,688 (22.8 hours after block #1),
block bodies sampled on 507 blocks (one in 27); sizes are uncompressed.

| | measured | per day | share of 5.3 GB |
|---|---:|---:|---:|
| **GRANDPA concluded rounds** (60,860 rounds × 58-65 KB) | ~3.5-4.0 GB | ~4 GB | ~70 % |
| rest of the database, not attributed yet (§2.2) | ~1.2-1.7 GB | | ~28 % |
| headers (13,690 × ~4.75 KB, almost all ML-DSA-87 seal) | 65 MB | 68 MB | 1.2 % |
| bodies (average 1.9 KB; largest seen 72 KB) | 27 MB | 28 MB | 0.5 % |
| on-chain state (0.63 MB of it is the runtime code) | 1.44 MB | < 1 MB | 0.03 % |

* **94 % of the blocks are empty** (478 of 507: only the timestamp inherent).
* The evidence the chain exists for is ~95 MB a day, under 2 % of what was written.
* Rounds last 1.35 s: 4.4 rounds per block, whether or not there is a block to finalize.

So empty blocks are not what filled the disk. Without them, and with nothing else
changed, a node would still write about 5 GB a day. They are the *next* cost, once
GRANDPA is fixed.

## 2. Cause

### 2.1 Every GRANDPA round is kept forever

`sc-consensus-grandpa` 0.47.0, `environment.rs::concluded` calls
`aux_schema::write_concluded_round`, which stores the round **with all its votes**
in the database's auxiliary column under `grandpa_concluded_rounds ‖ round`.
Nothing in the crate deletes these entries, and nothing but a unit test reads them.

With ed25519 a vote is ~130 B and nobody notices. An ML-DSA-87 vote is 7,255 B
(4,627 signature + 2,592 authority id + target), so 4 validators make 8 votes =
58 KB a round, plus up to 7 KB for the primary's proposal.

Non-validators run the full voter as well (`service.rs`, `observer_enabled: false`),
so **the gateway grows at the same rate**.

### 2.2 Rounds are far too frequent

`gossip_duration` is 333 ms (template value): GRANDPA precommits after 4 × 333 ms
= 1.33 s, the measured round time. `M2-pq-finality.md` §5 assumed one round per 6 s
block. Each round also rewrites the voter state (two rounds of votes, > 100 KB)
several times; superseded copies and write-ahead logs waiting for compaction are
the likely explanation of the unattributed part. To confirm from the per-column
statistics in RocksDB's own log (`/data/chains/*/db/full/LOG`).

The same rounds are the traffic: qv-1 logs a constant ~180 KB/s in each direction
(~15 GB a day), with empty blocks.

## 3. Phase 0 — stop the waste (node only, urgent)

No runtime change, no new genesis, nodes can be updated one at a time.

1. **Do not store concluded rounds.** Vendor `sc-consensus-grandpa` (rule 16: patch
   marked, `check-vendor.sh`), and make `write_concluded_round` a no-op. The voter's
   own recovery data (`grandpa_completed_round`, last 2 rounds) is another key and
   stays: it is what prevents a restarted validator from voting twice.
2. **`gossip_duration` 333 ms → 1,000 ms** (one line): rounds of ~4 s, a third of
   the votes, writes and traffic. Finality takes a few seconds more.
3. **Regression test:** run the voter for some hundred rounds and assert that the
   auxiliary column does not grow with the round number.
4. **Metric and alert:** database size and free disk, in Prometheus.

Expected: ~5.3 GB → **~0.1 GB a day** per node (headers + bodies).

Existing databases: rather than a migration, each node is resynced from its peers,
**one at a time** (stop, delete `/data/chains/<id>/db`, start, wait until synced).
Deleting it drops the voter state, so never more than one validator at once
(f = 1 of 4), and never the last good copy: keep qv-2 and the gateway until the
others are back.

## 4. Phase 1 — blocks only when there is something to record (node only)

Andrea's proposal. Saves ~64 of the ~68 MB of headers a day (~23 GB a year).

**Rule.** The author of a slot builds a block if (a) the transaction pool has ready
transactions (transfers, bindings, Bitcoin headers, Ethereum updates, Solana
observations, attestations), or (b) the last block is older than the **heartbeat**
(proposal: 10 minutes). Otherwise the slot is skipped, which Aura allows.

**How.** `StartAuraParams::backoff_authoring_blocks` accepts any
`BackoffAuthoringBlocksStrategy`; today it is `None`. A strategy holding the pool
returns "back off" when the pool is empty and the heartbeat is not due. No fork.
It is a local policy, not a consensus rule: an empty block stays valid.

**Why a heartbeat.** Without it a quiet chain and a dead one look the same to
wallets, monitoring and the website, and the "observed before" times have no
upper neighbour. 144 blocks a day cost 0.7 MB.

**What must change with it** (otherwise it breaks):

| today | problem | change |
|---|---|---|
| voting rule `BeforeBestBlockBy(2)` | finality stays 2 blocks behind: a binding would wait for two more blocks, i.e. up to 20 minutes | vote on the best block (drop that rule, keep `ThreeQuartersOfTheUnfinalizedChain`) |
| Solana observer polls inside the finality stream | no block → no poll → no observation → no block | independent timer in `run_worker` |
| justification stored every 512 blocks | at ~950 blocks a day the Binding page could wait ~13 h for `grandpa_proveFinality` | period 32 (~22 KB each, ~0.7 MB a day) |
| health rules, stats, website | assume a block every 6 s | "last block older than 2 heartbeats" |
| wallet mortality (64 blocks) | lasts hours instead of 6 minutes | acceptable; review the wallet's texts |

**Idle finality (step 2 of this phase).** GRANDPA keeps running rounds when there is
nothing new to finalize. In the crate vendored in phase 0, hold the prevote timer
while the best block is already finalized (with a timeout, e.g. 60 s, for liveness).
It touches the voter's timing, so it needs its own fault tests (3 of 4, 2 of 4,
restart) before the public testnet.

## 5. Phase 2 — cadence of the evidence

After phases 0-1 the bodies are the main cost, and they are almost only signatures:
4 validators × 12,485 B = 50 KB per attestation, twice that for Solana (observation
and attestation). The testnet runs the *test* presets, which attest everything:

| source | testnet now | production value already designed |
|---|---|---|
| Bitcoin | every block: ~144 a day, 7 MB | every 6: 24 a day, 1.2 MB |
| Ethereum | every finalized checkpoint: ~225 a day, 11 MB | every 8: 28 a day, 1.4 MB |
| Solana | grid of 150 slots: up to 1,440 a day, **144 MB** | 9,000 slots: 24 a day, 2.4 MB |

Solana is cheap today only because most observations fail (HTTP 413 from the
provider). **Fixing the provider without changing the grid would add ~140 MB a day.**

Nothing is lost by attesting less often: each attestation signs an MMR root that
covers every earlier checkpoint. Only the age of the newest attested one changes
(about an hour). Both intervals are Root calls (`set_attestation_interval`,
`set_solana_interval`): no new release, no new genesis.

## 6. Phase 3 — dropping old data

Three kinds of data, three answers:

| data | today | proposal |
|---|---|---|
| **state of old blocks** | validators already keep only the last 256 states; the gateway keeps all | validators unchanged; gateway: see decision 5 |
| **bodies** | everybody keeps all | validators keep the last ~30 days (`--blocks-pruning`), archives keep all |
| **headers** | everybody keeps all | keep: ~1.6 GB a year after phase 1; Substrate has no header pruning |
| **current state** (checkpoints, MMR, bindings) | never removed | **keep, rule 18**: it is the vault; ~tens of MB a year |

**The constraint.** Bodies are not just history: the signatures of attestations
(`.qvatt`) and of bindings (`.qvbind`: classical + ML-DSA + SLH-DSA) exist *only*
there; the state keeps an index (who signed, in which block). If every node pruned
its bodies, the evidence would be gone. So "keep only the latest finalized data"
is right for validators and wrong for the network. Before any validator prunes:

1. at least **two independent archive nodes** (today the gateway would be the only one);
2. an **evidence export**: a job that writes each attested checkpoint as `.qvatt` and
   each binding as `.qvbind` to plain files with a hash manifest, verifiable offline
   and copied off the hosts (object storage, a mirror). The evidence then survives
   the chain itself, which is the point of a vault;
3. a new node can join: warp sync from pruned validators, or full sync from an archive.

`GrandpaPruningFilter` (already in use) keeps blocks that carry a justification.

## 7. Budget

Per node and per day, 4 validators. Estimates from the measurements of §1.

| after | GRANDPA rounds | headers | bodies | total | a year |
|---|---:|---:|---:|---:|---:|
| today | ~5,200 MB | 68 MB | 28 MB | ~5,300 MB | ~1.9 TB |
| phase 0 | constant | 68 MB | 28 MB | ~100 MB | ~35 GB |
| phase 1 | constant | ~5 MB | 28 MB | ~35 MB | ~12 GB |
| phase 2 | constant | ~4 MB | ~5-6 MB | **~10 MB** | **~3.5 GB** |
| phase 3, validators | constant | ~4 MB | 30-day window | ~4 MB | ~1.5 GB |

Target to enforce: **an archive node under 5 GB a year with 4 validators**, checked
by an alert on the testnet. Signatures grow with the validator set (100 validators:
25 × the attestation bodies), so a larger set needs signature aggregation (M5
research) or fewer signers per attestation. Not needed now.

## 8. Decisions needed

| | question | proposal |
|---|---|---|
| 1 | phase 0 now, before anything else | **yes**; validators stay stopped until the fixed image is ready |
| 2 | `gossip_duration` | **1,000 ms** |
| 3 | heartbeat of empty blocks | **10 minutes** |
| 4 | testnet cadence | **production values** (6 / 8 / 9,000 slots) |
| 5 | gateway: state of every old block | **keep for now** (small; measure after phase 1), it makes any past proof reproducible |
| 6 | body window on validators | **30 days**, only once two archives and the export exist |

## 9. Order

Phase 0 (restart the testnet on it) → phase 2 (two Root calls, before the Solana
provider is fixed) → phase 1 → phase 3. Phases 0 and 1 are node releases, phase 2 is
configuration, phase 3 is operations plus the export tool. None needs a new genesis.
