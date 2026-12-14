# M3 step 3 — Ethereum finalized checkpoints

Status: **implemented** (decisions of §7 approved 2026-12-14; §8 has the
implementation notes). Verified live on the Docker testnet (2026-12-14).
Builds on: [`M3-checkpoints.md`](M3-checkpoints.md) (Bitcoin light client) and
[`M3-attestations.md`](M3-attestations.md) (dual-signature attestations), both done.

## 1. Goal

Record, under post-quantum signatures, which Ethereum blocks were **finalized**,
with the data that later proofs (M4 key bindings, M5 ownership proofs) need:

| field | why |
|---|---|
| beacon slot, beacon block root | identifies the finalized checkpoint |
| execution block number, block hash, timestamp | what users and explorers call "the block" |
| execution **state root** | root of all accounts and balances: an M4/M5 proof that "address X held Y at block N" is a Merkle-Patricia proof against it |

Every recorded checkpoint is appended to an **Ethereum MMR** (same construction as
Bitcoin's, separate accumulator, domain `quantum-vault/v1/eth-leaf`), so one
attested root covers every earlier checkpoint.

## 2. How Quantum Vault learns what Ethereum finalized

Proof of work let the Bitcoin pallet check headers by itself. Ethereum's
finality is a vote of about a million validators, too many to verify on chain.
The standard answer, used by every Ethereum light client and by Snowbridge on
Polkadot, is the **sync-committee light-client protocol** (Altair+):

* Every ~27 h (256 epochs, one *period*) a **sync committee** of 512 validators
  is drawn at random from the whole set.
* Every slot it signs the head with one **aggregated BLS12-381 signature**.
* A `LightClientUpdate` carries: an attested header, the committee's aggregate
  signature over it, a **Merkle branch** proving which header is *finalized* in
  the attested state, and (once per period) the **next committee** with its branch.
* Since Capella the finalized header comes with its **execution payload header**
  and a branch into the beacon block body: block number, hash, state root are
  proven too.

The pallet keeps the current and next committee (2 × 512 × 48-byte keys ≈ 49 KB
of state) and checks for every update:

1. fork-aware signing domain (genesis validators root + fork version of the
   signature slot);
2. **≥ 2/3 participation** (342 of 512) and a valid `fast_aggregate_verify`;
3. finality branch (finalized header is in the attested state), execution branch
   (execution header is in the finalized block);
4. the finalized slot is newer than the last recorded one, and
5. on a period change: the next committee branch, then rotation.

### Trust model (explicit)

* A forged update needs **2/3 of a randomly drawn sync committee** to sign a
  wrong finalized header. Sync-committee signing is not slashable today, so this
  is weaker than Ethereum's own finality (Casper FFG, with slashing). It is the
  same assumption as every light client and Snowbridge. The ≥ 2/3 participation
  rule (the spec only requires 1) keeps a committee minority from finalizing
  anything.
* Only **finalized** headers are recorded, never optimistic heads.
* The relayer is untrusted, exactly as for Bitcoin.
* Start: a **trusted bootstrap** (weak-subjectivity checkpoint) in genesis, like
  Bitcoin's start at 977,760: a recent finalized block root + its sync committee,
  stored as a fixture and checked by a test (committee branch against the header's
  state root).
* Upgrade path (later, M5 research): replace the sync-committee check with a
  STARK proof of full Casper FFG finality.

### The quantum caveat

BLS12-381 is **not** post-quantum. When quantum computers can forge BLS, sync
committee signatures stop meaning anything. That is fine for a vault, whose value
is what it recorded *before* that day: the records stay, signed with ML-DSA +
SLH-DSA. But the light client must **stop** then: Root can halt the Ethereum
source (`set_eth_halted`), and the attestation statements already in place keep
their meaning. (Bitcoin is different: its headers are checked by proof of work,
which a quantum computer only speeds up quadratically.)

## 3. Implementation choice

| | |
|---|---|
| **A (proposed)** | Own light-client state machine in `pallet-checkpoints` (`eth.rs`, ~400 lines) on the **standard** `LightClientUpdate` / `LightClientFinalityUpdate` of the beacon API, reusing `snowbridge-beacon-primitives` 0.23 (part of the same polkadot-sdk stable2611 release we use) for SSZ types, `hash_tree_root`, Merkle branch checks and BLS (`fast_aggregate_verify`, milagro). |
| B | The whole `snowbridge-pallet-ethereum-client`. Its updates also need a `block_roots` proof, so the relayer needs full **beacon-state** access (a beacon node of our own; public endpoints don't serve states). And it keeps only a ring buffer of headers, built for bridge messages. |
| C | From scratch with arkworks BLS12-381 + `sp-crypto-ec-utils` host functions: faster on chain, more code of our own in the security-critical part. |

A keeps the hard cryptography in code that runs in production on Polkadot (the
Snowbridge bridge), and lets the relayer use **any** beacon API with the light
client endpoints, including public ones. Cost on chain, from Snowbridge's
benchmarks of the same primitives: ~26 ms for a finality update, ~120 ms with a
committee rotation (once a day). Well inside a 6 s block.

### Forks

Mainnet today is **Fulu** (Fusaka), which uses Electra's generalized indices
(finalized root 169, next committee 87, execution payload 25 in the body).
**Glamsterdam/Gloas** (ePBS) changes the beacon state and moves the execution
payload out of the beacon block; it is live on Sepolia, scheduled on Hoodi
(Dec 15, 2026), and has **no mainnet date** yet. Plan: Fulu now, fork table keyed
by epoch; Gloas added in this step if its light-client format is final, tested on
Hoodi, enabled for mainnet with a runtime upgrade once the fork epoch is set.

## 4. Relayer

`qv-node eth-relay --beacon <URL> --suri //Ferdie`, same pattern as `btc-relay`:

* `GET /eth/v1/beacon/light_client/updates?start_period=P&count=N` to catch up
  committee periods (served for months back);
* `GET /eth/v1/beacon/light_client/finality_update` every epoch (6.4 min);
* submits `checkpoints.submit_eth_update(update)`, ML-DSA-signed, **free when it
  records a new finalized checkpoint** (like useful Bitcoin headers).

Sources: your own beacon node with the light-client server enabled (Lighthouse,
Lodestar, Nimbus, Teku, Prysm), or public endpoints that serve it (e.g.
publicnode, ChainSafe's Lodestar). Docker: a second relayer service, profile `relay`.

## 5. Attestations

Same mechanism as Bitcoin, generalised by source:

* statement unchanged (version 1): `source = 2` (Ethereum), `source_height` =
  beacon slot, `source_block_hash` = beacon block root, `accumulator_root/size` of
  the **Ethereum MMR** (execution number/hash/state root are in the MMR leaf, so
  they are covered);
* storage keyed by `(source, height)`; a separate interval per source;
* proposed Ethereum interval: **every 8 finalized epochs** (~51 min; Bitcoin's 6
  blocks are ~60 min). Test presets: every finalized checkpoint.
* `.qvatt` files and `qv-node attestation status|export|verify` gain `--source eth`.

Sizes: one finalized checkpoint per epoch is ~225 MMR leaves a day (state: a few
KB a day); attestations every 8 epochs with 4 validators ≈ 1.4 MB a day of block
bodies.

## 6. Plan

1. Fixtures: real mainnet `bootstrap`, a period's updates and finality updates
   (JSON, from a beacon API), with the expected roots.
2. `eth.rs`: SSZ/JSON types, update verification, committee rotation, fork table;
   unit tests on the real fixtures (valid, wrong signature, 2/3 rule, bad
   branches, stale slot, period skip).
3. Pallet: Ethereum state, MMR, `submit_eth_update`, genesis bootstrap,
   `set_eth_halted`, runtime API; attestations generalised by source.
4. `qv-node eth-relay` (+ Docker service, `testnet.sh` status line), mock-node tests.
5. Docs; live test on the Docker testnet against mainnet (and Hoodi for Gloas).

## 7. Decisions needed

| | proposal | alternative |
|---|---|---|
| light client | **A: own state machine on the standard light-client API + Snowbridge primitives** | B: full Snowbridge pallet (needs beacon state access) · C: own BLS with arkworks host functions |
| what is recorded | **every finalized checkpoint** (one per epoch) with execution number, hash, state root | only every N epochs |
| participation | **≥ 2/3 of the sync committee** | the spec minimum (1 signer) |
| start | **trusted bootstrap in genesis** (recent finalized root + committee, fixture checked by tests) | bootstrap by Root extrinsic after genesis |
| Ethereum attestation interval | **every 8 finalized epochs (~51 min)**; presets 1 | every finalized epoch |
| quantum cutoff | **Root halt of the Ethereum source**, records kept | automatic rule (later, with M4's cutoff policy) |
| Gloas | **Fulu now, Gloas in this step if its spec is final, tested on Hoodi** | wait for Gloas mainnet before starting |

## 8. Implementation notes

* **Code.** `pallets/checkpoints/src/eth.rs` (verification, no storage; JSON
  conversion of the beacon API under `std`), `eth_mainnet.rs` (genesis start),
  pallet calls `submit_eth_update` (5), `set_eth_halted` (6), `eth_bootstrap` (7,
  Root, for chains without a genesis start), `node/src/eth_relay.rs`.
* **Rules, as implemented** (store period *S*; finalized, attested, signature
  periods *F*, *A*, *G*): *G* ∈ {*S*, *S*+1 with a known next committee};
  *F* ≤ *S*+1, and *F* = *S*+1 (rotation) needs the next committee; a next
  committee is only taken from an update with *A* = *F*, and while *F* = *S* it
  must equal a known one; an update must record a newer finalized header or teach
  the unknown next committee, else `EthStale`. Participation ≥ 342 of 512 is
  checked before the signature; no update may be signed in the future (1 slot of
  drift, from the wall clock).
* **Forks.** Supported from Electra to just before Gloas, counted in the fork
  schedule (6th to 8th fork) so testnets work too; an update signed at or after
  `unsupported_from_epoch` is refused (`EthUnsupportedFork`). Root can install a
  new `Network` with `eth_bootstrap` when Gloas support lands.
* **Genesis.** Every preset starts at mainnet slot 15,859,712 (period 1936,
  Fulu): `fixtures/eth/genesis-bootstrap.scale`, built from
  `fixtures/eth/*.json` (`scripts/fetch-eth-fixtures.sh`) and checked by a test.
  The relayer then catches up one update per period from there.
* **Attestations** are generalised by source: storage keyed `(source, height)`,
  interval per source (`set_attestation_interval(source, n)`), runtime API
  `pending_attestations(member)` (one statement per source),
  `recent_attestation_due(source, n)`. Ethereum checkpoints are numbered by MMR
  leaf index, so "every 8" counts recorded checkpoints, not slots.
* **Sizes, measured:** a finality update extrinsic is 7.4 KB (ML-DSA-65 signed),
  a period update with a committee 32 KB.

Tests on the real mainnet fixtures: bootstrap (only the trusted root, committee
and execution branches), the period-1936 update teaching the next committee, the
period-1937 update rotating, the finality update finalizing execution block
26,628,183 with its hash and state root; tampering (execution state root,
finalized header, finality branch, attested header → BLS fails, next committee,
participation, future, unsupported fork) rejected; pallet flow (free, events,
MMR equal to the documented construction, halt); Ethereum checkpoints attested
3-of-4 with dual signatures; runtime: presets start the light client, the three
updates applied through `Executive` with ML-DSA-signed extrinsics at no fee;
node: the relayer catches up periods and then follows finality against a mock
node.
