# M3 step 4 — Solana checkpoints

Status: **phase 1 implemented** (decisions of §6 approved 2026-12-14; §7 has
the implementation notes). Verified live on the Docker testnet (2026-12-14).
Builds on: `M3-checkpoints.md` (Bitcoin), `M3-ethereum.md` (Ethereum),
`M3-attestations.md` (dual-signature attestations), all live.

## 1. Where Solana stands (December 2026)

* **Alpenglow** replaced TowerBFT on mainnet on 2026-10-21 (epoch 1064). Votes are
  no longer transactions: validators exchange BLS12-381 votes and aggregate them
  into **certificates** (aggregate signature + signer bitmap over the epoch's
  validators in stake order, ~200 B). A block is final with a fast-finalization
  certificate (≥ 80 % of stake notarized it) or a notarization plus a
  finalization certificate (≥ 60 % each). Certificates sign the **block id**, a
  Merkle root over the block's shreds and its parent.
* So, unlike before, a Solana light client is *possible*. Two gaps keep it from
  being trustless today:
  1. **Nothing on chain commits to the validator set** (BLS keys + stakes of the
     ~660 admitted validators). A light client must be *given* each epoch's set
     (epochs last ~2 days) and trust whoever gave it. The proposed fix (a hash of
     the next epoch's ranked set in a block footer) is not implemented.
  2. **Data access:** standard RPC serves neither certificates (block footers)
     nor shreds; a relayer would need its own validator-grade node fetching them
     over the repair protocol, soon after the slot (validators prune).
  Also: Solana has no state root with inclusion proofs (SIMD-0215) and no receipts
  root, so a checkpoint can prove *which block was final*, not account balances.
  Rotor (Alpenglow phase 2) will change block distribution again.
* Solana's Ed25519 and BLS keys are not post-quantum either: same cutoff policy
  as Ethereum (Root halts the source, records stay).

## 2. Options

| | trust | engineering | ready |
|---|---|---|---|
| **A. Alpenglow certificate light client** | ≥ 60/80 % of Solana stake signed the block, **plus** whoever supplies each epoch's validator set | high: BLS over ~660 keys on chain (fine), but a relayer with repair-protocol access to footers, an unstable format (v0.x tools, Rotor ahead) | not before the two gaps close |
| **B. Validator-attested observations** (proposed, phase 1) | 2/3 of the **Quantum Vault attestation set**, each reading finalized blocks from ≥ 2 independent Solana RPC providers | low: reuses the attestation machinery | now |
| C. A + B: the attestation set pins each epoch's Solana validator set, certificates verified on chain | 2/3 QV set for the set, Solana stake for finality | as A | as A |

**Proposal: B now, labelled for what it is; A or C later** when Solana commits to
its validator set on chain and RPC serves certificates. Every Solana checkpoint
records *how* it was verified (`Attested` today, `Certified` later), so the two
kinds are never confused and an upgrade does not rewrite history.

## 3. Phase 1 design (option B)

### What is recorded

For target slots on a fixed grid (every `SolanaInterval` slots; proposed 9,000 ≈
1 h at 400 ms slots; test presets 150 ≈ 1 min): the **first non-skipped block at
or after the target slot** at `finalized` commitment:

| field | from (`getBlock`, `finalized`) |
|---|---|
| slot, parent slot, block height | `slot`, `parentSlot`, `blockHeight` |
| blockhash, previous blockhash | `blockhash`, `previousBlockhash` (base58, 32 bytes) |
| block time | `blockTime` (validator-estimated, seconds) |

The rule is deterministic, so honest validators observe the same thing.

### Flow

1. **Observe** (off-chain, each validator's node): when the target slot is
   finalized on Solana, read the block from every configured RPC provider
   (`--solana-rpc`, at least 2, independent operators). If they disagree, do
   nothing and log it.
2. **Sign** the observation `(version, qv_genesis, set_id, source = 3, slot, …)`
   with the dual ML-DSA-87 + SLH-DSA key; submit `checkpoints.observe_solana` as a
   feeless general transaction (authorized before the pool, like `attest`).
3. **Record**: when 2/3 of the set have signed the *same* observation, it is
   appended to a Solana MMR (domain `quantum-vault/v1/sol-leaf`) as a checkpoint
   with `verification = Attested { set_id, signers }`. Conflicting observations
   for one target are kept apart; if none reaches 2/3, the target is skipped and
   an event says so (an alarm: providers or validators disagree).
4. **Attest** as for Bitcoin and Ethereum: the usual `CheckpointStatement`
   (source 3, slot, blockhash, Solana MMR root) signed in the next blocks, so
   `.qvatt` files and `qv-node attestation export|verify` work unchanged. The
   observation signatures stay in the block bodies too.

### Cost

Two dual-signature rounds per checkpoint (observation, attestation), 4
validators: ~100 KB of block bodies per hour, **~2.4 MB a day** per node with the
proposed interval. Nothing on chain verifies BLS for Solana in phase 1.

### Trust, stated plainly

A forged Solana checkpoint needs 2/3 of the Quantum Vault validators to sign a
block Solana did not finalize (or 2/3 of them to read from colluding providers).
That is weaker than Bitcoin (proof of work, checked on chain) and Ethereum (sync
committee BLS, checked on chain), and the docs, the runtime API and the `.qvatt`
report will say so (`"verification": "attested by the Quantum Vault set"`).
Mitigations: providers per validator, different providers across validators,
the skip alarm, and phase 2.

## 4. Phase 2 (later, separate approval)

When the validator-set commitment lands on Solana (or accepting option C):
verify finalization certificates on chain (`Certified`), the attestation set
only pinning epoch sets (C) or nothing at all (A). BLS12-381 verification over
~660 keys costs about as much as the Ethereum update already does.

## 5. Plan (phase 1)

1. Solana observation type, deterministic target rule, Solana MMR, storage,
   `observe_solana` (authorize + dispatch), 2/3 recording, skip event,
   `set_solana_interval`, `set_solana_halted`, genesis start slot, runtime API.
2. Attestations: source 3 (statement from the Solana checkpoint).
3. Node: Solana RPC client (`getBlocks`, `getBlock` with `finalized`), observer in
   the attestation worker, `--solana-rpc` (repeatable), CLI `--source sol`.
4. Docker: validators get two public Solana RPC endpoints by default;
   `testnet.sh status` line.
5. Tests: pallet (2/3 recording, conflicting observations, skip, replay, wrong
   target, Root calls), node (provider disagreement, skipped slots) with real
   mainnet `getBlock` fixtures; docs; live test.

## 6. Decisions needed

| | proposal | alternative |
|---|---|---|
| approach | **B now (attested by the QV set, labelled), A/C later** | wait for the Solana set commitment and build A directly |
| cadence | **every 9,000 slots (~1 h)**; presets 150 | finer (e.g. 750 slots ≈ 5 min, ~12× the bytes) |
| RPC sources | **≥ 2 independent providers per validator, must agree** | 1 provider |
| recording rule | **2/3 of the set on an identical observation**, else skip with an alarm event | majority, or all members |
| two rounds | **observation, then the usual attestation** (uniform `.qvatt`) | one round (validators sign an observation that already includes the next MMR root) |
| quantum cutoff | **Root halt, records kept** (as Ethereum) | — |

## 7. Implementation notes (phase 1)

* **Code.** `pallets/checkpoints/src/sol.rs` (types, grid), pallet calls
  `observe_solana` (8, feeless general transaction authorized before the pool),
  `set_solana_interval` (9, Root: the grid restarts at the next target),
  `set_solana_halted` (10, Root); `node/src/sol_rpc.rs` (providers, agreement);
  the observer runs in the attestation worker (`node/src/attestation.rs`), every
  20 s, only with `--solana-rpc` given at least twice.
* **What is signed:** SCALE of `("quantum-vault/v1/sol-observation", observation)`
  with the dual key, so an observation signature can never pass as an attestation
  signature (test). The observation binds the Quantum Vault genesis and set id.
* **Rules:** a target is any grid slot at or after `next_target`; the block must
  be at or after its target, after its parent, and after the last recorded slot;
  one observation per member and target; at most 8 targets collect votes at once
  (the oldest is dropped). Reaching 2/3 records the checkpoint, moves
  `next_target` past it, closes every older target (`SolanaTargetsSkipped`), and
  forgets their votes. A second, different observation for a target emits
  `SolanaConflict`.
* **The MMR leaf includes the verification kind** (`Attested { set_id, signers }`),
  so a later `Certified` record is distinguishable inside the accumulator too.
* **Presets:** grid every 150 slots (~1 min) so the testnet shows checkpoints
  quickly; the mainnet value is 9,000 (`sol::DEFAULT_INTERVAL`). Docker
  validators read `https://api.mainnet-beta.solana.com` and
  `https://solana-rpc.publicnode.com` (`QV_SOLANA_RPC_1/2` to change them).
* **`.qvatt`** for Solana: `qv-node attestation export --source sol --height
  <slot>`; the report says the block was attested by the set, not verified on chain.

Tests: pallet (disabled without a grid, 3-of-4 recording and late member,
conflicts and no vote switching, every invalid observation refused by the pool
check, skipped targets, Root grid change, attestation of a Solana checkpoint,
SCALE layout for the status script), runtime (preset grid; an observation as a
feeless general transaction through `Executive`), node (getBlock parsing and
base58, first block after a skipped target, provider disagreement, too few
providers, JSON-RPC client against a mock).
