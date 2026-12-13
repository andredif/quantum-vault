# M3 step 2 — Dual-signature checkpoint attestations

Status: **proposal** (awaiting approval before any code)
Builds on: [`M3-checkpoints.md`](M3-checkpoints.md) (step 1, Bitcoin light client, done)

## 1. Why attestations

Step 1 records Bitcoin checkpoints on Quantum Vault, but the only signatures
that make them final are Quantum Vault's own consensus signatures: Aura seals
and GRANDPA votes, **ML-DSA only**. A checkpoint is meant to be shown to a court,
an exchange or a recovery fork years after Q-day. So it needs evidence that:

1. survives a break of **lattices** (ML-DSA) — hence a second, hash-based
   signature, SLH-DSA-SHAKE-128s, whose security rests only on SHAKE256
   (ARCHITECTURE §3);
2. is **self-contained**: it can be checked offline, without running Quantum
   Vault and without replaying its history, from one file.

An **attestation** is a statement about a checkpoint, signed by each validator
with a **dual signature** (ML-DSA-87 **and** SLH-DSA-SHAKE-128s, both must
verify; `qv-pq-crypto::dual`). It is *attested* when validators holding more than
2/3 of the attestation set have signed it.

The same machinery attests Ethereum and Solana checkpoints (steps 3–4): for
proof-of-stake chains, whose own signatures a quantum computer will forge,
attestations recorded **before** Q-day are the evidence that counts.

## 2. Measured cost (cloud sandbox, release build)

| | ML-DSA-87 + SLH-DSA-SHAKE-128s |
|---|---|
| dual signature | **12,485 B** (4,627 + 7,856 + framing) |
| dual public key | 2,626 B |
| sign | **621 ms** (SLH-DSA dominates) |
| verify | **0.8 ms** |

## 3. Cadence: every N settled blocks, not every block

An attestation signs the **MMR root**, which commits to *every* settled block
before it. Attesting every 6th block therefore covers every block; attesting
every block only shortens the time until the newest block is attested (≤ 10 min
instead of ≤ 1 h). That hour is the only thing a silent Q-day can take away,
and it is negligible next to the evidence the bundles carry (keys and balances
that typically predate Q-day by months or years).

What every block would cost, as permanent chain data (signatures are kept in
block bodies, §6):

| validators | every block (144/day) | every 6th block (24/day) |
|---|---|---|
| 4 (testnet) | 7 MB/day, 2.6 GB/year | 1.2 MB/day, 0.4 GB/year |
| 100 | 180 MB/day, **65 GB/year** | 30 MB/day, 11 GB/year |

Proposal: **`AttestationInterval` = 6** Bitcoin blocks (≈ hourly) as a runtime
parameter that Root can change. On the 4-node testnet, 1 (every block) is
affordable. Signing time (0.6 s per attestation) is negligible at either rate.

## 4. The statement

What each validator signs, SCALE-encoded:

```
CheckpointStatement {
    version:           u8 = 1,
    qv_genesis:        [u8; 32],   // which Quantum Vault chain
    source:            u8,         // 1 = Bitcoin mainnet; 2 = Ethereum, 3 = Solana later
    source_height:     u64,        // Bitcoin height (Ethereum epoch / Solana slot later)
    source_block_hash: [u8; 32],   // internal byte order
    accumulator_root:  [u8; 32],   // MMR root after this block
    accumulator_size:  u64,        // MMR leaf count
    qv_block_number:   u32,        // Quantum Vault block that settled the checkpoint…
    qv_block_hash:     [u8; 32],   // …which must be GRANDPA-finalised before signing
    qv_timestamp_ms:   u64,        // its timestamp: the "observed before" time
    set_id:            u64,        // attestation set that signs
}
```

Signed with `DualKeypair::sign(statement, ctx = "quantum-vault/v1/checkpoint")`:
the FIPS context separates it from every other signature in the system, and the
dual binding stops either half being stripped or reused alone.

Validators sign only statements whose Quantum Vault block is **finalised** and
whose content matches their own state; a validator never signs two different
statements for the same `(source, source_height, set_id)`.

## 5. Export format (`.qvatt`)

A self-contained file, SCALE-encoded, verifiable offline:

```
"QVAT" ‖ format version u8 = 1
statement:      CheckpointStatement
set:            { set_id: u64, members: Vec<DualPublicKey (2,626 B)>, provenance }
signatures:     Vec<(member index u16, DualSignature (12,485 B))>
```

Valid if: more than 2/3 of `members` have a dual signature that verifies over
the statement; indices are distinct; the set is trusted through `provenance`.

`provenance` in step 2 is **genesis**: the set is fixed in the chain's genesis,
and the verifier compares its hash with a published value (README, the
repository, a printed paper copy). Set changes signed by the previous set
(handoff chains) come with dynamic validator sets later; the field is versioned
for that.

Sizes: 4 validators ≈ 60 KB; 100 validators ≈ 1.1 MB. A JSON view (hex fields)
is printed by the tool for humans. Tools:

* `qv-node attestation export --height <h>` → `.qvatt` (from a node's RPC);
* `qv-node attestation verify <file> [--set-hash <hex>]` → offline check, no
  network; prints the statement and which members signed.

M4's proof bundle will embed a `.qvatt` plus an MMR inclusion proof.

## 6. On chain

`pallet-checkpoints` gains:

* `AttestationSet`: `{ set_id, members: BoundedVec<DualPublicKey> }`, set at
  genesis (dev chains: the `//Alice` … keys), changed by Root.
* `attest(statement, member, signature)`: an **unsigned** extrinsic. Validation
  (`ValidateUnsigned`, before it enters the pool): the member exists, the
  statement equals the one derived from the stored checkpoint, the dual signature
  verifies (two host-function verifications, ~1 ms), no earlier attestation from
  this member for this checkpoint. Invalid ones never reach a block, so it costs
  validators no fees and cannot be spammed.
* State keeps only a small record per attested checkpoint: which members signed
  and in which Quantum Vault block (`AttestationBlocks`); the 12.5 KB signatures
  stay in the block bodies (archive nodes, the exporter) instead of state.
  `Event::CheckpointAttested { height }` when the 2/3 threshold is crossed.

Off chain, in the node: a task like the GRANDPA voter watches finalised blocks
for checkpoints due (`height % interval == 0`), builds the statement, signs it
with the validator's dual key from the keystore (new key type `qvat`, ML-DSA-87 +
SLH-DSA derived from one seed) in a blocking thread, and submits `attest`.

## 7. Plan

1. `qv-pq-crypto`/`qv-pq-substrate`: dual keys in `QvKeystore` (key type `qvat`),
   dual verification usable from the runtime (two host calls + binding).
2. Pallet: attestation set, statement derivation, `attest` + `ValidateUnsigned`,
   threshold, events, runtime API (statement and signers of a height).
3. Node: attestation worker; `--alice` … insert the dev `qvat` keys.
4. Tools: `attestation export` / `verify`, `.qvatt` format with test vectors.
5. Tests: unit (statement, threshold, duplicates, wrong set/chain, stripped
   half), runtime e2e, node worker against a mock; live on the Docker testnet
   (4 validators attest every 6th settled block; export and verify offline).

## 8. Decisions needed

| | proposal | alternative |
|---|---|---|
| cadence | **every 6 settled Bitcoin blocks**, runtime parameter | every block (affordable on the testnet only) |
| attestation set | **the validators, fixed at genesis**, Root can replace it | tied to GRANDPA set changes (needs session management, later) |
| signatures stored | **block bodies** + small index in state | in state (simpler export, unbounded growth) |
| submission | **unsigned extrinsic with `ValidateUnsigned`** | signed by a funded validator account |

## 9. Later

* Handoff chains for set changes (each new set signed by the previous one).
* Anchoring the hash of each attested statement **into Bitcoin** (OP_RETURN):
  Bitcoin's proof of work would then also timestamp Quantum Vault's statements,
  independently of Quantum Vault's own validators.
