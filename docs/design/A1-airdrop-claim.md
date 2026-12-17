# A1 — Airdrop claim for holders of the Solana launch token

Status: **proposal** (2026-12-17), to be approved before any code is written.
Builds on: M3 (Solana checkpoints, phase 1), M4 (key bindings, Solana Ed25519
`signMessage` binding text), W1 (browser extension, approved). The launch token
itself (an SPL token created on pump.fun, from outside the EU) is outside this
repository; this document covers only how its holders receive the Quantum Vault
native coin.

## 1. Goal

Holders of the launch token **T** on Solana at a snapshot slot **S** receive
Quantum Vault coins in proportion to their balance:

```
amount(owner) = balance_T(owner at S) × RATIO
```

claimed on the Quantum Vault chain with proof that they control the Solana
address. A claim is also the user's first **key binding**: the same signed text
binds the Solana address to their post-quantum key, so the airdrop onboards users
into the product the chain exists for.

Constraint from W1: fees are paid by the signer, and a new user owns nothing on
Quantum Vault. **A claim therefore must be feeless**, and safe to accept without
a fee.

## 2. Snapshot

* **What.** Every token account of mint T (SPL Token and Token-2022 programs
  both read), aggregated **by owner**, at slot S. Balances in T's base units
  (pump.fun tokens: 6 decimals, 10⁹ supply; to confirm on T's mint).
* **Exclusions.**
  * owners that are **not on the Ed25519 curve**: program-derived addresses —
    the pump.fun bonding curve, PumpSwap / Raydium pools, vaults, lockers. They
    can never sign a claim; counting them would only leave coins stranded;
  * a published list of **exchange and custodian addresses** (their balances
    belong to their customers, who must withdraw before S to take part);
  * the issuer's own wallets if decided (§9);
  * dust below a minimum balance (§9).
* **How.** Solana RPC serves current state only: a past slot cannot be queried
  later. The snapshot is therefore taken **live**, by a tool (`qv-node
  airdrop-snapshot`) that calls `getProgramAccounts` (filter: mint T) on **two
  independent providers** with `minContextSlot = S`, requires identical results,
  records the context slot actually served, and checks that the sum of all
  balances (excluded ones included) equals T's supply at that slot.
* **Anchor.** S is a grid slot that the validators attest (M3 Solana phase 1),
  so the snapshot is tied to a Solana block recorded in Quantum Vault's
  checkpoints.
* **Publication.** `snapshot.json` (every leaf, every exclusion with its reason),
  the Merkle root, and the tool's version: anyone with an archive of the same
  slot can recompute it.

## 3. Merkle commitment

```
leaf  = BLAKE2-256( "quantum-vault/v1/airdrop-leaf" ‖ SCALE(owner: [u8; 32], amount: u128) )
node  = BLAKE2-256( "quantum-vault/v1/airdrop-node" ‖ min(a, b) ‖ max(a, b) )
```

Sorted pairs, so a proof is a plain list of siblings (≤ 32 B × log₂ N: 17
hashes, 544 B, for 100,000 holders). Domain tags keep leaves and inner nodes
apart. `amount` is already the Quantum Vault amount (balance × RATIO), so the
pallet does no arithmetic on Solana units.

## 4. Pallet `pallet-airdrop` (runtime index 9)

**Storage.** `Root: H256`, `Total: Balance`, `ClaimedTotal: Balance`,
`Claimed: map [u8; 32] → BlockNumber`, `Window: (start, end)`.

**Genesis.** Root, Total and the window come from the chain spec; the pallet's
pot account is endowed with exactly `Total` (supply fixed and visible from block
0; nothing is minted later).

**Call `claim(claim, classical, pq_public, pq_signature, proof)`**, a **general
transaction** (no signer, no fee), authorized before the pool like `attest`
(M3):

1. window open, owner not in `Claimed`;
2. `proof` takes `leaf(owner, amount)` to `Root`;
3. the Ed25519 signature of the owner over the **claim text** (§5) verifies
   (host function, as `pallet-key-binding`);
4. the dual ML-DSA-87 + SLH-DSA signature over the claim's SCALE encoding
   verifies under a **new context `quantum-vault/v1/airdrop-claim`** (CLAUDE.md
   rule 6);
5. on success: `amount` moves from the pot to `destination`; the key binding of
   the Solana address to `pq_public` is recorded through
   `pallet-key-binding` exactly as a `bind` would (same record, anchors, dispute
   rules); `Claimed[owner]` set.

Checks 1–4 run in the authorization step: an invalid claim never enters the
pool, a valid one provides the tag `(airdrop, owner)` so duplicates are dropped,
and each leaf can be claimed once, which bounds the free work the chain can be
made to do (about 1 ms of verification per valid claim). Length as a `bind`
(~20 KB): ~190 claims per block at most (a block holds ~735 transfers of
~5.4 KB); the pool queues the rest.

After `end`: Root (later governance) decides what happens to the unclaimed part
of the pot (burn or treasury); nothing is redistributed automatically.

## 5. The claim text

One Phantom / Solflare signature does both things, so the text is a new kind next
to the M4 binding text (which is unchanged):

```
Quantum Vault airdrop claim and key binding
Solana address: <base58>
Amount: <QV amount, decimal>
Destination account: <SS58>
Post-quantum key: <key id>
Network: <genesis hash>
Anchors: bitcoin #…, ethereum #…, solana #…
Nonce: <n>
```

* The **destination** is in the signed text: a copied claim cannot be redirected,
  so front-running gains nothing.
* The **genesis** stops replay on another network (testnet → mainnet).
* The anchors and nonce are those of `binding_template`, so the recorded binding
  is indistinguishable from one made by `bind`.

## 6. Wallet (W1)

* A **Claim** screen: the user connects Phantom/Solflare on the companion page,
  the extension looks the address up in the published snapshot (sharded by the
  first byte of the owner: 256 static files, so a lookup downloads ~1/256 of it),
  shows the amount, builds the claim text, gets the Ed25519 signature, signs with
  the post-quantum key (< 1 s, spike), and submits the feeless transaction. The
  destination is the vault's own account (`//quantum-vault//account//0`), so the
  user ends with a funded account and an active binding.
* `qv-wallet claim` in the CLI for the same (paste mode for any wallet).
* **Ledger on Solana** signs the Ledger off-chain message format, which neither
  `bind` nor `claim` accepts yet (M4 §9): those users move the tokens to a
  software wallet before S, or wait for the pallet to accept the Ledger format
  (to add before the window opens, if many holders use Ledger).

## 7. Timeline

1. Launch of T; announcement of the rules (S or how S is chosen, exclusions,
   RATIO, window).
2. At S: snapshot taken live by two operators, compared, published.
3. Mainnet genesis carries Root, Total, window; claims open with the chain.
4. Rehearsal before all that: a token on Solana **devnet**, the same tool, a
   Quantum Vault testnet genesis with its root, claims through the extension.

## 8. Security notes

* The pallet trusts only the Merkle root, which is in genesis: an error in the
  snapshot is permanent. Hence two independent providers, the supply check, and
  publication before genesis is built.
* Feeless means the authorization step must stay cheap and bounded: proof first
  (hashes), then the existence check, then signatures. A claim for a leaf that is
  not in the tree costs only hashes.
* Claims use the classical Ed25519 key: they must happen before Solana's
  binding cutoff (M4 §4). The window ends well before any realistic Q-day; after
  the cutoff no new claims are possible.
* Holders whose tokens sit on an exchange at S get nothing: this must be
  announced before S.

## 9. Decisions needed

| | proposal | alternative |
|---|---|---|
| claim and binding | **one text, one Ed25519 signature: claim records a binding** | claim only (binding separate, then it costs a fee) |
| fees | **feeless general transaction, authorized before the pool** | pre-funded faucet pays the fee |
| supply | **pot endowed at genesis with exactly `Total`** | mint at claim |
| snapshot | **live at one attested grid slot S, two RPC providers, supply check** | several slots averaged (anti-sniping) |
| exclusions | **PDAs, exchange list, dust** | PDAs only |
| issuer wallets | **excluded** | included |
| RATIO and Total | to set (needs the native coin's tokenomics) | |
| window | **12 months from genesis**, then Root decides on the rest | no end |
| Ledger Solana format | **add to `pallet-key-binding` before the window opens** | not supported |
| new context | **`quantum-vault/v1/airdrop-claim`** | reuse `KEY_BINDING` (rejected: rule 6) |
