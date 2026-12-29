# M4 — Key bindings and the Quantum Vault wallet

Status: **approved** (2026-12-15), with one change: the post-quantum key is an
**independent random key with its own mnemonic** (§5). Implementation in two
steps: step 1 wallet core + pallet + CLI; step 2 proof bundles (§6).
Builds on: M3 (Bitcoin, Ethereum and Solana checkpoints with dual-signature
attestations, live).

## 1. Goal

Let the owner of a Bitcoin, Ethereum or Solana address declare **today**, while
ECDSA/Schnorr/Ed25519 are still unforgeable, which **post-quantum key** speaks for
that address after Q-day, and make that declaration provable later by anyone:

> "Before *date* (anchored to the checkpoints of the three chains), the holder of
> the classical key of *address* and the holder of post-quantum key *K* jointly
> signed this binding."

After Q-day a quantum attacker can forge the classical signature, but not a
binding dated before the cutoff, and not the post-quantum signature.

## 2. The binding

```
Binding {
  version, qv_genesis,
  chain: Bitcoin | Ethereum | Solana,
  address,                         // as the chain encodes it (see §3)
  pq_public_key,                   // the user's post-quantum key
  nonce,                           // per address, against replay
  anchors: [(source, height, mmr_root)],   // latest checkpoint of each chain
}
```

Two signatures over it:

* **classical**, with the address's key, in the chain's **standard message
  format**, so wallets and hardware wallets can produce it without seeing a seed:
  Bitcoin "Signed Message" (BIP-137) for P2PKH/P2WPKH, BIP-322 for Taproot (later);
  Ethereum `personal_sign` (EIP-191); Solana off-chain message signing (Ed25519).
  The signed text is human readable ("Quantum Vault key binding: address … to
  post-quantum key … at …") so the user sees what they sign.
* **post-quantum**, with the new key, over the SCALE encoding.

The pallet checks both on chain (secp256k1 recovery and Ed25519 are host functions
already in the runtime), checks the anchors against the recorded checkpoints, and
records `(chain, address) → BindingRecord { key, block, anchors, status }`.

## 3. Address types (first version)

| chain | address | classical key | message format |
|---|---|---|---|
| Bitcoin | P2WPKH (`bc1q…`), P2PKH (`1…`) | secp256k1 ECDSA | BIP-137 |
| Bitcoin | P2TR (`bc1p…`) | secp256k1 Schnorr | BIP-322 (step 2) |
| Ethereum | EOA (`0x…`) | secp256k1 ECDSA | EIP-191 |
| Solana | system account (base58) | Ed25519 | off-chain message |

Multisig, P2SH/P2WSH scripts and smart-contract wallets need per-script rules and
are out of scope for M4.

## 4. Rules (proposal)

* **Conflicts are recorded, never overwritten.** A second binding of the same
  address to another key marks the address `Disputed` and keeps both, each with
  its anchors. The earliest binding before the chain's cutoff has priority; a
  dispute is evidence for whoever relies on the record (custodian, court,
  protocol), not something the chain resolves alone.
* **Rotation and revocation** are signed by the bound post-quantum key alone (no
  classical signature), so they keep working after Q-day.
* **Cutoff per chain** (Root, later governance): after it, bindings that rely on a
  classical signature are refused for that chain, because classical signatures
  stop meaning anything. Records made before stay.
* **Fees**: a binding is an ordinary signed, fee-paying extrinsic (anti-spam:
  addresses are free to create). Fee payer: the wallet's Quantum Vault account,
  which can be the same post-quantum key.
* **Exposed public keys**: the record notes whether the address's public key was
  already public on its chain (after its first transaction for Bitcoin P2PKH/P2WPKH and
  Ethereum, whose addresses are hashes; always for Solana). For an unexposed address a
  quantum attacker has nothing to attack, which makes its binding stronger evidence.
  **But the binding itself exposes the key**: the ECDSA signature is public and the key
  can be recovered from it. The Binding page therefore asks for an explicit
  confirmation before a Bitcoin or Ethereum address signs (2026-12-29).

## 5. The wallet

A dedicated wallet does both halves in one place:

1. **imports the seed** (BIP-39 mnemonic + optional passphrase) of an existing
   Bitcoin / Ethereum / Solana wallet and derives the standard addresses
   (BIP-84 `m/84'/0'/0'/0/i`, BIP-44 `m/44'/0'/…`, `m/44'/60'/0'/0/i`, Solana
   SLIP-10 `m/44'/501'/i'/0'`), or takes a signature from an external/hardware
   wallet instead of a seed;
2. **generates or imports the post-quantum key** (its own mnemonic, see below);
3. creates both signatures, submits the binding, and exports the proof bundle (§6).

**Post-quantum key: independent, with its own mnemonic (approved).** The wallet
generates 256 bits of fresh randomness, shown as a **separate 24-word BIP-39
mnemonic**; the dual ML-DSA-87 + SLH-DSA key is derived from it
(`SecretRoot::from_mnemonic` → hard junction `quantum-vault/v1/binding-key`). The
user backs it up separately from the wallet seed: a leak of the classical wallet's
seed (or of a single derived private key) reveals nothing about the post-quantum
key, and losing it never puts the classical funds at risk. The price is a second
backup. (The alternative, deriving it from the same seed, was not chosen.)

**Seed handling.** Read from the terminal or stdin only (never a command-line
argument), never written to disk, zeroized after use; an **offline mode** builds
and signs the binding on an air-gapped machine and writes a file that an online
machine submits.

**Steps.**
* **M4: command line** (`qv-wallet`): `import`, `addresses`, `pq-key`, `bind`
  (online or `--offline`), `submit`, `rotate`, `revoke`, `export-proof`,
  `verify-proof`; also `bind --external` (prints the text for a hardware wallet,
  reads its signature back).
* **Later (M5/M6): desktop app and browser extension** on the same core library
  (`qv-wallet-core`, Rust, compiled to Wasm), with Ledger/Trezor message signing.

## 6. Proof bundle (`.qvbind`)

Self-contained, verifiable offline like `.qvatt`. As implemented (step 2):

* the binding and **both signatures** (classical over the readable text,
  ML-DSA-87 + SLH-DSA over its encoding), taken from the `bind` extrinsic;
* a finalized Quantum Vault **header** F (at or after the record's block) and a
  **GRANDPA justification** of F: ML-DSA-87 precommits carrying ≥ 2/3 of the
  weight of the authority set, plus that set and its id;
* a **state proof** against F's state root of the address summary
  (`Addresses`), **every** record of the address (`Bindings`, so disputes,
  rotations and revocations up to F are visible) and the **checkpoints** the
  binding is anchored to (`Checkpoints` / `EthCheckpoints` / `SolCheckpoints`,
  whose MMR roots must equal the anchors).

The state proof replaces the extrinsic inclusion proof of the first draft: it
proves the chain's verdict (the record exists, with its status), not only that a
transaction was included. The anchors' `.qvatt` files are not embedded: the
anchor checkpoints are proven from F's state, which the same justification
finalizes; `qv-node attestation export` still gives them, and their dual
signatures, to whoever wants them.

`qv-wallet verify-proof file.qvbind` checks all of it with no node and prints
what is proven (address, key id, record block, anchors, finalized block, status
and the other records of the address at F). The only trust input is the GRANDPA
authority set: the report prints its hash (`grandpa.set_hash` = BLAKE2-256 of
`quantum-vault/v1/grandpa-set`, set id, authorities), and
`--authorities-hash 0x…` pins it.

## 7. Plan

1. `qv-wallet-core`: BIP-39/32, SLIP-10, address encodings, message formats,
   PQ key derivation; test vectors from the BIPs and from real wallets.
2. `pallet-key-binding`: types, verification of both signatures, anchors,
   records, conflicts, rotation, revocation, cutoff, runtime API; weights.
3. `qv-wallet` CLI, offline and external modes.
4. Proof bundle export and verification.
5. Testnet: bind real mainnet addresses (yours, with tiny balances or none),
   conflict and rotation scenarios; docs.
6. Later: BIP-322 / Taproot; desktop app and browser extension.

## 8. Decisions needed

| | proposal | alternative |
|---|---|---|
| post-quantum key | ~~derived from the same BIP-39 seed~~ | **independent random key, own 24-word mnemonic (approved)** |
| post-quantum signature of the binding | **dual ML-DSA-87 + SLH-DSA** (as attestations: a binding must last decades; 12.5 KB, paid once) | ML-DSA-65 alone (3.3 KB) |
| classical message formats | **chain standards (BIP-137, EIP-191, Solana off-chain)**, hardware-wallet compatible | a Quantum Vault-specific format (seed-only) |
| conflicts | **record all, address `Disputed`, earliest before cutoff has priority** | first binding wins, later ones refused |
| cutoff | **per chain, set by Root** | none in M4 |
| fees | **ordinary fee-paying extrinsic** | feeless with an authorization check |
| wallet | **CLI in M4, desktop/extension later on the same core** | GUI from the start |

## 9. Implementation notes (step 1)

* **Crates.** `crates/wallet-core` (`qv-wallet-core`: BIP-39, BIP-32, SLIP-10,
  address encodings, message signing, the independent post-quantum key),
  `pallets/key-binding` (`pallet-key-binding`, runtime index 8), `wallet`
  (`qv-wallet` binary). The binding text, address encodings (bech32, base58check,
  EIP-55) and verification live in the pallet (`binding.rs`, `no_std`) and are
  used as is by the wallet, so the wallet always signs exactly what the chain
  checks.
* **Message formats.** Bitcoin BIP-137 with the address's own header range
  (P2PKH 27–34, P2WPKH 39–42, and 31–34 for P2WPKH as Electrum/Sparrow write it);
  Ethereum EIP-191 (`v` 27/28 or 0/1); Solana Ed25519 over the UTF-8 text, as
  Phantom/Solflare `signMessage` (the Ledger off-chain message format is a later
  addition).
* **Post-quantum key.** `PqWallet`: 24 words from 256 bits of OS randomness →
  `SecretRoot::from_mnemonic` → hard junction `quantum-vault/v1/binding-key` →
  dual ML-DSA-87 + SLH-DSA; FIPS context `quantum-vault/v1/key-binding`; message
  domains `…/key-binding`, `…-rotate`, `…-revoke`.
* **Anchors.** The wallet asks the node for `binding_template(address)`: genesis,
  nonce and the latest checkpoint of each source; the pallet checks each anchor's
  MMR root against `pallet-checkpoints` (runtime `CheckpointAnchors`).
* **Not yet:** the "public key already exposed" flag (needs chain history the
  runtime does not have; can be added from the proof bundle side), Taproot
  (BIP-322), weights benchmarks.
* **Live-test fix (2026-12-15).** Rotation into a key that is already actively
  bound to the address (e.g. the disputing key) is refused (`AlreadyBound`), like
  a second `bind` of the same key: it left two active records of one key. The
  `disputed` flag is history ("a dispute happened"); `qv-wallet show` reports a
  dispute *now* only when the active records carry more than one key.
* **Step 2 (2026-12-16): proof bundles.** `qv-wallet export-proof --address …
  --binding N --out p.qvbind` and `qv-wallet verify-proof p.qvbind
  [--authorities-hash 0x…]` (`wallet/src/proof.rs`). The node now serves the
  GRANDPA RPC (`sc-consensus-grandpa-rpc`, node change only, no runtime change):
  `export-proof` uses `grandpa_proveFinality` when the node has stored a
  justification at or after the record (every 512 blocks and at set changes),
  otherwise it waits for the next one on `grandpa_subscribeJustifications`
  (websocket, a few seconds). The exporter verifies the bundle before writing it.
  Only records created by `bind` can be exported (a rotated record carries only
  the previous key's signature: export the original binding, whose state proof
  shows the rotation). ~52 KB with 4 validators (each precommit carries a
  2,592 B key and a 4,627 B signature).
* **Sizes.** A binding extrinsic is ~20.6 KB (ML-DSA-65 transaction signature +
  dual key 2,626 B + dual signature 12,485 B); paid once per address.

Tests: wallet core against the standard vectors (BIP-84 `bc1qcr8te4…`, BIP-44
`1LqBGSKu…`, Ethereum `0x9858EfFD…`, Solana `HAgk14Jp…` for the BIP test mnemonic;
BIP-32 and SLIP-10 test vector 1; web3.js's EIP-191 example), pallet (every
address kind; forged, mismatched, replayed, wrongly anchored bindings refused;
disputes kept; rotation and revocation by the post-quantum key only; cutoff;
Electrum-style headers), runtime (a wallet-signed binding through `Executive`,
fee paid), proof bundles (a binding in a real runtime state, a justification by
3 of 4 ML-DSA-87 authorities: verifies offline; 2 of 4, another state root,
another binding, a precommit for another round, an authority outside the set,
a wrong pinned set: all refused).
