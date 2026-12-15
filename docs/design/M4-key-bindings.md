# M4 — Key bindings and the Quantum Vault wallet

Status: **proposal** (awaiting approval before any code)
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
  already public on its chain (spent from, or always for Ethereum/Solana). For an
  unexposed Bitcoin address a quantum attacker has nothing to attack, which makes
  its binding stronger evidence.

## 5. The wallet

A dedicated wallet does both halves in one place:

1. **imports the seed** (BIP-39 mnemonic + optional passphrase) of an existing
   Bitcoin / Ethereum / Solana wallet and derives the standard addresses
   (BIP-84 `m/84'/0'/0'/0/i`, BIP-44 `m/44'/0'/…`, `m/44'/60'/0'/0/i`, Solana
   SLIP-10 `m/44'/501'/i'/0'`), or takes a signature from an external/hardware
   wallet instead of a seed;
2. **generates or imports the post-quantum key**;
3. creates both signatures, submits the binding, and exports the proof bundle (§6).

**Post-quantum key from the same seed (proposed default).** The key is derived
from the BIP-39 seed with a domain-separated KDF (`quantum-vault/v1/pq-binding/
<chain>/<path>`), so **the mnemonic the user already backed up recovers the
post-quantum key too**. A quantum attacker who recovers a classical private key
from a public key cannot climb back to the seed (hardened BIP-32 derivation is
HMAC-SHA512), so this key stays out of reach. It also prepares M5 (a STARK proof
that one seed controls both). Alternative: an independent random key, with its
own backup.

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

Self-contained, verifiable offline like `.qvatt`:
the binding and both signatures; the Quantum Vault block that included it with
the extrinsic's inclusion proof; a GRANDPA justification (ML-DSA-87 signatures of
the validator set) finalizing that block or a later one; the `.qvatt` files of the
anchors. `qv-wallet verify-proof` checks all of it against the genesis validator
and attestation sets.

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
| post-quantum key | **derived from the same BIP-39 seed** (one backup) | independent random key, separate backup |
| post-quantum signature of the binding | **dual ML-DSA-87 + SLH-DSA** (as attestations: a binding must last decades; 12.5 KB, paid once) | ML-DSA-65 alone (3.3 KB) |
| classical message formats | **chain standards (BIP-137, EIP-191, Solana off-chain)**, hardware-wallet compatible | a Quantum Vault-specific format (seed-only) |
| conflicts | **record all, address `Disputed`, earliest before cutoff has priority** | first binding wins, later ones refused |
| cutoff | **per chain, set by Root** | none in M4 |
| fees | **ordinary fee-paying extrinsic** | feeless with an authorization check |
| wallet | **CLI in M4, desktop/extension later on the same core** | GUI from the start |
