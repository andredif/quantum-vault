# Running a Quantum Vault dev chain

The node is a standard Substrate binary. Build and run it on **Linux, macOS or
WSL2** (Ubuntu recommended on Windows; native Windows builds of Substrate
nodes are not supported upstream).

## 1. Prerequisites (Ubuntu / WSL2)

```bash
sudo apt update
sudo apt install -y build-essential git clang curl libssl-dev llvm libudev-dev protobuf-compiler python3
curl https://sh.rustup.rs -sSf | sh            # if Rust is not installed
rustup component add rust-src
rustup target add wasm32-unknown-unknown wasm32v1-none
```

## 2. Build

```bash
cargo build --release -p qv-node      # first build: 20–60 min, needs ~8 GB RAM
```

The build also compiles the runtime to Wasm (`substrate-wasm-builder`), which is
why `rust-src` and a wasm target are needed. For native-only checks without
Wasm (tests, `cargo check`) set `SKIP_WASM_BUILD=1`.

## 3. Run

```bash
./target/release/qv-node --dev --tmp
```

The `dev` preset endows six **post-quantum** development accounts, derived
with ML-DSA-65 from the standard dev phrase at `//Alice`, `//Bob`, `//Charlie`,
`//Dave`, `//Eve` and `//Ferdie`. Their secret keys are public: dev and test
use only. Sudo is `//Alice`. Block production (Aura, sr25519) and finality
(GRANDPA, ed25519) still use the classical Substrate keyring: they move to
ML-DSA in milestone M2.

## 4. Inspect an account

```bash
./target/release/qv-node pq-account --suri //Alice
./target/release/qv-node pq-account --suri "<your 12/24 words>//quantum-vault//0"
```

## 5. Send an ML-DSA-signed transfer

```bash
scripts/pq-transfer.sh //Alice //Bob 10        # 10 UNIT from Alice to Bob
```

The script reads the genesis hash and nonce over RPC, builds and signs the
extrinsic with `qv-node pq-transfer` (about 5.3 KB, most of it the ML-DSA-65
public key and signature), and submits it with `author_submitExtrinsic`.
Check balances with Polkadot.js Apps (Developer → Chain state →
`system.account`) using the SS58 address printed by `pq-account`. Polkadot.js
can **read** the chain but cannot **sign** for it: it does not know the
Quantum Vault signature type.

## 6. What to expect

* A tampered or foreign-key extrinsic is rejected with `BadProof`
  (`runtime/tests/pq_transfer.rs` covers this without a running node).
* Fees are charged as usual, including the length fee: a PQ extrinsic is
  roughly 40× larger than an sr25519 one (5.3 KB vs ~140 B), so fee
  parameters will need tuning before a public testnet.
