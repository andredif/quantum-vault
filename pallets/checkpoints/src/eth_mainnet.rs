//! Ethereum mainnet trusted start for genesis (M3 step 3).
//!
//! `fixtures/eth/genesis-bootstrap.scale` is the SCALE encoding of
//! `(eth::Network, trusted block root, eth::Bootstrap)` built from the real
//! mainnet data in `fixtures/eth/*.json` (fetched with
//! `scripts/fetch-eth-fixtures.sh`). A test checks that the file matches the JSON
//! and that the bootstrap verifies; `cargo test -p pallet-checkpoints
//! regenerate_eth_genesis -- --ignored` rewrites it after new fixtures.

/// SCALE `(eth::Network, H256, eth::Bootstrap)`: beacon block at slot 15,859,712
/// (sync committee period 1936, Fulu).
pub const GENESIS_BOOTSTRAP: &[u8] = include_bytes!("../fixtures/eth/genesis-bootstrap.scale");

/// Build the genesis bytes from the JSON fixtures.
#[cfg(feature = "std")]
pub fn genesis_from_json(
	genesis: &serde_json::Value,
	fork_schedule: &serde_json::Value,
	bootstrap: &serde_json::Value,
) -> Result<alloc::vec::Vec<u8>, alloc::string::String> {
	use codec::Encode;
	let network = crate::eth::json::network(genesis, fork_schedule)?;
	let root: [u8; 32] = hex::decode(bootstrap["block_root"].as_str().ok_or("block_root")?.trim_start_matches("0x"))
		.map_err(|e| e.to_string())?
		.try_into()
		.map_err(|_| "block_root: 32 bytes")?;
	let b = crate::eth::json::bootstrap(bootstrap)?;
	Ok((network, sp_core::H256(root), b).encode())
}
