//! Solana observations for the attestation worker (M3 step 4, phase 1,
//! `docs/design/M3-solana.md`).
//!
//! A validator reads, from **every** configured Solana RPC provider
//! (`--solana-rpc`, at least two, independent operators), the first block at or
//! after the latest grid target slot at `finalized` commitment. Only if all
//! providers return the same block does it sign an observation.

use pallet_checkpoints::sol::Grid;
use serde_json::{json, Value};
use sp_core::H256;
use std::time::Duration;

/// Fewer providers than this: the node does not observe Solana.
pub const MIN_PROVIDERS: usize = 2;
/// Blocks are searched this far after a target slot (skipped slots).
pub const SEARCH_SLOTS: u64 = 100;

/// A finalized Solana block, as the RPC describes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SolBlock {
	pub slot: u64,
	pub parent_slot: u64,
	pub block_height: u64,
	pub blockhash: H256,
	pub previous_blockhash: H256,
	pub block_time: i64,
}

/// A Solana JSON-RPC endpoint.
pub trait SolanaSource {
	fn name(&self) -> &str;
	fn finalized_slot(&self) -> Result<u64, String>;
	/// First produced block in `[from, to]`, finalized.
	fn first_block(&self, from: u64, to: u64) -> Result<Option<u64>, String>;
	fn block(&self, slot: u64) -> Result<SolBlock, String>;
}

pub struct SolanaRpc {
	url: String,
}

impl SolanaRpc {
	pub fn new(url: &str) -> Self {
		SolanaRpc { url: url.to_string() }
	}

	fn call(&self, method: &str, params: Value) -> Result<Value, String> {
		let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
		let resp: Value = ureq::post(&self.url)
			.timeout(Duration::from_secs(30))
			.send_json(body)
			.map_err(|e| format!("{}: {method}: {e}", self.url))?
			.into_json()
			.map_err(|e| format!("{}: {method}: {e}", self.url))?;
		if let Some(err) = resp.get("error") {
			return Err(format!("{}: {method}: {err}", self.url))
		}
		Ok(resp["result"].clone())
	}
}

fn hash58(v: &Value, k: &str) -> Result<H256, String> {
	let s = v[k].as_str().ok_or_else(|| format!("getBlock: missing `{k}`"))?;
	let b = bs58::decode(s).into_vec().map_err(|e| format!("{k}: {e}"))?;
	Ok(H256(b.try_into().map_err(|_| format!("{k}: not 32 bytes"))?))
}

fn num(v: &Value, k: &str) -> Result<u64, String> {
	v[k].as_u64().ok_or_else(|| format!("getBlock: missing `{k}`"))
}

/// Parse a `getBlock` result (`transactionDetails: none`).
pub fn parse_block(slot: u64, v: &Value) -> Result<SolBlock, String> {
	Ok(SolBlock {
		slot,
		parent_slot: num(v, "parentSlot")?,
		block_height: num(v, "blockHeight")?,
		blockhash: hash58(v, "blockhash")?,
		previous_blockhash: hash58(v, "previousBlockhash")?,
		block_time: v["blockTime"].as_i64().ok_or("getBlock: missing `blockTime`")?,
	})
}

impl SolanaSource for SolanaRpc {
	fn name(&self) -> &str {
		&self.url
	}

	fn finalized_slot(&self) -> Result<u64, String> {
		self.call("getSlot", json!([{"commitment": "finalized"}]))?
			.as_u64()
			.ok_or_else(|| "getSlot: not a number".into())
	}

	fn first_block(&self, from: u64, to: u64) -> Result<Option<u64>, String> {
		let v = self.call("getBlocks", json!([from, to, {"commitment": "finalized"}]))?;
		Ok(v.as_array().ok_or("getBlocks: not an array")?.first().and_then(|s| s.as_u64()))
	}

	fn block(&self, slot: u64) -> Result<SolBlock, String> {
		let v = self.call(
			"getBlock",
			json!([slot, {
				"commitment": "finalized",
				"encoding": "json",
				"transactionDetails": "none",
				"rewards": false,
				"maxSupportedTransactionVersion": 0
			}]),
		)?;
		parse_block(slot, &v)
	}
}

/// What to observe now: the latest grid target every provider has finalized, if
/// it is still open (`>= next_target`), and the block there, if all providers
/// agree on it. `Ok(None)`: nothing to do yet.
pub fn observe(
	providers: &[Box<dyn SolanaSource + Send>],
	grid: Grid,
	next_target: u64,
) -> Result<Option<(u64, SolBlock)>, String> {
	if providers.len() < MIN_PROVIDERS {
		return Err(format!("{} Solana RPC provider(s), at least {MIN_PROVIDERS} needed", providers.len()))
	}
	let mut finalized = u64::MAX;
	for p in providers {
		finalized = finalized.min(p.finalized_slot()?);
	}
	let Some(target) = grid.target_at_or_before(finalized) else { return Ok(None) };
	if target < next_target {
		return Ok(None)
	}
	let mut seen: Option<SolBlock> = None;
	for p in providers {
		let Some(slot) = p.first_block(target, (target + SEARCH_SLOTS).min(finalized))? else {
			return Ok(None) // not finalized everywhere yet
		};
		let block = p.block(slot)?;
		match &seen {
			None => seen = Some(block),
			Some(b) if *b == block => {},
			Some(b) =>
				return Err(format!(
					"providers disagree on target {target}: slot {} vs {} ({})",
					b.slot,
					block.slot,
					p.name()
				)),
		}
	}
	Ok(seen.map(|b| (target, b)))
}

#[cfg(test)]
mod tests {
	use super::*;

	/// A provider answering from a fixed map of blocks.
	struct Fake {
		finalized: u64,
		blocks: Vec<(u64, SolBlock)>,
	}
	impl SolanaSource for Fake {
		fn name(&self) -> &str {
			"fake"
		}
		fn finalized_slot(&self) -> Result<u64, String> {
			Ok(self.finalized)
		}
		fn first_block(&self, from: u64, to: u64) -> Result<Option<u64>, String> {
			Ok(self.blocks.iter().map(|b| b.0).filter(|s| (from..=to).contains(s)).min())
		}
		fn block(&self, slot: u64) -> Result<SolBlock, String> {
			self.blocks.iter().find(|b| b.0 == slot).map(|b| b.1.clone()).ok_or("no block".into())
		}
	}

	fn block(slot: u64, tag: u8) -> SolBlock {
		SolBlock {
			slot,
			parent_slot: slot - 1,
			block_height: slot - 21_000_000,
			blockhash: H256::repeat_byte(tag),
			previous_blockhash: H256::repeat_byte(tag + 1),
			block_time: 1_797_000_000,
		}
	}

	fn grid() -> Grid {
		Grid { anchor: 0, interval: 150 }
	}

	#[test]
	fn parses_get_block() {
		// The shape of a mainnet `getBlock` result with `transactionDetails: none`.
		let v = json!({
			"blockHeight": 452_375_000u64,
			"blockTime": 1_797_250_000i64,
			"blockhash": "4sGjMW1sUnHzSxGspuhpqLDx6wiyjNtZAMdL4VZHirAn",
			"parentSlot": 474_362_231u64,
			"previousBlockhash": "11111111111111111111111111111111"
		});
		let b = parse_block(474_362_232, &v).unwrap();
		assert_eq!((b.slot, b.parent_slot, b.block_height), (474_362_232, 474_362_231, 452_375_000));
		assert_eq!(b.previous_blockhash, H256::zero(), "base58 of 32 zero bytes");
		assert_eq!(bs58::encode(b.blockhash.0).into_string(), "4sGjMW1sUnHzSxGspuhpqLDx6wiyjNtZAMdL4VZHirAn");
		assert!(parse_block(1, &json!({"blockHeight": 1})).is_err());
	}

	#[test]
	fn observes_the_first_block_after_the_target_when_providers_agree() {
		// Target 474_000_150; slot 150 skipped, the block is at 151.
		let blocks = vec![(474_000_151, block(474_000_151, 1)), (474_000_152, block(474_000_152, 2))];
		let a = Fake { finalized: 474_000_160, blocks: blocks.clone() };
		let b = Fake { finalized: 474_000_155, blocks };
		let ps: Vec<Box<dyn SolanaSource + Send>> = vec![Box::new(a), Box::new(b)];
		let (target, got) = observe(&ps, grid(), 0).unwrap().unwrap();
		assert_eq!((target, got.slot, got.blockhash), (474_000_150, 474_000_151, H256::repeat_byte(1)));
		// Already recorded: nothing to do.
		assert!(observe(&ps, grid(), 474_000_300).unwrap().is_none());
	}

	#[test]
	fn refuses_to_observe_when_providers_disagree_or_are_too_few() {
		let a = Fake { finalized: 474_000_160, blocks: vec![(474_000_151, block(474_000_151, 1))] };
		let b = Fake { finalized: 474_000_160, blocks: vec![(474_000_151, block(474_000_151, 9))] };
		let ps: Vec<Box<dyn SolanaSource + Send>> = vec![Box::new(a), Box::new(b)];
		assert!(observe(&ps, grid(), 0).unwrap_err().contains("disagree"));
		let one: Vec<Box<dyn SolanaSource + Send>> =
			vec![Box::new(Fake { finalized: 474_000_160, blocks: vec![] })];
		assert!(observe(&one, grid(), 0).unwrap_err().contains("at least 2"));
	}

	#[test]
	fn talks_json_rpc() {
		let url = crate::btc_relay::tests::serve(|body| {
			let req: Value = serde_json::from_str(body).ok()?;
			let result = match req["method"].as_str()? {
				"getSlot" => json!(474_000_160u64),
				"getBlocks" => json!([474_000_151u64, 474_000_152u64]),
				"getBlock" => json!({
					"blockHeight": 452_000_000u64, "blockTime": 1_797_000_000i64,
					"blockhash": "4sGjMW1sUnHzSxGspuhpqLDx6wiyjNtZAMdL4VZHirAn",
					"parentSlot": 474_000_150u64,
					"previousBlockhash": "11111111111111111111111111111111"
				}),
				_ => return None,
			};
			Some(json!({"jsonrpc": "2.0", "id": 1, "result": result}).to_string())
		});
		let ps: Vec<Box<dyn SolanaSource + Send>> =
			vec![Box::new(SolanaRpc::new(&url)), Box::new(SolanaRpc::new(&url))];
		let (target, b) = observe(&ps, grid(), 0).unwrap().unwrap();
		assert_eq!((target, b.slot, b.parent_slot), (474_000_150, 474_000_151, 474_000_150));
	}
}
