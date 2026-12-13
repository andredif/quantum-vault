//! Bitcoin block-header consensus rules, as in Bitcoin Core
//! (`CheckBlockHeader`, `ContextualCheckBlockHeader`, `CalculateNextWorkRequired`,
//! `arith_uint256::SetCompact/GetCompact`, `GetBlockProof`).
//!
//! Hashes are kept in Bitcoin's *internal* byte order (the raw SHA-256d output);
//! explorers display them reversed. [`display_hash`] converts.

use codec::{Decode, DecodeWithMemTracking, Encode, MaxEncodedLen};
use scale_info::TypeInfo;
use sp_core::{H256, U256, U512};

/// Length of a serialized block header.
pub const HEADER_LEN: usize = 80;
/// Blocks per difficulty epoch.
pub const RETARGET_INTERVAL: u32 = 2016;
/// Target duration of an epoch: two weeks, in seconds.
pub const TARGET_TIMESPAN: u32 = 14 * 24 * 60 * 60;
/// Number of previous blocks in the median time past.
pub const MEDIAN_TIME_SPAN: usize = 11;
/// Maximum distance of a header's time into the future (Bitcoin Core `MAX_FUTURE_BLOCK_TIME`).
pub const MAX_FUTURE_BLOCK_TIME: u64 = 2 * 60 * 60;

/// Parameters of a Bitcoin network.
pub trait Network {
	/// Highest allowed target (`powLimit`).
	fn pow_limit() -> U256;
	/// `fPowNoRetargeting` (regtest).
	fn no_retargeting() -> bool;
	/// Lowest accepted header version (4 on mainnet since BIP-65).
	fn min_version() -> i32;
}

/// Bitcoin mainnet.
pub struct Mainnet;

impl Network for Mainnet {
	fn pow_limit() -> U256 {
		// 00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff
		U256::MAX >> 32
	}
	fn no_retargeting() -> bool {
		false
	}
	fn min_version() -> i32 {
		4
	}
}

/// A parsed 80-byte block header.
#[derive(
	Clone, Copy, PartialEq, Eq, Encode, Decode, DecodeWithMemTracking, MaxEncodedLen, TypeInfo, Debug,
)]
pub struct Header {
	pub version: i32,
	/// Hash of the previous block (internal byte order).
	pub prev_blockhash: H256,
	/// Transaction Merkle root (internal byte order).
	pub merkle_root: H256,
	pub time: u32,
	pub bits: u32,
	pub nonce: u32,
}

fn le_u32(b: &[u8]) -> u32 {
	u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

impl Header {
	/// Parse the consensus serialization.
	pub fn parse(raw: &[u8; HEADER_LEN]) -> Self {
		Header {
			version: le_u32(&raw[0..4]) as i32,
			prev_blockhash: H256::from_slice(&raw[4..36]),
			merkle_root: H256::from_slice(&raw[36..68]),
			time: le_u32(&raw[68..72]),
			bits: le_u32(&raw[72..76]),
			nonce: le_u32(&raw[76..80]),
		}
	}

	/// Consensus serialization.
	pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
		let mut out = [0u8; HEADER_LEN];
		out[0..4].copy_from_slice(&self.version.to_le_bytes());
		out[4..36].copy_from_slice(self.prev_blockhash.as_bytes());
		out[36..68].copy_from_slice(self.merkle_root.as_bytes());
		out[68..72].copy_from_slice(&self.time.to_le_bytes());
		out[72..76].copy_from_slice(&self.bits.to_le_bytes());
		out[76..80].copy_from_slice(&self.nonce.to_le_bytes());
		out
	}

	/// Block hash: SHA-256d of the header (internal byte order).
	pub fn hash(&self) -> H256 {
		sha256d(&self.to_bytes())
	}
}

/// SHA-256d.
pub fn sha256d(data: &[u8]) -> H256 {
	H256(sp_io::hashing::sha2_256(&sp_io::hashing::sha2_256(data)))
}

/// A hash as a 256-bit number (Bitcoin compares hashes as little-endian integers).
pub fn hash_to_u256(hash: &H256) -> U256 {
	U256::from_little_endian(hash.as_bytes())
}

/// Hex of a hash as explorers show it (byte-reversed).
pub fn display_hash(hash: &H256) -> [u8; 64] {
	const HEX: &[u8; 16] = b"0123456789abcdef";
	let mut out = [0u8; 64];
	for (i, b) in hash.as_bytes().iter().rev().enumerate() {
		out[2 * i] = HEX[(b >> 4) as usize];
		out[2 * i + 1] = HEX[(b & 0xf) as usize];
	}
	out
}

/// Decode the compact `nBits` encoding. `None` for negative, overflowing or zero targets.
pub fn target_from_compact(bits: u32) -> Option<U256> {
	let size = bits >> 24;
	let word = bits & 0x007f_ffff;
	let negative = word != 0 && (bits & 0x0080_0000) != 0;
	let overflow =
		word != 0 && (size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32));
	if negative || overflow {
		return None;
	}
	let target = if size <= 3 {
		U256::from(word >> (8 * (3 - size)))
	} else {
		U256::from(word) << (8 * (size - 3))
	};
	(!target.is_zero()).then_some(target)
}

/// Encode a target in the compact `nBits` form (Bitcoin Core `GetCompact`).
pub fn compact_from_target(target: U256) -> u32 {
	let mut size = (target.bits() as u32).div_ceil(8);
	let mut compact: u32 = if size <= 3 {
		(target.low_u64() << (8 * (3 - size))) as u32
	} else {
		(target >> (8 * (size - 3))).low_u64() as u32
	};
	if compact & 0x0080_0000 != 0 {
		compact >>= 8;
		size += 1;
	}
	compact | (size << 24)
}

/// Expected work of a block with this target: `2^256 / (target + 1)`
/// (Bitcoin Core `GetBlockProof`: `~target / (target + 1) + 1`).
pub fn work(target: U256) -> U256 {
	(!target / (target + U256::one())) + U256::one()
}

/// `nBits` of the first block of a new epoch (Bitcoin Core `CalculateNextWorkRequired`).
/// `first_time` is the time of the first block of the ending epoch, `last_time` and
/// `last_bits` those of its last block (Bitcoin Core's off-by-one: 2015 intervals).
pub fn retarget<N: Network>(last_bits: u32, first_time: u32, last_time: u32) -> u32 {
	let actual = (last_time as i64 - first_time as i64)
		.clamp(TARGET_TIMESPAN as i64 / 4, TARGET_TIMESPAN as i64 * 4) as u64;
	let last = target_from_compact(last_bits).unwrap_or_else(N::pow_limit);
	// 512-bit intermediate: exact for every input (Bitcoin Core's 256-bit product never
	// overflows on mainnet, where targets are below 2^224).
	let new = (U512::from(last) * U512::from(actual)) / U512::from(TARGET_TIMESPAN);
	let new = U256::try_from(new).unwrap_or(U256::MAX).min(N::pow_limit());
	compact_from_target(new)
}

/// Median of up to 11 timestamps (Bitcoin Core `GetMedianTimePast`).
pub fn median_time_past(times: &mut [u32]) -> u32 {
	times.sort_unstable();
	times[times.len() / 2]
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn compact_round_trips_and_rejects_invalid() {
		for bits in [0x1d00ffffu32, 0x17053894, 0x1702c4e4, 0x207fffff, 0x1f00ffff] {
			let t = target_from_compact(bits).unwrap();
			assert_eq!(compact_from_target(t), bits, "{bits:x}");
		}
		assert_eq!(target_from_compact(0x1d00ffff).unwrap(), U256::from(0xffffu64) << 208);
		assert!(target_from_compact(0x04923456).is_none()); // negative
		assert!(target_from_compact(0xff123456).is_none()); // overflow
		assert!(target_from_compact(0x01003456).is_none()); // zero
	}

	#[test]
	fn work_matches_bitcoin_core() {
		// Genesis difficulty: 0x100010001 work per block.
		assert_eq!(work(target_from_compact(0x1d00ffff).unwrap()), U256::from(0x1_0001_0001u64));
	}

	#[test]
	fn bitcoin_genesis_header_hash() {
		let raw: [u8; 80] = hex::decode(
			"0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c",
		)
		.unwrap()
		.try_into()
		.unwrap();
		let h = Header::parse(&raw);
		assert_eq!(h.to_bytes(), raw);
		assert_eq!(
			&display_hash(&h.hash()),
			b"000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
		);
		assert!(hash_to_u256(&h.hash()) <= target_from_compact(h.bits).unwrap());
	}

	#[test]
	fn real_retarget_at_977760() {
		// Epoch 975744..977759: first time 1794632570, last time 1795756591, bits 386012787;
		// mainnet block 977760 carries bits 386003107 (fixtures/mainnet-headers.txt).
		assert_eq!(retarget::<Mainnet>(386012787, 1794632570, 1795756591), 386003107);
	}

	#[test]
	fn retarget_clamps_to_a_factor_of_four() {
		let bits = 0x1d00ffff;
		// Way too fast: limited to a quarter of the timespan, target / 4.
		let fast = retarget::<Mainnet>(bits, 0, 60);
		assert_eq!(target_from_compact(fast).unwrap(), target_from_compact(bits).unwrap() / 4);
		// Way too slow: capped at the proof-of-work limit.
		let slow = retarget::<Mainnet>(bits, 0, TARGET_TIMESPAN * 100);
		assert_eq!(slow, compact_from_target(Mainnet::pow_limit()));
	}

	#[test]
	fn median_of_eleven() {
		let mut t = [5, 1, 9, 3, 7, 11, 2, 8, 4, 10, 6];
		assert_eq!(median_time_past(&mut t), 6);
	}
}
