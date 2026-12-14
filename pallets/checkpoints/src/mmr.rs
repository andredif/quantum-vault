//! Merkle Mountain Ranges over settled Bitcoin blocks and finalized Ethereum
//! checkpoints (one range per source, domain-separated: [`BTC`], [`ETH`]).
//!
//! The chain stores only the peaks and the leaf count ([`append`], [`root`]).
//! The full range is a deterministic function of the Bitcoin header chain, so
//! anyone can rebuild it off chain ([`MmrBuilder`], `std` only) and produce
//! inclusion proofs that [`verify`] checks against a checkpointed root.
//!
//! ```text
//! leaf  = SHA-256("quantum-vault/v1/btc-leaf" ‖ height u32le ‖ block hash ‖ merkle root ‖ time u32le)
//! node  = SHA-256("quantum-vault/v1/btc-mmr-node" ‖ left ‖ right)
//! root  = SHA-256("quantum-vault/v1/btc-mmr-root" ‖ leaf count u64le ‖ peaks, highest mountain first)
//! ```
//!
//! Hashes in leaves are in Bitcoin's internal byte order. Ethereum uses the same
//! construction with `eth-` labels and the leaf of [`eth_leaf`].

use alloc::vec::Vec;
use codec::{Decode, DecodeWithMemTracking, Encode};
use scale_info::TypeInfo;
use sp_core::H256;

/// Domain separation labels of one range.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Domain {
	pub leaf: &'static [u8],
	pub node: &'static [u8],
	pub root: &'static [u8],
}

/// Settled Bitcoin blocks.
pub const BTC: Domain = Domain {
	leaf: b"quantum-vault/v1/btc-leaf",
	node: b"quantum-vault/v1/btc-mmr-node",
	root: b"quantum-vault/v1/btc-mmr-root",
};

/// Finalized Ethereum checkpoints.
pub const ETH: Domain = Domain {
	leaf: b"quantum-vault/v1/eth-leaf",
	node: b"quantum-vault/v1/eth-mmr-node",
	root: b"quantum-vault/v1/eth-mmr-root",
};

/// Recorded Solana checkpoints.
pub const SOL: Domain = Domain {
	leaf: b"quantum-vault/v1/sol-leaf",
	node: b"quantum-vault/v1/sol-mmr-node",
	root: b"quantum-vault/v1/sol-mmr-root",
};

pub const LEAF_LABEL: &[u8] = BTC.leaf;
pub const NODE_LABEL: &[u8] = BTC.node;
pub const ROOT_LABEL: &[u8] = BTC.root;

fn sha256(parts: &[&[u8]]) -> H256 {
	H256(sp_io::hashing::sha2_256(&parts.concat()))
}

/// Leaf committing to one settled block.
pub fn leaf(height: u32, block_hash: &H256, merkle_root: &H256, time: u32) -> H256 {
	sha256(&[
		LEAF_LABEL,
		&height.to_le_bytes(),
		block_hash.as_bytes(),
		merkle_root.as_bytes(),
		&time.to_le_bytes(),
	])
}

/// Leaf committing to one finalized Ethereum checkpoint:
/// `SHA-256("quantum-vault/v1/eth-leaf" ‖ slot u64le ‖ beacon block root ‖
/// execution block number u64le ‖ execution block hash ‖ execution state root ‖
/// timestamp u64le)`.
pub fn eth_leaf(
	slot: u64,
	beacon_root: &H256,
	block_number: u64,
	block_hash: &H256,
	state_root: &H256,
	timestamp: u64,
) -> H256 {
	sha256(&[
		ETH.leaf,
		&slot.to_le_bytes(),
		beacon_root.as_bytes(),
		&block_number.to_le_bytes(),
		block_hash.as_bytes(),
		state_root.as_bytes(),
		&timestamp.to_le_bytes(),
	])
}

/// Leaf committing to one Solana checkpoint:
/// `SHA-256("quantum-vault/v1/sol-leaf" ‖ slot u64le ‖ parent slot u64le ‖
/// block height u64le ‖ blockhash ‖ previous blockhash ‖ block time i64le ‖
/// verification (SCALE))`.
pub fn sol_leaf(c: &crate::sol::SolCheckpoint) -> H256 {
	use codec::Encode;
	sha256(&[
		SOL.leaf,
		&c.slot.to_le_bytes(),
		&c.parent_slot.to_le_bytes(),
		&c.block_height.to_le_bytes(),
		c.blockhash.as_bytes(),
		c.previous_blockhash.as_bytes(),
		&c.block_time.to_le_bytes(),
		&c.verification.encode(),
	])
}

fn node(d: Domain, left: &H256, right: &H256) -> H256 {
	sha256(&[d.node, left.as_bytes(), right.as_bytes()])
}

/// Append a leaf to the Bitcoin range. See [`append_in`].
pub fn append(peaks: &mut Vec<H256>, leaf_count: u64, leaf: H256) -> u64 {
	append_in(BTC, peaks, leaf_count, leaf)
}

/// Append a leaf. `peaks` are ordered from the highest (leftmost) mountain;
/// returns the new leaf count. The number of peaks is `count_ones(leaf_count)`.
pub fn append_in(d: Domain, peaks: &mut Vec<H256>, leaf_count: u64, leaf: H256) -> u64 {
	let mut carry = leaf;
	let mut n = leaf_count;
	while n & 1 == 1 {
		let left = peaks.pop().expect("one peak per set bit of the leaf count");
		carry = node(d, &left, &carry);
		n >>= 1;
	}
	peaks.push(carry);
	leaf_count + 1
}

/// Root of the Bitcoin range.
pub fn root(peaks: &[H256], leaf_count: u64) -> H256 {
	root_in(BTC, peaks, leaf_count)
}

/// Root of a range.
pub fn root_in(d: Domain, peaks: &[H256], leaf_count: u64) -> H256 {
	let mut data = Vec::with_capacity(d.root.len() + 8 + 32 * peaks.len());
	data.extend_from_slice(d.root);
	data.extend_from_slice(&leaf_count.to_le_bytes());
	for p in peaks {
		data.extend_from_slice(p.as_bytes());
	}
	H256(sp_io::hashing::sha2_256(&data))
}

/// Inclusion proof of one leaf.
#[derive(Clone, PartialEq, Eq, Encode, Decode, DecodeWithMemTracking, TypeInfo, Debug)]
pub struct Proof {
	pub leaf_index: u64,
	pub leaf_count: u64,
	/// Siblings from the leaf up to its mountain's peak.
	pub siblings: Vec<H256>,
	/// All peaks of the range, highest mountain first.
	pub peaks: Vec<H256>,
}

/// Mountains of a range of `leaf_count` leaves: `(first leaf index, height)`, highest first.
fn mountains(leaf_count: u64) -> Vec<(u64, u32)> {
	let mut out = Vec::new();
	let mut offset = 0;
	for h in (0..64).rev() {
		if leaf_count & (1 << h) != 0 {
			out.push((offset, h));
			offset += 1 << h;
		}
	}
	out
}

/// Check that `leaf` is at `proof.leaf_index` in the Bitcoin range with root `expected_root`.
pub fn verify(expected_root: &H256, leaf: &H256, proof: &Proof) -> bool {
	verify_in(BTC, expected_root, leaf, proof)
}

/// Check that `leaf` is at `proof.leaf_index` in the range with root `expected_root`.
pub fn verify_in(d: Domain, expected_root: &H256, leaf: &H256, proof: &Proof) -> bool {
	if proof.leaf_index >= proof.leaf_count || root_in(d, &proof.peaks, proof.leaf_count) != *expected_root {
		return false;
	}
	let ms = mountains(proof.leaf_count);
	if ms.len() != proof.peaks.len() {
		return false;
	}
	let Some((m, &(offset, height))) =
		ms.iter().enumerate().find(|(_, (o, h))| proof.leaf_index < o + (1 << h))
	else {
		return false;
	};
	if proof.siblings.len() != height as usize {
		return false;
	}
	let mut index = proof.leaf_index - offset;
	let mut acc = *leaf;
	for sibling in &proof.siblings {
		acc = if index & 1 == 0 { node(d, &acc, sibling) } else { node(d, sibling, &acc) };
		index >>= 1;
	}
	acc == proof.peaks[m]
}

/// Off-chain rebuild of the range, for proofs (relayers, indexers, auditors).
#[cfg(feature = "std")]
#[derive(Clone, Debug)]
pub struct MmrBuilder {
	domain: Domain,
	leaves: Vec<H256>,
	peaks: Vec<H256>,
}

#[cfg(feature = "std")]
impl Default for MmrBuilder {
	/// The Bitcoin range.
	fn default() -> Self {
		Self::new(BTC)
	}
}

#[cfg(feature = "std")]
impl MmrBuilder {
	pub fn new(domain: Domain) -> Self {
		MmrBuilder { domain, leaves: Vec::new(), peaks: Vec::new() }
	}

	pub fn push(&mut self, leaf: H256) {
		append_in(self.domain, &mut self.peaks, self.leaves.len() as u64, leaf);
		self.leaves.push(leaf);
	}

	pub fn leaf_count(&self) -> u64 {
		self.leaves.len() as u64
	}

	pub fn root(&self) -> H256 {
		root_in(self.domain, &self.peaks, self.leaf_count())
	}

	pub fn peaks(&self) -> &[H256] {
		&self.peaks
	}

	/// Proof for the leaf at `index`.
	pub fn proof(&self, index: u64) -> Option<Proof> {
		let count = self.leaf_count();
		let &(offset, height) =
			mountains(count).iter().find(|(o, h)| index >= *o && index < o + (1 << h))?;
		let mut level: Vec<H256> =
			self.leaves[offset as usize..(offset + (1 << height)) as usize].to_vec();
		let mut i = (index - offset) as usize;
		let mut siblings = Vec::with_capacity(height as usize);
		while level.len() > 1 {
			siblings.push(level[i ^ 1]);
			level = level.chunks(2).map(|c| node(self.domain, &c[0], &c[1])).collect();
			i >>= 1;
		}
		Some(Proof { leaf_index: index, leaf_count: count, siblings, peaks: self.peaks.clone() })
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn l(i: u64) -> H256 {
		H256(sp_io::hashing::sha2_256(&i.to_le_bytes()))
	}

	#[test]
	fn proofs_verify_for_every_leaf_and_size() {
		let mut b = MmrBuilder::default();
		for n in 1..=70u64 {
			b.push(l(n - 1));
			assert_eq!(b.peaks().len() as u32, n.count_ones());
			let r = b.root();
			for i in 0..n {
				let p = b.proof(i).unwrap();
				assert!(verify(&r, &l(i), &p), "n={n} i={i}");
				assert!(!verify(&r, &l(i + 1000), &p));
			}
		}
	}

	#[test]
	fn tampered_proofs_fail() {
		let mut b = MmrBuilder::default();
		(0..13).for_each(|i| b.push(l(i)));
		let r = b.root();
		let p = b.proof(5).unwrap();
		let mut bad = p.clone();
		bad.siblings[0] = l(99);
		assert!(!verify(&r, &l(5), &bad));
		let mut bad = p.clone();
		bad.leaf_index = 6;
		assert!(!verify(&r, &l(5), &bad));
		let mut bad = p.clone();
		bad.leaf_count = 14;
		assert!(!verify(&r, &l(5), &bad));
		let mut bad = p;
		bad.peaks.swap(0, 1);
		assert!(!verify(&r, &l(5), &bad));
	}

	#[test]
	fn ranges_are_domain_separated() {
		let (mut b, mut e) = (MmrBuilder::new(BTC), MmrBuilder::new(ETH));
		(0..5).for_each(|i| {
			b.push(l(i));
			e.push(l(i));
		});
		assert_ne!(b.root(), e.root());
		let p = e.proof(3).unwrap();
		assert!(verify_in(ETH, &e.root(), &l(3), &p));
		assert!(!verify_in(BTC, &e.root(), &l(3), &p));
	}

	#[test]
	fn root_binds_the_leaf_count() {
		// Same peaks, different counts: different roots.
		assert_ne!(root(&[l(1)], 1), root(&[l(1)], 2));
	}
}
