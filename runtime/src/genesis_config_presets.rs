// This file is part of Substrate.

// Copyright (C) Parity Technologies (UK) Ltd.
// SPDX-License-Identifier: Apache-2.0

// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// 	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use crate::{AccountId, BalancesConfig, CheckpointsConfig, RuntimeGenesisConfig, SudoConfig};
use alloc::{vec, vec::Vec};
use frame_support::build_struct_json_patch;
use serde_json::Value;
use qv_pq_substrate::aura::{Pair as AuraPair, Public as AuraId};
use sp_core::crypto::Pair as _;
use qv_pq_substrate::grandpa::Pair as GrandpaPair;
use sp_consensus_grandpa::AuthorityId as GrandpaId;
use sp_genesis_builder::{self, PresetId};
use qv_pq_substrate::dev;

/// ML-DSA-87 Aura key of a development validator (sp-core SURI semantics, e.g. `//Alice`).
/// The node derives the same key from `--alice` / `--dev`, so it can author blocks.
fn dev_aura(suri: &str) -> AuraId {
	AuraPair::from_string(suri, None).expect("static dev SURI is valid; qed").public()
}

/// ML-DSA-87 GRANDPA key of a development validator (same SURI semantics as `dev_aura`).
/// `sp_consensus_grandpa` is vendored (vendor/README.md): its `AuthorityId` is
/// `qv_pq_substrate::grandpa::Public`. (`sp_consensus_grandpa::AuthorityPair` only exists
/// with `full_crypto`, which the Wasm runtime does not have, hence the direct import.)
fn dev_grandpa(suri: &str) -> GrandpaId {
	GrandpaPair::from_string(suri, None).expect("static dev SURI is valid; qed").public()
}

/// Endowed accounts: the post-quantum development accounts derived from the
/// dev phrase at `//Alice`, `//Bob`, ..., each as ML-DSA-65 (default) and
/// ML-DSA-87 (worst case, used by `benchmark overhead`).
///
/// Consensus keys (Aura and GRANDPA) are ML-DSA-87, see `dev_aura` / `dev_grandpa`.
fn dev_accounts() -> Vec<AccountId> {
	dev::endowed_accounts()
}

// Returns the genesis config presets populated with given parameters.
fn testnet_genesis(
	initial_authorities: Vec<(AuraId, GrandpaId)>,
	endowed_accounts: Vec<AccountId>,
	root: AccountId,
) -> Value {
	// The development validators also form the attestation set (same order).
	let attestation_members: Vec<sp_core::Bytes> = crate::dev_attestation_keys::DEV_ATTESTATION_KEYS
		[..initial_authorities.len()]
		.iter()
		.map(|(_, hex)| sp_core::Bytes(crate::dev_attestation_keys::decode(hex)))
		.collect();
	build_struct_json_patch!(RuntimeGenesisConfig {
		balances: BalancesConfig {
			balances: endowed_accounts
				.iter()
				.cloned()
				.map(|k| (k, 1u128 << 60))
				.collect::<Vec<_>>(),
		},
		aura: pallet_aura::GenesisConfig {
			authorities: initial_authorities.iter().map(|x| x.0.clone()).collect::<Vec<_>>(),
		},
		grandpa: pallet_grandpa::GenesisConfig {
			authorities: initial_authorities.iter().map(|x| (x.1.clone(), 1)).collect::<Vec<_>>(),
		},
		sudo: SudoConfig { key: Some(root) },
		// Bitcoin light client starts at mainnet block 977,760 (a retarget boundary).
		checkpoints: CheckpointsConfig {
			start: Some(pallet_checkpoints::mainnet::genesis_start()),
			attestation_members,
			// Test chains attest every settled block (affordable with few validators);
			// the pallet default is DEFAULT_ATTESTATION_INTERVAL (6).
			attestation_interval: 1,
			// Ethereum mainnet trusted start (slot 15,859,712, sync committee period 1936).
			eth_bootstrap: Some(pallet_checkpoints::eth_mainnet::GENESIS_BOOTSTRAP.to_vec().into()),
			// Solana (phase 1, attested observations): a target slot every 150 slots
			// (~1 min) so the testnet shows checkpoints quickly; mainnet: 9,000 (~1 h).
			sol_interval: 150,
		},
	})
}

/// Return the development genesis config.
pub fn development_config_genesis() -> Value {
	testnet_genesis(
		vec![(
			dev_aura("//Alice"),
			dev_grandpa("//Alice"),
		)],
		dev_accounts(),
		dev::account("Alice"),
	)
}

/// Return the local genesis config preset.
pub fn local_config_genesis() -> Value {
	testnet_genesis(
		vec![
			(
				dev_aura("//Alice"),
				dev_grandpa("//Alice"),
			),
			(
				dev_aura("//Bob"),
				dev_grandpa("//Bob"),
			),
		],
		dev_accounts(),
		dev::account("Alice"),
	)
}

/// Name of the four-validator local testnet preset (Docker testnet, `docker/`).
pub const LOCAL_TESTNET_4_RUNTIME_PRESET: &str = "local_testnet_4";

/// Four validators (Alice, Bob, Charlie, Dave): GRANDPA needs 3 of 4 votes, so
/// the chain keeps finalising with one validator down and stalls with two.
pub fn local_4_config_genesis() -> Value {
	testnet_genesis(
		["//Alice", "//Bob", "//Charlie", "//Dave"]
			.iter()
			.map(|suri| (dev_aura(suri), dev_grandpa(suri)))
			.collect(),
		dev_accounts(),
		dev::account("Alice"),
	)
}

/// Provides the JSON representation of predefined genesis config for given `id`.
pub fn get_preset(id: &PresetId) -> Option<Vec<u8>> {
	let patch = match id.as_ref() {
		sp_genesis_builder::DEV_RUNTIME_PRESET => development_config_genesis(),
		sp_genesis_builder::LOCAL_TESTNET_RUNTIME_PRESET => local_config_genesis(),
		LOCAL_TESTNET_4_RUNTIME_PRESET => local_4_config_genesis(),
		_ => return None,
	};
	Some(
		serde_json::to_string(&patch)
			.expect("serialization to json is expected to work. qed.")
			.into_bytes(),
	)
}

/// List of supported presets.
pub fn preset_names() -> Vec<PresetId> {
	vec![
		PresetId::from(sp_genesis_builder::DEV_RUNTIME_PRESET),
		PresetId::from(sp_genesis_builder::LOCAL_TESTNET_RUNTIME_PRESET),
		PresetId::from(LOCAL_TESTNET_4_RUNTIME_PRESET),
	]
}
