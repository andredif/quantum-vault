use sc_service::{ChainType, Properties};
use qv_runtime::WASM_BINARY;

/// Specialized `ChainSpec`. This is a specialization of the general Substrate ChainSpec type.
pub type ChainSpec = sc_service::GenericChainSpec;

/// Ticker of the native coin. Wallets and explorers read it from the node (`system_properties`);
/// it is a label outside the genesis state: changing it does not change the genesis hash.
pub const TOKEN_SYMBOL: &str = "QBND";
/// 1 QBND = 10^12 plancks (`qv_runtime::UNIT`).
pub const TOKEN_DECIMALS: u32 = 12;

/// The `properties` of every chain spec of this node.
pub fn token_properties() -> Properties {
	let mut p = Properties::new();
	p.insert("tokenSymbol".into(), TOKEN_SYMBOL.into());
	p.insert("tokenDecimals".into(), TOKEN_DECIMALS.into());
	p.insert("ss58Format".into(), qv_runtime::configs::SS58Prefix::get().into());
	p
}

pub fn development_chain_spec() -> Result<ChainSpec, String> {
	Ok(ChainSpec::builder(
		WASM_BINARY.ok_or_else(|| "Development wasm not available".to_string())?,
		None,
	)
	.with_name("Quantum Vault Development")
	.with_protocol_id("qv")
	.with_properties(token_properties())
	.with_id("dev")
	.with_chain_type(ChainType::Development)
	.with_genesis_config_preset_name(sp_genesis_builder::DEV_RUNTIME_PRESET)
	.build())
}

/// Four-validator local testnet (Alice, Bob, Charlie, Dave), used by the Docker testnet.
pub fn local_4_chain_spec() -> Result<ChainSpec, String> {
	Ok(ChainSpec::builder(
		WASM_BINARY.ok_or_else(|| "Development wasm not available".to_string())?,
		None,
	)
	.with_name("Quantum Vault Local Testnet (4 validators)")
	.with_protocol_id("qv")
	.with_properties(token_properties())
	.with_id("local_testnet_4")
	.with_chain_type(ChainType::Local)
	.with_genesis_config_preset_name(qv_runtime::genesis_config_presets::LOCAL_TESTNET_4_RUNTIME_PRESET)
	.build())
}

pub fn local_chain_spec() -> Result<ChainSpec, String> {
	Ok(ChainSpec::builder(
		WASM_BINARY.ok_or_else(|| "Development wasm not available".to_string())?,
		None,
	)
	.with_name("Quantum Vault Local Testnet")
	.with_protocol_id("qv")
	.with_properties(token_properties())
	.with_id("local_testnet")
	.with_chain_type(ChainType::Local)
	.with_genesis_config_preset_name(sp_genesis_builder::LOCAL_TESTNET_RUNTIME_PRESET)
	.build())
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn token_properties_match_the_runtime() {
		let p = token_properties();
		assert_eq!(p["tokenSymbol"], "QBND");
		assert_eq!(10u128.pow(TOKEN_DECIMALS), qv_runtime::UNIT);
		assert_eq!(p["ss58Format"], 42);
	}
}
