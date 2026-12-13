//! Test runtime with a switchable Bitcoin network and wall clock.

use crate::{self as pallet_checkpoints, btc, GenesisStart};
use core::cell::Cell;
use frame_support::{derive_impl, parameter_types, traits::UnixTime};
use sp_core::U256;
use sp_runtime::BuildStorage;

type Block = frame_system::mocking::MockBlock<Test>;

frame_support::construct_runtime!(
	pub enum Test {
		System: frame_system,
		Checkpoints: pallet_checkpoints,
	}
);

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
	type Block = Block;
}

/// Which network the tests run on.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Net {
	Mainnet,
	/// Trivial difficulty, no retargeting (Bitcoin regtest).
	Regtest,
	/// Easy but retargeting (to exercise epoch boundaries with mined headers).
	Retarget,
}

thread_local! {
	static NET: Cell<Net> = const { Cell::new(Net::Regtest) };
	static NOW: Cell<u64> = const { Cell::new(0) };
}

pub fn set_net(net: Net) {
	NET.with(|n| n.set(net));
}

pub fn set_now(secs: u64) {
	NOW.with(|n| n.set(secs));
}

pub struct TestNet;

impl btc::Network for TestNet {
	fn pow_limit() -> U256 {
		match NET.with(|n| n.get()) {
			Net::Mainnet => btc::Mainnet::pow_limit(),
			Net::Regtest => btc::target_from_compact(0x207fffff).unwrap(),
			Net::Retarget => btc::target_from_compact(0x1f7fffff).unwrap(),
		}
	}
	fn no_retargeting() -> bool {
		NET.with(|n| n.get()) == Net::Regtest
	}
	fn min_version() -> i32 {
		match NET.with(|n| n.get()) {
			Net::Mainnet => 4,
			_ => 1,
		}
	}
}

pub struct TestTime;

impl UnixTime for TestTime {
	fn now() -> core::time::Duration {
		core::time::Duration::from_secs(NOW.with(|n| n.get()))
	}
}

parameter_types! {
	pub const SettlementDepth: u32 = 6;
	pub const MaxHeadersPerCall: u32 = 300;
	pub const MaxForksPerHeight: u32 = 3;
	pub const MaxAttesters: u32 = 8;
}

impl pallet_checkpoints::Config for Test {
	type Network = TestNet;
	type UnixTime = TestTime;
	type SettlementDepth = SettlementDepth;
	type MaxHeadersPerCall = MaxHeadersPerCall;
	type MaxForksPerHeight = MaxForksPerHeight;
	type MaxAttesters = MaxAttesters;
	type WeightInfo = ();
}

pub fn new_test_ext(start: Option<GenesisStart>) -> sp_io::TestExternalities {
	new_test_ext_with(start, vec![], 0)
}

pub fn new_test_ext_with(
	start: Option<GenesisStart>,
	attestation_members: Vec<sp_core::Bytes>,
	attestation_interval: u32,
) -> sp_io::TestExternalities {
	let storage = RuntimeGenesisConfig {
		system: Default::default(),
		checkpoints: pallet_checkpoints::GenesisConfig {
			start,
			attestation_members,
			attestation_interval,
			..Default::default()
		},
	}
	.build_storage()
	.unwrap();
	let mut ext = sp_io::TestExternalities::new(storage);
	ext.execute_with(|| System::set_block_number(1));
	ext
}
