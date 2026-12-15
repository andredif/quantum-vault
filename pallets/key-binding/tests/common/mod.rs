//! Test runtime: anchors from a map, a settable clock.

use pallet_key_binding::AnchorProvider;
use core::cell::RefCell;
use frame_support::{derive_impl, traits::UnixTime};
use sp_core::H256;
use sp_runtime::BuildStorage;

type Block = frame_system::mocking::MockBlock<Test>;

frame_support::construct_runtime!(
	pub enum Test {
		System: frame_system,
		KeyBinding: pallet_key_binding,
	}
);

#[derive_impl(frame_system::config_preludes::TestDefaultConfig)]
impl frame_system::Config for Test {
	type Block = Block;
}

thread_local! {
	static ANCHORS: RefCell<Vec<(u8, u64, H256)>> = const { RefCell::new(Vec::new()) };
}

pub fn add_checkpoint(source: u8, height: u64, root: H256) {
	ANCHORS.with(|a| a.borrow_mut().push((source, height, root)));
}

pub struct TestAnchors;
impl AnchorProvider for TestAnchors {
	fn mmr_root(source: u8, height: u64) -> Option<H256> {
		ANCHORS.with(|a| a.borrow().iter().find(|x| x.0 == source && x.1 == height).map(|x| x.2))
	}
	fn latest(source: u8) -> Option<(u64, H256)> {
		ANCHORS.with(|a| a.borrow().iter().filter(|x| x.0 == source).max_by_key(|x| x.1).map(|x| (x.1, x.2)))
	}
}

pub struct Clock;
impl UnixTime for Clock {
	fn now() -> core::time::Duration {
		core::time::Duration::from_secs(1_797_300_000)
	}
}

impl pallet_key_binding::Config for Test {
	type Anchors = TestAnchors;
	type UnixTime = Clock;
	type WeightInfo = ();
}

pub fn new_test_ext() -> sp_io::TestExternalities {
	ANCHORS.with(|a| a.borrow_mut().clear());
	add_checkpoint(1, 980_260, H256::repeat_byte(1));
	add_checkpoint(2, 15_875_328, H256::repeat_byte(2));
	add_checkpoint(3, 481_766_250, H256::repeat_byte(3));
	let t = frame_system::GenesisConfig::<Test>::default().build_storage().unwrap();
	let mut ext = sp_io::TestExternalities::new(t);
	ext.execute_with(|| System::set_block_number(1));
	ext
}
