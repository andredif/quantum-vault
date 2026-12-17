//! What the runtime says about an extrinsic: the result of
//! `BlockBuilder_apply_extrinsic` (a dry run through `state_call` on the best
//! block, as `system_dryRun` does), decoded without the runtime and described
//! in words, with the names of the errors of the pallets wallets call.
//!
//! Mirrors `sp_runtime::{ApplyExtrinsicResult, DispatchError,
//! TransactionValidityError}`; `runtime/tests/qv_tx.rs` checks the layouts and
//! every error name against the runtime's own values.

use alloc::{format, string::String};
use codec::Decode;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Decode)]
pub struct ModuleError {
	pub index: u8,
	pub error: [u8; 4],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Decode)]
pub struct ModuleInvalidity {
	pub index: u8,
	pub error: u16,
}

/// `sp_runtime::DispatchError` (nested enums kept as their variant index).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Decode)]
pub enum DispatchError {
	Other,
	CannotLookup,
	BadOrigin,
	Module(ModuleError),
	ConsumerRemaining,
	NoProviders,
	TooManyConsumers,
	Token(u8),
	Arithmetic(u8),
	Transactional(u8),
	Exhausted,
	Corruption,
	Unavailable,
	RootNotAllowed,
	Trie(u8),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Decode)]
pub enum InvalidTransaction {
	Call,
	Payment,
	Future,
	Stale,
	BadProof,
	AncientBirthBlock,
	ExhaustsResources,
	Custom(u8),
	BadMandatory,
	MandatoryValidation,
	BadSigner,
	IndeterminateImplicit,
	UnknownOrigin,
	Module(ModuleInvalidity),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Decode)]
pub enum UnknownTransaction {
	CannotLookup,
	NoUnsignedValidator,
	Custom(u8),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Decode)]
pub enum TransactionValidityError {
	Invalid(InvalidTransaction),
	Unknown(UnknownTransaction),
}

/// `sp_runtime::ApplyExtrinsicResult`.
pub type ApplyExtrinsicResult = Result<Result<(), DispatchError>, TransactionValidityError>;

pub fn decode_apply_result(bytes: &[u8]) -> Result<ApplyExtrinsicResult, codec::Error> {
	ApplyExtrinsicResult::decode(&mut &bytes[..])
}

const TOKEN: [&str; 10] = [
	"FundsUnavailable: not enough free balance",
	"OnlyProvider: the account would be removed while it still provides for others",
	"BelowMinimum: the result would be below the existential deposit",
	"CannotCreate: the account cannot be created",
	"UnknownAsset",
	"Frozen: the funds are frozen",
	"Unsupported",
	"CannotCreateHold",
	"NotExpendable: the account would be removed (use a smaller amount)",
	"Blocked",
];
const ARITHMETIC: [&str; 3] = ["Underflow", "Overflow", "DivisionByZero"];

/// Errors of `pallet-balances` (runtime index 4), in declaration order.
pub const BALANCES_ERRORS: [&str; 12] = [
	"VestingBalance",
	"LiquidityRestrictions",
	"InsufficientBalance",
	"ExistentialDeposit",
	"Expendability",
	"ExistingVestingSchedule",
	"DeadAccount",
	"TooManyReserves",
	"TooManyHolds",
	"TooManyFreezes",
	"IssuanceDeactivated",
	"DeltaZero",
];

/// Errors of `pallet-key-binding` (runtime index 8), in declaration order,
/// with what they mean for the user.
pub const KEY_BINDING_ERRORS: [(&str, &str); 10] = [
	("BadBinding", "version or Quantum Vault genesis do not match"),
	("BadNonce", "the address's nonce changed (another binding change got in first): prepare again"),
	("CutoffPassed", "the chain's quantum cutoff has passed: no new classical bindings"),
	("BadAnchor", "an anchor does not match a recorded checkpoint"),
	("WrongSignatureScheme", "the classical signature is not of the address's kind"),
	("BadClassicalSignature", "the classical signature does not verify"),
	("WrongAddress", "the classical signature is valid, but for another address"),
	("BadPqSignature", "the post-quantum signature does not verify"),
	("AlreadyBound", "this key is already actively bound to the address"),
	("NotActive", "no such binding, or it is not active"),
];

fn module_error(e: ModuleError) -> String {
	let n = e.error[0] as usize;
	match e.index {
		crate::pallet::BALANCES => match BALANCES_ERRORS.get(n) {
			Some(name) => format!("Balances.{name}"),
			None => format!("Balances error #{n}"),
		},
		crate::pallet::KEY_BINDING => match KEY_BINDING_ERRORS.get(n) {
			Some((name, what)) => format!("KeyBinding.{name}: {what}"),
			None => format!("KeyBinding error #{n}"),
		},
		i => format!("error #{n} of pallet #{i}"),
	}
}

pub fn describe_dispatch_error(e: DispatchError) -> String {
	match e {
		DispatchError::Module(m) => module_error(m),
		DispatchError::Token(t) => match TOKEN.get(t as usize) {
			Some(s) => format!("Token.{s}"),
			None => format!("Token error #{t}"),
		},
		// A transfer beyond the free balance underflows in pallet-balances.
		DispatchError::Arithmetic(0) => "Arithmetic.Underflow: not enough balance".into(),
		DispatchError::Arithmetic(a) => format!("Arithmetic.{}", ARITHMETIC.get(a as usize).unwrap_or(&"?")),
		other => format!("{other:?}"),
	}
}

pub fn describe_invalid(e: TransactionValidityError) -> String {
	match e {
		TransactionValidityError::Invalid(i) => match i {
			InvalidTransaction::Payment => "the account cannot pay the fee".into(),
			InvalidTransaction::Stale => "the nonce was already used (a transaction got in first)".into(),
			InvalidTransaction::Future => "the nonce is in the future".into(),
			InvalidTransaction::BadProof => "the signature does not verify".into(),
			InvalidTransaction::AncientBirthBlock => "the transaction's era is no longer valid".into(),
			InvalidTransaction::ExhaustsResources => "the block is full: try again".into(),
			other => format!("invalid transaction: {other:?}"),
		},
		TransactionValidityError::Unknown(u) => format!("transaction validity unknown: {u:?}"),
	}
}

/// One line for the user; `Ok` when the extrinsic would succeed.
pub fn describe(r: &ApplyExtrinsicResult) -> Result<(), String> {
	match r {
		Ok(Ok(())) => Ok(()),
		Ok(Err(e)) => Err(format!("would fail: {}", describe_dispatch_error(*e))),
		Err(e) => Err(format!("refused: {}", describe_invalid(*e))),
	}
}
