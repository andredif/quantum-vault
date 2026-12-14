//! Monitoring of the checkpoint sources (M3 step 5, `docs/design/M3-monitoring.md`).
//!
//! [`Monitoring`] is one runtime-API snapshot of everything the node's metrics and
//! `qv-node checkpoints health` need; [`evaluate`] turns it into health findings
//! with the thresholds of the design (§3).

use alloc::vec::Vec;
use codec::{Decode, Encode};
use scale_info::TypeInfo;

/// Due checkpoints reported per source.
pub const DUE_REPORTED: u32 = 4;

/// One source's state.
#[derive(Clone, PartialEq, Eq, Encode, Decode, TypeInfo, Debug, Default)]
pub struct SourceMonitor {
	/// Latest recorded checkpoint: height (BTC) or slot (ETH, SOL).
	pub height: Option<u64>,
	/// Its own timestamp on the source chain (Unix seconds; 0 if unknown).
	pub source_time: i64,
	/// When Quantum Vault recorded it (Unix ms).
	pub recorded_ms: u64,
	/// Leaves in the source's MMR.
	pub total: u64,
	/// Attestation interval (checkpoints).
	pub interval: u32,
	/// Latest due checkpoints, newest first: `(height, signers)`.
	pub due: Vec<(u64, u16)>,
	pub halted: bool,
}

/// Snapshot of every source, for metrics and health checks.
#[derive(Clone, PartialEq, Eq, Encode, Decode, TypeInfo, Debug, Default)]
pub struct Monitoring {
	/// Quantum Vault time (Unix ms) at the queried block.
	pub now_ms: u64,
	pub set_id: u64,
	pub members: u16,
	pub threshold: u16,
	pub btc: SourceMonitor,
	pub btc_best: Option<u32>,
	pub eth: SourceMonitor,
	pub eth_period: Option<u64>,
	pub eth_next_committee_known: bool,
	/// Seconds since the start of the current sync committee period (from the
	/// finalized slot's period start), when known.
	pub eth_period_elapsed_secs: Option<u64>,
	pub sol: SourceMonitor,
	/// Solana grid interval in slots, next target, targets collecting votes, and
	/// how many of them have conflicting observations.
	pub sol_grid_interval: u64,
	pub sol_next_target: u64,
	pub sol_open_targets: u16,
	pub sol_conflicting_targets: u16,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Level {
	Ok,
	Warning,
	Critical,
}

/// Thresholds (seconds unless stated). Defaults: design §3.
#[derive(Clone, Debug)]
pub struct Thresholds {
	pub btc_age_warn: u64,
	pub btc_age_crit: u64,
	pub eth_age_warn: u64,
	pub eth_age_crit: u64,
	/// Solana: time since the latest record, in grid intervals (× 0.4 s per slot).
	pub sol_intervals_warn: u64,
	pub sol_intervals_crit: u64,
	/// Unattested due checkpoints: warning from 1, critical from this many.
	pub unattested_crit: usize,
	/// Ethereum next committee unknown: warning after this long into a period.
	pub eth_committee_warn: u64,
}

impl Default for Thresholds {
	fn default() -> Self {
		Thresholds {
			btc_age_warn: 2 * 3600,
			btc_age_crit: 4 * 3600,
			eth_age_warn: 30 * 60,
			eth_age_crit: 3600,
			sol_intervals_warn: 5,
			sol_intervals_crit: 15,
			unattested_crit: 3,
			eth_committee_warn: 2 * 3600,
		}
	}
}

/// Seconds per Ethereum sync committee period (256 epochs × 32 slots × 12 s).
pub const ETH_PERIOD_SECS: u64 = 256 * 32 * 12;
/// Solana slot time used for ages (Alpenglow: ~400 ms).
pub const SOL_SLOT_MS: u64 = 400;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Finding {
	pub source: &'static str,
	pub check: &'static str,
	pub level: Level,
	pub message: alloc::string::String,
}

fn level(value: u64, warn: u64, crit: u64) -> Level {
	if value > crit {
		Level::Critical
	} else if value > warn {
		Level::Warning
	} else {
		Level::Ok
	}
}

/// Due checkpoints (newest first) newer than the latest attested one, the newest
/// exempt while the set signs it. An attested checkpoint covers the older ones (its
/// MMR root contains them), and validators only sign the latest due one, so
/// checkpoints skipped behind an attested one are not missing.
#[cfg(feature = "std")]
pub fn unattested(due: &[(u64, u16)], threshold: u16) -> usize {
	due.iter().position(|(_, n)| *n >= threshold).unwrap_or(due.len()).saturating_sub(1)
}

/// Health findings, one per check that applies (OK ones included).
#[cfg(feature = "std")]
pub fn evaluate(m: &Monitoring, t: &Thresholds) -> Vec<Finding> {
	let now = m.now_ms / 1000;
	let mut out = Vec::new();
	let mut push = |source, check, level, message: String| out.push(Finding { source, check, level, message });

	let sources: [(&str, &SourceMonitor); 3] = [("bitcoin", &m.btc), ("ethereum", &m.eth), ("solana", &m.sol)];
	for (name, s) in sources {
		if s.halted {
			push(name, "halted", Level::Critical, format!("{name}: source halted by Root"));
			continue
		}
		let Some(h) = s.height else {
			push(name, "recorded", Level::Warning, format!("{name}: no checkpoint recorded yet"));
			continue
		};
		match name {
			"bitcoin" | "ethereum" => {
				let age = now.saturating_sub(s.source_time.max(0) as u64);
				let (w, c) = if name == "bitcoin" {
					(t.btc_age_warn, t.btc_age_crit)
				} else {
					(t.eth_age_warn, t.eth_age_crit)
				};
				push(name, "source_age", level(age, w, c), format!("{name} #{h}: source block {age} s old"));
			},
			_ => {
				let age = now.saturating_sub(s.recorded_ms / 1000);
				let step = (m.sol_grid_interval * SOL_SLOT_MS / 1000).max(1);
				push(
					name,
					"recorded_age",
					level(age, t.sol_intervals_warn * step, t.sol_intervals_crit * step),
					format!("solana #{h}: recorded {age} s ago (a target every ~{step} s)"),
				);
			},
		}
		let missing = unattested(&s.due, m.threshold);
		let l = if missing >= t.unattested_crit {
			Level::Critical
		} else if missing > 0 {
			Level::Warning
		} else {
			Level::Ok
		};
		push(
			name,
			"attestations",
			l,
			format!("{name}: {missing} due checkpoint(s) since the latest one attested by 2/3 of the set"),
		);
	}
	if m.sol.height.is_some() || m.sol_open_targets > 0 {
		let l = if m.sol_conflicting_targets > 0 { Level::Warning } else { Level::Ok };
		push("solana", "conflicts", l, format!("solana: {} target(s) with conflicting observations", m.sol_conflicting_targets));
	}
	if let (Some(_), Some(elapsed)) = (m.eth_period, m.eth_period_elapsed_secs) {
		if !m.eth_next_committee_known {
			let l = if elapsed + 600 >= ETH_PERIOD_SECS {
				Level::Critical
			} else if elapsed > t.eth_committee_warn {
				Level::Warning
			} else {
				Level::Ok
			};
			push("ethereum", "next_committee", l, format!("ethereum: next sync committee unknown, {elapsed} s into the period"));
		}
	}
	out
}

/// Worst level of the findings.
#[cfg(feature = "std")]
pub fn overall(findings: &[Finding]) -> Level {
	findings.iter().map(|f| f.level).max().unwrap_or(Level::Ok)
}

#[cfg(test)]
mod tests {
	use super::*;

	fn healthy() -> Monitoring {
		let now = 1_797_260_000u64;
		let src = |h: u64, t: i64| SourceMonitor {
			height: Some(h),
			source_time: t,
			recorded_ms: (now - 30) * 1000,
			total: 10,
			interval: 1,
			due: alloc::vec![(h, 4), (h - 1, 4), (h - 2, 4)],
			halted: false,
		};
		Monitoring {
			now_ms: now * 1000,
			set_id: 0,
			members: 4,
			threshold: 3,
			btc: src(980_153, now as i64 - 3_600),
			btc_best: Some(980_159),
			eth: src(15_870_112, now as i64 - 900),
			eth_period: Some(1937),
			eth_next_committee_known: true,
			eth_period_elapsed_secs: Some(10_000),
			sol: src(481_478_850, now as i64 - 60),
			sol_grid_interval: 150,
			sol_next_target: 481_479_000,
			sol_open_targets: 0,
			sol_conflicting_targets: 0,
		}
	}

	#[test]
	fn healthy_vault_is_ok() {
		let f = evaluate(&healthy(), &Thresholds::default());
		assert_eq!(overall(&f), Level::Ok, "{f:#?}");
		assert_eq!(f.len(), 7);
	}

	#[test]
	fn lagging_sources_warn_then_go_critical() {
		let t = Thresholds::default();
		let mut m = healthy();
		m.btc.source_time -= 2 * 3600; // 3 h
		m.eth.source_time -= 3 * 3600; // > 1 h
		m.sol.recorded_ms -= 10 * 60 * 1000; // 10 min, a target a minute: > 5
		let f = evaluate(&m, &t);
		let get = |s: &str, c: &str| f.iter().find(|x| x.source == s && x.check == c).unwrap().level;
		assert_eq!(get("bitcoin", "source_age"), Level::Warning);
		assert_eq!(get("ethereum", "source_age"), Level::Critical);
		assert_eq!(get("solana", "recorded_age"), Level::Warning);
		assert_eq!(overall(&f), Level::Critical);
	}

	#[test]
	fn missing_attestations_conflicts_halts_and_committee() {
		let t = Thresholds::default();
		let mut m = healthy();
		// The newest due checkpoint is still being signed: fine. Skipped ones behind an
		// attested one: fine (covered). Nothing attested for 3 intervals: not.
		m.btc.due = alloc::vec![(5, 1), (4, 4), (3, 0), (2, 0)];
		m.eth.due = alloc::vec![(5, 0), (4, 0), (3, 2), (2, 0)];
		m.sol_conflicting_targets = 1;
		m.sol.halted = true;
		m.eth_next_committee_known = false;
		m.eth_period_elapsed_secs = Some(ETH_PERIOD_SECS - 100);
		let f = evaluate(&m, &t);
		let get = |s: &str, c: &str| f.iter().find(|x| x.source == s && x.check == c).unwrap().level;
		assert_eq!(get("bitcoin", "attestations"), Level::Ok);
		assert_eq!(get("ethereum", "attestations"), Level::Critical);
		assert_eq!(get("solana", "conflicts"), Level::Warning);
		assert_eq!(get("solana", "halted"), Level::Critical);
		assert_eq!(get("ethereum", "next_committee"), Level::Critical);
	}
}
