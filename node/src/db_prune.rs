//! `qv-node prune-grandpa-rounds`: remove the GRANDPA rounds that a node running
//! upstream's voter stored forever (`docs/design/M5-light-chain.md` §2).
//!
//! Upstream `sc-consensus-grandpa` writes every concluded round, with all its votes,
//! to the auxiliary column under `grandpa_concluded_rounds ‖ round`, and never reads
//! or deletes it. The vendored crate no longer writes them; this command removes
//! those of an existing RocksDB database. Blocks, state, justifications, and the
//! voter's own recovery data (`grandpa_completed_round`: what stops a restarted
//! validator from voting twice) are other keys and stay as they are.
//!
//! The node must be stopped (RocksDB locks the directory). Whole table files are
//! dropped first, which needs almost no free space: it works on a nearly full disk.

use rocksdb::{
	BlockBasedOptions, BottommostLevelCompaction, ColumnFamilyDescriptor, CompactOptions, Direction,
	IteratorMode, Options, DB,
};
use sc_cli::{CliConfiguration, DatabaseParams, SharedParams};
use sc_service::DatabaseSource;
use std::path::{Path, PathBuf};

/// `sc-client-db`'s auxiliary column.
const AUX: &str = "col8";
/// `sc-consensus-grandpa::aux_schema::CONCLUDED_ROUNDS`.
const PREFIX: &[u8] = b"grandpa_concluded_rounds";
/// First key after every key that starts with [`PREFIX`].
const PREFIX_END: &[u8] = b"grandpa_concluded_roundt";
/// `sc-consensus-grandpa::aux_schema::SET_STATE_KEY`.
const VOTER_STATE: &[u8] = b"grandpa_completed_round";

/// Remove the stored GRANDPA rounds (old votes) from a stopped node's database.
#[derive(Debug, Clone, clap::Parser)]
pub struct PruneGrandpaRoundsCmd {
	/// Only count them (reads all of them: slow on a large database).
	#[arg(long)]
	pub dry_run: bool,

	#[allow(missing_docs)]
	#[clap(flatten)]
	pub shared_params: SharedParams,

	#[allow(missing_docs)]
	#[clap(flatten)]
	pub database_params: DatabaseParams,
}

impl CliConfiguration for PruneGrandpaRoundsCmd {
	fn shared_params(&self) -> &SharedParams {
		&self.shared_params
	}

	fn database_params(&self) -> Option<&DatabaseParams> {
		Some(&self.database_params)
	}
}

impl PruneGrandpaRoundsCmd {
	pub fn run(&self, database: DatabaseSource) -> sc_cli::Result<()> {
		let path: PathBuf = match database {
			DatabaseSource::RocksDb { path, .. } => path,
			DatabaseSource::Auto { rocksdb_path, .. } => rocksdb_path,
			_ => return Err("only RocksDB databases are supported".into()),
		};
		if !path.join("CURRENT").exists() {
			return Err(format!("no RocksDB database in {}", path.display()).into());
		}
		println!("database: {} ({})", path.display(), mib(dir_size(&path)));
		if self.dry_run {
			let (rounds, bytes) = count(&open(&path)?)?;
			println!("stored GRANDPA rounds: {rounds} ({})", mib(bytes));
			return Ok(());
		}
		prune(&path)?;
		println!("stored GRANDPA rounds removed; database now {}", mib(dir_size(&path)));
		Ok(())
	}
}

fn mib(bytes: u64) -> String {
	format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
}

/// Size of the files directly in `path` (a RocksDB directory has no subdirectories).
pub fn dir_size(path: &Path) -> u64 {
	std::fs::read_dir(path)
		.map(|d| d.flatten().filter_map(|e| e.metadata().ok()).filter(|m| m.is_file()).map(|m| m.len()).sum())
		.unwrap_or(0)
}

fn open(path: &Path) -> Result<DB, String> {
	let mut opts = Options::default();
	opts.create_if_missing(false);
	opts.set_max_open_files(512);
	opts.set_keep_log_file_num(1);
	// Rewritten tables keep the shape `kvdb-rocksdb` gives them (bloom filters included).
	let mut block = BlockBasedOptions::default();
	block.set_block_size(16 * 1024);
	block.set_format_version(5);
	block.set_bloom_filter(10.0, true);
	opts.set_block_based_table_factory(&block);
	let err = |e: rocksdb::Error| format!("cannot open {}: {e} (is the node still running? is the disk full?)", path.display());
	let columns = DB::list_cf(&opts, path).map_err(err)?;
	if !columns.iter().any(|c| c == AUX) {
		return Err(format!("{} is not a Substrate database: no column {AUX}", path.display()));
	}
	let columns = columns.into_iter().map(|c| ColumnFamilyDescriptor::new(c, opts.clone()));
	DB::open_cf_descriptors(&opts, path, columns).map_err(err)
}

/// Number and total size of the stored rounds.
fn count(db: &DB) -> Result<(u64, u64), String> {
	let cf = db.cf_handle(AUX).ok_or("no auxiliary column")?;
	let (mut rounds, mut bytes) = (0, 0);
	for item in db.iterator_cf(cf, IteratorMode::From(PREFIX, Direction::Forward)) {
		let (k, v) = item.map_err(|e| e.to_string())?;
		if !k.starts_with(PREFIX) {
			break
		}
		rounds += 1;
		bytes += (k.len() + v.len()) as u64;
	}
	Ok((rounds, bytes))
}

fn prune(path: &Path) -> Result<(), String> {
	let e = |e: rocksdb::Error| e.to_string();
	let db = open(path)?;
	let cf = db.cf_handle(AUX).ok_or("no auxiliary column")?;
	let voter_state = db.get_cf(cf, VOTER_STATE).map_err(e)?;

	// 1. Unlink the table files that hold nothing else: frees most of the space at once.
	db.delete_file_in_range_cf(cf, PREFIX, PREFIX_END).map_err(e)?;
	// 2. Delete the rest, and rewrite this column without it.
	db.delete_range_cf(cf, PREFIX, PREFIX_END).map_err(e)?;
	db.flush_cf(cf).map_err(e)?;
	let mut compact = CompactOptions::default();
	compact.set_bottommost_level_compaction(BottommostLevelCompaction::Force);
	db.compact_range_cf_opt(cf, None::<&[u8]>, None::<&[u8]>, &compact);

	if count(&db)?.0 != 0 {
		return Err("some rounds are still there after the compaction".into())
	}
	if db.get_cf(cf, VOTER_STATE).map_err(e)? != voter_state {
		return Err("the voter state changed: do not start this validator, restore its database".into())
	}
	Ok(())
}

#[cfg(test)]
mod tests {
	use super::*;

	/// A database as `kvdb-rocksdb` creates it (13 columns), with rounds, the voter
	/// state and other keys on both sides of the range.
	#[test]
	fn removes_the_rounds_and_nothing_else() {
		assert!(PREFIX < PREFIX_END && VOTER_STATE < PREFIX);
		let dir = std::env::temp_dir().join(format!("qv-prune-{}", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		let mut opts = Options::default();
		opts.create_if_missing(true);
		opts.create_missing_column_families(true);
		let columns: Vec<String> = (0..13).map(|i| format!("col{i}")).collect();
		let keep: [&[u8]; 4] = [VOTER_STATE, b"grandpa_voter_set", b"grandpa_concluded_roundt", b"aura"];
		{
			let db = DB::open_cf(&opts, &dir, &columns).unwrap();
			let aux = db.cf_handle(AUX).unwrap();
			for k in keep {
				db.put_cf(aux, k, [k, b"-value"].concat()).unwrap();
			}
			for round in 0u64..2000 {
				let key = [PREFIX, &round.to_le_bytes()[..]].concat();
				db.put_cf(aux, &key, vec![round as u8; 20_000]).unwrap();
				// The same key in another column (say, a block body) is not a round.
				if round < 3 {
					db.put_cf(db.cf_handle("col5").unwrap(), &key, b"body").unwrap();
				}
				if round % 500 == 0 {
					db.flush_cf(aux).unwrap();
				}
			}
		}
		let before = dir_size(&dir);
		assert_eq!(count(&open(&dir).unwrap()).unwrap().0, 2000);
		prune(&dir).unwrap();
		prune(&dir).unwrap(); // running it again is harmless
		let db = open(&dir).unwrap();
		assert_eq!(count(&db).unwrap(), (0, 0));
		let aux = db.cf_handle(AUX).unwrap();
		for k in keep {
			assert_eq!(db.get_cf(aux, k).unwrap().unwrap(), [k, b"-value"].concat());
		}
		let bodies = db.cf_handle("col5").unwrap();
		assert_eq!(db.iterator_cf(bodies, IteratorMode::Start).count(), 3);
		drop(db);
		assert!(dir_size(&dir) < before / 10, "{} -> {}", before, dir_size(&dir));
		std::fs::remove_dir_all(&dir).unwrap();
	}

	/// The vendored `kvdb-rocksdb` bounds both logs. The workload is a validator's: the
	/// voter state rewritten all the time, and columns so quiet that they never flush by
	/// themselves (they are what keeps old write-ahead logs alive).
	#[test]
	fn write_ahead_and_text_logs_are_bounded() {
		let dir = std::env::temp_dir().join(format!("qv-logs-{}", std::process::id()));
		let _ = std::fs::remove_dir_all(&dir);
		let mut config = kvdb_rocksdb::DatabaseConfig::with_columns(13);
		config.create_if_missing = true;
		// `sc-client-db`'s split of `--db-cache=128`.
		config.memory_budget = (0..13).map(|c| (c, if c == 1 { 115 } else { 1 })).collect();
		let db = kvdb_rocksdb::Database::open(&config, &dir).unwrap();
		for i in 0u64..3000 {
			let mut tx = db.transaction();
			tx.put(8, VOTER_STATE, &vec![i as u8; 130_000]);
			tx.put(3, &i.to_be_bytes(), b"quiet column");
			db.write(tx).unwrap();
		}
		let size = |pick: &dyn Fn(&str) -> bool| -> u64 {
			std::fs::read_dir(&dir)
				.unwrap()
				.flatten()
				.filter(|e| pick(&e.file_name().to_string_lossy()))
				.filter_map(|e| e.metadata().ok())
				.map(|m| m.len())
				.sum()
		};
		let (wal, text) = (size(&|n| n.ends_with(".log")), size(&|n| n.starts_with("LOG")));
		drop(db);
		std::fs::remove_dir_all(&dir).unwrap();
		// 390 MB were written.
		assert!(wal < 80 << 20, "write-ahead logs: {}", mib(wal));
		assert!(text < 1 << 20, "text log: {}", mib(text));
	}
}
