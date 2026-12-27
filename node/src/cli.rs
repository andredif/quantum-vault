#[derive(Debug, clap::Parser)]
pub struct Cli {
	#[command(subcommand)]
	pub subcommand: Option<Subcommand>,

	#[clap(flatten)]
	pub run: sc_cli::RunCmd,

	/// Solana JSON-RPC provider for checkpoint observations (validators; repeat it:
	/// at least two independent providers, which must agree, M3 step 4).
	#[arg(long = "solana-rpc", value_name = "URL")]
	pub solana_rpc: Vec<String>,

	/// File holding a validator secret URI (e.g. "<24 words>//validator"): its ML-DSA-87
	/// Aura/GRANDPA keys and dual attestation key are inserted at start-up (needs
	/// `--validator`; public testnet, see docker/node/README.md).
	#[arg(long = "validator-key-file", value_name = "PATH")]
	pub validator_key_file: Option<std::path::PathBuf>,

	/// Stops the node cleanly before the disk is full (`--db-storage-threshold`).
	#[clap(flatten)]
	pub storage_monitor: sc_storage_monitor::StorageMonitorParams,
}

#[derive(Debug, clap::Subcommand)]
#[allow(clippy::large_enum_variant)]
pub enum Subcommand {
	/// Key management cli utilities
	#[command(subcommand)]
	Key(sc_cli::KeySubcommand),

	/// Export the chain specification.
	ExportChainSpec(sc_cli::ExportChainSpecCmd),

	/// Validate blocks.
	CheckBlock(sc_cli::CheckBlockCmd),

	/// Export blocks.
	ExportBlocks(sc_cli::ExportBlocksCmd),

	/// Export the state of a given block into a chain spec.
	ExportState(sc_cli::ExportStateCmd),

	/// Import blocks.
	ImportBlocks(sc_cli::ImportBlocksCmd),

	/// Remove the whole chain.
	PurgeChain(sc_cli::PurgeChainCmd),

	/// Remove the GRANDPA rounds (old votes) stored by versions before 0.1.1, node stopped.
	PruneGrandpaRounds(crate::db_prune::PruneGrandpaRoundsCmd),

	/// Revert the chain to a previous state.
	Revert(sc_cli::RevertCmd),

	/// Sub-commands concerned with benchmarking.
	#[command(subcommand)]
	Benchmark(frame_benchmarking_cli::BenchmarkCmd),

	/// Db meta columns information.
	ChainInfo(sc_cli::ChainInfoCmd),

	/// Show the post-quantum (ML-DSA) account of a secret URI.
	PqAccount(crate::pq_tools::PqAccountCmd),

	/// Show the ML-DSA-87 Aura key of a secret URI (for `author_insertKey`).
	PqConsensusKey(crate::pq_tools::PqConsensusKeyCmd),

	/// Show the post-quantum (ML-DSA-87) PeerId of a node key, e.g. for `--bootnodes`.
	P2pPeerId(crate::pq_tools::P2pPeerIdCmd),

	/// Relay Bitcoin headers (Esplora or Bitcoin Core) to `pallet-checkpoints`.
	BtcRelay(crate::btc_relay::BtcRelayCmd),

	/// Relay Ethereum finalized checkpoints (sync-committee light-client updates).
	EthRelay(crate::eth_relay::EthRelayCmd),

	/// Health of the checkpoint sources (Bitcoin, Ethereum, Solana) and their attestations.
	Checkpoints(crate::monitoring::CheckpointsCmd),

	/// Export a checkpoint attestation (`.qvatt`) from a node, or verify one offline.
	Attestation(crate::attestation::AttestationCmd),

	/// Build an ML-DSA-signed balance transfer and print it as hex
	/// (submit it with `author_submitExtrinsic`).
	PqTransfer(crate::pq_tools::PqTransferCmd),

	/// Print a validator descriptor (public keys, PeerId, bootnode) for `testnet-spec`.
	TestnetValidator(crate::testnet::TestnetValidatorCmd),

	/// Build the chain spec of a public testnet from validator descriptors.
	TestnetSpec(crate::testnet::TestnetSpecCmd),

	/// Serve chain statistics (JSON + Server-Sent Events) for the website.
	StatsApi(crate::stats_api::StatsApiCmd),

	/// Serve a testnet faucet: one payment per account (HTTP API for the website).
	Faucet(crate::faucet::FaucetCmd),
}
