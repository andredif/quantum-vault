//! Quantum Vault node.
#![warn(missing_docs)]

mod benchmarking;
mod chain_spec;
mod cli;
mod db_prune;
mod attestation;
mod btc_relay;
mod eth_relay;
mod faucet;
mod monitoring;
mod sol_rpc;
mod pq_tools;
mod testnet;
mod stats_api;
mod command;
mod rpc;
mod service;

fn main() -> sc_cli::Result<()> {
	command::run()
}
