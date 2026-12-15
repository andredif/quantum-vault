# M3 step 5 — Monitoring of the checkpoints

Status: **implemented** (approved 2026-12-14, with two changes: metrics refresh
every 5 finalized blocks, and no monitoring task with `--no-prometheus`; §7 has
the implementation notes). Verified live on the Docker testnet (2026-12-15).
Covers: the Bitcoin, Ethereum and Solana sources and their attestations
(`M3-checkpoints.md`, `M3-ethereum.md`, `M3-solana.md`, `M3-attestations.md`).

## 1. Goal

Answer, at any moment and without reading logs: **is the vault still recording
each chain, and is it signing what it records?** And raise an alarm when not:
a relayer stopped, a beacon or Solana RPC provider down or lying, validators
disagreeing, attestations missing, a source halted.

## 2. What is measured

Everything comes from the node's own runtime state (runtime API at the finalized
block) and from the events in finalized blocks, so every node can report it and
nothing depends on an external service.

| metric (Prometheus) | labels | meaning |
|---|---|---|
| `qv_checkpoint_height` | `source` | latest recorded checkpoint (BTC height, ETH slot, SOL slot) |
| `qv_checkpoint_source_age_seconds` | `source` | now − the **source** block's own timestamp (BTC header time, ETH execution timestamp, SOL `blockTime`): how far behind the real chain the vault is |
| `qv_checkpoint_recorded_age_seconds` | `source` | now − when Quantum Vault recorded the latest checkpoint |
| `qv_checkpoints_total` | `source` | leaves in the source's MMR |
| `qv_attestation_latest_attested` | `source` | latest checkpoint with 2/3 dual signatures |
| `qv_attestation_signers` | `source` | signers of the latest due checkpoint, and `qv_attestation_threshold` |
| `qv_attestation_unattested_due` | `source` | due checkpoints in the attestation window still under 2/3 |
| `qv_btc_best_height`, `qv_btc_unsettled_blocks` | | Bitcoin best tip and blocks above the settled tip |
| `qv_eth_period`, `qv_eth_next_committee_known`, `qv_eth_halted` | | Ethereum light-client sync state |
| `qv_sol_next_target`, `qv_sol_open_targets`, `qv_sol_halted` | | Solana observation state |
| `qv_events_total` | `event` | counters of alarm events seen in finalized blocks: `SolanaConflict`, `SolanaTargetsSkipped`, `EthCommitteeRotated`, `AttestationSetChanged`, halts |
| `qv_local_attester` | `source` | 1 if this node holds a member key (to tell "the set is slow" from "I am not signing") |

Exposed on the node's existing Prometheus endpoint (`--prometheus-external`,
port 9615), refreshed on every finalized block. Cost: a few runtime calls per
block on the node itself, nothing on chain.

## 3. Health levels (defaults, configurable)

| check | warning | critical | why these values |
|---|---|---|---|
| Bitcoin source age | > 2 h | > 4 h | a block every ~10 min + 6 to settle ≈ 1 h normally |
| Ethereum source age | > 30 min | > 1 h | finality ≈ 13 min, one update per epoch |
| Solana recorded age | > 5 × interval | > 15 × interval | interval × 0.4 s per target (testnet 1 min, mainnet ~1 h) |
| unattested due checkpoints | ≥ 1 for 3 intervals | ≥ 3 | the set signs within seconds when healthy |
| `SolanaConflict` / `SolanaTargetsSkipped` | any in the last hour | repeated in 3 hours | providers or validators disagree |
| Ethereum next committee unknown | > 2 h into a period | at the period's end | the next rotation would stall |
| a source halted | — | always (until acknowledged) | it was a deliberate, rare Root action |

## 4. Tools

* **`qv-node checkpoints health --node URL [--json]`**: a one-shot report of the
  table above for every source, exit code 0 (ok), 1 (warning), 2 (critical):
  usable from cron, Nagios/Zabbix or a CI smoke test. `scripts/testnet.sh status`
  ends with its summary line.
* **Docker profile `monitoring`**: Prometheus (scraping the four validators) and
  Grafana with a provisioned **"Quantum Vault — checkpoints"** dashboard (one row
  per source: height, source age, attestation signers, alarms) and Prometheus
  **alert rules** for §3. Notification channels (mail, Telegram, …) are left to
  the operator's Alertmanager configuration; the rules fire visibly in Prometheus
  and Grafana without it. `scripts/testnet.sh monitoring` starts it; Grafana on
  `127.0.0.1:3000`.

## 5. Plan

1. Node: `monitoring.rs`, a task on finality notifications that reads the
   runtime API and events and updates the Prometheus registry (`substrate_prometheus_endpoint`).
2. Health evaluation shared by the metrics and the CLI (`health.rs`, thresholds
   as above, unit-tested on synthetic states).
3. `qv-node checkpoints health`, `testnet.sh status` summary line.
4. Docker: `prometheus.yml`, alert rules, Grafana provisioning and dashboard JSON,
   profile `monitoring`, `testnet.sh monitoring`.
5. Tests (health levels, metrics from a mock runtime state), docs, live test: stop
   a relayer and watch the alert fire, restart it and watch it clear.

## 6. Decisions needed

| | proposal | alternative |
|---|---|---|
| where metrics come from | **inside the node** (runtime API + events, existing Prometheus endpoint) | a separate exporter process polling RPC |
| lag measure | **age of the source block's own timestamp** (needs no external chain data) | compare with the source chain tip (needs RPC to each chain in the monitor) |
| thresholds | **§3 defaults, overridable by flags** | — |
| CLI health check with exit codes | **yes** | metrics only |
| Docker Prometheus + Grafana + alert rules | **yes, optional profile; notifications left to the operator** | metrics endpoint only |

## 7. Implementation notes

* **Runtime API `monitoring()`** returns one SCALE snapshot (`pallet_checkpoints::monitor::Monitoring`):
  per source the latest checkpoint, its source timestamp, when it was recorded,
  MMR size, attestation interval, the 4 latest due checkpoints with their signer
  counts, halted; plus the Bitcoin best tip, the Ethereum period / next committee /
  time into the period, the Solana grid and open/conflicting targets. Both the node
  task and the CLI use it, so they always agree.
* **Health rules** live in `monitor::evaluate` (pallet crate, `std`). The
  attestation check counts the due checkpoints **newer than the latest attested
  one**, the newest exempt while it is being signed: validators sign only the
  latest due checkpoint, and an attested checkpoint's MMR root covers the older
  ones, so checkpoints skipped behind it (several settling in one block, catch-up)
  are not missing. (First version counted every unattested due checkpoint: a false
  critical alarm after the catch-up, fixed after the live test.) Solana age is measured from when Quantum Vault recorded the
  checkpoint, in grid intervals of 0.4 s slots; a current Solana conflict is an
  open target with more than one observation.
* **Node task** (`node/src/monitoring.rs`): every 5 finalized blocks, one runtime
  call, one attestation-set read, and the `System::Events` of the blocks since the
  previous refresh (counted into `qv_events_total{event}`). `qv_health{source,check}`
  exposes each finding as 0/1/2, so alert rules need no duplicated thresholds.
* **CLI**: `qv-node checkpoints health [--json] [--summary] [--btc-age-warn …]`, exit
  code = worst level. `testnet.sh status` ends with the summary; `testnet.sh health`
  runs the full report.
* **Docker** (`docker/monitoring/`): Prometheus 3.1 (15 days retention, alert rules
  `alerts.yml`: any warning for 5 min, any critical for 2 min, Solana conflicts and
  skips, deep Bitcoin reorg, a key holder not attesting, node down) and Grafana 11.4
  (anonymous viewer, dashboard "Quantum Vault — checkpoints" as home). Every
  validator now exposes Prometheus on the internal network.
