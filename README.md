<div align="center">

<img src="docs/assets/pantau-logo.jpg" alt="Pantau Logo" width="128" style="border-radius: 20px;" />

# Pantau

[![CI](https://github.com/filan20/Pantau/actions/workflows/ci.yml/badge.svg)](https://github.com/filan20/Pantau/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

</div>

A lightweight, single-binary Mini SIEM written in Rust for mid-sized network and security operations teams.

Commercial SIEM platforms are often out of budget for mid-sized institutions (campuses, hospitals, regional offices and growing enterprises), while heavy open-source stacks require dedicated clusters to operate. Pantau collects syslog and web access logs from MikroTik, Cisco, Linux and Nginx/Apache into a single fast binary with YAML detection rules, asset and threat intel enrichment, guardrailed MikroTik active response, case management with SLA tracking, a tamper-evident SHA-256 hash-chain log archive, Prometheus metrics, an embedded SOC web dashboard and Telegram alerting.

## Architecture

```mermaid
flowchart LR
    SRC["MikroTik, Cisco, Linux, Nginx/Apache, HTTP"] --> COL["Collectors (Syslog UDP/TCP & HTTP API)"]
    COL --> PAR["Parser & Normalizer"]
    PAR --> ENR["Enrichment (Assets & Threat Intel)"]
    ENR --> STO[("SQLite Store (WAL)")]
    ENR --> ARC[("SHA-256 Hash-Chain Archive")]
    ENR --> DET["Detection & Correlation Engine (YAML)"]
    DET --> ALT["Alert Manager (Risk Score, Telegram)"]
    DET --> RSP["Guardrailed Responder (MikroTik REST)"]
    DET --> CASE["Case, SLA & Audit Trail"]
    STO --> API["Axum REST API, /metrics & Embedded SOC Dashboard"]
    RSP --> API
    CASE --> API
```

## Key Features

- **Multi-Protocol Ingestion:** Async Syslog UDP, bounded/timeout-protected Syslog TCP and `POST /api/v1/ingest` HTTP JSON endpoint with bounded queue backpressure, configurable RFC 3164 `default_timezone` and New Year rollover handling.
- **Built-in Parsers:** RFC 3164/5424 syslog headers, Linux `sshd`/`sudo`, MikroTik RouterOS (login, firewall, config changes, rogue DHCP), Cisco IOS (`CONFIG_I`, `SEC_LOGIN`) and Nginx/Apache combined access logs.
- **Asset & Threat Intel Enrichment:** Maps `host.name`, `host.ip` or `dst.ip` to business criticality (`assets.yaml`), flags `src.ip`/`dst.ip` against O(1)/prefix-indexed IP/CIDR threat feeds (`threat_intel.txt`), persists enrichment context to SQLite and seeds `UC-10` heartbeats from registered assets.
- **YAML Detection & Correlation Engine:** Supports 5 rule types (`match`, `threshold`, `distinct`, `sequence` and `heartbeat`), weighted 1-100 risk scoring, per-group cooldown, bounded correlation bucket eviction, regex matching, URL double-decoding (`http.path.decoded`) and CIDR/not-CIDR filtering.
- **Guardrailed Active Response:** MikroTik RouterOS v7 REST API IP blocking & rollback (`unblock`) protected by a permanent private/management whitelist, mandatory TTL expiration, SQLite-persisted hourly circuit breaker, action deduplication, strict TLS (with optional custom CA PEM), approval workflow (`notify_only`, `approval` or `auto`) and dry-run mode by default.
- **Case Management, SLA & Audit Trail:** Auto-opens cases on Critical alerts, monitors both acknowledge and containment SLA deadlines with Telegram escalations, tracks status transitions (`new` -> `triaged` -> `in_progress` -> `contained` -> `resolved` -> `closed`) and records principal-bound actions in an audit log.
- **Tamper-Evident Evidence Archive:** Appends every raw log line via a buffered SHA-256 hash-chain JSONL archive with size-based rotation and fast tail-seek recovery, verifiable via `pantau verify-archive`, alongside automatic SQLite micro-batching and `retention_days` pruning.
- **Embedded Offline SOC Dashboard & Observability:** 100% offline/air-gap ready SOC web console at `http://127.0.0.1:8080/` with L1 Analyst / L2 Admin RBAC (Basic Auth & Bearer Token) plus a Prometheus `/metrics` endpoint (`pantau_ingest_dropped_total`, `pantau_parse_unknown_total`, alerts, cases, SLA and blocks).
- **SOC Governance Ready:** Full 11-step operational workflow documentation (L1 triage, NIST SP 800-61 lifecycle, SLA matrix and UU PDP 3x24h compliance) in [docs/business-process.md](docs/business-process.md).

## SOC Dashboard Showcase

### Alerts & Executive KPIs
![Alerts Dashboard](docs/screenshots/soc-alerts.png)

### Guardrailed MikroTik Response Approvals
![Response Approvals](docs/screenshots/soc-approvals.png)

### Incident Cases & SLA Tracking
![Cases and SLA](docs/screenshots/soc-cases.png)

### Immutable Audit Log
![Audit Log](docs/screenshots/soc-audit.png)

## Included Detection Rules

| Rule ID | Name | Type | MITRE ATT&CK | Severity |
| :--- | :--- | :--- | :--- | :---: |
| `UC-01` | SSH Brute Force | Threshold | `T1110` | High |
| `UC-02` | Brute Force Followed by Successful Login | Sequence | `T1110`, `T1078` | Critical |
| `UC-03` | MikroTik Admin Brute Force | Threshold | `T1110`, `T1078` | High |
| `UC-03B` | MikroTik Admin Login Outside Management Subnet | Match (`not_cidr`) | `T1078` | High |
| `UC-04` | Network Device Configuration Change | Match | `T1562` | Medium |
| `UC-05` | Port Scan Detected | Distinct (`dst.port`) | `T1046` | Medium |
| `UC-06` | Web Attack (SQLi, XSS or Path Traversal) | Match (`regex`) | `T1190` | High |
| `UC-07` | Potential Web Shell or Gambling Defacement Access | Match (`regex`) | `T1505.003` | Critical |
| `UC-08` | Threat Intelligence IP Match | Match (`threat.intel_match`) | `T1071` | High |
| `UC-09` | Rogue DHCP Server Detected | Match | `T1557` | Medium |
| `UC-10` | Silent Log Source | Heartbeat | `T1070` | High |
| `UC-12` | Password Spraying | Distinct (`user.name`) | `T1110.003` | High |

## Getting Started

### 1. Installation

#### Option A: Download Pre-built Binary (Fastest)

Download the latest Linux (`pantau-linux-x86_64.tar.gz`) or Windows (`pantau-windows-x86_64.zip`) archive from the [GitHub Releases](https://github.com/filan20/Pantau/releases) page, extract it and jump straight to **Step 2: Configuration**.

#### Option B: Run with Docker Compose

```bash
git clone https://github.com/filan20/Pantau.git
cd Pantau

# Production / clean start (no sample attack data):
docker compose up -d --build

# Or try the interactive demo with bundled attack logs:
docker compose --profile demo up --build
```

Pantau starts with the SOC dashboard on `http://<SERVER_IP>:8080/` and Syslog UDP/TCP listening on port `1514`.

#### Option C: Build Single Binary from Source

Requires Rust `1.88+` (`rustc` and `cargo`):

```bash
git clone https://github.com/filan20/Pantau.git
cd Pantau
cargo build --release --bin pantau
```

The compiled binary is created at `target/release/pantau` (or `target\release\pantau.exe` on Windows). Optionally install it into your `PATH`:

```bash
cargo install --path pantau
```

### 2. Configuration

Copy the example configuration and enrichment files:

```bash
cp pantau.example.toml pantau.toml
cp assets.example.yaml assets.yaml
cp threat_intel.example.txt threat_intel.txt
```

Edit `pantau.toml` for your environment:

- **`[collector]`**: set `udp_bind` and `tcp_bind` (default `0.0.0.0:1514`). Open `1514/udp` and `1514/tcp` on your host firewall for internal network devices.
- **`[api]`**: default is `127.0.0.1:8080` (local machine only). To access the SOC dashboard from another workstation on your management LAN, set `bind = "0.0.0.0:8080"` and enable authentication via `basic_user` / `basic_pass` (or `PANTAU_API_PASS`) and/or `bearer_token` (or `PANTAU_API_TOKEN`) behind your internal firewall or VPN.
- **`[responder]`**: choose `mode` (`notify_only`, `approval` or `auto`). Keep `dry_run = true` while testing, then set `mikrotik_url`, `mikrotik_user`, `mikrotik_pass` and `dry_run = false` when connecting to a RouterOS v7 device.
- **`[telegram]`**: create a bot via `@BotFather` on Telegram to obtain your `bot_token`, get your `chat_id` (for example via `@userinfobot` or a group chat ID) and set them in `pantau.toml` or export `PANTAU_TELEGRAM_TOKEN` and `PANTAU_TELEGRAM_CHAT_ID`.

Validate your YAML detection rules before starting:

```bash
pantau rules
```

### 3. Connect Log Sources

Forward syslog traffic from your network devices and servers to `<PANTAU_IP>:1514`:

- **MikroTik RouterOS (logging + firewall drop rule for active response):**
  ```routeros
  # Forward security, firewall and DHCP logs to Pantau
  /system logging action add name=pantau target=remote remote=<PANTAU_IP> remote-port=1514
  /system logging add topics=system,error,critical action=pantau
  /system logging add topics=firewall,info action=pantau
  /system logging add topics=dhcp,warning action=pantau

  # Required so IPs added to `pantau-block` are actually dropped
  /ip firewall filter add chain=input src-address-list=pantau-block action=drop place-before=0 comment="Drop IPs blocked by Pantau"
  /ip firewall filter add chain=forward src-address-list=pantau-block action=drop place-before=0 comment="Drop forwarded traffic blocked by Pantau"
  ```
- **Cisco IOS:**
  ```text
  logging host <PANTAU_IP> transport udp port 1514
  logging trap informational
  ```
- **Linux (`rsyslog`):**
  ```text
  *.* @<PANTAU_IP>:1514
  ```
- **Nginx (web access logs):**
  ```nginx
  access_log syslog:server=<PANTAU_IP>:1514,tag=nginx combined;
  ```

### 4. Run Pantau

```bash
pantau run
```

Open `http://127.0.0.1:8080/` (or `http://<SERVER_IP>:8080/` if bound to your LAN) to access the SOC dashboard.

### 5. Common CLI Operations

```bash
# Offline test using the bundled anonymized attack dataset
pantau --assets assets.yaml --threat-intel threat_intel.txt replay testdata/sample_attack.log --no-notify

# Inspect alerts, cases, active response queue, audit log and executive summary
pantau alerts
pantau cases
pantau actions
pantau approve 1 --actor engineer-l2
pantau unblock 1 --actor engineer-l2 --reason "verified benign"
pantau audit
pantau report

# Verify SHA-256 hash-chain integrity of the raw log archive
pantau verify-archive
```

## Performance Benchmark

Measured with `pantau bench` (release build, single-threaded pipeline over mixed SSH, MikroTik, Cisco and Nginx logs):

| Mode | Events Processed | Throughput | Avg Latency |
| :--- | :---: | :---: | :---: |
| **In-memory pipeline** (`parse + enrich + 12 YAML rules`) | `100,000` | `~12,200 events/sec` | `81.98 µs / event` |
| **End-to-end with storage** (`+ SQLite WAL batch=256 + SHA-256 archive`) | `10,000` | `~13,800 events/sec` | `72.21 µs / event` |

Reproduce on your own hardware:

```bash
cargo run --release -- --assets assets.example.yaml --threat-intel threat_intel.example.txt bench --events 100000
cargo run --release -- --assets assets.example.yaml --threat-intel threat_intel.example.txt bench --events 10000 --with-storage
```

## REST API & Observability Endpoints

- `GET /` (embedded offline SOC web dashboard)
- `GET /health` (health check)
- `GET /metrics` (Prometheus text exposition format)
- `GET /api/v1/me` (authenticated principal and role)
- `GET /api/v1/stats` & `GET /api/v1/report/summary`
- `GET /api/v1/events` & `GET /api/v1/alerts` & `GET /api/v1/rules`
- `POST /api/v1/ingest` (HTTP JSON single or batch log ingestion)
- `GET /api/v1/cases`, `POST /api/v1/cases`, `PATCH /api/v1/cases/{id}`
- `GET /api/v1/actions`, `POST /api/v1/actions/{id}/approve`, `POST /api/v1/actions/{id}/reject`, `POST /api/v1/actions/{id}/unblock`
- `GET /api/v1/audit`

## Workspace Layout

```text
pantau/
├── crates/
│   ├── pantau-core/       # Normalized Event, RawLog, Alert and risk scoring
│   ├── pantau-parser/     # Syslog, Linux, MikroTik, Cisco and Web parsers
│   ├── pantau-enrich/     # Asset inventory and threat intel enrichment
│   ├── pantau-detect/     # YAML rule engine (match, threshold, distinct, sequence, heartbeat)
│   ├── pantau-store/      # SQLite WAL store, cases/SLA/audit and SHA-256 hash-chain archive
│   ├── pantau-collector/  # Async UDP and TCP syslog collectors
│   ├── pantau-alert/      # Console and Telegram Bot API notifier
│   ├── pantau-respond/    # Guardrailed MikroTik RouterOS v7 active response engine
│   └── pantau-api/        # Axum REST API, Prometheus /metrics and embedded SOC dashboard
├── pantau/                # Single-binary CLI entry point
├── rules/                 # 12 built-in YAML detection rules
├── testdata/              # Anonymized sample attack logs for replay
├── lab/                   # Docker attack-replayer config and script
├── Dockerfile             # Multi-stage production container build
├── docker-compose.yml     # Local SIEM + attack replay demo stack
├── assets.example.yaml    # Sample asset inventory
├── threat_intel.example.txt # Sample threat intel IP/CIDR blocklist
└── pantau.example.toml    # Sample configuration
```

## License

MIT
