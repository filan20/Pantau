# Pantau

A lightweight, single-binary Mini SIEM written in Rust for mid-sized network and security operations teams.

Commercial SIEM platforms are often out of budget for mid-sized institutions (campuses, hospitals, regional offices and growing enterprises), while heavy open-source stacks require dedicated clusters to operate. Pantau collects syslog and web access logs from MikroTik, Cisco, Linux and Nginx/Apache into a single fast binary with YAML detection rules, asset and threat intel enrichment, SQLite hot storage, REST API and Telegram alerting.

## Architecture

```mermaid
flowchart LR
    SRC["MikroTik, Cisco, Linux, Nginx/Apache, HTTP"] --> COL["Collectors (Syslog UDP/TCP & HTTP API)"]
    COL --> PAR["Parser & Normalizer"]
    PAR --> ENR["Enrichment (Assets & Threat Intel)"]
    ENR --> STO[("SQLite Store (WAL)")]
    ENR --> DET["Detection & Correlation Engine (YAML)"]
    DET --> ALT["Alert Manager (Risk Score, Console, Telegram)"]
    DET --> STO
    STO --> API["Axum REST API"]
```

## Implemented Features (Phase 1 & Phase 2)

- **Multi-Protocol Ingestion:** Async Syslog UDP, newline-delimited Syslog TCP and `POST /api/v1/ingest` HTTP JSON endpoint with bounded queue backpressure.
- **Built-in Parsers:** RFC 3164/5424 syslog headers, Linux `sshd`/`sudo`, MikroTik RouterOS (login, firewall, config changes, rogue DHCP), Cisco IOS (`CONFIG_I`, `SEC_LOGIN`) and Nginx/Apache combined access logs.
- **Asset & Threat Intel Enrichment:** Maps `host.name`, `host.ip` or `dst.ip` to business criticality (`assets.yaml`) and flags `src.ip`/`dst.ip` against IP/CIDR threat feeds (`threat_intel.txt`).
- **YAML Detection & Correlation Engine:** Supports 5 rule types (`match`, `threshold`, `distinct`, `sequence` and `heartbeat`), weighted 1-100 risk scoring, per-group cooldown, regex matching, URL double-decoding (`http.path.decoded`) and CIDR/not-CIDR filtering.
- **SQLite Hot Storage:** Indexed event and alert tables in WAL mode with CLI search and REST API queries.
- **Axum REST API:** `/health`, `/api/v1/stats`, `/api/v1/events`, `/api/v1/alerts`, `/api/v1/rules` and `/api/v1/ingest`.
- **Alerting & Replay:** Console output, Telegram Bot API notifications with severity threshold and offline log replay for rule tuning.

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

## Quickstart

### 1. Validate detection rules

```bash
cargo run -- rules
```

### 2. Replay sample attack logs with enrichment

```bash
cargo run -- --assets assets.example.yaml --threat-intel threat_intel.example.txt replay testdata/sample_attack.log --no-notify
```

### 3. Inspect alerts, events and statistics

```bash
cargo run -- alerts
cargo run -- search --source web
cargo run -- search --src-ip 203.0.113.45
cargo run -- stats
```

### 4. Run live collectors and REST API

Copy `pantau.example.toml` to `pantau.toml` and adjust bind addresses, enrichment paths or Telegram credentials (or pass them via `PANTAU_TELEGRAM_TOKEN` and `PANTAU_TELEGRAM_CHAT_ID`):

```bash
cp pantau.example.toml pantau.toml
cargo run -- run
```

By default Pantau listens on `0.0.0.0:1514` (Syslog UDP & TCP) and `127.0.0.1:8080` (REST API).

### REST API Examples

```bash
curl http://127.0.0.1:8080/health
curl http://127.0.0.1:8080/api/v1/rules
curl http://127.0.0.1:8080/api/v1/alerts?severity=critical
curl -X POST http://127.0.0.1:8080/api/v1/ingest \
  -H "Content-Type: application/json" \
  -d '{"log":"<38>Dec 22 09:01:01 app-srv-01 sshd[4201]: Failed password for root from 203.0.113.45 port 51201 ssh2"}'
```

## Workspace Layout

```text
pantau/
├── crates/
│   ├── pantau-core/       # Normalized Event, RawLog, Alert and risk scoring
│   ├── pantau-parser/     # Syslog, Linux, MikroTik, Cisco and Web parsers
│   ├── pantau-enrich/     # Asset inventory and threat intel enrichment
│   ├── pantau-detect/     # YAML rule engine (match, threshold, distinct, sequence, heartbeat)
│   ├── pantau-store/      # SQLite WAL storage for events and alerts
│   ├── pantau-collector/  # Async UDP and TCP syslog collectors
│   ├── pantau-alert/      # Console and Telegram Bot API notifier
│   └── pantau-api/        # Axum REST API and HTTP JSON log ingestion
├── pantau/                # Single-binary CLI entry point
├── rules/                 # 12 built-in YAML detection rules
├── testdata/              # Anonymized sample attack logs for replay
├── assets.example.yaml    # Sample asset inventory
├── threat_intel.example.txt # Sample threat intel IP/CIDR blocklist
└── pantau.example.toml    # Sample configuration
```

## Roadmap

- [x] **Phase 1:** Syslog UDP/TCP collectors, core parsers, SQLite store, match/threshold YAML rules, Telegram alerts and CLI search/replay.
- [x] **Phase 2:** Sequence, distinct and heartbeat correlation, asset and threat intel enrichment, weighted risk scoring and Axum REST API.
- [ ] **Phase 3:** Guardrailed MikroTik auto-block with Telegram approval, case management, SLA escalation and embedded web dashboard.
- [ ] **Phase 4:** Syslog TLS, SHA-256 hash-chain cold archive, Prometheus metrics, Docker attack lab and Criterion benchmarks.

## License

MIT
