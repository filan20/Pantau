# Pantau

A lightweight, single-binary Mini SIEM written in Rust for mid-sized network and security operations teams.

Commercial SIEM platforms are often out of budget for mid-sized institutions (campuses, hospitals, regional offices and growing enterprises), while heavy open-source stacks require dedicated clusters to operate. Pantau collects syslog and web access logs from MikroTik, Cisco, Linux and Nginx/Apache into a single fast binary with YAML detection rules, asset and threat intel enrichment, guardrailed MikroTik active response, case management with SLA tracking, an embedded SOC web dashboard and Telegram alerting.

## Architecture

```mermaid
flowchart LR
    SRC["MikroTik, Cisco, Linux, Nginx/Apache, HTTP"] --> COL["Collectors (Syslog UDP/TCP & HTTP API)"]
    COL --> PAR["Parser & Normalizer"]
    PAR --> ENR["Enrichment (Assets & Threat Intel)"]
    ENR --> STO[("SQLite Store (WAL)")]
    ENR --> DET["Detection & Correlation Engine (YAML)"]
    DET --> ALT["Alert Manager (Risk Score, Telegram)"]
    DET --> RSP["Guardrailed Responder (MikroTik REST)"]
    DET --> CASE["Case, SLA & Audit Trail"]
    STO --> API["Axum REST API & Embedded SOC Dashboard"]
    RSP --> API
    CASE --> API
```

## Implemented Features (Phase 1 to Phase 3)

- **Multi-Protocol Ingestion:** Async Syslog UDP, newline-delimited Syslog TCP and `POST /api/v1/ingest` HTTP JSON endpoint with bounded queue backpressure.
- **Built-in Parsers:** RFC 3164/5424 syslog headers, Linux `sshd`/`sudo`, MikroTik RouterOS (login, firewall, config changes, rogue DHCP), Cisco IOS (`CONFIG_I`, `SEC_LOGIN`) and Nginx/Apache combined access logs.
- **Asset & Threat Intel Enrichment:** Maps `host.name`, `host.ip` or `dst.ip` to business criticality (`assets.yaml`) and flags `src.ip`/`dst.ip` against IP/CIDR threat feeds (`threat_intel.txt`).
- **YAML Detection & Correlation Engine:** Supports 5 rule types (`match`, `threshold`, `distinct`, `sequence` and `heartbeat`), weighted 1-100 risk scoring, per-group cooldown, regex matching, URL double-decoding (`http.path.decoded`) and CIDR/not-CIDR filtering.
- **Guardrailed Active Response:** MikroTik RouterOS v7 REST API IP blocking (`address-list`) protected by a permanent private/management whitelist, mandatory TTL expiration, hourly circuit breaker, approval workflow (`notify_only`, `approval` or `auto`) and dry-run mode by default.
- **Case Management, SLA & Audit Log:** Auto-opens cases on Critical alerts, computes acknowledge and containment SLA deadlines by severity, tracks status transitions (`new` -> `triaged` -> `in_progress` -> `contained` -> `resolved` -> `closed`) and records every action in an audit trail.
- **Embedded SOC Web Dashboard & REST API:** Zero-dependency SOC console served directly from the single binary at `http://127.0.0.1:8080/` with KPI cards, alert triage, one-click case creation, active response approval/rejection, event search, rule overview and audit log.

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

### 3. Triage alerts, cases, approvals and executive report

```bash
cargo run -- alerts
cargo run -- cases
cargo run -- actions
cargo run -- approve 1 --actor engineer-l2
cargo run -- reject 2 --actor engineer-l2 --reason "false alarm"
cargo run -- audit
cargo run -- report
```

### 4. Run live collectors, REST API and SOC dashboard

Copy `pantau.example.toml` to `pantau.toml` and adjust bind addresses, MikroTik responder settings or Telegram credentials:

```bash
cp pantau.example.toml pantau.toml
cargo run -- run
```

Open `http://127.0.0.1:8080/` in your browser for the embedded SOC dashboard. Syslog UDP and TCP listen on `0.0.0.0:1514` by default.

### REST API Endpoints

- `GET /` (embedded SOC web dashboard)
- `GET /health`
- `GET /api/v1/stats`
- `GET /api/v1/report/summary`
- `GET /api/v1/events`
- `GET /api/v1/alerts`
- `GET /api/v1/rules`
- `POST /api/v1/ingest`
- `GET /api/v1/cases`, `POST /api/v1/cases`, `PATCH /api/v1/cases/{id}`
- `GET /api/v1/actions`, `POST /api/v1/actions/{id}/approve`, `POST /api/v1/actions/{id}/reject`
- `GET /api/v1/audit`

## Workspace Layout

```text
pantau/
├── crates/
│   ├── pantau-core/       # Normalized Event, RawLog, Alert and risk scoring
│   ├── pantau-parser/     # Syslog, Linux, MikroTik, Cisco and Web parsers
│   ├── pantau-enrich/     # Asset inventory and threat intel enrichment
│   ├── pantau-detect/     # YAML rule engine (match, threshold, distinct, sequence, heartbeat)
│   ├── pantau-store/      # SQLite WAL storage for events, alerts, cases, actions and audit logs
│   ├── pantau-collector/  # Async UDP and TCP syslog collectors
│   ├── pantau-alert/      # Console and Telegram Bot API notifier
│   ├── pantau-respond/    # Guardrailed MikroTik RouterOS v7 active response engine
│   └── pantau-api/        # Axum REST API and embedded SOC web dashboard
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
- [x] **Phase 3:** Guardrailed MikroTik auto-block with approval workflow, case management, SLA tracking, audit trail and embedded SOC web dashboard.
- [ ] **Phase 4:** Syslog TLS, SHA-256 hash-chain cold archive, Prometheus metrics, Docker attack lab and Criterion benchmarks.

## License

MIT
