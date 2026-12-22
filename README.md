# Pantau

A lightweight, single-binary Mini SIEM written in Rust for mid-sized network and security operations teams.

Commercial SIEM platforms are often out of budget for mid-sized institutions (campuses, hospitals, regional offices and growing enterprises), while heavy open-source stacks require dedicated clusters to operate. Pantau collects syslog and web access logs from MikroTik, Cisco, Linux and Nginx/Apache into a single fast binary with YAML detection rules, SQLite hot storage and Telegram alerting.

## Architecture

```mermaid
flowchart LR
    SRC["MikroTik, Cisco, Linux, Nginx/Apache"] --> COL["Collector (Syslog UDP / TCP)"]
    COL --> PAR["Parser & Normalizer"]
    PAR --> STO[("SQLite Store (WAL)")]
    PAR --> DET["Detection Engine (YAML Rules)"]
    DET --> ALT["Alert Manager (Console & Telegram)"]
    DET --> STO
```

## Features (Phase 1)

- **Async Syslog Collectors:** UDP and newline-delimited TCP listeners with bounded queue backpressure.
- **Built-in Parsers:** RFC 3164/5424 syslog headers, Linux `sshd`/`sudo`, MikroTik RouterOS (login, firewall, config changes, rogue DHCP), Cisco IOS (`CONFIG_I`, `SEC_LOGIN`) and Nginx/Apache combined access logs.
- **YAML Detection Engine:** Streaming `match` and sliding-window `threshold` rules with per-group cooldown, regex matching, URL double-decoding (`http.path.decoded`) and CIDR/not-CIDR subnet filtering.
- **SQLite Hot Storage:** Indexed event and alert tables in WAL mode with CLI search and filtering.
- **Alerting:** Console output and Telegram Bot API delivery with severity threshold filtering.
- **Offline Replay Mode:** Replay raw log files directly through the full pipeline for rule tuning and incident testing.

## Included Detection Rules

| Rule ID | Name | Type | MITRE ATT&CK | Severity |
| :--- | :--- | :--- | :--- | :---: |
| `UC-01` | SSH Brute Force | Threshold | `T1110` | High |
| `UC-03` | MikroTik Admin Brute Force | Threshold | `T1110`, `T1078` | High |
| `UC-03B` | MikroTik Admin Login Outside Management Subnet | Match (`not_cidr`) | `T1078` | High |
| `UC-04` | Network Device Configuration Change | Match | `T1562` | Medium |
| `UC-06` | Web Attack (SQLi, XSS or Path Traversal) | Match (`regex`) | `T1190` | High |
| `UC-07` | Potential Web Shell or Gambling Defacement Access | Match (`regex`) | `T1505.003` | Critical |

## Quickstart

### 1. Validate detection rules

```bash
cargo run -- rules
```

### 2. Replay sample attack logs

```bash
cargo run -- replay testdata/sample_attack.log --no-notify
```

### 3. Inspect alerts, events and statistics

```bash
cargo run -- alerts
cargo run -- search --source web
cargo run -- search --src-ip 203.0.113.45
cargo run -- stats
```

### 4. Run live syslog collectors

Copy `pantau.example.toml` to `pantau.toml` and adjust bind addresses or Telegram credentials (or pass them via `PANTAU_TELEGRAM_TOKEN` and `PANTAU_TELEGRAM_CHAT_ID`):

```bash
cp pantau.example.toml pantau.toml
cargo run -- run
```

By default Pantau listens on `0.0.0.0:1514` for both UDP and TCP syslog.

## Workspace Layout

```text
pantau/
├── crates/
│   ├── pantau-core/       # Normalized Event, RawLog and Alert types
│   ├── pantau-parser/     # Syslog, Linux, MikroTik, Cisco and Web parsers
│   ├── pantau-detect/     # YAML rule compiler and streaming detection engine
│   ├── pantau-store/      # SQLite WAL storage for events and alerts
│   ├── pantau-collector/  # Async UDP and TCP syslog collectors
│   └── pantau-alert/      # Console and Telegram Bot API notifier
├── pantau/                # Single-binary CLI entry point
├── rules/                 # Built-in YAML detection rules
├── testdata/              # Anonymized sample attack logs for replay
└── pantau.example.toml    # Sample configuration
```

## Roadmap

- [x] **Phase 1:** Syslog UDP/TCP collectors, core parsers, SQLite store, match/threshold YAML rules, Telegram alerts and CLI search/replay.
- [ ] **Phase 2:** Sequence correlation (`UC-02`), anomaly and heartbeat rules, GeoIP/asset/threat-intel enrichment and REST API.
- [ ] **Phase 3:** Guardrailed MikroTik auto-block with Telegram approval, case management, SLA escalation and embedded web dashboard.
- [ ] **Phase 4:** Syslog TLS, SHA-256 hash-chain cold archive, Prometheus metrics, Docker attack lab and Criterion benchmarks.

## License

MIT
