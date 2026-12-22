# Pantau SOC Business Processes & Governance

Pantau is engineered around the operational workflows of a lean Security Operations Center (SOC) in mid-sized institutions (1,000 to 5,000 users) where small network and security teams must balance rapid incident response, operational stability and regulatory compliance.

## Roles & Responsibilities

| Role | Responsibilities |
| :--- | :--- |
| **SOC Analyst (L1)** | Monitor the SOC dashboard, triage alerts, document false positives and escalate confirmed threats |
| **Network / Security Engineer (L2)** | Deep-dive log investigation, MikroTik block approval, containment, eradication and YAML rule tuning |
| **Incident Commander** | Final severity classification, approval of high-impact containment and leadership communication |
| **DPO / Legal** | Assess personal data exposure and prepare regulatory breach notifications (such as UU PDP 3x24h) |
| **SIEM Administrator** | Log source onboarding, asset inventory maintenance, retention verification and SIEM health monitoring |

## End-to-End Processes

### BP-01: Log Source Onboarding
1. Register the device in `assets.yaml` with hostname, IP, owner and business criticality (`critical`, `high`, `medium`, `low`).
2. Configure syslog forwarding (MikroTik, Cisco, Linux `rsyslog` or Nginx) to `<PANTAU_IP>:1514`.
3. Verify incoming events via `pantau search --source <type>` and confirm `UC-10` heartbeat tracking is active.

### BP-02: Ingestion, Normalization & Tamper-Evident Archival
1. Collectors (`UDP`, `TCP` and `POST /api/v1/ingest`) enqueue raw logs into a bounded async channel for backpressure protection.
2. Every raw log line is appended to the SHA-256 hash-chain archive (`data/archive.jsonl`) to preserve chain-of-custody evidence.
3. Parsers normalize logs into a common schema and `pantau-enrich` attaches asset criticality and threat intelligence flags.

### BP-03: Detection & Correlation
Rules are version-controlled YAML files under `rules/` supporting 5 detection strategies:
- `match` (single-event signatures, regex on double-decoded URLs, CIDR negation)
- `threshold` (sliding-window count per group)
- `distinct` (unique field values per window for port scans and password spraying)
- `sequence` (ordered multi-step correlation such as brute force followed by successful login)
- `heartbeat` (log source silence detection)

### BP-04: L1 Alert Triage & Risk Scoring
Each alert receives a weighted `1-100` risk score combining rule severity, asset criticality and threat intelligence match:

$$\text{risk\_score} = \text{clamp}_{1..100}(\text{severity\_base} \times \text{asset\_weight} \times \text{threat\_factor})$$

Analysts triage alerts in the SOC dashboard, either marking benign/false positives or creating an incident case.

### BP-05: Incident Response Lifecycle (NIST SP 800-61)

```mermaid
flowchart LR
    A["Detection & Analysis"] --> B["Containment"]
    B --> C["Eradication"]
    C --> D["Recovery"]
    D --> E["Post-Incident Review"]
    E -. "Rule & SOP Tuning" .-> A
```

Cases progress through `new` -> `triaged` -> `in_progress` -> `contained` -> `resolved` -> `closed` (or `false_positive`). Critical alerts automatically open a case so SLA tracking begins immediately.

### BP-06: Guardrailed Active Response

```mermaid
sequenceDiagram
    participant D as Detection Engine
    participant Q as Approval Queue
    participant E as Engineer L2
    participant R as Guardrailed Responder
    participant M as MikroTik RouterOS v7

    D->>Q: Queue block_ip for High/Critical external IP
    E->>Q: Approve (Dashboard, API or CLI)
    Q->>R: Execute block with whitelist, TTL & circuit breaker checks
    R->>M: POST /rest/ip/firewall/address-list (timeout=24:00:00)
    M-->>R: 201 Created
    R->>Q: Record immutable audit_logs entry
```

Mandatory safety guardrails:
- Permanent whitelist protecting loopback, RFC1918 private networks and custom management CIDRs.
- Mandatory expiration TTL on every MikroTik `address-list` entry.
- Rolling hourly circuit breaker preventing mass-blocking during noisy rule failures.
- Configurable response mode (`notify_only`, `approval` or `auto`) and `dry_run = true` by default.

### BP-07: SLA & Escalation Matrix

| Severity | Acknowledge SLA | Containment SLA | Escalation Path |
| :--- | :-: | :-: | :--- |
| **Critical** | 15 minutes | 1 hour | L2 Engineer & Incident Commander (plus DPO if personal data involved) |
| **High** | 30 minutes | 4 hours | L2 Engineer |
| **Medium** | 4 hours | 24 hours | L1 Analyst, then L2 if recurring |
| **Low** | 24 hours | 72 hours | L1 Analyst |

The live daemon periodically checks `overdue_cases()` and flags unacknowledged SLA breaches.

### BP-08: Reporting & Regulatory Compliance (UU PDP)
- Executive KPI summaries are available on-demand via `pantau report` and `GET /api/v1/report/summary`.
- Cases include a `pdp_required` flag to assist Data Protection Officers in tracking the 3 x 24 hour breach notification window under Indonesia's Personal Data Protection Law (UU PDP No. 27/2022).

### BP-09: Rule Tuning & False Positive Management
YAML rules can be tested offline against anonymized historical logs using `pantau replay <logfile> --no-notify` before deploying changes to production.

### BP-10: Evidence Retention & Integrity Verification
Raw log archives are verified at any time using `pantau verify-archive`, which recomputes every SHA-256 link from the genesis hash to detect tampering, deletion or insertion.

### BP-11: SIEM Health Monitoring
Pantau exposes `/health` for container probes and `/metrics` in Prometheus text exposition format (`pantau_events_total`, `pantau_alerts_total`, `pantau_cases_open`, `pantau_cases_sla_overdue`, `pantau_actions_pending`, `pantau_blocks_executed_total` and `pantau_rules_loaded`).
