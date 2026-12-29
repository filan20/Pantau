mod config;

use std::collections::HashSet;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use chrono::{Duration as ChronoDuration, FixedOffset, Utc};
use clap::{Parser, Subcommand};
use config::Config;
use pantau_alert::Notifier;
use pantau_api::{ApiState, PipelineMetrics};
use pantau_core::{Alert, RawLog, Severity, SourceType};
use pantau_detect::{Engine, load_rules_dir};
use pantau_enrich::Enricher;
use pantau_respond::{BlockOutcome, Responder, ResponseMode};
use pantau_store::{CreateAction, CreateCase, EventQuery, HashChainArchive, Store};
use tokio::sync::mpsc;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "pantau",
    version,
    about = "Lightweight single-binary Mini SIEM written in Rust"
)]
struct Cli {
    /// Path to pantau.toml configuration file.
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,

    /// Override SQLite database path.
    #[arg(long, global = true)]
    db: Option<PathBuf>,

    /// Override rules directory path.
    #[arg(long, global = true)]
    rules: Option<PathBuf>,

    /// Override asset inventory YAML path.
    #[arg(long, global = true)]
    assets: Option<PathBuf>,

    /// Override threat intelligence IP/CIDR list path.
    #[arg(long, global = true)]
    threat_intel: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Start syslog collectors, REST API, SOC dashboard and real-time detection pipeline.
    Run,
    /// Replay a log file through parser, enrichment, storage, detection and response queuing.
    Replay {
        /// Path to a raw log file (one event per line).
        file: PathBuf,
        /// Do not send external notifications during replay.
        #[arg(long)]
        no_notify: bool,
    },
    /// Search stored normalized events.
    Search {
        #[arg(long)]
        source: Option<String>,
        #[arg(long)]
        category: Option<String>,
        #[arg(long)]
        src_ip: Option<String>,
        #[arg(long)]
        contains: Option<String>,
        #[arg(short, long, default_value_t = 30)]
        limit: i64,
    },
    /// List triggered security alerts.
    Alerts {
        #[arg(long)]
        severity: Option<Severity>,
        #[arg(short, long, default_value_t = 30)]
        limit: i64,
    },
    /// List incident cases and SLA deadlines.
    Cases {
        #[arg(long)]
        status: Option<String>,
        #[arg(short, long, default_value_t = 30)]
        limit: i64,
    },
    /// List queued and executed active response actions.
    Actions {
        #[arg(long)]
        status: Option<String>,
        #[arg(short, long, default_value_t = 30)]
        limit: i64,
    },
    /// Approve and execute a pending active response action.
    Approve {
        id: i64,
        #[arg(long, default_value = "cli-operator")]
        actor: String,
    },
    /// Reject a pending active response action.
    Reject {
        id: i64,
        #[arg(long, default_value = "cli-operator")]
        actor: String,
        #[arg(long, default_value = "rejected via CLI")]
        reason: String,
    },
    /// Unblock (rollback) an executed IP block action on MikroTik.
    Unblock {
        id: i64,
        #[arg(long, default_value = "cli-operator")]
        actor: String,
        #[arg(long, default_value = "unblocked via CLI")]
        reason: String,
    },
    /// Show recent audit log entries.
    Audit {
        #[arg(short, long, default_value_t = 30)]
        limit: i64,
    },
    /// Print executive security summary report.
    Report,
    /// Validate and display loaded YAML detection rules.
    Rules,
    /// Verify integrity of the SHA-256 hash-chain raw log archive.
    VerifyArchive {
        /// Path to the JSONL archive file (defaults to configured storage.archive_path).
        path: Option<PathBuf>,
    },
    /// Benchmark parser, enrichment and detection throughput (optionally with SQLite + archive).
    Bench {
        /// Total number of mixed log events to process.
        #[arg(short, long, default_value_t = 50_000)]
        events: usize,
        /// Include batched SQLite storage and buffered SHA-256 hash-chain archive I/O.
        #[arg(long)]
        with_storage: bool,
    },
    /// Show event and alert counts in storage.
    Stats,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    let mut cfg = Config::load(cli.config.as_deref())?;
    if let Some(db) = cli.db {
        cfg.storage.sqlite_path = db;
    }
    if let Some(rules) = cli.rules {
        cfg.rules_dir = rules;
    }
    if let Some(assets) = cli.assets {
        cfg.enrichment.assets_path = Some(assets);
    }
    if let Some(threat_intel) = cli.threat_intel {
        cfg.enrichment.threat_intel_path = Some(threat_intel);
    }

    match cli.command {
        Command::Run => cmd_run(cfg).await,
        Command::Replay { file, no_notify } => cmd_replay(cfg, file, no_notify).await,
        Command::Search {
            source,
            category,
            src_ip,
            contains,
            limit,
        } => {
            let store = Store::open(&cfg.storage.sqlite_path).await?;
            let events = store
                .search_events(&EventQuery {
                    source_type: source,
                    category,
                    src_ip,
                    contains,
                    limit,
                })
                .await?;
            if events.is_empty() {
                println!("No matching events found.");
                return Ok(());
            }
            for ev in events {
                println!(
                    "#{} | {} | {:<8} | {:<14} | {:<7} | src={} | user={} | {}",
                    ev.id,
                    ev.timestamp,
                    ev.source_type,
                    ev.category,
                    ev.outcome,
                    ev.src_ip.as_deref().unwrap_or("-"),
                    ev.user_name.as_deref().unwrap_or("-"),
                    ev.message
                );
            }
            Ok(())
        }
        Command::Alerts { severity, limit } => {
            let store = Store::open(&cfg.storage.sqlite_path).await?;
            let alerts = store.list_alerts(severity, limit).await?;
            if alerts.is_empty() {
                println!("No alerts found.");
                return Ok(());
            }
            for al in alerts {
                println!(
                    "#{} | {} | [{:<8}|risk={:>3}] {} ({}) | mitre={} | {} | count={}",
                    al.id,
                    al.created_at,
                    al.severity.to_uppercase(),
                    al.risk_score,
                    al.rule_id,
                    al.rule_name,
                    al.mitre,
                    al.group_key,
                    al.event_count
                );
            }
            Ok(())
        }
        Command::Cases { status, limit } => {
            let store = Store::open(&cfg.storage.sqlite_path).await?;
            let cases = store.list_cases(status.as_deref(), limit).await?;
            if cases.is_empty() {
                println!("No cases found.");
                return Ok(());
            }
            for c in cases {
                println!(
                    "#{} | [{:<8}] {:<14} | ack_due={} | {}",
                    c.id,
                    c.severity.to_uppercase(),
                    c.status,
                    c.sla_ack_due,
                    c.title
                );
            }
            Ok(())
        }
        Command::Actions { status, limit } => {
            let store = Store::open(&cfg.storage.sqlite_path).await?;
            let actions = store.list_actions(status.as_deref(), limit).await?;
            if actions.is_empty() {
                println!("No response actions found.");
                return Ok(());
            }
            for a in actions {
                println!(
                    "#{} | {:<20} | ip={:<15} | device={} | ttl={}s | {}",
                    a.id, a.status, a.target_ip, a.target_device, a.ttl_secs, a.reason
                );
            }
            Ok(())
        }
        Command::Approve { id, actor } => {
            let store = Store::open(&cfg.storage.sqlite_path).await?;
            let responder = Responder::new(cfg.responder_config())?;
            let Some(action) = store.get_action(id).await? else {
                anyhow::bail!("action #{id} not found");
            };
            if action.status != "pending_approval" {
                anyhow::bail!("action #{id} is already `{}`", action.status);
            }
            let ip: IpAddr = action.target_ip.parse()?;
            let recent_blocks = store
                .recent_executed_blocks_count(Utc::now() - ChronoDuration::hours(1))
                .await
                .unwrap_or(0);
            let comment = format!("pantau action#{id} approved by {actor}");
            let (new_status, detail) = match responder
                .block_ip_with_recent_count(
                    ip,
                    action.ttl_secs.max(60) as u64,
                    &comment,
                    recent_blocks,
                )
                .await
            {
                Ok(BlockOutcome::Executed { detail, .. }) => ("executed", detail),
                Ok(BlockOutcome::BlockedByGuardrail { reason }) => ("blocked_by_guardrail", reason),
                Err(err) => ("failed", err.to_string()),
            };
            store
                .update_action_status(id, new_status, &detail, &actor)
                .await?;
            println!("Action #{id} -> {new_status}: {detail}");
            Ok(())
        }
        Command::Reject { id, actor, reason } => {
            let store = Store::open(&cfg.storage.sqlite_path).await?;
            let Some(action) = store.get_action(id).await? else {
                anyhow::bail!("action #{id} not found");
            };
            if action.status != "pending_approval" {
                anyhow::bail!("action #{id} is already `{}`", action.status);
            }
            store
                .update_action_status(id, "rejected", &reason, &actor)
                .await?;
            println!("Action #{id} -> rejected by {actor}: {reason}");
            Ok(())
        }
        Command::Unblock { id, actor, reason } => {
            let store = Store::open(&cfg.storage.sqlite_path).await?;
            let responder = Responder::new(cfg.responder_config())?;
            let Some(action) = store.get_action(id).await? else {
                anyhow::bail!("action #{id} not found");
            };
            if action.status != "executed" {
                anyhow::bail!(
                    "only executed actions can be unblocked (action #{id} is `{}`)",
                    action.status
                );
            }
            let ip: IpAddr = action.target_ip.parse()?;
            let (new_status, detail) = match responder.unblock_ip(ip, &reason).await {
                Ok(BlockOutcome::Executed { detail, .. }) => ("unblocked", detail),
                Ok(BlockOutcome::BlockedByGuardrail { reason }) => ("blocked_by_guardrail", reason),
                Err(err) => ("failed", err.to_string()),
            };
            store
                .update_action_status(id, new_status, &detail, &actor)
                .await?;
            println!("Action #{id} -> {new_status}: {detail}");
            Ok(())
        }
        Command::Audit { limit } => {
            let store = Store::open(&cfg.storage.sqlite_path).await?;
            let entries = store.list_audit(limit).await?;
            if entries.is_empty() {
                println!("No audit entries found.");
                return Ok(());
            }
            for e in entries {
                println!(
                    "#{} | {} | {:<14} | {:<18} | {} | {}",
                    e.id, e.created_at, e.actor, e.action, e.target, e.details
                );
            }
            Ok(())
        }
        Command::Report => {
            let store = Store::open(&cfg.storage.sqlite_path).await?;
            let rep = store.executive_report().await?;
            println!("Pantau Executive Report ({})", rep.generated_at);
            println!("------------------------------------------------");
            println!("Total Events       : {}", rep.total_events);
            println!("Total Alerts       : {}", rep.total_alerts);
            for (sev, cnt) in &rep.alerts_by_severity {
                println!("  - {:<14} : {}", sev, cnt);
            }
            println!("Open Cases         : {}", rep.open_cases);
            println!("SLA Overdue Cases  : {}", rep.overdue_sla_cases);
            println!("Pending Approvals  : {}", rep.pending_actions);
            println!("Executed Blocks    : {}", rep.executed_blocks);
            Ok(())
        }
        Command::Rules => {
            let specs = load_rules_dir(&cfg.rules_dir)?;
            let engine = Engine::new(specs)?;
            let summaries = engine.rule_summaries();
            println!(
                "Loaded and validated {} rules from {}:\n",
                summaries.len(),
                cfg.rules_dir.display()
            );
            for rule in summaries {
                println!(
                    "  {:<6} | {:<8} | {:<9} | {:<15} | {}",
                    rule.id,
                    rule.severity.as_str().to_uppercase(),
                    format!("{:?}", rule.rule_type).to_lowercase(),
                    rule.mitre.join(","),
                    rule.name
                );
            }
            Ok(())
        }
        Command::VerifyArchive { path } => {
            let target = path
                .or(cfg.storage.archive_path)
                .unwrap_or_else(|| PathBuf::from("data/archive.jsonl"));
            let report = HashChainArchive::verify(&target)?;
            if report.valid {
                println!(
                    "Archive VALID: {} records verified | head={} | file={}",
                    report.records_checked,
                    report.head_hash,
                    target.display()
                );
                Ok(())
            } else {
                anyhow::bail!(
                    "Archive TAMPERED ({}): {}",
                    target.display(),
                    report.error.unwrap_or_else(|| "unknown error".to_string())
                );
            }
        }
        Command::Bench {
            events,
            with_storage,
        } => cmd_bench(cfg, events, with_storage).await,
        Command::Stats => {
            let store = Store::open(&cfg.storage.sqlite_path).await?;
            let stats = store.stats().await?;
            println!("Database : {}", cfg.storage.sqlite_path.display());
            println!("Events   : {}", stats.total_events);
            println!("Alerts   : {}", stats.total_alerts);
            Ok(())
        }
    }
}

async fn cmd_run(cfg: Config) -> Result<()> {
    let default_offset = pantau_parser::parse_utc_offset(&cfg.collector.default_timezone)
        .map_err(|err| anyhow::anyhow!(err))?;
    let specs = load_rules_dir(&cfg.rules_dir)?;
    let mut engine = Engine::with_max_buckets(specs, cfg.max_buckets)?;
    let enricher = Enricher::load(
        cfg.enrichment.assets_path.as_deref(),
        cfg.enrichment.threat_intel_path.as_deref(),
    )?;
    let store = Store::open(&cfg.storage.sqlite_path).await?;
    let archive_max_bytes = (cfg.storage.archive_max_mb > 0)
        .then(|| cfg.storage.archive_max_mb.saturating_mul(1024 * 1024));
    let mut archive = cfg
        .storage
        .archive_path
        .as_deref()
        .map(|p| HashChainArchive::open_with_rotation(p, archive_max_bytes))
        .transpose()?;
    let notifier = Notifier::new(cfg.telegram_config());
    let responder = Arc::new(Responder::new(cfg.responder_config())?);
    let batch_size = cfg.storage.batch_size.clamp(1, 2_048);
    let metrics = PipelineMetrics::default();

    let asset_hosts = enricher.asset_hostnames();
    let seeded_hb = engine.seed_heartbeats(&asset_hosts, Utc::now());

    if cfg.storage.retention_days > 0 {
        match store.prune_old_events(cfg.storage.retention_days).await {
            Ok(pruned) if pruned > 0 => {
                info!(pruned, retention_days = cfg.storage.retention_days, "pruned expired events");
            }
            Ok(_) => {}
            Err(err) => warn!(%err, "failed to prune expired events on startup"),
        }
    }

    info!(
        rules = engine.rule_count(),
        assets = enricher.asset_count(),
        seeded_heartbeats = seeded_hb,
        threats = enricher.threat_count(),
        response_mode = ?responder.mode(),
        default_timezone = %cfg.collector.default_timezone,
        batch_size,
        max_buckets = cfg.max_buckets,
        retention_days = cfg.storage.retention_days,
        db = %cfg.storage.sqlite_path.display(),
        telegram = cfg.telegram_config().is_some(),
        "pantau starting"
    );

    let (tx, mut rx) = mpsc::channel::<RawLog>(cfg.collector.queue_capacity);

    if let Some(udp_addr) = cfg.collector.udp_bind {
        let tx_udp = tx.clone();
        let dropped = metrics.ingest_dropped.clone();
        tokio::spawn(async move {
            if let Err(err) =
                pantau_collector::run_udp_with_metrics(udp_addr, tx_udp, Some(dropped)).await
            {
                error!(%err, "UDP collector stopped");
            }
        });
    }

    if let Some(tcp_addr) = cfg.collector.tcp_bind {
        let tx_tcp = tx.clone();
        let tcp_limits = cfg.tcp_limits();
        let dropped = metrics.ingest_dropped.clone();
        tokio::spawn(async move {
            if let Err(err) = pantau_collector::run_tcp_with_limits_and_metrics(
                tcp_addr,
                tx_tcp,
                tcp_limits,
                Some(dropped),
            )
            .await
            {
                error!(%err, "TCP collector stopped");
            }
        });
    }

    if let Some(api_addr) = cfg.api.bind {
        let auth = cfg.api_auth();
        if !api_addr.ip().is_loopback() && !auth.is_enabled() {
            warn!(
                %api_addr,
                "REST API & SOC dashboard bound to non-loopback address without authentication! Set basic_user/basic_pass (or PANTAU_API_USER/PANTAU_API_PASS) or bearer_token (PANTAU_API_TOKEN) before exposing on a LAN."
            );
        }
        info!(auth_enabled = auth.is_enabled(), "configuring REST API");
        let api_state = ApiState {
            store: store.clone(),
            rules: Arc::new(engine.rule_summaries()),
            responder: responder.clone(),
            ingest_tx: tx.clone(),
            auth,
            metrics: metrics.clone(),
        };
        tokio::spawn(async move {
            if let Err(err) = pantau_api::serve(api_addr, api_state).await {
                error!(%err, "REST API stopped");
            }
        });
    }

    drop(tx);

    let mut heartbeat_tick = tokio::time::interval(Duration::from_secs(30));
    let mut sla_tick = tokio::time::interval(Duration::from_secs(60));
    let mut prune_tick = tokio::time::interval(Duration::from_secs(300));
    let mut retention_tick = tokio::time::interval(Duration::from_secs(6 * 3600));
    let mut raw_batch: Vec<RawLog> = Vec::with_capacity(batch_size);
    let mut escalated_sla: HashSet<(i64, &'static str)> = HashSet::new();

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("shutdown signal received");
                break;
            }
            _ = heartbeat_tick.tick() => {
                let alerts = engine.check_heartbeats(Utc::now());
                dispatch_alerts(&alerts, &store, &notifier, &responder, true).await;
            }
            _ = sla_tick.tick() => {
                if let Ok(breaches) = store.overdue_sla_cases(Utc::now()).await {
                    for breach in breaches {
                        let c = &breach.case;
                        let due = if breach.breach_type == "acknowledge" {
                            &c.sla_ack_due
                        } else {
                            &c.sla_contain_due
                        };
                        warn!(
                            case_id = c.id,
                            breach = breach.breach_type,
                            severity = %c.severity,
                            due = %due,
                            "SLA deadline breached"
                        );
                        if escalated_sla.insert((c.id, breach.breach_type)) {
                            let sev = c.severity.parse::<Severity>().unwrap_or(Severity::High);
                            let msg = format!(
                                "⏰ <b>SLA {} BREACHED — Case #{} [{}]</b>\n<b>Title:</b> {}\n<b>Status:</b> {} | <b>Due:</b> {}",
                                breach.breach_type.to_uppercase(),
                                c.id,
                                c.severity.to_uppercase(),
                                c.title.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;"),
                                c.status,
                                due
                            );
                            notifier.notify_text(sev, &msg).await;
                        }
                    }
                }
            }
            _ = prune_tick.tick() => {
                let evicted = engine.prune_expired(Utc::now());
                if evicted > 0 {
                    info!(evicted, active_buckets = engine.bucket_count(), "evicted expired correlation buckets");
                }
            }
            _ = retention_tick.tick() => {
                if cfg.storage.retention_days > 0 {
                    match store.prune_old_events(cfg.storage.retention_days).await {
                        Ok(pruned) if pruned > 0 => {
                            info!(pruned, retention_days = cfg.storage.retention_days, "pruned expired events");
                        }
                        Ok(_) => {}
                        Err(err) => warn!(%err, "scheduled event retention prune failed"),
                    }
                }
            }
            maybe_raw = rx.recv() => {
                let Some(first) = maybe_raw else {
                    break;
                };
                raw_batch.clear();
                raw_batch.push(first);
                while raw_batch.len() < batch_size {
                    match rx.try_recv() {
                        Ok(next) => raw_batch.push(next),
                        Err(_) => break,
                    }
                }
                process_batch(
                    &raw_batch,
                    default_offset,
                    &enricher,
                    &store,
                    archive.as_mut(),
                    &mut engine,
                    &notifier,
                    &responder,
                    Some(&metrics),
                    true,
                )
                .await;
            }
        }
    }

    if let Some(arch) = archive.as_mut()
        && let Err(err) = arch.flush()
    {
        warn!(%err, "failed to flush hash-chain archive on shutdown");
    }

    Ok(())
}

async fn cmd_replay(cfg: Config, file: PathBuf, no_notify: bool) -> Result<()> {
    let default_offset = pantau_parser::parse_utc_offset(&cfg.collector.default_timezone)
        .map_err(|err| anyhow::anyhow!(err))?;
    let specs = load_rules_dir(&cfg.rules_dir)?;
    let mut engine = Engine::with_max_buckets(specs, cfg.max_buckets)?;
    let enricher = Enricher::load(
        cfg.enrichment.assets_path.as_deref(),
        cfg.enrichment.threat_intel_path.as_deref(),
    )?;
    let store = Store::open(&cfg.storage.sqlite_path).await?;
    let archive_max_bytes = (cfg.storage.archive_max_mb > 0)
        .then(|| cfg.storage.archive_max_mb.saturating_mul(1024 * 1024));
    let mut archive = cfg
        .storage
        .archive_path
        .as_deref()
        .map(|p| HashChainArchive::open_with_rotation(p, archive_max_bytes))
        .transpose()?;
    let notifier = if no_notify {
        Notifier::new(None)
    } else {
        Notifier::new(cfg.telegram_config())
    };
    let responder = Arc::new(Responder::new(cfg.responder_config())?);
    let batch_size = cfg.storage.batch_size.clamp(1, 2_048);

    let f = File::open(&file).with_context(|| format!("failed to open {}", file.display()))?;
    let reader = BufReader::new(f);

    let mut total_lines = 0usize;
    let mut total_alerts = 0usize;
    let mut batch: Vec<RawLog> = Vec::with_capacity(batch_size);

    for line in reader.lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        total_lines += 1;
        batch.push(RawLog::new(None, trimmed));
        if batch.len() >= batch_size {
            total_alerts += process_batch(
                &batch,
                default_offset,
                &enricher,
                &store,
                archive.as_mut(),
                &mut engine,
                &notifier,
                &responder,
                None,
                !no_notify,
            )
            .await;
            batch.clear();
        }
    }

    if !batch.is_empty() {
        total_alerts += process_batch(
            &batch,
            default_offset,
            &enricher,
            &store,
            archive.as_mut(),
            &mut engine,
            &notifier,
            &responder,
            None,
            !no_notify,
        )
        .await;
    }

    println!(
        "\nReplay complete: processed {} log lines, triggered {} alerts (db: {}).",
        total_lines,
        total_alerts,
        cfg.storage.sqlite_path.display()
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn process_batch(
    raws: &[RawLog],
    default_offset: FixedOffset,
    enricher: &Enricher,
    store: &Store,
    mut archive: Option<&mut HashChainArchive>,
    engine: &mut Engine,
    notifier: &Notifier,
    responder: &Responder,
    metrics: Option<&PipelineMetrics>,
    send_external: bool,
) -> usize {
    let mut events = Vec::with_capacity(raws.len());
    for raw in raws {
        if let Some(arch) = archive.as_deref_mut()
            && let Err(err) = arch.append(raw.received, &raw.data)
        {
            warn!(%err, "failed to append raw log to hash-chain archive");
        }
        let mut event = pantau_parser::parse_with_offset(raw, default_offset);
        if event.source_type == SourceType::Unknown
            && let Some(m) = metrics
        {
            m.parse_unknown.fetch_add(1, Ordering::Relaxed);
        }
        enricher.enrich(&mut event);
        events.push(event);
    }

    if let Some(arch) = archive
        && let Err(err) = arch.flush()
    {
        warn!(%err, "failed to flush hash-chain archive batch");
    }

    if let Err(err) = store.insert_events_batch(&events).await {
        warn!(%err, count = events.len(), "failed to store event batch");
    }

    let mut total_alerts = 0usize;
    for event in &events {
        let alerts = engine.evaluate(event);
        total_alerts += alerts.len();
        dispatch_alerts(&alerts, store, notifier, responder, send_external).await;
    }
    total_alerts
}

async fn dispatch_alerts(
    alerts: &[Alert],
    store: &Store,
    notifier: &Notifier,
    responder: &Responder,
    send_external: bool,
) {
    for alert in alerts {
        println!("{}", Notifier::format_console(alert));
        let alert_id = match store.insert_alert(alert).await {
            Ok(id) => Some(id),
            Err(err) => {
                warn!(rule_id = %alert.rule_id, %err, "failed to store alert");
                None
            }
        };

        // Automatically open a tracked incident case for Critical alerts.
        let mut case_id = None;
        if alert.severity == Severity::Critical {
            let req = CreateCase {
                title: format!("{}: {} ({})", alert.rule_id, alert.rule_name, alert.group_key()),
                severity: alert.severity,
                alert_id,
                src_ip: alert.group.get("src.ip").cloned(),
                host_name: alert.group.get("host.name").cloned(),
                assignee: None,
                notes: Some(alert.summary.clone()),
                pdp_required: false,
            };
            if let Ok(created) = store.create_case(&req, "pantau-auto").await {
                case_id = Some(created.id);
            }
        }

        // Queue or execute active IP block for High/Critical alerts with a non-whitelisted src.ip,
        // skipping duplicates when an active pending/executed block already exists for that IP.
        if alert.severity >= Severity::High
            && responder.mode() != ResponseMode::NotifyOnly
            && let Some(raw_ip) = alert.group.get("src.ip")
            && let Ok(ip) = raw_ip.parse::<IpAddr>()
            && !responder.is_whitelisted(ip)
        {
            let ip_str = ip.to_string();
            let already_active = store
                .has_active_block_action(&ip_str, Utc::now())
                .await
                .unwrap_or(false);
            if already_active {
                info!(target_ip = %ip_str, rule_id = %alert.rule_id, "skipping duplicate active block action");
            } else {
                let ttl = responder.default_ttl_secs();
                let device = responder.target_label();
                match responder.mode() {
                    ResponseMode::Approval => {
                        let _ = store
                            .create_action(&CreateAction {
                                alert_id,
                                case_id,
                                target_ip: ip_str,
                                action: "block_ip".to_string(),
                                target_device: device,
                                ttl_secs: ttl as i64,
                                status: "pending_approval".to_string(),
                                reason: format!(
                                    "triggered by {} (risk={})",
                                    alert.rule_id, alert.risk_score
                                ),
                            })
                            .await;
                    }
                    ResponseMode::Auto => {
                        let recent_blocks = store
                            .recent_executed_blocks_count(Utc::now() - ChronoDuration::hours(1))
                            .await
                            .unwrap_or(0);
                        let comment =
                            format!("pantau auto {} risk={}", alert.rule_id, alert.risk_score);
                        let (status, detail) = match responder
                            .block_ip_with_recent_count(ip, ttl, &comment, recent_blocks)
                            .await
                        {
                            Ok(BlockOutcome::Executed { detail, .. }) => ("executed", detail),
                            Ok(BlockOutcome::BlockedByGuardrail { reason }) => {
                                ("blocked_by_guardrail", reason)
                            }
                            Err(err) => ("failed", err.to_string()),
                        };
                        if let Ok(action_id) = store
                            .create_action(&CreateAction {
                                alert_id,
                                case_id,
                                target_ip: ip_str,
                                action: "block_ip".to_string(),
                                target_device: device,
                                ttl_secs: ttl as i64,
                                status: status.to_string(),
                                reason: detail.clone(),
                            })
                            .await
                        {
                            let _ = store
                                .log_audit(
                                    "pantau-auto",
                                    &format!("action.{status}"),
                                    &format!("action#{action_id}"),
                                    &detail,
                                )
                                .await;
                        }
                    }
                    ResponseMode::NotifyOnly => {}
                }
            }
        }

        if send_external {
            notifier.notify(alert).await;
        }
    }
}

async fn cmd_bench(cfg: Config, total_events: usize, with_storage: bool) -> Result<()> {
    let default_offset = pantau_parser::parse_utc_offset(&cfg.collector.default_timezone)
        .map_err(|err| anyhow::anyhow!(err))?;
    let specs = load_rules_dir(&cfg.rules_dir)?;
    let mut engine = Engine::with_max_buckets(specs, cfg.max_buckets)?;
    let enricher = Enricher::load(
        cfg.enrichment.assets_path.as_deref(),
        cfg.enrichment.threat_intel_path.as_deref(),
    )?;

    let templates = [
        "<38>Dec 22 09:01:01 app-srv-01 sshd[4201]: Failed password for root from 203.0.113.45 port 51201 ssh2",
        "<134>Dec 22 09:02:01 core-rtr system,error,critical: login failure for user admin from 198.51.100.88 via winbox",
        "<134>Dec 22 09:05:10 core-rtr firewall,info: forward: in:bridge-lan out:vlan-srv, proto TCP (SYN), 10.10.2.99:50001->10.0.1.10:443, len 60",
        "<189>Dec 22 09:05:00 dist-sw-01 %SYS-5-CONFIG_I: Configured from console by netadmin on vty0 (10.10.50.12)",
        r#"10.10.20.15 - - [22/Dec/2026:08:56:10 +0700] "GET /portal/dashboard HTTP/1.1" 200 1842 "-" "Mozilla/5.0""#,
        r#"198.51.100.77 - - [22/Dec/2026:09:06:22 +0700] "GET /academic/student.php?id=1%27%20UNION%20SELECT%201,2,3-- HTTP/1.1" 200 4512 "-" "sqlmap/1.8""#,
    ];

    let raws: Vec<RawLog> = templates.iter().map(|l| RawLog::new(None, *l)).collect();
    let batch_size = cfg.storage.batch_size.clamp(1, 2_048);

    let (temp_dir, store, mut archive) = if with_storage {
        let dir = std::env::temp_dir().join(format!(
            "pantau-bench-{}",
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir)?;
        let st = Store::open(&dir.join("bench.db")).await?;
        let ar = HashChainArchive::open(&dir.join("archive.jsonl"))?;
        (Some(dir), Some(st), Some(ar))
    } else {
        (None, None, None)
    };

    let start = Instant::now();
    let mut total_alerts = 0usize;
    let mut pending_events = Vec::with_capacity(batch_size);

    for i in 0..total_events {
        let raw = &raws[i % raws.len()];
        if let Some(arch) = archive.as_mut() {
            arch.append(raw.received, &raw.data)?;
        }
        let mut ev = pantau_parser::parse_with_offset(raw, default_offset);
        enricher.enrich(&mut ev);
        total_alerts += engine.evaluate(&ev).len();
        if store.is_some() {
            pending_events.push(ev);
            if pending_events.len() >= batch_size {
                if let Some(arch) = archive.as_mut() {
                    arch.flush()?;
                }
                if let Some(st) = store.as_ref() {
                    st.insert_events_batch(&pending_events).await?;
                }
                pending_events.clear();
            }
        }
    }

    if !pending_events.is_empty() {
        if let Some(arch) = archive.as_mut() {
            arch.flush()?;
        }
        if let Some(st) = store.as_ref() {
            st.insert_events_batch(&pending_events).await?;
        }
    }

    let elapsed = start.elapsed();
    drop(archive);
    drop(store);
    if let Some(dir) = temp_dir {
        let _ = std::fs::remove_dir_all(dir);
    }

    let secs = elapsed.as_secs_f64().max(1e-9);
    let eps = total_events as f64 / secs;
    let us_per_event = (secs * 1_000_000.0) / total_events as f64;

    if with_storage {
        println!(
            "Pantau End-to-End Benchmark (parse + enrich + 12 YAML rules + SQLite batch={} + SHA-256 archive)",
            batch_size
        );
    } else {
        println!("Pantau Pipeline Benchmark (parse + enrich + 12 YAML rules)");
    }
    println!("----------------------------------------------------------");
    println!("Events processed : {}", total_events);
    println!("Alerts triggered : {}", total_alerts);
    println!("Elapsed          : {:.3} s", secs);
    println!("Throughput       : {:.0} events/sec (single-threaded)", eps);
    println!("Avg latency      : {:.2} us/event", us_per_event);
    Ok(())
}
