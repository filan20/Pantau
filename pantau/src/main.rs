mod config;

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use config::Config;
use pantau_alert::Notifier;
use pantau_core::{RawLog, Severity};
use pantau_detect::{Engine, load_rules_dir};
use pantau_store::{EventQuery, Store};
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

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Start syslog collectors and real-time detection pipeline.
    Run,
    /// Replay a log file through the parser, storage and detection engine.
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
    /// Validate and display loaded YAML detection rules.
    Rules,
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
                    "#{} | {} | [{:<8}] {} ({}) | mitre={} | {} | count={}",
                    al.id,
                    al.created_at,
                    al.severity.to_uppercase(),
                    al.rule_id,
                    al.rule_name,
                    al.mitre,
                    al.group_key,
                    al.event_count
                );
            }
            Ok(())
        }
        Command::Rules => {
            let specs = load_rules_dir(&cfg.rules_dir)?;
            let engine = Engine::new(specs.clone())?;
            println!(
                "Loaded and validated {} rules from {}:\n",
                engine.rule_count(),
                cfg.rules_dir.display()
            );
            for rule in specs {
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
    let specs = load_rules_dir(&cfg.rules_dir)?;
    let mut engine = Engine::new(specs)?;
    let store = Store::open(&cfg.storage.sqlite_path).await?;
    let notifier = Notifier::new(cfg.telegram_config());

    info!(
        rules = engine.rule_count(),
        db = %cfg.storage.sqlite_path.display(),
        telegram = cfg.telegram_config().is_some(),
        "pantau starting"
    );

    let (tx, mut rx) = mpsc::channel::<RawLog>(cfg.collector.queue_capacity);

    if let Some(udp_addr) = cfg.collector.udp_bind {
        let tx_udp = tx.clone();
        tokio::spawn(async move {
            if let Err(err) = pantau_collector::run_udp(udp_addr, tx_udp).await {
                error!(%err, "UDP collector stopped");
            }
        });
    }

    if let Some(tcp_addr) = cfg.collector.tcp_bind {
        let tx_tcp = tx.clone();
        tokio::spawn(async move {
            if let Err(err) = pantau_collector::run_tcp(tcp_addr, tx_tcp).await {
                error!(%err, "TCP collector stopped");
            }
        });
    }

    drop(tx);

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("shutdown signal received");
                break;
            }
            maybe_raw = rx.recv() => {
                let Some(raw) = maybe_raw else {
                    break;
                };
                process_log(&raw, &store, &mut engine, &notifier, true).await;
            }
        }
    }

    Ok(())
}

async fn cmd_replay(cfg: Config, file: PathBuf, no_notify: bool) -> Result<()> {
    let specs = load_rules_dir(&cfg.rules_dir)?;
    let mut engine = Engine::new(specs)?;
    let store = Store::open(&cfg.storage.sqlite_path).await?;
    let notifier = if no_notify {
        Notifier::new(None)
    } else {
        Notifier::new(cfg.telegram_config())
    };

    let f = File::open(&file).with_context(|| format!("failed to open {}", file.display()))?;
    let reader = BufReader::new(f);

    let mut total_lines = 0usize;
    let mut total_alerts = 0usize;

    for line in reader.lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        total_lines += 1;
        let raw = RawLog::new(None, trimmed);
        total_alerts += process_log(&raw, &store, &mut engine, &notifier, !no_notify).await;
    }

    println!(
        "\nReplay complete: processed {} log lines, triggered {} alerts (db: {}).",
        total_lines,
        total_alerts,
        cfg.storage.sqlite_path.display()
    );
    Ok(())
}

async fn process_log(
    raw: &RawLog,
    store: &Store,
    engine: &mut Engine,
    notifier: &Notifier,
    send_external: bool,
) -> usize {
    let event = pantau_parser::parse(raw);

    if let Err(err) = store.insert_event(&event).await {
        warn!(%err, "failed to store event");
    }

    let alerts = engine.evaluate(&event);
    for alert in &alerts {
        println!("{}", Notifier::format_console(alert));
        if let Err(err) = store.insert_alert(alert).await {
            warn!(rule_id = %alert.rule_id, %err, "failed to store alert");
        }
        if send_external {
            notifier.notify(alert).await;
        }
    }
    alerts.len()
}
