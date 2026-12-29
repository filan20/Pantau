use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};
use pantau_alert::TelegramConfig;
use pantau_api::ApiAuth;
use pantau_collector::TcpLimits;
use pantau_core::Severity;
use pantau_detect::DEFAULT_MAX_BUCKETS;
use pantau_respond::{ResponderConfig, ResponseMode};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    pub storage: StorageConfig,
    pub collector: CollectorConfig,
    pub api: ApiConfig,
    pub enrichment: EnrichmentConfig,
    pub responder: ResponderSection,
    pub rules_dir: PathBuf,
    /// Maximum in-memory correlation buckets retained across all rules.
    pub max_buckets: usize,
    pub telegram: TelegramSection,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct StorageConfig {
    pub sqlite_path: PathBuf,
    pub archive_path: Option<PathBuf>,
    /// Rotate archive.jsonl once it reaches this size in MiB (0 disables rotation).
    pub archive_max_mb: u64,
    /// Automatically prune SQLite events older than this many days (0 disables pruning).
    pub retention_days: u64,
    /// Maximum number of events committed in a single SQLite micro-batch transaction.
    pub batch_size: usize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct CollectorConfig {
    pub udp_bind: Option<SocketAddr>,
    pub tcp_bind: Option<SocketAddr>,
    pub queue_capacity: usize,
    /// UTC offset assumed for RFC 3164 syslog timestamps that omit a timezone (e.g. "+07:00", "UTC").
    pub default_timezone: String,
    /// Maximum byte length of a single TCP syslog line before it is discarded.
    pub tcp_max_line_bytes: usize,
    /// Maximum concurrent TCP syslog client connections.
    pub tcp_max_connections: usize,
    /// Idle timeout in seconds for inactive TCP syslog client connections.
    pub tcp_idle_timeout_secs: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ApiConfig {
    pub bind: Option<SocketAddr>,
    pub basic_user: Option<String>,
    pub basic_pass: Option<String>,
    pub bearer_token: Option<String>,
    pub analyst_user: Option<String>,
    pub analyst_pass: Option<String>,
    pub analyst_token: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct EnrichmentConfig {
    pub assets_path: Option<PathBuf>,
    pub threat_intel_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ResponderSection {
    pub mode: ResponseMode,
    pub dry_run: bool,
    pub mikrotik_url: Option<String>,
    pub mikrotik_user: Option<String>,
    pub mikrotik_pass: Option<String>,
    pub mikrotik_insecure_tls: bool,
    pub mikrotik_ca_cert: Option<PathBuf>,
    pub address_list: String,
    pub default_ttl_secs: u64,
    pub max_blocks_per_hour: usize,
    pub extra_whitelist: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct TelegramSection {
    pub enabled: bool,
    pub bot_token: Option<String>,
    pub chat_id: Option<String>,
    pub min_severity: Severity,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            storage: StorageConfig::default(),
            collector: CollectorConfig::default(),
            api: ApiConfig::default(),
            enrichment: EnrichmentConfig::default(),
            responder: ResponderSection::default(),
            rules_dir: PathBuf::from("rules"),
            max_buckets: DEFAULT_MAX_BUCKETS,
            telegram: TelegramSection::default(),
        }
    }
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            sqlite_path: PathBuf::from("data/pantau.db"),
            archive_path: Some(PathBuf::from("data/archive.jsonl")),
            archive_max_mb: 256,
            retention_days: 90,
            batch_size: 256,
        }
    }
}

impl Default for CollectorConfig {
    fn default() -> Self {
        let limits = TcpLimits::default();
        Self {
            udp_bind: Some("0.0.0.0:1514".parse().expect("valid default udp addr")),
            tcp_bind: Some("0.0.0.0:1514".parse().expect("valid default tcp addr")),
            queue_capacity: 10_000,
            default_timezone: "+00:00".to_string(),
            tcp_max_line_bytes: limits.max_line_bytes,
            tcp_max_connections: limits.max_connections,
            tcp_idle_timeout_secs: limits.idle_timeout.as_secs(),
        }
    }
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            bind: Some("127.0.0.1:8080".parse().expect("valid default api addr")),
            basic_user: None,
            basic_pass: None,
            bearer_token: None,
            analyst_user: None,
            analyst_pass: None,
            analyst_token: None,
        }
    }
}

impl Default for EnrichmentConfig {
    fn default() -> Self {
        Self {
            assets_path: Some(PathBuf::from("assets.yaml")),
            threat_intel_path: Some(PathBuf::from("threat_intel.txt")),
        }
    }
}

impl Default for ResponderSection {
    fn default() -> Self {
        let d = ResponderConfig::default();
        Self {
            mode: d.mode,
            dry_run: d.dry_run,
            mikrotik_url: d.mikrotik_url,
            mikrotik_user: d.mikrotik_user,
            mikrotik_pass: d.mikrotik_pass,
            mikrotik_insecure_tls: d.mikrotik_insecure_tls,
            mikrotik_ca_cert: d.mikrotik_ca_cert,
            address_list: d.address_list,
            default_ttl_secs: d.default_ttl_secs,
            max_blocks_per_hour: d.max_blocks_per_hour,
            extra_whitelist: d.extra_whitelist,
        }
    }
}

impl Default for TelegramSection {
    fn default() -> Self {
        Self {
            enabled: false,
            bot_token: None,
            chat_id: None,
            min_severity: Severity::Medium,
        }
    }
}

impl Config {
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let mut cfg = match path {
            Some(p) => {
                let raw = fs::read_to_string(p)
                    .with_context(|| format!("failed to read config {}", p.display()))?;
                toml::from_str(&raw)
                    .with_context(|| format!("failed to parse TOML config {}", p.display()))?
            }
            None => {
                let default_path = Path::new("pantau.toml");
                if default_path.exists() {
                    let raw = fs::read_to_string(default_path)?;
                    toml::from_str(&raw)?
                } else {
                    Config::default()
                }
            }
        };

        if let Ok(token) = std::env::var("PANTAU_TELEGRAM_TOKEN")
            && !token.is_empty()
        {
            cfg.telegram.bot_token = Some(token);
            cfg.telegram.enabled = true;
        }
        if let Ok(chat_id) = std::env::var("PANTAU_TELEGRAM_CHAT_ID")
            && !chat_id.is_empty()
        {
            cfg.telegram.chat_id = Some(chat_id);
        }
        if let Ok(user) = std::env::var("PANTAU_API_USER")
            && !user.is_empty()
        {
            cfg.api.basic_user = Some(user);
        }
        if let Ok(pass) = std::env::var("PANTAU_API_PASS")
            && !pass.is_empty()
        {
            cfg.api.basic_pass = Some(pass);
        }
        if let Ok(token) = std::env::var("PANTAU_API_TOKEN")
            && !token.is_empty()
        {
            cfg.api.bearer_token = Some(token);
        }
        if let Ok(user) = std::env::var("PANTAU_API_ANALYST_USER")
            && !user.is_empty()
        {
            cfg.api.analyst_user = Some(user);
        }
        if let Ok(pass) = std::env::var("PANTAU_API_ANALYST_PASS")
            && !pass.is_empty()
        {
            cfg.api.analyst_pass = Some(pass);
        }
        if let Ok(token) = std::env::var("PANTAU_API_ANALYST_TOKEN")
            && !token.is_empty()
        {
            cfg.api.analyst_token = Some(token);
        }
        if let Ok(tz) = std::env::var("PANTAU_DEFAULT_TIMEZONE")
            && !tz.is_empty()
        {
            cfg.collector.default_timezone = tz;
        }

        Ok(cfg)
    }

    pub fn tcp_limits(&self) -> TcpLimits {
        TcpLimits {
            max_line_bytes: self.collector.tcp_max_line_bytes,
            max_connections: self.collector.tcp_max_connections,
            idle_timeout: Duration::from_secs(self.collector.tcp_idle_timeout_secs),
        }
    }

    pub fn api_auth(&self) -> ApiAuth {
        ApiAuth {
            basic_user: self.api.basic_user.clone(),
            basic_pass: self.api.basic_pass.clone(),
            bearer_token: self.api.bearer_token.clone(),
            analyst_user: self.api.analyst_user.clone(),
            analyst_pass: self.api.analyst_pass.clone(),
            analyst_token: self.api.analyst_token.clone(),
        }
    }

    pub fn telegram_config(&self) -> Option<TelegramConfig> {
        if !self.telegram.enabled {
            return None;
        }
        let bot_token = self.telegram.bot_token.as_ref()?.trim();
        let chat_id = self.telegram.chat_id.as_ref()?.trim();
        if bot_token.is_empty() || chat_id.is_empty() {
            return None;
        }
        Some(TelegramConfig {
            bot_token: bot_token.to_string(),
            chat_id: chat_id.to_string(),
            min_severity: self.telegram.min_severity,
        })
    }

    pub fn responder_config(&self) -> ResponderConfig {
        ResponderConfig {
            mode: self.responder.mode,
            dry_run: self.responder.dry_run,
            mikrotik_url: self.responder.mikrotik_url.clone(),
            mikrotik_user: self.responder.mikrotik_user.clone(),
            mikrotik_pass: self.responder.mikrotik_pass.clone(),
            mikrotik_insecure_tls: self.responder.mikrotik_insecure_tls,
            mikrotik_ca_cert: self.responder.mikrotik_ca_cert.clone(),
            address_list: self.responder.address_list.clone(),
            default_ttl_secs: self.responder.default_ttl_secs,
            max_blocks_per_hour: self.responder.max_blocks_per_hour,
            extra_whitelist: self.responder.extra_whitelist.clone(),
        }
    }
}
