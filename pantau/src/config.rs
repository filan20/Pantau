use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use pantau_alert::TelegramConfig;
use pantau_core::Severity;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    pub storage: StorageConfig,
    pub collector: CollectorConfig,
    pub api: ApiConfig,
    pub enrichment: EnrichmentConfig,
    pub rules_dir: PathBuf,
    pub telegram: TelegramSection,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct StorageConfig {
    pub sqlite_path: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct CollectorConfig {
    pub udp_bind: Option<SocketAddr>,
    pub tcp_bind: Option<SocketAddr>,
    pub queue_capacity: usize,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ApiConfig {
    pub bind: Option<SocketAddr>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct EnrichmentConfig {
    pub assets_path: Option<PathBuf>,
    pub threat_intel_path: Option<PathBuf>,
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
            rules_dir: PathBuf::from("rules"),
            telegram: TelegramSection::default(),
        }
    }
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            sqlite_path: PathBuf::from("data/pantau.db"),
        }
    }
}

impl Default for CollectorConfig {
    fn default() -> Self {
        Self {
            udp_bind: Some("0.0.0.0:1514".parse().expect("valid default udp addr")),
            tcp_bind: Some("0.0.0.0:1514".parse().expect("valid default tcp addr")),
            queue_capacity: 10_000,
        }
    }
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            bind: Some("127.0.0.1:8080".parse().expect("valid default api addr")),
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

        Ok(cfg)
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
}
