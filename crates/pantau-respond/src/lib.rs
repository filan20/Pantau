//! Guardrailed active response engine targeting MikroTik RouterOS v7 REST API.
//!
//! Safety guardrails enforced before any block is executed:
//! 1. Permanent whitelist: loopback, RFC1918 private subnets and custom management CIDRs
//!    are never blocked.
//! 2. Mandatory TTL: every address-list entry carries a timeout so mistakes auto-expire.
//! 3. Hourly circuit breaker: caps total blocks per rolling hour to stop mass-blocking.
//! 4. Dry-run mode: enabled by default so lab and portfolio demos never touch live routers
//!    unless explicitly configured.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::Mutex;

use chrono::{DateTime, Duration, Utc};
use ipnet::IpNet;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::info;

#[derive(Debug, Error)]
pub enum RespondError {
    #[error("invalid whitelist CIDR `{cidr}`: {source}")]
    InvalidCidr {
        cidr: String,
        #[source]
        source: ipnet::AddrParseError,
    },
    #[error("HTTP request to MikroTik failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("MikroTik API returned status {status}: {body}")]
    Api { status: u16, body: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseMode {
    NotifyOnly,
    Approval,
    Auto,
}

#[derive(Debug, Clone)]
pub struct ResponderConfig {
    pub mode: ResponseMode,
    pub dry_run: bool,
    pub mikrotik_url: Option<String>,
    pub mikrotik_user: Option<String>,
    pub mikrotik_pass: Option<String>,
    pub address_list: String,
    pub default_ttl_secs: u64,
    pub max_blocks_per_hour: usize,
    pub extra_whitelist: Vec<String>,
}

impl Default for ResponderConfig {
    fn default() -> Self {
        Self {
            mode: ResponseMode::Approval,
            dry_run: true,
            mikrotik_url: None,
            mikrotik_user: None,
            mikrotik_pass: None,
            address_list: "pantau-block".to_string(),
            default_ttl_secs: 86_400,
            max_blocks_per_hour: 20,
            extra_whitelist: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockOutcome {
    Executed { dry_run: bool, detail: String },
    BlockedByGuardrail { reason: String },
}

#[derive(Serialize)]
struct MikroTikAddressListEntry<'a> {
    list: &'a str,
    address: String,
    timeout: String,
    comment: &'a str,
}

pub struct Responder {
    cfg: ResponderConfig,
    whitelist: Vec<IpNet>,
    recent_blocks: Mutex<VecDeque<DateTime<Utc>>>,
    client: Client,
}

impl Responder {
    pub fn new(cfg: ResponderConfig) -> Result<Self, RespondError> {
        let mut whitelist: Vec<IpNet> = [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "::1/128",
            "fc00::/7",
            "fe80::/10",
        ]
        .iter()
        .map(|s| s.parse::<IpNet>().expect("valid builtin cidr"))
        .collect();

        for raw in &cfg.extra_whitelist {
            let net: IpNet = raw.parse().map_err(|source| RespondError::InvalidCidr {
                cidr: raw.clone(),
                source,
            })?;
            whitelist.push(net);
        }

        let client = Client::builder()
            .danger_accept_invalid_certs(true)
            .build()?;

        Ok(Self {
            cfg,
            whitelist,
            recent_blocks: Mutex::new(VecDeque::new()),
            client,
        })
    }

    pub fn mode(&self) -> ResponseMode {
        self.cfg.mode
    }

    pub fn default_ttl_secs(&self) -> u64 {
        self.cfg.default_ttl_secs
    }

    pub fn target_label(&self) -> String {
        self.cfg
            .mikrotik_url
            .clone()
            .unwrap_or_else(|| "mikrotik-dry-run".to_string())
    }

    /// Checks whether `ip` is protected by the permanent or custom whitelist.
    pub fn is_whitelisted(&self, ip: IpAddr) -> bool {
        self.whitelist.iter().any(|net| net.contains(&ip))
    }

    /// Attempts to block `ip` on the configured MikroTik router after enforcing all guardrails.
    pub async fn block_ip(
        &self,
        ip: IpAddr,
        ttl_secs: u64,
        comment: &str,
    ) -> Result<BlockOutcome, RespondError> {
        if self.is_whitelisted(ip) {
            return Ok(BlockOutcome::BlockedByGuardrail {
                reason: format!("IP {ip} is protected by whitelist"),
            });
        }

        let ttl_secs = ttl_secs.clamp(60, 7 * 86_400);
        let now = Utc::now();

        {
            let mut guard = self.recent_blocks.lock().expect("recent_blocks mutex");
            let cutoff = now - Duration::hours(1);
            while let Some(ts) = guard.front() {
                if *ts < cutoff {
                    guard.pop_front();
                } else {
                    break;
                }
            }
            if guard.len() >= self.cfg.max_blocks_per_hour {
                return Ok(BlockOutcome::BlockedByGuardrail {
                    reason: format!(
                        "circuit breaker tripped ({} blocks in the last hour)",
                        self.cfg.max_blocks_per_hour
                    ),
                });
            }
            guard.push_back(now);
        }

        let timeout = format_routeros_timeout(ttl_secs);

        if self.cfg.dry_run || self.cfg.mikrotik_url.is_none() {
            let detail = format!(
                "[dry-run] MikroTik address-list `{}` += {} (timeout={}, comment=\"{}\")",
                self.cfg.address_list, ip, timeout, comment
            );
            info!(%ip, %timeout, list = %self.cfg.address_list, "dry-run block executed");
            return Ok(BlockOutcome::Executed {
                dry_run: true,
                detail,
            });
        }

        let base = self
            .cfg
            .mikrotik_url
            .as_deref()
            .unwrap()
            .trim_end_matches('/');
        let url = format!("{base}/rest/ip/firewall/address-list");
        let payload = MikroTikAddressListEntry {
            list: &self.cfg.address_list,
            address: ip.to_string(),
            timeout: timeout.clone(),
            comment,
        };

        let mut req = self.client.post(&url).json(&payload);
        if let Some(user) = &self.cfg.mikrotik_user {
            req = req.basic_auth(user, self.cfg.mikrotik_pass.as_deref());
        }

        let resp = req.send().await?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(RespondError::Api { status, body });
        }

        let detail = format!(
            "MikroTik `{base}` address-list `{}` += {} (timeout={})",
            self.cfg.address_list, ip, timeout
        );
        info!(%ip, %timeout, %base, "MikroTik block executed");
        Ok(BlockOutcome::Executed {
            dry_run: false,
            detail,
        })
    }
}

fn format_routeros_timeout(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    format!("{h:02}:{m:02}:{s:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn never_blocks_whitelisted_private_ip() {
        let responder = Responder::new(ResponderConfig::default()).unwrap();
        let res = responder
            .block_ip("10.10.50.12".parse().unwrap(), 3600, "test")
            .await
            .unwrap();
        assert!(matches!(res, BlockOutcome::BlockedByGuardrail { .. }));
    }

    #[tokio::test]
    async fn circuit_breaker_stops_mass_blocking() {
        let cfg = ResponderConfig {
            max_blocks_per_hour: 2,
            ..Default::default()
        };
        let responder = Responder::new(cfg).unwrap();

        let r1 = responder
            .block_ip("203.0.113.10".parse().unwrap(), 3600, "hit 1")
            .await
            .unwrap();
        let r2 = responder
            .block_ip("203.0.113.11".parse().unwrap(), 3600, "hit 2")
            .await
            .unwrap();
        let r3 = responder
            .block_ip("203.0.113.12".parse().unwrap(), 3600, "hit 3")
            .await
            .unwrap();

        assert!(matches!(r1, BlockOutcome::Executed { dry_run: true, .. }));
        assert!(matches!(r2, BlockOutcome::Executed { dry_run: true, .. }));
        assert!(matches!(r3, BlockOutcome::BlockedByGuardrail { .. }));
    }
}
