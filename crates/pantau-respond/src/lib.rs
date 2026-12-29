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
use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::Duration as StdDuration;

use chrono::{DateTime, Duration, Utc};
use ipnet::IpNet;
use reqwest::{Certificate, Client};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tracing::{info, warn};

#[derive(Debug, Error)]
pub enum RespondError {
    #[error("invalid whitelist CIDR `{cidr}`: {source}")]
    InvalidCidr {
        cidr: String,
        #[source]
        source: ipnet::AddrParseError,
    },
    #[error("failed to load MikroTik CA certificate `{path}`: {message}")]
    CaCert { path: PathBuf, message: String },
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
    /// Allow self-signed / untrusted TLS certificates on RouterOS (default: false).
    pub mikrotik_insecure_tls: bool,
    /// Optional path to a custom PEM CA certificate for verifying RouterOS TLS.
    pub mikrotik_ca_cert: Option<PathBuf>,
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
            mikrotik_insecure_tls: false,
            mikrotik_ca_cert: None,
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

        let mut builder = Client::builder().timeout(StdDuration::from_secs(10));
        if cfg.mikrotik_insecure_tls {
            warn!("MikroTik TLS certificate verification is disabled (`mikrotik_insecure_tls = true`)");
            builder = builder.danger_accept_invalid_certs(true);
        }
        if let Some(ca_path) = &cfg.mikrotik_ca_cert {
            let pem = fs::read(ca_path).map_err(|err| RespondError::CaCert {
                path: ca_path.clone(),
                message: err.to_string(),
            })?;
            let cert = Certificate::from_pem(&pem).map_err(|err| RespondError::CaCert {
                path: ca_path.clone(),
                message: err.to_string(),
            })?;
            builder = builder.add_root_certificate(cert);
        }
        let client = builder.build()?;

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
        self.block_ip_with_recent_count(ip, ttl_secs, comment, 0)
            .await
    }

    /// Attempts to block `ip` while also incorporating `persisted_recent_count`
    /// (blocks recorded in SQLite during the last hour) so the hourly circuit breaker
    /// persists across daemon restarts and CLI `pantau approve` calls.
    pub async fn block_ip_with_recent_count(
        &self,
        ip: IpAddr,
        ttl_secs: u64,
        comment: &str,
        persisted_recent_count: usize,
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
            let effective_recent = guard.len().max(persisted_recent_count);
            if effective_recent >= self.cfg.max_blocks_per_hour {
                return Ok(BlockOutcome::BlockedByGuardrail {
                    reason: format!(
                        "circuit breaker tripped ({effective_recent}/{} blocks in the last hour)",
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

    /// Removes `ip` from the configured MikroTik address-list (rollback for false positives).
    pub async fn unblock_ip(&self, ip: IpAddr, reason: &str) -> Result<BlockOutcome, RespondError> {
        if self.cfg.dry_run || self.cfg.mikrotik_url.is_none() {
            let detail = format!(
                "[dry-run] MikroTik address-list `{}` -= {} (reason=\"{}\")",
                self.cfg.address_list, ip, reason
            );
            info!(%ip, list = %self.cfg.address_list, "dry-run unblock executed");
            return Ok(BlockOutcome::Executed {
                dry_run: true,
                detail,
            });
        }

        #[derive(Deserialize)]
        struct RouterOsEntry {
            #[serde(rename = ".id")]
            id: String,
        }

        let base = self
            .cfg
            .mikrotik_url
            .as_deref()
            .unwrap()
            .trim_end_matches('/');
        let list_url = format!("{base}/rest/ip/firewall/address-list");

        let mut query_req = self
            .client
            .get(&list_url)
            .query(&[("list", self.cfg.address_list.as_str()), ("address", &ip.to_string())]);
        if let Some(user) = &self.cfg.mikrotik_user {
            query_req = query_req.basic_auth(user, self.cfg.mikrotik_pass.as_deref());
        }

        let resp = query_req.send().await?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(RespondError::Api { status, body });
        }

        let entries: Vec<RouterOsEntry> = resp.json().await?;
        let mut removed = 0usize;
        for entry in entries {
            let del_url = format!("{list_url}/{}", entry.id);
            let mut del_req = self.client.delete(&del_url);
            if let Some(user) = &self.cfg.mikrotik_user {
                del_req = del_req.basic_auth(user, self.cfg.mikrotik_pass.as_deref());
            }
            let del_resp = del_req.send().await?;
            if !del_resp.status().is_success() {
                let status = del_resp.status().as_u16();
                let body = del_resp.text().await.unwrap_or_default();
                return Err(RespondError::Api { status, body });
            }
            removed += 1;
        }

        let detail = format!(
            "MikroTik `{base}` address-list `{}` -= {} ({removed} entry removed; {reason})",
            self.cfg.address_list, ip
        );
        info!(%ip, removed, %base, "MikroTik unblock executed");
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

    #[test]
    fn defaults_to_strict_tls_and_rejects_missing_ca_cert() {
        let cfg = ResponderConfig::default();
        assert!(!cfg.mikrotik_insecure_tls);
        assert!(cfg.mikrotik_ca_cert.is_none());

        let bad = ResponderConfig {
            mikrotik_ca_cert: Some(PathBuf::from("nonexistent-ca.pem")),
            ..Default::default()
        };
        let err = Responder::new(bad).err().expect("missing CA cert must error");
        assert!(matches!(err, RespondError::CaCert { .. }));
    }

    #[tokio::test]
    async fn persisted_recent_count_trips_circuit_breaker_and_unblock_works_in_dry_run() {
        let cfg = ResponderConfig {
            max_blocks_per_hour: 5,
            ..Default::default()
        };
        let responder = Responder::new(cfg).unwrap();

        let tripped = responder
            .block_ip_with_recent_count("203.0.113.88".parse().unwrap(), 3600, "test", 5)
            .await
            .unwrap();
        assert!(matches!(tripped, BlockOutcome::BlockedByGuardrail { .. }));

        let unblocked = responder
            .unblock_ip("203.0.113.88".parse().unwrap(), "false positive")
            .await
            .unwrap();
        assert!(matches!(unblocked, BlockOutcome::Executed { dry_run: true, .. }));
    }
}
