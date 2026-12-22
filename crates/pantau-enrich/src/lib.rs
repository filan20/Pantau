//! Enriches normalized events with asset inventory metadata and threat intel indicators.

use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use ipnet::IpNet;
use pantau_core::{Criticality, Event};
use serde::Deserialize;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum EnrichError {
    #[error("failed to read enrichment file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse asset inventory {path}: {source}")]
    Yaml {
        path: PathBuf,
        #[source]
        source: serde_yaml::Error,
    },
}

#[derive(Debug, Clone, Deserialize)]
pub struct AssetEntry {
    pub name: String,
    #[serde(default)]
    pub hostnames: Vec<String>,
    #[serde(default)]
    pub ips: Vec<IpAddr>,
    #[serde(default)]
    pub owner: Option<String>,
    pub criticality: Criticality,
}

#[derive(Debug, Default, Deserialize)]
struct AssetFile {
    #[serde(default)]
    assets: Vec<AssetEntry>,
}

#[derive(Debug, Clone)]
struct ThreatEntry {
    net: IpNet,
    source: String,
}

/// Holds in-memory asset inventory and threat intelligence IP/CIDR feeds.
#[derive(Debug, Default, Clone)]
pub struct Enricher {
    by_host: HashMap<String, AssetEntry>,
    by_ip: HashMap<IpAddr, AssetEntry>,
    threats: Vec<ThreatEntry>,
}

impl Enricher {
    pub fn load(assets_path: Option<&Path>, threat_intel_path: Option<&Path>) -> Result<Self, EnrichError> {
        let mut enricher = Self::default();

        if let Some(path) = assets_path
            && path.exists()
        {
            let content = fs::read_to_string(path).map_err(|source| EnrichError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            let parsed: AssetFile = serde_yaml::from_str(&content).map_err(|source| EnrichError::Yaml {
                path: path.to_path_buf(),
                source,
            })?;
            for asset in parsed.assets {
                for h in &asset.hostnames {
                    enricher.by_host.insert(h.to_ascii_lowercase(), asset.clone());
                }
                for ip in &asset.ips {
                    enricher.by_ip.insert(*ip, asset.clone());
                }
            }
        }

        if let Some(path) = threat_intel_path
            && path.exists()
        {
            let content = fs::read_to_string(path).map_err(|source| EnrichError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let (indicator, source) = match trimmed.split_once('#') {
                    Some((left, right)) => (left.trim(), right.trim().to_string()),
                    None => (trimmed, "local-feed".to_string()),
                };
                if let Ok(net) = parse_ip_or_cidr(indicator) {
                    enricher.threats.push(ThreatEntry { net, source });
                }
            }
        }

        Ok(enricher)
    }

    pub fn asset_count(&self) -> usize {
        self.by_host.len().max(self.by_ip.len())
    }

    pub fn threat_count(&self) -> usize {
        self.threats.len()
    }

    /// Attaches asset inventory details and threat intelligence flags to `event`.
    pub fn enrich(&self, event: &mut Event) {
        let asset = event
            .host_name
            .as_deref()
            .and_then(|h| self.by_host.get(&h.to_ascii_lowercase()))
            .or_else(|| event.host_ip.and_then(|ip| self.by_ip.get(&ip)))
            .or_else(|| event.dst_ip.and_then(|ip| self.by_ip.get(&ip)));

        if let Some(asset) = asset {
            event.asset_name = Some(asset.name.clone());
            event.asset_owner = asset.owner.clone();
            event.asset_criticality = Some(asset.criticality);
        }

        for ip in [event.src_ip, event.dst_ip].into_iter().flatten() {
            if let Some(hit) = self.threats.iter().find(|t| t.net.contains(&ip)) {
                event.threat_intel_match = true;
                event.threat_intel_source = Some(hit.source.clone());
                break;
            }
        }
    }
}

fn parse_ip_or_cidr(text: &str) -> Result<IpNet, ipnet::AddrParseError> {
    if text.contains('/') {
        text.parse::<IpNet>()
    } else if let Ok(ip) = text.parse::<IpAddr>() {
        Ok(IpNet::from(ip))
    } else {
        text.parse::<IpNet>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pantau_core::RawLog;

    #[test]
    fn enriches_asset_and_threat_intel() {
        let mut enricher = Enricher::default();
        enricher.by_host.insert(
            "core-rtr".to_string(),
            AssetEntry {
                name: "Core Campus Router".to_string(),
                hostnames: vec!["core-rtr".to_string()],
                ips: vec![],
                owner: Some("Network Ops".to_string()),
                criticality: Criticality::Critical,
            },
        );
        enricher.threats.push(ThreatEntry {
            net: "185.220.101.0/24".parse().unwrap(),
            source: "abuse-ch".to_string(),
        });

        let mut ev = Event::from_raw(&RawLog::new(None, "test"));
        ev.host_name = Some("core-rtr".to_string());
        ev.src_ip = Some("185.220.101.42".parse().unwrap());

        enricher.enrich(&mut ev);
        assert_eq!(ev.asset_name.as_deref(), Some("Core Campus Router"));
        assert_eq!(ev.asset_criticality, Some(Criticality::Critical));
        assert!(ev.threat_intel_match);
        assert_eq!(ev.threat_intel_source.as_deref(), Some("abuse-ch"));
    }
}
