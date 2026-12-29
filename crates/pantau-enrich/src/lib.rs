//! Enriches normalized events with asset inventory metadata and threat intel indicators.
//!
//! Threat intelligence lookups use an O(1) HashMap for host IPs (/32 and /128) and
//! prefix-length-partitioned HashMaps for CIDR blocks so feeds with tens of thousands
//! of indicators still evaluate in constant time.

use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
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

/// Holds in-memory asset inventory and O(1)/prefix-indexed threat intelligence IP/CIDR feeds.
#[derive(Debug, Default, Clone)]
pub struct Enricher {
    by_host: HashMap<String, AssetEntry>,
    by_ip: HashMap<IpAddr, AssetEntry>,
    exact_threats: HashMap<IpAddr, String>,
    cidr_v4: HashMap<u8, HashMap<u32, String>>,
    v4_prefix_lens: Vec<u8>,
    cidr_v6: HashMap<u8, HashMap<u128, String>>,
    v6_prefix_lens: Vec<u8>,
    threat_total: usize,
}

impl Enricher {
    pub fn load(
        assets_path: Option<&Path>,
        threat_intel_path: Option<&Path>,
    ) -> Result<Self, EnrichError> {
        let mut enricher = Self::default();

        if let Some(path) = assets_path
            && path.exists()
        {
            let content = fs::read_to_string(path).map_err(|source| EnrichError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            let parsed: AssetFile =
                serde_yaml::from_str(&content).map_err(|source| EnrichError::Yaml {
                    path: path.to_path_buf(),
                    source,
                })?;
            for asset in parsed.assets {
                for h in &asset.hostnames {
                    enricher
                        .by_host
                        .insert(h.to_ascii_lowercase(), asset.clone());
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
                    enricher.insert_threat(net, source);
                }
            }
        }

        Ok(enricher)
    }

    pub fn insert_threat(&mut self, net: IpNet, source: String) {
        match net {
            IpNet::V4(v4) if v4.prefix_len() == 32 => {
                if self
                    .exact_threats
                    .insert(IpAddr::V4(v4.addr()), source)
                    .is_none()
                {
                    self.threat_total += 1;
                }
            }
            IpNet::V6(v6) if v6.prefix_len() == 128 => {
                if self
                    .exact_threats
                    .insert(IpAddr::V6(v6.addr()), source)
                    .is_none()
                {
                    self.threat_total += 1;
                }
            }
            IpNet::V4(v4) => {
                let plen = v4.prefix_len();
                let masked = mask_v4(v4.network(), plen);
                let map = self.cidr_v4.entry(plen).or_default();
                if map.insert(masked, source).is_none() {
                    self.threat_total += 1;
                }
                if !self.v4_prefix_lens.contains(&plen) {
                    self.v4_prefix_lens.push(plen);
                    self.v4_prefix_lens.sort_unstable_by(|a, b| b.cmp(a));
                }
            }
            IpNet::V6(v6) => {
                let plen = v6.prefix_len();
                let masked = mask_v6(v6.network(), plen);
                let map = self.cidr_v6.entry(plen).or_default();
                if map.insert(masked, source).is_none() {
                    self.threat_total += 1;
                }
                if !self.v6_prefix_lens.contains(&plen) {
                    self.v6_prefix_lens.push(plen);
                    self.v6_prefix_lens.sort_unstable_by(|a, b| b.cmp(a));
                }
            }
        }
    }

    pub fn lookup_threat(&self, ip: IpAddr) -> Option<&str> {
        if let Some(src) = self.exact_threats.get(&ip) {
            return Some(src.as_str());
        }

        match ip {
            IpAddr::V4(v4) => {
                for &plen in &self.v4_prefix_lens {
                    if let Some(map) = self.cidr_v4.get(&plen)
                        && let Some(src) = map.get(&mask_v4(v4, plen))
                    {
                        return Some(src.as_str());
                    }
                }
            }
            IpAddr::V6(v6) => {
                for &plen in &self.v6_prefix_lens {
                    if let Some(map) = self.cidr_v6.get(&plen)
                        && let Some(src) = map.get(&mask_v6(v6, plen))
                    {
                        return Some(src.as_str());
                    }
                }
            }
        }
        None
    }

    pub fn asset_count(&self) -> usize {
        self.by_host.len().max(self.by_ip.len())
    }

    /// Returns sorted unique hostnames registered in `assets.yaml` for heartbeat seeding.
    pub fn asset_hostnames(&self) -> Vec<String> {
        let mut hosts: Vec<String> = self.by_host.keys().cloned().collect();
        hosts.sort();
        hosts.dedup();
        hosts
    }

    pub fn threat_count(&self) -> usize {
        self.threat_total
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
            if let Some(source) = self.lookup_threat(ip) {
                event.threat_intel_match = true;
                event.threat_intel_source = Some(source.to_string());
                break;
            }
        }
    }
}

fn mask_v4(ip: Ipv4Addr, prefix_len: u8) -> u32 {
    let bits = u32::from(ip);
    if prefix_len == 0 {
        0
    } else {
        bits & (!0u32 << (32 - prefix_len))
    }
}

fn mask_v6(ip: Ipv6Addr, prefix_len: u8) -> u128 {
    let bits = u128::from(ip);
    if prefix_len == 0 {
        0
    } else {
        bits & (!0u128 << (128 - prefix_len))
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
        enricher.insert_threat("185.220.101.0/24".parse().unwrap(), "abuse-ch".to_string());

        let mut ev = Event::from_raw(&RawLog::new(None, "test"));
        ev.host_name = Some("core-rtr".to_string());
        ev.src_ip = Some("185.220.101.42".parse().unwrap());

        enricher.enrich(&mut ev);
        assert_eq!(ev.asset_name.as_deref(), Some("Core Campus Router"));
        assert_eq!(ev.asset_criticality, Some(Criticality::Critical));
        assert!(ev.threat_intel_match);
        assert_eq!(ev.threat_intel_source.as_deref(), Some("abuse-ch"));
    }

    #[test]
    fn indexed_threat_intel_handles_large_feeds_and_longest_prefix() {
        let mut enricher = Enricher::default();
        for a in 0..40u8 {
            for b in 0..250u8 {
                let net: IpNet = format!("198.18.{a}.{b}/32").parse().unwrap();
                enricher.insert_threat(net, "bulk-feed".to_string());
            }
        }
        enricher.insert_threat("203.0.113.0/24".parse().unwrap(), "cidr-24".to_string());
        enricher.insert_threat("203.0.113.128/25".parse().unwrap(), "cidr-25".to_string());
        enricher.insert_threat("203.0.113.200/32".parse().unwrap(), "exact-ip".to_string());
        enricher.insert_threat("2001:db8:dead::/48".parse().unwrap(), "v6-feed".to_string());

        assert_eq!(enricher.threat_count(), 10_004);
        assert_eq!(
            enricher.lookup_threat("198.18.39.249".parse().unwrap()),
            Some("bulk-feed")
        );
        assert_eq!(
            enricher.lookup_threat("203.0.113.10".parse().unwrap()),
            Some("cidr-24")
        );
        assert_eq!(
            enricher.lookup_threat("203.0.113.150".parse().unwrap()),
            Some("cidr-25")
        );
        assert_eq!(
            enricher.lookup_threat("203.0.113.200".parse().unwrap()),
            Some("exact-ip")
        );
        assert_eq!(
            enricher.lookup_threat("2001:db8:dead::42".parse().unwrap()),
            Some("v6-feed")
        );
        assert_eq!(
            enricher.lookup_threat("192.0.2.1".parse().unwrap()),
            None
        );
    }
}
