use std::borrow::Cow;
use std::net::IpAddr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::RawLog;

str_enum! {
    /// Device or application family that produced a log line.
    SourceType {
        Linux => "linux",
        Mikrotik => "mikrotik",
        Cisco => "cisco",
        Web => "web",
        Unknown => "unknown",
    }
}

str_enum! {
    /// High level classification of an event.
    Category {
        Authentication => "authentication",
        Network => "network",
        Web => "web",
        Configuration => "configuration",
        System => "system",
        Unknown => "unknown",
    }
}

str_enum! {
    /// Result of the action described by an event.
    Outcome {
        Success => "success",
        Failure => "failure",
        Unknown => "unknown",
    }
}

str_enum! {
    /// Business criticality assigned to an asset in the inventory.
    Criticality {
        Low => "low",
        Medium => "medium",
        High => "high",
        Critical => "critical",
    }
}

impl Criticality {
    /// Multiplier applied when computing alert risk scores.
    pub fn weight(&self) -> f32 {
        match self {
            Criticality::Low => 0.85,
            Criticality::Medium => 1.0,
            Criticality::High => 1.25,
            Criticality::Critical => 1.5,
        }
    }
}

/// Field names that detection rules can reference.
const FIELDS: &[&str] = &[
    "source.type",
    "host.name",
    "host.ip",
    "app",
    "event.category",
    "event.action",
    "event.outcome",
    "src.ip",
    "src.port",
    "dst.ip",
    "dst.port",
    "network.protocol",
    "service.name",
    "user.name",
    "http.method",
    "http.path",
    "http.path.decoded",
    "http.status",
    "user_agent",
    "asset.name",
    "asset.owner",
    "asset.criticality",
    "threat.intel_match",
    "threat.intel_source",
    "message",
    "raw",
];

/// A log line normalized into Pantau's common schema.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    /// Time the event happened, taken from the log when available.
    pub timestamp: DateTime<Utc>,
    /// Time Pantau received the log.
    pub ingest_time: DateTime<Utc>,
    pub source_type: SourceType,
    pub host_name: Option<String>,
    /// Address of the device that sent the log.
    pub host_ip: Option<IpAddr>,
    /// Syslog application tag, or MikroTik topics.
    pub app: Option<String>,
    pub category: Category,
    pub action: Option<String>,
    pub outcome: Outcome,
    pub src_ip: Option<IpAddr>,
    pub src_port: Option<u16>,
    pub dst_ip: Option<IpAddr>,
    pub dst_port: Option<u16>,
    pub protocol: Option<String>,
    /// Service involved, for example `ssh`, `winbox` or `vty0`.
    pub service: Option<String>,
    pub user_name: Option<String>,
    pub http_method: Option<String>,
    pub http_path: Option<String>,
    pub http_status: Option<u16>,
    pub user_agent: Option<String>,
    pub asset_name: Option<String>,
    pub asset_owner: Option<String>,
    pub asset_criticality: Option<Criticality>,
    pub threat_intel_match: bool,
    pub threat_intel_source: Option<String>,
    /// Log message without the syslog header.
    pub message: String,
    /// Original log line.
    pub raw: String,
}

impl Event {
    /// Creates an unclassified event from a raw log.
    pub fn from_raw(raw: &RawLog) -> Self {
        Self {
            timestamp: raw.received,
            ingest_time: raw.received,
            source_type: SourceType::Unknown,
            host_name: None,
            host_ip: raw.peer,
            app: None,
            category: Category::Unknown,
            action: None,
            outcome: Outcome::Unknown,
            src_ip: None,
            src_port: None,
            dst_ip: None,
            dst_port: None,
            protocol: None,
            service: None,
            user_name: None,
            http_method: None,
            http_path: None,
            http_status: None,
            user_agent: None,
            asset_name: None,
            asset_owner: None,
            asset_criticality: None,
            threat_intel_match: false,
            threat_intel_source: None,
            message: raw.data.clone(),
            raw: raw.data.clone(),
        }
    }

    /// Field names usable in detection rules.
    pub fn fields() -> &'static [&'static str] {
        FIELDS
    }

    pub fn is_known_field(name: &str) -> bool {
        FIELDS.contains(&name)
    }

    /// Returns a field value by its rule name, for example `src.ip`.
    pub fn field(&self, name: &str) -> Option<Cow<'_, str>> {
        fn text(value: &Option<String>) -> Option<Cow<'_, str>> {
            value.as_deref().map(Cow::Borrowed)
        }
        fn owned<T: ToString>(value: Option<T>) -> Option<Cow<'static, str>> {
            value.map(|v| Cow::Owned(v.to_string()))
        }

        match name {
            "source.type" => Some(Cow::Borrowed(self.source_type.as_str())),
            "host.name" => text(&self.host_name),
            "host.ip" => owned(self.host_ip),
            "app" => text(&self.app),
            "event.category" => Some(Cow::Borrowed(self.category.as_str())),
            "event.action" => text(&self.action),
            "event.outcome" => Some(Cow::Borrowed(self.outcome.as_str())),
            "src.ip" => owned(self.src_ip),
            "src.port" => owned(self.src_port),
            "dst.ip" => owned(self.dst_ip),
            "dst.port" => owned(self.dst_port),
            "network.protocol" => text(&self.protocol),
            "service.name" => text(&self.service),
            "user.name" => text(&self.user_name),
            "http.method" => text(&self.http_method),
            "http.path" => text(&self.http_path),
            "http.path.decoded" => self
                .http_path
                .as_deref()
                .map(|p| Cow::Owned(percent_decode(p))),
            "http.status" => owned(self.http_status),
            "user_agent" => text(&self.user_agent),
            "asset.name" => text(&self.asset_name),
            "asset.owner" => text(&self.asset_owner),
            "asset.criticality" => self
                .asset_criticality
                .map(|c| Cow::Borrowed(c.as_str())),
            "threat.intel_match" => Some(Cow::Borrowed(if self.threat_intel_match {
                "true"
            } else {
                "false"
            })),
            "threat.intel_source" => text(&self.threat_intel_source),
            "message" => Some(Cow::Borrowed(self.message.as_str())),
            "raw" => Some(Cow::Borrowed(self.raw.as_str())),
            _ => None,
        }
    }
}

/// Decodes percent encoding (and `+` as space) up to two times, which also
/// reveals payloads that attackers double encode to evade simple filters.
pub fn percent_decode(input: &str) -> String {
    fn hex(c: u8) -> Option<u8> {
        (c as char).to_digit(16).map(|d| d as u8)
    }

    fn decode_once(input: &str) -> String {
        let bytes = input.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b'%' if i + 2 < bytes.len() => {
                    if let (Some(high), Some(low)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                        out.push((high << 4) | low);
                        i += 3;
                        continue;
                    }
                    out.push(b'%');
                }
                b'+' => out.push(b' '),
                other => out.push(other),
            }
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    let once = decode_once(input);
    if once.contains('%') {
        decode_once(&once)
    } else {
        once
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_single_and_double_encoding() {
        assert_eq!(percent_decode("id=1%27%20OR%201=1"), "id=1' OR 1=1");
        assert_eq!(percent_decode("%253Cscript%253E"), "<script>");
        assert_eq!(percent_decode("a+b"), "a b");
        assert_eq!(percent_decode("100%"), "100%");
        assert_eq!(percent_decode("%zz"), "%zz");
    }

    #[test]
    fn enum_round_trip() {
        assert_eq!("MikroTik".parse::<SourceType>(), Ok(SourceType::Mikrotik));
        assert_eq!(Category::Authentication.to_string(), "authentication");
        assert!("nope".parse::<Outcome>().is_err());
    }
}
