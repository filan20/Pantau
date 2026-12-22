use std::net::IpAddr;

use chrono::{DateTime, Utc};

/// A log line exactly as received by a collector, before parsing.
#[derive(Debug, Clone)]
pub struct RawLog {
    /// Address of the device that sent the log, when known.
    pub peer: Option<IpAddr>,
    /// Time the collector received the log.
    pub received: DateTime<Utc>,
    /// Raw log text.
    pub data: String,
}

impl RawLog {
    pub fn new(peer: Option<IpAddr>, data: impl Into<String>) -> Self {
        Self {
            peer,
            received: Utc::now(),
            data: data.into(),
        }
    }
}
