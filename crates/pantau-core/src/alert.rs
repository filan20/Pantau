use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

str_enum! {
    /// Alert severity, ordered from least to most urgent.
    Severity {
        Low => "low",
        Medium => "medium",
        High => "high",
        Critical => "critical",
    }
}

impl Severity {
    /// Colored marker used in chat notifications.
    pub fn icon(&self) -> &'static str {
        match self {
            Severity::Low => "🔵",
            Severity::Medium => "🟡",
            Severity::High => "🟠",
            Severity::Critical => "🔴",
        }
    }
}

/// A detection produced when an event or a group of events matches a rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub rule_id: String,
    pub rule_name: String,
    pub severity: Severity,
    /// MITRE ATT&CK technique IDs.
    pub mitre: Vec<String>,
    /// Values of the rule's `group_by` fields, for example the attacker IP.
    pub group: BTreeMap<String, String>,
    pub event_count: usize,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub summary: String,
    /// A few raw log lines that contributed to the alert.
    pub samples: Vec<String>,
    pub created_at: DateTime<Utc>,
}

impl Alert {
    /// Human readable form of the group, for example `src.ip=203.0.113.7`.
    pub fn group_key(&self) -> String {
        if self.group.is_empty() {
            return "*".to_string();
        }
        self.group
            .iter()
            .map(|(field, value)| format!("{field}={value}"))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_is_ordered() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::Medium > Severity::Low);
    }
}
