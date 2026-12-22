use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::Criticality;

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

    /// Base numeric score (0-100 scale) before asset and threat intel weighting.
    pub fn base_score(&self) -> f32 {
        match self {
            Severity::Low => 25.0,
            Severity::Medium => 50.0,
            Severity::High => 75.0,
            Severity::Critical => 90.0,
        }
    }
}

/// Computes a bounded 0-100 risk score from rule severity, asset criticality and threat intel match.
pub fn calculate_risk_score(
    severity: Severity,
    criticality: Option<Criticality>,
    threat_intel_match: bool,
) -> u16 {
    let base = severity.base_score();
    let asset_factor = criticality.map(|c| c.weight()).unwrap_or(1.0);
    let intel_factor = if threat_intel_match { 1.25 } else { 1.0 };
    (base * asset_factor * intel_factor).round().clamp(1.0, 100.0) as u16
}

/// A detection produced when an event or a group of events matches a rule.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub rule_id: String,
    pub rule_name: String,
    pub severity: Severity,
    /// Weighted risk score (1-100) factoring asset criticality and threat intel.
    pub risk_score: u16,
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
