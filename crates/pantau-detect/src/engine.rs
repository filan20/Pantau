use std::collections::{BTreeMap, HashMap, VecDeque};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use pantau_core::{Alert, Event};

use crate::rule::{CompiledRule, RuleError, RuleSpec, RuleType};

const MAX_SAMPLES: usize = 5;

#[derive(Debug, Default)]
struct Bucket {
    /// Timestamps and raw log samples within the active window.
    hits: VecDeque<(DateTime<Utc>, String)>,
    last_fired: Option<DateTime<Utc>>,
}

/// Evaluates incoming normalized `Event`s against compiled YAML rules.
#[derive(Debug)]
pub struct Engine {
    rules: Vec<CompiledRule>,
    /// Keyed by `(rule_id, group_key)`.
    state: HashMap<(String, String), Bucket>,
}

impl Engine {
    pub fn new(specs: Vec<RuleSpec>) -> Result<Self, RuleError> {
        let mut rules = Vec::with_capacity(specs.len());
        for spec in specs {
            rules.push(CompiledRule::compile(spec)?);
        }
        Ok(Self {
            rules,
            state: HashMap::new(),
        })
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Evaluates one event against every rule and returns any alerts triggered.
    pub fn evaluate(&mut self, event: &Event) -> Vec<Alert> {
        let mut alerts = Vec::new();
        let now = event.timestamp;

        for rule in &self.rules {
            if !rule.matches(event) {
                continue;
            }

            let group = extract_group(event, &rule.spec.group_by);
            let group_key = format_group_key(&group);
            let state_key = (rule.spec.id.clone(), group_key.clone());
            let bucket = self.state.entry(state_key).or_default();

            let cooldown = ChronoDuration::from_std(rule.cooldown).unwrap_or_default();
            if let Some(last) = bucket.last_fired
                && now.signed_duration_since(last) < cooldown
            {
                continue;
            }

            match rule.spec.rule_type {
                RuleType::Match => {
                    bucket.last_fired = Some(now);
                    alerts.push(Alert {
                        rule_id: rule.spec.id.clone(),
                        rule_name: rule.spec.name.clone(),
                        severity: rule.spec.severity,
                        mitre: rule.spec.mitre.clone(),
                        group,
                        event_count: 1,
                        first_seen: now,
                        last_seen: now,
                        summary: format!(
                            "{} ({}): {}",
                            rule.spec.name, group_key, event.message
                        ),
                        samples: vec![event.raw.clone()],
                        created_at: Utc::now(),
                    });
                }
                RuleType::Threshold => {
                    let window = ChronoDuration::from_std(rule.window).unwrap_or_default();
                    let cutoff = now - window;
                    while let Some((ts, _)) = bucket.hits.front() {
                        if *ts < cutoff {
                            bucket.hits.pop_front();
                        } else {
                            break;
                        }
                    }

                    bucket.hits.push_back((now, event.raw.clone()));

                    if bucket.hits.len() >= rule.threshold {
                        let first_seen = bucket.hits.front().map(|(t, _)| *t).unwrap_or(now);
                        let event_count = bucket.hits.len();
                        let samples = bucket
                            .hits
                            .iter()
                            .rev()
                            .take(MAX_SAMPLES)
                            .map(|(_, raw)| raw.clone())
                            .collect::<Vec<_>>()
                            .into_iter()
                            .rev()
                            .collect();

                        bucket.last_fired = Some(now);
                        bucket.hits.clear();

                        alerts.push(Alert {
                            rule_id: rule.spec.id.clone(),
                            rule_name: rule.spec.name.clone(),
                            severity: rule.spec.severity,
                            mitre: rule.spec.mitre.clone(),
                            group,
                            event_count,
                            first_seen,
                            last_seen: now,
                            summary: format!(
                                "{} triggered ({} events in {:?}) for {}",
                                rule.spec.name, event_count, rule.window, group_key
                            ),
                            samples,
                            created_at: Utc::now(),
                        });
                    }
                }
            }
        }

        alerts
    }
}

fn extract_group(event: &Event, fields: &[String]) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for field in fields {
        let val = event
            .field(field)
            .map(|c| c.into_owned())
            .unwrap_or_else(|| "unknown".to_string());
        map.insert(field.clone(), val);
    }
    map
}

fn format_group_key(group: &BTreeMap<String, String>) -> String {
    if group.is_empty() {
        return "*".to_string();
    }
    group
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use pantau_core::{Category, Outcome, RawLog, SourceType};

    #[test]
    fn threshold_rule_fires_once_and_respects_cooldown() {
        let yaml = r#"
id: UC-01
name: SSH Brute Force
severity: high
mitre: [T1110]
type: threshold
group_by: [src.ip]
threshold: 3
window: 5m
cooldown: 10m
filter:
  source.type: linux
  event.category: authentication
  event.outcome: failure
"#;
        let spec: RuleSpec = serde_yaml::from_str(yaml).unwrap();
        let mut engine = Engine::new(vec![spec]).unwrap();

        let mut ev = Event::from_raw(&RawLog::new(None, "Failed password"));
        ev.source_type = SourceType::Linux;
        ev.category = Category::Authentication;
        ev.outcome = Outcome::Failure;
        ev.src_ip = Some("203.0.113.5".parse().unwrap());

        assert!(engine.evaluate(&ev).is_empty());
        assert!(engine.evaluate(&ev).is_empty());
        let fired = engine.evaluate(&ev);
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].rule_id, "UC-01");
        assert_eq!(fired[0].event_count, 3);

        // Additional hits during cooldown should not re-trigger.
        assert!(engine.evaluate(&ev).is_empty());
        assert!(engine.evaluate(&ev).is_empty());
        assert!(engine.evaluate(&ev).is_empty());
    }

    #[test]
    fn match_rule_with_regex_on_decoded_path() {
        let yaml = r#"
id: UC-06
name: SQL Injection Attempt
severity: high
mitre: [T1190]
type: match
group_by: [src.ip]
cooldown: 1m
filter:
  source.type: web
  http.path.decoded|regex: "(?i)(union\\s+select|'\\s*or\\s*1=1)"
"#;
        let spec: RuleSpec = serde_yaml::from_str(yaml).unwrap();
        let mut engine = Engine::new(vec![spec]).unwrap();

        let mut ev = Event::from_raw(&RawLog::new(None, "GET /?id=1%27%20OR%201=1"));
        ev.source_type = SourceType::Web;
        ev.http_path = Some("/?id=1%27%20OR%201=1".to_string());
        ev.src_ip = Some("198.51.100.10".parse().unwrap());

        let fired = engine.evaluate(&ev);
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].rule_id, "UC-06");
    }
}
