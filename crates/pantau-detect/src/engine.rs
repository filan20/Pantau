use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use pantau_core::{Alert, Event, calculate_risk_score};

use crate::rule::{CompiledRule, RuleError, RuleSpec, RuleSummary, RuleType};

const MAX_SAMPLES: usize = 5;
/// Default cap on in-memory correlation buckets to prevent unbounded RAM growth under floods.
pub const DEFAULT_MAX_BUCKETS: usize = 100_000;

#[derive(Debug, Default)]
struct Bucket {
    /// Timestamps, optional distinct key and raw log line within the active window.
    hits: VecDeque<(DateTime<Utc>, Option<String>, String)>,
    /// Per-step hit queues for `sequence` rules.
    step_hits: Vec<VecDeque<(DateTime<Utc>, String)>>,
    /// Last seen timestamp and group map for `heartbeat` rules.
    last_seen: Option<DateTime<Utc>>,
    group: BTreeMap<String, String>,
    last_fired: Option<DateTime<Utc>>,
    /// Most recent event timestamp that touched this bucket (used for TTL eviction).
    last_activity: Option<DateTime<Utc>>,
}

/// Evaluates incoming normalized `Event`s against compiled YAML rules.
#[derive(Debug)]
pub struct Engine {
    rules: Vec<CompiledRule>,
    /// Keyed by `(rule_id, group_key)`.
    state: HashMap<(String, String), Bucket>,
    max_buckets: usize,
}

impl Engine {
    pub fn new(specs: Vec<RuleSpec>) -> Result<Self, RuleError> {
        Self::with_max_buckets(specs, DEFAULT_MAX_BUCKETS)
    }

    pub fn with_max_buckets(specs: Vec<RuleSpec>, max_buckets: usize) -> Result<Self, RuleError> {
        let mut rules = Vec::with_capacity(specs.len());
        for spec in specs {
            rules.push(CompiledRule::compile(spec)?);
        }
        Ok(Self {
            rules,
            state: HashMap::new(),
            max_buckets: max_buckets.max(16),
        })
    }

    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    pub fn bucket_count(&self) -> usize {
        self.state.len()
    }

    pub fn rule_summaries(&self) -> Vec<RuleSummary> {
        self.rules.iter().map(|r| RuleSummary::from(&r.spec)).collect()
    }

    /// Evicts expired non-heartbeat correlation buckets whose window and cooldown have elapsed.
    /// Returns the number of evicted buckets.
    pub fn prune_expired(&mut self, now: DateTime<Utc>) -> usize {
        prune_expired_buckets(&self.rules, &mut self.state, now)
    }

    /// Evaluates one event against every rule and returns any alerts triggered.
    pub fn evaluate(&mut self, event: &Event) -> Vec<Alert> {
        let mut alerts = Vec::new();
        let now = event.timestamp;

        for rule in &self.rules {
            match rule.spec.rule_type {
                RuleType::Sequence => {
                    if let Some(alert) =
                        eval_sequence(rule, event, now, &self.rules, &mut self.state, self.max_buckets)
                    {
                        alerts.push(alert);
                    }
                    continue;
                }
                RuleType::Heartbeat => {
                    if rule.matches(event) {
                        let group = extract_group(event, &rule.spec.group_by);
                        let group_key = format_group_key(&group);
                        let state_key = (rule.spec.id.clone(), group_key);
                        let bucket = self.state.entry(state_key).or_default();
                        bucket.last_seen = Some(now);
                        bucket.last_activity = Some(now);
                        bucket.group = group;
                    }
                    continue;
                }
                _ => {}
            }

            if !rule.matches(event) {
                continue;
            }

            let group = extract_group(event, &rule.spec.group_by);
            let group_key = format_group_key(&group);
            let state_key = (rule.spec.id.clone(), group_key.clone());
            ensure_bucket_capacity(&self.rules, &mut self.state, self.max_buckets, now, &state_key);
            let bucket = self.state.entry(state_key).or_default();
            bucket.last_activity = Some(now);

            let cooldown = ChronoDuration::from_std(rule.cooldown).unwrap_or_default();
            if let Some(last) = bucket.last_fired
                && now.signed_duration_since(last) < cooldown
            {
                continue;
            }

            let risk_score = calculate_risk_score(
                rule.spec.severity,
                event.asset_criticality,
                event.threat_intel_match,
            );

            match rule.spec.rule_type {
                RuleType::Match => {
                    bucket.last_fired = Some(now);
                    alerts.push(Alert {
                        rule_id: rule.spec.id.clone(),
                        rule_name: rule.spec.name.clone(),
                        severity: rule.spec.severity,
                        risk_score,
                        mitre: rule.spec.mitre.clone(),
                        group,
                        event_count: 1,
                        first_seen: now,
                        last_seen: now,
                        summary: format!("{} ({}): {}", rule.spec.name, group_key, event.message),
                        samples: vec![event.raw.clone()],
                        created_at: Utc::now(),
                    });
                }
                RuleType::Threshold => {
                    let window = ChronoDuration::from_std(rule.window).unwrap_or_default();
                    let cutoff = now - window;
                    while let Some((ts, _, _)) = bucket.hits.front() {
                        if *ts < cutoff {
                            bucket.hits.pop_front();
                        } else {
                            break;
                        }
                    }

                    bucket.hits.push_back((now, None, event.raw.clone()));

                    if bucket.hits.len() >= rule.threshold {
                        let first_seen = bucket.hits.front().map(|(t, _, _)| *t).unwrap_or(now);
                        let event_count = bucket.hits.len();
                        let samples = take_tail_samples(&bucket.hits);

                        bucket.last_fired = Some(now);
                        bucket.hits.clear();

                        alerts.push(Alert {
                            rule_id: rule.spec.id.clone(),
                            rule_name: rule.spec.name.clone(),
                            severity: rule.spec.severity,
                            risk_score,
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
                RuleType::Distinct => {
                    let Some(distinct_field) = rule.distinct_field.as_deref() else {
                        continue;
                    };
                    let Some(val) = event.field(distinct_field) else {
                        continue;
                    };

                    let window = ChronoDuration::from_std(rule.window).unwrap_or_default();
                    let cutoff = now - window;
                    while let Some((ts, _, _)) = bucket.hits.front() {
                        if *ts < cutoff {
                            bucket.hits.pop_front();
                        } else {
                            break;
                        }
                    }

                    bucket
                        .hits
                        .push_back((now, Some(val.into_owned()), event.raw.clone()));

                    let distinct_count = bucket
                        .hits
                        .iter()
                        .filter_map(|(_, v, _)| v.as_deref())
                        .collect::<HashSet<_>>()
                        .len();

                    if distinct_count >= rule.threshold {
                        let first_seen = bucket.hits.front().map(|(t, _, _)| *t).unwrap_or(now);
                        let samples = take_tail_samples(&bucket.hits);

                        bucket.last_fired = Some(now);
                        bucket.hits.clear();

                        alerts.push(Alert {
                            rule_id: rule.spec.id.clone(),
                            rule_name: rule.spec.name.clone(),
                            severity: rule.spec.severity,
                            risk_score,
                            mitre: rule.spec.mitre.clone(),
                            group,
                            event_count: distinct_count,
                            first_seen,
                            last_seen: now,
                            summary: format!(
                                "{} triggered ({} distinct {} in {:?}) for {}",
                                rule.spec.name,
                                distinct_count,
                                distinct_field,
                                rule.window,
                                group_key
                            ),
                            samples,
                            created_at: Utc::now(),
                        });
                    }
                }
                RuleType::Sequence | RuleType::Heartbeat => {}
            }
        }

        alerts
    }

    /// Pre-populates `heartbeat` rules grouped by `host.name` using registered asset hostnames
    /// so devices that are already silent at startup still trigger `UC-10` after `window`.
    pub fn seed_heartbeats(&mut self, hostnames: &[String], now: DateTime<Utc>) -> usize {
        let mut seeded = 0usize;
        for rule in &self.rules {
            if rule.spec.rule_type != RuleType::Heartbeat {
                continue;
            }
            if rule.spec.group_by.as_slice() != ["host.name"] {
                continue;
            }
            for host in hostnames {
                let mut group = BTreeMap::new();
                group.insert("host.name".to_string(), host.clone());
                let group_key = format_group_key(&group);
                let state_key = (rule.spec.id.clone(), group_key);
                if let std::collections::hash_map::Entry::Vacant(e) = self.state.entry(state_key) {
                    e.insert(Bucket {
                        last_seen: Some(now),
                        last_activity: Some(now),
                        group,
                        ..Default::default()
                    });
                    seeded += 1;
                }
            }
        }
        seeded
    }

    /// Checks all `heartbeat` rules and fires alerts for tracked sources silent past `window`.
    pub fn check_heartbeats(&mut self, now: DateTime<Utc>) -> Vec<Alert> {
        let mut alerts = Vec::new();

        for rule in &self.rules {
            if rule.spec.rule_type != RuleType::Heartbeat {
                continue;
            }
            let window = ChronoDuration::from_std(rule.window).unwrap_or_default();
            let cooldown = ChronoDuration::from_std(rule.cooldown).unwrap_or_default();

            for ((rule_id, group_key), bucket) in &mut self.state {
                if rule_id != &rule.spec.id {
                    continue;
                }
                let Some(last_seen) = bucket.last_seen else {
                    continue;
                };
                if now.signed_duration_since(last_seen) < window {
                    continue;
                }
                if let Some(last_fired) = bucket.last_fired
                    && now.signed_duration_since(last_fired) < cooldown
                {
                    continue;
                }

                bucket.last_fired = Some(now);
                alerts.push(Alert {
                    rule_id: rule.spec.id.clone(),
                    rule_name: rule.spec.name.clone(),
                    severity: rule.spec.severity,
                    risk_score: calculate_risk_score(rule.spec.severity, None, false),
                    mitre: rule.spec.mitre.clone(),
                    group: bucket.group.clone(),
                    event_count: 1,
                    first_seen: last_seen,
                    last_seen: now,
                    summary: format!(
                        "{} triggered: {} silent for >{:?} (last seen {})",
                        rule.spec.name,
                        group_key,
                        rule.window,
                        last_seen.to_rfc3339()
                    ),
                    samples: vec![],
                    created_at: Utc::now(),
                });
            }
        }

        alerts
    }
}

fn prune_expired_buckets(
    rules: &[CompiledRule],
    state: &mut HashMap<(String, String), Bucket>,
    now: DateTime<Utc>,
) -> usize {
    let mut rule_meta: HashMap<&str, (RuleType, ChronoDuration)> = HashMap::with_capacity(rules.len());
    for r in rules {
        let ttl_std = r.window.max(r.cooldown);
        let ttl = ChronoDuration::from_std(ttl_std)
            .unwrap_or_else(|_| ChronoDuration::minutes(5))
            .max(ChronoDuration::minutes(1));
        rule_meta.insert(r.spec.id.as_str(), (r.spec.rule_type, ttl));
    }

    let before = state.len();
    state.retain(|(rule_id, _), bucket| {
        let Some(&(rule_type, ttl)) = rule_meta.get(rule_id.as_str()) else {
            return false;
        };
        // Never auto-evict heartbeat buckets: silence is the condition being monitored.
        if rule_type == RuleType::Heartbeat {
            return true;
        }
        let newest = bucket
            .last_activity
            .into_iter()
            .chain(bucket.last_fired)
            .max();
        match newest {
            Some(ts) => now.signed_duration_since(ts) <= ttl,
            None => false,
        }
    });
    before.saturating_sub(state.len())
}

fn ensure_bucket_capacity(
    rules: &[CompiledRule],
    state: &mut HashMap<(String, String), Bucket>,
    max_buckets: usize,
    now: DateTime<Utc>,
    incoming_key: &(String, String),
) {
    if state.contains_key(incoming_key) || state.len() < max_buckets {
        return;
    }

    prune_expired_buckets(rules, state, now);
    if state.len() < max_buckets {
        return;
    }

    // Still at cap under heavy flood: evict the stalest non-heartbeat bucket.
    let heartbeat_ids: HashSet<&str> = rules
        .iter()
        .filter(|r| r.spec.rule_type == RuleType::Heartbeat)
        .map(|r| r.spec.id.as_str())
        .collect();

    if let Some(victim) = state
        .iter()
        .filter(|((rid, _), _)| !heartbeat_ids.contains(rid.as_str()))
        .min_by_key(|(_, b)| b.last_activity.or(b.last_fired))
        .map(|(k, _)| k.clone())
    {
        state.remove(&victim);
    }
}

fn eval_sequence(
    rule: &CompiledRule,
    event: &Event,
    now: DateTime<Utc>,
    all_rules: &[CompiledRule],
    state: &mut HashMap<(String, String), Bucket>,
    max_buckets: usize,
) -> Option<Alert> {
    let matched_steps: Vec<usize> = rule
        .steps
        .iter()
        .enumerate()
        .filter_map(|(idx, step)| step.matches(event).then_some(idx))
        .collect();

    if matched_steps.is_empty() {
        return None;
    }

    let group = extract_group(event, &rule.spec.group_by);
    let group_key = format_group_key(&group);
    let state_key = (rule.spec.id.clone(), group_key.clone());
    ensure_bucket_capacity(all_rules, state, max_buckets, now, &state_key);
    let bucket = state.entry(state_key).or_default();
    bucket.last_activity = Some(now);

    let cooldown = ChronoDuration::from_std(rule.cooldown).unwrap_or_default();
    if let Some(last) = bucket.last_fired
        && now.signed_duration_since(last) < cooldown
    {
        return None;
    }

    if bucket.step_hits.len() < rule.steps.len() {
        bucket.step_hits.resize_with(rule.steps.len(), VecDeque::new);
    }

    let window = ChronoDuration::from_std(rule.window).unwrap_or_default();
    let cutoff = now - window;
    for queue in &mut bucket.step_hits {
        while let Some((ts, _)) = queue.front() {
            if *ts < cutoff {
                queue.pop_front();
            } else {
                break;
            }
        }
    }

    for idx in matched_steps {
        let predecessors_ready = (0..idx).all(|p| bucket.step_hits[p].len() >= rule.steps[p].min_count);
        if predecessors_ready {
            bucket.step_hits[idx].push_back((now, event.raw.clone()));
        }
    }

    let all_satisfied = rule
        .steps
        .iter()
        .enumerate()
        .all(|(idx, step)| bucket.step_hits[idx].len() >= step.min_count);

    if !all_satisfied {
        return None;
    }

    let first_seen = bucket.step_hits[0]
        .front()
        .map(|(t, _)| *t)
        .unwrap_or(now);
    let event_count: usize = bucket.step_hits.iter().map(VecDeque::len).sum();

    let mut samples = Vec::new();
    for q in &bucket.step_hits {
        if let Some((_, raw)) = q.back() {
            samples.push(raw.clone());
        }
    }

    bucket.last_fired = Some(now);
    for q in &mut bucket.step_hits {
        q.clear();
    }

    let risk_score = calculate_risk_score(
        rule.spec.severity,
        event.asset_criticality,
        event.threat_intel_match,
    );

    Some(Alert {
        rule_id: rule.spec.id.clone(),
        rule_name: rule.spec.name.clone(),
        severity: rule.spec.severity,
        risk_score,
        mitre: rule.spec.mitre.clone(),
        group,
        event_count,
        first_seen,
        last_seen: now,
        summary: format!(
            "{} triggered ({} correlated events in {:?}) for {}",
            rule.spec.name, event_count, rule.window, group_key
        ),
        samples,
        created_at: Utc::now(),
    })
}

fn take_tail_samples(hits: &VecDeque<(DateTime<Utc>, Option<String>, String)>) -> Vec<String> {
    hits.iter()
        .rev()
        .take(MAX_SAMPLES)
        .map(|(_, _, raw)| raw.clone())
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect()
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
        assert!(engine.evaluate(&ev).is_empty());
    }

    #[test]
    fn sequence_rule_detects_bruteforce_then_success() {
        let yaml = r#"
id: UC-02
name: Brute Force Followed by Success
severity: critical
mitre: [T1110, T1078]
type: sequence
group_by: [src.ip, host.name]
window: 10m
steps:
  - filter:
      event.category: authentication
      event.outcome: failure
    min_count: 3
  - filter:
      event.category: authentication
      event.outcome: success
    min_count: 1
"#;
        let spec: RuleSpec = serde_yaml::from_str(yaml).unwrap();
        let mut engine = Engine::new(vec![spec]).unwrap();

        let mut fail = Event::from_raw(&RawLog::new(None, "Failed password"));
        fail.category = Category::Authentication;
        fail.outcome = Outcome::Failure;
        fail.src_ip = Some("203.0.113.7".parse().unwrap());
        fail.host_name = Some("app-srv-01".to_string());

        let mut ok = fail.clone();
        ok.outcome = Outcome::Success;
        ok.raw = "Accepted password".to_string();

        assert!(engine.evaluate(&ok).is_empty());
        assert!(engine.evaluate(&fail).is_empty());
        assert!(engine.evaluate(&fail).is_empty());
        assert!(engine.evaluate(&fail).is_empty());
        let fired = engine.evaluate(&ok);
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].rule_id, "UC-02");
        assert_eq!(fired[0].event_count, 4);
    }

    #[test]
    fn distinct_rule_detects_port_scan() {
        let yaml = r#"
id: UC-05
name: Port Scan
severity: medium
mitre: [T1046]
type: distinct
group_by: [src.ip]
distinct_field: dst.port
threshold: 3
window: 2m
filter:
  event.category: network
"#;
        let spec: RuleSpec = serde_yaml::from_str(yaml).unwrap();
        let mut engine = Engine::new(vec![spec]).unwrap();

        let mut ev = Event::from_raw(&RawLog::new(None, "fw drop"));
        ev.category = Category::Network;
        ev.src_ip = Some("10.10.2.99".parse().unwrap());
        ev.dst_port = Some(22);
        assert!(engine.evaluate(&ev).is_empty());
        assert!(engine.evaluate(&ev).is_empty());
        ev.dst_port = Some(80);
        assert!(engine.evaluate(&ev).is_empty());
        ev.dst_port = Some(3306);
        let fired = engine.evaluate(&ev);
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].event_count, 3);
    }

    #[test]
    fn heartbeat_rule_detects_silent_host() {
        let yaml = r#"
id: UC-10
name: Silent Log Source
severity: high
mitre: [T1070]
type: heartbeat
group_by: [host.name]
window: 10m
cooldown: 30m
filter:
  source.type: [mikrotik, cisco, linux]
"#;
        let spec: RuleSpec = serde_yaml::from_str(yaml).unwrap();
        let mut engine = Engine::new(vec![spec]).unwrap();

        let t0 = Utc::now();
        let mut ev = Event::from_raw(&RawLog::new(None, "heartbeat"));
        ev.timestamp = t0;
        ev.source_type = SourceType::Mikrotik;
        ev.host_name = Some("core-rtr".to_string());
        assert!(engine.evaluate(&ev).is_empty());

        assert!(engine.check_heartbeats(t0 + ChronoDuration::minutes(5)).is_empty());
        let fired = engine.check_heartbeats(t0 + ChronoDuration::minutes(12));
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].rule_id, "UC-10");
    }

    #[test]
    fn mikrotik_non_mgmt_rule_only_fires_on_successful_external_login() {
        let yaml = r#"
id: UC-03B
name: MikroTik Admin Login Outside Management Subnet
severity: high
mitre: [T1078]
type: match
group_by: [src.ip, host.name]
cooldown: 15m
filter:
  source.type: mikrotik
  event.category: authentication
  event.outcome: success
  src.ip|not_cidr:
    - 10.0.0.0/8
    - 172.16.0.0/12
    - 192.168.0.0/16
"#;
        let spec: RuleSpec = serde_yaml::from_str(yaml).unwrap();
        let mut engine = Engine::new(vec![spec]).unwrap();

        let mut fail_ext = Event::from_raw(&RawLog::new(None, "login failure"));
        fail_ext.source_type = SourceType::Mikrotik;
        fail_ext.category = Category::Authentication;
        fail_ext.outcome = Outcome::Failure;
        fail_ext.src_ip = Some("198.51.100.88".parse().unwrap());
        fail_ext.host_name = Some("core-rtr".to_string());
        assert!(engine.evaluate(&fail_ext).is_empty());

        let mut ok_mgmt = fail_ext.clone();
        ok_mgmt.outcome = Outcome::Success;
        ok_mgmt.src_ip = Some("10.10.50.12".parse().unwrap());
        assert!(engine.evaluate(&ok_mgmt).is_empty());

        let mut ok_ext = fail_ext;
        ok_ext.outcome = Outcome::Success;
        ok_ext.src_ip = Some("198.51.100.90".parse().unwrap());
        let fired = engine.evaluate(&ok_ext);
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].rule_id, "UC-03B");
    }

    #[test]
    fn prunes_expired_buckets_and_enforces_max_bucket_cap() {
        let thresh_yaml = r#"
id: UC-01
name: SSH Brute Force
severity: high
type: threshold
group_by: [src.ip]
threshold: 5
window: 2m
cooldown: 2m
filter:
  source.type: linux
  event.category: authentication
  event.outcome: failure
"#;
        let hb_yaml = r#"
id: UC-10
name: Silent Source
severity: high
type: heartbeat
group_by: [host.name]
window: 10m
cooldown: 10m
filter:
  source.type: linux
"#;
        let specs = vec![
            serde_yaml::from_str(thresh_yaml).unwrap(),
            serde_yaml::from_str(hb_yaml).unwrap(),
        ];
        let mut engine = Engine::with_max_buckets(specs, 20).unwrap();

        let t0 = Utc::now();
        for i in 1..=35u8 {
            let mut ev = Event::from_raw(&RawLog::new(None, "Failed password"));
            ev.timestamp = t0 + ChronoDuration::seconds(i64::from(i));
            ev.source_type = SourceType::Linux;
            ev.category = Category::Authentication;
            ev.outcome = Outcome::Failure;
            ev.host_name = Some("web-01".to_string());
            ev.src_ip = Some(format!("203.0.113.{i}").parse().unwrap());
            let _ = engine.evaluate(&ev);
        }

        // Total buckets must stay bounded by max_buckets (20) despite 35 unique attacker IPs.
        assert!(engine.bucket_count() <= 20);

        // After TTL elapses, non-heartbeat buckets are pruned while heartbeat bucket stays tracked.
        let evicted = engine.prune_expired(t0 + ChronoDuration::minutes(10));
        assert!(evicted > 0);
        assert_eq!(engine.bucket_count(), 1);
    }

    #[test]
    fn seeded_heartbeat_fires_even_when_host_never_sends_a_log() {
        let yaml = r#"
id: UC-10
name: Silent Log Source
severity: high
mitre: [T1070]
type: heartbeat
group_by: [host.name]
window: 15m
cooldown: 30m
filter:
  source.type: [mikrotik, cisco, linux]
"#;
        let spec: RuleSpec = serde_yaml::from_str(yaml).unwrap();
        let mut engine = Engine::new(vec![spec]).unwrap();

        let t0 = Utc::now();
        let seeded = engine.seed_heartbeats(&["core-rtr".to_string()], t0);
        assert_eq!(seeded, 1);

        assert!(engine.check_heartbeats(t0 + ChronoDuration::minutes(10)).is_empty());
        let fired = engine.check_heartbeats(t0 + ChronoDuration::minutes(16));
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].rule_id, "UC-10");
        assert_eq!(fired[0].group.get("host.name").map(String::as_str), Some("core-rtr"));
    }
}
