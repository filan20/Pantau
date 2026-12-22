use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ipnet::IpNet;
use pantau_core::{Event, Severity};
use regex::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RuleError {
    #[error("failed to read rules path {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse YAML rule {path}: {source}")]
    Yaml {
        path: PathBuf,
        #[source]
        source: serde_yaml::Error,
    },
    #[error("invalid rule `{id}`: {message}")]
    Invalid { id: String, message: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleType {
    Match,
    Threshold,
    Distinct,
    Sequence,
    Heartbeat,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum FilterValue {
    Single(String),
    Many(Vec<String>),
}

impl FilterValue {
    fn as_slice(&self) -> Vec<&str> {
        match self {
            FilterValue::Single(s) => vec![s.as_str()],
            FilterValue::Many(v) => v.iter().map(String::as_str).collect(),
        }
    }
}

/// One stage inside a `sequence` rule.
#[derive(Debug, Clone, Deserialize)]
pub struct SequenceStepSpec {
    pub filter: BTreeMap<String, FilterValue>,
    #[serde(default = "default_min_count")]
    pub min_count: usize,
}

fn default_min_count() -> usize {
    1
}

/// Raw YAML specification of a detection rule.
#[derive(Debug, Clone, Deserialize)]
pub struct RuleSpec {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub severity: Severity,
    #[serde(default)]
    pub mitre: Vec<String>,
    #[serde(rename = "type")]
    pub rule_type: RuleType,
    #[serde(default)]
    pub group_by: Vec<String>,
    #[serde(default)]
    pub threshold: Option<usize>,
    #[serde(default)]
    pub distinct_field: Option<String>,
    #[serde(default, with = "humantime_serde")]
    pub window: Option<Duration>,
    #[serde(default, with = "humantime_serde")]
    pub cooldown: Option<Duration>,
    #[serde(default)]
    pub filter: BTreeMap<String, FilterValue>,
    #[serde(default)]
    pub steps: Vec<SequenceStepSpec>,
}

/// Summary DTO suitable for CLI and REST API listings.
#[derive(Debug, Clone, Serialize)]
pub struct RuleSummary {
    pub id: String,
    pub name: String,
    pub description: String,
    pub severity: Severity,
    pub rule_type: RuleType,
    pub mitre: Vec<String>,
}

impl From<&RuleSpec> for RuleSummary {
    fn from(spec: &RuleSpec) -> Self {
        Self {
            id: spec.id.clone(),
            name: spec.name.clone(),
            description: spec.description.clone(),
            severity: spec.severity,
            rule_type: spec.rule_type,
            mitre: spec.mitre.clone(),
        }
    }
}

#[derive(Debug)]
pub(crate) enum Predicate {
    Equals(Vec<String>),
    Contains(Vec<String>),
    Regex(Vec<Regex>),
    Cidr(Vec<IpNet>),
    NotCidr(Vec<IpNet>),
}

#[derive(Debug)]
pub(crate) struct Condition {
    pub field: String,
    pub predicate: Predicate,
}

impl Condition {
    pub fn matches(&self, event: &Event) -> bool {
        let Some(val) = event.field(&self.field) else {
            return false;
        };
        let val = val.as_ref();
        match &self.predicate {
            Predicate::Equals(expected) => expected.iter().any(|e| val.eq_ignore_ascii_case(e)),
            Predicate::Contains(needles) => {
                let lower = val.to_ascii_lowercase();
                needles
                    .iter()
                    .any(|n| lower.contains(&n.to_ascii_lowercase()))
            }
            Predicate::Regex(patterns) => patterns.iter().any(|re| re.is_match(val)),
            Predicate::Cidr(nets) => val
                .parse::<IpAddr>()
                .map(|ip| nets.iter().any(|n| n.contains(&ip)))
                .unwrap_or(false),
            Predicate::NotCidr(nets) => val
                .parse::<IpAddr>()
                .map(|ip| !nets.iter().any(|n| n.contains(&ip)))
                .unwrap_or(false),
        }
    }
}

#[derive(Debug)]
pub(crate) struct CompiledStep {
    pub conditions: Vec<Condition>,
    pub min_count: usize,
}

impl CompiledStep {
    pub fn matches(&self, event: &Event) -> bool {
        self.conditions.iter().all(|c| c.matches(event))
    }
}

#[derive(Debug)]
pub(crate) struct CompiledRule {
    pub spec: RuleSpec,
    pub conditions: Vec<Condition>,
    pub steps: Vec<CompiledStep>,
    pub threshold: usize,
    pub distinct_field: Option<String>,
    pub window: Duration,
    pub cooldown: Duration,
}

fn compile_filter(
    id: &str,
    filter: &BTreeMap<String, FilterValue>,
) -> Result<Vec<Condition>, RuleError> {
    let mut conditions = Vec::with_capacity(filter.len());
    for (raw_key, raw_val) in filter {
        let (field, op) = match raw_key.split_once('|') {
            Some((f, o)) => (f, o),
            None => (raw_key.as_str(), "eq"),
        };

        if !Event::is_known_field(field) {
            return Err(RuleError::Invalid {
                id: id.to_string(),
                message: format!("unknown filter field `{field}`"),
            });
        }

        let values = raw_val.as_slice();
        let predicate = match op {
            "eq" => Predicate::Equals(values.into_iter().map(str::to_string).collect()),
            "contains" => Predicate::Contains(values.into_iter().map(str::to_string).collect()),
            "regex" => {
                let mut compiled = Vec::with_capacity(values.len());
                for pat in values {
                    let re = Regex::new(pat).map_err(|e| RuleError::Invalid {
                        id: id.to_string(),
                        message: format!("invalid regex `{pat}` on `{field}`: {e}"),
                    })?;
                    compiled.push(re);
                }
                Predicate::Regex(compiled)
            }
            "cidr" | "not_cidr" => {
                let mut nets = Vec::with_capacity(values.len());
                for cidr in values {
                    let net: IpNet = cidr.parse().map_err(|e| RuleError::Invalid {
                        id: id.to_string(),
                        message: format!("invalid CIDR `{cidr}` on `{field}`: {e}"),
                    })?;
                    nets.push(net);
                }
                if op == "cidr" {
                    Predicate::Cidr(nets)
                } else {
                    Predicate::NotCidr(nets)
                }
            }
            other => {
                return Err(RuleError::Invalid {
                    id: id.to_string(),
                    message: format!("unsupported filter operator `{other}`"),
                });
            }
        };

        conditions.push(Condition {
            field: field.to_string(),
            predicate,
        });
    }
    Ok(conditions)
}

impl CompiledRule {
    pub fn compile(spec: RuleSpec) -> Result<Self, RuleError> {
        let id = spec.id.clone();

        for field in &spec.group_by {
            if !Event::is_known_field(field) {
                return Err(RuleError::Invalid {
                    id,
                    message: format!("unknown group_by field `{field}`"),
                });
            }
        }

        let conditions = if spec.rule_type == RuleType::Sequence {
            Vec::new()
        } else {
            if spec.filter.is_empty() && spec.rule_type != RuleType::Heartbeat {
                return Err(RuleError::Invalid {
                    id,
                    message: "filter cannot be empty".to_string(),
                });
            }
            compile_filter(&id, &spec.filter)?
        };

        let mut steps = Vec::new();
        let (threshold, distinct_field, window) = match spec.rule_type {
            RuleType::Match => (1, None, Duration::from_secs(0)),
            RuleType::Threshold => {
                let threshold = spec.threshold.unwrap_or(0);
                if threshold < 2 {
                    return Err(RuleError::Invalid {
                        id,
                        message: "threshold rule requires `threshold >= 2`".to_string(),
                    });
                }
                let window = spec.window.ok_or_else(|| RuleError::Invalid {
                    id: id.clone(),
                    message: "threshold rule requires `window`".to_string(),
                })?;
                (threshold, None, window)
            }
            RuleType::Distinct => {
                let threshold = spec.threshold.unwrap_or(0);
                if threshold < 2 {
                    return Err(RuleError::Invalid {
                        id,
                        message: "distinct rule requires `threshold >= 2`".to_string(),
                    });
                }
                let field = spec.distinct_field.clone().ok_or_else(|| RuleError::Invalid {
                    id: id.clone(),
                    message: "distinct rule requires `distinct_field`".to_string(),
                })?;
                if !Event::is_known_field(&field) {
                    return Err(RuleError::Invalid {
                        id,
                        message: format!("unknown distinct_field `{field}`"),
                    });
                }
                let window = spec.window.ok_or_else(|| RuleError::Invalid {
                    id: id.clone(),
                    message: "distinct rule requires `window`".to_string(),
                })?;
                (threshold, Some(field), window)
            }
            RuleType::Sequence => {
                if spec.steps.len() < 2 {
                    return Err(RuleError::Invalid {
                        id,
                        message: "sequence rule requires at least 2 `steps`".to_string(),
                    });
                }
                for step in &spec.steps {
                    if step.filter.is_empty() {
                        return Err(RuleError::Invalid {
                            id: id.clone(),
                            message: "sequence step filter cannot be empty".to_string(),
                        });
                    }
                    steps.push(CompiledStep {
                        conditions: compile_filter(&id, &step.filter)?,
                        min_count: step.min_count.max(1),
                    });
                }
                let window = spec.window.ok_or_else(|| RuleError::Invalid {
                    id: id.clone(),
                    message: "sequence rule requires `window`".to_string(),
                })?;
                (1, None, window)
            }
            RuleType::Heartbeat => {
                let window = spec.window.ok_or_else(|| RuleError::Invalid {
                    id: id.clone(),
                    message: "heartbeat rule requires `window` (silence threshold)".to_string(),
                })?;
                (1, None, window)
            }
        };

        let cooldown = spec.cooldown.unwrap_or(Duration::from_secs(300));

        Ok(Self {
            spec,
            conditions,
            steps,
            threshold,
            distinct_field,
            window,
            cooldown,
        })
    }

    pub fn matches(&self, event: &Event) -> bool {
        self.conditions.iter().all(|c| c.matches(event))
    }
}

/// Loads all `.yaml` and `.yml` rule files from `dir` in sorted order.
pub fn load_rules_dir(dir: &Path) -> Result<Vec<RuleSpec>, RuleError> {
    let entries = fs::read_dir(dir).map_err(|source| RuleError::Io {
        path: dir.to_path_buf(),
        source,
    })?;

    let mut files = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| RuleError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
        let path = entry.path();
        if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml"))
        {
            files.push(path);
        }
    }
    files.sort();

    let mut rules = Vec::with_capacity(files.len());
    for path in files {
        let content = fs::read_to_string(&path).map_err(|source| RuleError::Io {
            path: path.clone(),
            source,
        })?;
        let spec: RuleSpec =
            serde_yaml::from_str(&content).map_err(|source| RuleError::Yaml { path, source })?;
        rules.push(spec);
    }
    Ok(rules)
}
