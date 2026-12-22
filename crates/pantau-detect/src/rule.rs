use std::collections::BTreeMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ipnet::IpNet;
use pantau_core::{Event, Severity};
use regex::Regex;
use serde::Deserialize;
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleType {
    Match,
    Threshold,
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
    #[serde(default, with = "humantime_serde")]
    pub window: Option<Duration>,
    #[serde(default, with = "humantime_serde")]
    pub cooldown: Option<Duration>,
    #[serde(default)]
    pub filter: BTreeMap<String, FilterValue>,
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
pub(crate) struct CompiledRule {
    pub spec: RuleSpec,
    pub conditions: Vec<Condition>,
    pub threshold: usize,
    pub window: Duration,
    pub cooldown: Duration,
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

        if spec.filter.is_empty() {
            return Err(RuleError::Invalid {
                id,
                message: "filter cannot be empty".to_string(),
            });
        }

        let mut conditions = Vec::with_capacity(spec.filter.len());
        for (raw_key, raw_val) in &spec.filter {
            let (field, op) = match raw_key.split_once('|') {
                Some((f, o)) => (f, o),
                None => (raw_key.as_str(), "eq"),
            };

            if !Event::is_known_field(field) {
                return Err(RuleError::Invalid {
                    id,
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
                            id: id.clone(),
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
                            id: id.clone(),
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
                        id,
                        message: format!("unsupported filter operator `{other}`"),
                    });
                }
            };

            conditions.push(Condition {
                field: field.to_string(),
                predicate,
            });
        }

        let (threshold, window) = match spec.rule_type {
            RuleType::Match => (1, Duration::from_secs(0)),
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
                (threshold, window)
            }
        };

        let cooldown = spec.cooldown.unwrap_or(Duration::from_secs(300));

        Ok(Self {
            spec,
            conditions,
            threshold,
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
