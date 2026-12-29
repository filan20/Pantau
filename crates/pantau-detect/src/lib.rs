//! Streaming detection engine supporting YAML `match` and `threshold` rules.

mod engine;
mod rule;

pub use engine::{DEFAULT_MAX_BUCKETS, Engine};
pub use rule::{RuleError, RuleSpec, RuleSummary, RuleType, load_rules_dir};
