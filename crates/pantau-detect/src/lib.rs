//! Streaming detection engine supporting YAML `match` and `threshold` rules.

mod engine;
mod rule;

pub use engine::Engine;
pub use rule::{RuleError, RuleSpec, RuleType, load_rules_dir};
