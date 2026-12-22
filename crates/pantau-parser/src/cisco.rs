use std::sync::LazyLock;

use pantau_core::{Category, Event, Outcome, SourceType};
use regex::Regex;

static CISCO_CONFIG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"%SYS-5-CONFIG_I:\s+Configured\s+from\s+\S+\s+by\s+(\S+)\s+on\s+(\S+)(?:\s+\(([^)]+)\))?")
        .expect("valid cisco config regex")
});

static CISCO_LOGIN_FAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"%SEC_LOGIN-4-LOGIN_FAILED:.*\[user:\s*([^\]]*)\].*\[Source:\s*([^\]]+)\]")
        .expect("valid cisco login fail regex")
});

static CISCO_LOGIN_OK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"%SEC_LOGIN-5-LOGIN_SUCCESS:.*\[user:\s*([^\]]+)\].*\[Source:\s*([^\]]+)\]")
        .expect("valid cisco login ok regex")
});

/// Parses Cisco IOS syslog messages for config changes and authentication.
pub fn try_parse(body: &str, event: &mut Event) -> bool {
    if !body.contains('%') {
        return false;
    }

    if let Some(caps) = CISCO_CONFIG_RE.captures(body) {
        event.source_type = SourceType::Cisco;
        event.category = Category::Configuration;
        event.action = Some("config_change".to_string());
        event.outcome = Outcome::Success;
        event.user_name = Some(caps[1].to_string());
        event.service = Some(caps[2].to_string());
        event.src_ip = caps.get(3).and_then(|m| m.as_str().parse().ok());
        return true;
    }

    if let Some(caps) = CISCO_LOGIN_FAIL_RE.captures(body) {
        event.source_type = SourceType::Cisco;
        event.category = Category::Authentication;
        event.action = Some("router_login".to_string());
        event.outcome = Outcome::Failure;
        let user = caps[1].trim();
        if !user.is_empty() {
            event.user_name = Some(user.to_string());
        }
        event.src_ip = caps[2].trim().parse().ok();
        return true;
    }

    if let Some(caps) = CISCO_LOGIN_OK_RE.captures(body) {
        event.source_type = SourceType::Cisco;
        event.category = Category::Authentication;
        event.action = Some("router_login".to_string());
        event.outcome = Outcome::Success;
        event.user_name = Some(caps[1].trim().to_string());
        event.src_ip = caps[2].trim().parse().ok();
        return true;
    }

    false
}
