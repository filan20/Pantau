use std::sync::LazyLock;

use pantau_core::{Category, Event, Outcome, SourceType};
use regex::Regex;

static MT_LOGIN_FAIL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"login\s+failure\s+for\s+user\s+(\S+)\s+from\s+(\S+)\s+via\s+(\S+)")
        .expect("valid mikrotik login fail regex")
});

static MT_LOGIN_OK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"user\s+(\S+)\s+logged\s+in\s+from\s+(\S+)\s+via\s+(\S+)")
        .expect("valid mikrotik login ok regex")
});

static MT_FW_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"in:\S+\s+out:\S+,\s+.*proto\s+([A-Za-z0-9]+)(?:\s+\([^)]*\))?,\s+([0-9a-fA-F.:]+):(\d+)->([0-9a-fA-F.:]+):(\d+)",
    )
    .expect("valid mikrotik firewall regex")
});

static MT_CONFIG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:changed|added|removed)\s+by\s+(\S+)").expect("valid mikrotik config regex")
});

static MT_ROGUE_DHCP_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"detected\s+unknown\s+dhcp\s+server").expect("valid mikrotik dhcp regex")
});

/// Parses MikroTik RouterOS syslog lines (auth, firewall, config, DHCP alert).
pub fn try_parse(body: &str, event: &mut Event) -> bool {
    let app = event.app.as_deref().unwrap_or("");
    let looks_mikrotik = app.contains(',')
        || app.starts_with("system")
        || app.starts_with("firewall")
        || app.starts_with("dhcp")
        || body.contains("via winbox");

    if let Some(caps) = MT_LOGIN_FAIL_RE.captures(body) {
        event.source_type = SourceType::Mikrotik;
        event.category = Category::Authentication;
        event.action = Some("router_login".to_string());
        event.outcome = Outcome::Failure;
        event.user_name = Some(caps[1].to_string());
        event.src_ip = caps[2].parse().ok();
        event.service = Some(caps[3].to_ascii_lowercase());
        return true;
    }

    if let Some(caps) = MT_LOGIN_OK_RE.captures(body) {
        event.source_type = SourceType::Mikrotik;
        event.category = Category::Authentication;
        event.action = Some("router_login".to_string());
        event.outcome = Outcome::Success;
        event.user_name = Some(caps[1].to_string());
        event.src_ip = caps[2].parse().ok();
        event.service = Some(caps[3].to_ascii_lowercase());
        return true;
    }

    if let Some(caps) = MT_FW_RE.captures(body) {
        event.source_type = SourceType::Mikrotik;
        event.category = Category::Network;
        event.action = Some("firewall_event".to_string());
        event.outcome = Outcome::Success;
        event.protocol = Some(caps[1].to_ascii_lowercase());
        event.src_ip = caps[2].parse().ok();
        event.src_port = caps[3].parse().ok();
        event.dst_ip = caps[4].parse().ok();
        event.dst_port = caps[5].parse().ok();
        return true;
    }

    if looks_mikrotik && MT_ROGUE_DHCP_RE.is_match(body) {
        event.source_type = SourceType::Mikrotik;
        event.category = Category::Network;
        event.action = Some("rogue_dhcp".to_string());
        event.outcome = Outcome::Failure;
        return true;
    }

    if looks_mikrotik
        && let Some(caps) = MT_CONFIG_RE.captures(body)
    {
        event.source_type = SourceType::Mikrotik;
        event.category = Category::Configuration;
        event.action = Some("config_change".to_string());
        event.outcome = Outcome::Success;
        event.user_name = Some(caps[1].to_string());
        return true;
    }

    false
}
