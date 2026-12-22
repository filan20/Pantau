use std::sync::LazyLock;

use chrono::{DateTime, Utc};
use pantau_core::{Category, Event, Outcome, SourceType};
use regex::Regex;

// Nginx / Apache combined log format:
// 198.51.100.77 - user [22/Dec/2026:09:14:22 +0700] "GET /path HTTP/1.1" 200 4512 "ref" "ua"
static COMBINED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^(\S+)\s+\S+\s+(\S+)\s+\[([^\]]+)\]\s+"([A-Z]+)\s+(\S+)(?:\s+HTTP/[^"]+)?"\s+(\d{3})\s+(?:\d+|-)(?:\s+"[^"]*"\s+"([^"]*)")?"#,
    )
    .expect("valid combined web log regex")
});

/// Parses Nginx and Apache combined access logs.
pub fn try_parse(line: &str, event: &mut Event) -> bool {
    let Some(caps) = COMBINED_RE.captures(line.trim()) else {
        return false;
    };

    let Ok(src_ip) = caps[1].parse() else {
        return false;
    };

    event.source_type = SourceType::Web;
    event.category = Category::Web;
    event.action = Some("http_request".to_string());
    event.src_ip = Some(src_ip);

    if &caps[2] != "-" {
        event.user_name = Some(caps[2].to_string());
    }
    if let Ok(ts) = DateTime::parse_from_str(&caps[3], "%d/%b/%Y:%H:%M:%S %z") {
        event.timestamp = ts.with_timezone(&Utc);
    }

    event.http_method = Some(caps[4].to_string());
    event.http_path = Some(caps[5].to_string());

    if let Ok(status) = caps[6].parse::<u16>() {
        event.http_status = Some(status);
        event.outcome = if status < 400 {
            Outcome::Success
        } else {
            Outcome::Failure
        };
    }

    if let Some(ua) = caps.get(7)
        && !ua.as_str().is_empty()
        && ua.as_str() != "-"
    {
        event.user_agent = Some(ua.as_str().to_string());
    }

    event.message = format!("{} {} -> {}", &caps[4], &caps[5], &caps[6]);
    true
}
