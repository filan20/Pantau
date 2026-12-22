use std::sync::LazyLock;

use chrono::{DateTime, Datelike, NaiveDateTime, Utc};
use pantau_core::Event;
use regex::Regex;

// RFC 5424: <PRI>1 TIMESTAMP HOST APP PROCID MSGID SD MSG
static RFC5424_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:<\d{1,3}>)?1\s+(\S+)\s+(\S+)\s+(\S+)\s+\S+\s+\S+\s+(?:\[[^\]]*\]|-)\s*(.*)$",
    )
    .expect("valid rfc5424 regex")
});

// RFC 3164: <PRI>Mon DD HH:MM:SS HOST [APP[PID]:] MSG
static RFC3164_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:<\d{1,3}>)?([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)$",
    )
    .expect("valid rfc3164 regex")
});

// Standard syslog tag before colon, e.g. `sshd[1234]: ` or `system,error,critical: `
static TAG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([A-Za-z0-9_.,/\-]+?)(?:\[\d+\])?:\s+(.*)$").expect("valid tag regex")
});

/// Extracts the syslog header if present, updates `event` metadata and returns
/// the remaining message body.
pub fn extract_header<'a>(line: &'a str, event: &mut Event) -> &'a str {
    let trimmed = line.trim();

    if let Some(caps) = RFC5424_RE.captures(trimmed) {
        if let Ok(ts) = DateTime::parse_from_rfc3339(&caps[1]) {
            event.timestamp = ts.with_timezone(&Utc);
        }
        if &caps[2] != "-" {
            event.host_name = Some(caps[2].to_string());
        }
        if &caps[3] != "-" {
            event.app = Some(caps[3].to_string());
        }
        let body = caps.get(4).map(|m| m.as_str()).unwrap_or("");
        event.message = body.to_string();
        return body;
    }

    if let Some(caps) = RFC3164_RE.captures(trimmed) {
        if let Some(ts) = parse_rfc3164_ts(&caps[1], event.ingest_time) {
            event.timestamp = ts;
        }
        event.host_name = Some(caps[2].to_string());
        let rest = caps.get(3).map(|m| m.as_str()).unwrap_or("");

        // Cisco messages start with `%FACILITY-...:` which should remain in the body.
        if !rest.starts_with('%')
            && let Some(tag_caps) = TAG_RE.captures(rest)
        {
            event.app = Some(tag_caps[1].to_string());
            let body = tag_caps.get(2).map(|m| m.as_str()).unwrap_or("");
            event.message = body.to_string();
            return body;
        }

        event.message = rest.to_string();
        return rest;
    }

    // Bare line with a `<PRI>` prefix only.
    if let Some(rest) = trimmed.strip_prefix('<')
        && let Some((_, after)) = rest.split_once('>')
    {
        event.message = after.trim().to_string();
        return after.trim();
    }

    event.message = trimmed.to_string();
    trimmed
}

fn parse_rfc3164_ts(raw: &str, reference: DateTime<Utc>) -> Option<DateTime<Utc>> {
    // Normalize double space for single-digit day (`Dec  5 09:00:00`).
    let normalized = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let with_year = format!("{} {}", reference.year(), normalized);
    NaiveDateTime::parse_from_str(&with_year, "%Y %b %e %H:%M:%S")
        .ok()
        .map(|dt| DateTime::<Utc>::from_naive_utc_and_offset(dt, Utc))
}
