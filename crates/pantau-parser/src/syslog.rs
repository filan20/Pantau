use std::sync::LazyLock;

use chrono::{DateTime, Datelike, Duration, FixedOffset, NaiveDateTime, TimeZone, Utc};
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

/// Extracts the syslog header if present using UTC for RFC 3164 timestamps.
#[allow(dead_code)]
pub fn extract_header<'a>(line: &'a str, event: &mut Event) -> &'a str {
    extract_header_with_offset(line, event, FixedOffset::east_opt(0).expect("UTC offset"))
}

/// Extracts the syslog header if present, interpreting RFC 3164 timestamps
/// (which omit year and timezone) using `default_offset` and handling
/// New Year rollover relative to `event.ingest_time`.
pub fn extract_header_with_offset<'a>(
    line: &'a str,
    event: &mut Event,
    default_offset: FixedOffset,
) -> &'a str {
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
        if let Some(ts) = parse_rfc3164_ts(&caps[1], event.ingest_time, default_offset) {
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

fn parse_rfc3164_ts(
    raw: &str,
    reference: DateTime<Utc>,
    default_offset: FixedOffset,
) -> Option<DateTime<Utc>> {
    // Normalize double space for single-digit day (`Dec  5 09:00:00`).
    let normalized = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let ref_local = reference.with_timezone(&default_offset);
    let base_year = ref_local.year();

    let parse_with_year = |year: i32| -> Option<DateTime<Utc>> {
        let with_year = format!("{year} {normalized}");
        let naive = NaiveDateTime::parse_from_str(&with_year, "%Y %b %e %H:%M:%S").ok()?;
        default_offset
            .from_local_datetime(&naive)
            .single()
            .map(|dt| dt.with_timezone(&Utc))
    };

    let candidate = parse_with_year(base_year)?;
    let delta = candidate.signed_duration_since(reference);

    // Handle New Year boundary:
    // - Dec 31 log arriving on Jan 1 appears ~1 year in the future -> roll back 1 year.
    // - Jan 1 log arriving on Dec 31 (clock skew) appears ~1 year in the past -> roll forward 1 year.
    if delta > Duration::hours(24)
        && let Some(prev) = parse_with_year(base_year - 1)
    {
        return Some(prev);
    }
    if delta < -Duration::days(330)
        && let Some(next) = parse_with_year(base_year + 1)
    {
        return Some(next);
    }

    Some(candidate)
}
