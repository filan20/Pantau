//! Parsers that turn raw syslog and web access logs into normalized `Event`s.

mod cisco;
mod linux;
mod mikrotik;
mod syslog;
mod web;

use chrono::FixedOffset;
use pantau_core::{Event, RawLog};

/// Parses a UTC offset specification such as `"UTC"`, `"Z"`, `"+07:00"`, `"-05:00"`, or `"+0700"`.
pub fn parse_utc_offset(spec: &str) -> Result<FixedOffset, String> {
    let s = spec.trim();
    if s.eq_ignore_ascii_case("UTC") || s.eq_ignore_ascii_case("Z") {
        return FixedOffset::east_opt(0).ok_or_else(|| "invalid UTC offset".to_string());
    }

    let (sign, rest) = if let Some(r) = s.strip_prefix('+') {
        (1i32, r)
    } else if let Some(r) = s.strip_prefix('-') {
        (-1i32, r)
    } else {
        return Err(format!(
            "invalid timezone offset `{spec}`: expected `UTC`, `Z`, or `±HH:MM`"
        ));
    };

    let (h_str, m_str) = if let Some((h, m)) = rest.split_once(':') {
        (h, m)
    } else if rest.len() == 4 {
        rest.split_at(2)
    } else {
        return Err(format!(
            "invalid timezone offset `{spec}`: expected `±HH:MM` or `±HHMM`"
        ));
    };

    let hours: i32 = h_str
        .parse()
        .map_err(|_| format!("invalid timezone hours in `{spec}`"))?;
    let mins: i32 = m_str
        .parse()
        .map_err(|_| format!("invalid timezone minutes in `{spec}`"))?;

    if !(0..=14).contains(&hours) || !(0..=59).contains(&mins) {
        return Err(format!("timezone offset `{spec}` out of range"));
    }

    let total_secs = sign * (hours * 3600 + mins * 60);
    FixedOffset::east_opt(total_secs)
        .ok_or_else(|| format!("timezone offset `{spec}` out of valid FixedOffset range"))
}

/// Parses a `RawLog` into a normalized `Event`, assuming UTC for RFC 3164 timestamps.
///
/// If no specialized parser recognizes the log format, the syslog header (if
/// present) is still extracted and the event is returned with `SourceType::Unknown`.
pub fn parse(raw: &RawLog) -> Event {
    parse_with_offset(raw, FixedOffset::east_opt(0).expect("valid UTC offset"))
}

/// Parses a `RawLog` into a normalized `Event`, interpreting RFC 3164 timestamps
/// (which omit timezone) with `default_offset`.
pub fn parse_with_offset(raw: &RawLog, default_offset: FixedOffset) -> Event {
    let mut event = Event::from_raw(raw);

    // Try web access log directly first (often shipped without a syslog header).
    if web::try_parse(&raw.data, &mut event) {
        return event;
    }

    // Strip RFC 3164 / RFC 5424 syslog envelope if present.
    let body = syslog::extract_header_with_offset(&raw.data, &mut event, default_offset);

    // Try specialized parsers in order of specificity.
    if web::try_parse(body, &mut event) {
        return event;
    }
    if cisco::try_parse(body, &mut event) {
        return event;
    }
    if mikrotik::try_parse(body, &mut event) {
        return event;
    }
    if linux::try_parse(body, &mut event) {
        return event;
    }

    event
}

#[cfg(test)]
mod tests {
    use super::*;
    use pantau_core::{Category, Outcome, SourceType};
    use std::net::IpAddr;

    #[test]
    fn parses_linux_ssh_failed_password() {
        let raw = RawLog::new(
            Some("10.0.1.10".parse().unwrap()),
            "<38>Dec 22 09:10:11 web-01 sshd[4210]: Failed password for invalid user admin from 203.0.113.45 port 51234 ssh2",
        );
        let ev = parse(&raw);
        assert_eq!(ev.source_type, SourceType::Linux);
        assert_eq!(ev.category, Category::Authentication);
        assert_eq!(ev.outcome, Outcome::Failure);
        assert_eq!(ev.host_name.as_deref(), Some("web-01"));
        assert_eq!(ev.user_name.as_deref(), Some("admin"));
        assert_eq!(ev.src_ip, Some("203.0.113.45".parse::<IpAddr>().unwrap()));
        assert_eq!(ev.src_port, Some(51234));
        assert_eq!(ev.service.as_deref(), Some("ssh"));
    }

    #[test]
    fn parses_linux_ssh_accepted() {
        let raw = RawLog::new(
            None,
            "<38>Dec 22 09:11:02 web-01 sshd[4215]: Accepted publickey for ops from 198.51.100.20 port 44122 ssh2",
        );
        let ev = parse(&raw);
        assert_eq!(ev.source_type, SourceType::Linux);
        assert_eq!(ev.outcome, Outcome::Success);
        assert_eq!(ev.user_name.as_deref(), Some("ops"));
        assert_eq!(ev.src_ip, Some("198.51.100.20".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn parses_mikrotik_login_failure() {
        let raw = RawLog::new(
            Some("10.0.0.1".parse().unwrap()),
            "<134>Dec 22 09:12:00 core-rtr system,error,critical: login failure for user admin from 203.0.113.9 via winbox",
        );
        let ev = parse(&raw);
        assert_eq!(ev.source_type, SourceType::Mikrotik);
        assert_eq!(ev.category, Category::Authentication);
        assert_eq!(ev.outcome, Outcome::Failure);
        assert_eq!(ev.user_name.as_deref(), Some("admin"));
        assert_eq!(ev.src_ip, Some("203.0.113.9".parse::<IpAddr>().unwrap()));
        assert_eq!(ev.service.as_deref(), Some("winbox"));
    }

    #[test]
    fn parses_mikrotik_firewall_drop() {
        let raw = RawLog::new(
            Some("10.0.0.1".parse().unwrap()),
            "<134>Dec 22 09:12:15 core-rtr firewall,info: forward: in:ether1 out:bridge-lan, proto TCP (SYN), 203.0.113.55:49152->10.10.2.20:3306, len 60",
        );
        let ev = parse(&raw);
        assert_eq!(ev.source_type, SourceType::Mikrotik);
        assert_eq!(ev.category, Category::Network);
        assert_eq!(ev.src_ip, Some("203.0.113.55".parse::<IpAddr>().unwrap()));
        assert_eq!(ev.src_port, Some(49152));
        assert_eq!(ev.dst_ip, Some("10.10.2.20".parse::<IpAddr>().unwrap()));
        assert_eq!(ev.dst_port, Some(3306));
        assert_eq!(ev.protocol.as_deref(), Some("tcp"));
    }

    #[test]
    fn parses_cisco_config_change() {
        let raw = RawLog::new(
            Some("10.0.0.2".parse().unwrap()),
            "<189>Dec 22 09:15:00 dist-sw-01 %SYS-5-CONFIG_I: Configured from console by netadmin on vty0 (10.0.50.12)",
        );
        let ev = parse(&raw);
        assert_eq!(ev.source_type, SourceType::Cisco);
        assert_eq!(ev.category, Category::Configuration);
        assert_eq!(ev.action.as_deref(), Some("config_change"));
        assert_eq!(ev.user_name.as_deref(), Some("netadmin"));
        assert_eq!(ev.src_ip, Some("10.0.50.12".parse::<IpAddr>().unwrap()));
    }

    #[test]
    fn parses_nginx_access_log() {
        let raw = RawLog::new(
            None,
            r#"198.51.100.77 - - [22/Dec/2026:09:14:22 +0700] "GET /index.php?id=1%27%20UNION%20SELECT%201,2-- HTTP/1.1" 200 4512 "-" "sqlmap/1.8""#,
        );
        let ev = parse(&raw);
        assert_eq!(ev.source_type, SourceType::Web);
        assert_eq!(ev.category, Category::Web);
        assert_eq!(ev.src_ip, Some("198.51.100.77".parse::<IpAddr>().unwrap()));
        assert_eq!(ev.http_method.as_deref(), Some("GET"));
        assert_eq!(ev.http_status, Some(200));
        assert_eq!(ev.user_agent.as_deref(), Some("sqlmap/1.8"));
        assert!(ev.http_path.as_deref().unwrap().contains("UNION"));
    }

    #[test]
    fn parses_rfc3164_with_local_timezone_offset() {
        let wib = parse_utc_offset("+07:00").unwrap();
        let mut raw = RawLog::new(
            None,
            "<134>Dec 22 09:00:00 core-rtr system,error,critical: login failure for user admin from 203.0.113.9 via winbox",
        );
        raw.received = chrono::DateTime::parse_from_rfc3339("2026-12-22T02:00:05Z")
            .unwrap()
            .with_timezone(&chrono::Utc);

        let ev = parse_with_offset(&raw, wib);
        assert_eq!(ev.timestamp.to_rfc3339(), "2026-12-22T02:00:00+00:00");
    }

    #[test]
    fn handles_rfc3164_new_year_rollover_both_directions() {
        let utc = parse_utc_offset("UTC").unwrap();

        // Dec 31 log received on Jan 1 must roll back to previous year.
        let mut raw_back = RawLog::new(
            None,
            "<38>Dec 31 23:59:30 web-01 sshd[10]: Failed password for root from 203.0.113.5 port 1234 ssh2",
        );
        raw_back.received = chrono::DateTime::parse_from_rfc3339("2027-01-01T00:00:10Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let ev_back = parse_with_offset(&raw_back, utc);
        assert_eq!(ev_back.timestamp.to_rfc3339(), "2026-12-31T23:59:30+00:00");

        // Jan 1 log received slightly early on Dec 31 (clock skew) must roll forward to next year.
        let mut raw_fwd = RawLog::new(
            None,
            "<38>Jan  1 00:00:30 web-01 sshd[10]: Failed password for root from 203.0.113.5 port 1234 ssh2",
        );
        raw_fwd.received = chrono::DateTime::parse_from_rfc3339("2026-12-31T23:59:50Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let ev_fwd = parse_with_offset(&raw_fwd, utc);
        assert_eq!(ev_fwd.timestamp.to_rfc3339(), "2027-01-01T00:00:30+00:00");
    }

    #[test]
    fn validates_utc_offset_specs() {
        assert_eq!(parse_utc_offset("UTC").unwrap().local_minus_utc(), 0);
        assert_eq!(parse_utc_offset("Z").unwrap().local_minus_utc(), 0);
        assert_eq!(parse_utc_offset("+07:00").unwrap().local_minus_utc(), 7 * 3600);
        assert_eq!(parse_utc_offset("+0700").unwrap().local_minus_utc(), 7 * 3600);
        assert_eq!(parse_utc_offset("-05:30").unwrap().local_minus_utc(), -(5 * 3600 + 1800));
        assert!(parse_utc_offset("WIB").is_err());
        assert!(parse_utc_offset("+25:00").is_err());
    }

    #[test]
    fn openssh_invalid_user_notice_does_not_double_count_as_failure() {
        let notice = parse(&RawLog::new(
            None,
            "<38>Dec 22 09:10:11 web-01 sshd[4210]: Invalid user admin from 203.0.113.45 port 51234",
        ));
        let failed = parse(&RawLog::new(
            None,
            "<38>Dec 22 09:10:11 web-01 sshd[4210]: Failed password for invalid user admin from 203.0.113.45 port 51234 ssh2",
        ));
        assert_eq!(notice.source_type, SourceType::Linux);
        assert_eq!(notice.action.as_deref(), Some("ssh_invalid_user"));
        assert_eq!(notice.outcome, Outcome::Unknown);
        assert_eq!(failed.outcome, Outcome::Failure);
    }
}
