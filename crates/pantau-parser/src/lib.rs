//! Parsers that turn raw syslog and web access logs into normalized `Event`s.

mod cisco;
mod linux;
mod mikrotik;
mod syslog;
mod web;

use pantau_core::{Event, RawLog};

/// Parses a `RawLog` into a normalized `Event`.
///
/// If no specialized parser recognizes the log format, the syslog header (if
/// present) is still extracted and the event is returned with `SourceType::Unknown`.
pub fn parse(raw: &RawLog) -> Event {
    let mut event = Event::from_raw(raw);

    // Try web access log directly first (often shipped without a syslog header).
    if web::try_parse(&raw.data, &mut event) {
        return event;
    }

    // Strip RFC 3164 / RFC 5424 syslog envelope if present.
    let body = syslog::extract_header(&raw.data, &mut event);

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
}
