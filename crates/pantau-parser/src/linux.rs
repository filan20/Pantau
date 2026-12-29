use std::sync::LazyLock;

use pantau_core::{Category, Event, Outcome, SourceType};
use regex::Regex;

static SSH_FAILED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"Failed\s+(?:password|publickey|none)\s+for\s+(?:invalid\s+user\s+)?(\S+)\s+from\s+(\S+)\s+port\s+(\d+)",
    )
    .expect("valid ssh failed regex")
});

static SSH_INVALID_USER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"Invalid\s+user\s+(\S+)\s+from\s+(\S+)(?:\s+port\s+(\d+))?")
        .expect("valid ssh invalid user regex")
});

static SSH_ACCEPTED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"Accepted\s+(?:password|publickey|keyboard-interactive/pam)\s+for\s+(\S+)\s+from\s+(\S+)\s+port\s+(\d+)",
    )
    .expect("valid ssh accepted regex")
});

static SUDO_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(\S+)\s*:\s+.*COMMAND=(.+)$").expect("valid sudo regex")
});

/// Parses Linux `sshd` and `sudo` authentication/system logs.
pub fn try_parse(body: &str, event: &mut Event) -> bool {
    let app = event.app.as_deref().unwrap_or("");
    let is_sshd = app.eq_ignore_ascii_case("sshd") || body.contains("ssh2");
    let is_sudo = app.eq_ignore_ascii_case("sudo");

    if is_sshd {
        if let Some(caps) = SSH_FAILED_RE.captures(body) {
            event.source_type = SourceType::Linux;
            event.category = Category::Authentication;
            event.action = Some("ssh_login".to_string());
            event.outcome = Outcome::Failure;
            event.service = Some("ssh".to_string());
            event.user_name = Some(caps[1].to_string());
            event.src_ip = caps[2].parse().ok();
            event.src_port = caps[3].parse().ok();
            return true;
        }
        if let Some(caps) = SSH_ACCEPTED_RE.captures(body) {
            event.source_type = SourceType::Linux;
            event.category = Category::Authentication;
            event.action = Some("ssh_login".to_string());
            event.outcome = Outcome::Success;
            event.service = Some("ssh".to_string());
            event.user_name = Some(caps[1].to_string());
            event.src_ip = caps[2].parse().ok();
            event.src_port = caps[3].parse().ok();
            return true;
        }
        if let Some(caps) = SSH_INVALID_USER_RE.captures(body) {
            // OpenSSH emits `Invalid user ...` immediately before `Failed password for invalid user ...`
            // for the same attempt. Keep outcome `Unknown` so threshold/sequence rules don't double-count.
            event.source_type = SourceType::Linux;
            event.category = Category::Authentication;
            event.action = Some("ssh_invalid_user".to_string());
            event.outcome = Outcome::Unknown;
            event.service = Some("ssh".to_string());
            event.user_name = Some(caps[1].to_string());
            event.src_ip = caps[2].parse().ok();
            event.src_port = caps.get(3).and_then(|m| m.as_str().parse().ok());
            return true;
        }
    }

    if is_sudo
        && let Some(caps) = SUDO_RE.captures(body)
    {
        event.source_type = SourceType::Linux;
        event.category = Category::Authentication;
        event.action = Some("sudo_exec".to_string());
        event.outcome = Outcome::Success;
        event.service = Some("sudo".to_string());
        event.user_name = Some(caps[1].to_string());
        return true;
    }

    false
}
