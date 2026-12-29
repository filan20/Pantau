//! Alert formatting and notification dispatch (console and Telegram Bot API).

use pantau_core::{Alert, Severity};
use reqwest::Client;
use serde::Serialize;
use thiserror::Error;
use tracing::warn;

#[derive(Debug, Error)]
pub enum NotifyError {
    #[error("HTTP request to Telegram failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("Telegram API returned status {status}: {body}")]
    Api { status: u16, body: String },
}

#[derive(Debug, Clone)]
pub struct TelegramConfig {
    pub bot_token: String,
    pub chat_id: String,
    pub min_severity: Severity,
}

#[derive(Clone)]
pub struct Notifier {
    telegram: Option<TelegramConfig>,
    client: Client,
}

#[derive(Serialize)]
struct SendMessagePayload<'a> {
    chat_id: &'a str,
    text: String,
    parse_mode: &'static str,
    disable_web_page_preview: bool,
}

impl Notifier {
    pub fn new(telegram: Option<TelegramConfig>) -> Self {
        Self {
            telegram,
            client: Client::new(),
        }
    }

    /// Formats a compact one-line representation for terminal output.
    pub fn format_console(alert: &Alert) -> String {
        let mitre = if alert.mitre.is_empty() {
            "-".to_string()
        } else {
            alert.mitre.join(",")
        };
        format!(
            "[ALERT] [{}|risk={}] {} ({}) | mitre={} | group={} | count={} | {}",
            alert.severity.as_str().to_uppercase(),
            alert.risk_score,
            alert.rule_id,
            alert.rule_name,
            mitre,
            alert.group_key(),
            alert.event_count,
            alert.summary,
        )
    }

    /// Formats an HTML message suitable for Telegram Bot API.
    pub fn format_telegram(alert: &Alert) -> String {
        let mitre = if alert.mitre.is_empty() {
            "-".to_string()
        } else {
            escape_html(&alert.mitre.join(", "))
        };
        let sample = alert
            .samples
            .last()
            .map(|s| {
                let truncated: String = s.chars().take(240).collect();
                escape_html(&truncated)
            })
            .unwrap_or_else(|| "-".to_string());

        format!(
            "{icon} <b>[{sev} | Risk {risk}/100] {id}: {name}</b>\n\
             <b>Group:</b> <code>{group}</code>\n\
             <b>Events:</b> {count} | <b>MITRE:</b> {mitre}\n\
             <b>Summary:</b> {summary}\n\
             <b>Sample:</b>\n<pre>{sample}</pre>",
            icon = alert.severity.icon(),
            sev = alert.severity.as_str().to_uppercase(),
            risk = alert.risk_score,
            id = escape_html(&alert.rule_id),
            name = escape_html(&alert.rule_name),
            group = escape_html(&alert.group_key()),
            count = alert.event_count,
            mitre = mitre,
            summary = escape_html(&alert.summary),
            sample = sample,
        )
    }

    /// Sends the alert to configured external channels. Errors are logged rather
    /// than aborting the pipeline.
    pub async fn notify(&self, alert: &Alert) {
        let Some(cfg) = &self.telegram else {
            return;
        };
        if alert.severity < cfg.min_severity {
            return;
        }
        if let Err(err) = self.send_telegram_html(cfg, Self::format_telegram(alert)).await {
            warn!(rule_id = %alert.rule_id, %err, "failed to deliver Telegram alert");
        }
    }

    /// Sends a preformatted HTML operational notification (such as SLA breach escalations)
    /// when Telegram is enabled and `severity >= min_severity`.
    pub async fn notify_text(&self, severity: Severity, html_text: &str) {
        let Some(cfg) = &self.telegram else {
            return;
        };
        if severity < cfg.min_severity {
            return;
        }
        if let Err(err) = self.send_telegram_html(cfg, html_text.to_string()).await {
            warn!(%err, "failed to deliver Telegram operational notification");
        }
    }

    async fn send_telegram_html(&self, cfg: &TelegramConfig, text: String) -> Result<(), NotifyError> {
        let url = format!("https://api.telegram.org/bot{}/sendMessage", cfg.bot_token);
        let payload = SendMessagePayload {
            chat_id: &cfg.chat_id,
            text,
            parse_mode: "HTML",
            disable_web_page_preview: true,
        };
        let resp = self.client.post(url).json(&payload).send().await?;
        if !resp.status().is_success() {
            let status = resp.status().as_u16();
            let body = resp.text().await.unwrap_or_default();
            return Err(NotifyError::Api { status, body });
        }
        Ok(())
    }
}

fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}
