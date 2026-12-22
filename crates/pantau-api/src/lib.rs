//! Axum REST API, active response approval endpoints and embedded SOC dashboard.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::extract::{Path, Query, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Json, Response};
use axum::routing::{get, patch, post};
use axum::Router;
use base64::Engine as _;
use pantau_core::{RawLog, Severity};
use pantau_detect::RuleSummary;
use pantau_respond::{BlockOutcome, Responder};
use pantau_store::{CreateCase, EventQuery, Store, UpdateCase, VALID_CASE_STATUSES};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tracing::info;

const DASHBOARD_HTML: &str = include_str!("dashboard.html");

#[derive(Debug, Error)]
pub enum ApiError {
    #[error("failed to bind API server on {addr}: {source}")]
    Bind {
        addr: SocketAddr,
        #[source]
        source: std::io::Error,
    },
    #[error("API server failed: {0}")]
    Serve(#[from] std::io::Error),
}

#[derive(Debug, Clone, Default)]
pub struct ApiAuth {
    pub basic_user: Option<String>,
    pub basic_pass: Option<String>,
    pub bearer_token: Option<String>,
}

impl ApiAuth {
    pub fn is_enabled(&self) -> bool {
        self.bearer_token.as_deref().is_some_and(|t| !t.is_empty())
            || (self.basic_user.as_deref().is_some_and(|u| !u.is_empty())
                && self.basic_pass.as_deref().is_some_and(|p| !p.is_empty()))
    }

    pub fn verify_header(&self, auth_header: Option<&str>) -> bool {
        if !self.is_enabled() {
            return true;
        }
        let Some(raw) = auth_header else {
            return false;
        };

        if let Some(token) = raw.strip_prefix("Bearer ").map(str::trim)
            && let Some(expected) = self.bearer_token.as_deref()
            && !expected.is_empty()
            && constant_time_eq(token.as_bytes(), expected.as_bytes())
        {
            return true;
        }

        if let Some(encoded) = raw.strip_prefix("Basic ").map(str::trim)
            && let (Some(exp_user), Some(exp_pass)) =
                (self.basic_user.as_deref(), self.basic_pass.as_deref())
            && let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded)
            && let Ok(pair) = String::from_utf8(decoded)
            && let Some((u, p)) = pair.split_once(':')
            && constant_time_eq(u.as_bytes(), exp_user.as_bytes())
            && constant_time_eq(p.as_bytes(), exp_pass.as_bytes())
        {
            return true;
        }

        false
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Clone)]
pub struct ApiState {
    pub store: Store,
    pub rules: Arc<Vec<RuleSummary>>,
    pub responder: Arc<Responder>,
    pub ingest_tx: mpsc::Sender<RawLog>,
    pub auth: ApiAuth,
}

#[derive(Deserialize)]
struct EventsParams {
    source: Option<String>,
    category: Option<String>,
    src_ip: Option<String>,
    contains: Option<String>,
    limit: Option<i64>,
}

#[derive(Deserialize)]
struct AlertsParams {
    severity: Option<String>,
    limit: Option<i64>,
}

#[derive(Deserialize)]
struct StatusLimitParams {
    status: Option<String>,
    limit: Option<i64>,
}

#[derive(Deserialize)]
struct LimitParams {
    limit: Option<i64>,
}

#[derive(Deserialize)]
struct IngestRequest {
    log: Option<String>,
    #[serde(default)]
    logs: Vec<String>,
    peer: Option<IpAddr>,
}

#[derive(Serialize)]
struct IngestResponse {
    accepted: usize,
    dropped: usize,
}

#[derive(Deserialize, Default)]
struct DecisionRequest {
    actor: Option<String>,
    reason: Option<String>,
}

pub fn build_router(state: ApiState) -> Router {
    let protected = Router::new()
        .route("/", get(dashboard))
        .route("/metrics", get(metrics))
        .route("/api/v1/stats", get(get_stats))
        .route("/api/v1/events", get(get_events))
        .route("/api/v1/alerts", get(get_alerts))
        .route("/api/v1/rules", get(get_rules))
        .route("/api/v1/ingest", post(post_ingest))
        .route("/api/v1/cases", get(get_cases).post(post_case))
        .route("/api/v1/cases/{id}", patch(patch_case))
        .route("/api/v1/actions", get(get_actions))
        .route("/api/v1/actions/{id}/approve", post(approve_action))
        .route("/api/v1/actions/{id}/reject", post(reject_action))
        .route("/api/v1/audit", get(get_audit))
        .route("/api/v1/report/summary", get(get_report))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            require_auth,
        ));

    Router::new()
        .route("/health", get(health))
        .merge(protected)
        .with_state(state)
}

async fn require_auth(State(state): State<ApiState>, req: Request, next: Next) -> Response {
    let header_val = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());

    if state.auth.verify_header(header_val) {
        next.run(req).await
    } else {
        (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Basic realm=\"Pantau SOC\"")],
            Json(serde_json::json!({ "error": "authentication required" })),
        )
            .into_response()
    }
}

pub async fn serve(addr: SocketAddr, state: ApiState) -> Result<(), ApiError> {
    let listener = TcpListener::bind(addr).await.map_err(|source| ApiError::Bind {
        addr,
        source,
    })?;
    info!(%addr, "REST API and SOC dashboard listening");
    axum::serve(listener, build_router(state)).await?;
    Ok(())
}

async fn dashboard() -> Html<&'static str> {
    Html(DASHBOARD_HTML)
}

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({ "status": "ok" }))
}

async fn metrics(State(state): State<ApiState>) -> impl IntoResponse {
    match state.store.executive_report().await {
        Ok(rep) => {
            let mut body = String::new();
            body.push_str("# HELP pantau_events_total Total normalized events ingested.\n");
            body.push_str("# TYPE pantau_events_total counter\n");
            body.push_str(&format!("pantau_events_total {}\n", rep.total_events));

            body.push_str("# HELP pantau_alerts_total Total triggered alerts by severity.\n");
            body.push_str("# TYPE pantau_alerts_total counter\n");
            for sev in ["low", "medium", "high", "critical"] {
                let cnt = rep.alerts_by_severity.get(sev).copied().unwrap_or(0);
                body.push_str(&format!("pantau_alerts_total{{severity=\"{sev}\"}} {cnt}\n"));
            }

            body.push_str("# HELP pantau_cases_open Currently open incident cases.\n");
            body.push_str("# TYPE pantau_cases_open gauge\n");
            body.push_str(&format!("pantau_cases_open {}\n", rep.open_cases));

            body.push_str("# HELP pantau_cases_sla_overdue Unacknowledged cases past SLA.\n");
            body.push_str("# TYPE pantau_cases_sla_overdue gauge\n");
            body.push_str(&format!(
                "pantau_cases_sla_overdue {}\n",
                rep.overdue_sla_cases
            ));

            body.push_str("# HELP pantau_actions_pending Active response actions awaiting approval.\n");
            body.push_str("# TYPE pantau_actions_pending gauge\n");
            body.push_str(&format!("pantau_actions_pending {}\n", rep.pending_actions));

            body.push_str("# HELP pantau_blocks_executed_total Total MikroTik IP blocks executed.\n");
            body.push_str("# TYPE pantau_blocks_executed_total counter\n");
            body.push_str(&format!(
                "pantau_blocks_executed_total {}\n",
                rep.executed_blocks
            ));

            body.push_str("# HELP pantau_rules_loaded Active YAML detection rules loaded.\n");
            body.push_str("# TYPE pantau_rules_loaded gauge\n");
            body.push_str(&format!("pantau_rules_loaded {}\n", state.rules.len()));

            (
                StatusCode::OK,
                [(
                    header::CONTENT_TYPE,
                    "text/plain; version=0.0.4; charset=utf-8",
                )],
                body,
            )
                .into_response()
        }
        Err(err) => server_error(err),
    }
}

async fn get_stats(State(state): State<ApiState>) -> impl IntoResponse {
    match state.store.stats().await {
        Ok(stats) => (StatusCode::OK, Json(serde_json::json!(stats))).into_response(),
        Err(err) => server_error(err),
    }
}

async fn get_events(
    State(state): State<ApiState>,
    Query(params): Query<EventsParams>,
) -> impl IntoResponse {
    let query = EventQuery {
        source_type: params.source,
        category: params.category,
        src_ip: params.src_ip,
        contains: params.contains,
        limit: params.limit.unwrap_or(50),
    };
    match state.store.search_events(&query).await {
        Ok(events) => (StatusCode::OK, Json(serde_json::json!({ "events": events }))).into_response(),
        Err(err) => server_error(err),
    }
}

async fn get_alerts(
    State(state): State<ApiState>,
    Query(params): Query<AlertsParams>,
) -> impl IntoResponse {
    let severity = match params.severity {
        Some(raw) => match raw.parse::<Severity>() {
            Ok(s) => Some(s),
            Err(msg) => {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(serde_json::json!({ "error": msg })),
                )
                    .into_response();
            }
        },
        None => None,
    };

    match state
        .store
        .list_alerts(severity, params.limit.unwrap_or(50))
        .await
    {
        Ok(alerts) => (StatusCode::OK, Json(serde_json::json!({ "alerts": alerts }))).into_response(),
        Err(err) => server_error(err),
    }
}

async fn get_rules(State(state): State<ApiState>) -> impl IntoResponse {
    Json(serde_json::json!({
        "count": state.rules.len(),
        "rules": state.rules.as_ref(),
    }))
}

async fn post_ingest(
    State(state): State<ApiState>,
    Json(body): Json<IngestRequest>,
) -> impl IntoResponse {
    let mut lines = body.logs;
    if let Some(single) = body.log {
        lines.push(single);
    }

    let mut accepted = 0usize;
    let mut dropped = 0usize;
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        match state.ingest_tx.try_send(RawLog::new(body.peer, trimmed)) {
            Ok(()) => accepted += 1,
            Err(_) => dropped += 1,
        }
    }

    let status = if dropped > 0 && accepted == 0 {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::ACCEPTED
    };
    (status, Json(IngestResponse { accepted, dropped }))
}

async fn get_cases(
    State(state): State<ApiState>,
    Query(params): Query<StatusLimitParams>,
) -> impl IntoResponse {
    match state
        .store
        .list_cases(params.status.as_deref(), params.limit.unwrap_or(50))
        .await
    {
        Ok(cases) => (StatusCode::OK, Json(serde_json::json!({ "cases": cases }))).into_response(),
        Err(err) => server_error(err),
    }
}

async fn post_case(
    State(state): State<ApiState>,
    Json(body): Json<CreateCase>,
) -> impl IntoResponse {
    let actor = body.assignee.as_deref().unwrap_or("soc-api");
    match state.store.create_case(&body, actor).await {
        Ok(case) => (StatusCode::CREATED, Json(serde_json::json!({ "case": case }))).into_response(),
        Err(err) => server_error(err),
    }
}

async fn patch_case(
    State(state): State<ApiState>,
    Path(id): Path<i64>,
    Json(body): Json<UpdateCase>,
) -> impl IntoResponse {
    if let Some(st) = &body.status {
        let lower = st.to_ascii_lowercase();
        if !VALID_CASE_STATUSES.contains(&lower.as_str()) {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": format!("invalid case status `{st}`") })),
            )
                .into_response();
        }
    }

    let actor = body.assignee.as_deref().unwrap_or("soc-api");
    match state.store.update_case(id, &body, actor).await {
        Ok(Some(case)) => (StatusCode::OK, Json(serde_json::json!({ "case": case }))).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": "case not found" })),
        )
            .into_response(),
        Err(err) => server_error(err),
    }
}

async fn get_actions(
    State(state): State<ApiState>,
    Query(params): Query<StatusLimitParams>,
) -> impl IntoResponse {
    match state
        .store
        .list_actions(params.status.as_deref(), params.limit.unwrap_or(50))
        .await
    {
        Ok(actions) => {
            (StatusCode::OK, Json(serde_json::json!({ "actions": actions }))).into_response()
        }
        Err(err) => server_error(err),
    }
}

async fn approve_action(
    State(state): State<ApiState>,
    Path(id): Path<i64>,
    body: Option<Json<DecisionRequest>>,
) -> impl IntoResponse {
    let decision = body.map(|Json(d)| d).unwrap_or_default();
    let actor = decision.actor.as_deref().unwrap_or("engineer-l2");

    let action = match state.store.get_action(id).await {
        Ok(Some(a)) => a,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "action not found" })),
            )
                .into_response();
        }
        Err(err) => return server_error(err),
    };

    if action.status != "pending_approval" {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": format!("action already `{}`", action.status) })),
        )
            .into_response();
    }

    let Ok(ip) = action.target_ip.parse::<IpAddr>() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "invalid target_ip on action" })),
        )
            .into_response();
    };

    let comment = format!("pantau action#{id} approved by {actor}");
    let (new_status, detail) = match state
        .responder
        .block_ip(ip, action.ttl_secs.max(60) as u64, &comment)
        .await
    {
        Ok(BlockOutcome::Executed { detail, .. }) => ("executed", detail),
        Ok(BlockOutcome::BlockedByGuardrail { reason }) => ("blocked_by_guardrail", reason),
        Err(err) => ("failed", err.to_string()),
    };

    if let Err(err) = state
        .store
        .update_action_status(id, new_status, &detail, actor)
        .await
    {
        return server_error(err);
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "id": id,
            "status": new_status,
            "detail": detail,
            "decided_by": actor
        })),
    )
        .into_response()
}

async fn reject_action(
    State(state): State<ApiState>,
    Path(id): Path<i64>,
    body: Option<Json<DecisionRequest>>,
) -> impl IntoResponse {
    let decision = body.map(|Json(d)| d).unwrap_or_default();
    let actor = decision.actor.as_deref().unwrap_or("engineer-l2");
    let reason = decision
        .reason
        .as_deref()
        .unwrap_or("rejected by operator");

    let action = match state.store.get_action(id).await {
        Ok(Some(a)) => a,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "error": "action not found" })),
            )
                .into_response();
        }
        Err(err) => return server_error(err),
    };

    if action.status != "pending_approval" {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": format!("action already `{}`", action.status) })),
        )
            .into_response();
    }

    if let Err(err) = state
        .store
        .update_action_status(id, "rejected", reason, actor)
        .await
    {
        return server_error(err);
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "id": id,
            "status": "rejected",
            "reason": reason,
            "decided_by": actor
        })),
    )
        .into_response()
}

async fn get_audit(
    State(state): State<ApiState>,
    Query(params): Query<LimitParams>,
) -> impl IntoResponse {
    match state.store.list_audit(params.limit.unwrap_or(50)).await {
        Ok(entries) => (StatusCode::OK, Json(serde_json::json!({ "audit": entries }))).into_response(),
        Err(err) => server_error(err),
    }
}

async fn get_report(State(state): State<ApiState>) -> impl IntoResponse {
    match state.store.executive_report().await {
        Ok(report) => (StatusCode::OK, Json(serde_json::json!(report))).into_response(),
        Err(err) => server_error(err),
    }
}

fn server_error(err: impl std::fmt::Display) -> axum::response::Response {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(serde_json::json!({ "error": err.to_string() })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_bearer_and_basic_auth() {
        let auth = ApiAuth {
            basic_user: Some("socadmin".to_string()),
            basic_pass: Some("s3cr3t".to_string()),
            bearer_token: Some("tok-123".to_string()),
        };
        assert!(auth.is_enabled());
        assert!(!auth.verify_header(None));
        assert!(!auth.verify_header(Some("Bearer wrong")));
        assert!(auth.verify_header(Some("Bearer tok-123")));

        let encoded = base64::engine::general_purpose::STANDARD.encode("socadmin:s3cr3t");
        assert!(auth.verify_header(Some(&format!("Basic {encoded}"))));

        let bad = base64::engine::general_purpose::STANDARD.encode("socadmin:nope");
        assert!(!auth.verify_header(Some(&format!("Basic {bad}"))));
    }
}
