//! Axum REST API, active response approval endpoints and embedded SOC dashboard.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::extract::{Extension, Path, Query, Request, State};
use axum::http::{StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{Html, IntoResponse, Json, Response};
use axum::routing::{get, patch, post};
use axum::Router;
use base64::Engine as _;
use chrono::{Duration, Utc};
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

/// Role assigned to an authenticated API caller.
///
/// - `Analyst` (L1): read access, log ingestion, case triage/updates.
/// - `Admin` (L2/Engineer): full access including MikroTik active response approve/reject.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Analyst,
    Admin,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthPrincipal {
    pub actor: String,
    pub role: Role,
}

#[derive(Debug, Clone, Default)]
pub struct ApiAuth {
    pub basic_user: Option<String>,
    pub basic_pass: Option<String>,
    pub bearer_token: Option<String>,
    pub analyst_user: Option<String>,
    pub analyst_pass: Option<String>,
    pub analyst_token: Option<String>,
}

impl ApiAuth {
    pub fn is_enabled(&self) -> bool {
        let has_admin_basic = self.basic_user.as_deref().is_some_and(|u| !u.is_empty())
            && self.basic_pass.as_deref().is_some_and(|p| !p.is_empty());
        let has_admin_token = self.bearer_token.as_deref().is_some_and(|t| !t.is_empty());
        let has_analyst_basic = self.analyst_user.as_deref().is_some_and(|u| !u.is_empty())
            && self.analyst_pass.as_deref().is_some_and(|p| !p.is_empty());
        let has_analyst_token = self.analyst_token.as_deref().is_some_and(|t| !t.is_empty());

        has_admin_basic || has_admin_token || has_analyst_basic || has_analyst_token
    }

    pub fn authenticate(&self, auth_header: Option<&str>) -> Option<AuthPrincipal> {
        if !self.is_enabled() {
            return Some(AuthPrincipal {
                actor: "local-unauthenticated".to_string(),
                role: Role::Admin,
            });
        }
        let raw = auth_header?;

        if let Some(token) = raw.strip_prefix("Bearer ").map(str::trim) {
            if let Some(expected) = self.bearer_token.as_deref()
                && !expected.is_empty()
                && constant_time_eq(token.as_bytes(), expected.as_bytes())
            {
                return Some(AuthPrincipal {
                    actor: "bearer-admin".to_string(),
                    role: Role::Admin,
                });
            }
            if let Some(expected) = self.analyst_token.as_deref()
                && !expected.is_empty()
                && constant_time_eq(token.as_bytes(), expected.as_bytes())
            {
                return Some(AuthPrincipal {
                    actor: "bearer-analyst".to_string(),
                    role: Role::Analyst,
                });
            }
        }

        if let Some(encoded) = raw.strip_prefix("Basic ").map(str::trim)
            && let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(encoded)
            && let Ok(pair) = String::from_utf8(decoded)
            && let Some((u, p)) = pair.split_once(':')
        {
            if let (Some(exp_user), Some(exp_pass)) =
                (self.basic_user.as_deref(), self.basic_pass.as_deref())
                && !exp_user.is_empty()
                && !exp_pass.is_empty()
                && constant_time_eq(u.as_bytes(), exp_user.as_bytes())
                && constant_time_eq(p.as_bytes(), exp_pass.as_bytes())
            {
                return Some(AuthPrincipal {
                    actor: exp_user.to_string(),
                    role: Role::Admin,
                });
            }
            if let (Some(exp_user), Some(exp_pass)) =
                (self.analyst_user.as_deref(), self.analyst_pass.as_deref())
                && !exp_user.is_empty()
                && !exp_pass.is_empty()
                && constant_time_eq(u.as_bytes(), exp_user.as_bytes())
                && constant_time_eq(p.as_bytes(), exp_pass.as_bytes())
            {
                return Some(AuthPrincipal {
                    actor: exp_user.to_string(),
                    role: Role::Analyst,
                });
            }
        }

        None
    }

    pub fn verify_header(&self, auth_header: Option<&str>) -> bool {
        self.authenticate(auth_header).is_some()
    }
}

fn resolve_actor(
    auth_enabled: bool,
    principal: &AuthPrincipal,
    requested: Option<&str>,
    fallback: &str,
) -> String {
    if auth_enabled {
        principal.actor.clone()
    } else {
        requested
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(fallback)
            .to_string()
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

#[derive(Clone, Default)]
pub struct PipelineMetrics {
    pub ingest_dropped: Arc<AtomicU64>,
    pub parse_unknown: Arc<AtomicU64>,
}

#[derive(Clone)]
pub struct ApiState {
    pub store: Store,
    pub rules: Arc<Vec<RuleSummary>>,
    pub responder: Arc<Responder>,
    pub ingest_tx: mpsc::Sender<RawLog>,
    pub auth: ApiAuth,
    pub metrics: PipelineMetrics,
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
        .route("/api/v1/me", get(get_me))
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
        .route("/api/v1/actions/{id}/unblock", post(unblock_action))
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

async fn require_auth(State(state): State<ApiState>, mut req: Request, next: Next) -> Response {
    let header_val = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());

    if let Some(principal) = state.auth.authenticate(header_val) {
        req.extensions_mut().insert(principal);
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

async fn get_me(
    State(state): State<ApiState>,
    Extension(principal): Extension<AuthPrincipal>,
) -> impl IntoResponse {
    Json(serde_json::json!({
        "actor": principal.actor,
        "role": principal.role,
        "auth_enabled": state.auth.is_enabled(),
    }))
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

            body.push_str(
                "# HELP pantau_ingest_dropped_total Raw logs dropped due to full ingestion queue.\n",
            );
            body.push_str("# TYPE pantau_ingest_dropped_total counter\n");
            body.push_str(&format!(
                "pantau_ingest_dropped_total {}\n",
                state.metrics.ingest_dropped.load(Ordering::Relaxed)
            ));

            body.push_str(
                "# HELP pantau_parse_unknown_total Raw logs that did not match any specialized parser.\n",
            );
            body.push_str("# TYPE pantau_parse_unknown_total counter\n");
            body.push_str(&format!(
                "pantau_parse_unknown_total {}\n",
                state.metrics.parse_unknown.load(Ordering::Relaxed)
            ));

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
            Err(_) => {
                dropped += 1;
                state.metrics.ingest_dropped.fetch_add(1, Ordering::Relaxed);
            }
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
    Extension(principal): Extension<AuthPrincipal>,
    Json(body): Json<CreateCase>,
) -> impl IntoResponse {
    let actor = resolve_actor(
        state.auth.is_enabled(),
        &principal,
        body.assignee.as_deref(),
        "soc-api",
    );
    match state.store.create_case(&body, &actor).await {
        Ok(case) => (StatusCode::CREATED, Json(serde_json::json!({ "case": case }))).into_response(),
        Err(err) => server_error(err),
    }
}

async fn patch_case(
    State(state): State<ApiState>,
    Extension(principal): Extension<AuthPrincipal>,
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

    let actor = resolve_actor(
        state.auth.is_enabled(),
        &principal,
        body.assignee.as_deref(),
        "soc-api",
    );
    match state.store.update_case(id, &body, &actor).await {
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
    Extension(principal): Extension<AuthPrincipal>,
    Path(id): Path<i64>,
    body: Option<Json<DecisionRequest>>,
) -> impl IntoResponse {
    if principal.role != Role::Admin {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "admin role required to approve active response actions" })),
        )
            .into_response();
    }

    let decision = body.map(|Json(d)| d).unwrap_or_default();
    let actor = resolve_actor(
        state.auth.is_enabled(),
        &principal,
        decision.actor.as_deref(),
        "engineer-l2",
    );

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

    let recent_blocks = state
        .store
        .recent_executed_blocks_count(Utc::now() - Duration::hours(1))
        .await
        .unwrap_or(0);
    let comment = format!("pantau action#{id} approved by {actor}");
    let (new_status, detail) = match state
        .responder
        .block_ip_with_recent_count(ip, action.ttl_secs.max(60) as u64, &comment, recent_blocks)
        .await
    {
        Ok(BlockOutcome::Executed { detail, .. }) => ("executed", detail),
        Ok(BlockOutcome::BlockedByGuardrail { reason }) => ("blocked_by_guardrail", reason),
        Err(err) => ("failed", err.to_string()),
    };

    if let Err(err) = state
        .store
        .update_action_status(id, new_status, &detail, &actor)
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
    Extension(principal): Extension<AuthPrincipal>,
    Path(id): Path<i64>,
    body: Option<Json<DecisionRequest>>,
) -> impl IntoResponse {
    if principal.role != Role::Admin {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "admin role required to reject active response actions" })),
        )
            .into_response();
    }

    let decision = body.map(|Json(d)| d).unwrap_or_default();
    let actor = resolve_actor(
        state.auth.is_enabled(),
        &principal,
        decision.actor.as_deref(),
        "engineer-l2",
    );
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
        .update_action_status(id, "rejected", reason, &actor)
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

async fn unblock_action(
    State(state): State<ApiState>,
    Extension(principal): Extension<AuthPrincipal>,
    Path(id): Path<i64>,
    body: Option<Json<DecisionRequest>>,
) -> impl IntoResponse {
    if principal.role != Role::Admin {
        return (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": "admin role required to unblock IPs" })),
        )
            .into_response();
    }

    let decision = body.map(|Json(d)| d).unwrap_or_default();
    let actor = resolve_actor(
        state.auth.is_enabled(),
        &principal,
        decision.actor.as_deref(),
        "engineer-l2",
    );
    let reason = decision
        .reason
        .as_deref()
        .unwrap_or("unblocked by operator");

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

    if action.status != "executed" {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": format!("only executed actions can be unblocked (current status: `{}`)", action.status) })),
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

    let (new_status, detail) = match state.responder.unblock_ip(ip, reason).await {
        Ok(BlockOutcome::Executed { detail, .. }) => ("unblocked", detail),
        Ok(BlockOutcome::BlockedByGuardrail { reason }) => ("blocked_by_guardrail", reason),
        Err(err) => ("failed", err.to_string()),
    };

    if let Err(err) = state
        .store
        .update_action_status(id, new_status, &detail, &actor)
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
    use pantau_respond::ResponderConfig;
    use pantau_store::CreateAction;

    #[test]
    fn verifies_bearer_and_basic_auth_with_roles() {
        let auth = ApiAuth {
            basic_user: Some("socadmin".to_string()),
            basic_pass: Some("s3cr3t".to_string()),
            bearer_token: Some("tok-123".to_string()),
            analyst_user: Some("analyst1".to_string()),
            analyst_pass: Some("l1pass".to_string()),
            analyst_token: Some("tok-l1".to_string()),
        };
        assert!(auth.is_enabled());
        assert!(auth.authenticate(None).is_none());
        assert!(auth.authenticate(Some("Bearer wrong")).is_none());

        let admin_tok = auth.authenticate(Some("Bearer tok-123")).unwrap();
        assert_eq!(admin_tok.role, Role::Admin);
        assert_eq!(admin_tok.actor, "bearer-admin");

        let l1_tok = auth.authenticate(Some("Bearer tok-l1")).unwrap();
        assert_eq!(l1_tok.role, Role::Analyst);
        assert_eq!(l1_tok.actor, "bearer-analyst");

        let encoded_admin = base64::engine::general_purpose::STANDARD.encode("socadmin:s3cr3t");
        let admin = auth
            .authenticate(Some(&format!("Basic {encoded_admin}")))
            .unwrap();
        assert_eq!(admin.role, Role::Admin);
        assert_eq!(admin.actor, "socadmin");

        let encoded_l1 = base64::engine::general_purpose::STANDARD.encode("analyst1:l1pass");
        let l1 = auth
            .authenticate(Some(&format!("Basic {encoded_l1}")))
            .unwrap();
        assert_eq!(l1.role, Role::Analyst);
        assert_eq!(l1.actor, "analyst1");

        let bad = base64::engine::general_purpose::STANDARD.encode("socadmin:nope");
        assert!(!auth.verify_header(Some(&format!("Basic {bad}"))));
    }

    #[tokio::test]
    async fn enforces_rbac_and_prevents_actor_spoofing() {
        let store = Store::open_in_memory().await.unwrap();
        let action_id = store
            .create_action(&CreateAction {
                alert_id: None,
                case_id: None,
                target_ip: "203.0.113.50".to_string(),
                action: "block_ip".to_string(),
                target_device: "mikrotik-dry-run".to_string(),
                ttl_secs: 3600,
                status: "pending_approval".to_string(),
                reason: "test block".to_string(),
            })
            .await
            .unwrap();

        let (tx, _rx) = mpsc::channel(8);
        let state = ApiState {
            store: store.clone(),
            rules: Arc::new(Vec::new()),
            responder: Arc::new(Responder::new(ResponderConfig::default()).unwrap()),
            ingest_tx: tx,
            auth: ApiAuth {
                basic_user: Some("l2-admin".to_string()),
                basic_pass: Some("adminpass".to_string()),
                bearer_token: None,
                analyst_user: Some("l1-analyst".to_string()),
                analyst_pass: Some("l1pass".to_string()),
                analyst_token: None,
            },
            metrics: PipelineMetrics::default(),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, build_router(state)).await;
        });

        let client = reqwest::Client::new();
        let base = format!("http://{addr}");

        // Unauthenticated request rejected with 401.
        let unauth = client
            .post(format!("{base}/api/v1/actions/{action_id}/approve"))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth.status(), reqwest::StatusCode::UNAUTHORIZED);

        // L1 analyst can inspect /api/v1/me but is forbidden from approving router blocks.
        let me_l1: serde_json::Value = client
            .get(format!("{base}/api/v1/me"))
            .basic_auth("l1-analyst", Some("l1pass"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(me_l1["actor"], "l1-analyst");
        assert_eq!(me_l1["role"], "analyst");

        let l1_approve = client
            .post(format!("{base}/api/v1/actions/{action_id}/approve"))
            .basic_auth("l1-analyst", Some("l1pass"))
            .json(&serde_json::json!({ "actor": "spoofed-boss" }))
            .send()
            .await
            .unwrap();
        assert_eq!(l1_approve.status(), reqwest::StatusCode::FORBIDDEN);

        // L2 admin succeeds, and spoofed body actor is ignored in favor of authenticated principal.
        let admin_approve = client
            .post(format!("{base}/api/v1/actions/{action_id}/approve"))
            .basic_auth("l2-admin", Some("adminpass"))
            .json(&serde_json::json!({ "actor": "spoofed-boss" }))
            .send()
            .await
            .unwrap();
        assert_eq!(admin_approve.status(), reqwest::StatusCode::OK);
        let body: serde_json::Value = admin_approve.json().await.unwrap();
        assert_eq!(body["decided_by"], "l2-admin");

        let audit = store.list_audit(5).await.unwrap();
        assert_eq!(audit[0].actor, "l2-admin");

        // L1 analyst cannot unblock; L2 admin can unblock an executed block.
        let l1_unblock = client
            .post(format!("{base}/api/v1/actions/{action_id}/unblock"))
            .basic_auth("l1-analyst", Some("l1pass"))
            .send()
            .await
            .unwrap();
        assert_eq!(l1_unblock.status(), reqwest::StatusCode::FORBIDDEN);

        let admin_unblock = client
            .post(format!("{base}/api/v1/actions/{action_id}/unblock"))
            .basic_auth("l2-admin", Some("adminpass"))
            .json(&serde_json::json!({ "reason": "verified benign" }))
            .send()
            .await
            .unwrap();
        assert_eq!(admin_unblock.status(), reqwest::StatusCode::OK);
        let ub_body: serde_json::Value = admin_unblock.json().await.unwrap();
        assert_eq!(ub_body["status"], "unblocked");
        assert_eq!(ub_body["decided_by"], "l2-admin");

        server.abort();
    }
}
