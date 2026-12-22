//! Axum REST API for querying events, alerts, rules, stats and HTTP log ingestion.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Json};
use axum::routing::{get, post};
use axum::Router;
use pantau_core::{RawLog, Severity};
use pantau_detect::RuleSummary;
use pantau_store::{EventQuery, Store};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tracing::info;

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

#[derive(Clone)]
pub struct ApiState {
    pub store: Store,
    pub rules: Arc<Vec<RuleSummary>>,
    pub ingest_tx: mpsc::Sender<RawLog>,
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

pub fn build_router(state: ApiState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/api/v1/stats", get(get_stats))
        .route("/api/v1/events", get(get_events))
        .route("/api/v1/alerts", get(get_alerts))
        .route("/api/v1/rules", get(get_rules))
        .route("/api/v1/ingest", post(post_ingest))
        .with_state(state)
}

pub async fn serve(addr: SocketAddr, state: ApiState) -> Result<(), ApiError> {
    let listener = TcpListener::bind(addr).await.map_err(|source| ApiError::Bind {
        addr,
        source,
    })?;
    info!(%addr, "REST API listening");
    axum::serve(listener, build_router(state)).await?;
    Ok(())
}

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({ "status": "ok" }))
}

async fn get_stats(State(state): State<ApiState>) -> impl IntoResponse {
    match state.store.stats().await {
        Ok(stats) => (StatusCode::OK, Json(serde_json::json!(stats))).into_response(),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response(),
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
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response(),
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
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": err.to_string() })),
        )
            .into_response(),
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
