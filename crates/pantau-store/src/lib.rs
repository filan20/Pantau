//! SQLite-backed hot storage for normalized events, alerts, cases, response actions and audit logs.

mod archive;
mod ops;

use std::path::Path;
use std::str::FromStr;

pub use archive::{ArchiveRecord, GENESIS_HASH, HashChainArchive, VerifyReport};
pub use ops::{
    AuditEntry, CreateAction, CreateCase, ExecutiveReport, OverdueSla, StoredAction, StoredCase,
    UpdateCase, VALID_CASE_STATUSES, sla_deadlines,
};

use pantau_core::{Alert, Event, Severity};
use serde::Serialize;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
use sqlx::{QueryBuilder, Row, Sqlite, SqlitePool};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("failed to prepare database directory: {0}")]
    Io(#[from] std::io::Error),
    #[error("database error: {0}")]
    Sqlx(#[from] sqlx::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Default, Clone)]
pub struct EventQuery {
    pub source_type: Option<String>,
    pub category: Option<String>,
    pub src_ip: Option<String>,
    pub contains: Option<String>,
    pub limit: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct StoredEvent {
    pub id: i64,
    pub timestamp: String,
    pub source_type: String,
    pub host_name: Option<String>,
    pub category: String,
    pub outcome: String,
    pub src_ip: Option<String>,
    pub user_name: Option<String>,
    pub asset_name: Option<String>,
    pub asset_criticality: Option<String>,
    pub threat_intel_match: bool,
    pub threat_intel_source: Option<String>,
    pub message: String,
    pub raw: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct StoredAlert {
    pub id: i64,
    pub created_at: String,
    pub rule_id: String,
    pub rule_name: String,
    pub severity: String,
    pub risk_score: i64,
    pub mitre: String,
    pub group_key: String,
    pub event_count: i64,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct StoreStats {
    pub total_events: i64,
    pub total_alerts: i64,
}

#[derive(Clone)]
pub struct Store {
    pool: SqlitePool,
}

impl Store {
    /// Opens (or creates) a SQLite database at `path` and ensures the schema exists.
    pub async fn open(path: &Path) -> Result<Self, StoreError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }

        let url = format!("sqlite:{}", path.display());
        let opts = SqliteConnectOptions::from_str(&url)?
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Normal);

        let pool = SqlitePoolOptions::new()
            .max_connections(5)
            .connect_with(opts)
            .await?;

        let store = Self { pool };
        store.init_schema().await?;
        Ok(store)
    }

    /// Opens an in-memory SQLite database, useful for tests.
    pub async fn open_in_memory() -> Result<Self, StoreError> {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await?;
        let store = Self { pool };
        store.init_schema().await?;
        Ok(store)
    }

    async fn init_schema(&self) -> Result<(), StoreError> {
        sqlx::query(
            r#"
            CREATE TABLE IF NOT EXISTS events (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp   TEXT NOT NULL,
                ingest_time TEXT NOT NULL,
                source_type TEXT NOT NULL,
                host_name   TEXT,
                host_ip     TEXT,
                app         TEXT,
                category    TEXT NOT NULL,
                action      TEXT,
                outcome     TEXT NOT NULL,
                src_ip      TEXT,
                src_port    INTEGER,
                dst_ip      TEXT,
                dst_port    INTEGER,
                protocol    TEXT,
                service     TEXT,
                user_name   TEXT,
                http_method TEXT,
                http_path   TEXT,
                http_status INTEGER,
                user_agent  TEXT,
                asset_name  TEXT,
                asset_criticality TEXT,
                threat_intel_match INTEGER NOT NULL DEFAULT 0,
                threat_intel_source TEXT,
                message     TEXT NOT NULL,
                raw         TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_events_ingest ON events(ingest_time);
            CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events(src_ip);
            CREATE INDEX IF NOT EXISTS idx_events_source ON events(source_type);

            CREATE TABLE IF NOT EXISTS alerts (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at   TEXT NOT NULL,
                rule_id      TEXT NOT NULL,
                rule_name    TEXT NOT NULL,
                severity     TEXT NOT NULL,
                risk_score   INTEGER NOT NULL DEFAULT 50,
                mitre        TEXT NOT NULL,
                group_key    TEXT NOT NULL,
                event_count  INTEGER NOT NULL,
                first_seen   TEXT NOT NULL,
                last_seen    TEXT NOT NULL,
                summary      TEXT NOT NULL,
                samples_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts(created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);

            CREATE TABLE IF NOT EXISTS cases (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                title           TEXT NOT NULL,
                severity        TEXT NOT NULL,
                status          TEXT NOT NULL,
                assignee        TEXT,
                alert_id        INTEGER,
                src_ip          TEXT,
                host_name       TEXT,
                sla_ack_due     TEXT NOT NULL,
                sla_contain_due TEXT NOT NULL,
                acknowledged_at TEXT,
                contained_at    TEXT,
                resolved_at     TEXT,
                notes           TEXT,
                pdp_required    INTEGER NOT NULL DEFAULT 0,
                created_at      TEXT NOT NULL,
                updated_at      TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_cases_status ON cases(status);

            CREATE TABLE IF NOT EXISTS response_actions (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id      INTEGER,
                case_id       INTEGER,
                target_ip     TEXT NOT NULL,
                action        TEXT NOT NULL,
                target_device TEXT NOT NULL,
                ttl_secs      INTEGER NOT NULL,
                status        TEXT NOT NULL,
                reason        TEXT NOT NULL,
                decided_by    TEXT,
                created_at    TEXT NOT NULL,
                decided_at    TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_actions_status ON response_actions(status);

            CREATE TABLE IF NOT EXISTS audit_logs (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                actor      TEXT NOT NULL,
                action     TEXT NOT NULL,
                target     TEXT NOT NULL,
                details    TEXT NOT NULL
            );
            "#,
        )
        .execute(&self.pool)
        .await?;
        self.migrate_events_enrichment_columns().await?;
        Ok(())
    }

    /// Ensures existing SQLite databases created prior to v0.3.0 gain enrichment columns.
    async fn migrate_events_enrichment_columns(&self) -> Result<(), StoreError> {
        let rows = sqlx::query("PRAGMA table_info(events)")
            .fetch_all(&self.pool)
            .await?;
        let existing: std::collections::HashSet<String> =
            rows.into_iter().map(|r| r.get::<String, _>("name")).collect();

        for (col, ddl) in [
            ("asset_name", "ALTER TABLE events ADD COLUMN asset_name TEXT"),
            (
                "asset_criticality",
                "ALTER TABLE events ADD COLUMN asset_criticality TEXT",
            ),
            (
                "threat_intel_match",
                "ALTER TABLE events ADD COLUMN threat_intel_match INTEGER NOT NULL DEFAULT 0",
            ),
            (
                "threat_intel_source",
                "ALTER TABLE events ADD COLUMN threat_intel_source TEXT",
            ),
        ] {
            if !existing.contains(col) {
                sqlx::query(ddl).execute(&self.pool).await?;
            }
        }
        Ok(())
    }

    pub async fn insert_event(&self, event: &Event) -> Result<i64, StoreError> {
        let res = bind_event_insert(event).execute(&self.pool).await?;
        Ok(res.last_insert_rowid())
    }

    /// Inserts a slice of normalized events inside a single SQLite transaction,
    /// drastically reducing fsync overhead under high-throughput bursts.
    pub async fn insert_events_batch(&self, events: &[Event]) -> Result<usize, StoreError> {
        if events.is_empty() {
            return Ok(0);
        }
        let mut tx = self.pool.begin().await?;
        for event in events {
            bind_event_insert(event).execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(events.len())
    }

    /// Deletes normalized events whose `ingest_time` is older than `retention_days`.
    /// Passing `0` disables pruning and returns `0`.
    pub async fn prune_old_events(&self, retention_days: u64) -> Result<u64, StoreError> {
        if retention_days == 0 {
            return Ok(0);
        }
        let cutoff = (chrono::Utc::now() - chrono::Duration::days(retention_days as i64)).to_rfc3339();
        let res = sqlx::query("DELETE FROM events WHERE ingest_time < ?1")
            .bind(cutoff)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }

    pub async fn insert_alert(&self, alert: &Alert) -> Result<i64, StoreError> {
        let samples_json = serde_json::to_string(&alert.samples)?;
        let mitre = alert.mitre.join(",");
        let res = sqlx::query(
            r#"
            INSERT INTO alerts (
                created_at, rule_id, rule_name, severity, risk_score, mitre,
                group_key, event_count, first_seen, last_seen, summary, samples_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
            "#,
        )
        .bind(alert.created_at.to_rfc3339())
        .bind(&alert.rule_id)
        .bind(&alert.rule_name)
        .bind(alert.severity.as_str())
        .bind(i64::from(alert.risk_score))
        .bind(mitre)
        .bind(alert.group_key())
        .bind(alert.event_count as i64)
        .bind(alert.first_seen.to_rfc3339())
        .bind(alert.last_seen.to_rfc3339())
        .bind(&alert.summary)
        .bind(samples_json)
        .execute(&self.pool)
        .await?;
        Ok(res.last_insert_rowid())
    }

    pub async fn search_events(&self, q: &EventQuery) -> Result<Vec<StoredEvent>, StoreError> {
        let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new(
            "SELECT id, timestamp, source_type, host_name, category, outcome, src_ip, user_name, asset_name, asset_criticality, threat_intel_match, threat_intel_source, message, raw FROM events WHERE 1=1",
        );

        if let Some(src) = &q.source_type {
            qb.push(" AND source_type = ").push_bind(src.to_ascii_lowercase());
        }
        if let Some(cat) = &q.category {
            qb.push(" AND category = ").push_bind(cat.to_ascii_lowercase());
        }
        if let Some(ip) = &q.src_ip {
            qb.push(" AND src_ip = ").push_bind(ip);
        }
        if let Some(text) = &q.contains {
            let pattern = format!("%{text}%");
            qb.push(" AND (message LIKE ")
                .push_bind(pattern.clone())
                .push(" OR raw LIKE ")
                .push_bind(pattern)
                .push(")");
        }

        let limit = if q.limit <= 0 { 50 } else { q.limit.min(500) };
        qb.push(" ORDER BY id DESC LIMIT ").push_bind(limit);

        let rows = qb.build().fetch_all(&self.pool).await?;
        Ok(rows
            .into_iter()
            .map(|r| StoredEvent {
                id: r.get("id"),
                timestamp: r.get("timestamp"),
                source_type: r.get("source_type"),
                host_name: r.get("host_name"),
                category: r.get("category"),
                outcome: r.get("outcome"),
                src_ip: r.get("src_ip"),
                user_name: r.get("user_name"),
                asset_name: r.get("asset_name"),
                asset_criticality: r.get("asset_criticality"),
                threat_intel_match: r.get::<i64, _>("threat_intel_match") != 0,
                threat_intel_source: r.get("threat_intel_source"),
                message: r.get("message"),
                raw: r.get("raw"),
            })
            .collect())
    }

    pub async fn list_alerts(
        &self,
        severity: Option<Severity>,
        limit: i64,
    ) -> Result<Vec<StoredAlert>, StoreError> {
        let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new(
            "SELECT id, created_at, rule_id, rule_name, severity, risk_score, mitre, group_key, event_count, summary FROM alerts WHERE 1=1",
        );
        if let Some(sev) = severity {
            qb.push(" AND severity = ").push_bind(sev.as_str());
        }
        let limit = if limit <= 0 { 50 } else { limit.min(500) };
        qb.push(" ORDER BY id DESC LIMIT ").push_bind(limit);

        let rows = qb.build().fetch_all(&self.pool).await?;
        Ok(rows
            .into_iter()
            .map(|r| StoredAlert {
                id: r.get("id"),
                created_at: r.get("created_at"),
                rule_id: r.get("rule_id"),
                rule_name: r.get("rule_name"),
                severity: r.get("severity"),
                risk_score: r.get("risk_score"),
                mitre: r.get("mitre"),
                group_key: r.get("group_key"),
                event_count: r.get("event_count"),
                summary: r.get("summary"),
            })
            .collect())
    }

    pub async fn stats(&self) -> Result<StoreStats, StoreError> {
        let total_events: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM events")
            .fetch_one(&self.pool)
            .await?;
        let total_alerts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM alerts")
            .fetch_one(&self.pool)
            .await?;
        Ok(StoreStats {
            total_events,
            total_alerts,
        })
    }
}

fn bind_event_insert(event: &Event) -> sqlx::query::Query<'_, Sqlite, sqlx::sqlite::SqliteArguments<'_>> {
    sqlx::query(
        r#"
        INSERT INTO events (
            timestamp, ingest_time, source_type, host_name, host_ip, app,
            category, action, outcome, src_ip, src_port, dst_ip, dst_port,
            protocol, service, user_name, http_method, http_path, http_status,
            user_agent, asset_name, asset_criticality, threat_intel_match, threat_intel_source,
            message, raw
        ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6,
            ?7, ?8, ?9, ?10, ?11, ?12, ?13,
            ?14, ?15, ?16, ?17, ?18, ?19,
            ?20, ?21, ?22, ?23, ?24,
            ?25, ?26
        )
        "#,
    )
    .bind(event.timestamp.to_rfc3339())
    .bind(event.ingest_time.to_rfc3339())
    .bind(event.source_type.as_str())
    .bind(&event.host_name)
    .bind(event.host_ip.map(|ip| ip.to_string()))
    .bind(&event.app)
    .bind(event.category.as_str())
    .bind(&event.action)
    .bind(event.outcome.as_str())
    .bind(event.src_ip.map(|ip| ip.to_string()))
    .bind(event.src_port.map(i64::from))
    .bind(event.dst_ip.map(|ip| ip.to_string()))
    .bind(event.dst_port.map(i64::from))
    .bind(&event.protocol)
    .bind(&event.service)
    .bind(&event.user_name)
    .bind(&event.http_method)
    .bind(&event.http_path)
    .bind(event.http_status.map(i64::from))
    .bind(&event.user_agent)
    .bind(&event.asset_name)
    .bind(event.asset_criticality.map(|c| c.as_str()))
    .bind(i64::from(event.threat_intel_match))
    .bind(&event.threat_intel_source)
    .bind(&event.message)
    .bind(&event.raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pantau_core::{RawLog, SourceType};

    #[tokio::test]
    async fn inserts_and_queries_events() {
        let store = Store::open_in_memory().await.unwrap();
        let mut ev = Event::from_raw(&RawLog::new(None, "Failed password for root"));
        ev.source_type = SourceType::Linux;
        ev.src_ip = Some("203.0.113.7".parse().unwrap());

        store.insert_event(&ev).await.unwrap();
        let found = store
            .search_events(&EventQuery {
                src_ip: Some("203.0.113.7".to_string()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].source_type, "linux");
    }

    #[tokio::test]
    async fn batches_event_inserts_and_prunes_by_retention() {
        let store = Store::open_in_memory().await.unwrap();
        let mut old_ev = Event::from_raw(&RawLog::new(None, "old log"));
        old_ev.ingest_time = chrono::Utc::now() - chrono::Duration::days(120);

        let fresh_ev = Event::from_raw(&RawLog::new(None, "fresh log"));

        let inserted = store.insert_events_batch(&[old_ev, fresh_ev]).await.unwrap();
        assert_eq!(inserted, 2);
        assert_eq!(store.stats().await.unwrap().total_events, 2);

        let pruned = store.prune_old_events(90).await.unwrap();
        assert_eq!(pruned, 1);
        assert_eq!(store.stats().await.unwrap().total_events, 1);
    }

    #[tokio::test]
    async fn case_lifecycle_and_audit_log() {
        let store = Store::open_in_memory().await.unwrap();
        let created = store
            .create_case(
                &CreateCase {
                    title: "SSH compromise on app-srv-01".to_string(),
                    severity: Severity::Critical,
                    alert_id: Some(1),
                    src_ip: Some("203.0.113.45".to_string()),
                    host_name: Some("app-srv-01".to_string()),
                    assignee: Some("analyst-l1".to_string()),
                    notes: None,
                    pdp_required: true,
                },
                "analyst-l1",
            )
            .await
            .unwrap();
        assert_eq!(created.status, "new");
        assert!(created.acknowledged_at.is_none());

        let updated = store
            .update_case(
                created.id,
                &UpdateCase {
                    status: Some("contained".to_string()),
                    ..Default::default()
                },
                "engineer-l2",
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(updated.status, "contained");
        assert!(updated.acknowledged_at.is_some());
        assert!(updated.contained_at.is_some());

        let audit = store.list_audit(10).await.unwrap();
        assert_eq!(audit.len(), 2);
    }

    #[tokio::test]
    async fn persists_enrichment_deduplicates_actions_and_tracks_containment_sla() {
        let store = Store::open_in_memory().await.unwrap();
        let mut ev = Event::from_raw(&RawLog::new(None, "web attack"));
        ev.source_type = SourceType::Web;
        ev.src_ip = Some("203.0.113.99".parse().unwrap());
        ev.asset_name = Some("Academic Portal".to_string());
        ev.asset_criticality = Some(pantau_core::Criticality::Critical);
        ev.threat_intel_match = true;
        ev.threat_intel_source = Some("abuse-ch".to_string());

        store.insert_event(&ev).await.unwrap();
        let found = store.search_events(&EventQuery::default()).await.unwrap();
        assert_eq!(found[0].asset_name.as_deref(), Some("Academic Portal"));
        assert_eq!(found[0].asset_criticality.as_deref(), Some("critical"));
        assert!(found[0].threat_intel_match);
        assert_eq!(found[0].threat_intel_source.as_deref(), Some("abuse-ch"));

        // Action deduplication & persistent recent block count.
        let now = chrono::Utc::now();
        assert!(!store.has_active_block_action("203.0.113.99", now).await.unwrap());
        let act_id = store
            .create_action(&CreateAction {
                alert_id: None,
                case_id: None,
                target_ip: "203.0.113.99".to_string(),
                action: "block_ip".to_string(),
                target_device: "mikrotik-dry-run".to_string(),
                ttl_secs: 3600,
                status: "pending_approval".to_string(),
                reason: "test".to_string(),
            })
            .await
            .unwrap();
        assert!(store.has_active_block_action("203.0.113.99", now).await.unwrap());

        store
            .update_action_status(act_id, "executed", "blocked", "l2-admin")
            .await
            .unwrap();
        assert!(store.has_active_block_action("203.0.113.99", now).await.unwrap());
        assert_eq!(
            store
                .recent_executed_blocks_count(now - chrono::Duration::hours(1))
                .await
                .unwrap(),
            1
        );

        store
            .update_action_status(act_id, "unblocked", "false positive", "l2-admin")
            .await
            .unwrap();
        assert!(!store.has_active_block_action("203.0.113.99", now).await.unwrap());

        // Containment SLA breach detection even after case is acknowledged (`triaged`).
        let case = store
            .create_case(
                &CreateCase {
                    title: "Critical incident".to_string(),
                    severity: Severity::Critical,
                    alert_id: None,
                    src_ip: None,
                    host_name: None,
                    assignee: None,
                    notes: None,
                    pdp_required: false,
                },
                "pantau-auto",
            )
            .await
            .unwrap();
        store
            .update_case(
                case.id,
                &UpdateCase {
                    status: Some("triaged".to_string()),
                    ..Default::default()
                },
                "l1-analyst",
            )
            .await
            .unwrap();

        let breaches = store
            .overdue_sla_cases(now + chrono::Duration::hours(2))
            .await
            .unwrap();
        assert_eq!(breaches.len(), 1);
        assert_eq!(breaches[0].breach_type, "containment");
    }
}
