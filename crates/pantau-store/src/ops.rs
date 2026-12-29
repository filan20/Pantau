use std::collections::BTreeMap;

use chrono::{DateTime, Duration, Utc};
use pantau_core::Severity;
use serde::{Deserialize, Serialize};
use sqlx::{QueryBuilder, Row, Sqlite};

use crate::{Store, StoreError};

pub const VALID_CASE_STATUSES: &[&str] = &[
    "new",
    "triaged",
    "in_progress",
    "contained",
    "resolved",
    "closed",
    "false_positive",
];

#[derive(Debug, Clone, Deserialize)]
pub struct CreateCase {
    pub title: String,
    pub severity: Severity,
    pub alert_id: Option<i64>,
    pub src_ip: Option<String>,
    pub host_name: Option<String>,
    pub assignee: Option<String>,
    pub notes: Option<String>,
    #[serde(default)]
    pub pdp_required: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct UpdateCase {
    pub status: Option<String>,
    pub assignee: Option<String>,
    pub notes: Option<String>,
    pub pdp_required: Option<bool>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StoredCase {
    pub id: i64,
    pub title: String,
    pub severity: String,
    pub status: String,
    pub assignee: Option<String>,
    pub alert_id: Option<i64>,
    pub src_ip: Option<String>,
    pub host_name: Option<String>,
    pub sla_ack_due: String,
    pub sla_contain_due: String,
    pub acknowledged_at: Option<String>,
    pub contained_at: Option<String>,
    pub resolved_at: Option<String>,
    pub notes: Option<String>,
    pub pdp_required: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct CreateAction {
    pub alert_id: Option<i64>,
    pub case_id: Option<i64>,
    pub target_ip: String,
    pub action: String,
    pub target_device: String,
    pub ttl_secs: i64,
    pub status: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct StoredAction {
    pub id: i64,
    pub alert_id: Option<i64>,
    pub case_id: Option<i64>,
    pub target_ip: String,
    pub action: String,
    pub target_device: String,
    pub ttl_secs: i64,
    pub status: String,
    pub reason: String,
    pub decided_by: Option<String>,
    pub created_at: String,
    pub decided_at: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditEntry {
    pub id: i64,
    pub created_at: String,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub details: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct OverdueSla {
    pub case: StoredCase,
    /// Either `"acknowledge"` or `"containment"`.
    pub breach_type: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExecutiveReport {
    pub generated_at: String,
    pub total_events: i64,
    pub total_alerts: i64,
    pub alerts_by_severity: BTreeMap<String, i64>,
    pub open_cases: i64,
    pub overdue_sla_cases: i64,
    pub pending_actions: i64,
    pub executed_blocks: i64,
}

/// Returns `(ack_duration, containment_duration)` per BP-07 SLA matrix.
pub fn sla_deadlines(severity: Severity) -> (Duration, Duration) {
    match severity {
        Severity::Critical => (Duration::minutes(15), Duration::hours(1)),
        Severity::High => (Duration::minutes(30), Duration::hours(4)),
        Severity::Medium => (Duration::hours(4), Duration::hours(24)),
        Severity::Low => (Duration::hours(24), Duration::hours(72)),
    }
}

impl Store {
    pub async fn create_case(&self, req: &CreateCase, actor: &str) -> Result<StoredCase, StoreError> {
        let now = Utc::now();
        let (ack_dur, contain_dur) = sla_deadlines(req.severity);
        let now_str = now.to_rfc3339();
        let ack_due = (now + ack_dur).to_rfc3339();
        let contain_due = (now + contain_dur).to_rfc3339();

        let res = sqlx::query(
            r#"
            INSERT INTO cases (
                title, severity, status, assignee, alert_id, src_ip, host_name,
                sla_ack_due, sla_contain_due, notes, pdp_required, created_at, updated_at
            ) VALUES (?1, ?2, 'new', ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
            "#,
        )
        .bind(&req.title)
        .bind(req.severity.as_str())
        .bind(&req.assignee)
        .bind(req.alert_id)
        .bind(&req.src_ip)
        .bind(&req.host_name)
        .bind(&ack_due)
        .bind(&contain_due)
        .bind(&req.notes)
        .bind(i64::from(req.pdp_required))
        .bind(&now_str)
        .bind(&now_str)
        .execute(&self.pool)
        .await?;

        let id = res.last_insert_rowid();
        self.log_audit(
            actor,
            "case.create",
            &format!("case#{id}"),
            &format!("severity={} title={}", req.severity, req.title),
        )
        .await?;

        self.get_case(id)
            .await?
            .ok_or_else(|| StoreError::Sqlx(sqlx::Error::RowNotFound))
    }

    pub async fn get_case(&self, id: i64) -> Result<Option<StoredCase>, StoreError> {
        let row = sqlx::query(
            r#"
            SELECT id, title, severity, status, assignee, alert_id, src_ip, host_name,
                   sla_ack_due, sla_contain_due, acknowledged_at, contained_at, resolved_at,
                   notes, pdp_required, created_at, updated_at
            FROM cases WHERE id = ?1
            "#,
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(map_case))
    }

    pub async fn list_cases(
        &self,
        status: Option<&str>,
        limit: i64,
    ) -> Result<Vec<StoredCase>, StoreError> {
        let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new(
            "SELECT id, title, severity, status, assignee, alert_id, src_ip, host_name, sla_ack_due, sla_contain_due, acknowledged_at, contained_at, resolved_at, notes, pdp_required, created_at, updated_at FROM cases WHERE 1=1",
        );
        if let Some(st) = status {
            qb.push(" AND status = ").push_bind(st.to_ascii_lowercase());
        }
        let limit = if limit <= 0 { 50 } else { limit.min(500) };
        qb.push(" ORDER BY id DESC LIMIT ").push_bind(limit);
        let rows = qb.build().fetch_all(&self.pool).await?;
        Ok(rows.into_iter().map(map_case).collect())
    }

    pub async fn update_case(
        &self,
        id: i64,
        patch: &UpdateCase,
        actor: &str,
    ) -> Result<Option<StoredCase>, StoreError> {
        let Some(existing) = self.get_case(id).await? else {
            return Ok(None);
        };

        let now = Utc::now().to_rfc3339();
        let new_status = patch
            .status
            .as_deref()
            .map(str::to_ascii_lowercase)
            .unwrap_or(existing.status.clone());
        let new_assignee = patch.assignee.clone().or(existing.assignee.clone());
        let new_notes = patch.notes.clone().or(existing.notes.clone());
        let new_pdp = patch.pdp_required.unwrap_or(existing.pdp_required);

        let ack_at = if existing.acknowledged_at.is_none()
            && matches!(
                new_status.as_str(),
                "triaged" | "in_progress" | "contained" | "resolved" | "closed" | "false_positive"
            ) {
            Some(now.clone())
        } else {
            existing.acknowledged_at.clone()
        };

        let contain_at = if existing.contained_at.is_none()
            && matches!(new_status.as_str(), "contained" | "resolved" | "closed")
        {
            Some(now.clone())
        } else {
            existing.contained_at.clone()
        };

        let resolve_at = if existing.resolved_at.is_none()
            && matches!(new_status.as_str(), "resolved" | "closed" | "false_positive")
        {
            Some(now.clone())
        } else {
            existing.resolved_at.clone()
        };

        sqlx::query(
            r#"
            UPDATE cases
            SET status = ?1, assignee = ?2, notes = ?3, pdp_required = ?4,
                acknowledged_at = ?5, contained_at = ?6, resolved_at = ?7, updated_at = ?8
            WHERE id = ?9
            "#,
        )
        .bind(&new_status)
        .bind(&new_assignee)
        .bind(&new_notes)
        .bind(i64::from(new_pdp))
        .bind(&ack_at)
        .bind(&contain_at)
        .bind(&resolve_at)
        .bind(&now)
        .bind(id)
        .execute(&self.pool)
        .await?;

        self.log_audit(
            actor,
            "case.update",
            &format!("case#{id}"),
            &format!("status={}->{}", existing.status, new_status),
        )
        .await?;

        self.get_case(id).await
    }

    /// Returns unacknowledged open cases whose acknowledge SLA deadline has passed.
    pub async fn overdue_cases(&self, now: DateTime<Utc>) -> Result<Vec<StoredCase>, StoreError> {
        let now_str = now.to_rfc3339();
        let rows = sqlx::query(
            r#"
            SELECT id, title, severity, status, assignee, alert_id, src_ip, host_name,
                   sla_ack_due, sla_contain_due, acknowledged_at, contained_at, resolved_at,
                   notes, pdp_required, created_at, updated_at
            FROM cases
            WHERE status = 'new' AND acknowledged_at IS NULL AND sla_ack_due < ?1
            ORDER BY id ASC
            "#,
        )
        .bind(now_str)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows.into_iter().map(map_case).collect())
    }

    /// Returns all active SLA breaches covering both `acknowledge` and `containment` deadlines.
    pub async fn overdue_sla_cases(&self, now: DateTime<Utc>) -> Result<Vec<OverdueSla>, StoreError> {
        let now_str = now.to_rfc3339();
        let mut breaches = Vec::new();

        for case in self.overdue_cases(now).await? {
            breaches.push(OverdueSla {
                case,
                breach_type: "acknowledge",
            });
        }

        let contain_rows = sqlx::query(
            r#"
            SELECT id, title, severity, status, assignee, alert_id, src_ip, host_name,
                   sla_ack_due, sla_contain_due, acknowledged_at, contained_at, resolved_at,
                   notes, pdp_required, created_at, updated_at
            FROM cases
            WHERE status IN ('new', 'triaged', 'in_progress')
              AND contained_at IS NULL
              AND sla_contain_due < ?1
            ORDER BY id ASC
            "#,
        )
        .bind(now_str)
        .fetch_all(&self.pool)
        .await?;

        for row in contain_rows {
            breaches.push(OverdueSla {
                case: map_case(row),
                breach_type: "containment",
            });
        }

        Ok(breaches)
    }

    /// Returns `true` if `target_ip` already has a pending block approval or an active
    /// non-expired executed block (not yet unblocked).
    pub async fn has_active_block_action(
        &self,
        target_ip: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, StoreError> {
        let rows = sqlx::query(
            r#"
            SELECT status, ttl_secs, decided_at
            FROM response_actions
            WHERE action = 'block_ip'
              AND target_ip = ?1
              AND status IN ('pending_approval', 'executed')
            "#,
        )
        .bind(target_ip)
        .fetch_all(&self.pool)
        .await?;

        for r in rows {
            let status: String = r.get("status");
            if status == "pending_approval" {
                return Ok(true);
            }
            let ttl_secs: i64 = r.get("ttl_secs");
            if let Some(decided_raw) = r.get::<Option<String>, _>("decided_at")
                && let Ok(decided) = DateTime::parse_from_rfc3339(&decided_raw)
                && decided.with_timezone(&Utc) + Duration::seconds(ttl_secs.max(60)) > now
            {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Counts `block_ip` actions executed since `since` (used for persistent circuit breaking).
    pub async fn recent_executed_blocks_count(
        &self,
        since: DateTime<Utc>,
    ) -> Result<usize, StoreError> {
        let cnt: i64 = sqlx::query_scalar(
            r#"
            SELECT COUNT(*) FROM response_actions
            WHERE action = 'block_ip'
              AND status = 'executed'
              AND decided_at IS NOT NULL
              AND decided_at >= ?1
            "#,
        )
        .bind(since.to_rfc3339())
        .fetch_one(&self.pool)
        .await?;
        Ok(cnt.max(0) as usize)
    }

    pub async fn create_action(&self, req: &CreateAction) -> Result<i64, StoreError> {
        let now = Utc::now().to_rfc3339();
        let res = sqlx::query(
            r#"
            INSERT INTO response_actions (
                alert_id, case_id, target_ip, action, target_device,
                ttl_secs, status, reason, created_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
            "#,
        )
        .bind(req.alert_id)
        .bind(req.case_id)
        .bind(&req.target_ip)
        .bind(&req.action)
        .bind(&req.target_device)
        .bind(req.ttl_secs)
        .bind(&req.status)
        .bind(&req.reason)
        .bind(now)
        .execute(&self.pool)
        .await?;
        Ok(res.last_insert_rowid())
    }

    pub async fn get_action(&self, id: i64) -> Result<Option<StoredAction>, StoreError> {
        let row = sqlx::query(
            r#"
            SELECT id, alert_id, case_id, target_ip, action, target_device,
                   ttl_secs, status, reason, decided_by, created_at, decided_at
            FROM response_actions WHERE id = ?1
            "#,
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(map_action))
    }

    pub async fn list_actions(
        &self,
        status: Option<&str>,
        limit: i64,
    ) -> Result<Vec<StoredAction>, StoreError> {
        let mut qb: QueryBuilder<Sqlite> = QueryBuilder::new(
            "SELECT id, alert_id, case_id, target_ip, action, target_device, ttl_secs, status, reason, decided_by, created_at, decided_at FROM response_actions WHERE 1=1",
        );
        if let Some(st) = status {
            qb.push(" AND status = ").push_bind(st.to_ascii_lowercase());
        }
        let limit = if limit <= 0 { 50 } else { limit.min(500) };
        qb.push(" ORDER BY id DESC LIMIT ").push_bind(limit);
        let rows = qb.build().fetch_all(&self.pool).await?;
        Ok(rows.into_iter().map(map_action).collect())
    }

    pub async fn update_action_status(
        &self,
        id: i64,
        status: &str,
        reason: &str,
        decided_by: &str,
    ) -> Result<(), StoreError> {
        let now = Utc::now().to_rfc3339();
        sqlx::query(
            r#"
            UPDATE response_actions
            SET status = ?1, reason = ?2, decided_by = ?3, decided_at = ?4
            WHERE id = ?5
            "#,
        )
        .bind(status)
        .bind(reason)
        .bind(decided_by)
        .bind(now)
        .bind(id)
        .execute(&self.pool)
        .await?;

        self.log_audit(
            decided_by,
            &format!("action.{status}"),
            &format!("action#{id}"),
            reason,
        )
        .await?;
        Ok(())
    }

    pub async fn log_audit(
        &self,
        actor: &str,
        action: &str,
        target: &str,
        details: &str,
    ) -> Result<i64, StoreError> {
        let now = Utc::now().to_rfc3339();
        let res = sqlx::query(
            "INSERT INTO audit_logs (created_at, actor, action, target, details) VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .bind(now)
        .bind(actor)
        .bind(action)
        .bind(target)
        .bind(details)
        .execute(&self.pool)
        .await?;
        Ok(res.last_insert_rowid())
    }

    pub async fn list_audit(&self, limit: i64) -> Result<Vec<AuditEntry>, StoreError> {
        let limit = if limit <= 0 { 50 } else { limit.min(500) };
        let rows = sqlx::query(
            "SELECT id, created_at, actor, action, target, details FROM audit_logs ORDER BY id DESC LIMIT ?1",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| AuditEntry {
                id: r.get("id"),
                created_at: r.get("created_at"),
                actor: r.get("actor"),
                action: r.get("action"),
                target: r.get("target"),
                details: r.get("details"),
            })
            .collect())
    }

    pub async fn executive_report(&self) -> Result<ExecutiveReport, StoreError> {
        let stats = self.stats().await?;
        let sev_rows =
            sqlx::query("SELECT severity, COUNT(*) AS cnt FROM alerts GROUP BY severity")
                .fetch_all(&self.pool)
                .await?;
        let mut alerts_by_severity = BTreeMap::new();
        for r in sev_rows {
            alerts_by_severity.insert(r.get::<String, _>("severity"), r.get::<i64, _>("cnt"));
        }

        let open_cases: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM cases WHERE status NOT IN ('resolved', 'closed', 'false_positive')",
        )
        .fetch_one(&self.pool)
        .await?;

        let now = Utc::now();
        let overdue_sla_cases = self
            .overdue_sla_cases(now)
            .await?
            .into_iter()
            .map(|b| b.case.id)
            .collect::<std::collections::HashSet<_>>()
            .len() as i64;

        let pending_actions: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM response_actions WHERE status = 'pending_approval'",
        )
        .fetch_one(&self.pool)
        .await?;

        let executed_blocks: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM response_actions WHERE status = 'executed'",
        )
        .fetch_one(&self.pool)
        .await?;

        Ok(ExecutiveReport {
            generated_at: now.to_rfc3339(),
            total_events: stats.total_events,
            total_alerts: stats.total_alerts,
            alerts_by_severity,
            open_cases,
            overdue_sla_cases,
            pending_actions,
            executed_blocks,
        })
    }
}

fn map_case(r: sqlx::sqlite::SqliteRow) -> StoredCase {
    StoredCase {
        id: r.get("id"),
        title: r.get("title"),
        severity: r.get("severity"),
        status: r.get("status"),
        assignee: r.get("assignee"),
        alert_id: r.get("alert_id"),
        src_ip: r.get("src_ip"),
        host_name: r.get("host_name"),
        sla_ack_due: r.get("sla_ack_due"),
        sla_contain_due: r.get("sla_contain_due"),
        acknowledged_at: r.get("acknowledged_at"),
        contained_at: r.get("contained_at"),
        resolved_at: r.get("resolved_at"),
        notes: r.get("notes"),
        pdp_required: r.get::<i64, _>("pdp_required") != 0,
        created_at: r.get("created_at"),
        updated_at: r.get("updated_at"),
    }
}

fn map_action(r: sqlx::sqlite::SqliteRow) -> StoredAction {
    StoredAction {
        id: r.get("id"),
        alert_id: r.get("alert_id"),
        case_id: r.get("case_id"),
        target_ip: r.get("target_ip"),
        action: r.get("action"),
        target_device: r.get("target_device"),
        ttl_secs: r.get("ttl_secs"),
        status: r.get("status"),
        reason: r.get("reason"),
        decided_by: r.get("decided_by"),
        created_at: r.get("created_at"),
        decided_at: r.get("decided_at"),
    }
}
