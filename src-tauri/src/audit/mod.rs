use std::path::PathBuf;
use std::sync::Mutex;

use async_trait::async_trait;
use chrono::{DateTime, NaiveDate, Utc};
use rusqlite::{params, params_from_iter, types::Value, Connection, Row};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::core::models::{ActorOrigin, AuditEvent, EnvironmentTier};
use crate::core::traits::{AuditSink, CoreError, CoreResult};
use crate::security::{ensure_private_dir, ensure_private_file, sha256_hex, SecretRedactor};

const GENESIS_HASH: &str = "GENESIS";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEventRecord {
    #[serde(flatten)]
    pub event: AuditEvent,
    pub prev_hash: Option<String>,
    pub event_hash: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditQueryFilter {
    pub from_iso: Option<String>,
    pub to_iso: Option<String>,
    pub host_alias: Option<String>,
    pub environment: Option<String>,
    pub actor_kind: Option<String>,
    pub decision_group: Option<String>,
    pub action: Option<String>,
    pub search: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditStats {
    pub total_matched: usize,
    pub total_all: usize,
    pub ai_events: usize,
    pub human_events: usize,
    pub blocked_or_rejected: usize,
    pub prod_events: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditQueryResult {
    pub events: Vec<AuditEventRecord>,
    pub stats: AuditStats,
    pub distinct_hosts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditIntegrityReport {
    pub total_events: usize,
    pub hashed_events: usize,
    pub legacy_unhashed: usize,
    pub valid: bool,
    pub first_broken_id: Option<String>,
    pub message: String,
}

/// SQLite-backed OSS implementation of [`AuditSink`] with tamper-evident SHA-256 hash chaining
/// and write-time secret redaction.
pub struct SqliteAuditSink {
    conn: Mutex<Connection>,
    redactor: SecretRedactor,
}

impl SqliteAuditSink {
    pub fn open(db_path: PathBuf) -> CoreResult<Self> {
        if let Some(parent) = db_path.parent() {
            ensure_private_dir(parent).map_err(|e| CoreError::Storage(e.to_string()))?;
        }
        let conn = Connection::open(&db_path).map_err(|e| CoreError::Storage(e.to_string()))?;
        ensure_private_file(&db_path);
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS audit_events (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                session_id TEXT NOT NULL,
                host_alias TEXT NOT NULL,
                environment TEXT NOT NULL,
                actor_json TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT,
                decision TEXT NOT NULL,
                exit_code INTEGER,
                summary TEXT,
                prev_hash TEXT,
                event_hash TEXT
            );",
        )
        .map_err(|e| CoreError::Storage(e.to_string()))?;

        // Forward-compatible migration for existing audit.db files
        Self::ensure_column(&conn, "prev_hash", "TEXT")?;
        Self::ensure_column(&conn, "event_hash", "TEXT")?;

        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_events(timestamp DESC);
             CREATE INDEX IF NOT EXISTS idx_audit_host ON audit_events(host_alias);
             CREATE INDEX IF NOT EXISTS idx_audit_env ON audit_events(environment);
             CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_events(action);",
        )
        .map_err(|e| CoreError::Storage(e.to_string()))?;

        Ok(Self {
            conn: Mutex::new(conn),
            redactor: SecretRedactor::new(),
        })
    }

    fn ensure_column(conn: &Connection, col: &str, col_type: &str) -> CoreResult<()> {
        let mut stmt = conn
            .prepare("PRAGMA table_info(audit_events)")
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let exists = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(|e| CoreError::Storage(e.to_string()))?
            .filter_map(|r| r.ok())
            .any(|name| name == col);
        if !exists {
            conn.execute(
                &format!("ALTER TABLE audit_events ADD COLUMN {col} {col_type}"),
                [],
            )
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn compute_event_hash(
        prev_hash: &str,
        id: &str,
        timestamp: &str,
        session_id: &str,
        host_alias: &str,
        env_json: &str,
        actor_json: &str,
        action: &str,
        target: Option<&str>,
        decision: &str,
        exit_code: Option<i32>,
        summary: Option<&str>,
    ) -> String {
        let canonical = serde_json::to_string(&(
            prev_hash,
            id,
            timestamp,
            session_id,
            host_alias,
            env_json,
            actor_json,
            action,
            target,
            decision,
            exit_code,
            summary,
        ))
        .unwrap_or_default();
        sha256_hex(canonical.as_bytes())
    }

    fn parse_row(row: &Row<'_>) -> rusqlite::Result<AuditEventRecord> {
        let id_str: String = row.get(0)?;
        let ts_str: String = row.get(1)?;
        let env_str: String = row.get(4)?;
        let actor_str: String = row.get(5)?;

        let id = Uuid::parse_str(&id_str).unwrap_or_else(|_| Uuid::new_v4());
        let timestamp = DateTime::parse_from_rfc3339(&ts_str)
            .map(|dt| dt.with_timezone(&Utc))
            .unwrap_or_else(|_| Utc::now());
        let environment: EnvironmentTier =
            serde_json::from_str(&env_str).unwrap_or(EnvironmentTier::Dev);
        let actor: ActorOrigin =
            serde_json::from_str(&actor_str).unwrap_or(ActorOrigin::Human);

        Ok(AuditEventRecord {
            event: AuditEvent {
                id,
                timestamp,
                session_id: row.get(2)?,
                host_alias: row.get(3)?,
                environment,
                actor,
                action: row.get(6)?,
                target: row.get(7)?,
                decision: row.get(8)?,
                exit_code: row.get(9)?,
                summary: row.get(10)?,
            },
            prev_hash: row.get(11)?,
            event_hash: row.get(12)?,
        })
    }

    fn normalize_iso_bound(raw: &str, end_of_day: bool) -> Option<String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
            return Some(dt.with_timezone(&Utc).to_rfc3339());
        }
        if let Ok(d) = NaiveDate::parse_from_str(trimmed, "%Y-%m-%d") {
            let naive = if end_of_day {
                d.and_hms_micro_opt(23, 59, 59, 999_999)?
            } else {
                d.and_hms_opt(0, 0, 0)?
            };
            return Some(DateTime::<Utc>::from_naive_utc_and_offset(naive, Utc).to_rfc3339());
        }
        None
    }

    fn build_filter_where(filter: &AuditQueryFilter) -> (String, Vec<Value>) {
        let mut clauses: Vec<String> = Vec::new();
        let mut values: Vec<Value> = Vec::new();

        if let Some(from) = filter
            .from_iso
            .as_deref()
            .and_then(|s| Self::normalize_iso_bound(s, false))
        {
            values.push(Value::Text(from));
            clauses.push(format!("julianday(timestamp) >= julianday(?{})", values.len()));
        }

        if let Some(to) = filter
            .to_iso
            .as_deref()
            .and_then(|s| Self::normalize_iso_bound(s, true))
        {
            values.push(Value::Text(to));
            clauses.push(format!("julianday(timestamp) <= julianday(?{})", values.len()));
        }

        if let Some(host) = filter.host_alias.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            values.push(Value::Text(host.to_string()));
            clauses.push(format!("host_alias = ?{}", values.len()));
        }

        if let Some(env) = filter.environment.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let lower = env.to_ascii_lowercase();
            values.push(Value::Text(format!("\"{lower}\"")));
            clauses.push(format!("LOWER(environment) = ?{}", values.len()));
        }

        if let Some(actor) = filter.actor_kind.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            match actor.to_ascii_lowercase().as_str() {
                "human" => clauses.push("actor_json LIKE '%\"human\"%'".to_string()),
                "ai" | "mcp" | "mcp_client" => {
                    clauses.push("actor_json LIKE '%\"mcp_client\"%'".to_string())
                }
                _ => {}
            }
        }

        if let Some(group) = filter
            .decision_group
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            match group.to_ascii_lowercase().as_str() {
                "allowed" => clauses.push(
                    "(decision IN ('human_executed','auto_allowed','approved','approved_with_edits','allowed') OR decision LIKE 'restored%')"
                        .to_string(),
                ),
                "blocked" => clauses.push("LOWER(decision) LIKE '%block%'".to_string()),
                "rejected" => clauses.push(
                    "(LOWER(decision) LIKE '%reject%' OR LOWER(decision) LIKE '%timeout%' OR LOWER(decision) LIKE '%abort%')"
                        .to_string(),
                ),
                "blocked_or_rejected" => clauses.push(
                    "(LOWER(decision) LIKE '%block%' OR LOWER(decision) LIKE '%reject%' OR LOWER(decision) LIKE '%timeout%' OR LOWER(decision) LIKE '%abort%')"
                        .to_string(),
                ),
                "failed" => clauses.push("(exit_code IS NOT NULL AND exit_code != 0)".to_string()),
                other => {
                    values.push(Value::Text(other.to_string()));
                    clauses.push(format!("LOWER(decision) = ?{}", values.len()));
                }
            }
        }

        if let Some(action) = filter.action.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            values.push(Value::Text(action.to_string()));
            clauses.push(format!("action = ?{}", values.len()));
        }

        if let Some(q) = filter.search.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let escaped = q
                .to_ascii_lowercase()
                .replace('\\', "\\\\")
                .replace('%', "\\%")
                .replace('_', "\\_");
            let pat = format!("%{escaped}%");
            values.push(Value::Text(pat));
            let idx = values.len();
            clauses.push(format!(
                "(LOWER(COALESCE(target,'')) LIKE ?{idx} ESCAPE '\\' OR LOWER(COALESCE(summary,'')) LIKE ?{idx} ESCAPE '\\' OR LOWER(action) LIKE ?{idx} ESCAPE '\\' OR LOWER(host_alias) LIKE ?{idx} ESCAPE '\\' OR LOWER(decision) LIKE ?{idx} ESCAPE '\\')"
            ));
        }

        if clauses.is_empty() {
            (String::new(), values)
        } else {
            (format!("WHERE {}", clauses.join(" AND ")), values)
        }
    }

    pub fn query_filtered(&self, filter: &AuditQueryFilter) -> CoreResult<AuditQueryResult> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| CoreError::Storage(e.to_string()))?;

        let (where_sql, mut values) = Self::build_filter_where(filter);
        let limit = filter.limit.unwrap_or(500).clamp(1, 10_000) as i64;

        let stats_sql = format!(
            "SELECT
                COUNT(*),
                COALESCE(SUM(CASE WHEN actor_json LIKE '%\"mcp_client\"%' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN actor_json LIKE '%\"human\"%' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN LOWER(decision) LIKE '%block%' OR LOWER(decision) LIKE '%reject%' OR LOWER(decision) LIKE '%timeout%' OR LOWER(decision) LIKE '%abort%' THEN 1 ELSE 0 END), 0),
                COALESCE(SUM(CASE WHEN LOWER(environment) = '\"prod\"' THEN 1 ELSE 0 END), 0)
             FROM audit_events {where_sql}"
        );
        let (total_matched, ai_events, human_events, blocked_or_rejected, prod_events) = conn
            .query_row(&stats_sql, params_from_iter(values.iter()), |row| {
                Ok((
                    row.get::<_, i64>(0)? as usize,
                    row.get::<_, i64>(1)? as usize,
                    row.get::<_, i64>(2)? as usize,
                    row.get::<_, i64>(3)? as usize,
                    row.get::<_, i64>(4)? as usize,
                ))
            })
            .map_err(|e| CoreError::Storage(e.to_string()))?;

        let total_all: usize = conn
            .query_row("SELECT COUNT(*) FROM audit_events", [], |row| {
                row.get::<_, i64>(0).map(|v| v as usize)
            })
            .map_err(|e| CoreError::Storage(e.to_string()))?;

        let mut hosts_stmt = conn
            .prepare("SELECT DISTINCT host_alias FROM audit_events ORDER BY host_alias ASC")
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let distinct_hosts: Vec<String> = hosts_stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| CoreError::Storage(e.to_string()))?
            .filter_map(|r| r.ok())
            .collect();

        values.push(Value::Integer(limit));
        let limit_idx = values.len();
        let data_sql = format!(
            "SELECT id, timestamp, session_id, host_alias, environment, actor_json, action, target, decision, exit_code, summary, prev_hash, event_hash
             FROM audit_events
             {where_sql}
             ORDER BY timestamp DESC, rowid DESC
             LIMIT ?{limit_idx}"
        );

        let mut stmt = conn
            .prepare(&data_sql)
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params_from_iter(values.iter()), Self::parse_row)
            .map_err(|e| CoreError::Storage(e.to_string()))?;

        let mut events = Vec::new();
        for row in rows {
            events.push(row.map_err(|e| CoreError::Storage(e.to_string()))?);
        }

        Ok(AuditQueryResult {
            events,
            stats: AuditStats {
                total_matched,
                total_all,
                ai_events,
                human_events,
                blocked_or_rejected,
                prod_events,
            },
            distinct_hosts,
        })
    }

    /// Walks all stored rows chronologically and verifies the SHA-256 hash chain.
    pub fn verify_integrity(&self) -> CoreResult<AuditIntegrityReport> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT id, timestamp, session_id, host_alias, environment, actor_json, action, target, decision, exit_code, summary, prev_hash, event_hash
                 FROM audit_events
                 ORDER BY rowid ASC",
            )
            .map_err(|e| CoreError::Storage(e.to_string()))?;

        let mut rows = stmt
            .query([])
            .map_err(|e| CoreError::Storage(e.to_string()))?;

        let mut total_events = 0usize;
        let mut hashed_events = 0usize;
        let mut legacy_unhashed = 0usize;
        let mut expected_prev = GENESIS_HASH.to_string();
        let mut first_broken_id: Option<String> = None;

        while let Some(row) = rows
            .next()
            .map_err(|e| CoreError::Storage(e.to_string()))?
        {
            total_events += 1;
            let id: String = row.get(0).map_err(|e| CoreError::Storage(e.to_string()))?;
            let timestamp: String = row.get(1).map_err(|e| CoreError::Storage(e.to_string()))?;
            let session_id: String = row.get(2).map_err(|e| CoreError::Storage(e.to_string()))?;
            let host_alias: String = row.get(3).map_err(|e| CoreError::Storage(e.to_string()))?;
            let env_json: String = row.get(4).map_err(|e| CoreError::Storage(e.to_string()))?;
            let actor_json: String = row.get(5).map_err(|e| CoreError::Storage(e.to_string()))?;
            let action: String = row.get(6).map_err(|e| CoreError::Storage(e.to_string()))?;
            let target: Option<String> = row.get(7).map_err(|e| CoreError::Storage(e.to_string()))?;
            let decision: String = row.get(8).map_err(|e| CoreError::Storage(e.to_string()))?;
            let exit_code: Option<i32> = row.get(9).map_err(|e| CoreError::Storage(e.to_string()))?;
            let summary: Option<String> = row.get(10).map_err(|e| CoreError::Storage(e.to_string()))?;
            let prev_hash: Option<String> = row.get(11).map_err(|e| CoreError::Storage(e.to_string()))?;
            let event_hash: Option<String> = row.get(12).map_err(|e| CoreError::Storage(e.to_string()))?;

            match (prev_hash.as_deref(), event_hash.as_deref()) {
                (None, None) if hashed_events == 0 => {
                    legacy_unhashed += 1;
                }
                (Some(prev), Some(stored_hash)) => {
                    hashed_events += 1;
                    let recomputed = Self::compute_event_hash(
                        prev,
                        &id,
                        &timestamp,
                        &session_id,
                        &host_alias,
                        &env_json,
                        &actor_json,
                        &action,
                        target.as_deref(),
                        &decision,
                        exit_code,
                        summary.as_deref(),
                    );
                    if prev != expected_prev || recomputed != stored_hash {
                        if first_broken_id.is_none() {
                            first_broken_id = Some(id.clone());
                        }
                    }
                    expected_prev = stored_hash.to_string();
                }
                _ => {
                    hashed_events += 1;
                    if first_broken_id.is_none() {
                        first_broken_id = Some(id);
                    }
                }
            }
        }

        let valid = first_broken_id.is_none();
        let message = if !valid {
            format!(
                "Hash-chain mismatch detected starting at event {}",
                first_broken_id.as_deref().unwrap_or("unknown")
            )
        } else if total_events == 0 {
            "Audit log is empty (chain initialized at GENESIS).".to_string()
        } else if legacy_unhashed > 0 && hashed_events > 0 {
            format!(
                "Verified {hashed_events} hash-chained events ({legacy_unhashed} legacy pre-chain events)."
            )
        } else if legacy_unhashed > 0 {
            format!("Only {legacy_unhashed} legacy unhashed events present.")
        } else {
            format!("All {hashed_events} events verified against SHA-256 chain.")
        };

        Ok(AuditIntegrityReport {
            total_events,
            hashed_events,
            legacy_unhashed,
            valid,
            first_broken_id,
            message,
        })
    }

    fn csv_cell(raw: &str) -> String {
        let needs_formula_guard = matches!(
            raw.chars().next(),
            Some('=' | '+' | '-' | '@' | '\t' | '\r')
        );
        let safe = if needs_formula_guard {
            format!("'{raw}")
        } else {
            raw.to_string()
        };
        let escaped = safe.replace('"', "\"\"");
        format!("\"{escaped}\"")
    }

    fn md_cell(raw: &str) -> String {
        raw.replace('\\', "\\\\")
            .replace('|', "\\|")
            .replace('\r', "")
            .replace('\n', " ")
    }

    fn profile_label(env: EnvironmentTier) -> &'static str {
        match env {
            EnvironmentTier::Dev => "OPEN",
            EnvironmentTier::Staging => "SCOPED",
            EnvironmentTier::Prod => "STRICT",
            EnvironmentTier::Locked => "HUMAN-ONLY",
        }
    }

    fn profile_filter_label(raw: &str) -> String {
        match raw.trim().to_ascii_lowercase().as_str() {
            "dev" => "OPEN".to_string(),
            "staging" => "SCOPED".to_string(),
            "prod" => "STRICT".to_string(),
            "locked" => "HUMAN-ONLY".to_string(),
            other => other.to_ascii_uppercase(),
        }
    }

    fn render_shell_script(records: &[AuditEventRecord]) -> String {
        let mut script = String::from(
            "#!/usr/bin/env bash\nset -euo pipefail\n# Exported by WizSSH Audit Trail\n\n",
        );
        for rec in records.iter().rev() {
            let ev = &rec.event;
            if ev.action == "exec" || ev.action == "mcp_exec" || ev.action == "mcp_docker_action" {
                if let Some(cmd) = &ev.target {
                    let actor = match &ev.actor {
                        ActorOrigin::Human => "human".to_string(),
                        ActorOrigin::McpClient { client_name } => format!("mcp:{client_name}"),
                    };
                    let executed = matches!(
                        ev.decision.as_str(),
                        "human_executed"
                            | "auto_allowed"
                            | "approved"
                            | "approved_with_edits"
                            | "auto_approved_window"
                            | "auto_approved_full_dev"
                            | "auto_approved_policy"
                    );
                    if executed {
                        script.push_str(&format!(
                            "# [{}] host={} actor={} decision={}\n{}\n\n",
                            ev.timestamp.to_rfc3339(),
                            ev.host_alias,
                            actor,
                            ev.decision,
                            cmd
                        ));
                    } else {
                        let safe_cmd = cmd.replace('\n', "\n# ");
                        script.push_str(&format!(
                            "# [{}] host={} actor={} decision={} (NOT EXECUTED)\n# {}\n\n",
                            ev.timestamp.to_rfc3339(),
                            ev.host_alias,
                            actor,
                            ev.decision,
                            safe_cmd
                        ));
                    }
                }
            }
        }
        script
    }

    pub fn export_filtered(&self, format: &str, filter: &AuditQueryFilter) -> CoreResult<String> {
        let mut effective = filter.clone();
        if effective.limit.is_none() {
            effective.limit = Some(5000);
        }
        let result = self.query_filtered(&effective)?;
        match format.to_ascii_lowercase().as_str() {
            "sh" => Ok(Self::render_shell_script(&result.events)),
            "jsonl" => {
                let mut out = String::new();
                for rec in &result.events {
                    let obj = serde_json::json!({
                        "schema": "wizssh.audit.v2",
                        "id": rec.event.id,
                        "timestamp": rec.event.timestamp.to_rfc3339(),
                        "session_id": rec.event.session_id,
                        "host_alias": rec.event.host_alias,
                        "environment": rec.event.environment,
                        "actor": rec.event.actor,
                        "action": rec.event.action,
                        "target": rec.event.target,
                        "decision": rec.event.decision,
                        "exit_code": rec.event.exit_code,
                        "summary": rec.event.summary,
                        "prev_hash": rec.prev_hash,
                        "event_hash": rec.event_hash,
                    });
                    let line = serde_json::to_string(&obj)
                        .map_err(|e| CoreError::Storage(e.to_string()))?;
                    out.push_str(&line);
                    out.push('\n');
                }
                Ok(out)
            }
            "csv" => {
                let mut out = String::from(
                    "timestamp,id,session_id,host_alias,profile,actor_kind,actor_name,action,decision,exit_code,summary,target,event_hash\n",
                );
                for rec in &result.events {
                    let ev = &rec.event;
                    let (actor_kind, actor_name) = match &ev.actor {
                        ActorOrigin::Human => ("human", "human"),
                        ActorOrigin::McpClient { client_name } => {
                            ("mcp_client", client_name.as_str())
                        }
                    };
                    let profile_label = Self::profile_label(ev.environment);
                    let exit_str = ev
                        .exit_code
                        .map(|c| c.to_string())
                        .unwrap_or_default();
                    let cols = [
                        Self::csv_cell(&ev.timestamp.to_rfc3339()),
                        Self::csv_cell(&ev.id.to_string()),
                        Self::csv_cell(&ev.session_id),
                        Self::csv_cell(&ev.host_alias),
                        Self::csv_cell(profile_label),
                        Self::csv_cell(actor_kind),
                        Self::csv_cell(actor_name),
                        Self::csv_cell(&ev.action),
                        Self::csv_cell(&ev.decision),
                        Self::csv_cell(&exit_str),
                        Self::csv_cell(ev.summary.as_deref().unwrap_or("")),
                        Self::csv_cell(ev.target.as_deref().unwrap_or("")),
                        Self::csv_cell(rec.event_hash.as_deref().unwrap_or("")),
                    ];
                    out.push_str(&cols.join(","));
                    out.push('\n');
                }
                Ok(out)
            }
            "md" | "markdown" => {
                let integrity = self.verify_integrity()?;
                let mut md = String::new();
                md.push_str("# WizSSH Audit & Compliance Report\n\n");
                md.push_str(&format!("- **Generated (UTC):** `{}`\n", Utc::now().to_rfc3339()));
                md.push_str(&format!(
                    "- **Chain Integrity:** {} (`{}`)\n",
                    if integrity.valid { "VERIFIED" } else { "TAMPERING DETECTED" },
                    integrity.message
                ));
                md.push_str(&format!(
                    "- **Scope:** `{}` matched events (out of `{}` total stored)\n",
                    result.stats.total_matched, result.stats.total_all
                ));
                if let Some(h) = &filter.host_alias {
                    md.push_str(&format!("- **Host Filter:** `{h}`\n"));
                }
                if let Some(e) = &filter.environment {
                    md.push_str(&format!("- **Profile Filter:** `{}`\n", Self::profile_filter_label(e)));
                }
                if let (Some(f), Some(t)) = (&filter.from_iso, &filter.to_iso) {
                    md.push_str(&format!("- **Time Window:** `{f}` -> `{t}`\n"));
                } else if let Some(f) = &filter.from_iso {
                    md.push_str(&format!("- **From:** `{f}`\n"));
                }

                md.push_str("\n## Summary Metrics\n\n");
                md.push_str("| Metric | Count |\n| --- | ---: |\n");
                md.push_str(&format!("| Matched Events | {} |\n", result.stats.total_matched));
                md.push_str(&format!("| AI (MCP) Actions | {} |\n", result.stats.ai_events));
                md.push_str(&format!("| Human Actions | {} |\n", result.stats.human_events));
                md.push_str(&format!("| Blocked / Rejected / Timed Out | {} |\n", result.stats.blocked_or_rejected));
                md.push_str(&format!("| STRICT Profile Events | {} |\n\n", result.stats.prod_events));

                md.push_str("## Event Log (Chronological)\n\n");
                md.push_str("| Timestamp (UTC) | Actor | Host | Profile | Action | Summary | Target | Decision | Exit | Hash |\n");
                md.push_str("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n");
                for rec in result.events.iter().rev() {
                    let ev = &rec.event;
                    let actor = match &ev.actor {
                        ActorOrigin::Human => "Human".to_string(),
                        ActorOrigin::McpClient { client_name } => format!("AI ({client_name})"),
                    };
                    let profile_label = Self::profile_label(ev.environment);
                    let exit_str = ev
                        .exit_code
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "—".to_string());
                    let short_hash = rec
                        .event_hash
                        .as_deref()
                        .map(|h| &h[..h.len().min(12)])
                        .unwrap_or("legacy");
                    md.push_str(&format!(
                        "| `{}` | {} | `{}` | `{}` | `{}` | {} | `{}` | {} | {} | `{}` |\n",
                        ev.timestamp.to_rfc3339(),
                        Self::md_cell(&actor),
                        Self::md_cell(&ev.host_alias),
                        profile_label,
                        Self::md_cell(&ev.action),
                        Self::md_cell(ev.summary.as_deref().unwrap_or("—")),
                        Self::md_cell(ev.target.as_deref().unwrap_or("—")),
                        Self::md_cell(&ev.decision),
                        exit_str,
                        short_hash,
                    ));
                }
                Ok(md)
            }
            other => Err(CoreError::Storage(format!(
                "Unsupported audit export format: {other}"
            ))),
        }
    }

    /// Exports recent executed shell commands as a reproducible POSIX `.sh` script.
    pub fn export_shell_script(&self, limit: usize) -> CoreResult<String> {
        let filter = AuditQueryFilter {
            limit: Some(limit),
            ..Default::default()
        };
        let result = self.query_filtered(&filter)?;
        Ok(Self::render_shell_script(&result.events))
    }

    pub fn export_jsonl(&self, limit: usize) -> CoreResult<String> {
        let filter = AuditQueryFilter {
            limit: Some(limit),
            ..Default::default()
        };
        self.export_filtered("jsonl", &filter)
    }

    fn recent_sync(&self, limit: usize) -> CoreResult<Vec<AuditEvent>> {
        let filter = AuditQueryFilter {
            limit: Some(limit),
            ..Default::default()
        };
        Ok(self
            .query_filtered(&filter)?
            .events
            .into_iter()
            .map(|r| r.event)
            .collect())
    }
}

#[async_trait]
impl AuditSink for SqliteAuditSink {
    async fn record(&self, mut event: AuditEvent) -> CoreResult<()> {
        if let Some(t) = event.target.take() {
            let (redacted, _) = self.redactor.redact(&t);
            event.target = Some(redacted);
        }
        if let Some(s) = event.summary.take() {
            let (redacted, _) = self.redactor.redact(&s);
            event.summary = Some(redacted);
        }

        let id_str = event.id.to_string();
        let ts_str = event.timestamp.to_rfc3339();
        let env_json = serde_json::to_string(&event.environment)
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let actor_json =
            serde_json::to_string(&event.actor).map_err(|e| CoreError::Storage(e.to_string()))?;

        let conn = self
            .conn
            .lock()
            .map_err(|e| CoreError::Storage(e.to_string()))?;

        let prev_hash: String = conn
            .query_row(
                "SELECT event_hash FROM audit_events WHERE event_hash IS NOT NULL ORDER BY rowid DESC LIMIT 1",
                [],
                |row| row.get::<_, String>(0),
            )
            .unwrap_or_else(|_| GENESIS_HASH.to_string());

        let event_hash = Self::compute_event_hash(
            &prev_hash,
            &id_str,
            &ts_str,
            &event.session_id,
            &event.host_alias,
            &env_json,
            &actor_json,
            &event.action,
            event.target.as_deref(),
            &event.decision,
            event.exit_code,
            event.summary.as_deref(),
        );

        conn.execute(
            "INSERT INTO audit_events (id, timestamp, session_id, host_alias, environment, actor_json, action, target, decision, exit_code, summary, prev_hash, event_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                id_str,
                ts_str,
                event.session_id,
                event.host_alias,
                env_json,
                actor_json,
                event.action,
                event.target,
                event.decision,
                event.exit_code,
                event.summary,
                prev_hash,
                event_hash,
            ],
        )
        .map_err(|e| CoreError::Storage(e.to_string()))?;
        Ok(())
    }

    async fn recent(&self, limit: usize) -> CoreResult<Vec<AuditEvent>> {
        self.recent_sync(limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    fn mk_event(
        host: &str,
        env: EnvironmentTier,
        actor: ActorOrigin,
        action: &str,
        target: &str,
        decision: &str,
        exit_code: Option<i32>,
        ts: DateTime<Utc>,
    ) -> AuditEvent {
        AuditEvent {
            id: Uuid::new_v4(),
            timestamp: ts,
            session_id: "s1".into(),
            host_alias: host.into(),
            environment: env,
            actor,
            action: action.into(),
            target: Some(target.into()),
            decision: decision.into(),
            exit_code,
            summary: Some("ok".into()),
        }
    }

    #[tokio::test]
    async fn export_shell_script_comments_out_blocked_and_rejected_commands() {
        let dir = std::env::temp_dir().join(format!("wizssh_audit_{}", Uuid::new_v4()));
        let sink = SqliteAuditSink::open(dir.join("audit.db")).unwrap();
        let now = Utc::now();

        sink.record(mk_event(
            "prod",
            EnvironmentTier::Prod,
            ActorOrigin::McpClient {
                client_name: "mcp".into(),
            },
            "mcp_exec",
            "nginx -t",
            "auto_allowed",
            Some(0),
            now,
        ))
        .await
        .unwrap();
        sink.record(mk_event(
            "prod",
            EnvironmentTier::Prod,
            ActorOrigin::McpClient {
                client_name: "mcp".into(),
            },
            "mcp_exec",
            "rm -rf /",
            "hard_blocked",
            None,
            now + Duration::seconds(1),
        ))
        .await
        .unwrap();
        sink.record(mk_event(
            "prod",
            EnvironmentTier::Prod,
            ActorOrigin::McpClient {
                client_name: "mcp".into(),
            },
            "mcp_exec",
            "cat /opt/.env",
            "blocked_secret_shield",
            None,
            now + Duration::seconds(2),
        ))
        .await
        .unwrap();
        sink.record(mk_event(
            "prod",
            EnvironmentTier::Prod,
            ActorOrigin::McpClient {
                client_name: "mcp".into(),
            },
            "mcp_exec",
            "systemctl restart nginx",
            "rejected",
            None,
            now + Duration::seconds(3),
        ))
        .await
        .unwrap();

        let script = sink.export_shell_script(20).unwrap();
        assert!(script.contains("\nnginx -t\n"));
        assert!(!script.contains("\nrm -rf /\n"));
        assert!(!script.contains("\ncat /opt/.env\n"));
        assert!(!script.contains("\nsystemctl restart nginx\n"));
        assert!(script.contains("# rm -rf /"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn hash_chain_records_and_detects_tampering() {
        let dir = std::env::temp_dir().join(format!("wizssh_audit_chain_{}", Uuid::new_v4()));
        let sink = SqliteAuditSink::open(dir.join("audit.db")).unwrap();
        let now = Utc::now();

        let ev1 = mk_event(
            "dev-1",
            EnvironmentTier::Dev,
            ActorOrigin::Human,
            "exec",
            "uptime",
            "human_executed",
            Some(0),
            now,
        );
        let ev2 = mk_event(
            "prod-1",
            EnvironmentTier::Prod,
            ActorOrigin::McpClient {
                client_name: "mcp".into(),
            },
            "mcp_exec",
            "df -h",
            "auto_allowed",
            Some(0),
            now + Duration::seconds(1),
        );
        let ev2_id = ev2.id.to_string();
        let ev3 = mk_event(
            "prod-1",
            EnvironmentTier::Prod,
            ActorOrigin::Human,
            "exec",
            "whoami",
            "human_executed",
            Some(0),
            now + Duration::seconds(2),
        );

        sink.record(ev1).await.unwrap();
        sink.record(ev2).await.unwrap();
        sink.record(ev3).await.unwrap();

        let report = sink.verify_integrity().unwrap();
        assert!(report.valid);
        assert_eq!(report.hashed_events, 3);
        assert_eq!(report.first_broken_id, None);

        // Tamper directly with row 2 in SQLite
        {
            let conn = sink.conn.lock().unwrap();
            conn.execute(
                "UPDATE audit_events SET target = 'rm -rf /tmp/fake' WHERE id = ?1",
                params![ev2_id],
            )
            .unwrap();
        }

        let tampered = sink.verify_integrity().unwrap();
        assert!(!tampered.valid);
        assert_eq!(tampered.first_broken_id, Some(ev2_id));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn record_redacts_secrets_before_persisting() {
        let dir = std::env::temp_dir().join(format!("wizssh_audit_redact_{}", Uuid::new_v4()));
        let sink = SqliteAuditSink::open(dir.join("audit.db")).unwrap();
        let ev = AuditEvent {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            session_id: "s1".into(),
            host_alias: "dev".into(),
            environment: EnvironmentTier::Dev,
            actor: ActorOrigin::Human,
            action: "exec".into(),
            target: Some("curl -H 'Authorization: Bearer supersecret_token_value_12345' https://api.example.com".into()),
            decision: "human_executed".into(),
            exit_code: Some(0),
            summary: Some("ghp_1234567890abcdefghijklmnopqrstuvwxyz".into()),
        };

        sink.record(ev).await.unwrap();
        let rows = sink.recent(5).await.unwrap();
        assert_eq!(rows.len(), 1);
        let t = rows[0].target.as_deref().unwrap();
        let s = rows[0].summary.as_deref().unwrap();
        assert!(!t.contains("supersecret_token_value_12345"));
        assert!(!s.contains("ghp_1234567890abcdefghijklmnopqrstuvwxyz"));
        assert!(sink.verify_integrity().unwrap().valid);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn query_filtered_and_multi_format_exports_work() {
        let dir = std::env::temp_dir().join(format!("wizssh_audit_query_{}", Uuid::new_v4()));
        let sink = SqliteAuditSink::open(dir.join("audit.db")).unwrap();
        let base = DateTime::parse_from_rfc3339("2026-11-25T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);

        sink.record(mk_event(
            "web-prod",
            EnvironmentTier::Prod,
            ActorOrigin::McpClient {
                client_name: "mcp".into(),
            },
            "mcp_exec",
            "=cmd|' /C calc'!A0",
            "hard_blocked",
            None,
            base - Duration::hours(48),
        ))
        .await
        .unwrap();
        sink.record(mk_event(
            "web-staging",
            EnvironmentTier::Staging,
            ActorOrigin::Human,
            "exec",
            "systemctl status nginx",
            "human_executed",
            Some(0),
            base - Duration::hours(2),
        ))
        .await
        .unwrap();
        sink.record(mk_event(
            "web-prod",
            EnvironmentTier::Prod,
            ActorOrigin::McpClient {
                client_name: "mcp".into(),
            },
            "mcp_docker_action",
            "docker restart api",
            "approved",
            Some(1),
            base,
        ))
        .await
        .unwrap();

        let filtered = sink
            .query_filtered(&AuditQueryFilter {
                from_iso: Some((base - Duration::hours(6)).to_rfc3339()),
                environment: Some("PROD".into()),
                actor_kind: Some("ai".into()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(filtered.stats.total_matched, 1);
        assert_eq!(filtered.stats.total_all, 3);
        assert_eq!(filtered.events[0].event.host_alias, "web-prod");
        assert_eq!(filtered.distinct_hosts, vec!["web-prod", "web-staging"]);

        let csv = sink
            .export_filtered("csv", &AuditQueryFilter::default())
            .unwrap();
        assert!(csv.contains("\"'=cmd|' /C calc'!A0\""));
        assert!(csv.contains("timestamp,id,session_id"));

        let md = sink
            .export_filtered("md", &AuditQueryFilter::default())
            .unwrap();
        assert!(md.contains("# WizSSH Audit & Compliance Report"));
        assert!(md.contains("VERIFIED"));

        let jsonl = sink
            .export_filtered("jsonl", &AuditQueryFilter::default())
            .unwrap();
        assert!(jsonl.contains("\"schema\":\"wizssh.audit.v2\""));
        assert!(jsonl.contains("\"event_hash\""));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
