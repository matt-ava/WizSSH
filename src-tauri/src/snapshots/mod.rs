use std::path::PathBuf;
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use similar::{ChangeTag, TextDiff};
use uuid::Uuid;

use crate::core::traits::{CoreError, CoreResult};
use crate::security::{ensure_private_dir, ensure_private_file};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffLineKind {
    Equal,
    Insert,
    Delete,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffLine {
    pub kind: DiffLineKind,
    pub old_line: Option<usize>,
    pub new_line: Option<usize>,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffPreview {
    pub lines: Vec<DiffLine>,
    pub added: usize,
    pub removed: usize,
    pub unchanged: usize,
}

/// Computes a structured line-by-line diff suitable for side-by-side or unified UI rendering.
/// Automatically collapses long unchanged runs (> 8 equal lines) when total lines exceed 300
/// so large config files render smoothly without DOM freezes.
pub fn compute_diff(original: &str, proposed: &str) -> DiffPreview {
    let diff = TextDiff::from_lines(original, proposed);
    let mut raw_lines = Vec::new();
    let mut added = 0;
    let mut removed = 0;
    let mut unchanged = 0;

    for change in diff.iter_all_changes() {
        let (kind, old_line, new_line) = match change.tag() {
            ChangeTag::Equal => {
                unchanged += 1;
                (
                    DiffLineKind::Equal,
                    change.old_index().map(|i| i + 1),
                    change.new_index().map(|i| i + 1),
                )
            }
            ChangeTag::Insert => {
                added += 1;
                (
                    DiffLineKind::Insert,
                    None,
                    change.new_index().map(|i| i + 1),
                )
            }
            ChangeTag::Delete => {
                removed += 1;
                (
                    DiffLineKind::Delete,
                    change.old_index().map(|i| i + 1),
                    None,
                )
            }
        };

        raw_lines.push(DiffLine {
            kind,
            old_line,
            new_line,
            content: change.value().to_string(),
        });
    }

    let lines = if raw_lines.len() > 300 {
        collapse_equal_runs(raw_lines, 3)
    } else {
        raw_lines
    };

    DiffPreview {
        lines,
        added,
        removed,
        unchanged,
    }
}

fn collapse_equal_runs(raw: Vec<DiffLine>, context: usize) -> Vec<DiffLine> {
    let mut out = Vec::with_capacity(raw.len().min(512));
    let mut eq_buf: Vec<DiffLine> = Vec::new();

    let flush_eq = |buf: &mut Vec<DiffLine>, out: &mut Vec<DiffLine>| {
        if buf.len() <= context * 2 + 2 {
            out.append(buf);
        } else {
            let head: Vec<DiffLine> = buf.drain(..context).collect();
            let tail_start = buf.len() - context;
            let hidden = tail_start;
            let tail: Vec<DiffLine> = buf.drain(tail_start..).collect();
            buf.clear();
            out.extend(head);
            out.push(DiffLine {
                kind: DiffLineKind::Equal,
                old_line: None,
                new_line: None,
                content: format!("··· {hidden} unchanged lines hidden ···\n"),
            });
            out.extend(tail);
        }
    };

    for line in raw {
        if matches!(line.kind, DiffLineKind::Equal) {
            eq_buf.push(line);
        } else {
            flush_eq(&mut eq_buf, &mut out);
            out.push(line);
        }
    }
    flush_eq(&mut eq_buf, &mut out);
    out
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileSnapshot {
    pub id: String,
    pub host_alias: String,
    pub remote_path: String,
    pub sha256: String,
    pub size_bytes: usize,
    pub actor: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileSnapshotWithContent {
    pub meta: FileSnapshot,
    pub content: String,
}

/// SQLite-backed pre-write snapshot store enabling 1-click rollback for human and AI edits.
pub struct SnapshotStore {
    conn: Mutex<Connection>,
}

impl SnapshotStore {
    pub fn open(db_path: PathBuf) -> CoreResult<Self> {
        if let Some(parent) = db_path.parent() {
            ensure_private_dir(parent).map_err(|e| CoreError::Storage(e.to_string()))?;
        }
        let conn = Connection::open(&db_path).map_err(|e| CoreError::Storage(e.to_string()))?;
        ensure_private_file(&db_path);
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS file_snapshots (
                id TEXT PRIMARY KEY,
                host_alias TEXT NOT NULL,
                remote_path TEXT NOT NULL,
                content TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                actor TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_snapshots_host_path
                ON file_snapshots(host_alias, remote_path, created_at DESC);",
        )
        .map_err(|e| CoreError::Storage(e.to_string()))?;

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn create_snapshot(
        &self,
        host_alias: &str,
        remote_path: &str,
        content: &str,
        actor: &str,
    ) -> CoreResult<FileSnapshot> {
        let id = Uuid::new_v4().to_string();
        let created_at = Utc::now();
        let mut hasher = Sha256::new();
        hasher.update(content.as_bytes());
        let sha256 = format!("{:x}", hasher.finalize());
        let size_bytes = content.len();

        let conn = self
            .conn
            .lock()
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        conn.execute(
            "INSERT INTO file_snapshots (id, host_alias, remote_path, content, sha256, size_bytes, actor, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                id,
                host_alias,
                remote_path,
                content,
                sha256,
                size_bytes as i64,
                actor,
                created_at.to_rfc3339(),
            ],
        )
        .map_err(|e| CoreError::Storage(e.to_string()))?;

        Ok(FileSnapshot {
            id,
            host_alias: host_alias.to_string(),
            remote_path: remote_path.to_string(),
            sha256,
            size_bytes,
            actor: actor.to_string(),
            created_at,
        })
    }

    pub fn list_for_file(
        &self,
        host_alias: &str,
        remote_path: &str,
        limit: usize,
    ) -> CoreResult<Vec<FileSnapshot>> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT id, host_alias, remote_path, sha256, size_bytes, actor, created_at
                 FROM file_snapshots
                 WHERE host_alias = ?1 AND remote_path = ?2
                 ORDER BY created_at DESC
                 LIMIT ?3",
            )
            .map_err(|e| CoreError::Storage(e.to_string()))?;

        let rows = stmt
            .query_map(params![host_alias, remote_path, limit as i64], |row| {
                let ts: String = row.get(6)?;
                let created_at = DateTime::parse_from_rfc3339(&ts)
                    .map(|dt| dt.with_timezone(&Utc))
                    .unwrap_or_else(|_| Utc::now());
                Ok(FileSnapshot {
                    id: row.get(0)?,
                    host_alias: row.get(1)?,
                    remote_path: row.get(2)?,
                    sha256: row.get(3)?,
                    size_bytes: row.get::<_, i64>(4)? as usize,
                    actor: row.get(5)?,
                    created_at,
                })
            })
            .map_err(|e| CoreError::Storage(e.to_string()))?;

        let mut list = Vec::new();
        for item in rows {
            list.push(item.map_err(|e| CoreError::Storage(e.to_string()))?);
        }
        Ok(list)
    }

    pub fn get_snapshot(&self, id: &str) -> CoreResult<FileSnapshotWithContent> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT id, host_alias, remote_path, content, sha256, size_bytes, actor, created_at
                 FROM file_snapshots WHERE id = ?1",
            )
            .map_err(|e| CoreError::Storage(e.to_string()))?;

        stmt.query_row(params![id], |row| {
            let ts: String = row.get(7)?;
            let created_at = DateTime::parse_from_rfc3339(&ts)
                .map(|dt| dt.with_timezone(&Utc))
                .unwrap_or_else(|_| Utc::now());
            Ok(FileSnapshotWithContent {
                meta: FileSnapshot {
                    id: row.get(0)?,
                    host_alias: row.get(1)?,
                    remote_path: row.get(2)?,
                    sha256: row.get(4)?,
                    size_bytes: row.get::<_, i64>(5)? as usize,
                    actor: row.get(6)?,
                    created_at,
                },
                content: row.get(3)?,
            })
        })
        .map_err(|e| CoreError::Storage(format!("Snapshot not found: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_counts_changes_accurately() {
        let old = "listen 80;\nproxy_pass http://127.0.0.1:8080;\n";
        let new = "listen 80;\nproxy_pass http://127.0.0.1:9090;\nproxy_read_timeout 60s;\n";
        let diff = compute_diff(old, new);
        assert_eq!(diff.unchanged, 1);
        assert_eq!(diff.removed, 1);
        assert_eq!(diff.added, 2);
    }

    #[test]
    fn snapshot_roundtrip_works() {
        let tmp = std::env::temp_dir().join(format!("wizssh_snap_{}.db", Uuid::new_v4()));
        let store = SnapshotStore::open(tmp.clone()).unwrap();
        let snap = store
            .create_snapshot("prod-01", "/etc/nginx/app.conf", "server {}", "human")
            .unwrap();
        let list = store
            .list_for_file("prod-01", "/etc/nginx/app.conf", 10)
            .unwrap();
        assert_eq!(list.len(), 1);
        let full = store.get_snapshot(&snap.id).unwrap();
        assert_eq!(full.content, "server {}");
        let _ = std::fs::remove_file(tmp);
    }

    #[test]
    fn compute_diff_collapses_large_unchanged_runs() {
        let orig_lines: Vec<String> = (1..=600).map(|i| format!("line {i}")).collect();
        let mut prop_lines = orig_lines.clone();
        prop_lines[250] = "line 251 MODIFIED".to_string();
        let orig = orig_lines.join("\n") + "\n";
        let prop = prop_lines.join("\n") + "\n";

        let diff = compute_diff(&orig, &prop);
        assert_eq!(diff.unchanged, 599);
        assert_eq!(diff.removed, 1);
        assert_eq!(diff.added, 1);
        assert!(
            diff.lines.len() < 40,
            "expected collapsed diff < 40 lines, got {}",
            diff.lines.len()
        );
        assert!(diff
            .lines
            .iter()
            .any(|l| l.content.contains("unchanged lines hidden")));
    }
}
