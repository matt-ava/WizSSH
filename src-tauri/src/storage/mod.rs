use std::path::PathBuf;
use std::sync::Mutex;

use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::core::models::EnvironmentTier;
use crate::core::traits::{CoreError, CoreResult};
use crate::security::{ensure_private_dir, ensure_private_file};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedHostProfile {
    pub id: String,
    pub alias: String,
    pub hostname: String,
    pub port: u16,
    pub user: String,
    /// `"password" | "key_file" | "ssh_agent"`
    pub auth_kind: String,
    pub key_path: Option<String>,
    #[serde(default)]
    pub identity_agent: Option<String>,
    #[serde(default)]
    pub proxy_jump: Option<String>,
    #[serde(default)]
    pub proxy_command: Option<String>,
    #[serde(default)]
    pub forward_agent: bool,
    pub environment: EnvironmentTier,
    pub has_saved_secret: bool,
    #[serde(default)]
    pub extra_read_paths: Vec<String>,
    #[serde(default)]
    pub extra_write_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FolderBookmark {
    pub id: String,
    pub host_alias: String,
    pub label: String,
    pub remote_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandSnippet {
    pub id: String,
    pub label: String,
    pub command: String,
    pub category: String,
}

/// Local SQLite store for user-saved SSH host profiles and per-server directory bookmarks.
pub struct WorkspaceStorage {
    conn: Mutex<Connection>,
}

impl WorkspaceStorage {
    pub fn open(db_path: PathBuf) -> CoreResult<Self> {
        if let Some(parent) = db_path.parent() {
            ensure_private_dir(parent).map_err(|e| CoreError::Storage(e.to_string()))?;
        }
        let conn = Connection::open(&db_path).map_err(|e| CoreError::Storage(e.to_string()))?;
        ensure_private_file(&db_path);
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS saved_hosts (
                id TEXT PRIMARY KEY,
                alias TEXT NOT NULL UNIQUE,
                hostname TEXT NOT NULL,
                port INTEGER NOT NULL,
                user TEXT NOT NULL,
                auth_kind TEXT NOT NULL,
                key_path TEXT,
                identity_agent TEXT,
                proxy_jump TEXT,
                proxy_command TEXT,
                forward_agent INTEGER NOT NULL DEFAULT 0,
                environment TEXT NOT NULL,
                has_saved_secret INTEGER NOT NULL DEFAULT 0,
                extra_read_paths TEXT NOT NULL DEFAULT '[]',
                extra_write_paths TEXT NOT NULL DEFAULT '[]'
            );
            CREATE TABLE IF NOT EXISTS folder_bookmarks (
                id TEXT PRIMARY KEY,
                host_alias TEXT NOT NULL,
                label TEXT NOT NULL,
                remote_path TEXT NOT NULL,
                UNIQUE(host_alias, remote_path)
            );
            CREATE TABLE IF NOT EXISTS hidden_ssh_hosts (
                alias TEXT PRIMARY KEY
            );
            CREATE TABLE IF NOT EXISTS command_snippets (
                id TEXT PRIMARY KEY,
                label TEXT NOT NULL,
                command TEXT NOT NULL,
                category TEXT NOT NULL DEFAULT 'general'
            );",
        )
        .map_err(|e| CoreError::Storage(e.to_string()))?;

        // Safe forward migration for existing workspace.db files
        let _ = conn.execute(
            "ALTER TABLE saved_hosts ADD COLUMN extra_read_paths TEXT NOT NULL DEFAULT '[]'",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE saved_hosts ADD COLUMN extra_write_paths TEXT NOT NULL DEFAULT '[]'",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE saved_hosts ADD COLUMN proxy_jump TEXT",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE saved_hosts ADD COLUMN identity_agent TEXT",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE saved_hosts ADD COLUMN forward_agent INTEGER NOT NULL DEFAULT 0",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE saved_hosts ADD COLUMN proxy_command TEXT",
            [],
        );

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn upsert_host(&self, mut profile: SavedHostProfile) -> CoreResult<SavedHostProfile> {
        if profile.id.is_empty() {
            profile.id = Uuid::new_v4().to_string();
        }
        let env_json = serde_json::to_string(&profile.environment)
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let read_json = serde_json::to_string(&profile.extra_read_paths)
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let write_json = serde_json::to_string(&profile.extra_write_paths)
            .map_err(|e| CoreError::Storage(e.to_string()))?;

        let conn = self
            .conn
            .lock()
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        conn.execute(
            "INSERT INTO saved_hosts (id, alias, hostname, port, user, auth_kind, key_path, identity_agent, proxy_jump, proxy_command, forward_agent, environment, has_saved_secret, extra_read_paths, extra_write_paths)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
             ON CONFLICT(alias) DO UPDATE SET
               hostname=excluded.hostname,
               port=excluded.port,
               user=excluded.user,
               auth_kind=excluded.auth_kind,
               key_path=excluded.key_path,
               identity_agent=excluded.identity_agent,
               proxy_jump=excluded.proxy_jump,
               proxy_command=excluded.proxy_command,
               forward_agent=excluded.forward_agent,
               environment=excluded.environment,
               has_saved_secret=excluded.has_saved_secret,
               extra_read_paths=excluded.extra_read_paths,
               extra_write_paths=excluded.extra_write_paths",
            params![
                profile.id,
                profile.alias,
                profile.hostname,
                profile.port as i64,
                profile.user,
                profile.auth_kind,
                profile.key_path,
                profile.identity_agent,
                profile.proxy_jump,
                profile.proxy_command,
                if profile.forward_agent { 1 } else { 0 },
                env_json,
                if profile.has_saved_secret { 1 } else { 0 },
                read_json,
                write_json,
            ],
        )
        .map_err(|e| CoreError::Storage(e.to_string()))?;
        Ok(profile)
    }

    pub fn list_hosts(&self) -> CoreResult<Vec<SavedHostProfile>> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT id, alias, hostname, port, user, auth_kind, key_path, identity_agent, proxy_jump, proxy_command, forward_agent, environment, has_saved_secret, extra_read_paths, extra_write_paths
                 FROM saved_hosts ORDER BY alias ASC",
            )
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                let env_str: String = row.get(11)?;
                // Fail-closed: corrupted or unrecognized tier defaults to Locked (Human-Only), never Open (Dev).
                let environment: EnvironmentTier =
                    serde_json::from_str(&env_str).unwrap_or(EnvironmentTier::Locked);
                let read_str: String = row.get(13)?;
                let write_str: String = row.get(14)?;
                Ok(SavedHostProfile {
                    id: row.get(0)?,
                    alias: row.get(1)?,
                    hostname: row.get(2)?,
                    port: row.get::<_, i64>(3)? as u16,
                    user: row.get(4)?,
                    auth_kind: row.get(5)?,
                    key_path: row.get(6)?,
                    identity_agent: row.get(7)?,
                    proxy_jump: row.get(8)?,
                    proxy_command: row.get(9)?,
                    forward_agent: row.get::<_, i64>(10)? != 0,
                    environment,
                    has_saved_secret: row.get::<_, i64>(12)? != 0,
                    extra_read_paths: serde_json::from_str(&read_str).unwrap_or_default(),
                    extra_write_paths: serde_json::from_str(&write_str).unwrap_or_default(),
                })
            })
            .map_err(|e| CoreError::Storage(e.to_string()))?;

        let mut list = Vec::new();
        for r in rows {
            list.push(r.map_err(|e| CoreError::Storage(e.to_string()))?);
        }
        Ok(list)
    }

    pub fn delete_host(&self, alias: &str) -> CoreResult<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        conn.execute("DELETE FROM saved_hosts WHERE alias = ?1", params![alias])
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn add_bookmark(
        &self,
        host_alias: &str,
        label: &str,
        remote_path: &str,
    ) -> CoreResult<FolderBookmark> {
        let id = Uuid::new_v4().to_string();
        let conn = self
            .conn
            .lock()
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        conn.execute(
            "INSERT INTO folder_bookmarks (id, host_alias, label, remote_path)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(host_alias, remote_path) DO UPDATE SET label=excluded.label",
            params![id, host_alias, label, remote_path],
        )
        .map_err(|e| CoreError::Storage(e.to_string()))?;
        Ok(FolderBookmark {
            id,
            host_alias: host_alias.to_string(),
            label: label.to_string(),
            remote_path: remote_path.to_string(),
        })
    }

    pub fn list_bookmarks(&self, host_alias: &str) -> CoreResult<Vec<FolderBookmark>> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT id, host_alias, label, remote_path
                 FROM folder_bookmarks
                 WHERE host_alias = ?1
                 ORDER BY label ASC",
            )
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![host_alias], |row| {
                Ok(FolderBookmark {
                    id: row.get(0)?,
                    host_alias: row.get(1)?,
                    label: row.get(2)?,
                    remote_path: row.get(3)?,
                })
            })
            .map_err(|e| CoreError::Storage(e.to_string()))?;

        let mut list = Vec::new();
        for r in rows {
            list.push(r.map_err(|e| CoreError::Storage(e.to_string()))?);
        }
        Ok(list)
    }

    pub fn remove_bookmark(&self, host_alias: &str, remote_path: &str) -> CoreResult<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        conn.execute(
            "DELETE FROM folder_bookmarks WHERE host_alias = ?1 AND remote_path = ?2",
            params![host_alias, remote_path],
        )
        .map_err(|e| CoreError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn list_hidden_ssh_hosts(&self) -> CoreResult<Vec<String>> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let mut stmt = conn
            .prepare("SELECT alias FROM hidden_ssh_hosts ORDER BY alias ASC")
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| CoreError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn hide_ssh_host(&self, alias: &str) -> CoreResult<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        conn.execute(
            "INSERT OR IGNORE INTO hidden_ssh_hosts (alias) VALUES (?1)",
            params![alias],
        )
        .map_err(|e| CoreError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn unhide_ssh_host(&self, alias: &str) -> CoreResult<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        conn.execute(
            "DELETE FROM hidden_ssh_hosts WHERE alias = ?1",
            params![alias],
        )
        .map_err(|e| CoreError::Storage(e.to_string()))?;
        Ok(())
    }

    pub fn list_snippets(&self) -> CoreResult<Vec<CommandSnippet>> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT id, label, command, category
                 FROM command_snippets
                 ORDER BY category ASC, label ASC",
            )
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(CommandSnippet {
                    id: row.get(0)?,
                    label: row.get(1)?,
                    command: row.get(2)?,
                    category: row.get(3)?,
                })
            })
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| CoreError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn upsert_snippet(&self, mut snippet: CommandSnippet) -> CoreResult<CommandSnippet> {
        if snippet.id.trim().is_empty() {
            snippet.id = Uuid::new_v4().to_string();
        }
        snippet.label = snippet.label.trim().to_string();
        snippet.command = snippet.command.trim().to_string();
        snippet.category = if snippet.category.trim().is_empty() {
            "general".to_string()
        } else {
            snippet.category.trim().to_string()
        };
        if snippet.label.is_empty() || snippet.command.is_empty() {
            return Err(CoreError::Storage(
                "Snippet label and command are required".into(),
            ));
        }

        let conn = self
            .conn
            .lock()
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        conn.execute(
            "INSERT INTO command_snippets (id, label, command, category)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(id) DO UPDATE SET
               label=excluded.label,
               command=excluded.command,
               category=excluded.category",
            params![snippet.id, snippet.label, snippet.command, snippet.category],
        )
        .map_err(|e| CoreError::Storage(e.to_string()))?;
        Ok(snippet)
    }

    pub fn delete_snippet(&self, id: &str) -> CoreResult<()> {
        let conn = self
            .conn
            .lock()
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        conn.execute("DELETE FROM command_snippets WHERE id = ?1", params![id])
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_hosts_and_bookmarks_roundtrip() {
        let tmp = std::env::temp_dir().join(format!("wizssh_ws_{}.db", Uuid::new_v4()));
        let store = WorkspaceStorage::open(tmp.clone()).unwrap();

        store
            .upsert_host(SavedHostProfile {
                id: String::new(),
                alias: "prod-web".into(),
                hostname: "10.0.0.5".into(),
                port: 22,
                user: "ops".into(),
                auth_kind: "ssh_agent".into(),
                key_path: None,
                identity_agent: Some("~/.1password/agent.sock".into()),
                proxy_jump: Some("bastion-eu".into()),
                proxy_command: Some("cloudflared access ssh --hostname %h".into()),
                forward_agent: true,
                environment: EnvironmentTier::Prod,
                has_saved_secret: false,
                extra_read_paths: vec!["/docker-data".into()],
                extra_write_paths: vec!["/docker-data".into()],
            })
            .unwrap();

        let hosts = store.list_hosts().unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].alias, "prod-web");
        assert_eq!(hosts[0].proxy_jump.as_deref(), Some("bastion-eu"));
        assert_eq!(
            hosts[0].proxy_command.as_deref(),
            Some("cloudflared access ssh --hostname %h")
        );
        assert!(hosts[0].forward_agent);
        assert_eq!(hosts[0].extra_read_paths, vec!["/docker-data"]);

        store
            .add_bookmark("prod-web", "Nginx", "/etc/nginx")
            .unwrap();
        let bms = store.list_bookmarks("prod-web").unwrap();
        assert_eq!(bms.len(), 1);
        assert_eq!(bms[0].remote_path, "/etc/nginx");

        store.remove_bookmark("prod-web", "/etc/nginx").unwrap();
        assert!(store.list_bookmarks("prod-web").unwrap().is_empty());

        let saved_snip = store
            .upsert_snippet(CommandSnippet {
                id: String::new(),
                label: "Tail Nginx Errors".into(),
                command: "tail -n 100 /var/log/nginx/error.log".into(),
                category: "logs".into(),
            })
            .unwrap();
        let snips = store.list_snippets().unwrap();
        assert_eq!(snips.len(), 1);
        assert_eq!(snips[0].label, "Tail Nginx Errors");

        store.delete_snippet(&saved_snip.id).unwrap();
        assert!(store.list_snippets().unwrap().is_empty());

        let _ = std::fs::remove_file(tmp);
    }

    #[test]
    fn corrupted_environment_row_fails_closed_to_locked() {
        let tmp = std::env::temp_dir().join(format!("wizssh_ws_failclosed_{}.db", Uuid::new_v4()));
        let store = WorkspaceStorage::open(tmp.clone()).unwrap();
        {
            let conn = store.conn.lock().unwrap();
            conn.execute(
                "INSERT INTO saved_hosts (id, alias, hostname, port, user, auth_kind, environment)
                 VALUES ('bad1', 'corrupt-host', '10.0.0.9', 22, 'ops', 'ssh_agent', '\"unknown_future_tier\"')",
                [],
            )
            .unwrap();
        }
        let hosts = store.list_hosts().unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].environment, EnvironmentTier::Locked);
        let _ = std::fs::remove_file(tmp);
    }
}
