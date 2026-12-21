use std::collections::HashMap;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, Mutex, RwLock};
use uuid::Uuid;

use crate::core::models::{AutoApproveScope, EnvironmentTier};
use crate::docker::DockerOverview;
use crate::monitor::SystemHealthReport;
use crate::policy::{AutoApproveWindow, BreakGlassWindow};
use crate::security::{normalize_posix_path, KnownHostsStore, SudoCache};
use crate::ssh::client::{AuthMethod, SshClient, SshError, SshResult};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionSummary {
    pub session_id: String,
    pub host_alias: String,
    pub hostname: String,
    pub port: u16,
    pub user: String,
    #[serde(default)]
    pub proxy_jump: Option<String>,
    #[serde(default)]
    pub proxy_command: Option<String>,
    #[serde(default)]
    pub forward_agent: bool,
    #[serde(default)]
    pub disconnected: bool,
    pub environment: EnvironmentTier,
    pub base_environment: EnvironmentTier,
    pub policy_id: String,
    pub extra_read_paths: Vec<String>,
    pub extra_write_paths: Vec<String>,
    pub sftp_only: bool,
    pub cwd: String,
    pub selected_path: Option<String>,
    pub pinned_paths: Vec<String>,
    pub break_glass_remaining_secs: Option<i64>,
    pub break_glass_expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub auto_approve_active: bool,
    #[serde(default)]
    pub auto_approve_scope: Option<AutoApproveScope>,
    #[serde(default)]
    pub auto_approve_remaining_secs: Option<i64>,
    #[serde(default)]
    pub auto_approve_expires_at: Option<DateTime<Utc>>,
    pub sudo_remaining_secs: Option<u64>,
    pub sudo_expires_at: Option<DateTime<Utc>>,
    pub connected_at: DateTime<Utc>,
}

#[derive(Debug)]
pub enum PtyCommand {
    Input(Vec<u8>),
    Resize { cols: u32, rows: u32 },
    Close,
}

pub struct LiveSession {
    pub session_id: String,
    pub host_alias: String,
    pub hostname: String,
    pub port: u16,
    pub user: String,
    pub proxy_jump: Option<String>,
    pub proxy_command: Option<String>,
    pub forward_agent: bool,
    auth_snapshot: RwLock<AuthMethod>,
    pub environment: RwLock<EnvironmentTier>,
    pub base_environment: RwLock<EnvironmentTier>,
    pub policy_id: RwLock<String>,
    pub extra_read_paths: RwLock<Vec<String>>,
    pub extra_write_paths: RwLock<Vec<String>>,
    pub cwd: RwLock<String>,
    pub selected_path: RwLock<Option<String>>,
    pub pinned_paths: RwLock<Vec<String>>,
    pub break_glass: RwLock<BreakGlassWindow>,
    pub auto_approve: RwLock<AutoApproveWindow>,
    pub sudo_cache: SudoCache,
    pub client: Arc<SshClient>,
    pub pty_tx: RwLock<Option<mpsc::UnboundedSender<PtyCommand>>>,
    pub pty_lock: Mutex<()>,
    pub pty_gen: AtomicU64,
    pub pty_scrollback: Arc<Mutex<Vec<u8>>>,
    pub cached_health: RwLock<Option<SystemHealthReport>>,
    pub cached_docker: RwLock<Option<DockerOverview>>,
    pub connected_at: DateTime<Utc>,
}

impl LiveSession {
    pub async fn summary(&self) -> SessionSummary {
        SessionSummary {
            session_id: self.session_id.clone(),
            host_alias: self.host_alias.clone(),
            hostname: self.hostname.clone(),
            port: self.port,
            user: self.user.clone(),
            proxy_jump: self.proxy_jump.clone(),
            proxy_command: self.proxy_command.clone(),
            forward_agent: self.forward_agent,
            disconnected: self.client.is_closed(),
            environment: *self.environment.read().await,
            base_environment: *self.base_environment.read().await,
            policy_id: self.policy_id.read().await.clone(),
            extra_read_paths: self.extra_read_paths.read().await.clone(),
            extra_write_paths: self.extra_write_paths.read().await.clone(),
            sftp_only: self.client.sftp_only,
            cwd: self.cwd.read().await.clone(),
            selected_path: self.selected_path.read().await.clone(),
            pinned_paths: self.pinned_paths.read().await.clone(),
            break_glass_remaining_secs: self.break_glass.read().await.remaining_secs(),
            break_glass_expires_at: {
                let bg = self.break_glass.read().await;
                if bg.is_active() { bg.expires_at } else { None }
            },
            auto_approve_active: {
                let env = *self.environment.read().await;
                env == EnvironmentTier::Dev && self.auto_approve.read().await.is_active()
            },
            auto_approve_scope: {
                let env = *self.environment.read().await;
                if env == EnvironmentTier::Dev {
                    self.auto_approve.read().await.active_scope()
                } else {
                    None
                }
            },
            auto_approve_remaining_secs: {
                let env = *self.environment.read().await;
                if env == EnvironmentTier::Dev {
                    self.auto_approve.read().await.remaining_secs()
                } else {
                    None
                }
            },
            auto_approve_expires_at: {
                let env = *self.environment.read().await;
                let aa = self.auto_approve.read().await;
                if env == EnvironmentTier::Dev && aa.is_active() {
                    aa.expires_at
                } else {
                    None
                }
            },
            sudo_remaining_secs: self.sudo_cache.remaining_secs(),
            sudo_expires_at: self.sudo_cache.expires_at_utc(),
            connected_at: self.connected_at,
        }
    }
}

pub struct SessionManager {
    sessions: RwLock<HashMap<String, Arc<LiveSession>>>,
    active_session_id: RwLock<Option<String>>,
    known_hosts: Arc<KnownHostsStore>,
    reconnect_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl SessionManager {
    pub fn new(known_hosts: Arc<KnownHostsStore>) -> Self {
        Self {
            sessions: RwLock::new(HashMap::new()),
            active_session_id: RwLock::new(None),
            known_hosts,
            reconnect_locks: Mutex::new(HashMap::new()),
        }
    }

    async fn session_reconnect_lock(&self, session_id: &str) -> Arc<Mutex<()>> {
        let mut locks = self.reconnect_locks.lock().await;
        locks
            .entry(session_id.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    pub async fn connect(
        &self,
        host_alias: String,
        hostname: String,
        port: u16,
        user: String,
        auth: AuthMethod,
        environment: EnvironmentTier,
        accept_unknown_host_key: bool,
    ) -> SshResult<SessionSummary> {
        self.connect_with_jump(
            host_alias,
            hostname,
            port,
            user,
            auth,
            environment,
            accept_unknown_host_key,
            None,
        )
        .await
    }

    pub async fn connect_with_jump(
        &self,
        host_alias: String,
        hostname: String,
        port: u16,
        user: String,
        auth: AuthMethod,
        environment: EnvironmentTier,
        accept_unknown_host_key: bool,
        proxy_jump: Option<String>,
    ) -> SshResult<SessionSummary> {
        self.connect_with_full_options(
            host_alias,
            hostname,
            port,
            user,
            auth,
            environment,
            accept_unknown_host_key,
            proxy_jump,
            None,
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn connect_with_full_options(
        &self,
        host_alias: String,
        hostname: String,
        port: u16,
        user: String,
        auth: AuthMethod,
        environment: EnvironmentTier,
        accept_unknown_host_key: bool,
        proxy_jump: Option<String>,
        proxy_command: Option<String>,
        forward_agent: bool,
    ) -> SshResult<SessionSummary> {
        let client = SshClient::connect_with_full_options(
            &hostname,
            port,
            &user,
            &auth,
            self.known_hosts.clone(),
            accept_unknown_host_key,
            proxy_jump.as_deref(),
            proxy_command.as_deref(),
            Some(&host_alias),
            forward_agent,
        )
        .await?;

        let policy_id = match environment {
            EnvironmentTier::Dev => "dev",
            EnvironmentTier::Staging => "staging",
            EnvironmentTier::Prod => "prod",
            EnvironmentTier::Locked => "locked",
        }
        .to_string();

        let short_id = Uuid::new_v4().to_string()[..8].to_string();
        let session_id = format!("sess_{}_{}", sanitize_id(&host_alias), short_id);
        let initial_cwd = client.initial_cwd.clone();

        let live = Arc::new(LiveSession {
            session_id: session_id.clone(),
            host_alias,
            hostname,
            port,
            user,
            proxy_jump,
            proxy_command,
            forward_agent,
            auth_snapshot: RwLock::new(auth),
            environment: RwLock::new(environment),
            base_environment: RwLock::new(environment),
            policy_id: RwLock::new(policy_id),
            extra_read_paths: RwLock::new(Vec::new()),
            extra_write_paths: RwLock::new(Vec::new()),
            cwd: RwLock::new(initial_cwd),
            selected_path: RwLock::new(None),
            pinned_paths: RwLock::new(Vec::new()),
            break_glass: RwLock::new(BreakGlassWindow::default()),
            auto_approve: RwLock::new(AutoApproveWindow::default()),
            sudo_cache: SudoCache::new(),
            client: Arc::new(client),
            pty_tx: RwLock::new(None),
            pty_lock: Mutex::new(()),
            pty_gen: AtomicU64::new(0),
            pty_scrollback: Arc::new(Mutex::new(Vec::new())),
            cached_health: RwLock::new(None),
            cached_docker: RwLock::new(None),
            connected_at: Utc::now(),
        });

        let summary = live.summary().await;
        self.sessions.write().await.insert(session_id.clone(), live);
        *self.active_session_id.write().await = Some(session_id);
        Ok(summary)
    }

    pub async fn reconnect(&self, session_id: &str) -> SshResult<SessionSummary> {
        let lock = self.session_reconnect_lock(session_id).await;
        let _guard = lock.lock().await;
        let (_, summary) = self.reconnect_locked(session_id).await?;
        Ok(summary)
    }

    /// Returns the live session if its SSH transport is open; otherwise transparently
    /// reconnects once (serialized per session) and returns `(fresh_session, true)`.
    pub async fn ensure_connected(&self, session_id: &str) -> SshResult<(Arc<LiveSession>, bool)> {
        let sess = self.get(session_id).await?;
        if !sess.client.is_closed() {
            return Ok((sess, false));
        }
        let lock = self.session_reconnect_lock(session_id).await;
        let _guard = lock.lock().await;
        let current = self.get(session_id).await?;
        if !current.client.is_closed() {
            return Ok((current, true));
        }
        let (fresh, _) = self.reconnect_locked(session_id).await?;
        Ok((fresh, true))
    }

    /// Forces a serialized reconnect when an operation against `stale` hit a half-open
    /// transport error. If another caller already swapped in a healthy session, reuses it.
    pub async fn reconnect_if_stale(
        &self,
        session_id: &str,
        stale: &Arc<LiveSession>,
    ) -> SshResult<Arc<LiveSession>> {
        let lock = self.session_reconnect_lock(session_id).await;
        let _guard = lock.lock().await;
        let current = self.get(session_id).await?;
        if !Arc::ptr_eq(&current, stale) && !current.client.is_closed() {
            return Ok(current);
        }
        let (fresh, _) = self.reconnect_locked(session_id).await?;
        Ok(fresh)
    }

    async fn reconnect_locked(
        &self,
        session_id: &str,
    ) -> SshResult<(Arc<LiveSession>, SessionSummary)> {
        let old = self.get(session_id).await?;
        let auth = old.auth_snapshot.read().await.clone();
        let env = *old.environment.read().await;
        let policy_id = old.policy_id.read().await.clone();
        let extra_read = old.extra_read_paths.read().await.clone();
        let extra_write = old.extra_write_paths.read().await.clone();
        let cwd = old.cwd.read().await.clone();
        let selected_path = old.selected_path.read().await.clone();
        let pinned_paths = old.pinned_paths.read().await.clone();
        let break_glass = old.break_glass.read().await.clone();
        let auto_approve = old.auto_approve.read().await.clone();
        let sudo_cache = old.sudo_cache.clone();

        if let Some(tx) = old.pty_tx.write().await.take() {
            let _ = tx.send(PtyCommand::Close);
        }
        old.client.disconnect().await;

        let new_client = SshClient::connect_with_full_options(
            &old.hostname,
            old.port,
            &old.user,
            &auth,
            self.known_hosts.clone(),
            false,
            old.proxy_jump.as_deref(),
            old.proxy_command.as_deref(),
            Some(&old.host_alias),
            old.forward_agent,
        )
        .await?;

        let new_live = Arc::new(LiveSession {
            session_id: old.session_id.clone(),
            host_alias: old.host_alias.clone(),
            hostname: old.hostname.clone(),
            port: old.port,
            user: old.user.clone(),
            proxy_jump: old.proxy_jump.clone(),
            proxy_command: old.proxy_command.clone(),
            forward_agent: old.forward_agent,
            auth_snapshot: RwLock::new(auth),
            environment: RwLock::new(env),
            base_environment: RwLock::new(*old.base_environment.read().await),
            policy_id: RwLock::new(policy_id),
            extra_read_paths: RwLock::new(extra_read),
            extra_write_paths: RwLock::new(extra_write),
            cwd: RwLock::new(cwd),
            selected_path: RwLock::new(selected_path),
            pinned_paths: RwLock::new(pinned_paths),
            break_glass: RwLock::new(break_glass),
            auto_approve: RwLock::new(auto_approve),
            sudo_cache,
            client: Arc::new(new_client),
            pty_tx: RwLock::new(None),
            pty_lock: Mutex::new(()),
            pty_gen: AtomicU64::new(0),
            pty_scrollback: Arc::new(Mutex::new(Vec::new())),
            cached_health: RwLock::new(None),
            cached_docker: RwLock::new(None),
            connected_at: old.connected_at,
        });

        let summary = new_live.summary().await;
        {
            let mut map = self.sessions.write().await;
            let still_same = map.get(session_id).is_some_and(|cur| Arc::ptr_eq(cur, &old));
            if !still_same {
                drop(map);
                new_live.client.disconnect().await;
                return Err(SshError::Connect(
                    "Session was closed or replaced while reconnecting".into(),
                ));
            }
            map.insert(session_id.to_string(), new_live.clone());
        }
        Ok((new_live, summary))
    }

    pub async fn get(&self, session_id: &str) -> SshResult<Arc<LiveSession>> {
        self.sessions
            .read()
            .await
            .get(session_id)
            .cloned()
            .ok_or_else(|| SshError::Connect(format!("session not found: {session_id}")))
    }

    pub async fn disconnect(&self, session_id: &str) -> bool {
        let removed = {
            let mut map = self.sessions.write().await;
            map.remove(session_id)
        };
        self.reconnect_locks.lock().await.remove(session_id);

        if let Some(sess) = removed {
            sess.sudo_cache.clear();
            *sess.auth_snapshot.write().await = AuthMethod::default_ssh_agent();
            if let Some(tx) = sess.pty_tx.write().await.take() {
                let _ = tx.send(PtyCommand::Close);
            }
            sess.client.disconnect().await;

            let next_active = self.sessions.read().await.keys().next().cloned();
            let mut active = self.active_session_id.write().await;
            if active.as_deref() == Some(session_id) {
                *active = next_active;
            }
            true
        } else {
            false
        }
    }

    pub async fn disconnect_all(&self) {
        let all: Vec<Arc<LiveSession>> = self
            .sessions
            .write()
            .await
            .drain()
            .map(|(_, v)| v)
            .collect();
        *self.active_session_id.write().await = None;
        for sess in all {
            sess.sudo_cache.clear();
            *sess.auth_snapshot.write().await = AuthMethod::default_ssh_agent();
            if let Some(tx) = sess.pty_tx.write().await.take() {
                let _ = tx.send(PtyCommand::Close);
            }
            sess.client.disconnect().await;
        }
    }

    pub async fn list_summaries(&self) -> Vec<SessionSummary> {
        let sessions: Vec<Arc<LiveSession>> = self.sessions.read().await.values().cloned().collect();
        let mut out = Vec::with_capacity(sessions.len());
        for s in sessions {
            out.push(s.summary().await);
        }
        out.sort_by_key(|s| s.connected_at);
        out
    }

    pub async fn set_active_session(&self, session_id: Option<String>) {
        *self.active_session_id.write().await = session_id;
    }

    pub async fn active_session(&self) -> Option<Arc<LiveSession>> {
        let id = self.active_session_id.read().await.clone()?;
        self.sessions.read().await.get(&id).cloned()
    }

    pub async fn sessions_by_alias(&self, alias: &str) -> Vec<Arc<LiveSession>> {
        self.sessions
            .read()
            .await
            .values()
            .filter(|s| s.host_alias == alias)
            .cloned()
            .collect()
    }

    pub async fn update_context(
        &self,
        session_id: &str,
        cwd: Option<String>,
        selected_path: Option<String>,
    ) -> SshResult<()> {
        let sess = self.get(session_id).await?;
        if let Some(c) = cwd {
            *sess.cwd.write().await = normalize_posix_path(&c);
        }
        *sess.selected_path.write().await = selected_path.map(|p| normalize_posix_path(&p));
        *self.active_session_id.write().await = Some(session_id.to_string());
        Ok(())
    }

    pub async fn toggle_pin(&self, session_id: &str, path: &str) -> SshResult<Vec<String>> {
        let sess = self.get(session_id).await?;
        let norm = normalize_posix_path(path);
        let mut pins = sess.pinned_paths.write().await;
        if let Some(pos) = pins.iter().position(|p| p == &norm) {
            pins.remove(pos);
        } else {
            if pins.len() >= 8 {
                pins.remove(0);
            }
            pins.push(norm);
        }
        Ok(pins.clone())
    }
}

fn sanitize_id(alias: &str) -> String {
    let cleaned: String = alias
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '_' })
        .take(18)
        .collect();
    if cleaned.is_empty() {
        "host".to_string()
    } else {
        cleaned
    }
}
