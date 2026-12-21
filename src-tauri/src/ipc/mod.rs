use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State, UserAttentionType};
use tokio::sync::{mpsc, Mutex};
use uuid::Uuid;

use crate::audit::{AuditIntegrityReport, AuditQueryFilter, AuditQueryResult, SqliteAuditSink};
use crate::core::models::{
    ActorOrigin, AppInfo, ApprovalDecision, ApprovalPayload, ApprovalRequest, AuditEvent,
    AutoApproveScope, EnvironmentTier, PathAccessVerdict, PolicyProfile,
};
use crate::core::traits::{ApprovalChannel, AuditSink, CredentialProvider, PolicyProvider};
use crate::docker::{
    detect_and_list_docker, read_container_logs, run_container_action, DockerContainerAction,
    DockerOverview,
};
use crate::hooks::{
    context_actions_for_path, suggest_validation_hooks, ContextAction, ValidationHookSuggestion,
};
use crate::mcp::{
    AiActivityEvent, DesktopApprovalChannel, HitlPromptEvent, McpServerInfo,
    OpenConnectDialogEvent, UiEventEmitter,
};
use crate::monitor::{
    collect_shell_history, collect_system_health, read_service_logs, ShellHistoryResponse,
    SystemHealthReport,
};
use crate::policy::{
    evaluate_path_access, evaluate_paths_batch as eval_batch,
    export_policy_bundle_text, parse_and_validate_policy_bundle, with_host_path_overrides,
    PolicyImportSummary,
};
use crate::security::{
    normalize_posix_path, posix_shell_escape, rotate_mcp_token, sha256_hex, KnownHostsStore,
    OsKeyringProvider,
};
use crate::snapshots::{compute_diff, DiffPreview, FileSnapshot, SnapshotStore};
use crate::ssh::client::{
    AuthMethod, ExecResult, RemoteDirEntry, SafeFileRead, ServerVitals, SshError,
};
use crate::ssh::config::{load_user_ssh_config, SshHostConfig};
use crate::ssh::manager::{PtyCommand, SessionManager, SessionSummary};
use crate::storage::{CommandSnippet, FolderBookmark, SavedHostProfile, WorkspaceStorage};

pub struct TauriUiEmitter {
    pub app: AppHandle,
}

impl TauriUiEmitter {
    fn request_attention(&self) {
        if let Some(win) = self.app.get_webview_window("main") {
            if !win.is_visible().unwrap_or(true) {
                let _ = win.show();
                let _ = win.unminimize();
                let _ = win.set_focus();
            }
            if !win.is_focused().unwrap_or(false) {
                let _ = win.request_user_attention(Some(UserAttentionType::Critical));
            }
        }
    }

    fn stop_attention(&self) {
        if let Some(win) = self.app.get_webview_window("main") {
            let _ = win.request_user_attention(None);
        }
    }
}

impl UiEventEmitter for TauriUiEmitter {
    fn emit_ai_activity(&self, event: AiActivityEvent) {
        let _ = self.app.emit("wizssh://ai-activity", event);
    }

    fn emit_hitl_request(&self, prompt: HitlPromptEvent) {
        self.request_attention();
        let _ = self.app.emit("wizssh://hitl-request", prompt);
    }

    fn emit_hitl_resolved(&self, request_id: Uuid, status: &str) {
        let _ = self.app.emit(
            "wizssh://hitl-resolved",
            serde_json::json!({
                "request_id": request_id.to_string(),
                "status": status,
            }),
        );
    }

    fn emit_open_connect_dialog(&self, event: OpenConnectDialogEvent) {
        self.request_attention();
        let _ = self.app.emit("wizssh://open-connect-dialog", event);
    }

    fn emit_session_opened(&self, session: SessionSummary) {
        let _ = self.app.emit("wizssh://session-opened", session);
    }

    fn clear_user_attention(&self) {
        self.stop_attention();
    }
}

pub struct AppState {
    pub data_dir: PathBuf,
    pub policy_provider: Arc<dyn PolicyProvider>,
    pub sessions: Arc<SessionManager>,
    pub known_hosts: Arc<KnownHostsStore>,
    pub snapshots: Arc<SnapshotStore>,
    pub audit: Arc<SqliteAuditSink>,
    pub approval: Arc<DesktopApprovalChannel>,
    pub storage: Arc<WorkspaceStorage>,
    pub credentials: Arc<OsKeyringProvider>,
    pub emitter: Arc<dyn UiEventEmitter>,
    pub mcp_token: Arc<tokio::sync::RwLock<String>>,
    pub mcp_info: tokio::sync::RwLock<Option<McpServerInfo>>,
    pub active_transfers: Arc<Mutex<HashMap<String, Arc<AtomicBool>>>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferProgressEvent {
    pub id: String,
    pub direction: String,
    pub filename: String,
    pub transferred: u64,
    pub total: u64,
    pub done: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ConnectResponse {
    Connected { session: SessionSummary },
    HostKeyUnknown { fingerprint: String },
    HostKeyChanged { expected: String, actual: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SaveFileResponse {
    pub snapshot_id: Option<String>,
    pub validation_hooks: Vec<ValidationHookSuggestion>,
    pub new_sha256: String,
}

#[tauri::command]
pub async fn get_app_info(state: State<'_, AppState>) -> Result<AppInfo, String> {
    let mcp_running = state.mcp_info.read().await.is_some();
    Ok(AppInfo {
        name: "WizSSH".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        platform: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        license: "Apache-2.0".to_string(),
        mcp_status: if mcp_running {
            "running".to_string()
        } else {
            "stopped".to_string()
        },
    })
}

#[tauri::command]
pub async fn get_mcp_info(state: State<'_, AppState>) -> Result<Option<McpServerInfo>, String> {
    let mut info = state.mcp_info.read().await.clone();
    if let Some(ref mut i) = info {
        i.token = state.mcp_token.read().await.clone();
    }
    Ok(info)
}

#[tauri::command]
pub async fn rotate_mcp_token_cmd(
    state: State<'_, AppState>,
) -> Result<Option<McpServerInfo>, String> {
    let fresh = rotate_mcp_token(state.credentials.as_ref(), &state.data_dir).await;
    *state.mcp_token.write().await = fresh.clone();
    let mut info_guard = state.mcp_info.write().await;
    if let Some(ref mut info) = *info_guard {
        info.token = fresh;
    }
    Ok(info_guard.clone())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpPingResult {
    pub ok: bool,
    pub port: u16,
    pub latency_ms: u64,
    pub protocol_version: Option<String>,
    pub server_name: Option<String>,
    pub tool_count: usize,
    pub proxy_exists: bool,
    pub proxy_binary_path: String,
    pub detail: String,
}

fn decode_http_chunked(body: &str) -> Option<String> {
    let mut rest = body;
    let mut decoded = String::new();
    loop {
        let (size_line, after_line) = rest.split_once("\r\n")?;
        let hex_part = size_line.split(';').next()?.trim();
        let chunk_len = usize::from_str_radix(hex_part, 16).ok()?;
        if chunk_len == 0 {
            return Some(decoded);
        }
        let bytes = after_line.as_bytes();
        if bytes.len() < chunk_len + 2 {
            return None;
        }
        let chunk_str = std::str::from_utf8(&bytes[..chunk_len]).ok()?;
        decoded.push_str(chunk_str);
        rest = std::str::from_utf8(&bytes[chunk_len + 2..]).ok()?;
    }
}

async fn local_mcp_rpc_call(
    port: u16,
    token: &str,
    body: &str,
) -> Result<serde_json::Value, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let addr = format!("127.0.0.1:{port}");
    let mut stream = tokio::time::timeout(
        Duration::from_secs(3),
        tokio::net::TcpStream::connect(&addr),
    )
    .await
    .map_err(|_| "Timed out connecting to local MCP bridge".to_string())?
    .map_err(|e| format!("Failed to connect to local MCP bridge: {e}"))?;

    let req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("Failed sending MCP ping request: {e}"))?;

    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut raw))
        .await
        .map_err(|_| "Timed out reading MCP bridge response".to_string())?
        .map_err(|e| format!("Failed reading MCP response: {e}"))?;

    let text = String::from_utf8_lossy(&raw);
    let (headers, resp_body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| "Malformed HTTP response from MCP bridge".to_string())?;
    let status_line = headers.lines().next().unwrap_or_default();
    if !status_line.contains(" 200 ") {
        return Err(format!("Unexpected HTTP status: {status_line}"));
    }
    let json_text = if headers
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        decode_http_chunked(resp_body).unwrap_or_else(|| resp_body.to_string())
    } else {
        resp_body.to_string()
    };
    serde_json::from_str(&json_text)
        .map_err(|e| format!("Invalid JSON-RPC response from MCP bridge: {e}"))
}

#[tauri::command]
pub async fn ping_mcp_bridge(state: State<'_, AppState>) -> Result<McpPingResult, String> {
    let (proxy_binary_path, proxy_exists) = crate::mcp::resolve_proxy_binary_path();
    let info = state.mcp_info.read().await.clone();
    let Some(info) = info.filter(|i| i.running) else {
        return Ok(McpPingResult {
            ok: false,
            port: 0,
            latency_ms: 0,
            protocol_version: None,
            server_name: None,
            tool_count: 0,
            proxy_exists,
            proxy_binary_path,
            detail: "Local MCP bridge is not running.".to_string(),
        });
    };

    let token = state.mcp_token.read().await.clone();
    let started = Instant::now();
    let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"wizssh-ping","version":"1.0"}}}"#;
    let init_res = match local_mcp_rpc_call(info.port, &token, init_body).await {
        Ok(v) => v,
        Err(err) => {
            return Ok(McpPingResult {
                ok: false,
                port: info.port,
                latency_ms: started.elapsed().as_millis() as u64,
                protocol_version: None,
                server_name: None,
                tool_count: 0,
                proxy_exists,
                proxy_binary_path,
                detail: err,
            });
        }
    };

    let tools_body = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#;
    let tools_res = match local_mcp_rpc_call(info.port, &token, tools_body).await {
        Ok(v) => v,
        Err(err) => {
            return Ok(McpPingResult {
                ok: false,
                port: info.port,
                latency_ms: started.elapsed().as_millis() as u64,
                protocol_version: None,
                server_name: None,
                tool_count: 0,
                proxy_exists,
                proxy_binary_path,
                detail: err,
            });
        }
    };

    let latency_ms = started.elapsed().as_millis() as u64;
    let protocol_version = init_res["result"]["protocolVersion"]
        .as_str()
        .map(str::to_string);
    let server_name = init_res["result"]["serverInfo"]["name"]
        .as_str()
        .map(str::to_string);
    let tool_count = tools_res["result"]["tools"]
        .as_array()
        .map(|a| a.len())
        .unwrap_or(0);

    Ok(McpPingResult {
        ok: true,
        port: info.port,
        latency_ms,
        protocol_version,
        server_name,
        tool_count,
        proxy_exists,
        proxy_binary_path,
        detail: format!("Bridge responded in {latency_ms}ms ({tool_count} tools)"),
    })
}

#[tauri::command]
pub async fn list_policy_presets(state: State<'_, AppState>) -> Result<Vec<PolicyProfile>, String> {
    state
        .policy_provider
        .list_profiles()
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn save_policy_profile(
    state: State<'_, AppState>,
    profile: PolicyProfile,
) -> Result<(), String> {
    state
        .policy_provider
        .save_profile(profile)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn reset_policy_profile(
    state: State<'_, AppState>,
    id: String,
) -> Result<PolicyProfile, String> {
    state
        .policy_provider
        .reset_profile(&id)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn export_policy_bundle(
    state: State<'_, AppState>,
    format: String,
    profile_ids: Option<Vec<String>>,
    label: Option<String>,
    save_path: Option<String>,
) -> Result<String, String> {
    let mut profiles = state
        .policy_provider
        .list_profiles()
        .await
        .map_err(|e| e.to_string())?;
    if let Some(ids) = profile_ids {
        if !ids.is_empty() {
            profiles.retain(|p| ids.iter().any(|id| id == &p.id));
        }
    }
    let content =
        export_policy_bundle_text(profiles, &format, label).map_err(|e| e.to_string())?;
    if let Some(path) = save_path.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
        std::fs::write(path, content.as_bytes()).map_err(|e| e.to_string())?;
        return Ok(path.to_string());
    }
    Ok(content)
}

#[tauri::command]
pub async fn import_policy_bundle(
    state: State<'_, AppState>,
    file_path: String,
) -> Result<PolicyImportSummary, String> {
    let meta = std::fs::metadata(&file_path).map_err(|e| e.to_string())?;
    if meta.len() > 2 * 1024 * 1024 {
        return Err("Policy bundle file exceeds 2 MB safety limit.".to_string());
    }
    let raw = std::fs::read_to_string(&file_path).map_err(|e| e.to_string())?;
    let (profiles, warnings) =
        parse_and_validate_policy_bundle(&raw).map_err(|e| e.to_string())?;

    let mut imported_ids = Vec::with_capacity(profiles.len());
    for profile in profiles {
        let id = profile.id.clone();
        state
            .policy_provider
            .save_profile(profile)
            .await
            .map_err(|e| e.to_string())?;
        imported_ids.push(id);
    }

    let _ = state
        .audit
        .record(AuditEvent {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            session_id: "policy-store".to_string(),
            host_alias: "local".to_string(),
            environment: EnvironmentTier::Dev,
            actor: ActorOrigin::Human,
            action: "policy_import".into(),
            target: Some(file_path),
            decision: "allowed".into(),
            exit_code: Some(0),
            summary: Some(format!("Imported policies: {}", imported_ids.join(", "))),
        })
        .await;

    let count = imported_ids.len();
    Ok(PolicyImportSummary {
        imported_ids,
        count,
        warnings,
    })
}

#[tauri::command]
pub async fn evaluate_path_preview(
    state: State<'_, AppState>,
    profile_id: String,
    remote_path: String,
    break_glass_active: bool,
    extra_read_paths: Option<Vec<String>>,
    extra_write_paths: Option<Vec<String>>,
) -> Result<PathAccessVerdict, String> {
    let base = state
        .policy_provider
        .get_profile(&profile_id)
        .await
        .map_err(|e| e.to_string())?;
    let profile = with_host_path_overrides(
        base,
        extra_read_paths.as_deref().unwrap_or(&[]),
        extra_write_paths.as_deref().unwrap_or(&[]),
    );
    evaluate_path_access(&profile, &remote_path, break_glass_active).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn evaluate_paths_batch(
    state: State<'_, AppState>,
    profile_id: String,
    remote_paths: Vec<String>,
    break_glass_active: bool,
    extra_read_paths: Option<Vec<String>>,
    extra_write_paths: Option<Vec<String>>,
) -> Result<Vec<PathAccessVerdict>, String> {
    let base = state
        .policy_provider
        .get_profile(&profile_id)
        .await
        .map_err(|e| e.to_string())?;
    let profile = with_host_path_overrides(
        base,
        extra_read_paths.as_deref().unwrap_or(&[]),
        extra_write_paths.as_deref().unwrap_or(&[]),
    );
    eval_batch(&profile, &remote_paths, break_glass_active).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn evaluate_path_with_profile(
    profile: PolicyProfile,
    remote_path: String,
    break_glass_active: bool,
) -> Result<PathAccessVerdict, String> {
    evaluate_path_access(&profile, &remote_path, break_glass_active).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn list_ssh_config_hosts() -> Vec<SshHostConfig> {
    load_user_ssh_config()
}

#[tauri::command]
pub async fn ssh_connect(
    state: State<'_, AppState>,
    host_alias: String,
    hostname: String,
    port: u16,
    user: String,
    auth: AuthMethod,
    environment: EnvironmentTier,
    accept_unknown_host_key: bool,
    proxy_jump: Option<String>,
    proxy_command: Option<String>,
    forward_agent: Option<bool>,
    extra_read_paths: Option<Vec<String>>,
    extra_write_paths: Option<Vec<String>>,
) -> Result<ConnectResponse, String> {
    let ssh_cfg_match = if forward_agent.is_none() || proxy_command.is_none() {
        load_user_ssh_config().into_iter().find(|h| {
            h.alias.eq_ignore_ascii_case(&host_alias)
                || h.hostname.eq_ignore_ascii_case(&hostname)
        })
    } else {
        None
    };
    let resolved_forward_agent = forward_agent
        .unwrap_or_else(|| ssh_cfg_match.as_ref().is_some_and(|h| h.forward_agent));
    let resolved_proxy_command = match proxy_command {
        Some(pc) => {
            let trimmed = pc.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
                None
            } else {
                Some(trimmed.to_string())
            }
        }
        None => ssh_cfg_match.and_then(|h| h.proxy_command),
    };
    match state
        .sessions
        .connect_with_full_options(
            host_alias.clone(),
            hostname,
            port,
            user,
            auth,
            environment,
            accept_unknown_host_key,
            proxy_jump,
            resolved_proxy_command,
            resolved_forward_agent,
        )
        .await
    {
        Ok(mut session) => {
            if extra_read_paths.is_some() || extra_write_paths.is_some() {
                if let Ok(live) = state.sessions.get(&session.session_id).await {
                    if let Some(rp) = extra_read_paths {
                        *live.extra_read_paths.write().await = rp;
                    }
                    if let Some(wp) = extra_write_paths {
                        *live.extra_write_paths.write().await = wp;
                    }
                    session = live.summary().await;
                }
            }
            let _ = state
                .audit
                .record(AuditEvent {
                    id: Uuid::new_v4(),
                    timestamp: Utc::now(),
                    session_id: session.session_id.clone(),
                    host_alias,
                    environment,
                    actor: ActorOrigin::Human,
                    action: "connect".into(),
                    target: Some(format!("{}:{}", session.hostname, session.port)),
                    decision: "connected".into(),
                    exit_code: Some(0),
                    summary: Some(if session.sftp_only {
                        "SFTP-only mode".into()
                    } else {
                        "SSH+SFTP multiplexed".into()
                    }),
                })
                .await;
            Ok(ConnectResponse::Connected { session })
        }
        Err(SshError::HostKeyUnknown { fingerprint }) => {
            Ok(ConnectResponse::HostKeyUnknown { fingerprint })
        }
        Err(SshError::HostKeyChanged { expected, actual }) => {
            Ok(ConnectResponse::HostKeyChanged { expected, actual })
        }
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
pub fn forget_known_host(
    state: State<'_, AppState>,
    hostname: String,
    port: u16,
) -> Result<bool, String> {
    state
        .known_hosts
        .forget(&hostname, port)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn ssh_disconnect(
    state: State<'_, AppState>,
    session_id: String,
) -> Result<bool, String> {
    Ok(state.sessions.disconnect(&session_id).await)
}

#[tauri::command]
pub async fn ssh_reconnect(
    state: State<'_, AppState>,
    session_id: String,
) -> Result<SessionSummary, String> {
    state
        .sessions
        .reconnect(&session_id)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn check_session_health(
    state: State<'_, AppState>,
    session_id: String,
) -> Result<bool, String> {
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;
    Ok(!sess.client.is_closed())
}

#[tauri::command]
pub async fn list_sessions(state: State<'_, AppState>) -> Result<Vec<SessionSummary>, String> {
    Ok(state.sessions.list_summaries().await)
}

fn profile_tier_rank(env: EnvironmentTier) -> u8 {
    match env {
        EnvironmentTier::Locked => 0,
        EnvironmentTier::Prod => 1,
        EnvironmentTier::Staging => 2,
        EnvironmentTier::Dev => 3,
    }
}

#[tauri::command]
pub async fn set_session_environment(
    state: State<'_, AppState>,
    session_id: String,
    environment: EnvironmentTier,
) -> Result<SessionSummary, String> {
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;
    let prev_env = *sess.environment.read().await;
    let base_env = *sess.base_environment.read().await;
    if prev_env == environment {
        return Ok(sess.summary().await);
    }
    if environment != EnvironmentTier::Locked && environment != base_env {
        return Err(
            "AI Access Profiles are bound to the host settings. Use Edit Host to change the host profile, or Pause/Resume AI for temporary Human-Only isolation."
                .to_string(),
        );
    }

    let escalated = profile_tier_rank(environment) > profile_tier_rank(prev_env);
    *sess.environment.write().await = environment;
    let pid = match environment {
        EnvironmentTier::Dev => "dev",
        EnvironmentTier::Staging => "staging",
        EnvironmentTier::Prod => "prod",
        EnvironmentTier::Locked => "locked",
    };
    *sess.policy_id.write().await = pid.to_string();
    sess.break_glass.write().await.revoke();
    if environment != EnvironmentTier::Dev {
        sess.auto_approve.write().await.revoke();
    }
    let _ = state
        .audit
        .record(AuditEvent {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            session_id: sess.session_id.clone(),
            host_alias: sess.host_alias.clone(),
            environment,
            actor: ActorOrigin::Human,
            action: "profile_change".into(),
            target: Some(format!("{prev_env:?} -> {environment:?}")),
            decision: if escalated {
                "escalated".into()
            } else {
                "restricted".into()
            },
            exit_code: Some(0),
            summary: Some(format!(
                "Runtime AI profile switched from {:?} to {:?}",
                prev_env, environment
            )),
        })
        .await;
    Ok(sess.summary().await)
}

#[tauri::command]
pub async fn toggle_break_glass(
    state: State<'_, AppState>,
    session_id: String,
    minutes: Option<i64>,
) -> Result<SessionSummary, String> {
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;
    let is_active = {
        let mut bg = sess.break_glass.write().await;
        if let Some(m) = minutes {
            bg.activate(m);
            true
        } else if bg.is_active() {
            bg.revoke();
            false
        } else {
            bg.activate(15);
            true
        }
    };
    let summary = sess.summary().await;
    let _ = state
        .audit
        .record(AuditEvent {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            session_id: summary.session_id.clone(),
            host_alias: summary.host_alias.clone(),
            environment: summary.environment,
            actor: ActorOrigin::Human,
            action: if is_active {
                "break_glass_on".into()
            } else {
                "break_glass_off".into()
            },
            target: None,
            decision: "allowed".into(),
            exit_code: Some(0),
            summary: Some(if is_active {
                format!(
                    "Activated Break-Glass ({}m)",
                    minutes.unwrap_or(15)
                )
            } else {
                "Revoked Break-Glass".into()
            }),
        })
        .await;
    Ok(summary)
}

#[tauri::command]
pub async fn set_auto_approve(
    state: State<'_, AppState>,
    session_id: String,
    enabled: bool,
    scope: Option<AutoApproveScope>,
    minutes: Option<i64>,
) -> Result<SessionSummary, String> {
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;
    let env = *sess.environment.read().await;
    if enabled && env != EnvironmentTier::Dev {
        return Err("Auto-Approve is only available on OPEN (dev) sessions.".to_string());
    }

    let chosen_scope = scope.unwrap_or(AutoApproveScope::FilesOnly);
    {
        let mut aa = sess.auto_approve.write().await;
        if enabled {
            aa.activate(chosen_scope, minutes);
        } else {
            aa.revoke();
        }
    }

    let summary = sess.summary().await;
    let scope_label = match chosen_scope {
        AutoApproveScope::FilesOnly => "files_only",
        AutoApproveScope::FilesAndCommands => "files_and_commands",
        AutoApproveScope::FullDev => "full_dev",
    };
    let duration_label = match minutes {
        Some(m) => format!("{}m", m.clamp(1, 480)),
        None => "until_disconnect".to_string(),
    };
    let _ = state
        .audit
        .record(AuditEvent {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            session_id: summary.session_id.clone(),
            host_alias: summary.host_alias.clone(),
            environment: summary.environment,
            actor: ActorOrigin::Human,
            action: if enabled {
                "auto_approve_on".into()
            } else {
                "auto_approve_off".into()
            },
            target: Some(scope_label.to_string()),
            decision: "human_toggle".into(),
            exit_code: Some(0),
            summary: if enabled {
                Some(format!("scope={scope_label}, duration={duration_label}"))
            } else {
                Some("revoked by operator".into())
            },
        })
        .await;
    Ok(summary)
}

#[tauri::command]
pub async fn add_fast_auto_approve_rule(
    state: State<'_, AppState>,
    rule: String,
) -> Result<PolicyProfile, String> {
    let normalized = rule.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.is_empty() || normalized == "*" {
        return Err("Allowlist rule cannot be empty or wildcard `*`.".to_string());
    }
    let first_tok = normalized.split_whitespace().next().unwrap_or("");
    if crate::policy::command_guard::is_fast_auto_approve_forbidden_exe(first_tok) {
        return Err(format!(
            "`{first_tok}` cannot be added to Fast Auto-Approve allowlist (always requires HITL)."
        ));
    }
    let mut dev = state
        .policy_provider
        .get_profile("dev")
        .await
        .map_err(|e| e.to_string())?;
    if !dev
        .commands
        .fast_auto_approve_allow
        .iter()
        .any(|existing| existing.eq_ignore_ascii_case(&normalized))
    {
        dev.commands.fast_auto_approve_allow.push(normalized.clone());
        state
            .policy_provider
            .save_profile(dev.clone())
            .await
            .map_err(|e| e.to_string())?;
        let _ = state
            .audit
            .record(AuditEvent {
                id: Uuid::new_v4(),
                timestamp: Utc::now(),
                session_id: "policy".into(),
                host_alias: "dev".into(),
                environment: EnvironmentTier::Dev,
                actor: ActorOrigin::Human,
                action: "policy_fast_allow_add".into(),
                target: Some(normalized.clone()),
                decision: "human_saved".into(),
                exit_code: Some(0),
                summary: Some(format!("Added `{normalized}` to OPEN fast_auto_approve_allow")),
            })
            .await;
    }
    Ok(dev)
}

#[tauri::command]
pub async fn set_sudo_password(
    state: State<'_, AppState>,
    session_id: String,
    password: String,
    ttl_secs: Option<u64>,
) -> Result<SessionSummary, String> {
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;
    sess.client
        .verify_sudo_password(&password)
        .await
        .map_err(|e| e.to_string())?;
    sess.sudo_cache.set(password, ttl_secs.unwrap_or(600));
    Ok(sess.summary().await)
}

#[tauri::command]
pub async fn revoke_sudo(
    state: State<'_, AppState>,
    session_id: String,
) -> Result<SessionSummary, String> {
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;
    sess.sudo_cache.clear();
    Ok(sess.summary().await)
}

#[tauri::command]
pub async fn update_active_context(
    state: State<'_, AppState>,
    session_id: String,
    cwd: Option<String>,
    selected_path: Option<String>,
) -> Result<(), String> {
    state
        .sessions
        .update_context(&session_id, cwd, selected_path)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn toggle_pin_path(
    state: State<'_, AppState>,
    session_id: String,
    path: String,
) -> Result<Vec<String>, String> {
    state
        .sessions
        .toggle_pin(&session_id, &path)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn sftp_list_dir(
    state: State<'_, AppState>,
    session_id: String,
    path: String,
) -> Result<Vec<RemoteDirEntry>, String> {
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;
    let entries = sess
        .client
        .list_dir(&path)
        .await
        .map_err(|e| e.to_string())?;
    let _ = state
        .sessions
        .update_context(&session_id, Some(path), None)
        .await;
    Ok(entries)
}

#[tauri::command]
pub async fn sftp_read_file(
    state: State<'_, AppState>,
    session_id: String,
    path: String,
) -> Result<String, String> {
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;
    sess.client
        .read_file_text(&path, 1024 * 1024)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn sftp_read_file_safe(
    state: State<'_, AppState>,
    session_id: String,
    path: String,
    max_bytes: Option<usize>,
) -> Result<SafeFileRead, String> {
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;
    sess.client
        .read_file_safe(&path, max_bytes.unwrap_or(1024 * 1024))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn sftp_read_file_tail(
    state: State<'_, AppState>,
    session_id: String,
    path: String,
    max_tail_bytes: Option<u64>,
) -> Result<SafeFileRead, String> {
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;
    sess.client
        .read_file_tail(&path, max_tail_bytes.unwrap_or(64 * 1024))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn preview_diff(original: String, proposed: String) -> Result<DiffPreview, String> {
    tokio::task::spawn_blocking(move || compute_diff(&original, &proposed))
        .await
        .map_err(|e| format!("diff task failed: {e}"))
}

#[tauri::command]
pub async fn sftp_save_file(
    state: State<'_, AppState>,
    session_id: String,
    path: String,
    original_content: String,
    new_content: String,
    use_sudo: bool,
    expected_sha256: Option<String>,
    force_overwrite: Option<bool>,
) -> Result<SaveFileResponse, String> {
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;
    let summary = sess.summary().await;

    let sudo_pw = sess.sudo_cache.get();
    let current_remote = sess.client.read_file_safe(&path, 2 * 1024 * 1024).await.ok();

    if !force_overwrite.unwrap_or(false) {
        if let (Some(ref exp), Some(ref cur)) = (&expected_sha256, &current_remote) {
            if !exp.is_empty() && cur.sha256 != *exp {
                let exp_short: String = exp.chars().take(12).collect();
                let cur_short: String = cur.sha256.chars().take(12).collect();
                return Err(format!(
                    "CONFLICT: Remote file `{path}` was modified externally since it was opened (expected {exp_short}, server has {cur_short})."
                ));
            }
        }
    }

    let authoritative_pre_write = current_remote
        .as_ref()
        .filter(|r| !r.is_binary)
        .map(|r| r.content.clone())
        .unwrap_or(original_content);

    sess.client
        .write_file_text(
            &path,
            &new_content,
            use_sudo,
            sudo_pw.as_deref().map(|s| s.as_str()),
        )
        .await
        .map_err(|e| e.to_string())?;

    let snap = state
        .snapshots
        .create_snapshot(&summary.host_alias, &path, &authoritative_pre_write, "human")
        .ok();

    let _ = state
        .audit
        .record(AuditEvent {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            session_id,
            host_alias: summary.host_alias,
            environment: summary.environment,
            actor: ActorOrigin::Human,
            action: if use_sudo {
                "write_sudo".into()
            } else {
                "write".into()
            },
            target: Some(path.clone()),
            decision: "saved".into(),
            exit_code: Some(0),
            summary: snap.as_ref().map(|s| format!("snapshot={}", s.id)),
        })
        .await;

    Ok(SaveFileResponse {
        snapshot_id: snap.map(|s| s.id),
        validation_hooks: suggest_validation_hooks(&path),
        new_sha256: sha256_hex(new_content.as_bytes()),
    })
}

#[tauri::command]
pub async fn list_file_snapshots(
    state: State<'_, AppState>,
    host_alias: String,
    path: String,
) -> Result<Vec<FileSnapshot>, String> {
    state
        .snapshots
        .list_for_file(&host_alias, &path, 20)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn rollback_file_snapshot(
    state: State<'_, AppState>,
    session_id: String,
    snapshot_id: String,
    use_sudo: bool,
) -> Result<String, String> {
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;
    let summary = sess.summary().await;
    let snap = state
        .snapshots
        .get_snapshot(&snapshot_id)
        .map_err(|e| e.to_string())?;

    let sudo_pw = sess.sudo_cache.get();
    sess.client
        .write_file_text(
            &snap.meta.remote_path,
            &snap.content,
            use_sudo,
            sudo_pw.as_deref().map(|s| s.as_str()),
        )
        .await
        .map_err(|e| e.to_string())?;

    let _ = state
        .audit
        .record(AuditEvent {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            session_id,
            host_alias: summary.host_alias,
            environment: summary.environment,
            actor: ActorOrigin::Human,
            action: "rollback".into(),
            target: Some(snap.meta.remote_path.clone()),
            decision: format!("restored:{snapshot_id}"),
            exit_code: Some(0),
            summary: None,
        })
        .await;

    Ok(snap.content)
}

#[tauri::command]
pub async fn sftp_mkdir(
    state: State<'_, AppState>,
    session_id: String,
    path: String,
    use_sudo: Option<bool>,
) -> Result<(), String> {
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;
    let summary = sess.summary().await;
    let elevated = use_sudo.unwrap_or(false);
    let sudo_pw = sess.sudo_cache.get();

    sess.client
        .mkdir(&path, elevated, sudo_pw.as_deref().map(|s| s.as_str()))
        .await
        .map_err(|e| e.to_string())?;

    let _ = state
        .audit
        .record(AuditEvent {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            session_id,
            host_alias: summary.host_alias,
            environment: summary.environment,
            actor: ActorOrigin::Human,
            action: if elevated {
                "mkdir_sudo".into()
            } else {
                "mkdir".into()
            },
            target: Some(path),
            decision: "created".into(),
            exit_code: Some(0),
            summary: None,
        })
        .await;

    Ok(())
}

#[tauri::command]
pub async fn sftp_rename(
    state: State<'_, AppState>,
    session_id: String,
    old_path: String,
    new_path: String,
    use_sudo: Option<bool>,
) -> Result<(), String> {
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;
    let summary = sess.summary().await;
    let elevated = use_sudo.unwrap_or(false);
    let sudo_pw = sess.sudo_cache.get();

    sess.client
        .rename(
            &old_path,
            &new_path,
            elevated,
            sudo_pw.as_deref().map(|s| s.as_str()),
        )
        .await
        .map_err(|e| e.to_string())?;

    let _ = state
        .audit
        .record(AuditEvent {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            session_id,
            host_alias: summary.host_alias,
            environment: summary.environment,
            actor: ActorOrigin::Human,
            action: if elevated {
                "rename_sudo".into()
            } else {
                "rename".into()
            },
            target: Some(format!("{old_path} -> {new_path}")),
            decision: "renamed".into(),
            exit_code: Some(0),
            summary: None,
        })
        .await;

    Ok(())
}

#[tauri::command]
pub async fn sftp_remove(
    state: State<'_, AppState>,
    session_id: String,
    path: String,
    is_dir: bool,
    use_sudo: Option<bool>,
) -> Result<(), String> {
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;
    let summary = sess.summary().await;
    let elevated = use_sudo.unwrap_or(false);
    let sudo_pw = sess.sudo_cache.get();

    sess.client
        .remove(
            &path,
            is_dir,
            elevated,
            sudo_pw.as_deref().map(|s| s.as_str()),
        )
        .await
        .map_err(|e| e.to_string())?;

    let _ = state
        .audit
        .record(AuditEvent {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            session_id,
            host_alias: summary.host_alias,
            environment: summary.environment,
            actor: ActorOrigin::Human,
            action: if elevated {
                "remove_sudo".into()
            } else {
                "remove".into()
            },
            target: Some(path),
            decision: "deleted".into(),
            exit_code: Some(0),
            summary: None,
        })
        .await;

    Ok(())
}

#[tauri::command]
pub async fn ssh_exec_command(
    state: State<'_, AppState>,
    session_id: String,
    command: String,
    cwd: Option<String>,
    use_sudo: bool,
) -> Result<ExecResult, String> {
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;
    let summary = sess.summary().await;

    let res = if use_sudo {
        let sudo_pw = sess.sudo_cache.get();
        sess.client
            .exec_elevated(
                &command,
                cwd.as_deref(),
                sudo_pw.as_deref().map(|s| s.as_str()),
                30,
            )
            .await
            .map_err(|e| e.to_string())?
    } else {
        sess.client
            .exec(&command, cwd.as_deref(), 30)
            .await
            .map_err(|e| e.to_string())?
    };

    let _ = state
        .audit
        .record(AuditEvent {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            session_id,
            host_alias: summary.host_alias,
            environment: summary.environment,
            actor: ActorOrigin::Human,
            action: "exec".into(),
            target: Some(command),
            decision: "human_executed".into(),
            exit_code: Some(res.exit_code),
            summary: Some(format!("{}ms", res.duration_ms)),
        })
        .await;

    Ok(res)
}

#[tauri::command]
pub async fn get_server_vitals(
    state: State<'_, AppState>,
    session_id: String,
) -> Result<ServerVitals, String> {
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;
    sess.client.read_vitals().await.map_err(|e| e.to_string())
}

#[tauri::command]
pub fn get_context_actions(path: String, is_dir: bool) -> Vec<ContextAction> {
    context_actions_for_path(&path, is_dir)
}

#[tauri::command]
pub async fn list_audit_events(
    state: State<'_, AppState>,
    limit: Option<usize>,
) -> Result<Vec<AuditEvent>, String> {
    state
        .audit
        .recent(limit.unwrap_or(100))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn export_audit_script(
    state: State<'_, AppState>,
    format: String,
) -> Result<String, String> {
    if format == "jsonl" {
        state.audit.export_jsonl(200).map_err(|e| e.to_string())
    } else {
        state
            .audit
            .export_shell_script(200)
            .map_err(|e| e.to_string())
    }
}

#[tauri::command]
pub fn query_audit_events(
    state: State<'_, AppState>,
    filter: AuditQueryFilter,
) -> Result<AuditQueryResult, String> {
    state.audit.query_filtered(&filter).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn verify_audit_integrity(
    state: State<'_, AppState>,
) -> Result<AuditIntegrityReport, String> {
    state.audit.verify_integrity().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn export_audit_filtered(
    state: State<'_, AppState>,
    format: String,
    filter: AuditQueryFilter,
    save_path: Option<String>,
) -> Result<String, String> {
    let content = state
        .audit
        .export_filtered(&format, &filter)
        .map_err(|e| e.to_string())?;
    if let Some(path) = save_path.as_deref().map(str::trim).filter(|p| !p.is_empty()) {
        std::fs::write(path, content.as_bytes()).map_err(|e| e.to_string())?;
        return Ok(path.to_string());
    }
    Ok(content)
}

#[tauri::command]
pub async fn resolve_hitl_approval(
    state: State<'_, AppState>,
    request_id: String,
    decision: ApprovalDecision,
) -> Result<bool, String> {
    let id = Uuid::parse_str(&request_id).map_err(|e| e.to_string())?;
    Ok(state.approval.resolve(id, decision).await)
}

#[tauri::command]
pub async fn pty_open(
    app: AppHandle,
    state: State<'_, AppState>,
    session_id: String,
    cols: u32,
    rows: u32,
    force_restart: Option<bool>,
) -> Result<String, String> {
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;

    let _pty_guard = sess.pty_lock.lock().await;

    if !force_restart.unwrap_or(false) {
        if let Some(existing_tx) = sess.pty_tx.read().await.as_ref() {
            if !existing_tx.is_closed() {
                let _ = existing_tx.send(PtyCommand::Resize { cols, rows });
                let buf = sess.pty_scrollback.lock().await;
                return Ok(base64::engine::general_purpose::STANDARD.encode(&*buf));
            }
        }
    }

    // Close existing PTY if restarting
    if let Some(old_tx) = sess.pty_tx.write().await.take() {
        let _ = old_tx.send(PtyCommand::Close);
    }
    sess.pty_scrollback.lock().await.clear();

    let mut channel = sess
        .client
        .open_pty_channel(cols, rows)
        .await
        .map_err(|e| e.to_string())?;

    let gen_id = sess.pty_gen.fetch_add(1, Ordering::SeqCst) + 1;
    let (tx, mut rx) = mpsc::unbounded_channel::<PtyCommand>();
    *sess.pty_tx.write().await = Some(tx);

    let event_name = format!("wizssh://pty-data::{session_id}");
    let closed_event = format!("wizssh://pty-closed::{session_id}");
    let sess_ref = sess.clone();
    let scrollback_ref = sess.pty_scrollback.clone();

    tokio::spawn(async move {
        let append_scrollback = |buf: &mut Vec<u8>, chunk: &[u8]| {
            buf.extend_from_slice(chunk);
            if buf.len() > 65_536 {
                let excess = buf.len() - 65_536;
                buf.drain(..excess);
            }
        };

        loop {
            tokio::select! {
                cmd = rx.recv() => {
                    match cmd {
                        Some(PtyCommand::Input(bytes)) => {
                            if channel.data(&bytes[..]).await.is_err() {
                                break;
                            }
                        }
                        Some(PtyCommand::Resize { cols, rows }) => {
                            let _ = channel.window_change(cols, rows, 0, 0).await;
                        }
                        Some(PtyCommand::Close) | None => {
                            let _ = channel.eof().await;
                            break;
                        }
                    }
                }
                msg = channel.wait() => {
                    match msg {
                        Some(russh::ChannelMsg::Data { data }) => {
                            {
                                let mut sb = scrollback_ref.lock().await;
                                append_scrollback(&mut sb, &data);
                            }
                            let b64 = base64::engine::general_purpose::STANDARD.encode(&data);
                            let _ = app.emit(&event_name, b64);
                        }
                        Some(russh::ChannelMsg::ExtendedData { data, .. }) => {
                            {
                                let mut sb = scrollback_ref.lock().await;
                                append_scrollback(&mut sb, &data);
                            }
                            let b64 = base64::engine::general_purpose::STANDARD.encode(&data);
                            let _ = app.emit(&event_name, b64);
                        }
                        Some(russh::ChannelMsg::Eof | russh::ChannelMsg::Close) | None => {
                            break;
                        }
                        _ => {}
                    }
                }
            }
        }

        if sess_ref.pty_gen.load(Ordering::SeqCst) == gen_id {
            *sess_ref.pty_tx.write().await = None;
            let _ = app.emit(&closed_event, serde_json::json!({ "reason": "exited" }));
        }
    });

    Ok(String::new())
}

#[tauri::command]
pub async fn pty_close(
    state: State<'_, AppState>,
    session_id: String,
) -> Result<(), String> {
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;
    let _pty_guard = sess.pty_lock.lock().await;
    sess.pty_gen.fetch_add(1, Ordering::SeqCst);
    if let Some(tx) = sess.pty_tx.write().await.take() {
        let _ = tx.send(PtyCommand::Close);
    }
    sess.pty_scrollback.lock().await.clear();
    Ok(())
}

#[tauri::command]
pub async fn pty_write(
    state: State<'_, AppState>,
    session_id: String,
    data: String,
) -> Result<(), String> {
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;
    if let Some(tx) = sess.pty_tx.read().await.as_ref() {
        tx.send(PtyCommand::Input(data.into_bytes()))
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
pub async fn pty_resize(
    state: State<'_, AppState>,
    session_id: String,
    cols: u32,
    rows: u32,
) -> Result<(), String> {
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;
    if let Some(tx) = sess.pty_tx.read().await.as_ref() {
        tx.send(PtyCommand::Resize { cols, rows })
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
pub async fn ssh_search_files(
    state: State<'_, AppState>,
    session_id: String,
    path: String,
    query: String,
    mode: String,
) -> Result<Vec<String>, String> {
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;
    if sess.client.sftp_only {
        return Err("Server is in SFTP-only mode; remote search is unavailable.".to_string());
    }
    let real_path = sess.client.canonicalize_path(&path).await;
    let cmd = if mode == "name" {
        format!(
            "find {} -maxdepth 5 -iname {} 2>/dev/null | head -n 200",
            crate::security::posix_shell_escape(&real_path),
            crate::security::posix_shell_escape(&format!("*{trimmed}*"))
        )
    } else {
        format!(
            "grep -rn -F -H -- {} {} 2>/dev/null | head -n 200",
            crate::security::posix_shell_escape(trimmed),
            crate::security::posix_shell_escape(&real_path)
        )
    };
    let res = sess
        .client
        .exec(&cmd, None, 15)
        .await
        .map_err(|e| e.to_string())?;
    Ok(res
        .stdout
        .lines()
        .map(|l| l.to_string())
        .filter(|l| !l.trim().is_empty())
        .collect())
}

pub fn parse_du_sk_output(stdout: &str) -> HashMap<String, u64> {
    let mut map = HashMap::new();
    for raw in stdout.lines() {
        let line = raw.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let Some((kb_str, rest)) = line.split_once('\t').or_else(|| {
            let trimmed = line.trim_start();
            let idx = trimmed.find(char::is_whitespace)?;
            Some((&trimmed[..idx], trimmed[idx..].trim_start()))
        }) else {
            continue;
        };
        let Ok(kb) = kb_str.trim().parse::<u64>() else {
            continue;
        };
        let mut path = rest.trim_end_matches('/').to_string();
        if path.is_empty() && rest.starts_with('/') {
            path = "/".to_string();
        }
        if !path.is_empty() {
            map.insert(path, kb.saturating_mul(1024));
        }
    }
    map
}

#[tauri::command]
pub async fn ssh_folder_sizes(
    state: State<'_, AppState>,
    session_id: String,
    dir_path: String,
    folder_names: Vec<String>,
) -> Result<HashMap<String, u64>, String> {
    if folder_names.is_empty() {
        return Ok(HashMap::new());
    }
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;
    if sess.client.sftp_only {
        return Ok(HashMap::new());
    }

    let base = normalize_posix_path(&dir_path);
    if matches!(base.as_str(), "/proc" | "/sys" | "/dev")
        || base.starts_with("/proc/")
        || base.starts_with("/sys/")
        || base.starts_with("/dev/")
    {
        return Ok(HashMap::new());
    }

    let mut escaped_paths = Vec::new();
    for name in folder_names.into_iter().take(50) {
        let trimmed = name.trim();
        if trimmed.is_empty()
            || trimmed == "."
            || trimmed == ".."
            || trimmed.contains('/')
            || trimmed.contains('\0')
        {
            continue;
        }
        let full = if base == "/" {
            format!("/{trimmed}")
        } else {
            format!("{base}/{trimmed}")
        };
        escaped_paths.push(posix_shell_escape(&full));
    }
    if escaped_paths.is_empty() {
        return Ok(HashMap::new());
    }

    let joined = escaped_paths.join(" ");
    let cmd = format!(
        "if command -v timeout >/dev/null 2>&1; then LC_ALL=C timeout 6 du -sk -- {joined}; else LC_ALL=C du -sk -- {joined}; fi 2>/dev/null; true"
    );
    match sess.client.exec(&cmd, None, 8).await {
        Ok(res) => Ok(parse_du_sk_output(&res.stdout)),
        Err(_) => Ok(HashMap::new()),
    }
}

#[tauri::command]
pub async fn sftp_chmod(
    state: State<'_, AppState>,
    session_id: String,
    path: String,
    mode_octal: String,
    use_sudo: Option<bool>,
) -> Result<(), String> {
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;
    let summary = sess.summary().await;
    let elevated = use_sudo.unwrap_or(false);
    let sudo_pw = sess.sudo_cache.get();

    sess.client
        .chmod(
            &path,
            &mode_octal,
            elevated,
            sudo_pw.as_deref().map(|s| s.as_str()),
        )
        .await
        .map_err(|e| e.to_string())?;

    let _ = state
        .audit
        .record(AuditEvent {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            session_id,
            host_alias: summary.host_alias,
            environment: summary.environment,
            actor: ActorOrigin::Human,
            action: if elevated {
                "chmod_sudo".into()
            } else {
                "chmod".into()
            },
            target: Some(format!("{mode_octal} {path}")),
            decision: "updated".into(),
            exit_code: Some(0),
            summary: None,
        })
        .await;

    Ok(())
}

#[tauri::command]
pub async fn cancel_transfer(
    state: State<'_, AppState>,
    transfer_id: String,
) -> Result<bool, String> {
    let guard = state.active_transfers.lock().await;
    if let Some(flag) = guard.get(&transfer_id) {
        flag.store(true, Ordering::Relaxed);
        Ok(true)
    } else {
        Ok(false)
    }
}

#[tauri::command]
pub async fn sftp_upload_file(
    app: AppHandle,
    state: State<'_, AppState>,
    session_id: String,
    local_path: String,
    remote_path: String,
    use_sudo: Option<bool>,
) -> Result<u64, String> {
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;
    let summary = sess.summary().await;
    let elevated = use_sudo.unwrap_or(false);
    let sudo_pw = sess.sudo_cache.get();

    let transfer_id = Uuid::new_v4().to_string();
    let local_pb = PathBuf::from(&local_path);
    let filename = local_pb
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file")
        .to_string();

    let cancel_flag = Arc::new(AtomicBool::new(false));
    state
        .active_transfers
        .lock()
        .await
        .insert(transfer_id.clone(), cancel_flag.clone());

    let app_clone = app.clone();
    let tid = transfer_id.clone();
    let mut last_emit: Option<Instant> = None;
    let res = sess
        .client
        .upload_path_recursive(
            &local_pb,
            &remote_path,
            elevated,
            sudo_pw.as_deref().map(|s| s.as_str()),
            Some(cancel_flag.as_ref()),
            move |transferred, total, cur_name| {
                if last_emit.is_none_or(|t| t.elapsed() >= Duration::from_millis(100))
                    || (total > 0 && transferred >= total)
                {
                    last_emit = Some(Instant::now());
                    let _ = app_clone.emit(
                        "wizssh://transfer-progress",
                        TransferProgressEvent {
                            id: tid.clone(),
                            direction: "upload".into(),
                            filename: cur_name.to_string(),
                            transferred,
                            total,
                            done: false,
                        },
                    );
                }
            },
        )
        .await;

    state.active_transfers.lock().await.remove(&transfer_id);
    let final_bytes = res.as_ref().copied().unwrap_or(0);
    let _ = app.emit(
        "wizssh://transfer-progress",
        TransferProgressEvent {
            id: transfer_id,
            direction: "upload".into(),
            filename,
            transferred: final_bytes,
            total: final_bytes,
            done: true,
        },
    );

    let bytes = res.map_err(|e| e.to_string())?;

    let _ = state
        .audit
        .record(AuditEvent {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            session_id,
            host_alias: summary.host_alias,
            environment: summary.environment,
            actor: ActorOrigin::Human,
            action: if elevated {
                "upload_sudo".into()
            } else {
                "upload".into()
            },
            target: Some(remote_path),
            decision: "uploaded".into(),
            exit_code: Some(0),
            summary: Some(format!("{bytes} bytes")),
        })
        .await;

    Ok(bytes)
}

#[tauri::command]
pub async fn sftp_download_file(
    app: AppHandle,
    state: State<'_, AppState>,
    session_id: String,
    remote_path: String,
    local_path: String,
) -> Result<u64, String> {
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;
    let summary = sess.summary().await;

    let transfer_id = Uuid::new_v4().to_string();
    let filename = remote_path
        .rsplit('/')
        .next()
        .unwrap_or("file")
        .to_string();

    let cancel_flag = Arc::new(AtomicBool::new(false));
    state
        .active_transfers
        .lock()
        .await
        .insert(transfer_id.clone(), cancel_flag.clone());

    let app_clone = app.clone();
    let tid = transfer_id.clone();
    let mut last_emit: Option<Instant> = None;
    let res = sess
        .client
        .download_path_recursive(
            &remote_path,
            &PathBuf::from(&local_path),
            Some(cancel_flag.as_ref()),
            move |transferred, total, cur_name| {
                if last_emit.is_none_or(|t| t.elapsed() >= Duration::from_millis(100))
                    || (total > 0 && transferred >= total)
                {
                    last_emit = Some(Instant::now());
                    let _ = app_clone.emit(
                        "wizssh://transfer-progress",
                        TransferProgressEvent {
                            id: tid.clone(),
                            direction: "download".into(),
                            filename: cur_name.to_string(),
                            transferred,
                            total,
                            done: false,
                        },
                    );
                }
            },
        )
        .await;

    state.active_transfers.lock().await.remove(&transfer_id);
    let final_bytes = res.as_ref().copied().unwrap_or(0);
    let _ = app.emit(
        "wizssh://transfer-progress",
        TransferProgressEvent {
            id: transfer_id,
            direction: "download".into(),
            filename,
            transferred: final_bytes,
            total: final_bytes,
            done: true,
        },
    );

    let bytes = res.map_err(|e| e.to_string())?;

    let _ = state
        .audit
        .record(AuditEvent {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            session_id,
            host_alias: summary.host_alias,
            environment: summary.environment,
            actor: ActorOrigin::Human,
            action: "download".into(),
            target: Some(remote_path),
            decision: "downloaded".into(),
            exit_code: Some(0),
            summary: Some(format!("{bytes} bytes")),
        })
        .await;

    Ok(bytes)
}

#[tauri::command]
pub fn list_saved_hosts(state: State<'_, AppState>) -> Result<Vec<SavedHostProfile>, String> {
    state.storage.list_hosts().map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn save_host_profile(
    state: State<'_, AppState>,
    profile: SavedHostProfile,
    secret: Option<String>,
) -> Result<SavedHostProfile, String> {
    let mut prof = profile;
    if let Some(sec) = secret {
        if !sec.is_empty() {
            state
                .credentials
                .set_secret(&format!("host:{}", prof.alias), &sec)
                .await
                .map_err(|e| e.to_string())?;
            prof.has_saved_secret = true;
        }
    } else if !prof.has_saved_secret {
        let _ = state
            .credentials
            .delete_secret(&format!("host:{}", prof.alias))
            .await;
    }
    let saved = state.storage.upsert_host(prof).map_err(|e| e.to_string())?;

    // Sync any open live session for this host alias so profile & folder overrides take effect immediately
    for sess in state.sessions.sessions_by_alias(&saved.alias).await {
        *sess.extra_read_paths.write().await = saved.extra_read_paths.clone();
        *sess.extra_write_paths.write().await = saved.extra_write_paths.clone();
        let prev_env = *sess.environment.read().await;
        *sess.base_environment.write().await = saved.environment;
        if prev_env != saved.environment {
            let escalated =
                profile_tier_rank(saved.environment) > profile_tier_rank(prev_env);
            *sess.environment.write().await = saved.environment;
            let pid = match saved.environment {
                EnvironmentTier::Dev => "dev",
                EnvironmentTier::Staging => "staging",
                EnvironmentTier::Prod => "prod",
                EnvironmentTier::Locked => "locked",
            };
            *sess.policy_id.write().await = pid.to_string();
            sess.break_glass.write().await.revoke();
            if saved.environment != EnvironmentTier::Dev {
                sess.auto_approve.write().await.revoke();
            }
            let _ = state
                .audit
                .record(AuditEvent {
                    id: Uuid::new_v4(),
                    timestamp: Utc::now(),
                    session_id: sess.session_id.clone(),
                    host_alias: sess.host_alias.clone(),
                    environment: saved.environment,
                    actor: ActorOrigin::Human,
                    action: "profile_change".into(),
                    target: Some(format!("{prev_env:?} -> {:?}", saved.environment)),
                    decision: if escalated {
                        "escalated".into()
                    } else {
                        "restricted".into()
                    },
                    exit_code: Some(0),
                    summary: Some(format!(
                        "Host AI profile updated from {:?} to {:?} via Edit Host",
                        prev_env, saved.environment
                    )),
                })
                .await;
        }
    }

    Ok(saved)
}

#[tauri::command]
pub async fn get_saved_host_secret(
    state: State<'_, AppState>,
    alias: String,
) -> Result<Option<String>, String> {
    state
        .credentials
        .get_secret(&format!("host:{alias}"))
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn delete_saved_host(
    state: State<'_, AppState>,
    alias: String,
) -> Result<(), String> {
    let _ = state.credentials.delete_secret(&format!("host:{alias}")).await;
    state.storage.delete_host(&alias).map_err(|e| e.to_string())
}

#[tauri::command]
pub fn list_bookmarks(
    state: State<'_, AppState>,
    host_alias: String,
) -> Result<Vec<FolderBookmark>, String> {
    state
        .storage
        .list_bookmarks(&host_alias)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn add_bookmark(
    state: State<'_, AppState>,
    host_alias: String,
    label: String,
    remote_path: String,
) -> Result<FolderBookmark, String> {
    state
        .storage
        .add_bookmark(&host_alias, &label, &remote_path)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn remove_bookmark(
    state: State<'_, AppState>,
    host_alias: String,
    remote_path: String,
) -> Result<(), String> {
    state
        .storage
        .remove_bookmark(&host_alias, &remote_path)
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn list_hidden_ssh_hosts(state: State<'_, AppState>) -> Result<Vec<String>, String> {
    state
        .storage
        .list_hidden_ssh_hosts()
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn hide_ssh_host(state: State<'_, AppState>, alias: String) -> Result<Vec<String>, String> {
    state
        .storage
        .hide_ssh_host(&alias)
        .map_err(|e| e.to_string())?;
    state
        .storage
        .list_hidden_ssh_hosts()
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn unhide_ssh_host(state: State<'_, AppState>, alias: String) -> Result<Vec<String>, String> {
    state
        .storage
        .unhide_ssh_host(&alias)
        .map_err(|e| e.to_string())?;
    state
        .storage
        .list_hidden_ssh_hosts()
        .map_err(|e| e.to_string())
}

/// Triggers a non-destructive dry-run AI Activity Pulse + HITL Diff Modal so users
/// can test the firewall UX in 1 click without configuring an external IDE first.
#[tauri::command]
pub async fn trigger_hitl_demo(
    state: State<'_, AppState>,
    session_id: Option<String>,
) -> Result<String, String> {
    let (sid, host_alias, environment) = if let Some(id) = session_id {
        if let Ok(sess) = state.sessions.get(&id).await {
            let s = sess.summary().await;
            (s.session_id, s.host_alias, s.environment)
        } else {
            ("demo".into(), "prod-ubuntu-demo".into(), EnvironmentTier::Prod)
        }
    } else {
        ("demo".into(), "prod-ubuntu-demo".into(), EnvironmentTier::Prod)
    };

    // Step 1: Simulate Secret Shield blocking `.env`
    state.emitter.emit_ai_activity(AiActivityEvent {
        kind: "blocked_secret".into(),
        session_id: sid.clone(),
        target: "/opt/myapp/.env".into(),
        detail: "Secret Shield blocked AI read (dry-run)".into(),
        timestamp: Utc::now().to_rfc3339(),
    });

    // Step 2: Open realistic HITL Diff approval modal asynchronously (dry-run: does not write to disk)
    let approval = state.approval.clone();
    let emitter = state.emitter.clone();
    tokio::spawn(async move {
        let req = ApprovalRequest {
            id: Uuid::new_v4(),
            session_id: sid.clone(),
            host_alias,
            environment,
            client_name: "HITL Dry-Run Demo".into(),
            reason: "Fix 502 Bad Gateway by increasing proxy_read_timeout and adding upstream keepalive (Dry-run simulation — no file will be modified)".into(),
            payload: ApprovalPayload::FileWrite {
                path: "/etc/nginx/sites-available/app.conf".into(),
                original_content: "server {\n    listen 80;\n    server_name app.example.local;\n    location / {\n        proxy_pass http://127.0.0.1:8080;\n    }\n}\n".into(),
                proposed_content: "server {\n    listen 80;\n    server_name app.example.local;\n    location / {\n        proxy_pass http://127.0.0.1:8080;\n        proxy_read_timeout 60s;\n        proxy_connect_timeout 10s;\n    }\n}\n".into(),
                use_sudo: true,
            },
            created_at: Utc::now(),
            rpc_request_id: None,
        };

        let decision = approval.request_approval(req).await;
        let (kind, detail) = match decision {
            Ok(ApprovalDecision::Approved) => ("approved", "Dry-run Diff approved by operator"),
            Ok(ApprovalDecision::ApprovedWithEdits { .. }) => ("approved", "Dry-run Diff approved with edits"),
            Ok(ApprovalDecision::Rejected { .. }) => ("rejected", "Dry-run Diff rejected by operator"),
            _ => ("idle", "Dry-run ended"),
        };
        emitter.emit_ai_activity(AiActivityEvent {
            kind: kind.into(),
            session_id: sid,
            target: "/etc/nginx/sites-available/app.conf".into(),
            detail: detail.into(),
            timestamp: Utc::now().to_rfc3339(),
        });
    });

    Ok("HITL dry-run demo triggered".into())
}

#[tauri::command]
pub async fn get_system_health(
    state: State<'_, AppState>,
    session_id: String,
) -> Result<SystemHealthReport, String> {
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;
    if sess.client.sftp_only {
        return Err("System health inspection is unavailable in SFTP-only mode.".into());
    }
    let report = collect_system_health(&sess.client)
        .await
        .map_err(|e| e.to_string())?;
    *sess.cached_health.write().await = Some(report.clone());
    Ok(report)
}

#[tauri::command]
pub async fn get_service_logs(
    state: State<'_, AppState>,
    session_id: String,
    unit: String,
    lines: Option<u32>,
    use_sudo: Option<bool>,
) -> Result<String, String> {
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;
    if sess.client.sftp_only {
        return Err("Service logs are unavailable in SFTP-only mode.".into());
    }
    let sudo_pw = sess.sudo_cache.get();
    read_service_logs(
        &sess.client,
        &unit,
        lines.unwrap_or(100),
        sudo_pw.as_deref().map(|s| s.as_str()),
        use_sudo.unwrap_or(false),
    )
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn docker_get_overview(
    state: State<'_, AppState>,
    session_id: String,
    use_sudo: Option<bool>,
) -> Result<DockerOverview, String> {
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;
    if sess.client.sftp_only {
        return Err("Docker inspection is unavailable in SFTP-only mode.".into());
    }
    let sudo_pw = sess.sudo_cache.get();
    let overview = detect_and_list_docker(
        &sess.client,
        sudo_pw.as_deref().map(|s| s.as_str()),
        use_sudo.unwrap_or(false),
    )
    .await
    .map_err(|e| e.to_string())?;
    *sess.cached_docker.write().await = Some(overview.clone());
    Ok(overview)
}

#[tauri::command]
pub async fn docker_container_logs(
    state: State<'_, AppState>,
    session_id: String,
    container_id: String,
    tail_lines: Option<u32>,
    use_sudo: Option<bool>,
) -> Result<String, String> {
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;
    if sess.client.sftp_only {
        return Err("Docker logs are unavailable in SFTP-only mode.".into());
    }
    let sudo_pw = sess.sudo_cache.get();
    read_container_logs(
        &sess.client,
        &container_id,
        tail_lines.unwrap_or(150),
        sudo_pw.as_deref().map(|s| s.as_str()),
        use_sudo.unwrap_or(false),
    )
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn docker_container_action(
    state: State<'_, AppState>,
    session_id: String,
    container_id: String,
    action: DockerContainerAction,
    use_sudo: Option<bool>,
) -> Result<ExecResult, String> {
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;
    if sess.client.sftp_only {
        return Err("Docker actions are unavailable in SFTP-only mode.".into());
    }
    let sudo_pw = sess.sudo_cache.get();
    let res = run_container_action(
        &sess.client,
        &container_id,
        action,
        sudo_pw.as_deref().map(|s| s.as_str()),
        use_sudo.unwrap_or(false),
    )
    .await
    .map_err(|e| e.to_string())?;

    let env = *sess.environment.read().await;
    let _ = state
        .audit
        .record(AuditEvent {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            session_id: sess.session_id.clone(),
            host_alias: sess.host_alias.clone(),
            environment: env,
            actor: ActorOrigin::Human,
            action: format!("docker_{}", action.as_subcommand()),
            target: Some(container_id.clone()),
            decision: "allowed".into(),
            exit_code: Some(res.exit_code),
            summary: Some(format!("docker {} {}", action.as_subcommand(), container_id)),
        })
        .await;

    Ok(res)
}

#[tauri::command]
pub async fn get_shell_history(
    state: State<'_, AppState>,
    session_id: String,
) -> Result<ShellHistoryResponse, String> {
    let sess = state
        .sessions
        .get(&session_id)
        .await
        .map_err(|e| e.to_string())?;
    if sess.client.sftp_only {
        return Err("Shell history is unavailable in SFTP-only mode.".into());
    }
    collect_shell_history(&sess.client)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn list_command_snippets(state: State<'_, AppState>) -> Result<Vec<CommandSnippet>, String> {
    state.storage.list_snippets().map_err(|e| e.to_string())
}

#[tauri::command]
pub fn save_command_snippet(
    state: State<'_, AppState>,
    id: Option<String>,
    label: String,
    command: String,
    category: Option<String>,
) -> Result<CommandSnippet, String> {
    state
        .storage
        .upsert_snippet(CommandSnippet {
            id: id.unwrap_or_default(),
            label,
            command,
            category: category.unwrap_or_else(|| "general".to_string()),
        })
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn delete_command_snippet(state: State<'_, AppState>, id: String) -> Result<(), String> {
    state
        .storage
        .delete_snippet(&id)
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::parse_du_sk_output;

    #[test]
    fn parse_du_sk_output_handles_tabs_spaces_and_trailing_slashes() {
        let out = "\
1024\t/var/backups/20261116T120606Z
20480  /var/backups/My Archive Dir/
0\t/var/backups/empty/
notanumber\t/var/backups/skip
";
        let map = parse_du_sk_output(out);
        assert_eq!(map.get("/var/backups/20261116T120606Z"), Some(&(1024 * 1024)));
        assert_eq!(map.get("/var/backups/My Archive Dir"), Some(&(20480 * 1024)));
        assert_eq!(map.get("/var/backups/empty"), Some(&0));
        assert!(!map.contains_key("/var/backups/skip"));
    }
}
