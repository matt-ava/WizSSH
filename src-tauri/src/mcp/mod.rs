use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{oneshot, Mutex, RwLock};
use uuid::Uuid;

use crate::core::models::{
    ActorOrigin, ApprovalDecision, ApprovalPayload, ApprovalRequest, AuditEvent, AutoApproveScope,
    CommandRiskTier, EnvironmentTier, PathAccessVerdict, PolicyProfile,
};
use crate::core::traits::{
    ApprovalChannel, AuditSink, CoreError, CoreResult, CredentialProvider, PolicyProvider,
};
use crate::docker::{
    collect_docker_stats, detect_and_list_docker, inspect_container_safe, run_container_action,
    validate_container_ref, DockerContainerAction, DockerOverview, DockerRuntimeMode,
};
use crate::monitor::{collect_system_health, inspect_service_status, SystemHealthReport};
use crate::policy::command_guard::{
    classify_command, command_blocks_fast_auto_approve, extract_command_segments,
    extract_command_tokens, extract_strict_file_read_paths,
};
use crate::policy::{
    evaluate_path_access, evaluate_paths_batch, is_secret_denied, with_host_path_overrides,
};
use crate::security::{
    constant_time_eq, posix_shell_escape, sha256_hex, SecretRedactor,
};
use crate::snapshots::{compute_diff, DiffPreview, SnapshotStore};
use crate::ssh::client::{AuthMethod, SshError};
use crate::ssh::manager::{LiveSession, SessionManager, SessionSummary};
use crate::storage::{SavedHostProfile, WorkspaceStorage};

fn negotiate_mcp_protocol_version(params: &Value) -> &'static str {
    match params.get("protocolVersion").and_then(|v| v.as_str()) {
        Some("2024-11-05") => "2024-11-05",
        Some("2025-03-26") => "2025-03-26",
        Some("2025-06-18") => "2025-06-18",
        _ => "2025-03-26",
    }
}

/// Evaluates whether an AI mutating action (e.g., Docker start/stop/restart) is allowed under the
/// current profile and Break-Glass state. On `STRICT` (`require_break_glass_for_writes = true`),
/// an active Break-Glass window unlocks HITL-gated mutations even when base `allow_ai_writes` is false.
fn check_ai_mutation_allowed(
    profile: &PolicyProfile,
    bg_active: bool,
    action_label: &str,
) -> Result<(), String> {
    if !profile.mcp_visible || profile.environment == EnvironmentTier::Locked {
        return Err(format!(
            "Policy `{}` (HUMAN-ONLY) forbids all AI actions.",
            profile.id
        ));
    }
    if profile.require_break_glass_for_writes {
        if bg_active {
            return Ok(());
        }
        return Err(format!(
            "Server is in STRICT (Read-Only) mode. Ask the human operator to activate a Break-Glass window before {action_label}."
        ));
    }
    if !profile.allow_ai_writes {
        return Err(format!(
            "Policy `{}` forbids AI mutating actions.",
            profile.id
        ));
    }
    Ok(())
}

/// Real-time AI activity event emitted to the UI ("AI Activity Pulse").
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiActivityEvent {
    pub kind: String,
    pub session_id: String,
    pub target: String,
    pub detail: String,
    pub timestamp: String,
}

/// Event payload pushed to the React UI whenever HITL approval is required.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HitlPromptEvent {
    pub request: ApprovalRequest,
    pub diff: Option<DiffPreview>,
}

/// Safe metadata payload sent to the React UI when an MCP host connection needs human credentials or host-key verification.
/// Never carries passwords or passphrases.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpenConnectDialogEvent {
    pub alias: String,
    pub hostname: String,
    pub port: u16,
    pub user: String,
    pub auth_kind: String,
    pub key_path: Option<String>,
    pub proxy_jump: Option<String>,
    pub environment: EnvironmentTier,
    pub has_saved_secret: bool,
    pub extra_read_paths: Vec<String>,
    pub extra_write_paths: Vec<String>,
    pub failure_kind: String,
    pub notice: String,
}

/// Callback trait decoupling the MCP server from Tauri's `AppHandle` (makes MCP fully unit-testable!).
pub trait UiEventEmitter: Send + Sync {
    fn emit_ai_activity(&self, event: AiActivityEvent);
    fn emit_hitl_request(&self, prompt: HitlPromptEvent);
    fn emit_hitl_resolved(&self, request_id: Uuid, status: &str);
    fn emit_open_connect_dialog(&self, _event: OpenConnectDialogEvent) {}
    fn emit_session_opened(&self, _session: SessionSummary) {}
    fn clear_user_attention(&self) {}
}

pub struct NoopUiEmitter;
impl UiEventEmitter for NoopUiEmitter {
    fn emit_ai_activity(&self, _event: AiActivityEvent) {}
    fn emit_hitl_request(&self, _prompt: HitlPromptEvent) {}
    fn emit_hitl_resolved(&self, _request_id: Uuid, _status: &str) {}
}

const MAX_PENDING_HITL: usize = 10;

/// Desktop HITL implementation of [`ApprovalChannel`].
pub struct DesktopApprovalChannel {
    pending: Mutex<HashMap<Uuid, oneshot::Sender<ApprovalDecision>>>,
    rpc_map: Mutex<HashMap<String, Uuid>>,
    emitter: Arc<dyn UiEventEmitter>,
    timeout: Duration,
}

impl DesktopApprovalChannel {
    pub fn new(emitter: Arc<dyn UiEventEmitter>) -> Self {
        Self {
            pending: Mutex::new(HashMap::new()),
            rpc_map: Mutex::new(HashMap::new()),
            emitter,
            timeout: Duration::from_secs(300),
        }
    }

    pub async fn resolve(&self, request_id: Uuid, decision: ApprovalDecision) -> bool {
        self.rpc_map.lock().await.retain(|_, v| *v != request_id);
        let (tx_opt, is_empty) = {
            let mut pend = self.pending.lock().await;
            let removed = pend.remove(&request_id);
            (removed, pend.is_empty())
        };
        if is_empty {
            self.emitter.clear_user_attention();
        }
        if let Some(tx) = tx_opt {
            let _ = tx.send(decision);
            true
        } else {
            false
        }
    }
}

#[async_trait]
impl ApprovalChannel for DesktopApprovalChannel {
    async fn request_approval(&self, request: ApprovalRequest) -> CoreResult<ApprovalDecision> {
        let diff = match &request.payload {
            ApprovalPayload::FileWrite {
                original_content,
                proposed_content,
                ..
            } => Some(compute_diff(original_content, proposed_content)),
            ApprovalPayload::CommandExec { .. } => None,
        };

        let (tx, rx) = oneshot::channel();
        let req_id = request.id;
        let rpc_id_opt = request.rpc_request_id.clone();

        {
            let mut pend = self.pending.lock().await;
            if pend.len() >= MAX_PENDING_HITL {
                return Err(CoreError::ApprovalUnavailable(
                    "Too many pending HITL approval requests (max 10). Resolve existing prompts first."
                        .to_string(),
                ));
            }
            pend.insert(req_id, tx);
        }
        if let Some(rpc_id) = rpc_id_opt {
            self.rpc_map.lock().await.insert(rpc_id, req_id);
        }

        self.emitter.emit_hitl_request(HitlPromptEvent {
            request,
            diff,
        });

        match tokio::time::timeout(self.timeout, rx).await {
            Ok(Ok(decision)) => {
                self.rpc_map.lock().await.retain(|_, v| *v != req_id);
                Ok(decision)
            }
            Ok(Err(_)) => {
                self.rpc_map.lock().await.retain(|_, v| *v != req_id);
                Err(CoreError::ApprovalUnavailable(
                    "approval channel dropped".to_string(),
                ))
            }
            Err(_) => {
                let is_empty = {
                    let mut pend = self.pending.lock().await;
                    pend.remove(&req_id);
                    pend.is_empty()
                };
                self.rpc_map.lock().await.retain(|_, v| *v != req_id);
                self.emitter.emit_hitl_resolved(req_id, "timed_out");
                if is_empty {
                    self.emitter.clear_user_attention();
                }
                Ok(ApprovalDecision::TimedOut)
            }
        }
    }

    async fn cancel_by_rpc_id(&self, rpc_id: &str) -> bool {
        let req_id = self.rpc_map.lock().await.remove(rpc_id);
        if let Some(id) = req_id {
            let (tx_opt, is_empty) = {
                let mut pend = self.pending.lock().await;
                let removed = pend.remove(&id);
                (removed, pend.is_empty())
            };
            if is_empty {
                self.emitter.clear_user_attention();
            }
            if let Some(tx) = tx_opt {
                let _ = tx.send(ApprovalDecision::Rejected {
                    reason: "Cancelled by MCP client".to_string(),
                });
                self.emitter.emit_hitl_resolved(id, "cancelled");
                return true;
            }
        }
        false
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpServerInfo {
    pub url: String,
    pub port: u16,
    pub token: String,
    pub running: bool,
    pub proxy_binary_path: String,
    pub proxy_exists: bool,
}

fn clean_path_string(p: &std::path::Path) -> String {
    let raw = p.to_string_lossy().into_owned();
    raw.strip_prefix(r"\\?\").unwrap_or(&raw).to_string()
}

pub fn resolve_proxy_binary_path() -> (String, bool) {
    let bin_name = if cfg!(windows) {
        "wizssh-mcp-proxy.exe"
    } else {
        "wizssh-mcp-proxy"
    };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let mut candidates = vec![dir.join(bin_name)];
            if let Some(parent) = dir.parent() {
                candidates.push(parent.join(bin_name));
                candidates.push(parent.join("release").join(bin_name));
                candidates.push(parent.join("debug").join(bin_name));
            }
            for cand in &candidates {
                if cand.is_file() {
                    return (clean_path_string(cand), true);
                }
            }
            return (clean_path_string(&candidates[0]), false);
        }
    }
    (bin_name.to_string(), false)
}

pub struct McpContext {
    pub sessions: Arc<SessionManager>,
    pub policies: Arc<dyn PolicyProvider>,
    pub audit: Arc<dyn AuditSink>,
    pub snapshots: Arc<SnapshotStore>,
    pub storage: Arc<WorkspaceStorage>,
    pub credentials: Arc<dyn CredentialProvider>,
    pub approval: Arc<dyn ApprovalChannel>,
    pub redactor: Arc<SecretRedactor>,
    pub emitter: Arc<dyn UiEventEmitter>,
    pub token: Arc<RwLock<String>>,
}

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

fn rpc_ok(id: Value, result: Value) -> Response {
    Json(json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    }))
    .into_response()
}

fn rpc_err(id: Value, code: i32, message: impl Into<String>) -> Response {
    Json(json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into(),
        }
    }))
    .into_response()
}

fn tool_text(text: impl Into<String>, is_error: bool) -> Value {
    json!({
        "content": [{ "type": "text", "text": text.into() }],
        "isError": is_error,
    })
}

fn is_exact_loopback_host_port(host_header: &str) -> bool {
    let trimmed = host_header.trim();
    if let Some(rest) = trimmed.strip_prefix("[::1]") {
        return rest.is_empty()
            || (rest.starts_with(':')
                && rest.len() > 1
                && rest[1..].chars().all(|c| c.is_ascii_digit()));
    }
    let (host, port_opt) = match trimmed.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (trimmed, None),
    };
    if host != "127.0.0.1" && host != "localhost" {
        return false;
    }
    port_opt.is_none_or(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()))
}

fn is_valid_local_origin(origin: &str) -> bool {
    let trimmed = origin.trim();
    if trimmed == "tauri://localhost" || trimmed == "https://tauri.localhost" {
        return true;
    }
    if let Some(rest) = trimmed.strip_prefix("http://") {
        let authority = rest.split('/').next().unwrap_or("");
        return is_exact_loopback_host_port(authority);
    }
    false
}

/// Validates Host and Origin headers to mitigate DNS rebinding attacks against 127.0.0.1.
fn is_valid_local_headers(headers: &HeaderMap) -> bool {
    let Some(host) = headers
        .get(axum::http::header::HOST)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    if !is_exact_loopback_host_port(host) {
        return false;
    }

    if let Some(origin_val) = headers.get(axum::http::header::ORIGIN) {
        let Ok(origin) = origin_val.to_str() else {
            return false;
        };
        if !is_valid_local_origin(origin) {
            return false;
        }
    }
    true
}

/// Starts the local MCP HTTP server bound exclusively to `127.0.0.1` with Bearer auth.
pub async fn start_mcp_server(
    ctx: Arc<McpContext>,
    preferred_port: u16,
) -> Result<McpServerInfo, String> {
    let app = Router::new()
        .route("/health", get(handle_health))
        .route("/mcp", post(handle_mcp_rpc))
        .with_state(ctx.clone());

    let listener = match tokio::net::TcpListener::bind(SocketAddr::from((
        [127, 0, 0, 1],
        preferred_port,
    )))
    .await
    {
        Ok(l) => l,
        Err(_) => tokio::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .map_err(|e| format!("failed to bind local MCP server: {e}"))?,
    };

    let addr = listener
        .local_addr()
        .map_err(|e| format!("failed to read bound MCP address: {e}"))?;

    tokio::spawn(async move {
        if let Err(e) = axum::serve(listener, app).await {
            tracing::error!("local MCP server stopped: {e}");
        }
    });

    let current_token = ctx.token.read().await.clone();
    let (proxy_binary_path, proxy_exists) = resolve_proxy_binary_path();

    Ok(McpServerInfo {
        url: format!("http://127.0.0.1:{}/mcp", addr.port()),
        port: addr.port(),
        token: current_token,
        running: true,
        proxy_binary_path,
        proxy_exists,
    })
}

async fn handle_health(headers: HeaderMap) -> Result<Json<Value>, StatusCode> {
    if !is_valid_local_headers(&headers) {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(Json(json!({ "status": "ok", "service": "wizssh-mcp" })))
}

async fn handle_mcp_rpc(
    State(ctx): State<Arc<McpContext>>,
    headers: HeaderMap,
    Json(req): Json<JsonRpcRequest>,
) -> Result<Response, StatusCode> {
    if !is_valid_local_headers(&headers) {
        return Err(StatusCode::FORBIDDEN);
    }

    // Constant-time local Bearer token check
    let current_token = ctx.token.read().await.clone();
    let expected = format!("Bearer {current_token}");
    let auth_ok = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| constant_time_eq(v.as_bytes(), expected.as_bytes()));

    if !auth_ok {
        return Err(StatusCode::UNAUTHORIZED);
    }

    // Per JSON-RPC 2.0 & MCP spec, notifications (no `id`) MUST NOT return a JSON-RPC body.
    if req.id.is_none() || req.method.starts_with("notifications/") {
        if req.method == "notifications/cancelled" {
            if let Some(rid) = req.params.get("requestId") {
                let rid_key = match rid {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                ctx.approval.cancel_by_rpc_id(&rid_key).await;
            }
        }
        return Ok(StatusCode::ACCEPTED.into_response());
    }

    let id = req.id.clone().unwrap_or(Value::Null);
    let rpc_id_str = match &id {
        Value::String(s) => Some(s.clone()),
        Value::Null => None,
        other => Some(other.to_string()),
    };

    let resp = match req.method.as_str() {
        "initialize" => {
            let negotiated = negotiate_mcp_protocol_version(&req.params);
            rpc_ok(
                id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "resources": { "subscribe": false, "listChanged": false },
                        "tools": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": "wizssh-mcp",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            )
        }
        "ping" => rpc_ok(id, json!({})),
        "resources/list" => rpc_ok(id, handle_resources_list(&ctx).await),
        "resources/read" => match handle_resources_read(&ctx, &req.params).await {
            Ok(v) => rpc_ok(id, v),
            Err(msg) => rpc_err(id, -32602, msg),
        },
        "tools/list" => rpc_ok(id, handle_tools_list()),
        "tools/call" => {
            let result = handle_tools_call(&ctx, &req.params, rpc_id_str).await;
            rpc_ok(id, result)
        }
        other => rpc_err(id, -32601, format!("Method not found: {other}")),
    };

    Ok(resp)
}

async fn handle_resources_list(ctx: &McpContext) -> Value {
    let mut resources = vec![
        json!({
            "uri": "wizssh://sessions",
            "name": "Active SSH Sessions",
            "description": "Open SSH sessions visible to MCP with environment tier and capabilities",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "wizssh://active-context",
            "name": "Active Visual Context",
            "description": "Currently focused SSH session, directory (cwd), and selected file",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "wizssh://pinned-context",
            "name": "Pinned AI Context Files",
            "description": "Files explicitly pinned by the human operator for AI inspection (redacted)",
            "mimeType": "application/json"
        }),
        json!({
            "uri": "wizssh://audit-log",
            "name": "Recent Audit Log",
            "description": "Last 50 audited human and AI actions (secret-redacted)",
            "mimeType": "application/json"
        }),
    ];

    for sess in ctx.sessions.list_summaries().await {
        if sess.environment != EnvironmentTier::Locked {
            resources.push(json!({
                "uri": format!("wizssh://policy/{}", sess.session_id),
                "name": format!("Policy for {}", sess.host_alias),
                "description": "Effective read/write/deny path scopes and Break-Glass status",
                "mimeType": "application/json"
            }));
        }
    }

    json!({ "resources": resources })
}

async fn handle_resources_read(ctx: &McpContext, params: &Value) -> Result<Value, String> {
    let uri = params
        .get("uri")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "missing `uri` parameter".to_string())?;

    let payload = match uri {
        "wizssh://sessions" => {
            let visible: Vec<_> = ctx
                .sessions
                .list_summaries()
                .await
                .into_iter()
                .filter(|s| s.environment != EnvironmentTier::Locked)
                .map(|s| {
                    json!({
                        "session_id": s.session_id,
                        "host_alias": s.host_alias,
                        "environment": s.environment,
                        "policy_id": s.policy_id,
                        "sftp_only": s.sftp_only,
                        "disconnected": s.disconnected,
                        "cwd": s.cwd,
                        "break_glass_remaining_secs": s.break_glass_remaining_secs,
                        "auto_approve_active": s.auto_approve_active,
                        "auto_approve_scope": s.auto_approve_scope,
                        "auto_approve_remaining_secs": s.auto_approve_remaining_secs,
                    })
                })
                .collect();
            json!(visible)
        }
        "wizssh://active-context" => {
            if let Some(sess) = ctx.sessions.active_session().await {
                let s = sess.summary().await;
                if s.environment == EnvironmentTier::Locked {
                    json!({ "active": false, "reason": "active session is LOCKED (human-only)" })
                } else {
                    let health_summary = sess
                        .cached_health
                        .read()
                        .await
                        .as_ref()
                        .map(compact_health_summary);
                    let docker_summary = sess
                        .cached_docker
                        .read()
                        .await
                        .as_ref()
                        .map(compact_docker_summary);
                    json!({
                        "active": true,
                        "session_id": s.session_id,
                        "host_alias": s.host_alias,
                        "environment": s.environment,
                        "disconnected": s.disconnected,
                        "cwd": s.cwd,
                        "selected_path": s.selected_path,
                        "pinned_paths": s.pinned_paths,
                        "health_summary": health_summary,
                        "docker_summary": docker_summary,
                    })
                }
            } else {
                json!({ "active": false })
            }
        }
        "wizssh://pinned-context" => {
            let mut pinned_files = Vec::new();
            if let Some(sess) = ctx.sessions.active_session().await {
                let s = sess.summary().await;
                if s.environment != EnvironmentTier::Locked {
                    if let Ok(base_profile) = ctx.policies.get_profile(&s.policy_id).await {
                        if base_profile.mcp_visible {
                            let profile = with_host_path_overrides(
                                base_profile,
                                &s.extra_read_paths,
                                &s.extra_write_paths,
                            );
                            let bg = s.break_glass_remaining_secs.is_some();
                            for path in s.pinned_paths {
                                let real_path = sess.client.canonicalize_path(&path).await;
                                match evaluate_path_access(&profile, &real_path, bg) {
                                    Ok(PathAccessVerdict::ReadOnly | PathAccessVerdict::ReadWrite) => {
                                        if let Ok(raw) =
                                            sess.client.read_file_text(&real_path, 65_536).await
                                        {
                                            let (redacted, count) = ctx.redactor.redact(&raw);
                                            pinned_files.push(json!({
                                                "session_id": s.session_id,
                                                "path": path,
                                                "redactions": count,
                                                "content": redacted,
                                            }));
                                        }
                                    }
                                    _ => {
                                        pinned_files.push(json!({
                                            "session_id": s.session_id,
                                            "path": path,
                                            "blocked": true,
                                            "reason": "Blocked by policy / Secret Shield"
                                        }));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            json!({ "pinned": pinned_files })
        }
        "wizssh://audit-log" => {
            let events = ctx.audit.recent(50).await.unwrap_or_default();
            let redacted_events: Vec<AuditEvent> = events
                .into_iter()
                // Never leak human-only LOCKED session activity into MCP audit context
                .filter(|ev| ev.environment != EnvironmentTier::Locked)
                .map(|mut ev| {
                    if let Some(t) = ev.target {
                        ev.target = Some(ctx.redactor.redact(&t).0);
                    }
                    if let Some(s) = ev.summary {
                        ev.summary = Some(ctx.redactor.redact(&s).0);
                    }
                    ev
                })
                .collect();
            json!(redacted_events)
        }
        other if other.starts_with("wizssh://policy/") => {
            let sid = other.trim_start_matches("wizssh://policy/");
            let sess = ctx
                .sessions
                .get(sid)
                .await
                .map_err(|e| e.to_string())?;
            let s = sess.summary().await;
            let base_profile = ctx
                .policies
                .get_profile(&s.policy_id)
                .await
                .map_err(|e| e.to_string())?;
            if s.environment == EnvironmentTier::Locked || !base_profile.mcp_visible {
                return Err("Session is LOCKED (human-only) and hidden from MCP.".to_string());
            }
            let profile = with_host_path_overrides(
                base_profile,
                &s.extra_read_paths,
                &s.extra_write_paths,
            );
            json!({
                "session_id": sid,
                "environment": s.environment,
                "break_glass_active": s.break_glass_remaining_secs.is_some(),
                "policy": profile,
            })
        }
        _ => return Err(format!("Unknown resource URI: {uri}")),
    };

    Ok(json!({
        "contents": [{
            "uri": uri,
            "mimeType": "application/json",
            "text": serde_json::to_string_pretty(&payload).unwrap_or_default()
        }]
    }))
}

fn handle_tools_list() -> Value {
    let ro_annotations = json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    });
    json!({
        "tools": [
            {
                "name": "get_workspace_context",
                "description": "Discover open SSH sessions visible to MCP, active session_id, current folder (cwd), selected/pinned files (with redacted contents), and active policy. Call this first when you do not yet know `session_id`.",
                "annotations": ro_annotations,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "include_pinned_contents": {
                            "type": "boolean",
                            "default": false,
                            "description": "Include secret-redacted contents of files pinned by the human operator (default false to save tokens)."
                        }
                    },
                    "required": []
                }
            },
            {
                "name": "list_available_hosts",
                "description": "List human-registered SSH host profiles visible to MCP (excludes LOCKED hosts and secrets), showing whether each host is already connected and whether headless auth (SSH Agent / OS Keychain) is available.",
                "annotations": ro_annotations,
                "inputSchema": {
                    "type": "object",
                    "properties": {}
                }
            },
            {
                "name": "connect_saved_host",
                "description": "Connect on-demand to a pre-registered saved host profile by alias (never LOCKED). Uses OS SSH Agent or OS Keychain silently, asks HITL on PROD, never bypasses known_hosts, and falls back to opening the Connect dialog to the human if credentials or host-key trust are needed.",
                "annotations": {
                    "readOnlyHint": false,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": true
                },
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "alias": { "type": "string", "description": "Alias of a saved host from `list_available_hosts`" },
                        "reason": { "type": "string", "description": "Short reason for opening this connection" }
                    },
                    "required": ["alias", "reason"]
                }
            },
            {
                "name": "reconnect_session",
                "description": "Reconnect an open non-LOCKED SSH session whose underlying transport disconnected (preserves policy, cwd, Break-Glass state, and strict known_hosts verification).",
                "annotations": {
                    "readOnlyHint": false,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": true
                },
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session_id": { "type": "string", "description": "Session ID from `get_workspace_context`" },
                        "reason": { "type": "string", "description": "Optional reason for reconnecting" }
                    },
                    "required": ["session_id"]
                }
            },
            {
                "name": "list_directory",
                "description": "List files and permissions in a remote directory (respecting Policy read_paths, remote symlinks, and Secret Shield).",
                "annotations": ro_annotations,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session_id": { "type": "string" },
                        "path": { "type": "string" },
                        "limit": { "type": "integer", "default": 200, "description": "Maximum entries to return (1..1000)." },
                        "offset": { "type": "integer", "default": 0, "description": "Pagination offset." },
                        "pattern": { "type": "string", "description": "Optional case-insensitive filename substring filter." }
                    },
                    "required": ["session_id", "path"]
                }
            },
            {
                "name": "read_file",
                "description": "Read a remote text file (resolves remote symlinks, enforces read_paths + Secret Shield, streams safely, and redacts secrets).",
                "annotations": ro_annotations,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session_id": { "type": "string" },
                        "path": { "type": "string" },
                        "start_line": { "type": "integer" },
                        "end_line": { "type": "integer" }
                    },
                    "required": ["session_id", "path"]
                }
            },
            {
                "name": "search_files",
                "description": "Search filenames or text inside an allowed remote directory (every match is policy-verified and secret-redacted).",
                "annotations": ro_annotations,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session_id": { "type": "string" },
                        "path": { "type": "string" },
                        "query": { "type": "string" },
                        "mode": { "type": "string", "enum": ["name", "content"] }
                    },
                    "required": ["session_id", "path", "query"]
                }
            },
            {
                "name": "get_logs",
                "description": "Tail recent lines from a log file, systemd unit (journalctl), or Docker container (policy-gated and secret-redacted).",
                "annotations": ro_annotations,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session_id": { "type": "string" },
                        "source": { "type": "string", "enum": ["file", "systemd", "docker"] },
                        "target": { "type": "string" },
                        "lines": { "type": "integer", "default": 100 }
                    },
                    "required": ["session_id", "source", "target"]
                }
            },
            {
                "name": "propose_file_edit",
                "description": "Propose a modification to a remote file. Provide either surgical `edits` ([{old_text, new_text}]) for existing files or full `new_content`. Shows a visual Diff to the human operator for HITL approval and creates an automatic rollback snapshot.",
                "annotations": {
                    "readOnlyHint": false,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                },
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session_id": { "type": "string" },
                        "path": { "type": "string" },
                        "new_content": {
                            "type": "string",
                            "description": "Full replacement file content (use for new or small files)."
                        },
                        "edits": {
                            "type": "array",
                            "description": "Surgical search-and-replace edits applied sequentially to the existing file (preferred for larger configs).",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "old_text": { "type": "string" },
                                    "new_text": { "type": "string" },
                                    "replace_all": { "type": "boolean", "default": false }
                                },
                                "required": ["old_text", "new_text"]
                            }
                        },
                        "reason": { "type": "string" },
                        "use_sudo": { "type": "boolean", "default": false }
                    },
                    "required": ["session_id", "path", "reason"]
                }
            },
            {
                "name": "execute_command",
                "description": "Execute a shell command on a remote session, filtered through the Command Classifier, Secret Shield path checks, and HITL firewall. Prefer `get_system_health` and `get_docker_overview` for structured triage (both run read-only on STRICT/PROD without HITL). Pure read-only diagnostic chains/pipes of `auto_allow` commands + stdin-only filters (`grep`, `head`, `tail`, `wc`, `sort`, `uniq`, `cut`, `tr`, safe `awk`) auto-allow; read-only HITL commands (e.g. `journalctl`, `docker logs`) ask HITL without requiring Break-Glass; mutating commands require Break-Glass on STRICT/PROD. Response includes `policy_decision` (auto_allowed / approved / approved_with_edits / auto_approved_window / auto_approved_policy). Parallel calls on the same or different sessions are supported (each runs on its own SSH channel). On timeout, partial stdout/stderr are returned with `timed_out: true`.",
                "annotations": {
                    "readOnlyHint": false,
                    "destructiveHint": true,
                    "idempotentHint": false,
                    "openWorldHint": true
                },
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session_id": { "type": "string" },
                        "command": { "type": "string" },
                        "cwd": { "type": "string" },
                        "reason": { "type": "string" },
                        "use_sudo": { "type": "boolean", "default": false },
                        "timeout_secs": { "type": "integer", "default": 60, "minimum": 5, "maximum": 240, "description": "Max seconds to wait for the command (default 60, max 240)." },
                        "env": { "type": "object", "additionalProperties": { "type": "string" }, "description": "Per-call environment variables exported before the command (e.g. {\"KB_TAG\": \"master.c963318d\"}). Names must match [A-Za-z_][A-Za-z0-9_]*; loader/shell-hijack vars (LD_*, BASH_ENV, PATH, IFS...) are rejected." },
                        "max_output_chars": { "type": "integer", "minimum": 500, "maximum": 200000, "description": "Optional per-stream cap; long output is cut to head + tail with an omitted-bytes marker." }
                    },
                    "required": ["session_id", "command", "reason"]
                }
            },
            {
                "name": "list_snapshots",
                "description": "List pre-write rollback snapshots stored for a remote file.",
                "annotations": ro_annotations,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session_id": { "type": "string" },
                        "path": { "type": "string" }
                    },
                    "required": ["session_id", "path"]
                }
            },
            {
                "name": "rollback_file",
                "description": "Propose restoring a remote file from a stored snapshot (requires policy write scope, Break-Glass on PROD, and HITL Diff approval).",
                "annotations": {
                    "readOnlyHint": false,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                },
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session_id": { "type": "string" },
                        "snapshot_id": { "type": "string" },
                        "reason": { "type": "string" },
                        "use_sudo": { "type": "boolean", "default": false }
                    },
                    "required": ["session_id", "snapshot_id"]
                }
            },
            {
                "name": "get_system_health",
                "description": "Collect a read-only system health, VM identity, and anomaly triage report (alerts, CPU/iowait, RAM, disks, top processes, failed systemd services, listening ports). Works read-only on STRICT (PROD) profiles without HITL or Break-Glass.",
                "annotations": ro_annotations,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session_id": { "type": "string" },
                        "refresh": { "type": "boolean", "default": true }
                    },
                    "required": ["session_id"]
                }
            },
            {
                "name": "get_docker_overview",
                "description": "Inspect standalone Docker containers, runtime mode (Standalone/Swarm/K8s), compose stacks, networks, and mounts cleanly filtered without exposing container env vars. Works read-only on STRICT (PROD) profiles without HITL or Break-Glass.",
                "annotations": ro_annotations,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session_id": { "type": "string" },
                        "compose_project": { "type": "string" },
                        "only_issues": { "type": "boolean", "default": false },
                        "use_sudo": { "type": "boolean", "default": false },
                        "refresh": { "type": "boolean", "default": true }
                    },
                    "required": ["session_id"]
                }
            },
            {
                "name": "docker_inspect_safe",
                "description": "Inspect diagnostic container metadata (RestartCount, ExitCode, OOMKilled, Healthcheck log, resource limits, compose files, networks, mounts) with .Config.Env excluded and secrets redacted.",
                "annotations": ro_annotations,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session_id": { "type": "string" },
                        "container": { "type": "string" },
                        "use_sudo": { "type": "boolean", "default": false }
                    },
                    "required": ["session_id", "container"]
                }
            },
            {
                "name": "get_docker_stats",
                "description": "Capture live Docker container CPU, memory, network I/O, block I/O, and PID usage sorted by memory percentage.",
                "annotations": ro_annotations,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session_id": { "type": "string" },
                        "container": { "type": "string" },
                        "use_sudo": { "type": "boolean", "default": false }
                    },
                    "required": ["session_id"]
                }
            },
            {
                "name": "get_service_status",
                "description": "Inspect live systemd service unit properties and status excerpt, plus failed units and active systemd timers (secret-redacted).",
                "annotations": ro_annotations,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session_id": { "type": "string" },
                        "unit": { "type": "string" },
                        "include_timers": { "type": "boolean", "default": true }
                    },
                    "required": ["session_id"]
                }
            },
            {
                "name": "docker_container_action",
                "description": "Propose starting, stopping, or restarting a container on a standalone Docker host. Blocked on Kubernetes/Swarm, requires Break-Glass on PROD, and always asks HITL approval.",
                "annotations": {
                    "readOnlyHint": false,
                    "destructiveHint": false,
                    "idempotentHint": false,
                    "openWorldHint": true
                },
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session_id": { "type": "string" },
                        "container": { "type": "string" },
                        "action": { "type": "string", "enum": ["start", "stop", "restart"] },
                        "reason": { "type": "string" },
                        "use_sudo": { "type": "boolean", "default": false }
                    },
                    "required": ["session_id", "container", "action", "reason"]
                }
            }
        ]
    })
}

fn compact_health_summary(report: &SystemHealthReport) -> Value {
    json!({
        "collected_at_epoch_ms": report.collected_at_epoch_ms,
        "virtualization": report.virtualization,
        "cpu_usage_pct": report.cpu_usage_pct,
        "iowait_pct": report.iowait_pct,
        "load_1m": report.load_1m,
        "mem_used_mb": report.mem_used_mb,
        "mem_total_mb": report.mem_total_mb,
        "reboot_required": report.reboot_required,
        "failed_services_count": report.failed_services.len(),
        "zombie_count": report.zombie_count,
        "oom_events_recent": report.oom_events_recent,
        "alerts": report.alerts,
    })
}

fn compact_docker_summary(overview: &DockerOverview) -> Value {
    let issue_containers: Vec<Value> = overview
        .containers
        .iter()
        .filter(|c| !c.state.eq_ignore_ascii_case("running") || c.is_unhealthy)
        .map(|c| {
            json!({
                "name": c.name,
                "state": c.state,
                "status": c.status,
                "is_unhealthy": c.is_unhealthy,
                "compose_project": c.compose_project,
                "compose_dir": c.compose_dir,
            })
        })
        .collect();
    json!({
        "mode": overview.mode,
        "docker_version": overview.docker_version,
        "total_containers": overview.containers.len(),
        "running_count": overview.running_count,
        "stopped_count": overview.stopped_count,
        "issue_count": overview.issue_count,
        "issue_containers": issue_containers,
    })
}

fn is_safe_unit_or_container_name(name: &str) -> bool {
    let re = Regex::new(r"^[a-zA-Z0-9][a-zA-Z0-9._:@-]{0,127}$").unwrap();
    re.is_match(name)
}

async fn handle_get_workspace_context(ctx: &McpContext, args: &Value) -> Value {
    let include_pinned = args
        .get("include_pinned_contents")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let all_summaries = ctx.sessions.list_summaries().await;
    let visible_sessions: Vec<Value> = all_summaries
        .into_iter()
        .filter(|s| s.environment != EnvironmentTier::Locked)
        .map(|s| {
            json!({
                "session_id": s.session_id,
                "host_alias": s.host_alias,
                "environment": s.environment,
                "policy_id": s.policy_id,
                "sftp_only": s.sftp_only,
                "disconnected": s.disconnected,
                "cwd": s.cwd,
                "selected_path": s.selected_path,
                "pinned_paths": s.pinned_paths,
                "break_glass_active": s.break_glass_remaining_secs.is_some(),
                "break_glass_remaining_secs": s.break_glass_remaining_secs,
                "auto_approve_active": s.auto_approve_active,
                "auto_approve_scope": s.auto_approve_scope,
                "auto_approve_remaining_secs": s.auto_approve_remaining_secs,
            })
        })
        .collect();

    let mut active_session_id: Option<String> = None;
    let mut active_session_disconnected: Option<bool> = None;
    let mut active_policy: Option<Value> = None;
    let mut pinned_files: Vec<Value> = Vec::new();
    let mut health_summary: Option<Value> = None;
    let mut docker_summary: Option<Value> = None;

    if let Some(sess) = ctx.sessions.active_session().await {
        let s = sess.summary().await;
        if s.environment != EnvironmentTier::Locked {
            active_session_id = Some(s.session_id.clone());
            active_session_disconnected = Some(s.disconnected);
            health_summary = sess
                .cached_health
                .read()
                .await
                .as_ref()
                .map(compact_health_summary);
            docker_summary = sess
                .cached_docker
                .read()
                .await
                .as_ref()
                .map(compact_docker_summary);
            if let Ok(base_profile) = ctx.policies.get_profile(&s.policy_id).await {
                let profile = with_host_path_overrides(
                    base_profile,
                    &s.extra_read_paths,
                    &s.extra_write_paths,
                );
                let bg = s.break_glass_remaining_secs.is_some();
                active_policy = Some(json!({
                    "id": profile.id,
                    "environment": profile.environment,
                    "allow_ai_writes": profile.allow_ai_writes,
                    "require_break_glass_for_writes": profile.require_break_glass_for_writes,
                    "require_diff_on_write": profile.require_diff_on_write,
                    "auto_approve_commands": profile.auto_approve_commands,
                    "break_glass_active": bg,
                    "read_paths": profile.paths.read_paths,
                    "write_paths": profile.paths.write_paths,
                    "commands": profile.commands,
                }));

                if include_pinned {
                    for path in s.pinned_paths {
                        let real_path = sess.client.canonicalize_path(&path).await;
                        match evaluate_path_access(&profile, &real_path, bg) {
                            Ok(PathAccessVerdict::ReadOnly | PathAccessVerdict::ReadWrite) => {
                                if let Ok(raw) = sess.client.read_file_text(&real_path, 65_536).await {
                                    let (redacted, count) = ctx.redactor.redact(&raw);
                                    pinned_files.push(json!({
                                        "path": path,
                                        "redactions": count,
                                        "content": redacted,
                                    }));
                                }
                            }
                            _ => {
                                pinned_files.push(json!({
                                    "path": path,
                                    "blocked": true,
                                    "reason": "Blocked by policy / Secret Shield",
                                }));
                            }
                        }
                    }
                }
            }
        }
    }

    let payload = json!({
        "active_session_id": active_session_id,
        "active_session_disconnected": active_session_disconnected,
        "sessions": visible_sessions,
        "active_policy": active_policy,
        "pinned_files": pinned_files,
        "health_summary": health_summary,
        "docker_summary": docker_summary,
    });
    tool_text(
        serde_json::to_string_pretty(&payload).unwrap_or_default(),
        false,
    )
}

const EXEC_DEFAULT_TIMEOUT_SECS: u64 = 60;
const EXEC_MAX_TIMEOUT_SECS: u64 = 240;

const BLOCKED_ENV_NAMES: &[&str] = &[
    "PATH",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "BASH_ENV",
    "ENV",
    "IFS",
    "PROMPT_COMMAND",
    "SHELLOPTS",
    "BASHOPTS",
    "CDPATH",
    "ZDOTDIR",
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "DOCKER_CONFIG",
    "GIT_SSH_COMMAND",
    "GIT_SSH",
    "GIT_EXTERNAL_DIFF",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_PAGER",
    "NODE_OPTIONS",
    "NODE_PATH",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONUSERBASE",
    "PERL5OPT",
    "PERL5LIB",
    "RUBYOPT",
    "RUBYLIB",
    "OPENSSL_CONF",
    "SSLKEYLOGFILE",
    "PAGER",
    "SYSTEMD_PAGER",
    "LESSOPEN",
    "LESSCLOSE",
    "EDITOR",
    "VISUAL",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
];

fn build_env_prefix(env_val: Option<&Value>) -> Result<(String, Vec<(String, String)>), String> {
    let Some(val) = env_val else {
        return Ok((String::new(), Vec::new()));
    };
    let Some(map) = val.as_object() else {
        return Err("`env` must be a JSON object of string key-value pairs.".to_string());
    };
    if map.len() > 32 {
        return Err("Too many `env` variables (max 32 per call).".to_string());
    }
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();
    let mut parts = Vec::with_capacity(map.len());
    let mut pairs = Vec::with_capacity(map.len());
    for k in keys {
        let v = &map[k];
        let valid_name = !k.is_empty()
            && k.len() <= 128
            && k.bytes().enumerate().all(|(i, b)| {
                if i == 0 {
                    b.is_ascii_alphabetic() || b == b'_'
                } else {
                    b.is_ascii_alphanumeric() || b == b'_'
                }
            });
        if !valid_name {
            return Err(format!("Invalid env variable name `{k}`."));
        }
        let upper = k.to_ascii_uppercase();
        if BLOCKED_ENV_NAMES.contains(&upper.as_str())
            || upper.starts_with("LD_")
            || upper.starts_with("DYLD_")
            || upper.starts_with("BASH_FUNC_")
            || upper.starts_with("GIT_CONFIG_")
        {
            return Err(format!(
                "Blocked env variable `{k}`: loader/shell/runtime control variables cannot be overridden via MCP."
            ));
        }
        let Some(s) = v.as_str() else {
            return Err(format!("Env variable `{k}` must have a string value."));
        };
        if s.len() > 8192 {
            return Err(format!("Env variable `{k}` exceeds 8 KB limit."));
        }
        parts.push(format!("export {k}={}; ", posix_shell_escape(s)));
        pairs.push((k.clone(), s.to_string()));
    }
    Ok((parts.concat(), pairs))
}

/// Parses a `grep -rn -F -H` output line (`path:line:content`) using a non-greedy path capture
/// so colons inside matched content (e.g. `http://u:p@host:5432:99:x`) never distort the filename.
fn parse_grep_line_path(line: &str) -> Option<&str> {
    let bytes = line.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b':' {
            let after = &line[idx + 1..];
            if let Some(next_colon) = after.find(':') {
                let digits = &after[..next_colon];
                if !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()) {
                    let path = &line[..idx];
                    if !path.is_empty() {
                        return Some(path);
                    }
                }
            }
        }
        idx += 1;
    }
    None
}

fn head_tail_truncate(text: &str, max_chars: Option<usize>) -> (String, bool) {
    let Some(limit) = max_chars else {
        return (text.to_string(), false);
    };
    let total_chars = text.chars().count();
    if total_chars <= limit {
        return (text.to_string(), false);
    }
    let head_len = (limit * 2) / 5;
    let tail_len = limit.saturating_sub(head_len);
    let head: String = text.chars().take(head_len).collect();
    let tail: String = text
        .chars()
        .skip(total_chars.saturating_sub(tail_len))
        .collect();
    let omitted = total_chars.saturating_sub(head_len + tail_len);
    (
        format!("{head}\n... [WizSSH truncated {omitted} chars — showing head + tail] ...\n{tail}"),
        true,
    )
}

const SENSITIVE_LIKE_EXTENSIONS: &[&str] = &[
    "env", "pem", "key", "p12", "pfx", "crt", "cer", "jks", "keystore", "kdbx", "yml", "yaml",
    "json", "toml", "ini", "conf", "cfg", "properties", "txt", "sh", "py", "htpasswd", "pgpass",
    "netrc", "gpg", "asc", "ovpn", "kubeconfig",
];

/// Returns `true` for sub-tokens of an inline script that genuinely look like a file path
/// (absolute/relative/home paths, dotfiles, or `name.ext` with a file-like extension),
/// while ignoring identifiers like `aws_secret_access_key` or `os.environ['S3_SECRET_KEY']`.
fn looks_like_file_path(sub: &str) -> bool {
    if sub.is_empty() || sub.len() > 1024 {
        return false;
    }
    if sub.contains("://") {
        return false;
    }
    if sub.starts_with('/') || sub.starts_with("~/") || sub.starts_with("./") || sub.starts_with("../")
    {
        return true;
    }
    if sub.contains('/') {
        return true;
    }
    if sub.starts_with('.') && sub.len() > 1 {
        return true;
    }
    if let Some((stem, ext)) = sub.rsplit_once('.') {
        if !stem.is_empty()
            && SENSITIVE_LIKE_EXTENSIONS
                .iter()
                .any(|e| ext.eq_ignore_ascii_case(e))
        {
            return true;
        }
    }
    false
}

fn extract_command_path_candidates(tok: &str, real_cwd: &str) -> Vec<String> {
    // Inline scripts (`python3 -c "..."`, `sh -c '...'`, heredoc bodies) arrive as one big token:
    // never treat the whole script as a single path. Instead extract real path-like sub-tokens so
    // `open('/app/.env')` stays blocked, but `aws_secret_access_key=...` does not false-positive.
    if tok.chars().any(|c| c.is_whitespace()) {
        let mut out = Vec::new();
        for sub in tok.split(|c: char| {
            c.is_whitespace()
                || matches!(
                    c,
                    '\'' | '"' | '`' | '(' | ')' | '[' | ']' | '{' | '}' | ',' | ';' | '+' | '='
                        | '<' | '>' | '|' | '&' | '$' | '%' | ':'
                )
        }) {
            let clean = sub.trim_end_matches('\\');
            if !looks_like_file_path(clean) {
                continue;
            }
            // `~/x` -> `/x`: deny globs are `**/`-anchored, so `~/.ssh/id_rsa` still matches `**/.ssh/**`
            let expanded = clean.strip_prefix("~/").map(|rest| format!("/{rest}"));
            let path = expanded.unwrap_or_else(|| clean.to_string());
            out.push(if path.starts_with('/') {
                path
            } else if real_cwd == "/" {
                format!("/{path}")
            } else {
                format!("{real_cwd}/{path}")
            });
        }
        return out;
    }

    let mut raw_paths = Vec::new();
    if let Some((_, val)) = tok.split_once('=') {
        if !val.is_empty() && (val.starts_with('/') || val.starts_with('.') || val.contains('/')) {
            raw_paths.push(val.to_string());
        }
    } else if tok.starts_with('-') && tok.len() > 2 && !tok.starts_with("--") {
        let rest = &tok[2..];
        if rest.starts_with('/') || rest.starts_with('.') || rest.contains('/') {
            raw_paths.push(rest.to_string());
        }
    } else if !tok.starts_with('-') {
        raw_paths.push(tok.to_string());
    }

    raw_paths
        .into_iter()
        .map(|p| {
            if p.starts_with('/') {
                p
            } else if real_cwd == "/" {
                format!("/{p}")
            } else {
                format!("{real_cwd}/{p}")
            }
        })
        .collect()
}

async fn handle_list_available_hosts(ctx: &McpContext) -> Value {
    let hosts = match ctx.storage.list_hosts() {
        Ok(list) => list,
        Err(e) => return tool_text(e.to_string(), true),
    };
    let active_sessions = ctx.sessions.list_summaries().await;
    let visible: Vec<Value> = hosts
        .into_iter()
        .filter(|h| h.environment != EnvironmentTier::Locked)
        .map(|h| {
            let active = active_sessions.iter().find(|s| {
                s.host_alias == h.alias && s.environment != EnvironmentTier::Locked
            });
            let can_connect_headless = h.auth_kind == "ssh_agent"
                || (h.auth_kind == "password" && h.has_saved_secret)
                || (h.auth_kind == "key_file"
                    && h.key_path.as_deref().is_some_and(|p| !p.trim().is_empty()));
            json!({
                "alias": h.alias,
                "hostname": h.hostname,
                "port": h.port,
                "user": h.user,
                "environment": h.environment,
                "auth_kind": h.auth_kind,
                "has_saved_secret": h.has_saved_secret,
                "can_connect_headless": can_connect_headless,
                "proxy_jump": h.proxy_jump,
                "connected": active.is_some_and(|s| !s.disconnected),
                "disconnected": active.is_some_and(|s| s.disconnected),
                "session_id": active.map(|s| s.session_id.clone()),
            })
        })
        .collect();
    let payload = if visible.is_empty() {
        json!({
            "hosts": visible,
            "hint": "No saved hosts are visible to MCP yet. Ask the human operator to click a discovered ~/.ssh/config host or save a host profile in WizSSH with profile OPEN, SCOPED, or STRICT (hosts set to HUMAN-ONLY stay hidden from MCP)."
        })
    } else {
        json!({ "hosts": visible })
    };
    tool_text(
        serde_json::to_string_pretty(&payload).unwrap_or_default(),
        false,
    )
}

fn dispatch_open_connect_dialog(
    ctx: &McpContext,
    profile: &SavedHostProfile,
    failure_kind: &str,
    notice: String,
) {
    ctx.emitter.emit_open_connect_dialog(OpenConnectDialogEvent {
        alias: profile.alias.clone(),
        hostname: profile.hostname.clone(),
        port: profile.port,
        user: profile.user.clone(),
        auth_kind: profile.auth_kind.clone(),
        key_path: profile.key_path.clone(),
        proxy_jump: profile.proxy_jump.clone(),
        environment: profile.environment,
        has_saved_secret: profile.has_saved_secret,
        extra_read_paths: profile.extra_read_paths.clone(),
        extra_write_paths: profile.extra_write_paths.clone(),
        failure_kind: failure_kind.to_string(),
        notice,
    });
}

async fn handle_connect_saved_host(
    ctx: &McpContext,
    args: &Value,
    rpc_id: Option<String>,
) -> Value {
    let raw_alias = args
        .get("alias")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    let reason = args
        .get("reason")
        .and_then(|v| v.as_str())
        .unwrap_or("AI requested connection to saved host");
    if raw_alias.is_empty() {
        return tool_text("Missing required argument `alias`.", true);
    }

    let hosts = match ctx.storage.list_hosts() {
        Ok(list) => list,
        Err(e) => return tool_text(e.to_string(), true),
    };
    let found = hosts
        .iter()
        .find(|h| h.alias == raw_alias)
        .or_else(|| {
            hosts
                .iter()
                .find(|h| h.alias.eq_ignore_ascii_case(raw_alias))
        })
        .cloned();

    let Some(profile) = found else {
        return tool_text(
            format!("Saved host `{raw_alias}` is not available to MCP (either not registered or LOCKED)."),
            true,
        );
    };
    if profile.environment == EnvironmentTier::Locked {
        return tool_text(
            format!("Saved host `{raw_alias}` is not available to MCP (either not registered or LOCKED)."),
            true,
        );
    }

    if let Some(existing) = ctx
        .sessions
        .list_summaries()
        .await
        .into_iter()
        .find(|s| s.host_alias == profile.alias && s.environment != EnvironmentTier::Locked)
    {
        if !existing.disconnected {
            return tool_text(
                serde_json::to_string_pretty(&json!({
                    "already_connected": true,
                    "reconnected": false,
                    "disconnected": false,
                    "session_id": existing.session_id,
                    "host_alias": existing.host_alias,
                    "environment": existing.environment,
                    "cwd": existing.cwd,
                    "sftp_only": existing.sftp_only,
                }))
                .unwrap_or_default(),
                false,
            );
        }

        // Existing session tab is open in WizSSH, but its SSH transport is dead: reconnect it!
        ctx.emitter.emit_ai_activity(AiActivityEvent {
            kind: "executing".to_string(),
            session_id: existing.session_id.clone(),
            target: profile.alias.clone(),
            detail: "Reconnecting dropped SSH session".to_string(),
            timestamp: Utc::now().to_rfc3339(),
        });
        match ctx.sessions.reconnect(&existing.session_id).await {
            Ok(reconn) => {
                ctx.emitter.emit_session_opened(reconn.clone());
                ctx.emitter.emit_ai_activity(AiActivityEvent {
                    kind: "approved".to_string(),
                    session_id: reconn.session_id.clone(),
                    target: reconn.host_alias.clone(),
                    detail: "Reconnected dropped SSH session".to_string(),
                    timestamp: Utc::now().to_rfc3339(),
                });
                let _ = ctx
                    .audit
                    .record(AuditEvent {
                        id: Uuid::new_v4(),
                        timestamp: Utc::now(),
                        session_id: reconn.session_id.clone(),
                        host_alias: reconn.host_alias.clone(),
                        environment: reconn.environment,
                        actor: ActorOrigin::McpClient {
                            client_name: "mcp".into(),
                        },
                        action: "mcp_reconnect".into(),
                        target: Some(format!("{}:{}", profile.hostname, profile.port)),
                        decision: "reconnected".into(),
                        exit_code: Some(0),
                        summary: Some(reason.to_string()),
                    })
                    .await;
                return tool_text(
                    serde_json::to_string_pretty(&json!({
                        "already_connected": false,
                        "reconnected": true,
                        "disconnected": reconn.disconnected,
                        "session_id": reconn.session_id,
                        "host_alias": reconn.host_alias,
                        "environment": reconn.environment,
                        "cwd": reconn.cwd,
                        "sftp_only": reconn.sftp_only,
                    }))
                    .unwrap_or_default(),
                    false,
                );
            }
            Err(err) => {
                let mut dead_summary = existing.clone();
                dead_summary.disconnected = true;
                ctx.emitter.emit_session_opened(dead_summary);
                let notice = format_ssh_disconnect_message(
                    &profile.alias,
                    &existing.session_id,
                    "while reconnecting existing session tab",
                    &err.to_string(),
                    false,
                );
                if matches!(
                    err,
                    SshError::Auth(_)
                        | SshError::HostKeyUnknown { .. }
                        | SshError::HostKeyChanged { .. }
                ) {
                    dispatch_open_connect_dialog(
                        ctx,
                        &profile,
                        "reconnect_failed",
                        notice.clone(),
                    );
                }
                ctx.emitter.emit_ai_activity(AiActivityEvent {
                    kind: "error".to_string(),
                    session_id: existing.session_id.clone(),
                    target: profile.alias.clone(),
                    detail: format!("Reconnect failed: {err}"),
                    timestamp: Utc::now().to_rfc3339(),
                });
                let _ = ctx
                    .audit
                    .record(AuditEvent {
                        id: Uuid::new_v4(),
                        timestamp: Utc::now(),
                        session_id: existing.session_id.clone(),
                        host_alias: profile.alias.clone(),
                        environment: profile.environment,
                        actor: ActorOrigin::McpClient {
                            client_name: "mcp".into(),
                        },
                        action: "mcp_reconnect".into(),
                        target: Some(format!("{}:{}", profile.hostname, profile.port)),
                        decision: "failed".into(),
                        exit_code: None,
                        summary: Some(err.to_string()),
                    })
                    .await;
                return tool_text(notice, true);
            }
        }
    }

    let emit_connect_pulse = |kind: &str, detail: &str| {
        ctx.emitter.emit_ai_activity(AiActivityEvent {
            kind: kind.to_string(),
            session_id: String::new(),
            target: profile.alias.clone(),
            detail: detail.to_string(),
            timestamp: Utc::now().to_rfc3339(),
        });
    };

    // Connecting a PROD host on-demand always requires HITL confirmation
    if profile.environment == EnvironmentTier::Prod {
        emit_connect_pulse("awaiting_hitl", "Waiting for human PROD connect approval");
        let req = ApprovalRequest {
            id: Uuid::new_v4(),
            session_id: format!("saved-host:{}", profile.alias),
            host_alias: profile.alias.clone(),
            environment: profile.environment,
            client_name: "MCP Client".to_string(),
            reason: reason.to_string(),
            payload: ApprovalPayload::CommandExec {
                command: format!(
                    "connect saved PROD host `{}` ({}@{}:{})",
                    profile.alias, profile.user, profile.hostname, profile.port
                ),
                cwd: "/".to_string(),
                use_sudo: false,
                risk: CommandRiskTier::RequireHitl,
                env: Vec::new(),
            },
            created_at: Utc::now(),
            rpc_request_id: rpc_id,
        };
        match ctx.approval.request_approval(req).await {
            Ok(ApprovalDecision::Approved | ApprovalDecision::ApprovedWithEdits { .. }) => {}
            Ok(ApprovalDecision::Rejected { reason: why }) => {
                emit_connect_pulse("rejected", &why);
                let _ = ctx
                    .audit
                    .record(AuditEvent {
                        id: Uuid::new_v4(),
                        timestamp: Utc::now(),
                        session_id: "mcp-connect".to_string(),
                        host_alias: profile.alias.clone(),
                        environment: profile.environment,
                        actor: ActorOrigin::McpClient {
                            client_name: "mcp".into(),
                        },
                        action: "mcp_connect".into(),
                        target: Some(format!("{}:{}", profile.hostname, profile.port)),
                        decision: format!("rejected: {why}"),
                        exit_code: None,
                        summary: Some(reason.to_string()),
                    })
                    .await;
                return tool_text(format!("Rejected by human operator: {why}"), true);
            }
            Ok(ApprovalDecision::TimedOut) => {
                emit_connect_pulse("error", "PROD connect approval timed out");
                return tool_text("Approval request timed out.", true);
            }
            Err(e) => {
                emit_connect_pulse("error", "PROD connect approval failed");
                return tool_text(e.to_string(), true);
            }
        }
    }

    // Zero-Trust credential resolution: strictly internal in Rust (never via LLM args)
    let cred_key = format!("host:{}", profile.alias);
    let auth = match profile.auth_kind.as_str() {
        "ssh_agent" => AuthMethod::SshAgent,
        "key_file" => {
            let Some(key_path) = profile
                .key_path
                .as_deref()
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .map(str::to_string)
            else {
                let notice = format!(
                    "Saved host `{}` uses key_file auth without a configured key path.",
                    profile.alias
                );
                dispatch_open_connect_dialog(ctx, &profile, "missing_credential", notice.clone());
                emit_connect_pulse("error", "Missing SSH key path; opened Connect dialog");
                return tool_text(
                    format!("{notice} WizSSH opened the Connect dialog for human input."),
                    true,
                );
            };
            let passphrase = if profile.has_saved_secret {
                ctx.credentials.get_secret(&cred_key).await.ok().flatten()
            } else {
                None
            };
            AuthMethod::KeyFile {
                path: key_path,
                passphrase,
            }
        }
        "password" => {
            let secret = if profile.has_saved_secret {
                ctx.credentials.get_secret(&cred_key).await.ok().flatten()
            } else {
                None
            };
            let Some(password) = secret.filter(|s| !s.is_empty()) else {
                let notice = format!(
                    "Saved host `{}` uses password auth with no password stored in OS Keychain. Enter credentials in WizSSH.",
                    profile.alias
                );
                dispatch_open_connect_dialog(ctx, &profile, "missing_credential", notice.clone());
                emit_connect_pulse("error", "Missing saved password; opened Connect dialog");
                let _ = ctx
                    .audit
                    .record(AuditEvent {
                        id: Uuid::new_v4(),
                        timestamp: Utc::now(),
                        session_id: "mcp-connect".to_string(),
                        host_alias: profile.alias.clone(),
                        environment: profile.environment,
                        actor: ActorOrigin::McpClient {
                            client_name: "mcp".into(),
                        },
                        action: "mcp_connect".into(),
                        target: Some(format!("{}:{}", profile.hostname, profile.port)),
                        decision: "fallback_human_dialog".into(),
                        exit_code: None,
                        summary: Some("missing_credential".into()),
                    })
                    .await;
                return tool_text(
                    format!("{notice} Opened the Connect dialog for human input."),
                    true,
                );
            };
            AuthMethod::Password { password }
        }
        other => {
            let notice = format!(
                "Host `{}` uses unsupported headless auth mode `{other}`.",
                profile.alias
            );
            dispatch_open_connect_dialog(ctx, &profile, "missing_credential", notice.clone());
            return tool_text(notice, true);
        }
    };

    emit_connect_pulse("executing", "Connecting saved host");
    match ctx
        .sessions
        .connect_with_jump(
            profile.alias.clone(),
            profile.hostname.clone(),
            profile.port,
            profile.user.clone(),
            auth,
            profile.environment,
            false, // NEVER auto-accept unknown host keys from MCP
            profile.proxy_jump.clone(),
        )
        .await
    {
        Ok(mut summary) => {
            if !profile.extra_read_paths.is_empty() || !profile.extra_write_paths.is_empty() {
                if let Ok(live) = ctx.sessions.get(&summary.session_id).await {
                    *live.extra_read_paths.write().await = profile.extra_read_paths.clone();
                    *live.extra_write_paths.write().await = profile.extra_write_paths.clone();
                    summary = live.summary().await;
                }
            }
            ctx.emitter.emit_session_opened(summary.clone());
            ctx.emitter.emit_ai_activity(AiActivityEvent {
                kind: "approved".to_string(),
                session_id: summary.session_id.clone(),
                target: profile.alias.clone(),
                detail: "Connected saved host".to_string(),
                timestamp: Utc::now().to_rfc3339(),
            });
            let _ = ctx
                .audit
                .record(AuditEvent {
                    id: Uuid::new_v4(),
                    timestamp: Utc::now(),
                    session_id: summary.session_id.clone(),
                    host_alias: profile.alias.clone(),
                    environment: profile.environment,
                    actor: ActorOrigin::McpClient {
                        client_name: "mcp".into(),
                    },
                    action: "mcp_connect".into(),
                    target: Some(format!("{}:{}", profile.hostname, profile.port)),
                    decision: "connected".into(),
                    exit_code: Some(0),
                    summary: Some(reason.to_string()),
                })
                .await;
            tool_text(
                serde_json::to_string_pretty(&json!({
                    "connected": true,
                    "session_id": summary.session_id,
                    "host_alias": summary.host_alias,
                    "environment": summary.environment,
                    "cwd": summary.cwd,
                    "sftp_only": summary.sftp_only,
                }))
                .unwrap_or_default(),
                false,
            )
        }
        Err(SshError::HostKeyUnknown { fingerprint }) => {
            let notice = format!(
                "Host key for `{}` ({}:{}) is unknown (SHA256: {fingerprint}). Verify and trust it in the Connect dialog.",
                profile.alias, profile.hostname, profile.port
            );
            dispatch_open_connect_dialog(ctx, &profile, "host_key_unknown", notice.clone());
            emit_connect_pulse("error", "Unknown host key; opened Connect dialog");
            let _ = ctx
                .audit
                .record(AuditEvent {
                    id: Uuid::new_v4(),
                    timestamp: Utc::now(),
                    session_id: "mcp-connect".to_string(),
                    host_alias: profile.alias.clone(),
                    environment: profile.environment,
                    actor: ActorOrigin::McpClient {
                        client_name: "mcp".into(),
                    },
                    action: "mcp_connect".into(),
                    target: Some(format!("{}:{}", profile.hostname, profile.port)),
                    decision: "fallback_human_dialog".into(),
                    exit_code: None,
                    summary: Some("host_key_unknown".into()),
                })
                .await;
            tool_text(notice, true)
        }
        Err(SshError::HostKeyChanged { expected, actual }) => {
            let notice = format!(
                "SECURITY ALERT: Host key mismatch for `{}`! Expected {expected}, got {actual}. Inspect in Connect dialog.",
                profile.alias
            );
            dispatch_open_connect_dialog(ctx, &profile, "host_key_changed", notice.clone());
            emit_connect_pulse("blocked_secret", "Host key changed! Alerted human");
            let _ = ctx
                .audit
                .record(AuditEvent {
                    id: Uuid::new_v4(),
                    timestamp: Utc::now(),
                    session_id: "mcp-connect".to_string(),
                    host_alias: profile.alias.clone(),
                    environment: profile.environment,
                    actor: ActorOrigin::McpClient {
                        client_name: "mcp".into(),
                    },
                    action: "mcp_connect".into(),
                    target: Some(format!("{}:{}", profile.hostname, profile.port)),
                    decision: "blocked_host_key_changed".into(),
                    exit_code: None,
                    summary: Some("host_key_changed".into()),
                })
                .await;
            tool_text(notice, true)
        }
        Err(err) => {
            let notice = format!(
                "Headless SSH connection to `{}` failed ({err}). Review authentication or host details in WizSSH.",
                profile.alias
            );
            dispatch_open_connect_dialog(ctx, &profile, "auth_or_connect_error", notice.clone());
            emit_connect_pulse("error", &format!("Connect failed: {err}"));
            let _ = ctx
                .audit
                .record(AuditEvent {
                    id: Uuid::new_v4(),
                    timestamp: Utc::now(),
                    session_id: "mcp-connect".to_string(),
                    host_alias: profile.alias.clone(),
                    environment: profile.environment,
                    actor: ActorOrigin::McpClient {
                        client_name: "mcp".into(),
                    },
                    action: "mcp_connect".into(),
                    target: Some(format!("{}:{}", profile.hostname, profile.port)),
                    decision: "fallback_human_dialog".into(),
                    exit_code: None,
                    summary: Some(err.to_string()),
                })
                .await;
            tool_text(notice, true)
        }
    }
}

fn command_invokes_privilege_escalation(tokens: &[String]) -> bool {
    tokens.iter().any(|tok| {
        let base = tok
            .trim_matches(|c| matches!(c, '\'' | '"' | ';' | '|' | '&' | '(' | ')'))
            .rsplit('/')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        matches!(base.as_str(), "sudo" | "doas" | "su" | "pkexec")
    })
}

fn format_ssh_disconnect_message(
    host_alias: &str,
    session_id: &str,
    phase: &str,
    err_detail: &str,
    may_have_executed: bool,
) -> String {
    if may_have_executed {
        format!(
            "SSH connection to `{host_alias}` (session `{session_id}`) dropped {phase}: {err_detail}. The session tab is still open in WizSSH, but the underlying SSH transport died. Because the remote action may already have started, WizSSH did not auto-retry it. Call `reconnect_session` (or click Reconnect in WizSSH) and verify remote state before retrying."
        )
    } else {
        format!(
            "SSH connection to `{host_alias}` (session `{session_id}`) is disconnected ({phase}): {err_detail}. The session tab is still open in WizSSH, but the underlying SSH transport is dead and automatic reconnect failed. Check network/VPN reachability and click Reconnect in WizSSH (or call `reconnect_session` once reachable)."
        )
    }
}

async fn report_ssh_tool_error(
    ctx: &McpContext,
    sess: &Arc<LiveSession>,
    session_id: &str,
    action: &str,
    target: Option<&str>,
    phase: &str,
    err: &SshError,
    may_have_executed: bool,
) -> Value {
    let mut summary = sess.summary().await;
    if err.is_transport_error() || sess.client.is_closed() {
        summary.disconnected = true;
        ctx.emitter.emit_session_opened(summary.clone());
        ctx.emitter.emit_ai_activity(AiActivityEvent {
            kind: "error".to_string(),
            session_id: session_id.to_string(),
            target: target.unwrap_or(&summary.host_alias).to_string(),
            detail: format!("SSH connection lost ({}): {err}", summary.host_alias),
            timestamp: Utc::now().to_rfc3339(),
        });
        let _ = ctx
            .audit
            .record(AuditEvent {
                id: Uuid::new_v4(),
                timestamp: Utc::now(),
                session_id: session_id.to_string(),
                host_alias: summary.host_alias.clone(),
                environment: summary.environment,
                actor: ActorOrigin::McpClient {
                    client_name: "mcp".into(),
                },
                action: action.to_string(),
                target: target.map(|s| s.to_string()),
                decision: "error_ssh_disconnected".into(),
                exit_code: None,
                summary: Some(err.to_string()),
            })
            .await;
        tool_text(
            format_ssh_disconnect_message(
                &summary.host_alias,
                session_id,
                phase,
                &err.to_string(),
                may_have_executed,
            ),
            true,
        )
    } else {
        ctx.emitter.emit_ai_activity(AiActivityEvent {
            kind: "error".to_string(),
            session_id: session_id.to_string(),
            target: target.unwrap_or(&summary.host_alias).to_string(),
            detail: format!("{phase} failed: {err}"),
            timestamp: Utc::now().to_rfc3339(),
        });
        tool_text(err.to_string(), true)
    }
}

async fn ensure_live_session_for_mcp(
    ctx: &McpContext,
    session_id: &str,
    sess: Arc<LiveSession>,
    phase: &str,
) -> Result<(Arc<LiveSession>, SessionSummary), Value> {
    let current = ctx.sessions.get(session_id).await.unwrap_or(sess);
    if !current.client.is_closed() {
        let s = current.summary().await;
        return Ok((current, s));
    }

    let old_summary = current.summary().await;
    ctx.emitter.emit_ai_activity(AiActivityEvent {
        kind: "executing".to_string(),
        session_id: session_id.to_string(),
        target: old_summary.host_alias.clone(),
        detail: "SSH connection dropped — auto-reconnecting...".to_string(),
        timestamp: Utc::now().to_rfc3339(),
    });

    match ctx.sessions.ensure_connected(session_id).await {
        Ok((fresh, _)) => {
            let new_summary = fresh.summary().await;
            ctx.emitter.emit_session_opened(new_summary.clone());
            let _ = ctx
                .audit
                .record(AuditEvent {
                    id: Uuid::new_v4(),
                    timestamp: Utc::now(),
                    session_id: session_id.to_string(),
                    host_alias: new_summary.host_alias.clone(),
                    environment: new_summary.environment,
                    actor: ActorOrigin::McpClient {
                        client_name: "mcp".into(),
                    },
                    action: "mcp_auto_reconnect".into(),
                    target: Some(phase.to_string()),
                    decision: "reconnected".into(),
                    exit_code: Some(0),
                    summary: Some("Transparently reconnected dropped SSH session".into()),
                })
                .await;
            Ok((fresh, new_summary))
        }
        Err(err) => Err(report_ssh_tool_error(
            ctx,
            &current,
            session_id,
            "mcp_auto_reconnect",
            None,
            phase,
            &err,
            false,
        )
        .await),
    }
}

async fn try_recover_transport_once(
    ctx: &McpContext,
    session_id: &str,
    stale_sess: &Arc<LiveSession>,
    phase: &str,
) -> Result<Arc<LiveSession>, SshError> {
    let old_summary = stale_sess.summary().await;
    ctx.emitter.emit_ai_activity(AiActivityEvent {
        kind: "executing".to_string(),
        session_id: session_id.to_string(),
        target: old_summary.host_alias.clone(),
        detail: "SSH socket stale — reconnecting & retrying once...".to_string(),
        timestamp: Utc::now().to_rfc3339(),
    });
    let fresh = ctx.sessions.reconnect_if_stale(session_id, stale_sess).await?;
    let new_summary = fresh.summary().await;
    ctx.emitter.emit_session_opened(new_summary.clone());
    let _ = ctx
        .audit
        .record(AuditEvent {
            id: Uuid::new_v4(),
            timestamp: Utc::now(),
            session_id: session_id.to_string(),
            host_alias: new_summary.host_alias,
            environment: new_summary.environment,
            actor: ActorOrigin::McpClient {
                client_name: "mcp".into(),
            },
            action: "mcp_auto_reconnect".into(),
            target: Some(phase.to_string()),
            decision: "reconnected_after_stale_socket".into(),
            exit_code: Some(0),
            summary: Some("Recovered stale SSH transport and retried safely".into()),
        })
        .await;
    Ok(fresh)
}

async fn handle_tools_call(ctx: &McpContext, params: &Value, rpc_id: Option<String>) -> Value {
    let name = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
    let args = params.get("arguments").cloned().unwrap_or(json!({}));

    if name == "get_workspace_context" {
        return handle_get_workspace_context(ctx, &args).await;
    }
    if name == "list_available_hosts" {
        return handle_list_available_hosts(ctx).await;
    }
    if name == "connect_saved_host" {
        return handle_connect_saved_host(ctx, &args, rpc_id).await;
    }

    let Some(session_id) = args.get("session_id").and_then(|v| v.as_str()) else {
        return tool_text(
            "Missing required argument `session_id`. Call `get_workspace_context` first to discover active sessions.",
            true,
        );
    };

    let mut sess = match ctx.sessions.get(session_id).await {
        Ok(s) => s,
        Err(e) => return tool_text(e.to_string(), true),
    };
    let mut summary = sess.summary().await;
    let base_profile = match ctx.policies.get_profile(&summary.policy_id).await {
        Ok(p) => p,
        Err(e) => return tool_text(e.to_string(), true),
    };
    let profile = with_host_path_overrides(
        base_profile,
        &summary.extra_read_paths,
        &summary.extra_write_paths,
    );

    if !profile.mcp_visible || summary.environment == EnvironmentTier::Locked {
        return tool_text(
            "Access denied: this session is LOCKED (human-only) and hidden from MCP.",
            true,
        );
    }

    if name == "reconnect_session" {
        let reason = args
            .get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or("AI requested session reconnect");
        ctx.emitter.emit_ai_activity(AiActivityEvent {
            kind: "executing".to_string(),
            session_id: session_id.to_string(),
            target: summary.host_alias.clone(),
            detail: "Reconnecting SSH session...".to_string(),
            timestamp: Utc::now().to_rfc3339(),
        });
        return match ctx.sessions.reconnect(session_id).await {
            Ok(reconn) => {
                ctx.emitter.emit_session_opened(reconn.clone());
                ctx.emitter.emit_ai_activity(AiActivityEvent {
                    kind: "approved".to_string(),
                    session_id: session_id.to_string(),
                    target: reconn.host_alias.clone(),
                    detail: "SSH session reconnected".to_string(),
                    timestamp: Utc::now().to_rfc3339(),
                });
                let _ = ctx
                    .audit
                    .record(AuditEvent {
                        id: Uuid::new_v4(),
                        timestamp: Utc::now(),
                        session_id: session_id.to_string(),
                        host_alias: reconn.host_alias.clone(),
                        environment: reconn.environment,
                        actor: ActorOrigin::McpClient {
                            client_name: "mcp".into(),
                        },
                        action: "mcp_reconnect".into(),
                        target: Some(reconn.host_alias.clone()),
                        decision: "reconnected".into(),
                        exit_code: Some(0),
                        summary: Some(reason.to_string()),
                    })
                    .await;
                tool_text(
                    serde_json::to_string_pretty(&json!({
                        "reconnected": true,
                        "disconnected": reconn.disconnected,
                        "session_id": reconn.session_id,
                        "host_alias": reconn.host_alias,
                        "environment": reconn.environment,
                        "cwd": reconn.cwd,
                        "sftp_only": reconn.sftp_only,
                    }))
                    .unwrap_or_default(),
                    false,
                )
            }
            Err(err) => {
                report_ssh_tool_error(
                    ctx,
                    &sess,
                    session_id,
                    "mcp_reconnect",
                    Some(&summary.host_alias),
                    "during explicit reconnect",
                    &err,
                    false,
                )
                .await
            }
        };
    }

    // Pre-flight connection check: if the open tab's SSH transport is already closed,
    // transparently auto-reconnect BEFORE path canonicalization or HITL prompts!
    if sess.client.is_closed() {
        match ensure_live_session_for_mcp(ctx, session_id, sess, &format!("before `{name}`")).await
        {
            Ok((fresh, fresh_summary)) => {
                sess = fresh;
                summary = fresh_summary;
            }
            Err(err_resp) => return err_resp,
        }
    }

    let bg_active = summary.break_glass_remaining_secs.is_some();

    let emit_pulse = |kind: &str, target: &str, detail: &str| {
        ctx.emitter.emit_ai_activity(AiActivityEvent {
            kind: kind.to_string(),
            session_id: session_id.to_string(),
            target: target.to_string(),
            detail: detail.to_string(),
            timestamp: Utc::now().to_rfc3339(),
        });
    };

    match name {
        "list_directory" => {
            let raw_path = args.get("path").and_then(|v| v.as_str()).unwrap_or("/");
            let limit = args
                .get("limit")
                .and_then(|v| v.as_u64())
                .unwrap_or(200)
                .clamp(1, 1000) as usize;
            let offset = args.get("offset").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
            let pattern = args
                .get("pattern")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());

            let real_dir = sess.client.canonicalize_path(raw_path).await;

            if matches!(
                evaluate_path_access(&profile, raw_path, bg_active),
                Ok(PathAccessVerdict::SecretBlocked)
            ) {
                return tool_text(
                    format!("Blocked by Secret Shield: `{raw_path}` is protected."),
                    true,
                );
            }
            match evaluate_path_access(&profile, &real_dir, bg_active) {
                Ok(PathAccessVerdict::ReadOnly | PathAccessVerdict::ReadWrite) => {}
                Ok(PathAccessVerdict::SecretBlocked) => {
                    return tool_text(
                        format!("Blocked by Secret Shield: `{raw_path}` resolves to a protected directory."),
                        true,
                    );
                }
                _ => {
                    return tool_text(
                        format!("Directory `{raw_path}` is outside allowed read_paths for profile `{}`.", profile.id),
                        true,
                    );
                }
            }

            emit_pulse("reading", &real_dir, "AI listing directory");
            let list_res = match sess.client.list_dir(&real_dir).await {
                Ok(entries) => Ok(entries),
                Err(e) if e.is_transport_error() || sess.client.is_closed() => {
                    match try_recover_transport_once(ctx, session_id, &sess, "list_directory").await {
                        Ok(fresh) => {
                            sess = fresh;
                            sess.client.list_dir(&real_dir).await
                        }
                        Err(reconn_err) => Err(reconn_err),
                    }
                }
                Err(e) => Err(e),
            };
            match list_res {
                Ok(entries) => {
                    let mut check_paths = Vec::with_capacity(entries.len());
                    for e in &entries {
                        if e.is_symlink {
                            check_paths.push(sess.client.canonicalize_path(&e.path).await);
                        } else {
                            check_paths.push(e.path.clone());
                        }
                    }
                    let raw_paths: Vec<String> = entries.iter().map(|e| e.path.clone()).collect();
                    let raw_verdicts =
                        evaluate_paths_batch(&profile, &raw_paths, bg_active).unwrap_or_default();
                    let real_verdicts =
                        evaluate_paths_batch(&profile, &check_paths, bg_active).unwrap_or_default();

                    let mut filtered = Vec::new();
                    for (idx, e) in entries.into_iter().enumerate() {
                        let raw_ok = matches!(
                            raw_verdicts.get(idx),
                            Some(PathAccessVerdict::ReadOnly | PathAccessVerdict::ReadWrite)
                        );
                        let real_ok = matches!(
                            real_verdicts.get(idx),
                            Some(PathAccessVerdict::ReadOnly | PathAccessVerdict::ReadWrite)
                        );
                        if raw_ok && real_ok {
                            if let Some(ref pat) = pattern {
                                if !e.name.to_ascii_lowercase().contains(pat) {
                                    continue;
                                }
                            }
                            filtered.push(e);
                        }
                    }
                    let total = filtered.len();
                    let start = offset.min(total);
                    let end = (start + limit).min(total);
                    let page = &filtered[start..end];
                    let payload = json!({
                        "path": real_dir,
                        "total": total,
                        "offset": start,
                        "returned": page.len(),
                        "truncated": end < total,
                        "entries": page,
                    });
                    tool_text(serde_json::to_string(&payload).unwrap_or_default(), false)
                }
                Err(e) => {
                    report_ssh_tool_error(
                        ctx,
                        &sess,
                        session_id,
                        "mcp_list_dir",
                        Some(&real_dir),
                        "while listing directory",
                        &e,
                        false,
                    )
                    .await
                }
            }
        }
        "read_file" => {
            let raw_path = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let real_path = sess.client.canonicalize_path(raw_path).await;

            // Check BOTH requested path AND symlink-resolved real path against policy!
            let verdict_raw = evaluate_path_access(&profile, raw_path, bg_active);
            let verdict_real = evaluate_path_access(&profile, &real_path, bg_active);

            if matches!(verdict_raw, Ok(PathAccessVerdict::SecretBlocked))
                || matches!(verdict_real, Ok(PathAccessVerdict::SecretBlocked))
            {
                emit_pulse("blocked_secret", &real_path, "Blocked AI read by Secret Shield");
                let _ = ctx
                    .audit
                    .record(AuditEvent {
                        id: Uuid::new_v4(),
                        timestamp: Utc::now(),
                        session_id: session_id.to_string(),
                        host_alias: summary.host_alias,
                        environment: summary.environment,
                        actor: ActorOrigin::McpClient {
                            client_name: "mcp".into(),
                        },
                        action: "mcp_read".into(),
                        target: Some(real_path.clone()),
                        decision: "blocked_secret_shield".into(),
                        exit_code: None,
                        summary: Some("Secret Shield blocked file read".into()),
                    })
                    .await;
                return tool_text(
                    format!("Blocked by Secret Shield: `{raw_path}` resolves to a protected secret path."),
                    true,
                );
            }

            match verdict_real {
                Ok(PathAccessVerdict::ReadOnly | PathAccessVerdict::ReadWrite) => {}
                Ok(PathAccessVerdict::OutOfScope) => {
                    return tool_text(
                        format!("Out of scope: `{raw_path}` is outside allowed read_paths for profile `{}`.", profile.id),
                        true,
                    );
                }
                Err(e) => return tool_text(e.to_string(), true),
                Ok(PathAccessVerdict::SecretBlocked) => unreachable!(),
            }

            emit_pulse("reading", &real_path, "AI reading file");
            let read_res = match sess.client.read_file_safe(&real_path, 256 * 1024).await {
                Ok(file_read) => Ok(file_read),
                Err(e) if e.is_transport_error() || sess.client.is_closed() => {
                    match try_recover_transport_once(ctx, session_id, &sess, "read_file").await {
                        Ok(fresh) => {
                            sess = fresh;
                            sess.client.read_file_safe(&real_path, 256 * 1024).await
                        }
                        Err(reconn_err) => Err(reconn_err),
                    }
                }
                Err(e) => Err(e),
            };
            match read_res {
                Ok(file_read) => {
                    if file_read.is_binary {
                        return tool_text(
                            format!("`{real_path}` is a binary file ({} bytes) and cannot be read as text.", file_read.total_bytes),
                            true,
                        );
                    }
                    // Redact secrets on the FULL buffer BEFORE line slicing so multi-line PEM blocks
                    // cannot be bypassed via partial start_line/end_line reads!
                    let (redacted_full, count) = ctx.redactor.redact(&file_read.content);

                    let start = args
                        .get("start_line")
                        .and_then(|v| v.as_u64())
                        .map(|n| n.saturating_sub(1) as usize)
                        .unwrap_or(0);
                    let end = args
                        .get("end_line")
                        .and_then(|v| v.as_u64())
                        .map(|n| n as usize);

                    let final_text = if start > 0 || end.is_some() {
                        let lines: Vec<&str> = redacted_full.lines().collect();
                        let to = end.unwrap_or(lines.len()).min(lines.len());
                        let from = start.min(to);
                        lines[from..to].join("\n")
                    } else {
                        redacted_full
                    };

                    let mut header = String::new();
                    if file_read.truncated {
                        header.push_str(&format!(
                            "# [WizSSH truncated output at 256 KB out of {} bytes]\n",
                            file_read.total_bytes
                        ));
                    }
                    if count > 0 {
                        header.push_str(&format!(
                            "# [WizSSH Secret Shield redacted {count} sensitive value(s)]\n"
                        ));
                    }
                    tool_text(format!("{header}{final_text}"), false)
                }
                Err(e) => {
                    report_ssh_tool_error(
                        ctx,
                        &sess,
                        session_id,
                        "mcp_read",
                        Some(&real_path),
                        "while reading file",
                        &e,
                        false,
                    )
                    .await
                }
            }
        }
        "search_files" => {
            let raw_path = args.get("path").and_then(|v| v.as_str()).unwrap_or("/");
            let real_path = sess.client.canonicalize_path(raw_path).await;
            let query = args.get("query").and_then(|v| v.as_str()).unwrap_or("");
            let mode = args.get("mode").and_then(|v| v.as_str()).unwrap_or("content");

            if query.is_empty() {
                return tool_text("Missing non-empty `query` argument.", true);
            }
            if summary.sftp_only {
                return tool_text("Server is in SFTP-only mode; remote search is unavailable.", true);
            }

            if matches!(
                evaluate_path_access(&profile, raw_path, bg_active),
                Ok(PathAccessVerdict::SecretBlocked)
            ) {
                return tool_text(
                    format!("Blocked by Secret Shield: `{raw_path}` is protected."),
                    true,
                );
            }
            match evaluate_path_access(&profile, &real_path, bg_active) {
                Ok(PathAccessVerdict::ReadOnly | PathAccessVerdict::ReadWrite) => {}
                _ => {
                    return tool_text(
                        format!("Path `{raw_path}` is not readable under current policy."),
                        true,
                    )
                }
            }

            emit_pulse("searching", &real_path, &format!("AI searching `{query}`"));
            // Portable across GNU Linux & Alpine BusyBox (no GNU-only `-I` or `--exclude`),
            // `-H` preserves filename even on single-file targets, `--` stops flag injection.
            // Remote cap is 1000 lines (filtered down to 200 in Rust) so denied files do not starve matches.
            let cmd = if mode == "name" {
                format!(
                    "find {} -maxdepth 4 -not -path '*/.git/*' -iname {} 2>/dev/null | head -n 1000",
                    posix_shell_escape(&real_path),
                    posix_shell_escape(&format!("*{query}*"))
                )
            } else {
                format!(
                    "grep -rn -F -H -- {} {} 2>/dev/null | head -n 1000",
                    posix_shell_escape(query),
                    posix_shell_escape(&real_path)
                )
            };

            let search_res = match sess.client.exec(&cmd, None, 15).await {
                Ok(res) => Ok(res),
                Err(e) if e.is_transport_error() || sess.client.is_closed() => {
                    match try_recover_transport_once(ctx, session_id, &sess, "search_files").await {
                        Ok(fresh) => {
                            sess = fresh;
                            sess.client.exec(&cmd, None, 15).await
                        }
                        Err(reconn_err) => Err(reconn_err),
                    }
                }
                Err(e) => Err(e),
            };
            match search_res {
                Ok(res) => {
                    let mut parsed_entries: Vec<(&str, String)> = Vec::new();
                    let mut unique_paths: Vec<String> = Vec::new();

                    for line in res.stdout.lines() {
                        if mode == "name" {
                            let p = line.trim();
                            if !p.is_empty() {
                                parsed_entries.push((line, p.to_string()));
                                if !unique_paths.iter().any(|x| x == p) {
                                    unique_paths.push(p.to_string());
                                }
                            }
                        } else if let Some(p) = parse_grep_line_path(line) {
                            // Guard against filenames containing `:` by verifying no prefix segment (raw or symlink-resolved) is secret-denied
                            let mut prefix_blocked = false;
                            for (idx, _) in p.match_indices(':') {
                                let sub = &p[..idx];
                                let sub_real = sess.client.canonicalize_path(sub).await;
                                if is_secret_denied(&profile, sub).unwrap_or(true)
                                    || is_secret_denied(&profile, &sub_real).unwrap_or(true)
                                {
                                    prefix_blocked = true;
                                    break;
                                }
                            }
                            if !prefix_blocked {
                                parsed_entries.push((line, p.to_string()));
                                if !unique_paths.iter().any(|x| x == p) {
                                    unique_paths.push(p.to_string());
                                }
                            }
                        }
                    }

                    let mut real_paths = Vec::with_capacity(unique_paths.len());
                    for p in &unique_paths {
                        real_paths.push(sess.client.canonicalize_path(p).await);
                    }
                    let raw_verdicts =
                        evaluate_paths_batch(&profile, &unique_paths, bg_active).unwrap_or_default();
                    let real_verdicts =
                        evaluate_paths_batch(&profile, &real_paths, bg_active).unwrap_or_default();

                    let mut allowed_map = HashMap::new();
                    for (idx, p) in unique_paths.into_iter().enumerate() {
                        let ok = matches!(
                            raw_verdicts.get(idx),
                            Some(PathAccessVerdict::ReadOnly | PathAccessVerdict::ReadWrite)
                        ) && matches!(
                            real_verdicts.get(idx),
                            Some(PathAccessVerdict::ReadOnly | PathAccessVerdict::ReadWrite)
                        );
                        allowed_map.insert(p, ok);
                    }

                    let safe_lines: Vec<&str> = parsed_entries
                        .into_iter()
                        .filter(|(_, p)| allowed_map.get(p).copied().unwrap_or(false))
                        .map(|(line, _)| line)
                        .take(200)
                        .collect();

                    let (redacted, _) = ctx.redactor.redact(&safe_lines.join("\n"));
                    tool_text(redacted, false)
                }
                Err(e) => {
                    report_ssh_tool_error(
                        ctx,
                        &sess,
                        session_id,
                        "mcp_search",
                        Some(&real_path),
                        "while searching files",
                        &e,
                        false,
                    )
                    .await
                }
            }
        }
        "get_logs" => {
            let source = args.get("source").and_then(|v| v.as_str()).unwrap_or("file");
            let target = args.get("target").and_then(|v| v.as_str()).unwrap_or("");
            let lines = args
                .get("lines")
                .and_then(|v| v.as_u64())
                .unwrap_or(100)
                .clamp(1, 1000);

            let cmd = match source {
                "file" => {
                    let real_path = sess.client.canonicalize_path(target).await;
                    if matches!(
                        evaluate_path_access(&profile, target, bg_active),
                        Ok(PathAccessVerdict::SecretBlocked)
                    ) || !matches!(
                        evaluate_path_access(&profile, &real_path, bg_active),
                        Ok(PathAccessVerdict::ReadOnly | PathAccessVerdict::ReadWrite)
                    ) {
                        return tool_text(
                            format!("Log path `{target}` denied by policy / Secret Shield."),
                            true,
                        );
                    }
                    // Safe SFTP tail read (works even in SFTP-only mode and never OOMs)
                    emit_pulse("reading", &real_path, "AI tailing log file");
                    let tail_attempt = match sess.client.read_file_tail(&real_path, 128 * 1024).await {
                        Ok(r) => Ok(r),
                        Err(e) if e.is_transport_error() || sess.client.is_closed() => {
                            match try_recover_transport_once(ctx, session_id, &sess, "get_logs").await {
                                Ok(fresh) => {
                                    sess = fresh;
                                    sess.client.read_file_tail(&real_path, 128 * 1024).await
                                }
                                Err(reconn_err) => Err(reconn_err),
                            }
                        }
                        Err(e) => Err(e),
                    };
                    match tail_attempt {
                        Ok(tail_res) => {
                            if tail_res.is_binary {
                                return tool_text(
                                    format!("Log target `{real_path}` appears to be binary."),
                                    true,
                                );
                            }
                            let all_lines: Vec<&str> = tail_res.content.lines().collect();
                            let start = all_lines.len().saturating_sub(lines as usize);
                            let slice = all_lines[start..].join("\n");
                            let (redacted, _) = ctx.redactor.redact(&slice);
                            return tool_text(redacted, false);
                        }
                        Err(e) => {
                            return report_ssh_tool_error(
                                ctx,
                                &sess,
                                session_id,
                                "mcp_logs",
                                Some(&real_path),
                                "while tailing log file",
                                &e,
                                false,
                            )
                            .await;
                        }
                    }
                }
                "systemd" => {
                    if summary.sftp_only {
                        return tool_text("Server is in SFTP-only mode; journalctl is unavailable.", true);
                    }
                    if !is_safe_unit_or_container_name(target) {
                        return tool_text("Invalid systemd unit name.", true);
                    }
                    format!(
                        "journalctl -u {} -n {lines} --no-pager",
                        posix_shell_escape(target)
                    )
                }
                "docker" => {
                    if summary.sftp_only {
                        return tool_text("Server is in SFTP-only mode; docker logs is unavailable.", true);
                    }
                    if !is_safe_unit_or_container_name(target) {
                        return tool_text("Invalid Docker container name.", true);
                    }
                    format!(
                        "docker logs --tail {lines} -- {}",
                        posix_shell_escape(target)
                    )
                }
                other => return tool_text(format!("Unsupported log source `{other}`"), true),
            };

            // Respect policy command classification (e.g. `journalctl` / `docker logs` in require_hitl on PROD)
            let class = classify_command(&cmd, &profile.commands);
            if class.tier == CommandRiskTier::HardBlock {
                return tool_text(format!("Log command blocked: {}", class.reason), true);
            }
            let mut final_cmd = cmd.clone();
            let auto_approve_logs = summary.environment == EnvironmentTier::Dev
                && (profile.auto_approve_commands
                    || matches!(
                        summary.auto_approve_scope,
                        Some(AutoApproveScope::FilesAndCommands)
                    ));
            if class.tier == CommandRiskTier::RequireHitl && !auto_approve_logs {
                emit_pulse("awaiting_hitl", &cmd, "Waiting for human log-read approval");
                let req = ApprovalRequest {
                    id: Uuid::new_v4(),
                    session_id: session_id.to_string(),
                    host_alias: summary.host_alias.clone(),
                    environment: summary.environment,
                    client_name: "MCP Client".to_string(),
                    reason: format!("Read last {lines} log lines from {source}:{target}"),
                    payload: ApprovalPayload::CommandExec {
                        command: cmd.clone(),
                        cwd: summary.cwd.clone(),
                        use_sudo: false,
                        risk: class.tier,
                        env: Vec::new(),
                    },
                    created_at: Utc::now(),
                    rpc_request_id: rpc_id.clone(),
                };
                match ctx.approval.request_approval(req).await {
                    Ok(ApprovalDecision::Approved) => {}
                    Ok(ApprovalDecision::ApprovedWithEdits { modified_value }) => {
                        final_cmd = modified_value;
                    }
                    Ok(ApprovalDecision::Rejected { reason: why }) => {
                        emit_pulse("rejected", &cmd, &why);
                        return tool_text(format!("Rejected by human operator: {why}"), true);
                    }
                    _ => {
                        emit_pulse("error", &cmd, "Log read approval timed out or cancelled");
                        return tool_text("Log read approval timed out or cancelled.", true);
                    }
                }

                // Post-HITL re-verification
                let post_summary = sess.summary().await;
                if post_summary.environment == EnvironmentTier::Locked {
                    emit_pulse("blocked_secret", &final_cmd, "Log read aborted after approval wait");
                    return tool_text("Log read aborted: session became HUMAN-ONLY during approval wait.", true);
                }
                if let Ok(post_base) = ctx.policies.get_profile(&post_summary.policy_id).await {
                    if !post_base.mcp_visible {
                        emit_pulse("blocked_secret", &final_cmd, "Log read aborted after approval wait");
                        return tool_text("Log read aborted: MCP access disabled by active policy.", true);
                    }
                    if classify_command(&final_cmd, &post_base.commands).tier == CommandRiskTier::HardBlock {
                        emit_pulse("blocked_secret", &final_cmd, "Log read aborted after approval wait");
                        return tool_text("Log read aborted: edited log command violates policy hard_block.", true);
                    }
                }
            }

            match ensure_live_session_for_mcp(ctx, session_id, sess, "before reading service logs").await {
                Ok((fresh, _)) => sess = fresh,
                Err(err_resp) => return err_resp,
            }
            emit_pulse("reading", target, "AI reading service logs");
            let log_exec = match sess.client.exec(&final_cmd, None, 15).await {
                Ok(res) => Ok(res),
                Err(e) if e.is_transport_error() || sess.client.is_closed() => {
                    match try_recover_transport_once(ctx, session_id, &sess, "get_logs").await {
                        Ok(fresh) => {
                            sess = fresh;
                            sess.client.exec(&final_cmd, None, 15).await
                        }
                        Err(reconn_err) => Err(reconn_err),
                    }
                }
                Err(e) => Err(e),
            };
            match log_exec {
                Ok(res) => {
                    let combined = if res.stderr.is_empty() {
                        res.stdout
                    } else {
                        format!("{}\n{}", res.stdout, res.stderr)
                    };
                    let (redacted, _) = ctx.redactor.redact(&combined);
                    emit_pulse("approved", target, "Service logs read");
                    let _ = ctx
                        .audit
                        .record(AuditEvent {
                            id: Uuid::new_v4(),
                            timestamp: Utc::now(),
                            session_id: session_id.to_string(),
                            host_alias: summary.host_alias,
                            environment: summary.environment,
                            actor: ActorOrigin::McpClient {
                                client_name: "mcp".into(),
                            },
                            action: "mcp_logs".into(),
                            target: Some(format!("{source}:{target}")),
                            decision: "allowed".into(),
                            exit_code: Some(res.exit_code),
                            summary: Some(format!("{lines} lines")),
                        })
                        .await;
                    tool_text(redacted, res.exit_code != 0)
                }
                Err(e) => {
                    report_ssh_tool_error(
                        ctx,
                        &sess,
                        session_id,
                        "mcp_logs",
                        Some(target),
                        "while reading service logs",
                        &e,
                        false,
                    )
                    .await
                }
            }
        }
        "propose_file_edit" => {
            let raw_path = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let real_path = sess.client.canonicalize_path(raw_path).await;
            let new_content_arg = args.get("new_content").and_then(|v| v.as_str());
            let edits_arg = args.get("edits").and_then(|v| v.as_array());
            let reason = args
                .get("reason")
                .and_then(|v| v.as_str())
                .unwrap_or("AI proposed file edit");
            let use_sudo = args.get("use_sudo").and_then(|v| v.as_bool()).unwrap_or(false);

            if new_content_arg.is_none() && edits_arg.is_none() {
                return tool_text(
                    "Provide either `new_content` (full file) or `edits` ([{old_text, new_text}]) for surgical edits.",
                    true,
                );
            }

            if matches!(
                evaluate_path_access(&profile, raw_path, bg_active),
                Ok(PathAccessVerdict::SecretBlocked)
            ) {
                emit_pulse("blocked_secret", &real_path, "Blocked AI write by Secret Shield");
                return tool_text(format!("Blocked by Secret Shield: `{raw_path}`."), true);
            }

            match evaluate_path_access(&profile, &real_path, bg_active) {
                Ok(PathAccessVerdict::ReadWrite) => {}
                Ok(PathAccessVerdict::SecretBlocked) => {
                    emit_pulse("blocked_secret", &real_path, "Blocked AI write by Secret Shield");
                    return tool_text(format!("Blocked by Secret Shield: `{raw_path}`."), true);
                }
                Ok(PathAccessVerdict::ReadOnly)
                    if profile.require_break_glass_for_writes && !bg_active =>
                {
                    return tool_text(
                        "Server is in STRICT (Read-Only) mode. Ask the human operator to activate a Break-Glass maintenance window in WizSSH.",
                        true,
                    );
                }
                _ => {
                    return tool_text(
                        format!("Write denied: `{raw_path}` (resolved `{real_path}`) is not in write_paths for profile `{}`.", profile.id),
                        true,
                    );
                }
            }

            if sess.client.is_symlink(&real_path).await {
                return tool_text(
                    format!("Refusing to write through symbolic link `{real_path}`."),
                    true,
                );
            }

            let (original, existed_before, original_sha256) = match sess
                .client
                .read_file_safe(&real_path, 512 * 1024)
                .await
            {
                Ok(r) if r.is_binary => {
                    return tool_text(
                        format!("Refusing to edit binary file `{real_path}`."),
                        true,
                    );
                }
                Ok(r) if r.truncated => {
                    return tool_text(
                        format!(
                            "Refusing to edit `{real_path}`: file exceeds 512 KB ({} bytes) and editing would truncate it.",
                            r.total_bytes
                        ),
                        true,
                    );
                }
                Ok(r) => (r.content, true, r.sha256),
                Err(SshError::PermissionDenied(_)) => {
                    return tool_text(
                        format!(
                            "Permission denied reading `{real_path}` over SFTP. Pre-HITL elevated reads are blocked by security policy; ask the operator to edit the file or adjust permissions."
                        ),
                        true,
                    );
                }
                Err(e) => {
                    if e.is_transport_error() || sess.client.is_closed() {
                        return report_ssh_tool_error(
                            ctx,
                            &sess,
                            session_id,
                            "mcp_write",
                            Some(&real_path),
                            "while reading file before edit",
                            &e,
                            false,
                        )
                        .await;
                    }
                    let low = e.to_string().to_lowercase();
                    if low.contains("no such file") || low.contains("not found") {
                        (String::new(), false, String::new())
                    } else {
                        return tool_text(format!("Failed to read `{real_path}`: {e}"), true);
                    }
                }
            };

            let proposed_content = if let Some(edits) = edits_arg {
                let (redacted_view, _) = ctx.redactor.redact(&original);
                let mut patched = original.clone();
                let mut oracle_fail = false;
                for edit in edits.iter() {
                    let Some(old_text) = edit.get("old_text").and_then(|v| v.as_str()) else {
                        oracle_fail = true;
                        break;
                    };
                    let Some(new_text) = edit.get("new_text").and_then(|v| v.as_str()) else {
                        oracle_fail = true;
                        break;
                    };
                    let replace_all = edit
                        .get("replace_all")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if old_text.is_empty() || old_text.contains("[REDACTED:") {
                        oracle_fail = true;
                        break;
                    }
                    // Prevent silent DLP oracle: old_text MUST match identically in the redacted view (never inside secrets)
                    let redacted_count = redacted_view.matches(old_text).count();
                    let raw_count = patched.matches(old_text).count();
                    if redacted_count == 0
                        || raw_count != redacted_count
                        || (raw_count > 1 && !replace_all)
                    {
                        oracle_fail = true;
                        break;
                    }
                    patched = if replace_all {
                        patched.replace(old_text, new_text)
                    } else {
                        patched.replacen(old_text, new_text, 1)
                    };
                }
                if oracle_fail {
                    let _ = ctx
                        .audit
                        .record(AuditEvent {
                            id: Uuid::new_v4(),
                            timestamp: Utc::now(),
                            session_id: session_id.to_string(),
                            host_alias: summary.host_alias,
                            environment: summary.environment,
                            actor: ActorOrigin::McpClient {
                                client_name: "mcp".into(),
                            },
                            action: "mcp_write".into(),
                            target: Some(real_path.clone()),
                            decision: "blocked_edit_validation".into(),
                            exit_code: None,
                            summary: Some("Edit could not match non-redacted lines uniquely".into()),
                        })
                        .await;
                    return tool_text(
                        format!(
                            "Edit could not be applied to non-redacted lines of `{real_path}`. Ensure `old_text` uniquely matches visible lines without touching redacted secrets."
                        ),
                        true,
                    );
                }
                patched
            } else {
                new_content_arg.unwrap_or_default().to_string()
            };

            if proposed_content.contains("[REDACTED:") && !original.contains("[REDACTED:") {
                return tool_text(
                    "Refusing to write `[REDACTED:...]` placeholder text back into the remote file. Use surgical `edits` on non-redacted lines only.",
                    true,
                );
            }

            let auto_approve_write_decision = if summary.environment == EnvironmentTier::Dev
                && !use_sudo
            {
                if summary.auto_approve_active {
                    Some("auto_approved_window")
                } else if !profile.require_diff_on_write {
                    Some("auto_approved_policy")
                } else {
                    None
                }
            } else {
                None
            };

            let mut was_edited = false;
            let mut write_decision_label = "approved".to_string();
            let final_content = if let Some(auto_label) = auto_approve_write_decision {
                write_decision_label = auto_label.to_string();
                proposed_content
            } else {
                emit_pulse("awaiting_hitl", &real_path, "Waiting for human Diff approval");

                let req = ApprovalRequest {
                    id: Uuid::new_v4(),
                    session_id: session_id.to_string(),
                    host_alias: summary.host_alias.clone(),
                    environment: summary.environment,
                    client_name: "MCP Client".to_string(),
                    reason: reason.to_string(),
                    payload: ApprovalPayload::FileWrite {
                        path: real_path.clone(),
                        original_content: original.clone(),
                        proposed_content: proposed_content.clone(),
                        use_sudo,
                    },
                    created_at: Utc::now(),
                    rpc_request_id: rpc_id.clone(),
                };

                let decision = match ctx.approval.request_approval(req).await {
                    Ok(d) => d,
                    Err(e) => {
                        emit_pulse("error", &real_path, "Diff approval failed");
                        return tool_text(e.to_string(), true);
                    }
                };

                match decision {
                    ApprovalDecision::Approved => proposed_content,
                    ApprovalDecision::ApprovedWithEdits { modified_value } => {
                        was_edited = true;
                        write_decision_label = "approved_with_edits".to_string();
                        modified_value
                    }
                    ApprovalDecision::Rejected { reason: why } => {
                        emit_pulse("rejected", &real_path, &why);
                        let _ = ctx
                            .audit
                            .record(AuditEvent {
                                id: Uuid::new_v4(),
                                timestamp: Utc::now(),
                                session_id: session_id.to_string(),
                                host_alias: summary.host_alias,
                                environment: summary.environment,
                                actor: ActorOrigin::McpClient {
                                    client_name: "mcp".into(),
                                },
                                action: "mcp_write".into(),
                                target: Some(real_path),
                                decision: format!("rejected: {why}"),
                                exit_code: None,
                                summary: Some(reason.to_string()),
                            })
                            .await;
                        return tool_text(format!("Rejected by human operator: {why}"), true);
                    }
                    ApprovalDecision::TimedOut => {
                        emit_pulse("error", &real_path, "Diff approval timed out");
                        return tool_text(
                            "Approval request timed out waiting for human response.",
                            true,
                        );
                    }
                }
            };

            // Refresh live session after HITL wait (picks up manual UI reconnects or auto-reconnects if dropped)
            match ensure_live_session_for_mcp(ctx, session_id, sess, "before writing approved file").await {
                Ok((fresh, _)) => sess = fresh,
                Err(err_resp) => return err_resp,
            }

            // Post-HITL TOCTOU re-validation: policy, Break-Glass, symlink swap, and remote hash drift
            let post_summary = sess.summary().await;
            let post_base = match ctx.policies.get_profile(&post_summary.policy_id).await {
                Ok(p) => p,
                Err(e) => {
                    emit_pulse("error", &real_path, "Write aborted after approval wait");
                    return tool_text(e.to_string(), true);
                }
            };
            let post_profile = with_host_path_overrides(
                post_base,
                &post_summary.extra_read_paths,
                &post_summary.extra_write_paths,
            );
            let post_bg = post_summary.break_glass_remaining_secs.is_some();
            if !post_profile.mcp_visible
                || post_summary.environment == EnvironmentTier::Locked
                || !matches!(
                    evaluate_path_access(&post_profile, &real_path, post_bg),
                    Ok(PathAccessVerdict::ReadWrite)
                )
            {
                emit_pulse("error", &real_path, "Write aborted after approval wait");
                return tool_text(
                    "Write aborted: session policy or Break-Glass state changed during approval wait.",
                    true,
                );
            }
            if sess.client.is_symlink(&real_path).await {
                emit_pulse("error", &real_path, "Write aborted after approval wait");
                return tool_text(
                    format!("Write aborted: `{real_path}` became a symbolic link during approval wait."),
                    true,
                );
            }

            let sudo_pw = sess.sudo_cache.get();
            if existed_before {
                let current_hash_res = match sess.client.read_file_safe(&real_path, 512 * 1024).await {
                    Ok(cur) if cur.truncated => Err("file grew beyond 512 KB during approval wait".to_string()),
                    Ok(cur) => Ok(cur.sha256),
                    Err(SshError::PermissionDenied(_)) if use_sudo && !post_summary.sftp_only => {
                        let cat_cmd = format!("head -c 524289 -- {}", posix_shell_escape(&real_path));
                        match sess
                            .client
                            .exec_elevated(
                                &cat_cmd,
                                None,
                                sudo_pw.as_deref().map(|s| s.as_str()),
                                15,
                            )
                            .await
                        {
                            Ok(er) if er.exit_code == 0 && er.stdout.len() <= 512 * 1024 => {
                                Ok(sha256_hex(er.stdout.as_bytes()))
                            }
                            Ok(er) if er.exit_code == 0 => {
                                Err("file grew beyond 512 KB during approval wait".to_string())
                            }
                            Ok(er) => Err(format!("elevated hash check failed (exit {})", er.exit_code)),
                            Err(e) => Err(e.to_string()),
                        }
                    }
                    Err(e) => Err(e.to_string()),
                };
                match current_hash_res {
                    Ok(cur_h) if cur_h == original_sha256 => {}
                    Ok(_) => {
                        emit_pulse("error", &real_path, "Write aborted (TOCTOU conflict)");
                        return tool_text(
                            format!(
                                "Write aborted (TOCTOU conflict): `{real_path}` was modified externally while waiting for approval. Re-read the file and propose again."
                            ),
                            true,
                        );
                    }
                    Err(detail) => {
                        // Fail-closed: never proceed with a write when post-HITL integrity verification fails
                        emit_pulse("error", &real_path, "Write aborted (TOCTOU verification failed)");
                        return tool_text(
                            format!(
                                "Write aborted (TOCTOU verification failed): could not verify `{real_path}` before writing ({detail})."
                            ),
                            true,
                        );
                    }
                }
            } else {
                // Fail-closed for new-file creation: abort if the file was created while waiting for approval
                match sess.client.read_file_safe(&real_path, 64).await {
                    Ok(_) | Err(SshError::PermissionDenied(_)) => {
                        emit_pulse("error", &real_path, "Write aborted (TOCTOU conflict)");
                        return tool_text(
                            format!(
                                "Write aborted (TOCTOU conflict): `{real_path}` did not exist before approval but was created while waiting. Re-read and propose again."
                            ),
                            true,
                        );
                    }
                    Err(e) => {
                        let low = e.to_string().to_lowercase();
                        if !low.contains("no such file") && !low.contains("not found") {
                            emit_pulse("error", &real_path, "Write aborted (TOCTOU verification failed)");
                            return tool_text(
                                format!(
                                    "Write aborted (TOCTOU verification failed): could not confirm `{real_path}` is still absent ({e})."
                                ),
                                true,
                            );
                        }
                    }
                }
            }

            let snap = ctx
                .snapshots
                .create_snapshot(&post_summary.host_alias, &real_path, &original, "mcp")
                .ok();

            emit_pulse("executing", &real_path, "Writing approved file change");
            match sess
                .client
                .write_file_text(
                    &real_path,
                    &final_content,
                    use_sudo,
                    sudo_pw.as_deref().map(|s| s.as_str()),
                )
                .await
            {
                Ok(()) => {
                    emit_pulse(
                        "approved",
                        &real_path,
                        if auto_approve_write_decision.is_some() {
                            "Auto-approved file write (snapshot saved)"
                        } else {
                            "File written with snapshot backup"
                        },
                    );
                    let _ = ctx
                        .audit
                        .record(AuditEvent {
                            id: Uuid::new_v4(),
                            timestamp: Utc::now(),
                            session_id: session_id.to_string(),
                            host_alias: post_summary.host_alias,
                            environment: post_summary.environment,
                            actor: ActorOrigin::McpClient {
                                client_name: "mcp".into(),
                            },
                            action: "mcp_write".into(),
                            target: Some(real_path.clone()),
                            decision: write_decision_label.clone(),
                            exit_code: Some(0),
                            summary: snap.as_ref().map(|s| format!("snapshot={}", s.id)),
                        })
                        .await;
                    tool_text(
                        json!({
                            "saved": true,
                            "path": real_path,
                            "snapshot_id": snap.map(|s| s.id),
                            "modified_by_human": was_edited,
                            "auto_approved": auto_approve_write_decision.is_some(),
                        })
                        .to_string(),
                        false,
                    )
                }
                Err(e) => {
                    report_ssh_tool_error(
                        ctx,
                        &sess,
                        session_id,
                        "mcp_write",
                        Some(&real_path),
                        "while writing file",
                        &e,
                        !e.is_pre_exec_disconnect(),
                    )
                    .await
                }
            }
        }
        "execute_command" => {
            let command = args.get("command").and_then(|v| v.as_str()).unwrap_or("");
            let cwd_raw = args.get("cwd").and_then(|v| v.as_str()).unwrap_or(&summary.cwd);
            let real_cwd = sess.client.canonicalize_path(cwd_raw).await;
            let reason = args
                .get("reason")
                .and_then(|v| v.as_str())
                .unwrap_or("AI requested command execution");
            let use_sudo = args.get("use_sudo").and_then(|v| v.as_bool()).unwrap_or(false);
            let timeout_secs = args
                .get("timeout_secs")
                .and_then(|v| v.as_u64())
                .unwrap_or(EXEC_DEFAULT_TIMEOUT_SECS)
                .clamp(5, EXEC_MAX_TIMEOUT_SECS);
            let max_output_chars = args
                .get("max_output_chars")
                .and_then(|v| v.as_u64())
                .map(|n| (n as usize).clamp(500, 200_000));
            let (env_prefix, env_pairs) = match build_env_prefix(args.get("env")) {
                Ok(v) => v,
                Err(msg) => return tool_text(msg, true),
            };

            if summary.sftp_only {
                return tool_text("Server is in SFTP-only mode; shell command execution is unavailable.", true);
            }

            // Secret Shield on per-call env values (both raw and symlink-canonicalized paths)
            for (_, val) in &env_pairs {
                for candidate in extract_command_path_candidates(val, &real_cwd) {
                    let resolved = sess.client.canonicalize_path(&candidate).await;
                    if is_secret_denied(&profile, &candidate).unwrap_or(false)
                        || is_secret_denied(&profile, &resolved).unwrap_or(false)
                    {
                        emit_pulse("blocked_secret", command, "Blocked env value referencing Secret Shield file");
                        return tool_text(
                            format!("Blocked by Secret Shield: env value references protected path `{val}`."),
                            true,
                        );
                    }
                }
            }

            // Secret Shield check on cwd AND every token (including flag=path) in the command!
            if is_secret_denied(&profile, &real_cwd).unwrap_or(false) {
                emit_pulse("blocked_secret", &real_cwd, "Blocked cwd by Secret Shield");
                return tool_text(format!("Blocked by Secret Shield: cwd `{cwd_raw}` is protected."), true);
            }
            let cmd_tokens = extract_command_tokens(command);
            for tok in cmd_tokens.iter().skip(1) {
                for candidate in extract_command_path_candidates(tok, &real_cwd) {
                    let resolved = sess.client.canonicalize_path(&candidate).await;
                    if is_secret_denied(&profile, &candidate).unwrap_or(false)
                        || is_secret_denied(&profile, &resolved).unwrap_or(false)
                    {
                        emit_pulse("blocked_secret", command, "Blocked command referencing Secret Shield file");
                        let _ = ctx
                            .audit
                            .record(AuditEvent {
                                id: Uuid::new_v4(),
                                timestamp: Utc::now(),
                                session_id: session_id.to_string(),
                                host_alias: summary.host_alias,
                                environment: summary.environment,
                                actor: ActorOrigin::McpClient {
                                    client_name: "mcp".into(),
                                },
                                action: "mcp_exec".into(),
                                target: Some(command.to_string()),
                                decision: "blocked_secret_shield".into(),
                                exit_code: None,
                                summary: Some(format!("Command references protected path `{tok}`")),
                            })
                            .await;
                        return tool_text(
                            format!("Blocked by Secret Shield: command references protected path `{tok}`."),
                            true,
                        );
                    }
                }
            }

            let class = classify_command(command, &profile.commands);
            if class.tier == CommandRiskTier::HardBlock {
                emit_pulse("blocked_secret", command, &class.reason);
                let _ = ctx
                    .audit
                    .record(AuditEvent {
                        id: Uuid::new_v4(),
                        timestamp: Utc::now(),
                        session_id: session_id.to_string(),
                        host_alias: summary.host_alias,
                        environment: summary.environment,
                        actor: ActorOrigin::McpClient {
                            client_name: "mcp".into(),
                        },
                        action: "mcp_exec".into(),
                        target: Some(command.to_string()),
                        decision: "hard_blocked".into(),
                        exit_code: None,
                        summary: Some(class.reason.clone()),
                    })
                    .await;
                return tool_text(format!("Command blocked: {}", class.reason), true);
            }

            // Enforce `read_paths` scope on every segment of AutoAllow filesystem observation commands (`ls`, `stat`, `du`, `df`)
            // and always require HITL whenever per-call `env` variables are supplied.
            let has_custom_env = !env_pairs.is_empty();
            let mut needs_hitl = class.tier == CommandRiskTier::RequireHitl || use_sudo || has_custom_env;
            if !needs_hitl {
                'seg_check: for seg in extract_command_segments(command) {
                    let exe = seg
                        .first()
                        .map(|t| t.rsplit('/').next().unwrap_or(t).to_ascii_lowercase())
                        .unwrap_or_default();
                    if matches!(exe.as_str(), "ls" | "stat" | "du" | "df") {
                        let mut path_args: Vec<String> = Vec::new();
                        for tok in seg.iter().skip(1) {
                            if !tok.starts_with('-') {
                                path_args.extend(extract_command_path_candidates(tok, &real_cwd));
                            }
                        }
                        if path_args.is_empty() && matches!(exe.as_str(), "ls" | "stat" | "du") {
                            path_args.push(real_cwd.clone());
                        }
                        for candidate in path_args {
                            let resolved = sess.client.canonicalize_path(&candidate).await;
                            if !matches!(
                                evaluate_path_access(&profile, &resolved, bg_active),
                                Ok(PathAccessVerdict::ReadOnly | PathAccessVerdict::ReadWrite)
                            ) {
                                needs_hitl = true;
                                break 'seg_check;
                            }
                        }
                    }
                }
            }

            let mut final_cmd = command.to_string();
            let mut decision_label = "auto_allowed".to_string();
            let mut was_edited = false;

            // Optional OPEN (`dev`) Fast Auto-Approve for explicitly allowlisted dev commands:
            // NEVER bypasses Secret Shield (already checked above), `hard_block`, `sudo`/`doas`/`su`,
            // non-empty `env`, shell expansions/globs, sub-shell wrappers, interpreters, or commands
            // outside `profile.commands.fast_auto_approve_allow`.
            let invokes_priv = use_sudo || command_invokes_privilege_escalation(&cmd_tokens);
            let fast_auto_blocked =
                has_custom_env || command_blocks_fast_auto_approve(command, &profile.commands).is_some();
            let auto_approve_cmd_decision = if needs_hitl
                && summary.environment == EnvironmentTier::Dev
                && !invokes_priv
                && !fast_auto_blocked
                && class.tier != CommandRiskTier::HardBlock
            {
                if matches!(
                    summary.auto_approve_scope,
                    Some(AutoApproveScope::FilesAndCommands)
                ) {
                    Some("auto_approved_window")
                } else if profile.auto_approve_commands {
                    Some("auto_approved_policy")
                } else {
                    None
                }
            } else {
                None
            };

            if let Some(auto_label) = auto_approve_cmd_decision {
                needs_hitl = false;
                decision_label = auto_label.to_string();
            }

            if needs_hitl {
                let is_pure_read_only_hitl = class.is_read_only && !invokes_priv && !has_custom_env;
                if profile.require_break_glass_for_writes && !bg_active {
                    if !is_pure_read_only_hitl {
                        return tool_text(
                            "Server is in STRICT (Read-Only) mode. Ask the human operator to activate a Break-Glass window before running mutating, env-injected, or privileged commands. (Read-only tools like `get_system_health`, `get_docker_overview`, and read-only diagnostic commands work without Break-Glass.)",
                            true,
                        );
                    }
                    // Enforce `read_paths` scope on ALL read-only file-reading paths (including bare
                    // relative filenames like `cat passwd` and implicit `cwd` for `ls`/`du`/`find`).
                    for candidate in extract_strict_file_read_paths(command, &real_cwd) {
                        let resolved = sess.client.canonicalize_path(&candidate).await;
                        if !matches!(
                            evaluate_path_access(&profile, &resolved, false),
                            Ok(PathAccessVerdict::ReadOnly | PathAccessVerdict::ReadWrite)
                        ) {
                            return tool_text(
                                format!(
                                    "Path `{candidate}` (resolved `{resolved}`) is outside STRICT read scope (`read_paths`). Add the path to host read scope or activate a Break-Glass window."
                                ),
                                true,
                            );
                        }
                    }
                }

                emit_pulse("awaiting_hitl", command, "Waiting for human command approval");
                let req = ApprovalRequest {
                    id: Uuid::new_v4(),
                    session_id: session_id.to_string(),
                    host_alias: summary.host_alias.clone(),
                    environment: summary.environment,
                    client_name: "MCP Client".to_string(),
                    reason: reason.to_string(),
                    payload: ApprovalPayload::CommandExec {
                        command: command.to_string(),
                        cwd: real_cwd.clone(),
                        use_sudo,
                        risk: if class.tier == CommandRiskTier::AutoAllow {
                            CommandRiskTier::RequireHitl
                        } else {
                            class.tier
                        },
                        env: env_pairs.clone(),
                    },
                    created_at: Utc::now(),
                    rpc_request_id: rpc_id.clone(),
                };

                match ctx.approval.request_approval(req).await {
                    Ok(ApprovalDecision::Approved) => {
                        decision_label = "approved".to_string();
                    }
                    Ok(ApprovalDecision::ApprovedWithEdits { modified_value }) => {
                        final_cmd = modified_value;
                        decision_label = "approved_with_edits".to_string();
                        was_edited = true;
                    }
                    Ok(ApprovalDecision::Rejected { reason: why }) => {
                        emit_pulse("rejected", command, &why);
                        return tool_text(format!("Rejected by human operator: {why}"), true);
                    }
                    Ok(ApprovalDecision::TimedOut) => {
                        emit_pulse("error", command, "Command approval timed out");
                        return tool_text("Approval request timed out.", true);
                    }
                    Err(e) => {
                        emit_pulse("error", command, "Command approval failed");
                        return tool_text(e.to_string(), true);
                    }
                }

                // Refresh live session after HITL wait (picks up manual UI reconnects or auto-reconnects if dropped)
                match ensure_live_session_for_mcp(ctx, session_id, sess, "before running approved command").await {
                    Ok((fresh, _)) => sess = fresh,
                    Err(err_resp) => return err_resp,
                }

                // Re-verify session policy, Break-Glass, and HardBlock rules after HITL wait
                let post_summary = sess.summary().await;
                let post_base = match ctx.policies.get_profile(&post_summary.policy_id).await {
                    Ok(p) => p,
                    Err(e) => {
                        emit_pulse("error", &final_cmd, "Command aborted after approval wait");
                        return tool_text(e.to_string(), true);
                    }
                };
                let post_bg = post_summary.break_glass_remaining_secs.is_some();
                if !post_base.mcp_visible || post_summary.environment == EnvironmentTier::Locked {
                    emit_pulse("blocked_secret", &final_cmd, "Command aborted after approval wait");
                    return tool_text("Command aborted: session became HUMAN-ONLY during approval wait.", true);
                }
                let post_class = classify_command(&final_cmd, &post_base.commands);
                if post_class.tier == CommandRiskTier::HardBlock {
                    emit_pulse("blocked_secret", &final_cmd, "Command aborted after approval wait");
                    return tool_text("Command aborted: edited command violates policy hard_block.", true);
                }
                let post_tokens = extract_command_tokens(&final_cmd);
                let post_invokes_priv =
                    use_sudo || command_invokes_privilege_escalation(&post_tokens);
                let post_pure_read_only =
                    post_class.is_read_only && !post_invokes_priv && !has_custom_env;
                let post_auto_allowed =
                    post_class.tier == CommandRiskTier::AutoAllow && !has_custom_env && !post_invokes_priv;
                if post_base.require_break_glass_for_writes
                    && !post_bg
                    && !post_auto_allowed
                    && !post_pure_read_only
                {
                    emit_pulse("blocked_secret", &final_cmd, "Command aborted after approval wait");
                    return tool_text(
                        "Command aborted: Break-Glass window expired or was revoked during approval wait.",
                        true,
                    );
                }
            }

            emit_pulse(
                "executing",
                &final_cmd,
                if decision_label == "auto_allowed" {
                    "AI running command"
                } else {
                    "Running approved command"
                },
            );

            let run_cmd_once = |client: &Arc<crate::ssh::client::SshClient>, sudo_pw: Option<String>| {
                let final_cmd_owned = format!("{env_prefix}{final_cmd}");
                let real_cwd_owned = real_cwd.clone();
                let client = client.clone();
                async move {
                    if use_sudo {
                        client
                            .exec_elevated(
                                &final_cmd_owned,
                                Some(&real_cwd_owned),
                                sudo_pw.as_deref(),
                                timeout_secs,
                            )
                            .await
                    } else {
                        client
                            .exec(&final_cmd_owned, Some(&real_cwd_owned), timeout_secs)
                            .await
                    }
                }
            };

            let sudo_pw_initial = sess.sudo_cache.get().map(|s| s.to_string());
            let exec_res = match run_cmd_once(&sess.client, sudo_pw_initial).await {
                Ok(res) => Ok(res),
                // ONLY auto-reconnect & retry execute_command when the transport died *before*
                // the remote command was dispatched (zero risk of double-executing a mutation!).
                Err(e) if e.is_pre_exec_disconnect() => {
                    match try_recover_transport_once(ctx, session_id, &sess, "execute_command").await {
                        Ok(fresh) => {
                            sess = fresh;
                            let sudo_pw_retry = sess.sudo_cache.get().map(|s| s.to_string());
                            run_cmd_once(&sess.client, sudo_pw_retry).await
                        }
                        Err(reconn_err) => Err(reconn_err),
                    }
                }
                Err(e) => Err(e),
            };

            match exec_res {
                Ok(res) => {
                    emit_pulse(
                        "approved",
                        &final_cmd,
                        &format!("Command finished (exit {})", res.exit_code),
                    );
                    let (stdout, _) = ctx.redactor.redact(&res.stdout);
                    let (stderr, _) = ctx.redactor.redact(&res.stderr);
                    let (stdout, stdout_trunc) = head_tail_truncate(&stdout, max_output_chars);
                    let (stderr, stderr_trunc) = head_tail_truncate(&stderr, max_output_chars);
                    let exec_summary = if reason.trim().is_empty() {
                        format!("{}ms", res.duration_ms)
                    } else {
                        format!("{} ({}ms)", reason.trim(), res.duration_ms)
                    };
                    let _ = ctx
                        .audit
                        .record(AuditEvent {
                            id: Uuid::new_v4(),
                            timestamp: Utc::now(),
                            session_id: session_id.to_string(),
                            host_alias: summary.host_alias,
                            environment: summary.environment,
                            actor: ActorOrigin::McpClient {
                                client_name: "mcp".into(),
                            },
                            action: "mcp_exec".into(),
                            target: Some(final_cmd.clone()),
                            decision: decision_label.clone(),
                            exit_code: Some(res.exit_code),
                            summary: Some(exec_summary),
                        })
                        .await;
                    let mut payload = json!({
                        "exit_code": res.exit_code,
                        "duration_ms": res.duration_ms,
                        "stdout": stdout,
                        "stderr": stderr,
                        "policy_decision": decision_label,
                        "modified_by_human": was_edited,
                    });
                    // Only echo the command back when the human edited it (saves tokens on heredocs)
                    if was_edited {
                        payload["executed_command"] = json!(final_cmd);
                    }
                    if stdout_trunc || stderr_trunc {
                        payload["output_truncated"] = json!(true);
                    }
                    tool_text(payload.to_string(), res.exit_code != 0)
                }
                Err(SshError::Timeout {
                    secs,
                    partial_stdout,
                    partial_stderr,
                }) => {
                    emit_pulse(
                        "error",
                        &final_cmd,
                        &format!("Command timed out after {secs}s (partial output returned)"),
                    );
                    let (stdout, _) = ctx.redactor.redact(&partial_stdout);
                    let (stderr, _) = ctx.redactor.redact(&partial_stderr);
                    let (stdout, _) = head_tail_truncate(&stdout, max_output_chars);
                    let (stderr, _) = head_tail_truncate(&stderr, max_output_chars);
                    let timeout_summary = if reason.trim().is_empty() {
                        format!("timeout {secs}s")
                    } else {
                        format!("{} (timeout {secs}s)", reason.trim())
                    };
                    let _ = ctx
                        .audit
                        .record(AuditEvent {
                            id: Uuid::new_v4(),
                            timestamp: Utc::now(),
                            session_id: session_id.to_string(),
                            host_alias: summary.host_alias,
                            environment: summary.environment,
                            actor: ActorOrigin::McpClient {
                                client_name: "mcp".into(),
                            },
                            action: "mcp_exec".into(),
                            target: Some(final_cmd.clone()),
                            decision: format!("{decision_label}:timed_out"),
                            exit_code: None,
                            summary: Some(timeout_summary),
                        })
                        .await;
                    let mut payload = json!({
                        "timed_out": true,
                        "timeout_secs": secs,
                        "exit_code": Value::Null,
                        "partial_stdout": stdout,
                        "partial_stderr": stderr,
                        "policy_decision": decision_label,
                        "note": format!(
                            "WizSSH stopped waiting after {secs}s and closed the exec channel. The remote process was NOT explicitly killed: earlier steps in a `&&` chain may already have completed and the process may still be running. Check remote state before retrying, or pass a larger `timeout_secs` (max {EXEC_MAX_TIMEOUT_SECS})."
                        ),
                    });
                    if was_edited {
                        payload["executed_command"] = json!(final_cmd);
                    }
                    tool_text(payload.to_string(), true)
                }
                Err(e) => {
                    report_ssh_tool_error(
                        ctx,
                        &sess,
                        session_id,
                        "mcp_exec",
                        Some(&final_cmd),
                        "while executing command",
                        &e,
                        !e.is_pre_exec_disconnect(),
                    )
                    .await
                }
            }
        }
        "list_snapshots" => {
            let raw_path = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let real_path = sess.client.canonicalize_path(raw_path).await;
            if matches!(
                evaluate_path_access(&profile, raw_path, bg_active),
                Ok(PathAccessVerdict::SecretBlocked)
            ) || !matches!(
                evaluate_path_access(&profile, &real_path, bg_active),
                Ok(PathAccessVerdict::ReadOnly | PathAccessVerdict::ReadWrite)
            ) {
                return tool_text(
                    format!("Snapshots for `{raw_path}` are blocked by policy / Secret Shield."),
                    true,
                );
            }
            match ctx.snapshots.list_for_file(&summary.host_alias, &real_path, 20) {
                Ok(snaps) => tool_text(serde_json::to_string_pretty(&snaps).unwrap_or_default(), false),
                Err(e) => tool_text(e.to_string(), true),
            }
        }
        "rollback_file" => {
            let snap_id = args.get("snapshot_id").and_then(|v| v.as_str()).unwrap_or("");
            let reason = args
                .get("reason")
                .and_then(|v| v.as_str())
                .unwrap_or("Rollback file to previous snapshot");
            let use_sudo = args.get("use_sudo").and_then(|v| v.as_bool()).unwrap_or(false);
            let snap = match ctx.snapshots.get_snapshot(snap_id) {
                Ok(s) => s,
                Err(e) => return tool_text(e.to_string(), true),
            };

            // Enforce host boundary: cannot apply a snapshot from another host
            if snap.meta.host_alias != summary.host_alias {
                return tool_text(
                    format!(
                        "Snapshot `{snap_id}` belongs to host `{}`, not `{}`.",
                        snap.meta.host_alias, summary.host_alias
                    ),
                    true,
                );
            }

            let real_path = sess.client.canonicalize_path(&snap.meta.remote_path).await;
            match evaluate_path_access(&profile, &real_path, bg_active) {
                Ok(PathAccessVerdict::ReadWrite) => {}
                Ok(PathAccessVerdict::ReadOnly)
                    if profile.require_break_glass_for_writes && !bg_active =>
                {
                    return tool_text(
                        "Server is in STRICT (Read-Only) mode. Activate a Break-Glass window before rolling back files via MCP.",
                        true,
                    );
                }
                _ => {
                    return tool_text(
                        format!("Rollback denied by policy for `{real_path}`."),
                        true,
                    );
                }
            }
            if sess.client.is_symlink(&real_path).await {
                return tool_text(
                    format!("Refusing to rollback through symbolic link `{real_path}`."),
                    true,
                );
            }

            let (current, rollback_existed, rollback_original_sha256) = match sess
                .client
                .read_file_safe(&real_path, 512 * 1024)
                .await
            {
                Ok(r) if r.is_binary => {
                    return tool_text(
                        format!("Refusing to rollback binary file `{real_path}`."),
                        true,
                    );
                }
                Ok(r) if r.truncated => {
                    return tool_text(
                        format!(
                            "Refusing to rollback `{real_path}`: current file exceeds 512 KB ({} bytes).",
                            r.total_bytes
                        ),
                        true,
                    );
                }
                Ok(r) => (r.content, true, r.sha256),
                Err(SshError::PermissionDenied(_)) => {
                    return tool_text(
                        format!(
                            "Permission denied reading `{real_path}` over SFTP before rollback. Pre-HITL elevated reads are blocked by security policy."
                        ),
                        true,
                    );
                }
                Err(e) => {
                    if e.is_transport_error() || sess.client.is_closed() {
                        return report_ssh_tool_error(
                            ctx,
                            &sess,
                            session_id,
                            "mcp_rollback",
                            Some(&real_path),
                            "while reading file before rollback",
                            &e,
                            false,
                        )
                        .await;
                    }
                    let low = e.to_string().to_lowercase();
                    if low.contains("no such file") || low.contains("not found") {
                        (String::new(), false, String::new())
                    } else {
                        return tool_text(format!("Failed to read `{real_path}` before rollback: {e}"), true);
                    }
                }
            };

            let req = ApprovalRequest {
                id: Uuid::new_v4(),
                session_id: session_id.to_string(),
                host_alias: summary.host_alias.clone(),
                environment: summary.environment,
                client_name: "MCP Client".to_string(),
                reason: reason.to_string(),
                payload: ApprovalPayload::FileWrite {
                    path: real_path.clone(),
                    original_content: current,
                    proposed_content: snap.content.clone(),
                    use_sudo,
                },
                created_at: Utc::now(),
                rpc_request_id: rpc_id.clone(),
            };

            emit_pulse("awaiting_hitl", &real_path, "Waiting for human rollback approval");
            let (content_to_write, decision_label, edited_suffix) = match ctx.approval.request_approval(req).await {
                Ok(ApprovalDecision::Approved) => (snap.content.clone(), format!("restored:{snap_id}"), ""),
                Ok(ApprovalDecision::ApprovedWithEdits { modified_value }) => (
                    modified_value,
                    format!("restored_edited:{snap_id}"),
                    " (with human edits)",
                ),
                Ok(ApprovalDecision::Rejected { reason: why }) => {
                    emit_pulse("rejected", &real_path, &why);
                    return tool_text(format!("Rollback rejected: {why}"), true);
                }
                _ => {
                    emit_pulse("error", &real_path, "Rollback approval timed out");
                    return tool_text("Rollback cancelled or timed out.", true);
                }
            };

            match ensure_live_session_for_mcp(ctx, session_id, sess, "before rolling back file").await {
                Ok((fresh, _)) => sess = fresh,
                Err(err_resp) => return err_resp,
            }
            let post_summary = sess.summary().await;
            let post_base = match ctx.policies.get_profile(&post_summary.policy_id).await {
                Ok(p) => p,
                Err(e) => {
                    emit_pulse("error", &real_path, "Rollback aborted after approval wait");
                    return tool_text(e.to_string(), true);
                }
            };
            let post_profile = with_host_path_overrides(
                post_base,
                &post_summary.extra_read_paths,
                &post_summary.extra_write_paths,
            );
            let post_bg = post_summary.break_glass_remaining_secs.is_some();
            if !post_profile.mcp_visible
                || post_summary.environment == EnvironmentTier::Locked
                || !matches!(
                    evaluate_path_access(&post_profile, &real_path, post_bg),
                    Ok(PathAccessVerdict::ReadWrite)
                )
                || sess.client.is_symlink(&real_path).await
            {
                emit_pulse("error", &real_path, "Rollback aborted after approval wait");
                return tool_text(
                    "Rollback aborted: policy, Break-Glass, or symlink state changed during approval wait.",
                    true,
                );
            }

            // Fail-closed post-HITL TOCTOU hash verification for rollback_file
            let sudo_pw = sess.sudo_cache.get();
            if rollback_existed {
                let post_hash_res = match sess.client.read_file_safe(&real_path, 512 * 1024).await {
                    Ok(cur) if cur.truncated => Err("file grew beyond 512 KB during approval wait".to_string()),
                    Ok(cur) => Ok(cur.sha256),
                    Err(SshError::PermissionDenied(_)) if use_sudo && !post_summary.sftp_only => {
                        let cat_cmd = format!("head -c 524289 -- {}", posix_shell_escape(&real_path));
                        match sess
                            .client
                            .exec_elevated(
                                &cat_cmd,
                                None,
                                sudo_pw.as_deref().map(|s| s.as_str()),
                                15,
                            )
                            .await
                        {
                            Ok(er) if er.exit_code == 0 && er.stdout.len() <= 512 * 1024 => {
                                Ok(sha256_hex(er.stdout.as_bytes()))
                            }
                            Ok(er) if er.exit_code == 0 => {
                                Err("file grew beyond 512 KB during approval wait".to_string())
                            }
                            Ok(er) => Err(format!("elevated hash check failed (exit {})", er.exit_code)),
                            Err(e) => Err(e.to_string()),
                        }
                    }
                    Err(e) => Err(e.to_string()),
                };
                match post_hash_res {
                    Ok(cur_h) if cur_h == rollback_original_sha256 => {}
                    Ok(_) => {
                        emit_pulse("error", &real_path, "Rollback aborted (TOCTOU conflict)");
                        return tool_text(
                            format!(
                                "Rollback aborted (TOCTOU conflict): `{real_path}` was modified externally while waiting for approval. Re-read and retry rollback."
                            ),
                            true,
                        );
                    }
                    Err(detail) => {
                        emit_pulse("error", &real_path, "Rollback aborted (TOCTOU verification failed)");
                        return tool_text(
                            format!(
                                "Rollback aborted (TOCTOU verification failed): could not verify `{real_path}` before restoring ({detail})."
                            ),
                            true,
                        );
                    }
                }
            } else {
                match sess.client.read_file_safe(&real_path, 64).await {
                    Ok(_) | Err(SshError::PermissionDenied(_)) => {
                        emit_pulse("error", &real_path, "Rollback aborted (TOCTOU conflict)");
                        return tool_text(
                            format!(
                                "Rollback aborted (TOCTOU conflict): `{real_path}` was created externally while waiting for approval."
                            ),
                            true,
                        );
                    }
                    Err(e) => {
                        let low = e.to_string().to_lowercase();
                        if !low.contains("no such file") && !low.contains("not found") {
                            emit_pulse("error", &real_path, "Rollback aborted (TOCTOU verification failed)");
                            return tool_text(
                                format!(
                                    "Rollback aborted (TOCTOU verification failed): could not confirm `{real_path}` is still absent ({e})."
                                ),
                                true,
                            );
                        }
                    }
                }
            }

            emit_pulse("executing", &real_path, "Rolling back file to snapshot");
            match sess
                .client
                .write_file_text(
                    &real_path,
                    &content_to_write,
                    use_sudo,
                    sudo_pw.as_deref().map(|s| s.as_str()),
                )
                .await
            {
                Ok(()) => {
                    emit_pulse("approved", &real_path, "File rolled back to snapshot");
                    let _ = ctx
                        .audit
                        .record(AuditEvent {
                            id: Uuid::new_v4(),
                            timestamp: Utc::now(),
                            session_id: session_id.to_string(),
                            host_alias: post_summary.host_alias,
                            environment: post_summary.environment,
                            actor: ActorOrigin::McpClient {
                                client_name: "mcp".into(),
                            },
                            action: "mcp_rollback".into(),
                            target: Some(real_path.clone()),
                            decision: decision_label,
                            exit_code: Some(0),
                            summary: None,
                        })
                        .await;
                    tool_text(
                        format!("Rolled back `{real_path}` to snapshot `{snap_id}`{edited_suffix}."),
                        false,
                    )
                }
                Err(e) => {
                    report_ssh_tool_error(
                        ctx,
                        &sess,
                        session_id,
                        "mcp_rollback",
                        Some(&real_path),
                        "while rolling back file",
                        &e,
                        !e.is_pre_exec_disconnect(),
                    )
                    .await
                }
            }
        }
        "get_system_health" => {
            if summary.sftp_only {
                return tool_text("System health inspection is unavailable in SFTP-only mode.", true);
            }
            let refresh = args.get("refresh").and_then(|v| v.as_bool()).unwrap_or(true);
            let cached = if !refresh {
                sess.cached_health.read().await.clone()
            } else {
                None
            };
            let report = if let Some(r) = cached {
                r
            } else {
                emit_pulse("reading", &summary.host_alias, "AI inspecting system health & triage");
                let health_res = match collect_system_health(&sess.client).await {
                    Ok(r) => Ok(r),
                    Err(e) if e.is_transport_error() || sess.client.is_closed() => {
                        match try_recover_transport_once(ctx, session_id, &sess, "get_system_health").await {
                            Ok(fresh) => {
                                sess = fresh;
                                collect_system_health(&sess.client).await
                            }
                            Err(reconn_err) => Err(reconn_err),
                        }
                    }
                    Err(e) => Err(e),
                };
                match health_res {
                    Ok(r) => {
                        *sess.cached_health.write().await = Some(r.clone());
                        r
                    }
                    Err(e) => {
                        return report_ssh_tool_error(
                            ctx,
                            &sess,
                            session_id,
                            "mcp_get_system_health",
                            None,
                            "while collecting system health",
                            &e,
                            false,
                        )
                        .await;
                    }
                }
            };
            let _ = ctx
                .audit
                .record(AuditEvent {
                    id: Uuid::new_v4(),
                    timestamp: Utc::now(),
                    session_id: session_id.to_string(),
                    host_alias: summary.host_alias,
                    environment: summary.environment,
                    actor: ActorOrigin::McpClient {
                        client_name: "mcp".into(),
                    },
                    action: "mcp_get_system_health".into(),
                    target: None,
                    decision: "allowed:read_only".into(),
                    exit_code: Some(0),
                    summary: Some(format!("{} alert(s)", report.alerts.len())),
                })
                .await;
            tool_text(
                serde_json::to_string_pretty(&report).unwrap_or_default(),
                false,
            )
        }
        "get_docker_overview" => {
            if summary.sftp_only {
                return tool_text("Docker inspection is unavailable in SFTP-only mode.", true);
            }
            let compose_filter = args
                .get("compose_project")
                .and_then(|v| v.as_str())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            let only_issues = args
                .get("only_issues")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let use_sudo = args
                .get("use_sudo")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let refresh = args.get("refresh").and_then(|v| v.as_bool()).unwrap_or(true);

            let cached = if !refresh {
                sess.cached_docker.read().await.clone()
            } else {
                None
            };
            let overview = if let Some(ov) = cached {
                ov
            } else {
                emit_pulse("reading", &summary.host_alias, "AI inspecting Docker topology");
                let sudo_pw = sess.sudo_cache.get();
                let docker_res = match detect_and_list_docker(
                    &sess.client,
                    sudo_pw.as_deref().map(|s| s.as_str()),
                    use_sudo,
                )
                .await
                {
                    Ok(ov) => Ok(ov),
                    Err(e) if e.is_transport_error() || sess.client.is_closed() => {
                        match try_recover_transport_once(ctx, session_id, &sess, "get_docker_overview").await {
                            Ok(fresh) => {
                                sess = fresh;
                                let sudo_pw_retry = sess.sudo_cache.get();
                                detect_and_list_docker(
                                    &sess.client,
                                    sudo_pw_retry.as_deref().map(|s| s.as_str()),
                                    use_sudo,
                                )
                                .await
                            }
                            Err(reconn_err) => Err(reconn_err),
                        }
                    }
                    Err(e) => Err(e),
                };
                match docker_res {
                    Ok(ov) => {
                        *sess.cached_docker.write().await = Some(ov.clone());
                        ov
                    }
                    Err(e) => {
                        return report_ssh_tool_error(
                            ctx,
                            &sess,
                            session_id,
                            "mcp_get_docker_overview",
                            compose_filter.as_deref(),
                            "while inspecting Docker overview",
                            &e,
                            false,
                        )
                        .await;
                    }
                }
            };

            let mut stack_counts: HashMap<String, (usize, usize)> = HashMap::new();
            for c in &overview.containers {
                let stack_name = c
                    .compose_project
                    .clone()
                    .unwrap_or_else(|| "Standalone".to_string());
                let entry = stack_counts.entry(stack_name).or_insert((0, 0));
                entry.0 += 1;
                if !c.state.eq_ignore_ascii_case("running") || c.is_unhealthy {
                    entry.1 += 1;
                }
            }
            let mut compose_projects: Vec<Value> = stack_counts
                .into_iter()
                .map(|(name, (count, issue_count))| {
                    json!({
                        "name": name,
                        "count": count,
                        "issue_count": issue_count,
                    })
                })
                .collect();
            compose_projects.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));

            let filtered_containers: Vec<_> = overview
                .containers
                .iter()
                .filter(|c| {
                    if let Some(ref proj) = compose_filter {
                        let c_proj = c
                            .compose_project
                            .as_deref()
                            .unwrap_or("Standalone")
                            .to_ascii_lowercase();
                        if &c_proj != proj {
                            return false;
                        }
                    }
                    if only_issues
                        && c.state.eq_ignore_ascii_case("running")
                        && !c.is_unhealthy
                    {
                        return false;
                    }
                    true
                })
                .cloned()
                .collect();

            let _ = ctx
                .audit
                .record(AuditEvent {
                    id: Uuid::new_v4(),
                    timestamp: Utc::now(),
                    session_id: session_id.to_string(),
                    host_alias: summary.host_alias,
                    environment: summary.environment,
                    actor: ActorOrigin::McpClient {
                        client_name: "mcp".into(),
                    },
                    action: "mcp_get_docker_overview".into(),
                    target: compose_filter.clone(),
                    decision: "allowed:read_only".into(),
                    exit_code: Some(0),
                    summary: Some(format!("{} container(s) returned", filtered_containers.len())),
                })
                .await;

            let result = json!({
                "mode": overview.mode,
                "docker_version": overview.docker_version,
                "total_containers": overview.containers.len(),
                "running_count": overview.running_count,
                "stopped_count": overview.stopped_count,
                "issue_count": overview.issue_count,
                "used_sudo": overview.used_sudo,
                "compose_projects": compose_projects,
                "containers": filtered_containers,
            });
            tool_text(
                serde_json::to_string_pretty(&result).unwrap_or_default(),
                false,
            )
        }
        "docker_inspect_safe" => {
            if summary.sftp_only {
                return tool_text("Docker inspection is unavailable in SFTP-only mode.", true);
            }
            let container = args.get("container").and_then(|v| v.as_str()).unwrap_or("");
            let use_sudo = args.get("use_sudo").and_then(|v| v.as_bool()).unwrap_or(false);
            let valid = match validate_container_ref(container) {
                Ok(v) => v.to_string(),
                Err(e) => return tool_text(e, true),
            };
            emit_pulse("reading", &valid, "AI safely inspecting Docker container");
            let sudo_pw = sess.sudo_cache.get();
            let inspect_res = match inspect_container_safe(
                &sess.client,
                &valid,
                sudo_pw.as_deref().map(|s| s.as_str()),
                use_sudo,
            )
            .await
            {
                Ok(val) => Ok(val),
                Err(e) if e.is_transport_error() || sess.client.is_closed() => {
                    match try_recover_transport_once(ctx, session_id, &sess, "docker_inspect_safe").await {
                        Ok(fresh) => {
                            sess = fresh;
                            let sudo_pw_retry = sess.sudo_cache.get();
                            inspect_container_safe(
                                &sess.client,
                                &valid,
                                sudo_pw_retry.as_deref().map(|s| s.as_str()),
                                use_sudo,
                            )
                            .await
                        }
                        Err(reconn_err) => Err(reconn_err),
                    }
                }
                Err(e) => Err(e),
            };
            match inspect_res {
                Ok(val) => {
                    let _ = ctx
                        .audit
                        .record(AuditEvent {
                            id: Uuid::new_v4(),
                            timestamp: Utc::now(),
                            session_id: session_id.to_string(),
                            host_alias: summary.host_alias,
                            environment: summary.environment,
                            actor: ActorOrigin::McpClient {
                                client_name: "mcp".into(),
                            },
                            action: "mcp_docker_inspect_safe".into(),
                            target: Some(valid),
                            decision: "allowed:read_only".into(),
                            exit_code: Some(0),
                            summary: None,
                        })
                        .await;
                    tool_text(
                        serde_json::to_string_pretty(&val).unwrap_or_default(),
                        false,
                    )
                }
                Err(e) => {
                    report_ssh_tool_error(
                        ctx,
                        &sess,
                        session_id,
                        "mcp_docker_inspect_safe",
                        Some(&valid),
                        "while inspecting Docker container",
                        &e,
                        false,
                    )
                    .await
                }
            }
        }
        "get_docker_stats" => {
            if summary.sftp_only {
                return tool_text("Docker stats are unavailable in SFTP-only mode.", true);
            }
            let container = args
                .get("container")
                .and_then(|v| v.as_str())
                .map(|s| s.trim())
                .filter(|s| !s.is_empty());
            let use_sudo = args.get("use_sudo").and_then(|v| v.as_bool()).unwrap_or(false);
            emit_pulse(
                "reading",
                container.unwrap_or(&summary.host_alias),
                "AI capturing live Docker container stats",
            );
            let sudo_pw = sess.sudo_cache.get();
            let stats_res = match collect_docker_stats(
                &sess.client,
                container,
                sudo_pw.as_deref().map(|s| s.as_str()),
                use_sudo,
            )
            .await
            {
                Ok(stats) => Ok(stats),
                Err(e) if e.is_transport_error() || sess.client.is_closed() => {
                    match try_recover_transport_once(ctx, session_id, &sess, "get_docker_stats").await {
                        Ok(fresh) => {
                            sess = fresh;
                            let sudo_pw_retry = sess.sudo_cache.get();
                            collect_docker_stats(
                                &sess.client,
                                container,
                                sudo_pw_retry.as_deref().map(|s| s.as_str()),
                                use_sudo,
                            )
                            .await
                        }
                        Err(reconn_err) => Err(reconn_err),
                    }
                }
                Err(e) => Err(e),
            };
            match stats_res {
                Ok(stats) => {
                    let _ = ctx
                        .audit
                        .record(AuditEvent {
                            id: Uuid::new_v4(),
                            timestamp: Utc::now(),
                            session_id: session_id.to_string(),
                            host_alias: summary.host_alias,
                            environment: summary.environment,
                            actor: ActorOrigin::McpClient {
                                client_name: "mcp".into(),
                            },
                            action: "mcp_get_docker_stats".into(),
                            target: container.map(|s| s.to_string()),
                            decision: "allowed:read_only".into(),
                            exit_code: Some(0),
                            summary: Some(format!("{} container(s)", stats.len())),
                        })
                        .await;
                    tool_text(
                        serde_json::to_string_pretty(&stats).unwrap_or_default(),
                        false,
                    )
                }
                Err(e) => {
                    report_ssh_tool_error(
                        ctx,
                        &sess,
                        session_id,
                        "mcp_get_docker_stats",
                        container,
                        "while capturing Docker stats",
                        &e,
                        false,
                    )
                    .await
                }
            }
        }
        "get_service_status" => {
            if summary.sftp_only {
                return tool_text("Systemd inspection is unavailable in SFTP-only mode.", true);
            }
            let unit = args
                .get("unit")
                .and_then(|v| v.as_str())
                .map(|s| s.trim())
                .filter(|s| !s.is_empty());
            let include_timers = args
                .get("include_timers")
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            emit_pulse(
                "reading",
                unit.unwrap_or("systemd"),
                "AI inspecting systemd status & timers",
            );
            let svc_res = match inspect_service_status(&sess.client, unit, include_timers).await {
                Ok(val) => Ok(val),
                Err(e) if e.is_transport_error() || sess.client.is_closed() => {
                    match try_recover_transport_once(ctx, session_id, &sess, "get_service_status").await {
                        Ok(fresh) => {
                            sess = fresh;
                            inspect_service_status(&sess.client, unit, include_timers).await
                        }
                        Err(reconn_err) => Err(reconn_err),
                    }
                }
                Err(e) => Err(e),
            };
            match svc_res {
                Ok(val) => {
                    let _ = ctx
                        .audit
                        .record(AuditEvent {
                            id: Uuid::new_v4(),
                            timestamp: Utc::now(),
                            session_id: session_id.to_string(),
                            host_alias: summary.host_alias,
                            environment: summary.environment,
                            actor: ActorOrigin::McpClient {
                                client_name: "mcp".into(),
                            },
                            action: "mcp_get_service_status".into(),
                            target: unit.map(|s| s.to_string()),
                            decision: "allowed:read_only".into(),
                            exit_code: Some(0),
                            summary: None,
                        })
                        .await;
                    tool_text(
                        serde_json::to_string_pretty(&val).unwrap_or_default(),
                        false,
                    )
                }
                Err(e) => {
                    report_ssh_tool_error(
                        ctx,
                        &sess,
                        session_id,
                        "mcp_get_service_status",
                        unit,
                        "while inspecting systemd status",
                        &e,
                        false,
                    )
                    .await
                }
            }
        }
        "docker_container_action" => {
            if summary.sftp_only {
                return tool_text("Docker actions are unavailable in SFTP-only mode.", true);
            }
            if let Err(msg) = check_ai_mutation_allowed(
                &profile,
                bg_active,
                "running Docker container actions",
            ) {
                return tool_text(msg, true);
            }
            let container = args.get("container").and_then(|v| v.as_str()).unwrap_or("");
            let valid_container = match validate_container_ref(container) {
                Ok(v) => v.to_string(),
                Err(e) => return tool_text(e, true),
            };
            let action_str = args.get("action").and_then(|v| v.as_str()).unwrap_or("");
            let action_enum = match action_str {
                "start" => DockerContainerAction::Start,
                "stop" => DockerContainerAction::Stop,
                "restart" => DockerContainerAction::Restart,
                _ => {
                    return tool_text(
                        format!("Invalid Docker action `{action_str}` (expected start|stop|restart)."),
                        true,
                    );
                }
            };
            let reason = args
                .get("reason")
                .and_then(|v| v.as_str())
                .unwrap_or("AI requested Docker container action");
            let use_sudo = args.get("use_sudo").and_then(|v| v.as_bool()).unwrap_or(false);

            let sudo_pw_pre = sess.sudo_cache.get();
            match detect_and_list_docker(
                &sess.client,
                sudo_pw_pre.as_deref().map(|s| s.as_str()),
                use_sudo,
            )
            .await
            {
                Ok(ov) => match ov.mode {
                    DockerRuntimeMode::Standalone => {}
                    DockerRuntimeMode::Kubernetes { indicator } => {
                        return tool_text(
                            format!("Refused: Kubernetes detected ({indicator}). Standalone Docker mutations are disabled."),
                            true,
                        );
                    }
                    DockerRuntimeMode::Swarm { node_state } => {
                        return tool_text(
                            format!("Refused: Docker Swarm is {node_state}. Standalone container mutations are disabled."),
                            true,
                        );
                    }
                    DockerRuntimeMode::NotInstalled => {
                        return tool_text("Docker is not installed on this host.", true);
                    }
                    DockerRuntimeMode::PermissionDenied { message } => {
                        return tool_text(format!("Docker permission denied: {message}"), true);
                    }
                    DockerRuntimeMode::DaemonUnavailable { message } => {
                        return tool_text(format!("Docker daemon unavailable: {message}"), true);
                    }
                },
                Err(e) => {
                    return report_ssh_tool_error(
                        ctx,
                        &sess,
                        session_id,
                        "mcp_docker_action",
                        Some(&valid_container),
                        "while inspecting Docker runtime before action",
                        &e,
                        false,
                    )
                    .await;
                }
            }

            let cmd_preview = format!("docker {} {}", action_enum.as_subcommand(), valid_container);
            let mut target_action = action_enum;
            let mut target_container = valid_container.clone();
            let mut decision_label = "approved".to_string();

            let auto_approve_docker = if summary.environment == EnvironmentTier::Dev && !use_sudo {
                if matches!(
                    summary.auto_approve_scope,
                    Some(AutoApproveScope::FilesAndCommands)
                ) {
                    Some("auto_approved_window")
                } else if profile.auto_approve_commands {
                    Some("auto_approved_policy")
                } else {
                    None
                }
            } else {
                None
            };

            if let Some(auto_label) = auto_approve_docker {
                decision_label = auto_label.to_string();
            } else {
                emit_pulse(
                    "awaiting_hitl",
                    &cmd_preview,
                    "Waiting for human approval of Docker action",
                );
                let req = ApprovalRequest {
                    id: Uuid::new_v4(),
                    session_id: session_id.to_string(),
                    host_alias: summary.host_alias.clone(),
                    environment: summary.environment,
                    client_name: "MCP Client".to_string(),
                    reason: reason.to_string(),
                    payload: ApprovalPayload::CommandExec {
                        command: cmd_preview.clone(),
                        cwd: summary.cwd.clone(),
                        use_sudo,
                        risk: CommandRiskTier::RequireHitl,
                        env: Vec::new(),
                    },
                    created_at: Utc::now(),
                    rpc_request_id: rpc_id.clone(),
                };

                match ctx.approval.request_approval(req).await {
                    Ok(ApprovalDecision::Approved) => {}
                    Ok(ApprovalDecision::ApprovedWithEdits { modified_value }) => {
                        let parts: Vec<&str> = modified_value.split_whitespace().collect();
                        if parts.len() == 3 && parts[0] == "docker" {
                            target_action = match parts[1] {
                                "start" => DockerContainerAction::Start,
                                "stop" => DockerContainerAction::Stop,
                                "restart" => DockerContainerAction::Restart,
                                _ => {
                                    emit_pulse(
                                        "error",
                                        &cmd_preview,
                                        "Edited Docker action is invalid",
                                    );
                                    return tool_text(
                                        "Edited Docker action is invalid (expected `docker <start|stop|restart> <container>`).",
                                        true,
                                    );
                                }
                            };
                            target_container = match validate_container_ref(parts[2]) {
                                Ok(v) => v.to_string(),
                                Err(e) => {
                                    emit_pulse(
                                        "error",
                                        &cmd_preview,
                                        "Edited Docker container is invalid",
                                    );
                                    return tool_text(e, true);
                                }
                            };
                            decision_label = "approved_with_edits".to_string();
                        } else {
                            emit_pulse("error", &cmd_preview, "Edited Docker action is invalid");
                            return tool_text(
                                "Edited command did not match `docker <start|stop|restart> <container>`.",
                                true,
                            );
                        }
                    }
                    Ok(ApprovalDecision::Rejected { reason: why }) => {
                        emit_pulse("rejected", &cmd_preview, &why);
                        return tool_text(format!("Rejected by human operator: {why}"), true);
                    }
                    Ok(ApprovalDecision::TimedOut) => {
                        emit_pulse("error", &cmd_preview, "Docker approval timed out");
                        return tool_text("Approval request timed out.", true);
                    }
                    Err(e) => {
                        emit_pulse("error", &cmd_preview, "Docker approval failed");
                        return tool_text(e.to_string(), true);
                    }
                }
            }

            // Refresh live session after HITL wait (picks up manual UI reconnects or auto-reconnects if dropped)
            match ensure_live_session_for_mcp(ctx, session_id, sess, "before running Docker action").await {
                Ok((fresh, _)) => sess = fresh,
                Err(err_resp) => return err_resp,
            }

            // Post-HITL re-checks (LOCKED / Break-Glass / allow_ai_writes)
            let post_summary = sess.summary().await;
            let post_base = match ctx.policies.get_profile(&post_summary.policy_id).await {
                Ok(p) => p,
                Err(e) => {
                    emit_pulse("error", &cmd_preview, "Docker action aborted after approval wait");
                    return tool_text(e.to_string(), true);
                }
            };
            let post_bg = post_summary.break_glass_remaining_secs.is_some();
            if !post_base.mcp_visible || post_summary.environment == EnvironmentTier::Locked {
                emit_pulse("blocked_secret", &cmd_preview, "Docker action aborted after approval wait");
                return tool_text("Docker action aborted: session became HUMAN-ONLY during approval wait.", true);
            }
            if check_ai_mutation_allowed(&post_base, post_bg, "running Docker container actions")
                .is_err()
            {
                emit_pulse("blocked_secret", &cmd_preview, "Docker action aborted after approval wait");
                return tool_text(
                    "Docker action aborted: policy or Break-Glass state changed during approval wait.",
                    true,
                );
            }

            emit_pulse("executing", &cmd_preview, "Running approved Docker action");
            let sudo_pw = sess.sudo_cache.get();
            match run_container_action(
                &sess.client,
                &target_container,
                target_action,
                sudo_pw.as_deref().map(|s| s.as_str()),
                use_sudo,
            )
            .await
            {
                Ok(res) => {
                    *sess.cached_docker.write().await = None;
                    let executed_cmd = format!(
                        "docker {} {}",
                        target_action.as_subcommand(),
                        target_container
                    );
                    emit_pulse("approved", &executed_cmd, "Docker container action completed");
                    let _ = ctx
                        .audit
                        .record(AuditEvent {
                            id: Uuid::new_v4(),
                            timestamp: Utc::now(),
                            session_id: session_id.to_string(),
                            host_alias: post_summary.host_alias,
                            environment: post_summary.environment,
                            actor: ActorOrigin::McpClient {
                                client_name: "mcp".into(),
                            },
                            action: "mcp_docker_action".into(),
                            target: Some(executed_cmd.clone()),
                            decision: decision_label,
                            exit_code: Some(res.exit_code),
                            summary: Some(reason.to_string()),
                        })
                        .await;
                    let (stdout, _) = ctx.redactor.redact(&res.stdout);
                    let (stderr, _) = ctx.redactor.redact(&res.stderr);
                    tool_text(
                        serde_json::to_string_pretty(&json!({
                            "action": target_action.as_subcommand(),
                            "container": target_container,
                            "exit_code": res.exit_code,
                            "stdout": stdout,
                            "stderr": stderr,
                        }))
                        .unwrap_or_default(),
                        false,
                    )
                }
                Err(e) => {
                    report_ssh_tool_error(
                        ctx,
                        &sess,
                        session_id,
                        "mcp_docker_action",
                        Some(&cmd_preview),
                        "while executing Docker action",
                        &e,
                        !e.is_pre_exec_disconnect(),
                    )
                    .await
                }
            }
        }
        other => tool_text(format!("Unknown tool: {other}"), true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::docker::{DockerContainer, DockerRuntimeMode};
    use crate::monitor::{AlertSeverity, HealthAlert, SystemHealthReport};

    #[test]
    fn tools_list_advertises_read_only_health_and_docker_tools() {
        let val = handle_tools_list();
        let tools = val["tools"].as_array().expect("tools array");
        for ro_name in [
            "get_system_health",
            "get_docker_overview",
            "docker_inspect_safe",
            "get_docker_stats",
            "get_service_status",
        ] {
            let t = tools
                .iter()
                .find(|t| t["name"] == ro_name)
                .unwrap_or_else(|| panic!("{ro_name} missing"));
            assert_eq!(t["annotations"]["readOnlyHint"], json!(true), "{ro_name}");
        }
        let act = tools
            .iter()
            .find(|t| t["name"] == "docker_container_action")
            .expect("docker_container_action present");
        assert_eq!(act["annotations"]["readOnlyHint"], json!(false));
    }

    #[test]
    fn compact_summaries_surface_alerts_and_only_issue_containers() {
        let report = SystemHealthReport {
            os_name: "Rocky Linux 9.6".into(),
            kernel: "Linux 5.14".into(),
            uptime: "up 10d".into(),
            cpu_cores: 16,
            cpu_usage_pct: Some(6.7),
            iowait_pct: Some(0.1),
            cpu_model: "AMD EPYC".into(),
            virtualization: "microsoft".into(),
            ip_addresses: vec!["eth0=192.0.2.10/24".into()],
            timezone: "UTC".into(),
            ntp_synced: Some(true),
            reboot_required: false,
            firewall_status: "inactive".into(),
            load_1m: 1.9,
            load_5m: 1.6,
            load_15m: 1.6,
            mem_used_mb: 70000,
            mem_total_mb: 110000,
            swap_used_mb: 0,
            swap_total_mb: 0,
            logged_in_users: 0,
            zombie_count: 13,
            oom_events_recent: 0,
            mounts: vec![],
            top_processes: vec![],
            failed_services: vec![],
            listening_ports: vec![],
            alerts: vec![HealthAlert {
                severity: AlertSeverity::Warning,
                category: "disk".into(),
                title: "Disk / running low (92%)".into(),
                detail: "16GB left".into(),
            }],
            collected_at_epoch_ms: 1700000000000,
        };
        let hs = compact_health_summary(&report);
        assert_eq!(hs["zombie_count"], json!(13));
        assert_eq!(hs["alerts"].as_array().unwrap().len(), 1);

        let ov = DockerOverview {
            mode: DockerRuntimeMode::Standalone,
            docker_version: Some("29.4.0".into()),
            containers: vec![
                DockerContainer {
                    id: "aaa".into(),
                    name: "healthy-web".into(),
                    image: "nginx".into(),
                    state: "running".into(),
                    status: "Up 2h (healthy)".into(),
                    ports: "".into(),
                    created: "".into(),
                    compose_project: Some("kb".into()),
                    compose_dir: Some("/opt/kb".into()),
                    is_unhealthy: false,
                    networks: vec![],
                    mounts: vec![],
                },
                DockerContainer {
                    id: "bbb".into(),
                    name: "crashed-worker".into(),
                    image: "worker".into(),
                    state: "exited".into(),
                    status: "Exited (1) 5m ago".into(),
                    ports: "".into(),
                    created: "".into(),
                    compose_project: Some("kb".into()),
                    compose_dir: Some("/opt/kb".into()),
                    is_unhealthy: false,
                    networks: vec![],
                    mounts: vec![],
                },
            ],
            running_count: 1,
            stopped_count: 1,
            issue_count: 1,
            used_sudo: false,
        };
        let ds = compact_docker_summary(&ov);
        assert_eq!(ds["total_containers"], json!(2));
        let issues = ds["issue_containers"].as_array().unwrap();
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0]["name"], json!("crashed-worker"));
    }

    #[tokio::test]
    async fn list_available_hosts_hides_locked_and_connect_falls_back_to_dialog() {
        use std::sync::Mutex as StdMutex;
        use crate::audit::SqliteAuditSink;
        use crate::policy::LocalPolicyProvider;
        use crate::security::KnownHostsStore;

        struct MockCreds;
        #[async_trait]
        impl CredentialProvider for MockCreds {
            async fn get_secret(&self, _key: &str) -> CoreResult<Option<String>> {
                Ok(None)
            }
            async fn set_secret(&self, _key: &str, _value: &str) -> CoreResult<()> {
                Ok(())
            }
            async fn delete_secret(&self, _key: &str) -> CoreResult<()> {
                Ok(())
            }
        }

        struct CapturingEmitter {
            opened_dialogs: StdMutex<Vec<OpenConnectDialogEvent>>,
        }
        impl UiEventEmitter for CapturingEmitter {
            fn emit_ai_activity(&self, _event: AiActivityEvent) {}
            fn emit_hitl_request(&self, _prompt: HitlPromptEvent) {}
            fn emit_hitl_resolved(&self, _request_id: Uuid, _status: &str) {}
            fn emit_open_connect_dialog(&self, event: OpenConnectDialogEvent) {
                self.opened_dialogs.lock().unwrap().push(event);
            }
        }

        struct RejectApproval;
        #[async_trait]
        impl ApprovalChannel for RejectApproval {
            async fn request_approval(&self, _req: ApprovalRequest) -> CoreResult<ApprovalDecision> {
                Ok(ApprovalDecision::Rejected {
                    reason: "denied".into(),
                })
            }
        }

        let dir = std::env::temp_dir().join(format!("wizssh_mcp_hosts_{}", Uuid::new_v4()));
        let storage = Arc::new(WorkspaceStorage::open(dir.join("workspace.db")).unwrap());
        storage
            .upsert_host(SavedHostProfile {
                id: "1".into(),
                alias: "dev-box".into(),
                hostname: "10.0.0.1".into(),
                port: 22,
                user: "dev".into(),
                auth_kind: "password".into(),
                key_path: None,
                proxy_jump: None,
                environment: EnvironmentTier::Dev,
                has_saved_secret: false,
                extra_read_paths: vec![],
                extra_write_paths: vec![],
            })
            .unwrap();
        storage
            .upsert_host(SavedHostProfile {
                id: "2".into(),
                alias: "vault-locked".into(),
                hostname: "10.0.0.9".into(),
                port: 22,
                user: "root".into(),
                auth_kind: "ssh_agent".into(),
                key_path: None,
                proxy_jump: None,
                environment: EnvironmentTier::Locked,
                has_saved_secret: false,
                extra_read_paths: vec![],
                extra_write_paths: vec![],
            })
            .unwrap();

        let emitter = Arc::new(CapturingEmitter {
            opened_dialogs: StdMutex::new(vec![]),
        });
        let known_hosts = Arc::new(KnownHostsStore::load(dir.join("known_hosts.json")));
        let ctx = McpContext {
            sessions: Arc::new(SessionManager::new(known_hosts)),
            policies: Arc::new(LocalPolicyProvider::with_builtin_presets().unwrap()),
            audit: Arc::new(SqliteAuditSink::open(dir.join("audit.db")).unwrap()),
            snapshots: Arc::new(SnapshotStore::open(dir.join("snapshots.db")).unwrap()),
            storage,
            credentials: Arc::new(MockCreds),
            approval: Arc::new(RejectApproval),
            redactor: Arc::new(SecretRedactor::new()),
            emitter: emitter.clone(),
            token: Arc::new(RwLock::new("tok".into())),
        };

        // tools/list must advertise host discovery, connect, and reconnect tools
        let tools_val = handle_tools_list();
        let tools = tools_val["tools"].as_array().unwrap();
        assert!(tools.iter().any(|t| t["name"] == "list_available_hosts"));
        assert!(tools.iter().any(|t| t["name"] == "connect_saved_host"));
        assert!(tools.iter().any(|t| t["name"] == "reconnect_session"));

        // LOCKED host must never appear in list_available_hosts
        let list_res = handle_list_available_hosts(&ctx).await;
        let list_text = list_res["content"][0]["text"].as_str().unwrap();
        assert!(list_text.contains("dev-box"));
        assert!(list_text.contains("\"disconnected\""));
        assert!(!list_text.contains("vault-locked"));

        // get_workspace_context must expose active_session_disconnected
        let ws_res = handle_get_workspace_context(&ctx, &json!({})).await;
        let ws_text = ws_res["content"][0]["text"].as_str().unwrap();
        assert!(ws_text.contains("\"active_session_disconnected\""));

        // Disconnect diagnostic messages clearly distinguish pre-exec vs mid-flight drops
        let pre_msg = format_ssh_disconnect_message(
            "dev-box",
            "sess-1",
            "before `execute_command`",
            "connection refused",
            false,
        );
        assert!(pre_msg.contains("automatic reconnect failed"));
        assert!(pre_msg.contains("reconnect_session"));
        let mid_msg = format_ssh_disconnect_message(
            "dev-box",
            "sess-1",
            "while executing command",
            "channel closed",
            true,
        );
        assert!(mid_msg.contains("did not auto-retry"));
        assert!(mid_msg.contains("verify remote state"));

        // Privilege escalation commands must never be auto-approved
        assert!(command_invokes_privilege_escalation(&extract_command_tokens(
            "sudo systemctl restart nginx"
        )));
        assert!(command_invokes_privilege_escalation(&extract_command_tokens(
            "echo hi | /usr/bin/sudo tee /tmp/a"
        )));
        assert!(command_invokes_privilege_escalation(&extract_command_tokens(
            "doas apk add curl"
        )));
        assert!(!command_invokes_privilege_escalation(&extract_command_tokens(
            "docker compose restart api"
        )));

        // Inline script path extraction: blocks real secret paths, does not false-positive on kwargs
        let boto_script = "import os,boto3; s=boto3.client('s3', endpoint_url='http://minio:9000', aws_secret_access_key=os.environ['S3_SECRET_KEY'])";
        let boto_paths = extract_command_path_candidates(boto_script, "/home/dev");
        let dev_prof = crate::policy::builtin_preset_by_id("dev").unwrap();
        assert!(
            boto_paths
                .iter()
                .all(|p| !is_secret_denied(&dev_prof, p).unwrap_or(true)),
            "inline boto3 script should not false-positive Secret Shield: {boto_paths:?}"
        );
        let evil_script = "import os; print(open('/opt/app/.env').read())";
        let evil_paths = extract_command_path_candidates(evil_script, "/home/dev");
        assert!(
            evil_paths
                .iter()
                .any(|p| is_secret_denied(&dev_prof, p).unwrap_or(false)),
            "inline script reading /opt/app/.env must still be blocked"
        );

        // Per-call env validation and head+tail truncation
        let (env_pref, env_pairs) =
            build_env_prefix(Some(&json!({"Z_VAR": "2", "A_VAR": "1"}))).unwrap();
        assert!(env_pref.starts_with("export A_VAR='1'; export Z_VAR='2'; "));
        assert_eq!(
            env_pairs,
            vec![("A_VAR".into(), "1".into()), ("Z_VAR".into(), "2".into())]
        );
        for blocked_var in [
            "LD_PRELOAD",
            "DYLD_FORCE_FLAT_NAMESPACE",
            "PATH",
            "DOCKER_HOST",
            "DOCKER_CONFIG",
            "DOCKER_CONTEXT",
            "GIT_SSH_COMMAND",
            "GIT_EXTERNAL_DIFF",
            "GIT_CONFIG_PARAMETERS",
            "NODE_OPTIONS",
            "PYTHONSTARTUP",
            "PYTHONPATH",
            "PERL5OPT",
            "RUBYOPT",
            "OPENSSL_CONF",
            "PAGER",
            "SYSTEMD_PAGER",
            "BASH_FUNC_myfn",
        ] {
            assert!(
                build_env_prefix(Some(&json!({ blocked_var: "evil" }))).is_err(),
                "expected blocked env var `{blocked_var}`"
            );
        }
        let (cut, was_cut) = head_tail_truncate(&"a".repeat(2000), Some(500));
        assert!(was_cut && cut.contains("truncated 1500 chars"));

        // Non-greedy grep line parser must extract real file path even when content contains `:<digits>:`
        assert_eq!(
            parse_grep_line_path("/opt/app/link_to_env:12:URL=http://u:p@db:5432:99:foo"),
            Some("/opt/app/link_to_env")
        );
        assert_eq!(
            parse_grep_line_path("/opt/app/dir:with:colon/file.conf:42:listen 80;"),
            Some("/opt/app/dir:with:colon/file.conf")
        );

        // /health must enforce loopback Host/Origin headers against DNS rebinding & fingerprinting
        let mut ok_headers = HeaderMap::new();
        ok_headers.insert(axum::http::header::HOST, "127.0.0.1:38471".parse().unwrap());
        assert!(handle_health(ok_headers).await.is_ok());

        let mut bad_host = HeaderMap::new();
        bad_host.insert(axum::http::header::HOST, "evil.example:38471".parse().unwrap());
        assert_eq!(handle_health(bad_host).await.unwrap_err(), StatusCode::FORBIDDEN);

        let mut bad_origin = HeaderMap::new();
        bad_origin.insert(axum::http::header::HOST, "127.0.0.1:38471".parse().unwrap());
        bad_origin.insert(axum::http::header::ORIGIN, "https://evil.example".parse().unwrap());
        assert_eq!(handle_health(bad_origin).await.unwrap_err(), StatusCode::FORBIDDEN);

        // LOCKED host must be rejected consistently
        let locked_res =
            handle_connect_saved_host(&ctx, &json!({"alias": "vault-locked", "reason": "check"}), None)
                .await;
        assert_eq!(locked_res["isError"], json!(true));
        assert!(locked_res["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("not available to MCP"));

        // Password host with no saved Keychain secret must trigger ConnectDialog fallback
        let pw_res =
            handle_connect_saved_host(&ctx, &json!({"alias": "dev-box", "reason": "check"}), None)
                .await;
        assert_eq!(pw_res["isError"], json!(true));
        let opened = emitter.opened_dialogs.lock().unwrap();
        assert_eq!(opened.len(), 1);
        assert_eq!(opened[0].alias, "dev-box");
        assert_eq!(opened[0].failure_kind, "missing_credential");

        drop(opened);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn strict_break_glass_unlocks_docker_mutations_and_protocol_negotiates() {
        let prod = crate::policy::builtin_preset_by_id("prod").unwrap();
        let locked = crate::policy::builtin_preset_by_id("locked").unwrap();
        let staging = crate::policy::builtin_preset_by_id("staging").unwrap();

        // STRICT (`prod`) blocks mutations without Break-Glass, unlocks with Break-Glass
        let err = check_ai_mutation_allowed(&prod, false, "running Docker container actions")
            .expect_err("STRICT without Break-Glass must block mutations");
        assert!(err.contains("STRICT"));
        assert!(check_ai_mutation_allowed(&prod, true, "running Docker container actions").is_ok());

        // HUMAN-ONLY (`locked`) always blocks mutations even if bg_active were true
        assert!(check_ai_mutation_allowed(&locked, false, "running Docker container actions").is_err());
        assert!(check_ai_mutation_allowed(&locked, true, "running Docker container actions").is_err());

        // SCOPED (`staging`) allows HITL-gated mutations without Break-Glass
        assert!(check_ai_mutation_allowed(&staging, false, "running Docker container actions").is_ok());

        // MCP protocol version negotiation
        assert_eq!(
            negotiate_mcp_protocol_version(&json!({"protocolVersion": "2024-11-05"})),
            "2024-11-05"
        );
        assert_eq!(
            negotiate_mcp_protocol_version(&json!({"protocolVersion": "2025-03-26"})),
            "2025-03-26"
        );
        assert_eq!(
            negotiate_mcp_protocol_version(&json!({"protocolVersion": "2025-06-18"})),
            "2025-06-18"
        );
        assert_eq!(
            negotiate_mcp_protocol_version(&json!({})),
            "2025-03-26"
        );
    }
}
