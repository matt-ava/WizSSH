mod handlers;
mod helpers;
mod resources;
mod tools_schema;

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
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{oneshot, Mutex, RwLock};
use uuid::Uuid;

use crate::core::models::{
    ApprovalDecision, ApprovalPayload, ApprovalRequest, EnvironmentTier,
};
use crate::core::traits::{
    ApprovalChannel, AuditSink, CoreError, CoreResult, CredentialProvider, PolicyProvider,
};
use crate::security::{constant_time_eq, SecretRedactor};
use crate::snapshots::{compute_diff, DiffPreview, SnapshotStore};
use crate::ssh::manager::{SessionManager, SessionSummary};
use crate::storage::WorkspaceStorage;

use self::handlers::handle_tools_call;
use self::resources::{handle_resources_list, handle_resources_read};
use self::tools_schema::handle_tools_list;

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
    #[serde(default)]
    pub identity_agent: Option<String>,
    pub proxy_jump: Option<String>,
    #[serde(default)]
    pub proxy_command: Option<String>,
    #[serde(default)]
    pub forward_agent: bool,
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


#[cfg(test)]
mod tests {
    use super::*;
    use super::handlers::{handle_connect_saved_host, handle_get_workspace_context, handle_list_available_hosts};
    use super::helpers::*;
    use super::resources::{compact_docker_summary, compact_health_summary};
    use crate::policy::command_guard::extract_command_tokens;
    use crate::policy::is_secret_denied;
    use crate::storage::SavedHostProfile;
    use crate::docker::{DockerContainer, DockerOverview, DockerRuntimeMode};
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
                identity_agent: None,
                proxy_jump: None,
                proxy_command: None,
                forward_agent: false,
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
                identity_agent: None,
                proxy_jump: None,
                proxy_command: None,
                forward_agent: false,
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

    #[test]
    fn tools_list_matches_mcpb_manifest_parity_and_stays_compact() {
        let tools_val = handle_tools_list();
        let tools = tools_val["tools"].as_array().expect("tools array");
        let server_names: Vec<&str> = tools
            .iter()
            .map(|t| t["name"].as_str().expect("tool name"))
            .collect();
        assert_eq!(server_names.len(), 18);

        // Verify compact description budget (~35% reduction vs v0.2.0's 4440 chars)
        let total_desc_chars: usize = tools
            .iter()
            .map(|t| t["description"].as_str().unwrap_or("").len())
            .sum();
        assert!(
            total_desc_chars < 3000,
            "expected compact tool descriptions (< 3000 chars), got {total_desc_chars}"
        );

        // Enforce 1-to-1 parity with mcpb/manifest.json
        let manifest_path =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../mcpb/manifest.json");
        let manifest: Value =
            serde_json::from_str(&std::fs::read_to_string(manifest_path).unwrap()).unwrap();
        let manifest_names: Vec<&str> = manifest["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(server_names, manifest_names);
    }
}
