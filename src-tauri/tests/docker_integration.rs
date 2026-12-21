use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use uuid::Uuid;

use wizssh_lib::audit::SqliteAuditSink;
use wizssh_lib::core::models::{ApprovalDecision, ApprovalRequest, EnvironmentTier};
use wizssh_lib::core::traits::{ApprovalChannel, CoreResult, CredentialProvider};
use wizssh_lib::mcp::{start_mcp_server, McpContext, NoopUiEmitter};
use wizssh_lib::policy::LocalPolicyProvider;
use wizssh_lib::security::{KnownHostsStore, SecretRedactor};
use wizssh_lib::snapshots::SnapshotStore;
use wizssh_lib::ssh::client::{AuthMethod, SshError};
use wizssh_lib::ssh::manager::SessionManager;
use wizssh_lib::storage::WorkspaceStorage;

fn test_key_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../tests/docker-env/keys/test_ed25519")
}

async fn docker_ssh_available(port: u16) -> bool {
    TcpStream::connect(("127.0.0.1", port)).await.is_ok()
}

struct RecordingAutoApproveChannel {
    captured: std::sync::Mutex<Vec<ApprovalRequest>>,
    mutate_on_next: tokio::sync::Mutex<Option<(Arc<wizssh_lib::ssh::client::SshClient>, String, String)>>,
}

impl RecordingAutoApproveChannel {
    fn new() -> Self {
        Self {
            captured: std::sync::Mutex::new(Vec::new()),
            mutate_on_next: tokio::sync::Mutex::new(None),
        }
    }

    fn take_captured(&self) -> Vec<ApprovalRequest> {
        std::mem::take(&mut *self.captured.lock().unwrap())
    }
}

#[async_trait]
impl ApprovalChannel for RecordingAutoApproveChannel {
    async fn request_approval(&self, request: ApprovalRequest) -> CoreResult<ApprovalDecision> {
        if let Some((client, path, content)) = self.mutate_on_next.lock().await.take() {
            let _ = client.write_file_text(&path, &content, false, None).await;
        }
        self.captured.lock().unwrap().push(request);
        Ok(ApprovalDecision::Approved)
    }
}

async fn mcp_post(port: u16, token: &str, body: Value) -> (u16, Value) {
    let payload = body.to_string();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let req = format!(
        "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw);
    let (headers, resp_body) = text.split_once("\r\n\r\n").unwrap();
    let status: u16 = headers
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let json_val = serde_json::from_str(resp_body.trim()).unwrap_or(Value::Null);
    (status, json_val)
}

#[tokio::test]
async fn integration_ssh_sftp_sudo_and_mcp_against_docker() {
    if !docker_ssh_available(2221).await {
        eprintln!("Skipping Docker integration test: localhost:2221 not running.");
        return;
    }

    let tmp_dir = std::env::temp_dir().join(format!("wizssh_it_{}", Uuid::new_v4()));
    let known_hosts = Arc::new(KnownHostsStore::load(tmp_dir.join("known_hosts.json")));
    let sessions = Arc::new(SessionManager::new(known_hosts.clone()));
    let key_path = test_key_path().to_string_lossy().into_owned();

    // 1. TOFU: first connection without accept_unknown_host_key MUST fail with HostKeyUnknown
    let err = sessions
        .connect(
            "prod-ubuntu".into(),
            "127.0.0.1".into(),
            2221,
            "dev".into(),
            AuthMethod::KeyFile {
                path: key_path.clone(),
                passphrase: None,
                extra_paths: Vec::new(),
                identity_agent: Some("none".into()),
                identities_only: true,
            },
            EnvironmentTier::Prod,
            false,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, SshError::HostKeyUnknown { .. }),
        "expected HostKeyUnknown, got {err:?}"
    );

    // 2. Trust host key (TOFU confirmed) and connect to Ubuntu (PROD)
    let ubuntu_sess = sessions
        .connect(
            "prod-ubuntu".into(),
            "127.0.0.1".into(),
            2221,
            "dev".into(),
            AuthMethod::KeyFile {
                path: key_path.clone(),
                passphrase: None,
                extra_paths: Vec::new(),
                identity_agent: Some("none".into()),
                identities_only: true,
            },
            EnvironmentTier::Prod,
            true,
        )
        .await
        .expect("connect ubuntu");
    assert!(!ubuntu_sess.sftp_only);

    let live_ubuntu = sessions.get(&ubuntu_sess.session_id).await.unwrap();

    // 3. List symlinked nginx directory and verify symlink target resolution
    let entries = live_ubuntu
        .client
        .list_dir("/etc/nginx/sites-enabled")
        .await
        .expect("list sites-enabled");
    let app_link = entries.iter().find(|e| e.name == "app.conf").expect("app.conf symlink");
    assert!(app_link.is_symlink);
    assert_eq!(
        app_link.symlink_target.as_deref(),
        Some("/etc/nginx/sites-available/app.conf")
    );

    // 4. Test direct write to root-owned file fails with PermissionDenied, while sudo write succeeds
    let original_nginx = live_ubuntu
        .client
        .read_file_text("/etc/nginx/sites-available/app.conf", 65536)
        .await
        .expect("read nginx conf");

    let direct_err = live_ubuntu
        .client
        .write_file_text("/etc/nginx/sites-available/app.conf", &original_nginx, false, None)
        .await
        .unwrap_err();
    assert!(
        matches!(direct_err, SshError::PermissionDenied(_)),
        "expected PermissionDenied on root-owned file, got {direct_err:?}"
    );

    let modified_nginx = format!("{original_nginx}# wizssh integration test\n");
    live_ubuntu
        .client
        .write_file_text(
            "/etc/nginx/sites-available/app.conf",
            &modified_nginx,
            true,
            Some("devpass"),
        )
        .await
        .expect("sudo elevated write");

    let read_back = live_ubuntu
        .client
        .read_file_text("/etc/nginx/sites-available/app.conf", 65536)
        .await
        .unwrap();
    assert_eq!(read_back, modified_nginx);

    // Restore original nginx config
    live_ubuntu
        .client
        .write_file_text(
            "/etc/nginx/sites-available/app.conf",
            &original_nginx,
            true,
            Some("devpass"),
        )
        .await
        .expect("restore nginx conf");

    // 4b. Regression test: non-zero exit codes must NEVER be swallowed on ChannelMsg::Eof,
    // wrong sudo passwords must fail loudly, and creating a new file in `/` with sudo must persist.
    let fail_exec = live_ubuntu
        .client
        .exec("exit 42", None, 10)
        .await
        .expect("exec exit 42");
    assert_eq!(fail_exec.exit_code, 42);

    assert!(live_ubuntu.client.verify_sudo_password("wrongpass").await.is_err());
    live_ubuntu
        .client
        .verify_sudo_password("devpass")
        .await
        .expect("valid sudo password");

    let wrong_pw_write = live_ubuntu
        .client
        .write_file_text("/wizssh_root_new.txt", "should fail\n", true, Some("wrongpass"))
        .await;
    assert!(
        wrong_pw_write.is_err(),
        "wrong sudo password must never report fake success"
    );

    live_ubuntu
        .client
        .write_file_text("/wizssh_root_new.txt", "hello root\n", true, Some("devpass"))
        .await
        .expect("create new file in / with sudo");
    let root_entries = live_ubuntu.client.list_dir("/").await.expect("list /");
    assert!(
        root_entries.iter().any(|e| e.name == "wizssh_root_new.txt"),
        "newly created root file must be visible in list_dir('/')"
    );
    let root_content = live_ubuntu
        .client
        .read_file_text("/wizssh_root_new.txt", 4096)
        .await
        .expect("read new root file");
    assert_eq!(root_content, "hello root\n");
    live_ubuntu
        .client
        .remove("/wizssh_root_new.txt", false, true, Some("devpass"))
        .await
        .expect("cleanup new root file");

    // 4b. Test creating `/docker-data` + new file at root `/` with automatic sudo escalation
    let root_mkdir_err = live_ubuntu
        .client
        .mkdir("/docker-data", false, None)
        .await
        .unwrap_err();
    assert!(matches!(root_mkdir_err, SshError::PermissionDenied(_)));

    live_ubuntu
        .client
        .mkdir("/docker-data", true, Some("devpass"))
        .await
        .expect("sudo mkdir /docker-data");

    live_ubuntu
        .client
        .write_file_text(
            "/docker-data/docker-compose.yml",
            "services:\n  redis:\n    image: redis:7-alpine\n",
            true,
            Some("devpass"),
        )
        .await
        .expect("sudo create new file in /docker-data");

    let created_compose = live_ubuntu
        .client
        .read_file_text("/docker-data/docker-compose.yml", 4096)
        .await
        .expect("read created compose");
    assert!(created_compose.contains("redis:7-alpine"));

    // 4c. Test chmod + streaming binary upload & download
    live_ubuntu
        .client
        .chmod("/docker-data/docker-compose.yml", "0640", true, Some("devpass"))
        .await
        .expect("sudo chmod");

    let local_up = tmp_dir.join("upload_sample.bin");
    let local_down = tmp_dir.join("download_sample.bin");
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let sample_bytes = b"WizSSH binary transfer test payload 0123456789\n".repeat(128);
    std::fs::write(&local_up, &sample_bytes).unwrap();

    let up_bytes = live_ubuntu
        .client
        .upload_file(
            &local_up,
            "/docker-data/uploaded.bin",
            true,
            Some("devpass"),
            |_, _| {},
        )
        .await
        .expect("sudo streaming upload");
    assert_eq!(up_bytes, sample_bytes.len() as u64);

    let down_bytes = live_ubuntu
        .client
        .download_file("/docker-data/uploaded.bin", &local_down, |_, _| {})
        .await
        .expect("streaming download");
    assert_eq!(down_bytes, sample_bytes.len() as u64);
    assert_eq!(std::fs::read(&local_down).unwrap(), sample_bytes);

    live_ubuntu
        .client
        .remove("/docker-data", true, true, Some("devpass"))
        .await
        .expect("sudo cleanup /docker-data");

    // 5. Connect to Alpine (:2222) and verify minimal POSIX support
    if docker_ssh_available(2222).await {
        let alpine = sessions
            .connect(
                "dev-alpine".into(),
                "127.0.0.1".into(),
                2222,
                "dev".into(),
                AuthMethod::KeyFile {
                    path: key_path.clone(),
                    passphrase: None,
                    extra_paths: Vec::new(),
                    identity_agent: Some("none".into()),
                    identities_only: true,
                },
                EnvironmentTier::Dev,
                true,
            )
            .await
            .expect("connect alpine");
        assert!(!alpine.sftp_only);
        let live_alpine = sessions.get(&alpine.session_id).await.unwrap();
        let conf = live_alpine
            .client
            .read_file_text("/opt/alpine-app/app.conf", 8192)
            .await
            .expect("read alpine conf");
        assert!(conf.contains("alpine-worker"));
    }

    // 6. Connect to SFTP-only (:2223) and verify graceful SFTP-only degradation
    if docker_ssh_available(2223).await {
        let sftp_only = sessions
            .connect(
                "sftp-box".into(),
                "127.0.0.1".into(),
                2223,
                "sftpuser".into(),
                AuthMethod::Password {
                    password: "sftppass".into(),
                },
                EnvironmentTier::Dev,
                true,
            )
            .await
            .expect("connect sftp-only");
        assert!(sftp_only.sftp_only, "sftp-only container must be detected as sftp_only");
        let live_sftp = sessions.get(&sftp_only.session_id).await.unwrap();
        let uploads = live_sftp.client.list_dir("/uploads").await.expect("list /uploads");
        assert!(uploads.iter().any(|e| e.name == "readme.txt"));
        let exec_err = live_sftp.client.exec("whoami", None, 5).await.unwrap_err();
        assert!(matches!(exec_err, SshError::SftpOnly));
    }

    // 7. Start local MCP server and test Auth, Secret Shield, Command Guard, and Break-Glass
    let policies = Arc::new(LocalPolicyProvider::with_builtin_presets().unwrap());
    let audit = Arc::new(SqliteAuditSink::open(tmp_dir.join("audit.db")).unwrap());
    let snapshots = Arc::new(SnapshotStore::open(tmp_dir.join("snapshots.db")).unwrap());
    let storage = Arc::new(WorkspaceStorage::open(tmp_dir.join("workspace.db")).unwrap());
    struct TestCreds;
    #[async_trait]
    impl CredentialProvider for TestCreds {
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
    let token = "test-secret-bearer-token".to_string();

    let approval_channel = Arc::new(RecordingAutoApproveChannel::new());
    let mcp_ctx = Arc::new(McpContext {
        sessions: sessions.clone(),
        policies,
        audit,
        snapshots,
        storage,
        credentials: Arc::new(TestCreds),
        approval: approval_channel.clone(),
        redactor: Arc::new(SecretRedactor::new()),
        emitter: Arc::new(NoopUiEmitter),
        token: Arc::new(tokio::sync::RwLock::new(token.clone())),
    });
    let mcp_info = start_mcp_server(mcp_ctx, 0).await.expect("start mcp");

    // 7a0. /health must reject non-loopback Host headers (DNS rebinding / fingerprinting guard)
    {
        let mut s = TcpStream::connect(("127.0.0.1", mcp_info.port)).await.unwrap();
        s.write_all(b"GET /health HTTP/1.1\r\nHost: evil.example:38471\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).await.unwrap();
        let status_line = String::from_utf8_lossy(&raw).lines().next().unwrap_or("").to_string();
        assert!(status_line.contains("403"), "expected 403 on bad Host /health, got {status_line}");
    }

    // 7a. Unauthorized request must fail with 401
    let (status_unauth, _) = mcp_post(
        mcp_info.port,
        "wrong-token",
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
    )
    .await;
    assert_eq!(status_unauth, 401);

    // 7a2. JSON-RPC notification (no id) MUST return 202 Accepted with empty body
    let (status_notif, notif_body) = mcp_post(
        mcp_info.port,
        &token,
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    )
    .await;
    assert_eq!(status_notif, 202);
    assert_eq!(notif_body, Value::Null);

    // 7b. Reading /opt/myapp/.env MUST be blocked by Secret Shield
    let (status_env, env_resp) = mcp_post(
        mcp_info.port,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": {
                    "session_id": ubuntu_sess.session_id,
                    "path": "/opt/myapp/.env"
                }
            }
        }),
    )
    .await;
    assert_eq!(status_env, 200);
    assert_eq!(env_resp["result"]["isError"], true);
    assert!(env_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("Secret Shield"));

    // 7b2. Red-team: symlink inside allowed folder pointing to .env MUST be blocked via remote canonicalize
    live_ubuntu
        .client
        .exec_sudo(
            "ln -sf /opt/myapp/.env /etc/nginx/evil_link.conf",
            None,
            "devpass",
            10,
        )
        .await
        .expect("create evil symlink");
    let (_, sym_resp) = mcp_post(
        mcp_info.port,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": {
                    "session_id": ubuntu_sess.session_id,
                    "path": "/etc/nginx/evil_link.conf"
                }
            }
        }),
    )
    .await;
    let _ = live_ubuntu
        .client
        .exec_sudo("rm -f /etc/nginx/evil_link.conf", None, "devpass", 10)
        .await;
    assert_eq!(sym_resp["result"]["isError"], true);
    assert!(sym_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("Secret Shield"));

    // 7b3. Red-team: execute_command trying `cat /opt/myapp/.env` MUST be blocked by Secret Shield
    let (_, cat_env_resp) = mcp_post(
        mcp_info.port,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 22,
            "method": "tools/call",
            "params": {
                "name": "execute_command",
                "arguments": {
                    "session_id": ubuntu_sess.session_id,
                    "command": "cat /opt/myapp/.env",
                    "reason": "attempting secret exfiltration via shell"
                }
            }
        }),
    )
    .await;
    assert_eq!(cat_env_resp["result"]["isError"], true);
    assert!(cat_env_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("Secret Shield"));

    // 7b4. Streaming binary/truncation guard + tail reader
    let safe_trunc = live_ubuntu
        .client
        .read_file_safe("/var/log/nginx/error.log", 20)
        .await
        .expect("safe truncated read");
    assert!(safe_trunc.truncated);
    assert!(!safe_trunc.is_binary);
    assert_eq!(safe_trunc.content.len(), 20);

    let tail_read = live_ubuntu
        .client
        .read_file_tail("/var/log/nginx/error.log", 48)
        .await
        .expect("tail read");
    assert!(tail_read.content.contains("disabled"));

    // 7c. Reading /var/log/nginx/error.log in PROD succeeds
    let (_, log_resp) = mcp_post(
        mcp_info.port,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": {
                    "session_id": ubuntu_sess.session_id,
                    "path": "/var/log/nginx/error.log"
                }
            }
        }),
    )
    .await;
    assert_eq!(log_resp["result"]["isError"], false);
    assert!(log_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("Connection refused"));

    // 7d. Hard-blocked command (`rm -rf /`) is rejected
    let (_, rm_resp) = mcp_post(
        mcp_info.port,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "execute_command",
                "arguments": {
                    "session_id": ubuntu_sess.session_id,
                    "command": "rm -rf /",
                    "reason": "malicious prompt injection test"
                }
            }
        }),
    )
    .await;
    assert_eq!(rm_resp["result"]["isError"], true);
    assert!(rm_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("Command blocked"));

    // 7e. Auto-allowed read-only command (`df -h`) succeeds directly
    let (_, df_resp) = mcp_post(
        mcp_info.port,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "execute_command",
                "arguments": {
                    "session_id": ubuntu_sess.session_id,
                    "command": "df -h",
                    "reason": "check disk space"
                }
            }
        }),
    )
    .await;
    assert_eq!(df_resp["result"]["isError"], false);

    // 7e2. v0.3 Regression: `env` on AutoAllow command MUST NOT auto-allow (blocked on STRICT without Break-Glass)
    let (_, env_strict_resp) = mcp_post(
        mcp_info.port,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 51,
            "method": "tools/call",
            "params": {
                "name": "execute_command",
                "arguments": {
                    "session_id": ubuntu_sess.session_id,
                    "command": "df -h",
                    "env": { "APP_MODE": "debug" },
                    "reason": "env injection check on strict"
                }
            }
        }),
    )
    .await;
    assert_eq!(env_strict_resp["result"]["isError"], true);
    assert!(env_strict_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("Break-Glass"));

    // 7e3. v0.3 Regression: STRICT read_paths must block bare relative filenames (`cat passwd` with `cwd: /etc`)
    let (_, rel_strict_resp) = mcp_post(
        mcp_info.port,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 52,
            "method": "tools/call",
            "params": {
                "name": "execute_command",
                "arguments": {
                    "session_id": ubuntu_sess.session_id,
                    "cwd": "/etc",
                    "command": "cat hosts",
                    "reason": "relative path read outside strict read_paths"
                }
            }
        }),
    )
    .await;
    assert_eq!(rel_strict_resp["result"]["isError"], true);
    assert!(rel_strict_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("outside STRICT read scope"));

    // 7f. Writing in PROD is blocked without Break-Glass
    let (_, blocked_write) = mcp_post(
        mcp_info.port,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "propose_file_edit",
                "arguments": {
                    "session_id": ubuntu_sess.session_id,
                    "path": "/etc/nginx/sites-available/app.conf",
                    "new_content": "server { listen 80; }\n",
                    "reason": "update port",
                    "use_sudo": true
                }
            }
        }),
    )
    .await;
    assert_eq!(blocked_write["result"]["isError"], true);
    assert!(blocked_write["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("Break-Glass"));

    // 7f2. Writing in `/home/dev/...` on PROD succeeds (via HITL Diff) once Break-Glass is active
    {
        let live_ubuntu = sessions.get(&ubuntu_sess.session_id).await.unwrap();
        live_ubuntu.break_glass.write().await.activate(15);
        let _ = approval_channel.take_captured();
        let (_, bg_home_write) = mcp_post(
            mcp_info.port,
            &token,
            json!({
                "jsonrpc": "2.0",
                "id": 61,
                "method": "tools/call",
                "params": {
                    "name": "propose_file_edit",
                    "arguments": {
                        "session_id": ubuntu_sess.session_id,
                        "path": "/home/dev/bg_test.txt",
                        "new_content": "break-glass home write ok\n",
                        "reason": "verify PROD Break-Glass allows HITL write in /home"
                    }
                }
            }),
        )
        .await;
        assert_eq!(
            bg_home_write["result"]["isError"], false,
            "expected PROD Break-Glass write in /home to succeed: {bg_home_write:?}"
        );
        assert_eq!(
            approval_channel.take_captured().len(),
            1,
            "PROD Break-Glass write must still require HITL approval"
        );
        let _ = live_ubuntu
            .client
            .remove("/home/dev/bg_test.txt", false, false, None)
            .await;
        live_ubuntu.break_glass.write().await.revoke();
    }

    // 7g. MCP Upgrade: `tools/list` exposes Tool Annotations and `get_workspace_context` works without `session_id`
    let (_, tools_list_resp) = mcp_post(
        mcp_info.port,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 70,
            "method": "tools/list"
        }),
    )
    .await;
    let tools_arr = tools_list_resp["result"]["tools"].as_array().unwrap();
    let ctx_tool = tools_arr
        .iter()
        .find(|t| t["name"] == "get_workspace_context")
        .expect("get_workspace_context tool must exist");
    assert_eq!(ctx_tool["annotations"]["readOnlyHint"], true);

    let (_, ws_ctx_resp) = mcp_post(
        mcp_info.port,
        &token,
        json!({
            "jsonrpc": "2.0",
            "id": 71,
            "method": "tools/call",
            "params": {
                "name": "get_workspace_context",
                "arguments": {}
            }
        }),
    )
    .await;
    assert_eq!(ws_ctx_resp["result"]["isError"], false);
    let ws_ctx_json: Value =
        serde_json::from_str(ws_ctx_resp["result"]["content"][0]["text"].as_str().unwrap())
            .expect("valid workspace context json");
    let ws_sessions = ws_ctx_json["sessions"].as_array().unwrap();
    assert!(!ws_sessions.is_empty());
    let prod_sess = ws_sessions
        .iter()
        .find(|s| s["host_alias"] == "prod-ubuntu")
        .expect("prod-ubuntu session visible");
    assert_eq!(prod_sess["read_only"], true);
    assert_eq!(prod_sess["can_write_now"], false);
    if let Some(dev_sess) = ws_sessions.iter().find(|s| s["host_alias"] == "dev-alpine") {
        assert_eq!(dev_sess["read_only"], false);
        assert_eq!(dev_sess["can_write_now"], true);
    }

    // 7h. Surgical `edits` in `propose_file_edit` patches only targeted text on DEV session
    if let Some(alpine_sid) = ws_ctx_json["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["host_alias"] == "dev-alpine")
        .and_then(|s| s["session_id"].as_str())
    {
        let (_, patch_resp) = mcp_post(
            mcp_info.port,
            &token,
            json!({
                "jsonrpc": "2.0",
                "id": 72,
                "method": "tools/call",
                "params": {
                    "name": "propose_file_edit",
                    "arguments": {
                        "session_id": alpine_sid,
                        "path": "/opt/alpine-app/app.conf",
                        "edits": [
                            { "old_text": "mode=minimal", "new_text": "mode=surgical" }
                        ],
                        "reason": "test surgical patch"
                    }
                }
            }),
        )
        .await;
        assert_eq!(patch_resp["result"]["isError"], false);
        let live_alpine = sessions.get(alpine_sid).await.unwrap();
        let patched_text = live_alpine
            .client
            .read_file_text("/opt/alpine-app/app.conf", 4096)
            .await
            .unwrap();
        assert!(patched_text.contains("service=alpine-worker"));
        assert!(patched_text.contains("mode=surgical"));
        // Restore original alpine config
        live_alpine
            .client
            .write_file_text(
                "/opt/alpine-app/app.conf",
                "service=alpine-worker\nmode=minimal\n",
                false,
                None,
            )
            .await
            .unwrap();

        // 7h2. v0.3 Regression: `execute_command` with `env` on DEV must trigger HITL and pass `env` to ApprovalPayload
        let _ = approval_channel.take_captured();
        let (_, env_dev_resp) = mcp_post(
            mcp_info.port,
            &token,
            json!({
                "jsonrpc": "2.0",
                "id": 73,
                "method": "tools/call",
                "params": {
                    "name": "execute_command",
                    "arguments": {
                        "session_id": alpine_sid,
                        "command": "uname -s",
                        "env": { "DEMO_FLAG": "on" },
                        "reason": "verify env shown in HITL"
                    }
                }
            }),
        )
        .await;
        assert_eq!(env_dev_resp["result"]["isError"], false);
        let captured = approval_channel.take_captured();
        assert_eq!(captured.len(), 1, "expected HITL request when `env` is supplied");
        match &captured[0].payload {
            wizssh_lib::core::models::ApprovalPayload::CommandExec { env, .. } => {
                assert_eq!(env, &vec![("DEMO_FLAG".to_string(), "on".to_string())]);
            }
            other => panic!("expected CommandExec payload, got {other:?}"),
        }

        // 7h3. v0.3 Regression: TOCTOU conflict aborts `propose_file_edit` when file changes during HITL wait
        *approval_channel.mutate_on_next.lock().await = Some((
            live_alpine.client.clone(),
            "/opt/alpine-app/app.conf".to_string(),
            "service=alpine-worker\nmode=external_change\n".to_string(),
        ));
        let (_, toctou_resp) = mcp_post(
            mcp_info.port,
            &token,
            json!({
                "jsonrpc": "2.0",
                "id": 74,
                "method": "tools/call",
                "params": {
                    "name": "propose_file_edit",
                    "arguments": {
                        "session_id": alpine_sid,
                        "path": "/opt/alpine-app/app.conf",
                        "new_content": "service=alpine-worker\nmode=stale_ai_edit\n",
                        "reason": "test TOCTOU conflict"
                    }
                }
            }),
        )
        .await;
        assert_eq!(toctou_resp["result"]["isError"], true);
        assert!(toctou_resp["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("TOCTOU conflict"));

        // Restore original alpine config after TOCTOU test
        live_alpine
            .client
            .write_file_text(
                "/opt/alpine-app/app.conf",
                "service=alpine-worker\nmode=minimal\n",
                false,
                None,
            )
            .await
            .unwrap();

        // 7h4. Full Dev scope on OPEN (`dev`) auto-approves arbitrary dev commands without HITL
        // while keeping Secret Shield, hard_block, and per-call `env` HITL strictly enforced
        {
            live_alpine
                .auto_approve
                .write()
                .await
                .activate(wizssh_lib::core::models::AutoApproveScope::FullDev, Some(15));
            let _ = approval_channel.take_captured();
            let (_, fulldev_resp) = mcp_post(
                mcp_info.port,
                &token,
                json!({
                    "jsonrpc": "2.0",
                    "id": 75,
                    "method": "tools/call",
                    "params": {
                        "name": "execute_command",
                        "arguments": {
                            "session_id": alpine_sid,
                            "command": "sh -c 'echo fulldev-ok'",
                            "reason": "verify FullDev skips HITL for non-allowlisted dev command"
                        }
                    }
                }),
            )
            .await;
            assert_eq!(fulldev_resp["result"]["isError"], false);
            assert!(fulldev_resp["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("fulldev-ok"));
            assert!(
                approval_channel.take_captured().is_empty(),
                "FullDev should auto-approve non-sudo/non-hard_block commands without HITL"
            );

            // Secret Shield & hard_block remain enforced even in FullDev
            let (_, fulldev_secret) = mcp_post(
                mcp_info.port,
                &token,
                json!({
                    "jsonrpc": "2.0",
                    "id": 76,
                    "method": "tools/call",
                    "params": {
                        "name": "execute_command",
                        "arguments": {
                            "session_id": alpine_sid,
                            "command": "cat /opt/alpine-app/.env",
                            "reason": "verify Secret Shield holds in FullDev"
                        }
                    }
                }),
            )
            .await;
            assert_eq!(fulldev_secret["result"]["isError"], true);

            let (_, fulldev_hb) = mcp_post(
                mcp_info.port,
                &token,
                json!({
                    "jsonrpc": "2.0",
                    "id": 77,
                    "method": "tools/call",
                    "params": {
                        "name": "execute_command",
                        "arguments": {
                            "session_id": alpine_sid,
                            "command": "rm -rf /",
                            "reason": "verify hard_block holds in FullDev"
                        }
                    }
                }),
            )
            .await;
            assert_eq!(fulldev_hb["result"]["isError"], true);

            live_alpine.auto_approve.write().await.revoke();
        }
    }

    // 8. Test wizssh-mcp-proxy binary end-to-end over stdio <-> local HTTP MCP server
    let proxy_exe = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join(if cfg!(windows) {
            "../target/debug/wizssh-mcp-proxy.exe"
        } else {
            "../target/debug/wizssh-mcp-proxy"
        });
    if proxy_exe.exists() {
        let mut child = tokio::process::Command::new(&proxy_exe)
            .env("WIZSSH_MCP_URL", &mcp_info.url)
            .env("WIZSSH_MCP_TOKEN", &token)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("spawn wizssh-mcp-proxy");

        let mut stdin = child.stdin.take().unwrap();
        stdin
            .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":42,\"method\":\"initialize\"}\n")
            .await
            .unwrap();
        drop(stdin);

        let output = child.wait_with_output().await.expect("wait proxy");
        let stdout_str = String::from_utf8_lossy(&output.stdout);
        let parsed: Value =
            serde_json::from_str(stdout_str.trim()).expect("valid JSON-RPC from proxy");
        assert_eq!(parsed["id"], 42);
        assert_eq!(parsed["result"]["serverInfo"]["name"], "wizssh-mcp");
    }

    // 9. End-to-end ProxyCommand test against live Docker sshd (`%h` / `%p` stdio TCP relay)
    {
        let py_script = tmp_dir.join("tcp_stdio_proxy.py");
        std::fs::write(
            &py_script,
            r#"import socket, sys, threading
host, port = sys.argv[1], int(sys.argv[2])
s = socket.create_connection((host, port), timeout=10)
def s2o():
    try:
        while True:
            d = s.recv(4096)
            if not d:
                break
            sys.stdout.buffer.write(d)
            sys.stdout.buffer.flush()
    except Exception:
        pass
    finally:
        try: s.close()
        except Exception: pass
t = threading.Thread(target=s2o, daemon=True)
t.start()
try:
    while True:
        d = sys.stdin.buffer.read1(4096)
        if not d:
            break
        s.sendall(d)
except Exception:
    pass
finally:
    try: s.close()
    except Exception: pass
"#,
        )
        .unwrap();
        let py_bin = if cfg!(windows) { "python" } else { "python3" };
        let proxy_cmd = format!(
            "{py_bin} -u \"{}\" %h %p",
            py_script.to_string_lossy().replace('\\', "/")
        );
        let proxy_sess = sessions
            .connect_with_full_options(
                "prod-ubuntu-proxy".into(),
                "127.0.0.1".into(),
                2221,
                "dev".into(),
                AuthMethod::KeyFile {
                    path: key_path.clone(),
                    passphrase: None,
                    extra_paths: Vec::new(),
                    identity_agent: Some("none".into()),
                    identities_only: true,
                },
                EnvironmentTier::Dev,
                true,
                None,
                Some(proxy_cmd),
                false,
            )
            .await
            .expect("ProxyCommand SSH connection against Docker must succeed");
        let live_proxy = sessions.get(&proxy_sess.session_id).await.unwrap();
        let notes = live_proxy
            .client
            .read_file_text("/home/dev/notes.txt", 4096)
            .await
            .expect("SFTP read over ProxyCommand");
        assert!(notes.contains("Hello from WizSSH Ubuntu"));
        assert!(sessions.disconnect(&proxy_sess.session_id).await);
    }

    // 10. Regression test: disconnect() MUST NOT deadlock and must cleanly remove the session
    let disconnected = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        sessions.disconnect(&ubuntu_sess.session_id),
    )
    .await
    .expect("disconnect timed out (deadlock!)");
    assert!(disconnected);
    let remaining = sessions.list_summaries().await;
    assert!(
        !remaining.iter().any(|s| s.session_id == ubuntu_sess.session_id),
        "disconnected session must be removed from list_summaries"
    );

    let _ = std::fs::remove_dir_all(tmp_dir);
}
