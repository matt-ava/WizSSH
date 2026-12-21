use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use russh::client::{self, Handle, Handler, KeyboardInteractiveAuthResponse};
use russh::keys::agent::client::AgentClient;
use russh::keys::{load_secret_key, HashAlg, PrivateKeyWithHashAlg, PublicKey};
use russh::ChannelMsg;
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::FileAttributes;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, SeekFrom};
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::security::{
    normalize_posix_path, posix_shell_escape, sha256_hex, KnownHostStatus, KnownHostsStore,
};

const MAX_EXEC_OUTPUT_BYTES: usize = 1024 * 1024;

#[derive(Debug, Error)]
pub enum SshError {
    #[error("connection failed: {0}")]
    Connect(String),
    #[error("host key verification failed: {0}")]
    HostKey(String),
    #[error("host key unknown (TOFU required): {fingerprint}")]
    HostKeyUnknown { fingerprint: String },
    #[error("MITM warning — host key changed! expected={expected}, actual={actual}")]
    HostKeyChanged { expected: String, actual: String },
    #[error("authentication failed: {0}")]
    Auth(String),
    #[error("sftp error: {0}")]
    Sftp(String),
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("exec error: {0}")]
    Exec(String),
    #[error("SSH connection dropped: {detail}")]
    Disconnected { detail: String, before_exec: bool },
    #[error("command timed out after {secs}s")]
    Timeout {
        secs: u64,
        partial_stdout: String,
        partial_stderr: String,
    },
    #[error("server is in SFTP-only mode (exec channel disabled)")]
    SftpOnly,
}

impl SshError {
    /// Returns `true` when this error indicates a dropped or broken SSH/SFTP transport
    /// rather than a remote command failure, missing file, or policy/permission denial.
    pub fn is_transport_error(&self) -> bool {
        match self {
            SshError::Disconnected { .. } | SshError::Connect(_) => true,
            SshError::Sftp(msg) | SshError::Exec(msg) => looks_like_transport_disconnect(msg),
            _ => false,
        }
    }

    /// Returns `true` only when the SSH transport failed *before* a remote command
    /// was dispatched (meaning the remote command definitely never started executing).
    pub fn is_pre_exec_disconnect(&self) -> bool {
        matches!(self, SshError::Disconnected { before_exec: true, .. })
    }
}

pub(crate) fn looks_like_transport_disconnect(msg: &str) -> bool {
    let lower = msg.to_ascii_lowercase();
    if lower.contains("command timed out") {
        return false;
    }
    lower.contains("disconnect")
        || lower.contains("channel closed")
        || lower.contains("channel is closed")
        || lower.contains("channelclose")
        || lower.contains("senderror")
        || lower.contains("send error")
        || lower.contains("broken pipe")
        || lower.contains("connection reset")
        || lower.contains("connection aborted")
        || lower.contains("unexpected eof")
        || lower.contains("closed by peer")
        || lower.contains("session closed")
        || lower.contains("session is closed")
        || lower.contains("not connected")
        || lower.contains("keepalive")
        || lower.contains("ssh connection dropped")
        || lower.contains("ssh connection is already closed")
        || lower.contains("sftp transport closed")
        || lower.contains("failed to open exec channel")
}

pub type SshResult<T> = Result<T, SshError>;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum AuthMethod {
    Password {
        password: String,
    },
    KeyFile {
        path: String,
        passphrase: Option<String>,
        #[serde(default)]
        extra_paths: Vec<String>,
        #[serde(default)]
        identity_agent: Option<String>,
        #[serde(default)]
        identities_only: bool,
    },
    SshAgent {
        #[serde(default)]
        identity_agent: Option<String>,
        #[serde(default)]
        identity_files: Vec<String>,
        #[serde(default)]
        identities_only: bool,
    },
}

impl AuthMethod {
    pub fn default_ssh_agent() -> Self {
        Self::SshAgent {
            identity_agent: None,
            identity_files: Vec::new(),
            identities_only: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteDirEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    #[serde(default)]
    pub is_broken_symlink: bool,
    pub symlink_target: Option<String>,
    pub size: u64,
    pub mode_octal: String,
    pub mode_rwx: String,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub mtime: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecResult {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub duration_ms: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SafeFileRead {
    pub content: String,
    pub truncated: bool,
    pub total_bytes: u64,
    pub is_binary: bool,
    pub sha256: String,
    pub had_invalid_utf8: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerVitals {
    pub load_avg: String,
    pub mem_used_mb: u64,
    pub mem_total_mb: u64,
    pub disk_root_pct: String,
    pub uptime: String,
}

struct ClientHandler {
    host: String,
    port: u16,
    known_hosts: Arc<KnownHostsStore>,
    accept_unknown_host_key: bool,
    observed_status: Arc<Mutex<Option<KnownHostStatus>>>,
    forward_agent: bool,
    identity_agent: Option<String>,
}

/// Checks if `server_public_key` is explicitly marked `@revoked` in an OpenSSH `known_hosts` file
/// (matching exact hostnames, `[host]:port`, comma-separated patterns, and wildcards like `*` or `*.corp`).
pub(crate) fn is_key_revoked_in_openssh_known_hosts(
    path: &std::path::Path,
    host: &str,
    port: u16,
    server_public_key: &PublicKey,
) -> bool {
    let Ok(contents) = std::fs::read_to_string(path) else {
        return false;
    };
    let host_lower = host.trim().to_ascii_lowercase();
    let bracketed = format!("[{host_lower}]:{port}");

    let matches_revoked_host = |hosts_field: &str| -> bool {
        hosts_field.split(',').any(|entry| {
            let e = entry.trim().to_ascii_lowercase();
            if e.is_empty() || e.starts_with('!') {
                return false;
            }
            if port == 22 {
                e == host_lower
                    || e == bracketed
                    || crate::ssh::config::ssh_wildcard_match(&e, &host_lower)
                    || crate::ssh::config::ssh_wildcard_match(&e, &bracketed)
            } else {
                e == bracketed || crate::ssh::config::ssh_wildcard_match(&e, &bracketed)
            }
        })
    };

    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if let Some(rest) = line.strip_prefix("@revoked") {
            let mut parts = rest.split_whitespace();
            let (Some(hosts_field), Some(key_type), Some(key_b64)) =
                (parts.next(), parts.next(), parts.next())
            else {
                continue;
            };
            if matches_revoked_host(hosts_field) {
                if let Ok(revoked_key) = PublicKey::from_openssh(&format!("{key_type} {key_b64}")) {
                    if revoked_key.key_data() == server_public_key.key_data() {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Checks a host key read-only against an OpenSSH `known_hosts` file (such as `~/.ssh/known_hosts`).
/// Supports plain hostnames, `[host]:port`, comma-separated patterns, `@revoked` entries, and
/// OpenSSH `|1|salt|hmac_sha1` hashed host entries (via `russh::keys::check_known_hosts_path`).
pub(crate) fn check_openssh_known_hosts_file(
    path: &std::path::Path,
    host: &str,
    port: u16,
    server_public_key: &PublicKey,
    actual_fingerprint: &str,
) -> Option<KnownHostStatus> {
    if is_key_revoked_in_openssh_known_hosts(path, host, port, server_public_key) {
        return Some(KnownHostStatus::Changed {
            expected: "REVOKED in ~/.ssh/known_hosts".to_string(),
            actual: actual_fingerprint.to_string(),
        });
    }

    let contents = std::fs::read_to_string(path).ok()?;
    let host_lower = host.trim().to_ascii_lowercase();
    let bracketed = format!("[{host_lower}]:{port}");

    let matches_known_host = |hosts_field: &str| -> bool {
        let patterns: Vec<String> = hosts_field
            .split(',')
            .map(|e| e.trim().to_ascii_lowercase())
            .filter(|e| !e.is_empty())
            .collect();
        if port == 22 {
            crate::ssh::config::ssh_host_pattern_matches(&patterns, &host_lower)
                || crate::ssh::config::ssh_host_pattern_matches(&patterns, &bracketed)
        } else {
            crate::ssh::config::ssh_host_pattern_matches(&patterns, &bracketed)
        }
    };

    // Pass 2: fast native check via `russh` (handles OpenSSH `|1|salt|hash` HMAC-SHA1 entries).
    // Strip comment from `server_public_key` so comment differences never trigger false KeyChanged.
    let bare_server_key = PublicKey::new(server_public_key.key_data().clone(), "");
    let russh_changed = match russh::keys::check_known_hosts_path(host, port, &bare_server_key, path)
    {
        Ok(true) => return Some(KnownHostStatus::Trusted),
        Err(russh::keys::Error::KeyChanged { .. }) => true,
        _ => false,
    };

    // Pass 3: forgiving line-by-line scan (handles `[host]:22`, tabs, comments, case-insensitive
    // hosts, and skips unsupported legacy key types without failing the entire file).
    let mut mismatch_expected: Option<String> = None;
    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('@') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let (Some(hosts_field), Some(key_type), Some(key_b64)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        if !matches_known_host(hosts_field) {
            continue;
        }
        let Ok(recorded) = PublicKey::from_openssh(&format!("{key_type} {key_b64}")) else {
            continue;
        };
        if recorded.algorithm() == server_public_key.algorithm() {
            if recorded.key_data() == server_public_key.key_data() {
                return Some(KnownHostStatus::Trusted);
            }
            if mismatch_expected.is_none() {
                mismatch_expected = Some(recorded.fingerprint(HashAlg::Sha256).to_string());
            }
        }
    }

    if let Some(expected) = mismatch_expected {
        return Some(KnownHostStatus::Changed {
            expected,
            actual: actual_fingerprint.to_string(),
        });
    }
    if russh_changed {
        return Some(KnownHostStatus::Changed {
            expected: "different key recorded in ~/.ssh/known_hosts".to_string(),
            actual: actual_fingerprint.to_string(),
        });
    }

    None
}

/// Evaluates host-key trust combining WizSSH's TOFU store and OpenSSH `known_hosts`.
/// Explicit `@revoked` entries in OpenSSH `known_hosts` ALWAYS override cached TOFU trust.
pub(crate) fn evaluate_host_key_status(
    known_hosts: &KnownHostsStore,
    openssh_known_hosts_path: Option<&std::path::Path>,
    host: &str,
    port: u16,
    server_public_key: &PublicKey,
    actual_fingerprint: &str,
) -> KnownHostStatus {
    if let Some(path) = openssh_known_hosts_path {
        if is_key_revoked_in_openssh_known_hosts(path, host, port, server_public_key) {
            return KnownHostStatus::Changed {
                expected: "REVOKED in ~/.ssh/known_hosts".to_string(),
                actual: actual_fingerprint.to_string(),
            };
        }
    }

    let status = known_hosts.check(host, port, actual_fingerprint);
    if matches!(status, KnownHostStatus::Unknown { .. }) {
        if let Some(path) = openssh_known_hosts_path {
            if let Some(openssh_status) =
                check_openssh_known_hosts_file(path, host, port, server_public_key, actual_fingerprint)
            {
                return openssh_status;
            }
        }
    }
    status
}

impl Handler for ClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKey,
    ) -> Result<bool, Self::Error> {
        let fingerprint = server_public_key.fingerprint(HashAlg::Sha256).to_string();
        let openssh_path = dirs::home_dir().map(|h| h.join(".ssh").join("known_hosts"));
        let status = evaluate_host_key_status(
            &self.known_hosts,
            openssh_path.as_deref(),
            &self.host,
            self.port,
            server_public_key,
            &fingerprint,
        );

        let allow = match &status {
            KnownHostStatus::Trusted => true,
            KnownHostStatus::Unknown { .. } => {
                if self.accept_unknown_host_key {
                    let _ = self.known_hosts.trust(&self.host, self.port, &fingerprint);
                    true
                } else {
                    false
                }
            }
            KnownHostStatus::Changed { .. } => false,
        };

        let mut guard = self.observed_status.lock().await;
        *guard = Some(status);
        Ok(allow)
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: russh::Channel<client::Msg>,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        if !self.forward_agent {
            let _ = channel.close().await;
            return Ok(());
        }
        let agent_spec = self.identity_agent.clone();
        tokio::spawn(async move {
            bridge_forwarded_agent_channel(channel, agent_spec).await;
        });
        Ok(())
    }
}

/// Bridges a remote `auth-agent@openssh.com` forwarded channel to the user's local SSH agent
/// (OpenSSH agent / 1Password SSH Agent / custom `IdentityAgent` Unix socket or Windows named pipe).
async fn bridge_forwarded_agent_channel(
    channel: russh::Channel<client::Msg>,
    identity_agent: Option<String>,
) {
    let target = match resolve_identity_agent_target(identity_agent.as_deref()) {
        Ok(t) => t,
        Err(e) => {
            tracing::warn!("SSH agent forwarding rejected by IdentityAgent config: {e}");
            let _ = channel.close().await;
            return;
        }
    };
    let mut ssh_stream = channel.into_stream();

    #[cfg(unix)]
    {
        let Some(sock_path) = target else {
            tracing::warn!("SSH agent forwarding: no SSH_AUTH_SOCK / IdentityAgent socket found");
            return;
        };
        match tokio::net::UnixStream::connect(&sock_path).await {
            Ok(mut agent_stream) => {
                let _ = tokio::io::copy_bidirectional(&mut ssh_stream, &mut agent_stream).await;
            }
            Err(e) => {
                tracing::warn!("SSH agent forwarding failed connecting to {sock_path}: {e}");
            }
        }
    }

    #[cfg(windows)]
    {
        let pipe_name = target.unwrap_or_else(|| r"\\.\pipe\openssh-ssh-agent".to_string());
        let mut agent_pipe = None;
        for attempt in 0..8 {
            match tokio::net::windows::named_pipe::ClientOptions::new().open(&pipe_name) {
                Ok(p) => {
                    agent_pipe = Some(p);
                    break;
                }
                Err(e) if e.raw_os_error() == Some(231) && attempt < 7 => {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                }
                Err(e) => {
                    tracing::warn!("SSH agent forwarding failed opening pipe {pipe_name}: {e}");
                    break;
                }
            }
        }
        if let Some(mut pipe) = agent_pipe {
            let _ = tokio::io::copy_bidirectional(&mut ssh_stream, &mut pipe).await;
        }
    }
}

/// Live multiplexed SSH + SFTP connection over a single `russh` TCP session.
pub struct SshClient {
    handle: Handle<ClientHandler>,
    _jump_handles: Vec<Handle<ClientHandler>>,
    _proxy_child: Option<crate::ssh::proxy_command::ProxyChildHandle>,
    sftp: Arc<SftpSession>,
    pub sftp_only: bool,
    pub forward_agent: bool,
    pub initial_cwd: String,
}

async fn authenticate_handle(
    handle: &mut Handle<ClientHandler>,
    user: &str,
    auth: &AuthMethod,
) -> SshResult<bool> {
    match auth {
        AuthMethod::Password { password } => {
            if handle
                .authenticate_password(user, password)
                .await
                .map_err(|e| SshError::Auth(e.to_string()))?
                .success()
            {
                return Ok(true);
            }
            // Fallback to PAM `keyboard-interactive` (standard on many VPS/bastion setups)
            let mut resp = match handle
                .authenticate_keyboard_interactive_start(user, None)
                .await
            {
                Ok(r) => r,
                Err(_) => return Ok(false),
            };
            for _ in 0..4 {
                match resp {
                    KeyboardInteractiveAuthResponse::Success => return Ok(true),
                    KeyboardInteractiveAuthResponse::Failure { .. } => return Ok(false),
                    KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                        let answers = vec![password.clone(); prompts.len()];
                        resp = handle
                            .authenticate_keyboard_interactive_respond(answers)
                            .await
                            .map_err(|e| SshError::Auth(e.to_string()))?;
                    }
                }
            }
            Ok(false)
        }
        AuthMethod::KeyFile {
            path,
            passphrase,
            extra_paths,
            identity_agent,
            identities_only,
        } => {
            let mut key_paths: Vec<String> = Vec::new();
            if !path.trim().is_empty() {
                key_paths.push(path.trim().to_string());
            }
            for extra in extra_paths {
                let t = extra.trim();
                if !t.is_empty() && !key_paths.iter().any(|k| k == t) {
                    key_paths.push(t.to_string());
                }
            }

            let agent_disabled = identity_agent
                .as_deref()
                .is_some_and(|a| a.trim().eq_ignore_ascii_case("none"));

            // OpenSSH behavior: if one of the configured keys is already loaded in the SSH agent
            // (e.g. 1Password or ssh-add), authenticate via the agent first without needing a passphrase.
            if !agent_disabled && !key_paths.is_empty() {
                let matched_pubkeys = load_public_keys_from_paths(&key_paths);
                if !matched_pubkeys.is_empty() {
                    if let Ok(true) = authenticate_via_os_agent(
                        handle,
                        user,
                        identity_agent.as_deref(),
                        &key_paths,
                        true,
                    )
                    .await
                    {
                        return Ok(true);
                    }
                }
            }

            let hash_alg = handle
                .best_supported_rsa_hash()
                .await
                .map_err(|e| SshError::Auth(e.to_string()))?
                .flatten();

            let mut last_load_err: Option<String> = None;
            let mut tried_any_key = false;
            for kp in &key_paths {
                let p = Path::new(kp);
                if !p.exists() {
                    last_load_err = Some(format!("private key file not found: {kp}"));
                    continue;
                }
                match load_secret_key(p, passphrase.as_deref()) {
                    Ok(key) => {
                        tried_any_key = true;
                        let key_with_hash = PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg);
                        if handle
                            .authenticate_publickey(user, key_with_hash)
                            .await
                            .map_err(|e| SshError::Auth(e.to_string()))?
                            .success()
                        {
                            return Ok(true);
                        }
                    }
                    Err(e) => {
                        last_load_err = Some(format!("failed to load private key `{kp}`: {e}"));
                    }
                }
            }

            // If IdentitiesOnly is not set and agent is enabled, fall back to any key in the OS SSH agent
            if !identities_only && !agent_disabled {
                if let Ok(true) = authenticate_via_os_agent(
                    handle,
                    user,
                    identity_agent.as_deref(),
                    &key_paths,
                    false,
                )
                .await
                {
                    return Ok(true);
                }
            }

            if !tried_any_key {
                if let Some(err_msg) = last_load_err {
                    return Err(SshError::Auth(err_msg));
                }
            }
            Ok(false)
        }
        AuthMethod::SshAgent {
            identity_agent,
            identity_files,
            identities_only,
        } => {
            authenticate_via_os_agent(
                handle,
                user,
                identity_agent.as_deref(),
                identity_files,
                *identities_only,
            )
            .await
        }
    }
}

async fn authenticate_jump_hop(
    handle: &mut Handle<ClientHandler>,
    jump_user: &str,
    jump_key: Option<&str>,
    target_auth: &AuthMethod,
) -> SshResult<bool> {
    let target_agent = match target_auth {
        AuthMethod::KeyFile { identity_agent, .. }
        | AuthMethod::SshAgent { identity_agent, .. } => identity_agent.clone(),
        AuthMethod::Password { .. } => None,
    };
    if let Some(key_path) = jump_key {
        let key_auth = AuthMethod::KeyFile {
            path: key_path.to_string(),
            passphrase: match target_auth {
                AuthMethod::KeyFile { passphrase, .. } => passphrase.clone(),
                _ => None,
            },
            extra_paths: Vec::new(),
            identity_agent: target_agent.clone(),
            identities_only: false,
        };
        if let Ok(true) = authenticate_handle(handle, jump_user, &key_auth).await {
            return Ok(true);
        }
    }
    if let Ok(true) = authenticate_handle(handle, jump_user, target_auth).await {
        return Ok(true);
    }
    if !matches!(target_auth, AuthMethod::SshAgent { .. }) {
        if let Ok(true) = authenticate_via_os_agent(
            handle,
            jump_user,
            target_agent.as_deref(),
            &[],
            false,
        )
        .await
        {
            return Ok(true);
        }
    }
    Ok(false)
}

impl SshClient {
    pub fn is_closed(&self) -> bool {
        self.handle.is_closed() || self._jump_handles.iter().any(|h| h.is_closed())
    }

    pub async fn connect(
        host: &str,
        port: u16,
        user: &str,
        auth: &AuthMethod,
        known_hosts: Arc<KnownHostsStore>,
        accept_unknown_host_key: bool,
    ) -> SshResult<Self> {
        Self::connect_with_options(
            host,
            port,
            user,
            auth,
            known_hosts,
            accept_unknown_host_key,
            None,
        )
        .await
    }

    pub async fn connect_with_options(
        host: &str,
        port: u16,
        user: &str,
        auth: &AuthMethod,
        known_hosts: Arc<KnownHostsStore>,
        accept_unknown_host_key: bool,
        proxy_jump: Option<&str>,
    ) -> SshResult<Self> {
        Self::connect_with_full_options(
            host,
            port,
            user,
            auth,
            known_hosts,
            accept_unknown_host_key,
            proxy_jump,
            None,
            None,
            false,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn connect_with_full_options(
        host: &str,
        port: u16,
        user: &str,
        auth: &AuthMethod,
        known_hosts: Arc<KnownHostsStore>,
        accept_unknown_host_key: bool,
        proxy_jump: Option<&str>,
        proxy_command: Option<&str>,
        host_alias: Option<&str>,
        forward_agent: bool,
    ) -> SshResult<Self> {
        // Keep healthy idle/background sessions alive across NATs/firewalls via SSH keepalives
        // (no hard inactivity_timeout kill), while detecting dead peers within ~60s (3 x 20s).
        let config = Arc::new(client::Config {
            inactivity_timeout: None,
            keepalive_interval: Some(Duration::from_secs(20)),
            keepalive_max: 3,
            ..Default::default()
        });

        let target_identity_agent = match auth {
            AuthMethod::KeyFile { identity_agent, .. }
            | AuthMethod::SshAgent { identity_agent, .. } => identity_agent.clone(),
            AuthMethod::Password { .. } => None,
        };

        let make_handler = |h: &str,
                            p: u16,
                            obs: Arc<Mutex<Option<KnownHostStatus>>>,
                            fwd_agent: bool,
                            id_agent: Option<String>| ClientHandler {
            host: h.to_string(),
            port: p,
            known_hosts: known_hosts.clone(),
            accept_unknown_host_key,
            observed_status: obs,
            forward_agent: fwd_agent,
            identity_agent: id_agent,
        };

        let active_proxy_cmd = proxy_command
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"));

        let mut jump_handles: Vec<Handle<ClientHandler>> = Vec::new();
        let jump_list: Vec<String> = if active_proxy_cmd.is_some() {
            Vec::new()
        } else {
            proxy_jump
                .map(|raw| {
                    raw.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("none"))
                        .take(4)
                        .collect()
                })
                .unwrap_or_default()
        };

        if !jump_list.is_empty() {
            let ssh_configs = crate::ssh::config::load_user_ssh_config();
            for (idx, hop_spec) in jump_list.iter().enumerate() {
                let (jh, jp, ju, jkey) =
                    crate::ssh::config::parse_jump_hop(hop_spec, &ssh_configs, user);
                let obs = Arc::new(Mutex::new(None));
                let handler = make_handler(&jh, jp, obs.clone(), false, None);

                let mut j_handle = if idx == 0 {
                    tokio::time::timeout(
                        Duration::from_secs(15),
                        client::connect(config.clone(), (jh.as_str(), jp), handler),
                    )
                    .await
                    .map_err(|_| {
                        SshError::Connect(format!("timed out connecting to jump host {jh}:{jp}"))
                    })?
                    .map_err(|e| Self::map_connect_error_sync(&obs, e))?
                } else {
                    let prev = jump_handles.last().unwrap();
                    let channel = prev
                        .channel_open_direct_tcpip(&jh, jp as u32, "127.0.0.1", 0)
                        .await
                        .map_err(|e| {
                            SshError::Connect(format!("ProxyJump tunnel to {jh}:{jp} failed: {e}"))
                        })?;
                    tokio::time::timeout(
                        Duration::from_secs(15),
                        client::connect_stream(config.clone(), channel.into_stream(), handler),
                    )
                    .await
                    .map_err(|_| {
                        SshError::Connect(format!("timed out connecting to jump host {jh}:{jp}"))
                    })?
                    .map_err(|e| Self::map_connect_error_sync(&obs, e))?
                };

                if !authenticate_jump_hop(&mut j_handle, &ju, jkey.as_deref(), auth).await? {
                    return Err(SshError::Auth(format!(
                        "ProxyJump authentication failed for `{ju}@{jh}:{jp}`"
                    )));
                }
                jump_handles.push(j_handle);
            }
        }

        let observed_status = Arc::new(Mutex::new(None));
        let handler = make_handler(
            host,
            port,
            observed_status.clone(),
            forward_agent,
            target_identity_agent,
        );

        let mut proxy_child_handle: Option<crate::ssh::proxy_command::ProxyChildHandle> = None;

        let connect_res = if let Some(cmd_template) = active_proxy_cmd {
            let (proxy_stream, child_handle) = crate::ssh::proxy_command::spawn_proxy_command(
                cmd_template,
                host,
                port,
                user,
                host_alias.unwrap_or(host),
            )
            .map_err(SshError::Connect)?;
            proxy_child_handle = Some(child_handle);
            match tokio::time::timeout(
                Duration::from_secs(25),
                client::connect_stream(config, proxy_stream, handler),
            )
            .await
            {
                Ok(res) => res,
                Err(_) => {
                    let stderr_note = proxy_child_handle
                        .as_ref()
                        .map(|h| {
                            let s = h.stderr_summary();
                            h.terminate();
                            s
                        })
                        .unwrap_or_default();
                    let extra = if stderr_note.is_empty() {
                        String::new()
                    } else {
                        format!(" (ProxyCommand stderr: {stderr_note})")
                    };
                    return Err(SshError::Connect(format!(
                        "timed out connecting to {host}:{port} via ProxyCommand{extra}"
                    )));
                }
            }
        } else if let Some(last_jump) = jump_handles.last() {
            let channel = last_jump
                .channel_open_direct_tcpip(host, port as u32, "127.0.0.1", 0)
                .await
                .map_err(|e| {
                    SshError::Connect(format!(
                        "ProxyJump direct-tcpip to {host}:{port} failed: {e}"
                    ))
                })?;
            tokio::time::timeout(
                Duration::from_secs(15),
                client::connect_stream(config, channel.into_stream(), handler),
            )
            .await
            .map_err(|_| SshError::Connect(format!("timed out connecting to {host}:{port}")))?
        } else {
            tokio::time::timeout(
                Duration::from_secs(15),
                client::connect(config, (host, port), handler),
            )
            .await
            .map_err(|_| SshError::Connect(format!("timed out connecting to {host}:{port}")))?
        };

        let mut handle = match connect_res {
            Ok(h) => h,
            Err(e) => {
                let stderr_note = proxy_child_handle
                    .as_ref()
                    .map(|h| {
                        let s = h.stderr_summary();
                        h.terminate();
                        s
                    })
                    .unwrap_or_default();
                if let Some(status) = observed_status.lock().await.clone() {
                    match status {
                        KnownHostStatus::Unknown { fingerprint } => {
                            return Err(SshError::HostKeyUnknown { fingerprint });
                        }
                        KnownHostStatus::Changed { expected, actual } => {
                            return Err(SshError::HostKeyChanged { expected, actual });
                        }
                        KnownHostStatus::Trusted => {}
                    }
                }
                if !stderr_note.is_empty() {
                    return Err(SshError::Connect(format!(
                        "{e} (ProxyCommand stderr: {stderr_note})"
                    )));
                }
                return Err(SshError::Connect(e.to_string()));
            }
        };

        if !authenticate_handle(&mut handle, user, auth).await? {
            return Err(SshError::Auth(format!(
                "authentication rejected for user `{user}` on {host}:{port}"
            )));
        }

        // Open SFTP subsystem channel
        let sftp_channel = handle
            .channel_open_session()
            .await
            .map_err(|e| SshError::Sftp(e.to_string()))?;
        sftp_channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|e| SshError::Sftp(format!("failed to request sftp subsystem: {e}")))?;
        let sftp = SftpSession::new(sftp_channel.into_stream())
            .await
            .map_err(|e| SshError::Sftp(format!("failed to init sftp session: {e}")))?;

        let initial_cwd = sftp
            .canonicalize(".")
            .await
            .unwrap_or_else(|_| "/".to_string());

        // Probe whether `exec` channel is supported (detects chrooted SFTP-only servers)
        let sftp_only = Self::probe_sftp_only(&handle).await;

        Ok(Self {
            handle,
            _jump_handles: jump_handles,
            _proxy_child: proxy_child_handle,
            sftp: Arc::new(sftp),
            sftp_only,
            forward_agent,
            initial_cwd,
        })
    }

    fn map_connect_error_sync(
        observed: &Arc<Mutex<Option<KnownHostStatus>>>,
        err: russh::Error,
    ) -> SshError {
        if let Ok(guard) = observed.try_lock() {
            if let Some(ref status) = *guard {
                match status {
                    KnownHostStatus::Unknown { fingerprint } => {
                        return SshError::HostKeyUnknown {
                            fingerprint: fingerprint.clone(),
                        };
                    }
                    KnownHostStatus::Changed { expected, actual } => {
                        return SshError::HostKeyChanged {
                            expected: expected.clone(),
                            actual: actual.clone(),
                        };
                    }
                    KnownHostStatus::Trusted => {}
                }
            }
        }
        SshError::Connect(err.to_string())
    }

    async fn probe_sftp_only(handle: &Handle<ClientHandler>) -> bool {
        let Ok(mut ch) = handle.channel_open_session().await else {
            return true;
        };
        if ch.exec(true, "echo __WIZSSH_OK__").await.is_err() {
            return true;
        }
        let mut out = Vec::new();
        let probe = tokio::time::timeout(Duration::from_secs(4), async {
            while let Some(msg) = ch.wait().await {
                match msg {
                    ChannelMsg::Data { data } => out.extend_from_slice(&data),
                    ChannelMsg::Eof | ChannelMsg::Close => break,
                    _ => {}
                }
            }
        })
        .await;
        if probe.is_err() {
            return true;
        }
        let text = String::from_utf8_lossy(&out);
        !text.contains("__WIZSSH_OK__")
    }

    pub async fn list_dir(&self, remote_path: &str) -> SshResult<Vec<RemoteDirEntry>> {
        let dir_path = normalize_posix_path(remote_path);
        let read_dir = self
            .sftp
            .read_dir(&dir_path)
            .await
            .map_err(|e| classify_sftp_error(&dir_path, e.to_string()))?;

        let mut entries = Vec::new();
        let mut symlink_indices = Vec::new();
        for entry in read_dir {
            let name = entry.file_name();
            if name == "." || name == ".." {
                continue;
            }
            let full_path = if dir_path == "/" {
                format!("/{name}")
            } else {
                format!("{dir_path}/{name}")
            };

            let meta = entry.metadata();
            let is_symlink = meta.is_symlink();
            let is_dir = meta.is_dir();

            let perms = meta.permissions.unwrap_or(0);
            let idx = entries.len();
            if is_symlink {
                symlink_indices.push((idx, full_path.clone()));
            }
            entries.push(RemoteDirEntry {
                name,
                path: full_path,
                is_dir,
                is_symlink,
                is_broken_symlink: false,
                symlink_target: None,
                size: meta.size.unwrap_or(0),
                mode_octal: format!("{:04o}", perms & 0o7777),
                mode_rwx: format_posix_mode(perms, is_dir, is_symlink),
                uid: meta.uid,
                gid: meta.gid,
                mtime: meta.mtime,
            });
        }

        // Resolve symlink targets concurrently in bounded batches of 24 to eliminate N+1 VPN stalls
        if !symlink_indices.is_empty() {
            let mut join_set = tokio::task::JoinSet::new();
            let mut pending = symlink_indices.into_iter();
            for _ in 0..24 {
                if let Some((idx, path)) = pending.next() {
                    let sftp = self.sftp.clone();
                    join_set.spawn(async move {
                        let target = sftp.read_link(&path).await.ok();
                        let target_meta = sftp.metadata(&path).await.ok();
                        (idx, target, target_meta)
                    });
                }
            }
            while let Some(res) = join_set.join_next().await {
                if let Ok((idx, target, target_meta)) = res {
                    let e = &mut entries[idx];
                    e.symlink_target = target;
                    match target_meta {
                        Some(m) => e.is_dir = m.is_dir(),
                        None => e.is_broken_symlink = true,
                    }
                }
                if let Some((idx, path)) = pending.next() {
                    let sftp = self.sftp.clone();
                    join_set.spawn(async move {
                        let target = sftp.read_link(&path).await.ok();
                        let target_meta = sftp.metadata(&path).await.ok();
                        (idx, target, target_meta)
                    });
                }
            }
        }

        // Directories first, then alphabetical case-insensitive (cached key avoids O(N log N) allocs)
        entries.sort_by_cached_key(|e| (!e.is_dir, e.name.to_lowercase()));

        Ok(entries)
    }

    /// Checks if a remote path is itself a symbolic link (`lstat`), without following it.
    pub async fn is_symlink(&self, remote_path: &str) -> bool {
        let norm = normalize_posix_path(remote_path);
        self.sftp
            .symlink_metadata(&norm)
            .await
            .map(|m| m.is_symlink())
            .unwrap_or(false)
    }

    /// Resolves remote symlinks via SFTP `realpath` (`canonicalize`), including dangling symlinks
    /// (`lstat` + `read_link`) and non-existent paths whose ancestor directories may be symlinks.
    pub async fn canonicalize_path(&self, remote_path: &str) -> String {
        let mut current = normalize_posix_path(remote_path);
        let mut visited = HashSet::new();

        for _ in 0..8 {
            if let Ok(real) = self.sftp.canonicalize(&current).await {
                return normalize_posix_path(&real);
            }

            // If `current` is a dangling symlink itself, read its target and resolve relative to parent
            if let Ok(meta) = self.sftp.symlink_metadata(&current).await {
                if meta.is_symlink() {
                    if let Ok(target) = self.sftp.read_link(&current).await {
                        if !visited.insert(current.clone()) {
                            return current;
                        }
                        if target.starts_with('/') {
                            current = normalize_posix_path(&target);
                        } else {
                            let parent = match current.rfind('/') {
                                Some(0) | None => "/",
                                Some(idx) => &current[..idx],
                            };
                            current = normalize_posix_path(&format!("{parent}/{target}"));
                        }
                        continue;
                    }
                }
            }

            // Walk upward to the deepest existing ancestor so parent symlinks are still resolved
            let mut probe = current.clone();
            let mut tail: Vec<String> = Vec::new();
            while probe != "/" {
                if let Some(idx) = probe.rfind('/') {
                    let leaf = probe[idx + 1..].to_string();
                    let parent = if idx == 0 { "/" } else { &probe[..idx] };
                    tail.push(leaf);
                    probe = parent.to_string();
                    if let Ok(real_ancestor) = self.sftp.canonicalize(&probe).await {
                        tail.reverse();
                        let base = normalize_posix_path(&real_ancestor);
                        let joined = if tail.is_empty() {
                            base
                        } else if base == "/" {
                            format!("/{}", tail.join("/"))
                        } else {
                            format!("{base}/{}", tail.join("/"))
                        };
                        return normalize_posix_path(&joined);
                    }
                } else {
                    break;
                }
            }
            break;
        }
        current
    }

    /// Streams at most `max_bytes` from a remote file without loading huge files into RAM.
    /// Detects binary files (NUL bytes or invalid UTF-8) and reports truncation explicitly.
    pub async fn read_file_safe(
        &self,
        remote_path: &str,
        max_bytes: usize,
    ) -> SshResult<SafeFileRead> {
        let path = normalize_posix_path(remote_path);
        let total_bytes = self
            .sftp
            .metadata(&path)
            .await
            .map_err(|e| classify_sftp_error(&path, e.to_string()))?
            .size
            .unwrap_or(0);

        let file = self
            .sftp
            .open(&path)
            .await
            .map_err(|e| classify_sftp_error(&path, e.to_string()))?;

        let limit = (max_bytes as u64).saturating_add(1);
        let mut buf = Vec::with_capacity(total_bytes.min(limit) as usize);
        file.take(limit)
            .read_to_end(&mut buf)
            .await
            .map_err(|e| classify_sftp_error(&path, e.to_string()))?;

        let truncated = buf.len() > max_bytes || total_bytes > max_bytes as u64;
        if buf.len() > max_bytes {
            buf.truncate(max_bytes);
        }

        let is_binary = looks_binary(&buf);
        let sha256 = sha256_hex(&buf);
        let had_invalid_utf8 = !is_binary && std::str::from_utf8(&buf).is_err();
        let content = if is_binary {
            String::new()
        } else {
            String::from_utf8_lossy(&buf).into_owned()
        };

        Ok(SafeFileRead {
            content,
            truncated,
            total_bytes,
            is_binary,
            sha256,
            had_invalid_utf8,
        })
    }

    /// Reads only the tail (last `max_tail_bytes`) of a remote file via SFTP seek.
    /// Ideal for Live Log Tailing on multi-gigabyte log files without OOM or excess bandwidth.
    pub async fn read_file_tail(
        &self,
        remote_path: &str,
        max_tail_bytes: u64,
    ) -> SshResult<SafeFileRead> {
        let path = normalize_posix_path(remote_path);
        let total_bytes = self
            .sftp
            .metadata(&path)
            .await
            .map_err(|e| classify_sftp_error(&path, e.to_string()))?
            .size
            .unwrap_or(0);

        let mut file = self
            .sftp
            .open(&path)
            .await
            .map_err(|e| classify_sftp_error(&path, e.to_string()))?;

        let start_offset = total_bytes.saturating_sub(max_tail_bytes);
        if start_offset > 0 {
            let _ = file.seek(SeekFrom::Start(start_offset)).await;
        }

        let mut buf = Vec::new();
        file.take(max_tail_bytes)
            .read_to_end(&mut buf)
            .await
            .map_err(|e| classify_sftp_error(&path, e.to_string()))?;

        let is_binary = looks_binary(&buf);
        let sha256 = sha256_hex(&buf);
        let had_invalid_utf8 = !is_binary && std::str::from_utf8(&buf).is_err();
        let mut content = if is_binary {
            String::new()
        } else {
            String::from_utf8_lossy(&buf).into_owned()
        };

        // If we sought into the middle of a file, drop the first partial line only if
        // there is at least one complete subsequent line after it.
        if start_offset > 0 {
            if let Some(pos) = content.find('\n') {
                if pos + 1 < content.len() {
                    content = content[pos + 1..].to_string();
                }
            }
        }

        Ok(SafeFileRead {
            content,
            truncated: start_offset > 0,
            total_bytes,
            is_binary,
            sha256,
            had_invalid_utf8,
        })
    }

    pub async fn read_file_text(&self, remote_path: &str, max_bytes: usize) -> SshResult<String> {
        let res = self.read_file_safe(remote_path, max_bytes).await?;
        if res.is_binary {
            return Err(SshError::Sftp(format!(
                "{remote_path}: binary file cannot be read as text"
            )));
        }
        Ok(res.content)
    }

    async fn create_isolated_stage_file(&self, prefix: &str) -> SshResult<(String, String, russh_sftp::client::fs::File)> {
        let stage_dir = format!("/tmp/.wizssh_stage_{}", Uuid::new_v4());
        self.sftp
            .create_dir(&stage_dir)
            .await
            .map_err(|e| SshError::Sftp(format!("failed to create stage directory: {e}")))?;
        let mut dir_attrs = FileAttributes::empty();
        dir_attrs.permissions = Some(0o700);
        let _ = self.sftp.set_metadata(&stage_dir, dir_attrs).await;

        let stage_file = format!("{stage_dir}/{prefix}");
        let file = match self.sftp.create(&stage_file).await {
            Ok(f) => f,
            Err(e) => {
                let _ = self.sftp.remove_dir(&stage_dir).await;
                return Err(SshError::Sftp(format!("failed to stage temp file: {e}")));
            }
        };
        let mut file_attrs = FileAttributes::empty();
        file_attrs.permissions = Some(0o600);
        let _ = self.sftp.set_metadata(&stage_file, file_attrs).await;
        Ok((stage_dir, stage_file, file))
    }

    async fn cleanup_stage_dir(&self, stage_dir: &str, stage_file: &str) {
        let _ = self.sftp.remove_file(stage_file).await;
        let _ = self.sftp.remove_dir(stage_dir).await;
    }

    /// Writes text to a remote file. Tries direct SFTP write first; if `use_sudo` is true,
    /// writes via a 0700-isolated 0600 temp file in `/tmp` and copies in-place via `exec_elevated`
    /// (supporting root, `NOPASSWD` sudo/doas, and password-based `sudo -k -S`).
    pub async fn write_file_text(
        &self,
        remote_path: &str,
        content: &str,
        use_sudo: bool,
        sudo_password: Option<&str>,
    ) -> SshResult<()> {
        let path = normalize_posix_path(remote_path);

        if !use_sudo {
            let mut file = self
                .sftp
                .create(&path)
                .await
                .map_err(|e| classify_sftp_error(&path, e.to_string()))?;
            file.write_all(content.as_bytes())
                .await
                .map_err(|e| classify_sftp_error(&path, e.to_string()))?;
            file.shutdown()
                .await
                .map_err(|e| classify_sftp_error(&path, e.to_string()))?;
            return Ok(());
        }

        if self.sftp_only {
            return Err(SshError::SftpOnly);
        }

        let (stage_dir, tmp_path, mut tmp_file) = self.create_isolated_stage_file("payload").await?;
        if let Err(e) = tmp_file.write_all(content.as_bytes()).await {
            self.cleanup_stage_dir(&stage_dir, &tmp_path).await;
            return Err(SshError::Sftp(format!("failed to write staged temp file: {e}")));
        }
        if let Err(e) = tmp_file.shutdown().await {
            self.cleanup_stage_dir(&stage_dir, &tmp_path).await;
            return Err(SshError::Sftp(format!("failed to flush staged temp file: {e}")));
        }

        let inner_cmd = format!(
            "if [ -L {dst} ]; then echo 'Refusing to write through symlink' >&2; exit 1; fi; cat {tmp} > {dst} && rm -f {tmp}",
            tmp = posix_shell_escape(&tmp_path),
            dst = posix_shell_escape(&path),
        );
        let res = self.exec_elevated(&inner_cmd, None, sudo_password, 20).await;
        self.cleanup_stage_dir(&stage_dir, &tmp_path).await;

        let exec_res = res?;
        if exec_res.exit_code != 0 {
            let detail = if exec_res.stderr.trim().is_empty() {
                exec_res.stdout.trim()
            } else {
                exec_res.stderr.trim()
            };
            return Err(SshError::PermissionDenied(format!(
                "elevated write failed (exit {}): {}",
                exec_res.exit_code, detail
            )));
        }

        Ok(())
    }

    pub async fn mkdir(
        &self,
        remote_path: &str,
        use_sudo: bool,
        sudo_password: Option<&str>,
    ) -> SshResult<()> {
        let path = normalize_posix_path(remote_path);
        if !use_sudo {
            return self
                .sftp
                .create_dir(&path)
                .await
                .map_err(|e| classify_sftp_error(&path, e.to_string()));
        }
        let cmd = format!("mkdir -p {}", posix_shell_escape(&path));
        let res = self.exec_elevated(&cmd, None, sudo_password, 15).await?;
        if res.exit_code != 0 {
            return Err(SshError::PermissionDenied(format!(
                "sudo mkdir failed (exit {}): {}",
                res.exit_code,
                res.stderr.trim()
            )));
        }
        Ok(())
    }

    pub async fn rename(
        &self,
        old_path: &str,
        new_path: &str,
        use_sudo: bool,
        sudo_password: Option<&str>,
    ) -> SshResult<()> {
        let old = normalize_posix_path(old_path);
        let new = normalize_posix_path(new_path);
        if !use_sudo {
            return self
                .sftp
                .rename(&old, &new)
                .await
                .map_err(|e| classify_sftp_error(&old, e.to_string()));
        }
        let cmd = format!(
            "mv -- {} {}",
            posix_shell_escape(&old),
            posix_shell_escape(&new)
        );
        let res = self.exec_elevated(&cmd, None, sudo_password, 15).await?;
        if res.exit_code != 0 {
            return Err(SshError::PermissionDenied(format!(
                "sudo mv failed (exit {}): {}",
                res.exit_code,
                res.stderr.trim()
            )));
        }
        Ok(())
    }

    async fn remove_dir_recursive_sftp(&self, root_dir: &str) -> SshResult<()> {
        let mut stack = vec![(root_dir.to_string(), false)];
        while let Some((dir, visited)) = stack.pop() {
            if visited {
                self.sftp
                    .remove_dir(&dir)
                    .await
                    .map_err(|e| classify_sftp_error(&dir, e.to_string()))?;
                continue;
            }
            stack.push((dir.clone(), true));
            let entries = self
                .sftp
                .read_dir(&dir)
                .await
                .map_err(|e| classify_sftp_error(&dir, e.to_string()))?;
            for entry in entries {
                let name = entry.file_name();
                if name == "." || name == ".." {
                    continue;
                }
                let child = if dir == "/" {
                    format!("/{name}")
                } else {
                    format!("{dir}/{name}")
                };
                let meta = entry.metadata();
                if !meta.is_symlink() && meta.is_dir() {
                    stack.push((child, false));
                } else {
                    self.sftp
                        .remove_file(&child)
                        .await
                        .map_err(|e| classify_sftp_error(&child, e.to_string()))?;
                }
            }
        }
        Ok(())
    }

    pub async fn remove(
        &self,
        remote_path: &str,
        is_dir: bool,
        use_sudo: bool,
        sudo_password: Option<&str>,
    ) -> SshResult<()> {
        let path = normalize_posix_path(remote_path);
        if path == "/" {
            return Err(SshError::PermissionDenied(
                "refusing to delete root directory `/`".to_string(),
            ));
        }
        let is_link = self.is_symlink(&path).await;

        if !use_sudo {
            if is_link || !is_dir {
                return self
                    .sftp
                    .remove_file(&path)
                    .await
                    .map_err(|e| classify_sftp_error(&path, e.to_string()));
            }
            match self.sftp.remove_dir(&path).await {
                Ok(()) => return Ok(()),
                Err(err) => {
                    let classified = classify_sftp_error(&path, err.to_string());
                    if matches!(classified, SshError::PermissionDenied(_)) {
                        return Err(classified);
                    }
                    // Likely non-empty directory: use rm -rf when exec is available, or recursive SFTP in SFTP-only mode
                    if self.sftp_only {
                        return self.remove_dir_recursive_sftp(&path).await;
                    }
                    let cmd = format!("env LC_ALL=C rm -rf -- {}", posix_shell_escape(&path));
                    let res = self.exec(&cmd, None, 20).await?;
                    if res.exit_code == 0 {
                        return Ok(());
                    }
                    let lower = res.stderr.to_lowercase();
                    if lower.contains("permission denied") || lower.contains("operation not permitted") {
                        return Err(SshError::PermissionDenied(format!(
                            "{path}: {}",
                            res.stderr.trim()
                        )));
                    }
                    return Err(SshError::Sftp(format!("{path}: {}", res.stderr.trim())));
                }
            }
        }

        let cmd = if is_dir && !is_link {
            format!("rm -rf -- {}", posix_shell_escape(&path))
        } else {
            format!("rm -f -- {}", posix_shell_escape(&path))
        };
        let res = self.exec_elevated(&cmd, None, sudo_password, 20).await?;
        if res.exit_code != 0 {
            return Err(SshError::PermissionDenied(format!(
                "sudo rm failed (exit {}): {}",
                res.exit_code,
                res.stderr.trim()
            )));
        }
        Ok(())
    }

    pub async fn chmod(
        &self,
        remote_path: &str,
        mode_octal: &str,
        use_sudo: bool,
        sudo_password: Option<&str>,
    ) -> SshResult<()> {
        let path = normalize_posix_path(remote_path);
        let cleaned = mode_octal.trim().trim_start_matches('0');
        let mode_val = u32::from_str_radix(if cleaned.is_empty() { "0" } else { cleaned }, 8)
            .map_err(|_| SshError::Sftp(format!("invalid octal mode: {mode_octal}")))?;
        if mode_val > 0o7777 {
            return Err(SshError::Sftp(format!("mode out of range: {mode_octal}")));
        }

        if !use_sudo {
            let mut attrs = FileAttributes::empty();
            attrs.permissions = Some(mode_val);
            return self
                .sftp
                .set_metadata(&path, attrs)
                .await
                .map_err(|e| classify_sftp_error(&path, e.to_string()));
        }

        let cmd = format!(
            "chmod {:04o} -- {}",
            mode_val,
            posix_shell_escape(&path)
        );
        let res = self.exec_elevated(&cmd, None, sudo_password, 15).await?;
        if res.exit_code != 0 {
            return Err(SshError::PermissionDenied(format!(
                "sudo chmod failed (exit {}): {}",
                res.exit_code,
                res.stderr.trim()
            )));
        }
        Ok(())
    }

    /// Streams a local file to a remote path in 64 KB chunks with progress callbacks.
    pub async fn upload_file<F>(
        &self,
        local_path: &Path,
        remote_path: &str,
        use_sudo: bool,
        sudo_password: Option<&str>,
        mut on_progress: F,
    ) -> SshResult<u64>
    where
        F: FnMut(u64, u64),
    {
        self.upload_file_cancellable(
            local_path,
            remote_path,
            use_sudo,
            sudo_password,
            None,
            &mut on_progress,
        )
        .await
    }

    pub async fn upload_file_cancellable<F>(
        &self,
        local_path: &Path,
        remote_path: &str,
        use_sudo: bool,
        sudo_password: Option<&str>,
        cancel: Option<&AtomicBool>,
        on_progress: &mut F,
    ) -> SshResult<u64>
    where
        F: FnMut(u64, u64),
    {
        let dst = normalize_posix_path(remote_path);
        let mut local = tokio::fs::File::open(local_path)
            .await
            .map_err(|e| SshError::Sftp(format!("failed to open local file: {e}")))?;
        let total = local
            .metadata()
            .await
            .map(|m| m.len())
            .unwrap_or(0);

        let (stage_dir_opt, stage_path, mut remote) = if use_sudo {
            if self.sftp_only {
                return Err(SshError::SftpOnly);
            }
            let (dir, file_path, file) = self.create_isolated_stage_file("upload").await?;
            (Some(dir), file_path, file)
        } else {
            let file = self
                .sftp
                .create(&dst)
                .await
                .map_err(|e| classify_sftp_error(&dst, e.to_string()))?;
            (None, dst.clone(), file)
        };

        let mut buf = vec![0u8; 64 * 1024];
        let mut transferred = 0u64;
        loop {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                if let Some(ref dir) = stage_dir_opt {
                    self.cleanup_stage_dir(dir, &stage_path).await;
                }
                return Err(SshError::Sftp("Transfer cancelled".to_string()));
            }
            let n = match local.read(&mut buf).await {
                Ok(n) => n,
                Err(e) => {
                    if let Some(ref dir) = stage_dir_opt {
                        self.cleanup_stage_dir(dir, &stage_path).await;
                    }
                    return Err(SshError::Sftp(format!("local read error: {e}")));
                }
            };
            if n == 0 {
                break;
            }
            if let Err(e) = remote.write_all(&buf[..n]).await {
                if let Some(ref dir) = stage_dir_opt {
                    self.cleanup_stage_dir(dir, &stage_path).await;
                }
                return Err(classify_sftp_error(&stage_path, e.to_string()));
            }
            transferred += n as u64;
            on_progress(transferred, total);
        }
        if let Err(e) = remote.shutdown().await {
            if let Some(ref dir) = stage_dir_opt {
                self.cleanup_stage_dir(dir, &stage_path).await;
            }
            return Err(classify_sftp_error(&stage_path, e.to_string()));
        }

        if let Some(ref stage_dir) = stage_dir_opt {
            let inner_cmd = format!(
                "if [ -L {dst} ]; then echo 'Refusing to write through symlink' >&2; exit 1; fi; cat {tmp} > {dst} && rm -f {tmp}",
                tmp = posix_shell_escape(&stage_path),
                dst = posix_shell_escape(&dst),
            );
            let res = self.exec_elevated(&inner_cmd, None, sudo_password, 60).await;
            self.cleanup_stage_dir(stage_dir, &stage_path).await;
            let exec_res = res?;
            if exec_res.exit_code != 0 {
                return Err(SshError::PermissionDenied(format!(
                    "elevated upload failed (exit {}): {}",
                    exec_res.exit_code,
                    exec_res.stderr.trim()
                )));
            }
        }

        Ok(transferred)
    }

    /// Recursively uploads a local file or directory tree, creating remote directories as needed.
    pub async fn upload_path_recursive<F>(
        &self,
        local_path: &Path,
        remote_path: &str,
        use_sudo: bool,
        sudo_password: Option<&str>,
        cancel: Option<&AtomicBool>,
        mut on_progress: F,
    ) -> SshResult<u64>
    where
        F: FnMut(u64, u64, &str),
    {
        let meta = tokio::fs::symlink_metadata(local_path)
            .await
            .map_err(|e| SshError::Sftp(format!("failed to stat local path: {e}")))?;
        if !meta.is_dir() {
            let fname = local_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("file")
                .to_string();
            return self
                .upload_file_cancellable(
                    local_path,
                    remote_path,
                    use_sudo,
                    sudo_password,
                    cancel,
                    &mut |tr, tot| on_progress(tr, tot, &fname),
                )
                .await;
        }

        let dst_root = normalize_posix_path(remote_path);
        let mut dirs_to_create: Vec<String> = vec![dst_root.clone()];
        let mut files_to_upload: Vec<(PathBuf, String, u64)> = Vec::new();
        let mut total_bytes: u64 = 0;

        let mut stack: Vec<(PathBuf, String)> = vec![(local_path.to_path_buf(), dst_root)];
        let mut visited_dirs: HashSet<PathBuf> = HashSet::new();

        while let Some((cur_local, cur_remote)) = stack.pop() {
            let canon = std::fs::canonicalize(&cur_local).unwrap_or_else(|_| cur_local.clone());
            if !visited_dirs.insert(canon) {
                continue;
            }
            let mut rd = tokio::fs::read_dir(&cur_local)
                .await
                .map_err(|e| SshError::Sftp(format!("failed to read local dir: {e}")))?;
            while let Some(entry) = rd
                .next_entry()
                .await
                .map_err(|e| SshError::Sftp(format!("failed reading local entry: {e}")))?
            {
                let child_local = entry.path();
                let name = entry.file_name().to_string_lossy().into_owned();
                let child_remote = if cur_remote == "/" {
                    format!("/{name}")
                } else {
                    format!("{cur_remote}/{name}")
                };
                let ft = entry
                    .file_type()
                    .await
                    .map_err(|e| SshError::Sftp(format!("failed reading file type: {e}")))?;
                if ft.is_symlink() {
                    continue;
                }
                if ft.is_dir() {
                    dirs_to_create.push(child_remote.clone());
                    stack.push((child_local, child_remote));
                } else if ft.is_file() {
                    let sz = entry.metadata().await.map(|m| m.len()).unwrap_or(0);
                    total_bytes += sz;
                    files_to_upload.push((child_local, child_remote, sz));
                }
            }
        }

        for d in dirs_to_create {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err(SshError::Sftp("Transfer cancelled".to_string()));
            }
            if let Err(err) = self.mkdir(&d, use_sudo, sudo_password).await {
                if matches!(err, SshError::PermissionDenied(_)) {
                    return Err(err);
                }
                if !self.sftp.metadata(&d).await.is_ok_and(|m| m.is_dir()) {
                    return Err(err);
                }
            }
        }

        let mut cumulative: u64 = 0;
        for (lpath, rpath, _) in files_to_upload {
            let fname = lpath
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("file")
                .to_string();
            let base = cumulative;
            let written = self
                .upload_file_cancellable(
                    &lpath,
                    &rpath,
                    use_sudo,
                    sudo_password,
                    cancel,
                    &mut |tr, _| on_progress(base + tr, total_bytes, &fname),
                )
                .await?;
            cumulative += written;
        }

        Ok(cumulative)
    }

    /// Streams a remote file to a local path in 64 KB chunks with progress callbacks.
    pub async fn download_file<F>(
        &self,
        remote_path: &str,
        local_path: &Path,
        mut on_progress: F,
    ) -> SshResult<u64>
    where
        F: FnMut(u64, u64),
    {
        self.download_file_cancellable(remote_path, local_path, None, &mut on_progress)
            .await
    }

    pub async fn download_file_cancellable<F>(
        &self,
        remote_path: &str,
        local_path: &Path,
        cancel: Option<&AtomicBool>,
        on_progress: &mut F,
    ) -> SshResult<u64>
    where
        F: FnMut(u64, u64),
    {
        let src = normalize_posix_path(remote_path);
        let total = self
            .sftp
            .metadata(&src)
            .await
            .ok()
            .and_then(|m| m.size)
            .unwrap_or(0);

        let mut remote = self
            .sftp
            .open(&src)
            .await
            .map_err(|e| classify_sftp_error(&src, e.to_string()))?;
        let mut local = tokio::fs::File::create(local_path)
            .await
            .map_err(|e| SshError::Sftp(format!("failed to create local file: {e}")))?;

        let mut buf = vec![0u8; 64 * 1024];
        let mut transferred = 0u64;
        loop {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err(SshError::Sftp("Transfer cancelled".to_string()));
            }
            let n = remote
                .read(&mut buf)
                .await
                .map_err(|e| classify_sftp_error(&src, e.to_string()))?;
            if n == 0 {
                break;
            }
            local
                .write_all(&buf[..n])
                .await
                .map_err(|e| SshError::Sftp(format!("local write error: {e}")))?;
            transferred += n as u64;
            on_progress(transferred, total);
        }
        local
            .flush()
            .await
            .map_err(|e| SshError::Sftp(format!("local flush error: {e}")))?;
        Ok(transferred)
    }

    /// Recursively downloads a remote file or directory tree into `local_path`.
    pub async fn download_path_recursive<F>(
        &self,
        remote_path: &str,
        local_path: &Path,
        cancel: Option<&AtomicBool>,
        mut on_progress: F,
    ) -> SshResult<u64>
    where
        F: FnMut(u64, u64, &str),
    {
        let src_root = normalize_posix_path(remote_path);
        let meta = self
            .sftp
            .metadata(&src_root)
            .await
            .map_err(|e| classify_sftp_error(&src_root, e.to_string()))?;

        if !meta.is_dir() {
            let fname = src_root.rsplit('/').next().unwrap_or("file").to_string();
            return self
                .download_file_cancellable(&src_root, local_path, cancel, &mut |tr, tot| {
                    on_progress(tr, tot, &fname)
                })
                .await;
        }

        let mut dirs_to_create: Vec<PathBuf> = vec![local_path.to_path_buf()];
        let mut files_to_download: Vec<(String, PathBuf, u64)> = Vec::new();
        let mut total_bytes: u64 = 0;

        let mut stack: Vec<(String, PathBuf)> = vec![(src_root.clone(), local_path.to_path_buf())];
        let mut visited_remote: HashSet<String> = HashSet::new();

        while let Some((cur_remote, cur_local)) = stack.pop() {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                return Err(SshError::Sftp("Transfer cancelled".to_string()));
            }
            let canon = self.canonicalize_path(&cur_remote).await;
            if !visited_remote.insert(canon) {
                continue;
            }
            let entries = self.list_dir(&cur_remote).await?;
            for entry in entries {
                if entry.is_symlink {
                    continue;
                }
                validate_local_entry_name(&entry.name)?;
                let is_regular_or_dir = entry.mode_rwx.is_empty()
                    || entry.mode_rwx.starts_with('-')
                    || entry.mode_rwx.starts_with('d');
                if !is_regular_or_dir {
                    continue;
                }
                let child_local = cur_local.join(&entry.name);
                if entry.is_dir {
                    dirs_to_create.push(child_local.clone());
                    stack.push((entry.path, child_local));
                } else {
                    total_bytes += entry.size;
                    files_to_download.push((entry.path, child_local, entry.size));
                }
            }
        }

        for d in dirs_to_create {
            tokio::fs::create_dir_all(&d)
                .await
                .map_err(|e| SshError::Sftp(format!("failed to create local directory: {e}")))?;
        }

        let mut cumulative: u64 = 0;
        for (rpath, lpath, _) in files_to_download {
            let fname = rpath.rsplit('/').next().unwrap_or("file").to_string();
            let base = cumulative;
            let read_bytes = self
                .download_file_cancellable(&rpath, &lpath, cancel, &mut |tr, _| {
                    on_progress(base + tr, total_bytes, &fname)
                })
                .await?;
            cumulative += read_bytes;
        }

        Ok(cumulative)
    }

    pub async fn exec(
        &self,
        command: &str,
        cwd: Option<&str>,
        timeout_secs: u64,
    ) -> SshResult<ExecResult> {
        let full_cmd = if let Some(dir) = cwd {
            format!("cd {} && {}", posix_shell_escape(dir), command)
        } else {
            command.to_string()
        };
        self.exec_with_stdin(&full_cmd, None, timeout_secs).await
    }

    pub async fn exec_sudo(
        &self,
        command: &str,
        cwd: Option<&str>,
        sudo_password: &str,
        timeout_secs: u64,
    ) -> SshResult<ExecResult> {
        let inner = if let Some(dir) = cwd {
            format!("cd {} && {}", posix_shell_escape(dir), command)
        } else {
            command.to_string()
        };
        let wrapped = format!(
            "sh -c {}",
            posix_shell_escape(&format!(
                "env LC_ALL=C sudo -k -S -p '' sh -c {}",
                posix_shell_escape(&inner)
            ))
        );
        let res = self
            .exec_with_stdin(&wrapped, Some(&format!("{sudo_password}\n")), timeout_secs)
            .await?;
        if res.exit_code != 0 && is_sudo_auth_failure(&res.stderr) {
            return Err(SshError::PermissionDenied(format!(
                "sudo password rejected or lacks privileges: {}",
                res.stderr.trim()
            )));
        }
        Ok(res)
    }

    /// Universal privilege-escalation executor supporting:
    /// - Already running as `root` (`id -u = 0`)
    /// - Passwordless `sudo -n` (AWS EC2 / GCP / Oracle) or `doas -n` (Alpine / OpenBSD)
    /// - Cached password (`sudo -k -S`) only when passwordless elevation is not available
    pub async fn exec_elevated(
        &self,
        command: &str,
        cwd: Option<&str>,
        sudo_password: Option<&str>,
        timeout_secs: u64,
    ) -> SshResult<ExecResult> {
        let inner = if let Some(dir) = cwd {
            format!("cd {} && {}", posix_shell_escape(dir), command)
        } else {
            command.to_string()
        };
        let escaped_inner = posix_shell_escape(&inner);
        let posix_body = format!(
            "if [ \"$(id -u)\" = \"0\" ]; then sh -c {inner}; elif command -v sudo >/dev/null 2>&1; then env LC_ALL=C sudo -n sh -c {inner}; elif command -v doas >/dev/null 2>&1; then env LC_ALL=C doas -n sh -c {inner}; else echo 'WIZSSH_NO_ELEVATION_TOOL' >&2; exit 127; fi",
            inner = escaped_inner
        );
        let wrapper = format!("sh -c {}", posix_shell_escape(&posix_body));
        let res = self.exec_with_stdin(&wrapper, None, timeout_secs).await?;
        if res.exit_code != 0 {
            if res.stderr.contains("WIZSSH_NO_ELEVATION_TOOL") {
                return Err(SshError::PermissionDenied(
                    "Neither sudo nor doas is installed on this server.".to_string(),
                ));
            }
            if is_sudo_auth_failure(&res.stderr) {
                if let Some(pw) = sudo_password {
                    return self.exec_sudo(command, cwd, pw, timeout_secs).await;
                }
                return Err(SshError::PermissionDenied(
                    "sudo password required".to_string(),
                ));
            }
        }
        Ok(res)
    }

    /// Validates a sudo password against the remote host (`sudo -k -S -p '' true`).
    pub async fn verify_sudo_password(&self, sudo_password: &str) -> SshResult<()> {
        let wrapped = format!(
            "sh -c {}",
            posix_shell_escape("env LC_ALL=C sudo -k -S -p '' true")
        );
        let res = self
            .exec_with_stdin(&wrapped, Some(&format!("{sudo_password}\n")), 10)
            .await?;
        if res.exit_code != 0 {
            let detail = if res.stderr.trim().is_empty() {
                res.stdout.trim()
            } else {
                res.stderr.trim()
            };
            return Err(SshError::PermissionDenied(format!(
                "sudo authentication failed (exit {}): {}",
                res.exit_code,
                if detail.is_empty() {
                    "incorrect password or user lacks sudo privileges"
                } else {
                    detail
                }
            )));
        }
        Ok(())
    }

    async fn exec_with_stdin(
        &self,
        command: &str,
        stdin_data: Option<&str>,
        timeout_secs: u64,
    ) -> SshResult<ExecResult> {
        if self.sftp_only {
            return Err(SshError::SftpOnly);
        }
        if self.is_closed() {
            return Err(SshError::Disconnected {
                detail: "SSH connection is already closed".to_string(),
                before_exec: true,
            });
        }

        let started = Instant::now();
        let mut channel = self
            .handle
            .channel_open_session()
            .await
            .map_err(|e| {
                let msg = e.to_string();
                if self.is_closed() || looks_like_transport_disconnect(&msg) {
                    SshError::Disconnected {
                        detail: format!("failed to open exec channel ({msg})"),
                        before_exec: true,
                    }
                } else {
                    SshError::Exec(msg)
                }
            })?;

        channel.exec(true, command).await.map_err(|e| {
            let msg = e.to_string();
            if self.is_closed() || looks_like_transport_disconnect(&msg) {
                SshError::Disconnected {
                    detail: format!("SSH connection dropped while dispatching command ({msg})"),
                    before_exec: false,
                }
            } else {
                SshError::Exec(msg)
            }
        })?;

        if let Some(input) = stdin_data {
            channel.data(input.as_bytes()).await.map_err(|e| {
                let msg = e.to_string();
                if self.is_closed() || looks_like_transport_disconnect(&msg) {
                    SshError::Disconnected {
                        detail: format!("SSH connection dropped while sending stdin ({msg})"),
                        before_exec: false,
                    }
                } else {
                    SshError::Exec(msg)
                }
            })?;
            channel.eof().await.map_err(|e| {
                let msg = e.to_string();
                if self.is_closed() || looks_like_transport_disconnect(&msg) {
                    SshError::Disconnected {
                        detail: format!("SSH connection dropped on stdin EOF ({msg})"),
                        before_exec: false,
                    }
                } else {
                    SshError::Exec(msg)
                }
            })?;
        }

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut stdout_truncated = false;
        let mut stderr_truncated = false;
        let mut exit_code: Option<i32> = None;

        // IMPORTANT (RFC 4254): OpenSSH sends `ChannelMsg::Eof` BEFORE `ChannelMsg::ExitStatus`
        // and `ChannelMsg::Close`. We MUST NOT break on `Eof`, otherwise non-zero exit codes
        // are silently dropped and mistaken for success (exit 0)!
        let wait_fut = async {
            while let Some(msg) = channel.wait().await {
                match msg {
                    ChannelMsg::Data { data } => {
                        if stdout.len() < MAX_EXEC_OUTPUT_BYTES {
                            let take = (MAX_EXEC_OUTPUT_BYTES - stdout.len()).min(data.len());
                            stdout.extend_from_slice(&data[..take]);
                            if take < data.len() {
                                stdout_truncated = true;
                            }
                        } else {
                            stdout_truncated = true;
                        }
                    }
                    ChannelMsg::ExtendedData { data, ext } => {
                        if ext == 1 {
                            if stderr.len() < MAX_EXEC_OUTPUT_BYTES {
                                let take = (MAX_EXEC_OUTPUT_BYTES - stderr.len()).min(data.len());
                                stderr.extend_from_slice(&data[..take]);
                                if take < data.len() {
                                    stderr_truncated = true;
                                }
                            } else {
                                stderr_truncated = true;
                            }
                        }
                    }
                    ChannelMsg::ExitStatus { exit_status } => {
                        exit_code = Some(exit_status as i32);
                    }
                    ChannelMsg::ExitSignal { .. } => {
                        exit_code = Some(128);
                    }
                    ChannelMsg::Close => break,
                    _ => {}
                }
            }
        };

        let timed_out = tokio::time::timeout(Duration::from_secs(timeout_secs.max(1)), wait_fut)
            .await
            .is_err();

        if timed_out {
            // Close our side of the channel so the remote process gets EOF/SIGPIPE on next write.
            let _ = channel.close().await;
            let mut out_str = String::from_utf8_lossy(&stdout).into_owned();
            if stdout_truncated {
                out_str.push_str("\n[WizSSH: output truncated at 1 MB]");
            }
            return Err(SshError::Timeout {
                secs: timeout_secs,
                partial_stdout: out_str,
                partial_stderr: String::from_utf8_lossy(&stderr).into_owned(),
            });
        }

        if exit_code.is_none() && self.is_closed() {
            return Err(SshError::Disconnected {
                detail: "SSH connection dropped before remote command returned an exit status"
                    .to_string(),
                before_exec: false,
            });
        }

        let mut out_str = String::from_utf8_lossy(&stdout).into_owned();
        if stdout_truncated {
            out_str.push_str("\n[WizSSH: output truncated at 1 MB]");
        }
        let mut err_str = String::from_utf8_lossy(&stderr).into_owned();
        if stderr_truncated {
            err_str.push_str("\n[WizSSH: stderr truncated at 1 MB]");
        }

        Ok(ExecResult {
            stdout: out_str,
            stderr: err_str,
            exit_code: exit_code.unwrap_or(-1),
            duration_ms: started.elapsed().as_millis(),
        })
    }

    pub async fn read_vitals(&self) -> SshResult<ServerVitals> {
        // Portable across Ubuntu/Debian/RHEL and minimal Alpine/BusyBox containers:
        // uses /proc/meminfo directly and POSIX `df -P -k` (avoids BusyBox `free -m` & LVM line wraps).
        let cmd = r#"sh -c '
LOAD=$(cut -d" " -f1-3 /proc/loadavg 2>/dev/null || echo "n/a")
MEM=$(awk "/MemTotal:/{t=\$2} /MemAvailable:/{a=\$2} /MemFree:/{f=\$2} END{if(t>0){avail=(a>0?a:f); printf \"%d %d\", int((t-avail)/1024), int(t/1024)} else print \"0 0\"}" /proc/meminfo 2>/dev/null || echo "0 0")
DISK=$(df -P -k / 2>/dev/null | awk "NR==2{p=\$5} END{print (p?p:\"n/a\")}")
UP=$(uptime -p 2>/dev/null || uptime 2>/dev/null | cut -d"," -f1)
echo "LOAD=$LOAD"
echo "MEM=$MEM"
echo "DISK=$DISK"
echo "UP=$UP"
'"#;
        let res = self.exec(cmd, None, 6).await?;
        let mut load_avg = "n/a".to_string();
        let mut mem_used_mb = 0u64;
        let mut mem_total_mb = 0u64;
        let mut disk_root_pct = "n/a".to_string();
        let mut uptime = "n/a".to_string();

        for line in res.stdout.lines() {
            if let Some(v) = line.strip_prefix("LOAD=") {
                load_avg = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("MEM=") {
                let mut parts = v.split_whitespace();
                mem_used_mb = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
                mem_total_mb = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
            } else if let Some(v) = line.strip_prefix("DISK=") {
                disk_root_pct = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("UP=") {
                uptime = v.trim().to_string();
            }
        }

        Ok(ServerVitals {
            load_avg,
            mem_used_mb,
            mem_total_mb,
            disk_root_pct,
            uptime,
        })
    }

    /// Opens an interactive PTY shell channel on the existing SSH connection.
    pub async fn open_pty_channel(
        &self,
        cols: u32,
        rows: u32,
    ) -> SshResult<russh::Channel<client::Msg>> {
        if self.sftp_only {
            return Err(SshError::SftpOnly);
        }
        let channel = self
            .handle
            .channel_open_session()
            .await
            .map_err(|e| SshError::Exec(e.to_string()))?;
        channel
            .request_pty(false, "xterm-256color", cols, rows, 0, 0, &[])
            .await
            .map_err(|e| SshError::Exec(format!("failed to request pty: {e}")))?;
        if self.forward_agent {
            // Request OpenSSH agent forwarding (`auth-agent-req@openssh.com`) on the interactive
            // human PTY channel ONLY (never on AI/MCP `exec` channels). Ignore refusal gracefully
            // if the remote sshd disables AllowAgentForwarding.
            let _ = channel.agent_forward(false).await;
        }
        channel
            .request_shell(false)
            .await
            .map_err(|e| SshError::Exec(format!("failed to request shell: {e}")))?;
        Ok(channel)
    }

    pub async fn disconnect(&self) {
        let _ = self
            .handle
            .disconnect(russh::Disconnect::ByApplication, "closed by user", "en")
            .await;
        for jh in self._jump_handles.iter().rev() {
            let _ = jh
                .disconnect(russh::Disconnect::ByApplication, "closed by user", "en")
                .await;
        }
        if let Some(child) = &self._proxy_child {
            child.terminate();
        }
    }
}

fn looks_binary(bytes: &[u8]) -> bool {
    let sample_len = bytes.len().min(8192);
    let sample = &bytes[..sample_len];
    if sample.contains(&0) {
        return true;
    }
    // Check UTF-8 validity ignoring up to 3 trailing bytes that might be split across a truncation boundary
    let check_len = sample_len.saturating_sub(3);
    if check_len > 0 && std::str::from_utf8(&sample[..check_len]).is_err() {
        let non_text = sample[..check_len]
            .iter()
            .filter(|&&b| b < 0x09 || (b > 0x0d && b < 0x20))
            .count();
        if non_text * 20 > check_len {
            return true;
        }
    }
    false
}

fn classify_sftp_error(path: &str, err: String) -> SshError {
    let lower = err.to_lowercase();
    if lower.contains("permission denied") || lower.contains("permissiondenied") {
        SshError::PermissionDenied(format!("{path}: {err}"))
    } else if looks_like_transport_disconnect(&err) {
        SshError::Disconnected {
            detail: format!("SFTP transport closed on {path}: {err}"),
            before_exec: false,
        }
    } else {
        SshError::Sftp(format!("{path}: {err}"))
    }
}

/// Resolves an OpenSSH `IdentityAgent` directive (custom socket/pipe, `SSH_AUTH_SOCK`, `$ENV_VAR`,
/// `~/...` expansion, or platform fallback including well-known 1Password agent sockets on macOS/Linux).
pub(crate) fn resolve_identity_agent_target(spec: Option<&str>) -> Result<Option<String>, String> {
    if let Some(raw) = spec.map(str::trim).filter(|s| !s.is_empty()) {
        if raw.eq_ignore_ascii_case("none") {
            return Err("SSH agent authentication is disabled (`IdentityAgent none`).".to_string());
        }
        if raw == "SSH_AUTH_SOCK" {
            return Ok(std::env::var("SSH_AUTH_SOCK").ok().filter(|v| !v.is_empty()));
        }
        if let Some(var_name) = raw.strip_prefix('$') {
            let val = std::env::var(var_name).map_err(|_| {
                format!("IdentityAgent environment variable `${var_name}` is not set")
            })?;
            return Ok(Some(val));
        }
        let expanded = if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\"))
        {
            if let Some(home) = dirs::home_dir() {
                home.join(rest).to_string_lossy().into_owned()
            } else {
                raw.to_string()
            }
        } else {
            raw.to_string()
        };
        #[cfg(windows)]
        let expanded = expanded.replace('/', "\\");
        return Ok(Some(expanded));
    }

    #[cfg(unix)]
    {
        if let Ok(sock) = std::env::var("SSH_AUTH_SOCK") {
            if !sock.trim().is_empty() {
                return Ok(Some(sock));
            }
        }
        // macOS/Linux GUI apps launched outside a login shell often lack SSH_AUTH_SOCK:
        // auto-detect well-known 1Password SSH agent sockets if present on disk.
        if let Some(home) = dirs::home_dir() {
            let candidates = [
                home.join("Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"),
                home.join(".1password/agent.sock"),
            ];
            for c in candidates {
                if c.exists() {
                    return Ok(Some(c.to_string_lossy().into_owned()));
                }
            }
        }
        Ok(None)
    }

    #[cfg(windows)]
    {
        Ok(Some(r"\\.\pipe\openssh-ssh-agent".to_string()))
    }
}

/// Loads OpenSSH public keys from configured `IdentityFile` paths (checking `<path>.pub`, `<path>`
/// if it is already a `.pub`, or deriving from an unencrypted private key).
pub(crate) fn load_public_keys_from_paths(paths: &[String]) -> Vec<PublicKey> {
    let mut out = Vec::new();
    for raw in paths {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let pub_candidate = if trimmed.ends_with(".pub") {
            PathBuf::from(trimmed)
        } else {
            PathBuf::from(format!("{trimmed}.pub"))
        };
        if let Ok(contents) = std::fs::read_to_string(&pub_candidate) {
            if let Ok(pk) = PublicKey::from_openssh(contents.trim()) {
                out.push(pk);
                continue;
            }
        }
        if !trimmed.ends_with(".pub") {
            if let Ok(sk) = load_secret_key(Path::new(trimmed), None) {
                out.push(sk.public_key().clone());
            }
        }
    }
    out
}

/// Orders agent identities so keys matching configured `IdentityFile` public keys are tried FIRST.
/// When `identities_only` is true and at least one preferred public key was loaded, restricts
/// authentication strictly to matching agent keys (avoiding `MaxAuthTries` lockouts with 1Password).
/// Removes the legacy 5-key cap (caps at 32 keys to prevent runaway loops).
pub(crate) fn select_agent_identities(
    identities: Vec<PublicKey>,
    preferred_pubkeys: &[PublicKey],
    identities_only: bool,
) -> Vec<PublicKey> {
    const MAX_AGENT_KEYS: usize = 32;
    if preferred_pubkeys.is_empty() {
        return identities.into_iter().take(MAX_AGENT_KEYS).collect();
    }
    let mut matched = Vec::new();
    let mut rest = Vec::new();
    for key in identities {
        if preferred_pubkeys
            .iter()
            .any(|pref| pref.key_data() == key.key_data())
        {
            matched.push(key);
        } else {
            rest.push(key);
        }
    }
    if identities_only {
        matched
    } else {
        matched.extend(rest);
        matched.truncate(MAX_AGENT_KEYS);
        matched
    }
}

async fn authenticate_via_os_agent(
    handle: &mut Handle<ClientHandler>,
    user: &str,
    identity_agent: Option<&str>,
    identity_files: &[String],
    identities_only: bool,
) -> SshResult<bool> {
    let target = resolve_identity_agent_target(identity_agent).map_err(SshError::Auth)?;

    #[cfg(windows)]
    let mut agent = {
        let pipe = target.unwrap_or_else(|| r"\\.\pipe\openssh-ssh-agent".to_string());
        AgentClient::connect_named_pipe(&pipe).await.map_err(|e| {
            SshError::Auth(format!("failed to connect to Windows SSH Agent ({pipe}): {e}"))
        })?
    };

    #[cfg(unix)]
    let mut agent = match target {
        Some(sock_path) => AgentClient::connect_uds(&sock_path).await.map_err(|e| {
            SshError::Auth(format!(
                "failed to connect to SSH Agent socket ({sock_path}): {e}"
            ))
        })?,
        None => AgentClient::connect_env()
            .await
            .map_err(|e| SshError::Auth(format!("failed to connect to SSH_AUTH_SOCK agent: {e}")))?,
    };

    let identities = agent
        .request_identities()
        .await
        .map_err(|e| SshError::Auth(format!("failed to list keys from SSH agent: {e}")))?;

    if identities.is_empty() {
        return Err(SshError::Auth(
            "SSH Agent has no loaded keys (run `ssh-add` or unlock 1Password SSH Agent first)"
                .to_string(),
        ));
    }

    let preferred_pubkeys = load_public_keys_from_paths(identity_files);
    let ordered_keys = select_agent_identities(identities, &preferred_pubkeys, identities_only);
    if ordered_keys.is_empty() {
        return Err(SshError::Auth(
            "IdentitiesOnly is enabled, but none of the configured IdentityFile keys were found in the SSH agent."
                .to_string(),
        ));
    }

    let rsa_hash = handle
        .best_supported_rsa_hash()
        .await
        .map_err(|e| SshError::Auth(e.to_string()))?
        .flatten();

    for key in ordered_keys {
        match handle
            .authenticate_publickey_with(user, key, rsa_hash, &mut agent)
            .await
        {
            Ok(auth) if auth.success() => return Ok(true),
            Ok(_) | Err(_) => continue,
        }
    }

    Ok(false)
}

fn format_posix_mode(mode: u32, is_dir: bool, is_symlink: bool) -> String {
    let mut s = String::with_capacity(10);
    s.push(if is_symlink {
        'l'
    } else if is_dir {
        'd'
    } else {
        '-'
    });
    let flags = [
        (0o400, 'r'),
        (0o200, 'w'),
        (0o100, 'x'),
        (0o040, 'r'),
        (0o020, 'w'),
        (0o010, 'x'),
        (0o004, 'r'),
        (0o002, 'w'),
        (0o001, 'x'),
    ];
    for (bit, ch) in flags {
        s.push(if mode & bit != 0 { ch } else { '-' });
    }
    s
}

/// Validates a remote SFTP entry name before joining it to a local path
/// during recursive downloads, preventing path traversal and Windows drive
/// prefix tricks.
fn validate_local_entry_name(name: &str) -> SshResult<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || name.contains(':')
    {
        return Err(SshError::Sftp(format!(
            "refusing unsafe remote entry name: {name:?}"
        )));
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(std::path::Component::Normal(_)), None) => Ok(()),
        _ => Err(SshError::Sftp(format!(
            "refusing non-normal remote entry name: {name:?}"
        ))),
    }
}

/// Returns true when stderr from `sudo` or `doas` indicates an authentication or
/// privilege-policy failure (rather than the wrapped command itself failing).
fn is_sudo_auth_failure(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("password is required")
        || lower.contains("a password is required")
        || lower.contains("authentication required")
        || lower.contains("authorization required")
        || lower.contains("incorrect password")
        || lower.contains("sorry, try again")
        || lower.contains("is not in the sudoers file")
        || lower.contains("not allowed to execute")
        || ((lower.contains("sudo:") || lower.contains("doas:"))
            && lower.contains("permission denied"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_local_entry_name_rejects_traversal_and_separators() {
        assert!(validate_local_entry_name("normal-file.txt").is_ok());
        assert!(validate_local_entry_name("my file (1).log").is_ok());
        assert!(validate_local_entry_name("").is_err());
        assert!(validate_local_entry_name(".").is_err());
        assert!(validate_local_entry_name("..").is_err());
        assert!(validate_local_entry_name("../etc").is_err());
        assert!(validate_local_entry_name("a\\b").is_err());
        assert!(validate_local_entry_name("C:evil").is_err());
        assert!(validate_local_entry_name("bad\0name").is_err());
    }

    #[test]
    fn is_sudo_auth_failure_matches_sudo_and_doas() {
        assert!(is_sudo_auth_failure("sudo: a password is required"));
        assert!(is_sudo_auth_failure("doas: Authorization required"));
        assert!(is_sudo_auth_failure("Sorry, try again."));
        assert!(is_sudo_auth_failure("alice is not in the sudoers file."));
        assert!(is_sudo_auth_failure("doas: Permission denied"));
        assert!(!is_sudo_auth_failure("cat: /etc/shadow: Permission denied"));
        assert!(!is_sudo_auth_failure("docker: Error response from daemon"));
    }

    #[test]
    fn format_posix_mode_formats_file_dir_symlink() {
        assert_eq!(format_posix_mode(0o644, false, false), "-rw-r--r--");
        assert_eq!(format_posix_mode(0o755, true, false), "drwxr-xr-x");
        assert_eq!(format_posix_mode(0o777, false, true), "lrwxrwxrwx");
    }

    #[test]
    fn transport_error_classification_distinguishes_disconnects_from_timeouts() {
        assert!(SshError::Disconnected {
            detail: "closed".into(),
            before_exec: true
        }
        .is_transport_error());
        assert!(SshError::Disconnected {
            detail: "closed".into(),
            before_exec: true
        }
        .is_pre_exec_disconnect());
        assert!(!SshError::Disconnected {
            detail: "mid-flight".into(),
            before_exec: false
        }
        .is_pre_exec_disconnect());

        assert!(SshError::Exec("SendError".into()).is_transport_error());
        assert!(SshError::Exec("Disconnect".into()).is_transport_error());
        assert!(SshError::Sftp("Connection reset by peer".into()).is_transport_error());
        assert!(SshError::Sftp("Broken pipe".into()).is_transport_error());
        assert!(!SshError::Exec("command timed out after 30s".into()).is_transport_error());
        assert!(!SshError::Sftp("/etc/foo: No such file".into()).is_transport_error());
        assert!(!SshError::PermissionDenied("denied".into()).is_transport_error());
    }

    #[test]
    fn openssh_known_hosts_fallback_trusts_known_detects_change_and_revoked() {
        let key1 = PublicKey::from_openssh(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test1@example",
        )
        .unwrap();
        let key2 = PublicKey::from_openssh(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKKa test2@example",
        )
        .unwrap();
        let fp1 = key1.fingerprint(HashAlg::Sha256).to_string();
        let fp2 = key2.fingerprint(HashAlg::Sha256).to_string();

        let dir = std::env::temp_dir().join(format!("wizssh_kh_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let kh_path = dir.join("known_hosts");
        std::fs::write(
            &kh_path,
            format!(
                "# comment\n\
                 invalid-line-without-key\n\
                 prod.example.com,10.0.0.5 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n\
                 [custom.example.com]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n\
                 @revoked revoked.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n"
            ),
        )
        .unwrap();

        // Matching plain + comma-separated host on port 22 -> Trusted
        assert!(matches!(
            check_openssh_known_hosts_file(&kh_path, "prod.example.com", 22, &key1, &fp1),
            Some(KnownHostStatus::Trusted)
        ));
        assert!(matches!(
            check_openssh_known_hosts_file(&kh_path, "10.0.0.5", 22, &key1, &fp1),
            Some(KnownHostStatus::Trusted)
        ));

        // Matching custom port `[host]:2222` -> Trusted
        assert!(matches!(
            check_openssh_known_hosts_file(&kh_path, "custom.example.com", 2222, &key1, &fp1),
            Some(KnownHostStatus::Trusted)
        ));

        // Key mismatch on known host -> Changed (MITM warning)
        assert!(matches!(
            check_openssh_known_hosts_file(&kh_path, "prod.example.com", 22, &key2, &fp2),
            Some(KnownHostStatus::Changed { .. })
        ));

        // Revoked host key -> Changed (never trusted)
        assert!(matches!(
            check_openssh_known_hosts_file(&kh_path, "revoked.example.com", 22, &key1, &fp1),
            Some(KnownHostStatus::Changed { .. })
        ));

        // Unknown host -> None (falls back to strict WizSSH TOFU prompt)
        assert!(
            check_openssh_known_hosts_file(&kh_path, "unknown.example.com", 22, &key1, &fp1)
                .is_none()
        );

        // Regression: `@revoked` (exact or wildcard `*`) MUST override an already-trusted WizSSH TOFU entry!
        let tofu_store = KnownHostsStore::load(dir.join("tofu.json"));
        tofu_store.trust("revoked.example.com", 22, &fp1).unwrap();
        assert!(matches!(
            evaluate_host_key_status(
                &tofu_store,
                Some(&kh_path),
                "revoked.example.com",
                22,
                &key1,
                &fp1
            ),
            KnownHostStatus::Changed { .. }
        ));

        let wild_kh = dir.join("known_hosts_wild");
        std::fs::write(
            &wild_kh,
            "@revoked * ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n",
        )
        .unwrap();
        tofu_store.trust("any.host.internal", 2222, &fp1).unwrap();
        assert!(matches!(
            evaluate_host_key_status(
                &tofu_store,
                Some(&wild_kh),
                "any.host.internal",
                2222,
                &key1,
                &fp1
            ),
            KnownHostStatus::Changed { .. }
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn known_hosts_supports_wildcards_and_agent_identity_selection_removes_5_key_cap() {
        let key1 = PublicKey::from_openssh(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl k1@test",
        )
        .unwrap();
        let key2 = PublicKey::from_openssh(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKKa k2@test",
        )
        .unwrap();
        let fp1 = key1.fingerprint(HashAlg::Sha256).to_string();

        // Wildcard known_hosts matching (`*.prod.internal` & `[*.prod.internal]:2222` & `!negated`)
        let dir = std::env::temp_dir().join(format!("wizssh_kh_wild_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let kh_path = dir.join("known_hosts");
        std::fs::write(
            &kh_path,
            "*.prod.internal,!blocked.prod.internal ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n\
             [*.staging.internal]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n",
        )
        .unwrap();

        assert!(matches!(
            check_openssh_known_hosts_file(&kh_path, "web01.prod.internal", 22, &key1, &fp1),
            Some(KnownHostStatus::Trusted)
        ));
        assert!(
            check_openssh_known_hosts_file(&kh_path, "blocked.prod.internal", 22, &key1, &fp1)
                .is_none()
        );
        assert!(matches!(
            check_openssh_known_hosts_file(&kh_path, "api.staging.internal", 2222, &key1, &fp1),
            Some(KnownHostStatus::Trusted)
        ));

        // Agent identity ordering: supports >5 keys, prioritizes matching IdentityFile key first,
        // and enforces IdentitiesOnly=true strictly.
        let mut agent_keys = vec![key2.clone(); 8];
        agent_keys.push(key1.clone()); // 9th key (previously dropped by `.take(5)`)

        let all_ordered = select_agent_identities(agent_keys.clone(), &[key1.clone()], false);
        assert_eq!(all_ordered.len(), 9);
        assert_eq!(all_ordered[0].key_data(), key1.key_data());

        let only_matching = select_agent_identities(agent_keys, &[key1.clone()], true);
        assert_eq!(only_matching.len(), 1);
        assert_eq!(only_matching[0].key_data(), key1.key_data());

        // IdentityAgent `none` must return Err; tilde path expands cleanly
        assert!(resolve_identity_agent_target(Some("none")).is_err());
        assert!(resolve_identity_agent_target(Some("~/custom/agent.sock"))
            .unwrap()
            .is_some_and(|p| p.ends_with("agent.sock")));

        // Backward-compatible serde deserialization of legacy `AuthMethod` JSON payloads
        let parsed_agent: AuthMethod = serde_json::from_str(r#"{"method":"ssh_agent"}"#).unwrap();
        assert!(matches!(parsed_agent, AuthMethod::SshAgent { .. }));
        let parsed_key: AuthMethod =
            serde_json::from_str(r#"{"method":"key_file","path":"/tmp/id","passphrase":null}"#)
                .unwrap();
        assert!(matches!(parsed_key, AuthMethod::KeyFile { .. }));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
