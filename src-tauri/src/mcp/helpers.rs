use chrono::Utc;
use regex::Regex;
use serde_json::{json, Value};
use std::sync::Arc;
use uuid::Uuid;

use crate::core::models::{ActorOrigin, AuditEvent, EnvironmentTier, PolicyProfile};
use crate::security::posix_shell_escape;
use crate::ssh::client::SshError;
use crate::ssh::manager::{LiveSession, SessionSummary};
use crate::storage::SavedHostProfile;

use super::{AiActivityEvent, McpContext, OpenConnectDialogEvent};


pub(crate) fn check_ai_mutation_allowed(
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


pub(crate) fn tool_text(text: impl Into<String>, is_error: bool) -> Value {
    json!({
        "content": [{ "type": "text", "text": text.into() }],
        "isError": is_error,
    })
}


pub(crate) fn is_safe_unit_or_container_name(name: &str) -> bool {
    let re = Regex::new(r"^[a-zA-Z0-9][a-zA-Z0-9._:@-]{0,127}$").unwrap();
    re.is_match(name)
}


pub(crate) const EXEC_DEFAULT_TIMEOUT_SECS: u64 = 60;
pub(crate) const EXEC_MAX_TIMEOUT_SECS: u64 = 240;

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

pub(crate) fn build_env_prefix(env_val: Option<&Value>) -> Result<(String, Vec<(String, String)>), String> {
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
pub(crate) fn parse_grep_line_path(line: &str) -> Option<&str> {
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

pub(crate) fn head_tail_truncate(text: &str, max_chars: Option<usize>) -> (String, bool) {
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

pub(crate) fn extract_command_path_candidates(tok: &str, real_cwd: &str) -> Vec<String> {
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


pub(crate) fn dispatch_open_connect_dialog(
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
        identity_agent: profile.identity_agent.clone(),
        proxy_jump: profile.proxy_jump.clone(),
        proxy_command: profile.proxy_command.clone(),
        forward_agent: profile.forward_agent,
        environment: profile.environment,
        has_saved_secret: profile.has_saved_secret,
        extra_read_paths: profile.extra_read_paths.clone(),
        extra_write_paths: profile.extra_write_paths.clone(),
        failure_kind: failure_kind.to_string(),
        notice,
    });
}


pub(crate) fn command_invokes_privilege_escalation(tokens: &[String]) -> bool {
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

pub(crate) fn format_ssh_disconnect_message(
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

pub(crate) async fn report_ssh_tool_error(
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

pub(crate) async fn ensure_live_session_for_mcp(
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

pub(crate) async fn try_recover_transport_once(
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

