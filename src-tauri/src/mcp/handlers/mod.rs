pub(crate) mod exec_ops;
pub(crate) mod files;

use chrono::Utc;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::core::models::{
    ActorOrigin, ApprovalDecision, ApprovalPayload, ApprovalRequest, AuditEvent, CommandRiskTier,
    EnvironmentTier, PathAccessVerdict,
};
use crate::policy::{evaluate_path_access, with_host_path_overrides};
use crate::ssh::client::{AuthMethod, SshError};

use crate::mcp::helpers::{
    dispatch_open_connect_dialog, ensure_live_session_for_mcp, format_ssh_disconnect_message,
    report_ssh_tool_error, tool_text,
};
use crate::mcp::resources::{compact_docker_summary, compact_health_summary};
use crate::mcp::{AiActivityEvent, McpContext};

use self::exec_ops::dispatch_exec_and_ops_tool;
use self::files::{dispatch_file_tool, SessionToolCall};

pub(crate) async fn handle_get_workspace_context(ctx: &McpContext, args: &Value) -> Value {
    let include_pinned = args
        .get("include_pinned_contents")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let all_summaries = ctx.sessions.list_summaries().await;
    let mut visible_sessions: Vec<Value> = Vec::new();
    for s in all_summaries
        .into_iter()
        .filter(|s| s.environment != EnvironmentTier::Locked)
    {
        let bg_active = s.break_glass_remaining_secs.is_some();
        let (can_write_now, sess_write_paths) = match ctx.policies.get_profile(&s.policy_id).await {
            Ok(base_p) => {
                let p = with_host_path_overrides(
                    base_p,
                    &s.extra_read_paths,
                    &s.extra_write_paths,
                );
                let writable = p.mcp_visible
                    && (p.allow_ai_writes || (p.require_break_glass_for_writes && bg_active));
                (writable, p.paths.write_paths)
            }
            Err(_) => (false, Vec::new()),
        };
        visible_sessions.push(json!({
            "session_id": s.session_id,
            "host_alias": s.host_alias,
            "environment": s.environment,
            "policy_id": s.policy_id,
            "read_only": !can_write_now,
            "can_write_now": can_write_now,
            "write_paths": sess_write_paths,
            "sftp_only": s.sftp_only,
            "disconnected": s.disconnected,
            "cwd": s.cwd,
            "selected_path": s.selected_path,
            "pinned_paths": s.pinned_paths,
            "break_glass_active": bg_active,
            "break_glass_remaining_secs": s.break_glass_remaining_secs,
            "auto_approve_active": s.auto_approve_active,
            "auto_approve_scope": s.auto_approve_scope,
            "auto_approve_remaining_secs": s.auto_approve_remaining_secs,
        }));
    }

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
                let can_write_now = profile.mcp_visible
                    && (profile.allow_ai_writes
                        || (profile.require_break_glass_for_writes && bg));
                active_policy = Some(json!({
                    "id": profile.id,
                    "environment": profile.environment,
                    "read_only": !can_write_now,
                    "can_write_now": can_write_now,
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


pub(crate) async fn handle_list_available_hosts(ctx: &McpContext) -> Value {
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


pub(crate) async fn handle_connect_saved_host(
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
                auto_approve_bypass_reason: None,
                suggested_allow_rule: None,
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
        "ssh_agent" => AuthMethod::SshAgent {
            identity_agent: profile.identity_agent.clone(),
            identity_files: profile.key_path.clone().into_iter().collect(),
            identities_only: false,
        },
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
                extra_paths: Vec::new(),
                identity_agent: profile.identity_agent.clone(),
                identities_only: false,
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
    let cfg_match = crate::ssh::config::load_user_ssh_config()
        .into_iter()
        .find(|h| {
            h.alias.eq_ignore_ascii_case(&profile.alias)
                || h.hostname.eq_ignore_ascii_case(&profile.hostname)
        });
    let resolved_forward_agent =
        profile.forward_agent || cfg_match.as_ref().is_some_and(|h| h.forward_agent);
    let resolved_proxy_command = profile
        .proxy_command
        .clone()
        .or_else(|| cfg_match.and_then(|h| h.proxy_command));
    match ctx
        .sessions
        .connect_with_full_options(
            profile.alias.clone(),
            profile.hostname.clone(),
            profile.port,
            profile.user.clone(),
            auth,
            profile.environment,
            false, // NEVER auto-accept unknown host keys from MCP
            profile.proxy_jump.clone(),
            resolved_proxy_command,
            resolved_forward_agent,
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


pub(crate) async fn handle_tools_call(ctx: &McpContext, params: &Value, rpc_id: Option<String>) -> Value {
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

    let call = SessionToolCall {
        ctx,
        args: &args,
        rpc_id,
        session_id,
        sess,
        summary,
        profile,
        bg_active,
    };

    match name {
        "list_directory" | "read_file" | "search_files" | "get_logs" | "propose_file_edit"
        | "list_snapshots" | "rollback_file" => dispatch_file_tool(name, call).await,
        "execute_command"
        | "get_system_health"
        | "get_docker_overview"
        | "docker_inspect_safe"
        | "get_docker_stats"
        | "get_service_status"
        | "docker_container_action" => dispatch_exec_and_ops_tool(name, call).await,
        other => tool_text(format!("Unknown tool: {other}"), true),
    }
}
