use std::collections::HashMap;
use std::sync::Arc;

use chrono::Utc;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::core::models::{
    ActorOrigin, ApprovalDecision, ApprovalPayload, ApprovalRequest, AuditEvent, AutoApproveScope,
    CommandRiskTier, EnvironmentTier, PathAccessVerdict,
};
use crate::docker::{
    collect_docker_stats, detect_and_list_docker, inspect_container_safe, run_container_action,
    validate_container_ref, DockerContainerAction, DockerRuntimeMode,
};
use crate::monitor::{collect_system_health, inspect_service_status};
use crate::policy::command_guard::{
    classify_command, command_blocks_fast_auto_approve, extract_command_segments,
    extract_command_tokens, extract_strict_file_read_paths, suggest_fast_auto_approve_rule,
};
use crate::policy::{evaluate_path_access, is_secret_denied};
use crate::ssh::client::SshError;

use crate::mcp::helpers::{
    build_env_prefix, check_ai_mutation_allowed, command_invokes_privilege_escalation,
    ensure_live_session_for_mcp, extract_command_path_candidates, head_tail_truncate,
    report_ssh_tool_error, tool_text, try_recover_transport_once, EXEC_DEFAULT_TIMEOUT_SECS,
    EXEC_MAX_TIMEOUT_SECS,
};
use crate::mcp::AiActivityEvent;

use super::files::SessionToolCall;

pub(crate) async fn dispatch_exec_and_ops_tool(name: &str, call: SessionToolCall<'_>) -> Value {
    let SessionToolCall {
        ctx,
        args,
        rpc_id,
        session_id,
        mut sess,
        summary,
        profile,
        bg_active,
    } = call;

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

            // Optional OPEN (`dev`) Fast Auto-Approve:
            // - `FilesAndCommands` / `profile.auto_approve_commands`: explicit allowlist (`fast_auto_approve_allow`).
            // - `FullDev`: explicit opt-in unrestricted dev commands on `OPEN` sessions.
            // Neither mode EVER bypasses Secret Shield (already checked above), `hard_block`,
            // `sudo`/`doas`/`su`, or per-call `env` HITL review.
            let invokes_priv = use_sudo || command_invokes_privilege_escalation(&cmd_tokens);
            let is_full_dev_window = summary.environment == EnvironmentTier::Dev
                && matches!(summary.auto_approve_scope, Some(AutoApproveScope::FullDev));
            let is_allowlist_cmd_auto = summary.environment == EnvironmentTier::Dev
                && (matches!(
                    summary.auto_approve_scope,
                    Some(AutoApproveScope::FilesAndCommands)
                ) || profile.auto_approve_commands);
            let fast_auto_block_reason = if invokes_priv {
                Some("sudo / privilege escalation requires HITL")
            } else if has_custom_env {
                Some("custom environment variables always require HITL")
            } else if is_full_dev_window {
                None
            } else {
                command_blocks_fast_auto_approve(command, &profile.commands)
            };
            let open_cmd_auto_enabled = is_full_dev_window || is_allowlist_cmd_auto;
            let auto_approve_cmd_decision = if needs_hitl
                && summary.environment == EnvironmentTier::Dev
                && fast_auto_block_reason.is_none()
                && class.tier != CommandRiskTier::HardBlock
            {
                if is_full_dev_window {
                    Some("auto_approved_full_dev")
                } else if matches!(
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

                let auto_approve_bypass_reason = if open_cmd_auto_enabled {
                    fast_auto_block_reason.map(|r| r.to_string())
                } else {
                    None
                };
                let suggested_allow_rule = if summary.environment == EnvironmentTier::Dev
                    && !invokes_priv
                    && !has_custom_env
                {
                    suggest_fast_auto_approve_rule(command, &profile.commands)
                } else {
                    None
                };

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
                        auto_approve_bypass_reason,
                        suggested_allow_rule,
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
                    Some(AutoApproveScope::FullDev)
                ) {
                    Some("auto_approved_full_dev")
                } else if matches!(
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
                        auto_approve_bypass_reason: if summary.environment == EnvironmentTier::Dev
                            && use_sudo
                            && (matches!(
                                summary.auto_approve_scope,
                                Some(AutoApproveScope::FilesAndCommands | AutoApproveScope::FullDev)
                            ) || profile.auto_approve_commands)
                        {
                            Some("sudo / privilege escalation requires HITL".to_string())
                        } else {
                            None
                        },
                        suggested_allow_rule: None,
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
        other => tool_text(format!("Unknown exec/ops tool: {other}"), true),
    }
}
