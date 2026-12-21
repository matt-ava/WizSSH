use std::collections::HashMap;
use std::sync::Arc;

use chrono::Utc;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::core::models::{
    ActorOrigin, ApprovalDecision, ApprovalPayload, ApprovalRequest, AuditEvent, AutoApproveScope,
    CommandRiskTier, EnvironmentTier, PathAccessVerdict, PolicyProfile,
};
use crate::policy::command_guard::classify_command;
use crate::policy::{
    evaluate_path_access, evaluate_paths_batch, is_secret_denied, with_host_path_overrides,
};
use crate::security::{posix_shell_escape, sha256_hex};
use crate::ssh::client::SshError;
use crate::ssh::manager::{LiveSession, SessionSummary};

use crate::mcp::helpers::{
    ensure_live_session_for_mcp, is_safe_unit_or_container_name, parse_grep_line_path,
    report_ssh_tool_error, tool_text, try_recover_transport_once,
};
use crate::mcp::{AiActivityEvent, McpContext};

pub(crate) struct SessionToolCall<'a> {
    pub ctx: &'a McpContext,
    pub args: &'a Value,
    pub rpc_id: Option<String>,
    pub session_id: &'a str,
    pub sess: Arc<LiveSession>,
    pub summary: SessionSummary,
    pub profile: PolicyProfile,
    pub bg_active: bool,
}

pub(crate) async fn dispatch_file_tool(name: &str, call: SessionToolCall<'_>) -> Value {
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
                        Some(AutoApproveScope::FilesAndCommands | AutoApproveScope::FullDev)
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
                        auto_approve_bypass_reason: None,
                        suggested_allow_rule: None,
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
                        format!(
                            "Write denied: `{raw_path}` (resolved `{real_path}`) is outside `write_paths` for profile `{}` (allowed: {:?}). Add this folder in Edit Host -> Folder Overrides or Policy Editor.",
                            profile.id, profile.paths.write_paths
                        ),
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
        other => tool_text(format!("Unknown file tool: {other}"), true),
    }
}
