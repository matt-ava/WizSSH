use serde_json::{json, Value};

use crate::core::models::{AuditEvent, EnvironmentTier, PathAccessVerdict};
use crate::docker::DockerOverview;
use crate::monitor::SystemHealthReport;
use crate::policy::{evaluate_path_access, with_host_path_overrides};

use super::McpContext;


pub(crate) async fn handle_resources_list(ctx: &McpContext) -> Value {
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

pub(crate) async fn handle_resources_read(ctx: &McpContext, params: &Value) -> Result<Value, String> {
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


pub(crate) fn compact_health_summary(report: &SystemHealthReport) -> Value {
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

pub(crate) fn compact_docker_summary(overview: &DockerOverview) -> Value {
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

