use serde_json::{json, Value};

pub(crate) fn handle_tools_list() -> Value {
    let ro = json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    });
    json!({
        "tools": [
            {
                "name": "get_workspace_context",
                "description": "List MCP-visible SSH sessions (with `read_only` / `can_write_now` flags), active `session_id`, `cwd`, pinned files, and active policy. Call first if `session_id` is unknown.",
                "annotations": ro,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "include_pinned_contents": {
                            "type": "boolean",
                            "default": false,
                            "description": "Include secret-redacted contents of pinned files (default false)."
                        }
                    },
                    "required": []
                }
            },
            {
                "name": "list_available_hosts",
                "description": "List saved SSH host profiles visible to MCP (excludes HUMAN-ONLY hosts and secrets), connection state, and headless auth readiness.",
                "annotations": ro,
                "inputSchema": {
                    "type": "object",
                    "properties": {}
                }
            },
            {
                "name": "connect_saved_host",
                "description": "Connect on-demand to a saved host by alias (never HUMAN-ONLY). Uses SSH Agent/Keychain internally, asks HITL on STRICT, and opens Connect dialog if credentials or TOFU trust are needed.",
                "annotations": {
                    "readOnlyHint": false,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": true
                },
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "alias": { "type": "string", "description": "Host alias from `list_available_hosts`." },
                        "reason": { "type": "string", "description": "Short reason for connecting." }
                    },
                    "required": ["alias", "reason"]
                }
            },
            {
                "name": "reconnect_session",
                "description": "Reconnect a dropped non-LOCKED SSH session, preserving policy, `cwd`, Break-Glass state, and `known_hosts` checks.",
                "annotations": {
                    "readOnlyHint": false,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": true
                },
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session_id": { "type": "string" },
                        "reason": { "type": "string" }
                    },
                    "required": ["session_id"]
                }
            },
            {
                "name": "list_directory",
                "description": "List remote directory entries via SFTP within policy `read_paths` and Secret Shield.",
                "annotations": ro,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "session_id": { "type": "string" },
                        "path": { "type": "string" },
                        "limit": { "type": "integer", "default": 200, "description": "Max entries (1..1000)." },
                        "offset": { "type": "integer", "default": 0 },
                        "pattern": { "type": "string", "description": "Case-insensitive filename substring filter." }
                    },
                    "required": ["session_id", "path"]
                }
            },
            {
                "name": "read_file",
                "description": "Read a remote text file (canonicalizes symlinks, enforces `read_paths` + Secret Shield, redacts secrets).",
                "annotations": ro,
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
                "description": "Search remote filenames or text inside an allowed directory (policy-filtered and secret-redacted).",
                "annotations": ro,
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
                "description": "Tail lines from a log file, systemd unit, or Docker container (policy-gated and secret-redacted).",
                "annotations": ro,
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
                "description": "Propose a remote file edit via surgical `edits` ([{old_text, new_text}]) or full `new_content`. Requires HITL Diff approval (and Break-Glass on STRICT) with automatic rollback snapshot.",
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
                        "new_content": { "type": "string", "description": "Full content (new or small files)." },
                        "edits": {
                            "type": "array",
                            "description": "Sequential search-and-replace edits (preferred for existing configs).",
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
                "description": "Run a shell command through Command Guard, Secret Shield, and HITL firewall. Prefer `get_system_health`/`get_docker_overview` for triage. Clean `auto_allow` chains auto-run; mutations require HITL (and Break-Glass on STRICT). Non-empty `env` always requires HITL.",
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
                        "timeout_secs": { "type": "integer", "default": 60, "minimum": 5, "maximum": 240 },
                        "env": {
                            "type": "object",
                            "additionalProperties": { "type": "string" },
                            "description": "Per-call env vars (`[A-Za-z_][A-Za-z0-9_]*`, always triggers HITL; loader/runtime vars blocked)."
                        },
                        "max_output_chars": { "type": "integer", "minimum": 500, "maximum": 200000 }
                    },
                    "required": ["session_id", "command", "reason"]
                }
            },
            {
                "name": "list_snapshots",
                "description": "List pre-edit rollback snapshots stored for a remote file.",
                "annotations": ro,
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
                "description": "Propose restoring a remote file from a snapshot (requires write scope, Break-Glass on STRICT, and HITL Diff approval).",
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
                "description": "Collect read-only Linux health & anomaly triage (CPU, RAM, disks, top procs, failed units, ports). Works on STRICT without HITL.",
                "annotations": ro,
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
                "description": "Inspect standalone Docker containers, stacks, networks, and mounts without exposing env vars. Works on STRICT without HITL.",
                "annotations": ro,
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
                "description": "Inspect container diagnostics (ExitCode, OOMKilled, health logs, limits, mounts) with `.Config.Env` excluded and secrets redacted.",
                "annotations": ro,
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
                "description": "Capture live Docker container CPU, memory, I/O, and PID usage sorted by memory %.",
                "annotations": ro,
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
                "description": "Inspect systemd service status, failed units, and active timers (secret-redacted).",
                "annotations": ro,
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
                "description": "Start, stop, or restart a standalone Docker container (blocked on K8s/Swarm; requires Break-Glass on STRICT and HITL approval).",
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
