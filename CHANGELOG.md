# Changelog

All notable changes to **WizSSH** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-19

### Added
- **Quick `Pause AI` / `Resume AI` Kill Switch** in the active host sidebar card (instantly toggles a live session to `HUMAN-ONLY` and restores its host-configured profile, with full SHA-256 audit logging).
- **MCPB Desktop Extension (`.mcpb`)** packaging (`wizssh-mcp-v0.1.1.mcpb`) with universal macOS + Windows + Linux `wizssh-mcp-proxy` binaries for one-click install in Claude Desktop and MCPB-compatible clients.
- **Official MCP Registry (`io.github.matt-ava/wizssh`)** manifest (`server.json`) and automated OIDC release publishing workflow.
- Automated `SHA256SUMS.txt` generation and single-draft release orchestration in CI.

### Changed
- **Hardened Host-Bound AI Safety Profiles**: removed the 4-button runtime profile switcher from the sidebar in favor of a compact 2×2 host action card (`Edit Host`, `Rules`, `Pause AI`, `Disconnect`); profile changes are now bound to *Edit Host* with live session sync and Rust-enforced no-escalation guard.
- **Deduplicated Host Clicks**: clicking an already connected host in the sidebar or Command Palette now focuses the existing session tab instead of opening duplicate SSH connections.

## [0.1.0] - 2026-12-18

### Added
- **Zero-Trust AI Firewall & Local MCP Bridge**:
  - Embedded Axum JSON-RPC 2.0 MCP server bound strictly to `127.0.0.1` with constant-time Bearer token auth stored in OS Keychain and DNS-rebinding Host/Origin validation.
  - Standalone `wizssh-mcp-proxy` stdio bridge for MCP clients requiring stdio transport (e.g. Claude Desktop).
  - 30-second MCP Setup modal with copy-ready configs for Antigravity, Cursor, VS Code, Claude Code, and Claude Desktop, plus live `Test / Ping MCP` diagnostics.
- **AI Access Profiles & Security Guardrails**:
  - 4 color-coded per-host profiles: **Open**, **Scoped**, **Strict (Read-Only)**, and **Human-Only** (bound to each host configuration; editable via *Edit Host* with live session sync & audit logging).
  - **Secret Shield & DLP Redaction** with deny-first glob matching, symlink canonicalization, post-HITL TOCTOU verification, and secret masking across tool outputs, previews, shell history, and audit rows.
  - **AST Command Guard** splitting shell chains/pipelines, unwrapping `sudo`/`env`/`sh -c`, allowing safe read-only diagnostic chains and stdin-only pipe filters (`grep`, `head`, `tail`, `wc`, `sort`, `uniq`, `cut`, `tr`, safe `awk`, `jq`), separating read-only HITL commands from Break-Glass mutations on `Strict`, and hard-blocking destructive/injection patterns.
  - **HITL Diff & Command Approval Modal** with live command/content editing, pre-write rollback snapshots, taskbar/dock attention flash when unfocused, and 1-click **Approve & Auto-Approve** for `Open` sessions.
  - Timed **Break-Glass** windows (`15m / 30m / 1h / 2h` + `Revoke`) on `Strict` profiles and timed/session **Fast Auto-Approve** on `Open` profiles.
  - Team-shareable validated JSON/TOML policy bundle import/export.
- **Full Native SSH/SFTP Ops Workspace**:
  - Pure-Rust `russh` / `russh-sftp` client with multi-hop `ProxyJump`, `~/.ssh/config` discovery, strict TOFU `known_hosts`, SSH keepalive, explicit disconnect detection, foreground auto-reconnect, and `reconnect_session` MCP tool.
  - Virtualized SFTP File Explorer with bounded background folder sizes, Quick Look, CodeMirror 6 Quick Editor with diff & snapshot rollback, and toggleable `AI Col` permission badges.
  - Single-shot **Server Health & Triage** view and interactive **Docker Topology Map** (`Containers ↔ Networks & Storage`) with safe inspection and HITL-gated actions.
  - Synchronized PTY Terminal (`xterm.js`) shared between docked drawer and full workspace tab with right-click copy/paste, shell history, and command snippets.
- **Tamper-Evident Audit Trail**:
  - SQLite SHA-256 hash-chained audit log (`prev_hash` → `event_hash`) with reason-first display, server-side filters (time, host, profile, actor, outcome, search), live chain verification, and `CSV` / `JSONL (SIEM)` / `Markdown` / replay `.sh` exports.
