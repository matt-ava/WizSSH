# Changelog

All notable changes to **WizSSH** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.1] - 2026-12-21

### Added
- **SSH `ProxyCommand` Support** (`cloudflared access ssh`, AWS SSM `aws ssm start-session`, custom bastion relays): parses `ProxyCommand` from `~/.ssh/config` (preserving quotes and `ProxyCommand none` first-match-wins), persists per host in *Connect / Edit Host*, expands `%h`/`%p`/`%r`/`%n`/`%%` with strict CVE-2023-51385 anti-injection validation, enriches GUI `PATH` on macOS/Linux/Windows without login-shell stdout pollution, captures `stderr` diagnostics on handshake failures, and guarantees child process cleanup on disconnect or error.
- **Human-Only SSH Agent Forwarding (`ForwardAgent`)**: forwards the local SSH agent (`\\.\pipe\openssh-ssh-agent` on Windows, `SSH_AUTH_SOCK` / `IdentityAgent` Unix socket on macOS/Linux) exclusively to interactive **human PTY terminal** channels so `git pull` / `git fetch` works inside WizSSH just like native OpenSSH — while **never** exposing agent forwarding to AI/MCP `exec` channels or intermediate `ProxyJump` hops. Auto-detected from `~/.ssh/config` and configurable per host.
- **3-Scope `OPEN` Fast Auto-Approve (`Files only` / `Safe Cmds` / `Full Dev`)**: added explicit opt-in **`Full Dev`** mode on `OPEN` (`dev`) sessions for frictionless debugging (`docker exec`, `curl`, scripts, globs) while keeping **Secret Shield**, `hard_block`, `sudo`, per-call `env` HITL, and pre-write snapshots strictly enforced.

### Fixed
- **Auto-Approve Friction & Top Bar ↔ HITL Modal Alignment**: fixed `HitlApprovalModal` silently resetting command requests to `files_only` (downgrading active sessions), made scope toggles in the top bar apply immediately when active, recognized harmless `2>&1` / `2>/dev/null` stderr redirections and `cd` chains in the command guard, added a HITL bypass explanation banner with 1-click **Approve & Allow** and **Approve & Full Dev (Session)** shortcuts, and unified labels/controls across top bar and modal.
- **`STRICT` (`prod`) Break-Glass Writes & Stale Policy Override**: expanded default `STRICT` and `SCOPED` `write_paths` to cover standard server directories (`/home/**`, `/opt/**`, `/srv/**`, `/var/www/**`, `/etc/nginx/**`, `/tmp/**`) so Break-Glass unlocks HITL Diff writes outside nginx; auto-upgraded unmodified legacy `prod.toml`/`staging.toml` snapshots on disk; updated **Reset to Default** to remove the stale override TOML file rather than freezing old defaults.

## [0.3.0] - 2026-12-20

### Security
- **Explicit Allowlist for `OPEN` Fast Auto-Approve**: replaced heuristic fast-auto-approve with an explicit per-profile TOML allowlist (`commands.fast_auto_approve_allow`, configurable in *Policy Editor* for `Open` profiles, rejecting wildcard `*` and stripped from non-`Open` profiles) backed by defense-in-depth blocks (`find`, `xargs`, `sed`, `docker run/exec/cp/inspect`, `git -c`, `make`).
- **Mandatory HITL & Blocklist for Per-Call `env`**: expanded blocked environment variables (`LD_*`, `DYLD_*`, `BASH_FUNC_*`, `GIT_CONFIG_*`, etc.), validated path-like `env` values against Secret Shield, blocked `env` on `Strict` without Break-Glass, and required visible HITL review in the approval modal whenever `env` is non-empty.
- **Fail-Closed TOCTOU & `STRICT read_paths` Enforcement**: `propose_file_edit` and `rollback_file` now abort fail-closed on post-HITL hash mismatch or unexpected remote file creation; `Strict` read-only file commands now enforce `read_paths` across bare relative paths and implicit `cwd`; `search_files` replaced greedy regex parsing with a non-greedy parser and symlink-canonicalized prefix checks.
- **Expanded Secret Shield & Local Data Hardening**: added persistence/indirect-execution targets (`.bashrc`, `.bash_profile`, `.profile`, `.zshrc`, `.git/hooks/**`, `/etc/cron*`, `/var/spool/cron/**`) to `deny_paths`; enforced `0o700`/`0o600` Unix permissions on `data_dir`, SQLite DBs, `known_hosts.json`, and `mcp_token`; forced corrupted `workspace.db` profile tiers to fail closed to `Human-Only`; enforced loopback `Host`/`Origin` validation on `/health`; ensured OpenSSH `@revoked` overrides cached `known_hosts` trust.

### Added
- **Real-World SSH Config & Agent Support**: added `IdentityAgent` support (1Password SSH Agent auto-detection, custom Unix sockets / Windows named pipes, `SSH_AUTH_SOCK`, `$VAR`, `none`, persisted per host and editable in *Connect Dialog*), `IdentitiesOnly`, multi-`IdentityFile` iteration with OpenSSH agent-first authentication, expanded agent key scanning (up to 32 keys prioritizing configured `.pub` identities), OpenSSH top-to-bottom first-match-wins `Host` precedence, multi-level `Include` globs, and `known_hosts` wildcard/negation host matching.
- **Zero-Friction Onboarding & Zero-Telemetry Feedback**: promoted 1-click **Try Firewall Demo** CTA in the empty state and added a discreet **Feedback** link in the status bar via `tauri-plugin-opener` strictly allowlisted to `https://github.com/matt-ava/WizSSH/**`.
- **Docker Integration CI & Stable Release Aliases**: added an end-to-end `docker-integration` CI job, fixed `tests/docker-env` bind-mounts (`./keys:/tmp/keys:ro`), and published 4 versionless stable download aliases (`WizSSH-macos-arm64.dmg`, `WizSSH-macos-x64.dmg`, `WizSSH-windows-x64-setup.exe`, `WizSSH-linux-x64.AppImage`) covered by `SHA256SUMS.txt` and SLSA Build Provenance attestations.

### Changed
- **Modular MCP Core & Compact Tool Schemas**: split `mcp/mod.rs` into focused submodules (`tools_schema`, `resources`, `helpers`, `handlers/{mod,files,exec_ops}`), compacted the 18 tool descriptions (~35% token reduction with automated 1:1 `mcpb/manifest.json` parity test), and exposed `read_only` and `can_write_now` in `get_workspace_context`.
- **Updated Threat Model & Docs**: aligned `SECURITY.md` and `README.md` with the `v0.3.0` hardening controls, stable download URLs, and explicit client-side security boundaries.

## [0.2.0] - 2026-12-19

### Added
- **System Tray (Minimize-to-Tray)**: closing the WizSSH window now hides it to the system tray so active SSH sessions and the local `127.0.0.1` MCP server stay alive for Claude Desktop, Cursor, and Claude Code; incoming HITL approvals and connect prompts automatically restore and focus the window. Use **Quit WizSSH** in the tray menu to disconnect and exit cleanly.
- **Read-Only `~/.ssh/known_hosts` Verification**: trusts hosts already verified in your standard OpenSSH `known_hosts` file (supporting plain hostnames, `[host]:port`, comma-separated lists, OpenSSH `|1|...` hashed entries, `@revoked` keys, and MITM change detection) before falling back to strict TOFU.
- **GitHub SLSA Build Provenance Attestations** (`actions/attest-build-provenance`) for all release assets and grouped Dependabot security updates.
- Open-source governance files: `THIRD_PARTY_NOTICES.md`, `CODE_OF_CONDUCT.md`, `.github/PULL_REQUEST_TEMPLATE.md`, and `AGENTS.md`.

### Security
- **Recursive `sh -c` / `bash -c` Unwrapping**: Shell Command Guard now inspects inner shell payloads so wrapped destructive commands stay `HardBlock` and Secret Shield inspects inner file paths.
- **Hardened `OPEN` Fast Auto-Approve**: refuses silent auto-approval on shell globs/expansions (`*`, `?`, `$`), sub-shell wrappers, scripting interpreters (`python*`, `node`, `perl`, `awk`), and raw encoders/network tools (`base64`, `xxd`, `tar`, `curl`, `nc`).
- **Fixed `STRICT` Docker Break-Glass**: `docker_container_action` now unlocks behind HITL when a timed Break-Glass window is active on `STRICT`, while keeping `HUMAN-ONLY` permanently blocked.
- **Enforced `STRICT` Read Scope**: read-only file-reading commands (`cat`, `head`, `tail`, `grep`, `rg`, `find`, etc.) now enforce `read_paths` scope on `STRICT` when Break-Glass is inactive.

### Changed
- **Relicensed to Apache-2.0** (OSI-approved Open Source) consistently across `LICENSE`, Rust crates, `package.json`, `mcpb/manifest.json`, and app metadata.
- **MCP Protocol Negotiation**: `initialize` now negotiates supported MCP protocol versions (`2024-11-05`, `2025-03-26`, `2025-06-18`).
- **Onboarding & UX Cleanups**: `McpSetupModal` now opens on `Claude Code` (with `.mcpb` guidance in `Claude Desktop`), removed local test defaults from `ConnectDialog`, defaulted `Approve & Auto` scope safely to `files_only`, added an onboarding hint to `list_available_hosts` when empty, and removed unused `i18next` scaffolding.
- **Supply Chain CI**: pinned all GitHub Actions to 40-char commit SHAs (Node 24 native, zero deprecation warnings), added `cargo clippy` and `cargo check --workspace --tests` in CI.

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
