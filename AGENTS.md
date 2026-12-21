# WizSSH — Engineering & Agent Steering Guide

This file documents the architecture, security invariants, build/test commands, and release pipeline for contributors and AI coding agents working on **WizSSH**.

## 1. Product & Architecture Overview

**WizSSH** is a native desktop SSH/SFTP workspace (Tauri v2 + Rust + React 19/TypeScript) with an embedded local Zero-Trust MCP firewall so AI agents (Claude, Cursor, VS Code, Antigravity, etc.) can inspect and operate remote servers safely.

- **Frontend** (`src/`): React 19, TypeScript, Vite, Tailwind CSS v4, Zustand, CodeMirror 6, `xterm.js`.
- **Desktop Core & MCP Firewall** (`src-tauri/src/`):
  - `ssh/`: Pure-Rust `russh` / `russh-sftp` client, multi-hop `ProxyJump`, `~/.ssh/config` parser, read-only `~/.ssh/known_hosts` + strict TOFU verification.
  - `policy/`: Per-host AI safety profiles (`OPEN`, `SCOPED`, `STRICT`, `HUMAN-ONLY`), Shell Command Guard (`command_guard.rs` with recursive `sh -c`/`bash -c` unwrapping), Secret Shield glob/symlink enforcement, Break-Glass & hardened Auto-Approve windows.
  - `mcp/`: Localhost Axum JSON-RPC 2.0 MCP server (`127.0.0.1:38471/mcp`) exposing 18 tools with `protocolVersion` negotiation.
  - `security/`: Constant-time Bearer token auth (OS Keychain + local fallback), DNS-rebinding Host/Origin guard, DLP secret redactor, path normalization & shell escaping.
  - `audit/`: Local SQLite SHA-256 hash-chained audit trail (`prev_hash` → `event_hash`) + CSV/JSONL/Markdown/replay `.sh` exports.
  - `snapshots/`: Pre-edit remote file snapshots and rollback diffs.
  - `monitor/`, `docker/`, `ipc/`: Single-shot host health telemetry, standalone Docker view & safe inspect, Tauri IPC handlers, and System Tray (minimize-to-tray keeps SSH + MCP alive; HITL requests unhide/focus window).
- **Stdio Proxy Sidecar** (`crates/wizssh-mcp-proxy/`): Standalone concurrent stdio ↔ loopback HTTP bridge for stdio-only MCP clients (e.g., Claude Desktop) and `.mcpb` Desktop Extensions.

## 2. Non-Negotiable Security Invariants

Never weaken or bypass these invariants when adding features:

1. **Loopback-Only MCP**: Both the embedded MCP server and `wizssh-mcp-proxy` must bind/connect exclusively to `127.0.0.1` / `localhost`, require Bearer auth, and reject invalid Host/Origin headers.
2. **Host-Bound Profiles (No Silent Runtime Escalation)**:
   - AI safety profiles are configured per host in *Edit Host* (`save_host_profile` syncs live sessions + logs to audit).
   - Runtime switching in `set_session_environment` only allows downgrading/toggling to `HUMAN-ONLY` (`Pause AI` / `Resume AI` back to the host's configured profile) — never silently escalating privileges above the host profile.
3. **Secret Shield & TOCTOU**: Deny-first glob matching, symlink canonicalization, post-HITL TOCTOU verification before writes, and secret redaction across tool outputs, file previews, shell history, and audit rows.
4. **STRICT (`PROD`) Separation**: Read-only observation commands/chains and stdin-only pipe filters follow read-only guard rules (`read_paths` enforced on read-only file-reading commands); read-only HITL approval remains separated from Break-Glass write/Docker mutation escalation. `OPEN` Fast Auto-Approve (`FilesOnly` / `FilesAndCommands` allowlist / opt-in `FullDev`) is strictly limited to `OPEN` (`dev`) sessions and must never bypass Secret Shield, `hard_block`, `sudo`/privilege escalation, or per-call `env` HITL review (`FilesAndCommands` additionally enforces `fast_auto_approve_allow` and blocks globs/expansions, `sh -c`/`bash -c`, scripting interpreters, and raw encoders).
5. **Audit Trail Integrity**: Every AI action, policy override, profile change, `Pause AI`/`Resume AI`, and Break-Glass event must be recorded in the local SHA-256 hash-chained audit log with secrets redacted before persistence.
6. **License Consistency**: WizSSH is licensed under **Apache-2.0** (`LICENSE`, `Cargo.toml`, `package.json`, `mcpb/manifest.json`, `src/lib/tauri.ts`, `src-tauri/src/ipc/mod.rs`). Keep all GitHub Actions pinned to full 40-char commit SHAs.

## 3. UI & Product Conventions

- **Terminology**: Use `Profile` (not `Env`) consistently across UI labels, tooltips, and audit exports.
- **Active Host Sidebar Card**: Single-row action bar (`Edit Host`, `Pause AI` ↔ `Resume AI`, `Disconnect` icon) with the profile badge clickable to inspect profile rules. Do not reintroduce a duplicate `Rules` button or 4-button runtime profile switcher.
- **Session Deduplication**: Clicking an already connected host in the sidebar or Command Palette must focus its existing tab rather than opening a duplicate SSH connection.
- **MCP Tool Parity**: Whenever adding, renaming, or removing MCP tools in `src-tauri/src/mcp/mod.rs`, update the tool list in `mcpb/manifest.json` to keep exact 1-to-1 parity.

## 4. Build, Test & Validation Commands

Run these before committing code changes:

```bash
npm run typecheck
npm run build
cargo test --workspace --lib --bins
cargo check --workspace --tests
```

### Critical Sidecar Build Rule (`tauri-build` Collision Avoidance)

Always build `wizssh-mcp-proxy` using a separate `--target-dir target-proxy` when bundling with Tauri:

```bash
cargo build --release -p wizssh-mcp-proxy --target-dir target-proxy
```

Building `wizssh-mcp-proxy` in the shared `target/` directory causes `tauri-build` to panic with `IsADirectory` / `PermissionDenied` on Linux and macOS CI runners.

## 5. Release, MCPB & Official MCP Registry Flow

### Version Sync Checklist
When cutting release `vX.Y.Z`, keep the version synchronized across:
- `Cargo.toml` (`[workspace.package] version`)
- `package.json` & `package-lock.json`
- `src-tauri/tauri.conf.json`
- `src/lib/tauri.ts` (web-preview fallback)
- `mcpb/manifest.json`
- `server.json` (`version` and `packages[0].identifier` tag URL)
- `CHANGELOG.md`

### Automated CI Pipeline
1. **Push tag `vX.Y.Z`** → triggers `.github/workflows/release.yml`:
   - `create-release`: creates (or reuses) a **single Draft Release** and verifies tag == `src-tauri/tauri.conf.json` version (prevents parallel matrix duplicate drafts).
   - `publish-tauri`: builds macOS (arm64 & x64), Windows (x64), and Linux (x64) installers with bundled `wizssh-mcp-proxy`, uploads them to the shared `releaseId`, and uploads proxy binaries as workflow artifacts.
   - `finalize-release` (`macos-latest`): combines macOS arm64+x64 proxies via `lipo -create`, packages universal `wizssh-mcp-vX.Y.Z.mcpb`, injects the real `fileSha256` into release `server.json`, and generates + uploads `SHA256SUMS.txt` across all release assets.
2. **Publish Release on GitHub** → automatically triggers `.github/workflows/publish-mcp-registry.yml`:
   - Downloads the release `server.json`, verifies the live `.mcpb` asset HTTP 200 & SHA-256 integrity, verifies `mcp-publisher` via Sigstore `cosign`, authenticates via GitHub OIDC (`id-token: write`, no secrets), and publishes `io.github.matt-ava/wizssh` to the Official MCP Registry.

### Schema Constraints
- `server.json` must validate against `https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json` (`description` ≤ 100 chars, `fileSha256` = 64 lowercase hex chars, `identifier` on GitHub Releases containing `"mcp"`).
- `mcpb/manifest.json` targets MCPB spec `0.3` (`server.type: "binary"` with `platform_overrides` for `darwin`, `win32`, `linux`).
