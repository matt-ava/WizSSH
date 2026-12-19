# WizSSH Architecture

WizSSH is built as a **Tauri v2** desktop application with a pure-Rust SSH/SFTP & security core (`src-tauri`), a React 19 + TypeScript UI (`src`), and an optional loopback stdio bridge binary (`crates/wizssh-mcp-proxy`) for MCP clients that require stdio transport.

## High-Level Overview

```mermaid
flowchart LR
    IDE["AI Client / IDE\n(Claude, Cursor, Antigravity, VS Code)"] -->|"HTTP + Bearer Token\n(or stdio proxy)"| MCP["Local MCP Server\n127.0.0.1 (Axum)"]
    UI["Desktop UI\n(React 19 + Tailwind + xterm.js + CodeMirror)"] <-->|"Tauri IPC + Events"| CORE["Rust AppState & Core"]
    MCP --> POL["Policy Engine & Command Guard\n+ Secret Shield + Redactor"]
    MCP -->|"HITL Diff / Command Prompt"| UI
    MCP --> AUD["SQLite Audit Sink\n(SHA-256 Hash Chain)"]
    CORE --> AUD
    POL --> SESS["SessionManager\n(russh + russh-sftp + ProxyJump)"]
    SESS <-->|"Encrypted SSH/SFTP"| SRV["Remote Servers"]
```

## Workspace Structure

- **`src/`** — React 19 + TypeScript + Tailwind v4 frontend:
  - `App.tsx`, `stores/useWorkspaceStore.ts`, `lib/tauri.ts`: multi-session workspace, sidebar host inventory & compact Host Settings card, OPEN Fast Auto-Approve & STRICT Break-Glass timers, foreground auto-reconnect, AI Activity Pulse, HITL modal queue.
  - `components/explorer/FileExplorer.tsx` & `components/editor/QuickEditorModal.tsx`: virtualized SFTP browser, background bounded folder size calculation (`du -sk`), AI Permissions column (`AI Col`), CodeMirror 6 editor with diff & 1-click snapshot rollback.
  - `components/monitor/ServerHealthView.tsx`: single-shot remote triage (CPU, load, RAM/Swap, disks/inodes, systemd units, listening ports, zombie & anomaly detection).
  - `components/docker/DockerStandaloneView.tsx`: Docker topology graph (`Containers ↔ Networks & Storage`) with safe inspection & HITL-gated container actions.
  - `components/terminal/SyncedMiniTerminal.tsx`: synchronized PTY terminal (`xterm.js`) shared between docked drawer and full workspace tab, with PuTTY/Windows-Terminal right-click copy/paste, shell history & snippet library.
  - `components/policy/PolicyEditorModal.tsx`, `components/mcp/McpSetupModal.tsx`, `components/mcp/HitlApprovalModal.tsx`, `components/audit/AuditDrawer.tsx`: AI Access Profiles UI (`Overview` / `Edit Rules` + JSON/TOML team bundle import/export), 30-second MCP config & live bridge ping, HITL approval with diff/command editing & OPEN quick auto-approve, and tamper-evident Audit Trail.
- **`src-tauri/src/`** — Rust backend (`wizssh_lib`):
  - `core/`: domain models (`EnvironmentTier`, `PolicyProfile`, `AuditEvent`, `ApprovalRequest`) and extension traits (`PolicyProvider`, `AuditSink`, `ApprovalChannel`, `CredentialProvider`).
  - `ssh/`: pure-Rust `russh` / `russh-sftp` client, multi-hop `ProxyJump` tunneling, keepalive & transport disconnect classification, `~/.ssh/config` parser, and shared session lifecycle (`SessionManager`).
  - `policy/`: TOML preset & custom profile loader, glob matcher (`evaluate_paths_batch`), team bundle serializer/validator, and shell command AST analyzer (`command_guard`) with pure stdin-only pipe filter & read-only classification.
  - `security/`: `SecretRedactor`, `KnownHostsStore` (strict TOFU), `SudoPasswordCache` (TTL + `Zeroizing`), `OsKeyringProvider`, path normalizer & POSIX escaper.
  - `audit/`: SQLite `AuditSink` with write-time DLP redaction, parameterized filter queries, SHA-256 hash chaining (`prev_hash` → `event_hash`), integrity verifier, and `CSV` / `JSONL` / `Markdown` / `.sh` exporters.
  - `snapshots/`: SQLite pre-write content snapshots & unified diff generator.
  - `monitor/` & `docker/`: portable Linux system triage & Docker runtime parser/inspector.
  - `mcp/`: Axum localhost JSON-RPC 2.0 MCP server, HITL channel (`DesktopApprovalChannel`), and tool/resource handlers.
- **`crates/wizssh-mcp-proxy/`** — Lightweight standalone Rust binary translating MCP stdio framing to localhost HTTP + Bearer authentication (enforcing loopback-only targets).
- **`templates/policies/`** — Embedded TOML defaults for `dev` (`Open`), `staging` (`Scoped`), `prod` (`Strict`), and `locked` (`Human-Only`).

## Open-Core Trait Boundaries

All security-critical subsystems are decoupled behind async traits in `src-tauri/src/core/traits.rs`:
1. `PolicyProvider` — local TOML store today; extensible to centralized team policy sync.
2. `AuditSink` — local hash-chained SQLite today; extensible to syslog / SIEM forwarding.
3. `ApprovalChannel` — desktop HITL modal today; extensible to 4-eyes Slack/Teams approvals.
4. `CredentialProvider` — OS Keychain (`keyring`) today; extensible to enterprise secret managers.
