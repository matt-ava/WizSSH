# WizSSH

### Let AI agents debug your Linux servers — without handing them the keys.

**Native SSH/SFTP desktop client (Rust + Tauri v2 + React) with a local MCP firewall** for Claude Code, Cursor, Claude Desktop, and VS Code — behind Secret Shield, visual HITL diffs, and 1-click snapshot rollback.

**100% local · Zero telemetry · Apache-2.0 Open Source**

[![CI](https://img.shields.io/github/actions/workflow/status/matt-ava/WizSSH/ci.yml?branch=main&label=CI)](https://github.com/matt-ava/WizSSH/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/matt-ava/WizSSH?include_prereleases&label=Release)](https://github.com/matt-ava/WizSSH/releases)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](./LICENSE)
[![Official MCP Registry](https://img.shields.io/badge/MCP%20Registry-io.github.matt--ava%2Fwizssh-10b981)](https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.matt-ava/wizssh)
[![Glama MCP](https://glama.ai/mcp/servers/matt-ava/WizSSH/badges/score.svg)](https://glama.ai/mcp/servers/matt-ava/WizSSH)

<p align="center">
  <img src="docs/media/demo-hero.gif" alt="WizSSH — Native SSH/SFTP Workspace with Secret Shield, Visual HITL Diff Approval & Local Audit Log" width="100%" />
</p>

---

## Quickstart

### 1. Install WizSSH

- **macOS (Homebrew — recommended):**
  ```bash
  brew install --cask --no-quarantine matt-ava/tap/wizssh
  ```
- **Direct installers ([GitHub Releases](https://github.com/matt-ava/WizSSH/releases/latest)):**
  [macOS Apple Silicon (`.dmg`)](https://github.com/matt-ava/WizSSH/releases/latest/download/WizSSH-macos-arm64.dmg) · [macOS Intel (`.dmg`)](https://github.com/matt-ava/WizSSH/releases/latest/download/WizSSH-macos-x64.dmg) · [Windows (`.exe`)](https://github.com/matt-ava/WizSSH/releases/latest/download/WizSSH-windows-x64-setup.exe) · [Linux (`.AppImage`)](https://github.com/matt-ava/WizSSH/releases/latest/download/WizSSH-linux-x64.AppImage) · [All assets &amp; `.deb` / `.rpm` / `.msi`](https://github.com/matt-ava/WizSSH/releases/latest)

<details>
<summary>First-run &amp; verification note (unsigned early-release binaries, <code>SHA256SUMS.txt</code> &amp; SLSA Provenance)</summary>

Installers are built transparently by [GitHub Actions](./.github/workflows/release.yml) with `SHA256SUMS.txt` and verifiable [SLSA Build Provenance attestations](https://github.com/matt-ava/WizSSH/attestations) (`gh attestation verify <file> --repo matt-ava/WizSSH`), but are not yet code-signed with paid Apple/Windows certificates:
- **macOS (if downloading `.dmg` manually):** After moving `WizSSH.app` to `/Applications`, run `xattr -cr /Applications/WizSSH.app` (Homebrew `--no-quarantine` above handles this automatically).
- **Windows (SmartScreen):** Verify `SHA256SUMS.txt`, then click *More info → Run anyway* (or build from source).
- **Linux:** `chmod +x WizSSH_*.AppImage` or install the `.deb` / `.rpm`.

</details>

### 2. Connect Your AI Client (Localhost MCP)
Open **WizSSH**, connect or save a host (`~/.ssh/config` and `~/.ssh/known_hosts` are detected automatically), then click **MCP** in the top bar:

- **Claude Code:**
  ```bash
  claude mcp add --transport http wizssh "http://127.0.0.1:38471/mcp" \
    --header "Authorization: Bearer <TOKEN>"
  ```
- **Cursor / VS Code / Antigravity:** Paste the localhost HTTP JSON snippet from the modal into `.cursor/mcp.json` or `.vscode/mcp.json`.
- **Claude Desktop (`.mcpb` or stdio):** Install `wizssh-mcp-v*.mcpb` from [Releases](https://github.com/matt-ava/WizSSH/releases) / [Official MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.matt-ava/wizssh) (`io.github.matt-ava/wizssh`), or use the bundled `wizssh-mcp-proxy` JSON snippet.

*Tip: Closing the window minimizes WizSSH to the system tray so SSH sessions and the local MCP server stay alive (and the window pops up automatically for HITL approvals). Use **Quit WizSSH** in the tray to exit.*

---

## When to Use WizSSH (and When Not To)

- **Good fit:** You manage ~3–25 Linux VPS/homelab/staging boxes with Claude Code, Cursor, or Claude Desktop and want visual diff review, 1-click rollback, Secret Shield redaction, and per-host guardrails without setting up bastion infrastructure.
- **Skip it if:** You want a headless 1-line `npx` SSH MCP with no desktop app; you already use server-side RBAC/recording (**Teleport**, **Tailscale SSH**); or you currently need cross-device cloud sync.

---

## Key Features

- **4 Host-Bound AI Profiles + `Pause AI`**: `Open` (dev + optional 3-scope Fast Auto-Approve: `Files only`, allowlist `Safe Cmds`, or opt-in `Full Dev`), `Scoped` (approved folders + HITL diff), `Strict` (read-only on `read_paths`, writes & Docker mutations locked behind timed **Break-Glass**), and `Human-Only` (hidden from MCP). Base profiles stay bound to *Edit Host*; sidebar offers 1-click `Pause AI`.
- **Secret Shield & DLP Redaction**: Deny-first globs (`.env*`, `*.pem`, `*.key`, `id_ed25519*`, `/etc/shadow*`, `.aws/**`, `.kube/config`, `.bashrc`/`.profile`, `.git/hooks/**`, cron), symlink canonicalization, fail-closed post-HITL SHA-256 TOCTOU checks on edits & rollbacks, and regex masking across outputs, previews, and audit rows.
- **Shell Command Guard**: Splits chains/pipes, recursively unwraps `sudo`/`env`/`sh -c`/`bash -c`, hard-blocks destructive patterns, enforces strict allowlists on `OPEN` Fast Auto-Approve, requires visible HITL review on any per-call `env` injection, and enforces `read_paths` on `STRICT` file-reading commands.
- **Zero-Trust Credentials, `ProxyCommand`, `IdentityAgent` & `~/.ssh/known_hosts`**: Agents never receive passwords or keys (`connect_saved_host` uses `alias` + `reason`). Supports `ProxyCommand` (`cloudflared`, AWS SSM, bastion with CVE-2023-51385 token validation), `IdentityAgent` (1Password SSH Agent & custom sockets/named pipes), human-PTY-only `ForwardAgent` (never exposed to AI/MCP), `IdentitiesOnly`, multi-`IdentityFile`, multi-hop `ProxyJump`, and read-only `~/.ssh/known_hosts` (wildcards, hashed entries, `@revoked` precedence) with strict TOFU for new hosts.
- **Native Ops Workspace**: Virtualized SFTP browser, CodeMirror 6 Quick Editor + pre-write snapshots, synced PTY terminal (`xterm.js`), Linux health triage, standalone Docker view, and a local SQLite SHA-256 hash-chained audit log (`CSV` / `JSONL` / `Markdown` / `.sh` exports).

<details>
<summary>More demos (Secret Shield &amp; HITL, Ops Workspace, MCP Setup &amp; Audit)</summary>

<p align="center">
  <img src="docs/media/ai-security-hitl.gif" alt="Secret Shield & HITL Diff Approval" width="100%" />
</p>
<p align="center">
  <img src="docs/media/ops-workspace.gif" alt="Files, Health Triage, Docker View & PTY Terminal" width="100%" />
</p>
<p align="center">
  <img src="docs/media/mcp-and-audit.gif" alt="MCP Setup, Live Ping & Local Audit Log" width="100%" />
</p>

</details>

<details>
<summary>Exposed MCP Tools (18) &amp; Resources (5)</summary>

- **Discovery & Connection:** `get_workspace_context`, `list_available_hosts`, `connect_saved_host`, `reconnect_session`
- **Files & Logs:** `list_directory`, `read_file`, `search_files`, `get_logs`
- **Mutations & Rollback:** `propose_file_edit`, `execute_command`, `list_snapshots`, `rollback_file`
- **System & Standalone Docker:** `get_system_health`, `get_docker_overview`, `docker_inspect_safe`, `get_docker_stats`, `get_service_status`, `docker_container_action`
- **Resources:** `wizssh://sessions`, `wizssh://active-context`, `wizssh://pinned-context`, `wizssh://policy/{session_id}`, `wizssh://audit-log`

</details>

---

## Build from Source

Requires Rust `1.86+`, Node.js `22+`, and Tauri v2 platform deps (WebView2 on Windows, Xcode CLT on macOS, or `libwebkit2gtk-4.1-dev libappindicator3-dev librsvg2-dev patchelf libsecret-1-dev` on Ubuntu/Debian).

```bash
npm install
npm run tauri dev
```

<details>
<summary>Tests &amp; optional local Docker SSH targets</summary>

```bash
npm run typecheck && npm run build
cargo test --workspace --lib --bins
cargo check --workspace --tests
```

```bash
mkdir -p tests/docker-env/keys
ssh-keygen -t ed25519 -N "" -f tests/docker-env/keys/test_ed25519
docker compose -f tests/docker-env/docker-compose.yml up -d --build
cargo test --test docker_integration
```

</details>

---

## Documentation & License

- [Security Architecture & Threat Model](./SECURITY.md) · [Architecture](./docs/ARCHITECTURE.md) · [Changelog](./CHANGELOG.md)
- [Contributing](./CONTRIBUTING.md) · [Code of Conduct](./CODE_OF_CONDUCT.md) · [Third-Party Notices](./THIRD_PARTY_NOTICES.md)

> **Alpha (`v0.x`) Notice:** Provided **"AS IS"** without warranty under the [Apache License, Version 2.0](./LICENSE). Client-side guardrails reduce mistakes, but never replace server-side least-privilege SSH accounts, backups, or careful human review on production servers.

Copyright © 2026 [matt-ava](https://github.com/matt-ava) · Licensed under **[Apache-2.0](./LICENSE)**.
