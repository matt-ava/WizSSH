# WizSSH

**Native SSH/SFTP desktop client (Rust + Tauri v2 + React) with a local MCP firewall** — let Claude Code, Cursor, Claude Desktop, and VS Code inspect and edit remote Linux servers behind Secret Shield, visual HITL diffs, and 1-click snapshot rollback.

**100% local · Zero telemetry · Apache-2.0 Open Source**

[![CI](https://img.shields.io/github/actions/workflow/status/matt-ava/WizSSH/ci.yml?branch=main&label=CI)](https://github.com/matt-ava/WizSSH/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/matt-ava/WizSSH?include_prereleases&label=Release)](https://github.com/matt-ava/WizSSH/releases)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](./LICENSE)
[![Official MCP Registry](https://img.shields.io/badge/MCP%20Registry-io.github.matt--ava%2Fwizssh-10b981)](https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.matt-ava/wizssh)
[![Glama MCP](https://glama.ai/mcp/servers/matt-ava/WizSSH/badges/score.svg)](https://glama.ai/mcp/servers/matt-ava/WizSSH)

<p align="center">
  <img src="docs/media/ai-security-hitl.gif" alt="WizSSH Secret Shield and Human-in-the-Loop Diff Approval" width="100%" />
</p>

---

## Quickstart & Installation

### 1. Install the WizSSH Desktop App
Download the installer for **macOS (Apple Silicon / Intel)**, **Windows (x64)**, or **Linux (AppImage / deb / rpm)** from [GitHub Releases](https://github.com/matt-ava/WizSSH/releases).

> **Early-release unsigned binaries notice:** Prebuilt installers are compiled transparently by [GitHub Actions](./.github/workflows/release.yml) with `SHA256SUMS.txt` and GitHub SLSA Build Provenance attestations, but are **not yet signed** with paid Apple Developer / Windows EV certificates.
> - **macOS (Gatekeeper):** After moving `WizSSH.app` to `/Applications`, run `xattr -cr /Applications/WizSSH.app` (or build from source below).
> - **Windows (SmartScreen):** Verify the checksum in `SHA256SUMS.txt`, then select *More info → Run anyway* (or build from source).
> - **Linux:** `chmod +x WizSSH_*.AppImage` or install the `.deb` / `.rpm`.

### 2. Connect Your AI Client (Localhost MCP)
Open **WizSSH**, save or connect a host (hosts from `~/.ssh/config` and host keys from `~/.ssh/known_hosts` are detected automatically), then click **MCP** in the top bar:

- **Claude Code:** Copy the one-liner shown in the modal:
  ```bash
  claude mcp add --transport http wizssh "http://127.0.0.1:38471/mcp" \
    --header "Authorization: Bearer <TOKEN>"
  ```
- **Cursor / VS Code / Antigravity:** Paste the localhost HTTP JSON snippet from the modal into `.cursor/mcp.json` or `.vscode/mcp.json`.
- **Claude Desktop (`.mcpb` Desktop Extension or stdio):**
  - **One-click `.mcpb`:** Download `wizssh-mcp-v*.mcpb` from [GitHub Releases](https://github.com/matt-ava/WizSSH/releases) (also indexed on the [Official MCP Registry](https://registry.modelcontextprotocol.io/v0.1/servers?search=io.github.matt-ava/wizssh) as `io.github.matt-ava/wizssh`), install it in Claude Desktop, and paste your local token from WizSSH.
  - **Manual stdio:** Use the bundled `wizssh-mcp-proxy` JSON snippet from the modal.

> Closing the WizSSH window **minimizes to the system tray** so your active SSH sessions and local `127.0.0.1` MCP bridge stay alive in the background (and the window pops back up automatically whenever an AI action needs your HITL approval). Use **Quit WizSSH** in the tray menu to disconnect and exit cleanly.

---

## When to Use WizSSH (and When Not To)

**Good fit:**
- You manage ~3–25 Linux VPS, homelab, or staging/prod servers and use Claude Code, Cursor, or Claude Desktop for debugging and config edits.
- You want **visual diff review + pre-write snapshot rollback** before an agent touches `/etc/nginx` or `docker-compose.yml`, and **Secret Shield** to keep `.env` / SSH keys out of LLM prompts.
- You want per-host guardrails (`Open`, `Scoped`, `Strict`, `Human-Only`) without setting up server-side bastion infrastructure.

**Not the right tool if:**
- You prefer a zero-UI, headless 1-line `npx` SSH MCP bridge or running Claude Code directly over SSH with no desktop app running.
- Your organization already runs server-side access control and session recording (**Teleport**, **Tailscale SSH**, **Boundary**). WizSSH is a **client-side** guardrail for AI assistants, not a replacement for server-side RBAC or least-privilege SSH accounts.
- You currently require `ProxyCommand` (AWS SSM / `cloudflared`), `IdentityAgent` (1Password SSH Agent), SSH certificates, or cross-device sync — those are not yet implemented in `v0.1.x`.

---

## Core Capabilities

- **4 Host-Bound AI Safety Profiles + Instant `Pause AI`**:
  - **`Open`**: Broad diagnostic reads (Secret Shield enforced); edits and state-changing commands prompt via HITL, with optional time-boxed Fast Auto-Approve for non-privileged dev commands (always forces HITL on globs/expansions, `sh -c`, scripting interpreters, and raw encoders like `base64`/`curl`).
  - **`Scoped`**: AI inspects approved paths only; edits require visual Diff + pre-write Snapshot + HITL approval.
  - **`Strict`**: AI read-only on approved paths (`read_paths`); structured diagnostics and pure read-only chains work without Break-Glass, while file edits, Docker container mutations, and privileged commands unlock only during a timed **Break-Glass** window (`15m / 30m / 1h / 2h` + instant `Revoke`).
  - **`Human-Only`**: Completely hidden from MCP discovery, tools, and resources — manual SSH/SFTP/Terminal only.
  - Base profiles are bound to host configuration (editable in *Edit Host*, never silently escalated from the sidebar or MCP); the sidebar provides a 1-click **`Pause AI` / `Resume AI`** kill switch.
- **Secret Shield & DLP Redaction**: Deny-first glob rules (`.env`, `.env.*`, `*.pem`, `*.key`, `id_ed25519*`, `/etc/shadow*`, `.aws/**`, `.kube/config`) with symlink canonicalization, post-HITL SHA-256 TOCTOU checks on writes, and secret masking across tool outputs, previews, shell history, Docker inspect, and audit rows.
- **Shell Command Guard**: Splits shell chains/pipelines, recursively unwraps `sudo`/`env`/`sh -c`/`bash -c`, hard-blocks destructive patterns (`rm -rf /`, `dd if=`, `mkfs`, pipe-to-shell, `/etc/shadow`, `authorized_keys`), and allows safe read-only chains with stdin-only pipe filters (`grep`, `head`, `tail`, `wc`, `sort`, `uniq`, `cut`, `tr`, safe `awk`, `jq`).
- **Zero-Trust Credentials & `~/.ssh/known_hosts`**: AI agents never see passwords, passphrases, or private keys (`connect_saved_host` takes only `alias` + `reason`). Reads existing host keys from `~/.ssh/known_hosts` (read-only, honoring `@revoked` and key-change detection) and falls back to strict TOFU for new hosts.
- **Native SSH/SFTP Ops Workspace**: Virtualized SFTP file browser, CodeMirror 6 Quick Editor with 1-click snapshot rollback, synced PTY terminal (`xterm.js`), single-shot Linux health triage, standalone Docker view, and a local SQLite SHA-256 hash-chained audit log with CSV / JSONL / Markdown / replay `.sh` exports.

<details>
<summary>More workspace demos (Overview, Ops Workspace, MCP Setup &amp; Audit Trail)</summary>

<p align="center">
  <img src="docs/media/demo-hero.gif" alt="WizSSH Workspace Overview" width="100%" />
</p>
<p align="center">
  <img src="docs/media/ops-workspace.gif" alt="WizSSH Files, Health Triage, Docker View and Synced PTY Terminal" width="100%" />
</p>
<p align="center">
  <img src="docs/media/mcp-and-audit.gif" alt="MCP Setup, Live Ping and Local Audit Trail" width="100%" />
</p>

</details>

<details>
<summary>Exposed MCP Tools (18) &amp; Resources (5)</summary>

- **Discovery & Connection**: `get_workspace_context`, `list_available_hosts`, `connect_saved_host`, `reconnect_session`
- **Scoped Files & Logs**: `list_directory`, `read_file`, `search_files`, `get_logs`
- **Safe Mutations (HITL + Snapshot)**: `propose_file_edit`, `execute_command`, `list_snapshots`, `rollback_file`
- **System & Standalone Docker Ops**: `get_system_health`, `get_docker_overview`, `docker_inspect_safe`, `get_docker_stats`, `get_service_status`, `docker_container_action`
- **Resources**: `wizssh://sessions`, `wizssh://active-context`, `wizssh://pinned-context`, `wizssh://policy/{session_id}`, `wizssh://audit-log`

</details>

---

## Build from Source

### Prerequisites
- Rust `1.86+` (`rustup` / `cargo`)
- Node.js `22+` (`npm`)
- Tauri v2 platform deps (WebView2 on Windows, Xcode CLT on macOS, or `libwebkit2gtk-4.1-dev libappindicator3-dev librsvg2-dev patchelf libsecret-1-dev` on Ubuntu/Debian)

```bash
npm install
npm run tauri dev
```

### Tests & Verification
```bash
npm run typecheck
npm run build
cargo test --workspace --lib --bins
cargo check --workspace --tests
```

<details>
<summary>Optional: Local Docker SSH integration test containers</summary>

```bash
mkdir -p tests/docker-env/keys
ssh-keygen -t ed25519 -N "" -f tests/docker-env/keys/test_ed25519
docker compose -f tests/docker-env/docker-compose.yml up -d --build
cargo test --test docker_integration -- --ignored
```

</details>

---

## Documentation & Operational Disclaimer

- [Security Architecture, Threat Model & Non-Goals](./SECURITY.md)
- [Architecture & Workspace Layout](./docs/ARCHITECTURE.md)
- [Changelog](./CHANGELOG.md)
- [Contributing Guide](./CONTRIBUTING.md) · [Code of Conduct](./CODE_OF_CONDUCT.md)
- [Third-Party Notices](./THIRD_PARTY_NOTICES.md)

> **Alpha Software (`v0.1.x` / `v0.2.x`) Notice:** WizSSH is provided **"AS IS"** without warranty of any kind (see [LICENSE](./LICENSE)). Client-side AI guardrails reduce accidental leaks and mistakes, but are not a substitute for server-side least-privilege SSH permissions, backups, or careful human review of every approved command and diff on production systems.

## License

Copyright © 2026 [matt-ava](https://github.com/matt-ava). Licensed under the **[Apache License, Version 2.0](./LICENSE)**. See [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md) for bundled open-source dependency attributions.
