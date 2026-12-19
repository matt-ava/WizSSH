# WizSSH

> **The AI-Safe Remote SSH/SFTP Workspace** — Let **Claude**, **Cursor**, **Antigravity**, and **VS Code** inspect and troubleshoot your servers without handing them the keys to production.

[![CI](https://img.shields.io/github/actions/workflow/status/matt-ava/WizSSH/ci.yml?branch=main&label=CI)](https://github.com/matt-ava/WizSSH/actions/workflows/ci.yml)
[![Releases](https://img.shields.io/github/v/release/matt-ava/WizSSH?include_prereleases&label=Download)](https://github.com/matt-ava/WizSSH/releases)
[![License: FSL-1.1-Apache-2.0](https://img.shields.io/badge/License-FSL--1.1--Apache--2.0-blue.svg)](./LICENSE)
[![Built with Tauri v2](https://img.shields.io/badge/Tauri-v2-24C8DB?logo=tauri&logoColor=white)](https://v2.tauri.app/)
[![Rust + React](https://img.shields.io/badge/Backend-Pure%20Rust-orange?logo=rust)](./Cargo.toml)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-matt-ava-wizssh-293add8e/badge.svg)](https://www.tensorblock.co/mcp/servers/github-matt-ava-wizssh-293add8e)

<p align="center">
  <img src="docs/media/demo-hero.gif" alt="WizSSH Workspace — Secret Shield, HITL Diff Approval, Health, Docker Map & Tamper-Evident Audit Trail" width="100%" />
</p>

---

## Why WizSSH?

Giving an AI coding agent raw SSH credentials (or an unrestricted SSH MCP server) means a single prompt injection or typo can leak `.env` secrets or break production. Keeping AI disconnected entirely means manual copy-paste debugging forever.

**WizSSH acts as the visual Zero-Trust firewall between your servers and your AI tools:**

| Capability | Raw SSH MCP Server | Traditional SSH Client | **WizSSH** |
| :--- | :---: | :---: | :---: |
| Fast Native SFTP, Editor, Terminal, Health & Docker UI | ❌ | ✅ | ✅ |
| Built-in Local MCP Bridge (`127.0.0.1` + Bearer Auth) | ✅ | ❌ | ✅ |
| **Secret Shield** (`.env`, keys, shadow/sudoers blocked) | ❌ | N/A | ✅ |
| **HITL Diff & Command Approval** + Pre-Write Snapshots | ❌ | N/A | ✅ |
| **Runtime AI Access Profiles** (`Open` / `Scoped` / `Strict` / `Human-Only`) | ❌ | N/A | ✅ |
| **Tamper-Evident SHA-256 Audit Trail** (CSV / JSONL / MD / `.sh`) | ❌ | Basic logs | ✅ |

---

## AI Access Profiles, Secret Shield & HITL Approval

- **4 Color-Coded AI Access Profiles (Switchable at Runtime)**:
  - **Open (`dev`)**: AI reads freely (Secret Shield always ON) and proposes edits with HITL confirmation — plus optional timed/session **Fast Auto-Approve** (from the top bar or directly inside the HITL popup) that never bypasses Secret Shield, `hard_block`, `sudo`, or pre-write snapshots.
  - **Scoped (`staging`)**: AI inspects approved folders only; writes require Diff + Snapshot + HITL approval.
  - **Strict (`prod`)**: AI Read-Only by default (structured triage tools and pure read-only diagnostic chains work smoothly without Break-Glass; read-only HITL commands prompt normally); file writes, container mutations, and privileged commands unlock only during a timed **Break-Glass** window (`15m / 30m / 1h / 2h` + instant `Revoke`).
  - **Human-Only (`locked`)**: Completely hidden from MCP discovery, tools, and resources — manual SSH/SFTP/Terminal only.
- **Secret Shield & DLP Redaction**: Automatically blocks sensitive files (`.env`, `*.pem`, `*.key`, `id_ed25519*`, `/etc/shadow*`, `.aws/**`, `.kube/config`) with symlink canonicalization + post-HITL TOCTOU hash verification, and masks tokens across tool outputs, logs, shell history, and audit rows.
- **AST Command Guard**: Splits shell chains/pipes, unwraps `sudo`/`env`/`sh -c`, auto-allows safe diagnostic chains with stdin-only pipe filters (`grep`, `head`, `tail`, `wc`, `sort`, `uniq`, `cut`, `tr`, safe `awk`, `jq`), and hard-blocks destructive/injection patterns.
- **Zero-Trust On-Demand Host Connection**: Agents can list non-locked saved profiles (`list_available_hosts`) and request connection (`connect_saved_host`) without ever seeing passwords or keys — missing credentials or unknown `known_hosts` fingerprints seamlessly open the human `ConnectDialog`.
- **Team-Shareable Policy Bundles**: Export and import validated JSON/TOML AI Access Profiles across DevOps & Security teams with enforced `Human-Only` safety invariants.

<p align="center">
  <img src="docs/media/ai-security-hitl.gif" alt="AI Access Profiles Overview, Secret Shield Path Tester and Live HITL Diff Approval" width="100%" />
</p>

---

## Full Ops Workspace (Files, Health, Docker & Synced Terminal)

- **Virtualized SFTP File Explorer**: Fast directory browsing with bounded background folder/archive size calculation (`KB / MB / GB / TB`), multi-selection, Quick Look, CodeMirror 6 Quick Editor with 1-click snapshot rollback, and toggleable **AI Col** permission badges (`Ctrl/Cmd+Shift+L`).
- **System Health & Triage**: Single-shot Linux telemetry for CPU, load, RAM/Swap, disks/inodes, failed systemd units, listening sockets, zombies, and anomaly alerts.
- **Docker Topology Map**: Interactive 2-column graph (`Containers ↔ Networks & Storage`) with safe container inspection, live stats, and HITL-gated start/stop/restart actions.
- **Synced PTY Terminal (`Ctrl+\``)**: Shares one live PTY and scrollback between the docked drawer and full workspace tab, with right-click copy/paste, recent/most-used shell history, and saved command snippets.
- **Resilient SSH Transport**: Built-in SSH keepalive, explicit disconnect detection (never silent failure), automatic foreground reconnect for the active host, and `reconnect_session` for MCP agents.

<p align="center">
  <img src="docs/media/ops-workspace.gif" alt="WizSSH Files, Health Triage, Docker Topology Map and Synced PTY Terminal" width="100%" />
</p>

---

## 30-Second MCP Quickstart & Tamper-Evident Audit Trail

1. Open **WizSSH** and click **MCP** in the top bar (or bottom status bar).
2. Choose your AI client preset:
   - **Antigravity / Cursor / VS Code**: Copy the localhost HTTP JSON config (Bearer token auto-generated and stored in OS Keychain).
   - **Claude Code**: Copy and run the one-liner CLI command shown in the modal:
     ```bash
     claude mcp add --transport http wizssh http://127.0.0.1:<PORT>/mcp \
       --header "Authorization: Bearer <TOKEN>"
     ```
   - **Claude Desktop**: Copy the stdio config pointing to the bundled `wizssh-mcp-proxy` binary.
3. Click **Test / Ping MCP** inside the modal to verify live JSON-RPC latency and advertised tools.
4. Review every Human and AI action in the **Audit Trail** (`Ctrl/Cmd+J`) backed by SQLite SHA-256 hash chaining (`prev_hash` → `event_hash`), reason-first summaries, server-side time/host/profile/actor/outcome filters, live chain verification, and **CSV / SIEM JSONL / Markdown / Replay `.sh`** exports.

<p align="center">
  <img src="docs/media/mcp-and-audit.gif" alt="30-Second MCP Bridge Setup, Live Ping and Tamper-Evident SHA-256 Audit Trail" width="100%" />
</p>

### Exposed MCP Tools & Resources

- **Discovery & Connection**: `get_workspace_context`, `list_available_hosts`, `connect_saved_host`, `reconnect_session`
- **Scoped Files & Logs**: `list_directory`, `read_file`, `search_files`, `get_logs`
- **Safe Mutations (HITL + Snapshot)**: `propose_file_edit`, `execute_command` (AST Command Guard, configurable `timeout_secs`, per-call `env`, head+tail truncation), `list_snapshots`, `rollback_file`
- **System & Docker Ops**: `get_system_health`, `get_docker_overview`, `docker_inspect_safe`, `get_docker_stats`, `get_service_status`, `docker_container_action` (HITL)
- **Resources**: `wizssh://sessions`, `wizssh://active-context`, `wizssh://pinned-context`, `wizssh://policy/{session_id}`, `wizssh://audit-log`

---

## Installation & Verification

Download prebuilt installers for **Windows**, **macOS (Apple Silicon & Intel)**, and **Linux** from [GitHub Releases](https://github.com/matt-ava/WizSSH/releases) (each installer bundles the `wizssh-mcp-proxy` stdio bridge).

> **Code-signing notice (early `v0.1.x` releases):** Prebuilt binaries are built transparently via [GitHub Actions](./.github/workflows/release.yml) and are not yet signed with a paid Apple Developer / Windows EV certificate.
> - **Windows (SmartScreen)**: Click *More info → Run anyway* after verifying the release checksum, or build directly from source below.
> - **macOS (Gatekeeper)**: After moving `WizSSH.app` to `/Applications`, clear the quarantine attribute with:
>   ```bash
>   xattr -cr /Applications/WizSSH.app
>   ```
> - **Linux**: Mark the `.AppImage` executable (`chmod +x WizSSH_*.AppImage`) or install the `.deb` package.

---

## Documentation

- [Security Policy & Zero-Trust Threat Model](./SECURITY.md)
- [Architecture & Workspace Layout](./docs/ARCHITECTURE.md)
- [Changelog](./CHANGELOG.md)
- [Contributing Guide](./CONTRIBUTING.md)

---

## Development Setup

### Prerequisites
- Rust (`rustup` / `cargo` 1.86+)
- Node.js 20+ (`npm`)
- Platform Tauri v2 dependencies (WebView2 on Windows, Xcode CLT on macOS, `libwebkit2gtk-4.1-dev` + `libsecret-1-dev` on Ubuntu/Debian)
- Docker *(optional, for running the local SSH/SFTP integration containers)*

### Quick Start

```bash
npm install
npm run tauri dev
```

### Local SSH Integration Test Containers (Optional)

```powershell
mkdir -Force tests/docker-env/keys
ssh-keygen -t ed25519 -N '""' -f tests/docker-env/keys/test_ed25519
docker compose -f tests/docker-env/docker-compose.yml up -d --build
```

### Running Tests & Builds

```bash
cargo test --workspace --lib --bins
cargo check --workspace --tests
npm run typecheck
npm run build
```

---

## License

Copyright © 2026 [matt-ava](https://github.com/matt-ava).

WizSSH is licensed under the **[Functional Source License, Version 1.1, Apache 2.0 Future License (FSL-1.1-Apache-2.0)](./LICENSE)**.

- **Free for personal and internal company use**: You can inspect the source, build from source, modify, and deploy WizSSH internally across your engineering/SRE/security teams at zero cost.
- **No competing commercial repackaging**: Rebranding, reselling, or bundling WizSSH into a competing commercial product/SaaS is restricted for 2 years.
- **Guaranteed Open-Source conversion**: Each release automatically converts to **Apache License 2.0** two years after its public release date.
