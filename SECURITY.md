# Security Architecture, Threat Model & Policy

WizSSH is designed to reduce the risk of connecting local AI coding agents (Claude Code, Claude Desktop, Cursor, VS Code, Antigravity) to remote Linux servers over SSH/SFTP.

> **Important Scope & Non-Goals (`v0.1.x` / `v0.2.x` Alpha Disclaimer):**
> WizSSH is a **client-side** defense-in-depth guardrail provided **"AS IS"** under the [Apache License 2.0](./LICENSE). It does **not** replace server-side least-privilege SSH users, remote bastion RBAC/session recording (e.g., Teleport, Tailscale SSH), OS/container sandboxing, or human verification. Because the remote SSH account holds whatever privileges you grant it on the target host, the human operator remains solely responsible for reviewing and approving every command, diff, and Break-Glass window executed against production infrastructure.

## Security Controls & Boundaries

### 1. Localhost-Only MCP Bridge & Auth
- The embedded MCP server binds strictly to `127.0.0.1` (default port `38471`) and never listens on external network interfaces.
- HTTP `Host` / `Origin` headers are validated against strict loopback rules (`127.0.0.1` / `[::1]`) to mitigate DNS-rebinding attacks.
- Every `/mcp` JSON-RPC request requires a **Bearer token** verified with a **constant-time comparison**.
  - **Storage boundary:** WizSSH stores the token in the OS Keychain (Windows Credential Manager, macOS Keychain, Linux Secret Service). If the OS keyring service is unavailable (e.g., headless Linux without Secret Service), it falls back to a local file in the user's app data directory (`WizSSH/mcp_token`). Note also that MCP client configs (`.cursor/mcp.json`, `claude_desktop_config.json`) store the local loopback token on disk per each client's own config format.
- The standalone stdio bridge (`wizssh-mcp-proxy`) likewise rejects non-loopback target URLs and CRLF header injection.

### 2. Per-Host AI Access Profiles & Isolation
Every SSH host and active session is governed by one of four profiles (`Open`, `Scoped`, `Strict`, `Human-Only`) bound to the host configuration:
- **`Human-Only` (`locked`)**: Excluded from MCP (`get_workspace_context`, `list_available_hosts`, `connect_saved_host`, and all tools/resources).
- **`Strict` (`prod`)**: AI read-only within configured `read_paths`; structured diagnostics and pure read-only command chains work without Break-Glass, while file edits, Docker container mutations, and privileged commands require an explicit timed **Break-Glass** window plus HITL approval.
- **`Scoped` (`staging`)**: Restricted read/write path scope; edits and mutating commands require human approval.
- **`Open` (`dev`)**: Broad diagnostic reads with **Secret Shield** enabled; edits and state-changing commands require HITL approval, with optional timed **Fast Auto-Approve** for non-privileged dev commands.
  - **Fast Auto-Approve boundary:** Fast Auto-Approve is a workflow convenience for trusted `Open` dev boxes, not an OS sandbox. It never bypasses `hard_block`, `sudo`/`doas`/`su`, or pre-write snapshots, and explicitly refuses to auto-approve commands containing shell expansions/globs (`*`, `?`, `[`, `$`), sub-shell wrappers (`sh`/`bash`/`eval`), scripting interpreters (`python*`, `perl`, `ruby`, `node`, `php`, `awk`), or raw encoders/archive/network tools (`base64`, `xxd`, `tar`, `dd`, `curl`, `wget`, `nc`).
- Base profiles cannot be escalated from the session sidebar or by MCP clients. In-session controls only allow temporary **`Pause AI`** (`Human-Only`, resuming only back to the host's configured profile) or audited, time-boxed Break-Glass / Auto-Approve windows.

### 3. Secret Shield, Canonicalization & TOCTOU Protection
- **Deny-first precedence**: Glob rules matching `.env`, `.env.*`, `*.pem`, `*.key`, `id_rsa*`, `id_ed25519*`, `/etc/shadow*`, `/etc/sudoers*`, `.ssh/**`, `.aws/**`, `.kube/config`, `.docker/config.json`, etc. are evaluated case-insensitively before any allow rule.
- **Path traversal & symlink defense**: Remote paths are lexically normalized and canonicalized (`realpath`) before policy evaluation; SFTP writes reject symbolic links.
- **Post-HITL re-verification**: Before writing a file or executing an approved command/Docker action, WizSSH re-checks profile state, `Human-Only` status, Break-Glass expiration, symlink swaps, and remote SHA-256 content hashes (TOCTOU protection).
- **DLP Redaction**: Regex-based masking redacts common secret patterns (Bearer tokens, GitHub/API keys, AWS keys, PEM private keys, DB connection URLs) before tool outputs, UI previews, shell history suggestions, Docker inspections, or SQLite audit rows are returned or stored. Pattern-based redaction is defense-in-depth and cannot guarantee detection of arbitrary custom or obfuscated secret formats.

### 4. Credential Isolation & Host Key Verification
- AI agents **never** receive passwords, key passphrases, or private keys — `connect_saved_host` accepts only `alias` and `reason`, resolving `ssh_agent`, key files, or Keychain credentials strictly inside Rust.
- Connecting `Strict` (`prod`) hosts via MCP requires HITL approval.
- Host keys are checked against WizSSH's TOFU store and read-only against the user's OpenSSH `~/.ssh/known_hosts` (honoring `@revoked` entries and key-change detection). MCP tools **never** accept `accept_unknown_host_key=true`; unknown keys or host-key mismatches halt the headless connection and hand control back to the human `ConnectDialog`.

### 5. Shell Command Guard & Local Hash-Chained Audit Log
- Shell execution tokenizes commands, splits pipelines/chains (`&&`, `||`, `;`, `|`, subshells), recursively unwraps wrappers (`env`, `sudo`, `doas`, `sh -c`, `bash -c`, etc.), enforces stdin-only pipe filter rules, and classifies every segment against `auto_allow`, `require_hitl`, and `hard_block`. (Note: this is a dedicated shell command tokenizer/guard rather than a full POSIX bash interpreter or kernel sandbox.)
- Every human and AI action is logged to local SQLite with **SHA-256 hash chaining** (`prev_hash` → `event_hash` from `GENESIS`) and write-time secret redaction, with `CSV` (OWASP formula-injection neutralized), `JSONL`, `Markdown`, and replay `.sh` exports.
  - **Audit boundary:** Local SQLite hash chaining detects accidental corruption and casual row edits; it is **not** a remote WORM/SIEM compliance store against an attacker with full local disk write access.

## Privacy & Telemetry

WizSSH makes **zero** telemetry, analytics, or crash-reporting network requests. The desktop frontend enforces a strict Content Security Policy (`default-src 'self'`), and the MCP server listens exclusively on loopback (`127.0.0.1`).

## Supported Versions

Security fixes are applied to the latest `0.x` release and the `main` branch.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.
Instead, report security issues privately via **[GitHub Security Advisories](https://github.com/matt-ava/WizSSH/security/advisories/new)** with steps to reproduce, affected version, and impact details.

- **Initial acknowledgment:** within 72 hours.
- **Disclosure policy:** coordinated disclosure after a fix is released (typically within 14–30 days depending on severity).
