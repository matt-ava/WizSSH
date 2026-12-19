# Security Policy & Zero-Trust Model

WizSSH is engineered to let local AI coding agents (Claude Code, Claude Desktop, Cursor, Antigravity, VS Code) assist with remote server triage and administration **without turning an LLM prompt injection into unrestricted production SSH access**.

## Security Guarantees

### 1. Localhost-Only MCP Bridge & Constant-Time Auth
- The embedded MCP server binds strictly to `127.0.0.1` on an ephemeral/local port and never listens on public network interfaces.
- HTTP `Host` / `Origin` headers are validated against strict loopback rules (`127.0.0.1` / `[::1]`) to mitigate DNS-rebinding attacks.
- Every `/mcp` JSON-RPC call requires a **Bearer token** stored in the OS Keychain (Windows Credential Manager, macOS Keychain, Linux Secret Service) and verified with a **constant-time comparison**.
- The optional stdio bridge (`wizssh-mcp-proxy`) likewise rejects non-loopback target URLs.

### 2. Per-Host AI Access Profiles & Isolation
Every SSH host and active session is governed by one of four profiles (`Open`, `Scoped`, `Strict`, `Human-Only`) bound to the host configuration:
- **`Human-Only` (`locked`)**: Completely hidden from MCP (`get_workspace_context`, `list_available_hosts`, `connect_saved_host`, and all tools/resources).
- **`Strict` (`prod`)**: AI strictly Read-Only on approved paths; read-only diagnostics work without Break-Glass, while writes and mutating/privileged actions remain locked unless an explicit human **Break-Glass timer** is active.
- **`Scoped` (`staging`)**: Restricted read scope; edits and mutating commands require human approval.
- **`Open` (`dev`)**: Broad diagnostic reads with **Secret Shield** always enforced; edits and state-changing commands require Human-in-the-Loop (HITL) approval (with optional timed Fast Auto-Approve that never bypasses Secret Shield, `hard_block`, `sudo`, or pre-write snapshots).
- AI Access Profiles are bound to each host's configuration and cannot be escalated from the session sidebar or by MCP clients. In-session controls only allow temporary **Pause AI** (`Human-Only` restriction, resuming only back to the host's configured profile) or audited, time-boxed **Break-Glass** / **Auto-Approve** windows; changing a host's base profile requires editing the host settings (with confirmation when raising permissions, logged to the audit trail).

### 3. Secret Shield, Canonicalization & TOCTOU Protection
- **Deny-first precedence**: Glob rules matching `.env`, `.env.*`, `*.pem`, `*.key`, `id_rsa*`, `id_ed25519*`, `/etc/shadow*`, `/etc/sudoers*`, `.ssh/**`, `.aws/**`, `.kube/config`, `.docker/config.json`, etc. are evaluated case-insensitively before any allow rule.
- **Path traversal & symlink defense**: Remote paths are lexically normalized and canonicalized (`realpath`) before policy evaluation; writes reject symbolic links cleanly.
- **Post-HITL re-verification**: Before writing a file or executing an approved command, WizSSH re-checks policy state, Break-Glass expiration, symlink swaps, and remote SHA-256 content hashes (TOCTOU protection).
- **DLP Redaction**: Secret patterns (Bearer tokens, GitHub/API keys, AWS secrets, private keys, DB connection URLs) are masked before tool responses, UI previews, shell history suggestions, Docker inspections, or SQLite audit records are stored.

### 4. Zero-Trust Credentials & Strict `known_hosts`
- AI agents **never** receive passwords, key passphrases, or private key material — `connect_saved_host` accepts only a pre-registered `alias` and `reason`, resolving `ssh_agent` or Keychain-stored credentials strictly inside Rust.
- Connecting `Strict` (`prod`) hosts via MCP requires HITL approval.
- MCP tools **never** accept `accept_unknown_host_key=true` and never bypass host-key verification. Unknown fingerprints or host-key mismatches (possible MITM) halt the headless connection and hand control back to the human `ConnectDialog`.

### 5. Command Guard & Tamper-Evident Audit Trail
- Shell execution splits pipelines/chaining (`&&`, `||`, `;`, `|`, subshells), resolves absolute binary paths and wrappers (`env`, `sudo`, `sh -c`), enforces strict stdin-only pipe filter checks, and classifies every segment against `auto_allow`, `require_hitl`, and `hard_block`.
- Every human and AI action is written to SQLite with **SHA-256 hash chaining** (`prev_hash` → `event_hash` from `GENESIS`) and write-time secret redaction. Integrity can be verified any time in the Audit Drawer or Markdown compliance exports.
- CSV exports neutralize formula injection prefixes (`=`, `+`, `-`, `@`, `\t`, `\r`) per OWASP guidelines.

## Supported Versions

Security fixes are applied to the latest `0.1.x` release and `main` branch.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.
Instead, report security issues privately by using **GitHub Security Advisories** ("Report a vulnerability" in the repository's **Security** tab) or by contacting the maintainer (**matt-ava**) directly with steps to reproduce and impact details.
