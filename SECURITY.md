# Security Architecture, Threat Model & Policy

WizSSH is designed to reduce the risk of connecting local AI coding agents (Claude Code, Claude Desktop, Cursor, VS Code, Antigravity) to remote Linux servers over SSH/SFTP.

> **Important Scope & Non-Goals (`v0.x` Alpha Disclaimer):**
> WizSSH is a **client-side** defense-in-depth guardrail provided **"AS IS"** under the [Apache License 2.0](./LICENSE). It does **not** replace server-side least-privilege SSH users, remote bastion RBAC/session recording (e.g., Teleport, Tailscale SSH), OS/container sandboxing, or human verification. Because the remote SSH account holds whatever privileges you grant it on the target host, the true security boundary for production infrastructure is **`Strict` profile + explicit HITL review + a least-privilege Linux account**.

## Security Controls & Boundaries

### 1. Localhost-Only MCP Bridge & Auth
- The embedded MCP server binds strictly to `127.0.0.1` (default port `38471`) and never listens on external network interfaces.
- HTTP `Host` / `Origin` headers are validated against strict loopback rules (`127.0.0.1` / `[::1]`) on **both** `/mcp` and `/health` to mitigate DNS-rebinding and local port-fingerprinting attacks.
- Every `/mcp` JSON-RPC request requires a **Bearer token** verified with a **constant-time comparison**.
  - **Storage boundary:** WizSSH stores the token in the OS Keychain (Windows Credential Manager, macOS Keychain, Linux Secret Service). If the OS keyring service is unavailable (e.g., headless Linux without Secret Service), it falls back to a local file in the user's app data directory (`WizSSH/mcp_token`, `0o600` on Unix). Note also that MCP client configs (`.cursor/mcp.json`, `claude_desktop_config.json`) store the local loopback token on disk per each client's own config format.
- The standalone stdio bridge (`wizssh-mcp-proxy`) likewise rejects non-loopback target URLs and CRLF header injection.
- **Local data-at-rest permissions:** On Unix, WizSSH creates its local app data directory with `0o700` and local SQLite/JSON stores (`workspace.db`, `audit.db`, `snapshots.db`, `known_hosts.json`, custom TOML profiles) with `0o600`. Corrupted or unrecognized host profile tiers in `workspace.db` fail closed to `Human-Only` (`locked`). Note that `snapshots.db` stores pre-edit file contents **unredacted** locally so 1-click rollback restores original config files faithfully.

### 2. Per-Host AI Access Profiles & Isolation
Every SSH host and active session is governed by one of four profiles (`Open`, `Scoped`, `Strict`, `Human-Only`) bound to the host configuration:
- **`Human-Only` (`locked`)**: Excluded from MCP (`get_workspace_context`, `list_available_hosts`, `connect_saved_host`, and all tools/resources).
- **`Strict` (`prod`)**: AI read-only within configured `read_paths` (enforced across SFTP tools and read-only shell commands, including relative paths and `cwd`); structured diagnostics (`get_system_health`, `get_docker_overview`, `docker_inspect_safe`) and pure read-only command chains work without Break-Glass, while file edits, Docker container mutations, per-call `env` injection, and privileged/mutating commands require an explicit timed **Break-Glass** window plus HITL approval.
- **`Scoped` (`staging`)**: Restricted read/write path scope; edits and mutating commands require human approval.
- **`Open` (`dev`)**: Broad diagnostic reads with **Secret Shield** enabled; edits and state-changing commands require HITL approval by default, with optional timed/session **Fast Auto-Approve** for dev workflows across 3 explicit scopes:
  - **`Files only`**: auto-approves file edits inside `write_paths` (snapshots & Secret Shield stay active).
  - **`Safe Cmds` (explicit allowlist)**: auto-approves writes + commands matching the per-profile TOML allowlist (`commands.fast_auto_approve_allow`, wildcard `*` rejected); anything outside the allowlist, or using globs/expansions, sub-shell wrappers, interpreters, or dangerous execution flags, falls back to HITL.
  - **`Full Dev` (explicit opt-in)**: auto-approves writes and arbitrary dev commands (e.g. `docker exec`, `curl`, scripts, globs) on that `Open` session only. **Never** bypasses Secret Shield (`deny_paths` + DLP redaction), `hard_block` (`rm -rf /`, `mkfs`, `dd`, `curl | sh`, etc.), `sudo`/`doas`/`su`, per-call `env` HITL review, or pre-write snapshots. Fast Auto-Approve is strictly unavailable on `Scoped`, `Strict`, and `Human-Only` hosts and is a dev workflow convenience, **not an OS sandbox**.
- Base profiles cannot be escalated from the session sidebar or by MCP clients. In-session controls only allow temporary **`Pause AI`** (`Human-Only`, resuming only back to the host's configured profile) or audited, time-boxed Break-Glass / Auto-Approve windows.

### 3. Secret Shield, Canonicalization & TOCTOU Protection
- **Deny-first precedence**: Glob rules matching `.env`, `.env.*`, `*.pem`, `*.key`, `id_rsa*`, `id_ed25519*`, `/etc/shadow*`, `/etc/sudoers*`, `.ssh/**`, `.aws/**`, `.kube/config`, `.docker/config.json`, plus common indirect-execution persistence targets (`.bashrc`, `.bash_profile`, `.profile`, `.zshrc`, `.git/hooks/**`, `/etc/cron*`, `/var/spool/cron/**`) are evaluated case-insensitively before any allow rule.
- **Path traversal & symlink defense**: Remote paths are lexically normalized and canonicalized (`realpath`) before policy evaluation; writes reject dangling or swapped symlinks.
- **Fail-closed post-HITL TOCTOU verification**: Before writing a file (`propose_file_edit` or `rollback_file`) or executing an approved command/Docker action, WizSSH re-checks profile state, `Human-Only` status, Break-Glass expiration, symlink swaps, and remote SHA-256 content hashes (aborting fail-closed if the file changed, appeared unexpectedly, or could not be re-verified). *Known boundary:* client-side SFTP checks protect against concurrent edits during human review, not against an adversarial local process on the remote server winning a sub-millisecond filesystem race between check and write.
- **DLP Redaction**: Regex-based masking redacts common secret patterns (Bearer tokens, GitHub/API keys, AWS keys, PEM private keys, DB connection URLs) before tool outputs, UI previews, shell history suggestions, Docker inspections, or SQLite audit rows are returned or stored. Pattern-based redaction is defense-in-depth and cannot guarantee detection of arbitrary custom or obfuscated secret formats.

### 4. Credential Isolation, `ProxyCommand` & Host Key Verification
- AI agents **never** receive passwords, key passphrases, or private keys — `connect_saved_host` accepts only `alias` and `reason`, resolving `IdentityAgent` / `ssh_agent`, key files, or Keychain credentials strictly inside Rust.
- **Human-only `ForwardAgent`**: when `ForwardAgent yes` is enabled for a host, WizSSH requests `auth-agent-req@openssh.com` exclusively on interactive human PTY terminal channels — **never** on AI/MCP `exec` channels or intermediate `ProxyJump` hops.
- **`ProxyCommand` token hardening**: before expanding `%h`, `%r`, or `%n` into a `ProxyCommand` (`cloudflared`, AWS SSM, bastion), WizSSH validates every substituted value against leading `-` option injection and shell metacharacters (CVE-2023-51385 defense), enriches GUI `PATH` without spawning login-shell banners, and terminates the child process on disconnect or error.
- Connecting `Strict` (`prod`) hosts via MCP requires HITL approval.
- Host keys are checked against WizSSH's case-insensitive TOFU store and read-only against the user's OpenSSH `~/.ssh/known_hosts` (supporting hashed entries, wildcards, and key-change detection). Explicit `@revoked` entries in `~/.ssh/known_hosts` **always** override cached local TOFU trust. MCP tools **never** accept `accept_unknown_host_key=true`; unknown keys or host-key mismatches halt the headless connection and hand control back to the human `ConnectDialog`.

### 5. Shell Command Guard, `env` Injection & Local Hash-Chained Audit Log
- Shell execution tokenizes commands, splits pipelines/chains (`&&`, `||`, `;`, `|`, subshells), recursively unwraps wrappers (`env`, `sudo`, `doas`, `sh -c`, `bash -c`, etc.), enforces stdin-only pipe filter rules (blocking file args, `awk` `system`/`getline`/`ENVIRON`, `grep --exclude-from`), and classifies every segment against `auto_allow`, `require_hitl`, and `hard_block`.
- **Per-call `env` injection**: Loader, shell, and runtime hijack variables (`PATH`, `LD_*`, `DYLD_*`, `BASH_FUNC_*`, `GIT_CONFIG_*`, `GIT_SSH_COMMAND`, `DOCKER_HOST`/`CONFIG`/`CONTEXT`, `NODE_OPTIONS`, `PYTHONSTARTUP`/`PYTHONPATH`, `PERL5OPT`, `RUBYOPT`, `OPENSSL_CONF`, `PAGER`/`SYSTEMD_PAGER`, etc.) are rejected, path-like values are canonicalized against Secret Shield, and **any non-empty `env` always forces HITL approval with every injected variable displayed in the modal**.
- **Explicit non-goals / known limits of client-side shell guards:** A client-side shell tokenizer cannot guarantee containment against a determined adversarial prompt when the remote Linux user is allowed both file writes and command execution (for example: writing an executable script inside an allowed project folder and later running it, or running multi-step `cd /etc && cat shadow` style chains once approved). Treat the Command Guard and `OPEN` Fast Auto-Approve as mistake-reduction guardrails, and rely on **`Strict` + human HITL review + server-side least-privilege accounts** for high-trust boundaries.
- Every human and AI action is logged to local SQLite with **SHA-256 hash chaining** (`prev_hash` → `event_hash` from `GENESIS`) and write-time secret redaction, with `CSV` (OWASP formula-injection neutralized), `JSONL`, `Markdown`, and replay `.sh` exports.
  - **Audit boundary:** Local SQLite hash chaining detects accidental corruption and casual row edits; it is **not** a remote WORM/SIEM compliance store against an attacker with full local disk write access.

## Privacy & Telemetry

WizSSH makes **zero** telemetry, analytics, or crash-reporting network requests. The desktop frontend enforces a strict Content Security Policy (`default-src 'self'`), external URL opening (`tauri-plugin-opener`) is strictly allowlisted to `https://github.com/matt-ava/WizSSH/**` (user-initiated Feedback link only), and the MCP server listens exclusively on loopback (`127.0.0.1`).

## Supported Versions

Security fixes are applied to the latest `0.x` release and the `main` branch.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.
Instead, report security issues privately via **[GitHub Security Advisories](https://github.com/matt-ava/WizSSH/security/advisories/new)** with steps to reproduce, affected version, and impact details.

- **Initial acknowledgment:** within 72 hours.
- **Disclosure policy:** coordinated disclosure after a fix is released (typically within 14–30 days depending on severity).
