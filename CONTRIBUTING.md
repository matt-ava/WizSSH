# Contributing to WizSSH

Thank you for your interest in contributing to **WizSSH**!

## Development Prerequisites

- **Rust**: 1.86+ (`rustup` / `cargo`)
- **Node.js**: 20+ (`npm`)
- **Platform Tauri v2 dependencies**:
  - **Windows**: WebView2 Runtime & MSVC Build Tools
  - **macOS**: Xcode Command Line Tools (`xcode-select --install`)
  - **Linux (Ubuntu/Debian)**:
    ```bash
    sudo apt-get update
    sudo apt-get install -y libwebkit2gtk-4.1-dev libappindicator3-dev librsvg2-dev patchelf libsecret-1-dev
    ```
- **Docker** *(optional)*: required only to run the local multi-container SSH/SFTP integration test suite.

## Local Setup

```bash
npm install
npm run tauri dev
```

## Running Tests & Checks

Before opening a pull request, please make sure all checks pass:

```bash
# Frontend typecheck & production bundle
npm run typecheck
npm run build

# Rust workspace unit tests (wizssh_lib + wizssh-mcp-proxy) & test compilation
cargo test --workspace --lib --bins
cargo check --workspace --tests
```

### Optional: Local Docker SSH Integration Tests

See [tests/docker-env/README.md](./tests/docker-env/README.md) to spin up the local Ubuntu, Alpine, and SFTP-only SSH containers and run `cargo test --test docker_integration -- --ignored`.

## Security Guidelines

WizSSH is a security-critical Zero-Trust firewall between AI agents and remote infrastructure. Pull requests affecting `src-tauri/src/policy/`, `src-tauri/src/security/`, `src-tauri/src/mcp/`, or `crates/wizssh-mcp-proxy/` must:

1. Preserve deny-first **Secret Shield** precedence and post-HITL TOCTOU re-verification.
2. Never relax `Human-Only` (`locked`) isolation from MCP discovery, tools, or resources.
3. Never expose raw passwords, key passphrases, or private keys to MCP clients or logs.
4. Include unit tests covering both the intended behavior and red-team / bypass edge cases.

For security vulnerabilities, please follow [SECURITY.md](./SECURITY.md) instead of opening a public issue.

## Pull Request Process

1. Fork the repository and create a focused branch from `main`.
2. Keep changes scoped and well-tested.
3. Include a concise description of the problem solved, design trade-offs, and test output in your PR.
