## Summary

<!-- Briefly describe what this PR changes and why. -->

## Type of Change

- [ ] Bug fix
- [ ] New feature
- [ ] Security hardening
- [ ] Documentation / CI

## Security & Quality Checklist

- [ ] No weakening of loopback-only MCP, Bearer auth, Host/Origin validation, Secret Shield, or Host-Bound Profile invariants (see `AGENTS.md`).
- [ ] `npm run typecheck` and `npm run build` pass.
- [ ] `cargo test --workspace --lib --bins` and `cargo check --workspace --tests` pass.
- [ ] Updated `mcpb/manifest.json` if MCP tools were added, renamed, or removed.
