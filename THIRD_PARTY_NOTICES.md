# Third-Party Notices

**WizSSH** is licensed under the [Apache License, Version 2.0](./LICENSE).

Binary distributions and builds of WizSSH include third-party open-source software components licensed under their respective licenses. Full license texts for every resolved dependency can be inspected via `cargo metadata` (Rust crates) and `package-lock.json` (npm packages).

## Major Direct Components

### Rust Core (`Cargo.toml` / `src-tauri/Cargo.toml`)
| Component | License | Upstream |
| --- | --- | --- |
| `tauri` & `tauri-plugin-dialog` | Apache-2.0 OR MIT | https://github.com/tauri-apps/tauri |
| `russh` | Apache-2.0 | https://github.com/Eugeny/russh |
| `russh-sftp` | Apache-2.0 OR MIT | https://github.com/AspectUnk/russh-sftp |
| `tokio` | MIT | https://github.com/tokio-rs/tokio |
| `axum` | MIT | https://github.com/tokio-rs/axum |
| `rusqlite` (bundled SQLite — Public Domain) | MIT | https://github.com/rusqlite/rusqlite |
| `serde`, `serde_json`, `toml` | MIT OR Apache-2.0 | https://github.com/serde-rs/serde |
| `keyring` | MIT OR Apache-2.0 | https://github.com/hwchen/keyring-rs |
| `globset`, `regex` | Unlicense OR MIT / MIT OR Apache-2.0 | https://github.com/BurntSushi/ripgrep |
| `zeroize`, `sha2` | Apache-2.0 OR MIT | https://github.com/RustCrypto |
| `similar` | Apache-2.0 | https://github.com/mitsuhiko/similar |
| `dirs` | MIT OR Apache-2.0 | https://github.com/dirs-dev/dirs-rs |
| `ring` (via `russh`) | Apache-2.0 AND ISC | https://github.com/briansmith/ring |

### Frontend & Fonts (`package.json`)
| Component | License | Upstream |
| --- | --- | --- |
| `react`, `react-dom` | MIT | https://github.com/facebook/react |
| `@xterm/xterm`, `@xterm/addon-fit` | MIT | https://github.com/xtermjs/xterm.js |
| `@codemirror/*`, `@uiw/react-codemirror` | MIT | https://github.com/codemirror |
| `@tanstack/react-virtual` | MIT | https://github.com/TanStack/virtual |
| `zustand` | MIT | https://github.com/pmndrs/zustand |
| `tailwindcss` | MIT | https://github.com/tailwindlabs/tailwindcss |
| `lucide-react` | ISC | https://github.com/lucide-icons/lucide |
| `@fontsource/inter` (Inter typeface) | SIL OFL-1.1 | https://github.com/rsms/inter |
| `@fontsource/jetbrains-mono` (JetBrains Mono typeface) | SIL OFL-1.1 | https://github.com/JetBrains/JetBrainsMono |

## Notable Weak-Copyleft & Font Licenses (Attribution Notices)

### SIL Open Font License 1.1 (`OFL-1.1`)
- **Inter** (`@fontsource/inter`) — Copyright The Inter Project Authors. Licensed under the SIL Open Font License, Version 1.1 (https://openfontlicense.org).
- **JetBrains Mono** (`@fontsource/jetbrains-mono`) — Copyright JetBrains s.r.o. Licensed under the SIL Open Font License, Version 1.1 (https://openfontlicense.org).

### Mozilla Public License 2.0 (`MPL-2.0`)
The following unmodified transitive dependencies are used under the terms of the [Mozilla Public License, Version 2.0](https://www.mozilla.org/en-US/MPL/2.0/). Source code for each component is publicly available from its respective upstream repository:
- `option-ext` (Rust — https://github.com/soc/option-ext)
- `cssparser`, `cssparser-macros`, `selectors`, `dtoa-short` (Rust — https://github.com/servo/rust-cssparser / https://github.com/servo/stylo)
- `lightningcss` (build-time CSS bundler via Tailwind CSS v4 — https://github.com/parcel-bundler/lightningcss)
