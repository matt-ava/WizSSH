use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::core::traits::{CoreError, CoreResult, CredentialProvider};

/// Computes lowercase hex SHA-256 digest for byte buffers (used for optimistic locking).
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

/// Strict POSIX shell single-quote escaping (`'foo'\''bar'`).
/// Safe for interpolating untrusted filenames or user inputs into sh/bash commands.
pub fn posix_shell_escape(input: &str) -> String {
    if input.is_empty() {
        return "''".to_string();
    }
    let mut out = String::with_capacity(input.len() + 2);
    out.push('\'');
    for ch in input.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}

/// Lexical canonicalization of a POSIX path to prevent `..` traversal attacks
/// against `read_paths`, `write_paths`, and `deny_paths`.
pub fn normalize_posix_path(raw: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for segment in raw.split('/') {
        match segment {
            "" | "." => continue,
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", parts.join("/"))
    }
}

/// Sets restrictive owner-only permissions (`0o700`) on a local directory on Unix platforms.
pub fn ensure_private_dir(path: &std::path::Path) -> std::io::Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Sets restrictive owner-only permissions (`0o600`) on a local file on Unix platforms.
pub fn ensure_private_file(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Constant-time byte-slice comparison (prevents timing side-channels on Bearer token checks).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Loads a persistent MCP Bearer token from OS Keychain (falling back to a local file in
/// `data_dir` with restricted permissions), or generates and persists a new 256-bit token.
pub async fn load_or_create_mcp_token(
    credentials: &dyn CredentialProvider,
    data_dir: &std::path::Path,
) -> String {
    const KEY: &str = "mcp:local_bearer_token";
    if let Ok(Some(tok)) = credentials.get_secret(KEY).await {
        if tok.len() >= 32 {
            return tok;
        }
    }

    let token_file = data_dir.join("mcp_token");
    if let Ok(tok) = fs::read_to_string(&token_file) {
        let trimmed = tok.trim();
        if trimmed.len() >= 32 {
            return trimmed.to_string();
        }
    }

    let fresh = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    persist_mcp_token(credentials, data_dir, &fresh).await;
    fresh
}

pub async fn rotate_mcp_token(
    credentials: &dyn CredentialProvider,
    data_dir: &std::path::Path,
) -> String {
    let fresh = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    persist_mcp_token(credentials, data_dir, &fresh).await;
    fresh
}

async fn persist_mcp_token(
    credentials: &dyn CredentialProvider,
    data_dir: &std::path::Path,
    token: &str,
) {
    const KEY: &str = "mcp:local_bearer_token";
    if credentials.set_secret(KEY, token).await.is_ok() {
        // Also remove legacy plaintext fallback if keychain succeeded
        let _ = fs::remove_file(data_dir.join("mcp_token"));
        return;
    }

    let _ = ensure_private_dir(data_dir);
    let token_file = data_dir.join("mcp_token");
    if fs::write(&token_file, token).is_ok() {
        ensure_private_file(&token_file);
    }
}

/// DLP Secret Redactor: masks credentials, API tokens, JWTs, DB URLs, and private keys
/// before any file content or command output is sent to an external AI agent over MCP.
pub struct SecretRedactor {
    rules: Vec<(&'static str, Regex)>,
}

impl SecretRedactor {
    pub fn new() -> Self {
        let patterns: Vec<(&'static str, &str)> = vec![
            (
                "PRIVATE_KEY",
                r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?:.*?-----END [A-Z0-9 ]*PRIVATE KEY-----|.*$)",
            ),
            ("AWS_ACCESS_KEY", r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
            ("ANTHROPIC_KEY", r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
            ("OPENAI_KEY", r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{24,}\b"),
            ("GOOGLE_API_KEY", r"\bAIza[0-9A-Za-z_-]{30,}\b"),
            ("SLACK_TOKEN", r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
            ("GITHUB_TOKEN", r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b"),
            ("GITHUB_PAT", r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
            ("GITLAB_PAT", r"\bglpat-[A-Za-z0-9_-]{16,}\b"),
            ("STRIPE_KEY", r"\b(sk|rk)_(live|test)_[A-Za-z0-9_]{16,}\b"),
            (
                "JWT",
                r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
            ),
            (
                "DB_URL_CREDS",
                r"\b(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|https?)://[^/\s:@]*:[^/\s@]+@",
            ),
            (
                "ENV_SECRET",
                r"(?im)((?:^|[\s,{;:]|export\s+)[A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|PASS|PWD|TOKEN|API_KEY|PRIVATE_KEY|CREDENTIAL|DSN)[A-Z0-9_]*)\s*=\s*([^\s,\x22'\}\]]+|\x22[^\x22]*\x22|'[^']*')",
            ),
            (
                "CLI_SECRET_FLAG",
                r"(?i)(--?(?:password|passwd|pass|token|api[-_]?key|secret)(?:=|\s+))([^\s\x22';,|&]+|\x22[^\x22]*\x22|'[^']*')",
            ),
            (
                "KV_SECRET",
                r#"(?im)((?:^|[\s,{;:])["']?[a-zA-Z0-9_.-]*(?:secret|password|passwd|token|api_key|api-key|apikey|private_key)[a-zA-Z0-9_.-]*["']?\s*:\s*)(["']?[^"'\s,#}{]{4,}["']?)"#,
            ),
            (
                "BEARER_TOKEN",
                r"(?i)(Authorization\s*:\s*(?:Bearer|Basic)\s+)([A-Za-z0-9._~+/=-]{8,})",
            ),
            (
                "API_KEY_HEADER",
                r"(?i)((?:X-Api-Key|Api-Key)\s*:\s*)([^\s\x22';,]{8,})",
            ),
        ];

        let rules = patterns
            .into_iter()
            .filter_map(|(label, pat)| Regex::new(pat).ok().map(|re| (label, re)))
            .collect();

        Self { rules }
    }

    /// Returns `(redacted_text, redaction_count)`.
    pub fn redact(&self, input: &str) -> (String, usize) {
        let mut text = input.to_string();
        let mut count = 0usize;

        for (label, re) in &self.rules {
            if !re.is_match(&text) {
                continue;
            }
            let matches = re.find_iter(&text).count();
            count += matches;

            text = match *label {
                "DB_URL_CREDS" => re
                    .replace_all(&text, "$1://[REDACTED:DB_CREDS]@")
                    .into_owned(),
                "ENV_SECRET" => re
                    .replace_all(&text, "$1=[REDACTED:SECRET]")
                    .into_owned(),
                "CLI_SECRET_FLAG" => re
                    .replace_all(&text, "$1[REDACTED:CLI_SECRET]")
                    .into_owned(),
                "KV_SECRET" => re
                    .replace_all(&text, "$1\"[REDACTED:SECRET]\"")
                    .into_owned(),
                "BEARER_TOKEN" => re
                    .replace_all(&text, "$1[REDACTED:BEARER]")
                    .into_owned(),
                "API_KEY_HEADER" => re
                    .replace_all(&text, "$1[REDACTED:API_KEY]")
                    .into_owned(),
                other => re
                    .replace_all(&text, format!("[REDACTED:{other}]"))
                    .into_owned(),
            };
        }

        (text, count)
    }
}

impl Default for SecretRedactor {
    fn default() -> Self {
        Self::new()
    }
}

/// TOFU / MITM host-key verification store persisted in local app data.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum KnownHostStatus {
    Trusted,
    Unknown { fingerprint: String },
    Changed { expected: String, actual: String },
}

pub struct KnownHostsStore {
    file_path: PathBuf,
    entries: RwLock<HashMap<String, String>>,
}

impl KnownHostsStore {
    pub fn load(file_path: PathBuf) -> Self {
        let raw_entries = fs::read_to_string(&file_path)
            .ok()
            .and_then(|s| serde_json::from_str::<HashMap<String, String>>(&s).ok())
            .unwrap_or_default();
        // Normalize host keys to lowercase for DNS case-insensitivity (RFC 4343 / OpenSSH parity)
        let entries: HashMap<String, String> = raw_entries
            .into_iter()
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v))
            .collect();
        Self {
            file_path,
            entries: RwLock::new(entries),
        }
    }

    pub fn host_key(host: &str, port: u16) -> String {
        format!("{}:{port}", host.trim().to_ascii_lowercase())
    }

    pub fn check(&self, host: &str, port: u16, fingerprint: &str) -> KnownHostStatus {
        let key = Self::host_key(host, port);
        let guard = self.entries.read().unwrap();
        match guard.get(&key) {
            None => KnownHostStatus::Unknown {
                fingerprint: fingerprint.to_string(),
            },
            Some(expected) if expected == fingerprint => KnownHostStatus::Trusted,
            Some(expected) => KnownHostStatus::Changed {
                expected: expected.clone(),
                actual: fingerprint.to_string(),
            },
        }
    }

    pub fn trust(&self, host: &str, port: u16, fingerprint: &str) -> CoreResult<()> {
        let key = Self::host_key(host, port);
        let snapshot = {
            let mut guard = self
                .entries
                .write()
                .map_err(|e| CoreError::Storage(e.to_string()))?;
            guard.insert(key, fingerprint.to_string());
            guard.clone()
        };

        if let Some(parent) = self.file_path.parent() {
            ensure_private_dir(parent).map_err(|e| CoreError::Storage(e.to_string()))?;
        }
        let json = serde_json::to_string_pretty(&snapshot)
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        fs::write(&self.file_path, json).map_err(|e| CoreError::Storage(e.to_string()))?;
        ensure_private_file(&self.file_path);
        Ok(())
    }

    pub fn forget(&self, host: &str, port: u16) -> CoreResult<bool> {
        let key = Self::host_key(host, port);
        let (removed, snapshot) = {
            let mut guard = self
                .entries
                .write()
                .map_err(|e| CoreError::Storage(e.to_string()))?;
            let removed = guard.remove(&key).is_some();
            (removed, guard.clone())
        };
        if removed {
            if let Some(parent) = self.file_path.parent() {
                ensure_private_dir(parent).map_err(|e| CoreError::Storage(e.to_string()))?;
            }
            let json = serde_json::to_string_pretty(&snapshot)
                .map_err(|e| CoreError::Storage(e.to_string()))?;
            fs::write(&self.file_path, json).map_err(|e| CoreError::Storage(e.to_string()))?;
            ensure_private_file(&self.file_path);
        }
        Ok(removed)
    }
}

/// Volatile RAM-only sudo password cache protected by `zeroize` with TTL expiration.
#[derive(Clone, Default)]
pub struct SudoCache {
    inner: Arc<RwLock<Option<(Zeroizing<String>, Instant, chrono::DateTime<chrono::Utc>)>>>,
}

impl SudoCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set(&self, password: String, ttl_secs: u64) {
        if let Ok(mut guard) = self.inner.write() {
            let exp_instant = Instant::now() + Duration::from_secs(ttl_secs);
            let exp_utc = chrono::Utc::now() + chrono::Duration::seconds(ttl_secs as i64);
            *guard = Some((Zeroizing::new(password), exp_instant, exp_utc));
        }
    }

    pub fn get(&self) -> Option<Zeroizing<String>> {
        let expired = {
            let guard = self.inner.read().ok()?;
            match &*guard {
                Some((pw, exp, _)) if Instant::now() < *exp => return Some(pw.clone()),
                Some(_) => true,
                None => false,
            }
        };
        if expired {
            self.clear();
        }
        None
    }

    pub fn remaining_secs(&self) -> Option<u64> {
        let guard = self.inner.read().ok()?;
        match &*guard {
            Some((_, exp, _)) if Instant::now() < *exp => {
                Some(exp.saturating_duration_since(Instant::now()).as_secs())
            }
            _ => None,
        }
    }

    pub fn expires_at_utc(&self) -> Option<chrono::DateTime<chrono::Utc>> {
        let guard = self.inner.read().ok()?;
        match &*guard {
            Some((_, exp, exp_utc)) if Instant::now() < *exp => Some(*exp_utc),
            _ => None,
        }
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.inner.write() {
            *guard = None;
        }
    }
}

/// Native OS Keychain implementation of [`CredentialProvider`] (Windows Credential Manager,
/// macOS Keychain, Linux Secret Service).
pub struct OsKeyringProvider {
    service: String,
}

impl OsKeyringProvider {
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }
}

#[async_trait]
impl CredentialProvider for OsKeyringProvider {
    async fn get_secret(&self, key: &str) -> CoreResult<Option<String>> {
        let entry = keyring::Entry::new(&self.service, key)
            .map_err(|e| CoreError::Credential(e.to_string()))?;
        match entry.get_password() {
            Ok(secret) => Ok(Some(secret)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(CoreError::Credential(e.to_string())),
        }
    }

    async fn set_secret(&self, key: &str, value: &str) -> CoreResult<()> {
        let entry = keyring::Entry::new(&self.service, key)
            .map_err(|e| CoreError::Credential(e.to_string()))?;
        entry
            .set_password(value)
            .map_err(|e| CoreError::Credential(e.to_string()))
    }

    async fn delete_secret(&self, key: &str) -> CoreResult<()> {
        let entry = keyring::Entry::new(&self.service, key)
            .map_err(|e| CoreError::Credential(e.to_string()))?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(CoreError::Credential(e.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_escape_prevents_injection() {
        assert_eq!(posix_shell_escape("simple.txt"), "'simple.txt'");
        assert_eq!(
            posix_shell_escape("a'b; rm -rf /"),
            "'a'\\''b; rm -rf /'"
        );
        assert_eq!(posix_shell_escape("$(whoami)"), "'$(whoami)'");
    }

    #[test]
    fn normalize_posix_path_blocks_traversal() {
        assert_eq!(
            normalize_posix_path("/etc/nginx/../../opt/myapp/.env"),
            "/opt/myapp/.env"
        );
        assert_eq!(normalize_posix_path("///var//log/./nginx/"), "/var/log/nginx");
        assert_eq!(normalize_posix_path("/../../../etc/shadow"), "/etc/shadow");
    }

    #[test]
    fn redactor_masks_secrets_and_db_urls() {
        let redactor = SecretRedactor::new();
        let sample = "DATABASE_URL=postgres://admin:super_secret@db:5432/prod\nSTRIPE_SECRET_KEY=sk_live_TEST_ONLY_1234567890abcdef\nGITHUB=ghp_1234567890abcdefghijklmno\n";
        let (out, count) = redactor.redact(sample);
        assert!(count >= 3);
        assert!(!out.contains("super_secret"));
        assert!(!out.contains("sk_live_TEST_ONLY"));
        assert!(!out.contains("ghp_1234567890"));
        assert!(out.contains("[REDACTED:"));
    }

    #[test]
    fn sudo_cache_stores_and_clears() {
        let cache = SudoCache::new();
        assert!(cache.get().is_none());
        let sample = uuid::Uuid::new_v4().to_string();
        cache.set(sample.clone(), 60);
        assert_eq!(cache.get().unwrap().as_str(), sample);
        cache.clear();
        assert!(cache.get().is_none());
    }

    #[test]
    fn redactor_masks_grep_prefixed_json_url_and_truncated_pem() {
        let redactor = SecretRedactor::new();
        let sample = concat!(
            "/opt/app/.env:12:API_KEY=supersecretvalue123\n",
            "export DB_PASSWORD=mysecretpass\n",
            "{\"user\":\"a\",\"password\":\"jsonsecret99\"}\n",
            "REDIS=redis://:redispass@127.0.0.1:6379/0\n",
            "Authorization: Basic dXNlcjpwYXNz\n",
            "DB_PASS=hunt12345\n",
            "curl --password=clipass https://api.example.com --token myclitoken99\n",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAb3BlbnNzaC1rZXktdjEAAAA\n",
        );
        let (out, count) = redactor.redact(sample);
        assert!(count >= 8, "expected >= 8 redactions, got {count}: {out}");
        assert!(!out.contains("supersecretvalue123"), "{out}");
        assert!(!out.contains("mysecretpass"), "{out}");
        assert!(!out.contains("jsonsecret99"), "{out}");
        assert!(!out.contains("redispass"), "{out}");
        assert!(!out.contains("dXNlcjpwYXNz"), "{out}");
        assert!(!out.contains("AAAAb3BlbnNzaC1rZXktdjEAAAA"), "{out}");
        assert!(!out.contains("hunt12345"), "{out}");
        assert!(!out.contains("clipass"), "{out}");
        assert!(!out.contains("myclitoken99"), "{out}");
    }

    #[test]
    fn known_hosts_forget_removes_and_persists() {
        let dir = std::env::temp_dir().join(format!("wizssh_kh_{}", uuid::Uuid::new_v4()));
        let path = dir.join("known_hosts.json");
        let store = KnownHostsStore::load(path.clone());
        store.trust("1.2.3.4", 22, "SHA256:abc").unwrap();
        assert!(matches!(
            store.check("1.2.3.4", 22, "SHA256:abc"),
            KnownHostStatus::Trusted
        ));
        assert!(store.forget("1.2.3.4", 22).unwrap());
        assert!(!store.forget("1.2.3.4", 22).unwrap());
        let reloaded = KnownHostsStore::load(path);
        assert!(matches!(
            reloaded.check("1.2.3.4", 22, "SHA256:abc"),
            KnownHostStatus::Unknown { .. }
        ));
        // Host matching must be DNS case-insensitive
        reloaded.trust("Prod.Example.COM", 2222, "SHA256:xyz").unwrap();
        assert!(matches!(
            reloaded.check("prod.example.com", 2222, "SHA256:xyz"),
            KnownHostStatus::Trusted
        ));
        assert!(reloaded.forget("PROD.EXAMPLE.COM", 2222).unwrap());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
