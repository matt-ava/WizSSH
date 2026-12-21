use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use globset::Glob;
use serde::{Deserialize, Serialize};

use crate::core::models::EnvironmentTier;

/// Parsed host entry from `~/.ssh/config` (or manually added connection profile).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshHostConfig {
    pub alias: String,
    pub hostname: String,
    pub port: u16,
    pub user: String,
    pub identity_file: Option<String>,
    #[serde(default)]
    pub identity_files: Vec<String>,
    #[serde(default)]
    pub identity_agent: Option<String>,
    #[serde(default)]
    pub identities_only: bool,
    pub proxy_jump: Option<String>,
    #[serde(default)]
    pub proxy_command: Option<String>,
    pub forward_agent: bool,
    pub inferred_env: EnvironmentTier,
    pub is_git_host: bool,
    pub source: String,
}

/// Detects non-interactive Git-over-SSH endpoints (GitHub, GitLab, Bitbucket, Azure DevOps, etc.)
/// that should be hidden by default in a remote file/ops workspace.
pub fn is_git_forge_host(alias: &str, hostname: &str, user: &str) -> bool {
    let h = hostname.to_ascii_lowercase();
    let a = alias.to_ascii_lowercase();
    let known_hosts = [
        "github.com",
        "gist.github.com",
        "gitlab.com",
        "bitbucket.org",
        "ssh.dev.azure.com",
        "vs-ssh.visualstudio.com",
        "codeberg.org",
        "git.sr.ht",
    ];
    if known_hosts
        .iter()
        .any(|k| h == *k || h.ends_with(&format!(".{k}")))
    {
        return true;
    }
    if h.starts_with("git-codecommit.") && h.ends_with(".amazonaws.com") {
        return true;
    }
    if user.eq_ignore_ascii_case("git")
        && (h.contains("github")
            || h.contains("gitlab")
            || h.contains("bitbucket")
            || h.contains("gitea")
            || h.contains("forgejo")
            || a.contains("github")
            || a.contains("gitlab")
            || a.contains("bitbucket"))
    {
        return true;
    }
    false
}

fn expand_tilde(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix("~/").or_else(|| raw.strip_prefix("~\\")) {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest).to_string_lossy().into_owned();
        }
    }
    raw.to_string()
}

fn expand_ssh_tokens(raw: &str, alias: &str, hostname: &str, port: u16, user: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '%' {
            match chars.peek().copied() {
                Some('h') => {
                    chars.next();
                    out.push_str(hostname);
                }
                Some('n') => {
                    chars.next();
                    out.push_str(alias);
                }
                Some('p') => {
                    chars.next();
                    out.push_str(&port.to_string());
                }
                Some('r') => {
                    chars.next();
                    out.push_str(user);
                }
                Some('%') => {
                    chars.next();
                    out.push('%');
                }
                _ => out.push('%'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

pub(crate) fn ssh_wildcard_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut dp = vec![vec![false; t.len() + 1]; p.len() + 1];
    dp[0][0] = true;
    for i in 1..=p.len() {
        if p[i - 1] == '*' {
            dp[i][0] = dp[i - 1][0];
        }
    }
    for i in 1..=p.len() {
        for j in 1..=t.len() {
            if p[i - 1] == '*' {
                dp[i][j] = dp[i - 1][j] || dp[i][j - 1];
            } else if p[i - 1] == '?' || p[i - 1] == t[j - 1] {
                dp[i][j] = dp[i - 1][j - 1];
            }
        }
    }
    dp[p.len()][t.len()]
}

/// Evaluates OpenSSH `Host` / `known_hosts` pattern list (`*`, `?`, and `!negated` patterns).
pub(crate) fn ssh_host_pattern_matches(patterns: &[String], alias: &str) -> bool {
    let mut positive_matched = false;
    for pat in patterns {
        if let Some(neg) = pat.strip_prefix('!') {
            if ssh_wildcard_match(neg, alias) {
                return false;
            }
        } else if ssh_wildcard_match(pat, alias) {
            positive_matched = true;
        }
    }
    positive_matched
}

/// Heuristically infers a safe default environment tier from the SSH host alias.
pub fn infer_environment_from_alias(alias: &str) -> EnvironmentTier {
    let lower = alias.to_lowercase();
    if lower.contains("prod") || lower.contains("prd") || lower.contains("live") {
        EnvironmentTier::Prod
    } else if lower.contains("stag") || lower.contains("stg") || lower.contains("uat") || lower.contains("qa") {
        EnvironmentTier::Staging
    } else {
        EnvironmentTier::Dev
    }
}

#[derive(Default, Clone)]
struct PartialBlock {
    patterns: Vec<String>,
    hostname: Option<String>,
    port: Option<u16>,
    user: Option<String>,
    identity_files: Vec<String>,
    identity_agent: Option<String>,
    identities_only: Option<bool>,
    proxy_jump: Option<String>,
    proxy_command: Option<String>,
    forward_agent: Option<bool>,
}

/// Parses OpenSSH config text (supporting `Host`, `Match` scoping, `HostName`, `User`, `Port`,
/// multi-`IdentityFile`, `ProxyJump`, `ForwardAgent`, partial wildcards, and OpenSSH first-match-wins).
pub fn parse_ssh_config_str(content: &str, source_label: &str) -> Vec<SshHostConfig> {
    let mut blocks: Vec<PartialBlock> = Vec::new();
    let mut current: Option<PartialBlock> = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        // Split on first whitespace or `=`
        let (key, val) = if let Some(idx) = line.find(|c: char| c.is_whitespace() || c == '=') {
            let k = line[..idx].trim();
            let v = line[idx + 1..].trim().trim_start_matches('=').trim();
            (k, v)
        } else {
            continue;
        };

        if val.is_empty() {
            continue;
        }

        let unquoted = val.trim_matches('"').trim_matches('\'');

        match key.to_ascii_lowercase().as_str() {
            "host" => {
                if let Some(prev) = current.take() {
                    blocks.push(prev);
                }
                let patterns: Vec<String> = unquoted
                    .split_whitespace()
                    .map(|s| s.to_string())
                    .collect();
                current = Some(PartialBlock {
                    patterns,
                    ..Default::default()
                });
            }
            "match" => {
                // Close any preceding Host block so Match directives never corrupt it
                if let Some(prev) = current.take() {
                    blocks.push(prev);
                }
                current = None;
            }
            "hostname" => {
                if let Some(b) = current.as_mut() {
                    b.hostname = Some(unquoted.to_string());
                }
            }
            "port" => {
                if let (Some(b), Ok(p)) = (current.as_mut(), unquoted.parse::<u16>()) {
                    b.port = Some(p);
                }
            }
            "user" => {
                if let Some(b) = current.as_mut() {
                    b.user = Some(unquoted.to_string());
                }
            }
            "identityfile" => {
                if let Some(b) = current.as_mut() {
                    let expanded = expand_tilde(unquoted);
                    if !b.identity_files.contains(&expanded) {
                        b.identity_files.push(expanded);
                    }
                }
            }
            "identityagent" => {
                if let Some(b) = current.as_mut() {
                    let cleaned = if unquoted.eq_ignore_ascii_case("none")
                        || unquoted == "SSH_AUTH_SOCK"
                        || unquoted.starts_with('$')
                    {
                        unquoted.to_string()
                    } else {
                        expand_tilde(unquoted)
                    };
                    b.identity_agent = Some(cleaned);
                }
            }
            "identitiesonly" => {
                if let Some(b) = current.as_mut() {
                    b.identities_only = Some(unquoted.eq_ignore_ascii_case("yes"));
                }
            }
            "proxyjump" => {
                if let Some(b) = current.as_mut() {
                    b.proxy_jump = Some(unquoted.to_string());
                }
            }
            "proxycommand" => {
                if let Some(b) = current.as_mut() {
                    // Preserve interior/trailing quotes in ProxyCommand (e.g. `sh -c "aws ssm ... 'portNumber=%p'"`)
                    b.proxy_command = Some(val.trim().to_string());
                }
            }
            "forwardagent" => {
                if let Some(b) = current.as_mut() {
                    b.forward_agent = Some(unquoted.eq_ignore_ascii_case("yes"));
                }
            }
            _ => {}
        }
    }

    if let Some(last) = current {
        blocks.push(last);
    }

    let fallback_user = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "root".to_string());

    // Collect unique concrete host aliases in declaration order
    let mut concrete_aliases: Vec<String> = Vec::new();
    for b in &blocks {
        for pat in &b.patterns {
            if pat.contains('*') || pat.contains('?') || pat.starts_with('!') {
                continue;
            }
            if !concrete_aliases.contains(pat) {
                concrete_aliases.push(pat.clone());
            }
        }
    }

    let mut hosts = Vec::with_capacity(concrete_aliases.len());
    for alias in concrete_aliases {
        let mut raw_hostname: Option<String> = None;
        let mut port: Option<u16> = None;
        let mut user: Option<String> = None;
        let mut proxy_jump: Option<String> = None;
        let mut proxy_command: Option<String> = None;
        let mut forward_agent: Option<bool> = None;
        let mut identity_agent: Option<String> = None;
        let mut identities_only: Option<bool> = None;
        let mut identity_files: Vec<String> = Vec::new();

        // True OpenSSH precedence: strict top-to-bottom first-match-wins across all matching Host blocks.
        for b in blocks
            .iter()
            .filter(|b| ssh_host_pattern_matches(&b.patterns, &alias))
        {
            if raw_hostname.is_none() {
                raw_hostname = b.hostname.clone();
            }
            if port.is_none() {
                port = b.port;
            }
            if user.is_none() {
                user = b.user.clone();
            }
            if proxy_jump.is_none() {
                proxy_jump = b.proxy_jump.clone();
            }
            if proxy_command.is_none() {
                proxy_command = b.proxy_command.clone();
            }
            if forward_agent.is_none() {
                forward_agent = b.forward_agent;
            }
            if identity_agent.is_none() {
                identity_agent = b.identity_agent.clone();
            }
            if identities_only.is_none() {
                identities_only = b.identities_only;
            }
            for idf in &b.identity_files {
                if !identity_files.contains(idf) {
                    identity_files.push(idf.clone());
                }
            }
        }

        let resolved_port = port.unwrap_or(22);
        let resolved_user = user.unwrap_or_else(|| fallback_user.clone());
        let pre_hostname = raw_hostname.unwrap_or_else(|| alias.clone());
        let hostname = expand_ssh_tokens(
            &pre_hostname,
            &alias,
            &alias,
            resolved_port,
            &resolved_user,
        );
        let resolved_identities: Vec<String> = identity_files
            .into_iter()
            .map(|p| expand_ssh_tokens(&p, &alias, &hostname, resolved_port, &resolved_user))
            .collect();
        let resolved_agent = identity_agent.map(|a| {
            if a.eq_ignore_ascii_case("none") || a == "SSH_AUTH_SOCK" || a.starts_with('$') {
                a
            } else {
                expand_ssh_tokens(&a, &alias, &hostname, resolved_port, &resolved_user)
            }
        });
        let identity_file = resolved_identities.first().cloned();
        let inferred_env = infer_environment_from_alias(&alias);
        let is_git_host = is_git_forge_host(&alias, &hostname, &resolved_user);

        let resolved_proxy_command = proxy_command.and_then(|pc| {
            let trimmed = pc.trim();
            if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
                None
            } else {
                Some(trimmed.to_string())
            }
        });

        hosts.push(SshHostConfig {
            alias,
            hostname,
            port: resolved_port,
            user: resolved_user,
            identity_file,
            identity_files: resolved_identities,
            identity_agent: resolved_agent,
            identities_only: identities_only.unwrap_or(false),
            proxy_jump,
            proxy_command: resolved_proxy_command,
            forward_agent: forward_agent.unwrap_or(false),
            inferred_env,
            is_git_host,
            source: source_label.to_string(),
        });
    }

    hosts
}

/// Parses a single `ProxyJump` hop `[user@]host[:port]` and resolves any matching alias
/// from `~/.ssh/config`. Returns `(hostname, port, user, identity_file)`.
pub fn parse_jump_hop(
    spec: &str,
    configs: &[SshHostConfig],
    default_user: &str,
) -> (String, u16, String, Option<String>) {
    let trimmed = spec.trim();
    let (explicit_user, host_port) = match trimmed.split_once('@') {
        Some((u, rest)) if !u.is_empty() => (Some(u.to_string()), rest),
        _ => (None, trimmed),
    };

    let (host_part, explicit_port) = if let Some(rest) = host_port.strip_prefix('[') {
        // IPv6 `[::1]:2222`
        if let Some((addr, after)) = rest.split_once(']') {
            let port_opt = after
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok());
            (addr.to_string(), port_opt)
        } else {
            (host_port.to_string(), None)
        }
    } else if let Some((h, p)) = host_port.rsplit_once(':') {
        if let Ok(port_num) = p.parse::<u16>() {
            (h.to_string(), Some(port_num))
        } else {
            (host_port.to_string(), None)
        }
    } else {
        (host_port.to_string(), None)
    };

    if let Some(cfg) = configs.iter().find(|c| c.alias == host_part) {
        return (
            cfg.hostname.clone(),
            explicit_port.unwrap_or(cfg.port),
            explicit_user.unwrap_or_else(|| cfg.user.clone()),
            cfg.identity_file.clone(),
        );
    }

    (
        host_part,
        explicit_port.unwrap_or(22),
        explicit_user.unwrap_or_else(|| default_user.to_string()),
        None,
    )
}

fn collect_glob_files_recursive(
    dir: &Path,
    matcher: &globset::GlobMatcher,
    depth: usize,
    out: &mut Vec<PathBuf>,
) {
    if depth > 4 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_glob_files_recursive(&p, matcher, depth + 1, out);
        } else if p.is_file() && matcher.is_match(p.to_string_lossy().replace('\\', "/")) {
            out.push(p);
        }
    }
}

fn expand_include_paths(pattern: &str, current_dir: &Path) -> Vec<PathBuf> {
    let expanded = expand_tilde(pattern);
    let raw_pb = PathBuf::from(&expanded);
    let abs_pb = if raw_pb.is_absolute() {
        raw_pb
    } else if let Some(home) = dirs::home_dir() {
        let ssh_rel = home.join(".ssh").join(&raw_pb);
        if ssh_rel.exists() || !current_dir.join(&raw_pb).exists() {
            ssh_rel
        } else {
            current_dir.join(&raw_pb)
        }
    } else {
        current_dir.join(&raw_pb)
    };

    let abs_str = abs_pb.to_string_lossy().replace('\\', "/");
    if !abs_str.contains('*') && !abs_str.contains('?') && !abs_str.contains('[') {
        return if abs_pb.is_file() { vec![abs_pb] } else { Vec::new() };
    }

    // Walk upward to the deepest concrete ancestor containing no glob wildcards (supports `conf.d/*/*.conf`)
    let mut base = abs_pb.as_path();
    while let Some(parent) = base.parent() {
        let s = base.to_string_lossy();
        if !s.contains('*') && !s.contains('?') && !s.contains('[') {
            break;
        }
        base = parent;
    }
    if !base.is_dir() {
        return Vec::new();
    }

    let Ok(glob) = Glob::new(&abs_str) else {
        return Vec::new();
    };
    let matcher = glob.compile_matcher();
    let mut matched = Vec::new();
    collect_glob_files_recursive(base, &matcher, 0, &mut matched);
    matched.sort();
    matched
}

fn load_ssh_config_recursive(
    path: &Path,
    visited: &mut HashSet<PathBuf>,
    depth: usize,
    out: &mut String,
) {
    if depth > 8 {
        return;
    }
    let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if !visited.insert(canonical) {
        return;
    }
    let Ok(content) = fs::read_to_string(path) else {
        return;
    };
    let parent_dir = path.parent().unwrap_or_else(|| Path::new("."));

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if let Some((key, val)) = line.split_once(char::is_whitespace) {
            if key.eq_ignore_ascii_case("include") {
                for pat in val.split_whitespace() {
                    let clean_pat = pat.trim_matches('"').trim_matches('\'');
                    for inc_path in expand_include_paths(clean_pat, parent_dir) {
                        load_ssh_config_recursive(&inc_path, visited, depth + 1, out);
                    }
                }
                continue;
            }
        }
        out.push_str(raw_line);
        out.push('\n');
    }
}

/// Loads concrete hosts from the user's `~/.ssh/config` (if present), expanding `Include` directives.
pub fn load_user_ssh_config() -> Vec<SshHostConfig> {
    let Some(home) = dirs::home_dir() else {
        return Vec::new();
    };
    let path: PathBuf = home.join(".ssh").join("config");
    load_ssh_config_file(&path)
}

pub fn load_ssh_config_file(path: &Path) -> Vec<SshHostConfig> {
    if !path.exists() {
        return Vec::new();
    }
    let mut merged = String::new();
    let mut visited = HashSet::new();
    load_ssh_config_recursive(path, &mut visited, 0, &mut merged);
    parse_ssh_config_str(&merged, "~/.ssh/config")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ssh_config_with_wildcards_and_infers_env() {
        // Per OpenSSH ssh_config(5), specific hosts come before global `Host *` defaults (first-match-wins).
        let cfg = r#"
Host prod-web-01
    HostName 10.0.1.10
    IdentityFile ~/.ssh/id_ed25519

Host staging-api
    HostName 10.0.2.20
    Port 22
    ProxyJump bastion

Host dev-box
    HostName 127.0.0.1
    User dev

Host github.com
    User git
    IdentityFile ~/.ssh/id_github

Host gitlab-corp
    HostName gitlab.company.internal
    User git

Host *
    User ops
    Port 2222
    ForwardAgent yes
"#;
        let hosts = parse_ssh_config_str(cfg, "test");
        assert_eq!(hosts.len(), 5);
        assert!(!hosts[0].is_git_host);
        assert!(hosts[3].is_git_host);
        assert!(hosts[4].is_git_host);
        assert_eq!(hosts[0].alias, "prod-web-01");
        assert_eq!(hosts[0].user, "ops");
        assert_eq!(hosts[0].port, 2222);
        assert_eq!(hosts[0].inferred_env, EnvironmentTier::Prod);
        assert!(hosts[0].forward_agent);

        assert_eq!(hosts[1].alias, "staging-api");
        assert_eq!(hosts[1].port, 22);
        assert_eq!(hosts[1].proxy_jump.as_deref(), Some("bastion"));
        assert_eq!(hosts[1].inferred_env, EnvironmentTier::Staging);

        assert_eq!(hosts[2].alias, "dev-box");
        assert_eq!(hosts[2].user, "dev");
        assert_eq!(hosts[2].inferred_env, EnvironmentTier::Dev);
    }

    #[test]
    fn parses_identity_agent_identities_only_openssh_precedence_and_nested_includes() {
        // Strict OpenSSH first-match-wins: wildcard block placed ABOVE a specific block wins for shared keys
        let cfg = r#"
Host *.eu.internal
    User first_wins
    IdentityAgent "~/Library/Group Containers/2BUA8C4S2C.com.1password/t/agent.sock"
    IdentitiesOnly yes

Host api.eu.internal
    HostName 10.10.1.5
    User second_ignored
    IdentityFile ~/.ssh/id_eu_primary
    IdentityFile ~/.ssh/id_eu_backup
"#;
        let hosts = parse_ssh_config_str(cfg, "test");
        let api = hosts.iter().find(|h| h.alias == "api.eu.internal").unwrap();
        assert_eq!(api.user, "first_wins");
        assert!(api.identities_only);
        assert!(api
            .identity_agent
            .as_deref()
            .is_some_and(|s| s.ends_with("agent.sock")));
        assert_eq!(api.identity_files.len(), 2);

        // Multi-level Include glob (`conf.d/*/*.conf`)
        let tmp = std::env::temp_dir().join(format!("wizssh_inc_{}", uuid::Uuid::new_v4()));
        let nested = tmp.join("conf.d").join("team-a");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(
            nested.join("web.conf"),
            "Host nested-web\n    HostName 10.99.0.1\n    User deploy\n",
        )
        .unwrap();
        let main_cfg = tmp.join("config");
        let glob_pat = tmp
            .join("conf.d")
            .join("*")
            .join("*.conf")
            .to_string_lossy()
            .replace('\\', "/");
        std::fs::write(&main_cfg, format!("Include {glob_pat}\n")).unwrap();
        let inc_hosts = load_ssh_config_file(&main_cfg);
        assert!(inc_hosts.iter().any(|h| h.alias == "nested-web" && h.user == "deploy"));
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn match_isolation_partial_wildcards_include_and_jump_hop_work() {
        let tmp = std::env::temp_dir().join(format!("wizssh_cfg_{}", uuid::Uuid::new_v4()));
        let conf_d = tmp.join("conf.d");
        std::fs::create_dir_all(&conf_d).unwrap();

        let included = conf_d.join("prod.conf");
        std::fs::write(
            &included,
            r#"
Host api.prod.internal
    HostName 10.20.1.5
    IdentityFile ~/.ssh/id_second

Host *.prod.internal
    User sre
    Port 2202
    ProxyJump bastion-eu
    IdentityFile ~/.ssh/id_prod

Host bastion-eu
    HostName 198.51.100.10
    User jumpuser
    Port 2222
    IdentityFile ~/.ssh/id_jump

Match host api.prod.internal exec "true"
    User overridden_should_not_corrupt
    Port 9999
"#,
        )
        .unwrap();

        let main_cfg = tmp.join("config");
        let inc_glob = conf_d.join("*.conf").to_string_lossy().replace('\\', "/");
        std::fs::write(
            &main_cfg,
            format!(
                "Include {inc_glob}\n\nHost *\n    User fallback\n    Port 22\n"
            ),
        )
        .unwrap();

        let hosts = load_ssh_config_file(&main_cfg);
        let api = hosts.iter().find(|h| h.alias == "api.prod.internal").unwrap();
        assert_eq!(api.user, "sre");
        assert_eq!(api.port, 2202);
        assert_eq!(api.proxy_jump.as_deref(), Some("bastion-eu"));
        assert_eq!(api.identity_files.len(), 2);

        let bastion = hosts.iter().find(|h| h.alias == "bastion-eu").unwrap();
        assert_eq!(bastion.user, "jumpuser");
        assert_eq!(bastion.port, 2222);

        let (jh, jp, ju, _) = parse_jump_hop("bastion-eu", &hosts, "fallback");
        assert_eq!(jh, "198.51.100.10");
        assert_eq!(jp, 2222);
        assert_eq!(ju, "jumpuser");

        let (jh2, jp2, ju2, _) = parse_jump_hop("ops@10.0.0.1:2220", &hosts, "fallback");
        assert_eq!(jh2, "10.0.0.1");
        assert_eq!(jp2, 2220);
        assert_eq!(ju2, "ops");

        let tok_cfg = "Host *.corp\n    HostName %h.internal.example.com\nHost app1.corp\n    User deploy\n";
        let tok_hosts = parse_ssh_config_str(tok_cfg, "test");
        let app1 = tok_hosts.iter().find(|h| h.alias == "app1.corp").unwrap();
        assert_eq!(app1.hostname, "app1.corp.internal.example.com");

        let proxy_cfg = r#"
Host cf-box
    HostName cf.example.com
    User ops
    ProxyCommand cloudflared access ssh --hostname %h

Host ssm-box
    HostName i-0123456789abcdef0
    User ec2-user
    ProxyCommand sh -c "aws ssm start-session --target %h --document-name AWS-StartSSHSession --parameters 'portNumber=%p'"

Host direct-box
    HostName 10.0.0.5
    ProxyCommand none

Host *
    ProxyCommand nc %h %p
"#;
        let proxy_hosts = parse_ssh_config_str(proxy_cfg, "test");
        let cf = proxy_hosts.iter().find(|h| h.alias == "cf-box").unwrap();
        assert_eq!(
            cf.proxy_command.as_deref(),
            Some("cloudflared access ssh --hostname %h")
        );
        let ssm = proxy_hosts.iter().find(|h| h.alias == "ssm-box").unwrap();
        assert_eq!(
            ssm.proxy_command.as_deref(),
            Some("sh -c \"aws ssm start-session --target %h --document-name AWS-StartSSHSession --parameters 'portNumber=%p'\"")
        );
        let direct = proxy_hosts.iter().find(|h| h.alias == "direct-box").unwrap();
        assert_eq!(direct.proxy_command, None);

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
