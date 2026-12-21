pub mod command_guard;

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::RwLock;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use globset::{GlobBuilder, GlobSet, GlobSetBuilder};
use serde::{Deserialize, Serialize};

use crate::core::models::{AutoApproveScope, EnvironmentTier, PathAccessVerdict, PolicyProfile};
use crate::core::traits::{CoreError, CoreResult, PolicyProvider};
use crate::security::{ensure_private_dir, ensure_private_file, normalize_posix_path};

const PRESET_DEV_TOML: &str = include_str!("../../../templates/policies/dev.toml");
const PRESET_STAGING_TOML: &str = include_str!("../../../templates/policies/staging.toml");
const PRESET_PROD_TOML: &str = include_str!("../../../templates/policies/prod.toml");
const PRESET_LOCKED_TOML: &str = include_str!("../../../templates/policies/locked.toml");

/// Timed Break-Glass window allowing AI write proposals on `PROD` until expiration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BreakGlassWindow {
    pub expires_at: Option<DateTime<Utc>>,
}

impl BreakGlassWindow {
    pub fn activate(&mut self, minutes: i64) -> DateTime<Utc> {
        let exp = Utc::now() + Duration::minutes(minutes.clamp(1, 120));
        self.expires_at = Some(exp);
        exp
    }

    pub fn revoke(&mut self) {
        self.expires_at = None;
    }

    pub fn is_active(&self) -> bool {
        self.expires_at.is_some_and(|exp| Utc::now() < exp)
    }

    pub fn remaining_secs(&self) -> Option<i64> {
        let exp = self.expires_at?;
        let diff = (exp - Utc::now()).num_seconds();
        if diff > 0 {
            Some(diff)
        } else {
            None
        }
    }
}

/// Optional fast-dev Auto-Approve window for `OPEN` (`dev`) sessions only.
/// Supports both timed durations (e.g. 15m/30m/60m) and session-long ("until disconnect") mode.
/// Never bypasses Secret Shield (`deny_paths`), `hard_block` commands, or `sudo`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AutoApproveWindow {
    pub active: bool,
    pub scope: AutoApproveScope,
    pub expires_at: Option<DateTime<Utc>>,
}

impl AutoApproveWindow {
    pub fn activate(&mut self, scope: AutoApproveScope, minutes: Option<i64>) -> Option<DateTime<Utc>> {
        self.active = true;
        self.scope = scope;
        self.expires_at = minutes.map(|m| Utc::now() + Duration::minutes(m.clamp(1, 480)));
        self.expires_at
    }

    pub fn revoke(&mut self) {
        self.active = false;
        self.expires_at = None;
    }

    pub fn is_active(&self) -> bool {
        if !self.active {
            return false;
        }
        match self.expires_at {
            Some(exp) => Utc::now() < exp,
            None => true,
        }
    }

    pub fn active_scope(&self) -> Option<AutoApproveScope> {
        if self.is_active() {
            Some(self.scope)
        } else {
            None
        }
    }

    pub fn remaining_secs(&self) -> Option<i64> {
        if !self.active {
            return None;
        }
        let exp = self.expires_at?;
        let diff = (exp - Utc::now()).num_seconds();
        if diff > 0 {
            Some(diff)
        } else {
            None
        }
    }
}

/// Local OSS implementation of [`PolicyProvider`], seeded with built-in environment presets
/// and optionally persisted to TOML files in the user's config directory.
pub struct LocalPolicyProvider {
    config_dir: Option<PathBuf>,
    profiles: RwLock<HashMap<String, PolicyProfile>>,
}

impl LocalPolicyProvider {
    pub fn with_builtin_presets() -> CoreResult<Self> {
        Self::load_from_dir(None)
    }

    pub fn load_from_dir(config_dir: Option<PathBuf>) -> CoreResult<Self> {
        let raw_presets = [
            PRESET_DEV_TOML,
            PRESET_STAGING_TOML,
            PRESET_PROD_TOML,
            PRESET_LOCKED_TOML,
        ];

        let mut map = HashMap::new();
        for raw in raw_presets {
            let profile: PolicyProfile =
                toml::from_str(raw).map_err(|e| CoreError::PolicyParse(e.to_string()))?;
            map.insert(profile.id.clone(), profile);
        }

        let default_dev_fast_allow: Vec<String> = map
            .get("dev")
            .map(|p| p.commands.fast_auto_approve_allow.clone())
            .unwrap_or_default();
        let default_prod_paths = map.get("prod").map(|p| p.paths.clone());
        let default_staging_paths = map.get("staging").map(|p| p.paths.clone());

        // Overlay user-customized TOML policy files if present
        if let Some(dir) = &config_dir {
            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.extension().and_then(|s| s.to_str()) == Some("toml") {
                        if let Ok(content) = fs::read_to_string(&path) {
                            if let Ok(mut profile) = toml::from_str::<PolicyProfile>(&content) {
                                // Backfill default OPEN allowlist when upgrading legacy pre-v0.3 dev.toml
                                // that does not declare `fast_auto_approve_allow` at all.
                                if profile.environment == EnvironmentTier::Dev
                                    && profile.commands.fast_auto_approve_allow.is_empty()
                                    && !content.contains("fast_auto_approve_allow")
                                {
                                    profile.commands.fast_auto_approve_allow =
                                        default_dev_fast_allow.clone();
                                } else if profile.environment != EnvironmentTier::Dev {
                                    profile.commands.fast_auto_approve_allow.clear();
                                }
                                // Upgrade unmodified legacy pre-v0.3.1 `prod.toml` / `staging.toml` snapshots
                                // that only carried the old single-folder nginx write_paths default.
                                if profile.id == "prod"
                                    && profile.paths.write_paths
                                        == ["/etc/nginx/sites-available/**"]
                                    && profile.paths.read_paths
                                        == [
                                            "/etc/nginx/**",
                                            "/var/log/nginx/**",
                                            "/var/log/syslog",
                                            "/opt/**",
                                        ]
                                {
                                    if let Some(dp) = &default_prod_paths {
                                        profile.paths.read_paths = dp.read_paths.clone();
                                        profile.paths.write_paths = dp.write_paths.clone();
                                    }
                                } else if profile.id == "staging"
                                    && profile.paths.write_paths
                                        == ["/etc/nginx/sites-available/**", "/opt/**", "/srv/**"]
                                    && profile.paths.read_paths
                                        == [
                                            "/etc/nginx/**",
                                            "/var/log/**",
                                            "/opt/**",
                                            "/srv/**",
                                            "/var/www/**",
                                        ]
                                {
                                    if let Some(sp) = &default_staging_paths {
                                        profile.paths.read_paths = sp.read_paths.clone();
                                        profile.paths.write_paths = sp.write_paths.clone();
                                    }
                                }
                                map.insert(profile.id.clone(), profile);
                            }
                        }
                    }
                }
            }
        }

        Ok(Self {
            config_dir,
            profiles: RwLock::new(map),
        })
    }
}

#[async_trait]
impl PolicyProvider for LocalPolicyProvider {
    async fn list_profiles(&self) -> CoreResult<Vec<PolicyProfile>> {
        let guard = self
            .profiles
            .read()
            .map_err(|e| CoreError::Storage(e.to_string()))?;

        let order = ["dev", "staging", "prod", "locked"];
        let mut profiles: Vec<PolicyProfile> = guard.values().cloned().collect();
        profiles.sort_by_key(|p| {
            order
                .iter()
                .position(|&id| id == p.id)
                .unwrap_or(order.len())
        });
        Ok(profiles)
    }

    async fn get_profile(&self, id: &str) -> CoreResult<PolicyProfile> {
        let guard = self
            .profiles
            .read()
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        guard
            .get(id)
            .cloned()
            .ok_or_else(|| CoreError::PolicyNotFound(id.to_string()))
    }

    async fn save_profile(&self, mut profile: PolicyProfile) -> CoreResult<()> {
        // Validate glob syntax before persisting to disk or memory
        build_globset(&profile.paths.deny_paths, true)?;
        build_globset(&profile.paths.write_paths, false)?;
        build_globset(&profile.paths.read_paths, false)?;

        // Safety invariant: permanent HITL bypasses & Fast Auto-Approve allowlists are strictly limited to OPEN (`dev`)
        if profile.environment != EnvironmentTier::Dev {
            profile.require_diff_on_write = true;
            profile.auto_approve_commands = false;
            profile.commands.fast_auto_approve_allow.clear();
        } else {
            if profile
                .commands
                .fast_auto_approve_allow
                .iter()
                .any(|r| r.trim() == "*")
            {
                return Err(CoreError::PolicyParse(
                    "Wildcard `*` is forbidden in `fast_auto_approve_allow` (must be an explicit allowlist)."
                        .to_string(),
                ));
            }
            profile
                .commands
                .fast_auto_approve_allow
                .retain(|r| !r.trim().is_empty());
        }
        if profile.environment == EnvironmentTier::Locked || profile.id.eq_ignore_ascii_case("locked") {
            profile.mcp_visible = false;
            profile.allow_ai_writes = false;
        }

        if let Some(dir) = &self.config_dir {
            ensure_private_dir(dir).map_err(|e| CoreError::Storage(e.to_string()))?;
            let safe_id: String = profile
                .id
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .collect();
            let path = dir.join(format!("{safe_id}.toml"));
            let toml_text = toml::to_string_pretty(&profile)
                .map_err(|e| CoreError::PolicyParse(e.to_string()))?;
            fs::write(&path, toml_text).map_err(|e| CoreError::Storage(e.to_string()))?;
            ensure_private_file(&path);
        }

        let mut guard = self
            .profiles
            .write()
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        guard.insert(profile.id.clone(), profile);
        Ok(())
    }

    async fn reset_profile(&self, id: &str) -> CoreResult<PolicyProfile> {
        let default_profile = builtin_preset_by_id(id)?;
        if let Some(dir) = &self.config_dir {
            let safe_id: String = default_profile
                .id
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
                .collect();
            let path = dir.join(format!("{safe_id}.toml"));
            if path.exists() {
                let _ = fs::remove_file(&path);
            }
        }
        let mut guard = self
            .profiles
            .write()
            .map_err(|e| CoreError::Storage(e.to_string()))?;
        guard.insert(default_profile.id.clone(), default_profile.clone());
        Ok(default_profile)
    }
}

fn compile_glob(pattern: &str, case_insensitive: bool) -> CoreResult<globset::Glob> {
    GlobBuilder::new(pattern)
        .case_insensitive(case_insensitive)
        .build()
        .map_err(|e| CoreError::PolicyParse(e.to_string()))
}

fn build_globset(patterns: &[String], case_insensitive: bool) -> CoreResult<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    for raw in patterns {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        builder.add(compile_glob(trimmed, case_insensitive)?);

        // Include the base directory itself when a rule ends with `/**` (e.g. `/etc/nginx/**` -> `/etc/nginx`,
        // `/root/.ssh/**` -> `/root/.ssh`), so directory-level checks & `search_files` match consistently.
        if let Some(base) = trimmed.strip_suffix("/**") {
            let clean = base.trim_end_matches('/');
            if !clean.is_empty() {
                if let Ok(base_glob) = compile_glob(clean, case_insensitive) {
                    builder.add(base_glob);
                }
            }
        }

        // User-friendly ergonomics: if user enters a directory path like `/docker-data`
        // without glob wildcards, automatically allow `/docker-data/**` too.
        if !trimmed.contains('*') && !trimmed.contains('?') && !trimmed.contains('[') {
            let clean = trimmed.trim_end_matches('/');
            if !clean.is_empty() {
                if let Ok(sub_glob) = compile_glob(&format!("{clean}/**"), case_insensitive) {
                    builder.add(sub_glob);
                }
            }
        }
    }
    builder
        .build()
        .map_err(|e| CoreError::PolicyParse(e.to_string()))
}

pub fn builtin_preset_by_id(id: &str) -> CoreResult<PolicyProfile> {
    let raw = match id {
        "dev" => PRESET_DEV_TOML,
        "staging" => PRESET_STAGING_TOML,
        "prod" => PRESET_PROD_TOML,
        "locked" => PRESET_LOCKED_TOML,
        other => return Err(CoreError::PolicyNotFound(other.to_string())),
    };
    toml::from_str(raw).map_err(|e| CoreError::PolicyParse(e.to_string()))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyBundle {
    pub schema: String,
    pub exported_at: String,
    pub app_version: String,
    #[serde(default)]
    pub label: Option<String>,
    pub profiles: Vec<PolicyProfile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyImportSummary {
    pub imported_ids: Vec<String>,
    pub count: usize,
    pub warnings: Vec<String>,
}

/// Serializes one or more [`PolicyProfile`]s into a portable team bundle (`json` or `toml`).
pub fn export_policy_bundle_text(
    profiles: Vec<PolicyProfile>,
    format: &str,
    label: Option<String>,
) -> CoreResult<String> {
    let bundle = PolicyBundle {
        schema: "wizssh.policy_bundle.v1".to_string(),
        exported_at: Utc::now().to_rfc3339(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        label,
        profiles,
    };
    match format.trim().to_ascii_lowercase().as_str() {
        "toml" => toml::to_string_pretty(&bundle).map_err(|e| CoreError::PolicyParse(e.to_string())),
        "json" | "" => {
            serde_json::to_string_pretty(&bundle).map_err(|e| CoreError::PolicyParse(e.to_string()))
        }
        other => Err(CoreError::PolicyParse(format!(
            "Unsupported policy bundle format `{other}` (expected `json` or `toml`)."
        ))),
    }
}

/// Parses and validates a team policy bundle (JSON/TOML bundle or single profile),
/// rejecting invalid IDs or glob syntax and enforcing the `LOCKED` invariant.
pub fn parse_and_validate_policy_bundle(raw: &str) -> CoreResult<(Vec<PolicyProfile>, Vec<String>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::PolicyParse("Policy bundle file is empty.".to_string()));
    }

    let mut profiles: Vec<PolicyProfile> =
        if let Ok(bundle) = serde_json::from_str::<PolicyBundle>(trimmed) {
            bundle.profiles
        } else if let Ok(single) = serde_json::from_str::<PolicyProfile>(trimmed) {
            vec![single]
        } else if let Ok(bundle) = toml::from_str::<PolicyBundle>(trimmed) {
            bundle.profiles
        } else if let Ok(single) = toml::from_str::<PolicyProfile>(trimmed) {
            vec![single]
        } else {
            return Err(CoreError::PolicyParse(
                "Could not parse file as JSON or TOML policy bundle.".to_string(),
            ));
        };

    if profiles.is_empty() {
        return Err(CoreError::PolicyParse(
            "Policy bundle contains no profiles.".to_string(),
        ));
    }

    let mut warnings = Vec::new();
    for p in &mut profiles {
        let valid_id = !p.id.is_empty()
            && p.id.len() <= 48
            && p.id
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
        if !valid_id {
            return Err(CoreError::PolicyParse(format!(
                "Invalid policy id `{}` (expected 1..48 chars of [a-z0-9_-]).",
                p.id
            )));
        }
        if p.name.trim().is_empty() {
            return Err(CoreError::PolicyParse(format!(
                "Policy `{}` must have a non-empty name.",
                p.id
            )));
        }

        // Validate all glob rules before accepting
        build_globset(&p.paths.deny_paths, true)?;
        build_globset(&p.paths.write_paths, false)?;
        build_globset(&p.paths.read_paths, false)?;

        // Hard safety invariant: LOCKED tier can never become visible or writable to MCP
        if p.id.eq_ignore_ascii_case("locked") || p.environment == EnvironmentTier::Locked {
            if p.mcp_visible || p.allow_ai_writes {
                warnings.push(format!(
                    "Policy `{}` enforced LOCKED invariant (mcp_visible=false, allow_ai_writes=false).",
                    p.id
                ));
            }
            p.mcp_visible = false;
            p.allow_ai_writes = false;
        }

        // Hard safety invariant: permanent HITL bypasses & Fast Auto-Approve allowlists only allowed on OPEN (`dev`)
        if p.environment != EnvironmentTier::Dev
            && (!p.require_diff_on_write
                || p.auto_approve_commands
                || !p.commands.fast_auto_approve_allow.is_empty())
        {
            warnings.push(format!(
                "Policy `{}` enforced HITL invariant (auto-approve flags/allowlists are only permitted on OPEN/dev).",
                p.id
            ));
            p.require_diff_on_write = true;
            p.auto_approve_commands = false;
            p.commands.fast_auto_approve_allow.clear();
        }
        if p.commands
            .fast_auto_approve_allow
            .iter()
            .any(|r| r.trim() == "*")
        {
            return Err(CoreError::PolicyParse(format!(
                "Policy `{}` cannot use wildcard `*` in `fast_auto_approve_allow`.",
                p.id
            )));
        }
    }

    Ok((profiles, warnings))
}

/// Merges per-host extra allowed read/write paths into an environment's base [`PolicyProfile`].
/// `deny_paths` (Secret Shield) remain untouched and always take highest precedence.
pub fn with_host_path_overrides(
    mut base: PolicyProfile,
    extra_read_paths: &[String],
    extra_write_paths: &[String],
) -> PolicyProfile {
    for p in extra_read_paths {
        if !p.trim().is_empty() && !base.paths.read_paths.contains(p) {
            base.paths.read_paths.push(p.clone());
        }
    }
    for p in extra_write_paths {
        if !p.trim().is_empty() && !base.paths.write_paths.contains(p) {
            base.paths.write_paths.push(p.clone());
        }
    }
    base
}

/// Evaluates effective AI access for a remote POSIX path under a [`PolicyProfile`].
/// Paths are lexically canonicalized first so `..` traversal cannot bypass `deny_paths`
/// or escape `read_paths` / `write_paths`.
pub fn evaluate_path_access(
    profile: &PolicyProfile,
    remote_path: &str,
    break_glass_active: bool,
) -> CoreResult<PathAccessVerdict> {
    let mut results = evaluate_paths_batch(profile, &[remote_path.to_string()], break_glass_active)?;
    Ok(results.pop().unwrap_or(PathAccessVerdict::OutOfScope))
}

/// Evaluates a batch of remote POSIX paths compiling the 3 [`GlobSet`] matchers only ONCE.
/// Prevents O(N) regex-automata recompilation on large directories (5,000+ entries).
pub fn evaluate_paths_batch(
    profile: &PolicyProfile,
    remote_paths: &[String],
    break_glass_active: bool,
) -> CoreResult<Vec<PathAccessVerdict>> {
    if !profile.mcp_visible {
        return Ok(vec![PathAccessVerdict::OutOfScope; remote_paths.len()]);
    }

    let deny_set = build_globset(&profile.paths.deny_paths, true)?;
    let write_set = build_globset(&profile.paths.write_paths, false)?;
    let read_set = build_globset(&profile.paths.read_paths, false)?;

    let can_write_now = profile.allow_ai_writes
        || (profile.require_break_glass_for_writes && break_glass_active);

    let mut out = Vec::with_capacity(remote_paths.len());
    for raw in remote_paths {
        let canonical = normalize_posix_path(raw);
        let verdict = if deny_set.is_match(&canonical) {
            PathAccessVerdict::SecretBlocked
        } else if can_write_now && write_set.is_match(&canonical) {
            PathAccessVerdict::ReadWrite
        } else if read_set.is_match(&canonical) || write_set.is_match(&canonical) {
            PathAccessVerdict::ReadOnly
        } else {
            PathAccessVerdict::OutOfScope
        };
        out.push(verdict);
    }

    Ok(out)
}

/// Returns true if the canonical path matches `deny_paths` (Secret Shield).
pub fn is_secret_denied(profile: &PolicyProfile, remote_path: &str) -> CoreResult<bool> {
    let deny_set = build_globset(&profile.paths.deny_paths, true)?;
    Ok(deny_set.is_match(normalize_posix_path(remote_path)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn builtin_presets_load_and_order_correctly() {
        let provider = LocalPolicyProvider::with_builtin_presets().expect("load presets");
        let list = provider.list_profiles().await.expect("list");
        let ids: Vec<&str> = list.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids, vec!["dev", "staging", "prod", "locked"]);
    }

    #[tokio::test]
    async fn secret_shield_blocks_env_keys_and_path_traversal() {
        let provider = LocalPolicyProvider::with_builtin_presets().unwrap();
        let dev = provider.get_profile("dev").await.unwrap();

        assert_eq!(
            evaluate_path_access(&dev, "/opt/myapp/.env", true).unwrap(),
            PathAccessVerdict::SecretBlocked
        );
        assert_eq!(
            evaluate_path_access(&dev, "/etc/nginx/../../opt/myapp/.env", true).unwrap(),
            PathAccessVerdict::SecretBlocked
        );
        assert_eq!(
            evaluate_path_access(&dev, "/home/dev/.ssh/id_ed25519", true).unwrap(),
            PathAccessVerdict::SecretBlocked
        );
        assert_eq!(
            evaluate_path_access(&dev, "/etc/nginx/sites-available/app.conf", false).unwrap(),
            PathAccessVerdict::ReadWrite
        );
    }

    #[tokio::test]
    async fn prod_requires_break_glass_for_writes() {
        let provider = LocalPolicyProvider::with_builtin_presets().unwrap();
        let prod = provider.get_profile("prod").await.unwrap();

        assert_eq!(
            evaluate_path_access(&prod, "/etc/nginx/sites-available/app.conf", false).unwrap(),
            PathAccessVerdict::ReadOnly
        );
        assert_eq!(
            evaluate_path_access(&prod, "/etc/nginx/sites-available/app.conf", true).unwrap(),
            PathAccessVerdict::ReadWrite
        );
        assert_eq!(
            evaluate_path_access(&prod, "/home/dev/notes.txt", false).unwrap(),
            PathAccessVerdict::ReadOnly
        );
        assert_eq!(
            evaluate_path_access(&prod, "/home/dev/notes.txt", true).unwrap(),
            PathAccessVerdict::ReadWrite
        );
        assert_eq!(
            evaluate_path_access(&prod, "/home/dev/.env", true).unwrap(),
            PathAccessVerdict::SecretBlocked
        );
        assert_eq!(
            evaluate_path_access(&prod, "/etc/passwd", true).unwrap(),
            PathAccessVerdict::OutOfScope
        );
    }

    #[tokio::test]
    async fn locked_hides_everything_from_mcp() {
        let provider = LocalPolicyProvider::with_builtin_presets().unwrap();
        let locked = provider.get_profile("locked").await.unwrap();

        assert_eq!(
            evaluate_path_access(&locked, "/etc/nginx/nginx.conf", true).unwrap(),
            PathAccessVerdict::OutOfScope
        );
    }

    #[tokio::test]
    async fn plain_folder_override_covers_subfiles_while_secret_shield_stays_enforced() {
        let provider = LocalPolicyProvider::with_builtin_presets().unwrap();
        let prod = provider.get_profile("prod").await.unwrap();
        let custom = with_host_path_overrides(
            prod,
            &["/docker-data".to_string()],
            &["/docker-data".to_string()],
        );

        assert_eq!(
            evaluate_path_access(&custom, "/docker-data/docker-compose.yml", false).unwrap(),
            PathAccessVerdict::ReadOnly
        );
        assert_eq!(
            evaluate_path_access(&custom, "/docker-data/docker-compose.yml", true).unwrap(),
            PathAccessVerdict::ReadWrite
        );
        assert_eq!(
            evaluate_path_access(&custom, "/docker-data/.env", true).unwrap(),
            PathAccessVerdict::SecretBlocked
        );
    }

    #[tokio::test]
    async fn secret_shield_is_case_insensitive_and_matches_base_dirs() {
        let provider = LocalPolicyProvider::with_builtin_presets().unwrap();
        let prod = provider.get_profile("prod").await.unwrap();

        // Case-insensitive Secret Shield
        assert_eq!(
            evaluate_path_access(&prod, "/opt/app/.ENV", true).unwrap(),
            PathAccessVerdict::SecretBlocked
        );
        assert_eq!(
            evaluate_path_access(&prod, "/opt/app/CERT.PEM", true).unwrap(),
            PathAccessVerdict::SecretBlocked
        );
        assert_eq!(
            evaluate_path_access(&prod, "/opt/app/AppSecret.yaml", true).unwrap(),
            PathAccessVerdict::SecretBlocked
        );

        // Expanded default secret paths
        assert!(is_secret_denied(&prod, "/home/dev/.ssh/authorized_keys").unwrap());
        assert!(is_secret_denied(&prod, "/etc/shadow-").unwrap());
        assert!(is_secret_denied(&prod, "/home/dev/.aws/credentials").unwrap());
        assert!(is_secret_denied(&prod, "/home/dev/.docker/config.json").unwrap());
        assert!(is_secret_denied(&prod, "/root/.ssh").unwrap());

        // `/**` base directories must match themselves for `search_files` / `list_directory`
        assert_eq!(
            evaluate_path_access(&prod, "/etc/nginx", false).unwrap(),
            PathAccessVerdict::ReadOnly
        );
    }

    #[tokio::test]
    async fn policy_bundle_json_and_toml_roundtrip() {
        let provider = LocalPolicyProvider::with_builtin_presets().unwrap();
        let all = provider.list_profiles().await.unwrap();

        let json_text = export_policy_bundle_text(all.clone(), "json", Some("team-std".into())).unwrap();
        let (parsed_json, w1) = parse_and_validate_policy_bundle(&json_text).unwrap();
        assert!(w1.is_empty());
        assert_eq!(parsed_json.len(), all.len());

        let toml_text = export_policy_bundle_text(all.clone(), "toml", None).unwrap();
        let (parsed_toml, w2) = parse_and_validate_policy_bundle(&toml_text).unwrap();
        assert!(w2.is_empty());
        assert_eq!(parsed_toml.len(), all.len());
    }

    #[tokio::test]
    async fn policy_bundle_import_enforces_locked_invariant_and_rejects_bad_globs() {
        let mut locked = builtin_preset_by_id("locked").unwrap();
        locked.mcp_visible = true;
        locked.allow_ai_writes = true;
        let bundle = export_policy_bundle_text(vec![locked], "json", None).unwrap();
        let (parsed, warnings) = parse_and_validate_policy_bundle(&bundle).unwrap();
        assert!(!parsed[0].mcp_visible);
        assert!(!parsed[0].allow_ai_writes);
        assert_eq!(warnings.len(), 1);

        let mut bad = builtin_preset_by_id("dev").unwrap();
        bad.paths.read_paths = vec!["/etc/[unclosed".into()];
        let bad_text = export_policy_bundle_text(vec![bad], "json", None).unwrap();
        assert!(parse_and_validate_policy_bundle(&bad_text).is_err());

        // Non-dev profiles cannot import permanent auto-approve flags
        let mut prod = builtin_preset_by_id("prod").unwrap();
        prod.require_diff_on_write = false;
        prod.auto_approve_commands = true;
        let prod_text = export_policy_bundle_text(vec![prod], "json", None).unwrap();
        let (parsed_prod, prod_warnings) = parse_and_validate_policy_bundle(&prod_text).unwrap();
        assert!(parsed_prod[0].require_diff_on_write);
        assert!(!parsed_prod[0].auto_approve_commands);
        assert_eq!(prod_warnings.len(), 1);
    }

    #[test]
    fn auto_approve_window_handles_timed_session_and_revoke() {
        let mut win = AutoApproveWindow::default();
        assert!(!win.is_active());
        assert_eq!(win.active_scope(), None);

        win.activate(AutoApproveScope::FilesOnly, Some(15));
        assert!(win.is_active());
        assert_eq!(win.active_scope(), Some(AutoApproveScope::FilesOnly));
        assert!(win.remaining_secs().is_some_and(|s| s > 0));

        // Session-long mode (no expiration timer)
        win.activate(AutoApproveScope::FilesAndCommands, None);
        assert!(win.is_active());
        assert_eq!(win.active_scope(), Some(AutoApproveScope::FilesAndCommands));
        assert_eq!(win.remaining_secs(), None);

        win.revoke();
        assert!(!win.is_active());
        assert_eq!(win.active_scope(), None);
    }

    #[tokio::test]
    async fn persistence_paths_are_secret_blocked_and_fast_allowlist_invariants_hold() {
        let provider = LocalPolicyProvider::with_builtin_presets().unwrap();
        let dev = provider.get_profile("dev").await.unwrap();

        // Indirect-execution persistence targets must be blocked even inside /home/** on OPEN (`dev`)
        for p in [
            "/home/dev/.bashrc",
            "/home/dev/.bash_profile",
            "/home/dev/.profile",
            "/home/dev/.zshrc",
            "/opt/myapp/.git/hooks/pre-commit",
            "/etc/cron.d/backup",
            "/etc/crontab",
            "/var/spool/cron/crontabs/dev",
        ] {
            assert_eq!(
                evaluate_path_access(&dev, p, true).unwrap(),
                PathAccessVerdict::SecretBlocked,
                "expected SecretBlocked for `{p}`"
            );
        }

        // Wildcard `*` in fast_auto_approve_allow must be rejected on save & bundle import
        let mut wildcard_dev = dev.clone();
        wildcard_dev.commands.fast_auto_approve_allow = vec!["*".into()];
        assert!(provider.save_profile(wildcard_dev.clone()).await.is_err());
        let bad_bundle = export_policy_bundle_text(vec![wildcard_dev], "toml", None).unwrap();
        assert!(parse_and_validate_policy_bundle(&bad_bundle).is_err());

        // Non-dev profiles must strip fast_auto_approve_allow on import/save
        let mut prod = builtin_preset_by_id("prod").unwrap();
        prod.commands.fast_auto_approve_allow = vec!["cargo test".into()];
        let prod_bundle = export_policy_bundle_text(vec![prod], "json", None).unwrap();
        let (parsed, warnings) = parse_and_validate_policy_bundle(&prod_bundle).unwrap();
        assert!(parsed[0].commands.fast_auto_approve_allow.is_empty());
        assert!(!warnings.is_empty());

        // Legacy dev.toml without `fast_auto_approve_allow` backfills defaults, while explicit `[]` stays empty
        let dir = std::env::temp_dir().join(format!("wizssh_pol_{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let legacy_dev_toml = PRESET_DEV_TOML
            .split("fast_auto_approve_allow")
            .next()
            .unwrap()
            .trim_end();
        std::fs::write(dir.join("dev.toml"), legacy_dev_toml).unwrap();
        let loaded_legacy = LocalPolicyProvider::load_from_dir(Some(dir.clone())).unwrap();
        assert!(!loaded_legacy
            .get_profile("dev")
            .await
            .unwrap()
            .commands
            .fast_auto_approve_allow
            .is_empty());

        let mut empty_dev = builtin_preset_by_id("dev").unwrap();
        empty_dev.commands.fast_auto_approve_allow.clear();
        loaded_legacy.save_profile(empty_dev).await.unwrap();
        let reloaded_empty = LocalPolicyProvider::load_from_dir(Some(dir.clone())).unwrap();
        assert!(reloaded_empty
            .get_profile("dev")
            .await
            .unwrap()
            .commands
            .fast_auto_approve_allow
            .is_empty());

        // Legacy unmodified prod.toml upgrades default write_paths, while reset deletes override file
        let legacy_prod = r#"
id = "prod"
name = "Production (Safe)"
environment = "prod"
description = "Legacy prod"
mcp_visible = true
allow_ai_writes = false
require_break_glass_for_writes = true
require_diff_on_write = true
auto_snapshot_on_write = true

[paths]
read_paths = ["/etc/nginx/**", "/var/log/nginx/**", "/var/log/syslog", "/opt/**"]
write_paths = ["/etc/nginx/sites-available/**"]
deny_paths = ["**/.env"]

[commands]
auto_allow = ["ls"]
require_hitl = ["sudo"]
hard_block = ["rm -rf"]
"#;
        std::fs::write(dir.join("prod.toml"), legacy_prod).unwrap();
        let upgraded = LocalPolicyProvider::load_from_dir(Some(dir.clone())).unwrap();
        let prod_upgraded = upgraded.get_profile("prod").await.unwrap();
        assert!(prod_upgraded.paths.write_paths.iter().any(|p| p == "/home/**"));

        let reset = upgraded.reset_profile("prod").await.unwrap();
        assert!(reset.paths.write_paths.iter().any(|p| p == "/home/**"));
        assert!(!dir.join("prod.toml").exists());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
