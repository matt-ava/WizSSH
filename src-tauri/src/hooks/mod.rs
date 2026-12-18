use globset::Glob;
use serde::{Deserialize, Serialize};

use crate::security::posix_shell_escape;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationHookSuggestion {
    pub id: String,
    pub label: String,
    pub command: String,
    pub use_sudo: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextAction {
    pub id: String,
    pub label: String,
    pub command_preview: String,
    pub risk: String,
    pub use_sudo: bool,
}

/// Suggests lightweight post-save validation commands based on the edited remote file path.
pub fn suggest_validation_hooks(remote_path: &str) -> Vec<ValidationHookSuggestion> {
    let mut hooks = Vec::new();
    let rules: &[(&str, &str, &str, &str, bool)] = &[
        (
            "/etc/nginx/**",
            "nginx-test",
            "Test Nginx Config",
            "nginx -t",
            true,
        ),
        (
            "/etc/nginx/**",
            "nginx-reload",
            "Reload Nginx",
            "systemctl reload nginx",
            true,
        ),
        (
            "**/*.service",
            "systemd-reload",
            "Reload Systemd Daemon",
            "systemctl daemon-reload",
            true,
        ),
        (
            "**/docker-compose*.yml",
            "compose-validate",
            "Validate Compose File",
            "docker compose config --quiet",
            false,
        ),
        (
            "**/compose*.yaml",
            "compose-validate",
            "Validate Compose File",
            "docker compose config --quiet",
            false,
        ),
        (
            "/etc/ssh/sshd_config*",
            "sshd-test",
            "Test SSHD Config",
            "sshd -t",
            true,
        ),
    ];

    for (pattern, id, label, cmd, use_sudo) in rules {
        if let Ok(glob) = Glob::new(pattern) {
            if glob.compile_matcher().is_match(remote_path) {
                hooks.push(ValidationHookSuggestion {
                    id: (*id).to_string(),
                    label: (*label).to_string(),
                    command: (*cmd).to_string(),
                    use_sudo: *use_sudo,
                });
            }
        }
    }

    hooks
}

/// Generates transparent Linux context-menu actions for a given remote file/directory,
/// always escaping paths with POSIX single-quote escaping.
pub fn context_actions_for_path(remote_path: &str, is_dir: bool) -> Vec<ContextAction> {
    let esc = posix_shell_escape(remote_path);
    let mut actions = Vec::new();

    if is_dir {
        actions.push(ContextAction {
            id: "du-dir".into(),
            label: "Disk usage".into(),
            command_preview: format!("du -sh {esc}"),
            risk: "safe".into(),
            use_sudo: false,
        });
        actions.push(ContextAction {
            id: "tar-dir".into(),
            label: "Archive as .tar.gz".into(),
            command_preview: format!("tar -czf {esc}.tar.gz {esc}"),
            risk: "moderate".into(),
            use_sudo: false,
        });
    } else {
        let lower = remote_path.to_lowercase();
        if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
            actions.push(ContextAction {
                id: "extract-targz".into(),
                label: "Extract archive here".into(),
                command_preview: format!("tar -xzf {esc}"),
                risk: "moderate".into(),
                use_sudo: false,
            });
        } else if lower.ends_with(".zip") {
            actions.push(ContextAction {
                id: "extract-zip".into(),
                label: "Unzip archive here".into(),
                command_preview: format!("unzip -o {esc}"),
                risk: "moderate".into(),
                use_sudo: false,
            });
        } else if lower.ends_with(".log") {
            actions.push(ContextAction {
                id: "tail-log".into(),
                label: "Last 100 log lines".into(),
                command_preview: format!("tail -n 100 {esc}"),
                risk: "safe".into(),
                use_sudo: false,
            });
        } else if lower.ends_with(".sh") {
            actions.push(ContextAction {
                id: "chmod-x".into(),
                label: "Make executable".into(),
                command_preview: format!("chmod +x {esc}"),
                risk: "moderate".into(),
                use_sudo: false,
            });
        }

        actions.push(ContextAction {
            id: "stat-file".into(),
            label: "Inspect metadata".into(),
            command_preview: format!("stat {esc}"),
            risk: "safe".into(),
            use_sudo: false,
        });
    }

    actions
}
