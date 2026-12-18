use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::security::{posix_shell_escape, SecretRedactor};
use crate::ssh::client::{ExecResult, SshClient, SshError, SshResult};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DockerRuntimeMode {
    Standalone,
    Swarm { node_state: String },
    Kubernetes { indicator: String },
    NotInstalled,
    DaemonUnavailable { message: String },
    PermissionDenied { message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerMount {
    pub kind: String,
    pub name: String,
    pub source: String,
    pub destination: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerContainer {
    pub id: String,
    pub name: String,
    pub image: String,
    pub state: String,
    pub status: String,
    pub ports: String,
    pub created: String,
    pub compose_project: Option<String>,
    pub compose_dir: Option<String>,
    pub is_unhealthy: bool,
    #[serde(default)]
    pub networks: Vec<String>,
    #[serde(default)]
    pub mounts: Vec<DockerMount>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerOverview {
    pub mode: DockerRuntimeMode,
    pub docker_version: Option<String>,
    pub containers: Vec<DockerContainer>,
    pub running_count: usize,
    pub stopped_count: usize,
    pub issue_count: usize,
    pub used_sudo: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerContainerStats {
    pub id: String,
    pub name: String,
    pub cpu_perc: String,
    pub mem_usage: String,
    pub mem_perc: String,
    pub net_io: String,
    pub block_io: String,
    pub pids: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DockerContainerAction {
    Start,
    Stop,
    Restart,
}

impl DockerContainerAction {
    pub fn as_subcommand(&self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
        }
    }
}

pub fn validate_container_ref(id: &str) -> Result<&str, String> {
    let trimmed = id.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("Invalid container ID or name length".into());
    }
    let Some(first) = trimmed.chars().next() else {
        return Err("Empty container ID".into());
    };
    if !first.is_ascii_alphanumeric() {
        return Err("Container ID or name must start with an alphanumeric character".into());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'))
    {
        return Err(format!("Unsupported characters in container reference: {trimmed}"));
    }
    Ok(trimmed)
}

fn is_permission_denied_msg(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("permission denied")
        || lower.contains("got permission denied while trying to connect to the docker daemon socket")
        || lower.contains("connect: operation not permitted")
        || lower.contains("sudo password required")
}

fn docker_probe_script() -> String {
    // Single-line `sh -c '...'` free of inner single quotes so it works on all login shells.
    // Note: `docker inspect` strictly formats ONLY `.Id`, network names, and mount paths (never env vars).
    let script = concat!(
        "export LC_ALL=C; ",
        "echo \"===K8S===\"; ",
        "if [ -f /etc/kubernetes/kubelet.conf ] || [ -f /etc/rancher/k3s/k3s.yaml ] || [ -f /var/lib/kubelet/config.yaml ] || [ -d /var/snap/microk8s/current/args ]; then echo \"kubelet-config\"; ",
        "elif pgrep -x kubelet >/dev/null 2>&1 || pgrep -x k3s >/dev/null 2>&1 || pgrep -x k3s-server >/dev/null 2>&1 || pgrep -x k3s-agent >/dev/null 2>&1 || pgrep -x kubelite >/dev/null 2>&1; then echo \"kubelet-process\"; fi; ",
        "echo \"===BIN===\"; ",
        "command -v docker 2>/dev/null || echo \"NONE\"; ",
        "echo \"===INFO===\"; ",
        "docker info --format \"WIZSSH_INFO={{.ServerVersion}}|{{.Swarm.LocalNodeState}}\" 2>&1; echo \"INFO_RC=$?\"; ",
        "echo \"===PS===\"; ",
        "docker ps -a --no-trunc=false --format \"{{json .}}\" 2>&1; PSRC=$?; echo \"PS_RC=$PSRC\"; ",
        "echo \"===TOPO===\"; ",
        "if [ \"$PSRC\" -eq 0 ]; then IDS=$(docker ps -aq 2>/dev/null); if [ -n \"$IDS\" ]; then docker inspect --format \"TOPO={{.Id}}|~|{{range \\$k,\\$v := .NetworkSettings.Networks}}{{\\$k}},{{end}}|~|{{range .Mounts}}{{.Type}}={{.Name}}:{{.Source}}->{{.Destination}};{{end}}\" $IDS 2>/dev/null; fi; fi"
    );
    format!("sh -c {}", posix_shell_escape(script))
}

/// Detects Docker mode (Standalone vs Swarm/Kubernetes/unavailable), lists containers safely via JSON,
/// and collects network/volume topology without reading env vars.
pub async fn detect_and_list_docker(
    client: &SshClient,
    sudo_password: Option<&str>,
    use_sudo: bool,
) -> SshResult<DockerOverview> {
    let probe = docker_probe_script();
    let res = if use_sudo {
        client.exec_elevated(&probe, None, sudo_password, 12).await?
    } else {
        client.exec(&probe, None, 12).await?
    };

    if res.stdout.trim().is_empty() && res.exit_code != 0 {
        let msg = if res.stderr.trim().is_empty() {
            format!("Docker probe failed with exit code {}", res.exit_code)
        } else {
            res.stderr.trim().to_string()
        };
        if is_permission_denied_msg(&msg) {
            return Ok(summarize_overview(
                DockerRuntimeMode::PermissionDenied { message: msg },
                None,
                Vec::new(),
                use_sudo,
            ));
        }
        return Ok(summarize_overview(
            DockerRuntimeMode::DaemonUnavailable { message: msg },
            None,
            Vec::new(),
            use_sudo,
        ));
    }

    let parsed = parse_docker_overview_output(&res.stdout, use_sudo);
    if !use_sudo && matches!(parsed.mode, DockerRuntimeMode::PermissionDenied { .. }) {
        if let Ok(elevated_res) = client.exec_elevated(&probe, None, sudo_password, 12).await {
            if elevated_res.exit_code == 0 && !elevated_res.stdout.trim().is_empty() {
                let elevated = parse_docker_overview_output(&elevated_res.stdout, true);
                if !matches!(
                    elevated.mode,
                    DockerRuntimeMode::PermissionDenied { .. } | DockerRuntimeMode::NotInstalled
                ) {
                    return Ok(elevated);
                }
            }
        }
    }

    Ok(parsed)
}

pub async fn read_container_logs(
    client: &SshClient,
    container_id: &str,
    tail_lines: u32,
    sudo_password: Option<&str>,
    use_sudo: bool,
) -> SshResult<String> {
    let valid = validate_container_ref(container_id).map_err(SshError::Exec)?;
    let n = tail_lines.clamp(10, 1000);
    let inner = format!(
        "env LC_ALL=C docker logs --tail {} --timestamps {} 2>&1",
        n,
        posix_shell_escape(valid)
    );
    let cmd = format!("sh -c {}", posix_shell_escape(&inner));
    let res = if use_sudo {
        client.exec_elevated(&cmd, None, sudo_password, 10).await?
    } else {
        let initial = client.exec(&cmd, None, 10).await?;
        if initial.exit_code != 0
            && (is_permission_denied_msg(&initial.stdout) || is_permission_denied_msg(&initial.stderr))
        {
            client.exec_elevated(&cmd, None, sudo_password, 10).await?
        } else {
            initial
        }
    };
    let combined = format!("{}{}", res.stdout, res.stderr);
    let (redacted, _) = SecretRedactor::new().redact(&combined);
    Ok(redacted)
}

async fn exec_docker_read_cmd(
    client: &SshClient,
    inner: &str,
    sudo_password: Option<&str>,
    use_sudo: bool,
    timeout_secs: u64,
) -> SshResult<ExecResult> {
    let cmd = format!("sh -c {}", posix_shell_escape(inner));
    if use_sudo {
        client.exec_elevated(&cmd, None, sudo_password, timeout_secs).await
    } else {
        let initial = client.exec(&cmd, None, timeout_secs).await?;
        if initial.exit_code != 0
            && (is_permission_denied_msg(&initial.stdout) || is_permission_denied_msg(&initial.stderr))
        {
            client.exec_elevated(&cmd, None, sudo_password, timeout_secs).await
        } else {
            Ok(initial)
        }
    }
}

/// Captures live CPU/RAM/Net/Block IO/PID stats via `docker stats --no-stream`.
pub async fn collect_docker_stats(
    client: &SshClient,
    container_ref: Option<&str>,
    sudo_password: Option<&str>,
    use_sudo: bool,
) -> SshResult<Vec<DockerContainerStats>> {
    let target_arg = if let Some(c) = container_ref {
        format!(" {}", posix_shell_escape(validate_container_ref(c).map_err(SshError::Exec)?))
    } else {
        String::new()
    };
    let inner = format!(
        "env LC_ALL=C docker stats --no-stream --format \"{{{{json .}}}}\"{target_arg} 2>&1"
    );
    let res = exec_docker_read_cmd(client, &inner, sudo_password, use_sudo, 15).await?;
    if res.exit_code != 0 && res.stdout.trim().is_empty() {
        return Err(SshError::Exec(format!(
            "docker stats failed: {}",
            res.stderr.trim()
        )));
    }
    if res.exit_code != 0 && parse_docker_stats_output(&res.stdout).is_empty() {
        let msg = res.stdout.trim();
        if is_permission_denied_msg(msg) {
            return Err(SshError::PermissionDenied(msg.to_string()));
        }
        return Err(SshError::Exec(msg.to_string()));
    }
    Ok(parse_docker_stats_output(&res.stdout))
}

pub fn parse_docker_stats_output(stdout: &str) -> Vec<DockerContainerStats> {
    let parse_pct = |s: &str| -> f32 {
        s.trim().trim_end_matches('%').parse::<f32>().unwrap_or(0.0)
    };
    let mut stats: Vec<DockerContainerStats> = Vec::new();
    for line in stdout.lines() {
        let t = line.trim();
        if !t.starts_with('{') {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(t) else {
            continue;
        };
        let s = |key: &str| -> String {
            v.get(key).and_then(|x| x.as_str()).unwrap_or("").trim().to_string()
        };
        let name = s("Name");
        let id = s("ID");
        if name.is_empty() && id.is_empty() {
            continue;
        }
        stats.push(DockerContainerStats {
            id,
            name,
            cpu_perc: s("CPUPerc"),
            mem_usage: s("MemUsage"),
            mem_perc: s("MemPerc"),
            net_io: s("NetIO"),
            block_io: s("BlockIO"),
            pids: s("PIDs"),
        });
    }
    stats.sort_by(|a, b| {
        parse_pct(&b.mem_perc)
            .total_cmp(&parse_pct(&a.mem_perc))
            .then_with(|| parse_pct(&b.cpu_perc).total_cmp(&parse_pct(&a.cpu_perc)))
    });
    stats
}

/// Returns diagnostic fields (`OOMKilled`, `ExitCode`, `RestartCount`, health logs, limits,
/// compose files, networks, mounts) via a strict Go-template projection that NEVER reads `.Config.Env`.
pub async fn inspect_container_safe(
    client: &SshClient,
    container_ref: &str,
    sudo_password: Option<&str>,
    use_sudo: bool,
) -> SshResult<Value> {
    let valid = validate_container_ref(container_ref).map_err(SshError::Exec)?;
    let template = r#"{"id":{{json .Id}},"name":{{json .Name}},"created":{{json .Created}},"image":{{json .Config.Image}},"working_dir":{{json .Config.WorkingDir}},"entrypoint":{{json .Config.Entrypoint}},"cmd":{{json .Config.Cmd}},"restart_count":{{.RestartCount}},"state":{{json .State}},"host_config":{"restart_policy":{{json .HostConfig.RestartPolicy}},"memory":{{.HostConfig.Memory}},"nano_cpus":{{.HostConfig.NanoCpus}},"network_mode":{{json .HostConfig.NetworkMode}}},"compose_project":{{json (index .Config.Labels "com.docker.compose.project")}},"compose_service":{{json (index .Config.Labels "com.docker.compose.service")}},"compose_dir":{{json (index .Config.Labels "com.docker.compose.project.working_dir")}},"compose_files":{{json (index .Config.Labels "com.docker.compose.project.config_files")}},"networks":{{json .NetworkSettings.Networks}},"mounts":{{json .Mounts}}}"#;
    let inner = format!(
        "env LC_ALL=C docker inspect --format {} {} 2>&1",
        posix_shell_escape(template),
        posix_shell_escape(valid)
    );
    let res = exec_docker_read_cmd(client, &inner, sudo_password, use_sudo, 12).await?;
    if res.exit_code != 0 {
        let msg = format!("{}{}", res.stdout, res.stderr).trim().to_string();
        if is_permission_denied_msg(&msg) {
            return Err(SshError::PermissionDenied(msg));
        }
        return Err(SshError::Exec(msg));
    }
    parse_safe_inspect_output(&res.stdout).map_err(SshError::Exec)
}

fn sanitize_json_value(val: &mut Value, redactor: &SecretRedactor) {
    match val {
        Value::String(s) => {
            *s = redactor.redact(s).0;
        }
        Value::Array(arr) => {
            for item in arr {
                sanitize_json_value(item, redactor);
            }
        }
        Value::Object(map) => {
            // Defense in depth: never retain an `Env` key even if caller fed arbitrary JSON
            map.remove("Env");
            map.remove("env");
            for v in map.values_mut() {
                sanitize_json_value(v, redactor);
            }
        }
        _ => {}
    }
}

pub fn parse_safe_inspect_output(stdout: &str) -> Result<Value, String> {
    let line = stdout
        .lines()
        .find(|l| l.trim_start().starts_with('{'))
        .ok_or_else(|| format!("Unexpected docker inspect output: {}", stdout.trim()))?;
    let mut parsed: Value =
        serde_json::from_str(line).map_err(|e| format!("Failed to parse inspect JSON: {e}"))?;
    sanitize_json_value(&mut parsed, &SecretRedactor::new());
    Ok(parsed)
}

pub async fn run_container_action(
    client: &SshClient,
    container_id: &str,
    action: DockerContainerAction,
    sudo_password: Option<&str>,
    use_sudo: bool,
) -> SshResult<ExecResult> {
    let valid = validate_container_ref(container_id).map_err(SshError::Exec)?;
    let overview = detect_and_list_docker(client, sudo_password, use_sudo).await?;
    match overview.mode {
        DockerRuntimeMode::Standalone => {}
        DockerRuntimeMode::Kubernetes { indicator } => {
            return Err(SshError::Exec(format!(
                "Refused: Kubernetes detected ({indicator}). Standalone Docker mutations are disabled on orchestrated nodes."
            )));
        }
        DockerRuntimeMode::Swarm { node_state } => {
            return Err(SshError::Exec(format!(
                "Refused: Docker Swarm is {node_state}. Standalone container mutations are disabled on Swarm nodes."
            )));
        }
        DockerRuntimeMode::NotInstalled => {
            return Err(SshError::Exec("Docker is not installed on this host.".into()));
        }
        DockerRuntimeMode::PermissionDenied { message } => {
            return Err(SshError::PermissionDenied(message));
        }
        DockerRuntimeMode::DaemonUnavailable { message } => {
            return Err(SshError::Exec(message));
        }
    }

    let effective_sudo = use_sudo || overview.used_sudo;
    let cmd = format!(
        "docker {} {}",
        action.as_subcommand(),
        posix_shell_escape(valid)
    );
    let res = if effective_sudo {
        client.exec_elevated(&cmd, None, sudo_password, 20).await?
    } else {
        client.exec(&cmd, None, 20).await?
    };

    if res.exit_code != 0 {
        let combined = format!("{}{}", res.stdout, res.stderr).trim().to_string();
        if is_permission_denied_msg(&combined) {
            return Err(SshError::PermissionDenied(combined));
        }
        return Err(SshError::Exec(if combined.is_empty() {
            format!("docker {} failed with exit code {}", action.as_subcommand(), res.exit_code)
        } else {
            combined
        }));
    }
    Ok(res)
}

fn infer_state_from_status(status: &str) -> String {
    let lower = status.to_ascii_lowercase();
    if lower.starts_with("up ") || lower == "up" {
        if lower.contains("(paused)") {
            "paused".into()
        } else {
            "running".into()
        }
    } else if lower.starts_with("restarting") {
        "restarting".into()
    } else if lower.starts_with("exited") {
        "exited".into()
    } else if lower.starts_with("created") {
        "created".into()
    } else if lower.starts_with("dead") {
        "dead".into()
    } else {
        "unknown".into()
    }
}

fn is_container_unhealthy(state: &str, status: &str) -> bool {
    let st = state.to_ascii_lowercase();
    let msg = status.to_ascii_lowercase();
    if msg.contains("(unhealthy)") || st == "restarting" || st == "dead" {
        return true;
    }
    if st == "exited" && !msg.contains("exited (0)") {
        return true;
    }
    false
}

pub fn parse_docker_overview_output(stdout: &str, used_sudo: bool) -> DockerOverview {
    let mut k8s_indicator: Option<String> = None;
    let mut docker_bin = String::new();
    let mut info_lines = Vec::new();
    let mut ps_lines = Vec::new();
    let mut topo_lines = Vec::new();
    let mut section = "";

    for raw in stdout.lines() {
        let line = raw.trim_end_matches('\r');
        match line.trim() {
            "===K8S===" => {
                section = "k8s";
                continue;
            }
            "===BIN===" => {
                section = "bin";
                continue;
            }
            "===INFO===" => {
                section = "info";
                continue;
            }
            "===PS===" => {
                section = "ps";
                continue;
            }
            "===TOPO===" => {
                section = "topo";
                continue;
            }
            _ => {}
        }
        match section {
            "k8s" if !line.trim().is_empty() && k8s_indicator.is_none() => {
                k8s_indicator = Some(line.trim().to_string());
            }
            "bin" if !line.trim().is_empty() => {
                docker_bin = line.trim().to_string();
            }
            "info" => info_lines.push(line),
            "ps" => ps_lines.push(line),
            "topo" => topo_lines.push(line),
            _ => {}
        }
    }

    let info_rc = info_lines
        .iter()
        .rev()
        .find_map(|l| l.strip_prefix("INFO_RC="))
        .and_then(|s| s.trim().parse::<i32>().ok())
        .unwrap_or(1);
    let ps_rc = ps_lines
        .iter()
        .rev()
        .find_map(|l| l.strip_prefix("PS_RC="))
        .and_then(|s| s.trim().parse::<i32>().ok())
        .unwrap_or(1);

    let info_body: Vec<&str> = info_lines
        .into_iter()
        .filter(|l| !l.starts_with("INFO_RC=") && !l.trim().is_empty())
        .collect();
    let ps_body: Vec<&str> = ps_lines
        .into_iter()
        .filter(|l| !l.starts_with("PS_RC=") && !l.trim().is_empty())
        .collect();

    let (mut containers, has_k8s_pod_label) = if ps_rc == 0 {
        parse_ps_rows(&ps_body)
    } else {
        (Vec::new(), false)
    };
    attach_topology(&mut containers, &topo_lines);

    if k8s_indicator.is_none() && has_k8s_pod_label {
        k8s_indicator = Some("kubernetes-pod-labels".into());
    }

    if let Some(ind) = k8s_indicator {
        return summarize_overview(
            DockerRuntimeMode::Kubernetes { indicator: ind },
            None,
            containers,
            used_sudo,
        );
    }

    if docker_bin.is_empty() || docker_bin == "NONE" {
        return summarize_overview(DockerRuntimeMode::NotInstalled, None, Vec::new(), used_sudo);
    }

    let info_text = info_body.join("\n");
    let ps_text = ps_body.join("\n");
    if info_rc != 0 {
        if is_permission_denied_msg(&info_text) || is_permission_denied_msg(&ps_text) {
            return summarize_overview(
                DockerRuntimeMode::PermissionDenied {
                    message: info_text
                        .lines()
                        .next()
                        .unwrap_or("Permission denied on docker socket")
                        .to_string(),
                },
                None,
                Vec::new(),
                used_sudo,
            );
        }
        return summarize_overview(
            DockerRuntimeMode::DaemonUnavailable {
                message: info_text
                    .lines()
                    .next()
                    .unwrap_or("Docker daemon is not responding")
                    .to_string(),
            },
            None,
            Vec::new(),
            used_sudo,
        );
    }

    // Match explicit sentinel line so WARNING: stderr lines never mask Swarm state
    let (docker_version, swarm_state) = info_body
        .iter()
        .rev()
        .find_map(|l| l.trim().strip_prefix("WIZSSH_INFO="))
        .and_then(|l| l.split_once('|'))
        .map(|(v, s)| (Some(v.trim().to_string()), s.trim().to_ascii_lowercase()))
        .unwrap_or((None, String::new()));

    if !swarm_state.is_empty() && swarm_state != "inactive" {
        return summarize_overview(
            DockerRuntimeMode::Swarm {
                node_state: swarm_state,
            },
            docker_version,
            containers,
            used_sudo,
        );
    }

    summarize_overview(
        DockerRuntimeMode::Standalone,
        docker_version,
        containers,
        used_sudo,
    )
}

fn parse_label_map(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in raw.split(',') {
        if let Some((k, v)) = pair.split_once('=') {
            let kt = k.trim();
            if !kt.is_empty() {
                map.insert(kt.to_string(), v.trim().to_string());
            }
        }
    }
    map
}

fn parse_ps_rows(lines: &[&str]) -> (Vec<DockerContainer>, bool) {
    let mut containers = Vec::new();
    let mut has_k8s_label = false;

    for line in lines {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let id = v.get("ID").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
        let name = v
            .get("Names")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .split(',')
            .next()
            .unwrap_or("")
            .trim()
            .to_string();

        if validate_container_ref(&id).is_err() || validate_container_ref(&name).is_err() {
            continue;
        }

        let image = v.get("Image").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
        let status = v.get("Status").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
        let raw_state = v.get("State").and_then(|x| x.as_str()).unwrap_or("").trim();
        let state = if raw_state.is_empty() {
            infer_state_from_status(&status)
        } else {
            raw_state.to_string()
        };
        let ports = v.get("Ports").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
        let created = v.get("RunningFor").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
        let labels_raw = v.get("Labels").and_then(|x| x.as_str()).unwrap_or("");
        let labels = parse_label_map(labels_raw);

        if labels.contains_key("io.kubernetes.pod.name") {
            has_k8s_label = true;
        }
        let compose_project = labels
            .get("com.docker.compose.project")
            .filter(|s| !s.is_empty())
            .cloned();
        let compose_dir = labels
            .get("com.docker.compose.project.working_dir")
            .filter(|s| !s.is_empty())
            .cloned();

        let is_unhealthy = is_container_unhealthy(&state, &status);
        containers.push(DockerContainer {
            id,
            name,
            image,
            state,
            status,
            ports,
            created,
            compose_project,
            compose_dir,
            is_unhealthy,
            networks: Vec::new(),
            mounts: Vec::new(),
        });
    }
    (containers, has_k8s_label)
}

fn attach_topology(containers: &mut [DockerContainer], topo_lines: &[&str]) {
    for line in topo_lines {
        let Some(rest) = line.trim().strip_prefix("TOPO=") else {
            continue;
        };
        let parts: Vec<&str> = rest.split("|~|").collect();
        if parts.len() < 3 {
            continue;
        }
        let full_id = parts[0].trim();
        let Some(container) = containers
            .iter_mut()
            .find(|c| full_id == c.id || full_id.starts_with(&c.id))
        else {
            continue;
        };

        let networks: Vec<String> = parts[1]
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();

        let mut mounts = Vec::new();
        for item in parts[2].split(';').map(str::trim).filter(|s| !s.is_empty()) {
            let Some((kind, rhs)) = item.split_once('=') else {
                continue;
            };
            let Some((left, dest)) = rhs.split_once("->") else {
                continue;
            };
            let (name, source) = match left.split_once(':') {
                Some((n, src)) => (n.trim().to_string(), src.trim().to_string()),
                None => (String::new(), left.trim().to_string()),
            };
            mounts.push(DockerMount {
                kind: kind.trim().to_string(),
                name,
                source,
                destination: dest.trim().to_string(),
            });
        }

        container.networks = networks;
        container.mounts = mounts;
    }
}

fn summarize_overview(
    mode: DockerRuntimeMode,
    docker_version: Option<String>,
    containers: Vec<DockerContainer>,
    used_sudo: bool,
) -> DockerOverview {
    let running_count = containers
        .iter()
        .filter(|c| c.state.eq_ignore_ascii_case("running"))
        .count();
    let stopped_count = containers.len().saturating_sub(running_count);
    let issue_count = containers.iter().filter(|c| c.is_unhealthy).count();
    DockerOverview {
        mode,
        docker_version,
        containers,
        running_count,
        stopped_count,
        issue_count,
        used_sudo,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_docker_standalone_swarm_and_k8s_detection() {
        let standalone = r#"===K8S===
===BIN===
/usr/bin/docker
===INFO===
WIZSSH_INFO=27.3.1|inactive
INFO_RC=0
===PS===
{"ID":"a1b2c3d4e5f6","Names":"web","Image":"nginx:alpine","State":"running","Status":"Up 3 hours (healthy)","Ports":"0.0.0.0:80->80/tcp","RunningFor":"2 days ago","Labels":"com.docker.compose.project=webapp,com.docker.compose.project.working_dir=/opt/webapp"}
{"ID":"e5f6a7b8c9d0","Names":"worker","Image":"myapp:latest","State":"","Status":"Exited (137) 5 minutes ago","Ports":"","RunningFor":"1 hour ago","Labels":""}
PS_RC=0
===TOPO===
TOPO=a1b2c3d4e5f600001111|~|webapp_default,frontend,|~|bind=:/opt/webapp/nginx.conf->/etc/nginx/nginx.conf;volume=pgdata:/var/lib/docker/volumes/pgdata/_data->/var/lib/postgresql/data;
"#;
        let ov = parse_docker_overview_output(standalone, false);
        assert_eq!(ov.mode, DockerRuntimeMode::Standalone);
        assert_eq!(ov.docker_version.as_deref(), Some("27.3.1"));
        assert_eq!(ov.containers.len(), 2);
        assert_eq!(ov.running_count, 1);
        assert_eq!(ov.stopped_count, 1);
        assert_eq!(ov.issue_count, 1);
        assert!(!ov.containers[0].is_unhealthy);
        assert_eq!(ov.containers[0].compose_dir.as_deref(), Some("/opt/webapp"));
        assert_eq!(ov.containers[0].networks, vec!["webapp_default", "frontend"]);
        assert_eq!(ov.containers[0].mounts.len(), 2);
        assert_eq!(ov.containers[0].mounts[0].kind, "bind");
        assert_eq!(ov.containers[0].mounts[1].name, "pgdata");
        assert_eq!(ov.containers[1].state, "exited");
        assert!(ov.containers[1].is_unhealthy);

        // Leading WARNING lines must NOT bypass Swarm protection
        let swarm_with_warn = "\
===K8S===
===BIN===
/usr/bin/docker
===INFO===
WARNING: No swap limit support
WIZSSH_INFO=26.1.0|active
INFO_RC=0
===PS===
PS_RC=0
===TOPO===
";
        assert_eq!(
            parse_docker_overview_output(swarm_with_warn, false).mode,
            DockerRuntimeMode::Swarm {
                node_state: "active".into()
            }
        );

        let k8s = "\
===K8S===
kubelet-config
===BIN===
/usr/bin/docker
===INFO===
WIZSSH_INFO=26.1.0|inactive
INFO_RC=0
===PS===
PS_RC=0
===TOPO===
";
        assert_eq!(
            parse_docker_overview_output(k8s, false).mode,
            DockerRuntimeMode::Kubernetes {
                indicator: "kubelet-config".into()
            }
        );
    }

    #[test]
    fn validate_container_ref_blocks_flags_and_shell_chars() {
        assert!(validate_container_ref("nginx-web_1.prod").is_ok());
        assert!(validate_container_ref("a1b2c3d4e5f6").is_ok());
        assert!(validate_container_ref("--privileged").is_err());
        assert!(validate_container_ref("web;id").is_err());
        assert!(validate_container_ref("").is_err());
    }

    #[test]
    fn parse_docker_stats_and_safe_inspect_redact_secrets_and_drop_env() {
        let stats_raw = r#"{"ID":"1111","Name":"api","CPUPerc":"12.50%","MemUsage":"100MiB / 1GiB","MemPerc":"10.00%","NetIO":"1MB / 2MB","BlockIO":"0B / 0B","PIDs":"14"}
{"ID":"2222","Name":"db","CPUPerc":"4.00%","MemUsage":"600MiB / 1GiB","MemPerc":"58.59%","NetIO":"5MB / 9MB","BlockIO":"1MB / 4MB","PIDs":"32"}"#;
        let stats = parse_docker_stats_output(stats_raw);
        assert_eq!(stats.len(), 2);
        // Sorted by MemPerc descending so `db` (58.59%) comes first
        assert_eq!(stats[0].name, "db");
        assert_eq!(stats[1].name, "api");

        let inspect_raw = r#"{"id":"1111","name":"/api","image":"api:1","cmd":["node","server.js","--password=hunt12345"],"Env":["DB_PASS=leak"],"restart_count":4,"state":{"Status":"exited","ExitCode":137,"OOMKilled":true,"Health":{"Log":[{"Output":"FATAL: password authentication --token tok_secret_999 failed"}]}}}"#;
        let val = parse_safe_inspect_output(inspect_raw).unwrap();
        assert!(val.get("Env").is_none());
        assert_eq!(val["state"]["OOMKilled"], Value::Bool(true));
        assert_eq!(val["state"]["ExitCode"], Value::from(137));
        let rendered = serde_json::to_string(&val).unwrap();
        assert!(!rendered.contains("hunt12345"), "{rendered}");
        assert!(!rendered.contains("tok_secret_999"), "{rendered}");
    }
}
