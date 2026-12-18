use serde::{Deserialize, Serialize};

use crate::security::{posix_shell_escape, SecretRedactor};
use crate::ssh::client::{SshClient, SshError, SshResult};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    Critical,
    Warning,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HealthAlert {
    pub severity: AlertSeverity,
    pub category: String,
    pub title: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskMount {
    pub filesystem: String,
    pub fs_type: String,
    pub mount: String,
    pub used_kb: u64,
    pub avail_kb: u64,
    pub total_kb: u64,
    pub used_pct: u8,
    pub inode_pct: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub user: String,
    pub cpu_pct: f32,
    pub mem_pct: f32,
    pub state: String,
    pub command: String,
    pub suspicious_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListeningPort {
    pub proto: String,
    pub local_addr: String,
    pub port: String,
    pub process: String,
    pub exposed_all: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FailedService {
    pub unit: String,
    pub load: String,
    pub active: String,
    pub sub: String,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemHealthReport {
    pub os_name: String,
    pub kernel: String,
    pub uptime: String,
    pub cpu_cores: u32,
    pub cpu_usage_pct: Option<f32>,
    pub iowait_pct: Option<f32>,
    pub cpu_model: String,
    pub virtualization: String,
    pub ip_addresses: Vec<String>,
    pub timezone: String,
    pub ntp_synced: Option<bool>,
    pub reboot_required: bool,
    pub firewall_status: String,
    pub load_1m: f32,
    pub load_5m: f32,
    pub load_15m: f32,
    pub mem_used_mb: u64,
    pub mem_total_mb: u64,
    pub swap_used_mb: u64,
    pub swap_total_mb: u64,
    pub logged_in_users: u32,
    pub zombie_count: usize,
    pub oom_events_recent: usize,
    pub mounts: Vec<DiskMount>,
    pub top_processes: Vec<ProcessInfo>,
    pub failed_services: Vec<FailedService>,
    pub listening_ports: Vec<ListeningPort>,
    pub alerts: Vec<HealthAlert>,
    pub collected_at_epoch_ms: i64,
}

pub fn validate_service_unit(unit: &str) -> Result<&str, String> {
    let trimmed = unit.trim();
    if trimmed.is_empty() || trimmed.len() > 160 {
        return Err("Invalid systemd unit name length".into());
    }
    if trimmed.starts_with('-') {
        return Err("Invalid systemd unit name: cannot start with '-'".into());
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '@' | '.' | '_' | '-' | ':' | '\\'))
    {
        return Err(format!("Unsupported characters in systemd unit name: {trimmed}"));
    }
    Ok(trimmed)
}

/// Runs a single portable read-only POSIX inspection script over SSH to gather
/// triage & VM identity metrics (CPU/iowait, load, RAM/swap, disks+inodes, processes, failed services, ports, OOM, virt/IP/NTP/firewall).
pub async fn collect_system_health(client: &SshClient) -> SshResult<SystemHealthReport> {
    // Single-line `sh -c '...'` with zero inner single quotes so it works on bash/ash/dash/zsh/fish/csh/tcsh.
    let script = concat!(
        "export LC_ALL=C; ",
        "echo \"===META===\"; ",
        "KRN=$(uname -srm 2>/dev/null || uname -a 2>/dev/null); echo \"KERNEL=$KRN\"; ",
        "OSN=$(grep \"^PRETTY_NAME=\" /etc/os-release 2>/dev/null | cut -d= -f2- | tr -d \"\\\"\"); echo \"OS=$OSN\"; ",
        "UPT=$(uptime -p 2>/dev/null || uptime 2>/dev/null | sed \"s/.*up \\([^,]*\\).*/up \\1/\"); echo \"UPTIME=$UPT\"; ",
        "COR=$(nproc 2>/dev/null || grep -c \"^processor\" /proc/cpuinfo 2>/dev/null || echo 1); echo \"CORES=$COR\"; ",
        "USR=$(who 2>/dev/null | wc -l); echo \"USERS=$USR\"; ",
        "VRT=$(systemd-detect-virt 2>/dev/null); ",
        "if [ -z \"$VRT\" ]; then VRT=$(grep -hiE \"kvm|qemu|vmware|hyper-v|xen|amazon|virtualbox|bochs\" /sys/class/dmi/id/product_name /sys/class/dmi/id/sys_vendor 2>/dev/null | head -n1); fi; ",
        "echo \"VIRT=${VRT:-bare-metal/unknown}\"; ",
        "CPM=$(awk -F: \"/model name|Hardware/{gsub(/^ +/,\\\"\\\",\\$2); print \\$2; exit}\" /proc/cpuinfo 2>/dev/null); echo \"CPU_MODEL=$CPM\"; ",
        "IPS=$(ip -o -4 addr show scope global 2>/dev/null | awk \"{print \\$2\\\"=\\\"\\$4}\" | tr \"\\n\" \" \"); ",
        "if [ -z \"$IPS\" ]; then IPS=$(hostname -I 2>/dev/null); fi; echo \"IPS=$IPS\"; ",
        "TZV=$(timedatectl show -p Timezone --value 2>/dev/null || cat /etc/timezone 2>/dev/null || date +%Z 2>/dev/null); echo \"TZ=$TZV\"; ",
        "NTP=$(timedatectl show -p NTPSynchronized --value 2>/dev/null); echo \"NTP=$NTP\"; ",
        "if [ -f /var/run/reboot-required ]; then echo \"REBOOT=yes\"; else echo \"REBOOT=no\"; fi; ",
        "FW=\"unknown\"; ",
        "if command -v ufw >/dev/null 2>&1; then FW=\"ufw: \"$(ufw status 2>/dev/null | head -n1); ",
        "elif command -v firewall-cmd >/dev/null 2>&1; then FW=\"firewalld: \"$(firewall-cmd --state 2>/dev/null || echo inactive); ",
        "elif command -v systemctl >/dev/null 2>&1; then FW=\"\"; for s in firewalld ufw nftables iptables; do ST=$(systemctl is-active \"$s\" 2>/dev/null); if [ \"$ST\" = \"active\" ]; then FW=\"$s: active\"; break; fi; done; if [ -z \"$FW\" ]; then FW=\"inactive\"; fi; fi; ",
        "echo \"FIREWALL=$FW\"; ",
        "echo \"===CPU===\"; ",
        "cut -d\" \" -f1-3 /proc/loadavg 2>/dev/null; ",
        "S1=$(awk \"/^cpu /{print \\$2,\\$3,\\$4,\\$5,\\$6,\\$7,\\$8}\" /proc/stat 2>/dev/null); ",
        "sleep 0.2 2>/dev/null || sleep 1; ",
        "S2=$(awk \"/^cpu /{print \\$2,\\$3,\\$4,\\$5,\\$6,\\$7,\\$8}\" /proc/stat 2>/dev/null); ",
        "echo \"STAT1=$S1\"; echo \"STAT2=$S2\"; ",
        "echo \"===MEM===\"; ",
        "awk \"/MemTotal:/{mt=\\$2} /MemAvailable:/{ma=\\$2} /MemFree:/{mf=\\$2} /Buffers:/{bf=\\$2} /^Cached:/{ca=\\$2} /SwapTotal:/{st=\\$2} /SwapFree:/{sf=\\$2} END{avail=(ma>0?ma:(mf+bf+ca)); printf \\\"%d %d %d %d\\n\\\", mt+0, avail+0, st+0, sf+0}\" /proc/meminfo 2>/dev/null; ",
        "echo \"===DF===\"; ",
        "if df -P -T -k / >/dev/null 2>&1; then df -P -T -k 2>/dev/null | awk \"NR>1{m=\\\"\\\"; for(i=7;i<=NF;i++) m=(i==7?\\$i:m\\\" \\\"\\$i); print \\$1\\\"|\\\"\\$2\\\"|\\\"\\$3\\\"|\\\"\\$4\\\"|\\\"\\$5\\\"|\\\"\\$6\\\"|\\\"m}\"; ",
        "else df -P -k 2>/dev/null | awk \"NR>1{m=\\\"\\\"; for(i=6;i<=NF;i++) m=(i==6?\\$i:m\\\" \\\"\\$i); print \\$1\\\"|unknown|\\\"\\$2\\\"|\\\"\\$3\\\"|\\\"\\$4\\\"|\\\"\\$5\\\"|\\\"m}\"; fi; ",
        "echo \"===DFI===\"; ",
        "df -P -i 2>/dev/null | awk \"NR>1{m=\\\"\\\"; for(i=6;i<=NF;i++) m=(i==6?\\$i:m\\\" \\\"\\$i); print m\\\"|\\\"\\$5}\"; ",
        "echo \"===ZOMBIES===\"; ",
        "(ps -eo stat --no-headers 2>/dev/null || ps -o stat 2>/dev/null | tail -n +2) | grep -c \"^Z\" || true; ",
        "echo \"===PROCS===\"; ",
        "if ps -eo pid,user,%cpu,%mem,stat,args --no-headers --sort=-%cpu >/dev/null 2>&1; then ",
        "ps -eo pid,user:24,%cpu,%mem,stat,args --no-headers --sort=-%cpu 2>/dev/null | head -n 30; ",
        "echo \"---BYMEM---\"; ",
        "ps -eo pid,user:24,%cpu,%mem,stat,args --no-headers --sort=-%mem 2>/dev/null | head -n 30; ",
        "else ps -o pid,user,stat,args 2>/dev/null | tail -n +2 | head -n 50; fi; ",
        "echo \"===SUSPECT===\"; ",
        "for p in /proc/[0-9]*; do [ -d \"$p\" ] || continue; pid=${p#/proc/}; tgt=$(readlink \"$p/exe\" 2>/dev/null) || continue; ",
        "case \"$tgt\" in /tmp/*|/var/tmp/*|/dev/shm/*|*\" (deleted)\") ",
        "cmd=$(tr \"\\0\\n\\r\" \"   \" < \"$p/cmdline\" 2>/dev/null | cut -c1-140); ",
        "st=$(awk \"/^State:/{print \\$2}\" \"$p/status\" 2>/dev/null); ",
        "uid=$(awk \"/^Uid:/{print \\$2}\" \"$p/status\" 2>/dev/null); ",
        "echo \"$pid|$uid|$st|$tgt|$cmd\" ;; esac; done 2>/dev/null | head -n 20; ",
        "echo \"===SYSTEMD===\"; ",
        "if command -v systemctl >/dev/null 2>&1; then systemctl list-units --state=failed --no-legend --plain 2>/dev/null | head -n 20; fi; ",
        "echo \"===PORTS===\"; ",
        "if command -v ss >/dev/null 2>&1; then ss -tulpn 2>/dev/null | tail -n +2 | head -n 45 | sed \"s/^/SS|/\"; ",
        "elif command -v netstat >/dev/null 2>&1; then netstat -tulnp 2>/dev/null | tail -n +3 | head -n 45 | sed \"s/^/NETSTAT|/\"; fi; ",
        "echo \"===OOM===\"; ",
        "OOM_D=$(dmesg 2>/dev/null | grep -iE \"out of memory|killed process\" | wc -l); ",
        "if [ \"${OOM_D:-0}\" -eq 0 ] && command -v journalctl >/dev/null 2>&1; then OOM_D=$(journalctl -k -S \"24 hours ago\" --no-pager 2>/dev/null | grep -iE \"out of memory|killed process\" | wc -l); fi; ",
        "echo \"${OOM_D:-0}\""
    );
    let probe = format!("sh -c {}", posix_shell_escape(script));
    let res = client.exec(&probe, None, 12).await?;
    Ok(parse_system_health_output(&res.stdout))
}

pub async fn read_service_logs(
    client: &SshClient,
    unit: &str,
    lines: u32,
    sudo_password: Option<&str>,
    use_sudo: bool,
) -> SshResult<String> {
    let valid = validate_service_unit(unit).map_err(SshError::Exec)?;
    let n = lines.clamp(10, 500);
    let inner = format!(
        "env LC_ALL=C journalctl -u {} -n {} --no-pager 2>&1",
        posix_shell_escape(valid),
        n
    );
    let cmd = format!("sh -c {}", posix_shell_escape(&inner));
    let res = if use_sudo {
        client.exec_elevated(&cmd, None, sudo_password, 10).await?
    } else {
        client.exec(&cmd, None, 10).await?
    };
    let combined = format!("{}{}", res.stdout, res.stderr);
    let (redacted, _) = SecretRedactor::new().redact(&combined);
    Ok(redacted)
}

/// Inspects a specific systemd unit (properties + status excerpt) and/or active
/// timers + failed services via POSIX `sh -c` with SecretRedactor sanitization.
pub async fn inspect_service_status(
    client: &SshClient,
    unit: Option<&str>,
    include_timers: bool,
) -> SshResult<serde_json::Value> {
    let mut parts: Vec<String> = vec!["export LC_ALL=C".to_string()];
    if let Some(u) = unit {
        let valid = validate_service_unit(u).map_err(SshError::Exec)?;
        let esc = posix_shell_escape(valid);
        parts.push("echo \"===UNIT_PROPS===\"".to_string());
        parts.push(format!(
            "if command -v systemctl >/dev/null 2>&1; then systemctl show {esc} -p Id,LoadState,ActiveState,SubState,MainPID,ExecMainStatus,MemoryCurrent,NRestarts,FragmentPath,Description 2>&1; fi"
        ));
        parts.push("echo \"===UNIT_STATUS===\"".to_string());
        parts.push(format!(
            "if command -v systemctl >/dev/null 2>&1; then systemctl status {esc} --no-pager -n 15 2>&1; fi"
        ));
    }
    if include_timers || unit.is_none() {
        parts.push("echo \"===FAILED===\"".to_string());
        parts.push(
            "if command -v systemctl >/dev/null 2>&1; then systemctl list-units --state=failed --no-legend --plain 2>/dev/null | head -n 20; fi".to_string(),
        );
        parts.push("echo \"===TIMERS===\"".to_string());
        parts.push(
            "if command -v systemctl >/dev/null 2>&1; then systemctl list-timers --all --no-pager --no-legend 2>/dev/null | head -n 30; fi".to_string(),
        );
    }
    let script = parts.join("; ");
    let probe = format!("sh -c {}", posix_shell_escape(&script));
    let res = client.exec(&probe, None, 10).await?;
    Ok(parse_service_status_output(&res.stdout, &SecretRedactor::new()))
}

pub fn parse_service_status_output(stdout: &str, redactor: &SecretRedactor) -> serde_json::Value {
    let mut section = "";
    let mut props = serde_json::Map::new();
    let mut status_lines: Vec<String> = Vec::new();
    let mut failed_lines: Vec<String> = Vec::new();
    let mut timer_lines: Vec<String> = Vec::new();

    for raw in stdout.lines() {
        let line = raw.trim_end_matches('\r');
        match line.trim() {
            "===UNIT_PROPS===" => section = "props",
            "===UNIT_STATUS===" => section = "status",
            "===FAILED===" => section = "failed",
            "===TIMERS===" => section = "timers",
            _ => match section {
                "props" => {
                    if let Some((k, v)) = line.split_once('=') {
                        let (red, _) = redactor.redact(v.trim());
                        props.insert(k.trim().to_string(), serde_json::Value::String(red));
                    }
                }
                "status" => {
                    status_lines.push(redactor.redact(line).0);
                }
                "failed" if !line.trim().is_empty() => {
                    failed_lines.push(redactor.redact(line.trim()).0);
                }
                "timers" if !line.trim().is_empty() => {
                    timer_lines.push(redactor.redact(line.trim()).0);
                }
                _ => {}
            },
        }
    }

    serde_json::json!({
        "unit_properties": props,
        "status_excerpt": status_lines.join("\n"),
        "failed_services": failed_lines,
        "timers": timer_lines,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShellHistoryEntry {
    pub command: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShellHistoryResponse {
    pub recent: Vec<String>,
    pub top_used: Vec<ShellHistoryEntry>,
    pub source: String,
}

/// Safely reads recent commands from the remote shell's history file (`$HISTFILE`, zsh, bash,
/// or fish), filtering out noise and any command containing secret patterns.
pub async fn collect_shell_history(client: &SshClient) -> SshResult<ShellHistoryResponse> {
    let script = concat!(
        "HF=\"\"; ",
        "for f in \"$HISTFILE\" \"$HOME/.zsh_history\" \"$HOME/.bash_history\" \"$HOME/.local/share/fish/fish_history\"; do ",
        "if [ -n \"$f\" ] && [ -r \"$f\" ] && [ -s \"$f\" ]; then HF=\"$f\"; break; fi; ",
        "done; ",
        "if [ -z \"$HF\" ]; then echo \"SOURCE=none\"; exit 0; fi; ",
        "echo \"SOURCE=$HF\"; ",
        "tail -n 600 \"$HF\" 2>/dev/null"
    );
    let cmd = format!("sh -c {}", posix_shell_escape(script));
    let res = client.exec(&cmd, None, 8).await?;
    Ok(parse_shell_history(&res.stdout))
}

fn is_sensitive_or_trivial_history_cmd(cmd: &str, redactor: &SecretRedactor) -> bool {
    let trimmed = cmd.trim();
    if trimmed.len() <= 1 || trimmed.len() > 300 {
        return true;
    }
    if matches!(
        trimmed,
        "ls" | "ll" | "la" | "l" | "cd" | "pwd" | "clear" | "exit" | "history" | "fg" | "bg" | "cls"
    ) {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.contains("sshpass")
        || lower.contains("chpasswd")
        || lower.contains("sudo -s")
        || lower.contains("echo ") && lower.contains("| sudo")
        || lower.starts_with("passwd")
    {
        return true;
    }
    redactor.redact(trimmed).1 > 0
}

pub fn parse_shell_history(raw: &str) -> ShellHistoryResponse {
    let redactor = SecretRedactor::new();
    let mut source = "none".to_string();
    let mut parsed_cmds: Vec<String> = Vec::new();
    let is_fish = raw.lines().any(|l| {
        l.trim_start().starts_with("SOURCE=") && l.to_ascii_lowercase().contains("fish_history")
    });

    for line in raw.lines() {
        let t = line.trim_end_matches('\r').trim();
        if let Some(src) = t.strip_prefix("SOURCE=") {
            source = src.trim().to_string();
            continue;
        }
        if t.is_empty() {
            continue;
        }
        let cmd_opt = if is_fish {
            t.strip_prefix("- cmd:").map(|s| s.trim().to_string())
        } else if t.starts_with(": ") {
            // Zsh extended_history format `: 1700000000:0;docker ps`
            t.split_once(';').map(|(_, c)| c.trim().to_string())
        } else if t.starts_with('#') && t[1..].chars().all(|c| c.is_ascii_digit()) {
            // Bash HISTTIMEFORMAT timestamp line
            None
        } else {
            Some(t.to_string())
        };

        if let Some(cmd) = cmd_opt {
            if !is_sensitive_or_trivial_history_cmd(&cmd, &redactor) {
                parsed_cmds.push(cmd);
            }
        }
    }

    let mut counts: std::collections::HashMap<String, (usize, usize)> =
        std::collections::HashMap::new();
    for (idx, cmd) in parsed_cmds.iter().enumerate() {
        let entry = counts.entry(cmd.clone()).or_insert((0, idx));
        entry.0 += 1;
        entry.1 = idx;
    }

    let mut recent: Vec<String> = Vec::new();
    let mut seen_recent = std::collections::HashSet::new();
    for cmd in parsed_cmds.iter().rev() {
        if seen_recent.insert(cmd.clone()) {
            recent.push(cmd.clone());
            if recent.len() >= 40 {
                break;
            }
        }
    }

    let mut freq_vec: Vec<(String, usize, usize)> = counts
        .into_iter()
        .map(|(cmd, (cnt, last_idx))| (cmd, cnt, last_idx))
        .collect();
    freq_vec.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.2.cmp(&a.2)));
    let top_used = freq_vec
        .into_iter()
        .take(25)
        .map(|(command, count, _)| ShellHistoryEntry { command, count })
        .collect();

    ShellHistoryResponse {
        recent,
        top_used,
        source,
    }
}

fn split_sections(stdout: &str) -> std::collections::HashMap<&'static str, Vec<&str>> {
    const MARKERS: [&str; 11] = [
        "===META===",
        "===CPU===",
        "===MEM===",
        "===DF===",
        "===DFI===",
        "===ZOMBIES===",
        "===PROCS===",
        "===SUSPECT===",
        "===SYSTEMD===",
        "===PORTS===",
        "===OOM===",
    ];
    let mut map = std::collections::HashMap::new();
    let mut current: Option<&'static str> = None;
    for raw in stdout.lines() {
        let line = raw.trim_end_matches('\r');
        if let Some(&m) = MARKERS.iter().find(|&&mk| mk == line.trim()) {
            current = Some(m);
            map.entry(m).or_insert_with(Vec::new);
            continue;
        }
        if let Some(sec) = current {
            map.entry(sec).or_insert_with(Vec::new).push(line);
        }
    }
    map
}

/// Returns `(idle, iowait, total)` ticks from `/proc/stat` `cpu ` line.
fn parse_stat_cpu(line: &str) -> Option<(u64, u64, u64)> {
    let vals: Vec<u64> = line
        .split_whitespace()
        .filter_map(|v| v.parse::<u64>().ok())
        .collect();
    if vals.len() < 4 {
        return None;
    }
    let iowait = vals.get(4).copied().unwrap_or(0);
    let idle = vals[3] + iowait;
    let total: u64 = vals.iter().sum();
    Some((idle, iowait, total))
}

fn is_pseudo_fs(fs: &str, fstype: &str, mount: &str) -> bool {
    let ft = fstype.to_ascii_lowercase();
    if matches!(
        ft.as_str(),
        "tmpfs"
            | "devtmpfs"
            | "squashfs"
            | "overlay"
            | "proc"
            | "sysfs"
            | "cgroup"
            | "cgroup2"
            | "efivarfs"
    ) {
        return true;
    }
    if fs == "tmpfs" || fs == "udev" || fs == "devtmpfs" || fs == "overlay" || fs.starts_with("/dev/loop") {
        return true;
    }
    mount.starts_with("/snap") || mount.starts_with("/sys") || mount.starts_with("/proc")
}

fn format_bytes_human(bytes: u64) -> String {
    const KB: f64 = 1024.0;
    const MB: f64 = KB * 1024.0;
    const GB: f64 = MB * 1024.0;
    const TB: f64 = GB * 1024.0;
    let b = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if b < MB {
        format!("{:.1} KB", b / KB)
    } else if b < GB {
        format!("{:.1} MB", b / MB)
    } else if b < TB {
        format!("{:.2} GB", b / GB)
    } else {
        format!("{:.2} TB", b / TB)
    }
}

pub fn parse_system_health_output(stdout: &str) -> SystemHealthReport {
    let secs = split_sections(stdout);
    let redactor = SecretRedactor::new();

    // META (`KEY=VALUE` lines, resilient to missing `/etc/os-release` or tools)
    let meta = secs.get("===META===").map(Vec::as_slice).unwrap_or(&[]);
    let mut kernel = "Linux".to_string();
    let mut os_name = String::new();
    let mut uptime = "n/a".to_string();
    let mut cpu_cores = 1u32;
    let mut logged_in_users = 0u32;
    let mut virtualization = "bare-metal/unknown".to_string();
    let mut cpu_model = String::new();
    let mut ip_addresses = Vec::new();
    let mut timezone = "UTC".to_string();
    let mut ntp_synced = None;
    let mut reboot_required = false;
    let mut firewall_status = "unknown".to_string();

    for line in meta {
        if let Some((k, v)) = line.split_once('=') {
            let val = v.trim();
            match k.trim() {
                "KERNEL" if !val.is_empty() => kernel = val.to_string(),
                "OS" if !val.is_empty() => os_name = val.to_string(),
                "UPTIME" if !val.is_empty() => uptime = val.to_string(),
                "CORES" => {
                    if let Ok(c) = val.parse::<u32>() {
                        cpu_cores = c.max(1);
                    }
                }
                "USERS" => logged_in_users = val.parse::<u32>().unwrap_or(0),
                "VIRT" if !val.is_empty() => virtualization = val.to_string(),
                "CPU_MODEL" if !val.is_empty() => cpu_model = val.to_string(),
                "IPS" if !val.is_empty() => {
                    let all_ips: Vec<String> = val
                        .split_whitespace()
                        .map(|s| s.to_string())
                        .collect();
                    let primary_ips: Vec<String> = all_ips
                        .iter()
                        .filter(|entry| {
                            let iface = entry.split_once('=').map(|(i, _)| i).unwrap_or("");
                            !iface.starts_with("br-")
                                && !iface.starts_with("docker")
                                && !iface.starts_with("veth")
                                && !iface.starts_with("cni")
                                && !iface.starts_with("flannel")
                                && !iface.starts_with("virbr")
                                && !iface.starts_with("podman")
                                && !iface.starts_with("cali")
                                && !iface.starts_with("kube")
                                && iface != "lo"
                        })
                        .cloned()
                        .collect();
                    ip_addresses = (if primary_ips.is_empty() {
                        all_ips
                    } else {
                        primary_ips
                    })
                    .into_iter()
                    .take(8)
                    .collect();
                }
                "TZ" if !val.is_empty() => timezone = val.to_string(),
                "NTP" if !val.is_empty() => {
                    ntp_synced = match val.to_ascii_lowercase().as_str() {
                        "yes" | "true" | "1" => Some(true),
                        "no" | "false" | "0" => Some(false),
                        _ => None,
                    };
                }
                "REBOOT" => reboot_required = val.eq_ignore_ascii_case("yes"),
                "FIREWALL" if !val.is_empty() => {
                    let tokens: Vec<&str> = val.split_whitespace().collect();
                    if !tokens.is_empty() && tokens.iter().all(|t| t.eq_ignore_ascii_case("inactive")) {
                        firewall_status = "inactive".to_string();
                    } else if !tokens.is_empty() && tokens.iter().all(|t| t.eq_ignore_ascii_case("unknown")) {
                        firewall_status = "unknown".to_string();
                    } else {
                        firewall_status = val.to_string();
                    }
                }
                _ => {}
            }
        }
    }
    if os_name.is_empty() {
        os_name = kernel.clone();
    }

    // CPU & Load
    let cpu_sec = secs.get("===CPU===").map(Vec::as_slice).unwrap_or(&[]);
    let mut load_1m = 0.0f32;
    let mut load_5m = 0.0f32;
    let mut load_15m = 0.0f32;
    let mut stat1 = None;
    let mut stat2 = None;
    for line in cpu_sec {
        let trimmed = line.trim();
        if let Some(v) = trimmed.strip_prefix("STAT1=") {
            stat1 = parse_stat_cpu(v);
        } else if let Some(v) = trimmed.strip_prefix("STAT2=") {
            stat2 = parse_stat_cpu(v);
        } else if !trimmed.is_empty() {
            let mut parts = trimmed.split_whitespace();
            load_1m = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0.0);
            load_5m = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0.0);
            load_15m = parts.next().and_then(|s| s.parse().ok()).unwrap_or(0.0);
        }
    }
    let (cpu_usage_pct, iowait_pct) = match (stat1, stat2) {
        (Some((i1, io1, t1)), Some((i2, io2, t2))) if t2 > t1 => {
            let dt = (t2 - t1) as f32;
            let di = i2.saturating_sub(i1) as f32;
            let dio = io2.saturating_sub(io1) as f32;
            (
                Some((((dt - di) / dt) * 100.0).clamp(0.0, 100.0)),
                Some(((dio / dt) * 100.0).clamp(0.0, 100.0)),
            )
        }
        _ => (None, None),
    };

    // Memory & Swap
    let mem_sec = secs.get("===MEM===").map(Vec::as_slice).unwrap_or(&[]);
    let (mut mem_used_mb, mut mem_total_mb, mut swap_used_mb, mut swap_total_mb) = (0, 0, 0, 0);
    if let Some(line) = mem_sec.iter().find(|l| !l.trim().is_empty()) {
        let nums: Vec<u64> = line
            .split_whitespace()
            .filter_map(|s| s.parse().ok())
            .collect();
        if nums.len() >= 4 {
            let mt = nums[0];
            let ma = nums[1].min(mt);
            let st = nums[2];
            let sf = nums[3].min(st);
            mem_total_mb = mt / 1024;
            mem_used_mb = mt.saturating_sub(ma) / 1024;
            swap_total_mb = st / 1024;
            swap_used_mb = st.saturating_sub(sf) / 1024;
        }
    }

    // Inode map (`mount|pct%`)
    let mut inode_map = std::collections::HashMap::<String, u8>::new();
    for line in secs.get("===DFI===").map(Vec::as_slice).unwrap_or(&[]) {
        if let Some((mount, pct_raw)) = line.rsplit_once('|') {
            if let Ok(pct) = pct_raw.trim().trim_end_matches('%').parse::<u8>() {
                inode_map.insert(mount.trim().to_string(), pct);
            }
        }
    }

    // Disk mounts (`fs|fstype|total_kb|used_kb|avail_kb|pct|mount`)
    let mut mounts = Vec::new();
    for line in secs.get("===DF===").map(Vec::as_slice).unwrap_or(&[]) {
        let parts: Vec<&str> = line.splitn(7, '|').collect();
        if parts.len() < 7 {
            continue;
        }
        let fs = parts[0].trim();
        let fs_type = parts[1].trim();
        let total_kb = parts[2].trim().parse::<u64>().unwrap_or(0);
        let used_kb = parts[3].trim().parse::<u64>().unwrap_or(0);
        let avail_kb = parts[4].trim().parse::<u64>().unwrap_or_else(|_| total_kb.saturating_sub(used_kb));
        let used_pct = parts[5].trim().trim_end_matches('%').parse::<u8>().unwrap_or(0);
        let mount = parts[6].trim();
        if total_kb == 0 || mount.is_empty() || is_pseudo_fs(fs, fs_type, mount) {
            continue;
        }
        if mounts.iter().any(|m: &DiskMount| m.mount == mount) {
            continue;
        }
        mounts.push(DiskMount {
            filesystem: fs.to_string(),
            fs_type: fs_type.to_string(),
            mount: mount.to_string(),
            used_kb,
            avail_kb,
            total_kb,
            used_pct,
            inode_pct: inode_map.get(mount).copied(),
        });
    }

    // Suspicious executable map from `/proc/[pid]/exe`
    let mut suspect_map = std::collections::HashMap::<u32, String>::new();
    for line in secs.get("===SUSPECT===").map(Vec::as_slice).unwrap_or(&[]) {
        let parts: Vec<&str> = line.splitn(5, '|').collect();
        if parts.len() < 4 {
            continue;
        }
        if let Ok(pid) = parts[0].trim().parse::<u32>() {
            let exe = parts[3].trim();
            let reason = if exe.ends_with(" (deleted)") {
                format!("Deleted binary still running ({exe})")
            } else {
                format!("Executing from volatile path ({exe})")
            };
            suspect_map.insert(pid, reason);
        }
    }

    // Processes
    let mut top_processes = Vec::new();
    let mut seen_pids = std::collections::HashSet::new();
    let mut counted_zombies = 0usize;
    for line in secs.get("===PROCS===").map(Vec::as_slice).unwrap_or(&[]) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed == "---BYMEM---" {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.len() < 4 {
            continue;
        }
        let Ok(pid) = tokens[0].parse::<u32>() else {
            continue;
        };
        let user = tokens[1].to_string();
        let (cpu_pct, mem_pct, state, raw_command) =
            if tokens.len() >= 5 && tokens[2].parse::<f32>().is_ok() && tokens[3].parse::<f32>().is_ok() {
                (
                    tokens[2].parse::<f32>().unwrap_or(0.0),
                    tokens[3].parse::<f32>().unwrap_or(0.0),
                    tokens[4].to_string(),
                    tokens.get(5..).map(|s| s.join(" ")).unwrap_or_default(),
                )
            } else {
                (0.0, 0.0, tokens[2].to_string(), tokens[3..].join(" "))
            };
        let is_zombie = state.starts_with('Z');
        if !seen_pids.insert(pid) {
            continue;
        }
        if is_zombie {
            counted_zombies += 1;
        }
        let (command, _) = redactor.redact(&raw_command);
        let suspicious_reason = if is_zombie {
            Some("Zombie process (state Z)".to_string())
        } else {
            suspect_map.get(&pid).cloned()
        };
        top_processes.push(ProcessInfo {
            pid,
            user,
            cpu_pct,
            mem_pct,
            state,
            command,
            suspicious_reason,
        });
    }
    for line in secs.get("===SUSPECT===").map(Vec::as_slice).unwrap_or(&[]) {
        let parts: Vec<&str> = line.splitn(5, '|').collect();
        if parts.len() < 4 {
            continue;
        }
        let Ok(pid) = parts[0].trim().parse::<u32>() else {
            continue;
        };
        if !seen_pids.insert(pid) {
            continue;
        }
        let uid = parts[1].trim().to_string();
        let st = parts[2].trim().to_string();
        let raw_cmd = parts
            .get(4)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or(parts[3]);
        let (command, _) = redactor.redact(raw_cmd);
        top_processes.push(ProcessInfo {
            pid,
            user: format!("uid:{uid}"),
            cpu_pct: 0.0,
            mem_pct: 0.0,
            state: st,
            command,
            suspicious_reason: suspect_map.get(&pid).cloned(),
        });
    }

    let explicit_zombies = secs
        .get("===ZOMBIES===")
        .and_then(|v| v.iter().find(|l| !l.trim().is_empty()))
        .and_then(|l| l.trim().parse::<usize>().ok());
    let zombie_count = explicit_zombies.unwrap_or(counted_zombies).max(counted_zombies);

    // Failed systemd units
    let mut failed_services = Vec::new();
    for line in secs.get("===SYSTEMD===").map(Vec::as_slice).unwrap_or(&[]) {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 4 {
            continue;
        }
        failed_services.push(FailedService {
            unit: tokens[0].to_string(),
            load: tokens[1].to_string(),
            active: tokens[2].to_string(),
            sub: tokens[3].to_string(),
            description: if tokens.len() > 4 {
                tokens[4..].join(" ")
            } else {
                String::new()
            },
        });
    }

    // Listening ports (`SS|...` column 4 vs `NETSTAT|...` column 3)
    let mut listening_ports = Vec::new();
    for line in secs.get("===PORTS===").map(Vec::as_slice).unwrap_or(&[]) {
        let (source, body) = if let Some(rest) = line.strip_prefix("SS|") {
            ("ss", rest)
        } else if let Some(rest) = line.strip_prefix("NETSTAT|") {
            ("netstat", rest)
        } else {
            ("ss", *line)
        };
        let tokens: Vec<&str> = body.split_whitespace().collect();
        if tokens.len() < 4 {
            continue;
        }
        let proto = tokens[0].to_ascii_lowercase();
        if !proto.starts_with("tcp") && !proto.starts_with("udp") {
            continue;
        }
        let is_netstat = source == "netstat" || tokens.get(1).is_some_and(|t| t.chars().all(|c| c.is_ascii_digit()));
        let addr_col = if is_netstat { 3 } else { 4 };
        let Some(addr_token) = tokens.get(addr_col).copied() else {
            continue;
        };
        let (local_addr, port) = match addr_token.rsplit_once(':') {
            Some((a, p)) => (a.to_string(), p.to_string()),
            None => (addr_token.to_string(), String::new()),
        };
        let clean_addr = local_addr.split('%').next().unwrap_or(&local_addr);
        let exposed_all = matches!(clean_addr, "0.0.0.0" | "*" | "[::]" | "::");
        let proc_raw = tokens
            .iter()
            .skip(addr_col + 1)
            .find(|t| t.contains("users:(") || t.contains('/'))
            .copied()
            .unwrap_or("");
        listening_ports.push(ListeningPort {
            proto,
            local_addr,
            port,
            process: proc_raw.to_string(),
            exposed_all,
        });
    }

    // OOM count
    let oom_events_recent = secs
        .get("===OOM===")
        .and_then(|v| v.iter().find(|l| !l.trim().is_empty()))
        .and_then(|l| l.trim().parse::<usize>().ok())
        .unwrap_or(0);

    // Synthesize triage alerts
    let mut alerts = Vec::new();
    if !failed_services.is_empty() {
        alerts.push(HealthAlert {
            severity: AlertSeverity::Critical,
            category: "systemd".into(),
            title: format!("{} failed systemd service(s)", failed_services.len()),
            detail: failed_services
                .iter()
                .map(|s| s.unit.as_str())
                .take(4)
                .collect::<Vec<_>>()
                .join(", "),
        });
    }
    if oom_events_recent > 0 {
        alerts.push(HealthAlert {
            severity: AlertSeverity::Critical,
            category: "oom".into(),
            title: format!("{oom_events_recent} recent OOM killer event(s)"),
            detail: "Kernel Out-Of-Memory killer terminated process(es); check dmesg/journalctl.".into(),
        });
    }
    let non_zombie_suspects: Vec<&ProcessInfo> = top_processes
        .iter()
        .filter(|p| !p.state.starts_with('Z') && p.suspicious_reason.is_some())
        .collect();
    if !non_zombie_suspects.is_empty() {
        alerts.push(HealthAlert {
            severity: AlertSeverity::Critical,
            category: "process".into(),
            title: format!("{} suspicious process binary path(s)", non_zombie_suspects.len()),
            detail: non_zombie_suspects
                .iter()
                .take(3)
                .map(|p| format!("PID {} ({})", p.pid, p.suspicious_reason.as_deref().unwrap_or("")))
                .collect::<Vec<_>>()
                .join("; "),
        });
    }
    if mem_total_mb > 0 {
        let mem_pct = (mem_used_mb * 100) / mem_total_mb;
        let used_h = format_bytes_human(mem_used_mb.saturating_mul(1024 * 1024));
        let total_h = format_bytes_human(mem_total_mb.saturating_mul(1024 * 1024));
        if mem_pct >= 95 {
            alerts.push(HealthAlert {
                severity: AlertSeverity::Critical,
                category: "memory".into(),
                title: format!("Memory critically high ({mem_pct}%)"),
                detail: format!("{used_h} / {total_h} used."),
            });
        } else if mem_pct >= 85 {
            alerts.push(HealthAlert {
                severity: AlertSeverity::Warning,
                category: "memory".into(),
                title: format!("High memory usage ({mem_pct}%)"),
                detail: format!("{used_h} / {total_h} used."),
            });
        }
    }
    if swap_total_mb > 0 {
        let swap_pct = (swap_used_mb * 100) / swap_total_mb;
        if swap_used_mb >= 256 && swap_pct >= 50 {
            let used_h = format_bytes_human(swap_used_mb.saturating_mul(1024 * 1024));
            let total_h = format_bytes_human(swap_total_mb.saturating_mul(1024 * 1024));
            alerts.push(HealthAlert {
                severity: AlertSeverity::Warning,
                category: "memory".into(),
                title: format!("Heavy swap usage ({swap_pct}%)"),
                detail: format!("{used_h} / {total_h} swap active."),
            });
        }
    }
    for m in &mounts {
        if m.used_pct >= 95 {
            alerts.push(HealthAlert {
                severity: AlertSeverity::Critical,
                category: "disk".into(),
                title: format!("Disk {} critically full ({}%)", m.mount, m.used_pct),
                detail: format!(
                    "Filesystem {} has {} available.",
                    m.filesystem,
                    format_bytes_human(m.avail_kb.saturating_mul(1024))
                ),
            });
        } else if m.used_pct >= 85 {
            alerts.push(HealthAlert {
                severity: AlertSeverity::Warning,
                category: "disk".into(),
                title: format!("Disk {} running low ({}%)", m.mount, m.used_pct),
                detail: format!(
                    "Filesystem {} has {} available.",
                    m.filesystem,
                    format_bytes_human(m.avail_kb.saturating_mul(1024))
                ),
            });
        }
        if let Some(ipct) = m.inode_pct {
            if ipct >= 95 {
                alerts.push(HealthAlert {
                    severity: AlertSeverity::Critical,
                    category: "inode".into(),
                    title: format!("Inodes nearly exhausted on {} ({ipct}%)", m.mount),
                    detail: "File creation will fail once inodes reach 100%.".into(),
                });
            } else if ipct >= 85 {
                alerts.push(HealthAlert {
                    severity: AlertSeverity::Warning,
                    category: "inode".into(),
                    title: format!("High inode usage on {} ({ipct}%)", m.mount),
                    detail: "Many small files present on this filesystem.".into(),
                });
            }
        }
    }
    if load_1m > (cpu_cores as f32) * 1.1 {
        alerts.push(HealthAlert {
            severity: AlertSeverity::Warning,
            category: "cpu".into(),
            title: format!("Load average ({load_1m:.2}) exceeds {cpu_cores} CPU core(s)"),
            detail: format!("1m / 5m / 15m load: {load_1m:.2} {load_5m:.2} {load_15m:.2}"),
        });
    }
    if let Some(iow) = iowait_pct {
        if iow >= 25.0 {
            alerts.push(HealthAlert {
                severity: AlertSeverity::Warning,
                category: "disk".into(),
                title: format!("High CPU I/O wait ({iow:.1}%)"),
                detail: "Disk or storage subsystem may be saturated.".into(),
            });
        }
    }
    if zombie_count > 0 {
        alerts.push(HealthAlert {
            severity: AlertSeverity::Warning,
            category: "process".into(),
            title: format!("{zombie_count} zombie process(es) detected"),
            detail: "Unreaped child processes in state Z.".into(),
        });
    }
    if let Some(hog) = top_processes.iter().find(|p| p.cpu_pct >= 85.0) {
        let (safe_cmd, _) = redactor.redact(&hog.command);
        alerts.push(HealthAlert {
            severity: AlertSeverity::Warning,
            category: "process".into(),
            title: format!("High CPU process PID {} ({:.1}%)", hog.pid, hog.cpu_pct),
            detail: safe_cmd,
        });
    }
    if reboot_required {
        alerts.push(HealthAlert {
            severity: AlertSeverity::Warning,
            category: "system".into(),
            title: "System reboot required".into(),
            detail: "/var/run/reboot-required is present (pending kernel or security updates).".into(),
        });
    }
    if ntp_synced == Some(false) {
        alerts.push(HealthAlert {
            severity: AlertSeverity::Warning,
            category: "time".into(),
            title: "NTP clock not synchronized".into(),
            detail: "Unsynchronized clocks can break TLS, auth tokens, and distributed logs.".into(),
        });
    }

    SystemHealthReport {
        os_name,
        kernel,
        uptime,
        cpu_cores,
        cpu_usage_pct,
        iowait_pct,
        cpu_model,
        virtualization,
        ip_addresses,
        timezone,
        ntp_synced,
        reboot_required,
        firewall_status,
        load_1m,
        load_5m,
        load_15m,
        mem_used_mb,
        mem_total_mb,
        swap_used_mb,
        swap_total_mb,
        logged_in_users,
        zombie_count,
        oom_events_recent,
        mounts,
        top_processes,
        failed_services,
        listening_ports,
        alerts,
        collected_at_epoch_ms: chrono::Utc::now().timestamp_millis(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_health_detects_disk_inode_load_zombie_suspect_and_systemd_alerts() {
        let sample = "\
===META===
KERNEL=Linux 6.8.0 x86_64
OS=
UPTIME=up 12 days, 4 hours
CORES=2
USERS=1
VIRT=kvm
CPU_MODEL=AMD EPYC 7763
IPS=eth0=10.0.1.5/24
TZ=Europe/Rome
NTP=no
REBOOT=yes
FIREWALL=ufw: Status: active
===CPU===
3.45 2.10 1.80
STAT1=100 0 50 850 10 0 0
STAT2=140 0 70 860 50 0 0
===MEM===
8388608 524288 2097152 524288
===DF===
/dev/sda1|ext4|50000000|48000000|1200000|96%|/mnt/Backup Drive
tmpfs|tmpfs|1000000|10000|990000|1%|/run
===DFI===
/mnt/Backup Drive|89%
===ZOMBIES===
3
===PROCS===
1234 www-data 92.5 12.0 R /tmp/.hidden-miner --password=supersecret
5678 root 0.0 0.1 Z [defunct]
===SUSPECT===
1234|33|R|/tmp/.hidden-miner|/tmp/.hidden-miner --password=supersecret
===SYSTEMD===
nginx.service loaded failed failed A high performance web server
===PORTS===
NETSTAT|tcp 0 0 127.0.0.1:5432 0.0.0.0:* LISTEN 901/postgres
SS|tcp LISTEN 0 511 0.0.0.0:80 0.0.0.0:* users:((\"nginx\",pid=900,fd=6))
===OOM===
2
";
        let report = parse_system_health_output(sample);
        assert_eq!(report.os_name, "Linux 6.8.0 x86_64");
        assert_eq!(report.cpu_cores, 2);
        assert_eq!(report.virtualization, "kvm");
        assert_eq!(report.cpu_model, "AMD EPYC 7763");
        assert!(report.reboot_required);
        assert_eq!(report.ntp_synced, Some(false));
        assert!(report.iowait_pct.unwrap() >= 25.0);
        assert_eq!(report.mounts.len(), 1);
        assert_eq!(report.mounts[0].mount, "/mnt/Backup Drive");
        assert_eq!(report.mounts[0].avail_kb, 1200000);
        assert_eq!(report.mounts[0].inode_pct, Some(89));
        assert_eq!(report.zombie_count, 3);
        assert!(!report.top_processes[0].command.contains("supersecret"));
        assert_eq!(report.listening_ports.len(), 2);
        assert_eq!(report.listening_ports[0].local_addr, "127.0.0.1");
        assert!(!report.listening_ports[0].exposed_all);
        assert!(report.listening_ports[1].exposed_all);

        let cats: Vec<&str> = report.alerts.iter().map(|a| a.category.as_str()).collect();
        assert!(cats.contains(&"systemd"));
        assert!(cats.contains(&"oom"));
        assert!(cats.contains(&"disk"));
        assert!(cats.contains(&"inode"));
        assert!(cats.contains(&"system"));
        assert!(cats.contains(&"time"));
    }

    #[test]
    fn validate_service_unit_blocks_injection() {
        assert!(validate_service_unit("nginx.service").is_ok());
        assert!(validate_service_unit("postgresql@16-main.service").is_ok());
        assert!(validate_service_unit("dev-disk-by\\x2duuid.device").is_ok());
        assert!(validate_service_unit("-f").is_err());
        assert!(validate_service_unit("nginx; rm -rf /").is_err());
        assert!(validate_service_unit("").is_err());
    }

    #[test]
    fn normalizes_inactive_firewall_and_filters_docker_bridges_from_ips() {
        let sample = "\
===META===
KERNEL=Linux 5.14.0 x86_64
OS=Rocky Linux 9.6
IPS=eth0=192.0.2.10/24 br-6339eb=172.18.0.1/16 docker0=172.17.0.1/16 veth123=169.254.0.1/16
FIREWALL=inactive inactive inactive
===CPU===
0.10 0.10 0.10
===MEM===
1000000 500000 0 0
===DF===
===DFI===
===ZOMBIES===
0
===PROCS===
===SUSPECT===
===SYSTEMD===
===PORTS===
===OOM===
0
";
        let report = parse_system_health_output(sample);
        assert_eq!(report.firewall_status, "inactive");
        assert_eq!(report.ip_addresses, vec!["eth0=192.0.2.10/24"]);
    }

    #[test]
    fn parse_service_status_redacts_and_parses_sections() {
        let raw = "\
===UNIT_PROPS===
Id=api.service
ActiveState=active
SubState=running
===UNIT_STATUS===
* api.service - API Server
   Main PID: 421 (--token supersecrettoken99)
===FAILED===
worker.service loaded failed failed Background Worker
===TIMERS===
Tue 2026-11-25 15:00 UTC 12min left ... backup.timer backup.service
";
        let val = parse_service_status_output(raw, &SecretRedactor::new());
        assert_eq!(val["unit_properties"]["Id"], "api.service");
        assert_eq!(val["unit_properties"]["ActiveState"], "active");
        assert!(!val["status_excerpt"]
            .as_str()
            .unwrap()
            .contains("supersecrettoken99"));
        assert_eq!(val["failed_services"].as_array().unwrap().len(), 1);
        assert_eq!(val["timers"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn parse_shell_history_handles_zsh_counts_and_filters_secrets() {
        let raw = "\
SOURCE=/home/ops/.zsh_history
: 1700000001:0;df -hT
: 1700000002:0;ls
: 1700000003:0;docker ps -a
: 1700000004:0;curl --token super_secret_99 https://api.local
: 1700000005:0;df -hT
: 1700000006:0;echo mypass | sudo -S id
: 1700000007:0;journalctl -u nginx -n 100
";
        let parsed = parse_shell_history(raw);
        assert_eq!(parsed.source, "/home/ops/.zsh_history");
        assert!(!parsed.recent.iter().any(|c| c.contains("super_secret_99") || c.contains("mypass") || c == "ls"));
        assert_eq!(parsed.recent[0], "journalctl -u nginx -n 100");
        assert_eq!(parsed.top_used[0].command, "df -hT");
        assert_eq!(parsed.top_used[0].count, 2);
    }
}
