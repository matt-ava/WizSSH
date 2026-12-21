use std::pin::Pin;
use std::process::Stdio;
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

const MAX_STDERR_BYTES: usize = 4096;

/// Validates an SSH substitution value (`%h`, `%r`, `%n`) before expanding it into a
/// `ProxyCommand` shell line, mitigating CVE-2023-51385 style metacharacter injection.
pub fn validate_proxy_token_value(label: &str, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("ProxyCommand token `{label}` cannot be empty"));
    }
    if value.starts_with('-') {
        return Err(format!(
            "ProxyCommand token `{label}` (`{value}`) cannot start with `-` (option injection guard)"
        ));
    }
    for ch in value.chars() {
        if ch.is_control()
            || ch.is_whitespace()
            || matches!(
                ch,
                ';' | '|' | '&' | '$' | '`' | '(' | ')' | '<' | '>' | '\'' | '"' | '\\' | '*' | '?' | '[' | ']' | '{' | '}' | '!' | '~'
            )
        {
            return Err(format!(
                "ProxyCommand token `{label}` contains disallowed shell character `{ch}`"
            ));
        }
    }
    Ok(())
}

/// Expands OpenSSH `ProxyCommand` tokens (`%%`, `%h`, `%p`, `%r`, `%n`) after validating
/// every substituted value against shell metacharacter / option injection.
pub fn expand_proxy_command(
    template: &str,
    hostname: &str,
    port: u16,
    user: &str,
    host_alias: &str,
) -> Result<String, String> {
    let trimmed = template.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return Err("ProxyCommand is empty or disabled".to_string());
    }
    if trimmed.contains('\0') || trimmed.contains('\n') || trimmed.contains('\r') {
        return Err("ProxyCommand cannot contain NUL or newline characters".to_string());
    }

    let mut out = String::with_capacity(trimmed.len() + 32);
    let chars: Vec<char> = trimmed.chars().collect();
    let mut i = 0;
    let mut validated_h = false;
    let mut validated_r = false;
    let mut validated_n = false;

    while i < chars.len() {
        if chars[i] == '%' && i + 1 < chars.len() {
            match chars[i + 1] {
                '%' => {
                    out.push('%');
                    i += 2;
                    continue;
                }
                'h' => {
                    if !validated_h {
                        validate_proxy_token_value("%h", hostname)?;
                        validated_h = true;
                    }
                    out.push_str(hostname);
                    i += 2;
                    continue;
                }
                'p' => {
                    out.push_str(&port.to_string());
                    i += 2;
                    continue;
                }
                'r' => {
                    if !validated_r {
                        validate_proxy_token_value("%r", user)?;
                        validated_r = true;
                    }
                    out.push_str(user);
                    i += 2;
                    continue;
                }
                'n' => {
                    let alias = if host_alias.trim().is_empty() {
                        hostname
                    } else {
                        host_alias
                    };
                    if !validated_n {
                        validate_proxy_token_value("%n", alias)?;
                        validated_n = true;
                    }
                    out.push_str(alias);
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    Ok(out)
}

/// Builds an enriched `PATH` suitable for desktop GUI apps launched without login-shell PATH
/// (e.g. Finder/Dock on macOS or desktop launchers on Linux where `/opt/homebrew/bin`,
/// `/usr/local/bin`, and `~/.local/bin` are often missing from inherited `PATH`).
pub fn enriched_gui_path() -> String {
    let existing = std::env::var("PATH").unwrap_or_default();
    let sep = if cfg!(windows) { ';' } else { ':' };
    let mut entries: Vec<String> = existing
        .split(sep)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect();

    let mut extra: Vec<String> = Vec::new();
    #[cfg(unix)]
    {
        extra.push("/opt/homebrew/bin".to_string());
        extra.push("/opt/homebrew/sbin".to_string());
        extra.push("/usr/local/bin".to_string());
        extra.push("/usr/local/sbin".to_string());
        extra.push("/snap/bin".to_string());
        if let Some(home) = dirs::home_dir() {
            extra.push(home.join(".local/bin").to_string_lossy().into_owned());
            extra.push(home.join("bin").to_string_lossy().into_owned());
            extra.push(home.join(".cargo/bin").to_string_lossy().into_owned());
        }
        extra.push("/usr/bin".to_string());
        extra.push("/bin".to_string());
    }
    #[cfg(windows)]
    {
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            extra.push(format!(r"{local}\Programs"));
        }
        if let Ok(pf) = std::env::var("ProgramFiles") {
            extra.push(format!(r"{pf}\cloudflared"));
            extra.push(format!(r"{pf}\Amazon\AWSCLIV2"));
            extra.push(format!(r"{pf}\OpenSSH"));
        }
    }

    for candidate in extra {
        if !entries.iter().any(|e| {
            if cfg!(windows) {
                e.eq_ignore_ascii_case(&candidate)
            } else {
                e == &candidate
            }
        }) {
            entries.push(candidate);
        }
    }
    entries.join(&sep.to_string())
}

/// Splits a simple command line into `(program, args)` if it contains no shell metacharacters.
/// Returns `None` if shell features (`|`, `&&`, `;`, `>`, `<`, `$`, `` ` ``, etc.) are present
/// so the caller can run it through the OS shell instead.
#[cfg(any(windows, test))]
fn try_split_direct_command(cmd: &str) -> Option<(String, Vec<String>)> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut in_single = false;
    let mut in_double = false;

    for ch in cmd.chars() {
        if ch == '\'' && !in_double {
            in_single = !in_single;
            in_token = true;
            continue;
        }
        if ch == '"' && !in_single {
            in_double = !in_double;
            in_token = true;
            continue;
        }
        if !in_single && !in_double {
            if matches!(ch, '|' | '&' | ';' | '<' | '>' | '`' | '$' | '(' | ')') {
                return None;
            }
            if ch.is_whitespace() {
                if in_token {
                    tokens.push(std::mem::take(&mut cur));
                    in_token = false;
                }
                continue;
            }
        }
        cur.push(ch);
        in_token = true;
    }
    if in_single || in_double {
        return None;
    }
    if in_token {
        tokens.push(cur);
    }
    if tokens.is_empty() {
        return None;
    }
    let prog = tokens.remove(0);
    Some((prog, tokens))
}

/// Shared handle to terminate a spawned `ProxyCommand` child process cleanly on disconnect or drop.
#[derive(Clone)]
pub struct ProxyChildHandle {
    child: Arc<StdMutex<Option<Child>>>,
    stderr_buf: Arc<StdMutex<String>>,
}

impl ProxyChildHandle {
    pub fn terminate(&self) {
        if let Ok(mut guard) = self.child.lock() {
            if let Some(mut child) = guard.take() {
                let _ = child.start_kill();
            }
        }
    }

    pub fn stderr_summary(&self) -> String {
        self.stderr_buf
            .lock()
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    }
}

impl Drop for ProxyChildHandle {
    fn drop(&mut self) {
        // Only kill when the last strong reference (held by SshClient / stream) is dropped
        if Arc::strong_count(&self.child) <= 1 {
            self.terminate();
        }
    }
}

/// Duplex `AsyncRead + AsyncWrite` stream backed by a `ProxyCommand` subprocess's stdio.
pub struct ProxyCommandStream {
    stdin: ChildStdin,
    stdout: ChildStdout,
    _guard: ProxyChildHandle,
}

impl AsyncRead for ProxyCommandStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdout).poll_read(cx, buf)
    }
}

impl AsyncWrite for ProxyCommandStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stdin).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdin).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stdin).poll_shutdown(cx)
    }
}

/// Spawns an OpenSSH `ProxyCommand` subprocess with enriched GUI `PATH`, `kill_on_drop(true)`,
/// bounded `stderr` capture, and returns `(stream, handle)` for `russh::client::connect_stream`.
pub fn spawn_proxy_command(
    template: &str,
    hostname: &str,
    port: u16,
    user: &str,
    host_alias: &str,
) -> Result<(ProxyCommandStream, ProxyChildHandle), String> {
    let expanded = expand_proxy_command(template, hostname, port, user, host_alias)?;
    let path_env = enriched_gui_path();

    #[cfg(unix)]
    let mut cmd = {
        let mut c = Command::new("/bin/sh");
        c.arg("-c").arg(&expanded);
        c
    };

    #[cfg(windows)]
    let mut cmd = {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut c = if let Some((prog, args)) = try_split_direct_command(&expanded) {
            let mut direct = Command::new(prog);
            direct.args(args);
            direct
        } else {
            let mut shell = Command::new("cmd.exe");
            shell.arg("/C").arg(&expanded);
            shell
        };
        c.creation_flags(CREATE_NO_WINDOW);
        c
    };

    cmd.env("PATH", path_env)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn ProxyCommand `{expanded}`: {e}"))?;

    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| "ProxyCommand stdin pipe unavailable".to_string())?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "ProxyCommand stdout pipe unavailable".to_string())?;
    let stderr = child.stderr.take();

    let stderr_buf = Arc::new(StdMutex::new(String::new()));
    if let Some(mut err_reader) = stderr {
        let sink = stderr_buf.clone();
        tokio::spawn(async move {
            let mut tmp = [0u8; 512];
            while let Ok(n) = err_reader.read(&mut tmp).await {
                if n == 0 {
                    break;
                }
                let chunk = String::from_utf8_lossy(&tmp[..n]);
                if let Ok(mut buf) = sink.lock() {
                    if buf.len() < MAX_STDERR_BYTES {
                        let avail = MAX_STDERR_BYTES - buf.len();
                        buf.push_str(&chunk.chars().take(avail).collect::<String>());
                    }
                }
            }
        });
    }

    let handle = ProxyChildHandle {
        child: Arc::new(StdMutex::new(Some(child))),
        stderr_buf,
    };

    let stream = ProxyCommandStream {
        stdin,
        stdout,
        _guard: handle.clone(),
    };

    Ok((stream, handle))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expands_openssh_proxy_tokens_and_blocks_injection() {
        let expanded = expand_proxy_command(
            "cloudflared access ssh --hostname %h --port %p --user %r --alias %n --pct %%",
            "app.internal",
            2222,
            "deploy",
            "prod-app",
        )
        .unwrap();
        assert_eq!(
            expanded,
            "cloudflared access ssh --hostname app.internal --port 2222 --user deploy --alias prod-app --pct %"
        );

        // CVE-2023-51385 style metacharacter & option injection must be rejected
        for bad in [
            "host;id",
            "host$(whoami)",
            "host`id`",
            "host|cat",
            "-oProxyCommand=id",
            "host name",
            "host'quote",
        ] {
            assert!(
                expand_proxy_command("nc %h %p", bad, 22, "dev", "ok").is_err(),
                "expected rejection for hostname `{bad}`"
            );
            assert!(
                expand_proxy_command("ssh -W %h:%p %r@bastion", "ok.host", 22, bad, "ok").is_err(),
                "expected rejection for user `{bad}`"
            );
        }

        // Newline / empty / none rejected
        assert!(expand_proxy_command("none", "ok.host", 22, "dev", "ok").is_err());
        assert!(expand_proxy_command("nc %h %p\nid", "ok.host", 22, "dev", "ok").is_err());
    }

    #[test]
    fn splits_direct_command_safely_and_defers_shell_ops() {
        let (prog, args) =
            try_split_direct_command("cloudflared access ssh --hostname \"my.host\" --port 22")
                .unwrap();
        assert_eq!(prog, "cloudflared");
        assert_eq!(
            args,
            vec!["access", "ssh", "--hostname", "my.host", "--port", "22"]
        );
        assert!(try_split_direct_command("sh -c 'nc host 22' && true").is_none());
        assert!(try_split_direct_command("nc host 22 | cat").is_none());
    }

    #[tokio::test]
    async fn spawns_proxy_subprocess_streams_stdio_and_terminates_cleanly() {
        #[cfg(unix)]
        let cmd = "cat";
        #[cfg(windows)]
        let cmd = "python -u -c \"import sys; sys.stdout.write(sys.stdin.readline()); sys.stdout.flush()\"";

        let (mut stream, handle) =
            spawn_proxy_command(cmd, "127.0.0.1", 22, "dev", "local").unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut stream, b"SSH-2.0-Test\n")
            .await
            .unwrap();
        tokio::io::AsyncWriteExt::flush(&mut stream).await.unwrap();
        let mut buf = [0u8; 32];
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            tokio::io::AsyncReadExt::read(&mut stream, &mut buf),
        )
        .await
        .expect("timed out reading proxy stdout")
        .unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("SSH-2.0-Test"));
        handle.terminate();
        drop(stream);
    }
}
