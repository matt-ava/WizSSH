//! Lightweight concurrent stdio <-> local HTTP MCP bridge (`wizssh-mcp-proxy`).
//!
//! Features:
//! - Concurrent request dispatch (long HITL approvals never block `ping` or parallel tool calls)
//! - Proper JSON-RPC 2.0 notification handling (202 Accepted produces no stdout noise)
//! - Preserves request `id` on error responses
//! - Supports `Transfer-Encoding: chunked` and enforces request timeouts
//! - Loopback-only guard (`127.0.0.1` / `localhost`)

use std::env;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

const MAX_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;

fn validate_no_crlf(value: &str, label: &str) -> Result<(), String> {
    if value.chars().any(|c| matches!(c, '\r' | '\n' | '\0')) {
        return Err(format!("{label} contains invalid control characters"));
    }
    Ok(())
}

fn parse_loopback_url(url: &str) -> Result<(String, u16, String), String> {
    validate_no_crlf(url, "WIZSSH_MCP_URL")?;
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| "Only local http://127.0.0.1:<port>/... URLs are supported".to_string())?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/mcp"),
    };
    if path.chars().any(char::is_whitespace) {
        return Err("URL path contains invalid whitespace".to_string());
    }
    let (host, port_str) = host_port
        .split_once(':')
        .ok_or_else(|| "URL must include explicit port".to_string())?;
    if host != "127.0.0.1" && host != "localhost" {
        return Err("Refusing to proxy to non-loopback host".to_string());
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| "Invalid port number".to_string())?;
    Ok((host.to_string(), port, path.to_string()))
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Decodes HTTP `Transfer-Encoding: chunked` on raw bytes BEFORE UTF-8 decoding
/// so multi-byte UTF-8 characters split across chunk boundaries never corrupt or panic.
fn decode_chunked_bytes(raw: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut rest = raw;
    loop {
        let line_end = find_bytes(rest, b"\r\n")
            .ok_or_else(|| "Malformed chunked HTTP body".to_string())?;
        let size_line = std::str::from_utf8(&rest[..line_end])
            .map_err(|_| "Invalid UTF-8 in chunk size line".to_string())?;
        let after_size = &rest[line_end + 2..];
        let hex = size_line.split(';').next().unwrap_or("").trim();
        let len = usize::from_str_radix(hex, 16)
            .map_err(|_| format!("Invalid chunk length: {hex}"))?;
        if len == 0 {
            break;
        }
        let chunk_with_crlf = len
            .checked_add(2)
            .ok_or_else(|| "Chunk length overflow".to_string())?;
        if after_size.len() < chunk_with_crlf {
            return Err("Truncated chunked HTTP body".to_string());
        }
        out.extend_from_slice(&after_size[..len]);
        if &after_size[len..chunk_with_crlf] != b"\r\n" {
            return Err("Malformed chunk terminator".to_string());
        }
        rest = &after_size[chunk_with_crlf..];
    }
    Ok(out)
}

async fn post_json_rpc(
    host: &str,
    port: u16,
    path: &str,
    token: &str,
    body: &str,
) -> Result<Option<String>, String> {
    validate_no_crlf(path, "request path")?;
    validate_no_crlf(token, "WIZSSH_MCP_TOKEN")?;

    let fut = async {
        let mut stream = TcpStream::connect((host, port))
            .await
            .map_err(|e| format!("Failed to reach WizSSH MCP server at {host}:{port}: {e}"))?;

        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );

        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("write error: {e}"))?;

        let mut raw = Vec::new();
        stream
            .take(MAX_RESPONSE_BYTES + 1)
            .read_to_end(&mut raw)
            .await
            .map_err(|e| format!("read error: {e}"))?;
        if raw.len() as u64 > MAX_RESPONSE_BYTES {
            return Err("HTTP response from WizSSH exceeded 16 MB limit".to_string());
        }

        let header_end = find_bytes(&raw, b"\r\n\r\n")
            .ok_or_else(|| "Malformed HTTP response from WizSSH".to_string())?;
        let headers = String::from_utf8_lossy(&raw[..header_end]);
        let resp_body = &raw[header_end + 4..];

        let status_line = headers.lines().next().unwrap_or("");
        let status_code = status_line.split_whitespace().nth(1).unwrap_or("");
        if status_code == "202" || status_code == "204" {
            return Ok(None);
        }
        if status_code != "200" {
            return Err(format!("HTTP error from WizSSH MCP server: {status_line}"));
        }

        let is_chunked = headers
            .lines()
            .any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.to_ascii_lowercase().contains("chunked"));

        let decoded_bytes = if is_chunked {
            decode_chunked_bytes(resp_body)?
        } else {
            resp_body.to_vec()
        };

        let decoded = String::from_utf8_lossy(&decoded_bytes);
        let trimmed = decoded.trim().to_string();
        if trimmed.is_empty() {
            Ok(None)
        } else {
            Ok(Some(trimmed))
        }
    };

    tokio::time::timeout(Duration::from_secs(320), fut)
        .await
        .map_err(|_| "Timed out waiting for WizSSH MCP response".to_string())?
}

fn extract_request_id(line: &str) -> Option<Value> {
    serde_json::from_str::<Value>(line)
        .ok()
        .and_then(|v| v.get("id").cloned())
        .filter(|id| !id.is_null())
}

#[tokio::main]
async fn main() {
    let url = env::var("WIZSSH_MCP_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:38471/mcp".into());
    let token = env::var("WIZSSH_MCP_TOKEN").unwrap_or_default();

    let (host, port, path) = match parse_loopback_url(&url) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("wizssh-mcp-proxy error: {e}");
            std::process::exit(1);
        }
    };

    let stdin = BufReader::new(tokio::io::stdin());
    let mut lines = stdin.lines();
    let stdout = Arc::new(Mutex::new(tokio::io::stdout()));
    let mut handles = Vec::new();

    while let Ok(Some(line)) = lines.next_line().await {
        let trimmed = line.trim().to_string();
        if trimmed.is_empty() {
            continue;
        }

        let req_id = extract_request_id(&trimmed);
        let host = host.clone();
        let path = path.clone();
        let token = token.clone();
        let stdout = stdout.clone();

        let h = tokio::spawn(async move {
            match post_json_rpc(&host, port, &path, &token, &trimmed).await {
                Ok(Some(resp)) => {
                    let mut out = stdout.lock().await;
                    let _ = out.write_all(resp.as_bytes()).await;
                    let _ = out.write_all(b"\n").await;
                    let _ = out.flush().await;
                }
                Ok(None) => {
                    // Notification acknowledged (202/204): emit nothing to stdout
                }
                Err(err) => {
                    if let Some(id) = req_id {
                        let err_json = serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": { "code": -32000, "message": err }
                        });
                        let mut out = stdout.lock().await;
                        let _ = out.write_all(err_json.to_string().as_bytes()).await;
                        let _ = out.write_all(b"\n").await;
                        let _ = out.flush().await;
                    }
                }
            }
        });
        handles.retain(|h: &tokio::task::JoinHandle<()>| !h.is_finished());
        handles.push(h);
    }

    for h in handles {
        let _ = h.await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_non_loopback_hosts() {
        assert!(parse_loopback_url("http://127.0.0.1:38471/mcp").is_ok());
        assert!(parse_loopback_url("http://localhost:38471/mcp").is_ok());
        assert!(parse_loopback_url("http://10.0.0.5:38471/mcp").is_err());
        assert!(parse_loopback_url("https://127.0.0.1:38471/mcp").is_err());
        assert!(parse_loopback_url("http://127.0.0.1:38471/mcp\r\nX-Injected: 1").is_err());
        assert!(validate_no_crlf("bad\ntoken", "WIZSSH_MCP_TOKEN").is_err());
    }

    #[test]
    fn decodes_chunked_http_bodies() {
        let raw = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let decoded = decode_chunked_bytes(raw).unwrap();
        assert_eq!(String::from_utf8(decoded).unwrap(), "hello world");
    }

    #[test]
    fn decodes_multibyte_utf8_split_across_chunks() {
        // 'è' (C3 A8) and '🚀' (F0 9F 9A 80) split right down the middle of UTF-8 sequences
        let mut raw = Vec::new();
        raw.extend_from_slice(b"1\r\n");
        raw.push(0xC3);
        raw.extend_from_slice(b"\r\n3\r\n");
        raw.extend_from_slice(&[0xA8, 0xF0, 0x9F]);
        raw.extend_from_slice(b"\r\n2\r\n");
        raw.extend_from_slice(&[0x9A, 0x80]);
        raw.extend_from_slice(b"\r\n0\r\n\r\n");

        let decoded = decode_chunked_bytes(&raw).unwrap();
        assert_eq!(String::from_utf8(decoded).unwrap(), "è🚀");
    }

    #[test]
    fn extracts_request_id_and_ignores_notifications() {
        assert_eq!(
            extract_request_id(r#"{"jsonrpc":"2.0","id":7,"method":"ping"}"#),
            Some(Value::from(7))
        );
        assert_eq!(
            extract_request_id(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#),
            None
        );
    }
}
