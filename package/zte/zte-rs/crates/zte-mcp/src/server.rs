// SPDX-License-Identifier: GPL-2.0-only
//! Native Embedded MCP Server supporting Streamable HTTP (`2025-03-26`),
//! newline-delimited `stdio` transport (for SSH piping), and loopback HTTP runner.

use crate::backend::{LiveSystemBackend, McpBackend};
use crate::json_parse::JsonValue;
use crate::policy::{AuthContext, McpSecurityPolicy, TransactionGuard};
use crate::protocol::{
    handle_raw_jsonrpc, make_error_json, JSONRPC_UNAUTHORIZED, MCP_PROTOCOL_COMPAT,
    MCP_PROTOCOL_LATEST, MCP_SERVER_NAME, MCP_SERVER_VERSION,
};
use crate::tools::ALL_TOOLS;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi;

static SESSION_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpHttpResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub body: String,
    pub session_id: Option<String>,
}

/// Core embedded MCP server combining Security Policy Engine, 60s Transaction Guard,
/// and pluggable `McpBackend`.
pub struct McpServer {
    policy: McpSecurityPolicy,
    tx_guard: TransactionGuard,
    backend: Box<dyn McpBackend>,
}

impl McpServer {
    pub fn new(policy: McpSecurityPolicy, backend: Box<dyn McpBackend>) -> Self {
        let tx_guard = TransactionGuard::new(policy.state_dir.clone());
        Self {
            policy,
            tx_guard,
            backend,
        }
    }

    pub fn standalone_default() -> Self {
        let policy = McpSecurityPolicy::load_from_config(None);
        let backend = LiveSystemBackend::with_paths(None, policy.state_dir.clone());
        Self::new(policy, Box::new(backend))
    }

    pub fn policy(&self) -> &McpSecurityPolicy {
        &self.policy
    }

    pub fn tx_guard(&self) -> &TransactionGuard {
        &self.tx_guard
    }

    /// Check and execute automatic rollback if a pending transaction has exceeded its 60s deadline.
    pub fn check_expired_tx(&self) -> bool {
        if let Some(exp) = self.tx_guard.take_if_expired() {
            let _ = self
                .backend
                .rollback_tx(&exp.tx_id, &exp.tool_name, &exp.rollback_snapshot);
            true
        } else {
            false
        }
    }

    /// Direct JSON-RPC 2.0 dispatch (used by both stdio and HTTP transports).
    pub fn handle_jsonrpc(&self, raw_json: &str, auth: AuthContext<'_>) -> Result<Option<String>, String> {
        self.policy.authorize(&auth)?;
        let out = handle_raw_jsonrpc(raw_json, &self.policy, &self.tx_guard, self.backend.as_ref());
        Ok(out.response_json)
    }

    /// Streamable HTTP (`2025-03-26`) endpoint handler for `POST`/`GET`/`DELETE /api/v2/mcp`.
    pub fn handle_http(
        &self,
        method: &str,
        body: &str,
        bearer_token: Option<&str>,
        session_id: Option<&str>,
        is_loopback: bool,
    ) -> McpHttpResponse {
        let auth = AuthContext::http(bearer_token, is_loopback);
        if let Err(msg) = self.policy.authorize(&auth) {
            return McpHttpResponse {
                status: 401,
                content_type: "application/json",
                body: make_error_json(&JsonValue::Null, JSONRPC_UNAUTHORIZED, &msg),
                session_id: None,
            };
        }

        match method {
            "POST" => {
                let out = handle_raw_jsonrpc(
                    body,
                    &self.policy,
                    &self.tx_guard,
                    self.backend.as_ref(),
                );
                let sid = if out.initialized {
                    Some(generate_session_id())
                } else {
                    session_id.map(|s| s.to_string())
                };
                match out.response_json {
                    Some(resp_json) => McpHttpResponse {
                        status: 200,
                        content_type: "application/json",
                        body: resp_json,
                        session_id: sid,
                    },
                    None => McpHttpResponse {
                        status: 202,
                        content_type: "application/json",
                        body: String::new(),
                        session_id: sid,
                    },
                }
            }
            "GET" => {
                let mut w = JsonWriter::with_capacity(256);
                w.begin_obj();
                w.kv_str("server", MCP_SERVER_NAME);
                w.kv_str("version", MCP_SERVER_VERSION);
                w.key_arr("protocolVersions");
                w.val_str(MCP_PROTOCOL_LATEST);
                w.val_str(MCP_PROTOCOL_COMPAT);
                w.end_arr();
                w.kv_u64("tool_count", ALL_TOOLS.len() as u64);
                w.kv_bool("read_enabled", self.policy.read_enabled);
                w.kv_bool("allow_writes", self.policy.allow_writes);
                w.kv_u64("tx_timeout_secs", self.policy.tx_timeout_secs);
                w.end_obj();
                McpHttpResponse {
                    status: 200,
                    content_type: "application/json",
                    body: w.into_string(),
                    session_id: session_id.map(|s| s.to_string()),
                }
            }
            "DELETE" => McpHttpResponse {
                status: 204,
                content_type: "application/json",
                body: String::new(),
                session_id: None,
            },
            _ => McpHttpResponse {
                status: 405,
                content_type: "application/json",
                body: r#"{"error":"Method Not Allowed; use POST, GET, or DELETE"}"#.to_string(),
                session_id: None,
            },
        }
    }

    /// Run newline-delimited JSON-RPC 2.0 MCP loop over arbitrary `BufRead` / `Write`
    /// (used for `zte-mcp stdio` local SSH piping and unit tests).
    pub fn serve_stdio<R: BufRead, W: Write>(&self, mut reader: R, mut writer: W) -> io::Result<()> {
        let mut line = String::with_capacity(1024);
        loop {
            line.clear();
            let n = reader.read_line(&mut line)?;
            if n == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let out = handle_raw_jsonrpc(
                trimmed,
                &self.policy,
                &self.tx_guard,
                self.backend.as_ref(),
            );
            if let Some(resp) = out.response_json {
                writer.write_all(resp.as_bytes())?;
                writer.write_all(b"\n")?;
                writer.flush()?;
            }
        }
        Ok(())
    }
}

fn generate_session_id() -> String {
    let seq = SESSION_SEQ.fetch_add(1, Ordering::Relaxed);
    let ts = libc_ffi::monotonic_ns();
    let pid = unsafe { libc_ffi::getpid() } as u64;
    format!("zwrt-mcp-{pid:x}-{ts:x}-{seq:x}")
}

/// Minimal embedded HTTP/1.1 Streamable MCP Server handle for `self-test` & live HTTP tests.
pub struct EmbeddedHttpMcpServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl EmbeddedHttpMcpServer {
    pub fn start(bind_addr: &str, server: Arc<McpServer>) -> io::Result<Self> {
        let listener = TcpListener::bind(bind_addr)?;
        let addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        let join = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, peer)) => {
                        let _ = handle_single_http_conn(stream, peer, &server);
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            addr,
            stop,
            join: Some(join),
        })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.addr);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for EmbeddedHttpMcpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.addr);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn handle_single_http_conn(
    mut stream: TcpStream,
    peer: SocketAddr,
    server: &McpServer,
) -> io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

    let mut reader = BufReader::new(stream.try_clone()?);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line)? == 0 {
        return Ok(());
    }
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 2 {
        return Ok(());
    }
    let method = parts[0];
    let path = parts[1];

    let mut content_len: usize = 0;
    let mut bearer: Option<String> = None;
    let mut session_id: Option<String> = None;
    let mut hdr_line = String::new();
    loop {
        hdr_line.clear();
        let n = reader.read_line(&mut hdr_line)?;
        if n == 0 || hdr_line == "\r\n" || hdr_line == "\n" {
            break;
        }
        if let Some((k, v)) = hdr_line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("content-length") {
                content_len = val.parse().unwrap_or(0).min(1024 * 1024);
            } else if key.eq_ignore_ascii_case("authorization") {
                if let Some(tok) = val
                    .strip_prefix("Bearer ")
                    .or_else(|| val.strip_prefix("bearer "))
                {
                    bearer = Some(tok.trim().to_string());
                }
            } else if key.eq_ignore_ascii_case("mcp-session-id") {
                session_id = Some(val.to_string());
            }
        }
    }

    let mut body_bytes = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut body_bytes)?;
    }
    let body = String::from_utf8_lossy(&body_bytes);

    let resp = if path == "/mcp" || path == "/api/v2/mcp" {
        server.handle_http(
            method,
            &body,
            bearer.as_deref(),
            session_id.as_deref(),
            peer.ip().is_loopback(),
        )
    } else {
        McpHttpResponse {
            status: 404,
            content_type: "application/json",
            body: r#"{"error":"Not Found"}"#.to_string(),
            session_id: None,
        }
    };

    let reason = match resp.status {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        _ => "Error",
    };
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        resp.status,
        reason,
        resp.content_type,
        resp.body.len()
    );
    if let Some(sid) = resp.session_id {
        head.push_str(&format!("Mcp-Session-Id: {sid}\r\n"));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    stream.write_all(resp.body.as_bytes())?;
    stream.flush()
}
