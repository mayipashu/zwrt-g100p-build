// SPDX-License-Identifier: GPL-2.0-only
//! Fast Unix Domain Socket IPC (`/run/zwrt/agentd.sock`) handler & client
//! allowing CLI applets to query live snapshots in < 0.3 ms.

use crate::telemetry::TelemetrySampler;
use crate::traits::{McpHandler, McpHttpRequest, SubsystemHooks};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi;

pub const DEFAULT_UNIX_SOCK_PATH: &str = "/run/zwrt/agentd.sock";

/// Dispatches a single line command arriving on `/run/zwrt/agentd.sock`.
pub fn dispatch_ipc_command(
    raw_line: &str,
    sse_clients: usize,
    sse_timer_armed: bool,
    daemon_start_ms: u64,
    sampler: &mut TelemetrySampler,
    mcp: &dyn McpHandler,
    hooks: &dyn SubsystemHooks,
) -> String {
    let line = raw_line.trim();
    if line.is_empty() {
        return r#"{"ok":false,"error":"empty command"}"#.to_string();
    }

    // Allow `MCP <json-rpc>` direct forwarding over local Unix socket
    if let Some(rest) = line
        .strip_prefix("MCP ")
        .or_else(|| line.strip_prefix("mcp "))
    {
        let resp = mcp.handle_mcp(&McpHttpRequest {
            method: "POST",
            body: rest.trim(),
            bearer_token: None,
            session_id: None,
            is_loopback: true,
        });
        return if resp.body.is_empty() {
            r#"{"ok":true,"status":202}"#.to_string()
        } else {
            resp.body
        };
    }

    // Normalize optional `GET /...` prefix
    let normalized = line
        .strip_prefix("GET ")
        .or_else(|| line.strip_prefix("get "))
        .unwrap_or(line)
        .trim()
        .trim_start_matches("/api/v2/")
        .trim_start_matches('/');

    match normalized.to_ascii_uppercase().as_str() {
        "PING" => r#"{"ok":true,"pong":true}"#.to_string(),
        "XRAY" => {
            let tx_json = hooks.tx_status_json();
            // Return cached snapshot if <= 500ms fresh (sub-0.3ms response!), else sample on demand
            let (snap, _) = sampler.get_or_sample(500, sse_clients, &tx_json);
            snap.to_string()
        }
        "HEALTH" => {
            let uptime_s = libc_ffi::monotonic_ms().saturating_sub(daemon_start_ms) / 1000;
            let mut w = JsonWriter::with_capacity(224);
            w.begin_obj();
            w.kv_bool("ok", true);
            w.kv_str("service", "zte-agentd");
            w.kv_str("version", "2.0.0");
            w.kv_u64("uptime_s", uptime_s);
            w.kv_u64("sse_clients", sse_clients as u64);
            w.kv_bool("sse_timer_armed", sse_timer_armed);
            w.kv_bool("idle_mode", sse_clients == 0);
            w.kv_u64("rss_kb", sampler.current_rss_kb());
            w.end_obj();
            w.into_string()
        }
        "MEMORY" => sampler.sample_memory_json(),
        "CONFIG" => hooks
            .get_config()
            .unwrap_or_else(|e| format!(r#"{{"ok":false,"error":"{e}"}}"#)),
        "FLIGHT" => hooks.get_flight(),
        "MESH" => hooks.get_mesh(),
        "FTTR" => hooks.get_fttr(),
        "SANDBOX" => hooks.get_sandbox(),
        "TX_STATUS" | "TX" => hooks.tx_status_json(),
        "DIAG" => hooks.export_diag(),
        other => format!(
            r#"{{"ok":false,"error":"unknown IPC command '{}' (expected XRAY|HEALTH|MEMORY|CONFIG|FLIGHT|MESH|FTTR|SANDBOX|TX_STATUS|PING|MCP)"}}"#,
            other
        ),
    }
}

/// Fast synchronous client helper querying `zte-agentd`'s Unix domain socket.
pub fn query_unix_socket(sock_path: &str, cmd: &str) -> io::Result<String> {
    let mut stream = UnixStream::connect(sock_path)?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    stream.write_all(cmd.trim().as_bytes())?;
    stream.write_all(b"\n")?;
    stream.flush()?;

    let mut reader = BufReader::new(stream);
    let mut line = String::with_capacity(4096);
    reader.read_line(&mut line)?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}
