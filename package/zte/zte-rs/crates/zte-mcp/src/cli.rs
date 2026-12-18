// SPDX-License-Identifier: GPL-2.0-only
//! CLI applet entrypoint for `zte-mcp` (`stdio`, `tools`, `self-test`).

use crate::backend::LiveSystemBackend;
use crate::json_parse::parse_json;
use crate::policy::McpSecurityPolicy;
use crate::server::{EmbeddedHttpMcpServer, McpServer};
use crate::tools::{write_tools_list_json, ToolKind, ALL_TOOLS};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi;

fn print_usage() {
    eprintln!(
        "Usage: zte-mcp <subcommand> [options]\n\
         Subcommands:\n\
         \x20 stdio [--config <path>] [--state-dir <dir>] [--allow-writes]  Run JSON-RPC 2.0 MCP over stdin/stdout (SSH piping)\n\
         \x20 tools [--json]                                                 List all 16 embedded MCP tools\n\
         \x20 self-test                                                      Run live loopback HTTP JSON-RPC + policy + tx self-test\n\
         \x20 --help                                                         Show this help"
    );
}

pub fn run_cli(args: &[String]) -> i32 {
    let mut start = 0usize;
    if let Some(first) = args.first() {
        let base = first.rsplit('/').next().unwrap_or(first.as_str());
        if base == "zte-mcp" || base == "zwrt-mcp" {
            start = 1;
        }
    }
    let slice = &args[start..];
    let Some(cmd) = slice.first().map(|s| s.as_str()) else {
        print_usage();
        return 2;
    };

    match cmd {
        "-h" | "--help" | "help" => {
            print_usage();
            0
        }
        "tools" => {
            let as_json = slice[1..].iter().any(|a| a == "--json");
            let policy = McpSecurityPolicy::load_from_config(None);
            if as_json {
                let mut w = JsonWriter::with_capacity(4096);
                write_tools_list_json(&mut w, &policy);
                println!("{}", w.as_str());
            } else {
                println!(
                    "ZWRT-OS 2.0 MCP Tools ({} total; allow_writes={}):",
                    ALL_TOOLS.len(),
                    policy.allow_writes
                );
                for t in ALL_TOOLS {
                    let tag = match t.kind {
                        ToolKind::Read => "READ ",
                        ToolKind::WriteMutating => "WRITE",
                        ToolKind::WriteConfirm => "TX-OK",
                        ToolKind::WriteRollback => "TX-RB",
                    };
                    println!("  [{tag}] {:<28} {}", t.name, t.title);
                }
            }
            0
        }
        "stdio" => {
            let mut cfg_path: Option<PathBuf> = None;
            let mut state_dir: Option<PathBuf> = None;
            let mut force_writes = false;
            let mut i = 1;
            while i < slice.len() {
                match slice[i].as_str() {
                    "--config" if i + 1 < slice.len() => {
                        cfg_path = Some(PathBuf::from(&slice[i + 1]));
                        i += 2;
                    }
                    "--state-dir" if i + 1 < slice.len() => {
                        state_dir = Some(PathBuf::from(&slice[i + 1]));
                        i += 2;
                    }
                    "--allow-writes" => {
                        force_writes = true;
                        i += 1;
                    }
                    _ => i += 1,
                }
            }
            let mut policy = McpSecurityPolicy::load_from_config(cfg_path.as_deref());
            if let Some(sd) = state_dir {
                policy.state_dir = sd;
            }
            if force_writes {
                policy.allow_writes = true;
            }
            let backend = LiveSystemBackend::with_paths(None, policy.state_dir.clone());
            let server = McpServer::new(policy, Box::new(backend));
            let stdin = io::stdin();
            let stdout = io::stdout();
            match server.serve_stdio(stdin.lock(), stdout.lock()) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("zte-mcp stdio error: {e}");
                    1
                }
            }
        }
        "self-test" => run_self_test(),
        other => {
            eprintln!("zte-mcp: unknown subcommand '{other}'");
            print_usage();
            2
        }
    }
}

fn http_post_json(
    addr: std::net::SocketAddr,
    body: &str,
    bearer: Option<&str>,
) -> io::Result<(u16, String)> {
    let mut stream = TcpStream::connect(addr)?;
    let mut req = format!(
        "POST /api/v2/mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()?;

    let mut resp = String::new();
    stream.read_to_string(&mut resp)?;
    let status = resp
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let payload = resp
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    Ok((status, payload))
}

pub fn run_self_test() -> i32 {
    let tmp_dir = std::env::temp_dir().join(format!(
        "zte-mcp-selftest-{}-{}",
        unsafe { libc_ffi::getpid() },
        libc_ffi::monotonic_ns()
    ));
    let _ = std::fs::create_dir_all(&tmp_dir);

    let mut policy = McpSecurityPolicy {
        read_enabled: true,
        allow_writes: true,
        bearer_tokens: vec!["selftest-secret-token".to_string()],
        require_bearer: true,
        allow_loopback_noauth: false,
        tx_timeout_secs: 60,
        state_dir: tmp_dir.clone(),
    };
    let backend = LiveSystemBackend::with_paths(Some(tmp_dir.clone()), tmp_dir.clone());
    let server = Arc::new(McpServer::new(policy.clone(), Box::new(backend)));
    let http = match EmbeddedHttpMcpServer::start("127.0.0.1:0", Arc::clone(&server)) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("self-test: bind failed: {e}");
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return 1;
        }
    };
    let addr = http.addr();

    let res = (|| -> Result<(), String> {
        // 1. Missing Bearer token must be rejected with 401
        let (st_unauth, _) = http_post_json(
            addr,
            r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
            None,
        )
        .map_err(|e| e.to_string())?;
        if st_unauth != 401 {
            return Err(format!("expected 401 without token, got {st_unauth}"));
        }

        // 2. initialize with valid Bearer token
        let tok = Some("selftest-secret-token");
        let (st_init, body_init) = http_post_json(
            addr,
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}"#,
            tok,
        )
        .map_err(|e| e.to_string())?;
        if st_init != 200 || !body_init.contains("zwrt-mcp") {
            return Err(format!("initialize failed: {st_init} {body_init}"));
        }

        // 3. tools/list returns all 16 tools
        let (st_list, body_list) = http_post_json(
            addr,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            tok,
        )
        .map_err(|e| e.to_string())?;
        let parsed_list = parse_json(&body_list).map_err(|e| e.to_string())?;
        let count = parsed_list
            .get("result")
            .and_then(|r| r.get("tools"))
            .and_then(|t| t.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        if st_list != 200 || count != 16 {
            return Err(format!("expected 16 tools, got status={st_list} count={count}"));
        }

        // 4. Write tool stages tx_id + confirm_transaction succeeds
        let (st_w, body_w) = http_post_json(
            addr,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"apply_intent_policy","arguments":{"intent":"esports"}}}"#,
            tok,
        )
        .map_err(|e| e.to_string())?;
        let parsed_w = parse_json(&body_w).map_err(|e| e.to_string())?;
        let inner_text = parsed_w
            .get("result")
            .and_then(|r| r.get("content"))
            .and_then(|c| c.as_array())
            .and_then(|a| a.first())
            .and_then(|o| o.get_str("text"))
            .ok_or("missing tool content text")?;
        let inner_json = parse_json(inner_text).map_err(|e| e.to_string())?;
        let tx_id = inner_json
            .get_str("tx_id")
            .ok_or("missing tx_id from write tool")?;
        if st_w != 200 || !tx_id.starts_with("tx-") {
            return Err(format!("write tool did not return tx_id: {body_w}"));
        }

        let confirm_req = format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"confirm_transaction","arguments":{{"tx_id":"{tx_id}"}}}}}}"#
        );
        let (st_c, body_c) = http_post_json(addr, &confirm_req, tok).map_err(|e| e.to_string())?;
        if st_c != 200 || !body_c.contains("confirmed") {
            return Err(format!("confirm_transaction failed: {st_c} {body_c}"));
        }

        // 5. Verify read-only default blocks writes
        policy.allow_writes = false;
        let ro_backend = LiveSystemBackend::with_paths(Some(tmp_dir.clone()), tmp_dir.clone());
        let ro_server = McpServer::new(policy, Box::new(ro_backend));
        let ro_resp = ro_server.handle_http(
            "POST",
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"apply_intent_policy","arguments":{"intent":"esports"}}}"#,
            tok,
            None,
            true,
        );
        if !ro_resp.body.contains("\"isError\":true") {
            return Err(format!("read-only mode failed to block write: {}", ro_resp.body));
        }

        Ok(())
    })();

    http.stop();
    let _ = std::fs::remove_dir_all(&tmp_dir);

    match res {
        Ok(()) => {
            println!("zte-mcp self-test: PASS (auth=401/200, protocol=2025-03-26, tools=16, tx=stage+confirm, ro-guard=ok)");
            0
        }
        Err(e) => {
            eprintln!("zte-mcp self-test: FAIL: {e}");
            1
        }
    }
}
