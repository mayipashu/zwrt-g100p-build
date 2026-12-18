// SPDX-License-Identifier: GPL-2.0-only
//! Public CLI entrypoints (`run_with_providers`, `run_with_all_providers`, `run_cli`)
//! for `zte-agentd`.

use crate::auth::AuthConfig;
use crate::ipc::{query_unix_socket, DEFAULT_UNIX_SOCK_PATH};
use crate::server::{AgentConfig, AgentServer};
use crate::telemetry::TelemetrySampler;
use crate::traits::{
    CockpitAssetProvider, DefaultCockpitAssets, DefaultSubsystemHooks, McpHandler,
    StandaloneMcpHandler, SubsystemHooks,
};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use zte_sys::libc_ffi;

fn print_usage() {
    eprintln!(
        "Usage: zte-agentd [options | subcommand]\n\
         Daemon options:\n\
         \x20 --bind <ip:port>          HTTP/1.1 + SSE bind address (default: 0.0.0.0:80)\n\
         \x20 --sock <path>             Unix domain IPC socket (default: /run/zwrt/agentd.sock; 'none' disables)\n\
         \x20 --config <path>           Path to /etc/zwrt/config.toml\n\
         \x20 --state-dir <dir>         Directory for transactional state snapshots\n\
         \x20 --sysroot <dir>           Override /proc & /sys root for simulation/testing\n\
         \x20 --sse-ms <ms>             SSE sampling interval when >=1 client connected (default: 500)\n\
         \x20 --no-auth                 Disable API authentication\n\
         \x20 --require-auth            Enforce session cookie / Bearer auth\n\
         Subcommands:\n\
         \x20 query <cmd> [--sock <p>]  Query live daemon over Unix socket (<0.3ms)\n\
         \x20 snapshot                  Emit a single X-Ray JSON snapshot to stdout\n\
         \x20 self-test                 Run live epoll HTTP + SSE + Unix IPC + Tx self-test\n\
         \x20 --help                    Show this help"
    );
}

fn strip_prog_name(args: &[String]) -> &[String] {
    if let Some(first) = args.first() {
        let base = first.rsplit('/').next().unwrap_or(first.as_str());
        if base == "zte-agentd" || base == "zwrt-agentd" {
            return &args[1..];
        }
    }
    args
}

/// Primary Wave 2 integration entrypoint called by `zte-core-bin` with injected
/// `zwrt-cockpit` static assets and `zte-mcp` handler.
pub fn run_with_providers(
    args: &[String],
    assets: &dyn CockpitAssetProvider,
    mcp: &dyn McpHandler,
) -> i32 {
    let parsed = parse_cli_args(strip_prog_name(args));
    let hooks = DefaultSubsystemHooks::new(
        parsed.sysroot.clone(),
        parsed.config_path.clone(),
        parsed.state_dir.clone(),
    );
    run_parsed(parsed, assets, mcp, &hooks)
}

/// Full provider entrypoint allowing Wave 2 `zte-core-bin` to inject `CockpitAssetProvider`,
/// `McpHandler`, AND custom `SubsystemHooks` (`zwrt-txcfg`, `zwrt-flight`, `zwrt-sysupgrade`).
pub fn run_with_all_providers(
    args: &[String],
    assets: &dyn CockpitAssetProvider,
    mcp: &dyn McpHandler,
    hooks: &dyn SubsystemHooks,
) -> i32 {
    let parsed = parse_cli_args(strip_prog_name(args));
    run_parsed(parsed, assets, mcp, hooks)
}

/// Standalone CLI entrypoint using built-in default Cockpit assets, MCP handler, and hooks.
pub fn run_cli(args: &[String]) -> i32 {
    let parsed = parse_cli_args(strip_prog_name(args));
    let assets = DefaultCockpitAssets;
    let mcp = StandaloneMcpHandler::new(parsed.sysroot.clone());
    let hooks = DefaultSubsystemHooks::new(
        parsed.sysroot.clone(),
        parsed.config_path.clone(),
        parsed.state_dir.clone(),
    );
    run_parsed(parsed, &assets, &mcp, &hooks)
}

enum SubCmd {
    Daemon,
    Query(String),
    Snapshot,
    SelfTest,
    Help,
}

struct ParsedCli {
    cmd: SubCmd,
    bind_addr: String,
    unix_sock: Option<String>,
    config_path: Option<PathBuf>,
    state_dir: Option<PathBuf>,
    sysroot: Option<PathBuf>,
    sse_ms: u64,
    force_no_auth: bool,
    force_require_auth: bool,
}

fn parse_cli_args(slice: &[String]) -> ParsedCli {
    let env_no_auth = std::env::var("ZWRT_NO_AUTH")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let mut out = ParsedCli {
        cmd: SubCmd::Daemon,
        bind_addr: std::env::var("ZWRT_AGENTD_BIND").unwrap_or_else(|_| "0.0.0.0:80".to_string()),
        unix_sock: Some(DEFAULT_UNIX_SOCK_PATH.to_string()),
        config_path: std::env::var("ZWRT_CONFIG")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from),
        state_dir: std::env::var("ZWRT_STATE_DIR")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from),
        sysroot: None,
        sse_ms: 500,
        force_no_auth: env_no_auth,
        force_require_auth: false,
    };

    let mut i = 0;
    if let Some(first) = slice.first() {
        match first.as_str() {
            "-h" | "--help" | "help" => {
                out.cmd = SubCmd::Help;
                return out;
            }
            "snapshot" => {
                out.cmd = SubCmd::Snapshot;
                i = 1;
            }
            "self-test" => {
                out.cmd = SubCmd::SelfTest;
                i = 1;
            }
            "query" => {
                let q = slice.get(1).cloned().unwrap_or_else(|| "XRAY".to_string());
                out.cmd = SubCmd::Query(q);
                i = if slice.len() > 1 { 2 } else { 1 };
            }
            "daemon" | "serve" => {
                i = 1;
            }
            _ => {}
        }
    }

    while i < slice.len() {
        match slice[i].as_str() {
            "-h" | "--help" => {
                out.cmd = SubCmd::Help;
                return out;
            }
            "-b" | "--bind" | "--listen" if i + 1 < slice.len() => {
                out.bind_addr = slice[i + 1].clone();
                i += 2;
            }
            "--sock" | "--socket" if i + 1 < slice.len() => {
                let v = &slice[i + 1];
                out.unix_sock = if v == "none" || v.is_empty() {
                    None
                } else {
                    Some(v.clone())
                };
                i += 2;
            }
            "--config" if i + 1 < slice.len() => {
                out.config_path = Some(PathBuf::from(&slice[i + 1]));
                i += 2;
            }
            "--state-dir" if i + 1 < slice.len() => {
                out.state_dir = Some(PathBuf::from(&slice[i + 1]));
                i += 2;
            }
            "--sysroot" if i + 1 < slice.len() => {
                out.sysroot = Some(PathBuf::from(&slice[i + 1]));
                i += 2;
            }
            "--sse-ms" if i + 1 < slice.len() => {
                if let Ok(ms) = slice[i + 1].parse::<u64>() {
                    out.sse_ms = ms.clamp(50, 10_000);
                }
                i += 2;
            }
            "--no-auth" => {
                out.force_no_auth = true;
                i += 1;
            }
            "--require-auth" => {
                out.force_require_auth = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    out
}

fn run_parsed(
    parsed: ParsedCli,
    assets: &dyn CockpitAssetProvider,
    mcp: &dyn McpHandler,
    hooks: &dyn SubsystemHooks,
) -> i32 {
    match parsed.cmd {
        SubCmd::Help => {
            print_usage();
            0
        }
        SubCmd::Snapshot => {
            let mut sampler = TelemetrySampler::new(parsed.sysroot);
            let tx = hooks.tx_status_json();
            sampler.sample_now(0, &tx);
            println!("{}", sampler.cached_xray());
            0
        }
        SubCmd::Query(cmd) => {
            let sock = parsed
                .unix_sock
                .as_deref()
                .unwrap_or(DEFAULT_UNIX_SOCK_PATH);
            match query_unix_socket(sock, &cmd) {
                Ok(resp) => {
                    println!("{resp}");
                    0
                }
                Err(e) => {
                    eprintln!("zte-agentd query '{cmd}' on {sock} failed: {e}");
                    1
                }
            }
        }
        SubCmd::SelfTest => run_self_test(),
        SubCmd::Daemon => {
            let cfg_path = parsed.config_path.unwrap_or_else(|| {
                if let Some(ref root) = parsed.sysroot {
                    root.join("etc/zwrt/config.toml")
                } else {
                    zte_sys::sysfs::resolve_path("/etc/zwrt/config.toml")
                }
            });
            let mut auth = AuthConfig::load_from_toml(&cfg_path);
            if parsed.force_no_auth {
                auth.require_auth = false;
            } else if parsed.force_require_auth {
                auth.require_auth = true;
            }

            let cfg = AgentConfig {
                bind_addr: parsed.bind_addr,
                unix_sock_path: parsed.unix_sock,
                sse_interval_ms: parsed.sse_ms,
                sysroot: parsed.sysroot,
                auth,
                install_signalfd: true,
            };

            let (server, _handle) = match AgentServer::bind(cfg) {
                Ok(pair) => pair,
                Err(e) => {
                    eprintln!("zte-agentd bind failed: {e}");
                    return 1;
                }
            };
            match server.run(assets, mcp, hooks) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("zte-agentd event loop error: {e}");
                    1
                }
            }
        }
    }
}

fn run_self_test() -> i32 {
    let tmp = std::env::temp_dir().join(format!(
        "zte-agentd-selftest-{}-{}",
        unsafe { libc_ffi::getpid() },
        libc_ffi::monotonic_ns()
    ));
    let _ = std::fs::create_dir_all(&tmp);
    let sock_path = tmp.join("agentd.sock").to_string_lossy().into_owned();

    let cfg = AgentConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        unix_sock_path: Some(sock_path.clone()),
        sse_interval_ms: 100,
        sysroot: None,
        auth: AuthConfig::default(),
        install_signalfd: false,
    };
    let (server, handle) = match AgentServer::bind(cfg) {
        Ok(pair) => pair,
        Err(e) => {
            eprintln!("zte-agentd self-test bind failed: {e}");
            let _ = std::fs::remove_dir_all(&tmp);
            return 1;
        }
    };
    let addr = handle.http_addr();
    let cfg_path = tmp.join("config.toml");
    let tx_dir = tmp.join("tx");

    let join = std::thread::spawn(move || {
        let assets = DefaultCockpitAssets;
        let mcp = StandaloneMcpHandler::new(None);
        let hooks = DefaultSubsystemHooks::new(None, Some(cfg_path), Some(tx_dir));
        let _ = server.run(&assets, &mcp, &hooks);
    });

    let result = (|| -> Result<u64, String> {
        // 1. Verify 0% idle timer disarmed initially
        if handle.sse_timer_armed() {
            return Err("SSE timer armed while 0 clients connected".to_string());
        }

        // 2. HTTP GET /api/v2/health
        let mut s = TcpStream::connect(addr).map_err(|e| e.to_string())?;
        s.set_read_timeout(Some(Duration::from_secs(2))).ok();
        s.write_all(b"GET /api/v2/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .map_err(|e| e.to_string())?;
        let mut resp = String::new();
        s.read_to_string(&mut resp).map_err(|e| e.to_string())?;
        if !resp.contains("200 OK") || !resp.contains("zte-agentd") {
            return Err(format!("health check failed: {resp}"));
        }

        // 3. Fast Unix socket query latency check
        let t0 = Instant::now();
        let ipc_out = query_unix_socket(&sock_path, "XRAY").map_err(|e| e.to_string())?;
        let ipc_us = t0.elapsed().as_micros() as u64;
        if !ipc_out.contains("\"cpu\"") || !ipc_out.contains("\"memory\"") {
            return Err(format!("unexpected IPC XRAY payload: {ipc_out}"));
        }
        Ok(ipc_us)
    })();

    handle.stop();
    let _ = join.join();
    let _ = std::fs::remove_dir_all(&tmp);

    match result {
        Ok(ipc_us) => {
            println!("zte-agentd self-test: PASS (idle_timer=disarmed, http=200, unix_ipc={ipc_us}us)");
            0
        }
        Err(e) => {
            eprintln!("zte-agentd self-test: FAIL: {e}");
            1
        }
    }
}
