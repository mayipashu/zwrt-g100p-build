// SPDX-License-Identifier: GPL-2.0-only
//! ZTE ZX279133 Native PON v3.0 Orchestrator (LuCI <-> /etc/config/pon <-> /dev/zte-pon).
//!
//! Pure Rust rewrite of `/usr/sbin/zte-pon-mgr` using zero external crates (`std` + `zte-sys`).

pub mod bind;
pub mod domain;
pub mod hardware;
pub mod sys;
pub mod topology;
pub mod uci_store;

#[cfg(test)]
mod tests;

use crate::bind::{cmd_bind_bridge, cmd_bind_iptv, cmd_bind_wan, cmd_unbind_bridge};
use crate::hardware::{
    apply_pon, cmd_calibrate, cmd_collect_debug, cmd_events, cmd_hw_regs, cmd_register,
    cmd_status_json, cmd_sync_factory, dump_mtd_partition, emit_capabilities_json, find_pon_netdev,
    stop_pon,
};
use crate::sys::{MgrLock, SysCtx, APPLY_STATE_FILE, PONDCTL_BIN, POND_SOCK};
use crate::topology::cmd_bind_context;
use crate::uci_store::UciStore;
use std::io::{self, Write};
use std::path::Path;

const USAGE: &str = "Usage: zte-pon-mgr {boot|apply|reinit|stop|register|calibrate|sync-factory|backup-param|backup-calib|collect-debug|capture-omci|capture-omci-json|hw-regs|events|status-json|capabilities|l2br|l2br-json|bind-context|bind-wan|bind-iptv|bind-bridge|unbind-bridge|factory|ddm|datapath|mib|status}\n";

/// Strip C-style `argv[0]` when present (e.g. `"zte-pon-mgr"`, `"/usr/sbin/zte-pon-mgr"`, `"zte-core"`),
/// while also remaining compatible if a caller passes subcommand args directly.
pub fn strip_argv0(args: &[String]) -> &[String] {
    if let Some(first) = args.first() {
        let base = Path::new(first)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(first.as_str());
        if matches!(base, "zte-pon-mgr" | "zte-core") {
            return &args[1..];
        }
    }
    args
}

/// Public applet entrypoint invoked by `zte-core-bin` multi-call dispatcher (C-style `argv`).
pub fn main_zte_pon_mgr(args: &[String]) -> i32 {
    let ctx = SysCtx::from_env();
    let (rc, stdout, stderr) = dispatch(&ctx, args, false);
    if !stdout.is_empty() {
        let _ = io::stdout().write_all(stdout.as_bytes());
        let _ = io::stdout().flush();
    }
    if !stderr.is_empty() {
        let _ = io::stderr().write_all(stderr.as_bytes());
        let _ = io::stderr().flush();
    }
    rc
}

fn run_ponctl_delegate(ctx: &SysCtx, ponctl_args: &[&str], capture: bool) -> (i32, String, String) {
    let ponctl = ctx.ponctl_path();
    if capture {
        match ctx.run_capture(&ponctl, ponctl_args, &[]) {
            Ok(res) => res,
            Err(e) => (
                127,
                String::new(),
                format!("zte-pon-mgr: failed to execute {}: {e}\n", ponctl.display()),
            ),
        }
    } else {
        (ctx.run_passthrough(&ponctl, ponctl_args), String::new(), String::new())
    }
}

fn format_fail(msg: &str) -> (i32, String, String) {
    (1, String::new(), format!("zte-pon-mgr: {msg}\n"))
}

fn format_fail_bind(ctx: &SysCtx, uci: &mut UciStore<'_>, msg: &str) -> (i32, String, String) {
    uci.revert_staged();
    ctx.logger(Some("daemon.err"), msg);
    (1, String::new(), format!("{msg}\n"))
}

pub(crate) fn dispatch(ctx: &SysCtx, args: &[String], capture: bool) -> (i32, String, String) {
    let sub_args = strip_argv0(args);
    let cmd = sub_args.first().map(|s| s.as_str()).unwrap_or("status");
    let rest = if sub_args.len() > 1 {
        &sub_args[1..]
    } else {
        &[]
    };

    let mut uci = UciStore::new(ctx);

    match cmd {
        "boot" => match apply_pon(ctx, &mut uci, "boot", false, capture) {
            Ok(()) => (0, String::new(), String::new()),
            Err(e) => format_fail(&e),
        },
        "apply" => {
            let _ = ctx.write_text(APPLY_STATE_FILE, "pending\n");
            match apply_pon(ctx, &mut uci, "apply", false, capture) {
                Ok(()) => {
                    ctx.remove_file(APPLY_STATE_FILE);
                    (0, "{\"ok\":true}\n".to_string(), String::new())
                }
                Err(e) => {
                    // Security: no command output, config values or credentials in this marker.
                    let _ = ctx.write_text(APPLY_STATE_FILE, "failed\n");
                    ctx.logger(
                        Some("daemon.err"),
                        "PON configuration apply failed (exit 1)",
                    );
                    format_fail(&e)
                }
            }
        }
        "reinit" => match apply_pon(ctx, &mut uci, "reinit", true, capture) {
            Ok(()) => (0, "{\"ok\":true}\n".to_string(), String::new()),
            Err(e) => format_fail(&e),
        },
        "stop" => match MgrLock::acquire(ctx) {
            Ok(_lock) => {
                let pon_dev = find_pon_netdev(ctx, &uci);
                match stop_pon(ctx, pon_dev.as_deref()) {
                    Ok(()) => (0, "{\"ok\":true}\n".to_string(), String::new()),
                    Err(e) => format_fail(&e),
                }
            }
            Err(e) => format_fail(&e),
        },
        "register" => match cmd_register(ctx, &uci, capture) {
            Ok(out) => (0, out, String::new()),
            Err(e) => format_fail(&e),
        },
        "calibrate" => match cmd_calibrate(ctx) {
            Ok(out) => (0, out, String::new()),
            Err(e) => format_fail(&e),
        },
        "sync-factory" => match cmd_sync_factory(ctx, &mut uci) {
            Ok(out) => (0, out, String::new()),
            Err(e) => format_fail(&e),
        },
        "backup-param" => match dump_mtd_partition(ctx, "param", "/tmp/zte-pon-mtd-param.bin") {
            Ok(out) => (0, out, String::new()),
            Err(e) => format_fail(&e),
        },
        "backup-calib" => match dump_mtd_partition(ctx, "calib", "/tmp/zte-pon-mtd-calib.bin") {
            Ok(out) => (0, out, String::new()),
            Err(e) => format_fail(&e),
        },
        "collect-debug" => match cmd_collect_debug(ctx) {
            Ok(out) => (0, out, String::new()),
            Err(e) => format_fail(&e),
        },
        "capture-omci" => run_ponctl_delegate(ctx, &["omci-dump"], capture),
        "capture-omci-json" => run_ponctl_delegate(ctx, &["omci-dump", "--json"], capture),
        "hw-regs" => {
            let (rc, out) = cmd_hw_regs(ctx);
            (rc, out, String::new())
        }
        "events" => {
            if capture {
                let pondctl = ctx.resolve(PONDCTL_BIN);
                if ctx.is_socket(POND_SOCK) && SysCtx::is_executable_path(&pondctl) {
                    match ctx.run_capture(&pondctl, &["events", "--after", "0"], &[]) {
                        Ok(res) => res,
                        Err(e) => format_fail(&format!("failed to execute pondctl: {e}")),
                    }
                } else {
                    format_fail("zte-pond 事件服务不可用")
                }
            } else {
                match cmd_events(ctx) {
                    Ok(rc) => (rc, String::new(), String::new()),
                    Err(e) => format_fail(&e),
                }
            }
        }
        "status-json" => cmd_status_json(ctx, &uci),
        "capabilities" => (
            0,
            format!("{}\n", emit_capabilities_json(ctx, &uci)),
            String::new(),
        ),
        "factory" => run_ponctl_delegate(ctx, &["factory"], capture),
        "i2c" | "ddm" => run_ponctl_delegate(ctx, &["ddm"], capture),
        "status" | "dump" => run_ponctl_delegate(ctx, &["dump"], capture),
        "gemport" | "datapath" => run_ponctl_delegate(ctx, &["datapath"], capture),
        "mib" | "mib-dump" => run_ponctl_delegate(ctx, &["mib-dump"], capture),
        "l2br" => run_ponctl_delegate(ctx, &["l2br"], capture),
        "l2br-json" => run_ponctl_delegate(ctx, &["l2br-json"], capture),
        "fttr-status" => run_ponctl_delegate(ctx, &["fttr-status"], capture),
        "bind-context" => (0, cmd_bind_context(ctx, &uci), String::new()),
        "bind-wan" => match cmd_bind_wan(ctx, &mut uci, rest) {
            Ok(out) => (0, out, String::new()),
            Err(e) => format_fail_bind(ctx, &mut uci, &e),
        },
        "bind-iptv" => match cmd_bind_iptv(ctx, &mut uci, rest) {
            Ok(out) => (0, out, String::new()),
            Err(e) => format_fail_bind(ctx, &mut uci, &e),
        },
        "bind-bridge" => match cmd_bind_bridge(ctx, &mut uci, rest) {
            Ok(out) => (0, out, String::new()),
            Err(e) => format_fail_bind(ctx, &mut uci, &e),
        },
        "unbind-bridge" => match cmd_unbind_bridge(ctx, &mut uci, rest) {
            Ok(out) => (0, out, String::new()),
            Err(e) => format_fail_bind(ctx, &mut uci, &e),
        },
        _ => (1, String::new(), USAGE.to_string()),
    }
}
