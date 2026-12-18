// SPDX-License-Identifier: GPL-2.0-only
//! ZTE Dedicated IPTV v2 Orchestrator (`zte-iptv-ctl`).
//!
//! Coordinates:
//!   1. Channel & Bridge (`ipoe_wan_only` / `ipoe_route` / `ipoe_bridge` + reversible `br-lan` port binding)
//!   2. Pure-fw4 Multicast Proxy (`zte-iptv-omcproxy`)
//!   3. Dual-Engine Unicast Hub (`zte-iptv-msd`)

pub mod apply;
pub mod domain;
pub mod status;
pub mod sys_ops;

use zte_sys::json::JsonWriter;

use crate::ctl::apply::{
    apply_config, apply_msd_service, apply_omc_service, reload_companion_daemons, renew_ipoe_wan,
    stop_msd_service, stop_omc_service, teardown_and_restore,
};
use crate::ctl::status::build_status_json;
use crate::ctl::sys_ops::{
    build_current_opt60_hex, ensure_uci_config_section, log_err, uci_get_or, uci_set, FlockGuard,
};
use crate::net_ffi::strip_applet_argv0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CtlCommand {
    Status,
    PreviewOpt60,
    Boot,
    Apply,
    Disable,
    Renew,
    ApplyOmc,
    StopOmc,
    ApplyMsd,
    StopMsd,
    DisableAll,
}

pub fn parse_ctl_command(args: &[String]) -> Result<CtlCommand, String> {
    let (_prog, rest) = strip_applet_argv0(args, "zte-iptv-ctl");
    let cmd = rest.first().map(|s| s.as_str()).unwrap_or("status");
    match cmd {
        "status" => Ok(CtlCommand::Status),
        "preview-opt60" => Ok(CtlCommand::PreviewOpt60),
        "boot" => Ok(CtlCommand::Boot),
        "apply" => Ok(CtlCommand::Apply),
        "disable" | "stop" => Ok(CtlCommand::Disable),
        "renew" => Ok(CtlCommand::Renew),
        "apply-omc" => Ok(CtlCommand::ApplyOmc),
        "stop-omc" => Ok(CtlCommand::StopOmc),
        "apply-msd" => Ok(CtlCommand::ApplyMsd),
        "stop-msd" => Ok(CtlCommand::StopMsd),
        "disable-all" => Ok(CtlCommand::DisableAll),
        other => Err(other.to_string()),
    }
}

pub fn format_error_json(msg: &str) -> String {
    let mut w = JsonWriter::with_capacity(msg.len() + 32);
    w.begin_obj();
    w.kv_bool("ok", false);
    w.kv_str("error", msg);
    w.end_obj();
    w.into_string()
}

pub fn format_apply_json(action: &str, restored_ports: &[String]) -> String {
    let mut w = JsonWriter::with_capacity(128);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("action", action);
    w.key_arr("restored_ports");
    for p in restored_ports {
        w.val_str(p);
    }
    w.end_arr();
    w.end_obj();
    w.into_string()
}

pub fn format_restored_json(restored_ports: &[String]) -> String {
    let mut w = JsonWriter::with_capacity(96);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.key_arr("restored_ports");
    for p in restored_ports {
        w.val_str(p);
    }
    w.end_arr();
    w.end_obj();
    w.into_string()
}

pub fn format_preview_opt60_json(hex: &str) -> String {
    let mut w = JsonWriter::with_capacity(hex.len() + 32);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("opt60_hex", hex);
    w.end_obj();
    w.into_string()
}

fn fail_json(msg: &str) -> i32 {
    log_err(msg);
    println!("{}", format_error_json(msg));
    1
}

pub fn main_zte_iptv_ctl(args: &[String]) -> i32 {
    let cmd = match parse_ctl_command(args) {
        Ok(c) => c,
        Err(_) => {
            eprintln!(
                "Usage: zte-iptv-ctl {{status|apply|disable|renew|apply-omc|stop-omc|apply-msd|stop-msd|disable-all|boot|preview-opt60}}"
            );
            return 1;
        }
    };

    match cmd {
        CtlCommand::Status => {
            println!("{}", build_status_json());
            0
        }
        CtlCommand::PreviewOpt60 => {
            let hex = build_current_opt60_hex().ok().flatten().unwrap_or_default();
            println!("{}", format_preview_opt60_json(&hex));
            0
        }
        CtlCommand::Boot => {
            let _lock = match FlockGuard::acquire() {
                Ok(g) => g,
                Err(e) => return fail_json(&e),
            };
            if uci_get_or("zte_iptv.main.enabled", "0") == "1" {
                if let Err(e) = apply_config(true) {
                    return fail_json(&e);
                }
            }
            reload_companion_daemons();
            0
        }
        CtlCommand::Apply => {
            let _lock = match FlockGuard::acquire() {
                Ok(g) => g,
                Err(e) => return fail_json(&e),
            };
            match apply_config(false) {
                Ok(res) => {
                    println!("{}", format_apply_json(&res.action, &res.restored_ports));
                    0
                }
                Err(e) => fail_json(&e),
            }
        }
        CtlCommand::Disable => {
            let _lock = match FlockGuard::acquire() {
                Ok(g) => g,
                Err(e) => return fail_json(&e),
            };
            ensure_uci_config_section("zte_iptv", "main", "iptv");
            let _ = uci_set("zte_iptv.main.enabled=0");
            let restored = teardown_and_restore();
            println!("{}", format_restored_json(&restored));
            0
        }
        CtlCommand::Renew => {
            let _lock = match FlockGuard::acquire() {
                Ok(g) => g,
                Err(e) => return fail_json(&e),
            };
            renew_ipoe_wan();
            println!(r#"{{"ok":true}}"#);
            0
        }
        CtlCommand::ApplyOmc => {
            let _lock = match FlockGuard::acquire() {
                Ok(g) => g,
                Err(e) => return fail_json(&e),
            };
            match apply_omc_service() {
                Ok(()) => {
                    println!(r#"{{"ok":true}}"#);
                    0
                }
                Err(e) => fail_json(&e),
            }
        }
        CtlCommand::StopOmc => {
            let _lock = match FlockGuard::acquire() {
                Ok(g) => g,
                Err(e) => return fail_json(&e),
            };
            stop_omc_service();
            println!(r#"{{"ok":true}}"#);
            0
        }
        CtlCommand::ApplyMsd => {
            let _lock = match FlockGuard::acquire() {
                Ok(g) => g,
                Err(e) => return fail_json(&e),
            };
            match apply_msd_service() {
                Ok(()) => {
                    println!(r#"{{"ok":true}}"#);
                    0
                }
                Err(e) => fail_json(&e),
            }
        }
        CtlCommand::StopMsd => {
            let _lock = match FlockGuard::acquire() {
                Ok(g) => g,
                Err(e) => return fail_json(&e),
            };
            stop_msd_service();
            println!(r#"{{"ok":true}}"#);
            0
        }
        CtlCommand::DisableAll => {
            let _lock = match FlockGuard::acquire() {
                Ok(g) => g,
                Err(e) => return fail_json(&e),
            };
            stop_msd_service();
            stop_omc_service();
            ensure_uci_config_section("zte_iptv", "main", "iptv");
            let _ = uci_set("zte_iptv.main.enabled=0");
            let restored = teardown_and_restore();
            println!("{}", format_restored_json(&restored));
            0
        }
    }
}
