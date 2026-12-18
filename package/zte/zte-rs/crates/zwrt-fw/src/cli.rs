// SPDX-License-Identifier: GPL-2.0-only
//! CLI entrypoint for `zwrt-fw`:
//! `render`, `apply`, `reload`, `status`, `quarantine`, `unquarantine`, `--dry-run`, `--render`, `--json`.

use std::path::PathBuf;
use zte_sys::json::JsonWriter;

use crate::config::FirewallConfig;
use crate::discover::discover_flowtable_devices;
use crate::runtime::{apply_firewall, quarantine_addr, query_live_status, unquarantine_addr};

const USAGE: &str = "\
Usage: zwrt-fw <command> [options]

Commands:
  render        Compile and print validated nftables ruleset (`table inet zwrt`)
  apply         Compile and atomically apply ruleset via `nft -f -`
  reload        Re-discover active LAN/WAN/Wi-Fi 7 devices and atomically reload ruleset
  status        Show live nftables flowtable, fullcone, quarantine sets, and rule counters
  quarantine    Dynamically add an IPv4/IPv6 address or CIDR to @quarantine_v4/@quarantine_v6
  unquarantine  Dynamically remove an IPv4/IPv6 address or CIDR from @quarantine_v4/@quarantine_v6

Options:
  --config <path>     Load declarative config from specified TOML file
  --dry-run           Validate and render without invoking live nft changes
  --render            Print rendered nftables ruleset text
  --timeout <secs>    Quarantine element TTL in seconds (default: 600)
  --reason <text>     Quarantine reason tag (default: manual)
  --json              Emit structured JSON output
  -h, --help          Show this help text";

/// Unified applet entrypoint (`args[0]` = argv[0], `args[1..]` = subcommand & flags).
pub fn run_cli(args: &[String]) -> i32 {
    let mut subcmd: Option<&str> = None;
    let mut positionals: Vec<&str> = Vec::new();
    let mut config_path: Option<PathBuf> = None;
    let mut dry_run = false;
    let mut force_render = false;
    let mut json_mode = false;
    let mut timeout_secs: u64 = 600;
    let mut reason = "manual".to_string();

    let mut i = 1usize;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-h" | "--help" | "help" => {
                println!("{USAGE}");
                return 0;
            }
            "--dry-run" => dry_run = true,
            "--render" => force_render = true,
            "--json" => json_mode = true,
            "--config" | "-c" => {
                i += 1;
                if i >= args.len() {
                    return print_error(json_mode, "missing value for --config");
                }
                config_path = Some(PathBuf::from(&args[i]));
            }
            "--timeout" | "-t" => {
                i += 1;
                if i >= args.len() {
                    return print_error(json_mode, "missing value for --timeout");
                }
                match args[i].parse::<u64>() {
                    Ok(v) => timeout_secs = v,
                    Err(_) => return print_error(json_mode, "invalid --timeout value"),
                }
            }
            "--reason" | "-r" => {
                i += 1;
                if i >= args.len() {
                    return print_error(json_mode, "missing value for --reason");
                }
                reason = args[i].clone();
            }
            other if other.starts_with('-') => {
                return print_error(json_mode, &format!("unknown option '{other}'"));
            }
            other => {
                if subcmd.is_none() {
                    subcmd = Some(other);
                } else {
                    positionals.push(other);
                }
            }
        }
        i += 1;
    }

    let cmd = match subcmd {
        Some(c) => c,
        None if force_render => "render",
        None => {
            println!("{USAGE}");
            return 0;
        }
    };

    let cfg = match FirewallConfig::load(config_path.as_deref()) {
        Ok(c) => c,
        Err(e) => return print_error(json_mode, &e),
    };

    match cmd {
        "render" => {
            match apply_firewall(&cfg, true, false) {
                Ok(rep) => {
                    if json_mode {
                        let mut w = JsonWriter::with_capacity(rep.ruleset.len() + 256);
                        w.begin_obj();
                        w.kv_bool("ok", true);
                        w.kv_str("table", &cfg.table_name);
                        w.kv_bool("hw_offload", rep.hw_offload_active);
                        w.kv_bool("fullcone", rep.fullcone_active);
                        w.key_arr("flowtable_devices");
                        for d in &rep.active_devices {
                            w.val_str(d);
                        }
                        w.end_arr();
                        w.kv_str("ruleset", &rep.ruleset);
                        w.end_obj();
                        println!("{}", w.as_str());
                    } else {
                        print!("{}", rep.ruleset);
                    }
                    0
                }
                Err(e) => print_error(json_mode, &e),
            }
        }
        "apply" | "reload" => {
            let probe = !dry_run;
            match apply_firewall(&cfg, dry_run, probe) {
                Ok(rep) => {
                    if force_render && !json_mode {
                        print!("{}", rep.ruleset);
                    } else if json_mode {
                        let mut w = JsonWriter::with_capacity(512);
                        rep.write_json(&mut w);
                        println!("{}", w.as_str());
                    } else {
                        let action = if dry_run { "validated (dry-run)" } else { "applied" };
                        println!(
                            "zwrt-fw: {action} table inet {} (hw_offload={}, fullcone={}, devices=[{}])",
                            cfg.table_name,
                            rep.hw_offload_active,
                            rep.fullcone_active,
                            rep.active_devices.join(", ")
                        );
                        for warn in &rep.warnings {
                            eprintln!("zwrt-fw: warning: {warn}");
                        }
                    }
                    0
                }
                Err(e) => print_error(json_mode, &e),
            }
        }
        "status" => {
            let discovered = discover_flowtable_devices(&cfg);
            let live = query_live_status(&cfg.table_name);
            match live {
                Ok(st) => {
                    if json_mode {
                        let mut w = JsonWriter::with_capacity(1024);
                        w.begin_obj();
                        w.kv_bool("ok", true);
                        w.key("config");
                        cfg.write_summary_json(&mut w);
                        w.key_arr("discovered_devices");
                        for d in discovered.all_sorted() {
                            w.val_str(&d);
                        }
                        w.end_arr();
                        w.key("live");
                        st.write_json(&mut w);
                        w.end_obj();
                        println!("{}", w.as_str());
                    } else {
                        println!(
                            "zwrt-fw: table=inet {} present={} hw_offload={} fullcone={} devices=[{}] quarantine_v4={} quarantine_v6={}",
                            st.table_name,
                            st.table_present,
                            st.flowtable.hw_offload,
                            st.fullcone_active,
                            st.flowtable.devices.join(", "),
                            st.quarantine_v4.len(),
                            st.quarantine_v6.len()
                        );
                    }
                    0
                }
                Err(e) => {
                    if json_mode {
                        let mut w = JsonWriter::with_capacity(512);
                        w.begin_obj();
                        w.kv_bool("ok", false);
                        w.kv_str("error", &e);
                        w.key("config");
                        cfg.write_summary_json(&mut w);
                        w.key_arr("discovered_devices");
                        for d in discovered.all_sorted() {
                            w.val_str(&d);
                        }
                        w.end_arr();
                        w.end_obj();
                        println!("{}", w.as_str());
                        1
                    } else {
                        eprintln!("zwrt-fw: status query failed: {e}");
                        1
                    }
                }
            }
        }
        "quarantine" => {
            let Some(&addr) = positionals.first() else {
                return print_error(json_mode, "usage: zwrt-fw quarantine <ip-or-cidr> [--timeout <secs>]");
            };
            match quarantine_addr(&cfg.table_name, addr, timeout_secs, &reason, dry_run) {
                Ok(cmd_str) => {
                    if json_mode {
                        let mut w = JsonWriter::with_capacity(256);
                        w.begin_obj();
                        w.kv_bool("ok", true);
                        w.kv_str("action", "quarantine");
                        w.kv_str("addr", addr);
                        w.kv_u64("timeout_secs", timeout_secs);
                        w.kv_bool("dry_run", dry_run);
                        w.kv_str("nft_cmd", &cmd_str);
                        w.end_obj();
                        println!("{}", w.as_str());
                    } else {
                        println!("zwrt-fw: {cmd_str}");
                    }
                    0
                }
                Err(e) => print_error(json_mode, &e),
            }
        }
        "unquarantine" => {
            let Some(&addr) = positionals.first() else {
                return print_error(json_mode, "usage: zwrt-fw unquarantine <ip-or-cidr>");
            };
            match unquarantine_addr(&cfg.table_name, addr, dry_run) {
                Ok(cmd_str) => {
                    if json_mode {
                        let mut w = JsonWriter::with_capacity(256);
                        w.begin_obj();
                        w.kv_bool("ok", true);
                        w.kv_str("action", "unquarantine");
                        w.kv_str("addr", addr);
                        w.kv_bool("dry_run", dry_run);
                        w.kv_str("nft_cmd", &cmd_str);
                        w.end_obj();
                        println!("{}", w.as_str());
                    } else {
                        println!("zwrt-fw: {cmd_str}");
                    }
                    0
                }
                Err(e) => print_error(json_mode, &e),
            }
        }
        other => print_error(json_mode, &format!("unknown subcommand '{other}'")),
    }
}

fn print_error(json_mode: bool, msg: &str) -> i32 {
    if json_mode {
        let mut w = JsonWriter::with_capacity(msg.len() + 64);
        w.begin_obj();
        w.kv_bool("ok", false);
        w.kv_str("error", msg);
        w.end_obj();
        eprintln!("{}", w.as_str());
    } else {
        eprintln!("zwrt-fw: error: {msg}");
    }
    1
}
