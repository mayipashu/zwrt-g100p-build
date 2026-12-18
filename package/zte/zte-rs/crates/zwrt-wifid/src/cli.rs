// SPDX-License-Identifier: GPL-2.0-only
//! CLI entrypoint for `zwrt-wifid`:
//! `daemon`, `apply`, `status`, `stations`, `tune-aql`, `channel-switch`, `--json`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{signal, SIGINT, SIGTERM};
use zte_sys::sysfs::resolve_path;

use crate::caldata::{ensure_caldata, ensure_mt7993_caldata};
use crate::config::{AqlBudget, WifiConfig};
use crate::ctrl_iface::{list_ctrl_sockets, ChanSwitchRequest, HostapdCtrlClient};
use crate::hostapd_cfg::{generate_hostapd_configs, write_hostapd_bundle};
use crate::hw_tune::{apply_aql_budget, configure_woe};
use crate::supervisor::{
    ensure_vaps_exist, radio_config_paths, HostapdSupervisor, DEFAULT_HOSTAPD_BIN,
};
use crate::telemetry::{collect_telemetry, write_state_json};

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_stop_signal(_sig: std::os::raw::c_int) {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
}

const USAGE: &str = "\
Usage: zwrt-wifid <command> [options]

Commands:
  caldata-only    Extract/verify MT7993 factory EEPROM caldata immediately (<30ms, for Phase 2 before mt7996e.ko)
  daemon          Run caldata bootstrap, apply AQL/WOE, generate hostapd configs, and refresh /run/zwrt/wifi-state.json
  apply           Bootstrap caldata, generate hostapd configs, tune AQL/WOE, and RELOAD hostapd via ctrl_iface
  status          Show unified MT7993 radio, MLO, caldata, AQL, WOE, and station telemetry
  stations        Show merged hostapd ALL_STA + WOE hardware offload client table
  tune-aql        Apply MT7993 AQL airtime queue budgets (lowlat | default)
  channel-switch  Send validated CHAN_SWITCH over direct hostapd AF_UNIX ctrl_iface

Options:
  --config <path>      Load Wi-Fi config from specified TOML file
  --ctrl-dir <dir>     Override hostapd ctrl_iface socket directory (default: /var/run/hostapd)
  --out-dir <dir>      Override generated hostapd config output directory
  --state-path <path>  Override telemetry JSON output path (default: /run/zwrt/wifi-state.json)
  --debugfs <dir>      Override /sys/kernel/debug/ieee80211 directory
  --hostapd-bin <path> Override hostapd binary path (default: /usr/sbin/hostapd)
  --interval <ms>      Daemon telemetry refresh interval in ms (default: 5000)
  --once               Run a single daemon pass and exit (for verification/tests)
  --dry-run            Validate and render without mutating system files or sockets
  --count <n>          CSA beacon count for channel-switch (default: 5)
  --width <mhz>        Bandwidth in MHz for channel-switch (20/40/80/160; 2.4G <= 40)
  --threshold <us>     Custom AQL threshold in microseconds for tune-aql
  --blocktx            Set blocktx flag on channel-switch
  --json               Emit structured JSON output
  -h, --help           Show this help text";

/// Unified applet entrypoint (`args[0]` = argv[0], `args[1..]` = subcommand & flags).
pub fn run_cli(args: &[String]) -> i32 {
    let mut subcmd: Option<&str> = None;
    let mut positionals: Vec<&str> = Vec::new();
    let mut config_path: Option<PathBuf> = None;
    let mut ctrl_dir_override: Option<String> = None;
    let mut out_dir_override: Option<String> = None;
    let mut state_path_override: Option<String> = None;
    let mut debugfs_override: Option<PathBuf> = None;
    let mut hostapd_bin = PathBuf::from(DEFAULT_HOSTAPD_BIN);
    let mut interval_ms: u64 = 5000;
    let mut run_once = false;
    let mut dry_run = false;
    let mut json_mode = false;
    let mut cs_count: u8 = 5;
    let mut cs_width: u16 = 80;
    let mut cs_width_set = false;
    let mut cs_blocktx = false;
    let mut custom_threshold: Option<u32> = None;

    let mut i = 1usize;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-h" | "--help" | "help" => {
                println!("{USAGE}");
                return 0;
            }
            "--once" => run_once = true,
            "--dry-run" => dry_run = true,
            "--json" => json_mode = true,
            "--blocktx" => cs_blocktx = true,
            "--config" | "-c" => {
                i += 1;
                if i >= args.len() {
                    return print_error(json_mode, "missing value for --config");
                }
                config_path = Some(PathBuf::from(&args[i]));
            }
            "--ctrl-dir" => {
                i += 1;
                if i >= args.len() {
                    return print_error(json_mode, "missing value for --ctrl-dir");
                }
                ctrl_dir_override = Some(args[i].clone());
            }
            "--out-dir" => {
                i += 1;
                if i >= args.len() {
                    return print_error(json_mode, "missing value for --out-dir");
                }
                out_dir_override = Some(args[i].clone());
            }
            "--state-path" => {
                i += 1;
                if i >= args.len() {
                    return print_error(json_mode, "missing value for --state-path");
                }
                state_path_override = Some(args[i].clone());
            }
            "--debugfs" => {
                i += 1;
                if i >= args.len() {
                    return print_error(json_mode, "missing value for --debugfs");
                }
                debugfs_override = Some(PathBuf::from(&args[i]));
            }
            "--hostapd-bin" => {
                i += 1;
                if i >= args.len() {
                    return print_error(json_mode, "missing value for --hostapd-bin");
                }
                hostapd_bin = PathBuf::from(&args[i]);
            }
            "--interval" => {
                i += 1;
                if i >= args.len() {
                    return print_error(json_mode, "missing value for --interval");
                }
                match args[i].parse::<u64>() {
                    Ok(v) if v >= 100 => interval_ms = v,
                    _ => return print_error(json_mode, "invalid --interval (must be >= 100 ms)"),
                }
            }
            "--count" => {
                i += 1;
                if i >= args.len() {
                    return print_error(json_mode, "missing value for --count");
                }
                match args[i].parse::<u8>() {
                    Ok(v) if v >= 1 => cs_count = v,
                    _ => return print_error(json_mode, "invalid --count"),
                }
            }
            "--width" => {
                i += 1;
                if i >= args.len() {
                    return print_error(json_mode, "missing value for --width");
                }
                match args[i].parse::<u16>() {
                    Ok(v) => {
                        cs_width = v;
                        cs_width_set = true;
                    }
                    Err(_) => return print_error(json_mode, "invalid --width"),
                }
            }
            "--threshold" => {
                i += 1;
                if i >= args.len() {
                    return print_error(json_mode, "missing value for --threshold");
                }
                match args[i].parse::<u32>() {
                    Ok(v) if (1000..=100_000).contains(&v) => custom_threshold = Some(v),
                    _ => {
                        return print_error(
                            json_mode,
                            "invalid --threshold (must be 1000..=100000 us)",
                        )
                    }
                }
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

    let Some(cmd) = subcmd else {
        println!("{USAGE}");
        return 0;
    };

    // Fast path for early Phase 2 boot: extract MT7993 caldata immediately (<30ms)
    // without loading config.toml, touching debugfs, or launching hostapd.
    if cmd == "caldata-only" {
        return cmd_caldata_only(json_mode);
    }

    let mut cfg = match WifiConfig::load(config_path.as_deref()) {
        Ok(c) => c,
        Err(e) => return print_error(json_mode, &e),
    };
    if let Some(d) = ctrl_dir_override {
        cfg.ctrl_dir = d;
    }
    if let Some(d) = out_dir_override {
        cfg.hostapd_out_dir = d;
    }
    if let Some(p) = state_path_override {
        cfg.state_path = p;
    }

    match cmd {
        "apply" => cmd_apply(&cfg, debugfs_override.as_deref(), dry_run, json_mode),
        "daemon" => cmd_daemon(
            &cfg,
            debugfs_override.as_deref(),
            &hostapd_bin,
            interval_ms,
            run_once,
            dry_run,
            json_mode,
        ),
        "status" => cmd_status(&cfg, debugfs_override.as_deref(), json_mode),
        "stations" => cmd_stations(&cfg, debugfs_override.as_deref(), json_mode),
        "tune-aql" => cmd_tune_aql(
            &cfg,
            positionals.first().copied(),
            custom_threshold,
            debugfs_override.as_deref(),
            json_mode,
        ),
        "channel-switch" => cmd_channel_switch(
            &cfg,
            &positionals,
            cs_count,
            cs_width,
            cs_width_set,
            cs_blocktx,
            dry_run,
            json_mode,
        ),
        other => print_error(json_mode, &format!("unknown subcommand '{other}'")),
    }
}

fn configured_vap_ifaces(cfg: &WifiConfig) -> Vec<String> {
    let mut ifaces = Vec::with_capacity(2);
    if cfg.radio_2g.enabled && !cfg.radio_2g.ifname.is_empty() {
        ifaces.push(cfg.radio_2g.ifname.clone());
    }
    if cfg.radio_5g.enabled
        && !cfg.radio_5g.ifname.is_empty()
        && !ifaces.contains(&cfg.radio_5g.ifname)
    {
        ifaces.push(cfg.radio_5g.ifname.clone());
    }
    ifaces
}

fn cmd_caldata_only(json_mode: bool) -> i32 {
    let caldata = ensure_mt7993_caldata();
    if json_mode {
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.kv_bool("ok", true);
        w.key("caldata");
        caldata.write_json(&mut w);
        w.end_obj();
        println!("{}", w.as_str());
    } else {
        println!(
            "zwrt-wifid: caldata status={} path={} size={} source={} chip={}",
            caldata.status.as_str(),
            caldata.path,
            caldata.size_bytes,
            caldata.source,
            caldata.chip_id.as_deref().unwrap_or("unknown")
        );
    }
    0
}

fn cmd_apply(
    cfg: &WifiConfig,
    debugfs_override: Option<&Path>,
    dry_run: bool,
    json_mode: bool,
) -> i32 {
    let caldata = ensure_caldata(None, None, None);
    let bundle = match generate_hostapd_configs(cfg) {
        Ok(b) => b,
        Err(errs) => return print_error(json_mode, &errs.join("; ")),
    };

    let mut written_files = Vec::new();
    let mut reloaded_ifaces = Vec::new();
    let mut aql_phys_count = 0usize;

    if !dry_run {
        match write_hostapd_bundle(&resolve_path(&cfg.hostapd_out_dir), &bundle) {
            Ok(paths) => written_files = paths,
            Err(e) => return print_error(json_mode, &e),
        }
        let vap_ifaces = configured_vap_ifaces(cfg);
        let vap_rep = ensure_vaps_exist(&vap_ifaces, None, None);
        for w in &vap_rep.warnings {
            eprintln!("zwrt-wifid: {w}");
        }
        let aql_rep = apply_aql_budget(debugfs_override, cfg.aql);
        aql_phys_count = aql_rep.phys.len();
        let _ = configure_woe(&cfg.woe, None, None);

        let ctrl_dir = Path::new(&cfg.ctrl_dir);
        for iface in list_ctrl_sockets(ctrl_dir) {
            if let Ok(client) = HostapdCtrlClient::connect(ctrl_dir, &iface) {
                if client.reload().is_ok() {
                    reloaded_ifaces.push(iface);
                }
            }
        }

        let snap = collect_telemetry(cfg, Some(caldata.clone()), debugfs_override);
        let _ = write_state_json(&resolve_path(&cfg.state_path), &snap);
    }

    if json_mode {
        let mut w = JsonWriter::with_capacity(1024);
        w.begin_obj();
        w.kv_bool("ok", true);
        w.kv_bool("dry_run", dry_run);
        w.key("caldata");
        caldata.write_json(&mut w);
        w.kv_u64("aql_phys_tuned", aql_phys_count as u64);
        w.key_arr("written_configs");
        for p in &written_files {
            w.val_str(&p.to_string_lossy());
        }
        w.end_arr();
        w.key_arr("reloaded_ifaces");
        for i in &reloaded_ifaces {
            w.val_str(i);
        }
        w.end_arr();
        w.end_obj();
        println!("{}", w.as_str());
    } else {
        let mode = if dry_run { "validated (dry-run)" } else { "applied" };
        println!(
            "zwrt-wifid: {mode} (caldata={}, configs={}, aql_phys={}, reloaded=[{}])",
            caldata.status.as_str(),
            written_files.len(),
            aql_phys_count,
            reloaded_ifaces.join(", ")
        );
    }
    0
}

#[allow(clippy::too_many_arguments)]
fn cmd_daemon(
    cfg: &WifiConfig,
    debugfs_override: Option<&Path>,
    hostapd_bin: &Path,
    interval_ms: u64,
    run_once: bool,
    dry_run: bool,
    json_mode: bool,
) -> i32 {
    STOP_REQUESTED.store(false, Ordering::SeqCst);
    unsafe {
        signal(SIGTERM, handle_stop_signal as *const () as usize);
        signal(SIGINT, handle_stop_signal as *const () as usize);
    }

    let caldata = ensure_caldata(None, None, None);
    let bundle = match generate_hostapd_configs(cfg) {
        Ok(b) => b,
        Err(errs) => return print_error(json_mode, &errs.join("; ")),
    };

    let out_dir = resolve_path(&cfg.hostapd_out_dir);
    let mut supervisor: Option<HostapdSupervisor> = None;

    if !dry_run {
        if let Err(e) = write_hostapd_bundle(&out_dir, &bundle) {
            return print_error(json_mode, &e);
        }
        let _ = apply_aql_budget(debugfs_override, cfg.aql);
        let _ = configure_woe(&cfg.woe, None, None);

        // Spawn and supervise `/usr/sbin/hostapd` with ONLY the per-radio configs
        // (`radio_2g` and `radio_5g`; standalone `mlo_group` lacks `hw_mode`/`channel`).
        if !run_once {
            let radio_cfgs = radio_config_paths(&out_dir, &bundle);
            let vap_ifaces = configured_vap_ifaces(cfg);
            let mut sup = HostapdSupervisor::new(
                hostapd_bin.to_path_buf(),
                radio_cfgs,
                Some(resolve_path(&cfg.ctrl_dir)),
            )
            .with_vap_ifaces(vap_ifaces)
            .with_log_path(out_dir.join("hostapd.log"));
            sup.spawn_if_needed();
            supervisor = Some(sup);
        }
    }

    let state_path = resolve_path(&cfg.state_path);
    loop {
        if let Some(ref mut sup) = supervisor {
            sup.poll();
        }

        let snap = collect_telemetry(cfg, Some(caldata.clone()), debugfs_override);
        if !dry_run {
            if let Err(e) = write_state_json(&state_path, &snap) {
                if let Some(ref mut sup) = supervisor {
                    sup.stop();
                }
                return print_error(
                    json_mode,
                    &format!("failed writing '{}': {e}", state_path.display()),
                );
            }
        }
        if run_once || STOP_REQUESTED.load(Ordering::SeqCst) {
            if json_mode {
                println!("{}", snap.to_json());
            } else {
                println!(
                    "zwrt-wifid: telemetry updated -> {} (radios={}, stations={})",
                    state_path.display(),
                    snap.radios.len(),
                    snap.stations.len()
                );
            }
            break;
        }
        let mut slept = 0u64;
        while slept < interval_ms && !STOP_REQUESTED.load(Ordering::SeqCst) {
            let step = (interval_ms - slept).min(250);
            thread::sleep(Duration::from_millis(step));
            slept += step;
            if let Some(ref mut sup) = supervisor {
                sup.poll();
            }
        }
    }

    if let Some(ref mut sup) = supervisor {
        sup.stop();
    }
    0
}

fn cmd_status(cfg: &WifiConfig, debugfs_override: Option<&Path>, json_mode: bool) -> i32 {
    let caldata = ensure_caldata(None, None, None);
    let snap = collect_telemetry(cfg, Some(caldata), debugfs_override);
    if json_mode {
        println!("{}", snap.to_json());
    } else {
        println!(
            "zwrt-wifid: mode={} woe={} caldata={} mlo={}({}) radios={} stations={}",
            snap.zx_wifi.mode.as_deref().unwrap_or("unknown"),
            snap.zx_wifi
                .woe_enabled
                .map(|b| if b { "on" } else { "off" })
                .unwrap_or("unknown"),
            snap.caldata
                .as_ref()
                .map(|c| c.status.as_str())
                .unwrap_or("unknown"),
            snap.mlo_enabled,
            snap.mlo_ifname,
            snap.radios.len(),
            snap.stations.len()
        );
    }
    0
}

fn cmd_stations(cfg: &WifiConfig, debugfs_override: Option<&Path>, json_mode: bool) -> i32 {
    let snap = collect_telemetry(cfg, None, debugfs_override);
    if json_mode {
        let mut w = JsonWriter::with_capacity(1024);
        w.begin_obj();
        w.kv_bool("ok", true);
        w.kv_u64("count", snap.stations.len() as u64);
        w.key_arr("stations");
        for s in &snap.stations {
            w.begin_obj();
            w.kv_str("mac", &s.mac);
            w.kv_str("interface", &s.iface);
            match s.signal_dbm {
                Some(sig) => w.kv_i64("signal_dbm", sig as i64),
                None => w.kv_null("signal_dbm"),
            }
            w.kv_bool("eht", s.eht);
            w.kv_bool("woe_offloaded", s.woe_offloaded);
            w.kv_u64("woe_hw_packets", s.woe_hw_packets);
            w.kv_u64("woe_host_packets", s.woe_host_packets);
            w.kv_bool("peer_mlo", s.peer_mlo);
            w.end_obj();
        }
        w.end_arr();
        w.end_obj();
        println!("{}", w.as_str());
    } else if snap.stations.is_empty() {
        println!("zwrt-wifid: no active stations");
    } else {
        for s in &snap.stations {
            println!(
                "{} iface={} sig={}dBm eht={} woe={} hw_pkts={} mlo={}",
                s.mac,
                s.iface,
                s.signal_dbm.map(|v| v.to_string()).unwrap_or_else(|| "?".to_string()),
                s.eht,
                s.woe_offloaded,
                s.woe_hw_packets,
                s.peer_mlo
            );
        }
    }
    0
}

fn cmd_tune_aql(
    cfg: &WifiConfig,
    profile: Option<&str>,
    custom_threshold: Option<u32>,
    debugfs_override: Option<&Path>,
    json_mode: bool,
) -> i32 {
    let mut budget = match profile.unwrap_or("lowlat") {
        "lowlat" | "low-latency" | "game" => AqlBudget::LOWLAT,
        "default" | "stock" => AqlBudget::DEFAULT_STOCK,
        "config" => cfg.aql,
        other => {
            return print_error(
                json_mode,
                &format!("unknown AQL profile '{other}' (expected lowlat|default|config)"),
            );
        }
    };
    if let Some(thr) = custom_threshold {
        budget.threshold_us = thr;
    }

    let rep = apply_aql_budget(debugfs_override, budget);
    if json_mode {
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.kv_bool("ok", true);
        w.key("aql");
        rep.write_json(&mut w);
        w.end_obj();
        println!("{}", w.as_str());
    } else {
        println!(
            "zwrt-wifid: tuned AQL threshold={}us VO={}/{} VI={}/{} BE={}/{} BK={}/{} across {} phy(s)",
            budget.threshold_us,
            budget.vo.0,
            budget.vo.1,
            budget.vi.0,
            budget.vi.1,
            budget.be.0,
            budget.be.1,
            budget.bk.0,
            budget.bk.1,
            rep.phys.len()
        );
    }
    0
}

#[allow(clippy::too_many_arguments)]
fn cmd_channel_switch(
    cfg: &WifiConfig,
    positionals: &[&str],
    cs_count: u8,
    cs_width: u16,
    cs_width_set: bool,
    blocktx: bool,
    dry_run: bool,
    json_mode: bool,
) -> i32 {
    if positionals.len() < 2 {
        return print_error(
            json_mode,
            "usage: zwrt-wifid channel-switch <iface> <freq_mhz> [--width <20|40|80|160>] [--count <n>]",
        );
    }
    let iface = positionals[0];
    let Ok(freq_mhz) = positionals[1].parse::<u32>() else {
        return print_error(json_mode, "invalid frequency MHz");
    };
    let width_mhz = if cs_width_set {
        cs_width
    } else if freq_mhz < 3000 {
        20
    } else {
        80
    };

    let req = ChanSwitchRequest {
        cs_count,
        freq_mhz,
        width_mhz,
        blocktx,
    };
    let cmd_str = match req.to_command() {
        Ok(c) => c,
        Err(e) => return print_error(json_mode, &e),
    };

    if !dry_run {
        let ctrl_dir = Path::new(&cfg.ctrl_dir);
        let client = match HostapdCtrlClient::connect(ctrl_dir, iface) {
            Ok(c) => c,
            Err(e) => return print_error(json_mode, &e),
        };
        if let Err(e) = client.chan_switch(&req) {
            return print_error(json_mode, &e);
        }
    }

    if json_mode {
        let mut w = JsonWriter::with_capacity(256);
        w.begin_obj();
        w.kv_bool("ok", true);
        w.kv_str("interface", iface);
        w.kv_u64("freq_mhz", freq_mhz as u64);
        w.kv_u64("width_mhz", width_mhz as u64);
        w.kv_bool("dry_run", dry_run);
        w.kv_str("command", &cmd_str);
        w.end_obj();
        println!("{}", w.as_str());
    } else {
        println!("zwrt-wifid: [{iface}] {cmd_str}");
    }
    0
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
        eprintln!("zwrt-wifid: error: {msg}");
    }
    1
}
