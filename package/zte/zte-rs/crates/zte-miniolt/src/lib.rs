// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust Open-Source FTTR Mini-OLT Supervisor & Zero-Touch PON Auto-Onboarding Engine
//! (`zte-miniolt`) for ZTE ZX279133 + ZX279201 + UX3326S (`ZWRT-OS 2.0`).
//!
//! Architecture:
//! - [`hardware`] — ZX279201 SPI discovery, ARM32hf ELF validation, dual-register 1490nm laser
//!   safety interlock (`0x004400` + `0x030400`), fail-safe RAII `LaserSafetyGuard`
//! - [`ctsgw`] — pure-Rust `libctsgw.so` shim contract (Events 1/2/3/6/7/8/9/18, GEM-to-ONU)
//! - [`slaves`] — downstream FTTR slave ONU tracker (SN/MAC, optical Rx/Tx, link state, BW)
//! - [`onboarding`] — upstream PON auto-detect (`GPON`/`XG-PON`/`XGS-PON`/`EPON`/`10G-EPON`),
//!   OLT vendor quirks (`Huawei`/`ZTE`/`FiberHome`/`Nokia`/`Generic`), OLT VLAN discovery,
//!   and Legacy ONT 1-click clone validator
//! - [`optical_health`] — optical degradation baseline tracker (`>2.5 dB` Rx drift, bias/temp)
//! - [`state`] — atomic `/run/zwrt/fttr-state.json` unified exporter

pub mod ctsgw;
pub mod hardware;
pub mod onboarding;
pub mod optical_health;
pub mod slaves;
pub mod state;

use crate::ctsgw::{GemOnuBinding, GemportReport};
use crate::hardware::{
    disable_laser_verified, enable_laser_verified, evaluate_laser_safety, probe_hardware,
    HardwarePaths, LaserSafetyGuard,
};
use crate::onboarding::{
    analyze_pon_shm, detect_pon_live, discover_olt_vlans, read_pon_shm_snapshot,
    validate_ont_clone, OntCloneRequest,
};
use crate::optical_health::{
    evaluate_optical_health, resolve_baseline_path, summarize_rx_ring, OpticalBaseline,
    OpticalSample,
};
use crate::slaves::SlaveOnuTracker;
use crate::state::{format_fttr_state_json, resolve_fttr_state_path, write_atomic_json};
use std::thread;
use std::time::Duration;
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{monotonic_ms, realtime_sec};

fn opt_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].as_str())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

fn build_paths_from_args(args: &[String]) -> HardwarePaths {
    let mut p = HardwarePaths::default();
    if let Some(s) = opt_value(args, "--spi-root") {
        p.spi_driver_root = s.into();
    }
    if let Some(s) = opt_value(args, "--net-root") {
        p.net_root = s.into();
    }
    if let Some(s) = opt_value(args, "--runtime-state") {
        p.runtime_state_json = s.into();
    }
    if has_flag(args, "--no-i2c") {
        p.skip_i2c_probe = true;
    }
    p
}

fn seed_slaves_from_hw(hw: &hardware::MiniOltHardwareSnapshot, now_ms: u64) -> SlaveOnuTracker {
    let mut tracker = SlaveOnuTracker::new();
    if !hw.fttr_gem_list.is_empty() {
        let bindings = hw
            .fttr_gem_list
            .iter()
            .map(|&gem_port| GemOnuBinding {
                gem_port,
                sn_bytes: None,
            })
            .collect();
        let rep = GemportReport {
            unique_gems: hw.fttr_gem_list.clone(),
            unique_onu_sns: Vec::new(),
            bindings,
            onu_online: hw.fttr.onu_online.max(hw.fttr_gem_list.len() as u32),
        };
        tracker.ingest_gemport_report(&rep, now_ms);
    }
    tracker
}

fn print_usage() {
    println!(
        "Usage: zte-miniolt <command> [options]\n\
         Commands:\n\
         \x20 daemon         [--state <path>] [--shm <path>] [--baseline <path>] [--once] [--json]\n\
         \x20 status         [--state <path>] [--shm <path>] [--json]\n\
         \x20 slaves         [--json]\n\
         \x20 laser-check    [--json]\n\
         \x20 enable-laser   [--json]\n\
         \x20 disable-laser  [--json]\n\
         \x20 pon-detect     [--shm <path>] [--json]\n\
         \x20 vlan-discover  [--shm <path>] [--json]\n\
         \x20 optical-health [--shm <path>] [--baseline <path>] [--reset-baseline] [--json]\n\
         \x20 validate-clone [--sn <sn>] [--mac <mac>] [--loid <loid>] [--regid <regid>]\n\
         \x20                [--internet-vid <v>] [--iptv-vid <v>] [--voip-vid <v>] [--tr069-vid <v>] [--json]"
    );
}

fn collect_snapshot_json(args: &[String]) -> (String, hardware::MiniOltHardwareSnapshot) {
    let paths = build_paths_from_args(args);
    let now_ms = monotonic_ms();
    let now_sec = realtime_sec();
    let hw = probe_hardware(&paths);
    let laser = evaluate_laser_safety(&hw);
    let slaves = seed_slaves_from_hw(&hw, now_ms);

    let shm_opt = read_pon_shm_snapshot(opt_value(args, "--shm"));
    let pon = match shm_opt.as_ref() {
        Some(shm) => analyze_pon_shm(shm),
        None => detect_pon_live(opt_value(args, "--shm")),
    };
    let vlans = shm_opt
        .as_ref()
        .map(discover_olt_vlans)
        .unwrap_or_default();

    let base_path = resolve_baseline_path(opt_value(args, "--baseline"));
    let sample = match shm_opt.as_ref() {
        Some(shm) if shm.opt_valid_ddm != 0 => OpticalSample::from_pon_shm(shm),
        _ => OpticalSample::from_fttr_bosa(&hw.fttr.bosa),
    };
    let ring_trend = shm_opt.as_ref().and_then(summarize_rx_ring);
    let mut baseline = OpticalBaseline::load(&base_path);
    if baseline.is_none() && sample.valid {
        let b = OpticalBaseline::from_sample(&sample, now_sec);
        let _ = b.save_atomic(&base_path);
        baseline = Some(b);
    }
    let opt_health = evaluate_optical_health(sample, baseline, ring_trend);
    let json = format_fttr_state_json(&hw, &laser, &slaves, &pon, &vlans, &opt_health, now_ms);
    (json, hw)
}

fn cmd_daemon(args: &[String]) -> i32 {
    let paths = build_paths_from_args(args);
    let state_path = resolve_fttr_state_path(opt_value(args, "--state"));
    let once = has_flag(args, "--once");
    let as_json = has_flag(args, "--json");

    // Arm fail-safe laser guard unless running in read-only single snapshot mode (`--once`)
    let guard = if once {
        None
    } else {
        Some(LaserSafetyGuard::arm(&paths))
    };

    loop {
        let (json, hw) = collect_snapshot_json(args);
        if let Err(e) = write_atomic_json(&state_path, &json) {
            eprintln!(
                "zte-miniolt: failed to write {}: {e}",
                state_path.display()
            );
            drop(guard);
            return 1;
        }
        if once {
            if as_json {
                println!("{json}");
            } else {
                println!(
                    "zte-miniolt snapshot written to {} (zx279201_present={}, bosa_calibrated={})",
                    state_path.display(),
                    hw.fttr.zx201.present,
                    hw.fttr.bosa.calibrated
                );
            }
            return 0;
        }

        // Laser-safety watchdog inside supervisor loop: if laser is on while any safety gate
        // degrades (over-temp, SerDes unlock, BOSA uncalibrated), IMMEDIATELY force tx_disable=1!
        let safety = evaluate_laser_safety(&hw);
        if safety.laser_currently_enabled && !safety.safe_to_enable {
            let _ = disable_laser_verified(&paths);
        }
        thread::sleep(Duration::from_secs(2));
    }
}

fn cmd_status(args: &[String]) -> i32 {
    let as_json = has_flag(args, "--json");
    let (json, hw) = collect_snapshot_json(args);
    if as_json {
        println!("{json}");
    } else {
        let safety = evaluate_laser_safety(&hw);
        println!(
            "zx279201: present={} ready={} tx_disable={}\n\
             ux3326s:  present={} calibrated={} valid_ddm={}\n\
             laser:    enabled={} safe_to_enable={}\n\
             fttr0:    present={} active_gems={:?}\n\
             slaves:   online={}/{}",
            hw.fttr.zx201.present,
            hw.fttr.zx201.ready,
            hw.fttr.zx201.tx_disable,
            hw.fttr.bosa.present,
            hw.fttr.bosa.calibrated,
            hw.fttr.bosa.valid_ddm,
            safety.laser_currently_enabled,
            safety.safe_to_enable,
            hw.fttr0_present,
            hw.fttr_gem_list,
            hw.fttr.onu_online,
            hw.fttr.onu_total
        );
    }
    0
}

fn cmd_slaves(args: &[String]) -> i32 {
    let as_json = has_flag(args, "--json");
    let paths = build_paths_from_args(args);
    let now_ms = monotonic_ms();
    let hw = probe_hardware(&paths);
    let tracker = seed_slaves_from_hw(&hw, now_ms);

    if as_json {
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.kv_u64("online", tracker.online_count() as u64);
        w.kv_u64("total", tracker.total_count() as u64);
        w.kv_u64(
            "total_allocated_down_mbps",
            tracker.total_allocated_down_mbps() as u64,
        );
        w.key_arr("slaves");
        for s in tracker.slaves.values() {
            w.begin_obj();
            w.kv_u64("onu_id", s.onu_id as u64);
            w.kv_str("sn", &s.sn_redacted);
            w.kv_str("mac", &s.mac);
            w.kv_str("model", &s.model);
            w.kv_str("link_state", s.link_state.as_str());
            w.kv_u64("allocated_bw_down_mbps", s.allocated_bw_down_mbps as u64);
            w.kv_u64("allocated_bw_up_mbps", s.allocated_bw_up_mbps as u64);
            w.end_obj();
        }
        w.end_arr();
        w.end_obj();
        println!("{}", w.into_string());
    } else if tracker.slaves.is_empty() {
        println!("no active FTTR slave ONUs");
    } else {
        for s in tracker.slaves.values() {
            println!(
                "onu={} sn={} state={} gems={:?} bw={}/{}Mbps",
                s.onu_id,
                s.sn_redacted,
                s.link_state.as_str(),
                s.gem_ports,
                s.allocated_bw_down_mbps,
                s.allocated_bw_up_mbps
            );
        }
    }
    0
}

fn cmd_laser_check(args: &[String]) -> i32 {
    let as_json = has_flag(args, "--json");
    let paths = build_paths_from_args(args);
    let hw = probe_hardware(&paths);
    let report = evaluate_laser_safety(&hw);

    if as_json {
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.kv_bool("safe_to_enable", report.safe_to_enable);
        w.kv_bool("laser_currently_enabled", report.laser_currently_enabled);
        w.kv_str(
            "reg_miniolt_tx_dis",
            &format!("0x{:06x}", report.dual_reg_tx_dis_addr),
        );
        w.kv_str(
            "reg_gpon_dtx_tx_cfg",
            &format!("0x{:06x}", report.dual_reg_dtx_cfg_addr),
        );
        w.kv_bool("gate_zx279201_ready", report.gate_zx279201_ready);
        w.kv_bool("gate_serdes_pll_locked", report.gate_serdes_pll_locked);
        w.kv_bool("gate_bosa_calibrated", report.gate_bosa_calibrated);
        w.kv_bool("gate_optical_ddm_safe", report.gate_optical_ddm_safe);
        w.kv_bool("gate_transceiver_seated", report.gate_transceiver_seated);
        w.kv_bool("gate_control_plane_ready", report.gate_control_plane_ready);
        w.key_arr("failed_gates");
        for g in &report.failed_gates {
            w.val_str(g);
        }
        w.end_arr();
        w.end_obj();
        println!("{}", w.into_string());
    } else {
        println!(
            "safe_to_enable={} laser_enabled={} failed_gates={:?}",
            report.safe_to_enable, report.laser_currently_enabled, report.failed_gates
        );
    }
    if report.safe_to_enable { 0 } else { 1 }
}

fn cmd_enable_laser(args: &[String]) -> i32 {
    let as_json = has_flag(args, "--json");
    let paths = build_paths_from_args(args);
    match enable_laser_verified(&paths) {
        Ok(rep) => {
            if as_json {
                let mut w = JsonWriter::with_capacity(256);
                w.begin_obj();
                w.kv_bool("ok", true);
                w.kv_bool("laser_enabled", rep.laser_currently_enabled);
                w.end_obj();
                println!("{}", w.into_string());
            } else {
                println!("1490nm downstream FTTR laser enabled (all interlock gates verified)");
            }
            0
        }
        Err(e) => {
            if as_json {
                let mut w = JsonWriter::with_capacity(256);
                w.begin_obj();
                w.kv_bool("ok", false);
                w.kv_bool("laser_enabled", false);
                w.kv_str("error", &e);
                w.end_obj();
                println!("{}", w.into_string());
            } else {
                eprintln!("zte-miniolt: {e}");
            }
            1
        }
    }
}

fn cmd_disable_laser(args: &[String]) -> i32 {
    let as_json = has_flag(args, "--json");
    let paths = build_paths_from_args(args);
    match disable_laser_verified(&paths) {
        Ok(()) => {
            if as_json {
                let mut w = JsonWriter::with_capacity(128);
                w.begin_obj();
                w.kv_bool("ok", true);
                w.kv_bool("tx_disable", true);
                w.end_obj();
                println!("{}", w.into_string());
            } else {
                println!("1490nm downstream FTTR laser disabled and hardware-verified (tx_disable=1)");
            }
            0
        }
        Err(e) => {
            if as_json {
                let mut w = JsonWriter::with_capacity(256);
                w.begin_obj();
                w.kv_bool("ok", false);
                w.kv_str("error", &e);
                w.end_obj();
                println!("{}", w.into_string());
            } else {
                eprintln!("zte-miniolt: {e}");
            }
            1
        }
    }
}

fn cmd_pon_detect(args: &[String]) -> i32 {
    let as_json = has_flag(args, "--json");
    let rep = detect_pon_live(opt_value(args, "--shm"));
    if as_json {
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.kv_bool("shm_available", rep.shm_available);
        w.kv_str("mode", rep.mode.as_str());
        w.kv_str("confidence", rep.mode_confidence);
        w.kv_str("onu_state", &rep.onu_state);
        w.kv_u64("onu_id", rep.onu_id as u64);
        w.kv_bool("rx_los", rep.rx_los);
        w.kv_bool("ds_synced", rep.ds_synced);
        w.kv_bool("service_ready", rep.service_ready);
        w.kv_u64("nominal_down_mbps", rep.nominal_down_mbps as u64);
        w.kv_u64("nominal_up_mbps", rep.nominal_up_mbps as u64);
        w.kv_str("olt_vendor", rep.olt_quirks.vendor.as_str());
        w.kv_str("olt_vendor_id", &rep.olt_quirks.vendor_id_raw);
        w.kv_str("olt_equip_id", &rep.olt_quirks.equip_id_raw);
        w.kv_str("recommended_enh_row_mode", rep.olt_quirks.recommended_enh_row_mode);
        w.kv_str("recommended_omci_tx_mode", rep.olt_quirks.recommended_omci_tx_mode);
        w.kv_str("recommended_omci_ik_mode", rep.olt_quirks.recommended_omci_ik_mode);
        w.kv_str("next_step", &rep.next_step);
        w.end_obj();
        println!("{}", w.into_string());
    } else {
        println!(
            "mode={} ({}) state={} olt={} ({}) service_ready={} next={}",
            rep.mode.as_str(),
            rep.mode_confidence,
            rep.onu_state,
            rep.olt_quirks.vendor.as_str(),
            rep.olt_quirks.vendor_id_raw,
            rep.service_ready,
            rep.next_step
        );
    }
    0
}

fn cmd_vlan_discover(args: &[String]) -> i32 {
    let as_json = has_flag(args, "--json");
    let vlans = read_pon_shm_snapshot(opt_value(args, "--shm"))
        .map(|s| discover_olt_vlans(&s))
        .unwrap_or_default();
    if as_json {
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.kv_u64("count", vlans.len() as u64);
        w.key_arr("vlans");
        for v in &vlans {
            w.begin_obj();
            w.kv_u64("vid", v.vid as u64);
            w.kv_str("role", v.role.as_str());
            w.kv_bool("multicast", v.multicast);
            w.kv_str("vlan_action", v.vlan_action);
            w.kv_u64("gem_id", v.gem_id as u64);
            w.kv_u64("alloc_id", v.alloc_id as u64);
            w.kv_str("suggested_ifname", &v.suggested_ifname);
            w.kv_str("suggested_proto", v.suggested_proto);
            w.end_obj();
        }
        w.end_arr();
        w.end_obj();
        println!("{}", w.into_string());
    } else if vlans.is_empty() {
        println!("no OLT-pushed VLAN rules discovered");
    } else {
        for v in &vlans {
            println!(
                "vid={} role={} ifname={} proto={} mcast={} gem={}",
                v.vid,
                v.role.as_str(),
                v.suggested_ifname,
                v.suggested_proto,
                v.multicast,
                v.gem_id
            );
        }
    }
    0
}

fn cmd_optical_health(args: &[String]) -> i32 {
    let as_json = has_flag(args, "--json");
    let reset = has_flag(args, "--reset-baseline");
    let base_path = resolve_baseline_path(opt_value(args, "--baseline"));
    let shm_opt = read_pon_shm_snapshot(opt_value(args, "--shm"));
    let paths = build_paths_from_args(args);

    let (sample, ring_trend) = match shm_opt.as_ref() {
        Some(shm) if shm.opt_valid_ddm != 0 => {
            (OpticalSample::from_pon_shm(shm), summarize_rx_ring(shm))
        }
        _ => {
            let hw = probe_hardware(&paths);
            (OpticalSample::from_fttr_bosa(&hw.fttr.bosa), None)
        }
    };

    let baseline = if reset && sample.valid {
        let b = OpticalBaseline::from_sample(&sample, realtime_sec());
        let _ = b.save_atomic(&base_path);
        Some(b)
    } else {
        match OpticalBaseline::load(&base_path) {
            Some(b) => Some(b),
            None if sample.valid => {
                let b = OpticalBaseline::from_sample(&sample, realtime_sec());
                let _ = b.save_atomic(&base_path);
                Some(b)
            }
            None => None,
        }
    };

    let rep = evaluate_optical_health(sample, baseline, ring_trend);
    if as_json {
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.kv_str("severity", rep.severity.as_str());
        w.kv_bool("valid", rep.sample.valid);
        if rep.sample.valid {
            w.kv_f64("rx_power_dbm", rep.sample.rx_power_dbm, 2);
            w.kv_f64("tx_power_dbm", rep.sample.tx_power_dbm, 2);
            w.kv_f64("tx_bias_ma", rep.sample.tx_bias_ma, 2);
            w.kv_f64("temp_c", rep.sample.temp_c, 2);
            w.kv_f64("vcc_v", rep.sample.vcc_v, 3);
        }
        match rep.rx_drift_db {
            Some(d) => w.kv_f64("rx_drift_db", d, 2),
            None => w.kv_null("rx_drift_db"),
        }
        match rep.tx_bias_drift_ma {
            Some(d) => w.kv_f64("tx_bias_drift_ma", d, 2),
            None => w.kv_null("tx_bias_drift_ma"),
        }
        w.key_arr("anomalies");
        for a in &rep.anomalies {
            w.val_str(a);
        }
        w.end_arr();
        w.end_obj();
        println!("{}", w.into_string());
    } else {
        println!(
            "severity={} rx={:.2}dBm tx={:.2}dBm bias={:.1}mA temp={:.1}C anomalies={:?}",
            rep.severity.as_str(),
            rep.sample.rx_power_dbm,
            rep.sample.tx_power_dbm,
            rep.sample.tx_bias_ma,
            rep.sample.temp_c,
            rep.anomalies
        );
    }
    0
}

fn cmd_validate_clone(args: &[String]) -> i32 {
    let as_json = has_flag(args, "--json");
    let req = OntCloneRequest {
        sn: opt_value(args, "--sn").map(|s| s.to_string()),
        mac: opt_value(args, "--mac").map(|s| s.to_string()),
        loid: opt_value(args, "--loid").map(|s| s.to_string()),
        loid_passwd: opt_value(args, "--loid-passwd").map(|s| s.to_string()),
        regid: opt_value(args, "--regid").map(|s| s.to_string()),
        internet_vid: opt_value(args, "--internet-vid").and_then(|s| s.parse().ok()),
        iptv_vid: opt_value(args, "--iptv-vid").and_then(|s| s.parse().ok()),
        voip_vid: opt_value(args, "--voip-vid").and_then(|s| s.parse().ok()),
        tr069_vid: opt_value(args, "--tr069-vid").and_then(|s| s.parse().ok()),
    };
    let val = validate_ont_clone(&req);
    if as_json {
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.kv_bool("valid", val.valid);
        w.kv_opt_str("normalized_sn_hex", val.normalized_sn_hex.as_deref());
        w.kv_opt_str("sn_vendor_prefix", val.sn_vendor_prefix.as_deref());
        w.kv_opt_str("normalized_mac", val.normalized_mac.as_deref());
        w.key_arr("errors");
        for e in &val.errors {
            w.val_str(e);
        }
        w.end_arr();
        w.key_arr("warnings");
        for warn in &val.warnings {
            w.val_str(warn);
        }
        w.end_arr();
        w.end_obj();
        println!("{}", w.into_string());
    } else {
        println!(
            "valid={} sn={:?} mac={:?} errors={:?}",
            val.valid, val.normalized_sn_hex, val.normalized_mac, val.errors
        );
    }
    if val.valid { 0 } else { 1 }
}

/// Public CLI entrypoint exported for `zte-core-bin` multi-call dispatch (`zte-miniolt`).
pub fn run_cli(args: &[String]) -> i32 {
    let sub = args.get(1).map(|s| s.as_str()).unwrap_or("status");
    match sub {
        "-h" | "--help" | "help" => {
            print_usage();
            0
        }
        "daemon" => cmd_daemon(&args[2..]),
        "status" => cmd_status(&args[2..]),
        "slaves" => cmd_slaves(&args[2..]),
        "laser-check" => cmd_laser_check(&args[2..]),
        "enable-laser" => cmd_enable_laser(&args[2..]),
        "disable-laser" => cmd_disable_laser(&args[2..]),
        "pon-detect" => cmd_pon_detect(&args[2..]),
        "vlan-discover" => cmd_vlan_discover(&args[2..]),
        "optical-health" => cmd_optical_health(&args[2..]),
        "validate-clone" => cmd_validate_clone(&args[2..]),
        other => {
            eprintln!("zte-miniolt: unknown subcommand '{other}'");
            print_usage();
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ctsgw::{
        apply_gemport_report, handle_ctsgw_event, parse_gemport_report, CtsgwAction,
        CTSGW_EVENT_BASIC_STATS, CTSGW_EVENT_GEMPORT_REPORT, CTSGW_EVENT_GET_PON_TYPE,
        CTSGW_EVENT_GET_REGION_CODE, MINIOLT_PON_TYPE_GPON, MINIOLT_SN_OFFSET,
    };
    use crate::hardware::{validate_armhf_elf_bytes, LaserSafetyGuard};
    use crate::onboarding::{
        detect_olt_vendor, OltVendor, UpstreamPonMode, VlanServiceRole,
    };
    use crate::optical_health::HealthSeverity;
    use crate::slaves::SlaveLinkState;
    use std::fs;
    use std::path::PathBuf;
    use zte_pon_core::pon_shm::{init_stage_shm, ShmWriter};
    use zte_sys::libc_ffi::copy_str_to_buf;
    use zte_sys::uapi_pon::{
        ZTE_PON_MODE_10GEPON_ASYM, ZTE_PON_MODE_GPON, ZTE_PON_MODE_XGPON, ZTE_PON_MODE_XGSPON,
    };
    use zte_sys::uapi_shm::{zte_pon_shm_flow, ZTE_EPON_FEC_RX, ZTE_EPON_FEC_TX, ZTE_EPON_FEC_VALID};

    fn make_temp_dir(label: &str) -> PathBuf {
        let dir = PathBuf::from(format!(
            "/tmp/zte-miniolt-test-{label}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn setup_mock_zx279201(root: &std::path::Path, calibrated: bool, tx_dis: u8, temp_c: f64) -> HardwarePaths {
        let spi_root = root.join("spi");
        let spi_dev = spi_root.join("spi0.0");
        let net_root = root.join("net");
        let fttr0 = net_root.join("fttr0");
        let miniolt = net_root.join("mini-olt");
        fs::create_dir_all(&spi_dev).unwrap();
        fs::create_dir_all(fttr0.join("statistics")).unwrap();
        fs::create_dir_all(miniolt.join("statistics")).unwrap();

        fs::write(spi_dev.join("fttr_ctrl"), format!("tx_disable={tx_dis}\n")).unwrap();
        fs::write(
            spi_dev.join("fttr_status"),
            format!(
                "ready=1 chip_id=0x00279201 pon_abs=0 bob_reset_n=1 tx_disable={tx_dis} fttr_ctrl_en=1\n"
            ),
        )
        .unwrap();
        fs::write(
            spi_dev.join("miniolt_serdes"),
            "enabled=1 pll_locked=1 rx_los=0 cdr_locked=1\n",
        )
        .unwrap();
        fs::write(
            spi_dev.join("miniolt_gpon"),
            "urxr_init_done=1 udbr_init_done=1\n",
        )
        .unwrap();
        fs::write(
            spi_dev.join("ux3326s_mock"),
            format!(
                "present=1 calibrated={} valid_ddm=1 temp_c={temp_c:.1} vcc_v=3.30 tx_bias_ma=28.5 tx_power_dbm=2.80 rx_power_dbm=-16.40\n",
                if calibrated { 1 } else { 0 }
            ),
        )
        .unwrap();
        fs::write(fttr0.join("fttr_gem_list"), "1024 1025\n").unwrap();
        fs::write(fttr0.join("statistics/rx_packets"), "1234\n").unwrap();
        fs::write(fttr0.join("statistics/tx_packets"), "5678\n").unwrap();
        fs::write(miniolt.join("statistics/rx_packets"), "42\n").unwrap();
        fs::write(miniolt.join("statistics/tx_packets"), "84\n").unwrap();

        let runtime_json = root.join("state.json");
        fs::write(
            &runtime_json,
            "{\"active\":true,\"onu_online\":2,\"onu_total\":2,\"gem_count\":2}\n",
        )
        .unwrap();

        HardwarePaths {
            spi_driver_root: spi_root,
            eth_sysfs: root.join("eth"),
            net_root,
            oem_dir: root.join("oem"),
            shim_libdir: root.join("shim"),
            runtime_state_json: runtime_json,
            i2c_bus: 1,
            skip_i2c_probe: true,
        }
    }

    #[test]
    fn laser_safety_interlock_blocks_uncalibrated_and_overtemp_and_raii_disables() {
        let root = make_temp_dir("laser");

        // 1. Uncalibrated UX3326S -> MUST REFUSE laser enable and force tx_disable=1
        let paths_uncal = setup_mock_zx279201(&root, false, 1, 42.0);
        let err = enable_laser_verified(&paths_uncal).unwrap_err();
        assert!(err.contains("ux3326s_uncalibrated_or_missing"));
        assert_eq!(
            fs::read_to_string(root.join("spi/spi0.0/fttr_ctrl")).unwrap(),
            "tx_disable=1\n"
        );

        // 2. Over-temperature UX3326S (86°C > 80°C limit) -> MUST REFUSE laser enable
        let paths_hot = setup_mock_zx279201(&root, true, 1, 86.0);
        let err_hot = enable_laser_verified(&paths_hot).unwrap_err();
        assert!(err_hot.contains("bosa_temp_out_of_range"));

        // 3. All gates pass -> check succeeds; simulated hardware mirrors tx_disable=0 -> enable succeeds
        let paths_ok = setup_mock_zx279201(&root, true, 0, 44.0);
        let snap = probe_hardware(&paths_ok);
        let rep = evaluate_laser_safety(&snap);
        assert!(rep.safe_to_enable);
        assert!(rep.failed_gates.is_empty());
        let en = enable_laser_verified(&paths_ok).expect("laser enable should succeed");
        assert!(en.laser_currently_enabled);

        // 4. RAII LaserSafetyGuard unconditionally re-asserts tx_disable=1 & clears gem list on drop
        {
            let _guard = LaserSafetyGuard::arm(&paths_ok);
        }
        assert_eq!(
            fs::read_to_string(root.join("spi/spi0.0/fttr_ctrl")).unwrap(),
            "tx_disable=1\n"
        );
        assert_eq!(
            fs::read_to_string(root.join("net/fttr0/fttr_gem_list")).unwrap(),
            ""
        );

        // 5. disable_laser_verified confirms hardware readback tx_disable=1
        fs::write(
            root.join("spi/spi0.0/fttr_status"),
            "ready=1 chip_id=0x00279201 pon_abs=0 bob_reset_n=1 tx_disable=1 fttr_ctrl_en=1\n",
        )
        .unwrap();
        disable_laser_verified(&paths_ok).expect("verified hardware tx_disable=1");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn armhf_elf_validator_matches_ctl_contract() {
        let mut valid_hdr = [0u8; 40];
        valid_hdr[0..6].copy_from_slice(&[0x7f, b'E', b'L', b'F', 0x01, 0x01]);
        valid_hdr[18..20].copy_from_slice(&40u16.to_le_bytes()); // EM_ARM
        valid_hdr[36..40].copy_from_slice(&0x0500_0400u32.to_le_bytes()); // EF_ARM_ABI_FLOAT_HARD
        assert!(validate_armhf_elf_bytes(&valid_hdr).is_ok());

        // Soft-float ARM ELF must be rejected
        let mut soft_hdr = valid_hdr;
        soft_hdr[36..40].copy_from_slice(&0x0500_0200u32.to_le_bytes());
        assert!(validate_armhf_elf_bytes(&soft_hdr).is_err());

        // AArch64 ELF must be rejected
        let mut a64_hdr = valid_hdr;
        a64_hdr[4] = 0x02;
        assert!(validate_armhf_elf_bytes(&a64_hdr).is_err());
    }

    #[test]
    fn ctsgw_shim_events_and_slave_onu_tracker() {
        // Event 7 / 8 / 3 exact ABI parity with libctsgw.c
        assert_eq!(
            handle_ctsgw_event(CTSGW_EVENT_GET_PON_TYPE, &[]),
            CtsgwAction::PonType(MINIOLT_PON_TYPE_GPON)
        );
        assert_eq!(
            handle_ctsgw_event(CTSGW_EVENT_GET_REGION_CODE, &[]),
            CtsgwAction::RegionCode(0)
        );
        match handle_ctsgw_event(CTSGW_EVENT_BASIC_STATS, &[]) {
            CtsgwAction::BasicStats(b) => {
                assert_eq!(b[0], 0); // DetectRogueOnu
                assert_eq!(b[1], 1); // Dnoptenable
                assert!(b[2..].iter().all(|&x| x == 0));
            }
            other => panic!("unexpected {other:?}"),
        }

        // Event 1 binary payload: 3 entries across 2 unique ONU SNs + duplicate GEM 1024 + invalid GEM 0
        let mut buf = vec![0u8; MINIOLT_SN_OFFSET + 3 * 8];
        buf[0..4].copy_from_slice(&3u32.to_le_bytes());
        buf[4..8].copy_from_slice(&1024u32.to_le_bytes());
        buf[8..12].copy_from_slice(&1024u32.to_le_bytes()); // dup GEM on same ONU
        buf[12..16].copy_from_slice(&1025u32.to_le_bytes());
        // SN 0 & 1 = ZTEG11223344, SN 2 = ZTEGAABBCCDD
        let sn1 = [b'Z', b'T', b'E', b'G', 0x11, 0x22, 0x33, 0x44];
        let sn2 = [b'Z', b'T', b'E', b'G', 0xaa, 0xbb, 0xcc, 0xdd];
        buf[MINIOLT_SN_OFFSET..MINIOLT_SN_OFFSET + 8].copy_from_slice(&sn1);
        buf[MINIOLT_SN_OFFSET + 8..MINIOLT_SN_OFFSET + 16].copy_from_slice(&sn1);
        buf[MINIOLT_SN_OFFSET + 16..MINIOLT_SN_OFFSET + 24].copy_from_slice(&sn2);

        let rep = match handle_ctsgw_event(CTSGW_EVENT_GEMPORT_REPORT, &buf) {
            CtsgwAction::GemReport(r) => r,
            other => panic!("expected GemReport from Event 1 dispatch, got {other:?}"),
        };
        assert_eq!(Some(rep.clone()), parse_gemport_report(&buf));
        assert_eq!(rep.unique_gems, vec![1024, 1025]);
        assert_eq!(rep.onu_online, 2);
        assert_eq!(rep.format_gem_list(), "1024 1025\n");
        let sanitized = rep.format_sanitized_state_json();
        assert!(sanitized.contains("\"onu_online\":2"));
        assert!(!sanitized.contains("11223344"), "must NEVER leak raw SN into state.json");

        // Verify disk apply
        let root = make_temp_dir("ctsgw");
        let gem_p = root.join("fttr_gem_list");
        let st_p = root.join("state.json");
        apply_gemport_report(&rep, &gem_p, &st_p).unwrap();
        assert_eq!(fs::read_to_string(&gem_p).unwrap(), "1024 1025\n");
        let _ = fs::remove_dir_all(&root);

        // Slave ONU tracker ingestion + optical update
        let mut tracker = SlaveOnuTracker::new();
        tracker.ingest_gemport_report(&rep, 10_000);
        assert_eq!(tracker.online_count(), 2);
        assert_eq!(tracker.total_allocated_down_mbps(), 2500);

        tracker.update_slave_telemetry(
            "ZTEG11223344",
            Some("02:27:92:01:00:01"),
            Some(-18.4),
            Some(2.1),
            None,
            None,
            10_500,
        );
        let s1 = tracker.slaves.get("ZTEG11223344").unwrap();
        assert_eq!(s1.sn_redacted, "ZTEG****3344");
        assert_eq!(s1.link_state, SlaveLinkState::Online);
        assert_eq!(s1.rx_power_dbm, Some(-18.4));
    }

    #[test]
    fn pon_onboarding_mode_vendor_quirks_vlan_discovery_and_clone_validator() {
        // Test OLT vendor quirk detection across all 5 vendors
        assert_eq!(detect_olt_vendor("HWTC", "MA5800-X7", "V800").vendor, OltVendor::Huawei);
        assert_eq!(detect_olt_vendor("ZTEG", "C600", "V1.2").vendor, OltVendor::Zte);
        assert_eq!(detect_olt_vendor("FHTT", "AN5516-04", "RP1000").vendor, OltVendor::FiberHome);
        assert_eq!(detect_olt_vendor("ALCL", "ISAM7360", "R6.2").vendor, OltVendor::Nokia);
        assert_eq!(detect_olt_vendor("XXXX", "UNKNOWN", "").vendor, OltVendor::Generic);

        // Build live SeqLock v4 SHM page via zte_pon_core::pon_shm::ShmWriter
        let shm_path = format!("/tmp/zte-miniolt-test-shm-{}.shm", std::process::id());
        let mut writer = ShmWriter::create(&shm_path, true).expect("create SHM");
        let mut st = init_stage_shm(std::process::id());
        st.drv_present = 1;
        st.initialized = 1;
        st.pon_mode_id = ZTE_PON_MODE_XGPON;
        st.onu_state_num = 5;
        st.ds_synced = 1;
        st.pll_locked = 1;
        st.cdr_locked = 1;
        st.service_ready = 1;
        st.onu_id = 42;
        copy_str_to_buf(&mut st.pon_netdev, "pon");
        copy_str_to_buf(&mut st.olt_vendor_id, "HWTC");
        copy_str_to_buf(&mut st.olt_equip_id, "MA5800-X15");
        copy_str_to_buf(&mut st.olt_version, "V800R021");

        // OLT-pushed flows: Internet (VID 41), IPTV mcast (VID 43), VoIP (VID 45), TR-069 (VID 46)
        st.flow_count = 4;
        st.flows[0] = zte_pon_shm_flow {
            alloc_id: 256,
            gem_id: 1001,
            uni_vid: 41,
            ani_vid: 41,
            vlan_act: 0,
            pbit_mask: 0x01,
            multicast: 0,
            aes_enable: 1,
        };
        st.flows[1] = zte_pon_shm_flow {
            alloc_id: 0,
            gem_id: 4094,
            uni_vid: 43,
            ani_vid: 43,
            vlan_act: 0,
            pbit_mask: 0x10,
            multicast: 1,
            aes_enable: 0,
        };
        st.flows[2] = zte_pon_shm_flow {
            alloc_id: 257,
            gem_id: 1002,
            uni_vid: 45,
            ani_vid: 45,
            vlan_act: 0,
            pbit_mask: 0x20,
            multicast: 0,
            aes_enable: 1,
        };
        st.flows[3] = zte_pon_shm_flow {
            alloc_id: 258,
            gem_id: 1003,
            uni_vid: 46,
            ani_vid: 46,
            vlan_act: 0,
            pbit_mask: 0x01,
            multicast: 0,
            aes_enable: 1,
        };

        // Populate optical DDM (-19.20 dBm Rx, +2.40 dBm Tx, 32.0 mA bias, 46.5°C, 3.31V)
        st.opt_valid_ddm = 1;
        st.opt_rx_dbm_x100 = -1920;
        st.opt_tx_dbm_x100 = 240;
        st.opt_bias_ua10 = 3200;
        st.opt_temp_x100 = 4650;
        st.opt_vcc_mv = 3310;
        st.opt_ring_count = 3;
        st.opt_ring_head = 3;
        st.rx_dbm_ring[0] = -1880;
        st.rx_dbm_ring[1] = -1900;
        st.rx_dbm_ring[2] = -1920;
        writer.publish(&mut st);

        let det = detect_pon_live(Some(&shm_path));
        assert!(det.shm_available);
        assert_eq!(det.mode, UpstreamPonMode::XgPon);
        assert_eq!(det.nominal_down_mbps, 10000);
        assert_eq!(det.nominal_up_mbps, 2500);
        assert_eq!(det.olt_quirks.vendor, OltVendor::Huawei);
        assert_eq!(det.olt_quirks.recommended_enh_row_mode, "itu");
        assert!(det.service_ready);

        // Verify GPON, XGS-PON, and 10G-EPON mode mappings + EPON FEC flags
        st.pon_mode_id = ZTE_PON_MODE_GPON;
        assert_eq!(analyze_pon_shm(&st).mode, UpstreamPonMode::Gpon);
        st.pon_mode_id = ZTE_PON_MODE_XGSPON;
        assert_eq!(analyze_pon_shm(&st).mode, UpstreamPonMode::XgsPon);
        st.pon_mode_id = ZTE_PON_MODE_10GEPON_ASYM;
        st.epon_fec_flags = ZTE_EPON_FEC_VALID | ZTE_EPON_FEC_RX | ZTE_EPON_FEC_TX;
        let epon_det = analyze_pon_shm(&st);
        assert_eq!(epon_det.mode, UpstreamPonMode::TenGEponAsym);
        assert_eq!(epon_det.epon_fec_rx, Some(true));
        assert_eq!(epon_det.epon_fec_tx, Some(true));

        // Verify VLAN discovery & role classification
        let vlans = discover_olt_vlans(&st);
        assert_eq!(vlans.len(), 4);
        assert_eq!(vlans[0].vid, 41);
        assert_eq!(vlans[0].role, VlanServiceRole::Internet);
        assert_eq!(vlans[0].suggested_ifname, "pon.41");
        assert_eq!(vlans[1].vid, 43);
        assert_eq!(vlans[1].role, VlanServiceRole::Iptv);
        assert!(vlans[1].multicast);
        assert_eq!(vlans[2].vid, 45);
        assert_eq!(vlans[2].role, VlanServiceRole::Voip);
        assert_eq!(vlans[3].vid, 46);
        assert_eq!(vlans[3].role, VlanServiceRole::Tr069);

        // Legacy ONT 1-click clone validator (valid + invalid cases)
        let good = validate_ont_clone(&OntCloneRequest {
            sn: Some("HWTC1A2B3C4D".to_string()),
            mac: Some("00:11:22:33:44:55".to_string()),
            loid: Some("CT0210001234".to_string()),
            loid_passwd: Some("123456".to_string()),
            regid: Some("REGID2026".to_string()),
            internet_vid: Some(41),
            iptv_vid: Some(43),
            voip_vid: Some(45),
            tr069_vid: None,
        });
        assert!(good.valid, "errors: {:?}", good.errors);
        assert_eq!(good.sn_vendor_prefix.as_deref(), Some("HWTC"));
        assert_eq!(good.normalized_mac.as_deref(), Some("00:11:22:33:44:55"));

        // Invalid multicast MAC + colliding VLANs + bad SN
        let bad = validate_ont_clone(&OntCloneRequest {
            sn: Some("BAD".to_string()),
            mac: Some("01:11:22:33:44:55".to_string()), // multicast bit set!
            loid: None,
            loid_passwd: None,
            regid: None,
            internet_vid: Some(41),
            iptv_vid: Some(41), // collision!
            voip_vid: Some(5000), // out of range!
            tr069_vid: None,
        });
        assert!(!bad.valid);
        assert!(bad.errors.len() >= 4);

        drop(writer);
    }

    #[test]
    fn optical_health_detects_2_5db_rx_drift_and_tx_bias_temp_anomalies() {
        let base = OpticalBaseline {
            rx_power_dbm: -17.0,
            tx_power_dbm: 2.5,
            tx_bias_ma: 28.0,
            temp_c: 44.0,
            recorded_at_sec: 1_000,
        };
        // Round-trip baseline JSON persistence
        let parsed = OpticalBaseline::parse_json(&base.to_json()).expect("parse baseline");
        assert!((parsed.rx_power_dbm - (-17.0)).abs() < 0.01);
        assert!((parsed.tx_bias_ma - 28.0).abs() < 0.01);

        // Healthy reading within tolerance (-18.2 dBm = -1.2 dB drift)
        let ok = evaluate_optical_health(
            OpticalSample {
                valid: true,
                rx_power_dbm: -18.2,
                tx_power_dbm: 2.4,
                tx_bias_ma: 30.0,
                temp_c: 46.0,
                vcc_v: 3.30,
            },
            Some(base),
            None,
        );
        assert_eq!(ok.severity, HealthSeverity::Healthy);
        assert!(ok.anomalies.is_empty());

        // > 2.5 dB Rx degradation (-20.1 dBm = -3.1 dB drift) -> Warning
        let drift = evaluate_optical_health(
            OpticalSample {
                valid: true,
                rx_power_dbm: -20.1,
                tx_power_dbm: 2.3,
                tx_bias_ma: 31.0,
                temp_c: 47.0,
                vcc_v: 3.30,
            },
            Some(base),
            None,
        );
        assert_eq!(drift.severity, HealthSeverity::Warning);
        assert!(drift
            .anomalies
            .iter()
            .any(|a| a.contains("rx_power_drift_exceeds_2.5db")));

        // Severe Tx bias spike + over-temp -> Critical
        let crit = evaluate_optical_health(
            OpticalSample {
                valid: true,
                rx_power_dbm: -28.0,
                tx_power_dbm: 1.0,
                tx_bias_ma: 88.0,
                temp_c: 80.5,
                vcc_v: 3.30,
            },
            Some(base),
            None,
        );
        assert_eq!(crit.severity, HealthSeverity::Critical);
        assert!(crit.anomalies.iter().any(|a| a.contains("tx_bias_critical")));
        assert!(crit.anomalies.iter().any(|a| a.contains("bosa_temp_critical")));
    }

    #[test]
    fn cli_end_to_end_fttr_state_export_and_subcommands() {
        let root = make_temp_dir("cli");
        let paths = setup_mock_zx279201(&root, true, 1, 45.0);
        let state_out = root.join("fttr-state.json");
        let base_out = root.join("optical-baseline.json");

        let args: Vec<String> = [
            "zte-miniolt",
            "daemon",
            "--spi-root",
            paths.spi_driver_root.to_str().unwrap(),
            "--net-root",
            paths.net_root.to_str().unwrap(),
            "--runtime-state",
            paths.runtime_state_json.to_str().unwrap(),
            "--no-i2c",
            "--state",
            state_out.to_str().unwrap(),
            "--baseline",
            base_out.to_str().unwrap(),
            "--once",
            "--json",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(run_cli(&args), 0);

        let text = fs::read_to_string(&state_out).expect("fttr-state.json exported");
        assert!(text.contains("\"schema_version\":2"));
        assert!(text.contains("\"laser_safety\":{"));
        assert!(text.contains("\"safe_to_enable\":true"));
        assert!(text.contains("\"fttr_slaves\":{"));
        assert!(text.contains("\"upstream_pon\":{"));
        assert!(text.contains("\"optical_health\":{"));

        // laser-check returns 0 when all gates pass
        let lc_args: Vec<String> = [
            "zte-miniolt",
            "laser-check",
            "--spi-root",
            paths.spi_driver_root.to_str().unwrap(),
            "--net-root",
            paths.net_root.to_str().unwrap(),
            "--runtime-state",
            paths.runtime_state_json.to_str().unwrap(),
            "--no-i2c",
            "--json",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(run_cli(&lc_args), 0);

        // validate-clone CLI returns 0 for valid profile, 1 for invalid
        let vc_ok: Vec<String> = [
            "zte-miniolt",
            "validate-clone",
            "--sn",
            "ZTEG1234ABCD",
            "--mac",
            "00:aa:bb:cc:dd:ee",
            "--internet-vid",
            "41",
            "--json",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(run_cli(&vc_ok), 0);

        let vc_bad: Vec<String> = ["zte-miniolt", "validate-clone", "--sn", "BAD", "--json"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(run_cli(&vc_bad), 1);

        // Exercise remaining CLI commands (`status`, `slaves`, `pon-detect`, `vlan-discover`, `optical-health`)
        let shm_path = root.join("live-pon.shm");
        let mut writer = ShmWriter::create(shm_path.to_str().unwrap(), true).unwrap();
        let mut st = init_stage_shm(std::process::id());
        st.drv_present = 1;
        st.initialized = 1;
        st.pon_mode_id = ZTE_PON_MODE_XGPON;
        st.onu_state_num = 5;
        st.ds_synced = 1;
        st.service_ready = 1;
        copy_str_to_buf(&mut st.olt_vendor_id, "ZTEG");
        copy_str_to_buf(&mut st.olt_equip_id, "C600");
        st.opt_valid_ddm = 1;
        st.opt_rx_dbm_x100 = -1850;
        st.opt_tx_dbm_x100 = 250;
        st.opt_bias_ua10 = 2900;
        st.opt_temp_x100 = 4500;
        st.opt_vcc_mv = 3300;
        // Fill full 60-point circular ring with wraparound
        for i in 0..60usize {
            st.rx_dbm_ring[i] = -1800 - (i as i16);
        }
        st.opt_ring_count = 60;
        st.opt_ring_head = 15;
        writer.publish(&mut st);

        let trend = summarize_rx_ring(&st).expect("60-point ring trend");
        assert_eq!(trend.samples, 60);
        assert!(trend.min_rx_dbm < trend.max_rx_dbm);

        for sub in ["status", "slaves", "pon-detect", "vlan-discover", "optical-health"] {
            let cmd_args: Vec<String> = [
                "zte-miniolt",
                sub,
                "--spi-root",
                paths.spi_driver_root.to_str().unwrap(),
                "--net-root",
                paths.net_root.to_str().unwrap(),
                "--runtime-state",
                paths.runtime_state_json.to_str().unwrap(),
                "--shm",
                shm_path.to_str().unwrap(),
                "--baseline",
                base_out.to_str().unwrap(),
                "--no-i2c",
                "--json",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect();
            assert_eq!(run_cli(&cmd_args), 0, "subcommand {sub} failed");
        }

        // disable-laser CLI returns 0 with verified tx_disable=1
        let dis_args: Vec<String> = [
            "zte-miniolt",
            "disable-laser",
            "--spi-root",
            paths.spi_driver_root.to_str().unwrap(),
            "--net-root",
            paths.net_root.to_str().unwrap(),
            "--runtime-state",
            paths.runtime_state_json.to_str().unwrap(),
            "--no-i2c",
            "--json",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        assert_eq!(run_cli(&dis_args), 0);

        drop(writer);
        let _ = fs::remove_dir_all(&root);
    }
}
