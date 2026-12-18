// SPDX-License-Identifier: GPL-2.0-only
//! Hardware discovery, optical capabilities, factory sync, MTD backup, and PON lifecycle commands.

use crate::domain::{
    clamp_supported_pon_mode_from_list, derive_short_equip_id, derive_supported_modes_from_hw,
    derive_vendor_id, extract_driver_mode_from_status_json, find_mtd_dev_in_proc,
    inject_capabilities_into_status_json, is_sym10g_calib_chip, normalize_pon_mode_name,
    normalize_unicast_mac, parse_factory_cache, parse_known_pon_mode, parse_kv_file_first,
    parse_supported_modes_bytes, pon_mode_to_id, truncate_utf8_bytes, FactoryVars,
};
use crate::sys::{
    MgrLock, SysCtx, CALIB_STATE, FACTORY_CACHE, MOD_AUTOLOAD_FILE, PONDCTL_BIN, POND_INIT,
    POND_SOCK, PON_CALIBRATE_BIN, PON_DEBUG_BIN,
};
use crate::uci_store::UciStore;
use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::Duration;
use zte_sys::json::JsonWriter;

const DT_CANDIDATE_DIRS: &[&str] = &[
    "/sys/firmware/devicetree/base/soc/ethernet@19000000/pon",
    "/sys/firmware/devicetree/base/soc/nppt@19000000/pon",
    "/proc/device-tree/soc/ethernet@19000000/pon",
    "/proc/device-tree/soc/nppt@19000000/pon",
];

pub fn find_pon_netdev(ctx: &SysCtx, uci: &UciStore<'_>) -> Option<String> {
    for drv_entry in ctx.read_dir_sorted("/sys/bus/platform/drivers/zx279133-pon") {
        let net_dir = drv_entry.join("net");
        if let Ok(rd) = fs::read_dir(&net_dir) {
            let mut net_entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
            net_entries.sort();
            for p in net_entries {
                if p.is_dir() {
                    if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                        if !name.is_empty() {
                            return Some(name.to_string());
                        }
                    }
                }
            }
        }
    }
    if let Some(dev) = uci.get("pon.main.device") {
        if !dev.is_empty() && ctx.is_dir(&format!("/sys/class/net/{dev}")) {
            return Some(dev);
        }
    }
    if ctx.is_dir("/sys/class/net/pon") {
        return Some("pon".to_string());
    }
    None
}

pub fn get_pon_dev(ctx: &SysCtx, uci: &UciStore<'_>) -> String {
    if let Some(dev) = find_pon_netdev(ctx, uci) {
        return dev;
    }
    if let Some(dev) = uci.get("pon.main.device") {
        if !dev.is_empty() {
            return dev;
        }
    }
    "pon".to_string()
}

pub fn find_pon_dt_dir(ctx: &SysCtx) -> Option<PathBuf> {
    if let Some(ref dt_override) = ctx.dt_dir_override {
        if dt_override.is_dir() {
            return Some(dt_override.clone());
        }
    }
    for &cand in DT_CANDIDATE_DIRS {
        let p = ctx.resolve(cand);
        if p.is_dir() {
            return Some(p);
        }
    }
    None
}

pub fn has_pon_hardware(ctx: &SysCtx, uci: &UciStore<'_>) -> bool {
    find_pon_dt_dir(ctx).is_some() || ctx.has_pon_char_dev() || find_pon_netdev(ctx, uci).is_some()
}

pub fn wait_for_driver(ctx: &SysCtx) -> bool {
    if !ctx.has_pon_char_dev() {
        let _ = ctx.run_modprobe_quiet("npu-pon");
    }
    let mut tries = ctx.driver_wait_retries;
    while tries > 0 {
        if ctx.has_pon_char_dev() {
            return true;
        }
        tries -= 1;
        if tries > 0 && ctx.driver_wait_sleep_ms > 0 {
            thread::sleep(Duration::from_millis(ctx.driver_wait_sleep_ms));
        }
    }
    false
}

pub fn has_gpon_i2c_bus(ctx: &SysCtx) -> bool {
    find_pon_dt_dir(ctx)
        .map(|d| d.join("zte,gpon-i2c").exists())
        .unwrap_or(false)
}

pub fn has_dual_bob_optics(ctx: &SysCtx) -> bool {
    find_pon_dt_dir(ctx)
        .map(|d| d.join("zte,gpon-i2c").exists() || d.join("gpon-txp-gpios").exists())
        .unwrap_or(false)
}

fn is_n6(ctx: &SysCtx) -> bool {
    zte_sys::pon::is_n6(&ctx.resolve("/proc/device-tree/compatible"))
}

pub fn has_symmetric_10g_optics(ctx: &SysCtx, uci: &UciStore<'_>) -> bool {
    if is_n6(ctx) {
        return true;
    }
    if uci.get("pon.main.symmetric_10g").as_deref() == Some("1") {
        return true;
    }
    if let Some(dt_dir) = find_pon_dt_dir(ctx) {
        if dt_dir.join("zte,symmetric-10g-bosa").exists() {
            return true;
        }
    }
    if let Some(calib) = ctx.read_text(CALIB_STATE) {
        if let Some(chip) = parse_kv_file_first(&calib, "calib_chip") {
            if is_sym10g_calib_chip(&chip) {
                return true;
            }
        }
    }
    false
}

pub fn detect_supported_pon_modes(ctx: &SysCtx, uci: &UciStore<'_>) -> Vec<&'static str> {
    let dt_dir = find_pon_dt_dir(ctx);
    if let Some(ref d) = dt_dir {
        if let Ok(raw) = fs::read(d.join("zte,supported-pon-modes")) {
            let parsed = parse_supported_modes_bytes(&raw);
            if !parsed.is_empty() {
                return parsed;
            }
        }
    }
    if is_n6(ctx) {
        return vec!["xgpon", "xgspon", "10gepon_sym"];
    }
    let dual = has_dual_bob_optics(ctx);
    let sym10g = has_symmetric_10g_optics(ctx, uci);
    let aux_epon = dt_dir
        .as_ref()
        .map(|d| d.join("zte,aux-bob-epon").exists())
        .unwrap_or(false);
    derive_supported_modes_from_hw(dual, sym10g, aux_epon)
}

pub fn is_pon_mode_supported(ctx: &SysCtx, uci: &UciStore<'_>, raw: &str) -> bool {
    let want = match parse_known_pon_mode(raw) {
        Some(m) => m,
        None => return false,
    };
    detect_supported_pon_modes(ctx, uci).contains(&want)
}

pub fn clamp_supported_pon_mode(ctx: &SysCtx, uci: &UciStore<'_>, raw: &str) -> &'static str {
    let supported = detect_supported_pon_modes(ctx, uci);
    clamp_supported_pon_mode_from_list(raw, &supported)
}

pub fn emit_capabilities_json(ctx: &SysCtx, uci: &UciStore<'_>) -> String {
    let dual = has_dual_bob_optics(ctx);
    let sym10g = has_symmetric_10g_optics(ctx, uci);
    let modes = detect_supported_pon_modes(ctx, uci);

    let mut w = JsonWriter::with_capacity(128);
    w.begin_obj();
    w.kv_bool("dual_bob", dual);
    w.kv_bool("symmetric_10g", sym10g);
    w.key_arr("supported_modes");
    for m in modes {
        w.val_str(m);
    }
    w.end_arr();
    w.end_obj();
    w.into_string()
}

pub fn cmd_status_json(ctx: &SysCtx, uci: &UciStore<'_>) -> (i32, String, String) {
    let caps = emit_capabilities_json(ctx, uci);
    let ponctl = ctx.ponctl_path();
    if !SysCtx::is_executable_path(&ponctl) {
        let out = format!("{{\"schema_version\":2,\"capabilities\":{caps}}}\n");
        return (0, out, String::new());
    }
    match ctx.run_capture(&ponctl, &["status-json"], &[]) {
        Ok((rc, stdout, stderr)) => {
            if rc != 0 {
                let out = if stdout.is_empty() || stdout.ends_with('\n') {
                    stdout
                } else {
                    format!("{stdout}\n")
                };
                return (rc, out, stderr);
            }
            let injected = inject_capabilities_into_status_json(&stdout, &caps);
            (0, format!("{injected}\n"), stderr)
        }
        Err(e) => (
            1,
            String::new(),
            format!("zte-pon-mgr: failed to execute {}: {e}\n", ponctl.display()),
        ),
    }
}

pub fn load_factory_vars(ctx: &SysCtx, refresh: bool) -> FactoryVars {
    if refresh || !ctx.is_nonempty_file(FACTORY_CACHE) {
        let ponctl = ctx.ponctl_path();
        if SysCtx::is_executable_path(&ponctl) {
            let _ = ctx.run_quiet(&ponctl, &["factory", "--refresh"], &[]);
        }
    }
    match ctx.read_text(FACTORY_CACHE) {
        Some(content) => parse_factory_cache(&content),
        None => FactoryVars::default(),
    }
}

pub fn sync_factory_defaults(
    ctx: &SysCtx,
    uci: &mut UciStore<'_>,
    refresh: bool,
) -> Result<FactoryVars, String> {
    let vars = load_factory_vars(ctx, refresh);
    let cur_sn = uci.get("pon.main.serial_number").unwrap_or_default();
    if !cur_sn.is_empty() && !zte_sys::pon::valid_sn(&cur_sn) {
        return Err(zte_sys::pon::SN_DIAGNOSTIC.to_string());
    }
    if cur_sn.is_empty() && vars.sn.is_empty() {
        return Err(if vars.invalid_sn {
            zte_sys::pon::SN_DIAGNOSTIC.to_string()
        } else {
            "factory parameter partition unavailable".to_string()
        });
    }

    uci.ensure_pkg_file("pon");
    let mut changed = false;
    if uci.get("pon.main").is_none() {
        uci.set_section("pon", "main", "pon");
        changed = true;
    }

    // Only fill empty hardware identity fields when explicitly requested via sync-factory;
    // NEVER backfill factory RegID/LOID and NEVER overwrite LuCI-configured values.
    let eff_sn = if cur_sn.is_empty() {
        uci.set_opt("pon", "main", "serial_number", &vars.sn);
        changed = true;
        vars.sn.clone()
    } else {
        cur_sn
    };

    let vid = derive_vendor_id(&eff_sn, &vars.vendor_id);
    if uci
        .get("pon.main.vendor_id")
        .unwrap_or_default()
        .is_empty()
        && !vid.is_empty()
    {
        uci.set_opt("pon", "main", "vendor_id", &vid);
        changed = true;
    }

    let eqid = derive_short_equip_id(&vars.model);
    if uci
        .get("pon.main.equipment_id")
        .unwrap_or_default()
        .is_empty()
        && !eqid.is_empty()
    {
        uci.set_opt("pon", "main", "equipment_id", &eqid);
        changed = true;
    }

    if uci
        .get("pon.main.hardware_version")
        .unwrap_or_default()
        .is_empty()
        && !vars.hw_ver.is_empty()
    {
        let short_hw = truncate_utf8_bytes(&vars.hw_ver, 14);
        uci.set_opt("pon", "main", "hardware_version", short_hw);
        changed = true;
    }

    if changed {
        uci.commit("pon");
    }
    Ok(vars)
}

pub fn migrate_legacy_pon_mac(ctx: &SysCtx, uci: &mut UciStore<'_>, pon_dev: &str) -> bool {
    let raw_mac = uci
        .get("pon.main.macaddr")
        .filter(|s| !s.is_empty())
        .or_else(|| uci.get("pon.main.pon_mac").filter(|s| !s.is_empty()));
    let raw_mac = match raw_mac {
        Some(m) => m,
        None => return false,
    };

    let norm_mac = normalize_unicast_mac(&raw_mac);
    let mut changed = false;
    let mut migrated = false;

    if uci.pkg_file_exists("network") {
        if let Some(mac) = norm_mac {
            let net = uci.load_package("network");
            let mut pon_sec: Option<String> = None;
            let mut pon_cur = String::new();
            for (sec_id, sec) in net.sections_with_ids() {
                if sec.stype == "device" && sec.get_value("name").as_deref() == Some(pon_dev) {
                    pon_sec = Some(sec_id);
                    pon_cur = sec.get_value("macaddr").unwrap_or_default();
                }
            }
            match pon_sec {
                None => {
                    if let Some(new_sec) = uci.add_section("network", "device") {
                        if uci.set_opt("network", &new_sec, "name", pon_dev)
                            && uci.set_opt("network", &new_sec, "macaddr", &mac)
                            && uci.commit("network")
                        {
                            changed = true;
                            migrated = true;
                        }
                    }
                }
                Some(ref sec_id) if pon_cur.is_empty() => {
                    if uci.set_opt("network", sec_id, "macaddr", &mac) && uci.commit("network") {
                        changed = true;
                        migrated = true;
                    }
                }
                Some(_) => {
                    migrated = true;
                }
            }
        }
    }

    if migrated {
        uci.delete_opt("pon", "main", "macaddr");
        uci.delete_opt("pon", "main", "pon_mac");
        uci.commit("pon");
    }
    let _ = ctx;
    changed
}

pub fn sync_npu_pon_initial_mode(ctx: &SysCtx, mode: &str) {
    if !ctx.is_file(MOD_AUTOLOAD_FILE) {
        return;
    }
    let mode_id = pon_mode_to_id(mode);
    let want_line = if mode_id == "7" {
        "npu-pon".to_string()
    } else {
        format!("npu-pon initial_mode={mode_id}")
    };
    let cur_line = ctx
        .read_text(MOD_AUTOLOAD_FILE)
        .and_then(|s| s.lines().next().map(|l| l.trim_end_matches('\r').to_string()))
        .unwrap_or_default();
    if cur_line != want_line {
        let _ = ctx.atomic_write_text(MOD_AUTOLOAD_FILE, &format!("{want_line}\n"));
    }
}

pub fn driver_current_pon_mode(ctx: &SysCtx) -> Option<&'static str> {
    let ponctl = ctx.ponctl_path();
    if !SysCtx::is_executable_path(&ponctl) {
        return None;
    }
    let (rc, stdout, _) = ctx.run_capture(&ponctl, &["status", "--json"], &[]).ok()?;
    if rc != 0 {
        return None;
    }
    extract_driver_mode_from_status_json(&stdout)
}

/// Delete only the daemon instance. Removing the whole procd service would
/// unregister its config.change trigger and prevent re-enable or rollback.
pub fn stop_pon_instance(ctx: &SysCtx) -> bool {
    let init = ctx.resolve(POND_INIT);
    if !SysCtx::is_executable_path(&init) {
        return false;
    }
    if ctx.run_quiet(&init, &["running"], &[]) {
        if !ctx.run_quiet(&init, &["stop", "instance1"], &[]) {
            return false;
        }
        if ctx.run_quiet(&init, &["running"], &[]) {
            return false;
        }
    }
    true
}

pub fn stop_pon(ctx: &SysCtx, pon_dev: Option<&str>) -> Result<(), String> {
    let mut errors = String::new();
    if !stop_pon_instance(ctx) {
        errors.push_str(" zte-pond");
    }
    if let Some(dev) = pon_dev {
        if !dev.is_empty() && !ctx.run_ip_quiet(&["link", "set", "dev", dev, "down"]) {
            errors.push_str(" netdev");
        }
    }
    let ponctl = ctx.ponctl_path();
    if !ctx.has_pon_char_dev() || !ctx.run_quiet(&ponctl, &["stop"], &[]) {
        errors.push_str(" driver");
    }
    if !errors.is_empty() {
        return Err(format!("光口停用未完成，失败项：{errors}"));
    }
    Ok(())
}

pub(crate) fn needs_calibration(state: &str, want_mode: &str, n6: bool) -> bool {
    let field = |key| parse_kv_file_first(state, key);
    if state.is_empty()
        || matches!(
            field("calib_status").as_deref(),
            Some("failed" | "missing" | "i2c_unavailable")
        )
    {
        return true;
    }
    if n6
        && (field("calib_chip").as_deref() != Some("GN28L96")
            || !matches!(
                field("calib_status").as_deref(),
                Some("applied" | "already_calibrated")
            ))
    {
        return true;
    }
    if field("calib_format").as_deref() != Some("bin") {
        return n6;
    }
    field("calib_requested_mode")
        .as_deref()
        .and_then(parse_known_pon_mode)
        != Some(want_mode)
}

pub fn apply_pon(
    ctx: &SysCtx,
    uci: &mut UciStore<'_>,
    action: &str,
    force_reinit: bool,
    quiet: bool,
) -> Result<(), String> {
    if !has_pon_hardware(ctx, uci) {
        if action == "boot" {
            return Ok(());
        }
        return Err("未检测到 PON 硬件".to_string());
    }

    let _lock = MgrLock::acquire(ctx)?;
    ctx.sync_fs();

    let ponctl = ctx.ponctl_path();
    // Warm up factory cache without mutating blank UCI fields in /etc/config/pon
    if !ctx.is_nonempty_file(FACTORY_CACHE) && SysCtx::is_executable_path(&ponctl) {
        let _ = ctx.run_quiet(&ponctl, &["factory"], &[]);
    }

    let enabled = uci
        .get("pon.main.enabled")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "1".to_string());
    let auto_cal = uci
        .get("pon.main.auto_calibrate")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "1".to_string());

    let mut net_migrated = false;
    let mut pon_dev = find_pon_netdev(ctx, uci);
    if let Some(ref dev) = pon_dev {
        if migrate_legacy_pon_mac(ctx, uci, dev) {
            net_migrated = true;
        }
    }

    if enabled == "0" {
        stop_pon(ctx, pon_dev.as_deref())?;
        return Ok(());
    }

    let explicit_sn = uci.get("pon.main.serial_number").unwrap_or_default();
    if !explicit_sn.is_empty() && !zte_sys::pon::valid_sn(&explicit_sn) {
        return Err(zte_sys::pon::SN_DIAGNOSTIC.to_string());
    }
    if explicit_sn.is_empty()
        && ctx.read_text(FACTORY_CACHE).is_some_and(|s| parse_factory_cache(&s).invalid_sn)
    {
        ctx.logger(Some("daemon.warn"), zte_sys::pon::SN_DIAGNOSTIC);
    }

    if !wait_for_driver(ctx) {
        return Err("/dev/zte-pon is not available".to_string());
    }

    pon_dev = find_pon_netdev(ctx, uci);
    if let Some(ref dev) = pon_dev {
        if migrate_legacy_pon_mac(ctx, uci, dev) {
            net_migrated = true;
        }
    }
    let old_mac = pon_dev
        .as_deref()
        .and_then(|d| ctx.read_trimmed(&format!("/sys/class/net/{d}/address")));

    let raw_mode = uci.get("pon.main.mode").unwrap_or_default();
    let want_mode: &'static str = if raw_mode.is_empty() {
        clamp_supported_pon_mode(ctx, uci, "xgpon")
    } else if is_pon_mode_supported(ctx, uci, &raw_mode) {
        normalize_pon_mode_name(&raw_mode)
    } else if is_n6(ctx) {
        // A different PON mode would select a different factory LUT.
        return Err("当前光模块没有该制式的校准数据，请选择 XG-PON、XGS-PON 或对称 10G-EPON。".to_string());
    } else {
        let clamped = clamp_supported_pon_mode(ctx, uci, &raw_mode);
        ctx.logger(
            Some("daemon.warn"),
            &format!(
                "Unsupported PON mode '{raw_mode}' for current optical hardware; clamped pon.main.mode to '{clamped}'"
            ),
        );
        if uci.pkg_file_exists("pon") {
            if uci.get("pon.main").is_none() {
                uci.set_section("pon", "main", "pon");
            }
            if uci.set_opt("pon", "main", "mode", clamped) {
                uci.commit("pon");
            }
        }
        clamped
    };

    sync_npu_pon_initial_mode(ctx, want_mode);
    let drv_mode = driver_current_pon_mode(ctx);
    let mut mode_switch = false;
    if force_reinit || drv_mode.is_some_and(|dm| dm != want_mode) {
        mode_switch = true;
        if !stop_pon_instance(ctx) {
            return Err("切换制式时未能停止 zte-pond".to_string());
        }
        if let Some(ref dev) = pon_dev {
            if !ctx.run_ip_quiet(&["link", "set", "dev", dev, "down"]) {
                return Err("切换制式时未能停用光口接口".to_string());
            }
        }
    }

    let apply_args: &[&str] = if force_reinit {
        &["apply", "--reinit"]
    } else {
        &["apply"]
    };
    let apply_ok = if quiet {
        ctx.run_quiet(&ponctl, apply_args, &[])
    } else {
        ctx.run_passthrough(&ponctl, apply_args) == 0
    };
    if !apply_ok {
        return Err("zte-ponctl apply failed".to_string());
    }

    let cal_bin = ctx.resolve(PON_CALIBRATE_BIN);
    if auto_cal == "1" {
        let n6 = is_n6(ctx);
        let state = ctx.read_text(CALIB_STATE).unwrap_or_default();
        if needs_calibration(&state, want_mode, n6) {
            // A hardware marker only says a LUT was loaded, not which mode it belongs to.
            let args: &[&str] = if n6 || !state.is_empty() { &["--force"] } else { &[] };
            let ok = SysCtx::is_executable_path(&cal_bin) && ctx.run_quiet(&cal_bin, args, &[]);
            if n6 && !ok {
                let _ = ctx.run_quiet(&ponctl, &["stop"], &[]);
                return Err(format!("光模块校准失败，请检查 {want_mode} 对应的原厂校准文件和光模块型号"));
            }
        }
    }

    if let Some(ref dev) = pon_dev {
        let _ = ctx.run_ip_quiet(&["link", "set", "dev", dev, "up"]);
    }

    let new_mac = pon_dev
        .as_deref()
        .and_then(|d| ctx.read_trimmed(&format!("/sys/class/net/{d}/address")));
    if net_migrated
        || old_mac
            .as_deref()
            .zip(new_mac.as_deref())
            .is_some_and(|(o, n)| !o.is_empty() && !n.is_empty() && o != n)
    {
        let _ = ctx.run_ubus_quiet(&["call", "network", "reload"]);
    }

    let init = ctx.resolve(POND_INIT);
    if SysCtx::is_executable_path(&init) {
        let pond_running = !ctx.find_zte_pond_pids().is_empty();
        if !mode_switch && pond_running {
            if !ctx.signal_zte_pond_hup() {
                return Err("zte-pond 未接受重载信号".to_string());
            }
        } else if !ctx.run_quiet(&init, &["start"], &[("ZTE_PON_ALREADY_APPLIED", "1")]) {
            return Err("zte-pond 启动失败".to_string());
        }
    }

    ctx.logger(None, &format!("Applied native PON settings ({action})"));
    Ok(())
}

pub fn dump_mtd_partition(ctx: &SysCtx, kind: &str, out_abs: &str) -> Result<String, String> {
    let proc_mtd = ctx.read_text("/proc/mtd").unwrap_or_default();
    let mut found: Option<(String, String)> = None;

    if kind == "param" {
        for &part_name in &["parameter tags", "parameter_tags", "tagparam"] {
            if let Some(dev) = find_mtd_dev_in_proc(&proc_mtd, part_name) {
                found = Some((dev, part_name.to_string()));
                break;
            }
        }
    } else {
        if let Some(calib) = ctx.read_text(CALIB_STATE) {
            if let Some(state_part) = parse_kv_file_first(&calib, "calib_part_name") {
                if !matches!(state_part.as_str(), "" | "none" | "missing") {
                    if let Some(dev) = find_mtd_dev_in_proc(&proc_mtd, &state_part) {
                        found = Some((dev, state_part));
                    }
                }
            }
        }
        if found.is_none() {
            for &part_name in &[
                "GN25L95_datas",
                "GN25L95-datas",
                "wlan",
                "usercfg",
                "parameter tags",
            ] {
                if let Some(dev) = find_mtd_dev_in_proc(&proc_mtd, part_name) {
                    found = Some((dev, part_name.to_string()));
                    break;
                }
            }
        }
    }

    let (dev, part_name) = match found {
        Some((d, p)) if ctx.resolve(&d).exists() => (d, p),
        _ => return Err(format!("MTD partition ({kind}) not found")),
    };

    ctx.secure_copy_file_0600(&dev, out_abs)
        .map_err(|_| format!("Failed reading {dev}"))?;

    let mut w = JsonWriter::with_capacity(160);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("path", out_abs);
    w.kv_str("device", &dev);
    w.kv_str("partition", &part_name);
    w.end_obj();
    Ok(format!("{}\n", w.into_string()))
}

pub fn cmd_sync_factory(ctx: &SysCtx, uci: &mut UciStore<'_>) -> Result<String, String> {
    let vars = {
        let mut lock = MgrLock::acquire(ctx)?;
        let vars = sync_factory_defaults(ctx, uci, true)?;
        lock.release();
        vars
    };

    if ctx.has_pon_char_dev() {
        let _ = apply_pon(ctx, uci, "sync-factory", false, true);
    }

    let eqid = derive_short_equip_id(&vars.model);
    let vid = derive_vendor_id(&vars.sn, &vars.vendor_id);

    // Security redaction: NEVER expose plaintext factory_regid or factory_loid, only booleans!
    let mut w = JsonWriter::with_capacity(256);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("sn", &vars.sn);
    w.kv_str("model", &vars.model);
    w.kv_str("equipment_id", &eqid);
    w.kv_str("hw_ver", &vars.hw_ver);
    w.kv_str("vendor_id", &vid);
    w.kv_bool("regid_set", !vars.regid.is_empty());
    w.kv_bool("loid_set", !vars.loid.is_empty());
    w.end_obj();
    Ok(format!("{}\n", w.into_string()))
}

pub fn cmd_register(ctx: &SysCtx, uci: &UciStore<'_>, capture: bool) -> Result<String, String> {
    let _lock = MgrLock::acquire(ctx)?;
    if !wait_for_driver(ctx) {
        return Err("/dev/zte-pon is not ready".to_string());
    }
    let ponctl = ctx.ponctl_path();
    let ok_apply = if capture {
        ctx.run_quiet(&ponctl, &["apply"], &[])
    } else {
        ctx.run_passthrough(&ponctl, &["apply"]) == 0
    };
    if !ok_apply {
        return Err("zte-ponctl apply failed".to_string());
    }
    let ok_rereg = if capture {
        ctx.run_quiet(&ponctl, &["reregister"], &[])
    } else {
        ctx.run_passthrough(&ponctl, &["reregister"]) == 0
    };
    if !ok_rereg {
        return Err("zte-ponctl reregister failed".to_string());
    }
    if let Some(dev) = find_pon_netdev(ctx, uci) {
        let _ = ctx.run_ip_quiet(&["link", "set", "dev", &dev, "up"]);
    }
    Ok("{\"ok\":true}\n".to_string())
}

pub fn cmd_calibrate(ctx: &SysCtx) -> Result<String, String> {
    let _lock = MgrLock::acquire(ctx)?;
    if !wait_for_driver(ctx) {
        return Err("/dev/zte-pon is not ready".to_string());
    }
    let ponctl = ctx.ponctl_path();
    if !ctx.run_quiet(&ponctl, &["recalibrate"], &[]) {
        return Err("zte-ponctl recalibrate failed".to_string());
    }
    Ok("{\"ok\":true}\n".to_string())
}

pub fn cmd_collect_debug(ctx: &SysCtx) -> Result<String, String> {
    let _lock = MgrLock::acquire(ctx)?;
    let dbg_bin = ctx.resolve(PON_DEBUG_BIN);
    let (rc, stdout, _) = ctx
        .run_capture(&dbg_bin, &["collect"], &[])
        .map_err(|_| "Diagnostic archive generation failed".to_string())?;
    if rc != 0 {
        return Err("Diagnostic archive generation failed".to_string());
    }
    let out = stdout
        .lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .map(|l| l.trim().to_string())
        .unwrap_or_default();
    if out.is_empty() || !ctx.is_file(&out) {
        return Err("Diagnostic archive generation failed".to_string());
    }
    ctx.chmod_0600(&out)
        .map_err(|_| "Diagnostic archive generation failed".to_string())?;

    let mut w = JsonWriter::with_capacity(128);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("path", &out);
    w.kv_str("filename", "zte-pon-debug.tar.gz");
    w.end_obj();
    Ok(format!("{}\n", w.into_string()))
}

pub fn cmd_hw_regs(ctx: &SysCtx) -> (i32, String) {
    let dbg_bin = ctx.resolve(PON_DEBUG_BIN);
    let mut out = String::new();
    if SysCtx::is_executable_path(&dbg_bin) {
        if let Ok((_, s, e)) = ctx.run_capture(&dbg_bin, &["summary"], &[]) {
            out.push_str(&s);
            out.push_str(&e);
        }
        out.push_str("\n=== [4] ZX279133 PON / NPU Hardware Registers ===\n");
        if let Ok((_, s, e)) = ctx.run_capture(&dbg_bin, &["regs"], &[]) {
            out.push_str(&s);
            out.push_str(&e);
        }
    } else {
        let ponctl = ctx.ponctl_path();
        if let Ok((_, s, e)) = ctx.run_capture(&ponctl, &["status"], &[]) {
            out.push_str(&s);
            out.push_str(&e);
        }
    }
    (0, out)
}

pub fn cmd_events(ctx: &SysCtx) -> Result<i32, String> {
    let pondctl = ctx.resolve(PONDCTL_BIN);
    if ctx.is_socket(POND_SOCK) && SysCtx::is_executable_path(&pondctl) {
        Ok(ctx.run_passthrough(&pondctl, &["events", "--after", "0"]))
    } else {
        Err("zte-pond 事件服务不可用".to_string())
    }
}
