// SPDX-License-Identifier: GPL-2.0-only
//! BOSA Optical Calibration CLI (`main_pon_calibrate`): GN28L95/GN28L96/GN28L97/UX3360/UX3361/UX3326S
//! I2C calibration, SFF-8472/UX3326S DDM reading, MTD TAGH0201 factory parameter parsing, and CRC32 check.

pub mod format;
pub mod i2c;
pub mod sources;

pub use format::{
    bytes_all_zero, decode_sff8472_ddm, decode_ux3326s_ddm, find_mtd_in_proc_text,
    gn28l95_count_a2_writes, gn28l96_count_a2_writes, gn28l96_lower_writable,
    gn28l96_page81_writable, gn28l96_upper_writable, is_gn28l95_blob, is_valid_gpon_sn12,
    mw_to_dbm, parse_ascii_reg_table, parse_bob_config_text, parse_hex_token_byte,
    parse_ini_section_bytes, parse_oem_scalar_int_text, parse_paramtag_buf, pon_mode_from_str,
    pon_mode_is_epon, ux3326s_pack_10bit, ux3326s_pack_6bit, ux3326s_validate_calib_blob,
    validate_bosa_1k_blob, Bosa1kValidation, CalibCfgMap, CalibError, DdmReading, FactoryInfo,
    DDM_FLOOR_DBM, GN28L95_A2_LOWER_MASK, GN28L95_TABLE2_MASK, UX3326S_FILE_SIZE,
    UX3326S_PAYLOAD_SIZE,
};
pub use i2c::{
    program_gn28l95_ascii, program_gn28l95_bin, program_gn28l96_bin, program_gn28l97_ascii,
    program_ux3326s_bin, program_ux_ini, BosaI2c, LinuxI2cDev, ProgramOutcome, BOSA_I2C_ADDR_A0,
    BOSA_I2C_ADDR_A2, UX3326S_I2C_ADDR,
};
pub use sources::{
    find_mtd_dev, find_pon_i2c_bus, ZTE_FTTR_CTRL_PATH, ZTE_PON_CALIB_LOCK, ZTE_PON_CALIB_STATE,
};

use crate::common::{ensure_netdev_up, has_mock_root, resolve_sys_path, sleep_us};
use sources::{
    detect_pon_mode, find_bin_in_mounts, find_gn_ascii_in_mounts, find_ux_ini_in_mounts,
    scan_oem_bob_config, write_calib_state_file, CalibLockGuard, CalibMountSet, CalibTargetKind,
};
use std::fs;
use zte_sys::json::JsonWriter;

/* --- Subcommands: DDM, Factory TAGH0201, Binary Verify/Program, UX3326S FTTR --- */

fn cmd_ddm(bus_opt: Option<i32>, as_json: bool) -> i32 {
    let Some(bus) = bus_opt.or_else(|| find_pon_i2c_bus(None)) else { return 1 };
    let mut a2_60 = [0u8; 10];
    let mut page = [0u8; 1];
    let mut have_page = false;
    let mut read_ok = false;

    if let Ok(mut dev) = LinuxI2cDev::open(bus) {
        if dev.read(BOSA_I2C_ADDR_A2, 0x7f, &mut page).is_ok() {
            have_page = true;
        }
        if dev.read(BOSA_I2C_ADDR_A2, 0x60, &mut a2_60).is_ok() {
            read_ok = true;
        }
    }

    let ddm = if read_ok {
        decode_sff8472_ddm(&a2_60)
    } else {
        None
    };

    if as_json {
        let mut jw = JsonWriter::with_capacity(256);
        jw.begin_obj();
        jw.kv_i64("i2c_bus", bus as i64);
        jw.kv_bool("read_ok", read_ok);
        if have_page {
            jw.kv_str("a2_page", &format!("0x{:02x}", page[0]));
        } else {
            jw.kv_str("a2_page", "unavailable");
        }
        jw.kv_bool("valid_ddm", ddm.is_some());
        if let Some(d) = ddm {
            jw.kv_f64("temp_c", d.temp_c, 2);
            jw.kv_f64("vcc_v", d.vcc_v, 3);
            jw.kv_f64("tx_bias_ma", d.tx_bias_ma, 2);
            jw.kv_f64("tx_power_dbm", d.tx_power_dbm, 2);
            jw.kv_f64("rx_power_dbm", d.rx_power_dbm, 2);
        }
        jw.end_obj();
        println!("{}", jw.into_string());
    } else {
        println!("i2c_bus={bus}");
        println!(
            "a2_page={}",
            if have_page {
                format!("0x{:02x}", page[0])
            } else {
                "unavailable".to_string()
            }
        );
        if let Some(d) = ddm {
            println!("temp_c={:.2}", d.temp_c);
            println!("vcc_v={:.3}", d.vcc_v);
            println!("tx_bias_ma={:.2}", d.tx_bias_ma);
            println!("tx_power_dbm={:.2}", d.tx_power_dbm);
            println!("rx_power_dbm={:.2}", d.rx_power_dbm);
        } else {
            println!(
                "a2_status={}",
                if read_ok { "all-zero" } else { "unavailable" }
            );
        }
    }
    if read_ok { 0 } else { 1 }
}

fn cmd_factory(file_opt: Option<&str>, as_json: bool) -> i32 {
    let mut part_label = "file".to_string();
    let data = if let Some(path) = file_opt {
        match fs::read(path) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("zte-pon-calibrate: cannot read {path}: {e}");
                return 1;
            }
        }
    } else if let Ok(b) = fs::read(resolve_sys_path(None, "/tagparam/paramtag")) {
        part_label = "tagparam".to_string();
        b
    } else {
        let mut found = None;
        for part in ["parameter tags", "parameter_tags", "tagparam"] {
            if let Some((dev, pidx)) = find_mtd_dev(None, part) {
                part_label = pidx;
                if let Ok(b) = fs::read(&dev) {
                    found = Some(b);
                    break;
                }
            }
        }
        match found {
            Some(b) => b,
            None => {
                eprintln!("zte-pon-calibrate: factory parameter partition unavailable");
                return 1;
            }
        }
    };

    let mut info = match parse_paramtag_buf(&data) {
        Ok(i) => i,
        Err(e) => {
            eprintln!("zte-pon-calibrate: paramtag parse failed: {e}");
            return 1;
        }
    };
    info.param_part = part_label;

    if as_json {
        let mut jw = JsonWriter::with_capacity(256);
        jw.begin_obj();
        jw.kv_str("param_partition", &info.param_part);
        jw.kv_str("model", &info.model);
        jw.kv_str("hw_ver", &info.hw_ver);
        jw.kv_str("sn", &info.sn);
        jw.kv_str("vendor_id", &info.vendor_id);
        jw.kv_str("vssn", &info.vssn);
        jw.kv_str("mac", &info.mac);
        jw.kv_str(
            "regid",
            if info.regid.is_empty() { "" } else { "***SET***" },
        );
        jw.kv_str("loid", &info.loid);
        jw.kv_bool("has_loid_password", !info.loid_passwd.is_empty());
        jw.end_obj();
        println!("{}", jw.into_string());
    } else {
        println!(
            "param_partition={}\nmodel={}\nhw_ver={}\nsn={}\nvendor_id={}\nvssn={}\nmac={}\nregid={}\nloid={}\nhas_loid_password={}",
            info.param_part,
            info.model,
            info.hw_ver,
            info.sn,
            info.vendor_id,
            info.vssn,
            info.mac,
            if info.regid.is_empty() { "" } else { "***SET***" },
            info.loid,
            if info.loid_passwd.is_empty() { 0 } else { 1 }
        );
    }
    0
}

fn cmd_verify_bin(blob_path: &str) -> i32 {
    let data = match fs::read(blob_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("zte-pon-calibrate: cannot open {blob_path}: {e}");
            return 1;
        }
    };
    if data.len() == UX3326S_FILE_SIZE {
        match ux3326s_validate_calib_blob(&data) {
            Ok((_stored, calc)) => {
                println!(
                    "calib_status=verified\ncalib_chip=UX3326S\ncalib_size={}\ncalib_crc32=0x{calc:08x}",
                    data.len()
                );
                0
            }
            Err(e) => {
                eprintln!("zte-pon-calibrate: UX3326S verify failed: {e}");
                1
            }
        }
    } else {
        match validate_bosa_1k_blob(blob_path, &data) {
            Ok(v) => {
                let chip = if v.is_gn28l95 { "GN28L95" } else { "GN28L96" };
                let bytes = if v.is_gn28l95 {
                    gn28l95_count_a2_writes()
                } else {
                    gn28l96_count_a2_writes()
                };
                println!(
                    "calib_status=verified\ncalib_chip={chip}\ncalib_size={}\ncalib_crc32=0x{:08x}\ncalib_bytes={bytes}",
                    data.len(),
                    v.crc32
                );
                0
            }
            Err(e) => {
                eprintln!("zte-pon-calibrate: BOSA binary verify failed: {e}");
                1
            }
        }
    }
}

fn run_bin_calib_file(
    blob_path: &str,
    bus: i32,
    force: bool,
    mode: u8,
    n6: bool,
) -> Result<ProgramOutcome, String> {
    let data = fs::read(blob_path).map_err(|e| format!("cannot open {blob_path}: {e}"))?;
    let val = format::validate_bin_for_mode(blob_path, &data, mode, n6).map_err(|e| {
        format!(
            "{} calibration profile rejected: {e}",
            zte_sys::pon::mode_name(mode)
        )
    })?;
    // A per-chip marker cannot prove which symmetric/asymmetric LUT was loaded.
    let force = force
        || (!val.is_gn28l95
            && !fs::read_to_string(resolve_sys_path(None, ZTE_PON_CALIB_STATE)).is_ok_and(|s| {
                let requested = format!("calib_requested_mode={}", zte_sys::pon::mode_name(mode));
                s.lines().any(|line| line == requested)
                    && s.lines().any(|line| line == "calib_chip=GN28L96")
                    && s.lines().any(|line| {
                        matches!(
                            line,
                            "calib_status=applied" | "calib_status=already_calibrated"
                        )
                    })
            }));
    let mut dev = LinuxI2cDev::open(bus).map_err(|e| format!("cannot open /dev/i2c-{bus}: {e}"))?;
    let res = if val.is_gn28l95 {
        program_gn28l95_bin(&mut dev, &data, val.crc32, force)
    } else {
        program_gn28l96_bin(&mut dev, &data, val.crc32, force)
    }
    .map_err(|e| format!("I2C write failed: {e}"))?;

    let status = if res.already_calibrated {
        "already_calibrated"
    } else {
        "applied"
    };
    println!(
        "calib_status={status}\ncalib_bus={bus}\ncalib_chip={}\n\
         calib_a0_eeprom={}\ncalib_crc32=0x{:08x}\ncalib_bytes={}\n\
         apd_lut_head=0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x}\n\
         calib_a2_60=0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x}",
        res.chip,
        if res.a0_present { 1 } else { 0 },
        res.crc32,
        res.wrote,
        res.apd_head[0], res.apd_head[1], res.apd_head[2], res.apd_head[3],
        res.a2_60[0], res.a2_60[1], res.a2_60[2], res.a2_60[3], res.a2_60[4],
        res.a2_60[5], res.a2_60[6], res.a2_60[7], res.a2_60[8], res.a2_60[9],
    );
    Ok(res)
}

fn assert_ux3326s_tx_disable() {
    let ctrl = resolve_sys_path(None, ZTE_FTTR_CTRL_PATH);
    if ctrl.exists() {
        let _ = fs::write(ctrl, "tx_disable 1\n");
    }
}

fn cmd_ux3326s_calibrate(blob_path: &str, bus: i32, force: bool, verify: bool) -> i32 {
    let data = match fs::read(blob_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("zte-pon-calibrate: cannot open {blob_path}: {e}");
            return 1;
        }
    };
    assert_ux3326s_tx_disable();
    let mut dev = match LinuxI2cDev::open(bus) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("zte-pon-calibrate: cannot open /dev/i2c-{bus}: {e}");
            return 1;
        }
    };
    match program_ux3326s_bin(&mut dev, &data, force, verify) {
        Ok(res) => {
            assert_ux3326s_tx_disable();
            println!(
                "fttr_calib_status={}\nfttr_chip={}\nfttr_crc32=0x{:08x}\nfttr_bytes_written={}\nfttr_pages_verified={}",
                if res.already_calibrated { "already-calibrated" } else { "calibrated" },
                res.chip,
                res.crc32,
                res.wrote,
                res.pages_verified
            );
            0
        }
        Err(e) => {
            assert_ux3326s_tx_disable();
            eprintln!("zte-pon-calibrate: UX3326S calibration failed: {e}");
            1
        }
    }
}

/// Multi-call applet entry point for `zte-pon-calibrate` (C-style `args[0]` = applet basename).
pub fn main_pon_calibrate(args: &[String]) -> i32 {
    let mut force = false;
    let mut step_arg = "all".to_string();
    let mut bus_arg: Option<i32> = None;
    let mut as_json = false;
    let mut verify = true;
    let mut subcmd: Option<String> = None;
    let mut sub_arg: Option<String> = None;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--force" | "-f" => force = true,
            "--json" | "-j" => as_json = true,
            "--no-verify" => verify = false,
            "--step" if i + 1 < args.len() => {
                i += 1;
                step_arg = args[i].clone();
            }
            "--bus" if i + 1 < args.len() => {
                i += 1;
                bus_arg = args[i].parse::<i32>().ok();
            }
            "--file" if i + 1 < args.len() => {
                i += 1;
                sub_arg = Some(args[i].clone());
            }
            "-h" | "--help" => {
                println!(
                    "Usage: zte-pon-calibrate [--force] [--bus N] [--step all|1..8] [bus]\n\
                     Subcommands: ddm | factory [--file <path>] | verify-bin <blob> | calibrate-bin <blob> [bus] | ux3326s <bob_ux3326s.bin> [--bus N]"
                );
                return 0;
            }
            tok => {
                if tok.bytes().next().is_some_and(|b| b.is_ascii_digit())
                    && bus_arg.is_none()
                    && subcmd.is_none()
                {
                    bus_arg = tok.parse::<i32>().ok();
                } else if subcmd.is_none() {
                    subcmd = Some(tok.to_string());
                } else if sub_arg.is_none() {
                    sub_arg = Some(tok.to_string());
                } else if bus_arg.is_none() {
                    bus_arg = tok.parse::<i32>().ok();
                }
            }
        }
        i += 1;
    }

    let n6 = zte_sys::pon::is_n6(&resolve_sys_path(None, "/proc/device-tree/compatible"));
    let pon_mode = detect_pon_mode(None);
    if let Some(ref sc) = subcmd {
        match sc.as_str() {
            "ddm" | "read-ddm" => return cmd_ddm(bus_arg, as_json),
            "factory" | "paramtag" => return cmd_factory(sub_arg.as_deref(), as_json),
            "verify-bin" => {
                let Some(path) = sub_arg.as_deref() else {
                    eprintln!("zte-pon-calibrate: verify-bin requires <blob_path>");
                    return 2;
                };
                return cmd_verify_bin(path);
            }
            "calibrate-bin" => {
                let Some(path) = sub_arg.as_deref() else {
                    eprintln!("zte-pon-calibrate: calibrate-bin requires <blob_path> [bus]");
                    return 2;
                };
                let Some(bus) = bus_arg.or_else(|| find_pon_i2c_bus(None)) else {
                    eprintln!("zte-pon-calibrate: optical I2C bus not found");
                    return 1;
                };
                let _lock = CalibLockGuard::acquire(None);
                return match run_bin_calib_file(path, bus, force, pon_mode, n6) {
                    Ok(_) => 0,
                    Err(e) => {
                        eprintln!("zte-pon-calibrate: {e}");
                        1
                    }
                };
            }
            "ux3326s" | "fttr" => {
                let Some(path) = sub_arg.as_deref() else {
                    eprintln!("zte-pon-calibrate: ux3326s requires <bob_ux3326s.bin>");
                    return 2;
                };
                let bus = bus_arg.unwrap_or(1);
                let _lock = CalibLockGuard::acquire(None);
                return cmd_ux3326s_calibrate(path, bus, force, verify);
            }
            _ => {}
        }
    }

    // Default OEM auto-calibration flow (100% parity with pon_calibrate.c)
    let _lock = CalibLockGuard::acquire(None);

    if !has_mock_root() && ensure_netdev_up("pon") {
        sleep_us(100_000);
    }

    let Some(bus) = bus_arg.or_else(|| find_pon_i2c_bus(None)) else {
        eprintln!("zte-pon-calibrate: optical I2C bus not found");
        return 1;
    };
    let mnt_set = CalibMountSet::mount_all(None);
    let zero_apd = [0u8; 4];
    let zero_a2 = [0u8; 10];

    if mnt_set.mounts.is_empty() {
        eprintln!("zte-pon-calibrate: no calibration MTD partition available");
        write_calib_state_file(
            None,
            pon_mode, "missing", "unknown", "none", "missing", "missing", "none", bus, 0, &zero_apd,
            &zero_a2, false,
        );
        return 1;
    }

    // 1. Scan OEM BOB_CHIP_SELECT and *_MCU_MODE across mounted partitions
    let mut cfg = CalibCfgMap::default();
    if !n6 {
        scan_oem_bob_config(&mnt_set.mounts, &mut cfg);
    }

    // 2. EEPROM self-load mode (`*_MCU_MODE == 0` -> skip host LUT writes)
    let eeprom_chip = match (
        cfg.chip_sel,
        cfg.gn97_mcu,
        cfg.ux61_mcu,
        cfg.ux60_mcu,
        cfg.gn95_mcu,
    ) {
        (3, 0, _, _, _) => Some("GN28L97"),
        (2, _, 0, _, _) => Some("UX3361"),
        (0, _, _, 0, _) => Some("UX3360"),
        (1, _, _, _, 0) => Some("GN28L95"),
        _ => None,
    };
    if let Some(chip) = eeprom_chip {
        let mut a2_60 = [0u8; 10];
        if let Ok(mut dev) = LinuxI2cDev::open(bus) {
            let _ = dev.read(BOSA_I2C_ADDR_A2, 0x60, &mut a2_60);
        }
        let cm = if cfg.cfg_mnt_idx >= 0 && (cfg.cfg_mnt_idx as usize) < mnt_set.mounts.len() {
            cfg.cfg_mnt_idx as usize
        } else {
            0
        };
        let src_s = if !cfg.cfg_path.is_empty() {
            cfg.cfg_path.clone()
        } else {
            mnt_set.mounts[cm].dir.to_string_lossy().into_owned()
        };
        write_calib_state_file(
            None,
            pon_mode,
            "already_calibrated",
            chip,
            "eeprom",
            &mnt_set.mounts[cm].part_idx,
            &mnt_set.mounts[cm].part_name,
            &src_s,
            bus,
            0,
            &zero_apd,
            &a2_60,
            true,
        );
        return 0;
    }

    // 3. Two-pass source routing: exact BOB_CHIP_SELECT first, then auto-detect
    let mut tgt = match cfg.chip_sel {
        2 => find_ux_ini_in_mounts(&mnt_set.mounts, true),
        0 => find_ux_ini_in_mounts(&mnt_set.mounts, false),
        3 => find_gn_ascii_in_mounts(&mnt_set.mounts, true),
        1 => find_gn_ascii_in_mounts(&mnt_set.mounts, false),
        _ => None,
    };
    if n6 {
        tgt = find_bin_in_mounts(&mnt_set.mounts, pon_mode, true);
    } else if tgt.is_none() {
        tgt = find_ux_ini_in_mounts(&mnt_set.mounts, true)
            .or_else(|| find_ux_ini_in_mounts(&mnt_set.mounts, false))
            .or_else(|| find_gn_ascii_in_mounts(&mnt_set.mounts, true))
            .or_else(|| find_gn_ascii_in_mounts(&mnt_set.mounts, false))
            .or_else(|| find_bin_in_mounts(&mnt_set.mounts, pon_mode, false));
    }

    let Some(tgt) = tgt else {
        eprintln!(
            "zte-pon-calibrate: no matching calibration data found (BOB_CHIP_SELECT={})",
            cfg.chip_sel
        );
        write_calib_state_file(
            None,
            pon_mode,
            "missing",
            "unknown",
            "none",
            &mnt_set.mounts[0].part_idx,
            &mnt_set.mounts[0].part_name,
            &mnt_set.mounts[0].dir.to_string_lossy(),
            bus,
            0,
            &zero_apd,
            &zero_a2,
            false,
        );
        return 1;
    };

    let src_mnt = &mnt_set.mounts[tgt.mnt_idx];
    let src_str = tgt.src_path.to_string_lossy().into_owned();

    // 4. Binary 1028B / 1024B path (F7005MV3 GN28L96 / G7615 GN28L95)
    if tgt.kind == CalibTargetKind::Bin {
        return match run_bin_calib_file(&src_str, bus, force, pon_mode, n6) {
            Ok(bres) => {
                let st = if bres.already_calibrated {
                    "already_calibrated"
                } else {
                    "applied"
                };
                write_calib_state_file(
                    None,
                    pon_mode,
                    st,
                    &bres.chip,
                    "bin",
                    &src_mnt.part_idx,
                    &src_mnt.part_name,
                    &src_str,
                    bus,
                    bres.wrote,
                    &bres.apd_head,
                    &bres.a2_60,
                    false,
                );
                0
            }
            Err(e) => {
                eprintln!("zte-pon-calibrate: {e}");
                // A filename is not positive hardware identification.
                let chip = "unknown";
                write_calib_state_file(
                    None,
                    pon_mode,
                    "failed",
                    chip,
                    "bin",
                    &src_mnt.part_idx,
                    &src_mnt.part_name,
                    &src_str,
                    bus,
                    0,
                    &zero_apd,
                    &zero_a2,
                    false,
                );
                1
            }
        };
    }

    // 5. INI / ASCII BOSA programming on I2C 0x51
    let mut dev = match LinuxI2cDev::open(bus) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("zte-pon-calibrate: cannot open /dev/i2c-{bus}: {e}");
            write_calib_state_file(
                None,
                pon_mode,
                "i2c_unavailable",
                "unknown",
                "none",
                &src_mnt.part_idx,
                &src_mnt.part_name,
                &src_str,
                bus,
                0,
                &zero_apd,
                &zero_a2,
                false,
            );
            return 1;
        }
    };

    let (chip_used, fmt_used, res) = match tgt.kind {
        CalibTargetKind::Ux3361Ini => ("UX3361", "ini", program_ux_ini(&mut dev, &tgt.src_path, true)),
        CalibTargetKind::Ux3360Ini => ("UX3360", "ini", program_ux_ini(&mut dev, &tgt.src_path, false)),
        CalibTargetKind::Gn28l95Ascii => ("GN28L95", "ascii", program_gn28l95_ascii(&mut dev, &tgt.src_path)),
        CalibTargetKind::Gn28l97Ascii => (
            "GN28L97",
            "ascii",
            program_gn28l97_ascii(&mut dev, &tgt.src_path, force, &step_arg),
        ),
        CalibTargetKind::Bin => unreachable!(),
    };

    match res {
        Ok(out) if out.already_calibrated => {
            write_calib_state_file(
                None,
                pon_mode,
                "already_calibrated",
                chip_used,
                fmt_used,
                &src_mnt.part_idx,
                &src_mnt.part_name,
                &src_str,
                bus,
                out.wrote,
                &out.apd_head,
                &out.a2_60,
                true,
            );
            0
        }
        Ok(out) if out.wrote > 0 => {
            write_calib_state_file(
                None,
                pon_mode,
                "applied",
                chip_used,
                fmt_used,
                &src_mnt.part_idx,
                &src_mnt.part_name,
                &src_str,
                bus,
                out.wrote,
                &out.apd_head,
                &out.a2_60,
                true,
            );
            0
        }
        Ok(out) => {
            eprintln!(
                "zte-pon-calibrate: {chip_used} calibration failed (wrote={})",
                out.wrote
            );
            write_calib_state_file(
                None,
                pon_mode,
                "failed",
                chip_used,
                fmt_used,
                &src_mnt.part_idx,
                &src_mnt.part_name,
                &src_str,
                bus,
                out.wrote,
                &out.apd_head,
                &out.a2_60,
                false,
            );
            1
        }
        Err(e) => {
            eprintln!("zte-pon-calibrate: {chip_used} calibration failed: {e}");
            write_calib_state_file(
                None,
                pon_mode,
                "failed",
                chip_used,
                fmt_used,
                &src_mnt.part_idx,
                &src_mnt.part_name,
                &src_str,
                bus,
                0,
                &zero_apd,
                &zero_a2,
                false,
            );
            1
        }
    }
}
