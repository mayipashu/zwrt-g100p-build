// SPDX-License-Identifier: GPL-2.0-only
//! CLI entrypoint (`zwrt-hal`) supporting `info`, `boards`, `ports`, `opp`, `optical`, and `--json`.

use std::path::PathBuf;

use zte_sys::json::JsonWriter;

use crate::boards::BoardProfile;
use crate::detect::{all_boards, detect_board, detect_board_from_path, find_board};
use crate::opp::opp_table_for_board;
use crate::ports::{caldata_routing, optical_bus_routing};

fn write_board_json(w: &mut JsonWriter, b: &BoardProfile) {
    w.begin_obj();
    w.kv_str("compatible", b.compatible);
    w.key_arr("aliases");
    for a in b.aliases {
        w.val_str(a);
    }
    w.end_arr();
    w.kv_str("model", b.model);
    w.kv_u64("board_vid", b.board_vid as u64);
    w.kv_str("soc", b.soc.as_str());
    w.kv_u64("cpu_cores", b.soc.cpu_cores() as u64);
    w.kv_u64("ram_mb", b.ram_mb as u64);
    w.kv_bool("has_usb2", b.has_usb2);
    w.kv_bool("has_usb3", b.has_usb3);
    w.kv_bool("has_fttr_miniolt", b.has_fttr_miniolt());

    w.key_obj("flash");
    w.kv_u64("flash_mb", b.flash.flash_mb as u64);
    w.kv_u64("ubi_mb", b.flash.ubi_mb as u64);
    w.kv_u64("kernel_mb", b.flash.kernel_mb as u64);
    w.kv_str("kernel_offset", &format!("0x{:08x}", b.flash.kernel_offset));
    w.kv_str("ubi_offset", &format!("0x{:08x}", b.flash.ubi_offset));
    w.kv_u64("peb_kib", b.flash.peb_kib as u64);
    w.kv_str("compat_version", b.flash.compat_version);
    w.kv_str("paramtag_mtd", b.flash.paramtag_mtd);
    w.kv_str("wlan_mtd", b.flash.wlan_mtd);
    w.end_obj();

    let opt = optical_bus_routing(b);
    w.key_obj("optical");
    w.kv_str("upstream_i2c_dev", &opt.upstream_i2c_dev);
    w.kv_str("upstream_bosa_chip", opt.upstream_bosa_chip);
    w.kv_str("upstream_i2c_addr", &format!("0x{:02x}", opt.upstream_i2c_addr));
    w.kv_str("txp_gpio", opt.txp_gpio);
    w.kv_opt_str("pon_power_gpio", opt.pon_power_gpio);
    w.kv_bool("fttr_supported", opt.fttr_supported);
    w.kv_opt_str("fttr_i2c_dev", opt.fttr_i2c_dev.as_deref());
    w.kv_opt_str("fttr_bosa_chip", opt.fttr_bosa_chip);
    if let Some(addr) = opt.fttr_i2c_addr {
        w.kv_str("fttr_i2c_addr", &format!("0x{:02x}", addr));
    } else {
        w.kv_null("fttr_i2c_addr");
    }
    w.kv_opt_str("fttr_cal_file", opt.fttr_cal_file);
    w.kv_opt_str("companion_chip", opt.companion_chip);
    w.kv_opt_str("companion_spi_bus", opt.companion_spi_bus);
    w.end_obj();

    let cal = caldata_routing(b);
    w.key_obj("wifi");
    w.kv_str("chipset", b.wifi.chipset);
    w.kv_str("standard", b.wifi.standard);
    w.kv_str("pci_id", b.wifi.pci_id);
    w.kv_str("caldata_source", cal.caldata_source);
    w.kv_str("target_eeprom_path", &cal.target_eeprom_path);
    w.kv_bool("woe_supported", b.wifi.woe_supported);
    w.kv_bool("woe_tcf_supported", b.wifi.woe_tcf_supported);
    w.kv_bool("woe_ext_desc_32b", b.wifi.woe_ext_desc_32b);
    w.kv_bool("mlo_supported", b.wifi.mlo_supported);
    w.kv_u64("max_24g_bw_mhz", b.wifi.max_24g_bw_mhz as u64);
    w.kv_u64("max_5g_bw_mhz", b.wifi.max_5g_bw_mhz as u64);
    w.end_obj();

    w.key_obj("thermal_cpu");
    w.kv_str("hwmon_name", b.thermal_cpu.hwmon_name);
    w.kv_bool("fixed_vcore_rail", b.thermal_cpu.fixed_vcore_rail);
    w.kv_u64("min_cpu_mhz", b.thermal_cpu.min_cpu_mhz as u64);
    w.kv_u64("max_cpu_mhz", b.thermal_cpu.max_cpu_mhz as u64);
    w.key_arr("blocked_mhz");
    for &m in b.thermal_cpu.blocked_mhz {
        w.val_u64(m as u64);
    }
    w.end_arr();
    w.kv_u64("throttle_temp_c", b.thermal_cpu.throttle_temp_c as u64);
    w.kv_u64("critical_temp_c", b.thermal_cpu.critical_temp_c as u64);
    w.end_obj();

    w.key_arr("ports");
    for p in b.ports {
        w.begin_obj();
        w.kv_str("ifname", p.ifname);
        w.kv_str("panel_label", p.panel_label);
        w.kv_str("default_role", p.default_role.as_str());
        w.kv_u64("max_speed_mbps", p.max_speed.mbps() as u64);
        w.kv_str("phy_name", p.phy_name);
        w.kv_u64("hw_port_id", p.hw_port_id as u64);
        w.kv_bool("companion_tagged", p.companion_tagged);
        w.end_obj();
    }
    w.end_arr();

    w.end_obj();
}

/// Render full board profile as RFC 8259 JSON.
pub fn render_board_json(board: &BoardProfile) -> String {
    let mut w = JsonWriter::with_capacity(2048);
    write_board_json(&mut w, board);
    w.into_string()
}

/// Render all registered boards as a JSON array.
pub fn render_all_boards_json() -> String {
    let mut w = JsonWriter::with_capacity(8192);
    w.begin_arr();
    for b in all_boards() {
        write_board_json(&mut w, b);
    }
    w.end_arr();
    w.into_string()
}

/// Render port table for one board as JSON.
pub fn render_ports_json(board: &BoardProfile) -> String {
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    w.kv_str("board", board.compatible);
    w.key_arr("ports");
    for p in board.ports {
        w.begin_obj();
        w.kv_str("ifname", p.ifname);
        w.kv_str("panel_label", p.panel_label);
        w.kv_str("default_role", p.default_role.as_str());
        w.kv_u64("max_speed_mbps", p.max_speed.mbps() as u64);
        w.kv_str("speed_label", p.max_speed.label());
        w.kv_str("phy_name", p.phy_name);
        w.kv_u64("hw_port_id", p.hw_port_id as u64);
        w.kv_bool("companion_tagged", p.companion_tagged);
        w.end_obj();
    }
    w.end_arr();
    w.end_obj();
    w.into_string()
}

/// Render safe/blocked CPU OPP table as JSON.
pub fn render_opp_json(board: &BoardProfile) -> String {
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    w.kv_str("board", board.compatible);
    w.kv_bool("fixed_vcore_rail", board.thermal_cpu.fixed_vcore_rail);
    w.kv_u64("min_cpu_mhz", board.thermal_cpu.min_cpu_mhz as u64);
    w.kv_u64("max_cpu_mhz", board.thermal_cpu.max_cpu_mhz as u64);
    w.key_arr("opps");
    for opp in opp_table_for_board(board) {
        w.begin_obj();
        w.kv_u64("freq_khz", opp.freq_khz as u64);
        w.kv_u64("freq_mhz", opp.freq_mhz as u64);
        w.kv_u64("nominal_uv", opp.nominal_uv as u64);
        w.kv_bool("safe", opp.safe_on_fixed_rail && opp.freq_mhz <= board.thermal_cpu.max_cpu_mhz);
        w.kv_opt_str("blocked_reason", opp.blocked_reason);
        w.end_obj();
    }
    w.end_arr();
    w.end_obj();
    w.into_string()
}

fn format_board_text(b: &BoardProfile) -> String {
    let opt = optical_bus_routing(b);
    let cal = caldata_routing(b);
    let mut s = String::new();
    s.push_str(&format!("Model:          {}\n", b.model));
    s.push_str(&format!("Compatible:     {}\n", b.compatible));
    s.push_str(&format!(
        "SoC / RAM:      {} ({} cores) / {} MiB\n",
        b.soc.as_str(),
        b.soc.cpu_cores(),
        b.ram_mb
    ));
    s.push_str(&format!(
        "Board VID:      {} | Compat Version: {}\n",
        b.board_vid, b.flash.compat_version
    ));
    s.push_str(&format!(
        "Flash / UBI:    {} MiB SPI-NAND / {} MiB UBI (kernel {} MiB @ 0x{:08x})\n",
        b.flash.flash_mb, b.flash.ubi_mb, b.flash.kernel_mb, b.flash.kernel_offset
    ));
    s.push_str(&format!(
        "Wi-Fi:          {} ({}) [MLO={}, WOE={}, TCF={}] -> {}\n",
        b.wifi.chipset,
        b.wifi.standard,
        b.wifi.mlo_supported,
        b.wifi.woe_supported,
        b.wifi.woe_tcf_supported,
        cal.target_eeprom_path
    ));
    s.push_str(&format!(
        "Optical Up:     {} @ {} (0x{:02x}, txp={})\n",
        opt.upstream_bosa_chip, opt.upstream_i2c_dev, opt.upstream_i2c_addr, opt.txp_gpio
    ));
    if let (Some(chip), Some(dev)) = (opt.fttr_bosa_chip, opt.fttr_i2c_dev.as_deref()) {
        s.push_str(&format!(
            "FTTR Mini-OLT:  {} @ {} (companion={})\n",
            chip,
            dev,
            opt.companion_chip.unwrap_or("none")
        ));
    }
    s.push_str(&format!(
        "CPU OPP Safe:   {}..={} MHz (fixed_rail={}, blocked={:?})\n",
        b.thermal_cpu.min_cpu_mhz,
        b.thermal_cpu.max_cpu_mhz,
        b.thermal_cpu.fixed_vcore_rail,
        b.thermal_cpu.blocked_mhz
    ));
    s
}

fn format_ports_text(b: &BoardProfile) -> String {
    let mut s = format!("Ports for {} ({}):\n", b.model, b.compatible);
    s.push_str("IFNAME   LABEL         ROLE        SPEED  HW_PORT  PHY\n");
    for p in b.ports {
        s.push_str(&format!(
            "{:<8} {:<13} {:<11} {:<6} {:<8} {}\n",
            p.ifname,
            p.panel_label,
            p.default_role.as_str(),
            p.max_speed.label(),
            p.hw_port_id,
            p.phy_name
        ));
    }
    s
}

fn format_boards_text() -> String {
    let mut s = String::from("COMPATIBLE            VID  SOC       FLASH  UBI   WIFI     COMPAT  MINI-OLT\n");
    for b in all_boards() {
        s.push_str(&format!(
            "{:<21} {:<4} {:<9} {:<6} {:<5} {:<8} {:<7} {}\n",
            b.compatible,
            b.board_vid,
            b.soc.as_str(),
            format!("{}M", b.flash.flash_mb),
            format!("{}M", b.flash.ubi_mb),
            b.wifi.chipset,
            b.flash.compat_version,
            b.optical.companion_chip.unwrap_or("-")
        ));
    }
    s
}

fn print_usage() {
    println!(
        "Usage: zwrt-hal <info|boards|ports|opp> [--json] [--board <id>] [--compat <path>]"
    );
}

fn resolve_target_board(
    board_override: Option<&str>,
    compat_override: Option<&PathBuf>,
) -> Result<&'static BoardProfile, String> {
    if let Some(id) = board_override {
        return find_board(id).ok_or_else(|| format!("unknown board '{id}'"));
    }
    if let Some(path) = compat_override {
        return detect_board_from_path(path).ok_or_else(|| {
            format!("no supported board matched in '{}'", path.display())
        });
    }
    detect_board().ok_or_else(|| {
        "could not detect board from /proc/device-tree/compatible (pass --board <id> or --compat <path>)"
            .to_string()
    })
}

/// CLI entrypoint for `zwrt-hal`. Accepts argv starting either with applet name or subcommand.
pub fn run_cli(args: &[String]) -> i32 {
    let slice = match args.first().map(|s| s.as_str()) {
        Some(first) if first.ends_with("zwrt-hal") || first.ends_with("zte-hal") => &args[1..],
        _ => args,
    };

    let mut subcmd: Option<&str> = None;
    let mut json = false;
    let mut board_override: Option<String> = None;
    let mut compat_override: Option<PathBuf> = None;

    let mut i = 0;
    while i < slice.len() {
        match slice[i].as_str() {
            "-h" | "--help" | "help" => {
                print_usage();
                return 0;
            }
            "--json" => json = true,
            "--board" => {
                i += 1;
                if i >= slice.len() {
                    eprintln!("zwrt-hal: --board requires an argument");
                    return 2;
                }
                board_override = Some(slice[i].clone());
            }
            "--compat" => {
                i += 1;
                if i >= slice.len() {
                    eprintln!("zwrt-hal: --compat requires a path");
                    return 2;
                }
                compat_override = Some(PathBuf::from(&slice[i]));
            }
            other if other.starts_with('-') => {
                eprintln!("zwrt-hal: unknown flag '{other}'");
                return 2;
            }
            other => {
                if subcmd.is_none() {
                    subcmd = Some(other);
                } else {
                    eprintln!("zwrt-hal: unexpected argument '{other}'");
                    return 2;
                }
            }
        }
        i += 1;
    }

    match subcmd.unwrap_or("info") {
        "boards" => {
            if json {
                println!("{}", render_all_boards_json());
            } else {
                print!("{}", format_boards_text());
            }
            0
        }
        "info" => match resolve_target_board(board_override.as_deref(), compat_override.as_ref()) {
            Ok(board) => {
                if json {
                    println!("{}", render_board_json(board));
                } else {
                    print!("{}", format_board_text(board));
                }
                0
            }
            Err(e) => {
                eprintln!("zwrt-hal: {e}");
                1
            }
        },
        "ports" => match resolve_target_board(board_override.as_deref(), compat_override.as_ref()) {
            Ok(board) => {
                if json {
                    println!("{}", render_ports_json(board));
                } else {
                    print!("{}", format_ports_text(board));
                }
                0
            }
            Err(e) => {
                eprintln!("zwrt-hal: {e}");
                1
            }
        },
        "opp" => match resolve_target_board(board_override.as_deref(), compat_override.as_ref()) {
            Ok(board) => {
                if json {
                    println!("{}", render_opp_json(board));
                } else {
                    println!("CPU OPP table for {}:", board.compatible);
                    for opp in opp_table_for_board(board) {
                        let status = if opp.safe_on_fixed_rail
                            && opp.freq_mhz <= board.thermal_cpu.max_cpu_mhz
                        {
                            "SAFE"
                        } else {
                            opp.blocked_reason.unwrap_or("BLOCKED")
                        };
                        println!("  {:>4} MHz ({:>7} kHz, {:>6} uV): {}", opp.freq_mhz, opp.freq_khz, opp.nominal_uv, status);
                    }
                }
                0
            }
            Err(e) => {
                eprintln!("zwrt-hal: {e}");
                1
            }
        },
        unknown => {
            eprintln!("zwrt-hal: unknown subcommand '{unknown}'");
            print_usage();
            2
        }
    }
}
