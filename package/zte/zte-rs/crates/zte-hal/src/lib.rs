// SPDX-License-Identifier: GPL-2.0-only
//! Declarative Hardware Abstraction Layer (HAL) for ZTE ZX279133 / ZX279132 boards.

pub mod boards;
pub mod cli;
pub mod detect;
pub mod opp;
pub mod ports;

pub use boards::{
    BoardProfile, FlashLayout, OpticalBusSpec, PortRole, PortSpec, PortSpeed, SocFamily,
    ThermalCpuSpec, WifiSpec, ALL_BOARDS, BOARD_F7715TV3, BOARD_G100P_17N3_256M, BOARD_G100P_17N6,
    BOARD_G100S_17N3, BOARD_G7615V2, BOARD_G7615_132, BOARD_G7715V5,
};
pub use cli::{
    render_all_boards_json, render_board_json, render_opp_json, render_ports_json, run_cli,
};
pub use detect::{
    all_boards, detect_board, detect_board_from_compat, detect_board_from_path, find_board,
    parse_compatible_bytes, read_compatible_list, DEFAULT_COMPATIBLE_PATH,
};
pub use opp::{
    clamp_safe_cpu_mhz, classify_temp_c, opp_table_for_board, safe_opps_for_board,
    validate_cpu_freq_mhz, CpuOppPoint, ThermalStatus, ZX279132_OPP_TABLE, ZX279133_OPP_TABLE,
};
pub use ports::{
    caldata_routing, external_ports, optical_bus_routing, validate_lan_wan_split, CaldataRouting,
    OpticalRouting, PortRoleMap,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn temp_path(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("zte_hal_test_{}_{}", std::process::id(), name));
        p
    }

    #[test]
    fn required_six_boards_have_exact_specs() {
        let g100s = find_board("zte,g100s-17n3").expect("g100s");
        assert_eq!(g100s.flash.ubi_mb, 464);
        assert_eq!(g100s.ram_mb, 512);
        assert_eq!(g100s.wifi.chipset, "MT7993");
        assert_eq!(g100s.optical.upstream_bosa_chip, "GN28L95");
        assert_eq!(g100s.optical.upstream_i2c_bus, 0);
        assert_eq!(g100s.optical.fttr_bosa_chip, Some("UX3326S"));
        assert_eq!(g100s.optical.fttr_i2c_bus, Some(1));
        assert_eq!(g100s.optical.companion_chip, Some("ZX279201"));
        assert_eq!(g100s.flash.compat_version, "2.0");
        assert_eq!(g100s.thermal_cpu.max_cpu_mhz, 1200);
        assert_eq!(g100s.port("lan1").unwrap().max_speed, PortSpeed::Mbps2500);
        assert!(g100s.port("lan5").is_some());
        assert!(g100s.port("pon").is_some());

        let g100p = find_board("zte,g100p-17n3-256m").expect("g100p");
        assert_eq!(g100p.flash.flash_mb, 256);
        assert_eq!(g100p.flash.ubi_mb, 213);
        assert_eq!(g100p.flash.compat_version, "1.0");
        assert_eq!(g100p.thermal_cpu.max_cpu_mhz, 1200);

        let f7715 = find_board("zte,f7715tv3").expect("f7715tv3");
        assert_eq!(f7715.board_vid, 6);
        assert_eq!(f7715.wifi.chipset, "MT7993");
        assert!(f7715.wifi.standard.contains("BE3600"));
        assert_eq!(f7715.thermal_cpu.max_cpu_mhz, 1200);

        let n6 = find_board("zte,g100p-17n6").unwrap();
        assert_eq!(n6.board_vid, 11);
        assert_eq!((n6.ram_mb, n6.flash.flash_mb, n6.flash.ubi_mb), (512, 512, 464));
        assert_eq!((n6.flash.kernel_offset, n6.flash.ubi_offset), (0x01c0_0000, 0x02c0_0000));
        assert_eq!((n6.flash.kernel_mb, n6.flash.peb_kib), (16, 256));
        assert_eq!(n6.flash.compat_version, "2.0");
        assert_eq!(n6.optical.upstream_bosa_chip, "GN28L96");
        assert_eq!(n6.optical.upstream_i2c_bus, 0);
        assert_eq!(n6.optical.fttr_bosa_chip, Some("UX3326S"));
        assert_eq!(n6.wifi.chipset, "MT7993");
        assert_eq!(n6.wifi.caldata_source, "jffs2:mtd:wlan:/caldata");
        assert_eq!(n6.wifi.eeprom_file, "mediatek/mt7996/g100s-17n3-eeprom.bin");
        assert!(!n6.wifi.woe_tcf_supported);
        assert_eq!(n6.thermal_cpu.max_cpu_mhz, 1200);
        let g7615v2 = find_board("zte,g7615v2").expect("g7615v2");
        assert_eq!(g7615v2.board_vid, 77);
        assert_eq!(g7615v2.wifi.chipset, "MT7916");

        let g7715v5 = find_board("zte,g7715v5").expect("g7715v5");
        assert_eq!(g7715v5.wifi.chipset, "QCN9224");
        assert!(g7715v5.wifi.woe_ext_desc_32b);

        let g7615 = find_board("zte,g7615").expect("g7615 zx279132");
        assert_eq!(g7615.soc, SocFamily::Zx279132);
        assert_eq!(g7615.soc.cpu_cores(), 4);
    }

    #[test]
    fn detects_board_from_nul_separated_dt_compatible_file() {
        let p = temp_path("dt_compat");
        fs::write(&p, b"zte,g100s-17n3\0zte,zx279133\0").unwrap();
        let detected = detect_board_from_path(&p).expect("must detect g100s");
        assert_eq!(detected.compatible, "zte,g100s-17n3");

        fs::write(&p, b"zte,f7715tv3\0zte,zx279133\0").unwrap();
        let detected2 = detect_board_from_path(&p).expect("must detect f7715tv3");
        assert_eq!(detected2.board_vid, 6);

        fs::write(&p, b"unknown,vendor-board\0").unwrap();
        assert!(detect_board_from_path(&p).is_none());
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn cpu_opp_blocks_1300_and_1400_on_fixed_rail() {
        let b = &BOARD_G100S_17N3;
        for safe in [500, 688, 900, 1000, 1100, 1200] {
            assert!(
                validate_cpu_freq_mhz(b, safe).is_ok(),
                "{safe} MHz should be safe"
            );
        }
        assert!(validate_cpu_freq_mhz(b, 1300).is_err());
        assert!(validate_cpu_freq_mhz(b, 1400).is_err());
        assert_eq!(clamp_safe_cpu_mhz(b, 1400), 1200);
        assert_eq!(clamp_safe_cpu_mhz(b, 950), 900);
        assert_eq!(classify_temp_c(b, 51), ThermalStatus::Normal);
        assert_eq!(classify_temp_c(b, 86), ThermalStatus::Throttle);
        assert_eq!(classify_temp_c(b, 101), ThermalStatus::Critical);
    }

    #[test]
    fn port_role_and_optical_caldata_routing() {
        let b = &BOARD_G100S_17N3;
        let mut map = PortRoleMap::default_for_board(b);
        assert!(map.lan_ports().contains(&"lan1".to_string()));
        assert!(map.wan_ports().contains(&"pon".to_string()));

        // Reassign 2.5G lan1 to secondary WAN; reject conduit eth0 reassignment
        map.set_role(b, "lan1", PortRole::Wan).unwrap();
        assert!(map.wan_ports().contains(&"lan1".to_string()));
        assert!(!map.lan_ports().contains(&"lan1".to_string()));
        assert!(map.set_role(b, "eth0", PortRole::Wan).is_err());
        assert!(map.validate().is_ok());

        let errs = validate_lan_wan_split(
            b,
            &["lan1".to_string(), "lan2".to_string()],
            &["lan1.100".to_string(), "eth0".to_string()],
        );
        assert_eq!(errs.len(), 2);

        let opt = optical_bus_routing(b);
        assert_eq!(opt.upstream_i2c_dev, "/dev/i2c-0");
        assert_eq!(opt.fttr_i2c_dev.as_deref(), Some("/dev/i2c-1"));
        assert!(opt.fttr_supported);

        let cal = caldata_routing(b);
        assert_eq!(
            cal.target_eeprom_path,
            "/lib/firmware/mediatek/mt7996/g100s-17n3-eeprom.bin"
        );
    }

    #[test]
    fn cli_runs_all_subcommands_and_json() {
        let p = temp_path("cli_compat");
        fs::write(&p, b"zte,g100p-17n3-256m\0zte,zx279133\0").unwrap();
        let p_str = p.to_string_lossy().to_string();

        assert_eq!(
            run_cli(&["zwrt-hal".into(), "boards".into(), "--json".into()]),
            0
        );
        assert_eq!(
            run_cli(&[
                "zwrt-hal".into(),
                "info".into(),
                "--compat".into(),
                p_str.clone(),
                "--json".into(),
            ]),
            0
        );
        assert_eq!(
            run_cli(&[
                "zwrt-hal".into(),
                "ports".into(),
                "--board".into(),
                "zte,g100s-17n3".into(),
                "--json".into(),
            ]),
            0
        );
        assert_eq!(
            run_cli(&[
                "zwrt-hal".into(),
                "opp".into(),
                "--board".into(),
                "zte,f7715tv3".into(),
                "--json".into(),
            ]),
            0
        );
        assert_eq!(
            run_cli(&["zwrt-hal".into(), "info".into(), "--board".into(), "bogus".into()]),
            1
        );

        let json = render_board_json(&BOARD_G100S_17N3);
        assert!(json.contains("\"compatible\":\"zte,g100s-17n3\""));
        assert!(json.contains("\"ubi_mb\":464"));
        assert!(json.contains("\"upstream_bosa_chip\":\"GN28L95\""));
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn alias_detection_and_lockout_guard() {
        let compat = vec!["zte,zxhn-g7615v2".to_string(), "zte,zx279133".to_string()];
        let b = detect_board_from_compat(&compat).expect("alias match");
        assert_eq!(b.compatible, "zte,g7615v2");

        let mut map = PortRoleMap::default_for_board(b);
        for p in ["lan1", "lan2", "lan3", "lan4"] {
            map.set_role(b, p, PortRole::Wan).unwrap();
        }
        assert!(map.validate().is_err(), "zero LAN ports must fail validation");
    }
}
