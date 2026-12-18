// SPDX-License-Identifier: GPL-2.0-only
//! ZWRT-OS 2.0 declarative single-file config (`/etc/zwrt/config.toml`),
//! zero-dependency TOML codec, legacy OpenWrt UCI importer, preflight validator,
//! diff engine, intent preset compiler, and 60s `commit confirmed` rollback engine.

pub mod cli;
pub mod diff;
pub mod intent;
pub mod schema;
pub mod toml;
pub mod tx;
pub mod uci_import;
pub mod validate;

pub use cli::run_cli;
pub use diff::{diff_configs, ConfigDiff, DiffEntry, DiffKind};
pub use intent::{compile_intent, INTENT_PRESETS};
pub use schema::{
    FirewallConfig, FttrConfig, LanConfig, McpConfig, MeshConfig, PonConfig, PortForwardRule,
    SandboxAppConfig, SqmConfig, StaticLease, StorageConfig, SystemConfig, WanConfig,
    WifiRadioConfig, ZwrtConfig, DEFAULT_CONFIG_PATH, DEFAULT_STATE_DIR,
};
pub use toml::{flatten_toml, parse_toml, serialize_toml, TomlError, TomlTable, TomlValue};
pub use tx::{
    begin_confirmed, begin_confirmed_at, begin_confirmed_for_path, check_expired,
    check_expired_at, confirm, rollback, tx_status, TransactionState, TxStatus,
    DEFAULT_CONFIRM_TIMEOUT_SECS,
};
pub use uci_import::import_legacy_uci;
pub use validate::{
    parse_ipv4_cidr, preflight_check, preflight_check_for_board, IssueSeverity, PreflightReport,
    ValidationIssue,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn make_temp_dir(tag: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("zwrt_txcfg_test_{}_{}", std::process::id(), tag));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn toml_round_trip_preserves_all_sections_and_arrays() {
        let mut cfg = ZwrtConfig::default();
        cfg.lan.static_leases.push(StaticLease {
            name: "gaming-pc".to_string(),
            mac: "aa:bb:cc:dd:ee:01".to_string(),
            ip: "192.168.1.50".to_string(),
        });
        cfg.firewall.port_forwards.push(PortForwardRule {
            name: "wireguard".to_string(),
            proto: "udp".to_string(),
            src_dport: 51820,
            dest_ip: "192.168.1.50".to_string(),
            dest_port: 51820,
            enabled: true,
        });
        cfg.sandbox.insert(
            "mihomo".to_string(),
            SandboxAppConfig {
                enabled: true,
                binary: "/overlay/zwrt-apps/mihomo/mihomo".to_string(),
                args: vec!["-d".to_string(), "/overlay/zwrt-apps/mihomo".to_string()],
                memory_high_mb: 48,
                memory_max_mb: 80,
                cpu_quota_pct: 40,
                pids_max: 64,
                autostart: true,
                tun_xdp_bypass: true,
            },
        );

        let toml_text = cfg.to_toml();
        let parsed = ZwrtConfig::from_toml(&toml_text).expect("round-trip TOML parse");
        assert_eq!(cfg, parsed);

        let json = parsed.to_json();
        assert!(json.contains("\"hostname\":\"ZWRT-G100S\""));
        assert!(json.contains("\"mihomo\""));
    }

    #[test]
    fn import_legacy_uci_reads_all_seven_openwrt_files() {
        let dir = make_temp_dir("uci_import");
        fs::write(
            dir.join("network"),
            r#"
config device
	option name 'br-lan'
	option type 'bridge'
	list ports 'lan2'
	list ports 'lan3'
	list ports 'lan4'

config interface 'lan'
	option device 'br-lan'
	option proto 'static'
	option ipaddr '192.168.10.1'
	option netmask '255.255.255.0'

config interface 'wan'
	option device 'pon.41'
	option proto 'pppoe'
	option username 'ct-user@163.gd'
	option password 'secret-pass'

config interface 'wan1'
	option device 'lan1'
	option proto 'dhcp'
	option metric '20'
"#,
        )
        .unwrap();

        fs::write(
            dir.join("wireless"),
            r#"
config wifi-device 'radio0'
	option band '2g'
	option channel '6'
	option htmode 'EHT80'
	option country 'CN'

config wifi-iface 'wifinet0'
	option device 'radio0'
	option ssid 'MyHome-WiFi7'
	option encryption 'sae-mixed'
	option key 'supersecretkey'
	option mld_id 'mld0'

config wifi-device 'radio1'
	option band '5g'
	option channel '36'
	option htmode 'EHT160'

config wifi-iface 'wifinet1'
	option device 'radio1'
	option ssid 'MyHome-WiFi7'
	option encryption 'sae-mixed'
	option key 'supersecretkey'
	option mld_id 'mld0'
"#,
        )
        .unwrap();

        fs::write(
            dir.join("dhcp"),
            r#"
config dnsmasq
	option domain 'home.lan'
	option cachesize '4096'

config dhcp 'lan'
	option start '50'
	option limit '100'
	option leasetime '24h'

config host
	option name 'nas'
	option mac '00:11:22:33:44:55'
	option ip '192.168.10.20'
"#,
        )
        .unwrap();

        fs::write(
            dir.join("firewall"),
            r#"
config defaults
	option flow_offloading '1'
	option flow_offloading_hw '1'
	option fullcone '2'

config zone
	option name 'lan'
	option input 'ACCEPT'

config zone
	option name 'wan'
	option input 'DROP'
	option mtu_fix '1'

config redirect
	option name 'ssh-box'
	option proto 'tcp'
	option src_dport '2222'
	option dest_ip '192.168.10.20'
	option dest_port '22'
"#,
        )
        .unwrap();

        fs::write(
            dir.join("zte_pon"),
            r#"
config pon 'main'
	option enabled '1'
	option mode 'xgpon'
	option serial_number 'ZTEG1234ABCD'
	option loid '2001002003'
"#,
        )
        .unwrap();

        fs::write(
            dir.join("zte_sqm"),
            r#"
config wan 'wan'
	option enabled '1'
	option upload '120000'
	option download '1000000'
	option profile 'gaming'
	option autorate '1'
"#,
        )
        .unwrap();

        fs::write(
            dir.join("zte_iptv"),
            r#"
config iptv 'main'
	option enabled '1'
	option mode 'ipoe_wan_only'
	option vlan_id '43'
	option mcast_vlan '4000'
"#,
        )
        .unwrap();

        let cfg = import_legacy_uci(&dir);
        assert_eq!(cfg.lan.ipaddr, "192.168.10.1");
        assert_eq!(cfg.lan.cidr, "192.168.10.1/24");
        assert_eq!(cfg.lan.local_domain, "home.lan");
        assert_eq!(cfg.lan.static_leases.len(), 1);
        assert_eq!(cfg.wan.len(), 2);
        assert_eq!(cfg.wan["wan0"].proto, "pppoe");
        assert_eq!(cfg.wan["wan0"].vlan_id, Some(41));
        assert_eq!(cfg.wan["wan1"].device, "lan1");
        // 2.4G EHT80 from broken legacy UCI must be clamped to legal 40 MHz
        assert_eq!(cfg.wifi["radio0"].width_mhz, 40);
        assert_eq!(cfg.wifi["radio1"].width_mhz, 160);
        assert_eq!(cfg.pon.serial_number, "ZTEG1234ABCD");
        assert_eq!(cfg.sqm.enabled, true);
        assert_eq!(cfg.sqm.upload_kbps, 120000);
        assert_eq!(cfg.sqm.iptv_enabled, true);
        assert_eq!(cfg.sqm.iptv_vlan_id, 43);
        assert_eq!(cfg.firewall.port_forwards.len(), 1);
        assert!(preflight_check(&cfg).ok);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn preflight_detects_lockout_bad_cidr_24g_over_40mhz_wan_conflicts_and_unsafe_opp() {
        let mut cfg = ZwrtConfig::default();
        cfg.firewall.lan_input = "drop".to_string();
        cfg.lan.cidr = "999.1.1.1/33".to_string();
        cfg.wifi.get_mut("radio0").unwrap().width_mhz = 80;
        // Conflict: lan1 is still in lan.ports AND assigned to wan1
        let mut wan1 = WanConfig::default();
        wan1.device = "lan1".to_string();
        wan1.wanid = 0; // Also conflicts with wan0.wanid
        cfg.wan.insert("wan1".to_string(), wan1);
        cfg.system.cpu_max_mhz = 1300; // Unsafe on fixed rail G100S!

        let report = preflight_check(&cfg);
        assert!(!report.ok);
        let codes: Vec<&str> = report.errors().iter().map(|i| i.code.as_str()).collect();
        assert!(codes.contains(&"ADMIN_LOCKOUT"));
        assert!(codes.contains(&"INVALID_CIDR"));
        assert!(codes.contains(&"ILLEGAL_24G_WIDTH"));
        assert!(codes.contains(&"WAN_PORT_CONFLICT"));
        assert!(codes.contains(&"WAN_ID_CONFLICT"));
        assert!(codes.contains(&"UNSAFE_CPU_OPP"));
    }

    #[test]
    fn diff_produces_text_and_json() {
        let old = ZwrtConfig::default();
        let mut new = old.clone();
        new.system.hostname = "ZWRT-Pro".to_string();
        new.sqm.enabled = true;

        let diff = diff_configs(&old, &new);
        assert_eq!(diff.len(), 2);
        let text = diff.to_text();
        assert!(text.contains("system.hostname"));
        assert!(text.contains("sqm.enabled"));
        let json = diff.to_json();
        assert!(json.contains("\"change_count\":2"));
        assert!(json.contains("\"kind\":\"changed\""));
    }

    #[test]
    fn transactional_commit_confirm_rollback_and_auto_expiry() {
        let dir = make_temp_dir("tx_engine");
        let active_path = dir.join("config.toml");

        let baseline = ZwrtConfig::default();
        baseline.save_atomic(&active_path).unwrap();

        // 1. Begin confirmed + manual rollback
        let mut cand1 = baseline.clone();
        cand1.system.hostname = "Test-Rollback".to_string();
        let st1 = begin_confirmed_at(&dir, &active_path, &cand1, 60, 1000).unwrap();
        assert_eq!(st1.status, TxStatus::Pending);
        assert_eq!(st1.deadline_sec, 1060);
        assert_eq!(ZwrtConfig::load_file(&active_path).unwrap().system.hostname, "Test-Rollback");

        let rb = rollback(&dir).unwrap();
        assert_eq!(rb.status, TxStatus::RolledBack);
        assert_eq!(ZwrtConfig::load_file(&active_path).unwrap().system.hostname, "ZWRT-G100S");

        // 2. Begin confirmed + auto-expiry rollback when timer lapses
        let mut cand2 = baseline.clone();
        cand2.system.hostname = "Test-Expire".to_string();
        let _ = begin_confirmed_at(&dir, &active_path, &cand2, 60, 2000).unwrap();
        assert!(check_expired_at(&dir, 2059).unwrap().is_none());
        let expired = check_expired_at(&dir, 2060).unwrap().expect("must expire at deadline");
        assert_eq!(expired.status, TxStatus::Expired);
        assert_eq!(ZwrtConfig::load_file(&active_path).unwrap().system.hostname, "ZWRT-G100S");

        // 3. Begin confirmed + permanent confirm
        let mut cand3 = baseline.clone();
        cand3.system.hostname = "Test-Confirmed".to_string();
        let _ = begin_confirmed_at(&dir, &active_path, &cand3, 60, 3000).unwrap();
        let conf = confirm(&dir).unwrap();
        assert_eq!(conf.status, TxStatus::Confirmed);
        assert!(check_expired_at(&dir, 9999).unwrap().is_none());
        assert_eq!(ZwrtConfig::load_file(&active_path).unwrap().system.hostname, "Test-Confirmed");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn intent_presets_compile_clean_preflight_configs_and_cli_works() {
        let base = ZwrtConfig::default();
        for (preset, _) in INTENT_PRESETS {
            let (compiled, _summary) = compile_intent(&base, preset).expect("intent must compile");
            let report = preflight_check(&compiled);
            assert!(
                report.ok,
                "intent '{preset}' failed preflight: {}",
                report.to_text()
            );
        }

        let dir = make_temp_dir("cli_flow");
        let cfg_p = dir.join("config.toml");
        let cand_p = dir.join("cand.toml");
        let state_p = dir.join("tx");
        base.save_atomic(&cfg_p).unwrap();

        assert_eq!(
            run_cli(&[
                "zwrt-cfg".into(),
                "intent".into(),
                "esports".into(),
                "--config".into(),
                cfg_p.to_string_lossy().into(),
                "--out".into(),
                cand_p.to_string_lossy().into(),
            ]),
            0
        );
        assert_eq!(
            run_cli(&[
                "zwrt-cfg".into(),
                "validate".into(),
                cand_p.to_string_lossy().into(),
                "--json".into(),
            ]),
            0
        );
        assert_eq!(
            run_cli(&[
                "zwrt-cfg".into(),
                "diff".into(),
                cand_p.to_string_lossy().into(),
                "--config".into(),
                cfg_p.to_string_lossy().into(),
                "--json".into(),
            ]),
            0
        );
        assert_eq!(
            run_cli(&[
                "zwrt-cfg".into(),
                "commit".into(),
                cand_p.to_string_lossy().into(),
                "--config".into(),
                cfg_p.to_string_lossy().into(),
                "--state-dir".into(),
                state_p.to_string_lossy().into(),
                "--timeout".into(),
                "60".into(),
                "--json".into(),
            ]),
            0
        );
        assert_eq!(
            run_cli(&[
                "zwrt-cfg".into(),
                "status".into(),
                "--state-dir".into(),
                state_p.to_string_lossy().into(),
                "--json".into(),
            ]),
            0
        );
        assert_eq!(
            run_cli(&[
                "zwrt-cfg".into(),
                "confirm".into(),
                "--state-dir".into(),
                state_p.to_string_lossy().into(),
                "--json".into(),
            ]),
            0
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn toml_parser_handles_multiline_arrays_inline_tables_escapes_and_errors() {
        let src = r#"
# Top comment
[system]
hostname = "ZWRT \"Pro\" #1"
cpu_max_mhz = 1_200

[lan]
ports = [
  "lan1", # 2.5G
  "lan2",
  "lan3",
]

[meta]
inline = { enabled = true, weight = 10, tag = 'literal # not comment' }
"#;
        let tbl = parse_toml(src).expect("valid TOML");
        let sys = tbl["system"].as_table().unwrap();
        assert_eq!(sys["hostname"].as_str(), Some("ZWRT \"Pro\" #1"));
        assert_eq!(sys["cpu_max_mhz"].as_i64(), Some(1200));

        let ports = tbl["lan"].as_table().unwrap()["ports"].as_array().unwrap();
        assert_eq!(ports.len(), 3);
        let inline = tbl["meta"].as_table().unwrap()["inline"].as_table().unwrap();
        assert_eq!(inline["enabled"].as_bool(), Some(true));
        assert_eq!(inline["tag"].as_str(), Some("literal # not comment"));

        let err = parse_toml("[bad\nx = 1").unwrap_err();
        assert_eq!(err.line, 1);
    }

    #[test]
    fn begin_confirmed_rejects_invalid_config_without_mutating_state() {
        let dir = make_temp_dir("tx_reject");
        let mut bad = ZwrtConfig::default();
        bad.wifi.get_mut("radio0").unwrap().width_mhz = 160; // illegal 2.4G >40MHz
        bad.mcp.allow_writes = true;
        bad.mcp.bearer_token = "short".to_string();

        assert!(begin_confirmed(&dir, &bad, 60).is_err());
        assert_eq!(tx_status(&dir).unwrap().status, TxStatus::Idle);
        assert!(!dir.join("active.toml").exists());

        // Valid 3-arg begin_confirmed + rollback round-trip
        let mut good = ZwrtConfig::default();
        good.system.hostname = "Direct-3Arg".to_string();
        let st = begin_confirmed(&dir, &good, 60).unwrap();
        assert_eq!(st.status, TxStatus::Pending);
        assert_eq!(
            ZwrtConfig::load_file(&dir.join("active.toml"))
                .unwrap()
                .system
                .hostname,
            "Direct-3Arg"
        );
        // Second concurrent commit while pending must be rejected
        assert!(begin_confirmed(&dir, &good, 60).is_err());

        let rb = rollback(&dir).unwrap();
        assert_eq!(rb.status, TxStatus::RolledBack);
        assert_eq!(
            ZwrtConfig::load_file(&dir.join("active.toml"))
                .unwrap()
                .system
                .hostname,
            "ZWRT-G100S"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn default_ipv6_ula_is_valid_rfc4193_hex_and_preflight_rejects_invalid_ula() {
        let cfg = ZwrtConfig::default();
        assert_eq!(cfg.lan.ipv6_ula, "fd00:2791:3300::/48");
        let (addr_s, pfx_s) = cfg.lan.ipv6_ula.split_once('/').unwrap();
        let addr: std::net::Ipv6Addr = addr_s.parse().expect("valid IPv6 ULA address");
        assert_eq!(pfx_s, "48");
        assert_eq!(addr.segments()[0], 0xfd00);
        assert!(preflight_check(&cfg).ok);

        let mut bad = cfg;
        bad.lan.ipv6_ula = "fd00:zwrt::/48".to_string();
        let report = preflight_check(&bad);
        assert!(!report.ok);
        assert!(report.errors().iter().any(|i| i.code == "INVALID_IPV6_ULA"));
    }
}
