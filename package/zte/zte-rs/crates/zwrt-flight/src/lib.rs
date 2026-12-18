// SPDX-License-Identifier: GPL-2.0-only
//! ZWRT-OS 2.0 256 KiB bounded ring-buffer Hardware Flight Recorder,
//! anonymized diagnostic exporter, and deterministic autonomous self-healing guard.

pub mod cli;
pub mod heal;
pub mod redact;
pub mod ring;
pub mod sampler;

pub use cli::run_cli;
pub use heal::{
    evaluate_heal, recommendations_to_json, recommendations_to_text, record_auto_heal, HealAction,
    HealRecommendation,
};
pub use redact::{export_diagnostic_bundle, is_non_public_ipv4, redact_event, redact_text, RedactionStats};
pub use ring::{
    EventKind, FlightEvent, FlightRing, Severity, DEFAULT_RING_PATH, MAX_RING_BYTES,
};
pub use sampler::{
    detect_anomalies, parse_proc_netstat, sample_counters, FlightThresholds, NetstatTcpExt,
    SamplerPaths, TelemetrySample, DEFAULT_BASELINE_PATH,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::PathBuf;

    fn make_temp_dir(tag: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("zwrt_flight_test_{}_{}", std::process::id(), tag));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn ring_buffer_enforces_strict_256kib_bound_and_json_round_trip() {
        let mut ring = FlightRing::new(MAX_RING_BYTES);
        assert_eq!(ring.max_bytes(), 256 * 1024);

        // Push enough events to overflow 256 KiB cleanly
        for i in 0..1200u64 {
            let mut metrics = BTreeMap::new();
            metrics.insert("delta".into(), i.to_string());
            metrics.insert("detail".into(), "x".repeat(120));
            let ev = FlightEvent {
                seq: 0,
                ts_sec: 1_700_000_000 + i,
                uptime_ms: i * 500,
                kind: EventKind::PpuTrap,
                severity: Severity::Warn,
                subsystem: "npu-ppu".into(),
                summary: format!("burst trap event #{i} on zx279133 dataplane"),
                metrics,
            };
            ring.push(ev);
            assert!(
                ring.used_bytes() <= MAX_RING_BYTES,
                "ring exceeded 256 KiB at event {i}"
            );
        }

        assert!(ring.evicted_count() > 0);
        let json = ring.to_json();
        assert!(
            json.len() <= MAX_RING_BYTES,
            "serialized JSON {} exceeded 256 KiB",
            json.len()
        );

        let restored = FlightRing::from_json(&json).expect("flight ring JSON round-trip");
        assert_eq!(restored.len(), ring.len());
        assert_eq!(restored.evicted_count(), ring.evicted_count());
        assert_eq!(
            restored.events().back().unwrap().summary,
            ring.events().back().unwrap().summary
        );
    }

    #[test]
    fn sampler_detects_tcp_ofo_queue_delta_and_all_hardware_anomalies() {
        let dir = make_temp_dir("sampler");
        let dbg = dir.join("debug");
        let cg = dir.join("cgroup");
        let run = dir.join("run");
        fs::create_dir_all(dbg.join("zx279133_pon")).unwrap();
        fs::create_dir_all(cg.join("apps-optional")).unwrap();
        fs::create_dir_all(run.join("tx")).unwrap();

        let netstat_p = dir.join("netstat");
        let paths = SamplerPaths::from_roots(&dbg, &netstat_p, &cg, &run);

        // Baseline tick
        fs::write(
            &netstat_p,
            "TcpExt: SyncookiesSent TCPOFOQueue TCPOFODrop TCPOFOMerge TCPTimeouts\n\
             TcpExt: 0 100 0 12 3\n",
        )
        .unwrap();
        fs::write(
            dbg.join("zx279133-flows-19000000.ethernet"),
            "host_sync pending 0 error 0 zcam_used 120\n",
        )
        .unwrap();
        fs::write(dbg.join("zx279133_wifi"), "mode=woe-hw-d16 woe_enabled=1\nmld_output=0 punt_tx=10 dropped=0 ps_errors=0\n").unwrap();
        fs::write(dbg.join("zx279133_woe"), "soc=zx279133-unified stray=0x0\n").unwrap();
        fs::write(
            dbg.join("zx279133_pon/status"),
            "rx_ring_drops=0\nrx_power_dbm=-18.50\ntx_power_dbm=2.10\n",
        )
        .unwrap();
        fs::write(dbg.join("zx279133-tm"), "red cfg=0x1 c0=0(dn=0,up=0) bc=0(omci_drop=0)\n").unwrap();
        fs::write(cg.join("apps-optional/memory.events"), "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n").unwrap();
        fs::write(run.join("net-state.json"), "{\"active_wan\":\"wan0\",\"failover_count\":0,\"loss_pct\":0}").unwrap();
        fs::write(run.join("tx/tx_state.toml"), "[transaction]\ntx_id = \"tx-1\"\nstatus = \"confirmed\"\n").unwrap();

        let base = sample_counters(&paths);
        assert_eq!(base.tcp_ofo_queue, 100);

        // Fault tick triggering IDM TCP OOO, ZCAM collision, PPU drop, WOE fallback, MLO, optical drift, WAN failover, cgroup OOM, TX rollback
        fs::write(
            &netstat_p,
            "TcpExt: SyncookiesSent TCPOFOQueue TCPOFODrop TCPOFOMerge TCPTimeouts\n\
             TcpExt: 0 1450 15 90 12\n",
        )
        .unwrap();
        fs::write(
            dbg.join("zx279133-flows-19000000.ethernet"),
            "host_sync pending 4 error 12 zcam_used 508 flood_ip=192.168.1.99\n",
        )
        .unwrap();
        fs::write(dbg.join("zx279133_wifi"), "mode=linux-sw-only woe_enabled=0\nmld_output=0 punt_tx=500 dropped=45 ps_errors=10\n").unwrap();
        fs::write(dbg.join("zx279133_woe"), "soc=zx279133-unified stray=0x4\n").unwrap();
        fs::write(
            dbg.join("zx279133_pon/status"),
            "rx_ring_drops=80\nrx_power_dbm=-28.10\ntx_power_dbm=2.05\n",
        )
        .unwrap();
        fs::write(dbg.join("zx279133-tm"), "red cfg=0x1 c0=0(dn=120,up=30) bc=0(omci_drop=2)\n").unwrap();
        fs::write(cg.join("apps-optional/memory.events"), "low 0\nhigh 4\nmax 2\noom 1\noom_kill 1\n").unwrap();
        fs::write(run.join("net-state.json"), "{\"active_wan\":\"wan1\",\"failover_count\":1,\"loss_pct\":60}").unwrap();
        fs::write(run.join("tx/tx_state.toml"), "[transaction]\ntx_id = \"tx-2\"\nstatus = \"expired\"\n").unwrap();

        let fault = sample_counters(&paths);
        let events = detect_anomalies(Some(&base), &fault, &FlightThresholds::default());
        let kinds: Vec<EventKind> = events.iter().map(|e| e.kind).collect();

        assert!(kinds.contains(&EventKind::IdmTcpOooSpike));
        assert!(kinds.contains(&EventKind::ZcamCollision));
        assert!(kinds.contains(&EventKind::PpuTrap));
        assert!(kinds.contains(&EventKind::WoeFallback));
        assert!(kinds.contains(&EventKind::MloDisconnect));
        assert!(kinds.contains(&EventKind::OpticalDrift));
        assert!(kinds.contains(&EventKind::WanFailover));
        assert!(kinds.contains(&EventKind::CgroupPressure));
        assert!(kinds.contains(&EventKind::TxRollback));

        // Deterministic self-heal evaluator must produce all concrete HealAction classes
        let recs = evaluate_heal(&events, Some(&fault));
        let action_names: Vec<&str> = recs.iter().map(|r| r.action.kind_name()).collect();
        assert!(action_names.contains(&"rebalance_irq"));
        assert!(action_names.contains(&"quarantine_flooder"));
        assert!(action_names.contains(&"tighten_sqm"));
        assert!(action_names.contains(&"switch_wan"));
        assert!(action_names.contains(&"recover_woe_path"));
        assert!(action_names.contains(&"throttle_sandbox"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn diagnostic_export_redacts_secrets_serials_and_public_ips_only() {
        let mut ring = FlightRing::default();
        let mut metrics = BTreeMap::new();
        metrics.insert("serial_number".into(), "ZTEG99AABBCC".into());
        metrics.insert("loid".into(), "CT1234567890".into());
        metrics.insert("registration_id".into(), "REG998877".into());
        metrics.insert("wan_ip".into(), "203.0.113.42".into());
        metrics.insert("lan_ip".into(), "192.168.1.50".into());
        ring.push(FlightEvent::new(
            EventKind::WanFailover,
            Severity::Warn,
            "netd",
            "ONU ZTEG99AABBCC lost peer 114.114.114.114 from LAN 192.168.1.1 with Bearer mySecretToken123456",
            metrics,
        ));

        let raw_cfg = r#"
[wifi.radio0]
ssid = "HomeWiFi"
key = "MyUltraSecretPsk!"

[pon]
serial_number = "ZTEG11223344"
loid = "LOID-SECRET-01"
loid_password = "loid-pass-99"
registration_id = "REG-SECRET-02"

[wan.wan0]
username = "isp-user"
password = "pppoe-password-77"
gateway = "198.51.100.1"
"#;

        let bundle = export_diagnostic_bundle(&ring, None, Some(raw_cfg), Some("zte,g100s-17n3"));
        assert!(bundle.contains("\"anonymized\":true"));
        assert!(!bundle.contains("ZTEG99AABBCC"));
        assert!(!bundle.contains("ZTEG11223344"));
        assert!(!bundle.contains("CT1234567890"));
        assert!(!bundle.contains("LOID-SECRET-01"));
        assert!(!bundle.contains("REG998877"));
        assert!(!bundle.contains("REG-SECRET-02"));
        assert!(!bundle.contains("MyUltraSecretPsk!"));
        assert!(!bundle.contains("pppoe-password-77"));
        assert!(!bundle.contains("mySecretToken123456"));
        assert!(!bundle.contains("203.0.113.42"));
        assert!(!bundle.contains("114.114.114.114"));
        assert!(!bundle.contains("198.51.100.1"));
        // Private RFC1918 LAN IPs must remain readable for diagnostics
        assert!(bundle.contains("192.168.1.50"));
        assert!(bundle.contains("192.168.1.1"));
    }

    #[test]
    fn cli_runs_all_subcommands_end_to_end() {
        let dir = make_temp_dir("cli");
        let ring_p = dir.join("flight.json");
        let base_p = dir.join("baseline.json");
        let dbg = dir.join("debug");
        let netstat_p = dir.join("netstat");
        let diag_out = dir.join("diag.json");
        fs::create_dir_all(&dbg).unwrap();
        fs::write(
            &netstat_p,
            "TcpExt: TCPOFOQueue TCPOFODrop\nTcpExt: 500 0\n",
        )
        .unwrap();

        let rp = ring_p.to_string_lossy().to_string();
        let bp = base_p.to_string_lossy().to_string();

        assert_eq!(
            run_cli(&[
                "zwrt-flight".into(),
                "sample".into(),
                "--ring".into(),
                rp.clone(),
                "--baseline".into(),
                bp.clone(),
                "--debugfs".into(),
                dbg.to_string_lossy().into(),
                "--netstat".into(),
                netstat_p.to_string_lossy().into(),
                "--json".into(),
            ]),
            0
        );

        // Spike TCPOFOQueue on second sample
        fs::write(
            &netstat_p,
            "TcpExt: TCPOFOQueue TCPOFODrop\nTcpExt: 1800 5\n",
        )
        .unwrap();
        assert_eq!(
            run_cli(&[
                "zwrt-flight".into(),
                "sample".into(),
                "--ring".into(),
                rp.clone(),
                "--baseline".into(),
                bp.clone(),
                "--debugfs".into(),
                dbg.to_string_lossy().into(),
                "--netstat".into(),
                netstat_p.to_string_lossy().into(),
                "--json".into(),
            ]),
            0
        );

        assert_eq!(
            run_cli(&["zwrt-flight".into(), "status".into(), "--ring".into(), rp.clone(), "--json".into()]),
            0
        );
        assert_eq!(
            run_cli(&["zwrt-flight".into(), "events".into(), "--ring".into(), rp.clone(), "--json".into()]),
            0
        );
        assert_eq!(
            run_cli(&[
                "zwrt-flight".into(),
                "heal-check".into(),
                "--ring".into(),
                rp.clone(),
                "--baseline".into(),
                bp.clone(),
                "--json".into(),
            ]),
            0
        );
        assert_eq!(
            run_cli(&[
                "zwrt-flight".into(),
                "export-diag".into(),
                "--ring".into(),
                rp.clone(),
                "--out".into(),
                diag_out.to_string_lossy().into(),
            ]),
            0
        );
        let diag_content = fs::read_to_string(&diag_out).unwrap();
        assert!(diag_content.contains("IdmTcpOooSpike"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn inline_kv_redaction_and_auto_heal_event_recording_produce_valid_json() {
        let line = "pppoe log loid=CT998877 psk=\"myWifiPass!\" reg_id=REG001 ip=1.2.3.4 lan=10.0.0.5";
        let (redacted, stats) = redact_text(line);
        assert!(!redacted.contains("CT998877"));
        assert!(!redacted.contains("myWifiPass!"));
        assert!(!redacted.contains("REG001"));
        assert!(!redacted.contains("1.2.3.4"));
        assert!(redacted.contains("10.0.0.5"));
        assert!(stats.secrets_redacted >= 3);
        assert_eq!(stats.public_ips_redacted, 1);

        let mut ring = FlightRing::default();
        let ev = FlightEvent::new(
            EventKind::IdmTcpOooSpike,
            Severity::Critical,
            "idm-rx",
            "TCPOFOQueue spike +2000",
            BTreeMap::new(),
        );
        ring.push(ev.clone());
        let recs = evaluate_heal(&[ev], None);
        assert!(!recs.is_empty());
        let heal_seq = record_auto_heal(&mut ring, &recs[0]);
        assert_eq!(heal_seq, 2);
        assert_eq!(ring.events().back().unwrap().kind, EventKind::AutoHeal);

        let sample = TelemetrySample {
            tcp_ofo_queue: 2500,
            suspect_flood_ip: Some("203.0.113.88".to_string()),
            ..TelemetrySample::default()
        };
        let bundle = export_diagnostic_bundle(&ring, Some(&sample), None, Some("zte,g100s-17n3"));
        assert!(!bundle.contains("203.0.113.88"));
        assert!(bundle.contains("<REDACTED_PUBLIC_IP>"));
        // Verify exported diagnostic bundle is strictly valid RFC 8259 JSON
        let parsed = crate::ring::parse_json(&bundle).expect("diagnostic bundle must be valid JSON");
        assert!(parsed.as_obj().is_some());
    }

    #[test]
    fn redaction_handles_multibyte_chinese_utf8_without_panicking() {
        let cfg_with_zh = "\
# 光猫优化配置说明 — 客厅主路由 (G100S-17N3)
[wifi.radio0]
ssid = \"客厅WiFi7-极速光猫🚀\"
key = \"密码SuperSecret88\"
[pon]
# 上行光口序列号 ZTEG1234ABCD 与公网 203.0.113.9
serial_number = \"ZTEG1234ABCD\"
loid = \"光宽带LOID001\"
";
        let (redacted_cfg, stats) = redact_text(cfg_with_zh);
        assert!(redacted_cfg.contains("客厅WiFi7-极速光猫🚀"));
        assert!(redacted_cfg.contains("光猫优化配置说明"));
        assert!(!redacted_cfg.contains("密码SuperSecret88"));
        assert!(!redacted_cfg.contains("ZTEG1234ABCD"));
        assert!(!redacted_cfg.contains("光宽带LOID001"));
        assert!(!redacted_cfg.contains("203.0.113.9"));
        assert!(stats.secrets_redacted >= 3);
        assert_eq!(stats.serials_redacted, 1);
        assert_eq!(stats.public_ips_redacted, 1);

        let mut ring = FlightRing::default();
        ring.push(FlightEvent::new(
            EventKind::OpticalDrift,
            Severity::Warn,
            "pon-光口",
            "主光猫光功率波动：设备 HWTCDEADBEEF 连接到 198.51.100.77（内网 192.168.1.1），psk=客厅密码123",
            BTreeMap::new(),
        ));
        let bundle = export_diagnostic_bundle(&ring, None, Some(cfg_with_zh), Some("zte,g100s-17n3"));
        assert!(bundle.contains("主光猫光功率波动"));
        assert!(!bundle.contains("HWTCDEADBEEF"));
        assert!(!bundle.contains("198.51.100.77"));
        assert!(!bundle.contains("客厅密码123"));
        assert!(bundle.contains("192.168.1.1"));
        assert!(crate::ring::parse_json(&bundle).is_ok());
        // Malformed \u with multi-byte UTF-8 must return Err, never panic
        assert!(crate::ring::parse_json("\"\\u光猫\"").is_err());
    }
}
