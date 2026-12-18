// SPDX-License-Identifier: GPL-2.0-only
//! `zwrt-wifid`: Pure Rust Wi-Fi 7 MLO + MT7993 WOE Direct Controller for ZWRT-OS 2.0
//! (replacing OpenWrt `wifi-scripts`!).

pub mod caldata;
pub mod cli;
pub mod config;
pub mod ctrl_iface;
pub mod hostapd_cfg;
pub mod hw_tune;
pub mod supervisor;
pub mod telemetry;

pub use caldata::{
    ensure_caldata, ensure_mt7993_caldata, extract_mt799x_from_buffer, is_supported_mtk_eeprom,
    parse_mt7993_paramtag_macs, CaldataReport, CaldataStatus,
};
pub use cli::run_cli;
pub use config::{
    channel_to_freq_mhz, compute_5g_center_seg0, country_channel_supports_160mhz,
    freq_mhz_to_band_channel, AqlBudget, Band, ChannelWidth, EncryptionMode, ExtraBssConfig,
    FtPeer, MloConfig, RadioConfig, RoamingConfig, WifiConfig, WoeConfig,
};
pub use ctrl_iface::{
    list_ctrl_sockets, parse_all_sta, parse_hostapd_status, BssTmRequest, ChanSwitchRequest,
    HostapdCtrlClient, HostapdStation, HostapdStatus,
};
pub use hostapd_cfg::{generate_hostapd_configs, write_hostapd_bundle, GeneratedHostapdBundle};
pub use hw_tune::{
    apply_aql_budget, configure_woe, read_aql_status, read_woe_module_state,
    rewrite_mt7996e_modconf, tune_wifi_woe_irqs, AqlApplyReport, PhyAqlReport, WoeModuleState,
};
pub use supervisor::{
    ensure_vaps_exist, extract_vap_ifaces_from_configs, plan_vap_creation, radio_config_paths,
    HostapdSupervisor, IwCommand, VapEnsureReport, DEFAULT_HOSTAPD_BIN, DEFAULT_HOSTAPD_LOG,
    DEFAULT_IW_BIN, DEFAULT_MT7993_PHY,
};
pub use telemetry::{
    collect_telemetry, merge_stations, parse_woe_tx_peers, parse_zx279133_wifi, parse_zx279133_woe,
    write_state_json, UnifiedStation, WifiStateSnapshot, WoePeerRecord, ZxWifiDebug,
    ZxWoeBandStats,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::net::UnixDatagram;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;

    fn temp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "zwrt-wifid-test-{}-{}-{}",
            tag,
            std::process::id(),
            zte_sys::libc_ffi::monotonic_ns()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn enforces_24g_max_40mhz_and_5g_eht160_regulatory_rules() {
        // Default MT7993 BE3600 config (2.4G=20MHz ch6, 5G=160MHz ch36 CN, MLO enabled) MUST pass
        let cfg = WifiConfig::default();
        assert!(cfg.validate().is_ok());

        // 2.4 GHz at 40 MHz is legal
        let mut c40 = cfg.clone();
        c40.radio_2g.width_mhz = 40;
        assert!(c40.validate().is_ok());

        // 2.4 GHz at 80 MHz or 160 MHz MUST BE REJECTED!
        for illegal in [60u16, 80, 160, 320] {
            let mut bad = cfg.clone();
            bad.radio_2g.width_mhz = illegal;
            let errs = bad.validate().expect_err("2.4G >40 MHz must be rejected");
            assert!(
                errs.iter().any(|e| e.contains("strictly capped <= 40 MHz")),
                "expected cap error for {illegal} MHz, got {errs:?}"
            );
            assert!(generate_hostapd_configs(&bad).is_err());
        }

        // 5 GHz EHT160 on ch 149 in CN (UNII-3 cannot form 160 MHz) MUST BE REJECTED!
        let mut bad_5g = cfg.clone();
        bad_5g.radio_5g.country = "CN".to_string();
        bad_5g.radio_5g.channel = 149;
        bad_5g.radio_5g.width_mhz = 160;
        let errs = bad_5g
            .validate()
            .expect_err("ch 149 160MHz must be rejected");
        assert!(errs.iter().any(|e| e.contains("does not support EHT160")));

        // 5 GHz EHT80 on ch 149 in CN IS legal (seg0 = 155)
        bad_5g.radio_5g.width_mhz = 80;
        assert!(bad_5g.validate().is_ok());
        assert_eq!(compute_5g_center_seg0(149, ChannelWidth::Mhz80), Some(155));

        // 5 GHz EHT160 on ch 100 in US IS legal (seg0 = 114), in CN is rejected
        let mut us_100 = cfg.clone();
        us_100.radio_5g.country = "US".to_string();
        us_100.radio_5g.channel = 100;
        us_100.radio_5g.width_mhz = 160;
        assert!(us_100.validate().is_ok());
        assert_eq!(compute_5g_center_seg0(100, ChannelWidth::Mhz160), Some(114));

        // MLO with WPA2-PSK-CCMP MUST BE REJECTED (Wi-Fi 7 MLO requires SAE/SAE-Mixed)
        let mut bad_mlo = cfg.clone();
        bad_mlo.mlo.encryption = EncryptionMode::Wpa2PskCcmp;
        assert!(bad_mlo.validate().is_err());
    }

    #[test]
    fn generates_mt7993_hostapd_configs_with_mlo_security_and_80211kvr() {
        let mut cfg = WifiConfig::default();
        cfg.radio_2g.width_mhz = 40;
        cfg.radio_2g.channel = 1;
        cfg.radio_2g.encryption = EncryptionMode::Wpa2PskCcmp;
        cfg.radio_5g.channel = 36;
        cfg.radio_5g.width_mhz = 160;
        cfg.radio_5g.encryption = EncryptionMode::Wpa3Sae;
        cfg.roaming.r0kh_peers.push(FtPeer {
            mac: "aa:bb:cc:dd:ee:11".to_string(),
            nas_or_r1kh_id: "zwrt-node2".to_string(),
            key_hex: "00112233445566778899aabbccddeeff".to_string(),
        });
        cfg.roaming.r1kh_peers.push(FtPeer {
            mac: "aa:bb:cc:dd:ee:11".to_string(),
            nas_or_r1kh_id: "aa:bb:cc:dd:ee:11".to_string(),
            key_hex: "00112233445566778899aabbccddeeff".to_string(),
        });
        cfg.extra_bss.push(ExtraBssConfig {
            enabled: true,
            band: Band::Band5G,
            ifname: "phy0.1-ap1".to_string(),
            bridge: "br-guest".to_string(),
            ssid: "ZWRT-Guest".to_string(),
            passphrase: "guest-password-99".to_string(),
            encryption: EncryptionMode::SaeMixed,
            hidden: false,
            isolate: true,
            bssid: None,
        });

        let bundle = generate_hostapd_configs(&cfg).expect("bundle generation must succeed");
        let (f2, c2) = bundle.radio_2g.as_ref().unwrap();
        let (f5, c5) = bundle.radio_5g.as_ref().unwrap();
        let (fm, cm) = bundle.mlo_group.as_ref().unwrap();

        assert_eq!(f2, "hostapd-phy0.0-ap0.conf");
        assert!(c2.contains("hw_mode=g\nchannel=1\n"));
        assert!(c2.contains("ht_capab=[HT40+]"));
        assert!(c2.contains("wpa_key_mgmt=WPA-PSK FT-PSK"));
        assert!(c2.contains("mld_ap=1\nmld_id=0\nmld_addr=02:79:93:00:00:01\nlink_id=0"));

        assert_eq!(f5, "hostapd-phy0.1-ap0.conf");
        assert!(c5.contains("hw_mode=a\nchannel=36\n"));
        assert!(c5.contains("eht_oper_chwidth=2\neht_oper_centr_freq_seg0_idx=50"));
        assert!(c5.contains("wpa_key_mgmt=SAE FT-SAE"));
        assert!(c5.contains("ieee80211w=2\nsae_require_mfp=1\nsae_pwe=2"));
        assert!(c5.contains("rrm_neighbor_report=1\nrrm_beacon_report=1"));
        assert!(c5.contains("bss_transition=1"));
        assert!(c5.contains("mobility_domain=4f57"));
        assert!(c5.contains("r0kh=aa:bb:cc:dd:ee:11 zwrt-node2 00112233445566778899aabbccddeeff"));
        assert!(c5.contains("r1kh=aa:bb:cc:dd:ee:11 aa:bb:cc:dd:ee:11 00112233445566778899aabbccddeeff"));
        assert!(c5.contains("bss=phy0.1-ap1\nbridge=br-guest"));
        assert!(c5.contains("ap_isolate=1"));

        assert_eq!(fm, "hostapd-zte-mld0.conf");
        assert!(cm.contains("interface=zte-mld0"));
        assert!(cm.contains("mld_ap=1"));
        assert!(cm.contains("ieee80211be=1"));
    }

    #[test]
    fn caldata_bootstrap_invokes_zte_hw_utils_and_patches_placeholder_mac() {
        let tmp = temp_dir("caldata");
        let fake_mtd = tmp.join("mtd_wlan.bin");
        let target_fw = tmp.join("firmware/g100s-17n3-eeprom.bin");

        // Build a 7680-byte synthetic MT7993 factory EEPROM with placeholder MediaTek OUI (00:0c:43)
        let mut raw = vec![0xffu8; 7680];
        raw[0] = 0x93;
        raw[1] = 0x79; // 0x7993 LE
        raw[0x04..0x0a].copy_from_slice(&[0x00, 0x0c, 0x43, 0x26, 0x60, 0x00]);
        raw[0x0a..0x10].copy_from_slice(&[0x00, 0x0c, 0x43, 0x26, 0x60, 0x01]);
        fs::write(&fake_mtd, &raw).unwrap();

        // Direct buffer test with deterministic base MAC verifies zte-hw-utils placeholder patching!
        let (patched, kind, logs) =
            extract_mt799x_from_buffer(&raw, || Some([0xd4, 0x72, 0x26, 0x10, 0x20, 0x00]))
                .expect("MT7993 extraction must succeed");
        assert_eq!(kind, "raw-mt7993");
        assert_eq!(patched.len(), 7680);
        assert_eq!(logs.len(), 2);
        // Band 0 = LA(base + 16), Band 1 = LA(base + 32)
        assert_eq!(&patched[0x04..0x0a], &[0xd6, 0x72, 0x26, 0x10, 0x20, 0x10]);
        assert_eq!(&patched[0x0a..0x10], &[0xd6, 0x72, 0x26, 0x10, 0x20, 0x20]);

        // Also test MT7916 extraction path delegated straight to `zte_hw_utils::caldata::extract_caldata_from_buffer`
        let mut raw_7916 = vec![0xffu8; 0x30000];
        raw_7916[0] = 0x16;
        raw_7916[1] = 0x79;
        raw_7916[0x04..0x0a].copy_from_slice(&[0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]);
        raw_7916[0x0a..0x10].copy_from_slice(&[0x12, 0x34, 0x56, 0x78, 0x9a, 0xbd]);
        let (cal16, kind16, _) = extract_mt799x_from_buffer(&raw_7916, || None)
            .expect("MT7916 extraction via zte-hw-utils must succeed");
        assert_eq!(kind16, "raweeprom");
        assert_eq!(cal16.len(), 0x30000);

        // Full ensure_caldata: extracts on first call, reports AlreadyPresent on second call!
        let rep1 = ensure_caldata(Some(&target_fw), None, Some(&fake_mtd));
        assert_eq!(rep1.status, CaldataStatus::Extracted);
        assert_eq!(rep1.chip_id.as_deref(), Some("0x7993"));
        assert_eq!(rep1.size_bytes, 7680);

        let rep2 = ensure_caldata(Some(&target_fw), None, Some(&fake_mtd));
        assert_eq!(rep2.status, CaldataStatus::AlreadyPresent);

        // ROM fallback when neither target nor MTD exists
        let missing_target = tmp.join("firmware/missing.bin");
        let rom_fallback = tmp.join("firmware/mt7990_eeprom_2i5i.bin");
        fs::write(&rom_fallback, &raw).unwrap();
        let rep3 = ensure_caldata(
            Some(&missing_target),
            Some(&rom_fallback),
            Some(&tmp.join("nonexistent.mtd")),
        );
        assert_eq!(rep3.status, CaldataStatus::RomFallback);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn direct_unix_ctrl_iface_client_handles_all_hostapd_commands_and_skips_events() {
        let tmp = temp_dir("ctrl");
        let sock_path = tmp.join("phy0.1-ap0");
        let server = UnixDatagram::bind(&sock_path).expect("bind mock hostapd socket");
        server
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();

        let received = Arc::new(Mutex::new(Vec::<String>::new()));
        let rec_clone = Arc::clone(&received);

        let srv_thread = thread::spawn(move || {
            let mut buf = [0u8; 4096];
            // Handle 8 commands from our client
            for _ in 0..8 {
                let Ok((n, peer)) = server.recv_from(&mut buf) else {
                    break;
                };
                let cmd = String::from_utf8_lossy(&buf[..n]).into_owned();
                rec_clone.lock().unwrap().push(cmd.clone());

                let Some(peer_path) = peer.as_pathname() else {
                    continue;
                };

                // On STATUS, first inject an unsolicited `<3>` event frame to verify client skips it!
                if cmd == "STATUS" {
                    let _ = server.send_to(b"<3>AP-STA-CONNECTED aa:bb:cc:11:22:33\n", peer_path);
                    let reply = "\
state=ENABLED
phy=phy0
freq=5180
channel=36
secondary_channel=1
vht_oper_chwidth=2
eht_oper_chwidth=2
bssid[0]=02:79:93:00:00:11
ssid[0]=ZWRT-WiFi7
num_sta[0]=1
mld_addr[0]=02:79:93:00:00:01
link_id=1
";
                    let _ = server.send_to(reply.as_bytes(), peer_path);
                } else if cmd == "PING" {
                    let _ = server.send_to(b"PONG\n", peer_path);
                } else if cmd == "ALL_STA" {
                    let reply = "\
aa:bb:cc:11:22:33
flags=[AUTH][ASSOC][AUTHORIZED][WMM][HE][EHT]
aid=1
signal=-48
rx_packets=1200
tx_packets=3400
rx_bytes=180000
tx_bytes=4200000
connected_time=612
inactive_msec=10
tx_rate_info=28823 mcs 13 eht short_gi bw160
rx_rate_info=24019 mcs 11 eht bw160
mld_addr=aa:bb:cc:11:22:00
link_id=1
";
                    let _ = server.send_to(reply.as_bytes(), peer_path);
                } else if cmd.starts_with("BSS_TM_REQ ")
                    || cmd == "RELOAD"
                    || cmd.starts_with("CHAN_SWITCH ")
                    || cmd.starts_with("DISASSOCIATE ")
                    || cmd.starts_with("DEAUTHENTICATE ")
                {
                    let _ = server.send_to(b"OK\n", peer_path);
                } else {
                    let _ = server.send_to(b"UNKNOWN COMMAND\n", peer_path);
                }
            }
        });

        let client_path;
        {
            let client =
                HostapdCtrlClient::connect(&tmp, "phy0.1-ap0").expect("connect mock hostapd");
            client_path = client.local_socket_path().to_path_buf();
            assert!(client_path.exists());

            assert!(client.ping().unwrap());

            let st = client.status().unwrap();
            assert_eq!(st.state, "ENABLED");
            assert_eq!(st.freq_mhz, 5180);
            assert_eq!(st.channel, 36);
            assert_eq!(st.eht_oper_chwidth, Some(2));
            assert_eq!(st.ssid, "ZWRT-WiFi7");
            assert_eq!(st.mld_addr.as_deref(), Some("02:79:93:00:00:01"));
            assert_eq!(st.link_id, Some(1));

            let stas = client.all_sta().unwrap();
            assert_eq!(stas.len(), 1);
            assert_eq!(stas[0].mac, "aa:bb:cc:11:22:33");
            assert!(stas[0].authorized && stas[0].eht && stas[0].he);
            assert_eq!(stas[0].signal_dbm, Some(-48));
            assert_eq!(stas[0].mld_addr.as_deref(), Some("aa:bb:cc:11:22:00"));

            let btm = client
                .bss_tm_req(&BssTmRequest {
                    sta_mac: "AA:BB:CC:11:22:33".to_string(),
                    preferred_candidate: true,
                    abridged: true,
                    disassoc_imminent: true,
                    disassoc_timer: 100,
                    valid_int: 200,
                    neighbors: vec!["02:79:93:00:00:22,0x00000000,128,36,14".to_string()],
                })
                .unwrap();
            assert_eq!(btm, "OK");

            client.reload().unwrap();

            // Valid 5G 160MHz channel switch
            client
                .chan_switch(&ChanSwitchRequest {
                    cs_count: 5,
                    freq_mhz: 5260, // ch 52
                    width_mhz: 160,
                    blocktx: false,
                })
                .unwrap();

            // Illegal 2.4G 80MHz channel switch MUST be rejected BEFORE hitting socket
            assert!(client
                .chan_switch(&ChanSwitchRequest {
                    cs_count: 5,
                    freq_mhz: 2437, // ch 6
                    width_mhz: 80,
                    blocktx: false,
                })
                .is_err());

            client.disassociate("aa:bb:cc:11:22:33", 5).unwrap();
            client.deauthenticate("aa:bb:cc:11:22:33", 3).unwrap();
        }

        // Verify RAII Drop removed client socket file!
        assert!(!client_path.exists());
        srv_thread.join().unwrap();

        let cmds = received.lock().unwrap();
        assert_eq!(cmds.len(), 8);
        assert!(cmds[3].starts_with("BSS_TM_REQ aa:bb:cc:11:22:33 pref=1 abridged=1"));
        assert!(cmds[5].contains("CHAN_SWITCH 5 5260 center_freq1=5250 bandwidth=160"));
        assert_eq!(cmds[6], "DISASSOCIATE aa:bb:cc:11:22:33 reason=5");
        assert_eq!(cmds[7], "DEAUTHENTICATE aa:bb:cc:11:22:33 reason=3");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn tunes_aql_debugfs_and_rewrites_mt7996e_woe_modconf_and_exports_wifi_state_json() {
        let tmp = temp_dir("tune");
        let phy0 = tmp.join("debugfs/phy0");
        fs::create_dir_all(phy0.join("mt76")).unwrap();
        fs::write(phy0.join("aql_threshold"), "24000\n").unwrap();
        fs::write(phy0.join("aql_txq_limit"), "0 5000 12000\n").unwrap();

        // 1. Apply exact MT7993 low-latency AQL budget
        let rep = apply_aql_budget(Some(&tmp.join("debugfs")), AqlBudget::LOWLAT);
        assert_eq!(rep.phys.len(), 1);
        assert!(rep.phys[0].threshold_written);
        assert!(rep.phys[0].limits_written);
        assert_eq!(rep.phys[0].current_threshold, Some(12000));
        // Final AC write is BK (AC 3: 1500 3000)
        assert_eq!(
            rep.phys[0].current_txq_limit.as_deref(),
            Some("3 1500 3000")
        );

        // 2. WOE module config rewriting preserves comments & unrelated options
        let orig_conf = "# MT7993 driver options\nmt7996e zte_woe_en=0 zte_woe_poll_ms=10 # keep\n";
        let updated = rewrite_mt7996e_modconf(Some(orig_conf), &WoeConfig::default());
        assert!(updated.contains("zte_woe_en=1"));
        assert!(updated.contains("zte_mld5_direct=1"));
        assert!(updated.contains("zte_mld5_all=1"));
        assert!(updated.contains("zte_mld5_mlo=1"));
        assert!(updated.contains("zte_mld2=1"));
        assert!(updated.contains("zte_mru=1"));
        assert!(updated.contains("zte_woe_poll_ms=10"));
        assert!(updated.contains("# keep"));

        let modconf_path = tmp.join("etc/modules.d/mt7996e");
        let params_dir = tmp.join("sys/module/mt7996e/parameters");
        fs::create_dir_all(&params_dir).unwrap();
        fs::write(params_dir.join("zte_woe_en"), "Y\n").unwrap();
        fs::write(params_dir.join("zte_mld5_direct"), "Y\n").unwrap();
        let woe_st = configure_woe(
            &WoeConfig::default(),
            Some(&params_dir),
            Some(&modconf_path),
        )
        .unwrap();
        assert_eq!(woe_st.configured_woe_en, Some(true));
        assert_eq!(woe_st.runtime_woe_en, Some(true));
        assert!(!woe_st.reboot_required);

        // 3. Parse zx279133_wifi + zx279133_woe + woe_tx peers & merge with hostapd STA
        let wifi_dbg = parse_zx279133_wifi("mode=woe-hw-d16 woe_enabled=1 stas=3(zcam=3,pending=0)\n");
        assert_eq!(wifi_dbg.mode.as_deref(), Some("woe-hw-d16"));
        assert_eq!(wifi_dbg.woe_enabled, Some(true));
        assert_eq!(wifi_dbg.stas, Some(3));
        assert_eq!(wifi_dbg.zcam, Some(3));

        let woe_bands = parse_zx279133_woe(
            "woe0: en=1 batches=420 hw_free=9000\nwoe1: en=1 batches=8800 hw_free=240000\n",
        );
        assert_eq!(woe_bands.len(), 2);
        assert_eq!(woe_bands[1].hw_free, Some(240_000));

        let peers = parse_woe_tx_peers(
            "polls=120\naa:bb:cc:11:22:00 wcid=12 band=1 sta_hw=150000 sta_host=42 peer_mlo=1 link_valid=1 link_id=1 valid_links=3 woe_vport=17\n",
        );
        assert_eq!(peers.len(), 1);
        assert_eq!(peers[0].woe_vport, 17);

        let merged = merge_stations(
            vec![HostapdStation {
                mac: "aa:bb:cc:11:22:33".to_string(),
                iface: "phy0.1-ap0".to_string(),
                aid: 1,
                authorized: true,
                eht: true,
                he: true,
                signal_dbm: Some(-45),
                mld_addr: Some("aa:bb:cc:11:22:00".to_string()),
                link_id: Some(1),
                ..Default::default()
            }],
            &peers,
        );
        assert_eq!(merged.len(), 1);
        assert!(merged[0].woe_offloaded);
        assert_eq!(merged[0].woe_vport, Some(17));
        assert_eq!(merged[0].woe_hw_packets, 150_000);
        assert!(merged[0].peer_mlo);

        // 4. Write & validate unified `/run/zwrt/wifi-state.json`
        let state_out = tmp.join("run/zwrt/wifi-state.json");
        let snap = WifiStateSnapshot {
            timestamp: 1_700_000_000,
            caldata: None,
            zx_wifi: wifi_dbg,
            woe_bands,
            woe_module: woe_st,
            aql_phys: rep.phys,
            radios: Vec::new(),
            stations: merged,
            mlo_enabled: true,
            mlo_ifname: "zte-mld0".to_string(),
            mlo_mld_addr: "02:79:93:00:00:01".to_string(),
        };
        write_state_json(&state_out, &snap).unwrap();
        let json_txt = fs::read_to_string(&state_out).unwrap();
        assert!(json_txt.contains("\"mode\":\"woe-hw-d16\""));
        assert!(json_txt.contains("\"woe_vport\":17"));
        assert!(json_txt.contains("\"woe_hw_packets\":150000"));
        assert!(json_txt.contains("\"threshold_us\":12000"));

        // 5. CLI smoke tests (`apply --dry-run`, `daemon --once`, `tune-aql`, `channel-switch --dry-run`)
        let cfg_file = tmp.join("wifi.toml");
        fs::write(
            &cfg_file,
            "[wifi.radio_2g]\nwidth_mhz = 20\nchannel = 6\n[wifi.radio_5g]\nwidth_mhz = 160\nchannel = 36\n",
        )
        .unwrap();

        assert_eq!(
            run_cli(&[
                "zwrt-wifid".into(),
                "apply".into(),
                "--config".into(),
                cfg_file.to_string_lossy().into_owned(),
                "--dry-run".into(),
                "--json".into(),
            ]),
            0
        );
        assert_eq!(
            run_cli(&[
                "zwrt-wifid".into(),
                "daemon".into(),
                "--once".into(),
                "--config".into(),
                cfg_file.to_string_lossy().into_owned(),
                "--out-dir".into(),
                tmp.join("hostapd_out").to_string_lossy().into_owned(),
                "--state-path".into(),
                tmp.join("wifi-state2.json").to_string_lossy().into_owned(),
                "--debugfs".into(),
                tmp.join("debugfs").to_string_lossy().into_owned(),
                "--dry-run".into(),
                "--json".into(),
            ]),
            0
        );
        assert_eq!(
            run_cli(&[
                "zwrt-wifid".into(),
                "tune-aql".into(),
                "lowlat".into(),
                "--debugfs".into(),
                tmp.join("debugfs").to_string_lossy().into_owned(),
                "--json".into(),
            ]),
            0
        );
        assert_eq!(
            run_cli(&[
                "zwrt-wifid".into(),
                "channel-switch".into(),
                "phy0.1-ap0".into(),
                "5180".into(),
                "--width".into(),
                "160".into(),
                "--dry-run".into(),
                "--json".into(),
            ]),
            0
        );
        // Reject illegal 2.4G 80MHz switch via CLI!
        assert_eq!(
            run_cli(&[
                "zwrt-wifid".into(),
                "channel-switch".into(),
                "phy0.0-ap0".into(),
                "2437".into(),
                "--width".into(),
                "80".into(),
                "--dry-run".into(),
            ]),
            1
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parses_toml_uci_paramtag_macs_and_writes_0600_hostapd_bundle() {
        let toml = r#"
[wifi]
country = "CN"

[wifi.radio_2g]
channel = 11
width_mhz = 40
ssid = "Home-2G"
passphrase = "strongpassword24"
encryption = "sae-mixed"

[wifi.radio_5g]
channel = 36
htmode = "EHT160"
ssid = "Home-5G"
passphrase = "strongpassword5g"
encryption = "sae"

[wifi.mlo]
enabled = true
ifname = "zte-mld0"
mld_addr = "02:aa:bb:cc:dd:ee"
ssid = "Home-MLO"
passphrase = "strongpasswordmlo"
encryption = "sae"

[wifi.roaming]
ieee80211k = true
ieee80211v = true
ieee80211r = true
mobility_domain = "abcd"
nas_identifier = "g100s-master"

[[wifi.r0kh]]
mac = "12:34:56:78:9a:bc"
nas_id = "g100p-slave"
key = "0123456789abcdef0123456789abcdef"

[[wifi.r1kh]]
mac = "12:34:56:78:9a:bc"
r1kh_id = "12:34:56:78:9a:bc"
key = "0123456789abcdef0123456789abcdef"

[wifi.aql]
threshold_us = 12000
vo_low = 2000
vo_high = 5000

[wifi.woe]
zte_woe_en = true
zte_mru = true
"#;
        let cfg = WifiConfig::from_toml(toml).expect("valid wifi TOML");
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.radio_2g.channel, 11);
        assert_eq!(cfg.radio_2g.width_mhz, 40);
        assert_eq!(cfg.radio_5g.width_mhz, 160);
        assert_eq!(cfg.roaming.r0kh_peers.len(), 1);
        assert_eq!(cfg.roaming.r1kh_peers.len(), 1);

        // Verify atomic write with 0600 permissions (protects WPA passphrases!)
        let tmp = temp_dir("bundle");
        let bundle = generate_hostapd_configs(&cfg).unwrap();
        let written = write_hostapd_bundle(&tmp, &bundle).unwrap();
        assert_eq!(written.len(), 3);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for p in &written {
                let mode = fs::metadata(p).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "hostapd config must be mode 0600");
            }
        }

        // Verify UCI fallback importer
        let uci = zte_sys::uci::UciPackage::parse(
            r#"
config wifi-device 'radio0'
	option band '2g'
	option country 'CN'
	option channel '6'
	option htmode 'EHT20'

config wifi-device 'radio1'
	option band '5g'
	option country 'CN'
	option channel '36'
	option htmode 'EHT160'

config wifi-iface 'default_radio0'
	option device 'radio0'
	option mode 'ap'
	option ssid 'Legacy2G'
	option encryption 'sae-mixed'
	option key 'legacypass123'
"#,
        );
        let uci_cfg = WifiConfig::from_uci(&uci);
        assert_eq!(uci_cfg.radio_2g.ssid, "Legacy2G");
        assert_eq!(uci_cfg.radio_5g.width_mhz, 160);
        assert!(uci_cfg.validate().is_ok());

        // Verify TAGH0201 paramtag parser for MT7993 tags 0x0101 (257) & 0x0102 (258)
        let mut ptag = Vec::new();
        ptag.extend_from_slice(b"TAGH0201");
        ptag.extend_from_slice(&[0u8; 12]); // header padding to offset +20
        // Tag 257 (Band 0 MAC)
        ptag.extend_from_slice(&257u16.to_le_bytes());
        ptag.extend_from_slice(&6u16.to_le_bytes());
        ptag.extend_from_slice(&6u16.to_le_bytes());
        ptag.extend_from_slice(&[0xd4, 0x72, 0x26, 0xaa, 0xbb, 0x01]);
        // Tag 258 (Band 1 MAC)
        ptag.extend_from_slice(&258u16.to_le_bytes());
        ptag.extend_from_slice(&6u16.to_le_bytes());
        ptag.extend_from_slice(&6u16.to_le_bytes());
        ptag.extend_from_slice(&[0xd4, 0x72, 0x26, 0xaa, 0xbb, 0x02]);
        let (m0, m1) = parse_mt7993_paramtag_macs(&ptag);
        assert_eq!(m0, Some([0xd4, 0x72, 0x26, 0xaa, 0xbb, 0x01]));
        assert_eq!(m1, Some([0xd4, 0x72, 0x26, 0xaa, 0xbb, 0x02]));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn ctrl_iface_paginates_sta_first_next_and_collect_telemetry_merges_live_socket() {
        let tmp = temp_dir("paginate");
        let ctrl_dir = tmp.join("ctrl");
        let dbg_dir = tmp.join("ieee80211/phy0/mt76");
        fs::create_dir_all(&ctrl_dir).unwrap();
        fs::create_dir_all(&dbg_dir).unwrap();
        fs::write(
            dbg_dir.join("woe_tx"),
            "polls=50\n11:22:33:44:55:66 wcid=7 band=1 sta_hw=88000 sta_host=12 peer_mlo=0 link_valid=0 link_id=0 valid_links=0 woe_vport=16\n",
        )
        .unwrap();

        let server = UnixDatagram::bind(ctrl_dir.join("phy0.1-ap0")).unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();

        let srv = thread::spawn(move || {
            let mut buf = [0u8; 4096];
            for _ in 0..4 {
                let Ok((n, peer)) = server.recv_from(&mut buf) else {
                    break;
                };
                let cmd = String::from_utf8_lossy(&buf[..n]).into_owned();
                let Some(peer_path) = peer.as_pathname() else {
                    continue;
                };
                if cmd == "STATUS" {
                    let _ = server.send_to(b"state=ENABLED\nfreq=5180\nchannel=36\nssid[0]=PaginatedAP\n", peer_path);
                } else if cmd == "ALL_STA" {
                    let _ = server.send_to(b"UNKNOWN COMMAND\n", peer_path);
                } else if cmd == "STA-FIRST" {
                    let _ = server.send_to(
                        b"11:22:33:44:55:66\nflags=[AUTHORIZED][WMM][EHT]\naid=2\nsignal=-52\n",
                        peer_path,
                    );
                } else if cmd == "STA-NEXT 11:22:33:44:55:66" {
                    let _ = server.send_to(b"", peer_path);
                }
            }
        });

        let mut cfg = WifiConfig::default();
        cfg.ctrl_dir = ctrl_dir.to_string_lossy().into_owned();
        let snap = collect_telemetry(&cfg, None, Some(&tmp.join("ieee80211")));
        srv.join().unwrap();

        assert_eq!(snap.radios.len(), 1);
        assert_eq!(snap.radios[0].ssid, "PaginatedAP");
        assert_eq!(snap.stations.len(), 1);
        assert_eq!(snap.stations[0].mac, "11:22:33:44:55:66");
        assert_eq!(snap.stations[0].woe_vport, Some(16));
        assert_eq!(snap.stations[0].woe_hw_packets, 88_000);
        assert!(snap.stations[0].woe_offloaded);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn parses_zwrt_os_20_shipped_config_toml_with_auto_channel_1to1() {
        let shipped = r#"
[wifi.radio0]
enabled = true
band = "2g"
channel = "auto"
width_mhz = 40
country = "CN"
txpower_dbm = 20
ssid = "ZWRT-WiFi7"
encryption = "sae-mixed"
key = "zwrt2026pass"
hidden = false
mlo_enabled = true
mld_group = "mld0"
woe_enabled = true
aql_enabled = true
aql_threshold = 12000
aql_vo_low = 2000
aql_vo_high = 5000
aql_be_low = 2000
aql_be_high = 5000
ft_enabled = true
mobility_domain = "4f57"

[wifi.radio1]
enabled = true
band = "5g"
channel = "36"
width_mhz = 160
country = "CN"
txpower_dbm = 23
ssid = "ZWRT-WiFi7"
encryption = "sae-mixed"
key = "zwrt2026pass"
hidden = false
mlo_enabled = true
mld_group = "mld0"
woe_enabled = true
aql_enabled = true
aql_threshold = 12000
aql_vo_low = 2000
aql_vo_high = 5000
aql_be_low = 2000
aql_be_high = 5000
ft_enabled = true
mobility_domain = "4f57"
"#;
        let cfg = WifiConfig::from_toml(shipped).expect("shipped config.toml must parse");
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.radio_2g.channel, 6);
        assert_eq!(cfg.radio_2g.width_mhz, 40);
        assert_eq!(cfg.radio_5g.channel, 36);
        assert_eq!(cfg.radio_5g.width_mhz, 160);
        assert_eq!(cfg.mlo.ifname, "zte-mld0");
        assert_eq!(cfg.mlo.ssid, "ZWRT-WiFi7");
        assert_eq!(cfg.aql.threshold_us, 12000);
        let bundle = generate_hostapd_configs(&cfg).unwrap();
        assert!(bundle.radio_2g.is_some());
        assert!(bundle.radio_5g.is_some());
        assert!(bundle.mlo_group.is_some());
    }

    #[test]
    fn hostapd_supervisor_passes_only_radio_configs_respawns_and_stops_cleanly() {
        let tmp = temp_dir("supervisor");
        let cfg = WifiConfig::default();
        let bundle = generate_hostapd_configs(&cfg).unwrap();
        let _ = write_hostapd_bundle(&tmp, &bundle).unwrap();

        // 1. radio_config_paths MUST return ONLY radio_2g & radio_5g (excluding hostapd-zte-mld0.conf!)
        let paths = radio_config_paths(&tmp, &bundle);
        assert_eq!(paths.len(), 2);
        let names: Vec<String> = paths
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            names,
            vec!["hostapd-phy0.0-ap0.conf", "hostapd-phy0.1-ap0.conf"]
        );
        assert!(!names.iter().any(|n| n.contains("mld0")));

        // 2. Missing binary must gracefully skip spawn without failing
        let mut missing_sup = HostapdSupervisor::new(
            tmp.join("nonexistent-hostapd"),
            paths.clone(),
            Some(tmp.join("ctrl")),
        );
        assert!(!missing_sup.spawn_if_needed());
        assert!(!missing_sup.is_running());

        // 3. Live mock hostapd script: records argv, crashes once on run #1, stays alive on run #2, exits on SIGTERM
        let args_log = tmp.join("argv.log");
        let marker = tmp.join("crashed_once");
        let mock_bin = tmp.join("mock-hostapd.sh");
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\nif [ ! -f \"{}\" ]; then\n  touch \"{}\"\n  exit 1\nfi\ntrap 'exit 0' TERM INT\nwhile true; do sleep 1; done\n",
            args_log.display(),
            marker.display(),
            marker.display()
        );
        fs::write(&mock_bin, script).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&mock_bin, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let mut sup = HostapdSupervisor::new(mock_bin, paths.clone(), Some(tmp.join("ctrl")))
            .with_backoff_bounds(50, 200);
        assert!(sup.spawn_if_needed());
        assert!(sup.is_running());

        // Wait for run #1 crash + backoff respawn into run #2
        let mut respawned = false;
        for _ in 0..40 {
            thread::sleep(Duration::from_millis(25));
            sup.poll();
            if sup.restart_count() >= 1 && sup.is_running() {
                respawned = true;
                break;
            }
        }
        assert!(
            respawned,
            "supervisor must detect crash and respawn hostapd with backoff"
        );

        // Verify mock hostapd received ONLY the 2 per-radio config paths
        let recorded = fs::read_to_string(&args_log).unwrap();
        let rec_lines: Vec<&str> = recorded.lines().collect();
        assert_eq!(rec_lines.len(), 2);
        assert!(rec_lines[0].ends_with("hostapd-phy0.0-ap0.conf"));
        assert!(rec_lines[1].ends_with("hostapd-phy0.1-ap0.conf"));

        // Verify clean SIGTERM stop
        sup.stop();
        assert!(!sup.is_running());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn caldata_only_subcommand_runs_fast_without_touching_hostapd() {
        static CALDATA_ENV_LOCK: Mutex<()> = Mutex::new(());
        let _guard = CALDATA_ENV_LOCK.lock().unwrap();

        let tmp = temp_dir("caldata_only");
        let fw_dir = tmp.join("lib/firmware/mediatek/mt7996");
        fs::create_dir_all(&fw_dir).unwrap();

        // Provide ROM fallback EEPROM under ZTE_SYSROOT; verify ensure_mt7993_caldata installs target
        let mut rom = vec![0xffu8; 7680];
        rom[0] = 0x93;
        rom[1] = 0x79;
        rom[0x04..0x0a].copy_from_slice(&[0xd4, 0x72, 0x26, 0x11, 0x22, 0x01]);
        rom[0x0a..0x10].copy_from_slice(&[0xd4, 0x72, 0x26, 0x11, 0x22, 0x02]);
        fs::write(fw_dir.join("mt7990_eeprom_2i5i.bin"), &rom).unwrap();

        std::env::set_var("ZTE_SYSROOT", &tmp);

        let t0 = std::time::Instant::now();
        let rep1 = ensure_mt7993_caldata();
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "caldata-only must complete rapidly"
        );
        assert_eq!(rep1.status, CaldataStatus::RomFallback);
        assert_eq!(rep1.chip_id.as_deref(), Some("0x7993"));
        assert!(
            fw_dir.join("g100s-17n3-eeprom.bin").exists(),
            "ROM fallback must populate g100s-17n3-eeprom.bin for mt7996e firmware loader"
        );

        // Second call sees g100s-17n3-eeprom.bin already present
        let rep2 = ensure_mt7993_caldata();
        assert_eq!(rep2.status, CaldataStatus::AlreadyPresent);

        // CLI `zwrt-wifid caldata-only` (text + --json) must return 0 and NOT touch hostapd dir
        assert_eq!(run_cli(&["zwrt-wifid".into(), "caldata-only".into()]), 0);
        assert_eq!(
            run_cli(&["zwrt-wifid".into(), "caldata-only".into(), "--json".into()]),
            0
        );
        assert!(
            !tmp.join("run/zwrt/hostapd").exists(),
            "caldata-only must not generate hostapd configs or spawn hostapd"
        );

        std::env::remove_var("ZTE_SYSROOT");
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn vap_creation_command_planning_and_hostapd_log_capture() {
        let tmp = temp_dir("vap_plan");
        let sys_root = tmp.join("sys");
        let ifaces = vec!["phy0.0-ap0".to_string(), "phy0.1-ap0".to_string()];

        // 1. When phy0 is absent (test host / pre-kmod), plan MUST be empty
        assert!(plan_vap_creation(&sys_root, "phy0", &ifaces).is_empty());

        // 2. When phy0 exists + default wlan0 exists + both VAPs missing:
        //    MUST delete wlan0 first, then add phy0.0-ap0 and phy0.1-ap0 with `type __ap`
        fs::create_dir_all(sys_root.join("class/ieee80211/phy0")).unwrap();
        fs::create_dir_all(sys_root.join("class/net/wlan0")).unwrap();
        let plan = plan_vap_creation(&sys_root, "phy0", &ifaces);
        assert_eq!(plan.len(), 3);
        assert_eq!(plan[0].args, vec!["dev", "wlan0", "del"]);
        assert_eq!(
            plan[1].args,
            vec!["phy", "phy0", "interface", "add", "phy0.0-ap0", "type", "__ap"]
        );
        assert_eq!(
            plan[2].args,
            vec!["phy", "phy0", "interface", "add", "phy0.1-ap0", "type", "__ap"]
        );

        // 3. Partial existence: phy0.0-ap0 exists, wlan0 removed -> ONLY create phy0.1-ap0
        fs::remove_dir_all(sys_root.join("class/net/wlan0")).unwrap();
        fs::create_dir_all(sys_root.join("class/net/phy0.0-ap0")).unwrap();
        let plan_partial = plan_vap_creation(&sys_root, "phy0", &ifaces);
        assert_eq!(plan_partial.len(), 1);
        assert_eq!(
            plan_partial[0].args,
            vec!["phy", "phy0", "interface", "add", "phy0.1-ap0", "type", "__ap"]
        );

        // 4. Both VAPs present -> idempotent empty plan (even if wlan0 existed)
        fs::create_dir_all(sys_root.join("class/net/phy0.1-ap0")).unwrap();
        fs::create_dir_all(sys_root.join("class/net/wlan0")).unwrap();
        assert!(plan_vap_creation(&sys_root, "phy0", &ifaces).is_empty());

        // 5. Missing `iw` binary degrades gracefully with warning
        fs::remove_dir_all(sys_root.join("class/net/phy0.1-ap0")).unwrap();
        let missing_iw_rep = ensure_vaps_exist(
            &ifaces,
            Some(&sys_root),
            Some(&tmp.join("nonexistent-iw")),
        );
        assert!(missing_iw_rep.phy_present);
        assert_eq!(missing_iw_rep.planned.len(), 2);
        assert_eq!(missing_iw_rep.executed, 0);
        assert!(!missing_iw_rep.warnings.is_empty());

        // 6. Live HostapdSupervisor invokes mock `iw` before `hostapd` and captures stdout/stderr to hostapd.log
        let iw_log = tmp.join("iw.log");
        let mock_iw = tmp.join("mock-iw.sh");
        fs::write(
            &mock_iw,
            format!("#!/bin/sh\necho \"$*\" >> \"{}\"\nexit 0\n", iw_log.display()),
        )
        .unwrap();
        let mock_hostapd = tmp.join("mock-hostapd-log.sh");
        fs::write(
            &mock_hostapd,
            "#!/bin/sh\necho \"hostapd-stdout-ready\"\necho \"hostapd-stderr-diag\" >&2\ntrap 'exit 0' TERM INT\nwhile true; do sleep 1; done\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&mock_iw, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&mock_hostapd, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let out_dir = tmp.join("hostapd_run");
        let cfg = WifiConfig::default();
        let bundle = generate_hostapd_configs(&cfg).unwrap();
        let _ = write_hostapd_bundle(&out_dir, &bundle).unwrap();
        let radio_cfgs = radio_config_paths(&out_dir, &bundle);
        assert_eq!(
            extract_vap_ifaces_from_configs(&radio_cfgs),
            vec!["phy0.0-ap0".to_string(), "phy0.1-ap0".to_string()]
        );

        let log_file = out_dir.join("hostapd.log");
        let mut sup = HostapdSupervisor::new(mock_hostapd, radio_cfgs, Some(tmp.join("ctrl")))
            .with_sys_root(sys_root.clone())
            .with_iw_bin(mock_iw)
            .with_log_path(log_file.clone());
        assert!(sup.spawn_if_needed());

        // Wait briefly for mock hostapd to emit stdout/stderr into hostapd.log
        let mut log_txt = String::new();
        for _ in 0..20 {
            thread::sleep(Duration::from_millis(25));
            if let Ok(s) = fs::read_to_string(&log_file) {
                log_txt = s;
                if log_txt.contains("hostapd-stdout-ready") && log_txt.contains("hostapd-stderr-diag") {
                    break;
                }
            }
        }
        sup.stop();

        let iw_recorded = fs::read_to_string(&iw_log).unwrap();
        assert!(iw_recorded.contains("dev wlan0 del"));
        assert!(iw_recorded.contains("phy phy0 interface add phy0.1-ap0 type __ap"));
        assert!(log_txt.contains("hostapd-stdout-ready"));
        assert!(log_txt.contains("hostapd-stderr-diag"));
        assert!(log_txt.contains("vap-init: iw dev wlan0 del"));

        let _ = fs::remove_dir_all(&tmp);
    }
}
