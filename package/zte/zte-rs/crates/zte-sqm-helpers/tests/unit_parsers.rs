// SPDX-License-Identifier: GPL-2.0-only
//! Pure unit tests for parsers, SHA-256, strict UCI compat, MRU, and Wi-Fi 7 MLO logic.

use std::collections::HashSet;

use zte_sqm_helpers::common::sha256_hex;
use zte_sqm_helpers::mru::{
    evaluate_mru_status, parse_mru_policy, render_mru_status_json, rewrite_mru_config, MruPolicy,
};
use zte_sqm_helpers::npu_status::parsers::{
    format_mdeg, has_ws_adjacent, nft_flowtables_has_ft, parse_bridge_snapshot, parse_conntrack,
    parse_eth_telemetry, parse_flow_debug, parse_hostapd_status, parse_iw_inventory,
    parse_iw_stations, parse_loadavg, parse_meminfo_swaps, parse_uptime, parse_wifi_telemetry,
    parse_woe_peers, update_sysctl_tcp_cc_conf,
};
use zte_sqm_helpers::uci_compat::{uci_quote, UciDoc};
use zte_sqm_helpers::wifi7::parsers::{
    allocate_addresses_from_seed, check_hostapd_original_ap, escape_wpa_ssid_txt,
    extract_macs_into, format_sha256_manifest, parse_existing_aps, parse_iw_mld_links,
    sanitize_ssid_for_json, OWNER,
};

#[test]
fn test_sha256_vectors() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let long = vec![b'a'; 1000];
    assert_eq!(
        sha256_hex(&long),
        "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"
    );
}

#[test]
fn test_uci_strict_quoting_and_show_format() {
    let raw = r#"# Comment
config wifi-device 'lowradio'
 option type 'mac80211'
 option band '2g'

config wifi-iface 'zte_wifi7_mlo'
 option zte_owner 'zte-wifi7-v2'
 list device 'lowradio'
 list device 'highradio'
 option ssid 'Home'\''s "test"'
 option key 'fixture'\''$home\test!#&'
"#;
    let doc = UciDoc::parse_strict(raw).expect("valid uci");
    let sec = doc.section_by_name("zte_wifi7_mlo").unwrap();
    assert_eq!(sec.get_option("ssid"), Some("Home's \"test\""));
    assert_eq!(sec.get_option("key"), Some("fixture'$home\\test!#&"));
    assert_eq!(
        sec.get_str_joined("device").as_deref(),
        Some("lowradio highradio")
    );
    assert_eq!(uci_quote("Home's \"test\""), "'Home'\\''s \"test\"'");

    let shown = UciDoc::show_section("snapshot", sec);
    let expected = "\
snapshot.zte_wifi7_mlo=wifi-iface
snapshot.zte_wifi7_mlo.zte_owner='zte-wifi7-v2'
snapshot.zte_wifi7_mlo.device='lowradio' 'highradio'
snapshot.zte_wifi7_mlo.ssid='Home'\\''s \"test\"'
snapshot.zte_wifi7_mlo.key='fixture'\\''$home\\test!#&'
";
    assert_eq!(shown, expected);

    // Strict mode rejects unterminated quotes and orphan options.
    assert!(UciDoc::parse_strict("config wifi-iface\n option ssid 'unterminated\n").is_err());
    assert!(UciDoc::parse_strict("option orphan '1'\n").is_err());
    assert!(UciDoc::parse_strict("bogus_stmt foo bar\n").is_err());
}

#[test]
fn test_format_mdeg_and_system_parsers() {
    assert_eq!(format_mdeg("49350").as_deref(), Some("49.4"));
    assert_eq!(format_mdeg("41240").as_deref(), Some("41.2"));
    assert_eq!(format_mdeg("45960").as_deref(), Some("46.0"));
    assert_eq!(format_mdeg("50249").as_deref(), Some("50.2"));
    assert_eq!(format_mdeg("-1250").as_deref(), Some("-1.3"));
    assert_eq!(format_mdeg(""), None);
    assert_eq!(format_mdeg("bad"), None);
    assert_eq!(format_mdeg("-"), None);

    let mem = parse_meminfo_swaps(
        Some("MemTotal:       496000 kB\nMemAvailable:   310000 kB\n"),
        Some("Filename\tType\tSize\tUsed\tPriority\n/dev/zram0\tpartition\t100000\t1200\t100\n"),
    );
    assert_eq!(mem.total_kb, 496000);
    assert_eq!(mem.used_kb, 186000);
    assert_eq!(mem.avail_kb, 310000);
    assert_eq!(mem.zram_total_kb, 100000);
    assert_eq!(mem.zram_used_kb, 1200);

    assert_eq!(parse_loadavg("0.18 0.12 0.08 1/92 420\n"), "0.18");
    assert_eq!(parse_uptime("5960.42 11000.00\n"), 5960);
}

#[test]
fn test_flow_debug_host_sync_and_conntrack() {
    let dbg = "\
0123456789abcdef0123456789abcdef up full wanid 1 pppoe 1 tun4in6 0 snat 1 snat6 0 dnat6 0 age 1 wan_vlan 0 queue 4 zcam 0/0/1
fedcba9876543210fedcba9876543210 down full wanid 1 pppoe 1 tun4in6 0 snat 0 snat6 0 dnat6 0 age 1 wan_vlan 0 queue 4 ddr 7
aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa lan multi wanid 0 pppoe 0 tun4in6 0 snat 0 snat6 0 dnat6 0 age 1 wan_vlan 0 queue 1 zcam 0/0/2
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb retired packets 10 ip_bytes 1000
cccccccccccccccccccccccccccccccc up refused pppoe tun4in6 0
host_sync pending 2 error -5 zcam_used 142
host 02:00:00:00:00:aa port 1 zcam 0/0/3 flows 3
";
    let fl = parse_flow_debug(dbg);
    assert_eq!(fl.zcam_used, 142);
    assert_eq!(fl.hw_flows, 3);
    assert_eq!(fl.pending, 2);
    assert_eq!(fl.error, -5);

    let ct = parse_conntrack("x [OFFLOAD]\nx [HW_OFFLOAD]\nx [OFFLOAD] [HW_OFFLOAD]\nx\n");
    assert_eq!((ct.total, ct.offload, ct.hw), (4, 3, 2));

    let eth = parse_eth_telemetry(
        Some("api=2 ready=1 ikey_depth=512 stat_depth=256 age_depth=128 ddr_bytes=16777216\n"),
        Some("enabled=1 seddr_mb=32 plcr_buckets=2028\n"),
        Some("active=1 ipv6=1\n"),
    );
    assert_eq!(eth.ready, Some(true));
    assert_eq!(
        (eth.api, eth.ikey_depth, eth.stat_depth, eth.age_depth, eth.ddr_mb),
        (2, 512, 256, 128, 16)
    );
    assert_eq!(
        (eth.qos_enabled, eth.seddr_mb, eth.plcr_buckets, eth.esp_rss, eth.esp_ipv6),
        (true, 32, 2028, true, true)
    );
}

#[test]
fn test_bridge_nft_and_sysctl_parsers() {
    let header = "cpu_10g_pll_locked=1 cpu_10g_cdr_locked=1 rj45_2500basex_pll_locked=1\n\
                  innerport_status=0x3 innerport_xmac0_link=1 rj45_xmac3_link=1\n";
    let b = parse_bridge_snapshot(
        &format!("{header}rj45_link=1 rj45_speed_mbps=1000 rj45_duplex=full\n"),
        String::new(),
        true,
    );
    assert_eq!(b.ready, Some(true));
    assert_eq!(b.link_10g, Some(true));
    assert_eq!(b.link_2500basex, Some(true));
    assert_eq!(b.phy_link, Some(true));
    assert_eq!(b.speed_mbps, Some(1000));
    assert_eq!(b.duplex.as_deref(), Some("full"));
    assert!(b.spi_override);

    let err_b = parse_bridge_snapshot(&format!("{header}rj45_phy_error=-5\n"), String::new(), true);
    assert_eq!(err_b.phy_link, None);
    assert_eq!(err_b.speed_mbps, None);
    assert!(err_b.spi_override);

    assert!(has_ws_adjacent("  masquerade   fullcone\n", "masquerade", "fullcone"));
    assert!(!has_ws_adjacent("ordinary masquerade\n", "masquerade", "fullcone"));
    assert!(nft_flowtables_has_ft("flowtable ft {\n"));
    assert!(nft_flowtables_has_ft("flowtable inet fw4 ft {\n"));
    assert!(!nft_flowtables_has_ft("flowtable inet fw4 other {\n"));

    assert_eq!(
        update_sysctl_tcp_cc_conf("# unrelated\n", "reno"),
        "# unrelated\n\nnet.ipv4.tcp_congestion_control=reno\n"
    );
    assert_eq!(
        update_sysctl_tcp_cc_conf("  net.ipv4.tcp_congestion_control = cubic\n", "bbr"),
        "net.ipv4.tcp_congestion_control=bbr\n"
    );
}

#[test]
fn test_wifi_radio_and_woe_peer_parsers() {
    let inv = "\
Interface mld
type AP
MLD with links:
- link ID  0 link addr 02:00:00:00:00:01
channel 1 (2412 MHz), width: 20 MHz, center1: 2412 MHz
- link ID  1 link addr 02:00:00:00:00:02
channel 44 (5220 MHz), width: 160 MHz, center1: 5250 MHz
";
    let parsed = parse_iw_inventory(inv);
    assert_eq!(parsed[0].as_ref().unwrap().channel, 1);
    assert_eq!(parsed[0].as_ref().unwrap().link_id, "0");
    assert_eq!(parsed[1].as_ref().unwrap().channel, 44);
    assert_eq!(parsed[1].as_ref().unwrap().width_mhz, Some(160));

    // Ambiguous band rejected.
    let amb = format!("{inv}Interface ap5\ntype AP\nchannel 44 (5220 MHz), width: 80 MHz,\n");
    let parsed_amb = parse_iw_inventory(&amb);
    assert!(parsed_amb[0].is_some());
    assert!(parsed_amb[1].is_none());

    assert_eq!(
        parse_hostapd_status("state=ENABLED\nfreq=5220\nchannel=44\nlink_id=1\n", "mld", "1", 44, 5220)
            .as_deref(),
        Some("ENABLED")
    );
    assert_eq!(
        parse_hostapd_status("state=ENABLED\nfreq=2437\nchannel=6\nbss[0]=ap2\n", "ap2", "-", 44, 5220),
        None
    );

    let st = parse_iw_stations(
        "Station aa:bb:cc:dd:ee:ff (on ap5)\ntx bitrate: 6.0 MBit/s\nrx bitrate: 2401.9 MBit/s 160MHz\nauthorized: yes\n\
         Station 11:22:33:44:55:66 (on ap5)\nauthorized: yes\ntx bitrate: 2593.5 MBit/s 160MHz\nrx bitrate: 72.2 MBit/s\n\
         Station 77:88:99:aa:bb:cc (on ap5)\nauthorized: no\ntx bitrate: 5000 MBit/s\n",
        "ap5",
    )
    .unwrap();
    assert_eq!(st.authorized, 2);
    assert_eq!(st.up_mbps, Some(2401.9));
    assert_eq!(st.down_mbps, Some(2593.5));

    // WOE peer evidence
    let row = |mac: u8, wcid: u16, link: u8, hw: u64, host: u64, mlo: u8, links: u16, port: u16| {
        format!(
            "02:00:00:00:00:{mac:02x} wcid={wcid} band={link} sta_hw={hw} sta_host={host} \
             stat1=0 peer_mlo={mlo} valid_links={links} link_valid={} \
             link_id={link} mld5_ptk_ready=1 woe_vport={port}\n",
            u8::from(links > 0)
        )
    };
    let header = "polls=120 deferred=0\n";
    let first = format!(
        "{header}{}{}{}{}",
        row(1, 3, 0, 8, 10, 1, 3, 0),
        row(1, 4, 1, 2, 20, 1, 3, 17),
        row(2, 5, 1, 1, 8, 0, 2, 19),
        row(3, 9, 0, 15, 50, 0, 0, 0),
    );
    let second = format!(
        "{header}{}{}{}{}",
        row(1, 4, 1, 5, 20, 1, 3, 17),
        row(1, 3, 0, 9, 17, 1, 3, 0),
        row(2, 5, 1, 1, 10, 0, 2, 19),
        row(3, 9, 0, 15, 51, 0, 0, 0),
    );
    let peers = parse_woe_peers(Some(&first), Some(&second)).unwrap();
    assert_eq!((peers.mlo.seen, peers.mlo.requested, peers.mlo.hw_free, peers.mlo.hw_delta, peers.mlo.host_delta), (1, 1, 14, Some(4), Some(7)));
    assert_eq!((peers.mld_single.seen, peers.mld_single.requested, peers.mld_single.hw_free, peers.mld_single.hw_delta, peers.mld_single.host_delta), (1, 1, 1, Some(0), Some(2)));
    assert_eq!((peers.ordinary.seen, peers.ordinary.requested, peers.ordinary.hw_free, peers.ordinary.hw_delta, peers.ordinary.host_delta), (1, 0, 15, Some(0), Some(1)));

    // Truncated snapshot (no trailing newline) rejected.
    assert!(parse_woe_peers(Some(first.trim_end()), Some(&second)).is_none());

    let wifi = parse_wifi_telemetry(
        Some("soc=zx279133 mode=woe-hw-d16 woe_enabled=1 stas=7(zcam=7,mul=7)"),
        Some("woe1: en=1 batches=0\nwoe0: en=1 batches=27\n"),
        Some("woe0: tx_calls=48 hw_free=51\nwoe1: hw_free=invalid\n"),
        [None, None],
        None,
        None,
    );
    assert_eq!(wifi.mode.as_deref(), Some("woe-hw-d16"));
    assert_eq!(wifi.woe_enabled, Some(true));
    assert_eq!((wifi.stas, wifi.zcam), (Some(7), Some(7)));
    assert_eq!((wifi.bands[0].batches, wifi.bands[0].hw_free), (Some(27), Some(51)));
    assert_eq!((wifi.bands[1].batches, wifi.bands[1].hw_free), (Some(0), None));
}

#[test]
fn test_mru_pure_parsers_and_rewriter() {
    let orig = "# retain\nmt7996e zte_woe_en=1 zte_woe_poll_ms=10 # keep\n";
    assert_eq!(parse_mru_policy(Some(orig)), MruPolicy::Default);
    assert_eq!(
        parse_mru_policy(Some("mt7996e zte_mru=1 zte_mru=0\n")),
        MruPolicy::Invalid
    );

    let r1 = rewrite_mru_config(orig, "1").unwrap();
    assert_eq!(
        r1,
        "# retain\nmt7996e zte_mru=1 zte_woe_en=1 zte_woe_poll_ms=10 # keep\n"
    );
    let r0 = rewrite_mru_config(&r1, "0").unwrap();
    assert_eq!(
        r0,
        "# retain\nmt7996e zte_mru=0 zte_woe_en=1 zte_woe_poll_ms=10 # keep\n"
    );

    let st = evaluate_mru_status("0", MruPolicy::On);
    assert!(st.supported && st.configured && st.pending && st.active == Some(false));
    let json = render_mru_status_json(&st);
    assert!(json.contains("\"pending\":true"));
    assert!(json.contains("\"policy\":\"1\""));
}

#[test]
fn test_wifi7_pure_parsers_and_mac_allocator() {
    assert_eq!(sanitize_ssid_for_json("a\x07b\x7fc"), "a?b?c");
    assert_eq!(escape_wpa_ssid_txt("Home's \"test\""), "Home's \\\"test\\\"");
    assert_eq!(escape_wpa_ssid_txt("中"), "\\xe4\\xb8\\xad");

    let mld_info = "\
Interface zte-mld0
    type AP
    MLD with links:
     - link ID  0 link addr omitted
       channel 1 (2412 MHz), width: 20 MHz
     - link ID  1 link addr omitted
       channel 149 (5745 MHz), width: 80 MHz
";
    assert_eq!(parse_iw_mld_links(mld_info), 2);
    assert_eq!(parse_iw_mld_links(&mld_info.replace("ID  1", "ID  0")), 1);
    assert_eq!(parse_iw_mld_links(&mld_info.replace("5745 MHz", "2417 MHz")), 1);
    assert_eq!(parse_iw_mld_links(&mld_info.replace("type AP", "type managed")), 0);

    let aps = parse_existing_aps(
        "Interface phy0-ap1\n type AP\n channel 149 (5745 MHz)\nInterface phy0-ap0\n type AP\n channel 1 (2412 MHz)\nInterface zte-mld0\n type AP\n channel 1 (2412 MHz)\n",
        "zte-mld0",
    );
    assert_eq!(aps, vec![("phy0-ap0".to_string(), 2), ("phy0-ap1".to_string(), 5)]);

    let hostapd_ok = "state=ENABLED\nfreq=2412\nbss[0]=phy0-ap0\nbssid[0]=02:00:00:00:00:4d\nssid[0]=Home's \\\"test\\\"\n";
    assert!(check_hostapd_original_ap(
        hostapd_ok,
        "phy0-ap0",
        2,
        "Home's \"test\"",
        "02:00:00:00:00:4d"
    ));
    assert!(!check_hostapd_original_ap(
        hostapd_ok,
        "phy0-ap0",
        5,
        "Home's \"test\"",
        "02:00:00:00:00:4d"
    ));
    assert!(!check_hostapd_original_ap(
        hostapd_ok,
        "phy0-ap0",
        2,
        "different",
        "02:00:00:00:00:4d"
    ));

    // Deterministic MAC allocator matching tests/wifi7/mlo.py exactly.
    let seed = "02:00:00:00:00:4d";
    let digest = sha256_hex(format!("{OWNER}:{seed}").as_bytes());
    let prefix = format!(
        "02:{}:{}:{}:{}",
        &digest[0..2], &digest[2..4], &digest[4..6], &digest[6..8]
    );
    let mut used = HashSet::new();
    for i in 0..3u8 {
        extract_macs_into(&format!("{prefix}:{i:02x}").to_uppercase(), &mut used);
    }
    let chosen = allocate_addresses_from_seed(OWNER, seed, &used).unwrap();
    assert_eq!(
        chosen,
        [
            format!("{prefix}:03"),
            format!("{prefix}:04"),
            format!("{prefix}:05"),
        ]
    );

    let man = format_sha256_manifest(&[("a", b"abc")]);
    assert_eq!(
        man,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  a\n"
    );
}

#[test]
fn test_zfp4_capacity_and_mcast_offload_parsers() {
    use zte_sqm_helpers::npu_status::parsers::{parse_flow_debug, parse_mcast_debug};

    let flow_v4 = "\
DIAG_SUMMARY: zcam=142/5120 pending=0 err=0\n\
host_sync pending 0 error 0 zcam_used 142\n\
0 up full 192.168.1.10 -> 1.1.1.1\n\
1 down full 1.1.1.1 -> 192.168.1.10\n";
    let parsed = parse_flow_debug(flow_v4);
    assert_eq!(parsed.zcam_used, 142);
    assert_eq!(parsed.zcam_capacity, Some(5120));
    assert_eq!(parsed.hw_flows, 2);

    let flow_kv = "\
offload_summary: zcam_used=88 zcam_capacity=5120 pending=1 err=0\n";
    let parsed_kv = parse_flow_debug(flow_kv);
    assert_eq!(parsed_kv.zcam_used, 88);
    assert_eq!(parsed_kv.zcam_capacity, Some(5120));

    let mc = parse_mcast_debug(
        Some("enabled=1 active_groups=3 active_acls=4\n"),
        Some("Y\n"),
    );
    assert_eq!(mc.enabled, Some(true));
    assert_eq!(mc.active_groups, Some(3));
    assert_eq!(mc.active_acls, Some(4));

    let mc_param_only = parse_mcast_debug(None, Some("0\n"));
    assert_eq!(mc_param_only.enabled, Some(false));
    assert_eq!(mc_param_only.active_groups, None);
    assert_eq!(mc_param_only.active_acls, None);

    // ZFP V4.0 mode=zfp-woe-mtk must parse cleanly (not null).
    let wifi_v4 = parse_wifi_telemetry(
        Some("soc=zx279133 mode=zfp-woe-mtk woe_enabled=1 stas=6(zcam=6,mul=6)"),
        None,
        None,
        [None, None],
        None,
        None,
    );
    assert_eq!(wifi_v4.mode.as_deref(), Some("zfp-woe-mtk"));
    assert_eq!(wifi_v4.woe_enabled, Some(true));
    assert_eq!((wifi_v4.stas, wifi_v4.zcam), (Some(6), Some(6)));
}
