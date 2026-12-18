// SPDX-License-Identifier: GPL-2.0-only
//! Comprehensive unit tests for zte-sqm-engine:
//! - ZOAF v1/v2 binary parsing, encoding, CRC32, O(1) lookup, and custom_oaf.cfg
//! - Autorate 10 Gbps hardware clamp, EWMA baseline, alarm_loss, SE-DDR, ICMP, UCI, JSON
//! - sqm_hist .zbh v1/v2/v3 codec, RTC-less /var/run/sqm-npu-time-synced guard, zero-NAND wear guard, JSON
//! - pon_calibrate CRC32, SFF-8472 & UX3326S DDM math, 10b/6b packing, TAGH0201 parser, and mock I2C flows

use crate::autorate::*;
use crate::common::crc32_ieee;
use crate::oaf_db::*;
use crate::pon_calibrate::*;
use crate::sqm_hist::*;
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use zte_sys::uapi_npu::{zte_npu_sqm_mac_app, zte_npu_sqm_mac_rec};
use zte_sys::uci::UciPackage;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("zte-sqm-engine-test-{tag}-{pid}-{id}"));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/* =========================================================================
 * 1. ZOAF v2 Binary Database, O(1) Lookup & Custom OAF Tests
 * ========================================================================= */

#[test]
fn test_zoaf_v2_roundtrip_lookup_and_crc_tamper() {
    let mut db = ZoafDb::new();
    db.upsert_app(5002, 1, false, "王者荣耀");
    db.upsert_app(5203, 4, false, "哔哩哔哩");
    db.add_domain("pvp.qq.com", 8, 1, 5002, false);
    db.add_domain("*bilibili*", 4, 4, 5203, false);
    db.add_sig(
        "b5002_0",
        17,
        0,
        0,
        10000,
        10150,
        "00:de|01:ad/0f",
        "",
        "",
        8,
        1,
        5002,
        false,
    );

    let blob = db.encode_v2();
    assert_eq!(&blob[0..4], b"ZOAF");
    assert_eq!(u16::from_le_bytes([blob[4], blob[5]]), 2);

    let decoded = ZoafDb::from_bytes(&blob).expect("valid ZOAF v2 must parse");
    assert_eq!(decoded.version, 2);
    assert_eq!(decoded.app_count(), 2);
    assert_eq!(decoded.domain_count(), 2);
    assert_eq!(decoded.sig_count(), 1);

    // O(1) app lookup + built-in HW app fallback
    assert_eq!(decoded.lookup_app(5002), Some((1, false, "王者荣耀")));
    assert_eq!(decoded.lookup_app(5203), Some((4, false, "哔哩哔哩")));
    assert_eq!(decoded.lookup_app(8), Some((1, false, "王者荣耀")));
    assert_eq!(decoded.lookup_app(9999), None);

    // Exact, subdomain suffix, and wildcard domain matching
    let m1 = decoded.lookup_domain("pvp.qq.com").expect("exact domain match");
    assert_eq!((m1.tid, m1.cat_id, m1.app_id), (8, 1, 5002));
    let m2 = decoded
        .lookup_domain("match.server.pvp.qq.com")
        .expect("subdomain suffix match");
    assert_eq!(m2.app_id, 5002);
    let m3 = decoded
        .lookup_domain("upos-sz-bilibili-cdn.net")
        .expect("wildcard match");
    assert_eq!(m3.app_id, 5203);
    assert!(decoded.lookup_domain("example.org").is_none());

    // Port + masked byte-dictionary signature matching
    let hit = decoded
        .match_sig(17, 41234, 10050, "", "", &[0xde, 0x3d, 0x00])
        .expect("UDP port + masked dict should match");
    assert_eq!((hit.tid, hit.app_id, hit.matched_rule), (8, 5002, "b5002_0"));
    // Wrong mask low nibble must fail
    assert!(decoded
        .match_sig(17, 41234, 10050, "", "", &[0xde, 0x3c, 0x00])
        .is_none());
    // Wrong proto must fail
    assert!(decoded
        .match_sig(6, 41234, 10050, "", "", &[0xde, 0x3d, 0x00])
        .is_none());

    // Corrupt 1 payload bit -> CRC mismatch
    let mut bad = blob.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    assert!(matches!(ZoafDb::from_bytes(&bad), Err(OafError::BadCrc { .. })));

    // Bad magic & truncated header
    let mut bad_magic = blob.clone();
    bad_magic[0] = b'X';
    assert_eq!(
        ZoafDb::from_bytes(&bad_magic).unwrap_err(),
        OafError::InvalidMagicOrHeader
    );
    assert_eq!(ZoafDb::from_bytes(&blob[..12]).unwrap_err(), OafError::TooShort);
}

#[test]
fn test_oaf_custom_cfg_parsing_dict_norm_and_sqm_cmd_build() {
    let tmp = TempDirGuard::new("oaf");
    let db_path = tmp.path().join("usr/share/sqm-npu/oaf.db");
    let custom_path = tmp.path().join("etc/sqm-npu/custom_oaf.cfg");
    fs::create_dir_all(db_path.parent().unwrap()).unwrap();
    fs::create_dir_all(custom_path.parent().unwrap()).unwrap();

    // Write a valid ZOAF v2 db
    let mut db = ZoafDb::new();
    db.upsert_app(5002, 1, false, "王者荣耀");
    db.add_domain("pvp.qq.com", 8, 1, 5002, false);
    fs::write(&db_path, db.encode_v2()).unwrap();

    // Write custom_oaf.cfg with #class, OAF 3.0 comma-subspecs + ignore, domain, sig, and hex dict
    let custom_cfg = r#"
#class 游戏对战 @game
5001 自建帕鲁服务器:[udp;;8211;;;0x00:0xabcd/ff0f,tcp;;9999;;;ignore=1] @game
5002 家庭NAS影院:[tcp;;8096,8920;emby.lan;;] @q3
domain my-tracker.org bt P2P雷区·私有PT
sig my_stream tcp 0 1935 00:03 q3 - live.local # 直播互动·自定义·自建直播_app1002
"#;
    fs::write(&custom_path, custom_cfg).unwrap();

    let built = build_sqm_cmds_with_root(
        Some(tmp.path()),
        Some("/usr/share/sqm-npu/oaf.db"),
        true,
        Some("/etc/sqm-npu/custom_oaf.cfg"),
        true,
        true,
    )
    .expect("build_sqm_cmds_with_root should succeed");

    assert_eq!(built.stats.db_domains, 1);
    assert_eq!(built.stats.custom_domains, 1);
    assert_eq!(built.stats.custom_sigs, 4); // 1 palworld + 2 emby ports + 1 rtmp
    assert!(built.cmd_text.starts_with("domain clear\nsig clear\n"));
    assert!(built.cmd_text.contains("domain add pvp.qq.com game @0:1:5002\n"));
    assert!(built.cmd_text.contains("00:ab|01:cd/0f"));
    assert!(!built.cmd_text.contains("9999")); // ignored OAF 3.0 subspec
    assert!(built
        .dnsmasq_text
        .contains("nftset=/pvp.qq.com/4#inet#zte_sqm#zte_game4,6#inet#zte_sqm#zte_game6\n"));
    assert!(built
        .dnsmasq_text
        .contains("nftset=/my-tracker.org/4#inet#zte_sqm#zte_bt4,6#inet#zte_sqm#zte_bt6\n"));

    // Verify tmpfs catalog files written & display name sanitization
    let reloaded = OafCatalog::load_tmpfs(Some(tmp.path()));
    let lbl = reloaded.resolve_label(5001, 0, None);
    assert_eq!(lbl.cat_id, 1);
    assert_eq!(lbl.app_name, "自建帕鲁服务器");
    assert_eq!(lbl.full_label, "游戏对战 · 自建帕鲁服务器");

    // Verify sanitize strips "自定义·" and "_app1002"
    assert_eq!(sanitize_app_display_name("自定义·微信_app1002", 55), "微信");

    // Verify custom rule overrides built-in in ZoafDb
    let mut mem_db = ZoafDb::from_bytes(&db.encode_v2()).unwrap();
    apply_custom_oaf_to_db(&mut mem_db, "domain pvp.qq.com q0 实时通话·高优测试\n");
    let m = mem_db.lookup_domain("pvp.qq.com").unwrap();
    assert!(m.is_custom);
    assert_eq!(m.tid, 0);
}

#[test]
fn test_oaf_dict_normalization_edge_cases() {
    // Negative offset skipped cleanly
    let (norm, all_neg) = normalize_custom_dict("-04:aa").unwrap();
    assert!(norm.is_empty());
    assert!(all_neg);

    // Multi-byte expansion capped at 4 predicates
    let (norm2, all_neg2) = normalize_custom_dict("0x00:0102030405").unwrap();
    assert!(!all_neg2);
    assert_eq!(norm2, "00:01|01:02|02:03|03:04");

    // Invalid hex rejected
    assert!(normalize_custom_dict("00:zz").is_none());
}

/* =========================================================================
 * 2. Autorate 10 Gbps Clamp, EWMA Baseline, Alarm/Loss & ICMP Tests
 * ========================================================================= */

#[derive(Default)]
struct MockQosActuator {
    ready: bool,
    shapers: Vec<(String, u8, u32)>,
    sqm_cmds: Vec<String>,
}

impl QosActuator for MockQosActuator {
    fn is_ready(&self) -> bool {
        self.ready
    }

    fn set_shaper(&mut self, ifname: &str, queue: u8, rate_kbps: u32) -> bool {
        self.shapers.push((ifname.to_string(), queue, rate_kbps));
        true
    }

    fn send_sqm_cmd(&mut self, cmd: &str) -> bool {
        self.sqm_cmds.push(cmd.to_string());
        true
    }
}

#[test]
fn test_autorate_10g_hardware_shaper_clamp_exact_vectors() {
    assert_eq!(NPU_QOS_MAX_RATE_KBPS, 10_000_000);
    assert_eq!(
        calc_rate_bounds(10_000_000, 35, 105),
        (10_000_000, 3_500_000, 10_000_000)
    );
    assert_eq!(
        calc_rate_bounds(10_000_000, 35, 120),
        (10_000_000, 3_500_000, 10_000_000)
    );
    assert_eq!(
        calc_rate_bounds(15_000_000, 35, 120),
        (10_000_000, 3_500_000, 10_000_000)
    );
    assert_eq!(calc_rate_bounds(350_000, 35, 105), (350_000, 122_500, 367_500));

    // Verify write_npu_qos_rate clamps oversized target to 10 Gbps and programs Q0
    let mut act = MockQosActuator {
        ready: true,
        ..MockQosActuator::default()
    };
    let rc = write_npu_qos_rate(
        &mut act,
        &["pon"],
        15_000_000,
        5_000_000,
        10_000_000,
        3_500_000,
        10_000_000,
        25,
    );
    assert_eq!(rc, 1);
    assert_eq!(act.shapers[0], ("pon".to_string(), 8, 10_000_000));
    assert_eq!(act.shapers[1], ("pon".to_string(), 0, 2_500_000));
}

#[test]
fn test_autorate_ewma_alarm_loss_cooldown_and_idle_recovery() {
    let cfg = AutorateConfig::build(
        "pon",
        "lan1,lan2",
        100_000,
        500_000,
        "223.5.5.5 2400:3200::1",
        5,
        12,
        35,
        105,
        1,
        65,
        85,
        25,
    );
    assert_eq!(cfg.refl_cnt, 2);
    assert!(cfg.has_v4 && cfg.has_v6);

    let mut ctrl = AutorateController::new(&cfg, None, 1_000_000_000, 0, 0);
    let mut act = MockQosActuator {
        ready: true,
        ..MockQosActuator::default()
    };

    // Anchor baseline RTT at 20 ms
    ctrl.update_idle_baseline(0, 20_000, cfg.dec_ms);
    ctrl.update_idle_baseline(1, 20_000, cfg.dec_ms);
    assert_eq!(ctrl.refl_base_rtt_us[0], 20_000);

    // 1st RTT spike (+20ms > 12ms dec_ms): alarm_score=1 -> hold
    let (z1, _, d1) = ctrl.step_loaded(
        &cfg,
        &mut act,
        &["pon"],
        &["lan1", "lan2"],
        10_000_000_000,
        0,
        80,
        80,
        10,
        0,
        0,
        40_000,
        true,
    );
    assert_eq!(z1, "hold");
    assert_eq!(d1, 20_000);
    assert_eq!(ctrl.alarm_score, 1);

    // 2nd consecutive spike -> alarm_ul, cuts UL by 85% (100_000 -> 85_000)
    let (z2, _, _) = ctrl.step_loaded(
        &cfg,
        &mut act,
        &["pon"],
        &["lan1", "lan2"],
        11_000_000_000,
        1,
        80,
        80,
        10,
        0,
        0,
        45_000,
        true,
    );
    assert_eq!(z2, "alarm_ul");
    assert_eq!(ctrl.cur_up, 85_000);
    assert_eq!(ctrl.applied_up, 85_000);
    assert_eq!(ctrl.cur_down, 500_000);

    // Consecutive ICMP timeouts (loss) outside 2.5s cooldown -> alarm_loss
    let (z3, _, _) = ctrl.step_loaded(
        &cfg,
        &mut act,
        &["pon"],
        &["lan1", "lan2"],
        14_000_000_000,
        0,
        75,
        10,
        75,
        0,
        0,
        0,
        true,
    );
    assert_eq!(z3, "hold"); // 1st timeout (refl_cnt=2 requires 2)
    let (z4, _, _) = ctrl.step_loaded(
        &cfg,
        &mut act,
        &["pon"],
        &["lan1", "lan2"],
        15_000_000_000,
        1,
        75,
        10,
        75,
        0,
        0,
        0,
        true,
    );
    assert_eq!(z4, "alarm_loss");
    assert_eq!(ctrl.cur_down, 425_000);

    // PLCR downstream cap sync fires when down changed >=15% (500k -> 425k is exactly 15%)
    assert!(sync_plcr_caps(
        &mut act,
        cfg.ds_mode,
        cfg.ds_bt_pct,
        cfg.ds_bulk_pct,
        ctrl.applied_down,
        &mut ctrl.last_plcr_down,
        &mut ctrl.last_plcr_ns,
        15_000_000_000,
    ));
    assert!(act.sqm_cmds[0].contains("ds_bt_rate_kbps="));

    // Idle recovery step moves cur_up and cur_down back toward base
    ctrl.idle_recover_step(&cfg, &mut act, &["pon"], &["lan1", "lan2"]);
    assert!(ctrl.cur_up > 85_000 && ctrl.cur_up <= 100_000);
    assert!(ctrl.cur_down > 425_000 && ctrl.cur_down <= 500_000);
}

#[test]
fn test_autorate_seddr_stale_reject_icmp_and_state_json() {
    let cfg = AutorateConfig::build("pon", "lan1", 100_000, 100_000, "1.1.1.1", 5, 12, 35, 105, 0, 65, 85, 0);
    let snap1 = ZteSeddrSqmTelemetry {
        magic: ZTE_SEDDR_TELEMETRY_MAGIC,
        version: ZTE_SEDDR_TELEMETRY_VERSION,
        mono_ns: 1_000_000_000,
        ul_tx_bytes: 1000,
        dl_tx_bytes: 2000,
        ..ZteSeddrSqmTelemetry::default()
    };
    let mut ctrl = AutorateController::new(&cfg, Some(snap1), 1_000_000_000, 0, 0);

    // Duplicate mono_ns must be rejected (no false idle)
    assert!(ctrl.sample_counters(true, Some(snap1), 1_200_000_000, || (0, 0)).is_none());

    // Fresh mono_ns tick computes exact delta
    let mut snap2 = snap1;
    snap2.mono_ns = 2_000_000_000;
    snap2.ul_tx_bytes = 11_000;
    snap2.dl_tx_bytes = 22_000;
    snap2.usch_red_qlen_max = 3;
    let delta = ctrl
        .sample_counters(true, Some(snap2), 2_000_000_000, || (0, 0))
        .expect("fresh SE-DDR tick must yield delta");
    assert_eq!(delta.dt_ns, 1_000_000_000);
    assert_eq!(delta.d_ul, 10_000);
    assert_eq!(delta.d_dl, 20_000);
    assert_eq!(delta.ul_qlen, 3);

    // ICMPv4 packet checksum + raw IPv4 header reply matching
    let req4 = build_icmp_echo_packet(false, 0x1234, 7, 999);
    assert_eq!(req4[0], 8);
    assert_eq!(icmp_checksum_be(&req4), [0, 0]);
    let mut raw_reply = [0u8; 28];
    raw_reply[0] = 0x45; // IPv4 IHL=5 (20B)
    raw_reply[20] = 0; // Echo Reply
    raw_reply[24..26].copy_from_slice(&0x1234u16.to_be_bytes());
    raw_reply[26..28].copy_from_slice(&7u16.to_be_bytes());
    assert!(match_icmp_echo_reply(&raw_reply, false, true, 0x1234, 7));
    assert!(!match_icmp_echo_reply(&raw_reply, false, true, 0x1234, 8));

    // Zero-alloc state KV -> parse -> JSON round-trip + UCI config load
    let mut buf = [0u8; 320];
    let n = format_state_kv_stack(&mut buf, "alarm_loss", 72, 20, 72, 50000, 100000, 425000, 35400, 12100, 23300, 0, 5, true);
    let kv = std::str::from_utf8(&buf[..n]).unwrap();
    let parsed = parse_state_kv(kv);
    assert!(parsed.running);
    assert_eq!(parsed.state, "alarm_loss");
    assert_eq!(parsed.dl_kbps, 425_000);
    let json = format_state_json(&parsed);
    assert!(json.contains("\"state\":\"alarm_loss\""));
    assert!(json.contains("\"seddr\":true"));

    let uci = UciPackage::parse(
        "config wan 'wan'\n\toption wan_ifname 'pon'\n\toption upload '15000000'\n\toption download '500000'\n\toption autorate_max_pct '110'\n",
    );
    let ucfg = AutorateConfig::from_uci(&uci).unwrap();
    assert_eq!(ucfg.base_up, 10_000_000);
    assert_eq!(ucfg.max_up, 10_000_000);
    assert_eq!(ucfg.max_down, 550_000);
}

/* =========================================================================
 * 3. sqm_hist .zbh Codec, RTC-less Guard, Zero-NAND & JSON Tests
 * ========================================================================= */

struct MockHistClock {
    epoch: i64,
    adjtimex_ok: bool,
}

impl HistClock for MockHistClock {
    fn now_epoch(&self) -> i64 {
        self.epoch
    }

    fn kernel_adjtimex_synced(&self) -> bool {
        self.adjtimex_ok
    }

    fn ntp_marker_exists(&self, root_override: Option<&Path>) -> bool {
        crate::common::resolve_sys_path(root_override, SQM_HIST_NTP_MARKER).exists()
    }
}

fn make_live_rec(mac: [u8; 6], rx: u64, tx: u64, slot: usize, app_id: u16, app_bytes: u64) -> zte_npu_sqm_mac_rec {
    let mut rec = zte_npu_sqm_mac_rec::default();
    rec.mac = mac;
    rec.ipv4_be = u32::from_ne_bytes([192, 168, 1, 50]);
    rec.rx_bytes = rx;
    rec.tx_bytes = tx;
    rec.rx_pkts = rx / 1000;
    rec.tx_pkts = tx / 1000;
    rec.slot_bytes[slot] = rx + tx;
    rec.apps[0] = zte_npu_sqm_mac_app {
        cat_id: 1,
        queue: 1,
        app_id,
        hits: 10,
        active_sec: 120,
        pad: 0,
        bytes: app_bytes,
    };
    rec
}

#[test]
fn test_sqm_hist_zbh_codec_and_calendar_math() {
    assert_eq!(parse_ymd("2024-02-29"), Some(2024_02_29));
    assert_eq!(parse_ymd("2025-02-29"), None);
    assert_eq!(prev_ymd(2024_03_01), 2024_02_29);
    assert_eq!(prev_ymd(2025_03_01), 2025_02_28);
    assert_eq!(prev_ymd(2025_01_01), 2024_12_31);
    assert_eq!(format_ymd(2026_05_09), "2026-05-09");
    assert_eq!(ymd_to_days(2025_01_02) - ymd_to_days(2025_01_01), 1);

    let mut tbl = SqmHistTable {
        date_ymd: 2026_03_15,
        updated_ts: 1_773_561_600,
        entries: vec![SqmHistMac {
            mac: [0xaa, 0xbb, 0xcc, 0x11, 0x22, 0x33],
            ipv4_be: u32::from_ne_bytes([192, 168, 10, 42]),
            hostname: "gaming-pc".to_string(),
            rx_bytes: 500_000,
            tx_bytes: 100_000,
            rx_pkts: 500,
            tx_pkts: 100,
            slot_bytes: {
                let mut s = [0u64; 48];
                s[20] = 600_000;
                s
            },
            apps: {
                let mut a = [zte_npu_sqm_mac_app::default(); 24];
                a[0] = zte_npu_sqm_mac_app {
                    cat_id: 1,
                    queue: 1,
                    app_id: 8,
                    hits: 42,
                    active_sec: 95,
                    pad: 0,
                    bytes: 400_000,
                };
                a
            },
            ..SqmHistMac::default()
        }],
    };
    let encoded = encode_zbh_v3(&tbl);
    assert_eq!(&encoded[0..4], b"ZBH1");
    // Sparse size: 28 hdr + 68 fix + 1*9 slot + 1*20 app = 125 bytes (vs >1KB dense!)
    assert_eq!(encoded.len(), 28 + 68 + 9 + 20);

    let decoded = decode_zbh(&encoded).expect("valid ZBH v3 must decode");
    assert_eq!(decoded.date_ymd, 2026_03_15);
    assert_eq!(decoded.entries.len(), 1);
    assert_eq!(decoded.entries[0].hostname, "gaming-pc");
    assert_eq!(decoded.entries[0].slot_bytes[20], 600_000);
    assert_eq!(decoded.entries[0].apps[0].active_sec, 95);

    // Corrupt header byte -> v2/v3 header+payload CRC rejects
    let mut bad = encoded.clone();
    bad[10] ^= 0xff;
    assert!(matches!(decode_zbh(&bad), Err(ZbhError::BadCrc { .. })));

    // JSON serialization includes remainder "未归类流量" (600k - 400k = 200k)
    tbl.sort_desc();
    let cat = OafCatalog::load_tmpfs(None);
    let meta = SqmHistMeta {
        enabled: true,
        flush_min: 360,
        retain_days: 30,
        today_ymd: 2026_03_15,
        range_start_ymd: 2026_03_15,
        range_end_ymd: 2026_03_15,
        days_count: 1,
        storage_bytes: encoded.len() as u64,
        last_flush_ts: 1_773_561_600,
        dates: vec![2026_03_15],
        daily: vec![SqmHistDaySum {
            date_ymd: 2026_03_15,
            rx_bytes: 500_000,
            tx_bytes: 100_000,
        }],
    };
    let json = format_hist_query_json(&cat, &tbl, &meta);
    assert!(json.contains("\"mac\":\"aa:bb:cc:11:22:33\""));
    assert!(json.contains("\"app_name\":\"王者荣耀\""));
    assert!(json.contains("\"未归类流量\""));
    assert!(json.contains("\"bytes\":200000"));
    assert!(json.contains("\"cat_summary\":["));
    assert!(json.contains("\"2026-03-15\""));
}

#[test]
fn test_sqm_hist_rtcless_guard_zero_nand_and_no_double_count() {
    let tmp = TempDirGuard::new("hist");
    let store = HistStore::with_root(tmp.path());
    let uci = UciPackage::parse(
        "config wan 'wan'\n\toption history_enabled '1'\n\toption history_flush_min '360'\n\toption history_retain_days '7'\n",
    );

    // Seed an old historical .zbh file (must NOT be pruned while clock is unsynced!)
    let old_path = tmp.path().join("etc/sqm-npu/history/2024-06-01.zbh");
    fs::create_dir_all(old_path.parent().unwrap()).unwrap();
    let old_tbl = SqmHistTable {
        date_ymd: 2024_06_01,
        updated_ts: 1_717_200_000,
        entries: vec![SqmHistMac {
            mac: [0x10, 0x20, 0x30, 0x40, 0x50, 0x60],
            rx_bytes: 100_000,
            ..SqmHistMac::default()
        }],
    };
    fs::write(&old_path, encode_zbh_v3(&old_tbl)).unwrap();

    // 1. RTC-less board: adjtimex unsynced + marker ABSENT -> blocked!
    let clock_unsynced = MockHistClock {
        epoch: 1_750_000_000, // 2025-06-15 UTC
        adjtimex_ok: false,
    };
    assert!(!clock_synced_with(&clock_unsynced, Some(tmp.path())));
    let live1 = [make_live_rec([0xaa, 0, 0, 0, 0, 1], 200_000, 50_000, 10, 8, 250_000)];
    let wrote = store
        .flush_live(&clock_unsynced, &live1, Some(&uci), |_| Some("phone".into()), true)
        .unwrap();
    assert!(!wrote, "must never write flash before NTP sync");
    assert!(old_path.exists(), "must never prune historical files while unsynced");

    // 2. Create /var/run/sqm-npu-time-synced marker, but bogus pre-2024 epoch -> still blocked!
    let marker_path = tmp.path().join("var/run/sqm-npu-time-synced");
    fs::create_dir_all(marker_path.parent().unwrap()).unwrap();
    fs::write(&marker_path, "1750000000\n").unwrap();
    let clock_bogus_year = MockHistClock {
        epoch: 1_500_000_000, // 2017 -> outside 2024..2100 window
        adjtimex_ok: false,
    };
    assert!(!clock_synced_with(&clock_bogus_year, Some(tmp.path())));

    // 3. Plausible 2025 epoch + NTP marker present -> RTC-less guard trusts clock!
    assert!(clock_synced_with(&clock_unsynced, Some(tmp.path())));

    // Small delta (< 65536B) with force=false -> zero-NAND guard skips write!
    let small_live = [make_live_rec([0xaa, 0, 0, 0, 0, 1], 10_000, 5_000, 10, 8, 15_000)];
    let wrote_small = store
        .flush_live(&clock_unsynced, &small_live, Some(&uci), |_| Some("phone".into()), false)
        .unwrap();
    assert!(!wrote_small, "delta < 64 KiB must skip NAND write");

    // Large delta (>= 65536B) -> flushes to UBIFS + writes tmpfs base + prunes expired 2024 file!
    let wrote_big = store
        .flush_live(&clock_unsynced, &live1, Some(&uci), |_| Some("phone".into()), false)
        .unwrap();
    assert!(wrote_big);
    assert!(!old_path.exists(), "expired 2024 file should be pruned once synced");

    // Query with additional live delta (200k->300k RX): total must be 300k (NOT 500k double-count!)
    let live2 = [make_live_rec([0xaa, 0, 0, 0, 0, 1], 300_000, 70_000, 10, 8, 370_000)];
    let (qtbl, qmeta) = store
        .query_range(&clock_unsynced, &live2, Some(&uci), 0, 0)
        .unwrap();
    assert_eq!(qtbl.entries.len(), 1);
    assert_eq!(qtbl.entries[0].rx_bytes, 300_000);
    assert_eq!(qtbl.entries[0].tx_bytes, 70_000);
    assert_eq!(qmeta.days_count, 1);

    // Clear today MAC & range
    store
        .clear_today_mac(&clock_unsynced, &[0xaa, 0, 0, 0, 0, 1])
        .unwrap();
    let (qtbl_after, _) = store
        .query_range(&clock_unsynced, &[], Some(&uci), 0, 0)
        .unwrap();
    assert!(qtbl_after.entries.is_empty());
}

/* =========================================================================
 * 4. pon_calibrate CRC32, DDM Math, Packing, TAGH0201 & Mock I2C Tests
 * ========================================================================= */

#[test]
fn test_pon_calibrate_crc32_ddm_and_ux3326s_packing() {
    // IEEE 802.3 CRC32 standard test vector
    assert_eq!(crc32_ieee(b"123456789"), 0xcbf4_3926);

    // SFF-8472 DDM decoding (+40.50C, 3.3000V, 12.50mA, +3.01dBm, -20.00dBm)
    let cal_raw: [u8; 10] = [0x28, 0x80, 0x80, 0xe8, 0x18, 0x6a, 0x4e, 0x20, 0x00, 0x64];
    let sff = decode_sff8472_ddm(&cal_raw).expect("non-zero SFF-8472 DDM must decode");
    assert!((sff.temp_c - 40.50).abs() < 0.01);
    assert!((sff.vcc_v - 3.3000).abs() < 0.0005);
    assert!((sff.tx_bias_ma - 12.50).abs() < 0.01);
    assert!((sff.tx_power_dbm - 3.0103).abs() < 0.01);
    assert!((sff.rx_power_dbm - (-20.00)).abs() < 0.01);
    assert!(decode_sff8472_ddm(&[0u8; 10]).is_none());

    // Floor check when TX/RX raw == 0
    let dark_raw: [u8; 10] = [0x20, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    let dark = decode_sff8472_ddm(&dark_raw).unwrap();
    assert_eq!(dark.tx_power_dbm, -40.0);
    assert_eq!(dark.rx_power_dbm, -40.0);

    // UX3326S uncalibrated POR guard vs calibrated decoding
    let por_raw: [u8; 10] = [0x47, 0xc0, 0x89, 0x40, 0x00, 0x40, 0x00, 0x08, 0x02, 0x00];
    assert!(decode_ux3326s_ddm(&por_raw, false).is_none());
    let ux_cal = decode_ux3326s_ddm(&cal_raw, true).unwrap();
    assert!((ux_cal.temp_c - 40.50).abs() < 0.01);
    assert!((ux_cal.tx_power_dbm - 3.0103).abs() < 0.01);

    // UX3326S 5744B blob validation + tamper rejection
    let mut blob = vec![0u8; UX3326S_FILE_SIZE];
    for (i, b) in blob[..UX3326S_PAYLOAD_SIZE].iter_mut().enumerate() {
        *b = ((i * 37 + 13) & 0xff) as u8;
    }
    let crc = crc32_ieee(&blob[..UX3326S_PAYLOAD_SIZE]);
    blob[UX3326S_PAYLOAD_SIZE..].copy_from_slice(&crc.to_le_bytes());
    assert_eq!(ux3326s_validate_calib_blob(&blob), Ok((crc, crc)));
    blob[100] ^= 0x01;
    assert!(matches!(
        ux3326s_validate_calib_blob(&blob),
        Err(CalibError::BadCrc { .. })
    ));

    // UX3326S 10-bit packing bit-exact round-trip (84 -> 105B, 42 -> 53B w/ low 4b zero)
    let mut src10 = vec![0u8; 84 * 2];
    for i in 0..84usize {
        let v = ((i * 11 + 0x155) & 0x3ff) as u16;
        src10[2 * i] = (v >> 8) as u8;
        src10[2 * i + 1] = (v & 0xff) as u8;
    }
    let p105 = ux3326s_pack_10bit(&src10, 84);
    let p53 = ux3326s_pack_10bit(&src10, 42);
    assert_eq!(p105.len(), 105);
    assert_eq!(p53.len(), 53);
    assert_eq!(p53[52] & 0x0f, 0);
    for i in 0..84usize {
        let mut got = 0u32;
        for b in 0..10usize {
            let bp = i * 10 + b;
            let bit = (p105[bp / 8] >> (7 - (bp % 8))) & 1;
            got = (got << 1) | (bit as u32);
        }
        assert_eq!(got, ((i * 11 + 0x155) & 0x3ff) as u32);
    }

    // UX3326S 6-bit packing bit-exact round-trip (42 -> 32B w/ low 4b zero)
    let mut src6 = vec![0u8; 42 * 2];
    for i in 0..42usize {
        src6[2 * i] = 0xaa; // ignored high byte
        src6[2 * i + 1] = ((i * 5 + 3) & 0x3f) as u8;
    }
    let p32 = ux3326s_pack_6bit(&src6, 42);
    assert_eq!(p32.len(), 32);
    assert_eq!(p32[31] & 0x0f, 0);
    for i in 0..42usize {
        let mut got = 0u32;
        for b in 0..6usize {
            let bp = i * 6 + b;
            let bit = (p32[bp / 8] >> (7 - (bp % 8))) & 1;
            got = (got << 1) | (bit as u32);
        }
        assert_eq!(got, ((i * 5 + 3) & 0x3f) as u32);
    }

    // Exact write count constants for GN28L95 (756) and GN28L96 (854)
    assert_eq!(gn28l95_count_a2_writes(), 756);
    assert_eq!(gn28l96_count_a2_writes(), 854);
}

#[test]
fn test_pon_calibrate_mtd_paramtag_parser() {
    fn push_tlv(buf: &mut Vec<u8>, tag: u16, val: &[u8]) {
        buf.extend_from_slice(&tag.to_le_bytes());
        buf.extend_from_slice(&(val.len() as u16).to_le_bytes());
        buf.extend_from_slice(&(val.len() as u16).to_le_bytes());
        buf.extend_from_slice(val);
    }

    let mut raw = vec![0u8; 16];
    raw.extend_from_slice(b"TAGH0201");
    raw.extend_from_slice(&[0u8; 12]); // 20B header total
    push_tlv(&mut raw, 256, &[0x28, 0x9e, 0xfc, 0x11, 0x22, 0x33]);
    push_tlv(&mut raw, 512, b"01FFFFFFFF011FFF23Z"); // G7615 barcode -> overridden by 2176+2177
    push_tlv(&mut raw, 515, b"V1.1");
    push_tlv(&mut raw, 516, b"G7615");
    push_tlv(&mut raw, 2176, b"ZTEG");
    push_tlv(&mut raw, 2177, b"D73D3507");
    push_tlv(&mut raw, 2180, b"secretpw");
    push_tlv(&mut raw, 2181, b"LOID123456");

    let fac = parse_paramtag_buf(&raw).expect("TAGH0201 must parse");
    assert!(fac.valid);
    assert_eq!(fac.mac, "28:9e:fc:11:22:33");
    assert_eq!(fac.sn, "ZTEGD73D3507");
    assert_eq!(fac.vendor_id, "ZTEG");
    assert_eq!(fac.vssn, "D73D3507");
    assert_eq!(fac.model, "G7615");
    assert_eq!(fac.hw_ver, "V1.1");
    assert_eq!(fac.loid, "LOID123456");
    assert_eq!(fac.loid_passwd, "secretpw");

    let proc_mtd = "dev:    size   erasesize  name\nmtd3: 00100000 00020000 \"parameter tags\"\nmtd4: 00200000 00020000 \"GN25L95_datas\"\n";
    assert_eq!(
        find_mtd_in_proc_text(proc_mtd, "parameter tags"),
        Some(("/dev/mtd3".to_string(), "mtd3".to_string()))
    );
    assert_eq!(
        find_mtd_in_proc_text(proc_mtd, "GN25L95_datas"),
        Some(("/dev/mtd4".to_string(), "mtd4".to_string()))
    );
}

/* --- Mock In-Memory Paged BOSA I2C Chip for End-to-End Programmer Tests --- */

struct MockBosaChip {
    has_a0: bool,
    page: u8,
    a0: [u8; 256],
    lower: [u8; 128],
    pages: HashMap<u8, [u8; 128]>,
    write_log: Vec<(u8, u8, u8, u8)>, // (addr, page, reg, val)
}

impl MockBosaChip {
    fn new(has_a0: bool) -> Self {
        Self {
            has_a0,
            page: 0,
            a0: [0; 256],
            lower: [0; 128],
            pages: HashMap::new(),
            write_log: Vec::new(),
        }
    }
}

impl BosaI2c for MockBosaChip {
    fn read(&mut self, addr: u8, reg: u8, out: &mut [u8]) -> io::Result<()> {
        if addr == BOSA_I2C_ADDR_A0 {
            if !self.has_a0 {
                return Err(io::Error::from_raw_os_error(5));
            }
            for (i, b) in out.iter_mut().enumerate() {
                *b = self.a0[reg.wrapping_add(i as u8) as usize];
            }
            return Ok(());
        }
        for (i, b) in out.iter_mut().enumerate() {
            let r = reg.wrapping_add(i as u8);
            if r < 0x80 {
                *b = self.lower[r as usize];
            } else {
                *b = self.pages.get(&self.page).map(|p| p[(r - 0x80) as usize]).unwrap_or(0);
            }
        }
        Ok(())
    }

    fn write_byte(&mut self, addr: u8, reg: u8, val: u8) -> io::Result<()> {
        if addr == BOSA_I2C_ADDR_A0 {
            if !self.has_a0 {
                return Err(io::Error::from_raw_os_error(5));
            }
            self.a0[reg as usize] = val;
            self.write_log.push((addr, 0, reg, val));
            return Ok(());
        }
        if reg == 0x7f {
            self.page = val;
        }
        self.write_log.push((addr, self.page, reg, val));
        if reg < 0x80 {
            self.lower[reg as usize] = val;
        } else {
            let entry = self.pages.entry(self.page).or_insert([0; 128]);
            entry[(reg - 0x80) as usize] = val;
        }
        Ok(())
    }

    fn delay_us(&mut self, _us: u64) {}
}

#[test]
fn test_pon_calibrate_mock_i2c_gn28l95_gn28l96_and_ux3326s() {
    // 1. GN28L96 1028B binary programming + idempotency guard
    let mut blob96 = vec![0u8; 1028];
    for (i, b) in blob96[..1024].iter_mut().enumerate() {
        *b = ((i * 13 + 7) & 0xff) as u8;
    }
    let crc96 = crc32_ieee(&blob96[..1024]);
    blob96[1024..1028].copy_from_slice(&crc96.to_le_bytes());
    let v96 = validate_bosa_1k_blob("bob_GN28L96_gpon.bin", &blob96).unwrap();
    assert!(!v96.is_gn28l95);

    let mut chip96 = MockBosaChip::new(false);
    chip96.pages.entry(0xff).or_insert([0; 128])[0..7].copy_from_slice(b"GN28L96");
    let res96 = program_gn28l96_bin(&mut chip96, &blob96, v96.crc32, false).unwrap();
    assert!(!res96.already_calibrated);
    assert_eq!(res96.chip, "GN28L96");
    assert_eq!(res96.wrote, gn28l96_count_a2_writes());
    assert_eq!(chip96.pages[&0x81][0x88 - 0x80], 0x6a);
    assert_eq!(chip96.pages[&0x81][0x8d - 0x80], 0x01);
    // Second run without --force hits idempotency guard
    let res96_2 = program_gn28l96_bin(&mut chip96, &blob96, v96.crc32, false).unwrap();
    assert!(res96_2.already_calibrated);

    // 2. GN28L95 1028B binary programming + idempotency guard
    let mut blob95 = blob96.clone();
    blob95[0x28..0x2f].copy_from_slice(b"GN28L95");
    let crc95 = crc32_ieee(&blob95[..1024]);
    blob95[1024..1028].copy_from_slice(&crc95.to_le_bytes());
    let v95 = validate_bosa_1k_blob("bob.bin", &blob95).unwrap();
    assert!(v95.is_gn28l95);

    let mut chip95 = MockBosaChip::new(false);
    let res95 = program_gn28l95_bin(&mut chip95, &blob95, v95.crc32, false).unwrap();
    assert!(!res95.already_calibrated);
    assert_eq!(res95.wrote, 756);
    assert_eq!(chip95.pages[&0x02][0x88 - 0x80], 0x6a);
    let res95_2 = program_gn28l95_bin(&mut chip95, &blob95, v95.crc32, false).unwrap();
    assert!(res95_2.already_calibrated);

    // 3. UX3326S 5744B binary programming + 7-page readback verification + idempotency guard
    let mut blob_ux = vec![0u8; UX3326S_FILE_SIZE];
    for (i, b) in blob_ux[..UX3326S_PAYLOAD_SIZE].iter_mut().enumerate() {
        *b = ((i * 29 + 5) & 0xff) as u8;
    }
    let crc_ux = crc32_ieee(&blob_ux[..UX3326S_PAYLOAD_SIZE]);
    blob_ux[UX3326S_PAYLOAD_SIZE..].copy_from_slice(&crc_ux.to_le_bytes());

    let mut chip_ux = MockBosaChip::new(false);
    chip_ux.pages.entry(0x80).or_insert([0; 128])[0xc4 - 0x80..0xcb - 0x80]
        .copy_from_slice(b"UX3326S");
    let res_ux = program_ux3326s_bin(&mut chip_ux, &blob_ux, false, true).unwrap();
    assert!(!res_ux.already_calibrated);
    assert_eq!(res_ux.pages_verified, 7);
    assert_eq!(res_ux.wrote, 105 + 105 + 53 + 53 + 32 + 44 + 108);
    // Second run detects non-zero coeffs 0x2c..0x53 -> already_calibrated
    let res_ux_2 = program_ux3326s_bin(&mut chip_ux, &blob_ux, false, true).unwrap();
    assert!(res_ux_2.already_calibrated);
}

#[test]
fn test_pon_calibrate_gn28l97_ascii_deferred_regs_and_ux_ini_skip() {
    let tmp = TempDirGuard::new("ascii");
    fs::write(tmp.path().join("A2_Lower.txt"), "0x01\n0x02\n").unwrap();
    fs::write(
        tmp.path().join("A2_Table_81.txt"),
        "SAFE_MODE_STARTUP: 6a\nEEPROM_CTRL_1: 01\nREG0: 11\n",
    )
    .unwrap();

    let mut chip = MockBosaChip::new(false);
    let res = program_gn28l97_ascii(&mut chip, tmp.path(), true, "all").unwrap();
    assert_eq!(res.wrote, 5);
    // Verify 0x80 (REG0=0x11) was written BEFORE deferred 0x88 (0x6a) and 0x8d (0x01)
    let p81_writes: Vec<(u8, u8)> = chip
        .write_log
        .iter()
        .filter(|&&(addr, page, reg, _)| addr == BOSA_I2C_ADDR_A2 && page == 0x81 && reg >= 0x80)
        .map(|&(_, _, reg, val)| (reg, val))
        .collect();
    assert_eq!(p81_writes, vec![(0x80, 0x11), (0x88, 0x6a), (0x8d, 0x01)]);

    // UX3361 INI skips Page 0x80 reg 0xe4 (228)
    let ini_path = tmp.path().join("UX3361.ini");
    fs::write(
        &ini_path,
        "[A2]\nA2_0=\"55\"\n[A2_Table80h]\nA2_Table80h_227=\"aa\"\nA2_Table80h_228=\"bb\"\nA2_Table80h_229=\"cc\"\n",
    )
    .unwrap();
    let mut chip_ux61 = MockBosaChip::new(false);
    let r61 = program_ux_ini(&mut chip_ux61, &ini_path, true).unwrap();
    assert_eq!(r61.wrote, 3); // 0x00, 0xe3, 0xe5 (0xe4 skipped!)
    assert_eq!(chip_ux61.pages[&0x80][0xe3 - 0x80], 0xaa);
    assert_eq!(chip_ux61.pages[&0x80][0xe4 - 0x80], 0x00);
    assert_eq!(chip_ux61.pages[&0x80][0xe5 - 0x80], 0xcc);
}

#[test]
fn test_zoaf_v1_legacy_and_real_oaf_db_interop() {
    // 1. Construct a valid legacy ZOAF v1 binary (kind=1 3B+dom, kind=2 15B+strings)
    let mut payload = Vec::new();
    // Record 1: domain "legacy.example.com" -> tid=8 (game -> default cat=1)
    let dom = b"legacy.example.com";
    payload.push(1u8);
    payload.push(8u8);
    payload.push(dom.len() as u8);
    payload.extend_from_slice(dom);
    // Record 2: sig "leg_rtmp" TCP dport 1935 -> tid=3 (live -> default cat=3)
    let sname = b"leg_rtmp";
    payload.push(2u8);
    payload.push(3u8);
    payload.push(6u8); // TCP
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload.extend_from_slice(&1935u16.to_le_bytes());
    payload.extend_from_slice(&1935u16.to_le_bytes());
    payload.push(sname.len() as u8);
    payload.push(0u8);
    payload.push(0u8);
    payload.push(0u8);
    payload.extend_from_slice(sname);

    let mut v1_blob = Vec::with_capacity(ZOAF_HDR_LEN + payload.len());
    v1_blob.extend_from_slice(b"ZOAF");
    v1_blob.extend_from_slice(&1u16.to_le_bytes()); // version 1
    v1_blob.extend_from_slice(&0u16.to_le_bytes()); // flags
    v1_blob.extend_from_slice(&0u64.to_le_bytes()); // reserved/build_ts
    v1_blob.extend_from_slice(&2u32.to_le_bytes()); // rec_cnt
    v1_blob.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    v1_blob.extend_from_slice(&crc32_ieee(&payload).to_le_bytes());
    v1_blob.extend_from_slice(&payload);

    let v1_db = ZoafDb::from_bytes(&v1_blob).expect("legacy ZOAF v1 must parse");
    assert_eq!(v1_db.version, 1);
    assert_eq!(v1_db.domain_count(), 1);
    assert_eq!(v1_db.sig_count(), 1);
    let dm = v1_db.lookup_domain("sub.legacy.example.com").expect("v1 domain match");
    assert_eq!((dm.tid, dm.cat_id), (8, 1));
    let sm = v1_db.match_sig(6, 54321, 1935, "", "", &[]).expect("v1 sig match");
    assert_eq!((sm.tid, sm.cat_id, sm.matched_rule), (3, 6, "leg_rtmp"));

    // 2. Real signatures.src -> compile-oaf-db.py -> ZoafDb::from_bytes interop
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let script = manifest_dir.join("../../../sqm-npu-policy/scripts/compile-oaf-db.py");
    let sigs_src = manifest_dir.join("../../../sqm-npu-policy/src/signatures.src");
    if script.exists() && sigs_src.exists() {
        let tmp = TempDirGuard::new("real-oaf");
        let out_db = tmp.path().join("oaf.db");
        let status = std::process::Command::new("python3")
            .arg(&script)
            .arg("-i")
            .arg(&sigs_src)
            .arg("-o")
            .arg(&out_db)
            .status()
            .expect("invoke python3 compile-oaf-db.py");
        assert!(status.success(), "compile-oaf-db.py failed");

        let raw = fs::read(&out_db).expect("read compiled real oaf.db");
        let db = ZoafDb::from_bytes(&raw).expect("ZoafDb must parse real compiled oaf.db");
        assert_eq!(db.version, 2);
        assert!(db.app_count() >= 100, "expected >=100 apps, got {}", db.app_count());
        assert!(db.domain_count() >= 250, "expected >=250 domains, got {}", db.domain_count());
        assert!(db.sig_count() >= 40, "expected >=40 sigs, got {}", db.sig_count());

        // Known built-in domains & ports from signatures.src
        let m_wzry = db.lookup_domain("pvp.qq.com").expect("pvp.qq.com in real oaf.db");
        assert_eq!(m_wzry.tid, 8);
        assert!(db.lookup_domain("open.feishu.cn").is_some());
        assert!(db.lookup_domain("api.bilibili.com").is_some());
        assert!(db.match_sig(17, 50000, 10050, "", "", &[]).is_some());
        assert!(db.match_sig(6, 50000, 1935, "", "", &[]).is_some());

        // Re-encode with Rust encode_v2() and verify semantic round-trip
        let re_encoded = db.encode_v2();
        let db2 = ZoafDb::from_bytes(&re_encoded).expect("Rust re-encoded ZOAF v2 must parse");
        assert_eq!(db2.app_count(), db.app_count());
        assert_eq!(db2.domain_count(), db.domain_count());
        assert_eq!(db2.sig_count(), db.sig_count());
        assert_eq!(db2.lookup_domain("pvp.qq.com").unwrap().app_id, m_wzry.app_id);
    }
}

#[test]
fn test_sqm_hist_v1_v2_compat_midnight_rollover_and_eviction() {
    // 1. Decode legacy ZBH v1 (payload-only CRC, 16-byte app record without active_sec)
    let mut v1_payload = Vec::new();
    // 68-byte fixed MAC block: mac[6], app_cnt(1), slot_cnt(1), ipv4_be(4), hostname[24], rx_b(8), tx_b(8), rx_p(8), tx_p(8)
    v1_payload.extend_from_slice(&[0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc]); // mac
    v1_payload.push(1); // app_cnt
    v1_payload.push(1); // slot_cnt
    v1_payload.extend_from_slice(&u32::from_ne_bytes([10, 0, 0, 2]).to_le_bytes()); // ipv4_be
    let mut host = [0u8; 24];
    host[..4].copy_from_slice(b"nas1");
    v1_payload.extend_from_slice(&host);
    v1_payload.extend_from_slice(&123_456u64.to_le_bytes()); // rx_bytes
    v1_payload.extend_from_slice(&65_432u64.to_le_bytes()); // tx_bytes
    v1_payload.extend_from_slice(&100u64.to_le_bytes()); // rx_pkts
    v1_payload.extend_from_slice(&50u64.to_le_bytes()); // tx_pkts
    // 1 slot (9B): slot=5, bytes=188_888
    v1_payload.push(5);
    v1_payload.extend_from_slice(&188_888u64.to_le_bytes());
    // 1 v1/v2 app (16B): cat_id=4, queue=4, app_id=5203, hits=7, bytes=99_999
    v1_payload.push(4);
    v1_payload.push(4);
    v1_payload.extend_from_slice(&5203u16.to_le_bytes());
    v1_payload.extend_from_slice(&7u32.to_le_bytes());
    v1_payload.extend_from_slice(&99_999u64.to_le_bytes());

    let mut v1_blob = Vec::new();
    v1_blob.extend_from_slice(b"ZBH1");
    v1_blob.extend_from_slice(&1u16.to_le_bytes()); // version 1
    v1_blob.extend_from_slice(&0u16.to_le_bytes()); // flags
    v1_blob.extend_from_slice(&2026_02_10u32.to_le_bytes()); // date_ymd
    v1_blob.extend_from_slice(&1u16.to_le_bytes()); // n_macs
    v1_blob.extend_from_slice(&0u16.to_le_bytes()); // pad
    v1_blob.extend_from_slice(&1_770_681_600u64.to_le_bytes()); // updated_ts
    v1_blob.extend_from_slice(&crc32_ieee(&v1_payload).to_le_bytes()); // v1 payload-only crc
    v1_blob.extend_from_slice(&v1_payload);

    let dec_v1 = decode_zbh(&v1_blob).expect("ZBH v1 must decode");
    assert_eq!(dec_v1.date_ymd, 2026_02_10);
    assert_eq!(dec_v1.entries[0].hostname, "nas1");
    assert_eq!(dec_v1.entries[0].slot_bytes[5], 188_888);
    assert_eq!(dec_v1.entries[0].apps[0].app_id, 5203);
    assert_eq!(dec_v1.entries[0].apps[0].active_sec, 0);

    // 2. ZBH v2 (header bytes 0..24 + payload covered by IEEE CRC32)
    let mut v2_blob = v1_blob.clone();
    v2_blob[4..6].copy_from_slice(&2u16.to_le_bytes());
    let crc = zbh_crc32_v2(&v2_blob);
    v2_blob[24..28].copy_from_slice(&crc.to_le_bytes());
    let dec_v2 = decode_zbh(&v2_blob).expect("ZBH v2 must decode");
    assert_eq!(dec_v2.entries[0].rx_bytes, 123_456);

    // 3. 128-MAC table saturation eviction & 24-app top-N eviction
    let mut tbl = SqmHistTable::default();
    for i in 0..128u16 {
        let m = SqmHistMac {
            mac: [0x02, 0x00, 0x00, 0x00, (i >> 8) as u8, (i & 0xff) as u8],
            rx_bytes: ((i as u64) + 1) * 1000,
            ..SqmHistMac::default()
        };
        hist_merge_mac_entry(&mut tbl, &m);
    }
    assert_eq!(tbl.entries.len(), 128);
    // 129th MAC evicts the lowest-byte entry (index 0: 1000B) matching sqm_hist.c hist_find_or_add_mac
    let high = SqmHistMac {
        mac: [0x02, 0, 0, 1, 0, 2],
        rx_bytes: 500_000,
        ..SqmHistMac::default()
    };
    hist_merge_mac_entry(&mut tbl, &high);
    assert_eq!(tbl.entries.len(), 128);
    assert!(!tbl.entries.iter().any(|e| e.mac == [0x02, 0, 0, 0, 0, 0]));
    let idx = tbl.entries.iter().position(|e| e.mac == high.mac).unwrap();

    // 24-app top-N eviction inside one MAC
    let m = &mut tbl.entries[idx];
    for a in 1..=24u16 {
        hist_merge_app(
            m,
            &zte_npu_sqm_mac_app {
                cat_id: 1,
                queue: 1,
                app_id: a,
                hits: 1,
                active_sec: 1,
                pad: 0,
                bytes: (a as u64) * 100,
            },
        );
    }
    hist_merge_app(
        m,
        &zte_npu_sqm_mac_app {
            cat_id: 1,
            queue: 1,
            app_id: 99,
            hits: 5,
            active_sec: 10,
            pad: 0,
            bytes: 50_000,
        },
    );
    assert!(m.apps.iter().any(|x| x.app_id == 99 && x.bytes == 50_000));
    assert!(!m.apps.iter().any(|x| x.app_id == 1));

    // 4. Cross-midnight rollover tail: flush at 00:00:30 with base from 60s earlier -> attributes to yesterday!
    let tmp = TempDirGuard::new("hist-midnight");
    let store = HistStore::with_root(tmp.path());
    let uci = UciPackage::parse("config wan 'wan'\n\toption history_enabled '1'\n");
    let marker = tmp.path().join("var/run/sqm-npu-time-synced");
    fs::create_dir_all(marker.parent().unwrap()).unwrap();
    fs::write(&marker, "1\n").unwrap();

    // Find an exact local midnight boundary >= 1_750_000_000 regardless of host TZ
    let ymd_at = |ep: i64| {
        today_ymd_with(
            &MockHistClock {
                epoch: ep,
                adjtimex_ok: true,
            },
            Some(tmp.path()),
        )
        .0
    };
    let mut t = 1_750_000_000i64;
    let d0 = ymd_at(t);
    while ymd_at(t) == d0 {
        t += 3600;
    }
    while ymd_at(t - 60) != d0 {
        t -= 60;
    }
    // Now t is within 60s past local midnight, t - 60 is on d0 (yesterday)
    let yest_clock = MockHistClock {
        epoch: t - 60,
        adjtimex_ok: true,
    };
    let mid_clock = MockHistClock {
        epoch: t + 10,
        adjtimex_ok: true,
    };
    let live_yest = [make_live_rec([0xde, 0xad, 0, 0, 0, 1], 100_000, 0, 47, 8, 100_000)];
    assert!(store
        .flush_live(&yest_clock, &live_yest, Some(&uci), |_| None, true)
        .unwrap());
    let live_tail = [make_live_rec([0xde, 0xad, 0, 0, 0, 1], 200_000, 0, 47, 8, 200_000)];
    assert!(store
        .flush_live(&mid_clock, &live_tail, Some(&uci), |_| None, true)
        .unwrap());
    let yest_ymd = today_ymd_with(&yest_clock, Some(tmp.path())).0;
    let yest_file = tmp
        .path()
        .join(format!("etc/sqm-npu/history/{}.zbh", format_ymd(yest_ymd)));
    let yest_tbl = decode_zbh(&fs::read(&yest_file).unwrap()).unwrap();
    assert_eq!(
        yest_tbl.entries[0].rx_bytes, 200_000,
        "midnight rollover tail must attribute delta to yesterday"
    );
}

#[test]
fn test_autorate_hysteresis_cooldown_ramp_ipv6_and_cli() {
    let cfg = AutorateConfig::build(
        "pon",
        "lan1",
        100_000,
        200_000,
        "2400:3200::1",
        5,
        12,
        35,
        105,
        0,
        65,
        85,
        25,
    );
    let mut act = MockQosActuator {
        ready: true,
        ..MockQosActuator::default()
    };

    // Hysteresis suppresses <4% interior delta (80_000 -> 81_000 is 1.25% < 4%)
    assert_eq!(
        write_npu_qos_rate(&mut act, &["pon"], 81_000, 80_000, 100_000, 35_000, 105_000, 25),
        0
    );
    // Exact base edge (100_000) bypasses hysteresis even if within 4% (98_000 -> 100_000)
    assert_eq!(
        write_npu_qos_rate(&mut act, &["pon"], 100_000, 98_000, 100_000, 35_000, 105_000, 25),
        1
    );

    // Safe ramp up (105% UL when UL>=65% & delta<=inc_ms -> zone "safe")
    let mut ctrl = AutorateController::new(&cfg, None, 1_000_000_000, 0, 0);
    ctrl.update_idle_baseline(0, 15_000, cfg.dec_ms);
    let (z_up, _, _) = ctrl.step_loaded(
        &cfg,
        &mut act,
        &["pon"],
        &["lan1"],
        10_000_000_000,
        0,
        70,
        70,
        10,
        0,
        0,
        16_000,
        true,
    );
    assert_eq!(z_up, "safe");
    assert_eq!(ctrl.cur_up, 105_000);

    // Cooldown (< 2.5s after cut) suppresses double-cut even when alarm_score triggers
    ctrl.last_cut_ns = 12_000_000_000;
    ctrl.alarm_score = 1;
    let (z_cd, _, _) = ctrl.step_loaded(
        &cfg,
        &mut act,
        &["pon"],
        &["lan1"],
        13_000_000_000,
        0,
        80,
        80,
        10,
        0,
        0,
        40_000,
        true,
    );
    assert_eq!(z_cd, "hold");
    assert_eq!(ctrl.cur_up, 105_000);

    // ICMPv6 echo request + reply matching
    let req6 = build_icmp_echo_packet(true, 0xabcd, 42, 123456);
    assert_eq!(req6[0], 128);
    assert_eq!(&req6[2..4], &[0, 0]); // kernel fills ICMPv6 checksum
    let mut rep6 = req6;
    rep6[0] = 129; // Echo Reply
    assert!(match_icmp_echo_reply(&rep6, true, false, 0xabcd, 42));
    assert!(!match_icmp_echo_reply(&rep6, true, false, 0xabcd, 43));

    // CLI C-style argv[0] dispatch checks (--help, --status-json, zero-rate no-op exit)
    assert_eq!(
        main_sqm_npu_autorate(&["sqm-npu-autorate".into(), "--help".into()]),
        0
    );
    assert_eq!(
        main_sqm_npu_autorate(&["sqm-npu-autorate".into(), "--status-json".into()]),
        0
    );
    assert_eq!(
        main_sqm_npu_autorate(&["sqm-npu-autorate".into(), "pon".into(), "lan1".into(), "0".into(), "0".into()]),
        0
    );
}

#[test]
fn test_pon_calibrate_gn28l95_ascii_ux3360_bob_cfg_and_cli() {
    let tmp = TempDirGuard::new("pon-cli");

    // 1. GN28L95 ASCII 5-file programming (A2_Lower.txt + A2_Table_2.txt on Page 0x02)
    fs::write(tmp.path().join("A2_Lower.txt"), "0x01\n").unwrap();
    fs::write(
        tmp.path().join("A2_Table_2.txt"),
        "0x22\n0x33\n0x44\n",
    )
    .unwrap();
    let mut chip95 = MockBosaChip::new(false);
    let r95 = program_gn28l95_ascii(&mut chip95, tmp.path()).unwrap();
    assert_eq!(r95.wrote, 4);
    assert_eq!(chip95.pages[&0x02][0x80 - 0x80], 0x22);
    assert_eq!(chip95.pages[&0x02][0x81 - 0x80], 0x33);
    assert_eq!(chip95.pages[&0x02][0x82 - 0x80], 0x44);

    // 2. UX3360 INI skips Page 0x80 reg 0xe3 (227) and writes 0xe4 (228)
    let ini60 = tmp.path().join("UX3360.ini");
    fs::write(
        &ini60,
        "[A2_Table80h]\nA2_Table80h_227=\"aa\"\nA2_Table80h_228=\"bb\"\n",
    )
    .unwrap();
    let mut chip60 = MockBosaChip::new(false);
    let r60 = program_ux_ini(&mut chip60, &ini60, false).unwrap();
    assert_eq!(r60.wrote, 1);
    assert_eq!(chip60.pages[&0x80][0xe3 - 0x80], 0x00);
    assert_eq!(chip60.pages[&0x80][0xe4 - 0x80], 0xbb);

    // 3. BOB config parser (CHIP_SELECT + *_MCU_MODE)
    let mut cfg_map = CalibCfgMap::default();
    parse_bob_config_text(
        "BOB_CHIP_SELECT=2\nGN28L97_MCU_MODE=0\nUX3361_MCU_MODE=1\n# comment\n",
        &mut cfg_map,
        0,
        "/tmp/bob.cfg",
    );
    assert_eq!(cfg_map.chip_sel, 2);
    assert_eq!(cfg_map.gn97_mcu, 0);
    assert_eq!(cfg_map.ux61_mcu, 1);

    // 4. CLI main_pon_calibrate C-style argv[0] checks: --help, verify-bin, factory --file --json
    assert_eq!(
        main_pon_calibrate(&["zte-pon-calibrate".into(), "--help".into()]),
        0
    );

    let bin_ok = tmp.path().join("bob_GN28L96_gpon.bin");
    let mut blob = vec![0x33u8; 1028];
    let crc = crc32_ieee(&blob[..1024]);
    blob[1024..1028].copy_from_slice(&crc.to_le_bytes());
    fs::write(&bin_ok, &blob).unwrap();
    assert_eq!(
        main_pon_calibrate(&[
            "zte-pon-calibrate".into(),
            "verify-bin".into(),
            bin_ok.to_string_lossy().into_owned(),
            "--json".into(),
        ]),
        0
    );

    // Corrupt CRC -> non-zero exit
    blob[10] ^= 0xff;
    let bin_bad = tmp.path().join("bob_GN28L96_bad.bin");
    fs::write(&bin_bad, &blob).unwrap();
    assert_ne!(
        main_pon_calibrate(&[
            "zte-pon-calibrate".into(),
            "verify-bin".into(),
            bin_bad.to_string_lossy().into_owned(),
        ]),
        0
    );

    // factory --file --json on TAGH0201 fixture
    let pt_path = tmp.path().join("paramtag.bin");
    let mut pt = b"TAGH0201\0\0\0\0\0\0\0\0\0\0\0\0".to_vec();
    for (tag, val) in [(256u16, &b"\x28\x9e\xfc\xaa\xbb\xcc"[..]), (2176, b"ZTEG"), (2177, b"12345678")] {
        pt.extend_from_slice(&tag.to_le_bytes());
        pt.extend_from_slice(&(val.len() as u16).to_le_bytes());
        pt.extend_from_slice(&(val.len() as u16).to_le_bytes());
        pt.extend_from_slice(val);
    }
    fs::write(&pt_path, &pt).unwrap();
    assert_eq!(
        main_pon_calibrate(&[
            "zte-pon-calibrate".into(),
            "factory".into(),
            "--file".into(),
            pt_path.to_string_lossy().into_owned(),
            "--json".into(),
        ]),
        0
    );
}

#[test]
fn test_real_shipped_custom_oaf_cfg_utf8_no_panic() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let shipped_cfg = manifest_dir.join("../../../sqm-npu-policy/files/custom_oaf.cfg");
    let raw_shipped =
        fs::read_to_string(&shipped_cfg).expect("shipped sqm-npu-policy/files/custom_oaf.cfg must exist");
    assert!(
        raw_shipped.contains("# 扩展"),
        "shipped custom_oaf.cfg should contain the Chinese '# 扩展' comment that triggered byte-index-6 panic"
    );

    let tmp = TempDirGuard::new("oaf_real_cfg");
    let cfg_dst = tmp.path().join("etc/sqm-npu/custom_oaf.cfg");
    fs::create_dir_all(cfg_dst.parent().unwrap()).unwrap();
    fs::write(&cfg_dst, &raw_shipped).unwrap();

    // 1. Default shipped custom_oaf.cfg must parse cleanly with zero panic.
    let built_default = build_sqm_cmds_with_root(
        Some(tmp.path()),
        Some("/usr/share/sqm-npu/oaf.db"),
        true,
        Some("/etc/sqm-npu/custom_oaf.cfg"),
        true,
        false,
    )
    .expect("shipped custom_oaf.cfg must build without error or panic");
    assert!(built_default.cmd_text.contains("domain clear\nsig clear\n"));

    // 2. Uncommented Chinese #class / #category / app names / Chinese subspec text must all parse safely.
    let active_cfg = format!(
        "{raw_shipped}\n\
         # 扩展中文边界测试\n\
         # 分类中文边界测试\n\
         #class 游戏对战 @game\n\
         5001 自建帕鲁服务器:[udp;;8211;;;] @game\n\
         #category 影音流媒 @q3\n\
         5002 家庭NAS影院:[tcp;;8096,8920;emby.lan;;] @q3\n\
         5003 中文子段测试:[tcp;;1234;;;],[中文协议;1;2;3;4;5;6] @q2\n"
    );
    fs::write(&cfg_dst, &active_cfg).unwrap();
    let built_active = build_sqm_cmds_with_root(
        Some(tmp.path()),
        Some("/usr/share/sqm-npu/oaf.db"),
        true,
        Some("/etc/sqm-npu/custom_oaf.cfg"),
        true,
        false,
    )
    .expect("active Chinese custom_oaf.cfg must build cleanly");
    assert!(built_active.stats.custom_sigs >= 2);
    assert!(built_active.cmd_text.contains("8211"));
    assert!(built_active.cmd_text.contains("emby.lan"));
}

#[test]
fn n6_selects_only_exact_mode_and_crc_across_factory_copies() {
    use crate::pon_calibrate::sources::{find_bin_in_mounts, CalibMount};
    let root = TempDirGuard::new("n6-profiles");
    let mounts: Vec<_> = ["parameter tags", "usercfg"]
        .into_iter()
        .map(|part| {
            let dir = root.path().join(part);
            fs::create_dir_all(&dir).unwrap();
            CalibMount {
                dir,
                part_idx: "test".into(),
                part_name: part.into(),
                mounted: false,
            }
        })
        .collect();
    let make_blob = |label: &str| {
        let mut bytes = vec![0; 1024];
        bytes[0x28..0x2f].copy_from_slice(b"GN28L96");
        bytes[0x30..0x30 + label.len()].copy_from_slice(label.as_bytes());
        bytes.extend_from_slice(&crc32_ieee(&bytes).to_le_bytes());
        bytes
    };
    let modes = [
        ("10g-epon", "bob_GN28L96_epons.bin", "XESPON"),
        ("xgspon", "bob_GN28L96_gpons.bin", "XGSPON"),
        ("xgpon", "bob_GN28L96_gpon.bin", "XGPON"),
    ];
    for (_, file, label) in modes {
        fs::write(mounts[0].dir.join(file), make_blob(label)).unwrap();
    }
    fs::write(mounts[0].dir.join("bob.bin"), make_blob("XGPON")).unwrap();
    for (raw, file, label) in modes {
        let mode = pon_mode_from_str(raw);
        let primary = mounts[0].dir.join(file);
        let backup = mounts[1].dir.join(file);
        assert_eq!(
            find_bin_in_mounts(&mounts, mode, true).unwrap().src_path,
            primary
        );
        fs::remove_file(&primary).unwrap();
        assert!(find_bin_in_mounts(&mounts, mode, true).is_none());
        fs::write(&primary, make_blob("")).unwrap();
        assert!(find_bin_in_mounts(&mounts, mode, true).is_none());
        fs::write(&primary, &make_blob(label)[..1024]).unwrap();
        assert!(find_bin_in_mounts(&mounts, mode, true).is_none());
        let wrong = if label == "XGPON" { "XGSPON" } else { "XGPON" };
        fs::write(&primary, make_blob(wrong)).unwrap();
        assert!(find_bin_in_mounts(&mounts, mode, true).is_none());
        let mut corrupt = make_blob(label);
        corrupt[648] ^= 1;
        fs::write(&primary, corrupt).unwrap();
        assert!(find_bin_in_mounts(&mounts, mode, true).is_none());
        fs::write(&backup, make_blob(label)).unwrap();
        assert_eq!(
            find_bin_in_mounts(&mounts, mode, true).unwrap().src_path,
            backup
        );
    }
    for raw in ["epon", "10gepon_asym", "gpon"] {
        assert!(find_bin_in_mounts(&mounts, pon_mode_from_str(raw), true).is_none());
    }
}

#[test]
fn calibration_state_preserves_canonical_requested_mode() {
    use crate::pon_calibrate::sources::write_calib_state_file;
    let root = TempDirGuard::new("n6-state");
    fs::create_dir_all(root.path().join("var/run")).unwrap();
    for mode in [
        "10gepon_asym",
        "10gepon_sym",
        "epon",
        "gpon",
        "xgpon",
        "xgspon",
    ] {
        write_calib_state_file(
            Some(root.path()),
            pon_mode_from_str(mode),
            "applied",
            "GN28L96",
            "bin",
            "mock",
            "usercfg",
            "test",
            0,
            854,
            &[0; 4],
            &[0; 10],
            false,
        );
        let state = fs::read_to_string(root.path().join("var/run/zte-pon-calib.state")).unwrap();
        assert!(state
            .lines()
            .any(|l| l == format!("calib_requested_mode={mode}")));
    }
}

#[test]
fn optical_bus_selection_excludes_gpio_expanders_and_fttr() {
    let root = TempDirGuard::new("optical");
    let dir = root.path().join("sys/bus/i2c/devices");
    for (i, name) in [(2, "i2c-gpio"), (1, "14f04000.i2c"), (4, "pca9535")] {
        let bus = dir.join(format!("i2c-{i}"));
        fs::create_dir_all(&bus).unwrap();
        fs::write(bus.join("name"), name).unwrap();
    }
    assert_eq!(find_pon_i2c_bus(Some(root.path())), None);
    fs::create_dir_all(dir.join("i2c-0")).unwrap();
    fs::write(dir.join("i2c-0/name"), "14f04000.i2c").unwrap();
    assert_eq!(find_pon_i2c_bus(Some(root.path())), None);
    fs::write(dir.join("i2c-0/name"), "14f03000.i2c").unwrap();
    assert_eq!(find_pon_i2c_bus(Some(root.path())), Some(0));
    fs::create_dir_all(dir.join("0-0021")).unwrap();
    assert_eq!(find_pon_i2c_bus(Some(root.path())), None);
}

#[test]
fn gn28l96_wrong_or_missing_chip_id_never_programs_luts_even_with_force() {
    let mut blob = vec![0; 1024];
    let crc = crc32_ieee(&blob);
    blob.extend_from_slice(&crc.to_le_bytes());
    for id in [*b"GN28L95", *b"GN28L97", [0; 7]] {
        let mut chip = MockBosaChip::new(true);
        chip.pages.entry(0xff).or_insert([0; 128])[..7].copy_from_slice(&id);
        assert!(program_gn28l96_bin(&mut chip, &blob, crc, true).is_err());
        assert!(!chip.write_log.is_empty());
        assert!(chip
            .write_log
            .iter()
            .all(|&(a, _, r, _)| a == BOSA_I2C_ADDR_A2 && r == 0x7f));
        assert_eq!(chip.page, 0);
    }
}

#[test]
fn invalid_crc_rejected_before_even_selecting_an_i2c_page() {
    let mut chip = MockBosaChip::new(false);
    chip.pages.entry(0xff).or_insert([0; 128])[..7].copy_from_slice(b"GN28L96");
    for len in [0, 1024, 1028] {
        assert!(program_gn28l96_bin(&mut chip, &vec![0; len], 0, true).is_err());
        assert!(chip.write_log.is_empty());
    }
}
