// SPDX-License-Identifier: GPL-2.0-only
//! Comprehensive parity test suite for `zte-pon-core`:
//! - SeqLock mmap SHM v4 (3224B) roundtrip, viewer heartbeat, sparkline ring, FEC, ZX201/FTTR
//! - TAGH0201 factory partition parser, UCI config precedence, RFC crypto vectors
//! - IEEE 802.3ah + CTC 3.0 10G-EPON Sym OAM wire-level regression (mirrors `tests/pon/epon_oam_test.c`)
//! - UX3326S CRC32, 10b/6b LUT packing, SFF-8472 DDM math, JSON parity, laser safety interlock

use std::fs;
use std::mem::size_of;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use zte_pon_core::crypto::{aes128_cmac, aes128_encrypt, hmac_sha256, sha256};
use zte_pon_core::epon_oam::{
    oam_periodic_with, oam_process_frame_with, oam_reset_state, OamTransport, SLOW_PROTO_MAC,
};
use zte_pon_core::pon_shm::{
    compute_epon_fec_flags, compute_static_hash, init_stage_shm, parse_firewall_uci,
    parse_meminfo_text, parse_swaps_text, parse_temp_x10, push_optical_ddm_sample,
    sample_conntrack_text, sample_zx201_into, shm_read_snapshot, shm_write_begin, shm_write_end,
    store_fttr_into, zte_pon_shm, ShmEngine, ShmReader, ShmWriter, SHM_FAST_INTERVAL_MS,
    SHM_IDLE_INTERVAL_MS, ZTE_EPON_FEC_VALID, ZTE_FTTR_CDR_LOCKED, ZTE_FTTR_COUNTS_VALID,
    ZTE_FTTR_ENABLED, ZTE_FTTR_GPON_VALID, ZTE_FTTR_PLL_LOCKED, ZTE_FTTR_RX_LOS,
    ZTE_FTTR_SERDES_VALID, ZTE_FTTR_TX_VALID, ZTE_FTTR_UDBR_DONE, ZTE_FTTR_URXR_DONE,
    ZTE_PON_SHM_DBM_INVALID, ZTE_PON_SHM_HIST_LEN, ZTE_PON_SHM_MAGIC, ZTE_PON_SHM_VERSION,
    ZTE_ZX201_PHY_VALID, ZTE_ZX201_SPI_LINKS, ZTE_ZX201_XMAC3_UP,
};
use zte_pon_core::sys_linux::{EBADMSG, ENODATA};
use zte_pon_core::types::{
    parse_mac_str, parse_sn_8b, EnhPskSrc, EnhRowMode, PonRuntimeState, UciCfg,
};
use zte_pon_core::uci_cfg::{
    finalize_uci_cfg, format_factory_cache, parse_factory_cache_str, parse_mtd_proc_text,
    parse_paramtag_buf, parse_uci_text,
};
use zte_pon_core::ux3326s_fttr::{
    assert_laser_tx_disable_paths, crc32_ieee, decode_ddm, format_json, pack_10bit, pack_6bit,
    parse_sysfs_file, read_spi, read_zx201_links, validate_calib_blob, FttrStatus, Ux3326sState,
    UX3326S_CHIP_ID_MAGIC, UX3326S_LEN_PAGE81, UX3326S_LEN_PAGE83, UX3326S_LEN_PAGE85,
    ZTE_FTTR_CALIB_FILE_SIZE, ZTE_FTTR_CALIB_PAYLOAD_SIZE,
};
use zte_sys::libc_ffi::{copy_str_to_buf, cstr_from_buf, EACCES, EINVAL};
use zte_sys::uapi_pon::{
    zte_pon_epon_churning, zte_pon_epon_ctrl, zte_pon_epon_info, zte_pon_info,
    ZTE_PON_EPON_CTRL_F_SILENCE, ZTE_PON_EPON_CTRL_F_WAN_EN, ZTE_PON_EPON_INFO_VERSION,
    ZTE_PON_MODE_10GEPON_ASYM, ZTE_PON_MODE_10GEPON_SYM, ZTE_PON_MODE_EPON, ZTE_PON_MODE_GPON,
    ZTE_PON_MODE_XGPON,
};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn make_temp_dir(tag: &str) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("zte-pon-core-test-{tag}-{pid}-{n}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir temp dir");
    dir
}

// ============================================================================
// 1. pon_shm: SeqLock v4 (3224B), mmap writer/reader, heartbeat, FEC, ZX201
// ============================================================================

#[test]
fn test_pon_shm_seqlock_and_ring_parity() {
    // Exact ABI size verified against C `sizeof(struct zte_pon_shm)` on aarch64 Linux
    assert_eq!(size_of::<zte_pon_shm>(), 3224);

    let mut shm = zte_pon_shm::default();
    shm.magic = ZTE_PON_SHM_MAGIC;
    shm.version = ZTE_PON_SHM_VERSION;
    shm.static_gen = 3;

    // 1. Odd seq (writer active) must reject snapshot read
    unsafe { shm_write_begin(&mut shm) };
    assert_eq!(shm.seq & 1, 1);
    shm.opt_rx_dbm_x100 = -1842;
    shm.opt_tx_dbm_x100 = 246;
    copy_str_to_buf(&mut shm.mode_str, "xgpon");
    assert!(unsafe { shm_read_snapshot(&shm) }.is_none());

    // 2. Even seq (writer commit) yields bit-exact snapshot
    unsafe { shm_write_end(&mut shm) };
    assert_eq!(shm.seq, 2);
    let snap = unsafe { shm_read_snapshot(&shm) }.expect("valid snapshot");
    assert_eq!(snap.seq, 2);
    assert_eq!(snap.static_gen, 3);
    assert_eq!(snap.opt_rx_dbm_x100, -1842);
    assert_eq!(snap.opt_tx_dbm_x100, 246);
    assert_eq!(cstr_from_buf(&snap.mode_str), "xgpon");

    // 3. 60-point circular sparkline ring wraparound across 75 samples
    for i in 0..75i16 {
        let head = shm.opt_ring_head as usize;
        shm.rx_dbm_ring[head] = -2000 + i;
        shm.opt_ring_head = ((head + 1) % ZTE_PON_SHM_HIST_LEN) as u16;
        if (shm.opt_ring_count as usize) < ZTE_PON_SHM_HIST_LEN {
            shm.opt_ring_count += 1;
        }
    }
    assert_eq!(shm.opt_ring_count as usize, ZTE_PON_SHM_HIST_LEN);
    assert_eq!(shm.opt_ring_head, 15);
    assert_eq!(shm.rx_dbm_ring[shm.opt_ring_head as usize], -1985);
    assert_eq!(
        shm.rx_dbm_ring[(shm.opt_ring_head as usize + ZTE_PON_SHM_HIST_LEN - 1) % ZTE_PON_SHM_HIST_LEN],
        -1926
    );
}

#[test]
fn test_pon_shm_mmap_writer_reader_and_viewer_heartbeat() {
    let dir = make_temp_dir("shm-mmap");
    let shm_path = dir.join("zte-pon.shm");
    let shm_str = shm_path.to_str().unwrap();

    let mut writer = ShmWriter::create(shm_str, true).expect("create shm writer");
    let reader = ShmReader::open(shm_str, true).expect("open shm reader");

    let mut stage = init_stage_shm(1234);
    stage.mono_ms = 50_000;
    stage.sample_interval_ms = SHM_IDLE_INTERVAL_MS as u32;
    stage.opt_rx_dbm_x100 = -1950;
    copy_str_to_buf(&mut stage.mode_str, "10gepon_sym");
    writer.publish(&mut stage);

    let snap = reader.read_snapshot().expect("snapshot 1");
    assert_eq!(snap.magic, ZTE_PON_SHM_MAGIC);
    assert_eq!(snap.version, ZTE_PON_SHM_VERSION);
    assert_eq!(snap.pid, 1234);
    assert_eq!(snap.mono_ms, 50_000);
    assert_eq!(snap.opt_rx_dbm_x100, -1950);
    assert_eq!(cstr_from_buf(&snap.mode_str), "10gepon_sym");
    assert_eq!(snap.rx_dbm_ring[0], ZTE_PON_SHM_DBM_INVALID);

    // Reader touches atomic viewer heartbeat; writer MUST preserve it across subsequent publish!
    assert!(reader.touch_viewer_ms(51_234));
    assert_eq!(writer.load_viewer_ms(), 51_234);

    stage.mono_ms = 52_000;
    stage.last_viewer_ms = 0; // stale local value must not overwrite mmap viewer heartbeat
    writer.publish(&mut stage);
    assert_eq!(writer.load_viewer_ms(), 51_234);
    let snap2 = reader.read_snapshot().expect("snapshot 2");
    assert_eq!(snap2.mono_ms, 52_000);
    assert_eq!(snap2.last_viewer_ms, 51_234);
    assert_eq!(snap2.seq, 4);

    // Engine adaptive viewer lease cadence check (2s active vs 30s idle)
    let eng_path = dir.join("engine.shm");
    let eng_str = eng_path.to_str().unwrap();
    let mut ctx = PonRuntimeState::default();
    ctx.cfg.pon_mode = ZTE_PON_MODE_10GEPON_SYM;
    ctx.cfg.sn = "ZTEG12345678".to_string();
    let mut eng = ShmEngine::init_at(eng_str, &ctx, false, true).expect("init engine");
    let eng_reader = ShmReader::open(eng_str, true).expect("open engine reader");

    // Idle refresh -> 30s cadence
    eng.refresh(&ctx, 100_000, true);
    assert_eq!(eng_reader.read_snapshot().unwrap().sample_interval_ms, SHM_IDLE_INTERVAL_MS as u32);

    // Active viewer lease -> 2s cadence
    eng_reader.touch_viewer_ms(101_000);
    assert_eq!(eng.next_due_ms(101_500), 103_500);
    eng.refresh(&ctx, 103_500, false);
    assert_eq!(eng_reader.read_snapshot().unwrap().sample_interval_ms, SHM_FAST_INTERVAL_MS as u32);

    // Optical DDM push + rx_los sentinel
    let mut ddm_st = init_stage_shm(42);
    ddm_st.rx_los = 0;
    // +40.50C, 3.3000V, 12.50mA, 2.0mW (+3.01dBm), 0.01mW (-20.00dBm)
    let a2 = [0x28, 0x80, 0x80, 0xe8, 0x18, 0x6a, 0x4e, 0x20, 0x00, 0x64];
    push_optical_ddm_sample(&mut ddm_st, &a2, 0);
    assert_eq!(ddm_st.opt_valid_ddm, 1);
    assert_eq!(ddm_st.opt_temp_x100, 4050);
    assert_eq!(ddm_st.opt_vcc_mv, 3300);
    assert_eq!(ddm_st.opt_bias_ua10, 1250);
    assert_eq!(ddm_st.opt_tx_dbm_x100, 301);
    assert_eq!(ddm_st.opt_rx_dbm_x100, -2000);
    assert_eq!(ddm_st.rx_dbm_ring[0], -2000);
    assert_eq!(ddm_st.tx_dbm_ring[0], 301);
    ddm_st.rx_los = 1;
    push_optical_ddm_sample(&mut ddm_st, &a2, 0);
    assert_eq!(ddm_st.rx_dbm_ring[1], ZTE_PON_SHM_DBM_INVALID);
    assert_eq!(ddm_st.opt_ring_count, 2);

    // Static hash changes when topology changes
    let h1 = compute_static_hash(&ddm_st);
    copy_str_to_buf(&mut ddm_st.active_sn, "ZTEGABCDEF01");
    let h2 = compute_static_hash(&ddm_st);
    assert_ne!(h1, h2);

    drop(eng_reader);
    drop(eng);
    drop(reader);
    drop(writer);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_pon_shm_epon_fec_and_samplers_parity() {
    // Exact mirror of tests/pon/fec.c
    let mut info = zte_pon_info::default();
    info.initialized = 1;
    info.pon_mode = ZTE_PON_MODE_XGPON;
    let mut ep = zte_pon_epon_info::default();
    assert_eq!(compute_epon_fec_flags(&info, &ep), 0);

    info.pon_mode = ZTE_PON_MODE_10GEPON_ASYM;
    info.initialized = 0;
    assert_eq!(compute_epon_fec_flags(&info, &ep), 0);

    info.initialized = 1;
    ep.pon_mode = info.pon_mode;
    ep.version = ZTE_PON_EPON_INFO_VERSION;
    for bits in 0u8..4 {
        ep.fec_rx_en = bits & 1;
        ep.fec_tx_en = bits >> 1;
        assert_eq!(compute_epon_fec_flags(&info, &ep), ZTE_EPON_FEC_VALID | bits);
    }
    ep.pon_mode = ZTE_PON_MODE_EPON;
    assert_eq!(compute_epon_fec_flags(&info, &ep), 0);
    ep.pon_mode = info.pon_mode;
    ep.version += 1;
    assert_eq!(compute_epon_fec_flags(&info, &ep), 0);
    ep.version -= 1;
    ep.fec_rx_en = 2;
    assert_eq!(compute_epon_fec_flags(&info, &ep), 0);

    // Firewall UCI, conntrack guard, meminfo, swaps, temp
    let fw = "\
config defaults
    option flow_offloading '1'
    option flow_offloading_hw '1'
    option fullcone '2'
config zone
    option fullcone '0'
";
    assert_eq!(parse_firewall_uci(fw), (1, 1, 2));

    let ct = "ipv4 2 tcp 6 ... [HW_OFFLOAD]\nipv4 2 udp 17 ...\nipv4 2 tcp 6 ... [OFFLOAD]\n";
    assert_eq!(sample_conntrack_text(ct), (3, 2));
    // Missing trailing newline -> rejected as truncated
    assert_eq!(sample_conntrack_text("ipv4 2 tcp 6"), (u32::MAX, u32::MAX));

    assert_eq!(parse_temp_x10(45_650), 457);
    assert_eq!(parse_temp_x10(-1_000_000), -1000);
    assert_eq!(
        parse_meminfo_text("MemTotal:       475000 kB\nMemFree: 10000 kB\nMemAvailable:   310000 kB\n"),
        (475_000, 165_000, 310_000)
    );
    assert_eq!(
        parse_swaps_text("Filename Type Size Used Priority\n/dev/zram0 partition 65536 4096 100\n"),
        (65_536, 4096)
    );
}

#[test]
fn test_pon_shm_zx201_and_fttr_links_parity() {
    // Exact mirror of tests/pon/links.c!
    let dir = make_temp_dir("zx201-links");
    let spi = dir.join("spi4.2");
    fs::create_dir_all(spi.join("of_node")).unwrap();
    let compat = spi.join("of_node/compatible");
    let links = spi.join("ethernet_links");
    let serdes = spi.join("miniolt_serdes");
    let gpon = spi.join("miniolt_gpon");
    let fttr_status = dir.join("fttr_status");
    let root = dir.to_str().unwrap();

    const LOCKED: &str =
        "cpu_10g_pll_locked=1 cpu_10g_cdr_locked=1 rj45_2500basex_pll_locked=1\n\
         innerport_status=0x3 innerport_xmac0_link=1 rj45_xmac3_link=1\n";

    // Wrong compatible -> ignored, falls back to legacy
    fs::write(&compat, b"zte,zx279201-other").unwrap();
    fs::write(&links, format!("{LOCKED}rj45_link=1 rj45_speed_mbps=1000 rj45_duplex=full\n")).unwrap();
    let mut st = zte_pon_shm::default();
    sample_zx201_into(&mut st, read_zx201_links(root).as_deref(), None);
    assert_eq!(st.npu_zx201_flags, 0);

    sample_zx201_into(
        &mut st,
        read_zx201_links(root).as_deref(),
        Some("ready=1 xmac2_10g_link=0 xmac3_phy_link=0 chip_id=test"),
    );
    assert_eq!(st.npu_zx201_ready, 1);
    assert_eq!(st.npu_zx201_10g_link, 0);
    assert_eq!(cstr_from_buf(&st.npu_zx201_id), "test");

    // Multi-string NUL-separated compatible containing exact "zte,zx279201"
    fs::write(&compat, b"vendor,unrelated\0zte,zx279201\0").unwrap();

    // FTTR SPI checks: Ethernet status must never be used as optical status
    assert!(read_spi(root).is_none());
    fs::write(&serdes, "enabled=0 pll_locked=0 rx_los=1 cdr_locked=0\n").unwrap();
    fs::write(&gpon, "urxr_init_done=0 udbr_init_done=1\n").unwrap();
    let mut ft = FttrStatus::default();
    ft.zx201 = read_spi(root).expect("spi read 1");
    ft.present = ft.zx201.present;
    store_fttr_into(&mut st, &ft);
    assert!(st.fttr_present != 0 && st.fttr_zx201_ready == 0);
    assert_eq!(
        st.fttr_flags,
        ZTE_FTTR_SERDES_VALID | ZTE_FTTR_RX_LOS | ZTE_FTTR_GPON_VALID | ZTE_FTTR_UDBR_DONE
    );
    let j_dis = format_json(&ft);
    assert!(j_dis.contains("\"serdes_enabled\":false"));
    assert!(j_dis.contains("\"rx_los\":true"));
    assert!(j_dis.contains("\"ready\":null"));
    assert!(j_dis.contains("\"tx_disable\":null"));

    fs::write(&serdes, "enabled=1 pll_locked=1 rx_los=0 cdr_locked=1\n").unwrap();
    fs::write(&gpon, "urxr_init_done=1 udbr_init_done=1\n").unwrap();
    ft.zx201 = read_spi(root).expect("spi read 2");
    store_fttr_into(&mut st, &ft);
    assert_eq!(
        st.fttr_flags,
        ZTE_FTTR_SERDES_VALID
            | ZTE_FTTR_ENABLED
            | ZTE_FTTR_PLL_LOCKED
            | ZTE_FTTR_CDR_LOCKED
            | ZTE_FTTR_GPON_VALID
            | ZTE_FTTR_URXR_DONE
            | ZTE_FTTR_UDBR_DONE
    );

    // Malformed serdes/gpon rejected independently
    fs::write(&serdes, "enabled=1 pll_locked=2 rx_los=0 cdr_locked=1\n").unwrap();
    let zx_part = read_spi(root).expect("gpon still valid");
    assert_eq!(zx_part.flags, ZTE_FTTR_GPON_VALID | ZTE_FTTR_URXR_DONE | ZTE_FTTR_UDBR_DONE);
    fs::write(&gpon, "urxr_init_done=1 udbr_init_done=10\n").unwrap();
    assert!(read_spi(root).is_none());

    // Legacy fttr_status checks
    fs::write(&fttr_status, "ready=1 tx_disable=2\n").unwrap();
    let zx_bad_tx = parse_sysfs_file(fttr_status.to_str().unwrap()).unwrap();
    assert_eq!(zx_bad_tx.flags & ZTE_FTTR_TX_VALID, 0);

    fs::write(&fttr_status, "ready=1 tx_disable=0\n").unwrap();
    ft.zx201 = parse_sysfs_file(fttr_status.to_str().unwrap()).unwrap();
    ft.onu_counts_valid = true;
    ft.onu_online = 0;
    ft.onu_total = 2;
    store_fttr_into(&mut st, &ft);
    assert!((st.fttr_flags & ZTE_FTTR_TX_VALID) != 0 && st.fttr_tx_disable == 0);
    assert!((st.fttr_flags & ZTE_FTTR_COUNTS_VALID) != 0 && st.fttr_onu_total == 2);
    ft.onu_online = 3; // > onu_total -> invalid
    store_fttr_into(&mut st, &ft);
    assert_eq!(st.fttr_flags & ZTE_FTTR_COUNTS_VALID, 0);
    assert_eq!(st.fttr_onu_online, 0);

    // ZX279201 SPI ethernet_links checks
    st.ports[1].speed_mbps = 2500;
    st.ports[1].rx_bytes = 42;
    sample_zx201_into(&mut st, read_zx201_links(root).as_deref(), None);
    assert_eq!(st.npu_zx201_ready, 1);
    assert_eq!(st.npu_zx201_10g_link, 1);
    assert_eq!(st.npu_zx201_phy_link, 1);
    assert_ne!(st.npu_zx201_flags & ZTE_ZX201_XMAC3_UP, 0);
    assert_eq!(st.ports[1].up, 1);
    assert_eq!(st.ports[1].speed_mbps, 1000);
    assert_eq!(cstr_from_buf(&st.ports[1].duplex), "full");
    assert_eq!(st.ports[1].rx_bytes, 42);

    fs::write(&links, format!("{LOCKED}rj45_phy_error=-19\n")).unwrap();
    sample_zx201_into(&mut st, read_zx201_links(root).as_deref(), None);
    assert_eq!(st.npu_zx201_flags & ZTE_ZX201_PHY_VALID, 0);
    assert!(st.ports[1].speed_mbps < 0);

    fs::write(&links, "cpu_10g_pll_locked=0 cpu_10g_cdr_locked=\nrj45_link=2\n").unwrap();
    sample_zx201_into(&mut st, read_zx201_links(root).as_deref(), None);
    assert_eq!(st.npu_zx201_flags, ZTE_ZX201_SPI_LINKS);
    assert_eq!(st.npu_zx201_ready, 0);

    let _ = fs::remove_dir_all(&dir);
}

// ============================================================================
// 2. uci_cfg: TAGH0201 parser, UCI loader, crypto vectors
// ============================================================================

fn push_tlv(buf: &mut Vec<u8>, tag: u16, val: &[u8]) {
    let l = val.len() as u16;
    buf.extend_from_slice(&tag.to_le_bytes());
    buf.extend_from_slice(&l.to_le_bytes());
    buf.extend_from_slice(&l.to_le_bytes());
    buf.extend_from_slice(val);
}

#[test]
fn test_tagh0201_parser_and_board_quirks() {
    // 1. Standard TAGH0201 with unaligned padding bytes + all tags
    let mut blob = vec![0xffu8; 16];
    blob.extend_from_slice(b"TAGH0201");
    blob.extend_from_slice(&[0u8; 12]); // header is 20 bytes total
    push_tlv(&mut blob, 256, &[0x02, 0x27, 0x91, 0x33, 0xaa, 0xbb]);
    blob.push(0x00); // 1-byte pad to verify +1 alignment resync
    push_tlv(&mut blob, 512, b"ZTEGD73D3507\0");
    push_tlv(&mut blob, 515, b"V3.0 ");
    push_tlv(&mut blob, 516, b"ZTE ZXEN G100S-17N3 ");
    push_tlv(&mut blob, 2176, b"RCOM"); // F7005MV3 placeholder -> overridden by SN12!
    push_tlv(&mut blob, 2177, b"5FD11090");
    push_tlv(&mut blob, 2179, b"REG123456");
    push_tlv(&mut blob, 2180, b"FALLBACK_PW");
    push_tlv(&mut blob, 2181, b"LOID_001");

    let fac = parse_paramtag_buf(&blob).expect("parse tagh");
    assert!(fac.valid);
    assert_eq!(fac.mac, "02:27:91:33:aa:bb");
    assert_eq!(fac.sn, "ZTEGD73D3507");
    assert_eq!(fac.vendor_id, "ZTEG");
    assert_eq!(fac.vssn, "D73D3507");
    assert_eq!(fac.hw_ver, "V3.0");
    assert_eq!(fac.model, "ZTE ZXEN G100S-17N3");
    assert_eq!(fac.regid, "REG123456");
    assert_eq!(fac.loid, "LOID_001");
    assert_eq!(fac.loid_passwd, "FALLBACK_PW");

    // 2. G7615 CU quirk: tag 512 holds 19-char barcode while tags 2176+2177 hold real GPON SN
    let mut g7615 = Vec::new();
    g7615.extend_from_slice(b"TAGH0201");
    g7615.extend_from_slice(&[0u8; 12]);
    push_tlv(&mut g7615, 512, b"01FFFFFFFF011FFF23Z");
    push_tlv(&mut g7615, 2176, b"ZTEG");
    push_tlv(&mut g7615, 2177, b"C1A2B3D4");
    push_tlv(&mut g7615, 2181, b"CU_LOID");
    push_tlv(&mut g7615, 2182, b"EXPLICIT_PW");
    let fac2 = parse_paramtag_buf(&g7615).expect("g7615 parse");
    assert_eq!(fac2.sn, "ZTEGC1A2B3D4");
    assert_eq!(fac2.loid_passwd, "EXPLICIT_PW");

    // 3. Error / bounds cases
    assert_eq!(parse_paramtag_buf(&[0u8; 10]), Err(-EINVAL));
    assert_eq!(parse_paramtag_buf(&[0u8; 64]), Err(-zte_sys::libc_ffi::ENOENT));
    let mut empty_tagh = Vec::new();
    empty_tagh.extend_from_slice(b"TAGH0201");
    empty_tagh.extend_from_slice(&[0u8; 20]);
    assert_eq!(parse_paramtag_buf(&empty_tagh), Err(-ENODATA));

    // 4. Factory cache roundtrip
    let cached_text = format_factory_cache(&fac);
    let parsed_cache = parse_factory_cache_str(&cached_text).expect("parse cache");
    assert_eq!(parsed_cache.sn, fac.sn);
    assert_eq!(parsed_cache.mac, fac.mac);
    assert_eq!(parsed_cache.loid_passwd, fac.loid_passwd);

    // 5. UCI config parsing + legacy fallback + never backfilling factory LOID/RegID
    let mut cfg = UciCfg::default();
    let pon_uci = "\
config pon 'main'
    option enabled '1'
    option mode '10gepon_sym'
    option macaddr '02:11:22:33:44:55'
    option enh_sec_mode 'itu-hmac-sha256'
    option enh_sec_psk '00112233445566778899aabbccddeeff'
    option epon_auth_mode 'mac_only'
    option ctc_oui '111111'
    option ge_ports '5'
";
    let legacy_uci = "\
config pon 'pon'
    option mode 'gpon'
    option loid 'LEGACY_LOID'
";
    parse_uci_text(pon_uci, &mut cfg, false);
    parse_uci_text(legacy_uci, &mut cfg, true);
    finalize_uci_cfg(&mut cfg, Some(&fac), Some("pon"), |_| true);

    assert_eq!(cfg.pon_mode, ZTE_PON_MODE_10GEPON_SYM); // primary pon wins over legacy
    assert_eq!(cfg.loid, "LEGACY_LOID"); // legacy fills empty option
    assert!(cfg.loid_passwd.is_empty()); // NEVER backfilled from factory!
    assert!(cfg.regid.is_empty()); // NEVER backfilled from factory!
    assert_eq!(cfg.sn, "ZTEGD73D3507"); // hardware SN defaulted from factory
    assert_eq!(cfg.hw_ver, "V3.0");
    assert_eq!(cfg.equipment_id, "G100S-17N3");
    assert_eq!(cfg.enh_row_mode, EnhRowMode::ItuHmacSha256);
    assert_eq!(cfg.enh_psk_src, EnhPskSrc::Custom);
    assert_eq!(cfg.epon_auth_mode, "mac");
    assert_eq!(cfg.ge_ports, 5);
    assert_eq!(cfg.omcc_ver, 0xb4);

    // GPON default OMCC version is 0xa0
    let mut gpon_cfg = UciCfg::default();
    gpon_cfg.pon_mode = ZTE_PON_MODE_GPON;
    finalize_uci_cfg(&mut gpon_cfg, None, None, |_| false);
    assert_eq!(gpon_cfg.omcc_ver, 0xa0);

    // /proc/mtd & SN/MAC parser checks
    let mtd_text = "dev: size erasesize name\nmtd3: 00200000 00020000 \"parameter tags\"\n";
    assert_eq!(
        parse_mtd_proc_text(mtd_text, "parameter tags"),
        Some(("/dev/mtd3".to_string(), "mtd3".to_string()))
    );
    assert_eq!(
        parse_sn_8b("ZTEGD73D3507"),
        Some([b'Z', b'T', b'E', b'G', 0xd7, 0x3d, 0x35, 0x07])
    );
    assert!(parse_mac_str("01:00:5e:00:00:01").is_none()); // multicast rejected
    assert!(parse_mac_str("00:00:00:00:00:00").is_none()); // zero rejected
    assert_eq!(
        parse_mac_str("02-27-91-33-aa-bb"),
        Some([0x02, 0x27, 0x91, 0x33, 0xaa, 0xbb])
    );
}

#[test]
fn test_crypto_rfc_vectors() {
    // NIST FIPS-197 AES-128 test vector
    let key = [
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f,
        0x3c,
    ];
    let pt = [
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17,
        0x2a,
    ];
    assert_eq!(
        aes128_encrypt(&key, &pt),
        [
            0x3a, 0xd7, 0x7b, 0xb4, 0x0d, 0x7a, 0x36, 0x60, 0xa8, 0x9e, 0xca, 0xf3, 0x24, 0x66,
            0xef, 0x97
        ]
    );

    // RFC 4493 AES-128-CMAC empty & 16-byte vectors
    assert_eq!(
        aes128_cmac(&key, &[]),
        [
            0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28, 0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75,
            0x67, 0x46
        ]
    );
    assert_eq!(
        aes128_cmac(&key, &pt),
        [
            0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44, 0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a,
            0x28, 0x7c
        ]
    );

    // FIPS 180-4 SHA-256("abc")
    assert_eq!(
        sha256(b"abc"),
        [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad
        ]
    );

    // RFC 4231 Test Case 2: HMAC-SHA-256("Jefe", "what do ya want for nothing?")
    assert_eq!(
        hmac_sha256(b"Jefe", b"what do ya want for nothing?"),
        [
            0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
            0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9,
            0x64, 0xec, 0x38, 0x43
        ]
    );
}

// ============================================================================
// 3. epon_oam: Exact 8-stage CTC 3.0 wire test matching tests/pon/epon_oam_test.c
// ============================================================================

struct MockOamTransport {
    now_ms: u64,
    tx_frames: Vec<Vec<u8>>,
    churning_calls: Vec<zte_pon_epon_churning>,
    ctrl_calls: Vec<zte_pon_epon_ctrl>,
    rereg_calls: u32,
    epon_info: Option<zte_pon_epon_info>,
    rng_seed: u8,
}

impl MockOamTransport {
    fn new(now_ms: u64) -> Self {
        Self {
            now_ms,
            tx_frames: Vec::new(),
            churning_calls: Vec::new(),
            ctrl_calls: Vec::new(),
            rereg_calls: 0,
            epon_info: None,
            rng_seed: 0x31,
        }
    }

    fn pop_tx(&mut self) -> Vec<u8> {
        assert!(!self.tx_frames.is_empty(), "expected TX OAM frame");
        let f = self.tx_frames.remove(0);
        assert!(f.len() >= 64);
        assert_eq!(&f[12..15], &[0x88, 0x09, 0x03]);
        f
    }
}

impl OamTransport for MockOamTransport {
    fn send_frame(&mut self, ctx: &mut PonRuntimeState, frame: &[u8]) -> Result<(), i32> {
        ctx.tx_messages += 1;
        self.tx_frames.push(frame.to_vec());
        Ok(())
    }

    fn set_churning(&mut self, _ctx: &PonRuntimeState, ch: &zte_pon_epon_churning) -> Result<(), i32> {
        self.churning_calls.push(*ch);
        Ok(())
    }

    fn set_epon_ctrl(&mut self, _ctx: &PonRuntimeState, ctrl: &zte_pon_epon_ctrl) -> Result<(), i32> {
        self.ctrl_calls.push(*ctrl);
        Ok(())
    }

    fn get_epon_info(&mut self, _ctx: &PonRuntimeState) -> Option<zte_pon_epon_info> {
        self.epon_info
    }

    fn trigger_reregister(&mut self, _ctx: &PonRuntimeState) -> Result<(), i32> {
        self.rereg_calls += 1;
        Ok(())
    }

    fn fill_random(&mut self, buf: &mut [u8]) {
        for b in buf.iter_mut() {
            *b = self.rng_seed;
            self.rng_seed = self.rng_seed.wrapping_add(0x17);
        }
    }

    fn mono_ms(&self) -> u64 {
        self.now_ms
    }
}

fn build_olt_oam(flags: u16, code: u8, body: &[u8]) -> Vec<u8> {
    let olt_mac: [u8; 6] = [0x00, 0x25, 0x9e, 0x11, 0x22, 0x33];
    let len = (18 + body.len()).max(64);
    let mut out = vec![0u8; len];
    out[0..6].copy_from_slice(&SLOW_PROTO_MAC);
    out[6..12].copy_from_slice(&olt_mac);
    out[12..15].copy_from_slice(&[0x88, 0x09, 0x03]);
    out[15..17].copy_from_slice(&flags.to_be_bytes());
    out[17] = code;
    out[18..18 + body.len()].copy_from_slice(body);
    out
}

#[test]
fn test_epon_oam_ctc30_full_wire_regression() {
    let mut ctx = PonRuntimeState::default();
    let mut tr = MockOamTransport::new(10_000);

    ctx.auth_status = -1;
    ctx.last_onu_state = 5;
    ctx.cfg.pon_mode = ZTE_PON_MODE_10GEPON_SYM;
    ctx.cfg.oam_profile = "ctc".to_string();
    ctx.cfg.epon_auth_mode = "auto".to_string();
    ctx.cfg.ctc_oui = [0x11, 0x11, 0x11];
    ctx.cfg.ge_ports = 4;
    ctx.cfg.vendor_id = "ZTEG".to_string();
    ctx.cfg.onu_model = "17N6".to_string();
    ctx.cfg.equipment_id = "G100P-17N6".to_string();
    ctx.cfg.hw_ver = "V3.0".to_string();
    ctx.cfg.sw_ver_a = "V2.0.0P6T1".to_string();
    ctx.cfg.loid = "TESTLOID0001".to_string();
    ctx.cfg.loid_passwd = "PASS1234".to_string();
    ctx.local_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x77];
    oam_reset_state(&mut ctx);

    let olt_local_tlv: [u8; 16] = [
        0x01, 16, 0x01, 0x00, 0x02, 0x00, 0x15, 0x05, 0xee, 0x11, 0x11, 0x11, 0x00, 0x01, 0x02,
        0x03,
    ];

    // 1. OLT ACTIVE_SEND_LOCAL (0x0008) -> ONU replies 0x0028, State=0x06, Config=0x14
    let mut body = olt_local_tlv.to_vec();
    body.push(0x00);
    oam_process_frame_with(&mut ctx, &mut tr, &build_olt_oam(0x0008, 0x00, &body));
    let tx = tr.pop_tx();
    assert_eq!(u16::from_be_bytes([tx[15], tx[16]]), 0x0028);
    assert_eq!(tx[17], 0x00);
    assert_eq!((tx[18], tx[19]), (0x01, 16));
    assert_eq!(tx[18 + 5], 0x06); // Parser/Mux Discard while Evaluating
    assert_eq!(tx[18 + 6], 0x14); // Passive + LinkEvents + VarRetrieval
    assert_eq!((tx[18 + 16], tx[18 + 17]), (0x02, 16)); // Echoed Remote TLV
    assert_eq!(tx[18 + 32], 0x00); // No 0xfe TLV during IEEE Evaluating

    // 2. OLT CTC Ext Offer (0x0050 + 0xfe Version=0x00) -> ONU 19B Offer (Version=0x00)
    let mut body = olt_local_tlv.to_vec();
    body.extend_from_slice(&[
        0xfe, 11, 0x11, 0x11, 0x11, 0x01, 0x00, 0x11, 0x11, 0x11, 0x30, 0x00,
    ]);
    oam_process_frame_with(&mut ctx, &mut tr, &build_olt_oam(0x0050, 0x00, &body));
    let tx = tr.pop_tx();
    assert_eq!(u16::from_be_bytes([tx[15], tx[16]]), 0x0050);
    assert_eq!(tx[18 + 5], 0x00); // State FWD
    assert_eq!((tx[18 + 32], tx[18 + 33]), (0xfe, 19));
    assert_eq!((tx[18 + 32 + 5], tx[18 + 32 + 6]), (0x01, 0x00));

    // 3. OLT CTC 3.0 Confirm (7B 0xfe Version=0x30) -> ONU exact 7B Confirm ACK
    let mut body = olt_local_tlv.to_vec();
    body.extend_from_slice(&[0xfe, 7, 0x11, 0x11, 0x11, 0x01, 0x30, 0x00]);
    oam_process_frame_with(&mut ctx, &mut tr, &build_olt_oam(0x0050, 0x00, &body));
    let tx = tr.pop_tx();
    assert!(ctx.oam_discovery_complete && ctx.oam_ctc_supported);
    assert_eq!(ctx.oam_ctc_version, 0x30);
    assert_eq!((tx[18 + 32], tx[18 + 33]), (0xfe, 7));
    assert_eq!((tx[18 + 32 + 5], tx[18 + 32 + 6]), (0x01, 0x30));
    assert_eq!(tx[18 + 32 + 7], 0x00); // End-of-TLV immediately after 7B confirm

    // 4. CTC LOID Auth Request (Opcode 0x05) -> 44B Response + NAK + Auth Success (0x03)
    let auth_req = [0x11, 0x11, 0x11, 0x05, 0x01, 0x00, 0x01, 0x01];
    oam_process_frame_with(&mut ctx, &mut tr, &build_olt_oam(0x0050, 0xfe, &auth_req));
    let tx = tr.pop_tx();
    assert_eq!((tx[17], tx[21], tx[22]), (0xfe, 0x05, 0x02));
    assert_eq!(u16::from_be_bytes([tx[23], tx[24]]), 37);
    assert_eq!(tx[25], 0x01);
    assert_eq!(&tx[26..38], b"TESTLOID0001");
    assert_eq!(&tx[50..58], b"PASS1234");

    // Unsupported Auth_Type -> 9B CTC NAK (desire=0x01 LOID)
    let auth_unk = [0x11, 0x11, 0x11, 0x05, 0x01, 0x00, 0x01, 0x03];
    oam_process_frame_with(&mut ctx, &mut tr, &build_olt_oam(0x0050, 0xfe, &auth_unk));
    let tx = tr.pop_tx();
    assert_eq!((tx[21], tx[22]), (0x05, 0x02));
    assert_eq!(u16::from_be_bytes([tx[23], tx[24]]), 2);
    assert_eq!((tx[25], tx[26]), (0x02, 0x01));

    // Auth Success (Length=0) -> auth_status=1, service_ready=true, WAN_EN=1
    let auth_ok = [0x11, 0x11, 0x11, 0x05, 0x03, 0x00, 0x00];
    oam_process_frame_with(&mut ctx, &mut tr, &build_olt_oam(0x0050, 0xfe, &auth_ok));
    assert_eq!(ctx.auth_status, 1);
    assert!(ctx.service_ready);
    assert_eq!(ctx.backend_state, "ready");
    assert_eq!(tr.ctrl_calls.last().unwrap().flags, ZTE_PON_EPON_CTRL_F_WAN_EN);
    assert_eq!(tr.ctrl_calls.last().unwrap().wan_en, 1);

    // 5. CTC Triple Churning (Opcode 0x09) -> 9-byte key for 10G-EPON Sym
    let churn_req = [0x11, 0x11, 0x11, 0x09, 0x00, 0x00];
    oam_process_frame_with(&mut ctx, &mut tr, &build_olt_oam(0x0050, 0xfe, &churn_req));
    let tx = tr.pop_tx();
    assert_eq!((tx[17], tx[21], tx[22], tx[23]), (0xfe, 0x09, 0x01, 0x01));
    assert_eq!(&tx[24..33], &ctx.oam_churning_key[..9]);
    assert!(ctx.oam_churning_valid);
    assert_eq!(ctx.oam_churning_cnt, 1);
    assert_eq!(tr.churning_calls.len(), 1);
    assert_eq!(tr.churning_calls[0].key_len, 9);
    assert_eq!(tr.churning_calls[0].key_idx, 1);

    // 6. CTC 3.0 Extended Variable Get: ONU-SN (54B), Cap-1 (26B), Cap-2 (16B), Cap-3 (3B), FEC (4B)
    let get_req = [
        0x11, 0x11, 0x11, 0x01, 0xc7, 0x00, 0x01, 0xc7, 0x00, 0x04, 0xc7, 0x00, 0x07, 0xc7, 0x00,
        0x0c, 0x07, 0x01, 0x39, 0x00,
    ];
    oam_process_frame_with(&mut ctx, &mut tr, &build_olt_oam(0x0050, 0xfe, &get_req));
    let tx = tr.pop_tx();
    assert_eq!((tx[17], tx[21]), (0xfe, 0x02));
    let mut off = 22usize;
    assert_eq!(tx[off], 0xc7);
    assert_eq!(u16::from_be_bytes([tx[off + 1], tx[off + 2]]), 0x0001);
    assert_eq!(tx[off + 3], 54);
    assert_eq!(&tx[off + 4..off + 12], b"ZTEG17N6");
    assert_eq!(&tx[off + 4 + 38..off + 4 + 48], b"G100P-17N6");
    off += 4 + 54;
    assert_eq!((tx[off], tx[off + 3]), (0xc7, 26));
    off += 4 + 26;
    assert_eq!((tx[off], tx[off + 3]), (0xc7, 16));
    assert_eq!(u32::from_be_bytes(tx[off + 4..off + 8].try_into().unwrap()), 1); // HGU
    off += 4 + 16;
    assert_eq!((tx[off], tx[off + 3]), (0xc7, 3));
    off += 4 + 3;
    assert_eq!(tx[off], 0x07);
    assert_eq!(u16::from_be_bytes([tx[off + 1], tx[off + 2]]), 0x0139);
    assert_eq!(tx[off + 3], 4);
    assert_eq!(u32::from_be_bytes(tx[off + 4..off + 8].try_into().unwrap()), 2);

    // 7. CTC Extended Variable Set: 0x37 context echo + Port VLAN c7/0021 Tag VID 1213
    let set_req = [
        0x11, 0x11, 0x11, 0x03, 0x37, 0x00, 0x01, 0x04, 0x01, 0x00, 0x00, 0x01, 0xc7, 0x00, 0x21,
        0x05, 0x01, 0x81, 0x00, 0x04, 0xbd, 0x00,
    ];
    oam_process_frame_with(&mut ctx, &mut tr, &build_olt_oam(0x0050, 0xfe, &set_req));
    let tx = tr.pop_tx();
    assert_eq!((tx[17], tx[21]), (0xfe, 0x04));
    assert_eq!((tx[22], tx[25]), (0x37, 0x04));
    assert_eq!((tx[30], tx[33]), (0xc7, 0x80));
    assert_eq!(ctx.flows.len(), 1);
    assert_eq!(ctx.vlan_rule_count, 1);
    assert_eq!((ctx.flows[0].uni_vid, ctx.flows[0].ani_vid), (1213, 1213));
    assert_eq!(ctx.unicast_vids, vec![1213]);

    // 8. Periodic keepalive carries cached Remote Info TLV (0x02)
    tr.now_ms += 1500;
    let now = tr.now_ms;
    oam_periodic_with(&mut ctx, &mut tr, now);
    let tx = tr.pop_tx();
    assert_eq!(u16::from_be_bytes([tx[15], tx[16]]), 0x0050);
    assert_eq!(tx[17], 0x00);
    assert_eq!((tx[18 + 16], tx[18 + 17]), (0x02, 16));

    // Auth Failure (0x04) -> 60s silence ioctl
    let auth_fail = [0x11, 0x11, 0x11, 0x05, 0x04, 0x00, 0x01, 0x02];
    oam_process_frame_with(&mut ctx, &mut tr, &build_olt_oam(0x0050, 0xfe, &auth_fail));
    assert_eq!(ctx.auth_status, 3);
    assert!(!ctx.service_ready);
    assert_eq!(
        tr.ctrl_calls.last().unwrap().flags,
        ZTE_PON_EPON_CTRL_F_SILENCE | ZTE_PON_EPON_CTRL_F_WAN_EN
    );
    assert_eq!(tr.ctrl_calls.last().unwrap().silence_sec, 60);

    // 5s lost_link_timer expiry -> resets OAM session
    tr.now_ms += 6000;
    let now = tr.now_ms;
    oam_periodic_with(&mut ctx, &mut tr, now);
    assert!(!ctx.oam_discovery_complete);
    assert!(!ctx.channel_available);

    // 15s Zombie-O5 guard -> triggers EMAC soft-reset reregister
    ctx.epon_o5_since_ms = tr.now_ms;
    tr.now_ms += 16_000;
    let now = tr.now_ms;
    oam_periodic_with(&mut ctx, &mut tr, now);
    assert_eq!(tr.rereg_calls, 1);
}

#[test]
fn test_epon_oam_1g_churning_mac_only_and_vlan_modes() {
    let mut ctx = PonRuntimeState::default();
    let mut tr = MockOamTransport::new(20_000);
    ctx.cfg.pon_mode = ZTE_PON_MODE_EPON;
    ctx.cfg.epon_auth_mode = "mac".to_string();
    ctx.cfg.ctc_oui = [0x11, 0x11, 0x11];
    ctx.cfg.vendor_id = "ZTEG".to_string();
    ctx.cfg.equipment_id = "G100S-17N3".to_string();
    ctx.local_mac = [0x02, 0x27, 0x91, 0x00, 0x00, 0x01];
    ctx.oam_discovery_complete = true;
    ctx.oam_ctc_supported = true;
    ctx.oam_ctc_version = 0x21; // CTC 2.1 -> 38B ONU-SN

    // 1G-EPON Triple Churning -> 3-byte key
    let churn_req = [0x11, 0x11, 0x11, 0x09, 0x00, 0x01];
    oam_process_frame_with(&mut ctx, &mut tr, &build_olt_oam(0x0050, 0xfe, &churn_req));
    let tx = tr.pop_tx();
    assert_eq!((tx[21], tx[22], tx[23]), (0x09, 0x01, 0x00));
    assert_eq!(&tx[24..27], &ctx.oam_churning_key[..3]);
    assert_eq!(tr.churning_calls[0].key_len, 3);
    assert_eq!(ctx.oam_churning_cnt, 1);

    // MAC-only mode: LOID Auth Request declined with NAK desire=0x00; Auth Failure does NOT silence
    let auth_req = [0x11, 0x11, 0x11, 0x05, 0x01, 0x00, 0x01, 0x01];
    oam_process_frame_with(&mut ctx, &mut tr, &build_olt_oam(0x0050, 0xfe, &auth_req));
    let tx = tr.pop_tx();
    assert_eq!((tx[25], tx[26]), (0x02, 0x00));

    let ctrl_before = tr.ctrl_calls.len();
    let auth_fail = [0x11, 0x11, 0x11, 0x05, 0x04, 0x00, 0x01, 0x01];
    oam_process_frame_with(&mut ctx, &mut tr, &build_olt_oam(0x0050, 0xfe, &auth_fail));
    assert_eq!(tr.ctrl_calls.len(), ctrl_before); // no 60s silence in MAC-only mode

    // CTC 2.1 ONU-SN is 38 bytes (not 54)
    let get_sn = [0x11, 0x11, 0x11, 0x01, 0xc7, 0x00, 0x01, 0x00];
    oam_process_frame_with(&mut ctx, &mut tr, &build_olt_oam(0x0050, 0xfe, &get_sn));
    let tx = tr.pop_tx();
    assert_eq!(tx[25], 38);

    // Port VLAN Translation (mode=2) + Trunk (mode=4)
    let set_trans = [
        0x11, 0x11, 0x11, 0x03, 0xc7, 0x00, 0x21, 13,
        0x02, // translation
        0x81, 0x00, 0x00, 0x01, // default
        0x81, 0x00, 0x00, 0x64, // old VID 100
        0x81, 0x00, 0x00, 0xc8, // new VID 200
        0x00,
    ];
    oam_process_frame_with(&mut ctx, &mut tr, &build_olt_oam(0x0050, 0xfe, &set_trans));
    let _ = tr.pop_tx();
    assert_eq!(ctx.flows.len(), 1);
    assert_eq!((ctx.flows[0].uni_vid, ctx.flows[0].ani_vid, ctx.flows[0].vlan_act), (100, 200, 1));

    let set_trunk = [
        0x11, 0x11, 0x11, 0x03, 0xc7, 0x00, 0x21, 9,
        0x04, // trunk
        0x81, 0x00, 0x00, 0x01, // default
        0x81, 0x00, 0x01, 0x2c, // VID 300
        0x00,
    ];
    oam_process_frame_with(&mut ctx, &mut tr, &build_olt_oam(0x0050, 0xfe, &set_trunk));
    let _ = tr.pop_tx();
    assert_eq!(ctx.flows.len(), 2);
    assert_eq!((ctx.flows[1].uni_vid, ctx.flows[1].ani_vid, ctx.flows[1].vlan_act), (300, 300, 0));
}

// ============================================================================
// 4. ux3326s_fttr: CRC32, 10b/6b packing, DDM math, JSON, laser safety interlock
// ============================================================================

#[test]
fn test_ux3326s_fttr_math_ddm_and_laser_interlock() {
    // 1. IEEE CRC32 standard vector
    assert_eq!(crc32_ieee(b"123456789"), 0xcbf4_3926);

    // 2. 5,744-byte calibration blob CRC validation + tamper rejection
    let mut blob = vec![0u8; ZTE_FTTR_CALIB_FILE_SIZE];
    for (i, b) in blob[..ZTE_FTTR_CALIB_PAYLOAD_SIZE].iter_mut().enumerate() {
        *b = ((i * 37 + 13) & 0xff) as u8;
    }
    let calc = crc32_ieee(&blob[..ZTE_FTTR_CALIB_PAYLOAD_SIZE]);
    blob[5740..5744].copy_from_slice(&calc.to_le_bytes());
    let (s, c) = validate_calib_blob(&blob).expect("valid blob");
    assert_eq!(s, c);
    blob[100] ^= 0x01;
    assert_eq!(validate_calib_blob(&blob), Err(-EBADMSG));
    assert_eq!(validate_calib_blob(&blob[..100]), Err(-EINVAL));

    // 3. 10-bit packing bit-exact verification (84 -> 105B, 42 -> 53B)
    let mut src10 = vec![0u8; 84 * 2];
    for i in 0..84usize {
        let v = ((i * 11 + 0x155) & 0x3ff) as u16;
        src10[2 * i] = (v >> 8) as u8;
        src10[2 * i + 1] = (v & 0xff) as u8;
    }
    let dst105 = pack_10bit(&src10, 84);
    assert_eq!(dst105.len(), UX3326S_LEN_PAGE81);
    let dst53 = pack_10bit(&src10, 42);
    assert_eq!(dst53.len(), UX3326S_LEN_PAGE83);
    assert_eq!(dst53[52] & 0x0f, 0);
    for i in 0..84usize {
        let mut got = 0u32;
        for b in 0..10usize {
            let bp = i * 10 + b;
            let bit = ((dst105[bp / 8] >> (7 - (bp % 8))) & 1) as u32;
            got = (got << 1) | bit;
        }
        assert_eq!(got, ((i * 11 + 0x155) & 0x3ff) as u32);
    }

    // 4. 6-bit packing bit-exact verification (42 -> 32B, high byte ignored)
    let mut src6 = vec![0u8; 42 * 2];
    for i in 0..42usize {
        src6[2 * i] = 0xaa;
        src6[2 * i + 1] = ((i * 5 + 3) & 0x3f) as u8;
    }
    let dst32 = pack_6bit(&src6, 42);
    assert_eq!(dst32.len(), UX3326S_LEN_PAGE85);
    assert_eq!(dst32[31] & 0x0f, 0);
    for i in 0..42usize {
        let mut got = 0u32;
        for b in 0..6usize {
            let bp = i * 6 + b;
            let bit = ((dst32[bp / 8] >> (7 - (bp % 8))) & 1) as u32;
            got = (got << 1) | bit;
        }
        assert_eq!(got, ((i * 5 + 3) & 0x3f) as u32);
    }

    // 5. DDM decoding: uncalibrated POR guard vs calibrated SFF-8472 scaling
    let por_raw = [0x47, 0xc0, 0x89, 0x40, 0x00, 0x40, 0x00, 0x08, 0x02, 0x00];
    let cal_raw = [0x28, 0x80, 0x80, 0xe8, 0x18, 0x6a, 0x4e, 0x20, 0x00, 0x64];
    let mut bosa = Ux3326sState::default();
    assert!(!decode_ddm(&por_raw, false, &mut bosa));
    assert!(!bosa.valid_ddm);
    assert!(decode_ddm(&cal_raw, true, &mut bosa));
    assert!(bosa.valid_ddm);
    assert!((bosa.temp_c - 40.50).abs() < 0.01);
    assert!((bosa.vcc_v - 3.3000).abs() < 0.0005);
    assert!((bosa.tx_bias_ma - 12.50).abs() < 0.01);
    assert!((bosa.tx_power_dbm - 3.0103).abs() < 0.01);
    assert!((bosa.rx_power_dbm - (-20.00)).abs() < 0.01);

    // 6. Dual-register laser safety interlock verification + JSON parity
    let dir = make_temp_dir("fttr-laser");
    let ctrl_p = dir.join("fttr_ctrl");
    let status_p = dir.join("fttr_status");

    // Case A: hardware confirms tx_disable=1 -> interlock passes
    fs::write(
        &status_p,
        "ready=1 chip_id=0x201d0000 uid=00112233445566778899aabb\n\
         tx_disable=1 tx_disable_reg=0x00000001 fttr_ctrl_en=0\n\
         die_temp_raw=0x00000456\n",
    )
    .unwrap();
    assert_laser_tx_disable_paths(ctrl_p.to_str().unwrap(), status_p.to_str().unwrap())
        .expect("laser interlock passes when tx_disable=1 confirmed");
    assert_eq!(fs::read_to_string(&ctrl_p).unwrap(), "tx_disable=1\n");

    // Case B: hardware reports tx_disable=0 -> interlock MUST fail with -EACCES!
    fs::write(&status_p, "ready=1 chip_id=0x201d0000 tx_disable=0\n").unwrap();
    assert_eq!(
        assert_laser_tx_disable_paths(ctrl_p.to_str().unwrap(), status_p.to_str().unwrap()),
        Err(-EACCES)
    );

    // Case C: hardware omits tx_disable -> interlock MUST fail with -EACCES!
    fs::write(&status_p, "ready=1 chip_id=0x201d0000\n").unwrap();
    assert_eq!(
        assert_laser_tx_disable_paths(ctrl_p.to_str().unwrap(), status_p.to_str().unwrap()),
        Err(-EACCES)
    );

    // JSON formatting matches ux3326s_fttr.c self-test assertions
    let mut ft = FttrStatus::default();
    ft.present = true;
    ft.zx201 = parse_sysfs_file(status_p.to_str().unwrap()).unwrap();
    ft.bosa.present = true;
    ft.bosa.i2c_bus = 1;
    ft.bosa.i2c_addr = 0x60;
    ft.bosa.chip = UX3326S_CHIP_ID_MAGIC.to_string();
    ft.bosa.calib_status = "uncalibrated".to_string();
    ft.bosa.calib_part = "mtd3:parameter tags".to_string();
    decode_ddm(&por_raw, false, &mut ft.bosa);

    let json = format_json(&ft);
    assert!(json.contains("\"chip_id\":\"0x201d0000\""));
    assert!(json.contains("\"temp_c\":null"));
    assert!(json.contains("\"raw_ddm_hex\":\"47c08940004000080200\""));

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(target_os = "linux")]
#[test]
fn test_pon_shm_live_c_binary_interop() {
    use std::process::Command;

    let dir = make_temp_dir("c-interop");
    let shm_path = dir.join("interop.shm");
    let shm_str = shm_path.to_str().unwrap();

    // Locate original C zte_pon_shm.h relative to CARGO_MANIFEST_DIR
    let hdr_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .join("zte-pon-tools/src");
    assert!(hdr_dir.join("zte_pon_shm.h").exists(), "missing zte_pon_shm.h");

    // 1. Rust ShmWriter publishes a populated v4 SHM page
    let mut writer = ShmWriter::create(shm_str, true).expect("create shm");
    let mut stage = init_stage_shm(4321);
    stage.mono_ms = 777_000;
    stage.static_gen = 9;
    stage.drv_present = 1;
    stage.epon_fec_flags = ZTE_EPON_FEC_VALID | 0x03;
    stage.fttr_present = 1;
    stage.fttr_flags = ZTE_FTTR_SERDES_VALID | ZTE_FTTR_ENABLED | ZTE_FTTR_COUNTS_VALID;
    stage.fttr_onu_online = 2;
    stage.fttr_onu_total = 4;
    stage.npu_zx201_flags = ZTE_ZX201_SPI_LINKS | ZTE_ZX201_XMAC3_UP;
    stage.port_count = 6;
    copy_str_to_buf(&mut stage.ports[0].name, "pon");
    stage.ports[0].speed_mbps = 10_000;
    stage.vlan_count = 1;
    stage.vlans[0].vid = 1213;
    copy_str_to_buf(&mut stage.vlans[0].name, "pon.1213");
    stage.flow_count = 1;
    stage.flows[0].gem_id = 512;
    stage.l2br_slot_count = 1;
    stage.l2br_slots[0].active = 1;
    stage.l2br_slots[0].wire_vid = 41;
    copy_str_to_buf(&mut stage.l2br_slots[0].bridge, "br-iptv");
    push_optical_ddm_sample(
        &mut stage,
        &[0x28, 0x80, 0x80, 0xe8, 0x18, 0x6a, 0x4e, 0x20, 0x00, 0x64],
        0,
    );
    writer.publish(&mut stage);

    // 2. Compile and run C probe against real zte_pon_shm.h to read Rust SHM & write viewer heartbeat
    let c_src = dir.join("c_reader.c");
    let c_bin = dir.join("c_reader");
    fs::write(
        &c_src,
        r#"
#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include "zte_pon_shm.h"

int main(int argc, char **argv) {
    assert(argc == 2);
    assert(sizeof(struct zte_pon_shm) == 3224);
    int fd = open(argv[1], O_RDWR);
    assert(fd >= 0);
    volatile struct zte_pon_shm *shm = mmap(NULL, sizeof(*shm), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    assert(shm != MAP_FAILED);
    struct zte_pon_shm snap;
    assert(zte_pon_shm_read_snapshot(shm, &snap));
    assert(snap.magic == ZTE_PON_SHM_MAGIC);
    assert(snap.version == ZTE_PON_SHM_VERSION);
    assert(snap.static_gen == 9);
    assert(snap.pid == 4321);
    assert(snap.mono_ms == 777000ULL);
    assert(snap.epon_fec_flags == (ZTE_EPON_FEC_VALID | ZTE_EPON_FEC_RX | ZTE_EPON_FEC_TX));
    assert(snap.fttr_present == 1 && snap.fttr_onu_online == 2 && snap.fttr_onu_total == 4);
    assert(snap.npu_zx201_flags == (ZTE_ZX201_SPI_LINKS | ZTE_ZX201_XMAC3_UP));
    assert(snap.opt_valid_ddm == 1 && snap.opt_temp_x100 == 4050 && snap.opt_rx_dbm_x100 == -2000);
    assert(snap.opt_ring_count == 1 && snap.rx_dbm_ring[0] == -2000 && snap.rx_dbm_ring[1] == ZTE_PON_SHM_DBM_INVALID);
    assert(snap.port_count == 6 && strcmp(snap.ports[0].name, "pon") == 0 && snap.ports[0].speed_mbps == 10000);
    assert(snap.vlan_count == 1 && snap.vlans[0].vid == 1213 && strcmp(snap.vlans[0].name, "pon.1213") == 0);
    assert(snap.flow_count == 1 && snap.flows[0].gem_id == 512);
    assert(snap.l2br_slot_count == 1 && snap.l2br_slots[0].wire_vid == 41 && strcmp(snap.l2br_slots[0].bridge, "br-iptv") == 0);
    __atomic_store_n(&shm->last_viewer_ms, 987654321ULL, __ATOMIC_RELAXED);
    munmap((void *)shm, sizeof(*shm));
    close(fd);
    return 0;
}
"#,
    )
    .unwrap();

    let st = Command::new("cc")
        .args([
            "-std=c11",
            "-O2",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-I",
            hdr_dir.to_str().unwrap(),
            c_src.to_str().unwrap(),
            "-o",
            c_bin.to_str().unwrap(),
        ])
        .status()
        .expect("compile C SHM reader");
    assert!(st.success(), "C SHM reader failed to compile");

    let run_st = Command::new(&c_bin)
        .arg(shm_str)
        .status()
        .expect("run C SHM reader");
    assert!(run_st.success(), "C SHM reader failed binary parity assertions");

    // 3. Rust sees C's atomic viewer heartbeat and preserves it across publish!
    assert_eq!(writer.load_viewer_ms(), 987_654_321);
    stage.mono_ms = 779_000;
    writer.publish(&mut stage);
    assert_eq!(writer.load_viewer_ms(), 987_654_321);

    drop(writer);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn factory_device_id_never_reaches_pon_config() {
    for invalid in [
        "TEST123456789ABCD", // 17-character DeviceID suffix
        "TEST0000000G",
        "TEST0000000",
        "TEST12345678:1234",
        "0x5445535412345678",
        "TEST1234 5678",
        "TEST12345678\u{1}",
        "TEST12345678\0TAIL",
    ] {
        let mut buf = b"TAGH0201".to_vec();
        buf.resize(20, 0);
        push_tlv(&mut buf, 512, invalid.as_bytes());
        let fac = parse_paramtag_buf(&buf).unwrap();
        assert!(fac.invalid_sn);
        assert!(fac.sn.is_empty());
        let cache = format_factory_cache(&fac);
        assert!(!cache.contains(invalid));
        let parsed = parse_factory_cache_str(&cache).unwrap();
        assert!(parsed.invalid_sn);
        let mut cfg = UciCfg::default();
        finalize_uci_cfg(&mut cfg, Some(&parsed), None, |_| false);
        assert!(cfg.sn.is_empty());
        // Old cache entries must be guarded even when the tag parser was bypassed.
        let stale = parse_factory_cache_str(&format!("factory_sn={invalid}\n")).unwrap();
        assert!(stale.sn.is_empty());
        let mut unsanitized = stale;
        unsanitized.sn = invalid.into();
        finalize_uci_cfg(&mut cfg, Some(&unsanitized), None, |_| false);
        assert!(cfg.sn.is_empty());

        parse_uci_text(
            "config pon 'main'\n option serial_number 'TEST11223344'\n",
            &mut cfg,
            false,
        );
        finalize_uci_cfg(&mut cfg, Some(&fac), None, |_| false);
        assert_eq!(cfg.sn, "TEST11223344");
        assert_eq!(cfg.sn_bytes, *b"TEST\x11\x22\x33\x44");
    }
}

#[test]
fn factory_exact_tag_priority_and_split_serial_fallback() {
    for (raw, expected) in [
        ("TEST123456789ABCD", "MOCK89abcdef"),
        ("TEST12345678", "TEST12345678"),
        ("5445535412345678", "5445535412345678"),
    ] {
        let mut buf = b"TAGH0201".to_vec();
        buf.resize(20, 0);
        push_tlv(&mut buf, 512, raw.as_bytes());
        push_tlv(&mut buf, 2176, b"MOCK");
        push_tlv(&mut buf, 2177, b"89abcdef");
        let fac = parse_paramtag_buf(&buf).unwrap();
        assert!(!fac.invalid_sn);
        let mut cfg = UciCfg::default();
        finalize_uci_cfg(&mut cfg, Some(&fac), None, |_| false);
        assert_eq!(cfg.sn, expected);
        assert_eq!(cfg.sn_bytes, parse_sn_8b(expected).unwrap());
    }
    for (vendor, tail) in [
        ("MOCKX", "12345678"),
        ("MOCK", "123456789"),
        ("MOCK", "1234567X"),
        ("MOCK", "1234 5678"),
        ("RCOM", "12345678"),
        ("MOCK", "00000000"),
    ] {
        let mut buf = b"TAGH0201".to_vec();
        buf.resize(20, 0);
        push_tlv(&mut buf, 512, b"TEST123456789ABCD");
        push_tlv(&mut buf, 2176, vendor.as_bytes());
        push_tlv(&mut buf, 2177, tail.as_bytes());
        assert!(parse_paramtag_buf(&buf).unwrap().sn.is_empty());
    }
}
