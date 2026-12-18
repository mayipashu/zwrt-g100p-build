// SPDX-License-Identifier: GPL-2.0-only
//! Comprehensive unit & wire-level protocol tests for `zte-pon-omci`.

use crate::calib_bin::{gn28l95_count_a2_writes, gn28l96_count_a2_writes};
use crate::ctx::{EnhPskSrc, EnhRowMode, FactoryInfo, PondCtx, UciCfg};
use zte_pon_core::crypto::{aes128_cmac, aes128_encrypt, bytes_to_hex, hex_to_bytes, hmac_sha256, sha256};
use zte_pon_core::epon_oam;
use zte_pon_core::pon_shm::{sample_conntrack_text, ShmEngine};
use zte_pon_core::types::{mode_from_str, mode_to_str, parse_mac_str, parse_sn_8b};
use zte_pon_core::uci_cfg::{load_uci_cfg, parse_paramtag_buf};
use zte_pon_core::ux3326s_fttr::{
    self as fttr, crc32_ieee, decode_ddm, pack_10bit, pack_6bit, validate_calib_blob, FttrStatus,
    Ux3326sState as FttrUx3326sState, ZTE_FTTR_CALIB_FILE_SIZE, ZTE_FTTR_CALIB_PAYLOAD_SIZE,
};
use crate::omci_flow::{
    build_datapath, format_datapath_json, format_events_json, format_status_json,
    resolve_flows_with_subif_check,
};
use crate::omci_mib::{
    self,
    specs::{
        OMCI_ACT_ACTIVATE_SW, OMCI_ACT_COMMIT_SW, OMCI_ACT_CREATE, OMCI_ACT_DELETE,
        OMCI_ACT_DL_SECTION, OMCI_ACT_END_SW_DL, OMCI_ACT_GET, OMCI_ACT_GET_ALL_ALARMS,
        OMCI_ACT_GET_ALL_ALARMS_NEXT, OMCI_ACT_GET_NEXT, OMCI_ACT_MIB_RESET, OMCI_ACT_MIB_UPLOAD,
        OMCI_ACT_MIB_UPLOAD_NEXT, OMCI_ACT_REBOOT, OMCI_ACT_SET, OMCI_ACT_START_SW_DL,
        OMCI_ACT_SYNC_TIME, OMCI_ACT_TEST, OMCI_ACT_TEST_RESULT, OMCI_RES_SUCCESS,
    },
};
use crate::os_ffi::{close, pipe, read, set_nonblock_cloexec, unlink_path};
use crate::ponctl::format::{
    format_config_json, format_epon_json, format_l2br_json, format_lan_ports_mask,
    format_omci_cap_json, format_status_json as format_ponctl_status_json, mac_add_offset,
    parse_lan_index, NetdevStat, OpticalTelemetry, StatusInputs, SysfsExtra,
};
use crate::ponctl::io::query_pond_ipc;
use crate::pond::ipc::{
    dispatch_ipc_command, handle_ipc_accept, open_ipc_server, run_pondctl_request, PondIpcClient,
};
use std::fs;
use std::path::PathBuf;
use std::thread;
use zte_sys::uapi_pon::{
    zte_pon_epon_info, zte_pon_info, zte_pon_l2br_status, zte_pon_omci_cap,
    ZTE_PON_MODE_10GEPON_SYM, ZTE_PON_MODE_XGPON, ZTE_PON_OMCI_MAX_PDU, ZTE_PON_VLAN_PASS,
    ZTE_PON_VLAN_PUSH_ANI, ZTE_PON_VLAN_TRANSLATE, ZTE_PON_VLAN_UNTAGGED,
};
use zte_sys::uapi_shm::{shm_read_snapshot, zte_pon_shm, ZTE_EPON_FEC_RX, ZTE_EPON_FEC_VALID};

/* --- Helper to build baseline 48B or extended OMCI request PDUs --- */
fn make_omci_req(
    tci: u16,
    action: u8,
    dev_id: u8,
    class_id: u16,
    entity_id: u16,
    payload: &[u8],
) -> Vec<u8> {
    if dev_id == 0x0b {
        let mut pdu = vec![0u8; 10 + payload.len() + 4];
        pdu[0..2].copy_from_slice(&tci.to_be_bytes());
        pdu[2] = 0x40 | (action & 0x1f);
        pdu[3] = 0x0b;
        pdu[4..6].copy_from_slice(&class_id.to_be_bytes());
        pdu[6..8].copy_from_slice(&entity_id.to_be_bytes());
        pdu[8..10].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        pdu[10..10 + payload.len()].copy_from_slice(payload);
        pdu
    } else {
        let mut pdu = vec![0u8; 48];
        pdu[0..2].copy_from_slice(&tci.to_be_bytes());
        pdu[2] = 0x40 | (action & 0x1f);
        pdu[3] = 0x0a;
        pdu[4..6].copy_from_slice(&class_id.to_be_bytes());
        pdu[6..8].copy_from_slice(&entity_id.to_be_bytes());
        let cp = payload.len().min(32);
        pdu[8..8 + cp].copy_from_slice(&payload[..cp]);
        pdu[43] = 0x28;
        pdu
    }
}

fn send_omci(
    ctx: &mut PondCtx,
    tci: u16,
    action: u8,
    dev_id: u8,
    class_id: u16,
    entity_id: u16,
    payload: &[u8],
) -> Vec<u8> {
    let req = make_omci_req(tci, action, dev_id, class_id, entity_id, payload);
    let mut tx = vec![0u8; ZTE_PON_OMCI_MAX_PDU];
    let n = omci_mib::handle_pdu(ctx, &req, &mut tx).expect("handle_pdu should succeed");
    tx.truncate(n);
    tx
}

fn new_test_ctx() -> Box<PondCtx> {
    let mut ctx = PondCtx::new_boxed();
    ctx.log_to_stderr = false;
    ctx.cfg.pon_mode = ZTE_PON_MODE_XGPON;
    ctx.cfg.sn = String::from("ZTEG12345678");
    ctx.cfg.sn_bytes = parse_sn_8b(&ctx.cfg.sn).unwrap();
    ctx.cfg.vendor_id = String::from("ZTEG");
    ctx.cfg.loid = String::from("TESTLOID01");
    ctx.cfg.loid_passwd = String::from("SECRET99");
    ctx.cfg.enh_sec_enable = true;
    ctx.cfg.enh_row_mode = EnhRowMode::Auto;
    ctx.cfg.enh_psk_src = EnhPskSrc::SnSn;
    ctx.last_onu_state = 5;
    ctx.channel_available = true;
    omci_mib::mib_reset(&mut ctx);
    ctx
}

fn temp_test_path(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("zte_pon_omci_test_{}_{tag}", std::process::id()));
    p
}

#[test]
fn test_crypto_known_answer_vectors() {
    /* IEEE CRC32 standard check value */
    assert_eq!(crc32_ieee(b"123456789"), 0xcbf4_3926);

    /* NIST FIPS 197 AES-128 ECB test vector */
    let key = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
        0x0e, 0x0f,
    ];
    let pt = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
        0xee, 0xff,
    ];
    let expected_ct = [
        0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
        0xc5, 0x5a,
    ];
    assert_eq!(aes128_encrypt(&key, &pt), expected_ct);

    /* RFC 4493 AES-CMAC-128 Example 1 (empty message) & Example 2 (16B message) */
    let cmac_key = [
        0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
        0x4f, 0x3c,
    ];
    let exp_empty = [
        0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28, 0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75,
        0x67, 0x46,
    ];
    assert_eq!(aes128_cmac(&cmac_key, &[]), exp_empty);

    let msg16 = [
        0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
        0x17, 0x2a,
    ];
    let exp_16 = [
        0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44, 0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a,
        0x28, 0x7c,
    ];
    assert_eq!(aes128_cmac(&cmac_key, &msg16), exp_16);

    /* FIPS 180-4 SHA-256("abc") */
    let h = sha256(b"abc");
    assert_eq!(
        bytes_to_hex(&h, false),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    /* RFC 4231 HMAC-SHA-256 Test Case 2 ("Jefe" / "what do ya want for nothing?") */
    let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
    assert_eq!(
        bytes_to_hex(&mac, false),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );
}

#[test]
fn test_omci_baseline_extended_mib_upload_swdl_test_loid_and_alarm_loss() {
    let mut ctx = new_test_ctx();

    /* 1. Malformed short PDU increments parse_errors */
    let mut tx = [0u8; 64];
    assert!(omci_mib::handle_pdu(&mut ctx, &[1, 2, 3], &mut tx).is_err());
    assert_eq!(ctx.parse_errors, 1);

    /* 2. MIB Reset (baseline 0x0a) */
    let resp = send_omci(&mut ctx, 0x0001, OMCI_ACT_MIB_RESET, 0x0a, 2, 0, &[]);
    assert_eq!(resp.len(), 44);
    assert_eq!(resp[2], 0x20 | OMCI_ACT_MIB_RESET);
    assert_eq!(resp[8], OMCI_RES_SUCCESS);

    /* 3. MIB Upload + MIB Upload Next */
    let up = send_omci(&mut ctx, 0x0002, OMCI_ACT_MIB_UPLOAD, 0x0a, 2, 0, &[]);
    let total_cmds = u16::from_be_bytes([up[8], up[9]]);
    assert!(total_cmds >= 10, "expected >=10 upload records, got {total_cmds}");

    let mut saw_me256 = false;
    let mut saw_me65530 = false;
    for seq in 0..total_cmds {
        let nxt = send_omci(
            &mut ctx,
            0x0010 + seq,
            OMCI_ACT_MIB_UPLOAD_NEXT,
            0x0a,
            2,
            0,
            &seq.to_be_bytes(),
        );
        let cid = u16::from_be_bytes([nxt[8], nxt[9]]);
        if cid == 256 {
            saw_me256 = true;
        }
        if cid == 65530 {
            saw_me65530 = true;
        }
    }
    assert!(saw_me256 && saw_me65530);

    /* 4. Extended OMCI (0x0b) Get on ME 256 (attr 10 = LOID, attr 11 = Password) */
    let mask_loid = (1u16 << (16 - 10)) | (1u16 << (16 - 11));
    let ext_resp = send_omci(
        &mut ctx,
        0x0100,
        OMCI_ACT_GET,
        0x0b,
        256,
        0,
        &mask_loid.to_be_bytes(),
    );
    assert_eq!(ext_resp[3], 0x0b);
    assert_eq!(ext_resp[10], OMCI_RES_SUCCESS);
    let body_len = u16::from_be_bytes([ext_resp[8], ext_resp[9]]) as usize;
    assert_eq!(ext_resp.len(), 10 + body_len);
    assert_eq!(&ext_resp[13..23], b"TESTLOID01");

    /* 5. LOID authentication via ME 240, ME 65305, and ME 65530 */
    for &(cid, st) in &[(240u16, 1u8), (65305u16, 2u8), (65530u16, 1u8)] {
        let mask_auth = 1u16 << (16 - 4);
        let payload = [mask_auth.to_be_bytes()[0], mask_auth.to_be_bytes()[1], st];
        let r = send_omci(&mut ctx, 0x0120, OMCI_ACT_SET, 0x0a, cid, 0, &payload);
        assert_eq!(r[8], OMCI_RES_SUCCESS);
        assert_eq!(ctx.auth_status, st as i32);
        assert!(ctx.auth_status_dirty);
        ctx.auth_status_dirty = false;
    }

    /* 6. Optical alarm_loss reporting via GetAllAlarms / GetAllAlarmsNext */
    omci_mib::set_alarm_loss(&mut ctx, true);
    assert!(ctx.alarm_loss);
    let alm = send_omci(&mut ctx, 0x0130, OMCI_ACT_GET_ALL_ALARMS, 0x0a, 2, 0, &[0]);
    assert_eq!(u16::from_be_bytes([alm[8], alm[9]]), 1);
    let alm_next = send_omci(
        &mut ctx,
        0x0131,
        OMCI_ACT_GET_ALL_ALARMS_NEXT,
        0x0a,
        2,
        0,
        &0u16.to_be_bytes(),
    );
    assert_eq!(u16::from_be_bytes([alm_next[8], alm_next[9]]), 263); // ANI-G
    assert_eq!(u16::from_be_bytes([alm_next[10], alm_next[11]]), 0x8001);
    assert_eq!(alm_next[12], 0x90);
    assert!(format_status_json(&ctx).contains("\"alarm_loss\":true"));

    omci_mib::set_alarm_loss(&mut ctx, false);
    let alm0 = send_omci(&mut ctx, 0x0132, OMCI_ACT_GET_ALL_ALARMS, 0x0a, 2, 0, &[0]);
    assert_eq!(u16::from_be_bytes([alm0[8], alm0[9]]), 0);
    assert!(format_status_json(&ctx).contains("\"alarm_loss\":false"));

    /* 7. Test action: ANI-G 0x07 queues 15B DDM TLV TestResult */
    let tresp = send_omci(&mut ctx, 0x0140, OMCI_ACT_TEST, 0x0a, 263, 0x8001, &[0x07]);
    assert_eq!(tresp[8], OMCI_RES_SUCCESS);
    let mut tr_pdu = [0u8; 64];
    let tr_len = omci_mib::pop_test_result_pdu(&mut ctx, &mut tr_pdu);
    assert_eq!(tr_len, 44);
    assert_eq!(tr_pdu[2], OMCI_ACT_TEST_RESULT);
    assert_eq!(tr_pdu[8], 0x01); // Vcc TLV type
    assert_eq!(tr_pdu[11], 0x03); // RX optical power TLV type
    assert_eq!(tr_pdu[14], 0x05); // TX optical power TLV type
    assert_eq!(tr_pdu[17], 0x09); // Laser bias TLV type
    assert_eq!(tr_pdu[20], 0x0c); // Temperature TLV type

    /* 8. SyncTime, SW Download lifecycle, Reboot */
    let st = send_omci(&mut ctx, 0x0150, OMCI_ACT_SYNC_TIME, 0x0a, 256, 0, &[0; 7]);
    assert_eq!(st[8], OMCI_RES_SUCCESS);

    let sw_start = send_omci(
        &mut ctx,
        0x0151,
        OMCI_ACT_START_SW_DL,
        0x0a,
        7,
        1,
        &[0x00, 0x01, 0x00, 0x00, 15],
    );
    assert_eq!(sw_start[8], OMCI_RES_SUCCESS);
    assert_eq!(sw_start[9], 15);
    assert!(ctx.sw_dl_active);

    let sw_sec = send_omci(&mut ctx, 0x0152, OMCI_ACT_DL_SECTION, 0x0a, 7, 1, &[0; 31]);
    assert_eq!(sw_sec[8], OMCI_RES_SUCCESS);
    let sw_end = send_omci(&mut ctx, 0x0153, OMCI_ACT_END_SW_DL, 0x0a, 7, 1, &[0; 8]);
    assert_eq!(sw_end[8], OMCI_RES_SUCCESS);
    assert!(!ctx.sw_dl_active);
    let sw_act = send_omci(&mut ctx, 0x0154, OMCI_ACT_ACTIVATE_SW, 0x0a, 7, 1, &[0]);
    assert_eq!(sw_act[8], OMCI_RES_SUCCESS);
    let sw_com = send_omci(&mut ctx, 0x0155, OMCI_ACT_COMMIT_SW, 0x0a, 7, 1, &[]);
    assert_eq!(sw_com[8], OMCI_RES_SUCCESS);

    let me7_1 = omci_mib::find_me_const(&ctx, 7, 1).unwrap();
    assert_eq!(me7_1.attrs[2].val[0], 1); // is_committed
    assert_eq!(me7_1.attrs[3].val[0], 1); // is_active
    assert_eq!(me7_1.attrs[4].val[0], 1); // is_valid

    let rb = send_omci(&mut ctx, 0x0156, OMCI_ACT_REBOOT, 0x0a, 256, 0, &[0]);
    assert_eq!(rb[8], OMCI_RES_SUCCESS);
}

#[test]
fn test_me332_enhanced_security_step1_and_step2_cmac_and_hmac() {
    for &mode in &[EnhRowMode::Zte17, EnhRowMode::Itu16, EnhRowMode::ItuHmacSha256] {
        let mut ctx = new_test_ctx();
        ctx.cfg.enh_row_mode = mode;
        omci_mib::mib_reset(&mut ctx);

        let is_hmac = mode == EnhRowMode::ItuHmacSha256;
        let is_zte17 = mode == EnhRowMode::Zte17;

        /* 1. Set Attr 1 (OLT crypto cap = AES-CMAC-128 or HMAC-SHA-256) */
        let mut a1_payload = vec![0x80, 0x00]; // attr 1 mask
        let mut cap_vec = [0u8; 16];
        if is_hmac {
            cap_vec[0] = 0x40;
        } else {
            cap_vec[0] = 0x80;
        }
        a1_payload.extend_from_slice(&cap_vec);
        let r1 = send_omci(&mut ctx, 0x0200, OMCI_ACT_SET, 0x0a, 332, 0, &a1_payload);
        assert_eq!(r1[8], OMCI_RES_SUCCESS);

        /* 2. Write OLT random challenge table (Attr 2, 16B challenge) */
        let olt_chal: [u8; 16] = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff, 0x01,
        ];
        let mut a2_payload = vec![0x40, 0x00]; // attr 2 mask
        a2_payload.push(0x01); // row 1
        a2_payload.extend_from_slice(&olt_chal);
        let r2 = send_omci(&mut ctx, 0x0201, OMCI_ACT_SET, 0x0a, 332, 0, &a2_payload);
        assert_eq!(r2[8], OMCI_RES_SUCCESS);

        /* 3. Set Attr 3 = 1 (OLT challenge complete -> triggers Step 1) */
        let a3_payload = [0x20, 0x00, 0x01];
        let r3 = send_omci(&mut ctx, 0x0202, OMCI_ACT_SET, 0x0a, 332, 0, &a3_payload);
        assert_eq!(r3[8], OMCI_RES_SUCCESS);
        assert_eq!(ctx.esc_auth_state, if is_hmac { 2 } else { 0 });

        /* Read ONU random challenge via Get + GetNext on Attr 5 (always 16B row) */
        let g5 = send_omci(&mut ctx, 0x0203, OMCI_ACT_GET, 0x0a, 332, 0, &[0x08, 0x00]);
        assert_eq!(g5[8], OMCI_RES_SUCCESS);
        let n5 = send_omci(
            &mut ctx,
            0x0204,
            OMCI_ACT_GET_NEXT,
            0x0a,
            332,
            0,
            &[0x08, 0x00, 0x00, 0x00],
        );
        assert_eq!(n5[8], OMCI_RES_SUCCESS);
        let onu_chal = &n5[11..27];
        assert_eq!(onu_chal.len(), 16);

        /* Compute expected OLT auth result per ITU-T G.987.3 §15.4.1:
         * MAC(PSK, crypto_id || onu_chal || olt_row(17B if Zte17 else 16B) || sn_bytes) */
        let mut psk = [0u8; 16];
        psk[..8].copy_from_slice(&ctx.cfg.sn_bytes);
        psk[8..16].copy_from_slice(&ctx.cfg.sn_bytes);
        let mut msg = Vec::with_capacity(42);
        msg.push(if is_hmac { 0x02 } else { 0x01 });
        msg.extend_from_slice(onu_chal);
        if is_zte17 {
            msg.push(0x01); // 1B row_num included in ZTE17 mode
        }
        msg.extend_from_slice(&olt_chal);
        msg.extend_from_slice(&ctx.cfg.sn_bytes);
        let olt_result: Vec<u8> = if is_hmac {
            hmac_sha256(&psk, &msg).to_vec()
        } else {
            aes128_cmac(&psk, &msg).to_vec()
        };

        /* 4. Push OLT auth result rows to Attr 7 (16B chunks) */
        for (i, chunk) in olt_result.chunks(16).enumerate() {
            let mut a7_payload = vec![0x02, 0x00]; // attr 7 mask
            a7_payload.push((i + 1) as u8);
            a7_payload.extend_from_slice(chunk);
            let r7 = send_omci(
                &mut ctx,
                0x0210 + i as u16,
                OMCI_ACT_SET,
                0x0a,
                332,
                0,
                &a7_payload,
            );
            assert_eq!(r7[8], OMCI_RES_SUCCESS);
        }

        /* 5. Set Attr 8 = 1 (OLT result complete -> triggers Step 2 mutual auth + MSK) */
        let a8_payload = [0x01, 0x00, 0x01];
        let r8 = send_omci(&mut ctx, 0x0220, OMCI_ACT_SET, 0x0a, 332, 0, &a8_payload);
        assert_eq!(r8[8], OMCI_RES_SUCCESS);
        assert_eq!(ctx.esc_auth_state, 3, "Step 2 failed for mode {mode:?}");
        assert!(ctx.esc_msk_active);
        assert!(ctx.esc_pending_msk_push);
        assert_ne!(ctx.esc_pending_msk, [0u8; 16]);
        assert_ne!(ctx.esc_msk_name, [0u8; 16]);
    }
}

#[test]
fn test_omci_flow_evtocd_bridge_mapper_and_multicast_extraction() {
    let mut ctx = new_test_ctx();

    /* 1. Set T-CONT (ME 262, eid 0x8001) Alloc-ID = 1024 */
    let r = send_omci(
        &mut ctx,
        0x0300,
        OMCI_ACT_SET,
        0x0a,
        262,
        0x8001,
        &[0x80, 0x00, 0x04, 0x00],
    );
    assert_eq!(r[8], OMCI_RES_SUCCESS);

    /* 2. Create GEM Port Network CTP (ME 268, eid 1) -> gem=1025, tcont=0x8001, dir=3 (bidir), AES-US=1 */
    let mut ctp_pl = vec![0u8; 14];
    ctp_pl[0..2].copy_from_slice(&1025u16.to_be_bytes()); // attr 1: port_id
    ctp_pl[2..4].copy_from_slice(&0x8001u16.to_be_bytes()); // attr 2: tcont_ptr
    ctp_pl[4] = 3; // attr 3: bidir
    ctp_pl[13] = 1; // attr 10: encryption_key_ring = 1 (AES US)
    assert_eq!(
        send_omci(&mut ctx, 0x0301, OMCI_ACT_CREATE, 0x0a, 268, 1, &ctp_pl)[8],
        OMCI_RES_SUCCESS
    );

    /* 3. Create GEM IWTP (ME 266, eid 10) -> ctp_ptr=1 */
    let mut iwtp_pl = vec![0u8; 12];
    iwtp_pl[0..2].copy_from_slice(&1u16.to_be_bytes());
    assert_eq!(
        send_omci(&mut ctx, 0x0302, OMCI_ACT_CREATE, 0x0a, 266, 10, &iwtp_pl)[8],
        OMCI_RES_SUCCESS
    );

    /* 4. Create 802.1p Mapper (ME 130, eid 20) -> pbits 0..7 all point to IWTP 10 */
    let mut map_pl = vec![0u8; 20];
    map_pl[0..2].copy_from_slice(&0xffffu16.to_be_bytes()); // tp_ptr
    for p in 0..8 {
        map_pl[2 + p * 2..4 + p * 2].copy_from_slice(&10u16.to_be_bytes());
    }
    assert_eq!(
        send_omci(&mut ctx, 0x0303, OMCI_ACT_CREATE, 0x0a, 130, 20, &map_pl)[8],
        OMCI_RES_SUCCESS
    );

    /* 5. Create MAC Bridge (ME 45, eid 1) + UNI BP (ME 47, eid 1, VEIP 0x0601) + ANI BP (ME 47, eid 2, Mapper 20) */
    assert_eq!(
        send_omci(&mut ctx, 0x0304, OMCI_ACT_CREATE, 0x0a, 45, 1, &[0; 12])[8],
        OMCI_RES_SUCCESS
    );
    let mut bp_uni = vec![0u8; 10];
    bp_uni[0..2].copy_from_slice(&1u16.to_be_bytes()); // bridge_id=1
    bp_uni[2] = 1; // port_num
    bp_uni[3] = 11; // tp_type = VEIP
    bp_uni[4..6].copy_from_slice(&0x0601u16.to_be_bytes());
    assert_eq!(
        send_omci(&mut ctx, 0x0305, OMCI_ACT_CREATE, 0x0a, 47, 1, &bp_uni)[8],
        OMCI_RES_SUCCESS
    );
    let mut bp_ani = vec![0u8; 10];
    bp_ani[0..2].copy_from_slice(&1u16.to_be_bytes()); // bridge_id=1
    bp_ani[2] = 2; // port_num
    bp_ani[3] = 3; // tp_type = 802.1p Mapper
    bp_ani[4..6].copy_from_slice(&20u16.to_be_bytes());
    assert_eq!(
        send_omci(&mut ctx, 0x0306, OMCI_ACT_CREATE, 0x0a, 47, 2, &bp_ani)[8],
        OMCI_RES_SUCCESS
    );

    /* 6. Create ME 84 VLAN Filter on ANI BP (eid 2) allowing VID 41 and VID 45 */
    let mut vf_pl = vec![0u8; 26];
    vf_pl[0..2].copy_from_slice(&41u16.to_be_bytes());
    vf_pl[2..4].copy_from_slice(&45u16.to_be_bytes());
    vf_pl[24] = 0x10; // forward op
    vf_pl[25] = 2; // 2 entries
    assert_eq!(
        send_omci(&mut ctx, 0x0307, OMCI_ACT_CREATE, 0x0a, 84, 2, &vf_pl)[8],
        OMCI_RES_SUCCESS
    );

    /* 7. Create ME 171 EVTOCD (eid 1) associated with VEIP 0x0601 (assoc_type=10) */
    let ev_create = [10u8, 0x06, 0x01];
    assert_eq!(
        send_omci(&mut ctx, 0x0308, OMCI_ACT_CREATE, 0x0a, 171, 1, &ev_create)[8],
        OMCI_RES_SUCCESS
    );

    /* EVTOCD Rule A: Untagged UNI -> Push VID 41 */
    let w0_a: u32 = 15 << 28; // flt_out_prio=15
    let w1_a: u32 = 15 << 28; // flt_in_prio=15
    let w2_a: u32 = 15 << 16; // rm_tags=0, trt_out_prio=15
    let w3_a: u32 = (0 << 16) | (41 << 3); // trt_in_prio=0, trt_in_vid=41
    let mut set_a = vec![0x04, 0x00]; // attr 6 mask
    set_a.extend_from_slice(&w0_a.to_be_bytes());
    set_a.extend_from_slice(&w1_a.to_be_bytes());
    set_a.extend_from_slice(&w2_a.to_be_bytes());
    set_a.extend_from_slice(&w3_a.to_be_bytes());
    assert_eq!(
        send_omci(&mut ctx, 0x0309, OMCI_ACT_SET, 0x0a, 171, 1, &set_a)[8],
        OMCI_RES_SUCCESS
    );

    /* EVTOCD Rule B: Single-tagged UNI VID 100 -> Translate to ANI VID 45 */
    let w0_b: u32 = 15 << 28;
    let w1_b: u32 = (8 << 28) | (100 << 15); // flt_in_prio=8 (any), flt_in_vid=100
    let w2_b: u32 = (1 << 30) | (15 << 16); // rm_tags=1, trt_out_prio=15
    let w3_b: u32 = (8 << 16) | (45 << 3); // trt_in_prio=8 (copy), trt_in_vid=45
    let mut set_b = vec![0x04, 0x00];
    set_b.extend_from_slice(&w0_b.to_be_bytes());
    set_b.extend_from_slice(&w1_b.to_be_bytes());
    set_b.extend_from_slice(&w2_b.to_be_bytes());
    set_b.extend_from_slice(&w3_b.to_be_bytes());
    assert_eq!(
        send_omci(&mut ctx, 0x030a, OMCI_ACT_SET, 0x0a, 171, 1, &set_b)[8],
        OMCI_RES_SUCCESS
    );

    /* EVTOCD Rule C: Discard rule (rm_tags=3) — must be ignored */
    let mut set_c = vec![0x04, 0x00];
    set_c.extend_from_slice(&(15u32 << 28).to_be_bytes());
    set_c.extend_from_slice(&((8u32 << 28) | (99u32 << 15)).to_be_bytes());
    set_c.extend_from_slice(&(3u32 << 30).to_be_bytes());
    set_c.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(
        send_omci(&mut ctx, 0x030b, OMCI_ACT_SET, 0x0a, 171, 1, &set_c)[8],
        OMCI_RES_SUCCESS
    );

    /* 8. Multicast GEM (ME 268 eid 2 gem=4095 dir=2 + ME 281 eid 30 + ME 309 eid 1 ACL MVLAN 50 -> dn_vid 85) */
    let mut mc_ctp = vec![0u8; 14];
    mc_ctp[0..2].copy_from_slice(&4095u16.to_be_bytes());
    mc_ctp[4] = 2; // DS only
    assert_eq!(
        send_omci(&mut ctx, 0x030c, OMCI_ACT_CREATE, 0x0a, 268, 2, &mc_ctp)[8],
        OMCI_RES_SUCCESS
    );
    let mut mc_iwtp = vec![0u8; 10];
    mc_iwtp[0..2].copy_from_slice(&2u16.to_be_bytes());
    assert_eq!(
        send_omci(&mut ctx, 0x030d, OMCI_ACT_CREATE, 0x0a, 281, 30, &mc_iwtp)[8],
        OMCI_RES_SUCCESS
    );
    assert_eq!(
        send_omci(&mut ctx, 0x030e, OMCI_ACT_CREATE, 0x0a, 309, 1, &[0; 12])[8],
        OMCI_RES_SUCCESS
    );
    /* ME 309 Attr 16 (dn_tag_ctrl=3 replace with VID 85) */
    let attr16_set = [0x00, 0x01, 3u8, 0x00, 85u8];
    assert_eq!(
        send_omci(&mut ctx, 0x030f, OMCI_ACT_SET, 0x0a, 309, 1, &attr16_set)[8],
        OMCI_RES_SUCCESS
    );
    /* ME 309 Attr 7 Dynamic ACL row: ctrl=1 (write), row_part=0, gem=4095, mvlan=50 */
    let mut acl_row = vec![0x02, 0x00]; // attr 7 mask
    let mut row24 = [0u8; 24];
    row24[0] = 0x40; // ctrl=1 (bits 7:6), row_part=0
    row24[1] = 0x01; // key
    row24[2..4].copy_from_slice(&4095u16.to_be_bytes());
    row24[4..6].copy_from_slice(&50u16.to_be_bytes());
    acl_row.extend_from_slice(&row24);
    assert_eq!(
        send_omci(&mut ctx, 0x0310, OMCI_ACT_SET, 0x0a, 309, 1, &acl_row)[8],
        OMCI_RES_SUCCESS
    );

    /* Resolve with no subif -> translate 100->45 (sorted first by ME 171 key) + untagged push VID 41 + MC translate 50->85 */
    resolve_flows_with_subif_check(&mut ctx, |_, _| false);
    assert_eq!(ctx.flows.len(), 3);
    assert!(ctx.service_ready);
    assert_eq!(ctx.active_alloc_id, 1024);
    assert_eq!(ctx.active_gem_id, 1025);

    let f_trans = ctx.flows[..3].iter().find(|f| f.ani_vid == 45).unwrap();
    assert_eq!(f_trans.alloc_id, 1024);
    assert_eq!(f_trans.gem_id, 1025);
    assert_eq!(f_trans.uni_vid, 100);
    assert_eq!(f_trans.vlan_act, ZTE_PON_VLAN_TRANSLATE);
    assert_eq!(f_trans.aes_enable, 1);

    let f_push = ctx.flows[..3].iter().find(|f| f.ani_vid == 41).unwrap();
    assert_eq!(f_push.alloc_id, 1024);
    assert_eq!(f_push.gem_id, 1025);
    assert_eq!(f_push.uni_vid, ZTE_PON_VLAN_UNTAGGED);
    assert_eq!(f_push.vlan_act, ZTE_PON_VLAN_PUSH_ANI);
    assert_eq!(f_push.aes_enable, 1);

    let f_mc = ctx.flows[..3].iter().find(|f| f.multicast != 0).unwrap();
    assert_eq!(f_mc.gem_id, 4095);
    assert_eq!(f_mc.ani_vid, 50);
    assert_eq!(f_mc.uni_vid, 85);
    assert_eq!(f_mc.vlan_act, ZTE_PON_VLAN_TRANSLATE);

    /* Resolve with pon.41 existing -> push rule converts to ZTE_PON_VLAN_PASS */
    resolve_flows_with_subif_check(&mut ctx, |_, vid| vid == 41);
    let f_pass = ctx.flows[..3].iter().find(|f| f.ani_vid == 41).unwrap();
    assert_eq!(f_pass.uni_vid, 41);
    assert_eq!(f_pass.ani_vid, 41);
    assert_eq!(f_pass.vlan_act, ZTE_PON_VLAN_PASS);

    /* Verify zte_pon_datapath synthesis & JSON formatters */
    let dp = build_datapath(&ctx);
    assert_eq!(dp.count, 3);
    assert_eq!(dp.service_ready, 1);

    let dp_json = format_datapath_json(&ctx);
    assert!(dp_json.contains("\"service_ready\":true"));
    assert!(dp_json.contains("\"vlan_act_str\":\"translate\""));

    let ev_json = format_events_json(&ctx, 0);
    assert!(ev_json.starts_with('[') && ev_json.ends_with(']'));

    /* Delete ME 171 verifies cleanup */
    let del = send_omci(&mut ctx, 0x0320, OMCI_ACT_DELETE, 0x0a, 171, 1, &[]);
    assert_eq!(del[8], OMCI_RES_SUCCESS);
    assert!(omci_mib::find_me_const(&ctx, 171, 1).is_none());
}

#[test]
fn test_epon_oam_ctc30_discovery_auth_churning_and_ext_get_set() {
    let mut ctx = new_test_ctx();
    ctx.cfg.pon_mode = ZTE_PON_MODE_10GEPON_SYM;
    ctx.cfg.oam_profile = String::from("ctc");
    ctx.cfg.epon_auth_mode = String::from("loid");
    ctx.local_mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    epon_oam::oam_reset_state(&mut ctx.rt);

    let mut pfd = [-1i32; 2];
    assert_eq!(unsafe { pipe(pfd.as_mut_ptr()) }, 0);
    set_nonblock_cloexec(pfd[0]).unwrap();
    set_nonblock_cloexec(pfd[1]).unwrap();
    ctx.pon_fd = pfd[1];

    let olt_mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    let send_oam = |ctx: &mut PondCtx, payload: &[u8]| -> Vec<Vec<u8>> {
        let mut frame = Vec::with_capacity(18 + payload.len());
        frame.extend_from_slice(&epon_oam::SLOW_PROTO_MAC);
        frame.extend_from_slice(&olt_mac);
        frame.extend_from_slice(&0x8809u16.to_be_bytes());
        frame.push(0x03); // OAM subtype
        frame.extend_from_slice(payload);
        if frame.len() < 60 {
            frame.resize(60, 0);
        }
        let mut out_frames = Vec::new();
        epon_oam::oam_process_frame(&mut ctx.rt, &frame);
        let mut rbuf = [0u8; 2048];
        let n = unsafe { read(pfd[0], rbuf.as_mut_ptr() as *mut std::os::raw::c_void, rbuf.len()) };
        if n > 0 {
            out_frames.push(rbuf[..n as usize].to_vec());
        }
        out_frames
    };

    /* 1. OLT ACTIVE_SEND_LOCAL (0x0008) -> ONU replies 0x0028 (Evaluating, no 0xfe yet) */
    let mut disc = vec![0x00, 0x08, 0x00];
    disc.extend_from_slice(&[
        0x01, 0x10, 0x01, 0x00, 0x01, 0x00, 0x01, 0x05, 0xee, 0x11, 0x11, 0x11, 0x00, 0x00,
        0x00, 0x01,
    ]);
    let tx_frames = send_oam(&mut ctx, &disc);
    assert!(ctx.oam_remote_seen);
    assert!(!ctx.oam_ctc_supported);
    assert_eq!(tx_frames.len(), 1);
    assert_eq!(u16::from_be_bytes([tx_frames[0][15], tx_frames[0][16]]), 0x0028);

    /* 2. OLT CTC Ext Offer (0x0050 + 11B 0xfe Version=0x00) -> ONU replies 19B Offer */
    let mut offer = vec![0x00, 0x50, 0x00];
    offer.extend_from_slice(&[
        0x01, 0x10, 0x01, 0x00, 0x02, 0x00, 0x01, 0x05, 0xee, 0x11, 0x11, 0x11, 0x00, 0x00,
        0x00, 0x01,
    ]);
    offer.extend_from_slice(&[0xfe, 0x0b, 0x11, 0x11, 0x11, 0x01, 0x00, 0x11, 0x11, 0x11, 0x30]);
    let tx_offer = send_oam(&mut ctx, &offer);
    assert_eq!(tx_offer.len(), 1);
    assert_eq!(tx_offer[0][18 + 32], 0xfe);
    assert_eq!(tx_offer[0][18 + 33], 19);

    /* 3. OLT confirms CTC 3.0 (0x0050 + exact 7B 0xfe Version=0x30) */
    let mut stable = vec![0x00, 0x50, 0x00];
    stable.extend_from_slice(&[
        0x01, 0x10, 0x01, 0x00, 0x02, 0x00, 0x01, 0x05, 0xee, 0x11, 0x11, 0x11, 0x00, 0x00,
        0x00, 0x01,
    ]);
    stable.extend_from_slice(&[0xfe, 0x07, 0x11, 0x11, 0x11, 0x01, 0x30]);
    let tx_conf = send_oam(&mut ctx, &stable);
    assert_eq!(tx_conf.len(), 1);
    assert!(ctx.oam_discovery_complete);
    assert!(ctx.oam_ctc_supported);
    assert_eq!(ctx.oam_ctc_version, 0x30);

    /* 3. CTC Auth Request (opcode=0x05, auth_code=0x01 Request, auth_type=0x02 LOID) */
    let auth_req = [
        0x00, 0x50, 0xfe, 0x11, 0x11, 0x11, 0x05, 0x01, 0x00, 0x01, 0x02,
    ];
    let tx_frames = send_oam(&mut ctx, &auth_req);
    assert_eq!(tx_frames.len(), 1);
    assert_eq!(tx_frames[0][21], 0x05); // CTC Auth opcode
    assert_eq!(tx_frames[0][22], 0x02); // Auth Response

    /* 4. CTC Auth Success (auth_code=0x03) */
    let auth_ok = [0x00, 0x50, 0xfe, 0x11, 0x11, 0x11, 0x05, 0x03, 0x00, 0x00];
    let _ = send_oam(&mut ctx, &auth_ok);
    assert_eq!(ctx.auth_status, 1);

    /* 5. Triple Churning Request (opcode=0x09, churning_code=0x00 New Key Request, key_idx=1) */
    let churn_req = [0x00, 0x50, 0xfe, 0x11, 0x11, 0x11, 0x09, 0x00, 0x01];
    let tx_frames = send_oam(&mut ctx, &churn_req);
    assert_eq!(ctx.oam_churning_cnt, 1);
    assert!(ctx.oam_churning_valid);
    assert_eq!(tx_frames.len(), 1);
    assert_eq!(tx_frames[0][21], 0x09); // Churning opcode
    assert_eq!(tx_frames[0][22], 0x01); // New Key Response

    /* 6. CTC Ext Variable Get: ONU-SN (c7/0001 -> 54B for CTC 3.0) + FEC (07/00d9) */
    let ext_get = [
        0x00, 0x50, 0xfe, 0x11, 0x11, 0x11, 0x01, // Ext Get Req
        0xc7, 0x00, 0x01, // ONU-SN
        0x07, 0x00, 0xd9, // FEC Ability
        0x00,
    ];
    let tx_get = send_oam(&mut ctx, &ext_get);
    assert_eq!(tx_get.len(), 1);
    assert_eq!(tx_get[0][21], 0x02); // Ext Get Resp
    assert_eq!(tx_get[0][22], 0xc7);
    assert_eq!(u16::from_be_bytes([tx_get[0][23], tx_get[0][24]]), 0x0001);
    assert_eq!(tx_get[0][25], 54); // 54-byte CTC 3.0 ONU-SN container

    /* 7. CTC Ext Variable Set: Port 1 context (0x37) + Port VLAN Tag mode (c7/0021, VID 41) */
    let ext_set = [
        0x00, 0x50, 0xfe, 0x11, 0x11, 0x11, 0x03, // Ext Set Req
        0x37, 0x00, 0x01, 0x04, 0x01, 0x00, 0x00, 0x01, // CTC 3.0 Port 1 context
        0xc7, 0x00, 0x21, 0x05, 0x01, 0x81, 0x00, 0x00, 41, // Tag mode VID 41
        0x00,
    ];
    let tx_set = send_oam(&mut ctx, &ext_set);
    assert_eq!(tx_set.len(), 1);
    assert_eq!(tx_set[0][21], 0x04); // Ext Set Resp
    assert!(ctx.unicast_vids.contains(&41));

    /* 8. Status JSON includes genuine oam_churning_cnt */
    let st_json = format_status_json(&ctx);
    assert!(st_json.contains("\"oam_churning_cnt\":1"));
    assert!(st_json.contains("\"oam_discovery_complete\":true"));

    ctx.pon_fd = -1;
    unsafe {
        close(pfd[0]);
        close(pfd[1]);
    }
}

#[test]
fn test_factory_paramtag_uci_fttr_and_gn28l96_calib() {
    /* TAGH0201 factory paramtag synthetic image (20B header + 6B LE TLV records) */
    let mut blob = vec![0xffu8; 512];
    blob[0..8].copy_from_slice(b"TAGH0201");
    let mut pos = 20usize;
    let mut put_tag = |tid: u16, val: &[u8]| {
        blob[pos..pos + 2].copy_from_slice(&tid.to_le_bytes());
        blob[pos + 2..pos + 4].copy_from_slice(&(val.len() as u16).to_le_bytes());
        blob[pos + 4..pos + 6].copy_from_slice(&(val.len() as u16).to_le_bytes());
        blob[pos + 6..pos + 6 + val.len()].copy_from_slice(val);
        pos += 6 + val.len();
    };
    put_tag(256, &[0x28, 0x77, 0x77, 0x11, 0x22, 0x33]); // MAC
    put_tag(512, b"ZTEGABCDEF01"); // SN
    put_tag(516, b"ZXEN G100S-17N3"); // Model
    put_tag(515, b"V2.0"); // HW Ver
    put_tag(2181, b"MYLOID");
    put_tag(2182, b"MYPASS");

    let fac = parse_paramtag_buf(&blob).expect("TAGH0201 should parse");
    assert_eq!(fac.mac, "28:77:77:11:22:33");
    assert_eq!(fac.sn, "ZTEGABCDEF01");
    assert_eq!(fac.model, "ZXEN G100S-17N3");
    assert_eq!(fac.hw_ver, "V2.0");
    assert_eq!(fac.loid, "MYLOID");
    assert_eq!(fac.loid_passwd, "MYPASS");

    /* Native UCI config file load */
    let uci_path = temp_test_path("pon.uci");
    fs::write(
        &uci_path,
        "config pon 'main'\n\
         \toption enabled '1'\n\
         \toption mode 'xgspon'\n\
         \toption serial_number 'ZTEG87654321'\n\
         \toption loid 'UCILOID'\n\
         \toption loid_password 'TOPSECRET'\n\
         \toption enh_sec_mode 'itu'\n",
    )
    .unwrap();
    let ucfg = load_uci_cfg(Some(uci_path.to_str().unwrap()), Some("/nonexistent"), Some(&fac))
        .expect("UCI should load");
    let _ = fs::remove_file(&uci_path);
    assert_eq!(mode_to_str(ucfg.pon_mode), "xgspon");
    assert_eq!(ucfg.sn, "ZTEG87654321");
    assert_eq!(ucfg.enh_row_mode, EnhRowMode::Itu16);
    assert_eq!(mode_from_str("10gepon_sym"), ZTE_PON_MODE_10GEPON_SYM);
    assert_eq!(parse_mac_str("28:77:77:11:22:33"), Some([0x28, 0x77, 0x77, 0x11, 0x22, 0x33]));
    assert!(parse_mac_str("01:00:5e:00:00:01").is_none()); // reject multicast

    /* UX3326S bit packing & 5744B CRC32 blob validation + DDM */
    let out10 = pack_10bit(&[0x03, 0xff, 0x00, 0x01, 0x02, 0xaa, 0x01, 0x55], 4);
    assert_eq!(out10.len(), 5);
    assert_eq!(out10[0], 0xff);
    let out6 = pack_6bit(&[0x00, 0x3f, 0x00, 0x00, 0x00, 0x2a, 0x00, 0x15], 4);
    assert_eq!(out6, vec![0xfc, 0x0a, 0x95]);

    let mut fttr_blob = vec![0x5au8; ZTE_FTTR_CALIB_FILE_SIZE];
    let crc = crc32_ieee(&fttr_blob[..ZTE_FTTR_CALIB_PAYLOAD_SIZE]);
    fttr_blob[ZTE_FTTR_CALIB_PAYLOAD_SIZE..].copy_from_slice(&crc.to_le_bytes());
    assert_eq!(validate_calib_blob(&fttr_blob), Ok((crc, crc)));
    fttr_blob[10] ^= 0xff;
    assert!(validate_calib_blob(&fttr_blob).is_err());

    let mut bosa = FttrUx3326sState::default();
    assert!(decode_ddm(
        &[0x28, 0x00, 0x80, 0xe8, 0x1d, 0x4c, 0x27, 0x10, 0x03, 0xe8],
        true,
        &mut bosa
    ));
    assert!((bosa.temp_c - 40.0).abs() < 0.01);
    assert!((bosa.vcc_v - 3.3).abs() < 0.01);
    assert!((bosa.tx_bias_ma - 15.0).abs() < 0.01);
    assert!((bosa.tx_power_dbm - 0.0).abs() < 0.05);
    assert!((bosa.rx_power_dbm - (-10.0)).abs() < 0.05);

    let mut fst = FttrStatus::default();
    fst.present = true;
    fst.mode = String::from("standby");
    let fjson = fttr::format_json(&fst);
    assert!(fjson.contains("\"present\":true"));

    /* GN28L96 & GN28L95 register write counts */
    assert_eq!(gn28l96_count_a2_writes(), 854);
    assert_eq!(gn28l95_count_a2_writes(), 756);
}

#[test]
fn test_seqlock_shm_v4_layout_conntrack_bounds_and_roundtrip() {
    assert_eq!(std::mem::size_of::<zte_pon_shm>(), 3224);
    assert_eq!(std::mem::offset_of!(zte_pon_shm, magic), 4);

    /* Conntrack boundary test matching tests/accel/test_pon_runtime.py */
    assert_eq!(
        sample_conntrack_text("ipv4 2 tcp 6 300 ESTABLISHED [OFFLOAD]\nipv4 2 udp 17 30 src=1.1.1.1\n"),
        (2, 1)
    );
    /* Missing trailing newline -> u32::MAX sentinel */
    assert_eq!(
        sample_conntrack_text("ipv4 2 tcp 6 300 [OFFLOAD]"),
        (u32::MAX, u32::MAX)
    );

    /* ShmEngine write + shm_read_snapshot SeqLock verification via zte-pon-core */
    let shm_path = temp_test_path("zte_pon.shm");
    let mut ctx = new_test_ctx();
    ctx.sync_rt_counts();
    let mut eng = ShmEngine::init_at(shm_path.to_str().unwrap(), &ctx.rt, false, false)
        .expect("shm init_at should succeed");
    eng.refresh(&ctx.rt, 1000, true);

    let raw = fs::read(&shm_path).expect("shm file readable");
    assert_eq!(raw.len(), std::mem::size_of::<zte_pon_shm>());
    let mut aligned = Box::new(zte_pon_shm::default());
    unsafe {
        std::ptr::copy_nonoverlapping(
            raw.as_ptr(),
            aligned.as_mut() as *mut zte_pon_shm as *mut u8,
            raw.len(),
        );
    }
    let snap = unsafe { shm_read_snapshot(aligned.as_ref() as *const zte_pon_shm) }
        .expect("shm snapshot readable");
    assert_eq!(snap.magic, zte_sys::uapi_shm::ZTE_PON_SHM_MAGIC);
    assert_eq!(snap.version, zte_sys::uapi_shm::ZTE_PON_SHM_VERSION);
    assert_eq!(crate::os_ffi::cstr_from_buf(&snap.mode_str), "xgpon");
    drop(eng);
    let _ = fs::remove_file(&shm_path);
}

#[test]
fn test_ponctl_json_formatting_security_redaction_and_helpers() {
    assert_eq!(
        mac_add_offset(&[0x28, 0x77, 0x77, 0x00, 0x00, 0xfe], 3),
        [0x28, 0x77, 0x77, 0x00, 0x01, 0x01]
    );
    assert_eq!(parse_lan_index("lan1"), Some(1));
    assert_eq!(parse_lan_index("lan15"), Some(15));
    assert_eq!(parse_lan_index("lan0"), None);
    assert_eq!(parse_lan_index("lan16"), None);
    assert_eq!(parse_lan_index("pon"), None);
    assert_eq!(
        format_lan_ports_mask((1 << 1) | (1 << 3), 1 << 3, 41, true),
        "lan1,lan3:t(41)"
    );

    let mut info = zte_pon_info::default();
    info.pon_mode = ZTE_PON_MODE_XGPON;
    info.onu_state = 5;
    info.initialized = 1;
    info.rx_los = 1;
    info.onu_id = 42;

    let fac = FactoryInfo {
        param_part: String::from("mtd4"),
        invalid_sn: false,
        model: String::from("G100S-17N3"),
        hw_ver: String::from("V1.1"),
        sn: String::from("ZTEG12345678"),
        vendor_id: String::from("ZTEG"),
        vssn: String::from("12345678"),
        regid: String::new(),
        loid: String::from("FACLOID"),
        loid_passwd: String::from("DO_NOT_LEAK_ME"),
        mac: String::from("28:77:77:11:22:33"),
        valid: true,
    };
    let mut ucfg = UciCfg::default();
    ucfg.loid_passwd = String::from("UCI_SECRET_PW");
    ucfg.regid = String::from("REGID_SECRET");

    let l2 = zte_pon_l2br_status::default();
    let status_json = format_ponctl_status_json(&StatusInputs {
        have_drv: true,
        info: &info,
        fec: ZTE_EPON_FEC_VALID | ZTE_EPON_FEC_RX,
        fac: &fac,
        ucfg: &ucfg,
        ex: &SysfsExtra::default(),
        opt: &OpticalTelemetry::default(),
        pon_nd: &NetdevStat {
            name: String::from("pon"),
            present: true,
            operstate: String::from("up"),
            carrier: 1,
            ..NetdevStat::default()
        },
        vlans: &[],
        pond_json: Some("{\"alarm_loss\":true,\"oam_churning_cnt\":7}"),
        datapath_json: Some("{\"service_ready\":true,\"count\":0,\"candidates\":[]}"),
        l2br: &l2,
        have_l2br: true,
        fttr_json: "{\"present\":false}",
    });

    assert!(status_json.contains("\"schema_version\":2"));
    assert!(status_json.contains("\"alarm_loss\":true"));
    assert!(status_json.contains("\"oam_churning_cnt\":7"));
    assert!(status_json.contains("\"fec_rx_en\":true"));
    assert!(status_json.contains("\"has_loid_password\":true"));
    assert!(!status_json.contains("DO_NOT_LEAK_ME"));
    assert!(!status_json.contains("UCI_SECRET_PW"));

    let cfg_json = format_config_json(&ucfg);
    assert!(cfg_json.contains("\"has_loid_password\":true"));
    assert!(cfg_json.contains("\"has_regid\":true"));
    assert!(!cfg_json.contains("UCI_SECRET_PW"));
    assert!(!cfg_json.contains("REGID_SECRET"));

    let epon_json = format_epon_json(&zte_pon_epon_info::default(), 4, true);
    assert!(epon_json.contains("\"oam_churning_cnt\":4"));
    assert!(epon_json.contains("\"alarm_loss\":true"));

    let l2_json = format_l2br_json(&l2, true);
    assert!(l2_json.contains("\"supported\":true"));

    let mut cap = zte_pon_omci_cap::default();
    cap.total_captured = 1;
    cap.count = 1;
    cap.entries[0].dir = 1;
    cap.entries[0].len = 44;
    cap.entries[0].pdu[..8].copy_from_slice(&[0x00, 0x01, 0x49, 0x0a, 0x01, 0x00, 0x00, 0x00]);
    let cap_json = format_omci_cap_json(&cap);
    assert!(cap_json.contains("\"me_name\":\"ONU-G\""));
    assert!(cap_json.contains("\"action_name\":\"Get\""));

    let mut hex_out = [0u8; 4];
    assert!(hex_to_bytes("0xdeadbeef", &mut hex_out));
    assert_eq!(hex_out, [0xde, 0xad, 0xbe, 0xef]);
}

#[test]
fn test_pond_unix_socket_ipc_roundtrip() {
    let mut ctx = new_test_ctx();
    ctx.oam_churning_cnt = 3;
    omci_mib::set_alarm_loss(&mut ctx, true);

    /* Direct pure dispatch check */
    let mut reloaded = false;
    assert_eq!(
        dispatch_ipc_command(&mut ctx, "RELOAD\n", |_| reloaded = true),
        "{\"ok\":true}\n"
    );
    assert!(reloaded);
    assert_eq!(
        dispatch_ipc_command(&mut ctx, "NOPE\n", |_| {}),
        "{\"error\":\"unknown_command\"}\n"
    );

    /* Real AF_UNIX socket roundtrip between pond IPC server and pondctl / ponctl client */
    let sock_path = temp_test_path("pond.sock");
    let sock_str = sock_path.to_str().unwrap().to_string();
    let (sfd, dev, ino) = open_ipc_server(&sock_str).expect("open_ipc_server");
    ctx.sock_fd = sfd;
    ctx.sock_dev = dev;
    ctx.sock_ino = ino;

    let s1 = sock_str.clone();
    let s2 = sock_str.clone();
    let client_thr = thread::spawn(move || {
        let r_status = run_pondctl_request(&s1, "status", 0).expect("pondctl status");
        let r_dp = query_pond_ipc(&s2, "DATAPATH\n").expect("ponctl datapath");
        (r_status, r_dp)
    });

    let mut clients: [PondIpcClient; 8] = Default::default();
    for _ in 0..50 {
        handle_ipc_accept(&mut ctx, &mut clients, |_| {});
        for c in &mut clients {
            if c.fd >= 0 {
                if c.writing {
                    c.try_write();
                } else {
                    c.try_read(&mut ctx, |_| {});
                }
            }
        }
        if client_thr.is_finished() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }

    let (r_status, r_dp) = client_thr.join().expect("client thread join");
    assert!(r_status.contains("\"oam_churning_cnt\":3"));
    assert!(r_status.contains("\"alarm_loss\":true"));
    assert!(r_dp.contains("\"candidates\":[]"));

    for c in &mut clients {
        c.close_slot();
    }
    unsafe {
        close(ctx.sock_fd);
    }
    unlink_path(&sock_str);
}

#[test]
fn test_cli_argv0_dispatch_entrypoints() {
    let args_help: Vec<String> = vec!["zte-ponctl".into(), "--help".into()];
    assert_eq!(crate::main_zte_ponctl(&args_help), 0);

    let args_ver: Vec<String> = vec!["zte-pond".into(), "--version".into()];
    assert_eq!(crate::main_zte_pond(&args_ver), 0);

    let args_status: Vec<String> = vec![
        "zte-ponctl".into(),
        "status-json".into(),
        "-d".into(),
        "/nonexistent_zte_pon_dev".into(),
        "-c".into(),
        "/nonexistent_zte_pon_cfg".into(),
        "-s".into(),
        "/nonexistent_zte_pond_sock".into(),
    ];
    assert_eq!(crate::main_zte_ponctl(&args_status), 0);

    let args_bad_ctl: Vec<String> = vec![
        "zte-pondctl".into(),
        "--sock".into(),
        "/nonexistent_zte_pond_sock".into(),
        "badcmd".into(),
    ];
    assert_eq!(crate::main_zte_pond(&args_bad_ctl), 1);
}

#[test]
fn test_ponctl_omci_dump_epon_0x8809_oam_and_gpon_regression() {
    use crate::ponctl::format::format_omci_cap_human;
    use zte_pon_core::epon_oam::{build_oam_frame, encode_ddm_10b};

    let olt_mac = [0x00, 0x25, 0x9e, 0x11, 0x22, 0x33];
    let onu_mac = [0x02, 0x27, 0x91, 0x33, 0x00, 0x01];

    let push_entry = |cap: &mut zte_pon_omci_cap, dir: u8, mono_ns: u64, frame: &[u8]| {
        let idx = cap.count as usize;
        cap.entries[idx].mono_ns = mono_ns;
        cap.entries[idx].dir = dir;
        cap.entries[idx].len = frame.len() as u16;
        cap.entries[idx].mic_ok = 1;
        let cp = frame.len().min(64);
        cap.entries[idx].pdu[..cp].copy_from_slice(&frame[..cp]);
        cap.count += 1;
        cap.total_captured += 1;
    };

    // 1. Pure EPON 0x8809 capture ring (Info Confirm, DDM + Cap-3 Resp, Multicast + FastLeave Set, Churning, Auth, Bare Loopback)
    let mut epon_cap = zte_pon_omci_cap::default();

    let info_body = [
        0x01, 16, 0x01, 0x00, 0x02, 0x00, 0x15, 0x05, 0xee, 0x11, 0x11, 0x11, 0, 1, 2, 3,
        0xfe, 7, 0x11, 0x11, 0x11, 0x01, 0x30, 0x00,
    ];
    push_entry(
        &mut epon_cap,
        1,
        1_000_000_000,
        &build_oam_frame(&olt_mac, 0x0050, 0x00, &info_body).unwrap(),
    );

    let ddm = encode_ddm_10b(40.5, 3.300, 12.5, 3.0103, -20.0);
    let mut get_resp = vec![0x11, 0x11, 0x11, 0x02, 0xc7, 0x00, 0x05, 10];
    get_resp.extend_from_slice(&ddm);
    get_resp.extend_from_slice(&[0xc7, 0x00, 0x0c, 3, 0x01, 0x00, 0x01, 0x00]);
    push_entry(
        &mut epon_cap,
        2,
        1_250_000_000,
        &build_oam_frame(&onu_mac, 0x0050, 0xfe, &get_resp).unwrap(),
    );

    let set_req = [
        0x11, 0x11, 0x11, 0x03,
        0xc7, 0x00, 0x43, 1, 0x01,
        0xc9, 0x00, 0x48, 4, 0x00, 0x00, 0x00, 0x02,
        0x00,
    ];
    push_entry(
        &mut epon_cap,
        1,
        1_500_000_000,
        &build_oam_frame(&olt_mac, 0x0050, 0xfe, &set_req).unwrap(),
    );

    let churn_resp = [
        0x11, 0x11, 0x11, 0x09, 0x01, 0x01, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x11, 0x22, 0x33,
    ];
    push_entry(
        &mut epon_cap,
        2,
        1_750_000_000,
        &build_oam_frame(&onu_mac, 0x0050, 0xfe, &churn_resp).unwrap(),
    );

    let mut auth_resp = vec![0x11, 0x11, 0x11, 0x05, 0x02, 0x00, 37, 0x01];
    let mut loid24 = [0u8; 24];
    loid24[..10].copy_from_slice(b"EPONLOID01");
    let mut pw12 = [0u8; 12];
    pw12[..8].copy_from_slice(b"SECRET77");
    auth_resp.extend_from_slice(&loid24);
    auth_resp.extend_from_slice(&pw12);
    push_entry(
        &mut epon_cap,
        2,
        2_000_000_000,
        &build_oam_frame(&onu_mac, 0x0050, 0xfe, &auth_resp).unwrap(),
    );

    // Bare Slow Protocols OAMPDU (LoopbackControl Enable)
    push_entry(&mut epon_cap, 1, 2_250_000_000, &[0x03, 0x00, 0x50, 0x04, 0x01]);

    let human = format_omci_cap_human(&epon_cap);
    assert!(human.contains("=== EPON OAM Ring Snapshot"));
    assert!(human.contains("EPON-OAM 0x8809"));
    assert!(human.contains("EPON-OAM bare"));
    assert!(human.contains("Information"));
    assert!(human.contains("CTC(confirm sup=1 ver=0x30)"));
    assert!(human.contains("OpticalTransceiverDiagnosis(temp=40.50C vcc=3.300V bias=12.50mA"));
    assert!(human.contains("ONUCapabilities-3(ipv6=1 pwr_ctrl=0 sla=1)"));
    assert!(human.contains("MulticastSwitch(CTC_Controllable(1))"));
    assert!(human.contains("acFastLeaveAdminControl(Activated(2))"));
    assert!(human.contains("NewChurningKey key_idx=1 (9B)"));
    assert!(human.contains("loid=EPONLOID01 has_passwd=true"));
    assert!(human.contains("EnableRemoteLoopback(1)"));
    assert!(!human.contains("ONU_Data"), "EPON 0x8809 must never decode as GPON ONU_Data");
    assert!(!human.contains("TCI=0x0180"), "EPON 0x8809 must never decode SLOW_PROTO_MAC as OMCI TCI");
    assert!(!human.contains("SECRET77"), "LOID password must not leak in human summary");

    let json = format_omci_cap_json(&epon_cap);
    assert!(json.contains("\"protocol\":\"epon_oam\""));
    assert!(json.contains("\"framing\":\"ethernet\""));
    assert!(json.contains("\"framing\":\"bare_pdu\""));
    assert!(json.contains("\"ethertype\":\"0x8809\""));
    assert!(json.contains("\"oam_code_name\":\"OrganizationSpecific\""));
    assert!(json.contains("\"vendor\":\"CTC\""));
    assert!(json.contains("\"ext_opcode_name\":\"ExtVarResponse\""));
    assert!(json.contains("\"ext_opcode_name\":\"ExtVarSetRequest\""));
    assert!(json.contains("\"ext_opcode_name\":\"Churning\""));
    assert!(json.contains("\"ext_opcode_name\":\"ONUAuthentication\""));
    assert!(json.contains("\"name\":\"OpticalTransceiverDiagnosis\""));
    assert!(json.contains("\"name\":\"ONUCapabilities-3\""));
    assert!(json.contains("\"name\":\"MulticastSwitch\""));
    assert!(json.contains("\"name\":\"acFastLeaveAdminControl\""));
    assert!(!json.contains("\"me_name\":\"ONU_Data\""));
    assert!(!json.contains("\"class_id\":2"));

    // 2. GPON OMCI regression: baseline (0x0a) + extended (0x0b) + embedded 0x880903 bytes
    let mut gpon_cap = zte_pon_omci_cap::default();
    let mut omci_get = [0u8; 44];
    omci_get[0..8].copy_from_slice(&[0x00, 0x01, 0x49, 0x0a, 0x01, 0x00, 0x00, 0x00]);
    omci_get[12..15].copy_from_slice(&[0x88, 0x09, 0x03]);
    push_entry(&mut gpon_cap, 1, 3_000_000_000, &omci_get);

    let mut omci_ext = [0u8; 48];
    omci_ext[0..10].copy_from_slice(&[0x03, 0x00, 0x4f, 0x0b, 0x00, 0x02, 0x00, 0x00, 0x00, 0x08]);
    push_entry(&mut gpon_cap, 1, 3_100_000_000, &omci_ext);

    let gpon_human = format_omci_cap_human(&gpon_cap);
    assert!(gpon_human.contains("=== OMCI Ring Snapshot"));
    assert!(gpon_human.contains("ONU-G(256)"));
    assert!(gpon_human.contains("ONU_Data(2)"));
    assert!(!gpon_human.contains("EPON-OAM"));

    let gpon_json = format_omci_cap_json(&gpon_cap);
    assert!(gpon_json.contains("\"protocol\":\"omci\""));
    assert!(gpon_json.contains("\"me_name\":\"ONU-G\""));
    assert!(gpon_json.contains("\"me_name\":\"ONU_Data\""));
    assert!(!gpon_json.contains("\"protocol\":\"epon_oam\""));

    // 3. Mixed ring (EPON OAM + GPON OMCI) uses PON Control header and decodes each frame cleanly
    let mut mixed_cap = zte_pon_omci_cap::default();
    push_entry(
        &mut mixed_cap,
        1,
        4_000_000_000,
        &build_oam_frame(&olt_mac, 0x0050, 0x00, &info_body).unwrap(),
    );
    push_entry(&mut mixed_cap, 1, 4_100_000_000, &omci_get);
    let mixed_human = format_omci_cap_human(&mixed_cap);
    assert!(mixed_human.contains("=== PON Control Ring Snapshot"));
    assert!(mixed_human.contains("EPON-OAM 0x8809"));
    assert!(mixed_human.contains("ONU-G(256)"));
}
