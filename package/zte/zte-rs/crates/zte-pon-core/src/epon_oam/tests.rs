// SPDX-License-Identifier: GPL-2.0-only
//! Unit tests for CTC 3.0 Extended OAM leaves, SFF-8472 optical DDM telemetry
//! (`0xC7/0x0005`), safe hardware-absent fallbacks, and native `0x8809` OAM decoding.

use crate::epon_oam::ctc::{
    ctc_reset_state, ctc_session_state, decode_ddm_10b, encode_ddm_10b, encode_shm_ddm_10b,
    scale_optical_uw10, CTC_ACTION_FAST_LEAVE_ADMIN_CTRL, CTC_ACTION_RESET_ONU,
    CTC_ADMIN_ACTIVATED, CTC_ADMIN_DEACTIVATED, CTC_BRANCH_EXT_ACTION, CTC_BRANCH_EXT_ATTR,
    CTC_BRANCH_OBJ_CTX_20, CTC_BRANCH_OBJ_CTX_21, CTC_LEAF_ACTIVE_PON_IF, CTC_LEAF_ETH_LINK_STATE,
    CTC_LEAF_ETH_PORT_DS_RATE, CTC_LEAF_ETH_PORT_PAUSE, CTC_LEAF_ETH_PORT_POLICING,
    CTC_LEAF_FAST_LEAVE_ABILITY, CTC_LEAF_FAST_LEAVE_ADMIN_STATE, CTC_LEAF_GROUP_NUM_MAX,
    CTC_LEAF_HOLDOVER_CFG, CTC_LEAF_MCAST_CONTROL, CTC_LEAF_MCAST_SWITCH, CTC_LEAF_MCAST_TAG_OPER,
    CTC_LEAF_MCAST_VLAN, CTC_LEAF_ONU_CAP3, CTC_LEAF_ONU_PROTECT, CTC_LEAF_OPTICAL_DIAG,
    CTC_LEAF_PORT_LOOP_DETECT, CTC_LEAF_PWR_SAVE_CAP, CTC_LEAF_PWR_SAVE_CFG, CTC_LEAF_SERVICE_SLA,
    CTC_LEAF_VLAN, CTC_MCAST_OP_ADD, CTC_MCAST_OP_CLEAR, CTC_MCAST_OP_DEL, CTC_MCAST_OP_LIST,
    CTC_MCAST_SWITCH_CTC_CONTROLLABLE, CTC_MCAST_SWITCH_IGMP_SNOOPING, CTC_MCAST_TAG_KEEP,
    CTC_MCAST_TAG_STRIP, CTC_MCAST_TAG_TRANSLATE, CTC_OPCODE_CHURNING, CTC_OPCODE_EXT_SET_REQ,
    CTC_OPCODE_EXT_SET_RESP, CTC_OPCODE_EXT_VAR_REQ, CTC_OPCODE_EXT_VAR_RESP, CTC_OPCODE_ONU_AUTH,
    CTC_VAR_IND_BAD_PARAM, CTC_VAR_IND_NO_RESOURCE, CTC_VAR_IND_OK, DEFAULT_OPTICAL_DDM_RAW,
    IEEE_BRANCH_ACTION, IEEE_BRANCH_ATTR, IEEE_LEAF_AUTONEG_ADMIN_CTRL,
    IEEE_LEAF_AUTONEG_ADMIN_STATE, IEEE_LEAF_AUTONEG_RESTART, IEEE_LEAF_PHY_ADMIN_CTRL,
    IEEE_LEAF_PHY_ADMIN_STATE,
};
use crate::epon_oam::decode::{decode_epon_oam, oam_flag_names, oam_flags_short, OamFraming};
use crate::epon_oam::proto::{
    build_oam_frame, oam_process_frame_with, oam_reset_state, OamTransport, SLOW_PROTO_MAC,
};
use crate::epon_oam::transport::LinuxOamTransport;
use crate::types::PonRuntimeState;
use zte_sys::uapi_pon::{
    zte_pon_epon_churning, zte_pon_epon_ctrl, zte_pon_epon_info, ZTE_PON_MODE_10GEPON_SYM,
};
use zte_sys::uapi_shm::zte_pon_shm;

struct TestOamTransport {
    now_ms: u64,
    tx_frames: Vec<Vec<u8>>,
    ddm_raw: Option<[u8; 10]>,
}

impl TestOamTransport {
    fn new(ddm_raw: Option<[u8; 10]>) -> Self {
        Self {
            now_ms: 50_000,
            tx_frames: Vec::new(),
            ddm_raw,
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

impl OamTransport for TestOamTransport {
    fn send_frame(&mut self, ctx: &mut PonRuntimeState, frame: &[u8]) -> Result<(), i32> {
        ctx.tx_messages = ctx.tx_messages.wrapping_add(1);
        self.tx_frames.push(frame.to_vec());
        Ok(())
    }

    fn set_churning(&mut self, _ctx: &PonRuntimeState, _ch: &zte_pon_epon_churning) -> Result<(), i32> {
        Ok(())
    }

    fn set_epon_ctrl(&mut self, _ctx: &PonRuntimeState, _ctrl: &zte_pon_epon_ctrl) -> Result<(), i32> {
        Ok(())
    }

    fn get_epon_info(&mut self, _ctx: &PonRuntimeState) -> Option<zte_pon_epon_info> {
        None
    }

    fn get_optical_ddm_raw(&mut self, _ctx: &PonRuntimeState) -> Option<[u8; 10]> {
        self.ddm_raw
    }

    fn trigger_reregister(&mut self, _ctx: &PonRuntimeState) -> Result<(), i32> {
        Ok(())
    }

    fn fill_random(&mut self, buf: &mut [u8]) {
        for (i, b) in buf.iter_mut().enumerate() {
            *b = (0x41u8).wrapping_add(i as u8);
        }
    }

    fn mono_ms(&self) -> u64 {
        self.now_ms
    }
}

fn make_olt_frame(flags: u16, code: u8, payload: &[u8]) -> Vec<u8> {
    let olt_mac = [0x00, 0x25, 0x9e, 0xaa, 0xbb, 0xcc];
    build_oam_frame(&olt_mac, flags, code, payload).expect("valid OAM frame")
}

fn make_ctx(ctc_ver: u8) -> PonRuntimeState {
    let mut ctx = PonRuntimeState::default();
    ctx.cfg.pon_mode = ZTE_PON_MODE_10GEPON_SYM;
    ctx.cfg.ctc_oui = [0x11, 0x11, 0x11];
    ctx.cfg.ge_ports = 4;
    ctx.cfg.vendor_id = String::from("ZTEG");
    ctx.cfg.onu_model = String::from("17N6");
    ctx.cfg.equipment_id = String::from("G100P-17N6");
    ctx.cfg.hw_ver = String::from("V3.0");
    ctx.cfg.sw_ver_a = String::from("V2.0.1");
    ctx.local_mac = [0x02, 0x27, 0x91, 0x33, 0x00, 0x01];
    oam_reset_state(&mut ctx);
    ctx.oam_discovery_complete = true;
    ctx.oam_ctc_supported = true;
    ctx.oam_ctc_version = ctc_ver;
    ctx
}

#[test]
fn test_ctc30_cap3_fastleave_and_multicast_leaves_roundtrip() {
    let mut ctx = make_ctx(0x30);
    let mut tr = TestOamTransport::new(None);

    // 1. GET ONU Capabilities-3 (0xC7/0x000C), aFastLeaveAbility (0xC7/0x0046),
    //    aFastLeaveAdminState (0xC7/0x0047), MulticastSwitch (0xC7/0x0043), GroupNumMax (0xC7/0x0045)
    let get_req = [
        0x11, 0x11, 0x11, CTC_OPCODE_EXT_VAR_REQ,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x0c,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x46,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x47,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x43,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x45,
        0x00,
    ];
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &get_req));
    let tx = tr.pop_tx();
    assert_eq!((tx[17], tx[21]), (0xfe, CTC_OPCODE_EXT_VAR_RESP));

    let mut off = 22usize;
    // ONU Capabilities-3: 3B [IPv6=1, PowerSupplyControl=0, ServiceSLA=1]
    assert_eq!(tx[off], CTC_BRANCH_EXT_ATTR);
    assert_eq!(u16::from_be_bytes([tx[off + 1], tx[off + 2]]), CTC_LEAF_ONU_CAP3);
    assert_eq!(tx[off + 3], 3);
    assert_eq!(&tx[off + 4..off + 7], &[0x01, 0x00, 0x01]);
    off += 7;

    // aFastLeaveAbility (CTC 3.0): 28B = count(6) + 6 modes (IGMP/CTC/MLD non-FL + FL)
    assert_eq!(tx[off], CTC_BRANCH_EXT_ATTR);
    assert_eq!(u16::from_be_bytes([tx[off + 1], tx[off + 2]]), CTC_LEAF_FAST_LEAVE_ABILITY);
    assert_eq!(tx[off + 3], 28);
    assert_eq!(u32::from_be_bytes(tx[off + 4..off + 8].try_into().unwrap()), 6);
    assert_eq!(u32::from_be_bytes(tx[off + 8..off + 12].try_into().unwrap()), 0x00);
    assert_eq!(u32::from_be_bytes(tx[off + 12..off + 16].try_into().unwrap()), 0x01);
    assert_eq!(u32::from_be_bytes(tx[off + 16..off + 20].try_into().unwrap()), 0x02);
    assert_eq!(u32::from_be_bytes(tx[off + 20..off + 24].try_into().unwrap()), 0x10);
    assert_eq!(u32::from_be_bytes(tx[off + 24..off + 28].try_into().unwrap()), 0x11);
    assert_eq!(u32::from_be_bytes(tx[off + 28..off + 32].try_into().unwrap()), 0x12);
    off += 32;

    // aFastLeaveAdminState: default 4B BE 0x00000001 (Deactivated)
    assert_eq!(tx[off], CTC_BRANCH_EXT_ATTR);
    assert_eq!(u16::from_be_bytes([tx[off + 1], tx[off + 2]]), CTC_LEAF_FAST_LEAVE_ADMIN_STATE);
    assert_eq!(tx[off + 3], 4);
    assert_eq!(
        u32::from_be_bytes(tx[off + 4..off + 8].try_into().unwrap()),
        CTC_ADMIN_DEACTIVATED
    );
    off += 8;

    // MulticastSwitch: default 1B 0x00 (IGMP Snooping)
    assert_eq!(tx[off], CTC_BRANCH_EXT_ATTR);
    assert_eq!(u16::from_be_bytes([tx[off + 1], tx[off + 2]]), CTC_LEAF_MCAST_SWITCH);
    assert_eq!((tx[off + 3], tx[off + 4]), (1, CTC_MCAST_SWITCH_IGMP_SNOOPING));
    off += 5;

    // GroupNumMax: default 1B 64
    assert_eq!(tx[off], CTC_BRANCH_EXT_ATTR);
    assert_eq!(u16::from_be_bytes([tx[off + 1], tx[off + 2]]), CTC_LEAF_GROUP_NUM_MAX);
    assert_eq!((tx[off + 3], tx[off + 4]), (1, 64));

    // 2. CTC 2.1 aFastLeaveAbility returns 4 IPv4 modes (20B)
    ctx.oam_ctc_version = 0x21;
    let get_fl21 = [0x11, 0x11, 0x11, CTC_OPCODE_EXT_VAR_REQ, CTC_BRANCH_EXT_ATTR, 0x00, 0x46, 0x00];
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &get_fl21));
    let tx21 = tr.pop_tx();
    assert_eq!(tx21[25], 20);
    assert_eq!(u32::from_be_bytes(tx21[26..30].try_into().unwrap()), 4);
    ctx.oam_ctc_version = 0x30;

    // 3. SET acFastLeaveAdminControl (0xC9/0x0048) = Activate(2),
    //    MulticastSwitch (0xC7/0x0043) = CTC_Controllable(1),
    //    GroupNumMax (0xC7/0x0045) = 16,
    //    and reject RO SET on aFastLeaveAdminState (0xC7/0x0047) with 0x86
    let set_req = [
        0x11, 0x11, 0x11, CTC_OPCODE_EXT_SET_REQ,
        CTC_BRANCH_EXT_ACTION, 0x00, 0x48, 4, 0x00, 0x00, 0x00, 0x02,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x43, 1, CTC_MCAST_SWITCH_CTC_CONTROLLABLE,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x45, 1, 16,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x47, 4, 0x00, 0x00, 0x00, 0x02,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x46, 4, 0x00, 0x00, 0x00, 0x01,
        0x00,
    ];
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &set_req));
    let tx_set = tr.pop_tx();
    assert_eq!(tx_set[21], CTC_OPCODE_EXT_SET_RESP);
    assert_eq!((tx_set[22], u16::from_be_bytes([tx_set[23], tx_set[24]]), tx_set[25]), (CTC_BRANCH_EXT_ACTION, CTC_ACTION_FAST_LEAVE_ADMIN_CTRL, CTC_VAR_IND_OK));
    assert_eq!((tx_set[26], tx_set[28], tx_set[29]), (CTC_BRANCH_EXT_ATTR, 0x43, CTC_VAR_IND_OK));
    assert_eq!((tx_set[30], tx_set[32], tx_set[33]), (CTC_BRANCH_EXT_ATTR, 0x45, CTC_VAR_IND_OK));
    assert_eq!((tx_set[34], tx_set[36], tx_set[37]), (CTC_BRANCH_EXT_ATTR, 0x47, CTC_VAR_IND_BAD_PARAM));
    assert_eq!((tx_set[38], tx_set[40], tx_set[41]), (CTC_BRANCH_EXT_ATTR, 0x46, CTC_VAR_IND_BAD_PARAM));

    // Verify GET reflects updated state
    let st = ctc_session_state();
    assert_eq!(st.fast_leave_admin_state, CTC_ADMIN_ACTIVATED);
    assert_eq!(st.mcast_switch, CTC_MCAST_SWITCH_CTC_CONTROLLABLE);
    assert_eq!(st.group_num_max, 16);

    // 4. MulticastVlan (0xC7/0x0041) Add/List/Del/Clear + MulticastTagOper (0xC7/0x0042) + MulticastControl (0xC7/0x0044)
    let set_mc = [
        0x11, 0x11, 0x11, CTC_OPCODE_EXT_SET_REQ,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x41, 5, CTC_MCAST_OP_ADD, 0x00, 50, 0x00, 85,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x42, 5, CTC_MCAST_TAG_TRANSLATE, 0x00, 50, 0x00, 85,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x44, 13, CTC_MCAST_OP_ADD, 0x01, 0x01,
            0x00, 0x01, 0x01, 0x00, 0x5e, 0x00, 0x01, 0x01, 0x00, 60,
        0x00,
    ];
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &set_mc));
    let _ = tr.pop_tx();
    assert_eq!(ctx.mcast_vids, vec![50, 85, 60]);

    let get_mc = [
        0x11, 0x11, 0x11, CTC_OPCODE_EXT_VAR_REQ,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x41,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x42,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x44,
        0x00,
    ];
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &get_mc));
    let tx_mc = tr.pop_tx();
    let mut off = 22usize;
    assert_eq!(u16::from_be_bytes([tx_mc[off + 1], tx_mc[off + 2]]), CTC_LEAF_MCAST_VLAN);
    assert_eq!(tx_mc[off + 3], 7); // Op(1) + 3 * VID(2)
    assert_eq!(tx_mc[off + 4], CTC_MCAST_OP_LIST);
    assert_eq!(u16::from_be_bytes([tx_mc[off + 5], tx_mc[off + 6]]), 50);
    assert_eq!(u16::from_be_bytes([tx_mc[off + 7], tx_mc[off + 8]]), 85);
    assert_eq!(u16::from_be_bytes([tx_mc[off + 9], tx_mc[off + 10]]), 60);
    off += 11;
    assert_eq!(u16::from_be_bytes([tx_mc[off + 1], tx_mc[off + 2]]), CTC_LEAF_MCAST_TAG_OPER);
    assert_eq!((tx_mc[off + 3], tx_mc[off + 4]), (5, CTC_MCAST_TAG_TRANSLATE));
    off += 9;
    assert_eq!(u16::from_be_bytes([tx_mc[off + 1], tx_mc[off + 2]]), CTC_LEAF_MCAST_CONTROL);
    assert_eq!((tx_mc[off + 3], tx_mc[off + 4], tx_mc[off + 5], tx_mc[off + 6]), (13, CTC_MCAST_OP_LIST, 1, 1));

    // Delete VID 50 then Clear
    let del_mc = [
        0x11, 0x11, 0x11, CTC_OPCODE_EXT_SET_REQ,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x41, 3, CTC_MCAST_OP_DEL, 0x00, 50,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x42, 1, CTC_MCAST_TAG_STRIP,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x44, 1, CTC_MCAST_OP_CLEAR,
        0x00,
    ];
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &del_mc));
    let _ = tr.pop_tx();
    assert_eq!(ctx.mcast_vids, vec![85, 60]);
    assert_eq!(ctc_session_state().mcast_tag_oper, vec![CTC_MCAST_TAG_STRIP]);
    assert_eq!(ctc_session_state().mcast_ctrl_count, 0);

    // Session reset restores all defaults
    oam_reset_state(&mut ctx);
    assert_eq!(ctc_session_state().fast_leave_admin_state, CTC_ADMIN_DEACTIVATED);
    assert_eq!(ctc_session_state().mcast_switch, CTC_MCAST_SWITCH_IGMP_SNOOPING);
    assert_eq!(ctc_session_state().mcast_tag_oper, vec![CTC_MCAST_TAG_KEEP]);
}

#[test]
fn test_ctc30_vlan_get_holdover_sla_port_and_actions() {
    let mut ctx = make_ctx(0x30);
    let mut tr = TestOamTransport::new(None);

    // Default VLAN GET returns 1B Transparent [0x00]
    let get_vlan = [0x11, 0x11, 0x11, CTC_OPCODE_EXT_VAR_REQ, CTC_BRANCH_EXT_ATTR, 0x00, 0x21, 0x00];
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &get_vlan));
    let tx = tr.pop_tx();
    assert_eq!(u16::from_be_bytes([tx[23], tx[24]]), CTC_LEAF_VLAN);
    assert_eq!((tx[25], tx[26]), (1, 0x00));

    // SET VLAN Tag VID 1213 + HoldoverConfig + EthPortPause + PortLoopDetect + ServiceSLA + ActivePONIF + Actions
    let set_all = [
        0x11, 0x11, 0x11, CTC_OPCODE_EXT_SET_REQ,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x21, 5, 0x01, 0x81, 0x00, 0x04, 0xbd,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x08, 8, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x01, 0xf4,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x0b, 1, 0x00,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x12, 1, 0x03,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x17, 4, 0x00, 0x00, 0x00, 0x02,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x06, 1, 0x00,
        IEEE_BRANCH_ACTION, 0x00, 0x05, 4, 0x00, 0x00, 0x00, 0x02,
        IEEE_BRANCH_ACTION, 0x00, 0x0b, 0x80,
        IEEE_BRANCH_ACTION, 0x00, 0x0c, 4, 0x00, 0x00, 0x00, 0x02,
        CTC_BRANCH_EXT_ACTION, 0x00, 0x01, 0x80,
        0x00,
    ];
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &set_all));
    let tx_set = tr.pop_tx();
    assert_eq!(tx_set[21], CTC_OPCODE_EXT_SET_RESP);
    // Verify ResetONU (0xC9/0x0001) and AutoNegRestart (0x09/0x000B) produced Set_OK (0x80)
    let dec = decode_epon_oam(&tx_set).expect("valid set response");
    assert!(dec.variables.iter().any(|v| v.branch == CTC_BRANCH_EXT_ACTION
        && v.leaf == CTC_ACTION_RESET_ONU
        && v.indication == Some(CTC_VAR_IND_OK)));
    assert!(dec.variables.iter().any(|v| v.branch == IEEE_BRANCH_ACTION
        && v.leaf == IEEE_LEAF_AUTONEG_RESTART
        && v.indication == Some(CTC_VAR_IND_OK)));
    assert!(dec.variables.iter().any(|v| v.branch == IEEE_BRANCH_ACTION
        && v.leaf == IEEE_LEAF_PHY_ADMIN_CTRL
        && v.indication == Some(CTC_VAR_IND_OK)));
    assert!(dec.variables.iter().any(|v| v.branch == IEEE_BRANCH_ACTION
        && v.leaf == IEEE_LEAF_AUTONEG_ADMIN_CTRL
        && v.indication == Some(CTC_VAR_IND_OK)));

    // GET all those attributes back
    let get_all = [
        0x11, 0x11, 0x11, CTC_OPCODE_EXT_VAR_REQ,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x21,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x08,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x0b,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x0d,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x11,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x12,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x17,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x06,
        IEEE_BRANCH_ATTR, 0x00, 0x25,
        IEEE_BRANCH_ATTR, 0x00, 0x4f,
        0x00,
    ];
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &get_all));
    let tx_get = tr.pop_tx();
    let dget = decode_epon_oam(&tx_get).expect("valid get response");
    assert_eq!(dget.variables.len(), 10);
    assert_eq!(dget.variables[0].leaf, CTC_LEAF_VLAN);
    assert!(dget.variables[0].detail.contains("vid=1213"));
    assert_eq!(dget.variables[1].leaf, CTC_LEAF_HOLDOVER_CFG);
    assert!(dget.variables[1].detail.contains("Activated(2)"));
    assert!(dget.variables[1].detail.contains("500ms"));
    assert_eq!(dget.variables[2].leaf, CTC_LEAF_ACTIVE_PON_IF);
    assert_eq!(dget.variables[3].leaf, CTC_LEAF_PWR_SAVE_CAP);
    assert_eq!(dget.variables[4].leaf, CTC_LEAF_ETH_LINK_STATE);
    assert!(dget.variables[4].detail.contains("Up(1)"));
    assert_eq!(dget.variables[5].leaf, CTC_LEAF_ETH_PORT_PAUSE);
    assert!(dget.variables[5].detail.contains("0x03"));
    assert_eq!(dget.variables[6].leaf, CTC_LEAF_PORT_LOOP_DETECT);
    assert!(dget.variables[6].detail.contains("Activated(2)"));
    assert_eq!(dget.variables[7].leaf, CTC_LEAF_SERVICE_SLA);
    assert_eq!(dget.variables[8].leaf, IEEE_LEAF_PHY_ADMIN_STATE);
    assert_eq!(dget.variables[9].leaf, IEEE_LEAF_AUTONEG_ADMIN_STATE);
    ctc_reset_state();
}

#[test]
fn test_ctc30_optical_ddm_real_telemetry_shm_encoding_and_safe_fallback() {
    // 1. SFF-8472 / CTC 3.0 10B encode/decode roundtrip (positive & negative temp, LOS)
    let raw = encode_ddm_10b(40.5, 3.300, 12.5, 3.0103, -20.0);
    assert_eq!(raw, [0x28, 0x80, 0x80, 0xe8, 0x18, 0x6a, 0x4e, 0x20, 0x00, 0x64]);
    let dec = decode_ddm_10b(&raw);
    assert!((dec.temp_c - 40.5).abs() < 0.01);
    assert!((dec.vcc_v - 3.300).abs() < 0.001);
    assert!((dec.tx_bias_ma - 12.5).abs() < 0.01);
    assert!((dec.tx_power_dbm - 3.0103).abs() < 0.02);
    assert!((dec.rx_power_dbm - (-20.0)).abs() < 0.02);

    let cold = encode_ddm_10b(-5.25, 3.25, 0.0, -40.0, -40.0);
    assert_eq!(&cold[0..2], &((-1344i16).to_be_bytes()));
    assert_eq!(&cold[6..10], &[0, 0, 0, 0]);
    let cold_dec = decode_ddm_10b(&cold);
    assert!((cold_dec.temp_c - (-5.25)).abs() < 0.01);
    assert_eq!(cold_dec.rx_power_dbm, -40.0);

    // 2. SHM snapshot -> 10B CTC DDM conversion
    let mut snap = zte_pon_shm::default();
    assert!(encode_shm_ddm_10b(&snap).is_none()); // opt_valid_ddm == 0
    snap.opt_valid_ddm = 1;
    snap.opt_temp_x100 = 4050;
    snap.opt_vcc_mv = 3300;
    snap.opt_bias_ua10 = 1250;
    snap.opt_tx_dbm_x100 = 301;
    snap.opt_rx_dbm_x100 = -2000;
    let shm_raw = encode_shm_ddm_10b(&snap).expect("valid SHM DDM");
    assert_eq!(&shm_raw[0..6], &[0x28, 0x80, 0x80, 0xe8, 0x18, 0x6a]);
    assert_eq!(&shm_raw[8..10], &[0x00, 0x64]);
    assert!((decode_ddm_10b(&shm_raw).tx_power_dbm - 3.01).abs() < 0.02);

    // When rx_los=1, RX optical power encodes as 0 (-40 dBm)
    snap.rx_los = 1;
    let los_raw = encode_shm_ddm_10b(&snap).expect("valid SHM DDM under LOS");
    assert_eq!(&los_raw[8..10], &[0x00, 0x00]);

    // 3. OAM GET 0xC7/0x0005 returns live transport DDM when available
    let mut ctx = make_ctx(0x30);
    let mut tr_live = TestOamTransport::new(Some(raw));
    let get_ddm = [0x11, 0x11, 0x11, CTC_OPCODE_EXT_VAR_REQ, CTC_BRANCH_EXT_ATTR, 0x00, 0x05, 0x00];
    oam_process_frame_with(&mut ctx, &mut tr_live, &make_olt_frame(0x0050, 0xfe, &get_ddm));
    let tx_live = tr_live.pop_tx();
    assert_eq!(u16::from_be_bytes([tx_live[23], tx_live[24]]), CTC_LEAF_OPTICAL_DIAG);
    assert_eq!(tx_live[25], 10);
    assert_eq!(&tx_live[26..36], &raw);

    // 4. OAM GET 0xC7/0x0005 safely falls back to DEFAULT_OPTICAL_DDM_RAW when hardware absent
    let mut tr_none = TestOamTransport::new(None);
    oam_process_frame_with(&mut ctx, &mut tr_none, &make_olt_frame(0x0050, 0xfe, &get_ddm));
    let tx_fb = tr_none.pop_tx();
    assert_eq!(tx_fb[25], 10);
    assert_eq!(&tx_fb[26..36], &DEFAULT_OPTICAL_DDM_RAW);

    // 5. LinuxOamTransport::get_optical_ddm_raw never panics on host without /dev/i2c or SHM
    let mut linux_tr = LinuxOamTransport;
    let _ = linux_tr.get_optical_ddm_raw(&ctx);
}

#[test]
fn test_decode_epon_oam_all_codes_framings_and_gpon_omci_disjointness() {
    // 1. Flags helpers
    assert_eq!(oam_flag_names(0x0050), vec!["local_stable", "remote_stable"]);
    assert_eq!(oam_flags_short(0x0050), "LS,RS");
    assert_eq!(oam_flags_short(0x0028), "LE,RE");

    // 2. Ethernet Information OAMPDU (CTC 3.0 7B Confirm)
    let info_body = [
        0x01, 16, 0x01, 0x00, 0x05, 0x00, 0x14, 0x05, 0xee, 0x11, 0x11, 0x11, b'O', b'P', b'L', 0,
        0x02, 16, 0x01, 0x00, 0x02, 0x00, 0x15, 0x05, 0xee, 0x11, 0x11, 0x11, 0, 1, 2, 3,
        0xfe, 7, 0x11, 0x11, 0x11, 0x01, 0x30, 0x00,
    ];
    let info_frame = make_olt_frame(0x0050, 0x00, &info_body);
    let d = decode_epon_oam(&info_frame).expect("decode Info Ethernet frame");
    assert_eq!(d.framing, OamFraming::Ethernet);
    assert_eq!(d.dst_mac, Some(SLOW_PROTO_MAC));
    assert_eq!(d.ethertype, Some(0x8809));
    assert_eq!(d.code_name, "Information");
    assert!(d.summary.contains("CTC(confirm sup=1 ver=0x30)"));

    // 3. EventNotification (0x01), LoopbackControl (0x04), EtherType framing, Bare PDU framing
    let ev_eth = [0x88, 0x09, 0x03, 0x00, 0x50, 0x01, 0x00, 0x07, 0x02, 26, 0, 0];
    let dev = decode_epon_oam(&ev_eth).expect("decode EventNotification EtherType");
    assert_eq!(dev.framing, OamFraming::EtherType);
    assert_eq!(dev.code_name, "EventNotification");
    assert!(dev.summary.contains("seq=7"));
    assert!(dev.summary.contains("ErroredFrame"));

    let lb_bare = [0x03, 0x00, 0x50, 0x04, 0x01];
    let dlb = decode_epon_oam(&lb_bare).expect("decode LoopbackControl bare PDU");
    assert_eq!(dlb.framing, OamFraming::BarePdu);
    assert_eq!(dlb.code_name, "LoopbackControl");
    assert!(dlb.summary.contains("EnableRemoteLoopback"));

    // 4. Truncated 64B capture of 54B ONU-SN does not panic and decodes prefix cleanly
    let mut sn_resp = vec![0x11, 0x11, 0x11, CTC_OPCODE_EXT_VAR_RESP, 0xc7, 0x00, 0x01, 54];
    sn_resp.extend_from_slice(b"ZTEG17N6");
    sn_resp.extend_from_slice(&[0x02, 0x27, 0x91, 0x33, 0x00, 0x01]);
    sn_resp.resize(8 + 54, 0);
    let sn_frame = make_olt_frame(0x0050, 0xfe, &sn_resp);
    let dsn = decode_epon_oam(&sn_frame[..64]).expect("decode truncated 64B ONU-SN");
    assert!(dsn.is_ctc);
    assert_eq!(dsn.variables.len(), 1);
    assert_eq!(dsn.variables[0].name, "ONU-SN");
    assert!(dsn.variables[0].truncated);
    assert!(dsn.variables[0].detail.contains("vendor=ZTEG"));
    assert!(dsn.variables[0].detail.contains("model=17N6"));

    // 5. Auth Response redacts password and Churning redacts raw key bytes
    let mut auth_resp = vec![0x11, 0x11, 0x11, CTC_OPCODE_ONU_AUTH, 0x02, 0x00, 37, 0x01];
    let mut loid24 = [0u8; 24];
    loid24[..8].copy_from_slice(b"USER1234");
    let mut pw12 = [0u8; 12];
    pw12[..8].copy_from_slice(b"TOPSEC99");
    auth_resp.extend_from_slice(&loid24);
    auth_resp.extend_from_slice(&pw12);
    let dauth = decode_epon_oam(&make_olt_frame(0x0050, 0xfe, &auth_resp)).unwrap();
    assert!(dauth.summary.contains("loid=USER1234"));
    assert!(dauth.summary.contains("has_passwd=true"));
    assert!(!dauth.summary.contains("TOPSEC99"));

    let churn_resp = [
        0x11, 0x11, 0x11, CTC_OPCODE_CHURNING, 0x01, 0x01,
        0xde, 0xad, 0xbe, 0xef, 0x11, 0x22, 0x33, 0x44, 0x55,
    ];
    let dch = decode_epon_oam(&make_olt_frame(0x0050, 0xfe, &churn_resp)).unwrap();
    assert!(dch.summary.contains("NewChurningKey key_idx=1 (9B)"));
    assert!(!dch.summary.contains("deadbeef"));

    // 6. GPON OMCI frames MUST NEVER be misclassified as EPON OAM (even adversarial ones!)
    let mut omci_base = [0u8; 44];
    omci_base[0..8].copy_from_slice(&[0x03, 0x00, 0x49, 0x0a, 0x01, 0x00, 0x00, 0x00]);
    omci_base[12..15].copy_from_slice(&[0x88, 0x09, 0x03]); // embedded 0x880903 in payload!
    assert!(decode_epon_oam(&omci_base).is_none());

    let mut omci_ext = [0u8; 48];
    omci_ext[0..10].copy_from_slice(&[0x03, 0x00, 0x49, 0x0b, 0x00, 0x02, 0x00, 0x00, 0x00, 0x10]);
    omci_ext[12..15].copy_from_slice(&[0x88, 0x09, 0x03]);
    assert!(decode_epon_oam(&omci_ext).is_none());
}

#[test]
fn test_ctc30_per_port_context_isolation_0x36_and_0x37() {
    let mut ctx = make_ctx(0x30);
    let mut tr = TestOamTransport::new(None);

    // 1. Port 1 (0x37): EthPortPause=1, PHY=Deactivated(1), VLAN=Tag 100
    //    Port 2 (0x37): EthPortPause=0, PHY=Activated(2), VLAN=Tag 200
    let set_ports = [
        0x11, 0x11, 0x11, CTC_OPCODE_EXT_SET_REQ,
        CTC_BRANCH_OBJ_CTX_21, 0x00, 0x01, 4, 0x01, 0x00, 0x00, 0x01,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x12, 1, 0x01,
        IEEE_BRANCH_ACTION, 0x00, 0x05, 4, 0x00, 0x00, 0x00, 0x01,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x21, 5, 0x01, 0x81, 0x00, 0x00, 100,
        CTC_BRANCH_OBJ_CTX_21, 0x00, 0x01, 4, 0x01, 0x00, 0x00, 0x02,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x12, 1, 0x00,
        IEEE_BRANCH_ACTION, 0x00, 0x05, 4, 0x00, 0x00, 0x00, 0x02,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x21, 5, 0x01, 0x81, 0x00, 0x00, 200,
        0x00,
    ];
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &set_ports));
    let tx_set = tr.pop_tx();
    assert_eq!(tx_set[21], CTC_OPCODE_EXT_SET_RESP);

    // 2. GET Port 1 via CTC 2.0 (0x36) and Port 2 / untouched Port 3 via 0x37
    let get_ports = [
        0x11, 0x11, 0x11, CTC_OPCODE_EXT_VAR_REQ,
        CTC_BRANCH_OBJ_CTX_20, 0x00, 0x01, 1, 0x01,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x12,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x11,
        IEEE_BRANCH_ATTR, 0x00, 0x25,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x21,
        CTC_BRANCH_OBJ_CTX_21, 0x00, 0x01, 4, 0x01, 0x00, 0x00, 0x02,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x12,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x11,
        IEEE_BRANCH_ATTR, 0x00, 0x25,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x21,
        CTC_BRANCH_OBJ_CTX_21, 0x00, 0x01, 4, 0x01, 0x00, 0x00, 0x03,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x21,
        0x00,
    ];
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &get_ports));
    let tx_get = tr.pop_tx();
    let dec = decode_epon_oam(&tx_get).expect("valid per-port GET response");
    assert_eq!(dec.variables.len(), 12);
    // Port 1: pause=0x01, link=Down(0), phy=Deactivated(1), vlan=Tag 100
    assert!(dec.variables[1].detail.contains("0x01"));
    assert!(dec.variables[2].detail.contains("Down(0)"));
    assert!(dec.variables[3].detail.contains("Deactivated(1)"));
    assert!(dec.variables[4].detail.contains("vid=100"));
    // Port 2: pause=0x00, link=Up(1), phy=Activated(2), vlan=Tag 200
    assert!(dec.variables[6].detail.contains("0x00"));
    assert!(dec.variables[7].detail.contains("Up(1)"));
    assert!(dec.variables[8].detail.contains("Activated(2)"));
    assert!(dec.variables[9].detail.contains("vid=200"));
    // Port 3 (never configured): Transparent(0), does NOT leak Port 1/2 VIDs
    assert!(dec.variables[11].detail.contains("Transparent(0)"));
    ctc_reset_state();
}

#[test]
fn test_ctc30_mcast_control_incremental_add_dedup_cap_and_individual_delete() {
    let mut ctx = make_ctx(0x30);
    let mut tr = TestOamTransport::new(None);

    let e1: [u8; 10] = [0x00, 0x01, 0x01, 0x00, 0x5e, 0x00, 0x01, 0x01, 0x00, 50];
    let e2: [u8; 10] = [0x00, 0x01, 0x01, 0x00, 0x5e, 0x00, 0x01, 0x02, 0x00, 60];
    let e3: [u8; 10] = [0x00, 0x02, 0x01, 0x00, 0x5e, 0x00, 0x01, 0x03, 0x00, 70];

    let build_mc_set = |op: u8, ctype: u8, recs: &[[u8; 10]]| -> Vec<u8> {
        let mut p = vec![
            0x11,
            0x11,
            0x11,
            CTC_OPCODE_EXT_SET_REQ,
            CTC_BRANCH_EXT_ATTR,
            0x00,
            0x44,
            (3 + recs.len() * 10) as u8,
            op,
            ctype,
            recs.len() as u8,
        ];
        for r in recs {
            p.extend_from_slice(r);
        }
        p.push(0x00);
        p
    };

    // 1. Two successive 1-entry Add requests merge rather than overwrite
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &build_mc_set(CTC_MCAST_OP_ADD, 0x01, &[e1])));
    assert_eq!(tr.pop_tx()[25], CTC_VAR_IND_OK);
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &build_mc_set(CTC_MCAST_OP_ADD, 0x01, &[e2])));
    assert_eq!(tr.pop_tx()[25], CTC_VAR_IND_OK);
    // Duplicate Add of e1 deduplicates cleanly
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &build_mc_set(CTC_MCAST_OP_ADD, 0x01, &[e1])));
    assert_eq!(tr.pop_tx()[25], CTC_VAR_IND_OK);

    let st = ctc_session_state();
    assert_eq!(st.mcast_ctrl_count, 2);
    assert_eq!(st.mcast_ctrl_entries.len(), 20);
    assert_eq!(&st.mcast_ctrl_entries[0..10], &e1);
    assert_eq!(&st.mcast_ctrl_entries[10..20], &e2);

    // 2. Delete single record e1 from 2-entry table leaves only e2
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &build_mc_set(CTC_MCAST_OP_DEL, 0x01, &[e1])));
    assert_eq!(tr.pop_tx()[25], CTC_VAR_IND_OK);
    let get_mc = [0x11, 0x11, 0x11, CTC_OPCODE_EXT_VAR_REQ, CTC_BRANCH_EXT_ATTR, 0x00, 0x44, 0x00];
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &get_mc));
    let tx_get = tr.pop_tx();
    assert_eq!((tx_get[25], tx_get[26], tx_get[27], tx_get[28]), (13, CTC_MCAST_OP_LIST, 0x01, 1));
    assert_eq!(&tx_get[29..39], &e2);

    // 3. Add e3 + fill up to 12 entries (120B <= 124B); 13th entry MUST fail with NO_RESOURCE (0x87)
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &build_mc_set(CTC_MCAST_OP_ADD, 0x01, &[e3])));
    assert_eq!(tr.pop_tx()[25], CTC_VAR_IND_OK);
    assert_eq!(ctc_session_state().mcast_ctrl_count, 2);

    for idx in 4u8..=13u8 {
        let rec = [0x00, 0x01, 0x01, 0x00, 0x5e, 0x00, 0x02, idx, 0x00, 80];
        oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &build_mc_set(CTC_MCAST_OP_ADD, 0x01, &[rec])));
        assert_eq!(tr.pop_tx()[25], CTC_VAR_IND_OK);
    }
    assert_eq!(ctc_session_state().mcast_ctrl_count, 12);
    assert_eq!(ctc_session_state().mcast_ctrl_entries.len(), 120);

    let overflow_rec = [0x00, 0x01, 0x01, 0x00, 0x5e, 0x00, 0x02, 0xff, 0x00, 81];
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &build_mc_set(CTC_MCAST_OP_ADD, 0x01, &[overflow_rec])));
    assert_eq!(tr.pop_tx()[25], CTC_VAR_IND_NO_RESOURCE);
    assert_eq!(ctc_session_state().mcast_ctrl_count, 12);
    ctc_reset_state();
}

#[test]
fn test_ctc30_vlan_over_96b_readback_and_peer_rediscovery_clears_cache() {
    let mut ctx = make_ctx(0x30);
    let mut tr = TestOamTransport::new(None);

    // 1. First install a short 5-byte Tag VLAN (VID 100) on Port 1
    let set_short = [
        0x11, 0x11, 0x11, CTC_OPCODE_EXT_SET_REQ,
        CTC_BRANCH_OBJ_CTX_21, 0x00, 0x01, 4, 0x01, 0x00, 0x00, 0x01,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x21, 5, 0x01, 0x81, 0x00, 0x00, 100,
        0x00,
    ];
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &set_short));
    let _ = tr.pop_tx();

    // 2. Replace with a valid 101-byte mode-2 Translation payload (12 pairs = 5 + 12*8 = 101B)
    let mut vlan_101 = Vec::with_capacity(101);
    vlan_101.extend_from_slice(&[0x02, 0x81, 0x00, 0x00, 0x01]);
    for i in 0u16..12u16 {
        let u_vid = 100 + i;
        let a_vid = 200 + i;
        vlan_101.extend_from_slice(&[0x81, 0x00]);
        vlan_101.extend_from_slice(&u_vid.to_be_bytes());
        vlan_101.extend_from_slice(&[0x81, 0x00]);
        vlan_101.extend_from_slice(&a_vid.to_be_bytes());
    }
    assert_eq!(vlan_101.len(), 101);

    let mut set_101 = vec![
        0x11, 0x11, 0x11, CTC_OPCODE_EXT_SET_REQ,
        CTC_BRANCH_OBJ_CTX_21, 0x00, 0x01, 4, 0x01, 0x00, 0x00, 0x01,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x21, 101,
    ];
    set_101.extend_from_slice(&vlan_101);
    set_101.push(0x00);
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &set_101));
    let tx_set = tr.pop_tx();
    assert_eq!(tx_set[33], CTC_VAR_IND_OK);

    // 3. GET Port 1 VLAN MUST return the exact 101B payload (never stale 5B Tag 100!)
    let get_p1 = [
        0x11, 0x11, 0x11, CTC_OPCODE_EXT_VAR_REQ,
        CTC_BRANCH_OBJ_CTX_21, 0x00, 0x01, 4, 0x01, 0x00, 0x00, 0x01,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x21,
        0x00,
    ];
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &get_p1));
    let tx_get = tr.pop_tx();
    assert_eq!(tx_get[33], 101);
    assert_eq!(&tx_get[34..34 + 101], vlan_101.as_slice());

    // 4. Peer-initiated OAM rediscovery (Information PDU with flags=0x0008) MUST wipe CTC cache
    let olt_local_tlv: [u8; 17] = [
        0x01, 16, 0x01, 0x00, 0x02, 0x00, 0x15, 0x05, 0xee,
        0x11, 0x11, 0x11, 0x00, 0x01, 0x02, 0x03, 0x00,
    ];
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0008, 0x00, &olt_local_tlv));
    let _ = tr.pop_tx();
    assert!(ctx.flows.is_empty());
    assert!(ctc_session_state().ports.is_empty());

    // Subsequent GET Port 1 VLAN returns clean Transparent [0x00]
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &get_p1));
    let tx_after = tr.pop_tx();
    assert_eq!((tx_after[33], tx_after[34]), (1, 0x00));
    ctc_reset_state();
}

#[test]
fn test_ctc30_hardening_mcast_dirty_tag_oper_autoneg_ddm_floor_and_64b_offer() {
    let mut ctx = make_ctx(0x30);
    let mut tr = TestOamTransport::new(None);

    // 1. 0xC7/0x0044 Add / individual Delete / count=0 Delete / Clear mark datapath_dirty + due_ms
    let e1: [u8; 10] = [0x00, 0x01, 0x01, 0x00, 0x5e, 0x00, 0x01, 0x01, 0x00, 50];
    let mut mc_add = vec![
        0x11, 0x11, 0x11, CTC_OPCODE_EXT_SET_REQ,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x44, 13, CTC_MCAST_OP_ADD, 0x01, 0x01,
    ];
    mc_add.extend_from_slice(&e1);
    mc_add.push(0x00);

    ctx.datapath_dirty = false;
    ctx.datapath_due_ms = 0;
    tr.now_ms = 60_000;
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &mc_add));
    assert_eq!(tr.pop_tx()[25], CTC_VAR_IND_OK);
    assert!(ctx.datapath_dirty);
    assert_eq!(ctx.datapath_due_ms, 60_100);

    ctx.datapath_dirty = false;
    ctx.datapath_due_ms = 0;
    tr.now_ms = 60_100;
    let mut mc_del = mc_add.clone();
    mc_del[8] = CTC_MCAST_OP_DEL;
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &mc_del));
    assert_eq!(tr.pop_tx()[25], CTC_VAR_IND_OK);
    assert!(ctx.datapath_dirty);
    assert_eq!(ctx.datapath_due_ms, 60_200);

    // Re-add then Delete with count=0 clears table and marks datapath_dirty
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &mc_add));
    let _ = tr.pop_tx();
    assert_eq!(ctc_session_state().mcast_ctrl_count, 1);

    ctx.datapath_dirty = false;
    ctx.datapath_due_ms = 0;
    tr.now_ms = 60_200;
    let mc_del_zero = [
        0x11, 0x11, 0x11, CTC_OPCODE_EXT_SET_REQ,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x44, 3, CTC_MCAST_OP_DEL, 0x01, 0x00,
        0x00,
    ];
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &mc_del_zero));
    assert_eq!(tr.pop_tx()[25], CTC_VAR_IND_OK);
    assert_eq!(ctc_session_state().mcast_ctrl_count, 0);
    assert!(ctx.datapath_dirty);
    assert_eq!(ctx.datapath_due_ms, 60_300);

    // Clear (0x02) marks datapath_dirty
    ctx.datapath_dirty = false;
    ctx.datapath_due_ms = 0;
    tr.now_ms = 60_300;
    let mc_clear = [
        0x11, 0x11, 0x11, CTC_OPCODE_EXT_SET_REQ,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x44, 1, CTC_MCAST_OP_CLEAR,
        0x00,
    ];
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &mc_clear));
    assert_eq!(tr.pop_tx()[25], CTC_VAR_IND_OK);
    assert!(ctx.datapath_dirty);
    assert_eq!(ctx.datapath_due_ms, 60_400);

    // 2. 0xC7/0x0042 MulticastTagOper: strict w==1 for mode 0/1; mode 2 supports 1+4N and 2+4N
    let tag_check = [
        0x11, 0x11, 0x11, CTC_OPCODE_EXT_SET_REQ,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x42, 2, CTC_MCAST_TAG_KEEP, 0x00,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x42, 2, CTC_MCAST_TAG_STRIP, 0x00,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x42, 2, CTC_MCAST_TAG_TRANSLATE, 0x00,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x42, 6, CTC_MCAST_TAG_TRANSLATE, 0x02, 0x00, 77, 0x00, 99,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x42, 6, CTC_MCAST_TAG_TRANSLATE, 0x01, 0x00, 77, 0x00, 99,
        0x00,
    ];
    ctx.mcast_vids.clear();
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &tag_check));
    let tx_tag = tr.pop_tx();
    assert_eq!(tx_tag[25], CTC_VAR_IND_BAD_PARAM);
    assert_eq!(tx_tag[29], CTC_VAR_IND_BAD_PARAM);
    assert_eq!(tx_tag[33], CTC_VAR_IND_BAD_PARAM);
    assert_eq!(tx_tag[37], CTC_VAR_IND_BAD_PARAM);
    assert_eq!(tx_tag[41], CTC_VAR_IND_OK);
    assert_eq!(ctx.mcast_vids, vec![77]);

    let get_tag = [
        0x11, 0x11, 0x11, CTC_OPCODE_EXT_VAR_REQ,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x42,
        0x00,
    ];
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &get_tag));
    let tx_tag_get = tr.pop_tx();
    let dec_tag = decode_epon_oam(&tx_tag_get).expect("decode 2+4N tag oper GET");
    assert_eq!(dec_tag.variables[0].leaf, CTC_LEAF_MCAST_TAG_OPER);
    assert!(dec_tag.variables[0].detail.contains("77->99"));

    // 3. 0x09/0x000b guards sel.valid & w==0x80; invalid 0x37/0x36 rejects per-port leaves
    let act_guard = [
        0x11, 0x11, 0x11, CTC_OPCODE_EXT_SET_REQ,
        CTC_BRANCH_OBJ_CTX_21, 0x00, 0x01, 4, 0x01, 0x00, 0x00, 0x01,
        IEEE_BRANCH_ACTION, 0x00, 0x0b, 0x80,
        IEEE_BRANCH_ACTION, 0x00, 0x0b, 0x86,
        IEEE_BRANCH_ACTION, 0x00, 0x0b, 4, 0x00, 0x00, 0x00, 0x01,
        CTC_BRANCH_OBJ_CTX_21, 0x00, 0x01, 4, 0x05, 0x00, 0x00, 0x01,
        IEEE_BRANCH_ACTION, 0x00, 0x0b, 0x80,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x42, 1, CTC_MCAST_TAG_KEEP,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x44, 1, CTC_MCAST_OP_CLEAR,
        0x00,
    ];
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &act_guard));
    let tx_act = tr.pop_tx();
    let mut off = 22usize;
    assert_eq!((tx_act[off], tx_act[off + 3]), (CTC_BRANCH_OBJ_CTX_21, 4));
    off += 8;
    assert_eq!((tx_act[off], tx_act[off + 2], tx_act[off + 3]), (IEEE_BRANCH_ACTION, 0x0b, CTC_VAR_IND_OK));
    off += 4;
    // w=0x86 skipped; w=4 rejected with 0x86
    assert_eq!((tx_act[off], tx_act[off + 2], tx_act[off + 3]), (IEEE_BRANCH_ACTION, 0x0b, CTC_VAR_IND_BAD_PARAM));
    off += 4;
    assert_eq!((tx_act[off], tx_act[off + 4]), (CTC_BRANCH_OBJ_CTX_21, 0x05));
    off += 8;
    assert_eq!((tx_act[off], tx_act[off + 2], tx_act[off + 3]), (IEEE_BRANCH_ACTION, 0x0b, CTC_VAR_IND_BAD_PARAM));
    off += 4;
    assert_eq!((tx_act[off], tx_act[off + 2], tx_act[off + 3]), (CTC_BRANCH_EXT_ATTR, 0x42, CTC_VAR_IND_BAD_PARAM));
    off += 4;
    assert_eq!((tx_act[off], tx_act[off + 2], tx_act[off + 3]), (CTC_BRANCH_EXT_ATTR, 0x44, CTC_VAR_IND_BAD_PARAM));

    // Invalid port context GET on per-port leaves returns 0x86, while valid port returns new leaves
    let get_bad_port = [
        0x11, 0x11, 0x11, CTC_OPCODE_EXT_VAR_REQ,
        CTC_BRANCH_OBJ_CTX_20, 0x00, 0x01, 1, 0x40,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x13,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x16,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x21,
        0x00,
    ];
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &get_bad_port));
    let tx_bad = tr.pop_tx();
    assert_eq!(tx_bad[22 + 5 + 3], CTC_VAR_IND_BAD_PARAM);
    assert_eq!(tx_bad[22 + 5 + 7], CTC_VAR_IND_BAD_PARAM);
    assert_eq!(tx_bad[22 + 5 + 11], CTC_VAR_IND_BAD_PARAM);

    let get_ext = [
        0x11, 0x11, 0x11, CTC_OPCODE_EXT_VAR_REQ,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x0e,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x0f,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x13,
        CTC_BRANCH_EXT_ATTR, 0x00, 0x16,
        0x00,
    ];
    oam_process_frame_with(&mut ctx, &mut tr, &make_olt_frame(0x0050, 0xfe, &get_ext));
    let d_ext = decode_epon_oam(&tr.pop_tx()).expect("decode ext GET");
    assert_eq!(d_ext.variables.len(), 4);
    assert_eq!((d_ext.variables[0].leaf, d_ext.variables[0].width), (CTC_LEAF_PWR_SAVE_CFG, Some(7)));
    assert_eq!((d_ext.variables[1].leaf, d_ext.variables[1].width), (CTC_LEAF_ONU_PROTECT, Some(4)));
    assert_eq!((d_ext.variables[2].leaf, d_ext.variables[2].width), (CTC_LEAF_ETH_PORT_POLICING, Some(1)));
    assert_eq!((d_ext.variables[3].leaf, d_ext.variables[3].width), (CTC_LEAF_ETH_PORT_DS_RATE, Some(1)));

    // 4. DDM -40.0 dBm floor (raw <= 1) & all-zero transport guard
    assert_eq!(scale_optical_uw10(0, 6.0), 0);
    assert_eq!(scale_optical_uw10(1, 6.0), 1);
    assert_eq!(scale_optical_uw10(100, 0.0), 100);
    assert_eq!(scale_optical_uw10(100, 3.0103), 200);
    assert_eq!(scale_optical_uw10(50_000, 10.0), u16::MAX);
    let floor_raw = [0x28, 0x80, 0x80, 0xe8, 0x18, 0x6a, 0x00, 0x01, 0x00, 0x01];
    let floor_dec = decode_ddm_10b(&floor_raw);
    assert_eq!(floor_dec.tx_power_dbm, -40.0);
    assert_eq!(floor_dec.rx_power_dbm, -40.0);

    let mut tr_zero = TestOamTransport::new(Some([0u8; 10]));
    let get_ddm = [0x11, 0x11, 0x11, CTC_OPCODE_EXT_VAR_REQ, CTC_BRANCH_EXT_ATTR, 0x00, 0x05, 0x00];
    oam_process_frame_with(&mut ctx, &mut tr_zero, &make_olt_frame(0x0050, 0xfe, &get_ddm));
    let tx_zero = tr_zero.pop_tx();
    assert_eq!(&tx_zero[26..36], &DEFAULT_OPTICAL_DDM_RAW);

    // 5. 64B-truncated Info OAMPDU with 19B CTC 0xFE Offer TLV (off=50, 50+19=69 > 64) still decodes
    let mut offer_body = Vec::new();
    offer_body.extend_from_slice(&[
        0x01, 16, 0x01, 0x00, 0x05, 0x00, 0x14, 0x05, 0xee, 0x11, 0x11, 0x11, b'O', b'P', b'L', 0,
        0x02, 16, 0x01, 0x00, 0x02, 0x00, 0x15, 0x05, 0xee, 0x11, 0x11, 0x11, 0, 1, 2, 3,
        0xfe, 19, 0x11, 0x11, 0x11, 0x01, 0x00,
        0x11, 0x11, 0x11, 0x30,
        0x11, 0x11, 0x11, 0x21,
        0x11, 0x11, 0x11, 0x20,
        0x00,
    ]);
    let offer_frame = make_olt_frame(0x0050, 0x00, &offer_body);
    assert!(offer_frame.len() >= 69);
    let d_trunc = decode_epon_oam(&offer_frame[..64]).expect("decode 64B truncated CTC Offer Info");
    assert!(d_trunc.summary.contains("CTC(offer=[0x30])"));
    ctc_reset_state();
}
