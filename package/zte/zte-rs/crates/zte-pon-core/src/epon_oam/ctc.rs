// SPDX-License-Identifier: GPL-2.0-only
//! CTC 2.0/2.1/3.0 Extended OAM handlers (Opcode `0x01` Get, `0x03` Set,
//! `0x05` LOID Auth, `0x09` Triple Churning) decoupled over [`OamTransport`].
//!
//! Covers China Telecom CTC 3.0 (YD/T 1475 / China Telecom EPON V3.0) extended
//! attributes (`0xC7`), extended actions (`0xC9`), IEEE 802.3 Clause 30
//! attributes/actions (`0x07`/`0x09`), and live SFF-8472 optical DDM telemetry
//! (`0xC7/0x0005`) with safe fallback when optical hardware is unavailable.

use crate::crypto::secure_zero;
use crate::epon_oam::proto::{
    epon_auth_is_mac_only, epon_auth_skip_loid, epon_maybe_mark_service_ready, pad_fixed_ascii,
    put_be16, put_be32, rd_be16, rd_be32, send_oam_pdu, OamTransport,
};
use crate::types::{auth_meaning_str, PonRuntimeState, LOG_ERR, LOG_NOTICE, LOG_WARNING};
use std::cell::RefCell;
use std::collections::BTreeMap;
use zte_sys::uapi_pon::{
    zte_pon_epon_churning, zte_pon_epon_ctrl, zte_pon_flow, ZTE_PON_EPON_CTRL_F_FEC_TX,
    ZTE_PON_EPON_CTRL_F_SILENCE, ZTE_PON_EPON_CTRL_F_WAN_EN, ZTE_PON_MAX_FLOWS,
    ZTE_PON_MODE_10GEPON_SYM, ZTE_PON_MODE_EPON, ZTE_PON_VLAN_PASS, ZTE_PON_VLAN_TRANSLATE,
};
use zte_sys::uapi_shm::zte_pon_shm;

// --- IEEE 802.3ah / CTC 3.0 Branch IDs ---
pub const IEEE_BRANCH_ATTR: u8 = 0x07;
pub const IEEE_BRANCH_ACTION: u8 = 0x09;
pub const CTC_BRANCH_OBJ_CTX_20: u8 = 0x36;
pub const CTC_BRANCH_OBJ_CTX_21: u8 = 0x37;
pub const CTC_BRANCH_EXT_ATTR: u8 = 0xc7;
pub const CTC_BRANCH_EXT_ACTION: u8 = 0xc9;

// --- IEEE 802.3ah / CTC 3.0 Variable Indication Codes ---
pub const CTC_VAR_IND_OK: u8 = 0x80;
pub const CTC_VAR_IND_TOO_LONG: u8 = 0x81;
pub const CTC_VAR_IND_BAD_PARAM: u8 = 0x86;
pub const CTC_VAR_IND_NO_RESOURCE: u8 = 0x87;

/// Maximum valid CTC variable container payload width (< 0x80; >= 0x80 are Indications).
pub const CTC_MAX_VAR_WIDTH: usize = 0x7f;
/// Maximum MulticastControl entry payload bytes (3B header + <= 124B entries = 127B).
pub const CTC_MCAST_CTRL_MAX_BYTES: usize = CTC_MAX_VAR_WIDTH - 3;
/// Cap distinct tracked UNI port contexts to bound memory on adversarial OAM inputs.
const CTC_MAX_TRACKED_PORTS: usize = 64;

// --- CTC Extended OAM Opcodes (OAM Code 0xFE, OUI 11:11:11) ---
pub const CTC_OPCODE_EXT_VAR_REQ: u8 = 0x01;
pub const CTC_OPCODE_EXT_VAR_RESP: u8 = 0x02;
pub const CTC_OPCODE_EXT_SET_REQ: u8 = 0x03;
pub const CTC_OPCODE_EXT_SET_RESP: u8 = 0x04;
pub const CTC_OPCODE_ONU_AUTH: u8 = 0x05;
pub const CTC_OPCODE_SW_UPGRADE: u8 = 0x06;
pub const CTC_OPCODE_CHURNING: u8 = 0x09;
pub const CTC_OPCODE_DBA: u8 = 0x0a;
pub const CTC_OPCODE_EVENT: u8 = 0xff;

// --- IEEE 802.3 Clause 30 Attribute Leaves (Branch 0x07) ---
pub const IEEE_LEAF_PHY_ADMIN_STATE: u16 = 0x0025;
pub const IEEE_LEAF_AUTONEG_ADMIN_STATE: u16 = 0x004f;
pub const IEEE_LEAF_FEC_ABILITY: u16 = 0x0139;
pub const IEEE_LEAF_FEC_MODE: u16 = 0x013a;

// --- IEEE 802.3 Clause 30 Action Leaves (Branch 0x09) ---
pub const IEEE_LEAF_PHY_ADMIN_CTRL: u16 = 0x0005;
pub const IEEE_LEAF_AUTONEG_RESTART: u16 = 0x000b;
pub const IEEE_LEAF_AUTONEG_ADMIN_CTRL: u16 = 0x000c;

// --- CTC 2.0/2.1/3.0 Extended Attribute Leaves (Branch 0xC7) ---
pub const CTC_LEAF_ONU_SN: u16 = 0x0001;
pub const CTC_LEAF_FIRMWARE_VER: u16 = 0x0002;
pub const CTC_LEAF_CHIPSET_ID: u16 = 0x0003;
pub const CTC_LEAF_ONU_CAP1: u16 = 0x0004;
pub const CTC_LEAF_OPTICAL_DIAG: u16 = 0x0005;
pub const CTC_LEAF_SERVICE_SLA: u16 = 0x0006;
pub const CTC_LEAF_ONU_CAP2: u16 = 0x0007;
pub const CTC_LEAF_HOLDOVER_CFG: u16 = 0x0008;
pub const CTC_LEAF_ACTIVE_PON_IF: u16 = 0x000b;
pub const CTC_LEAF_ONU_CAP3: u16 = 0x000c;
pub const CTC_LEAF_PWR_SAVE_CAP: u16 = 0x000d;
pub const CTC_LEAF_PWR_SAVE_CFG: u16 = 0x000e;
pub const CTC_LEAF_ONU_PROTECT: u16 = 0x000f;
pub const CTC_LEAF_ETH_LINK_STATE: u16 = 0x0011;
pub const CTC_LEAF_ETH_PORT_PAUSE: u16 = 0x0012;
pub const CTC_LEAF_ETH_PORT_POLICING: u16 = 0x0013;
pub const CTC_LEAF_ETH_PORT_DS_RATE: u16 = 0x0016;
pub const CTC_LEAF_PORT_LOOP_DETECT: u16 = 0x0017;
pub const CTC_LEAF_VLAN: u16 = 0x0021;
pub const CTC_LEAF_CLASS_MARKING: u16 = 0x0031;
pub const CTC_LEAF_MCAST_VLAN: u16 = 0x0041;
pub const CTC_LEAF_MCAST_TAG_OPER: u16 = 0x0042;
pub const CTC_LEAF_MCAST_SWITCH: u16 = 0x0043;
pub const CTC_LEAF_MCAST_CONTROL: u16 = 0x0044;
pub const CTC_LEAF_GROUP_NUM_MAX: u16 = 0x0045;
pub const CTC_LEAF_FAST_LEAVE_ABILITY: u16 = 0x0046;
pub const CTC_LEAF_FAST_LEAVE_ADMIN_STATE: u16 = 0x0047;
pub const CTC_LEAF_LLID_QUEUE_CFG: u16 = 0x0051;

// --- CTC 2.1/3.0 Extended Action Leaves (Branch 0xC9) ---
pub const CTC_ACTION_RESET_ONU: u16 = 0x0001;
pub const CTC_ACTION_SLEEP_CTRL: u16 = 0x0002;
pub const CTC_ACTION_FAST_LEAVE_ADMIN_CTRL: u16 = 0x0048;

// --- Standard CTC 3.0 Enum Values ---
pub const CTC_ADMIN_DEACTIVATED: u32 = 0x0000_0001;
pub const CTC_ADMIN_ACTIVATED: u32 = 0x0000_0002;

pub const CTC_MCAST_SWITCH_IGMP_SNOOPING: u8 = 0x00;
pub const CTC_MCAST_SWITCH_CTC_CONTROLLABLE: u8 = 0x01;

pub const CTC_MCAST_OP_DEL: u8 = 0x00;
pub const CTC_MCAST_OP_ADD: u8 = 0x01;
pub const CTC_MCAST_OP_CLEAR: u8 = 0x02;
pub const CTC_MCAST_OP_LIST: u8 = 0x03;

pub const CTC_MCAST_TAG_KEEP: u8 = 0x00;
pub const CTC_MCAST_TAG_STRIP: u8 = 0x01;
pub const CTC_MCAST_TAG_TRANSLATE: u8 = 0x02;

pub const CTC_FAST_LEAVE_MODE_IGMP_SNOOP_NON_FL: u32 = 0x0000_0000;
pub const CTC_FAST_LEAVE_MODE_CTC_CTRL_NON_FL: u32 = 0x0000_0001;
pub const CTC_FAST_LEAVE_MODE_MLD_SNOOP_NON_FL: u32 = 0x0000_0002;
pub const CTC_FAST_LEAVE_MODE_CTC_V6_NON_FL: u32 = 0x0000_0003;
pub const CTC_FAST_LEAVE_MODE_IGMP_SNOOP_FL: u32 = 0x0000_0010;
pub const CTC_FAST_LEAVE_MODE_CTC_CTRL_FL: u32 = 0x0000_0011;
pub const CTC_FAST_LEAVE_MODE_MLD_SNOOP_FL: u32 = 0x0000_0012;
pub const CTC_FAST_LEAVE_MODE_CTC_V6_FL: u32 = 0x0000_0013;

/// Safe nominal fallback for CTC `0xC7/0x0005` (`OpticalTransceiverDiagnosis`)
/// when BOSA I2C and SHM telemetry are unavailable (45.0C, 3.300V, 12.00mA, +1.76dBm, -20.00dBm).
pub const DEFAULT_OPTICAL_DDM_RAW: [u8; 10] = [
    0x2d, 0x00, // 45 * 256 = 45.00 C
    0x80, 0xe8, // 33000 * 100 uV = 3.300 V
    0x17, 0x70, // 6000 * 2 uA = 12.00 mA
    0x3a, 0x98, // 15000 * 0.1 uW = 1.500 mW (~+1.76 dBm)
    0x00, 0x64, // 100 * 0.1 uW = 0.010 mW (-20.00 dBm)
];

/// Decoded SFF-8472 / CTC `0xC7/0x0005` optical transceiver DDM telemetry.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct OpticalDdmReading {
    pub temp_c: f64,
    pub vcc_v: f64,
    pub tx_bias_ma: f64,
    pub tx_power_dbm: f64,
    pub rx_power_dbm: f64,
}

/// Encodes physical optical telemetry into the 10-byte Big-Endian SFF-8472 A2h /
/// CTC 3.0 `0xC7/0x0005` (`OpticalTransceiverDiagnosis`) wire representation:
/// - Temperature: `i16` BE, 1/256 degC
/// - Supply Voltage: `u16` BE, 100 uV
/// - TX Bias Current: `u16` BE, 2 uA
/// - TX Optical Power: `u16` BE, 0.1 uW
/// - RX Optical Power: `u16` BE, 0.1 uW
pub fn encode_ddm_10b(
    temp_c: f64,
    vcc_v: f64,
    tx_bias_ma: f64,
    tx_power_dbm: f64,
    rx_power_dbm: f64,
) -> [u8; 10] {
    let temp_raw = if temp_c.is_finite() {
        (temp_c * 256.0)
            .round()
            .clamp(i16::MIN as f64, i16::MAX as f64) as i16
    } else {
        0
    };
    let vcc_raw = if vcc_v.is_finite() {
        (vcc_v * 10_000.0).round().clamp(0.0, u16::MAX as f64) as u16
    } else {
        0
    };
    let bias_raw = if tx_bias_ma.is_finite() {
        (tx_bias_ma * 500.0).round().clamp(0.0, u16::MAX as f64) as u16
    } else {
        0
    };
    let dbm_to_raw = |dbm: f64| -> u16 {
        if !dbm.is_finite() || dbm <= -40.0 {
            return 0;
        }
        let mw = 10.0f64.powf(dbm / 10.0);
        (mw * 10_000.0).round().clamp(0.0, u16::MAX as f64) as u16
    };
    let tx_raw = dbm_to_raw(tx_power_dbm);
    let rx_raw = dbm_to_raw(rx_power_dbm);

    let mut out = [0u8; 10];
    out[0..2].copy_from_slice(&temp_raw.to_be_bytes());
    out[2..4].copy_from_slice(&vcc_raw.to_be_bytes());
    out[4..6].copy_from_slice(&bias_raw.to_be_bytes());
    out[6..8].copy_from_slice(&tx_raw.to_be_bytes());
    out[8..10].copy_from_slice(&rx_raw.to_be_bytes());
    out
}

/// Converts a populated `zte_pon_shm` snapshot's upstream BOSA optical telemetry
/// into CTC 3.0 `0xC7/0x0005` 10-byte Big-Endian DDM format.
pub fn encode_shm_ddm_10b(snap: &zte_pon_shm) -> Option<[u8; 10]> {
    if snap.opt_valid_ddm == 0 {
        return None;
    }
    let temp_c = (snap.opt_temp_x100 as f64) / 100.0;
    let vcc_v = (snap.opt_vcc_mv as f64) / 1000.0;
    let tx_bias_ma = (snap.opt_bias_ua10 as f64) / 100.0;
    let tx_dbm = (snap.opt_tx_dbm_x100 as f64) / 100.0;
    let rx_dbm = if snap.rx_los != 0 {
        -40.0
    } else {
        (snap.opt_rx_dbm_x100 as f64) / 100.0
    };
    let raw = encode_ddm_10b(temp_c, vcc_v, tx_bias_ma, tx_dbm, rx_dbm);
    if raw.iter().all(|&b| b == 0) {
        None
    } else {
        Some(raw)
    }
}

/// Scales a raw SFF-8472 0.1 uW optical power register by an optional dB offset
/// while preserving the `-40.0 dBm` no-signal floor (`raw <= 1`).
pub fn scale_optical_uw10(raw: u16, offset_db: f64) -> u16 {
    if raw <= 1 || !offset_db.is_finite() || offset_db == 0.0 {
        return raw;
    }
    let scaled = (raw as f64) * 10.0f64.powf(offset_db / 10.0);
    if scaled <= 0.0 {
        0
    } else if scaled >= f64::from(u16::MAX) {
        u16::MAX
    } else {
        scaled.round() as u16
    }
}

/// Decodes a 10-byte Big-Endian SFF-8472 / CTC `0xC7/0x0005` payload into physical units.
pub fn decode_ddm_10b(raw: &[u8; 10]) -> OpticalDdmReading {
    let temp_raw = i16::from_be_bytes([raw[0], raw[1]]);
    let vcc_raw = u16::from_be_bytes([raw[2], raw[3]]);
    let bias_raw = u16::from_be_bytes([raw[4], raw[5]]);
    let tx_raw = u16::from_be_bytes([raw[6], raw[7]]);
    let rx_raw = u16::from_be_bytes([raw[8], raw[9]]);

    let raw_to_dbm = |v: u16| -> f64 {
        if v <= 1 {
            -40.0
        } else {
            10.0 * ((v as f64) * 0.0001).log10()
        }
    };

    OpticalDdmReading {
        temp_c: (temp_raw as f64) / 256.0,
        vcc_v: (vcc_raw as f64) * 0.0001,
        tx_bias_ma: (bias_raw as f64) * 0.002,
        tx_power_dbm: raw_to_dbm(tx_raw),
        rx_power_dbm: raw_to_dbm(rx_raw),
    }
}

/// Per-UNI-port CTC 3.0 / IEEE 802.3 Clause 30 attribute state isolated by
/// `0x36`/`0x37` object context.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CtcPortState {
    pub eth_port_pause: u8,
    pub port_loop_detect: u32,
    pub phy_admin_state: u32,
    pub autoneg_admin_state: u32,
    pub vlan_raw: Vec<u8>,
    pub mcast_tag_oper: Vec<u8>,
    pub group_num_max: u8,
}

impl Default for CtcPortState {
    fn default() -> Self {
        Self {
            eth_port_pause: 0,
            port_loop_detect: CTC_ADMIN_DEACTIVATED,
            phy_admin_state: CTC_ADMIN_ACTIVATED,
            autoneg_admin_state: CTC_ADMIN_ACTIVATED,
            vlan_raw: Vec::new(),
            mcast_tag_oper: vec![CTC_MCAST_TAG_KEEP],
            group_num_max: 64,
        }
    }
}

/// Maximum valid UNI port ID (parity with C `OAM_CTC_MAX_PORTS = 17`: 0=default, 1..=16=UNI).
const CTC_MAX_PORT_ID: u16 = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PortContext {
    Default,
    Port(u16),
    AllPorts,
    Invalid,
}

impl PortContext {
    #[inline]
    fn is_valid(self) -> bool {
        !matches!(self, PortContext::Invalid)
    }
}

/// Per-session CTC 3.0 runtime configuration state updated by OLT `Set` requests
/// and reported back on subsequent `Get` queries. Reset on OAM session reset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CtcSessionState {
    pub service_sla_raw: Vec<u8>,
    pub holdover_state: u32,
    pub holdover_time_ms: u32,
    pub active_pon_if: u8,
    pub eth_port_pause: u8,
    pub port_loop_detect: u32,
    pub phy_admin_state: u32,
    pub autoneg_admin_state: u32,
    pub vlan_raw: Vec<u8>,
    pub mcast_tag_oper: Vec<u8>,
    pub mcast_switch: u8,
    pub mcast_ctrl_type: u8,
    pub mcast_ctrl_count: u8,
    pub mcast_ctrl_entry_len: usize,
    pub mcast_ctrl_entries: Vec<u8>,
    pub group_num_max: u8,
    pub fast_leave_admin_state: u32,
    pub ports: BTreeMap<u16, CtcPortState>,
}

impl Default for CtcSessionState {
    fn default() -> Self {
        Self {
            service_sla_raw: Vec::new(),
            holdover_state: CTC_ADMIN_DEACTIVATED,
            holdover_time_ms: 0,
            active_pon_if: 0,
            eth_port_pause: 0,
            port_loop_detect: CTC_ADMIN_DEACTIVATED,
            phy_admin_state: CTC_ADMIN_ACTIVATED,
            autoneg_admin_state: CTC_ADMIN_ACTIVATED,
            vlan_raw: Vec::new(),
            mcast_tag_oper: vec![CTC_MCAST_TAG_KEEP],
            mcast_switch: CTC_MCAST_SWITCH_IGMP_SNOOPING,
            mcast_ctrl_type: 0,
            mcast_ctrl_count: 0,
            mcast_ctrl_entry_len: 0,
            mcast_ctrl_entries: Vec::new(),
            group_num_max: 64,
            fast_leave_admin_state: CTC_ADMIN_DEACTIVATED,
            ports: BTreeMap::new(),
        }
    }
}

impl CtcSessionState {
    fn default_port_snapshot(&self) -> CtcPortState {
        CtcPortState {
            eth_port_pause: self.eth_port_pause,
            port_loop_detect: self.port_loop_detect,
            phy_admin_state: self.phy_admin_state,
            autoneg_admin_state: self.autoneg_admin_state,
            vlan_raw: self.vlan_raw.clone(),
            mcast_tag_oper: self.mcast_tag_oper.clone(),
            group_num_max: self.group_num_max,
        }
    }

    fn port_snapshot(&self, pctx: PortContext) -> CtcPortState {
        match pctx {
            PortContext::Default | PortContext::Invalid => self.default_port_snapshot(),
            PortContext::Port(id) => self.ports.get(&id).cloned().unwrap_or_default(),
            PortContext::AllPorts => self
                .ports
                .get(&1)
                .cloned()
                .unwrap_or_else(|| self.default_port_snapshot()),
        }
    }

    fn update_port<F>(&mut self, pctx: PortContext, ge_ports: u8, mut f: F) -> bool
    where
        F: FnMut(&mut CtcPortState),
    {
        match pctx {
            PortContext::Invalid => false,
            PortContext::Default => {
                let mut ps = self.default_port_snapshot();
                f(&mut ps);
                self.eth_port_pause = ps.eth_port_pause;
                self.port_loop_detect = ps.port_loop_detect;
                self.phy_admin_state = ps.phy_admin_state;
                self.autoneg_admin_state = ps.autoneg_admin_state;
                self.vlan_raw = ps.vlan_raw;
                self.mcast_tag_oper = ps.mcast_tag_oper;
                self.group_num_max = ps.group_num_max;
                true
            }
            PortContext::Port(id) => {
                if !self.ports.contains_key(&id) && self.ports.len() >= CTC_MAX_TRACKED_PORTS {
                    return false;
                }
                let entry = self.ports.entry(id).or_default();
                f(entry);
                true
            }
            PortContext::AllPorts => {
                let mut ps = self.default_port_snapshot();
                f(&mut ps);
                self.eth_port_pause = ps.eth_port_pause;
                self.port_loop_detect = ps.port_loop_detect;
                self.phy_admin_state = ps.phy_admin_state;
                self.autoneg_admin_state = ps.autoneg_admin_state;
                self.vlan_raw = ps.vlan_raw;
                self.mcast_tag_oper = ps.mcast_tag_oper;
                self.group_num_max = ps.group_num_max;
                let count = u16::from(ge_ports.clamp(1, 8));
                for id in 1..=count {
                    let entry = self.ports.entry(id).or_default();
                    f(entry);
                }
                for (&id, entry) in self.ports.iter_mut() {
                    if id > count {
                        f(entry);
                    }
                }
                true
            }
        }
    }
}

thread_local! {
    static CTC_STATE: RefCell<CtcSessionState> = RefCell::new(CtcSessionState::default());
}

/// Resets per-session CTC 3.0 extended attribute state to clean defaults.
pub fn ctc_reset_state() {
    CTC_STATE.with(|s| {
        *s.borrow_mut() = CtcSessionState::default();
    });
}

/// Returns a snapshot of the current CTC 3.0 session attribute state.
pub fn ctc_session_state() -> CtcSessionState {
    CTC_STATE.with(|s| s.borrow().clone())
}

fn oam_add_flow(ctx: &mut PonRuntimeState, u_vid: u16, a_vid: u16, vlan_act: u8) {
    if ctx
        .flows
        .iter()
        .any(|f| f.uni_vid == u_vid && f.ani_vid == a_vid && f.vlan_act == vlan_act)
    {
        return;
    }
    if ctx.flows.len() >= ZTE_PON_MAX_FLOWS {
        return;
    }
    ctx.flows.push(zte_pon_flow {
        alloc_id: 0,
        gem_id: 0,
        uni_vid: u_vid,
        ani_vid: a_vid,
        pbit_mask: 0xff,
        vlan_act,
        multicast: 0,
        aes_enable: 0,
    });
    ctx.vlan_rule_count = ctx.vlan_rule_count.saturating_add(1);
}

fn oam_add_mcast_vid(ctx: &mut PonRuntimeState, vid: u16) {
    if !(1..=4094).contains(&vid) {
        return;
    }
    if !ctx.mcast_vids.contains(&vid) && ctx.mcast_vids.len() < 16 {
        ctx.mcast_vids.push(vid);
    }
}

#[inline]
fn is_obj_context(branch: u8) -> bool {
    branch == CTC_BRANCH_OBJ_CTX_20 || branch == CTC_BRANCH_OBJ_CTX_21
}

fn parse_obj_context(leaf: u16, data: &[u8]) -> PortContext {
    if leaf != 0x0001 {
        return PortContext::Default;
    }
    let pnum = match data.len() {
        1 => {
            if data[0] == 0xff {
                return PortContext::AllPorts;
            }
            u16::from(data[0])
        }
        2 => {
            let v = rd_be16(data);
            if v == 0xffff || v == 0x00ff {
                return PortContext::AllPorts;
            }
            v
        }
        4 => {
            // CTC 2.1/3.0 0x37/0x0001: [PortType:1][Frame/Slot:1][PortNo:2]
            if data[0] != 0x00 && data[0] != 0x01 && data[0] != 0xff {
                return PortContext::Invalid;
            }
            let v = rd_be16(&data[2..4]);
            if v == 0xffff || v == 0x00ff {
                return PortContext::AllPorts;
            }
            v
        }
        _ => return PortContext::Invalid,
    };
    if pnum == 0 {
        PortContext::Default
    } else if pnum <= CTC_MAX_PORT_ID {
        PortContext::Port(pnum)
    } else {
        PortContext::Invalid
    }
}

fn handle_ctc_churning<T: OamTransport>(ctx: &mut PonRuntimeState, tx: &mut T, p: &[u8]) {
    if p.len() < 6 {
        return;
    }
    let ch_code = p[4];
    if ch_code != 0x00 {
        // Only handle New_Key_Request
        return;
    }

    let in_idx = p[5] & 1;
    let out_idx = in_idx ^ 1;
    let key_len: usize = if ctx.cfg.pon_mode == ZTE_PON_MODE_EPON {
        3
    } else {
        9
    };

    if !ctx.oam_churning_valid || ctx.oam_churning_last_req_idx != in_idx {
        let mut new_key = [0u8; 9];
        tx.fill_random(&mut new_key[..key_len]);
        ctx.oam_churning_key[..key_len].copy_from_slice(&new_key[..key_len]);
        secure_zero(&mut new_key);
        ctx.oam_churning_last_req_idx = in_idx;
        ctx.oam_churning_key_idx = out_idx;
        ctx.oam_churning_valid = true;
    }

    // Program hardware MAC key BEFORE replying to OLT (OEM oamkernel.ko)
    let mut ch = zte_pon_epon_churning {
        llid_idx: 0,
        key_idx: out_idx,
        key_len: key_len as u8,
        mode: 0, // Triple Churning
        key: [0u8; 16],
    };
    ch.key[..key_len].copy_from_slice(&ctx.oam_churning_key[..key_len]);
    if let Err(err) = tx.set_churning(ctx, &ch) {
        let now = tx.mono_ms();
        ctx.log_event_prio(
            LOG_ERR,
            "oam",
            format!("EPON churning ioctl failed: errno={err}"),
            now,
        );
    }
    secure_zero(&mut ch.key);

    let mut resp = [0u8; 32];
    resp[0..3].copy_from_slice(&p[0..3]);
    resp[3] = CTC_OPCODE_CHURNING;
    resp[4] = 0x01; // New_Churning_Key
    resp[5] = out_idx;
    resp[6..6 + key_len].copy_from_slice(&ctx.oam_churning_key[..key_len]);
    send_oam_pdu(ctx, tx, 0x0050, 0xfe, &resp[..6 + key_len]);
    secure_zero(&mut resp);

    ctx.oam_churning_cnt = ctx.oam_churning_cnt.wrapping_add(1);
    let total = ctx.oam_churning_cnt;
    ctx.log_event(
        "oam",
        format!("CTC Triple Churning key_idx={out_idx} ({key_len}B, total={total})"),
    );
    epon_maybe_mark_service_ready(ctx, tx, "ctc_churning");
}

fn handle_ctc_auth<T: OamTransport>(ctx: &mut PonRuntimeState, tx: &mut T, p: &[u8]) {
    if p.len() < 7 {
        return;
    }
    let auth_code = p[4];

    if auth_code == 0x01 && p.len() >= 8 {
        let req_type = p[7];
        let mut resp = [0u8; 64];
        resp[0..3].copy_from_slice(&p[0..3]);
        resp[3] = CTC_OPCODE_ONU_AUTH;

        if req_type == 0x01 {
            if epon_auth_skip_loid(ctx) {
                resp[4] = 0x02; // Auth Response
                put_be16(&mut resp[5..7], 2);
                resp[7] = 0x02; // Auth_Type: NAK
                resp[8] = 0x00; // Desired_Auth_Type: none/MAC
                send_oam_pdu(ctx, tx, 0x0050, 0xfe, &resp[..9]);
                let mode_why = if epon_auth_is_mac_only(ctx) {
                    "epon_auth_mode=mac"
                } else {
                    "empty LOID in auto mode"
                };
                let now = tx.mono_ms();
                ctx.log_event_prio(
                    LOG_NOTICE,
                    "oam",
                    format!(
                        "CTC LOID auth declined ({mode_why}): sent NAK desire=0x00 for MAC auth"
                    ),
                    now,
                );
            } else {
                resp[4] = 0x02; // Auth Response
                put_be16(&mut resp[5..7], 37);
                resp[7] = 0x01; // LOID + Password
                pad_fixed_ascii(&mut resp[8..32], &ctx.cfg.loid);
                pad_fixed_ascii(&mut resp[32..44], &ctx.cfg.loid_passwd);
                send_oam_pdu(ctx, tx, 0x0050, 0xfe, &resp[..44]);
                secure_zero(&mut resp);
                let loid_disp = if ctx.cfg.loid.is_empty() {
                    "-"
                } else {
                    &ctx.cfg.loid
                };
                ctx.log_event(
                    "oam",
                    format!("CTC LOID auth response sent (loid={loid_disp})"),
                );
            }
        } else {
            // Reject unsupported auth type via CTC 2.1/3.0 Auth Response NAK
            resp[4] = 0x02;
            put_be16(&mut resp[5..7], 2);
            resp[7] = 0x02; // NAK
            resp[8] = 0x01; // Desired_Auth_Type: LOID
            send_oam_pdu(ctx, tx, 0x0050, 0xfe, &resp[..9]);
            ctx.log_event(
                "oam",
                format!("CTC auth NAK sent (req_type=0x{req_type:02x} -> desire=0x01)"),
            );
        }
    } else if auth_code == 0x03 {
        // CTC Auth Success (standard Length=0x0000 -> 7B, or 8B with 0x00)
        let alen = rd_be16(&p[5..7]);
        let ok = alen == 0 || (p.len() >= 8 && p[7] == 0x00);
        let now = tx.mono_ms();

        if ok {
            ctx.auth_status = 1;
            ctx.auth_status_dirty = true;
            ctx.service_ready = true;
            ctx.datapath_dirty = true;
            ctx.datapath_due_ms = now;
            ctx.backend_state = String::from("ready");

            let ctrl = zte_pon_epon_ctrl {
                flags: ZTE_PON_EPON_CTRL_F_WAN_EN,
                wan_en: 1,
                ..Default::default()
            };
            let _ = tx.set_epon_ctrl(ctx, &ctrl);
            ctx.log_event_prio(LOG_NOTICE, "oam", "CTC LOID auth SUCCESS", now);
        } else {
            let fail = if p.len() >= 8 { p[7] } else { 0xff };
            ctx.auth_status = match fail {
                1 => 2,
                2 => 3,
                _ => 4,
            };
            ctx.auth_status_dirty = true;
            ctx.backend_state = String::from("auth_failed");
            ctx.log_event_prio(
                LOG_WARNING,
                "oam",
                format!("CTC LOID auth failed code=0x03 fail={fail}"),
                now,
            );
        }
    } else if auth_code == 0x04 {
        // CTC Auth Failure (Length=1, p[7]: 1=no LOID, 2=bad pwd, 3=conflict)
        let fail = if p.len() >= 8 { p[7] } else { 0x01 };
        let now = tx.mono_ms();
        ctx.auth_status = match fail {
            0x01 => 2,
            0x02 => 3,
            _ => 4,
        };
        ctx.auth_status_dirty = true;
        if epon_auth_is_mac_only(ctx) {
            ctx.log_event_prio(
                LOG_WARNING,
                "oam",
                format!(
                    "CTC LOID auth failure ignored in MAC-only mode (reason={fail}: {}), keeping link active",
                    auth_meaning_str(ctx.auth_status)
                ),
                now,
            );
            return;
        }
        ctx.service_ready = false;
        ctx.backend_state = String::from("auth_failed");
        let ctrl = zte_pon_epon_ctrl {
            flags: ZTE_PON_EPON_CTRL_F_SILENCE | ZTE_PON_EPON_CTRL_F_WAN_EN,
            wan_en: 0,
            silence_sec: 60,
            ..Default::default()
        };
        let _ = tx.set_epon_ctrl(ctx, &ctrl);
        ctx.log_event_prio(
            LOG_WARNING,
            "oam",
            format!(
                "CTC LOID auth FAILURE (reason={fail}: {}), silencing 60s (auto EMAC soft-reset after expiry)",
                auth_meaning_str(ctx.auth_status)
            ),
            now,
        );
    }
}

fn handle_ctc_get<T: OamTransport>(ctx: &mut PonRuntimeState, tx: &mut T, p: &[u8]) {
    let mut resp = [0u8; 1496];
    let mut roff = 4usize;
    let mut pos = 4usize;
    let mut port_ctx = PortContext::Default;
    let ge_ports = if ctx.cfg.ge_ports != 0 {
        ctx.cfg.ge_ports
    } else {
        4
    };

    resp[0..3].copy_from_slice(&p[0..3]);
    resp[3] = CTC_OPCODE_EXT_VAR_RESP;

    let st = ctc_session_state();

    while pos + 3 <= p.len() && roff + CTC_MAX_VAR_WIDTH + 5 < resp.len() {
        let branch = p[pos];
        if branch == 0x00 {
            break;
        }
        let leaf = rd_be16(&p[pos + 1..pos + 3]);
        pos += 3;

        if is_obj_context(branch) {
            if pos < p.len() {
                let w = p[pos] as usize;
                if w < 0x80 && pos + 1 + w <= p.len() && roff + 4 + w < resp.len() {
                    let obj_data = &p[pos + 1..pos + 1 + w];
                    port_ctx = parse_obj_context(leaf, obj_data);
                    resp[roff] = branch;
                    put_be16(&mut resp[roff + 1..roff + 3], leaf);
                    resp[roff + 3] = w as u8;
                    resp[roff + 4..roff + 4 + w].copy_from_slice(obj_data);
                    roff += 4 + w;
                    pos += 1 + w;
                    continue;
                }
            }
            break;
        }

        resp[roff] = branch;
        put_be16(&mut resp[roff + 1..roff + 3], leaf);
        roff += 3;

        match (branch, leaf) {
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_ONU_SN) => {
                // ONU-SN: 38B (CTC 2.x) or 54B (CTC 3.0 with 16B Extended_Model)
                let short_model = if !ctx.cfg.onu_model.is_empty() {
                    &ctx.cfg.onu_model
                } else {
                    &ctx.cfg.equipment_id
                };
                let sn_len: usize = if ctx.oam_ctc_version >= 0x30 { 54 } else { 38 };
                resp[roff] = sn_len as u8;
                roff += 1;
                pad_fixed_ascii(&mut resp[roff..roff + 4], &ctx.cfg.vendor_id);
                pad_fixed_ascii(&mut resp[roff + 4..roff + 8], short_model);
                resp[roff + 8..roff + 14].copy_from_slice(&ctx.local_mac);
                pad_fixed_ascii(&mut resp[roff + 14..roff + 22], &ctx.cfg.hw_ver);
                pad_fixed_ascii(&mut resp[roff + 22..roff + 38], &ctx.cfg.sw_ver_a);
                if sn_len == 54 {
                    pad_fixed_ascii(&mut resp[roff + 38..roff + 54], &ctx.cfg.equipment_id);
                }
                roff += sn_len;
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_FIRMWARE_VER) => {
                resp[roff] = 16;
                roff += 1;
                pad_fixed_ascii(&mut resp[roff..roff + 16], &ctx.cfg.sw_ver_a);
                roff += 16;
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_CHIPSET_ID) => {
                resp[roff] = 8;
                roff += 1;
                resp[roff..roff + 8]
                    .copy_from_slice(&[b'Z', b'T', 0x27, 0x91, 0x33, 0x01, 0x20, 0x26]);
                roff += 8;
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_ONU_CAP1) => {
                let ge_mask = if ge_ports >= 8 {
                    0xff
                } else {
                    ((1u16 << ge_ports) - 1) as u8
                };
                resp[roff] = 26;
                roff += 1;
                resp[roff..roff + 26].fill(0);
                resp[roff] = 0x01; // ServiceSupported: GE
                resp[roff + 1] = ge_ports;
                resp[roff + 9] = ge_mask;
                resp[roff + 21] = 8;
                resp[roff + 22] = 8;
                resp[roff + 23] = 8;
                resp[roff + 24] = 8;
                resp[roff + 25] = 0;
                roff += 26;
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_OPTICAL_DIAG) => {
                // OpticalTransceiverDiagnosis (10B SFF-8472 A2h BE): live BOSA/SHM or safe fallback
                let ddm = tx
                    .get_optical_ddm_raw(ctx)
                    .filter(|raw| raw.iter().any(|&b| b != 0))
                    .unwrap_or(DEFAULT_OPTICAL_DDM_RAW);
                resp[roff] = 10;
                roff += 1;
                resp[roff..roff + 10].copy_from_slice(&ddm);
                roff += 10;
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_SERVICE_SLA) => {
                if !st.service_sla_raw.is_empty() && st.service_sla_raw.len() <= CTC_MAX_VAR_WIDTH {
                    let n = st.service_sla_raw.len();
                    resp[roff] = n as u8;
                    roff += 1;
                    resp[roff..roff + n].copy_from_slice(&st.service_sla_raw);
                    roff += n;
                } else {
                    resp[roff] = 1;
                    roff += 1;
                    resp[roff] = 0x00; // Deactivated
                    roff += 1;
                }
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_ONU_CAP2) => {
                resp[roff] = 16;
                roff += 1;
                put_be32(&mut resp[roff..roff + 4], 1); // OnuType: 1=HGU
                resp[roff + 4] = 1; // MultiLLID: Single
                resp[roff + 5] = 0; // ProtectionType: None
                resp[roff + 6] = 1; // NumPONIf
                resp[roff + 7] = 0; // NumSlot
                resp[roff + 8] = 1; // NumIfType
                put_be32(&mut resp[roff + 9..roff + 13], 0); // IfType: 0=GE
                put_be16(&mut resp[roff + 13..roff + 15], ge_ports as u16);
                resp[roff + 15] = 0; // BatteryBackup
                roff += 16;
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_HOLDOVER_CFG) => {
                // HoldoverConfig (8B): HoldoverState(u32 BE) + HoldoverTime(u32 BE ms)
                resp[roff] = 8;
                roff += 1;
                put_be32(&mut resp[roff..roff + 4], st.holdover_state);
                put_be32(&mut resp[roff + 4..roff + 8], st.holdover_time_ms);
                roff += 8;
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_ACTIVE_PON_IF) => {
                resp[roff] = 1;
                roff += 1;
                resp[roff] = st.active_pon_if;
                roff += 1;
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_ONU_CAP3) => {
                // ONU Capabilities-3 (3B, CTC 3.0):
                // [0] IPv6Supported=1, [1] OnuPowerSupplyControl=0, [2] ServiceSLA=1
                resp[roff] = 3;
                roff += 1;
                resp[roff] = 0x01;
                resp[roff + 1] = 0x00;
                resp[roff + 2] = 0x01;
                roff += 3;
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_PWR_SAVE_CAP) => {
                // PowerSavingCapabilities (2B, CTC 3.0): SleepMode=0 (none), EarlyWakeUp=1 (unsupported)
                resp[roff] = 2;
                roff += 1;
                resp[roff] = 0x00;
                resp[roff + 1] = 0x01;
                roff += 2;
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_PWR_SAVE_CFG) => {
                // PowerSavingConfig (7B)
                resp[roff] = 7;
                roff += 1;
                resp[roff..roff + 7].fill(0);
                roff += 7;
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_ONU_PROTECT) => {
                // ONUProtectionParameters (4B)
                resp[roff] = 4;
                roff += 1;
                resp[roff..roff + 4].fill(0);
                roff += 4;
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_ETH_LINK_STATE) => {
                // EthLinkState (1B): 0x00=Down, 0x01=Up
                if !port_ctx.is_valid() {
                    resp[roff] = CTC_VAR_IND_BAD_PARAM;
                    roff += 1;
                } else {
                    let pst = st.port_snapshot(port_ctx);
                    resp[roff] = 1;
                    roff += 1;
                    resp[roff] = if pst.phy_admin_state == CTC_ADMIN_ACTIVATED {
                        0x01
                    } else {
                        0x00
                    };
                    roff += 1;
                }
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_ETH_PORT_PAUSE) => {
                if !port_ctx.is_valid() {
                    resp[roff] = CTC_VAR_IND_BAD_PARAM;
                    roff += 1;
                } else {
                    let pst = st.port_snapshot(port_ctx);
                    resp[roff] = 1;
                    roff += 1;
                    resp[roff] = pst.eth_port_pause;
                    roff += 1;
                }
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_ETH_PORT_POLICING) => {
                if !port_ctx.is_valid() {
                    resp[roff] = CTC_VAR_IND_BAD_PARAM;
                    roff += 1;
                } else {
                    resp[roff] = 1;
                    roff += 1;
                    resp[roff] = 0x00;
                    roff += 1;
                }
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_ETH_PORT_DS_RATE) => {
                if !port_ctx.is_valid() {
                    resp[roff] = CTC_VAR_IND_BAD_PARAM;
                    roff += 1;
                } else {
                    resp[roff] = 1;
                    roff += 1;
                    resp[roff] = 0x00;
                    roff += 1;
                }
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_PORT_LOOP_DETECT) => {
                if !port_ctx.is_valid() {
                    resp[roff] = CTC_VAR_IND_BAD_PARAM;
                    roff += 1;
                } else {
                    let pst = st.port_snapshot(port_ctx);
                    resp[roff] = 4;
                    roff += 1;
                    put_be32(&mut resp[roff..roff + 4], pst.port_loop_detect);
                    roff += 4;
                }
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_VLAN) => {
                if !port_ctx.is_valid() {
                    resp[roff] = CTC_VAR_IND_BAD_PARAM;
                    roff += 1;
                } else {
                    let pst = st.port_snapshot(port_ctx);
                    if !pst.vlan_raw.is_empty() && pst.vlan_raw.len() <= CTC_MAX_VAR_WIDTH {
                        let n = pst.vlan_raw.len();
                        resp[roff] = n as u8;
                        roff += 1;
                        resp[roff..roff + n].copy_from_slice(&pst.vlan_raw);
                        roff += n;
                    } else if port_ctx == PortContext::Default && ctx.unicast_vids.len() == 1 {
                        resp[roff] = 5;
                        roff += 1;
                        resp[roff] = 0x01; // Tag mode
                        put_be16(&mut resp[roff + 1..roff + 3], 0x8100);
                        put_be16(&mut resp[roff + 3..roff + 5], ctx.unicast_vids[0] & 0x0fff);
                        roff += 5;
                    } else {
                        resp[roff] = 1;
                        roff += 1;
                        resp[roff] = 0x00; // Transparent mode
                        roff += 1;
                    }
                }
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_MCAST_VLAN) => {
                // Add/Del Multicast VLAN (GET -> Op=0x03 List + BE16 VIDs)
                if !port_ctx.is_valid() {
                    resp[roff] = CTC_VAR_IND_BAD_PARAM;
                    roff += 1;
                } else {
                    let cnt = ctx.mcast_vids.len().min(16);
                    let width = 1 + cnt * 2;
                    resp[roff] = width as u8;
                    roff += 1;
                    resp[roff] = CTC_MCAST_OP_LIST;
                    roff += 1;
                    for &vid in &ctx.mcast_vids[..cnt] {
                        put_be16(&mut resp[roff..roff + 2], vid & 0x0fff);
                        roff += 2;
                    }
                }
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_MCAST_TAG_OPER) => {
                if !port_ctx.is_valid() {
                    resp[roff] = CTC_VAR_IND_BAD_PARAM;
                    roff += 1;
                } else {
                    let pst = st.port_snapshot(port_ctx);
                    let raw = if pst.mcast_tag_oper.is_empty()
                        || pst.mcast_tag_oper.len() > CTC_MAX_VAR_WIDTH
                    {
                        &[CTC_MCAST_TAG_KEEP][..]
                    } else {
                        &pst.mcast_tag_oper[..]
                    };
                    resp[roff] = raw.len() as u8;
                    roff += 1;
                    resp[roff..roff + raw.len()].copy_from_slice(raw);
                    roff += raw.len();
                }
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_MCAST_SWITCH) => {
                // MulticastSwitch (1B): 0x00=IGMP Snooping, 0x01=CTC Controllable Multicast
                resp[roff] = 1;
                roff += 1;
                resp[roff] = st.mcast_switch;
                roff += 1;
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_MCAST_CONTROL) => {
                // MulticastControl (GET -> Op=0x03 List, ControlType, NumEntries, entries...)
                if !port_ctx.is_valid() {
                    resp[roff] = CTC_VAR_IND_BAD_PARAM;
                    roff += 1;
                } else {
                    let elen = st.mcast_ctrl_entries.len().min(CTC_MCAST_CTRL_MAX_BYTES);
                    let width = 3 + elen;
                    resp[roff] = width as u8;
                    roff += 1;
                    resp[roff] = CTC_MCAST_OP_LIST;
                    resp[roff + 1] = st.mcast_ctrl_type;
                    resp[roff + 2] = st.mcast_ctrl_count;
                    roff += 3;
                    if elen > 0 {
                        resp[roff..roff + elen].copy_from_slice(&st.mcast_ctrl_entries[..elen]);
                        roff += elen;
                    }
                }
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_GROUP_NUM_MAX) => {
                // GroupNumMax (1B u8)
                if !port_ctx.is_valid() {
                    resp[roff] = CTC_VAR_IND_BAD_PARAM;
                    roff += 1;
                } else {
                    let pst = st.port_snapshot(port_ctx);
                    resp[roff] = 1;
                    roff += 1;
                    resp[roff] = pst.group_num_max;
                    roff += 1;
                }
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_FAST_LEAVE_ABILITY) => {
                // aFastLeaveAbility (4B count + 4B * N mode enums, BE32):
                // CTC 3.0 includes IPv6 MLD Snooping modes (0x02, 0x12) alongside IPv4 IGMP/CTC modes.
                const MODES_CTC30: [u32; 6] = [
                    CTC_FAST_LEAVE_MODE_IGMP_SNOOP_NON_FL,
                    CTC_FAST_LEAVE_MODE_CTC_CTRL_NON_FL,
                    CTC_FAST_LEAVE_MODE_MLD_SNOOP_NON_FL,
                    CTC_FAST_LEAVE_MODE_IGMP_SNOOP_FL,
                    CTC_FAST_LEAVE_MODE_CTC_CTRL_FL,
                    CTC_FAST_LEAVE_MODE_MLD_SNOOP_FL,
                ];
                const MODES_CTC21: [u32; 4] = [
                    CTC_FAST_LEAVE_MODE_IGMP_SNOOP_NON_FL,
                    CTC_FAST_LEAVE_MODE_CTC_CTRL_NON_FL,
                    CTC_FAST_LEAVE_MODE_IGMP_SNOOP_FL,
                    CTC_FAST_LEAVE_MODE_CTC_CTRL_FL,
                ];
                let modes: &[u32] = if ctx.oam_ctc_version == 0 || ctx.oam_ctc_version >= 0x30 {
                    &MODES_CTC30
                } else {
                    &MODES_CTC21
                };
                let width = 4 + modes.len() * 4;
                resp[roff] = width as u8;
                roff += 1;
                put_be32(&mut resp[roff..roff + 4], modes.len() as u32);
                roff += 4;
                for &m in modes {
                    put_be32(&mut resp[roff..roff + 4], m);
                    roff += 4;
                }
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_FAST_LEAVE_ADMIN_STATE) => {
                // aFastLeaveAdminState (4B BE32): 1=Deactivated, 2=Activated
                resp[roff] = 4;
                roff += 1;
                put_be32(&mut resp[roff..roff + 4], st.fast_leave_admin_state);
                roff += 4;
            }
            (IEEE_BRANCH_ATTR, IEEE_LEAF_PHY_ADMIN_STATE) => {
                if !port_ctx.is_valid() {
                    resp[roff] = CTC_VAR_IND_BAD_PARAM;
                    roff += 1;
                } else {
                    let pst = st.port_snapshot(port_ctx);
                    resp[roff] = 4;
                    roff += 1;
                    put_be32(&mut resp[roff..roff + 4], pst.phy_admin_state);
                    roff += 4;
                }
            }
            (IEEE_BRANCH_ATTR, IEEE_LEAF_AUTONEG_ADMIN_STATE) => {
                if !port_ctx.is_valid() {
                    resp[roff] = CTC_VAR_IND_BAD_PARAM;
                    roff += 1;
                } else {
                    let pst = st.port_snapshot(port_ctx);
                    resp[roff] = 4;
                    roff += 1;
                    put_be32(&mut resp[roff..roff + 4], pst.autoneg_admin_state);
                    roff += 4;
                }
            }
            (IEEE_BRANCH_ATTR, IEEE_LEAF_FEC_ABILITY) => {
                resp[roff] = 4;
                roff += 1;
                put_be32(&mut resp[roff..roff + 4], 2);
                roff += 4;
            }
            (IEEE_BRANCH_ATTR, IEEE_LEAF_FEC_MODE) => {
                let mut fec_val = 2u32;
                if let Some(ei) = tx.get_epon_info(ctx) {
                    if ei.fec_tx_en == 0 {
                        fec_val = 3;
                    }
                }
                resp[roff] = 4;
                roff += 1;
                put_be32(&mut resp[roff..roff + 4], fec_val);
                roff += 4;
            }
            _ => {
                resp[roff] = CTC_VAR_IND_BAD_PARAM; // Attribute unsupported
                roff += 1;
            }
        }
    }
    resp[roff] = 0x00;
    roff += 1;
    send_oam_pdu(ctx, tx, 0x0050, 0xfe, &resp[..roff]);
}

fn handle_ctc_set<T: OamTransport>(ctx: &mut PonRuntimeState, tx: &mut T, p: &[u8]) {
    let mut resp = [0u8; 512];
    let mut roff = 4usize;
    let mut pos = 4usize;
    let mut port_ctx = PortContext::Default;
    let ge_ports = if ctx.cfg.ge_ports != 0 {
        ctx.cfg.ge_ports
    } else {
        4
    };

    resp[0..3].copy_from_slice(&p[0..3]);
    resp[3] = CTC_OPCODE_EXT_SET_RESP;

    while pos + 4 <= p.len() && roff + 16 < resp.len() {
        let branch = p[pos];
        if branch == 0x00 {
            break;
        }
        let leaf = rd_be16(&p[pos + 1..pos + 3]);
        let w = p[pos + 3] as usize;

        if is_obj_context(branch) {
            if w < 0x80 && pos + 4 + w <= p.len() && roff + 4 + w < resp.len() {
                port_ctx = parse_obj_context(leaf, &p[pos + 4..pos + 4 + w]);
                resp[roff..roff + 4 + w].copy_from_slice(&p[pos..pos + 4 + w]);
                roff += 4 + w;
                pos += 4 + w;
                continue;
            }
            break;
        }

        // Parameterless Extended Actions carry indication byte 0x80 (0 data bytes)
        if w >= 0x80 {
            if w == 0x80
                && matches!(
                    (branch, leaf),
                    (CTC_BRANCH_EXT_ACTION, CTC_ACTION_RESET_ONU)
                        | (IEEE_BRANCH_ACTION, IEEE_LEAF_AUTONEG_RESTART)
                )
            {
                let act_status = if branch == IEEE_BRANCH_ACTION && !port_ctx.is_valid() {
                    CTC_VAR_IND_BAD_PARAM
                } else {
                    CTC_VAR_IND_OK
                };
                if act_status == CTC_VAR_IND_OK {
                    if branch == CTC_BRANCH_EXT_ACTION && leaf == CTC_ACTION_RESET_ONU {
                        ctx.log_event("oam", "CTC ResetONU action acknowledged");
                    } else {
                        ctx.log_event("oam", "IEEE acAutoNegRestartAutoConfig acknowledged");
                    }
                }
                resp[roff] = branch;
                put_be16(&mut resp[roff + 1..roff + 3], leaf);
                resp[roff + 3] = act_status;
                roff += 4;
            }
            pos += 4;
            continue;
        }

        if pos + 4 + w > p.len() {
            break;
        }

        let val = &p[pos + 4..pos + 4 + w];
        let mut status = CTC_VAR_IND_OK;

        match (branch, leaf) {
            (IEEE_BRANCH_ATTR, IEEE_LEAF_FEC_MODE) => {
                if w == 4 {
                    let v = rd_be32(val);
                    if v == 2 || v == 3 {
                        let en = v == 2;
                        // 10G-EPON Sym RS-FEC is mandatory ON per 802.3av
                        if ctx.cfg.pon_mode != ZTE_PON_MODE_10GEPON_SYM {
                            let ctrl = zte_pon_epon_ctrl {
                                flags: ZTE_PON_EPON_CTRL_F_FEC_TX,
                                fec_tx: u8::from(en),
                                ..Default::default()
                            };
                            let _ = tx.set_epon_ctrl(ctx, &ctrl);
                        }
                        ctx.log_event(
                            "oam",
                            format!("CTC FEC mode set -> {}", if en { "enable" } else { "disable" }),
                        );
                    } else {
                        status = CTC_VAR_IND_BAD_PARAM;
                    }
                } else {
                    status = CTC_VAR_IND_BAD_PARAM;
                }
            }
            (IEEE_BRANCH_ACTION, IEEE_LEAF_PHY_ADMIN_CTRL) => {
                if port_ctx.is_valid() && w == 4 {
                    let v = rd_be32(val);
                    if v == CTC_ADMIN_DEACTIVATED || v == CTC_ADMIN_ACTIVATED {
                        let ok = CTC_STATE.with(|s| {
                            s.borrow_mut()
                                .update_port(port_ctx, ge_ports, |ps| ps.phy_admin_state = v)
                        });
                        if !ok {
                            status = CTC_VAR_IND_NO_RESOURCE;
                        }
                    } else {
                        status = CTC_VAR_IND_BAD_PARAM;
                    }
                } else {
                    status = CTC_VAR_IND_BAD_PARAM;
                }
            }
            (IEEE_BRANCH_ACTION, IEEE_LEAF_AUTONEG_RESTART) => {
                if !port_ctx.is_valid() || w != 0 {
                    status = CTC_VAR_IND_BAD_PARAM;
                } else {
                    ctx.log_event("oam", "IEEE acAutoNegRestartAutoConfig acknowledged");
                }
            }
            (IEEE_BRANCH_ACTION, IEEE_LEAF_AUTONEG_ADMIN_CTRL) => {
                if port_ctx.is_valid() && w == 4 {
                    let v = rd_be32(val);
                    if v == CTC_ADMIN_DEACTIVATED || v == CTC_ADMIN_ACTIVATED {
                        let ok = CTC_STATE.with(|s| {
                            s.borrow_mut()
                                .update_port(port_ctx, ge_ports, |ps| ps.autoneg_admin_state = v)
                        });
                        if !ok {
                            status = CTC_VAR_IND_NO_RESOURCE;
                        }
                    } else {
                        status = CTC_VAR_IND_BAD_PARAM;
                    }
                } else {
                    status = CTC_VAR_IND_BAD_PARAM;
                }
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_SERVICE_SLA) => {
                if w >= 1 && (val[0] == 0x00 || val[0] == 0x01) && w <= CTC_MAX_VAR_WIDTH {
                    CTC_STATE.with(|s| {
                        let mut st = s.borrow_mut();
                        if val[0] == 0x00 {
                            st.service_sla_raw.clear();
                        } else {
                            st.service_sla_raw = val.to_vec();
                        }
                    });
                } else {
                    status = CTC_VAR_IND_BAD_PARAM;
                }
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_HOLDOVER_CFG) => {
                if w == 8 {
                    let h_state = rd_be32(&val[0..4]);
                    let h_time = rd_be32(&val[4..8]);
                    if h_state == CTC_ADMIN_DEACTIVATED || h_state == CTC_ADMIN_ACTIVATED {
                        CTC_STATE.with(|s| {
                            let mut st = s.borrow_mut();
                            st.holdover_state = h_state;
                            st.holdover_time_ms = if h_state == CTC_ADMIN_ACTIVATED {
                                h_time
                            } else {
                                0
                            };
                        });
                    } else {
                        status = CTC_VAR_IND_BAD_PARAM;
                    }
                } else {
                    status = CTC_VAR_IND_BAD_PARAM;
                }
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_ACTIVE_PON_IF) => {
                if w == 1 {
                    CTC_STATE.with(|s| s.borrow_mut().active_pon_if = val[0]);
                } else {
                    status = CTC_VAR_IND_BAD_PARAM;
                }
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_ETH_PORT_PAUSE) => {
                if port_ctx.is_valid() && w == 1 && val[0] <= 0x03 {
                    let ok = CTC_STATE.with(|s| {
                        s.borrow_mut()
                            .update_port(port_ctx, ge_ports, |ps| ps.eth_port_pause = val[0])
                    });
                    if !ok {
                        status = CTC_VAR_IND_NO_RESOURCE;
                    }
                } else {
                    status = CTC_VAR_IND_BAD_PARAM;
                }
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_PORT_LOOP_DETECT) => {
                if port_ctx.is_valid() && w == 4 {
                    let v = rd_be32(val);
                    if v == CTC_ADMIN_DEACTIVATED || v == CTC_ADMIN_ACTIVATED {
                        let ok = CTC_STATE.with(|s| {
                            s.borrow_mut()
                                .update_port(port_ctx, ge_ports, |ps| ps.port_loop_detect = v)
                        });
                        if !ok {
                            status = CTC_VAR_IND_NO_RESOURCE;
                        }
                    } else {
                        status = CTC_VAR_IND_BAD_PARAM;
                    }
                } else {
                    status = CTC_VAR_IND_BAD_PARAM;
                }
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_VLAN) => {
                if port_ctx.is_valid() && w >= 1 && w <= CTC_MAX_VAR_WIDTH {
                    let vmode = val[0];
                    let valid_len = match vmode {
                        0 => true,
                        1 => w >= 5,
                        2 => w >= 5 && (w - 5) % 8 == 0,
                        3 => w >= 5,
                        4 => w >= 5 && (w - 5) % 4 == 0,
                        _ => false,
                    };
                    if !valid_len {
                        status = CTC_VAR_IND_BAD_PARAM;
                    } else {
                        let stored = CTC_STATE.with(|s| {
                            s.borrow_mut().update_port(port_ctx, ge_ports, |ps| {
                                ps.vlan_raw = val.to_vec();
                            })
                        });
                        if !stored {
                            status = CTC_VAR_IND_NO_RESOURCE;
                        } else {
                            if vmode == 1 {
                                let vid = rd_be16(&val[3..5]) & 0x0fff;
                                if (1..=4094).contains(&vid) {
                                    if !ctx.unicast_vids.contains(&vid)
                                        && ctx.unicast_vids.len() < 16
                                    {
                                        ctx.unicast_vids.push(vid);
                                    }
                                    oam_add_flow(ctx, vid, vid, ZTE_PON_VLAN_PASS);
                                }
                            } else if vmode == 2 {
                                let mut p_off = 5usize;
                                while p_off + 8 <= w {
                                    let u_vid = rd_be16(&val[p_off + 2..p_off + 4]) & 0x0fff;
                                    let a_vid = rd_be16(&val[p_off + 6..p_off + 8]) & 0x0fff;
                                    if (1..=4094).contains(&u_vid) && (1..=4094).contains(&a_vid) {
                                        let act = if u_vid == a_vid {
                                            ZTE_PON_VLAN_PASS
                                        } else {
                                            ZTE_PON_VLAN_TRANSLATE
                                        };
                                        oam_add_flow(ctx, u_vid, a_vid, act);
                                    }
                                    p_off += 8;
                                }
                            } else if vmode == 4 {
                                let mut p_off = 5usize;
                                while p_off + 4 <= w {
                                    let vid = rd_be16(&val[p_off + 2..p_off + 4]) & 0x0fff;
                                    if (1..=4094).contains(&vid) {
                                        oam_add_flow(ctx, vid, vid, ZTE_PON_VLAN_PASS);
                                    }
                                    p_off += 4;
                                }
                            }
                            if ctx.cfg.loid.is_empty() || ctx.auth_status == -1 {
                                epon_maybe_mark_service_ready(ctx, tx, "ctc_vlan");
                            }
                            ctx.datapath_dirty = true;
                            ctx.datapath_due_ms = tx.mono_ms().saturating_add(100);
                        }
                    }
                } else {
                    status = CTC_VAR_IND_BAD_PARAM;
                }
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_MCAST_VLAN) => {
                if port_ctx.is_valid() && w >= 1 {
                    let op = val[0];
                    let rem = &val[1..];
                    match op {
                        CTC_MCAST_OP_ADD if rem.len() % 2 == 0 => {
                            for chunk in rem.chunks_exact(2) {
                                let vid = rd_be16(chunk) & 0x0fff;
                                oam_add_mcast_vid(ctx, vid);
                            }
                            ctx.datapath_dirty = true;
                            ctx.datapath_due_ms = tx.mono_ms().saturating_add(100);
                        }
                        CTC_MCAST_OP_DEL if rem.len() % 2 == 0 => {
                            for chunk in rem.chunks_exact(2) {
                                let vid = rd_be16(chunk) & 0x0fff;
                                ctx.mcast_vids.retain(|&v| v != vid);
                            }
                            ctx.datapath_dirty = true;
                            ctx.datapath_due_ms = tx.mono_ms().saturating_add(100);
                        }
                        CTC_MCAST_OP_CLEAR => {
                            ctx.mcast_vids.clear();
                            ctx.datapath_dirty = true;
                            ctx.datapath_due_ms = tx.mono_ms().saturating_add(100);
                        }
                        _ => status = CTC_VAR_IND_BAD_PARAM,
                    }
                } else {
                    status = CTC_VAR_IND_BAD_PARAM;
                }
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_MCAST_TAG_OPER) => {
                if !port_ctx.is_valid() || w == 0 || w > CTC_MAX_VAR_WIDTH {
                    status = CTC_VAR_IND_BAD_PARAM;
                } else if w == 1 && (val[0] == CTC_MCAST_TAG_KEEP || val[0] == CTC_MCAST_TAG_STRIP) {
                    let ok = CTC_STATE.with(|s| {
                        s.borrow_mut()
                            .update_port(port_ctx, ge_ports, |ps| ps.mcast_tag_oper = vec![val[0]])
                    });
                    if !ok {
                        status = CTC_VAR_IND_NO_RESOURCE;
                    }
                } else if val[0] == CTC_MCAST_TAG_TRANSLATE
                    && ((w >= 5 && (w - 1) % 4 == 0)
                        || (w >= 6 && w == 2 + 4 * usize::from(val[1])))
                {
                    let pairs_off = if w >= 6 && w == 2 + 4 * usize::from(val[1]) {
                        2
                    } else {
                        1
                    };
                    let ok = CTC_STATE.with(|s| {
                        s.borrow_mut().update_port(port_ctx, ge_ports, |ps| {
                            ps.mcast_tag_oper = val.to_vec();
                        })
                    });
                    if !ok {
                        status = CTC_VAR_IND_NO_RESOURCE;
                    } else {
                        for pair in val[pairs_off..].chunks_exact(4) {
                            let mvid = rd_be16(&pair[0..2]) & 0x0fff;
                            oam_add_mcast_vid(ctx, mvid);
                        }
                    }
                } else {
                    status = CTC_VAR_IND_BAD_PARAM;
                }
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_MCAST_SWITCH) => {
                if w == 1
                    && (val[0] == CTC_MCAST_SWITCH_IGMP_SNOOPING
                        || val[0] == CTC_MCAST_SWITCH_CTC_CONTROLLABLE)
                {
                    let mode = val[0];
                    CTC_STATE.with(|s| s.borrow_mut().mcast_switch = mode);
                    ctx.log_event(
                        "oam",
                        format!(
                            "CTC MulticastSwitch set -> {}",
                            if mode == CTC_MCAST_SWITCH_IGMP_SNOOPING {
                                "igmp_snooping"
                            } else {
                                "ctc_controllable"
                            }
                        ),
                    );
                } else {
                    status = CTC_VAR_IND_BAD_PARAM;
                }
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_MCAST_CONTROL) => {
                if !port_ctx.is_valid() || w == 0 {
                    status = CTC_VAR_IND_BAD_PARAM;
                } else if val[0] == CTC_MCAST_OP_CLEAR {
                    CTC_STATE.with(|s| {
                        let mut st = s.borrow_mut();
                        st.mcast_ctrl_count = 0;
                        st.mcast_ctrl_entry_len = 0;
                        st.mcast_ctrl_entries.clear();
                    });
                    ctx.datapath_dirty = true;
                    ctx.datapath_due_ms = tx.mono_ms().saturating_add(100);
                } else if w >= 3
                    && (val[0] == CTC_MCAST_OP_ADD || val[0] == CTC_MCAST_OP_DEL)
                    && val[1] <= 0x05
                {
                    let op = val[0];
                    let ctype = val[1];
                    let cnt = val[2] as usize;
                    let body = &val[3..];
                    let entry_len = if cnt == 0 {
                        if !body.is_empty() {
                            status = CTC_VAR_IND_BAD_PARAM;
                        }
                        0
                    } else if body.is_empty() || body.len() % cnt != 0 {
                        status = CTC_VAR_IND_BAD_PARAM;
                        0
                    } else {
                        let elen = body.len() / cnt;
                        if (ctype == 0x00 || ctype == 0x01) && elen != 10 {
                            status = CTC_VAR_IND_BAD_PARAM;
                            0
                        } else {
                            elen
                        }
                    };

                    if status == CTC_VAR_IND_OK && op == CTC_MCAST_OP_ADD {
                        if cnt > 0 {
                            status = CTC_STATE.with(|s| {
                                let mut st = s.borrow_mut();
                                let same_table =
                                    st.mcast_ctrl_count > 0 && st.mcast_ctrl_type == ctype;
                                if same_table && st.mcast_ctrl_entry_len != entry_len {
                                    return CTC_VAR_IND_BAD_PARAM;
                                }
                                let mut merged: Vec<u8> = if same_table {
                                    st.mcast_ctrl_entries.clone()
                                } else {
                                    Vec::new()
                                };
                                let mut merged_cnt: usize = if same_table {
                                    st.mcast_ctrl_count as usize
                                } else {
                                    0
                                };
                                for rec in body.chunks_exact(entry_len) {
                                    if merged.chunks_exact(entry_len).any(|cur| cur == rec) {
                                        continue;
                                    }
                                    if merged.len() + entry_len > CTC_MCAST_CTRL_MAX_BYTES
                                        || merged_cnt >= usize::from(u8::MAX)
                                    {
                                        return CTC_VAR_IND_NO_RESOURCE;
                                    }
                                    merged.extend_from_slice(rec);
                                    merged_cnt += 1;
                                }
                                st.mcast_ctrl_type = ctype;
                                st.mcast_ctrl_entry_len = entry_len;
                                st.mcast_ctrl_count = merged_cnt as u8;
                                st.mcast_ctrl_entries = merged;
                                CTC_VAR_IND_OK
                            });
                            if status == CTC_VAR_IND_OK {
                                if (ctype == 0x00 || ctype == 0x01) && entry_len == 10 {
                                    for ent in body.chunks_exact(10) {
                                        let vid = rd_be16(&ent[8..10]) & 0x0fff;
                                        oam_add_mcast_vid(ctx, vid);
                                    }
                                }
                                ctx.datapath_dirty = true;
                                ctx.datapath_due_ms = tx.mono_ms().saturating_add(100);
                            }
                        } else {
                            CTC_STATE.with(|s| {
                                let mut st = s.borrow_mut();
                                if st.mcast_ctrl_count == 0 {
                                    st.mcast_ctrl_type = ctype;
                                }
                            });
                        }
                    } else if status == CTC_VAR_IND_OK && cnt == 0 {
                        // Delete with count=0 clears multicast control table
                        CTC_STATE.with(|s| {
                            let mut st = s.borrow_mut();
                            st.mcast_ctrl_count = 0;
                            st.mcast_ctrl_entry_len = 0;
                            st.mcast_ctrl_entries.clear();
                        });
                        ctx.datapath_dirty = true;
                        ctx.datapath_due_ms = tx.mono_ms().saturating_add(100);
                    } else if status == CTC_VAR_IND_OK && cnt > 0 {
                        CTC_STATE.with(|s| {
                            let mut st = s.borrow_mut();
                            if st.mcast_ctrl_count == 0
                                || st.mcast_ctrl_type != ctype
                                || st.mcast_ctrl_entry_len != entry_len
                            {
                                return;
                            }
                            let mut kept = Vec::with_capacity(st.mcast_ctrl_entries.len());
                            let mut kept_cnt: usize = 0;
                            for cur in st.mcast_ctrl_entries.chunks_exact(entry_len) {
                                if !body.chunks_exact(entry_len).any(|del_rec| del_rec == cur) {
                                    kept.extend_from_slice(cur);
                                    kept_cnt += 1;
                                }
                            }
                            st.mcast_ctrl_entries = kept;
                            st.mcast_ctrl_count = kept_cnt as u8;
                            if kept_cnt == 0 {
                                st.mcast_ctrl_entry_len = 0;
                            }
                        });
                        ctx.datapath_dirty = true;
                        ctx.datapath_due_ms = tx.mono_ms().saturating_add(100);
                    }
                } else {
                    status = CTC_VAR_IND_BAD_PARAM;
                }
            }
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_GROUP_NUM_MAX) => {
                if port_ctx.is_valid() && w == 1 {
                    let ok = CTC_STATE.with(|s| {
                        s.borrow_mut()
                            .update_port(port_ctx, ge_ports, |ps| ps.group_num_max = val[0])
                    });
                    if !ok {
                        status = CTC_VAR_IND_NO_RESOURCE;
                    }
                } else {
                    status = CTC_VAR_IND_BAD_PARAM;
                }
            }
            // Read-only FastLeave attributes MUST be rejected on Set per CTC 3.0;
            // OLT changes FastLeave state via Branch 0xC9 / Leaf 0x0048 acFastLeaveAdminControl.
            (CTC_BRANCH_EXT_ATTR, CTC_LEAF_FAST_LEAVE_ABILITY)
            | (CTC_BRANCH_EXT_ATTR, CTC_LEAF_FAST_LEAVE_ADMIN_STATE) => {
                status = CTC_VAR_IND_BAD_PARAM;
            }
            (CTC_BRANCH_EXT_ACTION, CTC_ACTION_FAST_LEAVE_ADMIN_CTRL) => {
                if w == 4 {
                    let v = rd_be32(val);
                    if v == CTC_ADMIN_DEACTIVATED || v == CTC_ADMIN_ACTIVATED {
                        CTC_STATE.with(|s| s.borrow_mut().fast_leave_admin_state = v);
                        ctx.log_event(
                            "oam",
                            format!(
                                "CTC FastLeaveAdminControl -> {}",
                                if v == CTC_ADMIN_ACTIVATED {
                                    "activated"
                                } else {
                                    "deactivated"
                                }
                            ),
                        );
                    } else {
                        status = CTC_VAR_IND_BAD_PARAM;
                    }
                } else {
                    status = CTC_VAR_IND_BAD_PARAM;
                }
            }
            (CTC_BRANCH_EXT_ACTION, CTC_ACTION_RESET_ONU) => {
                ctx.log_event("oam", "CTC ResetONU action acknowledged");
            }
            (CTC_BRANCH_EXT_ACTION, CTC_ACTION_SLEEP_CTRL) => {
                ctx.log_event("oam", "CTC SleepControl action acknowledged");
            }
            _ => {}
        }

        resp[roff] = branch;
        put_be16(&mut resp[roff + 1..roff + 3], leaf);
        resp[roff + 3] = status;
        roff += 4;
        pos += 4 + w;
    }

    resp[roff] = 0x00;
    roff += 1;
    send_oam_pdu(ctx, tx, 0x0050, 0xfe, &resp[..roff]);
}

pub(crate) fn handle_ctc_ext_oam<T: OamTransport>(
    ctx: &mut PonRuntimeState,
    tx: &mut T,
    p: &[u8],
) {
    if p.len() < 4 {
        return;
    }
    match p[3] {
        CTC_OPCODE_CHURNING => handle_ctc_churning(ctx, tx, p),
        CTC_OPCODE_ONU_AUTH => handle_ctc_auth(ctx, tx, p),
        CTC_OPCODE_EXT_VAR_REQ => handle_ctc_get(ctx, tx, p),
        CTC_OPCODE_EXT_SET_REQ => handle_ctc_set(ctx, tx, p),
        _ => {}
    }
}
