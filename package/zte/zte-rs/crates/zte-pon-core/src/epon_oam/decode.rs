// SPDX-License-Identifier: GPL-2.0-only
//! Pure IEEE 802.3ah / China Telecom CTC 2.0–3.0 EPON `0x8809` OAMPDU decoder.
//!
//! Supports full Ethernet II frames (`01:80:c2:00:00:02` + EtherType `0x8809` +
//! Slow Protocols subtype `0x03`), EtherType-prefixed PDUs (`0x8809 0x03 ...`),
//! and bare Slow Protocols OAMPDUs (`0x03 ...`), with zero false positives on
//! GPON/XG-PON OMCI frames (`dev_id == 0x0a | 0x0b`).

use crate::epon_oam::ctc::{
    decode_ddm_10b, CTC_ACTION_FAST_LEAVE_ADMIN_CTRL, CTC_ACTION_RESET_ONU, CTC_ACTION_SLEEP_CTRL,
    CTC_ADMIN_ACTIVATED, CTC_ADMIN_DEACTIVATED, CTC_BRANCH_EXT_ACTION, CTC_BRANCH_EXT_ATTR,
    CTC_BRANCH_OBJ_CTX_20, CTC_BRANCH_OBJ_CTX_21, CTC_LEAF_ACTIVE_PON_IF, CTC_LEAF_CHIPSET_ID,
    CTC_LEAF_CLASS_MARKING, CTC_LEAF_ETH_LINK_STATE, CTC_LEAF_ETH_PORT_DS_RATE,
    CTC_LEAF_ETH_PORT_PAUSE, CTC_LEAF_ETH_PORT_POLICING, CTC_LEAF_FAST_LEAVE_ABILITY,
    CTC_LEAF_FAST_LEAVE_ADMIN_STATE, CTC_LEAF_FIRMWARE_VER, CTC_LEAF_GROUP_NUM_MAX,
    CTC_LEAF_HOLDOVER_CFG, CTC_LEAF_LLID_QUEUE_CFG, CTC_LEAF_MCAST_CONTROL, CTC_LEAF_MCAST_SWITCH,
    CTC_LEAF_MCAST_TAG_OPER, CTC_LEAF_MCAST_VLAN, CTC_LEAF_ONU_CAP1, CTC_LEAF_ONU_CAP2,
    CTC_LEAF_ONU_CAP3, CTC_LEAF_ONU_PROTECT, CTC_LEAF_ONU_SN, CTC_LEAF_OPTICAL_DIAG,
    CTC_LEAF_PORT_LOOP_DETECT, CTC_LEAF_PWR_SAVE_CAP, CTC_LEAF_PWR_SAVE_CFG, CTC_LEAF_SERVICE_SLA,
    CTC_LEAF_VLAN, CTC_MCAST_OP_ADD, CTC_MCAST_OP_CLEAR, CTC_MCAST_OP_DEL, CTC_MCAST_OP_LIST,
    CTC_MCAST_SWITCH_CTC_CONTROLLABLE, CTC_MCAST_SWITCH_IGMP_SNOOPING, CTC_MCAST_TAG_KEEP,
    CTC_MCAST_TAG_STRIP, CTC_MCAST_TAG_TRANSLATE, CTC_OPCODE_CHURNING, CTC_OPCODE_DBA,
    CTC_OPCODE_EVENT, CTC_OPCODE_EXT_SET_REQ, CTC_OPCODE_EXT_SET_RESP, CTC_OPCODE_EXT_VAR_REQ,
    CTC_OPCODE_EXT_VAR_RESP, CTC_OPCODE_ONU_AUTH, CTC_OPCODE_SW_UPGRADE, CTC_VAR_IND_BAD_PARAM,
    CTC_VAR_IND_NO_RESOURCE, CTC_VAR_IND_OK, CTC_VAR_IND_TOO_LONG, IEEE_BRANCH_ACTION,
    IEEE_BRANCH_ATTR, IEEE_LEAF_AUTONEG_ADMIN_CTRL, IEEE_LEAF_AUTONEG_ADMIN_STATE,
    IEEE_LEAF_AUTONEG_RESTART, IEEE_LEAF_FEC_ABILITY, IEEE_LEAF_FEC_MODE, IEEE_LEAF_PHY_ADMIN_CTRL,
    IEEE_LEAF_PHY_ADMIN_STATE,
};
use crate::epon_oam::proto::{
    rd_be16, rd_be32, OAM_ETHERTYPE_HI, OAM_ETHERTYPE_LO, OAM_SUBTYPE, SLOW_PROTO_MAC,
};
use std::fmt::Write as _;

pub const CTC_OUI: [u8; 3] = [0x11, 0x11, 0x11];

/// Framing envelope detected for a captured EPON OAM frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OamFraming {
    Ethernet,
    EtherType,
    BarePdu,
}

impl OamFraming {
    pub fn as_str(self) -> &'static str {
        match self {
            OamFraming::Ethernet => "ethernet",
            OamFraming::EtherType => "ethertype",
            OamFraming::BarePdu => "bare_pdu",
        }
    }
}

/// Decoded IEEE 802.3ah / CTC variable descriptor or container entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedOamVar {
    pub branch: u8,
    pub leaf: u16,
    pub name: &'static str,
    pub width: Option<u8>,
    pub indication: Option<u8>,
    pub indication_name: Option<&'static str>,
    pub truncated: bool,
    pub detail: String,
}

/// Full decoded representation of an IEEE 802.3ah / CTC 3.0 EPON OAM frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedOamFrame {
    pub framing: OamFraming,
    pub dst_mac: Option<[u8; 6]>,
    pub src_mac: Option<[u8; 6]>,
    pub ethertype: Option<u16>,
    pub subtype: u8,
    pub flags: u16,
    pub code: u8,
    pub code_name: &'static str,
    pub oui: Option<[u8; 3]>,
    pub is_ctc: bool,
    pub ext_opcode: Option<u8>,
    pub ext_opcode_name: Option<&'static str>,
    pub variables: Vec<DecodedOamVar>,
    pub summary: String,
}

#[inline]
fn is_known_oam_code(code: u8) -> bool {
    matches!(code, 0x00..=0x04 | 0xfe)
}

/// Maps an IEEE 802.3ah OAMPDU Code byte to its standard name.
pub fn oam_code_name(code: u8) -> &'static str {
    match code {
        0x00 => "Information",
        0x01 => "EventNotification",
        0x02 => "VariableRequest",
        0x03 => "VariableResponse",
        0x04 => "LoopbackControl",
        0xfe => "OrganizationSpecific",
        _ => "Unknown",
    }
}

/// Maps a CTC Extended OAM Opcode (`Code 0xFE`, OUI `11:11:11`) to its standard name.
pub fn ctc_ext_opcode_name(ext_opcode: u8) -> &'static str {
    match ext_opcode {
        CTC_OPCODE_EXT_VAR_REQ => "ExtVarRequest",
        CTC_OPCODE_EXT_VAR_RESP => "ExtVarResponse",
        CTC_OPCODE_EXT_SET_REQ => "ExtVarSetRequest",
        CTC_OPCODE_EXT_SET_RESP => "ExtVarSetResponse",
        CTC_OPCODE_ONU_AUTH => "ONUAuthentication",
        CTC_OPCODE_SW_UPGRADE => "SoftwareUpgrade",
        CTC_OPCODE_CHURNING => "Churning",
        CTC_OPCODE_DBA => "DBA",
        CTC_OPCODE_EVENT => "Event",
        _ => "UnknownExtOpcode",
    }
}

/// Maps an IEEE 802.3ah / CTC Variable Indication byte (`>= 0x80`) to its standard name.
pub fn oam_indication_name(ind: u8) -> &'static str {
    match ind {
        CTC_VAR_IND_OK => "Set_OK",
        CTC_VAR_IND_TOO_LONG => "TooLong",
        CTC_VAR_IND_BAD_PARAM => "BadParameters",
        CTC_VAR_IND_NO_RESOURCE => "NoResources",
        0xa0 => "AttrNotSupported",
        0xa1 => "AttrUndetermined",
        0xa2 => "ObjNotSupported",
        0xa3 => "PkgNotSupported",
        0xa4 => "ContainerTooLong",
        _ => "Indication",
    }
}

/// Maps an IEEE 802.3 Clause 30 / CTC 2.0–3.0 `(branch, leaf)` pair to its canonical name.
pub fn ctc_leaf_name(branch: u8, leaf: u16) -> &'static str {
    match (branch, leaf) {
        (CTC_BRANCH_OBJ_CTX_20 | CTC_BRANCH_OBJ_CTX_21, 0x0001) => "ObjPort",
        (CTC_BRANCH_OBJ_CTX_20 | CTC_BRANCH_OBJ_CTX_21, 0x0002) => "ObjCard",
        (CTC_BRANCH_OBJ_CTX_20 | CTC_BRANCH_OBJ_CTX_21, 0x0003) => "ObjLLID",
        (CTC_BRANCH_OBJ_CTX_20 | CTC_BRANCH_OBJ_CTX_21, 0x0004) => "ObjPONIF",
        (CTC_BRANCH_OBJ_CTX_21, 0xffff) => "ObjONU",

        (IEEE_BRANCH_ATTR, IEEE_LEAF_PHY_ADMIN_STATE) => "aPhyAdminState",
        (IEEE_BRANCH_ATTR, IEEE_LEAF_AUTONEG_ADMIN_STATE) => "aAutoNegAdminState",
        (IEEE_BRANCH_ATTR, 0x0052) => "aAutoNegLocalTechAbility",
        (IEEE_BRANCH_ATTR, 0x0053) => "aAutoNegAdvTechAbility",
        (IEEE_BRANCH_ATTR, IEEE_LEAF_FEC_ABILITY) => "aFECAbility",
        (IEEE_BRANCH_ATTR, IEEE_LEAF_FEC_MODE) => "aFECmode",

        (IEEE_BRANCH_ACTION, IEEE_LEAF_PHY_ADMIN_CTRL) => "acPhyAdminControl",
        (IEEE_BRANCH_ACTION, IEEE_LEAF_AUTONEG_RESTART) => "acAutoNegRestartAutoConfig",
        (IEEE_BRANCH_ACTION, IEEE_LEAF_AUTONEG_ADMIN_CTRL) => "acAutoNegAdminControl",

        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_ONU_SN) => "ONU-SN",
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_FIRMWARE_VER) => "FirmwareVersion",
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_CHIPSET_ID) => "ChipsetID",
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_ONU_CAP1) => "ONUCapabilities-1",
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_OPTICAL_DIAG) => "OpticalTransceiverDiagnosis",
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_SERVICE_SLA) => "ServiceSLA",
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_ONU_CAP2) => "ONUCapabilities-2",
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_HOLDOVER_CFG) => "HoldoverConfig",
        (CTC_BRANCH_EXT_ATTR, 0x0009) => "MxUMngGlobalParameter",
        (CTC_BRANCH_EXT_ATTR, 0x000a) => "MxUMngSNMPParameter",
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_ACTIVE_PON_IF) => "ActivePON_IFAdminstate",
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_ONU_CAP3) => "ONUCapabilities-3",
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_PWR_SAVE_CAP) => "PowerSavingCapabilities",
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_PWR_SAVE_CFG) => "PowerSavingConfig",
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_ONU_PROTECT) => "ONUProtectionParameters",
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_ETH_LINK_STATE) => "EthLinkState",
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_ETH_PORT_PAUSE) => "EthPortPause",
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_ETH_PORT_POLICING) => "EthPortPolicing",
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_ETH_PORT_DS_RATE) => "EthPortDSRateLimiting",
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_PORT_LOOP_DETECT) => "PortLoopDetect",
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_VLAN) => "VLAN",
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_CLASS_MARKING) => "ClassificationMarking",
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_MCAST_VLAN) => "MulticastVlan",
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_MCAST_TAG_OPER) => "MulticastTagOper",
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_MCAST_SWITCH) => "MulticastSwitch",
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_MCAST_CONTROL) => "MulticastControl",
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_GROUP_NUM_MAX) => "GroupNumMax",
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_FAST_LEAVE_ABILITY) => "aFastLeaveAbility",
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_FAST_LEAVE_ADMIN_STATE) => "aFastLeaveAdminState",
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_LLID_QUEUE_CFG) => "LLIDQueueConfig",

        (CTC_BRANCH_EXT_ACTION, CTC_ACTION_RESET_ONU) => "acResetONU",
        (CTC_BRANCH_EXT_ACTION, CTC_ACTION_SLEEP_CTRL) => "acSleepControl",
        (CTC_BRANCH_EXT_ACTION, CTC_ACTION_FAST_LEAVE_ADMIN_CTRL) => "acFastLeaveAdminControl",

        _ => "UnknownLeaf",
    }
}

/// Returns long-form IEEE 802.3ah OAMPDU Flag names for JSON output.
pub fn oam_flag_names(flags: u16) -> Vec<&'static str> {
    let mut out = Vec::new();
    if (flags & 0x0001) != 0 {
        out.push("link_fault");
    }
    if (flags & 0x0002) != 0 {
        out.push("dying_gasp");
    }
    if (flags & 0x0004) != 0 {
        out.push("critical_event");
    }
    if (flags & 0x0008) != 0 {
        out.push("local_evaluating");
    }
    if (flags & 0x0010) != 0 {
        out.push("local_stable");
    }
    if (flags & 0x0020) != 0 {
        out.push("remote_evaluating");
    }
    if (flags & 0x0040) != 0 {
        out.push("remote_stable");
    }
    out
}

/// Formats compact IEEE 802.3ah OAMPDU Flag mnemonics (e.g. `LS,RS`) for human text.
pub fn oam_flags_short(flags: u16) -> String {
    let mut parts: Vec<&'static str> = Vec::new();
    if (flags & 0x0001) != 0 {
        parts.push("LF");
    }
    if (flags & 0x0002) != 0 {
        parts.push("DG");
    }
    if (flags & 0x0004) != 0 {
        parts.push("CE");
    }
    if (flags & 0x0008) != 0 {
        parts.push("LE");
    }
    if (flags & 0x0010) != 0 {
        parts.push("LS");
    }
    if (flags & 0x0020) != 0 {
        parts.push("RE");
    }
    if (flags & 0x0040) != 0 {
        parts.push("RS");
    }
    if parts.is_empty() {
        String::from("-")
    } else {
        parts.join(",")
    }
}

fn trim_ascii_field(bytes: &[u8]) -> String {
    let end = bytes
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(bytes.len());
    let mut out = String::with_capacity(end);
    for &b in &bytes[..end] {
        if (0x20..=0x7e).contains(&b) {
            out.push(b as char);
        }
    }
    out.trim().to_string()
}

fn format_mac_bytes(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn format_oui(oui: &[u8; 3]) -> String {
    format!("{:02x}:{:02x}:{:02x}", oui[0], oui[1], oui[2])
}

fn decode_info_tlvs(body: &[u8]) -> String {
    let mut p = body;
    let mut parts: Vec<String> = Vec::new();

    while p.len() >= 2 && p[0] != 0x00 {
        let t = p[0];
        let l = p[1] as usize;
        if l < 2 {
            break;
        }
        let avail = l.min(p.len());
        match t {
            0x01 if avail >= 12 => {
                let rev = rd_be16(&p[3..5]);
                let state = p[5];
                let cfg = p[6];
                let oui = format!("{:02x}:{:02x}:{:02x}", p[9], p[10], p[11]);
                parts.push(format!(
                    "Local(rev={rev} st=0x{state:02x} cfg=0x{cfg:02x} oui={oui})"
                ));
            }
            0x01 => {
                parts.push(format!("Local(len={l})"));
            }
            0x02 if avail >= 12 => {
                let rev = rd_be16(&p[3..5]);
                let state = p[5];
                let cfg = p[6];
                parts.push(format!("Remote(rev={rev} st=0x{state:02x} cfg=0x{cfg:02x})"));
            }
            0x02 => {
                parts.push(format!("Remote(len={l})"));
            }
            0xfe if avail >= 7 && p[2..5] == CTC_OUI => {
                let sup = p[5];
                let ver = p[6];
                if l > 7 || ver == 0x00 {
                    let mut vers = Vec::new();
                    let mut off = 7usize;
                    while off + 4 <= avail {
                        if p[off..off + 3] == CTC_OUI {
                            vers.push(format!("0x{:02x}", p[off + 3]));
                        }
                        off += 4;
                    }
                    if vers.is_empty() {
                        parts.push(format!("CTC(offer sup={sup} ver=0x{ver:02x})"));
                    } else {
                        parts.push(format!("CTC(offer=[{}])", vers.join(",")));
                    }
                } else {
                    parts.push(format!("CTC(confirm sup={sup} ver=0x{ver:02x})"));
                }
            }
            0xfe if avail >= 5 => {
                let oui = format!("{:02x}:{:02x}:{:02x}", p[2], p[3], p[4]);
                parts.push(format!("OrgInfo(oui={oui} len={l})"));
            }
            _ => {
                parts.push(format!("TLV(0x{t:02x} len={l})"));
            }
        }
        if l > p.len() {
            break;
        }
        p = &p[l..];
    }

    if parts.is_empty() {
        String::from("Info(empty)")
    } else {
        parts.join(" ")
    }
}

fn decode_event_notification(body: &[u8]) -> String {
    if body.len() < 2 {
        return String::from("EventNotification(short)");
    }
    let seq = rd_be16(&body[0..2]);
    let mut p = &body[2..];
    let mut events = Vec::new();
    while p.len() >= 2 && p[0] != 0x00 {
        let t = p[0];
        let l = p[1] as usize;
        if l < 2 {
            break;
        }
        let ename = match t {
            0x01 => "ErroredSymbolPeriod",
            0x02 => "ErroredFrame",
            0x03 => "ErroredFramePeriod",
            0x04 => "ErroredFrameSecondsSummary",
            0xfe => "OrgSpecificEvent",
            _ => "Event",
        };
        events.push(format!("{ename}(0x{t:02x},len={l})"));
        if l > p.len() {
            break;
        }
        p = &p[l..];
    }
    if events.is_empty() {
        format!("EventNotification seq={seq}")
    } else {
        format!("EventNotification seq={seq} {}", events.join(" "))
    }
}

fn decode_var_payload(branch: u8, leaf: u16, data: &[u8], full_width: usize) -> String {
    match (branch, leaf) {
        (CTC_BRANCH_OBJ_CTX_20, _) if data.len() == 1 => {
            format!("inst=0x{:02x}", data[0])
        }
        (CTC_BRANCH_OBJ_CTX_21, _) if data.len() >= 4 => {
            format!("inst=0x{:08x}", rd_be32(&data[0..4]))
        }
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_ONU_SN) if data.len() >= 14 => {
            let vendor = trim_ascii_field(&data[0..4]);
            let model = trim_ascii_field(&data[4..8]);
            let mut mac = [0u8; 6];
            mac.copy_from_slice(&data[8..14]);
            let mut s = format!("vendor={vendor} model={model} mac={}", format_mac_bytes(&mac));
            if data.len() >= 54 {
                let ext_model = trim_ascii_field(&data[38..54]);
                if !ext_model.is_empty() {
                    let _ = write!(s, " ext_model={ext_model}");
                }
            } else if full_width == 54 {
                s.push_str(" ctc30=54B");
            }
            s
        }
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_FIRMWARE_VER) if !data.is_empty() => {
            format!("fw={}", trim_ascii_field(data))
        }
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_CHIPSET_ID) if data.len() >= 4 => {
            let vid = trim_ascii_field(&data[0..2]);
            let chip = rd_be16(&data[2..4]);
            format!("vendor={vid} chip=0x{chip:04x}")
        }
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_ONU_CAP1) if data.len() >= 2 => {
            format!("svc=0x{:02x} ge_ports={}", data[0], data[1])
        }
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_OPTICAL_DIAG) if data.len() >= 10 => {
            let mut raw = [0u8; 10];
            raw.copy_from_slice(&data[0..10]);
            let d = decode_ddm_10b(&raw);
            format!(
                "temp={:.2}C vcc={:.3}V bias={:.2}mA tx={:+.2}dBm rx={:+.2}dBm",
                d.temp_c, d.vcc_v, d.tx_bias_ma, d.tx_power_dbm, d.rx_power_dbm
            )
        }
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_SERVICE_SLA) if !data.is_empty() => {
            if data[0] == 0x00 {
                String::from("deactivated")
            } else {
                format!("active({full_width}B)")
            }
        }
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_ONU_CAP2) if data.len() >= 4 => {
            let onu_type = rd_be32(&data[0..4]);
            let tname = match onu_type {
                0 => "SFU",
                1 => "HGU",
                2 => "SBU",
                3 => "MDU",
                4 => "MTU",
                _ => "Other",
            };
            if data.len() >= 15 {
                let ports = rd_be16(&data[13..15]);
                format!("type={tname}({onu_type}) ports={ports}")
            } else {
                format!("type={tname}({onu_type})")
            }
        }
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_HOLDOVER_CFG) if data.len() >= 8 => {
            let st = rd_be32(&data[0..4]);
            let ms = rd_be32(&data[4..8]);
            let sname = if st == CTC_ADMIN_ACTIVATED {
                "Activated"
            } else {
                "Deactivated"
            };
            format!("state={sname}({st}) time={ms}ms")
        }
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_ACTIVE_PON_IF) if !data.is_empty() => {
            format!("pon_if={}", data[0])
        }
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_ONU_CAP3) if data.len() >= 3 => {
            format!(
                "ipv6={} pwr_ctrl={} sla={}",
                data[0], data[1], data[2]
            )
        }
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_PWR_SAVE_CAP) if data.len() >= 2 => {
            format!("sleep=0x{:02x} early_wakeup=0x{:02x}", data[0], data[1])
        }
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_ETH_LINK_STATE) if !data.is_empty() => {
            if data[0] == 0x01 {
                String::from("Up(1)")
            } else {
                format!("Down({})", data[0])
            }
        }
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_ETH_PORT_PAUSE) if !data.is_empty() => {
            format!("pause=0x{:02x}", data[0])
        }
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_PORT_LOOP_DETECT) if data.len() >= 4 => {
            let v = rd_be32(&data[0..4]);
            if v == CTC_ADMIN_ACTIVATED {
                String::from("Activated(2)")
            } else {
                format!("Deactivated({v})")
            }
        }
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_VLAN) if !data.is_empty() => match data[0] {
            0 => String::from("mode=Transparent(0)"),
            1 if data.len() >= 5 => {
                let vid = rd_be16(&data[3..5]) & 0x0fff;
                format!("mode=Tag(1) vid={vid}")
            }
            2 => {
                let mut pairs = Vec::new();
                let mut off = 5usize;
                while off + 8 <= data.len() {
                    let u = rd_be16(&data[off + 2..off + 4]) & 0x0fff;
                    let a = rd_be16(&data[off + 6..off + 8]) & 0x0fff;
                    pairs.push(format!("{u}->{a}"));
                    off += 8;
                }
                if pairs.is_empty() {
                    String::from("mode=Translation(2)")
                } else {
                    format!("mode=Translation(2) [{}]", pairs.join(","))
                }
            }
            3 => String::from("mode=Aggregation(3)"),
            4 => {
                let mut vids = Vec::new();
                let mut off = 5usize;
                while off + 4 <= data.len() {
                    let v = rd_be16(&data[off + 2..off + 4]) & 0x0fff;
                    vids.push(v.to_string());
                    off += 4;
                }
                if vids.is_empty() {
                    String::from("mode=Trunk(4)")
                } else {
                    format!("mode=Trunk(4) vids=[{}]", vids.join(","))
                }
            }
            other => format!("mode={other}"),
        },
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_MCAST_VLAN) if !data.is_empty() => {
            let op_name = match data[0] {
                CTC_MCAST_OP_DEL => "Del",
                CTC_MCAST_OP_ADD => "Add",
                CTC_MCAST_OP_CLEAR => "Clear",
                CTC_MCAST_OP_LIST => "List",
                _ => "Op",
            };
            let mut vids = Vec::new();
            for c in data[1..].chunks_exact(2) {
                vids.push((rd_be16(c) & 0x0fff).to_string());
            }
            if vids.is_empty() {
                format!("op={op_name}")
            } else {
                format!("op={op_name} vids=[{}]", vids.join(","))
            }
        }
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_MCAST_TAG_OPER) if !data.is_empty() => match data[0] {
            CTC_MCAST_TAG_KEEP => String::from("keep(0)"),
            CTC_MCAST_TAG_STRIP => String::from("strip(1)"),
            CTC_MCAST_TAG_TRANSLATE => {
                let pairs_slice =
                    if data.len() >= 6 && data.len() == 2 + 4 * usize::from(data[1]) {
                        &data[2..]
                    } else {
                        &data[1..]
                    };
                let mut pairs = Vec::new();
                for c in pairs_slice.chunks_exact(4) {
                    let mv = rd_be16(&c[0..2]) & 0x0fff;
                    let uv = rd_be16(&c[2..4]) & 0x0fff;
                    pairs.push(format!("{mv}->{uv}"));
                }
                if pairs.is_empty() {
                    String::from("translate(2)")
                } else {
                    format!("translate(2) [{}]", pairs.join(","))
                }
            }
            other => format!("tag_oper={other}"),
        },
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_MCAST_SWITCH) if !data.is_empty() => match data[0] {
            CTC_MCAST_SWITCH_IGMP_SNOOPING => String::from("IGMP_Snooping(0)"),
            CTC_MCAST_SWITCH_CTC_CONTROLLABLE => String::from("CTC_Controllable(1)"),
            other => format!("switch=0x{other:02x}"),
        },
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_MCAST_CONTROL) if !data.is_empty() => {
            let op_name = match data[0] {
                CTC_MCAST_OP_DEL => "Del",
                CTC_MCAST_OP_ADD => "Add",
                CTC_MCAST_OP_CLEAR => "Clear",
                CTC_MCAST_OP_LIST => "List",
                _ => "Op",
            };
            if data.len() >= 3 {
                format!("op={op_name} type={} entries={}", data[1], data[2])
            } else {
                format!("op={op_name}")
            }
        }
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_GROUP_NUM_MAX) if !data.is_empty() => {
            format!("max={}", data[0])
        }
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_FAST_LEAVE_ABILITY) if data.len() >= 4 => {
            let count = rd_be32(&data[0..4]);
            let mut modes = Vec::new();
            let mut off = 4usize;
            while off + 4 <= data.len() {
                modes.push(format!("0x{:02x}", rd_be32(&data[off..off + 4])));
                off += 4;
            }
            if modes.is_empty() {
                format!("modes={count}")
            } else {
                format!("modes={count} [{}]", modes.join(","))
            }
        }
        (CTC_BRANCH_EXT_ATTR, CTC_LEAF_FAST_LEAVE_ADMIN_STATE)
        | (CTC_BRANCH_EXT_ACTION, CTC_ACTION_FAST_LEAVE_ADMIN_CTRL)
        | (IEEE_BRANCH_ATTR, IEEE_LEAF_PHY_ADMIN_STATE)
        | (IEEE_BRANCH_ATTR, IEEE_LEAF_AUTONEG_ADMIN_STATE)
        | (IEEE_BRANCH_ACTION, IEEE_LEAF_PHY_ADMIN_CTRL)
        | (IEEE_BRANCH_ACTION, IEEE_LEAF_AUTONEG_ADMIN_CTRL)
            if data.len() >= 4 =>
        {
            let v = rd_be32(&data[0..4]);
            match v {
                CTC_ADMIN_DEACTIVATED => String::from("Deactivated(1)"),
                CTC_ADMIN_ACTIVATED => String::from("Activated(2)"),
                other => format!("val={other}"),
            }
        }
        (IEEE_BRANCH_ATTR, IEEE_LEAF_FEC_ABILITY) if data.len() >= 4 => {
            let v = rd_be32(&data[0..4]);
            match v {
                1 => String::from("Unknown(1)"),
                2 => String::from("Supported(2)"),
                3 => String::from("Unsupported(3)"),
                other => format!("val={other}"),
            }
        }
        (IEEE_BRANCH_ATTR, IEEE_LEAF_FEC_MODE) if data.len() >= 4 => {
            let v = rd_be32(&data[0..4]);
            match v {
                1 => String::from("Unknown(1)"),
                2 => String::from("Enabled(2)"),
                3 => String::from("Disabled(3)"),
                other => format!("val={other}"),
            }
        }
        _ => {
            if data.is_empty() {
                String::new()
            } else {
                let take = data.len().min(8);
                let mut hex = String::with_capacity(take * 2 + 4);
                for &b in &data[..take] {
                    let _ = write!(hex, "{b:02x}");
                }
                if data.len() > take || full_width > data.len() {
                    let _ = write!(hex, "..({full_width}B)");
                }
                hex
            }
        }
    }
}

fn parse_var_descriptors(p: &[u8]) -> Vec<DecodedOamVar> {
    let mut vars = Vec::new();
    let mut pos = 0usize;
    while pos + 3 <= p.len() {
        let branch = p[pos];
        if branch == 0x00 {
            break;
        }
        let leaf = rd_be16(&p[pos + 1..pos + 3]);
        pos += 3;

        if branch == CTC_BRANCH_OBJ_CTX_20 || branch == CTC_BRANCH_OBJ_CTX_21 {
            if pos >= p.len() {
                break;
            }
            let w = p[pos];
            pos += 1;
            let wlen = w as usize;
            if w >= 0x80 || pos + wlen > p.len() {
                vars.push(DecodedOamVar {
                    branch,
                    leaf,
                    name: ctc_leaf_name(branch, leaf),
                    width: Some(w),
                    indication: None,
                    indication_name: None,
                    truncated: true,
                    detail: String::new(),
                });
                break;
            }
            let detail = decode_var_payload(branch, leaf, &p[pos..pos + wlen], wlen);
            vars.push(DecodedOamVar {
                branch,
                leaf,
                name: ctc_leaf_name(branch, leaf),
                width: Some(w),
                indication: None,
                indication_name: None,
                truncated: false,
                detail,
            });
            pos += wlen;
        } else {
            vars.push(DecodedOamVar {
                branch,
                leaf,
                name: ctc_leaf_name(branch, leaf),
                width: None,
                indication: None,
                indication_name: None,
                truncated: false,
                detail: String::new(),
            });
        }
    }
    vars
}

fn parse_var_containers(p: &[u8]) -> Vec<DecodedOamVar> {
    let mut vars = Vec::new();
    let mut pos = 0usize;
    while pos + 4 <= p.len() {
        let branch = p[pos];
        if branch == 0x00 {
            break;
        }
        let leaf = rd_be16(&p[pos + 1..pos + 3]);
        let w = p[pos + 3];
        pos += 4;

        if w >= 0x80 {
            let ind_name = oam_indication_name(w);
            vars.push(DecodedOamVar {
                branch,
                leaf,
                name: ctc_leaf_name(branch, leaf),
                width: None,
                indication: Some(w),
                indication_name: Some(ind_name),
                truncated: false,
                detail: format!("{ind_name}(0x{w:02x})"),
            });
            continue;
        }

        let wlen = w as usize;
        let avail = p.len().saturating_sub(pos);
        let truncated = wlen > avail;
        let slice_len = wlen.min(avail);
        let data = &p[pos..pos + slice_len];
        let mut detail = decode_var_payload(branch, leaf, data, wlen);
        if truncated {
            if !detail.is_empty() {
                detail.push(' ');
            }
            let _ = write!(detail, "[trunc {slice_len}/{wlen}B]");
        }
        vars.push(DecodedOamVar {
            branch,
            leaf,
            name: ctc_leaf_name(branch, leaf),
            width: Some(w),
            indication: None,
            indication_name: None,
            truncated,
            detail,
        });
        if truncated {
            break;
        }
        pos += wlen;
    }
    vars
}

fn format_vars_summary(prefix: &str, vars: &[DecodedOamVar]) -> String {
    if vars.is_empty() {
        return prefix.to_string();
    }
    let mut out = String::from(prefix);
    for v in vars {
        let _ = write!(out, " {:02x}/{:04x}:{}", v.branch, v.leaf, v.name);
        if !v.detail.is_empty() {
            let _ = write!(out, "({})", v.detail);
        }
    }
    out
}

fn decode_ctc_auth_summary(p: &[u8]) -> String {
    if p.len() < 7 {
        return String::from("CTC ONUAuthentication(short)");
    }
    let auth_code = p[4];
    let alen = rd_be16(&p[5..7]);
    match auth_code {
        0x01 => {
            if p.len() >= 8 {
                let tname = match p[7] {
                    0x01 => "LOID",
                    0x02 => "NAK",
                    _ => "Other",
                };
                format!("CTC Auth Request type={tname}(0x{:02x})", p[7])
            } else {
                String::from("CTC Auth Request")
            }
        }
        0x02 => {
            if p.len() >= 8 && p[7] == 0x01 {
                let loid = if p.len() >= 32 {
                    trim_ascii_field(&p[8..32])
                } else {
                    trim_ascii_field(&p[8..])
                };
                let has_pw = p.len() >= 44 && p[32..44].iter().any(|&b| b != 0);
                format!(
                    "CTC Auth Response type=LOID loid={} has_passwd={}",
                    if loid.is_empty() { "-" } else { &loid },
                    has_pw
                )
            } else if p.len() >= 9 && p[7] == 0x02 {
                format!("CTC Auth Response NAK desire=0x{:02x}", p[8])
            } else {
                format!("CTC Auth Response len={alen}")
            }
        }
        0x03 => {
            if alen == 0 || (p.len() >= 8 && p[7] == 0x00) {
                String::from("CTC Auth Success")
            } else {
                let code = if p.len() >= 8 { p[7] } else { 0xff };
                format!("CTC Auth Success(err=0x{code:02x})")
            }
        }
        0x04 => {
            let fail = if p.len() >= 8 { p[7] } else { 0xff };
            let rname = match fail {
                0x01 => "loid_not_found",
                0x02 => "password_mismatch",
                0x03 => "loid_conflict",
                _ => "unknown",
            };
            format!("CTC Auth Failure reason={rname}({fail})")
        }
        other => format!("CTC Auth code=0x{other:02x} len={alen}"),
    }
}

fn decode_ctc_churning_summary(p: &[u8]) -> String {
    if p.len() < 6 {
        return String::from("CTC Churning(short)");
    }
    match p[4] {
        0x00 => format!("CTC Churning NewKeyRequest in_idx={}", p[5] & 1),
        0x01 => {
            let key_len = if p.len() >= 15 && p[9..15].iter().any(|&b| b != 0) {
                9
            } else if p.len() == 15 {
                9
            } else if p.len() >= 9 {
                3
            } else {
                p.len().saturating_sub(6)
            };
            format!(
                "CTC Churning NewChurningKey key_idx={} ({key_len}B)",
                p[5] & 1
            )
        }
        other => format!("CTC Churning code=0x{other:02x}"),
    }
}

fn decode_ctc_sw_upgrade_summary(p: &[u8]) -> String {
    if p.len() < 5 {
        return String::from("CTC SoftwareUpgrade");
    }
    let sub = match p[4] {
        0x01 => "FileTransfer",
        0x02 => "EndDownload",
        0x03 => "ActivateImage",
        0x04 => "CommitImage",
        _ => "SubOp",
    };
    format!("CTC SoftwareUpgrade {sub}(0x{:02x})", p[4])
}

fn decode_ctc_dba_summary(p: &[u8]) -> String {
    if p.len() < 5 {
        return String::from("CTC DBA");
    }
    let sub = match p[4] {
        0x00 => "GetDBAReq",
        0x01 => "GetDBAResp",
        0x02 => "SetDBAReq",
        0x03 => "SetDBAResp",
        _ => "SubOp",
    };
    format!("CTC DBA {sub}(0x{:02x})", p[4])
}

/// Attempts to detect and decode a native IEEE 802.3ah / CTC 3.0 EPON OAM frame.
///
/// Returns `None` for non-OAM frames (including all GPON/XG-PON OMCI baseline
/// `dev_id=0x0a` and extended `dev_id=0x0b` PDUs).
pub fn decode_epon_oam(raw: &[u8]) -> Option<DecodedOamFrame> {
    let (framing, dst_mac, src_mac, ethertype, flags, code, body) =
        if raw.len() >= 18
            && raw[12] == OAM_ETHERTYPE_HI
            && raw[13] == OAM_ETHERTYPE_LO
            && raw[14] == OAM_SUBTYPE
            && (raw[0..6] == SLOW_PROTO_MAC
                || (raw[3] != 0x0a
                    && raw[3] != 0x0b
                    && (rd_be16(&raw[15..17]) & 0xff80) == 0
                    && is_known_oam_code(raw[17])))
        {
            let mut dst = [0u8; 6];
            let mut src = [0u8; 6];
            dst.copy_from_slice(&raw[0..6]);
            src.copy_from_slice(&raw[6..12]);
            (
                OamFraming::Ethernet,
                Some(dst),
                Some(src),
                Some(0x8809u16),
                rd_be16(&raw[15..17]),
                raw[17],
                &raw[18..],
            )
        } else if raw.len() >= 6
            && raw[0] == OAM_ETHERTYPE_HI
            && raw[1] == OAM_ETHERTYPE_LO
            && raw[2] == OAM_SUBTYPE
            && (rd_be16(&raw[3..5]) & 0xff80) == 0
            && is_known_oam_code(raw[5])
        {
            (
                OamFraming::EtherType,
                None,
                None,
                Some(0x8809u16),
                rd_be16(&raw[3..5]),
                raw[5],
                &raw[6..],
            )
        } else if raw.len() >= 4
            && raw[0] == OAM_SUBTYPE
            && raw[1] == 0x00
            && (raw[2] & 0x80) == 0
            && raw[3] != 0x0a
            && raw[3] != 0x0b
            && is_known_oam_code(raw[3])
        {
            let b = &raw[4..];
            let plausible = match raw[3] {
                0x00 => {
                    b.is_empty()
                        || b[0] == 0x00
                        || (b.len() >= 2 && matches!(b[0], 0x01 | 0x02 | 0xfe) && b[1] >= 5)
                }
                0x01 => b.len() >= 2,
                0x02 | 0x03 => !b.is_empty(),
                0x04 => !b.is_empty() && matches!(b[0], 0x01 | 0x02),
                0xfe => b.len() >= 4,
                _ => false,
            };
            if !plausible {
                return None;
            }
            (
                OamFraming::BarePdu,
                None,
                None,
                None,
                rd_be16(&raw[1..3]),
                raw[3],
                b,
            )
        } else {
            return None;
        };

    let code_name = oam_code_name(code);
    let mut oui: Option<[u8; 3]> = None;
    let mut is_ctc = false;
    let mut ext_opcode: Option<u8> = None;
    let mut ext_opcode_name: Option<&'static str> = None;
    let mut variables: Vec<DecodedOamVar> = Vec::new();

    let summary = match code {
        0x00 => decode_info_tlvs(body),
        0x01 => decode_event_notification(body),
        0x02 => {
            variables = parse_var_descriptors(body);
            format_vars_summary("IEEE VarRequest", &variables)
        }
        0x03 => {
            variables = parse_var_containers(body);
            format_vars_summary("IEEE VarResponse", &variables)
        }
        0x04 => {
            let cmd = body.first().copied().unwrap_or(0);
            match cmd {
                0x01 => String::from("LoopbackControl EnableRemoteLoopback(1)"),
                0x02 => String::from("LoopbackControl DisableRemoteLoopback(2)"),
                other => format!("LoopbackControl cmd=0x{other:02x}"),
            }
        }
        0xfe => {
            if body.len() >= 3 {
                let mut o = [0u8; 3];
                o.copy_from_slice(&body[0..3]);
                oui = Some(o);
                if o == CTC_OUI {
                    is_ctc = true;
                    if body.len() >= 4 {
                        let op = body[3];
                        let op_name = ctc_ext_opcode_name(op);
                        ext_opcode = Some(op);
                        ext_opcode_name = Some(op_name);
                        match op {
                            CTC_OPCODE_EXT_VAR_REQ => {
                                variables = parse_var_descriptors(&body[4..]);
                                format_vars_summary("CTC ExtVarRequest", &variables)
                            }
                            CTC_OPCODE_EXT_VAR_RESP => {
                                variables = parse_var_containers(&body[4..]);
                                format_vars_summary("CTC ExtVarResponse", &variables)
                            }
                            CTC_OPCODE_EXT_SET_REQ => {
                                variables = parse_var_containers(&body[4..]);
                                format_vars_summary("CTC ExtVarSetRequest", &variables)
                            }
                            CTC_OPCODE_EXT_SET_RESP => {
                                variables = parse_var_containers(&body[4..]);
                                format_vars_summary("CTC ExtVarSetResponse", &variables)
                            }
                            CTC_OPCODE_ONU_AUTH => decode_ctc_auth_summary(body),
                            CTC_OPCODE_SW_UPGRADE => decode_ctc_sw_upgrade_summary(body),
                            CTC_OPCODE_CHURNING => decode_ctc_churning_summary(body),
                            CTC_OPCODE_DBA => decode_ctc_dba_summary(body),
                            _ => format!("CTC {op_name}(0x{op:02x})"),
                        }
                    } else {
                        String::from("CTC OrgSpecific(short)")
                    }
                } else {
                    format!("OrgSpecific oui={}", format_oui(&o))
                }
            } else {
                String::from("OrgSpecific(short)")
            }
        }
        _ => format!("OAM code=0x{code:02x}"),
    };

    Some(DecodedOamFrame {
        framing,
        dst_mac,
        src_mac,
        ethertype,
        subtype: OAM_SUBTYPE,
        flags,
        code,
        code_name,
        oui,
        is_ctc,
        ext_opcode,
        ext_opcode_name,
        variables,
        summary,
    })
}
