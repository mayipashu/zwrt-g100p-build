// SPDX-License-Identifier: GPL-2.0-only
//! Pure PON domain types, enum/string mappings, SN/MAC parsers, and runtime state
//! shared across `pon_shm`, `uci_cfg`, `epon_oam`, and `ux3326s_fttr`.

use crate::crypto::{hex_to_bytes, secure_zero};
use zte_sys::uapi_pon::{
    zte_pon_flow, ZTE_PON_IK_AFTER_NEXT_TX, ZTE_PON_IK_AFTER_TWO_TX, ZTE_PON_IK_IMMEDIATE,
    ZTE_PON_MAX_FLOWS, ZTE_PON_MODE_10GEPON_ASYM, ZTE_PON_MODE_10GEPON_SYM, ZTE_PON_MODE_EPON,
    ZTE_PON_MODE_GPON, ZTE_PON_MODE_XGPON, ZTE_PON_MODE_XGSPON,
};

pub const ZTE_POND_VERSION: &str = "2.1.0";
pub const ZTE_PON_SOCK_PATH: &str = "/var/run/zte-pond.sock";
pub const ZTE_PON_FACTORY_CACHE: &str = "/tmp/zte-pon-factory";
pub const ZTE_PON_CALIB_LOCK: &str = "/var/lock/zte-pon-calib.lock";
pub const ZTE_PON_CALIB_STATE: &str = "/var/run/zte-pon-calib.state";
pub const ZTE_MAX_EVENTS: usize = 64;

pub const LOG_ERR: i32 = 3;
pub const LOG_WARNING: i32 = 4;
pub const LOG_NOTICE: i32 = 5;
pub const LOG_INFO: i32 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum EnhRowMode {
    Zte17 = 0,
    Itu16 = 1,
    #[default]
    Auto = 2,
    ItuHmacSha256 = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum EscCrypto {
    #[default]
    AesCmac128 = 1,
    HmacSha256 = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum EnhPskSrc {
    #[default]
    SnSn = 0,
    Zero = 1,
    Custom = 2,
}

/// Factory identity parsed from `parameter tags` (`TAGH0201`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FactoryInfo {
    pub param_part: String,
    pub model: String,
    pub hw_ver: String,
    pub sn: String,
    pub invalid_sn: bool,
    pub vendor_id: String,
    pub vssn: String,
    pub regid: String,
    pub loid: String,
    pub loid_passwd: String,
    pub mac: String,
    pub valid: bool,
}

/// Unified UCI configuration (`/etc/config/pon` + legacy `/etc/config/zte-pon` fallback).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UciCfg {
    pub enabled: bool,
    pub pon_mode: u8,
    pub mode_str: String,
    pub netdev: String,
    pub sn: String,
    pub sn_bytes: [u8; 8],
    pub pon_mac: String,
    pub pon_mac_bytes: [u8; 6],
    pub pon_mac_set: bool,
    pub pon_mac_invalid: bool,
    pub regid: String,
    pub loid: String,
    pub loid_passwd: String,
    pub omci_tx_mode: u8,
    pub omci_tx_mode_set: bool,
    pub omci_ik_mode: u8,
    pub omci_ik_mode_set: bool,
    pub vendor_id: String,
    pub equipment_id: String,
    pub onu_model: String,
    pub hw_ver: String,
    pub sw_ver_a: String,
    pub sw_ver_b: String,
    pub sw_ver_a_explicit: bool,
    pub sw_ver_b_explicit: bool,
    pub operator_id: String,
    pub omcc_ver: u8,
    pub omcc_ver_explicit: bool,
    pub i2c_bus: i32,
    pub enh_sec_enable: bool,
    pub enh_row_mode: EnhRowMode,
    pub enh_psk_src: EnhPskSrc,
    pub enh_custom_psk: [u8; 16],
    pub enh_psk_invalid: bool,
    pub oam_profile: String,
    pub epon_auth_mode: String,
    pub ctc_oui: [u8; 3],
    pub ge_ports: u8,
}

impl Default for UciCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            pon_mode: ZTE_PON_MODE_XGPON,
            mode_str: String::new(),
            netdev: String::from("pon"),
            sn: String::new(),
            sn_bytes: [0u8; 8],
            pon_mac: String::new(),
            pon_mac_bytes: [0u8; 6],
            pon_mac_set: false,
            pon_mac_invalid: false,
            regid: String::new(),
            loid: String::new(),
            loid_passwd: String::new(),
            omci_tx_mode: 5,
            omci_tx_mode_set: false,
            omci_ik_mode: ZTE_PON_IK_AFTER_NEXT_TX,
            omci_ik_mode_set: false,
            vendor_id: String::new(),
            equipment_id: String::new(),
            onu_model: String::new(),
            hw_ver: String::new(),
            sw_ver_a: String::from("V6.0.10P1N1"),
            sw_ver_b: String::from("V6.0.10P1N1"),
            sw_ver_a_explicit: false,
            sw_ver_b_explicit: false,
            operator_id: String::from("CTC"),
            omcc_ver: 0xb4,
            omcc_ver_explicit: false,
            i2c_bus: -1,
            enh_sec_enable: true,
            enh_row_mode: EnhRowMode::Auto,
            enh_psk_src: EnhPskSrc::SnSn,
            enh_custom_psk: [0u8; 16],
            enh_psk_invalid: false,
            oam_profile: String::from("ctc"),
            epon_auth_mode: String::from("auto"),
            ctc_oui: [0x11, 0x11, 0x11],
            ge_ports: 4,
        }
    }
}

impl Drop for UciCfg {
    fn drop(&mut self) {
        secure_zero(&mut self.enh_custom_psk);
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PondEvent {
    pub seq: u32,
    pub ts_ms: u64,
    pub kind: String,
    pub detail: String,
}

/// Core runtime state consumed by `epon_oam` and `pon_shm` (exact logical parity
/// with the shared fields of C `struct zte_pond_ctx`).
#[derive(Clone)]
pub struct PonRuntimeState {
    pub fac: FactoryInfo,
    pub cfg: UciCfg,

    pub pon_fd: i32,
    pub oam_fd: i32,
    pub oam_ifindex: i32,
    pub next_oam_open_ms: u64,
    pub next_epon_rereg_ms: u64,
    pub local_mac: [u8; 6],
    pub epon_reg_mac_valid: bool,
    pub epon_reg_mac: [u8; 6],

    pub last_state_seq: u32,
    pub last_onu_state: u8,
    pub last_onu_id: u16,
    pub channel_available: bool,
    pub backend_state: String,

    pub mib_used_count: u16,
    pub rx_messages: u64,
    pub tx_messages: u64,
    pub parse_errors: u64,

    pub olt_vendor_id: String,
    pub olt_equipment_id: String,
    pub olt_version: String,
    pub auth_status: i32,
    pub auth_status_dirty: bool,

    pub esc_active_mode: EnhRowMode,
    pub esc_active_crypto: EscCrypto,
    pub esc_auth_state: u8,
    pub esc_msk_active: bool,

    pub datapath_dirty: bool,
    pub datapath_first_dirty_ms: u64,
    pub datapath_due_ms: u64,

    pub flows: Vec<zte_pon_flow>,
    pub service_ready: bool,
    pub active_alloc_id: u16,
    pub active_gem_id: u16,
    pub tcont_count: u16,
    pub gem_port_count: u16,
    pub gem_iwtp_count: u16,
    pub vlan_rule_count: u16,
    pub unicast_vids: Vec<u16>,
    pub mcast_vids: Vec<u16>,
    pub igmp_vids: Vec<u16>,

    // EPON OAM state
    pub oam_remote_seen: bool,
    pub oam_remote_stable: bool,
    pub oam_discovery_complete: bool,
    pub oam_ctc_supported: bool,
    pub oam_ctc_version: u8,
    pub oam_olt_mac: [u8; 6],
    pub oam_peer_local: [u8; 16],
    pub oam_peer_local_valid: bool,
    pub oam_local_rev: u16,
    pub oam_churning_valid: bool,
    pub oam_churning_last_req_idx: u8,
    pub oam_churning_key_idx: u8,
    pub oam_churning_key: [u8; 9],
    pub oam_churning_cnt: u32,
    pub oam_disc_done_ms: u64,
    pub oam_remote_stable_ms: u64,
    pub oam_last_rx_ms: u64,
    pub next_oam_keepalive_ms: u64,
    pub epon_o5_since_ms: u64,
    pub last_epon_cnt_valid: bool,
    pub last_epon_reg_ack: u32,
    pub last_epon_dereg_cnt: u32,

    // Event ring
    pub events: Vec<PondEvent>,
    pub event_seq: u32,
}

impl Default for PonRuntimeState {
    fn default() -> Self {
        Self {
            fac: FactoryInfo::default(),
            cfg: UciCfg::default(),
            pon_fd: -1,
            oam_fd: -1,
            oam_ifindex: 0,
            next_oam_open_ms: 0,
            next_epon_rereg_ms: 0,
            local_mac: [0u8; 6],
            epon_reg_mac_valid: false,
            epon_reg_mac: [0u8; 6],
            last_state_seq: 0,
            last_onu_state: 0,
            last_onu_id: 0,
            channel_available: false,
            backend_state: String::new(),
            mib_used_count: 0,
            rx_messages: 0,
            tx_messages: 0,
            parse_errors: 0,
            olt_vendor_id: String::new(),
            olt_equipment_id: String::new(),
            olt_version: String::new(),
            auth_status: -1,
            auth_status_dirty: false,
            esc_active_mode: EnhRowMode::Auto,
            esc_active_crypto: EscCrypto::AesCmac128,
            esc_auth_state: 0,
            esc_msk_active: false,
            datapath_dirty: false,
            datapath_first_dirty_ms: 0,
            datapath_due_ms: 0,
            flows: Vec::with_capacity(ZTE_PON_MAX_FLOWS),
            service_ready: false,
            active_alloc_id: 0,
            active_gem_id: 0,
            tcont_count: 0,
            gem_port_count: 0,
            gem_iwtp_count: 0,
            vlan_rule_count: 0,
            unicast_vids: Vec::with_capacity(16),
            mcast_vids: Vec::with_capacity(16),
            igmp_vids: Vec::with_capacity(16),
            oam_remote_seen: false,
            oam_remote_stable: false,
            oam_discovery_complete: false,
            oam_ctc_supported: false,
            oam_ctc_version: 0,
            oam_olt_mac: [0u8; 6],
            oam_peer_local: [0u8; 16],
            oam_peer_local_valid: false,
            oam_local_rev: 4,
            oam_churning_valid: false,
            oam_churning_last_req_idx: 0xff,
            oam_churning_key_idx: 0,
            oam_churning_key: [0u8; 9],
            oam_churning_cnt: 0,
            oam_disc_done_ms: 0,
            oam_remote_stable_ms: 0,
            oam_last_rx_ms: 0,
            next_oam_keepalive_ms: 0,
            epon_o5_since_ms: 0,
            last_epon_cnt_valid: false,
            last_epon_reg_ack: 0,
            last_epon_dereg_cnt: 0,
            events: Vec::with_capacity(ZTE_MAX_EVENTS),
            event_seq: 0,
        }
    }
}

impl Drop for PonRuntimeState {
    fn drop(&mut self) {
        secure_zero(&mut self.oam_churning_key);
    }
}

impl PonRuntimeState {
    pub fn log_event(&mut self, kind: &str, detail: impl Into<String>) {
        self.log_event_prio(LOG_INFO, kind, detail, 0);
    }

    pub fn log_event_prio(&mut self, _prio: i32, kind: &str, detail: impl Into<String>, ts_ms: u64) {
        self.event_seq = self.event_seq.wrapping_add(1);
        if self.event_seq == 0 {
            self.event_seq = 1;
        }
        let norm = normalize_event_kind(kind);
        let ev = PondEvent {
            seq: self.event_seq,
            ts_ms,
            kind: norm.to_string(),
            detail: detail.into(),
        };
        if self.events.len() < ZTE_MAX_EVENTS {
            self.events.push(ev);
        } else {
            let slot = ((self.event_seq - 1) as usize) % ZTE_MAX_EVENTS;
            self.events[slot] = ev;
        }
    }
}

pub fn normalize_event_kind(kind: &str) -> &str {
    match kind {
        "me332" | "security" => "security",
        "auth" | "authentication" => "authentication",
        "init" | "state" | "datapath" | "reload" => "lifecycle",
        "" => "lifecycle",
        other => other,
    }
}

// --- Mode & Enum String Mappers (100% parity with uci_cfg.c) ---

pub fn mode_from_str(s: &str) -> u8 {
    zte_sys::pon::parse_mode(s).unwrap_or(ZTE_PON_MODE_XGPON)
}

pub fn mode_to_str(mode: u8) -> &'static str {
    match mode {
        ZTE_PON_MODE_EPON => "epon",
        ZTE_PON_MODE_10GEPON_ASYM => "10gepon",
        ZTE_PON_MODE_10GEPON_SYM => "10gepon_sym",
        ZTE_PON_MODE_GPON => "gpon",
        ZTE_PON_MODE_XGSPON => "xgspon",
        _ => "xgpon",
    }
}

pub fn mode_is_epon(mode: u8) -> bool {
    matches!(
        mode,
        ZTE_PON_MODE_EPON | ZTE_PON_MODE_10GEPON_ASYM | ZTE_PON_MODE_10GEPON_SYM
    )
}

pub fn tx_mode_from_str(s: &str) -> u8 {
    if s.is_empty() {
        return 5;
    }
    if s.eq_ignore_ascii_case("dual_auto") || s.eq_ignore_ascii_case("auto") || s == "5" {
        return 5;
    }
    if s.eq_ignore_ascii_case("idm48") || s.eq_ignore_ascii_case("idm") || s == "0" {
        return 0;
    }
    if s.eq_ignore_ascii_case("idm44") || s.eq_ignore_ascii_case("idm64") || s == "1" {
        return 1;
    }
    if s.eq_ignore_ascii_case("lp") || s == "2" {
        return 2;
    }
    if s.eq_ignore_ascii_case("lp_oem") || s == "3" {
        return 3;
    }
    if s.eq_ignore_ascii_case("lp_raw") || s == "4" {
        return 4;
    }
    5
}

pub fn tx_mode_to_str(mode: u8) -> &'static str {
    match mode {
        0 => "idm48",
        1 => "idm44",
        2 => "lp",
        3 => "lp_oem",
        4 => "lp_raw",
        _ => "dual_auto",
    }
}

pub fn ik_mode_from_str(s: &str) -> u8 {
    if s.is_empty() {
        return ZTE_PON_IK_AFTER_NEXT_TX;
    }
    if s.eq_ignore_ascii_case("immediate") || s == "0" {
        return ZTE_PON_IK_IMMEDIATE;
    }
    if s.eq_ignore_ascii_case("after_next_tx") || s.eq_ignore_ascii_case("after_resp") || s == "1" {
        return ZTE_PON_IK_AFTER_NEXT_TX;
    }
    if s.eq_ignore_ascii_case("after_two_tx") || s.eq_ignore_ascii_case("after_avc") || s == "2" {
        return ZTE_PON_IK_AFTER_TWO_TX;
    }
    ZTE_PON_IK_AFTER_NEXT_TX
}

pub fn ik_mode_to_str(mode: u8) -> &'static str {
    match mode {
        ZTE_PON_IK_IMMEDIATE => "immediate",
        ZTE_PON_IK_AFTER_TWO_TX => "after_two_tx",
        _ => "after_next_tx",
    }
}

pub fn onu_state_str(state: u8, mode: u8) -> &'static str {
    if mode_is_epon(mode) {
        return if state >= 5 {
            "EPON_LINK_UP"
        } else {
            "EPON_WAIT_LINK"
        };
    }
    match state {
        1 => "O1 (Initial)",
        2 => "O2 (Standby)",
        3 => "O3 (Serial_Number)",
        4 => "O4 (Ranging)",
        5 => "O5 (Operation)",
        6 => "O6 (POPUP)",
        7 => "O7 (Emergency_Stop)",
        _ => "O0 (Stopped)",
    }
}

pub fn auth_meaning_str(status: i32) -> &'static str {
    match status {
        0 => "init",
        1 => "authenticated",
        2 => "loid_not_found",
        3 => "password_mismatch",
        4 => "loid_conflict",
        _ => "unreported",
    }
}

pub fn enh_mode_to_str(mode: EnhRowMode) -> &'static str {
    match mode {
        EnhRowMode::ItuHmacSha256 => "itu-hmac-sha256",
        EnhRowMode::Itu16 => "itu",
        EnhRowMode::Zte17 => "zte",
        EnhRowMode::Auto => "auto",
    }
}

pub fn omci_me_name(class_id: u16) -> &'static str {
    match class_id {
        2 => "ONU_Data",
        5 => "Cardholder",
        6 => "CircuitPack",
        7 => "SoftwareImage",
        11 => "PPTP_EthUNI",
        24 => "EthPMHD_1",
        45 => "MACBridgeServiceProfile",
        47 => "MACBridgePortConfigData",
        49 => "MACBridgePortFilterTable",
        79 => "MACBridgePortFilterPreassign",
        84 => "VLANTaggingFilterData",
        130 => "IEEE8021pMapper",
        131 => "OLT-G",
        134 => "IPHostConfigData",
        171 => "ExtVLANTaggingOpConfigData",
        256 => "ONU-G",
        257 => "ONU2-G",
        262 => "T-CONT",
        263 => "ANI-G",
        266 => "GEM_IWTP",
        268 => "GEM_PortNetworkCTP",
        277 => "PriorityQueue",
        278 => "TrafficScheduler",
        280 => "TrafficDescriptor",
        281 => "MulticastGEM_IWTP",
        309 => "MulticastOperationsProfile",
        310 => "MulticastSubscriberConfigInfo",
        329 => "VirtualEthernetInterfacePoint",
        332 => "EnhancedSecurityControl",
        65529 => "CTC_ExtONUAuth",
        65530 => "CTC_LOIDAuth",
        _ => "ME",
    }
}

pub fn omci_action_name(action: u8) -> &'static str {
    match action & 0x1f {
        4 => "Create",
        6 => "Delete",
        8 => "Set",
        9 => "Get",
        11 => "GetAllAlarms",
        12 => "GetAllAlarmsNext",
        13 => "MibUpload",
        14 => "MibUploadNext",
        15 => "MibReset",
        16 => "Alarm",
        17 => "AVC",
        18 => "Test",
        19 => "StartSwDl",
        20 => "DlSection",
        21 => "EndSwDl",
        22 => "ActivateSw",
        23 => "CommitSw",
        24 => "SyncTime",
        25 => "Reboot",
        26 => "GetNext",
        27 => "TestResult",
        28 => "GetCurrentData",
        29 => "SetTable",
        _ => "Act",
    }
}

/// Parses either a 16-hex-char GPON serial number or a 12-char `AAAAHHHHHHHH`
/// serial number into its 8-byte binary representation.
pub fn parse_sn_8b(s: &str) -> Option<[u8; 8]> {
    let mut clean = [0u8; 31];
    let mut o = 0usize;
    for &b in s.as_bytes() {
        if o >= clean.len() {
            break;
        }
        if !b.is_ascii_whitespace() && b != b'-' && b != b':' {
            clean[o] = b;
            o += 1;
        }
    }
    let clean_str = std::str::from_utf8(&clean[..o]).ok()?;
    let mut sn8 = [0u8; 8];
    if hex_to_bytes(clean_str, &mut sn8) {
        return Some(sn8);
    }
    if o == 12
        && clean[0].is_ascii_alphanumeric()
        && clean[1].is_ascii_alphanumeric()
        && clean[2].is_ascii_alphanumeric()
        && clean[3].is_ascii_alphanumeric()
    {
        let mut tail = [0u8; 4];
        if hex_to_bytes(&clean_str[4..12], &mut tail) {
            sn8[0..4].copy_from_slice(&clean[0..4]);
            sn8[4..8].copy_from_slice(&tail);
            return Some(sn8);
        }
    }
    None
}

/// Parses a unicast non-zero MAC address (`xx:xx:xx:xx:xx:xx`, `xx-xx-...`, or `xxxxxxxxxxxx`).
pub fn parse_mac_str(s: &str) -> Option<[u8; 6]> {
    let trimmed = s.trim();
    let bytes = trimmed.as_bytes();
    let mut clean = [0u8; 12];

    if bytes.len() == 17 && (bytes[2] == b':' || bytes[2] == b'-') {
        let sep = bytes[2];
        for i in 0..6usize {
            let pos = i * 3;
            if !bytes[pos].is_ascii_hexdigit() || !bytes[pos + 1].is_ascii_hexdigit() {
                return None;
            }
            if i < 5 && bytes[pos + 2] != sep {
                return None;
            }
            clean[i * 2] = bytes[pos];
            clean[i * 2 + 1] = bytes[pos + 1];
        }
    } else if bytes.len() == 12 {
        clean.copy_from_slice(bytes);
    } else {
        return None;
    }

    let clean_str = std::str::from_utf8(&clean).ok()?;
    let mut mac = [0u8; 6];
    if !hex_to_bytes(clean_str, &mut mac) {
        return None;
    }
    // Reject multicast/broadcast (bit 0 of first octet) and all-zero MACs
    if (mac[0] & 0x01) != 0 {
        return None;
    }
    if (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) == 0 {
        return None;
    }
    Some(mac)
}
