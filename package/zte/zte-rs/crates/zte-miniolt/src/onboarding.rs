// SPDX-License-Identifier: GPL-2.0-only
//! Zero-Touch PON Auto-Onboarding Engine:
//! - Upstream PON mode auto-detection (`GPON`, `XG-PON`, `XGS-PON`, `EPON`, `10G-EPON`)
//! - OLT vendor quirk detection (`Huawei`, `ZTE`, `FiberHome`, `Nokia`, `Generic`)
//! - OLT-pushed VLAN discovery & service classification (`Internet`, `IPTV`, `VoIP`, `TR-069`)
//! - Legacy ONT 1-click clone validator (SN, MAC, LOID, RegID, VLANs)

use std::collections::BTreeSet;
use zte_pon_core::crypto::bytes_to_hex;
use zte_pon_core::pon_shm::{
    zte_pon_shm, ShmReader, ZTE_EPON_FEC_RX, ZTE_EPON_FEC_TX, ZTE_EPON_FEC_VALID,
    ZTE_PON_SHM_PATH,
};
use zte_pon_core::types::{mode_is_epon, onu_state_str, parse_mac_str, parse_sn_8b};
use zte_sys::libc_ffi::cstr_from_buf;
use zte_sys::sysfs;
use zte_sys::uapi_pon::{
    ZTE_PON_MODE_10GEPON_ASYM, ZTE_PON_MODE_10GEPON_SYM, ZTE_PON_MODE_EPON, ZTE_PON_MODE_GPON,
    ZTE_PON_MODE_XGPON, ZTE_PON_MODE_XGSPON, ZTE_PON_VLAN_PASS, ZTE_PON_VLAN_PUSH_ANI,
    ZTE_PON_VLAN_TRANSLATE, ZTE_PON_VLAN_UNSPEC, ZTE_PON_VLAN_UNTAGGED,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpstreamPonMode {
    Gpon,
    XgPon,
    XgsPon,
    Epon,
    TenGEponAsym,
    TenGEponSym,
    Unknown,
}

impl UpstreamPonMode {
    pub fn from_mode_id(id: u8) -> Self {
        match id {
            ZTE_PON_MODE_GPON => Self::Gpon,
            ZTE_PON_MODE_XGPON => Self::XgPon,
            ZTE_PON_MODE_XGSPON => Self::XgsPon,
            ZTE_PON_MODE_EPON => Self::Epon,
            ZTE_PON_MODE_10GEPON_ASYM => Self::TenGEponAsym,
            ZTE_PON_MODE_10GEPON_SYM => Self::TenGEponSym,
            _ => Self::Unknown,
        }
    }

    pub fn from_str_hint(s: &str) -> Self {
        let low = s.trim().to_ascii_lowercase();
        if low.contains("xgs") {
            Self::XgsPon
        } else if low.contains("xgpon") || low.contains("10gpon") {
            Self::XgPon
        } else if low.contains("10gepon_sym") || low.contains("10gepon-sym") {
            Self::TenGEponSym
        } else if low.contains("10gepon") || low.contains("xepon") || low.contains("epon-10g") {
            Self::TenGEponAsym
        } else if low.contains("epon") {
            Self::Epon
        } else if low.contains("gpon") {
            Self::Gpon
        } else {
            Self::Unknown
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gpon => "GPON",
            Self::XgPon => "XG-PON",
            Self::XgsPon => "XGS-PON",
            Self::Epon => "EPON",
            Self::TenGEponAsym => "10G-EPON",
            Self::TenGEponSym => "10G-EPON-SYM",
            Self::Unknown => "UNKNOWN",
        }
    }

    pub fn is_epon(self) -> bool {
        matches!(self, Self::Epon | Self::TenGEponAsym | Self::TenGEponSym)
    }

    pub fn nominal_rates_mbps(self) -> (u32, u32) {
        match self {
            Self::Gpon => (2500, 1250),
            Self::XgPon => (10000, 2500),
            Self::XgsPon => (10000, 10000),
            Self::Epon => (1000, 1000),
            Self::TenGEponAsym => (10000, 1000),
            Self::TenGEponSym => (10000, 10000),
            Self::Unknown => (0, 0),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OltVendor {
    Huawei,
    Zte,
    FiberHome,
    Nokia,
    Generic,
}

impl OltVendor {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Huawei => "Huawei",
            Self::Zte => "ZTE",
            Self::FiberHome => "FiberHome",
            Self::Nokia => "Nokia",
            Self::Generic => "Generic",
        }
    }
}

/// Concrete OMCI/OAM tuning recommendations matched to the detected OLT vendor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OltQuirkProfile {
    pub vendor: OltVendor,
    pub vendor_id_raw: String,
    pub equip_id_raw: String,
    pub version_raw: String,
    pub recommended_omci_tx_mode: &'static str,
    pub recommended_omci_ik_mode: &'static str,
    pub recommended_enh_row_mode: &'static str,
    pub recommended_omcc_ver: u8,
    pub recommended_epon_profile: &'static str,
    pub notes: Vec<String>,
}

/// Detects OLT vendor & hardware quirks from ITU-T vendor ID, equipment ID, and version.
pub fn detect_olt_vendor(vendor_id: &str, equip_id: &str, version: &str) -> OltQuirkProfile {
    let vid = vendor_id.trim().to_ascii_uppercase();
    let eq = equip_id.trim().to_ascii_uppercase();
    let ver = version.trim().to_ascii_uppercase();
    let combined = format!("{vid} {eq} {ver}");

    let vendor = if vid.starts_with("HWTC")
        || combined.contains("HUAWEI")
        || eq.starts_with("MA56")
        || eq.starts_with("MA58")
        || eq.starts_with("EA58")
    {
        OltVendor::Huawei
    } else if vid.starts_with("ZTEG")
        || combined.contains("ZTE")
        || eq.starts_with("C300")
        || eq.starts_with("C320")
        || eq.starts_with("C600")
        || eq.starts_with("C620")
        || eq.starts_with("C650")
    {
        OltVendor::Zte
    } else if vid.starts_with("FHTT")
        || combined.contains("FIBERHOME")
        || eq.starts_with("AN55")
        || eq.starts_with("AN60")
    {
        OltVendor::FiberHome
    } else if vid.starts_with("ALCL")
        || vid.starts_with("NOKI")
        || combined.contains("NOKIA")
        || combined.contains("ALCATEL")
        || eq.contains("ISAM")
        || eq.contains("7360")
    {
        OltVendor::Nokia
    } else {
        OltVendor::Generic
    };

    match vendor {
        OltVendor::Huawei => OltQuirkProfile {
            vendor,
            vendor_id_raw: vendor_id.trim().to_string(),
            equip_id_raw: equip_id.trim().to_string(),
            version_raw: version.trim().to_string(),
            recommended_omci_tx_mode: "dual_auto",
            recommended_omci_ik_mode: "after_next_tx",
            recommended_enh_row_mode: "itu",
            recommended_omcc_ver: 0xb4,
            recommended_epon_profile: "ctc",
            notes: vec![
                "Huawei OLT (MA56xx/MA58xx): use ITU 16-row Enhanced Security & after_next_tx IK switch".to_string(),
                "Supports ME 171 extended VLAN tagging + HWTC/cloned SN compatibility".to_string(),
            ],
        },
        OltVendor::Zte => OltQuirkProfile {
            vendor,
            vendor_id_raw: vendor_id.trim().to_string(),
            equip_id_raw: equip_id.trim().to_string(),
            version_raw: version.trim().to_string(),
            recommended_omci_tx_mode: "dual_auto",
            recommended_omci_ik_mode: "after_next_tx",
            recommended_enh_row_mode: "auto",
            recommended_omcc_ver: 0xb4,
            recommended_epon_profile: "ctc",
            notes: vec![
                "ZTE OLT (C300/C600): supports 17-row ZTE or auto Enhanced Security + CTC ME 65530 LOID auth".to_string(),
                "Native ZX279133 OMCC 0xb4 baseline alignment".to_string(),
            ],
        },
        OltVendor::FiberHome => OltQuirkProfile {
            vendor,
            vendor_id_raw: vendor_id.trim().to_string(),
            equip_id_raw: equip_id.trim().to_string(),
            version_raw: version.trim().to_string(),
            recommended_omci_tx_mode: "dual_auto",
            recommended_omci_ik_mode: "after_next_tx",
            recommended_enh_row_mode: "auto",
            recommended_omcc_ver: 0xb4,
            recommended_epon_profile: "ctc",
            notes: vec![
                "FiberHome OLT (AN5516/AN6000): enforce exact SN + LOID/password match; prefer dual_auto OMCI TX".to_string(),
            ],
        },
        OltVendor::Nokia => OltQuirkProfile {
            vendor,
            vendor_id_raw: vendor_id.trim().to_string(),
            equip_id_raw: equip_id.trim().to_string(),
            version_raw: version.trim().to_string(),
            recommended_omci_tx_mode: "idm48",
            recommended_omci_ik_mode: "after_next_tx",
            recommended_enh_row_mode: "itu",
            recommended_omcc_ver: 0xb4,
            recommended_epon_profile: "ieee",
            notes: vec![
                "Nokia/ALU OLT (ISAM 7360): strict ITU-T G.988 OMCI & VEIP/PPTP VLAN filtering".to_string(),
            ],
        },
        OltVendor::Generic => OltQuirkProfile {
            vendor,
            vendor_id_raw: vendor_id.trim().to_string(),
            equip_id_raw: equip_id.trim().to_string(),
            version_raw: version.trim().to_string(),
            recommended_omci_tx_mode: "dual_auto",
            recommended_omci_ik_mode: "after_next_tx",
            recommended_enh_row_mode: "auto",
            recommended_omcc_ver: 0xb4,
            recommended_epon_profile: "ctc",
            notes: vec![
                "Generic/unidentified OLT: using safe auto-negotiation defaults".to_string(),
            ],
        },
    }
}

/// Complete upstream PON detection result from live SHM / OMCI / OAM telemetry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PonDetectionReport {
    pub shm_available: bool,
    pub mode: UpstreamPonMode,
    pub mode_confidence: &'static str,
    pub onu_state: String,
    pub onu_id: u16,
    pub rx_los: bool,
    pub pll_locked: bool,
    pub cdr_locked: bool,
    pub ds_synced: bool,
    pub service_ready: bool,
    pub epon_fec_rx: Option<bool>,
    pub epon_fec_tx: Option<bool>,
    pub nominal_down_mbps: u32,
    pub nominal_up_mbps: u32,
    pub olt_quirks: OltQuirkProfile,
    pub omci_rx_cnt: u32,
    pub omci_tx_cnt: u32,
    pub loid_auth_status: u8,
    pub next_step: String,
}

/// Inspects a live `zte_pon_shm` snapshot to produce the PON mode + OLT quirk report.
pub fn analyze_pon_shm(shm: &zte_pon_shm) -> PonDetectionReport {
    let mode_str = cstr_from_buf(&shm.mode_str);
    let mut mode = if shm.drv_present != 0 || shm.initialized != 0 {
        UpstreamPonMode::from_mode_id(shm.pon_mode_id)
    } else {
        UpstreamPonMode::from_str_hint(mode_str)
    };
    if mode == UpstreamPonMode::Unknown && !mode_str.is_empty() {
        mode = UpstreamPonMode::from_str_hint(mode_str);
    }

    let state_raw = cstr_from_buf(&shm.onu_state_str);
    let onu_state = if !state_raw.is_empty() {
        state_raw.to_string()
    } else {
        onu_state_str(shm.onu_state_num, shm.pon_mode_id).to_string()
    };

    let rx_los = shm.rx_los != 0;
    let pll_locked = shm.pll_locked != 0;
    let cdr_locked = shm.cdr_locked != 0;
    let ds_synced = shm.ds_synced != 0;
    let service_ready = shm.service_ready != 0;

    let mode_confidence = if service_ready && ds_synced && !rx_los {
        "verified_o5_service"
    } else if ds_synced && cdr_locked && !rx_los {
        "locked_downstream"
    } else if shm.drv_present != 0 {
        "configured_driver"
    } else {
        "inferred_fallback"
    };

    let (epon_fec_rx, epon_fec_tx) =
        if mode_is_epon(shm.pon_mode_id) && (shm.epon_fec_flags & ZTE_EPON_FEC_VALID) != 0 {
            (
                Some((shm.epon_fec_flags & ZTE_EPON_FEC_RX) != 0),
                Some((shm.epon_fec_flags & ZTE_EPON_FEC_TX) != 0),
            )
        } else {
            (None, None)
        };

    let olt_vid = cstr_from_buf(&shm.olt_vendor_id);
    let olt_eq = cstr_from_buf(&shm.olt_equip_id);
    let olt_ver = cstr_from_buf(&shm.olt_version);
    let olt_quirks = detect_olt_vendor(olt_vid, olt_eq, olt_ver);

    let (nominal_down_mbps, nominal_up_mbps) = mode.nominal_rates_mbps();
    let next_step = if rx_los {
        "check_fiber_patch_cord_or_apc_connector".to_string()
    } else if !ds_synced {
        "verify_pon_mode_gpon_vs_xgpon_vs_epon".to_string()
    } else if !service_ready {
        "verify_sn_loid_regid_auth_with_olt".to_string()
    } else {
        "ready_for_vlan_binding".to_string()
    };

    PonDetectionReport {
        shm_available: true,
        mode,
        mode_confidence,
        onu_state,
        onu_id: shm.onu_id,
        rx_los,
        pll_locked,
        cdr_locked,
        ds_synced,
        service_ready,
        epon_fec_rx,
        epon_fec_tx,
        nominal_down_mbps,
        nominal_up_mbps,
        olt_quirks,
        omci_rx_cnt: shm.omci_rx_cnt,
        omci_tx_cnt: shm.omci_tx_cnt,
        loid_auth_status: shm.loid_auth_status,
        next_step,
    }
}

/// Reads `/var/run/zte-pon.shm` (or an explicit path override) via `zte_pon_core::pon_shm::ShmReader`.
pub fn read_pon_shm_snapshot(shm_override: Option<&str>) -> Option<zte_pon_shm> {
    let path = match shm_override.filter(|s| !s.is_empty()) {
        Some(p) => p.to_string(),
        None => sysfs::resolve_path(ZTE_PON_SHM_PATH)
            .to_string_lossy()
            .into_owned(),
    };
    let reader = ShmReader::open(&path, false).ok()?;
    reader.read_snapshot()
}

pub fn detect_pon_live(shm_override: Option<&str>) -> PonDetectionReport {
    if let Some(shm) = read_pon_shm_snapshot(shm_override) {
        return analyze_pon_shm(&shm);
    }
    PonDetectionReport {
        shm_available: false,
        mode: UpstreamPonMode::Unknown,
        mode_confidence: "no_shm",
        onu_state: "O0 (Stopped)".to_string(),
        onu_id: 0,
        rx_los: true,
        pll_locked: false,
        cdr_locked: false,
        ds_synced: false,
        service_ready: false,
        epon_fec_rx: None,
        epon_fec_tx: None,
        nominal_down_mbps: 0,
        nominal_up_mbps: 0,
        olt_quirks: detect_olt_vendor("", "", ""),
        omci_rx_cnt: 0,
        omci_tx_cnt: 0,
        loid_auth_status: 0,
        next_step: "start_zte_pond_or_check_pon_driver".to_string(),
    }
}

// --- OLT-Pushed VLAN Rule Discovery ---

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VlanServiceRole {
    Internet,
    Iptv,
    Voip,
    Tr069,
    Other,
}

impl VlanServiceRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Internet => "internet",
            Self::Iptv => "iptv",
            Self::Voip => "voip",
            Self::Tr069 => "tr069",
            Self::Other => "other",
        }
    }

    pub fn suggested_proto(self) -> &'static str {
        match self {
            Self::Internet => "pppoe",
            Self::Iptv => "bridge_igmp",
            Self::Voip => "dhcp_voip",
            Self::Tr069 => "dhcp_mgmt",
            Self::Other => "bridge",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredVlanRule {
    pub vid: u16,
    pub uni_vid: Option<u16>,
    pub ani_vid: Option<u16>,
    pub vlan_action: &'static str,
    pub pbit_mask: u8,
    pub multicast: bool,
    pub gem_id: u16,
    pub alloc_id: u16,
    pub role: VlanServiceRole,
    pub suggested_ifname: String,
    pub suggested_proto: &'static str,
}

fn is_valid_vid(v: u16) -> bool {
    v >= 1 && v <= 4094 && v != ZTE_PON_VLAN_UNSPEC && v != ZTE_PON_VLAN_UNTAGGED
}

fn vlan_act_str(act: u8) -> &'static str {
    match act {
        ZTE_PON_VLAN_PASS => "pass",
        ZTE_PON_VLAN_TRANSLATE => "translate",
        ZTE_PON_VLAN_PUSH_ANI => "push_ani",
        _ => "pass",
    }
}

/// Classifies an OLT-pushed VLAN ID into `Internet` / `IPTV` / `VoIP` / `TR-069` using
/// multicast flags, 802.1p priority mask, and China Telecom / Unicom / Mobile ISP conventions.
pub fn classify_vlan_role(vid: u16, is_mcast: bool, pbit_mask: u8) -> VlanServiceRole {
    if is_mcast || matches!(vid, 43 | 48 | 51 | 85 | 3964 | 3999 | 4000) {
        return VlanServiceRole::Iptv;
    }
    if matches!(vid, 46 | 47 | 4093) {
        return VlanServiceRole::Tr069;
    }
    if matches!(vid, 45 | 42 | 3962 | 3963) {
        return VlanServiceRole::Voip;
    }
    // 802.1p pbit 5 (EF voice, 0x20) or 6 (CS6 signaling, 0x40) exclusively -> VoIP/TR069
    if pbit_mask != 0 && (pbit_mask & 0b0010_0000) != 0 && (pbit_mask & 0b0000_0001) == 0 {
        return VlanServiceRole::Voip;
    }
    if matches!(vid, 41 | 100 | 3961 | 1..=4094) {
        return VlanServiceRole::Internet;
    }
    VlanServiceRole::Other
}

/// Extracts and classifies all OLT-pushed VLAN rules from live `zte_pon_shm` flows,
/// `vlan_ids`, and `mcast_vids` into a clean Cockpit 1-click binding list.
pub fn discover_olt_vlans(shm: &zte_pon_shm) -> Vec<DiscoveredVlanRule> {
    let pon_if = {
        let raw = cstr_from_buf(&shm.pon_netdev);
        if raw.is_empty() { "pon" } else { raw }
    };

    let mcast_cnt = (shm.mcast_vid_cnt as usize).min(shm.mcast_vids.len());
    let mut mcast_set = BTreeSet::new();
    for &mv in &shm.mcast_vids[..mcast_cnt] {
        if is_valid_vid(mv) {
            mcast_set.insert(mv);
        }
    }

    let mut rules = Vec::new();
    let mut seen_vids = BTreeSet::new();

    // 1. Primary source: OMCI-programmed datapath flows (`shm.flows[0..flow_count]`)
    let fc = (shm.flow_count as usize).min(shm.flows.len());
    for f in &shm.flows[..fc] {
        let vid = if is_valid_vid(f.ani_vid) {
            f.ani_vid
        } else if is_valid_vid(f.uni_vid) {
            f.uni_vid
        } else {
            continue;
        };
        let is_mcast = f.multicast != 0 || mcast_set.contains(&vid);
        let role = classify_vlan_role(vid, is_mcast, f.pbit_mask);
        if seen_vids.insert((vid, is_mcast)) {
            rules.push(DiscoveredVlanRule {
                vid,
                uni_vid: is_valid_vid(f.uni_vid).then_some(f.uni_vid),
                ani_vid: is_valid_vid(f.ani_vid).then_some(f.ani_vid),
                vlan_action: vlan_act_str(f.vlan_act),
                pbit_mask: f.pbit_mask,
                multicast: is_mcast,
                gem_id: f.gem_id,
                alloc_id: f.alloc_id,
                role,
                suggested_ifname: format!("{pon_if}.{vid}"),
                suggested_proto: role.suggested_proto(),
            });
        }
    }

    // 2. Secondary source: OMCI MIB `vlan_ids` not already seen in flows
    let vc = (shm.vlan_id_cnt as usize).min(shm.vlan_ids.len());
    for &vid in &shm.vlan_ids[..vc] {
        if !is_valid_vid(vid) {
            continue;
        }
        let is_mcast = mcast_set.contains(&vid);
        if seen_vids.insert((vid, is_mcast)) {
            let role = classify_vlan_role(vid, is_mcast, 0);
            rules.push(DiscoveredVlanRule {
                vid,
                uni_vid: Some(vid),
                ani_vid: Some(vid),
                vlan_action: "pass",
                pbit_mask: 0,
                multicast: is_mcast,
                gem_id: shm.active_gem_id,
                alloc_id: shm.active_alloc_id,
                role,
                suggested_ifname: format!("{pon_if}.{vid}"),
                suggested_proto: role.suggested_proto(),
            });
        }
    }

    // 3. Dedicated multicast VIDs not yet emitted
    for &mv in &mcast_set {
        if seen_vids.insert((mv, true)) {
            rules.push(DiscoveredVlanRule {
                vid: mv,
                uni_vid: Some(mv),
                ani_vid: Some(mv),
                vlan_action: "pass",
                pbit_mask: 0,
                multicast: true,
                gem_id: 0,
                alloc_id: 0,
                role: VlanServiceRole::Iptv,
                suggested_ifname: format!("{pon_if}.{mv}"),
                suggested_proto: VlanServiceRole::Iptv.suggested_proto(),
            });
        }
    }

    // Ensure deterministic ordering: Internet -> IPTV -> VoIP -> TR069 -> Other, then VID asc
    rules.sort_by_key(|r| {
        let ord = match r.role {
            VlanServiceRole::Internet => 0u8,
            VlanServiceRole::Iptv => 1,
            VlanServiceRole::Voip => 2,
            VlanServiceRole::Tr069 => 3,
            VlanServiceRole::Other => 4,
        };
        (ord, r.vid)
    });
    rules
}

// --- Legacy ONT 1-Click Clone Validator ---

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OntCloneRequest {
    pub sn: Option<String>,
    pub mac: Option<String>,
    pub loid: Option<String>,
    pub loid_passwd: Option<String>,
    pub regid: Option<String>,
    pub internet_vid: Option<u16>,
    pub iptv_vid: Option<u16>,
    pub voip_vid: Option<u16>,
    pub tr069_vid: Option<u16>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OntCloneValidation {
    pub valid: bool,
    pub normalized_sn_hex: Option<String>,
    pub sn_vendor_prefix: Option<String>,
    pub normalized_mac: Option<String>,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

/// Validates a Legacy ONT 1-click clone profile (SN, MAC, LOID, RegID, VLANs) prior to commit.
pub fn validate_ont_clone(req: &OntCloneRequest) -> OntCloneValidation {
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    let mut normalized_sn_hex = None;
    let mut sn_vendor_prefix = None;
    let mut normalized_mac = None;

    // 1. GPON/XG-PON Serial Number (8 bytes: 12-char AAAAHHHHHHHH or 16-hex-char)
    if let Some(ref sn) = req.sn {
        let s = sn.trim();
        if s.is_empty() {
            errors.push("sn is empty".to_string());
        } else if let Some(sn8) = parse_sn_8b(s) {
            normalized_sn_hex = Some(bytes_to_hex(&sn8, true));
            if sn8[0..4].iter().all(|b| b.is_ascii_alphanumeric()) {
                if let Ok(vp) = std::str::from_utf8(&sn8[0..4]) {
                    sn_vendor_prefix = Some(vp.to_string());
                }
            }
        } else {
            errors.push(format!(
                "invalid GPON/XG-PON SN '{s}' (expected 12-char AAAAHHHHHHHH or 16 hex chars)"
            ));
        }
    }

    // 2. PON MAC (unicast, non-zero; required for EPON/10G-EPON clones)
    if let Some(ref mac) = req.mac {
        let m = mac.trim();
        if m.is_empty() {
            errors.push("mac is empty".to_string());
        } else if let Some(b) = parse_mac_str(m) {
            normalized_mac = Some(format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                b[0], b[1], b[2], b[3], b[4], b[5]
            ));
        } else {
            errors.push(format!(
                "invalid unicast MAC '{m}' (multicast, broadcast, all-zero, or malformed)"
            ));
        }
    }

    // 3. LOID & LOID password (China Telecom/Unicom CTC auth)
    if let Some(ref loid) = req.loid {
        let l = loid.trim();
        if l.len() > 24 {
            errors.push(format!("loid length {} exceeds 24 ASCII bytes", l.len()));
        } else if !l.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
            errors.push("loid contains non-printable ASCII characters".to_string());
        }
    }
    if let Some(ref pw) = req.loid_passwd {
        if pw.len() > 12 {
            errors.push(format!("loid_passwd length {} exceeds 12 ASCII bytes", pw.len()));
        } else if !pw.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
            errors.push("loid_passwd contains non-printable ASCII characters".to_string());
        }
    }

    // 4. Registration ID (XG-PON/XGS-PON ITU-T G.987.3 up to 36 ASCII bytes or 72 hex chars)
    if let Some(ref regid) = req.regid {
        let r = regid.trim();
        if r.len() > 72 {
            errors.push(format!("regid length {} exceeds 72 chars", r.len()));
        } else if !r.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
            errors.push("regid contains non-printable ASCII characters".to_string());
        } else if r.len() > 36 && !r.bytes().all(|b| b.is_ascii_hexdigit()) {
            errors.push("regid >36 bytes must be pure hexadecimal (up to 72 hex chars)".to_string());
        }
    }

    // 5. Require at least one identity credential
    if req.sn.is_none() && req.mac.is_none() && req.loid.is_none() && req.regid.is_none() {
        errors.push("clone request must specify at least one of sn, mac, loid, or regid".to_string());
    }

    // 6. VLAN sanity & collision checks
    let named_vids = [
        ("internet_vid", req.internet_vid),
        ("iptv_vid", req.iptv_vid),
        ("voip_vid", req.voip_vid),
        ("tr069_vid", req.tr069_vid),
    ];
    let mut used: Vec<(&str, u16)> = Vec::new();
    for (name, opt_v) in named_vids {
        if let Some(v) = opt_v {
            if !(1..=4094).contains(&v) {
                errors.push(format!("{name} ({v}) out of 802.1Q range 1..=4094"));
            } else {
                if let Some((prev_name, _)) = used.iter().find(|&&(_, pv)| pv == v) {
                    errors.push(format!(
                        "VLAN collision: {name} and {prev_name} both specify VID {v}"
                    ));
                }
                used.push((name, v));
            }
        }
    }
    if !used.is_empty() && req.internet_vid.is_none() {
        warnings.push("VLANs provided without internet_vid; WAN data binding will require manual VID".to_string());
    }
    if req.tr069_vid.is_some() {
        warnings.push("TR-069 VID is optional on ZWRT-OS; keeping TR-069 unbound is recommended for privacy".to_string());
    }

    OntCloneValidation {
        valid: errors.is_empty(),
        normalized_sn_hex,
        sn_vendor_prefix,
        normalized_mac,
        errors,
        warnings,
    }
}
