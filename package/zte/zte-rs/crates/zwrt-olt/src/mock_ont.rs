// SPDX-License-Identifier: GPL-2.0-only
//! 全流程 `MockOltHal` 与多品牌老光猫（华为/中兴/烽火/贝尔诺基亚）端到端仿真层
//!
//! 职责：
//! 1. `MockOltHal`：完整实现 `PonMacHal`，支持 GPON / GPON-Sym、XG-PON / XGS-PON、
//!    1G-EPON / 10G-EPON 三大制式的发现窗口、PLOAM/MPCP/CTC 控制面交互、BWmap/GATE 编程与三表记录；
//! 2. `MockOmciTransport`：完整经由 `encode_miniolt_tx_frame` / `decode_miniolt_rx_frame` 校验
//!    `0x0701` 64B 私有头及 GPON `+60B` (`108B`) / XG-PON `+64B` (`112B`) 线格式后分发给仿真光猫；
//! 3. `MockOnt`：高保真模拟华为 `HWTC`、中兴 `ZTEG`、烽火 `FHTT`（非标准 T-CONT `0x8001`）、
//!    贝尔/诺基亚 `ALCL`（VEIP + PPTP 混合）及老旧无 MIB Upload 光猫，覆盖全流程单测。

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex};

use crate::bus::{BusOp, InMemoryBus};
use crate::daemon::{epon_proto, ploam};
use crate::gpon::{gtc_crc8, GponMacHal};
use crate::hal::{
    ControlMsg, GemRoute, GrantEntry, OltError, PonFamily, PonMacHal, RangingMeta, Result,
};
use crate::omci::{
    decode_miniolt_rx_frame, encode_miniolt_rx_frame, encode_miniolt_tx_frame,
    encode_optical_test_tlvs, me_class, LoidMe, LoidPassword, OmciMessage, OmciMsgType, OmciResult,
    OmciTransport, MINIOLT_HEADER_LEN, OMCI_BASELINE_LEN,
};
use crate::regs::{gpon as reg, greg, top, IndirBase};

/// 单台仿真从光猫的光学状态（支持测试期间动态注入光衰/升温/高偏置）。
#[derive(Debug, Clone)]
pub struct MockOpticalMetrics {
    pub rx_power_dbm: f64,
    pub tx_power_dbm: f64,
    pub bias_current_ma: f64,
    pub temperature_c: f64,
    pub voltage_v: f64,
}

impl Default for MockOpticalMetrics {
    fn default() -> Self {
        Self {
            rx_power_dbm: -18.50,
            tx_power_dbm: 2.30,
            bias_current_ma: 24.0,
            temperature_c: 42.0,
            voltage_v: 3.30,
        }
    }
}

/// 仿真从光猫记录到的 OMCI / CTC 配置落地状态（供单测逐项核验）。
#[derive(Debug, Clone, Default)]
pub struct MockOntProvisionState {
    pub mib_reset_count: u32,
    pub bound_tconts: BTreeMap<u16, u16>,
    pub gal_profiles: BTreeMap<u16, u16>,
    pub mac_bridges: BTreeMap<u16, (bool, u8)>, // bridge_id -> (allow_local_bridging, mac_depth)
    pub gem_ctps: BTreeMap<u16, (u16, u16)>,    // ctp_id -> (gem_port_id, tcont_ptr)
    pub gem_itps: BTreeMap<u16, (u16, u16, u16)>, // itp_id -> (ctp_ptr, bridge_ptr, gal_ptr)
    pub bridge_ports: BTreeMap<u16, (u16, u8, u8, u16)>, // inst -> (bridge, port_num, tp_type, tp_ptr)
    pub ext_vlan_rules: BTreeMap<u16, Vec<[u8; 16]>>,
    pub unlocked_pptp_unis: Vec<u16>,
    pub unlocked_veips: Vec<u16>,
    pub ctc_vlan_mode_payload: Option<Vec<u8>>,
    pub ctc_uni_unlocked: bool,
    pub ctc_port_isolated: bool,
}

/// Inject a fault into one ME/attribute without affecting other exchanges or ONUs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MockAuthFault {
    Timeout,
    WrongTci,
    WrongOnu,
    Malformed,
    Error,
    Unsupported,
}

/// 多品牌老光猫仿真器。
#[derive(Debug, Clone)]
pub struct MockOnt {
    pub label: String,
    pub serial: [u8; 8],
    pub epon_mac: [u8; 6],
    pub assigned_onu_id: Option<u16>,
    pub eqd_received: Option<u32>,
    pub configured_omci_port: Option<u16>,
    pub assigned_alloc_ids: Vec<u16>,
    pub rtt_bits: u32,
    pub tcont_instances: Vec<u16>,
    pub pptp_unis: Vec<u16>,
    pub veip_unis: Vec<u16>,
    pub ani_g_instance: u16,
    pub support_mib_upload: bool,
    pub support_optical_test: bool,
    pub optical: MockOpticalMetrics,
    pub state: MockOntProvisionState,
    pub registered: bool,
    gpon_sn_sent: bool,
    gpon_ranging_sent: bool,
    credentials: BTreeMap<LoidMe, ([u8; 24], LoidPassword)>,
    pub auth_requests: Vec<(LoidMe, u16)>,
    pub auth_status: Option<(LoidMe, u8)>,
    pub auth_fault: Option<(LoidMe, u16, MockAuthFault)>,
}

impl MockOnt {
    pub fn with_loid(mut self, me: LoidMe, loid: &[u8], password: &[u8]) -> Self {
        let mut id = [0; 24];
        let mut pw = [0; 12];
        id[..loid.len()].copy_from_slice(loid);
        pw[..password.len()].copy_from_slice(password);
        self.credentials.insert(me, (id, LoidPassword(pw)));
        self
    }

    /// 华为 `HWTC`：4 口 PPTP Ethernet UNI (`0x0101..0x0104`) + 标准 T-CONT (`0x8000`)。
    pub fn huawei_hwtc() -> Self {
        Self {
            label: "华为老光猫(HWTC)".to_string(),
            serial: *b"HWTC\x1A\x2B\x3C\x4D",
            epon_mac: [0x00, 0xE0, 0xFC, 0x1A, 0x2B, 0x3C],
            assigned_onu_id: None,
            eqd_received: None,
            configured_omci_port: None,
            assigned_alloc_ids: Vec::new(),
            rtt_bits: 12_480,
            tcont_instances: vec![0x8000, 0x8001],
            pptp_unis: vec![0x0101, 0x0102, 0x0103, 0x0104],
            veip_unis: Vec::new(),
            ani_g_instance: 0x8001,
            support_mib_upload: true,
            support_optical_test: true,
            optical: MockOpticalMetrics {
                rx_power_dbm: -18.40,
                tx_power_dbm: 2.35,
                bias_current_ma: 23.8,
                temperature_c: 41.5,
                voltage_v: 3.32,
            },
            state: MockOntProvisionState::default(),
            registered: false,
            gpon_sn_sent: false,
            gpon_ranging_sent: false,
            credentials: BTreeMap::new(),
            auth_requests: Vec::new(),
            auth_status: None,
            auth_fault: None,
        }
    }

    /// 中兴 `ZTEG`：双口 PPTP UNI (`0x0101..0x0102`) + 完整 ANI-G 光功率/偏置/温度仿真。
    pub fn zte_zteg() -> Self {
        Self {
            label: "中兴老光猫(ZTEG)".to_string(),
            serial: *b"ZTEG\x2B\x3C\x4D\x5E",
            epon_mac: [0x00, 0x19, 0xC6, 0x2B, 0x3C, 0x4D],
            assigned_onu_id: None,
            eqd_received: None,
            configured_omci_port: None,
            assigned_alloc_ids: Vec::new(),
            rtt_bits: 18_240,
            tcont_instances: vec![0x8000],
            pptp_unis: vec![0x0101, 0x0102],
            veip_unis: Vec::new(),
            ani_g_instance: 0x8001,
            support_mib_upload: true,
            support_optical_test: true,
            optical: MockOpticalMetrics {
                rx_power_dbm: -19.00,
                tx_power_dbm: 2.20,
                bias_current_ma: 26.2,
                temperature_c: 44.0,
                voltage_v: 3.28,
            },
            state: MockOntProvisionState::default(),
            registered: false,
            gpon_sn_sent: false,
            gpon_ranging_sent: false,
            credentials: BTreeMap::new(),
            auth_requests: Vec::new(),
            auth_status: None,
            auth_fault: None,
        }
    }

    /// 烽火 `FHTT`：非标准 T-CONT 实例号 `0x8001`（不含 `0x8000`）+ 槽位 2 UNI (`0x0201..0x0202`)。
    pub fn fiberhome_fhtt() -> Self {
        Self {
            label: "烽火老光猫(FHTT)".to_string(),
            serial: *b"FHTT\x3C\x4D\x5E\x6F",
            epon_mac: [0x00, 0x0A, 0xC2, 0x3C, 0x4D, 0x5E],
            assigned_onu_id: None,
            eqd_received: None,
            configured_omci_port: None,
            assigned_alloc_ids: Vec::new(),
            rtt_bits: 25_600,
            tcont_instances: vec![0x8001], // 故意只暴露 0x8001 验证动态发现！
            pptp_unis: vec![0x0201, 0x0202],
            veip_unis: Vec::new(),
            ani_g_instance: 0x8001,
            support_mib_upload: true,
            support_optical_test: true,
            optical: MockOpticalMetrics {
                rx_power_dbm: -20.10,
                tx_power_dbm: 2.10,
                bias_current_ma: 28.0,
                temperature_c: 46.25,
                voltage_v: 3.30,
            },
            state: MockOntProvisionState::default(),
            registered: false,
            gpon_sn_sent: false,
            gpon_ranging_sent: false,
            credentials: BTreeMap::new(),
            auth_requests: Vec::new(),
            auth_status: None,
            auth_fault: None,
        }
    }

    /// 贝尔/诺基亚 `ALCL`：VEIP (`0x0001`) + PPTP Ethernet UNI (`0x0101`) 混合架构。
    pub fn nokia_alcl() -> Self {
        Self {
            label: "贝尔诺基亚光猫(ALCL)".to_string(),
            serial: *b"ALCL\x4D\x5E\x6F\x70",
            epon_mac: [0x00, 0x20, 0xDA, 0x4D, 0x5E, 0x6F],
            assigned_onu_id: None,
            eqd_received: None,
            configured_omci_port: None,
            assigned_alloc_ids: Vec::new(),
            rtt_bits: 9_600,
            tcont_instances: vec![0x8000],
            pptp_unis: vec![0x0101],
            veip_unis: vec![0x0001],
            ani_g_instance: 0x8001,
            support_mib_upload: true,
            support_optical_test: true,
            optical: MockOpticalMetrics {
                rx_power_dbm: -17.80,
                tx_power_dbm: 2.45,
                bias_current_ma: 21.5,
                temperature_c: 39.75,
                voltage_v: 3.34,
            },
            state: MockOntProvisionState::default(),
            registered: false,
            gpon_sn_sent: false,
            gpon_ranging_sent: false,
            credentials: BTreeMap::new(),
            auth_requests: Vec::new(),
            auth_status: None,
            auth_fault: None,
        }
    }

    /// 老旧非标光猫（不支持 `MIB Upload`，用于验证 `0x8000` + `0x0101..0x0104` 安全回退逻辑）。
    pub fn legacy_no_mib_upload() -> Self {
        Self {
            label: "老旧回退光猫(BDCM)".to_string(),
            serial: *b"BDCM\x55\x66\x77\x88",
            epon_mac: [0x00, 0x10, 0x18, 0x55, 0x66, 0x77],
            assigned_onu_id: None,
            eqd_received: None,
            configured_omci_port: None,
            assigned_alloc_ids: Vec::new(),
            rtt_bits: 15_000,
            tcont_instances: vec![0x8000],
            pptp_unis: vec![0x0101, 0x0102], // 仅 2 个真实口，验证 0x0103/0x0104 容错跳过
            veip_unis: Vec::new(),
            ani_g_instance: 0x8001,
            support_mib_upload: false,
            support_optical_test: false,
            optical: MockOpticalMetrics::default(),
            state: MockOntProvisionState::default(),
            registered: false,
            gpon_sn_sent: false,
            gpon_ranging_sent: false,
            credentials: BTreeMap::new(),
            auth_requests: Vec::new(),
            auth_status: None,
            auth_fault: None,
        }
    }

    /// 枚举本仿真光猫通过 `MIB Upload` 上报的 `(me_class, me_instance)` 清单。
    fn mib_upload_entries(&self) -> Vec<(u16, u16)> {
        let mut entries = Vec::new();
        entries.push((me_class::ONU_G, 0x0000));
        entries.push((me_class::ANI_G, self.ani_g_instance));
        for &tc in &self.tcont_instances {
            entries.push((me_class::T_CONT, tc));
        }
        for &u in &self.pptp_unis {
            entries.push((me_class::PPTP_ETHERNET_UNI, u));
        }
        for &v in &self.veip_unis {
            entries.push((me_class::VEIP, v));
        }
        entries
    }

    fn auth_target(req: &OmciMessage) -> Option<(LoidMe, u16)> {
        if !matches!(req.msg_type, OmciMsgType::Get | OmciMsgType::Set) {
            return None;
        }
        let me = match req.me_class {
            me_class::CTC_LOID => LoidMe::Ctc65530,
            me_class::ONU_G => LoidMe::Itu256,
            _ => return None,
        };
        Some((
            me,
            u16::from_be_bytes(req.contents.get(..2)?.try_into().ok()?),
        ))
    }

    fn handle_auth(&mut self, req: &OmciMessage, me: LoidMe, mask: u16) -> Vec<u8> {
        if !req.ar || req.ak || req.me_instance != 0 {
            return vec![OmciResult::ParameterError as u8];
        }
        let Some((id, pw)) = self.credentials.get(&me) else {
            return vec![OmciResult::UnknownEntity as u8];
        };
        match req.msg_type {
            OmciMsgType::Get => {
                let mut out = vec![OmciResult::Success as u8];
                out.extend_from_slice(&mask.to_be_bytes());
                if mask == me.loid_mask() {
                    out.extend_from_slice(id);
                } else if mask == me.password_mask() {
                    out.extend_from_slice(&pw.0);
                } else {
                    return vec![OmciResult::ParameterError as u8];
                }
                out
            }
            OmciMsgType::Set
                if mask == me.status_mask() && matches!(req.contents.get(2), Some(0..=4)) =>
            {
                self.auth_status = Some((me, req.contents[2]));
                vec![OmciResult::Success as u8]
            }
            _ => vec![OmciResult::ParameterError as u8],
        }
    }

    /// 处理一条 OMCI 请求，返回 `(同步响应报文, 可选异步 TestResult 通知)`。
    pub fn handle_omci(&mut self, req: &OmciMessage) -> (OmciMessage, Option<OmciMessage>) {
        let mut notif = None;
        let contents = match req.msg_type {
            OmciMsgType::MibReset => {
                self.state = MockOntProvisionState {
                    mib_reset_count: self.state.mib_reset_count + 1,
                    ..MockOntProvisionState::default()
                };
                vec![OmciResult::Success as u8]
            }
            OmciMsgType::MibUpload => {
                if !self.support_mib_upload {
                    // 模拟老猫不支持 MIB Upload，返回 0 触发主控回退逻辑
                    vec![0x00, 0x00]
                } else {
                    let count = self.mib_upload_entries().len() as u16;
                    count.to_be_bytes().to_vec()
                }
            }
            OmciMsgType::MibUploadNext => {
                let seq = if req.contents.len() >= 2 {
                    u16::from_be_bytes([req.contents[0], req.contents[1]]) as usize
                } else {
                    usize::MAX
                };
                let entries = self.mib_upload_entries();
                if let Some(&(cls, inst)) = entries.get(seq) {
                    let mut c = Vec::with_capacity(6);
                    c.extend_from_slice(&cls.to_be_bytes());
                    c.extend_from_slice(&inst.to_be_bytes());
                    c.extend_from_slice(&0x8000u16.to_be_bytes());
                    c
                } else {
                    vec![0u8; 6]
                }
            }
            OmciMsgType::Create => vec![self.handle_omci_create(req) as u8],
            OmciMsgType::Get | OmciMsgType::Set => match Self::auth_target(req) {
                Some((me, mask)) => self.handle_auth(req, me, mask),
                None if req.msg_type == OmciMsgType::Set => vec![self.handle_omci_set(req) as u8],
                None => self.handle_omci_get(req),
            },
            OmciMsgType::Test => {
                if req.me_class == me_class::ANI_G
                    && req.me_instance == self.ani_g_instance
                    && req.contents.first().copied() == Some(0x07)
                {
                    if self.support_optical_test {
                        let tlvs = encode_optical_test_tlvs(
                            Some(self.optical.voltage_v),
                            Some(self.optical.rx_power_dbm),
                            Some(self.optical.tx_power_dbm),
                            Some(self.optical.bias_current_ma),
                            Some(self.optical.temperature_c),
                        );
                        notif = Some(OmciMessage {
                            tci: req.tci,
                            msg_type: OmciMsgType::TestResult,
                            ar: false,
                            ak: false,
                            format: req.format,
                            me_class: me_class::ANI_G,
                            me_instance: self.ani_g_instance,
                            contents: tlvs,
                        });
                        vec![OmciResult::Success as u8]
                    } else {
                        vec![OmciResult::NotSupported as u8]
                    }
                } else {
                    vec![OmciResult::UnknownInstance as u8]
                }
            }
            _ => vec![OmciResult::NotSupported as u8],
        };

        let resp = OmciMessage::new_response(
            req.tci,
            req.msg_type,
            req.format,
            req.me_class,
            req.me_instance,
            contents,
        );
        (resp, notif)
    }

    fn handle_omci_create(&mut self, req: &OmciMessage) -> OmciResult {
        match req.me_class {
            me_class::GAL_ETHERNET_PROFILE => {
                if req.contents.len() < 2 {
                    return OmciResult::ParameterError;
                }
                let max_payload = u16::from_be_bytes([req.contents[0], req.contents[1]]);
                self.state.gal_profiles.insert(req.me_instance, max_payload);
                OmciResult::Success
            }
            me_class::MAC_BRIDGE_SERVICE_PROFILE => {
                if req.contents.len() < 17 {
                    return OmciResult::ParameterError;
                }
                let allow_local = req.contents[2] != 0;
                let mac_depth = req.contents[12];
                self.state
                    .mac_bridges
                    .insert(req.me_instance, (allow_local, mac_depth));
                OmciResult::Success
            }
            me_class::GEM_PORT_NETWORK_CTP => {
                if req.contents.len() < 14 {
                    return OmciResult::ParameterError;
                }
                let gem_port_id = u16::from_be_bytes([req.contents[0], req.contents[1]]);
                let tcont_ptr = u16::from_be_bytes([req.contents[2], req.contents[3]]);
                if !self.tcont_instances.contains(&tcont_ptr) {
                    return OmciResult::ParameterError;
                }
                self.state
                    .gem_ctps
                    .insert(req.me_instance, (gem_port_id, tcont_ptr));
                OmciResult::Success
            }
            me_class::GEM_INTERWORKING_TP => {
                if req.contents.len() < 9 {
                    return OmciResult::ParameterError;
                }
                let ctp_ptr = u16::from_be_bytes([req.contents[0], req.contents[1]]);
                let bridge_ptr = u16::from_be_bytes([req.contents[3], req.contents[4]]);
                let gal_ptr = u16::from_be_bytes([req.contents[7], req.contents[8]]);
                if !self.state.gem_ctps.contains_key(&ctp_ptr)
                    || !self.state.mac_bridges.contains_key(&bridge_ptr)
                    || !self.state.gal_profiles.contains_key(&gal_ptr)
                {
                    return OmciResult::ParameterError;
                }
                self.state
                    .gem_itps
                    .insert(req.me_instance, (ctp_ptr, bridge_ptr, gal_ptr));
                OmciResult::Success
            }
            me_class::MAC_BRIDGE_PORT_CONFIG_DATA => {
                if req.contents.len() < 18 {
                    return OmciResult::ParameterError;
                }
                let bridge_id = u16::from_be_bytes([req.contents[0], req.contents[1]]);
                let port_num = req.contents[2];
                let tp_type = req.contents[3];
                let tp_ptr = u16::from_be_bytes([req.contents[4], req.contents[5]]);
                if !self.state.mac_bridges.contains_key(&bridge_id) {
                    return OmciResult::ParameterError;
                }
                let target_ok = match tp_type {
                    1 => self.pptp_unis.contains(&tp_ptr),
                    5 => self.state.gem_itps.contains_key(&tp_ptr),
                    11 => self.veip_unis.contains(&tp_ptr),
                    _ => false,
                };
                if !target_ok {
                    return OmciResult::UnknownInstance;
                }
                self.state
                    .bridge_ports
                    .insert(req.me_instance, (bridge_id, port_num, tp_type, tp_ptr));
                OmciResult::Success
            }
            me_class::EXT_VLAN_TAGGING_OP_CONFIG_DATA => {
                if req.contents.len() < 3 {
                    return OmciResult::ParameterError;
                }
                let assoc_type = req.contents[0];
                let assoc_ptr = u16::from_be_bytes([req.contents[1], req.contents[2]]);
                let valid = match assoc_type {
                    2 => self.pptp_unis.contains(&assoc_ptr),
                    10 => self.veip_unis.contains(&assoc_ptr),
                    _ => false,
                };
                if !valid {
                    return OmciResult::UnknownInstance;
                }
                self.state
                    .ext_vlan_rules
                    .entry(req.me_instance)
                    .or_default();
                OmciResult::Success
            }
            _ => OmciResult::NotSupported,
        }
    }

    fn handle_omci_set(&mut self, req: &OmciMessage) -> OmciResult {
        if req.contents.len() < 2 {
            return OmciResult::ParameterError;
        }
        let mask = u16::from_be_bytes([req.contents[0], req.contents[1]]);
        match req.me_class {
            me_class::T_CONT => {
                if !self.tcont_instances.contains(&req.me_instance) {
                    return OmciResult::UnknownInstance;
                }
                if (mask & 0x8000) != 0 && req.contents.len() >= 4 {
                    let alloc_id = u16::from_be_bytes([req.contents[2], req.contents[3]]);
                    self.state.bound_tconts.insert(req.me_instance, alloc_id);
                    OmciResult::Success
                } else {
                    OmciResult::ParameterError
                }
            }
            me_class::EXT_VLAN_TAGGING_OP_CONFIG_DATA => {
                let Some(rules) = self.state.ext_vlan_rules.get_mut(&req.me_instance) else {
                    return OmciResult::UnknownInstance;
                };
                if (mask & 0x0400) != 0 && req.contents.len() >= 18 {
                    let mut rule = [0u8; 16];
                    rule.copy_from_slice(&req.contents[2..18]);
                    rules.push(rule);
                }
                OmciResult::Success
            }
            me_class::PPTP_ETHERNET_UNI => {
                if !self.pptp_unis.contains(&req.me_instance) {
                    return OmciResult::UnknownInstance;
                }
                if (mask & 0x0800) != 0 && req.contents.len() >= 3 && req.contents[2] == 0 {
                    if !self.state.unlocked_pptp_unis.contains(&req.me_instance) {
                        self.state.unlocked_pptp_unis.push(req.me_instance);
                    }
                    OmciResult::Success
                } else {
                    OmciResult::ParameterError
                }
            }
            me_class::VEIP => {
                if !self.veip_unis.contains(&req.me_instance) {
                    return OmciResult::UnknownInstance;
                }
                if (mask & 0x8000) != 0 && req.contents.len() >= 3 && req.contents[2] == 0 {
                    if !self.state.unlocked_veips.contains(&req.me_instance) {
                        self.state.unlocked_veips.push(req.me_instance);
                    }
                    OmciResult::Success
                } else {
                    OmciResult::ParameterError
                }
            }
            _ => OmciResult::NotSupported,
        }
    }

    fn handle_omci_get(&self, req: &OmciMessage) -> Vec<u8> {
        if req.me_class == me_class::ANI_G && req.me_instance == self.ani_g_instance {
            let mask = if req.contents.len() >= 2 {
                u16::from_be_bytes([req.contents[0], req.contents[1]])
            } else {
                0
            };
            let mut out = vec![OmciResult::Success as u8];
            let mut ret_mask = 0u16;
            let mut payload = Vec::new();
            if (mask & 0x0040) != 0 {
                ret_mask |= 0x0040;
                let raw_rx = (self.optical.rx_power_dbm / 0.002)
                    .round()
                    .clamp(i16::MIN as f64, i16::MAX as f64) as i16;
                payload.extend_from_slice(&raw_rx.to_be_bytes());
            }
            if (mask & 0x0004) != 0 {
                ret_mask |= 0x0004;
                let raw_tx = (self.optical.tx_power_dbm / 0.002)
                    .round()
                    .clamp(i16::MIN as f64, i16::MAX as f64) as i16;
                payload.extend_from_slice(&raw_tx.to_be_bytes());
            }
            out.extend_from_slice(&ret_mask.to_be_bytes());
            out.extend_from_slice(&payload);
            out
        } else {
            vec![OmciResult::UnknownInstance as u8]
        }
    }

    /// 构造 EPON CTC `0xC7 / 0x0005` 光学诊断 DDM 响应载荷。
    fn build_epon_ctc_ddm_payload(&self) -> Vec<u8> {
        let mut p = vec![
            epon_proto::CTC_BRANCH_EXT,
            (epon_proto::CTC_LEAF_OPTICAL_DDM >> 8) as u8,
            (epon_proto::CTC_LEAF_OPTICAL_DDM & 0xFF) as u8,
            10u8,
        ];
        let temp_raw = (self.optical.temperature_c * 256.0).round() as i16;
        let vcc_raw = (self.optical.voltage_v / 0.0001).round() as u16;
        let bias_raw = (self.optical.bias_current_ma / 0.002).round() as u16;
        let tx_mw = 10f64.powf(self.optical.tx_power_dbm / 10.0);
        let rx_mw = 10f64.powf(self.optical.rx_power_dbm / 10.0);
        let tx_raw = (tx_mw / 0.0001).round().clamp(1.0, u16::MAX as f64) as u16;
        let rx_raw = (rx_mw / 0.0001).round().clamp(1.0, u16::MAX as f64) as u16;
        p.extend_from_slice(&temp_raw.to_be_bytes());
        p.extend_from_slice(&vcc_raw.to_be_bytes());
        p.extend_from_slice(&bias_raw.to_be_bytes());
        p.extend_from_slice(&tx_raw.to_be_bytes());
        p.extend_from_slice(&rx_raw.to_be_bytes());
        p
    }
}

// Exercise the real MAC against simulated SPI. Check the resulting FIFO words,
// memory bank and trigger independently of the production descriptor builder.
struct MockGponLink {
    spi: Arc<InMemoryBus>,
    hal: GponMacHal,
    overhead: bool,
    extended: bool,
    #[cfg(test)]
    corrupt_crc: bool,
}

impl MockGponLink {
    fn new(family: PonFamily, pon: u8) -> Result<Self> {
        let spi = Arc::new(InMemoryBus::new_zx279201());
        // The kernel, not the userspace HAL, supplies this profile.
        spi.seed_reg(top::REG_SERDES_CTRL, 0x0020_0101);
        let hal = GponMacHal::new(spi.clone(), family)?;
        hal.init_link(pon)?;
        Ok(Self {
            spi,
            hal,
            overhead: false,
            extended: false,
            #[cfg(test)]
            corrupt_crc: false,
        })
    }

    fn observe(&mut self, pon: u8, msg: &ControlMsg, repeat: u8) -> Result<()> {
        self.hal.send_control(pon, msg, repeat)?;
        let Some(tx) = self.spi.take_gpon_tx() else {
            return Err(OltError::Bus("仿真下行控制帧未发送".to_string()));
        };
        let (addr, oper) = if self.hal.family() == PonFamily::GponSym {
            (0xfe00_0000, 0x4e)
        } else {
            (0xff00_0000, 0x11)
        };
        match (tx.words[0] >> 16) & 0xff {
            1 => {
                self.overhead = tx.repeat == 3 && tx.words == [addr | 0x0001_2000, 0x00aa_ab59, 0x8320_0000];
                self.extended = false;
            }
            0x14 => {
                // EBL is optional in G.984.3. This fixture specifically models
                // the extended-burst FPP profile, so require the matching pair.
                self.extended =
                    self.overhead && tx.repeat == 3 && tx.words == [addr | 0x0014_7700 | oper, 0, 0];
            }
            _ => {} // In particular, deprecated Serial_Number_Mask has no effect.
        }
        Ok(())
    }

    fn open(&mut self, pon: u8, target: Option<u16>) -> Result<bool> {
        let active = self.spi.peek_reg(reg::TDBA_CBAS);
        self.spi.clear_ops();
        self.hal.open_discovery_window(pon, target)?;
        // Reject stale RAM from a prior successful cycle, even if the same
        // grant is now accidentally written to a traffic bank.
        let ops = self.spi.ops();
        let mut pending = 0;
        let mut armed = false;
        for op in ops {
            match op {
                BusOp::Write { addr: 0x030a05, val } if val & (1 << 28) == 0 => {
                    if !(0x0030_0000..=0x0030_0003).contains(&val) {
                        return Ok(false);
                    }
                    pending |= 1 << (val & 3);
                }
                BusOp::Write {
                    addr: 0x030aca,
                    val: 0x870,
                } => armed = pending == 0xf,
                _ => {}
            }
        }
        let ready = self.overhead && self.extended;
        if target.is_none() {
            self.overhead = false;
            self.extended = false;
        }
        Ok((target.is_some() || ready)
            && armed
            && self.spi.peek_reg(reg::TDBA_CBAS) == active
            && self.valid_window(pon, target))
    }

    fn valid_window(&self, pon: u8, target: Option<u16>) -> bool {
        let read = |addr| self.spi.peek_reg(addr);
        let (expected_xgpon_sel, expected_gurx_pon_201) =
            if self.hal.family() == PonFamily::GponSym {
                (0x0f54, 0x07fd_07ff)
            } else {
                (0x0954, 0x07f9_07ff)
            };
        if read(top::REG_SERDES_CTRL) != 0x0020_0101
            || read(greg::XGPON_SEL) != expected_xgpon_sel
            || read(greg::PONMAC_CLK_GATING_CTRL) != 0x0ed0
            || read(reg::GDTX_TX_CFG) != 0x36
            || read(reg::GURX_TRDIS) != 2
            || read(reg::GURX_PON_201) != expected_gurx_pon_201
            || read(reg::GURX_RXCFG) & 0x18f != 0x10c
            || read(reg::GURX_DELCFG) != 0x2fab_5983
            || read(reg::GURX_DELCFG1) != 0x2fab_5983
            || read(reg::GURX_WINCFG) != 0x301d_211d
            || read(reg::GURX_BCDR_PRE_RST) != 0x0001_0400
            || read(reg::GURX_PONRST) != 0xa62e_9939
            || read(reg::TDBA_ASC_CFG) != 0x0012_fc04
            || read(reg::TDBA_SYM_GPON_CFG) & 3 != 0
            || read(reg::TDBA_SU_CFG3) & 0x1f_ffff != 0x970b
            || read(reg::TDBA_PLOAM_CTRL) != 3
            || read(reg::TDBA_PLO_BYTE1_G) != 0x3101_3100
            || read(reg::TDBA_PLO_BYTE1_G2) != 0x5101_4200
            || read(reg::TDBA_CBAC) & 1 == 0
            || read(reg::TDBA_TMCTRL) & 3 != 1
        {
            return false;
        }
        let sym = self.hal.family() == PonFamily::GponSym;
        let rate = if sym { 4 } else { 0 };
        let row = |idx| self.spi.peek_indir(IndirBase::GponTdba, pon, 3, idx);
        let matches_row = |idx, hi, lo| row(idx).as_deref() == Some(&[hi | rate, lo][..]);
        if !matches_row(0, 0x850f_f000, 0x001e_4bef)
            || !matches_row(1, 0x040f_f000, 0x0000_3778)
            || !matches_row(3, 0x470f_f000, if sym { 0x3780_4bc8 } else { 0x3786_4bc8 })
        {
            return false;
        }
        let Some(grant) = row(2) else { return false };
        let &[hi, lo] = grant.as_slice() else { return false };
        let kind = if target.is_some() {
            0xc800_0000
        } else {
            0xd000_0000
        };
        if hi & 0xff00_007f != kind | rate {
            return false;
        }
        if sym {
            // OEM-only descriptor: do not invent a symmetric wire encoding.
            return hi == kind | (u32::from(target.unwrap_or(255)) << 12) | 0x404 && lo == 0x3779_377f;
        }
        // Model the MAC-generated check octet, not an extra byte in SN RAM.
        let mut wire = ((u64::from(hi & 0x00ff_ffff) << 40) | (u64::from(lo) << 8)).to_be_bytes();
        wire[7] = gtc_crc8(&wire[..7]);
        #[cfg(test)]
        if self.corrupt_crc {
            wire[7] ^= 3;
        }
        Self::accepts_gtc_grant(&wire, target.unwrap_or(254))
    }

    fn accepts_gtc_grant(wire: &[u8; 8], alloc: u16) -> bool {
        let id = u16::from_be_bytes([wire[0], wire[1]]) >> 4;
        let flags = u16::from_be_bytes([wire[1], wire[2]]) & 0x0fff;
        let start = u16::from_be_bytes([wire[3], wire[4]]);
        let stop = u16::from_be_bytes([wire[5], wire[6]]);
        id == alloc
            && flags == 0x400
            && start == 14_201
            && stop == start + 12
            && stop < 19_440
            && gtc_crc8(wire) == 0
    }
}

/// 共享虚拟光分配网络（ODN）总线：连接 `MockOltHal`、`MockOmciTransport` 与多台 `MockOnt`。
pub struct MockFiberBus {
    gpon: Option<MockGponLink>,
    pub family: PonFamily,
    pub link_initialized: bool,
    pub framing_enabled: bool,
    pub laser_on: bool,
    pub onts: Vec<MockOnt>,
    pub upstream_queue: VecDeque<(ControlMsg, RangingMeta)>,
    pub omci_notifications: VecDeque<(u16, Vec<u8>)>,
    pub sent_controls: Vec<(ControlMsg, u8)>,
    pub discovery_windows_opened: Vec<Option<u16>>,
    pub last_bwmap: Vec<GrantEntry>,
    pub alloc_bindings: BTreeMap<u16, u16>,
    pub gem_ds_bindings: BTreeMap<u16, (u16, bool)>,
    pub gem_routes: BTreeMap<u16, GemRoute>,
    pub omci_wire_tx_lengths: Vec<usize>,
}

impl MockFiberBus {
    pub fn new(family: PonFamily, onts: Vec<MockOnt>) -> Arc<Mutex<Self>> {
        Arc::new(Mutex::new(Self {
            family,
            gpon: None,
            link_initialized: false,
            framing_enabled: false,
            laser_on: false,
            onts,
            upstream_queue: VecDeque::new(),
            omci_notifications: VecDeque::new(),
            sent_controls: Vec::new(),
            discovery_windows_opened: Vec::new(),
            last_bwmap: Vec::new(),
            alloc_bindings: BTreeMap::new(),
            gem_ds_bindings: BTreeMap::new(),
            gem_routes: BTreeMap::new(),
            omci_wire_tx_lengths: Vec::new(),
        }))
    }

    /// 模拟某从光猫主动发送掉电告警（GPON/XG-PON PLOAMu 或 EPON OAM Dying Gasp）。
    pub fn inject_dying_gasp(&mut self, onu_id: u16) {
        let msg = match self.family {
            PonFamily::Gpon | PonFamily::GponSym => ControlMsg::GponPloam {
                onu_id: onu_id as u8,
                msg_id: ploam::US_DYING_GASP,
                data: [0u8; 10],
            },
            PonFamily::XgPon | PonFamily::XgsPon => ControlMsg::XgponPloam {
                onu_id,
                msg_type: ploam::US_XGPON_DYING_GASP,
                seq_no: 1,
                body: [0u8; 36],
                mic: [0u8; 8],
            },
            PonFamily::Epon1G | PonFamily::Epon10G => ControlMsg::EponCtcOam {
                llid: onu_id,
                flags: epon_proto::OAM_FLAG_DYING_GASP,
                ext_opcode: 0x00,
                payload: Vec::new(),
            },
        };
        self.upstream_queue.push_back((
            msg,
            RangingMeta {
                rtt_bits: 0,
                eqd: 0,
                onu_id: Some(onu_id),
                raw_status: 0,
            },
        ));
    }

    /// 模拟光路断纤事件（通过底层 `RangingMeta.raw_status` LOS 标志通知 OLT）。
    pub fn inject_los(&mut self, onu_id: u16) {
        let dummy = match self.family {
            PonFamily::Gpon | PonFamily::GponSym => ControlMsg::GponPloam {
                onu_id: onu_id as u8,
                msg_id: 0x00,
                data: [0u8; 10],
            },
            PonFamily::XgPon | PonFamily::XgsPon => ControlMsg::XgponPloam {
                onu_id,
                msg_type: 0x00,
                seq_no: 0,
                body: [0u8; 36],
                mic: [0u8; 8],
            },
            PonFamily::Epon1G | PonFamily::Epon10G => ControlMsg::EponCtcOam {
                llid: onu_id,
                flags: epon_proto::OAM_FLAG_LINK_FAULT,
                ext_opcode: 0x00,
                payload: Vec::new(),
            },
        };
        self.upstream_queue.push_back((
            dummy,
            RangingMeta {
                rtt_bits: 0,
                eqd: 0,
                onu_id: Some(onu_id),
                raw_status: ploam::RAW_STATUS_LOS_BIT,
            },
        ));
    }

    /// 在测试运行中动态修改某台从光猫的接收光功率（例如模拟光纤弯折造成 `>2.5 dB` 光衰）。
    pub fn set_ont_rx_power(&mut self, serial: &[u8; 8], rx_dbm: f64) {
        if let Some(ont) = self.onts.iter_mut().find(|o| &o.serial == serial) {
            ont.optical.rx_power_dbm = rx_dbm;
        }
    }

    /// 重置某台从光猫注册态（用于模拟断纤重连）。
    pub fn reset_ont_for_rejoin(&mut self, serial: &[u8; 8]) {
        if let Some(ont) = self.onts.iter_mut().find(|o| &o.serial == serial) {
            ont.registered = false;
            ont.gpon_sn_sent = false;
            ont.gpon_ranging_sent = false;
            ont.assigned_onu_id = None;
            ont.eqd_received = None;
            ont.auth_status = None;
        }
    }

    pub fn ont_by_serial(&self, serial: &[u8; 8]) -> Option<&MockOnt> {
        self.onts.iter().find(|o| &o.serial == serial)
    }

    fn compute_mock_eqd(family: PonFamily, rtt_bits: u32) -> u32 {
        let frame_bits: u32 = match family {
            PonFamily::Gpon | PonFamily::GponSym => 19_440 * 8,
            PonFamily::XgPon => 38_880 * 8,
            PonFamily::XgsPon => 155_520 * 8,
            PonFamily::Epon1G | PonFamily::Epon10G => 0,
        };
        frame_bits.saturating_mul(2).saturating_sub(rtt_bits)
    }
}

/// 实现 `PonMacHal` 的多制式仿真硬件抽象层。
#[derive(Clone)]
pub struct MockOltHal {
    bus: Arc<Mutex<MockFiberBus>>,
}

impl MockOltHal {
    pub fn new(bus: Arc<Mutex<MockFiberBus>>) -> Self {
        Self { bus }
    }

    pub fn bus(&self) -> Arc<Mutex<MockFiberBus>> {
        Arc::clone(&self.bus)
    }
}

impl PonMacHal for MockOltHal {
    fn family(&self) -> PonFamily {
        self.bus
            .lock()
            .map(|b| b.family)
            .unwrap_or(PonFamily::Gpon)
    }

    fn init_link(&self, pon: u8) -> Result<()> {
        let mut bus = self
            .bus
            .lock()
            .map_err(|_| OltError::Bus("仿真总线锁异常".to_string()))?;
        if bus.family.is_gpon() {
            bus.gpon = Some(MockGponLink::new(bus.family, pon)?);
        }
        bus.link_initialized = true;
        Ok(())
    }

    fn set_tx_enable(&self, pon: u8, framing_en: bool, laser_on: bool) -> Result<()> {
        let mut bus = self
            .bus
            .lock()
            .map_err(|_| OltError::Bus("仿真总线锁异常".to_string()))?;
        if let Some(link) = &mut bus.gpon {
            link.spi.set_laser_allowed(laser_on);
            link.hal.set_tx_enable(pon, framing_en, laser_on)?;
            if !framing_en || !laser_on {
                link.overhead = false;
                link.extended = false;
            }
        }
        if bus.family.is_gpon() && (!framing_en || !laser_on) {
            for ont in &mut bus.onts {
                ont.gpon_sn_sent = false;
                ont.gpon_ranging_sent = false;
            }
        }
        bus.framing_enabled = framing_en;
        bus.laser_on = laser_on;
        Ok(())
    }

    fn send_control(&self, pon: u8, msg: &ControlMsg, repeat: u8) -> Result<()> {
        let mut bus = self
            .bus
            .lock()
            .map_err(|_| OltError::Bus("仿真总线锁异常".to_string()))?;
        bus.sent_controls.push((msg.clone(), repeat));
        if bus.family.is_gpon() {
            if !bus.laser_on || !bus.framing_enabled {
                return Ok(());
            }
            let Some(link) = &mut bus.gpon else { return Ok(()) };
            link.observe(pon, msg, repeat)?;
        }

        match msg {
            ControlMsg::GponPloam {
                onu_id,
                msg_id,
                data,
            } => match *msg_id {
                ploam::DS_ASSIGN_ONU_ID if repeat == 3 && *onu_id == 0xff && data[0] <= 127 => {
                    let assigned = u16::from(data[0]);
                    let mut sn = [0u8; 8];
                    sn.copy_from_slice(&data[1..9]);
                    if let Some(ont) = bus.onts.iter_mut().find(|o| o.serial == sn && o.gpon_sn_sent) {
                        ont.assigned_onu_id = Some(assigned);
                    }
                }
                ploam::DS_RANGING_TIME => {
                    let eqd = u32::from_be_bytes([data[1], data[2], data[3], data[4]]);
                    let target = u16::from(*onu_id);
                    if let Some(ont) = bus
                        .onts
                        .iter_mut()
                        .find(|o| o.assigned_onu_id == Some(target) && o.gpon_ranging_sent)
                    {
                        ont.eqd_received = Some(eqd);
                        ont.registered = true;
                    }
                }
                ploam::DS_CONFIGURE_PORT_ID => {
                    let port_id = ((u16::from(data[1])) << 4) | (u16::from(data[2]) >> 4);
                    let target = u16::from(*onu_id);
                    if let Some(ont) = bus
                        .onts
                        .iter_mut()
                        .find(|o| o.assigned_onu_id == Some(target))
                    {
                        ont.configured_omci_port = Some(port_id);
                    }
                }
                ploam::DS_ASSIGN_ALLOC_ID => {
                    let alloc_id = ((u16::from(data[0])) << 4) | (u16::from(data[1]) >> 4);
                    let target = u16::from(*onu_id);
                    if let Some(ont) = bus
                        .onts
                        .iter_mut()
                        .find(|o| o.assigned_onu_id == Some(target))
                    {
                        ont.assigned_alloc_ids.push(alloc_id);
                    }
                }
                _ => {}
            },
            ControlMsg::XgponPloam {
                onu_id,
                msg_type,
                body,
                ..
            } => match *msg_type {
                ploam::DS_ASSIGN_ONU_ID => {
                    let assigned = u16::from_be_bytes([body[0], body[1]]);
                    let mut sn = [0u8; 8];
                    sn.copy_from_slice(&body[2..10]);
                    if let Some(ont) = bus.onts.iter_mut().find(|o| o.serial == sn) {
                        ont.assigned_onu_id = Some(assigned);
                    }
                }
                ploam::DS_RANGING_TIME => {
                    let eqd = u32::from_be_bytes([body[1], body[2], body[3], body[4]]);
                    if let Some(ont) = bus
                        .onts
                        .iter_mut()
                        .find(|o| o.assigned_onu_id == Some(*onu_id))
                    {
                        ont.eqd_received = Some(eqd);
                        ont.registered = true;
                    }
                }
                ploam::DS_ASSIGN_ALLOC_ID => {
                    let alloc_id = u16::from_be_bytes([body[0], body[1]]);
                    if let Some(ont) = bus
                        .onts
                        .iter_mut()
                        .find(|o| o.assigned_onu_id == Some(*onu_id))
                    {
                        ont.assigned_alloc_ids.push(alloc_id);
                    }
                }
                _ => {}
            },
            ControlMsg::EponMpcp {
                opcode,
                timestamp,
                llid,
                payload,
            } => match *opcode {
                epon_proto::MPCP_GATE if *llid == epon_proto::LLID_DISCOVERY_BROADCAST => {
                    let mut replies = Vec::new();
                    for ont in &bus.onts {
                        if ont.assigned_onu_id.is_none() {
                            let mut p = Vec::with_capacity(10);
                            p.extend_from_slice(&ont.epon_mac);
                            p.extend_from_slice(&ont.serial[0..4]);
                            replies.push((
                                ControlMsg::EponMpcp {
                                    opcode: epon_proto::MPCP_REGISTER_REQ,
                                    timestamp: *timestamp,
                                    llid: 0,
                                    payload: p,
                                },
                                RangingMeta {
                                    rtt_bits: ont.rtt_bits,
                                    eqd: 0,
                                    onu_id: None,
                                    raw_status: 0,
                                },
                            ));
                        }
                    }
                    for r in replies {
                        bus.upstream_queue.push_back(r);
                    }
                }
                epon_proto::MPCP_REGISTER => {
                    if payload.len() >= 8 {
                        let assigned = u16::from_be_bytes([payload[0], payload[1]]);
                        let mut mac = [0u8; 6];
                        mac.copy_from_slice(&payload[2..8]);
                        let mut ack_event = None;
                        if let Some(ont) = bus.onts.iter_mut().find(|o| o.epon_mac == mac) {
                            ont.assigned_onu_id = Some(assigned);
                            ont.registered = true;
                            ack_event = Some((
                                ControlMsg::EponMpcp {
                                    opcode: epon_proto::MPCP_REGISTER_ACK,
                                    timestamp: timestamp.wrapping_add(32),
                                    llid: assigned,
                                    payload: vec![0x01],
                                },
                                RangingMeta {
                                    rtt_bits: ont.rtt_bits,
                                    eqd: 0,
                                    onu_id: Some(assigned),
                                    raw_status: 0,
                                },
                            ));
                        }
                        if let Some(ev) = ack_event {
                            bus.upstream_queue.push_back(ev);
                        }
                    }
                }
                _ => {}
            },
            ControlMsg::EponCtcOam {
                llid,
                ext_opcode,
                payload,
                ..
            } => {
                let mut reply = None;
                if let Some(ont) = bus
                    .onts
                    .iter_mut()
                    .find(|o| o.assigned_onu_id == Some(*llid))
                {
                    match *ext_opcode {
                        epon_proto::CTC_EXT_SET_REQ if payload.len() >= 4 => {
                            let branch = payload[0];
                            let leaf = u16::from_be_bytes([payload[1], payload[2]]);
                            if branch == epon_proto::CTC_BRANCH_EXT
                                && leaf == epon_proto::CTC_LEAF_VLAN_MODE
                            {
                                ont.state.ctc_vlan_mode_payload = Some(payload[3..].to_vec());
                            } else if branch == epon_proto::CTC_BRANCH_STD
                                && leaf == epon_proto::CTC_LEAF_UNI_ADMIN
                            {
                                ont.state.ctc_uni_unlocked = payload.get(4) == Some(&1);
                            } else if branch == epon_proto::CTC_BRANCH_EXT
                                && leaf == epon_proto::CTC_LEAF_PORT_ISOLATE
                            {
                                ont.state.ctc_port_isolated = payload.get(4) == Some(&1);
                            }
                            reply = Some(ControlMsg::EponCtcOam {
                                llid: *llid,
                                flags: 0x0050,
                                ext_opcode: epon_proto::CTC_EXT_SET_RESP,
                                payload: vec![branch, payload[1], payload[2], 0x80],
                            });
                        }
                        epon_proto::CTC_EXT_GET_REQ if payload.len() >= 3 => {
                            let branch = payload[0];
                            let leaf = u16::from_be_bytes([payload[1], payload[2]]);
                            if branch == epon_proto::CTC_BRANCH_EXT
                                && leaf == epon_proto::CTC_LEAF_OPTICAL_DDM
                            {
                                reply = Some(ControlMsg::EponCtcOam {
                                    llid: *llid,
                                    flags: 0x0050,
                                    ext_opcode: epon_proto::CTC_EXT_GET_RESP,
                                    payload: ont.build_epon_ctc_ddm_payload(),
                                });
                            }
                        }
                        _ => {}
                    }
                }
                if let Some(msg) = reply {
                    bus.upstream_queue.push_back((
                        msg,
                        RangingMeta {
                            rtt_bits: 0,
                            eqd: 0,
                            onu_id: Some(*llid),
                            raw_status: 0,
                        },
                    ));
                }
            }
        }
        Ok(())
    }

    fn poll_control(&self, _pon: u8) -> Result<Option<(ControlMsg, RangingMeta)>> {
        let mut bus = self
            .bus
            .lock()
            .map_err(|_| OltError::Bus("仿真总线锁异常".to_string()))?;
        Ok(bus.upstream_queue.pop_front())
    }

    fn open_discovery_window(&self, pon: u8, target_alloc: Option<u16>) -> Result<()> {
        let mut bus = self
            .bus
            .lock()
            .map_err(|_| OltError::Bus("仿真总线锁异常".to_string()))?;
        bus.discovery_windows_opened.push(target_alloc);
        if !bus.laser_on {
            return Ok(());
        }

        let family = bus.family;
        if family.is_gpon() {
            if !bus.link_initialized || !bus.framing_enabled {
                return Ok(());
            }
            let Some(link) = &mut bus.gpon else { return Ok(()) };
            if !link.open(pon, target_alloc)? {
                return Ok(());
            }
        }
        let mut responses = Vec::new();
        match (family, target_alloc) {
            (PonFamily::Gpon | PonFamily::GponSym, None) => {
                for ont in &mut bus.onts {
                    if ont.assigned_onu_id.is_none() {
                        ont.gpon_sn_sent = true;
                        let mut data = [0u8; 10];
                        data[0..8].copy_from_slice(&ont.serial);
                        responses.push((
                            ControlMsg::GponPloam {
                                onu_id: ploam::GPON_ONU_BROADCAST,
                                msg_id: ploam::US_SERIAL_NUMBER_ONU,
                                data,
                            },
                            RangingMeta {
                                rtt_bits: ont.rtt_bits,
                                eqd: 0,
                                onu_id: None,
                                raw_status: 0,
                            },
                        ));
                    }
                }
            }
            (PonFamily::Gpon | PonFamily::GponSym, Some(target_onu)) => {
                for ont in &mut bus.onts {
                    if ont.gpon_sn_sent && ont.assigned_onu_id == Some(target_onu) && !ont.registered {
                        ont.gpon_ranging_sent = true;
                        let mut data = [0u8; 10];
                        data[0..8].copy_from_slice(&ont.serial);
                        let eqd = MockFiberBus::compute_mock_eqd(family, ont.rtt_bits);
                        responses.push((
                            ControlMsg::GponPloam {
                                onu_id: target_onu as u8,
                                msg_id: ploam::US_SERIAL_NUMBER_ONU,
                                data,
                            },
                            RangingMeta {
                                rtt_bits: ont.rtt_bits,
                                eqd,
                                onu_id: Some(target_onu),
                                raw_status: 0x0100, // rangingaccess=1
                            },
                        ));
                    }
                }
            }
            (PonFamily::XgPon | PonFamily::XgsPon, None) => {
                for ont in &bus.onts {
                    if ont.assigned_onu_id.is_none() {
                        let mut body = [0u8; 36];
                        body[0..8].copy_from_slice(&ont.serial);
                        responses.push((
                            ControlMsg::XgponPloam {
                                onu_id: ploam::XGPON_ONU_BROADCAST,
                                msg_type: ploam::US_SERIAL_NUMBER_ONU,
                                seq_no: 1,
                                body,
                                mic: [0u8; 8],
                            },
                            RangingMeta {
                                rtt_bits: ont.rtt_bits,
                                eqd: 0,
                                onu_id: None,
                                raw_status: 0,
                            },
                        ));
                    }
                }
            }
            (PonFamily::XgPon | PonFamily::XgsPon, Some(target_onu)) => {
                for ont in &bus.onts {
                    if ont.assigned_onu_id == Some(target_onu) {
                        let mut body = [0u8; 36];
                        body[0..8].copy_from_slice(&ont.serial);
                        let eqd = MockFiberBus::compute_mock_eqd(family, ont.rtt_bits);
                        responses.push((
                            ControlMsg::XgponPloam {
                                onu_id: target_onu,
                                msg_type: ploam::US_SERIAL_NUMBER_ONU,
                                seq_no: 2,
                                body,
                                mic: [0u8; 8],
                            },
                            RangingMeta {
                                rtt_bits: ont.rtt_bits,
                                eqd,
                                onu_id: Some(target_onu),
                                raw_status: 0x0100,
                            },
                        ));
                    }
                }
            }
            (PonFamily::Epon1G | PonFamily::Epon10G, _) => {
                // EPON 发现由 MPCP Discovery GATE 触发
            }
        }

        for r in responses {
            bus.upstream_queue.push_back(r);
        }
        Ok(())
    }

    fn program_bwmap(&self, pon: u8, grants: &[GrantEntry]) -> Result<()> {
        let mut bus = self
            .bus
            .lock()
            .map_err(|_| OltError::Bus("仿真总线锁异常".to_string()))?;
        if let Some(link) = &bus.gpon {
            link.hal.program_bwmap(pon, grants)?;
        }
        bus.last_bwmap = grants.to_vec();
        Ok(())
    }

    fn bind_alloc(&self, _pon: u8, alloc_id: u16, onu_id: u16, enable: bool) -> Result<()> {
        let mut bus = self
            .bus
            .lock()
            .map_err(|_| OltError::Bus("仿真总线锁异常".to_string()))?;
        if enable {
            bus.alloc_bindings.insert(alloc_id, onu_id);
        } else {
            bus.alloc_bindings.remove(&alloc_id);
        }
        Ok(())
    }

    fn bind_gem_ds(&self, _pon: u8, gem_id: u16, onu_id: u16, aes_en: bool) -> Result<()> {
        let mut bus = self
            .bus
            .lock()
            .map_err(|_| OltError::Bus("仿真总线锁异常".to_string()))?;
        bus.gem_ds_bindings.insert(gem_id, (onu_id, aes_en));
        Ok(())
    }

    fn unbind_gem_ds(&self, _pon: u8, gem_id: u16) -> Result<()> {
        self.bus
            .lock()
            .map_err(|_| OltError::Bus("仿真总线锁异常".to_string()))?
            .gem_ds_bindings
            .remove(&gem_id);
        Ok(())
    }

    fn bind_gem_route(&self, _pon: u8, gem_id: u16, route: GemRoute) -> Result<()> {
        let mut bus = self
            .bus
            .lock()
            .map_err(|_| OltError::Bus("仿真总线锁异常".to_string()))?;
        bus.gem_routes.insert(gem_id, route);
        Ok(())
    }
}

/// 实现 `OmciTransport` 的 `0x0701` 仿真传输层（真实走完整 64B `0x0701` 封装与解封装校验）。
#[derive(Clone)]
pub struct MockOmciTransport {
    bus: Arc<Mutex<MockFiberBus>>,
    #[cfg(test)]
    check_gates: Option<Arc<crate::policy::MemoryFttrSysfs>>,
}

impl MockOmciTransport {
    pub fn new(bus: Arc<Mutex<MockFiberBus>>) -> Self {
        Self {
            bus,
            #[cfg(test)]
            check_gates: None,
        }
    }

    #[cfg(test)]
    fn assert_management_only(&self, bus: &MockFiberBus, onu_id: u16) {
        let Some(sysfs) = &self.check_gates else {
            return;
        };
        let alloc = bus.family.default_traffic_alloc_id(onu_id, 1);
        let gem = bus.family.default_traffic_gem_id(onu_id, 1);
        assert_eq!(bus.gem_routes.get(&onu_id), Some(&GemRoute::Omci));
        assert_eq!(bus.gem_ds_bindings.get(&onu_id), Some(&(onu_id, false)));
        assert_eq!(bus.alloc_bindings.get(&onu_id), Some(&onu_id));
        assert!(bus
            .last_bwmap
            .iter()
            .any(|g| g.alloc_or_llid == onu_id && g.grant_size > 0));
        assert!(!bus.alloc_bindings.contains_key(&alloc));
        assert!(!bus.gem_ds_bindings.contains_key(&gem));
        assert!(!matches!(bus.gem_routes.get(&gem), Some(GemRoute::EthData)));
        assert!(!bus.last_bwmap.iter().any(|g| g.alloc_or_llid == alloc));
        assert!(!sysfs.gem_list_snapshot().contains(&gem));
    }
}

impl OmciTransport for MockOmciTransport {
    fn exchange(&self, family: PonFamily, onu_id: u16, tx_omci: &[u8]) -> Result<Vec<u8>> {
        // 1. 真实走 ZX279201 `0x0701` 封装逻辑（校验 GPON +60B / XG-PON +64B）
        let wire_tx = encode_miniolt_tx_frame(family, onu_id, tx_omci)?;
        let expected_wire_len = match family {
            PonFamily::Gpon | PonFamily::GponSym if tx_omci.len() == OMCI_BASELINE_LEN => {
                MINIOLT_HEADER_LEN + OMCI_BASELINE_LEN - 4 // 108 字节
            }
            PonFamily::XgPon | PonFamily::XgsPon if tx_omci.len() == OMCI_BASELINE_LEN => {
                MINIOLT_HEADER_LEN + OMCI_BASELINE_LEN // 112 字节
            }
            _ => wire_tx.len(),
        };
        if wire_tx.len() != expected_wire_len {
            return Err(OltError::Protocol(format!(
                "0x0701 发送线长不匹配: 期望 {}, 实际 {}",
                expected_wire_len,
                wire_tx.len()
            )));
        }

        // 2. 解封装检查 EtherType 0x0701 与 ONU-ID
        let (wire_onu_id, wire_payload) = decode_miniolt_rx_frame(&wire_tx)?;
        if wire_onu_id != onu_id {
            return Err(OltError::Protocol("0x0701 帧头 ONU-ID 异常".to_string()));
        }

        // GPON 剥离的 4B CRC 由硬件重算，仿真侧无需校验被剥离尾；XG-PON 保留完整 48B 校验
        let verify_tx_crc = matches!(family, PonFamily::XgPon | PonFamily::XgsPon);
        let req = OmciMessage::decode(&wire_payload, verify_tx_crc)?;

        let mut bus = self
            .bus
            .lock()
            .map_err(|_| OltError::Bus("仿真总线锁异常".to_string()))?;
        bus.omci_wire_tx_lengths.push(wire_tx.len());

        // 核实硬件三表已为该 ONU 放通 OMCI GEM 路由
        if !matches!(bus.gem_routes.get(&onu_id), Some(GemRoute::Omci)) {
            return Err(OltError::Protocol(format!(
                "ONU {} 的 OMCI GEM 路由尚未在硬件表中放通为 Omci",
                onu_id
            )));
        }

        let target = MockOnt::auth_target(&req);
        #[cfg(test)]
        if target.is_some() {
            self.assert_management_only(&bus, onu_id);
        }
        let ont = bus
            .onts
            .iter_mut()
            .find(|o| o.assigned_onu_id == Some(onu_id))
            .ok_or_else(|| OltError::Timeout(format!("ONU {} 未响应 OMCI", onu_id)))?;

        let fault = target.and_then(|attr| {
            ont.auth_requests.push(attr);
            ont.auth_fault
                .and_then(|(me, mask, f)| (attr == (me, mask)).then_some(f))
        });
        let (mut resp, notif) = match fault {
            Some(MockAuthFault::Timeout) => return Err(OltError::Timeout("模拟 OMCI 超时".into())),
            Some(f @ (MockAuthFault::Unsupported | MockAuthFault::Error)) => {
                let result = if f == MockAuthFault::Unsupported {
                    OmciResult::NotSupported
                } else {
                    OmciResult::ProcessingError
                };
                (
                    OmciMessage::new_response(
                        req.tci,
                        req.msg_type,
                        req.format,
                        req.me_class,
                        req.me_instance,
                        vec![result as u8],
                    ),
                    None,
                )
            }
            _ => ont.handle_omci(&req),
        };
        if fault == Some(MockAuthFault::WrongTci) {
            resp.tci ^= 1;
        }
        let mut resp_bytes = resp.encode()?;
        if fault == Some(MockAuthFault::Malformed) {
            resp_bytes.truncate(43);
        }
        if let Some(n) = notif {
            let n_bytes = n.encode()?;
            bus.omci_notifications.push_back((onu_id, n_bytes));
        }

        // 3. 封装回上行 0x0701 线帧再解封装返回，完整验证 RX 路径
        let reply_id = if fault == Some(MockAuthFault::WrongOnu) {
            onu_id ^ 1
        } else {
            onu_id
        };
        let wire_rx = encode_miniolt_rx_frame(reply_id, &resp_bytes)?;
        let (rx_onu, rx_payload) = decode_miniolt_rx_frame(&wire_rx)?;
        if rx_onu != onu_id {
            return Err(OltError::Protocol("0x0701 回程 ONU-ID 不一致".to_string()));
        }
        Ok(rx_payload)
    }

    fn poll_notification(&self) -> Result<Option<(u16, Vec<u8>)>> {
        let mut bus = self
            .bus
            .lock()
            .map_err(|_| OltError::Bus("仿真总线锁异常".to_string()))?;
        Ok(bus.omci_notifications.pop_front())
    }
}

/// 便捷构造一套四品牌混插测试环境（华为 `HWTC` / 中兴 `ZTEG` / 烽火 `FHTT` / 贝尔诺基亚 `ALCL`）。
pub fn build_four_vendor_onts() -> Vec<MockOnt> {
    vec![
        MockOnt::huawei_hwtc(),
        MockOnt::zte_zteg(),
        MockOnt::fiberhome_fhtt(),
        MockOnt::nokia_alcl(),
    ]
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use crate::bus::{InMemoryBus, LaserSafetyGuard, MockUx3326I2c};
    use crate::daemon::OltEngine;
    use crate::hal::OnuState;
    use crate::ux3326::{
        Ux3326Calibration, Ux3326Transceiver, UX3326S_CNT_PAGE81, UX3326S_CNT_PAGE82,
        UX3326S_CNT_PAGE83, UX3326S_CNT_PAGE84, UX3326S_CNT_PAGE85, UX3326S_LEN_LOWER_A2,
        UX3326S_LEN_PAGE80, UX3326S_REG_CALIB_COEFF_START,
    };
    use crate::omci::{
        omci_crc32, OmciFormat, UniKind, OMCI_ETHERTYPE, OMCI_FRAME_DA, OMCI_FRAME_SA,
        OMCI_INNER_TYPE,
    };
    use crate::policy::{
        AlarmKind, AlarmSeverity, FttrSysfsBackend, MemoryFttrSysfs, MonitoringPolicy,
        OpticalHealthLevel, PolicyConfig,
    };

    /// 共享可检查的内存 sysfs 包装器，便于单测直接观测 `fttr_client_isolate` 与 `fttr_gem_list`。
    struct SharedMemorySysfs(Arc<MemoryFttrSysfs>);

    impl FttrSysfsBackend for SharedMemorySysfs {
        fn set_client_isolate(&self, enabled: bool) -> Result<()> {
            self.0.set_client_isolate(enabled)
        }
        fn get_client_isolate(&self) -> Result<bool> {
            self.0.get_client_isolate()
        }
        fn read_isolate_drops(&self) -> Result<u64> {
            self.0.read_isolate_drops()
        }
        fn sync_gem_list(&self, gems: &[u16]) -> Result<()> {
            self.0.sync_gem_list(gems)
        }
    }

    fn make_mock_v2_cal() -> Ux3326Calibration {
        let mut lower_a2 = [0x19u8; UX3326S_LEN_LOWER_A2];
        lower_a2[UX3326S_REG_CALIB_COEFF_START as usize] = 0x5a;
        lower_a2[UX3326S_REG_CALIB_COEFF_START as usize + 39] = 0xa5;
        let mut page80 = [0x24u8; UX3326S_LEN_PAGE80];
        page80[0x10] = 0x40;
        let p81 = [0x155u16; UX3326S_CNT_PAGE81];
        let p82 = [0x2aau16; UX3326S_CNT_PAGE82];
        let p83 = [0x099u16; UX3326S_CNT_PAGE83];
        let p84 = [0x301u16; UX3326S_CNT_PAGE84];
        let p85 = [0x15u8; UX3326S_CNT_PAGE85];
        let blob =
            Ux3326Calibration::build_5744_blob(&lower_a2, &page80, &p81, &p82, &p83, &p84, &p85);
        Ux3326Calibration::parse_5744(&blob).unwrap()
    }

    pub(crate) fn make_engine(
        family: PonFamily,
        onts: Vec<MockOnt>,
        cfg: PolicyConfig,
    ) -> (OltEngine, Arc<Mutex<MockFiberBus>>, Arc<MemoryFttrSysfs>) {
        let bus = MockFiberBus::new(family, onts);
        let hal = Box::new(MockOltHal::new(Arc::clone(&bus)));
        let sysfs = Arc::new(MemoryFttrSysfs::new());
        let omci_tx = Box::new(MockOmciTransport {
            bus: Arc::clone(&bus),
            check_gates: Some(Arc::clone(&sysfs)),
        });
        let policy = MonitoringPolicy::new(cfg, Box::new(SharedMemorySysfs(Arc::clone(&sysfs))));

        let spi = Arc::new(InMemoryBus::new_zx279201());
        let i2c = Arc::new(MockUx3326I2c::with_gpio6_bus(spi.clone()));
        i2c.seed_ddm_6d([0x28, 0x80, 0x80, 0xe8, 0x18, 0x6a, 0x4e, 0x20, 0x00, 0x64]);
        let guard = LaserSafetyGuard::arm(spi.clone(), 0, None, None).unwrap();
        let xcvr = Ux3326Transceiver::new(i2c, Some(make_mock_v2_cal())).with_sleep_enabled(false);
        spi.set_laser_allowed(true);

        let engine = OltEngine::new(0, hal, omci_tx, policy)
            .with_ux3326(xcvr, Some(spi))
            .with_safety_guard(guard);
        (engine, bus, sysfs)
    }

    #[test]
    fn loid_baseline_layout_and_fixed_width_round_trip() {
        for (me, class, id_mask, pw_mask, status_mask) in [
            (LoidMe::Ctc65530, 0xfffa, 0x4000, 0x2000, 0x1000),
            (LoidMe::Itu256, 0x0100, 0x0040, 0x0020, 0x0010),
        ] {
            assert_eq!(me.class_id(), class);
            let mut ont =
                MockOnt::zte_zteg().with_loid(me, b"0012345678901234567890 !", b"ABCd1234! ~?");
            ont.assigned_onu_id = Some(7);
            let family = PonFamily::Gpon;
            let bus = MockFiberBus::new(family, vec![ont]);
            bus.lock().unwrap().gem_routes.insert(7, GemRoute::Omci);
            let transport = MockOmciTransport::new(bus.clone());
            let master = crate::omci::OmciMaster::new();
            assert_eq!(
                master.get_loid(&transport, family, 7, me).unwrap(),
                Some(*b"0012345678901234567890 !")
            );
            let pw = master.get_loid_password(&transport, family, 7, me).unwrap();
            assert!(pw.matches(b"ABCd1234! ~?"));
            assert!(!pw.matches(b"ABCd1234! ~!"));
            assert_eq!(format!("{pw:?}"), "[redacted]");
            for status in 0..=4 {
                master
                    .set_loid_auth_status(&transport, family, 7, me, status)
                    .unwrap();
                assert_eq!(bus.lock().unwrap().onts[0].auth_status, Some((me, status)));
            }
            let shared = bus.lock().unwrap();
            let ont = &shared.onts[0];
            assert_eq!(&ont.auth_requests[..2], &[(me, id_mask), (me, pw_mask)]);
            assert_eq!(&ont.auth_requests[2..], &[(me, status_mask); 5]);
            assert_eq!(shared.omci_wire_tx_lengths, vec![108; 7]);
            let raw_pw = format!("{:?}", b"ABCd1234! ~?");
            assert!(!format!("{ont:?}").contains(&raw_pw));
            let msg = OmciMessage::new_response(
                3,
                OmciMsgType::Get,
                OmciFormat::Baseline,
                class,
                0,
                b"ABCd1234! ~?".to_vec(),
            );
            assert!(!format!("{msg:?}").contains(&raw_pw));
        }
    }

    #[test]
    fn loid_mock_distinguishes_no_support_from_transport_faults() {
        let me = LoidMe::Ctc65530;
        let mut ont = MockOnt::zte_zteg().with_loid(me, b"short", b"test");
        ont.assigned_onu_id = Some(7);
        let family = PonFamily::Gpon;
        let bus = MockFiberBus::new(family, vec![ont]);
        bus.lock().unwrap().gem_routes.insert(7, GemRoute::Omci);
        let transport = MockOmciTransport::new(bus.clone());
        let master = crate::omci::OmciMaster::new();
        let get = |me| master.get_loid(&transport, family, 7, me);
        let mut expected = [0; 24];
        expected[..5].copy_from_slice(b"short");
        assert_eq!(get(me).unwrap(), Some(expected));
        let pw = master.get_loid_password(&transport, family, 7, me).unwrap();
        assert!(pw.matches(b"test\0\0\0\0\0\0\0\0"));
        assert_eq!(get(LoidMe::Itu256).unwrap(), None);
        let inject = |fault| bus.lock().unwrap().onts[0].auth_fault = Some((me, 0x4000, fault));
        inject(MockAuthFault::Unsupported);
        assert_eq!(get(me).unwrap(), None);
        for fault in [
            MockAuthFault::Timeout,
            MockAuthFault::WrongTci,
            MockAuthFault::WrongOnu,
            MockAuthFault::Malformed,
            MockAuthFault::Error,
        ] {
            inject(fault);
            assert!(get(me).is_err());
        }
    }

    #[test]
    fn test_omci_crc32_and_0701_wire_framing() {
        // 标准 ITU-T I.363.5 / G.988 CRC-32 (0x04C11DB7, MSB-first, init/xor 0xFFFFFFFF)
        assert_eq!(omci_crc32(b"123456789"), 0xFC89_1918);

        // Baseline 48B 编解码与篡改校验
        let msg = OmciMessage::new_request(
            0x0042,
            OmciMsgType::MibReset,
            OmciFormat::Baseline,
            me_class::ONU_DATA,
            0x0000,
            Vec::new(),
        );
        let raw = msg.encode().expect("Baseline OMCI 编码失败");
        assert_eq!(raw.len(), 48);
        assert_eq!(&raw[40..44], &[0x00, 0x00, 0x00, 0x28]);
        let decoded = OmciMessage::decode(&raw, true).expect("Baseline OMCI 解码失败");
        assert_eq!(decoded.tci, 0x0042);
        assert_eq!(decoded.msg_type, OmciMsgType::MibReset);

        let mut corrupted = raw.clone();
        corrupted[10] ^= 0xFF;
        assert!(OmciMessage::decode(&corrupted, true).is_err());

        // GPON 0x0701: 64B header + 44B payload (剥离4B由硬件重算CRC) = 108B
        let gpon_wire = encode_miniolt_tx_frame(PonFamily::Gpon, 7, &raw).unwrap();
        assert_eq!(gpon_wire.len(), 108);
        assert_eq!(&gpon_wire[0..6], &OMCI_FRAME_DA);
        assert_eq!(&gpon_wire[6..12], &OMCI_FRAME_SA);
        assert_eq!(&gpon_wire[12..14], &OMCI_ETHERTYPE.to_be_bytes());
        assert_eq!(&gpon_wire[14..16], &7u16.to_be_bytes());
        assert_eq!(&gpon_wire[16..18], &OMCI_INNER_TYPE.to_be_bytes());
        assert!(gpon_wire[18..64].iter().all(|&b| b == 0));

        // XG-PON / XGS-PON 0x0701: 64B header + 48B full frame = 112B
        let xg_wire = encode_miniolt_tx_frame(PonFamily::XgPon, 19, &raw).unwrap();
        assert_eq!(xg_wire.len(), 112);
        let (rx_onu, rx_omci) = decode_miniolt_rx_frame(&xg_wire).unwrap();
        assert_eq!(rx_onu, 19);
        assert_eq!(rx_omci, raw);

        // Extended OMCI 编解码校验
        let ext = OmciMessage::new_request(
            0x0101,
            OmciMsgType::Set,
            OmciFormat::Extended,
            me_class::EXT_VLAN_TAGGING_OP_CONFIG_DATA,
            0x0200,
            vec![0x04, 0x00, 0xF8, 0x00, 0x00, 0x00],
        );
        let ext_raw = ext.encode().unwrap();
        let ext_dec = OmciMessage::decode(&ext_raw, true).unwrap();
        assert_eq!(ext_dec.format, OmciFormat::Extended);
        assert_eq!(ext_dec.contents, ext.contents);
    }

    #[test]
    fn sn_and_ranging_crc_vectors_and_valid_crc_wrong_fields() {
        let grant = [0x0f, 0xe4, 0, 0x37, 0x79, 0x37, 0x85, 0x6a];
        let ranging = [0x00, 0x14, 0, 0x37, 0x79, 0x37, 0x85, 0xac];
        assert!(MockGponLink::accepts_gtc_grant(&grant, 254));
        assert!(MockGponLink::accepts_gtc_grant(&ranging, 1));
        for bit in 0..56 {
            let mut bad = grant;
            bad[bit / 8] ^= 1 << (bit % 8);
            bad[7] = gtc_crc8(&bad[..7]);
            assert!(!MockGponLink::accepts_gtc_grant(&bad, 254));
        }
    }

    #[test]
    fn mock_gpon_requires_overhead_then_grant_not_mask_or_stale_fifo() {
        use crate::gpon::{msg_extended_burst_length, msg_upstream_overhead, send_discovery_overhead};
        let bus = MockFiberBus::new(PonFamily::Gpon, vec![MockOnt::zte_zteg()]);
        let hal = MockOltHal::new(bus);
        hal.init_link(0).unwrap();
        hal.set_tx_enable(0, true, true).unwrap();
        let reply = || {
            hal.open_discovery_window(0, None).unwrap();
            hal.poll_control(0).unwrap().is_some()
        };
        let assign = crate::gpon::msg_assign_onu_id(7, crate::hal::OnuSerial(MockOnt::zte_zteg().serial));
        hal.send_control(0, &assign, 3).unwrap();
        hal.open_discovery_window(0, Some(7)).unwrap();
        assert!(hal.poll_control(0).unwrap().is_none());
        assert!(hal.bus.lock().unwrap().onts[0].assigned_onu_id.is_none());
        let mask = ControlMsg::GponPloam {
            onu_id: 255,
            msg_id: 2,
            data: [0; 10],
        };
        hal.send_control(0, &mask, 3).unwrap();
        assert!(!reply());
        let oh = msg_upstream_overhead(32, 0, 0, 0xaa);
        let ebl = msg_extended_burst_length(119, 17);
        for i in 0..10 {
            let mut bad = oh.clone();
            if let ControlMsg::GponPloam { data, .. } = &mut bad {
                data[i] ^= 1;
            }
            hal.send_control(0, &bad, 3).unwrap();
            hal.send_control(0, &ebl, 3).unwrap();
            assert!(!reply(), "overhead data[{i}]");
        }
        hal.send_control(0, &oh, 1).unwrap();
        hal.send_control(0, &ebl, 3).unwrap();
        assert!(!reply());
        hal.send_control(0, &oh, 3).unwrap();
        hal.send_control(0, &msg_extended_burst_length(40, 32), 3)
            .unwrap();
        assert!(!reply());
        send_discovery_overhead(&hal, 0).unwrap();
        hal.send_control(0, &mask, 3).unwrap(); // ignored rather than required
        assert!(reply());
        assert!(!reply());
        send_discovery_overhead(&hal, 0).unwrap();
        assert!(reply());
    }

    #[test]
    fn mock_gpon_rejects_inactive_dba_bad_rx_wrong_bank_rate_and_crc() {
        use crate::gpon::send_discovery_overhead;
        for family in [PonFamily::Gpon, PonFamily::GponSym] {
            let bus = MockFiberBus::new(family, vec![MockOnt::zte_zteg()]);
            let hal = MockOltHal::new(bus.clone());
            hal.init_link(0).unwrap();
            hal.set_tx_enable(0, true, true).unwrap();
            let spi = bus.lock().unwrap().gpon.as_ref().unwrap().spi.clone();
            let reply = || {
                send_discovery_overhead(&hal, 0).unwrap();
                hal.open_discovery_window(0, None).unwrap();
                hal.poll_control(0).unwrap().is_some()
            };
            assert!(reply());
            let wrong_gurx_pon_201 = if family == PonFamily::GponSym {
                0x07f9_07ff
            } else {
                0x07fd_07ff
            };
            for (addr, wrong) in [
                (0x030251, wrong_gurx_pon_201),
                (0x030223, 0x2fab_5982),
                (0x030221, 0x10ee),
                (0x030224, 0x2f29_ffff),
                (0x030a44, 0x10000),
                (0x030a45, 0),
                (0x030ac3, 0x4bf04),
                (0x030ac9, 0x100000),
                (0x060054, 0x0020_0100),
            ] {
                let old = spi.peek_reg(addr);
                spi.seed_reg(addr, wrong);
                assert!(!reply(), "{family:?}: {addr:#x}");
                spi.seed_reg(addr, old);
            }
            if family == PonFamily::Gpon {
                bus.lock().unwrap().gpon.as_mut().unwrap().corrupt_crc = true;
                assert!(!reply());
                bus.lock().unwrap().gpon.as_mut().unwrap().corrupt_crc = false;
            }
            let grant = spi.peek_indir(IndirBase::GponTdba, 0, 3, 2).unwrap();
            spi.seed_indir(IndirBase::GponTdba, 0, 1, 2, grant.clone());
            for bad in [
                vec![0, 0],
                vec![grant[0] ^ 4, grant[1]],
                vec![grant[0], grant[1] + 1],
            ] {
                spi.seed_indir(IndirBase::GponTdba, 0, 3, 2, bad);
                assert!(!bus.lock().unwrap().gpon.as_ref().unwrap().valid_window(0, None));
            }
            assert!(reply());
        }
    }

    #[test]
    fn test_gpon_four_vendors_zero_whitelist_e2e() {
        let (mut engine, bus, sysfs) = make_engine(
            PonFamily::Gpon,
            build_four_vendor_onts(),
            PolicyConfig::transparent(),
        );

        engine.start(true).unwrap();
        engine.trigger_discovery().unwrap();

        // 驱动发现 -> 测距 -> 三表放通 -> G.988 OMCI 自动建链
        let s1 = engine.tick(10).unwrap();
        let s2 = engine.tick(11).unwrap();
        assert_eq!(s1.newly_discovered.len() + s2.newly_discovered.len(), 4);
        assert_eq!(engine.onus().len(), 4);

        // 所有 4 家品牌（HWTC / ZTEG / FHTT / ALCL）全部免白名单进入 OmciProvisioned
        let vendors: BTreeSet<String> = engine
            .onus()
            .values()
            .map(|o| o.vendor_oui.clone())
            .collect();
        assert!(vendors.contains("HWTC"));
        assert!(vendors.contains("ZTEG"));
        assert!(vendors.contains("FHTT"));
        assert!(vendors.contains("ALCL"));

        for onu in engine.onus().values() {
            assert!(
                matches!(onu.state, OnuState::OmciProvisioned),
                "品牌 {} 未完成 OMCI 下发: {:?}",
                onu.vendor_oui,
                onu.state
            );
            assert!(onu.eqd > 0);
            assert!(engine.policy().optical_state(onu.onu_id).is_some());
        }

        // 逐品牌核验动态发现与真实 ME 建链细节
        let bus_guard = bus.lock().unwrap();
        assert!(bus_guard.omci_wire_tx_lengths.iter().all(|&l| l == 108));

        // 1) 华为 HWTC：4 口 PPTP UNI 0x0101..0x0104 全部桥接并解锁
        let hwtc = bus_guard.ont_by_serial(b"HWTC\x1A\x2B\x3C\x4D").unwrap();
        assert_eq!(hwtc.state.unlocked_pptp_unis, vec![0x0101, 0x0102, 0x0103, 0x0104]);
        assert_eq!(hwtc.state.bound_tconts.get(&0x8000).copied(), Some(256));

        // 2) 中兴 ZTEG：2 口 PPTP UNI 0x0101..0x0102
        let zteg = bus_guard.ont_by_serial(b"ZTEG\x2B\x3C\x4D\x5E").unwrap();
        assert_eq!(zteg.state.unlocked_pptp_unis, vec![0x0101, 0x0102]);
        assert!(!zteg.state.ext_vlan_rules.is_empty());

        // 3) 烽火 FHTT：非标准 T-CONT 0x8001 与槽位 2 UNI 0x0201..0x0202 精准发现并绑定！
        let fhtt = bus_guard.ont_by_serial(b"FHTT\x3C\x4D\x5E\x6F").unwrap();
        assert_eq!(fhtt.state.bound_tconts.get(&0x8001).copied(), Some(258));
        assert!(!fhtt.state.bound_tconts.contains_key(&0x8000));
        assert_eq!(fhtt.state.unlocked_pptp_unis, vec![0x0201, 0x0202]);

        // 4) 贝尔诺基亚 ALCL：混合 VEIP 0x0001 + PPTP 0x0101 均成功桥接与解锁！
        let alcl = bus_guard.ont_by_serial(b"ALCL\x4D\x5E\x6F\x70").unwrap();
        assert_eq!(alcl.state.unlocked_pptp_unis, vec![0x0101]);
        assert_eq!(alcl.state.unlocked_veips, vec![0x0001]);

        // 通用透传模式下内核客户端隔离默认关闭，但 4 个业务 GEM 均已同步至 fttr0
        assert!(!sysfs.is_isolated());
        assert_eq!(sysfs.gem_list_snapshot().len(), 4);
    }

    #[test]
    fn one_unresponsive_onu_does_not_disrupt_established_service() {
        for family in [PonFamily::Gpon, PonFamily::XgsPon] {
            let (mut engine, bus, sysfs) = make_engine(
                family,
                vec![MockOnt::huawei_hwtc()],
                PolicyConfig::transparent(),
            );
            engine.start(true).unwrap();
            engine.trigger_discovery().unwrap();
            assert_eq!(engine.tick(1).unwrap().newly_provisioned, vec![1]);
            let grants = bus.lock().unwrap().last_bwmap.clone();
            let gems = sysfs.gem_list_snapshot();

            // Only the first ONU exists on the simulated fiber. Inject a second
            // serial and its ranging reply; actual OMCI transport will time out.
            let serial = |sn: &[u8; 8], assigned: Option<u16>| {
                let msg = if family.is_gpon() {
                    let mut data = [0; 10];
                    data[..8].copy_from_slice(sn);
                    ControlMsg::GponPloam {
                        onu_id: assigned.unwrap_or(0xff) as u8,
                        msg_id: ploam::US_SERIAL_NUMBER_ONU,
                        data,
                    }
                } else {
                    let mut body = [0; 36];
                    body[..8].copy_from_slice(sn);
                    ControlMsg::XgponPloam {
                        onu_id: assigned.unwrap_or(ploam::XGPON_ONU_BROADCAST),
                        msg_type: ploam::US_SERIAL_NUMBER_ONU,
                        seq_no: 1,
                        body,
                        mic: [0; 8],
                    }
                };
                bus.lock().unwrap().upstream_queue.push_back((msg, RangingMeta::default()));
            };
            serial(b"ZTEG1234", None);
            serial(b"ZTEG1234", Some(2));
            let (summary, _) = engine.ranging_step(2).unwrap();
            assert!(summary.newly_provisioned.is_empty());
            assert_eq!(summary.offline_cleaned, vec![2]);
            assert_eq!(engine.onu(2).unwrap().state, OnuState::Offline);
            let failed = engine.onu(2).unwrap().plan;

            // A third ONU goes silent before its ranging reply. Stop retrying it.
            serial(b"FHTT5678", None);
            engine.ranging_step(3).unwrap();
            assert!(engine.has_ranging_onus());
            assert_eq!(engine.ranging_step(60).unwrap().0.offline_cleaned, vec![3]);
            assert!(!engine.has_ranging_onus());
            assert_eq!(engine.onu(1).unwrap().state, OnuState::OmciProvisioned);
            assert_eq!(engine.online_onu_count(), 1);
            assert!(engine.is_laser_enabled() && !engine.is_faulted());
            assert_eq!(sysfs.gem_list_snapshot(), gems);
            let shared = bus.lock().unwrap();
            assert!(shared.laser_on);
            assert_eq!(shared.last_bwmap, grants);
            assert_eq!(shared.alloc_bindings.get(&1), Some(&1));
            assert!(!shared.alloc_bindings.contains_key(&2));
            assert!(!shared.alloc_bindings.contains_key(&failed.alloc_id));
            assert_eq!(shared.gem_routes[&failed.omci_gem_id], GemRoute::Drop);
            assert_eq!(shared.gem_routes[&failed.traffic_gem_id], GemRoute::Drop);
        }
    }

    #[test]
    fn test_omci_mib_upload_fallback_legacy_ont() {
        let (mut engine, bus, _) = make_engine(
            PonFamily::Gpon,
            vec![MockOnt::legacy_no_mib_upload()],
            PolicyConfig::transparent(),
        );
        engine.start(true).unwrap();
        engine.trigger_discovery().unwrap();
        engine.tick(1).unwrap();
        engine.tick(2).unwrap();

        let onu = engine.onu(1).expect("老旧回退光猫应成功注册为 ONU 1");
        assert!(matches!(onu.state, OnuState::OmciProvisioned));
        assert_eq!(onu.tcont_instance, Some(0x8000));
        // 尽管回退枚举 0x0101..0x0104，应平滑跳过不存在的 0x0103/0x0104 并桥接真实 2 口
        assert_eq!(
            onu.bridged_unis,
            vec![(UniKind::PptpEth, 0x0101), (UniKind::PptpEth, 0x0102)]
        );
        let bus_guard = bus.lock().unwrap();
        let legacy = bus_guard.ont_by_serial(b"BDCM\x55\x66\x77\x88").unwrap();
        assert_eq!(legacy.state.unlocked_pptp_unis, vec![0x0101, 0x0102]);
    }

    #[test]
    fn test_surveillance_isolated_policy_gem_vlan_and_sysfs() {
        let cfg = PolicyConfig::surveillance_with_vlan(2000).unwrap();
        let (mut engine, bus, sysfs) =
            make_engine(PonFamily::Gpon, build_four_vendor_onts(), cfg);

        engine.start(true).unwrap();
        assert!(
            sysfs.is_isolated(),
            "监控隔离模式启动后必须自动开启内核 fttr_client_isolate"
        );

        engine.trigger_discovery().unwrap();
        engine.tick(5).unwrap();
        engine.tick(6).unwrap();

        // 核验每台监控光猫均分配了互不相同的 Alloc-ID、业务 GEM-ID 与隔离 VLAN
        let mut allocs = BTreeSet::new();
        let mut gems = BTreeSet::new();
        let mut vlans = BTreeSet::new();
        for onu in engine.onus().values() {
            assert!(matches!(onu.state, OnuState::OmciProvisioned));
            assert!(allocs.insert(onu.plan.alloc_id));
            assert!(gems.insert(onu.plan.traffic_gem_id));
            let vid = onu.plan.isolated_vlan.expect("应分配独立监控隔离 VLAN");
            assert!(vlans.insert(vid));
            assert!((2001..=2004).contains(&vid));
        }
        assert_eq!(gems.len(), 4);
        assert_eq!(sysfs.gem_list_snapshot().len(), 4);

        // 核验光猫侧关闭本地 LAN 互访 (ME 45 Port bridging = 0) 且限速生效于 BWmap 授权上限
        let bus_guard = bus.lock().unwrap();
        for ont in &bus_guard.onts {
            let &(allow_local, mac_depth) = ont.state.mac_bridges.get(&0x0001).unwrap();
            assert!(!allow_local, "监控隔离模式下必须关闭光猫本地端口互访防环");
            assert_eq!(mac_depth, 16);
            // 核验 ME 171 规则中确实写入了 PVID 打标条目（inner_treat 低 3 位 = 0x04）
            let rules = ont.state.ext_vlan_rules.values().next().unwrap();
            assert!(!rules.is_empty());
            let inner_treat = u32::from_be_bytes([rules[0][12], rules[0][13], rules[0][14], rules[0][15]]);
            assert_eq!(inner_treat & 0x07, 0x04);
        }
        // 50 Mbps 限速 -> 50000 / 64 = 781 字节 < 默认 1024 字节
        assert!(bus_guard
            .last_bwmap
            .iter()
            .filter(|g| g.alloc_or_llid >= 256)
            .all(|g| g.grant_size <= 781));
        drop(bus_guard);

        // 模拟内核拦截了 42 帧摄像头横向广播并测试 CLI `isolate` 切换
        sysfs.set_simulated_drops(42);
        let iso_json = engine.execute_cli(&["isolate", "status"]).unwrap();
        assert!(iso_json.contains("\"客户端横向隔离已启用\":true"));
        assert!(iso_json.contains("\"已拦截横向帧数\":42"));

        engine.execute_cli(&["isolate", "off"]).unwrap();
        assert!(!sysfs.is_isolated());
        engine.execute_cli(&["isolate", "on"]).unwrap();
        assert!(sysfs.is_isolated());
    }

    #[test]
    fn test_optical_degradation_los_and_dying_gasp_alarms() {
        let (mut engine, bus, sysfs) = make_engine(
            PonFamily::Gpon,
            vec![MockOnt::huawei_hwtc(), MockOnt::zte_zteg()],
            PolicyConfig::surveillance_isolated(),
        );
        engine.set_optical_poll_interval(10);
        engine.start(true).unwrap();
        engine.trigger_discovery().unwrap();
        engine.tick(10).unwrap();
        engine.tick(11).unwrap();

        // 找到中兴与华为的 ONU 编号
        let zte_id = engine
            .onus()
            .values()
            .find(|o| o.vendor_oui == "ZTEG")
            .unwrap()
            .onu_id;
        let hw_id = engine
            .onus()
            .values()
            .find(|o| o.vendor_oui == "HWTC")
            .unwrap()
            .onu_id;

        // 初始光功率正常，锁定基线 -19.0 dBm，无活跃告警
        assert!(engine.policy().active_alarms().is_empty());
        let zte_opt = engine.policy().optical_state(zte_id).unwrap();
        assert_eq!(zte_opt.health, OpticalHealthLevel::Healthy);
        assert!((zte_opt.baseline_rx_dbm.unwrap() - (-19.0)).abs() < 0.05);

        // 1) 注入 > 2.5 dB 光衰（-19.0 -> -22.2 dBm，劣化 3.2 dB）
        bus.lock()
            .unwrap()
            .set_ont_rx_power(b"ZTEG\x2B\x3C\x4D\x5E", -22.20);
        let s_warn = engine.tick(30).unwrap();
        assert!(s_warn
            .alarms_raised
            .iter()
            .any(|a| a.onu_id == zte_id
                && a.kind == AlarmKind::OpticalAttenuationDrift
                && a.severity == AlarmSeverity::Warning
                && a.message_zh.contains("光衰劣化预警")));

        // 2) 进一步恶化至低于 -27.0 dBm（-28.5 dBm）-> 触发严重光衰 + 接收光功率过低告警
        bus.lock()
            .unwrap()
            .set_ont_rx_power(b"ZTEG\x2B\x3C\x4D\x5E", -28.50);
        let s_crit = engine.tick(50).unwrap();
        assert!(s_crit
            .alarms_raised
            .iter()
            .any(|a| a.onu_id == zte_id
                && a.kind == AlarmKind::OpticalRxLow
                && a.severity == AlarmSeverity::Critical
                && a.message_zh.contains("接收光功率过低")));
        assert_eq!(
            engine.policy().optical_state(zte_id).unwrap().health,
            OpticalHealthLevel::Critical
        );

        // 3) 华为光猫上报掉电 Dying Gasp -> 告警 + 硬件表自动清理
        bus.lock().unwrap().inject_dying_gasp(hw_id);
        let s_dg = engine.tick(55).unwrap();
        assert!(s_dg.offline_cleaned.contains(&hw_id));
        assert!(s_dg
            .alarms_raised
            .iter()
            .any(|a| a.onu_id == hw_id && a.kind == AlarmKind::PowerDyingGasp));
        assert!(matches!(engine.onu(hw_id).unwrap().state, OnuState::DyingGasp));
        {
            let bg = bus.lock().unwrap();
            let hw_gem = engine.onu(hw_id).unwrap().plan.traffic_gem_id;
            assert_eq!(bg.gem_routes.get(&hw_gem), Some(&GemRoute::Drop));
            assert!(!bg.alloc_bindings.contains_key(&engine.onu(hw_id).unwrap().plan.alloc_id));
        }
        assert_eq!(sysfs.gem_list_snapshot().len(), 1);

        // 4) 中兴光猫发生断纤 LOS -> 告警 + 彻底清理
        bus.lock().unwrap().inject_los(zte_id);
        let s_los = engine.tick(60).unwrap();
        assert!(s_los.offline_cleaned.contains(&zte_id));
        assert!(s_los
            .alarms_raised
            .iter()
            .any(|a| a.onu_id == zte_id && a.kind == AlarmKind::LinkLos));
        assert!(matches!(engine.onu(zte_id).unwrap().state, OnuState::Los));
        assert!(sysfs.gem_list_snapshot().is_empty());

        // 5) 修复光纤后重新接入 -> 自动恢复在线并清除 LOS 告警
        {
            let mut bg = bus.lock().unwrap();
            bg.set_ont_rx_power(b"ZTEG\x2B\x3C\x4D\x5E", -19.10);
            bg.reset_ont_for_rejoin(b"ZTEG\x2B\x3C\x4D\x5E");
        }
        engine.trigger_discovery().unwrap();
        engine.tick(70).unwrap();
        engine.tick(71).unwrap();
        assert!(matches!(
            engine.onu(zte_id).unwrap().state,
            OnuState::OmciProvisioned
        ));
        assert!(!engine
            .policy()
            .active_alarms()
            .iter()
            .any(|a| a.onu_id == zte_id && a.kind == AlarmKind::LinkLos));
    }

    #[test]
    fn test_xgpon_48b_ploam_and_112b_omci_e2e() {
        let (mut engine, bus, sysfs) = make_engine(
            PonFamily::XgsPon,
            vec![MockOnt::huawei_hwtc(), MockOnt::fiberhome_fhtt()],
            PolicyConfig::surveillance_isolated(),
        );

        engine.start(true).unwrap();
        engine.trigger_discovery().unwrap();
        engine.tick(10).unwrap();
        engine.tick(11).unwrap();

        assert_eq!(engine.online_onu_count(), 2);
        for onu in engine.onus().values() {
            assert!(matches!(onu.state, OnuState::OmciProvisioned));
            // XG/XGS-PON 编号规则：alloc_id = 1023 + onu_id (>= 1024)
            assert!(onu.plan.alloc_id >= 1024);
            assert!(onu.plan.traffic_gem_id >= 1024);
        }

        let bg = bus.lock().unwrap();
        // 校验 XG-PON/XGS-PON 发送了 48B PLOAM 且每帧 0x0701 OMCI 精确为 112 字节 (+64B)
        assert!(bg
            .sent_controls
            .iter()
            .any(|(m, _)| matches!(m, ControlMsg::XgponPloam { msg_type: ploam::DS_ASSIGN_ONU_ID, .. })));
        assert!(bg
            .sent_controls
            .iter()
            .any(|(m, _)| matches!(m, ControlMsg::XgponPloam { msg_type: ploam::DS_RANGING_TIME, .. })));
        assert!(!bg.omci_wire_tx_lengths.is_empty());
        assert!(bg.omci_wire_tx_lengths.iter().all(|&len| len == 112));

        // 烽火非标 T-CONT 0x8001 在 XGS-PON 下同样精准绑定
        let fhtt = bg.ont_by_serial(b"FHTT\x3C\x4D\x5E\x6F").unwrap();
        assert!(fhtt.state.bound_tconts.contains_key(&0x8001));
        assert!(sysfs.is_isolated());
        assert_eq!(sysfs.gem_list_snapshot().len(), 2);
    }

    #[test]
    fn test_epon_mpcp_and_ctc_oam_transparent_bridge_e2e() {
        let (mut engine, bus, sysfs) = make_engine(
            PonFamily::Epon10G,
            vec![MockOnt::huawei_hwtc(), MockOnt::zte_zteg()],
            PolicyConfig::surveillance_with_vlan(3000).unwrap(),
        );

        engine.start(true).unwrap();
        engine.trigger_discovery().unwrap();

        // 多轮 tick 驱动 Discovery GATE -> REGISTER_REQ -> REGISTER -> REGISTER_ACK -> CTC OAM
        for t in 1..=5 {
            engine.tick(t).unwrap();
        }

        assert_eq!(engine.online_onu_count(), 2);
        for onu in engine.onus().values() {
            assert!(matches!(onu.state, OnuState::OmciProvisioned));
            assert!(onu.ctc_vlan_applied);
            assert!(engine.policy().optical_state(onu.onu_id).is_some());
            let opt = engine.policy().optical_state(onu.onu_id).unwrap();
            assert!(opt.rx_power_dbm.is_some());
            assert!(opt.temperature_c.is_some());
        }

        {
            let bg = bus.lock().unwrap();
            for ont in &bg.onts {
                assert!(ont.registered);
                assert!(ont.state.ctc_uni_unlocked);
                assert!(ont.state.ctc_port_isolated);
                let vlan_p = ont.state.ctc_vlan_mode_payload.as_ref().unwrap();
                assert_eq!(vlan_p[1], 0x01); // Tag PVID 模式
            }
        }
        assert!(sysfs.is_isolated());
        assert_eq!(sysfs.gem_list_snapshot().len(), 2);

        // 模拟 EPON OAM Dying Gasp
        let target_llid = *engine.onus().keys().next().unwrap();
        bus.lock().unwrap().inject_dying_gasp(target_llid);
        let s = engine.tick(10).unwrap();
        assert!(s.offline_cleaned.contains(&target_llid));
        assert!(matches!(
            engine.onu(target_llid).unwrap().state,
            OnuState::DyingGasp
        ));
    }

    #[test]
    fn test_cli_subcommands_and_clean_chinese_json() {
        let (mut engine, _, sysfs) = make_engine(
            PonFamily::Gpon,
            build_four_vendor_onts(),
            PolicyConfig::transparent(),
        );

        // Offline discover MUST be rejected before engine is started
        assert!(matches!(
            engine.execute_cli(&["discover"]),
            Err(OltError::SafetyInterlock(_))
        ));
        engine.start(true).unwrap();

        let disc = engine.execute_cli(&["discover"]).unwrap();
        assert!(disc.contains("\"操作\":\"触发光猫发现\""));
        engine.tick(2).unwrap();

        let st = engine.execute_cli(&["status"]).unwrap();
        assert!(st.contains("\"制式编码\":\"gpon\""));
        assert!(st.contains("\"免厂商白名单\":true"));
        assert!(st.contains("\"已完成桥接下发数\":4"));

        let onus = engine.execute_cli(&["onus"]).unwrap();
        assert!(onus.contains("\"从光猫列表\":["));
        assert!(onus.contains("HWTC"));
        assert!(onus.contains("FHTT"));
        assert!(onus.contains("ALCL"));

        let mode = engine.execute_cli(&["mode", "xgspon"]).unwrap();
        assert!(mode.contains("\"目标制式编码\":\"xgspon\""));

        let pol = engine
            .execute_cli(&["policy", "surveillance", "--vlan", "2100", "--rate-kbps", "30000"])
            .unwrap();
        assert!(pol.contains("\"业务模式编码\":\"surveillance\""));
        assert!(pol.contains("\"起始隔离VLAN\":2100"));
        assert!(pol.contains("\"单终端上行限速kbps\":30000"));
        assert!(sysfs.is_isolated());

        let alarms = engine.execute_cli(&["alarms", "--all"]).unwrap();
        assert!(alarms.contains("\"告警列表\":["));
        assert!(alarms.contains("\"包含历史已恢复告警\":true"));

        // 确认所有用户可见 JSON 中不含内部补丁号与英文黑话
        for payload in [&disc, &st, &onus, &mode, &pol, &alarms] {
            assert!(!payload.contains("patch 766"));
            assert!(!payload.contains("xpondrv"));
            assert!(!payload.contains("g_fpp_reg_info"));
        }
    }

    #[test]
    fn test_linux_fttr_sysfs_isolate_and_stats_parsing() {
        use crate::policy::{
            parse_fttr_isolate_stats_drops, LinuxFttrSysfs, FTTR_GEM_LIST_ATTR,
            FTTR_ISOLATE_ATTR, FTTR_ISOLATE_STATS_ATTR,
        };
        let unique = format!(
            "zwrt_olt_sysfs_test_{}",
            std::process::id()
        );
        let dir = std::env::temp_dir().join(unique);
        let _ = std::fs::create_dir_all(&dir);

        std::fs::write(dir.join(FTTR_ISOLATE_ATTR), "0\n").unwrap();
        std::fs::write(
            dir.join(FTTR_ISOLATE_STATS_ATTR),
            "enabled=1 tx_drops=18 rx_drops=7 total_drops=25\n",
        )
        .unwrap();

        let sysfs = LinuxFttrSysfs::new(&dir);
        assert!(!sysfs.get_client_isolate().unwrap());
        sysfs.set_client_isolate(true).unwrap();
        assert!(sysfs.get_client_isolate().unwrap());
        assert_eq!(sysfs.read_isolate_drops().unwrap(), 25);

        sysfs.sync_gem_list(&[256, 257, 258, 259]).unwrap();
        let gem_raw = std::fs::read_to_string(dir.join(FTTR_GEM_LIST_ATTR)).unwrap();
        assert_eq!(gem_raw, "256 257 258 259\n");
        assert_eq!(
            parse_fttr_isolate_stats_drops("enabled=1 tx_drops=10 rx_drops=5\n"),
            Some(15)
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
