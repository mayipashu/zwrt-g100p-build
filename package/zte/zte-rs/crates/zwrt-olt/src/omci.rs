// SPDX-License-Identifier: GPL-2.0-only
//! ITU-T G.988 通用 OMCI Master 引擎（纯 Rust 零外部依赖）
//!
//! 职责：
//! 1. 实现 ITU-T G.988 Baseline (48B, Device ID `0x0A`) 与 Extended (Device ID `0x0B`)
//!    OMCI 帧编解码与 ITU-T I.363.5 / G.988 CRC-32 (`0x04C11DB7`) 校验；
//! 2. 实现 ZX279201 `mini-olt` 网卡 `0x0701` 64 字节私有头线格式封装与解封装
//!    （精确遵循 GPON `+60B` 剥离硬件重算 CRC、XG/XGS-PON `+64B` 全长发送规则）；
//! 3. 免白名单自动兼容多品牌老光猫（华为/中兴/烽火/贝尔等）的即插即用透明桥接下发流水线：
//!    - `MIB Reset` (ME 2)
//!    - `MIB Upload` / `MIB Upload Next` 动态发现真实 `T-CONT` (ME 262)、`PPTP Ethernet UNI` (ME 11)、
//!      `VEIP` (ME 329)、`ANI-G` (ME 263) 实例号，失败时安全回退常见默认实例；
//!    - 完整建链：`T-CONT` -> `GAL Ethernet Profile` -> `MAC Bridge Service Profile` ->
//!      `GEM Port Network CTP` -> `GEM Interworking TP` -> `MAC Bridge Port Configuration Data` (ANI/UNI) ->
//!      `Extended VLAN Tagging Operation Configuration Data` (透明透传 / 监控 PVID 打标) ->
//!      解锁 UNI (`admin_state = 0`) -> 查询 `ANI-G` 光功率/偏置/温度诊断。

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU16, Ordering};

use crate::hal::{OltError, PonFamily, Result};

/// `mini-olt` `0x0701` OMCI 私有帧目的 MAC（逆向实测 `00:d0:d0:ff:ff:ff`）。
pub const OMCI_FRAME_DA: [u8; 6] = [0x00, 0xd0, 0xd0, 0xff, 0xff, 0xff];
/// `mini-olt` `0x0701` OMCI 私有帧源 MAC（逆向实测 `00:d0:d0:ff:ff:fe`）。
pub const OMCI_FRAME_SA: [u8; 6] = [0x00, 0xd0, 0xd0, 0xff, 0xff, 0xfe];
/// `mini-olt` OMCI 外层识别 EtherType (`0x0701`)。
pub const OMCI_ETHERTYPE: u16 = 0x0701;
/// `mini-olt` OMCI 内层固定协议字段 (`0x0800`)。
pub const OMCI_INNER_TYPE: u16 = 0x0800;
/// `mini-olt` 私有以太网头总长度（64 字节）。
pub const MINIOLT_HEADER_LEN: usize = 64;
/// 单帧 OMCI 最大载荷长度（对应 `omcfg_0` / 逆向约束 `<= 1984`）。
pub const OMCI_MAX_PAYLOAD_LEN: usize = 1984;

/// Baseline OMCI 帧长度（48 字节）。
pub const OMCI_BASELINE_LEN: usize = 48;
/// Baseline OMCI 载荷有效区长度（32 字节）。
pub const OMCI_BASELINE_CONTENTS_LEN: usize = 32;
/// Baseline OMCI Device Identifier。
pub const OMCI_DEV_ID_BASELINE: u8 = 0x0A;
/// Extended OMCI Device Identifier。
pub const OMCI_DEV_ID_EXTENDED: u8 = 0x0B;
/// Baseline OMCI Trailer（ITU-T G.988 §11.2.6：CPCS-UU=0, CPI=0, Length=40）。
pub const OMCI_BASELINE_TRAILER: [u8; 4] = [0x00, 0x00, 0x00, 0x28];

/// ITU-T G.988 Managed Entity Class 常量。
pub mod me_class {
    pub const ONU_DATA: u16 = 2;
    pub const CARDHOLDER: u16 = 5;
    pub const CIRCUIT_PACK: u16 = 6;
    pub const PPTP_ETHERNET_UNI: u16 = 11;
    pub const MAC_BRIDGE_SERVICE_PROFILE: u16 = 45;
    pub const MAC_BRIDGE_PORT_CONFIG_DATA: u16 = 47;
    pub const VLAN_TAGGING_FILTER_DATA: u16 = 84;
    pub const EXT_VLAN_TAGGING_OP_CONFIG_DATA: u16 = 171;
    pub const ONU_G: u16 = 256;
    pub const ONU2_G: u16 = 257;
    pub const T_CONT: u16 = 262;
    pub const ANI_G: u16 = 263;
    pub const GEM_INTERWORKING_TP: u16 = 266;
    pub const GEM_PORT_NETWORK_CTP: u16 = 268;
    pub const GAL_ETHERNET_PROFILE: u16 = 272;
    pub const VEIP: u16 = 329;
    pub const CTC_LOID: u16 = 65530;
}

/// The two credential MEs have the same field widths but different attribute numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LoidMe {
    Ctc65530,
    Itu256,
}

impl LoidMe {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ctc65530 => "ctc_65530",
            Self::Itu256 => "itu_256",
        }
    }

    pub(crate) const fn class_id(self) -> u16 {
        match self {
            Self::Ctc65530 => me_class::CTC_LOID,
            Self::Itu256 => me_class::ONU_G,
        }
    }

    // LOID, logical password and status are consecutive attributes (2..4 / 10..12).
    pub(crate) const fn loid_mask(self) -> u16 {
        match self {
            Self::Ctc65530 => 0x4000,
            Self::Itu256 => 0x0040,
        }
    }

    pub(crate) const fn password_mask(self) -> u16 {
        self.loid_mask() >> 1
    }

    pub(crate) const fn status_mask(self) -> u16 {
        self.loid_mask() >> 2
    }
}

/// A logical password is compared in place, never displayed or converted to text.
#[derive(Clone)]
pub struct LoidPassword(pub(crate) [u8; 12]);

impl LoidPassword {
    pub fn matches(&self, expected: &[u8; 12]) -> bool {
        self.0
            .iter()
            .zip(expected)
            .fold(0u8, |diff, (a, b)| diff | (a ^ b))
            == 0
    }
}

impl std::fmt::Debug for LoidPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[redacted]")
    }
}

/// ITU-T G.988 OMCI 消息类型（低 5 位 MT）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum OmciMsgType {
    Create = 4,
    Delete = 6,
    Set = 8,
    Get = 9,
    GetAllAlarms = 11,
    GetAllAlarmsNext = 12,
    MibUpload = 13,
    MibUploadNext = 14,
    MibReset = 15,
    Alarm = 16,
    AttributeValueChange = 17,
    Test = 18,
    SynchronizeTime = 24,
    Reboot = 25,
    GetNext = 26,
    TestResult = 27,
}

impl OmciMsgType {
    pub fn from_mt_byte(raw: u8) -> Result<Self> {
        match raw & 0x1F {
            4 => Ok(Self::Create),
            6 => Ok(Self::Delete),
            8 => Ok(Self::Set),
            9 => Ok(Self::Get),
            11 => Ok(Self::GetAllAlarms),
            12 => Ok(Self::GetAllAlarmsNext),
            13 => Ok(Self::MibUpload),
            14 => Ok(Self::MibUploadNext),
            15 => Ok(Self::MibReset),
            16 => Ok(Self::Alarm),
            17 => Ok(Self::AttributeValueChange),
            18 => Ok(Self::Test),
            24 => Ok(Self::SynchronizeTime),
            25 => Ok(Self::Reboot),
            26 => Ok(Self::GetNext),
            27 => Ok(Self::TestResult),
            other => Err(OltError::Protocol(format!(
                "不支持的 OMCI 消息类型编号: {}",
                other
            ))),
        }
    }
}

/// ITU-T G.988 OMCI 响应结果码。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum OmciResult {
    Success = 0,
    ProcessingError = 1,
    NotSupported = 2,
    ParameterError = 3,
    UnknownEntity = 4,
    UnknownInstance = 5,
    DeviceBusy = 6,
    InstanceExists = 7,
    AttrFailedOrUnknown = 9,
}

impl OmciResult {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Success,
            1 => Self::ProcessingError,
            2 => Self::NotSupported,
            3 => Self::ParameterError,
            4 => Self::UnknownEntity,
            5 => Self::UnknownInstance,
            6 => Self::DeviceBusy,
            7 => Self::InstanceExists,
            9 => Self::AttrFailedOrUnknown,
            _ => Self::ProcessingError,
        }
    }

    pub fn is_ok_or_exists(self) -> bool {
        matches!(self, Self::Success | Self::InstanceExists)
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::Success => "成功",
            Self::ProcessingError => "处理错误",
            Self::NotSupported => "光猫不支持该操作",
            Self::ParameterError => "参数错误",
            Self::UnknownEntity => "未知管理实体类",
            Self::UnknownInstance => "未知管理实体实例",
            Self::DeviceBusy => "光猫忙",
            Self::InstanceExists => "管理实体已存在",
            Self::AttrFailedOrUnknown => "部分属性不支持或失败",
        }
    }
}

/// OMCI 报文格式（Baseline 48B 或 Extended）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OmciFormat {
    Baseline,
    Extended,
}

/// 解码/构造后的 OMCI 报文结构。
#[derive(Clone, PartialEq, Eq)]
pub struct OmciMessage {
    pub tci: u16,
    pub msg_type: OmciMsgType,
    pub ar: bool,
    pub ak: bool,
    pub format: OmciFormat,
    pub me_class: u16,
    pub me_instance: u16,
    pub contents: Vec<u8>,
}

// Even a malformed response can contain credentials under the wrong class or mask.
impl std::fmt::Debug for OmciMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OmciMessage")
            .field("tci", &self.tci)
            .field("msg_type", &self.msg_type)
            .field("ar", &self.ar)
            .field("ak", &self.ak)
            .field("format", &self.format)
            .field("me_class", &self.me_class)
            .field("me_instance", &self.me_instance)
            .field("contents_len", &self.contents.len())
            .finish()
    }
}

impl OmciMessage {
    pub fn new_request(
        tci: u16,
        msg_type: OmciMsgType,
        format: OmciFormat,
        me_class: u16,
        me_instance: u16,
        contents: Vec<u8>,
    ) -> Self {
        Self {
            tci,
            msg_type,
            ar: true,
            ak: false,
            format,
            me_class,
            me_instance,
            contents,
        }
    }

    pub fn new_response(
        tci: u16,
        msg_type: OmciMsgType,
        format: OmciFormat,
        me_class: u16,
        me_instance: u16,
        contents: Vec<u8>,
    ) -> Self {
        Self {
            tci,
            msg_type,
            ar: false,
            ak: true,
            format,
            me_class,
            me_instance,
            contents,
        }
    }

    /// 编码为 ITU-T G.988 字节流（附带 ITU-T CRC-32 `0x04C11DB7` 校验尾）。
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut mt_byte = (self.msg_type as u8) & 0x1F;
        if self.ar {
            mt_byte |= 0x40;
        }
        if self.ak {
            mt_byte |= 0x20;
        }

        match self.format {
            OmciFormat::Baseline => {
                if self.contents.len() > OMCI_BASELINE_CONTENTS_LEN {
                    return Err(OltError::InvalidArg(format!(
                        "Baseline OMCI 载荷超出 32 字节上限: {}",
                        self.contents.len()
                    )));
                }
                let mut frame = vec![0u8; OMCI_BASELINE_LEN];
                frame[0..2].copy_from_slice(&self.tci.to_be_bytes());
                frame[2] = mt_byte;
                frame[3] = OMCI_DEV_ID_BASELINE;
                frame[4..6].copy_from_slice(&self.me_class.to_be_bytes());
                frame[6..8].copy_from_slice(&self.me_instance.to_be_bytes());
                frame[8..8 + self.contents.len()].copy_from_slice(&self.contents);
                frame[40..44].copy_from_slice(&OMCI_BASELINE_TRAILER);
                let crc = omci_crc32(&frame[0..44]);
                frame[44..48].copy_from_slice(&crc.to_be_bytes());
                Ok(frame)
            }
            OmciFormat::Extended => {
                if self.contents.len() > OMCI_MAX_PAYLOAD_LEN - 14 {
                    return Err(OltError::InvalidArg(format!(
                        "Extended OMCI 载荷过长: {}",
                        self.contents.len()
                    )));
                }
                let total = 10 + self.contents.len() + 4;
                let mut frame = Vec::with_capacity(total);
                frame.extend_from_slice(&self.tci.to_be_bytes());
                frame.push(mt_byte);
                frame.push(OMCI_DEV_ID_EXTENDED);
                frame.extend_from_slice(&self.me_class.to_be_bytes());
                frame.extend_from_slice(&self.me_instance.to_be_bytes());
                frame.extend_from_slice(&(self.contents.len() as u16).to_be_bytes());
                frame.extend_from_slice(&self.contents);
                let crc = omci_crc32(&frame);
                frame.extend_from_slice(&crc.to_be_bytes());
                Ok(frame)
            }
        }
    }

    /// 编码为 XG/XGS-PON 帧（允许注入自定义 4 字节完整性校验值 MIC，未提供时使用 CRC-32）。
    pub fn encode_with_mic(&self, mic: Option<[u8; 4]>) -> Result<Vec<u8>> {
        let mut frame = self.encode()?;
        if let Some(m) = mic {
            let n = frame.len();
            frame[n - 4..n].copy_from_slice(&m);
        }
        Ok(frame)
    }

    /// 从字节流解码 OMCI 帧。`verify_crc` 为 true 时严格校验末尾 4 字节 ITU-T CRC-32；
    /// 若接收自硬件剥离 CRC 的 44 字节 GPON 帧，也可在 `verify_crc == false` 时兼容解析。
    pub fn decode(raw: &[u8], verify_crc: bool) -> Result<Self> {
        if raw.len() < 10 {
            return Err(OltError::Protocol(format!(
                "OMCI 帧过短: {} 字节",
                raw.len()
            )));
        }
        let tci = u16::from_be_bytes([raw[0], raw[1]]);
        let mt_byte = raw[2];
        let ar = (mt_byte & 0x40) != 0;
        let ak = (mt_byte & 0x20) != 0;
        let msg_type = OmciMsgType::from_mt_byte(mt_byte)?;
        let dev_id = raw[3];
        let me_class = u16::from_be_bytes([raw[4], raw[5]]);
        let me_instance = u16::from_be_bytes([raw[6], raw[7]]);

        match dev_id {
            OMCI_DEV_ID_BASELINE => {
                if raw.len() < 44 {
                    return Err(OltError::Protocol(format!(
                        "Baseline OMCI 帧长度不足: {} 字节",
                        raw.len()
                    )));
                }
                if verify_crc {
                    if raw.len() < OMCI_BASELINE_LEN {
                        return Err(OltError::Protocol(format!(
                            "Baseline OMCI 缺少 4 字节 CRC-32 校验尾（实际 {} 字节）",
                            raw.len()
                        )));
                    }
                    let expected = omci_crc32(&raw[0..44]);
                    let actual = u32::from_be_bytes([raw[44], raw[45], raw[46], raw[47]]);
                    if expected != actual {
                        return Err(OltError::Protocol(format!(
                            "OMCI CRC-32 校验失败: 期望 0x{:08x}, 实际 0x{:08x}",
                            expected, actual
                        )));
                    }
                }
                Ok(Self {
                    tci,
                    msg_type,
                    ar,
                    ak,
                    format: OmciFormat::Baseline,
                    me_class,
                    me_instance,
                    contents: raw[8..40].to_vec(),
                })
            }
            OMCI_DEV_ID_EXTENDED => {
                let content_len = u16::from_be_bytes([raw[8], raw[9]]) as usize;
                let min_len = 10 + content_len;
                if raw.len() < min_len {
                    return Err(OltError::Protocol(format!(
                        "Extended OMCI 长度截断: 声明 {} 字节，实际 {} 字节",
                        min_len,
                        raw.len()
                    )));
                }
                if verify_crc {
                    if raw.len() < min_len + 4 {
                        return Err(OltError::Protocol(format!(
                            "Extended OMCI 缺少 4 字节校验尾（实际 {} 字节）",
                            raw.len()
                        )));
                    }
                    let expected = omci_crc32(&raw[0..min_len]);
                    let actual = u32::from_be_bytes([
                        raw[min_len],
                        raw[min_len + 1],
                        raw[min_len + 2],
                        raw[min_len + 3],
                    ]);
                    if expected != actual {
                        return Err(OltError::Protocol(format!(
                            "Extended OMCI CRC-32 校验失败: 期望 0x{:08x}, 实际 0x{:08x}",
                            expected, actual
                        )));
                    }
                }
                Ok(Self {
                    tci,
                    msg_type,
                    ar,
                    ak,
                    format: OmciFormat::Extended,
                    me_class,
                    me_instance,
                    contents: raw[10..min_len].to_vec(),
                })
            }
            other => Err(OltError::Protocol(format!(
                "未知 OMCI Device ID: 0x{:02x}",
                other
            ))),
        }
    }
}

/// ITU-T G.988 / I.363.5 (AAL5 CPCS-PDU) CRC-32 计算。
///
/// 多项式 `0x04C11DB7`，MSB-first 非反转，初值 `0xFFFFFFFF`，终值异或 `0xFFFFFFFF`。
/// 标准校验向量：`omci_crc32(b"123456789") == 0xFC89_1918`。
pub fn omci_crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= (byte as u32) << 24;
        for _ in 0..8 {
            if (crc & 0x8000_0000) != 0 {
                crc = (crc << 1) ^ 0x04C1_1DB7;
            } else {
                crc <<= 1;
            }
        }
    }
    !crc
}

/// 封装 ZX279201 `mini-olt` 网卡 `0x0701` 私有发送帧。
///
/// 严格遵循逆向实测长度规则：
/// - GPON / GPON-Sym：硬件下行自动重算 4 字节 CRC-32，发送载荷剥离末尾 4 字节，
///   Baseline 48B 对应线长 `64 + 44 = 108` 字节（`drv_len + 60`）；
/// - XG-PON / XGS-PON：全长发送（保留 4 字节 MIC/校验尾），
///   Baseline 48B 对应线长 `64 + 48 = 112` 字节（`drv_len + 64`）。
pub fn encode_miniolt_tx_frame(
    family: PonFamily,
    onu_id: u16,
    omci_frame: &[u8],
) -> Result<Vec<u8>> {
    if omci_frame.len() < 10 || omci_frame.len() > OMCI_MAX_PAYLOAD_LEN {
        return Err(OltError::InvalidArg(format!(
            "待封装 OMCI 帧长度非法: {} 字节",
            omci_frame.len()
        )));
    }
    let payload = match family {
        PonFamily::Gpon | PonFamily::GponSym => {
            if omci_frame.len() >= OMCI_BASELINE_LEN && omci_frame[3] == OMCI_DEV_ID_BASELINE {
                &omci_frame[..omci_frame.len() - 4]
            } else if omci_frame.len() >= 14 && omci_frame[3] == OMCI_DEV_ID_EXTENDED {
                &omci_frame[..omci_frame.len() - 4]
            } else {
                omci_frame
            }
        }
        PonFamily::XgPon | PonFamily::XgsPon => omci_frame,
        PonFamily::Epon1G | PonFamily::Epon10G => {
            return Err(OltError::InvalidArg(
                "EPON 制式不使用 G.988 OMCI 0x0701 通道".to_string(),
            ));
        }
    };

    let mut wire = vec![0u8; MINIOLT_HEADER_LEN + payload.len()];
    wire[0..6].copy_from_slice(&OMCI_FRAME_DA);
    wire[6..12].copy_from_slice(&OMCI_FRAME_SA);
    wire[12..14].copy_from_slice(&OMCI_ETHERTYPE.to_be_bytes());
    wire[14..16].copy_from_slice(&onu_id.to_be_bytes());
    wire[16..18].copy_from_slice(&OMCI_INNER_TYPE.to_be_bytes());
    // wire[18..64] 保持 46 字节全零填充
    wire[MINIOLT_HEADER_LEN..].copy_from_slice(payload);
    Ok(wire)
}

/// 封装上行接收侧 `0x0701` 线帧（用于仿真或测试环回，携带完整 OMCI 帧）。
pub fn encode_miniolt_rx_frame(onu_id: u16, omci_frame: &[u8]) -> Result<Vec<u8>> {
    if omci_frame.is_empty() || omci_frame.len() > OMCI_MAX_PAYLOAD_LEN {
        return Err(OltError::InvalidArg(format!(
            "OMCI 载荷长度非法: {} 字节",
            omci_frame.len()
        )));
    }
    let mut wire = vec![0u8; MINIOLT_HEADER_LEN + omci_frame.len()];
    wire[0..6].copy_from_slice(&OMCI_FRAME_DA);
    wire[6..12].copy_from_slice(&OMCI_FRAME_SA);
    wire[12..14].copy_from_slice(&OMCI_ETHERTYPE.to_be_bytes());
    wire[14..16].copy_from_slice(&onu_id.to_be_bytes());
    wire[16..18].copy_from_slice(&OMCI_INNER_TYPE.to_be_bytes());
    wire[MINIOLT_HEADER_LEN..].copy_from_slice(omci_frame);
    Ok(wire)
}

/// 解封装从 `mini-olt` 网卡收到的 `0x0701` 帧，返回 `(onu_id, omci_payload)`。
pub fn decode_miniolt_rx_frame(wire: &[u8]) -> Result<(u16, Vec<u8>)> {
    if wire.len() <= MINIOLT_HEADER_LEN {
        return Err(OltError::Protocol(format!(
            "mini-olt 帧长度不足 64 字节头: {} 字节",
            wire.len()
        )));
    }
    let tpid = u16::from_be_bytes([wire[12], wire[13]]);
    if tpid != OMCI_ETHERTYPE {
        return Err(OltError::Protocol(format!(
            "非 0x0701 OMCI 帧: EtherType=0x{:04x}",
            tpid
        )));
    }
    let onu_id = u16::from_be_bytes([wire[14], wire[15]]);
    let payload = &wire[MINIOLT_HEADER_LEN..];
    if payload.len() > OMCI_MAX_PAYLOAD_LEN {
        return Err(OltError::Protocol(format!(
            "OMCI 载荷超出上限: {} 字节",
            payload.len()
        )));
    }
    Ok((onu_id, payload.to_vec()))
}

/// 底层 OMCI 传输通道抽象（对接真实 `mini-olt` 原始套接字或离线多品牌仿真器）。
pub trait OmciTransport: Send + Sync {
    /// 发送单条 OMCI 帧并同步等待对应响应载荷（不含 64B `0x0701` 私有头）。
    /// The transport must verify the private header's ONU-ID before stripping it:
    /// the inner OMCI frame has no ONU-ID of its own.
    fn exchange(&self, family: PonFamily, onu_id: u16, tx_omci: &[u8]) -> Result<Vec<u8>>;

    /// 轮询从光猫主动上报的异步 OMCI 报文（告警、Test Result 等）。
    fn poll_notification(&self) -> Result<Option<(u16, Vec<u8>)>> {
        Ok(None)
    }
}

/// 从光猫 UNI 接口类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum UniKind {
    /// 实体以太网口（`ME 11`, PPTP Ethernet UNI）。
    PptpEth,
    /// 虚拟以太网接口点（`ME 329`, VEIP，常见于贝尔/诺基亚等智能网关光猫）。
    Veip,
}

/// 经 `MIB Upload` 动态探测到的从光猫硬件实体清单。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredMib {
    /// 发现的 `T-CONT` (ME 262) 实例号列表（按升序排列）。
    pub tcont_instances: Vec<u16>,
    /// 发现的 UNI 实例列表 `(UniKind, entity_id)`（按类型与实例号升序）。
    pub uni_ports: Vec<(UniKind, u16)>,
    /// 发现的 `ANI-G` (ME 263) 实例号列表。
    pub ani_g_instances: Vec<u16>,
    /// 是否因 `MIB Upload` 失败或为空而启用了安全默认回退。
    pub used_fallback: bool,
    /// `MIB Upload` 实际拉取的条目总数。
    pub uploaded_entries: usize,
}

/// VLAN 处理策略（映射至 `ME 171` 扩展 VLAN 标记规则表）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VlanTagMode {
    /// 全透明透传（不删不加任何 VLAN 标签，兼容多业务混跑）。
    Transparent,
    /// 监控隔离打标模式：上行给无标签帧打上指定 PVID/优先级，下行自动剥离。
    TagPvid { vlan_id: u16, pbit: u8 },
}

/// 透明桥接下发参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgeProvisionSpec {
    pub alloc_id: u16,
    pub gem_port_id: u16,
    pub gal_profile_id: u16,
    pub bridge_id: u16,
    pub max_gem_payload: u16,
    /// `ME 45` `Port bridging ind`：`false` 禁止光猫内部 LAN 口互访（推荐隔离）。
    pub allow_local_uni_bridging: bool,
    /// `ME 45` / `ME 47` MAC 学习深度上限（`0` 表示不限制）。
    pub mac_learning_depth: u8,
    pub vlan_mode: VlanTagMode,
    /// 是否优先使用 Extended OMCI（XG/XGS-PON 可选；默认 Baseline 48B 兼容所有老光猫）。
    pub prefer_extended: bool,
}

impl BridgeProvisionSpec {
    pub fn transparent_default(alloc_id: u16, gem_port_id: u16) -> Self {
        Self {
            alloc_id,
            gem_port_id,
            gal_profile_id: 0x0001,
            bridge_id: 0x0001,
            max_gem_payload: 1518,
            allow_local_uni_bridging: true,
            mac_learning_depth: 0,
            vlan_mode: VlanTagMode::Transparent,
            prefer_extended: false,
        }
    }
}

/// `ANI-G` (ME 263) 光学诊断结果。
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AniGOpticalDiag {
    pub ani_g_instance: u16,
    pub rx_power_dbm: Option<f64>,
    pub tx_power_dbm: Option<f64>,
    pub bias_current_ma: Option<f64>,
    pub temperature_c: Option<f64>,
    pub voltage_v: Option<f64>,
}

/// 透明桥接完整下发结果报告。
#[derive(Debug, Clone, PartialEq)]
pub struct ProvisionReport {
    pub onu_id: u16,
    pub mib: DiscoveredMib,
    pub bound_tcont_instance: u16,
    pub alloc_id: u16,
    pub gem_port_id: u16,
    pub bridged_unis: Vec<(UniKind, u16)>,
    pub unlocked_unis: Vec<(UniKind, u16)>,
    pub optical_diag: Option<AniGOpticalDiag>,
    pub steps_executed: Vec<String>,
}

/// ITU-T G.988 OMCI 主控引擎。
pub struct OmciMaster {
    next_tci: AtomicU16,
    verify_rx_crc: bool,
}

impl Default for OmciMaster {
    fn default() -> Self {
        Self::new()
    }
}

impl OmciMaster {
    pub fn new() -> Self {
        Self {
            next_tci: AtomicU16::new(1),
            verify_rx_crc: true,
        }
    }

    /// 控制是否严格校验上行响应帧的 CRC-32（在 XG-PON 使用 MIC 或硬件剥离 CRC 时可按需切换）。
    pub fn with_crc_verification(mut self, verify_rx_crc: bool) -> Self {
        self.verify_rx_crc = verify_rx_crc;
        self
    }

    fn alloc_tci(&self) -> u16 {
        let mut v = self.next_tci.fetch_add(1, Ordering::Relaxed) & 0x7FFF;
        if v == 0 {
            v = self.next_tci.fetch_add(1, Ordering::Relaxed) & 0x7FFF;
            if v == 0 {
                v = 1;
            }
        }
        v
    }

    fn send_and_decode(
        &self,
        transport: &dyn OmciTransport,
        family: PonFamily,
        onu_id: u16,
        req: &OmciMessage,
    ) -> Result<OmciMessage> {
        let wire_omci = req.encode()?;
        let rx_raw = transport.exchange(family, onu_id, &wire_omci)?;
        let verify_crc = self.verify_rx_crc && matches!(family, PonFamily::Gpon | PonFamily::GponSym);
        let resp = OmciMessage::decode(&rx_raw, verify_crc)?;
        if resp.tci != req.tci {
            return Err(OltError::Protocol(format!(
                "OMCI TCI 不匹配: 发送 0x{:04x}, 收到 0x{:04x}",
                req.tci, resp.tci
            )));
        }
        if resp.msg_type != req.msg_type {
            return Err(OltError::Protocol(format!(
                "OMCI 消息类型不匹配: 期望 {:?}, 收到 {:?}",
                req.msg_type, resp.msg_type
            )));
        }
        Ok(resp)
    }

    fn check_result(resp: &OmciMessage, allow_exists: bool, op_desc: &str) -> Result<OmciResult> {
        let code = resp.contents.first().copied().unwrap_or(1);
        let res = OmciResult::from_u8(code);
        if res == OmciResult::Success || (allow_exists && res == OmciResult::InstanceExists) {
            Ok(res)
        } else {
            Err(OltError::Protocol(format!(
                "{} 失败: {} (码={})",
                op_desc,
                res.label_zh(),
                code
            )))
        }
    }

    // Credential exchanges never use the permissive legacy decoder path (e.g. a
    // truncated GPON frame, a non-zero DB bit or an Extended reply to a Baseline GET).
    fn loid_exchange(
        &self,
        transport: &dyn OmciTransport,
        family: PonFamily,
        onu_id: u16,
        me: LoidMe,
        op: OmciMsgType,
        contents: Vec<u8>,
    ) -> Result<OmciMessage> {
        let req = OmciMessage::new_request(
            self.alloc_tci(),
            op,
            OmciFormat::Baseline,
            me.class_id(),
            0,
            contents,
        );
        let raw = transport.exchange(family, onu_id, &req.encode()?)?;
        let invalid = || OltError::Protocol("LOID 认证响应帧无效".into());
        if raw.len() != OMCI_BASELINE_LEN
            || raw[2] != (0x20 | op as u8) // DB=0, AR=0, AK=1 and exact action
            || raw[3] != OMCI_DEV_ID_BASELINE
            || raw[40..44] != OMCI_BASELINE_TRAILER
        {
            return Err(invalid());
        }
        // GPON uses a CRC; XG(S)-PON carries a MIC in the same four bytes.
        let resp = OmciMessage::decode(&raw, family.is_gpon()).map_err(|_| invalid())?;
        if resp.tci != req.tci || resp.me_class != req.me_class || resp.me_instance != 0 {
            return Err(invalid());
        }
        Ok(resp)
    }

    fn get_credential<const N: usize>(
        &self,
        transport: &dyn OmciTransport,
        family: PonFamily,
        onu_id: u16,
        me: LoidMe,
        mask: u16,
    ) -> Result<Option<[u8; N]>> {
        let resp = self.loid_exchange(
            transport,
            family,
            onu_id,
            me,
            OmciMsgType::Get,
            mask.to_be_bytes().to_vec(),
        )?;
        let body = &resp.contents;
        let result = OmciResult::from_u8(body[0]);
        // Only correlated, unambiguous "unsupported" replies qualify for a
        // non-LOID ONU. Result 9 may instead report a failed (supported) attribute.
        match result {
            OmciResult::NotSupported | OmciResult::UnknownEntity | OmciResult::UnknownInstance
                if body[1..].iter().all(|&v| v == 0) =>
            {
                return Ok(None)
            }
            OmciResult::AttrFailedOrUnknown
                if body[1..28].iter().all(|&v| v == 0)
                    && body[28..30] == mask.to_be_bytes()
                    && body[30..] == [0, 0] =>
            {
                return Ok(None)
            }
            OmciResult::Success => {}
            _ => return Err(OltError::Protocol("LOID 认证属性读取失败".into())),
        }
        // A Baseline GET has no field length octet. The single returned mask fixes
        // its width; all remaining bytes (including the error masks) must be zero.
        if body[1..3] != mask.to_be_bytes() || body[3 + N..].iter().any(|&v| v != 0) {
            return Err(OltError::Protocol("LOID 认证属性掩码或长度不匹配".into()));
        }
        let mut field = [0; N];
        field.copy_from_slice(&body[3..3 + N]);
        // Keep the exact N bytes (including embedded NULs) for policy comparison.
        Ok(Some(field))
    }

    /// None means explicitly unsupported, never a timeout or a malformed reply.
    pub fn get_loid(
        &self,
        transport: &dyn OmciTransport,
        family: PonFamily,
        onu_id: u16,
        me: LoidMe,
    ) -> Result<Option<[u8; 24]>> {
        self.get_credential(transport, family, onu_id, me, me.loid_mask())
    }

    pub fn get_loid_password(
        &self,
        transport: &dyn OmciTransport,
        family: PonFamily,
        onu_id: u16,
        me: LoidMe,
    ) -> Result<LoidPassword> {
        self.get_credential(transport, family, onu_id, me, me.password_mask())?
            .map(LoidPassword)
            .ok_or_else(|| OltError::Protocol("从光猫不支持逻辑密码属性".into()))
    }

    pub fn set_loid_auth_status(
        &self,
        transport: &dyn OmciTransport,
        family: PonFamily,
        onu_id: u16,
        me: LoidMe,
        status: u8,
    ) -> Result<()> {
        if status > 4 {
            return Err(OltError::InvalidArg("LOID 认证状态无效".into()));
        }
        let mut payload = me.status_mask().to_be_bytes().to_vec();
        payload.push(status);
        let resp = self.loid_exchange(transport, family, onu_id, me, OmciMsgType::Set, payload)?;
        // Successful SET acknowledges only result=0, not an echoed GET-style mask.
        if resp.contents.iter().any(|&v| v != 0) {
            return Err(OltError::Protocol("从光猫未确认 LOID 认证状态".into()));
        }
        Ok(())
    }

    /// 步骤 1：`MIB Reset` (ME 2, Instance `0x0000`)。
    pub fn mib_reset(
        &self,
        transport: &dyn OmciTransport,
        family: PonFamily,
        onu_id: u16,
        format: OmciFormat,
    ) -> Result<()> {
        let req = OmciMessage::new_request(
            self.alloc_tci(),
            OmciMsgType::MibReset,
            format,
            me_class::ONU_DATA,
            0x0000,
            Vec::new(),
        );
        let resp = self.send_and_decode(transport, family, onu_id, &req)?;
        Self::check_result(&resp, false, "MIB 复位")?;
        Ok(())
    }

    /// 步骤 2：`MIB Upload` + `MIB Upload Next` 发现真实 T-CONT / UNI / VEIP / ANI-G 实例号。
    /// 若上载失败或结果为空，自动安全回退常见默认实例，永不因老光猫差异卡死。
    pub fn discover_mib(
        &self,
        transport: &dyn OmciTransport,
        family: PonFamily,
        onu_id: u16,
        format: OmciFormat,
    ) -> DiscoveredMib {
        match self.try_mib_upload(transport, family, onu_id, format) {
            Ok(mut mib) => {
                let mut fallback = false;
                if mib.tcont_instances.is_empty() {
                    mib.tcont_instances.push(0x8000);
                    fallback = true;
                }
                if mib.uni_ports.is_empty() {
                    for inst in 0x0101u16..=0x0104u16 {
                        mib.uni_ports.push((UniKind::PptpEth, inst));
                    }
                    fallback = true;
                }
                if mib.ani_g_instances.is_empty() {
                    mib.ani_g_instances.push(0x8001);
                    fallback = true;
                }
                mib.used_fallback = fallback;
                mib
            }
            Err(_) => DiscoveredMib {
                tcont_instances: vec![0x8000],
                uni_ports: vec![
                    (UniKind::PptpEth, 0x0101),
                    (UniKind::PptpEth, 0x0102),
                    (UniKind::PptpEth, 0x0103),
                    (UniKind::PptpEth, 0x0104),
                ],
                ani_g_instances: vec![0x8001],
                used_fallback: true,
                uploaded_entries: 0,
            },
        }
    }

    fn try_mib_upload(
        &self,
        transport: &dyn OmciTransport,
        family: PonFamily,
        onu_id: u16,
        format: OmciFormat,
    ) -> Result<DiscoveredMib> {
        let req = OmciMessage::new_request(
            self.alloc_tci(),
            OmciMsgType::MibUpload,
            format,
            me_class::ONU_DATA,
            0x0000,
            Vec::new(),
        );
        let resp = self.send_and_decode(transport, family, onu_id, &req)?;
        if resp.contents.len() < 2 {
            return Err(OltError::Protocol("MIB Upload 响应长度不足".to_string()));
        }
        let num_cmds = u16::from_be_bytes([resp.contents[0], resp.contents[1]]);
        // 保护上限，防止异常光猫返回极大计数导致死循环
        let capped = num_cmds.min(512);

        let mut tconts = BTreeSet::new();
        let mut unis = BTreeSet::new();
        let mut ani_gs = BTreeSet::new();
        let mut uploaded_entries = 0usize;

        for seq in 0..capped {
            let next_req = OmciMessage::new_request(
                self.alloc_tci(),
                OmciMsgType::MibUploadNext,
                format,
                me_class::ONU_DATA,
                0x0000,
                seq.to_be_bytes().to_vec(),
            );
            let next_resp = self.send_and_decode(transport, family, onu_id, &next_req)?;
            if next_resp.contents.len() < 6 {
                continue;
            }
            let reported_class =
                u16::from_be_bytes([next_resp.contents[0], next_resp.contents[1]]);
            let reported_inst = u16::from_be_bytes([next_resp.contents[2], next_resp.contents[3]]);
            if reported_class == 0 {
                continue;
            }
            uploaded_entries += 1;
            match reported_class {
                me_class::T_CONT => {
                    tconts.insert(reported_inst);
                }
                me_class::PPTP_ETHERNET_UNI => {
                    unis.insert((UniKind::PptpEth, reported_inst));
                }
                me_class::VEIP => {
                    unis.insert((UniKind::Veip, reported_inst));
                }
                me_class::ANI_G => {
                    ani_gs.insert(reported_inst);
                }
                _ => {}
            }
        }

        Ok(DiscoveredMib {
            tcont_instances: tconts.into_iter().collect(),
            uni_ports: unis.into_iter().collect(),
            ani_g_instances: ani_gs.into_iter().collect(),
            used_fallback: false,
            uploaded_entries,
        })
    }

    /// 步骤 3：`T-CONT` (ME 262) 绑定 Alloc-ID。
    pub fn bind_tcont(
        &self,
        transport: &dyn OmciTransport,
        family: PonFamily,
        onu_id: u16,
        format: OmciFormat,
        tcont_instance: u16,
        alloc_id: u16,
    ) -> Result<()> {
        let mut contents = Vec::with_capacity(4);
        // Attr 1: Alloc-ID -> mask bit 15 (0x8000)
        contents.extend_from_slice(&0x8000u16.to_be_bytes());
        contents.extend_from_slice(&alloc_id.to_be_bytes());
        let req = OmciMessage::new_request(
            self.alloc_tci(),
            OmciMsgType::Set,
            format,
            me_class::T_CONT,
            tcont_instance,
            contents,
        );
        let resp = self.send_and_decode(transport, family, onu_id, &req)?;
        Self::check_result(&resp, false, "绑定 T-CONT Alloc-ID")?;
        Ok(())
    }

    /// 步骤 4a：`GAL Ethernet Profile` (ME 272) 创建。
    pub fn create_gal_ethernet_profile(
        &self,
        transport: &dyn OmciTransport,
        family: PonFamily,
        onu_id: u16,
        format: OmciFormat,
        gal_profile_id: u16,
        max_gem_payload: u16,
    ) -> Result<()> {
        let req = OmciMessage::new_request(
            self.alloc_tci(),
            OmciMsgType::Create,
            format,
            me_class::GAL_ETHERNET_PROFILE,
            gal_profile_id,
            max_gem_payload.to_be_bytes().to_vec(),
        );
        let resp = self.send_and_decode(transport, family, onu_id, &req)?;
        Self::check_result(&resp, true, "创建 GAL 以太网模板")?;
        Ok(())
    }

    /// 步骤 4b：`GEM Port Network CTP` (ME 268) 创建。
    pub fn create_gem_port_ctp(
        &self,
        transport: &dyn OmciTransport,
        family: PonFamily,
        onu_id: u16,
        format: OmciFormat,
        ctp_id: u16,
        gem_port_id: u16,
        tcont_ptr: u16,
    ) -> Result<()> {
        let mut contents = Vec::with_capacity(14);
        contents.extend_from_slice(&gem_port_id.to_be_bytes()); // Attr 1: Port-ID
        contents.extend_from_slice(&tcont_ptr.to_be_bytes()); // Attr 2: T-CONT pointer
        contents.push(3); // Attr 3: Direction = 3 (bidirectional)
        contents.extend_from_slice(&0x0000u16.to_be_bytes()); // Attr 4: US TM pointer
        contents.extend_from_slice(&0x0000u16.to_be_bytes()); // Attr 5: US TD profile pointer
        contents.extend_from_slice(&0x0000u16.to_be_bytes()); // Attr 7: DS PQ pointer
        contents.extend_from_slice(&0x0000u16.to_be_bytes()); // Attr 8: DS TD profile pointer
        contents.push(0); // Attr 9: Encryption key ring = 0 (明文默认)

        let req = OmciMessage::new_request(
            self.alloc_tci(),
            OmciMsgType::Create,
            format,
            me_class::GEM_PORT_NETWORK_CTP,
            ctp_id,
            contents,
        );
        let resp = self.send_and_decode(transport, family, onu_id, &req)?;
        Self::check_result(&resp, true, "创建 GEM 端口网络终结点")?;
        Ok(())
    }

    /// 步骤 4c：`GEM Interworking TP` (ME 266) 创建。
    pub fn create_gem_interworking_tp(
        &self,
        transport: &dyn OmciTransport,
        family: PonFamily,
        onu_id: u16,
        format: OmciFormat,
        itp_id: u16,
        gem_ctp_ptr: u16,
        bridge_service_ptr: u16,
        gal_profile_ptr: u16,
    ) -> Result<()> {
        let mut contents = Vec::with_capacity(9);
        contents.extend_from_slice(&gem_ctp_ptr.to_be_bytes()); // Attr 1: GEM CTP pointer
        contents.push(5); // Attr 2: Interworking option = 5 (MAC Bridge LAN)
        contents.extend_from_slice(&bridge_service_ptr.to_be_bytes()); // Attr 3: Service profile ptr
        contents.extend_from_slice(&0x0000u16.to_be_bytes()); // Attr 4: ITP pointer
        contents.extend_from_slice(&gal_profile_ptr.to_be_bytes()); // Attr 7: GAL profile pointer

        let req = OmciMessage::new_request(
            self.alloc_tci(),
            OmciMsgType::Create,
            format,
            me_class::GEM_INTERWORKING_TP,
            itp_id,
            contents,
        );
        let resp = self.send_and_decode(transport, family, onu_id, &req)?;
        Self::check_result(&resp, true, "创建 GEM 互通终结点")?;
        Ok(())
    }

    /// 步骤 5：`MAC Bridge Service Profile` (ME 45) 创建。
    pub fn create_mac_bridge_service_profile(
        &self,
        transport: &dyn OmciTransport,
        family: PonFamily,
        onu_id: u16,
        format: OmciFormat,
        bridge_id: u16,
        allow_local_uni_bridging: bool,
        mac_learning_depth: u8,
    ) -> Result<()> {
        let mut contents = Vec::with_capacity(17);
        contents.push(0); // Attr 1: Spanning tree ind = 0 (关闭)
        contents.push(0); // Attr 2: Learning ind = 0 (开启 MAC 学习)
        contents.push(if allow_local_uni_bridging { 1 } else { 0 }); // Attr 3: Port bridging ind
        contents.extend_from_slice(&0x8000u16.to_be_bytes()); // Attr 4: Priority
        contents.extend_from_slice(&0x1400u16.to_be_bytes()); // Attr 5: Max age (20s)
        contents.extend_from_slice(&0x0200u16.to_be_bytes()); // Attr 6: Hello time (2s)
        contents.extend_from_slice(&0x0F00u16.to_be_bytes()); // Attr 7: Forward delay (15s)
        contents.push(0); // Attr 8: Unknown MAC discard = 0 (放行)
        contents.push(mac_learning_depth); // Attr 9: MAC learning depth
        contents.extend_from_slice(&300u32.to_be_bytes()); // Attr 10: Dynamic ageing time (300s)

        let req = OmciMessage::new_request(
            self.alloc_tci(),
            OmciMsgType::Create,
            format,
            me_class::MAC_BRIDGE_SERVICE_PROFILE,
            bridge_id,
            contents,
        );
        let resp = self.send_and_decode(transport, family, onu_id, &req)?;
        Self::check_result(&resp, true, "创建 MAC 桥接业务模板")?;
        Ok(())
    }

    /// 步骤 6：`MAC Bridge Port Configuration Data` (ME 47) 创建（ANI 侧或 UNI 侧）。
    #[allow(clippy::too_many_arguments)]
    pub fn create_mac_bridge_port(
        &self,
        transport: &dyn OmciTransport,
        family: PonFamily,
        onu_id: u16,
        format: OmciFormat,
        port_entity_id: u16,
        bridge_id: u16,
        port_num: u8,
        tp_type: u8,
        tp_ptr: u16,
        mac_learning_depth: u8,
    ) -> Result<()> {
        let mut contents = Vec::with_capacity(18);
        contents.extend_from_slice(&bridge_id.to_be_bytes()); // Attr 1: Bridge ID pointer
        contents.push(port_num); // Attr 2: Port num
        contents.push(tp_type); // Attr 3: TP type (1=PPTP Eth, 5=GEM ITP, 11=VEIP)
        contents.extend_from_slice(&tp_ptr.to_be_bytes()); // Attr 4: TP pointer
        contents.extend_from_slice(&0x0080u16.to_be_bytes()); // Attr 5: Port priority
        contents.extend_from_slice(&0x0004u16.to_be_bytes()); // Attr 6: Port path cost
        contents.push(0); // Attr 7: Port spanning tree ind
        contents.push(0); // Attr 8: Deprecated 1
        contents.push(0); // Attr 9: Deprecated 2
        contents.extend_from_slice(&0x0000u16.to_be_bytes()); // Attr 11: Outbound TD ptr
        contents.extend_from_slice(&0x0000u16.to_be_bytes()); // Attr 12: Inbound TD ptr
        contents.push(mac_learning_depth); // Attr 13: MAC learning depth

        let req = OmciMessage::new_request(
            self.alloc_tci(),
            OmciMsgType::Create,
            format,
            me_class::MAC_BRIDGE_PORT_CONFIG_DATA,
            port_entity_id,
            contents,
        );
        let resp = self.send_and_decode(transport, family, onu_id, &req)?;
        Self::check_result(&resp, true, "创建 MAC 桥接端口配置")?;
        Ok(())
    }

    /// 步骤 7：`Extended VLAN Tagging Operation Configuration Data` (ME 171) 创建与规则配置。
    /// 支持全透明透传 (`Transparent`) 或按监控隔离策略打 PVID (`TagPvid`)。
    #[allow(clippy::too_many_arguments)]
    pub fn configure_ext_vlan_tagging(
        &self,
        transport: &dyn OmciTransport,
        family: PonFamily,
        onu_id: u16,
        format: OmciFormat,
        ext_vlan_entity_id: u16,
        uni_kind: UniKind,
        uni_entity_id: u16,
        vlan_mode: VlanTagMode,
    ) -> Result<()> {
        let assoc_type: u8 = match uni_kind {
            UniKind::PptpEth => 2,
            UniKind::Veip => 10,
        };
        let mut create_body = Vec::with_capacity(3);
        create_body.push(assoc_type);
        create_body.extend_from_slice(&uni_entity_id.to_be_bytes());

        let create_req = OmciMessage::new_request(
            self.alloc_tci(),
            OmciMsgType::Create,
            format,
            me_class::EXT_VLAN_TAGGING_OP_CONFIG_DATA,
            ext_vlan_entity_id,
            create_body,
        );
        let create_resp = self.send_and_decode(transport, family, onu_id, &create_req)?;
        Self::check_result(&create_resp, true, "创建扩展 VLAN 标记配置")?;

        // 设置 Input TPID (Attr 3) = 0x8100, Output TPID (Attr 4) = 0x8100, Downstream mode (Attr 5) = 0
        let mut tpid_body = Vec::with_capacity(7);
        tpid_body.extend_from_slice(&0x3800u16.to_be_bytes()); // bits 13, 12, 11
        tpid_body.extend_from_slice(&0x8100u16.to_be_bytes());
        tpid_body.extend_from_slice(&0x8100u16.to_be_bytes());
        tpid_body.push(0x00); // Downstream mode 0: 逆向上行操作

        let tpid_req = OmciMessage::new_request(
            self.alloc_tci(),
            OmciMsgType::Set,
            format,
            me_class::EXT_VLAN_TAGGING_OP_CONFIG_DATA,
            ext_vlan_entity_id,
            tpid_body,
        );
        let tpid_resp = self.send_and_decode(transport, family, onu_id, &tpid_req)?;
        Self::check_result(&tpid_resp, false, "设置扩展 VLAN TPID 参数")?;

        // 下发 Attr 6 (Received frame VLAN tagging operation table, mask bit 10 = 0x0400)
        let rules = build_ext_vlan_rules(vlan_mode);
        for rule in rules {
            let mut rule_body = Vec::with_capacity(18);
            rule_body.extend_from_slice(&0x0400u16.to_be_bytes());
            rule_body.extend_from_slice(&rule);

            let rule_req = OmciMessage::new_request(
                self.alloc_tci(),
                OmciMsgType::Set,
                format,
                me_class::EXT_VLAN_TAGGING_OP_CONFIG_DATA,
                ext_vlan_entity_id,
                rule_body,
            );
            let rule_resp = self.send_and_decode(transport, family, onu_id, &rule_req)?;
            Self::check_result(&rule_resp, false, "写入扩展 VLAN 规则条目")?;
        }
        Ok(())
    }

    /// 步骤 8a：解锁 UNI 端口（`PPTP Ethernet UNI` ME 11 Attr 5 = 0，或 `VEIP` ME 329 Attr 1 = 0）。
    pub fn unlock_uni(
        &self,
        transport: &dyn OmciTransport,
        family: PonFamily,
        onu_id: u16,
        format: OmciFormat,
        uni_kind: UniKind,
        uni_entity_id: u16,
    ) -> Result<()> {
        let (class_id, attr_mask): (u16, u16) = match uni_kind {
            UniKind::PptpEth => (me_class::PPTP_ETHERNET_UNI, 0x0800), // Attr 5: admin_state
            UniKind::Veip => (me_class::VEIP, 0x8000),                 // Attr 1: admin_state
        };
        let mut body = Vec::with_capacity(3);
        body.extend_from_slice(&attr_mask.to_be_bytes());
        body.push(0x00); // 0 = Unlock

        let req = OmciMessage::new_request(
            self.alloc_tci(),
            OmciMsgType::Set,
            format,
            class_id,
            uni_entity_id,
            body,
        );
        let resp = self.send_and_decode(transport, family, onu_id, &req)?;
        Self::check_result(&resp, false, "解锁 UNI 接口")?;
        Ok(())
    }

    /// 步骤 8b：查询 `ANI-G` (ME 263) 光学诊断数据（接收/发送光功率 + 偏置电流/温度/供电电压）。
    ///
    /// 先通过 `Get` (Attr 10 + Attr 14, mask `0x0044`) 获取收发光功率，再尝试 `Test` (`0x07` 光路监测测试)
    /// 获取偏置电流 (`2 uA`) 与温度 (`1/256 °C`)；若老光猫不支持 `Test` 则保留 `Get` 数据安全返回。
    pub fn query_ani_g_diagnostics(
        &self,
        transport: &dyn OmciTransport,
        family: PonFamily,
        onu_id: u16,
        format: OmciFormat,
        ani_g_instance: u16,
    ) -> Result<AniGOpticalDiag> {
        // 1. Get Attr 10 (Rx optical signal level, bit 6 = 0x0040) & Attr 14 (Tx optical level, bit 2 = 0x0004)
        let get_req = OmciMessage::new_request(
            self.alloc_tci(),
            OmciMsgType::Get,
            format,
            me_class::ANI_G,
            ani_g_instance,
            0x0044u16.to_be_bytes().to_vec(),
        );
        let get_resp = self.send_and_decode(transport, family, onu_id, &get_req)?;
        let res = Self::check_result(&get_resp, false, "读取 ANI-G 光功率")?;
        let mut diag = AniGOpticalDiag {
            ani_g_instance,
            rx_power_dbm: None,
            tx_power_dbm: None,
            bias_current_ma: None,
            temperature_c: None,
            voltage_v: None,
        };

        if res == OmciResult::Success && get_resp.contents.len() >= 7 {
            let returned_mask = u16::from_be_bytes([get_resp.contents[1], get_resp.contents[2]]);
            let mut cursor = 3usize;
            if (returned_mask & 0x0040) != 0 && cursor + 2 <= get_resp.contents.len() {
                let raw_rx =
                    i16::from_be_bytes([get_resp.contents[cursor], get_resp.contents[cursor + 1]]);
                diag.rx_power_dbm = Some(f64::from(raw_rx) * 0.002);
                cursor += 2;
            }
            if (returned_mask & 0x0004) != 0 && cursor + 2 <= get_resp.contents.len() {
                let raw_tx =
                    i16::from_be_bytes([get_resp.contents[cursor], get_resp.contents[cursor + 1]]);
                diag.tx_power_dbm = Some(f64::from(raw_tx) * 0.002);
            }
        }

        // 2. 发起 ITU-T G.988 Optical Line Supervision Test (0x07) 获取偏置电流与模块温度
        let test_req = OmciMessage::new_request(
            self.alloc_tci(),
            OmciMsgType::Test,
            format,
            me_class::ANI_G,
            ani_g_instance,
            vec![0x07],
        );
        if let Ok(test_resp) = self.send_and_decode(transport, family, onu_id, &test_req) {
            let code = test_resp.contents.first().copied().unwrap_or(1);
            if OmciResult::from_u8(code) == OmciResult::Success {
                // 部分光猫直接在 Test 响应体内附带 TLV（从 offset 1 起），标准光猫则在随后通知中回送
                if test_resp.contents.len() >= 4 && test_resp.contents[1] != 0 {
                    parse_optical_test_tlvs(&test_resp.contents[1..], &mut diag);
                }
                if let Ok(Some((notif_onu, notif_raw))) = transport.poll_notification() {
                    if notif_onu == onu_id {
                        let verify_crc = self.verify_rx_crc
                            && matches!(family, PonFamily::Gpon | PonFamily::GponSym);
                        if let Ok(notif) = OmciMessage::decode(&notif_raw, verify_crc) {
                            if notif.msg_type == OmciMsgType::TestResult
                                && notif.me_class == me_class::ANI_G
                            {
                                parse_optical_test_tlvs(&notif.contents, &mut diag);
                            }
                        }
                    }
                }
            }
        }

        Ok(diag)
    }

    /// 执行免白名单即插即用完整 G.988 透明桥接下发流水线（自动兼容华为/中兴/烽火/贝尔等各类老光猫）。
    pub fn provision_transparent_bridge(
        &self,
        transport: &dyn OmciTransport,
        family: PonFamily,
        onu_id: u16,
        spec: BridgeProvisionSpec,
    ) -> Result<ProvisionReport> {
        let format = if spec.prefer_extended
            && matches!(family, PonFamily::XgPon | PonFamily::XgsPon)
        {
            OmciFormat::Extended
        } else {
            OmciFormat::Baseline
        };

        let mut steps = Vec::with_capacity(12);

        // 1. MIB Reset (ME 2)
        self.mib_reset(transport, family, onu_id, format)?;
        steps.push("MIB复位完成".to_string());

        // 2. MIB Upload / MIB Upload Next 探测真实实体号（失败安全回退）
        let mib = self.discover_mib(transport, family, onu_id, format);
        let tcont_instance = mib.tcont_instances[0];
        steps.push(format!(
            "MIB探测完成(条目={},T-CONT=0x{:04x},UNI数={},回退={})",
            mib.uploaded_entries,
            tcont_instance,
            mib.uni_ports.len(),
            if mib.used_fallback { "是" } else { "否" }
        ));

        // 3. T-CONT (ME 262) 绑定 Alloc-ID
        self.bind_tcont(transport, family, onu_id, format, tcont_instance, spec.alloc_id)?;
        steps.push(format!(
            "T-CONT(0x{:04x})已绑定Alloc-ID={}",
            tcont_instance, spec.alloc_id
        ));

        // 4. GAL Ethernet Profile (ME 272) & MAC Bridge Service Profile (ME 45)
        self.create_gal_ethernet_profile(
            transport,
            family,
            onu_id,
            format,
            spec.gal_profile_id,
            spec.max_gem_payload,
        )?;
        steps.push(format!("GAL模板(0x{:04x})已创建", spec.gal_profile_id));

        self.create_mac_bridge_service_profile(
            transport,
            family,
            onu_id,
            format,
            spec.bridge_id,
            spec.allow_local_uni_bridging,
            spec.mac_learning_depth,
        )?;
        steps.push(format!("MAC桥接业务模板(0x{:04x})已创建", spec.bridge_id));

        // 5. GEM Port Network CTP (ME 268) & GEM Interworking TP (ME 266)
        self.create_gem_port_ctp(
            transport,
            family,
            onu_id,
            format,
            spec.gem_port_id,
            spec.gem_port_id,
            tcont_instance,
        )?;
        self.create_gem_interworking_tp(
            transport,
            family,
            onu_id,
            format,
            spec.gem_port_id,
            spec.gem_port_id,
            spec.bridge_id,
            spec.gal_profile_id,
        )?;
        steps.push(format!("GEM通道(GEM-ID={})已完成互通建链", spec.gem_port_id));

        // 6. MAC Bridge Port Configuration Data (ME 47) — ANI 侧
        self.create_mac_bridge_port(
            transport,
            family,
            onu_id,
            format,
            0x0001,
            spec.bridge_id,
            1,
            5, // TP type 5 = GEM Interworking TP
            spec.gem_port_id,
            spec.mac_learning_depth,
        )?;
        steps.push("桥接端口ANI侧已挂接".to_string());

        // 7. 为所有探测到的 UNI 挂接桥接端口、配置扩展 VLAN (ME 171) 并解锁端口
        let mut bridged_unis = Vec::new();
        let mut unlocked_unis = Vec::new();

        for (idx, &(uni_kind, uni_inst)) in mib.uni_ports.iter().enumerate() {
            let port_num = (idx + 2).min(254) as u8;
            let bridge_port_inst = 0x0002u16.saturating_add(idx as u16);
            let tp_type = match uni_kind {
                UniKind::PptpEth => 1,
                UniKind::Veip => 11,
            };

            let port_ok = self.create_mac_bridge_port(
                transport,
                family,
                onu_id,
                format,
                bridge_port_inst,
                spec.bridge_id,
                port_num,
                tp_type,
                uni_inst,
                spec.mac_learning_depth,
            );
            if port_ok.is_err() {
                if mib.used_fallback {
                    // 回退枚举模式下忽略不存在的端口实例
                    continue;
                }
                port_ok?;
            }
            bridged_unis.push((uni_kind, uni_inst));

            let ext_vlan_inst = 0x0200u16.saturating_add(idx as u16);
            self.configure_ext_vlan_tagging(
                transport,
                family,
                onu_id,
                format,
                ext_vlan_inst,
                uni_kind,
                uni_inst,
                spec.vlan_mode,
            )?;

            if self
                .unlock_uni(transport, family, onu_id, format, uni_kind, uni_inst)
                .is_ok()
            {
                unlocked_unis.push((uni_kind, uni_inst));
            }
        }

        if bridged_unis.is_empty() {
            return Err(OltError::Protocol(format!(
                "ONU {} 未能成功桥接任何有效 UNI 端口",
                onu_id
            )));
        }
        steps.push(format!(
            "UNI侧桥接与VLAN配置完成(成功={},解锁={})",
            bridged_unis.len(),
            unlocked_unis.len()
        ));

        // 8. 读取 ANI-G (ME 263) 光学诊断
        let mut optical_diag = None;
        for &ani_inst in &mib.ani_g_instances {
            if let Ok(diag) = self.query_ani_g_diagnostics(transport, family, onu_id, format, ani_inst)
            {
                optical_diag = Some(diag);
                steps.push(format!("ANI-G(0x{:04x})光模块诊断读取成功", ani_inst));
                break;
            }
        }
        if optical_diag.is_none() && mib.ani_g_instances.first().copied() != Some(0x0001) {
            if let Ok(diag) =
                self.query_ani_g_diagnostics(transport, family, onu_id, format, 0x0001)
            {
                optical_diag = Some(diag);
                steps.push("ANI-G(0x0001)光模块诊断回退读取成功".to_string());
            }
        }

        Ok(ProvisionReport {
            onu_id,
            mib,
            bound_tcont_instance: tcont_instance,
            alloc_id: spec.alloc_id,
            gem_port_id: spec.gem_port_id,
            bridged_unis,
            unlocked_unis,
            optical_diag,
            steps_executed: steps,
        })
    }
}

/// 构造 ITU-T G.988 §9.3.13 16 字节扩展 VLAN 规则条目。
pub fn build_ext_vlan_rules(mode: VlanTagMode) -> Vec<[u8; 16]> {
    match mode {
        VlanTagMode::Transparent => {
            // 规则 1：无标签帧直接透明放行（不删不加）
            let untagged = pack_ext_vlan_rule(
                0xF800_0000, // Outer filter: pri=15(无), vid=4096(不匹配)
                0xF800_0000, // Inner filter: pri=15(无), vid=4096(不匹配)
                0x000F_0000, // Outer treat: remove=0, pri=15(不加)
                0x000F_0000, // Inner treat: pri=15(不加)
            );
            // 规则 2：单层 VLAN 帧默认透明放行（不删不加）
            let single_tagged = pack_ext_vlan_rule(
                0xF800_0000,
                0xE800_0000, // Inner filter: pri=14(单标签默认), vid=4096
                0x000F_0000,
                0x000F_0000,
            );
            vec![untagged, single_tagged]
        }
        VlanTagMode::TagPvid { vlan_id, pbit } => {
            let vid = u32::from(vlan_id & 0x0FFF);
            let pri = u32::from(pbit & 0x07);
            // 无标签帧打上指定 PVID/pbit（TPID=0b100 使用 Output TPID 0x8100）
            let inner_treat = (pri << 16) | (vid << 3) | 0x04;
            let tag_untagged = pack_ext_vlan_rule(
                0xF800_0000,
                0xF800_0000,
                0x000F_0000,
                inner_treat,
            );
            vec![tag_untagged]
        }
    }
}

fn pack_ext_vlan_rule(w0: u32, w1: u32, w2: u32, w3: u32) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&w0.to_be_bytes());
    out[4..8].copy_from_slice(&w1.to_be_bytes());
    out[8..12].copy_from_slice(&w2.to_be_bytes());
    out[12..16].copy_from_slice(&w3.to_be_bytes());
    out
}

/// 解析 ITU-T G.988 Optical Line Supervision Test (`0x07`) 3 字节 TLV 记录流：
/// `[type: u8, val_hi: u8, val_lo: u8]`。
pub fn parse_optical_test_tlvs(data: &[u8], diag: &mut AniGOpticalDiag) {
    let mut idx = 0usize;
    while idx + 3 <= data.len() {
        let tag = data[idx];
        if tag == 0x00 {
            break;
        }
        let hi = data[idx + 1];
        let lo = data[idx + 2];
        match tag {
            0x01 => {
                // 供电电压: u16 * 20 mV
                let raw = u16::from_be_bytes([hi, lo]);
                diag.voltage_v = Some(f64::from(raw) * 0.02);
            }
            0x03 => {
                // 接收光功率: i16 * 0.002 dBm
                let raw = i16::from_be_bytes([hi, lo]);
                diag.rx_power_dbm = Some(f64::from(raw) * 0.002);
            }
            0x05 => {
                // 发射光功率: i16 * 0.002 dBm
                let raw = i16::from_be_bytes([hi, lo]);
                diag.tx_power_dbm = Some(f64::from(raw) * 0.002);
            }
            0x09 => {
                // 激光器偏置电流: u16 * 2 uA = 0.002 mA
                let raw = u16::from_be_bytes([hi, lo]);
                diag.bias_current_ma = Some(f64::from(raw) * 0.002);
            }
            0x0C => {
                // 光模块温度: i16 / 256 °C
                let raw = i16::from_be_bytes([hi, lo]);
                diag.temperature_c = Some(f64::from(raw) / 256.0);
            }
            _ => {}
        }
        idx += 3;
    }
}

/// 构造标准 Optical Line Supervision Test 响应 TLV 字节串（便于仿真与单元测试复用）。
pub fn encode_optical_test_tlvs(
    voltage_v: Option<f64>,
    rx_power_dbm: Option<f64>,
    tx_power_dbm: Option<f64>,
    bias_current_ma: Option<f64>,
    temperature_c: Option<f64>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(15);
    if let Some(v) = voltage_v {
        let raw = (v / 0.02).round().clamp(0.0, u16::MAX as f64) as u16;
        out.push(0x01);
        out.extend_from_slice(&raw.to_be_bytes());
    }
    if let Some(rx) = rx_power_dbm {
        let raw = (rx / 0.002).round().clamp(i16::MIN as f64, i16::MAX as f64) as i16;
        out.push(0x03);
        out.extend_from_slice(&raw.to_be_bytes());
    }
    if let Some(tx) = tx_power_dbm {
        let raw = (tx / 0.002).round().clamp(i16::MIN as f64, i16::MAX as f64) as i16;
        out.push(0x05);
        out.extend_from_slice(&raw.to_be_bytes());
    }
    if let Some(bias) = bias_current_ma {
        let raw = (bias / 0.002).round().clamp(0.0, u16::MAX as f64) as u16;
        out.push(0x09);
        out.extend_from_slice(&raw.to_be_bytes());
    }
    if let Some(temp) = temperature_c {
        let raw = (temp * 256.0).round().clamp(i16::MIN as f64, i16::MAX as f64) as i16;
        out.push(0x0C);
        out.extend_from_slice(&raw.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod loid_tests {
    use super::*;

    // Keep test frames CRC-valid after mutating individual fields, so each
    // assertion exercises the corresponding check rather than just the CRC.
    struct Reply(fn(&mut Vec<u8>));

    impl OmciTransport for Reply {
        fn exchange(&self, family: PonFamily, onu_id: u16, tx: &[u8]) -> Result<Vec<u8>> {
            assert_eq!((family, onu_id), (PonFamily::Gpon, 7));
            assert_eq!(tx.len(), 48);
            let req = OmciMessage::decode(tx, true)?;
            assert_eq!(req.format, OmciFormat::Baseline);
            assert!(req.ar && !req.ak && req.me_instance == 0 && req.tci != 0);
            let mut body = vec![0];
            if req.msg_type == OmciMsgType::Get {
                body.extend_from_slice(&req.contents[..2]);
            }
            let mut raw =
                OmciMessage::new_response(req.tci, req.msg_type, req.format, req.me_class, 0, body)
                    .encode()?;
            (self.0)(&mut raw);
            if raw.len() == 48 {
                let crc = omci_crc32(&raw[..44]);
                raw[44..].copy_from_slice(&crc.to_be_bytes());
            }
            Ok(raw)
        }
    }

    #[test]
    fn rejects_unrelated_or_invalid_frames_for_each_credential_action() {
        let master = OmciMaster::new();
        let family = PonFamily::Gpon;
        for me in [LoidMe::Ctc65530, LoidMe::Itu256] {
            let ok = Reply(|_| {});
            assert_eq!(master.get_loid(&ok, family, 7, me).unwrap(), Some([0; 24]));
            assert!(master
                .get_loid_password(&ok, family, 7, me)
                .unwrap()
                .matches(&[0; 12]));
            master.set_loid_auth_status(&ok, family, 7, me, 1).unwrap();
            for bad in [
                Reply(|r| r[0] ^= 0x80),  // TCI, including the priority bit
                Reply(|r| r[2] ^= 1),     // action
                Reply(|r| r[2] |= 0x80),  // DB
                Reply(|r| r[2] |= 0x40),  // AR
                Reply(|r| r[2] &= !0x20), // AK
                Reply(|r| r[3] = 0x0b),
                Reply(|r| r[4] ^= 1),
                Reply(|r| r[7] = 1),
                Reply(|r| r[8] = 1),
                Reply(|r| r[8] = 7), // InstanceExists is never OK for authentication
                Reply(|r| r[9] ^= 1), // mismatched mask or unexpected SET payload
                Reply(|r| r[11 + 24] = 1), // overlong even for a 24-byte LOID
                Reply(|r| r[39] = 1),
                Reply(|r| r[43] = 0),
                Reply(|r| r.truncate(44)),
                Reply(|r| r.push(0)),
            ] {
                assert!(master.get_loid(&bad, family, 7, me).is_err());
                assert!(master.get_loid_password(&bad, family, 7, me).is_err());
                assert!(master.set_loid_auth_status(&bad, family, 7, me, 1).is_err());
            }
            let long_pw = Reply(|r| r[11 + 12] = 1);
            assert!(master.get_loid_password(&long_pw, family, 7, me).is_err());
            assert!(master.set_loid_auth_status(&ok, family, 7, me, 5).is_err());
        }
    }

    #[test]
    fn unsupported_attributes_and_failed_attributes_are_distinct() {
        let master = OmciMaster::new();
        let get = |tx: Reply| master.get_loid(&tx, PonFamily::Gpon, 7, LoidMe::Itu256);
        let unsupported = Reply(|r| {
            r[8..11].copy_from_slice(&[9, 0, 0]);
            r[36..38].copy_from_slice(&0x0040u16.to_be_bytes());
        });
        assert_eq!(get(unsupported).unwrap(), None);
        for tx in [
            Reply(|r| r[8] = 4), // nonzero returned mask on an unknown ME
            Reply(|r| {
                r[8..11].copy_from_slice(&[9, 0, 0]);
                r[37] = 0x20; // different attribute unsupported
            }),
            Reply(|r| {
                r[8..11].copy_from_slice(&[9, 0, 0]);
                r[39] = 0x40; // execution failed, not unsupported
            }),
        ] {
            assert!(get(tx).is_err());
        }
    }
}
