// SPDX-License-Identifier: GPL-2.0-only
//! Multi-PON Mini-OLT public Hardware Abstraction Layer (HAL) trait & domain types.
//!
//! This module defines the stable public contract shared between the hardware HAL
//! implementations (`gpon`, `xgpon`, `epon`) and higher-level protocol/policy/daemon
//! layers (`omci`, `policy`, `mock_ont`, `daemon`).
//!
//! Design invariant: zero vendor OUI or serial-number whitelist restrictions. Any
//! standards-compliant ITU-T G.984/G.987/G.9807 or IEEE 802.3ah/802.3av ONU is
//! accepted uniformly.

use std::fmt;

/// Supported PON MAC families integrated in ZX279201 silicon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PonFamily {
    /// ITU-T G.984 GPON asymmetric (2.488 Gbps DS / 1.244 Gbps US).
    Gpon,
    /// GPON symmetric (2.488 Gbps DS / 2.488 Gbps US).
    GponSym,
    /// ITU-T G.987 XG-PON (9.953 Gbps DS / 2.488 Gbps US).
    XgPon,
    /// ITU-T G.9807.1 XGS-PON (9.953 Gbps DS / 9.953 Gbps US).
    XgsPon,
    /// IEEE 802.3ah 1G-EPON (1.25 Gbps symmetric).
    Epon1G,
    /// IEEE 802.3av 10G-EPON (10.3125 Gbps DS / 1.25 or 10.3125 Gbps US).
    Epon10G,
}

impl PonFamily {
    /// Returns `true` for GPON asymmetric or symmetric modes.
    #[inline]
    pub const fn is_gpon(self) -> bool {
        matches!(self, Self::Gpon | Self::GponSym)
    }

    /// Returns `true` for XG-PON or XGS-PON modes.
    #[inline]
    pub const fn is_xgpon(self) -> bool {
        matches!(self, Self::XgPon | Self::XgsPon)
    }

    /// Returns `true` for 1G-EPON or 10G-EPON modes.
    #[inline]
    pub const fn is_epon(self) -> bool {
        matches!(self, Self::Epon1G | Self::Epon10G)
    }

    /// Returns `true` when upstream line rate equals downstream line rate.
    #[inline]
    pub const fn is_symmetric(self) -> bool {
        matches!(self, Self::GponSym | Self::XgsPon | Self::Epon1G | Self::Epon10G)
    }

    /// Verified `ponmac_clk_gating_ctrl_reg` (`0x030074`) clock-gate value.
    #[inline]
    pub const fn clock_gate_reg_val(self) -> u32 {
        match self {
            Self::Gpon | Self::GponSym => 0x0ed0,
            Self::XgPon => 0x08e0,
            Self::XgsPon => 0x09e0,
            // Bits [3:0]: epon_ram[3] | epon_sys[2] | xepon_clk[1] | epon_clk[0]
            Self::Epon1G => 0x000d,
            // Bit [8] fec_sys | epon_ram[3] | epon_sys[2] | xepon_clk[1] | epon_clk[0]
            Self::Epon10G => 0x010f,
        }
    }

    /// Upstream GTC/XGTC frame size in bytes (125 us frame) for ITU-T PON modes.
    /// Returns `0` for EPON (which schedules in 16 ns Time Quanta instead of 125 us frames).
    #[inline]
    pub const fn upstream_frame_bytes(self) -> u32 {
        match self {
            Self::Gpon => 19_440,    // 1.24416 Gbps: 0x4bf0
            Self::GponSym => 38_880, // 2.48832 Gbps: 0x97e0
            Self::XgPon => 38_880,   // 2.48832 Gbps: 0x97e0
            Self::XgsPon => 155_520, // 9.95328 Gbps: 0x25f80
            Self::Epon1G | Self::Epon10G => 0,
        }
    }

    /// Upstream line rate in bits per second.
    #[inline]
    pub const fn upstream_rate_bps(self) -> u64 {
        match self {
            Self::Gpon => 1_244_160_000,
            Self::GponSym | Self::XgPon => 2_488_320_000,
            Self::XgsPon => 9_953_280_000,
            Self::Epon1G => 1_250_000_000,
            Self::Epon10G => 10_312_500_000,
        }
    }

    /// Default traffic Alloc-ID / LLID allocation convention for an ONU slot.
    #[inline]
    pub const fn default_traffic_alloc_id(self, onu_id: u16, tcont_idx: u16) -> u16 {
        let offset = tcont_idx.saturating_sub(1) << 5;
        match self {
            Self::Gpon | Self::GponSym => 255u16.saturating_add(onu_id).saturating_add(offset),
            Self::XgPon | Self::XgsPon => 1023u16.saturating_add(onu_id).saturating_add(offset),
            Self::Epon1G | Self::Epon10G => onu_id.saturating_add(offset),
        }
    }

    /// Default traffic GEM Port-ID / LLID convention for an ONU slot.
    #[inline]
    pub const fn default_traffic_gem_id(self, onu_id: u16, gem_idx: u16) -> u16 {
        self.default_traffic_alloc_id(onu_id, gem_idx)
    }

    /// Clean user-facing Chinese label.
    #[inline]
    pub const fn display_label(self) -> &'static str {
        match self {
            Self::Gpon => "GPON (2.5G/1.25G)",
            Self::GponSym => "对称 GPON (2.5G/2.5G)",
            Self::XgPon => "XG-PON (10G/2.5G)",
            Self::XgsPon => "XGS-PON (10G/10G)",
            Self::Epon1G => "1G-EPON",
            Self::Epon10G => "10G-EPON",
        }
    }
}

impl fmt::Display for PonFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.display_label())
    }
}

/// Unified error type for Mini-OLT HAL, bus, safety interlock, and protocol layers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OltError {
    Io(String),
    Bus(String),
    Timeout(String),
    SafetyInterlock(String),
    Protocol(String),
    InvalidArg(String),
}

impl fmt::Display for OltError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "系统 I/O 错误: {msg}"),
            Self::Bus(msg) => write!(f, "芯片总线通信错误: {msg}"),
            Self::Timeout(msg) => write!(f, "硬件操作超时: {msg}"),
            Self::SafetyInterlock(msg) => write!(f, "激光安全联锁拦截: {msg}"),
            Self::Protocol(msg) => write!(f, "PON 协议处理错误: {msg}"),
            Self::InvalidArg(msg) => write!(f, "参数无效: {msg}"),
        }
    }
}

impl std::error::Error for OltError {}

impl From<std::io::Error> for OltError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err.to_string())
    }
}

pub type Result<T> = std::result::Result<T, OltError>;

/// 8-byte ONU serial number: 4-byte ASCII vendor OUI (e.g. `HWTC`, `ZTEG`, `FHTT`, `ALCL`)
/// followed by 4-byte Vendor-Specific Serial Number (VSSN).
///
/// For EPON ONUs identified by a 6-byte Ethernet MAC address, the helper
/// [`OnuSerial::from_epon_mac`] packs `b"EP"` + 6-byte MAC without restricting any OUI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OnuSerial(pub [u8; 8]);

impl OnuSerial {
    /// Returns the 4-byte vendor OUI prefix.
    #[inline]
    pub const fn vendor_oui(&self) -> [u8; 4] {
        [self.0[0], self.0[1], self.0[2], self.0[3]]
    }

    /// Returns the 4-byte VSSN suffix.
    #[inline]
    pub const fn vssn(&self) -> [u8; 4] {
        [self.0[4], self.0[5], self.0[6], self.0[7]]
    }

    /// Formats the serial number as standard `OOOOXXXXXXXX` (4 ASCII OUI chars + 8 uppercase hex digits)
    /// when the first 4 bytes are printable ASCII, or 16 uppercase hex digits otherwise.
    pub fn to_display_string(&self) -> String {
        let oui = &self.0[..4];
        if oui.iter().all(|b| b.is_ascii_alphanumeric()) {
            format!(
                "{}{}{}{}{:02X}{:02X}{:02X}{:02X}",
                oui[0] as char,
                oui[1] as char,
                oui[2] as char,
                oui[3] as char,
                self.0[4],
                self.0[5],
                self.0[6],
                self.0[7]
            )
        } else {
            format!(
                "{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
                self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5], self.0[6], self.0[7]
            )
        }
    }

    /// Parses either 12-char `OOOOXXXXXXXX` (4 ASCII + 8 hex) or 16-char pure hex serial string.
    pub fn parse(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        let bytes = trimmed.as_bytes();
        if bytes.len() == 12 {
            let mut out = [0u8; 8];
            out[..4].copy_from_slice(&bytes[..4]);
            for i in 0..4 {
                let hex_pair = &trimmed[4 + i * 2..6 + i * 2];
                out[4 + i] = u8::from_str_radix(hex_pair, 16)
                    .map_err(|_| OltError::InvalidArg(format!("非法光猫序列号: {trimmed}")))?;
            }
            Ok(Self(out))
        } else if bytes.len() == 16 {
            let mut out = [0u8; 8];
            for i in 0..8 {
                let hex_pair = &trimmed[i * 2..i * 2 + 2];
                out[i] = u8::from_str_radix(hex_pair, 16)
                    .map_err(|_| OltError::InvalidArg(format!("非法十六进制序列号: {trimmed}")))?;
            }
            Ok(Self(out))
        } else {
            Err(OltError::InvalidArg(format!(
                "光猫序列号长度须为 12 或 16 字符，当前长度 {}",
                bytes.len()
            )))
        }
    }

    /// Encodes a 6-byte EPON ONU MAC address into an 8-byte `OnuSerial` (`b"EP"` + MAC).
    #[inline]
    pub const fn from_epon_mac(mac: [u8; 6]) -> Self {
        Self([b'E', b'P', mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]])
    }

    /// Extracts the 6-byte EPON MAC if encoded with [`Self::from_epon_mac`], otherwise last 6 bytes.
    #[inline]
    pub const fn to_epon_mac(&self) -> [u8; 6] {
        [
            self.0[2], self.0[3], self.0[4], self.0[5], self.0[6], self.0[7],
        ]
    }
}

impl fmt::Display for OnuSerial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_display_string())
    }
}

/// Lifecycle state of an ONU / ONT managed by the OLT.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnuState {
    Offline,
    Discovered,
    Ranging,
    AuthPending,
    Authenticated,
    Rejected,
    Active,
    OmciProvisioned,
    Los,
    DyingGasp,
}

impl fmt::Display for OnuState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Offline => "离线",
            Self::Discovered => "已发现",
            Self::Ranging => "测距中",
            Self::AuthPending => "认证中",
            Self::Authenticated => "已认证",
            Self::Rejected => "认证未通过",
            Self::Active => "已激活",
            Self::OmciProvisioned => "业务已下发",
            Self::Los => "光信号丢失",
            Self::DyingGasp => "掉电告警",
        };
        f.write_str(s)
    }
}

/// Hardware ranging and arrival metadata captured alongside an upstream control message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RangingMeta {
    pub rtt_bits: u32,
    pub eqd: u32,
    pub onu_id: Option<u16>,
    pub raw_status: u32,
}

/// Upstream GEM / LLID forwarding destination programmed into URSM `rsm_des_0/1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GemRoute {
    Drop = 0,
    EthData = 1,
    Omci = 2,
}

impl GemRoute {
    /// Decodes a 3-bit hardware `rsm_des` register value.
    #[inline]
    pub const fn from_hw_bits(val: u32) -> Self {
        match val & 0x7 {
            1 => Self::EthData,
            2 => Self::Omci,
            _ => Self::Drop,
        }
    }

    /// Returns the 3-bit hardware `rsm_des` register value.
    #[inline]
    pub const fn to_hw_bits(self) -> u32 {
        self as u32
    }
}

impl fmt::Display for GemRoute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Drop => "丢弃",
            Self::EthData => "以太网数据通道",
            Self::Omci => "管理控制通道",
        };
        f.write_str(s)
    }
}

/// Protocol-specific control message exchanged via [`PonMacHal::send_control`] and [`PonMacHal::poll_control`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlMsg {
    GponPloam {
        onu_id: u8,
        msg_id: u8,
        data: [u8; 10],
    },
    XgponPloam {
        onu_id: u16,
        msg_type: u8,
        seq_no: u8,
        body: [u8; 36],
        mic: [u8; 8],
    },
    EponMpcp {
        opcode: u16,
        timestamp: u32,
        llid: u16,
        payload: Vec<u8>,
    },
    EponCtcOam {
        llid: u16,
        flags: u16,
        ext_opcode: u8,
        payload: Vec<u8>,
    },
}

/// Unified upstream bandwidth grant descriptor for GPON BWmap, XG(S)-PON BWmap, and EPON MPCP GATE/EDBA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GrantEntry {
    pub alloc_or_llid: u16,
    pub start_time: u32,
    pub grant_size: u32,
    pub flags: u16,
}

/// Standard portable bitflags for [`GrantEntry::flags`].
pub mod grant_flags {
    /// First allocation of an ONU burst (preceded by preamble & delimiter).
    pub const FIRST_OF_BURST: u16 = 1 << 0;
    /// Last allocation of an ONU burst.
    pub const LAST_OF_BURST: u16 = 1 << 1;
    /// Request upstream PLOAMu (GPON/XG-PON) or Force Report (EPON).
    pub const PLOAM_OR_REPORT: u16 = 1 << 2;
    /// Enable upstream RS FEC for this burst.
    pub const FEC: u16 = 1 << 3;
    /// Request DBRu mode 0 (1-byte DBRu in GPON, DBRu enable in XG-PON).
    pub const DBR_EN: u16 = 1 << 4;
    /// Request DBRu mode 1 (2-byte DBRu in GPON).
    pub const DBR_MODE1: u16 = 1 << 5;
    /// Force Wakeup Indication (FWI).
    pub const FWI: u16 = 1 << 6;
    /// Power Leveling Sequence (PLS, GPON).
    pub const PLS: u16 = 1 << 7;
    /// Serial Number / Discovery access grant.
    pub const SN_ACCESS: u16 = 1 << 8;
    /// Ranging access grant.
    pub const RANG_ACCESS: u16 = 1 << 9;
    /// Quiet window marker (suppresses LOSi/LOFi alarms during window).
    pub const RANG_WIN: u16 = 1 << 10;
    /// Empty / quiet slot (no ONU grant emitted).
    pub const EMPTY_ACCESS: u16 = 1 << 11;
    /// End of current 125 us frame.
    pub const END_OF_FRAME: u16 = 1 << 12;
    /// End of BWmap cycle (wrap to entry 0).
    pub const END_OF_MAP: u16 = 1 << 13;
    /// Burst profile index bits `[15:14]` (0..=3).
    pub const BURST_PROFILE_SHIFT: u16 = 14;
    pub const BURST_PROFILE_MASK: u16 = 0x3 << 14;

    /// Helper: standard single-burst data grant with PLOAMu & DBRu enabled.
    pub const DEFAULT_DATA_BURST: u16 = FIRST_OF_BURST | LAST_OF_BURST | PLOAM_OR_REPORT | DBR_EN;
}

impl GrantEntry {
    /// Creates a standard single-burst upstream grant.
    #[inline]
    pub const fn new(alloc_or_llid: u16, start_time: u32, grant_size: u32, flags: u16) -> Self {
        Self {
            alloc_or_llid,
            start_time,
            grant_size,
            flags,
        }
    }

    /// Creates a normal data/PLOAM upstream grant with default single-burst flags.
    #[inline]
    pub const fn data_burst(alloc_or_llid: u16, start_time: u32, grant_size: u32) -> Self {
        Self {
            alloc_or_llid,
            start_time,
            grant_size,
            flags: grant_flags::DEFAULT_DATA_BURST,
        }
    }
}

/// Multi-PON MAC & Bandwidth Scheduling Hardware Abstraction Layer trait.
///
/// Implemented uniformly by:
/// - [`crate::gpon::GponMacHal`] (`Gpon`, `GponSym`)
/// - [`crate::xgpon::XgponMacHal`] (`XgPon`, `XgsPon`)
/// - [`crate::epon::EponMacHal`] (`Epon1G`, `Epon10G`)
pub trait PonMacHal: Send + Sync {
    fn family(&self) -> PonFamily;
    fn init_link(&self, pon: u8) -> Result<()>;
    fn set_tx_enable(&self, pon: u8, framing_en: bool, laser_on: bool) -> Result<()>;
    fn send_control(&self, pon: u8, msg: &ControlMsg, repeat: u8) -> Result<()>;
    fn poll_control(&self, pon: u8) -> Result<Option<(ControlMsg, RangingMeta)>>;
    fn open_discovery_window(&self, pon: u8, target_alloc: Option<u16>) -> Result<()>;
    fn program_bwmap(&self, pon: u8, grants: &[GrantEntry]) -> Result<()>;
    fn bind_alloc(&self, pon: u8, alloc_id: u16, onu_id: u16, enable: bool) -> Result<()>;
    fn bind_gem_ds(&self, pon: u8, gem_id: u16, onu_id: u16, aes_en: bool) -> Result<()>;
    /// Restore the all-zero GPON/XG(S)-PON downstream table entry. ONU 0 is
    /// never allocated. Also withdraw the route, upstream grant and kernel GEM.
    fn unbind_gem_ds(&self, pon: u8, gem_id: u16) -> Result<()> {
        self.bind_gem_ds(pon, gem_id, 0, false)
    }
    fn bind_gem_route(&self, pon: u8, gem_id: u16, route: GemRoute) -> Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serial_roundtrip_multi_vendor() {
        for raw in ["HWTC12345678", "ZTEG0A0B0C0D", "FHTTDEADBEEF", "ALCL00112233"] {
            let sn = OnuSerial::parse(raw).expect("valid vendor serial");
            assert_eq!(sn.to_display_string(), raw);
            assert_eq!(sn.vendor_oui(), raw.as_bytes()[..4]);
        }
        let hex = OnuSerial::parse("0102030405060708").expect("pure hex serial");
        assert_eq!(hex.0, [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(hex.to_display_string(), "0102030405060708");
    }

    #[test]
    fn epon_mac_serial_conversion() {
        let mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let sn = OnuSerial::from_epon_mac(mac);
        assert_eq!(sn.to_epon_mac(), mac);
    }

    #[test]
    fn family_constants_match_silicon_spec() {
        assert_eq!(PonFamily::Gpon.clock_gate_reg_val(), 0x0ed0);
        assert_eq!(PonFamily::GponSym.clock_gate_reg_val(), 0x0ed0);
        assert_eq!(PonFamily::XgPon.clock_gate_reg_val(), 0x08e0);
        assert_eq!(PonFamily::XgsPon.clock_gate_reg_val(), 0x09e0);
        assert_eq!(PonFamily::Gpon.upstream_frame_bytes(), 19_440);
        assert_eq!(PonFamily::GponSym.upstream_frame_bytes(), 38_880);
        assert_eq!(PonFamily::XgPon.upstream_frame_bytes(), 38_880);
        assert_eq!(PonFamily::XgsPon.upstream_frame_bytes(), 155_520);
        assert_eq!(PonFamily::Gpon.default_traffic_alloc_id(1, 1), 256);
        assert_eq!(PonFamily::XgPon.default_traffic_alloc_id(1, 1), 1024);
    }

    #[test]
    fn gem_route_hw_bits() {
        assert_eq!(GemRoute::from_hw_bits(0), GemRoute::Drop);
        assert_eq!(GemRoute::from_hw_bits(1), GemRoute::EthData);
        assert_eq!(GemRoute::from_hw_bits(2), GemRoute::Omci);
        assert_eq!(GemRoute::EthData.to_hw_bits(), 1);
        assert_eq!(GemRoute::Omci.to_hw_bits(), 2);
    }
}
