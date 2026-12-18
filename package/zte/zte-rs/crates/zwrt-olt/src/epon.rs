// SPDX-License-Identifier: GPL-2.0-only
//! 1G-EPON (IEEE 802.3ah) & 10G-EPON (IEEE 802.3av) MAC HAL, MPCP & CTC 3.0 Transparent Bridge FSM
//! for ZX279201 (`EURX`/`EDTX`/`XEURX`/`XEDTX`/`EDBA`/`MPCP`).
//!
//! Built directly from the verified ZX279201 silicon register database (`fpp_regs.json`),
//! replacing the stubbed-out OEM EPON hooks with a complete clean-room Rust implementation.
//! Zero vendor OUI restrictions — any standards-compliant 1G/10G-EPON ONU is supported.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};

use crate::bus::Zx279201Bus;
use crate::fabric;
use crate::hal::{
    grant_flags, ControlMsg, GemRoute, GrantEntry, OltError, OnuSerial, OnuState, PonFamily,
    PonMacHal, RangingMeta, Result,
};
use crate::regs::{
    self, epon as reg, gpon as gpon_reg, top, EponDynamicCfgEntry, EponLlidCfgEntry,
    EponLocalTlvEntry, EponSsaGrantEntry, IndirBase,
};

/// IEEE 802.3ah / 802.3av EtherTypes & Multicast Slow/Control MACs.
pub const ETHERTYPE_MPCP: u16 = 0x8808;
pub const ETHERTYPE_SLOW_PROTO: u16 = 0x8809;
pub const SLOW_PROTO_SUBTYPE_OAM: u8 = 0x03;
pub const MPCP_MULTICAST_DA: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x01];
pub const OAM_MULTICAST_DA: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x02];
pub const EPON_BROADCAST_LLID: u16 = 0x7fff;
pub const EPON_MAX_LLID_IDX: u16 = 1023;
pub const CTC_OUI: [u8; 3] = [0x11, 0x11, 0x11];

/// Default OLT MAC address used in MPCP/OAM hardware registers.
pub const DEFAULT_OLT_MAC: [u8; 6] = [0x00, 0xd0, 0xd0, 0x27, 0x92, 0x01];

/// IEEE 802.3ah / 802.3av MPCP opcodes.
pub mod mpcp_opcode {
    pub const GATE: u16 = 0x0002;
    pub const REPORT: u16 = 0x0003;
    pub const REGISTER_REQ: u16 = 0x0004;
    pub const REGISTER: u16 = 0x0005;
    pub const REGISTER_ACK: u16 = 0x0006;
}

/// IEEE 802.3ah OAM codes & China Telecom CTC 3.0 extended opcodes.
pub mod ctc_oam {
    pub const OAM_CODE_INFO: u8 = 0x00;
    pub const OAM_CODE_ORG_SPECIFIC: u8 = 0xfe;

    pub const EXT_OPCODE_INFO: u8 = 0x00;
    pub const EXT_OPCODE_GET_REQ: u8 = 0x01;
    pub const EXT_OPCODE_GET_RESP: u8 = 0x02;
    pub const EXT_OPCODE_SET_REQ: u8 = 0x03;
    pub const EXT_OPCODE_SET_RESP: u8 = 0x04;

    pub const BRANCH_STD_ATTR: u8 = 0x07;
    pub const BRANCH_CTC_EXT: u8 = 0xc7;
    pub const LEAF_ETH_PORT_ADMIN: u16 = 0x0025;
    pub const LEAF_CTC_VLAN_MODE: u16 = 0x0042;
    pub const VLAN_MODE_TRANSPARENT: u8 = 0x00;
}

// ============================================================================
// IEEE 802.3ah / 802.3av 64-Byte MPCP & CTC 3.0 OAM Wire Codecs
// ============================================================================

/// Encodes a 64-byte IEEE 802.3ah/802.3av MPCP PDU Ethernet frame (`EtherType = 0x8808`).
pub fn encode_mpcp_frame(
    da: [u8; 6],
    sa: [u8; 6],
    opcode: u16,
    timestamp_tq: u32,
    payload: &[u8],
) -> [u8; 60] {
    let mut frame = [0u8; 60]; // 60 bytes without 4-byte FCS (= 64B Ethernet frame on wire)
    frame[0..6].copy_from_slice(&da);
    frame[6..12].copy_from_slice(&sa);
    frame[12..14].copy_from_slice(&ETHERTYPE_MPCP.to_be_bytes());
    frame[14..16].copy_from_slice(&opcode.to_be_bytes());
    frame[16..20].copy_from_slice(&timestamp_tq.to_be_bytes());
    let copy_len = payload.len().min(40);
    frame[20..20 + copy_len].copy_from_slice(&payload[..copy_len]);
    frame
}

/// Decodes a raw MPCP Ethernet frame (`EtherType = 0x8808`) into `(sa, opcode, timestamp_tq, payload40)`.
pub fn decode_mpcp_frame(frame: &[u8]) -> Result<([u8; 6], u16, u32, [u8; 40])> {
    if frame.len() < 60 {
        return Err(OltError::Protocol(format!(
            "EPON MPCP 帧过短 ({} 字节，需 >= 60 字节)",
            frame.len()
        )));
    }
    let etype = u16::from_be_bytes([frame[12], frame[13]]);
    if etype != ETHERTYPE_MPCP {
        return Err(OltError::Protocol(format!(
            "非 MPCP 报文: EtherType=0x{etype:04x}"
        )));
    }
    let mut sa = [0u8; 6];
    sa.copy_from_slice(&frame[6..12]);
    let opcode = u16::from_be_bytes([frame[14], frame[15]]);
    let timestamp = u32::from_be_bytes([frame[16], frame[17], frame[18], frame[19]]);
    let mut payload = [0u8; 40];
    payload.copy_from_slice(&frame[20..60]);
    Ok((sa, opcode, timestamp, payload))
}

/// Builds an MPCP Discovery or Normal `GATE` payload (`flags`, `start_time_tq`, `grant_len_tq`, `sync_time_tq`).
pub fn build_mpcp_gate_payload(
    is_discovery: bool,
    force_report: bool,
    start_time_tq: u32,
    grant_len_tq: u16,
    sync_time_tq: u16,
) -> Vec<u8> {
    let mut flags: u8 = 1; // 1 grant
    if is_discovery {
        flags |= 1 << 3;
    }
    if force_report {
        flags |= 1 << 4;
    }
    let mut p = Vec::with_capacity(11);
    p.push(flags);
    p.extend_from_slice(&start_time_tq.to_be_bytes());
    p.extend_from_slice(&grant_len_tq.to_be_bytes());
    p.extend_from_slice(&sync_time_tq.to_be_bytes());
    p
}

/// Builds an MPCP `REGISTER` (`0x0005`) payload assigning `llid` with flags (`1` = register, `3` = deregister).
pub fn build_mpcp_register_payload(
    assigned_llid: u16,
    flags: u8,
    sync_time_tq: u16,
    echoed_pending_grants: u8,
) -> Vec<u8> {
    let mut p = Vec::with_capacity(6);
    p.extend_from_slice(&assigned_llid.to_be_bytes());
    p.push(flags);
    p.extend_from_slice(&sync_time_tq.to_be_bytes());
    p.push(echoed_pending_grants);
    p
}

/// Encodes a CTC 3.0 Organization-Specific OAMPDU (`EtherType = 0x8809`, subtype `0x03`, code `0xFE`).
pub fn encode_ctc_oam_frame(
    sa: [u8; 6],
    flags: u16,
    ext_opcode: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(60.max(22 + payload.len()));
    frame.extend_from_slice(&OAM_MULTICAST_DA);
    frame.extend_from_slice(&sa);
    frame.extend_from_slice(&ETHERTYPE_SLOW_PROTO.to_be_bytes());
    frame.push(SLOW_PROTO_SUBTYPE_OAM);
    frame.extend_from_slice(&flags.to_be_bytes());
    frame.push(ctc_oam::OAM_CODE_ORG_SPECIFIC);
    frame.extend_from_slice(&CTC_OUI);
    frame.push(ext_opcode);
    frame.extend_from_slice(payload);
    if frame.len() < 60 {
        frame.resize(60, 0);
    }
    frame
}

/// Builds a CTC 3.0 `SetRequest` payload configuring transparent bridge VLAN mode on UNI port `uni_port`.
pub fn build_ctc_transparent_bridge_tlv(uni_port: u8) -> Vec<u8> {
    vec![
        // Object context TLV: branch 0x36, leaf 0x0001 (Ethernet UNI port instance)
        0x36,
        0x00,
        0x01,
        0x01,
        uni_port,
        // Attribute: CTC Extended VLAN Mode (`branch=0xC7, leaf=0x0042, width=1, mode=0x00 Transparent`)
        ctc_oam::BRANCH_CTC_EXT,
        (ctc_oam::LEAF_CTC_VLAN_MODE >> 8) as u8,
        (ctc_oam::LEAF_CTC_VLAN_MODE & 0xff) as u8,
        0x01,
        ctc_oam::VLAN_MODE_TRANSPARENT,
        // Unlock Ethernet UNI port admin state (`branch=0x07, leaf=0x0025, width=4, val=1 enable`)
        ctc_oam::BRANCH_STD_ATTR,
        (ctc_oam::LEAF_ETH_PORT_ADMIN >> 8) as u8,
        (ctc_oam::LEAF_ETH_PORT_ADMIN & 0xff) as u8,
        0x04,
        0x00,
        0x00,
        0x00,
        0x01,
        // End-of-TLV marker
        0x00,
    ]
}

/// Computes EPON Round-Trip Time in 16 ns Time Quanta (`rtt_tq = rx_ts.wrapping_sub(echo_ts)`),
/// converted to bits for [`RangingMeta::rtt_bits`] (16 ns * 1.25 Gbps = 20 bits; 10G = 165 bits).
#[inline]
pub const fn epon_rtt_tq_to_bits(family: PonFamily, rtt_tq: u32) -> u32 {
    match family {
        PonFamily::Epon10G => rtt_tq.saturating_mul(165),
        _ => rtt_tq.saturating_mul(20),
    }
}

/// Queued upstream EPON control packet for host/hardware bridge exchange & unit-test injection.
#[derive(Debug, Clone, PartialEq, Eq)]
struct EponControlQueue {
    rx: VecDeque<(ControlMsg, RangingMeta)>,
    tx: Vec<ControlMsg>,
}

impl Default for EponControlQueue {
    fn default() -> Self {
        Self {
            rx: VecDeque::new(),
            tx: Vec::new(),
        }
    }
}

/// ZX279201 1G-EPON & 10G-EPON MAC HAL (`EURX`/`EDTX`/`XEURX`/`XEDTX`/`EDBA`/`MPCP`).
pub struct EponMacHal {
    bus: Arc<dyn Zx279201Bus>,
    family: PonFamily,
    olt_mac: [u8; 6],
    ctrl_queue: Mutex<EponControlQueue>,
}

impl EponMacHal {
    /// Creates an EPON HAL for [`PonFamily::Epon1G`] or [`PonFamily::Epon10G`].
    pub fn new(bus: Arc<dyn Zx279201Bus>, family: PonFamily) -> Result<Self> {
        if !family.is_epon() {
            return Err(OltError::InvalidArg(format!(
                "EPON 驱动不支持制式 {family}"
            )));
        }
        Ok(Self {
            bus,
            family,
            olt_mac: DEFAULT_OLT_MAC,
            ctrl_queue: Mutex::new(EponControlQueue::default()),
        })
    }

    pub fn with_olt_mac(mut self, mac: [u8; 6]) -> Self {
        self.olt_mac = mac;
        self
    }

    pub fn olt_mac(&self) -> [u8; 6] {
        self.olt_mac
    }

    pub fn bus(&self) -> &Arc<dyn Zx279201Bus> {
        &self.bus
    }

    /// Injects a received upstream MPCP or CTC OAM control frame (from host raw socket or simulation).
    pub fn push_rx_control(&self, msg: ControlMsg, meta: RangingMeta) {
        self.ctrl_queue.lock().unwrap().rx.push_back((msg, meta));
    }

    /// Returns all transmitted MPCP/OAM control messages recorded by this HAL.
    pub fn tx_control_log(&self) -> Vec<ControlMsg> {
        self.ctrl_queue.lock().unwrap().tx.clone()
    }

    /// Reads hardware RTT from `MPCP rtt_ram` (`REG 2538`, `sub=2`, `wcnt=2`) for an LLID.
    pub fn read_hw_rtt_tq(&self, pon: u8, llid: u16) -> Result<u32> {
        fabric::validate_pon_port(pon)?;
        if llid > EPON_MAX_LLID_IDX {
            return Err(OltError::InvalidArg(format!("LLID 超出范围: {llid}")));
        }
        let words = self.bus.pon_indir_read(
            IndirBase::EponMpcp,
            pon,
            reg::SUB_MPCP_RTT_RAM,
            llid as u32,
            2,
        )?;
        Ok(words[1])
    }

    /// Programs ONU MAC address + downstream rate into `MPCP llid_cfg_table` (`REG 2536`, `sub=0`).
    pub fn program_llid_mac(&self, pon: u8, llid: u16, onu_mac: [u8; 6]) -> Result<()> {
        fabric::validate_pon_port(pon)?;
        if llid > EPON_MAX_LLID_IDX {
            return Err(OltError::InvalidArg(format!("LLID 超出范围: {llid}")));
        }
        let entry = EponLlidCfgEntry {
            dn_rate_10g: self.family == PonFamily::Epon10G,
            onu_mac,
        };
        self.bus.pon_indir_write(
            IndirBase::EponMpcp,
            pon,
            reg::SUB_MPCP_LLID_CFG_TABLE,
            llid as u32,
            &entry.encode_words(),
        )?;
        if self.family == PonFamily::Epon10G {
            // Also populate 10G-EPON `XEURX_MAC sa_table` (`REG 2437`, `sub=1`)
            let sa_hi = ((onu_mac[0] as u32) << 8) | (onu_mac[1] as u32);
            let sa_lo = u32::from_be_bytes([onu_mac[2], onu_mac[3], onu_mac[4], onu_mac[5]]);
            self.bus.pon_indir_write(
                IndirBase::EponXeurxMac,
                pon,
                reg::SUB_XEURX_MAC_SA_TABLE,
                llid as u32,
                &[sa_hi, sa_lo],
            )?;
        }
        Ok(())
    }

    /// Programs OAM local TLV enable state in `MPCP localtlv_ram` (`REG 2541`, `sub=5`).
    pub fn program_local_oam_tlv(&self, pon: u8, llid: u16, entry: EponLocalTlvEntry) -> Result<()> {
        fabric::validate_pon_port(pon)?;
        if llid > EPON_MAX_LLID_IDX {
            return Err(OltError::InvalidArg(format!("LLID 超出范围: {llid}")));
        }
        self.bus.pon_indir_write(
            IndirBase::EponMpcp,
            pon,
            reg::SUB_MPCP_LOCALTIV_RAM,
            llid as u32,
            &entry.encode_words(),
        )
    }

    fn init_epon_mac_edba_mpcp(&self, pon: u8) -> Result<()> {
        let is_10g = self.family == PonFamily::Epon10G;

        // 1. 1G-EPON EURX & EDTX (`0x030200`, `0x030400`)
        self.bus
            .write32(regs::pon_reg(reg::EURX_EMAC_CFG, pon), (1 << 2) | 1)?; // bit_order_up=1, rx_en=1
        // Transfer REPORT, Dying Gasp, Heartbeat, REG_ACK, and data to CPU/TM (`pon2tm_en[10]=1`)
        self.bus
            .write32(regs::pon_reg(reg::EURX_TRANS_CFG, pon), (1 << 10) | 0x3f)?;
        // Keep 1G EDTX laser OFF (`pondis[0]=1`) until explicit `set_tx_enable`
        self.bus.write32(
            regs::pon_reg(reg::EDTX_TX_CFG, pon),
            reg::EDTX_TX_CFG_SHIFTEN | reg::EDTX_TX_CFG_PONDIS,
        )?;
        self.bus.write32(regs::pon_reg(reg::EDTX_IDLECNT, pon), 12)?;

        // 2. 10G-EPON XEURX & XEDTX (`0x030600..0x0309ff`) when in 10G-EPON mode
        if is_10g {
            self.bus
                .write32(regs::pon_reg(reg::XEURX_PCS_URX_CFG, pon), (1 << 3) | (1 << 2) | 1)?;
            self.bus
                .write32(regs::pon_reg(reg::XEURX_MAC_TRANS_CFG, pon), (1 << 10) | 0x3f)?;
            // Keep 10G PCS laser OFF (`pondis[0]=1`)
            self.bus.write32(
                regs::pon_reg(reg::XEDTX_PCS_TX_CFG, pon),
                reg::XEDTX_PCS_SHIFTEN
                    | reg::XEDTX_PCS_FECEN
                    | reg::XEDTX_PCS_SCREN
                    | reg::XEDTX_PCS_PONDIS,
            )?;
            self.bus.write32(regs::pon_reg(reg::XEDTX_MAC_TX_CFG, pon), 0)?;
            let sa0 = ((self.olt_mac[0] as u32) << 8) | (self.olt_mac[1] as u32);
            let sa1 = u32::from_be_bytes([
                self.olt_mac[2],
                self.olt_mac[3],
                self.olt_mac[4],
                self.olt_mac[5],
            ]);
            self.bus.write32(regs::pon_reg(reg::XEDTX_MAC_DTX_SA0, pon), sa0)?;
            self.bus.write32(regs::pon_reg(reg::XEDTX_MAC_DTX_SA1, pon), sa1)?;
            self.bus.write32(regs::pon_reg(reg::XEDTX_MAC_LLID_BASE, pon), 0)?;
        }

        // 3. EDBA (`0x030a10..0x030a1d`): 1ms cycle = 62,500 TQ (16 ns/TQ), sync=32 TQ, guard=64 TQ
        self.bus.write32(regs::pon_reg(reg::EDBA_MODE, pon), 0)?; // SSA mode, disabled during init
        self.bus
            .write32(regs::pon_reg(reg::EDBA_CYCLE_LEN, pon), 62_500)?;
        self.bus
            .write32(regs::pon_reg(reg::EDBA_CALC_LEN, pon), 62_000)?;
        self.bus
            .write32(regs::pon_reg(reg::EDBA_SYNCTIME, pon), (64 << 16) | 32)?;
        self.bus
            .write32(regs::pon_reg(reg::EDBA_GUARDTIME, pon), 64)?;
        self.bus.write32(
            regs::pon_reg(reg::EDBA_DISCY_GATE2_LEN, pon),
            ((is_10g as u32) << 25) | (1024 << 8) | 64,
        )?;

        // 4. MPCP Engine (`0x030e00..0x030e3d`): OLT MAC, RTT bounds, discovery timing, CTC OUI
        let mac_lo = u32::from_be_bytes([
            self.olt_mac[2],
            self.olt_mac[3],
            self.olt_mac[4],
            self.olt_mac[5],
        ]);
        let mac_hi = ((self.olt_mac[0] as u32) << 8) | (self.olt_mac[1] as u32);
        self.bus
            .write32(regs::pon_reg(reg::MPCP_UNICAST_DA_EN, pon), (1 << 5) | (1 << 1) | 1)?;
        self.bus
            .write32(regs::pon_reg(reg::MPCP_OLT_MAC_CFG0, pon), mac_lo)?;
        self.bus
            .write32(regs::pon_reg(reg::MPCP_OLT_MAC_CFG1, pon), mac_hi)?;
        self.bus
            .write32(regs::pon_reg(reg::MPCP_DBA_LEADTIME, pon), 256)?;
        self.bus
            .write32(regs::pon_reg(reg::MPCP_DISCOV_RTT_CFG, pon), (15_000 << 16) | 16)?;
        self.bus
            .write32(regs::pon_reg(reg::MPCP_SYNC_TIME_1G, pon), 32)?;
        self.bus
            .write32(regs::pon_reg(reg::MPCP_SYNC_TIME_10G, pon), 64)?;
        self.bus
            .write32(regs::pon_reg(reg::MPCP_DMPCP_DISCOV_LEN, pon), 1024)?;
        self.bus
            .write32(regs::pon_reg(reg::MPCP_DISCOV_INTERVAL, pon), 62_500)?;
        self.bus
            .write32(regs::pon_reg(reg::MPCP_OAM_SA, pon), mac_lo)?;
        self.bus.write32(
            regs::pon_reg(reg::MPCP_OAM_CFG, pon),
            (mac_hi << 16) | (0x00 << 8) | 0x01,
        )?;
        let oui_val =
            ((CTC_OUI[0] as u32) << 16) | ((CTC_OUI[1] as u32) << 8) | (CTC_OUI[2] as u32);
        self.bus
            .write32(regs::pon_reg(reg::MPCP_OAM_OUI, pon), oui_val)?;

        fabric::check_chip_alive(self.bus.as_ref(), "Stage C/D EPON MAC/EDBA/MPCP 配置后")?;
        Ok(())
    }
}

impl PonMacHal for EponMacHal {
    fn family(&self) -> PonFamily {
        self.family
    }

    fn init_link(&self, pon: u8) -> Result<()> {
        fabric::validate_pon_port(pon)?;
        fabric::probe_chip(self.bus.as_ref())?;
        fabric::init_stage_a(self.bus.as_ref(), pon, self.family)?;
        fabric::init_stage_b(self.bus.as_ref(), pon, self.family)?;
        self.init_epon_mac_edba_mpcp(pon)?;
        fabric::init_stage_e_ursm_enable(self.bus.as_ref(), pon, self.family)?;
        Ok(())
    }

    fn set_tx_enable(&self, pon: u8, framing_en: bool, laser_on: bool) -> Result<()> {
        fabric::validate_pon_port(pon)?;
        let edtx_cfg = regs::pon_reg(reg::EDTX_TX_CFG, pon);
        let xedtx_pcs_cfg = regs::pon_reg(reg::XEDTX_PCS_TX_CFG, pon);
        let xedtx_mac_cfg = regs::pon_reg(reg::XEDTX_MAC_TX_CFG, pon);

        if laser_on {
            if !self.bus.is_laser_allowed() {
                self.bus
                    .modify32(edtx_cfg, 0, reg::EDTX_TX_CFG_PONDIS)?;
                if self.family == PonFamily::Epon10G {
                    self.bus
                        .modify32(xedtx_pcs_cfg, 0, reg::XEDTX_PCS_PONDIS)?;
                }
                return Err(OltError::SafetyInterlock(
                    "EPON 激光安全联锁未解锁，禁止开启光发射".to_string(),
                ));
            }
            let legacy_dis = self.bus.read32(top::REG_MINIOLT_TX_DIS)?;
            if (legacy_dis & top::MINIOLT_TX_DIS_BIT) != 0 {
                return Err(OltError::SafetyInterlock(
                    "硬件主关光位处于关断状态，禁止开启 EPON 下行激光".to_string(),
                ));
            }
        }

        // Program 1G EDTX (`0x030400` shares address with GPON `dtx_tx_cfg` for kernel 765 interlock)
        let mut v1g = reg::EDTX_TX_CFG_SHIFTEN;
        if framing_en {
            v1g |= reg::EDTX_TX_CFG_TXEN;
        }
        if !laser_on {
            v1g |= reg::EDTX_TX_CFG_PONDIS;
        }
        self.bus.write32(edtx_cfg, v1g)?;

        if self.family == PonFamily::Epon10G {
            let mut vpcs = reg::XEDTX_PCS_SHIFTEN | reg::XEDTX_PCS_FECEN | reg::XEDTX_PCS_SCREN;
            if !laser_on {
                vpcs |= reg::XEDTX_PCS_PONDIS;
            }
            self.bus.write32(xedtx_pcs_cfg, vpcs)?;
            self.bus.write32(
                xedtx_mac_cfg,
                if framing_en { reg::XEDTX_MAC_TXEN } else { 0 },
            )?;
        } else {
            // Ensure 10G PCS stays off in 1G-EPON mode
            let _ = self.bus.modify32(
                regs::pon_reg(gpon_reg::GDTX_TX_CFG, pon),
                0,
                if laser_on { 0 } else { gpon_reg::GDTX_TX_CFG_PONDIS_SOFT },
            );
        }
        Ok(())
    }

    fn send_control(&self, pon: u8, msg: &ControlMsg, repeat: u8) -> Result<()> {
        fabric::validate_pon_port(pon)?;
        match msg {
            ControlMsg::EponMpcp { llid, .. } => {
                // Record transmitted MPCPDU; when binding OAM/MPCP parameters, mirror to hardware
                let times = repeat.clamp(1, 3);
                let mut q = self.ctrl_queue.lock().unwrap();
                for _ in 0..times {
                    q.tx.push(msg.clone());
                }
                if *llid <= EPON_MAX_LLID_IDX {
                    // Ensure MPCP unicast/multigate mode stays active
                    self.bus.modify32(
                        regs::pon_reg(reg::MPCP_UNICAST_DA_EN, pon),
                        0,
                        (1 << 5) | 1,
                    )?;
                }
                Ok(())
            }
            ControlMsg::EponCtcOam { llid, flags, .. } => {
                if *llid <= EPON_MAX_LLID_IDX {
                    self.program_local_oam_tlv(
                        pon,
                        *llid,
                        EponLocalTlvEntry {
                            flags: *flags,
                            state: 0x04, // SEND_ANY
                            oam_config: 0x05ee,
                            oam_en: true,
                        },
                    )?;
                }
                let times = repeat.clamp(1, 3);
                let mut q = self.ctrl_queue.lock().unwrap();
                for _ in 0..times {
                    q.tx.push(msg.clone());
                }
                Ok(())
            }
            _ => Err(OltError::Protocol(
                "EPON HAL 仅接受 EPON MPCP 或 CTC OAM 控制消息".to_string(),
            )),
        }
    }

    fn poll_control(&self, pon: u8) -> Result<Option<(ControlMsg, RangingMeta)>> {
        fabric::validate_pon_port(pon)?;
        let item = self.ctrl_queue.lock().unwrap().rx.pop_front();
        if let Some((msg, mut meta)) = item {
            // Enrich with hardware RTT from `MPCP rtt_ram` if an LLID is present and rtt_bits == 0
            if meta.rtt_bits == 0 {
                if let ControlMsg::EponMpcp { llid, .. } = &msg {
                    if *llid <= EPON_MAX_LLID_IDX {
                        let hw_rtt_tq = self.read_hw_rtt_tq(pon, *llid)?;
                        if hw_rtt_tq > 0 {
                            meta.rtt_bits = epon_rtt_tq_to_bits(self.family, hw_rtt_tq);
                        }
                    }
                }
            }
            Ok(Some((msg, meta)))
        } else {
            Ok(None)
        }
    }

    fn open_discovery_window(&self, pon: u8, target_alloc: Option<u16>) -> Result<()> {
        fabric::validate_pon_port(pon)?;
        let is_10g = self.family == PonFamily::Epon10G;
        // `olt_discov_mode`: bit 0 = 1G discovery, bit 1 = 10G/1G, bit 2 = 10G/10G
        let discov_mode: u32 = if is_10g { 0x04 } else { 0x01 };
        self.bus
            .write32(regs::pon_reg(reg::MPCP_OLT_DISCOV_MODE, pon), discov_mode)?;
        self.bus
            .write32(regs::pon_reg(reg::MPCP_DMPCP_DISCOV_LEN, pon), 1024)?;
        // Enable discovery GATE generation (`discov_en[31] = 1`, `discov_num_cfg[2:0] = 1`)
        self.bus
            .write32(regs::pon_reg(reg::MPCP_DISCOV_NUM_CFG, pon), (1 << 31) | 1)?;
        self.bus.write32(
            regs::pon_reg(reg::EDBA_DISCY_GATE2_LEN, pon),
            ((is_10g as u32) << 25) | (1024 << 8) | 64,
        )?;

        // Also queue an explicit IEEE 802.3ah/av Discovery GATE message in control plane
        let llid = target_alloc.unwrap_or(EPON_BROADCAST_LLID);
        let gate_payload = build_mpcp_gate_payload(true, false, 0, 1024, if is_10g { 64 } else { 32 });
        self.send_control(
            pon,
            &ControlMsg::EponMpcp {
                opcode: mpcp_opcode::GATE,
                timestamp: 0,
                llid,
                payload: gate_payload,
            },
            1,
        )
    }

    fn program_bwmap(&self, pon: u8, grants: &[GrantEntry]) -> Result<()> {
        fabric::validate_pon_port(pon)?;
        if grants.len() > 64 {
            return Err(OltError::InvalidArg(format!(
                "EPON EDBA SSA 授权数量 {} 超出硬件容量 64",
                grants.len()
            )));
        }

        let cpu_ctrl = regs::pon_reg(reg::EDBA_CPU_CTRL, pon);
        let chs = regs::pon_reg(reg::EDBA_CHS, pon);
        let is_10g = self.family == PonFamily::Epon10G;

        // Request EDBA table ownership
        self.bus.write32(cpu_ctrl, 1)?;
        let mut ack = false;
        for _ in 0..5_000 {
            let v = fabric::reject_all_ones_spi(self.bus.read32(chs)?, chs, "EPON EDBA 授权等待")?;
            if (v & 0x3) != 0 {
                ack = true;
                break;
            }
        }
        if !ack {
            let _ = self.bus.write32(cpu_ctrl, 0);
            return Err(OltError::Timeout("等待 EPON EDBA 授权表总线超时".to_string()));
        }

        if grants.is_empty() {
            let empty = EponSsaGrantEntry {
                end_of_cycle: true,
                laser_on: 32,
                laser_off: 32,
                force_report: false,
                rate_mode_10g: is_10g,
                grant_length_tq: 64,
                llid: EPON_BROADCAST_LLID,
            };
            self.bus.pon_indir_write(
                IndirBase::EponEdba,
                pon,
                reg::SUB_EDBA_SSA_CFG_RAM,
                0,
                &empty.encode_words(),
            )?;
            self.bus.write32(regs::pon_reg(reg::EDBA_CYCMAP, pon), 0)?;
        } else {
            let last = grants.len() - 1;
            for (idx, g) in grants.iter().enumerate() {
                let entry = EponSsaGrantEntry {
                    end_of_cycle: idx == last,
                    laser_on: 32,
                    laser_off: 32,
                    force_report: (g.flags & grant_flags::PLOAM_OR_REPORT) != 0,
                    rate_mode_10g: is_10g,
                    grant_length_tq: g.grant_size.clamp(64, 0x3ffff),
                    llid: g.alloc_or_llid & 0x7fff,
                };
                self.bus.pon_indir_write(
                    IndirBase::EponEdba,
                    pon,
                    reg::SUB_EDBA_SSA_CFG_RAM,
                    idx as u32,
                    &entry.encode_words(),
                )?;
            }
            let access_cnt = (grants.len() as u32) & 0x3f;
            self.bus
                .write32(regs::pon_reg(reg::EDBA_CYCMAP, pon), access_cnt << 12)?;
        }

        // Enable EDBA SSA scheduler (`dba_mode[1]=0`, `dba_en[0]=1`)
        self.bus.write32(regs::pon_reg(reg::EDBA_MODE, pon), 1)?;
        self.bus.write32(cpu_ctrl, 0)?;
        Ok(())
    }

    fn bind_alloc(&self, pon: u8, alloc_id: u16, onu_id: u16, enable: bool) -> Result<()> {
        fabric::validate_pon_port(pon)?;
        let llid = alloc_id;
        if llid > EPON_MAX_LLID_IDX {
            return Err(OltError::InvalidArg(format!(
                "EPON LLID {llid} 超出硬件表范围 (0..={EPON_MAX_LLID_IDX})"
            )));
        }
        let is_10g = self.family == PonFamily::Epon10G;

        // 1. EDBA `dynamic_cfg_ram` (`REG 2534`, `sub=2`)
        let dyn_entry = EponDynamicCfgEntry {
            rate_mode_10g: is_10g,
            laser_on: 32,
            laser_off: 32,
            fec_en_1g: false,
            alloc_en: enable,
        };
        self.bus.pon_indir_write(
            IndirBase::EponEdba,
            pon,
            reg::SUB_EDBA_DYNAMIC_CFG_RAM,
            llid as u32,
            &[dyn_entry.encode()],
        )?;

        // 2. Downstream EDTX `llid_onuid_tbl` (`REG 2427`, `sub=3`)
        self.bus.pon_indir_write(
            IndirBase::EponEdtx,
            pon,
            reg::SUB_EDTX_LLID_ONUID_TBL,
            llid as u32,
            &[(onu_id as u32) & 0x7f],
        )?;

        // 3. 10G-EPON `XEURX_PCS llid_onuid_inflection` (`REG 2434`, `sub=1`)
        if is_10g {
            self.bus.pon_indir_write(
                IndirBase::EponXeurxPcs,
                pon,
                reg::SUB_XEURX_PCS_LLID_ONUID,
                llid as u32,
                &[(onu_id as u32) & 0xff],
            )?;
        }
        Ok(())
    }

    fn bind_gem_ds(&self, pon: u8, gem_id: u16, onu_id: u16, aes_en: bool) -> Result<()> {
        fabric::validate_pon_port(pon)?;
        let llid = gem_id;
        if llid > EPON_MAX_LLID_IDX {
            return Err(OltError::InvalidArg(format!(
                "EPON 下行 LLID {llid} 超出范围 (0..={EPON_MAX_LLID_IDX})"
            )));
        }
        // Program downstream encryption enable bit `[129]` (`wcnt = 5` words, big-word-first: word[0] bit 1)
        let enc_words = [if aes_en { 1u32 << 1 } else { 0u32 }, 0, 0, 0, 0];
        if self.family == PonFamily::Epon10G {
            self.bus.pon_indir_write(
                IndirBase::EponXedtxMac,
                pon,
                reg::SUB_XEDTX_MAC_ENCRYPT_CFG,
                llid as u32,
                &enc_words,
            )?;
        } else {
            self.bus.pon_indir_write(
                IndirBase::EponEdtx,
                pon,
                reg::SUB_EDTX_ENCRYPT_CFG,
                llid as u32,
                &enc_words,
            )?;
            self.bus.pon_indir_write(
                IndirBase::EponEdtx,
                pon,
                reg::SUB_EDTX_LLID_ONUID_TBL,
                llid as u32,
                &[(onu_id as u32) & 0x7f],
            )?;
        }
        Ok(())
    }

    fn bind_gem_route(&self, pon: u8, gem_id: u16, route: GemRoute) -> Result<()> {
        fabric::set_ursm_gem_route(self.bus.as_ref(), pon, gem_id, route)
    }
}

// ============================================================================
// IEEE 802.3ah / 802.3av MPCP & CTC 3.0 Transparent Bridge FSM
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EponOnuSession {
    pub llid: u16,
    pub onu_id: u16,
    pub mac: [u8; 6],
    pub serial: OnuSerial,
    pub state: OnuState,
    pub rtt_tq: u32,
    pub ctc_bridge_configured: bool,
}

/// Complete EPON MPCP Discovery -> REGISTER_REQ -> REGISTER -> REGISTER_ACK -> CTC 3.0
/// Transparent Bridge state machine (zero vendor MAC OUI whitelist).
pub struct EponRegistrationFsm {
    pon: u8,
    next_llid: u16,
    local_time_tq: u32,
    sessions: HashMap<u16, EponOnuSession>,
    by_mac: HashMap<[u8; 6], u16>,
}

impl EponRegistrationFsm {
    pub fn new(pon: u8) -> Self {
        Self {
            pon,
            next_llid: 1,
            local_time_tq: 1_000,
            sessions: HashMap::new(),
            by_mac: HashMap::new(),
        }
    }

    pub fn sessions(&self) -> &HashMap<u16, EponOnuSession> {
        &self.sessions
    }

    pub fn advance_clock_tq(&mut self, delta_tq: u32) {
        self.local_time_tq = self.local_time_tq.wrapping_add(delta_tq);
    }

    fn alloc_llid(&mut self) -> Result<u16> {
        for _ in 0..EPON_MAX_LLID_IDX {
            let cand = self.next_llid;
            self.next_llid = if self.next_llid >= EPON_MAX_LLID_IDX {
                1
            } else {
                self.next_llid + 1
            };
            if !self.sessions.contains_key(&cand) {
                return Ok(cand);
            }
        }
        Err(OltError::Protocol("EPON LLID 资源池已耗尽".to_string()))
    }

    /// Triggers an EPON MPCP discovery window (`GATE` with broadcast LLID `0x7FFF`).
    pub fn start_discovery(&self, hal: &EponMacHal) -> Result<()> {
        hal.open_discovery_window(self.pon, None)
    }

    /// Handles an incoming MPCP or CTC OAM control message and advances the ONU lifecycle.
    pub fn handle_control(
        &mut self,
        hal: &EponMacHal,
        msg: &ControlMsg,
        meta: RangingMeta,
    ) -> Result<Option<EponOnuSession>> {
        match msg {
            ControlMsg::EponMpcp {
                opcode,
                timestamp,
                llid,
                payload,
            } => match *opcode {
                mpcp_opcode::REGISTER_REQ => {
                    // Extract 6-byte ONU MAC from payload[0..6] (or synthesize from meta if absent)
                    let mut mac = [0u8; 6];
                    if payload.len() >= 6 {
                        mac.copy_from_slice(&payload[..6]);
                    } else {
                        return Err(OltError::Protocol(
                            "EPON REGISTER_REQ 缺少 6 字节光猫 MAC 地址".to_string(),
                        ));
                    }
                    let assigned_llid = if let Some(&existing) = self.by_mac.get(&mac) {
                        existing
                    } else {
                        self.alloc_llid()?
                    };
                    let rtt_tq = if meta.rtt_bits > 0 {
                        meta.rtt_bits / 20
                    } else {
                        self.local_time_tq.wrapping_sub(*timestamp)
                    };
                    let session = EponOnuSession {
                        llid: assigned_llid,
                        onu_id: assigned_llid,
                        mac,
                        serial: OnuSerial::from_epon_mac(mac),
                        state: OnuState::Ranging,
                        rtt_tq,
                        ctc_bridge_configured: false,
                    };
                    self.by_mac.insert(mac, assigned_llid);
                    self.sessions.insert(assigned_llid, session.clone());

                    // Program hardware LLID MAC & EDBA dynamic entry
                    hal.program_llid_mac(self.pon, assigned_llid, mac)?;
                    hal.bind_alloc(self.pon, assigned_llid, assigned_llid, true)?;

                    // Send MPCP `REGISTER` (flags = 1 register) + normal `GATE` to elicit `REGISTER_ACK`
                    let sync_tq = if hal.family() == PonFamily::Epon10G { 64 } else { 32 };
                    let reg_payload = build_mpcp_register_payload(assigned_llid, 1, sync_tq, 1);
                    hal.send_control(
                        self.pon,
                        &ControlMsg::EponMpcp {
                            opcode: mpcp_opcode::REGISTER,
                            timestamp: self.local_time_tq,
                            llid: assigned_llid,
                            payload: reg_payload,
                        },
                        1,
                    )?;
                    let gate_payload = build_mpcp_gate_payload(false, true, self.local_time_tq + 256, 512, sync_tq);
                    hal.send_control(
                        self.pon,
                        &ControlMsg::EponMpcp {
                            opcode: mpcp_opcode::GATE,
                            timestamp: self.local_time_tq,
                            llid: assigned_llid,
                            payload: gate_payload,
                        },
                        1,
                    )?;
                    Ok(Some(session))
                }
                mpcp_opcode::REGISTER_ACK => {
                    let Some(sess) = self.sessions.get_mut(llid) else {
                        return Ok(None);
                    };
                    sess.state = OnuState::Active;
                    let snap = sess.clone();

                    // Enable downstream cleartext LLID & upstream URSM ETH data forwarding
                    hal.bind_gem_ds(self.pon, snap.llid, snap.onu_id, false)?;
                    hal.bind_gem_route(self.pon, snap.llid, GemRoute::EthData)?;
                    self.refresh_grants(hal)?;

                    // Send CTC 3.0 ExtInfo + Transparent Bridge VLAN SetRequest
                    hal.send_control(
                        self.pon,
                        &ControlMsg::EponCtcOam {
                            llid: snap.llid,
                            flags: 0x0050,
                            ext_opcode: ctc_oam::EXT_OPCODE_INFO,
                            payload: vec![0x01, 0x30], // CTC 3.0 version 0x30
                        },
                        1,
                    )?;
                    hal.send_control(
                        self.pon,
                        &ControlMsg::EponCtcOam {
                            llid: snap.llid,
                            flags: 0x0050,
                            ext_opcode: ctc_oam::EXT_OPCODE_SET_REQ,
                            payload: build_ctc_transparent_bridge_tlv(1),
                        },
                        1,
                    )?;
                    Ok(Some(snap))
                }
                mpcp_opcode::REPORT => {
                    if let Some(sess) = self.sessions.get_mut(llid) {
                        let rtt_tq = self.local_time_tq.wrapping_sub(*timestamp);
                        if rtt_tq < 65_535 {
                            sess.rtt_tq = rtt_tq;
                        }
                        return Ok(Some(sess.clone()));
                    }
                    Ok(None)
                }
                _ => Ok(None),
            },
            ControlMsg::EponCtcOam {
                llid, ext_opcode, ..
            } => {
                if *ext_opcode == ctc_oam::EXT_OPCODE_SET_RESP {
                    if let Some(sess) = self.sessions.get_mut(llid) {
                        sess.ctc_bridge_configured = true;
                        sess.state = OnuState::OmciProvisioned;
                        return Ok(Some(sess.clone()));
                    }
                }
                Ok(None)
            }
            _ => Ok(None),
        }
    }

    pub fn refresh_grants(&self, hal: &EponMacHal) -> Result<()> {
        let mut active: Vec<&EponOnuSession> = self
            .sessions
            .values()
            .filter(|s| matches!(s.state, OnuState::Active | OnuState::OmciProvisioned))
            .collect();
        active.sort_by_key(|s| s.llid);

        let grants: Vec<GrantEntry> = active
            .iter()
            .enumerate()
            .map(|(i, s)| {
                GrantEntry::new(
                    s.llid,
                    (i as u32) * 4096,
                    4096,
                    grant_flags::FIRST_OF_BURST
                        | grant_flags::LAST_OF_BURST
                        | grant_flags::PLOAM_OR_REPORT,
                )
            })
            .collect();
        hal.program_bwmap(self.pon, &grants)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::InMemoryBus;

    #[test]
    fn mpcp_and_ctc_oam_wire_codecs() {
        let gate_p = build_mpcp_gate_payload(true, false, 0x0001_0000, 1024, 32);
        let frame = encode_mpcp_frame(
            MPCP_MULTICAST_DA,
            DEFAULT_OLT_MAC,
            mpcp_opcode::GATE,
            0x0000_1234,
            &gate_p,
        );
        let (sa, op, ts, payload) = decode_mpcp_frame(&frame).unwrap();
        assert_eq!(sa, DEFAULT_OLT_MAC);
        assert_eq!(op, mpcp_opcode::GATE);
        assert_eq!(ts, 0x0000_1234);
        assert_eq!(payload[0], 0x09); // 1 grant + discovery bit

        let tlv = build_ctc_transparent_bridge_tlv(1);
        let oam_frame = encode_ctc_oam_frame(
            DEFAULT_OLT_MAC,
            0x0050,
            ctc_oam::EXT_OPCODE_SET_REQ,
            &tlv,
        );
        assert!(oam_frame.len() >= 60);
        assert_eq!(&oam_frame[12..14], &ETHERTYPE_SLOW_PROTO.to_be_bytes());
        assert_eq!(oam_frame[14], SLOW_PROTO_SUBTYPE_OAM);
        assert_eq!(oam_frame[17], ctc_oam::OAM_CODE_ORG_SPECIFIC);
        assert_eq!(&oam_frame[18..21], &CTC_OUI);
        assert_eq!(oam_frame[21], ctc_oam::EXT_OPCODE_SET_REQ);
    }

    #[test]
    fn epon_1g_and_10g_full_mpcp_ctc_transparent_bridge_fsm() {
        for family in [PonFamily::Epon1G, PonFamily::Epon10G] {
            let bus = Arc::new(InMemoryBus::new_zx279201());
            let hal = EponMacHal::new(bus.clone(), family).unwrap();
            hal.init_link(0).unwrap();

            // Laser interlock enforced on EDTX (`0x030400`) & XEDTX (`0x030800`)
            assert!(matches!(
                hal.set_tx_enable(0, true, true),
                Err(OltError::SafetyInterlock(_))
            ));
            bus.set_laser_allowed(true);
            hal.set_tx_enable(0, true, true).unwrap();
            assert_eq!(bus.peek_reg(reg::EDTX_TX_CFG) & reg::EDTX_TX_CFG_PONDIS, 0);
            if family == PonFamily::Epon10G {
                assert_eq!(
                    bus.peek_reg(reg::XEDTX_PCS_TX_CFG) & reg::XEDTX_PCS_PONDIS,
                    0
                );
            }

            let mut fsm = EponRegistrationFsm::new(0);
            fsm.start_discovery(&hal).unwrap();
            assert_eq!(bus.peek_reg(reg::MPCP_DISCOV_NUM_CFG) >> 31, 1);

            // Simulate third-party EPON ONU sending REGISTER_REQ with arbitrary MAC
            let onu_mac = [0x48, 0x57, 0x54, 0x43, 0x01, 0x02];
            hal.push_rx_control(
                ControlMsg::EponMpcp {
                    opcode: mpcp_opcode::REGISTER_REQ,
                    timestamp: 800,
                    llid: EPON_BROADCAST_LLID,
                    payload: onu_mac.to_vec(),
                },
                RangingMeta::default(),
            );
            let (m1, meta1) = hal.poll_control(0).unwrap().unwrap();
            let s1 = fsm.handle_control(&hal, &m1, meta1).unwrap().unwrap();
            assert_eq!(s1.llid, 1);
            assert_eq!(s1.rtt_tq, 200);
            assert_eq!(s1.state, OnuState::Ranging);

            // Verify hardware `llid_cfg_table` programmed with ONU MAC
            let cfg_w = bus
                .peek_indir(IndirBase::EponMpcp, 0, reg::SUB_MPCP_LLID_CFG_TABLE as u16, 1)
                .unwrap();
            let decoded_cfg = EponLlidCfgEntry::decode_words([cfg_w[0], cfg_w[1]]);
            assert_eq!(decoded_cfg.onu_mac, onu_mac);
            assert_eq!(decoded_cfg.dn_rate_10g, family == PonFamily::Epon10G);

            // ONU responds with REGISTER_ACK
            hal.push_rx_control(
                ControlMsg::EponMpcp {
                    opcode: mpcp_opcode::REGISTER_ACK,
                    timestamp: 900,
                    llid: 1,
                    payload: vec![0x01],
                },
                RangingMeta::default(),
            );
            let (m2, meta2) = hal.poll_control(0).unwrap().unwrap();
            let s2 = fsm.handle_control(&hal, &m2, meta2).unwrap().unwrap();
            assert_eq!(s2.state, OnuState::Active);
            assert_eq!(
                fabric::get_ursm_gem_route(bus.as_ref(), 0, 1).unwrap(),
                GemRoute::EthData
            );
            // Verify EDBA SSA grant written
            let ssa_w = bus
                .peek_indir(IndirBase::EponEdba, 0, reg::SUB_EDBA_SSA_CFG_RAM as u16, 0)
                .unwrap();
            let ssa = EponSsaGrantEntry::decode_words([ssa_w[0], ssa_w[1]]);
            assert_eq!(ssa.llid, 1);
            assert!(ssa.end_of_cycle);

            // ONU acknowledges CTC 3.0 Transparent Bridge SetRequest
            hal.push_rx_control(
                ControlMsg::EponCtcOam {
                    llid: 1,
                    flags: 0x0050,
                    ext_opcode: ctc_oam::EXT_OPCODE_SET_RESP,
                    payload: vec![0x80],
                },
                RangingMeta::default(),
            );
            let (m3, meta3) = hal.poll_control(0).unwrap().unwrap();
            let s3 = fsm.handle_control(&hal, &m3, meta3).unwrap().unwrap();
            assert!(s3.ctc_bridge_configured);
            assert_eq!(s3.state, OnuState::OmciProvisioned);
        }
    }

    #[test]
    fn epon_init_never_writes_forbidden_regs_and_aborts_on_spi_hang() {
        use crate::bus::BusOp;
        use crate::regs::{greg, pub_fabric};

        for family in [PonFamily::Epon1G, PonFamily::Epon10G] {
            let bus = Arc::new(InMemoryBus::new_zx279201());
            let hal = EponMacHal::new(bus.clone(), family).unwrap();
            hal.init_link(0).unwrap();

            assert_eq!(bus.peek_reg(pub_fabric::BRIDGE_XMAC1_TX_SHORT_BYTENUM), 17);
            assert_eq!(bus.peek_reg(pub_fabric::BRIDGE_XMAC1_RX_SHORT_BYTENUM), 21);
            assert_eq!(
                bus.peek_reg(top::REG_XMAC_ERR_MASK1) & top::XMAC_ERR_MASK1_INIT_BITS,
                top::XMAC_ERR_MASK1_INIT_BITS
            );

            let ops = bus.ops();
            for forbidden in [
                top::REG_PON_IRQ_MASK,
                top::REG_PON_IRQ_STA,
                top::REG_OLT_LED0,
                top::REG_OLT_LED1,
                pub_fabric::PUB_IRAM_SOFT_RSTB,
                pub_fabric::PUB_MMCT_MPMG_CLK_GATE_EN,
                pub_fabric::PUB_URSM_CLK_GATE_EN,
                greg::EPON_GPON_CFG,
            ] {
                assert!(
                    !ops.iter().any(|op| matches!(op, BusOp::Write { addr, .. } if *addr == forbidden)),
                    "EPON ({family:?}) init 不应写入寄存器 0x{forbidden:06x}"
                );
            }
        }

        let bus = Arc::new(InMemoryBus::new_zx279201());
        bus.seed_reg(top::REG_CHIP_ID, 0xffff_ffff);
        let hal = EponMacHal::new(bus, PonFamily::Epon1G).unwrap();
        assert!(matches!(hal.init_link(0), Err(OltError::Bus(_))));
    }
}
