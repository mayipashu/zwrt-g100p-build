// SPDX-License-Identifier: GPL-2.0-only
//! GPON & Symmetric GPON (ITU-T G.984.3) MAC HAL and ONU Activation FSM for ZX279201.
//!
//! Drives `GURX` (`0x030200`), `GDTX` (`0x030400`), `TDBA` (`0x030a00`, verified `REG 2323..2406`),
//! and shared PUB/URSM routing (`rsm_des_0/1`). Zero vendor OUI or serial-number whitelist locks.

use std::collections::HashMap;
use std::sync::Arc;

use crate::bus::Zx279201Bus;
use crate::fabric;
use crate::hal::{
    grant_flags, ControlMsg, GemRoute, GrantEntry, OltError, OnuSerial, OnuState, PonFamily,
    PonMacHal, RangingMeta, Result,
};
use crate::regs::{
    self, gpon as reg, greg, top, GponBwmapEntry, GponDgemAesEntry, GponPloamuInfo, GponSnRamEntry,
    GponTcontEntry, IndirBase,
};

/// ITU-T G.984.3 broadcast ONU-ID (`0xFF`), broadcast SN discovery Alloc-ID (`0x00FE`),
/// and standard GPON multicast/broadcast GEM ports (`0x0FFD` / `0x0FFE`).
pub const GPON_BROADCAST_ONU_ID: u8 = 0xff;
pub const GPON_SN_BROADCAST_ALLOC_ID: u16 = 0x00fe;
pub const GPON_QW_FILL_ALLOC_ID: u16 = 0x00ff;
pub const GPON_MULTICAST_GEM_ID: u16 = 0x0ffd;
pub const GPON_BROADCAST_GEM_ID: u16 = 0x0ffe;
pub const GPON_MAX_ONU_ID: u16 = 127;
pub const GPON_MAX_TCONT_IDX: u16 = 1151;
pub const GPON_MAX_GEM_ID: u16 = 4095;

// Sub_Sn_Acquisition_Ready_State_Interval_Timeout_Event_Gpon. Work type 1
// is the vendor symmetric turn, not the G.984.3 broadcast address or timebase.
pub const GPON_EXT_BURST_T3_SYNC: u8 = 119;
pub const GPON_EXT_BURST_T3_OPER: u8 = 17;
const SYM_EXT_BURST_T3_OPER: u8 = 78;
const SYM_DISCOVERY_ONU_ID: u8 = 0xfe;
const SYM_SN_ALLOC_ID: u16 = 0xff;
const DBA_FRAME_BYTES: u32 = 19_440;

/// Sub_Caculate_Sn_Acquisition_Eqd uses TRDIS.BDIS in addition to TRDIS.FDIS.
pub const DEFAULT_TARGET_SSTART_BYTES: u32 = reg::GURX_TRDIS_DEFAULT >> 16;

/// ITU-T G.984.3 Downstream PLOAMd message IDs.
pub mod ploamd {
    pub const UPSTREAM_OVERHEAD: u8 = 0x01;
    pub const ASSIGN_ONU_ID: u8 = 0x03;
    pub const RANGING_TIME: u8 = 0x04;
    pub const DEACTIVATE_ONU_ID: u8 = 0x05;
    pub const DISABLE_SERIAL_NUMBER: u8 = 0x06;
    pub const ENCRYPTED_PORT_ID: u8 = 0x07;
    pub const REQUEST_PASSWORD: u8 = 0x09;
    pub const ASSIGN_ALLOC_ID: u8 = 0x0a;
    pub const NO_MESSAGE: u8 = 0x0b;
    pub const REQUEST_KEY: u8 = 0x0c;
    pub const KEY_SWITCHING_TIME: u8 = 0x0d;
    pub const CONFIGURE_PORT_ID: u8 = 0x0e;
    pub const EXTENDED_BURST_LENGTH: u8 = 0x14;
}

/// ITU-T G.984.3 Upstream PLOAMu message IDs.
pub mod ploamu {
    pub const SERIAL_NUMBER_ONU: u8 = 0x01;
    pub const PASSWORD: u8 = 0x02;
    pub const DYING_GASP: u8 = 0x03;
    pub const NO_MESSAGE: u8 = 0x04;
    pub const ENCRYPTION_KEY: u8 = 0x05;
    pub const PHYSICAL_EQUIPMENT_ERROR: u8 = 0x06;
    pub const PST_MESSAGE: u8 = 0x07;
    pub const REI: u8 = 0x08;
    pub const ACKNOWLEDGE: u8 = 0x09;
}

/// Computes the ITU-T G.984.3 GPON PLOAM CRC-8 (polynomial `x^8 + x^2 + x + 1` = `0x07`).
pub const fn gpon_ploam_crc8(bytes: &[u8; 12]) -> u8 {
    gtc_crc8(bytes)
}

// G.984.3 §§8.1.3.6.5, 9.2: no I.432.1 final XOR.
pub(crate) const fn gtc_crc8(bytes: &[u8]) -> u8 {
    let mut crc: u8 = 0;
    let mut i = 0;
    while i < bytes.len() {
        crc ^= bytes[i];
        let mut b = 0;
        while b < 8 {
            if (crc & 0x80) != 0 {
                crc = (crc << 1) ^ 0x07;
            } else {
                crc <<= 1;
            }
            b += 1;
        }
        i += 1;
    }
    crc
}

/// Verifies a full 13-byte GPON PLOAM frame (12-byte body + 1-byte CRC-8).
#[inline]
pub const fn verify_gpon_ploam_crc8(frame13: &[u8; 13]) -> bool {
    let body = [
        frame13[0], frame13[1], frame13[2], frame13[3], frame13[4], frame13[5], frame13[6],
        frame13[7], frame13[8], frame13[9], frame13[10], frame13[11],
    ];
    gpon_ploam_crc8(&body) == frame13[12]
}

/// Packs a GPON PLOAM message into its 12-byte payload `[onu_id, msg_id, data[0..10]]`.
#[inline]
pub const fn pack_gpon_ploam12(onu_id: u8, msg_id: u8, data: [u8; 10]) -> [u8; 12] {
    [
        onu_id, msg_id, data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
        data[8], data[9],
    ]
}

/// Encodes a 12-byte GPON PLOAM into the 3 big-endian SPI words written to `dplm_data0..2`.
#[inline]
pub const fn gpon_ploam_to_words(onu_id: u8, msg_id: u8, data: [u8; 10]) -> [u32; 3] {
    let b = pack_gpon_ploam12(onu_id, msg_id, data);
    [
        u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
        u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
        u32::from_be_bytes([b[8], b[9], b[10], b[11]]),
    ]
}

/// Decodes 3 big-endian SPI words read from `upppfdt0..2` into `(onu_id, msg_id, data[10])`.
#[inline]
pub const fn gpon_ploam_from_words(w: [u32; 3]) -> (u8, u8, [u8; 10]) {
    let b0 = w[0].to_be_bytes();
    let b1 = w[1].to_be_bytes();
    let b2 = w[2].to_be_bytes();
    (
        b0[0],
        b0[1],
        [b0[2], b0[3], b1[0], b1[1], b1[2], b1[3], b2[0], b2[1], b2[2], b2[3]],
    )
}

/// Convert raw UPPPFDT4 counters to the rate-index-1 DBA timebase used by
/// get_gurx_ploamu_info and Sub_Caculate_Eqd. Halve each symmetric timestamp
/// independently, not their difference. Physical frame sizes remain unchanged.
pub fn calculate_gpon_eqd(
    family: PonFamily,
    info: &GponPloamuInfo,
    preassigned_eqd_bits: u32,
    target_sstart_bytes: u32,
) -> (u32, u32) {
    let frame_bytes = DBA_FRAME_BYTES;
    let shift = u32::from(family == PonFamily::GponSym);
    let delta_frames: u32 = if info.actual_frame >= info.expected_frame {
        (info.actual_frame - info.expected_frame) as u32
    } else {
        (info.actual_frame as u32 + 16) - info.expected_frame as u32
    };
    let delta_bytes: i64 = (delta_frames as i64) * (frame_bytes as i64)
        + i64::from(info.actual_sstart >> shift)
        - i64::from(info.expected_start >> shift);
    let rtd_signed = (delta_bytes << 3) + (info.bit_shift as i64) + (preassigned_eqd_bits as i64);
    let rtd_bits = if rtd_signed < 0 { 0 } else { rtd_signed as u32 };
    let teqd_bits = ((reg::GURX_TRDIS_DEFAULT & 0xf) * frame_bytes + target_sstart_bytes) << 3;
    let eqd_bits = teqd_bits.wrapping_sub(rtd_bits);
    (rtd_bits, eqd_bits)
}

/// Standard ITU-T G.984.3 PLOAMd builders.
pub fn msg_upstream_overhead(guard_bits: u8, t1_preamble: u8, t2_preamble: u8, t3_pattern: u8) -> ControlMsg {
    // Octet 6 is a pattern, not a length. xxemsspp = 0x20: use preassigned EqD 0.
    ControlMsg::GponPloam {
        onu_id: GPON_BROADCAST_ONU_ID,
        msg_id: ploamd::UPSTREAM_OVERHEAD,
        data: [
            guard_bits,
            t1_preamble,
            t2_preamble,
            t3_pattern,
            0xab,
            0x59,
            0x83,
            0x20,
            0x00,
            0x00,
        ],
    }
}

pub fn msg_extended_burst_length(t3_pre_ranging: u8, t3_ranging: u8) -> ControlMsg {
    ControlMsg::GponPloam {
        onu_id: GPON_BROADCAST_ONU_ID,
        msg_id: ploamd::EXTENDED_BURST_LENGTH,
        data: [t3_pre_ranging, t3_ranging, 0, 0, 0, 0, 0, 0, 0, 0],
    }
}

/// G.984.3 §9.2.3: message 0x02 is deprecated. The SN request is a BWmap grant.
pub(crate) fn send_discovery_overhead(hal: &dyn PonMacHal, pon: u8) -> Result<()> {
    let sym = hal.family() == PonFamily::GponSym;
    let oper = if sym {
        SYM_EXT_BURST_T3_OPER
    } else {
        GPON_EXT_BURST_T3_OPER
    };
    for mut msg in [
        msg_upstream_overhead(32, 0, 0, 0xaa),
        msg_extended_burst_length(GPON_EXT_BURST_T3_SYNC, oper),
    ] {
        if let ControlMsg::GponPloam { onu_id, .. } = &mut msg {
            if sym {
                *onu_id = SYM_DISCOVERY_ONU_ID;
            }
        }
        hal.send_control(pon, &msg, 3)?;
    }
    Ok(())
}

pub fn msg_assign_onu_id(onu_id: u8, serial: OnuSerial) -> ControlMsg {
    let mut data = [0u8; 10];
    data[0] = onu_id;
    data[1..9].copy_from_slice(&serial.0);
    ControlMsg::GponPloam {
        onu_id: GPON_BROADCAST_ONU_ID,
        msg_id: ploamd::ASSIGN_ONU_ID,
        data,
    }
}

pub fn msg_ranging_time(onu_id: u8, eqd_bits: u32) -> ControlMsg {
    let be = eqd_bits.to_be_bytes();
    ControlMsg::GponPloam {
        onu_id,
        msg_id: ploamd::RANGING_TIME,
        data: [0x00, be[0], be[1], be[2], be[3], 0, 0, 0, 0, 0],
    }
}

pub fn msg_disable_serial_number(serial: OnuSerial, disable: bool) -> ControlMsg {
    let mut data = [0u8; 10];
    data[0] = if disable { 0xff } else { 0x00 };
    data[1..9].copy_from_slice(&serial.0);
    ControlMsg::GponPloam {
        onu_id: GPON_BROADCAST_ONU_ID,
        msg_id: ploamd::DISABLE_SERIAL_NUMBER,
        data,
    }
}

pub fn msg_configure_port_id(onu_id: u8, port_id: u16, activate: bool) -> ControlMsg {
    let b1 = ((port_id >> 4) & 0xff) as u8;
    let b2 = ((port_id & 0x0f) << 4) as u8;
    ControlMsg::GponPloam {
        onu_id,
        msg_id: ploamd::CONFIGURE_PORT_ID,
        data: [activate as u8, b1, b2, 0, 0, 0, 0, 0, 0, 0],
    }
}

pub fn msg_assign_alloc_id(onu_id: u8, alloc_id: u16, assign: bool) -> ControlMsg {
    let b0 = ((alloc_id >> 4) & 0xff) as u8;
    let b1 = ((alloc_id & 0x0f) << 4) as u8;
    let alloc_type = if assign { 0x01 } else { 0xff };
    ControlMsg::GponPloam {
        onu_id,
        msg_id: ploamd::ASSIGN_ALLOC_ID,
        data: [b0, b1, alloc_type, 0, 0, 0, 0, 0, 0, 0],
    }
}

pub fn msg_deactivate_onu_id(onu_id: u8) -> ControlMsg {
    ControlMsg::GponPloam {
        onu_id,
        msg_id: ploamd::DEACTIVATE_ONU_ID,
        data: [0; 10],
    }
}

/// ZX279201 GPON / Symmetric GPON MAC HAL (`GURX` + `GDTX` + `TDBA` + `URSM`).
pub struct GponMacHal {
    bus: Arc<dyn Zx279201Bus>,
    family: PonFamily,
    target_sstart_bytes: u32,
}

impl GponMacHal {
    /// Creates a GPON MAC HAL for [`PonFamily::Gpon`] or [`PonFamily::GponSym`].
    pub fn new(bus: Arc<dyn Zx279201Bus>, family: PonFamily) -> Result<Self> {
        if !family.is_gpon() {
            return Err(OltError::InvalidArg(format!(
                "GPON 驱动不支持制式 {family}"
            )));
        }
        Ok(Self {
            bus,
            family,
            target_sstart_bytes: DEFAULT_TARGET_SSTART_BYTES,
        })
    }

    pub fn bus(&self) -> &Arc<dyn Zx279201Bus> {
        &self.bus
    }

    /// Performs full cold-boot scrub of all GPON indirect hardware RAMs (`Drv_Init_MacRam`):
    /// `urx_tcont_entry` (1152), `dgem_aesen` (4096), and URSM `rsm_des_0/1` (4096).
    pub fn scrub_all_rams(&self, pon: u8) -> Result<()> {
        fabric::validate_pon_port(pon)?;
        for idx in 0..=GPON_MAX_TCONT_IDX {
            self.bus.pon_indir_write(
                IndirBase::GponGurx,
                pon,
                reg::SUB_GURX_TCONT_ENTRY,
                idx as u32,
                &[0],
            )?;
        }
        for gem in 0..=GPON_MAX_GEM_ID {
            self.bus.pon_indir_write(
                IndirBase::GponGdtx,
                pon,
                reg::SUB_GDTX_DGEM_AESEN,
                gem as u32,
                &[0],
            )?;
        }
        fabric::clear_ursm_gem_routes(self.bus.as_ref(), pon, 0, 4096)?;
        Ok(())
    }

    /// Optionally records an ONU serial number into hardware `greg_sn_ram_gpon` (`REG 2408`).
    pub fn write_sn_ram(&self, pon: u8, onu_id: u8, serial: OnuSerial, valid: bool) -> Result<()> {
        fabric::validate_pon_port(pon)?;
        let entry = GponSnRamEntry {
            valid,
            serial: serial.0,
        };
        self.bus.pon_indir_write(
            IndirBase::PonGreg,
            pon,
            greg::SUB_GREG_SN_RAM,
            onu_id as u32,
            &entry.encode_words(),
        )
    }

    /// Reads per-ONU hardware alarm bitmask (`urx_onu_alarm` `REG 2475`, `sub=4`).
    pub fn read_onu_alarm_raw(&self, pon: u8, onu_id: u8) -> Result<u32> {
        fabric::validate_pon_port(pon)?;
        let w = self.bus.pon_indir_read(
            IndirBase::GponGurx,
            pon,
            reg::SUB_GURX_ONU_ALARM,
            onu_id as u32,
            1,
        )?;
        Ok(w[0])
    }

    /// Reads the hardware rogue continuous-laser detector (`0x030058`);
    /// returns `Some(onu_id)` when `BIT31` is latched.
    pub fn read_rogue_result(&self, pon: u8) -> Result<Option<u8>> {
        fabric::validate_pon_port(pon)?;
        let raw = self.bus.read32(regs::pon_reg(greg::ROGUE_RESULT, pon))?;
        if (raw & 0x8000_0000) != 0 {
            Ok(Some((raw & 0x0f) as u8))
        } else {
            Ok(None)
        }
    }

    /// Reads GPON upstream PLOAMu CRC-OK (`0x030234`) and CRC-ERR (`0x030233`) counters.
    pub fn read_ploamu_crc_counters(&self, pon: u8) -> Result<(u32, u32)> {
        fabric::validate_pon_port(pon)?;
        let ok_cnt = self.bus.read32(regs::pon_reg(reg::GURX_PLOAMU_OK, pon))?;
        let err_cnt = self.bus.read32(regs::pon_reg(reg::GURX_PLOAMU_ERR, pon))?;
        Ok((ok_cnt, err_cnt))
    }

    // G.984.3 Fig. A.5: leave processing time after the third copy.
    // The stock activation FSM uses CS_ONUPROCESS_TIMEOUT before the SN
    // request and after Assign_ONU-ID. Do not delay each directed retry.
    fn processing_delay(msg_id: u8) -> std::time::Duration {
        use std::time::Duration;
        match msg_id {
            ploamd::UPSTREAM_OVERHEAD | ploamd::RANGING_TIME => Duration::from_micros(750),
            ploamd::EXTENDED_BURST_LENGTH | ploamd::ASSIGN_ONU_ID => Duration::from_millis(100),
            _ => Duration::ZERO,
        }
    }

    /// Sub_GponRangingWndBuild (normal, non-TDM, two frames) + RangingMapBuild.
    /// These are SN RAM descriptors, *not* the eight-byte GTC allocation on the fibre.
    pub fn build_verified_quiet_window(
        family: PonFamily,
        target_alloc: Option<u16>,
    ) -> [GponBwmapEntry; 4] {
        let sym = family == PonFamily::GponSym;
        // write_tdmdba_snmem sets field 16 (ratemode), never field 14 (sym_mode).
        // Both turns use the same DBA clock. The vendor symmetric grant occupies
        // seven ticks, not a seven-byte G.984.3 PLOAMu.
        let stop = if sym { 14_207 } else { 14_213 };
        let fill = GponBwmapEntry {
            rang_win: true,
            alloc_id: GPON_QW_FILL_ALLOC_ID,
            rate_mode: sym,
            ..Default::default()
        };
        [
            GponBwmapEntry {
                first_of_burst: true,
                end_of_frm: true,
                start_time: 30,
                stop_time: (DBA_FRAME_BYTES - 1) as u16,
                ..fill
            },
            GponBwmapEntry {
                stop_time: 14_200,
                ..fill
            },
            GponBwmapEntry {
                first_of_burst: true,
                last_of_burst: true,
                sn_access: target_alloc.is_none(),
                rang_access: target_alloc.is_some(),
                ploam_en: true,
                alloc_id: target_alloc.unwrap_or(if sym {
                    SYM_SN_ALLOC_ID
                } else {
                    GPON_SN_BROADCAST_ALLOC_ID
                }),
                rate_mode: sym,
                start_time: 14_201,
                stop_time: stop,
                ..Default::default()
            },
            GponBwmapEntry {
                last_of_burst: true,
                end_of_frm: true,
                end_of_map: true,
                start_time: stop + 1,
                stop_time: (DBA_FRAME_BYTES - 40) as u16,
                ..fill
            },
        ]
    }

    fn wait_sn_idle(&self, pon: u8) -> Result<u32> {
        let addr = regs::pon_reg(reg::TDBA_CPU_CTRL, pon);
        for _ in 0..=10 {
            let ctrl = fabric::reject_all_ones_spi(self.bus.read32(addr)?, addr, "GPON 发现窗口等待")?;
            if ctrl & reg::TDBA_SN_START == 0 {
                return Ok(ctrl);
            }
            #[cfg(not(test))]
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        Err(OltError::Timeout("GPON 发现窗口仍忙".to_string()))
    }

    /// Sub_RangingWriteMapToHWBySnMem: the one-shot window must not replace
    /// the active traffic bank. Never arm a partial or mismatched readback.
    fn commit_sn_window(&self, pon: u8, entries: [GponBwmapEntry; 4]) -> Result<()> {
        self.wait_sn_idle(pon)?;
        let words = entries.map(|entry| entry.encode_words());
        for attempt in 0..2 {
            for (idx, row) in words.iter().enumerate() {
                self.bus
                    .pon_indir_write(IndirBase::GponTdba, pon, reg::SUB_TDBA_SN_MEM, idx as u32, row)?;
            }
            let mut matched = true;
            for (idx, row) in words.iter().enumerate() {
                let got =
                    self.bus
                        .pon_indir_read(IndirBase::GponTdba, pon, reg::SUB_TDBA_SN_MEM, idx as u32, 2)?;
                if got != *row {
                    matched = false;
                    if attempt == 1 {
                        return Err(OltError::Bus(format!("GPON 发现窗口第 {idx} 项回读不一致")));
                    }
                }
            }
            if matched {
                break;
            }
        }
        // Drv_DbaCpuCtrlSet: no XG entries, one send, zero-based last index, start.
        let ctrl = self.wait_sn_idle(pon)?;
        let trigger = (1 << 11) | ((words.len() as u32 - 1) << 5) | reg::TDBA_SN_START;
        self.bus.write32(
            regs::pon_reg(reg::TDBA_CPU_CTRL, pon),
            (ctrl & !reg::TDBA_SN_FIELDS) | trigger,
        )?;
        // Let the 2-frame (250 us) quiet window transmit and any Serial_Number_ONU burst latch
        // into GURX_UPPPFDTS before returning to an immediate poll_control().
        #[cfg(not(test))]
        {
            std::thread::sleep(std::time::Duration::from_millis(2));
            let _ = self.wait_sn_idle(pon)?;
        }
        Ok(())
    }

    /// Commits a pre-encoded slice of `GponBwmapEntry` entries to the inactive Ping-Pong map
    /// and atomically switches via `dba_cbac` (`0x030a44 = 0x0001_0101`).
    pub fn commit_raw_bwmap(
        &self,
        pon: u8,
        entries: &[GponBwmapEntry],
        cycles: u32,
    ) -> Result<()> {
        fabric::validate_pon_port(pon)?;
        if entries.is_empty() || entries.len() > 1280 {
            return Err(OltError::InvalidArg(format!(
                "GPON BWmap 条目数量 {} 非法 (允许 1..=1280)",
                entries.len()
            )));
        }

        let cpu_ctrl = regs::pon_reg(reg::TDBA_CPU_CTRL, pon);
        let chs = regs::pon_reg(reg::TDBA_CHS, pon);
        let cbas = regs::pon_reg(reg::TDBA_CBAS, pon);
        let cbac = regs::pon_reg(reg::TDBA_CBAC, pon);

        // The traffic path shares CPU_CTRL with the one-shot SN trigger.
        self.wait_sn_idle(pon)?;
        // 1. Request BWmap write bus (`reg2ctrl_req_bwm[1] = 1`, `reg2ctrl_tbl_req[2] = 0`)
        self.bus.modify32(cpu_ctrl, 1 << 2, 1 << 1)?;

        // 2. Wait for `dba_chs.ctrl2reg_ch_sel[0] == 1` (fallback to force_bwm if needed)
        let mut ack = false;
        for _ in 0..5_000 {
            let v = fabric::reject_all_ones_spi(self.bus.read32(chs)?, chs, "GPON BWmap 授权等待")?;
            if (v & 1) != 0 {
                ack = true;
                break;
            }
        }
        if !ack {
            self.bus.write32(cpu_ctrl, 0x0000_0003)?;
            let v = fabric::reject_all_ones_spi(self.bus.read32(chs)?, chs, "GPON BWmap 强制授权")?;
            if (v & 1) == 0 {
                let _ = self.bus.write32(cpu_ctrl, 0);
                return Err(OltError::Timeout("等待 GPON BWmap 总线授权超时".to_string()));
            }
        }

        // 3. Determine inactive Ping-Pong bank via `dba_cbas.actmap[16]`
        let cbas_val = fabric::reject_all_ones_spi(self.bus.read32(cbas)?, cbas, "GPON BWmap 活跃表读取")?;
        let act_map_b = (cbas_val & (1 << 16)) != 0;
        let (target_sub, cyc_reg) = if act_map_b {
            (reg::SUB_TDBA_MAPA, regs::pon_reg(reg::TDBA_CYCMAPA_G, pon))
        } else {
            (reg::SUB_TDBA_MAPB, regs::pon_reg(reg::TDBA_CYCMAPB_G, pon))
        };

        // 4. Write all entries into inactive map bank
        for (idx, entry) in entries.iter().enumerate() {
            if let Err(e) = self.bus.pon_indir_write(
                IndirBase::GponTdba,
                pon,
                target_sub,
                idx as u32,
                &entry.encode_words(),
            ) {
                let _ = self.bus.write32(cpu_ctrl, 0);
                return Err(e);
            }
        }

        // 5. Program cycle repeat count and trigger atomic Ping-Pong switch (`0x0001_0101`)
        self.bus.write32(cyc_reg, cycles.max(1))?;
        self.bus.write32(cbac, reg::TDBA_CBAC_SWOVR_EN)?;

        // 6. Release BWmap write bus back to hardware DTX (`0x030aca = 0`)
        self.bus.write32(cpu_ctrl, 0)?;
        Ok(())
    }

    fn update_fields(&self, pon: u8, register: u32, mask: u32, value: u32) -> Result<()> {
        let addr = regs::pon_reg(register, pon);
        let prev = fabric::reject_all_ones_spi(self.bus.read32(addr)?, addr, "GPON 配置回读")?;
        self.bus.write32(addr, (prev & !mask) | (value & mask))
    }

    /// Stage C — ZX279201 FPP GPON optical, DTX, GURX delimiter/BCDR & rogue config.
    fn init_stage_c(&self, pon: u8) -> Result<()> {
        // Live-verified global GPON optical & rogue-detector safety config:
        // 0x030064 = 1 (giant_frame_en), 0x030065 = 0x08 (opt_ctrl_cfg),
        // 0x030055 = 0 (greg_rogue_cfg0: avoid sd_test_en BIT31 hijack).
        self.bus
            .write32(regs::pon_reg(greg::GIANT_FRAME_EN, pon), 1)?;
        self.bus.write32(
            regs::pon_reg(greg::OPT_CTRL_CFG, pon),
            greg::OPT_CTRL_CFG_GPON_VERIFIED,
        )?;
        self.bus.write32(
            regs::pon_reg(greg::ROGUE_CFG0, pon),
            greg::ROGUE_CFG0_SAFE_DEFAULT,
        )?;

        // Drv_G_LinkCfgSet on 0x201d: both delimiter comparators, then
        // set_gurx_rx_cfg, pre-reset and the dual-rate receive windows.
        self.bus
            .write32(regs::pon_reg(reg::GURX_TRDIS, pon), reg::GURX_TRDIS_DEFAULT)?;
        for addr in [reg::GURX_DELCFG, reg::GURX_DELCFG1] {
            self.bus
                .write32(regs::pon_reg(addr, pon), reg::GURX_DELCFG_DEFAULT)?;
        }
        self.bus
            .write32(regs::pon_reg(reg::GURX_ALARMCFG, pon), reg::GURX_ALARMCFG_DEFAULT)?;
        self.bus
            .write32(regs::pon_reg(reg::GURX_PLM_CRC_FIL_EN, pon), 1)?;
        self.update_fields(
            pon,
            reg::GURX_RXCFG,
            reg::GURX_RXCFG_MASK,
            reg::GURX_RXCFG_DEFAULT,
        )?;
        self.bus.write32(
            regs::pon_reg(reg::GURX_BCDR_PRE_RST, pon),
            reg::GURX_BCDR_PRE_RST_DEFAULT,
        )?;
        self.bus
            .write32(regs::pon_reg(reg::GURX_WINCFG, pon), reg::GURX_WINCFG_DEFAULT)?;
        self.bus
            .write32(regs::pon_reg(reg::GURX_PONRST, pon), reg::GURX_PONRST_DEFAULT)?;
        self.update_fields(pon, reg::GURX_PON_POWER, 1 << 30, 1 << 30)?;

        // ZX279201-specific hard-reset timing; re-latch PONRST after BCDR setup.
        self.bus
            .write32(regs::pon_reg(reg::GURX_WINCFG, pon), reg::GURX_WINCFG_DEFAULT)?;
        self.bus.write32(
            regs::pon_reg(reg::GURX_OPT_RSTCFG, pon),
            reg::GURX_OPT_RSTCFG_DEFAULT,
        )?;
        self.bus.write32(
            regs::pon_reg(reg::GURX_BCDR_HARD_RSTCFG, pon),
            reg::GURX_BCDR_HARD_RSTCFG_DEFAULT,
        )?;
        self.bus.write32(
            regs::pon_reg(reg::GURX_BCDR_HARD_SETCFG, pon),
            reg::GURX_BCDR_HARD_SETCFG_DEFAULT,
        )?;
        self.bus
            .write32(regs::pon_reg(reg::GURX_PONRST, pon), reg::GURX_PONRST_DEFAULT)?;
        // `set_gpon_urx_pon_201(link, sym_mode)`: bit 18 (`urx2urc_sym_mode_sel`) selects
        // 2.488G symmetric FTTR (`1` -> `0x07fd_07ff`) vs 1.244G asymmetric GPON (`0` -> `0x07f9_07ff`).
        let gurx_pon_201_val = if self.family == PonFamily::GponSym {
            reg::GURX_PON_201_SYM_MODE_SEL | reg::GURX_PON_201_SN_DUAL_ALLOCID_DEFAULT
        } else {
            reg::GURX_PON_201_SN_DUAL_ALLOCID_DEFAULT
        };
        self.update_fields(
            pon,
            reg::GURX_PON_201,
            reg::GURX_PON_201_SYM_MODE_SEL | reg::GURX_PON_201_SN_DUAL_ALLOCID_MASK,
            gurx_pon_201_val,
        )?;
        self.bus.write32(regs::pon_reg(reg::GURX_AES_SM4, pon), 0)?;

        // Verify chip liveness before the first indirect RAM write so a hung SPI bus aborts
        // immediately instead of burning ~1 s polling `0x030206`.
        fabric::check_chip_alive(self.bus.as_ref(), "Stage C GURX 间接写入前")?;
        // On ZX279201 silicon, GURX internal RAM self-clear sets `0x030236[1:0] == 0x3`.
        // Reject `0xffff_ffff` (SPI bus hang/floating) BEFORE testing readiness bits, and
        // return a hard timeout if readiness never arrives.
        let init_done_addr = regs::pon_reg(reg::GURX_INIT_DONE, pon);
        let mut gurx_ready = false;
        for _ in 0..5 {
            let done = fabric::reject_all_ones_spi(
                self.bus.read32(init_done_addr)?,
                init_done_addr,
                "Stage C GURX 初始化等待",
            )?;
            if (done & reg::GURX_INIT_DONE_MASK) == reg::GURX_INIT_DONE_MASK {
                gurx_ready = true;
                break;
            }
            #[cfg(not(test))]
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        if !gurx_ready {
            fabric::check_chip_alive(self.bus.as_ref(), "Stage C GURX 初始化超时")?;
            return Err(OltError::Timeout(format!(
                "GPON GURX 内部 RAM 初始化未就绪超时 (0x{init_done_addr:06x} 未置位 0x{:x})",
                reg::GURX_INIT_DONE_MASK
            )));
        }

        // Sub_InitTcontOnuidRam clears these slots. SN grants are not
        // subscriber bindings; clear stale entries without scrubbing user T-CONTs.
        for id in [GPON_SN_BROADCAST_ALLOC_ID, SYM_SN_ALLOC_ID] {
            self.bus.pon_indir_write(
                IndirBase::GponGurx,
                pon,
                reg::SUB_GURX_TCONT_ENTRY,
                u32::from(id),
                &[0],
            )?;
        }

        // GDTX: program verified PSYNC (0x030410 = 0xb6ab31e0) and keep laser safely OFF
        // (0x030400: BIT0=1 pondis_soft, BIT1=0 txen) until explicit activation.
        self.bus.write32(
            regs::pon_reg(reg::GDTX_PSYNC_CFG, pon),
            reg::GDTX_PSYNC_CFG_DEFAULT,
        )?;
        self.bus.write32(
            regs::pon_reg(reg::GDTX_TX_CFG, pon),
            reg::GDTX_TX_CFG_LASER_OFF,
        )?;
        self.bus.write32(
            regs::pon_reg(reg::GDTX_IDLE_LEVEL, pon),
            reg::GDTX_IDLE_LEVEL_DEFAULT,
        )?;
        self.bus.write32(
            regs::pon_reg(reg::GDTX_DESP_IN_FIFO_GAP, pon),
            reg::GDTX_DESP_IN_FIFO_GAP_DEFAULT,
        )?;

        // Ensure bit_order_en[8] = 1 in xgpon_sel
        self.bus.modify32(
            regs::pon_reg(greg::XGPON_SEL, pon),
            0,
            greg::XGPON_SEL_BIT_ORDER_EN,
        )?;
        fabric::check_chip_alive(self.bus.as_ref(), "Stage C GPON GURX/GDTX 配置后")?;
        Ok(())
    }

    /// Stage D — ZX279201 `tdba` default config (`Drv_Tdmdba_SetDefaultCfg`) + `BwMapInitToHW`.
    fn init_stage_d_and_bwmap(&self, pon: u8) -> Result<()> {
        // BwManagerConfigInit_Gpon + Drv_Tdmdba_SetDefaultCfg, FPP non-TDM.
        // The 19,440-tick counter is NOT a count of 32-bit words. Keep XG
        // access limits and unrelated scheduler fields intact.
        const GAP: u32 = 128;
        const FEC_MIN: u32 = 85;
        const FRAMES: u32 = 4;
        let remaining = (DBA_FRAME_BYTES - GAP - FEC_MIN) * FRAMES;
        let during_sn = DBA_FRAME_BYTES * (FRAMES - 2) - (GAP + FEC_MIN) * (FRAMES - 3);
        self.update_fields(pon, reg::TDBA_ACCESS1, 0x003f_fffe, (GAP << 11) | (384 << 1))?;
        self.update_fields(pon, reg::TDBA_ACCESS2, 0xff00_00ff, (FEC_MIN << 24) | 44)?;
        self.update_fields(pon, reg::TDBA_SU_CFG2, 1 << 20, 1 << 20)?;
        self.bus.write32(
            regs::pon_reg(reg::TDBA_ASC_CFG, pon),
            (DBA_FRAME_BYTES << 6) | FRAMES,
        )?;
        self.update_fields(pon, reg::TDBA_SU_CFG1, 0xff, 0x77)?;
        self.update_fields(pon, reg::TDBA_BR_CFG0, 0xf, 1)?;
        self.update_fields(pon, reg::TDBA_BR_CFG1, 7 << 6, 3 << 6)?;
        self.bus
            .write32(regs::pon_reg(reg::TDBA_PLO_BYTE1_G2, pon), 0x5101_4200)?;
        self.bus
            .write32(regs::pon_reg(reg::TDBA_PLO_BYTE1_G, pon), 0x3101_3100)?;
        self.bus.write32(regs::pon_reg(reg::TDBA_SYM_GPON_CFG, pon), 0)?;
        self.bus.write32(regs::pon_reg(reg::TDBA_PLOAM_CTRL, pon), 3)?;

        // Sub_InitDbaManagerByLink: disable short-window insertion, then
        // program the normal and SN budgets calculated by Dba_UsBwInit_Gpon.
        self.update_fields(pon, reg::TDBA_SU_CFG3, 1 << 20, 0)?;
        self.update_fields(pon, reg::TDBA_SU_CFG2, 0x000f_ffff, remaining)?;
        self.update_fields(pon, reg::TDBA_SU_CFG3, 0x000f_ffff, during_sn)?;

        // Sub_DbaManagerEnable: Drv_Tcont_FuncSet(link, 1) enables `dba_tcont_en.tcont_func_en[0]`
        // (preserving silicon default `reg2asc_last_gapmode1_cut[1] = 1`) before BwMapInitToHW.
        self.update_fields(pon, reg::TDBA_TCONT_EN, 1 << 0, 1 << 0)?;

        // Initial Ping-Pong BWmap bootstrap (`BwMapInitToHW` + `Drv_Tdmdba_SetMapCfg`)
        let cpu_ctrl = regs::pon_reg(reg::TDBA_CPU_CTRL, pon);
        let cbac = regs::pon_reg(reg::TDBA_CBAC, pon);
        let tmctrl = regs::pon_reg(reg::TDBA_TMCTRL, pon);

        self.bus.write32(cpu_ctrl, 1 << 0)?; // force_bwm = 1
        self.bus.write32(cbac, 0)?; // cbae = 0

        fabric::check_chip_alive(self.bus.as_ref(), "Stage D TDBA 间接写入前")?;
        let empty = GponBwmapEntry::empty_terminator(false).encode_words();
        self.bus
            .pon_indir_write(IndirBase::GponTdba, pon, reg::SUB_TDBA_MAPA, 0, &empty)?;
        self.bus
            .pon_indir_write(IndirBase::GponTdba, pon, reg::SUB_TDBA_MAPB, 0, &empty)?;

        // Wait for cbardy_g[16] == 1, enable CBA (cbae[0] = 1), then zero both cyccon fields
        // matching Drv_Tdmdba_SetMapCfg inside BwMapInitToHW.
        let mut ready = false;
        for _ in 0..5_000 {
            let v = fabric::reject_all_ones_spi(self.bus.read32(cbac)?, cbac, "Stage D TDBA CBA 等待")?;
            if (v & (1 << 16)) != 0 {
                ready = true;
                break;
            }
        }
        if !ready {
            return Err(OltError::Timeout("GPON TDBA CBA 未就绪 (cbardy_g=0)".to_string()));
        }
        self.bus.write32(cbac, 1)?;
        self.bus.write32(regs::pon_reg(reg::TDBA_CYCMAPA_G, pon), 0)?;
        self.bus.write32(regs::pon_reg(reg::TDBA_CYCMAPB_G, pon), 0)?;
        self.bus.write32(cpu_ctrl, 0)?; // release force_bwm

        // Sub_DbaManagerEnable: DbaClockEnable (tmren 0 -> 1) then Drv_CbaModeSet(link, 1).
        self.bus.write32(tmctrl, reg::TDBA_TMCTRL_RST)?;
        self.bus.write32(tmctrl, reg::TDBA_TMCTRL_EN)?;
        self.bus.write32(cbac, 1)?;
        fabric::check_chip_alive(self.bus.as_ref(), "Stage D GPON TDBA/BWmap 配置后")?;
        Ok(())
    }

    fn grant_to_bwmap(&self, grant: &GrantEntry, is_last: bool) -> GponBwmapEntry {
        let max_byte = self.family.upstream_frame_bytes().saturating_sub(1);
        let start = grant.start_time.min(max_byte) as u16;
        let stop = grant
            .start_time
            .saturating_add(grant.grant_size.saturating_sub(1))
            .min(max_byte) as u16;
        let f = grant.flags;
        let dbr = if (f & grant_flags::DBR_MODE1) != 0 {
            2
        } else if (f & grant_flags::DBR_EN) != 0 {
            1
        } else {
            0
        };
        let bprofile = ((f & grant_flags::BURST_PROFILE_MASK) >> grant_flags::BURST_PROFILE_SHIFT) as u8;
        GponBwmapEntry {
            first_of_burst: (f & grant_flags::FIRST_OF_BURST) != 0,
            last_of_burst: (f & grant_flags::LAST_OF_BURST) != 0,
            empty_access: (f & grant_flags::EMPTY_ACCESS) != 0,
            sn_access: (f & grant_flags::SN_ACCESS) != 0,
            rang_access: (f & grant_flags::RANG_ACCESS) != 0,
            rang_win: (f & grant_flags::RANG_WIN) != 0,
            end_of_map: is_last || (f & grant_flags::END_OF_MAP) != 0,
            end_of_frm: is_last || (f & grant_flags::END_OF_FRAME) != 0,
            alloc_id: grant.alloc_or_llid & 0x0fff,
            pls: (f & grant_flags::PLS) != 0,
            ploam_en: (f & grant_flags::PLOAM_OR_REPORT) != 0,
            fec: (f & grant_flags::FEC) != 0,
            dbr,
            fwi: (f & grant_flags::FWI) != 0,
            sym_mode: false, // write_tdmdba_map_access: only ratemode selects this turn
            pon_mode: false,
            rate_mode: self.family == PonFamily::GponSym,
            burst_profile: bprofile,
            start_time: start,
            stop_time: stop,
        }
    }
}

impl PonMacHal for GponMacHal {
    fn family(&self) -> PonFamily {
        self.family
    }

    fn init_link(&self, pon: u8) -> Result<()> {
        fabric::validate_pon_port(pon)?;
        fabric::probe_chip(self.bus.as_ref())?;
        fabric::init_stage_a(self.bus.as_ref(), pon, self.family)?;
        fabric::init_stage_b(self.bus.as_ref(), pon, self.family)?;
        self.init_stage_c(pon)?;
        self.init_stage_d_and_bwmap(pon)?;
        fabric::init_stage_e_ursm_enable(self.bus.as_ref(), pon, self.family)?;
        Ok(())
    }

    fn set_tx_enable(&self, pon: u8, framing_en: bool, laser_on: bool) -> Result<()> {
        fabric::validate_pon_port(pon)?;
        let tx_cfg_addr = regs::pon_reg(reg::GDTX_TX_CFG, pon);

        if laser_on {
            if !self.bus.is_laser_allowed() {
                self.bus.write32(
                    tx_cfg_addr,
                    reg::GDTX_TX_CFG_BASE
                        | if framing_en { reg::GDTX_TX_CFG_TXEN } else { 0 }
                        | reg::GDTX_TX_CFG_PONDIS_SOFT,
                )?;
                return Err(OltError::SafetyInterlock(
                    "GPON 激光安全联锁未解锁，禁止清除 pondis_soft".to_string(),
                ));
            }
            let legacy_dis = self.bus.read32(top::REG_MINIOLT_TX_DIS)?;
            if (legacy_dis & top::MINIOLT_TX_DIS_BIT) != 0 {
                return Err(OltError::SafetyInterlock(
                    "硬件主关光寄存器仍处于关断状态，禁止开启下行激光".to_string(),
                ));
            }
        }

        let mut val = reg::GDTX_TX_CFG_BASE;
        if framing_en {
            val |= reg::GDTX_TX_CFG_TXEN;
        }
        if !laser_on {
            val |= reg::GDTX_TX_CFG_PONDIS_SOFT;
        }
        self.bus.write32(tx_cfg_addr, val)?;
        Ok(())
    }

    fn send_control(&self, pon: u8, msg: &ControlMsg, repeat: u8) -> Result<()> {
        fabric::validate_pon_port(pon)?;
        let (onu_id, msg_id, data) = match *msg {
            ControlMsg::GponPloam { onu_id, msg_id, data } => (onu_id, msg_id, data),
            _ => {
                return Err(OltError::Protocol(
                    "GPON HAL 仅接受 GPON PLOAM 控制消息".to_string(),
                ))
            }
        };

        let ctl_addr = regs::pon_reg(reg::GDTX_DPLM_CTL, pon);
        let mut idle = false;
        for _ in 0..5_000 {
            if (self.bus.read32(ctl_addr)? & 1) == 0 {
                idle = true;
                break;
            }
        }
        if !idle {
            return Err(OltError::Timeout("GPON PLOAMd 发送 FIFO 持续忙".to_string()));
        }

        let words = gpon_ploam_to_words(onu_id, msg_id, data);
        self.bus
            .write32(regs::pon_reg(reg::GDTX_DPLM_DATA0, pon), words[0])?;
        self.bus
            .write32(regs::pon_reg(reg::GDTX_DPLM_DATA1, pon), words[1])?;
        self.bus
            .write32(regs::pon_reg(reg::GDTX_DPLM_DATA2, pon), words[2])?;

        let times = repeat.clamp(1, 3) as u32;
        self.bus.write32(ctl_addr, (times << 1) | 1)?;

        for _ in 0..5_000 {
            if (self.bus.read32(ctl_addr)? & 1) == 0 {
                let delay = Self::processing_delay(msg_id);
                if !cfg!(test) && !delay.is_zero() {
                    std::thread::sleep(delay);
                }
                return Ok(());
            }
        }
        Err(OltError::Timeout("等待 GPON PLOAMd 发送完成超时".to_string()))
    }

    fn poll_control(&self, pon: u8) -> Result<Option<(ControlMsg, RangingMeta)>> {
        fabric::validate_pon_port(pon)?;
        let sta_addr = regs::pon_reg(reg::GURX_UPPPFDTS, pon);
        let sta = fabric::reject_all_ones_spi(self.bus.read32(sta_addr)?, sta_addr, "GPON PLOAMu 状态读取")?;
        if (sta & 1) == 0 {
            return Ok(None);
        }

        let w0 = self.bus.read32(regs::pon_reg(reg::GURX_UPPPFDT0, pon))?;
        let w1 = self.bus.read32(regs::pon_reg(reg::GURX_UPPPFDT1, pon))?;
        let w2 = self.bus.read32(regs::pon_reg(reg::GURX_UPPPFDT2, pon))?;
        let f3 = self.bus.read32(regs::pon_reg(reg::GURX_UPPPFDT3, pon))?;
        let f4 = self.bus.read32(regs::pon_reg(reg::GURX_UPPPFDT4, pon))?;
        let f5 = self.bus.read32(regs::pon_reg(reg::GURX_UPPPFDT5, pon))?;

        // Pop FIFO immediately after reading all 6 data/info words
        self.bus.write32(sta_addr, 1)?;

        let info = GponPloamuInfo::decode(f3, f4, f5);
        if info.crc_error {
            return Err(OltError::Protocol("收到 CRC-8 校验错误的 GPON PLOAMu".to_string()));
        }

        let (onu_id, msg_id, data) = gpon_ploam_from_words([w0, w1, w2]);
        let (rtt_bits, eqd) = calculate_gpon_eqd(self.family, &info, 0, self.target_sstart_bytes);
        let meta = RangingMeta {
            rtt_bits,
            eqd,
            onu_id: if onu_id == GPON_BROADCAST_ONU_ID {
                None
            } else {
                Some(onu_id as u16)
            },
            // Bits 31:24 are the received CRC, not the HAL LOS/Dying Gasp flags.
            raw_status: f3 & 0x00ff_ffff,
        };
        Ok(Some((
            ControlMsg::GponPloam {
                onu_id,
                msg_id,
                data,
            },
            meta,
        )))
    }

    fn open_discovery_window(&self, pon: u8, target_alloc: Option<u16>) -> Result<()> {
        fabric::validate_pon_port(pon)?;
        if target_alloc.is_some_and(|id| id > GPON_MAX_ONU_ID) {
            return Err(OltError::InvalidArg("GPON 测距目标超出 ONU-ID 范围".to_string()));
        }
        self.commit_sn_window(pon, Self::build_verified_quiet_window(self.family, target_alloc))
    }

    fn program_bwmap(&self, pon: u8, grants: &[GrantEntry]) -> Result<()> {
        fabric::validate_pon_port(pon)?;
        if grants.len() > 1280 {
            return Err(OltError::InvalidArg(format!(
                "GPON BWmap 授权数量 {} 超出硬件容量 1280",
                grants.len()
            )));
        }

        if grants.is_empty() {
            let empty = [GponBwmapEntry::empty_terminator(false)];
            return self.commit_raw_bwmap(pon, &empty, 1);
        }

        let last_idx = grants.len() - 1;
        let entries: Vec<GponBwmapEntry> = grants
            .iter()
            .enumerate()
            .map(|(idx, grant)| self.grant_to_bwmap(grant, idx == last_idx))
            .collect();
        self.commit_raw_bwmap(pon, &entries, 1)
    }

    fn bind_alloc(&self, pon: u8, alloc_id: u16, onu_id: u16, enable: bool) -> Result<()> {
        fabric::validate_pon_port(pon)?;
        if alloc_id > GPON_MAX_TCONT_IDX {
            return Err(OltError::InvalidArg(format!(
                "GPON T-CONT 索引 {alloc_id} 超出范围 (0..={GPON_MAX_TCONT_IDX})"
            )));
        }
        if onu_id > GPON_MAX_ONU_ID {
            return Err(OltError::InvalidArg(format!(
                "GPON ONU-ID {onu_id} 超出范围 (0..={GPON_MAX_ONU_ID})"
            )));
        }
        let entry = GponTcontEntry {
            enable,
            onu_id: onu_id as u8,
        };
        self.bus.pon_indir_write(
            IndirBase::GponGurx,
            pon,
            reg::SUB_GURX_TCONT_ENTRY,
            alloc_id as u32,
            &[entry.encode()],
        )
    }

    fn bind_gem_ds(&self, pon: u8, gem_id: u16, onu_id: u16, aes_en: bool) -> Result<()> {
        fabric::validate_pon_port(pon)?;
        if gem_id > GPON_MAX_GEM_ID {
            return Err(OltError::InvalidArg(format!(
                "GPON GEM-ID {gem_id} 超出范围 (0..={GPON_MAX_GEM_ID})"
            )));
        }
        if onu_id > GPON_MAX_ONU_ID {
            return Err(OltError::InvalidArg(format!(
                "GPON ONU-ID {onu_id} 超出范围 (0..={GPON_MAX_ONU_ID})"
            )));
        }
        let entry = GponDgemAesEntry {
            aes_frm_flag: false,
            onu_id: onu_id as u8,
            aes_en,
        };
        self.bus.pon_indir_write(
            IndirBase::GponGdtx,
            pon,
            reg::SUB_GDTX_DGEM_AESEN,
            gem_id as u32,
            &[entry.encode()],
        )
    }

    fn bind_gem_route(&self, pon: u8, gem_id: u16, route: GemRoute) -> Result<()> {
        fabric::set_ursm_gem_route(self.bus.as_ref(), pon, gem_id, route)
    }
}

// ============================================================================
// ITU-T G.984.3 ONU Discovery / Ranging / Activation FSM (Zero Vendor Lock)
// ============================================================================

/// Per-ONU runtime state tracked by [`GponActivationFsm`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GponOnuSession {
    pub onu_id: u8,
    pub serial: OnuSerial,
    pub state: OnuState,
    pub eqd_bits: u32,
    pub rtt_bits: u32,
    pub omci_gem_id: u16,
    pub traffic_alloc_id: u16,
    pub traffic_gem_id: u16,
}

/// Complete ITU-T G.984.3 GPON discovery, ranging, EqD, and 3-table activation FSM.
///
/// Accepts **any** vendor OUI (`HWTC`, `ZTEG`, `FHTT`, `ALCL`, etc.) without whitelist checks.
pub struct GponActivationFsm {
    pon: u8,
    sessions: HashMap<u8, GponOnuSession>,
    by_serial: HashMap<OnuSerial, u8>,
    next_onu_id: u8,
}

impl GponActivationFsm {
    pub fn new(pon: u8) -> Self {
        Self {
            pon,
            sessions: HashMap::new(),
            by_serial: HashMap::new(),
            next_onu_id: 1,
        }
    }

    pub fn sessions(&self) -> &HashMap<u8, GponOnuSession> {
        &self.sessions
    }

    pub fn get_session(&self, onu_id: u8) -> Option<&GponOnuSession> {
        self.sessions.get(&onu_id)
    }

    /// Broadcasts `Upstream_Overhead` + `Extended_Burst_Length` (3x each) and opens a 4-entry SN quiet window.
    pub fn start_discovery_round(&self, hal: &dyn PonMacHal) -> Result<()> {
        send_discovery_overhead(hal, self.pon)?;
        hal.open_discovery_window(self.pon, None)
    }

    fn alloc_onu_id(&mut self) -> Result<u8> {
        for _ in 0..127 {
            let cand = self.next_onu_id;
            self.next_onu_id = if self.next_onu_id >= 126 {
                1
            } else {
                self.next_onu_id + 1
            };
            if !self.sessions.contains_key(&cand) {
                return Ok(cand);
            }
        }
        Err(OltError::Protocol("GPON ONU-ID 地址池已耗尽 (1..=126)".to_string()))
    }

    /// Processes one polled upstream PLOAMu message and advances the G.984.3 state machine.
    pub fn handle_ploamu(
        &mut self,
        hal: &dyn PonMacHal,
        msg: &ControlMsg,
        meta: RangingMeta,
    ) -> Result<Option<GponOnuSession>> {
        let ControlMsg::GponPloam { onu_id, msg_id, data } = *msg else {
            return Ok(None);
        };

        match msg_id {
            ploamu::SERIAL_NUMBER_ONU => {
                let mut sn_bytes = [0u8; 8];
                sn_bytes.copy_from_slice(&data[0..8]);
                let serial = OnuSerial(sn_bytes);

                // Phase 1: Unassigned ONU responded in SN discovery window -> Assign_ONU-ID + open ranging window
                if onu_id == GPON_BROADCAST_ONU_ID && !self.by_serial.contains_key(&serial) {
                    let assigned = self.alloc_onu_id()?;
                    let fam = hal.family();
                    let session = GponOnuSession {
                        onu_id: assigned,
                        serial,
                        state: OnuState::Ranging,
                        eqd_bits: 0,
                        rtt_bits: meta.rtt_bits,
                        omci_gem_id: assigned as u16,
                        traffic_alloc_id: fam.default_traffic_alloc_id(assigned as u16, 1),
                        traffic_gem_id: fam.default_traffic_gem_id(assigned as u16, 1),
                    };
                    self.by_serial.insert(serial, assigned);
                    self.sessions.insert(assigned, session.clone());

                    // Bind default OMCI T-CONT (`alloc_id == onu_id`) so ranging burst is recognized
                    hal.bind_alloc(self.pon, assigned as u16, assigned as u16, true)?;
                    hal.send_control(self.pon, &msg_assign_onu_id(assigned, serial), 3)?;
                    hal.open_discovery_window(self.pon, Some(assigned as u16))?;
                    return Ok(Some(session));
                }

                // Phase 2: Ranging response -> send Ranging_Time, configure OMCI + traffic T-CONT/GEM, activate!
                let target_id = if onu_id != GPON_BROADCAST_ONU_ID {
                    onu_id
                } else {
                    match self.by_serial.get(&serial).copied() {
                        Some(id) => id,
                        None => return Ok(None),
                    }
                };
                if let Some(sess) = self.sessions.get_mut(&target_id) {
                    sess.rtt_bits = meta.rtt_bits;
                    sess.eqd_bits = meta.eqd;
                    sess.state = OnuState::Active;
                    let snapshot = sess.clone();

                    // ITU-T G.984.3 activation PLOAMd sequence (repeat=3 for Ranging_Time)
                    hal.send_control(self.pon, &msg_ranging_time(snapshot.onu_id, snapshot.eqd_bits), 3)?;
                    hal.send_control(
                        self.pon,
                        &msg_configure_port_id(snapshot.onu_id, snapshot.omci_gem_id, true),
                        3,
                    )?;
                    hal.send_control(
                        self.pon,
                        &msg_assign_alloc_id(snapshot.onu_id, snapshot.traffic_alloc_id, true),
                        3,
                    )?;

                    // ZX279201 3-table data/control path enablement (cleartext AES=false default):
                    // 1) T-CONT -> ONU-ID (`urx_tcont_entry`)
                    hal.bind_alloc(self.pon, snapshot.omci_gem_id, snapshot.onu_id as u16, true)?;
                    hal.bind_alloc(self.pon, snapshot.traffic_alloc_id, snapshot.onu_id as u16, true)?;
                    // 2) Upstream GEM -> URSM destination (`rsm_des_0/1`), incl. multicast/broadcast GEMs
                    hal.bind_gem_route(self.pon, snapshot.omci_gem_id, GemRoute::Omci)?;
                    hal.bind_gem_route(self.pon, snapshot.traffic_gem_id, GemRoute::EthData)?;
                    hal.bind_gem_route(self.pon, GPON_MULTICAST_GEM_ID, GemRoute::EthData)?;
                    hal.bind_gem_route(self.pon, GPON_BROADCAST_GEM_ID, GemRoute::EthData)?;
                    // 3) Downstream GEM -> ONU-ID / AES (`dgem_aesen`)
                    hal.bind_gem_ds(self.pon, snapshot.omci_gem_id, snapshot.onu_id as u16, false)?;
                    hal.bind_gem_ds(self.pon, snapshot.traffic_gem_id, snapshot.onu_id as u16, false)?;

                    self.refresh_bwmap(hal)?;
                    return Ok(Some(snapshot));
                }
            }
            ploamu::DYING_GASP => {
                if let Some(sess) = self.sessions.get_mut(&onu_id) {
                    sess.state = OnuState::DyingGasp;
                    return Ok(Some(sess.clone()));
                }
            }
            _ => {}
        }
        Ok(None)
    }

    /// Rebuilds the active Ping-Pong BWmap for all active ONUs (both OMCI and traffic T-CONTs).
    pub fn refresh_bwmap(&self, hal: &dyn PonMacHal) -> Result<()> {
        let mut active: Vec<&GponOnuSession> = self
            .sessions
            .values()
            .filter(|s| matches!(s.state, OnuState::Active | OnuState::OmciProvisioned))
            .collect();
        active.sort_by_key(|s| s.onu_id);

        let mut grants = Vec::with_capacity(active.len() * 2);
        let mut cursor: u32 = 120;
        let max_bytes = hal.family().upstream_frame_bytes().saturating_sub(64);
        let slot_size: u32 = if active.is_empty() {
            0
        } else {
            ((max_bytes.saturating_sub(cursor)) / (active.len() as u32 * 2)).clamp(64, 2048)
        };

        for sess in active {
            grants.push(GrantEntry::data_burst(sess.omci_gem_id, cursor, 128));
            cursor = cursor.saturating_add(160);
            grants.push(GrantEntry::data_burst(
                sess.traffic_alloc_id,
                cursor,
                slot_size,
            ));
            cursor = cursor.saturating_add(slot_size + 32);
        }
        hal.program_bwmap(self.pon, &grants)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::{InMemoryBus, SimulatedGponPloamRx};

    #[test]
    fn gpon_crc8_matches_itu_g984_polynomial() {
        assert_eq!(gpon_ploam_crc8(&[0u8; 12]), 0x00);
        // Single-byte impulse at byte 11 -> polynomial 0x07 directly
        let mut impulse = [0u8; 12];
        impulse[11] = 0x01;
        assert_eq!(gpon_ploam_crc8(&impulse), 0x07);

        let msg = pack_gpon_ploam12(0xff, ploamd::ASSIGN_ONU_ID, [1, b'H', b'W', b'T', b'C', 1, 2, 3, 4, 0]);
        let crc = gpon_ploam_crc8(&msg);
        let mut frame13 = [0u8; 13];
        frame13[..12].copy_from_slice(&msg);
        frame13[12] = crc;
        assert!(verify_gpon_ploam_crc8(&frame13));
        frame13[5] ^= 0x01;
        assert!(!verify_gpon_ploam_crc8(&frame13));
    }

    #[test]
    fn gpon_eqd_math_handles_frame_wrap_and_symmetric_rate() {
        // 1.244G GPON with 4-bit frame wrap: expected=15, actual=1 -> delta_frames=2
        let info = GponPloamuInfo {
            expected_frame: 15,
            actual_frame: 1,
            expected_start: 100,
            actual_sstart: 110,
            bit_shift: 5,
            ranging_access: true,
            ..Default::default()
        };
        let (rtd, eqd) = calculate_gpon_eqd(PonFamily::Gpon, &info, 0, 100);
        let expected_rtd = ((2 * 19_440 + 10) << 3) + 5;
        let expected_teqd = (2 * 19_440 + 100) << 3;
        assert_eq!(rtd, expected_rtd);
        assert_eq!(eqd, expected_teqd - expected_rtd);

        // Work type 1 halves both raw pointers before subtracting, including odd values.
        let info_sym = GponPloamuInfo {
            expected_frame: 3,
            actual_frame: 4,
            expected_start: 101,
            actual_sstart: 104,
            bit_shift: 3,
            ..Default::default()
        };
        let (rtd_sym, eqd_sym) = calculate_gpon_eqd(PonFamily::GponSym, &info_sym, 0, 100);
        assert_eq!(rtd_sym, ((19_440 + 2) << 3) + 3);
        assert_eq!(eqd_sym, ((19_440 + 98) << 3) - 3);
    }

    #[test]
    fn gpon_ping_pong_bwmap_and_laser_interlock() {
        let bus = Arc::new(InMemoryBus::new_zx279201());
        let hal = GponMacHal::new(bus.clone(), PonFamily::Gpon).unwrap();
        hal.init_link(0).unwrap();

        // After init_link, laser MUST remain OFF (pondis_soft=1)
        assert_eq!(bus.peek_reg(reg::GDTX_TX_CFG) & reg::GDTX_TX_CFG_PONDIS_SOFT, 1);
        // Attempting laser_on=true while kernel interlock is locked MUST fail
        assert!(matches!(
            hal.set_tx_enable(0, true, true),
            Err(OltError::SafetyInterlock(_))
        ));
        // Framing on with laser off -> 0x37
        hal.set_tx_enable(0, true, false).unwrap();
        assert_eq!(bus.peek_reg(reg::GDTX_TX_CFG), 0x37);

        // Unlock kernel interlock -> laser_on=true produces golden 0x36!
        bus.set_laser_allowed(true);
        hal.set_tx_enable(0, true, true).unwrap();
        assert_eq!(bus.peek_reg(reg::GDTX_TX_CFG), 0x36);

        // Ping-Pong BWmap switching toggles `dba_cbas.actmap[16]` on each call
        assert_eq!(bus.peek_reg(reg::TDBA_CBAS) & (1 << 16), 0); // MapA active
        hal.program_bwmap(0, &[GrantEntry::data_burst(256, 120, 512)])
            .unwrap();
        // Should have written into MapB (`sub=1`) and switched actmap -> 1
        assert_eq!(bus.peek_reg(reg::TDBA_CBAS) & (1 << 16), 1 << 16);
        let mapb_w = bus
            .peek_indir(IndirBase::GponTdba, 0, reg::SUB_TDBA_MAPB as u16, 0)
            .unwrap();
        let dec = GponBwmapEntry::decode_words([mapb_w[0], mapb_w[1]]);
        assert_eq!(dec.alloc_id, 256);
        assert!(dec.end_of_map && dec.end_of_frm);

        // Second update writes into MapA (`sub=0`) and toggles actmap -> 0
        hal.program_bwmap(0, &[GrantEntry::data_burst(257, 200, 1024)])
            .unwrap();
        assert_eq!(bus.peek_reg(reg::TDBA_CBAS) & (1 << 16), 0);
        let mapa_w = bus
            .peek_indir(IndirBase::GponTdba, 0, reg::SUB_TDBA_MAPA as u16, 0)
            .unwrap();
        let dec_a = GponBwmapEntry::decode_words([mapa_w[0], mapa_w[1]]);
        assert_eq!(dec_a.alloc_id, 257);
    }

    #[test]
    fn gpon_full_activation_fsm_multi_vendor_zero_whitelist() {
        let bus = Arc::new(InMemoryBus::new_zx279201());
        bus.set_laser_allowed(true);
        let hal = GponMacHal::new(bus.clone(), PonFamily::Gpon).unwrap();
        hal.init_link(0).unwrap();
        hal.set_tx_enable(0, true, true).unwrap();

        let mut fsm = GponActivationFsm::new(0);
        fsm.start_discovery_round(&hal).unwrap();

        // Simulate 4 different vendor ONUs (Huawei, FiberHome, Nokia/Alcatel, ZTE)
        let vendors = [
            OnuSerial::parse("HWTC11223344").unwrap(),
            OnuSerial::parse("FHTT55667788").unwrap(),
            OnuSerial::parse("ALCL99AABBCC").unwrap(),
            OnuSerial::parse("ZTEGDDEEFF00").unwrap(),
        ];

        for (idx, sn) in vendors.iter().enumerate() {
            let expected_id = (idx + 1) as u8;
            let mut sn_data = [0u8; 10];
            sn_data[0..8].copy_from_slice(&sn.0);

            // 1) Discovery SN PLOAMu (onu_id = 0xFF)
            let w_disc = gpon_ploam_to_words(0xff, ploamu::SERIAL_NUMBER_ONU, sn_data);
            let (f3, f4, f5) = GponPloamuInfo {
                expected_frame: 0,
                actual_frame: 1,
                expected_start: 100,
                actual_sstart: 120,
                bit_shift: 3,
                ..Default::default()
            }
            .encode();
            bus.push_gpon_ploamu(
                0,
                SimulatedGponPloamRx {
                    data0: w_disc[0],
                    data1: w_disc[1],
                    data2: w_disc[2],
                    info3: f3,
                    info4: f4,
                    info5: f5,
                },
            );
            let (msg1, meta1) = hal.poll_control(0).unwrap().unwrap();
            let s1 = fsm.handle_ploamu(&hal, &msg1, meta1).unwrap().unwrap();
            assert_eq!(s1.onu_id, expected_id);
            assert_eq!(s1.state, OnuState::Ranging);

            // 2) Ranging SN PLOAMu (onu_id = assigned)
            let w_rng = gpon_ploam_to_words(expected_id, ploamu::SERIAL_NUMBER_ONU, sn_data);
            let (rf3, rf4, rf5) = GponPloamuInfo {
                expected_frame: 2,
                actual_frame: 3,
                expected_start: 100,
                actual_sstart: 108,
                bit_shift: 2,
                ranging_access: true,
                ..Default::default()
            }
            .encode();
            bus.push_gpon_ploamu(
                0,
                SimulatedGponPloamRx {
                    data0: w_rng[0],
                    data1: w_rng[1],
                    data2: w_rng[2],
                    info3: rf3,
                    info4: rf4,
                    info5: rf5,
                },
            );
            let (msg2, meta2) = hal.poll_control(0).unwrap().unwrap();
            let s2 = fsm.handle_ploamu(&hal, &msg2, meta2).unwrap().unwrap();
            assert_eq!(s2.state, OnuState::Active);
            assert!(s2.eqd_bits > 0);

            // Verify all 3 hardware tables bound for this ONU!
            assert_eq!(
                fabric::get_ursm_gem_route(bus.as_ref(), 0, s2.omci_gem_id).unwrap(),
                GemRoute::Omci
            );
            assert_eq!(
                fabric::get_ursm_gem_route(bus.as_ref(), 0, s2.traffic_gem_id).unwrap(),
                GemRoute::EthData
            );
            let tcont_w = bus
                .peek_indir(IndirBase::GponGurx, 0, reg::SUB_GURX_TCONT_ENTRY as u16, s2.traffic_alloc_id as u32)
                .unwrap();
            let tc = GponTcontEntry::decode(tcont_w[0]);
            assert!(tc.enable && tc.onu_id == expected_id);

            let dgem_w = bus
                .peek_indir(IndirBase::GponGdtx, 0, reg::SUB_GDTX_DGEM_AESEN as u16, s2.traffic_gem_id as u32)
                .unwrap();
            let dg = GponDgemAesEntry::decode(dgem_w[0]);
            assert_eq!(dg.onu_id, expected_id);
            assert!(!dg.aes_en);
        }

        assert_eq!(fsm.sessions().len(), 4);
        assert!(bus.gpon_tx_ploams().len() >= 18);
        assert_eq!(
            fabric::get_ursm_gem_route(bus.as_ref(), 0, GPON_MULTICAST_GEM_ID).unwrap(),
            GemRoute::EthData
        );
        assert_eq!(
            fabric::get_ursm_gem_route(bus.as_ref(), 0, GPON_BROADCAST_GEM_ID).unwrap(),
            GemRoute::EthData
        );
    }

    #[test]
    fn gpon_receiver_defaults_ploamd_3x_and_quiet_window() {
        use crate::bus::BusOp;

        let bus = Arc::new(InMemoryBus::new_zx279201());
        let hal = GponMacHal::new(bus.clone(), PonFamily::Gpon).unwrap();
        hal.init_link(0).unwrap();

        // Offline FPP profile and laser gate checks.
        assert_eq!(bus.peek_reg(greg::GIANT_FRAME_EN), 1);
        assert_eq!(bus.peek_reg(greg::OPT_CTRL_CFG), 0x0000_0008);
        assert_eq!(bus.peek_reg(greg::ROGUE_CFG0), 0x0000_0000);
        assert_eq!(bus.peek_reg(reg::GDTX_PSYNC_CFG), 0xb6ab_31e0);
        assert_eq!(bus.peek_reg(reg::GURX_TRDIS), 2);
        assert_eq!(bus.peek_reg(reg::GURX_RXCFG), 0x010c);
        assert_eq!(bus.peek_reg(reg::GURX_DELCFG), 0x2fab_5983);
        assert_eq!(bus.peek_reg(reg::GURX_WINCFG), 0x301d_211d);
        assert_eq!(bus.peek_reg(reg::GURX_PONRST), 0xa62e_9939);
        assert_eq!(bus.peek_reg(reg::TDBA_TCONT_EN), 0x0000_0003);
        assert_eq!(bus.peek_reg(reg::TDBA_TMCTRL), 1);

        // Laser-off invariant after init: BIT0=1 (pondis_soft), BIT1=0 (txen)
        let tx_off = bus.peek_reg(reg::GDTX_TX_CFG);
        assert_eq!(tx_off & reg::GDTX_TX_CFG_PONDIS_SOFT, 1);
        assert_eq!(tx_off & reg::GDTX_TX_CFG_TXEN, 0);

        for idx in [254, 255] {
            assert_eq!(
                bus.peek_indir(IndirBase::GponGurx, 0, reg::SUB_GURX_TCONT_ENTRY as u16, idx),
                Some(vec![0]),
            );
        }

        // Unlock laser -> 0x030400 = 0x36 (laser-on), then disable -> BIT0=1, BIT1=0
        bus.set_laser_allowed(true);
        hal.set_tx_enable(0, true, true).unwrap();
        assert_eq!(bus.peek_reg(reg::GDTX_TX_CFG), 0x36);
        hal.set_tx_enable(0, false, false).unwrap();
        assert_eq!(bus.peek_reg(reg::GDTX_TX_CFG) & 0x03, 0x01);

        // Verify 3x PLOAMd transmission writes exact 0x0304a0 = 0x07
        bus.clear_ops();
        hal.send_control(0, &msg_upstream_overhead(0x20, 0, 0, 0xaa), 3)
            .unwrap();
        hal.send_control(
            0,
            &msg_extended_burst_length(GPON_EXT_BURST_T3_SYNC, GPON_EXT_BURST_T3_OPER),
            3,
        )
        .unwrap();
        let ctl_writes: Vec<u32> = bus
            .ops()
            .into_iter()
            .filter_map(|op| match op {
                BusOp::Write {
                    addr: reg::GDTX_DPLM_CTL,
                    val,
                } => Some(val),
                _ => None,
            })
            .collect();
        assert_eq!(ctl_writes, vec![0x0000_0007, 0x0000_0007]);

        // Verify 4-entry TDMDBA Quiet Window programming
        hal.open_discovery_window(0, None).unwrap();
        let active_sub = reg::SUB_TDBA_SN_MEM as u16;
        let qw0 = GponBwmapEntry::decode_words({
            let w = bus.peek_indir(IndirBase::GponTdba, 0, active_sub, 0).unwrap();
            [w[0], w[1]]
        });
        let qw2 = GponBwmapEntry::decode_words({
            let w = bus.peek_indir(IndirBase::GponTdba, 0, active_sub, 2).unwrap();
            [w[0], w[1]]
        });
        let qw3 = GponBwmapEntry::decode_words({
            let w = bus.peek_indir(IndirBase::GponTdba, 0, active_sub, 3).unwrap();
            [w[0], w[1]]
        });
        assert_eq!(qw0.alloc_id, 0x00ff);
        assert!(qw0.first_of_burst && qw0.rang_win && qw0.end_of_frm);
        assert_eq!(qw0.start_time, 30);
        assert_eq!(qw0.stop_time, 19_439);
        assert_eq!(qw2.alloc_id, 0x00fe);
        assert!(qw2.sn_access && !qw2.rang_access && qw2.ploam_en);
        assert_eq!(qw2.start_time, 14_201);
        assert_eq!(qw2.stop_time, 14_213);
        assert!(qw3.last_of_burst && qw3.rang_win && qw3.end_of_frm && qw3.end_of_map);
    }

    #[test]
    fn fpp_receiver_scheduler_and_serdes_ownership_on_both_turns() {
        use crate::bus::BusOp;
        for family in [PonFamily::Gpon, PonFamily::GponSym] {
            let bus = Arc::new(InMemoryBus::new_zx279201());
            bus.seed_reg(top::REG_SERDES_CTRL, 0x0020_0101);
            bus.seed_reg(reg::GURX_RXCFG, 0x10ee);
            bus.seed_reg(reg::TDBA_ACCESS2, 0x4428_2020);
            bus.seed_reg(reg::TDBA_SU_CFG1, 0x201f_ff55);
            let hal = GponMacHal::new(bus.clone(), family).unwrap();
            hal.init_link(0).unwrap();
            let writes: Vec<_> = bus
                .ops()
                .into_iter()
                .filter_map(|op| {
                    let BusOp::Write { addr, val } = op else {
                        return None;
                    };
                    assert!(!(0x060000..0x090000).contains(&addr));
                    matches!(addr, 0x030074 | 0x03020c | 0x030220..=0x030225 | 0x030251
                    | 0x03028b | 0x030290..=0x030292 | 0x030a8c | 0x030ac0..=0x030adc
                    | 0x030a40..=0x030a45)
                    .then_some((addr, val))
                })
                .collect();
            assert_eq!(
                writes,
                [
                    (0x030074, 0xed0),
                    (0x030220, 2),
                    (0x030223, 0x2fab_5983),
                    (0x03020c, 0x2fab_5983),
                    (0x030222, 0x344),
                    (0x030221, 0x116c),
                    (0x03028b, 0x10400),
                    (0x030224, 0x301d_211d),
                    (0x030225, 0xa62e_9939),
                    (0x030224, 0x301d_211d),
                    (0x030290, 0xd0039),
                    (0x030291, 0x142e),
                    (0x030292, 0x1430),
                    (0x030225, 0xa62e_9939),
                    (
                        0x030251,
                        if family == PonFamily::GponSym {
                            0x07fd_07ff
                        } else {
                            0x07f9_07ff
                        },
                    ),
                    (0x030ac0, 0x40300),
                    (0x030ac1, 0x5528_202c),
                    (0x030ac8, 0x100000),
                    (0x030ac3, 0x12fc04),
                    (0x030ac7, 0x201f_ff77),
                    (0x030acb, 1),
                    (0x030acc, 0xc0),
                    (0x030adc, 0x5101_4200),
                    (0x030ad4, 0x3101_3100),
                    (0x030a8c, 0),
                    (0x030ad2, 3),
                    (0x030ac9, 0),
                    (0x030ac8, 0x112c6c),
                    (0x030ac9, 0x970b),
                    (0x030ad3, 3),
                    (0x030aca, 1),
                    (0x030a44, 0),
                    (0x030a44, 1),
                    (0x030a40, 0),
                    (0x030a42, 0),
                    (0x030aca, 0),
                    (0x030a45, 0),
                    (0x030a45, 1),
                    (0x030a44, 1),
                ],
                "{family:?}"
            );
            assert_eq!(bus.peek_reg(top::REG_SERDES_CTRL), 0x0020_0101);
            assert_eq!(bus.peek_reg(reg::GDTX_TX_CFG), 0x35);
            assert_eq!(
                calculate_gpon_eqd(family, &GponPloamuInfo::default(), 0, hal.target_sstart_bytes),
                (0, 311_040)
            );
        }
    }

    #[test]
    fn discovery_fifo_then_verified_sn_memory_does_not_replace_traffic() {
        use crate::bus::BusOp;
        assert_eq!(GponMacHal::processing_delay(0x01).as_micros(), 750);
        assert_eq!(GponMacHal::processing_delay(0x14).as_millis(), 100);
        assert_eq!(GponMacHal::processing_delay(0x03).as_millis(), 100);
        for (family, oh, ebl, sn, range, tail, rate) in [
            (
                PonFamily::Gpon,
                0xff01_2000,
                0xff14_7711,
                0xd00f_e400,
                0x3779_3785,
                0x3786_4bc8,
                0,
            ),
            (
                PonFamily::GponSym,
                0xfe01_2000,
                0xfe14_774e,
                0xd00f_f404,
                0x3779_377f,
                0x3780_4bc8,
                4,
            ),
        ] {
            let bus = Arc::new(InMemoryBus::new_zx279201());
            let hal = GponMacHal::new(bus.clone(), family).unwrap();
            hal.init_link(0).unwrap();
            hal.program_bwmap(0, &[GrantEntry::data_burst(256, 120, 512)])
                .unwrap();
            let traffic = bus.peek_indir(IndirBase::GponTdba, 0, 1, 0).unwrap();
            assert_eq!(traffic[0] & 0x14, rate);
            for target in [None, Some(7)] {
                bus.clear_ops();
                if target.is_none() {
                    send_discovery_overhead(&hal, 0).unwrap();
                    let tx = bus.gpon_tx_ploams();
                    assert_eq!(tx.len(), 2); // no Serial_Number_Mask
                    assert_eq!((tx[0].repeat, tx[1].repeat), (3, 3));
                    assert_eq!(tx[0].words, [oh, 0x00aa_ab59, 0x8320_0000]);
                    assert_eq!(tx[1].words, [ebl, 0, 0]);
                }
                hal.open_discovery_window(0, target).unwrap();
                let grant = if target.is_none() { sn } else { 0xc800_7400 | rate };
                let mut expected = Vec::new();
                for (i, (hi, lo)) in [
                    (0x850f_f000 | rate, 0x001e_4bef),
                    (0x040f_f000 | rate, 0x0000_3778),
                    (grant, range),
                    (0x470f_f000 | rate, tail),
                ]
                .into_iter()
                .enumerate()
                {
                    expected.extend([(0x030a05, 0x0030_0000 | i as u32), (0x030a08, hi), (0x030a07, lo)]);
                }
                expected.extend((0..4).map(|i| (0x030a05, 0x1030_0000 | i)));
                expected.push((0x030aca, 0x870));
                let writes: Vec<_> = bus
                    .ops()
                    .into_iter()
                    .filter_map(|op| match op {
                        BusOp::Write { addr, val } if (0x030a00..0x030c00).contains(&addr) => {
                            Some((addr, val))
                        }
                        _ => None,
                    })
                    .collect();
                assert_eq!(writes, expected);
                assert_eq!(bus.peek_reg(reg::TDBA_CBAS), 1 << 16);
                assert_eq!(bus.peek_indir(IndirBase::GponTdba, 0, 1, 0).unwrap(), traffic);
            }
        }
    }

    #[test]
    fn busy_invalid_or_corrupt_sn_memory_never_triggers() {
        use crate::bus::BusOp;
        struct BadReadback(InMemoryBus);
        impl Zx279201Bus for BadReadback {
            fn read32(&self, addr: u32) -> Result<u32> {
                let v = self.0.read32(addr)?;
                Ok(if addr == 0x030a07 { v ^ 1 } else { v })
            }
            fn write32(&self, addr: u32, val: u32) -> Result<()> {
                self.0.write32(addr, val)
            }
            fn is_laser_allowed(&self) -> bool {
                false
            }
        }
        let bus = Arc::new(BadReadback(InMemoryBus::new_zx279201()));
        let hal = GponMacHal::new(bus.clone(), PonFamily::Gpon).unwrap();
        assert!(matches!(
            hal.open_discovery_window(1, None),
            Err(OltError::InvalidArg(_))
        ));
        assert!(matches!(
            hal.open_discovery_window(0, Some(254)),
            Err(OltError::InvalidArg(_))
        ));
        assert!(bus.0.ops().is_empty());
        bus.0.seed_reg(reg::TDBA_CPU_CTRL, u32::MAX);
        assert!(matches!(
            hal.open_discovery_window(0, None),
            Err(OltError::Bus(_))
        ));
        bus.0.seed_reg(reg::TDBA_CPU_CTRL, 0x870);
        assert!(matches!(
            hal.open_discovery_window(0, None),
            Err(OltError::Timeout(_))
        ));
        assert!(!bus.0.ops().iter().any(|op| matches!(op, BusOp::Write { .. })));
        bus.0.seed_reg(reg::TDBA_CPU_CTRL, 0);
        assert!(matches!(
            hal.open_discovery_window(0, None),
            Err(OltError::Bus(_))
        ));
        assert_eq!(
            bus.0
                .ops()
                .iter()
                .filter(|op| matches!(
                    op,
                    BusOp::Write {
                        addr: 0x030a05,
                        val: 0x0030_0000
                    }
                ))
                .count(),
            2
        );
        assert!(!bus
            .0
            .ops()
            .iter()
            .any(|op| matches!(op, BusOp::Write { addr: 0x030aca, .. })));
    }

    #[test]
    fn gpon_init_matches_stock_zx279201_and_never_writes_forbidden_regs() {
        use crate::bus::BusOp;
        use crate::regs::pub_fabric;

        for family in [PonFamily::Gpon, PonFamily::GponSym] {
            let bus = Arc::new(InMemoryBus::new_zx279201());
            // Seed silicon reset defaults for GURX_PON_201 (tcont_id_sn_sym=0xff, rg_rst_caltime=4, dual_allocid=0x3fd)
            bus.seed_reg(reg::GURX_PON_201, 0x07f9_03fd);
            bus.seed_reg(reg::GURX_INIT_DONE, reg::GURX_INIT_DONE_MASK);
            bus.seed_reg(top::REG_XMAC_ERR_MASK1, 0x0000_0002);

            let hal = GponMacHal::new(bus.clone(), family).unwrap();
            hal.init_link(0).unwrap();

            let (expected_xgpon_sel, expected_gurx_pon_201) = if family == PonFamily::GponSym {
                (0x0000_0f54, 0x07fd_07ff)
            } else {
                (0x0000_0954, 0x07f9_07ff)
            };
            assert_eq!(bus.peek_reg(greg::XGPON_SEL), expected_xgpon_sel);
            assert_eq!(bus.peek_reg(greg::OPT_CTRL_CFG), 0x0000_0008);
            // Verify RMW on 0x030251 preserves [29:19]=0xff & [17:14]=4 while setting bit18 per mode & [13:0]=0x7ff
            assert_eq!(bus.peek_reg(reg::GURX_PON_201), expected_gurx_pon_201);
            assert_eq!(bus.peek_reg(pub_fabric::BRIDGE_XMAC1_TX_SHORT_BYTENUM), 17);
            assert_eq!(bus.peek_reg(pub_fabric::BRIDGE_XMAC1_RX_SHORT_BYTENUM), 21);
            assert_eq!(
                bus.peek_reg(top::REG_XMAC_ERR_MASK1),
                0x0000_0002 | top::XMAC_ERR_MASK1_INIT_BITS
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
                    "GPON ({family:?}) init 不应写入寄存器 0x{forbidden:06x}"
                );
            }
        }
    }

    #[test]
    fn gpon_init_aborts_immediately_on_spi_hang_before_indir_timeout() {
        use crate::bus::BusOp;

        struct HangOnWriteBus {
            inner: Arc<InMemoryBus>,
            trigger_addr: u32,
            dead_chip_id: u32,
        }

        impl Zx279201Bus for HangOnWriteBus {
            fn read32(&self, spi_word_addr: u32) -> Result<u32> {
                self.inner.read32(spi_word_addr)
            }

            fn write32(&self, spi_word_addr: u32, val: u32) -> Result<()> {
                self.inner.write32(spi_word_addr, val)?;
                if spi_word_addr == self.trigger_addr {
                    self.inner.seed_reg(top::REG_CHIP_ID, self.dead_chip_id);
                }
                Ok(())
            }

            fn is_laser_allowed(&self) -> bool {
                self.inner.is_laser_allowed()
            }
        }

        for dead_id in [0x0000_0000u32, 0xffff_ffffu32] {
            let inner = Arc::new(InMemoryBus::new_zx279201());
            let fault_bus: Arc<dyn Zx279201Bus> = Arc::new(HangOnWriteBus {
                inner: inner.clone(),
                trigger_addr: reg::GURX_AES_SM4,
                dead_chip_id: dead_id,
            });
            let hal = GponMacHal::new(fault_bus, PonFamily::Gpon).unwrap();
            let err = hal.init_link(0).unwrap_err();
            match err {
                OltError::Bus(msg) => {
                    assert!(msg.contains("挂死"), "unexpected error: {msg}");
                    assert!(
                        msg.contains(&format!("0x{dead_id:08x}")),
                        "expected dead chip_id in error: {msg}"
                    );
                }
                other => panic!("expected immediate OltError::Bus on SPI hang, got {other:?}"),
            }
            // Must abort BEFORE touching GURX indirect command register `0x030205`
            let ops = inner.ops();
            assert!(!ops.iter().any(|op| matches!(
                op,
                BusOp::Write { addr, .. } if *addr == IndirBase::GponGurx.cmd_reg(0)
            )));
        }
    }

    #[test]
    fn p1_gurx_init_done_rejects_all_ones_sentinel_times_out_when_unready_and_rejects_bad_port() {
        // 1. All-ones sentinel 0xffff_ffff on GURX_INIT_DONE must return Bus error (never pass bitmask!)
        let bus_ff = Arc::new(InMemoryBus::new_zx279201());
        bus_ff.seed_reg(reg::GURX_INIT_DONE, 0xffff_ffff);
        let hal_ff = GponMacHal::new(bus_ff, PonFamily::Gpon).unwrap();
        assert!(matches!(hal_ff.init_link(0), Err(OltError::Bus(_))));

        // 2. Unready GURX_INIT_DONE (0x0 or partial bit 0x1/0x2) must return Timeout (never silently proceed!)
        for unready in [0x0000_0000u32, 0x0000_0001u32, 0x0000_0002u32] {
            let bus_to = Arc::new(InMemoryBus::new_zx279201());
            bus_to.seed_reg(reg::GURX_INIT_DONE, unready);
            let hal_to = GponMacHal::new(bus_to, PonFamily::Gpon).unwrap();
            assert!(
                matches!(hal_to.init_link(0), Err(OltError::Timeout(_))),
                "GURX_INIT_DONE=0x{unready:08x} must return Timeout"
            );
        }

        // 3. Unsupported board port > 0 must be rejected
        let bus_ok = Arc::new(InMemoryBus::new_zx279201());
        let hal_ok = GponMacHal::new(bus_ok, PonFamily::Gpon).unwrap();
        assert!(matches!(hal_ok.init_link(1), Err(OltError::InvalidArg(_))));
    }
}
