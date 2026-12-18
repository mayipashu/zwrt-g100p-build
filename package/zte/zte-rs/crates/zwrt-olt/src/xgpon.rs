// SPDX-License-Identifier: GPL-2.0-only
//! XG-PON (ITU-T G.987.3) & XGS-PON (ITU-T G.9807.1) MAC HAL, Pure-Rust AES-128-CMAC MIC,
//! and ONU Activation FSM for ZX279201 (`XGURX` `0x030600` / `XGDTX` `0x030800` / `ODBA` `0x030c00`).
//!
//! Zero external crates, zero closed-source binaries, zero vendor OUI/SN whitelist locks.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::bus::{OmciWireFrame, Zx279201Bus};
use crate::fabric;
use crate::hal::{
    grant_flags, ControlMsg, GemRoute, GrantEntry, OltError, OnuSerial, OnuState, PonFamily,
    PonMacHal, RangingMeta, Result,
};
use crate::regs::{
    self, gpon as gpon_reg, top, xgpon as reg, IndirBase, XgponBwmapEntry, XgponDgemAesEntry,
    XgponPloamuInfo, XgponTcontEntry,
};

/// ITU-T G.987.3 / G.9807.1 broadcast ONU-ID (`0x03FF`) and unassigned Alloc-ID (`1022` / `0x03FE`).
pub const XGPON_BROADCAST_ONU_ID: u16 = 0x03ff;
pub const XGPON_SN_BROADCAST_ALLOC_ID: u16 = 1022;
pub const XGPON_MAX_ONU_ID: u16 = 255;
pub const XGPON_MAX_TCONT_IDX: u16 = 1791;
pub const XGPON_MAX_GEM_ID: u16 = 4095;

/// Default ITU-T G.987.3 §11.2.2 broadcast / unassigned PLOAM Integrity Key (`0x55` repeated 16×).
pub const DEFAULT_PLOAM_IK: [u8; 16] = [0x55; 16];

/// Default target burst start offset (4-byte words) for XG/XGS-PON EqD calibration.
pub const DEFAULT_XGPON_TARGET_SSTART: u32 = 128;

/// ITU-T G.987.3 / G.9807.1 Downstream PLOAMd message types.
pub mod xg_ploamd {
    pub const BURST_PROFILE: u8 = 0x01;
    pub const ASSIGN_ONU_ID: u8 = 0x03;
    pub const RANGING_TIME: u8 = 0x04;
    pub const DEACTIVATE_ONU_ID: u8 = 0x05;
    pub const DISABLE_SERIAL_NUMBER: u8 = 0x06;
    pub const REQUEST_REGISTRATION: u8 = 0x09;
    pub const ASSIGN_ALLOC_ID: u8 = 0x0a;
    pub const KEY_CONTROL: u8 = 0x0d;
    pub const SLEEP_ALLOW: u8 = 0x12;
}

/// ITU-T G.987.3 / G.9807.1 Upstream PLOAMu message types.
pub mod xg_ploamu {
    pub const SERIAL_NUMBER_ONU: u8 = 0x01;
    pub const REGISTRATION: u8 = 0x02;
    pub const KEY_REPORT: u8 = 0x05;
    pub const ACKNOWLEDGE: u8 = 0x09;
    pub const SLEEP_REQUEST: u8 = 0x10;
}

/// Direction byte prepended to ITU-T G.987.3 / G.9807.1 AES-128-CMAC MIC inputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MicDirection {
    /// Upstream (ONU -> OLT): `Dir = 0x01`.
    Upstream = 0x01,
    /// Downstream (OLT -> ONU): `Dir = 0x02`.
    Downstream = 0x02,
}

// ============================================================================
// Pure-Rust FIPS 197 AES-128 & RFC 4493 AES-128-CMAC (Zero External Crates)
// ============================================================================

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const AES_RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

#[inline]
const fn gf_xtime(a: u8) -> u8 {
    let shifted = a << 1;
    if (a & 0x80) != 0 {
        shifted ^ 0x1b
    } else {
        shifted
    }
}

fn aes128_expand_key(key: &[u8; 16]) -> [[u8; 16]; 11] {
    let mut rk = [[0u8; 16]; 11];
    rk[0] = *key;
    for round in 1..=10 {
        let prev = rk[round - 1];
        let mut next = [0u8; 16];
        // RotWord + SubWord + Rcon on last word of previous round key
        let t0 = AES_SBOX[prev[13] as usize] ^ AES_RCON[round - 1];
        let t1 = AES_SBOX[prev[14] as usize];
        let t2 = AES_SBOX[prev[15] as usize];
        let t3 = AES_SBOX[prev[12] as usize];

        next[0] = prev[0] ^ t0;
        next[1] = prev[1] ^ t1;
        next[2] = prev[2] ^ t2;
        next[3] = prev[3] ^ t3;
        for i in 4..16 {
            next[i] = prev[i] ^ next[i - 4];
        }
        rk[round] = next;
    }
    rk
}

/// Encrypts a single 16-byte block under AES-128 (FIPS 197).
pub fn aes128_encrypt_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let rk = aes128_expand_key(key);
    let mut s = *block;

    for i in 0..16 {
        s[i] ^= rk[0][i];
    }

    for round in 1..=10 {
        // SubBytes
        for b in &mut s {
            *b = AES_SBOX[*b as usize];
        }
        // ShiftRows (column-major layout: col c, row r -> index c*4 + r)
        let tmp = s;
        s[1] = tmp[5];
        s[5] = tmp[9];
        s[9] = tmp[13];
        s[13] = tmp[1];

        s[2] = tmp[10];
        s[6] = tmp[14];
        s[10] = tmp[2];
        s[14] = tmp[6];

        s[3] = tmp[15];
        s[7] = tmp[3];
        s[11] = tmp[7];
        s[15] = tmp[11];

        // MixColumns (omitted on final round 10)
        if round < 10 {
            for c in 0..4 {
                let i = c * 4;
                let a0 = s[i];
                let a1 = s[i + 1];
                let a2 = s[i + 2];
                let a3 = s[i + 3];
                let xor_all = a0 ^ a1 ^ a2 ^ a3;
                s[i] = a0 ^ xor_all ^ gf_xtime(a0 ^ a1);
                s[i + 1] = a1 ^ xor_all ^ gf_xtime(a1 ^ a2);
                s[i + 2] = a2 ^ xor_all ^ gf_xtime(a2 ^ a3);
                s[i + 3] = a3 ^ xor_all ^ gf_xtime(a3 ^ a0);
            }
        }

        // AddRoundKey
        for i in 0..16 {
            s[i] ^= rk[round][i];
        }
    }
    s
}

fn cmac_double_subkey(input: &[u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let msb = (input[0] & 0x80) != 0;
    for i in 0..15 {
        out[i] = (input[i] << 1) | (input[i + 1] >> 7);
    }
    out[15] = input[15] << 1;
    if msb {
        out[15] ^= 0x87;
    }
    out
}

/// Computes the 16-byte RFC 4493 AES-128-CMAC authentication tag.
pub fn aes128_cmac(key: &[u8; 16], msg: &[u8]) -> [u8; 16] {
    let l = aes128_encrypt_block(key, &[0u8; 16]);
    let k1 = cmac_double_subkey(&l);
    let k2 = cmac_double_subkey(&k1);

    let (n_blocks, complete) = if msg.is_empty() {
        (1usize, false)
    } else {
        let blocks = (msg.len() + 15) / 16;
        (blocks, msg.len() % 16 == 0)
    };

    let mut x = [0u8; 16];
    for blk_idx in 0..n_blocks - 1 {
        let off = blk_idx * 16;
        for i in 0..16 {
            x[i] ^= msg[off + i];
        }
        x = aes128_encrypt_block(key, &x);
    }

    let last_off = (n_blocks - 1) * 16;
    let last_slice = &msg[last_off..];
    let mut m_last = [0u8; 16];
    if complete {
        for i in 0..16 {
            m_last[i] = last_slice[i] ^ k1[i];
        }
    } else {
        m_last[..last_slice.len()].copy_from_slice(last_slice);
        m_last[last_slice.len()] = 0x80;
        for i in 0..16 {
            m_last[i] ^= k2[i];
        }
    }

    for i in 0..16 {
        x[i] ^= m_last[i];
    }
    aes128_encrypt_block(key, &x)
}

/// Computes the ITU-T G.987.3 / G.9807.1 8-byte PLOAM MIC over 40 bytes of PLOAM content.
pub fn xgpon_ploam_mic(
    key: &[u8; 16],
    dir: MicDirection,
    onu_id: u16,
    msg_type: u8,
    seq_no: u8,
    body: &[u8; 36],
) -> [u8; 8] {
    let mut input = [0u8; 41];
    input[0] = dir as u8;
    let id_be = onu_id.to_be_bytes();
    input[1] = id_be[0];
    input[2] = id_be[1];
    input[3] = msg_type;
    input[4] = seq_no;
    input[5..41].copy_from_slice(body);
    let mac = aes128_cmac(key, &input);
    let mut mic = [0u8; 8];
    mic.copy_from_slice(&mac[..8]);
    mic
}

/// Verifies an 8-byte XG/XGS-PON PLOAM MIC.
pub fn verify_xgpon_ploam_mic(
    key: &[u8; 16],
    dir: MicDirection,
    onu_id: u16,
    msg_type: u8,
    seq_no: u8,
    body: &[u8; 36],
    mic: &[u8; 8],
) -> bool {
    xgpon_ploam_mic(key, dir, onu_id, msg_type, seq_no, body) == *mic
}

/// Computes the ITU-T G.987.3 4-byte XOMCI MIC (`MSB_32(AES-CMAC(OMCI_IK, Dir || content))`).
pub fn xgpon_omci_mic(omci_ik: &[u8; 16], dir: MicDirection, omci_content: &[u8]) -> [u8; 4] {
    let mut buf = Vec::with_capacity(1 + omci_content.len());
    buf.push(dir as u8);
    buf.extend_from_slice(omci_content);
    let mac = aes128_cmac(omci_ik, &buf);
    [mac[0], mac[1], mac[2], mac[3]]
}

/// Packs a 48-byte XG-PON/XGS-PON XOMCI message (44B content + 4B AES-CMAC MIC) into the
/// `+64`-byte `mini-olt` `0x0701` wire format (`112` bytes total).
pub fn encode_xomci_64b_wire(
    onu_id: u16,
    omci_ik: &[u8; 16],
    omci_content_44: &[u8; 44],
) -> Result<Vec<u8>> {
    let mic = xgpon_omci_mic(omci_ik, MicDirection::Downstream, omci_content_44);
    let mut full48 = [0u8; 48];
    full48[..44].copy_from_slice(omci_content_44);
    full48[44..48].copy_from_slice(&mic);
    OmciWireFrame::encode_xgpon_tx(onu_id, &full48)
}

/// Packs a 48-byte XG/XGS-PON PLOAM into 12 big-endian SPI words (`dplm_dat0..11`).
pub fn xgpon_ploam_to_words(
    onu_id: u16,
    msg_type: u8,
    seq_no: u8,
    body: &[u8; 36],
    mic: &[u8; 8],
) -> [u32; 12] {
    let mut raw = [0u8; 48];
    let id_be = onu_id.to_be_bytes();
    raw[0] = id_be[0];
    raw[1] = id_be[1];
    raw[2] = msg_type;
    raw[3] = seq_no;
    raw[4..40].copy_from_slice(body);
    raw[40..48].copy_from_slice(mic);

    let mut words = [0u32; 12];
    for i in 0..12 {
        words[i] = u32::from_be_bytes([raw[i * 4], raw[i * 4 + 1], raw[i * 4 + 2], raw[i * 4 + 3]]);
    }
    words
}

/// Decodes 12 big-endian SPI words (`uplm_data0..11`) into `(onu_id, msg_type, seq_no, body, mic)`.
pub fn xgpon_ploam_from_words(words: &[u32; 12]) -> (u16, u8, u8, [u8; 36], [u8; 8]) {
    let mut raw = [0u8; 48];
    for i in 0..12 {
        raw[i * 4..i * 4 + 4].copy_from_slice(&words[i].to_be_bytes());
    }
    let onu_id = u16::from_be_bytes([raw[0], raw[1]]);
    let msg_type = raw[2];
    let seq_no = raw[3];
    let mut body = [0u8; 36];
    body.copy_from_slice(&raw[4..40]);
    let mut mic = [0u8; 8];
    mic.copy_from_slice(&raw[40..48]);
    (onu_id, msg_type, seq_no, body, mic)
}

/// Computes XG-PON (2.488G = `38_880` B/frame) or XGS-PON (9.953G = `155_520` B/frame) EqD.
pub fn calculate_xgpon_eqd(
    family: PonFamily,
    info: &XgponPloamuInfo,
    preassigned_eqd_bits: u32,
    target_sstart_words: u32,
) -> (u32, u32) {
    let frame_bytes = match family {
        PonFamily::XgsPon => 155_520u32,
        _ => 38_880u32,
    };
    let delta_frames: u32 = if info.actual_frame >= info.expected_frame {
        (info.actual_frame - info.expected_frame) as u32
    } else {
        (info.actual_frame as u32 + 16) - info.expected_frame as u32
    };
    // XG-PON StartTime is expressed in 4-byte word units (bytes = words * 4).
    let delta_bytes: i64 = (delta_frames as i64) * (frame_bytes as i64)
        + ((info.actual_sstart as i64) - (info.expected_start as i64)) * 4;
    let rtd_signed = (delta_bytes << 3) + (info.bit_shift as i64) + (preassigned_eqd_bits as i64);
    let rtd_bits = if rtd_signed < 0 { 0 } else { rtd_signed as u32 };
    let teqd_bits = (2 * frame_bytes + target_sstart_words * 4) << 3;
    let eqd_bits = teqd_bits.wrapping_sub(rtd_bits);
    (rtd_bits, eqd_bits)
}

/// ZX279201 XG-PON / XGS-PON MAC HAL (`XGURX` + `XGDTX` + `ODBA` + `URSM`).
pub struct XgponMacHal {
    bus: Arc<dyn Zx279201Bus>,
    family: PonFamily,
    hw_mic_enabled: AtomicBool,
    default_ploam_ik: [u8; 16],
    target_sstart_words: u32,
}

impl XgponMacHal {
    pub fn new(bus: Arc<dyn Zx279201Bus>, family: PonFamily) -> Result<Self> {
        if !family.is_xgpon() {
            return Err(OltError::InvalidArg(format!(
                "XG(S)-PON 驱动不支持制式 {family}"
            )));
        }
        Ok(Self {
            bus,
            family,
            hw_mic_enabled: AtomicBool::new(false),
            default_ploam_ik: DEFAULT_PLOAM_IK,
            target_sstart_words: DEFAULT_XGPON_TARGET_SSTART,
        })
    }

    pub fn bus(&self) -> &Arc<dyn Zx279201Bus> {
        &self.bus
    }

    /// Toggles ZX279201 hardware PLOAM MIC engine (`dplm_hard_mic_en` `0x030818` & `uplm_drop_cfg` `0x03063a`).
    pub fn set_hardware_mic_enable(&self, pon: u8, enable: bool) -> Result<()> {
        fabric::validate_pon_port(pon)?;
        self.bus
            .write32(regs::pon_reg(reg::XGDTX_DPLM_HARD_MIC_EN, pon), enable as u32)?;
        let drop_cfg = if enable { (1 << 2) | (1 << 1) | 1 } else { 1 };
        self.bus
            .write32(regs::pon_reg(reg::XGURX_UPLM_DROP_CFG, pon), drop_cfg)?;
        self.hw_mic_enabled.store(enable, Ordering::SeqCst);
        Ok(())
    }

    /// Programs the 128-bit default PLOAM Integrity Key (`dplm_default_key0..3`, `0x0308a8..0x0308ab`).
    pub fn set_default_ploam_key(&self, pon: u8, key: &[u8; 16]) -> Result<()> {
        fabric::validate_pon_port(pon)?;
        for i in 0..4u32 {
            let off = (i as usize) * 4;
            let w = u32::from_be_bytes([key[off], key[off + 1], key[off + 2], key[off + 3]]);
            self.bus
                .write32(regs::pon_reg(reg::XGDTX_DPLM_DEFAULT_KEY0 + i, pon), w)?;
        }
        Ok(())
    }

    /// Writes a per-ONU 128-bit PLOAM Integrity Key into `xgdtx plm_key` (`REG 2518`, `sub=3`).
    pub fn set_onu_ploam_key(&self, pon: u8, onu_id: u16, key: &[u8; 16]) -> Result<()> {
        fabric::validate_pon_port(pon)?;
        if onu_id > XGPON_MAX_ONU_ID {
            return Err(OltError::InvalidArg(format!("XG-PON ONU-ID 超出范围: {onu_id}")));
        }
        let words = [
            u32::from_be_bytes([key[0], key[1], key[2], key[3]]),
            u32::from_be_bytes([key[4], key[5], key[6], key[7]]),
            u32::from_be_bytes([key[8], key[9], key[10], key[11]]),
            u32::from_be_bytes([key[12], key[13], key[14], key[15]]),
        ];
        self.bus.pon_indir_write(
            IndirBase::XgponXgdtx,
            pon,
            reg::SUB_XGDTX_PLM_KEY,
            onu_id as u32,
            &words,
        )
    }

    fn init_xg_mac_and_odba(&self, pon: u8) -> Result<()> {
        let is_xgs = self.family == PonFamily::XgsPon;
        // XGURX PHY/framing setup
        self.bus
            .write32(regs::pon_reg(reg::XGURX_URX_CFG, pon), (1 << 7) | (1 << 1) | 1)?;
        self.bus
            .write32(regs::pon_reg(reg::XGURX_ALARMCFG, pon), 0x0000_3444)?;
        self.bus
            .write32(regs::pon_reg(reg::XGURX_SN_DUAL_ALLOCID, pon), 0x03fe)?;
        self.bus
            .write32(regs::pon_reg(reg::XGURX_XG1_WIN_CFG, pon), 0x001d_211d)?;
        self.bus
            .write32(regs::pon_reg(reg::XGURX_XG2_WIN_CFG, pon), 0x001d_301d)?;
        // Default: software MIC active (`hw_mic_en = 0`), drop no_message PLOAMu
        self.set_hardware_mic_enable(pon, false)?;
        self.set_default_ploam_key(pon, &self.default_ploam_ik)?;

        // XGDTX: keep laser OFF (`pondis[0] = 1`) until explicit `set_tx_enable`
        self.bus.write32(
            regs::pon_reg(reg::XGDTX_TX_CFG, pon),
            reg::XGDTX_TX_CFG_BASE | reg::XGDTX_TX_CFG_PONDIS,
        )?;
        // Also ensure legacy GPON `pondis_soft` remains asserted before laser enable
        self.bus.modify32(
            regs::pon_reg(gpon_reg::GDTX_TX_CFG, pon),
            0,
            gpon_reg::GDTX_TX_CFG_PONDIS_SOFT,
        )?;

        // ODBA defaults & Ping-Pong BWmap bootstrap (`0x030c40..0x030cd1`)
        let up_words = self.family.upstream_frame_bytes() / 4;
        self.bus
            .write32(regs::pon_reg(reg::ODBA_ACCESS1, pon), (16 << 21) | (64 << 8) | 16)?;
        self.bus
            .write32(regs::pon_reg(reg::ODBA_ACCESS2, pon), (16 << 8) | 4)?;
        self.bus
            .write32(regs::pon_reg(reg::ODBA_ACCESS3, pon), (16 << 8) | 4)?;
        self.bus
            .write32(regs::pon_reg(reg::ODBA_ASC_CFG, pon), (up_words << 14) | 4)?;
        self.bus
            .write32(regs::pon_reg(reg::ODBA_SU_CFG3, pon), 1 << 20)?;
        self.bus
            .write32(regs::pon_reg(reg::ODBA_PLOAM, pon), (1 << 4) | 1)?;
        // Sub_DbaManagerEnable: enable T-CONT/DBA function (`tcont_func_en[0] = 1`,
        // preserving silicon default `reg2asc_last_gapmode1_cut[1] = 1`).
        self.bus
            .modify32(regs::pon_reg(reg::ODBA_TCONT_EN, pon), 0, 1 << 0)?;

        let cpu_ctrl = regs::pon_reg(reg::ODBA_CPU_CTRL, pon);
        let cbac = regs::pon_reg(reg::ODBA_CBAC, pon);
        let tmctrl = regs::pon_reg(reg::ODBA_TMCTRL, pon);

        self.bus.write32(cpu_ctrl, 1 << 0)?; // force_bwm = 1
        self.bus.write32(cbac, 0)?; // cbae = 0

        fabric::check_chip_alive(self.bus.as_ref(), "Stage C XG(S)-PON ODBA 间接写入前")?;
        let empty = XgponBwmapEntry::empty_terminator(false, is_xgs).encode_words();
        self.bus
            .pon_indir_write(IndirBase::XgponOdba, pon, reg::SUB_ODBA_MAPA, 0, &empty)?;
        self.bus
            .pon_indir_write(IndirBase::XgponOdba, pon, reg::SUB_ODBA_MAPB, 0, &empty)?;
        self.bus.write32(regs::pon_reg(reg::ODBA_CYCMAPA, pon), 0)?;
        self.bus.write32(regs::pon_reg(reg::ODBA_CYCMAPB, pon), 0)?;

        let mut ready = false;
        for _ in 0..5_000 {
            let v = fabric::reject_all_ones_spi(self.bus.read32(cbac)?, cbac, "XG(S)-PON ODBA CBA 等待")?;
            if (v & (1 << 16)) != 0 {
                ready = true;
                break;
            }
        }
        if !ready {
            return Err(OltError::Timeout("XG(S)-PON ODBA CBA 未就绪".to_string()));
        }
        self.bus.write32(cbac, 1)?;
        self.bus.write32(cpu_ctrl, 0)?;

        self.bus.write32(tmctrl, 1 << 1)?;
        self.bus.write32(tmctrl, (1 << 1) | 1)?;
        fabric::check_chip_alive(self.bus.as_ref(), "Stage C/D XG(S)-PON MAC/ODBA 配置后")?;
        Ok(())
    }

    fn grant_to_odba(&self, grant: &GrantEntry, is_last: bool) -> XgponBwmapEntry {
        let is_xgs = self.family == PonFamily::XgsPon;
        let max_word = (self.family.upstream_frame_bytes() / 4).saturating_sub(1);
        let f = grant.flags;
        let bprofile =
            ((f & grant_flags::BURST_PROFILE_MASK) >> grant_flags::BURST_PROFILE_SHIFT) as u8;
        XgponBwmapEntry {
            first_of_burst: (f & grant_flags::FIRST_OF_BURST) != 0,
            last_of_burst: (f & grant_flags::LAST_OF_BURST) != 0,
            empty_access: (f & grant_flags::EMPTY_ACCESS) != 0,
            sn_access: (f & grant_flags::SN_ACCESS) != 0,
            rang_access: (f & grant_flags::RANG_ACCESS) != 0,
            rang_win: (f & grant_flags::RANG_WIN) != 0,
            end_of_map: is_last || (f & grant_flags::END_OF_MAP) != 0,
            end_of_frm: is_last || (f & grant_flags::END_OF_FRAME) != 0,
            alloc_id: grant.alloc_or_llid & 0x3fff,
            dbr_en: (f & (grant_flags::DBR_EN | grant_flags::DBR_MODE1)) != 0,
            ploam_en: (f & grant_flags::PLOAM_OR_REPORT) != 0,
            start_time: grant.start_time.min(max_word) as u16,
            grant_size: grant.grant_size.min(u16::MAX as u32) as u16,
            fwi: (f & grant_flags::FWI) != 0,
            burst_profile: bprofile,
            rate_mode: is_xgs,
        }
    }
}

impl PonMacHal for XgponMacHal {
    fn family(&self) -> PonFamily {
        self.family
    }

    fn init_link(&self, pon: u8) -> Result<()> {
        fabric::validate_pon_port(pon)?;
        fabric::probe_chip(self.bus.as_ref())?;
        fabric::init_stage_a(self.bus.as_ref(), pon, self.family)?;
        fabric::init_stage_b(self.bus.as_ref(), pon, self.family)?;
        self.init_xg_mac_and_odba(pon)?;
        fabric::init_stage_e_ursm_enable(self.bus.as_ref(), pon, self.family)?;
        Ok(())
    }

    fn set_tx_enable(&self, pon: u8, framing_en: bool, laser_on: bool) -> Result<()> {
        fabric::validate_pon_port(pon)?;
        let xg_tx_cfg = regs::pon_reg(reg::XGDTX_TX_CFG, pon);
        let gpon_tx_cfg = regs::pon_reg(gpon_reg::GDTX_TX_CFG, pon);

        if laser_on {
            if !self.bus.is_laser_allowed() {
                self.bus.write32(
                    xg_tx_cfg,
                    reg::XGDTX_TX_CFG_BASE
                        | if framing_en { reg::XGDTX_TX_CFG_TXEN } else { 0 }
                        | reg::XGDTX_TX_CFG_PONDIS,
                )?;
                return Err(OltError::SafetyInterlock(
                    "XG(S)-PON 激光安全联锁未解锁，禁止开启光发射".to_string(),
                ));
            }
            let legacy_dis = self.bus.read32(top::REG_MINIOLT_TX_DIS)?;
            if (legacy_dis & top::MINIOLT_TX_DIS_BIT) != 0 {
                return Err(OltError::SafetyInterlock(
                    "硬件主关光位处于关断状态，禁止开启 XG(S)-PON 激光".to_string(),
                ));
            }
            // Also clear GPON soft disable gate when laser is authorized & active
            self.bus
                .modify32(gpon_tx_cfg, gpon_reg::GDTX_TX_CFG_PONDIS_SOFT, 0)?;
        } else {
            self.bus
                .modify32(gpon_tx_cfg, 0, gpon_reg::GDTX_TX_CFG_PONDIS_SOFT)?;
        }

        let mut val = reg::XGDTX_TX_CFG_BASE;
        if framing_en {
            val |= reg::XGDTX_TX_CFG_TXEN;
        }
        if !laser_on {
            val |= reg::XGDTX_TX_CFG_PONDIS;
        }
        self.bus.write32(xg_tx_cfg, val)?;
        Ok(())
    }

    fn send_control(&self, pon: u8, msg: &ControlMsg, repeat: u8) -> Result<()> {
        fabric::validate_pon_port(pon)?;
        let (onu_id, msg_type, seq_no, body, mut mic) = match *msg {
            ControlMsg::XgponPloam {
                onu_id,
                msg_type,
                seq_no,
                body,
                mic,
            } => (onu_id, msg_type, seq_no, body, mic),
            _ => {
                return Err(OltError::Protocol(
                    "XG(S)-PON HAL 仅接受 48B XG-PON PLOAM 控制消息".to_string(),
                ))
            }
        };

        // Auto-compute software AES-128-CMAC MIC when caller leaves mic zeroed and HW MIC is off.
        if mic == [0u8; 8] && !self.hw_mic_enabled.load(Ordering::SeqCst) {
            mic = xgpon_ploam_mic(
                &self.default_ploam_ik,
                MicDirection::Downstream,
                onu_id,
                msg_type,
                seq_no,
                &body,
            );
        }

        let sta_addr = regs::pon_reg(reg::XGDTX_DPLM_STA, pon);
        let mut idle = false;
        for _ in 0..5_000 {
            if (self.bus.read32(sta_addr)? & 1) == 0 {
                idle = true;
                break;
            }
        }
        if !idle {
            return Err(OltError::Timeout("XG(S)-PON PLOAMd 发送 FIFO 忙".to_string()));
        }

        let words = xgpon_ploam_to_words(onu_id, msg_type, seq_no, &body, &mic);
        let dat0 = regs::pon_reg(reg::XGDTX_DPLM_DAT0, pon);
        for (i, &w) in words.iter().enumerate() {
            self.bus.write32(dat0 + i as u32, w)?;
        }

        let cnt = repeat.clamp(1, 3) as u32;
        self.bus.write32(sta_addr, (cnt << 1) | 1)?;

        for _ in 0..5_000 {
            if (self.bus.read32(sta_addr)? & 1) == 0 {
                return Ok(());
            }
        }
        Err(OltError::Timeout("等待 XG(S)-PON PLOAMd 发送完成超时".to_string()))
    }

    fn poll_control(&self, pon: u8) -> Result<Option<(ControlMsg, RangingMeta)>> {
        fabric::validate_pon_port(pon)?;
        let sta_addr = regs::pon_reg(reg::XGURX_UPLM_STA, pon);
        let sta = fabric::reject_all_ones_spi(self.bus.read32(sta_addr)?, sta_addr, "XG(S)-PON PLOAMu 状态读取")?;
        if (sta & 1) == 0 {
            return Ok(None);
        }

        let dat0 = regs::pon_reg(reg::XGURX_UPLM_DATA0, pon);
        let mut words = [0u32; 12];
        for (i, slot) in words.iter_mut().enumerate() {
            *slot = self.bus.read32(dat0 + i as u32)?;
        }
        let d12 = self.bus.read32(regs::pon_reg(reg::XGURX_UPLM_DATA12, pon))?;
        let d13 = self.bus.read32(regs::pon_reg(reg::XGURX_UPLM_DATA13, pon))?;
        // Pop FIFO
        self.bus.write32(sta_addr, 1)?;

        let info = XgponPloamuInfo::decode(d12, d13);
        if info.mic_error {
            return Err(OltError::Protocol(
                "收到硬件 MIC 校验失败的 XG(S)-PON PLOAMu".to_string(),
            ));
        }

        let (onu_id, msg_type, seq_no, body, mic) = xgpon_ploam_from_words(&words);
        let (rtt_bits, eqd) =
            calculate_xgpon_eqd(self.family, &info, 0, self.target_sstart_words);
        let meta = RangingMeta {
            rtt_bits,
            eqd,
            onu_id: if onu_id == XGPON_BROADCAST_ONU_ID {
                None
            } else {
                Some(onu_id)
            },
            raw_status: d12,
        };
        Ok(Some((
            ControlMsg::XgponPloam {
                onu_id,
                msg_type,
                seq_no,
                body,
                mic,
            },
            meta,
        )))
    }

    fn open_discovery_window(&self, pon: u8, target_alloc: Option<u16>) -> Result<()> {
        fabric::validate_pon_port(pon)?;
        let is_ranging = target_alloc.is_some();
        let alloc_id = target_alloc.unwrap_or(XGPON_SN_BROADCAST_ALLOC_ID);
        let is_xgs = self.family == PonFamily::XgsPon;

        let grant = XgponBwmapEntry {
            first_of_burst: true,
            last_of_burst: true,
            empty_access: false,
            sn_access: !is_ranging,
            rang_access: is_ranging,
            rang_win: true,
            end_of_map: false,
            end_of_frm: true,
            alloc_id: alloc_id & 0x3fff,
            dbr_en: false,
            ploam_en: true,
            start_time: self.target_sstart_words as u16,
            grant_size: 16,
            fwi: false,
            burst_profile: 0,
            rate_mode: is_xgs,
        };
        let quiet_tail = XgponBwmapEntry::empty_terminator(true, is_xgs);

        self.bus.pon_indir_write(
            IndirBase::XgponOdba,
            pon,
            reg::SUB_ODBA_SN_MEM,
            0,
            &grant.encode_words(),
        )?;
        self.bus.pon_indir_write(
            IndirBase::XgponOdba,
            pon,
            reg::SUB_ODBA_SN_MEM,
            1,
            &quiet_tail.encode_words(),
        )?;

        let cpu_ctrl = regs::pon_reg(reg::ODBA_CPU_CTRL, pon);
        let trigger = (1u32 << 11) | (1u32 << 5) | (1u32 << 4);
        self.bus
            .modify32(cpu_ctrl, (0xfff << 11) | (0x3f << 5) | (1 << 4), trigger)?;
        Ok(())
    }

    fn program_bwmap(&self, pon: u8, grants: &[GrantEntry]) -> Result<()> {
        fabric::validate_pon_port(pon)?;
        if grants.len() > 1280 {
            return Err(OltError::InvalidArg(format!(
                "XG(S)-PON ODBA 授权数量 {} 超出硬件容量 1280",
                grants.len()
            )));
        }

        let cpu_ctrl = regs::pon_reg(reg::ODBA_CPU_CTRL, pon);
        let chs = regs::pon_reg(reg::ODBA_CHS, pon);
        let cbas = regs::pon_reg(reg::ODBA_CBAS, pon);
        let cbac = regs::pon_reg(reg::ODBA_CBAC, pon);

        self.bus.modify32(cpu_ctrl, 1 << 2, 1 << 1)?;

        let mut ack = false;
        for _ in 0..5_000 {
            let v = fabric::reject_all_ones_spi(self.bus.read32(chs)?, chs, "XG(S)-PON ODBA 授权等待")?;
            if (v & 1) != 0 {
                ack = true;
                break;
            }
        }
        if !ack {
            let _ = self.bus.modify32(cpu_ctrl, 1 << 1, 0);
            return Err(OltError::Timeout("等待 XG(S)-PON ODBA 总线授权超时".to_string()));
        }

        let cbas_val = fabric::reject_all_ones_spi(self.bus.read32(cbas)?, cbas, "XG(S)-PON ODBA 活跃表读取")?;
        let act_map_b = (cbas_val & (1 << 16)) != 0;
        let (target_sub, cyc_reg) = if act_map_b {
            (reg::SUB_ODBA_MAPA, regs::pon_reg(reg::ODBA_CYCMAPA, pon))
        } else {
            (reg::SUB_ODBA_MAPB, regs::pon_reg(reg::ODBA_CYCMAPB, pon))
        };

        if grants.is_empty() {
            let empty =
                XgponBwmapEntry::empty_terminator(false, self.family == PonFamily::XgsPon)
                    .encode_words();
            self.bus
                .pon_indir_write(IndirBase::XgponOdba, pon, target_sub, 0, &empty)?;
        } else {
            let last_idx = grants.len() - 1;
            for (idx, grant) in grants.iter().enumerate() {
                let entry = self.grant_to_odba(grant, idx == last_idx);
                self.bus.pon_indir_write(
                    IndirBase::XgponOdba,
                    pon,
                    target_sub,
                    idx as u32,
                    &entry.encode_words(),
                )?;
            }
        }

        self.bus.write32(cyc_reg, 0)?;
        self.bus.write32(cbac, (1 << 8) | 1)?;
        self.bus.modify32(cpu_ctrl, 1 << 1, 0)?;
        Ok(())
    }

    fn bind_alloc(&self, pon: u8, alloc_id: u16, onu_id: u16, enable: bool) -> Result<()> {
        fabric::validate_pon_port(pon)?;
        if alloc_id > XGPON_MAX_TCONT_IDX {
            return Err(OltError::InvalidArg(format!(
                "XG(S)-PON T-CONT 索引 {alloc_id} 超出范围 (0..={XGPON_MAX_TCONT_IDX})"
            )));
        }
        if onu_id > XGPON_MAX_ONU_ID {
            return Err(OltError::InvalidArg(format!(
                "XG(S)-PON ONU-ID {onu_id} 超出范围 (0..={XGPON_MAX_ONU_ID})"
            )));
        }
        let entry = XgponTcontEntry { enable, onu_id };
        self.bus.pon_indir_write(
            IndirBase::XgponXgurx,
            pon,
            reg::SUB_XGURX_TCONT_ENTRY,
            alloc_id as u32,
            &[entry.encode()],
        )
    }

    fn bind_gem_ds(&self, pon: u8, gem_id: u16, onu_id: u16, aes_en: bool) -> Result<()> {
        fabric::validate_pon_port(pon)?;
        if gem_id > XGPON_MAX_GEM_ID {
            return Err(OltError::InvalidArg(format!(
                "XG(S)-PON GEM-ID {gem_id} 超出范围 (0..={XGPON_MAX_GEM_ID})"
            )));
        }
        if onu_id > XGPON_MAX_ONU_ID {
            return Err(OltError::InvalidArg(format!(
                "XG(S)-PON ONU-ID {onu_id} 超出范围 (0..={XGPON_MAX_ONU_ID})"
            )));
        }
        let entry = XgponDgemAesEntry { onu_id, aes_en };
        self.bus.pon_indir_write(
            IndirBase::XgponXgdtx,
            pon,
            reg::SUB_XGDTX_DGEM_AESEN,
            gem_id as u32,
            &[entry.encode()],
        )
    }

    fn bind_gem_route(&self, pon: u8, gem_id: u16, route: GemRoute) -> Result<()> {
        fabric::set_ursm_gem_route(self.bus.as_ref(), pon, gem_id, route)
    }
}

// ============================================================================
// ITU-T G.987.3 / G.9807.1 Activation FSM (Zero Vendor Lock)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XgponOnuSession {
    pub onu_id: u16,
    pub serial: OnuSerial,
    pub state: OnuState,
    pub eqd_bits: u32,
    pub rtt_bits: u32,
    pub omci_gem_id: u16,
    pub traffic_alloc_id: u16,
    pub traffic_gem_id: u16,
}

/// Complete ITU-T G.987.3 / G.9807.1 activation FSM with AES-128-CMAC MIC verification.
pub struct XgponActivationFsm {
    pon: u8,
    ploam_ik: [u8; 16],
    seq_no: u8,
    next_onu_id: u16,
    sessions: HashMap<u16, XgponOnuSession>,
    by_serial: HashMap<OnuSerial, u16>,
}

impl XgponActivationFsm {
    pub fn new(pon: u8) -> Self {
        Self {
            pon,
            ploam_ik: DEFAULT_PLOAM_IK,
            seq_no: 1,
            next_onu_id: 1,
            sessions: HashMap::new(),
            by_serial: HashMap::new(),
        }
    }

    pub fn sessions(&self) -> &HashMap<u16, XgponOnuSession> {
        &self.sessions
    }

    fn next_seq(&mut self) -> u8 {
        let s = self.seq_no;
        self.seq_no = self.seq_no.wrapping_add(1).max(1);
        s
    }

    fn build_signed_ploamd(&mut self, onu_id: u16, msg_type: u8, body: [u8; 36]) -> ControlMsg {
        let seq_no = self.next_seq();
        let mic = xgpon_ploam_mic(
            &self.ploam_ik,
            MicDirection::Downstream,
            onu_id,
            msg_type,
            seq_no,
            &body,
        );
        ControlMsg::XgponPloam {
            onu_id,
            msg_type,
            seq_no,
            body,
            mic,
        }
    }

    /// Broadcasts `Burst_Profile` (`0x01`) and opens an ODBA SN discovery window.
    pub fn start_discovery_round(&mut self, hal: &dyn PonMacHal) -> Result<()> {
        let mut body = [0u8; 36];
        // Profile index 0, FEC on, 8-byte delimiter length, standard delimiter
        body[0] = 0x00;
        body[1] = 0x10; // delimiter len = 8, preamble len
        let msg = self.build_signed_ploamd(XGPON_BROADCAST_ONU_ID, xg_ploamd::BURST_PROFILE, body);
        hal.send_control(self.pon, &msg, 3)?;
        hal.open_discovery_window(self.pon, None)
    }

    fn alloc_onu_id(&mut self) -> Result<u16> {
        for _ in 0..254 {
            let cand = self.next_onu_id;
            self.next_onu_id = if self.next_onu_id >= 254 {
                1
            } else {
                self.next_onu_id + 1
            };
            if !self.sessions.contains_key(&cand) {
                return Ok(cand);
            }
        }
        Err(OltError::Protocol("XG(S)-PON ONU-ID 地址池已耗尽".to_string()))
    }

    /// Verifies upstream 8-byte AES-128-CMAC MIC and drives SN -> Assign_ONU-ID -> Ranging -> Active.
    pub fn handle_ploamu(
        &mut self,
        hal: &dyn PonMacHal,
        msg: &ControlMsg,
        meta: RangingMeta,
    ) -> Result<Option<XgponOnuSession>> {
        let ControlMsg::XgponPloam {
            onu_id,
            msg_type,
            seq_no,
            body,
            mic,
        } = *msg
        else {
            return Ok(None);
        };

        // Always verify software AES-128-CMAC MIC on upstream PLOAMu
        if !verify_xgpon_ploam_mic(
            &self.ploam_ik,
            MicDirection::Upstream,
            onu_id,
            msg_type,
            seq_no,
            &body,
            &mic,
        ) {
            return Err(OltError::Protocol(format!(
                "XG(S)-PON 上行 PLOAM (ONU={onu_id}, type=0x{msg_type:02x}) AES-CMAC MIC 校验失败"
            )));
        }

        match msg_type {
            xg_ploamu::SERIAL_NUMBER_ONU => {
                let mut sn_bytes = [0u8; 8];
                sn_bytes.copy_from_slice(&body[0..8]);
                let serial = OnuSerial(sn_bytes);

                // Phase 1: Broadcast discovery -> Assign_ONU-ID + open ranging window
                if onu_id == XGPON_BROADCAST_ONU_ID && !self.by_serial.contains_key(&serial) {
                    let assigned = self.alloc_onu_id()?;
                    let fam = hal.family();
                    let session = XgponOnuSession {
                        onu_id: assigned,
                        serial,
                        state: OnuState::Ranging,
                        eqd_bits: 0,
                        rtt_bits: meta.rtt_bits,
                        omci_gem_id: assigned,
                        traffic_alloc_id: fam.default_traffic_alloc_id(assigned, 1),
                        traffic_gem_id: fam.default_traffic_gem_id(assigned, 1),
                    };
                    self.by_serial.insert(serial, assigned);
                    self.sessions.insert(assigned, session.clone());

                    let mut assign_body = [0u8; 36];
                    assign_body[0..2].copy_from_slice(&assigned.to_be_bytes());
                    assign_body[2..10].copy_from_slice(&serial.0);
                    let assign_msg = self.build_signed_ploamd(
                        XGPON_BROADCAST_ONU_ID,
                        xg_ploamd::ASSIGN_ONU_ID,
                        assign_body,
                    );
                    hal.bind_alloc(self.pon, assigned, assigned, true)?;
                    hal.send_control(self.pon, &assign_msg, 3)?;
                    hal.open_discovery_window(self.pon, Some(assigned))?;
                    return Ok(Some(session));
                }

                // Phase 2: Ranging response -> Ranging_Time + Assign_Alloc-ID + 3-table bind -> Active
                let target_id = if onu_id != XGPON_BROADCAST_ONU_ID {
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
                    let snap = sess.clone();

                    let mut rng_body = [0u8; 36];
                    rng_body[0] = 0x00; // absolute EqD
                    rng_body[1..5].copy_from_slice(&snap.eqd_bits.to_be_bytes());
                    let rng_msg =
                        self.build_signed_ploamd(snap.onu_id, xg_ploamd::RANGING_TIME, rng_body);
                    hal.send_control(self.pon, &rng_msg, 3)?;

                    let mut alloc_body = [0u8; 36];
                    alloc_body[0..2].copy_from_slice(&snap.traffic_alloc_id.to_be_bytes());
                    alloc_body[2] = 0x01; // XGEM payload
                    let alloc_msg = self.build_signed_ploamd(
                        snap.onu_id,
                        xg_ploamd::ASSIGN_ALLOC_ID,
                        alloc_body,
                    );
                    hal.send_control(self.pon, &alloc_msg, 3)?;

                    // 3-table hardware enablement
                    hal.bind_alloc(self.pon, snap.omci_gem_id, snap.onu_id, true)?;
                    hal.bind_alloc(self.pon, snap.traffic_alloc_id, snap.onu_id, true)?;
                    hal.bind_gem_route(self.pon, snap.omci_gem_id, GemRoute::Omci)?;
                    hal.bind_gem_route(self.pon, snap.traffic_gem_id, GemRoute::EthData)?;
                    hal.bind_gem_ds(self.pon, snap.omci_gem_id, snap.onu_id, false)?;
                    hal.bind_gem_ds(self.pon, snap.traffic_gem_id, snap.onu_id, false)?;

                    self.refresh_bwmap(hal)?;
                    return Ok(Some(snap));
                }
            }
            _ => {}
        }
        Ok(None)
    }

    pub fn refresh_bwmap(&self, hal: &dyn PonMacHal) -> Result<()> {
        let mut active: Vec<&XgponOnuSession> = self
            .sessions
            .values()
            .filter(|s| matches!(s.state, OnuState::Active | OnuState::OmciProvisioned))
            .collect();
        active.sort_by_key(|s| s.onu_id);

        let mut grants = Vec::with_capacity(active.len() * 2);
        let mut cursor = 128u32;
        for sess in active {
            grants.push(GrantEntry::data_burst(sess.omci_gem_id, cursor, 64));
            cursor += 96;
            grants.push(GrantEntry::data_burst(sess.traffic_alloc_id, cursor, 512));
            cursor += 560;
        }
        hal.program_bwmap(self.pon, &grants)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::{InMemoryBus, SimulatedXgponPloamRx};

    #[test]
    fn fips197_aes128_and_rfc4493_cmac_official_vectors() {
        // FIPS 197 Appendix B test vector
        let fips_key: [u8; 16] = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let fips_pt: [u8; 16] = [
            0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37,
            0x07, 0x34,
        ];
        let fips_ct: [u8; 16] = [
            0x39, 0x25, 0x84, 0x1d, 0x02, 0xdc, 0x09, 0xfb, 0xdc, 0x11, 0x85, 0x97, 0x19, 0x6a,
            0x0b, 0x32,
        ];
        assert_eq!(aes128_encrypt_block(&fips_key, &fips_pt), fips_ct);

        // RFC 4493 Section 4 official test vectors (Key = fips_key)
        // Example 1: Mlen = 0
        assert_eq!(
            aes128_cmac(&fips_key, &[]),
            [
                0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28, 0x7f, 0xa3, 0x7d, 0x12, 0x9b,
                0x75, 0x67, 0x46
            ]
        );
        // Example 2: Mlen = 16
        let msg16: [u8; 16] = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a,
        ];
        assert_eq!(
            aes128_cmac(&fips_key, &msg16),
            [
                0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44, 0xf7, 0x9b, 0xdd, 0x9d, 0xd0,
                0x4a, 0x28, 0x7c
            ]
        );
        // Example 3: Mlen = 40
        let msg40: [u8; 40] = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac,
            0x45, 0xaf, 0x8e, 0x51, 0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11,
        ];
        assert_eq!(
            aes128_cmac(&fips_key, &msg40),
            [
                0xdf, 0xa6, 0x67, 0x47, 0xde, 0x9a, 0xe6, 0x30, 0x30, 0xca, 0x32, 0x61, 0x14,
                0x97, 0xc8, 0x27
            ]
        );
        // Example 4: Mlen = 64
        let msg64: [u8; 64] = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac,
            0x45, 0xaf, 0x8e, 0x51, 0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11, 0xe5, 0xfb,
            0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef, 0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17,
            0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10,
        ];
        assert_eq!(
            aes128_cmac(&fips_key, &msg64),
            [
                0x51, 0xf0, 0xbe, 0xbf, 0x7e, 0x3b, 0x9d, 0x92, 0xfc, 0x49, 0x74, 0x17, 0x79,
                0x36, 0x3c, 0xfe
            ]
        );
    }

    #[test]
    fn xgpon_and_xgspon_hal_mic_switch_odba_and_fsm() {
        for family in [PonFamily::XgPon, PonFamily::XgsPon] {
            let bus = Arc::new(InMemoryBus::new_zx279201());
            let hal = XgponMacHal::new(bus.clone(), family).unwrap();
            hal.init_link(0).unwrap();

            // Laser safety interlock enforced on 0x030800
            assert!(matches!(
                hal.set_tx_enable(0, true, true),
                Err(OltError::SafetyInterlock(_))
            ));
            bus.set_laser_allowed(true);
            hal.set_tx_enable(0, true, true).unwrap();
            assert_eq!(bus.peek_reg(reg::XGDTX_TX_CFG), 0x3e);

            // Hardware MIC switch 0x030818
            hal.set_hardware_mic_enable(0, true).unwrap();
            assert_eq!(bus.peek_reg(reg::XGDTX_DPLM_HARD_MIC_EN), 1);
            hal.set_hardware_mic_enable(0, false).unwrap();
            assert_eq!(bus.peek_reg(reg::XGDTX_DPLM_HARD_MIC_EN), 0);

            // 64B XOMCI framing (+64B = 112B on wire)
            let xomci_wire = encode_xomci_64b_wire(1, &DEFAULT_PLOAM_IK, &[0x11; 44]).unwrap();
            assert_eq!(xomci_wire.len(), 112);

            // Full XG/XGS-PON activation FSM with non-ZTE ONU ("ALCL...")
            let mut fsm = XgponActivationFsm::new(0);
            fsm.start_discovery_round(&hal).unwrap();

            let sn = OnuSerial::parse("ALCL01020304").unwrap();
            let mut body = [0u8; 36];
            body[0..8].copy_from_slice(&sn.0);
            let mic_disc = xgpon_ploam_mic(
                &DEFAULT_PLOAM_IK,
                MicDirection::Upstream,
                XGPON_BROADCAST_ONU_ID,
                xg_ploamu::SERIAL_NUMBER_ONU,
                0,
                &body,
            );
            let words_disc = xgpon_ploam_to_words(
                XGPON_BROADCAST_ONU_ID,
                xg_ploamu::SERIAL_NUMBER_ONU,
                0,
                &body,
                &mic_disc,
            );
            let (d12, d13) = XgponPloamuInfo {
                sn_access: true,
                rate_mode_10g: family == PonFamily::XgsPon,
                expected_frame: 0,
                actual_frame: 1,
                expected_start: 128,
                actual_sstart: 132,
                bit_shift: 1,
                ..Default::default()
            }
            .encode();
            bus.push_xgpon_ploamu(
                0,
                SimulatedXgponPloamRx {
                    words: words_disc,
                    data12: d12,
                    data13: d13,
                },
            );

            let (m1, meta1) = hal.poll_control(0).unwrap().unwrap();
            let s1 = fsm.handle_ploamu(&hal, &m1, meta1).unwrap().unwrap();
            assert_eq!(s1.onu_id, 1);
            assert_eq!(s1.state, OnuState::Ranging);

            // Ranging response
            let mic_rng = xgpon_ploam_mic(
                &DEFAULT_PLOAM_IK,
                MicDirection::Upstream,
                1,
                xg_ploamu::SERIAL_NUMBER_ONU,
                1,
                &body,
            );
            let words_rng = xgpon_ploam_to_words(
                1,
                xg_ploamu::SERIAL_NUMBER_ONU,
                1,
                &body,
                &mic_rng,
            );
            let (rd12, rd13) = XgponPloamuInfo {
                ranging_access: true,
                rate_mode_10g: family == PonFamily::XgsPon,
                expected_frame: 4,
                actual_frame: 5,
                expected_start: 128,
                actual_sstart: 130,
                bit_shift: 4,
                ..Default::default()
            }
            .encode();
            bus.push_xgpon_ploamu(
                0,
                SimulatedXgponPloamRx {
                    words: words_rng,
                    data12: rd12,
                    data13: rd13,
                },
            );
            let (m2, meta2) = hal.poll_control(0).unwrap().unwrap();
            let s2 = fsm.handle_ploamu(&hal, &m2, meta2).unwrap().unwrap();
            assert_eq!(s2.state, OnuState::Active);
            assert_eq!(s2.traffic_alloc_id, 1024);
            assert_eq!(
                fabric::get_ursm_gem_route(bus.as_ref(), 0, 1024).unwrap(),
                GemRoute::EthData
            );
            // Verify bad MIC is rejected
            let mut bad_msg = m2.clone();
            if let ControlMsg::XgponPloam { ref mut mic, .. } = bad_msg {
                mic[0] ^= 0xff;
            }
            assert!(fsm.handle_ploamu(&hal, &bad_msg, meta2).is_err());
        }
    }

    #[test]
    fn xgpon_init_never_writes_forbidden_regs_and_aborts_on_spi_hang() {
        use crate::bus::BusOp;
        use crate::regs::{greg, pub_fabric};

        for family in [PonFamily::XgPon, PonFamily::XgsPon] {
            let bus = Arc::new(InMemoryBus::new_zx279201());
            let hal = XgponMacHal::new(bus.clone(), family).unwrap();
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
                    "XG(S)-PON ({family:?}) init 不应写入寄存器 0x{forbidden:06x}"
                );
            }
        }

        // Verify SPI hang (chip_id == 0) aborts init cleanly before indirect ODBA writes
        let bus = Arc::new(InMemoryBus::new_zx279201());
        bus.seed_reg(top::REG_CHIP_ID, 0x0000_0000);
        let hal = XgponMacHal::new(bus.clone(), PonFamily::XgsPon).unwrap();
        assert!(matches!(hal.init_link(0), Err(OltError::Bus(_))));
        assert!(!bus.ops().iter().any(|op| matches!(
            op,
            BusOp::Write { addr, .. } if *addr == IndirBase::XgponOdba.cmd_reg(0)
        )));
    }
}
