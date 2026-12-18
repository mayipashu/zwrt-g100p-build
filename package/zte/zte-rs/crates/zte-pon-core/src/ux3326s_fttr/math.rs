// SPDX-License-Identifier: GPL-2.0-only
//! Pure FTTR UX3326S math, IEEE CRC32, LUT bit-packing, calibration blob
//! validation, and SFF-8472 DDM decoding (100% parity with `ux3326s_fttr.c` / OEM `UX3326S.ko`).

use crate::sys_linux::EBADMSG;
use crate::ux3326s_fttr::{
    Ux3326sState, UX3326S_DDM_FLOOR_DBM, UX3326S_REG_CALIB_COEFF_LEN, UX3326S_REG_DDM_LEN,
    ZTE_FTTR_CALIB_FILE_SIZE, ZTE_FTTR_CALIB_PAYLOAD_SIZE,
};
use zte_sys::libc_ffi::EINVAL;

/// IEEE 802.3 CRC32 (polynomial `0xedb88320`, standard test vector `"123456789"` -> `0xcbf43926`).
pub fn crc32_ieee(buf: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in buf {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    crc ^ 0xffff_ffff
}

/// Validates a 5,744-byte `bob_ux3326s.bin` calibration blob and its trailing
/// little-endian IEEE CRC32 checksum. Returns `Ok((crc_stored, crc_computed))`.
pub fn validate_calib_blob(buf: &[u8]) -> Result<(u32, u32), i32> {
    if buf.len() != ZTE_FTTR_CALIB_FILE_SIZE {
        return Err(-EINVAL);
    }
    let stored = u32::from_le_bytes([
        buf[ZTE_FTTR_CALIB_PAYLOAD_SIZE],
        buf[ZTE_FTTR_CALIB_PAYLOAD_SIZE + 1],
        buf[ZTE_FTTR_CALIB_PAYLOAD_SIZE + 2],
        buf[ZTE_FTTR_CALIB_PAYLOAD_SIZE + 3],
    ]);
    let calc = crc32_ieee(&buf[..ZTE_FTTR_CALIB_PAYLOAD_SIZE]);
    if stored == calc {
        Ok((stored, calc))
    } else {
        Err(-EBADMSG)
    }
}

/// Exact match to OEM `UX3326S.ko:filedata_to_reg10bit()`:
/// Reads `count` big-endian 16-bit entries, masks low 10 bits, and packs them
/// MSB-first continuously (84 -> 105 B; 42 -> 53 B with low 4 bits = 0).
pub fn pack_10bit(src_be16: &[u8], count: usize) -> Vec<u8> {
    if src_be16.len() < count.saturating_mul(2) {
        return Vec::new();
    }
    let out_cap = (count * 10).div_ceil(8);
    let mut dst = Vec::with_capacity(out_cap);
    let mut acc = 0u32;
    let mut bits = 0u32;

    for i in 0..count {
        let val = (((src_be16[2 * i] as u32) << 8) | (src_be16[2 * i + 1] as u32)) & 0x3ff;
        acc = (acc << 10) | val;
        bits += 10;
        while bits >= 8 {
            bits -= 8;
            dst.push(((acc >> bits) & 0xff) as u8);
            acc = if bits == 0 {
                0
            } else {
                acc & ((1u32 << bits) - 1)
            };
        }
    }
    if bits > 0 {
        dst.push(((acc << (8 - bits)) & 0xff) as u8);
    }
    dst
}

/// Exact match to OEM `UX3326S.ko:filedata_to_reg6bit()`:
/// Extracts the low byte of each 16-bit word in `src_u16`, masks low 6 bits,
/// and packs them MSB-first continuously (42 -> 32 B, low 4 bits = 0).
pub fn pack_6bit(src_u16: &[u8], count: usize) -> Vec<u8> {
    if src_u16.len() < count.saturating_mul(2) {
        return Vec::new();
    }
    let out_cap = (count * 6).div_ceil(8);
    let mut dst = Vec::with_capacity(out_cap);
    let mut acc = 0u32;
    let mut bits = 0u32;

    for i in 0..count {
        let val = (src_u16[2 * i + 1] as u32) & 0x3f;
        acc = (acc << 6) | val;
        bits += 6;
        while bits >= 8 {
            bits -= 8;
            dst.push(((acc >> bits) & 0xff) as u8);
            acc = if bits == 0 {
                0
            } else {
                acc & ((1u32 << bits) - 1)
            };
        }
    }
    if bits > 0 {
        dst.push(((acc << (8 - bits)) & 0xff) as u8);
    }
    dst
}

/// Returns true iff any calibration coefficient byte in lower page `0x2C..0x53` is non-zero.
pub fn coeffs_are_calibrated(coeff: &[u8; UX3326S_REG_CALIB_COEFF_LEN]) -> bool {
    coeff.iter().any(|&b| b != 0)
}

/// Decodes 10-byte UX3326S DDM readback (`0x6D..0x76`) into physical SFF-8472 units.
/// When `calibrated == false`, keeps `raw_ddm` populated but marks `valid_ddm = false`
/// and zeroes physical fields (hardware POR safety guard).
pub fn decode_ddm(raw_6d: &[u8; UX3326S_REG_DDM_LEN], calibrated: bool, out: &mut Ux3326sState) -> bool {
    out.raw_ddm = *raw_6d;
    out.has_raw_ddm = true;
    out.calibrated = calibrated;

    if !calibrated {
        out.valid_ddm = false;
        out.temp_c = 0.0;
        out.vcc_v = 0.0;
        out.tx_bias_ma = 0.0;
        out.tx_power_dbm = 0.0;
        out.rx_power_dbm = 0.0;
        return false;
    }

    let temp_raw = i16::from_be_bytes([raw_6d[0], raw_6d[1]]);
    let vcc_raw = u16::from_be_bytes([raw_6d[2], raw_6d[3]]);
    let bias_raw = u16::from_be_bytes([raw_6d[4], raw_6d[5]]);
    let tx_raw = u16::from_be_bytes([raw_6d[6], raw_6d[7]]);
    let rx_raw = u16::from_be_bytes([raw_6d[8], raw_6d[9]]);

    out.temp_c = (temp_raw as f64) / 256.0;
    out.vcc_v = (vcc_raw as f64) * 0.0001;
    out.tx_bias_ma = (bias_raw as f64) / 500.0;
    out.tx_power_dbm = if tx_raw == 0 {
        UX3326S_DDM_FLOOR_DBM
    } else {
        10.0 * ((tx_raw as f64) * 0.0001).log10()
    };
    out.rx_power_dbm = if rx_raw == 0 {
        UX3326S_DDM_FLOOR_DBM
    } else {
        10.0 * ((rx_raw as f64) * 0.0001).log10()
    };
    out.valid_ddm = true;
    true
}
