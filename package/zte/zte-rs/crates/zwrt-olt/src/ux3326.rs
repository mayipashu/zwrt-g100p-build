// SPDX-License-Identifier: GPL-2.0-only
//! UX3326S BOSA Optical Transceiver Driver (Pure Rust, Zero External Crates, Zero `libm`).
//!
//! Live-verified hardware implementation ported from `package/zte/zte-pon-tools/src/ux3326s_fttr.c`
//! and `765-mfd-zx279201-fttr-laser-reset-and-ioctl-allowlist.patch` for ZX279201 + UX3326S:
//! - Active-low reset pin `RST_N` wired to ZX279201 GPIO6 (`0x000038 BIT6`, dir `BIT22 = 0`,
//!   or kernel `fttr_ctrl` `"bob_reset=1\n"` with laser forced OFF).
//! - 7-bit I2C slave address `0x60` on `/dev/i2c-1` (`<= 16 B` `I2C_RDWR` read chunks,
//!   1 ms/byte paced writes).
//! - Real `5,744 B` (`0x1670`) `bob_ux3326s.bin` calibration format + IEEE 802.3 CRC32 LE:
//!   - Active service uses the board's read-only JFFS2 factory image. Filesystem copies
//!     (including an explicit `--cal-file`) must match it byte-for-byte. Passive diagnostics
//!     do not scan flash.
//!   - Unlock sequence `[0x66, 0x99, 0x55, 0xAA]` @ `0x7B..=0x7E`, chip ID `"UX3326S"` @
//!     Page `0x80` `0xC4..=0xCA`, LUT pages `0x81..=0x85` + Page `0x80` (`44 B`) +
//!     Lower A2 (`108 B`) with readback verification + Page `0x80` `0x90` bit 3 latch pulse.
//! - Live SFF-8472 DDM decoding at Lower Page `0x6D..=0x76` (`10 B`: Temp/Vcc/Bias/TX/RX)
//!   with POR uncalibrated guard (`0x2C..=0x53` all-zero) and pure-Rust zero-`libm` `log10`.
//! - Retains legacy `1,344 B` (`bob_ux3326.bin`) parsing when explicitly provided by path/tests.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use crate::bus::{read_fttr_sysfs_status, Ux3326I2cBus, Zx279201Bus, UX3326_I2C_ADDR};
use crate::hal::{OltError, Result};
use crate::regs::top;

/// User-facing transceiver model string.
pub const UX3326_MODEL_NAME: &str = "UX3326S";

// ---------------------------------------------------------------------------
// Verified G100S-17N3 / G100P-17N3 UX3326S Constants (`ux3326s_fttr.h`)
// ---------------------------------------------------------------------------

/// Factory calibration blob size (`bob_ux3326s.bin`, `0x1670` = 5,744 bytes).
pub const UX3326S_CAL_SIZE: usize = 5744;
/// Payload bytes covered by trailing little-endian IEEE 802.3 CRC32 (`0x166c` = 5,740 bytes).
pub const UX3326S_CAL_PAYLOAD_SIZE: usize = 5740;

/// Verified `bob_ux3326s.bin` table offsets & packed register lengths.
pub const UX3326S_OFF_LOWER_A2: usize = 0x0100;
pub const UX3326S_LEN_LOWER_A2: usize = 108;
pub const UX3326S_OFF_PAGE80: usize = 0x0200;
pub const UX3326S_LEN_PAGE80: usize = 44;
pub const UX3326S_OFF_PAGE81: usize = 0x0A00;
pub const UX3326S_CNT_PAGE81: usize = 84;
pub const UX3326S_LEN_PAGE81: usize = 105;
pub const UX3326S_OFF_PAGE82: usize = 0x0B00;
pub const UX3326S_CNT_PAGE82: usize = 84;
pub const UX3326S_LEN_PAGE82: usize = 105;
pub const UX3326S_OFF_PAGE84: usize = 0x0C00;
pub const UX3326S_CNT_PAGE84: usize = 42;
pub const UX3326S_LEN_PAGE84: usize = 53;
pub const UX3326S_OFF_PAGE83: usize = 0x0D00;
pub const UX3326S_CNT_PAGE83: usize = 42;
pub const UX3326S_LEN_PAGE83: usize = 53;
pub const UX3326S_OFF_PAGE85: usize = 0x0F00;
pub const UX3326S_CNT_PAGE85: usize = 42;
pub const UX3326S_LEN_PAGE85: usize = 32;

/// Total calibration register bytes written across Pages `0x81..0x85`, `0x80`, and Lower A2.
pub const UX3326S_TOTAL_CALIB_BYTES: usize = UX3326S_LEN_PAGE81
    + UX3326S_LEN_PAGE82
    + UX3326S_LEN_PAGE83
    + UX3326S_LEN_PAGE84
    + UX3326S_LEN_PAGE85
    + UX3326S_LEN_PAGE80
    + UX3326S_LEN_LOWER_A2;

/// UX3326S real I2C register coordinates (`addr = 0x60`).
pub const UX3326S_REG_CALIB_COEFF_START: u8 = 0x2c;
pub const UX3326S_REG_CALIB_COEFF_LEN: usize = 40;
pub const UX3326S_REG_DDM_START: u8 = 0x6d;
pub const UX3326S_REG_DDM_LEN: usize = 10;
pub const UX3326S_REG_PASSWD0: u8 = 0x7b;
pub const UX3326S_REG_PAGE_SEL: u8 = 0x7f;
pub const UX3326S_REG_P80_LATCH: u8 = 0x90;
pub const UX3326S_REG_P80_CHIP_ID: u8 = 0xc4;
pub const UX3326S_CHIP_ID_MAGIC: &[u8; 7] = b"UX3326S";
pub const UX3326S_UNLOCK_SEQ: [u8; 4] = [0x66, 0x99, 0x55, 0xaa];
pub const UX3326S_DDM_FLOOR_DBM: f64 = -40.0;

/// Primary filesystem copies (passive diagnostics or comparison against factory data).
pub const PRIMARY_CAL_PATHS: &[&str] = &[
    "/lib/firmware/bob_ux3326s.bin",
    "/tmp/bob_ux3326s.bin",
];

/// Additional filesystem copies, never independent authority for activation.
pub const FALLBACK_CAL_PATHS: &[&str] = &[
    "/etc/bob_ux3326s.bin",
    "/lib/firmware/zte/bob_ux3326s.bin",
    "/tagparam/bob_ux3326s.bin",
    "/tagparam/BOB_UX3326S.bin",
    "/tagparam/bob/bob_ux3326s.bin",
];

/// Candidate MTD partition names (priority order, strictly read-only).
pub const MTD_PARAM_PART_NAMES: &[&str] = &[
    "parameter tags",
    "parameter_tags",
    "tagparam",
    "usercfg",
];

/// Candidate calibration relative paths inside JFFS2 `"parameter tags"` partition.
pub const MTD_CALIB_FILENAMES: &[&str] = &[
    "bob_ux3326s.bin",
    "BOB_UX3326S.bin",
    "bob/bob_ux3326s.bin",
    "bobdefault_ux3326s.bin",
];

/// Maximum bytes read from an MTD char device during read-only JFFS2 scan (8 MiB).
const MAX_MTD_SCAN_BYTES: usize = 8 * 1024 * 1024;

// ---------------------------------------------------------------------------
// Legacy 1,344 B (`bob_ux3326.bin`) Constants (Explicit Compatibility Only)
// ---------------------------------------------------------------------------

/// Length of the legacy UX3326 static initialization block (`0x00..=0x27`).
pub const UX3326_INIT_BLOCK_LEN: usize = 40;
/// Total register span of legacy flat bank (`0x00..=0x37`).
pub const UX3326_REG_SPACE_LEN: usize = 0x38;
/// Legacy calibration file size (`bob_ux3326.bin`, 1,344 = `0x540` bytes).
pub const UX3326_CAL_SIZE: usize = 1344;
/// Legacy offset of IEEE-754 LE DDM calibration doubles (`+0x4d8..=0x517`).
pub const UX3326_CAL_DDM_OFFSET: usize = 0x4d8;
/// Legacy offset of LUT enable flag in `bob_ux3326.bin`.
pub const UX3326_CAL_LUT_EN_OFFSET: usize = 0x539;
/// Legacy offset of reflected IEEE 802.3 CRC32_LE over `0x000..0x53c`.
pub const UX3326_CAL_CRC_OFFSET: usize = 0x53c;

/// Legacy UX3326 I2C register offsets (retained for explicit legacy blob compatibility).
pub const REG_STATUS_00: u8 = 0x00;
pub const REG_SENTINEL_02: u8 = 0x02;
pub const REG_LASER_APC_08: u8 = 0x08;
pub const REG_DDM_TEMP_HI: u8 = 0x2e;
pub const REG_DDM_VCC_HI: u8 = 0x30;
pub const REG_DDM_BIAS_HI: u8 = 0x32;
pub const REG_DDM_TXP_HI: u8 = 0x34;

/// Default filesystem search paths (`bob_ux3326s.bin` prioritized).
pub const DEFAULT_CAL_PATHS: &[&str] = &[
    "/lib/firmware/bob_ux3326s.bin",
    "/tmp/bob_ux3326s.bin",
    "/etc/bob_ux3326s.bin",
    "/lib/firmware/zte/bob_ux3326s.bin",
    "/tagparam/bob_ux3326s.bin",
    "/tagparam/BOB_UX3326S.bin",
    "/tagparam/bob/bob_ux3326s.bin",
];

// UX3326S transceiver diagnostic alarm thresholds (GPON B+/C+ Mini-OLT).
pub const UX3326_TEMP_WARN_HIGH_C: f64 = 68.0;
pub const UX3326_TEMP_ALARM_HIGH_C: f64 = 78.0;
pub const UX3326_TEMP_WARN_LOW_C: f64 = -5.0;
pub const UX3326_TEMP_ALARM_LOW_C: f64 = -15.0;
pub const UX3326_VCC_WARN_LOW_V: f64 = 3.05;
pub const UX3326_VCC_ALARM_LOW_V: f64 = 2.95;
pub const UX3326_VCC_WARN_HIGH_V: f64 = 3.55;
pub const UX3326_VCC_ALARM_HIGH_V: f64 = 3.65;
pub const UX3326_BIAS_WARN_MA: f64 = 70.0;
pub const UX3326_BIAS_ALARM_MA: f64 = 85.0;
pub const UX3326_TX_WARN_LOW_DBM: f64 = -5.0;
pub const UX3326_TX_ALARM_LOW_DBM: f64 = -8.0;
pub const UX3326_TX_WARN_HIGH_DBM: f64 = 6.0;
pub const UX3326_TX_ALARM_HIGH_DBM: f64 = 8.0;

const LOG10_2: f64 = 0.3010299956639812;
const LOG10_E: f64 = 0.4342944819032518;
const SQRT_2: f64 = 1.4142135623730951;

// ---------------------------------------------------------------------------
// Pure Math, CRC32 & OEM LUT Bit-Packing (Zero `libm`, Zero External Crates)
// ---------------------------------------------------------------------------

/// Reflected IEEE 802.3 CRC32_LE (`"123456789"` -> `0xcbf43926`).
pub const fn crc32_le(buf: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    let mut i = 0;
    while i < buf.len() {
        crc ^= buf[i] as u32;
        let mut b = 0;
        while b < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xedb8_8320;
            } else {
                crc >>= 1;
            }
            b += 1;
        }
        i += 1;
    }
    !crc
}

/// Exact match to OEM `UX3326S.ko:filedata_to_reg10bit()` & `ux3326s_fttr.c:ux3326s_pack_10bit()`.
/// Reads `count` big-endian 16-bit entries, masks low 10 bits, and packs MSB-first continuously
/// (`84 -> 105 B`; `42 -> 53 B` with low 4 bits = 0).
pub fn ux3326s_pack_10bit(src_be16: &[u8], count: usize) -> Vec<u8> {
    if src_be16.len() < count.saturating_mul(2) {
        return Vec::new();
    }
    let out_cap = (count * 10 + 7) / 8;
    let mut dst = Vec::with_capacity(out_cap);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;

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

/// Exact match to OEM `UX3326S.ko:filedata_to_reg6bit()` & `ux3326s_fttr.c:ux3326s_pack_6bit()`.
/// Extracts low byte of each 16-bit word in `src_u16`, masks low 6 bits, and packs MSB-first
/// continuously (`42 -> 32 B` with low 4 bits = 0).
pub fn ux3326s_pack_6bit(src_u16: &[u8], count: usize) -> Vec<u8> {
    if src_u16.len() < count.saturating_mul(2) {
        return Vec::new();
    }
    let out_cap = (count * 6 + 7) / 8;
    let mut dst = Vec::with_capacity(out_cap);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;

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

/// Returns `true` iff Lower Page `0x2C..=0x53` contains valid non-zero, non-all-`0xFF`
/// calibration coefficients (all-`0x00` = POR uncalibrated; all-`0xFF` = floating/dead I2C bus).
pub fn ux3326s_coeffs_are_calibrated(coeff: &[u8; UX3326S_REG_CALIB_COEFF_LEN]) -> bool {
    coeff.iter().any(|&b| b != 0) && !coeff.iter().all(|&b| b == 0xff)
}

/// Zero-`libm` pure-Rust `log10(x)` using IEEE-754 exponent extraction + artanh series.
///
/// Uses only IEEE-754 bit operations and basic `+ - * /` arithmetic (zero `-lm` symbols).
/// Achieves `< 1e-10` absolute error across the full positive `f64` range.
pub fn pure_log10(mut x: f64) -> f64 {
    if x.is_nan() || x < 0.0 {
        return f64::NAN;
    }
    if x == 0.0 {
        return f64::NEG_INFINITY;
    }
    if x.is_infinite() {
        return f64::INFINITY;
    }

    let mut bits = x.to_bits();
    let mut exp = ((bits >> 52) & 0x7ff) as i32 - 1023;
    if exp == -1023 {
        // Normalize subnormal numbers by scaling by 2^54.
        x *= 18_014_398_509_481_984.0;
        bits = x.to_bits();
        exp = ((bits >> 52) & 0x7ff) as i32 - 1023 - 54;
    }

    let mant_bits = (bits & 0x000f_ffff_ffff_ffff) | (1023u64 << 52);
    let mut m = f64::from_bits(mant_bits); // m in [1.0, 2.0)

    // Fold m into [sqrt(0.5), sqrt(2.0)] so |t| <= (sqrt(2)-1)/(sqrt(2)+1) ~= 0.1716.
    if m > SQRT_2 {
        m *= 0.5;
        exp += 1;
    }

    let t = (m - 1.0) / (m + 1.0);
    let t2 = t * t;
    let ln_m = 2.0
        * t
        * (1.0
            + t2 * ((1.0 / 3.0)
                + t2 * ((1.0 / 5.0)
                    + t2 * ((1.0 / 7.0)
                        + t2 * ((1.0 / 9.0) + t2 * (1.0 / 11.0))))));

    (exp as f64) * LOG10_2 + ln_m * LOG10_E
}

/// Zero-`libm` SFF-8472 optical power conversion (`0.1 uW/LSB` -> `dBm`).
///
/// Formula: `dBm = 10 * log10(raw * 1e-4) = 10 * log10(raw) - 40.0`, returning `-40.0` at `raw == 0`.
pub fn raw01uw_to_dbm(raw: u16) -> f64 {
    if raw == 0 {
        return UX3326S_DDM_FLOOR_DBM;
    }
    10.0 * pure_log10(raw as f64) - 40.0
}

// ---------------------------------------------------------------------------
// Pure-Rust Read-Only JFFS2 Partition Extractor (Zero External Crates)
// ---------------------------------------------------------------------------

mod jffs2_ro {
    use std::collections::HashMap;

    pub const JFFS2_MAGIC_BITMASK: u16 = 0x1985;
    pub const JFFS2_NODETYPE_DIRENT: u16 = 0xe001;
    pub const JFFS2_NODETYPE_INODE: u16 = 0xe002;
    pub const JFFS2_ROOT_INO: u32 = 1;
    pub const JFFS2_DT_UNKNOWN: u8 = 0;
    pub const JFFS2_DT_DIR: u8 = 4;
    pub const JFFS2_DT_REG: u8 = 8;

    pub const JFFS2_COMPR_NONE: u8 = 0x00;
    pub const JFFS2_COMPR_ZERO: u8 = 0x01;
    pub const JFFS2_COMPR_RTIME: u8 = 0x02;
    pub const JFFS2_COMPR_ZLIB: u8 = 0x06;

    const MAX_FILE_BYTES: usize = 128 * 1024;
    const UNKNOWN_NODE_LEN: usize = 12;
    const RAW_DIRENT_LEN: usize = 40;
    const RAW_INODE_LEN: usize = 68;

    const MAX_BITS: usize = 15;
    const CODE_LEN_ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    const LEN_BASE: [u16; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u8; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [u16; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u8; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];

    const fn build_crc_table() -> [u32; 256] {
        let mut table = [0u32; 256];
        let mut i = 0u32;
        while i < 256 {
            let mut c = i;
            let mut j = 0;
            while j < 8 {
                c = if (c & 1) != 0 {
                    0xedb8_8320u32 ^ (c >> 1)
                } else {
                    c >> 1
                };
                j += 1;
            }
            table[i as usize] = c;
            i += 1;
        }
        table
    }

    static JFFS2_CRC_TABLE: [u32; 256] = build_crc_table();

    /// Linux `fs/jffs2` reflected CRC32 with seed `0` and NO final XOR.
    #[inline]
    pub fn jffs2_crc32(buf: &[u8]) -> u32 {
        let mut crc = 0u32;
        for &b in buf {
            crc = JFFS2_CRC_TABLE[((crc ^ (b as u32)) & 0xff) as usize] ^ (crc >> 8);
        }
        crc
    }

    #[inline]
    fn le16(b: &[u8], off: usize) -> u16 {
        u16::from_le_bytes([b[off], b[off + 1]])
    }

    #[inline]
    fn le32(b: &[u8], off: usize) -> u32 {
        u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
    }

    fn rtime_decompress(data_in: &[u8], destlen: usize) -> Option<Vec<u8>> {
        let mut positions = [0u16; 256];
        let mut out = vec![0u8; destlen];
        let mut outpos = 0usize;
        let mut pos = 0usize;

        while outpos < destlen {
            if pos >= data_in.len() {
                return None;
            }
            let value = data_in[pos];
            pos += 1;
            out[outpos] = value;
            outpos += 1;

            if pos >= data_in.len() {
                return None;
            }
            let repeat = data_in[pos] as usize;
            pos += 1;

            let mut backoffs = positions[value as usize] as usize;
            positions[value as usize] = outpos as u16;

            if repeat > 0 {
                if outpos + repeat > destlen || backoffs >= outpos {
                    return None;
                }
                if backoffs + repeat >= outpos {
                    for _ in 0..repeat {
                        out[outpos] = out[backoffs];
                        outpos += 1;
                        backoffs += 1;
                    }
                } else {
                    out.copy_within(backoffs..backoffs + repeat, outpos);
                    outpos += repeat;
                }
            }
        }
        Some(out)
    }

    struct BitReader<'a> {
        data: &'a [u8],
        pos: usize,
        bit_buf: u64,
        bit_cnt: u32,
    }

    impl<'a> BitReader<'a> {
        fn new(data: &'a [u8]) -> Self {
            Self {
                data,
                pos: 0,
                bit_buf: 0,
                bit_cnt: 0,
            }
        }

        #[inline]
        fn ensure(&mut self, n: u32) -> Option<()> {
            while self.bit_cnt < n {
                if self.pos >= self.data.len() {
                    return None;
                }
                self.bit_buf |= (self.data[self.pos] as u64) << self.bit_cnt;
                self.pos += 1;
                self.bit_cnt += 8;
            }
            Some(())
        }

        #[inline]
        fn read_bits(&mut self, n: u32) -> Option<u32> {
            if n == 0 {
                return Some(0);
            }
            self.ensure(n)?;
            let val = (self.bit_buf & ((1u64 << n) - 1)) as u32;
            self.bit_buf >>= n;
            self.bit_cnt -= n;
            Some(val)
        }

        #[inline]
        fn read_bit(&mut self) -> Option<u32> {
            self.read_bits(1)
        }

        fn align_byte(&mut self) {
            let drop = self.bit_cnt & 7;
            self.bit_buf >>= drop;
            self.bit_cnt -= drop;
        }

        fn read_aligned_u8(&mut self) -> Option<u8> {
            if self.bit_cnt >= 8 {
                let b = (self.bit_buf & 0xff) as u8;
                self.bit_buf >>= 8;
                self.bit_cnt -= 8;
                Some(b)
            } else {
                if self.pos >= self.data.len() {
                    return None;
                }
                let b = self.data[self.pos];
                self.pos += 1;
                Some(b)
            }
        }

        fn read_aligned_u16_le(&mut self) -> Option<u16> {
            let lo = self.read_aligned_u8()? as u16;
            let hi = self.read_aligned_u8()? as u16;
            Some(lo | (hi << 8))
        }

        fn read_aligned_u32_be(&mut self) -> Option<u32> {
            let b0 = self.read_aligned_u8()? as u32;
            let b1 = self.read_aligned_u8()? as u32;
            let b2 = self.read_aligned_u8()? as u32;
            let b3 = self.read_aligned_u8()? as u32;
            Some((b0 << 24) | (b1 << 16) | (b2 << 8) | b3)
        }
    }

    struct HuffmanTree {
        counts: [u16; MAX_BITS + 1],
        symbols: Vec<u16>,
    }

    impl HuffmanTree {
        fn from_lengths(lengths: &[u8]) -> Option<Self> {
            let mut counts = [0u16; MAX_BITS + 1];
            for &len in lengths {
                if (len as usize) > MAX_BITS {
                    return None;
                }
                if len > 0 {
                    counts[len as usize] += 1;
                }
            }
            let total: usize = counts[1..].iter().map(|&c| c as usize).sum();
            if total > 0 {
                let mut left: i32 = 1;
                for &c in &counts[1..] {
                    left = (left << 1) - (c as i32);
                    if left < 0 {
                        return None;
                    }
                }
            }
            let mut offsets = [0usize; MAX_BITS + 1];
            let mut sum = 0usize;
            for bits in 1..=MAX_BITS {
                offsets[bits] = sum;
                sum += counts[bits] as usize;
            }
            let mut symbols = vec![0u16; sum];
            for (sym, &len) in lengths.iter().enumerate() {
                if len > 0 {
                    let idx = offsets[len as usize];
                    symbols[idx] = sym as u16;
                    offsets[len as usize] += 1;
                }
            }
            Some(Self { counts, symbols })
        }

        fn decode(&self, br: &mut BitReader<'_>) -> Option<u16> {
            let mut code: i32 = 0;
            let mut first: i32 = 0;
            let mut index: usize = 0;
            for bits in 1..=MAX_BITS {
                code |= br.read_bit()? as i32;
                let count = self.counts[bits] as i32;
                if code - count < first {
                    let sym_idx = index + (code - first) as usize;
                    return self.symbols.get(sym_idx).copied();
                }
                index += count as usize;
                first = (first + count) << 1;
                code <<= 1;
            }
            None
        }
    }

    fn fixed_trees() -> Option<(HuffmanTree, HuffmanTree)> {
        let mut lit_lens = [0u8; 288];
        lit_lens[0..144].fill(8);
        lit_lens[144..256].fill(9);
        lit_lens[256..280].fill(7);
        lit_lens[280..288].fill(8);
        let dist_lens = [5u8; 32];
        Some((
            HuffmanTree::from_lengths(&lit_lens)?,
            HuffmanTree::from_lengths(&dist_lens)?,
        ))
    }

    fn read_dynamic_trees(br: &mut BitReader<'_>) -> Option<(HuffmanTree, HuffmanTree)> {
        let hlit = br.read_bits(5)? as usize + 257;
        let hdist = br.read_bits(5)? as usize + 1;
        let hclen = br.read_bits(4)? as usize + 4;
        if hlit > 286 || hdist > 32 {
            return None;
        }
        let mut code_lens = [0u8; 19];
        for i in 0..hclen {
            code_lens[CODE_LEN_ORDER[i]] = br.read_bits(3)? as u8;
        }
        let cl_tree = HuffmanTree::from_lengths(&code_lens)?;
        let total = hlit + hdist;
        let mut all_lens = Vec::with_capacity(total);
        while all_lens.len() < total {
            let sym = cl_tree.decode(br)?;
            match sym {
                0..=15 => all_lens.push(sym as u8),
                16 => {
                    let prev = *all_lens.last()?;
                    let rep = br.read_bits(2)? as usize + 3;
                    if all_lens.len() + rep > total {
                        return None;
                    }
                    all_lens.resize(all_lens.len() + rep, prev);
                }
                17 => {
                    let rep = br.read_bits(3)? as usize + 3;
                    if all_lens.len() + rep > total {
                        return None;
                    }
                    all_lens.resize(all_lens.len() + rep, 0);
                }
                18 => {
                    let rep = br.read_bits(7)? as usize + 11;
                    if all_lens.len() + rep > total {
                        return None;
                    }
                    all_lens.resize(all_lens.len() + rep, 0);
                }
                _ => return None,
            }
        }
        Some((
            HuffmanTree::from_lengths(&all_lens[..hlit])?,
            HuffmanTree::from_lengths(&all_lens[hlit..])?,
        ))
    }

    fn decode_huffman_block(
        br: &mut BitReader<'_>,
        lit_tree: &HuffmanTree,
        dist_tree: &HuffmanTree,
        out: &mut Vec<u8>,
        max_out: usize,
    ) -> Option<()> {
        loop {
            let sym = lit_tree.decode(br)? as usize;
            if sym < 256 {
                if out.len() >= max_out {
                    return None;
                }
                out.push(sym as u8);
            } else if sym == 256 {
                return Some(());
            } else if sym <= 285 {
                let lidx = sym - 257;
                let extra_l = br.read_bits(LEN_EXTRA[lidx] as u32)? as usize;
                let length = LEN_BASE[lidx] as usize + extra_l;
                let dsym = dist_tree.decode(br)? as usize;
                if dsym >= DIST_BASE.len() {
                    return None;
                }
                let extra_d = br.read_bits(DIST_EXTRA[dsym] as u32)? as usize;
                let dist = DIST_BASE[dsym] as usize + extra_d;
                if dist == 0 || dist > out.len() {
                    return None;
                }
                if out.len().checked_add(length).map_or(true, |n| n > max_out) {
                    return None;
                }
                let mut src = out.len() - dist;
                for _ in 0..length {
                    let b = out[src];
                    out.push(b);
                    src += 1;
                }
            } else {
                return None;
            }
        }
    }

    pub fn adler32(data: &[u8]) -> u32 {
        const MOD: u32 = 65521;
        let mut s1: u32 = 1;
        let mut s2: u32 = 0;
        for chunk in data.chunks(5552) {
            for &b in chunk {
                s1 += b as u32;
                s2 += s1;
            }
            s1 %= MOD;
            s2 %= MOD;
        }
        (s2 << 16) | s1
    }

    fn decompress_zlib(input: &[u8], max_out: usize) -> Option<Vec<u8>> {
        if input.len() < 6 {
            return None;
        }
        let cmf = input[0];
        let flg = input[1];
        if (cmf & 0x0f) != 8 || (cmf >> 4) > 7 {
            return None;
        }
        if ((((cmf as u16) << 8) | (flg as u16)) % 31) != 0 || (flg & 0x20) != 0 {
            return None;
        }
        let mut br = BitReader::new(&input[2..]);
        let mut out = Vec::with_capacity(max_out.min(16384));
        loop {
            let bfinal = br.read_bit()?;
            let btype = br.read_bits(2)?;
            match btype {
                0 => {
                    br.align_byte();
                    let len = br.read_aligned_u16_le()?;
                    let nlen = br.read_aligned_u16_le()?;
                    if len != !nlen {
                        return None;
                    }
                    let len_u = len as usize;
                    if out.len().checked_add(len_u).map_or(true, |n| n > max_out) {
                        return None;
                    }
                    for _ in 0..len_u {
                        out.push(br.read_aligned_u8()?);
                    }
                }
                1 => {
                    let (lt, dt) = fixed_trees()?;
                    decode_huffman_block(&mut br, &lt, &dt, &mut out, max_out)?;
                }
                2 => {
                    let (lt, dt) = read_dynamic_trees(&mut br)?;
                    decode_huffman_block(&mut br, &lt, &dt, &mut out, max_out)?;
                }
                _ => return None,
            }
            if bfinal != 0 {
                break;
            }
        }
        br.align_byte();
        let expected = br.read_aligned_u32_be()?;
        if adler32(&out) != expected {
            return None;
        }
        Some(out)
    }

    struct InodeFrag<'a> {
        version: u32,
        isize: u32,
        offset: u32,
        csize: u32,
        dsize: u32,
        compr: u8,
        data: &'a [u8],
    }

    /// Scans a raw JFFS2 MTD partition buffer read-only and extracts the latest valid version
    /// of `target_path` (matching the complete directory path from JFFS2 root inode `1` and
    /// replaying inode versions in order so truncations and unlinks are strictly respected).
    pub fn extract_jffs2_file(buf: &[u8], target_path: &str) -> Option<Vec<u8>> {
        let components: Vec<&str> = target_path
            .split('/')
            .filter(|c| !c.is_empty())
            .collect();
        if components.is_empty() || components.iter().any(|&c| c == "." || c == "..") {
            return None;
        }

        let len = buf.len();
        // Map `(pino, name) -> (highest_version, ino, dtype)` across the entire partition.
        // An unlink dirent has `ino == 0` with a newer version and supersedes earlier entries.
        let mut dirents: HashMap<(u32, Vec<u8>), (u32, u32, u8)> = HashMap::new();

        let mut pos = 0usize;
        while pos + UNKNOWN_NODE_LEN <= len {
            let magic = le16(buf, pos);
            if magic != JFFS2_MAGIC_BITMASK {
                pos += 4;
                continue;
            }
            let nodetype = le16(buf, pos + 2);
            let totlen = le32(buf, pos + 4) as usize;
            let hdr_crc = le32(buf, pos + 8);
            if totlen < UNKNOWN_NODE_LEN
                || pos.checked_add(totlen).map_or(true, |end| end > len)
                || jffs2_crc32(&buf[pos..pos + 8]) != hdr_crc
            {
                pos += 4;
                continue;
            }
            if nodetype == JFFS2_NODETYPE_DIRENT && totlen >= RAW_DIRENT_LEN {
                let rd = &buf[pos..pos + totlen];
                let pino = le32(rd, 12);
                let version = le32(rd, 16);
                let ino = le32(rd, 20);
                let nsize = rd[28] as usize;
                let dtype = rd[29];
                let node_crc = le32(rd, 32);
                let name_crc = le32(rd, 36);
                if pino >= JFFS2_ROOT_INO
                    && nsize > 0
                    && RAW_DIRENT_LEN + nsize <= totlen
                    && jffs2_crc32(&rd[..RAW_DIRENT_LEN - 8]) == node_crc
                {
                    let nm = &rd[RAW_DIRENT_LEN..RAW_DIRENT_LEN + nsize];
                    if jffs2_crc32(nm) == name_crc {
                        let key = (pino, nm.to_vec());
                        match dirents.get(&key) {
                            Some(&(prev_ver, _, _)) if version < prev_ver => {}
                            _ => {
                                dirents.insert(key, (version, ino, dtype));
                            }
                        }
                    }
                }
            }
            let step = (totlen + 3) & !3;
            pos += if step > 0 { step } else { 4 };
        }

        // Walk complete path from JFFS2 root inode (`1`), enforcing parent identity and entry type.
        let mut cur_ino = JFFS2_ROOT_INO;
        for &dir_comp in &components[..components.len() - 1] {
            let &(_ver, ino, dtype) = dirents.get(&(cur_ino, dir_comp.as_bytes().to_vec()))?;
            if ino == 0 || (dtype != JFFS2_DT_DIR && dtype != JFFS2_DT_UNKNOWN) {
                return None;
            }
            cur_ino = ino;
        }
        let file_comp = *components.last()?;
        let &(_ver, target_ino, target_dtype) =
            dirents.get(&(cur_ino, file_comp.as_bytes().to_vec()))?;
        if target_ino == 0 || (target_dtype != JFFS2_DT_REG && target_dtype != JFFS2_DT_UNKNOWN) {
            return None;
        }

        let mut frags: Vec<InodeFrag<'_>> = Vec::new();
        pos = 0;
        while pos + UNKNOWN_NODE_LEN <= len {
            let magic = le16(buf, pos);
            if magic != JFFS2_MAGIC_BITMASK {
                pos += 4;
                continue;
            }
            let nodetype = le16(buf, pos + 2);
            let totlen = le32(buf, pos + 4) as usize;
            let hdr_crc = le32(buf, pos + 8);
            if totlen < UNKNOWN_NODE_LEN
                || pos.checked_add(totlen).map_or(true, |end| end > len)
                || jffs2_crc32(&buf[pos..pos + 8]) != hdr_crc
            {
                pos += 4;
                continue;
            }
            if nodetype == JFFS2_NODETYPE_INODE && totlen >= RAW_INODE_LEN {
                let ri = &buf[pos..pos + totlen];
                let ino = le32(ri, 12);
                let version = le32(ri, 16);
                let isize = le32(ri, 28);
                let offset = le32(ri, 44);
                let csize = le32(ri, 48);
                let dsize = le32(ri, 52);
                let compr = ri[56];
                let data_crc = le32(ri, 60);
                let node_crc = le32(ri, 64);
                let csize_u = csize as usize;
                if ino == target_ino
                    && RAW_INODE_LEN
                        .checked_add(csize_u)
                        .map_or(false, |need| need <= totlen)
                    && jffs2_crc32(&ri[..RAW_INODE_LEN - 8]) == node_crc
                {
                    let payload = &ri[RAW_INODE_LEN..RAW_INODE_LEN + csize_u];
                    let data_ok = csize == 0 || jffs2_crc32(payload) == data_crc;
                    let size_ok = (isize as usize) <= MAX_FILE_BYTES
                        && (offset as u64)
                            .checked_add(dsize as u64)
                            .map_or(false, |end| end <= MAX_FILE_BYTES as u64);
                    if data_ok && size_ok {
                        frags.push(InodeFrag {
                            version,
                            isize,
                            offset,
                            csize,
                            dsize,
                            compr,
                            data: payload,
                        });
                    }
                }
            }
            let step = (totlen + 3) & !3;
            pos += if step > 0 { step } else { 4 };
        }

        if frags.is_empty() {
            return None;
        }
        frags.sort_by_key(|f| (f.version, f.offset));

        // Replay fragments strictly in ascending version order so truncations (`dsize == 0`
        // or shrinking `isize`) discard obsolete bytes and older fragments can NEVER restore
        // truncated data even if the file is subsequently re-extended.
        let mut out: Vec<u8> = Vec::new();
        for f in &frags {
            let target_isize = f.isize as usize;
            if target_isize > MAX_FILE_BYTES {
                return None;
            }
            if f.dsize == 0 {
                out.resize(target_isize, 0);
                continue;
            }
            let ofs = f.offset as usize;
            let dsize = f.dsize as usize;
            let frag_end = ofs.checked_add(dsize)?;
            if frag_end > MAX_FILE_BYTES {
                return None;
            }
            if out.len() < frag_end {
                out.resize(frag_end, 0);
            }
            match f.compr {
                JFFS2_COMPR_NONE => {
                    if (f.csize as usize) < dsize {
                        return None;
                    }
                    out[ofs..frag_end].copy_from_slice(&f.data[..dsize]);
                }
                JFFS2_COMPR_ZERO => {
                    out[ofs..frag_end].fill(0);
                }
                JFFS2_COMPR_RTIME => {
                    let tmp = rtime_decompress(f.data, dsize)?;
                    if tmp.len() != dsize {
                        return None;
                    }
                    out[ofs..frag_end].copy_from_slice(&tmp);
                }
                JFFS2_COMPR_ZLIB => {
                    let tmp = decompress_zlib(f.data, dsize)?;
                    if tmp.len() != dsize {
                        return None;
                    }
                    out[ofs..frag_end].copy_from_slice(&tmp);
                }
                _ => return None,
            }
            out.resize(target_isize, 0);
        }

        if out.is_empty() || out.len() > MAX_FILE_BYTES {
            return None;
        }
        Some(out)
    }
}

#[cfg(target_os = "linux")]
mod linux_mtd_ro {
    use std::ffi::CString;
    use std::fs;
    use std::os::raw::{c_char, c_int, c_ulong, c_void};

    const MS_RDONLY: c_ulong = 1;

    extern "C" {
        fn mount(
            source: *const c_char,
            target: *const c_char,
            filesystemtype: *const c_char,
            mountflags: c_ulong,
            data: *const c_void,
        ) -> c_int;
        fn umount(target: *const c_char) -> c_int;
    }

    /// Strictly read-only JFFS2 mount fallback matching `ux3326s_fttr.c:zte_fttr_calibrate_auto_mtd3`.
    pub fn read_file_from_mtdblock_jffs2_ro(
        mtd_num: u32,
        rel_names: &[&str],
        expected_len: usize,
    ) -> Option<(Vec<u8>, String)> {
        let blk_dev = format!("/dev/mtdblock{mtd_num}");
        let mnt_dir = format!("/tmp/.zwrt-olt-mtd-{}-{mtd_num}", std::process::id());
        let c_src = CString::new(blk_dev.as_str()).ok()?;
        let c_tgt = CString::new(mnt_dir.as_str()).ok()?;
        let c_fs = CString::new("jffs2").ok()?;

        let _ = fs::create_dir(&mnt_dir);
        let rc = unsafe {
            mount(
                c_src.as_ptr(),
                c_tgt.as_ptr(),
                c_fs.as_ptr(),
                MS_RDONLY,
                std::ptr::null(),
            )
        };
        if rc != 0 {
            let _ = fs::remove_dir(&mnt_dir);
            return None;
        }

        let mut found: Option<(Vec<u8>, String)> = None;
        for &rel in rel_names {
            let cand = format!("{mnt_dir}/{rel}");
            if let Ok(meta) = fs::metadata(&cand) {
                if meta.is_file() && (meta.len() as usize) == expected_len {
                    if let Ok(raw) = fs::read(&cand) {
                        found = Some((raw, rel.to_string()));
                        break;
                    }
                }
            }
        }

        unsafe {
            let _ = umount(c_tgt.as_ptr());
        }
        let _ = fs::remove_dir(&mnt_dir);
        found
    }
}

/// Parses `/proc/mtd` lines and returns matching `(mtd_num, name)` entries ordered by `names` priority.
pub fn find_mtd_partitions_in_proc(proc_mtd_text: &str, names: &[&str]) -> Vec<(u32, String)> {
    let mut parsed: Vec<(u32, String)> = Vec::new();
    for line in proc_mtd_text.lines() {
        let Some(rest) = line.strip_prefix("mtd") else {
            continue;
        };
        let Some(colon) = rest.find(':') else {
            continue;
        };
        let Ok(mtd_num) = rest[..colon].parse::<u32>() else {
            continue;
        };
        let after_colon = &rest[colon + 1..];
        let Some(q1) = after_colon.find('"') else {
            continue;
        };
        let after_q1 = &after_colon[q1 + 1..];
        let Some(q2) = after_q1.find('"') else {
            continue;
        };
        let part_name = &after_q1[..q2];
        parsed.push((mtd_num, part_name.to_string()));
    }

    let mut out = Vec::new();
    for &want in names {
        for (num, name) in &parsed {
            if name == want && !out.iter().any(|(n, _)| n == num) {
                out.push((*num, name.clone()));
            }
        }
    }
    out
}

/// Reads all bytes from `reader` up to `max_bytes`, strictly rejecting partial reads after
/// ANY I/O error or truncation beyond `max_bytes`.
pub fn read_all_bounded<R: Read>(mut reader: R, max_bytes: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(256 * 1024);
    let mut chunk = [0u8; 65536];
    loop {
        let remaining = max_bytes.saturating_sub(buf.len());
        if remaining == 0 {
            let mut extra = [0u8; 1];
            match reader.read(&mut extra) {
                Ok(0) => break,
                Ok(_) => {
                    return Err(OltError::Io(format!(
                        "只读存储分区超过扫描上限 ({max_bytes} 字节)，拒绝解析截断镜像"
                    )));
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    return Err(OltError::Io(format!("读取只读存储分区结尾失败: {e}")));
                }
            }
        }
        let want = chunk.len().min(remaining);
        match reader.read(&mut chunk[..want]) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(OltError::Io(format!(
                    "读取只读存储分区中途发生 I/O 错误，已拒绝不完整数据: {e}"
                )));
            }
        }
    }
    if buf.is_empty() {
        return Err(OltError::Io("只读存储分区为空".to_string()));
    }
    Ok(buf)
}

fn read_file_bounded_ro(path: &Path, max_bytes: usize) -> Option<Vec<u8>> {
    let file = File::open(path).ok()?;
    read_all_bounded(file, max_bytes).ok()
}

// ---------------------------------------------------------------------------
// Calibration Data Structures (5,744 B V2 Primary + 1,344 B Legacy Compat)
// ---------------------------------------------------------------------------

/// Verified `5,744 B` `bob_ux3326s.bin` packed calibration tables (`load_A2_Table_to_UX3326S`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ux3326CalV2 {
    pub lower_a2: [u8; UX3326S_LEN_LOWER_A2],
    pub page80: [u8; UX3326S_LEN_PAGE80],
    pub page81: [u8; UX3326S_LEN_PAGE81],
    pub page82: [u8; UX3326S_LEN_PAGE82],
    pub page83: [u8; UX3326S_LEN_PAGE83],
    pub page84: [u8; UX3326S_LEN_PAGE84],
    pub page85: [u8; UX3326S_LEN_PAGE85],
}

impl Ux3326CalV2 {
    /// Returns the expected 40-byte Lower Page `0x2C..=0x53` calibration coefficient window.
    pub fn expected_calib_coeffs(&self) -> &[u8] {
        let start = UX3326S_REG_CALIB_COEFF_START as usize;
        &self.lower_a2[start..start + UX3326S_REG_CALIB_COEFF_LEN]
    }
}

/// Legacy IEEE-754 LE DDM calibration coefficients (`bob_ux3326.bin` `+0x4d8..=0x517`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Ux3326DdmCoeffs {
    pub bias_slope: f64,
    pub bias_offset: f64,
    pub temp_slope: f64,
    pub temp_offset: f64,
    pub volt_slope: f64,
    pub volt_offset: f64,
    pub txp_slope: f64,
    pub txp_offset: f64,
}

impl Default for Ux3326DdmCoeffs {
    fn default() -> Self {
        Self {
            bias_slope: 1.278,
            bias_offset: 0.0,
            temp_slope: 1.906392536,
            temp_offset: -28981.266,
            volt_slope: 0.917,
            volt_offset: 168.0,
            txp_slope: 5.591,
            txp_offset: 0.0,
        }
    }
}

impl Ux3326DdmCoeffs {
    /// Decodes the 8 IEEE-754 LE doubles from legacy `+0x4d8..0x518` and validates physical sanity.
    pub fn from_cal_blob(cal: &[u8]) -> Result<Self> {
        if cal.len() < UX3326_CAL_DDM_OFFSET + 64 {
            return Err(OltError::InvalidArg(format!(
                "UX3326S 标定数据长度不足: {} 字节",
                cal.len()
            )));
        }
        let read_f64 = |off: usize| -> f64 {
            let mut b = [0u8; 8];
            b.copy_from_slice(&cal[off..off + 8]);
            f64::from_le_bytes(b)
        };
        let c = Self {
            bias_slope: read_f64(0x4d8),
            bias_offset: read_f64(0x4e0),
            temp_slope: read_f64(0x4e8),
            temp_offset: read_f64(0x4f0),
            volt_slope: read_f64(0x4f8),
            volt_offset: read_f64(0x500),
            txp_slope: read_f64(0x508),
            txp_offset: read_f64(0x510),
        };
        c.validate()?;
        Ok(c)
    }

    pub fn validate(&self) -> Result<()> {
        let slopes = [
            ("bias_slope", self.bias_slope),
            ("temp_slope", self.temp_slope),
            ("volt_slope", self.volt_slope),
            ("txp_slope", self.txp_slope),
        ];
        for (name, v) in slopes {
            if !v.is_finite() || v <= 0.0 || v > 1.0e6 {
                return Err(OltError::Protocol(format!(
                    "UX3326S 标定斜率 {name} 异常: {v}"
                )));
            }
        }
        let offsets = [
            ("bias_offset", self.bias_offset),
            ("temp_offset", self.temp_offset),
            ("volt_offset", self.volt_offset),
            ("txp_offset", self.txp_offset),
        ];
        for (name, v) in offsets {
            if !v.is_finite() || v.abs() > 1.0e7 {
                return Err(OltError::Protocol(format!(
                    "UX3326S 标定偏置 {name} 异常: {v}"
                )));
            }
        }
        Ok(())
    }
}

/// Decoded UX3326S calibration format payload.
#[derive(Debug, Clone, PartialEq)]
pub enum Ux3326CalData {
    /// Live-verified `5,744 B` `bob_ux3326s.bin` format (`PAGE81..PAGE85`, `PAGE80`, `Lower A2`).
    V2Full5744(Box<Ux3326CalV2>),
    /// Legacy `1,344 B` `bob_ux3326.bin` format (retained only for explicit legacy inputs).
    Legacy1344 {
        init_block: [u8; UX3326_INIT_BLOCK_LEN],
        ddm: Ux3326DdmCoeffs,
        lut_enabled: bool,
    },
}

/// Validated UX3326S calibration blob (`5,744 B` primary, `1,344 B` legacy compat).
#[derive(Debug, Clone, PartialEq)]
pub struct Ux3326Calibration {
    pub data: Ux3326CalData,
    pub crc32: u32,
    pub source_path: Option<PathBuf>,
    // A passive filesystem lookup alone cannot establish board identity.
    unbound_file: bool,
}

impl Ux3326Calibration {
    /// Returns `true` when this calibration uses the real `5,744 B` `bob_ux3326s.bin` format.
    pub fn is_v2_5744(&self) -> bool {
        matches!(self.data, Ux3326CalData::V2Full5744(_))
    }

    /// Returns the unpacked `5,744 B` V2 tables if present.
    pub fn v2(&self) -> Option<&Ux3326CalV2> {
        match &self.data {
            Ux3326CalData::V2Full5744(v2) => Some(v2),
            Ux3326CalData::Legacy1344 { .. } => None,
        }
    }

    /// Parses and IEEE-CRC32-LE validates a real `5,744 B` `bob_ux3326s.bin` calibration image.
    pub fn parse_5744(raw: &[u8]) -> Result<Self> {
        if raw.len() != UX3326S_CAL_SIZE {
            return Err(OltError::InvalidArg(format!(
                "UX3326S 标定文件大小非法: 期望 {} 字节 (bob_ux3326s.bin)，实际 {} 字节",
                UX3326S_CAL_SIZE,
                raw.len()
            )));
        }
        let calc = crc32_le(&raw[..UX3326S_CAL_PAYLOAD_SIZE]);
        let stored = u32::from_le_bytes([
            raw[UX3326S_CAL_PAYLOAD_SIZE],
            raw[UX3326S_CAL_PAYLOAD_SIZE + 1],
            raw[UX3326S_CAL_PAYLOAD_SIZE + 2],
            raw[UX3326S_CAL_PAYLOAD_SIZE + 3],
        ]);
        if calc != stored {
            return Err(OltError::Protocol(format!(
                "UX3326S 5744B 标定文件 IEEE CRC32 校验失败: 计算值 0x{calc:08x} != 存储值 0x{stored:08x}"
            )));
        }

        let p81_v = ux3326s_pack_10bit(&raw[UX3326S_OFF_PAGE81..], UX3326S_CNT_PAGE81);
        let p82_v = ux3326s_pack_10bit(&raw[UX3326S_OFF_PAGE82..], UX3326S_CNT_PAGE82);
        let p83_v = ux3326s_pack_10bit(&raw[UX3326S_OFF_PAGE83..], UX3326S_CNT_PAGE83);
        let p84_v = ux3326s_pack_10bit(&raw[UX3326S_OFF_PAGE84..], UX3326S_CNT_PAGE84);
        let p85_v = ux3326s_pack_6bit(&raw[UX3326S_OFF_PAGE85..], UX3326S_CNT_PAGE85);
        if p81_v.len() != UX3326S_LEN_PAGE81
            || p82_v.len() != UX3326S_LEN_PAGE82
            || p83_v.len() != UX3326S_LEN_PAGE83
            || p84_v.len() != UX3326S_LEN_PAGE84
            || p85_v.len() != UX3326S_LEN_PAGE85
        {
            return Err(OltError::Protocol(
                "UX3326S 5744B 标定 LUT 打包长度异常".to_string(),
            ));
        }

        let mut lower_a2 = [0u8; UX3326S_LEN_LOWER_A2];
        let mut page80 = [0u8; UX3326S_LEN_PAGE80];
        let mut page81 = [0u8; UX3326S_LEN_PAGE81];
        let mut page82 = [0u8; UX3326S_LEN_PAGE82];
        let mut page83 = [0u8; UX3326S_LEN_PAGE83];
        let mut page84 = [0u8; UX3326S_LEN_PAGE84];
        let mut page85 = [0u8; UX3326S_LEN_PAGE85];
        lower_a2.copy_from_slice(&raw[UX3326S_OFF_LOWER_A2..UX3326S_OFF_LOWER_A2 + UX3326S_LEN_LOWER_A2]);
        page80.copy_from_slice(&raw[UX3326S_OFF_PAGE80..UX3326S_OFF_PAGE80 + UX3326S_LEN_PAGE80]);
        page81.copy_from_slice(&p81_v);
        page82.copy_from_slice(&p82_v);
        page83.copy_from_slice(&p83_v);
        page84.copy_from_slice(&p84_v);
        page85.copy_from_slice(&p85_v);

        Ok(Self {
            data: Ux3326CalData::V2Full5744(Box::new(Ux3326CalV2 {
                lower_a2,
                page80,
                page81,
                page82,
                page83,
                page84,
                page85,
            })),
            crc32: stored,
            source_path: None,
            unbound_file: false,
        })
    }

    /// Parses and CRC32-validates a legacy `1,344 B` `bob_ux3326.bin` calibration image.
    pub fn parse_legacy_1344(raw: &[u8]) -> Result<Self> {
        if raw.len() != UX3326_CAL_SIZE {
            return Err(OltError::InvalidArg(format!(
                "UX3326S 旧版标定文件大小非法: 期望 {} 字节，实际 {} 字节",
                UX3326_CAL_SIZE,
                raw.len()
            )));
        }
        let calc = crc32_le(&raw[..UX3326_CAL_CRC_OFFSET]);
        let stored = u32::from_le_bytes([
            raw[UX3326_CAL_CRC_OFFSET],
            raw[UX3326_CAL_CRC_OFFSET + 1],
            raw[UX3326_CAL_CRC_OFFSET + 2],
            raw[UX3326_CAL_CRC_OFFSET + 3],
        ]);
        if calc != stored {
            return Err(OltError::Protocol(format!(
                "UX3326S 旧版标定文件 CRC32 校验失败: 计算值 0x{calc:08x} != 存储值 0x{stored:08x}"
            )));
        }
        let ddm = Ux3326DdmCoeffs::from_cal_blob(raw)?;
        let mut init_block = [0u8; UX3326_INIT_BLOCK_LEN];
        init_block.copy_from_slice(&raw[..UX3326_INIT_BLOCK_LEN]);
        Ok(Self {
            data: Ux3326CalData::Legacy1344 {
                init_block,
                ddm,
                lut_enabled: raw[UX3326_CAL_LUT_EN_OFFSET] != 0,
            },
            crc32: stored,
            source_path: None,
            unbound_file: false,
        })
    }

    /// Auto-detects and validates `5,744 B` (`bob_ux3326s.bin`, primary) or legacy `1,344 B`.
    pub fn parse_bytes(raw: &[u8]) -> Result<Self> {
        match raw.len() {
            UX3326S_CAL_SIZE => Self::parse_5744(raw),
            UX3326_CAL_SIZE => Self::parse_legacy_1344(raw),
            other => Err(OltError::InvalidArg(format!(
                "UX3326S 标定文件大小非法: 期望 {} 字节 (bob_ux3326s.bin)，实际 {} 字节",
                UX3326S_CAL_SIZE, other
            ))),
        }
    }

    /// Loads and verifies a calibration blob from a single path.
    pub fn load_file(path: &Path) -> Result<Self> {
        let raw = fs::read(path).map_err(|e| {
            OltError::Io(format!("读取 UX3326S 标定文件 {} 失败: {e}", path.display()))
        })?;
        let mut cal = Self::parse_bytes(&raw)?;
        cal.source_path = Some(path.to_path_buf());
        cal.unbound_file = true;
        Ok(cal)
    }

    /// Searches candidate paths in priority order and returns the first valid calibration blob.
    pub fn load_from_paths(paths: &[&Path]) -> Option<Self> {
        for path in paths {
            if let Ok(cal) = Self::load_file(path) {
                return Some(cal);
            }
        }
        None
    }

    /// Extracts and IEEE-CRC32-validates `bob_ux3326s.bin` (5,744 B) from a raw JFFS2 MTD buffer.
    pub fn load_from_mtd_bytes(mtd_bytes: &[u8], source_label: &str) -> Result<Self> {
        Self::extract_factory(mtd_bytes, source_label).map(|(cal, _)| cal)
    }

    fn extract_factory(mtd_bytes: &[u8], source_label: &str) -> Result<(Self, Vec<u8>)> {
        for &fname in MTD_CALIB_FILENAMES {
            if let Some(raw) = jffs2_ro::extract_jffs2_file(mtd_bytes, fname) {
                let mut cal = Self::parse_5744(&raw)?;
                cal.source_path = Some(PathBuf::from(format!("{source_label}:/{fname}")));
                return Ok((cal, raw));
            }
        }
        Err(OltError::Io(format!(
            "在只读 MTD 分区 {source_label} 中未找到有效 5744B bob_ux3326s.bin"
        )))
    }

    /// Strictly READ-ONLY scan of `/proc/mtd` for `"parameter tags"` (e.g. `mtd3`) and extraction
    /// of `/bob_ux3326s.bin` (5,744 B, IEEE CRC32 LE). Never writes to MTD.
    pub fn load_from_mtd_proc_in(proc_mtd_path: &Path, dev_dir: &Path) -> Option<Self> {
        Self::factory_in(proc_mtd_path, dev_dir)
            .ok()
            .flatten()
            .map(|(cal, _)| cal)
    }

    // Missing factory hardware is distinct from a present but unreadable/corrupt partition.
    fn factory_in(proc_mtd_path: &Path, dev_dir: &Path) -> Result<Option<(Self, Vec<u8>)>> {
        let proc_text = match fs::read_to_string(proc_mtd_path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(OltError::Io(format!("无法读取出厂分区清单: {e}"))),
        };
        let parts = find_mtd_partitions_in_proc(&proc_text, MTD_PARAM_PART_NAMES);
        // Do not let a lower-priority backup mask a damaged factory partition.
        if let Some((mtd_num, part_name)) = parts.into_iter().next() {
            let label = format!("mtd{mtd_num}:{part_name}");
            let mtd_char = dev_dir.join(format!("mtd{mtd_num}"));
            if let Some(raw_part) = read_file_bounded_ro(&mtd_char, MAX_MTD_SCAN_BYTES) {
                if let Ok(factory) = Self::extract_factory(&raw_part, &label) {
                    return Ok(Some(factory));
                }
            }

            #[cfg(target_os = "linux")]
            if dev_dir == Path::new("/dev") {
                if let Some((raw, rel)) = linux_mtd_ro::read_file_from_mtdblock_jffs2_ro(
                    mtd_num,
                    MTD_CALIB_FILENAMES,
                    UX3326S_CAL_SIZE,
                ) {
                    if let Ok(mut cal) = Self::parse_5744(&raw) {
                        cal.source_path = Some(PathBuf::from(format!("{label}:/{rel}")));
                        return Ok(Some((cal, raw)));
                    }
                }
            }
            return Err(OltError::SafetyInterlock(format!(
                "无法校验出厂分区 {label} 的光模块标定，拒绝使用文件替代"
            )));
        }
        Ok(None)
    }

    /// Lightweight filesystem-only calibration lookup for passive `diag`/`status` calls
    /// (checks regular filesystem paths ONLY; NEVER reads `/proc/mtd`, `/dev/mtd*`, or mounts MTD).
    pub fn load_from_filesystem_only() -> Option<Self> {
        let primary: Vec<&Path> = PRIMARY_CAL_PATHS.iter().map(Path::new).collect();
        if let Some(cal) = Self::load_from_paths(&primary) {
            return Some(cal);
        }
        let fallback: Vec<&Path> = FALLBACK_CAL_PATHS.iter().map(Path::new).collect();
        Self::load_from_paths(&fallback)
    }

    /// Active lookup without an explicit override. Never selects a freestanding copy.
    pub fn load_default() -> Option<Self> {
        Self::load_for_activation(None).ok()
    }

    pub fn load_for_activation(explicit: Option<&Path>) -> Result<Self> {
        let copies = PRIMARY_CAL_PATHS
            .iter()
            .chain(FALLBACK_CAL_PATHS)
            .map(Path::new);
        Self::resolve_active_in(Path::new("/proc/mtd"), Path::new("/dev"), explicit, copies)
    }

    fn resolve_active_in<'a>(
        proc_mtd: &Path,
        dev_dir: &Path,
        explicit: Option<&'a Path>,
        copies: impl Iterator<Item = &'a Path>,
    ) -> Result<Self> {
        let (factory, raw) = Self::factory_in(proc_mtd, dev_dir)?.ok_or_else(|| {
            OltError::SafetyInterlock("未找到本机出厂标定，拒绝开光".to_string())
        })?;
        for path in explicit.into_iter().chain(copies) {
            let file = match File::open(path) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && Some(path) != explicit => {
                    continue;
                }
                result => result.map_err(|e| {
                    OltError::Io(format!("读取光模块标定文件 {} 失败: {e}", path.display()))
                })?,
            };
            if read_all_bounded(file, UX3326S_CAL_SIZE)? != raw {
                return Err(OltError::SafetyInterlock(format!(
                    "光模块标定文件 {} 与本机出厂标定不符，拒绝开光",
                    path.display()
                )));
            }
        }
        Ok(factory)
    }

    /// Encodes a valid CRC32-signed `5,744 B` `bob_ux3326s.bin` image (useful for fixtures/tests).
    pub fn build_5744_blob(
        lower_a2: &[u8; UX3326S_LEN_LOWER_A2],
        page80: &[u8; UX3326S_LEN_PAGE80],
        p81_10b: &[u16; UX3326S_CNT_PAGE81],
        p82_10b: &[u16; UX3326S_CNT_PAGE82],
        p83_10b: &[u16; UX3326S_CNT_PAGE83],
        p84_10b: &[u16; UX3326S_CNT_PAGE84],
        p85_6b: &[u8; UX3326S_CNT_PAGE85],
    ) -> Vec<u8> {
        let mut raw = vec![0u8; UX3326S_CAL_SIZE];
        raw[UX3326S_OFF_LOWER_A2..UX3326S_OFF_LOWER_A2 + UX3326S_LEN_LOWER_A2]
            .copy_from_slice(lower_a2);
        raw[UX3326S_OFF_PAGE80..UX3326S_OFF_PAGE80 + UX3326S_LEN_PAGE80].copy_from_slice(page80);
        for (i, &v) in p81_10b.iter().enumerate() {
            let be = (v & 0x3ff).to_be_bytes();
            raw[UX3326S_OFF_PAGE81 + 2 * i] = be[0];
            raw[UX3326S_OFF_PAGE81 + 2 * i + 1] = be[1];
        }
        for (i, &v) in p82_10b.iter().enumerate() {
            let be = (v & 0x3ff).to_be_bytes();
            raw[UX3326S_OFF_PAGE82 + 2 * i] = be[0];
            raw[UX3326S_OFF_PAGE82 + 2 * i + 1] = be[1];
        }
        for (i, &v) in p83_10b.iter().enumerate() {
            let be = (v & 0x3ff).to_be_bytes();
            raw[UX3326S_OFF_PAGE83 + 2 * i] = be[0];
            raw[UX3326S_OFF_PAGE83 + 2 * i + 1] = be[1];
        }
        for (i, &v) in p84_10b.iter().enumerate() {
            let be = (v & 0x3ff).to_be_bytes();
            raw[UX3326S_OFF_PAGE84 + 2 * i] = be[0];
            raw[UX3326S_OFF_PAGE84 + 2 * i + 1] = be[1];
        }
        for (i, &v) in p85_6b.iter().enumerate() {
            raw[UX3326S_OFF_PAGE85 + 2 * i] = 0x00;
            raw[UX3326S_OFF_PAGE85 + 2 * i + 1] = v & 0x3f;
        }
        let crc = crc32_le(&raw[..UX3326S_CAL_PAYLOAD_SIZE]);
        raw[UX3326S_CAL_PAYLOAD_SIZE..UX3326S_CAL_SIZE].copy_from_slice(&crc.to_le_bytes());
        raw
    }

    /// Encodes a valid CRC32-signed legacy `1,344 B` `bob_ux3326.bin` image (legacy test fixture).
    pub fn build_blob(
        init_block: &[u8; UX3326_INIT_BLOCK_LEN],
        ddm: &Ux3326DdmCoeffs,
        lut_enabled: bool,
    ) -> Vec<u8> {
        let mut raw = vec![0u8; UX3326_CAL_SIZE];
        raw[..UX3326_INIT_BLOCK_LEN].copy_from_slice(init_block);
        raw[0x4d8..0x4e0].copy_from_slice(&ddm.bias_slope.to_le_bytes());
        raw[0x4e0..0x4e8].copy_from_slice(&ddm.bias_offset.to_le_bytes());
        raw[0x4e8..0x4f0].copy_from_slice(&ddm.temp_slope.to_le_bytes());
        raw[0x4f0..0x4f8].copy_from_slice(&ddm.temp_offset.to_le_bytes());
        raw[0x4f8..0x500].copy_from_slice(&ddm.volt_slope.to_le_bytes());
        raw[0x500..0x508].copy_from_slice(&ddm.volt_offset.to_le_bytes());
        raw[0x508..0x510].copy_from_slice(&ddm.txp_slope.to_le_bytes());
        raw[0x510..0x518].copy_from_slice(&ddm.txp_offset.to_le_bytes());
        raw[UX3326_CAL_LUT_EN_OFFSET] = u8::from(lut_enabled);
        let crc = crc32_le(&raw[..UX3326_CAL_CRC_OFFSET]);
        raw[UX3326_CAL_CRC_OFFSET..UX3326_CAL_CRC_OFFSET + 4].copy_from_slice(&crc.to_le_bytes());
        raw
    }
}

// ---------------------------------------------------------------------------
// Live DDM Decoding & Optical Alarm Classification
// ---------------------------------------------------------------------------

/// Decoded live DDM readings from UX3326S registers `0x6D..=0x76` (or legacy `0x2E..=0x35`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Ux3326DdmSample {
    pub raw_temp: u16,
    pub raw_vcc: u16,
    pub raw_bias: u16,
    pub raw_txp: u16,
    pub raw_rxp: u16,
    pub temp_c: f64,
    pub vcc_v: f64,
    pub bias_ma: f64,
    pub tx_power_dbm: f64,
    pub rx_power_dbm: f64,
}

impl Ux3326DdmSample {
    /// Decodes the real 10-byte UX3326S SFF-8472 DDM block (`0x6D..=0x76`, matching `ux3326s_fttr.c`):
    /// - `0x6D..=0x6E`: signed big-endian temperature (`1/256 °C`)
    /// - `0x6F..=0x70`: unsigned big-endian Vcc (`0.1 mV`)
    /// - `0x71..=0x72`: unsigned big-endian TX bias (`2 uA` = `1/500 mA`)
    /// - `0x73..=0x74`: unsigned big-endian TX optical power (`0.1 uW` -> pure-Rust `log10` dBm)
    /// - `0x75..=0x76`: unsigned big-endian RX optical power (`0.1 uW` -> pure-Rust `log10` dBm)
    ///
    /// Returns `None` when `calibrated == false` (POR uncalibrated safety guard).
    pub fn decode_ddm_6d(
        raw_6d: &[u8; UX3326S_REG_DDM_LEN],
        calibrated: bool,
    ) -> Option<Self> {
        if !calibrated {
            return None;
        }
        let temp_i16 = i16::from_be_bytes([raw_6d[0], raw_6d[1]]);
        let raw_vcc = u16::from_be_bytes([raw_6d[2], raw_6d[3]]);
        let raw_bias = u16::from_be_bytes([raw_6d[4], raw_6d[5]]);
        let raw_txp = u16::from_be_bytes([raw_6d[6], raw_6d[7]]);
        let raw_rxp = u16::from_be_bytes([raw_6d[8], raw_6d[9]]);

        Some(Self {
            raw_temp: temp_i16 as u16,
            raw_vcc,
            raw_bias,
            raw_txp,
            raw_rxp,
            temp_c: f64::from(temp_i16) / 256.0,
            vcc_v: f64::from(raw_vcc) * 0.0001,
            bias_ma: f64::from(raw_bias) / 500.0,
            tx_power_dbm: raw01uw_to_dbm(raw_txp),
            rx_power_dbm: raw01uw_to_dbm(raw_rxp),
        })
    }

    /// Decodes legacy ADC registers `(0x2e, 0x30, 0x32, 0x34)` with legacy linear coefficients.
    pub fn decode(
        raw_temp: u16,
        raw_vcc: u16,
        raw_bias: u16,
        raw_txp: u16,
        coeffs: &Ux3326DdmCoeffs,
    ) -> Self {
        let temp_c = ((raw_temp as f64) * coeffs.temp_slope + coeffs.temp_offset) / 256.0;
        let vcc_raw = ((raw_vcc as f64) * coeffs.volt_slope + coeffs.volt_offset) / 10_000.0;
        let vcc_v = if vcc_raw > 0.0 { vcc_raw } else { 0.0 };
        let bias_raw = ((raw_bias as f64) * coeffs.bias_slope + coeffs.bias_offset) / 500.0;
        let bias_ma = if bias_raw > 0.0 { bias_raw } else { 0.0 };

        let p01uw = (raw_txp as f64) * coeffs.txp_slope + coeffs.txp_offset;
        let tx_power_dbm = if p01uw <= 0.5 {
            UX3326S_DDM_FLOOR_DBM
        } else if p01uw >= 65_535.0 {
            raw01uw_to_dbm(65_535)
        } else {
            raw01uw_to_dbm((p01uw + 0.5) as u16)
        };

        Self {
            raw_temp,
            raw_vcc,
            raw_bias,
            raw_txp,
            raw_rxp: 0,
            temp_c,
            vcc_v,
            bias_ma,
            tx_power_dbm,
            rx_power_dbm: UX3326S_DDM_FLOOR_DBM,
        }
    }
}

/// Optical attenuation & transceiver health alarm level (`正常` / `预警` / `告警` / `未知`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ux3326AlarmLevel {
    Normal,
    Warning,
    Alarm,
    Unknown,
}

impl Ux3326AlarmLevel {
    pub const fn label_zh(self) -> &'static str {
        match self {
            Self::Normal => "正常",
            Self::Warning => "预警",
            Self::Alarm => "告警",
            Self::Unknown => "未知",
        }
    }
}

/// Evaluates UX3326S transceiver alarm level from hardware readiness, brown-out state, and DDM.
pub fn evaluate_alarm_level(
    hw_ready: bool,
    brownout_alarm: bool,
    laser_on: bool,
    ddm: Option<&Ux3326DdmSample>,
) -> Ux3326AlarmLevel {
    if brownout_alarm {
        return Ux3326AlarmLevel::Alarm;
    }
    if !hw_ready {
        return Ux3326AlarmLevel::Unknown;
    }
    let Some(s) = ddm else {
        return Ux3326AlarmLevel::Unknown;
    };

    if !s.temp_c.is_finite()
        || !s.vcc_v.is_finite()
        || !s.bias_ma.is_finite()
        || !s.tx_power_dbm.is_finite()
    {
        return Ux3326AlarmLevel::Unknown;
    }

    let critical_env = s.temp_c >= UX3326_TEMP_ALARM_HIGH_C
        || s.temp_c <= UX3326_TEMP_ALARM_LOW_C
        || s.vcc_v < UX3326_VCC_ALARM_LOW_V
        || s.vcc_v > UX3326_VCC_ALARM_HIGH_V
        || s.bias_ma >= UX3326_BIAS_ALARM_MA;
    let critical_tx = laser_on
        && (s.tx_power_dbm < UX3326_TX_ALARM_LOW_DBM || s.tx_power_dbm > UX3326_TX_ALARM_HIGH_DBM);
    if critical_env || critical_tx {
        return Ux3326AlarmLevel::Alarm;
    }

    let warn_env = s.temp_c >= UX3326_TEMP_WARN_HIGH_C
        || s.temp_c <= UX3326_TEMP_WARN_LOW_C
        || s.vcc_v < UX3326_VCC_WARN_LOW_V
        || s.vcc_v > UX3326_VCC_WARN_HIGH_V
        || s.bias_ma >= UX3326_BIAS_WARN_MA;
    let warn_tx = laser_on
        && (s.tx_power_dbm < UX3326_TX_WARN_LOW_DBM || s.tx_power_dbm > UX3326_TX_WARN_HIGH_DBM);
    if warn_env || warn_tx {
        return Ux3326AlarmLevel::Warning;
    }

    Ux3326AlarmLevel::Normal
}

/// Structured UX3326S transceiver diagnostics exported by `zwrt-olt diag` and `status["光模块"]`.
#[derive(Debug, Clone, PartialEq)]
pub struct Ux3326DiagSnapshot {
    pub model: &'static str,
    pub hw_ready: bool,
    pub gpio6_released: bool,
    pub init_verified: bool,
    pub brownout_alarm: bool,
    pub laser_on: bool,
    pub cal_loaded: bool,
    pub tx_power_dbm: Option<f64>,
    pub rx_power_dbm: Option<f64>,
    pub bias_ma: Option<f64>,
    pub vcc_v: Option<f64>,
    pub temp_c: Option<f64>,
    pub alarm_level: Ux3326AlarmLevel,
}

impl Ux3326DiagSnapshot {
    /// Returns a safe degraded snapshot when I2C/BOSA hardware is absent or uninitialized.
    pub fn unavailable(laser_on: bool, cal_loaded: bool, gpio6_released: bool) -> Self {
        Self {
            model: UX3326_MODEL_NAME,
            hw_ready: false,
            gpio6_released,
            init_verified: false,
            brownout_alarm: false,
            laser_on,
            cal_loaded,
            tx_power_dbm: None,
            rx_power_dbm: None,
            bias_ma: None,
            vcc_v: None,
            temp_c: None,
            alarm_level: Ux3326AlarmLevel::Unknown,
        }
    }
}

// ---------------------------------------------------------------------------
// Stateful UX3326S BOSA Transceiver Manager
// ---------------------------------------------------------------------------

/// Stateful UX3326S BOSA transceiver manager (GPIO6/`bob_reset=1`, unlock, `PAGE81..85`,
/// readback verify, commit latch, POR/brown-out sentinel, and SFF-8472 `0x6D..0x76` DDM).
pub struct Ux3326Transceiver {
    i2c: Arc<dyn Ux3326I2cBus>,
    cal: Option<Ux3326Calibration>,
    fttr_ctrl_path: Option<PathBuf>,
    fttr_status_path: Option<PathBuf>,
    hw_ready: bool,
    gpio6_released: bool,
    calibrated: bool,
    init_verified: bool,
    verified_epoch: Option<usize>,
    brownout_alarm: bool,
    last_ddm: Option<Ux3326DdmSample>,
    bytes_written: u32,
    pages_verified: u32,
    poll_seq: u32,
    sleep_enabled: bool,
}

impl Ux3326Transceiver {
    pub fn new(i2c: Arc<dyn Ux3326I2cBus>, cal: Option<Ux3326Calibration>) -> Self {
        Self {
            i2c,
            cal,
            fttr_ctrl_path: None,
            fttr_status_path: None,
            hw_ready: false,
            gpio6_released: false,
            calibrated: false,
            init_verified: false,
            verified_epoch: None,
            brownout_alarm: false,
            last_ddm: None,
            bytes_written: 0,
            pages_verified: 0,
            poll_seq: 0,
            sleep_enabled: true,
        }
    }

    /// Disables real hardware settle sleeps for deterministic offline unit testing.
    pub fn with_sleep_enabled(mut self, enabled: bool) -> Self {
        self.sleep_enabled = enabled;
        self
    }

    /// Binds kernel `fttr_ctrl` / `fttr_status` paths (patch `765`) for `bob_reset=1` and read-only GPIO6 status.
    pub fn with_fttr_sysfs(
        mut self,
        fttr_ctrl_path: Option<PathBuf>,
        fttr_status_path: Option<PathBuf>,
    ) -> Self {
        self.fttr_ctrl_path = fttr_ctrl_path;
        self.fttr_status_path = fttr_status_path;
        self
    }

    pub fn i2c(&self) -> &Arc<dyn Ux3326I2cBus> {
        &self.i2c
    }

    pub fn calibration(&self) -> Option<&Ux3326Calibration> {
        self.cal.as_ref()
    }

    pub fn is_hw_ready(&self) -> bool {
        self.hw_ready
    }

    pub fn is_gpio6_released(&self) -> bool {
        self.gpio6_released
    }

    pub fn is_calibrated(&self) -> bool {
        self.calibrated
    }

    pub fn is_init_verified(&self) -> bool {
        self.init_verified
    }

    pub fn has_brownout_alarm(&self) -> bool {
        self.brownout_alarm
    }

    pub fn last_ddm(&self) -> Option<Ux3326DdmSample> {
        self.last_ddm
    }

    pub fn bytes_written(&self) -> u32 {
        self.bytes_written
    }

    pub fn pages_verified(&self) -> u32 {
        self.pages_verified
    }

    fn settle_ms(&self, ms: u64) {
        if self.sleep_enabled && ms > 0 {
            thread::sleep(Duration::from_millis(ms));
        }
    }

    fn is_legacy_mode(&self) -> bool {
        matches!(
            self.cal.as_ref().map(|c| &c.data),
            Some(Ux3326CalData::Legacy1344 { .. })
        )
    }

    fn select_page(&self, page: u8) -> Result<()> {
        self.i2c
            .write_reg(UX3326_I2C_ADDR, UX3326S_REG_PAGE_SEL, page)?;
        self.settle_ms(5);
        Ok(())
    }

    fn write_seq_paced(&self, start_reg: u8, data: &[u8]) -> Result<u32> {
        let mut written = 0u32;
        for (i, &val) in data.iter().enumerate() {
            self.i2c
                .write_reg(UX3326_I2C_ADDR, start_reg.wrapping_add(i as u8), val)?;
            self.settle_ms(1);
            written += 1;
        }
        Ok(written)
    }

    fn verify_region(&self, page: u8, start_reg: u8, expected: &[u8]) -> Result<()> {
        let mut rb = vec![0u8; expected.len()];
        self.i2c
            .read_block(UX3326_I2C_ADDR, start_reg, &mut rb)?;
        for (i, (&exp, &act)) in expected.iter().zip(rb.iter()).enumerate() {
            if act != exp {
                let reg = start_reg.wrapping_add(i as u8);
                return Err(OltError::Bus(format!(
                    "UX3326S 校准页 0x{page:02x} 回读校验失败: 寄存器 0x{reg:02x} 期望 0x{exp:02x} 实测 0x{act:02x}"
                )));
            }
        }
        Ok(())
    }

    /// Proactively releases ZX279201 GPIO6 (`bob_reset_n=1`) before first I2C access.
    ///
    /// - Skips reset pulses when `BIT6` is already HIGH (preserving active calibration on restart).
    /// - When GPIO6 is LOW and kernel `fttr_ctrl` is bound, writes `"bob_reset=1\n"` (patch `765`
    ///   forces laser OFF, pulls GPIO6 LOW 200ms -> HIGH 50ms), and ensures `0x000038 BIT6=1` via SPI.
    pub fn ensure_gpio6_released(&mut self, spi_bus: &dyn Zx279201Bus) -> Result<bool> {
        let cur = spi_bus.read32(top::REG_GPIO_DIR_OUT)?;
        if cur & top::GPIO6_UX3326_MASK == top::GPIO6_UX3326_RST_N_BIT {
            self.gpio6_released = true;
            return Ok(false);
        }
        self.invalidate_calibration();
        if cur == u32::MAX {
            return Err(OltError::Bus("读取光模块复位状态失败".to_string()));
        }

        if let Some(ref ctrl) = self.fttr_ctrl_path {
            let _ = fs::write(ctrl, "bob_reset=1\n");
            let after = spi_bus.read32(top::REG_GPIO_DIR_OUT)?;
            if (after & top::GPIO6_UX3326_RST_N_BIT) != 0 {
                self.gpio6_released = true;
                return Ok(true);
            }
        }

        spi_bus.write32(top::REG_GPIO_DIR_OUT, top::GPIO6_UX3326_RST_N_BIT)?;
        self.settle_ms(50);
        self.gpio6_released = true;
        Ok(true)
    }

    pub(crate) fn invalidate_calibration(&mut self) {
        self.gpio6_released = false;
        self.hw_ready = false;
        self.calibrated = false;
        self.init_verified = false;
        self.verified_epoch = None;
        self.last_ddm = None;
    }

    /// Check both the live pin and intervening SPI pulses (even if already high again).
    pub(crate) fn check_reset_state(&mut self, spi_bus: &dyn Zx279201Bus) -> Result<()> {
        let gpio = spi_bus.read32(top::REG_GPIO_DIR_OUT);
        if matches!(gpio, Ok(v) if v & top::GPIO6_UX3326_MASK == top::GPIO6_UX3326_RST_N_BIT)
            && self.verified_epoch == Some(spi_bus.ux3326_reset_epoch())
        {
            return Ok(());
        }
        self.invalidate_calibration();
        self.brownout_alarm = true;
        Err(OltError::SafetyInterlock(
            "光模块复位状态发生变化或无法确认，必须重新校验标定".to_string(),
        ))
    }

    /// Last read-only barrier after MAC setup. An independent POR can wipe RAM with GPIO6 high.
    pub(crate) fn verify_for_transmit(&mut self, spi_bus: &dyn Zx279201Bus) -> Result<()> {
        self.check_reset_state(spi_bus)?;
        if !self.init_verified
            || !self.hw_ready
            || !self.calibrated
            || self.check_brownout_sentinel()?
        {
            self.invalidate_calibration();
            return Err(OltError::SafetyInterlock(
                "开光前光模块标定回读未通过，必须重新初始化".to_string(),
            ));
        }
        self.check_reset_state(spi_bus)
    }

    /// Pulses ZX279201 GPIO6 LOW -> HIGH (matching OEM `UX3326S.ko` & patch `765` `bob_reset=1`).
    pub fn pulse_hw_reset(&mut self, spi_bus: &dyn Zx279201Bus) -> Result<()> {
        self.invalidate_calibration();

        if let Some(ref ctrl) = self.fttr_ctrl_path {
            if fs::write(ctrl, "bob_reset=1\n").is_ok() {
                if let Ok(cur) = spi_bus.read32(top::REG_GPIO_DIR_OUT) {
                    if (cur & top::GPIO6_UX3326_RST_N_BIT) != 0 {
                        self.gpio6_released = true;
                        return Ok(());
                    }
                }
            }
        }

        spi_bus.write32(top::REG_GPIO_DIR_OUT, 0)?;
        self.settle_ms(200);
        spi_bus.write32(top::REG_GPIO_DIR_OUT, top::GPIO6_UX3326_RST_N_BIT)?;
        self.settle_ms(50);
        self.gpio6_released = true;
        Ok(())
    }

    /// Forces ZX279201 GPIO6 LOW (`0x000038 BIT6 = 0`) to hold UX3326S in safe hardware reset.
    pub fn assert_hw_reset_low(&mut self, spi_bus: &dyn Zx279201Bus) -> Result<()> {
        self.invalidate_calibration();
        spi_bus.write32(top::REG_GPIO_DIR_OUT, 0)
    }

    /// Sends `UX3326S_UNLOCK_SEQ` (`0x66, 0x99, 0x55, 0xAA`) to `0x7B..=0x7E`, selects Page `0x80`,
    /// and verifies the 7-byte ASCII chip ID `"UX3326S"` at `0xC4..=0xCA`.
    pub fn unlock_and_verify_chip_id(&self) -> Result<()> {
        let _ = self.write_seq_paced(UX3326S_REG_PASSWD0, &UX3326S_UNLOCK_SEQ)?;
        self.select_page(0x80)?;
        let mut chip_id = [0u8; 7];
        self.i2c
            .read_block(UX3326_I2C_ADDR, UX3326S_REG_P80_CHIP_ID, &mut chip_id)?;
        if &chip_id != UX3326S_CHIP_ID_MAGIC {
            let got = String::from_utf8_lossy(&chip_id);
            return Err(OltError::Bus(format!(
                "UX3326S Page 0x80 芯片标识校验失败: 期望 UX3326S，实测 '{got}'"
            )));
        }
        Ok(())
    }

    /// Non-destructively verifies whether the transceiver RAM matches the loaded calibration.
    ///
    /// - For `5,744 B` V2: strictly read-only check of Lower Page `0x2C..=0x53` (40 B) against
    ///   `v2.lower_a2[0x2C..0x54]` (zero unlock/page-select writes!).
    /// - For legacy `1,344 B`: compares `0x00..=0x27` (40 B).
    pub fn verify_init_block(&self) -> Result<bool> {
        let Some(ref cal) = self.cal else {
            return Ok(false);
        };
        match &cal.data {
            Ux3326CalData::V2Full5744(v2) => {
                let mut coeff = [0u8; UX3326S_REG_CALIB_COEFF_LEN];
                self.i2c
                    .read_block(UX3326_I2C_ADDR, UX3326S_REG_CALIB_COEFF_START, &mut coeff)?;
                Ok(ux3326s_coeffs_are_calibrated(&coeff)
                    && coeff.as_slice() == v2.expected_calib_coeffs())
            }
            Ux3326CalData::Legacy1344 { init_block, .. } => {
                let mut cur = [0u8; UX3326_INIT_BLOCK_LEN];
                self.i2c.read_block(UX3326_I2C_ADDR, 0x00, &mut cur)?;
                Ok(&cur == init_block)
            }
        }
    }

    /// Enforces that optical laser emission is verifiably OFF before any UX3326S calibration-table
    /// programming or reset pulse can occur (defense-in-depth for P0-02).
    fn ensure_laser_off_for_programming(&self, spi_bus: Option<&dyn Zx279201Bus>) -> Result<()> {
        if let Some(ref status_path) = self.fttr_status_path {
            let st = read_fttr_sysfs_status(status_path).map_err(|e| {
                OltError::SafetyInterlock(format!(
                    "编程 UX3326S 标定表前无法回读内核 fttr_status，拒绝热写: {e}"
                ))
            })?;
            if !st.confirms_laser_off() {
                return Err(OltError::SafetyInterlock(format!(
                    "禁止在激光开启或未确认关断时编程 UX3326S 标定表 (tx_disable={:?}, laser_allowed={:?})",
                    st.tx_disable, st.laser_allowed
                )));
            }
        }
        if let Some(bus) = spi_bus {
            let disabled = bus.is_laser_disabled_hw()?;
            if !disabled {
                return Err(OltError::SafetyInterlock(
                    "硬件寄存器显示下行激光未关断，严禁在运行开光态热写 UX3326S 标定表"
                        .to_string(),
                ));
            }
        }
        Ok(())
    }

    /// Validates that loaded calibration is present, board-appropriate (`5,744 B` V2),
    /// and contains valid non-zero/non-all-0xFF coefficients.
    fn require_board_v2_calibration(&self) -> Result<&Ux3326CalV2> {
        let Some(ref cal) = self.cal else {
            return Err(OltError::SafetyInterlock(
                "缺少已校验的 UX3326S 出厂标定文件 (bob_ux3326s.bin)，拒绝初始化与开光"
                    .to_string(),
            ));
        };
        if cal.unbound_file {
            return Err(OltError::SafetyInterlock(
                "光模块标定文件未与本机出厂标定核对，拒绝开光".to_string(),
            ));
        }
        let Some(v2) = cal.v2() else {
            return Err(OltError::SafetyInterlock(
                "当前标定文件不是适配 UX3326S 的 5744 字节出厂标定格式，拒绝初始化与开光"
                    .to_string(),
            ));
        };
        let mut coeffs = [0u8; UX3326S_REG_CALIB_COEFF_LEN];
        coeffs.copy_from_slice(v2.expected_calib_coeffs());
        if !ux3326s_coeffs_are_calibrated(&coeffs) {
            return Err(OltError::SafetyInterlock(
                "UX3326S 标定文件系数区全 0 或全 0xFF，判定为未标定或损坏文件，拒绝初始化"
                    .to_string(),
            ));
        }
        Ok(v2)
    }

    /// Uploads and readback-verifies the full `5,744 B` UX3326S calibration tables in exact
    /// OEM `load_A2_Table_to_UX3326S` + `init_UX3326S` order (only permitted while laser is OFF).
    pub fn program_and_verify_init_block(&mut self) -> Result<()> {
        self.ensure_laser_off_for_programming(None)?;
        self.program_and_verify_init_block_inner()
    }

    /// Bus-verified variant enforcing BOTH hardware SPI TXDisable AND `fttr_status` confirm laser OFF.
    pub fn program_and_verify_with_bus(&mut self, spi_bus: &dyn Zx279201Bus) -> Result<()> {
        self.ensure_laser_off_for_programming(Some(spi_bus))?;
        self.program_and_verify_init_block_inner()
    }

    fn program_and_verify_init_block_inner(&mut self) -> Result<()> {
        let Some(cal) = self.cal.clone() else {
            self.init_verified = false;
            return Err(OltError::InvalidArg(
                "未加载 UX3326S 标定文件 (bob_ux3326s.bin)，无法写入校准表".to_string(),
            ));
        };

        match cal.data {
            Ux3326CalData::V2Full5744(v2) => self.program_and_verify_v2(&v2),
            Ux3326CalData::Legacy1344 { .. } => {
                self.init_verified = false;
                Err(OltError::SafetyInterlock(
                    "旧版 1344 字节标定格式不适配 UX3326S，拒绝编程".to_string(),
                ))
            }
        }
    }

    fn program_and_verify_v2(&mut self, v2: &Ux3326CalV2) -> Result<()> {
        self.init_verified = false;
        self.unlock_and_verify_chip_id()?;

        let regions: &[(u8, u8, &[u8])] = &[
            (0x81, 0x80, &v2.page81),
            (0x82, 0x80, &v2.page82),
            (0x83, 0x80, &v2.page83),
            (0x84, 0x80, &v2.page84),
            (0x85, 0x80, &v2.page85),
            (0x80, 0x80, &v2.page80),
            (0x80, 0x00, &v2.lower_a2),
        ];

        let mut total_written = 0u32;
        let mut verified = 0u32;

        for &(page, start_reg, data) in regions {
            self.select_page(page)?;
            total_written += self.write_seq_paced(start_reg, data)?;
            self.verify_region(page, start_reg, data)?;
            verified += 1;
        }

        // Commit latch pulse (OEM `init_UX3326S`: Page 0x80 reg 0x90 bit 3)
        self.select_page(0x80)?;
        let reg90 = self.i2c.read_reg(UX3326_I2C_ADDR, UX3326S_REG_P80_LATCH)?;
        self.settle_ms(5);
        self.i2c
            .write_reg(UX3326_I2C_ADDR, UX3326S_REG_P80_LATCH, reg90 | 0x08)?;
        self.settle_ms(5);
        self.i2c
            .write_reg(UX3326_I2C_ADDR, UX3326S_REG_P80_LATCH, reg90 & !0x08)?;
        self.settle_ms(5);

        self.bytes_written = total_written;
        self.pages_verified = verified;
        self.calibrated = true;
        self.init_verified = true;
        Ok(())
    }

    fn probe_i2c_alive(&self) -> Result<bool> {
        if self.is_legacy_mode() {
            let v = self.i2c.read_reg(UX3326_I2C_ADDR, REG_STATUS_00)?;
            Ok(v != 0xff)
        } else {
            let mut coeff = [0u8; UX3326S_REG_CALIB_COEFF_LEN];
            self.i2c
                .read_block(UX3326_I2C_ADDR, UX3326S_REG_CALIB_COEFF_START, &mut coeff)?;
            Ok(!coeff.iter().all(|&b| b == 0xff))
        }
    }

    /// Full fail-closed UX3326S cold/warm bring-up (MUST run while downstream laser is OFF):
    /// 1. Require a verified, board-appropriate `5,744 B` V2 calibration blob (never returns `Ok`
    ///    with `init_verified = false`!);
    /// 2. Release GPIO6 (`bob_reset=1` or `0x000038 BIT6=1`) if held low;
    /// 3. Probe I2C `0x60`; if unresponsive or floating `0xff`, pulse GPIO6 reset and retry;
    /// 4. Verify existing calibration or (with laser confirmed OFF) unlock + program/verify
    ///    `PAGE81..PAGE85`, `PAGE80`, `Lower A2` + commit latch pulse;
    /// 5. Sample live DDM (`0x6D..=0x76` SFF-8472, zero `libm`) and confirm `init_verified`.
    pub fn initialize(
        &mut self,
        spi_bus: &dyn Zx279201Bus,
        laser_on: bool,
    ) -> Result<Ux3326DiagSnapshot> {
        let previous_epoch = self.verified_epoch.take().filter(|_| self.init_verified);
        self.init_verified = false;
        self.calibrated = false;

        // Fail-closed P0-01 gate: refuse initialization without a valid board-appropriate 5744B blob.
        let _ = self.require_board_v2_calibration()?;

        let did_release = self.ensure_gpio6_released(spi_bus)?;

        let first_alive = matches!(self.probe_i2c_alive(), Ok(true));
        if !first_alive {
            self.ensure_laser_off_for_programming(Some(spi_bus))?;
            self.pulse_hw_reset(spi_bus)?;
            let second_alive = self.probe_i2c_alive()?;
            if !second_alive {
                self.hw_ready = false;
                self.calibrated = false;
                self.init_verified = false;
                return Err(OltError::Bus(format!(
                    "UX3326S 在 {} (0x{:02x}) 无有效应答 (总线浮空 0xff)",
                    self.i2c.bus_label(),
                    UX3326_I2C_ADDR
                )));
            }
        }

        self.hw_ready = true;
        let mut epoch = spi_bus.ux3326_reset_epoch();
        // A matching lower-page sentinel alone cannot authenticate pre-existing LUT pages.
        if !did_release
            && first_alive
            && previous_epoch == Some(epoch)
            && self.verify_init_block()?
        {
            self.calibrated = true;
            self.init_verified = true;
            self.brownout_alarm = false;
        } else {
            // Hard P0-02 safety interlock: never program calibration pages unless laser is OFF!
            self.ensure_laser_off_for_programming(Some(spi_bus))?;
            // On cold/uncalibrated hardware with active `fttr_ctrl`, perform a clean POR pulse
            // before uploading LUT pages if GPIO6 was already high on entry (matches `ux3326s_fttr.c`).
            if !did_release && first_alive && self.fttr_ctrl_path.is_some() {
                self.pulse_hw_reset(spi_bus)?;
                self.hw_ready = true;
                epoch = spi_bus.ux3326_reset_epoch();
            }
            self.program_and_verify_with_bus(spi_bus)?;
            self.brownout_alarm = false;
        }

        let sample = self.sample_ddm()?;
        if !self.init_verified || !self.calibrated || !self.hw_ready || sample.is_none() {
            self.init_verified = false;
            return Err(OltError::SafetyInterlock(
                "UX3326S 初始化完成后校验未通过或 DDM 标定状态无效，拒绝放行开光".to_string(),
            ));
        }
        self.verified_epoch = Some(epoch);
        self.check_reset_state(spi_bus)?;
        Ok(self.snapshot(laser_on))
    }

    /// Controlled recovery after a runtime brown-out or I2C fault: strictly verifies laser is OFF
    /// before resetting GPIO6 and re-running full fail-closed `initialize()`.
    pub fn reinitialize_after_fault(
        &mut self,
        spi_bus: &dyn Zx279201Bus,
    ) -> Result<Ux3326DiagSnapshot> {
        if spi_bus.is_laser_allowed() {
            return Err(OltError::SafetyInterlock(
                "恢复 UX3326S 前必须先关闭并锁定激光器 (laser_allowed 仍为开启)".to_string(),
            ));
        }
        self.ensure_laser_off_for_programming(Some(spi_bus))?;
        self.pulse_hw_reset(spi_bus)?;
        self.initialize(spi_bus, false)
    }

    /// Reads live DDM registers (`0x6D..=0x76` real UX3326S, or `0x2E..=0x35` legacy) and decodes
    /// temperature, Vcc, bias current, TX dBm, and RX dBm without `libm`.
    /// Rejects all-`0xFF` reads as an I2C bus/power fault.
    pub fn sample_ddm(&mut self) -> Result<Option<Ux3326DdmSample>> {
        if let Some(Ux3326CalData::Legacy1344 { ddm, .. }) = self.cal.as_ref().map(|c| &c.data) {
            let coeffs = *ddm;
            let raw_t = self.i2c.read_be16(UX3326_I2C_ADDR, REG_DDM_TEMP_HI)?;
            let raw_v = self.i2c.read_be16(UX3326_I2C_ADDR, REG_DDM_VCC_HI)?;
            let raw_b = self.i2c.read_be16(UX3326_I2C_ADDR, REG_DDM_BIAS_HI)?;
            let raw_p = self.i2c.read_be16(UX3326_I2C_ADDR, REG_DDM_TXP_HI)?;
            if raw_t == 0xffff && raw_v == 0xffff && raw_b == 0xffff && raw_p == 0xffff {
                self.hw_ready = false;
                self.calibrated = false;
                self.init_verified = false;
                self.brownout_alarm = true;
                self.last_ddm = None;
                return Err(OltError::Bus(
                    "UX3326S I2C DDM 读数全为 0xFF，疑似光模块掉电或总线故障".to_string(),
                ));
            }
            let sample = Ux3326DdmSample::decode(raw_t, raw_v, raw_b, raw_p, &coeffs);
            self.last_ddm = Some(sample);
            self.hw_ready = true;
            return Ok(Some(sample));
        }

        let mut coeff = [0u8; UX3326S_REG_CALIB_COEFF_LEN];
        let mut raw_ddm = [0u8; UX3326S_REG_DDM_LEN];
        self.i2c
            .read_block(UX3326_I2C_ADDR, UX3326S_REG_CALIB_COEFF_START, &mut coeff)?;
        self.i2c
            .read_block(UX3326_I2C_ADDR, UX3326S_REG_DDM_START, &mut raw_ddm)?;

        if coeff.iter().all(|&b| b == 0xff) || raw_ddm.iter().all(|&b| b == 0xff) {
            self.hw_ready = false;
            self.calibrated = false;
            self.init_verified = false;
            self.brownout_alarm = true;
            self.last_ddm = None;
            return Err(OltError::Bus(
                "UX3326S I2C 读数全为 0xFF，疑似光模块掉电或总线异常".to_string(),
            ));
        }

        let cal_ok = ux3326s_coeffs_are_calibrated(&coeff);
        self.calibrated = cal_ok;
        self.hw_ready = true;
        let sample = Ux3326DdmSample::decode_ddm_6d(&raw_ddm, cal_ok);
        self.last_ddm = sample;
        Ok(sample)
    }

    /// Strictly read-only runtime monitoring check for calibration integrity, brown-out / POR
    /// corruption, and all-`0xFF` bus faults.
    ///
    /// **P0-02 safety invariant:** NEVER performs any I2C write or hot re-programming!
    /// - Returns `Ok(false)` only when all monitored calibration registers match expected values.
    /// - Returns `Ok(true)` (and latches `brownout_alarm = true`, `init_verified = false`) when
    ///   calibration registers drift or wipe (caller MUST transition to safe laser-off fault state).
    /// - Returns `Err(OltError::Bus(_))` on I2C transfer failure or all-`0xFF` floating bus reads.
    pub fn check_brownout_sentinel(&mut self) -> Result<bool> {
        let Some(ref cal) = self.cal else {
            return Err(OltError::SafetyInterlock(
                "未加载 UX3326S 标定表，无法执行运行期标定完整性校验".to_string(),
            ));
        };
        match &cal.data {
            Ux3326CalData::V2Full5744(v2) => {
                let mut cur = [0u8; UX3326S_REG_CALIB_COEFF_LEN];
                if let Err(e) =
                    self.i2c
                        .read_block(UX3326_I2C_ADDR, UX3326S_REG_CALIB_COEFF_START, &mut cur)
                {
                    self.hw_ready = false;
                    self.calibrated = false;
                    self.init_verified = false;
                    self.brownout_alarm = true;
                    self.last_ddm = None;
                    return Err(e);
                }
                if cur.iter().all(|&b| b == 0xff) {
                    self.hw_ready = false;
                    self.calibrated = false;
                    self.init_verified = false;
                    self.brownout_alarm = true;
                    self.last_ddm = None;
                    return Err(OltError::Bus(
                        "UX3326S 标定寄存器读数全为 0xFF，判定光模块掉电或 I2C 总线异常"
                            .to_string(),
                    ));
                }
                let expected = v2.expected_calib_coeffs();
                if !ux3326s_coeffs_are_calibrated(&cur) || cur.as_slice() != expected {
                    self.brownout_alarm = true;
                    self.init_verified = false;
                    self.calibrated = ux3326s_coeffs_are_calibrated(&cur);
                    return Ok(true);
                }
                self.brownout_alarm = false;
                self.calibrated = true;
                Ok(false)
            }
            Ux3326CalData::Legacy1344 { init_block, .. } => {
                let exp2 = init_block[REG_SENTINEL_02 as usize];
                let exp8 = init_block[REG_LASER_APC_08 as usize];
                let s2 = self.i2c.read_reg(UX3326_I2C_ADDR, REG_SENTINEL_02).map_err(|e| {
                    self.hw_ready = false;
                    self.init_verified = false;
                    self.brownout_alarm = true;
                    e
                })?;
                let s8 = self.i2c.read_reg(UX3326_I2C_ADDR, REG_LASER_APC_08).map_err(|e| {
                    self.hw_ready = false;
                    self.init_verified = false;
                    self.brownout_alarm = true;
                    e
                })?;
                if s2 == 0xff && s8 == 0xff {
                    self.hw_ready = false;
                    self.init_verified = false;
                    self.brownout_alarm = true;
                    return Err(OltError::Bus(
                        "UX3326S 哨兵寄存器读数全为 0xFF，判定光模块掉电或 I2C 总线异常"
                            .to_string(),
                    ));
                }
                if s2 != exp2 || s8 != exp8 {
                    self.brownout_alarm = true;
                    self.init_verified = false;
                    return Ok(true);
                }
                self.brownout_alarm = false;
                Ok(false)
            }
        }
    }

    /// Periodic read-only monitor called from the OLT service loop: samples live DDM and
    /// verifies calibration integrity on every poll WITHOUT ever hot-programming I2C tables.
    pub fn poll_periodic(&mut self) -> Result<bool> {
        self.poll_seq = self.poll_seq.wrapping_add(1);
        let _ = self.sample_ddm()?;
        self.check_brownout_sentinel()
    }

    /// Strictly read-only diagnostic probe (ZERO I2C writes; never touches `0x7B..0x7E` or `0x7F`).
    pub fn probe_readonly(
        &mut self,
        spi_bus: Option<&dyn Zx279201Bus>,
        laser_on: bool,
    ) -> Ux3326DiagSnapshot {
        let mut gpio_sampled = false;
        if let Some(bus) = spi_bus {
            if let Ok(gpio) = bus.read32(top::REG_GPIO_DIR_OUT) {
                if gpio != 0xffff_ffff {
                    self.gpio6_released =
                        gpio & top::GPIO6_UX3326_MASK == top::GPIO6_UX3326_RST_N_BIT;
                    gpio_sampled = true;
                }
            }
        }
        if !gpio_sampled {
            if let Some(ref status_path) = self.fttr_status_path {
                if let Ok(st) = read_fttr_sysfs_status(status_path) {
                    if let Some(rst_n) = st.bob_reset_n {
                        self.gpio6_released = rst_n;
                        gpio_sampled = true;
                    }
                }
            }
        }

        // A passive probe can observe an intervening low too. A later matching
        // coefficient window must not resurrect the old activation proof.
        if gpio_sampled && !self.gpio6_released {
            self.invalidate_calibration();
            return self.snapshot(laser_on);
        }
        match self.probe_i2c_alive() {
            Ok(true) => {
                self.hw_ready = true;
                if self.cal.is_some() {
                    self.init_verified = self.verify_init_block().unwrap_or(false);
                    if self.init_verified {
                        self.brownout_alarm = false;
                    }
                }
                let _ = self.sample_ddm();
            }
            _ => {
                self.hw_ready = false;
                self.calibrated = false;
                self.init_verified = false;
                self.last_ddm = None;
            }
        }
        self.snapshot(laser_on)
    }

    /// Builds the structured diagnostic snapshot matching `diag` and `status["光模块"]`.
    pub fn snapshot(&self, laser_on: bool) -> Ux3326DiagSnapshot {
        let alarm_level = evaluate_alarm_level(
            self.hw_ready,
            self.brownout_alarm,
            laser_on,
            self.last_ddm.as_ref(),
        );
        Ux3326DiagSnapshot {
            model: UX3326_MODEL_NAME,
            hw_ready: self.hw_ready,
            gpio6_released: self.gpio6_released,
            init_verified: self.init_verified,
            brownout_alarm: self.brownout_alarm,
            laser_on,
            cal_loaded: self.cal.is_some(),
            tx_power_dbm: self.last_ddm.map(|d| d.tx_power_dbm),
            rx_power_dbm: self.last_ddm.map(|d| d.rx_power_dbm),
            bias_ma: self.last_ddm.map(|d| d.bias_ma),
            vcc_v: self.last_ddm.map(|d| d.vcc_v),
            temp_c: self.last_ddm.map(|d| d.temp_c),
            alarm_level,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::{InMemoryBus, LaserSafetyGuard, MockUx3326I2c};

    fn sample_v2_5744_blob() -> Vec<u8> {
        let mut lower_a2 = [0u8; UX3326S_LEN_LOWER_A2];
        for (i, b) in lower_a2.iter_mut().enumerate() {
            *b = ((i as u8).wrapping_mul(5)).wrapping_add(0x13);
        }
        // Ensure calibration coeff window 0x2C..=0x53 has distinct non-zero bytes.
        lower_a2[UX3326S_REG_CALIB_COEFF_START as usize] = 0x5a;
        lower_a2[UX3326S_REG_CALIB_COEFF_START as usize + 39] = 0xa5;

        let mut page80 = [0u8; UX3326S_LEN_PAGE80];
        for (i, b) in page80.iter_mut().enumerate() {
            *b = ((i as u8).wrapping_mul(3)).wrapping_add(0x21);
        }
        // Keep reg 0x90 (offset 0x10 inside page 0x80) latch bit 3 initially 0.
        page80[0x10] = 0x42;

        let mut p81 = [0u16; UX3326S_CNT_PAGE81];
        let mut p82 = [0u16; UX3326S_CNT_PAGE82];
        let mut p83 = [0u16; UX3326S_CNT_PAGE83];
        let mut p84 = [0u16; UX3326S_CNT_PAGE84];
        let mut p85 = [0u8; UX3326S_CNT_PAGE85];
        for i in 0..UX3326S_CNT_PAGE81 {
            p81[i] = ((i * 11 + 0x155) & 0x3ff) as u16;
            p82[i] = ((i * 7 + 0x2a1) & 0x3ff) as u16;
        }
        for i in 0..UX3326S_CNT_PAGE83 {
            p83[i] = ((i * 13 + 0x099) & 0x3ff) as u16;
            p84[i] = ((i * 17 + 0x301) & 0x3ff) as u16;
            p85[i] = ((i * 5 + 3) & 0x3f) as u8;
        }
        Ux3326Calibration::build_5744_blob(&lower_a2, &page80, &p81, &p82, &p83, &p84, &p85)
    }

    fn append_jffs2_dirent_typed(
        img: &mut Vec<u8>,
        pino: u32,
        version: u32,
        ino: u32,
        dtype: u8,
        name: &str,
    ) {
        let nm = name.as_bytes();
        let totlen = (40 + nm.len()) as u32;
        let mut node = vec![0u8; totlen as usize];
        node[0..2].copy_from_slice(&jffs2_ro::JFFS2_MAGIC_BITMASK.to_le_bytes());
        node[2..4].copy_from_slice(&jffs2_ro::JFFS2_NODETYPE_DIRENT.to_le_bytes());
        node[4..8].copy_from_slice(&totlen.to_le_bytes());
        let hdr_crc = jffs2_ro::jffs2_crc32(&node[0..8]);
        node[8..12].copy_from_slice(&hdr_crc.to_le_bytes());
        node[12..16].copy_from_slice(&pino.to_le_bytes());
        node[16..20].copy_from_slice(&version.to_le_bytes());
        node[20..24].copy_from_slice(&ino.to_le_bytes());
        node[28] = nm.len() as u8;
        node[29] = dtype;
        let node_crc = jffs2_ro::jffs2_crc32(&node[0..32]);
        node[32..36].copy_from_slice(&node_crc.to_le_bytes());
        let name_crc = jffs2_ro::jffs2_crc32(nm);
        node[36..40].copy_from_slice(&name_crc.to_le_bytes());
        node[40..].copy_from_slice(nm);
        img.extend_from_slice(&node);
        while img.len() % 4 != 0 {
            img.push(0xff);
        }
    }

    fn append_jffs2_dirent(img: &mut Vec<u8>, pino: u32, version: u32, ino: u32, name: &str) {
        append_jffs2_dirent_typed(img, pino, version, ino, jffs2_ro::JFFS2_DT_REG, name);
    }

    fn append_jffs2_inode(
        img: &mut Vec<u8>,
        ino: u32,
        version: u32,
        isize: u32,
        offset: u32,
        dsize: u32,
        compr: u8,
        payload: &[u8],
    ) {
        let totlen = (68 + payload.len()) as u32;
        let mut node = vec![0u8; totlen as usize];
        node[0..2].copy_from_slice(&jffs2_ro::JFFS2_MAGIC_BITMASK.to_le_bytes());
        node[2..4].copy_from_slice(&jffs2_ro::JFFS2_NODETYPE_INODE.to_le_bytes());
        node[4..8].copy_from_slice(&totlen.to_le_bytes());
        let hdr_crc = jffs2_ro::jffs2_crc32(&node[0..8]);
        node[8..12].copy_from_slice(&hdr_crc.to_le_bytes());
        node[12..16].copy_from_slice(&ino.to_le_bytes());
        node[16..20].copy_from_slice(&version.to_le_bytes());
        node[28..32].copy_from_slice(&isize.to_le_bytes());
        node[44..48].copy_from_slice(&offset.to_le_bytes());
        node[48..52].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        node[52..56].copy_from_slice(&dsize.to_le_bytes());
        node[56] = compr;
        let data_crc = jffs2_ro::jffs2_crc32(payload);
        node[60..64].copy_from_slice(&data_crc.to_le_bytes());
        let node_crc = jffs2_ro::jffs2_crc32(&node[0..60]);
        node[64..68].copy_from_slice(&node_crc.to_le_bytes());
        node[68..].copy_from_slice(payload);
        img.extend_from_slice(&node);
        while img.len() % 4 != 0 {
            img.push(0xff);
        }
    }

    fn encode_zlib_stored(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(0x78); // CMF: DEFLATE, 32K window
        out.push(0x01); // FLG: FCHECK valid
        let len = data.len() as u16;
        out.push(0x01); // BFINAL=1, BTYPE=00 (stored)
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(data);
        out.extend_from_slice(&jffs2_ro::adler32(data).to_be_bytes());
        out
    }

    fn sample_legacy_init_block() -> [u8; UX3326_INIT_BLOCK_LEN] {
        let mut blk = [0u8; UX3326_INIT_BLOCK_LEN];
        for (i, b) in blk.iter_mut().enumerate() {
            *b = ((i as u8).wrapping_mul(7)).wrapping_add(0x11);
        }
        blk[0x00] = 0x10;
        blk[REG_SENTINEL_02 as usize] = 0x4c;
        blk[REG_LASER_APC_08 as usize] = 0xa5;
        blk
    }

    #[test]
    fn ieee_crc32_and_5744b_blob_validation_and_bit_packing() {
        // IEEE 802.3 standard test vector ("123456789" -> 0xcbf43926)
        assert_eq!(crc32_le(b"123456789"), 0xcbf4_3926);

        let mut blob = sample_v2_5744_blob();
        assert_eq!(blob.len(), UX3326S_CAL_SIZE);

        let cal = Ux3326Calibration::parse_bytes(&blob).unwrap();
        assert!(cal.is_v2_5744());
        let v2 = cal.v2().unwrap();
        assert_eq!(v2.page81.len(), 105);
        assert_eq!(v2.page82.len(), 105);
        assert_eq!(v2.page83.len(), 53);
        assert_eq!(v2.page84.len(), 53);
        assert_eq!(v2.page85.len(), 32);
        assert_eq!(v2.page83[52] & 0x0f, 0);
        assert_eq!(v2.page84[52] & 0x0f, 0);
        assert_eq!(v2.page85[31] & 0x0f, 0);

        // Unpack all 84 10-bit entries from page81 and verify bit-exact round-trip
        for i in 0..UX3326S_CNT_PAGE81 {
            let mut got = 0u32;
            for b in 0..10 {
                let bp = i * 10 + b;
                let bit = (v2.page81[bp / 8] >> (7 - (bp % 8))) & 1;
                got = (got << 1) | (bit as u32);
            }
            assert_eq!(got, ((i * 11 + 0x155) & 0x3ff) as u32);
        }

        // Unpack all 42 6-bit entries from page85 and verify bit-exact round-trip
        for i in 0..UX3326S_CNT_PAGE85 {
            let mut got = 0u32;
            for b in 0..6 {
                let bp = i * 6 + b;
                let bit = (v2.page85[bp / 8] >> (7 - (bp % 8))) & 1;
                got = (got << 1) | (bit as u32);
            }
            assert_eq!(got, ((i * 5 + 3) & 0x3f) as u32);
        }

        // Tamper 1 byte -> IEEE CRC32 LE MUST reject!
        blob[UX3326S_OFF_PAGE81 + 7] ^= 0x01;
        assert!(Ux3326Calibration::parse_5744(&blob).is_err());

        // Truncated size -> rejected!
        assert!(Ux3326Calibration::parse_bytes(&blob[..1000]).is_err());
    }

    #[test]
    fn parameter_tags_mtd_jffs2_readonly_extraction() {
        let blob = sample_v2_5744_blob();
        let expected_cal = Ux3326Calibration::parse_5744(&blob).unwrap();

        // Build a synthetic JFFS2 `parameter tags` MTD image containing:
        // - junk leading erased bytes (0xff)
        // - an unrelated file + an older version of bob_ux3326s.bin (overridden by newer version)
        // - two fragments for the active bob_ux3326s.bin: frag 1 COMPR_NONE (0..4096),
        //   frag 2 COMPR_ZLIB stored block (4096..5744)!
        let mut img = vec![0xffu8; 64];
        append_jffs2_dirent(&mut img, 1, 1, 10, "paramtag");
        append_jffs2_inode(&mut img, 10, 1, 8, 0, 8, jffs2_ro::JFFS2_COMPR_NONE, b"TAGH0201");

        // Old version dirent -> ino 20 (corrupt data)
        append_jffs2_dirent(&mut img, 1, 2, 20, "bob_ux3326s.bin");
        append_jffs2_inode(&mut img, 20, 1, 16, 0, 16, jffs2_ro::JFFS2_COMPR_NONE, &[0xaa; 16]);

        // Active version dirent -> ino 21 (split across NONE + ZLIB fragments)
        append_jffs2_dirent(&mut img, 1, 3, 21, "bob_ux3326s.bin");
        append_jffs2_inode(
            &mut img,
            21,
            1,
            UX3326S_CAL_SIZE as u32,
            0,
            4096,
            jffs2_ro::JFFS2_COMPR_NONE,
            &blob[..4096],
        );
        let z_tail = encode_zlib_stored(&blob[4096..]);
        append_jffs2_inode(
            &mut img,
            21,
            2,
            UX3326S_CAL_SIZE as u32,
            4096,
            (UX3326S_CAL_SIZE - 4096) as u32,
            jffs2_ro::JFFS2_COMPR_ZLIB,
            &z_tail,
        );

        let dir = std::env::temp_dir().join(format!(
            "zwrt_olt_mtd_extract_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let proc_mtd = dir.join("proc_mtd");
        fs::write(
            &proc_mtd,
            "dev:    size   erasesize  name\n\
             mtd0: 00300000 00040000 \"u-boot\"\n\
             mtd3: 00400000 00040000 \"parameter tags\"\n\
             mtd4: 00400000 00040000 \"wlan\"\n",
        )
        .unwrap();
        fs::write(dir.join("mtd3"), &img).unwrap();

        let extracted = Ux3326Calibration::load_from_mtd_proc_in(&proc_mtd, &dir)
            .expect("must extract 5744B bob_ux3326s.bin from synthetic parameter tags MTD");
        assert_eq!(extracted.crc32, expected_cal.crc32);
        assert_eq!(extracted.v2(), expected_cal.v2());
        assert_eq!(
            extracted.source_path.as_deref().and_then(|p| p.to_str()),
            Some("mtd3:parameter tags:/bob_ux3326s.bin")
        );

        let copy = dir.join("bob_ux3326s.bin");
        let resolve = |explicit: Option<&Path>| {
            Ux3326Calibration::resolve_active_in(
                &proc_mtd,
                &dir,
                explicit,
                std::iter::once(copy.as_path()),
            )
        };
        assert_eq!(resolve(None).unwrap(), extracted);
        assert!(resolve(Some(&copy)).is_err());
        fs::write(&copy, &blob).unwrap();
        let explicit = resolve(Some(&copy)).unwrap();
        assert_eq!(explicit, extracted);
        let xcvr = Ux3326Transceiver::new(Arc::new(MockUx3326I2c::new()), Some(explicit));
        assert!(xcvr.require_board_v2_calibration().is_ok());

        // A different unit can have a perfectly valid CRC and the same lower-page sentinel.
        let mut other = blob.clone();
        other[UX3326S_OFF_PAGE81 + 1] ^= 1;
        let crc = crc32_le(&other[..UX3326S_CAL_PAYLOAD_SIZE]);
        other[UX3326S_CAL_PAYLOAD_SIZE..].copy_from_slice(&crc.to_le_bytes());
        fs::write(&copy, &other).unwrap();
        let passive = Ux3326Calibration::load_file(&copy).unwrap();
        let xcvr = Ux3326Transceiver::new(Arc::new(MockUx3326I2c::new()), Some(passive));
        assert!(xcvr.require_board_v2_calibration().is_err());
        assert!(resolve(None).is_err());
        assert!(resolve(Some(&copy)).is_err());
        fs::write(&copy, &blob).unwrap();
        fs::remove_file(dir.join("mtd3")).unwrap();
        assert!(resolve(Some(&copy)).is_err(), "advertised MTD must be readable");
        fs::remove_file(&proc_mtd).unwrap();
        assert!(resolve(None).is_err(), "no implicit unbound file on MTD-less boards");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn explicit_calibration_requires_local_factory_metadata() {
        let dir = std::env::temp_dir().join(format!("zwrt_olt_no_mtd_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let copy = dir.join("bob_ux3326s.bin");
        let proc_mtd = dir.join("proc_mtd");
        fs::write(&copy, sample_v2_5744_blob()).unwrap();
        assert!(Ux3326Calibration::load_file(&copy).is_ok());
        let resolve = || {
            Ux3326Calibration::resolve_active_in(&proc_mtd, &dir, Some(&copy), std::iter::empty())
        };
        assert!(matches!(resolve(), Err(OltError::SafetyInterlock(_))));
        fs::write(&proc_mtd, "dev: size erasesize name\n").unwrap();
        assert!(matches!(resolve(), Err(OltError::SafetyInterlock(_))));
        fs::write(&proc_mtd, [0xff]).unwrap();
        assert!(resolve().is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    #[ignore = "requires a local read-only ZWRT_OLT_FACTORY_MTD image"]
    fn real_factory_mtd_extracts_and_verifies_500_bytes() {
        let path = std::env::var_os("ZWRT_OLT_FACTORY_MTD").unwrap();
        let image = fs::read(path).unwrap();
        assert_eq!(image.len(), 2 * 1024 * 1024);
        let factory = Ux3326Calibration::load_from_mtd_bytes(&image, "mtd3").unwrap();
        let spi = Arc::new(InMemoryBus::new_zx279201());
        let i2c = Arc::new(MockUx3326I2c::with_gpio6_bus(spi.clone()));
        let mut xcvr = Ux3326Transceiver::new(i2c, Some(factory)).with_sleep_enabled(false);
        assert!(xcvr.initialize(spi.as_ref(), false).unwrap().init_verified);
        assert_eq!(xcvr.bytes_written(), 500);
        assert_eq!(xcvr.pages_verified(), 7);
    }

    #[test]
    fn pure_rust_log10_and_real_ddm_6d_decoding() {
        assert_eq!(raw01uw_to_dbm(0), -40.0);
        assert!((raw01uw_to_dbm(1) - (-40.0)).abs() < 1e-9);
        assert!((raw01uw_to_dbm(100) - (-20.0)).abs() < 1e-9);
        assert!((raw01uw_to_dbm(10_000) - 0.0).abs() < 1e-9);
        assert!((raw01uw_to_dbm(20_000) - 3.0102999566).abs() < 1e-6);

        // Live POR readback from G100S-17N3 i2c-1 0x60 0x6D..0x76 (uncalibrated -> MUST be None!)
        let por_raw: [u8; 10] = [0x47, 0xc0, 0x89, 0x40, 0x00, 0x40, 0x00, 0x08, 0x02, 0x00];
        assert!(Ux3326DdmSample::decode_ddm_6d(&por_raw, false).is_none());

        // Exact test vector from ux3326s_fttr.c:
        // +40.50 C, 3.3000 V, 12.50 mA, +3.01 dBm (2.0 mW), -20.00 dBm (0.01 mW)
        let cal_raw: [u8; 10] = [0x28, 0x80, 0x80, 0xe8, 0x18, 0x6a, 0x4e, 0x20, 0x00, 0x64];
        let s = Ux3326DdmSample::decode_ddm_6d(&cal_raw, true).unwrap();
        assert!((s.temp_c - 40.50).abs() < 0.01, "temp={}", s.temp_c);
        assert!((s.vcc_v - 3.3000).abs() < 0.0005, "vcc={}", s.vcc_v);
        assert!((s.bias_ma - 12.50).abs() < 0.01, "bias={}", s.bias_ma);
        assert!((s.tx_power_dbm - 3.0103).abs() < 0.01, "tx={}", s.tx_power_dbm);
        assert!((s.rx_power_dbm - (-20.00)).abs() < 0.01, "rx={}", s.rx_power_dbm);
        assert_eq!(
            evaluate_alarm_level(true, false, true, Some(&s)),
            Ux3326AlarmLevel::Normal
        );

        // Negative temperature (-10.00 C = 0xF600) & zero TX power (-40.00 dBm floor)
        let neg_raw: [u8; 10] = [0xf6, 0x00, 0x80, 0xe8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let s_neg = Ux3326DdmSample::decode_ddm_6d(&neg_raw, true).unwrap();
        assert!((s_neg.temp_c - (-10.0)).abs() < 0.01);
        assert_eq!(s_neg.tx_power_dbm, -40.0);
        assert_eq!(s_neg.rx_power_dbm, -40.0);
    }

    #[test]
    fn unlock_page81_to_page85_write_verify_latch_and_brownout_heal() {
        let spi = Arc::new(InMemoryBus::new_zx279201());
        let i2c = Arc::new(MockUx3326I2c::with_gpio6_bus(spi.clone()));
        let blob = sample_v2_5744_blob();
        let cal = Ux3326Calibration::parse_5744(&blob).unwrap();
        let v2 = cal.v2().unwrap().clone();

        // Seed live SFF-8472 DDM at 0x6D..=0x76 (+40.50 C, 3.30 V, 12.50 mA, +3.01 dBm, -20.00 dBm)
        i2c.seed_ddm_6d([0x28, 0x80, 0x80, 0xe8, 0x18, 0x6a, 0x4e, 0x20, 0x00, 0x64]);

        // Cold boot: GPIO6 BIT6 is LOW -> transceiver unreachable until released
        assert_eq!(spi.peek_reg(top::REG_GPIO_DIR_OUT) & top::GPIO6_UX3326_RST_N_BIT, 0);

        {
            let _guard = LaserSafetyGuard::arm(spi.clone(), 0, None, None).unwrap();
            let mut xcvr = Ux3326Transceiver::new(i2c.clone(), Some(cal.clone()))
                .with_sleep_enabled(false);

            let snap = xcvr.initialize(spi.as_ref(), true).unwrap();
            assert!(snap.hw_ready);
            assert!(snap.gpio6_released);
            assert!(snap.init_verified);
            assert!(!snap.brownout_alarm);
            assert!(snap.cal_loaded);
            assert_eq!(snap.alarm_level, Ux3326AlarmLevel::Normal);
            assert!((snap.tx_power_dbm.unwrap() - 3.0103).abs() < 0.01);
            assert!((snap.rx_power_dbm.unwrap() - (-20.00)).abs() < 0.01);
            assert!((snap.bias_ma.unwrap() - 12.50).abs() < 0.01);
            assert!((snap.vcc_v.unwrap() - 3.30).abs() < 0.001);
            assert!((snap.temp_c.unwrap() - 40.50).abs() < 0.01);

            // Verify unlock sequence, all 7 pages (500 bytes), and commit latch pulse!
            assert!(i2c.is_unlocked());
            assert_eq!(xcvr.bytes_written(), UX3326S_TOTAL_CALIB_BYTES as u32);
            assert_eq!(xcvr.pages_verified(), 7);
            assert_eq!(i2c.latch_pulse_count(), 1);
            for (i, &b) in v2.page81.iter().enumerate() {
                assert_eq!(i2c.peek_page_reg(0x81, 0x80 + i as u8), b);
            }
            for (i, &b) in v2.page82.iter().enumerate() {
                assert_eq!(i2c.peek_page_reg(0x82, 0x80 + i as u8), b);
            }
            for (i, &b) in v2.page83.iter().enumerate() {
                assert_eq!(i2c.peek_page_reg(0x83, 0x80 + i as u8), b);
            }
            for (i, &b) in v2.page84.iter().enumerate() {
                assert_eq!(i2c.peek_page_reg(0x84, 0x80 + i as u8), b);
            }
            for (i, &b) in v2.page85.iter().enumerate() {
                assert_eq!(i2c.peek_page_reg(0x85, 0x80 + i as u8), b);
            }
            for (i, &b) in v2.page80.iter().enumerate() {
                assert_eq!(i2c.peek_page_reg(0x80, 0x80 + i as u8), b);
            }
            for (i, &b) in v2.lower_a2.iter().enumerate() {
                assert_eq!(i2c.peek_reg(i as u8), b);
            }

            // Second warm init while already calibrated MUST skip re-writing!
            i2c.clear_write_log();
            let snap2 = xcvr.initialize(spi.as_ref(), true).unwrap();
            assert!(snap2.init_verified);
            assert!(i2c.write_log().is_empty());

            // GPIO can pulse while the I2C bus is idle. Even intact mock RAM is no proof
            // that this calibration belongs to the current power cycle.
            spi.write32(top::REG_GPIO_DIR_OUT, 0).unwrap();
            spi.write32(top::REG_GPIO_DIR_OUT, top::GPIO6_UX3326_RST_N_BIT).unwrap();
            assert!(xcvr.verify_for_transmit(spi.as_ref()).is_err());
            assert!(!xcvr.is_init_verified());
            assert!(i2c.write_log().is_empty());
            xcvr.initialize(spi.as_ref(), false).unwrap();
            assert_eq!(i2c.latch_pulse_count(), 2);
            xcvr.verify_for_transmit(spi.as_ref()).unwrap();

            // Readback mismatch injected on Page 0x83 reg 0x85 -> MUST fail verification!
            i2c.inject_stuck_page_reg(0x83, 0x85, 0x00);
            assert!(xcvr.program_and_verify_init_block().is_err());
            assert!(!xcvr.is_init_verified());
            i2c.clear_stuck_page_reg(0x83, 0x85);
            xcvr.program_and_verify_init_block().unwrap();
            assert!(xcvr.is_init_verified());

            // Brown-out POR wipe -> strictly read-only sentinel detects WITHOUT hot-writing I2C!
            i2c.inject_full_por_wipe();
            i2c.clear_write_log();
            assert!(xcvr.check_brownout_sentinel().unwrap());
            assert!(
                i2c.write_log().is_empty(),
                "monitoring sentinel must NEVER hot-write I2C calibration tables"
            );
            assert!(xcvr.has_brownout_alarm());
            assert!(!xcvr.is_init_verified());
            assert_eq!(xcvr.snapshot(true).alarm_level, Ux3326AlarmLevel::Alarm);

            // Controlled recovery while laser is confirmed OFF restores verified calibration cleanly
            let rec_snap = xcvr.reinitialize_after_fault(spi.as_ref()).unwrap();
            assert!(rec_snap.init_verified);
            assert!(xcvr.is_init_verified());
            assert!(!xcvr.check_brownout_sentinel().unwrap());
            assert!(!xcvr.has_brownout_alarm());
        }

        // Guard dropped -> GPIO6 BIT6 pulled LOW!
        assert_eq!(spi.peek_reg(top::REG_GPIO_DIR_OUT) & top::GPIO6_UX3326_RST_N_BIT, 0);
    }

    #[test]
    fn bad_chip_id_and_missing_cal_safe_degradation() {
        let spi = Arc::new(InMemoryBus::new_zx279201());
        let i2c = Arc::new(MockUx3326I2c::with_gpio6_bus(spi.clone()));
        let blob = sample_v2_5744_blob();
        let cal = Ux3326Calibration::parse_5744(&blob).unwrap();

        // Wrong Page 0x80 chip ID -> unlock_and_verify MUST reject!
        i2c.seed_chip_id(*b"BADCHIP");
        let mut xcvr_bad = Ux3326Transceiver::new(i2c.clone(), Some(cal)).with_sleep_enabled(false);
        assert!(xcvr_bad.initialize(spi.as_ref(), false).is_err());
        assert!(!xcvr_bad.is_init_verified());

        // P0-01: Active initialize() with missing calibration MUST FAIL CLOSED (never return Ok with init_verified=false)!
        i2c.seed_chip_id(*UX3326S_CHIP_ID_MAGIC);
        i2c.seed_ddm_6d([0x47, 0xc0, 0x89, 0x40, 0x00, 0x40, 0x00, 0x08, 0x02, 0x00]);
        let mut xcvr_nocal = Ux3326Transceiver::new(i2c.clone(), None).with_sleep_enabled(false);
        assert!(matches!(
            xcvr_nocal.initialize(spi.as_ref(), false),
            Err(OltError::SafetyInterlock(_))
        ));
        assert!(!xcvr_nocal.is_init_verified());

        // Passive read-only probe with GPIO6 high and missing calibration still degrades cleanly
        spi.write32(top::REG_GPIO_DIR_OUT, top::GPIO6_UX3326_RST_N_BIT)
            .unwrap();
        let snap = xcvr_nocal.probe_readonly(Some(spi.as_ref()), false);
        assert!(snap.hw_ready);
        assert!(!snap.cal_loaded);
        assert!(!snap.init_verified);
        assert!(snap.tx_power_dbm.is_none());
        assert_eq!(snap.alarm_level, Ux3326AlarmLevel::Unknown);
    }

    #[test]
    fn p0_01_and_p0_02_reject_invalid_cal_all_ff_and_forbid_hot_programming() {
        let spi = Arc::new(InMemoryBus::new_zx279201());
        let i2c = Arc::new(MockUx3326I2c::with_gpio6_bus(spi.clone()));
        i2c.seed_ddm_6d([0x28, 0x80, 0x80, 0xe8, 0x18, 0x6a, 0x4e, 0x20, 0x00, 0x64]);

        // 1. Legacy 1344B calibration is not board-appropriate for UX3326S active init -> reject!
        let legacy_blob = Ux3326Calibration::build_blob(
            &sample_legacy_init_block(),
            &Ux3326DdmCoeffs::default(),
            true,
        );
        let legacy_cal = Ux3326Calibration::parse_bytes(&legacy_blob).unwrap();
        let mut xcvr_legacy =
            Ux3326Transceiver::new(i2c.clone(), Some(legacy_cal)).with_sleep_enabled(false);
        assert!(matches!(
            xcvr_legacy.initialize(spi.as_ref(), false),
            Err(OltError::SafetyInterlock(_))
        ));

        // 2. All-zero calibration coeffs (even with valid CRC32) -> reject!
        let zero_blob = Ux3326Calibration::build_5744_blob(
            &[0u8; UX3326S_LEN_LOWER_A2],
            &[0x11u8; UX3326S_LEN_PAGE80],
            &[1u16; UX3326S_CNT_PAGE81],
            &[1u16; UX3326S_CNT_PAGE82],
            &[1u16; UX3326S_CNT_PAGE83],
            &[1u16; UX3326S_CNT_PAGE84],
            &[1u8; UX3326S_CNT_PAGE85],
        );
        let zero_cal = Ux3326Calibration::parse_5744(&zero_blob).unwrap();
        let mut xcvr_zero =
            Ux3326Transceiver::new(i2c.clone(), Some(zero_cal)).with_sleep_enabled(false);
        assert!(matches!(
            xcvr_zero.initialize(spi.as_ref(), false),
            Err(OltError::SafetyInterlock(_))
        ));

        // 3. Valid V2 init, then inject all-0xFF I2C fault -> MUST return Bus error (NOT Ok(false)) and ZERO writes!
        let cal = Ux3326Calibration::parse_5744(&sample_v2_5744_blob()).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "zwrt_olt_ux3326_p02_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let status_path = dir.join("fttr_status");
        fs::write(
            &status_path,
            "ready=1 pon_abs=0 bob_reset_n=0 tx_disable=1 fttr_ctrl_en=1 pon_configured=1 compat_active=1 laser_allowed=0\n",
        )
        .unwrap();

        let mut xcvr = Ux3326Transceiver::new(i2c.clone(), Some(cal))
            .with_sleep_enabled(false)
            .with_fttr_sysfs(None, Some(status_path.clone()));
        xcvr.initialize(spi.as_ref(), false).unwrap();

        for reg in UX3326S_REG_CALIB_COEFF_START
            ..(UX3326S_REG_CALIB_COEFF_START + UX3326S_REG_CALIB_COEFF_LEN as u8)
        {
            i2c.inject_stuck_reg(reg, 0xff);
        }
        i2c.clear_write_log();
        assert!(matches!(xcvr.check_brownout_sentinel(), Err(OltError::Bus(_))));
        assert!(matches!(xcvr.sample_ddm(), Err(OltError::Bus(_))));
        assert!(matches!(xcvr.poll_periodic(), Err(OltError::Bus(_))));
        assert!(i2c.write_log().is_empty());
        assert!(xcvr.has_brownout_alarm());
        assert!(!xcvr.is_init_verified());
        for reg in UX3326S_REG_CALIB_COEFF_START
            ..(UX3326S_REG_CALIB_COEFF_START + UX3326S_REG_CALIB_COEFF_LEN as u8)
        {
            i2c.clear_stuck_reg(reg);
        }

        // 4. Laser active in fttr_status or SPI -> programming / reinitialize MUST be blocked with ZERO writes!
        fs::write(
            &status_path,
            "ready=1 pon_abs=0 bob_reset_n=1 tx_disable=0 fttr_ctrl_en=1 pon_configured=1 compat_active=1 laser_allowed=1\n",
        )
        .unwrap();
        spi.set_laser_allowed(true);
        spi.write32(
            crate::regs::gpon::GDTX_TX_CFG,
            crate::regs::gpon::GDTX_TX_CFG_BASE | crate::regs::gpon::GDTX_TX_CFG_TXEN,
        )
        .unwrap();
        i2c.clear_write_log();
        assert!(matches!(
            xcvr.program_and_verify_init_block(),
            Err(OltError::SafetyInterlock(_))
        ));
        assert!(matches!(
            xcvr.program_and_verify_with_bus(spi.as_ref()),
            Err(OltError::SafetyInterlock(_))
        ));
        assert!(matches!(
            xcvr.reinitialize_after_fault(spi.as_ref()),
            Err(OltError::SafetyInterlock(_))
        ));
        assert!(i2c.write_log().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn p1_jffs2_parent_path_truncation_history_and_partial_read_rejection() {
        let blob = sample_v2_5744_blob();
        let decoy_blob = {
            let mut d = blob.clone();
            d[UX3326S_OFF_LOWER_A2] ^= 0xff;
            let crc = crc32_le(&d[..UX3326S_CAL_PAYLOAD_SIZE]);
            d[UX3326S_CAL_PAYLOAD_SIZE..UX3326S_CAL_SIZE].copy_from_slice(&crc.to_le_bytes());
            d
        };

        // 1. Parent directory identity: `/other/bob_ux3326s.bin` with higher dirent version must NEVER match root `/bob_ux3326s.bin`!
        let mut img_decoy_only = vec![0xffu8; 32];
        append_jffs2_dirent_typed(
            &mut img_decoy_only,
            1,
            1,
            50,
            jffs2_ro::JFFS2_DT_DIR,
            "other",
        );
        append_jffs2_dirent(&mut img_decoy_only, 50, 99, 51, "bob_ux3326s.bin");
        append_jffs2_inode(
            &mut img_decoy_only,
            51,
            1,
            UX3326S_CAL_SIZE as u32,
            0,
            UX3326S_CAL_SIZE as u32,
            jffs2_ro::JFFS2_COMPR_NONE,
            &decoy_blob,
        );
        assert!(jffs2_ro::extract_jffs2_file(&img_decoy_only, "bob_ux3326s.bin").is_none());
        assert!(Ux3326Calibration::load_from_mtd_bytes(&img_decoy_only, "mtd3").is_err());

        // Adding root `/bob_ux3326s.bin` with lower version (ver=2 < 99) extracts the REAL root file!
        let mut img_both = img_decoy_only.clone();
        append_jffs2_dirent(&mut img_both, 1, 2, 60, "bob_ux3326s.bin");
        append_jffs2_inode(
            &mut img_both,
            60,
            1,
            UX3326S_CAL_SIZE as u32,
            0,
            UX3326S_CAL_SIZE as u32,
            jffs2_ro::JFFS2_COMPR_NONE,
            &blob,
        );
        let got_root = jffs2_ro::extract_jffs2_file(&img_both, "bob_ux3326s.bin").unwrap();
        assert_eq!(got_root, blob);

        // Unlinking root `/bob_ux3326s.bin` (ver=3, ino=0) removes it cleanly
        let mut img_unlinked = img_both.clone();
        append_jffs2_dirent(&mut img_unlinked, 1, 3, 0, "bob_ux3326s.bin");
        assert!(jffs2_ro::extract_jffs2_file(&img_unlinked, "bob_ux3326s.bin").is_none());

        // Nested allowed path `/bob/bob_ux3326s.bin` resolves through parent directory `bob`
        let mut img_nested = vec![0xffu8; 16];
        append_jffs2_dirent_typed(&mut img_nested, 1, 1, 70, jffs2_ro::JFFS2_DT_DIR, "bob");
        append_jffs2_dirent(&mut img_nested, 70, 2, 71, "bob_ux3326s.bin");
        append_jffs2_inode(
            &mut img_nested,
            71,
            1,
            UX3326S_CAL_SIZE as u32,
            0,
            UX3326S_CAL_SIZE as u32,
            jffs2_ro::JFFS2_COMPR_NONE,
            &blob,
        );
        let nested_cal = Ux3326Calibration::load_from_mtd_bytes(&img_nested, "mtd3").unwrap();
        assert_eq!(
            nested_cal.source_path.as_deref().and_then(|p| p.to_str()),
            Some("mtd3:/bob/bob_ux3326s.bin")
        );

        // 2. Truncation history: newer truncation node (dsize=0, isize=1024) must NOT be overridden by older 5744B frag!
        let mut img_trunc = vec![0xffu8; 16];
        append_jffs2_dirent(&mut img_trunc, 1, 1, 80, "bob_ux3326s.bin");
        append_jffs2_inode(
            &mut img_trunc,
            80,
            1,
            UX3326S_CAL_SIZE as u32,
            0,
            UX3326S_CAL_SIZE as u32,
            jffs2_ro::JFFS2_COMPR_NONE,
            &blob,
        );
        append_jffs2_inode(&mut img_trunc, 80, 2, 1024, 0, 0, jffs2_ro::JFFS2_COMPR_NONE, &[]);
        let trunc_bytes = jffs2_ro::extract_jffs2_file(&img_trunc, "bob_ux3326s.bin").unwrap();
        assert_eq!(trunc_bytes.len(), 1024);
        assert!(Ux3326Calibration::load_from_mtd_bytes(&img_trunc, "mtd3").is_err());

        // Truncate to 0 then sparse-extend tail: older v1 bytes in 0..4096 MUST stay zeroed!
        let mut img_sparse = vec![0xffu8; 16];
        append_jffs2_dirent(&mut img_sparse, 1, 1, 81, "bob_ux3326s.bin");
        append_jffs2_inode(
            &mut img_sparse,
            81,
            1,
            UX3326S_CAL_SIZE as u32,
            0,
            UX3326S_CAL_SIZE as u32,
            jffs2_ro::JFFS2_COMPR_NONE,
            &[0xaa; UX3326S_CAL_SIZE],
        );
        append_jffs2_inode(&mut img_sparse, 81, 2, 0, 0, 0, jffs2_ro::JFFS2_COMPR_NONE, &[]);
        append_jffs2_inode(
            &mut img_sparse,
            81,
            3,
            UX3326S_CAL_SIZE as u32,
            4096,
            (UX3326S_CAL_SIZE - 4096) as u32,
            jffs2_ro::JFFS2_COMPR_NONE,
            &[0xbb; UX3326S_CAL_SIZE - 4096],
        );
        let sparse_bytes = jffs2_ro::extract_jffs2_file(&img_sparse, "bob_ux3326s.bin").unwrap();
        assert_eq!(sparse_bytes.len(), UX3326S_CAL_SIZE);
        assert!(sparse_bytes[..4096].iter().all(|&b| b == 0));
        assert!(sparse_bytes[4096..].iter().all(|&b| b == 0xbb));

        // 3. Partial storage read after I/O error or exceeding scan cap MUST be rejected!
        struct FailingReader {
            emitted: bool,
        }
        impl Read for FailingReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if !self.emitted {
                    self.emitted = true;
                    let n = buf.len().min(128);
                    buf[..n].fill(0x5a);
                    Ok(n)
                } else {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::Other,
                        "simulated NAND ECC I/O error",
                    ))
                }
            }
        }
        assert!(read_all_bounded(FailingReader { emitted: false }, 4096).is_err());

        // Truncation at max_bytes when more data exists must also fail!
        let oversized = vec![0x11u8; 1025];
        assert!(read_all_bounded(&oversized[..], 1024).is_err());
        assert_eq!(read_all_bounded(&oversized[..1024], 1024).unwrap().len(), 1024);
    }

    #[test]
    fn legacy_1344b_blob_compatibility_preserved() {
        let coeffs = Ux3326DdmCoeffs::default();
        let init = sample_legacy_init_block();
        let mut blob = Ux3326Calibration::build_blob(&init, &coeffs, true);
        let parsed = Ux3326Calibration::parse_bytes(&blob).unwrap();
        assert!(!parsed.is_v2_5744());

        let sample = Ux3326DdmSample::decode(22_588, 35_804, 7_433, 1_015, &coeffs);
        assert!((sample.temp_c - 55.0).abs() < 0.1);
        assert!((sample.vcc_v - 3.30).abs() < 0.01);
        assert!((sample.bias_ma - 19.0).abs() < 0.1);
        assert!((sample.tx_power_dbm - (-2.46)).abs() < 0.05);

        blob[0x4e0] ^= 0x01;
        assert!(Ux3326Calibration::parse_bytes(&blob).is_err());
    }
}
