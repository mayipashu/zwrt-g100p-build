// SPDX-License-Identifier: GPL-2.0-only
//! Pure-domain SR1010 firmware slot binary format, CRC32, header/package validation,
//! and JSON/text formatting (zero OS I/O).

use std::fmt::Write as _;

pub const VER_HDR_SIZE: usize = 0x200;
pub const UBOOT_SIZE: usize = 0x180000;
pub const OUTER_HDR_SIZE: usize = 0x14;
pub const MAX_ERASE_SIZE: usize = 0x40000;
pub const KERNEL_MAGIC_SIZE: usize = 32;

pub const H_VERSION: usize = 0x10;
pub const H_FW_SIZE: usize = 0x30;
pub const H_KERNEL_SIZE: usize = 0x34;
pub const H_KERNEL_FILEOFS: usize = 0x38;
pub const H_KERNEL_CRC: usize = 0x3c;
pub const H_FS_SIZE: usize = 0x40;
pub const H_FS_FILEOFS: usize = 0x44;
pub const H_FS_CRC: usize = 0x48;
pub const H_PRODUCT: usize = 0x6c;
pub const H_UBOOT_CRC: usize = 0x98;
pub const H_CRC: usize = 0xa4;
pub const H_BUILD: usize = 0xa8;
pub const H_INNER_MAGIC: usize = 0xf4;
pub const H_SLOT_START: usize = 0x1f0;
pub const H_SERIAL: usize = 0x1f4;
pub const H_NEW: usize = 0x1f8;
pub const H_CRC2: usize = 0x1fc;

pub const PRODUCT: &str = "ZXSLC SR1010";

pub const OUTER_MAGIC: [u8; 16] = [
    0x99, 0x99, 0x99, 0x99, 0x44, 0x44, 0x44, 0x44,
    0x55, 0x55, 0x55, 0x55, 0xaa, 0xaa, 0xaa, 0xaa,
];

pub const INNER_MAGIC: [u8; 16] = [
    0x33, 0x33, 0x33, 0x33, 0x66, 0x66, 0x66, 0x66,
    0x99, 0x99, 0x99, 0x99, 0xcc, 0xcc, 0xcc, 0xcc,
];

/// The two firmware slots, by absolute offset in the whole flash.
pub const SLOT_START: [u32; 2] = [0x600000, 0x2f00000];

const fn build_crc_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0u32;
    while i < 256 {
        let mut c = i;
        let mut k = 0;
        while k < 8 {
            c = if (c & 1) != 0 {
                0xedb8_8320u32 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i as usize] = c;
        i += 1;
    }
    table
}

static CRC_TABLE: [u32; 256] = build_crc_table();

/// Running CRC32 update (IEEE 802.3): start from `0xffff_ffff` and XOR with `0xffff_ffff` at end.
#[inline]
pub fn crc32_update(mut c: u32, buf: &[u8]) -> u32 {
    for &b in buf {
        c = CRC_TABLE[((c ^ (b as u32)) & 0xff) as usize] ^ (c >> 8);
    }
    c
}

#[inline]
pub fn crc32(buf: &[u8]) -> u32 {
    crc32_update(0xffff_ffffu32, buf) ^ 0xffff_ffffu32
}

#[inline]
pub fn rd32(p: &[u8], ofs: usize) -> u32 {
    u32::from_le_bytes([p[ofs], p[ofs + 1], p[ofs + 2], p[ofs + 3]])
}

#[inline]
pub fn wr32(p: &mut [u8], ofs: usize, v: u32) {
    let b = v.to_le_bytes();
    p[ofs..ofs + 4].copy_from_slice(&b);
}

#[inline]
pub fn slot_index(offset: i64) -> i32 {
    if offset == SLOT_START[0] as i64 {
        0
    } else if offset == SLOT_START[1] as i64 {
        1
    } else {
        -1
    }
}

/// Format an integer matching C's `%#x` / `%#lx` (0 prints as `"0"`, non-zero as `"0x..."`).
pub fn fmt_c_hex(v: u64) -> String {
    if v == 0 {
        "0".to_string()
    } else {
        format!("{v:#x}")
    }
}

/// Parse `/dev/mtdN` or `mtdN` into an MTD index `0..=255`, or `None` if non-standard.
pub fn parse_mtd_index(dev: &str) -> Option<i32> {
    let base = match dev.rsplit_once('/') {
        Some((_, b)) => b,
        None => dev,
    };
    let rest = base.strip_prefix("mtd")?;
    let first = rest.as_bytes().first()?;
    if !first.is_ascii_digit() {
        return None;
    }
    if !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let idx: i64 = rest.parse().ok()?;
    if (0..=255).contains(&idx) {
        Some(idx as i32)
    } else {
        None
    }
}

/// Parse a C `strtol(..., NULL, 0)` / `fscanf(..., "%li")` style integer from sysfs text.
pub fn parse_c_long(text: &str) -> Option<i64> {
    let s = text.trim_start();
    if s.is_empty() {
        return None;
    }
    let (neg, rest) = if let Some(r) = s.strip_prefix('-') {
        (true, r)
    } else if let Some(r) = s.strip_prefix('+') {
        (false, r)
    } else {
        (false, s)
    };

    let (radix, digits) = if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        (16u32, hex)
    } else if rest.starts_with('0') && rest.len() > 1 && rest.as_bytes()[1].is_ascii_digit() {
        (8u32, &rest[1..])
    } else {
        (10u32, rest)
    };

    let end = digits
        .bytes()
        .position(|b| !(b as char).is_digit(radix))
        .unwrap_or(digits.len());
    if end == 0 {
        return None;
    }
    let val = i64::from_str_radix(&digits[..end], radix).ok()?;
    Some(if neg { -val } else { val })
}

/// Check whether a 512-byte buffer is a valid SR1010 version header (magic + H_CRC).
pub fn header_matches_scan(hdr: &[u8]) -> Option<u32> {
    if hdr.len() < VER_HDR_SIZE {
        return None;
    }
    if &hdr[H_INNER_MAGIC..H_INNER_MAGIC + 16] != INNER_MAGIC.as_slice() {
        return None;
    }
    if crc32(&hdr[..H_CRC]) != rd32(hdr, H_CRC) {
        return None;
    }
    Some(rd32(hdr, H_SERIAL))
}

/// Check both `H_CRC` and `H_CRC2` of a 512-byte version header.
pub fn header_crcs_valid(hdr: &[u8]) -> bool {
    hdr.len() >= VER_HDR_SIZE
        && crc32(&hdr[..H_CRC]) == rd32(hdr, H_CRC)
        && crc32(&hdr[..H_CRC2]) == rd32(hdr, H_CRC2)
}

/// Build the flashed version header with `slot_ofs`, `serial`, `H_NEW = 1`, and updated `H_CRC2`.
pub fn prepare_header_for_flash(orig_hdr: &[u8; VER_HDR_SIZE], slot_ofs: u32, serial: u32) -> [u8; VER_HDR_SIZE] {
    let mut hdr = *orig_hdr;
    wr32(&mut hdr, H_SLOT_START, slot_ofs);
    wr32(&mut hdr, H_SERIAL, serial);
    wr32(&mut hdr, H_NEW, 1);
    let c2 = crc32(&hdr[..H_CRC2]);
    wr32(&mut hdr, H_CRC2, c2);
    hdr
}

/// Update `H_SERIAL` and `H_CRC2` in place for `switch`.
pub fn bump_header_serial(hdr: &mut [u8; VER_HDR_SIZE], new_serial: u32) {
    wr32(hdr, H_SERIAL, new_serial);
    let c2 = crc32(&hdr[..H_CRC2]);
    wr32(hdr, H_CRC2, c2);
}

/// Validated SR1010 upgrade package owned in memory.
pub struct Package {
    pub data: Vec<u8>,
    pub hdr_ofs: usize,
    pub body_ofs: usize,
    pub body_len: u32,
}

impl Package {
    pub fn hdr(&self) -> &[u8; VER_HDR_SIZE] {
        self.data[self.hdr_ofs..self.hdr_ofs + VER_HDR_SIZE]
            .try_into()
            .expect("validated header slice")
    }

    pub fn body(&self) -> &[u8] {
        &self.data[self.body_ofs..self.body_ofs + self.body_len as usize]
    }

    pub fn fs_size(&self) -> u32 {
        rd32(self.hdr(), H_FS_SIZE)
    }

    /// Parse and verify all magics, sizes, product string, and CRCs of an SR1010 package.
    pub fn parse(data: Vec<u8>) -> Result<Self, &'static str> {
        if data.len() < OUTER_HDR_SIZE + VER_HDR_SIZE {
            return Err("package too small");
        }
        if &data[..16] != OUTER_MAGIC.as_slice() {
            return Err("not an SR1010 upgrade package");
        }
        let extra = rd32(&data, 0x10) as u64;
        let hdr_ofs = (OUTER_HDR_SIZE as u64)
            .checked_add(extra)
            .ok_or("truncated header")?;
        let body_ofs = hdr_ofs
            .checked_add(VER_HDR_SIZE as u64)
            .ok_or("truncated header")?;
        if body_ofs > data.len() as u64 {
            return Err("truncated header");
        }

        let hdr_ofs = hdr_ofs as usize;
        let body_ofs = body_ofs as usize;
        let body_len_usize = data.len() - body_ofs;
        let body_len = u32::try_from(body_len_usize).map_err(|_| "body size mismatch")?;

        let hdr = &data[hdr_ofs..hdr_ofs + VER_HDR_SIZE];
        let body = &data[body_ofs..];

        if &hdr[H_INNER_MAGIC..H_INNER_MAGIC + 16] != INNER_MAGIC.as_slice() {
            return Err("bad version header");
        }
        if !header_crcs_valid(hdr) {
            return Err("header CRC mismatch");
        }
        if &hdr[H_PRODUCT..H_PRODUCT + PRODUCT.len()] != PRODUCT.as_bytes() {
            return Err("package is not for this product");
        }
        if rd32(hdr, H_FW_SIZE) != body_len
            || (body_len as usize) < UBOOT_SIZE + KERNEL_MAGIC_SIZE
        {
            return Err("body size mismatch");
        }

        let koff = rd32(hdr, H_KERNEL_FILEOFS) as u64;
        let ksz = rd32(hdr, H_KERNEL_SIZE) as u64;
        let foff = rd32(hdr, H_FS_FILEOFS) as u64;
        let fsz = rd32(hdr, H_FS_SIZE) as u64;
        let total = data.len() as u64;

        if ksz == 0 || koff.saturating_add(ksz) > total || foff.saturating_add(fsz) > total {
            return Err("region outside package");
        }
        if crc32(&body[..UBOOT_SIZE]) != rd32(hdr, H_UBOOT_CRC) {
            return Err("U-Boot CRC mismatch");
        }
        if crc32(&data[koff as usize..(koff + ksz) as usize]) != rd32(hdr, H_KERNEL_CRC) {
            return Err("kernel CRC mismatch");
        }
        if fsz > 0 {
            if crc32(&data[foff as usize..(foff + fsz) as usize]) != rd32(hdr, H_FS_CRC) {
                return Err("rootfs CRC mismatch");
            }
        } else if rd32(hdr, H_FS_CRC) != 0 {
            return Err("non-zero rootfs CRC on kernel-only package");
        }

        Ok(Self {
            data,
            hdr_ofs,
            body_ofs,
            body_len,
        })
    }
}

/// A part of the payload and the CRC its version header promises.
#[derive(Clone, Copy, Debug)]
pub struct RegionCrc {
    pub fail: &'static str,
    pub start: u64,
    pub len: u64,
    pub want: u32,
    pub crc: u32,
}

impl RegionCrc {
    pub fn feed(&mut self, pos: u64, buf: &[u8]) {
        let lo = pos.max(self.start);
        let end = self.start.saturating_add(self.len);
        let hi = pos.saturating_add(buf.len() as u64).min(end);
        if lo < hi {
            let s = (lo - pos) as usize;
            let e = (hi - pos) as usize;
            self.crc = crc32_update(self.crc, &buf[s..e]);
        }
    }

    pub fn is_valid(&self) -> bool {
        (self.crc ^ 0xffff_ffffu32) == self.want
    }
}

/// Validate header CRCs and construct the 2 or 3 payload verification regions.
pub fn build_verify_regions(
    hdr: &[u8; VER_HDR_SIZE],
    mtd_size: u64,
) -> Result<(u64, Vec<RegionCrc>), &'static str> {
    if !header_crcs_valid(hdr) {
        return Err("version header CRC mismatch");
    }
    let body_len = rd32(hdr, H_FW_SIZE) as u64;
    let koff = rd32(hdr, H_KERNEL_FILEOFS);
    let foff = rd32(hdr, H_FS_FILEOFS);
    let fsz = rd32(hdr, H_FS_SIZE) as u64;
    let kstart = (UBOOT_SIZE + KERNEL_MAGIC_SIZE) as u64;

    if foff < koff {
        return Err("bad firmware layout");
    }
    let mut regions = Vec::with_capacity(3);
    regions.push(RegionCrc {
        fail: "U-Boot CRC mismatch",
        start: 0,
        len: UBOOT_SIZE as u64,
        want: rd32(hdr, H_UBOOT_CRC),
        crc: 0xffff_ffffu32,
    });
    regions.push(RegionCrc {
        fail: "kernel CRC mismatch",
        start: kstart,
        len: rd32(hdr, H_KERNEL_SIZE) as u64,
        want: rd32(hdr, H_KERNEL_CRC),
        crc: 0xffff_ffffu32,
    });
    if fsz > 0 {
        regions.push(RegionCrc {
            fail: "root filesystem CRC mismatch",
            start: kstart + (foff - koff) as u64,
            len: fsz,
            want: rd32(hdr, H_FS_CRC),
            crc: 0xffff_ffffu32,
        });
    }

    if body_len > mtd_size {
        return Err("bad firmware layout");
    }
    for r in &regions {
        if r.start.saturating_add(r.len) > body_len {
            return Err("bad firmware layout");
        }
    }
    Ok((body_len, regions))
}

#[derive(Clone)]
pub struct SlotInfo {
    pub mtd: i32,
    pub valid: bool,
    pub hpos: i64,
    pub hdr: [u8; VER_HDR_SIZE],
}

impl Default for SlotInfo {
    fn default() -> Self {
        Self {
            mtd: -1,
            valid: false,
            hpos: -1,
            hdr: [0u8; VER_HDR_SIZE],
        }
    }
}

/// The slot the bootloader starts next: valid, with the highest serial.
pub fn next_slot(si: &[SlotInfo; 2]) -> i32 {
    let mut best: i32 = -1;
    for s in 0..2 {
        if si[s].valid
            && (best < 0 || rd32(&si[s].hdr, H_SERIAL) > rd32(&si[best as usize].hdr, H_SERIAL))
        {
            best = s as i32;
        }
    }
    best
}

/// Format a C NUL-terminated fixed-length header field as a JSON string literal.
/// Matches `json_str()` in `zte-fwslot.c` byte-for-byte.
pub fn push_c_json_str(out: &mut String, field: &[u8]) {
    out.push('"');
    for &b in field {
        if b == 0 {
            break;
        }
        if b == b'"' || b == b'\\' {
            out.push('\\');
            out.push(b as char);
        } else if !(0x20..0x7f).contains(&b) {
            let _ = write!(out, "\\u{b:04x}");
        } else {
            out.push(b as char);
        }
    }
    out.push('"');
}

/// Extract printable NUL-terminated bytes up to `field.len()` for `%.32s` text output.
fn c_field_lossy(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

pub fn format_info_json(running: i32, si: &[SlotInfo; 2]) -> String {
    let next = next_slot(si);
    let mut out = String::with_capacity(256);
    let _ = write!(out, "{{\"running\":{running},\"next\":{next},\"slots\":[");
    for (s, info) in si.iter().enumerate() {
        if s > 0 {
            out.push(',');
        }
        let valid_str = if info.valid { "true" } else { "false" };
        let _ = write!(
            out,
            "{{\"slot\":{s},\"mtd\":{},\"valid\":{valid_str}",
            info.mtd
        );
        if info.valid {
            let _ = write!(out, ",\"serial\":{},\"version\":", rd32(&info.hdr, H_SERIAL));
            push_c_json_str(&mut out, &info.hdr[H_VERSION..H_VERSION + 32]);
            out.push_str(",\"build\":");
            push_c_json_str(&mut out, &info.hdr[H_BUILD..H_BUILD + 16]);
            out.push_str(",\"product\":");
            push_c_json_str(&mut out, &info.hdr[H_PRODUCT..H_PRODUCT + 52]);
        }
        out.push('}');
    }
    out.push_str("]}\n");
    out
}

pub fn format_info_text(running: i32, si: &[SlotInfo; 2]) -> String {
    let next = next_slot(si);
    let mut out = String::with_capacity(256);
    let _ = writeln!(out, "running slot: {running}");
    for (s, info) in si.iter().enumerate() {
        let _ = write!(
            out,
            "slot {s}: start {} mtd{}",
            fmt_c_hex(SLOT_START[s] as u64),
            info.mtd
        );
        if info.mtd < 0 {
            out.push_str(" (missing)\n");
        } else if !info.valid {
            out.push_str(" (no valid firmware)\n");
        } else {
            let run_tag = if s as i32 == running { " [running]" } else { "" };
            let next_tag = if s as i32 == next { " [next boot]" } else { "" };
            let _ = writeln!(
                out,
                " header@{} serial={} version=\"{}\"{run_tag}{next_tag}",
                fmt_c_hex(info.hpos.max(0) as u64),
                rd32(&info.hdr, H_SERIAL),
                c_field_lossy(&info.hdr[H_VERSION..H_VERSION + 32])
            );
        }
    }
    out
}
