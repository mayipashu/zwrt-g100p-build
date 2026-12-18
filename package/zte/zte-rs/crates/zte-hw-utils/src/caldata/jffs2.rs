// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust read-only JFFS2 filesystem extractor with JFFS2 CRC32 verification
//! (init=0, no final XOR) and NONE/ZERO/RTIME/ZLIB fragment decompression.

use super::zlib::decompress_zlib;

pub const JFFS2_MAGIC_BITMASK: u16 = 0x1985;
pub const JFFS2_NODETYPE_DIRENT: u16 = 0xe001;
pub const JFFS2_NODETYPE_INODE: u16 = 0xe002;

pub const JFFS2_COMPR_NONE: u8 = 0x00;
pub const JFFS2_COMPR_ZERO: u8 = 0x01;
pub const JFFS2_COMPR_RTIME: u8 = 0x02;
pub const JFFS2_COMPR_ZLIB: u8 = 0x06;

pub const MAX_CALDATA_BYTES: usize = 2 * 1024 * 1024;

const UNKNOWN_NODE_LEN: usize = 12;
const RAW_DIRENT_LEN: usize = 40;
const RAW_INODE_LEN: usize = 68;

const fn build_jffs2_crc_table() -> [u32; 256] {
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

static JFFS2_CRC_TABLE: [u32; 256] = build_jffs2_crc_table();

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

/// Decompress a JFFS2 `COMPR_RTIME` fragment into `destlen` bytes.
pub fn jffs2_rtime_decompress(data_in: &[u8], destlen: usize) -> Option<Vec<u8>> {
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

struct InodeFrag<'a> {
    version: u32,
    isize: u32,
    offset: u32,
    csize: u32,
    dsize: u32,
    compr: u8,
    data: &'a [u8],
}

/// Scan a raw JFFS2 partition buffer and extract the latest valid version of `target_name`.
pub fn extract_jffs2_file(buf: &[u8], target_name: &str) -> Option<Vec<u8>> {
    let name_bytes = target_name.as_bytes();
    let len = buf.len();
    let mut best_dirent_ver = 0u32;
    let mut target_ino = 0u32;

    // Pass 1: locate active dirent with highest valid version.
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
            let version = le32(rd, 16);
            let ino = le32(rd, 20);
            let nsize = rd[28] as usize;
            let node_crc = le32(rd, 32);
            let name_crc = le32(rd, 36);

            if RAW_DIRENT_LEN + nsize <= totlen
                && jffs2_crc32(&rd[..RAW_DIRENT_LEN - 8]) == node_crc
            {
                let nm = &rd[RAW_DIRENT_LEN..RAW_DIRENT_LEN + nsize];
                if jffs2_crc32(nm) == name_crc && nm == name_bytes && version >= best_dirent_ver {
                    best_dirent_ver = version;
                    target_ino = ino;
                }
            }
        }

        let step = (totlen + 3) & !3;
        pos += if step > 0 { step } else { 4 };
    }

    if target_ino == 0 {
        return None;
    }

    // Pass 2: collect all CRC-verified active inode fragments for target_ino.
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
                let size_ok = (isize as usize) <= MAX_CALDATA_BYTES
                    && (offset as u64)
                        .checked_add(dsize as u64)
                        .map_or(false, |end| end <= MAX_CALDATA_BYTES as u64);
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

    let mut file_size = frags.last()?.isize as usize;
    for f in &frags {
        let frag_end = (f.offset as usize).saturating_add(f.dsize as usize);
        if frag_end > file_size && (f.isize as usize) > file_size {
            file_size = f.isize as usize;
        }
    }

    if file_size == 0 || file_size > MAX_CALDATA_BYTES {
        return None;
    }

    let mut out = vec![0u8; file_size];

    for f in &frags {
        let ofs = f.offset as usize;
        if f.dsize == 0 || ofs >= file_size {
            continue;
        }
        let dlen = (f.dsize as usize).min(file_size - ofs);

        match f.compr {
            JFFS2_COMPR_NONE => {
                if (f.csize as usize) < dlen {
                    return None;
                }
                out[ofs..ofs + dlen].copy_from_slice(&f.data[..dlen]);
            }
            JFFS2_COMPR_ZERO => {
                out[ofs..ofs + dlen].fill(0);
            }
            JFFS2_COMPR_RTIME => {
                let tmp = jffs2_rtime_decompress(f.data, f.dsize as usize)?;
                out[ofs..ofs + dlen].copy_from_slice(&tmp[..dlen]);
            }
            JFFS2_COMPR_ZLIB => {
                let tmp = decompress_zlib(f.data, f.dsize as usize).ok()?;
                if tmp.len() < dlen {
                    return None;
                }
                out[ofs..ofs + dlen].copy_from_slice(&tmp[..dlen]);
            }
            _ => return None,
        }
    }

    Some(out)
}
