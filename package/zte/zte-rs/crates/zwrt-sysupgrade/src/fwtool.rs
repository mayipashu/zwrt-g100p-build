// SPDX-License-Identifier: GPL-2.0-only
//! OpenWrt / iStoreOS / ZWRT-OS 2.0 `fwtool` metadata trailer parser & verifier.
//!
//! Binary trailer format (verified against real `G100S-Rust-v1.5.0` images):
//! - Final 16 bytes: big-endian `(magic: u32, crc: u32, kind: u32, total_len: u32)`
//!   - `magic = 0x46577830` (`"FWx0"`)
//!   - `kind  = 0x01000000` (`FWTOOL_DATA_TYPE_METADATA`)
//!   - `crc   = ~ieee_crc32(image[0 .. file_len - 16])`
//! - Trailer starts at `file_len - total_len`:
//!   - 8 bytes header (`00 00 00 00 00 00 00 00`)
//!   - JSON metadata payload: `image[file_len - total_len + 8 .. file_len - 16]`

use std::io::{Read, Seek, SeekFrom};

use crate::crypto::{crc32_fwtool_bytes, Crc32};

pub const FWTOOL_MAGIC: u32 = 0x4657_7830; // "FWx0"
pub const FWTOOL_KIND_METADATA: u32 = 0x0100_0000;
const TRAILER_FOOTER_LEN: u64 = 16;
const TRAILER_HEADER_LEN: u64 = 8;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FwtoolMetadata {
    pub trailer_offset: u64,
    pub trailer_len: u32,
    pub crc_valid: bool,
    pub raw_json: String,
    pub metadata_version: Option<String>,
    pub compat_version: Option<String>,
    pub compat_message: Option<String>,
    pub supported_devices: Vec<String>,
    pub new_supported_devices: Vec<String>,
    pub dist: Option<String>,
    pub version: Option<String>,
    pub revision: Option<String>,
    pub target: Option<String>,
    pub board: Option<String>,
}

impl FwtoolMetadata {
    /// Preferred device list (`new_supported_devices` if present, else `supported_devices`).
    pub fn effective_supported_devices(&self) -> &[String] {
        if !self.new_supported_devices.is_empty() {
            &self.new_supported_devices
        } else {
            &self.supported_devices
        }
    }
}

/// Probe and verify an optional `fwtool` metadata trailer at EOF.
/// Returns `Ok(None)` if no `FWx0` magic is present; returns `Err` if the trailer
/// magic IS present but truncated, malformed, or fails CRC-32 verification!
pub fn parse_fwtool_trailer<R: Read + Seek>(
    reader: &mut R,
    file_len: u64,
) -> Result<Option<FwtoolMetadata>, String> {
    if file_len < TRAILER_FOOTER_LEN + TRAILER_HEADER_LEN + 2 {
        return Ok(None);
    }

    reader
        .seek(SeekFrom::Start(file_len - TRAILER_FOOTER_LEN))
        .map_err(|e| format!("seek fwtool footer failed: {e}"))?;
    let mut footer = [0u8; 16];
    reader
        .read_exact(&mut footer)
        .map_err(|e| format!("read fwtool footer failed: {e}"))?;

    let magic = u32::from_be_bytes(footer[0..4].try_into().unwrap());
    if magic != FWTOOL_MAGIC {
        return Ok(None);
    }

    let expected_crc = u32::from_be_bytes(footer[4..8].try_into().unwrap());
    let kind = u32::from_be_bytes(footer[8..12].try_into().unwrap());
    let length = u32::from_be_bytes(footer[12..16].try_into().unwrap());

    if kind != FWTOOL_KIND_METADATA {
        return Err(format!("unexpected fwtool trailer kind: 0x{kind:08x}"));
    }
    if (length as u64) <= TRAILER_FOOTER_LEN + TRAILER_HEADER_LEN || (length as u64) > file_len {
        return Err(format!(
            "invalid fwtool trailer length: {length} (file_len={file_len})"
        ));
    }

    // Stream CRC-32 across [0 .. file_len - 16] with 64 KiB buffer
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|e| format!("seek start for fwtool CRC failed: {e}"))?;
    let mut crc = Crc32::new();
    let mut buf = [0u8; 65_536];
    let mut remaining = file_len - TRAILER_FOOTER_LEN;
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        let n = reader
            .read(&mut buf[..want])
            .map_err(|e| format!("read error computing fwtool CRC: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF while verifying fwtool CRC".to_string());
        }
        crc.update(&buf[..n]);
        remaining -= n as u64;
    }
    let computed_crc = crc.finalize_fwtool();
    if computed_crc != expected_crc {
        return Err(format!(
            "fwtool CRC-32 mismatch (got=0x{computed_crc:08x}, expected=0x{expected_crc:08x})"
        ));
    }

    let trailer_offset = file_len - (length as u64);
    let json_start = trailer_offset + TRAILER_HEADER_LEN;
    let json_len = (file_len - TRAILER_FOOTER_LEN - json_start) as usize;
    if json_len > 256 * 1024 {
        return Err(format!("fwtool metadata JSON too large: {json_len} B"));
    }

    reader
        .seek(SeekFrom::Start(json_start))
        .map_err(|e| format!("seek fwtool JSON failed: {e}"))?;
    let mut json_bytes = vec![0u8; json_len];
    reader
        .read_exact(&mut json_bytes)
        .map_err(|e| format!("read fwtool JSON failed: {e}"))?;
    // Trim trailing NUL padding if present
    while json_bytes.last() == Some(&0) {
        json_bytes.pop();
    }
    let raw_json = String::from_utf8(json_bytes)
        .map_err(|_| "fwtool metadata payload is not valid UTF-8".to_string())?;

    let mut meta = FwtoolMetadata {
        trailer_offset,
        trailer_len: length,
        crc_valid: true,
        raw_json: raw_json.clone(),
        ..Default::default()
    };

    meta.metadata_version = json_extract_string(&raw_json, "metadata_version");
    meta.compat_version = json_extract_string(&raw_json, "compat_version");
    meta.compat_message = json_extract_string(&raw_json, "compat_message");
    meta.supported_devices = json_extract_string_array(&raw_json, "supported_devices");
    meta.new_supported_devices = json_extract_string_array(&raw_json, "new_supported_devices");

    if let Some(ver_obj) = json_extract_object(&raw_json, "version") {
        meta.dist = json_extract_string(ver_obj, "dist");
        meta.version = json_extract_string(ver_obj, "version");
        meta.revision = json_extract_string(ver_obj, "revision");
        meta.target = json_extract_string(ver_obj, "target");
        meta.board = json_extract_string(ver_obj, "board");
    }

    Ok(Some(meta))
}

/// Append a valid OpenWrt/ZWRT `fwtool` metadata trailer to an image byte buffer.
pub fn append_fwtool_metadata(image: &mut Vec<u8>, meta_json: &str) {
    let json_bytes = meta_json.as_bytes();
    let total_len = (TRAILER_HEADER_LEN as usize) + json_bytes.len() + (TRAILER_FOOTER_LEN as usize);
    image.extend_from_slice(&[0u8; 8]);
    image.extend_from_slice(json_bytes);
    let crc = crc32_fwtool_bytes(image);
    image.extend_from_slice(&FWTOOL_MAGIC.to_be_bytes());
    image.extend_from_slice(&crc.to_be_bytes());
    image.extend_from_slice(&FWTOOL_KIND_METADATA.to_be_bytes());
    image.extend_from_slice(&(total_len as u32).to_be_bytes());
}

// --- Zero-dependency JSON field extractors scoped cleanly to fwtool metadata objects ---

fn find_json_key_value_start(json: &str, key: &str) -> Option<usize> {
    let bytes = json.as_bytes();
    let needle = format!("\"{key}\"");
    let mut i = 0usize;
    let mut depth = 0i32;
    while i < bytes.len() {
        match bytes[i] {
            b'{' => {
                depth += 1;
                i += 1;
            }
            b'}' => {
                depth -= 1;
                i += 1;
            }
            b'"' => {
                let start = i;
                let end = skip_json_string(bytes, i)?;
                if depth == 1 && &json[start..end] == needle {
                    let mut p = end;
                    while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                        p += 1;
                    }
                    if p < bytes.len() && bytes[p] == b':' {
                        p += 1;
                        while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                            p += 1;
                        }
                        return Some(p);
                    }
                }
                i = end;
            }
            _ => i += 1,
        }
    }
    None
}

fn skip_json_string(bytes: &[u8], start: usize) -> Option<usize> {
    let mut i = start + 1;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
        } else if bytes[i] == b'"' {
            return Some(i + 1);
        } else {
            i += 1;
        }
    }
    None
}

fn unescape_json_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('/') => out.push('/'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(o) => out.push(o),
                None => break,
            }
        } else {
            out.push(c);
        }
    }
    out
}

pub fn json_extract_string(json: &str, key: &str) -> Option<String> {
    let start = find_json_key_value_start(json, key)?;
    let bytes = json.as_bytes();
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let end = skip_json_string(bytes, start)?;
    Some(unescape_json_string(&json[start + 1..end - 1]))
}

pub fn json_extract_object<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let start = find_json_key_value_start(json, key)?;
    let bytes = json.as_bytes();
    if bytes.get(start) != Some(&b'{') {
        return None;
    }
    let mut i = start;
    let mut depth = 0i32;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => i = skip_json_string(bytes, i)?,
            b'{' => {
                depth += 1;
                i += 1;
            }
            b'}' => {
                depth -= 1;
                i += 1;
                if depth == 0 {
                    return Some(&json[start..i]);
                }
            }
            _ => i += 1,
        }
    }
    None
}

pub fn json_extract_string_array(json: &str, key: &str) -> Vec<String> {
    let Some(start) = find_json_key_value_start(json, key) else {
        return Vec::new();
    };
    let bytes = json.as_bytes();
    if bytes.get(start) != Some(&b'[') {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut i = start + 1;
    while i < bytes.len() {
        match bytes[i] {
            b']' => break,
            b'"' => {
                let Some(end) = skip_json_string(bytes, i) else {
                    break;
                };
                out.push(unescape_json_string(&json[i + 1..end - 1]));
                i = end;
            }
            _ => i += 1,
        }
    }
    out
}
