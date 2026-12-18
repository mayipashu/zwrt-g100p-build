// SPDX-License-Identifier: GPL-2.0-only
//! Zero-dependency streaming POSIX ustar tar reader and writer.
//!
//! Designed for 512 MiB routers: inspects multi-megabyte `.bin` sysupgrade tarballs
//! with O(1) RAM by recording exact `(data_offset, size)` byte spans instead of
//! buffering SquashFS payloads into memory.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;

pub const BLOCK_SIZE: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TarEntry {
    pub name: String,
    pub mode: u32,
    pub size: u64,
    pub mtime: u64,
    pub typeflag: u8,
    pub linkname: String,
    pub data_offset: u64,
}

impl TarEntry {
    pub fn is_file(&self) -> bool {
        self.typeflag == b'0' || self.typeflag == 0
    }

    pub fn is_dir(&self) -> bool {
        self.typeflag == b'5'
    }
}

#[derive(Debug, Clone)]
pub struct TarIndex {
    pub entries: Vec<TarEntry>,
    pub archive_end_offset: u64,
}

/// Scan a POSIX ustar tar archive from a seekable reader without loading file payloads.
pub fn scan_tar<R: Read + Seek>(reader: &mut R, limit_bytes: u64) -> Result<TarIndex, String> {
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|e| format!("seek failed: {e}"))?;

    let mut entries = Vec::new();
    let mut offset = 0u64;
    let mut hdr = [0u8; BLOCK_SIZE];
    let mut pending_long_name: Option<String> = None;

    while offset + (BLOCK_SIZE as u64) <= limit_bytes {
        reader
            .seek(SeekFrom::Start(offset))
            .map_err(|e| format!("tar seek failed at {offset}: {e}"))?;
        reader
            .read_exact(&mut hdr)
            .map_err(|e| format!("tar header read failed at {offset}: {e}"))?;

        if is_zero_block(&hdr) {
            // End-of-archive marker (one or two consecutive zero blocks)
            let mut end = offset + (BLOCK_SIZE as u64);
            if end + (BLOCK_SIZE as u64) <= limit_bytes {
                let mut next = [0u8; BLOCK_SIZE];
                if reader.read_exact(&mut next).is_ok() && is_zero_block(&next) {
                    end += BLOCK_SIZE as u64;
                }
            }
            return Ok(TarIndex {
                entries,
                archive_end_offset: end,
            });
        }

        verify_header_checksum(&hdr, offset)?;

        let size = parse_tar_size(&hdr[124..136])
            .ok_or_else(|| format!("invalid tar size field at offset {offset}"))?;
        let mode = parse_octal(&hdr[100..108]).unwrap_or(0o644) as u32;
        let mtime = parse_octal(&hdr[136..148]).unwrap_or(0);
        let typeflag = hdr[156];
        let data_offset = offset + (BLOCK_SIZE as u64);
        let padded_size = align512(size);
        let next_offset = data_offset
            .checked_add(padded_size)
            .ok_or_else(|| "tar entry offset overflow".to_string())?;
        if data_offset + size > limit_bytes {
            return Err(format!(
                "tar entry at {offset} exceeds archive bounds ({} + {} > {})",
                data_offset, size, limit_bytes
            ));
        }

        // GNU LongName ('L') extends the next entry's path
        if typeflag == b'L' {
            if size > 65_536 {
                return Err("tar GNU longname exceeds 64 KiB".to_string());
            }
            let mut name_bytes = vec![0u8; size as usize];
            reader
                .seek(SeekFrom::Start(data_offset))
                .and_then(|_| reader.read_exact(&mut name_bytes))
                .map_err(|e| format!("failed to read GNU longname: {e}"))?;
            let end_nul = name_bytes
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(name_bytes.len());
            pending_long_name = Some(
                String::from_utf8_lossy(&name_bytes[..end_nul])
                    .trim_start_matches("./")
                    .to_string(),
            );
            offset = next_offset;
            continue;
        }

        // Skip PAX extended headers gracefully
        if typeflag == b'x' || typeflag == b'g' {
            offset = next_offset;
            continue;
        }

        let name = if let Some(long_n) = pending_long_name.take() {
            long_n
        } else {
            let base = cstr_slice(&hdr[0..100]);
            let magic = &hdr[257..262];
            let prefix = if magic == b"ustar" {
                cstr_slice(&hdr[345..500])
            } else {
                ""
            };
            let full = if !prefix.is_empty() {
                format!("{prefix}/{base}")
            } else {
                base.to_string()
            };
            full.trim_start_matches("./").to_string()
        };

        let linkname = cstr_slice(&hdr[157..257]).to_string();

        entries.push(TarEntry {
            name,
            mode,
            size,
            mtime,
            typeflag,
            linkname,
            data_offset,
        });

        offset = next_offset;
    }

    Ok(TarIndex {
        entries,
        archive_end_offset: offset,
    })
}

/// Read an entire small tar entry (such as `CONTROL`) into memory with a hard safety cap.
pub fn read_entry_bytes<R: Read + Seek>(
    reader: &mut R,
    entry: &TarEntry,
    max_bytes: usize,
) -> io::Result<Vec<u8>> {
    if entry.size > max_bytes as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("tar entry {} exceeds cap ({} B)", entry.name, max_bytes),
        ));
    }
    reader.seek(SeekFrom::Start(entry.data_offset))?;
    let mut buf = vec![0u8; entry.size as usize];
    reader.read_exact(&mut buf)?;
    Ok(buf)
}

/// Stream a tar entry's exact payload bytes directly to any `Write` sink in 64 KiB chunks.
pub fn stream_entry<R: Read + Seek, W: Write>(
    reader: &mut R,
    entry: &TarEntry,
    writer: &mut W,
) -> io::Result<u64> {
    reader.seek(SeekFrom::Start(entry.data_offset))?;
    let mut buf = [0u8; 65_536];
    let mut remaining = entry.size;
    let mut written = 0u64;
    while remaining > 0 {
        let want = (remaining as usize).min(buf.len());
        let n = reader.read(&mut buf[..want])?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("unexpected EOF streaming tar entry {}", entry.name),
            ));
        }
        writer.write_all(&buf[..n])?;
        remaining -= n as u64;
        written += n as u64;
    }
    Ok(written)
}

/// POSIX ustar tar archive writer.
pub struct TarWriter<W: Write> {
    inner: W,
    finished: bool,
}

impl<W: Write> TarWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            finished: false,
        }
    }

    pub fn append_dir(&mut self, rel_path: &str, mode: u32, mtime: u64) -> io::Result<()> {
        let mut path = rel_path.trim_start_matches('/').to_string();
        if !path.ends_with('/') {
            path.push('/');
        }
        let hdr = build_ustar_header(&path, mode, 0, mtime, b'5')?;
        self.inner.write_all(&hdr)
    }

    pub fn append_bytes(
        &mut self,
        rel_path: &str,
        mode: u32,
        mtime: u64,
        data: &[u8],
    ) -> io::Result<()> {
        let path = rel_path.trim_start_matches('/');
        let hdr = build_ustar_header(path, mode, data.len() as u64, mtime, b'0')?;
        self.inner.write_all(&hdr)?;
        self.inner.write_all(data)?;
        let rem = data.len() % BLOCK_SIZE;
        if rem != 0 {
            let pad = [0u8; BLOCK_SIZE];
            self.inner.write_all(&pad[..BLOCK_SIZE - rem])?;
        }
        Ok(())
    }

    pub fn append_file(
        &mut self,
        rel_path: &str,
        src: &Path,
        mode: u32,
        mtime: u64,
    ) -> io::Result<u64> {
        let mut f = File::open(src)?;
        let size = f.metadata()?.len();
        let path = rel_path.trim_start_matches('/');
        let hdr = build_ustar_header(path, mode, size, mtime, b'0')?;
        self.inner.write_all(&hdr)?;

        let mut buf = [0u8; 65_536];
        let mut remaining = size;
        while remaining > 0 {
            let want = (remaining as usize).min(buf.len());
            let n = f.read(&mut buf[..want])?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("file truncated during tar write: {}", src.display()),
                ));
            }
            self.inner.write_all(&buf[..n])?;
            remaining -= n as u64;
        }

        let rem = (size as usize) % BLOCK_SIZE;
        if rem != 0 {
            let pad = [0u8; BLOCK_SIZE];
            self.inner.write_all(&pad[..BLOCK_SIZE - rem])?;
        }
        Ok(size)
    }

    pub fn finish(&mut self) -> io::Result<()> {
        if !self.finished {
            let zeros = [0u8; BLOCK_SIZE * 2];
            self.inner.write_all(&zeros)?;
            self.inner.flush()?;
            self.finished = true;
        }
        Ok(())
    }

    pub fn into_inner(mut self) -> io::Result<W> {
        self.finish()?;
        Ok(self.inner)
    }
}

fn build_ustar_header(
    path: &str,
    mode: u32,
    size: u64,
    mtime: u64,
    typeflag: u8,
) -> io::Result<[u8; BLOCK_SIZE]> {
    let mut hdr = [0u8; BLOCK_SIZE];
    let (prefix, name) = split_ustar_path(path)?;
    hdr[..name.len()].copy_from_slice(name.as_bytes());
    if !prefix.is_empty() {
        hdr[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    }

    write_octal(&mut hdr[100..108], mode as u64);
    write_octal(&mut hdr[108..116], 0); // uid = root
    write_octal(&mut hdr[116..124], 0); // gid = root
    write_octal(&mut hdr[124..136], size);
    write_octal(&mut hdr[136..148], mtime);
    // Checksum field filled with spaces before computing sum
    hdr[148..156].fill(b' ');
    hdr[156] = typeflag;
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    hdr[265..269].copy_from_slice(b"root");
    hdr[297..301].copy_from_slice(b"root");

    let sum: u32 = hdr.iter().map(|&b| b as u32).sum();
    let chk = format!("{sum:06o}\0 ");
    hdr[148..156].copy_from_slice(chk.as_bytes());
    Ok(hdr)
}

fn split_ustar_path(path: &str) -> io::Result<(&str, &str)> {
    if path.len() <= 100 {
        return Ok(("", path));
    }
    // Split on '/' so prefix <= 155 and name <= 100
    for (idx, b) in path.bytes().enumerate() {
        if b == b'/' && idx <= 155 && path.len() - idx - 1 <= 100 {
            return Ok((&path[..idx], &path[idx + 1..]));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("path too long for POSIX ustar header: {path}"),
    ))
}

fn write_octal(field: &mut [u8], val: u64) {
    let digits = field.len() - 1;
    let s = format!("{val:0digits$o}");
    let bytes = s.as_bytes();
    let start = bytes.len().saturating_sub(digits);
    field[..digits].copy_from_slice(&bytes[start..]);
    field[digits] = 0;
}

fn is_zero_block(block: &[u8; BLOCK_SIZE]) -> bool {
    block.iter().all(|&b| b == 0)
}

fn verify_header_checksum(hdr: &[u8; BLOCK_SIZE], offset: u64) -> Result<(), String> {
    let expected = parse_octal(&hdr[148..156])
        .ok_or_else(|| format!("malformed tar checksum at offset {offset}"))?;
    let mut unsigned_sum = 0u64;
    let mut signed_sum = 0i64;
    for (i, &b) in hdr.iter().enumerate() {
        let v = if (148..156).contains(&i) { b' ' } else { b };
        unsigned_sum += v as u64;
        signed_sum += (v as i8) as i64;
    }
    if expected == unsigned_sum || (signed_sum >= 0 && expected == signed_sum as u64) {
        Ok(())
    } else {
        Err(format!(
            "tar header checksum mismatch at offset {offset} (header={expected}, computed={unsigned_sum})"
        ))
    }
}

fn parse_octal(field: &[u8]) -> Option<u64> {
    let mut s = std::str::from_utf8(field).ok()?;
    if let Some(pos) = s.find('\0') {
        s = &s[..pos];
    }
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(trimmed, 8).ok()
}

fn parse_tar_size(field: &[u8]) -> Option<u64> {
    if !field.is_empty() && (field[0] & 0x80) != 0 {
        // GNU base-256 binary encoding
        let mut val = (field[0] & 0x7f) as u64;
        for &b in &field[1..] {
            val = val.checked_shl(8)?.checked_add(b as u64)?;
        }
        Some(val)
    } else {
        parse_octal(field)
    }
}

fn cstr_slice(field: &[u8]) -> &str {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    std::str::from_utf8(&field[..end]).unwrap_or("")
}

fn align512(n: u64) -> u64 {
    let rem = n % (BLOCK_SIZE as u64);
    if rem == 0 {
        n
    } else {
        n + ((BLOCK_SIZE as u64) - rem)
    }
}
