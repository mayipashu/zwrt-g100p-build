// SPDX-License-Identifier: GPL-2.0-only
//! curl never opens the destination. Even for chunked bodies, write at most the
//! signed byte count and read one extra byte only to distinguish overflow from EOF.
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Instant;

use crate::engine::DownloadProgressContext;
use crate::transaction;

pub const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
pub const MAX_SIGNATURE_BYTES: u64 = 4096;
pub const MAX_IMAGE_BYTES: u64 = 64 * 1024 * 1024;

fn bounded<R: Read, W: Write>(
    mut input: R, output: &mut W, limit: u64, mut progress: impl FnMut(u64) -> Result<(), String>,
) -> Result<u64, String> {
    let mut buf = [0u8; 16384];
    let mut written = 0;
    loop {
        let remaining = limit - written;
        let cap = remaining.min(buf.len() as u64 - 1) as usize + 1;
        let n = input.read(&mut buf[..cap]).map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(written);
        }
        if n as u64 > remaining {
            return Err("下载内容超出允许大小，已停止".into());
        }
        output.write_all(&buf[..n]).map_err(|e| e.to_string())?;
        written += n as u64;
        progress(written)?;
    }
}

fn transfer(
    url: &str, limit: u64, timeout: &str, output: &mut impl Write,
    progress: impl FnMut(u64) -> Result<(), String>,
) -> Result<u64, String> {
    let mut child = Command::new("/usr/bin/curl")
        .args(["--disable", "--fail", "--silent", "--location", "--globoff",
               "--proto", "=https", "--proto-redir", "=https", "--max-redirs", "5",
               "--connect-timeout", "6", "--max-time", timeout, "--speed-limit", "1",
               "--speed-time", "15", "--max-filesize"])
        .arg(limit.to_string()).arg("--").arg(url)
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null())
        .spawn().map_err(|_| "无法启动下载程序".to_string())?;
    let result = match child.stdout.take() {
        Some(pipe) => bounded(pipe, output, limit, progress),
        None => Err("无法读取下载内容".into()),
    };
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait().map_err(|e| e.to_string())?;
    let size = result?;
    if !status.success() {
        return Err("下载失败，请检查网络或稍后重试".into());
    }
    Ok(size)
}

pub fn fetch_text(url: &str) -> Result<String, String> {
    let limit = if url.ends_with(".sig") { MAX_SIGNATURE_BYTES } else { MAX_MANIFEST_BYTES };
    let mut data = Vec::new();
    transfer(url, limit, "15", &mut data, |_| Ok(()))?;
    String::from_utf8(data).map_err(|_| "更新信息的编码有误".into())
}

pub fn download(url: &str, dest: &Path, ctx: &mut DownloadProgressContext<'_>) -> Result<(), String> {
    let expected = ctx.expected_bytes;
    if !(1..=MAX_IMAGE_BYTES).contains(&expected) {
        return Err("固件大小超出允许范围".into());
    }
    let mut file = OpenOptions::new().write(true).create_new(true).open(dest)
        .map_err(|e| e.to_string())?;
    let start = Instant::now();
    let mut last = start;
    let got = transfer(url, expected, "900", &mut file, |done| {
        if last.elapsed().as_millis() >= 250 || done == expected {
            if transaction::cancelled(ctx.sysroot) {
                return Err("已取消下载".into());
            }
            let state = &mut *ctx.state;
            state.bytes_done = done;
            state.percent = (done * 100 / expected) as u8;
            state.speed_bps = done * 1000 / (start.elapsed().as_millis() as u64).max(1);
            state.eta_sec = (expected - done).checked_div(state.speed_bps);
            state.updated_at = crate::engine::OtaOps::now_sec(&crate::engine::LinuxOtaOps);
            state.save(ctx.sysroot).map_err(|e| e.to_string())?;
            last = Instant::now();
        }
        Ok(())
    })?;
    if got != expected {
        return Err("固件下载不完整".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_size_is_ok_and_extra_byte_never_hits_disk() {
        let mut output = Vec::new();
        assert_eq!(bounded(&b"12345"[..], &mut output, 5, |_| Ok(())), Ok(5));
        output.clear();
        assert!(bounded(&b"123456"[..], &mut output, 5, |_| Ok(())).is_err());
        assert!(output.len() <= 5);
        let mut stream = std::io::repeat(0);
        assert!(bounded(&mut stream, &mut output, 65536, |_| Ok(())).is_err());
        assert!(output.len() <= 65536);
    }
}
