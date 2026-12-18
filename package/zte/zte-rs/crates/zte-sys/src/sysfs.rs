// SPDX-License-Identifier: GPL-2.0-only
//! Fast zero-fork /proc, /sys, /sys/kernel/debug readers with ZTE_SYSROOT test support.

use std::fs;
use std::path::{Path, PathBuf};

pub fn sysroot() -> Option<String> {
    std::env::var("ZTE_SYSROOT").ok().filter(|s| !s.is_empty())
}

pub fn resolve_path(abs_path: &str) -> PathBuf {
    if let Some(root) = sysroot() {
        let stripped = abs_path.trim_start_matches('/');
        Path::new(&root).join(stripped)
    } else {
        PathBuf::from(abs_path)
    }
}

pub fn read_trimmed(abs_path: &str) -> Option<String> {
    let text = fs::read_to_string(resolve_path(abs_path)).ok()?;
    Some(text.trim().to_string())
}

pub fn read_text(abs_path: &str) -> Option<String> {
    fs::read_to_string(resolve_path(abs_path)).ok()
}

pub fn read_u64(abs_path: &str) -> Option<u64> {
    read_trimmed(abs_path)?.parse::<u64>().ok()
}

pub fn read_i64(abs_path: &str) -> Option<i64> {
    read_trimmed(abs_path)?.parse::<i64>().ok()
}

pub fn write_text(abs_path: &str, data: &str) -> std::io::Result<()> {
    fs::write(resolve_path(abs_path), data)
}

pub fn path_exists(abs_path: &str) -> bool {
    resolve_path(abs_path).exists()
}
