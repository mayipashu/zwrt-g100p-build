// SPDX-License-Identifier: GPL-2.0-only
//! Runtime board detection from `/proc/device-tree/compatible` (with overridable path).

use std::fs;
use std::path::Path;

use zte_sys::sysfs::resolve_path;

use crate::boards::{BoardProfile, ALL_BOARDS};

/// Default Linux device-tree compatible property path.
pub const DEFAULT_COMPATIBLE_PATH: &str = "/proc/device-tree/compatible";

/// Parse raw bytes from `/proc/device-tree/compatible` (NUL-separated C strings,
/// or newline/comma-separated text in synthetic fixtures).
pub fn parse_compatible_bytes(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    for chunk in bytes.split(|&b| b == 0 || b == b'\n' || b == b'\r') {
        if let Ok(text) = std::str::from_utf8(chunk) {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
        }
    }
    out
}

/// Look up a board profile from an explicit compatible string, alias, or short slug.
pub fn find_board(id: &str) -> Option<&'static BoardProfile> {
    ALL_BOARDS.iter().find(|b| b.matches_id(id))
}

/// Resolve the most specific matching board from a device-tree compatible list.
/// Entries earlier in `/proc/device-tree/compatible` are more specific than generic SoC entries.
pub fn detect_board_from_compat(compat_entries: &[String]) -> Option<&'static BoardProfile> {
    for entry in compat_entries {
        if let Some(board) = find_board(entry) {
            return Some(board);
        }
    }
    None
}

/// Read compatible strings from an explicit path (overridable for unit tests and host inspection).
pub fn read_compatible_list(path: &Path) -> std::io::Result<Vec<String>> {
    let bytes = fs::read(path)?;
    Ok(parse_compatible_bytes(&bytes))
}

/// Detect the active board profile by reading a specific device-tree compatible file.
pub fn detect_board_from_path(path: &Path) -> Option<&'static BoardProfile> {
    let entries = read_compatible_list(path).ok()?;
    detect_board_from_compat(&entries)
}

/// Detect the active board from `/proc/device-tree/compatible` (respecting `ZTE_SYSROOT`).
pub fn detect_board() -> Option<&'static BoardProfile> {
    let path = resolve_path(DEFAULT_COMPATIBLE_PATH);
    detect_board_from_path(&path)
}

/// Return all built-in declarative board profiles.
pub const fn all_boards() -> &'static [BoardProfile] {
    ALL_BOARDS
}
