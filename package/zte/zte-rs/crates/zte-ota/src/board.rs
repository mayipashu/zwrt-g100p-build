// SPDX-License-Identifier: GPL-2.0-only
//! Hardware board, MTD flash layout (`compat_version`), and RAM headroom guard detection.

use std::fs;
use std::path::{Path, PathBuf};

use crate::semver::detect_current_version;

/// Required free RAM headroom above firmware image size (48 MiB for `/tmp` tmpfs + sysupgrade stage2 ramroot).
pub const RAM_GUARD_HEADROOM_BYTES: u64 = 48 * 1024 * 1024;

/// Parsed entry from `/proc/mtd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtdPartition {
    pub dev: String,
    pub size: u64,
    pub erasesize: u64,
    pub name: String,
}

/// RAM safety evaluation result (Anti-Brick Layer 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RamGuard {
    pub mem_total_bytes: u64,
    pub mem_available_bytes: u64,
    pub image_size_bytes: u64,
    pub headroom_bytes: u64,
    pub required_bytes: u64,
    pub enough_ram: bool,
    pub message: String,
}

/// Detected live hardware & firmware identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    pub board: String,
    pub board_raw: String,
    pub board_label: String,
    pub compat_version: Option<String>,
    pub layout_description: String,
    pub current_version: String,
    pub mem_total_bytes: u64,
    pub mem_available_bytes: u64,
}

/// Resolve an absolute Linux path against an optional test `sysroot`.
pub fn resolve_sysroot(sysroot: Option<&Path>, abs_path: &str) -> PathBuf {
    match sysroot {
        Some(root) if root != Path::new("/") => root.join(abs_path.trim_start_matches('/')),
        Some(_) => PathBuf::from(abs_path),
        None => PathBuf::from(abs_path),
    }
}

/// Normalize board compatible string to canonical ZWRT OTA key.
/// Specifically normalizes `zte,zxen-g100s-17n3` (and underscore variants) -> `zte,g100s-17n3`.
pub fn normalize_board(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('\0').trim();
    if trimmed.is_empty() {
        return "unknown".to_string();
    }
    let lowered = trimmed.to_ascii_lowercase();
    match lowered.as_str() {
        "zte,zxen-g100s-17n3" | "zte_zxen-g100s-17n3" | "zte_g100s-17n3" => {
            "zte,g100s-17n3".to_string()
        }
        "zte_g100p-17n3-256m" => "zte,g100p-17n3-256m".to_string(),
        "zte_g100p-17n6" | "zte,zxen-g100p-17n6" | "zte_zxen-g100p-17n6" => {
            "zte,g100p-17n6".to_string()
        }
        "zte_f7715tv3" => "zte,f7715tv3".to_string(),
        _ => lowered,
    }
}

/// Human-friendly device label for status output.
pub fn board_display_label(board: &str) -> &'static str {
    match board {
        "zte,g100s-17n3" => "ZTE G100S-17N3",
        "zte,g100p-17n3-256m" => "ZTE G100P-17N3 (256M)",
        "zte,g100p-17n6" => "ZTE G100P-17N6 (512M)",
        "zte,f7715tv3" => "ZTE F7715TV3 (256M)",
        _ => "Unknown ZTE Device",
    }
}

/// Detect raw board identifier from `/proc/device-tree/compatible` (first NUL-delimited entry)
/// with fallback to `/tmp/sysinfo/board_name`.
pub fn detect_board_raw(sysroot: Option<&Path>) -> Option<String> {
    let dt_path = resolve_sysroot(sysroot, "/proc/device-tree/compatible");
    if let Ok(raw) = fs::read(&dt_path) {
        if let Some(first) = raw
            .split(|&b| b == 0)
            .filter_map(|slice| std::str::from_utf8(slice).ok())
            .map(str::trim)
            .find(|s| !s.is_empty())
        {
            return Some(first.to_string());
        }
    }

    let sysinfo_path = resolve_sysroot(sysroot, "/tmp/sysinfo/board_name");
    if let Ok(text) = fs::read_to_string(&sysinfo_path) {
        let trimmed = text.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }

    None
}

/// Parse `/proc/mtd` lines into `MtdPartition` entries.
pub fn parse_proc_mtd(text: &str) -> Vec<MtdPartition> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("mtd") {
            continue;
        }
        let Some((dev, rest)) = trimmed.split_once(':') else {
            continue;
        };
        let mut fields = rest.split_whitespace();
        let Some(size_hex) = fields.next() else {
            continue;
        };
        let Some(erase_hex) = fields.next() else {
            continue;
        };
        let Ok(size) = u64::from_str_radix(size_hex, 16) else {
            continue;
        };
        let Ok(erasesize) = u64::from_str_radix(erase_hex, 16) else {
            continue;
        };
        let name = rest
            .split('"')
            .nth(1)
            .unwrap_or("")
            .trim()
            .to_string();
        out.push(MtdPartition {
            dev: dev.trim().to_string(),
            size,
            erasesize,
            name,
        });
    }
    out
}

/// Infer exact MTD flash layout `compat_version` and description for a normalized board.
///
/// Strict hardware mapping:
/// - `zte,g100p-17n6`: 16 MiB kernel, 464 MiB UBI, 256 KiB PEB, no rescue => "2.0"
/// - `zte,g100s-17n3`:
///   - `kernel=0x01000000` + `ubi=0x1d000000` (no `rescue`) => `"2.0"` (464 MiB UBI)
///   - `kernel=0x01000000` + `rescue=0x01000000` + `ubi=0x1c000000` => `"3.0"` (448 MiB UBI + Rescue)
/// - `zte,g100p-17n3-256m` or `zte,f7715tv3`:
///   - `kernel=0x01000000` + `ubi=0x0d500000` (no `rescue`) => `"1.0"` (256 MiB Flash / 213 MiB UBI)
pub fn infer_compat_version(board: &str, parts: &[MtdPartition]) -> (Option<String>, String) {
    let kernel = parts.iter().find(|p| p.name == "kernel");
    let ubi = parts.iter().find(|p| p.name == "ubi");
    let rescue = parts.iter().find(|p| p.name == "rescue");

    let (Some(k), Some(u)) = (kernel, ubi) else {
        return (None, "Unrecognized MTD partition table".to_string());
    };

    if k.size != 0x0100_0000 {
        return (
            None,
            format!("Unsupported kernel partition size (0x{:08x})", k.size),
        );
    }

    match board {
        "zte,g100p-17n6" => {
            if rescue.is_none() && u.size == 0x1d00_0000
                && k.erasesize == 0x40000 && u.erasesize == 0x40000
            {
                (Some("2.0".to_string()), "464 MiB UBI layout (compat 2.0)".to_string())
            } else {
                (None, "Unsupported G100P-17N6 flash layout".to_string())
            }
        }
        "zte,g100s-17n3" => {
            if rescue.is_none() && u.size == 0x1d00_0000 {
                (
                    Some("2.0".to_string()),
                    "464 MiB UBI layout (compat 2.0)".to_string(),
                )
            } else if let Some(r) = rescue {
                if r.size == 0x0100_0000 && u.size == 0x1c00_0000 {
                    (
                        Some("3.0".to_string()),
                        "448 MiB UBI + 16 MiB Rescue layout (compat 3.0)".to_string(),
                    )
                } else {
                    (
                        None,
                        format!(
                            "Unsupported G100S rescue/ubi layout (rescue=0x{:08x}, ubi=0x{:08x})",
                            r.size, u.size
                        ),
                    )
                }
            } else {
                (
                    None,
                    format!("Unsupported G100S UBI size (0x{:08x})", u.size),
                )
            }
        }
        "zte,g100p-17n3-256m" | "zte,f7715tv3" => {
            if rescue.is_none() && u.size == 0x0d50_0000 {
                (
                    Some("1.0".to_string()),
                    "256 MiB Flash / 213 MiB UBI layout (compat 1.0)".to_string(),
                )
            } else {
                (
                    None,
                    format!("Unsupported 256M UBI layout (ubi=0x{:08x})", u.size),
                )
            }
        }
        _ => (None, "Unsupported device board".to_string()),
    }
}

/// Parse `/proc/meminfo` and return `(mem_total_bytes, mem_available_bytes)`.
pub fn parse_proc_meminfo(text: &str) -> (u64, u64) {
    let mut mem_total_kib: Option<u64> = None;
    let mut mem_avail_kib: Option<u64> = None;
    let mut mem_free_kib: u64 = 0;
    let mut buffers_kib: u64 = 0;
    let mut cached_kib: u64 = 0;

    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else {
            continue;
        };
        let Some(val_str) = rest.split_whitespace().next() else {
            continue;
        };
        let Ok(kib) = val_str.parse::<u64>() else {
            continue;
        };
        match key.trim() {
            "MemTotal" => mem_total_kib = Some(kib),
            "MemAvailable" => mem_avail_kib = Some(kib),
            "MemFree" => mem_free_kib = kib,
            "Buffers" => buffers_kib = kib,
            "Cached" => cached_kib = kib,
            _ => {}
        }
    }

    let total_bytes = mem_total_kib.unwrap_or(0).saturating_mul(1024);
    let avail_kib =
        mem_avail_kib.unwrap_or_else(|| mem_free_kib.saturating_add(buffers_kib).saturating_add(cached_kib));
    let avail_bytes = avail_kib.saturating_mul(1024);
    (total_bytes, avail_bytes)
}

/// Evaluate RAM guard: reserve the staged archive, extracted parts and the recovery ramroot.
pub fn evaluate_ram_guard(
    mem_total_bytes: u64,
    mem_available_bytes: u64,
    image_size_bytes: u64,
) -> RamGuard {
    let required_bytes = image_size_bytes.saturating_mul(2).saturating_add(RAM_GUARD_HEADROOM_BYTES);
    let enough_ram = mem_available_bytes >= required_bytes;
    let avail_mib = mem_available_bytes / (1024 * 1024);
    let mib = 1024 * 1024;
    let req_mib = required_bytes.saturating_add(mib - 1) / mib;
    let message = if enough_ram {
        format!("可用内存 {avail_mib} MiB，需要 {req_mib} MiB。")
    } else {
        format!(
            "可用 {avail_mib} MiB，升级需要 {req_mib} MiB（含 48 MiB 系统预留）。请释放内存后重试。"
        )
    };
    RamGuard {
        mem_total_bytes,
        mem_available_bytes,
        image_size_bytes,
        headroom_bytes: RAM_GUARD_HEADROOM_BYTES,
        required_bytes,
        enough_ram,
        message,
    }
}

/// Detect complete board, MTD `compat_version`, current version, and RAM telemetry.
pub fn detect_device(sysroot: Option<&Path>) -> DeviceInfo {
    let board_raw = detect_board_raw(sysroot).unwrap_or_else(|| "unknown".to_string());
    let board = normalize_board(&board_raw);
    let board_label = board_display_label(&board).to_string();

    let mtd_path = resolve_sysroot(sysroot, "/proc/mtd");
    let (compat_version, layout_description) = match fs::read_to_string(&mtd_path) {
        Ok(text) => {
            let parts = parse_proc_mtd(&text);
            infer_compat_version(&board, &parts)
        }
        Err(_) => (None, "Unable to read /proc/mtd".to_string()),
    };

    let meminfo_path = resolve_sysroot(sysroot, "/proc/meminfo");
    let (mem_total_bytes, mem_available_bytes) = match fs::read_to_string(&meminfo_path) {
        Ok(text) => parse_proc_meminfo(&text),
        Err(_) => (0, 0),
    };

    let current_version = detect_current_version(sysroot);

    DeviceInfo {
        board,
        board_raw,
        board_label,
        compat_version,
        layout_description,
        current_version,
        mem_total_bytes,
        mem_available_bytes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_root(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "zte-ota-board-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("proc/device-tree")).unwrap();
        fs::create_dir_all(dir.join("tmp/sysinfo")).unwrap();
        fs::create_dir_all(dir.join("etc")).unwrap();
        dir
    }

    #[test]
    fn n6_requires_exact_geometry_and_no_rescue() {
        let id = "zte,g100p-17n6";
        assert_eq!(normalize_board("ZTE_G100P-17N6"), id);
        assert_eq!(normalize_board("zte,zxen-g100p-17n6"), id);
        assert!(board_display_label(id).contains("G100P-17N6"));
        let mtd = "mtd6: 01000000 00040000 \"kernel\"\nmtd7: 1d000000 00040000 \"ubi\"\n";
        assert_eq!(
            infer_compat_version(id, &parse_proc_mtd(mtd)).0.as_deref(),
            Some("2.0")
        );
        for bad in [
            mtd.replace("00040000", "00020000"),
            mtd.replace("1d000000", "0d500000"),
            format!("{mtd}mtd8: 01000000 00040000 \"rescue\"\n"),
        ] {
            assert_eq!(infer_compat_version(id, &parse_proc_mtd(&bad)).0, None);
        }
    }

    #[test]
    fn detects_g100s_464m_compat_2_0_and_normalizes_zxen() {
        let root = temp_root("g100s-20");
        fs::write(
            root.join("proc/device-tree/compatible"),
            b"zte,zxen-g100s-17n3\0zte,zx279133\0",
        )
        .unwrap();
        fs::write(
            root.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd0: 00100000 00020000 \"u-boot\"\n\
             mtd4: 01000000 00020000 \"kernel\"\n\
             mtd5: 1d000000 00020000 \"ubi\"\n",
        )
        .unwrap();
        fs::write(
            root.join("proc/meminfo"),
            "MemTotal:        475136 kB\nMemFree:         200000 kB\nMemAvailable:    280000 kB\n",
        )
        .unwrap();

        let dev = detect_device(Some(&root));
        assert_eq!(dev.board, "zte,g100s-17n3");
        assert_eq!(dev.board_raw, "zte,zxen-g100s-17n3");
        assert_eq!(dev.compat_version.as_deref(), Some("2.0"));
        assert_eq!(dev.mem_available_bytes, 280_000 * 1024);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn detects_g100s_448m_rescue_compat_3_0() {
        let root = temp_root("g100s-30");
        fs::write(
            root.join("proc/device-tree/compatible"),
            b"zte,g100s-17n3\0zte,zx279133\0",
        )
        .unwrap();
        fs::write(
            root.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd4: 01000000 00020000 \"kernel\"\n\
             mtd5: 01000000 00020000 \"rescue\"\n\
             mtd6: 1c000000 00020000 \"ubi\"\n",
        )
        .unwrap();

        let dev = detect_device(Some(&root));
        assert_eq!(dev.board, "zte,g100s-17n3");
        assert_eq!(dev.compat_version.as_deref(), Some("3.0"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn detects_g100p_and_f7715tv3_256m_compat_1_0_with_sysinfo_fallback() {
        let root_p = temp_root("g100p-10");
        // No /proc/device-tree/compatible -> falls back to /tmp/sysinfo/board_name
        fs::write(root_p.join("tmp/sysinfo/board_name"), "zte,g100p-17n3-256m\n").unwrap();
        fs::write(
            root_p.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd4: 01000000 00020000 \"kernel\"\n\
             mtd5: 0d500000 00020000 \"ubi\"\n",
        )
        .unwrap();
        let dev_p = detect_device(Some(&root_p));
        assert_eq!(dev_p.board, "zte,g100p-17n3-256m");
        assert_eq!(dev_p.compat_version.as_deref(), Some("1.0"));
        let _ = fs::remove_dir_all(&root_p);

        let root_f = temp_root("f7715-10");
        fs::write(
            root_f.join("proc/device-tree/compatible"),
            b"zte,f7715tv3\0zte,zx279133\0",
        )
        .unwrap();
        fs::write(
            root_f.join("proc/mtd"),
            "dev:    size   erasesize  name\n\
             mtd4: 01000000 00020000 \"kernel\"\n\
             mtd5: 0d500000 00020000 \"ubi\"\n",
        )
        .unwrap();
        let dev_f = detect_device(Some(&root_f));
        assert_eq!(dev_f.board, "zte,f7715tv3");
        assert_eq!(dev_f.compat_version.as_deref(), Some("1.0"));
        let _ = fs::remove_dir_all(&root_f);
    }

    #[test]
    fn ram_guard_reserves_archive_and_extraction_plus_headroom() {
        let image_size = 35 * 1024 * 1024; // 35 MiB
        let required = 2 * image_size + RAM_GUARD_HEADROOM_BYTES; // 118 MiB

        let pass = evaluate_ram_guard(256 * 1024 * 1024, required, image_size);
        assert!(pass.enough_ram);
        assert_eq!(pass.required_bytes, required);

        let fail = evaluate_ram_guard(256 * 1024 * 1024, required - 1, image_size);
        assert!(!fail.enough_ram);
        assert!(fail.message.contains("48 MiB"));
    }
}
