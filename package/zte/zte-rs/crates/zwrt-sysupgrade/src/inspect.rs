// SPDX-License-Identifier: GPL-2.0-only
//! Image inspection, board compatibility, `compat_version`, SHA-256, FIT kernel,
//! and SquashFS `hsqs` verification for both ZWRT-OS 2.0 and v1.5.0 OpenWrt/iStoreOS `.bin` images.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use zte_sys::json::JsonWriter;

use crate::crypto::sha256_reader_range;
use crate::fwtool::{parse_fwtool_trailer, FwtoolMetadata};
use crate::tar::{read_entry_bytes, scan_tar, TarEntry};

/// Big-endian Flattened Device Tree (FIT) magic `0xd00dfeed`.
pub const FIT_MAGIC: [u8; 4] = [0xd0, 0x0d, 0xfe, 0xed];
/// Little-endian SquashFS superblock magic `"hsqs"`.
pub const SQUASHFS_MAGIC: [u8; 4] = *b"hsqs";
/// G100S/G100P U-Boot kernel read window ceiling (15 MiB = `0xf00000`).
pub const MAX_KERNEL_FIT_BYTES: u64 = 15 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtdPartition {
    pub index: u32,
    pub size: u64,
    pub erasesize: u64,
    pub name: String,
    pub writeable: bool,
}

#[derive(Debug, Clone, Default)]
pub struct DeviceContext {
    pub compatibles: Vec<String>,
    pub primary_board: Option<String>,
    pub mtd_partitions: Vec<MtdPartition>,
    pub detected_compat_version: Option<String>,
}

impl DeviceContext {
    /// Detect board compatible strings and MTD flash layout from `<sysroot>`.
    pub fn detect(sysroot: &Path, board_override: Option<&str>) -> Self {
        let mut ctx = Self::default();

        if let Some(ov) = board_override {
            let trimmed = ov.trim();
            if !trimmed.is_empty() {
                ctx.compatibles.push(trimmed.to_string());
                ctx.primary_board = Some(trimmed.to_string());
            }
        } else {
            let dt_path = resolve_in_root(sysroot, "/proc/device-tree/compatible");
            if let Ok(raw) = fs::read(&dt_path) {
                for slice in raw.split(|&b| b == 0) {
                    if let Ok(s) = std::str::from_utf8(slice) {
                        let t = s.trim();
                        if !t.is_empty() {
                            ctx.compatibles.push(t.to_string());
                        }
                    }
                }
                ctx.primary_board = ctx.compatibles.first().cloned();
            }
        }

        let mtd_path = resolve_in_root(sysroot, "/proc/mtd");
        if let Ok(text) = fs::read_to_string(&mtd_path) {
            ctx.mtd_partitions = parse_proc_mtd(&text, sysroot);
            ctx.detected_compat_version = infer_layout_compat(&ctx.mtd_partitions);
        }

        ctx
    }

    pub fn find_mtd(&self, name: &str) -> Option<&MtdPartition> {
        self.mtd_partitions.iter().find(|p| p.name == name)
    }
}

pub fn resolve_in_root(sysroot: &Path, abs: &str) -> PathBuf {
    if sysroot == Path::new("/") {
        PathBuf::from(abs)
    } else {
        sysroot.join(abs.trim_start_matches('/'))
    }
}

pub fn parse_proc_mtd(text: &str, sysroot: &Path) -> Vec<MtdPartition> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed.strip_prefix("mtd") else {
            continue;
        };
        let Some((idx_str, after_colon)) = rest.split_once(':') else {
            continue;
        };
        let Ok(index) = idx_str.parse::<u32>() else {
            continue;
        };
        let mut parts = after_colon.split_whitespace();
        let Some(sz_hex) = parts.next() else {
            continue;
        };
        let Some(es_hex) = parts.next() else {
            continue;
        };
        let Ok(size) = u64::from_str_radix(sz_hex, 16) else {
            continue;
        };
        let Ok(erasesize) = u64::from_str_radix(es_hex, 16) else {
            continue;
        };
        let name_raw = after_colon
            .split('"')
            .nth(1)
            .unwrap_or("")
            .trim()
            .to_string();

        // Check /sys/class/mtd/mtdN/flags bit 0x400 (MTD_WRITEABLE) if present
        let flags_path = resolve_in_root(sysroot, &format!("/sys/class/mtd/mtd{index}/flags"));
        let writeable = match fs::read_to_string(&flags_path) {
            Ok(raw) => {
                let s = raw.trim();
                let parsed = if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                    u64::from_str_radix(hex, 16).ok()
                } else {
                    s.parse::<u64>().ok()
                };
                parsed.map(|f| (f & 0x400) != 0).unwrap_or(true)
            }
            Err(_) => true,
        };

        out.push(MtdPartition {
            index,
            size,
            erasesize,
            name: name_raw,
            writeable,
        });
    }
    out
}

/// Infer G100S/G100P flash layout `compat_version` directly from `/proc/mtd` sizes
/// (matching `target/linux/zte/base-files/lib/upgrade/platform.sh`).
pub fn infer_layout_compat(parts: &[MtdPartition]) -> Option<String> {
    let kernel = parts.iter().find(|p| p.name == "kernel")?;
    let ubi = parts.iter().find(|p| p.name == "ubi")?;
    let rescue = parts.iter().find(|p| p.name == "rescue");

    if kernel.size == 0x0100_0000 {
        if rescue.is_none() && ubi.size == 0x1d00_0000 {
            return Some("2.0".to_string()); // G100S-17N3 464 MiB UBI
        }
        if let Some(r) = rescue {
            if r.size == 0x0100_0000 && ubi.size == 0x1c00_0000 {
                return Some("3.0".to_string()); // G100S-17N3 448 MiB UBI + rescue
            }
        }
        if rescue.is_none() && ubi.size == 0x0d50_0000 {
            return Some("1.0".to_string()); // G100P-17N3 256 MiB Flash (213 MiB UBI)
        }
    }
    None
}

/// Normalize board identifiers (`zte,g100s-17n3` <-> `zte_g100s-17n3`, `zte,zxen-g100s-17n3`).
pub fn canonical_board_id(raw: &str) -> String {
    let norm = raw.trim().replace(',', "_");
    match norm.as_str() {
        "zte_zxen-g100s-17n3" => "zte_g100s-17n3".to_string(),
        _ => norm,
    }
}

#[derive(Debug, Clone)]
pub struct InspectOptions {
    pub sysroot: PathBuf,
    pub board_override: Option<String>,
    pub expected_sha256: Option<String>,
    pub require_device_match: bool,
    pub force: bool,
}

impl Default for InspectOptions {
    fn default() -> Self {
        Self {
            sysroot: PathBuf::from("/"),
            board_override: None,
            expected_sha256: None,
            require_device_match: false,
            force: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ImageInspection {
    pub image_path: PathBuf,
    pub file_size: u64,
    pub image_sha256: String,
    pub board_dir: String,
    pub control_board: String,
    pub control_fields: BTreeMap<String, String>,
    pub kernel_entry: TarEntry,
    pub kernel_sha256: String,
    pub root_entry: TarEntry,
    pub root_sha256: String,
    pub fwtool: Option<FwtoolMetadata>,
    pub image_compat_version: Option<String>,
    pub device_board: Option<String>,
    pub device_compat_version: Option<String>,
    pub board_check: String,
    pub compat_check: String,
    pub image_format: String,
}

impl ImageInspection {
    pub fn to_json(&self) -> String {
        let mut jw = JsonWriter::with_capacity(2048);
        jw.begin_obj();
        jw.kv_str("schema", "zwrt-sysupgrade-inspect/v1");
        jw.kv_bool("valid", true);
        jw.kv_str("image_format", &self.image_format);
        jw.kv_str("path", &self.image_path.to_string_lossy());
        jw.kv_u64("file_size", self.file_size);
        jw.kv_str("sha256", &self.image_sha256);
        jw.kv_str("board_dir", &self.board_dir);
        jw.kv_str("board", &self.control_board);
        jw.kv_opt_str("compat_version", self.image_compat_version.as_deref());

        jw.key_obj("kernel");
        jw.kv_str("tar_path", &self.kernel_entry.name);
        jw.kv_u64("offset", self.kernel_entry.data_offset);
        jw.kv_u64("size", self.kernel_entry.size);
        jw.kv_str("magic", "fit:0xd00dfeed");
        jw.kv_str("sha256", &self.kernel_sha256);
        jw.end_obj();

        jw.key_obj("root");
        jw.kv_str("tar_path", &self.root_entry.name);
        jw.kv_u64("offset", self.root_entry.data_offset);
        jw.kv_u64("size", self.root_entry.size);
        jw.kv_str("magic", "squashfs:hsqs");
        jw.kv_str("sha256", &self.root_sha256);
        jw.end_obj();

        jw.key_obj("device");
        jw.kv_opt_str("detected_board", self.device_board.as_deref());
        jw.kv_opt_str("detected_compat_version", self.device_compat_version.as_deref());
        jw.kv_str("board_check", &self.board_check);
        jw.kv_str("compat_check", &self.compat_check);
        jw.end_obj();

        if let Some(fw) = &self.fwtool {
            jw.key_obj("fwtool");
            jw.kv_bool("crc_valid", fw.crc_valid);
            jw.kv_u64("trailer_offset", fw.trailer_offset);
            jw.kv_u64("trailer_len", fw.trailer_len as u64);
            jw.kv_opt_str("dist", fw.dist.as_deref());
            jw.kv_opt_str("version", fw.version.as_deref());
            jw.kv_opt_str("revision", fw.revision.as_deref());
            jw.kv_opt_str("target", fw.target.as_deref());
            jw.kv_opt_str("board", fw.board.as_deref());
            jw.kv_opt_str("compat_version", fw.compat_version.as_deref());
            jw.key_arr("supported_devices");
            for d in fw.effective_supported_devices() {
                jw.val_str(d);
            }
            jw.end_arr();
            jw.end_obj();
        } else {
            jw.kv_null("fwtool");
        }

        jw.end_obj();
        jw.into_string()
    }

    pub fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "Image       : {} ({} bytes)\n",
            self.image_path.display(),
            self.file_size
        ));
        out.push_str(&format!("Format      : {}\n", self.image_format));
        out.push_str(&format!("SHA-256     : {}\n", self.image_sha256));
        out.push_str(&format!(
            "Board       : {} (dir={}, check={})\n",
            self.control_board, self.board_dir, self.board_check
        ));
        out.push_str(&format!(
            "Compat Ver  : {} (device={}, check={})\n",
            self.image_compat_version.as_deref().unwrap_or("none"),
            self.device_compat_version.as_deref().unwrap_or("unknown"),
            self.compat_check
        ));
        out.push_str(&format!(
            "Kernel FIT  : {} bytes (sha256={})\n",
            self.kernel_entry.size, self.kernel_sha256
        ));
        out.push_str(&format!(
            "RootFS hsqs : {} bytes (sha256={})\n",
            self.root_entry.size, self.root_sha256
        ));
        if let Some(fw) = &self.fwtool {
            out.push_str(&format!(
                "fwtool      : CRC OK dist={} version={} revision={} target={}\n",
                fw.dist.as_deref().unwrap_or("-"),
                fw.version.as_deref().unwrap_or("-"),
                fw.revision.as_deref().unwrap_or("-"),
                fw.target.as_deref().unwrap_or("-"),
            ));
        }
        out
    }
}

/// Inspect and verify a ZWRT-OS 2.0 or v1.5.0 OpenWrt/iStoreOS `.bin` sysupgrade tarball.
pub fn inspect_image(path: &Path, opts: &InspectOptions) -> Result<ImageInspection, String> {
    let mut file = File::open(path)
        .map_err(|e| format!("cannot open sysupgrade image {}: {e}", path.display()))?;
    let file_size = file
        .metadata()
        .map_err(|e| format!("cannot stat {}: {e}", path.display()))?
        .len();
    if file_size < 1024 {
        return Err(format!("image too small ({file_size} bytes)"));
    }

    // Guard against accidentally flashing a raw FIT (.itb / initramfs) image
    let mut head4 = [0u8; 4];
    file.read_exact(&mut head4)
        .map_err(|e| format!("failed to read image header: {e}"))?;
    if head4 == FIT_MAGIC {
        return Err(
            "refusing raw FIT/initramfs image (0xd00dfeed); supply a *-squashfs-sysupgrade.bin tar archive"
                .to_string(),
        );
    }

    // Parse & verify fwtool trailer if present (strictly rejects corrupted CRC!)
    let fwtool = parse_fwtool_trailer(&mut file, file_size)?;
    let tar_limit = fwtool
        .as_ref()
        .map(|m| m.trailer_offset)
        .unwrap_or(file_size);

    // Scan POSIX ustar tar entries without buffering SquashFS into RAM
    let tar_index = scan_tar(&mut file, tar_limit)?;

    // Locate sysupgrade-<board>/CONTROL
    let control_entry = tar_index
        .entries
        .iter()
        .find(|e| e.is_file() && e.name.starts_with("sysupgrade-") && e.name.ends_with("/CONTROL"))
        .ok_or_else(|| "missing sysupgrade-<board>/CONTROL inside tar archive".to_string())?
        .clone();

    let board_dir = control_entry
        .name
        .strip_suffix("/CONTROL")
        .ok_or_else(|| "invalid CONTROL path".to_string())?
        .to_string();
    let expected_kernel_path = format!("{board_dir}/kernel");
    let expected_root_path = format!("{board_dir}/root");

    let kernel_entry = tar_index
        .entries
        .iter()
        .find(|e| e.is_file() && e.name == expected_kernel_path)
        .ok_or_else(|| format!("missing {expected_kernel_path} inside tar archive"))?
        .clone();
    let root_entry = tar_index
        .entries
        .iter()
        .find(|e| e.is_file() && e.name == expected_root_path)
        .ok_or_else(|| format!("missing {expected_root_path} inside tar archive"))?
        .clone();

    // Parse CONTROL key=value fields
    let ctrl_raw = read_entry_bytes(&mut file, &control_entry, 16_384)
        .map_err(|e| format!("failed to read CONTROL: {e}"))?;
    let ctrl_str = String::from_utf8(ctrl_raw)
        .map_err(|_| "CONTROL file is not valid UTF-8".to_string())?;
    let mut control_fields = BTreeMap::new();
    for line in ctrl_str.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            control_fields.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    let control_board = control_fields
        .get("BOARD")
        .cloned()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "CONTROL is missing required BOARD=<name> field".to_string())?;

    // Verify kernel sanity: non-zero, <= 15 MiB U-Boot read window, FIT magic 0xd00dfeed
    if kernel_entry.size == 0 {
        return Err("kernel image inside sysupgrade tar is empty (0 bytes)".to_string());
    }
    if kernel_entry.size > MAX_KERNEL_FIT_BYTES {
        return Err(format!(
            "kernel FIT size ({} B) exceeds 15 MiB U-Boot read window ({} B)",
            kernel_entry.size, MAX_KERNEL_FIT_BYTES
        ));
    }
    let mut k_magic = [0u8; 4];
    file.seek(SeekFrom::Start(kernel_entry.data_offset))
        .and_then(|_| file.read_exact(&mut k_magic))
        .map_err(|e| format!("failed to read kernel magic: {e}"))?;
    if k_magic != FIT_MAGIC {
        return Err(format!(
            "invalid kernel magic: expected FIT 0xd00dfeed, got 0x{:02x}{:02x}{:02x}{:02x}",
            k_magic[0], k_magic[1], k_magic[2], k_magic[3]
        ));
    }

    // Verify root sanity: non-zero, SquashFS magic `hsqs`, fits strictly before fwtool trailer
    if root_entry.size < 96 {
        return Err(format!(
            "root image too small to be valid SquashFS ({} bytes)",
            root_entry.size
        ));
    }
    if root_entry.data_offset + root_entry.size > tar_limit {
        return Err("root image overlaps fwtool trailer or exceeds file length".to_string());
    }
    let mut r_magic = [0u8; 4];
    file.seek(SeekFrom::Start(root_entry.data_offset))
        .and_then(|_| file.read_exact(&mut r_magic))
        .map_err(|e| format!("failed to read rootfs magic: {e}"))?;
    if r_magic != SQUASHFS_MAGIC {
        return Err(format!(
            "invalid rootfs magic: expected SquashFS 'hsqs', got {:?}",
            r_magic
        ));
    }

    // Streaming SHA-256 verification
    let kernel_sha256 = sha256_reader_range(&mut file, kernel_entry.data_offset, kernel_entry.size)
        .map_err(|e| format!("failed to hash kernel: {e}"))?;
    let root_sha256 = sha256_reader_range(&mut file, root_entry.data_offset, root_entry.size)
        .map_err(|e| format!("failed to hash rootfs: {e}"))?;
    let image_sha256 = sha256_reader_range(&mut file, 0, file_size)
        .map_err(|e| format!("failed to hash image: {e}"))?;

    if let Some(exp) = &opts.expected_sha256 {
        if !exp.eq_ignore_ascii_case(&image_sha256) {
            return Err(format!(
                "image SHA-256 mismatch (got={image_sha256}, expected={exp})"
            ));
        }
    }
    if let Some(exp_k) = control_fields.get("KERNEL_SHA256") {
        if !exp_k.eq_ignore_ascii_case(&kernel_sha256) {
            return Err(format!(
                "CONTROL KERNEL_SHA256 mismatch (got={kernel_sha256}, expected={exp_k})"
            ));
        }
    }
    if let Some(exp_r) = control_fields.get("ROOT_SHA256") {
        if !exp_r.eq_ignore_ascii_case(&root_sha256) {
            return Err(format!(
                "CONTROL ROOT_SHA256 mismatch (got={root_sha256}, expected={exp_r})"
            ));
        }
    }

    let image_compat_version = fwtool
        .as_ref()
        .and_then(|f| f.compat_version.clone())
        .or_else(|| control_fields.get("COMPAT_VERSION").cloned());

    // Identify whether image is ZWRT-OS 2.0 or OpenWrt/iStoreOS v1.5.0 tarball
    let image_format = match fwtool.as_ref().and_then(|f| f.dist.as_deref()) {
        Some(d) if d.to_ascii_lowercase().contains("zwrt") => "zwrt-os-2.0-sysupgrade-tar".to_string(),
        Some(d) => format!("openwrt-sysupgrade-tar ({d})"),
        None => "zwrt-sysupgrade-tar".to_string(),
    };

    // Cross-check current device board & flash layout compat_version
    let dev = DeviceContext::detect(&opts.sysroot, opts.board_override.as_deref());
    let board_check = if let Some(ref dev_board) = dev.primary_board {
        let dev_canon = canonical_board_id(dev_board);
        let ctrl_canon = canonical_board_id(&control_board);
        let mut matched = dev_canon == ctrl_canon;
        if !matched {
            if let Some(fw) = &fwtool {
                for cand in fw.effective_supported_devices() {
                    if canonical_board_id(cand) == dev_canon
                        || dev.compatibles.iter().any(|c| c == cand)
                    {
                        matched = true;
                        break;
                    }
                }
            }
        }
        if matched {
            "matched".to_string()
        } else if opts.force {
            format!("forced-mismatch (device={dev_board}, image={control_board})")
        } else {
            return Err(format!(
                "board mismatch: device is '{dev_board}' (compatibles={:?}), image BOARD is '{control_board}'",
                dev.compatibles
            ));
        }
    } else if opts.require_device_match && !opts.force {
        return Err("cannot detect device board from /proc/device-tree/compatible".to_string());
    } else {
        "skipped-off-device".to_string()
    };

    let compat_check = match (&dev.detected_compat_version, &image_compat_version) {
        (Some(dev_cv), Some(img_cv)) => {
            if dev_cv == img_cv {
                "matched".to_string()
            } else if opts.force {
                format!("forced-mismatch (device={dev_cv}, image={img_cv})")
            } else {
                return Err(format!(
                    "compat_version mismatch: flash layout requires '{dev_cv}', image has '{img_cv}' (refusing cross-layout flash)"
                ));
            }
        }
        (Some(dev_cv), None) => {
            if opts.force {
                format!("forced-missing-compat (device={dev_cv})")
            } else {
                return Err(format!(
                    "device flash layout requires compat_version '{dev_cv}', but image has no compat_version metadata"
                ));
            }
        }
        (None, Some(_)) => "skipped-no-mtd-layout".to_string(),
        (None, None) => "none".to_string(),
    };

    Ok(ImageInspection {
        image_path: path.to_path_buf(),
        file_size,
        image_sha256,
        board_dir,
        control_board,
        control_fields,
        kernel_entry,
        kernel_sha256,
        root_entry,
        root_sha256,
        fwtool,
        image_compat_version,
        device_board: dev.primary_board,
        device_compat_version: dev.detected_compat_version,
        board_check,
        compat_check,
        image_format,
    })
}
