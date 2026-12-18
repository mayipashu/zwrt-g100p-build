// SPDX-License-Identifier: GPL-2.0-only
//! Radio calibration (caldata / factory EEPROM) bootstrap invoking `zte-hw-utils`
//! before bringing up MT7993 BE3600 / MT7916 Wi-Fi radios.

use std::fs;
use std::path::{Path, PathBuf};
use zte_hw_utils::caldata::{
    eeprom::{
        fmt_mac, is_mtk_eeprom_magic, maybe_patch_placeholder_mac, MT_EE_MAC_ADDR, MT_EE_MAC_ADDR2,
    },
    extract_caldata_from_buffer,
    jffs2::extract_jffs2_file,
    sys::{read_board_factory_mac, slurp_mtd_by_name, slurp_readonly, write_atomic},
};
use zte_sys::json::JsonWriter;
use zte_sys::sysfs::resolve_path;

pub const MT7993_EEPROM_PATH: &str = "/lib/firmware/mediatek/mt7996/g100s-17n3-eeprom.bin";
pub const MT7993_ROM_FALLBACK: &str = "/lib/firmware/mediatek/mt7996/mt7990_eeprom_2i5i.bin";
pub const MT7993_EEPROM_LEN: usize = 7680;

/// Caldata bootstrap state reported before bringing up Wi-Fi radios.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaldataStatus {
    /// Valid factory caldata already present at firmware path.
    AlreadyPresent,
    /// Freshly extracted from MTD/JFFS2 via `zte-hw-utils` and atomically installed.
    Extracted,
    /// MTD unavailable; safe ROM fallback EEPROM is present.
    RomFallback,
    /// Neither factory caldata nor ROM fallback could be verified.
    Missing,
}

impl CaldataStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CaldataStatus::AlreadyPresent => "present",
            CaldataStatus::Extracted => "extracted",
            CaldataStatus::RomFallback => "rom-fallback",
            CaldataStatus::Missing => "missing",
        }
    }

    pub fn is_ready(self) -> bool {
        !matches!(self, CaldataStatus::Missing)
    }
}

/// Structured result of caldata check/extraction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaldataReport {
    pub status: CaldataStatus,
    pub path: String,
    pub size_bytes: usize,
    pub chip_id: Option<String>,
    pub mac_2g: Option<String>,
    pub mac_5g: Option<String>,
    pub source: String,
    pub logs: Vec<String>,
}

impl CaldataReport {
    pub fn write_json(&self, w: &mut JsonWriter) {
        w.begin_obj();
        w.kv_str("status", self.status.as_str());
        w.kv_bool("ready", self.status.is_ready());
        w.kv_str("path", &self.path);
        w.kv_u64("size_bytes", self.size_bytes as u64);
        w.kv_opt_str("chip_id", self.chip_id.as_deref());
        w.kv_opt_str("mac_2g", self.mac_2g.as_deref());
        w.kv_opt_str("mac_5g", self.mac_5g.as_deref());
        w.kv_str("source", &self.source);
        w.end_obj();
    }
}

/// Check for MediaTek MT7993/MT7990 (`0x7993`/`0x7990`) OR legacy MT7916/MT7915 EEPROM magic.
pub fn is_supported_mtk_eeprom(buf: &[u8]) -> bool {
    if is_mtk_eeprom_magic(buf) {
        return true;
    }
    buf.len() >= 4 && buf[1] == 0x79 && matches!(buf[0], 0x93 | 0x90 | 0x92 | 0x96)
}

/// Format little-endian 16-bit MediaTek EEPROM chip ID (`[0x93, 0x79]` -> `"0x7993"`).
pub fn read_chip_id_hex(buf: &[u8]) -> Option<String> {
    if buf.len() < 2 {
        return None;
    }
    Some(format!("0x{:02x}{:02x}", buf[1], buf[0]))
}

/// Parse factory Wi-Fi Band 0 (tag 0x0101 = 257) & Band 1 (tag 0x0102 = 258) MACs from `TAGH0201`
/// paramtag data (matching `11-mt76-caldata` on G100S-17N3 / G100P-17N3).
pub fn parse_mt7993_paramtag_macs(buf: &[u8]) -> (Option<[u8; 6]>, Option<[u8; 6]>) {
    const MAGIC: &[u8; 8] = b"TAGH0201";
    if buf.len() < 26 {
        return (None, None);
    }
    let mut pos = None;
    for i in 0..=buf.len() - 20 {
        if &buf[i..i + 8] == MAGIC {
            pos = Some(i + 20);
        }
    }
    let Some(mut cur) = pos else {
        return (None, None);
    };

    let mut mac0 = None;
    let mut mac1 = None;
    while cur + 6 <= buf.len() {
        let valid = |p: usize| -> bool {
            if p + 6 > buf.len() {
                return false;
            }
            let t = u16::from_le_bytes([buf[p], buf[p + 1]]);
            let l = u16::from_le_bytes([buf[p + 2], buf[p + 3]]);
            let m = u16::from_le_bytes([buf[p + 4], buf[p + 5]]);
            t > 0 && t < 65535 && l > 0 && l <= 256 && l == m && (p + 6 + l as usize <= buf.len())
        };
        if !valid(cur) {
            if valid(cur + 1) {
                cur += 1;
            } else if valid(cur + 2) {
                cur += 2;
            } else if valid(cur + 3) {
                cur += 3;
            } else {
                break;
            }
        }
        let tag = u16::from_le_bytes([buf[cur], buf[cur + 1]]);
        let vlen = u16::from_le_bytes([buf[cur + 2], buf[cur + 3]]) as usize;
        let val = &buf[cur + 6..cur + 6 + vlen];
        if (tag == 257 || tag == 258) && vlen >= 6 && is_unicast_nonzero(&val[..6]) {
            let mut m = [0u8; 6];
            m.copy_from_slice(&val[..6]);
            if tag == 257 {
                mac0 = Some(m);
            } else {
                mac1 = Some(m);
            }
        }
        cur += 6 + vlen;
    }
    (mac0, mac1)
}

fn is_unicast_nonzero(mac: &[u8]) -> bool {
    mac.len() >= 6
        && (mac[0] & 0x01) == 0
        && (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) != 0
        && (mac[0] & mac[1] & mac[2] & mac[3] & mac[4] & mac[5]) != 0xff
}

/// Pure buffer-level caldata extractor leveraging `zte-hw-utils`:
/// handles MT7993 7680-byte raw/JFFS2 caldata (`0x7993`) AND legacy MT7916/MT7915 via `zte_hw_utils`.
pub fn extract_mt799x_from_buffer<F>(
    part_buf: &[u8],
    fetch_base_mac: F,
) -> Option<(Vec<u8>, String, Vec<String>)>
where
    F: FnOnce() -> Option<[u8; 6]>,
{
    // 1. Direct MT7993/MT7990 raw EEPROM at offset 0 (7680 bytes)
    if part_buf.len() >= MT7993_EEPROM_LEN
        && part_buf[1] == 0x79
        && matches!(part_buf[0], 0x93 | 0x90 | 0x92 | 0x96)
    {
        let mut cal = part_buf[..MT7993_EEPROM_LEN].to_vec();
        let logs = maybe_patch_placeholder_mac(&mut cal, fetch_base_mac);
        return Some((cal, "raw-mt7993".to_string(), logs));
    }

    // 2. JFFS2 `/caldata` extraction via `zte-hw-utils` JFFS2 reader (supports MT7993 7680 B!)
    if let Some(jffs_cal) = extract_jffs2_file(part_buf, "caldata") {
        if jffs_cal.len() >= MT7993_EEPROM_LEN
            && jffs_cal[1] == 0x79
            && matches!(jffs_cal[0], 0x93 | 0x90 | 0x92 | 0x96)
        {
            let mut cal = jffs_cal[..MT7993_EEPROM_LEN].to_vec();
            let mut logs = Vec::new();
            // Also check embedded `paramtag` inside same JFFS2 partition for explicit 0x0101/0x0102 MACs
            if let Some(ptag) = extract_jffs2_file(part_buf, "paramtag") {
                let (m0, m1) = parse_mt7993_paramtag_macs(&ptag);
                if let Some(m) = m0 {
                    cal[MT_EE_MAC_ADDR..MT_EE_MAC_ADDR + 6].copy_from_slice(&m);
                    logs.push(format!("patched MT7993 Band0 MAC from paramtag: {}", fmt_mac(&m)));
                }
                if let Some(m) = m1 {
                    cal[MT_EE_MAC_ADDR2..MT_EE_MAC_ADDR2 + 6].copy_from_slice(&m);
                    logs.push(format!("patched MT7993 Band1 MAC from paramtag: {}", fmt_mac(&m)));
                }
            }
            let mut extra_logs = maybe_patch_placeholder_mac(&mut cal, fetch_base_mac);
            logs.append(&mut extra_logs);
            return Some((cal, "jffs2-mt7993".to_string(), logs));
        }
    }

    // 3. Standard MT7916/MT7915/MT7981/MT7986 extraction via `zte_hw_utils::caldata`
    if let Some((cal, kind, logs)) =
        extract_caldata_from_buffer(part_buf, "caldata", fetch_base_mac)
    {
        let src = format!("{kind:?}").to_ascii_lowercase();
        return Some((cal, src, logs));
    }

    None
}

/// Convenience entrypoint for `zwrt-init` Phase 2 (`zwrt-wifid caldata-only`):
/// ensures MT7993 EEPROM caldata is extracted to `/lib/firmware/mediatek/mt7996/g100s-17n3-eeprom.bin`
/// before `mt7996e.ko` loads, without touching `hostapd` or debugfs.
pub fn ensure_mt7993_caldata() -> CaldataReport {
    ensure_caldata(None, None, None)
}

/// Bootstrap radio caldata before bringing up MT7993 Wi-Fi interfaces.
/// Uses `ZTE_SYSROOT` when set, or explicit `target_path`/`fallback_path`/`mtd_file_override`.
pub fn ensure_caldata(
    target_path_override: Option<&Path>,
    fallback_path_override: Option<&Path>,
    mtd_file_override: Option<&Path>,
) -> CaldataReport {
    let target_path: PathBuf = target_path_override
        .map(Path::to_path_buf)
        .unwrap_or_else(|| resolve_path(MT7993_EEPROM_PATH));
    let fallback_path: PathBuf = fallback_path_override
        .map(Path::to_path_buf)
        .unwrap_or_else(|| resolve_path(MT7993_ROM_FALLBACK));

    // Step 1: Verify existing extracted caldata file if already present on disk.
    if let Ok(existing) = fs::read(&target_path) {
        if existing.len() >= 4096 && is_supported_mtk_eeprom(&existing) {
            return report_from_bytes(
                CaldataStatus::AlreadyPresent,
                &target_path,
                &existing,
                "existing-firmware",
                Vec::new(),
            );
        }
    }

    // Step 2: Read factory `mtd:wlan` partition (or test override file) and extract via `zte-hw-utils`.
    let raw_part = if let Some(override_file) = mtd_file_override {
        slurp_readonly(&override_file.to_string_lossy())
            .map(|b| (b, override_file.to_string_lossy().into_owned()))
    } else {
        slurp_mtd_by_name("wlan")
    };

    if let Some((part_buf, desc)) = raw_part {
        if let Some((cal_buf, kind, logs)) =
            extract_mt799x_from_buffer(&part_buf, read_board_factory_mac)
        {
            if let Some(parent) = target_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if write_atomic(&target_path.to_string_lossy(), &cal_buf).is_ok() {
                return report_from_bytes(
                    CaldataStatus::Extracted,
                    &target_path,
                    &cal_buf,
                    &format!("{desc}:{kind}"),
                    logs,
                );
            }
        }
    }

    // Step 3: Safe ROM fallback (`mt7990_eeprom_2i5i.bin`) matching `11-mt76-caldata`.
    if let Ok(rom) = fs::read(&fallback_path) {
        if rom.len() >= 4096 && is_supported_mtk_eeprom(&rom) {
            if target_path != fallback_path && !target_path.exists() {
                if let Some(parent) = target_path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = write_atomic(&target_path.to_string_lossy(), &rom);
            }
            return report_from_bytes(
                CaldataStatus::RomFallback,
                &fallback_path,
                &rom,
                "rom-fallback",
                vec!["mtd:wlan unavailable or invalid; using ROM fallback EEPROM".to_string()],
            );
        }
    }

    CaldataReport {
        status: CaldataStatus::Missing,
        path: target_path.to_string_lossy().into_owned(),
        size_bytes: 0,
        chip_id: None,
        mac_2g: None,
        mac_5g: None,
        source: "none".to_string(),
        logs: vec!["no valid factory caldata or ROM fallback found".to_string()],
    }
}

fn report_from_bytes(
    status: CaldataStatus,
    path: &Path,
    bytes: &[u8],
    source: &str,
    logs: Vec<String>,
) -> CaldataReport {
    let mac_2g = if bytes.len() >= MT_EE_MAC_ADDR + 6 {
        Some(fmt_mac(&bytes[MT_EE_MAC_ADDR..MT_EE_MAC_ADDR + 6]))
    } else {
        None
    };
    let mac_5g = if bytes.len() >= MT_EE_MAC_ADDR2 + 6 {
        Some(fmt_mac(&bytes[MT_EE_MAC_ADDR2..MT_EE_MAC_ADDR2 + 6]))
    } else {
        None
    };
    CaldataReport {
        status,
        path: path.to_string_lossy().into_owned(),
        size_bytes: bytes.len(),
        chip_id: read_chip_id_hex(bytes),
        mac_2g,
        mac_5g,
        source: source.to_string(),
        logs,
    }
}
