// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust MT7916/MT7915 EEPROM magic validation, raw partition sizing,
//! TAGH0201 factory MAC parsing, and locally-administered placeholder MAC patching.

pub const MT7916_STD_30K_SIZE: usize = 0x03_0000;
pub const MT7916_STD_A0K_SIZE: usize = 0x0a_0000;
pub const MT_EE_MAC_ADDR: usize = 0x04;
pub const MT_EE_MAC_ADDR2: usize = 0x0a;
pub const ZTE_WIFI_2G_MAC_OFFSET: u64 = 16;
pub const ZTE_WIFI_5G_MAC_OFFSET: u64 = 32;

/// Check whether `buf` begins with a known MediaTek little-endian EEPROM chip ID
/// (`0x7916`, `0x7915`, `0x7981`, `0x7986`, `0x7993`).
#[inline]
pub fn is_mtk_eeprom_magic(buf: &[u8]) -> bool {
    buf.len() >= 4
        && buf[1] == 0x79
        && matches!(buf[0], 0x16 | 0x15 | 0x81 | 0x86 | 0x93)
}

/// MT7993 has a larger mt76 EEPROM prefix than the older devices.
pub fn mt76_eeprom_len(buf: &[u8]) -> Option<usize> {
    let len = if buf.starts_with(&[0x93, 0x79]) { 7680 } else { 4096 };
    (buf.len() >= len && is_mtk_eeprom_magic(buf)).then_some(len)
}

/// Determine trimmed raw EEPROM length from a factory partition image.
pub fn compute_raw_eeprom_len(part_buf: &[u8]) -> usize {
    let cap = part_buf.len().min(MT7916_STD_A0K_SIZE);
    let mut last_non_ff = 0usize;
    for idx in (1..=cap).rev() {
        if part_buf[idx - 1] != 0xff {
            last_non_ff = idx;
            break;
        }
    }
    if last_non_ff <= MT7916_STD_30K_SIZE && part_buf.len() >= MT7916_STD_30K_SIZE {
        MT7916_STD_30K_SIZE
    } else {
        cap
    }
}

fn tagh_valid_hdr(b: &[u8], pos: usize) -> bool {
    if pos + 6 > b.len() {
        return false;
    }
    let t = u16::from_le_bytes([b[pos], b[pos + 1]]);
    let l = u16::from_le_bytes([b[pos + 2], b[pos + 3]]);
    let m = u16::from_le_bytes([b[pos + 4], b[pos + 5]]);
    t > 0 && t < 65535 && l > 0 && l <= 256 && l == m && (pos + 6 + (l as usize) <= b.len())
}

fn is_valid_unicast_mac(mac: &[u8]) -> bool {
    mac.len() >= 6
        && (mac[0] & 0x01) == 0
        && (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) != 0
}

/// Parse factory base MAC from ZTE `parameter tags` partition (`TAGH0201`).
/// Prefers primary tag `256` (`0x0100`), falling back to alternate tag `32769` (`0x8001`).
pub fn parse_tagh0201_mac(buf: &[u8]) -> Option<[u8; 6]> {
    const MAGIC: &[u8; 8] = b"TAGH0201";
    if buf.len() < 26 {
        return None;
    }

    let mut pos: Option<usize> = None;
    for i in 0..=buf.len() - 20 {
        if &buf[i..i + 8] == MAGIC {
            pos = Some(i + 20);
        }
    }
    let mut cur = pos?;

    let mut primary = [0u8; 6];
    let mut alt = [0u8; 6];
    let mut have_primary = false;
    let mut have_alt = false;

    while cur + 6 <= buf.len() {
        if !tagh_valid_hdr(buf, cur) {
            if tagh_valid_hdr(buf, cur + 1) {
                cur += 1;
            } else if tagh_valid_hdr(buf, cur + 2) {
                cur += 2;
            } else if tagh_valid_hdr(buf, cur + 3) {
                cur += 3;
            } else {
                break;
            }
        }
        let tag = u16::from_le_bytes([buf[cur], buf[cur + 1]]);
        let vlen = u16::from_le_bytes([buf[cur + 2], buf[cur + 3]]) as usize;
        let val = &buf[cur + 6..cur + 6 + vlen];

        if tag == 256 && vlen >= 6 && is_valid_unicast_mac(val) {
            primary.copy_from_slice(&val[..6]);
            have_primary = true;
        } else if tag == 32769 && vlen >= 6 && is_valid_unicast_mac(val) {
            alt.copy_from_slice(&val[..6]);
            have_alt = true;
        }
        cur += 6 + vlen;
    }

    if have_primary {
        Some(primary)
    } else if have_alt {
        Some(alt)
    } else {
        None
    }
}

/// Parse a colon-separated hex MAC address (`aa:bb:cc:dd:ee:ff`) from sysfs.
pub fn parse_sysfs_mac(line: &str) -> Option<[u8; 6]> {
    let trimmed = line.trim();
    let mut parts = trimmed.split(':');
    let mut out = [0u8; 6];
    for slot in &mut out {
        let hex = parts.next()?;
        if hex.is_empty() || hex.len() > 2 {
            return None;
        }
        *slot = u8::from_str_radix(hex, 16).ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    if !is_valid_unicast_mac(&out) {
        return None;
    }
    Some(out)
}

/// Returns true if an EEPROM MAC slot is zero, multicast/all-0xff, or MediaTek SDK placeholder OUI.
pub fn eeprom_mac_is_placeholder(mac: &[u8]) -> bool {
    if mac.len() < 6 {
        return true;
    }
    if (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) == 0 {
        return true;
    }
    if (mac[0] & 0x01) != 0 {
        return true;
    }
    // MediaTek / Ralink SDK reference EEPROM OUI (e.g. 00:0c:43:26:60:00)
    mac[0] == 0x00 && mac[1] == 0x0c && mac[2] == 0x43
}

/// Derive a locally-administered unicast MAC from `base_mac + add`.
pub fn derive_la_mac(base_mac: [u8; 6], add: u64) -> [u8; 6] {
    let mut val = 0u64;
    for &b in &base_mac {
        val = (val << 8) | (b as u64);
    }
    val = val.wrapping_add(add) & 0x0000_ffff_ffff_ffffu64;
    let mut out = [0u8; 6];
    for i in (0..6).rev() {
        out[i] = (val & 0xff) as u8;
        val >>= 8;
    }
    out[0] = (out[0] | 0x02) & 0xfe;
    out
}

pub fn fmt_mac(m: &[u8]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        m[0], m[1], m[2], m[3], m[4], m[5]
    )
}

/// Patch Band 0 (0x04) and/or Band 1 (0x0a) MAC slots in RAM if they hold placeholders.
/// Returns human-readable log lines matching `zte-wlan-caldata.c`.
pub fn maybe_patch_placeholder_mac<F>(cal_buf: &mut [u8], fetch_base_mac: F) -> Vec<String>
where
    F: FnOnce() -> Option<[u8; 6]>,
{
    let mut logs = Vec::new();
    if cal_buf.len() < MT_EE_MAC_ADDR2 + 6 {
        return logs;
    }

    let need_2g = eeprom_mac_is_placeholder(&cal_buf[MT_EE_MAC_ADDR..MT_EE_MAC_ADDR + 6]);
    let need_5g = eeprom_mac_is_placeholder(&cal_buf[MT_EE_MAC_ADDR2..MT_EE_MAC_ADDR2 + 6]);
    if !need_2g && !need_5g {
        return logs;
    }

    let Some(base_mac) = fetch_base_mac() else {
        return logs;
    };

    if need_2g {
        let mac_2g = derive_la_mac(base_mac, ZTE_WIFI_2G_MAC_OFFSET);
        logs.push(format!(
            "zte-wlan-caldata: seeded Band0 MAC (0x04) {} -> {}",
            fmt_mac(&cal_buf[MT_EE_MAC_ADDR..MT_EE_MAC_ADDR + 6]),
            fmt_mac(&mac_2g)
        ));
        cal_buf[MT_EE_MAC_ADDR..MT_EE_MAC_ADDR + 6].copy_from_slice(&mac_2g);
    }

    if need_5g {
        let mac_5g = derive_la_mac(base_mac, ZTE_WIFI_5G_MAC_OFFSET);
        logs.push(format!(
            "zte-wlan-caldata: seeded Band1 MAC (0x0a) {} -> {}",
            fmt_mac(&cal_buf[MT_EE_MAC_ADDR2..MT_EE_MAC_ADDR2 + 6]),
            fmt_mac(&mac_5g)
        ));
        cal_buf[MT_EE_MAC_ADDR2..MT_EE_MAC_ADDR2 + 6].copy_from_slice(&mac_5g);
    }

    logs
}
