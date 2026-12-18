// SPDX-License-Identifier: GPL-2.0-only
//! Pure, zero-I/O parsers, MAC allocator, and validators for `zte-wifi7`.

use std::collections::{BTreeSet, HashMap, HashSet};

use crate::common::sha256_hex;

pub const SECTION: &str = "zte_wifi7_mlo";
pub const IFNAME: &str = "zte-mld0";
pub const OWNER: &str = "zte-wifi7-v2";
pub const LEGACY_OWNER: &str = "zte-wifi7-v1";

pub const COPYABLE_OPTIONS: [&str; 12] = [
    "ocv",
    "ieee80211k",
    "bss_transition",
    "hidden",
    "isolate",
    "wnm_sleep_mode",
    "rrm_neighbor_report",
    "rrm_beacon_report",
    "multicast_to_unicast",
    "dtim_period",
    "uapsd",
    "uapsd_advertisement_enabled",
];

pub fn is_allowed_ap_option(opt: &str) -> bool {
    matches!(
        opt,
        "device"
            | "mode"
            | "network"
            | "ssid"
            | "key"
            | "macaddr"
            | "encryption"
            | "disabled"
            | "mlo"
            | "ieee80211w"
            | "ieee80211r"
            | "ocv"
            | "ieee80211k"
            | "bss_transition"
            | "hidden"
            | "isolate"
            | "wnm_sleep_mode"
            | "rrm_neighbor_report"
            | "rrm_beacon_report"
            | "multicast_to_unicast"
            | "dtim_period"
            | "uapsd"
            | "uapsd_advertisement_enabled"
    )
}

pub fn is_supported_encryption(enc: &str) -> bool {
    matches!(
        enc,
        "sae" | "sae-mixed" | "sae+ccmp" | "sae-mixed+ccmp" | "psk3" | "psk3-mixed"
    )
}

pub fn is_supported_htmode(ht: &str) -> bool {
    matches!(ht, "EHT20" | "EHT40" | "EHT80" | "EHT160" | "EHT320")
}

pub fn normalize_uci_bool(v: &str) -> Option<bool> {
    match v {
        "1" | "on" | "true" | "yes" => Some(true),
        "0" | "off" | "false" | "no" => Some(false),
        _ => None,
    }
}

pub fn is_valid_copyable_bool_val(v: &str) -> bool {
    normalize_uci_bool(v).is_some()
}

pub fn parse_dtim_period(v: &str) -> Option<u16> {
    if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    match v.parse::<u16>() {
        Ok(n) if (1..=255).contains(&n) => Some(n),
        _ => None,
    }
}

pub fn has_control_bytes(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

/// Replace ASCII control bytes (`0x00..=0x1f`, `0x7f`) with `'?'` (matching `LC_ALL=C [[:cntrl:]]`).
pub fn sanitize_ssid_for_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let code = ch as u32;
        if code < 0x20 || code == 0x7f {
            out.push('?');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Format an expected SSID identically to hostapd's `wpa_ssid_txt()` (LC_ALL=C):
/// escape `"` and `\` with `\`, and bytes `> 126` as `\x%02x`.
pub fn escape_wpa_ssid_txt(expected: &str) -> String {
    let mut out = String::with_capacity(expected.len() + 8);
    for &b in expected.as_bytes() {
        if b == b'"' || b == b'\\' {
            out.push('\\');
            out.push(b as char);
        } else if b > 126 {
            use std::fmt::Write;
            let _ = write!(out, "\\x{:02x}", b);
        } else {
            out.push(b as char);
        }
    }
    out
}

fn parse_freq_token(tok: &str) -> Option<u32> {
    let rest = tok.strip_prefix('(')?;
    let end = rest
        .bytes()
        .take_while(|b| b.is_ascii_digit())
        .count();
    if end == 0 {
        return None;
    }
    rest[..end].parse::<u32>().ok()
}

/// Parse `iw dev zte-mld0 info` to count distinct active MLD links across 2.4 GHz & 5 GHz.
/// A plain AP, two links with the same link ID, or two links on the same band return < 2.
pub fn parse_iw_mld_links(text: &str) -> u32 {
    let mut ap = false;
    let mut mld = false;
    let mut id: Option<String> = None;
    let mut low: HashSet<String> = HashSet::new();
    let mut high: HashSet<String> = HashSet::new();

    for line in text.lines() {
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        if toks.is_empty() {
            continue;
        }
        if toks[0] == "type" && toks.len() >= 2 {
            ap = toks[1] == "AP";
        }
        if toks[0] == "MLD" && toks.get(1) == Some(&"with") && toks.get(2) == Some(&"links:") {
            mld = true;
        }
        if toks[0] == "-" && toks.get(1) == Some(&"link") {
            id = if toks.get(2) == Some(&"ID")
                && toks
                    .get(3)
                    .map_or(false, |s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            {
                Some(toks[3].to_string())
            } else {
                None
            };
            continue;
        }
        if mld && toks[0] == "channel" && toks.len() >= 3 {
            if let Some(ref link_id) = id {
                if let Some(f) = parse_freq_token(toks[2]) {
                    if (2400..2500).contains(&f) {
                        low.insert(link_id.clone());
                    }
                    if (4900..5925).contains(&f) {
                        high.insert(link_id.clone());
                    }
                }
            }
        }
    }

    if !ap || !mld {
        return 0;
    }
    let mut n = 0u32;
    for a in &low {
        n = n.max(1);
        for b in &high {
            if a != b {
                return 2;
            }
        }
    }
    if n == 0 && !high.is_empty() {
        n = 1;
    }
    n
}

/// Parse `iw dev` output to record non-MLD running AP `(ifname, band)` pairs (band = 2 or 5),
/// sorted and deduplicated (matching `sort -u`). Never retains MACs or SSIDs.
pub fn parse_existing_aps(text: &str, own_ifname: &str) -> Vec<(String, u8)> {
    let mut name = "";
    let mut ap = false;
    let mut set: BTreeSet<(String, u8)> = BTreeSet::new();

    for line in text.lines() {
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        if toks.is_empty() {
            continue;
        }
        if toks[0] == "Interface" && toks.len() >= 2 {
            name = toks[1];
            ap = false;
        }
        if toks[0] == "type" && toks.len() >= 2 {
            ap = toks[1] == "AP";
        }
        if toks[0] == "channel" && ap && !name.is_empty() && name != own_ifname && toks.len() >= 3 {
            if let Some(f) = parse_freq_token(toks[2]) {
                if (2400..2500).contains(&f) {
                    set.insert((name.to_string(), 2));
                }
                if (4900..5925).contains(&f) {
                    set.insert((name.to_string(), 5));
                }
            }
        }
    }

    set.into_iter().collect()
}

/// Verify `hostapd_cli -i <dev> status` matches expected band, ENABLED state, BSS, optional BSSID,
/// and exact `wpa_ssid_txt()`-escaped SSID.
pub fn check_hostapd_original_ap(
    status: &str,
    dev: &str,
    band: u8,
    expected_ssid: &str,
    expected_addr_lower: &str,
) -> bool {
    let mut enabled = false;
    let mut freq: u32 = 0;
    let mut fields: HashMap<&str, &str> = HashMap::new();
    let mut matched_idx: Option<&str> = None;

    for line in status.lines() {
        if line == "state=ENABLED" {
            enabled = true;
        } else if let Some(rest) = line.strip_prefix("freq=") {
            let end = rest.bytes().take_while(|b| b.is_ascii_digit()).count();
            if end > 0 {
                freq = rest[..end].parse::<u32>().unwrap_or(0);
            }
        } else if let Some((name, val)) = line.split_once('=') {
            if is_indexed_hostapd_field(name) {
                fields.insert(name, val);
                if let Some(idx) = name.strip_prefix("bss") {
                    if idx.starts_with('[') && val == dev {
                        matched_idx = Some(idx);
                    }
                }
            }
        }
    }

    let Some(idx) = matched_idx else {
        return false;
    };
    let freq_ok = (band == 2 && (2400..2500).contains(&freq))
        || (band == 5 && (4900..5925).contains(&freq));
    if !enabled || !freq_ok {
        return false;
    }

    if !expected_addr_lower.is_empty() {
        let bssid_key = format!("bssid{idx}");
        let actual_bssid = fields
            .get(bssid_key.as_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if actual_bssid != expected_addr_lower {
            return false;
        }
    }

    let expected_escaped = escape_wpa_ssid_txt(expected_ssid);
    if expected_escaped.is_empty() {
        return false;
    }
    let ssid_key = format!("ssid{idx}");
    fields.get(ssid_key.as_str()).copied() == Some(expected_escaped.as_str())
}

fn is_indexed_hostapd_field(name: &str) -> bool {
    let rest = if let Some(r) = name.strip_prefix("bssid[") {
        r
    } else if let Some(r) = name.strip_prefix("ssid[") {
        r
    } else if let Some(r) = name.strip_prefix("bss[") {
        r
    } else {
        return false;
    };
    let Some(digits) = rest.strip_suffix(']') else {
        return false;
    };
    !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())
}

/// Validate a 17-character hex+colon seed MAC (`!= 00:00:00:00:00:00`) and lowercase it.
pub fn parse_valid_seed_mac(line: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.len() != 17 {
        return None;
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_hexdigit() || b == b':')
    {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower == "00:00:00:00:00:00" {
        return None;
    }
    Some(lower)
}

/// Extract all 17-character MAC-like tokens (normalizing `-` -> `:`, lowercased) into `used`.
pub fn extract_macs_into(text: &str, used: &mut HashSet<String>) {
    let mut norm = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch == '-' {
            norm.push(':');
        } else if ch.is_ascii_hexdigit() || ch == ':' {
            norm.push(ch.to_ascii_lowercase());
        } else {
            norm.push(' ');
        }
    }
    for tok in norm.split_ascii_whitespace() {
        if tok.len() == 17 {
            used.insert(tok.to_string());
        }
    }
}

/// Deterministically allocate 3 unused locally-administered MAC addresses
/// (`mld_addr`, `low_addr`, `high_addr`) from `sha256("<owner>:<seed>")`.
pub fn allocate_addresses_from_seed(
    owner: &str,
    seed: &str,
    used: &HashSet<String>,
) -> Option<[String; 3]> {
    let digest = sha256_hex(format!("{owner}:{seed}").as_bytes());
    if digest.len() != 64 {
        return None;
    }
    let prefix = format!(
        "02:{}:{}:{}:{}",
        &digest[0..2],
        &digest[2..4],
        &digest[4..6],
        &digest[6..8]
    );
    let mut chosen = Vec::with_capacity(3);
    for i in 0..=255u8 {
        let addr = format!("{prefix}:{i:02x}");
        if !used.contains(&addr) {
            chosen.push(addr);
            if chosen.len() == 3 {
                return Some([
                    chosen.remove(0),
                    chosen.remove(0),
                    chosen.remove(0),
                ]);
            }
        }
    }
    None
}

/// Format BusyBox/GNU `sha256sum`-compatible manifest (`<64-hex>  <name>\n`).
pub fn format_sha256_manifest(entries: &[(&str, &[u8])]) -> String {
    let mut out = String::with_capacity(entries.len() * 80);
    for (name, bytes) in entries {
        out.push_str(&sha256_hex(bytes));
        out.push_str("  ");
        out.push_str(name);
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{
        is_allowed_ap_option, is_valid_copyable_bool_val, normalize_uci_bool, parse_dtim_period,
        COPYABLE_OPTIONS,
    };

    #[test]
    fn test_lowlat_ap_options_allowed_and_validated() {
        for opt in ["dtim_period", "uapsd", "uapsd_advertisement_enabled"] {
            assert!(is_allowed_ap_option(opt), "{opt} must be allowed");
            assert!(COPYABLE_OPTIONS.contains(&opt), "{opt} must be copyable");
        }
        assert!(!is_allowed_ap_option("macfilter"));
        assert!(!is_allowed_ap_option("vlan_file"));

        assert_eq!(parse_dtim_period("1"), Some(1));
        assert_eq!(parse_dtim_period("2"), Some(2));
        assert_eq!(parse_dtim_period("255"), Some(255));
        for bad in ["", "0", "256", "99999", "-1", "+1", "1 2", "abc"] {
            assert_eq!(parse_dtim_period(bad), None, "expected invalid: {bad}");
        }

        assert_eq!(normalize_uci_bool("1"), Some(true));
        assert_eq!(normalize_uci_bool("true"), Some(true));
        assert_eq!(normalize_uci_bool("on"), Some(true));
        assert_eq!(normalize_uci_bool("yes"), Some(true));
        assert_eq!(normalize_uci_bool("0"), Some(false));
        assert_eq!(normalize_uci_bool("false"), Some(false));
        assert_eq!(normalize_uci_bool("off"), Some(false));
        assert_eq!(normalize_uci_bool("no"), Some(false));
        assert_eq!(normalize_uci_bool("2"), None);
        assert!(is_valid_copyable_bool_val("0"));
        assert!(!is_valid_copyable_bool_val("invalid"));
    }
}
