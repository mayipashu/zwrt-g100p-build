// SPDX-License-Identifier: GPL-2.0-only
//! Pure domain logic, parsers, validators, and JSON/word helpers for zte-pon-mgr.
//! Contains zero filesystem or process I/O so every rule is deterministically unit-testable.

use std::collections::BTreeSet;

pub const MAX_L2_PON_BRIDGES: usize = 4;

/// Normalize any known PON mode token into canonical UCI mode name.
pub fn parse_known_pon_mode(raw: &str) -> Option<&'static str> {
    zte_sys::pon::parse_mode(raw).map(zte_sys::pon::mode_name)
}

pub fn normalize_pon_mode_name(raw: &str) -> &'static str {
    parse_known_pon_mode(raw).unwrap_or("xgpon")
}

pub fn pon_mode_to_id(raw: &str) -> &'static str {
    match normalize_pon_mode_name(raw) {
        "epon" => "0",
        "10gepon_asym" => "1",
        "10gepon_sym" => "4",
        "gpon" => "6",
        "xgspon" => "8",
        _ => "7",
    }
}

/// Parse device-tree `zte,supported-pon-modes` property bytes (NUL, comma, or whitespace separated).
pub fn parse_supported_modes_bytes(raw: &[u8]) -> Vec<&'static str> {
    let mut out = Vec::new();
    for chunk in raw.split(|&b| b == 0 || b == b',' || b.is_ascii_whitespace()) {
        if chunk.is_empty() {
            continue;
        }
        if let Ok(tok) = std::str::from_utf8(chunk) {
            if let Some(norm) = parse_known_pon_mode(tok) {
                if !out.contains(&norm) {
                    out.push(norm);
                }
            }
        }
    }
    out
}

/// Derive fallback supported PON modes from hardware flags when DT property is absent.
pub fn derive_supported_modes_from_hw(
    dual_bob: bool,
    sym10g: bool,
    aux_bob_epon: bool,
) -> Vec<&'static str> {
    let mut modes = vec!["xgpon"];
    if dual_bob {
        modes.push("gpon");
    }
    if sym10g {
        modes.push("xgspon");
    }
    if dual_bob && aux_bob_epon {
        modes.push("epon");
    }
    modes.push("10gepon_asym");
    if sym10g {
        modes.push("10gepon_sym");
    }
    modes
}

/// Clamp requested PON mode into the set of hardware-supported modes.
pub fn clamp_supported_pon_mode_from_list<'a>(raw: &str, supported: &[&'a str]) -> &'a str {
    if let Some(norm) = parse_known_pon_mode(raw) {
        if let Some(&found) = supported.iter().find(|&&m| m == norm) {
            return found;
        }
        let pref: &[&str] = match norm {
            "epon" | "10gepon_sym" => &[
                "10gepon_asym",
                "epon",
                "10gepon_sym",
                "xgpon",
                "gpon",
                "xgspon",
            ],
            _ => &[
                "xgpon",
                "gpon",
                "xgspon",
                "10gepon_asym",
                "epon",
                "10gepon_sym",
            ],
        };
        for &cand in pref {
            if let Some(&found) = supported.iter().find(|&&m| m == cand) {
                return found;
            }
        }
    } else {
        for &cand in &[
            "xgpon",
            "gpon",
            "xgspon",
            "10gepon_asym",
            "epon",
            "10gepon_sym",
        ] {
            if let Some(&found) = supported.iter().find(|&&m| m == cand) {
                return found;
            }
        }
    }
    supported.first().copied().unwrap_or("xgpon")
}

/// Determine calibration chip symmetric-10G capability from calib_chip string.
pub fn is_sym10g_calib_chip(chip: &str) -> bool {
    chip == "GN28L96" || chip.starts_with("GN28L98") || chip.starts_with("HN28L99") || chip.starts_with("UX3362")
}

/// Truncate UTF-8 string safely to at most `max_bytes` bytes (matching `printf '%.Ns'`).
pub fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

pub fn derive_short_equip_id(raw: &str) -> String {
    let short = match raw.rsplit_once(' ') {
        Some((_, tail)) if !tail.is_empty() => tail,
        _ => raw,
    };
    truncate_utf8_bytes(short, 20).to_string()
}

pub fn derive_vendor_id(sn: &str, fallback: &str) -> String {
    let bytes = sn.as_bytes();
    let mut pfx = String::new();
    if bytes.len() == 12 {
        if bytes[..4].iter().all(|b| b.is_ascii_alphanumeric()) {
            if let Ok(s) = std::str::from_utf8(&bytes[..4]) {
                pfx.push_str(s);
            }
        }
    } else if bytes.len() == 16 && bytes.iter().all(|b| b.is_ascii_hexdigit()) {
        let mut decoded = String::with_capacity(4);
        let mut ok = true;
        for i in 0..4 {
            let hi = hex_nibble(bytes[i * 2]);
            let lo = hex_nibble(bytes[i * 2 + 1]);
            let v = (hi << 4) | lo;
            if v.is_ascii_alphanumeric() {
                decoded.push(v as char);
            } else {
                ok = false;
                break;
            }
        }
        if ok {
            pfx = decoded;
        }
    }

    if !pfx.is_empty() {
        pfx
    } else if fallback.len() == 4 {
        fallback.to_string()
    } else {
        String::new()
    }
}

fn hex_nibble(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => 0,
    }
}

/// Normalize a legacy PON MAC into uppercase colon-separated form if valid unicast non-zero.
pub fn normalize_unicast_mac(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .filter(|c| !matches!(c, ' ' | '\t' | '\r' | '\n'))
        .collect();
    let b = cleaned.as_bytes();
    let norm = if b.len() == 17
        && b[2] == b':'
        && b[5] == b':'
        && b[8] == b':'
        && b[11] == b':'
        && b[14] == b':'
    {
        cleaned.to_ascii_uppercase()
    } else if b.len() == 17
        && b[2] == b'-'
        && b[5] == b'-'
        && b[8] == b'-'
        && b[11] == b'-'
        && b[14] == b'-'
    {
        cleaned.replace('-', ":").to_ascii_uppercase()
    } else if b.len() == 12 && b.iter().all(|c| c.is_ascii_hexdigit()) {
        let u = cleaned.to_ascii_uppercase();
        format!(
            "{}:{}:{}:{}:{}:{}",
            &u[0..2],
            &u[2..4],
            &u[4..6],
            &u[6..8],
            &u[8..10],
            &u[10..12]
        )
    } else {
        return None;
    };

    if norm == "00:00:00:00:00:00" {
        return None;
    }
    let nb = norm.as_bytes();
    for (idx, &ch) in nb.iter().enumerate() {
        if idx % 3 == 2 {
            if ch != b':' {
                return None;
            }
        } else if !ch.is_ascii_hexdigit() {
            return None;
        }
    }
    // Unicast check: LSB of first octet must be 0 (second hex nibble in 0,2,4,6,8,A,C,E).
    match nb[1] {
        b'0' | b'2' | b'4' | b'6' | b'8' | b'A' | b'C' | b'E' => Some(norm),
        _ => None,
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FactoryVars {
    pub model: String,
    pub hw_ver: String,
    pub sn: String,
    pub vendor_id: String,
    pub invalid_sn: bool,
    pub regid: String,
    pub loid: String,
}

pub fn parse_factory_cache(content: &str) -> FactoryVars {
    let mut vars = FactoryVars::default();
    let mut vssn = "";
    for line in content.lines() {
        let line = line.trim_end_matches('\r');
        if let Some((k, v)) = line.split_once('=') {
            match k {
                "factory_model" => vars.model = v.to_string(),
                "factory_hw_ver" => vars.hw_ver = v.to_string(),
                "factory_sn" => vars.sn = v.to_string(),
                "factory_sn_invalid" => vars.invalid_sn = v == "1",
                "factory_vssn" => vssn = v,
                "factory_vendor_id" => vars.vendor_id = v.to_string(),
                "factory_regid" => vars.regid = v.to_string(),
                "factory_loid" => vars.loid = v.to_string(),
                _ => {}
            }
        }
    }
    let resolved = zte_sys::pon::factory_sn(&vars.sn, &vars.vendor_id, vssn);
    vars.invalid_sn = resolved.is_none() && (vars.invalid_sn || !vars.sn.is_empty());
    vars.sn = resolved.unwrap_or_default();
    vars
}

/// Extract first matching `key=value` line from `/var/run/zte-pon-calib.state`.
pub fn parse_kv_file_first(content: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    for line in content.lines() {
        let line = line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix(&prefix) {
            return Some(rest.to_string());
        }
    }
    None
}

/// Parse `/proc/mtd` content to locate `/dev/mtdN` for an exact partition name.
pub fn find_mtd_dev_in_proc(proc_mtd: &str, target: &str) -> Option<String> {
    for line in proc_mtd.lines().skip(1) {
        let quote_start = match line.find('"') {
            Some(i) => i,
            None => continue,
        };
        let rest = &line[quote_start + 1..];
        let quote_end = match rest.find('"') {
            Some(i) => i,
            None => continue,
        };
        let part = &rest[..quote_end];
        if part == target {
            let first = line.split_whitespace().next()?;
            let dev = first.split(':').next()?;
            if !dev.is_empty() {
                return Some(format!("/dev/{dev}"));
            }
        }
    }
    None
}

/// Parse `"driver":{ ... "mode":"<val>" ... }` from `zte-ponctl status --json` output.
pub fn extract_driver_mode_from_status_json(raw: &str) -> Option<&'static str> {
    let bytes = raw.as_bytes();
    let driver_key = b"\"driver\"";
    let mut pos = 0;
    while let Some(idx) = find_subslice(&bytes[pos..], driver_key) {
        let mut i = pos + idx + driver_key.len();
        skip_ws(bytes, &mut i);
        if i >= bytes.len() || bytes[i] != b':' {
            pos += idx + driver_key.len();
            continue;
        }
        i += 1;
        skip_ws(bytes, &mut i);
        if i >= bytes.len() || bytes[i] != b'{' {
            pos += idx + driver_key.len();
            continue;
        }
        // Scan inside the `driver` object at depth 1 for `"mode"`.
        i += 1;
        let mut depth = 1usize;
        while i < bytes.len() && depth > 0 {
            skip_ws(bytes, &mut i);
            if i >= bytes.len() {
                break;
            }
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
                    let s = parse_json_string(bytes, &mut i)?;
                    if depth == 1 {
                        skip_ws(bytes, &mut i);
                        if i < bytes.len() && bytes[i] == b':' {
                            i += 1;
                            skip_ws(bytes, &mut i);
                            if s == "mode" && i < bytes.len() && bytes[i] == b'"' {
                                let val = parse_json_string(bytes, &mut i)?;
                                if !val.is_empty() {
                                    return Some(normalize_pon_mode_name(&val));
                                }
                            }
                        }
                    }
                }
                _ => {
                    i += 1;
                }
            }
        }
        break;
    }
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn skip_ws(bytes: &[u8], i: &mut usize) {
    while *i < bytes.len() && bytes[*i].is_ascii_whitespace() {
        *i += 1;
    }
}

fn parse_json_string(bytes: &[u8], i: &mut usize) -> Option<String> {
    if *i >= bytes.len() || bytes[*i] != b'"' {
        return None;
    }
    *i += 1;
    let mut out = String::new();
    while *i < bytes.len() {
        let b = bytes[*i];
        *i += 1;
        match b {
            b'"' => return Some(out),
            b'\\' => {
                if *i >= bytes.len() {
                    return None;
                }
                let esc = bytes[*i];
                *i += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    _ => out.push(esc as char),
                }
            }
            _ => out.push(b as char),
        }
    }
    None
}

/// Inject `"capabilities":<caps>` into `zte-ponctl status-json` output (exact shell parity).
pub fn inject_capabilities_into_status_json(raw: &str, caps_json: &str) -> String {
    let trimmed = raw.trim_end();
    if trimmed.contains("\"capabilities\":") {
        trimmed.to_string()
    } else if trimmed == "{}" {
        format!("{{\"capabilities\":{caps_json}}}")
    } else if trimmed.starts_with('{') && trimmed.ends_with('}') {
        let prefix = &trimmed[..trimmed.len() - 1];
        format!("{prefix},\"capabilities\":{caps_json}}}")
    } else {
        raw.to_string()
    }
}

pub fn uci_is_enabled(val: Option<&str>, default_enabled: bool) -> bool {
    match val.map(|s| s.trim()).unwrap_or("") {
        "1" | "true" | "yes" | "on" => true,
        "0" | "false" | "no" | "off" => false,
        "" => default_enabled,
        _ => false,
    }
}

pub fn is_valid_vid(v: &str) -> bool {
    if v.is_empty() || v.starts_with('0') || !v.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    matches!(v.parse::<u16>(), Ok(1..=4094))
}

/// Pure name check for physical LAN candidates (caller separately rejects wireless sysfs dir).
pub fn is_physical_lan_candidate_name(p: &str) -> bool {
    if p.is_empty() {
        return false;
    }
    if !p
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return false;
    }
    if matches!(p, "lo" | "pon" | "wan") {
        return false;
    }
    if let Some(rest) = p.strip_prefix("pon") {
        if rest.as_bytes().first().is_some_and(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    if let Some(rest) = p.strip_prefix("wan") {
        if rest.as_bytes().first().is_some_and(|b| b.is_ascii_digit()) {
            return false;
        }
    }
    for num_pfx in ["ra", "rai", "rax", "wl"] {
        if let Some(rest) = p.strip_prefix(num_pfx) {
            if rest.as_bytes().first().is_some_and(|b| b.is_ascii_digit()) {
                return false;
            }
        }
    }
    for pfx in [
        "br-", "pppoe-", "phy", "wlan", "apcli", "tun", "tap", "wg", "veth", "docker", "ifb",
        "gre", "sit", "teql",
    ] {
        if p.starts_with(pfx) {
            return false;
        }
    }
    true
}

pub fn is_managed_bridge_section(sec: &str) -> bool {
    match sec.strip_prefix("zte_pon_br_") {
        Some(vid) => is_valid_vid(vid),
        None => false,
    }
}

pub fn sanitize_uci_id(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

pub fn add_unique(list: &mut Vec<String>, word: &str) {
    if !word.is_empty() && !list.iter().any(|w| w == word) {
        list.push(word.to_string());
    }
}

pub fn remove_word(list: &mut Vec<String>, target: &str) {
    list.retain(|w| w != target);
}

pub fn word_in_list(list: &[String], word: &str) -> bool {
    !word.is_empty() && list.iter().any(|w| w == word)
}

/// Natural sort matching shell `natural_sort_words` (prefix without trailing digits, numeric suffix, raw).
pub fn natural_sort_words(words: &[String]) -> Vec<String> {
    let mut keyed: Vec<(String, String, &str)> = words
        .iter()
        .filter(|s| !s.is_empty())
        .map(|s| {
            let prefix = s.trim_end_matches(|c: char| c.is_ascii_digit()).to_string();
            let num_part = s.trim_start_matches(|c: char| !c.is_ascii_digit());
            let num: i64 = if num_part.is_empty() {
                -1
            } else {
                let digits: String = num_part
                    .chars()
                    .take_while(|c| c.is_ascii_digit())
                    .collect();
                digits.parse::<i64>().unwrap_or(0)
            };
            let num_fmt = format!("{num:08}");
            (prefix, num_fmt, s.as_str())
        })
        .collect();
    keyed.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(a.2.cmp(b.2)));
    keyed.into_iter().map(|(_, _, s)| s.to_string()).collect()
}

/// Merge current bridge port specs (`lan1:u*`) with previously saved specs, deduplicating by base port name.
pub fn merge_port_specs(cur_raw: &[String], saved_specs: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen_bases = BTreeSet::new();
    for tok in cur_raw.iter().chain(saved_specs.iter()) {
        let base = tok.split(':').next().unwrap_or("");
        if base.is_empty() {
            continue;
        }
        if seen_bases.insert(base.to_string()) {
            out.push(tok.clone());
        }
    }
    out
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BindReq {
    pub dev: String,
    pub vid: String,
    pub proto: String,
    pub username: String,
    pub password: String,
    pub keep_password: String,
    pub bind_wan6: String,
    pub detach_conflict: String,
    pub role: String,
    pub wan_dev: String,
    pub mcast_vid: String,
    pub set_mcast: String,
    pub mode: String,
    pub ports: String,
    pub lan_vid: String,
    pub extra_vids: String,
    pub extra_lan_vids: String,
    pub detach_wan: String,
    pub bridge: String,
    pub section: String,
}

impl BindReq {
    pub fn assign_kv(&mut self, key: &str, raw_val: &str) -> Result<(), String> {
        let val = raw_val.strip_suffix('\r').unwrap_or(raw_val);
        if key.contains('\n') || key.contains('\r') || val.contains('\n') || val.contains('\r') {
            return Err("请求参数包含非法换行符".to_string());
        }
        match key {
            "dev" => self.dev = val.to_string(),
            "vid" => self.vid = val.to_string(),
            "proto" => self.proto = val.to_string(),
            "username" => self.username = val.to_string(),
            "password" => self.password = val.to_string(),
            "keep_password" => self.keep_password = val.to_string(),
            "bind_wan6" => self.bind_wan6 = val.to_string(),
            "detach_conflict" => self.detach_conflict = val.to_string(),
            "role" => self.role = val.to_string(),
            "wan_dev" => self.wan_dev = val.to_string(),
            "mcast_vid" => self.mcast_vid = val.to_string(),
            "set_mcast" => self.set_mcast = val.to_string(),
            "mode" => self.mode = val.to_string(),
            "ports" => self.ports = val.to_string(),
            "lan_vid" => self.lan_vid = val.to_string(),
            "extra_vids" => self.extra_vids = val.to_string(),
            "extra_lan_vids" => self.extra_lan_vids = val.to_string(),
            "detach_wan" => self.detach_wan = val.to_string(),
            "bridge" => self.bridge = val.to_string(),
            "section" => self.section = val.to_string(),
            _ => {}
        }
        Ok(())
    }

    pub fn parse_lines(&mut self, text: &str) -> Result<(), String> {
        for line in text.split('\n') {
            if let Some((k, v)) = line.split_once('=') {
                self.assign_kv(k, v)?;
            }
        }
        Ok(())
    }

    pub fn parse_args(&mut self, args: &[String]) -> Result<(), String> {
        for arg in args {
            if let Some((k, v)) = arg.split_once('=') {
                self.assign_kv(k, v)?;
            }
        }
        Ok(())
    }
}
