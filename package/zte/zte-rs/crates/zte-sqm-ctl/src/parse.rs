// SPDX-License-Identifier: GPL-2.0-only
//! Pure parsing, validation, formatting, hashing, and neighbor/conntrack/nft helpers.
//! Zero filesystem or ioctl side effects.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use crate::uci::UciDoc;

pub const DEFAULT_WEIGHTS: [u32; 8] = [245760, 65536, 65536, 16384, 16384, 16384, 4096, 1536];

pub const COUNTER_KEYS: [&str; 16] = [
    "dpi_bt_handshake",
    "dpi_bt_dht",
    "dpi_bt_tracker",
    "dpi_utp",
    "dpi_stun",
    "dpi_web",
    "dpi_sni",
    "dpi_sig",
    "fanout_triggers",
    "demotions_elephant",
    "demotions_retroactive",
    "demotions_bulk",
    "demotions_pps",
    "demotions_ack",
    "whitelist_hits",
    "hw_port_hints",
];

pub const AF_INET_U8: u8 = 2;
pub const AF_INET6_U8: u8 = 10;

pub fn learn_reason_str(r: u8) -> &'static str {
    match r {
        1 => "bt_handshake",
        2 => "bt_dht",
        3 => "bt_tracker",
        4 => "utp",
        5 => "fanout",
        6 => "elephant",
        7 => "sni_sig",
        _ => "none",
    }
}

pub fn mac_pol_state_str(s: u8) -> &'static str {
    match s {
        1 => "block",
        2 => "low",
        3 => "vip",
        4 => "queue",
        _ => "none",
    }
}

pub fn audit_event_str(ev: u8) -> &'static str {
    match ev {
        1 => "app_block",
        2 => "app_limit",
        3 => "quota_hit",
        4 => "doh_guard",
        5 => "pcdn_alert",
        _ => "policy_hit",
    }
}

pub fn crc32_ieee(buf: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in buf {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Non-reflected CRC32 (poly 0x04c11db7) used by ZX279133 NPPT IPv6 tuple key hashing.
pub fn ipv6_nppt_crc32(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= (b as u32) << 24;
        for _ in 0..8 {
            crc = if (crc & 0x8000_0000) != 0 {
                (crc << 1) ^ 0x04c1_1db7
            } else {
                crc << 1
            };
        }
    }
    crc
}

pub fn build_npu_tuple_key(
    is_v6: bool,
    proto: u8,
    src: &[u8; 16],
    dst: &[u8; 16],
    sport: u16,
    dport: u16,
) -> [u8; 16] {
    let mut key = [0u8; 16];
    key[3] = (dport & 0xff) as u8;
    key[4] = (dport >> 8) as u8;
    key[5] = (sport & 0xff) as u8;
    key[6] = (sport >> 8) as u8;
    if !is_v6 {
        let dip = u32::from_be_bytes([dst[0], dst[1], dst[2], dst[3]]);
        let sip = u32::from_be_bytes([src[0], src[1], src[2], src[3]]);
        key[7..11].copy_from_slice(&dip.to_le_bytes());
        key[11..15].copy_from_slice(&sip.to_le_bytes());
    } else {
        let dc = ipv6_nppt_crc32(ipv6_nppt_crc32(0, dst), src);
        let sc = ipv6_nppt_crc32(ipv6_nppt_crc32(0, src), dst);
        key[7..11].copy_from_slice(&dc.to_le_bytes());
        key[11..15].copy_from_slice(&sc.to_le_bytes());
    }
    key[15] = proto;
    key
}

pub fn is_private_lan_addr(is_v6: bool, a: &[u8; 16]) -> bool {
    if !is_v6 {
        a[0] == 10 || (a[0] == 172 && (a[1] & 0xf0) == 16) || (a[0] == 192 && a[1] == 168)
    } else {
        (a[0] & 0xfe) == 0xfc || (a[0] == 0xfe && (a[1] & 0xc0) == 0x80)
    }
}

pub fn decode_sqm_ct_mark(mark: u32) -> (u8, &'static str) {
    if (mark & 0xffff_fff8) == 0x5351_4d00 {
        return ((mark & 7) as u8, "pinned");
    }
    if (mark & 0xffff_0000) != 0x5351_0000 {
        return (4, "default");
    }
    let q = (mark & 7) as u8;
    let fl = (mark & 0xf8) as u8;
    if (fl & 0x80) == 0 {
        return (q, "observing");
    }
    if (fl & 0x08) != 0 {
        return (q, "whitelist");
    }
    if (fl & 0x10) != 0 {
        return (q, "pinned");
    }
    let tag = ((mark >> 11) & 7) as u8;
    let orig = match tag {
        1 => "control",
        2 => "dscp",
        3 => "sni",
        4 => "oaf_sig",
        5 => "game_udp",
        6 => "bt_dpi",
        7 => {
            if (fl & 0x20) != 0 {
                "bt_learned"
            } else if q == 6 {
                "bulk_auto"
            } else {
                "bt_learned"
            }
        }
        _ => {
            if (3..=5).contains(&q) && (fl & 0x40) != 0 {
                "web"
            } else {
                "default"
            }
        }
    };
    (q, orig)
}

pub fn fnv1a_conn_hash(proto: &str, src: &str, sp: u16, dst: &str, dp: u16) -> u64 {
    let key = format!("{proto}|{src}|{sp}|{dst}|{dp}");
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in key.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

pub fn parse_mac_str(s: &str) -> Option<[u8; 6]> {
    let s = s.trim();
    let bytes = s.as_bytes();
    if bytes.len() != 17 {
        return None;
    }
    let mut out = [0u8; 6];
    for i in 0..6 {
        let pos = i * 3;
        if i < 5 && bytes[pos + 2] != b':' {
            return None;
        }
        let hi = hex_nibble(bytes[pos])?;
        let lo = hex_nibble(bytes[pos + 1])?;
        out[i] = (hi << 4) | lo;
    }
    // Reject multicast and all-zero MACs
    if (out[0] & 0x01) != 0 {
        return None;
    }
    if out == [0; 6] {
        return None;
    }
    Some(out)
}

pub fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(10 + (b - b'a')),
        b'A'..=b'F' => Some(10 + (b - b'A')),
        _ => None,
    }
}

pub fn format_mac_str(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

pub fn format_family_addr(family: u8, addr: &[u8; 16]) -> String {
    if family == AF_INET_U8 {
        Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]).to_string()
    } else if family == AF_INET6_U8 {
        Ipv6Addr::from(*addr).to_string()
    } else {
        "0.0.0.0".to_string()
    }
}

pub fn format_ipv4_be(ipv4_be: u32) -> String {
    if ipv4_be == 0 {
        return String::new();
    }
    Ipv4Addr::from(ipv4_be.to_ne_bytes()).to_string()
}

pub fn parse_hhmm_minutes(s: &str, defval: u16) -> Option<u16> {
    if s.is_empty() {
        return Some(defval);
    }
    let (h_s, m_s) = s.trim().split_once(':')?;
    // Match sscanf("%u:%u") semantics: parse leading decimal integers
    let hh = parse_leading_uint(h_s)?;
    let mm = parse_leading_uint(m_s)?;
    if hh == 24 && mm == 0 {
        return Some(1440);
    }
    if hh > 23 || mm > 59 {
        return None;
    }
    Some((hh * 60 + mm) as u16)
}

fn parse_leading_uint(s: &str) -> Option<u32> {
    let s = s.trim_start();
    let end = s.bytes().take_while(|b| b.is_ascii_digit()).count();
    if end == 0 {
        return None;
    }
    s[..end].parse::<u32>().ok()
}

/// Bitmask matching `tm_wday` & kernel `days_mask`:
/// bit 0 = Sun (0 or 7), bit 1 = Mon (1) ... bit 6 = Sat (6).
pub fn parse_weekdays_mask(s: &str) -> u8 {
    if s.is_empty()
        || s.eq_ignore_ascii_case("all")
        || s.eq_ignore_ascii_case("daily")
        || s == "*"
    {
        return 0x7f;
    }
    if s.eq_ignore_ascii_case("weekdays") || s.eq_ignore_ascii_case("workdays") {
        return 0x3e;
    }
    if s.eq_ignore_ascii_case("weekend") || s.eq_ignore_ascii_case("weekends") {
        return 0x41;
    }

    let mut mask = 0u8;
    for tok in s.split(|c: char| matches!(c, ' ' | ',' | ';' | '\t')) {
        if tok.is_empty() {
            continue;
        }
        if tok.eq_ignore_ascii_case("sun") || tok == "0" || tok == "7" {
            mask |= 1 << 0;
        } else if tok.eq_ignore_ascii_case("mon") || tok == "1" {
            mask |= 1 << 1;
        } else if tok.eq_ignore_ascii_case("tue") || tok == "2" {
            mask |= 1 << 2;
        } else if tok.eq_ignore_ascii_case("wed") || tok == "3" {
            mask |= 1 << 3;
        } else if tok.eq_ignore_ascii_case("thu") || tok == "4" {
            mask |= 1 << 4;
        } else if tok.eq_ignore_ascii_case("fri") || tok == "5" {
            mask |= 1 << 5;
        } else if tok.eq_ignore_ascii_case("sat") || tok == "6" {
            mask |= 1 << 6;
        } else if let Some(hex) = tok.strip_prefix("0x") {
            if let Ok(v) = u32::from_str_radix(hex, 16) {
                mask |= (v as u8) & 0x7f;
            }
        }
    }
    if mask == 0 {
        0x7f
    } else {
        mask
    }
}

pub fn time_window_is_active(
    days_mask: u8,
    start_min: u16,
    end_min: u16,
    wday: i32,
    cur_min: i32,
) -> bool {
    if !(0..=6).contains(&wday) || days_mask == 0 {
        return false;
    }
    let wbit = 1u8 << (wday as u8);
    if start_min == end_min {
        return (days_mask & wbit) != 0;
    }
    if start_min < end_min {
        if (days_mask & wbit) == 0 {
            return false;
        }
        return cur_min >= start_min as i32 && cur_min < end_min as i32;
    }
    // Cross-midnight window (e.g. 23:00 -> 07:00)
    if cur_min >= start_min as i32 && (days_mask & wbit) != 0 {
        return true;
    }
    let prev_wday = (wday + 6) % 7;
    cur_min < end_min as i32 && (days_mask & (1u8 << (prev_wday as u8))) != 0
}

pub fn valid_token_no_ctrl(s: &str, max_len: usize) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > max_len {
        return false;
    }
    for &c in bytes {
        if c <= 0x20 || c >= 0x7f {
            return false;
        }
        if matches!(c, b';' | b'\'' | b'"' | b'\\' | b'`' | b'$' | b'{' | b'}') {
            return false;
        }
    }
    true
}

pub fn parse_u32_strict(s: &str, min_v: u32, max_v: u32) -> Option<u32> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    let mut acc: u64 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc * 10 + (b - b'0') as u64;
        if acc > max_v as u64 {
            return None;
        }
    }
    if acc < min_v as u64 {
        return None;
    }
    Some(acc as u32)
}

pub fn valid_ifname(s: &str) -> bool {
    if !valid_token_no_ctrl(s, 15) {
        return false;
    }
    if s == "." || s == ".." {
        return false;
    }
    let bytes = s.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
}

pub fn valid_ip_or_cidr_ex(s: &str, allow_cidr: bool, host_only_cidr: bool) -> Option<u8> {
    if !valid_token_no_ctrl(s, 64) {
        return None;
    }
    let (addr_part, cidr_len) = if let Some((a, p)) = s.split_once('/') {
        if !allow_cidr || p.contains('/') || a.is_empty() || a.len() >= 64 {
            return None;
        }
        let plen = parse_u32_strict(p, 0, 128)?;
        (a, Some(plen))
    } else {
        if s.len() >= 64 {
            return None;
        }
        (s, None)
    };

    if addr_part.contains(':') {
        Ipv6Addr::from_str(addr_part).ok()?;
        if let Some(plen) = cidr_len {
            if host_only_cidr {
                if plen != 128 {
                    return None;
                }
            } else if plen > 128 {
                return None;
            }
        }
        Some(AF_INET6_U8)
    } else {
        Ipv4Addr::from_str(addr_part).ok()?;
        if let Some(plen) = cidr_len {
            if host_only_cidr {
                if plen != 32 {
                    return None;
                }
            } else if plen > 32 {
                return None;
            }
        }
        Some(AF_INET_U8)
    }
}

pub fn valid_ip_or_cidr(s: &str, allow_cidr: bool) -> bool {
    valid_ip_or_cidr_ex(s, allow_cidr, false).is_some()
}

pub fn format_port_spec(expr: &str) -> Option<(String, bool, bool)> {
    let mut s = expr.trim_start_matches([' ', '\t']);
    if s.is_empty() {
        return None;
    }
    let mut neg = false;
    if let Some(rest) = s.strip_prefix("!=") {
        neg = true;
        s = rest.trim_start_matches([' ', '\t']);
    }
    if s.is_empty() || s.len() > 128 {
        return None;
    }
    if !s
        .bytes()
        .all(|c| c.is_ascii_digit() || matches!(c, b'-' | b',' | b' ' | b'\t'))
    {
        return None;
    }

    let mut out = String::new();
    let mut items = 0usize;
    for part in s.split(',') {
        let cur = part.trim_matches([' ', '\t']);
        if cur.is_empty() || items >= 16 {
            return None;
        }
        let seg = if let Some((lo_s, hi_s)) = cur.split_once('-') {
            if hi_s.contains('-') {
                return None;
            }
            let lo = parse_u32_strict(lo_s, 1, 65535)?;
            let hi = parse_u32_strict(hi_s, 1, 65535)?;
            if lo > hi {
                return None;
            }
            if lo == hi {
                format!("{lo}")
            } else {
                format!("{lo}-{hi}")
            }
        } else {
            let pt = parse_u32_strict(cur, 1, 65535)?;
            format!("{pt}")
        };
        if items > 0 {
            out.push_str(", ");
        }
        out.push_str(&seg);
        items += 1;
    }
    if items == 0 || out.len() >= 160 {
        return None;
    }
    Some((out, neg, items > 1))
}

pub fn valid_port_spec(s: &str) -> bool {
    format_port_spec(s).is_some()
}

pub fn format_dscp(s: &str) -> Option<String> {
    const DSCP_NAMES: [&str; 24] = [
        "cs0", "cs1", "cs2", "cs3", "cs4", "cs5", "cs6", "cs7", "be", "ef", "va", "le", "af11",
        "af12", "af13", "af21", "af22", "af23", "af31", "af32", "af33", "af41", "af42", "af43",
    ];
    let mut s = s.trim_start_matches([' ', '\t']);
    if s.is_empty() {
        return None;
    }
    let mut neg = false;
    if let Some(rest) = s.strip_prefix("!=") {
        neg = true;
        s = rest.trim_start_matches([' ', '\t']);
    }
    let tok_end = s
        .bytes()
        .take_while(|&b| b != b' ' && b != b'\t')
        .count();
    if tok_end == 0 || tok_end >= 16 {
        return None;
    }
    let rest = s[tok_end..].trim_start_matches([' ', '\t']);
    if !rest.is_empty() {
        return None;
    }
    let mut tok = s[..tok_end].to_ascii_lowercase();
    let ok = if parse_u32_strict(&tok, 0, 63).is_some() {
        true
    } else if tok.starts_with("0x") && (3..=4).contains(&tok.len()) {
        if let Ok(hv) = u32::from_str_radix(&tok[2..], 16) {
            if hv <= 63 {
                tok = format!("0x{hv:02x}");
                true
            } else {
                false
            }
        } else {
            false
        }
    } else {
        DSCP_NAMES.contains(&tok.as_str())
    };
    if !ok {
        return None;
    }
    Some(if neg { format!("!= {tok}") } else { tok })
}

pub fn valid_nft_addr_expr(val: &str, is_v6: bool) -> bool {
    if !valid_token_no_ctrl(val, 96) {
        return false;
    }
    if let Some(rest) = val.strip_prefix('@') {
        if rest.is_empty() || val.len() > 48 {
            return false;
        }
        return rest
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_');
    }
    if is_v6 && val.starts_with("::") && val.contains("/::") {
        let Some((lhs, rhs)) = val.split_once('/') else {
            return false;
        };
        if rhs.contains('/') || lhs.is_empty() || lhs.len() >= 64 {
            return false;
        }
        return Ipv6Addr::from_str(lhs).is_ok() && Ipv6Addr::from_str(rhs).is_ok();
    }
    match valid_ip_or_cidr_ex(val, true, false) {
        Some(af) => {
            if is_v6 {
                af == AF_INET6_U8
            } else {
                af == AF_INET_U8
            }
        }
        None => false,
    }
}

pub fn parse_weights_str(s: Option<&str>) -> ([u32; 8], bool) {
    let Some(raw) = s else {
        return (DEFAULT_WEIGHTS, true);
    };
    if raw.is_empty() {
        return (DEFAULT_WEIGHTS, true);
    }
    let mut out = [0u32; 8];
    let mut idx = 0usize;
    for tok in raw.split(|c: char| matches!(c, ' ' | ',' | '\t')) {
        if tok.is_empty() {
            continue;
        }
        if idx >= 8 {
            break;
        }
        let Ok(v) = tok.parse::<u64>() else {
            return (DEFAULT_WEIGHTS, false);
        };
        if !(1..=262_143).contains(&v) {
            return (DEFAULT_WEIGHTS, false);
        }
        out[idx] = v as u32;
        idx += 1;
    }
    if idx != 8 {
        return (DEFAULT_WEIGHTS, false);
    }
    (out, true)
}

pub fn parse_l7_target_arg(s: &str) -> Option<(u16, u8)> {
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix("app:") {
        let v = parse_u32_strict(rest, 1, 65535)?;
        return Some((v as u16, 0));
    }
    if let Some(rest) = s.strip_prefix("cat:") {
        let v = parse_u32_strict(rest, 1, 12)?;
        return Some((0, v as u8));
    }
    let v = parse_u32_strict(s, 1, 65535)?;
    Some((v as u16, 0))
}

pub fn make_app_limit_sec_id(has_mac: bool, mac: &[u8; 6], app_id: u16, cat_id: u8) -> String {
    if has_mac {
        let m = format!(
            "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
        );
        if app_id > 0 {
            format!("al_{m}_a{app_id}")
        } else {
            format!("al_{m}_c{cat_id}")
        }
    } else if app_id > 0 {
        format!("al_all_a{app_id}")
    } else {
        format!("al_all_c{cat_id}")
    }
}

#[derive(Clone, Debug)]
pub struct ArpEntry {
    pub ip: String,
    pub mac: [u8; 6],
}

#[derive(Clone, Debug)]
pub struct LeaseEntry {
    pub expiry: u64,
    pub mac: [u8; 6],
    pub ip: String,
    pub hostname: String,
}

pub fn parse_arp_text(text: &str, cap: usize) -> Vec<ArpEntry> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        if out.len() >= cap {
            break;
        }
        let mut it = line.split_whitespace();
        let (Some(ip_s), Some(_hw), Some(fl_s), Some(mac_s)) =
            (it.next(), it.next(), it.next(), it.next())
        else {
            continue;
        };
        if fl_s == "0x0" {
            continue;
        }
        let Some(mac) = parse_mac_str(mac_s) else {
            continue;
        };
        out.push(ArpEntry {
            ip: ip_s.to_string(),
            mac,
        });
    }
    out
}

pub fn parse_dhcp_leases_text(text: &str, cap: usize) -> Vec<LeaseEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        if out.len() >= cap {
            break;
        }
        let mut it = line.split_whitespace();
        let (Some(exp_s), Some(mac_s), Some(ip_s), Some(host_s)) =
            (it.next(), it.next(), it.next(), it.next())
        else {
            continue;
        };
        let Ok(expiry) = exp_s.parse::<u64>() else {
            continue;
        };
        let Some(mac) = parse_mac_str(mac_s) else {
            continue;
        };
        let hostname = if host_s == "*" {
            String::new()
        } else {
            host_s.chars().take(63).collect()
        };
        out.push(LeaseEntry {
            expiry,
            mac,
            ip: ip_s.to_string(),
            hostname,
        });
    }
    out
}

pub fn parse_ipv6_neigh_text(text: &str, cap: usize) -> Vec<ArpEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        if out.len() >= cap {
            break;
        }
        let mut it = line.split_whitespace();
        let Some(ip_s) = it.next() else {
            continue;
        };
        if !ip_s.contains(':') {
            continue;
        }
        if ip_s
            .as_bytes()
            .get(..5)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"fe80:"))
        {
            continue;
        }
        if ip_s
            .as_bytes()
            .get(..2)
            .is_some_and(|b| b.eq_ignore_ascii_case(b"ff"))
        {
            continue;
        }
        if Ipv6Addr::from_str(ip_s).is_err() {
            continue;
        }
        let mut mac_s: Option<&str> = None;
        let mut last_tok: Option<&str> = None;
        while let Some(tok) = it.next() {
            if tok == "lladdr" {
                mac_s = it.next();
                last_tok = mac_s;
            } else {
                last_tok = Some(tok);
            }
        }
        let Some(ms) = mac_s else {
            continue;
        };
        if let Some(lt) = last_tok {
            if lt.eq_ignore_ascii_case("FAILED") || lt.eq_ignore_ascii_case("INCOMPLETE") {
                continue;
            }
        }
        let Some(mac) = parse_mac_str(ms) else {
            continue;
        };
        out.push(ArpEntry {
            ip: ip_s.to_string(),
            mac,
        });
    }
    out
}

pub fn resolve_mac_or_ip_pure(
    arg: &str,
    arps: &[ArpEntry],
    leases: &[LeaseEntry],
    sqm_doc: Option<&UciDoc>,
) -> Option<([u8; 6], String)> {
    if let Some(mac) = parse_mac_str(arg) {
        let ip = arps
            .iter()
            .find(|a| a.mac == mac)
            .map(|a| a.ip.clone())
            .unwrap_or_default();
        return Some((mac, ip));
    }
    if let Some(a) = arps.iter().find(|a| a.ip == arg) {
        return Some((a.mac, arg.to_string()));
    }
    if let Some(l) = leases.iter().find(|l| l.ip == arg) {
        return Some((l.mac, arg.to_string()));
    }
    if let Some(doc) = sqm_doc {
        for s in &doc.secs {
            if s.stype != "host_limit" {
                continue;
            }
            if s.get("ip", "") == arg {
                if let Some(mac) = parse_mac_str(s.get("mac", "")) {
                    return Some((mac, arg.to_string()));
                }
            }
        }
    }
    None
}

#[derive(Clone, Debug)]
pub struct RuleHit {
    pub name: String,
    pub pkts: u64,
    pub bytes: u64,
}

pub fn parse_nft_rule_hits(text: &str, cap: usize) -> Vec<RuleHit> {
    let mut out: Vec<RuleHit> = Vec::new();
    for ln in text.lines() {
        let Some(cp_idx) = ln.find("counter packets ") else {
            continue;
        };
        let Some(cm_idx) = ln.find("comment \"SQM_RULE:") else {
            continue;
        };
        let rest_cp = &ln[cp_idx + "counter packets ".len()..];
        let mut parts = rest_cp.split_whitespace();
        let (Some(pk_s), Some(kw_b), Some(by_s)) = (parts.next(), parts.next(), parts.next()) else {
            continue;
        };
        if kw_b != "bytes" {
            continue;
        }
        let (Ok(pk), Ok(by)) = (pk_s.parse::<u64>(), by_s.parse::<u64>()) else {
            continue;
        };
        let after_cm = &ln[cm_idx + "comment \"SQM_RULE:".len()..];
        let raw_name = match after_cm.find('"') {
            Some(q) => &after_cm[..q],
            None => after_cm,
        };
        if raw_name.is_empty() {
            continue;
        }
        let rname = truncate_utf8(raw_name, 63);
        if let Some(existing) = out.iter_mut().find(|r| r.name == rname) {
            existing.pkts = existing.pkts.saturating_add(pk);
            existing.bytes = existing.bytes.saturating_add(by);
        } else if out.len() < cap {
            out.push(RuleHit {
                name: rname,
                pkts: pk,
                bytes: by,
            });
        }
    }
    out
}

#[derive(Clone, Debug)]
pub struct AutorateState {
    pub running: bool,
    pub state: String,
    pub load_pct: u32,
    pub ul_load_pct: u32,
    pub dl_load_pct: u32,
    pub ach_kbps: u32,
    pub ul_kbps: u32,
    pub dl_kbps: u32,
    pub rtt_ms: f64,
    pub base_ms: f64,
    pub delta_ms: f64,
    pub ul_qlen: u32,
    pub dl_qlen: u32,
    pub seddr: bool,
}

impl Default for AutorateState {
    fn default() -> Self {
        Self {
            running: false,
            state: "idle".to_string(),
            load_pct: 0,
            ul_load_pct: 0,
            dl_load_pct: 0,
            ach_kbps: 0,
            ul_kbps: 0,
            dl_kbps: 0,
            rtt_ms: 0.0,
            base_ms: 0.0,
            delta_ms: 0.0,
            ul_qlen: 0,
            dl_qlen: 0,
            seddr: false,
        }
    }
}

pub fn parse_autorate_state(line: &str) -> AutorateState {
    let mut st = AutorateState::default();
    let first_line = line.lines().next().unwrap_or("");
    for tok in first_line.split_whitespace() {
        let Some((k, v)) = tok.split_once('=') else {
            continue;
        };
        match k {
            "running" => st.running = v.parse::<i32>().unwrap_or(0) != 0,
            "state" => st.state = truncate_utf8(v, 31),
            "load_pct" => st.load_pct = v.parse::<u32>().unwrap_or(0),
            "ul_load_pct" => st.ul_load_pct = v.parse::<u32>().unwrap_or(0),
            "dl_load_pct" => st.dl_load_pct = v.parse::<u32>().unwrap_or(0),
            "ach_kbps" => st.ach_kbps = v.parse::<u32>().unwrap_or(0),
            "ul_kbps" => st.ul_kbps = v.parse::<u32>().unwrap_or(0),
            "dl_kbps" => st.dl_kbps = v.parse::<u32>().unwrap_or(0),
            "rtt_ms" => st.rtt_ms = v.parse::<f64>().unwrap_or(0.0),
            "base_ms" => st.base_ms = v.parse::<f64>().unwrap_or(0.0),
            "delta_ms" => st.delta_ms = v.parse::<f64>().unwrap_or(0.0),
            "ul_qlen" => st.ul_qlen = v.parse::<u32>().unwrap_or(0),
            "dl_qlen" => st.dl_qlen = v.parse::<u32>().unwrap_or(0),
            "seddr" => st.seddr = v.parse::<i32>().unwrap_or(0) != 0,
            _ => {}
        }
    }
    st
}

pub fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s[..cut].to_string()
}

pub fn count_custom_oaf_lines_text(text: &str) -> u32 {
    let mut cnt = 0u32;
    for line in text.lines() {
        let t = line.trim_start();
        if !t.is_empty() && !t.starts_with('#') {
            cnt = cnt.saturating_add(1);
        }
    }
    cnt
}
