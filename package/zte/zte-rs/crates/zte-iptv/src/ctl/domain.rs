// SPDX-License-Identifier: GPL-2.0-only
//! Pure domain logic for `zte-iptv-ctl`: port filtering/ordering/spec merging,
//! Option 60 encoding (ASCII/Hex/TLV/MD5/template), pure RFC 1321 MD5,
//! IPv4 CIDR calculations, validation rules, and ubus JSON parsing.
//! Zero OS/filesystem/process I/O dependencies.

use std::fmt::Write as _;
use std::net::Ipv4Addr;

pub fn add_unique_word(list: &mut Vec<String>, word: &str) {
    if word.is_empty() {
        return;
    }
    if !list.iter().any(|w| w == word) {
        list.push(word.to_string());
    }
}

pub fn extract_base_port(tok: &str) -> &str {
    tok.split(':').next().unwrap_or(tok)
}

/// Deterministic LAN port ordering: `lan1`..`lan8` first, followed by any remaining unique ports.
pub fn order_lan_ports(raw: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(raw.len());
    for idx in 1..=8 {
        let target = format!("lan{idx}");
        if raw.iter().any(|p| p == &target) {
            add_unique_word(&mut out, &target);
        }
    }
    for p in raw {
        add_unique_word(&mut out, p);
    }
    out
}

/// Filter out virtual/wireless/WAN/VLAN/tunnel interfaces, keeping physical LAN ports only.
pub fn is_candidate_lan_port(p: &str) -> bool {
    if p.is_empty() {
        return false;
    }
    if p == "lo" || p == "pon" || p.contains('.') {
        return false;
    }
    const EXCLUDED_PREFIXES: &[&str] = &[
        "br-", "pon.", "wlan", "phy", "ap", "ra", "rai", "usb", "wwan", "tun", "tap", "wg",
        "veth", "sit", "gre", "ip6", "xfrm", "ifb",
    ];
    for pfx in EXCLUDED_PREFIXES {
        if p.starts_with(pfx) {
            return false;
        }
    }
    true
}

/// Merge current bridge port specs with saved pulled specs, preserving `:t`/`:u` VLAN suffixes
/// and keeping only candidate physical LAN ports (deduplicated by base port name).
pub fn merge_port_specs(cur_raw: &[String], saved_specs: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for tok in cur_raw.iter().chain(saved_specs.iter()) {
        let base = extract_base_port(tok);
        if !is_candidate_lan_port(base) {
            continue;
        }
        if !out.iter().any(|e| extract_base_port(e) == base) {
            out.push(tok.clone());
        }
    }
    out
}

/// Map a list of base port names onto their full specs (preserving `:t`/`:u` from `cur_raw`/`spec_pool`).
pub fn resolve_bridge_port_specs(
    ports_list: &[String],
    cur_raw: &[String],
    spec_pool: &[String],
) -> Vec<String> {
    let mut new_list = Vec::with_capacity(ports_list.len());
    for base in ports_list {
        let matched = cur_raw
            .iter()
            .chain(spec_pool.iter())
            .find(|tok| extract_base_port(tok) == base)
            .map(|s| s.as_str())
            .unwrap_or(base.as_str());
        add_unique_word(&mut new_list, matched);
    }
    new_list
}

pub fn ascii_to_hex(s: &str) -> String {
    let mut out = String::with_capacity(s.len() * 2);
    for b in s.as_bytes() {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Normalize a user-supplied hex Option 60 / Option 61 string:
/// trims whitespace, strips leading `0x3c:`, `0x3d:`, `3c:`, `3d:`, `60:`, `61:`, `0x`,
/// lowercases, strips `:`, ` `, `-`, and validates non-empty even hex digits.
pub fn normalize_hex_str(raw: &str) -> Option<String> {
    let mut s = raw.trim();
    // Match exact sequential sed strip order from zte-iptv-ctl lines 308-310
    for prefix in ["0x3c:", "0X3c:", "0x3C:", "0X3C:", "0x3d:", "0X3d:", "0x3D:", "0X3D:"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest;
            break;
        }
    }
    for prefix in ["3c:", "3C:", "3d:", "3D:"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest;
            break;
        }
    }
    if let Some(rest) = s.strip_prefix("60:") {
        s = rest;
    }
    if let Some(rest) = s.strip_prefix("61:") {
        s = rest;
    }
    if let Some(rest) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        s = rest;
    }

    let mut cleaned = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch == ':' || ch == ' ' || ch == '-' {
            continue;
        }
        if !ch.is_ascii_hexdigit() {
            return None;
        }
        cleaned.push(ch.to_ascii_lowercase());
    }
    if cleaned.is_empty() || (cleaned.len() % 2) != 0 {
        return None;
    }
    Some(cleaned)
}

/// Pure RFC 1321 MD5 digest (lowercase 32-hex-char string). Zero external crates, zero subprocesses.
pub fn md5_hex(data: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(((data.len() + 9 + 63) / 64) * 64);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, w) in chunk.chunks_exact(4).enumerate() {
            m[i] = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = if i < 16 {
                ((b & c) | ((!b) & d), i)
            } else if i < 32 {
                ((d & b) | ((!d) & c), (5 * i + 1) % 16)
            } else if i < 48 {
                (b ^ c ^ d, (3 * i + 5) % 16)
            } else {
                (c ^ (b | (!d)), (7 * i) % 16)
            };
            let f = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut digest = [0u8; 16];
    digest[0..4].copy_from_slice(&a0.to_le_bytes());
    digest[4..8].copy_from_slice(&b0.to_le_bytes());
    digest[8..12].copy_from_slice(&c0.to_le_bytes());
    digest[12..16].copy_from_slice(&d0.to_le_bytes());

    let mut hex = String::with_capacity(32);
    for b in digest {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

#[allow(clippy::too_many_arguments)]
pub fn render_opt60_template(
    tpl: &str,
    vendor: &str,
    user: &str,
    pass: &str,
    md5_p: &str,
    md5_up: &str,
    md5_colon: &str,
    mac: &str,
    mac_raw: &str,
    ts: &str,
) -> String {
    tpl.replace("{vendor}", vendor)
        .replace("{user}", user)
        .replace("{pass}", pass)
        .replace("{md5_pass}", md5_p)
        .replace("{md5_user_pass}", md5_up)
        .replace("{md5_colon}", md5_colon)
        .replace("{md5}", md5_up)
        .replace("{mac}", mac)
        .replace("{mac_raw}", mac_raw)
        .replace("{ts}", ts)
}

#[derive(Debug, Clone, Default)]
pub struct Opt60Config {
    pub auth_type: String,
    pub vendorid: String,
    pub opt60_hex: String,
    pub auth_algo: String,
    pub auth_user: String,
    pub auth_pass: String,
    pub auth_vendor: String,
    pub auth_template: String,
    pub eff_mac_upper: String,
    pub timestamp_sec: u64,
}

/// Build Option 60 hex payload matching `zte-iptv-ctl` `build_option60_payload_hex()`.
/// Returns `Ok(None)` when no Option 60 should be sent, `Err(())` for invalid hex input.
pub fn build_option60_payload_hex(cfg: &Opt60Config) -> Result<Option<String>, ()> {
    match cfg.auth_type.as_str() {
        "" | "none" | "static_unauth" => Ok(None),
        "ascii" => {
            if cfg.vendorid.is_empty() {
                Ok(None)
            } else {
                Ok(Some(ascii_to_hex(&cfg.vendorid)))
            }
        }
        "hex" => {
            if cfg.opt60_hex.is_empty() {
                Ok(None)
            } else {
                normalize_hex_str(&cfg.opt60_hex).map(Some).ok_or(())
            }
        }
        "auth" => {
            let algo = if cfg.auth_algo.is_empty() {
                "plain"
            } else {
                cfg.auth_algo.as_str()
            };
            let vendor = if cfg.auth_vendor.is_empty() {
                "CTCIPTV"
            } else {
                cfg.auth_vendor.as_str()
            };
            let mut tpl = if cfg.auth_template.is_empty() {
                "{vendor}|{user}|{pass}".to_string()
            } else {
                cfg.auth_template.clone()
            };
            let eff_mac = cfg.eff_mac_upper.to_ascii_uppercase();
            let mac_raw: String = eff_mac
                .chars()
                .filter(|&c| c != ':' && c != '-')
                .map(|c| c.to_ascii_lowercase())
                .collect();
            let ts = cfg.timestamp_sec.to_string();
            let md5_p = md5_hex(cfg.auth_pass.as_bytes());
            let mut up_buf = String::with_capacity(cfg.auth_user.len() + cfg.auth_pass.len());
            up_buf.push_str(&cfg.auth_user);
            up_buf.push_str(&cfg.auth_pass);
            let md5_up = md5_hex(up_buf.as_bytes());
            let colon_buf = format!("{}:{}", cfg.auth_user, cfg.auth_pass);
            let md5_colon = md5_hex(colon_buf.as_bytes());

            let out = match algo {
                "tlv_md5" => {
                    let v_hex = if vendor.is_empty() {
                        String::new()
                    } else {
                        ascii_to_hex(vendor)
                    };
                    let u_hex = ascii_to_hex(&cfg.auth_user);
                    let u_len = (u_hex.len() / 2).min(255);
                    format!("{v_hex}01{u_len:02x}{u_hex}0210{md5_up}")
                }
                "tlv_plain" => {
                    let v_hex = if vendor.is_empty() {
                        String::new()
                    } else {
                        ascii_to_hex(vendor)
                    };
                    let u_hex = ascii_to_hex(&cfg.auth_user);
                    let p_hex = ascii_to_hex(&cfg.auth_pass);
                    let u_len = (u_hex.len() / 2).min(255);
                    let p_len = (p_hex.len() / 2).min(255);
                    format!("{v_hex}01{u_len:02x}{u_hex}02{p_len:02x}{p_hex}")
                }
                "md5_pass" => {
                    if !tpl.contains("{md5") && !tpl.contains("{pass}") {
                        tpl = "{vendor}|{user}|{md5_pass}".to_string();
                    }
                    let rendered = render_opt60_template(
                        &tpl, vendor, &cfg.auth_user, &md5_p, &md5_p, &md5_p, &md5_colon,
                        &eff_mac, &mac_raw, &ts,
                    );
                    ascii_to_hex(&rendered)
                }
                "md5_user_pass" => {
                    if !tpl.contains("{md5") && !tpl.contains("{pass}") {
                        tpl = "{vendor}|{user}|{md5_user_pass}".to_string();
                    }
                    let rendered = render_opt60_template(
                        &tpl, vendor, &cfg.auth_user, &md5_up, &md5_p, &md5_up, &md5_colon,
                        &eff_mac, &mac_raw, &ts,
                    );
                    ascii_to_hex(&rendered)
                }
                _ => {
                    if tpl.is_empty() {
                        tpl = "{vendor}|{user}|{pass}".to_string();
                    }
                    let rendered = render_opt60_template(
                        &tpl,
                        vendor,
                        &cfg.auth_user,
                        &cfg.auth_pass,
                        &md5_p,
                        &md5_up,
                        &md5_colon,
                        &eff_mac,
                        &mac_raw,
                        &ts,
                    );
                    ascii_to_hex(&rendered)
                }
            };
            Ok(Some(out))
        }
        _ => Ok(None),
    }
}

pub fn validate_macaddr(mac: &str) -> bool {
    let bytes = mac.as_bytes();
    if bytes.len() != 17 {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        if (i + 1) % 3 == 0 {
            if b != b':' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

pub fn validate_vlan_id(raw: &str, reserved_vids: &[u16], is_mcast: bool) -> Result<u16, String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(if is_mcast {
            "独立组播 VLAN ID 必须是 1-4094 的数字或留空".to_string()
        } else {
            "请输入有效的 IPTV 业务 VLAN ID (1-4094)".to_string()
        });
    }
    let vid: u32 = raw.parse().unwrap_or(0);
    if !(1..=4094).contains(&vid) {
        return Err(if is_mcast {
            "独立组播 VLAN ID 必须在 1 到 4094 之间".to_string()
        } else {
            "IPTV 业务 VLAN ID 必须在 1 到 4094 之间".to_string()
        });
    }
    let vid16 = vid as u16;
    if reserved_vids.contains(&vid16) {
        let rstr = reserved_vids
            .iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join(" ");
        return Err(if is_mcast {
            format!("独立组播 VLAN ID {vid16} 与内置交换机硬件传输通道冲突 (保留 VID: {rstr})")
        } else {
            format!(
                "VLAN ID {vid16} 与内置交换机硬件传输通道冲突 (保留 VID: {rstr})，请改用其他 VLAN ID"
            )
        });
    }
    Ok(vid16)
}

pub fn parse_table_id(raw: Option<&str>) -> u16 {
    let Some(s) = raw else {
        return 108;
    };
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return 108;
    }
    match s.parse::<u16>() {
        Ok(v) if (1..=252).contains(&v) => v,
        _ => 108,
    }
}

pub fn parse_msd_port(raw: Option<&str>) -> u16 {
    let Some(s) = raw else {
        return 4022;
    };
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return 4022;
    }
    s.parse::<u16>().unwrap_or(4022)
}

/// Pure IPv4 `ipcalc.sh` replacement: returns `(network_addr, prefix_len)` for a valid IP + mask.
pub fn ipcalc_v4(ip_str: &str, mask_str: &str) -> Option<(Ipv4Addr, u8)> {
    let ip: Ipv4Addr = ip_str.trim().parse().ok()?;
    let mask_s = mask_str.trim();
    let (mask_u32, prefix): (u32, u8) = if let Ok(mask_ip) = mask_s.parse::<Ipv4Addr>() {
        let m = u32::from(mask_ip);
        let ones = m.leading_ones() as u8;
        let expected = if ones == 0 {
            0
        } else {
            u32::MAX.checked_shl(32 - u32::from(ones)).unwrap_or(0)
        };
        if m != expected {
            return None;
        }
        (m, ones)
    } else if let Ok(p) = mask_s.parse::<u8>() {
        if p > 32 {
            return None;
        }
        let m = if p == 0 {
            0
        } else {
            u32::MAX.checked_shl(32 - u32::from(p)).unwrap_or(0)
        };
        (m, p)
    } else {
        return None;
    };
    let net = Ipv4Addr::from(u32::from(ip) & mask_u32);
    Some((net, prefix))
}

pub fn sanitize_reqopts(raw: &str) -> String {
    raw.replace(',', " ")
        .split_whitespace()
        .filter(|tok| !tok.is_empty() && tok.bytes().all(|b| b.is_ascii_digit()))
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn format_dns_csv(raw: &str) -> String {
    raw.replace(',', " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(",")
}

pub fn resolve_clientid_hex(clientid: &str, clone_mac: bool, eff_mac: &str) -> Option<String> {
    if !clientid.is_empty() {
        let hex = normalize_hex_str(clientid).unwrap_or_else(|| ascii_to_hex(clientid));
        if hex.is_empty() {
            None
        } else {
            Some(hex)
        }
    } else if clone_mac && !eff_mac.is_empty() {
        let stripped: String = eff_mac
            .chars()
            .filter(|&c| c != ':' && c != '-')
            .map(|c| c.to_ascii_lowercase())
            .collect();
        let cid = format!("01{stripped}");
        if cid.len() == 14 && cid.bytes().all(|b| b.is_ascii_hexdigit()) {
            Some(cid)
        } else {
            None
        }
    } else {
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortPlanOutcome {
    Proceed {
        effective_mode: String,
        sel_ports: Vec<String>,
        remain_ports: Vec<String>,
        downgraded_wan_only: bool,
    },
    DisableNoPorts,
}

/// Pure anti-lockout & port-partition planner matching `zte-iptv-ctl` lines 821-860.
pub fn plan_lan_port_partition(
    mode: &str,
    bridge_router_ipoe: bool,
    wan_dev: &str,
    full_pool: &[String],
    raw_sel: &[String],
) -> Result<PortPlanOutcome, String> {
    if mode == "ipoe_wan_only" {
        return Ok(PortPlanOutcome::Proceed {
            effective_mode: "ipoe_wan_only".to_string(),
            sel_ports: Vec::new(),
            remain_ports: full_pool.to_vec(),
            downgraded_wan_only: false,
        });
    }

    if full_pool.is_empty() {
        return Err("br-lan 下未扫描到可用物理 LAN 端口".to_string());
    }

    let mut sel = Vec::new();
    for tok in raw_sel {
        let base = extract_base_port(tok);
        if base.is_empty() {
            continue;
        }
        if base == wan_dev {
            return Err(format!("绑定端口 {base} 与上游父接口 {wan_dev} 冲突"));
        }
        if !full_pool.iter().any(|p| p == base) {
            return Err(format!(
                "端口 {base} 不属于 br-lan 物理端口池 ({})",
                full_pool.join(" ")
            ));
        }
        add_unique_word(&mut sel, base);
    }
    let sel_ports = order_lan_ports(&sel);

    if sel_ports.is_empty() {
        if mode == "ipoe_bridge" && !bridge_router_ipoe {
            return Ok(PortPlanOutcome::DisableNoPorts);
        }
        return Ok(PortPlanOutcome::Proceed {
            effective_mode: "ipoe_wan_only".to_string(),
            sel_ports: Vec::new(),
            remain_ports: full_pool.to_vec(),
            downgraded_wan_only: true,
        });
    }

    let mut remain_ports = Vec::new();
    for p in full_pool {
        if !sel_ports.iter().any(|s| s == p) {
            add_unique_word(&mut remain_ports, p);
        }
    }
    if remain_ports.is_empty() {
        return Err(format!(
            "防锁死保护已拦截：br-lan 至少必须保留 1 个物理 LAN 口（当前总端口: {}）",
            full_pool.join(" ")
        ));
    }

    Ok(PortPlanOutcome::Proceed {
        effective_mode: mode.to_string(),
        sel_ports,
        remain_ports,
        downgraded_wan_only: false,
    })
}

pub fn parse_kv_value(text: &str, key: &str) -> Option<String> {
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            if k == key {
                return Some(v.trim_end_matches('\r').to_string());
            }
        }
    }
    None
}

/// Validate that `raw` is a syntactically balanced JSON object (`{ ... }`) safe to embed verbatim.
pub fn is_valid_json_object(raw: &str) -> bool {
    let s = raw.trim();
    if !s.starts_with('{') || !s.ends_with('}') {
        return false;
    }
    let mut depth: i32 = 0;
    let mut in_str = false;
    let mut esc = false;
    for (idx, ch) in s.char_indices() {
        if in_str {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' | '[' => depth += 1,
            '}' | ']' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
                if depth == 0 && idx + ch.len_utf8() < s.len() {
                    return false;
                }
            }
            _ => {}
        }
    }
    !in_str && depth == 0
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UbusWanStatus {
    pub up: bool,
    pub pending: bool,
    pub device: String,
    pub uptime: u64,
    pub ipaddr: String,
    pub mask: String,
}

/// Parse `ubus -S call network.interface.zte_iptv_wan status` JSON without spawning `jshn.sh`.
pub fn parse_ubus_wan_status(raw: &str) -> Option<UbusWanStatus> {
    if !is_valid_json_object(raw) {
        return None;
    }
    let mut st = UbusWanStatus::default();
    st.up = json_find_bool(raw, "up").unwrap_or(false);
    st.pending = json_find_bool(raw, "pending").unwrap_or(false);
    let l3 = json_find_string(raw, "l3_device").unwrap_or_default();
    let dev = json_find_string(raw, "device").unwrap_or_default();
    st.device = if !l3.is_empty() { l3 } else { dev };
    st.uptime = json_find_u64(raw, "uptime").unwrap_or(0);

    if let Some(arr_slice) = json_find_subslice(raw, "ipv4-address", '[', ']') {
        if let Some(obj_start) = arr_slice.find('{') {
            let sub = &arr_slice[obj_start..];
            if let Some(addr) = json_find_string(sub, "address") {
                st.ipaddr = addr;
            }
            if let Some(m) = json_find_u64(sub, "mask") {
                st.mask = m.to_string();
            } else if let Some(m) = json_find_string(sub, "mask") {
                st.mask = m;
            }
        }
    }
    Some(st)
}

fn json_find_key_value_start<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let bytes = json.as_bytes();
    let needle = format!("\"{key}\"");
    let mut i = 0usize;
    let mut in_str = false;
    let mut esc = false;
    let mut depth = 0i32;

    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'{' | b'[' => {
                depth += 1;
                i += 1;
            }
            b'}' | b']' => {
                depth -= 1;
                i += 1;
            }
            b'"' => {
                if depth == 1 && json[i..].starts_with(&needle) {
                    let after_key = json[i + needle.len()..].trim_start();
                    if let Some(val) = after_key.strip_prefix(':') {
                        return Some(val.trim_start());
                    }
                }
                in_str = true;
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

fn json_find_bool(json: &str, key: &str) -> Option<bool> {
    let v = json_find_key_value_start(json, key)?;
    if v.starts_with("true") {
        Some(true)
    } else if v.starts_with("false") {
        Some(false)
    } else if v.starts_with('1') {
        Some(true)
    } else if v.starts_with('0') {
        Some(false)
    } else {
        None
    }
}

fn json_find_u64(json: &str, key: &str) -> Option<u64> {
    let v = json_find_key_value_start(json, key)?;
    let digits: String = v.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse().ok()
}

fn json_find_string(json: &str, key: &str) -> Option<String> {
    let v = json_find_key_value_start(json, key)?;
    let rest = v.strip_prefix('"')?;
    let mut out = String::new();
    let mut esc = false;
    for ch in rest.chars() {
        if esc {
            match ch {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            }
            esc = false;
        } else if ch == '\\' {
            esc = true;
        } else if ch == '"' {
            return Some(out);
        } else {
            out.push(ch);
        }
    }
    None
}

fn json_find_subslice<'a>(json: &'a str, key: &str, open: char, close: char) -> Option<&'a str> {
    let v = json_find_key_value_start(json, key)?;
    if !v.starts_with(open) {
        return None;
    }
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    for (idx, ch) in v.char_indices() {
        if in_str {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        if ch == '"' {
            in_str = true;
        } else if ch == open {
            depth += 1;
        } else if ch == close {
            depth -= 1;
            if depth == 0 {
                return Some(&v[..=idx]);
            }
        }
    }
    None
}
