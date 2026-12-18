// SPDX-License-Identifier: GPL-2.0-only
//! Pure SQM policy compiler: UCI MAC policies, app limits, host limits,
//! kernel command buffer builders, nftables `inet zte_sqm` table generator,
//! deterministic MAC-guard state signature, and autorate args builder.

use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use zte_sys::uapi_npu::{ZTE_NPU_SQM_MAX_MPOL_BATCH, ZTE_NPU_SQM_RULE_APPS_MAX};

use crate::parse::{
    crc32_ieee, format_dscp, format_mac_str, format_port_spec, parse_hhmm_minutes, parse_mac_str,
    parse_weekdays_mask, time_window_is_active, truncate_utf8, valid_ifname, valid_ip_or_cidr,
    valid_ip_or_cidr_ex, valid_nft_addr_expr, valid_port_spec, ArpEntry, LeaseEntry, AF_INET6_U8,
    AF_INET_U8,
};
use crate::uci::{UciDoc, UciSec};

#[derive(Clone, Debug)]
pub struct ParsedMacPol {
    pub mac: [u8; 6],
    pub action: u8, // 1=block, 2=low, 3=vip, 4=queue
    pub days_mask: u8,
    pub target_q: u8,
    pub flags: u8, // BIT(3)=QUIC_DROP, BIT(4)=GUARD_DOH
    pub start_min: u16,
    pub end_min: u16,
    pub cat_mask: u16,
    pub app_ids: [u16; ZTE_NPU_SQM_RULE_APPS_MAX],
    pub quota_min: u32,
    pub quota_mb: u32,
    pub up_kbps: u32,
    pub down_kbps: u32,
    pub active_now: bool,
    pub has_l7_or_quota: bool,
    pub sec_id: String,
    pub name: String,
    pub hostname: String,
    pub configured_mac: String,
    pub mac_source: &'static str, // "hostname" | "static" | "unmatched"
    pub resolved: bool,
}

#[derive(Clone, Debug)]
pub struct ParsedAppLimit {
    pub sec_id: String,
    pub name: String,
    pub has_mac: bool,
    pub mac: [u8; 6],
    pub cat_id: u8,
    pub app_id: u16,
    pub up_kbps: u32,
    pub down_kbps: u32,
}

#[derive(Clone, Debug)]
pub struct EffMacPol {
    pub mac: [u8; 6],
    pub act: u8,
    pub no_quic: bool,
    pub no_doh: bool,
    pub up_k: u32,
    pub dn_k: u32,
}

fn parse_pol_u16_tokens(
    raw: &str,
    cat_mask_io: Option<&mut u16>,
    apps_io: Option<&mut [u16; ZTE_NPU_SQM_RULE_APPS_MAX]>,
    napp_io: Option<&mut usize>,
    is_cat: bool,
) {
    let mut cat_mask = cat_mask_io;
    let mut apps = apps_io;
    let mut napp = napp_io;

    for tok in raw.split(|c: char| c.is_ascii_whitespace() || c == ',' || c == ';') {
        if tok.is_empty() {
            continue;
        }
        let val = if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X")) {
            u64::from_str_radix(hex, 16).ok()
        } else {
            tok.parse::<u64>().ok()
        };
        let Some(v) = val else { continue };
        if is_cat {
            if (1..=12).contains(&v) {
                if let Some(cm) = cat_mask.as_deref_mut() {
                    *cm |= 1u16 << (v as u16);
                }
            }
        } else if (1..=65535).contains(&v) {
            if let (Some(arr), Some(cnt)) = (apps.as_deref_mut(), napp.as_deref_mut()) {
                if *cnt < ZTE_NPU_SQM_RULE_APPS_MAX && !arr[..*cnt].contains(&(v as u16)) {
                    arr[*cnt] = v as u16;
                    *cnt += 1;
                }
            }
        }
    }
}

fn lease_hostname_matches(lease_host: &str, wanted: &str) -> bool {
    let lh = lease_host.trim();
    let w = wanted.trim();
    if lh.is_empty() || w.is_empty() || lh == "*" {
        return false;
    }
    if lh.eq_ignore_ascii_case(w) {
        return true;
    }
    if lh.len() > w.len() && lh[..w.len()].eq_ignore_ascii_case(w) {
        return matches!(lh.as_bytes()[w.len()], b'-' | b'_' | b' ' | b'.');
    }
    false
}

/// Resolve the freshest DHCP lease MAC for `wanted` hostname (exact match preferred over
/// separator-delimited prefix match, then highest lease expiry timestamp so Apple Private
/// Wi-Fi Address MAC rotation immediately wins).
pub fn resolve_hostname_mac(wanted: &str, leases: &[LeaseEntry]) -> Option<[u8; 6]> {
    let w = wanted.trim();
    if w.is_empty() {
        return None;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut best: Option<&LeaseEntry> = None;
    for l in leases {
        // Ignore expired DHCP leases (`expiry == 0` means infinite/static lease in dnsmasq).
        if l.expiry > 0 && now > 1_700_000_000 && l.expiry <= now {
            continue;
        }
        if !lease_hostname_matches(&l.hostname, w) {
            continue;
        }
        let take = match best {
            None => true,
            Some(b) => {
                let l_exact = l.hostname.trim().eq_ignore_ascii_case(w);
                let b_exact = b.hostname.trim().eq_ignore_ascii_case(w);
                (l_exact && !b_exact) || (l_exact == b_exact && l.expiry >= b.expiry)
            }
        };
        if take {
            best = Some(l);
        }
    }
    best.map(|l| l.mac)
}

/// Returns true iff any enabled `mac_policy` section specifies a dynamic `hostname`.
pub fn doc_has_hostname_mac_policy(doc: &UciDoc) -> bool {
    doc.secs.iter().any(|s| {
        s.stype == "mac_policy"
            && s.get_bool("enabled", true)
            && !s.get("hostname", "").trim().is_empty()
    })
}

pub fn collect_uci_mac_policies(
    doc: &UciDoc,
    cur_wday: i32,
    cur_min: i32,
) -> Vec<ParsedMacPol> {
    collect_uci_mac_policies_with_leases(doc, &[], cur_wday, cur_min)
}

pub fn collect_uci_mac_policies_with_leases(
    doc: &UciDoc,
    leases: &[LeaseEntry],
    cur_wday: i32,
    cur_min: i32,
) -> Vec<ParsedMacPol> {
    collect_uci_mac_policies_inner(doc, leases, cur_wday, cur_min, false)
}

/// Like [`collect_uci_mac_policies_with_leases`], but also keeps enabled hostname-only
/// policies whose hostname currently has no active DHCP lease (`resolved == false`,
/// `mac_source == "unmatched"`) for status/UI visibility.
pub fn collect_uci_mac_policies_all_with_leases(
    doc: &UciDoc,
    leases: &[LeaseEntry],
    cur_wday: i32,
    cur_min: i32,
) -> Vec<ParsedMacPol> {
    collect_uci_mac_policies_inner(doc, leases, cur_wday, cur_min, true)
}

fn collect_uci_mac_policies_inner(
    doc: &UciDoc,
    leases: &[LeaseEntry],
    cur_wday: i32,
    cur_min: i32,
    include_unmatched: bool,
) -> Vec<ParsedMacPol> {
    let mut out = Vec::new();
    for s in &doc.secs {
        if out.len() >= ZTE_NPU_SQM_MAX_MPOL_BATCH {
            break;
        }
        if s.stype != "mac_policy" || !s.get_bool("enabled", true) {
            continue;
        }
        let host_raw = s.get("hostname", "").trim();
        let static_mac_raw = s.get("mac", "").trim();
        let static_mac = parse_mac_str(static_mac_raw);
        let (mac, mac_source, resolved) = if !host_raw.is_empty() {
            if let Some(lmac) = resolve_hostname_mac(host_raw, leases) {
                (lmac, "hostname", true)
            } else if let Some(smac) = static_mac {
                (smac, "static", true)
            } else if include_unmatched {
                ([0u8; 6], "unmatched", false)
            } else {
                continue;
            }
        } else if let Some(smac) = static_mac {
            (smac, "static", true)
        } else {
            continue;
        };
        let mode_s = s.get("mode", "block");
        let (act, tq) = if mode_s.eq_ignore_ascii_case("block")
            || mode_s.eq_ignore_ascii_case("drop")
        {
            (1u8, 1u8)
        } else if mode_s.eq_ignore_ascii_case("low") || mode_s.eq_ignore_ascii_case("throttle") {
            (2u8, 1u8)
        } else if mode_s.eq_ignore_ascii_case("vip") || mode_s.eq_ignore_ascii_case("priority") {
            (3u8, (s.get_u32("target_queue", 1) & 7) as u8)
        } else if mode_s.eq_ignore_ascii_case("queue") {
            (4u8, (s.get_u32("target_queue", 1) & 7) as u8)
        } else {
            let mb = mode_s.as_bytes();
            if mb.len() == 2 && (mb[0] == b'q' || mb[0] == b'Q') && (b'0'..=b'7').contains(&mb[1]) {
                (4u8, mb[1] - b'0')
            } else {
                continue;
            }
        };

        let Some(st_m) = parse_hhmm_minutes(s.get("start_time", "00:00"), 0) else {
            continue;
        };
        let Some(en_m) = parse_hhmm_minutes(s.get("end_time", "24:00"), 1440) else {
            continue;
        };
        let dmask = parse_weekdays_mask(s.get("weekdays", "all"));
        let (up_k, dn_k) = if act == 2 {
            let u = s.get_u32("up_kbps", 256).max(64);
            let d = s.get_u32("down_kbps", 512).max(64);
            (u, d)
        } else {
            (0, 0)
        };

        let mut cat_mask = (s.get_u32("cat_mask", 0) & 0x1ffe) as u16;
        let mut app_ids = [0u16; ZTE_NPU_SQM_RULE_APPS_MAX];
        let mut napp = 0usize;
        for o in &s.opts {
            if o.val.is_empty() {
                continue;
            }
            if o.key == "cats" || o.key == "cat_ids" {
                parse_pol_u16_tokens(&o.val, Some(&mut cat_mask), None, None, true);
            } else if o.key == "apps" || o.key == "app_ids" {
                parse_pol_u16_tokens(&o.val, None, Some(&mut app_ids), Some(&mut napp), false);
            }
        }

        let q_min = s.get_u32("quota_min", 0);
        let q_mb = s.get_u32("quota_mb", 0);
        let quic_fb = s.get_bool("quic_fallback", cat_mask != 0 || napp > 0);
        let guard_doh = s.get_bool("block_doh", false);
        let flags = (if quic_fb { 0x08 } else { 0 }) | (if guard_doh { 0x10 } else { 0 });

        out.push(ParsedMacPol {
            mac,
            action: act,
            days_mask: dmask,
            target_q: tq & 7,
            flags,
            start_min: st_m,
            end_min: en_m,
            cat_mask,
            app_ids,
            quota_min: q_min,
            quota_mb: q_mb,
            up_kbps: up_k,
            down_kbps: dn_k,
            active_now: time_window_is_active(dmask, st_m, en_m, cur_wday, cur_min),
            has_l7_or_quota: cat_mask != 0 || napp > 0 || q_min > 0 || q_mb > 0,
            sec_id: truncate_utf8(&s.name, 39),
            name: truncate_utf8(s.get("name", ""), 47),
            hostname: truncate_utf8(host_raw, 63),
            configured_mac: static_mac.map(|m| format_mac_str(&m)).unwrap_or_default(),
            mac_source,
            resolved,
        });
    }
    out
}

pub fn collect_uci_app_limits(doc: &UciDoc) -> Vec<ParsedAppLimit> {
    let mut out = Vec::new();
    for s in &doc.secs {
        if out.len() >= 128 {
            break;
        }
        if s.stype != "app_limit" || !s.get_bool("enabled", true) {
            continue;
        }
        let aid = s.get_u32("app_id", 0);
        let cid = s.get_u32("cat_id", 0);
        let up_k = s.get_u32("up_kbps", 0);
        let dn_k = s.get_u32("down_kbps", 0);
        if (aid == 0 && (cid == 0 || cid > 12)) || aid > 65535 || (up_k == 0 && dn_k == 0) {
            continue;
        }
        let ms = s.get("mac", "");
        let (has_mac, mac) = if !ms.is_empty() && !ms.eq_ignore_ascii_case("any") && ms != "*" {
            let Some(m) = parse_mac_str(ms) else {
                continue;
            };
            (true, m)
        } else {
            (false, [0; 6])
        };
        out.push(ParsedAppLimit {
            sec_id: truncate_utf8(&s.name, 39),
            name: truncate_utf8(s.get("name", ""), 47),
            has_mac,
            mac,
            cat_id: if cid <= 12 { cid as u8 } else { 0 },
            app_id: aid as u16,
            up_kbps: up_k,
            down_kbps: dn_k,
        });
    }
    out
}

pub fn dedup_effective_mac_policies(pols: &[ParsedMacPol]) -> (Vec<EffMacPol>, bool) {
    let mut eff: Vec<EffMacPol> = Vec::new();
    for p in pols {
        let idx = match eff.iter().position(|e| e.mac == p.mac) {
            Some(i) => i,
            None => {
                eff.push(EffMacPol {
                    mac: p.mac,
                    act: 0,
                    no_quic: false,
                    no_doh: false,
                    up_k: 0,
                    dn_k: 0,
                });
                eff.len() - 1
            }
        };
        if !p.active_now {
            continue;
        }
        if (p.flags & 0x08) != 0 {
            eff[idx].no_quic = true;
        }
        if (p.flags & 0x10) != 0 {
            eff[idx].no_doh = true;
        }
        if p.has_l7_or_quota {
            continue;
        }
        let cur_a = eff[idx].act;
        let new_a = if p.action == 4 { 3 } else { p.action };
        let take = cur_a == 0 || new_a == 1 || (new_a == 2 && cur_a != 1);
        if take {
            eff[idx].act = new_a;
            eff[idx].up_k = p.up_kbps;
            eff[idx].dn_k = p.down_kbps;
        }
    }
    let has_block = eff.iter().any(|e| e.act == 1 || e.no_quic || e.no_doh);
    (eff, has_block)
}

pub fn emit_kernel_mac_policy_line(kcmd: &mut String, mp: &ParsedMacPol) {
    let ms = format_mac_str(&mp.mac);
    let act_buf = if mp.action == 1 {
        "block".to_string()
    } else if mp.action == 2 {
        "low".to_string()
    } else if mp.action == 4 || (mp.target_q & 7) != 1 {
        format!("q{}", mp.target_q & 7)
    } else {
        "vip".to_string()
    };

    let mut apps_buf = String::new();
    for &aid in &mp.app_ids {
        if aid == 0 {
            break;
        }
        if !apps_buf.is_empty() {
            apps_buf.push(',');
        }
        let _ = write!(apps_buf, "{aid}");
    }
    if apps_buf.is_empty() {
        apps_buf.push('-');
    }

    let _ = writeln!(
        kcmd,
        "mac-policy add {} {} 0x{:02x} {} {} {} {} 0x{:x} {} {} {} 0x{:02x}",
        ms,
        act_buf,
        mp.days_mask,
        mp.start_min,
        mp.end_min,
        mp.up_kbps,
        mp.down_kbps,
        mp.cat_mask,
        apps_buf,
        mp.quota_min,
        mp.quota_mb,
        mp.flags
    );
}

pub fn emit_kernel_app_limits(doc: &UciDoc, kcmd: &mut String) {
    let alims = collect_uci_app_limits(doc);
    kcmd.push_str("flow-cap clear-l7\n");
    for al in &alims {
        let lip = if al.has_mac {
            format!("mac:{}", format_mac_str(&al.mac))
        } else {
            "any".to_string()
        };
        let tag = if al.app_id > 0 {
            format!("app:{}", al.app_id)
        } else {
            format!("cat:{}", al.cat_id)
        };
        let _ = writeln!(
            kcmd,
            "flow-cap set group any {} any any any {} {} 0 {}",
            lip, al.up_kbps, al.down_kbps, tag
        );
    }
}

pub fn find_static_host_limit(doc: &UciDoc, mac: &[u8; 6]) -> (u32, u32) {
    for s in &doc.secs {
        if s.stype != "host_limit" {
            continue;
        }
        if let Some(m) = parse_mac_str(s.get("mac", "")) {
            if &m == mac {
                return (s.get_u32("up_kbps", 0), s.get_u32("down_kbps", 0));
            }
        }
    }
    (0, 0)
}

pub fn find_client_limit_entry(cl_doc: &UciDoc, mac: &[u8; 6]) -> (u64, u64) {
    for s in &cl_doc.secs {
        if s.stype != "client" {
            continue;
        }
        if let Some(m) = parse_mac_str(s.get("mac", "")) {
            if &m == mac {
                let u = s
                    .get("upload", "0")
                    .parse::<u64>()
                    .ok()
                    .filter(|&v| v <= 1_048_576_000)
                    .unwrap_or(0);
                let d = s
                    .get("download", "0")
                    .parse::<u64>()
                    .ok()
                    .filter(|&v| v <= 1_048_576_000)
                    .unwrap_or(0);
                return (u, d);
            }
        }
    }
    (0, 0)
}

fn mix_neigh_sig_item(sum_h: &mut u64, xor_h: &mut u64, mac: &[u8; 6], tag: u8, addr: &[u8]) {
    let mut buf = [0u8; 24];
    buf[0..6].copy_from_slice(mac);
    buf[6] = tag;
    let n = 7 + addr.len().min(17);
    buf[7..n].copy_from_slice(&addr[..n - 7]);
    let mut mix: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in &buf[..n] {
        mix ^= b as u64;
        mix = mix.wrapping_mul(0x0000_0100_0000_01b3);
    }
    mix ^= (mix >> 32) ^ ((crc32_ieee(&buf[..n]) as u64) << 17);
    *sum_h = sum_h.wrapping_add(mix);
    *xor_h ^= mix;
}

pub fn compute_blocked_neigh_sig(
    eff: &[EffMacPol],
    arps: &[ArpEntry],
    leases: &[LeaseEntry],
    neigh6: &[ArpEntry],
) -> (u64, u64) {
    let mut sum_h = 0u64;
    let mut xor_h = 0u64;
    for e in eff {
        if e.act != 1 {
            continue;
        }
        for a in arps {
            if a.mac == e.mac {
                if let Ok(v4) = Ipv4Addr::from_str(&a.ip) {
                    mix_neigh_sig_item(&mut sum_h, &mut xor_h, &e.mac, 4, &v4.octets());
                }
            }
        }
        for l in leases {
            if l.mac == e.mac {
                if let Ok(v4) = Ipv4Addr::from_str(&l.ip) {
                    mix_neigh_sig_item(&mut sum_h, &mut xor_h, &e.mac, 4, &v4.octets());
                }
            }
        }
        for v in neigh6 {
            if v.mac == e.mac {
                if let Ok(v6) = Ipv6Addr::from_str(&v.ip) {
                    mix_neigh_sig_item(&mut sum_h, &mut xor_h, &e.mac, 6, &v6.octets());
                }
            }
        }
    }
    (sum_h, xor_h)
}

pub fn build_mac_guard_sig(
    tz_min: i32,
    nh_sum: u64,
    nh_xor: u64,
    eff: &[EffMacPol],
    pols: &[ParsedMacPol],
) -> String {
    let mut sb = String::with_capacity(512);
    let _ = write!(sb, "tz={tz_min};nh={nh_sum:016x}_{nh_xor:016x};");
    for e in eff {
        let ms = format_mac_str(&e.mac);
        let _ = write!(
            sb,
            "{}:{}:{}:{}:{}:{};",
            ms,
            e.act,
            e.up_k,
            e.dn_k,
            if e.no_quic { 1 } else { 0 },
            if e.no_doh { 1 } else { 0 }
        );
    }
    for (i, p) in pols.iter().enumerate() {
        let ms = format_mac_str(&p.mac);
        let _ = write!(
            sb,
            "r{}={}:{}:{:x}:{}:{}:{:x}:{}:{}:{}:{}:{:x};",
            i,
            ms,
            p.action,
            p.days_mask,
            p.start_min,
            p.end_min,
            p.cat_mask,
            p.app_ids[0],
            p.quota_min,
            p.quota_mb,
            p.target_q,
            p.flags
        );
    }
    sb
}

pub fn append_mac_nft_set_elements(
    nb: &mut String,
    eff: &[EffMacPol],
    arps: &[ArpEntry],
    leases: &[LeaseEntry],
    neigh6: &[ArpEntry],
    include_vip: bool,
) {
    for e in eff {
        let ms = format_mac_str(&e.mac);
        if e.act == 1 {
            let _ = writeln!(nb, "add element inet zte_sqm zte_mac_block {{ {ms} }}");
            for a in arps {
                if a.mac == e.mac && valid_ip_or_cidr_ex(&a.ip, false, false) == Some(AF_INET_U8) {
                    let _ = writeln!(nb, "add element inet zte_sqm zte_block_ip4 {{ {} }}", a.ip);
                }
            }
            for l in leases {
                if l.mac == e.mac && valid_ip_or_cidr_ex(&l.ip, false, false) == Some(AF_INET_U8) {
                    let _ = writeln!(nb, "add element inet zte_sqm zte_block_ip4 {{ {} }}", l.ip);
                }
            }
            for v in neigh6 {
                if v.mac == e.mac && valid_ip_or_cidr_ex(&v.ip, false, false) == Some(AF_INET6_U8) {
                    let _ = writeln!(nb, "add element inet zte_sqm zte_block_ip6 {{ {} }}", v.ip);
                }
            }
        } else if include_vip && e.act == 3 {
            let _ = writeln!(nb, "add element inet zte_sqm zte_mac_vip {{ {ms} }}");
        }
        if e.no_quic && e.act != 1 {
            let _ = writeln!(nb, "add element inet zte_sqm zte_mac_noquic {{ {ms} }}");
        }
        if e.no_doh && e.act != 1 {
            let _ = writeln!(nb, "add element inet zte_sqm zte_mac_nodoh {{ {ms} }}");
        }
    }
}

fn append_nft_port_match(nb: &mut String, dir_kw: &str, expr: &str) {
    if expr.is_empty() {
        return;
    }
    let Some((norm, neg, multi)) = format_port_spec(expr) else {
        return;
    };
    let neg_s = if neg { "!= " } else { "" };
    if multi {
        let _ = write!(nb, " {dir_kw} {neg_s}{{ {norm} }}");
    } else {
        let _ = write!(nb, " {dir_kw} {neg_s}{norm}");
    }
}

fn append_nft_addr_match(nb: &mut String, is_v6: bool, dir_kw: &str, val: &str) {
    if val.is_empty() || !valid_nft_addr_expr(val, is_v6) {
        return;
    }
    let ip_kw = if is_v6 { "ip6" } else { "ip" };
    if val.starts_with('@') {
        let last = val.as_bytes()[val.len() - 1];
        if last == b'4' || last == b'6' {
            let set_v6 = last == b'6';
            if set_v6 != is_v6 {
                return;
            }
            let _ = write!(nb, " {ip_kw} {dir_kw} {val}");
        } else {
            let suf = if is_v6 { '6' } else { '4' };
            let _ = write!(nb, " {ip_kw} {dir_kw} {val}{suf}");
        }
        return;
    }
    if is_v6 && val.starts_with("::") && val.contains("/::") {
        if let Some((lhs, rhs)) = val.split_once('/') {
            let _ = write!(nb, " ip6 {dir_kw} & {rhs} == {lhs}");
        }
        return;
    }
    let _ = write!(nb, " {ip_kw} {dir_kw} {val}");
}

pub fn rule_target_ctmark(tgt: &str) -> u32 {
    if tgt.is_empty() {
        return 0x5351_00d1;
    }
    if tgt.eq_ignore_ascii_case("exempt") {
        return 0x5351_00c8;
    }
    if tgt.eq_ignore_ascii_case("game") {
        return 0x5351_28d1;
    }
    if tgt.eq_ignore_ascii_case("bt") {
        return 0x5351_38e7;
    }
    if tgt.eq_ignore_ascii_case("bulk") {
        return 0x5351_3ce6;
    }
    let b = tgt.as_bytes();
    if b.len() == 2 && (b[0] == b'q' || b[0] == b'Q') && (b'0'..=b'7').contains(&b[1]) {
        let q = (b[1] - b'0') as u32;
        let meta = if q == 6 { 0x0400 } else { 0 };
        return 0x5351_00d0 | meta | q;
    }
    0x5351_00d1
}

#[allow(clippy::too_many_arguments)]
pub fn build_nft_table(
    doc: Option<&UciDoc>,
    wan_sec: Option<&UciSec>,
    is_smart: bool,
    eff: &[EffMacPol],
    arps: &[ArpEntry],
    leases: &[LeaseEntry],
    neigh6: &[ArpEntry],
    stderr_cb: &mut dyn FnMut(&str),
) -> String {
    const STEMS: [&str; 9] = [
        "zte_q0", "zte_q1", "zte_q2", "zte_q3", "zte_q4", "zte_q5", "zte_game", "zte_bulk",
        "zte_bt",
    ];
    const STEM_MARKS: [u32; 9] = [
        0x5351_18c0, 0x5351_18c1, 0x5351_18c2, 0x5351_18c3, 0x5351_18c4, 0x5351_18c5,
        0x5351_1ac1, 0x5351_1cc6, 0x5351_18e7,
    ];

    let mut nb = String::with_capacity(4096);
    nb.push_str("table inet zte_sqm\ndelete table inet zte_sqm\n");
    nb.push_str("table inet zte_sqm {\n");
    nb.push_str(
        "\tset zte_mac_block { type ether_addr; }\n\
         \tset zte_mac_noquic { type ether_addr; }\n\
         \tset zte_mac_nodoh { type ether_addr; }\n\
         \tset zte_block_ip4 { type ipv4_addr; }\n\
         \tset zte_block_ip6 { type ipv6_addr; }\n",
    );
    if is_smart {
        nb.push_str("\tset zte_mac_vip { type ether_addr; }\n");
        for stem in &STEMS {
            let _ = write!(
                nb,
                "\tset {stem}4 {{ type ipv4_addr; flags interval,timeout; timeout 2h; }}\n\
                 \tset {stem}6 {{ type ipv6_addr; flags interval,timeout; timeout 2h; }}\n"
            );
        }
    }

    nb.push_str(
        "\tchain mac_guard {\n\
         \t\ttype filter hook forward priority filter - 10; policy accept;\n\
         \t\tct mark 0x5351fffe meta l4proto tcp counter reject with tcp reset comment \"SQM_RULE:L7_App_Policy_Drop\"\n\
         \t\tct mark 0x5351fffe counter drop comment \"SQM_RULE:L7_App_Policy_Drop\"\n\
         \t\tether saddr @zte_mac_block counter drop comment \"SQM_RULE:MAC_Time_Block\"\n\
         \t\tip saddr @zte_block_ip4 counter drop comment \"SQM_RULE:MAC_Time_Block\"\n\
         \t\tip daddr @zte_block_ip4 counter drop comment \"SQM_RULE:MAC_Time_Block\"\n\
         \t\tip6 saddr @zte_block_ip6 counter drop comment \"SQM_RULE:MAC_Time_Block\"\n\
         \t\tip6 daddr @zte_block_ip6 counter drop comment \"SQM_RULE:MAC_Time_Block\"\n\
         \t\tether saddr @zte_mac_noquic udp dport 443 counter reject comment \"SQM_RULE:QUIC_Fallback_SNI\"\n\
         \t\tether saddr @zte_mac_nodoh meta l4proto { tcp, udp } th dport 853 counter drop comment \"SQM_RULE:DoT_Guard_Block\"\n\
         \t}\n",
    );

    if !is_smart {
        nb.push_str("}\n");
        append_mac_nft_set_elements(&mut nb, eff, arps, leases, neigh6, false);
        return nb;
    }

    nb.push_str(
        "\tchain classify {\n\
         \t\ttype filter hook forward priority mangle - 5; policy accept;\n\
         \t\tether saddr @zte_mac_vip counter ct mark set 0x535138d9 comment \"SQM_RULE:MAC_VIP_Priority\"\n",
    );

    if wan_sec
        .map(|w| w.get_bool("preset_wifi_calling", true))
        .unwrap_or(true)
    {
        nb.push_str("\t\tudp dport { 500, 4500 } ct mark == 0 counter ct mark set 0x535108d0 comment \"SQM_RULE:WiFi_Calling\"\n");
    }
    if wan_sec
        .map(|w| w.get_bool("preset_cloud_gaming", true))
        .unwrap_or(true)
    {
        nb.push_str(
            "\t\tudp dport { 8000-8010, 47998-48010, 49003-49006 } ct mark == 0 counter ct mark set 0x535128d1 comment \"SQM_RULE:Cloud_Gaming\"\n\
             \t\ttcp dport { 47984, 47989, 48010 } ct mark == 0 counter ct mark set 0x535128d1 comment \"SQM_RULE:Cloud_Gaming\"\n",
        );
    }

    if let Some(d) = doc {
        for r in &d.secs {
            if r.stype != "rule" || !r.get_bool("enabled", true) {
                continue;
            }
            let rname = r.get("name", "Rule");
            let fam = r.get("family", "any");
            let proto = r.get("proto", "any");
            let sip = r.get("src_ip", "");
            let dip = r.get("dst_ip", "");
            let sp = r.get("src_port", "");
            let dp = r.get("dst_port", "");
            let dscp = r.get("dscp", "");
            let tgt = r.get("target", "q1");
            let mark = rule_target_ctmark(tgt);

            let safe_name: String = rname
                .bytes()
                .filter(|&c| c != b'"' && c != b'\\' && (0x20..=0x7e).contains(&c))
                .take(47)
                .map(|b| b as char)
                .collect();
            let display_name = if safe_name.is_empty() {
                "Rule"
            } else {
                safe_name.as_str()
            };

            let norm_dscp = if !dscp.is_empty() {
                match format_dscp(dscp) {
                    Some(nd) => nd,
                    None => {
                        stderr_cb(&format!(
                            "sqm-npu-ctl: skipping malformed UCI rule '{display_name}'\n"
                        ));
                        continue;
                    }
                }
            } else {
                String::new()
            };

            let malformed = (!sp.is_empty() && !valid_port_spec(sp))
                || (!dp.is_empty() && !valid_port_spec(dp))
                || (!sip.is_empty()
                    && !valid_nft_addr_expr(sip, false)
                    && !valid_nft_addr_expr(sip, true))
                || (!dip.is_empty()
                    && !valid_nft_addr_expr(dip, false)
                    && !valid_nft_addr_expr(dip, true));
            if malformed {
                stderr_cb(&format!(
                    "sqm-npu-ctl: skipping malformed UCI rule '{display_name}'\n"
                ));
                continue;
            }

            for fv in 0..2 {
                let is_v6 = fv == 1;
                if fam.eq_ignore_ascii_case("ipv4") && is_v6 {
                    continue;
                }
                if fam.eq_ignore_ascii_case("ipv6") && !is_v6 {
                    continue;
                }
                if !sip.is_empty() && !valid_nft_addr_expr(sip, is_v6) {
                    continue;
                }
                if !dip.is_empty() && !valid_nft_addr_expr(dip, is_v6) {
                    continue;
                }
                if sip.starts_with('@') {
                    let last = sip.as_bytes()[sip.len() - 1];
                    if (last == b'4' && is_v6) || (last == b'6' && !is_v6) {
                        continue;
                    }
                }
                if dip.starts_with('@') {
                    let last = dip.as_bytes()[dip.len() - 1];
                    if (last == b'4' && is_v6) || (last == b'6' && !is_v6) {
                        continue;
                    }
                }
                if sip.is_empty()
                    && dip.is_empty()
                    && norm_dscp.is_empty()
                    && fam.eq_ignore_ascii_case("any")
                    && is_v6
                {
                    continue;
                }

                let protos: &[Option<&str>] = if proto.eq_ignore_ascii_case("tcp") {
                    &[Some("tcp")]
                } else if proto.eq_ignore_ascii_case("udp") {
                    &[Some("udp")]
                } else if proto.eq_ignore_ascii_case("tcp_udp") || !sp.is_empty() || !dp.is_empty()
                {
                    &[Some("tcp"), Some("udp")]
                } else {
                    &[None]
                };

                for &pr in protos {
                    nb.push_str("\t\t");
                    if sip.is_empty()
                        && dip.is_empty()
                        && norm_dscp.is_empty()
                        && !fam.eq_ignore_ascii_case("any")
                    {
                        let _ = write!(nb, "meta nfproto {}", if is_v6 { "ipv6" } else { "ipv4" });
                    }
                    append_nft_addr_match(&mut nb, is_v6, "saddr", sip);
                    append_nft_addr_match(&mut nb, is_v6, "daddr", dip);
                    if !norm_dscp.is_empty() {
                        let _ = write!(
                            nb,
                            " {} dscp {}",
                            if is_v6 { "ip6" } else { "ip" },
                            norm_dscp
                        );
                    }
                    if let Some(p_kw) = pr {
                        let _ = write!(nb, " {p_kw}");
                        append_nft_port_match(&mut nb, "sport", sp);
                        append_nft_port_match(&mut nb, "dport", dp);
                    }
                    let _ = writeln!(
                        nb,
                        " counter ct mark set 0x{mark:08x} comment \"SQM_RULE:{display_name}\""
                    );
                }
            }
        }
    }

    if wan_sec
        .map(|w| w.get_bool("enable_dns_sets", true))
        .unwrap_or(true)
    {
        for (i, stem) in STEMS.iter().enumerate() {
            let m = STEM_MARKS[i];
            let _ = write!(
                nb,
                "\t\tct mark == 0 ip daddr @{stem}4 ct mark set 0x{m:08x}\n\
                 \t\tct mark == 0 ip6 daddr @{stem}6 ct mark set 0x{m:08x}\n"
            );
        }
    }

    nb.push_str("\t}\n}\n");
    append_mac_nft_set_elements(&mut nb, eff, arps, leases, neigh6, true);
    nb
}

pub struct ApplyParams {
    pub upload: u32,
    pub download: u32,
    pub is_smart: bool,
    pub ds_mode: u32,
    pub ds_bt_pct: u32,
    pub ds_bulk_pct: u32,
    pub ds_bt_kbps: u32,
    pub ds_bulk_kbps: u32,
    pub sens: u32,
}

pub fn compute_apply_params(wan: &UciSec) -> ApplyParams {
    let upload = wan.get_u32("upload", 0);
    let download = wan.get_u32("download", 0);
    let profile = wan.get("profile", "smart");
    let is_smart = !profile.eq_ignore_ascii_case("balanced");

    let sens_s = wan.get("sensitivity", "medium");
    let sens = if sens_s.eq_ignore_ascii_case("high") {
        2
    } else if sens_s.eq_ignore_ascii_case("conservative") {
        0
    } else {
        1
    };

    let ds_s = wan.get("ds_bt_mode", "auto");
    let ds_mode = if ds_s.eq_ignore_ascii_case("off") {
        0
    } else if ds_s.eq_ignore_ascii_case("police") {
        1
    } else if ds_s.eq_ignore_ascii_case("software") {
        2
    } else {
        3
    };

    let ds_bt_pct = wan.get_u32("ds_bt_percent", 65).min(100);
    let ds_bulk_pct = wan.get_u32("ds_bulk_percent", 85).min(100);

    let mut ds_bt_kbps = if download > 0 && (ds_mode == 1 || ds_mode == 3) {
        ((download as u64 * ds_bt_pct as u64) / 100) as u32
    } else {
        0
    };
    if ds_bt_kbps > 0 && ds_bt_kbps < 64 {
        ds_bt_kbps = 64;
    }

    let mut ds_bulk_kbps = if download > 0 && ds_bulk_pct > 0 && ds_bulk_pct < 100 {
        ((download as u64 * ds_bulk_pct as u64) / 100) as u32
    } else {
        0
    };
    if ds_bulk_kbps > 0 && ds_bulk_kbps < 128 {
        ds_bulk_kbps = 128;
    }

    ApplyParams {
        upload,
        download,
        is_smart,
        ds_mode,
        ds_bt_pct,
        ds_bulk_pct,
        ds_bt_kbps,
        ds_bulk_kbps,
        sens,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn build_apply_kcmd_prefix(
    doc: &UciDoc,
    wan: &UciSec,
    params: &ApplyParams,
    wan_l3: &str,
    tz_min: i32,
    pols: &[ParsedMacPol],
    stage_enabled_zero: bool,
    stderr_cb: &mut dyn FnMut(&str),
) -> String {
    let mut kcmd = String::with_capacity(4096);
    let safe_wan_l3 = if !wan_l3.is_empty() && (wan_l3 == "auto" || valid_ifname(wan_l3)) {
        wan_l3
    } else {
        "auto"
    };

    let enabled_clause = if stage_enabled_zero { " enabled=0" } else { "" };
    let _ = write!(
        kcmd,
        "config wan_dev={}{} sensitivity={} obs_pkts={} \
         bw_up_kbps={} bw_down_kbps={} tz_offset_min={} \
         ds_bt_mode={} ds_bt_rate_kbps={} ds_bulk_rate_kbps={} \
         elephant_mb={} port_ttl={} p2p_ttl={} trust_dscp={} \
         wash_dscp_up={} wash_dscp_down={} udp_game_max_pps={} \
         ack_demote_ratio={}\nwhitelist clear\nmac-policy clear\n",
        safe_wan_l3,
        enabled_clause,
        params.sens,
        wan.get_u32("obs_pkts", 12),
        params.upload,
        params.download,
        tz_min,
        params.ds_mode,
        params.ds_bt_kbps,
        params.ds_bulk_kbps,
        wan.get_u32("elephant_mb", 24),
        wan.get_u32("port_ttl", 300),
        wan.get_u32("p2p_ttl", 180),
        wan.get_u32("trust_dscp", 1),
        if wan.get_bool("wash_dscp_up", true) { 1 } else { 0 },
        if wan.get_bool("wash_dscp_down", false) { 1 } else { 0 },
        wan.get_u32("udp_game_max_pps", 450),
        wan.get_u32("ack_demote_ratio", 20),
    );

    for o in &wan.opts {
        if o.key == "whitelist_ip" && !o.val.is_empty() {
            if !valid_ip_or_cidr(&o.val, true) {
                stderr_cb(&format!(
                    "sqm-npu-ctl: skipping invalid whitelist_ip '{}'\n",
                    o.val
                ));
                continue;
            }
            let _ = writeln!(kcmd, "whitelist add {}", o.val);
        }
    }

    for p in pols {
        if !params.is_smart && p.action != 1 {
            continue;
        }
        emit_kernel_mac_policy_line(&mut kcmd, p);
    }

    if params.is_smart {
        emit_kernel_app_limits(doc, &mut kcmd);
    } else {
        kcmd.push_str("flow-cap clear-l7\n");
    }

    kcmd
}

pub fn build_autorate_args_content(
    wan: &UciSec,
    params: &ApplyParams,
    wan_phys: &str,
    lan_ports: &[String],
) -> Option<String> {
    if !params.is_smart || !wan.get_bool("autorate", false) || (params.upload == 0 && params.download == 0) {
        return None;
    }
    let mut lan_csv = String::new();
    for lp in lan_ports {
        if !valid_ifname(lp) {
            continue;
        }
        if !lan_csv.is_empty() {
            lan_csv.push(',');
        }
        lan_csv.push_str(lp);
    }

    let raw_refl = wan.get(
        "autorate_reflectors",
        "223.5.5.5 119.29.29.29 114.114.114.114",
    );
    let mut refl_clean = String::new();
    let mut rcnt = 0usize;
    for rt in raw_refl.split(|c: char| matches!(c, ' ' | '\t' | '\r' | '\n' | ',' | ';')) {
        if rt.is_empty() || rcnt >= 8 {
            continue;
        }
        if !valid_ip_or_cidr(rt, false) {
            continue;
        }
        let add_len = if rcnt > 0 { 1 + rt.len() } else { rt.len() };
        if refl_clean.len() + add_len >= 255 {
            break;
        }
        if rcnt > 0 {
            refl_clean.push(' ');
        }
        refl_clean.push_str(rt);
        rcnt += 1;
    }
    if rcnt == 0 {
        refl_clean.push_str("223.5.5.5 119.29.29.29 114.114.114.114");
    }

    let mut min_pct = wan.get_u32("autorate_min_pct", 35).clamp(10, 100);
    let max_pct = wan.get_u32("autorate_max_pct", 105).clamp(10, 120);
    if min_pct > max_pct {
        min_pct = max_pct;
    }
    let safe_wan_phys = if params.upload > 0 && !wan_phys.is_empty() && valid_ifname(wan_phys) {
        wan_phys
    } else {
        "none"
    };
    let safe_lan_csv = if params.download > 0 && !lan_csv.is_empty() {
        lan_csv.as_str()
    } else {
        "none"
    };
    let ar_q0_pct = wan.get_u32("q0_cap_percent", 25).min(100);

    Some(format!(
        "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
        safe_wan_phys,
        safe_lan_csv,
        params.upload,
        params.download,
        refl_clean,
        wan.get_u32("autorate_inc_ms", 5),
        wan.get_u32("autorate_dec_ms", 12),
        min_pct,
        max_pct,
        params.ds_mode,
        params.ds_bt_pct,
        params.ds_bulk_pct,
        ar_q0_pct
    ))
}
