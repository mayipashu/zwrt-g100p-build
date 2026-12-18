// SPDX-License-Identifier: GPL-2.0-only
//! Custom OAF feature.cfg parser, Chinese app catalog, SQM kernel command generator,
//! and dnsmasq nftset config builder (100% parity with oaf_db.c).

use super::binary::{
    cat_name, lookup_builtin_hw_app, match_cat_alias, parse_target_name,
    sanitize_app_display_name, split_cat_and_app, target_id_default_cat,
    target_id_to_nftset_stem, target_id_to_str, valid_ascii_token, valid_domain_bytes, OafError,
    ZoafDb, BUILTIN_HW_APPS, ZTE_OAF_MAX_DICT_BYTES, ZTE_OAF_MAX_DOMAINS, ZTE_OAF_MAX_SIGS,
    ZTE_OAF_MAX_SIG_PREDS,
};
use crate::common::{atomic_write_file, resolve_sys_path, secure_zero};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs;
use std::io;
use std::path::Path;
use zte_sys::json::JsonWriter;

pub const ZTE_OAF_DB_DEFAULT_PATH: &str = "/usr/share/sqm-npu/oaf.db";
pub const ZTE_CUSTOM_OAF_DEFAULT_PATH: &str = "/etc/sqm-npu/custom_oaf.cfg";
pub const ZTE_SQM_APPS_MAP_PATH: &str = "/tmp/run/sqm-npu-apps.map";
pub const ZTE_SQM_APPS_JSON_PATH: &str = "/tmp/run/sqm-npu-apps.json";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OafAppMeta {
    pub app_id: u16,
    pub cat_id: u8,
    pub is_custom: bool,
    pub name: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OafLoadStats {
    pub db_domains: u32,
    pub db_sigs: u32,
    pub custom_domains: u32,
    pub custom_sigs: u32,
    pub custom_lines: u32,
}

/// Compact O(1)-indexed Chinese app catalog (mirrors `struct zc_oaf_catalog`).
#[derive(Clone, Debug, Default)]
pub struct OafCatalog {
    items: Vec<OafAppMeta>,
    by_id: HashMap<u16, usize>,
}

impl OafCatalog {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn items(&self) -> &[OafAppMeta] {
        &self.items
    }

    pub fn get(&self, app_id: u16) -> Option<&OafAppMeta> {
        self.by_id.get(&app_id).map(|&idx| &self.items[idx])
    }

    pub fn upsert(&mut self, app_id: u16, cat_id: u8, is_custom: bool, name: &str) {
        if app_id == 0 || name.is_empty() {
            return;
        }
        let clean = sanitize_app_display_name(name, 55);
        if let Some(&idx) = self.by_id.get(&app_id) {
            if self.items[idx].is_custom && !is_custom {
                return;
            }
            self.items[idx].cat_id = cat_id;
            self.items[idx].is_custom = is_custom;
            self.items[idx].name = clean;
            return;
        }
        let idx = self.items.len();
        self.items.push(OafAppMeta {
            app_id,
            cat_id,
            is_custom,
            name: clean,
        });
        self.by_id.insert(app_id, idx);
    }

    pub fn register_custom(
        &mut self,
        explicit_id: u16,
        cat_id: u8,
        name: &str,
        next_custom_id: &mut u16,
    ) -> u16 {
        if (64..=49_999).contains(&explicit_id) {
            self.upsert(explicit_id, cat_id, true, name);
            return explicit_id;
        }
        let clean = sanitize_app_display_name(name, 55);
        for item in &self.items {
            if item.is_custom && item.cat_id == cat_id && item.name == clean {
                return item.app_id;
            }
        }
        let mut cur = if (50_000..=65_534).contains(next_custom_id) {
            *next_custom_id
        } else {
            50_000
        };
        let mut allocated = 0u16;
        for _ in 0..15_535u32 {
            let cand = cur;
            cur = if cur >= 65_534 { 50_000 } else { cur + 1 };
            if !self.by_id.contains_key(&cand) {
                allocated = cand;
                break;
            }
        }
        *next_custom_id = cur;
        if allocated != 0 {
            self.upsert(allocated, cat_id, true, &clean);
        }
        allocated
    }

    /// Resolve display label with exact C `zc_oaf_resolve_label` fallback semantics.
    pub fn resolve_label(
        &self,
        app_id: u16,
        fallback_cat: u8,
        raw_name: Option<&str>,
    ) -> ResolvedLabel {
        let mut cid = if fallback_cat <= 12 { fallback_cat } else { 0 };
        let mut aname: Option<&str> = None;

        if app_id > 0 {
            if let Some(meta) = self.get(app_id) {
                if meta.cat_id > 0 {
                    cid = meta.cat_id;
                }
                aname = Some(meta.name.as_str());
            }
        }
        if aname.is_none() && (1..64).contains(&app_id) {
            if let Some(hw) = lookup_builtin_hw_app(app_id) {
                cid = hw.cat_id;
                aname = Some(hw.name);
            }
        }
        let final_name = match aname {
            Some(n) => n,
            None => {
                if raw_name.map(|r| r.starts_with("hw_")).unwrap_or(false) {
                    "NPU硬件预识别"
                } else {
                    match cid {
                        1 => "网络游戏加速",
                        2 => "实时音视频通话",
                        3 => "互动直播流",
                        4 => "在线影音流媒",
                        5 => "即时社交通讯",
                        7 => "远程办公协作",
                        8 => "云盘数据同步",
                        9 => "CDN高速下载",
                        10 => "加密代理隧道",
                        11 => "P2P与共享流量",
                        12 => "基础网络控制",
                        _ => {
                            cid = 6;
                            "加密网页与资讯"
                        }
                    }
                }
            }
        };

        let app_name = sanitize_app_display_name(final_name, 63);
        let full_label = format!("{} · {}", cat_name(cid), app_name);
        ResolvedLabel {
            cat_id: cid,
            is_custom: false,
            app_name,
            full_label,
        }
    }

    /// Load built-in hardware apps + tmpfs map file (`/tmp/run/sqm-npu-apps.map`).
    pub fn load_tmpfs(root_override: Option<&Path>) -> Self {
        let mut cat = Self::new();
        for hw in BUILTIN_HW_APPS {
            cat.upsert(hw.app_id, hw.cat_id, false, hw.name);
        }
        let map_path = resolve_sys_path(root_override, ZTE_SQM_APPS_MAP_PATH);
        if let Ok(text) = fs::read_to_string(&map_path) {
            for line in text.lines() {
                let mut parts = line.splitn(4, '\t');
                let Some(aid_s) = parts.next() else { continue };
                let Some(cid_s) = parts.next() else { continue };
                let Some(cust_s) = parts.next() else { continue };
                let Some(name_s) = parts.next() else { continue };
                let aid = aid_s.trim().parse::<u32>().unwrap_or(0);
                let cid = cid_s.trim().parse::<u32>().unwrap_or(99);
                let cust = cust_s.trim().parse::<u32>().unwrap_or(0);
                let name = name_s.trim_end_matches(['\r', '\n']);
                if (64..=65_535).contains(&aid) && cid <= 12 && !name.is_empty() {
                    cat.upsert(aid as u16, cid as u8, cust != 0, name);
                }
            }
        }
        cat
    }

    /// Format `/tmp/run/sqm-npu-apps.map` and `/tmp/run/sqm-npu-apps.json` payloads.
    pub fn format_tmpfs_files(&self) -> (String, String) {
        let mut map_buf = String::with_capacity(4096);
        let mut jw = JsonWriter::with_capacity(8192);
        jw.begin_obj();
        jw.key_obj("categories");
        for c in 0u8..=12 {
            jw.kv_str(&c.to_string(), cat_name(c));
        }
        jw.end_obj();
        jw.key_obj("apps");

        for hw in BUILTIN_HW_APPS {
            let _ = writeln!(map_buf, "{}\t{}\t0\t{}", hw.app_id, hw.cat_id, hw.name);
            jw.key_obj(&hw.app_id.to_string());
            jw.kv_u64("cat_id", hw.cat_id as u64);
            jw.kv_bool("custom", false);
            jw.kv_str("name", hw.name);
            jw.end_obj();
        }
        for it in &self.items {
            if it.app_id < 64 {
                continue;
            }
            let _ = writeln!(
                map_buf,
                "{}\t{}\t{}\t{}",
                it.app_id,
                it.cat_id,
                if it.is_custom { 1 } else { 0 },
                it.name
            );
            jw.key_obj(&it.app_id.to_string());
            jw.kv_u64("cat_id", it.cat_id as u64);
            jw.kv_bool("custom", false);
            jw.kv_str("name", &it.name);
            jw.end_obj();
        }
        jw.end_obj();
        jw.end_obj();
        let mut json_buf = jw.into_string();
        json_buf.push('\n');
        (map_buf, json_buf)
    }

    /// Persist tmpfs catalog atomically to `/tmp/run/sqm-npu-apps.{map,json}`.
    pub fn save_tmpfs(&self, root_override: Option<&Path>) {
        let map_p = resolve_sys_path(root_override, ZTE_SQM_APPS_MAP_PATH);
        let json_p = resolve_sys_path(root_override, ZTE_SQM_APPS_JSON_PATH);
        let (map_s, json_s) = self.format_tmpfs_files();
        let _ = atomic_write_file(&map_p, map_s.as_bytes(), false);
        let _ = atomic_write_file(&json_p, json_s.as_bytes(), false);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedLabel {
    pub cat_id: u8,
    pub is_custom: bool,
    pub app_name: String,
    pub full_label: String,
}

#[derive(Default)]
struct DnsDomainTable {
    order: Vec<String>,
    entries: HashMap<String, (u8, bool)>,
}

impl DnsDomainTable {
    fn upsert(&mut self, pat: &str, tid: u8, is_custom: bool) {
        if pat.is_empty() || pat.contains('*') {
            return;
        }
        let p = pat.strip_prefix('.').unwrap_or(pat);
        if !p.contains('.') || p.len() < 3 || p.len() >= 64 {
            return;
        }
        if !p
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'-' || c == b'_')
        {
            return;
        }
        let lower = p.to_ascii_lowercase();
        if let Some(slot) = self.entries.get_mut(&lower) {
            if slot.1 && !is_custom {
                return;
            }
            *slot = (tid, is_custom);
        } else {
            self.order.push(lower.clone());
            self.entries.insert(lower, (tid, is_custom));
        }
    }

    fn emit_dnsmasq(&self, out: &mut String) {
        for dom in &self.order {
            if let Some(&(tid, _)) = self.entries.get(dom) {
                if let Some(stem) = target_id_to_nftset_stem(tid) {
                    let _ = writeln!(
                        out,
                        "nftset=/{dom}/4#inet#zte_sqm#{stem}4,6#inet#zte_sqm#{stem}6"
                    );
                }
            }
        }
    }
}

fn emit_domain_rule(
    cmd_out: &mut String,
    dt: &mut DnsDomainTable,
    pat: &str,
    tid: u8,
    is_custom: bool,
    cat_id: u8,
    app_id: u16,
) {
    let _ = writeln!(
        cmd_out,
        "domain add {pat} {} @{}:{cat_id}:{app_id}",
        target_id_to_str(tid),
        if is_custom { 1 } else { 0 }
    );
    dt.upsert(pat, tid, is_custom);
}

#[allow(clippy::too_many_arguments)]
fn emit_sig_rule(
    cmd_out: &mut String,
    name: &str,
    proto_id: u8,
    sp_lo: u16,
    sp_hi: u16,
    dp_lo: u16,
    dp_hi: u16,
    dict: &str,
    req: &str,
    host: &str,
    tid: u8,
    is_custom: bool,
    cat_id: u8,
    app_id: u16,
) {
    let pstr = match proto_id {
        6 => "tcp",
        17 => "udp",
        _ => "any",
    };
    let sp_s = fmt_port_pair(sp_lo, sp_hi);
    let dp_s = fmt_port_pair(dp_lo, dp_hi);
    let _ = writeln!(
        cmd_out,
        "sig add {} {pstr} {sp_s} {dp_s} {} {} {} {} @{}:{cat_id}:{app_id}",
        if name.is_empty() { "sig" } else { name },
        if dict.is_empty() { "-" } else { dict },
        target_id_to_str(tid),
        if req.is_empty() { "-" } else { req },
        if host.is_empty() { "-" } else { host },
        if is_custom { 1 } else { 0 },
    );
}

fn fmt_port_pair(lo: u16, hi: u16) -> String {
    if hi == 0 {
        "0".to_string()
    } else if lo == hi {
        lo.to_string()
    } else {
        format!("{lo}-{hi}")
    }
}

fn parse_port_int(s: &str) -> Option<u32> {
    let t = s.trim();
    if t.is_empty() || t.starts_with('-') || t.starts_with('+') {
        return None;
    }
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u32>().ok()
    }
}

pub fn split_port_ranges(spec: &str) -> Vec<(u16, u16)> {
    let s = spec.trim();
    if s.is_empty() || s == "0" || s == "-" || s.eq_ignore_ascii_case("any") || s == "*" {
        return vec![(0, 0)];
    }
    let mut out = Vec::new();
    for tok in s.split(',') {
        if out.len() >= 8 {
            break;
        }
        let tok = tok.trim();
        if tok.is_empty() {
            continue;
        }
        let parsed = if let Some((a_s, b_s)) = tok.split_once('-') {
            parse_port_int(a_s).zip(parse_port_int(b_s))
        } else {
            parse_port_int(tok).map(|a| (a, a))
        };
        if let Some((a, b)) = parsed {
            if a >= 1 && b <= 65_535 && b >= a {
                out.push((a as u16, b as u16));
            }
        }
    }
    if out.is_empty() {
        out.push((0, 0));
    }
    out
}

fn subspec_head_matches(s: &str) -> bool {
    let t = s.trim_start();
    if let Some(rest) = t.strip_prefix(';') {
        return rest.contains(';');
    }
    const KWS: [&str; 7] = ["tcp_udp", "tcp/udp", "tcp", "udp", "any", "0", "*"];
    for kw in KWS {
        if t.as_bytes()
            .get(..kw.len())
            .is_some_and(|b| b.eq_ignore_ascii_case(kw.as_bytes()))
        {
            let after = t[kw.len()..].trim_start();
            if after.starts_with(';') {
                return after.bytes().filter(|&b| b == b';').count() >= 5;
            }
        }
    }
    false
}

pub fn split_oaf_subspecs(spec: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0usize;
    let mut semi_cnt = 0usize;
    let bytes = spec.as_bytes();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b';' {
            semi_cnt += 1;
        } else if b == b',' && semi_cnt >= 5 && out.len() < 7 && subspec_head_matches(&spec[idx + 1..]) {
            out.push(&spec[start..idx]);
            start = idx + 1;
            semi_cnt = 0;
        }
    }
    if start < spec.len() && out.len() < 8 {
        out.push(&spec[start..]);
    }
    out
}

fn extra_fields_ignored(extra: &[&str]) -> bool {
    for (i, &f) in extra.iter().enumerate() {
        if f.is_empty() {
            continue;
        }
        if f.eq_ignore_ascii_case("ignore") || f.eq_ignore_ascii_case("ignore=1") {
            return true;
        }
        if i == 1 && (f == "1" || f.eq_ignore_ascii_case("true")) {
            return true;
        }
        if f.contains("ignore=1") {
            return true;
        }
    }
    false
}

fn strip_0x(s: &str) -> &str {
    let t = s.trim();
    t.strip_prefix("0x")
        .or_else(|| t.strip_prefix("0X"))
        .unwrap_or(t)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(10 + (b - b'a')),
        b'A'..=b'F' => Some(10 + (b - b'A')),
        _ => None,
    }
}

/// Normalize OAF byte-dictionary predicate string (`0x` hex, multi-byte hex, negative offset skip,
/// strict truncation at `<= 95` bytes and `<= 4` predicates).
/// Returns `Some((normalized_string, all_neg_skipped))`, or `None` on syntax error.
pub fn normalize_custom_dict(raw_dict: &str) -> Option<(String, bool)> {
    let s = raw_dict.trim();
    if s.is_empty() || s == "-" {
        return Some((String::new(), false));
    }
    let mut out = String::new();
    let mut npreds = 0usize;
    let mut neg_cnt = 0usize;

    for raw_tok in s.split('|') {
        let tok = raw_tok.trim();
        if tok.is_empty() {
            continue;
        }
        let (off_raw, rhs) = tok.split_once(':')?;
        let off_raw = off_raw.trim();
        if off_raw.starts_with('-') {
            neg_cnt += 1;
            eprintln!("oaf_db: skipping unsupported negative dict offset '{off_raw}:{rhs}'");
            continue;
        }
        let off_hex = strip_0x(off_raw);
        if off_hex.is_empty() {
            return None;
        }
        let off_val = u32::from_str_radix(off_hex, 16).ok()?;
        if off_val >= 512 {
            return None;
        }

        let (val_hex, mask_hex) = match rhs.split_once('/') {
            Some((v, m)) => (strip_0x(v), strip_0x(m)),
            None => (strip_0x(rhs), ""),
        };
        let vb = val_hex.as_bytes();
        let mb = mask_hex.as_bytes();
        if vb.is_empty() || (vb.len() > 1 && (vb.len() & 1) != 0) {
            return None;
        }
        if !vb.iter().all(|&c| hex_nibble(c).is_some()) || !mb.iter().all(|&c| hex_nibble(c).is_some()) {
            return None;
        }
        let nbytes = if vb.len() == 1 { 1 } else { vb.len() / 2 };
        if !mb.is_empty() && !(mb.len() == 1 && nbytes == 1) && mb.len() != 2 && mb.len() != nbytes * 2 {
            return None;
        }

        for b in 0..nbytes {
            let cur_off = off_val + b as u32;
            if cur_off >= 512 {
                break;
            }
            let v = if vb.len() == 1 {
                hex_nibble(vb[0])?
            } else {
                (hex_nibble(vb[2 * b])? << 4) | hex_nibble(vb[2 * b + 1])?
            };
            let m = if mb.is_empty() {
                0xff
            } else if mb.len() == 1 {
                hex_nibble(mb[0])?
            } else if mb.len() == 2 {
                (hex_nibble(mb[0])? << 4) | hex_nibble(mb[1])?
            } else {
                (hex_nibble(mb[2 * b])? << 4) | hex_nibble(mb[2 * b + 1])?
            };

            let pred = if m == 0xff {
                format!("{cur_off:02x}:{v:02x}")
            } else {
                format!("{cur_off:02x}:{v:02x}/{m:02x}")
            };
            let add_len = if npreds == 0 { pred.len() } else { 1 + pred.len() };
            if npreds >= ZTE_OAF_MAX_SIG_PREDS || out.len() + add_len > ZTE_OAF_MAX_DICT_BYTES {
                break;
            }
            if npreds > 0 {
                out.push('|');
            }
            out.push_str(&pred);
            npreds += 1;
        }
    }

    let all_neg = npreds == 0 && neg_cnt > 0;
    Some((out, all_neg))
}

pub fn normalize_custom_domain(raw: &str) -> Option<String> {
    let token = raw.trim().split_whitespace().next()?;
    let lower: String = token.chars().take(63).map(|c| c.to_ascii_lowercase()).collect();
    if lower.len() < 2 {
        return None;
    }
    let out = if !lower.contains('.') && !lower.contains('*') {
        if lower.len() + 2 >= 64 {
            return None;
        }
        format!("*{lower}*")
    } else {
        lower
    };
    if valid_domain_bytes(out.as_bytes()) {
        Some(out)
    } else {
        None
    }
}

pub fn normalize_custom_sig_host(raw: Option<&str>) -> Option<String> {
    let Some(s) = raw else {
        return Some(String::new());
    };
    let t = s.trim();
    if t.is_empty() || t == "-" {
        return Some(String::new());
    }
    let t = t.strip_prefix("*.").or_else(|| t.strip_prefix('.')).unwrap_or(t);
    let token = t.split_whitespace().next().unwrap_or("");
    if token.is_empty() {
        return Some(String::new());
    }
    let lower: String = token.chars().take(31).map(|c| c.to_ascii_lowercase()).collect();
    let out = if !lower.contains('.') && !lower.contains('*') {
        if lower.len() + 2 < 32 {
            format!("*{lower}*")
        } else {
            lower
        }
    } else {
        lower
    };
    if valid_domain_bytes(out.as_bytes()) {
        Some(out)
    } else {
        None
    }
}

fn parse_custom_oaf_text(
    text: &str,
    cat: &mut OafCatalog,
    cmd_out: &mut String,
    dt: &mut DnsDomainTable,
    st: &mut OafLoadStats,
    db_opt: Option<&mut ZoafDb>,
) {
    let mut cur_tid = 4u8;
    let mut cur_cat = 4u8;
    let mut next_custom_id = 50_000u16;
    let mut aid_seqs: HashMap<u16, u16> = HashMap::new();
    let mut db_opt = db_opt;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') {
            let lb = line.as_bytes();
            let rest_opt = if lb.len() > 6
                && lb[..6].eq_ignore_ascii_case(b"#class")
                && lb[6].is_ascii_whitespace()
            {
                Some(line[6..].trim())
            } else if lb.len() > 9
                && lb[..9].eq_ignore_ascii_case(b"#category")
                && lb[9].is_ascii_whitespace()
            {
                Some(line[9..].trim())
            } else {
                None
            };
            if let Some(rest) = rest_opt {
                let mut toks = rest.split_whitespace();
                if let Some(cat_tok) = toks.next() {
                    let mut matched_alias = false;
                    if let Some((acat, atid)) = match_cat_alias(cat_tok) {
                        cur_cat = acat;
                        cur_tid = atid;
                        matched_alias = true;
                    }
                    if let Some(exp_t) = toks.next() {
                        if let Some(t) = parse_target_name(exp_t) {
                            cur_tid = t;
                            if !matched_alias {
                                cur_cat = target_id_default_cat(cur_tid);
                            }
                        }
                    }
                }
            }
            continue;
        }

        st.custom_lines += 1;

        let (line_body, inline_lbl) = match line.find(" #") {
            Some(pos) => (
                line[..pos].trim_end(),
                sanitize_app_display_name(line[pos + 2..].trim_start(), 63),
            ),
            None => (line, String::new()),
        };

        // 1) Standard OAF 2.x / 3.0 syntax: [app_id] name:[...][...] [@target]
        if let Some(colon_pos) = line_body.find(":[").or_else(|| line_body.find(": [")) {
            let after_colon = &line_body[colon_pos + 1..];
            let Some(last_rbr) = after_colon.rfind(']') else {
                continue;
            };
            let tail = after_colon[last_rbr + 1..].trim();
            let line_tid = if !tail.is_empty() {
                parse_target_name(tail).unwrap_or(cur_tid)
            } else {
                cur_tid
            };
            let specs_blob = &after_colon[..=last_rbr];
            let head = line_body[..colon_pos].trim();

            let mut explicit_aid = 0u16;
            let mut name_part = head;
            if head.as_bytes().first().is_some_and(|b| b.is_ascii_digit()) {
                if let Some(ws) = head.find(|c: char| c.is_ascii_whitespace()) {
                    if let Ok(parsed_id) = head[..ws].parse::<u32>() {
                        let after = head[ws..].trim_start();
                        if !after.is_empty() {
                            if (64..=49_999).contains(&parsed_id) {
                                explicit_aid = parsed_id as u16;
                            }
                            name_part = after;
                        }
                    }
                }
            }

            let (app_cat, app_label) = split_cat_and_app(name_part, cur_cat, line_tid);
            let aid = cat.register_custom(explicit_aid, app_cat, &app_label, &mut next_custom_id);
            if aid == 0 {
                continue;
            }
            if let Some(db) = db_opt.as_deref_mut() {
                db.upsert_app(aid, app_cat, true, &app_label);
            }

            let mut scan = specs_blob;
            while let Some(lbr) = scan.find('[') {
                let after_lbr = &scan[lbr + 1..];
                let Some(rbr) = after_lbr.find(']') else {
                    break;
                };
                let raw_spec = &after_lbr[..rbr];
                scan = &after_lbr[rbr + 1..];

                for sub in split_oaf_subspecs(raw_spec) {
                    let fields: Vec<&str> = sub.split(';').map(|f| f.trim()).take(10).collect();
                    if fields.len() > 6 && extra_fields_ignored(&fields[6..]) {
                        continue;
                    }
                    let p_raw = fields.first().copied().unwrap_or("");
                    let sp_raw = fields.get(1).copied().unwrap_or("");
                    let dp_raw = fields.get(2).copied().unwrap_or("");
                    let h_raw = fields.get(3).copied().unwrap_or("");
                    let r_raw = fields.get(4).copied().unwrap_or("");
                    let d_raw = fields.get(5).copied().unwrap_or("");

                    if !h_raw.is_empty()
                        && sp_raw.is_empty()
                        && dp_raw.is_empty()
                        && r_raw.is_empty()
                        && d_raw.is_empty()
                    {
                        for ht in h_raw.split(',') {
                            if let Some(dom_norm) = normalize_custom_domain(ht) {
                                emit_domain_rule(cmd_out, dt, &dom_norm, line_tid, true, app_cat, aid);
                                if let Some(db) = db_opt.as_deref_mut() {
                                    db.add_domain(&dom_norm, line_tid, app_cat, aid, true);
                                }
                                st.custom_domains += 1;
                            }
                        }
                        continue;
                    }

                    let Some((dict_norm, all_neg)) = normalize_custom_dict(d_raw) else {
                        continue;
                    };
                    if !r_raw.is_empty() && !valid_ascii_token(r_raw.as_bytes(), 1) {
                        continue;
                    }

                    let protos: &[u8] = if p_raw.eq_ignore_ascii_case("tcp_udp")
                        || p_raw.eq_ignore_ascii_case("tcp/udp")
                    {
                        &[6, 17]
                    } else if p_raw.eq_ignore_ascii_case("tcp") {
                        &[6]
                    } else if p_raw.eq_ignore_ascii_case("udp") {
                        &[17]
                    } else {
                        &[0]
                    };

                    let sp_list = split_port_ranges(sp_raw);
                    let dp_list = split_port_ranges(dp_raw);

                    let mut hosts: Vec<String> = Vec::new();
                    if !h_raw.is_empty() {
                        for ht in h_raw.split(',') {
                            if hosts.len() >= 8 {
                                break;
                            }
                            if let Some(hn) = normalize_custom_sig_host(Some(ht)) {
                                if !hn.is_empty() {
                                    hosts.push(hn);
                                }
                            }
                        }
                    }
                    if hosts.is_empty() {
                        hosts.push(String::new());
                    }
                    if all_neg
                        && sp_list[0].1 == 0
                        && dp_list[0].1 == 0
                        && r_raw.is_empty()
                        && hosts[0].is_empty()
                    {
                        continue;
                    }

                    for &pid in protos {
                        for &(sp_lo, sp_hi) in &sp_list {
                            for &(dp_lo, dp_hi) in &dp_list {
                                for h in &hosts {
                                    if sp_hi == 0
                                        && dp_hi == 0
                                        && dict_norm.is_empty()
                                        && r_raw.is_empty()
                                        && h.is_empty()
                                    {
                                        continue;
                                    }
                                    let seq_entry = aid_seqs.entry(aid).or_insert(0);
                                    let sseq = *seq_entry;
                                    *seq_entry = seq_entry.saturating_add(1);
                                    let sname = format!("c{aid}_{sseq}");
                                    emit_sig_rule(
                                        cmd_out, &sname, pid, sp_lo, sp_hi, dp_lo, dp_hi,
                                        &dict_norm, r_raw, h, line_tid, true, app_cat, aid,
                                    );
                                    if let Some(db) = db_opt.as_deref_mut() {
                                        db.add_sig(
                                            &sname, pid, sp_lo, sp_hi, dp_lo, dp_hi, &dict_norm,
                                            r_raw, h, line_tid, app_cat, aid, true,
                                        );
                                    }
                                    st.custom_sigs += 1;
                                }
                            }
                        }
                    }
                }
            }
            continue;
        }

        // 2) `domain <pattern> <target> [label...]`
        if line_body.starts_with("domain ") || line_body.starts_with("domain\t") {
            let mut iter = line_body.split_whitespace();
            let _kw = iter.next();
            let Some(pat) = iter.next() else { continue };
            let tstr = iter.next();
            let lbl_rest: String = iter.collect::<Vec<_>>().join(" ");
            let tid = match tstr {
                Some(ts) => match parse_target_name(ts) {
                    Some(t) => t,
                    None => continue,
                },
                None => cur_tid,
            };
            if let Some(dom_norm) = normalize_custom_domain(pat) {
                let raw_l = if !lbl_rest.is_empty() {
                    lbl_rest.as_str()
                } else if !inline_lbl.is_empty() {
                    inline_lbl.as_str()
                } else {
                    "域名识别应用"
                };
                let (app_cat, app_label) = split_cat_and_app(raw_l, cur_cat, tid);
                let aid = cat.register_custom(0, app_cat, &app_label, &mut next_custom_id);
                if aid == 0 {
                    continue;
                }
                emit_domain_rule(cmd_out, dt, &dom_norm, tid, true, app_cat, aid);
                if let Some(db) = db_opt.as_deref_mut() {
                    db.upsert_app(aid, app_cat, true, &app_label);
                    db.add_domain(&dom_norm, tid, app_cat, aid, true);
                }
                st.custom_domains += 1;
            }
            continue;
        }

        // 3) `sig <name> <proto> <sp> <dp> <dict> <target> [req] [host]`
        if line_body.starts_with("sig ") || line_body.starts_with("sig\t") {
            let parts: Vec<&str> = line_body.split_whitespace().collect();
            if parts.len() < 7 {
                continue;
            }
            let name = parts[1];
            let pr = parts[2];
            let sp = parts[3];
            let dp = parts[4];
            let dc = parts[5];
            let tg = parts[6];
            let rq = parts.get(7).copied();
            let hs = parts.get(8).copied();

            let Some(tid) = parse_target_name(tg) else {
                continue;
            };
            let Some((dict_norm, _)) = normalize_custom_dict(dc) else {
                continue;
            };
            let Some(host_norm) = normalize_custom_sig_host(hs) else {
                continue;
            };
            let req_use = match rq {
                Some(r) if r != "-" => r,
                _ => "",
            };
            if !req_use.is_empty() && !valid_ascii_token(req_use.as_bytes(), 1) {
                continue;
            }
            let raw_l = if !inline_lbl.is_empty() {
                inline_lbl.as_str()
            } else {
                name
            };
            let (app_cat, app_label) = split_cat_and_app(raw_l, cur_cat, tid);
            let aid = cat.register_custom(0, app_cat, &app_label, &mut next_custom_id);
            if aid == 0 {
                continue;
            }
            let pid = if pr.eq_ignore_ascii_case("tcp") {
                6
            } else if pr.eq_ignore_ascii_case("udp") {
                17
            } else {
                0
            };
            let sp_list = split_port_ranges(sp);
            let dp_list = split_port_ranges(dp);
            if let Some(db) = db_opt.as_deref_mut() {
                db.upsert_app(aid, app_cat, true, &app_label);
            }
            for &(sp_lo, sp_hi) in &sp_list {
                for &(dp_lo, dp_hi) in &dp_list {
                    if sp_hi == 0
                        && dp_hi == 0
                        && dict_norm.is_empty()
                        && req_use.is_empty()
                        && host_norm.is_empty()
                    {
                        continue;
                    }
                    let seq_entry = aid_seqs.entry(aid).or_insert(0);
                    let sseq = *seq_entry;
                    *seq_entry = seq_entry.saturating_add(1);
                    let sname = format!("c{aid}_{sseq}");
                    emit_sig_rule(
                        cmd_out, &sname, pid, sp_lo, sp_hi, dp_lo, dp_hi, &dict_norm, req_use,
                        &host_norm, tid, true, app_cat, aid,
                    );
                    if let Some(db) = db_opt.as_deref_mut() {
                        db.add_sig(
                            &sname, pid, sp_lo, sp_hi, dp_lo, dp_hi, &dict_norm, req_use,
                            &host_norm, tid, app_cat, aid, true,
                        );
                    }
                    st.custom_sigs += 1;
                }
            }
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct BuiltSqmOaf {
    pub cmd_text: String,
    pub dnsmasq_text: String,
    pub stats: OafLoadStats,
    pub catalog: OafCatalog,
}

/// Build full kernel SQM commands + dnsmasq nftset config + tmpfs app catalog
/// from `oaf.db` and `custom_oaf.cfg` (exact parity with `zc_oaf_build_sqm_cmds`).
pub fn build_sqm_cmds(
    db_path: Option<&str>,
    enable_builtin: bool,
    custom_path: Option<&str>,
    enable_custom: bool,
) -> Result<BuiltSqmOaf, OafError> {
    build_sqm_cmds_with_root(None, db_path, enable_builtin, custom_path, enable_custom, true)
}

/// Testable variant with optional sysroot override and tmpfs write toggle.
pub fn build_sqm_cmds_with_root(
    root_override: Option<&Path>,
    db_path: Option<&str>,
    enable_builtin: bool,
    custom_path: Option<&str>,
    enable_custom: bool,
    write_tmpfs: bool,
) -> Result<BuiltSqmOaf, OafError> {
    build_sqm_cmds_inner(
        root_override,
        db_path,
        enable_builtin,
        custom_path,
        enable_custom,
        write_tmpfs,
        false,
    )
}

/// Transactional variant wrapping generated OAF rules in kernel `oaf begin` / `oaf commit`
/// staging so multi-chunk ioctl delivery never clears active rules before the entire set validates.
pub fn build_staged_sqm_cmds_with_root(
    root_override: Option<&Path>,
    db_path: Option<&str>,
    enable_builtin: bool,
    custom_path: Option<&str>,
    enable_custom: bool,
    write_tmpfs: bool,
) -> Result<BuiltSqmOaf, OafError> {
    build_sqm_cmds_inner(
        root_override,
        db_path,
        enable_builtin,
        custom_path,
        enable_custom,
        write_tmpfs,
        true,
    )
}

fn build_sqm_cmds_inner(
    root_override: Option<&Path>,
    db_path: Option<&str>,
    enable_builtin: bool,
    custom_path: Option<&str>,
    enable_custom: bool,
    write_tmpfs: bool,
    staged: bool,
) -> Result<BuiltSqmOaf, OafError> {
    let mut stats = OafLoadStats::default();
    let mut cat = OafCatalog::new();
    let mut dt = DnsDomainTable::default();
    let mut stage_cmds = String::with_capacity(4096);

    let db_p_str = db_path
        .filter(|s| !s.is_empty())
        .unwrap_or(ZTE_OAF_DB_DEFAULT_PATH);
    let db_real = resolve_sys_path(root_override, db_p_str);
    match fs::read(&db_real) {
        Ok(mut raw) => {
            let parsed = ZoafDb::from_bytes(&raw);
            secure_zero(&mut raw);
            match parsed {
                Ok(db) => {
                    for app in db.apps() {
                        cat.upsert(app.app_id, app.cat_id, false, db.str_at(app.name));
                    }
                    if enable_builtin {
                        for d in db.domains() {
                            emit_domain_rule(
                                &mut stage_cmds,
                                &mut dt,
                                db.str_at(d.pattern),
                                d.tid,
                                false,
                                d.cat_id,
                                d.app_id,
                            );
                            stats.db_domains += 1;
                        }
                        for s in db.sigs() {
                            emit_sig_rule(
                                &mut stage_cmds,
                                db.str_at(s.name),
                                s.proto,
                                s.sp_lo,
                                s.sp_hi,
                                s.dp_lo,
                                s.dp_hi,
                                db.str_at(s.dict),
                                db.str_at(s.req),
                                db.str_at(s.host),
                                s.tid,
                                false,
                                s.cat_id,
                                s.app_id,
                            );
                            stats.db_sigs += 1;
                        }
                    }
                }
                Err(e) => {
                    if enable_builtin {
                        return Err(e);
                    }
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(_) => {
            if enable_builtin {
                return Err(OafError::Io);
            }
        }
    }

    if enable_custom {
        let cp_str = custom_path
            .filter(|s| !s.is_empty())
            .unwrap_or(ZTE_CUSTOM_OAF_DEFAULT_PATH);
        let cp_real = resolve_sys_path(root_override, cp_str);
        match fs::read_to_string(&cp_real) {
            Ok(text) => {
                parse_custom_oaf_text(&text, &mut cat, &mut stage_cmds, &mut dt, &mut stats, None);
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err(OafError::Io),
        }
    }

    if stats.db_domains + stats.custom_domains > ZTE_OAF_MAX_DOMAINS
        || stats.db_sigs + stats.custom_sigs > ZTE_OAF_MAX_SIGS
    {
        return Err(OafError::LimitExceeded);
    }

    let mut cmd_text = String::with_capacity(stage_cmds.len() + 32);
    if staged {
        cmd_text.push_str("oaf begin\n");
        cmd_text.push_str(&stage_cmds);
        cmd_text.push_str("oaf commit\n");
    } else {
        cmd_text.push_str("domain clear\nsig clear\n");
        cmd_text.push_str(&stage_cmds);
    }

    let mut dnsmasq_text = String::new();
    dt.emit_dnsmasq(&mut dnsmasq_text);

    if write_tmpfs {
        cat.save_tmpfs(root_override);
    }

    Ok(BuiltSqmOaf {
        cmd_text,
        dnsmasq_text,
        stats,
        catalog: cat,
    })
}

/// Overlay `custom_oaf.cfg` text rules directly onto an in-memory `ZoafDb` for matching/lookup.
pub fn apply_custom_oaf_to_db(db: &mut ZoafDb, custom_text: &str) -> OafLoadStats {
    let mut cat = OafCatalog::new();
    for app in db.apps() {
        cat.upsert(app.app_id, app.cat_id, app.is_custom, db.str_at(app.name));
    }
    let mut dummy_cmds = String::new();
    let mut dummy_dt = DnsDomainTable::default();
    let mut stats = OafLoadStats::default();
    parse_custom_oaf_text(
        custom_text,
        &mut cat,
        &mut dummy_cmds,
        &mut dummy_dt,
        &mut stats,
        Some(db),
    );
    stats
}
