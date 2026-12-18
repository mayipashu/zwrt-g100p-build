// SPDX-License-Identifier: GPL-2.0-only
//! Pure ZOAF v1/v2 binary database parser, encoder, compact flat arena storage,
//! and O(1)/fast app, category, domain, port, and signature lookup engine.

use crate::common::crc32_ieee;
use std::collections::HashMap;
use std::fmt;

pub const ZOAF_MAGIC: &[u8; 4] = b"ZOAF";
pub const ZOAF_HDR_LEN: usize = 28;
pub const ZOAF_MAX_PAYLOAD: usize = 262_144;
pub const ZOAF_MAX_RECORDS: u32 = 16_384;
pub const ZTE_OAF_MAX_DOMAINS: u32 = 1536;
pub const ZTE_OAF_MAX_SIGS: u32 = 512;
pub const ZTE_OAF_MAX_DICT_BYTES: usize = 95;
pub const ZTE_OAF_MAX_SIG_PREDS: usize = 4;

/// Unified 13 category names (0..=12), 1:1 aligned with kernel, zte-core, and LuCI.
pub const CAT_NAMES: [&str; 13] = [
    "其他流量", // 0
    "游戏对战", // 1
    "实时通话", // 2
    "直播互动", // 3
    "影音流媒", // 4
    "社交通讯", // 5
    "网页资讯", // 6
    "办公协作", // 7
    "云盘同步", // 8
    "高速下载", // 9
    "代理隧道", // 10
    "P2P雷区",  // 11
    "系统控制", // 12
];

/// Built-in kernel NPU hardware pre-classified apps (IDs 1..=31).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuiltinHwApp {
    pub app_id: u16,
    pub cat_id: u8,
    pub name: &'static str,
}

pub const BUILTIN_HW_APPS: &[BuiltinHwApp] = &[
    BuiltinHwApp { app_id: 1, cat_id: 12, name: "TCP控制与确认包" },
    BuiltinHwApp { app_id: 2, cat_id: 12, name: "DNS域名解析" },
    BuiltinHwApp { app_id: 3, cat_id: 12, name: "NTP与DHCP控制" },
    BuiltinHwApp { app_id: 4, cat_id: 12, name: "DoT加密DNS" },
    BuiltinHwApp { app_id: 5, cat_id: 7, name: "SSH与远程桌面" },
    BuiltinHwApp { app_id: 6, cat_id: 2, name: "WebRTC实时音视频" },
    BuiltinHwApp { app_id: 7, cat_id: 10, name: "VPN与加密隧道" },
    BuiltinHwApp { app_id: 8, cat_id: 1, name: "王者荣耀" },
    BuiltinHwApp { app_id: 9, cat_id: 1, name: "和平精英" },
    BuiltinHwApp { app_id: 10, cat_id: 1, name: "原神与米哈游" },
    BuiltinHwApp { app_id: 11, cat_id: 1, name: "英雄联盟与无畏契约" },
    BuiltinHwApp { app_id: 12, cat_id: 1, name: "CS2与Steam对战" },
    BuiltinHwApp { app_id: 13, cat_id: 1, name: "主机联机对战" },
    BuiltinHwApp { app_id: 14, cat_id: 1, name: "云游戏串流" },
    BuiltinHwApp { app_id: 15, cat_id: 3, name: "实时直播流" },
    BuiltinHwApp { app_id: 16, cat_id: 6, name: "QUIC快速浏览" },
    BuiltinHwApp { app_id: 17, cat_id: 6, name: "HTTPS加密访问" },
    BuiltinHwApp { app_id: 18, cat_id: 6, name: "HTTP网页浏览" },
    BuiltinHwApp { app_id: 19, cat_id: 2, name: "在线会议语音" },
    BuiltinHwApp { app_id: 20, cat_id: 8, name: "局域网NAS共享" },
    BuiltinHwApp { app_id: 21, cat_id: 9, name: "FTP与高速下载" },
    BuiltinHwApp { app_id: 22, cat_id: 11, name: "BitTorrent下载" },
    BuiltinHwApp { app_id: 23, cat_id: 11, name: "BT-DHT与uTP网络" },
    BuiltinHwApp { app_id: 24, cat_id: 11, name: "BT-Tracker寻址" },
    BuiltinHwApp { app_id: 25, cat_id: 11, name: "电驴eD2K与Kad" },
    BuiltinHwApp { app_id: 26, cat_id: 11, name: "迅雷P2P与PCDN" },
    BuiltinHwApp { app_id: 27, cat_id: 1, name: "永劫无间" },
    BuiltinHwApp { app_id: 28, cat_id: 1, name: "我的世界联机" },
    BuiltinHwApp { app_id: 29, cat_id: 1, name: "网游UDP实时流" },
    BuiltinHwApp { app_id: 30, cat_id: 8, name: "云盘大文件同步" },
    BuiltinHwApp { app_id: 31, cat_id: 9, name: "CDN高速大包下载" },
];

/// Exact 1:1 alignment with `compile-oaf-db.py` `CAT_DEFS` and `oaf_db.c`.
const CAT_ALIASES: &[(&str, u8, u8)] = &[
    ("game", 1, 8), ("gaming", 1, 8), ("esports", 1, 8),
    ("游戏", 1, 8), ("手游", 1, 8), ("端游", 1, 8), ("游戏对战", 1, 8),
    ("voip", 2, 0), ("call", 2, 0), ("rtc", 2, 0), ("voice", 2, 0),
    ("通话", 2, 0), ("语音", 2, 0), ("音视频", 2, 0), ("实时通话", 2, 0),
    ("live", 3, 3), ("livestream", 3, 3), ("直播", 3, 3), ("直播互动", 3, 3),
    ("video", 4, 4), ("stream", 4, 4), ("streaming", 4, 4),
    ("media", 4, 4), ("music", 4, 4), ("视频", 4, 4),
    ("影音", 4, 4), ("流媒体", 4, 4), ("音乐", 4, 4), ("影音流媒", 4, 4),
    ("im", 5, 2), ("chat", 5, 2), ("social", 5, 2),
    ("社交", 5, 2), ("聊天", 5, 2), ("通讯", 5, 2), ("社交通讯", 5, 2),
    ("web", 6, 3), ("news", 6, 3), ("shop", 6, 3), ("shopping", 6, 3),
    ("网页", 6, 3), ("购物", 6, 3), ("资讯", 6, 3), ("论坛", 6, 3), ("网页资讯", 6, 3),
    ("meeting", 7, 1), ("office", 7, 1), ("work", 7, 1),
    ("dev", 7, 1), ("remote", 7, 1), ("办公", 7, 1),
    ("会议", 7, 1), ("协作", 7, 1), ("远程", 7, 1), ("研发", 7, 1), ("办公协作", 7, 1),
    ("cloud", 8, 9), ("nas", 8, 9), ("sync", 8, 9), ("backup", 8, 9),
    ("netdisk", 8, 9), ("云盘", 8, 9), ("网盘", 8, 9), ("同步", 8, 9),
    ("备份", 8, 9), ("云盘同步", 8, 9),
    ("download", 9, 9), ("cdn", 9, 9), ("update", 9, 9),
    ("bulk", 9, 9), ("store", 9, 9), ("下载", 9, 9),
    ("更新", 9, 9), ("商店", 9, 9), ("镜像", 9, 9), ("高速下载", 9, 9),
    ("proxy", 10, 3), ("vpn", 10, 3), ("tunnel", 10, 3),
    ("代理", 10, 3), ("隧道", 10, 3), ("加速", 10, 3), ("代理隧道", 10, 3),
    ("p2p", 11, 10), ("bt", 11, 10), ("pcdn", 11, 10),
    ("torrent", 11, 10), ("swarm", 11, 10), ("雷区", 11, 10), ("P2P雷区", 11, 10),
    ("sys", 12, 0), ("system", 12, 0), ("control", 12, 0),
    ("dns", 12, 0), ("ntp", 12, 0), ("系统", 12, 0), ("控制", 12, 0), ("系统控制", 12, 0),
];

#[inline]
pub fn cat_name(cat_id: u8) -> &'static str {
    CAT_NAMES.get(cat_id as usize).copied().unwrap_or(CAT_NAMES[0])
}

#[inline]
pub fn target_id_to_str(tid: u8) -> &'static str {
    const NAMES: [&str; 11] = [
        "q0", "q1", "q2", "q3", "q4", "q5", "q6", "q7", "game", "bulk", "bt",
    ];
    NAMES.get(tid as usize).copied().unwrap_or("q4")
}

#[inline]
pub fn target_id_to_nftset_stem(tid: u8) -> Option<&'static str> {
    match tid {
        0 => Some("zte_q0"),
        1 => Some("zte_q1"),
        2 => Some("zte_q2"),
        3 => Some("zte_q3"),
        4 => Some("zte_q4"),
        5 => Some("zte_q5"),
        6 | 9 => Some("zte_bulk"),
        7 | 10 => Some("zte_bt"),
        8 => Some("zte_game"),
        _ => None,
    }
}

#[inline]
pub fn target_id_default_cat(tid: u8) -> u8 {
    match tid {
        0 => 2,
        1 | 8 => 1,
        2 => 5,
        3 => 6,
        4 | 5 => 4,
        6 | 9 => 9,
        7 | 10 => 11,
        _ => 6,
    }
}

pub fn parse_target_name(raw: &str) -> Option<u8> {
    let s = raw.trim().strip_prefix('@').unwrap_or(raw.trim());
    if s.is_empty() {
        return None;
    }
    if s.eq_ignore_ascii_case("game") {
        return Some(8);
    }
    if s.eq_ignore_ascii_case("bulk") {
        return Some(9);
    }
    if s.eq_ignore_ascii_case("bt") {
        return Some(10);
    }
    let b = s.as_bytes();
    if b.len() == 2 && (b[0] == b'q' || b[0] == b'Q') && (b'0'..=b'7').contains(&b[1]) {
        return Some(b[1] - b'0');
    }
    None
}

pub fn match_cat_alias(s: &str) -> Option<(u8, u8)> {
    if s.is_empty() {
        return None;
    }
    for &(alias, cat_id, def_tid) in CAT_ALIASES {
        if s.eq_ignore_ascii_case(alias) {
            return Some((cat_id, def_tid));
        }
    }
    None
}

/// Lookup built-in hardware app (IDs 1..=31) in O(1).
#[inline]
pub fn lookup_builtin_hw_app(app_id: u16) -> Option<BuiltinHwApp> {
    if (1..=31).contains(&app_id) {
        let item = BUILTIN_HW_APPS[(app_id - 1) as usize];
        if item.app_id == app_id {
            return Some(item);
        }
    }
    None
}

/// Sanitize app display name matching C `sanitize_app_display_name` (strips "自定义" prefix,
/// trailing `_app<digits>` / `-app<digits>`, and truncates cleanly at UTF-8 char boundary).
pub fn sanitize_app_display_name(src: &str, max_bytes: usize) -> String {
    let mut p = src.trim_start();
    if let Some(after_prefix) = p.strip_prefix("自定义") {
        let mut after = after_prefix.trim_start_matches([' ', '\t', '-', '_', '/']);
        if let Some(after_dot) = after.strip_prefix('·') {
            after = after_dot.trim_start();
        }
        p = if !after.is_empty() { after } else { "扩展应用" };
    }
    let mut s = p.trim_end().to_string();

    // Strip trailing _app<digits> or -app<digits>
    let bytes = s.as_bytes();
    if bytes.len() > 5 {
        let mut d = bytes.len();
        while d > 0 && bytes[d - 1].is_ascii_digit() {
            d -= 1;
        }
        if d < bytes.len()
            && d >= 4
            && (bytes[d - 4] == b'_' || bytes[d - 4] == b'-')
            && bytes[d - 3..d].eq_ignore_ascii_case(b"app")
            && d - 4 > 0
        {
            s.truncate(d - 4);
            while s.ends_with(|c: char| c.is_ascii_whitespace()) {
                s.pop();
            }
        }
    }

    if s.is_empty() {
        s.push_str("网络应用");
    }
    if max_bytes == 0 {
        return String::new();
    }
    if s.len() <= max_bytes {
        return s;
    }
    let mut cut = max_bytes;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    s.truncate(cut);
    s
}

/// Split optional `<cat_alias>[/|·]<app_name>` prefix matching C `split_cat_and_app`.
pub fn split_cat_and_app(raw_label: &str, fallback_cat: u8, tid: u8) -> (u8, String) {
    let mut cat = if (1..=12).contains(&fallback_cat) {
        fallback_cat
    } else {
        target_id_default_cat(tid)
    };
    let mut text = raw_label.trim();

    let sep_pos = text
        .find('/')
        .map(|i| (i, 1))
        .or_else(|| text.find('|').map(|i| (i, 1)))
        .or_else(|| text.find('·').map(|i| (i, '·'.len_utf8())));

    if let Some((idx, sep_len)) = sep_pos {
        if idx > 0 && idx < 48 {
            let prefix = text[..idx].trim_end();
            if let Some((parsed_cat, _)) = match_cat_alias(prefix) {
                let rest = text[idx + sep_len..].trim_start();
                if !rest.is_empty() {
                    cat = parsed_cat;
                    text = rest;
                }
            }
        }
    }

    let app = sanitize_app_display_name(if text.is_empty() { "扩展应用" } else { text }, 55);
    (cat, app)
}

pub fn valid_ascii_token(bytes: &[u8], min_len: usize) -> bool {
    if bytes.len() < min_len {
        return false;
    }
    bytes.iter().all(|&c| (0x21..=0x7e).contains(&c) && c != b';')
}

pub fn valid_domain_bytes(bytes: &[u8]) -> bool {
    if bytes.len() < 2 || bytes.len() >= 64 {
        return false;
    }
    let mut non_wild = 0usize;
    for &c in bytes {
        if c == b'*' {
            continue;
        }
        if !(c.is_ascii_alphanumeric() || c == b'.' || c == b'-' || c == b'_') {
            return false;
        }
        non_wild += 1;
    }
    non_wild >= 2
}

pub fn valid_utf8_label(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() >= 56 {
        return false;
    }
    if bytes.iter().any(|&c| c < 0x20 || c == 0x7f) {
        return false;
    }
    std::str::from_utf8(bytes).is_ok()
}

#[inline]
pub fn valid_port_pair(lo: u16, hi: u16) -> bool {
    (lo == 0 && hi == 0) || (lo >= 1 && lo <= hi)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OafError {
    TooShort,
    InvalidMagicOrHeader,
    TooLarge,
    BadCrc { expected: u32, actual: u32 },
    InvalidRecord,
    LimitExceeded,
    Io,
}

impl fmt::Display for OafError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OafError::TooShort => write!(f, "ZOAF database truncated"),
            OafError::InvalidMagicOrHeader => write!(f, "invalid ZOAF header"),
            OafError::TooLarge => write!(f, "ZOAF payload or record count exceeds limit"),
            OafError::BadCrc { expected, actual } => {
                write!(f, "ZOAF CRC32 mismatch (got 0x{actual:08x}, expected 0x{expected:08x})")
            }
            OafError::InvalidRecord => write!(f, "invalid ZOAF record"),
            OafError::LimitExceeded => write!(f, "OAF domain/sig rule count limit exceeded"),
            OafError::Io => write!(f, "I/O error"),
        }
    }
}

/// Compact 6-byte string slice reference into a flat `String` arena.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StrSpan {
    pub off: u32,
    pub len: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DictPred {
    pub offset: u16,
    pub value: u8,
    pub mask: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompactAppMeta {
    pub app_id: u16,
    pub cat_id: u8,
    pub is_custom: bool,
    pub name: StrSpan,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompactDomainRule {
    pub pattern: StrSpan,
    pub tid: u8,
    pub cat_id: u8,
    pub app_id: u16,
    pub is_custom: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompactSigRule {
    pub name: StrSpan,
    pub proto: u8,
    pub sp_lo: u16,
    pub sp_hi: u16,
    pub dp_lo: u16,
    pub dp_hi: u16,
    pub dict: StrSpan,
    pub req: StrSpan,
    pub host: StrSpan,
    pub preds: [DictPred; ZTE_OAF_MAX_SIG_PREDS],
    pub pred_count: u8,
    pub tid: u8,
    pub cat_id: u8,
    pub app_id: u16,
    pub is_custom: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatchResult<'a> {
    pub tid: u8,
    pub cat_id: u8,
    pub app_id: u16,
    pub is_custom: bool,
    pub matched_rule: &'a str,
}

/// Compact flat-arena ZOAF v1/v2 database with O(1) app/domain lookup and zero fixed-array bloat.
#[derive(Clone, Debug, Default)]
pub struct ZoafDb {
    pub version: u16,
    arena: String,
    apps: Vec<CompactAppMeta>,
    app_index: HashMap<u16, u32>,
    domains: Vec<CompactDomainRule>,
    /// O(1) exact/suffix lookup map: normalized lowercase domain -> index in `domains`.
    domain_exact: HashMap<String, u32>,
    /// Wildcard domain rule indices (subset with `*`).
    domain_wilds: Vec<u32>,
    sigs: Vec<CompactSigRule>,
}

impl ZoafDb {
    pub fn new() -> Self {
        Self {
            version: 2,
            ..Self::default()
        }
    }

    #[inline]
    pub fn str_at(&self, span: StrSpan) -> &str {
        let start = span.off as usize;
        let end = start + span.len as usize;
        self.arena.get(start..end).unwrap_or("")
    }

    fn intern(&mut self, s: &str) -> StrSpan {
        if s.is_empty() {
            return StrSpan { off: 0, len: 0 };
        }
        let off = self.arena.len() as u32;
        self.arena.push_str(s);
        StrSpan {
            off,
            len: s.len().min(u16::MAX as usize) as u16,
        }
    }

    pub fn app_count(&self) -> usize {
        self.apps.len()
    }

    pub fn domain_count(&self) -> usize {
        self.domains.len()
    }

    pub fn sig_count(&self) -> usize {
        self.sigs.len()
    }

    pub fn arena_bytes(&self) -> usize {
        self.arena.len()
    }

    pub fn apps(&self) -> &[CompactAppMeta] {
        &self.apps
    }

    pub fn domains(&self) -> &[CompactDomainRule] {
        &self.domains
    }

    pub fn sigs(&self) -> &[CompactSigRule] {
        &self.sigs
    }

    pub fn upsert_app(&mut self, app_id: u16, cat_id: u8, is_custom: bool, name: &str) {
        if app_id == 0 || name.is_empty() {
            return;
        }
        let clean = sanitize_app_display_name(name, 55);
        if let Some(&idx) = self.app_index.get(&app_id) {
            let slot = &self.apps[idx as usize];
            if slot.is_custom && !is_custom {
                return;
            }
            let span = self.intern(&clean);
            let slot_mut = &mut self.apps[idx as usize];
            slot_mut.cat_id = cat_id;
            slot_mut.is_custom = is_custom;
            slot_mut.name = span;
            return;
        }
        let span = self.intern(&clean);
        let idx = self.apps.len() as u32;
        self.apps.push(CompactAppMeta {
            app_id,
            cat_id,
            is_custom,
            name: span,
        });
        self.app_index.insert(app_id, idx);
    }

    pub fn add_domain(&mut self, pattern: &str, tid: u8, cat_id: u8, app_id: u16, is_custom: bool) {
        let lower = pattern.to_ascii_lowercase();
        let span = self.intern(&lower);
        let idx = self.domains.len() as u32;
        self.domains.push(CompactDomainRule {
            pattern: span,
            tid,
            cat_id,
            app_id,
            is_custom,
        });
        if lower.contains('*') {
            self.domain_wilds.push(idx);
        } else {
            let key = lower.trim_start_matches('.').to_string();
            let replace = match self.domain_exact.get(&key) {
                Some(&prev_idx) => !self.domains[prev_idx as usize].is_custom || is_custom,
                None => true,
            };
            if replace {
                self.domain_exact.insert(key, idx);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_sig(
        &mut self,
        name: &str,
        proto: u8,
        sp_lo: u16,
        sp_hi: u16,
        dp_lo: u16,
        dp_hi: u16,
        dict: &str,
        req: &str,
        host: &str,
        tid: u8,
        cat_id: u8,
        app_id: u16,
        is_custom: bool,
    ) {
        let name_span = self.intern(name);
        let dict_span = self.intern(dict);
        let req_span = self.intern(req);
        let host_span = self.intern(&host.to_ascii_lowercase());
        let (preds, pred_count) = parse_compiled_dict_preds(dict);
        self.sigs.push(CompactSigRule {
            name: name_span,
            proto,
            sp_lo,
            sp_hi,
            dp_lo,
            dp_hi,
            dict: dict_span,
            req: req_span,
            host: host_span,
            preds,
            pred_count,
            tid,
            cat_id,
            app_id,
            is_custom,
        });
    }

    /// O(1) app metadata lookup (returns `(cat_id, is_custom, app_name)`).
    pub fn lookup_app(&self, app_id: u16) -> Option<(u8, bool, &str)> {
        if let Some(&idx) = self.app_index.get(&app_id) {
            let meta = self.apps[idx as usize];
            return Some((meta.cat_id, meta.is_custom, self.str_at(meta.name)));
        }
        lookup_builtin_hw_app(app_id).map(|hw| (hw.cat_id, false, hw.name))
    }

    /// Fast domain lookup: checks custom wildcard overrides, exact/suffix labels in O(labels),
    /// then builtin wildcard patterns.
    pub fn lookup_domain(&self, host: &str) -> Option<MatchResult<'_>> {
        let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if clean.is_empty() {
            return None;
        }

        // Check custom wildcard patterns first (highest priority for wildcards)
        for &idx in self.domain_wilds.iter().rev() {
            let rule = &self.domains[idx as usize];
            if rule.is_custom && wildcard_match(self.str_at(rule.pattern), &clean) {
                return Some(MatchResult {
                    tid: rule.tid,
                    cat_id: rule.cat_id,
                    app_id: rule.app_id,
                    is_custom: true,
                    matched_rule: self.str_at(rule.pattern),
                });
            }
        }

        // Exact + suffix label walk (e.g. "a.b.qq.com" -> "a.b.qq.com", "b.qq.com", "qq.com")
        let mut cursor = clean.as_str();
        loop {
            if let Some(&idx) = self.domain_exact.get(cursor) {
                let rule = &self.domains[idx as usize];
                return Some(MatchResult {
                    tid: rule.tid,
                    cat_id: rule.cat_id,
                    app_id: rule.app_id,
                    is_custom: rule.is_custom,
                    matched_rule: self.str_at(rule.pattern),
                });
            }
            match cursor.find('.') {
                Some(dot) if dot + 1 < cursor.len() => cursor = &cursor[dot + 1..],
                _ => break,
            }
        }

        // Builtin wildcard fallback
        for &idx in &self.domain_wilds {
            let rule = &self.domains[idx as usize];
            if !rule.is_custom && wildcard_match(self.str_at(rule.pattern), &clean) {
                return Some(MatchResult {
                    tid: rule.tid,
                    cat_id: rule.cat_id,
                    app_id: rule.app_id,
                    is_custom: false,
                    matched_rule: self.str_at(rule.pattern),
                });
            }
        }
        None
    }

    /// Match a flow tuple + optional host/req/payload against compiled signature rules.
    /// Custom signatures take precedence over built-in signatures.
    pub fn match_sig(
        &self,
        proto: u8,
        sport: u16,
        dport: u16,
        host: &str,
        req: &str,
        payload: &[u8],
    ) -> Option<MatchResult<'_>> {
        let host_lower = host.trim().to_ascii_lowercase();
        for pass_custom in [true, false] {
            for sig in &self.sigs {
                if sig.is_custom != pass_custom {
                    continue;
                }
                if sig.proto != 0 && sig.proto != proto {
                    continue;
                }
                if sig.sp_hi != 0 && (sport < sig.sp_lo || sport > sig.sp_hi) {
                    continue;
                }
                if sig.dp_hi != 0 && (dport < sig.dp_lo || dport > sig.dp_hi) {
                    continue;
                }
                let sig_host = self.str_at(sig.host);
                if !sig_host.is_empty() && !host_matches_pattern(sig_host, &host_lower) {
                    continue;
                }
                let sig_req = self.str_at(sig.req);
                if !sig_req.is_empty() && !req.starts_with(sig_req) {
                    continue;
                }
                if sig.pred_count > 0 && !preds_match(&sig.preds[..sig.pred_count as usize], payload) {
                    continue;
                }
                return Some(MatchResult {
                    tid: sig.tid,
                    cat_id: sig.cat_id,
                    app_id: sig.app_id,
                    is_custom: sig.is_custom,
                    matched_rule: self.str_at(sig.name),
                });
            }
        }
        None
    }

    /// Unified lookup: domain match first (when host present), then signature/port match.
    pub fn match_flow(
        &self,
        proto: u8,
        sport: u16,
        dport: u16,
        host: &str,
        req: &str,
        payload: &[u8],
    ) -> Option<MatchResult<'_>> {
        if !host.is_empty() {
            if let Some(m) = self.lookup_domain(host) {
                return Some(m);
            }
        }
        self.match_sig(proto, sport, dport, host, req, payload)
    }

    /// Parse a ZOAF v1 or v2 binary buffer with exact IEEE CRC32 and bounds verification.
    pub fn from_bytes(data: &[u8]) -> Result<Self, OafError> {
        if data.len() < ZOAF_HDR_LEN {
            return Err(OafError::TooShort);
        }
        if &data[0..4] != ZOAF_MAGIC {
            return Err(OafError::InvalidMagicOrHeader);
        }
        let ver = rd_le16(&data[4..6]);
        let flags = rd_le16(&data[6..8]);
        if (ver != 1 && ver != 2) || flags != 0 {
            return Err(OafError::InvalidMagicOrHeader);
        }
        let rec_cnt = rd_le32(&data[16..20]);
        let plen = rd_le32(&data[20..24]) as usize;
        let expected_crc = rd_le32(&data[24..28]);

        if plen == 0 || plen > ZOAF_MAX_PAYLOAD || rec_cnt > ZOAF_MAX_RECORDS {
            return Err(OafError::TooLarge);
        }
        if data.len() != ZOAF_HDR_LEN + plen {
            return Err(OafError::InvalidMagicOrHeader);
        }

        let payload = &data[ZOAF_HDR_LEN..];
        let actual_crc = crc32_ieee(payload);
        if actual_crc != expected_crc {
            return Err(OafError::BadCrc {
                expected: expected_crc,
                actual: actual_crc,
            });
        }

        let mut db = ZoafDb {
            version: ver,
            arena: String::with_capacity(plen / 2),
            ..ZoafDb::default()
        };

        let mut off = 0usize;
        for _ in 0..rec_cnt {
            if off >= plen {
                return Err(OafError::InvalidRecord);
            }
            let kind = payload[off];
            if ver == 1 {
                match kind {
                    1 => {
                        if off + 3 > plen {
                            return Err(OafError::InvalidRecord);
                        }
                        let tid = payload[off + 1];
                        let slen = payload[off + 2] as usize;
                        if tid >= 11 || off + 3 + slen > plen {
                            return Err(OafError::InvalidRecord);
                        }
                        let dom_b = &payload[off + 3..off + 3 + slen];
                        if !valid_domain_bytes(dom_b) {
                            return Err(OafError::InvalidRecord);
                        }
                        let pat = std::str::from_utf8(dom_b).map_err(|_| OafError::InvalidRecord)?;
                        db.add_domain(pat, tid, target_id_default_cat(tid), 0, false);
                        off += 3 + slen;
                    }
                    2 => {
                        if off + 15 > plen {
                            return Err(OafError::InvalidRecord);
                        }
                        let tid = payload[off + 1];
                        let pid = payload[off + 2];
                        let sp_lo = rd_le16(&payload[off + 3..off + 5]);
                        let sp_hi = rd_le16(&payload[off + 5..off + 7]);
                        let dp_lo = rd_le16(&payload[off + 7..off + 9]);
                        let dp_hi = rd_le16(&payload[off + 9..off + 11]);
                        let nl = payload[off + 11] as usize;
                        let dl = payload[off + 12] as usize;
                        let rl = payload[off + 13] as usize;
                        let hl = payload[off + 14] as usize;
                        let tot = 15 + nl + dl + rl + hl;
                        if tid >= 11
                            || (pid != 0 && pid != 6 && pid != 17)
                            || !valid_port_pair(sp_lo, sp_hi)
                            || !valid_port_pair(dp_lo, dp_hi)
                            || off + tot > plen
                            || nl == 0
                            || nl >= 24
                            || dl >= 96
                            || rl >= 32
                            || hl >= 32
                            || (sp_hi == 0 && dp_hi == 0 && dl == 0 && rl == 0 && hl == 0)
                        {
                            return Err(OafError::InvalidRecord);
                        }
                        let p = &payload[off + 15..off + tot];
                        let nb = &p[..nl];
                        let db_slice = &p[nl..nl + dl];
                        let rb = &p[nl + dl..nl + dl + rl];
                        let hb = &p[nl + dl + rl..];
                        if !valid_ascii_token(nb, 1)
                            || (dl > 0 && !valid_ascii_token(db_slice, 1))
                            || (rl > 0 && !valid_ascii_token(rb, 1))
                            || (hl > 0 && !valid_ascii_token(hb, 2))
                        {
                            return Err(OafError::InvalidRecord);
                        }
                        let name = std::str::from_utf8(nb).map_err(|_| OafError::InvalidRecord)?;
                        let dict = std::str::from_utf8(db_slice).map_err(|_| OafError::InvalidRecord)?;
                        let req = std::str::from_utf8(rb).map_err(|_| OafError::InvalidRecord)?;
                        let host = std::str::from_utf8(hb).map_err(|_| OafError::InvalidRecord)?;
                        db.add_sig(
                            name,
                            pid,
                            sp_lo,
                            sp_hi,
                            dp_lo,
                            dp_hi,
                            dict,
                            req,
                            host,
                            tid,
                            target_id_default_cat(tid),
                            0,
                            false,
                        );
                        off += tot;
                    }
                    _ => return Err(OafError::InvalidRecord),
                }
            } else {
                match kind {
                    3 => {
                        if off + 5 > plen {
                            return Err(OafError::InvalidRecord);
                        }
                        let cat_id = payload[off + 1];
                        let app_id = rd_le16(&payload[off + 2..off + 4]);
                        let ll = payload[off + 4] as usize;
                        if cat_id > 12 || app_id < 64 || off + 5 + ll > plen {
                            return Err(OafError::InvalidRecord);
                        }
                        let lbl_b = &payload[off + 5..off + 5 + ll];
                        if !valid_utf8_label(lbl_b) {
                            return Err(OafError::InvalidRecord);
                        }
                        let lbl = std::str::from_utf8(lbl_b).map_err(|_| OafError::InvalidRecord)?;
                        db.upsert_app(app_id, cat_id, false, lbl);
                        off += 5 + ll;
                    }
                    1 => {
                        if off + 6 > plen {
                            return Err(OafError::InvalidRecord);
                        }
                        let tid = payload[off + 1];
                        let cat_id = payload[off + 2];
                        let app_id = rd_le16(&payload[off + 3..off + 5]);
                        let slen = payload[off + 5] as usize;
                        if tid >= 11 || cat_id > 12 || app_id < 64 || off + 6 + slen > plen {
                            return Err(OafError::InvalidRecord);
                        }
                        let dom_b = &payload[off + 6..off + 6 + slen];
                        if !valid_domain_bytes(dom_b) {
                            return Err(OafError::InvalidRecord);
                        }
                        let pat = std::str::from_utf8(dom_b).map_err(|_| OafError::InvalidRecord)?;
                        db.add_domain(pat, tid, cat_id, app_id, false);
                        off += 6 + slen;
                    }
                    2 => {
                        if off + 18 > plen {
                            return Err(OafError::InvalidRecord);
                        }
                        let tid = payload[off + 1];
                        let pid = payload[off + 2];
                        let cat_id = payload[off + 3];
                        let app_id = rd_le16(&payload[off + 4..off + 6]);
                        let sp_lo = rd_le16(&payload[off + 6..off + 8]);
                        let sp_hi = rd_le16(&payload[off + 8..off + 10]);
                        let dp_lo = rd_le16(&payload[off + 10..off + 12]);
                        let dp_hi = rd_le16(&payload[off + 12..off + 14]);
                        let nl = payload[off + 14] as usize;
                        let dl = payload[off + 15] as usize;
                        let rl = payload[off + 16] as usize;
                        let hl = payload[off + 17] as usize;
                        let tot = 18 + nl + dl + rl + hl;
                        if tid >= 11
                            || cat_id > 12
                            || app_id < 64
                            || (pid != 0 && pid != 6 && pid != 17)
                            || !valid_port_pair(sp_lo, sp_hi)
                            || !valid_port_pair(dp_lo, dp_hi)
                            || off + tot > plen
                            || nl == 0
                            || nl >= 24
                            || dl >= 96
                            || rl >= 32
                            || hl >= 32
                            || (sp_hi == 0 && dp_hi == 0 && dl == 0 && rl == 0 && hl == 0)
                        {
                            return Err(OafError::InvalidRecord);
                        }
                        let p = &payload[off + 18..off + tot];
                        let nb = &p[..nl];
                        let db_slice = &p[nl..nl + dl];
                        let rb = &p[nl + dl..nl + dl + rl];
                        let hb = &p[nl + dl + rl..];
                        if !valid_ascii_token(nb, 1)
                            || (dl > 0 && !valid_ascii_token(db_slice, 1))
                            || (rl > 0 && !valid_ascii_token(rb, 1))
                            || (hl > 0 && !valid_ascii_token(hb, 2))
                        {
                            return Err(OafError::InvalidRecord);
                        }
                        let name = std::str::from_utf8(nb).map_err(|_| OafError::InvalidRecord)?;
                        let dict = std::str::from_utf8(db_slice).map_err(|_| OafError::InvalidRecord)?;
                        let req = std::str::from_utf8(rb).map_err(|_| OafError::InvalidRecord)?;
                        let host = std::str::from_utf8(hb).map_err(|_| OafError::InvalidRecord)?;
                        db.add_sig(
                            name, pid, sp_lo, sp_hi, dp_lo, dp_hi, dict, req, host, tid, cat_id,
                            app_id, false,
                        );
                        off += tot;
                    }
                    _ => return Err(OafError::InvalidRecord),
                }
            }
        }

        if off != plen {
            return Err(OafError::InvalidRecord);
        }
        Ok(db)
    }

    /// Encode this database into an exact ZOAF v2 binary blob (matches `compile-oaf-db.py`).
    pub fn encode_v2(&self) -> Vec<u8> {
        let mut payload = Vec::with_capacity(self.arena.len() + 256);
        let mut rec_cnt = 0u32;

        // 1. Prepend kind=3 app metadata records sorted by app_id
        let mut sorted_apps: Vec<&CompactAppMeta> = self.apps.iter().collect();
        sorted_apps.sort_by_key(|a| a.app_id);
        for app in sorted_apps {
            if app.app_id < 64 {
                continue;
            }
            let lbl = self.str_at(app.name);
            let mut cut = lbl.len().min(47);
            while cut > 0 && !lbl.is_char_boundary(cut) {
                cut -= 1;
            }
            let lb = &lbl.as_bytes()[..cut];
            if lb.is_empty() {
                continue;
            }
            payload.push(3);
            payload.push(app.cat_id);
            payload.extend_from_slice(&app.app_id.to_le_bytes());
            payload.push(lb.len() as u8);
            payload.extend_from_slice(lb);
            rec_cnt += 1;
        }

        // 2. kind=1 domain records
        for d in &self.domains {
            let pb = self.str_at(d.pattern).as_bytes();
            if pb.len() < 2 || pb.len() > 63 || d.app_id < 64 {
                continue;
            }
            payload.push(1);
            payload.push(d.tid);
            payload.push(d.cat_id);
            payload.extend_from_slice(&d.app_id.to_le_bytes());
            payload.push(pb.len() as u8);
            payload.extend_from_slice(pb);
            rec_cnt += 1;
        }

        // 3. kind=2 sig records
        for s in &self.sigs {
            let nb = self.str_at(s.name).as_bytes();
            let db = self.str_at(s.dict).as_bytes();
            let rb = self.str_at(s.req).as_bytes();
            let hb = self.str_at(s.host).as_bytes();
            if nb.is_empty() || nb.len() >= 24 || db.len() >= 96 || rb.len() >= 32 || hb.len() >= 32 || s.app_id < 64 {
                continue;
            }
            payload.push(2);
            payload.push(s.tid);
            payload.push(s.proto);
            payload.push(s.cat_id);
            payload.extend_from_slice(&s.app_id.to_le_bytes());
            payload.extend_from_slice(&s.sp_lo.to_le_bytes());
            payload.extend_from_slice(&s.sp_hi.to_le_bytes());
            payload.extend_from_slice(&s.dp_lo.to_le_bytes());
            payload.extend_from_slice(&s.dp_hi.to_le_bytes());
            payload.push(nb.len() as u8);
            payload.push(db.len() as u8);
            payload.push(rb.len() as u8);
            payload.push(hb.len() as u8);
            payload.extend_from_slice(nb);
            payload.extend_from_slice(db);
            payload.extend_from_slice(rb);
            payload.extend_from_slice(hb);
            rec_cnt += 1;
        }

        let crc = crc32_ieee(&payload);
        let mut out = Vec::with_capacity(ZOAF_HDR_LEN + payload.len());
        out.extend_from_slice(ZOAF_MAGIC);
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes());
        out.extend_from_slice(&rec_cnt.to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&payload);
        out
    }
}

#[inline]
fn rd_le16(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

#[inline]
fn rd_le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// Glob wildcard matcher supporting `*` (zero or more chars) without recursion/allocs.
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (usize::MAX, 0usize);

    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_p = pi;
            star_t = ti;
            pi += 1;
        } else if star_p != usize::MAX {
            pi = star_p + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn host_matches_pattern(pattern: &str, host_lower: &str) -> bool {
    if host_lower.is_empty() {
        return false;
    }
    if pattern.contains('*') {
        wildcard_match(pattern, host_lower)
    } else {
        let p = pattern.trim_start_matches('.');
        host_lower == p
            || (host_lower.len() > p.len()
                && host_lower.ends_with(p)
                && host_lower.as_bytes()[host_lower.len() - p.len() - 1] == b'.')
    }
}

fn parse_compiled_dict_preds(dict: &str) -> ([DictPred; ZTE_OAF_MAX_SIG_PREDS], u8) {
    let mut out = [DictPred {
        offset: 0,
        value: 0,
        mask: 0xff,
    }; ZTE_OAF_MAX_SIG_PREDS];
    let mut count = 0usize;
    if dict.is_empty() || dict == "-" {
        return (out, 0);
    }
    for tok in dict.split('|') {
        if count >= ZTE_OAF_MAX_SIG_PREDS {
            break;
        }
        let Some((off_s, rhs)) = tok.split_once(':') else {
            continue;
        };
        let Ok(offset) = u16::from_str_radix(off_s.trim_start_matches("0x"), 16) else {
            continue;
        };
        let (val_s, mask_s) = rhs.split_once('/').unwrap_or((rhs, "ff"));
        let Ok(value) = u8::from_str_radix(val_s.trim_start_matches("0x"), 16) else {
            continue;
        };
        let Ok(mask) = u8::from_str_radix(mask_s.trim_start_matches("0x"), 16) else {
            continue;
        };
        out[count] = DictPred {
            offset,
            value,
            mask,
        };
        count += 1;
    }
    (out, count as u8)
}

fn preds_match(preds: &[DictPred], payload: &[u8]) -> bool {
    for pred in preds {
        let off = pred.offset as usize;
        let Some(&b) = payload.get(off) else {
            return false;
        };
        if (b & pred.mask) != (pred.value & pred.mask) {
            return false;
        }
    }
    true
}
