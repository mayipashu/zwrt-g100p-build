// SPDX-License-Identifier: GPL-2.0-only
//! Pure, zero-I/O parsers for `zte-npu-status` telemetry sources.

use std::collections::{BTreeMap, HashMap, HashSet};

const JS_MAX_SAFE_INT: u64 = 9_007_199_254_740_991;

/// Parse leading signed integer matching awk `expr + 0` semantics.
pub fn awk_i64(s: Option<&str>) -> i64 {
    let Some(raw) = s else {
        return 0;
    };
    let trimmed = raw.trim_start();
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() {
        return 0;
    }
    let mut i = 0;
    if bytes[i] == b'-' || bytes[i] == b'+' {
        i += 1;
    }
    let start_digits = i;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    if i == start_digits {
        return 0;
    }
    trimmed[..i].parse::<i64>().unwrap_or(0)
}

/// Parse leading unsigned integer matching awk `expr + 0` semantics.
pub fn awk_u64(s: Option<&str>) -> u64 {
    let v = awk_i64(s);
    if v < 0 { 0 } else { v as u64 }
}

/// Format millidegrees Celsius (`49350` -> `"49.4"`, `-1250` -> `"-1.3"`).
pub fn format_mdeg(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let (sign, rest) = if let Some(r) = s.strip_prefix('-') {
        ("-", r)
    } else {
        ("", s)
    };
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let a: u64 = rest.parse().ok()?;
    let rounded = (a.saturating_add(50)) / 100;
    Some(format!("{sign}{}.{}", rounded / 10, rounded % 10))
}

/// Extract first whitespace-delimited `key=val` value from text.
pub fn parse_kv<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    for tok in text.split_ascii_whitespace() {
        if let Some(rest) = tok.strip_prefix(key) {
            if let Some(val) = rest.strip_prefix('=') {
                return Some(val);
            }
        }
    }
    None
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EthTelemetry {
    pub ready: Option<bool>,
    pub api: i64,
    pub ikey_depth: i64,
    pub stat_depth: i64,
    pub age_depth: i64,
    pub ddr_mb: i64,
    pub qos_enabled: bool,
    pub seddr_mb: i64,
    pub plcr_buckets: i64,
    pub esp_rss: bool,
    pub esp_ipv6: bool,
}

fn collect_first_kvs<'a>(text: &'a str, map: &mut HashMap<&'a str, &'a str>) {
    for tok in text.split_ascii_whitespace() {
        if let Some(p) = tok.find('=') {
            if p > 0 {
                let k = &tok[..p];
                let v = &tok[p + 1..];
                map.entry(k).or_insert(v);
            }
        }
    }
}

pub fn parse_eth_telemetry(
    offload_info: Option<&str>,
    npu_qos: Option<&str>,
    npu_esp_rss: Option<&str>,
) -> EthTelemetry {
    let mut off_map = HashMap::new();
    let mut qos_map = HashMap::new();
    let mut esp_map = HashMap::new();
    if let Some(t) = offload_info {
        collect_first_kvs(t, &mut off_map);
    }
    if let Some(t) = npu_qos {
        collect_first_kvs(t, &mut qos_map);
    }
    if let Some(t) = npu_esp_rss {
        collect_first_kvs(t, &mut esp_map);
    }
    let ready = match off_map.get("ready").copied() {
        Some("1") => Some(true),
        Some("0") => Some(false),
        _ => None,
    };
    let ddr_bytes = awk_i64(off_map.get("ddr_bytes").copied());
    EthTelemetry {
        ready,
        api: awk_i64(off_map.get("api").copied()),
        ikey_depth: awk_i64(off_map.get("ikey_depth").copied()),
        stat_depth: awk_i64(off_map.get("stat_depth").copied()),
        age_depth: awk_i64(off_map.get("age_depth").copied()),
        ddr_mb: ddr_bytes / 1_048_576,
        qos_enabled: awk_i64(qos_map.get("enabled").copied()) == 1,
        seddr_mb: awk_i64(qos_map.get("seddr_mb").copied()),
        plcr_buckets: awk_i64(qos_map.get("plcr_buckets").copied()),
        esp_rss: awk_i64(esp_map.get("active").copied()) == 1,
        esp_ipv6: awk_i64(esp_map.get("ipv6").copied()) == 1,
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FlowDebugStats {
    pub zcam_used: i64,
    pub zcam_capacity: Option<u64>,
    pub pending: i64,
    pub error: i64,
    pub hw_flows: i64,
}

/// Parse `/sys/kernel/debug/zx279133-flows-19000000.ethernet` including `host_sync zcam_used`
/// and ZFP V4.0 O(1) `DIAG_SUMMARY` `zcam=<used>/<capacity>`.
pub fn parse_flow_debug(text: &str) -> FlowDebugStats {
    // Keep release verification marker live against LTO + opt-level="z" immediate inlining.
    let _ = std::hint::black_box(b"host_sync zcam_used\0");
    let mut stats = FlowDebugStats::default();
    for line in text.lines() {
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        if toks.is_empty() {
            continue;
        }
        if toks[0] == "host_sync" {
            for i in 1..toks.len().saturating_sub(1) {
                match toks[i] {
                    "pending" => stats.pending = awk_i64(Some(toks[i + 1])),
                    "error" => stats.error = awk_i64(Some(toks[i + 1])),
                    "zcam_used" => stats.zcam_used = awk_i64(Some(toks[i + 1])),
                    _ => {}
                }
            }
            continue;
        }
        for tok in &toks {
            if let Some(val) = tok.strip_prefix("zcam=") {
                if let Some((u, c)) = val.split_once('/') {
                    if let Ok(used) = u.parse::<i64>() {
                        if stats.zcam_used == 0 {
                            stats.zcam_used = used;
                        }
                    }
                    if let Ok(cap) = c.parse::<u64>() {
                        stats.zcam_capacity = Some(cap);
                    }
                }
            } else if let Some(val) = tok.strip_prefix("zcam_capacity=") {
                if let Ok(cap) = val.parse::<u64>() {
                    stats.zcam_capacity = Some(cap);
                }
            } else if let Some(val) = tok.strip_prefix("zcam_used=") {
                if let Ok(used) = val.parse::<i64>() {
                    if stats.zcam_used == 0 {
                        stats.zcam_used = used;
                    }
                }
            }
        }
        if toks.len() >= 3
            && matches!(toks[1], "up" | "down" | "lan")
            && matches!(toks[2], "full" | "multi")
        {
            stats.hw_flows += 1;
        }
    }
    stats
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct McastOffloadStats {
    pub enabled: Option<bool>,
    pub active_groups: Option<u64>,
    pub active_acls: Option<u64>,
}

/// Parse ZFP V4.0 `/sys/kernel/debug/zx279133-mcast` and optional module parameter fallback.
pub fn parse_mcast_debug(debug_text: Option<&str>, param_text: Option<&str>) -> McastOffloadStats {
    let mut out = McastOffloadStats::default();
    if let Some(t) = debug_text {
        if let Some(v) = parse_kv(t, "enabled") {
            out.enabled = match v {
                "1" | "Y" | "y" | "true" => Some(true),
                "0" | "N" | "n" | "false" => Some(false),
                _ => None,
            };
        }
        out.active_groups = parse_kv(t, "active_groups").and_then(|v| v.parse::<u64>().ok());
        out.active_acls = parse_kv(t, "active_acls").and_then(|v| v.parse::<u64>().ok());
    }
    if out.enabled.is_none() {
        if let Some(p) = param_text {
            out.enabled = match p.trim() {
                "1" | "Y" | "y" | "true" => Some(true),
                "0" | "N" | "n" | "false" => Some(false),
                _ => None,
            };
        }
    }
    out
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConntrackStats {
    pub total: u64,
    pub offload: u64,
    pub hw: u64,
}

pub fn parse_conntrack(text: &str) -> ConntrackStats {
    let mut total = 0u64;
    let mut sw = 0u64;
    let mut hw = 0u64;
    for line in text.lines() {
        total += 1;
        if line.contains("[HW_OFFLOAD]") {
            hw += 1;
        } else if line.contains("[OFFLOAD]") {
            sw += 1;
        }
    }
    ConntrackStats {
        total,
        offload: sw + hw,
        hw,
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemStats {
    pub total_kb: u64,
    pub used_kb: u64,
    pub avail_kb: u64,
    pub zram_total_kb: u64,
    pub zram_used_kb: u64,
}

pub fn parse_meminfo_swaps(meminfo: Option<&str>, swaps: Option<&str>) -> MemStats {
    let mut tot = 0u64;
    let mut avail = 0u64;
    let mut zt = 0u64;
    let mut zu = 0u64;

    if let Some(m) = meminfo {
        for line in m.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                tot = awk_u64(rest.split_ascii_whitespace().next());
            } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                avail = awk_u64(rest.split_ascii_whitespace().next());
            }
        }
    }
    if let Some(s) = swaps {
        for line in s.lines() {
            let mut it = line.split_ascii_whitespace();
            let Some(f1) = it.next() else { continue };
            let _f2 = it.next();
            let Some(f3) = it.next() else { continue };
            let f4 = it.next();
            if f1.contains("zram") && !f3.is_empty() && f3.bytes().all(|b| b.is_ascii_digit()) {
                zt = zt.saturating_add(f3.parse::<u64>().unwrap_or(0));
                zu = zu.saturating_add(awk_u64(f4));
            }
        }
    }
    MemStats {
        total_kb: tot,
        used_kb: tot.saturating_sub(avail),
        avail_kb: avail,
        zram_total_kb: zt,
        zram_used_kb: zu,
    }
}

pub fn parse_loadavg(text: &str) -> String {
    text.split_ascii_whitespace()
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("0.00")
        .to_string()
}

pub fn parse_uptime(text: &str) -> u64 {
    let Some(first) = text.split_ascii_whitespace().next() else {
        return 0;
    };
    let int_part = first.split('.').next().unwrap_or("");
    if !int_part.is_empty() && int_part.bytes().all(|b| b.is_ascii_digit()) {
        int_part.parse::<u64>().unwrap_or(0)
    } else {
        0
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BridgeStatus {
    pub chip_id: String,
    pub ready: Option<bool>,
    pub link_10g: Option<bool>,
    pub phy_link: Option<bool>,
    pub link_2500basex: Option<bool>,
    pub speed_mbps: Option<u64>,
    pub duplex: Option<String>,
    pub spi_override: bool,
}

fn parse_bit(v: Option<&str>) -> Option<bool> {
    match v {
        Some("1") => Some(true),
        Some("0") => Some(false),
        _ => None,
    }
}

fn parse_link_bits(bits: &[Option<&str>]) -> Option<bool> {
    let mut all_one = true;
    for b in bits {
        match *b {
            Some("1") => {}
            Some("0") => all_one = false,
            _ => return None,
        }
    }
    Some(all_one)
}

pub fn parse_bridge_snapshot(snapshot: &str, chip_id: String, spi: bool) -> BridgeStatus {
    let mut val: HashMap<&str, &str> = HashMap::new();
    for tok in snapshot.split_ascii_whitespace() {
        if let Some((k, v)) = tok.split_once('=') {
            val.insert(k, v);
        }
    }

    let mut ready = parse_bit(val.get("ready").copied());
    let mut cpu = parse_bit(val.get("xmac2_10g_link").copied());
    let mut phy = parse_bit(val.get("xmac3_phy_link").copied());
    let mut mac = None;
    let mut speed = None;
    let mut duplex = None;

    if val.contains_key("cpu_10g_pll_locked") {
        let pll = val.get("cpu_10g_pll_locked").copied();
        let cdr = val.get("cpu_10g_cdr_locked").copied();
        let rj = val.get("rj45_2500basex_pll_locked").copied();
        let inner = val.get("innerport_xmac0_link").copied();
        let xmac = val.get("rj45_xmac3_link").copied();
        cpu = parse_link_bits(&[pll, cdr, inner]);
        if cpu.is_some() {
            ready = Some(true);
        }
        mac = parse_link_bits(&[rj, xmac]);
        phy = parse_bit(val.get("rj45_link").copied());
        if phy == Some(true) {
            if let Some(s) = val.get("rj45_speed_mbps").copied() {
                if is_positive_uint(s) {
                    speed = s.parse::<u64>().ok();
                }
            }
            if let Some(d) = val.get("rj45_duplex").copied() {
                if d == "full" || d == "half" {
                    duplex = Some(d.to_string());
                }
            }
        }
    }

    BridgeStatus {
        chip_id,
        ready,
        link_10g: cpu,
        phy_link: phy,
        link_2500basex: mac,
        speed_mbps: speed,
        duplex,
        spi_override: spi && cpu.is_some(),
    }
}

/// Check for `a` followed by one or more ASCII whitespace chars followed by `b` on any line.
pub fn has_ws_adjacent(text: &str, a: &str, b: &str) -> bool {
    for line in text.lines() {
        let mut search = line;
        while let Some(pos) = search.find(a) {
            let after = &search[pos + a.len()..];
            let trimmed = after.trim_start_matches([' ', '\t']);
            if trimmed.len() < after.len() && trimmed.starts_with(b) {
                return true;
            }
            search = &search[pos + 1..];
        }
    }
    false
}

/// Match `flowtable[[:space:]]+(inet[[:space:]]+fw4[[:space:]]+)?ft([[:space:]]|$)` on any line.
pub fn nft_flowtables_has_ft(text: &str) -> bool {
    for line in text.lines() {
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        for i in 0..toks.len() {
            if toks[i] != "flowtable" {
                continue;
            }
            if i + 1 < toks.len() && toks[i + 1] == "ft" {
                return true;
            }
            if i + 3 < toks.len()
                && toks[i + 1] == "inet"
                && toks[i + 2] == "fw4"
                && toks[i + 3] == "ft"
            {
                return true;
            }
        }
    }
    false
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RadioInv {
    pub band: usize,
    pub dev: String,
    pub link_id: String,
    pub channel: u64,
    pub freq: u64,
    pub width_mhz: Option<u64>,
}

fn is_valid_dev(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

fn is_positive_uint(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && (b'1'..=b'9').contains(&b[0]) && b[1..].iter().all(|c| c.is_ascii_digit())
}

fn is_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

pub fn is_counter(s: &str) -> bool {
    s == "0" || is_positive_uint(s)
}

fn is_js_number(s: &str) -> Option<u64> {
    if !is_counter(s) {
        return None;
    }
    let v = s.parse::<u64>().ok()?;
    if v <= JS_MAX_SAFE_INT { Some(v) } else { None }
}

/// Parse `iw dev` output identically to `radio_inventory`.
pub fn parse_iw_inventory(text: &str) -> [Option<RadioInv>; 2] {
    let mut dev = "";
    let mut ap = false;
    let mut mld = false;
    let mut id = "-";
    let mut count = [0u32; 2];
    let mut record: [Option<RadioInv>; 2] = [None, None];
    let mut line_no = 0usize;

    for line in text.lines() {
        line_no += 1;
        if line_no > 1024 {
            return [None, None];
        }
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        if toks.is_empty() {
            continue;
        }
        if toks[0].starts_with("phy#") {
            dev = "";
            ap = false;
        }
        if toks[0] == "Interface" && toks.len() >= 2 {
            dev = toks[1];
            ap = false;
            mld = false;
            id = "-";
            continue;
        }
        if toks[0] == "type" && toks.len() >= 2 {
            ap = toks[1] == "AP";
            continue;
        }
        if toks[0] == "MLD" && toks.get(1) == Some(&"with") {
            mld = true;
            id = "";
            continue;
        }
        if toks[0] == "-" && toks.get(1) == Some(&"link") {
            mld = true;
            id = if toks.get(2) == Some(&"ID") && toks.get(3).map_or(false, |s| is_digits(s)) {
                toks[3]
            } else {
                ""
            };
            continue;
        }
        if ap && toks[0] == "channel" && toks.len() >= 3 {
            let Some(freq_str) = toks[2].strip_prefix('(') else {
                continue;
            };
            if !is_digits(freq_str) {
                continue;
            }
            let Ok(f) = freq_str.parse::<u64>() else {
                continue;
            };
            let b = if (2400..2500).contains(&f) {
                0
            } else if (4900..5925).contains(&f) {
                1
            } else {
                continue;
            };
            count[b] += 1;
            if !is_valid_dev(dev) || !is_positive_uint(toks[1]) || (mld && id.is_empty()) {
                continue;
            }
            let Ok(ch) = toks[1].parse::<u64>() else {
                continue;
            };
            let width = if toks.get(4) == Some(&"width:")
                && toks
                    .get(5)
                    .map_or(false, |w| matches!(*w, "5" | "10" | "20" | "40" | "80" | "160" | "320"))
                && toks.get(6).map_or(false, |u| u.starts_with("MHz"))
            {
                toks[5].parse::<u64>().ok()
            } else {
                None
            };
            record[b] = Some(RadioInv {
                band: b,
                dev: dev.to_string(),
                link_id: id.to_string(),
                channel: ch,
                freq: f,
                width_mhz: width,
            });
        }
    }

    let mut out: [Option<RadioInv>; 2] = [None, None];
    for b in 0..2 {
        if count[b] == 1 {
            out[b] = record[b].take();
        }
    }
    out
}

/// Parse `hostapd_cli status` identically to `radio_state`.
pub fn parse_hostapd_status(
    text: &str,
    dev: &str,
    id: &str,
    channel: u64,
    freq: u64,
) -> Option<String> {
    let mut state: Option<&str> = None;
    let mut f = "";
    let mut c = "";
    let mut link = "";
    let mut matched = false;
    let mut line_no = 0usize;

    for line in text.lines() {
        line_no += 1;
        if line_no > 512 {
            return None;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k {
            "state" => {
                if matches!(
                    v,
                    "ENABLED"
                        | "DISABLED"
                        | "DFS"
                        | "ACS"
                        | "HT_SCAN"
                        | "COUNTRY_UPDATE"
                        | "UNINITIALIZED"
                        | "NO_IR"
                ) {
                    state = Some(v);
                }
            }
            "freq" => f = v,
            "channel" => c = v,
            "link_id" => link = v,
            _ => {
                if let Some(rest) = k.strip_prefix("bss[") {
                    if let Some(idx) = rest.strip_suffix(']') {
                        if is_digits(idx) && v == dev {
                            matched = true;
                        }
                    }
                }
            }
        }
    }

    let freq_s = freq.to_string();
    let ch_s = channel.to_string();
    let link_ok = if id == "-" {
        matched
    } else {
        !link.is_empty() && link == id
    };
    if f == freq_s && c == ch_s && link_ok {
        state.map(|s| s.to_string())
    } else {
        None
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct StationRates {
    pub authorized: u64,
    pub up_mbps: Option<f64>,
    pub down_mbps: Option<f64>,
}

fn is_decimal_rate(s: &str) -> bool {
    if let Some((a, b)) = s.split_once('.') {
        is_digits(a) && is_digits(b)
    } else {
        is_digits(s)
    }
}

/// Parse `iw dev <dev> station dump` identically to `radio_stations`.
pub fn parse_iw_stations(text: &str, dev: &str) -> Option<StationRates> {
    let mut station = false;
    let mut auth = "";
    let mut rx = 0.0f64;
    let mut tx = 0.0f64;
    let mut n = 0u64;
    let mut up = 0.0f64;
    let mut down = 0.0f64;
    let mut invalid = false;
    let expected_dev = format!("{dev})");
    let mut line_no = 0usize;

    let finish = |station: bool,
                  auth: &str,
                  rx: f64,
                  tx: f64,
                  invalid: &mut bool,
                  n: &mut u64,
                  up: &mut f64,
                  down: &mut f64| {
        if !station {
            return;
        }
        if auth.is_empty() {
            *invalid = true;
        }
        if auth == "yes" {
            *n += 1;
            if rx > *up {
                *up = rx;
            }
            if tx > *down {
                *down = tx;
            }
        }
    };

    for line in text.lines() {
        line_no += 1;
        if line_no > 8192 {
            return None;
        }
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        if toks.is_empty() {
            continue;
        }
        if toks[0] == "Station" {
            finish(station, auth, rx, tx, &mut invalid, &mut n, &mut up, &mut down);
            station = true;
            auth = "";
            rx = 0.0;
            tx = 0.0;
            if toks.get(2) != Some(&"(on") || toks.get(3).map(|s| *s) != Some(expected_dev.as_str())
            {
                invalid = true;
            }
            continue;
        }
        if toks[0] == "authorized:" && toks.get(1).map_or(false, |v| *v == "yes" || *v == "no") {
            auth = toks[1];
        }
        if toks.get(1) == Some(&"bitrate:")
            && toks.get(2).map_or(false, |v| is_decimal_rate(v))
            && toks.get(3) == Some(&"MBit/s")
        {
            if let Ok(v) = toks[2].parse::<f64>() {
                if toks[0] == "rx" {
                    rx = v;
                } else if toks[0] == "tx" {
                    tx = v;
                }
            }
        }
    }
    finish(station, auth, rx, tx, &mut invalid, &mut n, &mut up, &mut down);

    if invalid {
        None
    } else {
        Some(StationRates {
            authorized: n,
            up_mbps: if up > 0.0 { Some(up) } else { None },
            down_mbps: if down > 0.0 { Some(down) } else { None },
        })
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct RadioRow {
    pub band: usize,
    pub channel: u64,
    pub width_mhz: Option<u64>,
    pub ap_state: Option<String>,
    pub mld: bool,
    pub rates: Option<StationRates>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct WifiBandInfo {
    pub en: Option<bool>,
    pub batches: Option<u64>,
    pub hw_free: Option<u64>,
    pub radio: Option<RadioRow>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerGroupStats {
    pub seen: u64,
    pub requested: u64,
    pub hw_free: u64,
    pub hw_delta: Option<u64>,
    pub host_delta: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WifiPeers {
    pub mlo: PeerGroupStats,
    pub mld_single: PeerGroupStats,
    pub ordinary: PeerGroupStats,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct WifiTelemetry {
    pub mode: Option<String>,
    pub woe_enabled: Option<bool>,
    pub stas: Option<u64>,
    pub zcam: Option<u64>,
    pub bands: [WifiBandInfo; 2],
    pub peers: Option<WifiPeers>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum PeerGroup {
    Mlo,
    MldSingle,
    Ordinary,
}

impl PeerGroup {
    fn idx(self) -> usize {
        match self {
            PeerGroup::Mlo => 0,
            PeerGroup::MldSingle => 1,
            PeerGroup::Ordinary => 2,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct PeerKey {
    mac: String,
    wcid: u64,
    band: u8,
    link_id: u64,
    valid_links: u64,
    port: u64,
    group: PeerGroup,
}

fn parse_woe_header(line: &str) -> Option<u64> {
    let rest = line.strip_prefix("polls=")?;
    let (polls_s, def_part) = rest.split_once(" deferred=")?;
    if !is_digits(polls_s) || !is_digits(def_part) {
        return None;
    }
    polls_s.parse::<u64>().ok()
}

fn is_valid_mac_lower(s: &str) -> Option<String> {
    if s.len() != 17 {
        return None;
    }
    let lower = s.to_ascii_lowercase();
    let parts: Vec<&str> = lower.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    for p in parts {
        let b = p.as_bytes();
        if b.len() != 2 || !b[0].is_ascii_hexdigit() || !b[1].is_ascii_hexdigit() {
            return None;
        }
    }
    Some(lower)
}

/// Parse two bracketed `woe_tx` snapshots identically to `wifi_json` in `zte-npu-status`.
pub fn parse_woe_peers(snap1: Option<&str>, snap2: Option<&str>) -> Option<WifiPeers> {
    let (s1, s2) = (snap1?, snap2?);
    // Both snapshots must end with '\n' (reject truncated reads identically to __woe_done__ framing).
    if !s1.ends_with('\n') || !s2.ends_with('\n') {
        return None;
    }

    let mut polls = [0u64; 2];
    let mut records = [[0u64; 3]; 2];
    let mut hw_pass1: HashMap<PeerKey, u64> = HashMap::new();
    let mut host_pass1: HashMap<PeerKey, u64> = HashMap::new();

    let mut clients: HashSet<String> = HashSet::new();
    let mut binding: HashSet<String> = HashSet::new();
    let mut count = [0u64; 3];
    let mut requested = [0u64; 3];
    let mut total = [0u64; 3];
    let mut delta = [0u64; 3];
    let mut software = [0u64; 3];
    let mut changed = [false; 3];

    for (pass, snap) in [s1, s2].into_iter().enumerate() {
        let mut has_header = false;
        let mut rows = 0usize;
        let mut seen_wcid: HashSet<u64> = HashSet::new();
        let mut mac_kind: HashMap<String, PeerGroup> = HashMap::new();

        for line in snap.lines() {
            if line.trim().is_empty() {
                continue;
            }
            if !has_header {
                if let Some(p) = parse_woe_header(line) {
                    polls[pass] = p;
                    has_header = true;
                    continue;
                }
                return None;
            }
            rows += 1;
            if rows > 4096 {
                return None;
            }
            let toks: Vec<&str> = line.split_ascii_whitespace().collect();
            if toks.is_empty() || toks.len() > 48 {
                return None;
            }
            let mac = is_valid_mac_lower(toks[0])?;
            let mut fields: BTreeMap<&str, &str> = BTreeMap::new();
            for &tok in &toks[1..] {
                let mut parts = tok.split('=');
                let k = parts.next()?;
                let v = parts.next()?;
                if parts.next().is_some() || fields.contains_key(k) {
                    return None;
                }
                fields.insert(k, v);
            }

            let wcid = is_js_number(fields.get("wcid").copied()?)?;
            if wcid > 65535 || !seen_wcid.insert(wcid) {
                return None;
            }
            let band = match fields.get("band").copied()? {
                "0" => 0u8,
                "1" => 1u8,
                _ => return None,
            };
            let sta_hw = is_js_number(fields.get("sta_hw").copied()?)?;
            let sta_host = is_js_number(fields.get("sta_host").copied()?)?;
            let peer_mlo = match fields.get("peer_mlo").copied()? {
                "0" => false,
                "1" => true,
                _ => return None,
            };
            let link_valid = match fields.get("link_valid").copied()? {
                "0" => false,
                "1" => true,
                _ => return None,
            };
            let link_id = is_js_number(fields.get("link_id").copied()?)?;
            let valid_links = is_js_number(fields.get("valid_links").copied()?)?;
            let port = is_js_number(fields.get("woe_vport").copied()?)?;

            if (port != 0 && !(16..=46).contains(&port)) || link_id > 15 || valid_links > 65535 {
                return None;
            }

            let group = if link_valid {
                let bit = 1u64 << link_id;
                if (valid_links & bit) == 0 || (!peer_mlo && valid_links != bit) {
                    return None;
                }
                if peer_mlo {
                    PeerGroup::Mlo
                } else {
                    PeerGroup::MldSingle
                }
            } else {
                if valid_links != 0 || peer_mlo {
                    return None;
                }
                PeerGroup::Ordinary
            };

            if let Some(&prev_g) = mac_kind.get(&mac) {
                if prev_g != group {
                    return None;
                }
            } else {
                mac_kind.insert(mac.clone(), group);
            }

            let gi = group.idx();
            records[pass][gi] += 1;
            let key = PeerKey {
                mac: mac.clone(),
                wcid,
                band,
                link_id,
                valid_links,
                port,
                group,
            };

            if pass == 0 {
                hw_pass1.insert(key.clone(), sta_hw);
                host_pass1.insert(key, sta_host);
            } else {
                if clients.insert(mac.clone()) {
                    count[gi] += 1;
                }
                if port != 0 && binding.insert(mac) {
                    requested[gi] += 1;
                }
                total[gi] = total[gi].saturating_add(sta_hw);
                match (hw_pass1.get(&key), host_pass1.get(&key)) {
                    (Some(&prev_hw), Some(&prev_host))
                        if sta_hw >= prev_hw && sta_host >= prev_host =>
                    {
                        delta[gi] = delta[gi].saturating_add(sta_hw - prev_hw);
                        software[gi] = software[gi].saturating_add(sta_host - prev_host);
                    }
                    _ => {
                        changed[gi] = true;
                    }
                }
            }
        }

        if !has_header {
            return None;
        }
    }

    let make_group = |gi: usize| {
        let valid = !changed[gi] && records[0][gi] == records[1][gi] && polls[1] >= polls[0];
        PeerGroupStats {
            seen: count[gi],
            requested: requested[gi],
            hw_free: total[gi],
            hw_delta: if valid { Some(delta[gi]) } else { None },
            host_delta: if valid { Some(software[gi]) } else { None },
        }
    };

    Some(WifiPeers {
        mlo: make_group(0),
        mld_single: make_group(1),
        ordinary: make_group(2),
    })
}

fn parse_stas_zcam(tok: &str) -> Option<(u64, u64)> {
    let rest = tok.strip_prefix("stas=")?;
    let (stas_s, after_paren) = rest.split_once("(zcam=")?;
    let (zcam_s, _) = after_paren.split_once(',')?;
    if !is_digits(stas_s) || !is_digits(zcam_s) {
        return None;
    }
    Some((stas_s.parse().ok()?, zcam_s.parse().ok()?))
}

fn parse_flag(v: &str) -> Option<bool> {
    match v {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

fn parse_counter(v: &str) -> Option<u64> {
    if is_counter(v) {
        v.parse::<u64>().ok()
    } else {
        None
    }
}

/// Assemble complete `wifi` telemetry from pure text inputs.
pub fn parse_wifi_telemetry(
    wifi_first_line: Option<&str>,
    woe_text: Option<&str>,
    qidx_text: Option<&str>,
    radio_rows: [Option<RadioRow>; 2],
    woe_snap1: Option<&str>,
    woe_snap2: Option<&str>,
) -> WifiTelemetry {
    let mut out = WifiTelemetry::default();

    if let Some(line) = wifi_first_line {
        for tok in line.split_ascii_whitespace() {
            if let Some((s, z)) = parse_stas_zcam(tok) {
                out.stas = Some(s);
                out.zcam = Some(z);
            }
            if let Some((k, v)) = tok.split_once('=') {
                if k == "mode"
                    && matches!(
                        v,
                        "idm-direct-d15"
                            | "woe-hw-d16"
                            | "linux-sw-only"
                            | "zfp-woe-mtk"
                            | "zfp-woe-qca"
                            | "zfp-idm-direct"
                    )
                {
                    out.mode = Some(v.to_string());
                } else if k == "woe_enabled" {
                    out.woe_enabled = parse_flag(v);
                }
            }
        }
    }

    for src in [woe_text, qidx_text].into_iter().flatten() {
        for line in src.lines() {
            let mut toks = line.split_ascii_whitespace();
            let Some(first) = toks.next() else { continue };
            let band = match first {
                "woe0:" => 0usize,
                "woe1:" => 1usize,
                _ => continue,
            };
            for tok in toks {
                if let Some((k, v)) = tok.split_once('=') {
                    match k {
                        "en" => out.bands[band].en = parse_flag(v),
                        "batches" => out.bands[band].batches = parse_counter(v),
                        "hw_free" => out.bands[band].hw_free = parse_counter(v),
                        _ => {}
                    }
                }
            }
        }
    }

    let [r0, r1] = radio_rows;
    out.bands[0].radio = r0;
    out.bands[1].radio = r1;
    out.peers = parse_woe_peers(woe_snap1, woe_snap2);
    out
}

/// Validate firewall boolean UCI values (`1|on|true|yes`, `0|off|false|no`).
pub fn parse_fw_bool(raw: &str) -> Option<bool> {
    match raw {
        "1" | "on" | "true" | "yes" => Some(true),
        "0" | "off" | "false" | "no" => Some(false),
        _ => None,
    }
}

/// Validate firewall fullcone mode (`0|1|2`).
pub fn parse_fw_fullcone(raw: &str) -> Option<u64> {
    match raw {
        "0" => Some(0),
        "1" => Some(1),
        "2" => Some(2),
        _ => None,
    }
}

/// Rewrite `net.ipv4.tcp_congestion_control=...` line inside `/etc/sysctl.d/95-g100s-opt.conf`.
pub fn update_sysctl_tcp_cc_conf(existing: &str, cc: &str) -> String {
    let mut matched = false;
    let mut out = String::with_capacity(existing.len() + 64);

    for chunk in existing.split_inclusive('\n') {
        let (line, has_nl) = match chunk.strip_suffix('\n') {
            Some(l) => (l, true),
            None => (chunk, false),
        };
        let trimmed = line.trim_start_matches([' ', '\t']);
        if let Some(rest) = trimmed.strip_prefix("net.ipv4.tcp_congestion_control") {
            if rest.trim_start_matches([' ', '\t']).starts_with('=') {
                matched = true;
                out.push_str("net.ipv4.tcp_congestion_control=");
                out.push_str(cc);
                if has_nl {
                    out.push('\n');
                }
                continue;
            }
        }
        out.push_str(chunk);
    }

    if !matched {
        out.push('\n');
        out.push_str("net.ipv4.tcp_congestion_control=");
        out.push_str(cc);
        out.push('\n');
    }
    out
}
