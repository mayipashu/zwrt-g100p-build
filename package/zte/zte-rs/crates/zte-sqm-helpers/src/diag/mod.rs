// SPDX-License-Identifier: GPL-2.0-only
//! 5-Second Pure-Rust Live Latency & RF Self-Diagnostic Engine (`zte-diag`).
//!
//! Strictly read-only, zero-disruption diagnostic probe returning structured JSON
//! for LuCI「全链路延迟体检」and CLI inspection:
//! - `/usr/sbin/zte-diag run`: runs fresh <=5s probe, caches atomically to `/var/run/zte-diag.json`.
//! - `/usr/sbin/zte-diag status`: returns cached JSON instantly (or `{"ok":true,"has_result":false}`).

pub mod probes;
pub mod verdict;

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::monotonic_ms;

use crate::common::{
    command_exists, has_sysroot, read_text, resolve_path, run_cmd_stdout, run_cmd_timeout,
};
use crate::npu_status::runtime::collect_status as collect_npu_status;
use crate::uci_compat::UciDoc;
use crate::wifi7::engine::Wifi7Context;

use self::probes::probe_ipv4_targets;
use self::verdict::{
    classify_verdict, format_mac_suffix, is_awdl_aligned_channel, parse_conntrack_diag,
    parse_ip_route_default_gw, parse_iw_survey_5g, parse_nft_vip_hits, parse_pppoe_peer_addr,
    parse_proc_route_gateway, DiagClient, DiagNpuSqm, DiagPon, DiagProbes, DiagReport, DiagWifi,
    ProbeResult, VerdictKind,
};

pub const DIAG_CACHE_PATH: &str = "/var/run/zte-diag.json";
const LOWLAT_STATE_PATH: &str = "/var/run/zte-lowlat.json";
const AUTORATE_STATE_PATH: &str = "/var/run/sqm-npu-autorate.state";
const DHCP_LEASES_PATH: &str = "/tmp/dhcp.leases";
const SQM_UCI_PATH: &str = "/etc/config/sqm-npu";

fn now_unix_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_opt_f64(w: &mut JsonWriter, k: &str, v: Option<f64>) {
    w.key(k);
    match v {
        Some(n) if n.is_finite() => {
            let s = format!("{n:.1}");
            w.val_raw(&s);
        }
        _ => w.val_null(),
    }
}

fn write_opt_i64(w: &mut JsonWriter, k: &str, v: Option<i64>) {
    match v {
        Some(n) => w.kv_i64(k, n),
        None => w.kv_null(k),
    }
}

fn write_opt_u64(w: &mut JsonWriter, k: &str, v: Option<u64>) {
    match v {
        Some(n) => w.kv_u64(k, n),
        None => w.kv_null(k),
    }
}

fn write_opt_bool(w: &mut JsonWriter, k: &str, v: Option<bool>) {
    match v {
        Some(b) => w.kv_bool(k, b),
        None => w.kv_null(k),
    }
}

fn write_probe(w: &mut JsonWriter, k: &str, p: &ProbeResult) {
    w.key_obj(k);
    w.kv_opt_str("target", p.target.as_deref());
    write_opt_f64(w, "p50_ms", p.p50_ms);
    write_opt_f64(w, "p95_ms", p.p95_ms);
    write_opt_f64(w, "loss_pct", p.loss_pct);
    w.kv_bool("ok", p.ok);
    w.end_obj();
}

pub fn render_report_json(rep: &DiagReport) -> String {
    let verdict = rep.verdict.unwrap_or(VerdictKind::Optimal);
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    w.kv_bool("ok", rep.ok);
    w.kv_bool("has_result", rep.has_result);
    w.kv_u64("elapsed_ms", rep.elapsed_ms);
    w.kv_u64("timestamp", rep.timestamp);
    w.kv_str("verdict", verdict.as_str());
    w.kv_str("verdict_zh", verdict.title_zh());
    w.kv_str("summary_zh", verdict.summary_zh());

    w.key_arr("suggestions");
    for s in &rep.suggestions {
        w.begin_obj();
        w.kv_str("id", s.id);
        w.kv_str("severity", s.severity);
        w.kv_str("title_zh", &s.title_zh);
        w.kv_str("detail_zh", &s.detail_zh);
        w.kv_str("action", s.action);
        w.end_obj();
    }
    w.end_arr();

    w.key_obj("wifi");
    write_opt_u64(&mut w, "radio5g_channel", rep.wifi.radio5g_channel);
    write_opt_u64(&mut w, "radio5g_width_mhz", rep.wifi.radio5g_width_mhz);
    write_opt_f64(&mut w, "radio5g_busy_pct", rep.wifi.radio5g_busy_pct);
    write_opt_i64(&mut w, "radio5g_noise_dbm", rep.wifi.radio5g_noise_dbm);
    w.kv_bool("awdl_aligned", rep.wifi.awdl_aligned);
    w.kv_bool("mlo_configured", rep.wifi.mlo_configured);
    w.kv_bool("mlo_active", rep.wifi.mlo_active);
    w.kv_u64("mlo_links", rep.wifi.mlo_links as u64);
    w.kv_str("aql_mode", &rep.wifi.aql_mode);
    w.kv_str("aql_effective", &rep.wifi.aql_effective);
    w.key_arr("clients");
    for c in &rep.wifi.clients {
        w.begin_obj();
        w.kv_str("hostname", &c.hostname);
        w.kv_str("ip", &c.ip);
        w.kv_str("mac_suffix", &c.mac_suffix);
        w.kv_str("band", &c.band);
        write_opt_i64(&mut w, "rssi_dbm", c.rssi_dbm);
        write_opt_f64(&mut w, "tx_mbps", c.tx_mbps);
        write_opt_f64(&mut w, "rx_mbps", c.rx_mbps);
        write_opt_f64(&mut w, "pm_rate_per_s", c.pm_rate_per_s);
        write_opt_f64(&mut w, "hw_offload_pct", c.hw_offload_pct);
        w.end_obj();
    }
    w.end_arr();
    w.end_obj();

    w.key_obj("pon");
    write_opt_bool(&mut w, "online", rep.pon.online);
    w.kv_opt_str("mode", rep.pon.mode.as_deref());
    w.kv_opt_str("state", rep.pon.state.as_deref());
    write_opt_f64(&mut w, "rx_dbm", rep.pon.rx_dbm);
    write_opt_f64(&mut w, "tx_dbm", rep.pon.tx_dbm);
    w.end_obj();

    w.key_obj("npu_sqm");
    w.kv_bool("sqm_enabled", rep.npu_sqm.sqm_enabled);
    w.kv_bool("sqm_active", rep.npu_sqm.sqm_active);
    w.kv_bool("autorate_active", rep.npu_sqm.autorate_active);
    w.kv_u64("vip_rules", rep.npu_sqm.vip_rules as u64);
    w.kv_u64("vip_mac_mismatch", rep.npu_sqm.vip_mac_mismatch as u64);
    w.kv_u64("vip_hits", rep.npu_sqm.vip_hits);
    write_opt_u64(&mut w, "fullcone", rep.npu_sqm.fullcone);
    write_opt_bool(&mut w, "fullcone_active", rep.npu_sqm.fullcone_active);
    write_opt_f64(&mut w, "udp_hw_offload_pct", rep.npu_sqm.udp_hw_offload_pct);
    w.end_obj();

    w.key_obj("probes");
    write_probe(&mut w, "pppoe_gw", &rep.probes.pppoe_gw);
    write_probe(&mut w, "dns_ali", &rep.probes.dns_ali);
    write_probe(&mut w, "dns_dnspod", &rep.probes.dns_dnspod);
    write_probe(&mut w, "game_udp", &rep.probes.game_udp);
    w.end_obj();

    w.end_obj();
    w.into_string()
}

fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":\"");
    let pos = json.find(&pat)? + pat.len();
    let rest = &json[pos..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}

fn extract_json_num(json: &str, key: &str) -> Option<f64> {
    let pat = format!("\"{key}\":");
    let pos = json.find(&pat)? + pat.len();
    let rest = json[pos..].trim_start();
    let end = rest
        .find(|c: char| !matches!(c, '0'..='9' | '-' | '+' | '.'))
        .unwrap_or(rest.len());
    rest[..end].parse::<f64>().ok()
}

fn extract_json_bool(json: &str, key: &str) -> Option<bool> {
    let pat = format!("\"{key}\":");
    let pos = json.find(&pat)? + pat.len();
    let rest = json[pos..].trim_start();
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn collect_pon_status(budget_ms: u64) -> DiagPon {
    if budget_ms == 0 || (!command_exists("/usr/sbin/zte-ponctl") && !command_exists("zte-ponctl")) {
        return DiagPon::default();
    }
    let bin = if command_exists("/usr/sbin/zte-ponctl") {
        "/usr/sbin/zte-ponctl"
    } else {
        "zte-ponctl"
    };
    let Some(out) = run_cmd_timeout(bin, &["status", "--json"], budget_ms.min(600)) else {
        return DiagPon::default();
    };
    if !out.trim_start().starts_with('{') {
        return DiagPon::default();
    }
    let state = extract_json_str(&out, "onu_state")
        .or_else(|| extract_json_str(&out, "state"));
    let mode = extract_json_str(&out, "mode")
        .or_else(|| extract_json_str(&out, "pon_mode"));
    let online = extract_json_bool(&out, "online").or_else(|| {
        state.as_deref().map(|s| {
            let up = s.to_ascii_uppercase();
            up == "O5" || up.contains("O5") || up.contains("EPON_LINK_UP") || up == "REGISTERED"
        })
    });
    let rx_dbm = extract_json_num(&out, "rx_power_dbm").or_else(|| extract_json_num(&out, "rx_dbm"));
    let tx_dbm = extract_json_num(&out, "tx_power_dbm").or_else(|| extract_json_num(&out, "tx_dbm"));
    DiagPon {
        online,
        mode,
        state,
        rx_dbm,
        tx_dbm,
    }
}

fn read_pm_changes_map() -> HashMap<String, u64> {
    let mut map = HashMap::new();
    let dbg_root = resolve_path("/sys/kernel/debug/ieee80211");
    let Ok(phys) = fs::read_dir(&dbg_root) else {
        return map;
    };
    for phy in phys.flatten() {
        let Ok(children) = fs::read_dir(phy.path()) else {
            continue;
        };
        for child in children.flatten() {
            let name = child.file_name();
            if !name.to_string_lossy().starts_with("netdev:") {
                continue;
            }
            let stas_dir = child.path().join("stations");
            let Ok(stas) = fs::read_dir(&stas_dir) else {
                continue;
            };
            for sta in stas.flatten() {
                let mac = sta.file_name().to_string_lossy().to_ascii_lowercase();
                if let Ok(s) = fs::read_to_string(sta.path().join("pm_changes")) {
                    if let Ok(v) = s.trim().parse::<u64>() {
                        *map.entry(mac).or_insert(0) += v;
                    }
                }
            }
        }
    }
    map
}

fn find_woe_tx_text() -> Option<String> {
    if let Ok(phys) = fs::read_dir(resolve_path("/sys/kernel/debug/ieee80211")) {
        for phy in phys.flatten() {
            let p = phy.path().join("mt76/woe_tx");
            if let Ok(t) = fs::read_to_string(&p) {
                return Some(t);
            }
        }
    }
    read_text("/sys/kernel/debug/zx279133_wifi/woe_tx")
        .or_else(|| read_text("/sys/kernel/debug/zx279133_wifi"))
}

fn parse_woe_hw_pct_map() -> HashMap<String, f64> {
    let mut map = HashMap::new();
    let Some(text) = find_woe_tx_text() else {
        return map;
    };
    for line in text.lines() {
        let mut mac: Option<String> = None;
        let mut hw: u64 = 0;
        let mut host: u64 = 0;
        for (idx, tok) in line.split_ascii_whitespace().enumerate() {
            if let Some(m) = tok.strip_prefix("mac=") {
                mac = Some(m.to_ascii_lowercase());
            } else if idx == 0 && tok.len() == 17 && tok.bytes().filter(|&b| b == b':').count() == 5
            {
                mac = Some(tok.to_ascii_lowercase());
            } else if let Some(v) = tok.strip_prefix("sta_hw=") {
                hw = v.parse::<u64>().unwrap_or(0);
            } else if let Some(v) = tok.strip_prefix("sta_host=") {
                host = v.parse::<u64>().unwrap_or(0);
            }
        }
        if let Some(m) = mac {
            let tot = hw.saturating_add(host);
            if tot > 0 {
                let pct = ((hw as f64) * 1000.0 / (tot as f64)).round() / 10.0;
                map.insert(m, pct);
            }
        }
    }
    map
}

struct LeaseInfo {
    expiry: u64,
    ip: String,
    hostname: String,
}

fn load_leases_map() -> HashMap<String, LeaseInfo> {
    let mut map: HashMap<String, LeaseInfo> = HashMap::new();
    let Some(text) = read_text(DHCP_LEASES_PATH) else {
        return map;
    };
    let now = now_unix_sec();
    for line in text.lines() {
        let parts: Vec<&str> = line.split_ascii_whitespace().collect();
        if parts.len() >= 4 {
            let expiry = parts[0].parse::<u64>().unwrap_or(0);
            if expiry > 0 && now > 1_700_000_000 && expiry <= now {
                continue;
            }
            let mac = parts[1].to_ascii_lowercase();
            let ip = parts[2].to_string();
            let host = if parts[3] == "*" {
                String::new()
            } else {
                parts[3].to_string()
            };
            let take = map.get(&mac).is_none_or(|old| expiry >= old.expiry);
            if take {
                map.insert(mac, LeaseInfo { expiry, ip, hostname: host });
            }
        }
    }
    map
}

struct RawSta {
    mac: String,
    band: String,
    rssi_dbm: Option<i64>,
    tx_mbps: Option<f64>,
    rx_mbps: Option<f64>,
}

fn collect_iw_ap_ifaces() -> Vec<(String, String)> {
    let Some(out) = run_cmd_stdout("iw", &["dev"]) else {
        return Vec::new();
    };
    let mut res = Vec::new();
    let mut cur_if: Option<String> = None;
    let mut is_ap = false;
    let mut is_mld = false;
    let mut band = String::from("5g");

    let flush = |cur_if: &mut Option<String>,
                 is_ap: &mut bool,
                 is_mld: &mut bool,
                 band: &mut String,
                 res: &mut Vec<(String, String)>| {
        if let Some(ifn) = cur_if.take() {
            if *is_ap {
                let b = if *is_mld {
                    "mlo".to_string()
                } else {
                    band.clone()
                };
                res.push((ifn, b));
            }
        }
        *is_ap = false;
        *is_mld = false;
        *band = "5g".to_string();
    };

    for raw in out.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("Interface ") {
            flush(&mut cur_if, &mut is_ap, &mut is_mld, &mut band, &mut res);
            cur_if = Some(rest.trim().to_string());
        } else if line == "type AP" {
            is_ap = true;
        } else if line.starts_with("link ") && line.ends_with(':') {
            is_mld = true;
        } else if let Some(rest) = line.strip_prefix("channel ") {
            if let Some(ch) = rest.split_ascii_whitespace().next().and_then(|s| s.parse::<u32>().ok())
            {
                if ch <= 14 {
                    band = "2.4g".to_string();
                } else {
                    band = "5g".to_string();
                }
            }
        }
    }
    flush(&mut cur_if, &mut is_ap, &mut is_mld, &mut band, &mut res);
    res
}

fn collect_raw_stations(ap_ifaces: &[(String, String)]) -> Vec<RawSta> {
    let mut out = Vec::new();
    for (ifname, iface_band) in ap_ifaces {
        let Some(dump) = run_cmd_stdout("iw", &["dev", ifname, "station", "dump"]) else {
            continue;
        };
        let mut cur: Option<RawSta> = None;
        for raw in dump.lines() {
            let line = raw.trim();
            if let Some(rest) = line.strip_prefix("Station ") {
                if let Some(s) = cur.take() {
                    out.push(s);
                }
                if let Some(mac) = rest.split_ascii_whitespace().next() {
                    cur = Some(RawSta {
                        mac: mac.to_ascii_lowercase(),
                        band: iface_band.clone(),
                        rssi_dbm: None,
                        tx_mbps: None,
                        rx_mbps: None,
                    });
                }
                continue;
            }
            let Some(st) = cur.as_mut() else { continue };
            if let Some(rest) = line.strip_prefix("signal:") {
                st.rssi_dbm = rest
                    .split_ascii_whitespace()
                    .next()
                    .and_then(|s| s.parse::<i64>().ok());
            } else if let Some(rest) = line.strip_prefix("tx bitrate:") {
                st.tx_mbps = rest
                    .split_ascii_whitespace()
                    .next()
                    .and_then(|s| s.parse::<f64>().ok());
            } else if let Some(rest) = line.strip_prefix("rx bitrate:") {
                st.rx_mbps = rest
                    .split_ascii_whitespace()
                    .next()
                    .and_then(|s| s.parse::<f64>().ok());
            }
        }
        if let Some(s) = cur.take() {
            out.push(s);
        }
    }
    out
}

fn detect_pppoe_gateway() -> Option<String> {
    if let Some(route) = read_text("/proc/net/route") {
        if let Some(gw) = parse_proc_route_gateway(&route) {
            return Some(gw);
        }
    }
    if command_exists("ip") {
        if let Some(out) = run_cmd_timeout("ip", &["-4", "addr", "show", "dev", "pppoe-wan"], 400) {
            if let Some(peer) = parse_pppoe_peer_addr(&out) {
                return Some(peer);
            }
        }
        if let Some(out) = run_cmd_timeout("ip", &["-4", "route", "show", "default"], 400) {
            if let Some(gw) = parse_ip_route_default_gw(&out) {
                return Some(gw);
            }
        }
    }
    None
}

fn analyze_sqm_vip(
    leases: &HashMap<String, LeaseInfo>,
    active_sta_macs: &[String],
) -> (bool, bool, u32, u32, Vec<String>) {
    let mut sqm_enabled = false;
    let mut vip_rules = 0u32;
    let mut vip_mismatch = 0u32;
    let mut vip_ips = Vec::new();

    if let Some(raw) = read_text(SQM_UCI_PATH) {
        if let Ok(doc) = UciDoc::parse_strict(&raw) {
            if let Some(wan) = doc.section_by_name("wan") {
                sqm_enabled = matches!(wan.get_option("enabled"), Some("1" | "true" | "yes"));
            }
            for sec in doc.sections_by_type("mac_policy") {
                if matches!(sec.get_option("enabled"), Some("0" | "false" | "no")) {
                    continue;
                }
                let mode = sec.get_option("mode").unwrap_or("");
                if !mode.eq_ignore_ascii_case("vip") && !mode.eq_ignore_ascii_case("priority") {
                    continue;
                }
                vip_rules += 1;
                let host_opt = sec.get_option("hostname").unwrap_or("").trim();
                let mac_opt = sec.get_option("mac").unwrap_or("").trim().to_ascii_lowercase();

                let mut matched_mac: Option<String> = None;
                if !host_opt.is_empty() {
                    let mut best: Option<(&String, &LeaseInfo)> = None;
                    for (m, l) in leases {
                        if !l.hostname.is_empty()
                            && (l.hostname.eq_ignore_ascii_case(host_opt)
                                || (l.hostname.len() > host_opt.len()
                                    && l.hostname[..host_opt.len()].eq_ignore_ascii_case(host_opt)))
                        {
                            if best.is_none_or(|(_, b)| l.expiry >= b.expiry) {
                                best = Some((m, l));
                            }
                        }
                    }
                    if let Some((m, l)) = best {
                        matched_mac = Some(m.clone());
                        vip_ips.push(l.ip.clone());
                    }
                }
                if matched_mac.is_none() && !mac_opt.is_empty() {
                    if let Some(l) = leases.get(&mac_opt) {
                        matched_mac = Some(mac_opt.clone());
                        vip_ips.push(l.ip.clone());
                    } else if active_sta_macs.iter().any(|m| m == &mac_opt) {
                        matched_mac = Some(mac_opt.clone());
                    }
                }
                if matched_mac.is_none() {
                    vip_mismatch += 1;
                }
            }
        }
    }

    let autorate_active = read_text(AUTORATE_STATE_PATH)
        .map(|s| s.contains("running=1") || s.contains("state=running") || !s.trim().is_empty())
        .unwrap_or(false);

    (sqm_enabled, autorate_active, vip_rules, vip_mismatch, vip_ips)
}

fn write_cache_atomic(json: &str) {
    let path = resolve_path(DIAG_CACHE_PATH);
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = path.with_extension("tmp");
    if let Ok(mut f) = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)
    {
        if f.write_all(json.as_bytes()).is_ok() && f.write_all(b"\n").is_ok() {
            let _ = f.set_permissions(fs::Permissions::from_mode(0o644));
            drop(f);
            let _ = fs::rename(&tmp, &path);
        }
    }
}

pub fn run_diag_fresh() -> DiagReport {
    let t0 = monotonic_ms();
    let deadline_ms = t0.saturating_add(4800);
    let rem_ms = || deadline_ms.saturating_sub(monotonic_ms());

    // 1. First pm_changes snapshot BEFORE the ~1.2s ICMP probe window (overlapping I/O).
    let pm_before = read_pm_changes_map();
    let pm_t0 = monotonic_ms();

    // 2. Collect in-process NPU, MLO, Lowlat, PON, Leases, RF, and Conntrack data.
    let npu = collect_npu_status();
    let mut w7 = Wifi7Context::new();
    w7.prepare();
    let leases = load_leases_map();
    let ap_ifaces = collect_iw_ap_ifaces();
    let raw_stas = collect_raw_stations(&ap_ifaces);
    let active_sta_macs: Vec<String> = raw_stas.iter().map(|s| s.mac.clone()).collect();
    let (sqm_enabled, autorate_active, vip_rules, vip_mac_mismatch, vip_ips) =
        analyze_sqm_vip(&leases, &active_sta_macs);

    let ct_text = read_text("/proc/net/nf_conntrack").unwrap_or_default();
    let (udp_hw_offload_pct, game_udp_ip) = parse_conntrack_diag(&ct_text, &vip_ips);

    let vip_hits = if command_exists("nft") && rem_ms() > 100 {
        run_cmd_timeout(
            "nft",
            &["list", "chain", "inet", "zte_sqm", "classify"],
            rem_ms().min(500),
        )
        .map(|s| parse_nft_vip_hits(&s))
        .unwrap_or(0)
    } else {
        0
    };

    let (radio5g_channel, radio5g_width_mhz) = npu
        .wifi
        .bands
        .iter()
        .filter_map(|b| b.radio.as_ref())
        .find(|r| r.channel >= 36)
        .map(|r| (Some(r.channel), r.width_mhz))
        .unwrap_or((None, None));

    let (radio5g_busy_pct, radio5g_noise_dbm) = if rem_ms() > 100 {
        ap_ifaces
            .iter()
            .find(|(_, b)| b == "5g" || b == "mlo")
            .and_then(|(ifn, _)| {
                run_cmd_timeout("iw", &["dev", ifn, "survey", "dump"], rem_ms().min(500))
            })
            .map(|s| parse_iw_survey_5g(&s))
            .unwrap_or((None, None))
    } else {
        (None, None)
    };

    let lowlat_json = read_text(LOWLAT_STATE_PATH).unwrap_or_default();
    let aql_mode = extract_json_str(&lowlat_json, "aql_mode").unwrap_or_else(|| "auto".into());
    let aql_effective =
        extract_json_str(&lowlat_json, "aql_effective").unwrap_or_else(|| "throughput".into());

    let pon = collect_pon_status(rem_ms());

    // 3. Run parallel native ICMP probes (~1.2s total, skipped under ZTE_SYSROOT offline fixtures).
    let gw_ip = detect_pppoe_gateway();
    let probes = if has_sysroot() {
        DiagProbes::default()
    } else {
        let targets = [
            gw_ip,
            Some("223.5.5.5".to_string()),
            Some("119.29.29.29".to_string()),
            game_udp_ip,
        ];
        let mut results = probe_ipv4_targets(&targets);
        let p_game = results.pop().unwrap_or_default();
        let p_dnspod = results.pop().unwrap_or_default();
        let p_ali = results.pop().unwrap_or_default();
        let p_gw = results.pop().unwrap_or_default();
        DiagProbes {
            pppoe_gw: p_gw,
            dns_ali: p_ali,
            dns_dnspod: p_dnspod,
            game_udp: p_game,
        }
    };

    // 4. Second pm_changes snapshot AFTER probes -> compute exact pm_rate_per_s.
    let pm_after = read_pm_changes_map();
    let pm_dt_s = ((monotonic_ms().saturating_sub(pm_t0)).max(1) as f64) / 1000.0;
    let hw_pct_map = parse_woe_hw_pct_map();

    let clients: Vec<DiagClient> = raw_stas
        .into_iter()
        .map(|s| {
            let (host, ip) = leases
                .get(&s.mac)
                .map(|l| (l.hostname.clone(), l.ip.clone()))
                .unwrap_or_default();
            let pm_rate = match (pm_before.get(&s.mac), pm_after.get(&s.mac)) {
                (Some(b), Some(a)) if pm_dt_s >= 0.2 => {
                    let delta = a.saturating_sub(*b) as f64;
                    Some(((delta / pm_dt_s) * 10.0).round() / 10.0)
                }
                _ => None,
            };
            DiagClient {
                hostname: if host.is_empty() {
                    format!("STA-{}", format_mac_suffix(&s.mac))
                } else {
                    host
                },
                ip,
                mac_suffix: format_mac_suffix(&s.mac),
                band: s.band,
                rssi_dbm: s.rssi_dbm,
                tx_mbps: s.tx_mbps,
                rx_mbps: s.rx_mbps,
                pm_rate_per_s: pm_rate,
                hw_offload_pct: hw_pct_map.get(&s.mac).copied(),
            }
        })
        .collect();

    let mut report = DiagReport {
        ok: true,
        has_result: true,
        elapsed_ms: monotonic_ms().saturating_sub(t0),
        timestamp: now_unix_sec(),
        verdict: None,
        suggestions: Vec::new(),
        wifi: DiagWifi {
            radio5g_channel,
            radio5g_width_mhz,
            radio5g_busy_pct,
            radio5g_noise_dbm,
            awdl_aligned: is_awdl_aligned_channel(radio5g_channel),
            mlo_configured: w7.state.configured,
            mlo_active: w7.state.active,
            mlo_links: w7.state.links,
            aql_mode,
            aql_effective,
            clients,
        },
        pon,
        npu_sqm: DiagNpuSqm {
            sqm_enabled,
            sqm_active: sqm_enabled && npu.eth.qos_enabled,
            autorate_active,
            vip_rules,
            vip_mac_mismatch,
            vip_hits,
            fullcone: if npu.fw_valid { Some(npu.fw_fc) } else { None },
            fullcone_active: npu.fullcone_active,
            udp_hw_offload_pct,
        },
        probes,
    };

    let (v, sugs) = classify_verdict(&report);
    report.verdict = Some(v);
    report.suggestions = sugs;
    report.elapsed_ms = monotonic_ms().saturating_sub(t0);
    report
}

fn cmd_status() -> i32 {
    let cache = resolve_path(DIAG_CACHE_PATH);
    if Path::new(&cache).is_file() {
        if let Ok(raw) = fs::read_to_string(&cache) {
            let trimmed = raw.trim();
            if trimmed.starts_with('{') && trimmed.ends_with('}') {
                println!("{trimmed}");
                return 0;
            }
        }
    }
    println!("{{\"ok\":true,\"has_result\":false}}");
    0
}

pub fn run(cli_args: &[String]) -> i32 {
    let cmd = cli_args.first().map(|s| s.as_str()).unwrap_or("status");
    match cmd {
        "status" => cmd_status(),
        "run" => {
            let rep = run_diag_fresh();
            let json = render_report_json(&rep);
            write_cache_atomic(&json);
            println!("{json}");
            0
        }
        "-h" | "--help" => {
            println!("Usage: zte-diag <run|status>");
            0
        }
        other => {
            eprintln!("zte-diag: unknown subcommand: {other}");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_report_json_emits_full_contract_including_pon_and_suggestions() {
        let mut rep = DiagReport {
            ok: true,
            has_result: true,
            elapsed_ms: 4120,
            timestamp: 1765899000,
            verdict: None,
            suggestions: Vec::new(),
            wifi: DiagWifi {
                radio5g_channel: Some(149),
                radio5g_width_mhz: Some(80),
                radio5g_busy_pct: Some(5.2),
                radio5g_noise_dbm: Some(-91),
                awdl_aligned: true,
                mlo_configured: true,
                mlo_active: true,
                mlo_links: 2,
                aql_mode: "auto".to_string(),
                aql_effective: "gaming".to_string(),
                clients: vec![DiagClient {
                    hostname: "iPad".to_string(),
                    ip: "192.168.1.139".to_string(),
                    mac_suffix: "..:ff:ae".to_string(),
                    band: "5g".to_string(),
                    rssi_dbm: Some(-52),
                    tx_mbps: Some(1201.0),
                    rx_mbps: Some(1201.0),
                    pm_rate_per_s: Some(0.2),
                    hw_offload_pct: Some(98.5),
                }],
            },
            pon: DiagPon {
                online: Some(true),
                mode: Some("XGSPON".to_string()),
                state: Some("O5".to_string()),
                rx_dbm: Some(-18.4),
                tx_dbm: Some(2.1),
            },
            npu_sqm: DiagNpuSqm {
                sqm_enabled: true,
                sqm_active: true,
                autorate_active: true,
                vip_rules: 1,
                vip_mac_mismatch: 0,
                vip_hits: 42,
                fullcone: Some(2),
                fullcone_active: Some(true),
                udp_hw_offload_pct: Some(96.4),
            },
            probes: DiagProbes {
                pppoe_gw: ProbeResult {
                    target: Some("100.64.0.1".to_string()),
                    p50_ms: Some(1.8),
                    p95_ms: Some(2.3),
                    loss_pct: Some(0.0),
                    ok: true,
                },
                dns_ali: ProbeResult {
                    target: Some("223.5.5.5".to_string()),
                    p50_ms: Some(9.2),
                    p95_ms: Some(11.4),
                    loss_pct: Some(0.0),
                    ok: true,
                },
                dns_dnspod: ProbeResult {
                    target: Some("119.29.29.29".to_string()),
                    p50_ms: Some(10.1),
                    p95_ms: Some(12.0),
                    loss_pct: Some(0.0),
                    ok: true,
                },
                game_udp: ProbeResult::default(),
            },
        };
        let (v, sugs) = classify_verdict(&rep);
        rep.verdict = Some(v);
        rep.suggestions = sugs;

        let json = render_report_json(&rep);
        for tok in [
            "\"ok\":true",
            "\"has_result\":true",
            "\"verdict\":\"optimal\"",
            "\"pon\":{\"online\":true,\"mode\":\"XGSPON\",\"state\":\"O5\",\"rx_dbm\":-18.4,\"tx_dbm\":2.1}",
            "\"awdl_aligned\":true",
            "\"aql_mode\":\"auto\"",
            "\"aql_effective\":\"gaming\"",
            "\"mac_suffix\":\"..:ff:ae\"",
            "\"fullcone\":2",
            "\"pppoe_gw\":{\"target\":\"100.64.0.1\"",
        ] {
            assert!(json.contains(tok), "missing token {tok} in {json}");
        }
    }
}
