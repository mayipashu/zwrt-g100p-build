// SPDX-License-Identifier: GPL-2.0-only
//! Configurable `/sys/kernel/debug` & `/proc/net/netstat` live counter sampler
//! and deterministic delta anomaly detector (`TCPOFOQueue`, ZCAM, PPU, WOE, Optical, cgroup, WAN).

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{monotonic_ms, realtime_sec};

use crate::ring::{parse_json, EventKind, FlightEvent, Severity};

pub const DEFAULT_BASELINE_PATH: &str = "/run/zwrt/flight-baseline.json";

/// Configurable filesystem paths for live sampling and unit-test fixtures.
#[derive(Clone, Debug)]
pub struct SamplerPaths {
    pub netstat_path: PathBuf,
    pub flows_debug_path: PathBuf,
    pub wifi_debug_path: PathBuf,
    pub woe_debug_path: PathBuf,
    pub pon_debug_path: PathBuf,
    pub tm_debug_path: PathBuf,
    pub cgroup_mem_events_path: PathBuf,
    pub net_state_path: PathBuf,
    pub tx_state_path: PathBuf,
}

impl Default for SamplerPaths {
    fn default() -> Self {
        Self::from_roots(
            Path::new("/sys/kernel/debug"),
            Path::new("/proc/net/netstat"),
            Path::new("/sys/fs/cgroup"),
            Path::new("/run/zwrt"),
        )
    }
}

impl SamplerPaths {
    pub fn from_roots(
        debugfs_root: &Path,
        netstat_path: &Path,
        cgroup_root: &Path,
        run_root: &Path,
    ) -> Self {
        Self {
            netstat_path: netstat_path.to_path_buf(),
            flows_debug_path: debugfs_root.join("zx279133-flows-19000000.ethernet"),
            wifi_debug_path: debugfs_root.join("zx279133_wifi"),
            woe_debug_path: debugfs_root.join("zx279133_woe"),
            pon_debug_path: debugfs_root.join("zx279133_pon/status"),
            tm_debug_path: debugfs_root.join("zx279133-tm"),
            cgroup_mem_events_path: cgroup_root.join("apps-optional/memory.events"),
            net_state_path: run_root.join("net-state.json"),
            tx_state_path: run_root.join("tx/tx_state.toml"),
        }
    }
}

/// Parsed Linux `/proc/net/netstat` `TcpExt:` metrics.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetstatTcpExt {
    pub tcp_ofo_queue: u64,
    pub tcp_ofo_drop: u64,
    pub tcp_ofo_merge: u64,
    pub tcp_timeouts: u64,
    pub tcp_lost_retransmit: u64,
}

/// Parse paired `TcpExt:` header/value lines from `/proc/net/netstat`.
pub fn parse_proc_netstat(text: &str) -> NetstatTcpExt {
    let mut out = NetstatTcpExt::default();
    let lines: Vec<&str> = text.lines().collect();
    let mut i = 0;
    while i + 1 < lines.len() {
        let hdr = lines[i].trim();
        let val = lines[i + 1].trim();
        if hdr.starts_with("TcpExt:") && val.starts_with("TcpExt:") {
            let keys: Vec<&str> = hdr.split_ascii_whitespace().skip(1).collect();
            let vals: Vec<&str> = val.split_ascii_whitespace().skip(1).collect();
            for (k, v) in keys.iter().zip(vals.iter()) {
                let n = v.parse::<u64>().unwrap_or(0);
                match *k {
                    "TCPOFOQueue" => out.tcp_ofo_queue = n,
                    "TCPOFODrop" => out.tcp_ofo_drop = n,
                    "TCPOFOMerge" => out.tcp_ofo_merge = n,
                    "TCPTimeouts" => out.tcp_timeouts = n,
                    "TCPLostRetransmit" => out.tcp_lost_retransmit = n,
                    _ => {}
                }
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    out
}

/// Live counter snapshot collected from kernel debugfs, procfs, cgroups, and runtime JSON.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TelemetrySample {
    pub ts_sec: u64,
    pub uptime_ms: u64,
    pub tcp_ofo_queue: u64,
    pub tcp_ofo_drop: u64,
    pub tcp_ofo_merge: u64,
    pub tcp_timeouts: u64,
    pub zcam_used: u64,
    pub flow_pending: u64,
    pub flow_errors: u64,
    pub ppu_red_drops: u64,
    pub ppu_omci_drops: u64,
    pub pon_rx_ring_drops: u64,
    pub woe_enabled: Option<bool>,
    pub woe_stray: u64,
    pub mld_punt_tx: u64,
    pub mld_dropped: u64,
    pub mld_ps_errors: u64,
    pub optical_rx_dbm_x100: Option<i32>,
    pub optical_tx_dbm_x100: Option<i32>,
    pub cgroup_high: u64,
    pub cgroup_max: u64,
    pub cgroup_oom: u64,
    pub cgroup_oom_kill: u64,
    pub active_wan: String,
    pub wan_failover_count: u64,
    pub wan_loss_pct: u32,
    pub tx_status: String,
    pub tx_id: String,
    pub suspect_flood_ip: Option<String>,
}

impl TelemetrySample {
    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.kv_u64("ts_sec", self.ts_sec);
        w.kv_u64("uptime_ms", self.uptime_ms);
        w.kv_u64("tcp_ofo_queue", self.tcp_ofo_queue);
        w.kv_u64("tcp_ofo_drop", self.tcp_ofo_drop);
        w.kv_u64("tcp_ofo_merge", self.tcp_ofo_merge);
        w.kv_u64("tcp_timeouts", self.tcp_timeouts);
        w.kv_u64("zcam_used", self.zcam_used);
        w.kv_u64("flow_pending", self.flow_pending);
        w.kv_u64("flow_errors", self.flow_errors);
        w.kv_u64("ppu_red_drops", self.ppu_red_drops);
        w.kv_u64("ppu_omci_drops", self.ppu_omci_drops);
        w.kv_u64("pon_rx_ring_drops", self.pon_rx_ring_drops);
        match self.woe_enabled {
            Some(b) => w.kv_bool("woe_enabled", b),
            None => w.kv_null("woe_enabled"),
        }
        w.kv_u64("woe_stray", self.woe_stray);
        w.kv_u64("mld_punt_tx", self.mld_punt_tx);
        w.kv_u64("mld_dropped", self.mld_dropped);
        w.kv_u64("mld_ps_errors", self.mld_ps_errors);
        match self.optical_rx_dbm_x100 {
            Some(v) => w.kv_i64("optical_rx_dbm_x100", v as i64),
            None => w.kv_null("optical_rx_dbm_x100"),
        }
        match self.optical_tx_dbm_x100 {
            Some(v) => w.kv_i64("optical_tx_dbm_x100", v as i64),
            None => w.kv_null("optical_tx_dbm_x100"),
        }
        w.kv_u64("cgroup_high", self.cgroup_high);
        w.kv_u64("cgroup_max", self.cgroup_max);
        w.kv_u64("cgroup_oom", self.cgroup_oom);
        w.kv_u64("cgroup_oom_kill", self.cgroup_oom_kill);
        w.kv_str("active_wan", &self.active_wan);
        w.kv_u64("wan_failover_count", self.wan_failover_count);
        w.kv_u64("wan_loss_pct", self.wan_loss_pct as u64);
        w.kv_str("tx_status", &self.tx_status);
        w.kv_str("tx_id", &self.tx_id);
        w.kv_opt_str("suspect_flood_ip", self.suspect_flood_ip.as_deref());
        w.end_obj();
        w.into_string()
    }

    pub fn from_json(src: &str) -> Result<Self, String> {
        let val = parse_json(src)?;
        let obj = val
            .as_obj()
            .ok_or_else(|| "baseline sample must be JSON object".to_string())?;
        Ok(Self {
            ts_sec: obj.get("ts_sec").and_then(|v| v.as_u64()).unwrap_or(0),
            uptime_ms: obj.get("uptime_ms").and_then(|v| v.as_u64()).unwrap_or(0),
            tcp_ofo_queue: obj.get("tcp_ofo_queue").and_then(|v| v.as_u64()).unwrap_or(0),
            tcp_ofo_drop: obj.get("tcp_ofo_drop").and_then(|v| v.as_u64()).unwrap_or(0),
            tcp_ofo_merge: obj.get("tcp_ofo_merge").and_then(|v| v.as_u64()).unwrap_or(0),
            tcp_timeouts: obj.get("tcp_timeouts").and_then(|v| v.as_u64()).unwrap_or(0),
            zcam_used: obj.get("zcam_used").and_then(|v| v.as_u64()).unwrap_or(0),
            flow_pending: obj.get("flow_pending").and_then(|v| v.as_u64()).unwrap_or(0),
            flow_errors: obj.get("flow_errors").and_then(|v| v.as_u64()).unwrap_or(0),
            ppu_red_drops: obj.get("ppu_red_drops").and_then(|v| v.as_u64()).unwrap_or(0),
            ppu_omci_drops: obj.get("ppu_omci_drops").and_then(|v| v.as_u64()).unwrap_or(0),
            pon_rx_ring_drops: obj
                .get("pon_rx_ring_drops")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            woe_enabled: obj.get("woe_enabled").and_then(|v| v.as_bool()),
            woe_stray: obj.get("woe_stray").and_then(|v| v.as_u64()).unwrap_or(0),
            mld_punt_tx: obj.get("mld_punt_tx").and_then(|v| v.as_u64()).unwrap_or(0),
            mld_dropped: obj.get("mld_dropped").and_then(|v| v.as_u64()).unwrap_or(0),
            mld_ps_errors: obj.get("mld_ps_errors").and_then(|v| v.as_u64()).unwrap_or(0),
            optical_rx_dbm_x100: obj
                .get("optical_rx_dbm_x100")
                .and_then(|v| v.as_i64())
                .map(|n| n as i32),
            optical_tx_dbm_x100: obj
                .get("optical_tx_dbm_x100")
                .and_then(|v| v.as_i64())
                .map(|n| n as i32),
            cgroup_high: obj.get("cgroup_high").and_then(|v| v.as_u64()).unwrap_or(0),
            cgroup_max: obj.get("cgroup_max").and_then(|v| v.as_u64()).unwrap_or(0),
            cgroup_oom: obj.get("cgroup_oom").and_then(|v| v.as_u64()).unwrap_or(0),
            cgroup_oom_kill: obj
                .get("cgroup_oom_kill")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            active_wan: obj
                .get("active_wan")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            wan_failover_count: obj
                .get("wan_failover_count")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            wan_loss_pct: obj
                .get("wan_loss_pct")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as u32,
            tx_status: obj
                .get("tx_status")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            tx_id: obj
                .get("tx_id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            suspect_flood_ip: obj
                .get("suspect_flood_ip")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
        })
    }

    pub fn load_baseline(path: &Path) -> Option<Self> {
        let text = fs::read_to_string(path).ok()?;
        Self::from_json(&text).ok()
    }

    pub fn save_baseline(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed to create '{}': {e}", parent.display()))?;
            }
        }
        let mut f = fs::File::create(path)
            .map_err(|e| format!("failed to write baseline '{}': {e}", path.display()))?;
        f.write_all(self.to_json().as_bytes())
            .map_err(|e| format!("failed to write baseline '{}': {e}", path.display()))?;
        Ok(())
    }
}

fn parse_u64_prefix(s: &str) -> u64 {
    let trimmed = s.trim_start();
    if let Some(hex) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
        let end = hex
            .bytes()
            .take_while(|b| b.is_ascii_hexdigit())
            .count();
        return u64::from_str_radix(&hex[..end], 16).unwrap_or(0);
    }
    let end = trimmed.bytes().take_while(|b| b.is_ascii_digit()).count();
    trimmed[..end].parse::<u64>().unwrap_or(0)
}

fn parse_dbm_x100(s: &str) -> Option<i32> {
    let trimmed = s.trim();
    let v: f64 = trimmed.parse().ok()?;
    if v.is_finite() {
        Some((v * 100.0).round() as i32)
    } else {
        None
    }
}

fn extract_paren_kv(line: &str, key: &str) -> Option<u64> {
    let pat = format!("{key}=");
    let pos = line.find(&pat)?;
    Some(parse_u64_prefix(&line[pos + pat.len()..]))
}

/// Sample live counters from configured debugfs, procfs, cgroup, and runtime JSON paths.
pub fn sample_counters(paths: &SamplerPaths) -> TelemetrySample {
    let mut s = TelemetrySample {
        ts_sec: realtime_sec(),
        uptime_ms: monotonic_ms(),
        ..TelemetrySample::default()
    };

    // 1. /proc/net/netstat -> TCPOFOQueue / TCPOFODrop / TCPTimeouts
    if let Ok(txt) = fs::read_to_string(&paths.netstat_path) {
        let ns = parse_proc_netstat(&txt);
        s.tcp_ofo_queue = ns.tcp_ofo_queue;
        s.tcp_ofo_drop = ns.tcp_ofo_drop;
        s.tcp_ofo_merge = ns.tcp_ofo_merge;
        s.tcp_timeouts = ns.tcp_timeouts;
    }

    // 2. /sys/kernel/debug/zx279133-flows-19000000.ethernet
    if let Ok(txt) = fs::read_to_string(&paths.flows_debug_path) {
        for line in txt.lines() {
            let toks: Vec<&str> = line.split_ascii_whitespace().collect();
            if toks.first() == Some(&"host_sync") {
                for i in 1..toks.len().saturating_sub(1) {
                    match toks[i] {
                        "pending" => s.flow_pending = parse_u64_prefix(toks[i + 1]),
                        "error" => s.flow_errors = parse_u64_prefix(toks[i + 1]),
                        "zcam_used" => s.zcam_used = parse_u64_prefix(toks[i + 1]),
                        _ => {}
                    }
                }
            }
            for tok in toks {
                if let Some((k, v)) = tok.split_once('=') {
                    if k == "flood_ip" || k == "suspect_ip" {
                        s.suspect_flood_ip = Some(v.to_string());
                    }
                }
            }
        }
    }

    // 3. /sys/kernel/debug/zx279133_wifi & zx279133_woe
    if let Ok(txt) = fs::read_to_string(&paths.wifi_debug_path) {
        for line in txt.lines() {
            for tok in line.split_ascii_whitespace() {
                if let Some((k, v)) = tok.split_once('=') {
                    match k {
                        "woe_enabled" => s.woe_enabled = Some(v == "1"),
                        "punt_tx" => s.mld_punt_tx = s.mld_punt_tx.saturating_add(parse_u64_prefix(v)),
                        "dropped" => s.mld_dropped = s.mld_dropped.saturating_add(parse_u64_prefix(v)),
                        "ps_errors" => {
                            s.mld_ps_errors = s.mld_ps_errors.saturating_add(parse_u64_prefix(v))
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    if let Ok(txt) = fs::read_to_string(&paths.woe_debug_path) {
        for line in txt.lines() {
            for tok in line.split_ascii_whitespace() {
                if let Some((k, v)) = tok.split_once('=') {
                    if k == "stray" {
                        s.woe_stray = parse_u64_prefix(v);
                    }
                }
            }
        }
    }

    // 4. /sys/kernel/debug/zx279133_pon/status
    if let Ok(txt) = fs::read_to_string(&paths.pon_debug_path) {
        for line in txt.lines() {
            for tok in line.split_ascii_whitespace() {
                if let Some((k, v)) = tok.split_once('=') {
                    match k {
                        "rx_ring_drops" => s.pon_rx_ring_drops = parse_u64_prefix(v),
                        "rx_power_dbm" => s.optical_rx_dbm_x100 = parse_dbm_x100(v),
                        "tx_power_dbm" => s.optical_tx_dbm_x100 = parse_dbm_x100(v),
                        _ => {}
                    }
                }
            }
        }
    }

    // 5. /sys/kernel/debug/zx279133-tm (PPU RED / SMCT drops)
    if let Ok(txt) = fs::read_to_string(&paths.tm_debug_path) {
        for line in txt.lines() {
            if let Some(d) = extract_paren_kv(line, "omci_drop") {
                s.ppu_omci_drops = s.ppu_omci_drops.saturating_add(d);
            }
            if line.starts_with("red ") {
                if let Some(dn) = extract_paren_kv(line, "dn") {
                    s.ppu_red_drops = s.ppu_red_drops.saturating_add(dn);
                }
                if let Some(up) = extract_paren_kv(line, "up") {
                    s.ppu_red_drops = s.ppu_red_drops.saturating_add(up);
                }
            }
            if let Some(t) = extract_paren_kv(line, "ppu_trap") {
                s.ppu_red_drops = s.ppu_red_drops.saturating_add(t);
            }
        }
    }

    // 6. cgroup v2 memory.events
    if let Ok(txt) = fs::read_to_string(&paths.cgroup_mem_events_path) {
        for line in txt.lines() {
            let mut it = line.split_ascii_whitespace();
            let Some(k) = it.next() else { continue };
            let Some(v) = it.next() else { continue };
            let n = parse_u64_prefix(v);
            match k {
                "high" => s.cgroup_high = n,
                "max" => s.cgroup_max = n,
                "oom" => s.cgroup_oom = n,
                "oom_kill" => s.cgroup_oom_kill = n,
                _ => {}
            }
        }
    }

    // 7. /run/zwrt/net-state.json (WAN active & failover state)
    if let Ok(txt) = fs::read_to_string(&paths.net_state_path) {
        if let Ok(val) = parse_json(&txt) {
            if let Some(obj) = val.as_obj() {
                if let Some(aw) = obj.get("active_wan").and_then(|v| v.as_str()) {
                    s.active_wan = aw.to_string();
                }
                if let Some(fc) = obj.get("failover_count").and_then(|v| v.as_u64()) {
                    s.wan_failover_count = fc;
                }
                if let Some(lp) = obj.get("loss_pct").and_then(|v| v.as_u64()) {
                    s.wan_loss_pct = lp as u32;
                }
            }
        }
    }

    // 8. /run/zwrt/tx/tx_state.toml (Transaction rollback visibility)
    if let Ok(txt) = fs::read_to_string(&paths.tx_state_path) {
        for line in txt.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("status") {
                if let Some((_, v)) = rest.split_once('=') {
                    s.tx_status = v.trim().trim_matches('"').to_string();
                }
            } else if let Some(rest) = t.strip_prefix("tx_id") {
                if let Some((_, v)) = rest.split_once('=') {
                    s.tx_id = v.trim().trim_matches('"').to_string();
                }
            }
        }
    }

    s
}

/// Configurable thresholds for anomaly detection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlightThresholds {
    pub tcp_ofo_delta_warn: u64,
    pub tcp_ofo_delta_crit: u64,
    pub flow_error_delta: u64,
    pub ppu_drop_delta: u64,
    pub mld_drop_delta: u64,
    pub optical_drift_db_x100: i32,
    pub optical_rx_min_dbm_x100: i32,
    pub optical_rx_max_dbm_x100: i32,
}

impl Default for FlightThresholds {
    fn default() -> Self {
        Self {
            tcp_ofo_delta_warn: 200,
            tcp_ofo_delta_crit: 1000,
            flow_error_delta: 4,
            ppu_drop_delta: 50,
            mld_drop_delta: 20,
            optical_drift_db_x100: 250,    // 2.50 dB drift
            optical_rx_min_dbm_x100: -2700, // -27.00 dBm
            optical_rx_max_dbm_x100: -800,  // -8.00 dBm
        }
    }
}

fn ev_with_ts(
    curr: &TelemetrySample,
    kind: EventKind,
    severity: Severity,
    subsystem: &str,
    summary: String,
    metrics: BTreeMap<String, String>,
) -> FlightEvent {
    FlightEvent {
        seq: 0,
        ts_sec: curr.ts_sec,
        uptime_ms: curr.uptime_ms,
        kind,
        severity,
        subsystem: subsystem.to_string(),
        summary,
        metrics,
    }
}

/// Deterministically evaluate counter deltas between `prev` and `curr` to emit structured flight events.
pub fn detect_anomalies(
    prev: Option<&TelemetrySample>,
    curr: &TelemetrySample,
    th: &FlightThresholds,
) -> Vec<FlightEvent> {
    let mut out = Vec::new();

    // 1. IDM TCP Out-of-Order Spike (`TCPOFOQueue` delta detection!)
    let ofo_delta = prev
        .map(|p| curr.tcp_ofo_queue.saturating_sub(p.tcp_ofo_queue))
        .unwrap_or(0);
    let ofo_drop_delta = prev
        .map(|p| curr.tcp_ofo_drop.saturating_sub(p.tcp_ofo_drop))
        .unwrap_or(0);
    if ofo_delta >= th.tcp_ofo_delta_warn || ofo_drop_delta > 0 {
        let sev = if ofo_delta >= th.tcp_ofo_delta_crit || ofo_drop_delta >= 10 {
            Severity::Critical
        } else {
            Severity::Warn
        };
        let mut m = BTreeMap::new();
        m.insert("tcp_ofo_queue_delta".into(), ofo_delta.to_string());
        m.insert("tcp_ofo_drop_delta".into(), ofo_drop_delta.to_string());
        m.insert("tcp_ofo_queue_total".into(), curr.tcp_ofo_queue.to_string());
        out.push(ev_with_ts(
            curr,
            EventKind::IdmTcpOooSpike,
            sev,
            "idm-rx",
            format!(
                "TCPOFOQueue delta +{ofo_delta} (drops +{ofo_drop_delta}) indicates WAN->CPU IDM RX reordering"
            ),
            m,
        ));
    }

    // 2. ZCAM Collision / Flow Offload Sync Error
    let err_delta = prev
        .map(|p| curr.flow_errors.saturating_sub(p.flow_errors))
        .unwrap_or(0);
    if err_delta >= th.flow_error_delta {
        let mut m = BTreeMap::new();
        m.insert("flow_error_delta".into(), err_delta.to_string());
        m.insert("zcam_used".into(), curr.zcam_used.to_string());
        if let Some(ip) = &curr.suspect_flood_ip {
            m.insert("suspect_ip".into(), ip.clone());
        }
        out.push(ev_with_ts(
            curr,
            EventKind::ZcamCollision,
            if err_delta >= th.flow_error_delta * 4 {
                Severity::Critical
            } else {
                Severity::Warn
            },
            "npu-zcam",
            format!("ZCAM host_sync errors increased by +{err_delta} (zcam_used={})", curr.zcam_used),
            m,
        ));
    }

    // 3. PPU Trap / Queue RED Drop Spike
    let ppu_delta = prev
        .map(|p| {
            curr.ppu_red_drops
                .saturating_sub(p.ppu_red_drops)
                .saturating_add(curr.pon_rx_ring_drops.saturating_sub(p.pon_rx_ring_drops))
        })
        .unwrap_or(0);
    if ppu_delta >= th.ppu_drop_delta {
        let mut m = BTreeMap::new();
        m.insert("ppu_drop_delta".into(), ppu_delta.to_string());
        m.insert("pon_rx_ring_drops".into(), curr.pon_rx_ring_drops.to_string());
        if let Some(ip) = &curr.suspect_flood_ip {
            m.insert("suspect_ip".into(), ip.clone());
        }
        out.push(ev_with_ts(
            curr,
            EventKind::PpuTrap,
            if ppu_delta >= th.ppu_drop_delta * 5 {
                Severity::Critical
            } else {
                Severity::Warn
            },
            "npu-ppu",
            format!("PPU/RED/RX-ring drop burst +{ppu_delta}"),
            m,
        ));
    }

    // 4. Wi-Fi WOE Fallback
    let woe_turned_off = prev.and_then(|p| p.woe_enabled) == Some(true) && curr.woe_enabled == Some(false);
    let punt_delta = prev
        .map(|p| curr.mld_punt_tx.saturating_sub(p.mld_punt_tx))
        .unwrap_or(0);
    if woe_turned_off || curr.woe_stray > 0 || punt_delta >= th.mld_drop_delta * 5 {
        let mut m = BTreeMap::new();
        m.insert("woe_stray".into(), curr.woe_stray.to_string());
        m.insert("mld_punt_tx_delta".into(), punt_delta.to_string());
        out.push(ev_with_ts(
            curr,
            EventKind::WoeFallback,
            if woe_turned_off { Severity::Critical } else { Severity::Warn },
            "wifi-woe",
            format!(
                "WOE hardware offload degraded (enabled={:?}, stray={}, punt_tx_delta={punt_delta})",
                curr.woe_enabled, curr.woe_stray
            ),
            m,
        ));
    }

    // 5. MLO Disconnect / PS Error Spike
    let mld_err_delta = prev
        .map(|p| {
            curr.mld_ps_errors
                .saturating_sub(p.mld_ps_errors)
                .saturating_add(curr.mld_dropped.saturating_sub(p.mld_dropped))
        })
        .unwrap_or(0);
    if mld_err_delta >= th.mld_drop_delta {
        let mut m = BTreeMap::new();
        m.insert("mld_error_delta".into(), mld_err_delta.to_string());
        m.insert("mld_ps_errors".into(), curr.mld_ps_errors.to_string());
        out.push(ev_with_ts(
            curr,
            EventKind::MloDisconnect,
            Severity::Warn,
            "wifi-mlo",
            format!("Wi-Fi 7 MLO link/PS error spike (+{mld_err_delta})"),
            m,
        ));
    }

    // 6. Optical Drift / Threshold Breach
    if let Some(rx_now) = curr.optical_rx_dbm_x100 {
        let drift = prev
            .and_then(|p| p.optical_rx_dbm_x100)
            .map(|rx_prev| (rx_now - rx_prev).abs())
            .unwrap_or(0);
        let out_of_bounds = rx_now < th.optical_rx_min_dbm_x100 || rx_now > th.optical_rx_max_dbm_x100;
        if drift >= th.optical_drift_db_x100 || out_of_bounds {
            let mut m = BTreeMap::new();
            m.insert("rx_dbm".into(), format!("{:.2}", rx_now as f64 / 100.0));
            m.insert("drift_db".into(), format!("{:.2}", drift as f64 / 100.0));
            out.push(ev_with_ts(
                curr,
                EventKind::OpticalDrift,
                if out_of_bounds { Severity::Critical } else { Severity::Warn },
                "pon-optical",
                format!(
                    "Optical Rx {:.2} dBm (drift {:.2} dB)",
                    rx_now as f64 / 100.0,
                    drift as f64 / 100.0
                ),
                m,
            ));
        }
    }

    // 7. WAN Failover
    let wan_changed = prev
        .map(|p| {
            (!p.active_wan.is_empty() && !curr.active_wan.is_empty() && p.active_wan != curr.active_wan)
                || curr.wan_failover_count > p.wan_failover_count
        })
        .unwrap_or(false);
    if wan_changed || curr.wan_loss_pct >= 20 {
        let mut m = BTreeMap::new();
        m.insert("active_wan".into(), curr.active_wan.clone());
        if let Some(p) = prev {
            if !p.active_wan.is_empty() {
                m.insert("previous_wan".into(), p.active_wan.clone());
            }
        }
        m.insert("loss_pct".into(), curr.wan_loss_pct.to_string());
        out.push(ev_with_ts(
            curr,
            EventKind::WanFailover,
            if curr.wan_loss_pct >= 50 || wan_changed {
                Severity::Critical
            } else {
                Severity::Warn
            },
            "netd-wan",
            format!(
                "WAN failover/degradation detected (active={}, loss={}%)",
                curr.active_wan, curr.wan_loss_pct
            ),
            m,
        ));
    }

    // 8. cgroup v2 Sandbox Memory Pressure
    let cg_high_delta = prev
        .map(|p| curr.cgroup_high.saturating_sub(p.cgroup_high))
        .unwrap_or(0);
    let cg_oom_delta = prev
        .map(|p| {
            curr.cgroup_oom
                .saturating_sub(p.cgroup_oom)
                .saturating_add(curr.cgroup_oom_kill.saturating_sub(p.cgroup_oom_kill))
        })
        .unwrap_or(0);
    if cg_high_delta > 0 || cg_oom_delta > 0 {
        let mut m = BTreeMap::new();
        m.insert("cgroup_high_delta".into(), cg_high_delta.to_string());
        m.insert("cgroup_oom_delta".into(), cg_oom_delta.to_string());
        out.push(ev_with_ts(
            curr,
            EventKind::CgroupPressure,
            if cg_oom_delta > 0 {
                Severity::Critical
            } else {
                Severity::Warn
            },
            "sandbox-cgroup",
            format!("apps-optional cgroup memory pressure (high +{cg_high_delta}, oom +{cg_oom_delta})"),
            m,
        ));
    }

    // 9. Transactional Config Rollback / Expiry
    let tx_rolled = matches!(curr.tx_status.as_str(), "rolled_back" | "expired")
        && prev.map(|p| p.tx_status != curr.tx_status || p.tx_id != curr.tx_id).unwrap_or(true);
    if tx_rolled {
        let mut m = BTreeMap::new();
        m.insert("tx_id".into(), curr.tx_id.clone());
        m.insert("tx_status".into(), curr.tx_status.clone());
        out.push(ev_with_ts(
            curr,
            EventKind::TxRollback,
            Severity::Warn,
            "txcfg",
            format!("Config transaction '{}' triggered {}", curr.tx_id, curr.tx_status),
            m,
        ));
    }

    out
}
