// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust Unified Low-Latency Supervisor (`zte-lowlat`).
//!
//! Replaces fragile shell `sleep` hotplug/init subshells with a single procd-managed
//! Rust daemon that owns:
//! - CPU0 control-plane thread pinning (`nice +5`) and CPU1 `mt76-tx*` kthread pinning
//!   (reusing `crate::cpupin` in-process with zero forks);
//! - PON / MT7993 / WOE hardware IRQ affinity (`zx279133-pon` -> CPU0, `mt7996e` /
//!   `zx-woe*` -> CPU1);
//! - Dynamic Adaptive AQL (`auto` | `gaming` | `throughput`) with 2s enter / 20s exit
//!   hysteresis driven by live interactive/VIP UDP conntrack activity;
//! - Safe post-reload MLO single-link (`links=1`) watchdog invoking `/usr/sbin/zte-wifi7 heal`
//!   only outside DFS CAC and within strict cooldown bounds.

use std::collections::HashSet;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::raw::{c_int, c_long};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{self, kill, pid_t, signal, SIGHUP, SIGINT, SIGTERM, SIGUSR1};
use zte_sys::sysfs;

use crate::cpupin::{run_cpupin, LinuxProcessControl, ProcessControl};

pub const DEFAULT_STATE_PATH: &str = "/var/run/zte-lowlat.json";
pub const DEFAULT_PID_PATH: &str = "/var/run/zte-lowlat.pid";
pub const DEFAULT_STOPPED_PATH: &str = "/tmp/g100s-lowlat.stopped";
pub const DEFAULT_AQL_ROOT: &str = "/sys/kernel/debug/ieee80211";
pub const DEFAULT_PROC_ROOT: &str = "/proc";
pub const DEFAULT_PCI_ROOT: &str = "/sys/bus/pci/devices";
pub const DEFAULT_SQM_UCI: &str = "/etc/config/sqm-npu";
pub const DEFAULT_FIREWALL_UCI: &str = "/etc/config/firewall";
pub const DEFAULT_WIRELESS_UCI: &str = "/etc/config/wireless";
pub const DEFAULT_DHCP_LEASES: &str = "/tmp/dhcp.leases";
pub const DEFAULT_WIFI7_BIN: &str = "/usr/sbin/zte-wifi7";

pub const CONTROL_PLANE_COMMS: &str =
    "uhttpd,rpcd,dnsmasq,usteerd,sqm-npu-autorate,sqm-npu-autorat,zte-pond,zte-pon-mgr,zte-lowlat";
pub const WIFI_KTHREAD_COMMS: &str = "mt76-tx*";

pub const ENTER_HYSTERESIS_SEC: u32 = 2;
pub const EXIT_HYSTERESIS_SEC: u32 = 20;
const PIN_SWEEP_INTERVAL_SEC: u32 = 15;
const STATE_FLUSH_INTERVAL_SEC: u32 = 5;
const FW4_DEBOUNCE_SEC: u32 = 4;
const POST_FW4_REPIN_SEC: u32 = 6;
const MLO_START_GRACE_SEC: u32 = 90;
const MLO_DEGRADED_TRIGGER_SEC: u32 = 15;
const MLO_HEAL_COOLDOWN_SEC: u32 = 120;
const MLO_HEAL_MAX_PER_HOUR: u32 = 3;

static STOP_FLAG: AtomicBool = AtomicBool::new(false);
static RELOAD_FLAG: AtomicBool = AtomicBool::new(false);
static WIFI_ADD_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn on_stop_signal(_sig: c_int) {
    STOP_FLAG.store(true, Ordering::SeqCst);
}

extern "C" fn on_reload_signal(_sig: c_int) {
    RELOAD_FLAG.store(true, Ordering::SeqCst);
}

extern "C" fn on_wifi_add_signal(_sig: c_int) {
    WIFI_ADD_FLAG.store(true, Ordering::SeqCst);
}

fn install_signal(sig: c_int, handler: extern "C" fn(c_int)) {
    unsafe {
        let _ = signal(sig, handler as usize);
    }
}

fn now_unix_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn sleep_1s_interruptible() {
    if STOP_FLAG.load(Ordering::Relaxed)
        || RELOAD_FLAG.load(Ordering::Relaxed)
        || WIFI_ADD_FLAG.load(Ordering::Relaxed)
    {
        return;
    }
    let req = libc_ffi::timespec {
        tv_sec: 1 as libc_ffi::time_t,
        tv_nsec: 0 as c_long,
    };
    unsafe {
        let _ = libc_ffi::nanosleep(&req, std::ptr::null_mut());
    }
}

/// Configured AQL policy stored in `sqm-npu.wan.aql_mode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AqlMode {
    Auto,
    Gaming,
    Throughput,
}

impl AqlMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "gaming" | "lowlat" => Some(Self::Gaming),
            "throughput" | "default" => Some(Self::Throughput),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Gaming => "gaming",
            Self::Throughput => "throughput",
        }
    }
}

/// Effective AQL hardware profile programmed into `/sys/kernel/debug/ieee80211/phy*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AqlProfile {
    Gaming,
    Throughput,
}

impl AqlProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gaming => "gaming",
            Self::Throughput => "throughput",
        }
    }

    pub fn txq_limits(self) -> [(u8, u32, u32); 4] {
        match self {
            Self::Gaming => [
                (0, 2000, 5000),
                (1, 2000, 6000),
                (2, 2000, 5000),
                (3, 1500, 3000),
            ],
            Self::Throughput => [
                (0, 5000, 12000),
                (1, 5000, 12000),
                (2, 5000, 12000),
                (3, 5000, 12000),
            ],
        }
    }

    pub fn threshold(self) -> u32 {
        match self {
            Self::Gaming => 12000,
            Self::Throughput => 24000,
        }
    }
}

/// Deterministic hysteresis state machine for Adaptive AQL (`auto` mode).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdaptiveAqlFsm {
    effective: AqlProfile,
    enter_accum: u32,
    exit_accum: u32,
}

impl AdaptiveAqlFsm {
    pub fn new(initial_mode: AqlMode) -> Self {
        let effective = match initial_mode {
            AqlMode::Gaming => AqlProfile::Gaming,
            AqlMode::Auto | AqlMode::Throughput => AqlProfile::Throughput,
        };
        Self {
            effective,
            enter_accum: 0,
            exit_accum: 0,
        }
    }

    pub fn effective(&self) -> AqlProfile {
        self.effective
    }

    /// Advance the FSM by `dt_sec` seconds and return `(effective_profile, transitioned)`.
    pub fn step(&mut self, mode: AqlMode, active_game_flows: u32, dt_sec: u32) -> (AqlProfile, bool) {
        let prev = self.effective;
        match mode {
            AqlMode::Gaming => {
                self.effective = AqlProfile::Gaming;
                self.enter_accum = 0;
                self.exit_accum = 0;
            }
            AqlMode::Throughput => {
                self.effective = AqlProfile::Throughput;
                self.enter_accum = 0;
                self.exit_accum = 0;
            }
            AqlMode::Auto => {
                let dt = dt_sec;
                if dt == 0 {
                    return (self.effective, false);
                }
                match self.effective {
                    AqlProfile::Throughput => {
                        if active_game_flows > 0 {
                            self.enter_accum = self.enter_accum.saturating_add(dt);
                            self.exit_accum = 0;
                            if self.enter_accum >= ENTER_HYSTERESIS_SEC {
                                self.effective = AqlProfile::Gaming;
                                self.enter_accum = 0;
                            }
                        } else {
                            self.enter_accum = 0;
                        }
                    }
                    AqlProfile::Gaming => {
                        if active_game_flows == 0 {
                            self.exit_accum = self.exit_accum.saturating_add(dt);
                            self.enter_accum = 0;
                            if self.exit_accum >= EXIT_HYSTERESIS_SEC {
                                self.effective = AqlProfile::Throughput;
                                self.exit_accum = 0;
                            }
                        } else {
                            self.exit_accum = 0;
                        }
                    }
                }
            }
        }
        (self.effective, self.effective != prev)
    }
}

/// Snapshot persisted to `/var/run/zte-lowlat.json` and printed by `zte-lowlat status`.
#[derive(Clone, Debug)]
pub struct LowlatStatus {
    pub ok: bool,
    pub error: String,
    pub running: bool,
    pub aql_mode: AqlMode,
    pub aql_effective: AqlProfile,
    pub active_game_flows: u32,
    pub cpu_isolated: bool,
    pub irq_isolated: bool,
    pub mlo_heals: u32,
    pub updated_at: u64,
}

impl Default for LowlatStatus {
    fn default() -> Self {
        Self {
            ok: true,
            error: String::new(),
            running: false,
            aql_mode: AqlMode::Auto,
            aql_effective: AqlProfile::Throughput,
            active_game_flows: 0,
            cpu_isolated: false,
            irq_isolated: false,
            mlo_heals: 0,
            updated_at: 0,
        }
    }
}

pub fn render_status_json(st: &LowlatStatus) -> String {
    let mut w = JsonWriter::with_capacity(384);
    w.begin_obj();
    w.kv_bool("ok", st.ok);
    w.kv_str("error", &st.error);
    w.kv_bool("running", st.running);
    w.kv_str("aql_mode", st.aql_mode.as_str());
    w.kv_str("aql_effective", st.aql_effective.as_str());
    w.kv_u64("active_game_flows", st.active_game_flows as u64);
    w.kv_u64("hysteresis_enter_sec", ENTER_HYSTERESIS_SEC as u64);
    w.kv_u64("hysteresis_exit_sec", EXIT_HYSTERESIS_SEC as u64);
    w.kv_bool("cpu_isolated", st.cpu_isolated);
    w.kv_bool("irq_isolated", st.irq_isolated);
    w.kv_u64("mlo_heals", st.mlo_heals as u64);
    w.kv_u64("updated_at", st.updated_at);
    w.end_obj();
    w.into_string()
}

fn write_atomic_0644(path: &Path, content: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("zte-lowlat");
    let tmp = path.with_file_name(format!(".{fname}.{}.tmp", std::process::id()));
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)?;
    f.write_all(content.as_bytes())?;
    let _ = f.set_permissions(fs::Permissions::from_mode(0o644));
    drop(f);
    fs::rename(&tmp, path)
}

/// Resolve runtime paths honoring `ZTE_SYSROOT` and `LOWLAT_*` test environment overrides.
#[derive(Clone, Debug)]
pub struct LowlatPaths {
    pub proc_root: PathBuf,
    pub pci_root: PathBuf,
    pub aql_root: PathBuf,
    pub state_path: PathBuf,
    pub pid_path: PathBuf,
    pub stopped_path: PathBuf,
    pub sqm_uci_path: PathBuf,
    pub firewall_uci_path: PathBuf,
    pub wireless_uci_path: PathBuf,
    pub dhcp_leases_path: PathBuf,
}

impl LowlatPaths {
    pub fn from_env() -> Self {
        let env_or = |var: &str, default: &str| -> PathBuf {
            if let Ok(v) = env::var(var) {
                if !v.is_empty() {
                    return PathBuf::from(v);
                }
            }
            sysfs::resolve_path(default)
        };
        Self {
            proc_root: env_or("LOWLAT_PROC_ROOT", DEFAULT_PROC_ROOT),
            pci_root: env_or("LOWLAT_PCI_ROOT", DEFAULT_PCI_ROOT),
            aql_root: env_or("LOWLAT_AQL_ROOT", DEFAULT_AQL_ROOT),
            state_path: env_or("LOWLAT_STATE_PATH", DEFAULT_STATE_PATH),
            pid_path: env_or("LOWLAT_PID_PATH", DEFAULT_PID_PATH),
            stopped_path: env_or("LOWLAT_STOPPED", DEFAULT_STOPPED_PATH),
            sqm_uci_path: env_or("LOWLAT_SQM_UCI", DEFAULT_SQM_UCI),
            firewall_uci_path: env_or("LOWLAT_FIREWALL_UCI", DEFAULT_FIREWALL_UCI),
            wireless_uci_path: env_or("LOWLAT_WIRELESS_UCI", DEFAULT_WIRELESS_UCI),
            dhcp_leases_path: env_or("LOWLAT_DHCP_LEASES", DEFAULT_DHCP_LEASES),
        }
    }
}

fn unquote_uci(s: &str) -> &str {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('\'') && t.ends_with('\''))
            || (t.starts_with('"') && t.ends_with('"')))
    {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

/// Parse `sqm-npu.wan.aql_mode` directly from `/etc/config/sqm-npu` (zero fork).
pub fn parse_aql_mode_from_uci(text: &str) -> AqlMode {
    let mut in_wan = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("config ") {
            let mut toks = rest.split_ascii_whitespace();
            let stype = toks.next().map(unquote_uci).unwrap_or("");
            let sname = toks.next().map(unquote_uci).unwrap_or("");
            in_wan = stype == "wan" && (sname.is_empty() || sname == "wan");
            continue;
        }
        if in_wan {
            if let Some(rest) = line.strip_prefix("option ") {
                let mut toks = rest.splitn(2, char::is_whitespace);
                let key = toks.next().map(unquote_uci).unwrap_or("");
                let val = toks.next().map(unquote_uci).unwrap_or("");
                if key == "aql_mode" {
                    if let Some(m) = AqlMode::parse(val) {
                        return m;
                    }
                }
            }
        }
    }
    AqlMode::Auto
}

/// Update `option aql_mode '...'` inside `config wan 'wan'` (used directly in offline tests
/// and as fallback when `uci` CLI is unavailable).
pub fn rewrite_aql_mode_in_uci(text: &str, mode: AqlMode) -> String {
    let mut out = String::with_capacity(text.len() + 32);
    let mut in_wan = false;
    let mut seen_wan = false;
    let mut replaced = false;

    for raw in text.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("config ") {
            if in_wan && !replaced {
                out.push_str(&format!("\toption aql_mode '{}'\n", mode.as_str()));
                replaced = true;
            }
            let mut toks = rest.split_ascii_whitespace();
            let stype = toks.next().map(unquote_uci).unwrap_or("");
            let sname = toks.next().map(unquote_uci).unwrap_or("");
            in_wan = stype == "wan" && (sname.is_empty() || sname == "wan");
            if in_wan {
                seen_wan = true;
            }
            out.push_str(raw);
            out.push('\n');
            continue;
        }
        if in_wan {
            if let Some(rest) = line.strip_prefix("option ") {
                let key = rest.split_ascii_whitespace().next().map(unquote_uci).unwrap_or("");
                if key == "aql_mode" {
                    if !replaced {
                        out.push_str(&format!("\toption aql_mode '{}'\n", mode.as_str()));
                        replaced = true;
                    }
                    continue;
                }
            }
        }
        out.push_str(raw);
        out.push('\n');
    }

    if in_wan && !replaced {
        out.push_str(&format!("\toption aql_mode '{}'\n", mode.as_str()));
        replaced = true;
    }
    if !seen_wan && !replaced {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&format!(
            "config wan 'wan'\n\toption aql_mode '{}'\n",
            mode.as_str()
        ));
    }
    out
}

fn persist_aql_mode(paths: &LowlatPaths, mode: AqlMode) -> Result<(), String> {
    let using_custom_root = sysfs::sysroot().is_some()
        || env::var_os("LOWLAT_SQM_UCI").is_some()
        || paths.sqm_uci_path != Path::new(DEFAULT_SQM_UCI);
    if !using_custom_root {
        let set_arg = format!("sqm-npu.wan.aql_mode={}", mode.as_str());
        let ok_set = Command::new("uci")
            .args(["set", &set_arg])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok_set {
            return Err("执行 uci set sqm-npu.wan.aql_mode 失败".to_string());
        }
        let ok_commit = Command::new("uci")
            .args(["commit", "sqm-npu"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok_commit {
            return Err("执行 uci commit sqm-npu 失败".to_string());
        }
        return Ok(());
    }

    // Offline test / sysroot fixture path only: NEVER overwrite on read failure.
    let existing = fs::read_to_string(&paths.sqm_uci_path)
        .map_err(|e| format!("无法读取 {}: {e}", paths.sqm_uci_path.display()))?;
    let updated = rewrite_aql_mode_in_uci(&existing, mode);
    write_atomic_0644(&paths.sqm_uci_path, &updated)
        .map_err(|e| format!("无法写入 sqm-npu.wan.aql_mode: {e}"))
}

fn hostname_matches(lease_host: &str, wanted: &str) -> bool {
    let lh = lease_host.trim();
    let w = wanted.trim();
    if lh.is_empty() || w.is_empty() || lh == "*" {
        return false;
    }
    if lh.eq_ignore_ascii_case(w) {
        return true;
    }
    if lh.len() > w.len() && lh[..w.len()].eq_ignore_ascii_case(w) {
        let sep = lh.as_bytes()[w.len()];
        return matches!(sep, b'-' | b'_' | b' ' | b'.');
    }
    false
}

/// Resolve IPv4 addresses of enabled `sqm-npu` `mac_policy` VIP sections from
/// DHCP leases + ARP table (supporting both `hostname` auto-VIP and static `mac`).
pub fn resolve_vip_ips(sqm_uci: &str, dhcp_leases: &str, arp_text: &str) -> Vec<String> {
    struct LeaseRec {
        expiry: u64,
        mac: String,
        ip: String,
        host: String,
    }
    let mut leases: Vec<LeaseRec> = Vec::new();
    for line in dhcp_leases.lines() {
        let parts: Vec<&str> = line.split_ascii_whitespace().collect();
        if parts.len() >= 4 {
            let expiry = parts[0].parse::<u64>().unwrap_or(0);
            leases.push(LeaseRec {
                expiry,
                mac: parts[1].to_ascii_lowercase(),
                ip: parts[2].to_string(),
                host: parts[3].to_string(),
            });
        }
    }

    let mut arp_mac_to_ip: Vec<(String, String)> = Vec::new();
    for line in arp_text.lines().skip(1) {
        let parts: Vec<&str> = line.split_ascii_whitespace().collect();
        if parts.len() >= 4 {
            let mac = parts[3].to_ascii_lowercase();
            if mac != "00:00:00:00:00:00" {
                arp_mac_to_ip.push((mac, parts[0].to_string()));
            }
        }
    }

    let mut vip_macs: Vec<String> = Vec::new();
    let mut in_mp = false;
    let mut enabled = true;
    let mut is_vip = false;
    let mut sec_mac = String::new();
    let mut sec_host = String::new();

    let flush_sec = |in_mp: bool,
                     enabled: bool,
                     is_vip: bool,
                     sec_mac: &str,
                     sec_host: &str,
                     leases: &[LeaseRec],
                     vip_macs: &mut Vec<String>| {
        if !in_mp || !enabled || !is_vip {
            return;
        }
        if !sec_host.is_empty() {
            let mut best: Option<&LeaseRec> = None;
            for l in leases {
                if hostname_matches(&l.host, sec_host) {
                    let take = match best {
                        None => true,
                        Some(b) => {
                            let l_exact = l.host.eq_ignore_ascii_case(sec_host);
                            let b_exact = b.host.eq_ignore_ascii_case(sec_host);
                            (l_exact && !b_exact) || (l_exact == b_exact && l.expiry >= b.expiry)
                        }
                    };
                    if take {
                        best = Some(l);
                    }
                }
            }
            if let Some(b) = best {
                vip_macs.push(b.mac.clone());
                return;
            }
        }
        if !sec_mac.is_empty() {
            vip_macs.push(sec_mac.to_ascii_lowercase());
        }
    };

    for raw in sqm_uci.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("config ") {
            flush_sec(in_mp, enabled, is_vip, &sec_mac, &sec_host, &leases, &mut vip_macs);
            let stype = rest.split_ascii_whitespace().next().map(unquote_uci).unwrap_or("");
            in_mp = stype == "mac_policy";
            enabled = true;
            is_vip = false;
            sec_mac.clear();
            sec_host.clear();
            continue;
        }
        if in_mp {
            if let Some(rest) = line.strip_prefix("option ") {
                let mut toks = rest.splitn(2, char::is_whitespace);
                let key = toks.next().map(unquote_uci).unwrap_or("");
                let val = toks.next().map(unquote_uci).unwrap_or("");
                match key {
                    "enabled" => enabled = !matches!(val, "0" | "false" | "no" | "off"),
                    "mode" => {
                        is_vip = val.eq_ignore_ascii_case("vip")
                            || val.eq_ignore_ascii_case("priority");
                    }
                    "mac" => sec_mac = val.to_string(),
                    "hostname" => sec_host = val.to_string(),
                    _ => {}
                }
            }
        }
    }
    flush_sec(in_mp, enabled, is_vip, &sec_mac, &sec_host, &leases, &mut vip_macs);

    let mut ips = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for mac in &vip_macs {
        for l in &leases {
            if l.mac == *mac && seen.insert(l.ip.clone()) {
                ips.push(l.ip.clone());
            }
        }
        for (amac, aip) in &arp_mac_to_ip {
            if amac == mac && seen.insert(aip.clone()) {
                ips.push(aip.clone());
            }
        }
    }
    ips
}

fn is_background_udp_port(port: u16) -> bool {
    matches!(port, 53 | 67 | 68 | 123 | 137 | 138 | 443 | 546 | 547 | 1900 | 5353 | 5355)
}

fn is_sqm_interactive_mark(mark: u32) -> bool {
    if (mark & 0xFFFF_FFF8) == 0x5351_4D00 {
        return (mark & 0x07) <= 1;
    }
    (mark & 0xFFFF_0000) == 0x5351_0000 && (mark & 0x80) != 0 && (mark & 0x07) <= 1
}

/// Count active bidirectional interactive/game/VIP UDP flows in `/proc/net/nf_conntrack`.
///
/// Matches UDP flows that are not `[UNREPLIED]` and are not standard background/QUIC
/// ports, when EITHER:
/// 1. Carrying a committed ZTE SQM interactive Q0/Q1 ctmark (`0x5351xxxx` with bit 7 set
///    and queue `(mark & 7) <= 1`, e.g. `0x535138d9` VIP Q1), OR
/// 2. Originating from one of `vip_ips` (active VIP host).
pub fn count_active_game_udp_flows(conntrack_text: &str, vip_ips: &[String]) -> u32 {
    let mut count = 0u32;
    for line in conntrack_text.lines() {
        let mut toks = line.split_ascii_whitespace();
        let _l3 = toks.next();
        let _l3num = toks.next();
        let Some(proto) = toks.next() else { continue };
        if proto != "udp" {
            continue;
        }
        if line.contains("[UNREPLIED]") {
            continue;
        }
        let mut first_src: Option<&str> = None;
        let mut first_dport: Option<u16> = None;
        let mut mark_val: u32 = 0;

        for tok in toks {
            if first_src.is_none() {
                if let Some(ip) = tok.strip_prefix("src=") {
                    first_src = Some(ip);
                    continue;
                }
            }
            if first_dport.is_none() {
                if let Some(p) = tok.strip_prefix("dport=") {
                    first_dport = p.parse::<u16>().ok();
                    continue;
                }
            }
            if let Some(m) = tok.strip_prefix("mark=") {
                mark_val = if let Some(hex) = m.strip_prefix("0x").or_else(|| m.strip_prefix("0X"))
                {
                    u32::from_str_radix(hex, 16).unwrap_or(0)
                } else {
                    m.parse::<u32>().unwrap_or(0)
                };
            }
        }

        let Some(dport) = first_dport else { continue };
        if is_background_udp_port(dport) {
            continue;
        }

        let is_sqm_interactive = is_sqm_interactive_mark(mark_val);
        let is_vip_client = first_src.is_some_and(|src| vip_ips.iter().any(|v| v == src));

        if is_sqm_interactive || is_vip_client {
            count = count.saturating_add(1);
        }
    }
    count
}

/// Apply MT7993 AQL limits and threshold across every `phy*` directory under `aql_root`.
pub fn apply_aql_profile(aql_root: &Path, profile: AqlProfile) -> u32 {
    let Ok(rd) = fs::read_dir(aql_root) else {
        return 0;
    };
    let mut applied = 0u32;
    let mut dirs: Vec<PathBuf> = rd
        .flatten()
        .filter_map(|e| {
            let name = e.file_name();
            let s = name.to_string_lossy();
            if s.starts_with("phy") && e.path().is_dir() {
                Some(e.path())
            } else {
                None
            }
        })
        .collect();
    dirs.sort();

    for phy in dirs {
        let lim_path = phy.join("aql_txq_limit");
        let thr_path = phy.join("aql_threshold");
        let mut wrote_any = false;
        if lim_path.exists() {
            for (ac, lo, hi) in profile.txq_limits() {
                if let Ok(mut f) = OpenOptions::new().write(true).open(&lim_path) {
                    if writeln!(f, "{ac} {lo} {hi}").is_ok() {
                        wrote_any = true;
                    }
                }
            }
        }
        if thr_path.exists() {
            if fs::write(&thr_path, format!("{}\n", profile.threshold())).is_ok() {
                wrote_any = true;
            }
        }
        if wrote_any {
            applied += 1;
        }
    }
    applied
}

/// Compute IRQ affinity plan from `/proc/interrupts` text.
///
/// Dual-core G100S/G100P layout:
/// - CPU0 (`0x1`): `zx279133-pon`, `zx-woe-tx`, and NPU/IDM ethernet IRQs (`zx279133-eth`,
///   `zx-idm`, `zx279133-rx`, `zx279133-tx`, `19000000.ethernet`).
/// - CPU1 (`0x2`): `mt7996e`, `mt7915e`, `ath12k`, `zx-woe0`, `zx-woe1`, `zx-woe-rx`.
pub fn plan_irq_affinities(interrupts_text: &str, ncpu: i32) -> Vec<(u32, u32)> {
    if ncpu < 2 {
        return Vec::new();
    }
    let mut plan = Vec::new();
    for line in interrupts_text.lines() {
        let Some((lhs, _)) = line.split_once(':') else {
            continue;
        };
        let Ok(irq) = lhs.trim().parse::<u32>() else {
            continue;
        };
        let mask = if line.contains("zx279133-pon")
            || line.contains("zx279133-eth")
            || line.contains("zx279133-rx")
            || line.contains("zx279133-tx")
            || line.contains("zx-idm")
            || line.contains("19000000.ethernet")
        {
            Some(1u32)
        } else if line.contains("zx-woe-tx") {
            Some(if ncpu >= 4 { 4 } else { 1 })
        } else if line.contains("mt7996e")
            || line.contains("mt7915e")
            || line.contains("ath12k")
            || line.contains("zx-woe0")
            || line.contains("zx-woe-rx")
        {
            Some(2u32)
        } else if line.contains("zx-woe1") {
            Some(if ncpu >= 4 { 8 } else { 2 })
        } else {
            None
        };
        if let Some(m) = mask {
            plan.push((irq, m));
        }
    }
    plan
}

/// Pin PCIe Wi-Fi vendor (`0x14c3` MediaTek / `0x17cb` Qualcomm) MSI & legacy IRQs to CPU1.
fn apply_pcie_wifi_irqs(proc_root: &Path, pci_root: &Path, ncpu: i32) -> u32 {
    if ncpu < 2 {
        return 0;
    }
    let Ok(rd) = fs::read_dir(pci_root) else {
        return 0;
    };
    let mut wrote = 0u32;
    for entry in rd.flatten() {
        let dev = entry.path();
        let Ok(vendor) = fs::read_to_string(dev.join("vendor")) else {
            continue;
        };
        let v = vendor.trim();
        if !v.eq_ignore_ascii_case("0x14c3") && !v.eq_ignore_ascii_case("0x17cb") {
            continue;
        }
        let mut has_msi = false;
        if let Ok(msi_rd) = fs::read_dir(dev.join("msi_irqs")) {
            for msi in msi_rd.flatten() {
                let name = msi.file_name();
                let s = name.to_string_lossy();
                if let Ok(irq) = s.parse::<u32>() {
                    has_msi = true;
                    let aff = proc_root.join("irq").join(irq.to_string()).join("smp_affinity");
                    if aff.exists() && fs::write(&aff, "2").is_ok() {
                        wrote += 1;
                    }
                }
            }
        }
        if !has_msi {
            if let Ok(irq_s) = fs::read_to_string(dev.join("irq")) {
                if let Ok(irq) = irq_s.trim().parse::<u32>() {
                    if irq > 0 {
                        let aff = proc_root.join("irq").join(irq.to_string()).join("smp_affinity");
                        if aff.exists() && fs::write(&aff, "2").is_ok() {
                            wrote += 1;
                        }
                    }
                }
            }
        }
    }
    wrote
}

/// Apply PON / NPU / PCIe Wi-Fi / WOE IRQ affinity masks under `proc_root`.
pub fn apply_irq_affinities(proc_root: &Path, pci_root: &Path, ncpu: i32) -> (u32, bool) {
    let mut wrote = apply_pcie_wifi_irqs(proc_root, pci_root, ncpu);
    let Ok(text) = fs::read_to_string(proc_root.join("interrupts")) else {
        return (wrote, wrote > 0);
    };
    let plan = plan_irq_affinities(&text, ncpu);
    for (irq, mask) in &plan {
        let aff = proc_root.join("irq").join(irq.to_string()).join("smp_affinity");
        if aff.exists() && fs::write(&aff, format!("{mask:x}")).is_ok() {
            wrote += 1;
        }
    }
    (wrote, wrote > 0)
}

fn pin_threads_in_process(
    proc_root: &Path,
    cpu: &str,
    nice: Option<i32>,
    comm_list: &str,
    kthread_only: bool,
    ops: &dyn ProcessControl,
) -> bool {
    let mut args = vec![
        "cpupin".to_string(),
        "--proc-root".to_string(),
        proc_root.to_string_lossy().into_owned(),
        "--cpu".to_string(),
        cpu.to_string(),
        "--comm".to_string(),
        comm_list.to_string(),
    ];
    if let Some(n) = nice {
        args.push("--nice".to_string());
        args.push(n.to_string());
    }
    if kthread_only {
        args.push("--kthread-only".to_string());
    }
    let mut sink_out = io::sink();
    let mut sink_err = io::sink();
    run_cpupin(&args, ops, &mut sink_out, &mut sink_err) == 0
}

/// Apply full CPU0 control-plane + CPU1 `mt76-tx*` + IRQ isolation.
pub fn apply_isolation(paths: &LowlatPaths, ops: &dyn ProcessControl) -> (bool, bool) {
    let ncpu = ops.num_cpus_online();
    let (_wrote, irq_ok) = apply_irq_affinities(&paths.proc_root, &paths.pci_root, ncpu);
    if ncpu < 2 {
        return (false, irq_ok);
    }
    let c_ok = pin_threads_in_process(
        &paths.proc_root,
        "0",
        Some(5),
        CONTROL_PLANE_COMMS,
        false,
        ops,
    );
    let w_ok = pin_threads_in_process(
        &paths.proc_root,
        "1",
        None,
        WIFI_KTHREAD_COMMS,
        true,
        ops,
    );
    (c_ok && w_ok, irq_ok)
}

/// Restore default throughput AQL and unpin threads to all CPUs (`nice 0`).
pub fn restore_defaults(paths: &LowlatPaths, ops: &dyn ProcessControl) {
    let _ = apply_aql_profile(&paths.aql_root, AqlProfile::Throughput);
    let _ = pin_threads_in_process(
        &paths.proc_root,
        "all",
        None,
        WIFI_KTHREAD_COMMS,
        true,
        ops,
    );
    let _ = pin_threads_in_process(
        &paths.proc_root,
        "all",
        Some(0),
        CONTROL_PLANE_COMMS,
        false,
        ops,
    );
}

fn is_mlo_configured_in_wireless(text: &str) -> bool {
    text.contains("config wifi-iface 'zte_wifi7_mlo'") && text.contains("option mlo '1'")
}

fn read_mlo_live_links() -> Option<u32> {
    let out = Command::new("iw")
        .args(["dev", "zte-mld0", "info"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout);
    let mut links = 0u32;
    for line in s.lines() {
        let t = line.trim();
        if t.starts_with("- link ID ") || (t.starts_with("link ") && t.ends_with(':')) {
            links += 1;
        }
    }
    Some(links)
}

fn try_heal_degraded_mlo(paths: &LowlatPaths) -> bool {
    let wifi7 = sysfs::resolve_path(DEFAULT_WIFI7_BIN);
    if !wifi7.exists() {
        return false;
    }
    let _ = paths;
    Command::new(&wifi7)
        .arg("heal")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn signal_supervisor(paths: &LowlatPaths, sig: c_int) -> bool {
    let Ok(pid_str) = fs::read_to_string(&paths.pid_path) else {
        return false;
    };
    let Ok(pid) = pid_str.trim().parse::<pid_t>() else {
        return false;
    };
    if pid <= 1 {
        return false;
    }
    // Verify PID still belongs to zte-lowlat / zte-core before signaling.
    let comm_path = paths.proc_root.join(pid.to_string()).join("comm");
    if let Ok(comm) = fs::read_to_string(&comm_path) {
        let c = comm.trim();
        if !c.starts_with("zte-") && c != "zwrt-core" {
            return false;
        }
    }
    unsafe { kill(pid, sig) == 0 }
}

fn supervisor_is_alive(paths: &LowlatPaths) -> bool {
    signal_supervisor(paths, 0)
}

fn firewall_flow_offloading_enabled(paths: &LowlatPaths) -> bool {
    let Ok(text) = fs::read_to_string(&paths.firewall_uci_path) else {
        return false;
    };
    let mut in_defaults = false;
    for raw in text.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("config ") {
            let stype = rest.split_ascii_whitespace().next().map(unquote_uci).unwrap_or("");
            in_defaults = stype == "defaults";
            continue;
        }
        if in_defaults {
            if let Some(rest) = line.strip_prefix("option ") {
                let mut toks = rest.splitn(2, char::is_whitespace);
                let key = toks.next().map(unquote_uci).unwrap_or("");
                let val = toks.next().map(unquote_uci).unwrap_or("");
                if key == "flow_offloading" {
                    return matches!(val, "1" | "true" | "yes" | "on");
                }
            }
        }
    }
    false
}

fn trigger_fw4_reload_if_offloading(paths: &LowlatPaths) {
    if !firewall_flow_offloading_enabled(paths) {
        return;
    }
    let fw_init = sysfs::resolve_path("/etc/init.d/firewall");
    let fw4 = sysfs::resolve_path("/sbin/fw4");
    if !fw_init.exists() || !fw4.exists() {
        return;
    }
    let enabled = Command::new(&fw_init)
        .arg("enabled")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if enabled {
        let _ = Command::new(&fw4)
            .arg("reload")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn cmd_supervise(paths: &LowlatPaths) -> i32 {
    STOP_FLAG.store(false, Ordering::SeqCst);
    RELOAD_FLAG.store(false, Ordering::SeqCst);
    WIFI_ADD_FLAG.store(false, Ordering::SeqCst);
    install_signal(SIGTERM, on_stop_signal);
    install_signal(SIGINT, on_stop_signal);
    install_signal(SIGHUP, on_reload_signal);
    install_signal(SIGUSR1, on_wifi_add_signal);

    let _ = fs::remove_file(&paths.stopped_path);
    let my_pid = unsafe { libc_ffi::getpid() };
    let _ = write_atomic_0644(&paths.pid_path, &format!("{my_pid}\n"));

    let ops = LinuxProcessControl;
    let mut sqm_text = fs::read_to_string(&paths.sqm_uci_path).unwrap_or_default();
    let mut mode = parse_aql_mode_from_uci(&sqm_text);
    let mut fsm = AdaptiveAqlFsm::new(mode);

    let (mut cpu_ok, mut irq_ok) = apply_isolation(paths, &ops);
    let _ = apply_aql_profile(&paths.aql_root, fsm.effective());

    let mut mlo_heals = 0u32;
    let mut mlo_degraded_sec = 0u32;
    let mut mlo_cooldown_sec = 0u32;
    let mut mlo_hour_bucket_start = now_unix_sec();
    let mut mlo_heals_in_hour = 0u32;
    let mut fw4_debounce_countdown = 0u32;
    let mut post_fw4_repin_countdown = 0u32;
    let mut uptime_sec = 0u32;
    let mut pin_tick = 0u32;
    let mut flush_tick = 0u32;

    let mut status = LowlatStatus {
        ok: true,
        error: String::new(),
        running: true,
        aql_mode: mode,
        aql_effective: fsm.effective(),
        active_game_flows: 0,
        cpu_isolated: cpu_ok,
        irq_isolated: irq_ok,
        mlo_heals,
        updated_at: now_unix_sec(),
    };
    let _ = write_atomic_0644(&paths.state_path, &format!("{}\n", render_status_json(&status)));

    let mut last_tick = Instant::now();
    while !STOP_FLAG.load(Ordering::Relaxed) && !paths.stopped_path.exists() {
        sleep_1s_interruptible();
        if STOP_FLAG.load(Ordering::Relaxed) || paths.stopped_path.exists() {
            break;
        }
        let elapsed_s = last_tick.elapsed().as_secs().min(60) as u32;
        if elapsed_s > 0 {
            last_tick = Instant::now();
        }
        let dt_sec = elapsed_s.max(1);
        uptime_sec = uptime_sec.saturating_add(dt_sec);
        pin_tick = pin_tick.saturating_add(dt_sec);
        flush_tick = flush_tick.saturating_add(dt_sec);
        if mlo_cooldown_sec > 0 {
            mlo_cooldown_sec = mlo_cooldown_sec.saturating_sub(dt_sec);
        }

        let mut reloaded = RELOAD_FLAG.swap(false, Ordering::SeqCst);
        let wifi_added = WIFI_ADD_FLAG.swap(false, Ordering::SeqCst);
        let mut state_dirty = false;

        if wifi_added {
            // Immediate IRQ + thread pinning on WLAN interface add, plus debounced fw4 flowtable bind.
            let (c_ok, i_ok) = apply_isolation(paths, &ops);
            cpu_ok = c_ok;
            irq_ok = i_ok;
            fw4_debounce_countdown = FW4_DEBOUNCE_SEC;
            state_dirty = true;
        } else if fw4_debounce_countdown > 0 {
            fw4_debounce_countdown -= 1;
            if fw4_debounce_countdown == 0 {
                trigger_fw4_reload_if_offloading(paths);
                reloaded = true;
                post_fw4_repin_countdown = POST_FW4_REPIN_SEC;
            }
        } else if post_fw4_repin_countdown > 0 {
            post_fw4_repin_countdown -= 1;
            if post_fw4_repin_countdown == 0 {
                reloaded = true;
            }
        }

        if reloaded || pin_tick >= PIN_SWEEP_INTERVAL_SEC {
            pin_tick = 0;
            sqm_text = fs::read_to_string(&paths.sqm_uci_path).unwrap_or_default();
            let new_mode = parse_aql_mode_from_uci(&sqm_text);
            if new_mode != mode {
                mode = new_mode;
                state_dirty = true;
            }
            let (c_ok, i_ok) = apply_isolation(paths, &ops);
            if c_ok != cpu_ok || i_ok != irq_ok {
                cpu_ok = c_ok;
                irq_ok = i_ok;
                state_dirty = true;
            }
            if reloaded {
                let (eff, _) = fsm.step(mode, status.active_game_flows, 0);
                let _ = apply_aql_profile(&paths.aql_root, eff);
                state_dirty = true;
            }
        }

        // Adaptive AQL evaluation every second ONLY in `auto` mode (zero wasted scans in fixed modes).
        let active_flows = if mode == AqlMode::Auto {
            let ct_text =
                fs::read_to_string(paths.proc_root.join("net/nf_conntrack")).unwrap_or_default();
            let leases_text = fs::read_to_string(&paths.dhcp_leases_path).unwrap_or_default();
            let arp_text = fs::read_to_string(paths.proc_root.join("net/arp")).unwrap_or_default();
            let vip_ips = resolve_vip_ips(&sqm_text, &leases_text, &arp_text);
            count_active_game_udp_flows(&ct_text, &vip_ips)
        } else {
            0
        };
        if active_flows != status.active_game_flows {
            status.active_game_flows = active_flows;
            state_dirty = true;
        }

        let (eff, transitioned) = fsm.step(mode, active_flows, dt_sec);
        if transitioned {
            let _ = apply_aql_profile(&paths.aql_root, eff);
            state_dirty = true;
        }

        // MLO single-link watchdog (every 5s, outside startup grace and cooldown).
        if uptime_sec >= MLO_START_GRACE_SEC && mlo_cooldown_sec == 0 && (uptime_sec % 5 == 0) {
            let now = now_unix_sec();
            if now.saturating_sub(mlo_hour_bucket_start) >= 3600 {
                mlo_hour_bucket_start = now;
                mlo_heals_in_hour = 0;
            }
            let wireless_text = fs::read_to_string(&paths.wireless_uci_path).unwrap_or_default();
            if is_mlo_configured_in_wireless(&wireless_text) && mlo_heals_in_hour < MLO_HEAL_MAX_PER_HOUR {
                if read_mlo_live_links() == Some(1) {
                    mlo_degraded_sec = mlo_degraded_sec.saturating_add(5);
                    if mlo_degraded_sec >= MLO_DEGRADED_TRIGGER_SEC {
                        mlo_degraded_sec = 0;
                        mlo_cooldown_sec = MLO_HEAL_COOLDOWN_SEC;
                        if try_heal_degraded_mlo(paths) {
                            mlo_heals = mlo_heals.saturating_add(1);
                            mlo_heals_in_hour = mlo_heals_in_hour.saturating_add(1);
                            state_dirty = true;
                        }
                    }
                } else {
                    mlo_degraded_sec = 0;
                }
            } else {
                mlo_degraded_sec = 0;
            }
        }

        if state_dirty || flush_tick >= STATE_FLUSH_INTERVAL_SEC {
            flush_tick = 0;
            status.aql_mode = mode;
            status.aql_effective = eff;
            status.cpu_isolated = cpu_ok;
            status.irq_isolated = irq_ok;
            status.mlo_heals = mlo_heals;
            status.updated_at = now_unix_sec();
            let _ = write_atomic_0644(
                &paths.state_path,
                &format!("{}\n", render_status_json(&status)),
            );
        }
    }

    // Clean shutdown: restore defaults and mark stopped.
    let _ = fs::write(&paths.stopped_path, "");
    restore_defaults(paths, &ops);
    let _ = fs::remove_file(&paths.pid_path);
    status.running = false;
    status.aql_effective = AqlProfile::Throughput;
    status.cpu_isolated = false;
    status.irq_isolated = false;
    status.updated_at = now_unix_sec();
    let _ = write_atomic_0644(&paths.state_path, &format!("{}\n", render_status_json(&status)));
    0
}

fn cmd_status(paths: &LowlatPaths) -> i32 {
    if let Ok(raw) = fs::read_to_string(&paths.state_path) {
        let trimmed = raw.trim();
        if trimmed.starts_with('{') && trimmed.ends_with('}') {
            // If supervisor PID died unexpectedly while JSON still claims running:true, fix it.
            if trimmed.contains("\"running\":true") && !supervisor_is_alive(paths) {
                let sqm_text = fs::read_to_string(&paths.sqm_uci_path).unwrap_or_default();
                let mode = parse_aql_mode_from_uci(&sqm_text);
                let st = LowlatStatus {
                    ok: true,
                    error: String::new(),
                    running: false,
                    aql_mode: mode,
                    aql_effective: match mode {
                        AqlMode::Gaming => AqlProfile::Gaming,
                        AqlMode::Auto | AqlMode::Throughput => AqlProfile::Throughput,
                    },
                    active_game_flows: 0,
                    cpu_isolated: false,
                    irq_isolated: false,
                    mlo_heals: 0,
                    updated_at: now_unix_sec(),
                };
                println!("{}", render_status_json(&st));
                return 0;
            }
            println!("{trimmed}");
            return 0;
        }
    }
    let sqm_text = fs::read_to_string(&paths.sqm_uci_path).unwrap_or_default();
    let mode = parse_aql_mode_from_uci(&sqm_text);
    let st = LowlatStatus {
        ok: true,
        error: String::new(),
        running: supervisor_is_alive(paths),
        aql_mode: mode,
        aql_effective: match mode {
            AqlMode::Gaming => AqlProfile::Gaming,
            AqlMode::Auto | AqlMode::Throughput => AqlProfile::Throughput,
        },
        active_game_flows: 0,
        cpu_isolated: false,
        irq_isolated: false,
        mlo_heals: 0,
        updated_at: now_unix_sec(),
    };
    println!("{}", render_status_json(&st));
    0
}

fn cmd_set_aql(paths: &LowlatPaths, mode_str: &str) -> i32 {
    let Some(mode) = AqlMode::parse(mode_str) else {
        let st = LowlatStatus {
            ok: false,
            error: format!("不支持的 AQL 模式: {mode_str}（可选 auto / gaming / throughput）"),
            ..LowlatStatus::default()
        };
        println!("{}", render_status_json(&st));
        return 1;
    };

    if let Err(err) = persist_aql_mode(paths, mode) {
        let st = LowlatStatus {
            ok: false,
            error: err,
            ..LowlatStatus::default()
        };
        println!("{}", render_status_json(&st));
        return 1;
    }

    // Apply immediately so caller gets instant hardware transition + readback.
    let sqm_text = fs::read_to_string(&paths.sqm_uci_path).unwrap_or_default();
    let ct_text =
        fs::read_to_string(paths.proc_root.join("net/nf_conntrack")).unwrap_or_default();
    let leases_text = fs::read_to_string(&paths.dhcp_leases_path).unwrap_or_default();
    let arp_text = fs::read_to_string(paths.proc_root.join("net/arp")).unwrap_or_default();
    let vip_ips = resolve_vip_ips(&sqm_text, &leases_text, &arp_text);
    let active_flows = count_active_game_udp_flows(&ct_text, &vip_ips);

    let effective = match mode {
        AqlMode::Gaming => AqlProfile::Gaming,
        AqlMode::Throughput => AqlProfile::Throughput,
        AqlMode::Auto => {
            if active_flows > 0 {
                AqlProfile::Gaming
            } else {
                AqlProfile::Throughput
            }
        }
    };
    let _ = apply_aql_profile(&paths.aql_root, effective);

    let running = signal_supervisor(paths, SIGHUP);
    let st = LowlatStatus {
        ok: true,
        error: String::new(),
        running,
        aql_mode: mode,
        aql_effective: effective,
        active_game_flows: active_flows,
        cpu_isolated: running,
        irq_isolated: running,
        mlo_heals: 0,
        updated_at: now_unix_sec(),
    };
    let rendered = render_status_json(&st);
    let _ = write_atomic_0644(&paths.state_path, &format!("{rendered}\n"));
    println!("{rendered}");
    0
}

fn cmd_apply_once(paths: &LowlatPaths) -> i32 {
    if paths.stopped_path.exists() {
        return 0;
    }
    let ops = LinuxProcessControl;
    let sqm_text = fs::read_to_string(&paths.sqm_uci_path).unwrap_or_default();
    let mode = parse_aql_mode_from_uci(&sqm_text);
    let (cpu_ok, irq_ok) = apply_isolation(paths, &ops);
    let eff = match mode {
        AqlMode::Gaming => AqlProfile::Gaming,
        AqlMode::Auto | AqlMode::Throughput => AqlProfile::Throughput,
    };
    let _ = apply_aql_profile(&paths.aql_root, eff);
    let st = LowlatStatus {
        ok: true,
        error: String::new(),
        running: supervisor_is_alive(paths),
        aql_mode: mode,
        aql_effective: eff,
        active_game_flows: 0,
        cpu_isolated: cpu_ok,
        irq_isolated: irq_ok,
        mlo_heals: 0,
        updated_at: now_unix_sec(),
    };
    let _ = write_atomic_0644(&paths.state_path, &format!("{}\n", render_status_json(&st)));
    0
}

fn cmd_reload(paths: &LowlatPaths) -> i32 {
    if paths.stopped_path.exists() {
        return 0;
    }
    if signal_supervisor(paths, SIGHUP) {
        return 0;
    }
    cmd_apply_once(paths)
}

fn cmd_restore(paths: &LowlatPaths) -> i32 {
    let _ = fs::write(&paths.stopped_path, "");
    let _ = signal_supervisor(paths, SIGTERM);
    let ops = LinuxProcessControl;
    restore_defaults(paths, &ops);
    let sqm_text = fs::read_to_string(&paths.sqm_uci_path).unwrap_or_default();
    let mode = parse_aql_mode_from_uci(&sqm_text);
    let st = LowlatStatus {
        ok: true,
        error: String::new(),
        running: false,
        aql_mode: mode,
        aql_effective: AqlProfile::Throughput,
        active_game_flows: 0,
        cpu_isolated: false,
        irq_isolated: false,
        mlo_heals: 0,
        updated_at: now_unix_sec(),
    };
    let _ = write_atomic_0644(&paths.state_path, &format!("{}\n", render_status_json(&st)));
    0
}

fn cmd_notify_wifi_add(paths: &LowlatPaths, fw4_only: bool) -> i32 {
    let apply_lowlat = !fw4_only && !paths.stopped_path.exists();
    if apply_lowlat {
        let _ = cmd_apply_once(paths);
    }
    if !fw4_only && signal_supervisor(paths, SIGUSR1) {
        return 0;
    }
    // Fallback if supervisor is not running (or fw4-only when g100s-lowlat is disabled/stopped):
    // bind flowtable directly without re-enabling lowlat pinning/AQL.
    trigger_fw4_reload_if_offloading(paths);
    if apply_lowlat {
        let _ = cmd_apply_once(paths);
    }
    0
}

/// Entrypoint for `/usr/sbin/zte-lowlat` (C-style `args[0]` = applet name).
pub fn main_zte_lowlat(args: &[String]) -> i32 {
    let paths = LowlatPaths::from_env();
    let sub = args.get(1).map(|s| s.as_str()).unwrap_or("status");
    match sub {
        "daemon" | "supervise" => cmd_supervise(&paths),
        "status" => cmd_status(&paths),
        "apply-once" | "apply" => {
            let _ = fs::remove_file(&paths.stopped_path);
            cmd_apply_once(&paths)
        }
        "reload" | "signal-reload" => cmd_reload(&paths),
        "notify-wifi-add" => {
            let fw4_only = args.get(2).map(|s| s.as_str()) == Some("--fw4-only");
            cmd_notify_wifi_add(&paths, fw4_only)
        }
        "restore" | "stop" => cmd_restore(&paths),
        "set-aql" => {
            let mode = args.get(2).map(|s| s.as_str()).unwrap_or("");
            cmd_set_aql(&paths, mode)
        }
        "-h" | "--help" => {
            println!("Usage: zte-lowlat <daemon|status|apply-once|reload|notify-wifi-add|stop|set-aql <auto|gaming|throughput>>");
            0
        }
        other => {
            eprintln!("zte-lowlat: unknown subcommand: {other}");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive_aql_hysteresis_2s_enter_20s_exit_no_flapping() {
        let mut fsm = AdaptiveAqlFsm::new(AqlMode::Auto);
        assert_eq!(fsm.effective(), AqlProfile::Throughput);

        // 1s blip must NOT trigger gaming mode.
        assert_eq!(fsm.step(AqlMode::Auto, 1, 1), (AqlProfile::Throughput, false));
        assert_eq!(fsm.step(AqlMode::Auto, 0, 1), (AqlProfile::Throughput, false));

        // 2 consecutive seconds enters gaming mode cleanly.
        assert_eq!(fsm.step(AqlMode::Auto, 2, 1), (AqlProfile::Throughput, false));
        assert_eq!(fsm.step(AqlMode::Auto, 2, 1), (AqlProfile::Gaming, true));

        // 19s idle followed by 1s active packet resets exit hysteresis (zero flapping).
        for _ in 0..19 {
            assert_eq!(fsm.step(AqlMode::Auto, 0, 1), (AqlProfile::Gaming, false));
        }
        assert_eq!(fsm.step(AqlMode::Auto, 1, 1), (AqlProfile::Gaming, false));

        // Full 20s idle returns cleanly to throughput mode.
        for _ in 0..19 {
            assert_eq!(fsm.step(AqlMode::Auto, 0, 1), (AqlProfile::Gaming, false));
        }
        assert_eq!(fsm.step(AqlMode::Auto, 0, 1), (AqlProfile::Throughput, true));

        // Explicit overrides take effect immediately.
        assert_eq!(fsm.step(AqlMode::Gaming, 0, 1), (AqlProfile::Gaming, true));
        assert_eq!(fsm.step(AqlMode::Throughput, 5, 1), (AqlProfile::Throughput, true));
    }

    #[test]
    fn conntrack_game_detector_matches_sqm_mark_and_vip_ignores_dns_quic() {
        let ct = "\
ipv4     2 udp      17 175 src=192.168.1.139 dst=119.29.29.29 sport=51000 dport=53 packets=2 bytes=140 src=119.29.29.29 dst=192.168.1.139 sport=53 dport=51000 packets=2 bytes=220 [ASSURED] mark=0x535138d9 use=2\n\
ipv4     2 udp      17 175 src=192.168.1.139 dst=14.215.177.38 sport=52000 dport=443 packets=20 bytes=8000 src=14.215.177.38 dst=192.168.1.139 sport=443 dport=52000 packets=20 bytes=9000 [ASSURED] mark=0x535138d9 use=2\n\
ipv4     2 udp      17 175 src=192.168.1.139 dst=101.32.10.20 sport=53000 dport=10012 packets=120 bytes=9600 src=101.32.10.20 dst=192.168.1.139 sport=10012 dport=53000 packets=120 bytes=14000 [ASSURED] mark=0x535138d9 use=2\n\
ipv4     2 udp      17 29 src=192.168.1.139 dst=101.32.10.21 sport=53001 dport=10013 packets=1 bytes=64 [UNREPLIED] src=101.32.10.21 dst=192.168.1.139 sport=10013 dport=53001 packets=0 bytes=0 mark=0x535138d9 use=2\n\
ipv4     2 udp      17 175 src=192.168.1.196 dst=113.96.10.5 sport=55555 dport=17500 packets=90 bytes=7200 src=113.96.10.5 dst=192.168.1.196 sport=17500 dport=55555 packets=90 bytes=8100 [ASSURED] mark=0 use=2\n\
ipv4     2 tcp      6 432000 ESTABLISHED src=192.168.1.139 dst=101.32.10.20 sport=50000 dport=443 packets=10 bytes=1000 mark=0x535138d9 use=2\n";

        let vip_ips = vec!["192.168.1.196".to_string()];
        // Matches 192.168.1.139:10012 (SQM Q1 mark) + 192.168.1.196:17500 (VIP IP).
        // Excludes DNS :53, QUIC :443, UNREPLIED :10013, and TCP.
        assert_eq!(count_active_game_udp_flows(ct, &vip_ips), 2);
    }

    #[test]
    fn vip_ip_resolution_follows_apple_hostname_mac_rotation() {
        let uci = "\
config wan 'wan'\n\
\toption aql_mode 'auto'\n\
config mac_policy 'ipad_vip'\n\
\toption enabled '1'\n\
\toption mode 'vip'\n\
\toption hostname 'iPad'\n\
\toption mac 'aa:bb:cc:dd:ee:01'\n";
        let leases = "\
1765891000 aa:bb:cc:dd:ee:01 192.168.1.141 iPad *\n\
1765899999 aa:bb:cc:dd:ff:ae 192.168.1.139 iPad *\n";
        let ips = resolve_vip_ips(uci, leases, "");
        assert_eq!(ips, vec!["192.168.1.139".to_string()]);
    }

    #[test]
    fn irq_plan_and_aql_sysfs_apply_and_uci_rewrite() {
        let interrupts = "\
 37: 100 0 GICv3 69 Level zx279133-pon\n\
 38: 0 500 GICv3 70 Level mt7996e\n\
 44: 10 0 GICv3 76 Level zx-woe-tx\n\
 45: 0 900 GICv3 77 Level zx-woe-rx\n";
        assert_eq!(
            plan_irq_affinities(interrupts, 2),
            vec![(37, 1), (38, 2), (44, 1), (45, 2)]
        );
        assert_eq!(
            plan_irq_affinities(interrupts, 4),
            vec![(37, 1), (38, 2), (44, 4), (45, 2)]
        );

        let tmp = env::temp_dir().join(format!("zte_lowlat_test_{}", std::process::id()));
        let phy0 = tmp.join("phy0");
        fs::create_dir_all(&phy0).unwrap();
        let lim = phy0.join("aql_txq_limit");
        let thr = phy0.join("aql_threshold");
        fs::File::create(&lim).unwrap();
        fs::File::create(&thr).unwrap();

        assert_eq!(apply_aql_profile(&tmp, AqlProfile::Gaming), 1);
        assert_eq!(fs::read_to_string(&thr).unwrap().trim(), "12000");
        assert_eq!(fs::read_to_string(&lim).unwrap().trim(), "3 1500 3000");

        assert_eq!(apply_aql_profile(&tmp, AqlProfile::Throughput), 1);
        assert_eq!(fs::read_to_string(&thr).unwrap().trim(), "24000");
        assert_eq!(fs::read_to_string(&lim).unwrap().trim(), "3 5000 12000");

        let rewritten = rewrite_aql_mode_in_uci("config wan 'wan'\n\toption enabled '1'\n", AqlMode::Gaming);
        assert_eq!(parse_aql_mode_from_uci(&rewritten), AqlMode::Gaming);
        let rewritten2 = rewrite_aql_mode_in_uci(&rewritten, AqlMode::Auto);
        assert_eq!(parse_aql_mode_from_uci(&rewritten2), AqlMode::Auto);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn stopped_guard_blocks_reload_and_fw4_only_never_clears_stopped() {
        let tmp = env::temp_dir().join(format!("zte_lowlat_stop_guard_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let aql_root = tmp.join("aql");
        let phy0 = aql_root.join("phy0");
        let proc_root = tmp.join("proc");
        fs::create_dir_all(&phy0).unwrap();
        fs::create_dir_all(&proc_root).unwrap();
        fs::write(phy0.join("aql_txq_limit"), "").unwrap();
        fs::write(phy0.join("aql_threshold"), "12000\n").unwrap();
        let sqm_uci = tmp.join("sqm-npu");
        fs::write(&sqm_uci, "config wan 'wan'\n\toption aql_mode 'gaming'\n").unwrap();
        let paths = LowlatPaths {
            state_path: tmp.join("zte-lowlat.json"),
            pid_path: tmp.join("zte-lowlat.pid"),
            stopped_path: tmp.join("g100s-lowlat.stopped"),
            aql_root: aql_root.clone(),
            proc_root,
            pci_root: tmp.join("pci"),
            sqm_uci_path: sqm_uci.clone(),
            firewall_uci_path: tmp.join("firewall"),
            wireless_uci_path: tmp.join("wireless"),
            dhcp_leases_path: tmp.join("dhcp.leases"),
        };

        // 1. stop sets stopped marker and restores throughput AQL (24000).
        assert_eq!(cmd_restore(&paths), 0);
        assert!(paths.stopped_path.exists());
        assert_eq!(fs::read_to_string(phy0.join("aql_threshold")).unwrap().trim(), "24000");

        // 2. reload while stopped MUST NOT clear stopped marker or re-apply gaming AQL (12000).
        assert_eq!(cmd_reload(&paths), 0);
        assert!(paths.stopped_path.exists());
        assert_eq!(fs::read_to_string(phy0.join("aql_threshold")).unwrap().trim(), "24000");

        // 3. notify-wifi-add --fw4-only MUST NOT clear stopped marker or re-apply gaming AQL.
        assert_eq!(cmd_notify_wifi_add(&paths, true), 0);
        assert!(paths.stopped_path.exists());
        assert_eq!(fs::read_to_string(phy0.join("aql_threshold")).unwrap().trim(), "24000");

        // 4. Clearing stopped marker + apply-once applies gaming AQL (12000).
        let _ = fs::remove_file(&paths.stopped_path);
        assert_eq!(cmd_apply_once(&paths), 0);
        assert!(!paths.stopped_path.exists());
        assert_eq!(fs::read_to_string(phy0.join("aql_threshold")).unwrap().trim(), "12000");

        // 5. set-aql auto persists UCI and updates state JSON atomically.
        assert_eq!(cmd_set_aql(&paths, "auto"), 0);
        let uci_after = fs::read_to_string(&sqm_uci).unwrap();
        assert_eq!(parse_aql_mode_from_uci(&uci_after), AqlMode::Auto);
        let st_json = fs::read_to_string(&paths.state_path).unwrap();
        assert!(st_json.contains("\"ok\":true"));
        assert!(st_json.contains("\"aql_mode\":\"auto\""));

        // 6. Invalid AQL mode returns rc=1 and error JSON.
        assert_eq!(cmd_set_aql(&paths, "turbo"), 1);

        let _ = fs::remove_dir_all(&tmp);
    }
}
