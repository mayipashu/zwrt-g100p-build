// SPDX-License-Identifier: GPL-2.0-only
//! Decoupled `McpBackend` trait + standalone `LiveSystemBackend` reading
//! `/run/zwrt/*.json`, `/proc`, `/sys`, `/sys/kernel/debug`, `/var/run/zte-pon.shm`,
//! and `/etc/zwrt/config.toml`.

use crate::json_parse::{parse_json, JsonValue};
use std::fs;
use std::io::BufRead;
use std::mem::size_of;
use std::os::raw::c_void;
use std::path::{Path, PathBuf};
use std::ptr;
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{
    self, cstr_from_buf, MAP_FAILED, MAP_SHARED, O_CLOEXEC, O_RDONLY, PROT_READ,
};
use zte_sys::sysfs;
use zte_sys::uapi_shm::{
    shm_read_snapshot, zte_pon_shm, ZTE_PON_SHM_DBM_INVALID, ZTE_PON_SHM_HIST_LEN,
    ZTE_PON_SHM_PATH,
};

#[derive(Clone, Debug)]
pub struct WriteApplyResult {
    /// Human-readable summary of staged mutation.
    pub summary: String,
    /// Structured JSON payload describing the applied change/diff.
    pub details_json: String,
    /// Opaque rollback snapshot passed back into `rollback_tx` on timeout or rollback.
    pub rollback_snapshot: String,
}

#[derive(Clone, Debug)]
pub struct IntentParams {
    pub intent: String,
    pub notes: String,
}

#[derive(Clone, Debug)]
pub struct PinGamingParams {
    pub mac: Option<String>,
    pub ip: Option<String>,
    pub dscp: u8,
    pub queue: u8,
    pub label: String,
}

#[derive(Clone, Debug)]
pub struct SwitchWanParams {
    pub mode: String,
    pub primary_wan: Option<String>,
    pub flush_zcam: bool,
}

#[derive(Clone, Debug)]
pub struct WifiChannelOptParams {
    pub band: String,
    pub channel: Option<u16>,
    pub width_mhz: Option<u16>,
}

#[derive(Clone, Debug)]
pub struct QuarantineParams {
    pub mac: Option<String>,
    pub ip: Option<String>,
    pub reason: String,
    pub duration_secs: u64,
}

/// Decoupled backend trait implemented by `LiveSystemBackend` (standalone default)
/// or wired directly to `zwrt-txcfg`/`zwrt-flight`/`zwrt-netd`/`zwrt-wifid`/`zte-mesh`/`zte-miniolt`
/// inside `zte-core-bin`.
pub trait McpBackend: Send + Sync {
    // --- 9 Read Tools ---
    fn get_pipeline_xray(&self) -> Result<String, String>;
    fn get_npu_zcam_stats(&self) -> Result<String, String>;
    fn get_wifi_woe_clients(&self) -> Result<String, String>;
    fn get_optical_health(&self) -> Result<String, String>;
    fn get_fttr_topology(&self) -> Result<String, String>;
    fn get_flight_recorder_events(
        &self,
        limit: usize,
        kind_filter: Option<&str>,
    ) -> Result<String, String>;
    fn get_sqm_bufferbloat(&self) -> Result<String, String>;
    fn get_memory_budget(&self) -> Result<String, String>;
    fn get_mesh_nodes(&self) -> Result<String, String>;

    // --- 5 Mutating Write Tools (always wrapped in 60s commit-confirmed guard) ---
    fn apply_intent_policy(&self, params: &IntentParams) -> Result<WriteApplyResult, String>;
    fn pin_gaming_client(&self, params: &PinGamingParams) -> Result<WriteApplyResult, String>;
    fn switch_wan_policy(&self, params: &SwitchWanParams) -> Result<WriteApplyResult, String>;
    fn trigger_wifi_channel_opt(
        &self,
        params: &WifiChannelOptParams,
    ) -> Result<WriteApplyResult, String>;
    fn quarantine_client(&self, params: &QuarantineParams) -> Result<WriteApplyResult, String>;

    // --- Transaction Lifecycle Hooks ---
    fn confirm_tx(&self, tx_id: &str, tool_name: &str) -> Result<String, String>;
    fn rollback_tx(
        &self,
        tx_id: &str,
        tool_name: &str,
        rollback_snapshot: &str,
    ) -> Result<String, String>;

    // --- Resource Reads ---
    fn read_config_toml(&self) -> Result<String, String>;
}

/// Standalone production/test backend reading live `/run/zwrt`, `/proc`, `/sys`,
/// `/sys/kernel/debug`, `/var/run/zte-pon.shm`, and `/etc/zwrt/config.toml`.
pub struct LiveSystemBackend {
    sysroot: Option<PathBuf>,
    state_dir: PathBuf,
}

impl Default for LiveSystemBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl LiveSystemBackend {
    pub fn new() -> Self {
        Self {
            sysroot: None,
            state_dir: sysfs::resolve_path("/run/zwrt/mcp"),
        }
    }

    pub fn with_paths(sysroot: Option<PathBuf>, state_dir: PathBuf) -> Self {
        Self { sysroot, state_dir }
    }

    pub fn resolve(&self, abs_path: &str) -> PathBuf {
        if let Some(root) = &self.sysroot {
            root.join(abs_path.trim_start_matches('/'))
        } else {
            sysfs::resolve_path(abs_path)
        }
    }

    fn read_text(&self, abs_path: &str) -> Option<String> {
        fs::read_to_string(self.resolve(abs_path)).ok()
    }

    fn read_trimmed(&self, abs_path: &str) -> Option<String> {
        self.read_text(abs_path).map(|s| s.trim().to_string())
    }

    fn read_u64(&self, abs_path: &str) -> Option<u64> {
        self.read_trimmed(abs_path)?.parse::<u64>().ok()
    }

    fn read_json_or_default(&self, abs_path: &str, default_json: &str) -> String {
        if let Some(text) = self.read_text(abs_path) {
            let t = text.trim();
            if matches!(
                parse_json(t),
                Ok(JsonValue::Object(_)) | Ok(JsonValue::Array(_))
            ) {
                return t.to_string();
            }
        }
        default_json.to_string()
    }

    fn read_pon_shm(&self) -> Option<zte_pon_shm> {
        let p = self.resolve(ZTE_PON_SHM_PATH);
        let p_str = p.to_str()?;
        let fd = libc_ffi::open_path(p_str, O_RDONLY | O_CLOEXEC, 0).ok()?;
        let meta = fs::metadata(&p).ok();
        let sz = size_of::<zte_pon_shm>();
        let valid_len = meta.map(|m| (m.len() as usize) >= sz).unwrap_or(false);
        if !valid_len {
            unsafe { libc_ffi::close(fd) };
            return None;
        }
        let m = unsafe { libc_ffi::mmap(ptr::null_mut(), sz, PROT_READ, MAP_SHARED, fd, 0) };
        if m == MAP_FAILED {
            unsafe { libc_ffi::close(fd) };
            return None;
        }
        let snap = unsafe { shm_read_snapshot(m as *const zte_pon_shm) };
        unsafe {
            libc_ffi::munmap(m as *mut c_void, sz);
            libc_ffi::close(fd);
        }
        snap
    }

    fn read_flow_debug(&self) -> FlowDebug {
        let preferred = "/sys/kernel/debug/zx279133-flows-19000000.ethernet";
        let text = self.read_text(preferred).or_else(|| {
            let dbg_dir = self.resolve("/sys/kernel/debug");
            let entries = fs::read_dir(dbg_dir).ok()?;
            for ent in entries.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if name.starts_with("zx279133-flows-") {
                    if let Ok(s) = fs::read_to_string(ent.path()) {
                        return Some(s);
                    }
                }
            }
            None
        });
        match text {
            Some(t) => parse_flow_debug(&t),
            None => FlowDebug::default(),
        }
    }

    fn read_wifi_debug(&self) -> WifiDebug {
        self.read_text("/sys/kernel/debug/zx279133_wifi")
            .map(|t| parse_wifi_debug(&t))
            .unwrap_or_default()
    }

    fn read_l2br_debug(&self) -> L2brDebug {
        self.read_text("/sys/kernel/debug/zx279133-l2br")
            .map(|t| parse_l2br_debug(&t))
            .unwrap_or_default()
    }

    fn read_conntrack(&self) -> ConntrackCounts {
        let p = self.resolve("/proc/net/nf_conntrack");
        let Ok(file) = fs::File::open(p) else {
            return ConntrackCounts::default();
        };
        let mut reader = std::io::BufReader::new(file);
        let mut line = String::with_capacity(256);
        let mut out = ConntrackCounts::default();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    if out.total >= 8192 {
                        out.truncated = true;
                        break;
                    }
                    out.total += 1;
                    if line.contains("[HW_OFFLOAD]") {
                        out.hw_offload += 1;
                        out.offload += 1;
                    } else if line.contains("[OFFLOAD]") {
                        out.offload += 1;
                    }
                }
                Err(_) => break,
            }
        }
        out
    }

    fn read_tcp_ext(&self) -> TcpExtStats {
        self.read_text("/proc/net/netstat")
            .map(|t| parse_netstat_tcp_ext(&t))
            .unwrap_or_default()
    }

    fn read_hwmon_temps(&self) -> (Option<f64>, Option<f64>, Option<f64>) {
        let mut cpu = None;
        let mut w24 = None;
        let mut w5 = None;
        let hwdir = self.resolve("/sys/class/hwmon");
        if let Ok(entries) = fs::read_dir(hwdir) {
            for ent in entries.flatten() {
                let path = ent.path();
                let name = fs::read_to_string(path.join("name"))
                    .ok()
                    .map(|s| s.trim().to_string());
                let raw = fs::read_to_string(path.join("temp1_input"))
                    .ok()
                    .and_then(|s| s.trim().parse::<i64>().ok());
                if let (Some(n), Some(mdeg)) = (name, raw) {
                    let c = (mdeg as f64) / 1000.0;
                    match n.as_str() {
                        "zx279133_pvt" => cpu = Some(c),
                        "mt7996_phy0.0" => w24 = Some(c),
                        "mt7996_phy0.1" => w5 = Some(c),
                        _ => {}
                    }
                }
            }
        }
        if cpu.is_none() {
            if let Some(raw) = self
                .read_trimmed("/sys/class/thermal/thermal_zone0/temp")
                .and_then(|s| s.parse::<i64>().ok())
            {
                cpu = Some((raw as f64) / 1000.0);
            }
        }
        (cpu, w24, w5)
    }

    fn read_mem_details(&self) -> MemBudget {
        let mut out = MemBudget::default();
        if let Some(mi) = self.read_text("/proc/meminfo") {
            for line in mi.lines() {
                let mut parts = line.split_ascii_whitespace();
                let Some(k) = parts.next() else { continue };
                let Some(v) = parts.next().and_then(|s| s.parse::<u64>().ok()) else {
                    continue;
                };
                match k {
                    "MemTotal:" => out.total_kb = v,
                    "MemFree:" => out.free_kb = v,
                    "MemAvailable:" => out.avail_kb = v,
                    "Buffers:" => out.buffers_kb = v,
                    "Cached:" => out.cached_kb = v,
                    "Slab:" => out.slab_kb = v,
                    _ => {}
                }
            }
            out.used_kb = out.total_kb.saturating_sub(out.avail_kb);
        }
        if let Some(mm) = self.read_trimmed("/sys/block/zram0/mm_stat") {
            let cols: Vec<u64> = mm
                .split_ascii_whitespace()
                .filter_map(|t| t.parse::<u64>().ok())
                .collect();
            if cols.len() >= 3 {
                out.zram_orig_kb = cols[0] / 1024;
                out.zram_compr_kb = cols[1] / 1024;
                out.zram_mem_used_kb = cols[2] / 1024;
            }
        }
        if let Some(sw) = self.read_text("/proc/swaps") {
            for line in sw.lines() {
                if !line.contains("zram") {
                    continue;
                }
                let cols: Vec<&str> = line.split_ascii_whitespace().collect();
                if cols.len() >= 4 {
                    out.zram_swap_total_kb = out
                        .zram_swap_total_kb
                        .saturating_add(cols[2].parse::<u64>().unwrap_or(0));
                    out.zram_swap_used_kb = out
                        .zram_swap_used_kb
                        .saturating_add(cols[3].parse::<u64>().unwrap_or(0));
                }
            }
        }
        out.cgroup_system_core_kb = self
            .read_u64("/sys/fs/cgroup/system-core/memory.current")
            .map(|b| b / 1024);
        out.cgroup_apps_optional_kb = self
            .read_u64("/sys/fs/cgroup/apps-optional/memory.current")
            .map(|b| b / 1024);
        out.cgroup_apps_max_kb = self
            .read_u64("/sys/fs/cgroup/apps-optional/memory.max")
            .map(|b| b / 1024);
        if let Some(st) = self.read_text("/proc/self/status") {
            for line in st.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    if let Some(v) = rest.split_ascii_whitespace().next().and_then(|s| s.parse::<u64>().ok()) {
                        out.self_rss_kb = v;
                    }
                    break;
                }
            }
        }
        out
    }

    fn policy_file_path(&self) -> PathBuf {
        self.state_dir.join("active-policy.json")
    }

    fn stage_policy_mutation(
        &self,
        action_key: &str,
        action_payload_json: &str,
        summary: String,
    ) -> Result<WriteApplyResult, String> {
        fs::create_dir_all(&self.state_dir)
            .map_err(|e| format!("failed to create state dir {}: {e}", self.state_dir.display()))?;
        let policy_path = self.policy_file_path();
        let prev_snapshot = fs::read_to_string(&policy_path).unwrap_or_else(|_| "{}".to_string());

        let mut w = JsonWriter::with_capacity(action_payload_json.len() + 128);
        w.begin_obj();
        w.kv_str("action", action_key);
        w.kv_u64("staged_epoch", libc_ffi::realtime_sec());
        w.kv_bool("confirmed", false);
        w.kv_raw("params", action_payload_json);
        w.end_obj();
        let staged_json = w.into_string();

        let tmp = self.state_dir.join("active-policy.json.tmp");
        fs::write(&tmp, &staged_json)
            .map_err(|e| format!("failed to write staged policy: {e}"))?;
        fs::rename(&tmp, &policy_path)
            .map_err(|e| format!("failed to commit staged policy: {e}"))?;

        Ok(WriteApplyResult {
            summary,
            details_json: staged_json,
            rollback_snapshot: prev_snapshot,
        })
    }
}

impl McpBackend for LiveSystemBackend {
    fn get_pipeline_xray(&self) -> Result<String, String> {
        let flows = self.read_flow_debug();
        let wifi = self.read_wifi_debug();
        let l2br = self.read_l2br_debug();
        let ct = self.read_conntrack();
        let tcp = self.read_tcp_ext();
        let mem = self.read_mem_details();
        let (cpu_t, w24_t, w5_t) = self.read_hwmon_temps();
        let shm = self.read_pon_shm();
        let net_state = self.read_json_or_default("/run/zwrt/net-state.json", "{}");
        let boot_timing = self.read_json_or_default("/run/zwrt/boot-timing.json", "{}");
        let board = self
            .read_trimmed("/proc/device-tree/compatible")
            .map(|s| s.split('\0').next().unwrap_or("unknown").to_string())
            .unwrap_or_else(|| "zte,g100s-17n3".to_string());
        let offload_pct = if ct.total > 0 {
            (ct.offload as f64) * 100.0 / (ct.total as f64)
        } else {
            0.0
        };

        let mut w = JsonWriter::with_capacity(2048);
        w.begin_obj();
        w.kv_u64("timestamp_ms", libc_ffi::monotonic_ms());
        w.kv_str("board", &board);
        w.key_obj("pipeline");
        w.kv_u64("zcam_used", flows.zcam_used);
        w.kv_u64("zcam_pending", flows.pending);
        w.kv_u64("zcam_error", flows.error);
        w.kv_u64("hw_flows", flows.hw_flows);
        w.kv_bool("l2br_ppu_armed", l2br.ppu_armed);
        w.kv_u64("l2br_entries", l2br.entries);
        w.kv_bool("woe_enabled", wifi.woe_enabled);
        w.kv_str("woe_mode", &wifi.mode);
        w.kv_u64("woe_stas", wifi.stas);
        w.kv_u64("conntrack_total", ct.total);
        w.kv_u64("conntrack_offload", ct.offload);
        w.kv_u64("conntrack_hw", ct.hw_offload);
        w.kv_f64("offload_rate_pct", offload_pct, 2);
        w.kv_u64("tcp_ofo_queue", tcp.ofo_queue);
        w.kv_u64("tcp_ofo_drop", tcp.ofo_drop);
        w.end_obj();

        w.key_obj("thermals_c");
        match cpu_t {
            Some(v) => w.kv_f64("cpu", v, 1),
            None => w.kv_null("cpu"),
        }
        match w24_t {
            Some(v) => w.kv_f64("wifi_2g", v, 1),
            None => w.kv_null("wifi_2g"),
        }
        match w5_t {
            Some(v) => w.kv_f64("wifi_5g", v, 1),
            None => w.kv_null("wifi_5g"),
        }
        w.end_obj();

        w.key_obj("memory");
        w.kv_u64("total_kb", mem.total_kb);
        w.kv_u64("used_kb", mem.used_kb);
        w.kv_u64("avail_kb", mem.avail_kb);
        w.kv_u64("zram_used_kb", mem.zram_mem_used_kb.max(mem.zram_swap_used_kb));
        w.end_obj();

        w.key_obj("pon");
        if let Some(s) = shm {
            w.kv_bool("shm_valid", true);
            w.kv_str("mode", cstr_from_buf(&s.mode_str));
            w.kv_str("onu_state", cstr_from_buf(&s.onu_state_str));
            w.kv_bool("service_ready", s.service_ready != 0);
            w.kv_f64("rx_dbm", (s.opt_rx_dbm_x100 as f64) / 100.0, 2);
            w.kv_f64("tx_dbm", (s.opt_tx_dbm_x100 as f64) / 100.0, 2);
        } else {
            w.kv_bool("shm_valid", false);
            w.kv_str("mode", "unknown");
            w.kv_str("onu_state", "unavailable");
            w.kv_bool("service_ready", false);
        }
        w.end_obj();

        w.kv_raw("net", &net_state);
        w.kv_raw("boot_timing", &boot_timing);
        w.end_obj();
        Ok(w.into_string())
    }

    fn get_npu_zcam_stats(&self) -> Result<String, String> {
        let flows = self.read_flow_debug();
        let l2br = self.read_l2br_debug();
        let ct = self.read_conntrack();
        let tcp = self.read_tcp_ext();
        let eth_dir = "/sys/devices/platform/soc/19000000.ethernet";
        let offload_info = self
            .read_trimmed(&format!("{eth_dir}/offload_info"))
            .unwrap_or_default();
        let npu_qos = self
            .read_trimmed(&format!("{eth_dir}/npu_qos"))
            .unwrap_or_default();
        let wan_ports = self
            .read_trimmed(&format!("{eth_dir}/wan_ports"))
            .unwrap_or_default();
        let tcp_cc = self
            .read_trimmed("/proc/sys/net/ipv4/tcp_congestion_control")
            .unwrap_or_else(|| "cubic".to_string());

        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.kv_u64("zcam_used", flows.zcam_used);
        w.kv_u64("zcam_pending", flows.pending);
        w.kv_u64("zcam_error", flows.error);
        w.kv_u64("hw_flows", flows.hw_flows);
        w.kv_bool("l2br_ppu_armed", l2br.ppu_armed);
        w.kv_u64("l2br_entries", l2br.entries);
        w.kv_u64("conntrack_total", ct.total);
        w.kv_u64("conntrack_offload", ct.offload);
        w.kv_u64("conntrack_hw", ct.hw_offload);
        w.kv_bool("conntrack_truncated", ct.truncated);
        w.kv_u64("tcp_ofo_queue", tcp.ofo_queue);
        w.kv_u64("tcp_ofo_drop", tcp.ofo_drop);
        w.kv_str("tcp_congestion_control", &tcp_cc);
        w.kv_str("wan_ports", &wan_ports);
        w.kv_str("offload_info", &offload_info);
        w.kv_str("npu_qos", &npu_qos);
        w.end_obj();
        Ok(w.into_string())
    }

    fn get_wifi_woe_clients(&self) -> Result<String, String> {
        let wifi = self.read_wifi_debug();
        let (_cpu, w24, w5) = self.read_hwmon_temps();
        let state_json = self.read_json_or_default("/run/zwrt/wifi-state.json", "{}");
        let aql_thresh = self.read_u64("/sys/kernel/debug/ieee80211/phy0/aql_threshold");

        let mut w = JsonWriter::with_capacity(1024);
        w.begin_obj();
        w.kv_str("soc", &wifi.soc);
        w.kv_str("woe_mode", &wifi.mode);
        w.kv_bool("woe_enabled", wifi.woe_enabled);
        w.kv_u64("woe_stas", wifi.stas);
        w.kv_u64("woe_zcam_stas", wifi.zcam);
        w.kv_u64("woe_mul_stas", wifi.mul);
        match aql_thresh {
            Some(v) => w.kv_u64("aql_threshold", v),
            None => w.kv_null("aql_threshold"),
        }
        match w24 {
            Some(v) => w.kv_f64("temp_2g_c", v, 1),
            None => w.kv_null("temp_2g_c"),
        }
        match w5 {
            Some(v) => w.kv_f64("temp_5g_c", v, 1),
            None => w.kv_null("temp_5g_c"),
        }
        w.kv_raw("wifi_state", &state_json);
        w.end_obj();
        Ok(w.into_string())
    }

    fn get_optical_health(&self) -> Result<String, String> {
        let shm = self.read_pon_shm();
        let mut w = JsonWriter::with_capacity(1024);
        w.begin_obj();
        if let Some(s) = shm {
            let rx_dbm = (s.opt_rx_dbm_x100 as f64) / 100.0;
            let tx_dbm = (s.opt_tx_dbm_x100 as f64) / 100.0;
            let temp_c = (s.opt_temp_x100 as f64) / 100.0;
            let bias_ma = (s.opt_bias_ua10 as f64) / 100.0;
            let vcc_v = (s.opt_vcc_mv as f64) / 1000.0;
            let status = if s.rx_los != 0 {
                "loss_of_signal"
            } else if s.opt_valid_ddm == 0 {
                "ddm_unavailable"
            } else if rx_dbm < -27.0 || rx_dbm > -7.0 {
                "warning_rx_power"
            } else if temp_c > 75.0 {
                "warning_high_temp"
            } else {
                "healthy"
            };
            w.kv_bool("shm_valid", true);
            w.kv_str("health", status);
            w.kv_str("mode", cstr_from_buf(&s.mode_str));
            w.kv_str("onu_state", cstr_from_buf(&s.onu_state_str));
            w.kv_u64("onu_id", s.onu_id as u64);
            w.kv_u64("eqd", s.eqd as u64);
            w.kv_bool("tx_enabled", s.tx_enabled != 0);
            w.kv_bool("rx_los", s.rx_los != 0);
            w.kv_bool("pll_locked", s.pll_locked != 0);
            w.kv_bool("cdr_locked", s.cdr_locked != 0);
            w.kv_bool("ds_synced", s.ds_synced != 0);
            w.kv_bool("service_ready", s.service_ready != 0);
            w.kv_bool("ddm_valid", s.opt_valid_ddm != 0);
            w.kv_f64("rx_dbm", rx_dbm, 2);
            w.kv_f64("tx_dbm", tx_dbm, 2);
            w.kv_f64("temp_c", temp_c, 2);
            w.kv_f64("vcc_v", vcc_v, 3);
            w.kv_f64("bias_ma", bias_ma, 2);
            w.kv_str("chip", cstr_from_buf(&s.opt_chip));
            w.kv_str("olt_vendor", cstr_from_buf(&s.olt_vendor_id));

            w.key_arr("rx_dbm_history");
            let cnt = (s.opt_ring_count as usize).min(ZTE_PON_SHM_HIST_LEN);
            let head = (s.opt_ring_head as usize) % ZTE_PON_SHM_HIST_LEN;
            let start = (head + ZTE_PON_SHM_HIST_LEN - cnt) % ZTE_PON_SHM_HIST_LEN;
            for i in 0..cnt {
                let raw = s.rx_dbm_ring[(start + i) % ZTE_PON_SHM_HIST_LEN];
                if raw != ZTE_PON_SHM_DBM_INVALID {
                    w.val_f64((raw as f64) / 100.0, 2);
                }
            }
            w.end_arr();
        } else {
            w.kv_bool("shm_valid", false);
            w.kv_str("health", "shm_unavailable");
            w.kv_str("mode", "unknown");
            w.kv_str("onu_state", "offline");
            w.kv_bool("ddm_valid", false);
        }
        w.end_obj();
        Ok(w.into_string())
    }

    fn get_fttr_topology(&self) -> Result<String, String> {
        let shm = self.read_pon_shm();
        let fttr_state = self.read_json_or_default("/run/zwrt/fttr-state.json", "{}");

        let mut w = JsonWriter::with_capacity(1024);
        w.begin_obj();
        if let Some(s) = shm {
            w.kv_bool("shm_valid", true);
            w.kv_bool("fttr_present", s.fttr_present != 0);
            w.kv_bool("zx201_ready", s.fttr_zx201_ready != 0);
            w.kv_bool("laser_tx_disabled", s.fttr_tx_disable != 0);
            w.kv_bool("bosa_calibrated", s.fttr_bosa_calibrated != 0);
            w.kv_u64("onu_online", s.fttr_onu_online as u64);
            w.kv_u64("onu_total", s.fttr_onu_total as u64);
            w.kv_f64("tx_dbm", (s.fttr_tx_dbm_x100 as f64) / 100.0, 2);
            w.kv_f64("rx_dbm", (s.fttr_rx_dbm_x100 as f64) / 100.0, 2);
            w.kv_f64("temp_c", (s.fttr_temp_x100 as f64) / 100.0, 2);
            w.kv_str("mode", cstr_from_buf(&s.fttr_mode));
            w.kv_str("phase", cstr_from_buf(&s.fttr_phase));
            w.kv_str("bosa_chip", cstr_from_buf(&s.fttr_bosa_chip));
        } else {
            w.kv_bool("shm_valid", false);
            w.kv_bool("fttr_present", false);
        }
        w.kv_raw("fttr_state", &fttr_state);
        w.end_obj();
        Ok(w.into_string())
    }

    fn get_flight_recorder_events(
        &self,
        limit: usize,
        kind_filter: Option<&str>,
    ) -> Result<String, String> {
        let tcp = self.read_tcp_ext();
        let raw_flight = self.read_text("/run/zwrt/flight.json");
        let parsed = raw_flight.as_deref().and_then(|s| parse_json(s).ok());
        let cap = limit.clamp(1, 256);

        let mut w = JsonWriter::with_capacity(1024);
        w.begin_obj();
        w.kv_u64("tcp_ofo_queue", tcp.ofo_queue);
        w.kv_u64("tcp_ofo_drop", tcp.ofo_drop);
        w.kv_u64("tcp_timeouts", tcp.timeouts);
        w.kv_u64("limit", cap as u64);
        w.kv_opt_str("kind_filter", kind_filter);

        w.key_arr("events");
        let mut total_matched = 0u64;
        if let Some(root) = parsed.as_ref() {
            let events_slice = root
                .get("events")
                .and_then(|v| v.as_array())
                .or_else(|| root.as_array());
            if let Some(arr) = events_slice {
                for ev in arr.iter().rev() {
                    if let Some(kf) = kind_filter {
                        let ev_kind = ev
                            .get_str("kind")
                            .or_else(|| ev.get_str("type"))
                            .unwrap_or("");
                        if !ev_kind.eq_ignore_ascii_case(kf) {
                            continue;
                        }
                    }
                    if (total_matched as usize) < cap {
                        ev.write_to(&mut w);
                    }
                    total_matched += 1;
                }
            }
        }
        w.end_arr();
        w.kv_u64("matched_count", total_matched);
        w.end_obj();
        Ok(w.into_string())
    }

    fn get_sqm_bufferbloat(&self) -> Result<String, String> {
        let tcp = self.read_tcp_ext();
        let sqm_state = self.read_json_or_default("/run/zwrt/sqm-state.json", "{}");
        let net_state = self.read_json_or_default("/run/zwrt/net-state.json", "{}");
        let npu_qos = self
            .read_trimmed("/sys/devices/platform/soc/19000000.ethernet/npu_qos")
            .unwrap_or_default();
        let tcp_cc = self
            .read_trimmed("/proc/sys/net/ipv4/tcp_congestion_control")
            .unwrap_or_else(|| "bbr".to_string());

        let mut w = JsonWriter::with_capacity(1024);
        w.begin_obj();
        w.kv_str("npu_qos_raw", &npu_qos);
        w.kv_str("tcp_congestion_control", &tcp_cc);
        w.kv_u64("tcp_ofo_queue", tcp.ofo_queue);
        w.kv_u64("tcp_ofo_drop", tcp.ofo_drop);
        w.kv_u64("tcp_lost_retransmit", tcp.lost_retransmit);
        w.kv_raw("sqm_state", &sqm_state);
        w.kv_raw("net_state", &net_state);
        w.end_obj();
        Ok(w.into_string())
    }

    fn get_memory_budget(&self) -> Result<String, String> {
        let m = self.read_mem_details();
        let ratio = if m.zram_compr_kb > 0 {
            (m.zram_orig_kb as f64) / (m.zram_compr_kb as f64)
        } else {
            0.0
        };
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.kv_u64("total_kb", m.total_kb);
        w.kv_u64("used_kb", m.used_kb);
        w.kv_u64("avail_kb", m.avail_kb);
        w.kv_u64("free_kb", m.free_kb);
        w.kv_u64("buffers_kb", m.buffers_kb);
        w.kv_u64("cached_kb", m.cached_kb);
        w.kv_u64("slab_kb", m.slab_kb);
        w.kv_u64("zram_orig_kb", m.zram_orig_kb);
        w.kv_u64("zram_compr_kb", m.zram_compr_kb);
        w.kv_u64("zram_mem_used_kb", m.zram_mem_used_kb);
        w.kv_u64("zram_swap_total_kb", m.zram_swap_total_kb);
        w.kv_u64("zram_swap_used_kb", m.zram_swap_used_kb);
        w.kv_f64("zram_ratio", ratio, 2);
        w.kv_u64("self_rss_kb", m.self_rss_kb);
        w.key_obj("cgroups");
        match m.cgroup_system_core_kb {
            Some(v) => w.kv_u64("system_core_kb", v),
            None => w.kv_null("system_core_kb"),
        }
        match m.cgroup_apps_optional_kb {
            Some(v) => w.kv_u64("apps_optional_kb", v),
            None => w.kv_null("apps_optional_kb"),
        }
        match m.cgroup_apps_max_kb {
            Some(v) => w.kv_u64("apps_optional_max_kb", v),
            None => w.kv_null("apps_optional_max_kb"),
        }
        w.end_obj();
        w.end_obj();
        Ok(w.into_string())
    }

    fn get_mesh_nodes(&self) -> Result<String, String> {
        let mesh = self.read_json_or_default(
            "/run/zwrt/mesh-state.json",
            r#"{"role":"standalone","nodes":[],"steering_events":0}"#,
        );
        Ok(mesh)
    }

    fn apply_intent_policy(&self, params: &IntentParams) -> Result<WriteApplyResult, String> {
        let mut w = JsonWriter::with_capacity(192);
        w.begin_obj();
        w.kv_str("intent", &params.intent);
        w.kv_str("notes", &params.notes);
        w.end_obj();
        self.stage_policy_mutation(
            "apply_intent_policy",
            w.as_str(),
            format!("Apply intent preset '{}'", params.intent),
        )
    }

    fn pin_gaming_client(&self, params: &PinGamingParams) -> Result<WriteApplyResult, String> {
        let mut w = JsonWriter::with_capacity(192);
        w.begin_obj();
        w.kv_opt_str("mac", params.mac.as_deref());
        w.kv_opt_str("ip", params.ip.as_deref());
        w.kv_u64("dscp", params.dscp as u64);
        w.kv_u64("hqos_queue", params.queue as u64);
        w.kv_str("label", &params.label);
        w.end_obj();
        let target = params
            .mac
            .as_deref()
            .or(params.ip.as_deref())
            .unwrap_or("unknown");
        self.stage_policy_mutation(
            "pin_gaming_client",
            w.as_str(),
            format!(
                "Pin gaming client {target} to HQoS queue {} (DSCP {})",
                params.queue, params.dscp
            ),
        )
    }

    fn switch_wan_policy(&self, params: &SwitchWanParams) -> Result<WriteApplyResult, String> {
        let mut w = JsonWriter::with_capacity(192);
        w.begin_obj();
        w.kv_str("mode", &params.mode);
        w.kv_opt_str("primary_wan", params.primary_wan.as_deref());
        w.kv_bool("flush_zcam", params.flush_zcam);
        w.end_obj();
        self.stage_policy_mutation(
            "switch_wan_policy",
            w.as_str(),
            format!(
                "Switch multi-WAN policy to '{}' (primary={})",
                params.mode,
                params.primary_wan.as_deref().unwrap_or("auto")
            ),
        )
    }

    fn trigger_wifi_channel_opt(
        &self,
        params: &WifiChannelOptParams,
    ) -> Result<WriteApplyResult, String> {
        let mut w = JsonWriter::with_capacity(192);
        w.begin_obj();
        w.kv_str("band", &params.band);
        match params.channel {
            Some(c) => w.kv_u64("channel", c as u64),
            None => w.kv_null("channel"),
        }
        match params.width_mhz {
            Some(bw) => w.kv_u64("width_mhz", bw as u64),
            None => w.kv_null("width_mhz"),
        }
        w.end_obj();
        self.stage_policy_mutation(
            "trigger_wifi_channel_opt",
            w.as_str(),
            format!("Optimize Wi-Fi channel for band '{}'", params.band),
        )
    }

    fn quarantine_client(&self, params: &QuarantineParams) -> Result<WriteApplyResult, String> {
        let mut w = JsonWriter::with_capacity(192);
        w.begin_obj();
        w.kv_opt_str("mac", params.mac.as_deref());
        w.kv_opt_str("ip", params.ip.as_deref());
        w.kv_str("reason", &params.reason);
        w.kv_u64("duration_secs", params.duration_secs);
        w.end_obj();
        let target = params
            .mac
            .as_deref()
            .or(params.ip.as_deref())
            .unwrap_or("unknown");
        self.stage_policy_mutation(
            "quarantine_client",
            w.as_str(),
            format!("Quarantine client {target} ({})", params.reason),
        )
    }

    fn confirm_tx(&self, tx_id: &str, tool_name: &str) -> Result<String, String> {
        fs::create_dir_all(&self.state_dir)
            .map_err(|e| format!("failed to ensure state dir: {e}"))?;
        let policy_path = self.policy_file_path();
        if let Ok(text) = fs::read_to_string(&policy_path) {
            let updated = text.replace("\"confirmed\":false", "\"confirmed\":true");
            let tmp = self.state_dir.join("active-policy.json.tmp");
            if fs::write(&tmp, &updated).is_ok() {
                let _ = fs::rename(&tmp, &policy_path);
            }
        }
        let mut w = JsonWriter::with_capacity(160);
        w.begin_obj();
        w.kv_bool("ok", true);
        w.kv_str("status", "confirmed");
        w.kv_str("tx_id", tx_id);
        w.kv_str("tool_name", tool_name);
        w.kv_u64("confirmed_epoch", libc_ffi::realtime_sec());
        w.end_obj();
        Ok(w.into_string())
    }

    fn rollback_tx(
        &self,
        tx_id: &str,
        tool_name: &str,
        rollback_snapshot: &str,
    ) -> Result<String, String> {
        fs::create_dir_all(&self.state_dir)
            .map_err(|e| format!("failed to ensure state dir: {e}"))?;
        let policy_path = self.policy_file_path();
        let tmp = self.state_dir.join("active-policy.json.tmp");
        let restored = if rollback_snapshot.is_empty() {
            "{}"
        } else {
            rollback_snapshot
        };
        fs::write(&tmp, restored).map_err(|e| format!("rollback write failed: {e}"))?;
        fs::rename(&tmp, &policy_path).map_err(|e| format!("rollback rename failed: {e}"))?;

        let mut w = JsonWriter::with_capacity(160);
        w.begin_obj();
        w.kv_bool("ok", true);
        w.kv_str("status", "rolled_back");
        w.kv_str("tx_id", tx_id);
        w.kv_str("tool_name", tool_name);
        w.kv_u64("rolled_back_epoch", libc_ffi::realtime_sec());
        w.end_obj();
        Ok(w.into_string())
    }

    fn read_config_toml(&self) -> Result<String, String> {
        let p = self.resolve("/etc/zwrt/config.toml");
        match fs::read_to_string(&p) {
            Ok(s) => Ok(s),
            Err(_) => Ok("# /etc/zwrt/config.toml not initialized yet\n[mcp]\nenabled = true\nallow_writes = false\n".to_string()),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct FlowDebug {
    pub zcam_used: u64,
    pub pending: u64,
    pub error: u64,
    pub hw_flows: u64,
}

pub fn parse_flow_debug(text: &str) -> FlowDebug {
    let mut st = FlowDebug::default();
    for line in text.lines() {
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        if toks.is_empty() {
            continue;
        }
        if toks[0] == "host_sync" {
            for i in 1..toks.len().saturating_sub(1) {
                match toks[i] {
                    "pending" => st.pending = toks[i + 1].parse().unwrap_or(0),
                    "error" => st.error = toks[i + 1].parse().unwrap_or(0),
                    "zcam_used" => st.zcam_used = toks[i + 1].parse().unwrap_or(0),
                    _ => {}
                }
            }
            continue;
        }
        if toks.len() >= 3
            && matches!(toks[1], "up" | "down" | "lan")
            && matches!(toks[2], "full" | "multi")
        {
            st.hw_flows += 1;
        }
    }
    st
}

#[derive(Clone, Debug, Default)]
pub struct WifiDebug {
    pub soc: String,
    pub mode: String,
    pub woe_enabled: bool,
    pub stas: u64,
    pub zcam: u64,
    pub mul: u64,
}

pub fn parse_wifi_debug(text: &str) -> WifiDebug {
    let mut out = WifiDebug::default();
    let Some(first) = text.lines().next() else {
        return out;
    };
    for tok in first.split_ascii_whitespace() {
        let Some((k, v)) = tok.split_once('=') else {
            continue;
        };
        match k {
            "soc" => out.soc = v.to_string(),
            "mode" => out.mode = v.to_string(),
            "woe_enabled" => out.woe_enabled = v == "1",
            "stas" => {
                let num_part = v.split('(').next().unwrap_or("0");
                out.stas = num_part.parse().unwrap_or(0);
                if let Some(paren) = v.split('(').nth(1).map(|s| s.trim_end_matches(')')) {
                    for kv in paren.split(',') {
                        if let Some((sk, sv)) = kv.split_once('=') {
                            match sk {
                                "zcam" => out.zcam = sv.parse().unwrap_or(0),
                                "mul" => out.mul = sv.parse().unwrap_or(0),
                                _ => {}
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    out
}

#[derive(Clone, Debug, Default)]
pub struct L2brDebug {
    pub ppu_armed: bool,
    pub entries: u64,
}

pub fn parse_l2br_debug(text: &str) -> L2brDebug {
    let mut out = L2brDebug::default();
    for tok in text.split_ascii_whitespace() {
        if let Some((k, v)) = tok.split_once('=') {
            match k {
                "ppu_armed" => out.ppu_armed = v == "1",
                "entries" => out.entries = v.parse().unwrap_or(0),
                _ => {}
            }
        }
    }
    out
}

#[derive(Clone, Debug, Default)]
struct ConntrackCounts {
    total: u64,
    offload: u64,
    hw_offload: u64,
    truncated: bool,
}

#[derive(Clone, Debug, Default)]
pub struct TcpExtStats {
    pub ofo_queue: u64,
    pub ofo_drop: u64,
    pub ofo_merge: u64,
    pub timeouts: u64,
    pub lost_retransmit: u64,
}

pub fn parse_netstat_tcp_ext(text: &str) -> TcpExtStats {
    let mut out = TcpExtStats::default();
    let mut headers: Vec<&str> = Vec::new();
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("TcpExt:") else {
            continue;
        };
        let cols: Vec<&str> = rest.split_ascii_whitespace().collect();
        if cols.is_empty() {
            continue;
        }
        if headers.is_empty() {
            headers = cols;
        } else {
            for (h, v) in headers.iter().zip(cols.iter()) {
                let Ok(n) = v.parse::<u64>() else { continue };
                match *h {
                    "TCPOFOQueue" => out.ofo_queue = n,
                    "TCPOFODrop" => out.ofo_drop = n,
                    "TCPOFOMerge" => out.ofo_merge = n,
                    "TCPTimeouts" => out.timeouts = n,
                    "TCPLostRetransmit" => out.lost_retransmit = n,
                    _ => {}
                }
            }
            break;
        }
    }
    out
}

#[derive(Clone, Debug, Default)]
struct MemBudget {
    total_kb: u64,
    used_kb: u64,
    avail_kb: u64,
    free_kb: u64,
    buffers_kb: u64,
    cached_kb: u64,
    slab_kb: u64,
    zram_orig_kb: u64,
    zram_compr_kb: u64,
    zram_mem_used_kb: u64,
    zram_swap_total_kb: u64,
    zram_swap_used_kb: u64,
    self_rss_kb: u64,
    cgroup_system_core_kb: Option<u64>,
    cgroup_apps_optional_kb: Option<u64>,
    cgroup_apps_max_kb: Option<u64>,
}

/// Read-only helper for path resolution without constructing full backend.
pub fn resolve_sys_path(sysroot: Option<&Path>, abs: &str) -> PathBuf {
    match sysroot {
        Some(r) => r.join(abs.trim_start_matches('/')),
        None => sysfs::resolve_path(abs),
    }
}
