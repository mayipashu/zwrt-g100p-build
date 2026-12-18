// SPDX-License-Identifier: GPL-2.0-only
//! Zero-copy / single-buffer telemetry sampler aggregating `/proc`, `/sys`,
//! `/sys/kernel/debug`, PON SeqLock v4 SHM (`zte-pon-core`), and `/run/zwrt/*.json`
//! into ONE shared in-memory X-Ray JSON snapshot.

use std::fs;
use std::io::BufRead;
use std::path::{Path, PathBuf};
use zte_pon_core::pon_shm::{
    sample_conntrack_reader, ShmReader, CPU_POL_DIR, ETH_SYS_DIR, L2BR_DBG_PATH,
    ZTE_PON_SHM_DBM_INVALID, ZTE_PON_SHM_HIST_LEN, ZTE_PON_SHM_PATH,
};
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{self, cstr_from_buf};
use zte_sys::sysfs;

#[derive(Clone, Copy, Debug, Default)]
struct CpuTimes {
    user: u64,
    nice: u64,
    system: u64,
    idle: u64,
    iowait: u64,
    irq: u64,
    softirq: u64,
    steal: u64,
}

impl CpuTimes {
    fn total(&self) -> u64 {
        self.user
            + self.nice
            + self.system
            + self.idle
            + self.iowait
            + self.irq
            + self.softirq
            + self.steal
    }

    fn active(&self) -> u64 {
        self.total().saturating_sub(self.idle + self.iowait)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CpuUsagePct {
    pub id: i32, // -1 for total, 0..N for cpu0..cpuN
    pub usage_pct: f64,
    pub user_pct: f64,
    pub sys_pct: f64,
    pub softirq_pct: f64,
    pub iowait_pct: f64,
}

#[derive(Clone, Debug, Default)]
pub struct MemorySnapshot {
    pub total_kb: u64,
    pub used_kb: u64,
    pub avail_kb: u64,
    pub free_kb: u64,
    pub buffers_kb: u64,
    pub cached_kb: u64,
    pub slab_kb: u64,
    pub zram_orig_kb: u64,
    pub zram_compr_kb: u64,
    pub zram_mem_used_kb: u64,
    pub zram_swap_total_kb: u64,
    pub zram_swap_used_kb: u64,
    pub cgroup_system_core_kb: Option<u64>,
    pub cgroup_system_core_min_kb: Option<u64>,
    pub cgroup_apps_optional_kb: Option<u64>,
    pub cgroup_apps_optional_high_kb: Option<u64>,
    pub cgroup_apps_optional_max_kb: Option<u64>,
    pub agentd_rss_kb: u64,
    pub agentd_pss_kb: Option<u64>,
}

/// Shared in-memory telemetry sampler holding ONE cached X-Ray JSON snapshot buffer.
pub struct TelemetrySampler {
    sysroot: Option<PathBuf>,
    shm_reader: Option<ShmReader>,
    prev_cpu_total: Option<CpuTimes>,
    prev_cpu_cores: Vec<(i32, CpuTimes)>,
    prev_tcp_ofo: Option<u64>,
    cached_json: String,
    cached_seq: u64,
    last_sample_ms: u64,
    hwmon_scanned: bool,
    hwmon_cpu: Option<String>,
    hwmon_w24: Option<String>,
    hwmon_w5: Option<String>,
}

impl Default for TelemetrySampler {
    fn default() -> Self {
        Self::new(None)
    }
}

impl TelemetrySampler {
    pub fn new(sysroot: Option<PathBuf>) -> Self {
        Self {
            sysroot,
            shm_reader: None,
            prev_cpu_total: None,
            prev_cpu_cores: Vec::with_capacity(4),
            prev_tcp_ofo: None,
            cached_json: String::with_capacity(8192),
            cached_seq: 0,
            last_sample_ms: 0,
            hwmon_scanned: false,
            hwmon_cpu: None,
            hwmon_w24: None,
            hwmon_w5: None,
        }
    }

    pub fn resolve(&self, abs_path: &str) -> PathBuf {
        match &self.sysroot {
            Some(root) => root.join(abs_path.trim_start_matches('/')),
            None => sysfs::resolve_path(abs_path),
        }
    }

    pub fn cached_xray(&self) -> &str {
        &self.cached_json
    }

    pub fn cached_seq(&self) -> u64 {
        self.cached_seq
    }

    pub fn last_sample_ms(&self) -> u64 {
        self.last_sample_ms
    }

    /// Returns cached snapshot if fresher than `max_age_ms`, otherwise samples immediately.
    pub fn get_or_sample(
        &mut self,
        max_age_ms: u64,
        active_sse_viewers: usize,
        tx_status_json: &str,
    ) -> (&str, u64) {
        let now = libc_ffi::monotonic_ms();
        if self.cached_seq == 0 || now.saturating_sub(self.last_sample_ms) >= max_age_ms {
            self.sample_now(active_sse_viewers, tx_status_json);
        }
        (&self.cached_json, self.cached_seq)
    }

    /// Performs one full telemetry pass and writes the unified X-Ray JSON into `self.cached_json`.
    pub fn sample_now(&mut self, active_sse_viewers: usize, tx_status_json: &str) -> u64 {
        let now_ms = libc_ffi::monotonic_ms();
        self.cached_seq = self.cached_seq.wrapping_add(1);
        self.last_sample_ms = now_ms;

        let (cpu_total, cpu_cores) = self.sample_cpu_stat();
        let mem = self.sample_memory();
        let flows = self.sample_flow_debug();
        let wifi = self.sample_wifi_debug();
        let l2br = self.sample_l2br_debug();
        let (ct_total, ct_offload, ct_hw) = self.sample_conntrack();
        let tcp_ext = self.sample_tcp_ext();
        let ofo_delta = match self.prev_tcp_ofo {
            Some(prev) => tcp_ext.ofo_queue.saturating_sub(prev),
            None => 0,
        };
        self.prev_tcp_ofo = Some(tcp_ext.ofo_queue);

        let (temp_cpu, temp_w24, temp_w5) = self.sample_temps();
        let freq_cur_khz = self
            .read_u64(&format!("{CPU_POL_DIR}/scaling_cur_freq"))
            .unwrap_or(0);
        let freq_max_khz = self
            .read_u64(&format!("{CPU_POL_DIR}/scaling_max_freq"))
            .unwrap_or(0);
        let governor = self
            .read_trimmed(&format!("{CPU_POL_DIR}/scaling_governor"))
            .unwrap_or_else(|| "performance".to_string());
        let load1 = self
            .read_trimmed("/proc/loadavg")
            .and_then(|s| s.split_ascii_whitespace().next().map(|v| v.to_string()))
            .unwrap_or_else(|| "0.00".to_string());
        let uptime_s = self
            .read_trimmed("/proc/uptime")
            .and_then(|s| s.split_ascii_whitespace().next().map(|v| v.to_string()))
            .and_then(|v| v.parse::<f64>().ok())
            .map(|f| f as u64)
            .unwrap_or(0);
        let board = self
            .read_trimmed("/proc/device-tree/compatible")
            .map(|s| s.split('\0').next().unwrap_or("zte,g100s-17n3").to_string())
            .unwrap_or_else(|| "zte,g100s-17n3".to_string());
        let hostname = self
            .read_trimmed("/proc/sys/kernel/hostname")
            .unwrap_or_else(|| "ZWRT-OS".to_string());

        let tcp_cc = self
            .read_trimmed("/proc/sys/net/ipv4/tcp_congestion_control")
            .unwrap_or_else(|| "bbr".to_string());
        let wan_ports = self
            .read_trimmed(&format!("{ETH_SYS_DIR}/wan_ports"))
            .unwrap_or_default();
        let offload_info = self
            .read_trimmed(&format!("{ETH_SYS_DIR}/offload_info"))
            .unwrap_or_default();
        let npu_qos = self
            .read_trimmed(&format!("{ETH_SYS_DIR}/npu_qos"))
            .unwrap_or_default();

        let shm = self.read_pon_shm(active_sse_viewers > 0, now_ms);

        let net_state = self.read_json_file("/run/zwrt/net-state.json", "{}");
        let wifi_state = self.read_json_file("/run/zwrt/wifi-state.json", "{}");
        let mesh_state = self.read_json_file("/run/zwrt/mesh-state.json", "{}");
        let fttr_state = self.read_json_file("/run/zwrt/fttr-state.json", "{}");
        let leases_state = self.read_json_file("/run/zwrt/leases.json", "[]");
        let flight_state = self.read_json_file("/run/zwrt/flight.json", "{}");
        let boot_timing = self.read_json_file("/run/zwrt/boot-timing.json", "{}");

        let offload_rate_pct = if ct_total > 0 && ct_total != u32::MAX {
            (ct_offload as f64) * 100.0 / (ct_total as f64)
        } else {
            0.0
        };

        let mut w = JsonWriter::with_capacity(self.cached_json.capacity().max(8192));
        w.begin_obj();
        w.kv_u64("seq", self.cached_seq);
        w.kv_u64("timestamp_ms", now_ms);
        w.kv_u64("uptime_s", uptime_s);
        w.kv_str("board", &board);
        w.kv_str("hostname", &hostname);
        w.kv_u64("sse_clients", active_sse_viewers as u64);

        // CPU
        w.key_obj("cpu");
        w.kv_f64("total_pct", cpu_total.usage_pct, 1);
        w.kv_f64("user_pct", cpu_total.user_pct, 1);
        w.kv_f64("sys_pct", cpu_total.sys_pct, 1);
        w.kv_f64("softirq_pct", cpu_total.softirq_pct, 1);
        w.kv_f64("iowait_pct", cpu_total.iowait_pct, 1);
        w.kv_str("load1", &load1);
        w.kv_u64("freq_cur_khz", freq_cur_khz);
        w.kv_u64("freq_max_khz", freq_max_khz);
        w.kv_str("governor", &governor);
        match temp_cpu {
            Some(c) => w.kv_f64("temp_c", c, 1),
            None => w.kv_null("temp_c"),
        }
        w.key_arr("cores");
        for core in &cpu_cores {
            w.begin_obj();
            w.kv_i64("id", core.id as i64);
            w.kv_f64("usage_pct", core.usage_pct, 1);
            w.kv_f64("user_pct", core.user_pct, 1);
            w.kv_f64("sys_pct", core.sys_pct, 1);
            w.kv_f64("softirq_pct", core.softirq_pct, 1);
            w.kv_f64("iowait_pct", core.iowait_pct, 1);
            w.end_obj();
        }
        w.end_arr();
        w.end_obj();

        // Memory
        w.key("memory");
        write_memory_json(&mut w, &mem);

        // NPU & Dataplane
        w.key_obj("npu");
        let npu_ready = extract_kv(&offload_info, "ready") == Some("1")
            || shm.map(|s| s.npu_ready != 0).unwrap_or(false);
        let npu_qos_en = extract_kv(&npu_qos, "enabled") == Some("1")
            || shm.map(|s| s.npu_qos_enabled != 0).unwrap_or(false);
        w.kv_bool("ready", npu_ready);
        w.kv_bool("qos_enabled", npu_qos_en);
        w.kv_u64("zcam_used", flows.zcam_used);
        w.kv_u64("zcam_pending", flows.pending);
        w.kv_u64("zcam_error", flows.error);
        w.kv_u64("hw_flows", flows.hw_flows);
        w.kv_bool("l2br_ppu_armed", l2br.ppu_armed);
        w.kv_u64("l2br_entries", l2br.entries);
        w.kv_u64("conntrack_total", if ct_total == u32::MAX { 0 } else { ct_total as u64 });
        w.kv_u64(
            "conntrack_offload",
            if ct_offload == u32::MAX { 0 } else { ct_offload as u64 },
        );
        w.kv_u64("conntrack_hw", ct_hw);
        w.kv_f64("offload_rate_pct", offload_rate_pct, 2);
        w.kv_str("tcp_cc", &tcp_cc);
        w.kv_str("wan_ports", &wan_ports);
        w.kv_u64("tcp_ofo_queue", tcp_ext.ofo_queue);
        w.kv_u64("tcp_ofo_delta", ofo_delta);
        w.kv_u64("tcp_ofo_drop", tcp_ext.ofo_drop);
        w.kv_u64("tcp_timeouts", tcp_ext.timeouts);
        w.end_obj();

        // Wi-Fi WOE + State
        w.key_obj("wifi");
        w.kv_str("soc", &wifi.soc);
        w.kv_str("woe_mode", &wifi.mode);
        w.kv_bool("woe_enabled", wifi.woe_enabled);
        w.kv_u64("woe_stas", wifi.stas);
        w.kv_u64("woe_zcam", wifi.zcam);
        w.kv_u64("woe_mul", wifi.mul);
        match temp_w24 {
            Some(c) => w.kv_f64("temp_24g_c", c, 1),
            None => w.kv_null("temp_24g_c"),
        }
        match temp_w5 {
            Some(c) => w.kv_f64("temp_5g_c", c, 1),
            None => w.kv_null("temp_5g_c"),
        }
        w.kv_raw("state", &wifi_state);
        w.end_obj();

        // PON SeqLock v4 SHM
        w.key_obj("pon");
        if let Some(s) = shm {
            w.kv_bool("shm_valid", true);
            w.kv_bool("drv_present", s.drv_present != 0);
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
            w.kv_str("olt_vendor", cstr_from_buf(&s.olt_vendor_id));
            w.key_obj("optical");
            w.kv_bool("valid", s.opt_valid_ddm != 0);
            w.kv_f64("temp_c", (s.opt_temp_x100 as f64) / 100.0, 2);
            w.kv_f64("vcc_v", (s.opt_vcc_mv as f64) / 1000.0, 3);
            w.kv_f64("bias_ma", (s.opt_bias_ua10 as f64) / 100.0, 2);
            w.kv_f64("tx_dbm", (s.opt_tx_dbm_x100 as f64) / 100.0, 2);
            w.kv_f64("rx_dbm", (s.opt_rx_dbm_x100 as f64) / 100.0, 2);
            w.kv_str("chip", cstr_from_buf(&s.opt_chip));
            w.key_arr("rx_ring");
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
            w.end_obj();
        } else {
            w.kv_bool("shm_valid", false);
            w.kv_bool("drv_present", false);
            w.kv_str("mode", "unknown");
            w.kv_str("onu_state", "offline");
        }
        w.end_obj();

        // FTTR (SHM + /run/zwrt/fttr-state.json)
        w.key_obj("fttr");
        if let Some(s) = shm {
            w.kv_bool("present", s.fttr_present != 0);
            w.kv_bool("zx201_ready", s.fttr_zx201_ready != 0);
            w.kv_bool("laser_tx_disabled", s.fttr_tx_disable != 0);
            w.kv_u64("onu_online", s.fttr_onu_online as u64);
            w.kv_u64("onu_total", s.fttr_onu_total as u64);
            w.kv_f64("tx_dbm", (s.fttr_tx_dbm_x100 as f64) / 100.0, 2);
            w.kv_f64("rx_dbm", (s.fttr_rx_dbm_x100 as f64) / 100.0, 2);
            w.kv_str("bosa_chip", cstr_from_buf(&s.fttr_bosa_chip));
        } else {
            w.kv_bool("present", false);
        }
        w.kv_raw("state", &fttr_state);
        w.end_obj();

        // Daemon runtime JSON snapshots
        w.kv_raw("net", &net_state);
        w.kv_raw("mesh", &mesh_state);
        w.kv_raw("leases", &leases_state);
        w.kv_raw("flight", &flight_state);
        w.kv_raw("boot_timing", &boot_timing);
        w.kv_raw("tx", tx_status_json);
        w.end_obj();

        self.cached_json = w.into_string();
        self.cached_seq
    }

    pub fn sample_memory_json(&self) -> String {
        let mem = self.sample_memory();
        let mut w = JsonWriter::with_capacity(512);
        write_memory_json(&mut w, &mem);
        w.into_string()
    }

    pub fn current_rss_kb(&self) -> u64 {
        read_self_rss_kb(&self.resolve("/proc/self/status"))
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

    fn read_json_file(&self, abs_path: &str, fallback: &str) -> String {
        if let Some(raw) = self.read_text(abs_path) {
            let t = raw.trim();
            if is_plausible_json_container(t) {
                return t.to_string();
            }
        }
        fallback.to_string()
    }

    fn read_pon_shm(
        &mut self,
        touch_viewer: bool,
        now_ms: u64,
    ) -> Option<zte_pon_core::pon_shm::zte_pon_shm> {
        if self.shm_reader.is_none() {
            let p = self.resolve(ZTE_PON_SHM_PATH);
            if let Some(s) = p.to_str() {
                if let Ok(r) = ShmReader::open(s, true) {
                    self.shm_reader = Some(r);
                }
            }
        }
        let reader = self.shm_reader.as_ref()?;
        if touch_viewer {
            reader.touch_viewer_ms(now_ms);
        }
        reader.read_snapshot()
    }

    fn sample_cpu_stat(&mut self) -> (CpuUsagePct, Vec<CpuUsagePct>) {
        let mut total_out = CpuUsagePct {
            id: -1,
            ..CpuUsagePct::default()
        };
        let mut cores_out = Vec::new();
        let Some(text) = self.read_text("/proc/stat") else {
            return (total_out, cores_out);
        };
        let mut next_cores: Vec<(i32, CpuTimes)> = Vec::with_capacity(4);
        for line in text.lines() {
            let mut it = line.split_ascii_whitespace();
            let Some(label) = it.next() else { continue };
            if !label.starts_with("cpu") {
                continue;
            }
            let vals: Vec<u64> = it.take(8).map(|s| s.parse().unwrap_or(0)).collect();
            if vals.len() < 4 {
                continue;
            }
            let cur = CpuTimes {
                user: vals[0],
                nice: vals[1],
                system: vals[2],
                idle: vals[3],
                iowait: *vals.get(4).unwrap_or(&0),
                irq: *vals.get(5).unwrap_or(&0),
                softirq: *vals.get(6).unwrap_or(&0),
                steal: *vals.get(7).unwrap_or(&0),
            };
            if label == "cpu" {
                if let Some(prev) = self.prev_cpu_total {
                    total_out = compute_cpu_delta(-1, prev, cur);
                }
                self.prev_cpu_total = Some(cur);
            } else if let Ok(core_id) = label[3..].parse::<i32>() {
                let prev = self
                    .prev_cpu_cores
                    .iter()
                    .find(|(id, _)| *id == core_id)
                    .map(|(_, t)| *t);
                let pct = match prev {
                    Some(p) => compute_cpu_delta(core_id, p, cur),
                    None => CpuUsagePct {
                        id: core_id,
                        ..CpuUsagePct::default()
                    },
                };
                cores_out.push(pct);
                next_cores.push((core_id, cur));
            }
        }
        self.prev_cpu_cores = next_cores;
        (total_out, cores_out)
    }

    pub fn sample_memory(&self) -> MemorySnapshot {
        let mut out = MemorySnapshot::default();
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
                .filter_map(|s| s.parse::<u64>().ok())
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
        out.cgroup_system_core_min_kb = self
            .read_u64("/sys/fs/cgroup/system-core/memory.min")
            .map(|b| b / 1024);
        out.cgroup_apps_optional_kb = self
            .read_u64("/sys/fs/cgroup/apps-optional/memory.current")
            .map(|b| b / 1024);
        out.cgroup_apps_optional_high_kb = self
            .read_u64("/sys/fs/cgroup/apps-optional/memory.high")
            .map(|b| b / 1024);
        out.cgroup_apps_optional_max_kb = self
            .read_u64("/sys/fs/cgroup/apps-optional/memory.max")
            .map(|b| b / 1024);
        out.agentd_rss_kb = read_self_rss_kb(&self.resolve("/proc/self/status"));
        out.agentd_pss_kb = read_self_pss_kb(&self.resolve("/proc/self/smaps_rollup"));
        out
    }

    fn sample_flow_debug(&self) -> FlowStats {
        let text = self.read_text("/sys/kernel/debug/zx279133-flows-19000000.ethernet").or_else(|| {
            let dbg = self.resolve("/sys/kernel/debug");
            let entries = fs::read_dir(dbg).ok()?;
            for ent in entries.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if name.starts_with("zx279133-flows-") {
                    if let Ok(t) = fs::read_to_string(ent.path()) {
                        return Some(t);
                    }
                }
            }
            None
        });
        let Some(t) = text else {
            return FlowStats::default();
        };
        let mut st = FlowStats::default();
        for line in t.lines() {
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
            } else if toks.len() >= 3
                && matches!(toks[1], "up" | "down" | "lan")
                && matches!(toks[2], "full" | "multi")
            {
                st.hw_flows += 1;
            }
        }
        st
    }

    fn sample_wifi_debug(&self) -> WifiDebug {
        let mut out = WifiDebug::default();
        let Some(text) = self.read_text("/sys/kernel/debug/zx279133_wifi") else {
            return out;
        };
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
                    out.stas = v.split('(').next().unwrap_or("0").parse().unwrap_or(0);
                    if let Some(inner) = v.split('(').nth(1).map(|s| s.trim_end_matches(')')) {
                        for kv in inner.split(',') {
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

    fn sample_l2br_debug(&self) -> L2brDebug {
        let mut out = L2brDebug::default();
        let Some(text) = self.read_text(L2BR_DBG_PATH) else {
            return out;
        };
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

    fn sample_conntrack(&self) -> (u32, u32, u64) {
        let p = self.resolve("/proc/net/nf_conntrack");
        let Ok(file) = fs::File::open(&p) else {
            return (0, 0, 0);
        };
        let (tot, off) = sample_conntrack_reader(std::io::BufReader::new(file));
        let mut hw = 0u64;
        if let Ok(f2) = fs::File::open(&p) {
            let mut reader = std::io::BufReader::new(f2);
            let mut line = String::with_capacity(256);
            let mut seen = 0u32;
            while seen < 8192 {
                line.clear();
                match reader.read_line(&mut line) {
                    Ok(0) => break,
                    Ok(_) => {
                        seen += 1;
                        if line.contains("[HW_OFFLOAD]") {
                            hw += 1;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        (tot, off, hw)
    }

    fn sample_tcp_ext(&self) -> TcpExt {
        let mut out = TcpExt::default();
        let Some(text) = self.read_text("/proc/net/netstat") else {
            return out;
        };
        let mut headers: Vec<&str> = Vec::new();
        for line in text.lines() {
            let Some(rest) = line.strip_prefix("TcpExt:") else {
                continue;
            };
            let cols: Vec<&str> = rest.split_ascii_whitespace().collect();
            if headers.is_empty() {
                headers = cols;
            } else {
                for (h, v) in headers.iter().zip(cols.iter()) {
                    let Ok(n) = v.parse::<u64>() else { continue };
                    match *h {
                        "TCPOFOQueue" => out.ofo_queue = n,
                        "TCPOFODrop" => out.ofo_drop = n,
                        "TCPTimeouts" => out.timeouts = n,
                        _ => {}
                    }
                }
                break;
            }
        }
        out
    }

    fn discover_hwmon(&mut self) {
        if self.hwmon_scanned {
            return;
        }
        self.hwmon_scanned = true;
        let dir = self.resolve("/sys/class/hwmon");
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for ent in entries.flatten() {
            let fname = ent.file_name().to_string_lossy().into_owned();
            if !fname.starts_with("hwmon") {
                continue;
            }
            let npath = format!("/sys/class/hwmon/{fname}/name");
            let tpath = format!("/sys/class/hwmon/{fname}/temp1_input");
            let Some(name) = self.read_trimmed(&npath) else {
                continue;
            };
            if !self.resolve(&tpath).exists() {
                continue;
            }
            match name.as_str() {
                "zx279133_pvt" => self.hwmon_cpu = Some(tpath),
                "mt7996_phy0.0" => self.hwmon_w24 = Some(tpath),
                "mt7996_phy0.1" => self.hwmon_w5 = Some(tpath),
                _ => {}
            }
        }
    }

    fn sample_temps(&mut self) -> (Option<f64>, Option<f64>, Option<f64>) {
        self.discover_hwmon();
        let cpu = self
            .hwmon_cpu
            .as_deref()
            .and_then(|p| self.read_trimmed(p))
            .or_else(|| self.read_trimmed("/sys/class/thermal/thermal_zone0/temp"))
            .and_then(|s| s.parse::<i64>().ok())
            .map(|m| (m as f64) / 1000.0);
        let w24 = self
            .hwmon_w24
            .as_deref()
            .and_then(|p| self.read_trimmed(p))
            .and_then(|s| s.parse::<i64>().ok())
            .map(|m| (m as f64) / 1000.0);
        let w5 = self
            .hwmon_w5
            .as_deref()
            .and_then(|p| self.read_trimmed(p))
            .and_then(|s| s.parse::<i64>().ok())
            .map(|m| (m as f64) / 1000.0);
        (cpu, w24, w5)
    }
}

fn compute_cpu_delta(id: i32, prev: CpuTimes, cur: CpuTimes) -> CpuUsagePct {
    let dt = cur.total().saturating_sub(prev.total());
    if dt == 0 {
        return CpuUsagePct {
            id,
            ..CpuUsagePct::default()
        };
    }
    let dt_f = dt as f64;
    let d_active = cur.active().saturating_sub(prev.active()) as f64;
    let d_user = cur
        .user
        .saturating_add(cur.nice)
        .saturating_sub(prev.user.saturating_add(prev.nice)) as f64;
    let d_sys = cur
        .system
        .saturating_add(cur.irq)
        .saturating_sub(prev.system.saturating_add(prev.irq)) as f64;
    let d_sirq = cur.softirq.saturating_sub(prev.softirq) as f64;
    let d_io = cur.iowait.saturating_sub(prev.iowait) as f64;
    CpuUsagePct {
        id,
        usage_pct: (d_active * 100.0 / dt_f).clamp(0.0, 100.0),
        user_pct: (d_user * 100.0 / dt_f).clamp(0.0, 100.0),
        sys_pct: (d_sys * 100.0 / dt_f).clamp(0.0, 100.0),
        softirq_pct: (d_sirq * 100.0 / dt_f).clamp(0.0, 100.0),
        iowait_pct: (d_io * 100.0 / dt_f).clamp(0.0, 100.0),
    }
}

pub fn write_memory_json(w: &mut JsonWriter, m: &MemorySnapshot) {
    let ratio = if m.zram_compr_kb > 0 {
        (m.zram_orig_kb as f64) / (m.zram_compr_kb as f64)
    } else {
        0.0
    };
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
    w.kv_u64("agentd_rss_kb", m.agentd_rss_kb);
    match m.agentd_pss_kb {
        Some(v) => w.kv_u64("agentd_pss_kb", v),
        None => w.kv_null("agentd_pss_kb"),
    }
    w.key_obj("cgroups");
    match m.cgroup_system_core_kb {
        Some(v) => w.kv_u64("system_core_kb", v),
        None => w.kv_null("system_core_kb"),
    }
    match m.cgroup_system_core_min_kb {
        Some(v) => w.kv_u64("system_core_min_kb", v),
        None => w.kv_null("system_core_min_kb"),
    }
    match m.cgroup_apps_optional_kb {
        Some(v) => w.kv_u64("apps_optional_kb", v),
        None => w.kv_null("apps_optional_kb"),
    }
    match m.cgroup_apps_optional_high_kb {
        Some(v) => w.kv_u64("apps_optional_high_kb", v),
        None => w.kv_null("apps_optional_high_kb"),
    }
    match m.cgroup_apps_optional_max_kb {
        Some(v) => w.kv_u64("apps_optional_max_kb", v),
        None => w.kv_null("apps_optional_max_kb"),
    }
    w.end_obj();
    w.end_obj();
}

fn read_self_rss_kb(path: &Path) -> u64 {
    let text = fs::read_to_string(path)
        .or_else(|_| fs::read_to_string("/proc/self/status"))
        .unwrap_or_default();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            if let Some(v) = rest
                .split_ascii_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
            {
                return v;
            }
        }
    }
    0
}

fn read_self_pss_kb(path: &Path) -> Option<u64> {
    let text = fs::read_to_string(path)
        .or_else(|_| fs::read_to_string("/proc/self/smaps_rollup"))
        .ok()?;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("Pss:") {
            if let Some(v) = rest
                .split_ascii_whitespace()
                .next()
                .and_then(|s| s.parse::<u64>().ok())
            {
                return Some(v);
            }
        }
    }
    None
}

fn extract_kv<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    for tok in text.split_ascii_whitespace() {
        if let Some((k, v)) = tok.split_once('=') {
            if k == key {
                return Some(v);
            }
        }
    }
    None
}

/// Fast structural validation for embedded JSON files so partial writes never corrupt X-Ray JSON.
pub fn is_plausible_json_container(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 2 {
        return false;
    }
    let ok_pair = (b[0] == b'{' && b[b.len() - 1] == b'}')
        || (b[0] == b'[' && b[b.len() - 1] == b']');
    if !ok_pair {
        return false;
    }
    let mut depth: i32 = 0;
    let mut in_str = false;
    let mut esc = false;
    for &ch in b {
        if in_str {
            if esc {
                esc = false;
            } else if ch == b'\\' {
                esc = true;
            } else if ch == b'"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            b'"' => in_str = true,
            b'{' | b'[' => depth += 1,
            b'}' | b']' => {
                depth -= 1;
                if depth < 0 {
                    return false;
                }
            }
            _ => {}
        }
    }
    !in_str && depth == 0
}

#[derive(Default)]
struct FlowStats {
    zcam_used: u64,
    pending: u64,
    error: u64,
    hw_flows: u64,
}

#[derive(Default)]
struct WifiDebug {
    soc: String,
    mode: String,
    woe_enabled: bool,
    stas: u64,
    zcam: u64,
    mul: u64,
}

#[derive(Default)]
struct L2brDebug {
    ppu_armed: bool,
    entries: u64,
}

#[derive(Default)]
struct TcpExt {
    ofo_queue: u64,
    ofo_drop: u64,
    timeouts: u64,
}
