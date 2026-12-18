// SPDX-License-Identifier: GPL-2.0-only
//! cgroup v2 Data-Plane Fortress manager for ZWRT-OS 2.0:
//! - `/sys/fs/cgroup/system-core`: protects NPU/Wi-Fi/control plane (`memory.min`, `cpu.weight=1000`)
//! - `/sys/fs/cgroup/apps-optional`: hard-contains third-party apps (`memory.high`, `memory.max`,
//!   `cpu.max`, `pids.max`) so optional services can NEVER OOM or starve the data plane.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use zte_sys::json::JsonWriter;

pub const DEFAULT_CGROUP_ROOT: &str = "/sys/fs/cgroup";
pub const SYSTEM_CORE_GROUP: &str = "system-core";
pub const APPS_OPTIONAL_GROUP: &str = "apps-optional";

/// Policy for `/sys/fs/cgroup/system-core`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SystemCorePolicy {
    pub memory_min_bytes: u64,
    pub cpu_weight: u32,
}

impl Default for SystemCorePolicy {
    fn default() -> Self {
        Self {
            memory_min_bytes: 128 * 1024 * 1024, // 128 MiB guaranteed floor
            cpu_weight: 1000,
        }
    }
}

/// Resource limits for `/sys/fs/cgroup/apps-optional` or an individual app sub-cgroup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppCgroupLimits {
    pub memory_high_bytes: u64,
    pub memory_max_bytes: u64,
    pub cpu_quota_us: u64,
    pub cpu_period_us: u64,
    pub pids_max: u32,
}

impl Default for AppCgroupLimits {
    fn default() -> Self {
        Self {
            memory_high_bytes: 96 * 1024 * 1024, // 96 MiB soft reclaim threshold
            memory_max_bytes: 128 * 1024 * 1024, // 128 MiB hard OOM ceiling
            cpu_quota_us: 30_000,                // 30% of 100ms period
            cpu_period_us: 100_000,
            pids_max: 64,
        }
    }
}

impl AppCgroupLimits {
    pub fn cpu_max_string(&self) -> String {
        if self.cpu_quota_us == 0 {
            format!("max {}", self.cpu_period_us.max(10_000))
        } else {
            format!("{} {}", self.cpu_quota_us, self.cpu_period_us.max(10_000))
        }
    }

    /// Clamp child app limits so an optional app can NEVER exceed the parent fortress ceiling.
    pub fn clamp_to_parent(&self, parent: &AppCgroupLimits) -> AppCgroupLimits {
        let max_mem = self.memory_max_bytes.min(parent.memory_max_bytes);
        let high_mem = self
            .memory_high_bytes
            .min(parent.memory_high_bytes)
            .min(max_mem);
        let period = self.cpu_period_us.max(10_000);
        let quota = if parent.cpu_quota_us > 0 {
            let scaled_parent = parent
                .cpu_quota_us
                .saturating_mul(period)
                / parent.cpu_period_us.max(10_000);
            if self.cpu_quota_us == 0 {
                scaled_parent
            } else {
                self.cpu_quota_us.min(scaled_parent)
            }
        } else {
            self.cpu_quota_us
        };
        AppCgroupLimits {
            memory_high_bytes: high_mem,
            memory_max_bytes: max_mem,
            cpu_quota_us: quota,
            cpu_period_us: period,
            pids_max: self.pids_max.clamp(4, parent.pids_max.max(4)),
        }
    }
}

/// Parse human-readable memory sizes (`64M`, `96MiB`, `512K`, `1G`, raw bytes).
pub fn parse_byte_size(s: &str) -> Result<u64, String> {
    let raw = s.trim();
    if raw.is_empty() {
        return Err("empty size value".to_string());
    }
    let upper = raw.to_ascii_uppercase();
    let (num_str, mult): (&str, u64) = if let Some(n) = upper.strip_suffix("GIB").or_else(|| upper.strip_suffix('G')) {
        (n, 1024 * 1024 * 1024)
    } else if let Some(n) = upper.strip_suffix("MIB").or_else(|| upper.strip_suffix('M')) {
        (n, 1024 * 1024)
    } else if let Some(n) = upper.strip_suffix("KIB").or_else(|| upper.strip_suffix('K')) {
        (n, 1024)
    } else if let Some(n) = upper.strip_suffix('B') {
        (n, 1)
    } else {
        (upper.as_str(), 1)
    };
    let val = num_str
        .trim()
        .parse::<u64>()
        .map_err(|_| format!("invalid byte size: {s}"))?;
    val.checked_mul(mult)
        .ok_or_else(|| format!("byte size overflow: {s}"))
}

/// Format byte sizes compactly for TOML/human display (`64M`, `512K`, or raw bytes).
pub fn format_byte_size(bytes: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    const KIB: u64 = 1024;
    if bytes > 0 && bytes % MIB == 0 {
        format!("{}M", bytes / MIB)
    } else if bytes > 0 && bytes % KIB == 0 {
        format!("{}K", bytes / KIB)
    } else {
        bytes.to_string()
    }
}

/// Parse `cpu.max` string (`"30000 100000"` or `"max 100000"` or `"25%"`).
pub fn parse_cpu_max(s: &str) -> Result<(u64, u64), String> {
    let trimmed = s.trim();
    if let Some(pct_str) = trimmed.strip_suffix('%') {
        let pct = pct_str
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("invalid cpu percentage: {s}"))?;
        if pct == 0 || pct > 200 {
            return Err(format!("cpu percentage out of range (1..=200): {s}"));
        }
        return Ok((pct * 1_000, 100_000));
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    if parts.len() != 2 {
        return Err(format!(
            "expected '<quota_us> <period_us>' or '<pct>%', got: {s}"
        ));
    }
    let quota = if parts[0] == "max" {
        0
    } else {
        parts[0]
            .parse::<u64>()
            .map_err(|_| format!("invalid cpu quota: {}", parts[0]))?
    };
    let period = parts[1]
        .parse::<u64>()
        .map_err(|_| format!("invalid cpu period: {}", parts[1]))?;
    if period < 1_000 {
        return Err(format!("cpu period too small: {period}"));
    }
    Ok((quota, period))
}

#[derive(Debug, Clone, Default)]
pub struct CgroupStats {
    pub path: String,
    pub exists: bool,
    pub memory_current: u64,
    pub memory_min: Option<u64>,
    pub memory_high: Option<u64>,
    pub memory_max: Option<u64>,
    pub memory_oom_kills: u64,
    pub memory_high_events: u64,
    pub cpu_weight: Option<u32>,
    pub cpu_max: Option<String>,
    pub cpu_usage_usec: u64,
    pub cpu_throttled_usec: u64,
    pub pids_current: u32,
    pub pids_max: Option<u32>,
    pub procs: Vec<i32>,
}

impl CgroupStats {
    pub fn write_json(&self, jw: &mut JsonWriter) {
        jw.begin_obj();
        jw.kv_str("path", &self.path);
        jw.kv_bool("exists", self.exists);
        jw.kv_u64("memory_current_bytes", self.memory_current);
        match self.memory_min {
            Some(v) => jw.kv_u64("memory_min_bytes", v),
            None => jw.kv_null("memory_min_bytes"),
        }
        match self.memory_high {
            Some(v) => jw.kv_u64("memory_high_bytes", v),
            None => jw.kv_null("memory_high_bytes"),
        }
        match self.memory_max {
            Some(v) => jw.kv_u64("memory_max_bytes", v),
            None => jw.kv_null("memory_max_bytes"),
        }
        jw.kv_u64("memory_high_events", self.memory_high_events);
        jw.kv_u64("memory_oom_kills", self.memory_oom_kills);
        match self.cpu_weight {
            Some(v) => jw.kv_u64("cpu_weight", v as u64),
            None => jw.kv_null("cpu_weight"),
        }
        jw.kv_opt_str("cpu_max", self.cpu_max.as_deref());
        jw.kv_u64("cpu_usage_usec", self.cpu_usage_usec);
        jw.kv_u64("cpu_throttled_usec", self.cpu_throttled_usec);
        jw.kv_u64("pids_current", self.pids_current as u64);
        match self.pids_max {
            Some(v) => jw.kv_u64("pids_max", v as u64),
            None => jw.kv_null("pids_max"),
        }
        jw.key_arr("pids");
        for &p in &self.procs {
            jw.val_i64(p as i64);
        }
        jw.end_arr();
        jw.end_obj();
    }
}

/// Controller for the two-tier cgroup v2 fortress (`system-core` + `apps-optional`).
#[derive(Debug, Clone)]
pub struct CgroupFortress {
    root: PathBuf,
}

impl CgroupFortress {
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn system_core_dir(&self) -> PathBuf {
        self.root.join(SYSTEM_CORE_GROUP)
    }

    pub fn apps_optional_dir(&self) -> PathBuf {
        self.root.join(APPS_OPTIONAL_GROUP)
    }

    pub fn app_dir(&self, app_name: &str) -> PathBuf {
        self.apps_optional_dir().join(app_name)
    }

    /// Initialize `/sys/fs/cgroup/system-core` and `/sys/fs/cgroup/apps-optional`,
    /// enabling `cpu`, `memory`, and `pids` controllers cleanly.
    pub fn init(
        &self,
        core: &SystemCorePolicy,
        apps: &AppCgroupLimits,
    ) -> io::Result<()> {
        fs::create_dir_all(&self.root)?;
        self.enable_controllers(&self.root)?;

        let core_dir = self.system_core_dir();
        fs::create_dir_all(&core_dir)?;
        write_cg_file(&core_dir.join("memory.min"), &core.memory_min_bytes.to_string())?;
        write_cg_file(&core_dir.join("cpu.weight"), &core.cpu_weight.clamp(1, 10000).to_string())?;

        let apps_dir = self.apps_optional_dir();
        fs::create_dir_all(&apps_dir)?;
        self.enable_controllers(&apps_dir)?;
        self.apply_apps_limits_at(&apps_dir, apps)?;
        write_cg_file(&apps_dir.join("cpu.weight"), "100")?;
        Ok(())
    }

    fn enable_controllers(&self, dir: &Path) -> io::Result<()> {
        let avail_path = dir.join("cgroup.controllers");
        let subtree_path = dir.join("cgroup.subtree_control");
        let want = ["cpu", "memory", "pids"];

        let to_enable: Vec<String> = if let Ok(avail) = fs::read_to_string(&avail_path) {
            let tokens: Vec<&str> = avail.split_whitespace().collect();
            want.iter()
                .filter(|c| tokens.contains(c))
                .map(|c| format!("+{c}"))
                .collect()
        } else {
            want.iter().map(|c| format!("+{c}")).collect()
        };

        if !to_enable.is_empty() {
            // Try batch enable first, then individual fallback (real kernel cgroupfs)
            let batch = to_enable.join(" ");
            if fs::write(&subtree_path, format!("{batch}\n")).is_err() {
                for item in &to_enable {
                    let _ = fs::write(&subtree_path, format!("{item}\n"));
                }
            }
        }
        Ok(())
    }

    pub fn apply_apps_limits_at(&self, dir: &Path, limits: &AppCgroupLimits) -> io::Result<()> {
        fs::create_dir_all(dir)?;
        write_cg_file(&dir.join("memory.high"), &limits.memory_high_bytes.to_string())?;
        write_cg_file(&dir.join("memory.max"), &limits.memory_max_bytes.to_string())?;
        write_cg_file(&dir.join("cpu.max"), &limits.cpu_max_string())?;
        write_cg_file(&dir.join("pids.max"), &limits.pids_max.max(4).to_string())?;
        Ok(())
    }

    /// Create/update a per-app child cgroup under `apps-optional/<name>` clamped to fortress ceiling.
    pub fn configure_app(
        &self,
        app_name: &str,
        limits: &AppCgroupLimits,
        ceiling: &AppCgroupLimits,
    ) -> io::Result<AppCgroupLimits> {
        let effective = limits.clamp_to_parent(ceiling);
        let dir = self.app_dir(app_name);
        self.apply_apps_limits_at(&dir, &effective)?;
        Ok(effective)
    }

    pub fn attach_core_pid(&self, pid: i32) -> io::Result<()> {
        let dir = self.system_core_dir();
        fs::create_dir_all(&dir)?;
        write_cg_file(&dir.join("cgroup.procs"), &pid.to_string())
    }

    pub fn attach_app_pid(&self, app_name: &str, pid: i32) -> io::Result<()> {
        let dir = self.app_dir(app_name);
        fs::create_dir_all(&dir)?;
        write_cg_file(&dir.join("cgroup.procs"), &pid.to_string())
    }

    pub fn remove_app_cgroup(&self, app_name: &str) -> io::Result<()> {
        let dir = self.app_dir(app_name);
        if !dir.exists() {
            return Ok(());
        }
        // In real cgroupfs, rmdir removes an empty cgroup; in test/sim dirs, remove_dir_all cleans files
        match fs::remove_dir(&dir) {
            Ok(()) => Ok(()),
            Err(_) => fs::remove_dir_all(&dir),
        }
    }

    pub fn read_stats(&self, dir: &Path) -> CgroupStats {
        let mut st = CgroupStats {
            path: dir.to_string_lossy().into_owned(),
            exists: dir.exists(),
            ..Default::default()
        };
        if !st.exists {
            return st;
        }
        st.memory_current = read_u64_file(&dir.join("memory.current")).unwrap_or(0);
        st.memory_min = read_u64_file(&dir.join("memory.min"));
        st.memory_high = read_u64_file(&dir.join("memory.high"));
        st.memory_max = read_u64_file(&dir.join("memory.max"));
        st.cpu_weight = read_u64_file(&dir.join("cpu.weight")).map(|v| v as u32);
        st.cpu_max = fs::read_to_string(dir.join("cpu.max"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        st.pids_current = read_u64_file(&dir.join("pids.current")).unwrap_or(0) as u32;
        st.pids_max = read_u64_file(&dir.join("pids.max")).map(|v| v as u32);

        if let Ok(events) = fs::read_to_string(dir.join("memory.events")) {
            for line in events.lines() {
                let mut parts = line.split_whitespace();
                if let (Some(k), Some(v)) = (parts.next(), parts.next()) {
                    if let Ok(n) = v.parse::<u64>() {
                        match k {
                            "high" => st.memory_high_events = n,
                            "oom_kill" => st.memory_oom_kills = n,
                            _ => {}
                        }
                    }
                }
            }
        }

        if let Ok(cpu_stat) = fs::read_to_string(dir.join("cpu.stat")) {
            for line in cpu_stat.lines() {
                let mut parts = line.split_whitespace();
                if let (Some(k), Some(v)) = (parts.next(), parts.next()) {
                    if let Ok(n) = v.parse::<u64>() {
                        match k {
                            "usage_usec" => st.cpu_usage_usec = n,
                            "throttled_usec" => st.cpu_throttled_usec = n,
                            _ => {}
                        }
                    }
                }
            }
        }

        if let Ok(procs) = fs::read_to_string(dir.join("cgroup.procs")) {
            for line in procs.lines() {
                if let Ok(pid) = line.trim().parse::<i32>() {
                    st.procs.push(pid);
                }
            }
        }
        st
    }
}

fn write_cg_file(path: &Path, val: &str) -> io::Result<()> {
    fs::write(path, format!("{val}\n"))
}

fn read_u64_file(path: &Path) -> Option<u64> {
    let text = fs::read_to_string(path).ok()?;
    let trimmed = text.trim();
    if trimmed == "max" {
        return None;
    }
    trimmed.parse::<u64>().ok()
}
