// SPDX-License-Identifier: GPL-2.0-only
//! Sandboxed third-party app lifecycle manager in `/overlay/zwrt-apps/<name>/`.
//! Isolates Mihomo / Sing-box / AdGuardHome / Alist / custom binaries inside
//! `/sys/fs/cgroup/apps-optional/<name>` so core routing/Wi-Fi never OOMs.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::os::raw::c_int;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{kill, monotonic_ms, SIGTERM};

use crate::cgroup::{
    format_byte_size, AppCgroupLimits, CgroupFortress, CgroupStats, SystemCorePolicy,
};
use crate::manifest::{validate_app_name, AppManifest, AppPreset};

pub const DEFAULT_APPS_ROOT: &str = "/overlay/zwrt-apps";
pub const DEFAULT_RUN_DIR: &str = "/run/zwrt";
const SIGKILL: c_int = 9;

#[derive(Debug, Clone)]
pub struct InstallRequest {
    pub name: String,
    pub binary_src: PathBuf,
    pub version: String,
    pub preset: AppPreset,
    pub custom_args: Option<Vec<String>>,
    pub limits_override: Option<AppCgroupLimits>,
    pub env: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct AppRuntimeStatus {
    pub manifest: AppManifest,
    pub running: bool,
    pub pid: Option<i32>,
    pub rss_bytes: u64,
    pub cgroup: CgroupStats,
}

#[derive(Debug, Clone)]
pub struct SandboxSnapshot {
    pub system_core: CgroupStats,
    pub apps_optional: CgroupStats,
    pub apps: Vec<AppRuntimeStatus>,
}

pub struct SandboxManager {
    apps_root: PathBuf,
    fortress: CgroupFortress,
    run_dir: PathBuf,
    core_policy: SystemCorePolicy,
    apps_ceiling: AppCgroupLimits,
}

impl SandboxManager {
    pub fn new(apps_root: PathBuf, cgroup_root: PathBuf, run_dir: PathBuf) -> Self {
        Self {
            apps_root,
            fortress: CgroupFortress::new(cgroup_root),
            run_dir,
            core_policy: SystemCorePolicy::default(),
            apps_ceiling: AppCgroupLimits::default(),
        }
    }

    pub fn fortress(&self) -> &CgroupFortress {
        &self.fortress
    }

    pub fn app_dir(&self, name: &str) -> PathBuf {
        self.apps_root.join(name)
    }

    pub fn manifest_path(&self, name: &str) -> PathBuf {
        self.app_dir(name).join("manifest.toml")
    }

    pub fn pid_path(&self, name: &str) -> PathBuf {
        self.app_dir(name).join("app.pid")
    }

    pub fn init_fortress(
        &mut self,
        core: SystemCorePolicy,
        ceiling: AppCgroupLimits,
    ) -> Result<(), String> {
        self.core_policy = core;
        self.apps_ceiling = ceiling;
        self.fortress
            .init(&self.core_policy, &self.apps_ceiling)
            .map_err(|e| format!("failed to initialize cgroup v2 fortress: {e}"))?;
        let _ = fs::create_dir_all(&self.apps_root);
        let _ = fs::create_dir_all(&self.run_dir);
        Ok(())
    }

    /// Install a binary into `/overlay/zwrt-apps/<name>/` with `manifest.toml` and cgroup v2 limits.
    pub fn install(&self, req: &InstallRequest) -> Result<AppManifest, String> {
        validate_app_name(&req.name)?;
        if !req.binary_src.is_file() {
            return Err(format!(
                "source binary does not exist: {}",
                req.binary_src.display()
            ));
        }

        let dir = self.app_dir(&req.name);
        let bin_dir = dir.join("bin");
        let cfg_dir = dir.join("config");
        let data_dir = dir.join("data");
        fs::create_dir_all(&bin_dir)
            .and_then(|_| fs::create_dir_all(&cfg_dir))
            .and_then(|_| fs::create_dir_all(&data_dir))
            .map_err(|e| format!("cannot create app directories: {e}"))?;

        let dst_bin = bin_dir.join(&req.name);
        fs::copy(&req.binary_src, &dst_bin)
            .map_err(|e| format!("failed to copy binary to {}: {e}", dst_bin.display()))?;
        fs::set_permissions(&dst_bin, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("failed to chmod 0755 {}: {e}", dst_bin.display()))?;

        let raw_limits = req
            .limits_override
            .clone()
            .unwrap_or_else(|| req.preset.default_limits());
        let clamped_limits = raw_limits.clamp_to_parent(&self.apps_ceiling);

        let args = req
            .custom_args
            .clone()
            .unwrap_or_else(|| req.preset.default_args(&dir));

        let manifest = AppManifest {
            name: req.name.clone(),
            version: req.version.clone(),
            preset: req.preset,
            binary: dst_bin.to_string_lossy().into_owned(),
            args,
            workdir: data_dir.to_string_lossy().into_owned(),
            enabled: true,
            auto_restart: true,
            limits: clamped_limits.clone(),
            env: req.env.clone(),
        };

        manifest
            .save(&self.manifest_path(&req.name))
            .map_err(|e| format!("failed to write manifest.toml: {e}"))?;

        // Ensure fortress + per-app cgroup exist
        let _ = self.fortress.init(&self.core_policy, &self.apps_ceiling);
        let _ = self
            .fortress
            .configure_app(&req.name, &clamped_limits, &self.apps_ceiling);

        Ok(manifest)
    }

    /// Start an installed app inside `/sys/fs/cgroup/apps-optional/<name>`.
    pub fn start(&self, name: &str) -> Result<i32, String> {
        validate_app_name(name)?;
        let manifest = AppManifest::load(&self.manifest_path(name))?;
        if !manifest.enabled {
            return Err(format!("app {name} is disabled in manifest.toml"));
        }

        if let Some(pid) = self.read_live_pid(name) {
            return Err(format!("app {name} is already running (pid={pid})"));
        }

        if !Path::new(&manifest.binary).is_file() {
            return Err(format!("app binary missing: {}", manifest.binary));
        }

        let _ = self.fortress.init(&self.core_policy, &self.apps_ceiling);
        let _ = self
            .fortress
            .configure_app(name, &manifest.limits, &self.apps_ceiling);

        let dir = self.app_dir(name);
        let log_path = dir.join("app.log");
        let log_out = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .map_err(|e| format!("cannot open log {}: {e}", log_path.display()))?;
        let log_err = log_out
            .try_clone()
            .map_err(|e| format!("cannot clone log fd: {e}"))?;

        let mut cmd = Command::new(&manifest.binary);
        cmd.args(&manifest.args)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_out))
            .stderr(Stdio::from(log_err));

        if !manifest.workdir.is_empty() && Path::new(&manifest.workdir).is_dir() {
            cmd.current_dir(&manifest.workdir);
        }
        for (k, v) in &manifest.env {
            cmd.env(k, v);
        }

        let child = cmd
            .spawn()
            .map_err(|e| format!("failed to spawn {}: {e}", manifest.binary))?;
        let pid = child.id() as i32;
        std::mem::forget(child);

        // Bind running PID into its apps-optional/<name> cgroup immediately
        let _ = self.fortress.attach_app_pid(name, pid);
        fs::write(self.pid_path(name), format!("{pid}\n"))
            .map_err(|e| format!("failed to write pid file: {e}"))?;

        let _ = self.write_state_snapshot();
        Ok(pid)
    }

    /// Gracefully stop a sandboxed app (`SIGTERM`, wait up to 2.5s, then `SIGKILL`).
    pub fn stop(&self, name: &str) -> Result<bool, String> {
        validate_app_name(name)?;
        let mut pids = Vec::new();
        if let Some(pid) = self.read_live_pid(name) {
            pids.push(pid);
        }
        let cg_stats = self.fortress.read_stats(&self.fortress.app_dir(name));
        for p in cg_stats.procs {
            if p > 1 && !pids.contains(&p) && is_pid_alive(p) {
                pids.push(p);
            }
        }

        if pids.is_empty() {
            let _ = fs::remove_file(self.pid_path(name));
            return Ok(false);
        }

        for &pid in &pids {
            unsafe {
                kill(pid, SIGTERM);
            }
        }

        let deadline = monotonic_ms().saturating_add(2_500);
        while monotonic_ms() < deadline {
            if pids.iter().all(|&p| !is_pid_alive(p)) {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }

        for &pid in &pids {
            if is_pid_alive(pid) {
                unsafe {
                    kill(pid, SIGKILL);
                }
            }
        }
        // Brief reap wait so zombie clears if it was our child
        let _ = thread::sleep(Duration::from_millis(20));
        let _ = fs::remove_file(self.pid_path(name));
        let _ = self.write_state_snapshot();
        Ok(true)
    }

    /// Update limits for a specific app in both `manifest.toml` and live cgroup v2.
    pub fn update_app_limits(
        &self,
        name: &str,
        memory_high: Option<u64>,
        memory_max: Option<u64>,
        cpu_max: Option<(u64, u64)>,
        pids_max: Option<u32>,
    ) -> Result<AppCgroupLimits, String> {
        validate_app_name(name)?;
        let mut manifest = AppManifest::load(&self.manifest_path(name))?;
        if let Some(v) = memory_high {
            manifest.limits.memory_high_bytes = v;
        }
        if let Some(v) = memory_max {
            manifest.limits.memory_max_bytes = v;
        }
        if let Some((q, p)) = cpu_max {
            manifest.limits.cpu_quota_us = q;
            manifest.limits.cpu_period_us = p;
        }
        if let Some(v) = pids_max {
            manifest.limits.pids_max = v;
        }

        let effective = manifest.limits.clamp_to_parent(&self.apps_ceiling);
        manifest.limits = effective.clone();
        manifest
            .save(&self.manifest_path(name))
            .map_err(|e| format!("failed to persist manifest limits: {e}"))?;
        self.fortress
            .configure_app(name, &effective, &self.apps_ceiling)
            .map_err(|e| format!("failed to apply cgroup limits: {e}"))?;
        let _ = self.write_state_snapshot();
        Ok(effective)
    }

    /// Stop and cleanly remove an installed app + its cgroup directory.
    pub fn remove(&self, name: &str) -> Result<(), String> {
        validate_app_name(name)?;
        let dir = self.app_dir(name);
        if !dir.exists() {
            return Err(format!("app {name} is not installed"));
        }
        let _ = self.stop(name);
        let _ = self.fortress.remove_app_cgroup(name);
        fs::remove_dir_all(&dir)
            .map_err(|e| format!("failed to remove {}: {e}", dir.display()))?;
        let _ = self.write_state_snapshot();
        Ok(())
    }

    pub fn snapshot(&self, filter_name: Option<&str>) -> Result<SandboxSnapshot, String> {
        if let Some(name) = filter_name {
            validate_app_name(name)?;
        }

        let system_core = self.fortress.read_stats(&self.fortress.system_core_dir());
        let apps_optional = self.fortress.read_stats(&self.fortress.apps_optional_dir());

        let mut app_names = Vec::new();
        if let Some(name) = filter_name {
            if self.manifest_path(name).is_file() {
                app_names.push(name.to_string());
            } else {
                return Err(format!("app {name} is not installed"));
            }
        } else if let Ok(entries) = fs::read_dir(&self.apps_root) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.is_dir() && p.join("manifest.toml").is_file() {
                    if let Some(n) = entry.file_name().to_str() {
                        app_names.push(n.to_string());
                    }
                }
            }
            app_names.sort();
        }

        let mut apps = Vec::with_capacity(app_names.len());
        for name in app_names {
            if let Ok(manifest) = AppManifest::load(&self.manifest_path(&name)) {
                let pid = self.read_live_pid(&name);
                let running = pid.is_some();
                let rss_bytes = pid.map(read_proc_rss_bytes).unwrap_or(0);
                let cgroup = self.fortress.read_stats(&self.fortress.app_dir(&name));
                apps.push(AppRuntimeStatus {
                    manifest,
                    running,
                    pid,
                    rss_bytes,
                    cgroup,
                });
            }
        }

        Ok(SandboxSnapshot {
            system_core,
            apps_optional,
            apps,
        })
    }

    pub fn read_live_pid(&self, name: &str) -> Option<i32> {
        let raw = fs::read_to_string(self.pid_path(name)).ok()?;
        let pid = raw.trim().parse::<i32>().ok()?;
        if pid > 1 && is_pid_alive(pid) {
            Some(pid)
        } else {
            None
        }
    }

    pub fn write_state_snapshot(&self) -> Result<(), String> {
        let snap = self.snapshot(None)?;
        let path = self.run_dir.join("sandbox-state.json");
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
        }
        let tmp = path.with_extension("json.tmp");
        fs::write(&tmp, snap.to_json())
            .and_then(|_| fs::rename(&tmp, &path))
            .map_err(|e| format!("failed to write sandbox state: {e}"))
    }
}

impl SandboxSnapshot {
    pub fn to_json(&self) -> String {
        let mut jw = JsonWriter::with_capacity(2048);
        jw.begin_obj();
        jw.kv_str("schema", "zwrt-sandbox/v1");
        jw.key("system_core");
        self.system_core.write_json(&mut jw);
        jw.key("apps_optional");
        self.apps_optional.write_json(&mut jw);

        jw.key_arr("apps");
        for app in &self.apps {
            jw.begin_obj();
            jw.kv_str("name", &app.manifest.name);
            jw.kv_str("version", &app.manifest.version);
            jw.kv_str("preset", app.manifest.preset.as_str());
            jw.kv_bool("enabled", app.manifest.enabled);
            jw.kv_bool("running", app.running);
            match app.pid {
                Some(p) => jw.kv_i64("pid", p as i64),
                None => jw.kv_null("pid"),
            }
            jw.kv_u64("rss_bytes", app.rss_bytes);
            jw.kv_str("binary", &app.manifest.binary);
            jw.key_obj("limits");
            jw.kv_u64("memory_high_bytes", app.manifest.limits.memory_high_bytes);
            jw.kv_u64("memory_max_bytes", app.manifest.limits.memory_max_bytes);
            jw.kv_str("cpu_max", &app.manifest.limits.cpu_max_string());
            jw.kv_u64("pids_max", app.manifest.limits.pids_max as u64);
            jw.end_obj();
            jw.key("cgroup");
            app.cgroup.write_json(&mut jw);
            jw.end_obj();
        }
        jw.end_arr();
        jw.end_obj();
        jw.into_string()
    }

    pub fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str("ZWRT-OS 2.0 cgroup v2 Data-Plane Fortress\n");
        out.push_str(&format!(
            "  system-core  : exists={} mem_min={} cpu.weight={} mem_cur={}\n",
            self.system_core.exists,
            self.system_core
                .memory_min
                .map(format_byte_size)
                .unwrap_or_else(|| "unset".to_string()),
            self.system_core
                .cpu_weight
                .map(|w| w.to_string())
                .unwrap_or_else(|| "unset".to_string()),
            format_byte_size(self.system_core.memory_current),
        ));
        out.push_str(&format!(
            "  apps-optional: exists={} mem_high={} mem_max={} cpu.max={} pids_max={} oom_kills={}\n",
            self.apps_optional.exists,
            self.apps_optional
                .memory_high
                .map(format_byte_size)
                .unwrap_or_else(|| "unset".to_string()),
            self.apps_optional
                .memory_max
                .map(format_byte_size)
                .unwrap_or_else(|| "unset".to_string()),
            self.apps_optional
                .cpu_max
                .as_deref()
                .unwrap_or("unset"),
            self.apps_optional
                .pids_max
                .map(|v| v.to_string())
                .unwrap_or_else(|| "unset".to_string()),
            self.apps_optional.memory_oom_kills,
        ));
        out.push_str(&format!("Sandboxed Apps ({}):\n", self.apps.len()));
        if self.apps.is_empty() {
            out.push_str("  (none installed)\n");
        }
        for app in &self.apps {
            let state = if app.running { "running" } else { "stopped" };
            out.push_str(&format!(
                "  - {} [{}] state={} pid={} rss={} limits=(mem {}/{}, cpu {}, pids {})\n",
                app.manifest.name,
                app.manifest.preset.as_str(),
                state,
                app.pid
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "-".to_string()),
                format_byte_size(app.rss_bytes),
                format_byte_size(app.manifest.limits.memory_high_bytes),
                format_byte_size(app.manifest.limits.memory_max_bytes),
                app.manifest.limits.cpu_max_string(),
                app.manifest.limits.pids_max,
            ));
        }
        out
    }
}

pub fn is_pid_alive(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    // Check if process is zombie in /proc/<pid>/stat
    if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) {
        if let Some(rparen) = stat.rfind(')') {
            let rest = stat[rparen + 1..].trim_start();
            if rest.starts_with('Z') {
                return false;
            }
        }
    }
    let rc = unsafe { kill(pid, 0) };
    if rc == 0 {
        return true;
    }
    let err = std::io::Error::last_os_error().raw_os_error();
    err == Some(zte_sys::libc_ffi::EACCES) || err == Some(1) // EPERM means alive
}

fn read_proc_rss_bytes(pid: i32) -> u64 {
    let Ok(statm) = fs::read_to_string(format!("/proc/{pid}/statm")) else {
        return 0;
    };
    let mut parts = statm.split_whitespace();
    let _size = parts.next();
    let resident_pages = parts
        .next()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    resident_pages.saturating_mul(4096)
}
