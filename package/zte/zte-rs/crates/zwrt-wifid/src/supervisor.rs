// SPDX-License-Identifier: GPL-2.0-only
//! Direct `/usr/sbin/hostapd` process supervisor & MT7993 single-wiphy VAP initializer
//! for `zwrt-wifid daemon` / `apply`.
//!
//! - Before spawning `hostapd`, ensures single-wiphy AP netdevs (`phy0.0-ap0`, `phy0.1-ap0`)
//!   exist on `phy0` via `/usr/sbin/iw` (removing unconfigured default `wlan0` if present).
//! - Spawns `hostapd` with ONLY the generated per-radio configs (`radio_2g` and `radio_5g`,
//!   which already embed MLO `mld_ap=1`/`mld_addr`/`link_id` directives).
//! - Captures `hostapd` stdout/stderr into `/run/zwrt/hostapd/hostapd.log` (capped/truncated
//!   on respawn so real-hardware diagnostics never vanish with PID 1 stderr).
//! - Respawns with exponential backoff on unexpected exit, terminates cleanly on `SIGTERM`/`SIGINT`
//!   without leaving zombies, and gracefully skips launching when binaries/hardware are absent.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use zte_sys::libc_ffi::{kill, pid_t, SIGTERM};
use zte_sys::sysfs::resolve_path;

use crate::hostapd_cfg::GeneratedHostapdBundle;

pub const DEFAULT_HOSTAPD_BIN: &str = "/usr/sbin/hostapd";
pub const DEFAULT_HOSTAPD_LOG: &str = "/run/zwrt/hostapd/hostapd.log";
pub const DEFAULT_IW_BIN: &str = "/usr/sbin/iw";
pub const DEFAULT_MT7993_PHY: &str = "phy0";

const DEFAULT_BASE_BACKOFF_MS: u64 = 1000;
const DEFAULT_MAX_BACKOFF_MS: u64 = 15_000;
const HEALTHY_UPTIME_SECS: u64 = 30;
const STOP_GRACE_MS: u64 = 2000;
const MAX_HOSTAPD_LOG_BYTES: u64 = 128 * 1024;
const KEEP_HOSTAPD_LOG_TAIL_BYTES: usize = 16 * 1024;

/// A single planned `iw` invocation (arguments excluding argv[0]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IwCommand {
    pub args: Vec<String>,
}

impl IwCommand {
    pub fn display_cmd(&self) -> String {
        format!("iw {}", self.args.join(" "))
    }
}

/// Result of attempting to ensure MT7993 single-wiphy VAP interfaces exist.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct VapEnsureReport {
    pub phy_present: bool,
    pub iw_bin: Option<String>,
    pub planned: Vec<IwCommand>,
    pub executed: usize,
    pub warnings: Vec<String>,
}

/// Extract ONLY the generated per-radio `hostapd` config paths (`radio_2g` and `radio_5g`).
///
/// Explicitly omits the standalone `mlo_group` descriptor (`hostapd-zte-mld0.conf`), which
/// lacks `hw_mode`/`channel` because MLO link parameters are embedded in the per-radio configs.
pub fn radio_config_paths(out_dir: &Path, bundle: &GeneratedHostapdBundle) -> Vec<PathBuf> {
    let mut paths = Vec::with_capacity(2);
    if let Some((ref fname, _)) = bundle.radio_2g {
        paths.push(out_dir.join(fname));
    }
    if let Some((ref fname, _)) = bundle.radio_5g {
        paths.push(out_dir.join(fname));
    }
    paths
}

/// Extract target AP interface names (`interface=<name>`) from per-radio hostapd config files.
/// Falls back to stripping `hostapd-` prefix and `.conf` suffix from filenames.
pub fn extract_vap_ifaces_from_configs(config_paths: &[PathBuf]) -> Vec<String> {
    let mut ifaces = Vec::with_capacity(config_paths.len());
    for path in config_paths {
        let mut found = None;
        if let Ok(content) = fs::read_to_string(path) {
            for line in content.lines() {
                let trimmed = line.trim();
                if let Some(val) = trimmed.strip_prefix("interface=") {
                    let iface = val.trim();
                    if !iface.is_empty() {
                        found = Some(iface.to_string());
                        break;
                    }
                }
            }
        }
        if found.is_none() {
            if let Some(stem) = path
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|s| s.strip_prefix("hostapd-"))
                .and_then(|s| s.strip_suffix(".conf"))
            {
                if !stem.is_empty() {
                    found = Some(stem.to_string());
                }
            }
        }
        if let Some(iface) = found {
            if !ifaces.contains(&iface) {
                ifaces.push(iface);
            }
        }
    }
    ifaces
}

/// Plan idempotent `iw` commands to create missing MT7993 single-wiphy AP netdevs on `phy`.
///
/// - If `<sys_root>/class/ieee80211/<phy>` does not exist, returns an empty plan (no radio hardware).
/// - If all requested `ifnames` already exist under `<sys_root>/class/net/`, returns an empty plan.
/// - If one or more requested `ifnames` are absent:
///   - Removes default unconfigured `wlan0` (`iw dev wlan0 del`) if `<sys_root>/class/net/wlan0`
///     exists and `"wlan0"` is not one of the requested `ifnames`.
///   - Adds each missing interface (`iw phy <phy> interface add <ifname> type __ap`) in order.
pub fn plan_vap_creation(sys_root: &Path, phy: &str, ifnames: &[String]) -> Vec<IwCommand> {
    if ifnames.is_empty() {
        return Vec::new();
    }
    let phy_path = sys_root.join("class/ieee80211").join(phy);
    if !phy_path.exists() {
        return Vec::new();
    }

    let net_root = sys_root.join("class/net");
    let mut missing: Vec<&str> = Vec::new();
    for raw in ifnames {
        let name = raw.trim();
        if name.is_empty() || missing.contains(&name) {
            continue;
        }
        if !net_root.join(name).exists() {
            missing.push(name);
        }
    }

    if missing.is_empty() {
        return Vec::new();
    }

    let mut cmds = Vec::with_capacity(missing.len() + 1);
    let wants_wlan0 = ifnames.iter().any(|n| n.trim() == "wlan0");
    if !wants_wlan0 && net_root.join("wlan0").exists() {
        cmds.push(IwCommand {
            args: vec!["dev".to_string(), "wlan0".to_string(), "del".to_string()],
        });
    }

    for name in missing {
        cmds.push(IwCommand {
            args: vec![
                "phy".to_string(),
                phy.to_string(),
                "interface".to_string(),
                "add".to_string(),
                name.to_string(),
                "type".to_string(),
                "__ap".to_string(),
            ],
        });
    }
    cmds
}

fn resolve_iw_bin(iw_override: Option<&Path>) -> PathBuf {
    if let Some(p) = iw_override {
        return p.to_path_buf();
    }
    let default = Path::new(DEFAULT_IW_BIN);
    if default.exists() {
        return default.to_path_buf();
    }
    PathBuf::from("iw")
}

/// Ensure MT7993 single-wiphy VAP interfaces (e.g. `phy0.0-ap0`, `phy0.1-ap0`) exist on `phy0`.
///
/// Idempotent and test-safe: no-ops when `/sys/class/ieee80211/phy0` is absent or all interfaces
/// already exist; degrades gracefully if `/usr/sbin/iw` is not installed.
pub fn ensure_vaps_exist(
    ifnames: &[String],
    sys_root_override: Option<&Path>,
    iw_bin_override: Option<&Path>,
) -> VapEnsureReport {
    let sys_root = sys_root_override
        .map(Path::to_path_buf)
        .unwrap_or_else(|| resolve_path("/sys"));
    let phy_present = sys_root.join("class/ieee80211").join(DEFAULT_MT7993_PHY).exists();
    let planned = plan_vap_creation(&sys_root, DEFAULT_MT7993_PHY, ifnames);

    let mut report = VapEnsureReport {
        phy_present,
        iw_bin: None,
        planned,
        executed: 0,
        warnings: Vec::new(),
    };

    if report.planned.is_empty() {
        return report;
    }

    let iw_bin = resolve_iw_bin(iw_bin_override);
    report.iw_bin = Some(iw_bin.to_string_lossy().into_owned());

    for cmd in &report.planned {
        match Command::new(&iw_bin)
            .args(&cmd.args)
            .stdin(Stdio::null())
            .output()
        {
            Ok(out) => {
                report.executed += 1;
                if !out.status.success() {
                    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
                    report.warnings.push(format!(
                        "'{}' exited {}: {}",
                        cmd.display_cmd(),
                        out.status,
                        if stderr.is_empty() {
                            "no stderr".to_string()
                        } else {
                            stderr
                        }
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                report.warnings.push(format!(
                    "iw binary '{}' not found; skipping VAP creation",
                    iw_bin.display()
                ));
                break;
            }
            Err(e) => {
                report.warnings.push(format!(
                    "failed to invoke '{}' ({}): {e}",
                    iw_bin.display(),
                    cmd.display_cmd()
                ));
            }
        }
    }

    report
}

/// Open `/run/zwrt/hostapd/hostapd.log` for capturing `hostapd` stdout+stderr.
/// Truncates cleanly on initial launch, and caps/trims on respawn so tmpfs never fills up.
fn open_capped_hostapd_log(
    log_path: &Path,
    is_respawn: bool,
    attempt: u64,
    vap_report: &VapEnsureReport,
) -> Option<(File, File)> {
    if let Some(parent) = log_path.parent() {
        let _ = fs::create_dir_all(parent);
    }

    let mut file = if !is_respawn {
        OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(log_path)
            .ok()?
    } else {
        // On respawn, cap existing log so it never grows unbounded on tmpfs.
        if let Ok(meta) = fs::metadata(log_path) {
            if meta.len() > MAX_HOSTAPD_LOG_BYTES {
                let tail = fs::read(log_path)
                    .map(|bytes| {
                        let start = bytes.len().saturating_sub(KEEP_HOSTAPD_LOG_TAIL_BYTES);
                        bytes[start..].to_vec()
                    })
                    .unwrap_or_default();
                let _ = fs::write(log_path, &tail);
            }
        }
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(log_path)
            .ok()?
    };

    let _ = writeln!(
        file,
        "=== zwrt-wifid: launching hostapd (attempt #{attempt}, phy0_present={}, iw_planned={}, iw_exec={}) ===",
        vap_report.phy_present,
        vap_report.planned.len(),
        vap_report.executed
    );
    for cmd in &vap_report.planned {
        let _ = writeln!(file, "[zwrt-wifid] vap-init: {}", cmd.display_cmd());
    }
    for warn in &vap_report.warnings {
        let _ = writeln!(file, "[zwrt-wifid] warn: {warn}");
    }
    let _ = file.flush();

    let err_file = file.try_clone().ok()?;
    Some((file, err_file))
}

/// Supervises a single `/usr/sbin/hostapd` process across all active MT7993 radio configs.
pub struct HostapdSupervisor {
    bin_path: PathBuf,
    config_paths: Vec<PathBuf>,
    ctrl_dir: Option<PathBuf>,
    log_path: PathBuf,
    vap_ifaces: Vec<String>,
    iw_bin_override: Option<PathBuf>,
    sys_root_override: Option<PathBuf>,
    child: Option<Child>,
    started_at: Option<Instant>,
    next_spawn_at: Option<Instant>,
    base_backoff_ms: u64,
    max_backoff_ms: u64,
    cur_backoff_ms: u64,
    restart_count: u64,
    missing_logged: bool,
}

impl HostapdSupervisor {
    pub fn new(bin_path: PathBuf, config_paths: Vec<PathBuf>, ctrl_dir: Option<PathBuf>) -> Self {
        let log_path = config_paths
            .first()
            .and_then(|p| p.parent())
            .map(|dir| dir.join("hostapd.log"))
            .unwrap_or_else(|| resolve_path(DEFAULT_HOSTAPD_LOG));
        let vap_ifaces = extract_vap_ifaces_from_configs(&config_paths);
        Self {
            bin_path,
            config_paths,
            ctrl_dir,
            log_path,
            vap_ifaces,
            iw_bin_override: None,
            sys_root_override: None,
            child: None,
            started_at: None,
            next_spawn_at: None,
            base_backoff_ms: DEFAULT_BASE_BACKOFF_MS,
            max_backoff_ms: DEFAULT_MAX_BACKOFF_MS,
            cur_backoff_ms: DEFAULT_BASE_BACKOFF_MS,
            restart_count: 0,
            missing_logged: false,
        }
    }

    /// Override backoff window (used by unit tests for fast deterministic respawn verification).
    pub fn with_backoff_bounds(mut self, base_ms: u64, max_ms: u64) -> Self {
        self.base_backoff_ms = base_ms.max(10);
        self.max_backoff_ms = max_ms.max(self.base_backoff_ms);
        self.cur_backoff_ms = self.base_backoff_ms;
        self
    }

    /// Override `hostapd` stdout/stderr capture log file path.
    pub fn with_log_path(mut self, path: PathBuf) -> Self {
        self.log_path = path;
        self
    }

    /// Override expected VAP interface names ensured before spawning `hostapd`.
    pub fn with_vap_ifaces(mut self, ifaces: Vec<String>) -> Self {
        self.vap_ifaces = ifaces;
        self
    }

    /// Override `iw` binary path (used by unit tests).
    pub fn with_iw_bin(mut self, bin: PathBuf) -> Self {
        self.iw_bin_override = Some(bin);
        self
    }

    /// Override `/sys` root directory for VAP presence checks (used by unit tests).
    pub fn with_sys_root(mut self, sys_root: PathBuf) -> Self {
        self.sys_root_override = Some(sys_root);
        self
    }

    pub fn is_running(&self) -> bool {
        self.child.is_some()
    }

    pub fn child_pid(&self) -> Option<u32> {
        self.child.as_ref().map(|c| c.id())
    }

    pub fn restart_count(&self) -> u64 {
        self.restart_count
    }

    pub fn config_paths(&self) -> &[PathBuf] {
        &self.config_paths
    }

    pub fn log_path(&self) -> &Path {
        &self.log_path
    }

    /// Spawn `hostapd` if not currently running and backoff timer has elapsed.
    /// Ensures MT7993 single-wiphy VAP interfaces exist first and captures stdout/stderr
    /// into `/run/zwrt/hostapd/hostapd.log`. Gracefully no-ops if `bin_path` is absent.
    pub fn spawn_if_needed(&mut self) -> bool {
        if self.child.is_some() || self.config_paths.is_empty() {
            return self.child.is_some();
        }
        if !self.bin_path.exists() {
            if !self.missing_logged {
                eprintln!(
                    "zwrt-wifid: hostapd binary '{}' not found; skipping radio process supervision",
                    self.bin_path.display()
                );
                self.missing_logged = true;
            }
            return false;
        }
        if let Some(when) = self.next_spawn_at {
            if Instant::now() < when {
                return false;
            }
        }
        if let Some(ref cdir) = self.ctrl_dir {
            let _ = fs::create_dir_all(cdir);
        }

        let vap_rep = ensure_vaps_exist(
            &self.vap_ifaces,
            self.sys_root_override.as_deref(),
            self.iw_bin_override.as_deref(),
        );
        for w in &vap_rep.warnings {
            eprintln!("zwrt-wifid: {w}");
        }

        let mut cmd = Command::new(&self.bin_path);
        for cfg in &self.config_paths {
            cmd.arg(cfg);
        }
        cmd.stdin(Stdio::null());

        let is_respawn = self.restart_count > 0;
        let attempt = self.restart_count.saturating_add(1);
        if let Some((out_f, err_f)) =
            open_capped_hostapd_log(&self.log_path, is_respawn, attempt, &vap_rep)
        {
            cmd.stdout(Stdio::from(out_f)).stderr(Stdio::from(err_f));
        } else {
            cmd.stdout(Stdio::null()).stderr(Stdio::null());
        }

        match cmd.spawn() {
            Ok(child) => {
                self.child = Some(child);
                self.started_at = Some(Instant::now());
                self.next_spawn_at = None;
                self.missing_logged = false;
                true
            }
            Err(e) => {
                eprintln!(
                    "zwrt-wifid: failed to spawn '{}': {e} (retrying in {} ms)",
                    self.bin_path.display(),
                    self.cur_backoff_ms
                );
                self.schedule_backoff();
                false
            }
        }
    }

    /// Poll child health, reaping unexpected exits and scheduling exponential-backoff respawns.
    pub fn poll(&mut self) -> bool {
        let exited = if let Some(child) = self.child.as_mut() {
            match child.try_wait() {
                Ok(Some(status)) => Some(Ok(status)),
                Ok(None) => None,
                Err(e) => Some(Err(e)),
            }
        } else {
            None
        };

        if let Some(res) = exited {
            self.child = None;
            let ran_healthy = self
                .started_at
                .take()
                .map(|t| t.elapsed() >= Duration::from_secs(HEALTHY_UPTIME_SECS))
                .unwrap_or(false);
            if ran_healthy {
                self.cur_backoff_ms = self.base_backoff_ms;
            }
            self.restart_count = self.restart_count.saturating_add(1);
            match res {
                Ok(status) => {
                    eprintln!(
                        "zwrt-wifid: hostapd exited unexpectedly ({status}); respawning in {} ms (restart #{})",
                        self.cur_backoff_ms, self.restart_count
                    );
                }
                Err(e) => {
                    eprintln!(
                        "zwrt-wifid: hostapd wait failed ({e}); respawning in {} ms (restart #{})",
                        self.cur_backoff_ms, self.restart_count
                    );
                }
            }
            self.schedule_backoff();
        }

        if self.child.is_none() {
            self.spawn_if_needed()
        } else {
            true
        }
    }

    /// Cleanly terminate supervised `hostapd` (`SIGTERM`, wait up to 2s, then `SIGKILL` + reap).
    pub fn stop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        self.started_at = None;
        self.next_spawn_at = None;

        let pid = child.id() as pid_t;
        if pid > 0 {
            unsafe {
                let _ = kill(pid, SIGTERM);
            }
        }

        let deadline = Instant::now() + Duration::from_millis(STOP_GRACE_MS);
        while Instant::now() < deadline {
            match child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => thread::sleep(Duration::from_millis(25)),
                Err(_) => break,
            }
        }

        let _ = child.kill();
        let _ = child.wait();
    }

    fn schedule_backoff(&mut self) {
        let delay = self.cur_backoff_ms;
        self.next_spawn_at = Some(Instant::now() + Duration::from_millis(delay));
        self.cur_backoff_ms = self
            .cur_backoff_ms
            .saturating_mul(2)
            .min(self.max_backoff_ms);
    }
}

impl Drop for HostapdSupervisor {
    fn drop(&mut self) {
        self.stop();
    }
}
