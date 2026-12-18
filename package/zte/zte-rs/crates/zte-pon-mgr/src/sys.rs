// SPDX-License-Identifier: GPL-2.0-only
//! System/OS I/O adapter layer: ZTE_SYSROOT path resolution, directory locking,
//! secure 0600 file creation, /proc process detection, and subprocess wrappers.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;
use zte_sys::libc_ffi;

pub const MGR_LOCK_DIR: &str = "/var/lock/zte-pon-mgr.lock";
pub const FACTORY_CACHE: &str = "/tmp/zte-pon-factory";
pub const CALIB_STATE: &str = "/var/run/zte-pon-calib.state";
pub const BIND_REQ_FILE: &str = "/tmp/.zte-pon-bind.req";
pub const APPLY_STATE_FILE: &str = "/var/run/zte-pon-apply.state";
pub const PON_DEV_NODE: &str = "/dev/zte-pon";
pub const POND_SOCK: &str = "/var/run/zte-pond.sock";
pub const POND_INIT: &str = "/etc/init.d/zte-pond";
pub const PONCTL_DEFAULT: &str = "/usr/sbin/zte-ponctl";
pub const PON_CALIBRATE_BIN: &str = "/usr/sbin/zte-pon-calibrate";
pub const PON_DEBUG_BIN: &str = "/usr/sbin/zte-pon-debug";
pub const PONDCTL_BIN: &str = "/usr/bin/zte-pondctl";
pub const IPTV_CTL_BIN: &str = "/usr/sbin/zte-iptv-ctl";
pub const IPTV_MENU_JSON: &str = "/usr/share/luci/menu.d/luci-app-zte-iptv.json";
pub const NET_INIT: &str = "/etc/init.d/network";
pub const FW_INIT: &str = "/etc/init.d/firewall";
pub const MOD_AUTOLOAD_FILE: &str = "/etc/modules.d/32-zte-npu-pon";

/// Runtime environment context supporting offline `ZTE_SYSROOT` and `ZTE_PON_*` overrides.
#[derive(Clone, Debug)]
pub struct SysCtx {
    pub sysroot: Option<PathBuf>,
    pub dt_dir_override: Option<PathBuf>,
    pub ponctl_override: Option<PathBuf>,
    pub uci_use_cli: bool,
    pub lock_retries: usize,
    pub lock_sleep_ms: u64,
    pub driver_wait_retries: usize,
    pub driver_wait_sleep_ms: u64,
    pub stdin_override: Option<String>,
}

impl SysCtx {
    pub fn from_env() -> Self {
        let sysroot = std::env::var("ZTE_SYSROOT")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let dt_dir_override = std::env::var("ZTE_PON_DT_DIR")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let ponctl_override = std::env::var("ZTE_PONCTL_BIN")
            .ok()
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let uci_use_cli = std::env::var_os("ZTE_UCI_USE_CLI").is_some();
        Self {
            sysroot,
            dt_dir_override,
            ponctl_override,
            uci_use_cli,
            lock_retries: 15,
            lock_sleep_ms: 1000,
            driver_wait_retries: 25,
            driver_wait_sleep_ms: 1000,
            stdin_override: None,
        }
    }

    pub fn with_sysroot(root: PathBuf) -> Self {
        Self {
            sysroot: Some(root),
            dt_dir_override: None,
            ponctl_override: None,
            uci_use_cli: false,
            lock_retries: 3,
            lock_sleep_ms: 10,
            driver_wait_retries: 2,
            driver_wait_sleep_ms: 10,
            stdin_override: None,
        }
    }

    pub fn resolve(&self, abs_path: &str) -> PathBuf {
        if let Some(ref root) = self.sysroot {
            root.join(abs_path.trim_start_matches('/'))
        } else {
            PathBuf::from(abs_path)
        }
    }

    pub fn ponctl_path(&self) -> PathBuf {
        if let Some(ref p) = self.ponctl_override {
            p.clone()
        } else {
            self.resolve(PONCTL_DEFAULT)
        }
    }

    pub fn read_text(&self, abs_path: &str) -> Option<String> {
        fs::read_to_string(self.resolve(abs_path)).ok()
    }

    pub fn read_trimmed(&self, abs_path: &str) -> Option<String> {
        let s = fs::read_to_string(self.resolve(abs_path)).ok()?;
        Some(s.trim().to_string())
    }

    pub fn read_bytes(&self, abs_path: &str) -> Option<Vec<u8>> {
        fs::read(self.resolve(abs_path)).ok()
    }

    pub fn write_text(&self, abs_path: &str, data: &str) -> io::Result<()> {
        let p = self.resolve(abs_path);
        if let Some(parent) = p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        fs::write(p, data)
    }

    pub fn remove_file(&self, abs_path: &str) {
        let _ = fs::remove_file(self.resolve(abs_path));
    }

    pub fn is_dir(&self, abs_path: &str) -> bool {
        self.resolve(abs_path).is_dir()
    }

    pub fn is_file(&self, abs_path: &str) -> bool {
        self.resolve(abs_path).is_file()
    }

    pub fn is_nonempty_file(&self, abs_path: &str) -> bool {
        fs::metadata(self.resolve(abs_path))
            .map(|m| m.is_file() && m.len() > 0)
            .unwrap_or(false)
    }

    pub fn is_executable_path(path: &Path) -> bool {
        fs::metadata(path)
            .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
            .unwrap_or(false)
    }

    pub fn is_executable(&self, abs_path: &str) -> bool {
        Self::is_executable_path(&self.resolve(abs_path))
    }

    pub fn is_socket(&self, abs_path: &str) -> bool {
        fs::metadata(self.resolve(abs_path))
            .map(|m| m.file_type().is_socket())
            .unwrap_or(false)
    }

    /// True if `/dev/zte-pon` exists as a character device (or regular/char file under ZTE_SYSROOT).
    pub fn has_pon_char_dev(&self) -> bool {
        let p = self.resolve(PON_DEV_NODE);
        match fs::metadata(&p) {
            Ok(m) => {
                if m.file_type().is_char_device() {
                    true
                } else {
                    self.sysroot.is_some() && m.is_file()
                }
            }
            Err(_) => false,
        }
    }

    pub fn is_regular_non_symlink(&self, abs_path: &str) -> bool {
        fs::symlink_metadata(self.resolve(abs_path))
            .map(|m| !m.file_type().is_symlink() && m.is_file())
            .unwrap_or(false)
    }

    pub fn sync_fs(&self) {
        if self.sysroot.is_none() {
            unsafe {
                libc_ffi::sync();
            }
        }
    }

    pub fn logger(&self, priority: Option<&str>, msg: &str) {
        if self.sysroot.is_some() {
            // In offline sysroot tests, write log line to <sysroot>/var/log/zte-pon.log if dir exists.
            let log_dir = self.resolve("/var/log");
            if log_dir.is_dir() {
                if let Ok(mut f) = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(log_dir.join("zte-pon.log"))
                {
                    let pri = priority.unwrap_or("daemon.notice");
                    let _ = writeln!(f, "[{pri}] {msg}");
                }
            }
            return;
        }
        let mut cmd = Command::new("logger");
        cmd.arg("-t").arg("zte-pon");
        if let Some(p) = priority {
            cmd.arg("-p").arg(p);
        }
        cmd.arg("--").arg(msg);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let _ = cmd.status();
    }

    pub fn read_stdin(&self) -> String {
        if let Some(ref s) = self.stdin_override {
            return s.clone();
        }
        let mut buf = String::new();
        let _ = io::stdin().read_to_string(&mut buf);
        buf
    }

    /// Run a command and capture `(exit_code, stdout, stderr)`.
    pub fn run_capture(
        &self,
        program: &Path,
        args: &[&str],
        extra_env: &[(&str, &str)],
    ) -> Result<(i32, String, String), io::Error> {
        let mut cmd = Command::new(program);
        cmd.args(args).stdin(Stdio::null());
        for &(k, v) in extra_env {
            cmd.env(k, v);
        }
        let out = cmd.output()?;
        let code = out.status.code().unwrap_or(1);
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
        Ok((code, stdout, stderr))
    }

    /// Run a command silently (discarding stdout/stderr) and return true iff exit status == 0.
    pub fn run_quiet(&self, program: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> bool {
        let mut cmd = Command::new(program);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for &(k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.status().map(|s| s.success()).unwrap_or(false)
    }

    /// Run a command inheriting stdout/stderr and return its exit code.
    pub fn run_passthrough(&self, program: &Path, args: &[&str]) -> i32 {
        match Command::new(program).args(args).status() {
            Ok(s) => s.code().unwrap_or(1),
            Err(e) => {
                eprintln!("zte-pon-mgr: failed to execute {}: {e}", program.display());
                127
            }
        }
    }

    /// Run `ip` command (prefers `<sysroot>/sbin/ip` if present in offline sysroot tests, else `ip` in PATH).
    pub fn run_ip_quiet(&self, args: &[&str]) -> bool {
        if let Some(p) = self.find_sysroot_bin("ip") {
            return self.run_quiet(&p, args, &[]);
        }
        if self.sysroot.is_some() {
            // Offline sysroot without a fake `ip` stub: treat netdev ops as no-op success.
            return true;
        }
        self.run_quiet(Path::new("ip"), args, &[])
    }

    /// Run `ubus` command (prefers `<sysroot>/bin/ubus` if present in offline sysroot tests).
    pub fn run_ubus_quiet(&self, args: &[&str]) -> bool {
        if let Some(p) = self.find_sysroot_bin("ubus") {
            return self.run_quiet(&p, args, &[]);
        }
        if self.sysroot.is_some() {
            return false;
        }
        self.run_quiet(Path::new("ubus"), args, &[])
    }

    /// Run `modprobe` command.
    pub fn run_modprobe_quiet(&self, module: &str) -> bool {
        if let Some(p) = self.find_sysroot_bin("modprobe") {
            return self.run_quiet(&p, &[module], &[]);
        }
        if self.sysroot.is_some() {
            return false;
        }
        self.run_quiet(Path::new("modprobe"), &[module], &[])
    }

    /// Run `bridge` command if available.
    pub fn run_bridge_quiet(&self, args: &[&str]) -> bool {
        if let Some(p) = self.find_sysroot_bin("bridge") {
            return self.run_quiet(&p, args, &[]);
        }
        if self.sysroot.is_some() {
            return false;
        }
        self.run_quiet(Path::new("bridge"), args, &[])
    }

    fn find_sysroot_bin(&self, name: &str) -> Option<PathBuf> {
        let root = self.sysroot.as_ref()?;
        for dir in ["usr/sbin", "sbin", "usr/bin", "bin"] {
            let cand = root.join(dir).join(name);
            if Self::is_executable_path(&cand) {
                return Some(cand);
            }
        }
        None
    }

    /// Zero-fork `/proc/<pid>/cmdline` scanner to find running `zte-pond` PIDs.
    pub fn find_zte_pond_pids(&self) -> Vec<i32> {
        let mut pids = Vec::new();
        let proc_dir = self.resolve("/proc");
        let entries = match fs::read_dir(proc_dir) {
            Ok(e) => e,
            Err(_) => return pids,
        };
        let self_pid = unsafe { libc_ffi::getpid() };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            let pid: i32 = match s.parse() {
                Ok(p) if p > 0 && p != self_pid => p,
                _ => continue,
            };
            let cmdline_path = entry.path().join("cmdline");
            if let Ok(raw) = fs::read(cmdline_path) {
                let text = String::from_utf8_lossy(&raw);
                if text.contains("/usr/sbin/zte-pond") {
                    pids.push(pid);
                }
            }
        }
        pids.sort_unstable();
        pids
    }

    /// Send SIGHUP to running `zte-pond` processes.
    pub fn signal_zte_pond_hup(&self) -> bool {
        let pids = self.find_zte_pond_pids();
        if pids.is_empty() {
            return false;
        }
        if self.sysroot.is_some() {
            // In offline sysroot tests, record signaled PIDs rather than sending OS signals.
            let _ = self.write_text(
                "/var/run/zte-pond.hup",
                &pids
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join("\n"),
            );
            return true;
        }
        let mut any_ok = false;
        for pid in pids {
            if unsafe { libc_ffi::kill(pid, libc_ffi::SIGHUP) } == 0 {
                any_ok = true;
            }
        }
        any_ok
    }

    /// Check if an arbitrary command exists in `PATH`.
    pub fn command_in_path(name: &str) -> bool {
        let path_var = match std::env::var_os("PATH") {
            Some(v) => v,
            None => return false,
        };
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join(name);
            if Self::is_executable_path(&cand) {
                return true;
            }
        }
        false
    }

    /// Atomically copy `src_dev` into `out_path` with `0o600` permissions (zero-fork `dd` replacement).
    pub fn secure_copy_file_0600(&self, src_abs: &str, out_abs: &str) -> io::Result<u64> {
        let src_path = self.resolve(src_abs);
        let out_path = self.resolve(out_abs);
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let _ = fs::remove_file(&out_path);

        let old_umask = unsafe { libc_ffi::umask(0o077) };
        let res = (|| -> io::Result<u64> {
            let mut reader = fs::File::open(&src_path)?;
            let mut writer = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&out_path)?;

            let mut buf = vec![0u8; 65536];
            let mut total = 0u64;
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                writer.write_all(&buf[..n])?;
                total += n as u64;
            }
            writer.flush()?;
            drop(writer);
            fs::set_permissions(&out_path, fs::Permissions::from_mode(0o600))?;
            Ok(total)
        })();
        unsafe {
            libc_ffi::umask(old_umask);
        }

        match res {
            Ok(0) => {
                let _ = fs::remove_file(&out_path);
                Err(io::Error::new(io::ErrorKind::UnexpectedEof, "empty read"))
            }
            Ok(n) => Ok(n),
            Err(e) => {
                let _ = fs::remove_file(&out_path);
                Err(e)
            }
        }
    }

    pub fn chmod_0600(&self, abs_path: &str) -> io::Result<()> {
        let p = self.resolve(abs_path);
        fs::set_permissions(p, fs::Permissions::from_mode(0o600))
    }

    /// List sorted directory entry names under an absolute path (for deterministic globbing).
    pub fn read_dir_sorted(&self, abs_path: &str) -> Vec<PathBuf> {
        let mut out = Vec::new();
        if let Ok(rd) = fs::read_dir(self.resolve(abs_path)) {
            for ent in rd.flatten() {
                out.push(ent.path());
            }
        }
        out.sort();
        out
    }

    /// Atomically replace a single-line file via `<path>.tmp` + rename.
    pub fn atomic_write_text(&self, abs_path: &str, content: &str) -> io::Result<()> {
        let target = self.resolve(abs_path);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut tmp_os = target.as_os_str().to_os_string();
        tmp_os.push(".tmp");
        let tmp = PathBuf::from(tmp_os);
        if let Err(e) = fs::write(&tmp, content).and_then(|_| fs::rename(&tmp, &target)) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        Ok(())
    }
}

/// Check if a PID is alive using `kill(pid, 0)`.
fn is_pid_alive(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    let rc = unsafe { libc_ffi::kill(pid, 0) };
    if rc == 0 {
        return true;
    }
    // EPERM (1) means the process exists even if we lack permission to signal it.
    io::Error::last_os_error().raw_os_error() == Some(1)
}

/// RAII manager lock (`/var/lock/zte-pon-mgr.lock`) with stale-PID recovery.
pub struct MgrLock {
    lock_dir: PathBuf,
    held: bool,
}

impl MgrLock {
    pub fn acquire(ctx: &SysCtx) -> Result<Self, String> {
        let lock_dir = ctx.resolve(MGR_LOCK_DIR);
        if let Some(parent) = lock_dir.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let mut tries = ctx.lock_retries;
        let mut no_pid_ticks = 0usize;
        let my_pid = unsafe { libc_ffi::getpid() };

        while tries > 0 {
            if fs::create_dir(&lock_dir).is_ok() {
                let tmp_pid = lock_dir.join(format!(".pid.{my_pid}"));
                let final_pid = lock_dir.join("pid");
                let _ = fs::write(&tmp_pid, format!("{my_pid}\n"));
                let _ = fs::rename(&tmp_pid, &final_pid);
                return Ok(Self {
                    lock_dir,
                    held: true,
                });
            }

            let pid_file = lock_dir.join("pid");
            if let Ok(raw) = fs::read_to_string(&pid_file) {
                no_pid_ticks = 0;
                let trimmed = raw.trim();
                let stale = if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                    true
                } else {
                    match trimmed.parse::<i32>() {
                        Ok(old_pid) => !is_pid_alive(old_pid),
                        Err(_) => true,
                    }
                };
                if stale {
                    let _ = fs::remove_dir_all(&lock_dir);
                    tries = tries.saturating_sub(1);
                    if !lock_dir.exists() {
                        continue;
                    }
                }
            } else {
                no_pid_ticks += 1;
                if no_pid_ticks >= 2 {
                    let _ = fs::remove_dir_all(&lock_dir);
                    no_pid_ticks = 0;
                    tries = tries.saturating_sub(1);
                    if !lock_dir.exists() {
                        continue;
                    }
                }
            }

            tries = tries.saturating_sub(1);
            if tries > 0 && ctx.lock_sleep_ms > 0 {
                thread::sleep(Duration::from_millis(ctx.lock_sleep_ms));
            }
        }

        Err("another zte-pon-mgr operation is currently running".to_string())
    }

    pub fn release(&mut self) {
        if self.held {
            let _ = fs::remove_dir_all(&self.lock_dir);
            self.held = false;
        }
    }
}

impl Drop for MgrLock {
    fn drop(&mut self) {
        self.release();
    }
}

/// RAII cleanup guard for `/tmp/.zte-pon-bind.req` so credentials never linger on error.
pub struct BindReqCleanup<'a> {
    ctx: &'a SysCtx,
    active: bool,
}

impl<'a> BindReqCleanup<'a> {
    pub fn new(ctx: &'a SysCtx, active: bool) -> Self {
        Self { ctx, active }
    }

    pub fn disarm(&mut self) {
        self.active = false;
    }
}

impl<'a> Drop for BindReqCleanup<'a> {
    fn drop(&mut self) {
        if self.active {
            self.ctx.remove_file(BIND_REQ_FILE);
            self.active = false;
        }
    }
}
