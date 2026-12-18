// SPDX-License-Identifier: GPL-2.0-only
//! OS, ioctl, subprocess, filesystem, and clock I/O adapter layer.
//! Separates side-effectful Linux/hardware operations from pure domain logic.

use std::alloc::{alloc_zeroed, handle_alloc_error, Layout};
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::raw::{c_char, c_int, c_long, c_ulong, c_void};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{compiler_fence, Ordering};

use zte_sqm_engine::sqm_hist::{clock_synced_with, SystemHistClock};
pub use zte_sqm_engine::sqm_hist::SQM_HIST_NTP_MARKER;
use zte_sys::libc_ffi::{
    close, flock, fsync, ioctl, monotonic_ns, open_path, realtime_sec, EINTR, EINVAL, EIO,
    LOCK_EX, LOCK_UN, O_CLOEXEC, O_CREAT, O_RDONLY, O_RDWR,
};
use zte_sys::uapi_npu::{
    zte_npu_sqm_cmd_req, ZTE_NPU_CTL_DEV_PATH, ZTE_NPU_CTL_IOC_SQM_CMD, ZTE_NPU_CTL_VERSION,
};

pub const E2BIG: i32 = 7;
pub const EBADMSG: i32 = 74;
pub const SQM_POLICY_LOCK_PATH: &str = "/var/lock/sqm-npu-policy.lock";

const OAF_ABORT_CMD: &[u8] = b"oaf abort\n";

/// Track whether a command chunk enters or leaves a kernel `oaf begin` / `oaf commit` / `oaf abort`
/// staged transaction. Returns `(stage_touched, stage_open_after_chunk)`.
fn scan_oaf_stage_chunk(chunk: &[u8], stage_open: bool) -> (bool, bool) {
    let mut open = stage_open;
    let mut touched = stage_open;
    if let Ok(text) = std::str::from_utf8(chunk) {
        for raw in text.split(['\n', ';']) {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut it = line.split_ascii_whitespace();
            if it.next() == Some("oaf") {
                match it.next() {
                    Some("begin") => {
                        open = true;
                        touched = true;
                    }
                    Some("commit") | Some("abort") => {
                        open = false;
                    }
                    _ => {}
                }
            }
        }
    }
    (touched, open)
}

/// Exclusive writer lock serializing SQM policy mutations (`apply`, `start`,
/// `reload`, `stop`, `oaf-reload`, `sync-mac-policy`) across processes and threads.
pub struct PolicyLockGuard {
    fd: c_int,
}

impl Drop for PolicyLockGuard {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                let _ = flock(self.fd, LOCK_UN);
                let _ = close(self.fd);
            }
            self.fd = -1;
        }
    }
}

pub fn acquire_policy_lock(io: &dyn CtlIo) -> Result<PolicyLockGuard, i32> {
    let lock_path = io.resolve_path(SQM_POLICY_LOCK_PATH);
    if let Some(parent) = lock_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| e.raw_os_error().unwrap_or(EIO))?;
        }
    }
    let lock_str = lock_path.to_str().ok_or(EINVAL)?;
    let fd = open_path(lock_str, O_CREAT | O_RDWR | O_CLOEXEC, 0o600)
        .map_err(|e| e.raw_os_error().unwrap_or(EIO))?;
    loop {
        let rc = unsafe { flock(fd, LOCK_EX) };
        if rc == 0 {
            return Ok(PolicyLockGuard { fd });
        }
        let err = io::Error::last_os_error().raw_os_error().unwrap_or(EIO);
        if err == EINTR {
            continue;
        }
        unsafe {
            let _ = close(fd);
        }
        return Err(err);
    }
}

/// Broken-down local calendar time matching POSIX `struct tm`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LocalTime {
    pub sec: i32,
    pub min: i32,
    pub hour: i32,
    pub mday: i32,
    pub mon: i32,  // 0..=11
    pub year: i32, // years since 1900
    pub wday: i32, // 0=Sun..=6=Sat
    pub yday: i32, // 0..=365
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CTm {
    tm_sec: c_int,
    tm_min: c_int,
    tm_hour: c_int,
    tm_mday: c_int,
    tm_mon: c_int,
    tm_year: c_int,
    tm_wday: c_int,
    tm_yday: c_int,
    tm_isdst: c_int,
    tm_gmtoff: c_long,
    tm_zone: *const c_char,
}

#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
const _: () = {
    assert!(std::mem::size_of::<CTm>() == 56);
};

extern "C" {
    fn localtime_r(timep: *const c_long, result: *mut CTm) -> *mut CTm;
    fn gmtime_r(timep: *const c_long, result: *mut CTm) -> *mut CTm;
}

/// Allocate a zero-initialized `T` directly on the heap without placing `T` on the stack.
pub fn box_zeroed<T: Copy>() -> Box<T> {
    let layout = Layout::new::<T>();
    if layout.size() == 0 {
        return Box::new(unsafe { std::mem::zeroed() });
    }
    let ptr = unsafe { alloc_zeroed(layout) as *mut T };
    if ptr.is_null() {
        handle_alloc_error(layout);
    }
    unsafe { Box::from_raw(ptr) }
}

/// Allocate a zero-initialized `Vec<T>` of length `len` directly on the heap.
pub fn vec_zeroed<T: Copy>(len: usize) -> Vec<T> {
    if len == 0 {
        return Vec::new();
    }
    let layout = Layout::array::<T>(len).expect("allocation layout overflow");
    if layout.size() == 0 {
        let mut v = Vec::with_capacity(len);
        for _ in 0..len {
            v.push(unsafe { std::mem::zeroed() });
        }
        return v;
    }
    let ptr = unsafe { alloc_zeroed(layout) as *mut T };
    if ptr.is_null() {
        handle_alloc_error(layout);
    }
    unsafe { Vec::from_raw_parts(ptr, len, len) }
}

/// Volatile memory scrubbing matching `zc_secure_zero`.
pub fn secure_zero(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

pub fn errno_desc(err: i32) -> String {
    io::Error::from_raw_os_error(err.abs()).to_string()
}

pub fn resolve_rel(root_prefix: Option<&str>, abs_path: &str) -> PathBuf {
    let Some(pfx) = root_prefix else {
        return PathBuf::from(abs_path);
    };
    if pfx.is_empty() || !abs_path.starts_with('/') {
        return PathBuf::from(abs_path);
    }
    let pfx_trimmed = pfx.trim_end_matches('/');
    if abs_path == pfx_trimmed
        || (abs_path.starts_with(pfx_trimmed)
            && abs_path.as_bytes().get(pfx_trimmed.len()) == Some(&b'/'))
    {
        return PathBuf::from(abs_path);
    }
    let mut out = String::with_capacity(pfx_trimmed.len() + abs_path.len());
    out.push_str(pfx_trimmed);
    out.push_str(abs_path);
    PathBuf::from(out)
}

/// Atomically write bytes to `target` via `<target>.tmp.<pid>` + rename.
/// When `do_fsync` is true, flushes file and parent directory (UBIFS power-loss safety).
pub fn write_atomic(target: &Path, data: &[u8], do_fsync: bool) -> Result<(), i32> {
    if let Some(parent) = target.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    let pid = std::process::id();
    let mut tmp = target.as_os_str().to_os_string();
    tmp.push(format!(".tmp.{pid}"));
    let tmp_path = PathBuf::from(tmp);

    let write_res = (|| -> io::Result<()> {
        let mut f = File::create(&tmp_path)?;
        f.write_all(data)?;
        f.flush()?;
        if do_fsync {
            f.sync_all()?;
        }
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.raw_os_error().unwrap_or(EIO));
    }

    if let Err(e) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.raw_os_error().unwrap_or(EIO));
    }

    if do_fsync {
        fsync_parent_dir(target);
    }
    Ok(())
}

pub fn fsync_parent_dir(path: &Path) {
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let Some(dir_s) = dir.to_str() else {
        return;
    };
    let Ok(c_dir) = CString::new(dir_s) else {
        return;
    };
    #[cfg(target_os = "linux")]
    const O_DIR: c_int = 0o40000;
    #[cfg(not(target_os = "linux"))]
    const O_DIR: c_int = 0;

    let fd = unsafe { zte_sys::libc_ffi::open(c_dir.as_ptr(), O_RDONLY | O_DIR | O_CLOEXEC, 0) };
    if fd >= 0 {
        unsafe {
            let _ = fsync(fd);
            close(fd);
        }
    }
}

/// Abstract hardware/OS I/O trait enabling zero-kernel offline unit tests.
pub trait CtlIo {
    /// Perform a single ioctl against `/dev/zx279133-ctl`. Returns `Err(errno)` on failure.
    fn ctl_call(&self, req: c_ulong, arg: *mut c_void, writable: bool) -> Result<(), i32>;

    /// Send a multi-line SQM command text batch via `ZTE_NPU_CTL_IOC_SQM_CMD`,
    /// chunking at 48 KiB newline boundaries so each ioctl stays <= 64 KiB.
    /// If any chunk fails while a kernel `oaf begin` staged transaction is active,
    /// emits `oaf abort` before returning the error so live OAF tables remain intact.
    fn sqm_cmd(&self, cmd_text: &str) -> Result<(), i32> {
        let bytes = cmd_text.as_bytes();
        if bytes.is_empty() {
            return Ok(());
        }
        let mut pos = 0usize;
        let mut stage_open = false;
        while pos < bytes.len() {
            let rem = bytes.len() - pos;
            let mut chunk = rem;
            if chunk > 49152 {
                chunk = 49152;
                while chunk > 0 && bytes[pos + chunk - 1] != b'\n' {
                    chunk -= 1;
                }
                if chunk == 0 {
                    if stage_open {
                        let mut abort_req = zte_npu_sqm_cmd_req {
                            version: ZTE_NPU_CTL_VERSION,
                            flags: 0,
                            len: OAF_ABORT_CMD.len() as u32,
                            reserved: 0,
                            buf_ptr: OAF_ABORT_CMD.as_ptr() as u64,
                        };
                        let _ = self.ctl_call(
                            ZTE_NPU_CTL_IOC_SQM_CMD,
                            &mut abort_req as *mut _ as *mut c_void,
                            true,
                        );
                    }
                    return Err(E2BIG);
                }
            }
            let (stage_touched, next_stage_open) =
                scan_oaf_stage_chunk(&bytes[pos..pos + chunk], stage_open);
            let mut req = zte_npu_sqm_cmd_req {
                version: ZTE_NPU_CTL_VERSION,
                flags: 0,
                len: chunk as u32,
                reserved: 0,
                buf_ptr: unsafe { bytes.as_ptr().add(pos) as u64 },
            };
            if let Err(err) = self.ctl_call(
                ZTE_NPU_CTL_IOC_SQM_CMD,
                &mut req as *mut _ as *mut c_void,
                true,
            ) {
                if stage_touched {
                    let mut abort_req = zte_npu_sqm_cmd_req {
                        version: ZTE_NPU_CTL_VERSION,
                        flags: 0,
                        len: OAF_ABORT_CMD.len() as u32,
                        reserved: 0,
                        buf_ptr: OAF_ABORT_CMD.as_ptr() as u64,
                    };
                    let _ = self.ctl_call(
                        ZTE_NPU_CTL_IOC_SQM_CMD,
                        &mut abort_req as *mut _ as *mut c_void,
                        true,
                    );
                }
                return Err(err);
            }
            stage_open = next_stage_open;
            pos += chunk;
        }
        Ok(())
    }

    fn exec_pipe_stdin(&self, argv: &[&str], input: &[u8]) -> Result<(), i32>;
    fn exec_capture(&self, argv: &[&str]) -> Result<String, i32>;
    fn exec_capture_env(&self, argv: &[&str], env_key: &str, env_val: &str) -> Result<String, i32>;
    fn path_executable(&self, abs_path: &str) -> bool;
    fn root_prefix(&self) -> Option<&str>;

    fn resolve_path(&self, abs_path: &str) -> PathBuf {
        resolve_rel(self.root_prefix(), abs_path)
    }

    fn now_epoch(&self) -> i64;
    fn local_tm(&self, epoch: i64) -> Option<LocalTime>;
    fn tz_offset_minutes(&self) -> (i32, LocalTime);
    fn mono_ns(&self) -> u64;
    fn clock_synced(&self) -> bool;

    fn write_stdout(&self, text: &str);
    fn write_stderr(&self, text: &str);
}

/// Real Linux / ZX279133 implementation of `CtlIo`.
pub struct LinuxCtlIo {
    root_prefix: Option<String>,
}

impl Default for LinuxCtlIo {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxCtlIo {
    pub fn new() -> Self {
        let pfx = std::env::var("ZTE_SYSROOT")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| {
                std::env::var("ZTE_CORE_MOCK_ROOT")
                    .ok()
                    .filter(|s| !s.is_empty())
            })
            .map(|s| s.trim_end_matches('/').to_string());
        Self { root_prefix: pfx }
    }

    pub fn with_root_prefix(prefix: impl Into<String>) -> Self {
        let s = prefix.into();
        let trimmed = s.trim_end_matches('/').to_string();
        Self {
            root_prefix: if trimmed.is_empty() {
                None
            } else {
                Some(trimmed)
            },
        }
    }

    fn open_ctl_fd(&self, writable: bool) -> Result<c_int, i32> {
        let path = self.resolve_path(ZTE_NPU_CTL_DEV_PATH);
        let path_s = path.to_str().ok_or(EINVAL)?;
        let flags = (if writable { O_RDWR } else { O_RDONLY }) | O_CLOEXEC;
        open_path(path_s, flags, 0).map_err(|e| e.raw_os_error().unwrap_or(EIO))
    }

    fn convert_tm(t: &CTm) -> LocalTime {
        LocalTime {
            sec: t.tm_sec,
            min: t.tm_min,
            hour: t.tm_hour,
            mday: t.tm_mday,
            mon: t.tm_mon,
            year: t.tm_year,
            wday: t.tm_wday,
            yday: t.tm_yday,
        }
    }
}

impl CtlIo for LinuxCtlIo {
    fn ctl_call(&self, req: c_ulong, arg: *mut c_void, writable: bool) -> Result<(), i32> {
        let fd = self.open_ctl_fd(writable)?;
        let rc = unsafe { ioctl(fd, req, arg) };
        let err = if rc < 0 {
            io::Error::last_os_error().raw_os_error().unwrap_or(EIO)
        } else {
            0
        };
        unsafe {
            close(fd);
        }
        if rc < 0 {
            Err(err)
        } else {
            Ok(())
        }
    }

    fn sqm_cmd(&self, cmd_text: &str) -> Result<(), i32> {
        let bytes = cmd_text.as_bytes();
        if bytes.is_empty() {
            return Ok(());
        }
        let fd = self.open_ctl_fd(true)?;
        let mut pos = 0usize;
        let mut stage_open = false;
        let mut need_abort = false;
        let mut res = Ok(());
        while pos < bytes.len() {
            let rem = bytes.len() - pos;
            let mut chunk = rem;
            if chunk > 49152 {
                chunk = 49152;
                while chunk > 0 && bytes[pos + chunk - 1] != b'\n' {
                    chunk -= 1;
                }
                if chunk == 0 {
                    need_abort = stage_open;
                    res = Err(E2BIG);
                    break;
                }
            }
            let (stage_touched, next_stage_open) =
                scan_oaf_stage_chunk(&bytes[pos..pos + chunk], stage_open);
            let mut req = zte_npu_sqm_cmd_req {
                version: ZTE_NPU_CTL_VERSION,
                flags: 0,
                len: chunk as u32,
                reserved: 0,
                buf_ptr: unsafe { bytes.as_ptr().add(pos) as u64 },
            };
            let rc = unsafe { ioctl(fd, ZTE_NPU_CTL_IOC_SQM_CMD, &mut req as *mut _ as *mut c_void) };
            if rc < 0 {
                need_abort = stage_touched;
                res = Err(io::Error::last_os_error().raw_os_error().unwrap_or(EIO));
                break;
            }
            stage_open = next_stage_open;
            pos += chunk;
        }
        if need_abort {
            let mut abort_req = zte_npu_sqm_cmd_req {
                version: ZTE_NPU_CTL_VERSION,
                flags: 0,
                len: OAF_ABORT_CMD.len() as u32,
                reserved: 0,
                buf_ptr: OAF_ABORT_CMD.as_ptr() as u64,
            };
            unsafe {
                let _ = ioctl(
                    fd,
                    ZTE_NPU_CTL_IOC_SQM_CMD,
                    &mut abort_req as *mut _ as *mut c_void,
                );
            }
        }
        unsafe {
            close(fd);
        }
        res
    }

    fn exec_pipe_stdin(&self, argv: &[&str], input: &[u8]) -> Result<(), i32> {
        if argv.is_empty() {
            return Err(EINVAL);
        }
        let mut child = Command::new(argv[0])
            .args(&argv[1..])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| e.raw_os_error().unwrap_or(EIO))?;

        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(input);
        }
        let status = child.wait().map_err(|e| e.raw_os_error().unwrap_or(EIO))?;
        if status.success() {
            Ok(())
        } else {
            Err(EIO)
        }
    }

    fn exec_capture(&self, argv: &[&str]) -> Result<String, i32> {
        if argv.is_empty() {
            return Err(EINVAL);
        }
        let out = Command::new(argv[0])
            .args(&argv[1..])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .map_err(|e| e.raw_os_error().unwrap_or(EIO))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(EIO)
        }
    }

    fn exec_capture_env(&self, argv: &[&str], env_key: &str, env_val: &str) -> Result<String, i32> {
        if argv.is_empty() {
            return Err(EINVAL);
        }
        let out = Command::new(argv[0])
            .args(&argv[1..])
            .env(env_key, env_val)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .map_err(|e| e.raw_os_error().unwrap_or(EIO))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(EIO)
        }
    }

    fn path_executable(&self, abs_path: &str) -> bool {
        let p = Path::new(abs_path);
        match fs::metadata(p) {
            Ok(m) => m.is_file() && (m.permissions().mode() & 0o111) != 0,
            Err(_) => false,
        }
    }

    fn root_prefix(&self) -> Option<&str> {
        self.root_prefix.as_deref()
    }

    fn now_epoch(&self) -> i64 {
        realtime_sec() as i64
    }

    fn local_tm(&self, epoch: i64) -> Option<LocalTime> {
        let t = epoch as c_long;
        let mut lt: CTm = unsafe { std::mem::zeroed() };
        let ptr = unsafe { localtime_r(&t, &mut lt) };
        if ptr.is_null() {
            None
        } else {
            Some(Self::convert_tm(&lt))
        }
    }

    fn tz_offset_minutes(&self) -> (i32, LocalTime) {
        let t = self.now_epoch() as c_long;
        let mut lt: CTm = unsafe { std::mem::zeroed() };
        let mut gt: CTm = unsafe { std::mem::zeroed() };
        let lp = unsafe { localtime_r(&t, &mut lt) };
        let gp = unsafe { gmtime_r(&t, &mut gt) };
        if lp.is_null() || gp.is_null() {
            return (480, LocalTime::default());
        }
        let mut day_diff = lt.tm_yday - gt.tm_yday;
        if day_diff > 1 {
            day_diff = -1;
        } else if day_diff < -1 {
            day_diff = 1;
        }
        let mins = (day_diff * 1440 + (lt.tm_hour - gt.tm_hour) * 60 + (lt.tm_min - gt.tm_min))
            .clamp(-840, 840);
        (mins, Self::convert_tm(&lt))
    }

    fn mono_ns(&self) -> u64 {
        monotonic_ns()
    }

    fn clock_synced(&self) -> bool {
        clock_synced_with(&SystemHistClock, self.root_prefix.as_deref().map(Path::new))
    }

    fn write_stdout(&self, text: &str) {
        let mut out = io::stdout().lock();
        let _ = out.write_all(text.as_bytes());
        let _ = out.flush();
    }

    fn write_stderr(&self, text: &str) {
        let mut err = io::stderr().lock();
        let _ = err.write_all(text.as_bytes());
    }
}

/// Ensure a small flag/status file is created cleanly with 0644 permissions.
pub fn write_small_file(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut f) = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
    {
        let _ = f.write_all(text.as_bytes());
        let _ = f.as_raw_fd();
    }
}
