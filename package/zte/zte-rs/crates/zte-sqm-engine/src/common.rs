// SPDX-License-Identifier: GPL-2.0-only
//! Shared internal primitives for zte-sqm-engine: IEEE CRC32, volatile zeroing,
//! sysroot path resolution, atomic file writes, and Linux-specific FFI adapters.

#![allow(dead_code)]

#[cfg(target_os = "linux")]
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::raw::{c_char, c_int, c_long, c_ulong};
#[cfg(target_os = "linux")]
use std::os::raw::{c_uint, c_void};
use std::path::{Path, PathBuf};
use std::sync::atomic::{compiler_fence, Ordering};
use zte_sys::libc_ffi;

/// IEEE 802.3 CRC32 incremental step (polynomial 0xedb88320).
#[inline]
pub fn crc32_step(mut crc: u32, buf: &[u8]) -> u32 {
    for &byte in buf {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320u32 & mask);
        }
    }
    crc
}

/// Standard IEEE 802.3 CRC32 (matches zlib.crc32 / zc_crc32_ieee).
#[inline]
pub fn crc32_ieee(buf: &[u8]) -> u32 {
    !crc32_step(0xffff_ffffu32, buf)
}

/// Volatile zeroing to scrub sensitive/temporary buffers before drop.
#[inline]
pub fn secure_zero(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(b, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

/// Resolve an absolute path against an explicit test root override, `ZTE_SYSROOT`,
/// or `ZTE_CORE_MOCK_ROOT`. Avoids double-prefixing if already rooted.
pub fn resolve_sys_path(root_override: Option<&Path>, abs_path: &str) -> PathBuf {
    if !abs_path.starts_with('/') {
        return PathBuf::from(abs_path);
    }
    if let Some(root) = root_override {
        let root_str = root.to_string_lossy();
        let trimmed_root = root_str.trim_end_matches('/');
        if !trimmed_root.is_empty() {
            if abs_path == trimmed_root
                || (abs_path.starts_with(trimmed_root)
                    && abs_path.as_bytes().get(trimmed_root.len()) == Some(&b'/'))
            {
                return PathBuf::from(abs_path);
            }
            return Path::new(trimmed_root).join(abs_path.trim_start_matches('/'));
        }
    }
    if let Ok(env_root) = std::env::var("ZTE_SYSROOT").or_else(|_| std::env::var("ZTE_CORE_MOCK_ROOT"))
    {
        let trimmed = env_root.trim_end_matches('/');
        if !trimmed.is_empty() {
            if abs_path == trimmed
                || (abs_path.starts_with(trimmed)
                    && abs_path.as_bytes().get(trimmed.len()) == Some(&b'/'))
            {
                return PathBuf::from(abs_path);
            }
            return Path::new(trimmed).join(abs_path.trim_start_matches('/'));
        }
    }
    PathBuf::from(abs_path)
}

/// Check if any mock root environment override is currently active.
pub fn has_mock_root() -> bool {
    std::env::var("ZTE_SYSROOT")
        .ok()
        .filter(|s| !s.is_empty())
        .is_some()
        || std::env::var("ZTE_CORE_MOCK_ROOT")
            .ok()
            .filter(|s| !s.is_empty())
            .is_some()
}

/// Parse a boolean UCI string value matching C `zc_uci_get_bool`.
pub fn parse_uci_bool(val: Option<&str>, default: bool) -> bool {
    let Some(v) = val else { return default };
    let v = v.trim();
    if v.is_empty() {
        return default;
    }
    if v == "1"
        || v.eq_ignore_ascii_case("true")
        || v.eq_ignore_ascii_case("yes")
        || v.eq_ignore_ascii_case("on")
        || v.eq_ignore_ascii_case("enabled")
    {
        return true;
    }
    if v == "0"
        || v.eq_ignore_ascii_case("false")
        || v.eq_ignore_ascii_case("no")
        || v.eq_ignore_ascii_case("off")
        || v.eq_ignore_ascii_case("disabled")
    {
        return false;
    }
    default
}

/// Parse a decimal u32 UCI string matching C `zc_uci_get_u32`.
pub fn parse_uci_u32(val: Option<&str>, default: u32) -> u32 {
    val.and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(default)
}

/// Atomic file write via `<path>.tmp.<pid>` + optional `fsync` + `rename` + parent dir `fsync`.
pub fn atomic_write_file(path: &Path, data: &[u8], durable_fsync: bool) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    let pid = unsafe { libc_ffi::getpid() };
    let tmp_path = PathBuf::from(format!("{}.tmp.{}", path.display(), pid));
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp_path)?;
    if let Err(e) = f.write_all(data).and_then(|_| {
        if durable_fsync {
            f.sync_all()
        } else {
            f.flush()
        }
    }) {
        drop(f);
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if durable_fsync {
        fsync_parent_dir(path);
    }
    Ok(())
}

/// Fsync the parent directory of `file_path` so rename/unlink survives power loss on UBIFS.
pub fn fsync_parent_dir(file_path: &Path) {
    let dir = file_path.parent().unwrap_or_else(|| Path::new("."));
    let dir_str = if dir.as_os_str().is_empty() {
        "."
    } else {
        match dir.to_str() {
            Some(s) => s,
            None => return,
        }
    };
    #[cfg(target_os = "linux")]
    {
        #[cfg(target_arch = "aarch64")]
        const O_DIRECTORY: c_int = 0o40000;
        #[cfg(not(target_arch = "aarch64"))]
        const O_DIRECTORY: c_int = 0o200000;
        if let Ok(fd) = libc_ffi::open_path(dir_str, libc_ffi::O_RDONLY | O_DIRECTORY | libc_ffi::O_CLOEXEC, 0) {
            unsafe {
                let _ = libc_ffi::fsync(fd);
                let _ = libc_ffi::close(fd);
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        if let Ok(f) = fs::File::open(dir_str) {
            let _ = f.sync_all();
        }
    }
}

/// Broken-down local calendar time (POSIX `localtime_r`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LocalDateTime {
    pub year: i32,
    pub month: u32, // 1..=12
    pub day: u32,   // 1..=31
    pub hour: u32,  // 0..=23
    pub min: u32,   // 0..=59
    pub sec: u32,   // 0..=60
    pub wday: u32,  // 0=Sun..6=Sat
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct LibcTm {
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

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
struct LinuxTimex {
    modes: c_uint,
    _pad0: c_int,
    offset: c_long,
    freq: c_long,
    maxerror: c_long,
    esterror: c_long,
    status: c_int,
    _pad1: c_int,
    constant: c_long,
    precision: c_long,
    tolerance: c_long,
    time_sec: c_long,
    time_usec: c_long,
    tick: c_long,
    ppsfreq: c_long,
    jitter: c_long,
    shift: c_int,
    _pad2: c_int,
    stabil: c_long,
    jitcnt: c_long,
    calcnt: c_long,
    errcnt: c_long,
    stbcnt: c_long,
    tai: c_int,
    _reserved: [c_int; 11],
}

#[cfg(target_os = "linux")]
const STA_UNSYNC: c_int = 0x0040;

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LinuxSigAction {
    pub sa_handler: usize,
    pub sa_mask: [c_ulong; 16],
    pub sa_flags: c_int,
    pub _pad: c_int,
    pub sa_restorer: usize,
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LinuxIfReq {
    pub ifr_name: [u8; 16],
    pub ifr_flags: i16,
    pub _pad: [u8; 22],
}

#[cfg(target_os = "linux")]
pub const MSG_DONTWAIT: c_int = 0x40;
#[cfg(not(target_os = "linux"))]
pub const MSG_DONTWAIT: c_int = 0x80;

pub const SIOCGIFFLAGS: c_ulong = 0x8913;
pub const SIOCSIFFLAGS: c_ulong = 0x8914;
pub const IFF_UP: i16 = 0x1;
pub const MS_RDONLY: c_ulong = 1;

extern "C" {
    fn localtime_r(timep: *const libc_ffi::time_t, result: *mut LibcTm) -> *mut LibcTm;
    #[cfg(target_os = "linux")]
    fn adjtimex(tx: *mut LinuxTimex) -> c_int;
    #[cfg(target_os = "linux")]
    fn sigaction(
        signum: c_int,
        act: *const LinuxSigAction,
        oldact: *mut LinuxSigAction,
    ) -> c_int;
    #[cfg(target_os = "linux")]
    fn mount(
        source: *const c_char,
        target: *const c_char,
        filesystemtype: *const c_char,
        mountflags: c_ulong,
        data: *const c_void,
    ) -> c_int;
    #[cfg(target_os = "linux")]
    fn umount(target: *const c_char) -> c_int;
}

/// Convert Unix epoch seconds to broken-down local time via `localtime_r`.
pub fn epoch_to_local(epoch_sec: i64) -> Option<LocalDateTime> {
    let t = epoch_sec as libc_ffi::time_t;
    let mut tm = LibcTm::default();
    let ptr = unsafe { localtime_r(&t, &mut tm) };
    if ptr.is_null() {
        return None;
    }
    Some(LocalDateTime {
        year: tm.tm_year + 1900,
        month: (tm.tm_mon + 1).max(1) as u32,
        day: tm.tm_mday.max(1) as u32,
        hour: tm.tm_hour.clamp(0, 23) as u32,
        min: tm.tm_min.clamp(0, 59) as u32,
        sec: tm.tm_sec.clamp(0, 60) as u32,
        wday: tm.tm_wday.clamp(0, 6) as u32,
    })
}

/// Query Linux kernel NTP sync state (`adjtimex` returns >= 0 and `STA_UNSYNC == 0`).
#[cfg(target_os = "linux")]
pub fn kernel_ntp_synced() -> bool {
    const _: [(); 208] = [(); std::mem::size_of::<LinuxTimex>()];
    let mut tx: LinuxTimex = unsafe { std::mem::zeroed() };
    let rc = unsafe { adjtimex(&mut tx) };
    rc >= 0 && (tx.status & STA_UNSYNC) == 0
}

#[cfg(not(target_os = "linux"))]
pub fn kernel_ntp_synced() -> bool {
    true
}

/// Install a non-restarting signal handler (SA_FLAGS = 0) so `nanosleep`/`poll` return immediately.
pub fn install_signal_handler(sig: c_int, handler: extern "C" fn(c_int)) {
    #[cfg(target_os = "linux")]
    {
        const _: [(); 152] = [(); std::mem::size_of::<LinuxSigAction>()];
        let sa = LinuxSigAction {
            sa_handler: handler as usize,
            sa_mask: [0; 16],
            sa_flags: 0,
            _pad: 0,
            sa_restorer: 0,
        };
        unsafe {
            let _ = sigaction(sig, &sa, std::ptr::null_mut());
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        unsafe {
            let _ = libc_ffi::signal(sig, handler as usize);
        }
    }
}

/// Mount a JFFS2 partition read-only on Linux.
#[cfg(target_os = "linux")]
pub fn mount_jffs2_ro(blk_dev: &str, mnt_dir: &str) -> io::Result<()> {
    let src = CString::new(blk_dev).map_err(|_| io::Error::from_raw_os_error(libc_ffi::EINVAL))?;
    let dst = CString::new(mnt_dir).map_err(|_| io::Error::from_raw_os_error(libc_ffi::EINVAL))?;
    let fstype = CString::new("jffs2").unwrap();
    let rc = unsafe {
        mount(
            src.as_ptr(),
            dst.as_ptr(),
            fstype.as_ptr(),
            MS_RDONLY,
            std::ptr::null(),
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(not(target_os = "linux"))]
pub fn mount_jffs2_ro(_blk_dev: &str, _mnt_dir: &str) -> io::Result<()> {
    Err(io::Error::from_raw_os_error(libc_ffi::EOPNOTSUPP))
}

/// Unmount a previously mounted directory on Linux.
#[cfg(target_os = "linux")]
pub fn umount_dir(mnt_dir: &str) {
    if let Ok(dst) = CString::new(mnt_dir) {
        unsafe {
            let _ = umount(dst.as_ptr());
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn umount_dir(_mnt_dir: &str) {}

/// Bring up a Linux network interface (e.g. "pon") via SIOCGIFFLAGS / SIOCSIFFLAGS.
#[cfg(target_os = "linux")]
pub fn ensure_netdev_up(ifname: &str) -> bool {
    const _: [(); 40] = [(); std::mem::size_of::<LinuxIfReq>()];
    let fd = unsafe { libc_ffi::socket(libc_ffi::AF_INET, libc_ffi::SOCK_DGRAM, 0) };
    if fd < 0 {
        return false;
    }
    let mut ifr = LinuxIfReq {
        ifr_name: [0; 16],
        ifr_flags: 0,
        _pad: [0; 22],
    };
    libc_ffi::copy_str_to_buf(&mut ifr.ifr_name, ifname);
    let mut brought_up = false;
    if libc_ffi::ioctl_ptr(fd, SIOCGIFFLAGS, &mut ifr).is_ok() && (ifr.ifr_flags & IFF_UP) == 0 {
        ifr.ifr_flags |= IFF_UP;
        if libc_ffi::ioctl_ptr(fd, SIOCSIFFLAGS, &mut ifr).is_ok() {
            brought_up = true;
        }
    }
    unsafe {
        let _ = libc_ffi::close(fd);
    }
    brought_up
}

#[cfg(not(target_os = "linux"))]
pub fn ensure_netdev_up(_ifname: &str) -> bool {
    false
}

/// Sleep for `us` microseconds via `nanosleep`.
pub fn sleep_us(us: u64) {
    if us == 0 {
        return;
    }
    let req = libc_ffi::timespec {
        tv_sec: (us / 1_000_000) as libc_ffi::time_t,
        tv_nsec: ((us % 1_000_000) * 1_000) as c_long,
    };
    unsafe {
        let _ = libc_ffi::nanosleep(&req, std::ptr::null_mut());
    }
}
