// SPDX-License-Identifier: GPL-2.0-only
//! Direct Linux syscall FFI and mockable system-operations layer for `zwrt-init`.
//!
//! Covers all PID 1 primitives with zero external crates:
//! `mount`, `umount2`, `pivot_root`, `sethostname`, `reboot`, `waitpid`, `kill`,
//! `prctl`, `setsid`, `finit_module`, `init_module`, `delete_module`, `swapon`,
//! `/dev/watchdog0` ioctls, and `AF_INET` interface/bridge ioctls.

#![allow(dead_code)]

use std::ffi::CString;
use std::fs;
use std::io;
use std::os::raw::{c_char, c_int, c_long, c_ulong, c_void};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::Mutex;

use zte_sys::libc_ffi::{
    self, close, in_addr, ioctl, ior, iowr, open, pid_t, size_t, sockaddr_in, socket, sync,
    AF_INET, EEXIST, EINVAL, O_CLOEXEC, O_NONBLOCK, O_RDONLY, O_RDWR, SIGINT, SIGTERM, SIGUSR1,
    SIGUSR2, SOCK_DGRAM,
};

pub const ENOSYS: c_int = 38;

/// Standard PID 1 `PATH` ensuring `/usr/sbin` (`nft`, `dropbear`, `hostapd`, `pppd`, `iw`)
/// is always resolvable by one-shot hooks and supervised child processes.
pub const DEFAULT_BOOT_PATH: &str = "/usr/sbin:/sbin:/usr/bin:/bin";

/// Normalize `PATH` so `/usr/sbin:/sbin:/usr/bin:/bin` always appear first,
/// preserving any extra non-empty directories without duplicates.
pub fn normalize_boot_path(current: Option<&str>) -> String {
    let mut parts: Vec<&str> = vec!["/usr/sbin", "/sbin", "/usr/bin", "/bin"];
    if let Some(cur) = current {
        for seg in cur.split(':') {
            let trimmed = seg.trim();
            if !trimmed.is_empty() && !parts.contains(&trimmed) {
                parts.push(trimmed);
            }
        }
    }
    parts.join(":")
}

/// Return normalized `PATH` derived from the current process environment.
pub fn boot_child_path() -> String {
    let cur = std::env::var("PATH").ok();
    normalize_boot_path(cur.as_deref())
}

/// Set `PATH` in the current process environment at the start of live PID 1 boot.
pub fn ensure_boot_path_env() -> String {
    let normalized = boot_child_path();
    std::env::set_var("PATH", &normalized);
    normalized
}

// Mount flags (linux/mount.h)
pub const MS_RDONLY: c_ulong = 1;
pub const MS_NOSUID: c_ulong = 2;
pub const MS_NODEV: c_ulong = 4;
pub const MS_NOEXEC: c_ulong = 8;
pub const MS_SYNCHRONOUS: c_ulong = 16;
pub const MS_REMOUNT: c_ulong = 32;
pub const MS_NOATIME: c_ulong = 1024;
pub const MS_NODIRATIME: c_ulong = 2048;
pub const MS_BIND: c_ulong = 4096;
pub const MS_MOVE: c_ulong = 8192;
pub const MS_REC: c_ulong = 16384;
pub const MS_SILENT: c_ulong = 32768;
pub const MS_RELATIME: c_ulong = 1 << 21;

// Umount flags (sys/mount.h)
pub const MNT_FORCE: c_int = 1;
pub const MNT_DETACH: c_int = 2;
pub const MNT_EXPIRE: c_int = 4;
pub const UMOUNT_NOFOLLOW: c_int = 8;

// Reboot commands (linux/reboot.h)
pub const LINUX_REBOOT_CMD_CAD_OFF: c_int = 0x0000_0000;
pub const LINUX_REBOOT_CMD_RESTART: c_int = 0x0123_4567;
pub const LINUX_REBOOT_CMD_HALT: c_int = 0xcdef_0123u32 as c_int;
pub const LINUX_REBOOT_CMD_POWER_OFF: c_int = 0x4321_fedc;
pub const LINUX_REBOOT_CMD_CAD_ON: c_int = 0x89ab_cdefu32 as c_int;

// Signals
pub const SIGKILL: c_int = 9;
pub const SIGCHLD: c_int = 17;

// waitpid options
pub const WNOHANG: c_int = 1;
pub const WUNTRACED: c_int = 2;

// prctl options (linux/prctl.h)
pub const PR_SET_PDEATHSIG: c_int = 1;
pub const PR_SET_NAME: c_int = 15;
pub const PR_SET_CHILD_SUBREAPER: c_int = 36;

// Watchdog ioctls (linux/watchdog.h)
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct WatchdogInfo {
    pub options: u32,
    pub firmware_version: u32,
    pub identity: [u8; 32],
}

pub const WDIOC_GETSUPPORT: c_ulong = ior::<WatchdogInfo>(b'W', 0);
pub const WDIOC_SETOPTIONS: c_ulong = ior::<c_int>(b'W', 4);
pub const WDIOC_KEEPALIVE: c_ulong = ior::<c_int>(b'W', 5);
pub const WDIOC_SETTIMEOUT: c_ulong = iowr::<c_int>(b'W', 6);
pub const WDIOC_GETTIMEOUT: c_ulong = ior::<c_int>(b'W', 7);
pub const WDIOC_GETTIMELEFT: c_ulong = ior::<c_int>(b'W', 10);
pub const WDIOS_DISABLECARD: c_int = 0x0001;
pub const WDIOS_ENABLECARD: c_int = 0x0002;

// Network interface & bridge ioctls (linux/sockios.h + linux/if.h)
pub const SIOCGIFFLAGS: c_ulong = 0x8913;
pub const SIOCSIFFLAGS: c_ulong = 0x8914;
pub const SIOCSIFADDR: c_ulong = 0x8916;
pub const SIOCSIFNETMASK: c_ulong = 0x891c;
pub const SIOCBRADDBR: c_ulong = 0x89a0;
pub const SIOCBRADDIF: c_ulong = 0x89a2;
pub const IFF_UP: i16 = 0x1;
pub const IFF_RUNNING: i16 = 0x40;

// Architecture-specific raw Linux syscall numbers (verified against asm-generic/unistd.h)
#[cfg(target_arch = "aarch64")]
mod nr {
    use std::os::raw::c_long;
    pub const SYS_PIVOT_ROOT: c_long = 41;
    pub const SYS_INIT_MODULE: c_long = 105;
    pub const SYS_DELETE_MODULE: c_long = 106;
    pub const SYS_SWAPON: c_long = 224;
    pub const SYS_FINIT_MODULE: c_long = 273;
}

#[cfg(target_arch = "x86_64")]
mod nr {
    use std::os::raw::c_long;
    pub const SYS_PIVOT_ROOT: c_long = 155;
    pub const SYS_SWAPON: c_long = 167;
    pub const SYS_INIT_MODULE: c_long = 175;
    pub const SYS_DELETE_MODULE: c_long = 176;
    pub const SYS_FINIT_MODULE: c_long = 313;
}

#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
mod nr {
    use std::os::raw::c_long;
    pub const SYS_PIVOT_ROOT: c_long = 41;
    pub const SYS_INIT_MODULE: c_long = 105;
    pub const SYS_DELETE_MODULE: c_long = 106;
    pub const SYS_SWAPON: c_long = 224;
    pub const SYS_FINIT_MODULE: c_long = 273;
}

// Linux ifreq (40 bytes on 64-bit)
#[repr(C)]
#[derive(Clone, Copy)]
struct IfReqFlags {
    ifr_name: [u8; 16],
    ifr_flags: i16,
    _pad: [u8; 22],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IfReqAddr {
    ifr_name: [u8; 16],
    ifr_addr: sockaddr_in,
    _pad: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IfReqIfIndex {
    ifr_name: [u8; 16],
    ifr_ifindex: c_int,
    _pad: [u8; 20],
}

extern "C" {
    pub fn mount(
        source: *const c_char,
        target: *const c_char,
        filesystemtype: *const c_char,
        mountflags: c_ulong,
        data: *const c_void,
    ) -> c_int;
    pub fn umount2(target: *const c_char, flags: c_int) -> c_int;
    pub fn sethostname(name: *const c_char, len: size_t) -> c_int;
    pub fn reboot(cmd: c_int) -> c_int;
    pub fn waitpid(pid: pid_t, wstatus: *mut c_int, options: c_int) -> pid_t;
    pub fn prctl(
        option: c_int,
        arg2: c_ulong,
        arg3: c_ulong,
        arg4: c_ulong,
        arg5: c_ulong,
    ) -> c_int;
    pub fn setsid() -> pid_t;
    pub fn chdir(path: *const c_char) -> c_int;
    pub fn chroot(path: *const c_char) -> c_int;
    pub fn pipe2(fds: *mut c_int, flags: c_int) -> c_int;
    pub fn syscall(num: c_long, ...) -> c_long;
}

#[inline]
pub fn wifexited(status: c_int) -> bool {
    (status & 0x7f) == 0
}

#[inline]
pub fn wexitstatus(status: c_int) -> c_int {
    (status >> 8) & 0xff
}

#[inline]
pub fn wifsignaled(status: c_int) -> bool {
    let sig = status & 0x7f;
    sig != 0 && sig != 0x7f
}

#[inline]
pub fn wtermsig(status: c_int) -> c_int {
    status & 0x7f
}

pub fn sys_mount(
    source: &str,
    target: &str,
    fstype: &str,
    flags: c_ulong,
    data: Option<&str>,
) -> io::Result<()> {
    let c_src = CString::new(source).map_err(|_| io::Error::from_raw_os_error(EINVAL))?;
    let c_tgt = CString::new(target).map_err(|_| io::Error::from_raw_os_error(EINVAL))?;
    let c_fs = CString::new(fstype).map_err(|_| io::Error::from_raw_os_error(EINVAL))?;
    let c_data = match data {
        Some(d) => Some(CString::new(d).map_err(|_| io::Error::from_raw_os_error(EINVAL))?),
        None => None,
    };
    let data_ptr = c_data
        .as_ref()
        .map_or(std::ptr::null(), |s| s.as_ptr() as *const c_void);
    let rc = unsafe { mount(c_src.as_ptr(), c_tgt.as_ptr(), c_fs.as_ptr(), flags, data_ptr) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn sys_umount2(target: &str, flags: c_int) -> io::Result<()> {
    let c_tgt = CString::new(target).map_err(|_| io::Error::from_raw_os_error(EINVAL))?;
    let rc = unsafe { umount2(c_tgt.as_ptr(), flags) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn sys_pivot_root(new_root: &str, put_old: &str) -> io::Result<()> {
    let c_new = CString::new(new_root).map_err(|_| io::Error::from_raw_os_error(EINVAL))?;
    let c_old = CString::new(put_old).map_err(|_| io::Error::from_raw_os_error(EINVAL))?;
    let rc = unsafe { syscall(nr::SYS_PIVOT_ROOT, c_new.as_ptr(), c_old.as_ptr()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn sys_sethostname(name: &str) -> io::Result<()> {
    let bytes = name.as_bytes();
    let rc = unsafe { sethostname(bytes.as_ptr() as *const c_char, bytes.len()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn sys_reboot(cmd: c_int) -> io::Result<()> {
    unsafe { sync() };
    let rc = unsafe { reboot(cmd) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn sys_waitpid(pid: pid_t, options: c_int) -> io::Result<Option<(pid_t, c_int)>> {
    let mut status: c_int = 0;
    let rc = unsafe { waitpid(pid, &mut status, options) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else if rc == 0 {
        Ok(None)
    } else {
        Ok(Some((rc, status)))
    }
}

pub fn sys_kill(pid: pid_t, sig: c_int) -> io::Result<()> {
    let rc = unsafe { libc_ffi::kill(pid, sig) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn sys_prctl_set_name(name: &str) -> io::Result<()> {
    let mut buf = [0u8; 16];
    let n = name.len().min(15);
    buf[..n].copy_from_slice(&name.as_bytes()[..n]);
    let rc = unsafe { prctl(PR_SET_NAME, buf.as_ptr() as c_ulong, 0, 0, 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn sys_prctl_subreaper(enable: bool) -> io::Result<()> {
    let rc = unsafe { prctl(PR_SET_CHILD_SUBREAPER, c_ulong::from(enable), 0, 0, 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn sys_setsid() -> io::Result<pid_t> {
    let rc = unsafe { setsid() };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

pub fn sys_finit_module(path: &Path, params: &str, flags: c_int) -> io::Result<()> {
    let c_path = CString::new(path.to_string_lossy().as_bytes())
        .map_err(|_| io::Error::from_raw_os_error(EINVAL))?;
    let c_params = CString::new(params).map_err(|_| io::Error::from_raw_os_error(EINVAL))?;
    let fd = unsafe { open(c_path.as_ptr(), O_RDONLY | O_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let rc = unsafe { syscall(nr::SYS_FINIT_MODULE, fd as c_long, c_params.as_ptr(), flags as c_long) };
    let err = if rc == 0 {
        None
    } else {
        Some(io::Error::last_os_error())
    };
    unsafe { close(fd) };

    match err {
        None => Ok(()),
        Some(e) if e.raw_os_error() == Some(EEXIST) => Ok(()),
        Some(e) if e.raw_os_error() == Some(ENOSYS) => {
            let bytes = fs::read(path)?;
            sys_init_module(&bytes, params)
        }
        Some(e) => Err(e),
    }
}

pub fn sys_init_module(image: &[u8], params: &str) -> io::Result<()> {
    let c_params = CString::new(params).map_err(|_| io::Error::from_raw_os_error(EINVAL))?;
    let rc = unsafe {
        syscall(
            nr::SYS_INIT_MODULE,
            image.as_ptr(),
            image.len(),
            c_params.as_ptr(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(EEXIST) {
            Ok(())
        } else {
            Err(e)
        }
    }
}

pub fn sys_delete_module(name: &str, flags: c_int) -> io::Result<()> {
    let c_name = CString::new(name).map_err(|_| io::Error::from_raw_os_error(EINVAL))?;
    let rc = unsafe { syscall(nr::SYS_DELETE_MODULE, c_name.as_ptr(), flags as c_long) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn sys_swapon(path: &str, flags: c_int) -> io::Result<()> {
    let c_path = CString::new(path).map_err(|_| io::Error::from_raw_os_error(EINVAL))?;
    let rc = unsafe { syscall(nr::SYS_SWAPON, c_path.as_ptr(), flags as c_long) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn sys_chdir(path: &str) -> io::Result<()> {
    let c_path = CString::new(path).map_err(|_| io::Error::from_raw_os_error(EINVAL))?;
    let rc = unsafe { chdir(c_path.as_ptr()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn sys_chroot(path: &str) -> io::Result<()> {
    let c_path = CString::new(path).map_err(|_| io::Error::from_raw_os_error(EINVAL))?;
    let rc = unsafe { chroot(c_path.as_ptr()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn sys_watchdog_open(path: &str) -> io::Result<c_int> {
    libc_ffi::open_path(path, O_RDWR | O_CLOEXEC, 0)
}

pub fn sys_watchdog_set_timeout(fd: c_int, secs: c_int) -> io::Result<c_int> {
    let mut val = secs;
    libc_ffi::ioctl_ptr(fd, WDIOC_SETTIMEOUT, &mut val)?;
    Ok(val)
}

pub fn sys_watchdog_keepalive(fd: c_int) -> io::Result<()> {
    let mut dummy: c_int = 0;
    libc_ffi::ioctl_ptr(fd, WDIOC_KEEPALIVE, &mut dummy)?;
    Ok(())
}

pub fn sys_watchdog_disable(fd: c_int) -> io::Result<()> {
    // Magic close 'V' + WDIOS_DISABLECARD best-effort
    let magic = b'V';
    let _ = unsafe { libc_ffi::write(fd, &magic as *const u8 as *const c_void, 1) };
    let mut opt = WDIOS_DISABLECARD;
    let _ = libc_ffi::ioctl_ptr(fd, WDIOC_SETOPTIONS, &mut opt);
    Ok(())
}

fn fill_ifname(dst: &mut [u8; 16], name: &str) -> io::Result<()> {
    if name.is_empty() || name.len() >= dst.len() {
        return Err(io::Error::from_raw_os_error(EINVAL));
    }
    dst.fill(0);
    dst[..name.len()].copy_from_slice(name.as_bytes());
    Ok(())
}

fn open_inet_sock() -> io::Result<libc_ffi::OwnedFd> {
    let fd = unsafe { socket(AF_INET, SOCK_DGRAM | libc_ffi::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(libc_ffi::OwnedFd(fd))
    }
}

pub fn sys_net_link_up(ifname: &str) -> io::Result<()> {
    let sock = open_inet_sock()?;
    let mut req = IfReqFlags {
        ifr_name: [0; 16],
        ifr_flags: 0,
        _pad: [0; 22],
    };
    fill_ifname(&mut req.ifr_name, ifname)?;
    libc_ffi::ioctl_ptr(sock.raw(), SIOCGIFFLAGS, &mut req)?;
    req.ifr_flags |= IFF_UP | IFF_RUNNING;
    libc_ffi::ioctl_ptr(sock.raw(), SIOCSIFFLAGS, &mut req)?;
    Ok(())
}

pub fn sys_net_set_ipv4(ifname: &str, ip: [u8; 4], mask: [u8; 4]) -> io::Result<()> {
    let sock = open_inet_sock()?;
    let mut req = IfReqAddr {
        ifr_name: [0; 16],
        ifr_addr: sockaddr_in {
            sin_family: AF_INET as u16,
            sin_port: 0,
            sin_addr: in_addr {
                s_addr: u32::from_ne_bytes(ip),
            },
            sin_zero: [0; 8],
        },
        _pad: [0; 8],
    };
    fill_ifname(&mut req.ifr_name, ifname)?;
    libc_ffi::ioctl_ptr(sock.raw(), SIOCSIFADDR, &mut req)?;

    req.ifr_addr.sin_addr.s_addr = u32::from_ne_bytes(mask);
    libc_ffi::ioctl_ptr(sock.raw(), SIOCSIFNETMASK, &mut req)?;
    Ok(())
}

pub fn sys_net_create_bridge(brname: &str) -> io::Result<()> {
    let sock = open_inet_sock()?;
    let c_br = CString::new(brname).map_err(|_| io::Error::from_raw_os_error(EINVAL))?;
    let rc = unsafe { ioctl(sock.raw(), SIOCBRADDBR, c_br.as_ptr()) };
    if rc == 0 {
        Ok(())
    } else {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(EEXIST) {
            Ok(())
        } else {
            Err(e)
        }
    }
}

pub fn sys_net_bridge_add_if(brname: &str, ifname: &str) -> io::Result<()> {
    let idx = libc_ffi::ifname_to_index(ifname);
    if idx == 0 {
        return Err(io::Error::from_raw_os_error(libc_ffi::ENODEV));
    }
    let sock = open_inet_sock()?;
    let mut req = IfReqIfIndex {
        ifr_name: [0; 16],
        ifr_ifindex: idx as c_int,
        _pad: [0; 20],
    };
    fill_ifname(&mut req.ifr_name, brname)?;
    let rc = unsafe { ioctl(sock.raw(), SIOCBRADDIF, &mut req as *mut IfReqIfIndex) };
    if rc == 0 {
        Ok(())
    } else {
        let e = io::Error::last_os_error();
        if e.raw_os_error() == Some(libc_ffi::EBUSY) || e.raw_os_error() == Some(EEXIST) {
            Ok(())
        } else {
            Err(e)
        }
    }
}

/// Requested shutdown action triggered by PID 1 signal delivery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownAction {
    None,
    Reboot,
    PowerOff,
}

static SIG_PIPE_WR: AtomicI32 = AtomicI32::new(-1);
static GOT_SIGCHLD: AtomicBool = AtomicBool::new(false);
static SHUTDOWN_KIND: AtomicI32 = AtomicI32::new(0); // 0=none, 1=reboot, 2=poweroff

extern "C" fn pid1_signal_handler(sig: c_int) {
    match sig {
        SIGCHLD => GOT_SIGCHLD.store(true, Ordering::SeqCst),
        SIGTERM | SIGINT | SIGUSR2 => {
            SHUTDOWN_KIND.store(1, Ordering::SeqCst);
        }
        SIGUSR1 => {
            SHUTDOWN_KIND.store(2, Ordering::SeqCst);
        }
        _ => {}
    }
    let wr = SIG_PIPE_WR.load(Ordering::Relaxed);
    if wr >= 0 {
        let byte = sig as u8;
        let _ = unsafe { libc_ffi::write(wr, &byte as *const u8 as *const c_void, 1) };
    }
}

/// Async-signal-safe wakeup pipe + signal dispatcher for PID 1 / supervisor.
pub struct SignalBus {
    rd_fd: c_int,
    wr_fd: c_int,
}

impl SignalBus {
    pub fn install() -> io::Result<Self> {
        let mut fds = [-1 as c_int; 2];
        let rc = unsafe { pipe2(fds.as_mut_ptr(), O_NONBLOCK | O_CLOEXEC) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        GOT_SIGCHLD.store(false, Ordering::SeqCst);
        SHUTDOWN_KIND.store(0, Ordering::SeqCst);
        SIG_PIPE_WR.store(fds[1], Ordering::SeqCst);

        let h = pid1_signal_handler as *const () as usize;
        unsafe {
            libc_ffi::signal(SIGCHLD, h);
            libc_ffi::signal(SIGTERM, h);
            libc_ffi::signal(SIGINT, h);
            libc_ffi::signal(SIGUSR1, h);
            libc_ffi::signal(SIGUSR2, h);
            libc_ffi::signal(libc_ffi::SIGPIPE, libc_ffi::SIG_IGN);
        }

        Ok(Self {
            rd_fd: fds[0],
            wr_fd: fds[1],
        })
    }

    /// Wait up to `timeout_ms` for any signal wakeup, draining the pipe.
    pub fn wait_ms(&self, timeout_ms: c_int) {
        let mut pfd = libc_ffi::pollfd {
            fd: self.rd_fd,
            events: libc_ffi::POLLIN,
            revents: 0,
        };
        let _ = unsafe { libc_ffi::poll(&mut pfd, 1, timeout_ms) };
        let mut buf = [0u8; 64];
        loop {
            let n = unsafe { libc_ffi::read(self.rd_fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
            if n <= 0 {
                break;
            }
        }
    }

    pub fn take_sigchld(&self) -> bool {
        GOT_SIGCHLD.swap(false, Ordering::SeqCst)
    }

    pub fn shutdown_action(&self) -> ShutdownAction {
        match SHUTDOWN_KIND.load(Ordering::SeqCst) {
            1 => ShutdownAction::Reboot,
            2 => ShutdownAction::PowerOff,
            _ => ShutdownAction::None,
        }
    }

    pub fn request_shutdown(action: ShutdownAction) {
        let code = match action {
            ShutdownAction::None => 0,
            ShutdownAction::Reboot => 1,
            ShutdownAction::PowerOff => 2,
        };
        SHUTDOWN_KIND.store(code, Ordering::SeqCst);
        let wr = SIG_PIPE_WR.load(Ordering::Relaxed);
        if wr >= 0 {
            let b = 0xffu8;
            let _ = unsafe { libc_ffi::write(wr, &b as *const u8 as *const c_void, 1) };
        }
    }
}

impl Drop for SignalBus {
    fn drop(&mut self) {
        SIG_PIPE_WR.store(-1, Ordering::SeqCst);
        unsafe {
            close(self.rd_fd);
            close(self.wr_fd);
        }
    }
}

/// Abstract OS interaction trait so boot phases execute both live as PID 1 and
/// deterministically inside `--sim-root <dir> --dry-run` / unit tests.
pub trait SysOps: Send + Sync {
    fn is_dry_run(&self) -> bool;
    fn root_dir(&self) -> &Path;
    fn resolve(&self, abs_path: &str) -> PathBuf {
        let rel = abs_path.trim_start_matches('/');
        if self.root_dir() == Path::new("/") {
            PathBuf::from(abs_path)
        } else {
            self.root_dir().join(rel)
        }
    }
    fn ensure_dir(&self, abs_path: &str) -> io::Result<()>;
    fn mount(
        &self,
        source: &str,
        target: &str,
        fstype: &str,
        flags: c_ulong,
        data: Option<&str>,
    ) -> io::Result<()>;
    fn umount(&self, target: &str, flags: c_int) -> io::Result<()>;
    fn pivot_root(&self, new_root: &str, put_old: &str) -> io::Result<()>;
    fn sethostname(&self, name: &str) -> io::Result<()>;
    fn write_sysctl(&self, key: &str, value: &str) -> io::Result<()>;
    fn write_file(&self, abs_path: &str, content: &str) -> io::Result<()>;
    fn read_file(&self, abs_path: &str) -> io::Result<String>;
    fn path_exists(&self, abs_path: &str) -> bool;
    fn swapon(&self, dev_path: &str, flags: c_int) -> io::Result<()>;
    fn load_module(&self, module_path: &Path, module_name: &str, params: &str) -> io::Result<()>;
    fn net_link_up(&self, ifname: &str) -> io::Result<()>;
    fn net_create_bridge(&self, brname: &str) -> io::Result<()>;
    fn net_bridge_add_if(&self, brname: &str, ifname: &str) -> io::Result<()>;
    fn net_set_ipv4(&self, ifname: &str, ip: [u8; 4], mask: [u8; 4]) -> io::Result<()>;
    fn run_oneshot(&self, program: &str, args: &[&str]) -> io::Result<i32>;
    fn is_dir_writable(&self, abs_path: &str) -> bool;
    fn reboot(&self, cmd: c_int) -> io::Result<()>;
}

/// Live Linux PID 1 system operations implementation.
pub struct LiveSysOps {
    root: PathBuf,
}

impl LiveSysOps {
    pub fn new() -> Self {
        Self {
            root: PathBuf::from("/"),
        }
    }
}

impl Default for LiveSysOps {
    fn default() -> Self {
        Self::new()
    }
}

impl SysOps for LiveSysOps {
    fn is_dry_run(&self) -> bool {
        false
    }

    fn root_dir(&self) -> &Path {
        &self.root
    }

    fn ensure_dir(&self, abs_path: &str) -> io::Result<()> {
        fs::create_dir_all(self.resolve(abs_path))
    }

    fn mount(
        &self,
        source: &str,
        target: &str,
        fstype: &str,
        flags: c_ulong,
        data: Option<&str>,
    ) -> io::Result<()> {
        let tgt = self.resolve(target);
        let _ = fs::create_dir_all(&tgt);
        match sys_mount(source, &tgt.to_string_lossy(), fstype, flags, data) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(libc_ffi::EBUSY) => Ok(()),
            Err(e) => Err(e),
        }
    }

    fn umount(&self, target: &str, flags: c_int) -> io::Result<()> {
        sys_umount2(&self.resolve(target).to_string_lossy(), flags)
    }

    fn pivot_root(&self, new_root: &str, put_old: &str) -> io::Result<()> {
        sys_pivot_root(new_root, put_old)?;
        sys_chdir("/")?;
        Ok(())
    }

    fn sethostname(&self, name: &str) -> io::Result<()> {
        sys_sethostname(name)
    }

    fn write_sysctl(&self, key: &str, value: &str) -> io::Result<()> {
        let rel = key.replace('.', "/");
        let path = format!("/proc/sys/{rel}");
        fs::write(self.resolve(&path), format!("{value}\n"))
    }

    fn write_file(&self, abs_path: &str, content: &str) -> io::Result<()> {
        let p = self.resolve(abs_path);
        if let Some(parent) = p.parent() {
            let _ = fs::create_dir_all(parent);
        }
        fs::write(p, content)
    }

    fn read_file(&self, abs_path: &str) -> io::Result<String> {
        fs::read_to_string(self.resolve(abs_path))
    }

    fn path_exists(&self, abs_path: &str) -> bool {
        self.resolve(abs_path).exists()
    }

    fn swapon(&self, dev_path: &str, flags: c_int) -> io::Result<()> {
        sys_swapon(dev_path, flags)
    }

    fn load_module(&self, module_path: &Path, _module_name: &str, params: &str) -> io::Result<()> {
        sys_finit_module(module_path, params, 0)
    }

    fn net_link_up(&self, ifname: &str) -> io::Result<()> {
        sys_net_link_up(ifname)
    }

    fn net_create_bridge(&self, brname: &str) -> io::Result<()> {
        sys_net_create_bridge(brname)
    }

    fn net_bridge_add_if(&self, brname: &str, ifname: &str) -> io::Result<()> {
        sys_net_bridge_add_if(brname, ifname)
    }

    fn net_set_ipv4(&self, ifname: &str, ip: [u8; 4], mask: [u8; 4]) -> io::Result<()> {
        sys_net_set_ipv4(ifname, ip, mask)
    }

    fn run_oneshot(&self, program: &str, args: &[&str]) -> io::Result<i32> {
        let p = self.resolve(program);
        if !p.exists() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{} not found", p.display()),
            ));
        }
        let status = std::process::Command::new(&p)
            .args(args)
            .env("PATH", boot_child_path())
            .stdin(std::process::Stdio::null())
            .status()?;
        Ok(status.code().unwrap_or(1))
    }

    fn is_dir_writable(&self, abs_path: &str) -> bool {
        let dir = self.resolve(abs_path);
        if fs::create_dir_all(&dir).is_err() {
            return false;
        }
        let probe = dir.join(".zwrt-rw-probe");
        match fs::write(&probe, b"") {
            Ok(()) => {
                let _ = fs::remove_file(&probe);
                true
            }
            Err(_) => false,
        }
    }

    fn reboot(&self, cmd: c_int) -> io::Result<()> {
        sys_reboot(cmd)
    }
}

/// Recorded operation for dry-run / `--sim-root` verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimEvent {
    pub op: String,
    pub detail: String,
}

/// Simulated system operations targeting a `--sim-root <dir>` sandbox.
pub struct SimSysOps {
    root: PathBuf,
    pub fail_ubifs: bool,
    pub readonly_etc_dropbear: bool,
    pub fail_caldata_primary: bool,
    events: Mutex<Vec<SimEvent>>,
}

impl SimSysOps {
    pub fn new(root: PathBuf, fail_ubifs: bool) -> Self {
        Self {
            root,
            fail_ubifs,
            readonly_etc_dropbear: false,
            fail_caldata_primary: false,
            events: Mutex::new(Vec::new()),
        }
    }

    fn record(&self, op: &str, detail: impl Into<String>) {
        if let Ok(mut g) = self.events.lock() {
            g.push(SimEvent {
                op: op.to_string(),
                detail: detail.into(),
            });
        }
    }

    pub fn events(&self) -> Vec<SimEvent> {
        self.events
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }
}

impl SysOps for SimSysOps {
    fn is_dry_run(&self) -> bool {
        true
    }

    fn root_dir(&self) -> &Path {
        &self.root
    }

    fn ensure_dir(&self, abs_path: &str) -> io::Result<()> {
        fs::create_dir_all(self.resolve(abs_path))
    }

    fn mount(
        &self,
        source: &str,
        target: &str,
        fstype: &str,
        flags: c_ulong,
        data: Option<&str>,
    ) -> io::Result<()> {
        self.record(
            "mount",
            format!(
                "{fstype} {source} -> {target} (flags=0x{flags:x}, opts={})",
                data.unwrap_or("")
            ),
        );
        if fstype == "ubifs" && self.fail_ubifs {
            return Err(io::Error::from_raw_os_error(libc_ffi::EIO));
        }
        fs::create_dir_all(self.resolve(target))
    }

    fn umount(&self, target: &str, flags: c_int) -> io::Result<()> {
        self.record("umount", format!("{target} (flags=0x{flags:x})"));
        Ok(())
    }

    fn pivot_root(&self, new_root: &str, put_old: &str) -> io::Result<()> {
        self.record("pivot_root", format!("{new_root} -> {put_old}"));
        Ok(())
    }

    fn sethostname(&self, name: &str) -> io::Result<()> {
        self.record("sethostname", name.to_string());
        self.write_file("/proc/sys/kernel/hostname", &format!("{name}\n"))
    }

    fn write_sysctl(&self, key: &str, value: &str) -> io::Result<()> {
        self.record("sysctl", format!("{key}={value}"));
        let rel = key.replace('.', "/");
        self.write_file(&format!("/proc/sys/{rel}"), &format!("{value}\n"))
    }

    fn write_file(&self, abs_path: &str, content: &str) -> io::Result<()> {
        let p = self.resolve(abs_path);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(p, content)
    }

    fn read_file(&self, abs_path: &str) -> io::Result<String> {
        fs::read_to_string(self.resolve(abs_path))
    }

    fn path_exists(&self, abs_path: &str) -> bool {
        self.resolve(abs_path).exists()
    }

    fn swapon(&self, dev_path: &str, flags: c_int) -> io::Result<()> {
        self.record("swapon", format!("{dev_path} (flags=0x{flags:x})"));
        Ok(())
    }

    fn load_module(&self, module_path: &Path, module_name: &str, params: &str) -> io::Result<()> {
        self.record(
            "finit_module",
            format!("{module_name} ({}) params='{params}'", module_path.display()),
        );
        Ok(())
    }

    fn net_link_up(&self, ifname: &str) -> io::Result<()> {
        self.record("net_link_up", ifname.to_string());
        Ok(())
    }

    fn net_create_bridge(&self, brname: &str) -> io::Result<()> {
        self.record("net_create_bridge", brname.to_string());
        Ok(())
    }

    fn net_bridge_add_if(&self, brname: &str, ifname: &str) -> io::Result<()> {
        self.record("net_bridge_add_if", format!("{brname} += {ifname}"));
        Ok(())
    }

    fn net_set_ipv4(&self, ifname: &str, ip: [u8; 4], mask: [u8; 4]) -> io::Result<()> {
        self.record(
            "net_set_ipv4",
            format!(
                "{ifname} {}.{}.{}.{}/{}.{}.{}.{}",
                ip[0], ip[1], ip[2], ip[3], mask[0], mask[1], mask[2], mask[3]
            ),
        );
        Ok(())
    }

    fn run_oneshot(&self, program: &str, args: &[&str]) -> io::Result<i32> {
        self.record("oneshot", format!("{program} {}", args.join(" ")));
        if self.fail_caldata_primary
            && args.len() >= 2
            && args[0] == "zwrt-wifid"
            && args[1] == "caldata-only"
        {
            return Ok(1);
        }
        Ok(0)
    }

    fn is_dir_writable(&self, abs_path: &str) -> bool {
        if self.readonly_etc_dropbear && abs_path == "/etc/dropbear" {
            return false;
        }
        fs::create_dir_all(self.resolve(abs_path)).is_ok()
    }

    fn reboot(&self, cmd: c_int) -> io::Result<()> {
        self.record("reboot", format!("0x{:08x}", cmd as u32));
        Ok(())
    }
}
