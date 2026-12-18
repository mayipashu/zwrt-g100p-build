// SPDX-License-Identifier: GPL-2.0-only
//! Direct Linux `epoll`, `timerfd`, `signalfd`, `eventfd`, and non-blocking TCP/Unix
//! socket FFI wrappers for single-threaded zero-Tokio event loops (RSS <= 3.5 MiB).

#![allow(dead_code)]

use std::ffi::CString;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::os::raw::{c_int, c_long, c_uint, c_ulong, c_void};
use std::path::Path;
use zte_sys::libc_ffi::{
    self, epoll_event, sockaddr_in, sockaddr_un, socklen_t, timespec, AF_INET, AF_UNIX,
    CLOCK_MONOTONIC, EINTR, EPOLL_CLOEXEC, EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD,
    IPPROTO_TCP, O_CLOEXEC, O_NONBLOCK, SIGINT, SIGPIPE, SIGTERM, SIG_IGN, SOCK_CLOEXEC,
    SOCK_NONBLOCK, SOCK_STREAM, SOL_SOCKET, SO_REUSEADDR,
};

pub const TFD_NONBLOCK: c_int = O_NONBLOCK;
pub const TFD_CLOEXEC: c_int = O_CLOEXEC;
pub const SFD_NONBLOCK: c_int = O_NONBLOCK;
pub const SFD_CLOEXEC: c_int = O_CLOEXEC;
pub const EFD_NONBLOCK: c_int = O_NONBLOCK;
pub const EFD_CLOEXEC: c_int = O_CLOEXEC;
pub const SIG_BLOCK: c_int = 0;
pub const SIG_UNBLOCK: c_int = 1;
pub const MSG_DONTWAIT: c_int = 0x40;
pub const MSG_NOSIGNAL: c_int = 0x4000;
pub const TCP_NODELAY: c_int = 1;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct sigset_t {
    pub bits: [c_ulong; 16], // 128 bytes on 64-bit Linux (both glibc & musl)
}

impl Default for sigset_t {
    fn default() -> Self {
        Self { bits: [0; 16] }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct itimerspec {
    pub it_interval: timespec,
    pub it_value: timespec,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct signalfd_siginfo {
    pub ssi_signo: u32,
    pub ssi_errno: i32,
    pub ssi_code: i32,
    pub ssi_pid: u32,
    pub ssi_uid: u32,
    pub ssi_fd: i32,
    pub ssi_tid: u32,
    pub ssi_band: u32,
    pub ssi_overrun: u32,
    pub ssi_trapno: u32,
    pub ssi_status: i32,
    pub ssi_int: i32,
    pub ssi_ptr: u64,
    pub ssi_utime: u64,
    pub ssi_stime: u64,
    pub ssi_addr: u64,
    pub ssi_addr_lsb: u16,
    pub _pad2: u16,
    pub ssi_syscall: i32,
    pub ssi_call_addr: u64,
    pub ssi_arch: u32,
    pub _pad: [u8; 28],
}

impl Default for signalfd_siginfo {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[cfg(target_os = "linux")]
extern "C" {
    fn timerfd_create(clockid: c_int, flags: c_int) -> c_int;
    fn timerfd_settime(
        fd: c_int,
        flags: c_int,
        new_value: *const itimerspec,
        old_value: *mut itimerspec,
    ) -> c_int;
    fn signalfd(fd: c_int, mask: *const sigset_t, flags: c_int) -> c_int;
    fn sigemptyset(set: *mut sigset_t) -> c_int;
    fn sigaddset(set: *mut sigset_t, signum: c_int) -> c_int;
    fn sigprocmask(how: c_int, set: *const sigset_t, oldset: *mut sigset_t) -> c_int;
    fn eventfd(initval: c_uint, flags: c_int) -> c_int;
    fn accept4(
        sockfd: c_int,
        addr: *mut c_void,
        addrlen: *mut socklen_t,
        flags: c_int,
    ) -> c_int;
    fn getsockname(sockfd: c_int, addr: *mut c_void, addrlen: *mut socklen_t) -> c_int;
    fn send(sockfd: c_int, buf: *const c_void, len: usize, flags: c_int) -> isize;
    fn recv(sockfd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
}

pub fn ignore_sigpipe() {
    unsafe {
        libc_ffi::signal(SIGPIPE, SIG_IGN);
    }
}

/// Safe RAII wrapper over Linux `epoll_create1`.
pub struct Epoll {
    fd: c_int,
}

impl Epoll {
    #[cfg(target_os = "linux")]
    pub fn new() -> io::Result<Self> {
        let fd = unsafe { libc_ffi::epoll_create1(EPOLL_CLOEXEC) };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self { fd })
        }
    }

    pub fn raw_fd(&self) -> c_int {
        self.fd
    }

    pub fn add(&self, fd: c_int, events: u32, token: u64) -> io::Result<()> {
        let mut ev = epoll_event {
            events,
            pad: 0,
            data: token,
        };
        let rc = unsafe { libc_ffi::epoll_ctl(self.fd, EPOLL_CTL_ADD, fd, &mut ev) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub fn modify(&self, fd: c_int, events: u32, token: u64) -> io::Result<()> {
        let mut ev = epoll_event {
            events,
            pad: 0,
            data: token,
        };
        let rc = unsafe { libc_ffi::epoll_ctl(self.fd, EPOLL_CTL_MOD, fd, &mut ev) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub fn del(&self, fd: c_int) {
        unsafe {
            libc_ffi::epoll_ctl(self.fd, EPOLL_CTL_DEL, fd, std::ptr::null_mut());
        }
    }

    pub fn wait(&self, buf: &mut [epoll_event], timeout_ms: c_int) -> io::Result<usize> {
        loop {
            let rc = unsafe {
                libc_ffi::epoll_wait(self.fd, buf.as_mut_ptr(), buf.len() as c_int, timeout_ms)
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(EINTR) {
                    continue;
                }
                return Err(err);
            }
            return Ok(rc as usize);
        }
    }
}

impl Drop for Epoll {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe { libc_ffi::close(self.fd) };
            self.fd = -1;
        }
    }
}

/// Safe RAII wrapper over Linux `timerfd` (`CLOCK_MONOTONIC`).
pub struct TimerFd {
    fd: c_int,
    armed: bool,
}

impl TimerFd {
    #[cfg(target_os = "linux")]
    pub fn new() -> io::Result<Self> {
        let fd = unsafe { timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC) };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self { fd, armed: false })
        }
    }

    pub fn raw_fd(&self) -> c_int {
        self.fd
    }

    pub fn is_armed(&self) -> bool {
        self.armed
    }

    #[cfg(target_os = "linux")]
    pub fn set_periodic_ms(&mut self, interval_ms: u64) -> io::Result<()> {
        let ms = interval_ms.max(10);
        let ts = timespec {
            tv_sec: (ms / 1000) as c_long,
            tv_nsec: ((ms % 1000) * 1_000_000) as c_long,
        };
        let spec = itimerspec {
            it_interval: ts,
            it_value: ts,
        };
        let rc = unsafe { timerfd_settime(self.fd, 0, &spec, std::ptr::null_mut()) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            self.armed = true;
            Ok(())
        }
    }

    #[cfg(target_os = "linux")]
    pub fn set_oneshot_ms(&mut self, delay_ms: u64) -> io::Result<()> {
        let ms = delay_ms.max(1);
        let ts = timespec {
            tv_sec: (ms / 1000) as c_long,
            tv_nsec: ((ms % 1000) * 1_000_000) as c_long,
        };
        let spec = itimerspec {
            it_interval: timespec::default(),
            it_value: ts,
        };
        let rc = unsafe { timerfd_settime(self.fd, 0, &spec, std::ptr::null_mut()) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            self.armed = true;
            Ok(())
        }
    }

    /// Completely disarm the timer so the kernel wakes up 0 times (0% idle CPU!).
    #[cfg(target_os = "linux")]
    pub fn disarm(&mut self) -> io::Result<()> {
        let spec = itimerspec::default();
        let rc = unsafe { timerfd_settime(self.fd, 0, &spec, std::ptr::null_mut()) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            self.armed = false;
            Ok(())
        }
    }

    pub fn drain(&self) -> u64 {
        let mut expirations: u64 = 0;
        let rc = unsafe {
            libc_ffi::read(
                self.fd,
                &mut expirations as *mut u64 as *mut c_void,
                std::mem::size_of::<u64>(),
            )
        };
        if rc == 8 {
            expirations
        } else {
            0
        }
    }
}

impl Drop for TimerFd {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe { libc_ffi::close(self.fd) };
            self.fd = -1;
        }
    }
}

/// Safe RAII wrapper over Linux `signalfd` capturing `SIGINT`/`SIGTERM`/`SIGHUP`.
pub struct SignalFd {
    fd: c_int,
    mask: sigset_t,
}

impl SignalFd {
    #[cfg(target_os = "linux")]
    pub fn new(signals: &[c_int]) -> io::Result<Self> {
        let mut mask = sigset_t::default();
        unsafe {
            sigemptyset(&mut mask);
            for &sig in signals {
                sigaddset(&mut mask, sig);
            }
            if sigprocmask(SIG_BLOCK, &mask, std::ptr::null_mut()) < 0 {
                return Err(io::Error::last_os_error());
            }
        }
        let fd = unsafe { signalfd(-1, &mask, SFD_NONBLOCK | SFD_CLOEXEC) };
        if fd < 0 {
            let err = io::Error::last_os_error();
            unsafe {
                sigprocmask(SIG_UNBLOCK, &mask, std::ptr::null_mut());
            }
            return Err(err);
        }
        Ok(Self { fd, mask })
    }

    #[cfg(target_os = "linux")]
    pub fn default_daemon() -> io::Result<Self> {
        Self::new(&[SIGINT, SIGTERM, libc_ffi::SIGHUP])
    }

    pub fn raw_fd(&self) -> c_int {
        self.fd
    }

    pub fn drain_signals(&self) -> Vec<c_int> {
        let mut out = Vec::new();
        loop {
            let mut info = signalfd_siginfo::default();
            let rc = unsafe {
                libc_ffi::read(
                    self.fd,
                    &mut info as *mut signalfd_siginfo as *mut c_void,
                    std::mem::size_of::<signalfd_siginfo>(),
                )
            };
            if rc as usize == std::mem::size_of::<signalfd_siginfo>() {
                out.push(info.ssi_signo as c_int);
            } else {
                break;
            }
        }
        out
    }
}

impl Drop for SignalFd {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                libc_ffi::close(self.fd);
                #[cfg(target_os = "linux")]
                sigprocmask(SIG_UNBLOCK, &self.mask, std::ptr::null_mut());
            }
            self.fd = -1;
        }
    }
}

/// Safe RAII `eventfd` for instant cross-thread wakeup / shutdown.
pub struct EventFd {
    fd: c_int,
}

impl EventFd {
    #[cfg(target_os = "linux")]
    pub fn new() -> io::Result<Self> {
        let fd = unsafe { eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC) };
        if fd < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self { fd })
        }
    }

    pub fn raw_fd(&self) -> c_int {
        self.fd
    }

    pub fn notify(&self) {
        let val: u64 = 1;
        unsafe {
            let _ = libc_ffi::write(
                self.fd,
                &val as *const u64 as *const c_void,
                std::mem::size_of::<u64>(),
            );
        }
    }

    pub fn drain(&self) {
        let mut val: u64 = 0;
        unsafe {
            let _ = libc_ffi::read(
                self.fd,
                &mut val as *mut u64 as *mut c_void,
                std::mem::size_of::<u64>(),
            );
        }
    }
}

impl Drop for EventFd {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe { libc_ffi::close(self.fd) };
            self.fd = -1;
        }
    }
}

/// Non-blocking IPv4 TCP listener for embedded HTTP/1.1 + SSE server.
pub struct TcpListenerFd {
    fd: c_int,
    local_addr: SocketAddr,
}

impl TcpListenerFd {
    #[cfg(target_os = "linux")]
    pub fn bind(bind_str: &str) -> io::Result<Self> {
        let parsed: SocketAddrV4 = bind_str.parse().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid IPv4 bind address '{bind_str}' (expected e.g. 0.0.0.0:80 or 127.0.0.1:0)"),
            )
        })?;
        let fd = unsafe {
            libc_ffi::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let one: c_int = 1;
        unsafe {
            libc_ffi::setsockopt(
                fd,
                SOL_SOCKET,
                SO_REUSEADDR,
                &one as *const c_int as *const c_void,
                std::mem::size_of::<c_int>() as socklen_t,
            );
        }

        let octets = parsed.ip().octets();
        let sa = sockaddr_in {
            sin_family: AF_INET as u16,
            sin_port: parsed.port().to_be(),
            sin_addr: libc_ffi::in_addr {
                s_addr: u32::from_ne_bytes(octets),
            },
            sin_zero: [0; 8],
        };
        if unsafe {
            libc_ffi::bind(
                fd,
                &sa as *const sockaddr_in as *const c_void,
                std::mem::size_of::<sockaddr_in>() as socklen_t,
            )
        } < 0
        {
            let err = io::Error::last_os_error();
            unsafe { libc_ffi::close(fd) };
            return Err(err);
        }
        if unsafe { libc_ffi::listen(fd, 64) } < 0 {
            let err = io::Error::last_os_error();
            unsafe { libc_ffi::close(fd) };
            return Err(err);
        }

        let mut bound = sockaddr_in::default();
        let mut blen = std::mem::size_of::<sockaddr_in>() as socklen_t;
        let local_addr = if unsafe {
            getsockname(
                fd,
                &mut bound as *mut sockaddr_in as *mut c_void,
                &mut blen,
            )
        } == 0
        {
            let ip = Ipv4Addr::from(bound.sin_addr.s_addr.to_ne_bytes());
            SocketAddr::V4(SocketAddrV4::new(ip, u16::from_be(bound.sin_port)))
        } else {
            SocketAddr::V4(parsed)
        };

        Ok(Self { fd, local_addr })
    }

    pub fn raw_fd(&self) -> c_int {
        self.fd
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    #[cfg(target_os = "linux")]
    pub fn accept_nonblock(&self) -> io::Result<Option<(c_int, SocketAddr)>> {
        let mut sa = sockaddr_in::default();
        let mut len = std::mem::size_of::<sockaddr_in>() as socklen_t;
        let cfd = unsafe {
            accept4(
                self.fd,
                &mut sa as *mut sockaddr_in as *mut c_void,
                &mut len,
                SOCK_NONBLOCK | SOCK_CLOEXEC,
            )
        };
        if cfd < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(err);
        }
        let one: c_int = 1;
        unsafe {
            libc_ffi::setsockopt(
                cfd,
                IPPROTO_TCP,
                TCP_NODELAY,
                &one as *const c_int as *const c_void,
                std::mem::size_of::<c_int>() as socklen_t,
            );
        }
        let ip = Ipv4Addr::from(sa.sin_addr.s_addr.to_ne_bytes());
        let peer = SocketAddr::V4(SocketAddrV4::new(ip, u16::from_be(sa.sin_port)));
        Ok(Some((cfd, peer)))
    }
}

impl Drop for TcpListenerFd {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe { libc_ffi::close(self.fd) };
            self.fd = -1;
        }
    }
}

/// Non-blocking AF_UNIX stream listener for `<0.3ms` CLI IPC (`/run/zwrt/agentd.sock`).
pub struct UnixListenerFd {
    fd: c_int,
    path: String,
}

impl UnixListenerFd {
    #[cfg(target_os = "linux")]
    pub fn bind(path: &str) -> io::Result<Self> {
        let p = Path::new(path);
        if let Some(parent) = p.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::remove_file(p);

        let bytes = path.as_bytes();
        let mut sa = sockaddr_un::default();
        if bytes.len() >= sa.sun_path.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unix socket path exceeds 107 bytes",
            ));
        }
        sa.sun_path[..bytes.len()].copy_from_slice(bytes);

        let fd = unsafe {
            libc_ffi::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let addr_len = (std::mem::offset_of!(sockaddr_un, sun_path) + bytes.len() + 1) as socklen_t;
        if unsafe { libc_ffi::bind(fd, &sa as *const sockaddr_un as *const c_void, addr_len) } < 0 {
            let err = io::Error::last_os_error();
            unsafe { libc_ffi::close(fd) };
            return Err(err);
        }
        if let Ok(cpath) = CString::new(path) {
            unsafe {
                libc_ffi::chmod(cpath.as_ptr(), 0o660);
            }
        }
        if unsafe { libc_ffi::listen(fd, 32) } < 0 {
            let err = io::Error::last_os_error();
            unsafe { libc_ffi::close(fd) };
            let _ = std::fs::remove_file(p);
            return Err(err);
        }

        Ok(Self {
            fd,
            path: path.to_string(),
        })
    }

    pub fn raw_fd(&self) -> c_int {
        self.fd
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    #[cfg(target_os = "linux")]
    pub fn accept_nonblock(&self) -> io::Result<Option<c_int>> {
        let cfd = unsafe {
            accept4(
                self.fd,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                SOCK_NONBLOCK | SOCK_CLOEXEC,
            )
        };
        if cfd < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(err);
        }
        Ok(Some(cfd))
    }
}

impl Drop for UnixListenerFd {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe { libc_ffi::close(self.fd) };
            self.fd = -1;
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(target_os = "linux")]
pub fn send_nonblock(fd: c_int, data: &[u8]) -> io::Result<usize> {
    if data.is_empty() {
        return Ok(0);
    }
    let rc = unsafe {
        send(
            fd,
            data.as_ptr() as *const c_void,
            data.len(),
            MSG_DONTWAIT | MSG_NOSIGNAL,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc as usize)
    }
}

#[cfg(target_os = "linux")]
pub fn recv_nonblock(fd: c_int, buf: &mut [u8]) -> io::Result<usize> {
    let rc = unsafe { recv(fd, buf.as_mut_ptr() as *mut c_void, buf.len(), MSG_DONTWAIT) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc as usize)
    }
}

pub fn close_fd(fd: c_int) {
    if fd >= 0 {
        unsafe { libc_ffi::close(fd) };
    }
}
