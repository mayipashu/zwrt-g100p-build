// SPDX-License-Identifier: GPL-2.0-only
//! Direct musl/glibc C ABI syscall wrappers for aarch64 Linux (zero external crates).

#![allow(non_camel_case_types, dead_code)]

use std::ffi::{CStr, CString};
use std::io;
use std::os::raw::{c_char, c_int, c_long, c_uint, c_ulong, c_void};

pub type pid_t = c_int;
pub type uid_t = c_uint;
pub type gid_t = c_uint;
pub type mode_t = c_uint;
pub type off_t = c_long;
pub type ssize_t = isize;
pub type size_t = usize;
pub type socklen_t = u32;
pub type sa_family_t = u16;
pub type in_port_t = u16;
pub type in_addr_t = u32;
pub type time_t = c_long;
pub type suseconds_t = c_long;

// Linux ioctl encoding (asm-generic/ioctl.h — identical on aarch64 & x86_64)
pub const IOC_NRBITS: u32 = 8;
pub const IOC_TYPEBITS: u32 = 8;
pub const IOC_SIZEBITS: u32 = 14;
pub const IOC_DIRBITS: u32 = 2;

pub const IOC_NRSHIFT: u32 = 0;
pub const IOC_TYPESHIFT: u32 = IOC_NRSHIFT + IOC_NRBITS;
pub const IOC_SIZESHIFT: u32 = IOC_TYPESHIFT + IOC_TYPEBITS;
pub const IOC_DIRSHIFT: u32 = IOC_SIZESHIFT + IOC_SIZEBITS;

pub const IOC_NONE: u32 = 0;
pub const IOC_WRITE: u32 = 1;
pub const IOC_READ: u32 = 2;

#[inline]
pub const fn ioc(dir: u32, ty: u8, nr: u8, size: usize) -> c_ulong {
    (((dir) << IOC_DIRSHIFT)
        | ((ty as u32) << IOC_TYPESHIFT)
        | ((nr as u32) << IOC_NRSHIFT)
        | ((size as u32) << IOC_SIZESHIFT)) as c_ulong
}

#[inline]
pub const fn io_cmd(ty: u8, nr: u8) -> c_ulong {
    ioc(IOC_NONE, ty, nr, 0)
}

#[inline]
pub const fn ior<T>(ty: u8, nr: u8) -> c_ulong {
    ioc(IOC_READ, ty, nr, std::mem::size_of::<T>())
}

#[inline]
pub const fn iow<T>(ty: u8, nr: u8) -> c_ulong {
    ioc(IOC_WRITE, ty, nr, std::mem::size_of::<T>())
}

#[inline]
pub const fn iowr<T>(ty: u8, nr: u8) -> c_ulong {
    ioc(IOC_READ | IOC_WRITE, ty, nr, std::mem::size_of::<T>())
}

// Open flags (aarch64 Linux asm-generic/fcntl.h)
pub const O_RDONLY: c_int = 0;
pub const O_WRONLY: c_int = 1;
pub const O_RDWR: c_int = 2;
pub const O_CREAT: c_int = if cfg!(target_os = "macos") { 0x200 } else { 0o100 };
pub const O_EXCL: c_int = if cfg!(target_os = "macos") { 0x800 } else { 0o200 };
pub const O_TRUNC: c_int = if cfg!(target_os = "macos") { 0x400 } else { 0o1000 };
pub const O_APPEND: c_int = if cfg!(target_os = "macos") { 8 } else { 0o2000 };
pub const O_NONBLOCK: c_int = if cfg!(target_os = "macos") { 4 } else { 0o4000 };
pub const O_CLOEXEC: c_int = if cfg!(target_os = "macos") { 0x0100_0000 } else { 0o2000000 };

// mmap flags
pub const PROT_NONE: c_int = 0;
pub const PROT_READ: c_int = 1;
pub const PROT_WRITE: c_int = 2;
pub const MAP_SHARED: c_int = 0x01;
pub const MAP_PRIVATE: c_int = 0x02;
pub const MAP_FAILED: *mut c_void = !0usize as *mut c_void;

// flock
pub const LOCK_SH: c_int = 1;
pub const LOCK_EX: c_int = 2;
pub const LOCK_NB: c_int = 4;
pub const LOCK_UN: c_int = 8;

// priority
pub const PRIO_PROCESS: c_int = 0;

// clocks
pub const CLOCK_REALTIME: c_int = 0;
pub const CLOCK_MONOTONIC: c_int = if cfg!(target_os = "macos") { 6 } else { 1 };

// signals
pub const SIGHUP: c_int = 1;
pub const SIGINT: c_int = 2;
pub const SIGPIPE: c_int = 13;
pub const SIGTERM: c_int = 15;
pub const SIGUSR1: c_int = 10;
pub const SIGUSR2: c_int = 12;

// sockets
pub const AF_UNIX: c_int = 1;
pub const AF_INET: c_int = 2;
pub const AF_INET6: c_int = 10;
pub const AF_NETLINK: c_int = 16;
pub const AF_PACKET: c_int = 17;

pub const SOCK_STREAM: c_int = 1;
pub const SOCK_DGRAM: c_int = 2;
pub const SOCK_RAW: c_int = 3;
pub const SOCK_NONBLOCK: c_int = 0o4000;
pub const SOCK_CLOEXEC: c_int = 0o2000000;

pub const IPPROTO_ICMP: c_int = 1;
pub const IPPROTO_IGMP: c_int = 2;
pub const IPPROTO_TCP: c_int = 6;
pub const IPPROTO_UDP: c_int = 17;
pub const IPPROTO_IPV6: c_int = 41;
pub const IPPROTO_ICMPV6: c_int = 58;
pub const IPPROTO_RAW: c_int = 255;

pub const SOL_SOCKET: c_int = if cfg!(target_os = "macos") { 0xffff } else { 1 };
pub const SO_REUSEADDR: c_int = 2;
pub const SO_BROADCAST: c_int = 6;
pub const SO_SNDBUF: c_int = 7;
pub const SO_RCVBUF: c_int = 8;
pub const SO_KEEPALIVE: c_int = 9;
pub const SO_REUSEPORT: c_int = 15;
pub const SO_RCVTIMEO: c_int = if cfg!(target_os = "macos") { 0x1006 } else { 20 };
pub const SO_SNDTIMEO: c_int = if cfg!(target_os = "macos") { 0x1005 } else { 21 };
pub const SO_BINDTODEVICE: c_int = 25;

pub const IP_TOS: c_int = 1;
pub const IP_TTL: c_int = 2;
pub const IP_HDRINCL: c_int = 3;
pub const IP_PKTINFO: c_int = 8;
pub const IP_MULTICAST_IF: c_int = 32;
pub const IP_MULTICAST_TTL: c_int = 33;
pub const IP_MULTICAST_LOOP: c_int = 34;
pub const IP_ADD_MEMBERSHIP: c_int = 35;
pub const IP_DROP_MEMBERSHIP: c_int = 36;
pub const IP_ADD_SOURCE_MEMBERSHIP: c_int = 39;
pub const IP_DROP_SOURCE_MEMBERSHIP: c_int = 40;
pub const MRT_INIT: c_int = 200;
pub const MRT_DONE: c_int = 201;
pub const MRT_ADD_VIF: c_int = 202;
pub const MRT_DEL_VIF: c_int = 203;
pub const MRT_ADD_MFC: c_int = 204;
pub const MRT_DEL_MFC: c_int = 205;

pub const IPV6_UNICAST_HOPS: c_int = 16;
pub const IPV6_MULTICAST_IF: c_int = 17;
pub const IPV6_MULTICAST_HOPS: c_int = 18;
pub const IPV6_MULTICAST_LOOP: c_int = 19;
pub const IPV6_ADD_MEMBERSHIP: c_int = 20;
pub const IPV6_DROP_MEMBERSHIP: c_int = 21;
pub const IPV6_V6ONLY: c_int = 26;
pub const IPV6_RECVPKTINFO: c_int = 49;
pub const IPV6_PKTINFO: c_int = 50;
pub const IPV6_RECVHOPLIMIT: c_int = 51;
pub const IPV6_HOPLIMIT: c_int = 52;
pub const IPV6_HOPOPTS: c_int = 54;
pub const MRT6_INIT: c_int = 200;
pub const MRT6_DONE: c_int = 201;
pub const MRT6_ADD_MIF: c_int = 202;
pub const MRT6_DEL_MIF: c_int = 203;
pub const MRT6_ADD_MFC: c_int = 204;
pub const MRT6_DEL_MFC: c_int = 205;

pub const ICMP6_FILTER: c_int = 1;

// epoll
pub const EPOLL_CLOEXEC: c_int = 0o2000000;
pub const EPOLL_CTL_ADD: c_int = 1;
pub const EPOLL_CTL_DEL: c_int = 2;
pub const EPOLL_CTL_MOD: c_int = 3;
pub const EPOLLIN: u32 = 0x001;
pub const EPOLLOUT: u32 = 0x004;
pub const EPOLLERR: u32 = 0x008;
pub const EPOLLHUP: u32 = 0x010;
pub const EPOLLRDHUP: u32 = 0x2000;
pub const EPOLLET: u32 = 1 << 31;

// poll
pub const POLLIN: i16 = 0x0001;
pub const POLLOUT: i16 = 0x0004;
pub const POLLERR: i16 = 0x0008;
pub const POLLHUP: i16 = 0x0010;

// I2C ioctls (linux/i2c-dev.h)
pub const I2C_SLAVE: c_ulong = 0x0703;
pub const I2C_SLAVE_FORCE: c_ulong = 0x0706;
pub const I2C_RDWR: c_ulong = 0x0707;
pub const I2C_M_RD: u16 = 0x0001;

// MTD ioctls (mtd/mtd-abi.h)
pub const MEMGETINFO: c_ulong = ior::<mtd_info_user>(b'M', 1);
pub const MEMERASE: c_ulong = iow::<erase_info_user>(b'M', 2);
pub const MEMGETBADBLOCK: c_ulong = iow::<i64>(b'M', 11);

// errno constants
pub const EINTR: c_int = 4;
pub const EIO: c_int = 5;
pub const EAGAIN: c_int = if cfg!(target_os = "macos") { 35 } else { 11 };
pub const EWOULDBLOCK: c_int = if cfg!(target_os = "macos") { 35 } else { 11 };
pub const ENOMEM: c_int = 12;
pub const EACCES: c_int = 13;
pub const EBUSY: c_int = 16;
pub const EEXIST: c_int = 17;
pub const ENODEV: c_int = 19;
pub const EINVAL: c_int = 22;
pub const ENOENT: c_int = 2;
pub const ESRCH: c_int = 3;
pub const ENOTTY: c_int = 25;
pub const EPIPE: c_int = 32;
pub const EOPNOTSUPP: c_int = 95;
pub const EINPROGRESS: c_int = 115;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct timespec {
    pub tv_sec: time_t,
    pub tv_nsec: c_long,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct timeval {
    pub tv_sec: time_t,
    pub tv_usec: suseconds_t,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct cpu_set_t {
    pub bits: [c_ulong; 16], // 1024 bits (128 bytes) — Linux glibc & musl standard
}

impl cpu_set_t {
    pub fn zero() -> Self {
        Self { bits: [0; 16] }
    }
    pub fn set(&mut self, cpu: usize) {
        let word_bits = std::mem::size_of::<c_ulong>() * 8;
        let idx = cpu / word_bits;
        if idx < self.bits.len() {
            self.bits[idx] |= 1 << (cpu % word_bits);
        }
    }
    pub fn is_set(&self, cpu: usize) -> bool {
        let word_bits = std::mem::size_of::<c_ulong>() * 8;
        let idx = cpu / word_bits;
        if idx < self.bits.len() {
            (self.bits[idx] & (1 << (cpu % word_bits))) != 0
        } else {
            false
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct pollfd {
    pub fd: c_int,
    pub events: i16,
    pub revents: i16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct epoll_event {
    pub events: u32,
    pub pad: u32, // aarch64 has 8-byte alignment for epoll_data (non-packed on aarch64!)
    pub data: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct in_addr {
    pub s_addr: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct sockaddr_in {
    pub sin_family: sa_family_t,
    pub sin_port: in_port_t,
    pub sin_addr: in_addr,
    pub sin_zero: [u8; 8],
}

#[repr(C, align(4))]
#[derive(Clone, Copy, Default)]
pub struct in6_addr {
    pub s6_addr: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct sockaddr_in6 {
    pub sin6_family: sa_family_t,
    pub sin6_port: in_port_t,
    pub sin6_flowinfo: u32,
    pub sin6_addr: in6_addr,
    pub sin6_scope_id: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct sockaddr_un {
    #[cfg(target_os = "macos")]
    pub sun_len: u8,
    #[cfg(target_os = "macos")]
    pub sun_family: u8,
    #[cfg(not(target_os = "macos"))]
    pub sun_family: sa_family_t,
    pub sun_path: [u8; UNIX_PATH_MAX],
}

const UNIX_PATH_MAX: usize = if cfg!(target_os = "macos") { 104 } else { 108 };

impl Default for sockaddr_un {
    fn default() -> Self {
        Self {
            #[cfg(target_os = "macos")]
            sun_len: std::mem::size_of::<Self>() as u8,
            sun_family: AF_UNIX as _,
            sun_path: [0; UNIX_PATH_MAX],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct sockaddr_ll {
    pub sll_family: u16,
    pub sll_protocol: u16,
    pub sll_ifindex: c_int,
    pub sll_hatype: u16,
    pub sll_pkttype: u8,
    pub sll_halen: u8,
    pub sll_addr: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ip_mreqn {
    pub imr_multiaddr: in_addr,
    pub imr_address: in_addr,
    pub imr_ifindex: c_int,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ipv6_mreq {
    pub ipv6mr_multiaddr: in6_addr,
    pub ipv6mr_interface: c_uint,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct iovec {
    pub iov_base: *mut c_void,
    pub iov_len: size_t,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct msghdr {
    pub msg_name: *mut c_void,
    pub msg_namelen: socklen_t,
    pub msg_iov: *mut iovec,
    pub msg_iovlen: size_t,
    pub msg_control: *mut c_void,
    pub msg_controllen: size_t,
    pub msg_flags: c_int,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct cmsghdr {
    pub cmsg_len: size_t,
    pub cmsg_level: c_int,
    pub cmsg_type: c_int,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct i2c_msg {
    pub addr: u16,
    pub flags: u16,
    pub len: u16,
    pub buf: *mut u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct i2c_rdwr_ioctl_data {
    pub msgs: *mut i2c_msg,
    pub nmsgs: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct mtd_info_user {
    pub mtd_type: u8,
    pub flags: u32,
    pub size: u32,
    pub erasesize: u32,
    pub writesize: u32,
    pub oobsize: u32,
    pub padding: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct erase_info_user {
    pub start: u32,
    pub length: u32,
}

extern "C" {
    pub fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
    pub fn close(fd: c_int) -> c_int;
    pub fn read(fd: c_int, buf: *mut c_void, count: size_t) -> ssize_t;
    pub fn write(fd: c_int, buf: *const c_void, count: size_t) -> ssize_t;
    pub fn pread(fd: c_int, buf: *mut c_void, count: size_t, offset: off_t) -> ssize_t;
    pub fn pwrite(fd: c_int, buf: *const c_void, count: size_t, offset: off_t) -> ssize_t;
    pub fn lseek(fd: c_int, offset: off_t, whence: c_int) -> off_t;
    pub fn ftruncate(fd: c_int, length: off_t) -> c_int;
    pub fn fsync(fd: c_int) -> c_int;
    pub fn flock(fd: c_int, operation: c_int) -> c_int;
    pub fn ioctl(fd: c_int, request: c_ulong, ...) -> c_int;
    pub fn mmap(
        addr: *mut c_void,
        length: size_t,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        offset: off_t,
    ) -> *mut c_void;
    pub fn munmap(addr: *mut c_void, length: size_t) -> c_int;
    pub fn sched_setaffinity(pid: pid_t, cpusetsize: size_t, mask: *const cpu_set_t) -> c_int;
    pub fn sched_getaffinity(pid: pid_t, cpusetsize: size_t, mask: *mut cpu_set_t) -> c_int;
    pub fn setpriority(which: c_int, who: uid_t, prio: c_int) -> c_int;
    pub fn getpriority(which: c_int, who: uid_t) -> c_int;
    pub fn clock_gettime(clk_id: c_int, tp: *mut timespec) -> c_int;
    pub fn nanosleep(req: *const timespec, rem: *mut timespec) -> c_int;
    pub fn getpid() -> pid_t;
    pub fn kill(pid: pid_t, sig: c_int) -> c_int;
    pub fn umask(mask: mode_t) -> mode_t;
    pub fn sync();
    pub fn socket(domain: c_int, ty: c_int, protocol: c_int) -> c_int;
    pub fn bind(fd: c_int, addr: *const c_void, len: socklen_t) -> c_int;
    pub fn listen(fd: c_int, backlog: c_int) -> c_int;
    pub fn accept(fd: c_int, addr: *mut c_void, len: *mut socklen_t) -> c_int;
    pub fn connect(fd: c_int, addr: *const c_void, len: socklen_t) -> c_int;
    pub fn setsockopt(
        fd: c_int,
        level: c_int,
        optname: c_int,
        optval: *const c_void,
        optlen: socklen_t,
    ) -> c_int;
    pub fn getsockopt(
        fd: c_int,
        level: c_int,
        optname: c_int,
        optval: *mut c_void,
        optlen: *mut socklen_t,
    ) -> c_int;
    pub fn sendto(
        fd: c_int,
        buf: *const c_void,
        len: size_t,
        flags: c_int,
        dest_addr: *const c_void,
        addrlen: socklen_t,
    ) -> ssize_t;
    pub fn recvfrom(
        fd: c_int,
        buf: *mut c_void,
        len: size_t,
        flags: c_int,
        src_addr: *mut c_void,
        addrlen: *mut socklen_t,
    ) -> ssize_t;
    pub fn sendmsg(fd: c_int, msg: *const msghdr, flags: c_int) -> ssize_t;
    pub fn recvmsg(fd: c_int, msg: *mut msghdr, flags: c_int) -> ssize_t;
    pub fn poll(fds: *mut pollfd, nfds: c_ulong, timeout: c_int) -> c_int;
    pub fn epoll_create1(flags: c_int) -> c_int;
    pub fn epoll_ctl(epfd: c_int, op: c_int, fd: c_int, event: *mut epoll_event) -> c_int;
    pub fn epoll_wait(
        epfd: c_int,
        events: *mut epoll_event,
        maxevents: c_int,
        timeout: c_int,
    ) -> c_int;
    pub fn if_nametoindex(ifname: *const c_char) -> c_uint;
    pub fn if_indextoname(ifindex: c_uint, ifname: *mut c_char) -> *mut c_char;
    pub fn signal(sig: c_int, handler: usize) -> usize;
    pub fn fcntl(fd: c_int, cmd: c_int, ...) -> c_int;
    pub fn chmod(path: *const c_char, mode: mode_t) -> c_int;
}

pub const F_GETFL: c_int = 3;
pub const F_SETFL: c_int = 4;
pub const SIG_IGN: usize = 1;

pub fn open_path(path: &str, flags: c_int, mode: mode_t) -> io::Result<c_int> {
    let c = CString::new(path).map_err(|_| io::Error::from_raw_os_error(EINVAL))?;
    let fd = unsafe { open(c.as_ptr(), flags, mode) };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(fd)
    }
}

pub fn ioctl_ptr<T>(fd: c_int, req: c_ulong, val: &mut T) -> io::Result<c_int> {
    let rc = unsafe { ioctl(fd, req, val as *mut T as *mut c_void) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

pub fn ioctl_val(fd: c_int, req: c_ulong, val: c_ulong) -> io::Result<c_int> {
    let rc = unsafe { ioctl(fd, req, val) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(rc)
    }
}

pub fn monotonic_ms() -> u64 {
    let mut ts = timespec::default();
    unsafe { clock_gettime(CLOCK_MONOTONIC, &mut ts) };
    (ts.tv_sec as u64)
        .saturating_mul(1000)
        .saturating_add((ts.tv_nsec as u64) / 1_000_000)
}

pub fn monotonic_ns() -> u64 {
    let mut ts = timespec::default();
    unsafe { clock_gettime(CLOCK_MONOTONIC, &mut ts) };
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64)
}

pub fn realtime_sec() -> u64 {
    let mut ts = timespec::default();
    unsafe { clock_gettime(CLOCK_REALTIME, &mut ts) };
    ts.tv_sec.max(0) as u64
}

pub fn ifname_to_index(name: &str) -> u32 {
    match CString::new(name) {
        Ok(c) => unsafe { if_nametoindex(c.as_ptr()) },
        Err(_) => 0,
    }
}

pub fn cstr_from_buf(buf: &[u8]) -> &str {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    std::str::from_utf8(&buf[..end]).unwrap_or("")
}

pub fn copy_str_to_buf(dst: &mut [u8], src: &str) {
    dst.fill(0);
    if dst.is_empty() {
        return;
    }
    let bytes = src.as_bytes();
    let n = bytes.len().min(dst.len() - 1);
    dst[..n].copy_from_slice(&bytes[..n]);
}

pub fn cstr_ptr_to_string(ptr: *const c_char) -> String {
    if ptr.is_null() {
        return String::new();
    }
    unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned()
}

pub struct OwnedFd(pub c_int);

impl OwnedFd {
    pub fn open(path: &str, flags: c_int, mode: mode_t) -> io::Result<Self> {
        open_path(path, flags, mode).map(Self)
    }
    pub fn raw(&self) -> c_int {
        self.0
    }
}

impl Drop for OwnedFd {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                close(self.0);
            }
        }
    }
}
