// SPDX-License-Identifier: GPL-2.0-only
//! Linux aarch64/x86_64 multicast routing (MRT/MRT6), socket, timerfd,
//! recvmmsg, ifaddrs, and syslog FFI definitions and safe helpers.
//!
//! All struct layouts and constants are verified against both aarch64-linux-gnu
//! and aarch64-openwrt-linux-musl headers.

#![allow(non_camel_case_types, dead_code)]

use std::ffi::CString;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::raw::{c_char, c_int, c_uint, c_ulong, c_void};
use zte_sys::libc_ffi::{
    self, cmsghdr, in6_addr, in_addr, msghdr, sockaddr_in, sockaddr_in6, socklen_t, timespec,
    AF_INET, AF_INET6, SOCK_CLOEXEC, SOCK_DGRAM,
};

pub const IPPROTO_IP: c_int = 0;

pub const IFNAMSIZ: usize = 16;
pub const MAXVIFS: usize = 32;
pub const MAXMIFS: usize = 32;

// IPv4 multicast routing (<linux/mroute.h>)
pub const VIFF_USE_IFINDEX: u8 = 0x8;
pub const IGMPMSG_NOCACHE: u8 = 1;
pub const SIOCGETSGCNT: c_ulong = 0x89e1;
pub const SIOCGIFADDR: c_ulong = 0x8915;

// IPv6 multicast routing (<linux/mroute6.h>)
pub const MRT6MSG_NOCACHE: u8 = 1;

// Multicast socket options
pub const IP_OPTIONS: c_int = 4;
pub const IP_MULTICAST_ALL: c_int = 49;
pub const MCAST_JOIN_GROUP: c_int = 42;
pub const MCAST_LEAVE_GROUP: c_int = 45;

// Socket / TCP options & flags
pub const SO_ERROR: c_int = 4;
pub const TCP_NODELAY: c_int = 1;
pub const TCP_NOTSENT_LOWAT: c_int = 25;
pub const MSG_DONTWAIT: c_int = 0x40;
pub const MSG_NOSIGNAL: c_int = 0x4000;
pub const MSG_MORE: c_int = 0x8000;
pub const EADDRINUSE: c_int = 98;

// timerfd
pub const TFD_NONBLOCK: c_int = 0o4000;
pub const TFD_CLOEXEC: c_int = 0o2000000;

// ICMPv6 MLD types
pub const MLD_LISTENER_QUERY: u8 = 130;
pub const MLD_LISTENER_REPORT: u8 = 131;
pub const MLD_LISTENER_REDUCTION: u8 = 132;
pub const MLD2_LISTENER_REPORT: u8 = 143;

// syslog
pub const LOG_PID: c_int = 0x01;
pub const LOG_DAEMON: c_int = 3 << 3;
pub const LOG_ERR: c_int = 3;
pub const LOG_WARNING: c_int = 4;
pub const LOG_NOTICE: c_int = 5;
pub const LOG_INFO: c_int = 6;

pub type vifi_t = u16;
pub type mifi_t = u16;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct vifctl {
    pub vifc_vifi: vifi_t,
    pub vifc_flags: u8,
    pub vifc_threshold: u8,
    pub vifc_rate_limit: u32,
    pub vifc_lcl_ifindex: c_int,
    pub vifc_rmt_addr: in_addr,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mfcctl {
    pub mfcc_origin: in_addr,
    pub mfcc_mcastgrp: in_addr,
    pub mfcc_parent: vifi_t,
    pub mfcc_ttls: [u8; MAXVIFS],
    pub mfcc_pkt_cnt: u32,
    pub mfcc_byte_cnt: u32,
    pub mfcc_wrong_if: u32,
    pub mfcc_expire: c_int,
}

impl Default for mfcctl {
    fn default() -> Self {
        Self {
            mfcc_origin: in_addr::default(),
            mfcc_mcastgrp: in_addr::default(),
            mfcc_parent: 0,
            mfcc_ttls: [0u8; MAXVIFS],
            mfcc_pkt_cnt: 0,
            mfcc_byte_cnt: 0,
            mfcc_wrong_if: 0,
            mfcc_expire: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct sioc_sg_req {
    pub src: in_addr,
    pub grp: in_addr,
    pub pktcnt: c_ulong,
    pub bytecnt: c_ulong,
    pub wrong_if: c_ulong,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct mif6ctl {
    pub mif6c_mifi: mifi_t,
    pub mif6c_flags: u8,
    pub vifc_threshold: u8,
    pub mif6c_pifi: u16,
    pub vifc_rate_limit: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct if_set {
    pub ifs_bits: [u32; 8],
}

impl if_set {
    #[inline]
    pub fn set(&mut self, mifi: mifi_t) {
        let idx = (mifi as usize) / 32;
        let bit = (mifi as usize) % 32;
        if idx < self.ifs_bits.len() {
            self.ifs_bits[idx] |= 1u32 << bit;
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct mf6cctl {
    pub mf6cc_origin: sockaddr_in6,
    pub mf6cc_mcastgrp: sockaddr_in6,
    pub mf6cc_parent: mifi_t,
    pub mf6cc_ifset: if_set,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct sockaddr_storage {
    pub ss_family: u16,
    pub __pad0: [u8; 6],
    pub __storage: [u64; 15],
}

impl Default for sockaddr_storage {
    fn default() -> Self {
        Self {
            ss_family: 0,
            __pad0: [0; 6],
            __storage: [0; 15],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct group_req {
    pub gr_interface: u32,
    pub gr_group: sockaddr_storage,
}

impl group_req {
    pub fn for_ipv4(ifindex: u32, group: Ipv4Addr) -> Self {
        let mut gr = Self {
            gr_interface: ifindex,
            gr_group: sockaddr_storage::default(),
        };
        let sin = sockaddr_in {
            sin_family: AF_INET as u16,
            sin_port: 0,
            sin_addr: ipv4_to_in_addr(group),
            sin_zero: [0; 8],
        };
        unsafe {
            std::ptr::write(
                (&mut gr.gr_group as *mut sockaddr_storage).cast::<sockaddr_in>(),
                sin,
            );
        }
        gr
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct in_pktinfo {
    pub ipi_ifindex: c_int,
    pub ipi_spec_dst: in_addr,
    pub ipi_addr: in_addr,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct in6_pktinfo {
    pub ipi6_addr: in6_addr,
    pub ipi6_ifindex: c_uint,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct ifreq {
    pub ifr_name: [u8; IFNAMSIZ],
    pub ifr_addr: sockaddr_in,
    pub _pad: [u8; 8],
}

impl Default for ifreq {
    fn default() -> Self {
        Self {
            ifr_name: [0; IFNAMSIZ],
            ifr_addr: sockaddr_in::default(),
            _pad: [0; 8],
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct mmsghdr {
    pub msg_hdr: msghdr,
    pub msg_len: c_uint,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct itimerspec {
    pub it_interval: timespec,
    pub it_value: timespec,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct sockaddr_hdr {
    pub sa_family: u16,
    pub sa_data: [u8; 14],
}

#[repr(C)]
pub struct ifaddrs {
    pub ifa_next: *mut ifaddrs,
    pub ifa_name: *mut c_char,
    pub ifa_flags: c_uint,
    pub ifa_addr: *mut sockaddr_hdr,
    pub ifa_netmask: *mut sockaddr_hdr,
    pub ifa_ifu: *mut sockaddr_hdr,
    pub ifa_data: *mut c_void,
}

extern "C" {
    pub fn timerfd_create(clockid: c_int, flags: c_int) -> c_int;
    pub fn timerfd_settime(
        fd: c_int,
        flags: c_int,
        new_value: *const itimerspec,
        old_value: *mut itimerspec,
    ) -> c_int;
    pub fn recvmmsg(
        sockfd: c_int,
        msgvec: *mut mmsghdr,
        vlen: c_uint,
        flags: c_int,
        timeout: *mut timespec,
    ) -> c_int;
    pub fn accept4(
        sockfd: c_int,
        addr: *mut c_void,
        addrlen: *mut socklen_t,
        flags: c_int,
    ) -> c_int;
    pub fn send(sockfd: c_int, buf: *const c_void, len: usize, flags: c_int) -> isize;
    pub fn recv(sockfd: c_int, buf: *mut c_void, len: usize, flags: c_int) -> isize;
    pub fn getifaddrs(ifap: *mut *mut ifaddrs) -> c_int;
    pub fn freeifaddrs(ifa: *mut ifaddrs);
    pub fn openlog(ident: *const c_char, option: c_int, facility: c_int);
    pub fn syslog(priority: c_int, fmt: *const c_char, ...);
    pub fn closelog();
}

#[inline]
pub const fn cmsg_align(len: usize) -> usize {
    let align = std::mem::size_of::<usize>();
    (len + align - 1) & !(align - 1)
}

#[inline]
pub const fn cmsg_len(len: usize) -> usize {
    cmsg_align(std::mem::size_of::<cmsghdr>()) + len
}

#[inline]
pub const fn cmsg_space(len: usize) -> usize {
    cmsg_align(std::mem::size_of::<cmsghdr>()) + cmsg_align(len)
}

#[inline]
pub fn ipv4_to_in_addr(ip: Ipv4Addr) -> in_addr {
    in_addr {
        s_addr: u32::from_ne_bytes(ip.octets()),
    }
}

#[inline]
pub fn in_addr_to_ipv4(a: in_addr) -> Ipv4Addr {
    Ipv4Addr::from(a.s_addr.to_ne_bytes())
}

#[inline]
pub fn ipv6_to_in6_addr(ip: Ipv6Addr) -> in6_addr {
    in6_addr {
        s6_addr: ip.octets(),
    }
}

#[inline]
pub fn in6_addr_to_ipv6(a: in6_addr) -> Ipv6Addr {
    Ipv6Addr::from(a.s6_addr)
}

#[inline]
pub fn last_errno() -> c_int {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

pub fn syslog_open(ident: &str) {
    if let Ok(c) = CString::new(ident) {
        // Note: openlog keeps pointer to ident string until closelog(), so leak a
        // tiny static-lifetime ident only for known daemon names or pass static CStr.
        // We match known static names to avoid leaking memory across repeated calls.
        let ptr = match ident {
            "zte-iptv-omcproxy" => b"zte-iptv-omcproxy\0".as_ptr().cast::<c_char>(),
            "zte-iptv-msd" => b"zte-iptv-msd\0".as_ptr().cast::<c_char>(),
            "zte-iptv" => b"zte-iptv\0".as_ptr().cast::<c_char>(),
            _ => {
                let _ = c;
                b"zte-iptv\0".as_ptr().cast::<c_char>()
            }
        };
        unsafe { openlog(ptr, LOG_PID, LOG_DAEMON) };
    }
}

pub fn syslog_msg(priority: c_int, msg: &str) {
    if let Ok(c) = CString::new(msg) {
        unsafe {
            syslog(priority, b"%s\0".as_ptr().cast::<c_char>(), c.as_ptr());
        }
    }
}

pub fn syslog_close() {
    unsafe { closelog() };
}

pub fn setsockopt_val<T>(fd: c_int, level: c_int, optname: c_int, val: &T) -> io::Result<()> {
    let rc = unsafe {
        libc_ffi::setsockopt(
            fd,
            level,
            optname,
            (val as *const T).cast::<c_void>(),
            std::mem::size_of::<T>() as socklen_t,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn setsockopt_bytes(fd: c_int, level: c_int, optname: c_int, bytes: &[u8]) -> io::Result<()> {
    let rc = unsafe {
        libc_ffi::setsockopt(
            fd,
            level,
            optname,
            bytes.as_ptr().cast::<c_void>(),
            bytes.len() as socklen_t,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn fetch_iface_ipv4(ifname: &str) -> Ipv4Addr {
    if ifname.is_empty() {
        return Ipv4Addr::UNSPECIFIED;
    }
    let fd = unsafe { libc_ffi::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Ipv4Addr::UNSPECIFIED;
    }
    let mut ifr = ifreq::default();
    libc_ffi::copy_str_to_buf(&mut ifr.ifr_name, ifname);
    let out = if libc_ffi::ioctl_ptr(fd, SIOCGIFADDR, &mut ifr).is_ok() {
        in_addr_to_ipv4(ifr.ifr_addr.sin_addr)
    } else {
        Ipv4Addr::UNSPECIFIED
    };
    unsafe { libc_ffi::close(fd) };
    out
}

pub fn fetch_iface_ipv6_ll(ifname: &str) -> Option<Ipv6Addr> {
    if ifname.is_empty() {
        return None;
    }
    let mut head: *mut ifaddrs = std::ptr::null_mut();
    if unsafe { getifaddrs(&mut head) } < 0 {
        return None;
    }
    let mut found = None;
    let mut cur = head;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
            let sa = unsafe { &*ifa.ifa_addr };
            if sa.sa_family == AF_INET6 as u16 {
                let name = libc_ffi::cstr_ptr_to_string(ifa.ifa_name);
                if name == ifname {
                    let sa6 = unsafe { &*(ifa.ifa_addr.cast::<sockaddr_in6>()) };
                    let ip = in6_addr_to_ipv6(sa6.sin6_addr);
                    if (ip.octets()[0] == 0xfe) && ((ip.octets()[1] & 0xc0) == 0x80) {
                        found = Some(ip);
                        break;
                    }
                }
            }
        }
        cur = ifa.ifa_next;
    }
    unsafe { freeifaddrs(head) };
    found
}

/// Iterate control messages inside a `recvmsg` buffer safely with bounds checking.
pub fn parse_cmsg_ifindex(cbuf: &[u8], controllen: usize, target_level: c_int, target_type: c_int) -> i32 {
    let end = controllen.min(cbuf.len());
    let hdr_sz = std::mem::size_of::<cmsghdr>();
    let mut off = 0usize;
    let mut ifindex = 0i32;

    while off + hdr_sz <= end {
        let cm = unsafe { std::ptr::read_unaligned(cbuf.as_ptr().add(off).cast::<cmsghdr>()) };
        // On aarch64 musl, cmsg_len is 4 bytes + 4 bytes zero pad; mask low 32 bits safely
        // (note: cbuf is zero-initialized before recvmsg, and valid cmsg_len is tiny).
        let clen = (cm.cmsg_len as usize) & 0xffff_ffff;
        if clen < hdr_sz {
            break;
        }
        let step = cmsg_align(clen);
        if off.checked_add(clen).map_or(true, |e| e > end) {
            break;
        }
        let data_off = off + cmsg_align(hdr_sz);
        if cm.cmsg_level == target_level && cm.cmsg_type == target_type {
            if target_level == IPPROTO_IP && data_off + std::mem::size_of::<in_pktinfo>() <= off + clen {
                let pi = unsafe {
                    std::ptr::read_unaligned(cbuf.as_ptr().add(data_off).cast::<in_pktinfo>())
                };
                ifindex = pi.ipi_ifindex;
            } else if target_level == libc_ffi::IPPROTO_IPV6
                && data_off + std::mem::size_of::<in6_pktinfo>() <= off + clen
            {
                let pi6 = unsafe {
                    std::ptr::read_unaligned(cbuf.as_ptr().add(data_off).cast::<in6_pktinfo>())
                };
                ifindex = pi6.ipi6_ifindex as i32;
            }
        }
        match off.checked_add(step) {
            Some(next) if next > off => off = next,
            _ => break,
        }
    }
    ifindex
}

/// Helper to bind a socket to a network device via SO_BINDTODEVICE.
pub fn bind_to_device(fd: c_int, ifname: &str) -> io::Result<()> {
    if ifname.is_empty() {
        return Ok(());
    }
    setsockopt_bytes(fd, libc_ffi::SOL_SOCKET, libc_ffi::SO_BINDTODEVICE, ifname.as_bytes())
}

/// Strip argv[0] if `args[0]` looks like an executable name/path for this applet.
pub fn strip_applet_argv0<'a>(args: &'a [String], applet_name: &'a str) -> (&'a str, &'a [String]) {
    if let Some(first) = args.first() {
        let base = first.rsplit('/').next().unwrap_or(first.as_str());
        if base == applet_name || base == "zte-core" || first.starts_with('/') || first.starts_with("./") {
            return (first.as_str(), &args[1..]);
        }
    }
    (applet_name, args)
}
