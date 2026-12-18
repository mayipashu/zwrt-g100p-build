// SPDX-License-Identifier: GPL-2.0-only
//! Linux I/O adapters for sqm-npu-autorate: SE-DDR SeqLock mmap, persistent sysfs TX counters,
//! `/dev/zx279133-ctl` QoS/SQM ioctls, dual-stack ICMP/ICMPv6 prober, and policy/history hooks.

use super::algo::{
    build_icmp_echo_packet, format_state_kv_stack, match_icmp_echo_reply, QosActuator,
    ReflectorAddr, ZteSeddrSqmTelemetry, MAX_PORTS, ZTE_SEDDR_TELEMETRY_MAGIC,
    ZTE_SEDDR_TELEMETRY_VERSION,
};
use crate::common::{epoch_to_local, resolve_sys_path, MSG_DONTWAIT};
use crate::sqm_hist::{clock_synced, SQM_HIST_FLAG_PATH, SQM_HIST_NTP_MARKER};
use std::fs;
use std::os::raw::{c_int, c_void};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{fence, AtomicBool, AtomicU32, Ordering};
use zte_sys::libc_ffi;
use zte_sys::uapi_npu::{
    zte_npu_qos_op_req, zte_npu_sqm_cmd_req, ZTE_NPU_CTL_DEV_PATH, ZTE_NPU_CTL_IOC_QOS_OP,
    ZTE_NPU_CTL_IOC_SQM_CMD, ZTE_NPU_CTL_VERSION, ZTE_NPU_QOS_OP_SET_SHAPER,
};

pub const SEDDR_DEV_PATH: &str = "/dev/zx279133-seddr";
pub const STATE_OUT_PATH: &str = "/var/run/sqm-npu-autorate.state";
pub const STATE_TMP_PATH: &str = "/var/run/sqm-npu-autorate.state.tmp";
pub const GUARD_FLAG_PATH: &str = "/var/run/sqm-npu-mac-guard.enable";

/// Persistent set of network port `/sys/class/net/<if>/statistics/tx_bytes` file descriptors.
pub struct PortSet {
    names: [[u8; 32]; MAX_PORTS],
    name_lens: [u8; MAX_PORTS],
    tx_fds: [c_int; MAX_PORTS],
    count: usize,
}

impl PortSet {
    pub fn open(csv: &str, root_override: Option<&Path>) -> Self {
        let mut ps = Self {
            names: [[0; 32]; MAX_PORTS],
            name_lens: [0; MAX_PORTS],
            tx_fds: [-1; MAX_PORTS],
            count: 0,
        };
        let s = csv.trim();
        if s.is_empty() || s == "none" {
            return ps;
        }
        for tok in s.split(|c: char| c == ',' || c == ' ') {
            if ps.count >= MAX_PORTS {
                break;
            }
            let t = tok.trim();
            if t.is_empty() {
                continue;
            }
            let idx = ps.count;
            let tb = t.as_bytes();
            let n = tb.len().min(31);
            ps.names[idx][..n].copy_from_slice(&tb[..n]);
            ps.name_lens[idx] = n as u8;

            let sys_abs = format!("/sys/class/net/{t}/statistics/tx_bytes");
            let resolved = resolve_sys_path(root_override, &sys_abs);
            if let Some(path_str) = resolved.to_str() {
                if let Ok(fd) =
                    libc_ffi::open_path(path_str, libc_ffi::O_RDONLY | libc_ffi::O_CLOEXEC, 0)
                {
                    ps.tx_fds[idx] = fd;
                }
            }
            ps.count += 1;
        }
        ps
    }

    pub fn count(&self) -> usize {
        self.count
    }

    /// Collect stack slice of `&str` interface names without heap allocations.
    pub fn as_str_array<'a>(&'a self, out: &mut [&'a str; MAX_PORTS]) -> usize {
        for (i, slot) in out.iter_mut().enumerate().take(self.count) {
            let len = self.name_lens[i] as usize;
            *slot = std::str::from_utf8(&self.names[i][..len]).unwrap_or("");
        }
        self.count
    }

    /// Zero-alloc sum of `tx_bytes` across all open port fds via `pread(0)`.
    pub fn read_tx_bytes(&self) -> u64 {
        let mut sum = 0u64;
        let mut buf = [0u8; 40];
        for i in 0..self.count {
            let fd = self.tx_fds[i];
            if fd < 0 {
                continue;
            }
            let n = unsafe {
                libc_ffi::pread(fd, buf.as_mut_ptr() as *mut c_void, buf.len() - 1, 0)
            };
            if n <= 0 {
                continue;
            }
            let slice = &buf[..n as usize];
            if let Ok(s) = std::str::from_utf8(slice) {
                if let Ok(v) = s.trim().parse::<u64>() {
                    sum = sum.saturating_add(v);
                }
            }
        }
        sum
    }
}

impl Drop for PortSet {
    fn drop(&mut self) {
        for &fd in &self.tx_fds {
            if fd >= 0 {
                unsafe {
                    let _ = libc_ffi::close(fd);
                }
            }
        }
    }
}

/// Linux `/dev/zx279133-ctl` QoS shaper & SQM command actuator.
pub struct LinuxNpuCtl {
    fd: c_int,
}

impl LinuxNpuCtl {
    pub fn open() -> Self {
        let fd = libc_ffi::open_path(
            ZTE_NPU_CTL_DEV_PATH,
            libc_ffi::O_RDWR | libc_ffi::O_CLOEXEC,
            0,
        )
        .unwrap_or(-1);
        Self { fd }
    }

    pub fn retry_open(&mut self) {
        if self.fd < 0 {
            self.fd = libc_ffi::open_path(
                ZTE_NPU_CTL_DEV_PATH,
                libc_ffi::O_RDWR | libc_ffi::O_CLOEXEC,
                0,
            )
            .unwrap_or(-1);
        }
    }
}

impl QosActuator for LinuxNpuCtl {
    fn is_ready(&self) -> bool {
        self.fd >= 0
    }

    fn set_shaper(&mut self, ifname: &str, queue: u8, rate_kbps: u32) -> bool {
        if self.fd < 0 {
            return false;
        }
        let mut req = zte_npu_qos_op_req {
            version: ZTE_NPU_CTL_VERSION,
            op: ZTE_NPU_QOS_OP_SET_SHAPER,
            queue,
            rate_kbps,
            ..zte_npu_qos_op_req::default()
        };
        libc_ffi::copy_str_to_buf(&mut req.ifname, ifname);
        libc_ffi::ioctl_ptr(self.fd, ZTE_NPU_CTL_IOC_QOS_OP, &mut req).is_ok()
    }

    fn send_sqm_cmd(&mut self, cmd: &str) -> bool {
        if self.fd < 0 || cmd.is_empty() {
            return false;
        }
        let mut req = zte_npu_sqm_cmd_req {
            version: ZTE_NPU_CTL_VERSION,
            flags: 0,
            len: cmd.len() as u32,
            reserved: 0,
            buf_ptr: cmd.as_ptr() as u64,
        };
        libc_ffi::ioctl_ptr(self.fd, ZTE_NPU_CTL_IOC_SQM_CMD, &mut req).is_ok()
    }
}

impl Drop for LinuxNpuCtl {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                let _ = libc_ffi::close(self.fd);
            }
        }
    }
}

/// SE-DDR zero-copy SeqLock mmap telemetry reader (`/dev/zx279133-seddr`).
pub struct SeddrMmap {
    fd: c_int,
    map: *const ZteSeddrSqmTelemetry,
}

impl SeddrMmap {
    pub fn open() -> Self {
        let fd = libc_ffi::open_path(SEDDR_DEV_PATH, libc_ffi::O_RDONLY | libc_ffi::O_CLOEXEC, 0)
            .unwrap_or(-1);
        if fd < 0 {
            return Self {
                fd: -1,
                map: std::ptr::null(),
            };
        }
        let ptr = unsafe {
            libc_ffi::mmap(
                std::ptr::null_mut(),
                4096,
                libc_ffi::PROT_READ,
                libc_ffi::MAP_SHARED,
                fd,
                0,
            )
        };
        if ptr == libc_ffi::MAP_FAILED || ptr.is_null() {
            Self {
                fd,
                map: std::ptr::null(),
            }
        } else {
            Self {
                fd,
                map: ptr as *const ZteSeddrSqmTelemetry,
            }
        }
    }

    pub fn is_mapped(&self) -> bool {
        !self.map.is_null()
    }

    /// Lockless SeqLock snapshot read matching C `read_seddr_snapshot()`.
    pub fn read_snapshot(&self) -> Option<ZteSeddrSqmTelemetry> {
        if self.map.is_null() {
            return None;
        }
        unsafe {
            let seq_ptr = std::ptr::addr_of!((*self.map).seq) as *const AtomicU32;
            for _ in 0..8 {
                let s1 = (*seq_ptr).load(Ordering::Acquire);
                if (s1 & 1) != 0 {
                    continue;
                }
                let snap = std::ptr::read_volatile(self.map);
                fence(Ordering::Acquire);
                let s2 = (*seq_ptr).load(Ordering::Relaxed);
                if s1 == s2
                    && snap.magic == ZTE_SEDDR_TELEMETRY_MAGIC
                    && snap.version == ZTE_SEDDR_TELEMETRY_VERSION
                {
                    return Some(snap);
                }
            }
        }
        None
    }
}

impl Drop for SeddrMmap {
    fn drop(&mut self) {
        if !self.map.is_null() {
            unsafe {
                let _ = libc_ffi::munmap(self.map as *mut c_void, 4096);
            }
        }
        if self.fd >= 0 {
            unsafe {
                let _ = libc_ffi::close(self.fd);
            }
        }
    }
}

/// Dual-stack IPv4/IPv6 ICMP Echo prober (DGRAM preferred, RAW fallback with ICMP6_FILTER).
pub struct IcmpProber {
    fd4: c_int,
    raw4: bool,
    fd6: c_int,
    raw6: bool,
}

impl IcmpProber {
    pub fn open(need_v4: bool, need_v6: bool) -> Self {
        let (fd4, raw4) = if need_v4 {
            open_icmp_socket(false)
        } else {
            (-1, false)
        };
        let (fd6, raw6) = if need_v6 {
            open_icmp_socket(true)
        } else {
            (-1, false)
        };
        Self {
            fd4,
            raw4,
            fd6,
            raw6,
        }
    }

    pub fn has_any(&self) -> bool {
        self.fd4 >= 0 || self.fd6 >= 0
    }

    pub fn needs_retry(&self, need_v4: bool, need_v6: bool) -> bool {
        (need_v4 && self.fd4 < 0) || (need_v6 && self.fd6 < 0)
    }

    pub fn retry(&mut self, need_v4: bool, need_v6: bool) {
        if need_v4 && self.fd4 < 0 {
            let (fd, raw) = open_icmp_socket(false);
            self.fd4 = fd;
            self.raw4 = raw;
        }
        if need_v6 && self.fd6 < 0 {
            let (fd, raw) = open_icmp_socket(true);
            self.fd6 = fd;
            self.raw6 = raw;
        }
    }

    /// Zero-alloc ICMP/ICMPv6 RTT probe (returns RTT in microseconds, or 0 on timeout/error).
    pub fn probe_rtt_us(
        &self,
        dst: ReflectorAddr,
        ident: u16,
        seq: u16,
        stop: &AtomicBool,
    ) -> u32 {
        let is_v6 = dst.is_v6();
        let (fd, is_raw) = if is_v6 {
            (self.fd6, self.raw6)
        } else {
            (self.fd4, self.raw4)
        };
        if fd < 0 {
            return 0;
        }

        let t0 = libc_ffi::monotonic_ns();
        let pkt = build_icmp_echo_packet(is_v6, ident, seq, t0);

        let sent = match dst {
            ReflectorAddr::V4(oct) => {
                let sa = libc_ffi::sockaddr_in {
                    sin_family: libc_ffi::AF_INET as u16,
                    sin_port: 0,
                    sin_addr: libc_ffi::in_addr {
                        s_addr: u32::from_ne_bytes(oct),
                    },
                    sin_zero: [0; 8],
                };
                unsafe {
                    libc_ffi::sendto(
                        fd,
                        pkt.as_ptr() as *const c_void,
                        pkt.len(),
                        0,
                        &sa as *const libc_ffi::sockaddr_in as *const c_void,
                        std::mem::size_of::<libc_ffi::sockaddr_in>() as libc_ffi::socklen_t,
                    )
                }
            }
            ReflectorAddr::V6(oct) => {
                let sa = libc_ffi::sockaddr_in6 {
                    sin6_family: libc_ffi::AF_INET6 as u16,
                    sin6_port: 0,
                    sin6_flowinfo: 0,
                    sin6_addr: libc_ffi::in6_addr { s6_addr: oct },
                    sin6_scope_id: 0,
                };
                unsafe {
                    libc_ffi::sendto(
                        fd,
                        pkt.as_ptr() as *const c_void,
                        pkt.len(),
                        0,
                        &sa as *const libc_ffi::sockaddr_in6 as *const c_void,
                        std::mem::size_of::<libc_ffi::sockaddr_in6>() as libc_ffi::socklen_t,
                    )
                }
            }
        };
        if sent < 0 {
            return 0;
        }

        let deadline = t0.saturating_add(750_000_000);
        let mut rbuf = [0u8; 160];

        while !stop.load(Ordering::Relaxed) {
            let now = libc_ffi::monotonic_ns();
            if now >= deadline {
                break;
            }
            let timeout_ms = ((deadline - now) / 1_000_000).max(1) as c_int;
            let mut pfd = libc_ffi::pollfd {
                fd,
                events: libc_ffi::POLLIN,
                revents: 0,
            };
            let prc = unsafe { libc_ffi::poll(&mut pfd, 1, timeout_ms) };
            if prc <= 0 {
                break;
            }

            let mut from_buf = [0u64; 16]; // 128 bytes aligned storage for sockaddr_in/in6
            let mut flen = std::mem::size_of_val(&from_buf) as libc_ffi::socklen_t;
            let n = unsafe {
                libc_ffi::recvfrom(
                    fd,
                    rbuf.as_mut_ptr() as *mut c_void,
                    rbuf.len(),
                    MSG_DONTWAIT,
                    from_buf.as_mut_ptr() as *mut c_void,
                    &mut flen,
                )
            };
            if n <= 0 {
                break;
            }

            let addr_ok = match dst {
                ReflectorAddr::V4(oct) => {
                    let f4 = unsafe { &*(from_buf.as_ptr() as *const libc_ffi::sockaddr_in) };
                    f4.sin_family == libc_ffi::AF_INET as u16
                        && f4.sin_addr.s_addr == u32::from_ne_bytes(oct)
                }
                ReflectorAddr::V6(oct) => {
                    let f6 = unsafe { &*(from_buf.as_ptr() as *const libc_ffi::sockaddr_in6) };
                    f6.sin6_family == libc_ffi::AF_INET6 as u16 && f6.sin6_addr.s6_addr == oct
                }
            };
            if !addr_ok {
                continue;
            }

            if !match_icmp_echo_reply(&rbuf[..n as usize], is_v6, is_raw, ident, seq) {
                continue;
            }

            let done = libc_ffi::monotonic_ns();
            let rtt_us = done.saturating_sub(t0) / 1000;
            return (rtt_us as u32).max(1);
        }
        0
    }
}

impl Drop for IcmpProber {
    fn drop(&mut self) {
        if self.fd4 >= 0 {
            unsafe {
                let _ = libc_ffi::close(self.fd4);
            }
        }
        if self.fd6 >= 0 {
            unsafe {
                let _ = libc_ffi::close(self.fd6);
            }
        }
    }
}

fn open_icmp_socket(is_v6: bool) -> (c_int, bool) {
    let family = if is_v6 {
        libc_ffi::AF_INET6
    } else {
        libc_ffi::AF_INET
    };
    let proto = if is_v6 {
        libc_ffi::IPPROTO_ICMPV6
    } else {
        libc_ffi::IPPROTO_ICMP
    };
    let tv = libc_ffi::timeval {
        tv_sec: 0,
        tv_usec: 800_000,
    };

    let fd = unsafe { libc_ffi::socket(family, libc_ffi::SOCK_DGRAM | libc_ffi::SOCK_CLOEXEC, proto) };
    if fd >= 0 {
        unsafe {
            let _ = libc_ffi::setsockopt(
                fd,
                libc_ffi::SOL_SOCKET,
                libc_ffi::SO_RCVTIMEO,
                &tv as *const libc_ffi::timeval as *const c_void,
                std::mem::size_of::<libc_ffi::timeval>() as libc_ffi::socklen_t,
            );
        }
        return (fd, false);
    }

    let fd = unsafe { libc_ffi::socket(family, libc_ffi::SOCK_RAW | libc_ffi::SOCK_CLOEXEC, proto) };
    if fd >= 0 {
        unsafe {
            let _ = libc_ffi::setsockopt(
                fd,
                libc_ffi::SOL_SOCKET,
                libc_ffi::SO_RCVTIMEO,
                &tv as *const libc_ffi::timeval as *const c_void,
                std::mem::size_of::<libc_ffi::timeval>() as libc_ffi::socklen_t,
            );
            if is_v6 {
                // ICMP6_FILTER_SETBLOCKALL + ICMP6_FILTER_SETPASS(ICMP6_ECHO_REPLY=129)
                let mut filt = [0xffff_ffffu32; 8];
                let reply_type = 129usize;
                filt[reply_type >> 5] &= !(1u32 << (reply_type & 31));
                let _ = libc_ffi::setsockopt(
                    fd,
                    libc_ffi::IPPROTO_ICMPV6,
                    libc_ffi::ICMP6_FILTER,
                    filt.as_ptr() as *const c_void,
                    std::mem::size_of_val(&filt) as libc_ffi::socklen_t,
                );
            }
        }
        return (fd, true);
    }
    (-1, false)
}

/// Zero-alloc atomic write of `/var/run/sqm-npu-autorate.state`.
#[allow(clippy::too_many_arguments)]
pub fn write_state_file_atomic(
    zone: &str,
    load_pct: u32,
    ul_load_pct: u32,
    dl_load_pct: u32,
    ach_kbps: u32,
    ul_kbps: u32,
    dl_kbps: u32,
    rtt_us: u32,
    base_us: u32,
    delta_us: u32,
    ul_qlen: u32,
    dl_qlen: u32,
    seddr_ok: bool,
) {
    let mut buf = [0u8; 320];
    let len = format_state_kv_stack(
        &mut buf,
        zone,
        load_pct,
        ul_load_pct,
        dl_load_pct,
        ach_kbps,
        ul_kbps,
        dl_kbps,
        rtt_us,
        base_us,
        delta_us,
        ul_qlen,
        dl_qlen,
        seddr_ok,
    );
    if len == 0 {
        return;
    }
    if let Ok(fd) = libc_ffi::open_path(
        STATE_TMP_PATH,
        libc_ffi::O_WRONLY | libc_ffi::O_CREAT | libc_ffi::O_TRUNC | libc_ffi::O_CLOEXEC,
        0o644,
    ) {
        unsafe {
            let _ = libc_ffi::write(fd, buf.as_ptr() as *const c_void, len);
            let _ = libc_ffi::close(fd);
        }
        let _ = fs::rename(STATE_TMP_PATH, STATE_OUT_PATH);
    }
}

/* --- Time-Window MAC Guard & Periodic History Flush Scheduler --- */

#[derive(Default)]
pub struct HistFlushState {
    pub last_flush_ns: u64,
    pub last_check_ns: u64,
    pub last_ymd: u32,
    pub pre_midnight_done: bool,
}

fn current_mac_sync_bucket() -> i32 {
    // 5-second cadence tracks Apple Private MAC rotation promptly while remaining lightweight.
    (libc_ffi::realtime_sec() / 5) as i32
}

fn sqm_ctl_bin() -> String {
    std::env::var("ZTE_SQM_CTL_BIN")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/usr/sbin/sqm-npu-ctl".to_string())
}

pub fn maybe_sync_mac_policies(last_bucket: &mut i32) {
    if !Path::new(GUARD_FLAG_PATH).exists() {
        return;
    }
    let cur_bucket = current_mac_sync_bucket();
    if cur_bucket == *last_bucket {
        return;
    }
    *last_bucket = cur_bucket;
    let _ = Command::new(sqm_ctl_bin()).arg("sync-mac-policy").status();
}

pub fn invoke_hist_flush(force: bool, if_active: bool) {
    let mut cmd = Command::new(sqm_ctl_bin());
    cmd.arg("hist-flush");
    if force {
        cmd.arg("--force");
    }
    if if_active {
        cmd.arg("--if-active");
    }
    cmd.arg("--quiet");
    let _ = cmd.status();
}

pub fn maybe_flush_mac_history(hs: &mut HistFlushState, force: bool) {
    let now_ns = libc_ffi::monotonic_ns();
    if force {
        // Delegate HIST_FLAG_PATH check + flush atomically via `--force --if-active`
        // to preserve canonical lock order (ctl.lock -> hist.lock).
        invoke_hist_flush(true, true);
        hs.last_flush_ns = now_ns;
        return;
    }

    // Explicit reference to RTC-less NTP marker path via sqm_hist::clock_synced()
    let _ntp_marker = SQM_HIST_NTP_MARKER;
    if !clock_synced() {
        return;
    }

    let now = libc_ffi::realtime_sec() as i64;
    let Some(lt) = epoch_to_local(now) else {
        return;
    };
    if !(2024..=2099).contains(&lt.year) {
        return;
    }

    let near_midnight = (lt.hour == 23 && lt.min == 59) || (lt.hour == 0 && lt.min == 0);
    let check_iv_ns = if near_midnight {
        1_000_000_000u64
    } else {
        30_000_000_000u64
    };
    if hs.last_check_ns != 0 && now_ns.saturating_sub(hs.last_check_ns) < check_iv_ns {
        return;
    }
    hs.last_check_ns = now_ns;

    let flag_path = resolve_sys_path(None, SQM_HIST_FLAG_PATH);
    let Ok(flag_text) = fs::read_to_string(&flag_path) else {
        return;
    };
    let flush_min = flag_text
        .split_whitespace()
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(360);

    let ymd = (lt.year as u32) * 10_000 + lt.month * 100 + lt.day;
    if hs.last_flush_ns == 0 {
        hs.last_flush_ns = now_ns;
        hs.last_ymd = ymd;
        return;
    }

    let mut do_flush = false;
    let mut do_force = false;
    if lt.hour == 23 && lt.min == 59 && lt.sec >= 50 && !hs.pre_midnight_done {
        hs.pre_midnight_done = true;
        do_flush = true;
        do_force = true;
    } else if hs.last_ymd > 0 && ymd != hs.last_ymd {
        hs.last_ymd = ymd;
        hs.pre_midnight_done = false;
        do_flush = true;
        do_force = true;
    } else if flush_min > 0
        && now_ns.saturating_sub(hs.last_flush_ns) >= (flush_min as u64) * 60_000_000_000
    {
        do_flush = true;
        do_force = false;
    }

    if do_flush {
        invoke_hist_flush(do_force, true);
        hs.last_flush_ns = now_ns;
    }
}
