// SPDX-License-Identifier: GPL-2.0-only
//! Linux `/dev/zte-pon` + `AF_PACKET` (`ETH_P_SLOW`) transport and ioctl adapter
//! for `epon_oam`.

use crate::epon_oam::ctc::encode_shm_ddm_10b;
use crate::epon_oam::proto::{oam_periodic_with, oam_process_frame_with, OamTransport};
#[cfg(target_os = "linux")]
use crate::epon_oam::proto::SLOW_PROTO_MAC;
use crate::pon_shm::{ShmReader, ZTE_PON_SHM_PATH};
use crate::sys_linux::{last_errno, ENETDOWN, ENOSYS, IFF_UP};
#[cfg(target_os = "linux")]
use crate::sys_linux::{
    ifreq, packet_mreq, ENXIO, ETH_P_SLOW, FD_CLOEXEC, F_SETFD, MSG_DONTWAIT,
    PACKET_ADD_MEMBERSHIP, PACKET_MR_MULTICAST, SIOCGIFFLAGS, SIOCGIFHWADDR, SIOCGIFINDEX,
    SOL_PACKET, SO_ERROR,
};
use crate::types::PonRuntimeState;
use crate::uci_cfg::read_bosa_ddm_raw;
use std::fs;
use std::io::Read;
use std::os::raw::c_void;
#[cfg(target_os = "linux")]
use std::os::raw::c_int;
use zte_sys::libc_ffi::{self, EAGAIN, EINTR, EINVAL, ENODEV, EOPNOTSUPP, EWOULDBLOCK};
#[cfg(target_os = "linux")]
use zte_sys::libc_ffi::{
    AF_PACKET, F_GETFL, F_SETFL, O_NONBLOCK, SOCK_CLOEXEC, SOCK_NONBLOCK, SOCK_RAW, SOL_SOCKET,
};
use zte_sys::sysfs;
use zte_sys::uapi_pon::{
    zte_pon_config, zte_pon_epon_churning, zte_pon_epon_ctrl, zte_pon_epon_info,
    ZTE_PON_CFG_F_REREGISTER, ZTE_PON_IOC_GET_EPON_INFO, ZTE_PON_IOC_SET_CONFIG,
    ZTE_PON_IOC_SET_EPON_CHURNING, ZTE_PON_IOC_SET_EPON_CTRL,
};

fn netdev_is_iff_up(ifname: &str) -> bool {
    if ifname.is_empty() {
        return false;
    }
    let text = match sysfs::read_trimmed(&format!("/sys/class/net/{ifname}/flags")) {
        Some(t) => t,
        None => return false,
    };
    let val = if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        text.parse::<u32>().ok()
    };
    val.is_some_and(|f| (f & (IFF_UP as u32)) != 0)
}

fn mac_is_valid_unicast(mac: &[u8; 6]) -> bool {
    (mac[0] & 0x01) == 0 && (mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5]) != 0
}

/// Opens a secondary `AF_PACKET` (`ETH_P_SLOW`) socket bound atomically to `ctx.cfg.netdev`.
#[cfg(target_os = "linux")]
pub fn oam_open_socket(ctx: &mut PonRuntimeState) -> Result<(), i32> {
    if ctx.cfg.netdev.is_empty() {
        return Err(-EINVAL);
    }
    if ctx.oam_fd >= 0 {
        return Ok(());
    }
    if !netdev_is_iff_up(&ctx.cfg.netdev) {
        return Err(-ENETDOWN);
    }

    // Pass protocol=0 on socket() and bind ETH_P_SLOW atomically in bind()
    let fd = unsafe { libc_ffi::socket(AF_PACKET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(-last_errno());
    }

    unsafe {
        let fl = libc_ffi::fcntl(fd, F_GETFL, 0);
        if fl >= 0 && (fl & O_NONBLOCK) == 0 {
            let _ = libc_ffi::fcntl(fd, F_SETFL, fl | O_NONBLOCK);
        }
        let _ = libc_ffi::fcntl(fd, F_SETFD, FD_CLOEXEC);
    }

    let mut ifr = ifreq::with_name(&ctx.cfg.netdev);
    if libc_ffi::ioctl_ptr(fd, SIOCGIFFLAGS, &mut ifr).is_err() {
        let err = last_errno();
        unsafe { libc_ffi::close(fd) };
        return Err(-err);
    }
    if (ifr.flags() & IFF_UP) == 0 {
        unsafe { libc_ffi::close(fd) };
        return Err(-ENETDOWN);
    }

    let mut ifr_idx = ifreq::with_name(&ctx.cfg.netdev);
    if libc_ffi::ioctl_ptr(fd, SIOCGIFINDEX, &mut ifr_idx).is_err() {
        let err = last_errno();
        unsafe { libc_ffi::close(fd) };
        return Err(-err);
    }
    ctx.oam_ifindex = ifr_idx.ifindex();

    let mut ifr_mac = ifreq::with_name(&ctx.cfg.netdev);
    if libc_ffi::ioctl_ptr(fd, SIOCGIFHWADDR, &mut ifr_mac).is_ok() {
        let hw_mac = ifr_mac.hwaddr_mac();
        if mac_is_valid_unicast(&hw_mac) {
            ctx.local_mac = hw_mac;
        }
    }

    let sll = libc_ffi::sockaddr_ll {
        sll_family: AF_PACKET as u16,
        sll_protocol: ETH_P_SLOW.to_be(),
        sll_ifindex: ctx.oam_ifindex,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 0,
        sll_addr: [0u8; 8],
    };
    let rc = unsafe {
        libc_ffi::bind(
            fd,
            &sll as *const libc_ffi::sockaddr_ll as *const c_void,
            std::mem::size_of::<libc_ffi::sockaddr_ll>() as libc_ffi::socklen_t,
        )
    };
    if rc < 0 {
        let err = last_errno();
        unsafe { libc_ffi::close(fd) };
        return Err(-err);
    }

    // Guard narrow SMP window where interface transitions DOWN between SIOCGIFFLAGS and bind()
    let mut so_err: c_int = 0;
    let mut slen = std::mem::size_of::<c_int>() as libc_ffi::socklen_t;
    let gso = unsafe {
        libc_ffi::getsockopt(
            fd,
            SOL_SOCKET,
            SO_ERROR,
            &mut so_err as *mut c_int as *mut c_void,
            &mut slen,
        )
    };
    if gso == 0 && so_err != 0 {
        unsafe { libc_ffi::close(fd) };
        return Err(-so_err);
    }

    let mut mreq = packet_mreq {
        mr_ifindex: ctx.oam_ifindex,
        mr_type: PACKET_MR_MULTICAST,
        mr_alen: 6,
        mr_address: [0u8; 8],
    };
    mreq.mr_address[..6].copy_from_slice(&SLOW_PROTO_MAC);
    unsafe {
        let _ = libc_ffi::setsockopt(
            fd,
            SOL_PACKET,
            PACKET_ADD_MEMBERSHIP,
            &mreq as *const packet_mreq as *const c_void,
            std::mem::size_of::<packet_mreq>() as libc_ffi::socklen_t,
        );
    }

    ctx.oam_fd = fd;
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn oam_open_socket(_ctx: &mut PonRuntimeState) -> Result<(), i32> {
    Err(-ENOSYS)
}

pub fn oam_close_socket(ctx: &mut PonRuntimeState) {
    if ctx.oam_fd >= 0 {
        unsafe { libc_ffi::close(ctx.oam_fd) };
        ctx.oam_fd = -1;
    }
    ctx.oam_ifindex = 0;
}

/// Default Linux hardware transport talking to `/dev/zte-pon` + `AF_PACKET` fallback.
#[derive(Default)]
pub struct LinuxOamTransport;

impl OamTransport for LinuxOamTransport {
    fn send_frame(&mut self, ctx: &mut PonRuntimeState, frame: &[u8]) -> Result<(), i32> {
        // Primary path: /dev/zte-pon -> kernel Ring 0 Q8 zx279133_idm_epon_oam_xmit
        if ctx.pon_fd >= 0 {
            let n = unsafe {
                libc_ffi::write(ctx.pon_fd, frame.as_ptr() as *const c_void, frame.len())
            };
            if n > 0 {
                ctx.tx_messages = ctx.tx_messages.wrapping_add(1);
                return Ok(());
            }
            if n < 0 {
                let err = last_errno();
                if err != EOPNOTSUPP && err != EINVAL {
                    return Err(-err);
                }
            }
        }

        #[cfg(target_os = "linux")]
        if ctx.oam_fd >= 0 && ctx.oam_ifindex > 0 {
            let mut sll = libc_ffi::sockaddr_ll {
                sll_family: AF_PACKET as u16,
                sll_protocol: ETH_P_SLOW.to_be(),
                sll_ifindex: ctx.oam_ifindex,
                sll_hatype: 0,
                sll_pkttype: 0,
                sll_halen: 6,
                sll_addr: [0u8; 8],
            };
            sll.sll_addr[..6].copy_from_slice(&SLOW_PROTO_MAC);
            let n = unsafe {
                libc_ffi::sendto(
                    ctx.oam_fd,
                    frame.as_ptr() as *const c_void,
                    frame.len(),
                    MSG_DONTWAIT,
                    &sll as *const libc_ffi::sockaddr_ll as *const c_void,
                    std::mem::size_of::<libc_ffi::sockaddr_ll>() as libc_ffi::socklen_t,
                )
            };
            if n > 0 {
                ctx.tx_messages = ctx.tx_messages.wrapping_add(1);
                return Ok(());
            }
            if n < 0 {
                let err = last_errno();
                if err == ENETDOWN || err == ENXIO || err == ENODEV {
                    oam_close_socket(ctx);
                    ctx.next_oam_open_ms = libc_ffi::monotonic_ms().saturating_add(1000);
                }
                return Err(-err);
            }
            return Ok(());
        }

        Err(-ENETDOWN)
    }

    fn set_churning(&mut self, ctx: &PonRuntimeState, ch: &zte_pon_epon_churning) -> Result<(), i32> {
        if ctx.pon_fd < 0 {
            return Ok(());
        }
        let mut copy = *ch;
        let res = libc_ffi::ioctl_ptr(ctx.pon_fd, ZTE_PON_IOC_SET_EPON_CHURNING, &mut copy)
            .map(|_| ())
            .map_err(|e| e.raw_os_error().unwrap_or(EINVAL));
        crate::crypto::secure_zero(&mut copy.key);
        res
    }

    fn set_epon_ctrl(&mut self, ctx: &PonRuntimeState, ctrl: &zte_pon_epon_ctrl) -> Result<(), i32> {
        if ctx.pon_fd < 0 {
            return Ok(());
        }
        let mut copy = *ctrl;
        libc_ffi::ioctl_ptr(ctx.pon_fd, ZTE_PON_IOC_SET_EPON_CTRL, &mut copy)
            .map(|_| ())
            .map_err(|e| e.raw_os_error().unwrap_or(EINVAL))
    }

    fn get_epon_info(&mut self, ctx: &PonRuntimeState) -> Option<zte_pon_epon_info> {
        if ctx.pon_fd < 0 {
            return None;
        }
        let mut ei = zte_pon_epon_info::default();
        libc_ffi::ioctl_ptr(ctx.pon_fd, ZTE_PON_IOC_GET_EPON_INFO, &mut ei)
            .ok()
            .map(|_| ei)
    }

    fn get_optical_ddm_raw(&mut self, ctx: &PonRuntimeState) -> Option<[u8; 10]> {
        let bus_ov = (ctx.cfg.i2c_bus >= 0).then_some(ctx.cfg.i2c_bus);
        if let (Some(a2), _) = read_bosa_ddm_raw(bus_ov) {
            if a2.iter().any(|&b| b != 0) {
                return Some(a2);
            }
        }
        if let Ok(reader) = ShmReader::open(ZTE_PON_SHM_PATH, false) {
            if let Some(snap) = reader.read_snapshot() {
                if let Some(ddm) = encode_shm_ddm_10b(&snap) {
                    return Some(ddm);
                }
            }
        }
        None
    }

    fn trigger_reregister(&mut self, ctx: &PonRuntimeState) -> Result<(), i32> {
        if ctx.pon_fd < 0 {
            return Err(-ENODEV);
        }
        let mut rcfg = zte_pon_config {
            flags: ZTE_PON_CFG_F_REREGISTER,
            ..Default::default()
        };
        libc_ffi::ioctl_ptr(ctx.pon_fd, ZTE_PON_IOC_SET_CONFIG, &mut rcfg)
            .map(|_| ())
            .map_err(|e| -e.raw_os_error().unwrap_or(EINVAL))
    }

    fn fill_random(&mut self, buf: &mut [u8]) {
        let mut got = 0usize;
        if let Ok(mut f) = fs::File::open("/dev/urandom") {
            while got < buf.len() {
                match f.read(&mut buf[got..]) {
                    Ok(0) => break,
                    Ok(n) => got += n,
                    Err(_) => break,
                }
            }
        }
        let pid = unsafe { libc_ffi::getpid() } as u64;
        while got < buf.len() {
            let t = libc_ffi::monotonic_ms()
                ^ (pid << 16)
                ^ ((got as u64).wrapping_mul(0x9e37_79b9));
            buf[got] = ((t ^ (t >> 8) ^ (t >> 16)) & 0xff) as u8;
            got += 1;
        }
    }

    fn mono_ms(&self) -> u64 {
        libc_ffi::monotonic_ms()
    }
}

/// Processes a received OAM frame using the default Linux `/dev/zte-pon` + `AF_PACKET` transport.
pub fn oam_process_frame(ctx: &mut PonRuntimeState, buf: &[u8]) {
    let mut tx = LinuxOamTransport;
    oam_process_frame_with(ctx, &mut tx, buf);
}

/// Drains all pending frames from the secondary `AF_PACKET` socket (`ctx.oam_fd`).
pub fn oam_handle_rx(ctx: &mut PonRuntimeState) -> Result<(), i32> {
    if ctx.oam_fd < 0 {
        return Ok(());
    }
    let mut buf = [0u8; 1600];
    loop {
        let n = unsafe {
            libc_ffi::recvfrom(
                ctx.oam_fd,
                buf.as_mut_ptr() as *mut c_void,
                buf.len(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if n < 0 {
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            if err == EAGAIN || err == EWOULDBLOCK {
                return Ok(());
            }
            return Err(-err);
        }
        if n == 0 {
            return Ok(());
        }
        oam_process_frame(ctx, &buf[..n as usize]);
    }
}

/// Runs periodic EPON OAM timers using the default Linux transport.
pub fn oam_periodic(ctx: &mut PonRuntimeState, now_ms: u64) {
    let mut tx = LinuxOamTransport;
    oam_periodic_with(ctx, &mut tx, now_ms);
}

#[allow(dead_code)]
fn _keep_netdev_helpers_used() {
    let _ = netdev_is_iff_up;
    let _ = mac_is_valid_unicast;
    let _ = ENOSYS;
}
