// SPDX-License-Identifier: GPL-2.0-only
//! Pure-fw4 IGMPv1/v2/v3 & RFC 3810 MLDv1/v2 Multicast Proxy (`zte-iptv-omcproxy`).

pub mod mroute;
pub mod proto;

use std::net::Ipv4Addr;
use std::os::raw::c_int;
use std::sync::atomic::{AtomicBool, Ordering};

use zte_sys::libc_ffi::{
    self, epoll_event, timespec, CLOCK_MONOTONIC, EINTR, EPOLLIN, EPOLL_CLOEXEC, EPOLL_CTL_ADD,
    SIGINT, SIGPIPE, SIGTERM, SIG_IGN,
};

use crate::net_ffi::{
    itimerspec, last_errno, strip_applet_argv0, syslog_close, syslog_msg, syslog_open,
    timerfd_create, timerfd_settime, LOG_ERR, LOG_INFO, TFD_CLOEXEC, TFD_NONBLOCK,
};
use crate::omcproxy::mroute::{mono_sec, DownlinkIface, OmcRuntime};
use crate::omcproxy::proto::{parse_omc_args, OmcCliError};

static OMC_STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_omc_signal(_sig: c_int) {
    OMC_STOP.store(true, Ordering::SeqCst);
}

pub fn main_zte_iptv_omcproxy(args: &[String]) -> i32 {
    let (prog, rest) = strip_applet_argv0(args, "zte-iptv-omcproxy");
    let cfg = match parse_omc_args(rest) {
        Ok(c) => c,
        Err(OmcCliError::Usage) => {
            eprintln!(
                "Usage: {} -u <uplink> -d <downlink> [-d <dl2> ...] [-L] [-2] [-6 scope] [-q sec] [-r rob] [-s status.json]",
                prog
            );
            return 1;
        }
        Err(OmcCliError::MissingInterfaces) => {
            eprintln!("zte-iptv-omcproxy: -u <uplink> and at least one -d <downlink> are required");
            return 1;
        }
    };

    OMC_STOP.store(false, Ordering::SeqCst);
    syslog_open("zte-iptv-omcproxy");
    unsafe {
        libc_ffi::signal(SIGINT, on_omc_signal as *const () as usize);
        libc_ffi::signal(SIGTERM, on_omc_signal as *const () as usize);
        libc_ffi::signal(SIGPIPE, SIG_IGN);
    }

    let up_ifindex = libc_ffi::ifname_to_index(&cfg.up_name) as i32;
    if up_ifindex <= 0 {
        syslog_msg(LOG_ERR, &format!("Uplink interface {} does not exist", cfg.up_name));
        syslog_close();
        return 1;
    }

    let mut downs = Vec::with_capacity(cfg.down_names.len());
    for name in &cfg.down_names {
        let idx = libc_ffi::ifname_to_index(name) as i32;
        if idx <= 0 {
            syslog_msg(LOG_ERR, &format!("Downlink interface {} does not exist", name));
            syslog_close();
            return 1;
        }
        downs.push(DownlinkIface {
            name: name.clone(),
            ifindex: idx,
            vif4: 0,
            mif6: 0,
            addr4: Ipv4Addr::UNSPECIFIED,
            addr6_ll: None,
        });
    }

    let mut rt = OmcRuntime::new(cfg, up_ifindex, downs);
    rt.ep_fd = unsafe { libc_ffi::epoll_create1(EPOLL_CLOEXEC) };
    if rt.ep_fd < 0 {
        syslog_close();
        return 1;
    }

    if rt.setup_ipv4_mroute().is_err() {
        syslog_close();
        return 1;
    }
    rt.setup_ipv6_mroute();

    rt.tmr_fd = unsafe { timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC) };
    if rt.tmr_fd < 0 {
        syslog_close();
        return 1;
    }
    let its = itimerspec {
        it_interval: timespec { tv_sec: 2, tv_nsec: 0 },
        it_value: timespec { tv_sec: 1, tv_nsec: 0 },
    };
    unsafe {
        timerfd_settime(rt.tmr_fd, 0, &its, std::ptr::null_mut());
    }
    let mut tev = epoll_event {
        events: EPOLLIN,
        pad: 0,
        data: rt.tmr_fd as u64,
    };
    unsafe {
        libc_ffi::epoll_ctl(rt.ep_fd, EPOLL_CTL_ADD, rt.tmr_fd, &mut tev);
    }

    rt.start_mono = mono_sec();
    rt.startup_queries_left = 2;
    rt.next_query_sec = rt.start_mono;
    rt.write_status_json();

    syslog_msg(
        LOG_INFO,
        &format!(
            "Started pure-fw4 multicast proxy: uplink={} downlinks={} igmpv{} quickleave={}",
            rt.cfg.up_name,
            rt.downs.len(),
            if rt.cfg.force_igmpv2 { 2 } else { 3 },
            if rt.cfg.quickleave { 1 } else { 0 }
        ),
    );

    let mut events = [epoll_event::default(); 8];
    while !OMC_STOP.load(Ordering::Relaxed) {
        let n = unsafe { libc_ffi::epoll_wait(rt.ep_fd, events.as_mut_ptr(), 8, 1000) };
        if n < 0 {
            if last_errno() == EINTR {
                continue;
            }
            break;
        }
        for ev in &events[..(n as usize)] {
            let fd = ev.data as c_int;
            if fd == rt.igmp_fd {
                rt.on_igmp_readable();
            } else if fd == rt.mld_fd {
                rt.on_mld_readable();
            } else if fd == rt.tmr_fd {
                rt.on_periodic_tick();
            }
        }
    }

    rt.cleanup();
    syslog_close();
    0
}
