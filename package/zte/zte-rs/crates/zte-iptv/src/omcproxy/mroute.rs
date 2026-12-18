// SPDX-License-Identifier: GPL-2.0-only
//! Linux MRT/MRT6 multicast routing socket adapter, IGMP/MLD state tables,
//! and atomic status JSON writer for `zte-iptv-omcproxy`.

use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::raw::{c_int, c_void};

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{
    self, cmsghdr, epoll_event, in6_addr, iovec, ip_mreqn, ipv6_mreq, msghdr, sockaddr_in,
    sockaddr_in6, socklen_t, AF_INET, AF_INET6, EAGAIN, EINTR, EPOLLIN, EPOLL_CTL_ADD, EWOULDBLOCK,
    IPPROTO_ICMPV6, IPPROTO_IGMP, IPPROTO_IPV6, IPV6_ADD_MEMBERSHIP, IPV6_DROP_MEMBERSHIP,
    IPV6_HOPOPTS, IPV6_MULTICAST_HOPS, IPV6_MULTICAST_LOOP, IPV6_PKTINFO, IPV6_RECVPKTINFO,
    IP_ADD_MEMBERSHIP, IP_MULTICAST_IF, IP_MULTICAST_LOOP, IP_MULTICAST_TTL, IP_PKTINFO,
    MRT6_ADD_MFC, MRT6_ADD_MIF, MRT6_DEL_MFC, MRT6_DONE, MRT6_INIT, MRT_ADD_MFC, MRT_ADD_VIF,
    MRT_DEL_MFC, MRT_DONE, MRT_INIT, SOCK_CLOEXEC, SOCK_DGRAM, SOCK_NONBLOCK, SOCK_RAW,
};

use crate::net_ffi::{
    cmsg_align, cmsg_len, cmsg_space, fetch_iface_ipv4, fetch_iface_ipv6_ll, group_req,
    in6_pktinfo, ipv4_to_in_addr, ipv6_to_in6_addr, last_errno, mf6cctl, mfcctl, mif6ctl, mifi_t,
    parse_cmsg_ifindex, setsockopt_bytes, setsockopt_val, sioc_sg_req, syslog_msg, vifctl, vifi_t,
    EADDRINUSE, IPPROTO_IP, IP_OPTIONS, LOG_ERR, MCAST_JOIN_GROUP, MCAST_LEAVE_GROUP, MSG_DONTWAIT,
    SIOCGETSGCNT, VIFF_USE_IFINDEX,
};
use crate::omcproxy::proto::{
    encode_igmp_query, encode_mldv2_query, is_proxyable_v4_group, is_proxyable_v6_group,
    parse_igmp_packet, parse_mld_packet, IgmpAction, IgmpPacketEvent, MldAction, MldPacketEvent,
    OmcConfig, IPV4_ROUTER_ALERT_OPT, IPV6_HBH_ROUTER_ALERT_MLD, MAX_DOWNLINKS, MAX_GROUPS_V4,
    MAX_GROUPS_V6, MAX_MFC_V4, MAX_MFC_V6,
};

#[derive(Clone)]
pub struct DownlinkIface {
    pub name: String,
    pub ifindex: i32,
    pub vif4: vifi_t,
    pub mif6: mifi_t,
    pub addr4: Ipv4Addr,
    pub addr6_ll: Option<Ipv6Addr>,
}

#[derive(Clone, Copy)]
pub struct GroupV4 {
    pub used: bool,
    pub grp: Ipv4Addr,
    pub down_mask: u32,
    pub expire_sec: [u64; MAX_DOWNLINKS],
    pub upstream_joined: bool,
}

impl Default for GroupV4 {
    fn default() -> Self {
        Self {
            used: false,
            grp: Ipv4Addr::UNSPECIFIED,
            down_mask: 0,
            expire_sec: [0; MAX_DOWNLINKS],
            upstream_joined: false,
        }
    }
}

#[derive(Clone, Copy)]
pub struct MfcV4 {
    pub used: bool,
    pub src: Ipv4Addr,
    pub grp: Ipv4Addr,
    pub last_active_sec: u64,
    pub last_pkts: u64,
}

impl Default for MfcV4 {
    fn default() -> Self {
        Self {
            used: false,
            src: Ipv4Addr::UNSPECIFIED,
            grp: Ipv4Addr::UNSPECIFIED,
            last_active_sec: 0,
            last_pkts: 0,
        }
    }
}

#[derive(Clone, Copy)]
pub struct GroupV6 {
    pub used: bool,
    pub grp: Ipv6Addr,
    pub down_mask: u32,
    pub expire_sec: [u64; MAX_DOWNLINKS],
    pub upstream_joined: bool,
}

impl Default for GroupV6 {
    fn default() -> Self {
        Self {
            used: false,
            grp: Ipv6Addr::UNSPECIFIED,
            down_mask: 0,
            expire_sec: [0; MAX_DOWNLINKS],
            upstream_joined: false,
        }
    }
}

#[derive(Clone, Copy)]
pub struct MfcV6 {
    pub used: bool,
    pub src: Ipv6Addr,
    pub grp: Ipv6Addr,
    pub last_active_sec: u64,
}

impl Default for MfcV6 {
    fn default() -> Self {
        Self {
            used: false,
            src: Ipv6Addr::UNSPECIFIED,
            grp: Ipv6Addr::UNSPECIFIED,
            last_active_sec: 0,
        }
    }
}

pub struct OmcRuntime {
    pub cfg: OmcConfig,
    pub up_ifindex: i32,
    pub up_vif4: vifi_t,
    pub up_mif6: mifi_t,
    pub downs: Vec<DownlinkIface>,

    pub ep_fd: c_int,
    pub tmr_fd: c_int,
    pub igmp_fd: c_int,
    pub up_sub4_fd: c_int,
    pub mld_fd: c_int,
    pub up_sub6_fd: c_int,

    pub start_mono: u64,
    pub next_query_sec: u64,
    pub startup_queries_left: i32,

    pub groups4: Box<[GroupV4; MAX_GROUPS_V4]>,
    pub mfcs4: Box<[MfcV4; MAX_MFC_V4]>,
    pub groups6: Box<[GroupV6; MAX_GROUPS_V6]>,
    pub mfcs6: Box<[MfcV6; MAX_MFC_V6]>,
}

#[inline]
pub fn mono_sec() -> u64 {
    libc_ffi::monotonic_ms() / 1000
}

impl OmcRuntime {
    pub fn new(cfg: OmcConfig, up_ifindex: i32, downs: Vec<DownlinkIface>) -> Self {
        Self {
            cfg,
            up_ifindex,
            up_vif4: 0,
            up_mif6: 0,
            downs,
            ep_fd: -1,
            tmr_fd: -1,
            igmp_fd: -1,
            up_sub4_fd: -1,
            mld_fd: -1,
            up_sub6_fd: -1,
            start_mono: 0,
            next_query_sec: 0,
            startup_queries_left: 2,
            groups4: Box::new([GroupV4::default(); MAX_GROUPS_V4]),
            mfcs4: Box::new([MfcV4::default(); MAX_MFC_V4]),
            groups6: Box::new([GroupV6::default(); MAX_GROUPS_V6]),
            mfcs6: Box::new([MfcV6::default(); MAX_MFC_V6]),
        }
    }

    pub fn group_hold_time(&self) -> u64 {
        let t = (self.cfg.robustness.max(1) as u64)
            .saturating_mul(self.cfg.query_interval.max(1) as u64)
            .saturating_add(10);
        t.max(30)
    }

    fn find_downlink_by_ifindex(&self, ifindex: i32) -> Option<usize> {
        self.downs.iter().position(|d| d.ifindex == ifindex)
    }

    fn upstream_join_v4(&mut self, idx: usize, join: bool) {
        if self.up_sub4_fd < 0 {
            return;
        }
        let g = &mut self.groups4[idx];
        if join && g.upstream_joined {
            return;
        }
        if !join && !g.upstream_joined {
            return;
        }
        let gr = group_req::for_ipv4(self.up_ifindex as u32, g.grp);
        let opt = if join {
            MCAST_JOIN_GROUP
        } else {
            MCAST_LEAVE_GROUP
        };
        match setsockopt_val(self.up_sub4_fd, IPPROTO_IP, opt, &gr) {
            Ok(()) => g.upstream_joined = join,
            Err(e) if join && e.raw_os_error() == Some(EADDRINUSE) => g.upstream_joined = true,
            Err(_) if !join => g.upstream_joined = false,
            Err(_) => {}
        }
    }

    fn program_mfc_v4(&self, src: Ipv4Addr, grp: Ipv4Addr, down_mask: u32, del: bool) {
        if self.igmp_fd < 0 {
            return;
        }
        let mut mc = mfcctl::default();
        mc.mfcc_origin = ipv4_to_in_addr(src);
        mc.mfcc_mcastgrp = ipv4_to_in_addr(grp);
        mc.mfcc_parent = self.up_vif4;

        if !del && down_mask != 0 {
            for (i, dl) in self.downs.iter().enumerate() {
                if (down_mask & (1u32 << i)) != 0 {
                    let v = dl.vif4 as usize;
                    if v < mc.mfcc_ttls.len() {
                        mc.mfcc_ttls[v] = 1;
                    }
                }
            }
            let _ = setsockopt_val(self.igmp_fd, IPPROTO_IP, MRT_ADD_MFC, &mc);
        } else {
            let _ = setsockopt_val(self.igmp_fd, IPPROTO_IP, MRT_DEL_MFC, &mc);
        }
    }

    fn sync_group_mfcs_v4(&mut self, grp: Ipv4Addr, down_mask: u32) {
        for i in 0..MAX_MFC_V4 {
            if !self.mfcs4[i].used || self.mfcs4[i].grp != grp {
                continue;
            }
            let src = self.mfcs4[i].src;
            if down_mask == 0 {
                self.program_mfc_v4(src, grp, 0, true);
                self.mfcs4[i].used = false;
            } else {
                self.program_mfc_v4(src, grp, down_mask, false);
            }
        }
    }

    fn find_or_create_group_v4(&mut self, grp: Ipv4Addr, create: bool) -> Option<usize> {
        let mut free_idx = None;
        for i in 0..MAX_GROUPS_V4 {
            if self.groups4[i].used {
                if self.groups4[i].grp == grp {
                    return Some(i);
                }
            } else if free_idx.is_none() {
                free_idx = Some(i);
            }
        }
        if !create {
            return None;
        }
        let idx = free_idx?;
        self.groups4[idx] = GroupV4 {
            used: true,
            grp,
            down_mask: 0,
            expire_sec: [0; MAX_DOWNLINKS],
            upstream_joined: false,
        };
        Some(idx)
    }

    pub fn send_igmp_query(&self, dl_idx: usize, grp: Ipv4Addr, max_resp_code: u8) {
        if self.igmp_fd < 0 || dl_idx >= self.downs.len() {
            return;
        }
        let dl = &self.downs[dl_idx];
        let (pkt, qlen) = encode_igmp_query(
            grp,
            max_resp_code,
            self.cfg.force_igmpv2,
            self.cfg.robustness,
            self.cfg.query_interval,
        );

        let mreq = ip_mreqn {
            imr_multiaddr: ipv4_to_in_addr(Ipv4Addr::UNSPECIFIED),
            imr_address: ipv4_to_in_addr(dl.addr4),
            imr_ifindex: dl.ifindex,
        };
        let _ = setsockopt_val(self.igmp_fd, IPPROTO_IP, IP_MULTICAST_IF, &mreq);

        let dst_ip = if grp.is_unspecified() {
            Ipv4Addr::new(224, 0, 0, 1)
        } else {
            grp
        };
        let dst = sockaddr_in {
            sin_family: AF_INET as u16,
            sin_port: 0,
            sin_addr: ipv4_to_in_addr(dst_ip),
            sin_zero: [0; 8],
        };
        unsafe {
            libc_ffi::sendto(
                self.igmp_fd,
                pkt.as_ptr().cast::<c_void>(),
                qlen,
                0,
                (&dst as *const sockaddr_in).cast::<c_void>(),
                std::mem::size_of::<sockaddr_in>() as socklen_t,
            );
        }
    }

    fn handle_downlink_join_v4(&mut self, dl_idx: usize, grp: Ipv4Addr) {
        if !is_proxyable_v4_group(grp) {
            return;
        }
        let Some(idx) = self.find_or_create_group_v4(grp, true) else {
            return;
        };
        let old_mask = self.groups4[idx].down_mask;
        let hold = self.group_hold_time();
        self.groups4[idx].down_mask |= 1u32 << dl_idx;
        self.groups4[idx].expire_sec[dl_idx] = mono_sec().saturating_add(hold);
        let new_mask = self.groups4[idx].down_mask;
        let need_up = !self.groups4[idx].upstream_joined;
        if need_up {
            self.upstream_join_v4(idx, true);
        }
        if new_mask != old_mask {
            self.sync_group_mfcs_v4(grp, new_mask);
        }
    }

    fn handle_downlink_leave_v4(&mut self, dl_idx: usize, grp: Ipv4Addr) {
        let Some(idx) = self.find_or_create_group_v4(grp, false) else {
            return;
        };
        if (self.groups4[idx].down_mask & (1u32 << dl_idx)) == 0 {
            return;
        }
        if self.cfg.quickleave {
            self.groups4[idx].down_mask &= !(1u32 << dl_idx);
            self.groups4[idx].expire_sec[dl_idx] = 0;
            let new_mask = self.groups4[idx].down_mask;
            self.sync_group_mfcs_v4(grp, new_mask);
            if new_mask == 0 {
                self.upstream_join_v4(idx, false);
                self.groups4[idx].used = false;
            }
        } else {
            let short_exp = mono_sec().saturating_add(3);
            if self.groups4[idx].expire_sec[dl_idx] > short_exp {
                self.groups4[idx].expire_sec[dl_idx] = short_exp;
            }
            self.send_igmp_query(dl_idx, grp, 10);
        }
    }

    fn handle_nocache_v4(&mut self, vif: u8, src: Ipv4Addr, dst: Ipv4Addr) {
        if u16::from(vif) != self.up_vif4 || !is_proxyable_v4_group(dst) {
            return;
        }
        let Some(gidx) = self.find_or_create_group_v4(dst, false) else {
            return;
        };
        let down_mask = self.groups4[gidx].down_mask;
        if down_mask == 0 {
            return;
        }
        let mut slot = None;
        for i in 0..MAX_MFC_V4 {
            if self.mfcs4[i].used {
                if self.mfcs4[i].src == src && self.mfcs4[i].grp == dst {
                    slot = Some(i);
                    break;
                }
            } else if slot.is_none() {
                slot = Some(i);
            }
        }
        let Some(s) = slot else {
            return;
        };
        self.mfcs4[s] = MfcV4 {
            used: true,
            src,
            grp: dst,
            last_active_sec: mono_sec(),
            last_pkts: 0,
        };
        self.program_mfc_v4(src, dst, down_mask, false);
    }

    pub fn on_igmp_readable(&mut self) {
        let mut buf = [0u8; 2048];
        let mut cbuf = [0u8; 128];

        loop {
            cbuf.fill(0);
            let mut iov = iovec {
                iov_base: buf.as_mut_ptr().cast::<c_void>(),
                iov_len: buf.len(),
            };
            let mut msg = msghdr {
                msg_name: std::ptr::null_mut(),
                msg_namelen: 0,
                msg_iov: &mut iov,
                msg_iovlen: 1,
                msg_control: cbuf.as_mut_ptr().cast::<c_void>(),
                msg_controllen: cbuf.len(),
                msg_flags: 0,
            };
            let n = unsafe { libc_ffi::recvmsg(self.igmp_fd, &mut msg, MSG_DONTWAIT) };
            if n < 0 {
                let err = last_errno();
                if err == EAGAIN || err == EWOULDBLOCK || err == EINTR {
                    break;
                }
                break;
            }
            let rx_ifindex = parse_cmsg_ifindex(
                &cbuf,
                (msg.msg_controllen as usize) & 0xffff_ffff,
                IPPROTO_IP,
                IP_PKTINFO,
            );
            let pkt = &buf[..(n as usize)];
            if let Some(ev) = parse_igmp_packet(pkt) {
                match ev {
                    IgmpPacketEvent::KernelNocache { vif, src, dst } => {
                        self.handle_nocache_v4(vif, src, dst);
                    }
                    IgmpPacketEvent::Membership(actions) => {
                        if let Some(dl_idx) = self.find_downlink_by_ifindex(rx_ifindex) {
                            for act in actions {
                                match act {
                                    IgmpAction::Join(g) => self.handle_downlink_join_v4(dl_idx, g),
                                    IgmpAction::Leave(g) => self.handle_downlink_leave_v4(dl_idx, g),
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /* ==================== IPv6 MLDv1/v2 Support ==================== */

    fn upstream_join_v6(&mut self, idx: usize, join: bool) {
        if self.up_sub6_fd < 0 {
            return;
        }
        let g = &mut self.groups6[idx];
        if join && g.upstream_joined {
            return;
        }
        if !join && !g.upstream_joined {
            return;
        }
        let mr = ipv6_mreq {
            ipv6mr_multiaddr: ipv6_to_in6_addr(g.grp),
            ipv6mr_interface: self.up_ifindex as u32,
        };
        let opt = if join {
            IPV6_ADD_MEMBERSHIP
        } else {
            IPV6_DROP_MEMBERSHIP
        };
        match setsockopt_val(self.up_sub6_fd, IPPROTO_IPV6, opt, &mr) {
            Ok(()) => g.upstream_joined = join,
            Err(e) if join && e.raw_os_error() == Some(EADDRINUSE) => g.upstream_joined = true,
            Err(_) if !join => g.upstream_joined = false,
            Err(_) => {}
        }
    }

    fn program_mfc_v6(&self, src: Ipv6Addr, grp: Ipv6Addr, down_mask: u32, del: bool) {
        if self.mld_fd < 0 {
            return;
        }
        let mut mc = mf6cctl::default();
        mc.mf6cc_origin.sin6_family = AF_INET6 as u16;
        mc.mf6cc_origin.sin6_addr = ipv6_to_in6_addr(src);
        mc.mf6cc_mcastgrp.sin6_family = AF_INET6 as u16;
        mc.mf6cc_mcastgrp.sin6_addr = ipv6_to_in6_addr(grp);
        mc.mf6cc_parent = self.up_mif6;

        if !del && down_mask != 0 {
            for (i, dl) in self.downs.iter().enumerate() {
                if (down_mask & (1u32 << i)) != 0 {
                    mc.mf6cc_ifset.set(dl.mif6);
                }
            }
            let _ = setsockopt_val(self.mld_fd, IPPROTO_IPV6, MRT6_ADD_MFC, &mc);
        } else {
            let _ = setsockopt_val(self.mld_fd, IPPROTO_IPV6, MRT6_DEL_MFC, &mc);
        }
    }

    fn sync_group_mfcs_v6(&mut self, grp: Ipv6Addr, down_mask: u32) {
        for i in 0..MAX_MFC_V6 {
            if !self.mfcs6[i].used || self.mfcs6[i].grp != grp {
                continue;
            }
            let src = self.mfcs6[i].src;
            if down_mask == 0 {
                self.program_mfc_v6(src, grp, 0, true);
                self.mfcs6[i].used = false;
            } else {
                self.program_mfc_v6(src, grp, down_mask, false);
            }
        }
    }

    fn find_or_create_group_v6(&mut self, grp: Ipv6Addr, create: bool) -> Option<usize> {
        let mut free_idx = None;
        for i in 0..MAX_GROUPS_V6 {
            if self.groups6[i].used {
                if self.groups6[i].grp == grp {
                    return Some(i);
                }
            } else if free_idx.is_none() {
                free_idx = Some(i);
            }
        }
        if !create {
            return None;
        }
        let idx = free_idx?;
        self.groups6[idx] = GroupV6 {
            used: true,
            grp,
            down_mask: 0,
            expire_sec: [0; MAX_DOWNLINKS],
            upstream_joined: false,
        };
        Some(idx)
    }

    pub fn send_mld_query(&self, dl_idx: usize, grp: Ipv6Addr, max_resp_ms: u16) {
        if self.mld_fd < 0 || dl_idx >= self.downs.len() {
            return;
        }
        let dl = &self.downs[dl_idx];
        let Some(ll) = dl.addr6_ll else {
            return;
        };
        if dl.ifindex <= 0 {
            return;
        }

        let mut pkt = encode_mldv2_query(
            grp,
            max_resp_ms,
            self.cfg.robustness,
            self.cfg.query_interval,
        );

        let dst_ip = if grp.is_unspecified() {
            Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1)
        } else {
            grp
        };
        let mut dst = sockaddr_in6 {
            sin6_family: AF_INET6 as u16,
            sin6_port: 0,
            sin6_flowinfo: 0,
            sin6_addr: ipv6_to_in6_addr(dst_ip),
            sin6_scope_id: dl.ifindex as u32,
        };

        let mut iov = iovec {
            iov_base: pkt.as_mut_ptr().cast::<c_void>(),
            iov_len: pkt.len(),
        };

        #[repr(align(8))]
        struct AlignedCmsg([u8; cmsg_space(std::mem::size_of::<in6_pktinfo>())]);
        let mut cmsg_buf = AlignedCmsg([0u8; cmsg_space(std::mem::size_of::<in6_pktinfo>())]);

        let cm = cmsghdr {
            cmsg_len: cmsg_len(std::mem::size_of::<in6_pktinfo>()),
            cmsg_level: IPPROTO_IPV6,
            cmsg_type: IPV6_PKTINFO,
        };
        let pi = in6_pktinfo {
            ipi6_addr: ipv6_to_in6_addr(ll),
            ipi6_ifindex: dl.ifindex as u32,
        };
        unsafe {
            std::ptr::write(cmsg_buf.0.as_mut_ptr().cast::<cmsghdr>(), cm);
            let data_off = cmsg_align(std::mem::size_of::<cmsghdr>());
            std::ptr::write_unaligned(
                cmsg_buf.0.as_mut_ptr().add(data_off).cast::<in6_pktinfo>(),
                pi,
            );
        }

        let msg = msghdr {
            msg_name: (&mut dst as *mut sockaddr_in6).cast::<c_void>(),
            msg_namelen: std::mem::size_of::<sockaddr_in6>() as socklen_t,
            msg_iov: &mut iov,
            msg_iovlen: 1,
            msg_control: cmsg_buf.0.as_mut_ptr().cast::<c_void>(),
            msg_controllen: cmsg_buf.0.len(),
            msg_flags: 0,
        };
        unsafe {
            libc_ffi::sendmsg(self.mld_fd, &msg, MSG_DONTWAIT);
        }
    }

    fn handle_downlink_join_v6(&mut self, dl_idx: usize, grp: Ipv6Addr) {
        if !is_proxyable_v6_group(grp, self.cfg.ipv6_min_scope) {
            return;
        }
        let Some(idx) = self.find_or_create_group_v6(grp, true) else {
            return;
        };
        let old_mask = self.groups6[idx].down_mask;
        let hold = self.group_hold_time();
        self.groups6[idx].down_mask |= 1u32 << dl_idx;
        self.groups6[idx].expire_sec[dl_idx] = mono_sec().saturating_add(hold);
        let new_mask = self.groups6[idx].down_mask;
        if !self.groups6[idx].upstream_joined {
            self.upstream_join_v6(idx, true);
        }
        if new_mask != old_mask {
            self.sync_group_mfcs_v6(grp, new_mask);
        }
    }

    fn handle_downlink_leave_v6(&mut self, dl_idx: usize, grp: Ipv6Addr) {
        let Some(idx) = self.find_or_create_group_v6(grp, false) else {
            return;
        };
        if (self.groups6[idx].down_mask & (1u32 << dl_idx)) == 0 {
            return;
        }
        if self.cfg.quickleave {
            self.groups6[idx].down_mask &= !(1u32 << dl_idx);
            self.groups6[idx].expire_sec[dl_idx] = 0;
            let new_mask = self.groups6[idx].down_mask;
            self.sync_group_mfcs_v6(grp, new_mask);
            if new_mask == 0 {
                self.upstream_join_v6(idx, false);
                self.groups6[idx].used = false;
            }
        } else {
            let short_exp = mono_sec().saturating_add(3);
            if self.groups6[idx].expire_sec[dl_idx] > short_exp {
                self.groups6[idx].expire_sec[dl_idx] = short_exp;
            }
            if self.downs[dl_idx].addr6_ll.is_none() {
                self.downs[dl_idx].addr6_ll = fetch_iface_ipv6_ll(&self.downs[dl_idx].name);
            }
            self.send_mld_query(dl_idx, grp, 1000);
        }
    }

    pub fn on_mld_readable(&mut self) {
        if self.mld_fd < 0 {
            return;
        }
        let mut buf = [0u8; 2048];
        let mut cbuf = [0u8; 128];

        loop {
            cbuf.fill(0);
            let mut iov = iovec {
                iov_base: buf.as_mut_ptr().cast::<c_void>(),
                iov_len: buf.len(),
            };
            let mut msg = msghdr {
                msg_name: std::ptr::null_mut(),
                msg_namelen: 0,
                msg_iov: &mut iov,
                msg_iovlen: 1,
                msg_control: cbuf.as_mut_ptr().cast::<c_void>(),
                msg_controllen: cbuf.len(),
                msg_flags: 0,
            };
            let n = unsafe { libc_ffi::recvmsg(self.mld_fd, &mut msg, MSG_DONTWAIT) };
            if n < 0 {
                break;
            }
            let pkt = &buf[..(n as usize)];
            if let Some(ev) = parse_mld_packet(pkt) {
                match ev {
                    MldPacketEvent::KernelNocache { mif, src, dst } => {
                        if mif == self.up_mif6 {
                            if let Some(gidx) = self.find_or_create_group_v6(dst, false) {
                                let down_mask = self.groups6[gidx].down_mask;
                                if down_mask != 0 {
                                    let mut slot = None;
                                    for i in 0..MAX_MFC_V6 {
                                        if self.mfcs6[i].used {
                                            if self.mfcs6[i].src == src && self.mfcs6[i].grp == dst {
                                                slot = Some(i);
                                                break;
                                            }
                                        } else if slot.is_none() {
                                            slot = Some(i);
                                        }
                                    }
                                    if let Some(s) = slot {
                                        self.mfcs6[s] = MfcV6 {
                                            used: true,
                                            src,
                                            grp: dst,
                                            last_active_sec: mono_sec(),
                                        };
                                        self.program_mfc_v6(src, dst, down_mask, false);
                                    }
                                }
                            }
                        }
                    }
                    MldPacketEvent::Membership(actions) => {
                        let rx_ifindex = parse_cmsg_ifindex(
                            &cbuf,
                            (msg.msg_controllen as usize) & 0xffff_ffff,
                            IPPROTO_IPV6,
                            IPV6_PKTINFO,
                        );
                        if let Some(dl_idx) = self.find_downlink_by_ifindex(rx_ifindex) {
                            for act in actions {
                                match act {
                                    MldAction::Join(g) => self.handle_downlink_join_v6(dl_idx, g),
                                    MldAction::Leave(g) => self.handle_downlink_leave_v6(dl_idx, g),
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    pub fn setup_ipv4_mroute(&mut self) -> Result<(), String> {
        let one: c_int = 1;
        let ttl: u8 = 1;
        let loop_off: u8 = 0;

        let fd = unsafe {
            libc_ffi::socket(AF_INET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_IGMP)
        };
        if fd < 0 {
            let msg = format!("socket(IPPROTO_IGMP) failed: {}", std::io::Error::last_os_error());
            syslog_msg(LOG_ERR, &msg);
            return Err(msg);
        }
        self.igmp_fd = fd;

        if let Err(e) = setsockopt_val(self.igmp_fd, IPPROTO_IP, MRT_INIT, &one) {
            let msg = format!("MRT_INIT failed (another multicast daemon running?): {e}");
            syslog_msg(LOG_ERR, &msg);
            return Err(msg);
        }
        let _ = setsockopt_val(self.igmp_fd, IPPROTO_IP, IP_PKTINFO, &one);
        let _ = setsockopt_val(self.igmp_fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl);
        let _ = setsockopt_val(self.igmp_fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop_off);
        let _ = setsockopt_bytes(self.igmp_fd, IPPROTO_IP, IP_OPTIONS, &IPV4_ROUTER_ALERT_OPT);

        let sub_fd =
            unsafe { libc_ffi::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
        if sub_fd < 0 {
            return Err("socket(up_sub4) failed".to_string());
        }
        self.up_sub4_fd = sub_fd;

        // VIF 0 = uplink (using VIFF_USE_IFINDEX so unnumbered mcast VLANs work)
        self.up_vif4 = 0;
        let mut vc = vifctl::default();
        vc.vifc_vifi = self.up_vif4;
        vc.vifc_flags = VIFF_USE_IFINDEX;
        vc.vifc_threshold = 1;
        vc.vifc_lcl_ifindex = self.up_ifindex;
        if let Err(e) = setsockopt_val(self.igmp_fd, IPPROTO_IP, MRT_ADD_VIF, &vc) {
            let msg = format!("MRT_ADD_VIF uplink {} failed: {e}", self.cfg.up_name);
            syslog_msg(LOG_ERR, &msg);
            return Err(msg);
        }

        // VIF 1..N = downlinks + join All-Routers (224.0.0.2) & IGMPv3 (224.0.0.22)
        let router_grps = [Ipv4Addr::new(224, 0, 0, 2), Ipv4Addr::new(224, 0, 0, 22)];
        for i in 0..self.downs.len() {
            self.downs[i].vif4 = (i + 1) as vifi_t;
            self.downs[i].addr4 = fetch_iface_ipv4(&self.downs[i].name);

            let mut dvc = vifctl::default();
            dvc.vifc_vifi = self.downs[i].vif4;
            dvc.vifc_flags = VIFF_USE_IFINDEX;
            dvc.vifc_threshold = 1;
            dvc.vifc_lcl_ifindex = self.downs[i].ifindex;
            if let Err(e) = setsockopt_val(self.igmp_fd, IPPROTO_IP, MRT_ADD_VIF, &dvc) {
                let msg = format!("MRT_ADD_VIF downlink {} failed: {e}", self.downs[i].name);
                syslog_msg(LOG_ERR, &msg);
                return Err(msg);
            }

            for grp in router_grps {
                let mr = ip_mreqn {
                    imr_multiaddr: ipv4_to_in_addr(grp),
                    imr_address: ipv4_to_in_addr(Ipv4Addr::UNSPECIFIED),
                    imr_ifindex: self.downs[i].ifindex,
                };
                let _ = setsockopt_val(self.igmp_fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mr);
            }
        }

        let mut ev = epoll_event {
            events: EPOLLIN,
            pad: 0,
            data: self.igmp_fd as u64,
        };
        if unsafe { libc_ffi::epoll_ctl(self.ep_fd, EPOLL_CTL_ADD, self.igmp_fd, &mut ev) } < 0 {
            return Err("epoll_ctl(igmp_fd) failed".to_string());
        }
        Ok(())
    }

    pub fn setup_ipv6_mroute(&mut self) {
        if self.cfg.ipv6_min_scope == 0 {
            return;
        }
        let one: c_int = 1;
        let fd = unsafe {
            libc_ffi::socket(
                AF_INET6,
                SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC,
                IPPROTO_ICMPV6,
            )
        };
        if fd < 0 {
            return;
        }
        if setsockopt_val(fd, IPPROTO_IPV6, MRT6_INIT, &one).is_err() {
            unsafe { libc_ffi::close(fd) };
            return;
        }
        self.mld_fd = fd;

        let _ = setsockopt_val(self.mld_fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &one);
        // RFC 3810 §6.2: MLD queries MUST have Hop Limit=1 and Hop-by-Hop Router Alert (MLD=0)
        let hops: c_int = 1;
        let loop_off: c_int = 0;
        let _ = setsockopt_val(self.mld_fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops);
        let _ = setsockopt_val(self.mld_fd, IPPROTO_IPV6, IPV6_MULTICAST_LOOP, &loop_off);
        let _ = setsockopt_bytes(
            self.mld_fd,
            IPPROTO_IPV6,
            IPV6_HOPOPTS,
            &IPV6_HBH_ROUTER_ALERT_MLD,
        );

        self.up_sub6_fd =
            unsafe { libc_ffi::socket(AF_INET6, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };

        self.up_mif6 = 0;
        let mut mc = mif6ctl::default();
        mc.mif6c_mifi = self.up_mif6;
        mc.vifc_threshold = 1;
        mc.mif6c_pifi = self.up_ifindex as u16;
        if setsockopt_val(self.mld_fd, IPPROTO_IPV6, MRT6_ADD_MIF, &mc).is_err() {
            if self.up_sub6_fd >= 0 {
                unsafe { libc_ffi::close(self.up_sub6_fd) };
                self.up_sub6_fd = -1;
            }
            unsafe { libc_ffi::close(self.mld_fd) };
            self.mld_fd = -1;
            return;
        }

        let mld2_rtrs = in6_addr {
            s6_addr: Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x16).octets(),
        };
        let mld1_rtrs = in6_addr {
            s6_addr: Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x02).octets(),
        };

        for i in 0..self.downs.len() {
            self.downs[i].mif6 = (i + 1) as mifi_t;
            self.downs[i].addr6_ll = fetch_iface_ipv6_ll(&self.downs[i].name);

            let mut dmc = mif6ctl::default();
            dmc.mif6c_mifi = self.downs[i].mif6;
            dmc.vifc_threshold = 1;
            dmc.mif6c_pifi = self.downs[i].ifindex as u16;
            let _ = setsockopt_val(self.mld_fd, IPPROTO_IPV6, MRT6_ADD_MIF, &dmc);

            for maddr in [mld2_rtrs, mld1_rtrs] {
                let mr = ipv6_mreq {
                    ipv6mr_multiaddr: maddr,
                    ipv6mr_interface: self.downs[i].ifindex as u32,
                };
                let _ = setsockopt_val(self.mld_fd, IPPROTO_IPV6, IPV6_ADD_MEMBERSHIP, &mr);
            }
        }

        let mut ev = epoll_event {
            events: EPOLLIN,
            pad: 0,
            data: self.mld_fd as u64,
        };
        unsafe {
            libc_ffi::epoll_ctl(self.ep_fd, EPOLL_CTL_ADD, self.mld_fd, &mut ev);
        }
    }

    pub fn render_status_json(&mut self) -> String {
        let now = mono_sec();
        let mut active_grp: u64 = 0;
        let mut active_mfc: u64 = 0;
        let mut total_pkts: u64 = 0;
        let mut total_bytes: u64 = 0;

        for i in 0..MAX_GROUPS_V4 {
            if self.groups4[i].used && self.groups4[i].down_mask != 0 {
                active_grp += 1;
            }
        }
        for i in 0..MAX_GROUPS_V6 {
            if self.groups6[i].used && self.groups6[i].down_mask != 0 {
                active_grp += 1;
            }
        }

        let mut w = JsonWriter::with_capacity(2048);
        w.begin_obj();
        w.kv_bool("running", true);
        w.kv_i64("pid", i64::from(unsafe { libc_ffi::getpid() }));
        w.kv_u64("uptime", now.saturating_sub(self.start_mono));
        w.kv_str("uplink", &self.cfg.up_name);

        w.key_arr("downlinks");
        for dl in &self.downs {
            w.val_str(&dl.name);
        }
        w.end_arr();

        w.kv_i64("igmp_version", if self.cfg.force_igmpv2 { 2 } else { 3 });
        w.kv_bool("quickleave", self.cfg.quickleave);
        w.kv_bool("ipv6_enabled", self.cfg.ipv6_min_scope > 0);

        w.key_arr("groups");
        for i in 0..MAX_GROUPS_V4 {
            if !self.groups4[i].used || self.groups4[i].down_mask == 0 {
                continue;
            }
            w.begin_obj();
            w.kv_str("family", "ipv4");
            w.kv_str("group", &self.groups4[i].grp.to_string());
            w.key_arr("downlinks");
            for (d, dl) in self.downs.iter().enumerate() {
                if (self.groups4[i].down_mask & (1u32 << d)) != 0 {
                    w.val_str(&dl.name);
                }
            }
            w.end_arr();
            w.end_obj();
        }
        for i in 0..MAX_GROUPS_V6 {
            if !self.groups6[i].used || self.groups6[i].down_mask == 0 {
                continue;
            }
            w.begin_obj();
            w.kv_str("family", "ipv6");
            w.kv_str("group", &self.groups6[i].grp.to_string());
            w.key_arr("downlinks");
            for (d, dl) in self.downs.iter().enumerate() {
                if (self.groups6[i].down_mask & (1u32 << d)) != 0 {
                    w.val_str(&dl.name);
                }
            }
            w.end_arr();
            w.end_obj();
        }
        w.end_arr();

        w.key_arr("routes");
        for i in 0..MAX_MFC_V4 {
            if !self.mfcs4[i].used {
                continue;
            }
            let mut req = sioc_sg_req {
                src: ipv4_to_in_addr(self.mfcs4[i].src),
                grp: ipv4_to_in_addr(self.mfcs4[i].grp),
                pktcnt: 0,
                bytecnt: 0,
                wrong_if: 0,
            };
            let mut pkts: u64 = 0;
            let mut bytes: u64 = 0;
            if self.igmp_fd >= 0 && libc_ffi::ioctl_ptr(self.igmp_fd, SIOCGETSGCNT, &mut req).is_ok() {
                pkts = req.pktcnt as u64;
                bytes = req.bytecnt as u64;
                if pkts > self.mfcs4[i].last_pkts {
                    self.mfcs4[i].last_pkts = pkts;
                    self.mfcs4[i].last_active_sec = now;
                }
            }
            total_pkts = total_pkts.saturating_add(pkts);
            total_bytes = total_bytes.saturating_add(bytes);
            active_mfc += 1;

            w.begin_obj();
            w.kv_str("family", "ipv4");
            w.kv_str("source", &self.mfcs4[i].src.to_string());
            w.kv_str("group", &self.mfcs4[i].grp.to_string());
            w.kv_u64("packets", pkts);
            w.kv_u64("bytes", bytes);
            w.end_obj();
        }
        w.end_arr();

        w.kv_u64("active_groups", active_grp);
        w.kv_u64("active_routes", active_mfc);
        w.kv_u64("total_packets", total_pkts);
        w.kv_u64("total_bytes", total_bytes);
        w.end_obj();

        let mut s = w.into_string();
        s.push('\n');
        s
    }

    pub fn write_status_json(&mut self) {
        if self.cfg.status_path.is_empty() {
            return;
        }
        let payload = self.render_status_json();
        let tmp_path = format!("{}.tmp", self.cfg.status_path);
        if fs::write(&tmp_path, payload.as_bytes()).is_ok() {
            let _ = fs::rename(&tmp_path, &self.cfg.status_path);
        }
    }

    pub fn on_periodic_tick(&mut self) {
        let mut expirations: u64 = 0;
        let rd = unsafe {
            libc_ffi::read(
                self.tmr_fd,
                (&mut expirations as *mut u64).cast::<c_void>(),
                std::mem::size_of::<u64>(),
            )
        };
        if rd < 0 {
            return;
        }

        let now = mono_sec();

        // 1. Periodic IGMP & MLD General Queries on downlinks
        if now >= self.next_query_sec {
            for d in 0..self.downs.len() {
                self.downs[d].addr4 = fetch_iface_ipv4(&self.downs[d].name);
                self.send_igmp_query(d, Ipv4Addr::UNSPECIFIED, 100);
                if self.mld_fd >= 0 {
                    self.downs[d].addr6_ll = fetch_iface_ipv6_ll(&self.downs[d].name);
                    self.send_mld_query(d, Ipv6Addr::UNSPECIFIED, 10000);
                }
            }
            if self.startup_queries_left > 0 {
                self.startup_queries_left -= 1;
                self.next_query_sec = now.saturating_add(5);
            } else {
                self.next_query_sec = now.saturating_add(self.cfg.query_interval.max(10) as u64);
            }
        }

        // 2. Expire stale IPv4 group memberships & idle MFC entries
        for i in 0..MAX_GROUPS_V4 {
            if !self.groups4[i].used {
                continue;
            }
            let old_mask = self.groups4[i].down_mask;
            for d in 0..self.downs.len() {
                if (self.groups4[i].down_mask & (1u32 << d)) != 0
                    && now >= self.groups4[i].expire_sec[d]
                {
                    self.groups4[i].down_mask &= !(1u32 << d);
                }
            }
            let new_mask = self.groups4[i].down_mask;
            if new_mask != old_mask {
                let grp = self.groups4[i].grp;
                self.sync_group_mfcs_v4(grp, new_mask);
                if new_mask == 0 {
                    self.upstream_join_v4(i, false);
                    self.groups4[i].used = false;
                }
            }
        }

        for i in 0..MAX_MFC_V4 {
            if self.mfcs4[i].used && now > self.mfcs4[i].last_active_sec.saturating_add(300) {
                let src = self.mfcs4[i].src;
                let grp = self.mfcs4[i].grp;
                self.program_mfc_v4(src, grp, 0, true);
                self.mfcs4[i].used = false;
            }
        }

        // 3. Expire stale IPv6 group memberships
        for i in 0..MAX_GROUPS_V6 {
            if !self.groups6[i].used {
                continue;
            }
            let old_mask = self.groups6[i].down_mask;
            for d in 0..self.downs.len() {
                if (self.groups6[i].down_mask & (1u32 << d)) != 0
                    && now >= self.groups6[i].expire_sec[d]
                {
                    self.groups6[i].down_mask &= !(1u32 << d);
                }
            }
            let new_mask = self.groups6[i].down_mask;
            if new_mask != old_mask {
                let grp = self.groups6[i].grp;
                self.sync_group_mfcs_v6(grp, new_mask);
                if new_mask == 0 {
                    self.upstream_join_v6(i, false);
                    self.groups6[i].used = false;
                }
            }
        }

        self.write_status_json();
    }

    pub fn cleanup(&mut self) {
        if !self.cfg.status_path.is_empty() {
            let _ = fs::remove_file(&self.cfg.status_path);
        }
        if self.igmp_fd >= 0 {
            unsafe {
                libc_ffi::setsockopt(self.igmp_fd, IPPROTO_IP, MRT_DONE, std::ptr::null(), 0);
                libc_ffi::close(self.igmp_fd);
            }
            self.igmp_fd = -1;
        }
        if self.up_sub4_fd >= 0 {
            unsafe { libc_ffi::close(self.up_sub4_fd) };
            self.up_sub4_fd = -1;
        }
        if self.mld_fd >= 0 {
            unsafe {
                libc_ffi::setsockopt(self.mld_fd, IPPROTO_IPV6, MRT6_DONE, std::ptr::null(), 0);
                libc_ffi::close(self.mld_fd);
            }
            self.mld_fd = -1;
        }
        if self.up_sub6_fd >= 0 {
            unsafe { libc_ffi::close(self.up_sub6_fd) };
            self.up_sub6_fd = -1;
        }
        if self.tmr_fd >= 0 {
            unsafe { libc_ffi::close(self.tmr_fd) };
            self.tmr_fd = -1;
        }
        if self.ep_fd >= 0 {
            unsafe { libc_ffi::close(self.ep_fd) };
            self.ep_fd = -1;
        }
    }
}

impl Drop for OmcRuntime {
    fn drop(&mut self) {
        self.cleanup();
    }
}
