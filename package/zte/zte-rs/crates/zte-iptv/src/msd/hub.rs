// SPDX-License-Identifier: GPL-2.0-only
//! Multicast / IGMP / FCC channel hub socket management and batch `recvmmsg`
//! ingestion for `zte-iptv-msd`.

use std::net::Ipv4Addr;
use std::os::raw::{c_int, c_uint, c_void};

use zte_sys::libc_ffi::{
    self, epoll_event, iovec, ip_mreqn, msghdr, sockaddr_in, socklen_t, AF_INET, EPOLLIN,
    EPOLL_CTL_ADD, EPOLL_CTL_DEL, IP_ADD_MEMBERSHIP, IP_DROP_MEMBERSHIP, SOCK_CLOEXEC, SOCK_DGRAM,
    SOCK_NONBLOCK, SOL_SOCKET, SO_RCVBUF, SO_REUSEADDR, SO_REUSEPORT,
};

use crate::msd::proto::{
    encode_fcc_request, encode_fcc_term, ep_make_token, parse_fcc_rtcp, strip_rtp_payload, EpKind,
    FccRtcpMsg, FccState, RingBuffer, BATCH_PKTS, MAX_UDP_PKT,
};
use crate::net_ffi::{
    bind_to_device, group_req, ipv4_to_in_addr, mmsghdr, recv, recvmmsg, setsockopt_val,
    syslog_msg, EADDRINUSE, IPPROTO_IP, IP_MULTICAST_ALL, LOG_INFO, LOG_NOTICE, LOG_WARNING,
    MCAST_JOIN_GROUP, MCAST_LEAVE_GROUP, MSG_DONTWAIT,
};

/// Reusable heap-allocated `recvmmsg` batch storage (zero static BSS overhead).
pub struct RxBatch {
    pub bufs: Box<[[u8; MAX_UDP_PKT]]>,
    pub iovs: Box<[iovec]>,
    pub msgs: Box<[mmsghdr]>,
}

impl RxBatch {
    pub fn new() -> Self {
        let mut bufs = vec![[0u8; MAX_UDP_PKT]; BATCH_PKTS].into_boxed_slice();
        let mut iovs = vec![iovec::default(); BATCH_PKTS].into_boxed_slice();
        let zero_msg = mmsghdr {
            msg_hdr: msghdr {
                msg_name: std::ptr::null_mut(),
                msg_namelen: 0,
                msg_iov: std::ptr::null_mut(),
                msg_iovlen: 0,
                msg_control: std::ptr::null_mut(),
                msg_controllen: 0,
                msg_flags: 0,
            },
            msg_len: 0,
        };
        let mut msgs = vec![zero_msg; BATCH_PKTS].into_boxed_slice();

        for i in 0..BATCH_PKTS {
            iovs[i].iov_base = bufs[i].as_mut_ptr().cast::<c_void>();
            iovs[i].iov_len = MAX_UDP_PKT;
            msgs[i].msg_hdr.msg_iov = &mut iovs[i] as *mut iovec;
            msgs[i].msg_hdr.msg_iovlen = 1;
        }
        Self { bufs, iovs, msgs }
    }

    /// Re-anchor pointers safely (since Box storage addresses stay stable, calling this
    /// ensures strict provenance before calling `recvmmsg`).
    pub fn recv_batch(&mut self, fd: c_int) -> c_int {
        for i in 0..BATCH_PKTS {
            self.iovs[i].iov_base = self.bufs[i].as_mut_ptr().cast::<c_void>();
            self.iovs[i].iov_len = MAX_UDP_PKT;
            self.msgs[i].msg_hdr.msg_iov = &mut self.iovs[i] as *mut iovec;
            self.msgs[i].msg_hdr.msg_iovlen = 1;
            self.msgs[i].msg_hdr.msg_flags = 0;
            self.msgs[i].msg_len = 0;
        }
        unsafe {
            recvmmsg(
                fd,
                self.msgs.as_mut_ptr(),
                BATCH_PKTS as c_uint,
                MSG_DONTWAIT,
                std::ptr::null_mut(),
            )
        }
    }
}

pub struct ChannelHub {
    pub slot: usize,
    pub mcast_addr: Ipv4Addr,
    pub mcast_port: u16,
    pub fcc_srv_addr: Option<Ipv4Addr>,
    pub fcc_srv_port: u16,

    pub fcc_st: FccState,
    pub mcast_fd: c_int,
    pub igmp_fd: c_int,
    pub fcc_rtp_fd: c_int,
    pub fcc_rtcp_fd: c_int,
    pub fcc_cli_port: u16,
    pub mcast_gen: u64,
    pub fcc_rtp_gen: u64,
    pub fcc_rtcp_gen: u64,

    pub mcast_joined: bool,
    pub have_seq: bool,
    pub last_seq: u16,
    pub fcc_redirects: i32,
    pub fcc_start_ms: u64,
    pub fcc_fallback_ms: u64,
    pub next_rejoin_ms: u64,
    pub next_join_retry_ms: u64,
    pub join_fail_count: i32,

    pub ring: RingBuffer,
    pub total_bytes: u64,
    pub window_bytes: u64,
    pub bitrate_kbps: u32,

    pub client_slots: Vec<usize>,
    pub pending_tx_bytes: usize,
    pub pending_since_ms: u64,
}

impl ChannelHub {
    pub fn new(
        slot: usize,
        mcast_addr: Ipv4Addr,
        mcast_port: u16,
        fcc_srv_addr: Option<Ipv4Addr>,
        fcc_srv_port: u16,
        ring_bytes: usize,
    ) -> Self {
        Self {
            slot,
            mcast_addr,
            mcast_port,
            fcc_srv_addr,
            fcc_srv_port,
            fcc_st: FccState::Off,
            mcast_fd: -1,
            igmp_fd: -1,
            fcc_rtp_fd: -1,
            fcc_rtcp_fd: -1,
            fcc_cli_port: 0,
            mcast_gen: 0,
            fcc_rtp_gen: 0,
            fcc_rtcp_gen: 0,
            mcast_joined: false,
            have_seq: false,
            last_seq: 0,
            fcc_redirects: 0,
            fcc_start_ms: 0,
            fcc_fallback_ms: 0,
            next_rejoin_ms: 0,
            next_join_retry_ms: 0,
            join_fail_count: 0,
            ring: RingBuffer::new(ring_bytes),
            total_bytes: 0,
            window_bytes: 0,
            bitrate_kbps: 0,
            client_slots: Vec::with_capacity(4),
            pending_tx_bytes: 0,
            pending_since_ms: 0,
        }
    }

    pub fn attach_client(&mut self, c_slot: usize) {
        if !self.client_slots.contains(&c_slot) {
            self.client_slots.push(c_slot);
        }
    }

    pub fn detach_client(&mut self, c_slot: usize) {
        if let Some(pos) = self.client_slots.iter().position(|&s| s == c_slot) {
            self.client_slots.swap_remove(pos);
        }
    }

    pub fn append_ts(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.ring.write_bytes(data);
        let n = data.len() as u64;
        self.total_bytes = self.total_bytes.saturating_add(n);
        self.window_bytes = self.window_bytes.saturating_add(n);
    }

    pub fn close_fcc(&mut self, ep_fd: c_int, send_term: bool) {
        if send_term && self.fcc_rtcp_fd >= 0 {
            if let Some(srv_ip) = self.fcc_srv_addr {
                let pkt = encode_fcc_term(self.mcast_addr, self.have_seq, self.last_seq);
                let dst = sockaddr_in {
                    sin_family: AF_INET as u16,
                    sin_port: self.fcc_srv_port.to_be(),
                    sin_addr: ipv4_to_in_addr(srv_ip),
                    sin_zero: [0; 8],
                };
                unsafe {
                    libc_ffi::sendto(
                        self.fcc_rtcp_fd,
                        pkt.as_ptr().cast::<c_void>(),
                        pkt.len(),
                        MSG_DONTWAIT,
                        (&dst as *const sockaddr_in).cast::<c_void>(),
                        std::mem::size_of::<sockaddr_in>() as socklen_t,
                    );
                }
            }
        }
        if self.fcc_rtp_fd >= 0 {
            unsafe {
                libc_ffi::epoll_ctl(ep_fd, EPOLL_CTL_DEL, self.fcc_rtp_fd, std::ptr::null_mut());
                libc_ffi::close(self.fcc_rtp_fd);
            }
            self.fcc_rtp_fd = -1;
        }
        self.fcc_rtp_gen = 0;
        if self.fcc_rtcp_fd >= 0 {
            unsafe {
                libc_ffi::epoll_ctl(ep_fd, EPOLL_CTL_DEL, self.fcc_rtcp_fd, std::ptr::null_mut());
                libc_ffi::close(self.fcc_rtcp_fd);
            }
            self.fcc_rtcp_fd = -1;
        }
        self.fcc_rtcp_gen = 0;
    }

    pub fn send_fcc_request(&self) {
        let Some(srv_ip) = self.fcc_srv_addr else {
            return;
        };
        if self.fcc_rtcp_fd < 0 {
            return;
        }
        let pkt = encode_fcc_request(self.mcast_addr, self.mcast_port, self.fcc_cli_port);
        let dst = sockaddr_in {
            sin_family: AF_INET as u16,
            sin_port: self.fcc_srv_port.to_be(),
            sin_addr: ipv4_to_in_addr(srv_ip),
            sin_zero: [0; 8],
        };
        unsafe {
            libc_ffi::sendto(
                self.fcc_rtcp_fd,
                pkt.as_ptr().cast::<c_void>(),
                pkt.len(),
                MSG_DONTWAIT,
                (&dst as *const sockaddr_in).cast::<c_void>(),
                std::mem::size_of::<sockaddr_in>() as socklen_t,
            );
        }
    }

    pub fn join_igmp_control(
        &mut self,
        igmp_ifname: &str,
        mcast_ifname: &str,
        igmp_ifindex: i32,
    ) -> Result<(), ()> {
        if self.igmp_fd >= 0 {
            return Ok(());
        }
        if igmp_ifname.is_empty() || igmp_ifname == mcast_ifname || igmp_ifindex <= 0 {
            return Ok(());
        }
        let fd = unsafe { libc_ffi::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(());
        }
        if let Err(e) = bind_to_device(fd, igmp_ifname) {
            syslog_msg(LOG_WARNING, &format!("IGMP control bind({igmp_ifname}) failed: {e}"));
            unsafe { libc_ffi::close(fd) };
            return Err(());
        }
        let mr = ip_mreqn {
            imr_multiaddr: ipv4_to_in_addr(self.mcast_addr),
            imr_address: ipv4_to_in_addr(Ipv4Addr::UNSPECIFIED),
            imr_ifindex: igmp_ifindex,
        };
        if let Err(e) = setsockopt_val(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mr) {
            if e.raw_os_error() != Some(EADDRINUSE) {
                syslog_msg(
                    LOG_WARNING,
                    &format!("IGMP control join {} on {} failed: {e}", self.mcast_addr, igmp_ifname),
                );
                unsafe { libc_ffi::close(fd) };
                return Err(());
            }
        }
        self.igmp_fd = fd;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn join_multicast(
        &mut self,
        ep_fd: c_int,
        mcast_ifname: &str,
        mcast_ifindex: i32,
        igmp_ifname: &str,
        igmp_ifindex: i32,
        rcvbuf_bytes: i32,
        rejoin_sec: i32,
        next_gen: impl FnOnce() -> u64,
    ) -> Result<(), ()> {
        let mut created_fd = false;
        if self.mcast_joined && self.mcast_fd >= 0 {
            if self.igmp_fd < 0 {
                let _ = self.join_igmp_control(igmp_ifname, mcast_ifname, igmp_ifindex);
            }
            return Ok(());
        }

        if self.mcast_fd < 0 {
            let fd =
                unsafe { libc_ffi::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
            if fd < 0 {
                return Err(());
            }
            let one: c_int = 1;
            let zero: c_int = 0;
            let _ = setsockopt_val(fd, SOL_SOCKET, SO_REUSEADDR, &one);
            let _ = setsockopt_val(fd, SOL_SOCKET, SO_REUSEPORT, &one);
            let _ = setsockopt_val(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf_bytes);
            let _ = setsockopt_val(fd, IPPROTO_IP, IP_MULTICAST_ALL, &zero);
            if !mcast_ifname.is_empty() {
                let _ = bind_to_device(fd, mcast_ifname);
            }

            let mut baddr = sockaddr_in {
                sin_family: AF_INET as u16,
                sin_port: self.mcast_port.to_be(),
                sin_addr: ipv4_to_in_addr(self.mcast_addr),
                sin_zero: [0; 8],
            };
            let bind_rc = unsafe {
                libc_ffi::bind(
                    fd,
                    (&baddr as *const sockaddr_in).cast::<c_void>(),
                    std::mem::size_of::<sockaddr_in>() as socklen_t,
                )
            };
            if bind_rc < 0 {
                baddr.sin_addr = ipv4_to_in_addr(Ipv4Addr::UNSPECIFIED);
                let bind_any = unsafe {
                    libc_ffi::bind(
                        fd,
                        (&baddr as *const sockaddr_in).cast::<c_void>(),
                        std::mem::size_of::<sockaddr_in>() as socklen_t,
                    )
                };
                if bind_any < 0 {
                    unsafe { libc_ffi::close(fd) };
                    return Err(());
                }
            }

            let gen = next_gen();
            let mut ev = epoll_event {
                events: EPOLLIN,
                pad: 0,
                data: ep_make_token(EpKind::HubMcast, self.slot as u16, gen),
            };
            if unsafe { libc_ffi::epoll_ctl(ep_fd, EPOLL_CTL_ADD, fd, &mut ev) } < 0 {
                unsafe { libc_ffi::close(fd) };
                return Err(());
            }
            self.mcast_fd = fd;
            self.mcast_gen = gen;
            created_fd = true;
        }

        let gr = group_req::for_ipv4(
            if mcast_ifindex > 0 {
                mcast_ifindex as u32
            } else {
                0
            },
            self.mcast_addr,
        );
        let mut joined = match setsockopt_val(self.mcast_fd, IPPROTO_IP, MCAST_JOIN_GROUP, &gr) {
            Ok(()) => true,
            Err(e) if e.raw_os_error() == Some(EADDRINUSE) => true,
            Err(_) => false,
        };
        if !joined {
            let mr = ip_mreqn {
                imr_multiaddr: ipv4_to_in_addr(self.mcast_addr),
                imr_address: ipv4_to_in_addr(Ipv4Addr::UNSPECIFIED),
                imr_ifindex: mcast_ifindex,
            };
            joined = match setsockopt_val(self.mcast_fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mr) {
                Ok(()) => true,
                Err(e) if e.raw_os_error() == Some(EADDRINUSE) => true,
                Err(_) => false,
            };
        }

        if !joined {
            let err = std::io::Error::last_os_error();
            syslog_msg(
                LOG_WARNING,
                &format!(
                    "multicast join {}:{} on {} failed: {err}",
                    self.mcast_addr,
                    self.mcast_port,
                    if mcast_ifname.is_empty() { "any" } else { mcast_ifname }
                ),
            );
            if created_fd {
                unsafe {
                    libc_ffi::epoll_ctl(ep_fd, EPOLL_CTL_DEL, self.mcast_fd, std::ptr::null_mut());
                    libc_ffi::close(self.mcast_fd);
                }
                self.mcast_fd = -1;
                self.mcast_gen = 0;
            }
            self.mcast_joined = false;
            return Err(());
        }

        if self.igmp_fd < 0 {
            let _ = self.join_igmp_control(igmp_ifname, mcast_ifname, igmp_ifindex);
        }

        self.mcast_joined = true;
        self.join_fail_count = 0;
        self.next_join_retry_ms = 0;
        if rejoin_sec > 0 {
            self.next_rejoin_ms = libc_ffi::monotonic_ms().saturating_add((rejoin_sec as u64) * 1000);
        }
        Ok(())
    }

    pub fn rejoin_multicast(
        &mut self,
        mcast_ifname: &str,
        mcast_ifindex: i32,
        igmp_ifname: &str,
        igmp_ifindex: i32,
        now_ms: u64,
        rejoin_sec: i32,
    ) {
        let gr = group_req::for_ipv4(
            if mcast_ifindex > 0 {
                mcast_ifindex as u32
            } else {
                0
            },
            self.mcast_addr,
        );
        let _ = setsockopt_val(self.mcast_fd, IPPROTO_IP, MCAST_LEAVE_GROUP, &gr);
        let mut rejoined = match setsockopt_val(self.mcast_fd, IPPROTO_IP, MCAST_JOIN_GROUP, &gr) {
            Ok(()) => true,
            Err(e) if e.raw_os_error() == Some(EADDRINUSE) => true,
            Err(_) => false,
        };
        if !rejoined {
            let mr = ip_mreqn {
                imr_multiaddr: ipv4_to_in_addr(self.mcast_addr),
                imr_address: ipv4_to_in_addr(Ipv4Addr::UNSPECIFIED),
                imr_ifindex: mcast_ifindex,
            };
            rejoined = match setsockopt_val(self.mcast_fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mr) {
                Ok(()) => true,
                Err(e) if e.raw_os_error() == Some(EADDRINUSE) => true,
                Err(_) => false,
            };
        }
        if !rejoined {
            self.mcast_joined = false;
            self.join_fail_count = 1;
            self.next_join_retry_ms = now_ms.saturating_add(2000);
        }

        if self.igmp_fd >= 0 && igmp_ifindex > 0 {
            let mr = ip_mreqn {
                imr_multiaddr: ipv4_to_in_addr(self.mcast_addr),
                imr_address: ipv4_to_in_addr(Ipv4Addr::UNSPECIFIED),
                imr_ifindex: igmp_ifindex,
            };
            let _ = setsockopt_val(self.igmp_fd, IPPROTO_IP, IP_DROP_MEMBERSHIP, &mr);
            let _ = setsockopt_val(self.igmp_fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mr);
        } else if self.igmp_fd < 0 {
            let _ = self.join_igmp_control(igmp_ifname, mcast_ifname, igmp_ifindex);
        }
        self.next_rejoin_ms = now_ms.saturating_add((rejoin_sec as u64) * 1000);
    }

    pub fn start_fcc(
        &mut self,
        ep_fd: c_int,
        ucast_ifname: &str,
        ucast_local_ip: Ipv4Addr,
        rcvbuf_bytes: i32,
        mut next_gen: impl FnMut() -> u64,
    ) -> Result<(), ()> {
        let mut rtp_fd: c_int = -1;
        let mut rtcp_fd: c_int = -1;

        let mut base_port = (32000u32 + ((libc_ffi::monotonic_ms() * 2) % 20000) as u32) as u16;
        base_port &= !1u16;
        let mut bound = false;

        for _ in 0..32 {
            if rtp_fd < 0 {
                rtp_fd = create_fcc_udp_socket(ucast_ifname, Some(rcvbuf_bytes));
            }
            if rtcp_fd < 0 {
                rtcp_fd = create_fcc_udp_socket(ucast_ifname, None);
            }
            if rtp_fd < 0 || rtcp_fd < 0 {
                break;
            }

            let mut sa = sockaddr_in {
                sin_family: AF_INET as u16,
                sin_port: base_port.to_be(),
                sin_addr: ipv4_to_in_addr(ucast_local_ip),
                sin_zero: [0; 8],
            };
            let b1 = unsafe {
                libc_ffi::bind(
                    rtp_fd,
                    (&sa as *const sockaddr_in).cast::<c_void>(),
                    std::mem::size_of::<sockaddr_in>() as socklen_t,
                )
            };
            if b1 == 0 {
                sa.sin_port = base_port.wrapping_add(1).to_be();
                let b2 = unsafe {
                    libc_ffi::bind(
                        rtcp_fd,
                        (&sa as *const sockaddr_in).cast::<c_void>(),
                        std::mem::size_of::<sockaddr_in>() as socklen_t,
                    )
                };
                if b2 == 0 {
                    bound = true;
                    break;
                }
                unsafe { libc_ffi::close(rtp_fd) };
                rtp_fd = -1;
            }
            base_port = 32000 + (((u32::from(base_port - 32000) + 2) % 20000) as u16);
        }

        if !bound {
            if rtp_fd >= 0 {
                unsafe { libc_ffi::close(rtp_fd) };
            }
            if rtcp_fd >= 0 {
                unsafe { libc_ffi::close(rtcp_fd) };
            }
            return Err(());
        }

        let rtp_gen = next_gen();
        let rtcp_gen = next_gen();
        let mut ev1 = epoll_event {
            events: EPOLLIN,
            pad: 0,
            data: ep_make_token(EpKind::HubFccRtp, self.slot as u16, rtp_gen),
        };
        if unsafe { libc_ffi::epoll_ctl(ep_fd, EPOLL_CTL_ADD, rtp_fd, &mut ev1) } < 0 {
            unsafe {
                libc_ffi::close(rtp_fd);
                libc_ffi::close(rtcp_fd);
            }
            return Err(());
        }

        let mut ev2 = epoll_event {
            events: EPOLLIN,
            pad: 0,
            data: ep_make_token(EpKind::HubFccRtcp, self.slot as u16, rtcp_gen),
        };
        if unsafe { libc_ffi::epoll_ctl(ep_fd, EPOLL_CTL_ADD, rtcp_fd, &mut ev2) } < 0 {
            unsafe {
                libc_ffi::epoll_ctl(ep_fd, EPOLL_CTL_DEL, rtp_fd, std::ptr::null_mut());
                libc_ffi::close(rtp_fd);
                libc_ffi::close(rtcp_fd);
            }
            return Err(());
        }

        self.fcc_rtp_fd = rtp_fd;
        self.fcc_rtcp_fd = rtcp_fd;
        self.fcc_cli_port = base_port;
        self.fcc_rtp_gen = rtp_gen;
        self.fcc_rtcp_gen = rtcp_gen;

        let now = libc_ffi::monotonic_ms();
        self.fcc_st = FccState::ReqSent;
        self.fcc_start_ms = now;
        self.fcc_fallback_ms = now.saturating_add(450);
        self.send_fcc_request();
        Ok(())
    }

    /// Process a batch of packets from `rx` into the hub ring buffer; returns total appended TS bytes.
    pub fn ingest_udp_batch(&mut self, ep_fd: c_int, rx: &RxBatch, count: usize, is_fcc: bool) -> usize {
        let mut batch_bytes = 0usize;
        for i in 0..count {
            let plen = (rx.msgs[i].msg_len as usize).min(MAX_UDP_PKT);
            let pkt = &rx.bufs[i][..plen];
            let res = strip_rtp_payload(pkt);
            if res.header_len >= plen {
                continue;
            }
            let payload = &pkt[res.header_len..];

            if is_fcc {
                if self.fcc_st == FccState::ReqSent {
                    self.fcc_st = FccState::Unicast;
                }
                if let Some(seq) = res.seq {
                    self.last_seq = seq;
                    self.have_seq = true;
                }
                self.append_ts(payload);
                batch_bytes += payload.len();
            } else {
                if self.fcc_st != FccState::Off && self.fcc_st != FccState::McastActive {
                    if let (Some(seq), true) = (res.seq, self.have_seq) {
                        let diff = seq.wrapping_sub(self.last_seq) as i16;
                        if diff <= 0 && diff > -2000 {
                            continue;
                        }
                    }
                    self.close_fcc(ep_fd, true);
                    self.fcc_st = FccState::McastActive;
                }
                if let Some(seq) = res.seq {
                    self.last_seq = seq;
                    self.have_seq = true;
                }
                self.append_ts(payload);
                batch_bytes += payload.len();
            }
        }
        batch_bytes
    }

    /// Drain incoming FCC RTCP control packets. Returns `true` if caller should immediately join multicast.
    pub fn drain_fcc_rtcp(&mut self, ep_fd: c_int) -> bool {
        let mut buf = [0u8; 512];
        let mut need_mcast_join = false;

        loop {
            if self.fcc_rtcp_fd < 0 {
                break;
            }
            let n = unsafe {
                recv(
                    self.fcc_rtcp_fd,
                    buf.as_mut_ptr().cast::<c_void>(),
                    buf.len(),
                    MSG_DONTWAIT,
                )
            };
            if n < 0 {
                break;
            }
            let Some(msg) = parse_fcc_rtcp(&buf[..(n as usize)]) else {
                continue;
            };
            match msg {
                FccRtcpMsg::Response36 {
                    result,
                    action,
                    sig_port,
                    media_port,
                    server_ip,
                    valid_time,
                    speed,
                    speed_after_sync,
                } => {
                    if result != 0 {
                        syslog_msg(
                            LOG_NOTICE,
                            &format!(
                                "FCC FMT=3 rejected group={}:{} result={result} action={action} server={server_ip}; falling back to multicast",
                                self.mcast_addr, self.mcast_port
                            ),
                        );
                        self.close_fcc(ep_fd, false);
                        self.fcc_st = FccState::McastActive;
                        need_mcast_join = true;
                        break;
                    }
                    if action == 3 {
                        if self.fcc_redirects < 3 && !server_ip.is_unspecified() {
                            self.fcc_srv_addr = Some(server_ip);
                            if sig_port > 0 {
                                self.fcc_srv_port = sig_port;
                            }
                            self.fcc_redirects += 1;
                            self.fcc_fallback_ms = libc_ffi::monotonic_ms().saturating_add(450);
                            syslog_msg(
                                LOG_INFO,
                                &format!(
                                    "FCC redirect #{} group={}:{} to {}:{} valid_time={valid_time}",
                                    self.fcc_redirects,
                                    self.mcast_addr,
                                    self.mcast_port,
                                    server_ip,
                                    self.fcc_srv_port
                                ),
                            );
                            self.send_fcc_request();
                        } else {
                            syslog_msg(
                                LOG_NOTICE,
                                &format!(
                                    "FCC redirect aborted group={}:{} redirects={} server={server_ip}; falling back to multicast",
                                    self.mcast_addr, self.mcast_port, self.fcc_redirects
                                ),
                            );
                            self.close_fcc(ep_fd, false);
                            self.fcc_st = FccState::McastActive;
                            need_mcast_join = true;
                            break;
                        }
                    } else if action == 2 {
                        if !server_ip.is_unspecified() {
                            self.fcc_srv_addr = Some(server_ip);
                        }
                        if sig_port > 0 {
                            self.fcc_srv_port = sig_port;
                        }
                        if self.fcc_st == FccState::ReqSent {
                            self.fcc_fallback_ms = libc_ffi::monotonic_ms().saturating_add(450);
                        }
                        syslog_msg(
                            LOG_INFO,
                            &format!(
                                "FCC accepted unicast burst group={}:{} server={}:{} media_port={media_port} valid_time={valid_time} speed={speed} speed_after_sync={speed_after_sync}",
                                self.mcast_addr, self.mcast_port, server_ip, self.fcc_srv_port
                            ),
                        );
                    } else {
                        syslog_msg(
                            LOG_NOTICE,
                            &format!(
                                "FCC FMT=3 action={action} group={}:{} server={server_ip}; falling back to multicast",
                                self.mcast_addr, self.mcast_port
                            ),
                        );
                        self.close_fcc(ep_fd, false);
                        self.fcc_st = FccState::McastActive;
                        need_mcast_join = true;
                        break;
                    }
                }
                FccRtcpMsg::ResponseLegacy20 {
                    result,
                    sig_port,
                    server_ip,
                } => {
                    if result != 0 && result != 1 {
                        self.close_fcc(ep_fd, false);
                        self.fcc_st = FccState::McastActive;
                        need_mcast_join = true;
                        break;
                    }
                    if self.fcc_redirects < 3
                        && !server_ip.is_unspecified()
                        && self.fcc_srv_addr != Some(server_ip)
                    {
                        self.fcc_srv_addr = Some(server_ip);
                        if sig_port > 0 {
                            self.fcc_srv_port = sig_port;
                        }
                        self.fcc_redirects += 1;
                        self.fcc_fallback_ms = libc_ffi::monotonic_ms().saturating_add(450);
                        self.send_fcc_request();
                    }
                }
                FccRtcpMsg::SyncNotify => {
                    self.fcc_st = FccState::Syncing;
                    need_mcast_join = true;
                }
                FccRtcpMsg::Unexpected { fmt, pt, bytes } => {
                    syslog_msg(
                        LOG_NOTICE,
                        &format!(
                            "FCC RTCP unexpected fmt={fmt} pt={pt} bytes={bytes} group={}:{}",
                            self.mcast_addr, self.mcast_port
                        ),
                    );
                }
            }
        }
        need_mcast_join
    }

    pub fn teardown_fds(&mut self, ep_fd: c_int) {
        let send_term = self.fcc_st == FccState::Unicast || self.fcc_st == FccState::Syncing;
        self.close_fcc(ep_fd, send_term);
        if self.igmp_fd >= 0 {
            unsafe { libc_ffi::close(self.igmp_fd) };
            self.igmp_fd = -1;
        }
        if self.mcast_fd >= 0 {
            unsafe {
                libc_ffi::epoll_ctl(ep_fd, EPOLL_CTL_DEL, self.mcast_fd, std::ptr::null_mut());
                libc_ffi::close(self.mcast_fd);
            }
            self.mcast_fd = -1;
        }
        self.mcast_gen = 0;
        self.mcast_joined = false;
    }
}

fn create_fcc_udp_socket(ucast_ifname: &str, rcvbuf_bytes: Option<i32>) -> c_int {
    let fd = unsafe { libc_ffi::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return -1;
    }
    if let Some(rcv) = rcvbuf_bytes {
        let _ = setsockopt_val(fd, SOL_SOCKET, SO_RCVBUF, &rcv);
    }
    if !ucast_ifname.is_empty() {
        let _ = bind_to_device(fd, ucast_ifname);
    }
    fd
}
