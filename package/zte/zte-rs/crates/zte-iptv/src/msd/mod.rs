// SPDX-License-Identifier: GPL-2.0-only
//! High-performance epoll Multicast / FCC / RTSP to HTTP Unicast Hub (`zte-iptv-msd`).

pub mod http;
pub mod hub;
pub mod proto;

use std::fs;
use std::net::Ipv4Addr;
use std::os::raw::{c_int, c_void};
use std::sync::atomic::{AtomicBool, Ordering};

use zte_sys::libc_ffi::{
    self, cpu_set_t, epoll_event, sockaddr_in, socklen_t, timespec, AF_INET, CLOCK_MONOTONIC,
    EAGAIN, EINTR, EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLRDHUP, EPOLL_CLOEXEC, EPOLL_CTL_ADD,
    EPOLL_CTL_DEL, EWOULDBLOCK, IPPROTO_TCP, SIGINT, SIGPIPE, SIGTERM, SIG_IGN, SOCK_CLOEXEC,
    SOCK_NONBLOCK, SOCK_STREAM, SOL_SOCKET, SO_REUSEADDR, SO_REUSEPORT, SO_SNDBUF,
};

use crate::msd::http::{
    read_http_request_chunk, render_status_payload, ClientMode, HttpClient, HttpReadOutcome,
    RtspProxy,
};
use crate::msd::hub::{ChannelHub, RxBatch};
use crate::msd::proto::{
    ep_make_token, ep_token_gen, ep_token_kind, ep_token_slot, parse_http_request, parse_msd_args,
    parse_rtsp_url, EpKind, FccState, HttpParsedRoute, MsdConfig, BATCH_PKTS, EP_GEN_MASK,
    MAX_CLIENTS_CAP, MAX_HUBS, TX_COALESCE_BYTES, TX_COALESCE_MS,
};
use crate::net_ffi::{
    accept4, fetch_iface_ipv4, in_addr_to_ipv4, ipv4_to_in_addr, itimerspec, last_errno, recv,
    send, setsockopt_val, strip_applet_argv0, syslog_close, syslog_msg, syslog_open,
    timerfd_create, timerfd_settime, LOG_ERR, LOG_INFO, LOG_WARNING, MSG_DONTWAIT, MSG_NOSIGNAL,
    TCP_NODELAY, TCP_NOTSENT_LOWAT, TFD_CLOEXEC, TFD_NONBLOCK,
};

static MSD_STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_msd_signal(_sig: c_int) {
    MSD_STOP.store(true, Ordering::SeqCst);
}

struct MsdRuntime {
    cfg: MsdConfig,
    mcast_ifindex: i32,
    igmp_ifindex: i32,
    ucast_ifindex: i32,
    ucast_local_ip: Ipv4Addr,

    ep_fd: c_int,
    listen_fd: c_int,
    tmr_fd: c_int,
    ep_gen: u64,

    start_ms: u64,
    last_rate_ms: u64,
    active_clients: usize,
    pending_flush_hubs: usize,

    hubs: Vec<Option<ChannelHub>>,
    clients: Vec<Option<HttpClient>>,
    rx_batch: RxBatch,
}

impl MsdRuntime {
    fn new(cfg: MsdConfig) -> Self {
        let max_clients = cfg.max_clients;
        let mut hubs = Vec::with_capacity(MAX_HUBS);
        for _ in 0..MAX_HUBS {
            hubs.push(None);
        }
        let mut clients = Vec::with_capacity(max_clients);
        for _ in 0..max_clients {
            clients.push(None);
        }
        Self {
            cfg,
            mcast_ifindex: 0,
            igmp_ifindex: 0,
            ucast_ifindex: 0,
            ucast_local_ip: Ipv4Addr::UNSPECIFIED,
            ep_fd: -1,
            listen_fd: -1,
            tmr_fd: -1,
            ep_gen: 0,
            start_ms: 0,
            last_rate_ms: 0,
            active_clients: 0,
            pending_flush_hubs: 0,
            hubs,
            clients,
            rx_batch: RxBatch::new(),
        }
    }

    fn next_ep_gen(&mut self) -> u64 {
        self.ep_gen = (self.ep_gen.wrapping_add(1)) & EP_GEN_MASK;
        if self.ep_gen == 0 {
            self.ep_gen = 1;
        }
        self.ep_gen
    }

    fn refresh_iface_indices(&mut self) {
        self.mcast_ifindex = if self.cfg.mcast_ifname.is_empty() {
            0
        } else {
            libc_ffi::ifname_to_index(&self.cfg.mcast_ifname) as i32
        };
        self.igmp_ifindex = if self.cfg.igmp_ifname.is_empty() {
            0
        } else {
            libc_ffi::ifname_to_index(&self.cfg.igmp_ifname) as i32
        };
        self.ucast_local_ip = Ipv4Addr::UNSPECIFIED;
        if !self.cfg.ucast_ifname.is_empty() {
            self.ucast_ifindex = libc_ffi::ifname_to_index(&self.cfg.ucast_ifname) as i32;
            self.ucast_local_ip = fetch_iface_ipv4(&self.cfg.ucast_ifname);
        } else {
            self.ucast_ifindex = 0;
        }
    }

    fn hub_clear_pending_tx(&mut self, h_slot: usize) {
        if let Some(h) = self.hubs[h_slot].as_mut() {
            if h.pending_tx_bytes > 0 {
                h.pending_tx_bytes = 0;
                h.pending_since_ms = 0;
                self.pending_flush_hubs = self.pending_flush_hubs.saturating_sub(1);
            }
        }
    }

    fn hub_release_if_unused(&mut self, h_slot: usize) {
        let should_release = match self.hubs[h_slot].as_ref() {
            Some(h) => h.client_slots.is_empty(),
            None => false,
        };
        if !should_release {
            return;
        }
        self.hub_clear_pending_tx(h_slot);
        if let Some(mut h) = self.hubs[h_slot].take() {
            h.teardown_fds(self.ep_fd);
        }
    }

    fn close_client(&mut self, c_slot: usize) {
        let Some(mut c) = self.clients[c_slot].take() else {
            return;
        };
        c.http_gen = 0;
        c.rtsp_gen = 0;
        if c.fd >= 0 {
            unsafe {
                libc_ffi::epoll_ctl(self.ep_fd, EPOLL_CTL_DEL, c.fd, std::ptr::null_mut());
                libc_ffi::close(c.fd);
            }
            c.fd = -1;
        }
        if let Some(h_slot) = c.hub_slot.take() {
            if let Some(h) = self.hubs[h_slot].as_mut() {
                h.detach_client(c_slot);
            }
            self.hub_release_if_unused(h_slot);
        }
        if let Some(mut r) = c.rtsp.take() {
            r.close_fd(self.ep_fd);
        }
        self.active_clients = self.active_clients.saturating_sub(1);
    }

    fn flush_client_stream(&mut self, c_slot: usize) {
        let hub_slot = match self.clients[c_slot].as_ref() {
            Some(c) => c.hub_slot,
            None => return,
        };
        let ep_fd = self.ep_fd;
        let drop_slow = self.cfg.drop_slow;
        let should_close = {
            let hub_ref = hub_slot.and_then(|hs| self.hubs[hs].as_ref());
            match self.clients[c_slot].as_mut() {
                Some(c) => c.flush_stream(ep_fd, hub_ref, drop_slow),
                None => false,
            }
        };
        if should_close {
            self.close_client(c_slot);
        }
    }

    fn hub_flush_clients(&mut self, h_slot: usize) {
        self.hub_clear_pending_tx(h_slot);
        let mut snap = [0usize; MAX_CLIENTS_CAP];
        let count = match self.hubs[h_slot].as_ref() {
            Some(h) => {
                let n = h.client_slots.len().min(MAX_CLIENTS_CAP);
                snap[..n].copy_from_slice(&h.client_slots[..n]);
                n
            }
            None => return,
        };
        for &c_slot in &snap[..count] {
            let matches = self.clients[c_slot]
                .as_ref()
                .map_or(false, |c| c.mode == ClientMode::HubStream && c.hub_slot == Some(h_slot));
            if matches {
                self.flush_client_stream(c_slot);
            }
        }
    }

    fn flush_pending_hubs(&mut self, force_all: bool) -> c_int {
        if self.pending_flush_hubs == 0 {
            return 1000;
        }
        let now = libc_ffi::monotonic_ms();
        let mut next_wait = TX_COALESCE_MS as c_int;
        let mut remaining = 0usize;

        for h_slot in 0..MAX_HUBS {
            let pending_info = self.hubs[h_slot].as_ref().and_then(|h| {
                if h.pending_tx_bytes > 0 {
                    Some(h.pending_since_ms)
                } else {
                    None
                }
            });
            let Some(since) = pending_info else {
                continue;
            };
            let elapsed = if now >= since {
                now - since
            } else {
                TX_COALESCE_MS
            };
            if force_all || elapsed >= TX_COALESCE_MS {
                self.hub_flush_clients(h_slot);
            } else {
                let rem = ((TX_COALESCE_MS - elapsed) as c_int).max(1);
                if rem < next_wait {
                    next_wait = rem;
                }
                remaining += 1;
            }
        }

        self.pending_flush_hubs = remaining;
        if remaining > 0 {
            next_wait
        } else {
            1000
        }
    }

    fn join_hub_multicast(&mut self, h_slot: usize) -> Result<(), ()> {
        self.refresh_iface_indices();
        let ep_fd = self.ep_fd;
        let mcast_ifname = self.cfg.mcast_ifname.clone();
        let mcast_ifindex = self.mcast_ifindex;
        let igmp_ifname = self.cfg.igmp_ifname.clone();
        let igmp_ifindex = self.igmp_ifindex;
        let rcvbuf_bytes = self.cfg.rcvbuf_bytes;
        let rejoin_sec = self.cfg.rejoin_sec;

        // Pre-allocate next generation number in case a new mcast socket is created
        let next_g = self.next_ep_gen();
        let Some(h) = self.hubs[h_slot].as_mut() else {
            return Err(());
        };
        h.join_multicast(
            ep_fd,
            &mcast_ifname,
            mcast_ifindex,
            &igmp_ifname,
            igmp_ifindex,
            rcvbuf_bytes,
            rejoin_sec,
            || next_g,
        )
    }

    fn get_or_create_hub(
        &mut self,
        mcast_addr: Ipv4Addr,
        mcast_port: u16,
        fcc_addr: Option<Ipv4Addr>,
        fcc_port: u16,
    ) -> Option<usize> {
        let mut free_idx = None;
        for i in 0..MAX_HUBS {
            if let Some(h) = self.hubs[i].as_ref() {
                if h.mcast_addr == mcast_addr && h.mcast_port == mcast_port {
                    let need_rejoin = h.fcc_st == FccState::McastActive && !h.mcast_joined;
                    if need_rejoin {
                        if self.join_hub_multicast(i).is_err() {
                            let empty = self.hubs[i]
                                .as_ref()
                                .map_or(true, |hh| hh.client_slots.is_empty());
                            if empty {
                                self.hub_release_if_unused(i);
                                return None;
                            }
                        }
                    }
                    return Some(i);
                }
            } else if free_idx.is_none() {
                free_idx = Some(i);
            }
        }

        let slot = free_idx?;
        let hub = ChannelHub::new(
            slot,
            mcast_addr,
            mcast_port,
            fcc_addr,
            fcc_port,
            self.cfg.ring_bytes,
        );
        self.hubs[slot] = Some(hub);

        let use_fcc = self.cfg.enable_fcc && fcc_addr.is_some() && fcc_port > 0;
        if use_fcc {
            self.refresh_iface_indices();
            let ep_fd = self.ep_fd;
            let ucast_ifname = self.cfg.ucast_ifname.clone();
            let ucast_ip = self.ucast_local_ip;
            let rcvbuf = self.cfg.rcvbuf_bytes;
            let g1 = self.next_ep_gen();
            let g2 = self.next_ep_gen();
            let mut gen_iter = [g1, g2].into_iter();
            let fcc_res = self.hubs[slot].as_mut().unwrap().start_fcc(
                ep_fd,
                &ucast_ifname,
                ucast_ip,
                rcvbuf,
                || gen_iter.next().unwrap_or(1),
            );
            if fcc_res.is_err() {
                if let Some(h) = self.hubs[slot].as_mut() {
                    h.fcc_st = FccState::McastActive;
                }
                if self.join_hub_multicast(slot).is_err() {
                    self.hub_release_if_unused(slot);
                    return None;
                }
            }
        } else {
            if let Some(h) = self.hubs[slot].as_mut() {
                h.fcc_st = FccState::McastActive;
            }
            if self.join_hub_multicast(slot).is_err() {
                self.hub_release_if_unused(slot);
                return None;
            }
        }
        Some(slot)
    }

    fn hub_on_udp_readable(&mut self, h_slot: usize, fd: c_int, gen: u64, is_fcc: bool) {
        if fd < 0 || gen == 0 {
            return;
        }
        loop {
            let valid = self.hubs[h_slot].as_ref().map_or(false, |h| {
                if is_fcc {
                    h.fcc_rtp_fd == fd && h.fcc_rtp_gen == gen
                } else {
                    h.mcast_fd == fd && h.mcast_gen == gen
                }
            });
            if !valid {
                return;
            }

            let n = self.rx_batch.recv_batch(fd);
            if n <= 0 {
                break;
            }
            let count = (n as usize).min(BATCH_PKTS);
            let ep_fd = self.ep_fd;
            let batch_bytes = match self.hubs[h_slot].as_mut() {
                Some(h) => h.ingest_udp_batch(ep_fd, &self.rx_batch, count, is_fcc),
                None => return,
            };

            if batch_bytes > 0 {
                if is_fcc {
                    self.hub_flush_clients(h_slot);
                } else {
                    let flush_now = if let Some(h) = self.hubs[h_slot].as_mut() {
                        let flush_lim = (h.ring.len() / 4).min(TX_COALESCE_BYTES);
                        if h.pending_tx_bytes + batch_bytes >= flush_lim {
                            true
                        } else {
                            let now = libc_ffi::monotonic_ms();
                            if h.pending_tx_bytes == 0 {
                                h.pending_since_ms = now;
                                self.pending_flush_hubs += 1;
                            }
                            h.pending_tx_bytes += batch_bytes;
                            now.saturating_sub(h.pending_since_ms) >= TX_COALESCE_MS
                        }
                    } else {
                        false
                    };
                    if flush_now {
                        self.hub_flush_clients(h_slot);
                    }
                }
                let still_valid = self.hubs[h_slot].as_ref().map_or(false, |h| {
                    if is_fcc {
                        h.fcc_rtp_fd == fd && h.fcc_rtp_gen == gen
                    } else {
                        h.mcast_fd == fd && h.mcast_gen == gen
                    }
                });
                if !still_valid {
                    return;
                }
            }

            if count < BATCH_PKTS {
                break;
            }
        }
    }

    fn hub_on_fcc_rtcp(&mut self, h_slot: usize) {
        let ep_fd = self.ep_fd;
        let need_join = match self.hubs[h_slot].as_mut() {
            Some(h) => h.drain_fcc_rtcp(ep_fd),
            None => false,
        };
        if need_join {
            let _ = self.join_hub_multicast(h_slot);
        }
    }

    fn handle_http_request(&mut self, c_slot: usize) {
        let req_str = match self.clients[c_slot].as_ref() {
            Some(c) => String::from_utf8_lossy(&c.req_buf).into_owned(),
            None => return,
        };
        let def_fcc = self.cfg.def_fcc_addr.map(|ip| (ip, self.cfg.def_fcc_port));
        let parsed = parse_http_request(&req_str, &self.cfg.token, def_fcc, self.cfg.enable_rtsp);

        let route = match parsed {
            Ok(r) => r,
            Err(err) => {
                let ep_fd = self.ep_fd;
                if let Some(c) = self.clients[c_slot].as_mut() {
                    c.set_http_error(ep_fd, err.code, err.message);
                }
                return;
            }
        };

        match route {
            HttpParsedRoute::Status { html, is_head } => {
                let payload = render_status_payload(
                    &self.cfg,
                    self.start_ms,
                    self.active_clients,
                    &self.hubs,
                    &self.clients,
                    html,
                );
                let blen = payload.len();
                if let Some(c) = self.clients[c_slot].as_mut() {
                    c.static_body = if is_head { Vec::new() } else { payload.into_bytes() };
                    c.static_sent = 0;
                    c.mode = ClientMode::StaticResp;
                    c.hdr_sent = 0;
                    c.hdr_buf = format!(
                        "HTTP/1.1 200 OK\r\n\
                         Content-Type: {}; charset=utf-8\r\n\
                         Cache-Control: no-store\r\n\
                         Content-Length: {blen}\r\n\
                         Connection: close\r\n\r\n",
                        if html { "text/html" } else { "application/json" }
                    )
                    .into_bytes();
                }
                self.flush_client_stream(c_slot);
            }
            HttpParsedRoute::Multicast {
                mcast_addr,
                mcast_port,
                fcc_addr,
                fcc_port,
                explicit_fcc_route,
                is_head,
            } => {
                if is_head {
                    if let Some(c) = self.clients[c_slot].as_mut() {
                        c.mode = ClientMode::StaticResp;
                        c.hdr_sent = 0;
                        c.static_body.clear();
                        c.static_sent = 0;
                        c.hdr_buf =
                            b"HTTP/1.1 200 OK\r\nContent-Type: video/mp2t\r\nConnection: close\r\n\r\n"
                                .to_vec();
                    }
                    self.flush_client_stream(c_slot);
                    return;
                }

                let Some(h_slot) = self.get_or_create_hub(mcast_addr, mcast_port, fcc_addr, fcc_port)
                else {
                    let ep_fd = self.ep_fd;
                    if let Some(c) = self.clients[c_slot].as_mut() {
                        c.set_http_error(ep_fd, 503, "Unable to join multicast stream\n");
                    }
                    return;
                };

                let read_pos = {
                    let h = self.hubs[h_slot].as_mut().unwrap();
                    h.attach_client(c_slot);
                    let avail = h.ring.write_pos.min(h.ring.len() as u64);
                    let back = avail.min(self.cfg.precache_bytes as u64);
                    let mut rp = h.ring.write_pos - back;
                    if back >= 376 {
                        h.ring.align_precache_ts(&mut rp);
                    }
                    rp
                };

                let label = if explicit_fcc_route {
                    if let Some(fip) = fcc_addr.filter(|_| fcc_port > 0) {
                        format!("{fip}:{fcc_port}/{mcast_addr}:{mcast_port}")
                    } else {
                        format!("{mcast_addr}:{mcast_port}")
                    }
                } else {
                    format!("{mcast_addr}:{mcast_port}")
                };

                if let Some(c) = self.clients[c_slot].as_mut() {
                    c.hub_slot = Some(h_slot);
                    c.mode = ClientMode::HubStream;
                    c.req_label = label;
                    c.read_pos = read_pos;
                    c.hdr_sent = 0;
                    c.hdr_buf = b"HTTP/1.1 200 OK\r\n\
                         Server: zte-iptv-msd/1.0\r\n\
                         Content-Type: video/mp2t\r\n\
                         Cache-Control: no-cache, no-store\r\n\
                         Pragma: no-cache\r\n\
                         TransferMode.DLNA.ORG: Streaming\r\n\
                         Connection: close\r\n\r\n"
                        .to_vec();
                }
                self.flush_client_stream(c_slot);
            }
            HttpParsedRoute::Rtsp { target } => {
                let Some(parsed_rtsp) = parse_rtsp_url(&target) else {
                    let ep_fd = self.ep_fd;
                    if let Some(c) = self.clients[c_slot].as_mut() {
                        c.set_http_error(ep_fd, 400, "Invalid RTSP target URL\n");
                    }
                    return;
                };

                let mut proxy = Box::new(RtspProxy::new(
                    parsed_rtsp.host.clone(),
                    parsed_rtsp.port,
                    parsed_rtsp.uri,
                ));
                let rtsp_gen = self.next_ep_gen();
                if proxy
                    .connect(self.ep_fd, &self.cfg.ucast_ifname, c_slot, rtsp_gen)
                    .is_err()
                {
                    let ep_fd = self.ep_fd;
                    if let Some(c) = self.clients[c_slot].as_mut() {
                        c.set_http_error(ep_fd, 502, "Failed connecting to upstream RTSP server\n");
                    }
                    return;
                }

                if let Some(c) = self.clients[c_slot].as_mut() {
                    c.rtsp = Some(proxy);
                    c.rtsp_gen = rtsp_gen;
                    c.mode = ClientMode::RtspStream;
                    c.read_pos = 0;
                    c.req_label = format!("rtsp://{}:{}", parsed_rtsp.host, parsed_rtsp.port);
                    c.hdr_sent = 0;
                    c.hdr_buf = b"HTTP/1.1 200 OK\r\n\
                         Server: zte-iptv-msd/1.0\r\n\
                         Content-Type: video/mp2t\r\n\
                         Cache-Control: no-cache\r\n\
                         Connection: close\r\n\r\n"
                        .to_vec();
                }
                self.flush_client_stream(c_slot);
            }
        }
    }

    fn on_client_http_event(&mut self, c_slot: usize, events: u32) {
        if (events & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) != 0 {
            self.close_client(c_slot);
            return;
        }

        let mode = match self.clients[c_slot].as_ref() {
            Some(c) => c.mode,
            None => return,
        };

        if mode == ClientMode::ReadingReq && (events & EPOLLIN) != 0 {
            let outcome = match self.clients[c_slot].as_mut() {
                Some(c) => read_http_request_chunk(c),
                None => return,
            };
            match outcome {
                HttpReadOutcome::Complete => {
                    self.handle_http_request(c_slot);
                    return;
                }
                HttpReadOutcome::TooLarge => {
                    let ep_fd = self.ep_fd;
                    if let Some(c) = self.clients[c_slot].as_mut() {
                        c.set_http_error(ep_fd, 414, "Request Header Too Large\n");
                    }
                    return;
                }
                HttpReadOutcome::Closed => {
                    self.close_client(c_slot);
                    return;
                }
                HttpReadOutcome::NeedMore => {}
            }
        } else if (events & EPOLLIN) != 0 {
            // Detect client disconnect during streaming
            let fd = self.clients[c_slot].as_ref().map_or(-1, |c| c.fd);
            if fd >= 0 {
                let mut tmp = [0u8; 64];
                let n = unsafe { recv(fd, tmp.as_mut_ptr().cast::<c_void>(), tmp.len(), MSG_DONTWAIT) };
                if n == 0 || (n < 0 && last_errno() != EAGAIN && last_errno() != EWOULDBLOCK) {
                    self.close_client(c_slot);
                    return;
                }
            }
        }

        if (events & EPOLLOUT) != 0 {
            self.flush_client_stream(c_slot);
        }
    }

    fn on_client_rtsp_event(&mut self, c_slot: usize, events: u32) {
        let ep_fd = self.ep_fd;
        let cfg = self.cfg.clone();
        // Pre-mint one gen in case of 301/302 redirect
        let redirect_gen = self.next_ep_gen();
        let should_close = match self.clients[c_slot].as_mut() {
            Some(c) => c.on_rtsp_event(ep_fd, &cfg, events, || redirect_gen),
            None => false,
        };
        if should_close {
            self.close_client(c_slot);
        }
    }

    fn on_accept(&mut self) {
        loop {
            let mut peer = sockaddr_in::default();
            let mut plen = std::mem::size_of::<sockaddr_in>() as socklen_t;
            let fd = unsafe {
                accept4(
                    self.listen_fd,
                    (&mut peer as *mut sockaddr_in).cast::<c_void>(),
                    &mut plen,
                    SOCK_NONBLOCK | SOCK_CLOEXEC,
                )
            };
            if fd < 0 {
                break;
            }

            let free_slot = self.clients.iter().position(|c| c.is_none());
            let Some(slot) = free_slot else {
                let busy = b"HTTP/1.1 503 Max Clients Reached\r\nConnection: close\r\n\r\n";
                unsafe {
                    send(
                        fd,
                        busy.as_ptr().cast::<c_void>(),
                        busy.len(),
                        MSG_NOSIGNAL | MSG_DONTWAIT,
                    );
                    libc_ffi::close(fd);
                }
                continue;
            };

            let one: c_int = 1;
            let sndbuf: c_int = 524288;
            let lowat: c_int = 32768;
            let _ = setsockopt_val(fd, IPPROTO_TCP, TCP_NODELAY, &one);
            let _ = setsockopt_val(fd, SOL_SOCKET, SO_SNDBUF, &sndbuf);
            let _ = setsockopt_val(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &lowat);

            let now = libc_ffi::monotonic_ms();
            let gen = self.next_ep_gen();
            let peer_ip = in_addr_to_ipv4(peer.sin_addr);
            let client = HttpClient::new(slot, fd, peer_ip, now, gen);

            let mut ev = epoll_event {
                events: client.ep_events,
                pad: 0,
                data: ep_make_token(EpKind::ClientHttp, slot as u16, gen),
            };
            if unsafe { libc_ffi::epoll_ctl(self.ep_fd, EPOLL_CTL_ADD, fd, &mut ev) } < 0 {
                unsafe { libc_ffi::close(fd) };
                continue;
            }
            self.clients[slot] = Some(client);
            self.active_clients += 1;
        }
    }

    fn write_status_file(&self) {
        if self.cfg.status_path.is_empty() {
            return;
        }
        let json = render_status_payload(
            &self.cfg,
            self.start_ms,
            self.active_clients,
            &self.hubs,
            &self.clients,
            false,
        );
        let tmp = format!("{}.tmp", self.cfg.status_path);
        if fs::write(&tmp, json.as_bytes()).is_ok() {
            let _ = fs::rename(&tmp, &self.cfg.status_path);
        }
    }

    fn on_timer_tick(&mut self) {
        let mut exp: u64 = 0;
        let rd = unsafe {
            libc_ffi::read(
                self.tmr_fd,
                (&mut exp as *mut u64).cast::<c_void>(),
                std::mem::size_of::<u64>(),
            )
        };
        if rd < 0 {
            return;
        }

        let now = libc_ffi::monotonic_ms();
        let dt_ms = now.saturating_sub(self.last_rate_ms);

        // 1. FCC timeouts & periodic IGMP rejoin + bitrate window
        for h_slot in 0..MAX_HUBS {
            if self.hubs[h_slot].is_none() {
                continue;
            }

            let action = {
                let h = self.hubs[h_slot].as_ref().unwrap();
                if h.fcc_st == FccState::ReqSent && now >= h.fcc_fallback_ms {
                    1
                } else if h.fcc_st == FccState::Unicast && now >= h.fcc_start_ms.saturating_add(1200) {
                    2
                } else if (h.fcc_st == FccState::Unicast || h.fcc_st == FccState::Syncing)
                    && now >= h.fcc_start_ms.saturating_add(u64::from(self.cfg.fcc_timeout_ms))
                {
                    3
                } else {
                    0
                }
            };

            let ep_fd = self.ep_fd;
            match action {
                1 => {
                    if let Some(h) = self.hubs[h_slot].as_mut() {
                        h.close_fcc(ep_fd, false);
                        h.fcc_st = FccState::McastActive;
                    }
                    if self.join_hub_multicast(h_slot).is_err() {
                        if let Some(h) = self.hubs[h_slot].as_mut() {
                            h.join_fail_count += 1;
                            h.next_join_retry_ms = now.saturating_add(2000);
                        }
                    }
                }
                2 => {
                    if let Some(h) = self.hubs[h_slot].as_mut() {
                        h.fcc_st = FccState::Syncing;
                    }
                    let _ = self.join_hub_multicast(h_slot);
                }
                3 => {
                    if let Some(h) = self.hubs[h_slot].as_mut() {
                        h.close_fcc(ep_fd, true);
                        h.fcc_st = FccState::McastActive;
                    }
                    if self.join_hub_multicast(h_slot).is_err() {
                        if let Some(h) = self.hubs[h_slot].as_mut() {
                            h.join_fail_count += 1;
                            h.next_join_retry_ms = now.saturating_add(2000);
                        }
                    }
                }
                _ => {}
            }

            // Recover or retire a hub that failed multicast join
            let need_retry = self.hubs[h_slot].as_ref().map_or(false, |h| {
                h.fcc_st == FccState::McastActive
                    && !h.mcast_joined
                    && (h.next_join_retry_ms == 0 || now >= h.next_join_retry_ms)
            });
            if need_retry && self.join_hub_multicast(h_slot).is_err() {
                let retire_info = self.hubs[h_slot].as_mut().and_then(|h| {
                    h.join_fail_count += 1;
                    if h.join_fail_count >= 5 {
                        Some((h.mcast_addr, h.mcast_port, h.join_fail_count))
                    } else {
                        h.next_join_retry_ms = now.saturating_add(2000);
                        None
                    }
                });
                if let Some((maddr, mport, fails)) = retire_info {
                    syslog_msg(
                        LOG_WARNING,
                        &format!(
                            "retiring dead channel {maddr}:{mport} after {fails} failed multicast joins"
                        ),
                    );
                    for ci in 0..self.clients.len() {
                        if self.clients[ci]
                            .as_ref()
                            .map_or(false, |cl| cl.hub_slot == Some(h_slot))
                        {
                            self.close_client(ci);
                        }
                    }
                    self.hub_release_if_unused(h_slot);
                    continue;
                }
            }

            let need_periodic_rejoin = self.cfg.rejoin_sec > 0
                && self.hubs[h_slot].as_ref().map_or(false, |h| {
                    h.mcast_joined && h.mcast_fd >= 0 && now >= h.next_rejoin_ms
                });
            if need_periodic_rejoin {
                self.refresh_iface_indices();
                let mif = self.cfg.mcast_ifname.clone();
                let midx = self.mcast_ifindex;
                let gif = self.cfg.igmp_ifname.clone();
                let gidx = self.igmp_ifindex;
                let rsec = self.cfg.rejoin_sec;
                if let Some(h) = self.hubs[h_slot].as_mut() {
                    h.rejoin_multicast(&mif, midx, &gif, gidx, now, rsec);
                }
            }

            if dt_ms >= 1500 {
                if let Some(h) = self.hubs[h_slot].as_mut() {
                    h.bitrate_kbps = ((h.window_bytes.saturating_mul(8)) / dt_ms) as u32;
                    h.window_bytes = 0;
                }
            }
        }

        // 2. Client request & RTSP handshake timeouts
        for ci in 0..self.clients.len() {
            let expired = self.clients[ci].as_ref().map_or(false, |c| {
                (c.mode == ClientMode::ReadingReq && now > c.connected_ms.saturating_add(5000))
                    || (c.mode == ClientMode::RtspStream
                        && c.rtsp
                            .as_ref()
                            .map_or(false, |r| r.deadline_ms > 0 && now > r.deadline_ms))
            });
            if expired {
                self.close_client(ci);
            }
        }

        if dt_ms >= 1500 {
            self.last_rate_ms = now;
            self.write_status_file();
        }
    }

    fn cleanup(&mut self) {
        for ci in 0..self.clients.len() {
            if self.clients[ci].is_some() {
                self.close_client(ci);
            }
        }
        for hi in 0..MAX_HUBS {
            if let Some(h) = self.hubs[hi].as_mut() {
                h.client_slots.clear();
            }
            self.hub_release_if_unused(hi);
        }
        if !self.cfg.status_path.is_empty() {
            let _ = fs::remove_file(&self.cfg.status_path);
        }
        if self.listen_fd >= 0 {
            unsafe { libc_ffi::close(self.listen_fd) };
            self.listen_fd = -1;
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

impl Drop for MsdRuntime {
    fn drop(&mut self) {
        self.cleanup();
    }
}

pub fn main_zte_iptv_msd(args: &[String]) -> i32 {
    let (prog, rest) = strip_applet_argv0(args, "zte-iptv-msd");
    let cfg = match parse_msd_args(rest) {
        Ok(c) => c,
        Err(()) => {
            eprintln!(
                "Usage: {} [-b ip] [-p port] [-m mcast_if] [-g igmp_if] [-u ucast_if] [-R ring_kb] [-P precache_kb] [-B rcvbuf_kb] [-c max_cli] [-D] [-F fcc_ip:port] [-k token] [-s status.json]",
                prog
            );
            return 1;
        }
    };

    if (0..16).contains(&cfg.bind_cpu) {
        let mut set = cpu_set_t::zero();
        set.set(cfg.bind_cpu as usize);
        unsafe {
            libc_ffi::sched_setaffinity(0, std::mem::size_of::<cpu_set_t>(), &set);
        }
    }

    MSD_STOP.store(false, Ordering::SeqCst);
    syslog_open("zte-iptv-msd");
    unsafe {
        libc_ffi::signal(SIGINT, on_msd_signal as *const () as usize);
        libc_ffi::signal(SIGTERM, on_msd_signal as *const () as usize);
        libc_ffi::signal(SIGPIPE, SIG_IGN);
    }

    let mut rt = MsdRuntime::new(cfg);
    rt.refresh_iface_indices();

    rt.ep_fd = unsafe { libc_ffi::epoll_create1(EPOLL_CLOEXEC) };
    if rt.ep_fd < 0 {
        syslog_close();
        return 1;
    }

    rt.listen_fd =
        unsafe { libc_ffi::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
    if rt.listen_fd < 0 {
        syslog_close();
        return 1;
    }
    let one: c_int = 1;
    let _ = setsockopt_val(rt.listen_fd, SOL_SOCKET, SO_REUSEADDR, &one);
    let _ = setsockopt_val(rt.listen_fd, SOL_SOCKET, SO_REUSEPORT, &one);

    let bind_ip: Ipv4Addr = rt.cfg.bind_ip.parse().unwrap_or(Ipv4Addr::UNSPECIFIED);
    let laddr = sockaddr_in {
        sin_family: AF_INET as u16,
        sin_port: rt.cfg.bind_port.to_be(),
        sin_addr: ipv4_to_in_addr(bind_ip),
        sin_zero: [0; 8],
    };
    let bind_rc = unsafe {
        libc_ffi::bind(
            rt.listen_fd,
            (&laddr as *const sockaddr_in).cast::<c_void>(),
            std::mem::size_of::<sockaddr_in>() as socklen_t,
        )
    };
    if bind_rc < 0 || unsafe { libc_ffi::listen(rt.listen_fd, 64) } < 0 {
        syslog_msg(
            LOG_ERR,
            &format!(
                "bind/listen {}:{} failed: {}",
                rt.cfg.bind_ip,
                rt.cfg.bind_port,
                std::io::Error::last_os_error()
            ),
        );
        syslog_close();
        return 1;
    }

    let listen_gen = rt.next_ep_gen();
    let mut lev = epoll_event {
        events: EPOLLIN,
        pad: 0,
        data: ep_make_token(EpKind::Listen, 0, listen_gen),
    };
    if unsafe { libc_ffi::epoll_ctl(rt.ep_fd, EPOLL_CTL_ADD, rt.listen_fd, &mut lev) } < 0 {
        syslog_close();
        return 1;
    }

    rt.tmr_fd = unsafe { timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK | TFD_CLOEXEC) };
    if rt.tmr_fd < 0 {
        syslog_close();
        return 1;
    }
    let its = itimerspec {
        it_interval: timespec {
            tv_sec: 0,
            tv_nsec: 500_000_000,
        },
        it_value: timespec {
            tv_sec: 0,
            tv_nsec: 500_000_000,
        },
    };
    unsafe {
        timerfd_settime(rt.tmr_fd, 0, &its, std::ptr::null_mut());
    }
    let tmr_gen = rt.next_ep_gen();
    let mut tev = epoll_event {
        events: EPOLLIN,
        pad: 0,
        data: ep_make_token(EpKind::Timer, 0, tmr_gen),
    };
    if unsafe { libc_ffi::epoll_ctl(rt.ep_fd, EPOLL_CTL_ADD, rt.tmr_fd, &mut tev) } < 0 {
        syslog_close();
        return 1;
    }

    rt.start_ms = libc_ffi::monotonic_ms();
    rt.last_rate_ms = rt.start_ms;
    rt.write_status_file();

    let eff_igmp = if !rt.cfg.igmp_ifname.is_empty() {
        rt.cfg.igmp_ifname.as_str()
    } else if !rt.cfg.mcast_ifname.is_empty() {
        rt.cfg.mcast_ifname.as_str()
    } else {
        "any"
    };
    syslog_msg(
        LOG_INFO,
        &format!(
            "Started zte-iptv-msd on {}:{} (mcast={} igmp={} ucast={} ring={}KiB precache={}KiB fcc={} rtsp={})",
            rt.cfg.bind_ip,
            rt.cfg.bind_port,
            if rt.cfg.mcast_ifname.is_empty() { "any" } else { &rt.cfg.mcast_ifname },
            eff_igmp,
            if rt.cfg.ucast_ifname.is_empty() { "any" } else { &rt.cfg.ucast_ifname },
            rt.cfg.ring_bytes / 1024,
            rt.cfg.precache_bytes / 1024,
            if rt.cfg.enable_fcc { 1 } else { 0 },
            if rt.cfg.enable_rtsp { 1 } else { 0 },
        ),
    );

    let mut events = [epoll_event::default(); 32];
    let mut ep_wait_ms: c_int = 1000;
    while !MSD_STOP.load(Ordering::Relaxed) {
        let n = unsafe { libc_ffi::epoll_wait(rt.ep_fd, events.as_mut_ptr(), 32, ep_wait_ms) };
        if n < 0 {
            if last_errno() == EINTR {
                continue;
            }
            break;
        }
        for ev in &events[..(n as usize)] {
            let tok = ev.data;
            let Some(kind) = ep_token_kind(tok) else {
                continue;
            };
            let slot = ep_token_slot(tok);
            let gen = ep_token_gen(tok);

            match kind {
                EpKind::Listen => rt.on_accept(),
                EpKind::Timer => rt.on_timer_tick(),
                EpKind::HubMcast => {
                    if slot < MAX_HUBS {
                        if let Some(fd) = rt.hubs[slot].as_ref().and_then(|h| {
                            if h.mcast_fd >= 0 && h.mcast_gen == gen {
                                Some(h.mcast_fd)
                            } else {
                                None
                            }
                        }) {
                            rt.hub_on_udp_readable(slot, fd, gen, false);
                        }
                    }
                }
                EpKind::HubFccRtp => {
                    if slot < MAX_HUBS {
                        if let Some(fd) = rt.hubs[slot].as_ref().and_then(|h| {
                            if h.fcc_rtp_fd >= 0 && h.fcc_rtp_gen == gen {
                                Some(h.fcc_rtp_fd)
                            } else {
                                None
                            }
                        }) {
                            rt.hub_on_udp_readable(slot, fd, gen, true);
                        }
                    }
                }
                EpKind::HubFccRtcp => {
                    if slot < MAX_HUBS {
                        let valid = rt.hubs[slot]
                            .as_ref()
                            .map_or(false, |h| h.fcc_rtcp_fd >= 0 && h.fcc_rtcp_gen == gen);
                        if valid {
                            rt.hub_on_fcc_rtcp(slot);
                        }
                    }
                }
                EpKind::ClientHttp => {
                    if slot < rt.clients.len() {
                        let valid = rt.clients[slot]
                            .as_ref()
                            .map_or(false, |c| c.fd >= 0 && c.http_gen == gen);
                        if valid {
                            rt.on_client_http_event(slot, ev.events);
                        }
                    }
                }
                EpKind::ClientRtsp => {
                    if slot < rt.clients.len() {
                        let valid = rt.clients[slot].as_ref().map_or(false, |c| {
                            c.rtsp.as_ref().map_or(false, |r| r.fd >= 0) && c.rtsp_gen == gen
                        });
                        if valid {
                            rt.on_client_rtsp_event(slot, ev.events);
                        }
                    }
                }
            }
        }
        ep_wait_ms = rt.flush_pending_hubs(n == 0);
    }

    rt.cleanup();
    syslog_close();
    0
}
