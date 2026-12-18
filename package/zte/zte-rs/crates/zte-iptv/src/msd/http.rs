// SPDX-License-Identifier: GPL-2.0-only
//! HTTP client & RTSP TCP-interleaved replay proxy state machines, scatter/gather
//! streaming fan-out, and JSON/HTML status rendering for `zte-iptv-msd`.

use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::os::raw::{c_int, c_void};

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{
    self, epoll_event, iovec, msghdr, sockaddr_in, socklen_t, AF_INET, EAGAIN, EINPROGRESS,
    EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLRDHUP, EPOLL_CTL_ADD, EPOLL_CTL_DEL, EPOLL_CTL_MOD,
    EWOULDBLOCK, IPPROTO_TCP, SOCK_CLOEXEC, SOCK_NONBLOCK, SOCK_STREAM, SOL_SOCKET,
};

use crate::msd::hub::ChannelHub;
use crate::msd::proto::{
    ep_make_token, extract_sdp_control_uri, parse_rtsp_response, parse_rtsp_url, strip_rtp_payload,
    EpKind, FccState, MsdConfig, RingBuffer, HTTP_REQ_MAX, RTSP_BUF_MAX, RTSP_RING_SIZE,
    TX_CHUNK_MAX,
};
use crate::net_ffi::{
    bind_to_device, ipv4_to_in_addr, last_errno, recv, send, setsockopt_val, MSG_DONTWAIT,
    MSG_MORE, MSG_NOSIGNAL, SO_ERROR, TCP_NODELAY,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RtspState {
    None,
    Connecting,
    Options,
    Describe,
    Setup,
    Play,
    Streaming,
}

pub struct RtspProxy {
    pub st: RtspState,
    pub fd: c_int,
    pub host: String,
    pub port: u16,
    pub uri: String,
    pub setup_uri: String,
    pub session_id: String,
    pub cseq: i32,
    pub redirects: i32,
    pub deadline_ms: u64,

    pub tx_buf: Vec<u8>,
    pub tx_sent: usize,

    pub rx_buf: Vec<u8>,
    pub ring: RingBuffer,
}

impl RtspProxy {
    pub fn new(host: String, port: u16, uri: String) -> Self {
        Self {
            st: RtspState::None,
            fd: -1,
            host,
            port,
            uri,
            setup_uri: String::new(),
            session_id: String::new(),
            cseq: 0,
            redirects: 0,
            deadline_ms: 0,
            tx_buf: Vec::with_capacity(512),
            tx_sent: 0,
            rx_buf: Vec::with_capacity(RTSP_BUF_MAX),
            ring: RingBuffer::new(RTSP_RING_SIZE),
        }
    }

    pub fn close_fd(&mut self, ep_fd: c_int) {
        if self.fd >= 0 {
            unsafe {
                libc_ffi::epoll_ctl(ep_fd, EPOLL_CTL_DEL, self.fd, std::ptr::null_mut());
                libc_ffi::close(self.fd);
            }
            self.fd = -1;
        }
    }

    pub fn queue_cmd(
        &mut self,
        ep_fd: c_int,
        c_slot: usize,
        rtsp_gen: u64,
        rtsp_ua: &str,
        method: &str,
        target_uri: &str,
        extra_hdrs: &str,
    ) {
        self.cseq += 1;
        self.tx_sent = 0;
        self.tx_buf.clear();

        let mut s = String::with_capacity(512);
        let _ = write!(
            s,
            "{method} {target_uri} RTSP/1.0\r\nCSeq: {}\r\nUser-Agent: {rtsp_ua}\r\n",
            self.cseq
        );
        if !self.session_id.is_empty() {
            let _ = write!(s, "Session: {}\r\n", self.session_id);
        }
        if !extra_hdrs.is_empty() {
            s.push_str(extra_hdrs);
        }
        s.push_str("\r\n");
        self.tx_buf.extend_from_slice(s.as_bytes());

        let mut ev = epoll_event {
            events: EPOLLIN | EPOLLOUT,
            pad: 0,
            data: ep_make_token(EpKind::ClientRtsp, c_slot as u16, rtsp_gen),
        };
        unsafe {
            libc_ffi::epoll_ctl(ep_fd, EPOLL_CTL_MOD, self.fd, &mut ev);
        }
    }

    pub fn connect(
        &mut self,
        ep_fd: c_int,
        ucast_ifname: &str,
        c_slot: usize,
        gen: u64,
    ) -> Result<(), ()> {
        let addr: Ipv4Addr = self.host.parse().map_err(|_| ())?;
        let fd = unsafe { libc_ffi::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(());
        }
        let one: c_int = 1;
        let _ = setsockopt_val(fd, IPPROTO_TCP, TCP_NODELAY, &one);
        if !ucast_ifname.is_empty() {
            let _ = bind_to_device(fd, ucast_ifname);
        }

        let dst = sockaddr_in {
            sin_family: AF_INET as u16,
            sin_port: self.port.to_be(),
            sin_addr: ipv4_to_in_addr(addr),
            sin_zero: [0; 8],
        };
        let rc = unsafe {
            libc_ffi::connect(
                fd,
                (&dst as *const sockaddr_in).cast::<c_void>(),
                std::mem::size_of::<sockaddr_in>() as socklen_t,
            )
        };
        if rc < 0 && last_errno() != EINPROGRESS {
            unsafe { libc_ffi::close(fd) };
            return Err(());
        }

        let mut ev = epoll_event {
            events: EPOLLIN | EPOLLOUT,
            pad: 0,
            data: ep_make_token(EpKind::ClientRtsp, c_slot as u16, gen),
        };
        if unsafe { libc_ffi::epoll_ctl(ep_fd, EPOLL_CTL_ADD, fd, &mut ev) } < 0 {
            unsafe { libc_ffi::close(fd) };
            return Err(());
        }

        self.fd = fd;
        self.st = RtspState::Connecting;
        self.rx_buf.clear();
        self.tx_buf.clear();
        self.tx_sent = 0;
        self.deadline_ms = libc_ffi::monotonic_ms().saturating_add(8000);
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientMode {
    ReadingReq,
    StaticResp,
    HubStream,
    RtspStream,
}

pub struct HttpClient {
    pub slot: usize,
    pub mode: ClientMode,
    pub fd: c_int,
    pub http_gen: u64,
    pub rtsp_gen: u64,
    pub ep_events: u32,
    pub peer_ip: Ipv4Addr,
    pub connected_ms: u64,
    pub last_active_ms: u64,
    pub bytes_sent: u64,
    pub req_label: String,

    pub req_buf: Vec<u8>,
    pub hdr_buf: Vec<u8>,
    pub hdr_sent: usize,

    pub static_body: Vec<u8>,
    pub static_sent: usize,

    pub hub_slot: Option<usize>,
    pub read_pos: u64,
    pub rtsp: Option<Box<RtspProxy>>,
}

impl HttpClient {
    pub fn new(slot: usize, fd: c_int, peer_ip: Ipv4Addr, now_ms: u64, http_gen: u64) -> Self {
        Self {
            slot,
            mode: ClientMode::ReadingReq,
            fd,
            http_gen,
            rtsp_gen: 0,
            ep_events: EPOLLIN | EPOLLRDHUP,
            peer_ip,
            connected_ms: now_ms,
            last_active_ms: now_ms,
            bytes_sent: 0,
            req_label: String::new(),
            req_buf: Vec::with_capacity(512),
            hdr_buf: Vec::with_capacity(512),
            hdr_sent: 0,
            static_body: Vec::new(),
            static_sent: 0,
            hub_slot: None,
            read_pos: 0,
            rtsp: None,
        }
    }

    pub fn update_epoll(&mut self, ep_fd: c_int, events: u32) {
        if self.fd < 0 || self.ep_events == events || self.http_gen == 0 {
            return;
        }
        let mut ev = epoll_event {
            events,
            pad: 0,
            data: ep_make_token(EpKind::ClientHttp, self.slot as u16, self.http_gen),
        };
        if unsafe { libc_ffi::epoll_ctl(ep_fd, EPOLL_CTL_MOD, self.fd, &mut ev) } == 0 {
            self.ep_events = events;
        }
    }

    pub fn set_http_error(&mut self, ep_fd: c_int, code: u16, msg: &str) {
        self.mode = ClientMode::StaticResp;
        self.hdr_sent = 0;
        self.static_body.clear();
        self.static_sent = 0;
        let hdr = format!(
            "HTTP/1.1 {code} {msg}\r\n\
             Content-Type: text/plain; charset=utf-8\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{msg}",
            msg.len()
        );
        self.hdr_buf = hdr.into_bytes();
        self.update_epoll(ep_fd, EPOLLOUT);
    }

    /// Flush static response or streaming ring bytes. Returns `true` if the client should be closed.
    pub fn flush_stream(
        &mut self,
        ep_fd: c_int,
        hub: Option<&ChannelHub>,
        drop_slow: bool,
    ) -> bool {
        if self.fd < 0 {
            return true;
        }

        if self.mode == ClientMode::StaticResp {
            while self.hdr_sent < self.hdr_buf.len() || self.static_sent < self.static_body.len() {
                let mut iov = [iovec::default(); 2];
                let mut iovcnt = 0usize;
                let hdr_rem = self.hdr_buf.len().saturating_sub(self.hdr_sent);
                let body_rem = self.static_body.len().saturating_sub(self.static_sent);

                if hdr_rem > 0 {
                    iov[iovcnt].iov_base = self.hdr_buf[self.hdr_sent..].as_ptr() as *mut c_void;
                    iov[iovcnt].iov_len = hdr_rem;
                    iovcnt += 1;
                }
                if body_rem > 0 {
                    iov[iovcnt].iov_base =
                        self.static_body[self.static_sent..].as_ptr() as *mut c_void;
                    iov[iovcnt].iov_len = body_rem;
                    iovcnt += 1;
                }
                let msg = msghdr {
                    msg_name: std::ptr::null_mut(),
                    msg_namelen: 0,
                    msg_iov: iov.as_mut_ptr(),
                    msg_iovlen: iovcnt,
                    msg_control: std::ptr::null_mut(),
                    msg_controllen: 0,
                    msg_flags: 0,
                };
                let n = unsafe { libc_ffi::sendmsg(self.fd, &msg, MSG_NOSIGNAL | MSG_DONTWAIT) };
                if n <= 0 {
                    if n < 0 {
                        let err = last_errno();
                        if err == EAGAIN || err == EWOULDBLOCK {
                            self.update_epoll(ep_fd, EPOLLIN | EPOLLOUT | EPOLLRDHUP);
                            return false;
                        }
                    }
                    return true;
                }
                let mut rem = n as usize;
                if hdr_rem > 0 {
                    let adv = rem.min(hdr_rem);
                    self.hdr_sent += adv;
                    rem -= adv;
                }
                if rem > 0 && body_rem > 0 {
                    let adv = rem.min(body_rem);
                    self.static_sent += adv;
                }
            }
            return true;
        }

        let (ring, steady_mcast) = match self.mode {
            ClientMode::HubStream => {
                let Some(h) = hub else {
                    return false;
                };
                let steady = h.fcc_st == FccState::Off || h.fcc_st == FccState::McastActive;
                (&h.ring, steady)
            }
            ClientMode::RtspStream => {
                let Some(r) = self.rtsp.as_deref() else {
                    return false;
                };
                (&r.ring, false)
            }
            ClientMode::ReadingReq | ClientMode::StaticResp => return false,
        };

        let ring_size = ring.len() as u64;
        let write_pos = ring.write_pos;
        if write_pos > self.read_pos && (write_pos - self.read_pos) > ring_size {
            if drop_slow && self.bytes_sent > 0 {
                return true;
            }
            self.read_pos = write_pos - (ring_size / 2);
            ring.align_precache_ts(&mut self.read_pos);
        }

        let mut sent_any = false;
        while self.hdr_sent < self.hdr_buf.len() || self.read_pos < write_pos {
            let mut iov = [iovec::default(); 3];
            let mut iovcnt = 0usize;
            let hdr_rem = self.hdr_buf.len().saturating_sub(self.hdr_sent);
            let avail = write_pos.saturating_sub(self.read_pos) as usize;
            let to_send = avail.min(TX_CHUNK_MAX);

            if hdr_rem > 0 {
                iov[iovcnt].iov_base = self.hdr_buf[self.hdr_sent..].as_ptr() as *mut c_void;
                iov[iovcnt].iov_len = hdr_rem;
                iovcnt += 1;
            }
            if to_send > 0 {
                let (s1, s2) = ring.readable_slices(self.read_pos, to_send);
                if !s1.is_empty() {
                    iov[iovcnt].iov_base = s1.as_ptr() as *mut c_void;
                    iov[iovcnt].iov_len = s1.len();
                    iovcnt += 1;
                }
                if !s2.is_empty() {
                    iov[iovcnt].iov_base = s2.as_ptr() as *mut c_void;
                    iov[iovcnt].iov_len = s2.len();
                    iovcnt += 1;
                }
            }

            let mut flags = MSG_NOSIGNAL | MSG_DONTWAIT;
            if avail > to_send || (steady_mcast && hdr_rem == 0 && self.bytes_sent > 0) {
                flags |= MSG_MORE;
            }

            let msg = msghdr {
                msg_name: std::ptr::null_mut(),
                msg_namelen: 0,
                msg_iov: iov.as_mut_ptr(),
                msg_iovlen: iovcnt,
                msg_control: std::ptr::null_mut(),
                msg_controllen: 0,
                msg_flags: 0,
            };
            let n = unsafe { libc_ffi::sendmsg(self.fd, &msg, flags) };
            if n <= 0 {
                if n < 0 {
                    let err = last_errno();
                    if err == EAGAIN || err == EWOULDBLOCK {
                        if sent_any {
                            self.last_active_ms = libc_ffi::monotonic_ms();
                        }
                        self.update_epoll(ep_fd, EPOLLIN | EPOLLOUT | EPOLLRDHUP);
                        return false;
                    }
                }
                return true;
            }

            sent_any = true;
            let mut rem = n as usize;
            if hdr_rem > 0 {
                let adv = rem.min(hdr_rem);
                self.hdr_sent += adv;
                rem -= adv;
            }
            if rem > 0 {
                self.read_pos = self.read_pos.wrapping_add(rem as u64);
                self.bytes_sent = self.bytes_sent.saturating_add(rem as u64);
            }
        }

        if sent_any {
            self.last_active_ms = libc_ffi::monotonic_ms();
        }
        self.update_epoll(ep_fd, EPOLLIN | EPOLLRDHUP);
        false
    }

    /// Handle epoll event on upstream RTSP socket. Returns `true` if client must be closed.
    pub fn on_rtsp_event(
        &mut self,
        ep_fd: c_int,
        cfg: &MsdConfig,
        events: u32,
        mut next_gen: impl FnMut() -> u64,
    ) -> bool {
        let gen = self.rtsp_gen;
        if gen == 0 {
            return false;
        }
        let Some(r) = self.rtsp.as_deref_mut() else {
            return false;
        };
        if r.fd < 0 {
            return false;
        }
        if (events & (EPOLLERR | EPOLLHUP)) != 0 {
            return true;
        }

        if r.st == RtspState::Connecting && (events & EPOLLOUT) != 0 {
            let mut err: c_int = 0;
            let mut elen = std::mem::size_of::<c_int>() as socklen_t;
            let rc = unsafe {
                libc_ffi::getsockopt(
                    r.fd,
                    SOL_SOCKET,
                    SO_ERROR,
                    (&mut err as *mut c_int).cast::<c_void>(),
                    &mut elen,
                )
            };
            if rc < 0 || err != 0 {
                return true;
            }
            r.st = RtspState::Options;
            r.setup_uri = r.uri.clone();
            let uri = r.uri.clone();
            r.queue_cmd(ep_fd, self.slot, gen, &cfg.rtsp_ua, "OPTIONS", &uri, "");
        }

        if (events & EPOLLOUT) != 0 && r.tx_sent < r.tx_buf.len() {
            let n = unsafe {
                send(
                    r.fd,
                    r.tx_buf[r.tx_sent..].as_ptr().cast::<c_void>(),
                    r.tx_buf.len() - r.tx_sent,
                    MSG_NOSIGNAL | MSG_DONTWAIT,
                )
            };
            if n < 0 {
                let err = last_errno();
                if err != EAGAIN && err != EWOULDBLOCK {
                    return true;
                }
            } else {
                r.tx_sent += n as usize;
                if r.tx_sent >= r.tx_buf.len() {
                    let mut ev = epoll_event {
                        events: EPOLLIN,
                        pad: 0,
                        data: ep_make_token(EpKind::ClientRtsp, self.slot as u16, gen),
                    };
                    unsafe {
                        libc_ffi::epoll_ctl(ep_fd, EPOLL_CTL_MOD, r.fd, &mut ev);
                    }
                }
            }
        }

        if (events & EPOLLIN) == 0 {
            return false;
        }

        let mut tmp = [0u8; 4096];
        loop {
            let r = match self.rtsp.as_deref_mut() {
                Some(r) if r.fd >= 0 && self.rtsp_gen == gen => r,
                _ => return false,
            };
            let room = (RTSP_BUF_MAX - 1).saturating_sub(r.rx_buf.len());
            if room == 0 {
                break;
            }
            let want = room.min(tmp.len());
            let n = unsafe { recv(r.fd, tmp.as_mut_ptr().cast::<c_void>(), want, MSG_DONTWAIT) };
            if n == 0 {
                return true;
            }
            if n < 0 {
                let err = last_errno();
                if err == EAGAIN || err == EWOULDBLOCK {
                    break;
                }
                return true;
            }
            r.rx_buf.extend_from_slice(&tmp[..(n as usize)]);

            let mut rx_off = 0usize;
            let mut rtsp_dirty = false;
            let mut do_redirect: Option<String> = None;
            let mut should_close = false;

            loop {
                let r = self.rtsp.as_deref_mut().unwrap();
                if rx_off >= r.rx_buf.len() {
                    break;
                }
                let avail = r.rx_buf.len() - rx_off;
                if r.rx_buf[rx_off] == b'$' {
                    if avail < 4 {
                        break;
                    }
                    let ch = r.rx_buf[rx_off + 1];
                    let flen = u16::from_be_bytes([r.rx_buf[rx_off + 2], r.rx_buf[rx_off + 3]]) as usize;
                    if flen > RTSP_BUF_MAX - 8 {
                        should_close = true;
                        break;
                    }
                    if avail < 4 + flen {
                        break;
                    }
                    if ch == 0 && flen > 0 {
                        let pkt = &r.rx_buf[rx_off + 4..rx_off + 4 + flen];
                        let stripped = strip_rtp_payload(pkt);
                        if stripped.header_len < flen {
                            let pay = &pkt[stripped.header_len..];
                            r.ring.write_bytes(pay);
                            rtsp_dirty = true;
                        }
                    }
                    rx_off += 4 + flen;
                    continue;
                }

                if rx_off > 0 {
                    r.rx_buf.drain(..rx_off);
                    rx_off = 0;
                    if rtsp_dirty {
                        rtsp_dirty = false;
                        if self.flush_stream(ep_fd, None, cfg.drop_slow) {
                            return true;
                        }
                    }
                }

                let r = self.rtsp.as_deref_mut().unwrap();
                if r.st == RtspState::Streaming && r.rx_buf.first() == Some(&0x47) {
                    let data = std::mem::take(&mut r.rx_buf);
                    r.ring.write_bytes(&data);
                    r.rx_buf = Vec::with_capacity(RTSP_BUF_MAX);
                    if self.flush_stream(ep_fd, None, cfg.drop_slow) {
                        return true;
                    }
                    break;
                }

                let Some(resp) = parse_rtsp_response(&r.rx_buf) else {
                    break;
                };
                if let Some(sess) = resp.session_id {
                    r.session_id = sess;
                }

                if (resp.status_code == 301 || resp.status_code == 302)
                    && resp.location.is_some()
                    && r.redirects < 4
                {
                    do_redirect = resp.location;
                    break;
                }
                if resp.status_code < 200 || resp.status_code >= 300 {
                    should_close = true;
                    break;
                }

                if r.st == RtspState::Describe && resp.content_len > 0 {
                    let sdp_bytes = &r.rx_buf[resp.header_len..resp.total_len];
                    if let Ok(sdp) = std::str::from_utf8(sdp_bytes) {
                        if let Some(ctrl_uri) = extract_sdp_control_uri(sdp, &r.uri) {
                            r.setup_uri = ctrl_uri;
                        }
                    }
                }

                r.rx_buf.drain(..resp.total_len);
                match r.st {
                    RtspState::Options => {
                        r.st = RtspState::Describe;
                        let uri = r.uri.clone();
                        r.queue_cmd(
                            ep_fd,
                            self.slot,
                            gen,
                            &cfg.rtsp_ua,
                            "DESCRIBE",
                            &uri,
                            "Accept: application/sdp\r\n",
                        );
                    }
                    RtspState::Describe => {
                        r.st = RtspState::Setup;
                        let suri = r.setup_uri.clone();
                        r.queue_cmd(
                            ep_fd,
                            self.slot,
                            gen,
                            &cfg.rtsp_ua,
                            "SETUP",
                            &suri,
                            "Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n",
                        );
                    }
                    RtspState::Setup => {
                        r.st = RtspState::Play;
                        let uri = r.uri.clone();
                        r.queue_cmd(
                            ep_fd,
                            self.slot,
                            gen,
                            &cfg.rtsp_ua,
                            "PLAY",
                            &uri,
                            "Range: npt=0.000-\r\n",
                        );
                    }
                    RtspState::Play => {
                        r.st = RtspState::Streaming;
                        r.deadline_ms = 0;
                    }
                    _ => {}
                }
            }

            if should_close {
                return true;
            }
            if let Some(loc) = do_redirect {
                let r = self.rtsp.as_deref_mut().unwrap();
                r.redirects += 1;
                self.rtsp_gen = 0;
                r.close_fd(ep_fd);
                r.session_id.clear();
                let Some(parsed) = parse_rtsp_url(&loc) else {
                    return true;
                };
                r.host = parsed.host;
                r.port = parsed.port;
                r.uri = parsed.uri;
                let new_gen = next_gen();
                if r.connect(ep_fd, &cfg.ucast_ifname, self.slot, new_gen).is_err() {
                    return true;
                }
                self.rtsp_gen = new_gen;
                return false;
            }

            if rx_off > 0 {
                if let Some(r) = self.rtsp.as_deref_mut() {
                    r.rx_buf.drain(..rx_off);
                }
            }
            if rtsp_dirty && self.flush_stream(ep_fd, None, cfg.drop_slow) {
                return true;
            }
        }
        false
    }
}

pub fn read_http_request_chunk(c: &mut HttpClient) -> HttpReadOutcome {
    let room = (HTTP_REQ_MAX - 1).saturating_sub(c.req_buf.len());
    if room == 0 {
        return HttpReadOutcome::TooLarge;
    }
    let mut tmp = [0u8; 2048];
    let want = room.min(tmp.len());
    let n = unsafe { recv(c.fd, tmp.as_mut_ptr().cast::<c_void>(), want, MSG_DONTWAIT) };
    if n <= 0 {
        if n < 0 {
            let err = last_errno();
            if err == EAGAIN || err == EWOULDBLOCK {
                return HttpReadOutcome::NeedMore;
            }
        }
        return HttpReadOutcome::Closed;
    }
    c.req_buf.extend_from_slice(&tmp[..(n as usize)]);
    let complete = c.req_buf.windows(4).any(|w| w == b"\r\n\r\n")
        || c.req_buf.windows(2).any(|w| w == b"\n\n");
    if complete {
        HttpReadOutcome::Complete
    } else if c.req_buf.len() >= HTTP_REQ_MAX - 1 {
        HttpReadOutcome::TooLarge
    } else {
        HttpReadOutcome::NeedMore
    }
}

pub enum HttpReadOutcome {
    NeedMore,
    Complete,
    TooLarge,
    Closed,
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Render `/status.json` (RFC 8259 via `JsonWriter`) or `/status` HTML page.
pub fn render_status_payload(
    cfg: &MsdConfig,
    start_ms: u64,
    active_clients: usize,
    hubs: &[Option<ChannelHub>],
    clients: &[Option<HttpClient>],
    as_html: bool,
) -> String {
    let now = libc_ffi::monotonic_ms();
    let up_sec = now.saturating_sub(start_ms) / 1000;

    let mut active_hubs: u64 = 0;
    let mut total_kbps: u64 = 0;
    for h in hubs.iter().flatten() {
        active_hubs += 1;
        total_kbps = total_kbps.saturating_add(u64::from(h.bitrate_kbps));
    }

    let eff_igmp = if !cfg.igmp_ifname.is_empty() {
        cfg.igmp_ifname.as_str()
    } else {
        cfg.mcast_ifname.as_str()
    };

    if !as_html {
        let mut w = JsonWriter::with_capacity(4096);
        w.begin_obj();
        w.kv_bool("running", true);
        w.kv_i64("pid", i64::from(unsafe { libc_ffi::getpid() }));
        w.kv_u64("uptime", up_sec);
        w.kv_u64("port", u64::from(cfg.bind_port));
        w.kv_str("mcast_iface", &cfg.mcast_ifname);
        w.kv_str("igmp_iface", eff_igmp);
        w.kv_str("ucast_iface", &cfg.ucast_ifname);
        w.kv_u64("ring_kb", (cfg.ring_bytes / 1024) as u64);
        w.kv_u64("precache_kb", (cfg.precache_bytes / 1024) as u64);
        w.kv_u64("active_channels", active_hubs);
        w.kv_u64("active_clients", active_clients as u64);
        w.kv_u64("total_kbps", total_kbps);

        w.key_arr("channels");
        for h in hubs.iter().flatten() {
            let fcc_lbl = match h.fcc_st {
                FccState::Unicast | FccState::ReqSent => "fcc_burst",
                FccState::Syncing => "fcc_sync",
                FccState::Off | FccState::McastActive => "multicast",
            };
            w.begin_obj();
            w.kv_str("group", &format!("{}:{}", h.mcast_addr, h.mcast_port));
            w.kv_str("mode", fcc_lbl);
            w.kv_u64("clients", h.client_slots.len() as u64);
            w.kv_u64("kbps", u64::from(h.bitrate_kbps));
            w.kv_u64("bytes", h.total_bytes);
            w.end_obj();
        }
        w.end_arr();

        w.key_arr("clients");
        for c in clients.iter().flatten() {
            if c.mode != ClientMode::HubStream && c.mode != ClientMode::RtspStream {
                continue;
            }
            w.begin_obj();
            w.kv_str("ip", &c.peer_ip.to_string());
            w.kv_str("stream", &c.req_label);
            w.kv_str(
                "type",
                if c.mode == ClientMode::RtspStream {
                    "rtsp"
                } else {
                    "mcast"
                },
            );
            w.kv_u64("uptime", now.saturating_sub(c.connected_ms) / 1000);
            w.kv_u64("bytes", c.bytes_sent);
            w.end_obj();
        }
        w.end_arr();

        w.end_obj();
        let mut s = w.into_string();
        s.push('\n');
        return s;
    }

    let mcast_disp = if cfg.mcast_ifname.is_empty() {
        "any".to_string()
    } else {
        html_escape(&cfg.mcast_ifname)
    };
    let igmp_disp = if eff_igmp.is_empty() {
        "any".to_string()
    } else {
        html_escape(eff_igmp)
    };
    let ucast_disp = if cfg.ucast_ifname.is_empty() {
        "any".to_string()
    } else {
        html_escape(&cfg.ucast_ifname)
    };

    let mut out = String::with_capacity(4096);
    let _ = write!(
        out,
        "<!doctype html><html><head><meta charset='utf-8'>\
         <title>zte-iptv-msd Status</title>\
         <style>body{{font-family:system-ui,sans-serif;max-width:860px;margin:24px auto;padding:0 16px}}\
         table{{width:100%;border-collapse:collapse;margin-top:12px}}\
         th,td{{border:1px solid #ddd;padding:8px;text-align:left;font-size:14px}}</style></head><body>\
         <h2>zte-iptv-msd Stream Hub</h2>\
         <p>Uptime: {up_sec}s &middot; Multicast IF: <b>{mcast_disp}</b> &middot; IGMP IF: <b>{igmp_disp}</b> &middot; Unicast/FCC IF: <b>{ucast_disp}</b> \
         &middot; Active Channels: <b>{active_hubs}</b> &middot; Clients: <b>{active_clients}</b> &middot; Bitrate: <b>{:.2} Mbps</b></p>\
         <table><tr><th>Channel / Target</th><th>State</th><th>Clients</th><th>Bitrate</th><th>Transferred</th></tr>",
        (total_kbps as f64) / 1000.0
    );

    for h in hubs.iter().flatten() {
        let state_lbl = if h.fcc_st == FccState::McastActive {
            "Multicast"
        } else {
            "FCC Fast-Burst"
        };
        let _ = write!(
            out,
            "<tr><td>{}:{}</td><td>{state_lbl}</td><td>{}</td><td>{:.2} Mbps</td><td>{:.2} MiB</td></tr>",
            h.mcast_addr,
            h.mcast_port,
            h.client_slots.len(),
            f64::from(h.bitrate_kbps) / 1000.0,
            (h.total_bytes as f64) / 1_048_576.0
        );
    }
    out.push_str("</table></body></html>\n");
    out
}
