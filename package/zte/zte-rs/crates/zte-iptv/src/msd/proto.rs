// SPDX-License-Identifier: GPL-2.0-only
//! Pure protocol codecs, bounded power-of-2 ring buffer, RTP depacketizer,
//! FCC RTCP encoder/parser, HTTP request router, RTSP parser, and CLI parsing
//! for `zte-iptv-msd`. Zero OS I/O dependencies.

use std::net::Ipv4Addr;

pub const MAX_CLIENTS_CAP: usize = 128;
pub const MAX_HUBS: usize = 64;
pub const BATCH_PKTS: usize = 64;
pub const MAX_UDP_PKT: usize = 1600;
pub const TX_COALESCE_BYTES: usize = 16 * 1024;
pub const TX_COALESCE_MS: u64 = 8;
pub const TX_CHUNK_MAX: usize = 128 * 1024;
pub const HTTP_REQ_MAX: usize = 2048;
pub const RTSP_BUF_MAX: usize = 8192;
pub const RTSP_RING_SIZE: usize = 512 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EpKind {
    Listen = 1,
    Timer = 2,
    HubMcast = 3,
    HubFccRtp = 4,
    HubFccRtcp = 5,
    ClientHttp = 6,
    ClientRtsp = 7,
}

impl EpKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Listen),
            2 => Some(Self::Timer),
            3 => Some(Self::HubMcast),
            4 => Some(Self::HubFccRtp),
            5 => Some(Self::HubFccRtcp),
            6 => Some(Self::ClientHttp),
            7 => Some(Self::ClientRtsp),
            _ => None,
        }
    }
}

pub const EP_GEN_MASK: u64 = (1u64 << 40) - 1;

#[inline]
pub fn ep_make_token(kind: EpKind, slot: u16, gen: u64) -> u64 {
    ((kind as u64) << 56) | ((slot as u64) << 40) | (gen & EP_GEN_MASK)
}

#[inline]
pub fn ep_token_kind(tok: u64) -> Option<EpKind> {
    EpKind::from_u8(((tok >> 56) & 0xff) as u8)
}

#[inline]
pub fn ep_token_slot(tok: u64) -> usize {
    ((tok >> 40) & 0xffff) as usize
}

#[inline]
pub fn ep_token_gen(tok: u64) -> u64 {
    tok & EP_GEN_MASK
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FccState {
    Off,
    ReqSent,
    Unicast,
    Syncing,
    McastActive,
}

/// Round requested ring buffer size up to a power of two in [64 KiB, 32 MiB].
pub fn round_pow2(v: usize) -> usize {
    let mut p: usize = 65536;
    while p < v && p < (32 * 1024 * 1024) {
        p <<= 1;
    }
    p
}

/// Fixed-capacity power-of-2 ring buffer (zero unbounded growth, zero realloc).
pub struct RingBuffer {
    buf: Box<[u8]>,
    mask: usize,
    pub write_pos: u64,
}

impl RingBuffer {
    pub fn new(power_of_two_size: usize) -> Self {
        debug_assert!(power_of_two_size.is_power_of_two());
        let size = power_of_two_size.max(65536);
        let size = if size.is_power_of_two() {
            size
        } else {
            round_pow2(size)
        };
        Self {
            buf: vec![0u8; size].into_boxed_slice(),
            mask: size - 1,
            write_pos: 0,
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    #[inline]
    pub fn mask(&self) -> usize {
        self.mask
    }

    #[inline]
    pub fn as_ptr(&self) -> *const u8 {
        self.buf.as_ptr()
    }

    /// Append bytes into the bounded ring, overwriting oldest data if `data.len() > ring_size`.
    pub fn write_bytes(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let ring_size = self.buf.len();
        if data.len() > ring_size {
            data = &data[data.len() - ring_size..];
        }
        let off = (self.write_pos as usize) & self.mask;
        let first = ring_size - off;
        if first >= data.len() {
            self.buf[off..off + data.len()].copy_from_slice(data);
        } else {
            self.buf[off..ring_size].copy_from_slice(&data[..first]);
            self.buf[..data.len() - first].copy_from_slice(&data[first..]);
        }
        self.write_pos = self.write_pos.wrapping_add(data.len() as u64);
    }

    /// Scan up to 376 bytes forward from `*read_pos` to align onto two 188B MPEG-TS 0x47 sync bytes.
    pub fn align_precache_ts(&self, read_pos: &mut u64) {
        let max_scan = self.write_pos.saturating_sub(*read_pos).min(376);
        let mut i: u64 = 0;
        while i + 188 < max_scan {
            let p = *read_pos + i;
            let b0 = self.buf[(p as usize) & self.mask];
            let b1 = self.buf[((p + 188) as usize) & self.mask];
            if b0 == 0x47 && b1 == 0x47 {
                *read_pos = p;
                return;
            }
            i += 1;
        }
    }

    /// Return up to two contiguous slices covering `min(write_pos - read_pos, max_len)` bytes.
    pub fn readable_slices(&self, read_pos: u64, max_len: usize) -> (&[u8], &[u8]) {
        if read_pos >= self.write_pos || max_len == 0 {
            return (&[], &[]);
        }
        let avail = (self.write_pos - read_pos) as usize;
        let to_send = avail.min(max_len).min(self.buf.len());
        let off = (read_pos as usize) & self.mask;
        let first = self.buf.len() - off;
        if first >= to_send {
            (&self.buf[off..off + to_send], &[])
        } else {
            (&self.buf[off..], &self.buf[..to_send - first])
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtpStripResult {
    pub header_len: usize,
    pub seq: Option<u16>,
}

/// Strip RTP header if present; pass raw MPEG-TS packets (0x47 sync) untouched.
/// Returns `header_len >= pkt.len()` for malformed RTP packets that should be dropped.
pub fn strip_rtp_payload(pkt: &[u8]) -> RtpStripResult {
    let len = pkt.len();
    if len == 0 {
        return RtpStripResult {
            header_len: 0,
            seq: None,
        };
    }

    // Direct raw MPEG-TS over UDP
    if pkt[0] == 0x47
        && (len < 188 || len % 188 == 0 || (len >= 189 && pkt[188] == 0x47))
    {
        return RtpStripResult {
            header_len: 0,
            seq: None,
        };
    }

    if len <= 12 || (pkt[0] & 0xc0) != 0x80 {
        return RtpStripResult {
            header_len: 0,
            seq: None,
        };
    }

    let cc = (pkt[0] & 0x0f) as usize;
    let ext = (pkt[0] & 0x10) != 0;
    let pad = (pkt[0] & 0x20) != 0;
    let mut hdr = 12 + cc * 4;

    if len <= hdr {
        return RtpStripResult {
            header_len: len,
            seq: None,
        };
    }
    if ext {
        if len < hdr + 4 {
            return RtpStripResult {
                header_len: len,
                seq: None,
            };
        }
        let ext_words = u16::from_be_bytes([pkt[hdr + 2], pkt[hdr + 3]]) as usize;
        hdr += 4 + ext_words * 4;
        if len <= hdr {
            return RtpStripResult {
                header_len: len,
                seq: None,
            };
        }
    }
    if pad {
        let pad_len = pkt[len - 1] as usize;
        if pad_len == 0 || hdr + pad_len >= len {
            return RtpStripResult {
                header_len: len,
                seq: None,
            };
        }
    }

    let seq = u16::from_be_bytes([pkt[2], pkt[3]]);
    RtpStripResult {
        header_len: hdr,
        seq: Some(seq),
    }
}

/// Encode 40-byte Telecom/Unicom/ZTE/Huawei FCC Request (RTCP PT=205, FMT=2).
pub fn encode_fcc_request(mcast_addr: Ipv4Addr, mcast_port: u16, fcc_cli_port: u16) -> [u8; 40] {
    let mut pkt = [0u8; 40];
    pkt[0] = 0x80 | 2; // V=2, P=0, FMT=2
    pkt[1] = 205;      // RTPFB
    pkt[2] = 0;
    pkt[3] = 9;        // 9 dwords = 40 bytes
    pkt[8..12].copy_from_slice(&mcast_addr.octets());
    pkt[16..18].copy_from_slice(&fcc_cli_port.to_be_bytes());
    pkt[18..20].copy_from_slice(&mcast_port.to_be_bytes());
    pkt[20..24].copy_from_slice(&mcast_addr.octets());
    pkt
}

/// Encode 16-byte FCC Stop / Termination message (RTCP PT=205, FMT=5).
pub fn encode_fcc_term(mcast_addr: Ipv4Addr, have_seq: bool, last_seq: u16) -> [u8; 16] {
    let mut pkt = [0u8; 16];
    pkt[0] = 0x80 | 5; // V=2, FMT=5
    pkt[1] = 205;      // RTPFB
    pkt[2] = 0;
    pkt[3] = 3;        // 3 dwords = 16 bytes
    pkt[8..12].copy_from_slice(&mcast_addr.octets());
    pkt[12] = if have_seq { 0 } else { 1 };
    pkt[14..16].copy_from_slice(&last_seq.to_be_bytes());
    pkt
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FccRtcpMsg {
    Response36 {
        result: u8,
        action: u8,
        sig_port: u16,
        media_port: u16,
        server_ip: Ipv4Addr,
        valid_time: u32,
        speed: u32,
        speed_after_sync: u32,
    },
    ResponseLegacy20 {
        result: u8,
        sig_port: u16,
        server_ip: Ipv4Addr,
    },
    SyncNotify,
    Unexpected {
        fmt: u8,
        pt: u8,
        bytes: usize,
    },
}

/// Parse incoming FCC RTCP feedback packet (PT=205).
pub fn parse_fcc_rtcp(buf: &[u8]) -> Option<FccRtcpMsg> {
    if buf.len() < 12 || buf[1] != 205 {
        return None;
    }
    let fmt = buf[0] & 0x1f;
    if fmt == 3 && buf.len() >= 36 {
        Some(FccRtcpMsg::Response36 {
            result: buf[12],
            action: buf[13],
            sig_port: u16::from_be_bytes([buf[14], buf[15]]),
            media_port: u16::from_be_bytes([buf[16], buf[17]]),
            server_ip: Ipv4Addr::new(buf[20], buf[21], buf[22], buf[23]),
            valid_time: u32::from_be_bytes([buf[24], buf[25], buf[26], buf[27]]),
            speed: u32::from_be_bytes([buf[28], buf[29], buf[30], buf[31]]),
            speed_after_sync: u32::from_be_bytes([buf[32], buf[33], buf[34], buf[35]]),
        })
    } else if fmt == 3 && buf.len() >= 20 {
        Some(FccRtcpMsg::ResponseLegacy20 {
            result: buf[12],
            sig_port: u16::from_be_bytes([buf[14], buf[15]]),
            server_ip: Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]),
        })
    } else if fmt == 4 {
        Some(FccRtcpMsg::SyncNotify)
    } else {
        Some(FccRtcpMsg::Unexpected {
            fmt,
            pt: buf[1],
            bytes: buf.len(),
        })
    }
}

pub fn parse_port_strict(s: &str) -> Option<u16> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let v: u32 = s.parse().ok()?;
    if (1..=65535).contains(&v) {
        Some(v as u16)
    } else {
        None
    }
}

pub fn parse_ip_port(s: &str) -> Option<(Ipv4Addr, u16)> {
    let s = s.strip_prefix('@').unwrap_or(s);
    if s.is_empty() || s.len() >= 96 {
        return None;
    }
    let (ip_str, port_str) = s.split_once(':')?;
    let port = parse_port_strict(port_str)?;
    let ip: Ipv4Addr = ip_str.parse().ok()?;
    Some((ip, port))
}

pub fn extract_query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    if query.is_empty() {
        return None;
    }
    for pair in query.split('&') {
        if let Some(rest) = pair.strip_prefix(key) {
            if let Some(val) = rest.strip_prefix('=') {
                return Some(val);
            }
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtspUrl {
    pub host: String,
    pub port: u16,
    pub uri: String,
}

pub fn parse_rtsp_url(raw: &str) -> Option<RtspUrl> {
    let p = if raw
        .as_bytes()
        .get(..7)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"rtsp://"))
    {
        &raw[7..]
    } else {
        raw.strip_prefix('/').unwrap_or(raw)
    };
    let (hostport, path) = match p.find('/') {
        Some(idx) => (&p[..idx], &p[idx..]),
        None => (p, "/"),
    };
    if hostport.is_empty() || hostport.len() >= 160 {
        return None;
    }
    let (host, port) = match hostport.split_once(':') {
        Some((h, ps)) => (h, parse_port_strict(ps)?),
        None => (hostport, 554u16),
    };
    if host.is_empty() || host.len() >= 128 {
        return None;
    }
    let mut uri = format!("rtsp://{host}:{port}{path}");
    uri.truncate(511);
    Some(RtspUrl {
        host: host.to_string(),
        port,
        uri,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedRtspResponse {
    pub total_len: usize,
    pub status_code: i32,
    pub content_len: usize,
    pub header_len: usize,
    pub location: Option<String>,
    pub session_id: Option<String>,
}

/// Parse an RTSP response if complete headers + Content-Length body are present in `buf`.
pub fn parse_rtsp_response(buf: &[u8]) -> Option<ParsedRtspResponse> {
    let hdr_pos = buf.windows(4).position(|w| w == b"\r\n\r\n")?;
    let hlen = hdr_pos + 4;
    let hdr_text = std::str::from_utf8(&buf[..hdr_pos]).ok()?;
    let mut lines = hdr_text.split("\r\n");
    let status_line = lines.next()?;

    let mut status_code: i32 = 0;
    let mut parts = status_line.split_whitespace();
    if let (Some(proto), Some(code_str)) = (parts.next(), parts.next()) {
        if proto.starts_with("RTSP/") {
            status_code = code_str.parse().unwrap_or(0);
        }
    }

    let mut content_len: usize = 0;
    let mut location: Option<String> = None;
    let mut session_id: Option<String> = None;

    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let v = v.trim_start_matches(' ');
            if k.eq_ignore_ascii_case("Content-Length") {
                content_len = v.trim().parse().unwrap_or(0);
            } else if k.eq_ignore_ascii_case("Location") {
                let mut loc = v.to_string();
                loc.truncate(511);
                location = Some(loc);
            } else if k.eq_ignore_ascii_case("Session") {
                let sess = v.split(';').next().unwrap_or("").to_string();
                let mut s = sess;
                s.truncate(127);
                session_id = Some(s);
            }
        }
    }

    let total_len = hlen.checked_add(content_len)?;
    if buf.len() < total_len {
        return None;
    }

    Some(ParsedRtspResponse {
        total_len,
        status_code,
        content_len,
        header_len: hlen,
        location,
        session_id,
    })
}

/// Extract `a=control:` track URI from SDP body if present and not `*`.
pub fn extract_sdp_control_uri(sdp: &str, base_uri: &str) -> Option<String> {
    let idx = sdp.find("a=control:")?;
    let rest = sdp[idx + 10..].trim_start_matches(' ');
    let ctrl = rest.split(&['\r', '\n'][..]).next().unwrap_or("");
    if ctrl.is_empty() || ctrl.len() >= 256 || ctrl.starts_with('*') {
        return None;
    }
    if ctrl
        .as_bytes()
        .get(..7)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"rtsp://"))
    {
        let mut s = ctrl.to_string();
        let mut n = s.len().min(511);
        while n > 0 && !s.is_char_boundary(n) {
            n -= 1;
        }
        s.truncate(n);
        Some(s)
    } else {
        let base = base_uri.split('?').next().unwrap_or(base_uri);
        let mut s = format!("{base}/{ctrl}");
        let mut n = s.len().min(511);
        while n > 0 && !s.is_char_boundary(n) {
            n -= 1;
        }
        s.truncate(n);
        Some(s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpParsedRoute {
    Status { html: bool, is_head: bool },
    Multicast {
        mcast_addr: Ipv4Addr,
        mcast_port: u16,
        fcc_addr: Option<Ipv4Addr>,
        fcc_port: u16,
        explicit_fcc_route: bool,
        is_head: bool,
    },
    Rtsp {
        target: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRouteError {
    pub code: u16,
    pub message: &'static str,
}

/// Parse an HTTP request buffer into a validated route or HTTP error response.
pub fn parse_http_request(
    req: &str,
    expected_token: &str,
    default_fcc: Option<(Ipv4Addr, u16)>,
    enable_rtsp: bool,
) -> Result<HttpParsedRoute, HttpRouteError> {
    let first_line = req.lines().next().unwrap_or("");
    let mut toks = first_line.split_whitespace();
    let (Some(method), Some(url)) = (toks.next(), toks.next()) else {
        return Err(HttpRouteError {
            code: 400,
            message: "Bad Request\n",
        });
    };

    let is_head = method.eq_ignore_ascii_case("HEAD");
    if !is_head && !method.eq_ignore_ascii_case("GET") {
        return Err(HttpRouteError {
            code: 405,
            message: "Method Not Allowed\n",
        });
    }

    let (path, query) = match url.split_once('?') {
        Some((p, q)) => (p, q),
        None => (url, ""),
    };

    if !expected_token.is_empty() {
        let qtok = extract_query_param(query, "token")
            .or_else(|| extract_query_param(query, "r2h-token"));
        if qtok != Some(expected_token) {
            return Err(HttpRouteError {
                code: 403,
                message: "Forbidden (Invalid Token)\n",
            });
        }
    }

    if path == "/status" || path == "/status.json" {
        return Ok(HttpParsedRoute::Status {
            html: path == "/status",
            is_head,
        });
    }

    if path.starts_with("/udp/") || path.starts_with("/rtp/") || path.starts_with("/fcc/") {
        let (mut f_addr, mut f_port) = match default_fcc {
            Some((ip, p)) => (Some(ip), p),
            None => (None, 0),
        };
        let (m_ip, m_port, explicit_fcc_route) = if let Some(rest) = path.strip_prefix("/fcc/") {
            let Some((fpart, mpart)) = rest.split_once('/') else {
                return Err(HttpRouteError {
                    code: 400,
                    message: "Invalid /fcc/<srv>/<mcast> URL\n",
                });
            };
            let (Some((fip, fp)), Some((mip, mp))) = (parse_ip_port(fpart), parse_ip_port(mpart))
            else {
                return Err(HttpRouteError {
                    code: 400,
                    message: "Invalid FCC or multicast address\n",
                });
            };
            f_addr = Some(fip);
            f_port = fp;
            (mip, mp, true)
        } else {
            let Some((mip, mp)) = parse_ip_port(&path[5..]) else {
                return Err(HttpRouteError {
                    code: 400,
                    message: "Expected /rtp/<group_ip>:<port>\n",
                });
            };
            if let Some(fcc_q) = extract_query_param(query, "fcc") {
                if let Some((fip, fp)) = parse_ip_port(fcc_q) {
                    f_addr = Some(fip);
                    f_port = fp;
                }
            }
            (mip, mp, false)
        };

        if (u32::from(m_ip) & 0xf000_0000) != 0xe000_0000 {
            return Err(HttpRouteError {
                code: 400,
                message: "Address is not an IPv4 multicast group\n",
            });
        }

        return Ok(HttpParsedRoute::Multicast {
            mcast_addr: m_ip,
            mcast_port: m_port,
            fcc_addr: f_addr,
            fcc_port: f_port,
            explicit_fcc_route,
            is_head,
        });
    }

    if let Some(rest) = path.strip_prefix("/rtsp/") {
        if enable_rtsp {
            let target = if !query.is_empty() {
                format!("{rest}?{query}")
            } else {
                rest.to_string()
            };
            return Ok(HttpParsedRoute::Rtsp { target });
        }
    }

    Err(HttpRouteError {
        code: 404,
        message: "Not Found. Use /rtp/<group>:<port>, /udp/<group>:<port>, /rtsp/..., or /status\n",
    })
}

#[derive(Debug, Clone)]
pub struct MsdConfig {
    pub bind_ip: String,
    pub bind_port: u16,
    pub mcast_ifname: String,
    pub igmp_ifname: String,
    pub ucast_ifname: String,
    pub ring_bytes: usize,
    pub precache_bytes: usize,
    pub rcvbuf_bytes: i32,
    pub max_clients: usize,
    pub drop_slow: bool,
    pub rejoin_sec: i32,
    pub enable_fcc: bool,
    pub def_fcc_addr: Option<Ipv4Addr>,
    pub def_fcc_port: u16,
    pub fcc_timeout_ms: u32,
    pub enable_rtsp: bool,
    pub rtsp_ua: String,
    pub token: String,
    pub status_path: String,
    pub bind_cpu: i32,
}

impl Default for MsdConfig {
    fn default() -> Self {
        Self {
            bind_ip: "0.0.0.0".to_string(),
            bind_port: 4022,
            mcast_ifname: String::new(),
            igmp_ifname: String::new(),
            ucast_ifname: String::new(),
            ring_bytes: round_pow2(2048 * 1024),
            precache_bytes: 512 * 1024,
            rcvbuf_bytes: 1024 * 1024,
            max_clients: 16,
            drop_slow: false,
            rejoin_sec: 0,
            enable_fcc: true,
            def_fcc_addr: None,
            def_fcc_port: 0,
            fcc_timeout_ms: 4000,
            enable_rtsp: true,
            rtsp_ua: "Lavf/60.16.100".to_string(),
            token: String::new(),
            status_path: "/var/run/zte-iptv-msd/status.json".to_string(),
            bind_cpu: -1,
        }
    }
}

fn c_atoi_prefix(s: &str) -> i32 {
    let trimmed = s.trim_start();
    let mut neg = false;
    let mut bytes = trimmed.bytes().peekable();
    if let Some(&b) = bytes.peek() {
        if b == b'-' {
            neg = true;
            bytes.next();
        } else if b == b'+' {
            bytes.next();
        }
    }
    let mut acc: i64 = 0;
    for b in bytes {
        if b.is_ascii_digit() {
            acc = acc.saturating_mul(10).saturating_add(i64::from(b - b'0'));
        } else {
            break;
        }
    }
    if neg {
        acc = -acc;
    }
    acc.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
}

/// Parse getopt-compatible CLI flags: `b:p:m:g:u:R:P:B:c:j:F:T:U:k:s:C:DNXh`.
pub fn parse_msd_args(args: &[String]) -> Result<MsdConfig, ()> {
    let mut cfg = MsdConfig::default();
    let mut ring_kb: i32 = 2048;
    let mut precache_kb: i32 = 512;
    let mut rcvbuf_kb: i32 = 1024;
    let mut i = 0usize;

    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            i += 1;
            continue;
        }
        let chars: Vec<char> = arg[1..].chars().collect();
        let mut ci = 0usize;
        while ci < chars.len() {
            let ch = chars[ci];
            ci += 1;
            let takes_val = matches!(
                ch,
                'b' | 'p' | 'm' | 'g' | 'u' | 'R' | 'P' | 'B' | 'c' | 'j' | 'F' | 'T' | 'U'
                    | 'k' | 's' | 'C'
            );
            let val_str: Option<String> = if takes_val {
                if ci < chars.len() {
                    let rest: String = chars[ci..].iter().collect();
                    ci = chars.len();
                    Some(rest)
                } else if i + 1 < args.len() {
                    i += 1;
                    Some(args[i].clone())
                } else {
                    return Err(());
                }
            } else {
                None
            };

            let val = val_str.unwrap_or_default();
            match ch {
                'b' => {
                    let mut v = val;
                    v.truncate(63);
                    cfg.bind_ip = v;
                }
                'p' => {
                    let p = c_atoi_prefix(&val) as u16;
                    cfg.bind_port = if p == 0 { 4022 } else { p };
                }
                'm' => {
                    let mut v = val;
                    v.truncate(crate::net_ffi::IFNAMSIZ - 1);
                    cfg.mcast_ifname = v;
                }
                'g' => {
                    let mut v = val;
                    v.truncate(crate::net_ffi::IFNAMSIZ - 1);
                    cfg.igmp_ifname = v;
                }
                'u' => {
                    let mut v = val;
                    v.truncate(crate::net_ffi::IFNAMSIZ - 1);
                    cfg.ucast_ifname = v;
                }
                'R' => ring_kb = c_atoi_prefix(&val),
                'P' => precache_kb = c_atoi_prefix(&val),
                'B' => rcvbuf_kb = c_atoi_prefix(&val),
                'c' => {
                    cfg.max_clients = c_atoi_prefix(&val).clamp(1, MAX_CLIENTS_CAP as i32) as usize;
                }
                'j' => cfg.rejoin_sec = c_atoi_prefix(&val),
                'F' => {
                    if let Some((ip, p)) = parse_ip_port(&val) {
                        cfg.def_fcc_addr = Some(ip);
                        cfg.def_fcc_port = p;
                    }
                }
                'T' => {
                    let t = c_atoi_prefix(&val);
                    cfg.fcc_timeout_ms = (t.max(1000)) as u32;
                }
                'U' => {
                    let mut v = val;
                    v.truncate(95);
                    cfg.rtsp_ua = v;
                }
                'k' => {
                    let mut v = val;
                    v.truncate(95);
                    cfg.token = v;
                }
                's' => cfg.status_path = val,
                'C' => cfg.bind_cpu = c_atoi_prefix(&val),
                'D' => cfg.drop_slow = true,
                'N' => cfg.enable_fcc = false,
                'X' => cfg.enable_rtsp = false,
                _ => return Err(()),
            }
        }
        i += 1;
    }

    let ring_kb = ring_kb.clamp(256, 32768) as usize;
    cfg.ring_bytes = round_pow2(ring_kb * 1024);
    let pre = (precache_kb.max(0) as usize) * 1024;
    cfg.precache_bytes = pre.min(cfg.ring_bytes / 2);
    cfg.rcvbuf_bytes = rcvbuf_kb.max(128) * 1024;
    Ok(cfg)
}
