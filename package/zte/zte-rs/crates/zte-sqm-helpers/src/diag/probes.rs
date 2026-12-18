// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust multiplexed native ICMP echo prober for `zte-diag` (zero `ping` forks).
//!
//! Sends 5 ICMP Echo Requests per target (up to 4 targets concurrently) over a single
//! non-blocking ICMP socket (`SOCK_DGRAM` preferred, `SOCK_RAW` fallback) multiplexed via
//! `poll(2)`, completing in `<= 1.3s` wall time.

use std::net::Ipv4Addr;
use std::os::raw::{c_int, c_void};

use zte_sys::libc_ffi::{
    close, fcntl, getpid, monotonic_ms, poll, pollfd, recvfrom, sendto, socket, F_GETFL, F_SETFL,
    IPPROTO_ICMP, O_NONBLOCK, POLLIN, SOCK_DGRAM, SOCK_RAW,
};

use super::verdict::ProbeResult;

const PROBE_ROUNDS: u16 = 5;
const ROUND_GAP_MS: u64 = 150;
const TAIL_WAIT_MS: u64 = 450;
const ICMP_ECHO_REQ: u8 = 8;
const ICMP_ECHO_REPLY: u8 = 0;

/// Compute RFC 1071 16-bit one's-complement checksum (big-endian wire order).
pub fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0usize;
    while i + 1 < data.len() {
        sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    if i < data.len() {
        sum += u32::from(data[i]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Build a 16-byte ICMP Echo Request carrying a 64-bit monotonic timestamp payload.
pub fn build_icmp_echo(id: u16, seq: u16, sent_ms: u64) -> [u8; 16] {
    let mut pkt = [0u8; 16];
    pkt[0] = ICMP_ECHO_REQ;
    pkt[1] = 0;
    pkt[4..6].copy_from_slice(&id.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    pkt[8..16].copy_from_slice(&sent_ms.to_be_bytes());
    let csum = icmp_checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    pkt
}

/// Parse an ICMP Echo Reply from either `SOCK_DGRAM` (starts at ICMP header) or `SOCK_RAW`
/// (starts at IPv4 header) and return `(id, seq, sent_ms)`.
pub fn parse_icmp_echo_reply(buf: &[u8], raw_ip_hdr: bool) -> Option<(u16, u16, u64)> {
    let off = if raw_ip_hdr {
        if buf.len() < 20 || (buf[0] >> 4) != 4 {
            return None;
        }
        let ihl = ((buf[0] & 0x0F) as usize) * 4;
        if ihl < 20 || buf.len() < ihl + 16 {
            return None;
        }
        ihl
    } else {
        if buf.len() < 16 {
            return None;
        }
        0
    };
    let icmp = &buf[off..];
    if icmp.len() < 16 || icmp[0] != ICMP_ECHO_REPLY || icmp[1] != 0 {
        return None;
    }
    let id = u16::from_be_bytes([icmp[4], icmp[5]]);
    let seq = u16::from_be_bytes([icmp[6], icmp[7]]);
    let sent_ms = u64::from_be_bytes([
        icmp[8], icmp[9], icmp[10], icmp[11], icmp[12], icmp[13], icmp[14], icmp[15],
    ]);
    Some((id, seq, sent_ms))
}

/// Compute `(p50_ms, p95_ms, loss_pct)` rounded to 0.1 ms / 0.1%.
pub fn summarize_samples(target: String, sent: u16, mut rtts_ms: Vec<f64>) -> ProbeResult {
    if sent == 0 || rtts_ms.is_empty() {
        return ProbeResult {
            target: Some(target),
            p50_ms: None,
            p95_ms: None,
            loss_pct: Some(100.0),
            ok: false,
        };
    }
    rtts_ms.sort_by(|a, b| a.total_cmp(b));
    let n = rtts_ms.len();
    let p50 = (rtts_ms[n / 2] * 10.0).round() / 10.0;
    let p95_idx = ((n.saturating_mul(95)) / 100).min(n - 1);
    let p95 = (rtts_ms[p95_idx] * 10.0).round() / 10.0;
    let lost = usize::from(sent).saturating_sub(n);
    let loss_pct = ((lost as f64) * 1000.0 / (f64::from(sent))).round() / 10.0;
    ProbeResult {
        target: Some(target),
        p50_ms: Some(p50),
        p95_ms: Some(p95),
        loss_pct: Some(loss_pct),
        ok: true,
    }
}

#[cfg(target_os = "macos")]
#[repr(C)]
struct PlatformSockAddrIn {
    sin_len: u8,
    sin_family: u8,
    sin_port: u16,
    sin_addr: u32,
    sin_zero: [u8; 8],
}

#[cfg(not(target_os = "macos"))]
#[repr(C)]
struct PlatformSockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: u32,
    sin_zero: [u8; 8],
}

fn make_sockaddr_v4(ip: Ipv4Addr) -> PlatformSockAddrIn {
    let addr = u32::from_ne_bytes(ip.octets());
    #[cfg(target_os = "macos")]
    {
        PlatformSockAddrIn {
            sin_len: std::mem::size_of::<PlatformSockAddrIn>() as u8,
            sin_family: 2, // AF_INET
            sin_port: 0,
            sin_addr: addr,
            sin_zero: [0; 8],
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        PlatformSockAddrIn {
            sin_family: 2, // AF_INET
            sin_port: 0,
            sin_addr: addr,
            sin_zero: [0; 8],
        }
    }
}

fn open_icmp_socket() -> Option<(c_int, bool)> {
    // Prefer unprivileged DGRAM ICMP; fall back to RAW ICMP (standard on root OpenWrt).
    let (fd, raw_ip) = unsafe {
        let s = socket(2, SOCK_RAW, IPPROTO_ICMP);
        if s >= 0 {
            (s, true)
        } else {
            let d = socket(2, SOCK_DGRAM, IPPROTO_ICMP);
            if d >= 0 {
                (d, false)
            } else {
                return None;
            }
        }
    };
    unsafe {
        let fl = fcntl(fd, F_GETFL, 0);
        if fl >= 0 {
            let _ = fcntl(fd, F_SETFL, fl | O_NONBLOCK);
        }
    }
    Some((fd, raw_ip))
}

/// Probe up to 4 optional IPv4 targets in parallel with native ICMP Echo (`<= 1.3s`).
///
/// Encoding: `seq = (target_idx << 8) | round_idx`, `id = pid as u16 ^ 0x5A30`.
pub fn probe_ipv4_targets(targets: &[Option<String>]) -> Vec<ProbeResult> {
    let mut parsed: Vec<Option<(String, Ipv4Addr)>> = Vec::with_capacity(targets.len());
    for t in targets {
        match t.as_deref().and_then(|s| s.parse::<Ipv4Addr>().ok().map(|ip| (s.to_string(), ip))) {
            Some(pair) => parsed.push(Some(pair)),
            None => parsed.push(None),
        }
    }

    let mut samples: Vec<Vec<f64>> = vec![Vec::new(); parsed.len()];
    let mut sent_cnt: Vec<u16> = vec![0; parsed.len()];
    let mut seen_seq: Vec<u16> = vec![0; parsed.len()];

    if parsed.iter().all(|p| p.is_none()) {
        return vec![ProbeResult::default(); parsed.len()];
    }

    let Some((fd, raw_ip)) = open_icmp_socket() else {
        return parsed
            .into_iter()
            .map(|p| match p {
                Some((t, _)) => ProbeResult {
                    target: Some(t),
                    p50_ms: None,
                    p95_ms: None,
                    loss_pct: None,
                    ok: false,
                },
                None => ProbeResult::default(),
            })
            .collect();
    };

    let echo_id = ((unsafe { getpid() } as u16) ^ 0x5A30).max(1);
    let mut rx_buf = [0u8; 256];

    let drain_replies = |fd: c_int,
                         raw_ip: bool,
                         echo_id: u16,
                         rx_buf: &mut [u8; 256],
                         samples: &mut [Vec<f64>],
                         seen_seq: &mut [u16]| {
        for _ in 0..64 {
            let n = unsafe {
                recvfrom(
                    fd,
                    rx_buf.as_mut_ptr() as *mut c_void,
                    rx_buf.len(),
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if n <= 0 {
                break;
            }
            let now = monotonic_ms();
            if let Some((id, seq, sent_ms)) = parse_icmp_echo_reply(&rx_buf[..n as usize], raw_ip) {
                // On SOCK_DGRAM Linux may rewrite id; accept matching id on SOCK_RAW.
                if raw_ip && id != echo_id {
                    continue;
                }
                let tidx = (seq >> 8) as usize;
                let ridx = (seq & 0xFF) as u16;
                if tidx < samples.len() && ridx < PROBE_ROUNDS {
                    let bit = 1u16 << ridx;
                    if (seen_seq[tidx] & bit) == 0 && now >= sent_ms && now - sent_ms < 2000 {
                        seen_seq[tidx] |= bit;
                        samples[tidx].push((now - sent_ms) as f64);
                    }
                }
            }
        }
    };

    for round in 0..PROBE_ROUNDS {
        let now = monotonic_ms();
        for (tidx, entry) in parsed.iter().enumerate() {
            let Some((_, ip)) = entry else { continue };
            let seq = ((tidx as u16) << 8) | round;
            let pkt = build_icmp_echo(echo_id, seq, now);
            let sa = make_sockaddr_v4(*ip);
            let rc = unsafe {
                sendto(
                    fd,
                    pkt.as_ptr() as *const c_void,
                    pkt.len(),
                    0,
                    &sa as *const PlatformSockAddrIn as *const c_void,
                    std::mem::size_of::<PlatformSockAddrIn>() as u32,
                )
            };
            if rc == pkt.len() as isize {
                sent_cnt[tidx] += 1;
            }
        }

        let wait_ms = if round + 1 < PROBE_ROUNDS {
            ROUND_GAP_MS
        } else {
            TAIL_WAIT_MS
        };
        let deadline = monotonic_ms().saturating_add(wait_ms);
        loop {
            let cur = monotonic_ms();
            if cur >= deadline {
                break;
            }
            let rem = (deadline - cur).min(100) as c_int;
            let mut pfd = pollfd {
                fd,
                events: POLLIN,
                revents: 0,
            };
            let pr = unsafe { poll(&mut pfd as *mut pollfd, 1, rem) };
            if pr > 0 && (pfd.revents & POLLIN) != 0 {
                drain_replies(fd, raw_ip, echo_id, &mut rx_buf, &mut samples, &mut seen_seq);
            }
        }
    }

    unsafe {
        let _ = close(fd);
    }

    parsed
        .into_iter()
        .enumerate()
        .map(|(i, entry)| match entry {
            Some((t, _)) => summarize_samples(t, sent_cnt[i], std::mem::take(&mut samples[i])),
            None => ProbeResult::default(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icmp_echo_encode_checksum_and_reply_decode_roundtrip() {
        let req = build_icmp_echo(0x1234, 0x0203, 987_654_321);
        assert_eq!(req[0], ICMP_ECHO_REQ);
        assert_eq!(icmp_checksum(&req), 0);

        let mut dgram_reply = req;
        dgram_reply[0] = ICMP_ECHO_REPLY;
        assert_eq!(
            parse_icmp_echo_reply(&dgram_reply, false),
            Some((0x1234, 0x0203, 987_654_321))
        );

        let mut raw_reply = vec![0u8; 20 + 16];
        raw_reply[0] = 0x45; // IPv4, IHL=20
        raw_reply[20..36].copy_from_slice(&dgram_reply);
        assert_eq!(
            parse_icmp_echo_reply(&raw_reply, true),
            Some((0x1234, 0x0203, 987_654_321))
        );
    }

    #[test]
    fn sample_summary_computes_p50_p95_and_loss() {
        let res = summarize_samples("223.5.5.5".into(), 5, vec![6.2, 5.1, 7.8, 5.6]);
        assert!(res.ok);
        assert_eq!(res.p50_ms, Some(6.2));
        assert_eq!(res.p95_ms, Some(7.8));
        assert_eq!(res.loss_pct, Some(20.0));

        let lost = summarize_samples("1.2.3.4".into(), 5, vec![]);
        assert!(!lost.ok);
        assert_eq!(lost.loss_pct, Some(100.0));
    }
}
