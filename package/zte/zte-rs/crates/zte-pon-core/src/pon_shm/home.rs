// SPDX-License-Identifier: GPL-2.0-only
//! One short-lived worker per sample. No callback into the OMCI state or raw mmap pointers.
use super::samplers::{scan_conntrack, Conntrack};
use super::{ShmReader, SHM_SLOW_SUB_INTERVAL, SHM_VIEWER_LEASE_MS};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Write};
#[cfg(any(target_os = "linux", test))]
use std::net::Ipv4Addr;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::OnceLock;
use std::thread::{Builder, JoinHandle};
use zte_sys::{libc_ffi::monotonic_ms, sysfs};

#[cfg(any(target_os = "linux", test))]
const DEFAULT_RTT_REFLECTORS: [[u8; 4]; 3] = [
    [223, 5, 5, 5],
    [119, 29, 29, 29],
    [114, 114, 114, 114],
];
#[cfg(any(target_os = "linux", test))]
const RTT_ECHO_MAGIC: [u8; 4] = *b"ZTRT";
#[cfg(target_os = "linux")]
const RTT_TOTAL_BUDGET_MS: u64 = 400;
#[cfg(target_os = "linux")]
const RTT_PER_HOST_MS: u64 = 200;
#[cfg(target_os = "linux")]
const RTT_POLL_SLICE_MS: i32 = 100;
#[cfg(target_os = "linux")]
const RTT_MAX_HOSTS_PER_SAMPLE: usize = 2;

type Apps = fn(&dyn Fn() -> bool) -> String;
static APPS: OnceLock<Apps> = OnceLock::new();
pub fn register_apps(collect: Apps) {
    let _ = APPS.set(collect);
}

pub(super) fn viewer_alive(viewer: u64, now: u64) -> bool {
    viewer != 0 && viewer <= now && now - viewer <= SHM_VIEWER_LEASE_MS
}

pub(super) struct Sampler {
    path: String,
    next: u64,
    pending: Option<JoinHandle<Option<(u64, Conntrack)>>>,
    last: Option<(u64, Conntrack)>,
}

impl Sampler {
    pub(super) fn new(path: &str) -> Self {
        Self { path: path.into(), next: 0, pending: None, last: None }
    }

    pub(super) fn poll(&mut self, viewer: u64, now: u64) -> Option<Conntrack> {
        if self.pending.as_ref().is_some_and(|task| task.is_finished()) {
            // Only reap completed tasks. The worker never owns or waits on the writer.
            self.last = self.pending.take()?.join().ok().flatten();
        }
        if !viewer_alive(viewer, now) {
            self.last = None;
            return None;
        }
        if self.pending.is_none() && now >= self.next {
            self.next = now.saturating_add(SHM_SLOW_SUB_INTERVAL);
            let path = self.path.clone();
            self.pending = Builder::new().name("home-sample".into()).stack_size(256 * 1024)
                .spawn(move || sample(&path)).ok();
        }
        self.last.filter(|(ts, _)| viewer_alive(*ts, now)).map(|(_, counts)| counts)
    }
}

fn sample(path: &str) -> Option<(u64, Conntrack)> {
    let reader = ShmReader::open(path, false).ok()?;
    if reader.read_snapshot()?.pid != std::process::id() { return None; }
    let active = || viewer_alive(reader.viewer_ms(), monotonic_ms());
    if !active() { return None; }
    let limit = sysfs::read_u64("/proc/sys/net/netfilter/nf_conntrack_max")
        .unwrap_or(32768).clamp(32768, 1_048_576) as u32;
    let ts = monotonic_ms();
    let counts = File::open(sysfs::resolve_path("/proc/net/nf_conntrack")).ok()
        .and_then(|file| scan_conntrack(BufReader::new(file), limit));
    if !active() { return None; }
    let apps = APPS.get().map(|collect| collect(&active))
        .unwrap_or_else(|| r#"{"available":false,"total_apps":0,"clients":0,"apps":[]}"#.into());
    if !active() { return None; }
    let rtt_us = probe_home_rtt_us(&active);
    let rtt_json = format_rtt_json(rtt_us);
    let c = counts.unwrap_or_default();
    let body = format!(
        r#"{{"schema":1,"sample_mono_ms":{},"conntrack":{{"total":{},"hw":{},"sw":{},"normal":{},"complete":{}}},"rtt_ms":{},"apps":{}}}"#,
        ts, c.total, c.hw, c.sw, c.total - c.hw - c.sw, counts.is_some(), rtt_json, apps
    );
    if body.len() > 16384 || !viewer_alive(ts, monotonic_ms()) || !active() { return None; }
    let target = Path::new(path).with_file_name("zte-home-stats.json");
    let tmp = target.with_extension(format!("{}.{}.tmp", std::process::id(), ts));
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp).ok()?;
    if !active() || file.write_all(body.as_bytes()).is_err() || !active()
        || fs::rename(&tmp, &target).is_err()
    {
        let _ = fs::remove_file(tmp);
        return None;
    }
    counts.map(|c| (ts, c))
}

#[cfg(any(target_os = "linux", test))]
fn icmp_checksum_be(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum = sum.wrapping_add(u16::from_be_bytes([chunk[0], chunk[1]]) as u32);
    }
    if let Some(&last) = chunks.remainder().first() {
        sum = sum.wrapping_add((last as u32) << 8);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(any(target_os = "linux", test))]
fn build_icmp_v4_echo(id: u16, seq: u16) -> [u8; 16] {
    let id_b = id.to_be_bytes();
    let seq_b = seq.to_be_bytes();
    let mut pkt = [
        8, 0, 0, 0,
        id_b[0], id_b[1], seq_b[0], seq_b[1],
        RTT_ECHO_MAGIC[0], RTT_ECHO_MAGIC[1], RTT_ECHO_MAGIC[2], RTT_ECHO_MAGIC[3],
        seq_b[0], seq_b[1], id_b[0], id_b[1],
    ];
    let csum = icmp_checksum_be(&pkt).to_be_bytes();
    pkt[2] = csum[0];
    pkt[3] = csum[1];
    pkt
}

#[cfg(any(target_os = "linux", test))]
fn match_icmp_v4_reply(pkt: &[u8], is_raw: bool, id: u16, seq: u16) -> bool {
    let icmp = if is_raw {
        if pkt.len() < 20 || (pkt[0] >> 4) != 4 || pkt[9] != 1 {
            return false;
        }
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl + 16 {
            return false;
        }
        &pkt[ihl..]
    } else {
        pkt
    };
    if icmp.len() < 16 || icmp[0] != 0 || icmp[1] != 0 {
        return false;
    }
    if is_raw && u16::from_be_bytes([icmp[4], icmp[5]]) != id {
        return false;
    }
    if u16::from_be_bytes([icmp[6], icmp[7]]) != seq {
        return false;
    }
    let id_b = id.to_be_bytes();
    let seq_b = seq.to_be_bytes();
    icmp[8..16]
        == [
            RTT_ECHO_MAGIC[0],
            RTT_ECHO_MAGIC[1],
            RTT_ECHO_MAGIC[2],
            RTT_ECHO_MAGIC[3],
            seq_b[0],
            seq_b[1],
            id_b[0],
            id_b[1],
        ]
}

#[cfg(any(target_os = "linux", test))]
fn parse_ipv4_reflectors(uci_text: &str) -> Vec<[u8; 4]> {
    let mut out = Vec::new();
    for raw in uci_text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some(rest) = line.strip_prefix("option") else {
            continue;
        };
        if !rest.starts_with(|c: char| c.is_ascii_whitespace()) {
            continue;
        }
        let rest = rest.trim_start();
        let Some(val) = rest.strip_prefix("autorate_reflectors") else {
            continue;
        };
        if !val.starts_with(|c: char| c.is_ascii_whitespace()) {
            continue;
        }
        let cleaned = val.trim().trim_matches(|c| c == '\'' || c == '"');
        for tok in cleaned.split(|c: char| c.is_ascii_whitespace() || c == ',') {
            let Ok(ip) = tok.parse::<Ipv4Addr>() else {
                continue;
            };
            let oct = ip.octets();
            if oct[0] == 0 || oct[0] == 127 || oct[0] >= 224 {
                continue;
            }
            if !out.contains(&oct) {
                out.push(oct);
                if out.len() >= 8 {
                    return out;
                }
            }
        }
    }
    if out.is_empty() {
        DEFAULT_RTT_REFLECTORS.to_vec()
    } else {
        out
    }
}

#[cfg(any(target_os = "linux", test))]
fn autorate_state_fresh_at(path: &Path, now_sec: u64) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(meta) = fs::metadata(path) else {
            return false;
        };
        let mtime = meta.mtime();
        if mtime <= 0 {
            return false;
        }
        let mtime_u = mtime as u64;
        if now_sec > mtime_u.saturating_add(30) || mtime_u > now_sec.saturating_add(5) {
            return false;
        }
        let Ok(text) = fs::read_to_string(path) else {
            return false;
        };
        let mut running = true;
        let mut got_rtt = false;
        for tok in text.split_ascii_whitespace() {
            if let Some((k, v)) = tok.split_once('=') {
                if k == "running" {
                    running = v != "0";
                } else if k == "rtt_ms" {
                    if let Ok(ms) = v.parse::<f64>() {
                        if ms > 0.0 && ms < 60_000.0 {
                            got_rtt = true;
                        }
                    }
                }
            }
        }
        running && got_rtt
    }
    #[cfg(not(unix))]
    {
        let _ = (path, now_sec);
        false
    }
}

fn format_rtt_json(rtt_us: Option<u32>) -> String {
    match rtt_us {
        Some(us) if us > 0 && us < 60_000_000 => {
            let tenths = ((us as u64).saturating_add(50) / 100).max(1);
            format!("{}.{}", tenths / 10, tenths % 10)
        }
        _ => "null".to_string(),
    }
}

#[cfg(target_os = "linux")]
fn probe_home_rtt_us(active: &dyn Fn() -> bool) -> Option<u32> {
    use std::os::raw::c_void;
    use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
    use zte_sys::libc_ffi::{
        self, in_addr, monotonic_ns, pollfd, realtime_sec, sockaddr_in, socklen_t, OwnedFd,
        AF_INET, IPPROTO_ICMP, POLLIN, SOCK_CLOEXEC, SOCK_DGRAM, SOCK_NONBLOCK, SOCK_RAW,
    };

    static RTT_SEQ: AtomicU16 = AtomicU16::new(1);
    static RTT_ROTOR: AtomicUsize = AtomicUsize::new(0);

    if sysfs::sysroot().is_some() || !active() {
        return None;
    }
    if autorate_state_fresh_at(
        &sysfs::resolve_path("/var/run/sqm-npu-autorate.state"),
        realtime_sec(),
    ) {
        return None;
    }

    let reflectors = sysfs::read_text("/etc/config/sqm-npu")
        .map(|text| parse_ipv4_reflectors(&text))
        .unwrap_or_else(|| DEFAULT_RTT_REFLECTORS.to_vec());
    if reflectors.is_empty() {
        return None;
    }

    let mut is_raw = false;
    let fd = unsafe {
        libc_ffi::socket(
            AF_INET,
            SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC,
            IPPROTO_ICMP,
        )
    };
    let sock = if fd >= 0 {
        OwnedFd(fd)
    } else {
        is_raw = true;
        let raw_fd = unsafe {
            libc_ffi::socket(
                AF_INET,
                SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC,
                IPPROTO_ICMP,
            )
        };
        if raw_fd < 0 {
            return None;
        }
        OwnedFd(raw_fd)
    };

    let start_idx = RTT_ROTOR.fetch_add(1, Ordering::Relaxed) % reflectors.len();
    let tries = reflectors.len().min(RTT_MAX_HOSTS_PER_SAMPLE);
    let id = ((std::process::id() as u16) ^ 0x5A54).max(1);
    let total_deadline = monotonic_ms().saturating_add(RTT_TOTAL_BUDGET_MS);

    for offset in 0..tries {
        if !active() || monotonic_ms() >= total_deadline {
            return None;
        }
        let target_ip = reflectors[(start_idx + offset) % reflectors.len()];
        let seq = RTT_SEQ.fetch_add(1, Ordering::Relaxed);
        let pkt = build_icmp_v4_echo(id, seq);

        let dst = sockaddr_in {
            sin_family: AF_INET as u16,
            sin_port: 0,
            sin_addr: in_addr {
                s_addr: u32::from_ne_bytes(target_ip),
            },
            sin_zero: [0; 8],
        };
        let send_ns = monotonic_ns();
        let sent = unsafe {
            libc_ffi::sendto(
                sock.raw(),
                pkt.as_ptr() as *const c_void,
                pkt.len(),
                0,
                &dst as *const sockaddr_in as *const c_void,
                std::mem::size_of::<sockaddr_in>() as socklen_t,
            )
        };
        if sent < pkt.len() as isize {
            continue;
        }

        let host_deadline = monotonic_ms()
            .saturating_add(RTT_PER_HOST_MS)
            .min(total_deadline);
        let mut rx_buf = [0u8; 256];
        loop {
            if !active() {
                return None;
            }
            let now = monotonic_ms();
            if now >= host_deadline {
                break;
            }
            let wait_ms = ((host_deadline - now) as i32).min(RTT_POLL_SLICE_MS).max(1);
            let mut pfd = pollfd {
                fd: sock.raw(),
                events: POLLIN,
                revents: 0,
            };
            let pr = unsafe { libc_ffi::poll(&mut pfd, 1, wait_ms) };
            if pr <= 0 {
                continue;
            }
            if (pfd.revents & POLLIN) == 0 {
                break;
            }
            for _ in 0..16 {
                let mut src = sockaddr_in::default();
                let mut srclen = std::mem::size_of::<sockaddr_in>() as socklen_t;
                let n = unsafe {
                    libc_ffi::recvfrom(
                        sock.raw(),
                        rx_buf.as_mut_ptr() as *mut c_void,
                        rx_buf.len(),
                        0,
                        &mut src as *mut sockaddr_in as *mut c_void,
                        &mut srclen,
                    )
                };
                if n <= 0 {
                    break;
                }
                if src.sin_addr.s_addr != dst.sin_addr.s_addr {
                    continue;
                }
                if match_icmp_v4_reply(&rx_buf[..n as usize], is_raw, id, seq) {
                    let rtt_us = monotonic_ns().saturating_sub(send_ns) / 1_000;
                    if rtt_us < 60_000_000 {
                        return Some(rtt_us.max(1) as u32);
                    }
                }
            }
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn probe_home_rtt_us(active: &dyn Fn() -> bool) -> Option<u32> {
    let _ = active;
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::samplers::parse_offload_summary;
    #[test]
    fn idle_never_launches_or_touches_files() {
        let mut worker = Sampler::new("/missing");
        for viewer in [0, 1, 16_002] {
            assert_eq!(worker.poll(viewer, 16_001), None);
            assert!(worker.pending.is_none());
        }
        assert!(viewer_alive(1, 15001));
    }
    #[test]
    fn full_table_and_exact_flags() {
        let mut rows = "[OFFLOAD]\n".repeat(32766);
        rows.push_str("[OFFLOAD] [HW_OFFLOAD]\n[NOT_OFFLOAD]\n");
        assert_eq!(scan_conntrack(rows.as_bytes(), 32768),
            Some(Conntrack { total: 32768, hw: 1, sw: 32766 }));
        assert_eq!(scan_conntrack(rows.as_bytes(), 32767), None);
        assert_eq!(scan_conntrack(&b"[OFFLOAD]"[..], 1), None);
        assert_eq!(scan_conntrack("a".repeat(4097).as_bytes(), 1), None);
        let ok = "version=1 generation=3 ready=1 zcam_used=11 zcam_capacity=12";
        assert_eq!(parse_offload_summary(ok), Some(11));
        assert_eq!(parse_offload_summary(&ok.replace("=11", "=13")), None);
        assert_eq!(parse_offload_summary(&ok.replace("ready=1", "ready=0")), None);
    }

    #[test]
    fn icmp_packet_reply_matching_and_reflectors() {
        let id = 0x1234u16;
        let seq = 0x0042u16;
        let req = build_icmp_v4_echo(id, seq);
        assert_eq!(icmp_checksum_be(&req), 0);

        // DGRAM reply (Linux kernel may rewrite ICMP header id to ephemeral port)
        let mut dgram_reply = req;
        dgram_reply[0] = 0; // Echo Reply
        dgram_reply[4] = 0x99;
        dgram_reply[5] = 0x88;
        assert!(match_icmp_v4_reply(&dgram_reply, false, id, seq));
        assert!(!match_icmp_v4_reply(&dgram_reply, true, id, seq)); // raw requires exact id
        assert!(!match_icmp_v4_reply(&dgram_reply, false, id, seq + 1));

        // RAW reply with 20-byte IPv4 header (proto=1 ICMP)
        let mut raw_reply = vec![0u8; 20 + 16];
        raw_reply[0] = 0x45; // v4, IHL=5 (20 bytes)
        raw_reply[9] = 1; // IPPROTO_ICMP
        let mut icmp_ok = req;
        icmp_ok[0] = 0;
        raw_reply[20..36].copy_from_slice(&icmp_ok);
        assert!(match_icmp_v4_reply(&raw_reply, true, id, seq));
        raw_reply[9] = 17; // UDP -> rejected
        assert!(!match_icmp_v4_reply(&raw_reply, true, id, seq));

        // Reflector parsing & fallback
        let parsed = parse_ipv4_reflectors(
            "config wan 'wan'\n\toption autorate_reflectors '223.5.5.5 127.0.0.1 240.0.0.1 1.1.1.1 223.5.5.5'\n",
        );
        assert_eq!(parsed, vec![[223, 5, 5, 5], [1, 1, 1, 1]]);
        assert_eq!(parse_ipv4_reflectors("config wan 'wan'\n"), DEFAULT_RTT_REFLECTORS.to_vec());

        // JSON formatting
        assert_eq!(format_rtt_json(None), "null");
        assert_eq!(format_rtt_json(Some(0)), "null");
        assert_eq!(format_rtt_json(Some(40)), "0.1");
        assert_eq!(format_rtt_json(Some(6_440)), "6.4");
        assert_eq!(format_rtt_json(Some(6_460)), "6.5");
        assert_eq!(format_rtt_json(Some(60_000_000)), "null");
    }

    #[test]
    fn autorate_state_freshness_gate() {
        let dir = std::env::temp_dir().join(format!("zte-home-rtt-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let p = dir.join("sqm-npu-autorate.state");
        let now = zte_sys::libc_ffi::realtime_sec();
        fs::write(&p, "running=1 rtt_ms=5.8\n").unwrap();
        assert!(autorate_state_fresh_at(&p, now));
        assert!(!autorate_state_fresh_at(&p, now.saturating_add(40)));
        fs::write(&p, "running=0 rtt_ms=5.8\n").unwrap();
        assert!(!autorate_state_fresh_at(&p, now));
        fs::write(&p, "running=1 rtt_ms=0\n").unwrap();
        assert!(!autorate_state_fresh_at(&p, now));
        let _ = fs::remove_file(&p);
        let _ = fs::remove_dir(&dir);
    }
}
