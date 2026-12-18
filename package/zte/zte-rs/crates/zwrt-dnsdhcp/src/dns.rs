// SPDX-License-Identifier: GPL-2.0-only
//! RFC 1035 DNS wire-format parser/builder (with safe compression pointer decoding),
//! strictly bounded O(1) LRU cache, local `.lan` / DHCP lease / PTR resolution,
//! split-horizon per-WAN upstream selection, domain blocklist, Fake-IP bypass rules,
//! and UDP + TCP upstream forwarding.

#![allow(dead_code)]

use crate::dhcp::DhcpServer;
use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::Duration;
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::realtime_sec;

pub const DNS_HEADER_LEN: usize = 12;
pub const MAX_DNS_NAME_LEN: usize = 255;
pub const MAX_PTR_JUMPS: usize = 16;

pub const QTYPE_A: u16 = 1;
pub const QTYPE_NS: u16 = 2;
pub const QTYPE_CNAME: u16 = 5;
pub const QTYPE_SOA: u16 = 6;
pub const QTYPE_PTR: u16 = 12;
pub const QTYPE_MX: u16 = 15;
pub const QTYPE_TXT: u16 = 16;
pub const QTYPE_AAAA: u16 = 28;
pub const QTYPE_SRV: u16 = 33;
pub const QTYPE_OPT: u16 = 41;
pub const QTYPE_HTTPS: u16 = 65;
pub const QTYPE_ANY: u16 = 255;

pub const QCLASS_IN: u16 = 1;

pub const RCODE_NOERROR: u16 = 0;
pub const RCODE_FORMERR: u16 = 1;
pub const RCODE_SERVFAIL: u16 = 2;
pub const RCODE_NXDOMAIN: u16 = 3;
pub const RCODE_REFUSED: u16 = 5;

pub const FLAG_QR: u16 = 0x8000;
pub const FLAG_AA: u16 = 0x0400;
pub const FLAG_TC: u16 = 0x0200;
pub const FLAG_RD: u16 = 0x0100;
pub const FLAG_RA: u16 = 0x0080;

pub const DEFAULT_CACHE_MAX_ENTRIES: usize = 2048;
pub const DEFAULT_CACHE_MAX_BYTES: usize = 1024 * 1024; // 1 MiB hard memory ceiling

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsHeader {
    pub id: u16,
    pub flags: u16,
    pub qdcount: u16,
    pub ancount: u16,
    pub nscount: u16,
    pub arcount: u16,
}

impl DnsHeader {
    pub fn parse(pkt: &[u8]) -> Option<Self> {
        if pkt.len() < DNS_HEADER_LEN {
            return None;
        }
        Some(Self {
            id: u16::from_be_bytes([pkt[0], pkt[1]]),
            flags: u16::from_be_bytes([pkt[2], pkt[3]]),
            qdcount: u16::from_be_bytes([pkt[4], pkt[5]]),
            ancount: u16::from_be_bytes([pkt[6], pkt[7]]),
            nscount: u16::from_be_bytes([pkt[8], pkt[9]]),
            arcount: u16::from_be_bytes([pkt[10], pkt[11]]),
        })
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.extend_from_slice(&self.qdcount.to_be_bytes());
        out.extend_from_slice(&self.ancount.to_be_bytes());
        out.extend_from_slice(&self.nscount.to_be_bytes());
        out.extend_from_slice(&self.arcount.to_be_bytes());
    }

    pub fn rcode(&self) -> u16 {
        self.flags & 0x000f
    }

    pub fn is_truncated(&self) -> bool {
        (self.flags & FLAG_TC) != 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsQuestion {
    pub name: String, // lowercased without trailing dot
    pub qtype: u16,
    pub qclass: u16,
    pub end_offset: usize,
}

/// Decode an RFC 1035 domain name starting at `offset`, following compression pointers (`0xC0`)
/// safely with jump-count & length limits. Returns `(lowercased_name, next_offset_after_name)`.
pub fn decode_dns_name(pkt: &[u8], start_offset: usize) -> Option<(String, usize)> {
    let mut name = String::with_capacity(64);
    let mut pos = start_offset;
    let mut next_offset: Option<usize> = None;
    let mut jumps = 0usize;

    loop {
        if pos >= pkt.len() {
            return None;
        }
        let len_byte = pkt[pos];
        if len_byte == 0 {
            if next_offset.is_none() {
                next_offset = Some(pos + 1);
            }
            break;
        }
        if (len_byte & 0xc0) == 0xc0 {
            if pos + 1 >= pkt.len() {
                return None;
            }
            let ptr = (((len_byte & 0x3f) as usize) << 8) | (pkt[pos + 1] as usize);
            if ptr >= pkt.len() {
                return None;
            }
            if next_offset.is_none() {
                next_offset = Some(pos + 2);
            }
            jumps += 1;
            if jumps > MAX_PTR_JUMPS {
                return None;
            }
            pos = ptr;
            continue;
        }
        if (len_byte & 0xc0) != 0 {
            return None; // Reserved label type
        }
        let label_len = len_byte as usize;
        pos += 1;
        if pos + label_len > pkt.len() {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        if name.len() + label_len > MAX_DNS_NAME_LEN {
            return None;
        }
        for &b in &pkt[pos..pos + label_len] {
            name.push((b as char).to_ascii_lowercase());
        }
        pos += label_len;
    }

    Some((name, next_offset.unwrap_or(pos)))
}

/// Encode an RFC 1035 uncompressed domain name (returns `None` on invalid label > 63 bytes).
pub fn encode_dns_name(name: &str, out: &mut Vec<u8>) -> Option<()> {
    let trimmed = name.trim_matches('.');
    if trimmed.is_empty() {
        out.push(0);
        return Some(());
    }
    let mut total = 1usize;
    for label in trimmed.split('.') {
        let b = label.as_bytes();
        if b.is_empty() || b.len() > 63 {
            return None;
        }
        total += 1 + b.len();
        if total > MAX_DNS_NAME_LEN {
            return None;
        }
        out.push(b.len() as u8);
        out.extend_from_slice(b);
    }
    out.push(0);
    Some(())
}

/// Parse the header and first question of an incoming DNS query.
pub fn parse_dns_query(pkt: &[u8]) -> Option<(DnsHeader, DnsQuestion)> {
    let hdr = DnsHeader::parse(pkt)?;
    if hdr.qdcount == 0 {
        return None;
    }
    let (name, off) = decode_dns_name(pkt, DNS_HEADER_LEN)?;
    if off + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
    let qclass = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);
    Some((
        hdr,
        DnsQuestion {
            name,
            qtype,
            qclass,
            end_offset: off + 4,
        },
    ))
}

/// Build an RFC 1035 DNS query wire packet.
pub fn build_dns_query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    let hdr = DnsHeader {
        id,
        flags: FLAG_RD,
        qdcount: 1,
        ancount: 0,
        nscount: 0,
        arcount: 0,
    };
    hdr.write(&mut out);
    let _ = encode_dns_name(name, &mut out);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&QCLASS_IN.to_be_bytes());
    out
}

/// Metadata extracted from a DNS response wire packet for bounded caching & Fake-IP inspection.
#[derive(Clone, Debug)]
pub struct ParsedResponseMeta {
    pub rcode: u16,
    pub truncated: bool,
    pub min_ttl: u32,
    pub ttl_offsets: Vec<usize>,
    pub has_fake_ip: bool,
    pub answer_ips_v4: Vec<Ipv4Addr>,
}

pub fn is_fake_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // 198.18.0.0/15 (RFC 2544 / Mihomo / Sing-box Fake-IP range)
    o[0] == 198 && (o[1] == 18 || o[1] == 19)
}

pub fn is_fake_ipv6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    // fc00::/18 (0xfc00..=0xfc00 with bits 16..18 == 0)
    segs[0] == 0xfc00 && (segs[1] & 0xc000) == 0
}

/// Walk all sections of an RFC 1035 response packet to gather TTL byte offsets, min TTL, and Fake-IP flags.
pub fn inspect_dns_response(pkt: &[u8]) -> Option<ParsedResponseMeta> {
    let hdr = DnsHeader::parse(pkt)?;
    let mut off = DNS_HEADER_LEN;
    for _ in 0..hdr.qdcount {
        let (_, next) = decode_dns_name(pkt, off)?;
        if next + 4 > pkt.len() {
            return None;
        }
        off = next + 4;
    }

    let total_rrs = (hdr.ancount as usize) + (hdr.nscount as usize) + (hdr.arcount as usize);
    let mut min_ttl: Option<u32> = None;
    let mut ttl_offsets = Vec::with_capacity(total_rrs.min(16));
    let mut has_fake_ip = false;
    let mut answer_ips_v4 = Vec::new();

    for idx in 0..total_rrs {
        let (_, after_name) = decode_dns_name(pkt, off)?;
        if after_name + 10 > pkt.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([pkt[after_name], pkt[after_name + 1]]);
        let ttl_off = after_name + 4;
        let ttl = u32::from_be_bytes([
            pkt[ttl_off],
            pkt[ttl_off + 1],
            pkt[ttl_off + 2],
            pkt[ttl_off + 3],
        ]);
        let rdlen = u16::from_be_bytes([pkt[after_name + 8], pkt[after_name + 9]]) as usize;
        let rdata_start = after_name + 10;
        if rdata_start + rdlen > pkt.len() {
            return None;
        }
        let rdata = &pkt[rdata_start..rdata_start + rdlen];

        if rtype != QTYPE_OPT {
            ttl_offsets.push(ttl_off);
            if idx < (hdr.ancount as usize) + (hdr.nscount as usize) {
                min_ttl = Some(match min_ttl {
                    Some(cur) => cur.min(ttl),
                    None => ttl,
                });
            }
        }
        if idx < hdr.ancount as usize {
            if rtype == QTYPE_A && rdlen == 4 {
                let ip = Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]);
                if is_fake_ipv4(ip) {
                    has_fake_ip = true;
                }
                answer_ips_v4.push(ip);
            } else if rtype == QTYPE_AAAA && rdlen == 16 {
                let mut b = [0u8; 16];
                b.copy_from_slice(rdata);
                if is_fake_ipv6(Ipv6Addr::from(b)) {
                    has_fake_ip = true;
                }
            }
        }
        off = rdata_start + rdlen;
    }

    Some(ParsedResponseMeta {
        rcode: hdr.rcode(),
        truncated: hdr.is_truncated(),
        min_ttl: min_ttl.unwrap_or(60),
        ttl_offsets,
        has_fake_ip,
        answer_ips_v4,
    })
}

pub fn build_a_response(req_pkt: &[u8], q: &DnsQuestion, ip: Ipv4Addr, ttl: u32, aa: bool) -> Vec<u8> {
    let req_hdr = DnsHeader::parse(req_pkt).unwrap_or(DnsHeader {
        id: 0,
        flags: FLAG_RD,
        qdcount: 1,
        ancount: 0,
        nscount: 0,
        arcount: 0,
    });
    let mut flags = FLAG_QR | FLAG_RA | (req_hdr.flags & FLAG_RD) | RCODE_NOERROR;
    if aa {
        flags |= FLAG_AA;
    }
    let mut out = Vec::with_capacity(q.end_offset + 16);
    DnsHeader {
        id: req_hdr.id,
        flags,
        qdcount: 1,
        ancount: 1,
        nscount: 0,
        arcount: 0,
    }
    .write(&mut out);
    out.extend_from_slice(&req_pkt[DNS_HEADER_LEN..q.end_offset]);
    // Answer RR using RFC 1035 compression pointer 0xC00C back to question name at offset 12!
    out.extend_from_slice(&0xc00cu16.to_be_bytes());
    out.extend_from_slice(&QTYPE_A.to_be_bytes());
    out.extend_from_slice(&QCLASS_IN.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&ip.octets());
    out
}

pub fn build_aaaa_response(
    req_pkt: &[u8],
    q: &DnsQuestion,
    ip: Ipv6Addr,
    ttl: u32,
    aa: bool,
) -> Vec<u8> {
    let req_hdr = DnsHeader::parse(req_pkt).unwrap_or(DnsHeader {
        id: 0,
        flags: FLAG_RD,
        qdcount: 1,
        ancount: 0,
        nscount: 0,
        arcount: 0,
    });
    let mut flags = FLAG_QR | FLAG_RA | (req_hdr.flags & FLAG_RD) | RCODE_NOERROR;
    if aa {
        flags |= FLAG_AA;
    }
    let mut out = Vec::with_capacity(q.end_offset + 28);
    DnsHeader {
        id: req_hdr.id,
        flags,
        qdcount: 1,
        ancount: 1,
        nscount: 0,
        arcount: 0,
    }
    .write(&mut out);
    out.extend_from_slice(&req_pkt[DNS_HEADER_LEN..q.end_offset]);
    out.extend_from_slice(&0xc00cu16.to_be_bytes());
    out.extend_from_slice(&QTYPE_AAAA.to_be_bytes());
    out.extend_from_slice(&QCLASS_IN.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&16u16.to_be_bytes());
    out.extend_from_slice(&ip.octets());
    out
}

pub fn build_ptr_response(
    req_pkt: &[u8],
    q: &DnsQuestion,
    target_name: &str,
    ttl: u32,
) -> Vec<u8> {
    let req_hdr = DnsHeader::parse(req_pkt).unwrap_or(DnsHeader {
        id: 0,
        flags: FLAG_RD,
        qdcount: 1,
        ancount: 0,
        nscount: 0,
        arcount: 0,
    });
    let mut rdata = Vec::with_capacity(target_name.len() + 2);
    let _ = encode_dns_name(target_name, &mut rdata);
    let mut out = Vec::with_capacity(q.end_offset + 12 + rdata.len());
    DnsHeader {
        id: req_hdr.id,
        flags: FLAG_QR | FLAG_AA | FLAG_RA | (req_hdr.flags & FLAG_RD) | RCODE_NOERROR,
        qdcount: 1,
        ancount: 1,
        nscount: 0,
        arcount: 0,
    }
    .write(&mut out);
    out.extend_from_slice(&req_pkt[DNS_HEADER_LEN..q.end_offset]);
    out.extend_from_slice(&0xc00cu16.to_be_bytes());
    out.extend_from_slice(&QTYPE_PTR.to_be_bytes());
    out.extend_from_slice(&QCLASS_IN.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(&rdata);
    out
}

pub fn build_empty_response(req_pkt: &[u8], q: Option<&DnsQuestion>, rcode: u16, aa: bool) -> Vec<u8> {
    let req_hdr = DnsHeader::parse(req_pkt).unwrap_or(DnsHeader {
        id: 0,
        flags: FLAG_RD,
        qdcount: 0,
        ancount: 0,
        nscount: 0,
        arcount: 0,
    });
    let mut flags = FLAG_QR | FLAG_RA | (req_hdr.flags & FLAG_RD) | (rcode & 0x000f);
    if aa {
        flags |= FLAG_AA;
    }
    let qd = u16::from(q.is_some());
    let mut out = Vec::with_capacity(64);
    DnsHeader {
        id: req_hdr.id,
        flags,
        qdcount: qd,
        ancount: 0,
        nscount: 0,
        arcount: 0,
    }
    .write(&mut out);
    if let Some(question) = q {
        if question.end_offset <= req_pkt.len() {
            out.extend_from_slice(&req_pkt[DNS_HEADER_LEN..question.end_offset]);
        }
    }
    out
}

// ============================================================================
// Strict Bounded O(1) LRU DNS Cache (fixed entry cap + fixed wire-byte cap)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

struct CacheNode {
    key: CacheKey,
    wire: Vec<u8>,
    ttl_offsets: Vec<usize>,
    inserted_at: u64,
    expires_at: u64,
    prev: Option<usize>,
    next: Option<usize>,
    occupied: bool,
}

#[derive(Clone, Debug, Default)]
pub struct DnsCacheStats {
    pub hits: u64,
    pub misses: u64,
    pub insertions: u64,
    pub evictions: u64,
    pub expired_evictions: u64,
    pub entries: usize,
    pub max_entries: usize,
    pub wire_bytes: usize,
    pub max_wire_bytes: usize,
}

pub struct BoundedDnsCache {
    max_entries: usize,
    max_wire_bytes: usize,
    nodes: Vec<CacheNode>,
    free_list: Vec<usize>,
    index: HashMap<CacheKey, usize>,
    head: Option<usize>, // Most recently used
    tail: Option<usize>, // Least recently used
    wire_bytes: usize,
    pub hits: u64,
    pub misses: u64,
    pub insertions: u64,
    pub evictions: u64,
    pub expired_evictions: u64,
}

impl BoundedDnsCache {
    pub fn new(max_entries: usize, max_wire_bytes: usize) -> Self {
        let cap = max_entries.max(1);
        Self {
            max_entries: cap,
            max_wire_bytes: max_wire_bytes.max(4096),
            nodes: Vec::with_capacity(cap.min(256)),
            free_list: Vec::new(),
            index: HashMap::with_capacity(cap.min(256)),
            head: None,
            tail: None,
            wire_bytes: 0,
            hits: 0,
            misses: 0,
            insertions: 0,
            evictions: 0,
            expired_evictions: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.index.len()
    }

    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    pub fn stats(&self) -> DnsCacheStats {
        DnsCacheStats {
            hits: self.hits,
            misses: self.misses,
            insertions: self.insertions,
            evictions: self.evictions,
            expired_evictions: self.expired_evictions,
            entries: self.index.len(),
            max_entries: self.max_entries,
            wire_bytes: self.wire_bytes,
            max_wire_bytes: self.max_wire_bytes,
        }
    }

    /// Lookup cached response; rewrites TXID and decrements every RR TTL in place.
    pub fn get(&mut self, key: &CacheKey, tx_id: u16, now_sec: u64) -> Option<Vec<u8>> {
        let idx = match self.index.get(key).copied() {
            Some(i) => i,
            None => {
                self.misses += 1;
                return None;
            }
        };

        if self.nodes[idx].expires_at <= now_sec {
            self.remove_index(idx);
            self.expired_evictions += 1;
            self.misses += 1;
            return None;
        }

        self.move_to_front(idx);
        self.hits += 1;

        let node = &self.nodes[idx];
        let mut resp = node.wire.clone();
        if resp.len() >= 2 {
            resp[0..2].copy_from_slice(&tx_id.to_be_bytes());
        }
        let elapsed = now_sec.saturating_sub(node.inserted_at) as u32;
        for &off in &node.ttl_offsets {
            if off + 4 <= resp.len() {
                let orig = u32::from_be_bytes([
                    resp[off],
                    resp[off + 1],
                    resp[off + 2],
                    resp[off + 3],
                ]);
                let rem = orig.saturating_sub(elapsed).max(1);
                resp[off..off + 4].copy_from_slice(&rem.to_be_bytes());
            }
        }
        Some(resp)
    }

    pub fn insert(
        &mut self,
        key: CacheKey,
        wire: Vec<u8>,
        ttl_offsets: Vec<usize>,
        ttl_secs: u32,
        now_sec: u64,
    ) {
        if ttl_secs == 0 || wire.len() > self.max_wire_bytes {
            return;
        }
        let clamped_ttl = ttl_secs.clamp(5, 86_400) as u64;
        let expires_at = now_sec.saturating_add(clamped_ttl);

        if let Some(existing) = self.index.get(&key).copied() {
            self.remove_index(existing);
        }

        while self.index.len() >= self.max_entries
            || self.wire_bytes + wire.len() > self.max_wire_bytes
        {
            if let Some(lru) = self.tail {
                self.remove_index(lru);
                self.evictions += 1;
            } else {
                break;
            }
        }

        let wire_len = wire.len();
        let node = CacheNode {
            key: key.clone(),
            wire,
            ttl_offsets,
            inserted_at: now_sec,
            expires_at,
            prev: None,
            next: None,
            occupied: true,
        };

        let idx = if let Some(slot) = self.free_list.pop() {
            self.nodes[slot] = node;
            slot
        } else {
            let slot = self.nodes.len();
            self.nodes.push(node);
            slot
        };

        self.attach_front(idx);
        self.index.insert(key, idx);
        self.wire_bytes += wire_len;
        self.insertions += 1;
    }

    fn detach(&mut self, idx: usize) {
        let prev = self.nodes[idx].prev;
        let next = self.nodes[idx].next;
        match prev {
            Some(p) => self.nodes[p].next = next,
            None => self.head = next,
        }
        match next {
            Some(n) => self.nodes[n].prev = prev,
            None => self.tail = prev,
        }
        self.nodes[idx].prev = None;
        self.nodes[idx].next = None;
    }

    fn attach_front(&mut self, idx: usize) {
        self.nodes[idx].prev = None;
        self.nodes[idx].next = self.head;
        if let Some(old_head) = self.head {
            self.nodes[old_head].prev = Some(idx);
        } else {
            self.tail = Some(idx);
        }
        self.head = Some(idx);
    }

    fn move_to_front(&mut self, idx: usize) {
        if self.head == Some(idx) {
            return;
        }
        self.detach(idx);
        self.attach_front(idx);
    }

    fn remove_index(&mut self, idx: usize) {
        if !self.nodes[idx].occupied {
            return;
        }
        self.detach(idx);
        self.index.remove(&self.nodes[idx].key);
        self.wire_bytes = self.wire_bytes.saturating_sub(self.nodes[idx].wire.len());
        self.nodes[idx].wire.clear();
        self.nodes[idx].ttl_offsets.clear();
        self.nodes[idx].occupied = false;
        self.free_list.push(idx);
    }
}

// ============================================================================
// Split-Horizon Upstream Selection, Blocklist, Fake-IP Bypass & Forwarding
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockMode {
    ZeroIp,
    NxDomain,
}

#[derive(Clone, Debug)]
pub struct UpstreamGroup {
    pub wan_name: String,
    pub domain_suffixes: Vec<String>, // empty => default group
    pub servers: Vec<SocketAddr>,
    pub healthy: bool,
    pub is_fakeip_upstream: bool,
}

#[derive(Clone, Debug)]
pub struct DnsForwarderConfig {
    pub local_domain: String,
    pub router_hostname: String,
    pub router_ipv4: Ipv4Addr,
    pub router_ipv6: Option<Ipv6Addr>,
    pub static_hosts: HashMap<String, Ipv4Addr>,
    pub upstreams: Vec<UpstreamGroup>,
    pub blocklist: HashSet<String>,
    pub block_mode: BlockMode,
    pub fakeip_bypass_domains: Vec<String>,
    pub max_cache_entries: usize,
    pub max_cache_bytes: usize,
    pub upstream_timeout_ms: u64,
}

impl Default for DnsForwarderConfig {
    fn default() -> Self {
        Self {
            local_domain: "lan".to_string(),
            router_hostname: "zwrt".to_string(),
            router_ipv4: Ipv4Addr::new(192, 168, 1, 1),
            router_ipv6: Some(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
            static_hosts: HashMap::new(),
            upstreams: vec![UpstreamGroup {
                wan_name: "wan0".to_string(),
                domain_suffixes: Vec::new(),
                servers: vec![
                    SocketAddr::from(([223, 5, 5, 5], 53)),
                    SocketAddr::from(([119, 29, 29, 29], 53)),
                ],
                healthy: true,
                is_fakeip_upstream: false,
            }],
            blocklist: HashSet::new(),
            block_mode: BlockMode::ZeroIp,
            fakeip_bypass_domains: vec!["lan".to_string(), "local".to_string()],
            max_cache_entries: DEFAULT_CACHE_MAX_ENTRIES,
            max_cache_bytes: DEFAULT_CACHE_MAX_BYTES,
            upstream_timeout_ms: 1500,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct DnsCounters {
    pub queries_total: u64,
    pub local_hits: u64,
    pub blocked_queries: u64,
    pub fakeip_bypasses: u64,
    pub upstream_udp: u64,
    pub upstream_tcp: u64,
    pub upstream_errors: u64,
}

pub struct DnsForwarder {
    pub cfg: DnsForwarderConfig,
    pub cache: BoundedDnsCache,
    pub counters: DnsCounters,
}

impl DnsForwarder {
    pub fn new(cfg: DnsForwarderConfig) -> Self {
        let cache = BoundedDnsCache::new(cfg.max_cache_entries, cfg.max_cache_bytes);
        Self {
            cfg,
            cache,
            counters: DnsCounters::default(),
        }
    }

    /// Update WAN upstream health dynamically (e.g. from `/run/zwrt/net-state.json`).
    pub fn set_wan_health(&mut self, wan_name: &str, healthy: bool) {
        for grp in &mut self.cfg.upstreams {
            if grp.wan_name == wan_name {
                grp.healthy = healthy;
            }
        }
    }

    pub fn is_blocked(&self, name: &str) -> bool {
        let mut cur = name.trim_end_matches('.');
        loop {
            if self.cfg.blocklist.contains(cur) {
                return true;
            }
            match cur.split_once('.') {
                Some((_, rest)) if !rest.is_empty() => cur = rest,
                _ => return false,
            }
        }
    }

    pub fn is_fakeip_bypass(&self, name: &str) -> bool {
        self.cfg
            .fakeip_bypass_domains
            .iter()
            .any(|sfx| domain_matches_suffix(name, sfx))
    }

    /// Select ordered list of upstream servers using split-horizon domain suffix matching,
    /// skipping unhealthy WANs and excluding Fake-IP upstreams on bypass domains.
    pub fn select_upstreams(&self, name: &str, bypass_fakeip: bool) -> Vec<SocketAddr> {
        let mut best_match_len: usize = 0;
        let mut matched: Vec<&UpstreamGroup> = Vec::new();
        let mut defaults: Vec<&UpstreamGroup> = Vec::new();

        for grp in &self.cfg.upstreams {
            if !grp.healthy {
                continue;
            }
            if bypass_fakeip && grp.is_fakeip_upstream {
                continue;
            }
            if grp.domain_suffixes.is_empty() {
                defaults.push(grp);
            } else {
                for sfx in &grp.domain_suffixes {
                    if domain_matches_suffix(name, sfx) {
                        if sfx.len() > best_match_len {
                            best_match_len = sfx.len();
                            matched.clear();
                            matched.push(grp);
                        } else if sfx.len() == best_match_len {
                            matched.push(grp);
                        }
                    }
                }
            }
        }

        let mut out = Vec::new();
        for g in matched.into_iter().chain(defaults.into_iter()) {
            for &s in &g.servers {
                if !out.contains(&s) {
                    out.push(s);
                }
            }
        }
        // Fallback if all healthy non-fakeip groups were down: try any non-fakeip upstream
        if out.is_empty() {
            for grp in &self.cfg.upstreams {
                if bypass_fakeip && grp.is_fakeip_upstream {
                    continue;
                }
                for &s in &grp.servers {
                    if !out.contains(&s) {
                        out.push(s);
                    }
                }
            }
        }
        out
    }

    /// Resolve an incoming DNS query wire packet (checking blocklist -> local `.lan`/DHCP/PTR ->
    /// bounded LRU cache -> split-horizon UDP/TCP upstream forwarding).
    pub fn handle_query(
        &mut self,
        req_pkt: &[u8],
        dhcp: Option<&DhcpServer>,
        force_tcp_upstream: bool,
        now_sec: u64,
    ) -> Vec<u8> {
        self.counters.queries_total += 1;
        let Some((hdr, q)) = parse_dns_query(req_pkt) else {
            return build_empty_response(req_pkt, None, RCODE_FORMERR, false);
        };

        // 1. Domain blocklist
        if self.is_blocked(&q.name) {
            self.counters.blocked_queries += 1;
            return match self.cfg.block_mode {
                BlockMode::NxDomain => build_empty_response(req_pkt, Some(&q), RCODE_NXDOMAIN, true),
                BlockMode::ZeroIp => match q.qtype {
                    QTYPE_A => build_a_response(req_pkt, &q, Ipv4Addr::UNSPECIFIED, 60, true),
                    QTYPE_AAAA => build_aaaa_response(req_pkt, &q, Ipv6Addr::UNSPECIFIED, 60, true),
                    _ => build_empty_response(req_pkt, Some(&q), RCODE_NXDOMAIN, true),
                },
            };
        }

        // 2. Local `.lan` / static host / DHCP lease / reverse PTR resolution
        if let Some(local_resp) = self.try_resolve_local(req_pkt, &q, dhcp, now_sec) {
            self.counters.local_hits += 1;
            return local_resp;
        }

        // 3. Bounded LRU cache lookup
        let cache_key = CacheKey {
            name: q.name.clone(),
            qtype: q.qtype,
            qclass: q.qclass,
        };
        if let Some(cached) = self.cache.get(&cache_key, hdr.id, now_sec) {
            return cached;
        }

        // 4. Split-horizon & Fake-IP bypass upstream forwarding
        let bypass = self.is_fakeip_bypass(&q.name);
        if bypass {
            self.counters.fakeip_bypasses += 1;
        }
        let upstreams = self.select_upstreams(&q.name, bypass);
        let timeout = Duration::from_millis(self.cfg.upstream_timeout_ms);

        for upstream in upstreams {
            let resp = if force_tcp_upstream {
                self.counters.upstream_tcp += 1;
                forward_tcp(upstream, req_pkt, timeout)
            } else {
                self.counters.upstream_udp += 1;
                match forward_udp(upstream, req_pkt, timeout) {
                    Ok(r) => {
                        if DnsHeader::parse(&r).is_some_and(|h| h.is_truncated()) {
                            self.counters.upstream_tcp += 1;
                            forward_tcp(upstream, req_pkt, timeout).or(Ok(r))
                        } else {
                            Ok(r)
                        }
                    }
                    Err(e) => Err(e),
                }
            };

            if let Ok(wire) = resp {
                if let Some(meta) = inspect_dns_response(&wire) {
                    // Reject leaked Fake-IP responses on bypass domains and try next real upstream
                    if bypass && meta.has_fake_ip {
                        continue;
                    }
                    if meta.rcode == RCODE_NOERROR || meta.rcode == RCODE_NXDOMAIN {
                        self.cache.insert(
                            cache_key,
                            wire.clone(),
                            meta.ttl_offsets,
                            meta.min_ttl,
                            now_sec,
                        );
                    }
                }
                return wire;
            }
            self.counters.upstream_errors += 1;
        }

        build_empty_response(req_pkt, Some(&q), RCODE_SERVFAIL, false)
    }

    fn try_resolve_local(
        &self,
        req_pkt: &[u8],
        q: &DnsQuestion,
        dhcp: Option<&DhcpServer>,
        now_sec: u64,
    ) -> Option<Vec<u8>> {
        // Reverse PTR lookup (`d.c.b.a.in-addr.arpa`)
        if q.qtype == QTYPE_PTR {
            if let Some(ip) = parse_in_addr_arpa(&q.name) {
                if ip == self.cfg.router_ipv4 {
                    let target = format!("{}.{}", self.cfg.router_hostname, self.cfg.local_domain);
                    return Some(build_ptr_response(req_pkt, q, &target, 300));
                }
                if let Some(srv) = dhcp {
                    if let Some(name) = srv.reverse_lookup(ip, now_sec) {
                        return Some(build_ptr_response(req_pkt, q, &name, 120));
                    }
                }
            }
            return None;
        }

        let local_dom = self.cfg.local_domain.to_ascii_lowercase();
        let suffix = format!(".{local_dom}");
        let is_local_zone = q.name == local_dom
            || q.name.ends_with(&suffix)
            || !q.name.contains('.');

        // Router built-in names (`zwrt.lan`, `router.lan`, `zwrt`)
        let bare = q.name.strip_suffix(&suffix).unwrap_or(&q.name);
        if is_local_zone
            && (bare.eq_ignore_ascii_case(&self.cfg.router_hostname)
                || bare.eq_ignore_ascii_case("router"))
        {
            return match q.qtype {
                QTYPE_A => Some(build_a_response(req_pkt, q, self.cfg.router_ipv4, 300, true)),
                QTYPE_AAAA => match self.cfg.router_ipv6 {
                    Some(ip6) => Some(build_aaaa_response(req_pkt, q, ip6, 300, true)),
                    None => Some(build_empty_response(req_pkt, Some(q), RCODE_NOERROR, true)),
                },
                _ => Some(build_empty_response(req_pkt, Some(q), RCODE_NOERROR, true)),
            };
        }

        // Static hosts
        if let Some(&ip) = self
            .cfg
            .static_hosts
            .get(&q.name)
            .or_else(|| self.cfg.static_hosts.get(bare))
        {
            return match q.qtype {
                QTYPE_A => Some(build_a_response(req_pkt, q, ip, 300, true)),
                _ => Some(build_empty_response(req_pkt, Some(q), RCODE_NOERROR, true)),
            };
        }

        // Live DHCP lease lookup
        if is_local_zone {
            if let Some(srv) = dhcp {
                if let Some(ip) = srv.resolve_hostname(&q.name, now_sec) {
                    return match q.qtype {
                        QTYPE_A => Some(build_a_response(req_pkt, q, ip, 120, true)),
                        _ => Some(build_empty_response(req_pkt, Some(q), RCODE_NOERROR, true)),
                    };
                }
            }
            // Authoritative NXDOMAIN for unknown `.lan` names (prevents leaking LAN queries upstream!)
            if q.name.ends_with(&suffix) {
                return Some(build_empty_response(req_pkt, Some(q), RCODE_NXDOMAIN, true));
            }
        }
        None
    }

    pub fn stats_to_json(&self) -> String {
        let cs = self.cache.stats();
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.kv_u64("timestamp_sec", realtime_sec());
        w.kv_u64("queries_total", self.counters.queries_total);
        w.kv_u64("local_hits", self.counters.local_hits);
        w.kv_u64("blocked_queries", self.counters.blocked_queries);
        w.kv_u64("fakeip_bypasses", self.counters.fakeip_bypasses);
        w.kv_u64("upstream_udp", self.counters.upstream_udp);
        w.kv_u64("upstream_tcp", self.counters.upstream_tcp);
        w.kv_u64("upstream_errors", self.counters.upstream_errors);
        w.key_obj("cache");
        w.kv_u64("entries", cs.entries as u64);
        w.kv_u64("max_entries", cs.max_entries as u64);
        w.kv_u64("wire_bytes", cs.wire_bytes as u64);
        w.kv_u64("max_wire_bytes", cs.max_wire_bytes as u64);
        w.kv_u64("hits", cs.hits);
        w.kv_u64("misses", cs.misses);
        w.kv_u64("insertions", cs.insertions);
        w.kv_u64("evictions", cs.evictions);
        w.kv_u64("expired_evictions", cs.expired_evictions);
        let lookups = cs.hits + cs.misses;
        let hit_rate = if lookups > 0 {
            (cs.hits as f64) * 100.0 / (lookups as f64)
        } else {
            0.0
        };
        w.kv_f64("hit_rate_pct", hit_rate, 2);
        w.end_obj();
        w.end_obj();
        w.into_string()
    }
}

pub fn domain_matches_suffix(name: &str, suffix: &str) -> bool {
    let n = name.trim_end_matches('.').to_ascii_lowercase();
    let s = suffix.trim_start_matches('.').trim_end_matches('.').to_ascii_lowercase();
    if s.is_empty() {
        return false;
    }
    n == s || (n.len() > s.len() && n.ends_with(&s) && n.as_bytes()[n.len() - s.len() - 1] == b'.')
}

pub fn parse_in_addr_arpa(name: &str) -> Option<Ipv4Addr> {
    let base = name.strip_suffix(".in-addr.arpa")?;
    let parts: Vec<&str> = base.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let d = parts[0].parse::<u8>().ok()?;
    let c = parts[1].parse::<u8>().ok()?;
    let b = parts[2].parse::<u8>().ok()?;
    let a = parts[3].parse::<u8>().ok()?;
    Some(Ipv4Addr::new(a, b, c, d))
}

pub fn forward_udp(upstream: SocketAddr, query: &[u8], timeout: Duration) -> io::Result<Vec<u8>> {
    let bind_addr = if upstream.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock = UdpSocket::bind(bind_addr)?;
    sock.set_read_timeout(Some(timeout))?;
    sock.set_write_timeout(Some(timeout))?;
    sock.send_to(query, upstream)?;
    let mut buf = vec![0u8; 4096];
    let (n, _) = sock.recv_from(&mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

pub fn forward_tcp(upstream: SocketAddr, query: &[u8], timeout: Duration) -> io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect_timeout(&upstream, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    let len_be = (query.len() as u16).to_be_bytes();
    stream.write_all(&len_be)?;
    stream.write_all(query)?;
    let mut rx_len_buf = [0u8; 2];
    stream.read_exact(&mut rx_len_buf)?;
    let rx_len = u16::from_be_bytes(rx_len_buf) as usize;
    if rx_len < DNS_HEADER_LEN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "short tcp dns response",
        ));
    }
    let mut resp = vec![0u8; rx_len];
    stream.read_exact(&mut resp)?;
    Ok(resp)
}
