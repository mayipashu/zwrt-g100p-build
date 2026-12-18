// SPDX-License-Identifier: GPL-2.0-only
//! Complete RFC 2131 DHCPv4 server with static MAC reservations, dynamic pool,
//! atomic `/run/zwrt/leases.json` export, UDP 67/68 socket binding, and raw
//! Ethernet/IPv4/UDP fallback frame encoder/sender.

#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::os::raw::{c_int, c_void};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{
    close, ifname_to_index, realtime_sec, sendto, setsockopt, socket, sockaddr_ll, socklen_t,
    AF_PACKET, SOCK_CLOEXEC, SOCK_RAW, SOL_SOCKET, SO_BINDTODEVICE, SO_BROADCAST, SO_REUSEADDR,
};
use zte_sys::sysfs::resolve_path;

pub const DEFAULT_LEASES_PATH: &str = "/run/zwrt/leases.json";
pub const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

pub const BOOTREQUEST: u8 = 1;
pub const BOOTREPLY: u8 = 2;
pub const HTYPE_ETHERNET: u8 = 1;
pub const HLEN_ETHERNET: u8 = 6;
pub const FLAG_BROADCAST: u16 = 0x8000;

pub const DHCPDISCOVER: u8 = 1;
pub const DHCPOFFER: u8 = 2;
pub const DHCPREQUEST: u8 = 3;
pub const DHCPDECLINE: u8 = 4;
pub const DHCPACK: u8 = 5;
pub const DHCPNAK: u8 = 6;
pub const DHCPRELEASE: u8 = 7;
pub const DHCPINFORM: u8 = 8;

pub const OPT_SUBNET_MASK: u8 = 1;
pub const OPT_ROUTER: u8 = 3;
pub const OPT_DNS: u8 = 6;
pub const OPT_HOSTNAME: u8 = 12;
pub const OPT_DOMAIN_NAME: u8 = 15;
pub const OPT_MTU: u8 = 26;
pub const OPT_REQUESTED_IP: u8 = 50;
pub const OPT_LEASE_TIME: u8 = 51;
pub const OPT_MSG_TYPE: u8 = 53;
pub const OPT_SERVER_ID: u8 = 54;
pub const OPT_PARAM_REQ_LIST: u8 = 55;
pub const OPT_T1_RENEWAL: u8 = 58;
pub const OPT_T2_REBINDING: u8 = 59;
pub const OPT_CLIENT_ID: u8 = 61;
pub const OPT_END: u8 = 255;

pub const ETH_P_IP: u16 = 0x0800;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaticReservation {
    pub mac: [u8; 6],
    pub ip: Ipv4Addr,
    pub hostname: Option<String>,
}

#[derive(Clone, Debug)]
pub struct DhcpServerConfig {
    pub enabled: bool,
    pub interface: String,
    pub server_ip: Ipv4Addr,
    pub subnet_mask: Ipv4Addr,
    pub router: Ipv4Addr,
    pub dns_servers: Vec<Ipv4Addr>,
    pub domain: String,
    pub mtu: u16,
    pub pool_start: Ipv4Addr,
    pub pool_end: Ipv4Addr,
    pub lease_time_secs: u32,
    pub static_reservations: Vec<StaticReservation>,
    pub leases_path: PathBuf,
    pub server_mac: [u8; 6],
}

impl Default for DhcpServerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            interface: "br-lan".to_string(),
            server_ip: Ipv4Addr::new(192, 168, 1, 1),
            subnet_mask: Ipv4Addr::new(255, 255, 255, 0),
            router: Ipv4Addr::new(192, 168, 1, 1),
            dns_servers: vec![Ipv4Addr::new(192, 168, 1, 1)],
            domain: "lan".to_string(),
            mtu: 1500,
            pool_start: Ipv4Addr::new(192, 168, 1, 100),
            pool_end: Ipv4Addr::new(192, 168, 1, 249),
            lease_time_secs: 43_200,
            static_reservations: Vec::new(),
            leases_path: resolve_path(DEFAULT_LEASES_PATH),
            server_mac: [0x02, 0x79, 0x13, 0x30, 0x00, 0x01],
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeaseEntry {
    pub mac: [u8; 6],
    pub ip: Ipv4Addr,
    pub hostname: Option<String>,
    pub expires_at: u64, // UNIX epoch seconds (0 = infinite/static)
    pub is_static: bool,
    pub tentative: bool, // true between OFFER and ACK
}

#[derive(Clone, Debug)]
pub struct ParsedDhcpRequest {
    pub xid: u32,
    pub secs: u16,
    pub flags: u16,
    pub ciaddr: Ipv4Addr,
    pub giaddr: Ipv4Addr,
    pub chaddr: [u8; 6],
    pub msg_type: u8,
    pub requested_ip: Option<Ipv4Addr>,
    pub server_id: Option<Ipv4Addr>,
    pub hostname: Option<String>,
    pub client_id: Option<Vec<u8>>,
}

#[derive(Clone, Debug)]
pub struct DhcpReply {
    pub msg_type: u8,
    pub assigned_ip: Ipv4Addr,
    pub client_mac: [u8; 6],
    pub broadcast: bool,
    pub packet: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
pub struct DhcpCounters {
    pub discovers: u64,
    pub offers: u64,
    pub requests: u64,
    pub acks: u64,
    pub naks: u64,
    pub releases: u64,
    pub informs: u64,
    pub declines: u64,
}

pub struct DhcpServer {
    pub cfg: DhcpServerConfig,
    leases_by_mac: BTreeMap<[u8; 6], LeaseEntry>,
    ip_to_mac: HashMap<Ipv4Addr, [u8; 6]>,
    declined_until: HashMap<Ipv4Addr, u64>,
    pub counters: DhcpCounters,
}

impl DhcpServer {
    pub fn new(cfg: DhcpServerConfig) -> Self {
        let mut srv = Self {
            cfg,
            leases_by_mac: BTreeMap::new(),
            ip_to_mac: HashMap::new(),
            declined_until: HashMap::new(),
            counters: DhcpCounters::default(),
        };
        // Pre-seed static reservations so dynamic pool never collides and DNS resolves them immediately
        let statics = srv.cfg.static_reservations.clone();
        for res in statics {
            let entry = LeaseEntry {
                mac: res.mac,
                ip: res.ip,
                hostname: sanitize_hostname(res.hostname.as_deref()),
                expires_at: 0,
                is_static: true,
                tentative: false,
            };
            srv.ip_to_mac.insert(res.ip, res.mac);
            srv.leases_by_mac.insert(res.mac, entry);
        }
        srv
    }

    pub fn active_leases(&self, now_sec: u64) -> Vec<LeaseEntry> {
        self.leases_by_mac
            .values()
            .filter(|l| !l.tentative && (l.is_static || l.expires_at > now_sec))
            .cloned()
            .collect()
    }

    pub fn prune_expired(&mut self, now_sec: u64) -> usize {
        let expired_macs: Vec<[u8; 6]> = self
            .leases_by_mac
            .iter()
            .filter(|(_, l)| !l.is_static && l.expires_at <= now_sec)
            .map(|(m, _)| *m)
            .collect();
        let count = expired_macs.len();
        for mac in expired_macs {
            if let Some(entry) = self.leases_by_mac.remove(&mac) {
                if self.ip_to_mac.get(&entry.ip) == Some(&mac) {
                    self.ip_to_mac.remove(&entry.ip);
                }
            }
        }
        self.declined_until.retain(|_, &mut until| until > now_sec);
        count
    }

    /// Resolve a LAN hostname (case-insensitive, with or without `.domain`) to its leased IPv4.
    pub fn resolve_hostname(&self, query_name: &str, now_sec: u64) -> Option<Ipv4Addr> {
        let q = query_name.trim_end_matches('.').to_ascii_lowercase();
        let domain_suffix = format!(".{}", self.cfg.domain.to_ascii_lowercase());
        let bare = q.strip_suffix(&domain_suffix).unwrap_or(&q);
        for lease in self.leases_by_mac.values() {
            if lease.tentative || (!lease.is_static && lease.expires_at <= now_sec) {
                continue;
            }
            if let Some(ref h) = lease.hostname {
                if h.eq_ignore_ascii_case(bare) {
                    return Some(lease.ip);
                }
            }
        }
        None
    }

    /// Reverse PTR lookup from IPv4 to `<hostname>.<domain>`.
    pub fn reverse_lookup(&self, ip: Ipv4Addr, now_sec: u64) -> Option<String> {
        let mac = self.ip_to_mac.get(&ip)?;
        let lease = self.leases_by_mac.get(mac)?;
        if lease.tentative || (!lease.is_static && lease.expires_at <= now_sec) {
            return None;
        }
        let host = lease.hostname.as_deref()?;
        Some(format!("{host}.{}", self.cfg.domain))
    }

    /// Parse and process an incoming RFC 2131 DHCPv4 packet.
    pub fn handle_packet(&mut self, raw: &[u8], now_sec: u64) -> Option<DhcpReply> {
        if !self.cfg.enabled {
            return None;
        }
        let req = parse_dhcp_request(raw)?;
        self.prune_expired(now_sec);

        match req.msg_type {
            DHCPDISCOVER => {
                self.counters.discovers += 1;
                let ip = self.select_ip_for_client(req.chaddr, req.requested_ip, now_sec)?;
                let is_static = self.static_for_mac(req.chaddr).is_some();
                let host = sanitize_hostname(req.hostname.as_deref()).or_else(|| {
                    self.static_for_mac(req.chaddr)
                        .and_then(|s| sanitize_hostname(s.hostname.as_deref()))
                });
                if !is_static {
                    // Hold offered IP tentatively for 60 seconds
                    let entry = LeaseEntry {
                        mac: req.chaddr,
                        ip,
                        hostname: host,
                        expires_at: now_sec + 60,
                        is_static: false,
                        tentative: true,
                    };
                    if let Some(old) = self.leases_by_mac.insert(req.chaddr, entry) {
                        if old.ip != ip && self.ip_to_mac.get(&old.ip) == Some(&req.chaddr) {
                            self.ip_to_mac.remove(&old.ip);
                        }
                    }
                    self.ip_to_mac.insert(ip, req.chaddr);
                }
                self.counters.offers += 1;
                let pkt = self.build_reply_packet(&req, DHCPOFFER, ip, Some(self.cfg.lease_time_secs));
                Some(DhcpReply {
                    msg_type: DHCPOFFER,
                    assigned_ip: ip,
                    client_mac: req.chaddr,
                    broadcast: (req.flags & FLAG_BROADCAST) != 0 || req.ciaddr.is_unspecified(),
                    packet: pkt,
                })
            }
            DHCPREQUEST => {
                self.counters.requests += 1;
                // Ignore requests explicitly addressed to a different DHCP server
                if let Some(sid) = req.server_id {
                    if sid != self.cfg.server_ip {
                        return None;
                    }
                }
                let wanted_ip = req.requested_ip.or_else(|| {
                    if !req.ciaddr.is_unspecified() {
                        Some(req.ciaddr)
                    } else {
                        self.leases_by_mac.get(&req.chaddr).map(|l| l.ip)
                    }
                });
                let Some(ip) = wanted_ip else {
                    self.counters.naks += 1;
                    let pkt = self.build_reply_packet(&req, DHCPNAK, Ipv4Addr::UNSPECIFIED, None);
                    return Some(DhcpReply {
                        msg_type: DHCPNAK,
                        assigned_ip: Ipv4Addr::UNSPECIFIED,
                        client_mac: req.chaddr,
                        broadcast: true,
                        packet: pkt,
                    });
                };

                if !self.is_ip_allowed_for_client(req.chaddr, ip, now_sec) {
                    self.counters.naks += 1;
                    let pkt = self.build_reply_packet(&req, DHCPNAK, Ipv4Addr::UNSPECIFIED, None);
                    return Some(DhcpReply {
                        msg_type: DHCPNAK,
                        assigned_ip: Ipv4Addr::UNSPECIFIED,
                        client_mac: req.chaddr,
                        broadcast: true,
                        packet: pkt,
                    });
                }

                let is_static = self.static_for_mac(req.chaddr).is_some();
                let static_host = self
                    .static_for_mac(req.chaddr)
                    .and_then(|s| sanitize_hostname(s.hostname.as_deref()));
                let host = sanitize_hostname(req.hostname.as_deref())
                    .or(static_host)
                    .or_else(|| {
                        self.leases_by_mac
                            .get(&req.chaddr)
                            .and_then(|l| l.hostname.clone())
                    });

                let entry = LeaseEntry {
                    mac: req.chaddr,
                    ip,
                    hostname: host,
                    expires_at: if is_static {
                        0
                    } else {
                        now_sec.saturating_add(self.cfg.lease_time_secs as u64)
                    },
                    is_static,
                    tentative: false,
                };
                if let Some(old) = self.leases_by_mac.insert(req.chaddr, entry) {
                    if old.ip != ip && self.ip_to_mac.get(&old.ip) == Some(&req.chaddr) {
                        self.ip_to_mac.remove(&old.ip);
                    }
                }
                self.ip_to_mac.insert(ip, req.chaddr);

                self.counters.acks += 1;
                let pkt = self.build_reply_packet(&req, DHCPACK, ip, Some(self.cfg.lease_time_secs));
                Some(DhcpReply {
                    msg_type: DHCPACK,
                    assigned_ip: ip,
                    client_mac: req.chaddr,
                    broadcast: (req.flags & FLAG_BROADCAST) != 0 || req.ciaddr.is_unspecified(),
                    packet: pkt,
                })
            }
            DHCPRELEASE => {
                self.counters.releases += 1;
                if let Some(existing) = self.leases_by_mac.get(&req.chaddr) {
                    if !existing.is_static {
                        let ip = existing.ip;
                        self.leases_by_mac.remove(&req.chaddr);
                        if self.ip_to_mac.get(&ip) == Some(&req.chaddr) {
                            self.ip_to_mac.remove(&ip);
                        }
                    }
                }
                None
            }
            DHCPINFORM => {
                self.counters.informs += 1;
                // RFC 2131 §4.3.5: ACK with yiaddr=0 and no lease time option
                let pkt = self.build_reply_packet(&req, DHCPACK, Ipv4Addr::UNSPECIFIED, None);
                Some(DhcpReply {
                    msg_type: DHCPACK,
                    assigned_ip: req.ciaddr,
                    client_mac: req.chaddr,
                    broadcast: (req.flags & FLAG_BROADCAST) != 0 || req.ciaddr.is_unspecified(),
                    packet: pkt,
                })
            }
            DHCPDECLINE => {
                self.counters.declines += 1;
                if let Some(ip) = req.requested_ip {
                    self.declined_until.insert(ip, now_sec + 300);
                    if let Some(owner) = self.ip_to_mac.get(&ip).copied() {
                        if owner == req.chaddr {
                            if let Some(l) = self.leases_by_mac.get(&owner) {
                                if !l.is_static {
                                    self.leases_by_mac.remove(&owner);
                                    self.ip_to_mac.remove(&ip);
                                }
                            }
                        }
                    }
                }
                None
            }
            _ => None,
        }
    }

    fn static_for_mac(&self, mac: [u8; 6]) -> Option<&StaticReservation> {
        self.cfg.static_reservations.iter().find(|r| r.mac == mac)
    }

    fn in_same_subnet(&self, ip: Ipv4Addr) -> bool {
        let mask = u32::from(self.cfg.subnet_mask);
        (u32::from(ip) & mask) == (u32::from(self.cfg.server_ip) & mask)
    }

    fn in_dynamic_pool(&self, ip: Ipv4Addr) -> bool {
        let v = u32::from(ip);
        v >= u32::from(self.cfg.pool_start) && v <= u32::from(self.cfg.pool_end)
    }

    fn is_ip_free_for(&self, mac: [u8; 6], ip: Ipv4Addr, now_sec: u64) -> bool {
        if ip == self.cfg.server_ip || ip == self.cfg.router {
            return false;
        }
        if self.declined_until.get(&ip).is_some_and(|&u| u > now_sec) {
            return false;
        }
        if let Some(res) = self.cfg.static_reservations.iter().find(|r| r.ip == ip) {
            return res.mac == mac;
        }
        match self.ip_to_mac.get(&ip) {
            None => true,
            Some(&owner) if owner == mac => true,
            Some(&owner) => self
                .leases_by_mac
                .get(&owner)
                .map(|l| !l.is_static && l.expires_at <= now_sec)
                .unwrap_or(true),
        }
    }

    fn is_ip_allowed_for_client(&self, mac: [u8; 6], ip: Ipv4Addr, now_sec: u64) -> bool {
        if let Some(res) = self.static_for_mac(mac) {
            return res.ip == ip;
        }
        if !self.in_same_subnet(ip) || !self.in_dynamic_pool(ip) {
            return false;
        }
        self.is_ip_free_for(mac, ip, now_sec)
    }

    fn select_ip_for_client(
        &self,
        mac: [u8; 6],
        requested: Option<Ipv4Addr>,
        now_sec: u64,
    ) -> Option<Ipv4Addr> {
        if let Some(res) = self.static_for_mac(mac) {
            return Some(res.ip);
        }
        if let Some(existing) = self.leases_by_mac.get(&mac) {
            if self.in_dynamic_pool(existing.ip) && self.is_ip_free_for(mac, existing.ip, now_sec) {
                return Some(existing.ip);
            }
        }
        if let Some(req_ip) = requested {
            if self.in_dynamic_pool(req_ip) && self.is_ip_free_for(mac, req_ip, now_sec) {
                return Some(req_ip);
            }
        }
        let start = u32::from(self.cfg.pool_start);
        let end = u32::from(self.cfg.pool_end);
        if end < start {
            return None;
        }
        let span = (end - start) + 1;
        // Deterministic FNV-1a seed from MAC so returning devices tend to keep the same IP
        let mut h: u32 = 0x811c_9dc5;
        for b in mac {
            h ^= b as u32;
            h = h.wrapping_mul(0x0100_0193);
        }
        let offset = h % span;
        for step in 0..span {
            let candidate = Ipv4Addr::from(start + ((offset + step) % span));
            if self.is_ip_free_for(mac, candidate, now_sec) {
                return Some(candidate);
            }
        }
        None
    }

    fn build_reply_packet(
        &self,
        req: &ParsedDhcpRequest,
        msg_type: u8,
        yiaddr: Ipv4Addr,
        lease_secs: Option<u32>,
    ) -> Vec<u8> {
        let mut pkt = vec![0u8; 240];
        pkt[0] = BOOTREPLY;
        pkt[1] = HTYPE_ETHERNET;
        pkt[2] = HLEN_ETHERNET;
        pkt[3] = 0;
        pkt[4..8].copy_from_slice(&req.xid.to_be_bytes());
        pkt[8..10].copy_from_slice(&0u16.to_be_bytes());
        pkt[10..12].copy_from_slice(&req.flags.to_be_bytes());
        if msg_type == DHCPACK && yiaddr.is_unspecified() {
            pkt[12..16].copy_from_slice(&req.ciaddr.octets());
        }
        pkt[16..20].copy_from_slice(&yiaddr.octets());
        pkt[20..24].copy_from_slice(&self.cfg.server_ip.octets());
        pkt[24..28].copy_from_slice(&req.giaddr.octets());
        pkt[28..34].copy_from_slice(&req.chaddr);
        pkt[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);

        // Option 53: DHCP Message Type
        pkt.extend_from_slice(&[OPT_MSG_TYPE, 1, msg_type]);
        // Option 54: Server Identifier
        pkt.push(OPT_SERVER_ID);
        pkt.push(4);
        pkt.extend_from_slice(&self.cfg.server_ip.octets());

        if msg_type != DHCPNAK {
            // Option 1: Subnet Mask
            pkt.push(OPT_SUBNET_MASK);
            pkt.push(4);
            pkt.extend_from_slice(&self.cfg.subnet_mask.octets());

            // Option 3: Router
            pkt.push(OPT_ROUTER);
            pkt.push(4);
            pkt.extend_from_slice(&self.cfg.router.octets());

            // Option 6: DNS Servers
            if !self.cfg.dns_servers.is_empty() {
                let dns_len = (self.cfg.dns_servers.len().min(8) * 4) as u8;
                pkt.push(OPT_DNS);
                pkt.push(dns_len);
                for dns in self.cfg.dns_servers.iter().take(8) {
                    pkt.extend_from_slice(&dns.octets());
                }
            }

            // Option 15: Domain Name
            let dom = self.cfg.domain.as_bytes();
            if !dom.is_empty() && dom.len() <= 255 {
                pkt.push(OPT_DOMAIN_NAME);
                pkt.push(dom.len() as u8);
                pkt.extend_from_slice(dom);
            }

            // Option 26: Interface MTU
            if self.cfg.mtu >= 576 {
                pkt.push(OPT_MTU);
                pkt.push(2);
                pkt.extend_from_slice(&self.cfg.mtu.to_be_bytes());
            }

            // Options 51, 58 (T1), 59 (T2)
            if let Some(lt) = lease_secs {
                let t1 = (lt / 2).max(1);
                let t2 = ((lt as u64 * 7) / 8).max(t1 as u64) as u32;
                pkt.push(OPT_LEASE_TIME);
                pkt.push(4);
                pkt.extend_from_slice(&lt.to_be_bytes());
                pkt.push(OPT_T1_RENEWAL);
                pkt.push(4);
                pkt.extend_from_slice(&t1.to_be_bytes());
                pkt.push(OPT_T2_REBINDING);
                pkt.push(4);
                pkt.extend_from_slice(&t2.to_be_bytes());
            }
        }

        pkt.push(OPT_END);
        if pkt.len() < 300 {
            pkt.resize(300, 0);
        }
        pkt
    }

    pub fn leases_to_json(&self, now_sec: u64) -> String {
        let active = self.active_leases(now_sec);
        let mut w = JsonWriter::with_capacity(512 + active.len() * 128);
        w.begin_obj();
        w.kv_u64("generated_at", now_sec);
        w.kv_str("interface", &self.cfg.interface);
        w.kv_str("server_ip", &self.cfg.server_ip.to_string());
        w.kv_str("domain", &self.cfg.domain);
        w.kv_u64("active_count", active.len() as u64);
        w.key_obj("counters");
        w.kv_u64("discovers", self.counters.discovers);
        w.kv_u64("offers", self.counters.offers);
        w.kv_u64("requests", self.counters.requests);
        w.kv_u64("acks", self.counters.acks);
        w.kv_u64("naks", self.counters.naks);
        w.kv_u64("releases", self.counters.releases);
        w.kv_u64("informs", self.counters.informs);
        w.kv_u64("declines", self.counters.declines);
        w.end_obj();
        w.key_arr("leases");
        for l in &active {
            w.begin_obj();
            w.kv_str("mac", &format_mac(&l.mac));
            w.kv_str("ip", &l.ip.to_string());
            w.kv_opt_str("hostname", l.hostname.as_deref());
            w.kv_bool("static", l.is_static);
            w.kv_u64("expires_at", l.expires_at);
            let remaining = if l.is_static {
                0
            } else {
                l.expires_at.saturating_sub(now_sec)
            };
            w.kv_u64("remaining_secs", remaining);
            w.end_obj();
        }
        w.end_arr();
        w.end_obj();
        w.into_string()
    }

    /// Atomically export active leases to `self.cfg.leases_path` (temp file + fsync + rename).
    pub fn export_leases_atomic(&self, now_sec: u64) -> io::Result<()> {
        let path = &self.cfg.leases_path;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = PathBuf::from(format!(
            "{}.tmp.{}",
            path.to_string_lossy(),
            std::process::id()
        ));
        let json = self.leases_to_json(now_sec);
        {
            let mut f = File::create(&tmp)?;
            f.write_all(json.as_bytes())?;
            f.sync_all()?;
        }
        fs::rename(&tmp, path)?;
        Ok(())
    }
}

pub fn parse_dhcp_request(raw: &[u8]) -> Option<ParsedDhcpRequest> {
    if raw.len() < 240 || raw[0] != BOOTREQUEST || raw[236..240] != DHCP_MAGIC_COOKIE {
        return None;
    }
    let mut chaddr = [0u8; 6];
    chaddr.copy_from_slice(&raw[28..34]);
    let mut req = ParsedDhcpRequest {
        xid: u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]),
        secs: u16::from_be_bytes([raw[8], raw[9]]),
        flags: u16::from_be_bytes([raw[10], raw[11]]),
        ciaddr: Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]),
        giaddr: Ipv4Addr::new(raw[24], raw[25], raw[26], raw[27]),
        chaddr,
        msg_type: 0,
        requested_ip: None,
        server_id: None,
        hostname: None,
        client_id: None,
    };

    let mut i = 240usize;
    while i < raw.len() {
        let code = raw[i];
        i += 1;
        if code == 0 {
            continue;
        }
        if code == OPT_END {
            break;
        }
        if i >= raw.len() {
            break;
        }
        let len = raw[i] as usize;
        i += 1;
        if i + len > raw.len() {
            break;
        }
        let val = &raw[i..i + len];
        i += len;
        match code {
            OPT_MSG_TYPE if len == 1 => req.msg_type = val[0],
            OPT_REQUESTED_IP if len == 4 => {
                req.requested_ip = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
            }
            OPT_SERVER_ID if len == 4 => {
                req.server_id = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
            }
            OPT_HOSTNAME if len > 0 => {
                req.hostname = Some(String::from_utf8_lossy(val).into_owned());
            }
            OPT_CLIENT_ID if len > 0 => {
                req.client_id = Some(val.to_vec());
            }
            _ => {}
        }
    }
    if req.msg_type == 0 {
        return None;
    }
    Some(req)
}

pub fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(out)
}

pub fn sanitize_hostname(raw: Option<&str>) -> Option<String> {
    let s = raw?.trim();
    if s.is_empty() {
        return None;
    }
    let clean: String = s
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(63)
        .collect();
    if clean.is_empty() {
        None
    } else {
        Some(clean)
    }
}

/// Bind DHCPv4 UDP listener with `SO_REUSEADDR`, `SO_BROADCAST`, and optional `SO_BINDTODEVICE`.
pub fn bind_dhcp_udp_socket(bind_addr: SocketAddr, bind_dev: Option<&str>) -> io::Result<UdpSocket> {
    let sock = UdpSocket::bind(bind_addr)?;
    let fd = sock.as_raw_fd();
    let one: c_int = 1;
    unsafe {
        setsockopt(
            fd,
            SOL_SOCKET,
            SO_REUSEADDR,
            &one as *const c_int as *const c_void,
            std::mem::size_of::<c_int>() as socklen_t,
        );
        setsockopt(
            fd,
            SOL_SOCKET,
            SO_BROADCAST,
            &one as *const c_int as *const c_void,
            std::mem::size_of::<c_int>() as socklen_t,
        );
    }
    if let Some(dev) = bind_dev {
        if !dev.is_empty() {
            if let Ok(c) = CString::new(dev) {
                let _ = unsafe {
                    setsockopt(
                        fd,
                        SOL_SOCKET,
                        SO_BINDTODEVICE,
                        c.as_ptr() as *const c_void,
                        (dev.len() + 1) as socklen_t,
                    )
                };
            }
        }
    }
    sock.set_nonblocking(true)?;
    Ok(sock)
}

/// Determine the UDP destination for a DHCP reply (preserves peer address for loopback/tests,
/// broadcasts to `255.255.255.255:68` for real LAN requests when broadcast flag or ciaddr=0).
pub fn dhcp_reply_dest(peer: SocketAddr, reply: &DhcpReply) -> SocketAddr {
    if peer.ip().is_loopback() {
        return peer;
    }
    if reply.broadcast {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::BROADCAST, 68))
    } else {
        SocketAddr::V4(SocketAddrV4::new(reply.assigned_ip, 68))
    }
}

/// Compute RFC 1071 ones'-complement checksum over a slice.
pub fn checksum16(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut it = data.chunks_exact(2);
    for c in &mut it {
        sum = sum.wrapping_add(u16::from_be_bytes([c[0], c[1]]) as u32);
    }
    if let Some(&b) = it.remainder().first() {
        sum = sum.wrapping_add((b as u32) << 8);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Build a complete raw L2 Ethernet + IPv4 + UDP DHCP reply frame for `AF_PACKET` fallback
/// (used when replying unicast to a client MAC before the client has configured its IP).
pub fn build_raw_dhcp_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    dhcp_payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + dhcp_payload.len()) as u16;
    let ip_total_len = (20 + udp_len as usize) as u16;
    let mut frame = Vec::with_capacity(14 + ip_total_len as usize);

    // Ethernet header (14 bytes)
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&ETH_P_IP.to_be_bytes());

    // IPv4 header (20 bytes)
    let ip_start = frame.len();
    frame.push(0x45); // version=4, ihl=5
    frame.push(0x00); // DSCP/ECN
    frame.extend_from_slice(&ip_total_len.to_be_bytes());
    frame.extend_from_slice(&0x5a57u16.to_be_bytes()); // identification
    frame.extend_from_slice(&0x0000u16.to_be_bytes()); // flags/frag
    frame.push(64); // TTL
    frame.push(17); // UDP
    frame.extend_from_slice(&0u16.to_be_bytes()); // initial zero header checksum before fill
    frame.extend_from_slice(&src_ip.octets());
    frame.extend_from_slice(&dst_ip.octets());
    let ip_csum = checksum16(&frame[ip_start..ip_start + 20]);
    frame[ip_start + 10..ip_start + 12].copy_from_slice(&ip_csum.to_be_bytes());

    // UDP header (8 bytes) + payload
    let udp_start = frame.len();
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&udp_len.to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes()); // initial zero UDP checksum before fill
    frame.extend_from_slice(dhcp_payload);

    // Compute UDP checksum with IPv4 pseudo-header
    let mut pseudo = Vec::with_capacity(12 + udp_len as usize);
    pseudo.extend_from_slice(&src_ip.octets());
    pseudo.extend_from_slice(&dst_ip.octets());
    pseudo.push(0);
    pseudo.push(17);
    pseudo.extend_from_slice(&udp_len.to_be_bytes());
    pseudo.extend_from_slice(&frame[udp_start..]);
    let mut ucsum = checksum16(&pseudo);
    if ucsum == 0 {
        ucsum = 0xffff;
    }
    frame[udp_start + 6..udp_start + 8].copy_from_slice(&ucsum.to_be_bytes());

    frame
}

/// Send a raw L2 DHCP reply over `AF_PACKET` (`SOCK_RAW`) as fallback when UDP send fails.
pub fn send_raw_dhcp_fallback(
    ifname: &str,
    src_mac: [u8; 6],
    src_ip: Ipv4Addr,
    reply: &DhcpReply,
) -> io::Result<()> {
    let ifindex = ifname_to_index(ifname);
    if ifindex == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("interface {ifname} not found for raw DHCP fallback"),
        ));
    }
    let dst_mac = if reply.broadcast {
        [0xff; 6]
    } else {
        reply.client_mac
    };
    let dst_ip = if reply.broadcast || reply.assigned_ip.is_unspecified() {
        Ipv4Addr::BROADCAST
    } else {
        reply.assigned_ip
    };
    let frame = build_raw_dhcp_frame(src_mac, dst_mac, src_ip, dst_ip, 67, 68, &reply.packet);

    let fd = unsafe {
        socket(
            AF_PACKET,
            SOCK_RAW | SOCK_CLOEXEC,
            (ETH_P_IP.to_be()) as c_int,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut sll = sockaddr_ll {
        sll_family: AF_PACKET as u16,
        sll_protocol: ETH_P_IP.to_be(),
        sll_ifindex: ifindex as c_int,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 6,
        sll_addr: [0; 8],
    };
    sll.sll_addr[..6].copy_from_slice(&dst_mac);

    let sent = unsafe {
        sendto(
            fd,
            frame.as_ptr() as *const c_void,
            frame.len(),
            0,
            &sll as *const sockaddr_ll as *const c_void,
            std::mem::size_of::<sockaddr_ll>() as socklen_t,
        )
    };
    let err = io::Error::last_os_error();
    unsafe { close(fd) };
    if sent < 0 {
        Err(err)
    } else {
        Ok(())
    }
}

/// Read persisted leases JSON from disk.
pub fn read_leases_file(path: &Path) -> io::Result<String> {
    fs::read_to_string(path)
}

/// Helper to build a client DHCP packet for self-tests and loopback verification.
pub fn build_test_client_packet(
    msg_type: u8,
    xid: u32,
    mac: [u8; 6],
    ciaddr: Ipv4Addr,
    requested_ip: Option<Ipv4Addr>,
    server_id: Option<Ipv4Addr>,
    hostname: Option<&str>,
) -> Vec<u8> {
    let mut pkt = vec![0u8; 240];
    pkt[0] = BOOTREQUEST;
    pkt[1] = HTYPE_ETHERNET;
    pkt[2] = HLEN_ETHERNET;
    pkt[4..8].copy_from_slice(&xid.to_be_bytes());
    pkt[12..16].copy_from_slice(&ciaddr.octets());
    pkt[28..34].copy_from_slice(&mac);
    pkt[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);
    pkt.extend_from_slice(&[OPT_MSG_TYPE, 1, msg_type]);
    if let Some(ip) = requested_ip {
        pkt.push(OPT_REQUESTED_IP);
        pkt.push(4);
        pkt.extend_from_slice(&ip.octets());
    }
    if let Some(sid) = server_id {
        pkt.push(OPT_SERVER_ID);
        pkt.push(4);
        pkt.extend_from_slice(&sid.octets());
    }
    if let Some(h) = hostname {
        let hb = h.as_bytes();
        pkt.push(OPT_HOSTNAME);
        pkt.push(hb.len() as u8);
        pkt.extend_from_slice(hb);
    }
    pkt.push(OPT_END);
    if pkt.len() < 300 {
        pkt.resize(300, 0);
    }
    pkt
}

pub fn now_epoch_sec() -> u64 {
    realtime_sec()
}
