// SPDX-License-Identifier: GPL-2.0-only
//! `epoll`-driven combined DHCPv4 + Forwarding DNS (UDP + TCP) event loop and
//! zero-dep configuration loader for `zwrt-dnsdhcp` (< 1 MiB RSS target).

#![allow(dead_code)]

use crate::dhcp::{
    bind_dhcp_udp_socket, dhcp_reply_dest, now_epoch_sec, parse_mac, send_raw_dhcp_fallback,
    DhcpServer, DhcpServerConfig, StaticReservation, DEFAULT_LEASES_PATH,
};
use crate::dns::{BlockMode, DnsForwarder, DnsForwarderConfig, UpstreamGroup};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::raw::c_int;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use zte_sys::libc_ffi::{
    close, epoll_create1, epoll_ctl, epoll_event, epoll_wait, monotonic_ms, EINTR, EPOLLIN,
    EPOLL_CLOEXEC, EPOLL_CTL_ADD, EPOLL_CTL_DEL,
};
use zte_sys::sysfs::resolve_path;
use zte_sys::uci::UciPackage;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/zwrt/config.toml";
pub const DEFAULT_STATS_PATH: &str = "/run/zwrt/dns-stats.json";
pub const DEFAULT_NET_STATE_PATH: &str = "/run/zwrt/net-state.json";

const TOKEN_DHCP_UDP: u64 = 1;
const TOKEN_DNS_UDP: u64 = 2;
const TOKEN_DNS_TCP: u64 = 3;
const TOKEN_TCP_CLIENT_BASE: u64 = 100;
const MAX_TCP_CLIENTS: usize = 64;
const TCP_CLIENT_IDLE_MS: u64 = 5000;
const MAX_DNS_TCP_MSG: usize = 4096;

#[derive(Clone, Debug)]
pub struct CombinedConfig {
    pub dhcp_bind: SocketAddr,
    pub dns_udp_bind: SocketAddr,
    pub dns_tcp_bind: SocketAddr,
    pub bind_device: Option<String>,
    pub stats_path: PathBuf,
    pub dhcp: DhcpServerConfig,
    pub dns: DnsForwarderConfig,
}

impl Default for CombinedConfig {
    fn default() -> Self {
        Self {
            dhcp_bind: SocketAddr::from(([0, 0, 0, 0], 67)),
            dns_udp_bind: SocketAddr::from(([0, 0, 0, 0], 53)),
            dns_tcp_bind: SocketAddr::from(([0, 0, 0, 0], 53)),
            bind_device: Some("br-lan".to_string()),
            stats_path: resolve_path(DEFAULT_STATS_PATH),
            dhcp: DhcpServerConfig::default(),
            dns: DnsForwarderConfig::default(),
        }
    }
}

struct TcpClientConn {
    stream: TcpStream,
    buf: Vec<u8>,
    last_active_ms: u64,
}

pub struct EpollDnsDhcpServer {
    epfd: c_int,
    dhcp_sock: UdpSocket,
    dns_udp_sock: UdpSocket,
    dns_tcp_listener: TcpListener,
    tcp_clients: HashMap<u64, TcpClientConn>,
    next_tcp_token: u64,
    pub dhcp: DhcpServer,
    pub dns: DnsForwarder,
    stats_path: PathBuf,
    net_state_path: PathBuf,
    leases_dirty: bool,
    last_export_ms: u64,
    last_prune_sec: u64,
}

impl EpollDnsDhcpServer {
    pub fn bind(cfg: CombinedConfig) -> io::Result<Self> {
        let epfd = unsafe { epoll_create1(EPOLL_CLOEXEC) };
        if epfd < 0 {
            return Err(io::Error::last_os_error());
        }

        let dhcp_sock = match bind_dhcp_udp_socket(cfg.dhcp_bind, cfg.bind_device.as_deref()) {
            Ok(s) => s,
            Err(e) => {
                unsafe { close(epfd) };
                return Err(e);
            }
        };
        let dns_udp_sock = match UdpSocket::bind(cfg.dns_udp_bind) {
            Ok(s) => {
                s.set_nonblocking(true)?;
                s
            }
            Err(e) => {
                unsafe { close(epfd) };
                return Err(e);
            }
        };
        let dns_tcp_listener = match TcpListener::bind(cfg.dns_tcp_bind) {
            Ok(l) => {
                l.set_nonblocking(true)?;
                l
            }
            Err(e) => {
                unsafe { close(epfd) };
                return Err(e);
            }
        };

        if let Err(e) = epoll_add(epfd, dhcp_sock.as_raw_fd(), TOKEN_DHCP_UDP)
            .and_then(|_| epoll_add(epfd, dns_udp_sock.as_raw_fd(), TOKEN_DNS_UDP))
            .and_then(|_| epoll_add(epfd, dns_tcp_listener.as_raw_fd(), TOKEN_DNS_TCP))
        {
            unsafe { close(epfd) };
            return Err(e);
        }

        let now_sec = now_epoch_sec();
        let dhcp = DhcpServer::new(cfg.dhcp);
        let dns = DnsForwarder::new(cfg.dns);
        let _ = dhcp.export_leases_atomic(now_sec);

        Ok(Self {
            epfd,
            dhcp_sock,
            dns_udp_sock,
            dns_tcp_listener,
            tcp_clients: HashMap::with_capacity(16),
            next_tcp_token: TOKEN_TCP_CLIENT_BASE,
            dhcp,
            dns,
            stats_path: cfg.stats_path,
            net_state_path: resolve_path(DEFAULT_NET_STATE_PATH),
            leases_dirty: false,
            last_export_ms: monotonic_ms(),
            last_prune_sec: now_sec,
        })
    }

    pub fn dhcp_local_addr(&self) -> io::Result<SocketAddr> {
        self.dhcp_sock.local_addr()
    }

    pub fn dns_udp_local_addr(&self) -> io::Result<SocketAddr> {
        self.dns_udp_sock.local_addr()
    }

    pub fn dns_tcp_local_addr(&self) -> io::Result<SocketAddr> {
        self.dns_tcp_listener.local_addr()
    }

    /// Run a single `epoll_wait` iteration (timeout in ms).
    pub fn step(&mut self, timeout_ms: i32) -> io::Result<usize> {
        let mut events = [epoll_event::default(); 32];
        let n = loop {
            let rc = unsafe {
                epoll_wait(
                    self.epfd,
                    events.as_mut_ptr(),
                    events.len() as c_int,
                    timeout_ms as c_int,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(EINTR) {
                    return Ok(0);
                }
                return Err(err);
            }
            break rc as usize;
        };

        let now_sec = now_epoch_sec();
        let now_ms = monotonic_ms();

        for ev in &events[..n] {
            match ev.data {
                TOKEN_DHCP_UDP => self.drain_dhcp_udp(now_sec),
                TOKEN_DNS_UDP => self.drain_dns_udp(now_sec),
                TOKEN_DNS_TCP => self.accept_dns_tcp(now_ms),
                tok => self.handle_tcp_client(tok, now_sec, now_ms),
            }
        }

        // Periodic maintenance: expire stale leases, evict idle TCP clients, export stats/leases
        if now_sec >= self.last_prune_sec + 15 {
            self.last_prune_sec = now_sec;
            if self.dhcp.prune_expired(now_sec) > 0 {
                self.leases_dirty = true;
            }
        }
        self.cleanup_idle_tcp_clients(now_ms);
        if self.leases_dirty {
            let _ = self.dhcp.export_leases_atomic(now_sec);
            self.leases_dirty = false;
        }
        if now_ms.saturating_sub(self.last_export_ms) >= 5000 {
            self.last_export_ms = now_ms;
            self.sync_wan_health_from_net_state();
            let _ = self.export_stats_atomic();
        }
        Ok(n)
    }

    /// Sync live per-WAN health from `zwrt-netd`'s `/run/zwrt/net-state.json`
    /// so split-horizon DNS automatically skips downed WANs.
    pub fn sync_wan_health_from_net_state(&mut self) {
        let Ok(text) = fs::read_to_string(&self.net_state_path) else {
            return;
        };
        for (wan_name, healthy) in parse_net_state_wan_health(&text) {
            self.dns.set_wan_health(&wan_name, healthy);
        }
    }

    pub fn run_until(&mut self, stop: &Arc<AtomicBool>) -> io::Result<()> {
        while !stop.load(Ordering::SeqCst) {
            self.step(100)?;
        }
        let _ = self.dhcp.export_leases_atomic(now_epoch_sec());
        let _ = self.export_stats_atomic();
        Ok(())
    }

    pub fn export_stats_atomic(&self) -> io::Result<()> {
        write_atomic(&self.stats_path, &self.dns.stats_to_json())
    }

    fn drain_dhcp_udp(&mut self, now_sec: u64) {
        let mut buf = [0u8; 1500];
        loop {
            match self.dhcp_sock.recv_from(&mut buf) {
                Ok((n, peer)) => {
                    if let Some(reply) = self.dhcp.handle_packet(&buf[..n], now_sec) {
                        self.leases_dirty = true;
                        let dst = dhcp_reply_dest(peer, &reply);
                        if self.dhcp_sock.send_to(&reply.packet, dst).is_err()
                            && !peer.ip().is_loopback()
                        {
                            let _ = send_raw_dhcp_fallback(
                                &self.dhcp.cfg.interface,
                                self.dhcp.cfg.server_mac,
                                self.dhcp.cfg.server_ip,
                                &reply,
                            );
                        }
                    } else {
                        // RELEASE/DECLINE can also mutate the lease table
                        self.leases_dirty = true;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
    }

    fn drain_dns_udp(&mut self, now_sec: u64) {
        let mut buf = [0u8; 2048];
        loop {
            match self.dns_udp_sock.recv_from(&mut buf) {
                Ok((n, peer)) => {
                    let resp = self
                        .dns
                        .handle_query(&buf[..n], Some(&self.dhcp), false, now_sec);
                    let _ = self.dns_udp_sock.send_to(&resp, peer);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
    }

    fn accept_dns_tcp(&mut self, now_ms: u64) {
        loop {
            match self.dns_tcp_listener.accept() {
                Ok((stream, _)) => {
                    if self.tcp_clients.len() >= MAX_TCP_CLIENTS {
                        drop(stream);
                        continue;
                    }
                    if stream.set_nonblocking(true).is_err() {
                        drop(stream);
                        continue;
                    }
                    let tok = self.next_tcp_token;
                    self.next_tcp_token = self.next_tcp_token.wrapping_add(1).max(TOKEN_TCP_CLIENT_BASE);
                    if epoll_add(self.epfd, stream.as_raw_fd(), tok).is_ok() {
                        self.tcp_clients.insert(
                            tok,
                            TcpClientConn {
                                stream,
                                buf: Vec::with_capacity(512),
                                last_active_ms: now_ms,
                            },
                        );
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
    }

    fn handle_tcp_client(&mut self, tok: u64, now_sec: u64, now_ms: u64) {
        let mut remove = false;
        let mut queries_to_answer: Vec<Vec<u8>> = Vec::new();

        if let Some(client) = self.tcp_clients.get_mut(&tok) {
            let mut tmp = [0u8; 1024];
            loop {
                match client.stream.read(&mut tmp) {
                    Ok(0) => {
                        remove = true;
                        break;
                    }
                    Ok(n) => {
                        client.last_active_ms = now_ms;
                        if client.buf.len() + n > MAX_DNS_TCP_MSG + 2 {
                            remove = true;
                            break;
                        }
                        client.buf.extend_from_slice(&tmp[..n]);
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => {
                        remove = true;
                        break;
                    }
                }
            }

            while client.buf.len() >= 2 {
                let msg_len = u16::from_be_bytes([client.buf[0], client.buf[1]]) as usize;
                if msg_len == 0 || msg_len > MAX_DNS_TCP_MSG {
                    remove = true;
                    break;
                }
                if client.buf.len() < 2 + msg_len {
                    break;
                }
                let q = client.buf[2..2 + msg_len].to_vec();
                client.buf.drain(..2 + msg_len);
                queries_to_answer.push(q);
            }
        }

        if !queries_to_answer.is_empty() {
            let mut responses = Vec::with_capacity(queries_to_answer.len());
            for q in queries_to_answer {
                responses.push(self.dns.handle_query(&q, Some(&self.dhcp), true, now_sec));
            }
            if let Some(client) = self.tcp_clients.get_mut(&tok) {
                for resp in responses {
                    let len_be = (resp.len() as u16).to_be_bytes();
                    if client.stream.write_all(&len_be).is_err()
                        || client.stream.write_all(&resp).is_err()
                    {
                        remove = true;
                        break;
                    }
                }
            }
        }

        if remove {
            self.drop_tcp_client(tok);
        }
    }

    fn cleanup_idle_tcp_clients(&mut self, now_ms: u64) {
        let stale: Vec<u64> = self
            .tcp_clients
            .iter()
            .filter(|(_, c)| now_ms.saturating_sub(c.last_active_ms) > TCP_CLIENT_IDLE_MS)
            .map(|(&k, _)| k)
            .collect();
        for tok in stale {
            self.drop_tcp_client(tok);
        }
    }

    fn drop_tcp_client(&mut self, tok: u64) {
        if let Some(c) = self.tcp_clients.remove(&tok) {
            let _ = unsafe { epoll_ctl(self.epfd, EPOLL_CTL_DEL, c.stream.as_raw_fd(), std::ptr::null_mut()) };
        }
    }
}

impl Drop for EpollDnsDhcpServer {
    fn drop(&mut self) {
        self.tcp_clients.clear();
        if self.epfd >= 0 {
            unsafe { close(self.epfd) };
        }
    }
}

fn epoll_add(epfd: c_int, fd: c_int, token: u64) -> io::Result<()> {
    let mut ev = epoll_event {
        events: EPOLLIN,
        pad: 0,
        data: token,
    };
    let rc = unsafe { epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &mut ev) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn write_atomic(path: &Path, content: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = PathBuf::from(format!(
        "{}.tmp.{}",
        path.to_string_lossy(),
        std::process::id()
    ));
    {
        let mut f = File::create(&tmp)?;
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

// ============================================================================
// Zero-Dep Config Loader (/etc/zwrt/config.toml + /etc/config/dhcp fallback)
// ============================================================================

pub fn load_config(custom_path: Option<&str>) -> CombinedConfig {
    let path = match custom_path {
        Some(p) => PathBuf::from(p),
        None => resolve_path(DEFAULT_CONFIG_PATH),
    };
    if let Ok(text) = fs::read_to_string(&path) {
        return parse_toml_config(&text);
    }
    if let Some(pkg) = UciPackage::load("dhcp") {
        return from_uci_dhcp(&pkg);
    }
    CombinedConfig::default()
}

pub fn parse_toml_config(text: &str) -> CombinedConfig {
    let mut sections: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut array_tables: BTreeMap<String, Vec<BTreeMap<String, String>>> = BTreeMap::new();
    let mut cur_sec = String::new();
    let mut cur_arr: Option<String> = None;

    for raw_line in text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("[[") && line.ends_with("]]") && line.len() > 4 {
            let name = line[2..line.len() - 2].trim().to_string();
            array_tables
                .entry(name.clone())
                .or_default()
                .push(BTreeMap::new());
            cur_arr = Some(name);
            cur_sec.clear();
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') && line.len() > 2 {
            cur_sec = line[1..line.len() - 1].trim().to_string();
            cur_arr = None;
            sections.entry(cur_sec.clone()).or_default();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if let Some(ref arr_name) = cur_arr {
                if let Some(last) = array_tables.get_mut(arr_name).and_then(|vec| vec.last_mut()) {
                    last.insert(key, val);
                }
            } else {
                sections.entry(cur_sec.clone()).or_default().insert(key, val);
            }
        }
    }

    let mut cfg = CombinedConfig::default();

    if let Some(lan) = sections.get("lan") {
        if let Some(br) = lan.get("bridge").or_else(|| lan.get("device")) {
            let name = unquote(br);
            if !name.is_empty() {
                cfg.dhcp.interface = name.clone();
                cfg.bind_device = Some(name);
            }
        }
        if let Some(en) = lan.get("dhcp_enabled").and_then(|v| parse_bool(v)) {
            cfg.dhcp.enabled = en;
        }

        // Parse LAN IPv4 + subnet mask from `cidr`, `ipaddr`/`ipv4`, and `netmask`
        let mut mask_override = lan
            .get("netmask")
            .and_then(|v| unquote(v).parse::<Ipv4Addr>().ok());
        if let Some(cidr_s) = lan.get("cidr") {
            let cleaned = unquote(cidr_s);
            if let Some((ip_part, pfx_part)) = cleaned.split_once('/') {
                if let Ok(ip) = ip_part.trim().parse::<Ipv4Addr>() {
                    cfg.dhcp.server_ip = ip;
                    cfg.dhcp.router = ip;
                    cfg.dhcp.dns_servers = vec![ip];
                    cfg.dns.router_ipv4 = ip;
                }
                if let Ok(pfx) = pfx_part.trim().parse::<u8>() {
                    if pfx <= 32 {
                        mask_override = Some(prefix_to_netmask(pfx));
                    }
                }
            } else if let Ok(ip) = cleaned.parse::<Ipv4Addr>() {
                cfg.dhcp.server_ip = ip;
                cfg.dhcp.router = ip;
                cfg.dhcp.dns_servers = vec![ip];
                cfg.dns.router_ipv4 = ip;
            }
        } else if let Some(ip_s) = lan.get("ipv4").or_else(|| lan.get("ipaddr")) {
            let cleaned = unquote(ip_s);
            if let Some((ip_part, pfx_part)) = cleaned.split_once('/') {
                if let Ok(ip) = ip_part.trim().parse::<Ipv4Addr>() {
                    cfg.dhcp.server_ip = ip;
                    cfg.dhcp.router = ip;
                    cfg.dhcp.dns_servers = vec![ip];
                    cfg.dns.router_ipv4 = ip;
                }
                if let Ok(pfx) = pfx_part.trim().parse::<u8>() {
                    if pfx <= 32 {
                        mask_override = Some(prefix_to_netmask(pfx));
                    }
                }
            } else if let Ok(ip) = cleaned.parse::<Ipv4Addr>() {
                cfg.dhcp.server_ip = ip;
                cfg.dhcp.router = ip;
                cfg.dhcp.dns_servers = vec![ip];
                cfg.dns.router_ipv4 = ip;
            }
        }
        if let Some(mask) = mask_override {
            cfg.dhcp.subnet_mask = mask;
        }

        let mask_u = u32::from(cfg.dhcp.subnet_mask);
        let subnet_base = u32::from(cfg.dhcp.server_ip) & mask_u;
        let broadcast_u = subnet_base | !mask_u;
        let max_host = broadcast_u.saturating_sub(1);
        cfg.dhcp.pool_start = Ipv4Addr::from(subnet_base.saturating_add(100).min(max_host));
        cfg.dhcp.pool_end = Ipv4Addr::from(subnet_base.saturating_add(249).min(max_host));

        if let Some(dom) = lan.get("domain").or_else(|| lan.get("local_domain")) {
            let d = unquote(dom);
            if !d.is_empty() {
                cfg.dhcp.domain = d.clone();
                cfg.dns.local_domain = d;
            }
        }
        if let Some(ps_raw) = lan.get("dhcp_start") {
            let ps_u = unquote(ps_raw);
            if let Ok(ip) = ps_u.parse::<Ipv4Addr>() {
                cfg.dhcp.pool_start = ip;
            } else if let Ok(offset) = ps_u.parse::<u32>() {
                let start_u = subnet_base.saturating_add(offset).min(max_host);
                cfg.dhcp.pool_start = Ipv4Addr::from(start_u);
            }
        }
        if let Some(pe) = lan
            .get("dhcp_end")
            .and_then(|v| unquote(v).parse::<Ipv4Addr>().ok())
        {
            cfg.dhcp.pool_end = pe;
        } else if let Some(limit) = lan
            .get("dhcp_limit")
            .and_then(|v| unquote(v).parse::<u32>().ok())
        {
            if limit > 0 {
                let start_u = u32::from(cfg.dhcp.pool_start);
                let end_u = start_u.saturating_add(limit - 1).min(max_host);
                cfg.dhcp.pool_end = Ipv4Addr::from(end_u);
            }
        }
        if let Some(lt) = lan
            .get("lease_time")
            .or_else(|| lan.get("dhcp_leasetime"))
            .and_then(|v| parse_duration_secs(&unquote(v)))
        {
            cfg.dhcp.lease_time_secs = lt.max(60);
        }
        if let Some(cs) = lan
            .get("dns_cache_size")
            .and_then(|v| unquote(v).parse::<usize>().ok())
        {
            cfg.dns.max_cache_entries = cs.clamp(64, 16_384);
        }
    }

    // Seed per-WAN upstream groups from `[wan.*] dns = [...]` (used unless `[dns] upstreams` overrides)
    let mut wan_upstreams = Vec::new();
    for (sec, kv) in &sections {
        if let Some(wname) = sec.strip_prefix("wan.") {
            let enabled = kv
                .get("enabled")
                .and_then(|v| parse_bool(v))
                .unwrap_or(true);
            if !enabled {
                continue;
            }
            if let Some(dns_raw) = kv.get("dns") {
                let servers: Vec<SocketAddr> = parse_array(dns_raw)
                    .into_iter()
                    .filter_map(|s| parse_dns_addr(&s))
                    .collect();
                if !servers.is_empty() {
                    wan_upstreams.push(UpstreamGroup {
                        wan_name: wname.to_string(),
                        domain_suffixes: Vec::new(),
                        servers,
                        healthy: true,
                        is_fakeip_upstream: false,
                    });
                }
            }
        }
    }
    if !wan_upstreams.is_empty() {
        cfg.dns.upstreams = wan_upstreams;
    }

    if let Some(dns) = sections.get("dns") {
        if let Some(max_e) = dns.get("max_cache_entries").and_then(|v| v.parse::<usize>().ok()) {
            cfg.dns.max_cache_entries = max_e.clamp(64, 16_384);
        }
        if let Some(max_b) = dns.get("max_cache_bytes").and_then(|v| v.parse::<usize>().ok()) {
            cfg.dns.max_cache_bytes = max_b.clamp(16_384, 4 * 1024 * 1024);
        }
        if let Some(mode) = dns.get("block_mode") {
            if unquote(mode).eq_ignore_ascii_case("nxdomain") {
                cfg.dns.block_mode = BlockMode::NxDomain;
            }
        }
        if let Some(list) = dns.get("blocklist") {
            for d in parse_array(list) {
                cfg.dns.blocklist.insert(d.to_ascii_lowercase());
            }
        }
        if let Some(list) = dns.get("fakeip_bypass") {
            cfg.dns.fakeip_bypass_domains = parse_array(list);
        }
        if let Some(ups) = dns.get("upstreams") {
            let addrs: Vec<SocketAddr> = parse_array(ups)
                .into_iter()
                .filter_map(|s| parse_dns_addr(&s))
                .collect();
            if !addrs.is_empty() {
                cfg.dns.upstreams = vec![UpstreamGroup {
                    wan_name: "wan0".to_string(),
                    domain_suffixes: Vec::new(),
                    servers: addrs,
                    healthy: true,
                    is_fakeip_upstream: false,
                }];
            }
        }
    }

    // Static DHCP reservations: `[[lan.static_leases]]` (zwrt-txcfg) + `[dhcp.static.*]`
    if let Some(entries) = array_tables.get("lan.static_leases") {
        for kv in entries {
            let mac = kv.get("mac").and_then(|v| parse_mac(&unquote(v)));
            let ip = kv.get("ip").and_then(|v| unquote(v).parse::<Ipv4Addr>().ok());
            let host = kv
                .get("hostname")
                .or_else(|| kv.get("name"))
                .map(|v| unquote(v))
                .filter(|s| !s.is_empty());
            if let (Some(m), Some(addr)) = (mac, ip) {
                cfg.dhcp.static_reservations.push(StaticReservation {
                    mac: m,
                    ip: addr,
                    hostname: host,
                });
            }
        }
    }
    for (sec, kv) in &sections {
        if sec.starts_with("dhcp.static.") {
            let mac = kv.get("mac").and_then(|v| parse_mac(&unquote(v)));
            let ip = kv.get("ip").and_then(|v| unquote(v).parse::<Ipv4Addr>().ok());
            let host = kv
                .get("hostname")
                .or_else(|| kv.get("name"))
                .map(|v| unquote(v))
                .filter(|s| !s.is_empty());
            if let (Some(m), Some(addr)) = (mac, ip) {
                cfg.dhcp.static_reservations.push(StaticReservation {
                    mac: m,
                    ip: addr,
                    hostname: host,
                });
            }
        }
    }

    cfg
}

pub fn from_uci_dhcp(pkg: &UciPackage) -> CombinedConfig {
    let mut cfg = CombinedConfig::default();
    if let Some(dm) = pkg.first_by_type("dnsmasq") {
        if let Some(dom) = dm.get("domain") {
            cfg.dhcp.domain = dom.to_string();
            cfg.dns.local_domain = dom.to_string();
        }
        if let Some(cs) = dm.get("cachesize").and_then(|v| v.parse::<usize>().ok()) {
            cfg.dns.max_cache_entries = cs.clamp(64, 16_384);
        }
        let servers: Vec<SocketAddr> = dm
            .get_list("server")
            .iter()
            .filter_map(|s| parse_dns_addr(s))
            .collect();
        if !servers.is_empty() {
            cfg.dns.upstreams = vec![UpstreamGroup {
                wan_name: "wan0".to_string(),
                domain_suffixes: Vec::new(),
                servers,
                healthy: true,
                is_fakeip_upstream: false,
            }];
        }
    }
    for host in pkg.sections_by_type("host") {
        if let (Some(mac), Some(ip)) = (
            host.get("mac").and_then(parse_mac),
            host.get("ip").and_then(|s| s.parse::<Ipv4Addr>().ok()),
        ) {
            cfg.dhcp.static_reservations.push(StaticReservation {
                mac,
                ip,
                hostname: host.get("name").map(|s| s.to_string()),
            });
        }
    }
    cfg.dhcp.leases_path = resolve_path(DEFAULT_LEASES_PATH);
    cfg
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    for (i, &b) in line.as_bytes().iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single && !in_double => return &line[..i],
            _ => {}
        }
    }
    line
}

fn parse_bool(s: &str) -> Option<bool> {
    match unquote(s).to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn prefix_to_netmask(pfx: u8) -> Ipv4Addr {
    if pfx == 0 {
        Ipv4Addr::UNSPECIFIED
    } else if pfx >= 32 {
        Ipv4Addr::BROADCAST
    } else {
        Ipv4Addr::from(!0u32 << (32 - pfx))
    }
}

/// Parse DHCP lease duration strings such as `"12h"`, `"30m"`, `"3600s"`, `"1d"`, `"infinite"`, or plain seconds.
pub fn parse_duration_secs(s: &str) -> Option<u32> {
    let t = s.trim().to_ascii_lowercase();
    if t.is_empty() {
        return None;
    }
    if t == "infinite" || t == "inf" {
        return Some(86_400);
    }
    if let Some(num) = t.strip_suffix('d') {
        return num.trim().parse::<u32>().ok().map(|v| v.saturating_mul(86_400));
    }
    if let Some(num) = t.strip_suffix('h') {
        return num.trim().parse::<u32>().ok().map(|v| v.saturating_mul(3600));
    }
    if let Some(num) = t.strip_suffix('m') {
        return num.trim().parse::<u32>().ok().map(|v| v.saturating_mul(60));
    }
    if let Some(num) = t.strip_suffix('s') {
        return num.trim().parse::<u32>().ok();
    }
    t.parse::<u32>().ok()
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    if (t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\'')) {
        if t.len() >= 2 {
            return t[1..t.len() - 1].to_string();
        }
    }
    t.to_string()
}

fn parse_array(s: &str) -> Vec<String> {
    s.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .split(',')
        .map(unquote)
        .filter(|v| !v.is_empty())
        .collect()
}

pub fn parse_dns_addr(s: &str) -> Option<SocketAddr> {
    let t = s.trim();
    if let Ok(sa) = t.parse::<SocketAddr>() {
        return Some(sa);
    }
    if let Ok(ip) = t.parse::<Ipv4Addr>() {
        return Some(SocketAddr::from((ip, 53)));
    }
    None
}

/// Lightweight zero-dep extractor for `(wan_name, healthy)` pairs from `zwrt-netd`'s `net-state.json`.
pub fn parse_net_state_wan_health(json: &str) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    let Some(wans_pos) = json.find("\"wans\"") else {
        return out;
    };
    let slice = &json[wans_pos..];
    let mut cursor = 0usize;
    while let Some(obj_start) = slice[cursor..].find('{') {
        let abs_start = cursor + obj_start;
        let Some(obj_end) = slice[abs_start..].find('}') else {
            break;
        };
        let obj = &slice[abs_start..abs_start + obj_end + 1];
        if let (Some(name), Some(state)) = (
            extract_json_str(obj, "name"),
            extract_json_str(obj, "state"),
        ) {
            let healthy = state == "up" || state == "degraded";
            out.push((name, healthy));
        }
        cursor = abs_start + obj_end + 1;
    }
    out
}

fn extract_json_str(obj: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":\"");
    let pos = obj.find(&pat)?;
    let rest = &obj[pos + pat.len()..];
    let end = rest.find('"')?;
    Some(rest[..end].to_string())
}
