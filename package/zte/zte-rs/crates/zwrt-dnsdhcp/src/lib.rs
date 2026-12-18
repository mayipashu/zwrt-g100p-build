// SPDX-License-Identifier: GPL-2.0-only
//! `zwrt-dnsdhcp`: Ultra-light Pure-Rust RFC 2131 DHCPv4 Server + Bounded-Cache
//! RFC 1035 Forwarding DNS Server (UDP + TCP, `epoll`-driven, < 1 MiB RSS, replacing `dnsmasq`).

pub mod dhcp;
pub mod dns;
pub mod server;

use crate::dhcp::{
    build_test_client_packet, read_leases_file, StaticReservation, DEFAULT_LEASES_PATH, DHCPACK,
    DHCPDISCOVER, DHCPINFORM, DHCPOFFER, DHCPRELEASE, DHCPREQUEST, OPT_DOMAIN_NAME, OPT_DNS,
    OPT_LEASE_TIME, OPT_MSG_TYPE, OPT_MTU, OPT_ROUTER, OPT_SERVER_ID, OPT_SUBNET_MASK,
    OPT_T1_RENEWAL, OPT_T2_REBINDING,
};
use crate::dns::{
    build_a_response, build_dns_query, inspect_dns_response, parse_dns_query, DnsHeader,
    UpstreamGroup, QTYPE_A, QTYPE_PTR, RCODE_NOERROR,
};
use crate::server::{
    load_config, parse_dns_addr, CombinedConfig, EpollDnsDhcpServer, DEFAULT_STATS_PATH,
};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{monotonic_ns, signal, SIGINT, SIGTERM};
use zte_sys::sysfs::resolve_path;

static DAEMON_STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_sig: std::os::raw::c_int) {
    DAEMON_STOP.store(true, Ordering::SeqCst);
}

const USAGE: &str = "\
Usage: zwrt-dnsdhcp <command> [options]

Commands:
  daemon         Run epoll-driven DHCPv4 + Bounded-Cache UDP/TCP Forwarding DNS server
  leases         Display active DHCPv4 leases from /run/zwrt/leases.json
  cache-stats    Display bounded DNS cache & forwarder statistics
  self-test      Run live loopback UDP DHCPv4 + UDP/TCP DNS & cache verification

Options:
  --config <path>       Config file path (default: /etc/zwrt/config.toml)
  --leases <path>       Leases JSON path (default: /run/zwrt/leases.json)
  --stats <path>        DNS stats JSON path (default: /run/zwrt/dns-stats.json)
  --dhcp-bind <ip:port> Override DHCP UDP bind address (default: 0.0.0.0:67)
  --dns-bind <ip:port>  Override DNS UDP+TCP bind address (default: 0.0.0.0:53)
  --upstream <ip:port>  Override upstream DNS server
  --max-cache <N>       Maximum bounded DNS LRU cache entries (default: 2048)
  --no-bind-dev         Skip SO_BINDTODEVICE (useful for loopback/testing)
  --json                Emit machine-readable JSON output
  -h, --help            Show this help message
";

#[derive(Clone, Debug)]
pub struct SelfTestReport {
    pub passed: bool,
    pub dhcp_dora_ok: bool,
    pub dhcp_options_verified: bool,
    pub dhcp_leases_file_ok: bool,
    pub dns_local_lan_ok: bool,
    pub dns_reverse_ptr_ok: bool,
    pub dns_udp_cache_hit_ok: bool,
    pub dns_tcp_roundtrip_ok: bool,
    pub dns_blocklist_ok: bool,
    pub dns_fakeip_bypass_ok: bool,
    pub upstream_calls: u64,
    pub cache_hits: u64,
    pub assigned_ip: String,
    pub details: Vec<String>,
}

impl SelfTestReport {
    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.kv_bool("passed", self.passed);
        w.kv_bool("dhcp_dora_ok", self.dhcp_dora_ok);
        w.kv_bool("dhcp_options_verified", self.dhcp_options_verified);
        w.kv_bool("dhcp_leases_file_ok", self.dhcp_leases_file_ok);
        w.kv_bool("dns_local_lan_ok", self.dns_local_lan_ok);
        w.kv_bool("dns_reverse_ptr_ok", self.dns_reverse_ptr_ok);
        w.kv_bool("dns_udp_cache_hit_ok", self.dns_udp_cache_hit_ok);
        w.kv_bool("dns_tcp_roundtrip_ok", self.dns_tcp_roundtrip_ok);
        w.kv_bool("dns_blocklist_ok", self.dns_blocklist_ok);
        w.kv_bool("dns_fakeip_bypass_ok", self.dns_fakeip_bypass_ok);
        w.kv_u64("upstream_calls", self.upstream_calls);
        w.kv_u64("cache_hits", self.cache_hits);
        w.kv_str("assigned_ip", &self.assigned_ip);
        w.key_arr("details");
        for d in &self.details {
            w.val_str(d);
        }
        w.end_arr();
        w.end_obj();
        w.into_string()
    }
}

/// Real end-to-end loopback integration self-test exercising UDP DHCPv4 DORA + UDP/TCP DNS + LRU cache.
pub fn run_self_test() -> io::Result<SelfTestReport> {
    let tmp_dir = std::env::temp_dir().join(format!(
        "zwrt_dnsdhcp_selftest_{}_{}",
        std::process::id(),
        monotonic_ns()
    ));
    fs::create_dir_all(&tmp_dir)?;
    let leases_path = tmp_dir.join("leases.json");
    let stats_path = tmp_dir.join("dns-stats.json");

    // 1. Spawn mock REAL WAN upstream (UDP + TCP on ephemeral localhost ports)
    let up_real_udp = UdpSocket::bind("127.0.0.1:0")?;
    let up_real_addr = up_real_udp.local_addr()?;
    up_real_udp.set_read_timeout(Some(Duration::from_millis(50)))?;

    let up_real_tcp = TcpListener::bind("127.0.0.1:0")?;
    let up_real_tcp_addr = up_real_tcp.local_addr()?;
    up_real_tcp.set_nonblocking(true)?;

    // Mock Fake-IP upstream that returns 198.18.0.42
    let up_fake_udp = UdpSocket::bind("127.0.0.1:0")?;
    let up_fake_addr = up_fake_udp.local_addr()?;
    up_fake_udp.set_read_timeout(Some(Duration::from_millis(50)))?;

    let stop = Arc::new(AtomicBool::new(false));
    let real_hits = Arc::new(AtomicU64::new(0));

    let stop_u1 = Arc::clone(&stop);
    let hits_u1 = Arc::clone(&real_hits);
    let up_udp_thread = thread::spawn(move || {
        let mut buf = [0u8; 1024];
        while !stop_u1.load(Ordering::SeqCst) {
            if let Ok((n, peer)) = up_real_udp.recv_from(&mut buf) {
                if let Some((_, q)) = parse_dns_query(&buf[..n]) {
                    hits_u1.fetch_add(1, Ordering::SeqCst);
                    let ip = if q.name == "bank.direct.test" {
                        Ipv4Addr::new(93, 184, 216, 34)
                    } else {
                        Ipv4Addr::new(1, 2, 3, 4)
                    };
                    let resp = build_a_response(&buf[..n], &q, ip, 120, false);
                    let _ = up_real_udp.send_to(&resp, peer);
                }
            }
        }
    });

    let stop_u2 = Arc::clone(&stop);
    let up_fake_thread = thread::spawn(move || {
        let mut buf = [0u8; 1024];
        while !stop_u2.load(Ordering::SeqCst) {
            if let Ok((n, peer)) = up_fake_udp.recv_from(&mut buf) {
                if let Some((_, q)) = parse_dns_query(&buf[..n]) {
                    let resp =
                        build_a_response(&buf[..n], &q, Ipv4Addr::new(198, 18, 0, 42), 60, false);
                    let _ = up_fake_udp.send_to(&resp, peer);
                }
            }
        }
    });

    let stop_tcp = Arc::clone(&stop);
    let up_tcp_thread = thread::spawn(move || {
        while !stop_tcp.load(Ordering::SeqCst) {
            match up_real_tcp.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                    let mut lb = [0u8; 2];
                    if stream.read_exact(&mut lb).is_ok() {
                        let len = u16::from_be_bytes(lb) as usize;
                        let mut qbuf = vec![0u8; len];
                        if stream.read_exact(&mut qbuf).is_ok() {
                            if let Some((_, q)) = parse_dns_query(&qbuf) {
                                let resp = build_a_response(
                                    &qbuf,
                                    &q,
                                    Ipv4Addr::new(5, 6, 7, 8),
                                    90,
                                    false,
                                );
                                let _ = stream.write_all(&(resp.len() as u16).to_be_bytes());
                                let _ = stream.write_all(&resp);
                            }
                        }
                    }
                }
                Err(_) => thread::sleep(Duration::from_millis(5)),
            }
        }
    });

    // 2. Start real epoll-driven EpollDnsDhcpServer on ephemeral localhost ports
    let mut cfg = CombinedConfig::default();
    cfg.dhcp_bind = SocketAddr::from(([127, 0, 0, 1], 0));
    cfg.dns_udp_bind = SocketAddr::from(([127, 0, 0, 1], 0));
    cfg.dns_tcp_bind = SocketAddr::from(([127, 0, 0, 1], 0));
    cfg.bind_device = None;
    cfg.stats_path = stats_path.clone();
    cfg.dhcp.leases_path = leases_path.clone();
    cfg.dhcp.static_reservations.push(StaticReservation {
        mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        ip: Ipv4Addr::new(192, 168, 1, 50),
        hostname: Some("nas".to_string()),
    });
    cfg.dns.blocklist.insert("ads.tracker.test".to_string());
    cfg.dns.fakeip_bypass_domains = vec!["direct.test".to_string()];
    cfg.dns.max_cache_entries = 128;
    cfg.dns.upstreams = vec![
        UpstreamGroup {
            wan_name: "fakeip".to_string(),
            domain_suffixes: vec!["proxy.test".to_string()],
            servers: vec![up_fake_addr],
            healthy: true,
            is_fakeip_upstream: true,
        },
        UpstreamGroup {
            wan_name: "wan0".to_string(),
            domain_suffixes: vec!["tcp.test".to_string()],
            servers: vec![up_real_tcp_addr],
            healthy: true,
            is_fakeip_upstream: false,
        },
        UpstreamGroup {
            wan_name: "wan0".to_string(),
            domain_suffixes: Vec::new(),
            servers: vec![up_real_addr],
            healthy: true,
            is_fakeip_upstream: false,
        },
    ];

    let mut srv = EpollDnsDhcpServer::bind(cfg)?;
    let dhcp_addr = srv.dhcp_local_addr()?;
    let dns_udp_addr = srv.dns_udp_local_addr()?;
    let dns_tcp_addr = srv.dns_tcp_local_addr()?;

    let srv_stop = Arc::clone(&stop);
    let srv_thread = thread::spawn(move || {
        let _ = srv.run_until(&srv_stop);
        (srv.dns.cache.hits, srv.dhcp.counters.acks)
    });

    let mut details = Vec::new();

    // 3. Test A: Real UDP DHCPv4 DISCOVER -> OFFER -> REQUEST -> ACK -> INFORM
    let client_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x99];
    let dhcp_cli = UdpSocket::bind("127.0.0.1:0")?;
    dhcp_cli.set_read_timeout(Some(Duration::from_secs(2)))?;

    let disc = build_test_client_packet(
        DHCPDISCOVER,
        0x5a57_0001,
        client_mac,
        Ipv4Addr::UNSPECIFIED,
        None,
        None,
        Some("laptop"),
    );
    dhcp_cli.send_to(&disc, dhcp_addr)?;
    let mut rx = [0u8; 1500];
    let (n_off, _) = dhcp_cli.recv_from(&mut rx)?;
    let offered_ip = Ipv4Addr::new(rx[16], rx[17], rx[18], rx[19]);
    let offer_opts = parse_dhcp_options(&rx[..n_off]);
    let offer_is_valid = offer_opts.get(&OPT_MSG_TYPE).map(|v| v.as_slice()) == Some(&[DHCPOFFER]);

    let req = build_test_client_packet(
        DHCPREQUEST,
        0x5a57_0001,
        client_mac,
        Ipv4Addr::UNSPECIFIED,
        Some(offered_ip),
        Some(Ipv4Addr::new(192, 168, 1, 1)),
        Some("laptop"),
    );
    dhcp_cli.send_to(&req, dhcp_addr)?;
    let (n_ack, _) = dhcp_cli.recv_from(&mut rx)?;
    let ack_ip = Ipv4Addr::new(rx[16], rx[17], rx[18], rx[19]);
    let ack_opts = parse_dhcp_options(&rx[..n_ack]);
    let dhcp_dora_ok = offer_is_valid
        && ack_ip == offered_ip
        && ack_opts.get(&OPT_MSG_TYPE).map(|v| v.as_slice()) == Some(&[DHCPACK]);
    let dhcp_options_verified = ack_opts.contains_key(&OPT_SUBNET_MASK)
        && ack_opts.contains_key(&OPT_ROUTER)
        && ack_opts.contains_key(&OPT_DNS)
        && ack_opts.contains_key(&OPT_DOMAIN_NAME)
        && ack_opts.contains_key(&OPT_MTU)
        && ack_opts.contains_key(&OPT_LEASE_TIME)
        && ack_opts.contains_key(&OPT_SERVER_ID)
        && ack_opts.contains_key(&OPT_T1_RENEWAL)
        && ack_opts.contains_key(&OPT_T2_REBINDING);

    // Also test DHCPINFORM
    let inform = build_test_client_packet(
        DHCPINFORM,
        0x5a57_0002,
        client_mac,
        ack_ip,
        None,
        None,
        None,
    );
    dhcp_cli.send_to(&inform, dhcp_addr)?;
    let (n_inf, _) = dhcp_cli.recv_from(&mut rx)?;
    let inf_opts = parse_dhcp_options(&rx[..n_inf]);
    if inf_opts.get(&OPT_MSG_TYPE).map(|v| v.as_slice()) != Some(&[DHCPACK]) {
        details.push("DHCPINFORM did not return ACK".to_string());
    }

    // Verify atomic leases.json contains both static `nas` and dynamic `laptop`
    let leases_text = fs::read_to_string(&leases_path).unwrap_or_default();
    let dhcp_leases_file_ok = leases_text.contains("\"hostname\":\"laptop\"")
        && leases_text.contains("\"hostname\":\"nas\"")
        && leases_text.contains(&ack_ip.to_string());

    // 4. Test B: Real UDP DNS local `.lan` DHCP lease resolution & reverse PTR
    let dns_cli = UdpSocket::bind("127.0.0.1:0")?;
    dns_cli.set_read_timeout(Some(Duration::from_secs(2)))?;

    let q_local = build_dns_query(0x1001, "laptop.lan", QTYPE_A);
    let r_local = udp_dns_exchange(&dns_cli, dns_udp_addr, &q_local)?;
    let m_local = inspect_dns_response(&r_local);
    let dns_local_lan_ok = m_local
        .as_ref()
        .is_some_and(|m| m.rcode == RCODE_NOERROR && m.answer_ips_v4 == vec![ack_ip]);

    let oct = ack_ip.octets();
    let ptr_name = format!("{}.{}.{}.{}.in-addr.arpa", oct[3], oct[2], oct[1], oct[0]);
    let q_ptr = build_dns_query(0x1002, &ptr_name, QTYPE_PTR);
    let r_ptr = udp_dns_exchange(&dns_cli, dns_udp_addr, &q_ptr)?;
    let dns_reverse_ptr_ok = DnsHeader::parse(&r_ptr)
        .is_some_and(|h| h.rcode() == RCODE_NOERROR && h.ancount == 1);

    // 5. Test C: Real UDP DNS upstream forwarding + bounded LRU cache hit
    let q_up1 = build_dns_query(0x2001, "example.org", QTYPE_A);
    let r_up1 = udp_dns_exchange(&dns_cli, dns_udp_addr, &q_up1)?;
    let q_up2 = build_dns_query(0x2002, "example.org", QTYPE_A);
    let r_up2 = udp_dns_exchange(&dns_cli, dns_udp_addr, &q_up2)?;
    let m_up1 = inspect_dns_response(&r_up1);
    let m_up2 = inspect_dns_response(&r_up2);
    let h_up2 = DnsHeader::parse(&r_up2);
    let hits_after_two = real_hits.load(Ordering::SeqCst);
    let dns_udp_cache_hit_ok = m_up1
        .as_ref()
        .is_some_and(|m| m.answer_ips_v4 == vec![Ipv4Addr::new(1, 2, 3, 4)])
        && m_up2
            .as_ref()
            .is_some_and(|m| m.answer_ips_v4 == vec![Ipv4Addr::new(1, 2, 3, 4)])
        && h_up2.is_some_and(|h| h.id == 0x2002)
        && hits_after_two == 1;

    // 6. Test D: Real TCP DNS length-prefixed query round-trip
    let q_tcp = build_dns_query(0x3001, "service.tcp.test", QTYPE_A);
    let r_tcp = tcp_dns_exchange(dns_tcp_addr, &q_tcp)?;
    let dns_tcp_roundtrip_ok = inspect_dns_response(&r_tcp)
        .is_some_and(|m| m.rcode == RCODE_NOERROR && m.answer_ips_v4 == vec![Ipv4Addr::new(5, 6, 7, 8)]);

    // 7. Test E: Domain blocklist (`ads.tracker.test` -> 0.0.0.0)
    let q_blk = build_dns_query(0x4001, "sub.ads.tracker.test", QTYPE_A);
    let r_blk = udp_dns_exchange(&dns_cli, dns_udp_addr, &q_blk)?;
    let dns_blocklist_ok = inspect_dns_response(&r_blk)
        .is_some_and(|m| m.answer_ips_v4 == vec![Ipv4Addr::UNSPECIFIED]);

    // 8. Test F: Fake-IP bypass (`bank.direct.test` hits real WAN 93.184.216.34, never 198.18.x.x)
    let q_byp = build_dns_query(0x5001, "bank.direct.test", QTYPE_A);
    let r_byp = udp_dns_exchange(&dns_cli, dns_udp_addr, &q_byp)?;
    let dns_fakeip_bypass_ok = inspect_dns_response(&r_byp).is_some_and(|m| {
        !m.has_fake_ip && m.answer_ips_v4 == vec![Ipv4Addr::new(93, 184, 216, 34)]
    });

    // Release DHCP lease cleanly before stopping
    let rel = build_test_client_packet(
        DHCPRELEASE,
        0x5a57_0003,
        client_mac,
        ack_ip,
        None,
        Some(Ipv4Addr::new(192, 168, 1, 1)),
        None,
    );
    let _ = dhcp_cli.send_to(&rel, dhcp_addr);
    thread::sleep(Duration::from_millis(20));

    stop.store(true, Ordering::SeqCst);
    let (cache_hits, _acks) = srv_thread.join().unwrap_or((0, 0));
    let _ = up_udp_thread.join();
    let _ = up_fake_thread.join();
    let _ = up_tcp_thread.join();
    let _ = fs::remove_dir_all(&tmp_dir);

    let passed = dhcp_dora_ok
        && dhcp_options_verified
        && dhcp_leases_file_ok
        && dns_local_lan_ok
        && dns_reverse_ptr_ok
        && dns_udp_cache_hit_ok
        && dns_tcp_roundtrip_ok
        && dns_blocklist_ok
        && dns_fakeip_bypass_ok;

    details.push(format!(
        "DHCP DORA assigned {} (opts={}, leases.json={})",
        ack_ip, dhcp_options_verified, dhcp_leases_file_ok
    ));
    details.push(format!(
        "DNS local={} ptr={} udp_cache={} (upstream_calls={}, cache_hits={}) tcp={} block={} bypass={}",
        dns_local_lan_ok,
        dns_reverse_ptr_ok,
        dns_udp_cache_hit_ok,
        real_hits.load(Ordering::SeqCst),
        cache_hits,
        dns_tcp_roundtrip_ok,
        dns_blocklist_ok,
        dns_fakeip_bypass_ok
    ));

    Ok(SelfTestReport {
        passed,
        dhcp_dora_ok,
        dhcp_options_verified,
        dhcp_leases_file_ok,
        dns_local_lan_ok,
        dns_reverse_ptr_ok,
        dns_udp_cache_hit_ok,
        dns_tcp_roundtrip_ok,
        dns_blocklist_ok,
        dns_fakeip_bypass_ok,
        upstream_calls: real_hits.load(Ordering::SeqCst),
        cache_hits,
        assigned_ip: ack_ip.to_string(),
        details,
    })
}

fn udp_dns_exchange(sock: &UdpSocket, addr: SocketAddr, query: &[u8]) -> io::Result<Vec<u8>> {
    sock.send_to(query, addr)?;
    let mut buf = vec![0u8; 2048];
    let (n, _) = sock.recv_from(&mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

fn tcp_dns_exchange(addr: SocketAddr, query: &[u8]) -> io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.write_all(&(query.len() as u16).to_be_bytes())?;
    stream.write_all(query)?;
    let mut lb = [0u8; 2];
    stream.read_exact(&mut lb)?;
    let len = u16::from_be_bytes(lb) as usize;
    let mut resp = vec![0u8; len];
    stream.read_exact(&mut resp)?;
    Ok(resp)
}

fn parse_dhcp_options(raw: &[u8]) -> std::collections::HashMap<u8, Vec<u8>> {
    let mut map = std::collections::HashMap::new();
    if raw.len() < 240 {
        return map;
    }
    let mut i = 240usize;
    while i < raw.len() {
        let code = raw[i];
        i += 1;
        if code == 0 {
            continue;
        }
        if code == 255 || i >= raw.len() {
            break;
        }
        let len = raw[i] as usize;
        i += 1;
        if i + len > raw.len() {
            break;
        }
        map.insert(code, raw[i..i + len].to_vec());
        i += len;
    }
    map
}

pub fn run_cli_with_io(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    if args.len() < 2 {
        let _ = out.write_all(USAGE.as_bytes());
        return 0;
    }

    let sub = args[1].as_str();
    if sub == "-h" || sub == "--help" || sub == "help" {
        let _ = out.write_all(USAGE.as_bytes());
        return 0;
    }

    let mut config_path: Option<String> = None;
    let mut leases_path: Option<PathBuf> = None;
    let mut stats_path: Option<PathBuf> = None;
    let mut dhcp_bind_override: Option<SocketAddr> = None;
    let mut dns_bind_override: Option<SocketAddr> = None;
    let mut upstream_override: Option<SocketAddr> = None;
    let mut max_cache_override: Option<usize> = None;
    let mut no_bind_dev = false;
    let mut json_mode = false;

    let mut i = 2usize;
    while i < args.len() {
        match args[i].as_str() {
            "--config" if i + 1 < args.len() => {
                i += 1;
                config_path = Some(args[i].clone());
            }
            "--leases" if i + 1 < args.len() => {
                i += 1;
                leases_path = Some(PathBuf::from(&args[i]));
            }
            "--stats" if i + 1 < args.len() => {
                i += 1;
                stats_path = Some(PathBuf::from(&args[i]));
            }
            "--dhcp-bind" if i + 1 < args.len() => {
                i += 1;
                match args[i].parse::<SocketAddr>() {
                    Ok(sa) => dhcp_bind_override = Some(sa),
                    Err(_) => {
                        let _ = writeln!(err, "zwrt-dnsdhcp: invalid --dhcp-bind '{}'", args[i]);
                        return 2;
                    }
                }
            }
            "--dns-bind" if i + 1 < args.len() => {
                i += 1;
                match args[i].parse::<SocketAddr>() {
                    Ok(sa) => dns_bind_override = Some(sa),
                    Err(_) => {
                        let _ = writeln!(err, "zwrt-dnsdhcp: invalid --dns-bind '{}'", args[i]);
                        return 2;
                    }
                }
            }
            "--upstream" if i + 1 < args.len() => {
                i += 1;
                match parse_dns_addr(&args[i]) {
                    Some(sa) => upstream_override = Some(sa),
                    None => {
                        let _ = writeln!(err, "zwrt-dnsdhcp: invalid --upstream '{}'", args[i]);
                        return 2;
                    }
                }
            }
            "--max-cache" if i + 1 < args.len() => {
                i += 1;
                match args[i].parse::<usize>() {
                    Ok(n) => max_cache_override = Some(n),
                    Err(_) => {
                        let _ = writeln!(err, "zwrt-dnsdhcp: invalid --max-cache '{}'", args[i]);
                        return 2;
                    }
                }
            }
            "--no-bind-dev" => no_bind_dev = true,
            "--json" => json_mode = true,
            "-h" | "--help" => {
                let _ = out.write_all(USAGE.as_bytes());
                return 0;
            }
            other => {
                let _ = writeln!(err, "zwrt-dnsdhcp: unknown option '{other}'");
                return 2;
            }
        }
        i += 1;
    }

    match sub {
        "daemon" => {
            let mut cfg = load_config(config_path.as_deref());
            if let Some(lp) = leases_path {
                cfg.dhcp.leases_path = lp;
            }
            if let Some(sp) = stats_path {
                cfg.stats_path = sp;
            }
            if let Some(sa) = dhcp_bind_override {
                cfg.dhcp_bind = sa;
            }
            if let Some(sa) = dns_bind_override {
                cfg.dns_udp_bind = sa;
                cfg.dns_tcp_bind = sa;
            }
            if let Some(up) = upstream_override {
                cfg.dns.upstreams = vec![UpstreamGroup {
                    wan_name: "wan0".to_string(),
                    domain_suffixes: Vec::new(),
                    servers: vec![up],
                    healthy: true,
                    is_fakeip_upstream: false,
                }];
            }
            if let Some(mc) = max_cache_override {
                cfg.dns.max_cache_entries = mc.clamp(16, 16_384);
            }
            if no_bind_dev {
                cfg.bind_device = None;
            }

            DAEMON_STOP.store(false, Ordering::SeqCst);
            let h = on_signal as *const () as usize;
            unsafe {
                signal(SIGTERM, h);
                signal(SIGINT, h);
            }

            let mut srv = match EpollDnsDhcpServer::bind(cfg) {
                Ok(s) => s,
                Err(e) => {
                    let _ = writeln!(err, "zwrt-dnsdhcp: failed to bind server: {e}");
                    return 1;
                }
            };
            while !DAEMON_STOP.load(Ordering::SeqCst) {
                if let Err(e) = srv.step(200) {
                    let _ = writeln!(err, "zwrt-dnsdhcp: epoll loop error: {e}");
                    return 1;
                }
            }
            let _ = srv.dhcp.export_leases_atomic(crate::dhcp::now_epoch_sec());
            let _ = srv.export_stats_atomic();
            0
        }
        "leases" => {
            let path = leases_path.unwrap_or_else(|| resolve_path(DEFAULT_LEASES_PATH));
            match read_leases_file(&path) {
                Ok(text) => {
                    let _ = writeln!(out, "{text}");
                    0
                }
                Err(_) => {
                    if json_mode {
                        let _ = writeln!(out, "{{\"active_count\":0,\"leases\":[]}}");
                    } else {
                        let _ = writeln!(out, "no active leases file at {}", path.display());
                    }
                    0
                }
            }
        }
        "cache-stats" => {
            let path = stats_path.unwrap_or_else(|| resolve_path(DEFAULT_STATS_PATH));
            match fs::read_to_string(&path) {
                Ok(text) => {
                    let _ = writeln!(out, "{text}");
                    0
                }
                Err(_) => {
                    let empty = crate::dns::DnsForwarder::new(Default::default()).stats_to_json();
                    let _ = writeln!(out, "{empty}");
                    0
                }
            }
        }
        "self-test" => match run_self_test() {
            Ok(report) => {
                if json_mode {
                    let _ = writeln!(out, "{}", report.to_json());
                } else {
                    let _ = writeln!(
                        out,
                        "zwrt-dnsdhcp self-test: {}",
                        if report.passed { "PASS" } else { "FAIL" }
                    );
                    for d in &report.details {
                        let _ = writeln!(out, "  - {d}");
                    }
                }
                if report.passed { 0 } else { 1 }
            }
            Err(e) => {
                let _ = writeln!(err, "zwrt-dnsdhcp self-test error: {e}");
                1
            }
        },
        other => {
            let _ = writeln!(err, "zwrt-dnsdhcp: unknown command '{other}'");
            let _ = err.write_all(USAGE.as_bytes());
            2
        }
    }
}

/// Public applet entrypoint wired into `zwrt-core` / `zte-core`.
pub fn run_cli(args: &[String]) -> i32 {
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    run_cli_with_io(args, &mut stdout, &mut stderr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dhcp::{
        build_raw_dhcp_frame, checksum16, DhcpServer, DhcpServerConfig, StaticReservation,
        DHCPDECLINE, DHCPNAK,
    };
    use crate::dns::{
        decode_dns_name, encode_dns_name, is_fake_ipv4, is_fake_ipv6, BoundedDnsCache, CacheKey,
        DnsForwarder, DnsForwarderConfig, UpstreamGroup, QCLASS_IN,
    };
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn dhcp_static_reservation_dynamic_pool_nak_decline_and_release() {
        let mut cfg = DhcpServerConfig::default();
        cfg.pool_start = Ipv4Addr::new(192, 168, 1, 100);
        cfg.pool_end = Ipv4Addr::new(192, 168, 1, 105);
        let static_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x10];
        cfg.static_reservations.push(StaticReservation {
            mac: static_mac,
            ip: Ipv4Addr::new(192, 168, 1, 10),
            hostname: Some("printer".to_string()),
        });
        let mut srv = DhcpServer::new(cfg);
        let t0 = 1_700_000_000u64;

        // Static client always gets its reserved IP
        let disc_s = build_test_client_packet(
            DHCPDISCOVER,
            1,
            static_mac,
            Ipv4Addr::UNSPECIFIED,
            None,
            None,
            None,
        );
        let off_s = srv.handle_packet(&disc_s, t0).unwrap();
        assert_eq!(off_s.msg_type, DHCPOFFER);
        assert_eq!(off_s.assigned_ip, Ipv4Addr::new(192, 168, 1, 10));

        // Dynamic client gets pool IP and binds it
        let dyn_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x20];
        let disc_d = build_test_client_packet(
            DHCPDISCOVER,
            2,
            dyn_mac,
            Ipv4Addr::UNSPECIFIED,
            None,
            None,
            Some("phone"),
        );
        let off_d = srv.handle_packet(&disc_d, t0).unwrap();
        assert!(off_d.assigned_ip.octets()[3] >= 100 && off_d.assigned_ip.octets()[3] <= 105);

        let req_d = build_test_client_packet(
            DHCPREQUEST,
            2,
            dyn_mac,
            Ipv4Addr::UNSPECIFIED,
            Some(off_d.assigned_ip),
            Some(Ipv4Addr::new(192, 168, 1, 1)),
            Some("phone"),
        );
        let ack_d = srv.handle_packet(&req_d, t0).unwrap();
        assert_eq!(ack_d.msg_type, DHCPACK);
        assert_eq!(srv.resolve_hostname("phone.lan", t0), Some(off_d.assigned_ip));
        assert_eq!(
            srv.reverse_lookup(off_d.assigned_ip, t0).as_deref(),
            Some("phone.lan")
        );

        // Another client trying to steal `dyn_mac`'s IP gets DHCPNAK
        let bad_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x30];
        let steal_req = build_test_client_packet(
            DHCPREQUEST,
            3,
            bad_mac,
            Ipv4Addr::UNSPECIFIED,
            Some(off_d.assigned_ip),
            Some(Ipv4Addr::new(192, 168, 1, 1)),
            None,
        );
        let nak = srv.handle_packet(&steal_req, t0).unwrap();
        assert_eq!(nak.msg_type, DHCPNAK);

        // Out-of-subnet request gets DHCPNAK
        let wrong_net = build_test_client_packet(
            DHCPREQUEST,
            4,
            bad_mac,
            Ipv4Addr::UNSPECIFIED,
            Some(Ipv4Addr::new(10, 0, 0, 50)),
            Some(Ipv4Addr::new(192, 168, 1, 1)),
            None,
        );
        assert_eq!(srv.handle_packet(&wrong_net, t0).unwrap().msg_type, DHCPNAK);

        // DECLINE quarantines the IP
        let dec = build_test_client_packet(
            DHCPDECLINE,
            5,
            dyn_mac,
            Ipv4Addr::UNSPECIFIED,
            Some(off_d.assigned_ip),
            Some(Ipv4Addr::new(192, 168, 1, 1)),
            None,
        );
        assert!(srv.handle_packet(&dec, t0).is_none());
        let off_d2 = srv.handle_packet(&disc_d, t0 + 1).unwrap();
        assert_ne!(off_d2.assigned_ip, off_d.assigned_ip);

        // Raw L2 Ethernet/IPv4/UDP DHCP fallback frame checksum check
        let raw = build_raw_dhcp_frame(
            [0x02, 1, 2, 3, 4, 5],
            dyn_mac,
            Ipv4Addr::new(192, 168, 1, 1),
            off_d2.assigned_ip,
            67,
            68,
            &off_d2.packet,
        );
        assert_eq!(&raw[12..14], &[0x08, 0x00]); // ETH_P_IP
        assert_eq!(checksum16(&raw[14..34]), 0); // Valid IPv4 header checksum
    }

    #[test]
    fn dns_compression_pointers_and_loop_protection() {
        // Packet with two names: offset 0 = "a.example.com", offset 15 = "b." + ptr(2 -> "example.com")
        let mut pkt = Vec::new();
        encode_dns_name("a.example.com", &mut pkt).unwrap();
        let second_off = pkt.len();
        pkt.push(1);
        pkt.push(b'b');
        pkt.extend_from_slice(&[0xc0, 0x02]); // pointer to "example.com"

        let (n1, next1) = decode_dns_name(&pkt, 0).unwrap();
        assert_eq!(n1, "a.example.com");
        assert_eq!(next1, second_off);

        let (n2, next2) = decode_dns_name(&pkt, second_off).unwrap();
        assert_eq!(n2, "b.example.com");
        assert_eq!(next2, pkt.len());

        // Malicious self-pointing compression pointer MUST return None (no infinite loop!)
        let evil = [0xc0u8, 0x00];
        assert!(decode_dns_name(&evil, 0).is_none());
    }

    #[test]
    fn dns_bounded_lru_cache_enforces_strict_entry_and_byte_caps() {
        let mut cache = BoundedDnsCache::new(32, 32 * 256);
        let t0 = 1_700_000_000u64;

        for i in 0..500u32 {
            let name = format!("host-{i}.example.net");
            let q = build_dns_query(i as u16, &name, QTYPE_A);
            let (_, parsed_q) = parse_dns_query(&q).unwrap();
            let resp = build_a_response(&q, &parsed_q, Ipv4Addr::new(10, 0, (i >> 8) as u8, i as u8), 300, false);
            let meta = inspect_dns_response(&resp).unwrap();
            cache.insert(
                CacheKey {
                    name,
                    qtype: QTYPE_A,
                    qclass: QCLASS_IN,
                },
                resp,
                meta.ttl_offsets,
                meta.min_ttl,
                t0,
            );
            assert!(cache.len() <= 32, "cache exceeded strict bound: {}", cache.len());
            assert!(cache.stats().wire_bytes <= 32 * 256);
        }

        assert_eq!(cache.len(), 32);
        assert!(cache.evictions >= 468);

        // Verify TTL countdown & TXID rewrite on cache hit
        let hot_key = CacheKey {
            name: "host-499.example.net".to_string(),
            qtype: QTYPE_A,
            qclass: QCLASS_IN,
        };
        let hit = cache.get(&hot_key, 0xbeef, t0 + 100).unwrap();
        assert_eq!(DnsHeader::parse(&hit).unwrap().id, 0xbeef);
        let meta_after = inspect_dns_response(&hit).unwrap();
        assert_eq!(meta_after.min_ttl, 200); // 300 - 100 elapsed

        // Past expiration -> cache miss & expired eviction
        assert!(cache.get(&hot_key, 0xbeef, t0 + 305).is_none());
        assert_eq!(cache.expired_evictions, 1);
    }

    #[test]
    fn dns_split_horizon_wan_health_and_fakeip_helpers() {
        let mut cfg = DnsForwarderConfig::default();
        cfg.fakeip_bypass_domains = vec!["cn".to_string(), "bank.example".to_string()];
        cfg.upstreams = vec![
            UpstreamGroup {
                wan_name: "wan0".to_string(),
                domain_suffixes: vec!["corp.internal".to_string()],
                servers: vec![SocketAddr::from(([10, 0, 0, 53], 53))],
                healthy: true,
                is_fakeip_upstream: false,
            },
            UpstreamGroup {
                wan_name: "proxy".to_string(),
                domain_suffixes: Vec::new(),
                servers: vec![SocketAddr::from(([127, 0, 0, 53], 1053))],
                healthy: true,
                is_fakeip_upstream: true,
            },
            UpstreamGroup {
                wan_name: "wan1".to_string(),
                domain_suffixes: Vec::new(),
                servers: vec![SocketAddr::from(([119, 29, 29, 29], 53))],
                healthy: true,
                is_fakeip_upstream: false,
            },
        ];
        let mut fwd = DnsForwarder::new(cfg);

        // Split-horizon domain selects wan0 first
        let ups_corp = fwd.select_upstreams("git.corp.internal", false);
        assert_eq!(ups_corp[0], SocketAddr::from(([10, 0, 0, 53], 53)));

        // Fake-IP bypass skips `is_fakeip_upstream=true`
        assert!(fwd.is_fakeip_bypass("pay.bank.example"));
        let ups_bypass = fwd.select_upstreams("pay.bank.example", true);
        assert!(!ups_bypass.contains(&SocketAddr::from(([127, 0, 0, 53], 1053))));
        assert_eq!(ups_bypass[0], SocketAddr::from(([119, 29, 29, 29], 53)));

        // Marking wan0 unhealthy skips wan0 automatically
        fwd.set_wan_health("wan0", false);
        let ups_after = fwd.select_upstreams("git.corp.internal", true);
        assert_eq!(ups_after[0], SocketAddr::from(([119, 29, 29, 29], 53)));

        assert!(is_fake_ipv4(Ipv4Addr::new(198, 18, 0, 1)));
        assert!(is_fake_ipv4(Ipv4Addr::new(198, 19, 255, 254)));
        assert!(!is_fake_ipv4(Ipv4Addr::new(198, 20, 0, 1)));
        assert!(is_fake_ipv6(Ipv6Addr::new(0xfc00, 0x0001, 0, 0, 0, 0, 0, 1)));
        assert!(!is_fake_ipv6(Ipv6Addr::new(0x2001, 0x4860, 0, 0, 0, 0, 0, 1)));
    }

    #[cfg(target_os = "linux")] // Starts the epoll server.
    #[test]
    fn full_loopback_udp_dhcp_and_udp_tcp_dns_integration() {
        let report = run_self_test().expect("loopback self-test should succeed");
        assert!(report.dhcp_dora_ok, "DHCP DORA failed: {:?}", report);
        assert!(report.dhcp_options_verified, "DHCP options missing: {:?}", report);
        assert!(report.dhcp_leases_file_ok, "leases.json missing/incomplete: {:?}", report);
        assert!(report.dns_local_lan_ok, ".lan lease lookup failed: {:?}", report);
        assert!(report.dns_reverse_ptr_ok, "PTR lookup failed: {:?}", report);
        assert!(report.dns_udp_cache_hit_ok, "UDP cache hit failed: {:?}", report);
        assert!(report.dns_tcp_roundtrip_ok, "TCP DNS failed: {:?}", report);
        assert!(report.dns_blocklist_ok, "blocklist failed: {:?}", report);
        assert!(report.dns_fakeip_bypass_ok, "Fake-IP bypass failed: {:?}", report);
        assert!(report.passed);
    }

    #[cfg(target_os = "linux")] // Starts the epoll server.
    #[test]
    fn cli_self_test_leases_and_cache_stats() {
        let mut out = Vec::new();
        let mut err = Vec::new();
        let rc = run_cli_with_io(
            &["zwrt-dnsdhcp".into(), "self-test".into(), "--json".into()],
            &mut out,
            &mut err,
        );
        assert_eq!(rc, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let json = String::from_utf8(out).unwrap();
        assert!(json.contains("\"passed\":true"));
        assert!(json.contains("\"dhcp_dora_ok\":true"));
        assert!(json.contains("\"dns_udp_cache_hit_ok\":true"));

        let mut out2 = Vec::new();
        let mut err2 = Vec::new();
        assert_eq!(
            run_cli_with_io(
                &[
                    "zwrt-dnsdhcp".into(),
                    "cache-stats".into(),
                    "--stats".into(),
                    "/nonexistent/stats.json".into(),
                ],
                &mut out2,
                &mut err2,
            ),
            0
        );
        assert!(String::from_utf8(out2).unwrap().contains("\"max_entries\":2048"));
    }

    #[test]
    fn dns_udp_truncated_tc1_auto_falls_back_to_tcp() {
        // Bind BOTH UDP and TCP on the same localhost port so TC=1 UDP reply retries via TCP!
        let tcp_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = tcp_listener.local_addr().unwrap();
        let udp_sock = UdpSocket::bind(addr).unwrap();
        udp_sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

        let udp_h = thread::spawn(move || {
            let mut buf = [0u8; 512];
            if let Ok((n, peer)) = udp_sock.recv_from(&mut buf) {
                if let Some((_, q)) = parse_dns_query(&buf[..n]) {
                    let mut resp = build_a_response(&buf[..n], &q, Ipv4Addr::new(9, 9, 9, 9), 60, false);
                    // Set TC=1 bit (0x0200) in flags to force TCP retry
                    let f = u16::from_be_bytes([resp[2], resp[3]]) | crate::dns::FLAG_TC;
                    resp[2..4].copy_from_slice(&f.to_be_bytes());
                    let _ = udp_sock.send_to(&resp, peer);
                }
            }
        });

        let tcp_h = thread::spawn(move || {
            if let Ok((mut stream, _)) = tcp_listener.accept() {
                let mut lb = [0u8; 2];
                if stream.read_exact(&mut lb).is_ok() {
                    let len = u16::from_be_bytes(lb) as usize;
                    let mut qbuf = vec![0u8; len];
                    if stream.read_exact(&mut qbuf).is_ok() {
                        if let Some((_, q)) = parse_dns_query(&qbuf) {
                            let resp = build_a_response(&qbuf, &q, Ipv4Addr::new(8, 8, 4, 4), 180, false);
                            let _ = stream.write_all(&(resp.len() as u16).to_be_bytes());
                            let _ = stream.write_all(&resp);
                        }
                    }
                }
            }
        });

        let mut cfg = DnsForwarderConfig::default();
        cfg.upstreams = vec![UpstreamGroup {
            wan_name: "wan0".to_string(),
            domain_suffixes: Vec::new(),
            servers: vec![addr],
            healthy: true,
            is_fakeip_upstream: false,
        }];
        let mut fwd = DnsForwarder::new(cfg);
        let q = build_dns_query(0x7777, "large.records.test", QTYPE_A);
        let resp = fwd.handle_query(&q, None, false, 1_700_000_000);
        let _ = udp_h.join();
        let _ = tcp_h.join();

        let meta = inspect_dns_response(&resp).unwrap();
        assert!(!meta.truncated);
        assert_eq!(meta.answer_ips_v4, vec![Ipv4Addr::new(8, 8, 4, 4)]);
        assert_eq!(fwd.counters.upstream_udp, 1);
        assert_eq!(fwd.counters.upstream_tcp, 1);
    }

    #[test]
    fn net_state_wan_health_parser_and_toml_config() {
        let net_state = r#"{"mode":"failover","wans":[{"name":"wan0","state":"down"},{"name":"wan1","state":"up"}]}"#;
        let parsed = crate::server::parse_net_state_wan_health(net_state);
        assert_eq!(
            parsed,
            vec![("wan0".to_string(), false), ("wan1".to_string(), true)]
        );

        let toml = r#"
[lan]
bridge = "br-lan"
ipv4 = "192.168.50.1/24"
domain = "home"
lease_time = 7200

[dns]
max_cache_entries = 1024
block_mode = "nxdomain"
blocklist = ["ad.doubleclick.net", "metrics.evil.test"]
fakeip_bypass = ["lan", "home", "gov.cn"]
upstreams = ["223.5.5.5:53", "119.29.29.29"]

[dhcp.static.nas]
mac = "02:aa:bb:cc:dd:ee"
ip = "192.168.50.20"
hostname = "nas"
"#;
        let cfg = crate::server::parse_toml_config(toml);
        assert_eq!(cfg.dhcp.server_ip, Ipv4Addr::new(192, 168, 50, 1));
        assert_eq!(cfg.dhcp.domain, "home");
        assert_eq!(cfg.dhcp.lease_time_secs, 7200);
        assert_eq!(cfg.dhcp.static_reservations.len(), 1);
        assert_eq!(cfg.dns.max_cache_entries, 1024);
        assert_eq!(cfg.dns.block_mode, crate::dns::BlockMode::NxDomain);
        assert!(cfg.dns.blocklist.contains("ad.doubleclick.net"));
        assert_eq!(cfg.dns.upstreams[0].servers.len(), 2);
    }

    #[test]
    fn parses_shipped_build_rootfs_and_txcfg_contract_config_toml() {
        let shipped = r#"
[lan]
bridge = "br-lan"
ipaddr = "192.168.2.1"
netmask = "255.255.255.0"
cidr = "192.168.2.1/24"
ipv6_ula = "fd00:2791:3300::/48"
ports = ["lan1", "lan2", "lan3", "lan4", "lan5"]
dhcp_enabled = true
dhcp_start = 100
dhcp_limit = 150
dhcp_leasetime = "12h"
dns_cache_size = 2048
local_domain = "home.lan"

[[lan.static_leases]]
name = "nas"
mac = "02:11:22:33:44:55"
ip = "192.168.2.50"

[[lan.static_leases]]
hostname = "gaming-pc"
mac = "02:11:22:33:44:66"
ip = "192.168.2.60"

[wan.wan0]
enabled = true
device = "pon"
proto = "dhcp"
dns = ["223.5.5.5", "119.29.29.29"]
wanid = 0

[wan.wan1]
enabled = true
device = "lan1"
proto = "dhcp"
dns = ["114.114.114.114"]
wanid = 1
"#;
        let cfg = crate::server::parse_toml_config(shipped);
        assert!(cfg.dhcp.enabled);
        assert_eq!(cfg.dhcp.server_ip, Ipv4Addr::new(192, 168, 2, 1));
        assert_eq!(cfg.dhcp.pool_start, Ipv4Addr::new(192, 168, 2, 100));
        assert_eq!(cfg.dhcp.pool_end, Ipv4Addr::new(192, 168, 2, 249));
        assert_eq!(cfg.dhcp.lease_time_secs, 43_200);
        assert_eq!(cfg.dhcp.domain, "home.lan");
        assert_eq!(cfg.dns.local_domain, "home.lan");
        assert_eq!(cfg.dns.max_cache_entries, 2048);

        // Verify [[lan.static_leases]] parsed both array-table entries
        assert_eq!(cfg.dhcp.static_reservations.len(), 2);
        assert_eq!(cfg.dhcp.static_reservations[0].ip, Ipv4Addr::new(192, 168, 2, 50));
        assert_eq!(cfg.dhcp.static_reservations[0].hostname.as_deref(), Some("nas"));
        assert_eq!(cfg.dhcp.static_reservations[1].ip, Ipv4Addr::new(192, 168, 2, 60));
        assert_eq!(
            cfg.dhcp.static_reservations[1].hostname.as_deref(),
            Some("gaming-pc")
        );

        // Verify [wan.*] dns seeded per-WAN upstreams
        assert_eq!(cfg.dns.upstreams.len(), 2);
        assert_eq!(cfg.dns.upstreams[0].wan_name, "wan0");
        assert_eq!(
            cfg.dns.upstreams[0].servers,
            vec![
                SocketAddr::from(([223, 5, 5, 5], 53)),
                SocketAddr::from(([119, 29, 29, 29], 53))
            ]
        );
        assert_eq!(cfg.dns.upstreams[1].wan_name, "wan1");
        assert_eq!(
            cfg.dns.upstreams[1].servers,
            vec![SocketAddr::from(([114, 114, 114, 114], 53))]
        );

        // Verify duration parser & dhcp_enabled = false disables DHCP replies
        assert_eq!(crate::server::parse_duration_secs("30m"), Some(1800));
        assert_eq!(crate::server::parse_duration_secs("3600s"), Some(3600));
        assert_eq!(crate::server::parse_duration_secs("1d"), Some(86_400));
        assert_eq!(crate::server::parse_duration_secs("7200"), Some(7200));

        let disabled_cfg = crate::server::parse_toml_config("[lan]\ndhcp_enabled = false\n");
        assert!(!disabled_cfg.dhcp.enabled);
        let mut srv = DhcpServer::new(disabled_cfg.dhcp);
        let disc = build_test_client_packet(
            DHCPDISCOVER,
            99,
            [0x02, 1, 2, 3, 4, 5],
            Ipv4Addr::UNSPECIFIED,
            None,
            None,
            None,
        );
        assert!(srv.handle_packet(&disc, 1_700_000_000).is_none());
    }
}
