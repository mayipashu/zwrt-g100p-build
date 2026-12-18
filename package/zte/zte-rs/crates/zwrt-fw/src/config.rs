// SPDX-License-Identifier: GPL-2.0-only
//! Declarative firewall, Multi-WAN, HQoS, Quarantine, and TUN-XDP bypass configuration
//! with zero-dependency TOML parsing, OpenWrt UCI fallback, and strict injection-safe validation.

use std::collections::BTreeSet;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use zte_sys::json::JsonWriter;
use zte_sys::sysfs::resolve_path;
use zte_sys::uci::UciPackage;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/zwrt/config.toml";
pub const DEFAULT_STATE_PATH: &str = "/run/zwrt/fw-state.json";
pub const DEFAULT_QUARANTINE_PATH: &str = "/run/zwrt/fw-quarantine.json";

/// Packet verdict policy for chains and zones.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    Accept,
    Drop,
    Reject,
}

impl Policy {
    pub fn as_nft(self) -> &'static str {
        match self {
            Policy::Accept => "accept",
            Policy::Drop => "drop",
            Policy::Reject => "reject",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "accept" | "allow" => Some(Policy::Accept),
            "drop" => Some(Policy::Drop),
            "reject" => Some(Policy::Reject),
            _ => None,
        }
    }
}

/// NAT cone mode matching ZTE ZX279133 Linux 7.3 patch `982`/`983`/`984`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FullconeMode {
    /// Standard port-restricted masquerade (`fullcone = 0`).
    Off = 0,
    /// Symmetric / randomized port masquerade (`fullcone = 1`, `masquerade random-fully`).
    Symmetric = 1,
    /// Broadcom Fullcone NAT (`fullcone = 2`, `masquerade fullcone`, coexists with NPU UDP HW offload via patch 984).
    BcmFullcone = 2,
}

impl FullconeMode {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(FullconeMode::Off),
            1 => Some(FullconeMode::Symmetric),
            2 => Some(FullconeMode::BcmFullcone),
            _ => None,
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "0" | "off" | "false" | "disabled" | "none" => Some(FullconeMode::Off),
            "1" | "symmetric" | "random" => Some(FullconeMode::Symmetric),
            "2" | "bcm" | "fullcone" | "bcm_fullcone" | "on" | "true" => {
                Some(FullconeMode::BcmFullcone)
            }
            _ => None,
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn as_str(self) -> &'static str {
        match self {
            FullconeMode::Off => "off",
            FullconeMode::Symmetric => "symmetric",
            FullconeMode::BcmFullcone => "bcm-fullcone",
        }
    }
}

/// Transport protocol selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
    TcpUdp,
    Icmp,
    Any,
}

impl Proto {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "tcp" => Some(Proto::Tcp),
            "udp" => Some(Proto::Udp),
            "tcp_udp" | "tcpudp" | "tcp+udp" | "both" => Some(Proto::TcpUdp),
            "icmp" => Some(Proto::Icmp),
            "any" | "all" | "" => Some(Proto::Any),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Proto::Tcp => "tcp",
            Proto::Udp => "udp",
            Proto::TcpUdp => "tcp_udp",
            Proto::Icmp => "icmp",
            Proto::Any => "any",
        }
    }
}

/// Address family selector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Ipv4,
    Ipv6,
    Any,
}

impl Family {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ipv4" | "v4" | "4" | "ip" => Some(Family::Ipv4),
            "ipv6" | "v6" | "6" | "ip6" => Some(Family::Ipv6),
            "any" | "both" | "" => Some(Family::Any),
            _ => None,
        }
    }
}

/// Firewall security zone (`lan`, `wan`, `guest`, `iot`, etc.).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZoneConfig {
    pub name: String,
    pub interfaces: Vec<String>,
    pub input: Policy,
    pub output: Policy,
    pub forward: Policy,
    pub masq: bool,
    pub masq6: bool,
    pub mtu_fix: bool,
    pub fullcone: bool,
    pub anti_spoof: bool,
    pub isolate_clients: bool,
    pub allow_dhcp_dns_input: bool,
}

/// Inter-zone forwarding policy (`src` -> `dest`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForwardingRule {
    pub src: String,
    pub dest: String,
    pub enabled: bool,
}

/// DNAT port-forwarding rule with optional hairpin LAN reflection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortForwardRule {
    pub name: String,
    pub enabled: bool,
    pub src_zone: String,
    pub proto: Proto,
    pub src_dport: String,
    pub dest_ip: String,
    pub dest_port: Option<String>,
    pub reflection: bool,
}

/// Optional DMZ host rule (with safe router management port exclusions).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DmzConfig {
    pub enabled: bool,
    pub src_zone: String,
    pub dest_ip: String,
    pub exclude_tcp_ports: Vec<u16>,
    pub exclude_udp_ports: Vec<u16>,
}

/// High-priority gaming client mapped directly into NPU 8-queue HQoS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GamingClient {
    pub name: String,
    pub mac: Option<String>,
    pub ipv4: Option<String>,
    pub ipv6: Option<String>,
    /// NPU HQoS hardware queue index (`0..=7`; default `1` = interactive game queue).
    pub queue: u8,
    /// Optional DSCP codepoint (e.g. `"ef"`, `"cs4"`, `"af41"`).
    pub dscp: Option<String>,
}

/// Explicit Intent-to-HQoS classification rule targeting NPU 8-queue `ct mark` + DSCP.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HqosRule {
    pub name: String,
    pub enabled: bool,
    pub family: Family,
    pub proto: Proto,
    pub src_ip: Option<String>,
    pub dst_ip: Option<String>,
    pub src_port: Option<String>,
    pub dst_port: Option<String>,
    /// Target queue name (`game`, `voice`, `bulk`, `bt`, `exempt`, `q0`..`q7`).
    pub target: String,
    /// Optional DSCP remark (`ef`, `cs4`, `cs5`, `af41`, `cs1`, etc.).
    pub set_dscp: Option<String>,
}

/// Explicit firewall filter rule (input or forward).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterRule {
    pub name: String,
    pub enabled: bool,
    pub chain: String, // "input" or "forward"
    pub src_zone: Option<String>,
    pub dest_zone: Option<String>,
    pub family: Family,
    pub proto: Proto,
    pub src_ip: Option<String>,
    pub dst_ip: Option<String>,
    pub dst_port: Option<String>,
    pub target: Policy,
}

/// Quarantine element with optional TTL seconds (`0` = default set timeout).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuarantineEntry {
    pub addr: String,
    pub timeout_secs: u64,
    pub reason: String,
}

/// TUN-XDP proxy bypass & direct ZCAM hardware offload preservation config.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyBypassConfig {
    pub enabled: bool,
    /// TUN-XDP interface prefixes/names (e.g., `["tun0", "Meta", "sing-box"]`).
    pub tun_interfaces: Vec<String>,
    /// Policy-routing fwmark used by proxy software (packets carrying this mark skip `@ft`).
    pub proxy_mark: u32,
    pub proxy_mark_mask: u32,
    /// Fwmark assigned to direct LAN/CN traffic so policy routing skips TUN and stays in ZCAM `@ft`.
    pub direct_bypass_mark: u32,
    /// Additional CN / direct IPv4 CIDRs that stay in ZCAM hardware offload.
    pub cn_cidrs_v4: Vec<String>,
    /// Additional CN / direct IPv6 CIDRs that stay in ZCAM hardware offload.
    pub cn_cidrs_v6: Vec<String>,
}

impl Default for ProxyBypassConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            tun_interfaces: vec!["tun0".to_string()],
            proxy_mark: 0x0000_0100,
            proxy_mark_mask: 0x0000_ff00,
            direct_bypass_mark: 0x0000_0200,
            cn_cidrs_v4: Vec::new(),
            cn_cidrs_v6: Vec::new(),
        }
    }
}

/// Complete declarative ZWRT-OS 2.0 firewall configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallConfig {
    pub table_name: String,
    pub input_policy: Policy,
    pub forward_policy: Policy,
    pub output_policy: Policy,
    pub drop_invalid: bool,
    pub syn_flood_protect: bool,
    pub syn_flood_rate: u32,
    pub syn_flood_burst: u32,
    pub anti_spoof: bool,
    pub mss_clamping: bool,
    pub flow_offloading: bool,
    pub flow_offloading_hw: bool,
    pub fullcone_mode: FullconeMode,
    /// Explicit extra flowtable devices (merged with dynamic sysfs discovery).
    pub extra_flowtable_devices: Vec<String>,
    /// Optional explicit override for flowtable devices (used in deterministic offline rendering/tests).
    pub flowtable_devices_override: Option<Vec<String>>,
    /// Quarantine set default timeout in seconds (default 600s = 10m).
    pub quarantine_default_timeout_secs: u64,
    pub zones: Vec<ZoneConfig>,
    pub forwardings: Vec<ForwardingRule>,
    pub port_forwards: Vec<PortForwardRule>,
    pub dmz: Option<DmzConfig>,
    pub gaming_clients: Vec<GamingClient>,
    pub hqos_rules: Vec<HqosRule>,
    pub custom_rules: Vec<FilterRule>,
    pub quarantine_v4: Vec<QuarantineEntry>,
    pub quarantine_v6: Vec<QuarantineEntry>,
    pub proxy_bypass: ProxyBypassConfig,
}

impl Default for FirewallConfig {
    fn default() -> Self {
        Self {
            table_name: "zwrt".to_string(),
            input_policy: Policy::Drop,
            forward_policy: Policy::Drop,
            output_policy: Policy::Accept,
            drop_invalid: true,
            syn_flood_protect: true,
            syn_flood_rate: 25,
            syn_flood_burst: 50,
            anti_spoof: true,
            mss_clamping: true,
            flow_offloading: true,
            flow_offloading_hw: true,
            fullcone_mode: FullconeMode::BcmFullcone,
            extra_flowtable_devices: Vec::new(),
            flowtable_devices_override: None,
            quarantine_default_timeout_secs: 600,
            zones: vec![
                ZoneConfig {
                    name: "lan".to_string(),
                    interfaces: vec!["br-lan".to_string()],
                    input: Policy::Accept,
                    output: Policy::Accept,
                    forward: Policy::Accept,
                    masq: false,
                    masq6: false,
                    mtu_fix: false,
                    fullcone: false,
                    anti_spoof: false,
                    isolate_clients: false,
                    allow_dhcp_dns_input: true,
                },
                ZoneConfig {
                    name: "wan".to_string(),
                    interfaces: vec![
                        "pon".to_string(),
                        "pppoe-wan".to_string(),
                        "pppoe-wan0".to_string(),
                        "pppoe-wan1".to_string(),
                        "ppp0".to_string(),
                        "ppp1".to_string(),
                        "wan0".to_string(),
                        "wan1".to_string(),
                    ],
                    input: Policy::Drop,
                    output: Policy::Accept,
                    forward: Policy::Drop,
                    masq: true,
                    masq6: false,
                    mtu_fix: true,
                    fullcone: true,
                    anti_spoof: true,
                    isolate_clients: false,
                    allow_dhcp_dns_input: false,
                },
                ZoneConfig {
                    name: "guest".to_string(),
                    interfaces: vec!["br-guest".to_string()],
                    input: Policy::Drop,
                    output: Policy::Accept,
                    forward: Policy::Drop,
                    masq: false,
                    masq6: false,
                    mtu_fix: false,
                    fullcone: false,
                    anti_spoof: false,
                    isolate_clients: true,
                    allow_dhcp_dns_input: true,
                },
                ZoneConfig {
                    name: "iot".to_string(),
                    interfaces: vec!["br-iot".to_string()],
                    input: Policy::Drop,
                    output: Policy::Accept,
                    forward: Policy::Drop,
                    masq: false,
                    masq6: false,
                    mtu_fix: false,
                    fullcone: false,
                    anti_spoof: false,
                    isolate_clients: true,
                    allow_dhcp_dns_input: true,
                },
            ],
            forwardings: vec![
                ForwardingRule {
                    src: "lan".to_string(),
                    dest: "wan".to_string(),
                    enabled: true,
                },
                ForwardingRule {
                    src: "guest".to_string(),
                    dest: "wan".to_string(),
                    enabled: true,
                },
                ForwardingRule {
                    src: "iot".to_string(),
                    dest: "wan".to_string(),
                    enabled: true,
                },
            ],
            port_forwards: Vec::new(),
            dmz: None,
            gaming_clients: Vec::new(),
            hqos_rules: Vec::new(),
            custom_rules: Vec::new(),
            quarantine_v4: Vec::new(),
            quarantine_v6: Vec::new(),
            proxy_bypass: ProxyBypassConfig::default(),
        }
    }
}

/// Map an HQoS queue/intent target to the exact ZX279133 NPU 8-queue `ct mark` value
/// matching `zte-sqm-ctl` (`0x5351_xxxx` signature).
pub fn hqos_target_ctmark(target: &str) -> Option<u32> {
    let t = target.trim();
    if t.eq_ignore_ascii_case("exempt") {
        return Some(0x5351_00c8);
    }
    if t.eq_ignore_ascii_case("voice") || t.eq_ignore_ascii_case("voip") {
        return Some(0x5351_08d0);
    }
    if t.eq_ignore_ascii_case("game") || t.eq_ignore_ascii_case("gaming") {
        return Some(0x5351_28d1);
    }
    if t.eq_ignore_ascii_case("vip") || t.eq_ignore_ascii_case("priority") {
        return Some(0x5351_38d9);
    }
    if t.eq_ignore_ascii_case("bulk") {
        return Some(0x5351_3ce6);
    }
    if t.eq_ignore_ascii_case("bt") || t.eq_ignore_ascii_case("p2p") {
        return Some(0x5351_38e7);
    }
    let b = t.as_bytes();
    if b.len() == 2 && (b[0] == b'q' || b[0] == b'Q') && (b'0'..=b'7').contains(&b[1]) {
        return Some(hqos_queue_ctmark(b[1] - b'0'));
    }
    if b.len() == 1 && (b'0'..=b'7').contains(&b[0]) {
        return Some(hqos_queue_ctmark(b[0] - b'0'));
    }
    None
}

/// Encode NPU hardware queue index `0..=7` into the ZX279133 `0x5351_xxxx` ct mark.
pub fn hqos_queue_ctmark(queue: u8) -> u32 {
    let q = (queue & 7) as u32;
    let meta = if q == 6 { 0x0400 } else { 0 };
    0x5351_00d0 | meta | q
}

/// Validate a Linux interface name (no shell/nft injection characters, 1..=15 chars).
pub fn is_valid_ifname(name: &str) -> bool {
    if name.is_empty() || name.len() > 15 {
        return false;
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+'))
}

/// Validate a safe nft identifier (`[A-Za-z_][A-Za-z0-9_-]{0,31}`).
pub fn is_valid_ident(name: &str) -> bool {
    if name.is_empty() || name.len() > 32 {
        return false;
    }
    let b = name.as_bytes();
    (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b[1..]
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-')
}

/// Validate a MAC address (`aa:bb:cc:dd:ee:ff`) and return lowercased canonical string.
pub fn normalize_mac(s: &str) -> Option<String> {
    let t = s.trim().replace('-', ":");
    let parts: Vec<&str> = t.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = String::with_capacity(17);
    for (i, p) in parts.iter().enumerate() {
        if p.len() != 2 || !p.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        if i > 0 {
            out.push(':');
        }
        out.push_str(&p.to_ascii_lowercase());
    }
    if out == "00:00:00:00:00:00" || out == "ff:ff:ff:ff:ff:ff" {
        return None;
    }
    Some(out)
}

/// Validate IPv4 address or CIDR (`1.2.3.4` or `1.2.3.0/24`).
pub fn is_valid_ipv4_or_cidr(s: &str) -> bool {
    let t = s.trim();
    if let Some((ip_s, plen_s)) = t.split_once('/') {
        ip_s.parse::<Ipv4Addr>().is_ok()
            && plen_s
                .parse::<u8>()
                .map(|p| p <= 32)
                .unwrap_or(false)
    } else {
        t.parse::<Ipv4Addr>().is_ok()
    }
}

/// Validate IPv6 address or CIDR (`2001:db8::1` or `2001:db8::/32`).
pub fn is_valid_ipv6_or_cidr(s: &str) -> bool {
    let t = s.trim();
    if let Some((ip_s, plen_s)) = t.split_once('/') {
        ip_s.parse::<Ipv6Addr>().is_ok()
            && plen_s
                .parse::<u8>()
                .map(|p| p <= 128)
                .unwrap_or(false)
    } else {
        t.parse::<Ipv6Addr>().is_ok()
    }
}

/// Validate single port (`80`), range (`8000-8010`), or comma-separated list (`80,443,8080-8090`).
pub fn normalize_port_spec(spec: &str) -> Option<(String, bool)> {
    let mut parts = Vec::new();
    for tok in spec.split([',', ' ']).filter(|s| !s.is_empty()) {
        if let Some((a_s, b_s)) = tok.split_once('-') {
            let a: u16 = a_s.parse().ok()?;
            let b: u16 = b_s.parse().ok()?;
            if a == 0 || b == 0 || a > b {
                return None;
            }
            parts.push(format!("{a}-{b}"));
        } else {
            let p: u16 = tok.parse().ok()?;
            if p == 0 {
                return None;
            }
            parts.push(p.to_string());
        }
    }
    if parts.is_empty() {
        return None;
    }
    let multi = parts.len() > 1;
    Some((parts.join(", "), multi))
}

/// Validate and normalize DSCP name or numeric `0..=63`.
pub fn normalize_dscp(s: &str) -> Option<String> {
    let low = s.trim().to_ascii_lowercase();
    const NAMED: &[&str] = &[
        "cs0", "cs1", "cs2", "cs3", "cs4", "cs5", "cs6", "cs7", "af11", "af12", "af13", "af21",
        "af22", "af23", "af31", "af32", "af33", "af41", "af42", "af43", "ef", "va", "le",
    ];
    if NAMED.contains(&low.as_str()) {
        return Some(low);
    }
    if let Ok(n) = low.parse::<u8>() {
        if n <= 63 {
            return Some(n.to_string());
        }
    }
    None
}

/// Sanitize a human comment string so it can never break nft double-quoted literals.
pub fn sanitize_comment(s: &str) -> String {
    let clean: String = s
        .chars()
        .filter(|&c| c != '"' && c != '\\' && c != '\n' && c != '\r' && c >= ' ')
        .take(48)
        .collect();
    if clean.is_empty() {
        "rule".to_string()
    } else {
        clean
    }
}

impl FirewallConfig {
    /// Validate every field strictly before compiling to `nftables`.
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errs = Vec::new();
        if !is_valid_ident(&self.table_name) {
            errs.push(format!("invalid table_name '{}'", self.table_name));
        }

        let mut zone_names = BTreeSet::new();
        for z in &self.zones {
            if !is_valid_ident(&z.name) {
                errs.push(format!("invalid zone name '{}'", z.name));
            }
            if !zone_names.insert(z.name.clone()) {
                errs.push(format!("duplicate zone '{}'", z.name));
            }
            for ifn in &z.interfaces {
                if !is_valid_ifname(ifn) {
                    errs.push(format!("zone '{}': invalid interface '{}'", z.name, ifn));
                }
            }
        }

        for f in &self.forwardings {
            if !zone_names.contains(&f.src) {
                errs.push(format!("forwarding references unknown src zone '{}'", f.src));
            }
            if !zone_names.contains(&f.dest) {
                errs.push(format!(
                    "forwarding references unknown dest zone '{}'",
                    f.dest
                ));
            }
        }

        for pf in &self.port_forwards {
            if !pf.enabled {
                continue;
            }
            if !zone_names.contains(&pf.src_zone) {
                errs.push(format!(
                    "port_forward '{}': unknown src_zone '{}'",
                    pf.name, pf.src_zone
                ));
            }
            if normalize_port_spec(&pf.src_dport).is_none() {
                errs.push(format!(
                    "port_forward '{}': invalid src_dport '{}'",
                    pf.name, pf.src_dport
                ));
            }
            if pf.dest_ip.parse::<Ipv4Addr>().is_err() {
                errs.push(format!(
                    "port_forward '{}': invalid dest_ip '{}'",
                    pf.name, pf.dest_ip
                ));
            }
            if let Some(ref dp) = pf.dest_port {
                if normalize_port_spec(dp).is_none() {
                    errs.push(format!(
                        "port_forward '{}': invalid dest_port '{}'",
                        pf.name, dp
                    ));
                }
            }
        }

        if let Some(ref dmz) = self.dmz {
            if dmz.enabled {
                if !zone_names.contains(&dmz.src_zone) {
                    errs.push(format!("dmz: unknown src_zone '{}'", dmz.src_zone));
                }
                if dmz.dest_ip.parse::<Ipv4Addr>().is_err() {
                    errs.push(format!("dmz: invalid dest_ip '{}'", dmz.dest_ip));
                }
            }
        }

        for gc in &self.gaming_clients {
            if gc.queue > 7 {
                errs.push(format!(
                    "gaming_client '{}': queue {} out of NPU range 0..=7",
                    gc.name, gc.queue
                ));
            }
            if gc.mac.is_none() && gc.ipv4.is_none() && gc.ipv6.is_none() {
                errs.push(format!(
                    "gaming_client '{}': must specify mac, ipv4, or ipv6",
                    gc.name
                ));
            }
            if let Some(ref m) = gc.mac {
                if normalize_mac(m).is_none() {
                    errs.push(format!("gaming_client '{}': invalid mac '{}'", gc.name, m));
                }
            }
            if let Some(ref ip4) = gc.ipv4 {
                if !is_valid_ipv4_or_cidr(ip4) {
                    errs.push(format!(
                        "gaming_client '{}': invalid ipv4 '{}'",
                        gc.name, ip4
                    ));
                }
            }
            if let Some(ref ip6) = gc.ipv6 {
                if !is_valid_ipv6_or_cidr(ip6) {
                    errs.push(format!(
                        "gaming_client '{}': invalid ipv6 '{}'",
                        gc.name, ip6
                    ));
                }
            }
            if let Some(ref d) = gc.dscp {
                if normalize_dscp(d).is_none() {
                    errs.push(format!("gaming_client '{}': invalid dscp '{}'", gc.name, d));
                }
            }
        }

        for hr in &self.hqos_rules {
            if !hr.enabled {
                continue;
            }
            if hqos_target_ctmark(&hr.target).is_none() {
                errs.push(format!(
                    "hqos_rule '{}': invalid target '{}'",
                    hr.name, hr.target
                ));
            }
            if let Some(ref d) = hr.set_dscp {
                if normalize_dscp(d).is_none() {
                    errs.push(format!("hqos_rule '{}': invalid dscp '{}'", hr.name, d));
                }
            }
            if let Some(ref sp) = hr.src_port {
                if normalize_port_spec(sp).is_none() {
                    errs.push(format!(
                        "hqos_rule '{}': invalid src_port '{}'",
                        hr.name, sp
                    ));
                }
            }
            if let Some(ref dp) = hr.dst_port {
                if normalize_port_spec(dp).is_none() {
                    errs.push(format!(
                        "hqos_rule '{}': invalid dst_port '{}'",
                        hr.name, dp
                    ));
                }
            }
            if let Some(ref sip) = hr.src_ip {
                if !is_valid_ipv4_or_cidr(sip) && !is_valid_ipv6_or_cidr(sip) {
                    errs.push(format!("hqos_rule '{}': invalid src_ip '{}'", hr.name, sip));
                }
            }
            if let Some(ref dip) = hr.dst_ip {
                if !is_valid_ipv4_or_cidr(dip) && !is_valid_ipv6_or_cidr(dip) {
                    errs.push(format!("hqos_rule '{}': invalid dst_ip '{}'", hr.name, dip));
                }
            }
        }

        for q in &self.quarantine_v4 {
            if !is_valid_ipv4_or_cidr(&q.addr) {
                errs.push(format!("invalid quarantine_v4 address '{}'", q.addr));
            }
        }
        for q in &self.quarantine_v6 {
            if !is_valid_ipv6_or_cidr(&q.addr) {
                errs.push(format!("invalid quarantine_v6 address '{}'", q.addr));
            }
        }

        for c in &self.proxy_bypass.cn_cidrs_v4 {
            if !is_valid_ipv4_or_cidr(c) {
                errs.push(format!("invalid proxy_bypass cn_cidrs_v4 '{}'", c));
            }
        }
        for c in &self.proxy_bypass.cn_cidrs_v6 {
            if !is_valid_ipv6_or_cidr(c) {
                errs.push(format!("invalid proxy_bypass cn_cidrs_v6 '{}'", c));
            }
        }
        for t in &self.proxy_bypass.tun_interfaces {
            if !is_valid_ifname(t) {
                errs.push(format!("invalid proxy_bypass tun interface '{}'", t));
            }
        }
        for d in &self.extra_flowtable_devices {
            if !is_valid_ifname(d) {
                errs.push(format!("invalid extra_flowtable_device '{}'", d));
            }
        }
        if let Some(ref devs) = self.flowtable_devices_override {
            for d in devs {
                if !is_valid_ifname(d) {
                    errs.push(format!("invalid flowtable_devices_override '{}'", d));
                }
            }
        }

        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs)
        }
    }

    pub fn zone(&self, name: &str) -> Option<&ZoneConfig> {
        self.zones.iter().find(|z| z.name == name)
    }

    pub fn wan_interfaces(&self) -> Vec<String> {
        let mut set = BTreeSet::new();
        for z in &self.zones {
            if z.masq || z.name == "wan" {
                for i in &z.interfaces {
                    set.insert(i.clone());
                }
            }
        }
        set.into_iter().collect()
    }

    pub fn lan_interfaces(&self) -> Vec<String> {
        self.zone("lan")
            .map(|z| z.interfaces.clone())
            .unwrap_or_default()
    }

    /// Load configuration from explicit TOML path, default `/etc/zwrt/config.toml`,
    /// OpenWrt `/etc/config/firewall` UCI fallback, or built-in G100S-17N3 defaults.
    pub fn load(path_override: Option<&Path>) -> Result<Self, String> {
        if let Some(p) = path_override {
            let text = fs::read_to_string(p)
                .map_err(|e| format!("failed to read config '{}': {e}", p.display()))?;
            return Self::from_toml(&text);
        }

        let toml_path = resolve_path(DEFAULT_CONFIG_PATH);
        if let Ok(text) = fs::read_to_string(&toml_path) {
            return Self::from_toml(&text);
        }

        if let Some(uci_fw) = UciPackage::load("firewall") {
            return Ok(Self::from_uci(&uci_fw));
        }

        Ok(Self::default())
    }

    /// Parse OpenWrt `/etc/config/firewall` into a ZWRT-OS 2.0 `FirewallConfig`.
    pub fn from_uci(pkg: &UciPackage) -> Self {
        let mut cfg = Self::default();
        if let Some(defs) = pkg.first_by_type("defaults") {
            if let Some(v) = defs.get("input").and_then(Policy::parse) {
                cfg.input_policy = v;
            }
            if let Some(v) = defs.get("forward").and_then(Policy::parse) {
                cfg.forward_policy = v;
            }
            if let Some(v) = defs.get("output").and_then(Policy::parse) {
                cfg.output_policy = v;
            }
            if let Some(v) = defs.get("syn_flood").or_else(|| defs.get("synflood_protect")) {
                cfg.syn_flood_protect = parse_bool_loose(v).unwrap_or(true);
            }
            if let Some(v) = defs.get("drop_invalid") {
                cfg.drop_invalid = parse_bool_loose(v).unwrap_or(true);
            }
            if let Some(v) = defs.get("flow_offloading") {
                cfg.flow_offloading = parse_bool_loose(v).unwrap_or(true);
            }
            if let Some(v) = defs.get("flow_offloading_hw") {
                cfg.flow_offloading_hw = parse_bool_loose(v).unwrap_or(true);
            }
            if let Some(v) = defs.get("fullcone").and_then(FullconeMode::parse) {
                cfg.fullcone_mode = v;
            }
        }

        let mut uci_zones = Vec::new();
        for sec in pkg.sections_by_type("zone") {
            let Some(name) = sec.get("name") else {
                continue;
            };
            let mut ifaces: Vec<String> = Vec::new();
            for d in sec.get_list("device") {
                if is_valid_ifname(d) {
                    ifaces.push(d.clone());
                }
            }
            for net in sec.get_list("network") {
                let mapped = map_uci_network_to_iface(net);
                if !ifaces.contains(&mapped) {
                    ifaces.push(mapped);
                }
            }
            if let Some(net) = sec.get("network") {
                for tok in net.split_ascii_whitespace() {
                    let mapped = map_uci_network_to_iface(tok);
                    if !ifaces.contains(&mapped) {
                        ifaces.push(mapped);
                    }
                }
            }
            if ifaces.is_empty() {
                if name == "lan" {
                    ifaces.push("br-lan".to_string());
                } else if name == "wan" {
                    ifaces.push("pon".to_string());
                    ifaces.push("pppoe-wan".to_string());
                    ifaces.push("pppoe-wan0".to_string());
                    ifaces.push("pppoe-wan1".to_string());
                    ifaces.push("ppp0".to_string());
                    ifaces.push("ppp1".to_string());
                } else {
                    ifaces.push(format!("br-{name}"));
                }
            }
            let masq = sec
                .get("masq")
                .and_then(parse_bool_loose)
                .unwrap_or(name == "wan");
            let masq6 = sec
                .get("masq6")
                .and_then(parse_bool_loose)
                .unwrap_or(false);
            let mtu_fix = sec
                .get("mtu_fix")
                .and_then(parse_bool_loose)
                .unwrap_or(name == "wan");
            let fullcone = masq && cfg.fullcone_mode == FullconeMode::BcmFullcone;
            uci_zones.push(ZoneConfig {
                name: name.to_string(),
                interfaces: ifaces,
                input: sec
                    .get("input")
                    .and_then(Policy::parse)
                    .unwrap_or(if name == "lan" {
                        Policy::Accept
                    } else {
                        Policy::Drop
                    }),
                output: sec
                    .get("output")
                    .and_then(Policy::parse)
                    .unwrap_or(Policy::Accept),
                forward: sec
                    .get("forward")
                    .and_then(Policy::parse)
                    .unwrap_or(if name == "lan" {
                        Policy::Accept
                    } else {
                        Policy::Drop
                    }),
                masq,
                masq6,
                mtu_fix,
                fullcone,
                anti_spoof: name == "wan",
                isolate_clients: name == "guest" || name == "iot",
                allow_dhcp_dns_input: name != "wan",
            });
        }
        if !uci_zones.is_empty() {
            cfg.zones = uci_zones;
        }

        let mut uci_fwds = Vec::new();
        for sec in pkg.sections_by_type("forwarding") {
            let (Some(src), Some(dest)) = (sec.get("src"), sec.get("dest")) else {
                continue;
            };
            let enabled = sec.get("enabled").and_then(parse_bool_loose).unwrap_or(true);
            uci_fwds.push(ForwardingRule {
                src: src.to_string(),
                dest: dest.to_string(),
                enabled,
            });
        }
        if !uci_fwds.is_empty() {
            cfg.forwardings = uci_fwds;
        }

        for sec in pkg.sections_by_type("redirect") {
            let target = sec.get("target").unwrap_or("DNAT");
            if !target.eq_ignore_ascii_case("DNAT") {
                continue;
            }
            let enabled = sec.get("enabled").and_then(parse_bool_loose).unwrap_or(true);
            let (Some(dport), Some(dest_ip)) = (sec.get("src_dport"), sec.get("dest_ip")) else {
                continue;
            };
            cfg.port_forwards.push(PortForwardRule {
                name: sec.get("name").unwrap_or("redirect").to_string(),
                enabled,
                src_zone: sec.get("src").unwrap_or("wan").to_string(),
                proto: sec
                    .get("proto")
                    .and_then(Proto::parse)
                    .unwrap_or(Proto::TcpUdp),
                src_dport: dport.to_string(),
                dest_ip: dest_ip.to_string(),
                dest_port: sec.get("dest_port").map(|s| s.to_string()),
                reflection: sec
                    .get("reflection")
                    .and_then(parse_bool_loose)
                    .unwrap_or(true),
            });
        }

        cfg
    }

    /// Zero-dependency TOML parser reading `[firewall]`, `[firewall.dmz]`, `[firewall.proxy_bypass]`,
    /// `[[firewall.zones]]`, `[[firewall.forwardings]]`, `[[firewall.port_forward]]`,
    /// `[[firewall.gaming_clients]]`, `[[firewall.hqos]]`, `[[firewall.rules]]`, `[wan.*]`, `[lan]`.
    pub fn from_toml(text: &str) -> Result<Self, String> {
        let mut cfg = Self::default();
        let mut custom_zones: Vec<ZoneConfig> = Vec::new();
        let mut custom_fwds: Vec<ForwardingRule> = Vec::new();
        let mut wan_ifaces_from_wan_tables: Vec<String> = Vec::new();

        #[derive(Clone, Debug)]
        enum Section {
            Root,
            Firewall,
            Dmz,
            ProxyBypass,
            Lan,
            WanInstance,
            Zone(usize),
            Forwarding(usize),
            PortForward(usize),
            GamingClient(usize),
            HqosRule(usize),
            CustomRule(usize),
            Other,
        }

        let mut sec = Section::Root;

        for (lineno, raw_line) in text.lines().enumerate() {
            let line = strip_toml_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }

            if line.starts_with("[[") && line.ends_with("]]") {
                let header = line[2..line.len() - 2].trim();
                sec = match header {
                    "firewall.zone" | "firewall.zones" => {
                        custom_zones.push(ZoneConfig {
                            name: String::new(),
                            interfaces: Vec::new(),
                            input: Policy::Drop,
                            output: Policy::Accept,
                            forward: Policy::Drop,
                            masq: false,
                            masq6: false,
                            mtu_fix: false,
                            fullcone: false,
                            anti_spoof: false,
                            isolate_clients: false,
                            allow_dhcp_dns_input: false,
                        });
                        Section::Zone(custom_zones.len() - 1)
                    }
                    "firewall.forwarding" | "firewall.forwardings" => {
                        custom_fwds.push(ForwardingRule {
                            src: String::new(),
                            dest: String::new(),
                            enabled: true,
                        });
                        Section::Forwarding(custom_fwds.len() - 1)
                    }
                    "firewall.port_forward" | "firewall.port_forwards" | "firewall.dnat" => {
                        cfg.port_forwards.push(PortForwardRule {
                            name: format!("pf-{}", cfg.port_forwards.len() + 1),
                            enabled: true,
                            src_zone: "wan".to_string(),
                            proto: Proto::TcpUdp,
                            src_dport: String::new(),
                            dest_ip: String::new(),
                            dest_port: None,
                            reflection: true,
                        });
                        Section::PortForward(cfg.port_forwards.len() - 1)
                    }
                    "firewall.gaming_client" | "firewall.gaming_clients" | "sqm.gaming_clients" => {
                        cfg.gaming_clients.push(GamingClient {
                            name: format!("game-{}", cfg.gaming_clients.len() + 1),
                            mac: None,
                            ipv4: None,
                            ipv6: None,
                            queue: 1,
                            dscp: Some("ef".to_string()),
                        });
                        Section::GamingClient(cfg.gaming_clients.len() - 1)
                    }
                    "firewall.hqos" | "firewall.hqos_rules" | "sqm.rules" => {
                        cfg.hqos_rules.push(HqosRule {
                            name: format!("hqos-{}", cfg.hqos_rules.len() + 1),
                            enabled: true,
                            family: Family::Any,
                            proto: Proto::Any,
                            src_ip: None,
                            dst_ip: None,
                            src_port: None,
                            dst_port: None,
                            target: "q1".to_string(),
                            set_dscp: None,
                        });
                        Section::HqosRule(cfg.hqos_rules.len() - 1)
                    }
                    "firewall.rule" | "firewall.rules" => {
                        cfg.custom_rules.push(FilterRule {
                            name: format!("rule-{}", cfg.custom_rules.len() + 1),
                            enabled: true,
                            chain: "input".to_string(),
                            src_zone: Some("wan".to_string()),
                            dest_zone: None,
                            family: Family::Any,
                            proto: Proto::Tcp,
                            src_ip: None,
                            dst_ip: None,
                            dst_port: None,
                            target: Policy::Accept,
                        });
                        Section::CustomRule(cfg.custom_rules.len() - 1)
                    }
                    _ => Section::Other,
                };
                continue;
            }

            if line.starts_with('[') && line.ends_with(']') {
                let header = line[1..line.len() - 1].trim();
                sec = if header == "firewall" {
                    Section::Firewall
                } else if header == "firewall.dmz" {
                    if cfg.dmz.is_none() {
                        cfg.dmz = Some(DmzConfig {
                            enabled: false,
                            src_zone: "wan".to_string(),
                            dest_ip: String::new(),
                            exclude_tcp_ports: vec![22, 80, 443],
                            exclude_udp_ports: Vec::new(),
                        });
                    }
                    Section::Dmz
                } else if header == "firewall.proxy_bypass" || header == "proxy_bypass" {
                    Section::ProxyBypass
                } else if header == "lan" {
                    Section::Lan
                } else if header == "wan" || header.starts_with("wan.") {
                    Section::WanInstance
                } else {
                    Section::Other
                };
                continue;
            }

            let Some((raw_k, raw_v)) = line.split_once('=') else {
                return Err(format!("line {}: expected key = value", lineno + 1));
            };
            let key = raw_k.trim();
            let val = raw_v.trim();

            match sec {
                Section::Firewall => match key {
                    "table_name" => cfg.table_name = parse_toml_string(val)?,
                    "input" | "input_policy" => {
                        cfg.input_policy = Policy::parse(&parse_toml_string(val)?)
                            .ok_or_else(|| format!("line {}: invalid policy", lineno + 1))?;
                    }
                    "forward" | "forward_policy" => {
                        cfg.forward_policy = Policy::parse(&parse_toml_string(val)?)
                            .ok_or_else(|| format!("line {}: invalid policy", lineno + 1))?;
                    }
                    "output" | "output_policy" => {
                        cfg.output_policy = Policy::parse(&parse_toml_string(val)?)
                            .ok_or_else(|| format!("line {}: invalid policy", lineno + 1))?;
                    }
                    "drop_invalid" => cfg.drop_invalid = parse_toml_bool(val, lineno)?,
                    "syn_flood" | "syn_flood_protect" => {
                        cfg.syn_flood_protect = parse_toml_bool(val, lineno)?;
                    }
                    "syn_flood_rate" => cfg.syn_flood_rate = parse_toml_u64(val, lineno)? as u32,
                    "syn_flood_burst" => cfg.syn_flood_burst = parse_toml_u64(val, lineno)? as u32,
                    "anti_spoof" => cfg.anti_spoof = parse_toml_bool(val, lineno)?,
                    "mss_clamping" => cfg.mss_clamping = parse_toml_bool(val, lineno)?,
                    "flow_offloading" => cfg.flow_offloading = parse_toml_bool(val, lineno)?,
                    "flow_offloading_hw" => cfg.flow_offloading_hw = parse_toml_bool(val, lineno)?,
                    "fullcone" | "fullcone_mode" => {
                        let s = unquote_or_raw(val);
                        cfg.fullcone_mode = FullconeMode::parse(&s)
                            .ok_or_else(|| format!("line {}: invalid fullcone '{s}'", lineno + 1))?;
                    }
                    "quarantine_timeout" | "quarantine_default_timeout_secs" => {
                        cfg.quarantine_default_timeout_secs = parse_toml_u64(val, lineno)?;
                    }
                    "extra_flowtable_devices" => {
                        cfg.extra_flowtable_devices = parse_toml_str_array(val, lineno)?;
                    }
                    "flowtable_devices" => {
                        cfg.flowtable_devices_override = Some(parse_toml_str_array(val, lineno)?);
                    }
                    "quarantine_v4" => {
                        for ip in parse_toml_str_array(val, lineno)? {
                            cfg.quarantine_v4.push(QuarantineEntry {
                                addr: ip,
                                timeout_secs: 0,
                                reason: "config".to_string(),
                            });
                        }
                    }
                    "quarantine_v6" => {
                        for ip in parse_toml_str_array(val, lineno)? {
                            cfg.quarantine_v6.push(QuarantineEntry {
                                addr: ip,
                                timeout_secs: 0,
                                reason: "config".to_string(),
                            });
                        }
                    }
                    "lan_input" => {
                        let p = Policy::parse(&parse_toml_string(val)?)
                            .ok_or_else(|| format!("line {}: invalid lan_input policy", lineno + 1))?;
                        if let Some(z) = cfg.zones.iter_mut().find(|z| z.name == "lan") {
                            z.input = p;
                        }
                    }
                    "wan_input" => {
                        let p = Policy::parse(&parse_toml_string(val)?)
                            .ok_or_else(|| format!("line {}: invalid wan_input policy", lineno + 1))?;
                        if let Some(z) = cfg.zones.iter_mut().find(|z| z.name == "wan") {
                            z.input = p;
                        }
                    }
                    "wan_forward" => {
                        let p = Policy::parse(&parse_toml_string(val)?)
                            .ok_or_else(|| format!("line {}: invalid wan_forward policy", lineno + 1))?;
                        if let Some(z) = cfg.zones.iter_mut().find(|z| z.name == "wan") {
                            z.forward = p;
                        }
                    }
                    "guest_isolated" => {
                        let iso = parse_toml_bool(val, lineno)?;
                        if let Some(z) = cfg.zones.iter_mut().find(|z| z.name == "guest") {
                            z.isolate_clients = iso;
                        }
                    }
                    "allow_wan_ssh" => {
                        if parse_toml_bool(val, lineno)? {
                            cfg.custom_rules.push(FilterRule {
                                name: "Allow-WAN-SSH".to_string(),
                                enabled: true,
                                chain: "input".to_string(),
                                src_zone: Some("wan".to_string()),
                                dest_zone: None,
                                family: Family::Any,
                                proto: Proto::Tcp,
                                src_ip: None,
                                dst_ip: None,
                                dst_port: Some("22".to_string()),
                                target: Policy::Accept,
                            });
                        }
                    }
                    "allow_wan_http" => {
                        if parse_toml_bool(val, lineno)? {
                            cfg.custom_rules.push(FilterRule {
                                name: "Allow-WAN-HTTP".to_string(),
                                enabled: true,
                                chain: "input".to_string(),
                                src_zone: Some("wan".to_string()),
                                dest_zone: None,
                                family: Family::Any,
                                proto: Proto::Tcp,
                                src_ip: None,
                                dst_ip: None,
                                dst_port: Some("80,443".to_string()),
                                target: Policy::Accept,
                            });
                        }
                    }
                    "dmz_host" => {
                        let ip = parse_toml_string(val)?;
                        let trimmed = ip.trim();
                        if trimmed.is_empty() {
                            cfg.dmz = None;
                        } else if let Some(dmz) = cfg.dmz.as_mut() {
                            dmz.enabled = true;
                            dmz.dest_ip = trimmed.to_string();
                        } else {
                            cfg.dmz = Some(DmzConfig {
                                enabled: true,
                                src_zone: "wan".to_string(),
                                dest_ip: trimmed.to_string(),
                                exclude_tcp_ports: vec![22, 80, 443],
                                exclude_udp_ports: Vec::new(),
                            });
                        }
                    }
                    _ => {}
                },
                Section::Dmz => {
                    if let Some(dmz) = cfg.dmz.as_mut() {
                        match key {
                            "enabled" => dmz.enabled = parse_toml_bool(val, lineno)?,
                            "src_zone" => dmz.src_zone = parse_toml_string(val)?,
                            "dest_ip" => dmz.dest_ip = parse_toml_string(val)?,
                            "exclude_tcp_ports" => {
                                dmz.exclude_tcp_ports = parse_toml_u16_array(val, lineno)?;
                            }
                            "exclude_udp_ports" => {
                                dmz.exclude_udp_ports = parse_toml_u16_array(val, lineno)?;
                            }
                            _ => {}
                        }
                    }
                }
                Section::ProxyBypass => match key {
                    "enabled" => cfg.proxy_bypass.enabled = parse_toml_bool(val, lineno)?,
                    "tun_interfaces" => {
                        cfg.proxy_bypass.tun_interfaces = parse_toml_str_array(val, lineno)?;
                    }
                    "proxy_mark" => {
                        cfg.proxy_bypass.proxy_mark = parse_toml_u64(val, lineno)? as u32;
                    }
                    "proxy_mark_mask" => {
                        cfg.proxy_bypass.proxy_mark_mask = parse_toml_u64(val, lineno)? as u32;
                    }
                    "direct_bypass_mark" => {
                        cfg.proxy_bypass.direct_bypass_mark = parse_toml_u64(val, lineno)? as u32;
                    }
                    "cn_cidrs_v4" => {
                        cfg.proxy_bypass.cn_cidrs_v4 = parse_toml_str_array(val, lineno)?;
                    }
                    "cn_cidrs_v6" => {
                        cfg.proxy_bypass.cn_cidrs_v6 = parse_toml_str_array(val, lineno)?;
                    }
                    _ => {}
                },
                Section::Lan => {
                    if key == "bridge" || key == "device" {
                        let iface = parse_toml_string(val)?;
                        if let Some(z) = cfg.zones.iter_mut().find(|z| z.name == "lan") {
                            if !z.interfaces.contains(&iface) {
                                z.interfaces.push(iface);
                            }
                        }
                    }
                }
                Section::WanInstance => {
                    if key == "device" || key == "ifname" {
                        let iface = parse_toml_string(val)?;
                        if !iface.is_empty() && !wan_ifaces_from_wan_tables.contains(&iface) {
                            wan_ifaces_from_wan_tables.push(iface);
                        }
                    }
                }
                Section::Zone(idx) => {
                    let z = &mut custom_zones[idx];
                    match key {
                        "name" => z.name = parse_toml_string(val)?,
                        "interfaces" | "devices" => z.interfaces = parse_toml_str_array(val, lineno)?,
                        "input" => {
                            z.input = Policy::parse(&parse_toml_string(val)?)
                                .ok_or_else(|| format!("line {}: invalid policy", lineno + 1))?;
                        }
                        "output" => {
                            z.output = Policy::parse(&parse_toml_string(val)?)
                                .ok_or_else(|| format!("line {}: invalid policy", lineno + 1))?;
                        }
                        "forward" => {
                            z.forward = Policy::parse(&parse_toml_string(val)?)
                                .ok_or_else(|| format!("line {}: invalid policy", lineno + 1))?;
                        }
                        "masq" => z.masq = parse_toml_bool(val, lineno)?,
                        "masq6" => z.masq6 = parse_toml_bool(val, lineno)?,
                        "mtu_fix" => z.mtu_fix = parse_toml_bool(val, lineno)?,
                        "fullcone" => z.fullcone = parse_toml_bool(val, lineno)?,
                        "anti_spoof" => z.anti_spoof = parse_toml_bool(val, lineno)?,
                        "isolate_clients" => z.isolate_clients = parse_toml_bool(val, lineno)?,
                        "allow_dhcp_dns_input" => {
                            z.allow_dhcp_dns_input = parse_toml_bool(val, lineno)?;
                        }
                        _ => {}
                    }
                }
                Section::Forwarding(idx) => {
                    let f = &mut custom_fwds[idx];
                    match key {
                        "src" => f.src = parse_toml_string(val)?,
                        "dest" => f.dest = parse_toml_string(val)?,
                        "enabled" => f.enabled = parse_toml_bool(val, lineno)?,
                        _ => {}
                    }
                }
                Section::PortForward(idx) => {
                    let pf = &mut cfg.port_forwards[idx];
                    match key {
                        "name" => pf.name = parse_toml_string(val)?,
                        "enabled" => pf.enabled = parse_toml_bool(val, lineno)?,
                        "src_zone" => pf.src_zone = parse_toml_string(val)?,
                        "proto" => {
                            pf.proto = Proto::parse(&parse_toml_string(val)?)
                                .ok_or_else(|| format!("line {}: invalid proto", lineno + 1))?;
                        }
                        "src_dport" | "ext_port" => pf.src_dport = unquote_or_raw(val),
                        "dest_ip" | "int_ip" => pf.dest_ip = parse_toml_string(val)?,
                        "dest_port" | "int_port" => pf.dest_port = Some(unquote_or_raw(val)),
                        "reflection" | "hairpin" => pf.reflection = parse_toml_bool(val, lineno)?,
                        _ => {}
                    }
                }
                Section::GamingClient(idx) => {
                    let gc = &mut cfg.gaming_clients[idx];
                    match key {
                        "name" => gc.name = parse_toml_string(val)?,
                        "mac" => gc.mac = Some(parse_toml_string(val)?),
                        "ipv4" | "ip" => gc.ipv4 = Some(parse_toml_string(val)?),
                        "ipv6" => gc.ipv6 = Some(parse_toml_string(val)?),
                        "queue" => gc.queue = parse_toml_u64(val, lineno)? as u8,
                        "dscp" => gc.dscp = Some(parse_toml_string(val)?),
                        _ => {}
                    }
                }
                Section::HqosRule(idx) => {
                    let hr = &mut cfg.hqos_rules[idx];
                    match key {
                        "name" => hr.name = parse_toml_string(val)?,
                        "enabled" => hr.enabled = parse_toml_bool(val, lineno)?,
                        "family" => {
                            hr.family = Family::parse(&parse_toml_string(val)?)
                                .ok_or_else(|| format!("line {}: invalid family", lineno + 1))?;
                        }
                        "proto" => {
                            hr.proto = Proto::parse(&parse_toml_string(val)?)
                                .ok_or_else(|| format!("line {}: invalid proto", lineno + 1))?;
                        }
                        "src_ip" => hr.src_ip = Some(parse_toml_string(val)?),
                        "dst_ip" => hr.dst_ip = Some(parse_toml_string(val)?),
                        "src_port" => hr.src_port = Some(unquote_or_raw(val)),
                        "dst_port" => hr.dst_port = Some(unquote_or_raw(val)),
                        "target" | "queue" => hr.target = unquote_or_raw(val),
                        "dscp" | "set_dscp" => hr.set_dscp = Some(parse_toml_string(val)?),
                        _ => {}
                    }
                }
                Section::CustomRule(idx) => {
                    let cr = &mut cfg.custom_rules[idx];
                    match key {
                        "name" => cr.name = parse_toml_string(val)?,
                        "enabled" => cr.enabled = parse_toml_bool(val, lineno)?,
                        "chain" => cr.chain = parse_toml_string(val)?,
                        "src_zone" => cr.src_zone = Some(parse_toml_string(val)?),
                        "dest_zone" => cr.dest_zone = Some(parse_toml_string(val)?),
                        "family" => {
                            cr.family = Family::parse(&parse_toml_string(val)?)
                                .ok_or_else(|| format!("line {}: invalid family", lineno + 1))?;
                        }
                        "proto" => {
                            cr.proto = Proto::parse(&parse_toml_string(val)?)
                                .ok_or_else(|| format!("line {}: invalid proto", lineno + 1))?;
                        }
                        "src_ip" => cr.src_ip = Some(parse_toml_string(val)?),
                        "dst_ip" => cr.dst_ip = Some(parse_toml_string(val)?),
                        "dst_port" => cr.dst_port = Some(unquote_or_raw(val)),
                        "target" | "action" => {
                            cr.target = Policy::parse(&parse_toml_string(val)?)
                                .ok_or_else(|| format!("line {}: invalid target", lineno + 1))?;
                        }
                        _ => {}
                    }
                }
                Section::Root | Section::Other => {}
            }
        }

        if !custom_zones.is_empty() {
            cfg.zones = custom_zones;
        }
        if !custom_fwds.is_empty() {
            cfg.forwardings = custom_fwds;
        }
        if !wan_ifaces_from_wan_tables.is_empty() {
            if let Some(wan) = cfg.zones.iter_mut().find(|z| z.name == "wan") {
                for ifn in wan_ifaces_from_wan_tables {
                    if !wan.interfaces.contains(&ifn) {
                        wan.interfaces.push(ifn);
                    }
                }
            }
        }

        Ok(cfg)
    }

    pub fn write_summary_json(&self, w: &mut JsonWriter) {
        w.begin_obj();
        w.kv_str("table", &self.table_name);
        w.kv_bool("flow_offloading", self.flow_offloading);
        w.kv_bool("flow_offloading_hw", self.flow_offloading_hw);
        w.kv_u64("fullcone", self.fullcone_mode.as_u8() as u64);
        w.kv_str("fullcone_mode", self.fullcone_mode.as_str());
        w.kv_bool("mss_clamping", self.mss_clamping);
        w.kv_bool("anti_spoof", self.anti_spoof);
        w.kv_bool("syn_flood_protect", self.syn_flood_protect);
        w.kv_u64("zones", self.zones.len() as u64);
        w.kv_u64("port_forwards", self.port_forwards.len() as u64);
        w.kv_u64("gaming_clients", self.gaming_clients.len() as u64);
        w.kv_u64("hqos_rules", self.hqos_rules.len() as u64);
        w.kv_bool("proxy_bypass_enabled", self.proxy_bypass.enabled);
        w.end_obj();
    }
}

fn map_uci_network_to_iface(net: &str) -> String {
    match net {
        "lan" => "br-lan".to_string(),
        "wan" | "wan6" => "pon".to_string(),
        "guest" => "br-guest".to_string(),
        "iot" => "br-iot".to_string(),
        other => other.to_string(),
    }
}

fn parse_bool_loose(s: &str) -> Option<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_dq = false;
    let mut in_sq = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_dq && ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' && !in_sq {
            in_dq = !in_dq;
        } else if ch == '\'' && !in_dq {
            in_sq = !in_sq;
        } else if ch == '#' && !in_dq && !in_sq {
            return &line[..idx];
        }
    }
    line
}

fn unquote_or_raw(val: &str) -> String {
    parse_toml_string(val).unwrap_or_else(|_| val.trim().to_string())
}

fn parse_toml_string(val: &str) -> Result<String, String> {
    let t = val.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        let inner = &t[1..t.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('r') => out.push('\r'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => out.push(other),
                    None => break,
                }
            } else {
                out.push(c);
            }
        }
        Ok(out)
    } else if t.len() >= 2 && t.starts_with('\'') && t.ends_with('\'') {
        Ok(t[1..t.len() - 1].to_string())
    } else {
        Ok(t.to_string())
    }
}

fn parse_toml_bool(val: &str, lineno: usize) -> Result<bool, String> {
    parse_bool_loose(&unquote_or_raw(val))
        .ok_or_else(|| format!("line {}: invalid boolean '{val}'", lineno + 1))
}

fn parse_toml_u64(val: &str, lineno: usize) -> Result<u64, String> {
    let s = unquote_or_raw(val).replace('_', "");
    let res = if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
    } else {
        s.parse::<u64>()
    };
    res.map_err(|_| format!("line {}: invalid integer '{val}'", lineno + 1))
}

fn parse_toml_str_array(val: &str, lineno: usize) -> Result<Vec<String>, String> {
    let t = val.trim();
    if !t.starts_with('[') || !t.ends_with(']') {
        return Err(format!("line {}: expected array '[...]'", lineno + 1));
    }
    let inner = t[1..t.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_dq = false;
    let mut in_sq = false;
    let mut esc = false;
    for ch in inner.chars() {
        if esc {
            cur.push(ch);
            esc = false;
            continue;
        }
        if in_dq && ch == '\\' {
            cur.push(ch);
            esc = true;
            continue;
        }
        if ch == '"' && !in_sq {
            in_dq = !in_dq;
            cur.push(ch);
        } else if ch == '\'' && !in_dq {
            in_sq = !in_sq;
            cur.push(ch);
        } else if ch == ',' && !in_dq && !in_sq {
            let item = cur.trim();
            if !item.is_empty() {
                out.push(parse_toml_string(item)?);
            }
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    let item = cur.trim();
    if !item.is_empty() {
        out.push(parse_toml_string(item)?);
    }
    Ok(out)
}

fn parse_toml_u16_array(val: &str, lineno: usize) -> Result<Vec<u16>, String> {
    let strs = parse_toml_str_array(val, lineno)?;
    let mut out = Vec::with_capacity(strs.len());
    for s in strs {
        let v: u16 = s
            .parse()
            .map_err(|_| format!("line {}: invalid u16 '{s}'", lineno + 1))?;
        out.push(v);
    }
    Ok(out)
}
