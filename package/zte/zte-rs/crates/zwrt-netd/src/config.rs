// SPDX-License-Identifier: GPL-2.0-only
//! Network, Multi-WAN, VLAN, bridge, and TUN-XDP turbo configuration loader
//! for `zwrt-netd` (supports `/etc/zwrt/config.toml` + OpenWrt UCI fallback).

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};
use zte_sys::sysfs::resolve_path;
use zte_sys::uci::UciPackage;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/zwrt/config.toml";
pub const DEFAULT_STATE_PATH: &str = "/run/zwrt/net-state.json";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MultiWanMode {
    Failover,
    Balanced,
    Policy,
}

impl MultiWanMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            MultiWanMode::Failover => "failover",
            MultiWanMode::Balanced => "balanced",
            MultiWanMode::Policy => "policy",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "balanced" | "balance" | "ecmp" => MultiWanMode::Balanced,
            "policy" | "pbr" => MultiWanMode::Policy,
            _ => MultiWanMode::Failover,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WanProto {
    Dhcp,
    Pppoe,
    Static,
    Dhcpv6,
}

impl WanProto {
    pub fn as_str(&self) -> &'static str {
        match self {
            WanProto::Dhcp => "dhcp",
            WanProto::Pppoe => "pppoe",
            WanProto::Static => "static",
            WanProto::Dhcpv6 => "dhcpv6",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "pppoe" => WanProto::Pppoe,
            "static" => WanProto::Static,
            "dhcpv6" | "dhcp6" => WanProto::Dhcpv6,
            _ => WanProto::Dhcp,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeCfg {
    pub name: String,
    pub ports: Vec<String>,
    pub ipv4: Option<Ipv4Addr>,
    pub prefix_v4: u8,
    pub ipv6: Option<Ipv6Addr>,
    pub prefix_v6: u8,
    pub mtu: Option<u32>,
    pub stp: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VlanCfg {
    pub name: String,
    pub parent: String,
    pub vlan_id: u16,
    pub mtu: Option<u32>,
}

/// Extract the base physical netdev name from a WAN interface name
/// (e.g. `"lan1.41"` -> `"lan1"`, `"pon.41"` -> `"pon"`, `"eth0.100"` -> `"eth0"`, `"lan5"` -> `"lan5"`).
pub fn wan_base_device(ifname: &str) -> &str {
    if !ifname.contains('-') {
        if let Some((base, vid)) = ifname.rsplit_once('.') {
            if !base.is_empty() && !vid.is_empty() && vid.bytes().all(|b| b.is_ascii_digit()) {
                return base;
            }
        }
    }
    ifname
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WanCfg {
    pub name: String,
    pub ifname: String,
    pub vlan_id: Option<u16>,
    pub wan_id: u32,
    pub proto: WanProto,
    pub table_id: u32,
    pub metric: u32,
    pub weight: u8,
    pub priority: u32,
    pub ipv4: Option<Ipv4Addr>,
    pub prefix_v4: u8,
    pub gateway_v4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub prefix_v6: u8,
    pub dns: Vec<String>,
    pub mtu: Option<u32>,
    pub pppoe_user: Option<String>,
    pub pppoe_pass: Option<String>,
    pub pppoe_service: Option<String>,
    pub probe_targets: Vec<String>,
    pub fwmark: Option<u32>,
    pub enabled: bool,
}

impl WanCfg {
    /// Base physical netdev (`lan1.41` -> `lan1`, `pon` -> `pon`).
    pub fn base_device(&self) -> &str {
        wan_base_device(&self.ifname)
    }

    /// Logical PPP interface name created by `pppd` for this WAN (`pppoe-wan` for unit 0,
    /// `pppoe-<name>` or `ppp<wan_id>` for additional WANs).
    pub fn ppp_ifname(&self) -> String {
        if self.wan_id == 0 {
            "pppoe-wan".to_string()
        } else {
            let cand = format!("pppoe-{}", self.name);
            if cand.len() <= 15 {
                cand
            } else {
                format!("ppp{}", self.wan_id)
            }
        }
    }

    /// Effective L3 interface for routing & probing (`ppp_ifname()` for PPPoE, `ifname` otherwise).
    pub fn l3_ifname(&self) -> String {
        if self.proto == WanProto::Pppoe {
            self.ppp_ifname()
        } else {
            self.ifname.clone()
        }
    }

    pub fn default_primary() -> Self {
        Self {
            name: "wan0".to_string(),
            ifname: "pon".to_string(),
            vlan_id: None,
            wan_id: 0,
            proto: WanProto::Dhcp,
            table_id: 100,
            metric: 10,
            weight: 10,
            priority: 100,
            ipv4: None,
            prefix_v4: 24,
            gateway_v4: None,
            ipv6: None,
            prefix_v6: 64,
            dns: vec!["223.5.5.5".to_string(), "119.29.29.29".to_string()],
            mtu: Some(1500),
            pppoe_user: None,
            pppoe_pass: None,
            pppoe_service: None,
            probe_targets: vec!["223.5.5.5:53".to_string(), "119.29.29.29:53".to_string()],
            fwmark: Some(0x100),
            enabled: true,
        }
    }

    pub fn default_secondary() -> Self {
        Self {
            name: "wan1".to_string(),
            ifname: "lan1".to_string(),
            vlan_id: None,
            wan_id: 1,
            proto: WanProto::Dhcp,
            table_id: 101,
            metric: 20,
            weight: 10,
            priority: 101,
            ipv4: None,
            prefix_v4: 24,
            gateway_v4: None,
            ipv6: None,
            prefix_v6: 64,
            dns: vec!["114.114.114.114".to_string(), "1.1.1.1".to_string()],
            mtu: Some(1500),
            pppoe_user: None,
            pppoe_pass: None,
            pppoe_service: None,
            probe_targets: vec!["114.114.114.114:53".to_string(), "1.1.1.1:53".to_string()],
            fwmark: Some(0x200),
            enabled: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiWanCfg {
    pub mode: MultiWanMode,
    pub probe_interval_ms: u64,
    pub probe_timeout_ms: u64,
    pub fail_threshold: u32,
    pub recover_threshold: u32,
}

impl Default for MultiWanCfg {
    fn default() -> Self {
        // 150ms interval x 3 consecutive failures = 450ms (< 500ms SLA)
        Self {
            mode: MultiWanMode::Failover,
            probe_interval_ms: 150,
            probe_timeout_ms: 120,
            fail_threshold: 3,
            recover_threshold: 3,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TurboCfg {
    pub enabled: bool,
    pub auto_discover: bool,
    pub route_fib: bool,
    pub lan_dev: String,
    pub fakeip4: String,
    pub fakeip6: String,
    pub npu_irq_cpu: u32,
    pub wifi_irq_cpu: u32,
    pub ipsec_irq_cpu: u32,
}

impl Default for TurboCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            auto_discover: true,
            route_fib: true,
            lan_dev: "br-lan".to_string(),
            fakeip4: "198.18.0.0/15".to_string(),
            fakeip6: "fc00::/18".to_string(),
            npu_irq_cpu: 0,
            wifi_irq_cpu: 1,
            ipsec_irq_cpu: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetConfig {
    pub bridges: Vec<BridgeCfg>,
    pub vlans: Vec<VlanCfg>,
    pub wans: Vec<WanCfg>,
    pub multiwan: MultiWanCfg,
    pub turbo: TurboCfg,
}

impl Default for NetConfig {
    fn default() -> Self {
        Self {
            bridges: vec![BridgeCfg {
                name: "br-lan".to_string(),
                ports: vec![
                    "lan1".to_string(),
                    "lan2".to_string(),
                    "lan3".to_string(),
                    "lan4".to_string(),
                    "lan5".to_string(),
                ],
                ipv4: Some(Ipv4Addr::new(192, 168, 1, 1)),
                prefix_v4: 24,
                ipv6: Some(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
                prefix_v6: 64,
                mtu: Some(1500),
                stp: false,
            }],
            vlans: Vec::new(),
            wans: vec![WanCfg::default_primary(), WanCfg::default_secondary()],
            multiwan: MultiWanCfg::default(),
            turbo: TurboCfg::default(),
        }
    }
}

/// Load configuration from `/etc/zwrt/config.toml`, falling back to OpenWrt UCI
/// `/etc/config/network`, and finally built-in G100S/G100P defaults.
pub fn load_config(custom_path: Option<&str>) -> NetConfig {
    let path = match custom_path {
        Some(p) => std::path::PathBuf::from(p),
        None => resolve_path(DEFAULT_CONFIG_PATH),
    };
    if let Ok(text) = fs::read_to_string(&path) {
        return parse_toml_config(&text);
    }
    if let Some(uci_pkg) = UciPackage::load("network") {
        return from_uci_network(&uci_pkg);
    }
    NetConfig::default()
}

/// Minimal zero-dep TOML section parser tailored for `config.toml`.
pub fn parse_toml_config(text: &str) -> NetConfig {
    let mut sections: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut cur_sec = String::new();

    for raw_line in text.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            cur_sec = line
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim()
                .to_string();
            sections.entry(cur_sec.clone()).or_default();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            sections
                .entry(cur_sec.clone())
                .or_default()
                .insert(k.trim().to_string(), v.trim().to_string());
        }
    }

    let mut cfg = NetConfig::default();

    // Parse [lan]
    if let Some(lan) = sections.get("lan") {
        if let Some(br) = cfg.bridges.first_mut() {
            if let Some(name) = lan.get("bridge").or_else(|| lan.get("device")) {
                let s = unquote(name);
                if !s.is_empty() {
                    br.name = s;
                }
            }
            if let Some(ports) = lan.get("ports") {
                let list = parse_str_array(ports);
                if !list.is_empty() {
                    br.ports = list;
                }
            }
            let mask_pfx = lan
                .get("netmask")
                .and_then(|v| netmask_to_prefix(&unquote(v)));
            if let Some(cidr_val) = lan.get("cidr") {
                if let Some((ip, pfx)) =
                    parse_cidr_v4(&unquote(cidr_val), mask_pfx.unwrap_or(br.prefix_v4))
                {
                    br.ipv4 = Some(ip);
                    br.prefix_v4 = pfx;
                }
            } else if let Some(ip_val) = lan.get("ipv4").or_else(|| lan.get("ipaddr")) {
                if let Some((ip, pfx)) =
                    parse_cidr_v4(&unquote(ip_val), mask_pfx.unwrap_or(br.prefix_v4))
                {
                    br.ipv4 = Some(ip);
                    br.prefix_v4 = pfx;
                }
            } else if let Some(pfx) = mask_pfx {
                br.prefix_v4 = pfx;
            }
            if let Some(cidr6) = lan.get("ipv6").or_else(|| lan.get("ipv6_ula")) {
                if let Some((ip6, pfx6)) = parse_cidr_v6(&unquote(cidr6), br.prefix_v6) {
                    br.ipv6 = Some(ip6);
                    br.prefix_v6 = pfx6;
                }
            }
            if let Some(mtu) = lan.get("mtu").and_then(|v| v.parse::<u32>().ok()) {
                br.mtu = Some(mtu);
            }
            if let Some(stp) = lan.get("stp").and_then(|v| parse_bool(v)) {
                br.stp = stp;
            }
        }
    }

    // Parse [vlan.*]
    for (sec_name, kv) in &sections {
        if let Some(vname) = sec_name.strip_prefix("vlan.") {
            let parent = kv
                .get("parent")
                .or_else(|| kv.get("device"))
                .map(|v| unquote(v))
                .unwrap_or_default();
            let vlan_id = kv
                .get("id")
                .or_else(|| kv.get("vlan_id"))
                .and_then(|v| v.parse::<u16>().ok())
                .unwrap_or(0);
            if !parent.is_empty() && (1..=4094).contains(&vlan_id) {
                let name = kv
                    .get("name")
                    .map(|v| unquote(v))
                    .unwrap_or_else(|| format!("{parent}.{vlan_id}"));
                let mtu = kv.get("mtu").and_then(|v| v.parse::<u32>().ok());
                cfg.vlans.push(VlanCfg {
                    name: if name.is_empty() {
                        vname.to_string()
                    } else {
                        name
                    },
                    parent,
                    vlan_id,
                    mtu,
                });
            }
        }
    }

    // Parse [wan.*]
    let mut parsed_wans = Vec::new();
    let mut wan_mw_mode: Option<MultiWanMode> = None;
    let mut wan_mw_interval: Option<u64> = None;
    let mut wan_mw_threshold: Option<u32> = None;

    for (sec_name, kv) in &sections {
        if let Some(wname) = sec_name.strip_prefix("wan.") {
            let idx = parsed_wans.len() as u32;
            let raw_ifname = kv
                .get("ifname")
                .or_else(|| kv.get("device"))
                .map(|v| unquote(v))
                .unwrap_or_else(|| if idx == 0 { "pon" } else { "lan1" }.to_string());
            let proto = kv
                .get("proto")
                .map(|v| WanProto::parse(&unquote(v)))
                .unwrap_or(WanProto::Dhcp);
            let wan_id = kv
                .get("wan_id")
                .or_else(|| kv.get("wanid"))
                .and_then(|v| unquote(v).parse::<u32>().ok())
                .unwrap_or(idx);
            let table_id = kv
                .get("table")
                .or_else(|| kv.get("table_id"))
                .and_then(|v| unquote(v).parse::<u32>().ok())
                .unwrap_or(100 + idx);
            let metric = kv
                .get("metric")
                .and_then(|v| unquote(v).parse::<u32>().ok())
                .unwrap_or(10 + idx * 10);
            let weight = kv
                .get("weight")
                .and_then(|v| unquote(v).parse::<u8>().ok())
                .unwrap_or(10)
                .max(1);
            let priority = kv
                .get("priority")
                .and_then(|v| unquote(v).parse::<u32>().ok())
                .unwrap_or(100 + idx);
            let wan_mask_pfx = kv
                .get("netmask")
                .and_then(|v| netmask_to_prefix(&unquote(v)));
            let (ipv4, prefix_v4) = kv
                .get("ipv4")
                .or_else(|| kv.get("ipaddr"))
                .and_then(|v| {
                    let u = unquote(v);
                    if u.is_empty() {
                        None
                    } else {
                        parse_cidr_v4(&u, wan_mask_pfx.unwrap_or(24))
                    }
                })
                .map(|(ip, p)| (Some(ip), p))
                .unwrap_or((None, wan_mask_pfx.unwrap_or(24)));
            let gateway_v4 = kv
                .get("gateway")
                .or_else(|| kv.get("gateway_v4"))
                .and_then(|v| unquote(v).parse::<Ipv4Addr>().ok());
            let (ipv6, prefix_v6) = kv
                .get("ipv6")
                .and_then(|v| parse_cidr_v6(&unquote(v), 64))
                .map(|(ip, p)| (Some(ip), p))
                .unwrap_or((None, 64));
            let dns = kv
                .get("dns")
                .map(|v| parse_str_array(v))
                .unwrap_or_else(|| vec!["223.5.5.5".to_string()]);
            let probe_targets = kv
                .get("probe_targets")
                .map(|v| parse_str_array(v))
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| vec!["223.5.5.5:53".to_string(), "119.29.29.29:53".to_string()]);
            let mtu = kv.get("mtu").and_then(|v| unquote(v).parse::<u32>().ok());
            let fwmark = kv.get("fwmark").and_then(|v| parse_u32_hex_or_dec(v));
            let enabled = kv
                .get("enabled")
                .and_then(|v| parse_bool(v))
                .unwrap_or(true);

            // Honor explicit `[wan.*] vlan_id` (int or quoted string; 0/empty = untagged)
            // or dotted `<parent>.<vid>` subinterface
            let mut ifname = raw_ifname;
            let mut resolved_vlan_id: Option<u16> = None;
            if let Some(vid) = kv
                .get("vlan_id")
                .and_then(|v| unquote(v).parse::<u16>().ok())
                .filter(|&v| (1..=4094).contains(&v))
            {
                resolved_vlan_id = Some(vid);
                let expected_suffix = format!(".{vid}");
                let (parent, subif) = if ifname.ends_with(&expected_suffix) {
                    let p = ifname
                        .strip_suffix(&expected_suffix)
                        .unwrap_or(&ifname)
                        .to_string();
                    (p, ifname.clone())
                } else {
                    let p = ifname.clone();
                    let s = format!("{p}.{vid}");
                    (p, s)
                };
                if !cfg.vlans.iter().any(|v| v.name == subif) {
                    cfg.vlans.push(VlanCfg {
                        name: subif.clone(),
                        parent,
                        vlan_id: vid,
                        mtu,
                    });
                }
                ifname = subif;
            } else if let Some((parent, vid_str)) = ifname.split_once('.') {
                if let Ok(vid) = vid_str.parse::<u16>() {
                    if (1..=4094).contains(&vid) {
                        resolved_vlan_id = Some(vid);
                        if !cfg.vlans.iter().any(|v| v.name == ifname) {
                            cfg.vlans.push(VlanCfg {
                                name: ifname.clone(),
                                parent: parent.to_string(),
                                vlan_id: vid,
                                mtu,
                            });
                        }
                    }
                }
            }

            // Capture Multi-WAN settings emitted inside `[wan.*]` by build-rootfs.sh & zwrt-txcfg
            if enabled {
                if let Some(fm) = kv.get("failover_mode") {
                    let parsed_mode = MultiWanMode::parse(&unquote(fm));
                    if wan_mw_mode.is_none() || parsed_mode != MultiWanMode::Failover {
                        wan_mw_mode = Some(parsed_mode);
                    }
                }
                if let Some(iv) = kv
                    .get("probe_interval_ms")
                    .and_then(|v| v.parse::<u64>().ok())
                {
                    let clamped = iv.clamp(25, 10_000);
                    wan_mw_interval = Some(match wan_mw_interval {
                        Some(cur) => cur.min(clamped),
                        None => clamped,
                    });
                }
                if let Some(th) = kv
                    .get("failover_threshold")
                    .or_else(|| kv.get("fail_threshold"))
                    .and_then(|v| v.parse::<u32>().ok())
                {
                    let clamped = th.clamp(1, 20);
                    wan_mw_threshold = Some(match wan_mw_threshold {
                        Some(cur) => cur.min(clamped),
                        None => clamped,
                    });
                }
            }

            parsed_wans.push(WanCfg {
                name: wname.to_string(),
                ifname,
                vlan_id: resolved_vlan_id,
                wan_id,
                proto,
                table_id,
                metric,
                weight,
                priority,
                ipv4,
                prefix_v4,
                gateway_v4,
                ipv6,
                prefix_v6,
                dns,
                mtu,
                pppoe_user: kv
                    .get("username")
                    .or_else(|| kv.get("pppoe_user"))
                    .map(|v| unquote(v))
                    .filter(|s| !s.is_empty()),
                pppoe_pass: kv
                    .get("password")
                    .or_else(|| kv.get("pppoe_pass"))
                    .map(|v| unquote(v))
                    .filter(|s| !s.is_empty()),
                pppoe_service: kv
                    .get("service")
                    .or_else(|| kv.get("pppoe_service"))
                    .map(|v| unquote(v))
                    .filter(|s| !s.is_empty()),
                probe_targets,
                fwmark,
                enabled,
            });
        }
    }
    if !parsed_wans.is_empty() {
        cfg.wans = parsed_wans;
    }

    // Apply `[wan.*]` failover/probe defaults first; explicit `[multiwan]` section overrides below
    if let Some(mode) = wan_mw_mode {
        cfg.multiwan.mode = mode;
    }
    if let Some(iv) = wan_mw_interval {
        cfg.multiwan.probe_interval_ms = iv;
    }
    if let Some(th) = wan_mw_threshold {
        cfg.multiwan.fail_threshold = th;
    }

    // Parse [multiwan]
    if let Some(mw) = sections.get("multiwan") {
        if let Some(mode) = mw.get("mode") {
            cfg.multiwan.mode = MultiWanMode::parse(&unquote(mode));
        }
        if let Some(v) = mw.get("probe_interval_ms").and_then(|v| v.parse::<u64>().ok()) {
            cfg.multiwan.probe_interval_ms = v.clamp(25, 10_000);
        }
        if let Some(v) = mw.get("probe_timeout_ms").and_then(|v| v.parse::<u64>().ok()) {
            cfg.multiwan.probe_timeout_ms = v.clamp(20, 5_000);
        }
        if let Some(v) = mw.get("fail_threshold").and_then(|v| v.parse::<u32>().ok()) {
            cfg.multiwan.fail_threshold = v.clamp(1, 20);
        }
        if let Some(v) = mw.get("recover_threshold").and_then(|v| v.parse::<u32>().ok()) {
            cfg.multiwan.recover_threshold = v.clamp(1, 20);
        }
    }

    // Parse [turbo]
    if let Some(tb) = sections.get("turbo") {
        if let Some(b) = tb.get("enabled").and_then(|v| parse_bool(v)) {
            cfg.turbo.enabled = b;
        }
        if let Some(b) = tb.get("auto_discover").and_then(|v| parse_bool(v)) {
            cfg.turbo.auto_discover = b;
        }
        if let Some(b) = tb.get("route_fib").and_then(|v| parse_bool(v)) {
            cfg.turbo.route_fib = b;
        }
        if let Some(s) = tb.get("lan_dev") {
            cfg.turbo.lan_dev = unquote(s);
        }
        if let Some(s) = tb.get("fakeip4") {
            cfg.turbo.fakeip4 = unquote(s);
        }
        if let Some(s) = tb.get("fakeip6") {
            cfg.turbo.fakeip6 = unquote(s);
        }
        if let Some(v) = tb.get("npu_irq_cpu").and_then(|v| v.parse::<u32>().ok()) {
            cfg.turbo.npu_irq_cpu = v;
        }
        if let Some(v) = tb.get("wifi_irq_cpu").and_then(|v| v.parse::<u32>().ok()) {
            cfg.turbo.wifi_irq_cpu = v;
        }
        if let Some(v) = tb.get("ipsec_irq_cpu").and_then(|v| v.parse::<u32>().ok()) {
            cfg.turbo.ipsec_irq_cpu = v;
        }
    }

    cfg
}

pub fn from_uci_network(pkg: &UciPackage) -> NetConfig {
    let mut cfg = NetConfig::default();
    if let Some(lan) = pkg.section_by_name("lan") {
        if let Some(ip) = lan.get("ipaddr").and_then(|s| s.parse::<Ipv4Addr>().ok()) {
            let pfx = lan
                .get("netmask")
                .and_then(|m| m.parse::<Ipv4Addr>().ok())
                .map(|m| u32::from(m).count_ones() as u8)
                .unwrap_or(24);
            if let Some(br) = cfg.bridges.first_mut() {
                br.ipv4 = Some(ip);
                br.prefix_v4 = pfx;
            }
        }
    }
    for dev in pkg.sections_by_type("device") {
        if dev.get("type") == Some("bridge") && dev.get("name") == Some("br-lan") {
            let ports = dev.get_list("ports");
            if !ports.is_empty() {
                if let Some(br) = cfg.bridges.first_mut() {
                    br.ports = ports.to_vec();
                }
            }
        }
    }
    let mut wans = Vec::new();
    for sec in pkg.sections_by_type("interface") {
        let name = match sec.name.as_deref() {
            Some(n) if n.starts_with("wan") && n != "wan6" => n,
            _ => continue,
        };
        let idx = wans.len() as u32;
        let ifname = sec
            .get("device")
            .or_else(|| sec.get("ifname"))
            .unwrap_or("pon")
            .to_string();
        let proto = sec.get("proto").map(WanProto::parse).unwrap_or(WanProto::Dhcp);
        let ipv4 = sec.get("ipaddr").and_then(|s| s.parse::<Ipv4Addr>().ok());
        let gateway_v4 = sec.get("gateway").and_then(|s| s.parse::<Ipv4Addr>().ok());
        let prefix_v4 = sec
            .get("netmask")
            .and_then(|m| m.parse::<Ipv4Addr>().ok())
            .map(|m| u32::from(m).count_ones() as u8)
            .unwrap_or(24);
        let uci_vlan_id = ifname
            .split_once('.')
            .and_then(|(_, vid)| vid.parse::<u16>().ok())
            .filter(|&v| (1..=4094).contains(&v));
        wans.push(WanCfg {
            name: name.to_string(),
            ifname,
            vlan_id: uci_vlan_id,
            wan_id: idx,
            proto,
            table_id: 100 + idx,
            metric: 10 + idx * 10,
            weight: 10,
            priority: 100 + idx,
            ipv4,
            prefix_v4,
            gateway_v4,
            ipv6: None,
            prefix_v6: 64,
            dns: vec!["223.5.5.5".to_string()],
            mtu: sec.get("mtu").and_then(|s| s.parse::<u32>().ok()),
            pppoe_user: sec.get("username").map(|s| s.to_string()),
            pppoe_pass: sec.get("password").map(|s| s.to_string()),
            pppoe_service: sec.get("service").map(|s| s.to_string()),
            probe_targets: vec!["223.5.5.5:53".to_string(), "119.29.29.29:53".to_string()],
            fwmark: Some(0x100 << idx),
            enabled: true,
        });
    }
    if !wans.is_empty() {
        cfg.wans = wans;
    }
    cfg
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let bytes = line.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match b {
            b'\\' if in_double => escaped = true,
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single && !in_double => return &line[..i],
            _ => {}
        }
    }
    line
}

fn unquote(s: &str) -> String {
    let t = s.trim();
    if t.len() >= 2 && t.starts_with('\'') && t.ends_with('\'') {
        return t[1..t.len() - 1].to_string();
    }
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        let inner = &t[1..t.len() - 1];
        if !inner.contains('\\') {
            return inner.to_string();
        }
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('r') => out.push('\r'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        return out;
    }
    t.to_string()
}

fn parse_bool(s: &str) -> Option<bool> {
    match unquote(s).to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn parse_u32_hex_or_dec(s: &str) -> Option<u32> {
    let u = unquote(s);
    if let Some(hex) = u.strip_prefix("0x").or_else(|| u.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        u.parse::<u32>().ok()
    }
}

fn parse_str_array(s: &str) -> Vec<String> {
    let inner = s.trim().trim_start_matches('[').trim_end_matches(']');
    inner
        .split(',')
        .map(unquote)
        .filter(|item| !item.is_empty())
        .collect()
}

pub fn netmask_to_prefix(mask_str: &str) -> Option<u8> {
    let mask = mask_str.trim().parse::<Ipv4Addr>().ok()?;
    let bits = u32::from(mask);
    let pfx = bits.leading_ones() as u8;
    // Verify contiguous netmask bits (e.g. 255.255.255.0)
    let expected = if pfx == 0 {
        0u32
    } else {
        !0u32 << (32 - pfx)
    };
    if bits == expected {
        Some(pfx)
    } else {
        None
    }
}

pub fn parse_cidr_v4(s: &str, default_pfx: u8) -> Option<(Ipv4Addr, u8)> {
    if let Some((ip_s, p_s)) = s.split_once('/') {
        let ip = ip_s.trim().parse::<Ipv4Addr>().ok()?;
        let p = p_s.trim().parse::<u8>().ok()?;
        if p <= 32 {
            return Some((ip, p));
        }
        None
    } else {
        let ip = s.trim().parse::<Ipv4Addr>().ok()?;
        Some((ip, default_pfx))
    }
}

pub fn parse_cidr_v6(s: &str, default_pfx: u8) -> Option<(Ipv6Addr, u8)> {
    if let Some((ip_s, p_s)) = s.split_once('/') {
        let ip = ip_s.trim().parse::<Ipv6Addr>().ok()?;
        let p = p_s.trim().parse::<u8>().ok()?;
        if p <= 128 {
            return Some((ip, p));
        }
        None
    } else {
        let ip = s.trim().parse::<Ipv6Addr>().ok()?;
        Some((ip, default_pfx))
    }
}

// ============================================================================
// Live `/etc/zwrt/config.toml` mtime + content watcher (1s poll in daemon)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileStamp {
    pub modified: Option<SystemTime>,
    pub len: u64,
    pub content_hash: u64,
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

pub fn read_file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = fs::metadata(path).ok()?;
    let modified = meta.modified().ok();
    let len = meta.len();
    let content_hash = fs::read(path).map(|b| fnv1a_64(&b)).unwrap_or(0);
    Some(FileStamp {
        modified,
        len,
        content_hash,
    })
}

/// Polls `/etc/zwrt/config.toml` mtime, length, and content hash at a bounded interval (default 1s)
/// so edits committed from Cockpit trigger immediate live reload in `zwrt-netd daemon`.
pub struct ConfigWatcher {
    path: PathBuf,
    last_stamp: Option<FileStamp>,
    last_checked: Instant,
    poll_interval: Duration,
}

impl ConfigWatcher {
    pub fn new(path: PathBuf, poll_interval: Duration) -> Self {
        let last_stamp = read_file_stamp(&path);
        Self {
            path,
            last_stamp,
            last_checked: Instant::now(),
            poll_interval,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn last_stamp(&self) -> Option<&FileStamp> {
        self.last_stamp.as_ref()
    }

    /// Check immediately without waiting for `poll_interval`; returns `true` iff file changed.
    pub fn check_now(&mut self) -> bool {
        self.last_checked = Instant::now();
        let current = read_file_stamp(&self.path);
        if current != self.last_stamp {
            self.last_stamp = current;
            true
        } else {
            false
        }
    }

    /// Throttled check respecting `poll_interval` (e.g. 1 second in the 150ms daemon loop).
    pub fn poll_changed(&mut self) -> bool {
        if self.last_checked.elapsed() < self.poll_interval {
            return false;
        }
        self.check_now()
    }
}
