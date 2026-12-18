// SPDX-License-Identifier: GPL-2.0-only
//! Preflight safety validator detecting admin lockout, invalid CIDR/IP,
//! illegal 2.4 GHz >40 MHz bandwidth, dangerous WAN port conflicts, and unsafe CPU OPPs.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use zte_hal::{find_board, validate_cpu_freq_mhz, validate_lan_wan_split, BoardProfile};
use zte_sys::json::JsonWriter;

use crate::schema::ZwrtConfig;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IssueSeverity {
    Error,
    Warning,
}

impl IssueSeverity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidationIssue {
    pub code: String,
    pub path: String,
    pub severity: IssueSeverity,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PreflightReport {
    pub ok: bool,
    pub issues: Vec<ValidationIssue>,
}

impl PreflightReport {
    pub fn errors(&self) -> Vec<&ValidationIssue> {
        self.issues
            .iter()
            .filter(|i| i.severity == IssueSeverity::Error)
            .collect()
    }

    pub fn warnings(&self) -> Vec<&ValidationIssue> {
        self.issues
            .iter()
            .filter(|i| i.severity == IssueSeverity::Warning)
            .collect()
    }

    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.kv_bool("ok", self.ok);
        w.kv_u64("error_count", self.errors().len() as u64);
        w.kv_u64("warning_count", self.warnings().len() as u64);
        w.key_arr("issues");
        for issue in &self.issues {
            w.begin_obj();
            w.kv_str("code", &issue.code);
            w.kv_str("path", &issue.path);
            w.kv_str("severity", issue.severity.as_str());
            w.kv_str("message", &issue.message);
            w.end_obj();
        }
        w.end_arr();
        w.end_obj();
        w.into_string()
    }

    pub fn to_text(&self) -> String {
        if self.issues.is_empty() {
            return "PREFLIGHT OK (0 errors, 0 warnings)\n".to_string();
        }
        let mut out = format!(
            "PREFLIGHT {} ({} errors, {} warnings)\n",
            if self.ok { "OK" } else { "FAILED" },
            self.errors().len(),
            self.warnings().len()
        );
        for i in &self.issues {
            out.push_str(&format!(
                "  [{}] {} ({}): {}\n",
                i.severity.as_str().to_ascii_uppercase(),
                i.code,
                i.path,
                i.message
            ));
        }
        out
    }
}

fn push_err(issues: &mut Vec<ValidationIssue>, code: &str, path: &str, msg: impl Into<String>) {
    issues.push(ValidationIssue {
        code: code.to_string(),
        path: path.to_string(),
        severity: IssueSeverity::Error,
        message: msg.into(),
    });
}

fn push_warn(issues: &mut Vec<ValidationIssue>, code: &str, path: &str, msg: impl Into<String>) {
    issues.push(ValidationIssue {
        code: code.to_string(),
        path: path.to_string(),
        severity: IssueSeverity::Warning,
        message: msg.into(),
    });
}

/// Parse IPv4 CIDR like `192.168.1.1/24` and validate prefix length `8..=30`.
pub fn parse_ipv4_cidr(cidr: &str) -> Result<(Ipv4Addr, u8), String> {
    let (ip_s, pfx_s) = cidr
        .split_once('/')
        .ok_or_else(|| format!("invalid CIDR '{cidr}': missing '/prefix'"))?;
    let ip: Ipv4Addr = ip_s
        .parse()
        .map_err(|_| format!("invalid IPv4 address '{ip_s}' in CIDR '{cidr}'"))?;
    let prefix: u8 = pfx_s
        .parse()
        .map_err(|_| format!("invalid prefix length '{pfx_s}' in CIDR '{cidr}'"))?;
    if prefix == 0 || prefix > 32 {
        return Err(format!("CIDR prefix '/{prefix}' out of 1..=32 range"));
    }
    Ok((ip, prefix))
}

fn is_valid_netmask(mask: Ipv4Addr) -> bool {
    let bits = u32::from(mask);
    if bits == 0 || bits == u32::MAX {
        return false;
    }
    let inv = !bits;
    (inv & inv.wrapping_add(1)) == 0
}

/// Run full preflight validation resolving the board profile from `cfg.system.board`.
pub fn preflight_check(cfg: &ZwrtConfig) -> PreflightReport {
    let board = find_board(&cfg.system.board);
    preflight_check_for_board(cfg, board)
}

/// Run full preflight validation against an explicit optional hardware `BoardProfile`.
pub fn preflight_check_for_board(
    cfg: &ZwrtConfig,
    board: Option<&BoardProfile>,
) -> PreflightReport {
    let mut issues = Vec::new();

    // 1. Admin Lockout Detection
    if !cfg.system.admin_allow_lan {
        push_err(
            &mut issues,
            "ADMIN_LOCKOUT",
            "system.admin_allow_lan",
            "disabling LAN administrative access would lock out management",
        );
    }
    if cfg.firewall.lan_input != "accept" {
        push_err(
            &mut issues,
            "ADMIN_LOCKOUT",
            "firewall.lan_input",
            format!(
                "firewall.lan_input='{}' blocks SSH/Cockpit access from LAN (must be 'accept')",
                cfg.firewall.lan_input
            ),
        );
    }
    if !cfg.system.ssh_enabled && cfg.system.http_port == 0 {
        push_err(
            &mut issues,
            "ADMIN_LOCKOUT",
            "system.ssh_enabled",
            "both SSH and Cockpit HTTP management are disabled",
        );
    }
    if cfg.lan.ports.is_empty() && !cfg.wifi.values().any(|r| r.enabled) {
        push_err(
            &mut issues,
            "ADMIN_LOCKOUT",
            "lan.ports",
            "no LAN Ethernet ports and no active Wi-Fi radio remain (unreachable router)",
        );
    }
    if cfg.system.ssh_enabled && cfg.system.ssh_port == 0 {
        push_err(
            &mut issues,
            "INVALID_PORT",
            "system.ssh_port",
            "SSH port cannot be 0 when SSH is enabled",
        );
    }

    // 2. LAN IPv4 / CIDR / Netmask / DHCP Validation
    match parse_ipv4_cidr(&cfg.lan.cidr) {
        Ok((cidr_ip, prefix)) => {
            if cidr_ip.is_loopback() || cidr_ip.is_multicast() || cidr_ip.is_unspecified() {
                push_err(
                    &mut issues,
                    "INVALID_CIDR",
                    "lan.cidr",
                    format!("LAN IP '{cidr_ip}' cannot be loopback, multicast, or unspecified"),
                );
            }
            if !(8..=30).contains(&prefix) {
                push_err(
                    &mut issues,
                    "INVALID_CIDR",
                    "lan.cidr",
                    format!("LAN prefix '/{prefix}' must be within /8..=/30"),
                );
            }
            if let Ok(ip) = cfg.lan.ipaddr.parse::<Ipv4Addr>() {
                if ip != cidr_ip {
                    push_err(
                        &mut issues,
                        "CIDR_MISMATCH",
                        "lan.ipaddr",
                        format!(
                            "lan.ipaddr ('{}') disagrees with lan.cidr ('{}')",
                            cfg.lan.ipaddr, cfg.lan.cidr
                        ),
                    );
                }
            } else {
                push_err(
                    &mut issues,
                    "INVALID_IP",
                    "lan.ipaddr",
                    format!("invalid LAN IPv4 address '{}'", cfg.lan.ipaddr),
                );
            }
            if cfg.lan.dhcp_enabled {
                let host_bits = 32u32.saturating_sub(prefix as u32);
                let usable = (1u64 << host_bits).saturating_sub(2);
                if cfg.lan.dhcp_limit == 0 || (cfg.lan.dhcp_start as u64) + (cfg.lan.dhcp_limit as u64) > usable + 1 {
                    push_err(
                        &mut issues,
                        "INVALID_DHCP_POOL",
                        "lan.dhcp_limit",
                        format!(
                            "DHCP pool start={} limit={} exceeds /{} subnet capacity ({usable} hosts)",
                            cfg.lan.dhcp_start, cfg.lan.dhcp_limit, prefix
                        ),
                    );
                }
            }
        }
        Err(msg) => push_err(&mut issues, "INVALID_CIDR", "lan.cidr", msg),
    }

    match cfg.lan.netmask.parse::<Ipv4Addr>() {
        Ok(mask) if is_valid_netmask(mask) => {}
        _ => push_err(
            &mut issues,
            "INVALID_NETMASK",
            "lan.netmask",
            format!("invalid contiguous IPv4 netmask '{}'", cfg.lan.netmask),
        ),
    }

    if !cfg.lan.ipv6_ula.trim().is_empty() {
        let valid_v6 = cfg
            .lan
            .ipv6_ula
            .split_once('/')
            .and_then(|(ip_s, pfx_s)| {
                let addr = ip_s.parse::<Ipv6Addr>().ok()?;
                let pfx = pfx_s.parse::<u8>().ok()?;
                ((1..=128).contains(&pfx) && !addr.is_unspecified()).then_some(())
            })
            .is_some();
        if !valid_v6 {
            push_err(
                &mut issues,
                "INVALID_IPV6_ULA",
                "lan.ipv6_ula",
                format!(
                    "invalid IPv6 ULA CIDR '{}' (expected RFC 4193 hex prefix like 'fd00:2791:3300::/48')",
                    cfg.lan.ipv6_ula
                ),
            );
        }
    }

    // 3. Wi-Fi 2.4GHz >40 MHz & Band/Security Checks
    for (name, r) in &cfg.wifi {
        let base_path = format!("wifi.{name}");
        match r.band.as_str() {
            "2g" => {
                if r.width_mhz > 40 || !matches!(r.width_mhz, 20 | 40) {
                    push_err(
                        &mut issues,
                        "ILLEGAL_24G_WIDTH",
                        &format!("{base_path}.width_mhz"),
                        format!(
                            "2.4 GHz radio '{name}' width_mhz={} is illegal (strictly capped at 20 or 40 MHz)",
                            r.width_mhz
                        ),
                    );
                }
            }
            "5g" => {
                let max_5g = board.map(|b| b.wifi.max_5g_bw_mhz).unwrap_or(160);
                if !matches!(r.width_mhz, 20 | 40 | 80 | 160) || r.width_mhz > max_5g {
                    push_err(
                        &mut issues,
                        "INVALID_5G_WIDTH",
                        &format!("{base_path}.width_mhz"),
                        format!(
                            "5 GHz radio '{name}' width_mhz={} is unsupported (allowed: 20/40/80/{max_5g})",
                            r.width_mhz
                        ),
                    );
                }
            }
            other => push_err(
                &mut issues,
                "INVALID_BAND",
                &format!("{base_path}.band"),
                format!("unknown Wi-Fi band '{other}' (expected '2g' or '5g')"),
            ),
        }
        if r.enabled && r.ssid.trim().is_empty() {
            push_err(
                &mut issues,
                "EMPTY_SSID",
                &format!("{base_path}.ssid"),
                "enabled Wi-Fi radio must have a non-empty SSID",
            );
        }
        if r.enabled && r.encryption != "none" && r.key.len() < 8 {
            push_err(
                &mut issues,
                "WEAK_WIFI_KEY",
                &format!("{base_path}.key"),
                "WPA2/WPA3 passphrase must be at least 8 characters",
            );
        }
    }

    // 4. Dangerous WAN Port Conflicts & Multi-WAN Integrity
    let lan_set: BTreeSet<&str> = cfg.lan.ports.iter().map(|s| s.as_str()).collect();
    let mut seen_wan_keys: BTreeSet<String> = BTreeSet::new();
    let mut seen_wanids: BTreeSet<u8> = BTreeSet::new();
    let mut active_wan_devs: Vec<String> = Vec::new();

    for (name, w) in &cfg.wan {
        if !w.enabled {
            continue;
        }
        let base_path = format!("wan.{name}");
        let base_dev = w.device.split('.').next().unwrap_or(w.device.as_str());
        if base_dev.is_empty() || base_dev == "lo" || base_dev == cfg.lan.bridge {
            push_err(
                &mut issues,
                "WAN_PORT_CONFLICT",
                &format!("{base_path}.device"),
                format!("WAN '{name}' cannot bind to reserved interface '{}'", w.device),
            );
        }
        if lan_set.contains(base_dev) {
            push_err(
                &mut issues,
                "WAN_PORT_CONFLICT",
                &format!("{base_path}.device"),
                format!(
                    "WAN '{name}' device '{}' conflicts with LAN bridge port '{base_dev}' (L2 loop / LAN exposure)",
                    w.device
                ),
            );
        }
        let wan_key = match w.vlan_id {
            Some(vid) => {
                if vid == 0 || vid >= 4095 {
                    push_err(
                        &mut issues,
                        "INVALID_VLAN",
                        &format!("{base_path}.vlan_id"),
                        format!("VLAN ID {vid} is out of valid 1..=4094 range"),
                    );
                }
                format!("{base_dev}.{vid}")
            }
            None => base_dev.to_string(),
        };
        if !seen_wan_keys.insert(wan_key.clone()) {
            push_err(
                &mut issues,
                "WAN_PORT_CONFLICT",
                &format!("{base_path}.device"),
                format!("duplicate enabled WAN binding on '{wan_key}'"),
            );
        }
        if !seen_wanids.insert(w.wanid) {
            push_err(
                &mut issues,
                "WAN_ID_CONFLICT",
                &format!("{base_path}.wanid"),
                format!("duplicate hardware wanid={} across enabled WANs", w.wanid),
            );
        }
        if !matches!(w.proto.as_str(), "dhcp" | "pppoe" | "static" | "none") {
            push_err(
                &mut issues,
                "INVALID_WAN_PROTO",
                &format!("{base_path}.proto"),
                format!("unsupported WAN protocol '{}'", w.proto),
            );
        }
        if w.proto == "pppoe" && w.username.trim().is_empty() {
            push_err(
                &mut issues,
                "MISSING_PPPOE_USER",
                &format!("{base_path}.username"),
                "PPPoE WAN requires a non-empty username",
            );
        }
        if w.proto == "static" {
            if w.ipaddr.parse::<Ipv4Addr>().is_err() {
                push_err(
                    &mut issues,
                    "INVALID_IP",
                    &format!("{base_path}.ipaddr"),
                    format!("static WAN '{name}' has invalid ipaddr '{}'", w.ipaddr),
                );
            }
            if w.gateway.parse::<Ipv4Addr>().is_err() {
                push_err(
                    &mut issues,
                    "INVALID_IP",
                    &format!("{base_path}.gateway"),
                    format!("static WAN '{name}' has invalid gateway '{}'", w.gateway),
                );
            }
        }
        if w.mtu < 576 || w.mtu > 9000 {
            push_err(
                &mut issues,
                "INVALID_MTU",
                &format!("{base_path}.mtu"),
                format!("WAN MTU {} out of 576..=9000 range", w.mtu),
            );
        }
        active_wan_devs.push(wan_key);
    }

    // 5. Hardware Board OPP + Conduit Checks via `zte-hal`
    if let Some(b) = board {
        if let Err(msg) = validate_cpu_freq_mhz(b, cfg.system.cpu_max_mhz) {
            push_err(&mut issues, "UNSAFE_CPU_OPP", "system.cpu_max_mhz", msg);
        }
        if let Err(msg) = validate_cpu_freq_mhz(b, cfg.system.cpu_min_mhz) {
            push_err(&mut issues, "UNSAFE_CPU_OPP", "system.cpu_min_mhz", msg);
        }
        if cfg.system.cpu_min_mhz > cfg.system.cpu_max_mhz {
            push_err(
                &mut issues,
                "INVALID_CPU_RANGE",
                "system.cpu_min_mhz",
                "cpu_min_mhz cannot exceed cpu_max_mhz",
            );
        }
        for msg in validate_lan_wan_split(b, &cfg.lan.ports, &active_wan_devs) {
            if !issues.iter().any(|i| i.message == msg) {
                push_err(&mut issues, "HAL_PORT_CONFLICT", "wan", msg);
            }
        }
    }

    // 6. Firewall, MCP & Sandbox Safety Guards
    if cfg.firewall.fullcone > 2 {
        push_err(
            &mut issues,
            "INVALID_FULLCONE",
            "firewall.fullcone",
            format!("firewall.fullcone={} must be 0, 1, or 2", cfg.firewall.fullcone),
        );
    }
    if !cfg.firewall.dmz_host.is_empty() && cfg.firewall.dmz_host.parse::<Ipv4Addr>().is_err() {
        push_err(
            &mut issues,
            "INVALID_IP",
            "firewall.dmz_host",
            format!("invalid DMZ host IPv4 '{}'", cfg.firewall.dmz_host),
        );
    }
    if cfg.firewall.allow_wan_ssh {
        push_warn(
            &mut issues,
            "WAN_SSH_EXPOSED",
            "firewall.allow_wan_ssh",
            "SSH is exposed on WAN interface; prefer WireGuard or LAN-only access",
        );
    }
    if cfg.firewall.allow_wan_http {
        push_warn(
            &mut issues,
            "WAN_HTTP_EXPOSED",
            "firewall.allow_wan_http",
            "Cockpit HTTP is exposed on WAN interface",
        );
    }
    if cfg.mcp.enabled && cfg.mcp.allow_writes {
        if cfg.mcp.bearer_token.trim().len() < 16 {
            push_err(
                &mut issues,
                "MCP_UNAUTHENTICATED_WRITE",
                "mcp.bearer_token",
                "mcp.allow_writes=true requires a bearer_token of at least 16 characters",
            );
        }
        if cfg.mcp.require_confirm_secs < 15 {
            push_err(
                &mut issues,
                "MCP_SHORT_CONFIRM",
                "mcp.require_confirm_secs",
                "mcp.require_confirm_secs must be >= 15 seconds for rollback safety",
            );
        }
    }

    let mut total_sb_mb = 0u32;
    for (name, app) in &cfg.sandbox {
        if !app.enabled {
            continue;
        }
        let p = format!("sandbox.{name}");
        if app.memory_max_mb < app.memory_high_mb {
            push_err(
                &mut issues,
                "INVALID_CGROUP_LIMIT",
                &format!("{p}.memory_max_mb"),
                "memory_max_mb must be >= memory_high_mb",
            );
        }
        total_sb_mb = total_sb_mb.saturating_add(app.memory_max_mb);
    }
    let ram_mb = board.map(|b| b.ram_mb).unwrap_or(512);
    if total_sb_mb > ram_mb / 2 {
        push_warn(
            &mut issues,
            "SANDBOX_MEM_PRESSURE",
            "sandbox",
            format!(
                "combined enabled sandbox memory_max ({total_sb_mb} MiB) exceeds 50% of {ram_mb} MiB RAM"
            ),
        );
    }

    let ok = !issues.iter().any(|i| i.severity == IssueSeverity::Error);
    PreflightReport { ok, issues }
}
