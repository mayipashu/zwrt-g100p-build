// SPDX-License-Identifier: GPL-2.0-only
//! High-level intent preset compiler (`zwrt-cfg intent <preset>`).

use zte_hal::{clamp_safe_cpu_mhz, find_board};

use crate::schema::{WanConfig, ZwrtConfig};

pub static INTENT_PRESETS: &[(&str, &str)] = &[
    (
        "esports",
        "Low-latency esports: SQM gaming + strict Q0 + autorate + FullCone=2 + BBR + AQL/WOE + safe 1200 MHz",
    ),
    (
        "dual-wan-failover",
        "Dual-WAN hardware failover: PON (wan0, wanid=0) + 2.5G lan1 (wan1, wanid=1), <500ms probe",
    ),
    (
        "dual-wan-balanced",
        "Dual-WAN weighted hardware load-balance: PON (wan0) + 2.5G lan1 (wan1)",
    ),
    (
        "fttr-master",
        "FTTR Mini-OLT + zte-mesh master node with 802.11r FT, MLD steering, and laser safety interlock",
    ),
    (
        "eco",
        "Low-power thermal profile: schedutil 500-900 MHz + USB ksmbd idle unload",
    ),
    (
        "hardened",
        "Strict perimeter security: WAN drop, guest isolation, MCP read-only, SYN flood & invalid drop",
    ),
];

/// Compile a named high-level intent preset onto a baseline `ZwrtConfig`.
pub fn compile_intent(base: &ZwrtConfig, preset: &str) -> Result<(ZwrtConfig, String), String> {
    let mut cfg = base.clone();
    let board = find_board(&cfg.system.board);
    let normalized = preset.trim().to_ascii_lowercase();

    match normalized.as_str() {
        "esports" | "gaming" => {
            cfg.system.tcp_cc = "bbr".to_string();
            cfg.system.cpu_governor = "performance".to_string();
            cfg.system.cpu_max_mhz = board
                .map(|b| clamp_safe_cpu_mhz(b, 1200))
                .unwrap_or(1200);
            cfg.firewall.flow_offloading = true;
            cfg.firewall.flow_offloading_hw = true;
            cfg.firewall.fullcone = 2;
            cfg.sqm.enabled = true;
            cfg.sqm.profile = "gaming".to_string();
            cfg.sqm.strict_q0 = true;
            cfg.sqm.q0_cap_percent = 30;
            cfg.sqm.preset_cloud_gaming = true;
            cfg.sqm.preset_wifi_calling = true;
            cfg.sqm.enable_oaf_sigs = true;
            cfg.sqm.autorate = true;
            for r in cfg.wifi.values_mut() {
                r.woe_enabled = true;
                r.aql_enabled = true;
                r.aql_threshold = 12000;
                r.aql_vo_low = 2000;
                r.aql_vo_high = 5000;
                r.aql_be_low = 2000;
                r.aql_be_high = 5000;
            }
            Ok((
                cfg,
                "compiled esports low-latency preset (SQM gaming + FullCone=2 + BBR + AQL/WOE)"
                    .to_string(),
            ))
        }
        "dual-wan-failover" | "failover" => {
            configure_dual_wan(&mut cfg, "failover", 200, 2);
            Ok((
                cfg,
                "compiled dual-WAN sub-500ms hardware failover preset (wan0=pon, wan1=lan1)"
                    .to_string(),
            ))
        }
        "dual-wan-balanced" | "balanced" => {
            configure_dual_wan(&mut cfg, "balanced", 250, 2);
            Ok((
                cfg,
                "compiled dual-WAN weighted load-balance preset (wan0=pon, wan1=lan1)".to_string(),
            ))
        }
        "fttr-master" | "fttr" => {
            cfg.fttr.enabled = true;
            cfg.fttr.bridge = cfg.lan.bridge.clone();
            cfg.fttr.auto_calibrate = true;
            cfg.fttr.laser_interlock_required = true;
            cfg.mesh.enabled = true;
            cfg.mesh.role = "master".to_string();
            cfg.mesh.fdb_evict_enabled = true;
            cfg.mesh.mld_sta_roam = true;
            cfg.mesh.backhaul = "fttr".to_string();
            for r in cfg.wifi.values_mut() {
                r.ft_enabled = true;
                if r.mobility_domain.is_empty() {
                    r.mobility_domain = "4f57".to_string();
                }
            }
            Ok((
                cfg,
                "compiled FTTR Mini-OLT + zte-mesh master preset (laser safety interlock enforced)"
                    .to_string(),
            ))
        }
        "eco" | "low-power" => {
            cfg.system.cpu_governor = "schedutil".to_string();
            cfg.system.cpu_min_mhz = 500;
            cfg.system.cpu_max_mhz = board
                .map(|b| clamp_safe_cpu_mhz(b, 900))
                .unwrap_or(900);
            cfg.storage.ksmbd_idle_unload = true;
            cfg.sqm.profile = "balanced".to_string();
            Ok((
                cfg,
                "compiled eco low-power preset (CPU 500..900 MHz + ksmbd idle unload)".to_string(),
            ))
        }
        "hardened" | "privacy" | "privacy-isolated" => {
            cfg.firewall.wan_input = "drop".to_string();
            cfg.firewall.wan_forward = "drop".to_string();
            cfg.firewall.allow_wan_ssh = false;
            cfg.firewall.allow_wan_http = false;
            cfg.firewall.syn_flood = true;
            cfg.firewall.drop_invalid = true;
            cfg.firewall.guest_isolated = true;
            cfg.firewall.dmz_host.clear();
            cfg.mcp.allow_writes = false;
            Ok((
                cfg,
                "compiled hardened perimeter security preset (WAN drop + guest isolation + MCP read-only)"
                    .to_string(),
            ))
        }
        other => {
            let names: Vec<&str> = INTENT_PRESETS.iter().map(|(n, _)| *n).collect();
            Err(format!(
                "unknown intent preset '{other}' (available: {})",
                names.join(", ")
            ))
        }
    }
}

fn configure_dual_wan(cfg: &mut ZwrtConfig, mode: &str, interval_ms: u32, threshold: u8) {
    // Remove lan1 from LAN bridge so there is zero LAN/WAN port conflict!
    cfg.lan.ports.retain(|p| p != "lan1");

    let mut wan0 = cfg.wan.get("wan0").cloned().unwrap_or_default();
    wan0.enabled = true;
    wan0.device = "pon".to_string();
    wan0.wanid = 0;
    wan0.metric = 10;
    wan0.weight = 10;
    wan0.hw_offload = true;
    wan0.failover_mode = mode.to_string();
    wan0.probe_interval_ms = interval_ms;
    wan0.failover_threshold = threshold;

    let mut wan1 = cfg.wan.get("wan1").cloned().unwrap_or_else(WanConfig::default);
    wan1.enabled = true;
    wan1.device = "lan1".to_string();
    wan1.proto = "dhcp".to_string();
    wan1.wanid = 1;
    wan1.metric = if mode == "balanced" { 10 } else { 20 };
    wan1.weight = 10;
    wan1.hw_offload = true;
    wan1.failover_mode = mode.to_string();
    wan1.probe_interval_ms = interval_ms;
    wan1.failover_threshold = threshold;

    cfg.wan.insert("wan0".to_string(), wan0);
    cfg.wan.insert("wan1".to_string(), wan1);
    cfg.firewall.flow_offloading = true;
    cfg.firewall.flow_offloading_hw = true;
}
