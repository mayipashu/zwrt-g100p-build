// SPDX-License-Identifier: GPL-2.0-only
//! IPTV topology application, reversible br-lan port teardown/restoration,
//! `#129` nomaster port unbinding, pure L2 passthrough defaults, and companion
//! daemon orchestration (`zte-iptv-omcproxy`, `zte-iptv-msd`).

use std::fs;
use std::thread;
use std::time::Duration;

use zte_sys::sysfs::resolve_path;

use crate::ctl::domain::{
    extract_base_port, format_dns_csv, ipcalc_v4, merge_port_specs, parse_kv_value, parse_msd_port,
    parse_table_id, plan_lan_port_partition, resolve_clientid_hex, sanitize_reqopts,
    validate_macaddr, validate_vlan_id, PortPlanOutcome,
};
use crate::ctl::sys_ops::{
    build_current_opt60_hex, cleanup_runtime_routes, delete_prefixed_sections,
    detect_dsa_reserved_vids, ensure_uci_config_section, find_br_lan_section, get_full_lan_pool,
    get_iface_mac_upper, get_section_ports_raw, get_tracked_pulled_ports, is_executable, log_err,
    log_info, resolve_wan_dev, run_quiet, seed_runtime_table_guard, set_bridge_ports, uci_add_list,
    uci_commit, uci_delete, uci_exists, uci_get, uci_get_list, uci_get_or, uci_get_words, uci_set,
    write_sysfs_quiet, STATE_DIR,
};

fn configure_8021q_pcp(sec: &str, prio: &str) {
    if matches!(prio, "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7") {
        for idx in 0..=7 {
            let _ = uci_add_list(&format!("network.{sec}.egress_qos_mapping={idx}:{prio}"));
        }
    }
}

fn populate_ipoe_dhcp_options(net_sec: &str, wan_dev: &str, macaddr: &str) {
    let auth_type = uci_get_or("zte_iptv.main.auth_type", "none");
    match auth_type.as_str() {
        "ascii" => {
            if let Some(vid) = uci_get("zte_iptv.main.vendorid").filter(|s| !s.is_empty()) {
                let _ = uci_set(&format!("network.{net_sec}.vendorid={vid}"));
            }
        }
        "hex" | "auth" => {
            if let Ok(Some(payload)) = build_current_opt60_hex() {
                if !payload.is_empty() {
                    let _ = uci_add_list(&format!("network.{net_sec}.sendopts=0x3c:{payload}"));
                }
            }
        }
        _ => {}
    }

    if let Some(hostname) = uci_get("zte_iptv.main.hostname").filter(|s| !s.is_empty()) {
        let _ = uci_set(&format!("network.{net_sec}.hostname={hostname}"));
    }

    let clientid = uci_get("zte_iptv.main.clientid").unwrap_or_default();
    let clone_cid = uci_get_or("zte_iptv.main.clientid_clone_mac", "0") == "1";
    let eff_m = if !macaddr.is_empty() {
        macaddr.to_string()
    } else {
        get_iface_mac_upper(wan_dev)
    };
    if let Some(cid_hex) = resolve_clientid_hex(&clientid, clone_cid, &eff_m) {
        let _ = uci_set(&format!("network.{net_sec}.clientid={cid_hex}"));
    }

    if let Some(reqopts_raw) = uci_get("zte_iptv.main.reqopts").filter(|s| !s.is_empty()) {
        let clean = sanitize_reqopts(&reqopts_raw);
        if !clean.is_empty() {
            let _ = uci_set(&format!("network.{net_sec}.reqopts={clean}"));
        }
    }
    if uci_get_or("zte_iptv.main.strict_reqopts", "0") == "1" {
        let _ = uci_set(&format!("network.{net_sec}.defaultreqopts=0"));
    }

    for sopt in uci_get_list("zte_iptv.main.sendopts") {
        if !sopt.is_empty() {
            let _ = uci_add_list(&format!("network.{net_sec}.sendopts={sopt}"));
        }
    }
}

fn configure_iptv_wan_firewall(mcast_subif: &str, sync_main: bool) {
    let _ = uci_set("firewall.zte_iptv_wan=zone");
    let _ = uci_set("firewall.zte_iptv_wan.name=zte_iptv_wan");
    let _ = uci_set("firewall.zte_iptv_wan.input=REJECT");
    let _ = uci_set("firewall.zte_iptv_wan.output=ACCEPT");
    let _ = uci_set("firewall.zte_iptv_wan.forward=REJECT");
    let _ = uci_set("firewall.zte_iptv_wan.masq=1");
    let _ = uci_set("firewall.zte_iptv_wan.mtu_fix=1");
    let _ = uci_add_list("firewall.zte_iptv_wan.network=zte_iptv_wan");
    if !mcast_subif.is_empty() {
        let _ = uci_add_list("firewall.zte_iptv_wan.network=zte_iptv_mcast");
    }

    let _ = uci_set("firewall.zte_iptv_igmp=rule");
    let _ = uci_set("firewall.zte_iptv_igmp.name=ZTE-IPTV-Allow-IGMP");
    let _ = uci_set("firewall.zte_iptv_igmp.src=zte_iptv_wan");
    let _ = uci_set("firewall.zte_iptv_igmp.proto=igmp");
    let _ = uci_set("firewall.zte_iptv_igmp.family=ipv4");
    let _ = uci_set("firewall.zte_iptv_igmp.target=ACCEPT");

    let _ = uci_set("firewall.zte_iptv_mcast_in=rule");
    let _ = uci_set("firewall.zte_iptv_mcast_in.name=ZTE-IPTV-Allow-Mcast-Local");
    let _ = uci_set("firewall.zte_iptv_mcast_in.src=zte_iptv_wan");
    let _ = uci_set("firewall.zte_iptv_mcast_in.proto=udp");
    let _ = uci_set("firewall.zte_iptv_mcast_in.dest_ip=224.0.0.0/4");
    let _ = uci_set("firewall.zte_iptv_mcast_in.family=ipv4");
    let _ = uci_set("firewall.zte_iptv_mcast_in.target=ACCEPT");

    if sync_main {
        let _ = uci_set("firewall.zte_iptv_fwd_lan=forwarding");
        let _ = uci_set("firewall.zte_iptv_fwd_lan.src=lan");
        let _ = uci_set("firewall.zte_iptv_fwd_lan.dest=zte_iptv_wan");
    }
}

pub fn reload_companion_daemons() {
    if uci_get_or("zte_omcproxy.main.enabled", "0") == "1"
        && is_executable("/etc/init.d/zte-iptv-omcproxy")
    {
        let _ = run_quiet("/etc/init.d/zte-iptv-omcproxy", &["enable"]);
        let _ = run_quiet("/etc/init.d/zte-iptv-omcproxy", &["restart"]);
    }
    if uci_get_or("zte_msd.main.enabled", "0") == "1" && is_executable("/etc/init.d/zte-iptv-msd") {
        let _ = run_quiet("/etc/init.d/zte-iptv-msd", &["enable"]);
        let _ = run_quiet("/etc/init.d/zte-iptv-msd", &["restart"]);
    }
}

pub fn reload_system_services(boot_mode: bool) {
    if boot_mode {
        if !run_quiet("ubus", &["call", "network", "reload"]) {
            let _ = run_quiet("/etc/init.d/network", &["reload"]);
        }
    } else if !run_quiet("/etc/init.d/network", &["reload"]) {
        let _ = run_quiet("ubus", &["call", "network", "reload"]);
    }
    if is_executable("/etc/init.d/firewall") {
        let _ = run_quiet("/etc/init.d/firewall", &["reload"]);
    }
    if is_executable("/etc/init.d/dnsmasq") {
        let _ = run_quiet("/etc/init.d/dnsmasq", &["reload"]);
    }
    reload_companion_daemons();
}

pub fn refresh_dynamic_opt60_if_needed() {
    if uci_get_or("zte_iptv.main.auth_type", "none") != "auth" {
        return;
    }
    let tpl = uci_get("zte_iptv.main.auth_template").unwrap_or_default();
    if !tpl.contains("{ts}") || !uci_exists("network.zte_iptv_wan") {
        return;
    }
    let Ok(Some(payload)) = build_current_opt60_hex() else {
        return;
    };
    if payload.is_empty() {
        return;
    }
    let _ = uci_delete("network.zte_iptv_wan.sendopts");
    let _ = uci_add_list(&format!("network.zte_iptv_wan.sendopts=0x3c:{payload}"));
    for sopt in uci_get_list("zte_iptv.main.sendopts") {
        if !sopt.is_empty() {
            let _ = uci_add_list(&format!("network.zte_iptv_wan.sendopts={sopt}"));
        }
    }
    let _ = uci_commit("network");
    if !run_quiet("ubus", &["call", "network", "reload"]) {
        let _ = run_quiet("/etc/init.d/network", &["reload"]);
    }
}

pub fn teardown_and_restore() -> Vec<String> {
    let br_sec = find_br_lan_section();
    let mut restored = get_tracked_pulled_ports();
    let saved_specs = uci_get_words("zte_iptv.main._pulled_port_specs");
    let old_tbl = parse_table_id(uci_get("zte_iptv.main.ip4table").as_deref());
    let need_restore = !restored.is_empty();
    let mut ports_restored = false;

    if let Some(ref sec) = br_sec {
        let full_pool = get_full_lan_pool(Some(sec));
        if !full_pool.is_empty() && set_bridge_ports(sec, &full_pool, &saved_specs) {
            ports_restored = true;
        }
    }

    delete_prefixed_sections("network");
    delete_prefixed_sections("dhcp");
    delete_prefixed_sections("firewall");

    let net_ok = uci_commit("network");
    let _ = uci_commit("dhcp");
    let _ = uci_commit("firewall");

    if !need_restore || (ports_restored && net_ok) {
        let _ = uci_delete("zte_iptv.main._pulled_ports");
        let _ = uci_delete("zte_iptv.main._pulled_port_specs");
    } else {
        log_err(&format!(
            "Failed to restore pulled ports ({}) to br-lan (br_sec={}, net_ok={}); preserving tracking state",
            restored.join(" "),
            br_sec.as_deref().unwrap_or("missing"),
            if net_ok { 1 } else { 0 }
        ));
        restored.clear();
    }
    let _ = uci_commit("zte_iptv");

    // #129: Unbind restored LAN ports from br-iptv before removing bridge & reloading network
    for tok in &restored {
        if resolve_path(&format!("/sys/class/net/br-iptv/brif/{tok}")).exists() {
            let _ = run_quiet("ip", &["link", "set", "dev", tok, "nomaster"]);
        }
    }
    cleanup_runtime_routes(old_tbl);
    let _ = run_quiet("ip", &["link", "del", "br-iptv"]);
    reload_system_services(false);
    log_info(&format!(
        "Disabled IPTV channel and restored ports ({}) to br-lan",
        if restored.is_empty() {
            "none".to_string()
        } else {
            restored.join(" ")
        }
    ));
    restored
}

pub struct ApplyResult {
    pub action: String,
    pub restored_ports: Vec<String>,
}

pub fn apply_config(boot_mode: bool) -> Result<ApplyResult, String> {
    ensure_uci_config_section("zte_iptv", "main", "iptv");

    let enabled = uci_get_or("zte_iptv.main.enabled", "0");
    if enabled != "1" {
        if !get_tracked_pulled_ports().is_empty()
            || uci_exists("network.zte_iptv_br")
            || uci_exists("network.zte_iptv_wan")
        {
            let _ = teardown_and_restore();
        } else {
            let _ = uci_commit("zte_iptv");
            reload_companion_daemons();
        }
        return Ok(ApplyResult {
            action: "applied".to_string(),
            restored_ports: Vec::new(),
        });
    }

    let mut mode = uci_get_or("zte_iptv.main.mode", "ipoe_wan_only");
    if !matches!(mode.as_str(), "ipoe_wan_only" | "ipoe_route" | "ipoe_bridge") {
        return Err(format!("不支持的专网模式: {mode}"));
    }

    let br_sec = find_br_lan_section()
        .ok_or_else(|| "未找到 br-lan 网桥设备段 (network.@device[*])，拒绝修改以防断网".to_string())?;

    let full_pool = get_full_lan_pool(Some(&br_sec));
    let cur_br_raw = get_section_ports_raw(&br_sec);
    let saved_specs = uci_get_words("zte_iptv.main._pulled_port_specs");
    let merged_specs = merge_port_specs(&cur_br_raw, &saved_specs);

    let wan_dev = resolve_wan_dev();
    if wan_dev.is_empty() {
        return Err("无法定位上游光口/WAN 父接口 (pon / eth)".to_string());
    }

    let reserved_vids = detect_dsa_reserved_vids();
    let vlan_raw = uci_get("zte_iptv.main.vlan_id").unwrap_or_default();
    let vlan_id = validate_vlan_id(&vlan_raw, &reserved_vids, false)?;

    let mcast_vlan_raw = uci_get("zte_iptv.main.mcast_vlan").unwrap_or_default();
    let mcast_vlan: Option<u16> = if mcast_vlan_raw.is_empty() {
        None
    } else {
        let mv = validate_vlan_id(&mcast_vlan_raw, &reserved_vids, true)?;
        if mv == vlan_id {
            None
        } else {
            Some(mv)
        }
    };

    let old_pulled = get_tracked_pulled_ports();
    let bridge_ipoe = uci_get_or("zte_iptv.main.bridge_router_ipoe", "0") == "1";
    let raw_sel = uci_get_words("zte_iptv.main.lan_ports");

    let mut apply_action = "applied".to_string();
    let mut apply_restored: Vec<String> = Vec::new();

    let (sel_ports, remain_ports) =
        match plan_lan_port_partition(&mode, bridge_ipoe, &wan_dev, &full_pool, &raw_sel)? {
            PortPlanOutcome::DisableNoPorts => {
                let _ = uci_set("zte_iptv.main.enabled=0");
                let restored = teardown_and_restore();
                return Ok(ApplyResult {
                    action: "disabled_no_ports".to_string(),
                    restored_ports: restored,
                });
            }
            PortPlanOutcome::Proceed {
                effective_mode,
                sel_ports,
                remain_ports,
                downgraded_wan_only,
            } => {
                mode = effective_mode;
                if downgraded_wan_only {
                    let _ = uci_set("zte_iptv.main.mode=ipoe_wan_only");
                    apply_restored = old_pulled.clone();
                    apply_action = "downgraded_wan_only".to_string();
                }
                (sel_ports, remain_ports)
            }
        };

    let vlan_prio = uci_get("zte_iptv.main.vlan_prio").unwrap_or_default();
    let mcast_prio = uci_get("zte_iptv.main.mcast_prio").unwrap_or_default();
    let macaddr = uci_get("zte_iptv.main.macaddr").unwrap_or_default();
    if !macaddr.is_empty() && !validate_macaddr(&macaddr) {
        return Err(format!("克隆 MAC 地址格式无效: {macaddr}"));
    }

    // Pure L2 passthrough defaults: bridge_igmp_snooping defaults to 0!
    let bridge_snoop = if uci_get_or("zte_iptv.main.bridge_igmp_snooping", "0") == "1" {
        "1"
    } else {
        "0"
    };
    let auth_type = uci_get_or("zte_iptv.main.auth_type", "none");
    if (mode != "ipoe_bridge" || bridge_ipoe) && auth_type == "hex" {
        match build_current_opt60_hex() {
            Ok(Some(p)) if !p.is_empty() => {}
            _ => {
                return Err(
                    "十六进制 Option 60 格式无效（请输入偶数位十六进制字节，如 0x3c:435443...）"
                        .to_string(),
                )
            }
        }
    }

    let mut lan_ip = String::new();
    let mut lan_mask = String::new();
    let mut lan_cidr = String::new();
    if mode == "ipoe_route" {
        lan_ip = uci_get_or("zte_iptv.main.lan_ipaddr", "192.168.88.1");
        lan_mask = uci_get_or("zte_iptv.main.lan_netmask", "255.255.255.0");
        let Some((net, pfx)) = ipcalc_v4(&lan_ip, &lan_mask) else {
            return Err(format!("br-iptv 子网 IP 或掩码无效: {lan_ip} / {lan_mask}"));
        };
        lan_cidr = format!("{net}/{pfx}");

        if let Some(main_lan_ip) = uci_get("network.lan.ipaddr").filter(|s| !s.is_empty()) {
            let main_ip_only = main_lan_ip.split('/').next().unwrap_or(&main_lan_ip);
            let main_lan_mask = uci_get_or("network.lan.netmask", "255.255.255.0");
            if let Some((mnet, mpfx)) = ipcalc_v4(main_ip_only, &main_lan_mask) {
                let main_cidr = format!("{mnet}/{mpfx}");
                if main_cidr == lan_cidr {
                    return Err(format!(
                        "br-iptv 网段 ({lan_cidr}) 不能与主路由 br-lan 网段相同，请修改 IPTV 网段（如 192.168.88.1）"
                    ));
                }
            }
        }
    }

    let table_id = parse_table_id(uci_get("zte_iptv.main.ip4table").as_deref());
    let sync_main = uci_get_or("zte_iptv.main.sync_opt121_main", "0") == "1";
    let msd_port = parse_msd_port(uci_get("zte_msd.main.port").as_deref());

    // Step 1: Clean all previous zte_iptv_* sections before atomic rebuild
    delete_prefixed_sections("network");
    delete_prefixed_sections("dhcp");
    delete_prefixed_sections("firewall");

    // Step 2: Reconcile br-lan ports & lossless _pulled_ports / _pulled_port_specs
    if !remain_ports.is_empty() {
        let _ = set_bridge_ports(&br_sec, &remain_ports, &merged_specs);
    }
    let _ = uci_delete("zte_iptv.main._pulled_ports");
    let _ = uci_delete("zte_iptv.main._pulled_port_specs");
    for tok in &sel_ports {
        let _ = uci_add_list(&format!("zte_iptv.main._pulled_ports={tok}"));
        if let Some(spec) = merged_specs.iter().find(|s| extract_base_port(s) == tok) {
            let _ = uci_add_list(&format!("zte_iptv.main._pulled_port_specs={spec}"));
        }
    }

    // #129 LAN port unbind/nomaster ordering BEFORE reload_system_services
    for tok in &old_pulled {
        if !sel_ports.iter().any(|s| s == tok)
            && resolve_path(&format!("/sys/class/net/br-iptv/brif/{tok}")).exists()
        {
            let _ = run_quiet("ip", &["link", "set", "dev", tok, "nomaster"]);
        }
    }
    if mode == "ipoe_wan_only" {
        let _ = run_quiet("ip", &["link", "del", "br-iptv"]);
    }

    // Step 3: Upstream 802.1q subinterface(s)
    let wan_subif = format!("{wan_dev}.{vlan_id}");
    let _ = uci_set("network.zte_iptv_wan_dev=device");
    let _ = uci_set("network.zte_iptv_wan_dev.type=8021q");
    let _ = uci_set(&format!("network.zte_iptv_wan_dev.ifname={wan_dev}"));
    let _ = uci_set(&format!("network.zte_iptv_wan_dev.vid={vlan_id}"));
    let _ = uci_set(&format!("network.zte_iptv_wan_dev.name={wan_subif}"));
    let _ = uci_set("network.zte_iptv_wan_dev.rpfilter=0");
    let _ = uci_set("network.zte_iptv_wan_dev.ipv6=0");
    if mode != "ipoe_bridge" && !macaddr.is_empty() {
        let _ = uci_set(&format!("network.zte_iptv_wan_dev.macaddr={macaddr}"));
    }
    configure_8021q_pcp("zte_iptv_wan_dev", &vlan_prio);

    let mcast_subif = if let Some(mv) = mcast_vlan {
        let msub = format!("{wan_dev}.{mv}");
        let _ = uci_set("network.zte_iptv_mcast_dev=device");
        let _ = uci_set("network.zte_iptv_mcast_dev.type=8021q");
        let _ = uci_set(&format!("network.zte_iptv_mcast_dev.ifname={wan_dev}"));
        let _ = uci_set(&format!("network.zte_iptv_mcast_dev.vid={mv}"));
        let _ = uci_set(&format!("network.zte_iptv_mcast_dev.name={msub}"));
        let _ = uci_set("network.zte_iptv_mcast_dev.rpfilter=0");
        let _ = uci_set("network.zte_iptv_mcast_dev.ipv6=0");
        configure_8021q_pcp("zte_iptv_mcast_dev", &mcast_prio);
        msub
    } else {
        String::new()
    };

    if mode == "ipoe_bridge" {
        // Topology 3: L2 Transparent VLAN + Optional Dual-VLAN Multicast Bridge
        // Default pure L2 passthrough: igmp_snooping=0, multicast_querier=0!
        let _ = uci_set("network.zte_iptv_br=device");
        let _ = uci_set("network.zte_iptv_br.name=br-iptv");
        let _ = uci_set("network.zte_iptv_br.type=bridge");
        let _ = uci_set(&format!("network.zte_iptv_br.igmp_snooping={bridge_snoop}"));
        let _ = uci_set("network.zte_iptv_br.multicast_querier=0");
        let _ = uci_set("network.zte_iptv_br.bridge_empty=1");
        let _ = uci_set("network.zte_iptv_br.ipv6=0");
        if bridge_snoop == "1" {
            let _ = uci_set("network.zte_iptv_wan_dev.multicast_router=2");
            if !mcast_subif.is_empty() {
                let _ = uci_set("network.zte_iptv_mcast_dev.multicast_router=2");
            }
        }
        if bridge_ipoe && !macaddr.is_empty() {
            let _ = uci_set(&format!("network.zte_iptv_br.macaddr={macaddr}"));
        }
        let _ = uci_add_list(&format!("network.zte_iptv_br.ports={wan_subif}"));
        if !mcast_subif.is_empty() {
            let _ = uci_add_list(&format!("network.zte_iptv_br.ports={mcast_subif}"));
            let _ = uci_set("network.zte_iptv_wan_dev.isolate=1");
            let _ = uci_set("network.zte_iptv_mcast_dev.isolate=1");
            let _ = uci_set("network.zte_iptv_mcast_dev.learning=0");
            let _ = uci_set("network.zte_iptv_mcast_dev.unicast_flood=0");
        }
        for tok in &sel_ports {
            let _ = uci_add_list(&format!("network.zte_iptv_br.ports={tok}"));
        }

        if bridge_ipoe {
            let _ = uci_set("network.zte_iptv_wan=interface");
            let _ = uci_set("network.zte_iptv_wan.proto=dhcp");
            let _ = uci_set("network.zte_iptv_wan.device=br-iptv");
            let _ = uci_set(&format!("network.zte_iptv_wan.ip4table={table_id}"));
            let _ = uci_set("network.zte_iptv_wan.defaultroute=0");
            let _ = uci_set("network.zte_iptv_wan.peerdns=0");
            let _ = uci_set("network.zte_iptv_wan.classlessroute=1");
            let _ = uci_set("network.zte_iptv_wan.ipv6=0");
            let _ = uci_set("network.zte_iptv_wan.metric=108");
            populate_ipoe_dhcp_options("zte_iptv_wan", &wan_dev, &macaddr);
            configure_iptv_wan_firewall("", sync_main);
        } else {
            let _ = uci_set("network.zte_iptv_lan=interface");
            let _ = uci_set("network.zte_iptv_lan.proto=none");
            let _ = uci_set("network.zte_iptv_lan.device=br-iptv");
            let _ = uci_set("network.zte_iptv_lan.auto=1");
            cleanup_runtime_routes(table_id);
        }
    } else {
        // Topology 1 (ipoe_wan_only) & Topology 2 (ipoe_route)
        let _ = uci_set("network.zte_iptv_wan=interface");
        let _ = uci_set(&format!("network.zte_iptv_wan.device={wan_subif}"));
        let _ = uci_set(&format!("network.zte_iptv_wan.ip4table={table_id}"));
        let _ = uci_set("network.zte_iptv_wan.defaultroute=0");
        let _ = uci_set("network.zte_iptv_wan.peerdns=0");
        let _ = uci_set("network.zte_iptv_wan.ipv6=0");
        let _ = uci_set("network.zte_iptv_wan.metric=108");

        if auth_type == "static_unauth" {
            let st_ip = uci_get_or("zte_iptv.main.static_ipaddr", "10.254.253.2");
            let st_mask = uci_get_or("zte_iptv.main.static_netmask", "255.255.255.252");
            let st_gw = uci_get("zte_iptv.main.static_gateway").unwrap_or_default();
            let _ = uci_set("network.zte_iptv_wan.proto=static");
            let _ = uci_set(&format!("network.zte_iptv_wan.ipaddr={st_ip}"));
            let _ = uci_set(&format!("network.zte_iptv_wan.netmask={st_mask}"));
            if !st_gw.is_empty() {
                let _ = uci_set(&format!("network.zte_iptv_wan.gateway={st_gw}"));
            }
        } else {
            let _ = uci_set("network.zte_iptv_wan.proto=dhcp");
            let _ = uci_set("network.zte_iptv_wan.classlessroute=1");
            populate_ipoe_dhcp_options("zte_iptv_wan", &wan_dev, &macaddr);
        }

        if !mcast_subif.is_empty() {
            let mcast_ip = uci_get_or("zte_iptv.main.mcast_ipaddr", "10.254.254.2");
            let mcast_mask = uci_get_or("zte_iptv.main.mcast_netmask", "255.255.255.252");
            let _ = uci_set("network.zte_iptv_mcast=interface");
            let _ = uci_set("network.zte_iptv_mcast.proto=static");
            let _ = uci_set(&format!("network.zte_iptv_mcast.device={mcast_subif}"));
            let _ = uci_set(&format!("network.zte_iptv_mcast.ipaddr={mcast_ip}"));
            let _ = uci_set(&format!("network.zte_iptv_mcast.netmask={mcast_mask}"));
            let _ = uci_set(&format!("network.zte_iptv_mcast.ip4table={table_id}"));
            let _ = uci_set("network.zte_iptv_mcast.defaultroute=0");
            let _ = uci_set("network.zte_iptv_mcast.ipv6=0");
        }

        configure_iptv_wan_firewall(&mcast_subif, sync_main);

        if mode == "ipoe_route" {
            let _ = uci_set("network.zte_iptv_br=device");
            let _ = uci_set("network.zte_iptv_br.name=br-iptv");
            let _ = uci_set("network.zte_iptv_br.type=bridge");
            let _ = uci_set("network.zte_iptv_br.igmp_snooping=1");
            let _ = uci_set("network.zte_iptv_br.multicast_querier=1");
            let _ = uci_set("network.zte_iptv_br.bridge_empty=1");
            let _ = uci_set("network.zte_iptv_br.rpfilter=0");
            let _ = uci_set("network.zte_iptv_br.ipv6=0");
            for tok in &sel_ports {
                let _ = uci_add_list(&format!("network.zte_iptv_br.ports={tok}"));
            }

            let _ = uci_set("network.zte_iptv_lan=interface");
            let _ = uci_set("network.zte_iptv_lan.proto=static");
            let _ = uci_set("network.zte_iptv_lan.device=br-iptv");
            let _ = uci_set(&format!("network.zte_iptv_lan.ipaddr={lan_ip}"));
            let _ = uci_set(&format!("network.zte_iptv_lan.netmask={lan_mask}"));
            let _ = uci_set("network.zte_iptv_lan.ipv6=0");

            let _ = uci_set("network.zte_iptv_rule_local=rule");
            let _ = uci_set("network.zte_iptv_rule_local.priority=106");
            let _ = uci_set("network.zte_iptv_rule_local.in=zte_iptv_lan");
            let _ = uci_set("network.zte_iptv_rule_local.lookup=main");
            let _ = uci_set("network.zte_iptv_rule_local.suppress_prefixlength=0");

            let _ = uci_set("network.zte_iptv_rule_iif=rule");
            let _ = uci_set("network.zte_iptv_rule_iif.priority=108");
            let _ = uci_set("network.zte_iptv_rule_iif.in=zte_iptv_lan");
            let _ = uci_set(&format!("network.zte_iptv_rule_iif.lookup={table_id}"));

            let dhcp_en = uci_get_or("zte_iptv.main.dhcp_enable", "1");
            let dhcp_start = uci_get_or("zte_iptv.main.dhcp_start", "100");
            let dhcp_limit = uci_get_or("zte_iptv.main.dhcp_limit", "100");
            let dhcp_lease = uci_get_or("zte_iptv.main.dhcp_leasetime", "12h");
            let custom_dns = uci_get("zte_iptv.main.custom_dns").unwrap_or_default();

            let _ = uci_set("dhcp.zte_iptv_lan=dhcp");
            let _ = uci_set("dhcp.zte_iptv_lan.interface=zte_iptv_lan");
            if dhcp_en == "1" {
                let _ = uci_set(&format!("dhcp.zte_iptv_lan.start={dhcp_start}"));
                let _ = uci_set(&format!("dhcp.zte_iptv_lan.limit={dhcp_limit}"));
                let _ = uci_set(&format!("dhcp.zte_iptv_lan.leasetime={dhcp_lease}"));
                let _ = uci_set("dhcp.zte_iptv_lan.force=1");
                let _ = uci_set("dhcp.zte_iptv_lan.dhcpv6=disabled");
                let _ = uci_set("dhcp.zte_iptv_lan.ra=disabled");
                if !custom_dns.is_empty() {
                    let csv = format_dns_csv(&custom_dns);
                    if !csv.is_empty() {
                        let _ = uci_add_list(&format!("dhcp.zte_iptv_lan.dhcp_option=6,{csv}"));
                    }
                } else if uci_get_or("zte_iptv.main.pass_iptv_dns", "1") == "1" {
                    let lease_path = resolve_path(&format!("{STATE_DIR}/lease.env"));
                    if let Ok(lease_txt) = fs::read_to_string(lease_path) {
                        if let Some(dns_raw) = parse_kv_value(&lease_txt, "dns") {
                            let csv = format_dns_csv(&dns_raw);
                            if !csv.is_empty() {
                                let _ =
                                    uci_add_list(&format!("dhcp.zte_iptv_lan.dhcp_option=6,{csv}"));
                            }
                        }
                    }
                }
            } else {
                let _ = uci_set("dhcp.zte_iptv_lan.ignore=1");
            }

            let _ = uci_set("firewall.zte_iptv_lan=zone");
            let _ = uci_set("firewall.zte_iptv_lan.name=zte_iptv_lan");
            let _ = uci_set("firewall.zte_iptv_lan.input=REJECT");
            let _ = uci_set("firewall.zte_iptv_lan.output=ACCEPT");
            let _ = uci_set("firewall.zte_iptv_lan.forward=REJECT");
            let _ = uci_add_list("firewall.zte_iptv_lan.network=zte_iptv_lan");

            let _ = uci_set("firewall.zte_iptv_lan_dhcp=rule");
            let _ = uci_set("firewall.zte_iptv_lan_dhcp.name=ZTE-IPTV-LAN-Allow-DHCP");
            let _ = uci_set("firewall.zte_iptv_lan_dhcp.src=zte_iptv_lan");
            let _ = uci_set("firewall.zte_iptv_lan_dhcp.proto=udp");
            let _ = uci_set("firewall.zte_iptv_lan_dhcp.dest_port=67");
            let _ = uci_set("firewall.zte_iptv_lan_dhcp.family=ipv4");
            let _ = uci_set("firewall.zte_iptv_lan_dhcp.target=ACCEPT");

            let _ = uci_set("firewall.zte_iptv_lan_dns=rule");
            let _ = uci_set("firewall.zte_iptv_lan_dns.name=ZTE-IPTV-LAN-Allow-DNS");
            let _ = uci_set("firewall.zte_iptv_lan_dns.src=zte_iptv_lan");
            let _ = uci_set("firewall.zte_iptv_lan_dns.proto=tcp udp");
            let _ = uci_set("firewall.zte_iptv_lan_dns.dest_port=53");
            let _ = uci_set("firewall.zte_iptv_lan_dns.family=ipv4");
            let _ = uci_set("firewall.zte_iptv_lan_dns.target=ACCEPT");

            let _ = uci_set("firewall.zte_iptv_lan_igmp=rule");
            let _ = uci_set("firewall.zte_iptv_lan_igmp.name=ZTE-IPTV-LAN-Allow-IGMP");
            let _ = uci_set("firewall.zte_iptv_lan_igmp.src=zte_iptv_lan");
            let _ = uci_set("firewall.zte_iptv_lan_igmp.proto=igmp");
            let _ = uci_set("firewall.zte_iptv_lan_igmp.family=ipv4");
            let _ = uci_set("firewall.zte_iptv_lan_igmp.target=ACCEPT");

            let _ = uci_set("firewall.zte_iptv_lan_msd=rule");
            let _ = uci_set("firewall.zte_iptv_lan_msd.name=ZTE-IPTV-LAN-Allow-MSD");
            let _ = uci_set("firewall.zte_iptv_lan_msd.src=zte_iptv_lan");
            let _ = uci_set("firewall.zte_iptv_lan_msd.proto=tcp");
            let _ = uci_set(&format!("firewall.zte_iptv_lan_msd.dest_port={msd_port}"));
            let _ = uci_set("firewall.zte_iptv_lan_msd.family=ipv4");
            let _ = uci_set("firewall.zte_iptv_lan_msd.target=ACCEPT");

            let _ = uci_set("firewall.zte_iptv_fwd=forwarding");
            let _ = uci_set("firewall.zte_iptv_fwd.src=zte_iptv_lan");
            let _ = uci_set("firewall.zte_iptv_fwd.dest=zte_iptv_wan");

            let _ = uci_set("firewall.zte_iptv_mcast_fwd=rule");
            let _ = uci_set("firewall.zte_iptv_mcast_fwd.name=ZTE-IPTV-Allow-Mcast-Fwd");
            let _ = uci_set("firewall.zte_iptv_mcast_fwd.src=zte_iptv_wan");
            let _ = uci_set("firewall.zte_iptv_mcast_fwd.dest=zte_iptv_lan");
            let _ = uci_set("firewall.zte_iptv_mcast_fwd.proto=udp");
            let _ = uci_set("firewall.zte_iptv_mcast_fwd.dest_ip=224.0.0.0/4");
            let _ = uci_set("firewall.zte_iptv_mcast_fwd.family=ipv4");
            let _ = uci_set("firewall.zte_iptv_mcast_fwd.target=ACCEPT");
        }
    }

    let _ = uci_commit("zte_iptv");
    let _ = uci_commit("network");
    let _ = uci_commit("dhcp");
    let _ = uci_commit("firewall");

    if mode != "ipoe_bridge" || bridge_ipoe {
        seed_runtime_table_guard(table_id, &mode, &lan_cidr, &lan_ip, &wan_subif, &auth_type);
    }

    reload_system_services(boot_mode);

    if mode == "ipoe_bridge" {
        let mut wait_br = 15;
        while wait_br > 0 && !resolve_path("/sys/class/net/br-iptv/bridge").is_dir() {
            wait_br -= 1;
            thread::sleep(Duration::from_secs(1));
        }
        if resolve_path("/sys/class/net/br-iptv/bridge").is_dir() {
            write_sysfs_quiet("/sys/class/net/br-iptv/bridge/multicast_snooping", bridge_snoop);
            write_sysfs_quiet("/sys/class/net/br-iptv/bridge/multicast_querier", "0");
            if bridge_snoop == "1" {
                for tok in [wan_subif.as_str(), mcast_subif.as_str()] {
                    if tok.is_empty() {
                        continue;
                    }
                    let mut wait_brif = 10;
                    while wait_brif > 0
                        && !resolve_path(&format!("/sys/class/net/br-iptv/brif/{tok}")).is_dir()
                    {
                        wait_brif -= 1;
                        thread::sleep(Duration::from_secs(1));
                    }
                    write_sysfs_quiet(
                        &format!("/sys/class/net/br-iptv/brif/{tok}/multicast_router"),
                        "2",
                    );
                }
            }
            if !mcast_subif.is_empty() {
                let mut wait_brif = 15;
                while wait_brif > 0
                    && !resolve_path(&format!("/sys/class/net/br-iptv/brif/{mcast_subif}")).is_dir()
                {
                    wait_brif -= 1;
                    thread::sleep(Duration::from_secs(1));
                }
                write_sysfs_quiet(
                    &format!("/sys/class/net/br-iptv/brif/{mcast_subif}/unicast_flood"),
                    "0",
                );
                write_sysfs_quiet(
                    &format!("/sys/class/net/br-iptv/brif/{mcast_subif}/learning"),
                    "0",
                );
                let _ = run_quiet(
                    "bridge",
                    &["link", "set", "dev", &mcast_subif, "learning", "off", "flood", "off"],
                );
            }
        }
    }

    if mode != "ipoe_bridge" || bridge_ipoe {
        seed_runtime_table_guard(table_id, &mode, &lan_cidr, &lan_ip, &wan_subif, &auth_type);
    }

    for tok in ["default", wan_subif.as_str(), mcast_subif.as_str(), "br-iptv"] {
        if !tok.is_empty() {
            write_sysfs_quiet(&format!("/proc/sys/net/ipv4/conf/{tok}/rp_filter"), "0");
        }
    }

    log_info(&format!(
        "Applied IPTV mode={mode} wan={wan_subif} ports=({}) br-lan=({})",
        sel_ports.join(" "),
        remain_ports.join(" ")
    ));
    Ok(ApplyResult {
        action: apply_action,
        restored_ports: apply_restored,
    })
}

pub fn apply_omc_service() -> Result<(), String> {
    ensure_uci_config_section("zte_omcproxy", "main", "omcproxy");
    let _ = uci_commit("zte_omcproxy");

    if uci_get_or("zte_omcproxy.main.enabled", "0") == "1" {
        if !is_executable("/etc/init.d/zte-iptv-omcproxy") {
            return Err("未找到 /etc/init.d/zte-iptv-omcproxy 服务脚本".to_string());
        }
        let _ = run_quiet("/etc/init.d/zte-iptv-omcproxy", &["enable"]);
        let _ = run_quiet("/etc/init.d/zte-iptv-omcproxy", &["restart"]);
    } else if is_executable("/etc/init.d/zte-iptv-omcproxy") {
        let _ = run_quiet("/etc/init.d/zte-iptv-omcproxy", &["stop"]);
        let _ = run_quiet("/etc/init.d/zte-iptv-omcproxy", &["disable"]);
    }
    Ok(())
}

pub fn stop_omc_service() {
    ensure_uci_config_section("zte_omcproxy", "main", "omcproxy");
    let _ = uci_set("zte_omcproxy.main.enabled=0");
    let _ = uci_commit("zte_omcproxy");
    if is_executable("/etc/init.d/zte-iptv-omcproxy") {
        let _ = run_quiet("/etc/init.d/zte-iptv-omcproxy", &["stop"]);
        let _ = run_quiet("/etc/init.d/zte-iptv-omcproxy", &["disable"]);
    }
}

pub fn apply_msd_service() -> Result<(), String> {
    ensure_uci_config_section("zte_msd", "main", "msd");
    let _ = uci_commit("zte_msd");

    let msd_port = parse_msd_port(uci_get("zte_msd.main.port").as_deref()).to_string();
    if uci_exists("firewall.zte_iptv_lan_msd") {
        let cur_fw_port = uci_get("firewall.zte_iptv_lan_msd.dest_port").unwrap_or_default();
        if cur_fw_port != msd_port {
            let _ = uci_set(&format!("firewall.zte_iptv_lan_msd.dest_port={msd_port}"));
            let _ = uci_commit("firewall");
            if is_executable("/etc/init.d/firewall") {
                let _ = run_quiet("/etc/init.d/firewall", &["reload"]);
            }
        }
    }

    if uci_get_or("zte_msd.main.enabled", "0") == "1" {
        if !is_executable("/etc/init.d/zte-iptv-msd") {
            return Err("未找到 /etc/init.d/zte-iptv-msd 服务脚本".to_string());
        }
        let _ = run_quiet("/etc/init.d/zte-iptv-msd", &["enable"]);
        let _ = run_quiet("/etc/init.d/zte-iptv-msd", &["restart"]);
    } else if is_executable("/etc/init.d/zte-iptv-msd") {
        let _ = run_quiet("/etc/init.d/zte-iptv-msd", &["stop"]);
        let _ = run_quiet("/etc/init.d/zte-iptv-msd", &["disable"]);
    }
    Ok(())
}

pub fn stop_msd_service() {
    ensure_uci_config_section("zte_msd", "main", "msd");
    let _ = uci_set("zte_msd.main.enabled=0");
    let _ = uci_commit("zte_msd");
    if is_executable("/etc/init.d/zte-iptv-msd") {
        let _ = run_quiet("/etc/init.d/zte-iptv-msd", &["stop"]);
        let _ = run_quiet("/etc/init.d/zte-iptv-msd", &["disable"]);
    }
}

pub fn renew_ipoe_wan() {
    if uci_get_or("zte_iptv.main.enabled", "0") == "1" && uci_exists("network.zte_iptv_wan") {
        refresh_dynamic_opt60_if_needed();
        if !run_quiet("ubus", &["call", "network.interface.zte_iptv_wan", "renew"]) {
            let _ = run_quiet("ifup", &["zte_iptv_wan"]);
        }
    }
}
