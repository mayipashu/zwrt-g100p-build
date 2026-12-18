// SPDX-License-Identifier: GPL-2.0-only
//! `zwrt-netd`: Pure-Rust RTNETLINK Network, Multi-WAN Hardware Offload,
//! PPPoE/DHCP Client Supervisor, and TUN-XDP × IPsec/kTLS Hardware Turbo Manager
//! for ZWRT-OS 2.0 (replacing OpenWrt `netifd`).

pub mod client;
pub mod config;
pub mod multiwan;
pub mod netlink;
pub mod turbo;

use crate::client::{
    sync_resolv_conf, PppoeSessionSpec, PppoeSupervisor, ALT_PPP_RESOLV_PATH,
    DEFAULT_PPP_RESOLV_PATH, DEFAULT_SYS_RESOLV_PATH,
};
use crate::config::{
    load_config, BridgeCfg, ConfigWatcher, NetConfig, WanCfg, WanProto, DEFAULT_CONFIG_PATH,
    DEFAULT_STATE_PATH,
};
use crate::multiwan::{flush_wan_device, probe_target, MultiWanController, WanHealthState};
use crate::netlink::{
    format_mac, ioctl_bridge_del_if, ioctl_ifindex, ipv4_broadcast, RtNetlinkSocket,
};
use crate::turbo::collect_turbo_snapshot;
use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{signal, AF_INET, AF_INET6, SIGHUP, SIGINT, SIGTERM};
use zte_sys::sysfs::resolve_path;

pub const DEFAULT_ZWRT_CORE_BIN: &str = "/sbin/zwrt-core";

static STOP_FLAG: AtomicBool = AtomicBool::new(false);
static RELOAD_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_stop_signal(_sig: std::os::raw::c_int) {
    STOP_FLAG.store(true, Ordering::SeqCst);
}

extern "C" fn handle_reload_signal(_sig: std::os::raw::c_int) {
    RELOAD_FLAG.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    STOP_FLAG.store(false, Ordering::SeqCst);
    RELOAD_FLAG.store(false, Ordering::SeqCst);
    let stop_handler = handle_stop_signal as *const () as usize;
    let reload_handler = handle_reload_signal as *const () as usize;
    unsafe {
        signal(SIGTERM, stop_handler);
        signal(SIGINT, stop_handler);
        signal(SIGHUP, reload_handler);
    }
}

const USAGE: &str = "\
Usage: zwrt-netd <command> [options]

Commands:
  daemon         Run Multi-WAN sub-500ms prober, failover/ZCAM flush & TUN-XDP supervisor
  apply          Apply bridges, VLANs, IPs, routes, policy rules & turbo IRQ alignment
  status         Show live RTNETLINK links/addresses/routes and Multi-WAN status
  wan-probe      Run active health probes across configured WANs (or --target <spec>)
  turbo-status   Inspect TUN-XDP (286), CPU0/CPU1 IRQ affinity & IPsec/kTLS PD0 (258)
  flush-wan      Trigger per-wanid ZCAM hardware offload flush (<wan_id|all>)

Options:
  --config <path>       Config file path (default: /etc/zwrt/config.toml)
  --state <path>        State JSON path (default: /run/zwrt/net-state.json)
  --target <spec>       Single probe target (tcp://ip:port, udp://ip:port, icmp://ip)
  --interval-ms <ms>    Override daemon probe interval
  --once                Run a single daemon cycle and exit
  --dry-run             Plan changes without modifying kernel interfaces
  --apply               Apply TUN-XDP fastpath + CPU0/CPU1 IRQ affinity in turbo-status
  --json                Emit machine-readable JSON output
  -h, --help            Show this help message
";

#[derive(Clone, Debug, Default)]
pub struct ApplyReport {
    pub dry_run: bool,
    pub actions: Vec<String>,
    pub errors: Vec<String>,
}

impl ApplyReport {
    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.kv_bool("dry_run", self.dry_run);
        w.kv_u64("action_count", self.actions.len() as u64);
        w.kv_u64("error_count", self.errors.len() as u64);
        w.key_arr("actions");
        for a in &self.actions {
            w.val_str(a);
        }
        w.end_arr();
        w.key_arr("errors");
        for e in &self.errors {
            w.val_str(e);
        }
        w.end_arr();
        w.end_obj();
        w.into_string()
    }
}

/// A planned bridge port removal needed before configuring a WAN or VLAN on that port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeRemovalOp {
    pub bridge: String,
    pub device: String,
}

/// Collect unique base physical device names claimed by enabled `[wan.*]` sections
/// (e.g. `lan1.41` -> `lan1`, `pon` -> `pon`).
pub fn enabled_wan_base_devices(wans: &[WanCfg]) -> Vec<String> {
    let mut out = Vec::new();
    for wan in wans {
        if !wan.enabled {
            continue;
        }
        let base = wan.base_device();
        if !base.is_empty() && !out.iter().any(|x| x == base) {
            out.push(base.to_string());
        }
    }
    out
}

/// Filter bridge ports to exclude any physical port currently claimed by an enabled `[wan.*]`.
pub fn effective_bridge_ports(br: &BridgeCfg, wans: &[WanCfg]) -> Vec<String> {
    let claimed: BTreeSet<String> = enabled_wan_base_devices(wans).into_iter().collect();
    br.ports
        .iter()
        .filter(|p| !claimed.contains(p.as_str()))
        .cloned()
        .collect()
}

/// Plan explicit bridge port removals for every enabled `[wan.*]` base physical device
/// (`lan1`..`lan5`, `pon`, etc.) that is present in declared bridges or live sysfs `brif/`.
pub fn plan_wan_bridge_removals(
    cfg: &NetConfig,
    sys_root: Option<&Path>,
) -> Vec<BridgeRemovalOp> {
    let wan_bases = enabled_wan_base_devices(&cfg.wans);
    if wan_bases.is_empty() {
        return Vec::new();
    }

    let mut ops: Vec<BridgeRemovalOp> = Vec::new();
    let mut push_unique = |bridge: String, device: String| {
        let op = BridgeRemovalOp { bridge, device };
        if !ops.contains(&op) {
            ops.push(op);
        }
    };

    // 1. Any enabled WAN base device still listed in declared `[lan]` / bridge ports
    for br in &cfg.bridges {
        for base in &wan_bases {
            if br.ports.iter().any(|p| p == base) {
                push_unique(br.name.clone(), base.clone());
            }
        }
    }

    // 2. Any enabled WAN base device currently enslaved in live sysfs (`/sys/class/net/<br>/brif/<dev>`)
    if let Some(root) = sys_root {
        let net_dir = root.join("class/net");
        if let Ok(entries) = fs::read_dir(&net_dir) {
            let mut bridge_names: Vec<String> = entries
                .flatten()
                .filter_map(|e| {
                    let path = e.path();
                    if path.join("brif").is_dir() {
                        e.file_name().to_str().map(|s| s.to_string())
                    } else {
                        None
                    }
                })
                .collect();
            bridge_names.sort();
            for br_name in bridge_names {
                let brif = net_dir.join(&br_name).join("brif");
                for base in &wan_bases {
                    if brif.join(base).exists() {
                        push_unique(br_name.clone(), base.clone());
                    }
                }
            }
        }
    }

    ops
}

/// Apply declared topology (WAN un-bridging, 802.1Q VLANs, bridges, port enslavement,
/// links, IPs, routes, rules, turbo).
pub fn apply_network_config(cfg: &NetConfig, dry_run: bool) -> ApplyReport {
    let mut report = ApplyReport {
        dry_run,
        actions: Vec::new(),
        errors: Vec::new(),
    };

    let mut nl = if dry_run {
        None
    } else {
        match RtNetlinkSocket::open() {
            Ok(sock) => Some(sock),
            Err(e) => {
                report.errors.push(format!("open rtnetlink failed: {e}"));
                None
            }
        }
    };

    // 0. Un-bridge any enabled WAN base physical devices (`lan1`..`lan5`, `pon`, etc.)
    //    BEFORE creating VLAN subinterfaces or bringing up WAN / PPPoE!
    let sys_root = resolve_path("/sys");
    let mut removals = plan_wan_bridge_removals(cfg, Some(&sys_root));
    let wan_bases = enabled_wan_base_devices(&cfg.wans);

    if let Some(ref mut sock) = nl {
        if let Ok(links) = sock.dump_links() {
            for base in &wan_bases {
                if let Some(link) = links.iter().find(|l| &l.name == base) {
                    if let Some(master_idx) = link.master_ifindex.filter(|&m| m > 0) {
                        let master_name = links
                            .iter()
                            .find(|l| l.ifindex == master_idx)
                            .map(|l| l.name.clone())
                            .unwrap_or_else(|| "br-lan".to_string());
                        let op = BridgeRemovalOp {
                            bridge: master_name,
                            device: base.clone(),
                        };
                        if !removals.contains(&op) {
                            removals.push(op);
                        }
                    }
                }
            }
        }
    }

    for op in &removals {
        report
            .actions
            .push(format!("bridge delif {} dev {}", op.bridge, op.device));
        if let Some(ref mut sock) = nl {
            if let Ok(pidx) = ioctl_ifindex(&op.device) {
                if let Err(nl_err) = sock.unslave_port(pidx as i32) {
                    if let Err(io_err) = ioctl_bridge_del_if(&op.bridge, &op.device) {
                        report.errors.push(format!(
                            "delif {} from {}: netlink={nl_err}, ioctl={io_err}",
                            op.device, op.bridge
                        ));
                    }
                }
            }
        }
    }

    // Ensure base physical WAN devices are administratively UP before VLAN creation / PPPoE dial
    if let Some(ref mut sock) = nl {
        for base in &wan_bases {
            if let Ok(pidx) = ioctl_ifindex(base) {
                let _ = sock.set_link(pidx as i32, Some(true), None, None);
            }
        }
    }

    // 1. Create 802.1Q VLAN subinterfaces
    for vlan in &cfg.vlans {
        report.actions.push(format!(
            "vlan create {} parent={} id={}",
            vlan.name, vlan.parent, vlan.vlan_id
        ));
        if let Some(ref mut sock) = nl {
            match ioctl_ifindex(&vlan.parent) {
                Ok(pidx) => {
                    let _ = sock.set_link(pidx as i32, Some(true), None, None);
                    if let Err(e) = sock.create_vlan(&vlan.name, pidx as i32, vlan.vlan_id) {
                        report
                            .errors
                            .push(format!("create vlan {}: {e}", vlan.name));
                    } else if let Ok(vidx) = ioctl_ifindex(&vlan.name) {
                        if let Err(e) = sock.set_link(vidx as i32, Some(true), vlan.mtu, None) {
                            report.errors.push(format!("up vlan {}: {e}", vlan.name));
                        }
                    }
                }
                Err(e) => report
                    .errors
                    .push(format!("parent {} missing for {}: {e}", vlan.parent, vlan.name)),
            }
        }
    }

    // 2. Create bridges, enslave non-WAN ports, bring UP, assign IPv4/IPv6
    for br in &cfg.bridges {
        let active_ports = effective_bridge_ports(br, &cfg.wans);
        report.actions.push(format!(
            "bridge create {} stp={} ports=[{}]",
            br.name,
            br.stp,
            active_ports.join(",")
        ));
        if let Some(ref mut sock) = nl {
            if let Err(e) = sock.create_bridge(&br.name, br.stp) {
                report.errors.push(format!("create bridge {}: {e}", br.name));
                continue;
            }
            let Ok(br_idx) = ioctl_ifindex(&br.name) else {
                report
                    .errors
                    .push(format!("bridge {} ifindex lookup failed", br.name));
                continue;
            };
            for port in &active_ports {
                match ioctl_ifindex(port) {
                    Ok(pidx) => {
                        if let Err(e) = sock.enslave_port(pidx as i32, br_idx as i32) {
                            report
                                .errors
                                .push(format!("enslave {} -> {}: {e}", port, br.name));
                        }
                        let _ = sock.set_link(pidx as i32, Some(true), None, None);
                    }
                    Err(e) => report
                        .errors
                        .push(format!("port {} missing for {}: {e}", port, br.name)),
                }
            }
            if let Err(e) = sock.set_link(br_idx as i32, Some(true), br.mtu, None) {
                report.errors.push(format!("up bridge {}: {e}", br.name));
            }
            if let Some(ip4) = br.ipv4 {
                let bcast = ipv4_broadcast(ip4, br.prefix_v4);
                report
                    .actions
                    .push(format!("addr add {}/{} dev {}", ip4, br.prefix_v4, br.name));
                if let Err(e) = sock.add_addr_v4(br_idx, ip4, br.prefix_v4, Some(bcast)) {
                    report
                        .errors
                        .push(format!("add v4 {}/{} on {}: {e}", ip4, br.prefix_v4, br.name));
                }
            }
            if let Some(ip6) = br.ipv6 {
                report
                    .actions
                    .push(format!("addr6 add {}/{} dev {}", ip6, br.prefix_v6, br.name));
                if let Err(e) = sock.add_addr_v6(br_idx, ip6, br.prefix_v6) {
                    report
                        .errors
                        .push(format!("add v6 {}/{} on {}: {e}", ip6, br.prefix_v6, br.name));
                }
            }
        } else {
            if let Some(ip4) = br.ipv4 {
                report
                    .actions
                    .push(format!("addr add {}/{} dev {}", ip4, br.prefix_v4, br.name));
            }
            if let Some(ip6) = br.ipv6 {
                report
                    .actions
                    .push(format!("addr6 add {}/{} dev {}", ip6, br.prefix_v6, br.name));
            }
        }
    }

    // 3. Configure WAN links, static IPs, per-WAN tables & policy rules
    for wan in &cfg.wans {
        if !wan.enabled {
            continue;
        }
        report.actions.push(format!(
            "wan {} dev={} proto={} table={} wan_id={} metric={}",
            wan.name,
            wan.ifname,
            wan.proto.as_str(),
            wan.table_id,
            wan.wan_id,
            wan.metric
        ));
        if let Some(ref mut sock) = nl {
            if let Ok(idx) = ioctl_ifindex(&wan.ifname) {
                let _ = sock.set_link(idx as i32, Some(true), wan.mtu, None);
                if wan.proto == WanProto::Static {
                    if let Some(ip4) = wan.ipv4 {
                        let bcast = ipv4_broadcast(ip4, wan.prefix_v4);
                        let _ = sock.add_addr_v4(idx, ip4, wan.prefix_v4, Some(bcast));
                    }
                    if let Some(ip6) = wan.ipv6 {
                        let _ = sock.add_addr_v6(idx, ip6, wan.prefix_v6);
                    }
                }
            }
        }
    }

    let mw = MultiWanController::new(cfg.multiwan.clone(), cfg.wans.clone());
    if let Some(ref mut sock) = nl {
        if let Err(e) = mw.apply_routes(sock) {
            report.errors.push(format!("apply routes failed: {e}"));
        }
    }

    // 4. TUN-XDP + IRQ affinity alignment
    report.actions.push(format!(
        "turbo enabled={} npu_cpu={} wifi_cpu={} ipsec_cpu={}",
        cfg.turbo.enabled, cfg.turbo.npu_irq_cpu, cfg.turbo.wifi_irq_cpu, cfg.turbo.ipsec_irq_cpu
    ));
    if !dry_run {
        let _ = collect_turbo_snapshot(&cfg.turbo, true);
    }

    report
}

fn cmd_status(cfg: &NetConfig, json_mode: bool, out: &mut dyn Write) -> i32 {
    let mut links = Vec::new();
    let mut addrs = Vec::new();
    let mut routes = Vec::new();
    let mut fdb_count = 0usize;
    let mut nl_ok = false;

    if let Ok(mut sock) = RtNetlinkSocket::open() {
        nl_ok = true;
        if let Ok(l) = sock.dump_links() {
            links = l;
        }
        if let Ok(mut a4) = sock.dump_addrs(AF_INET as u8) {
            addrs.append(&mut a4);
        }
        if let Ok(mut a6) = sock.dump_addrs(AF_INET6 as u8) {
            addrs.append(&mut a6);
        }
        if let Ok(r4) = sock.dump_routes(AF_INET as u8) {
            routes = r4;
        }
        if let Ok(fdb) = sock.dump_fdb() {
            fdb_count = fdb.len();
        }
    }

    let turbo_snap = collect_turbo_snapshot(&cfg.turbo, false);
    let mw = MultiWanController::new(cfg.multiwan.clone(), cfg.wans.clone());

    if json_mode {
        let mut w = JsonWriter::with_capacity(2048);
        w.begin_obj();
        w.kv_bool("netlink_ok", nl_ok);
        w.kv_u64("link_count", links.len() as u64);
        w.kv_u64("addr_count", addrs.len() as u64);
        w.kv_u64("route_count", routes.len() as u64);
        w.kv_u64("fdb_count", fdb_count as u64);
        w.key_arr("links");
        for l in &links {
            w.begin_obj();
            w.kv_i64("ifindex", l.ifindex as i64);
            w.kv_str("name", &l.name);
            w.kv_u64("mtu", l.mtu as u64);
            w.kv_bool("up", l.up);
            w.kv_bool("lower_up", l.lower_up);
            w.kv_opt_str("mac", l.mac.as_ref().map(format_mac).as_deref());
            w.kv_opt_str("kind", l.kind.as_deref());
            w.end_obj();
        }
        w.end_arr();
        w.kv_raw("multiwan", &mw.to_json());
        w.kv_raw("turbo", &turbo_snap.to_json());
        w.end_obj();
        let _ = writeln!(out, "{}", w.into_string());
    } else {
        let _ = writeln!(
            out,
            "zwrt-netd status: netlink={} links={} addrs={} routes={} fdb={}",
            if nl_ok { "ok" } else { "unavailable" },
            links.len(),
            addrs.len(),
            routes.len(),
            fdb_count
        );
        for l in &links {
            let mac_s = l
                .mac
                .as_ref()
                .map(format_mac)
                .unwrap_or_else(|| "00:00:00:00:00:00".to_string());
            let _ = writeln!(
                out,
                "  [{:>2}] {:<14} mtu={:<5} state={:<4} mac={} kind={}",
                l.ifindex,
                l.name,
                l.mtu,
                if l.up { "UP" } else { "DOWN" },
                mac_s,
                l.kind.as_deref().unwrap_or("-")
            );
        }
        let _ = writeln!(
            out,
            "Multi-WAN: mode={} interval={}ms fail_thresh={} primary={}",
            cfg.multiwan.mode.as_str(),
            cfg.multiwan.probe_interval_ms,
            cfg.multiwan.fail_threshold,
            mw.active_primary.as_deref().unwrap_or("none")
        );
    }
    0
}

fn cmd_wan_probe(
    cfg: &NetConfig,
    single_target: Option<&str>,
    state_path: &PathBuf,
    json_mode: bool,
    out: &mut dyn Write,
) -> i32 {
    if let Some(tgt) = single_target {
        let timeout = Duration::from_millis(cfg.multiwan.probe_timeout_ms);
        let res = probe_target(tgt, timeout, None);
        if json_mode {
            let mut w = JsonWriter::with_capacity(256);
            w.begin_obj();
            w.kv_str("target", &res.target);
            w.kv_str("method", res.method.as_str());
            w.kv_bool("reachable", res.reachable);
            w.kv_u64("rtt_us", res.rtt_us);
            w.kv_opt_str("error", res.error.as_deref());
            w.end_obj();
            let _ = writeln!(out, "{}", w.into_string());
        } else {
            let _ = writeln!(
                out,
                "probe {} [{}]: reachable={} rtt={}us err={}",
                res.target,
                res.method.as_str(),
                res.reachable,
                res.rtt_us,
                res.error.as_deref().unwrap_or("-")
            );
        }
        return if res.reachable { 0 } else { 1 };
    }

    let mut mw = MultiWanController::new(cfg.multiwan.clone(), cfg.wans.clone());
    let results = mw.probe_all_once(false);
    let _ = mw.write_state_atomic(state_path);
    if json_mode {
        let _ = writeln!(out, "{}", mw.to_json());
    } else {
        for (name, res) in results {
            let _ = writeln!(
                out,
                "wan={:<8} target={:<22} method={:<4} ok={:<5} rtt={}us",
                name,
                res.target,
                res.method.as_str(),
                res.reachable,
                res.rtt_us
            );
        }
    }
    0
}

fn cmd_turbo_status(cfg: &NetConfig, apply: bool, json_mode: bool, out: &mut dyn Write) -> i32 {
    let snap = collect_turbo_snapshot(&cfg.turbo, apply);
    if json_mode {
        let _ = writeln!(out, "{}", snap.to_json());
    } else {
        let _ = writeln!(
            out,
            "TUN-XDP Turbo (magic=0x{:08x}): tun_devs={} npu_fastpath={} enabled={} active={} rx_xmit={} csum_valid={}",
            snap.csum_valid_magic,
            snap.tun_interfaces.len(),
            if snap.tun_fastpath.available { "present" } else { "absent" },
            snap.tun_fastpath.enabled,
            snap.tun_fastpath.active,
            snap.tun_fastpath.rx_xmit_packets,
            snap.tun_fastpath.rx_csum_valid
        );
        for t in &snap.tun_interfaces {
            let _ = writeln!(
                out,
                "  tun={:<12} flags=0x{:04x} no_pi={} vnet_hdr={} eligible={} txqlen={}",
                t.name, t.tun_flags, t.no_pi, t.vnet_hdr, t.xdp_fastpath_eligible, t.tx_queue_len
            );
        }
        let _ = writeln!(
            out,
            "IPsec/kTLS PD0 (258): avail={} slots={}/{} bpool={}/{} ({} KiB) zc={:.1}% pool_hit={:.1}% kmalloc={}",
            snap.ipsec_pd0.available,
            snap.ipsec_pd0.pd0_slots_free,
            snap.ipsec_pd0.pd0_slots_total,
            snap.ipsec_pd0.bpool_free,
            snap.ipsec_pd0.bpool_total,
            snap.ipsec_pd0.bpool_slot_kb,
            snap.ipsec_pd0.zero_copy_pct(),
            snap.ipsec_pd0.bpool_hit_pct(),
            snap.ipsec_pd0.gcm_kmalloc_bounce
        );
        let _ = writeln!(out, "IRQ Affinity ({} tracked):", snap.irq_affinity.len());
        for irq in &snap.irq_affinity {
            let _ = writeln!(
                out,
                "  irq={:<4} role={:<10} target=cpu{} mask={} name={}",
                irq.irq, irq.role, irq.target_cpu, irq.current_mask, irq.name
            );
        }
    }
    0
}

fn cmd_flush_wan(
    cfg: &NetConfig,
    target: &str,
    json_mode: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let wan_ids: Vec<u32> = if target == "all" {
        cfg.wans.iter().map(|w| w.wan_id).collect()
    } else if let Ok(id) = target.parse::<u32>() {
        vec![id]
    } else if let Some(w) = cfg.wans.iter().find(|w| w.name == target || w.ifname == target) {
        vec![w.wan_id]
    } else {
        let _ = writeln!(err, "zwrt-netd: invalid wan target '{target}' (use numeric wan_id, wan name, or 'all')");
        return 2;
    };

    let active_ifnames: Vec<String> = cfg
        .wans
        .iter()
        .filter(|w| w.enabled && !wan_ids.contains(&w.wan_id))
        .map(|w| w.ifname.clone())
        .collect();

    let mut results = Vec::new();
    for id in wan_ids {
        let target = cfg.wans.iter().find(|w| w.wan_id == id).filter(|target| {
            !cfg.wans.iter().any(|w| w.enabled && w.wan_id != id && w.ifname == target.ifname)
        });
        results.push(flush_wan_device(id, target.map(|w| w.ifname.as_str()), &active_ifnames));
    }

    if json_mode {
        let mut w = JsonWriter::with_capacity(512);
        w.begin_arr();
        for r in &results {
            w.begin_obj();
            w.kv_u64("wan_id", r.wan_id as u64);
            w.kv_bool("debugfs_flushed", r.debugfs_flushed);
            w.kv_opt_str("debugfs_path", r.debugfs_path.as_deref());
            w.kv_bool("ioctl_synced", r.ioctl_synced);
            w.kv_u64("wanid_mask", r.wanid_mask as u64);
            w.kv_u64("flushed", r.flushed as u64);
            w.kv_str("message", &r.message);
            w.end_obj();
        }
        w.end_arr();
        let _ = writeln!(out, "{}", w.into_string());
    } else {
        for r in &results {
            let _ = writeln!(
                out,
                "线路 {}：{}", r.wan_id, r.message
            );
        }
    }
    0
}

fn spawn_pppoe_supervisors(cfg: &NetConfig) -> Vec<PppoeSupervisor> {
    let mut sups = Vec::new();
    for wan in &cfg.wans {
        if wan.enabled && wan.proto == WanProto::Pppoe {
            if let Some(ref user) = wan.pppoe_user {
                if user.is_empty() {
                    continue;
                }
                let pass = wan.pppoe_pass.clone().unwrap_or_default();
                let mut sup = PppoeSupervisor::new(PppoeSessionSpec {
                    wan_name: wan.name.clone(),
                    ifname: wan.ifname.clone(),
                    ppp_ifname: Some(wan.ppp_ifname()),
                    unit: wan.wan_id,
                    username: user.clone(),
                    password: pass,
                    service: wan.pppoe_service.clone(),
                    mtu: wan.mtu.unwrap_or(1492),
                });
                let _ = sup.start();
                sups.push(sup);
            }
        }
    }
    sups
}

fn sync_system_resolv_from_config(cfg: &NetConfig) {
    let mut fallback_dns: Vec<String> = Vec::new();
    for wan in &cfg.wans {
        if !wan.enabled {
            continue;
        }
        for d in &wan.dns {
            if !fallback_dns.contains(d) {
                fallback_dns.push(d.clone());
            }
        }
    }
    let ppp_paths = [
        resolve_path(DEFAULT_PPP_RESOLV_PATH),
        resolve_path(ALT_PPP_RESOLV_PATH),
    ];
    let target = resolve_path(DEFAULT_SYS_RESOLV_PATH);
    let _ = sync_resolv_conf(&ppp_paths, &fallback_dns, &target);
}

fn trigger_fw_apply() {
    let core_bin = resolve_path(DEFAULT_ZWRT_CORE_BIN);
    if !core_bin.exists() {
        return;
    }
    let _ = Command::new(&core_bin)
        .args(["zwrt-fw", "apply"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn build_multiwan_controller(cfg: &NetConfig, override_interval_ms: Option<u64>) -> MultiWanController {
    let mut mw_cfg = cfg.multiwan.clone();
    if let Some(ms) = override_interval_ms {
        mw_cfg.probe_interval_ms = ms.clamp(25, 10_000);
    }
    MultiWanController::new(mw_cfg, cfg.wans.clone())
}

#[allow(clippy::too_many_arguments)]
fn cmd_daemon(
    initial_cfg: &NetConfig,
    config_path: Option<&str>,
    state_path: &PathBuf,
    override_interval_ms: Option<u64>,
    once: bool,
    json_mode: bool,
    out: &mut dyn Write,
) -> i32 {
    install_signal_handlers();

    let mut cfg = initial_cfg.clone();
    let watched_cfg_path = match config_path {
        Some(p) => PathBuf::from(p),
        None => resolve_path(DEFAULT_CONFIG_PATH),
    };
    let mut cfg_watcher = ConfigWatcher::new(watched_cfg_path, Duration::from_secs(1));
    let mut ppp_resolv_watcher = ConfigWatcher::new(
        resolve_path(DEFAULT_PPP_RESOLV_PATH),
        Duration::from_secs(1),
    );

    let mut mw = build_multiwan_controller(&cfg, override_interval_ms);
    let mut pppoe_sups: Vec<PppoeSupervisor> = Vec::new();
    let mut wan_was_up: Vec<bool> = vec![false; mw.wans.len()];

    if !once {
        let _ = apply_network_config(&cfg, false);
        pppoe_sups = spawn_pppoe_supervisors(&cfg);
        sync_system_resolv_from_config(&cfg);
    }

    let mut cycle = 0u64;
    loop {
        // Live reload on SIGHUP OR `/etc/zwrt/config.toml` mtime/content change (polled every 1s)
        let sig_reload = RELOAD_FLAG.swap(false, Ordering::SeqCst);
        let file_changed = !once && cfg_watcher.poll_changed();
        if !once && (sig_reload || file_changed) {
            if sig_reload {
                let _ = cfg_watcher.check_now();
            }
            eprintln!(
                "zwrt-netd: reloading configuration from {} (sighup={}, file_changed={})",
                cfg_watcher.path().display(),
                sig_reload,
                file_changed
            );
            for sup in &mut pppoe_sups {
                sup.stop();
            }
            pppoe_sups.clear();

            cfg = load_config(config_path);
            let _ = apply_network_config(&cfg, false);
            mw = build_multiwan_controller(&cfg, override_interval_ms);
            wan_was_up = vec![false; mw.wans.len()];
            pppoe_sups = spawn_pppoe_supervisors(&cfg);
            sync_system_resolv_from_config(&cfg);
            trigger_fw_apply();
        }

        let mut wan_transitioned_up = false;
        if let Ok(mut nl) = RtNetlinkSocket::open() {
            let newly_ip = mw.sync_live_wan_addrs(&mut nl);
            if !newly_ip.is_empty() {
                wan_transitioned_up = true;
            }
        }

        let _ = mw.probe_all_once(!once);

        for (idx, w) in mw.wans.iter().enumerate() {
            let is_up = w.cfg.enabled && (w.state == WanHealthState::Up || w.ipv4.is_some());
            if let Some(prev) = wan_was_up.get_mut(idx) {
                if is_up && !*prev {
                    wan_transitioned_up = true;
                }
                *prev = is_up;
            }
        }

        if let Ok(mut nl) = RtNetlinkSocket::open() {
            let _ = mw.apply_routes(&mut nl);
        }
        let _ = mw.write_state_atomic(state_path);

        if !once && (wan_transitioned_up || ppp_resolv_watcher.poll_changed()) {
            sync_system_resolv_from_config(&cfg);
        }
        if !once && wan_transitioned_up {
            trigger_fw_apply();
        }

        // Refresh TUN-XDP turbo alignment every ~10 seconds (or on single-shot cycle)
        if cycle % 64 == 0 {
            let _ = collect_turbo_snapshot(&cfg.turbo, !once);
        }
        for sup in &mut pppoe_sups {
            let _ = sup.poll();
        }

        if once {
            if json_mode {
                let _ = writeln!(out, "{}", mw.to_json());
            } else {
                let _ = writeln!(
                    out,
                    "zwrt-netd daemon --once complete (state written to {})",
                    state_path.display()
                );
            }
            break;
        }
        cycle = cycle.saturating_add(1);
        if STOP_FLAG.load(Ordering::SeqCst) {
            break;
        }
        thread::sleep(Duration::from_millis(mw.cfg.probe_interval_ms));
    }

    for sup in &mut pppoe_sups {
        sup.stop();
    }
    0
}

/// Core testable CLI entrypoint (`args[0]` = binary/applet name, `args[1..]` = subcommand & flags).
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
    let mut state_path: Option<String> = None;
    let mut target: Option<String> = None;
    let mut interval_ms: Option<u64> = None;
    let mut once = false;
    let mut dry_run = false;
    let mut apply_flag = false;
    let mut json_mode = false;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 2usize;
    while i < args.len() {
        match args[i].as_str() {
            "--config" if i + 1 < args.len() => {
                i += 1;
                config_path = Some(args[i].clone());
            }
            "--state" if i + 1 < args.len() => {
                i += 1;
                state_path = Some(args[i].clone());
            }
            "--target" if i + 1 < args.len() => {
                i += 1;
                target = Some(args[i].clone());
            }
            "--interval-ms" if i + 1 < args.len() => {
                i += 1;
                match args[i].parse::<u64>() {
                    Ok(v) => interval_ms = Some(v),
                    Err(_) => {
                        let _ = writeln!(err, "zwrt-netd: invalid --interval-ms '{}'", args[i]);
                        return 2;
                    }
                }
            }
            "--once" => once = true,
            "--dry-run" => dry_run = true,
            "--apply" => apply_flag = true,
            "--json" => json_mode = true,
            "-h" | "--help" => {
                let _ = out.write_all(USAGE.as_bytes());
                return 0;
            }
            other if !other.starts_with('-') => positional.push(other.to_string()),
            other => {
                let _ = writeln!(err, "zwrt-netd: unknown option '{other}'");
                return 2;
            }
        }
        i += 1;
    }

    let cfg = load_config(config_path.as_deref());
    let resolved_state = match state_path {
        Some(p) => PathBuf::from(p),
        None => resolve_path(DEFAULT_STATE_PATH),
    };

    match sub {
        "daemon" => cmd_daemon(
            &cfg,
            config_path.as_deref(),
            &resolved_state,
            interval_ms,
            once,
            json_mode,
            out,
        ),
        "apply" => {
            let report = apply_network_config(&cfg, dry_run);
            if json_mode {
                let _ = writeln!(out, "{}", report.to_json());
            } else {
                let _ = writeln!(
                    out,
                    "zwrt-netd apply (dry_run={}): {} actions, {} errors",
                    report.dry_run,
                    report.actions.len(),
                    report.errors.len()
                );
                for a in &report.actions {
                    let _ = writeln!(out, "  + {a}");
                }
                for e in &report.errors {
                    let _ = writeln!(out, "  ! {e}");
                }
            }
            if report.errors.is_empty() { 0 } else { 1 }
        }
        "status" => cmd_status(&cfg, json_mode, out),
        "wan-probe" => cmd_wan_probe(&cfg, target.as_deref(), &resolved_state, json_mode, out),
        "turbo-status" => cmd_turbo_status(&cfg, apply_flag, json_mode, out),
        "flush-wan" => {
            let tgt = positional.first().map(|s| s.as_str()).unwrap_or("0");
            cmd_flush_wan(&cfg, tgt, json_mode, out, err)
        }
        other => {
            let _ = writeln!(err, "zwrt-netd: unknown command '{other}'");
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
    use crate::client::{
        build_dhcpv6_solicit, DhcpClientAction, DhcpClientMachine, DhcpClientState, DhcpV4Message,
        PppoeDiscoveryFrame, BOOTREPLY, DHCPACK, DHCPDISCOVER, DHCPNAK, DHCPOFFER, DHCPREQUEST,
        PPPOE_CODE_PADI, PPPOE_CODE_PADO, PPPOE_CODE_PADR, PPPOE_CODE_PADS,
    };
    use crate::config::{parse_toml_config, MultiWanCfg, MultiWanMode, TurboCfg, WanCfg};
    use crate::multiwan::{
        build_icmp_echo_request, internet_checksum, parse_icmp_echo_reply, DefaultRoutePlan,
        WanHealthState,
    };
    use crate::netlink::{
        build_addr_v4, build_addr_v6, build_create_bridge, build_create_vlan,
        build_ecmp_default_route_v4, build_enslave_port, build_route_v4, build_rule_v4,
        build_set_link, parse_ack, parse_links, EcmpNextHop, NlAttrIter, NlMsgIter, IFLA_IFNAME,
        IFLA_INFO_DATA, IFLA_INFO_KIND, IFLA_LINKINFO, IFLA_MASTER, IFLA_MTU, IFLA_VLAN_ID,
        NLMSG_ERROR, RTM_NEWADDR, RTM_NEWLINK, RTM_NEWROUTE, RTM_NEWRULE, RTM_SETLINK,
        RT_TABLE_MAIN,
    };
    use crate::turbo::{
        build_tun_fastpath_cmd, parse_ipsec_pd0_stats, IFF_NO_PI, IFF_TUN, IFF_VNET_HDR,
        TUN_XDP_META_CSUM_VALID_MAGIC,
    };
    use std::fs;
    use std::net::{Ipv4Addr, Ipv6Addr, TcpListener};
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    fn make_temp_sysroot(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "zwrt_netd_test_{}_{}_{}",
            tag,
            std::process::id(),
            zte_sys::libc_ffi::monotonic_ns()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn rtnetlink_bridge_vlan_enslave_route_rule_encoding() {
        let br = build_create_bridge(7, "br-lan", true);
        let (hdr, payload) = NlMsgIter::new(&br).next().unwrap();
        assert_eq!(hdr.nlmsg_type, RTM_NEWLINK);
        assert_eq!(hdr.nlmsg_seq, 7);
        assert_eq!(hdr.nlmsg_len as usize, br.len());
        let attrs: Vec<(u16, &[u8])> = NlAttrIter::new(&payload[16..]).collect();
        assert!(attrs
            .iter()
            .any(|(t, v)| *t == IFLA_IFNAME && zte_sys::libc_ffi::cstr_from_buf(v) == "br-lan"));
        let li = attrs.iter().find(|(t, _)| *t == IFLA_LINKINFO).unwrap().1;
        let li_attrs: Vec<(u16, &[u8])> = NlAttrIter::new(li).collect();
        assert!(li_attrs
            .iter()
            .any(|(t, v)| *t == IFLA_INFO_KIND && zte_sys::libc_ffi::cstr_from_buf(v) == "bridge"));

        let vlan = build_create_vlan(8, "pon.41", 3, 41);
        let (vhdr, vpay) = NlMsgIter::new(&vlan).next().unwrap();
        assert_eq!(vhdr.nlmsg_type, RTM_NEWLINK);
        let vattrs: Vec<(u16, &[u8])> = NlAttrIter::new(&vpay[16..]).collect();
        let vli = vattrs.iter().find(|(t, _)| *t == IFLA_LINKINFO).unwrap().1;
        let vdata = NlAttrIter::new(vli)
            .find(|(t, _)| *t == IFLA_INFO_DATA)
            .unwrap()
            .1;
        let vid = NlAttrIter::new(vdata)
            .find(|(t, _)| *t == IFLA_VLAN_ID)
            .unwrap()
            .1;
        assert_eq!(u16::from_ne_bytes([vid[0], vid[1]]), 41);

        let ens = build_enslave_port(9, 4, 2);
        let (ehdr, epay) = NlMsgIter::new(&ens).next().unwrap();
        assert_eq!(ehdr.nlmsg_type, RTM_SETLINK);
        let master = NlAttrIter::new(&epay[16..])
            .find(|(t, _)| *t == IFLA_MASTER)
            .unwrap()
            .1;
        assert_eq!(i32::from_ne_bytes([master[0], master[1], master[2], master[3]]), 2);

        let link_set = build_set_link(10, 4, Some(true), Some(1492), Some([0x02, 1, 2, 3, 4, 5]));
        let (_, lpay) = NlMsgIter::new(&link_set).next().unwrap();
        let mtu = NlAttrIter::new(&lpay[16..])
            .find(|(t, _)| *t == IFLA_MTU)
            .unwrap()
            .1;
        assert_eq!(u32::from_ne_bytes([mtu[0], mtu[1], mtu[2], mtu[3]]), 1492);

        let a4 = build_addr_v4(
            11,
            true,
            2,
            Ipv4Addr::new(192, 168, 1, 1),
            24,
            Some(Ipv4Addr::new(192, 168, 1, 255)),
        );
        assert_eq!(NlMsgIter::new(&a4).next().unwrap().0.nlmsg_type, RTM_NEWADDR);

        let a6 = build_addr_v6(12, true, 2, Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1), 64);
        assert_eq!(NlMsgIter::new(&a6).next().unwrap().0.nlmsg_type, RTM_NEWADDR);

        let rt = build_route_v4(
            13,
            true,
            None,
            Some(Ipv4Addr::new(10, 0, 0, 1)),
            Some(3),
            100,
            Some(10),
            None,
        );
        assert_eq!(NlMsgIter::new(&rt).next().unwrap().0.nlmsg_type, RTM_NEWROUTE);

        let ecmp = build_ecmp_default_route_v4(
            14,
            RT_TABLE_MAIN,
            Some(10),
            &[
                EcmpNextHop {
                    gateway: Some(Ipv4Addr::new(10, 0, 0, 1)),
                    oif: 3,
                    weight: 2,
                },
                EcmpNextHop {
                    gateway: Some(Ipv4Addr::new(10, 1, 0, 1)),
                    oif: 4,
                    weight: 1,
                },
            ],
        );
        assert_eq!(NlMsgIter::new(&ecmp).next().unwrap().0.nlmsg_type, RTM_NEWROUTE);

        let rule = build_rule_v4(
            15,
            true,
            101,
            101,
            Some((Ipv4Addr::new(10, 1, 0, 5), 32)),
            Some(0x200),
            Some(0xffff),
            None,
            None,
        );
        assert_eq!(NlMsgIter::new(&rule).next().unwrap().0.nlmsg_type, RTM_NEWRULE);

        // Verify ACK parser on synthetic NLMSG_ERROR (error=0 and error=-EEXIST)
        let mut ack_ok = vec![0u8; 20];
        ack_ok[0..4].copy_from_slice(&20u32.to_ne_bytes());
        ack_ok[4..6].copy_from_slice(&NLMSG_ERROR.to_ne_bytes());
        ack_ok[8..12].copy_from_slice(&15u32.to_ne_bytes());
        assert_eq!(parse_ack(&ack_ok, 15), Ok(true));
        ack_ok[16..20].copy_from_slice(&(-17i32).to_ne_bytes());
        assert_eq!(parse_ack(&ack_ok, 15), Err(17));

        // Parse synthetic link message
        let (parsed_links, _) = parse_links(&br);
        assert_eq!(parsed_links.len(), 1);
        assert_eq!(parsed_links[0].name, "br-lan");
        assert_eq!(parsed_links[0].kind.as_deref(), Some("bridge"));
    }

    #[test]
    fn live_linux_rtnetlink_dumps_loopback() {
        let mut nl = RtNetlinkSocket::open().expect("open AF_NETLINK");
        let links = nl.dump_links().expect("dump_links");
        assert!(
            links.iter().any(|l| l.name == "lo" && l.up),
            "expected active 'lo' link from kernel RTNETLINK, got: {:?}",
            links
        );
        let addrs = nl.dump_addrs(AF_INET as u8).expect("dump_addrs");
        assert!(
            addrs
                .iter()
                .any(|a| a.addr == crate::netlink::IpAddrKind::V4(Ipv4Addr::LOCALHOST)),
            "expected 127.0.0.1 in RTNETLINK addresses"
        );
        let routes = nl.dump_routes(AF_INET as u8).expect("dump_routes");
        assert!(!routes.is_empty());
        let _ = nl.dump_fdb();
        assert!(ioctl_ifindex("lo").unwrap() > 0);
    }

    #[test]
    fn dhcpv4_client_state_machine_dora_and_renewal_and_nak() {
        let mac = [0x02, 0x79, 0x13, 0x30, 0x00, 0x01];
        let mut sm = DhcpClientMachine::new(mac, "zwrt-g100s", 0x1234_5678);
        let disc_raw = sm.build_discover(1000);
        assert_eq!(sm.state, DhcpClientState::Selecting);
        let disc = DhcpV4Message::decode(&disc_raw).unwrap();
        assert_eq!(disc.msg_type, DHCPDISCOVER);
        assert_eq!(disc.chaddr, mac);

        // Craft DHCPOFFER
        let offer = build_server_dhcp_reply(
            DHCPOFFER,
            sm.xid,
            mac,
            Ipv4Addr::new(100, 64, 0, 42),
            Ipv4Addr::new(100, 64, 0, 1),
            120,
        );
        let act1 = sm.on_packet(&offer, 1050);
        assert_eq!(sm.state, DhcpClientState::Requesting);
        let req_raw = match act1 {
            DhcpClientAction::Send(b) => b,
            other => panic!("expected Request Send, got {other:?}"),
        };
        let req = DhcpV4Message::decode(&req_raw).unwrap();
        assert_eq!(req.msg_type, DHCPREQUEST);
        assert_eq!(req.requested_ip, Some(Ipv4Addr::new(100, 64, 0, 42)));

        // Craft DHCPACK
        let ack = build_server_dhcp_reply(
            DHCPACK,
            sm.xid,
            mac,
            Ipv4Addr::new(100, 64, 0, 42),
            Ipv4Addr::new(100, 64, 0, 1),
            120,
        );
        let act2 = sm.on_packet(&ack, 1100);
        assert_eq!(sm.state, DhcpClientState::Bound);
        match act2 {
            DhcpClientAction::Bound(lease) => {
                assert_eq!(lease.ip, Ipv4Addr::new(100, 64, 0, 42));
                assert_eq!(lease.prefix_len(), 24);
                assert_eq!(lease.t1_secs, 60);
            }
            other => panic!("expected Bound, got {other:?}"),
        }

        // Advance past T1 (60s) -> transitions to Renewing
        let renew_act = sm.on_tick(1100 + 61_000);
        assert_eq!(sm.state, DhcpClientState::Renewing);
        assert!(matches!(renew_act, DhcpClientAction::Send(_)));

        // Server sends NAK -> returns to Selecting with fresh DISCOVER
        let nak = build_server_dhcp_reply(
            DHCPNAK,
            sm.xid,
            mac,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::new(100, 64, 0, 1),
            0,
        );
        let nak_act = sm.on_packet(&nak, 63_000);
        assert_eq!(sm.state, DhcpClientState::Selecting);
        assert!(matches!(nak_act, DhcpClientAction::LostLease(_)));

        // Also check DHCPv6 Solicit frame
        let sol6 = build_dhcpv6_solicit([0xaa, 0xbb, 0xcc], mac, 1);
        assert_eq!(sol6[0], 1); // SOLICIT
        assert_eq!(&sol6[1..4], &[0xaa, 0xbb, 0xcc]);
    }

    fn build_server_dhcp_reply(
        msg_type: u8,
        xid: u32,
        mac: [u8; 6],
        yiaddr: Ipv4Addr,
        server_id: Ipv4Addr,
        lease_secs: u32,
    ) -> Vec<u8> {
        let mut buf = vec![0u8; 240];
        buf[0] = BOOTREPLY;
        buf[1] = 1;
        buf[2] = 6;
        buf[4..8].copy_from_slice(&xid.to_be_bytes());
        buf[16..20].copy_from_slice(&yiaddr.octets());
        buf[20..24].copy_from_slice(&server_id.octets());
        buf[28..34].copy_from_slice(&mac);
        buf[236..240].copy_from_slice(&[99, 130, 83, 99]);
        buf.extend_from_slice(&[53, 1, msg_type]);
        buf.extend_from_slice(&[54, 4]);
        buf.extend_from_slice(&server_id.octets());
        if lease_secs > 0 {
            buf.extend_from_slice(&[1, 4, 255, 255, 255, 0]);
            buf.extend_from_slice(&[3, 4]);
            buf.extend_from_slice(&server_id.octets());
            buf.extend_from_slice(&[6, 4, 223, 5, 5, 5]);
            buf.extend_from_slice(&[51, 4]);
            buf.extend_from_slice(&lease_secs.to_be_bytes());
        }
        buf.push(255);
        buf
    }

    #[test]
    fn pppoe_discovery_codec_and_pppd_args() {
        let my_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
        let ac_mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let padi = PppoeDiscoveryFrame::new_padi(my_mac, "chinanet", 0xdead_beef);
        let wire = padi.encode();
        let dec = PppoeDiscoveryFrame::decode(&wire).unwrap();
        assert_eq!(dec.code, PPPOE_CODE_PADI);
        assert_eq!(dec.service_name, b"chinanet");
        assert_eq!(dec.host_uniq.as_deref(), Some(&0xdead_beefu32.to_be_bytes()[..]));

        let pado = PppoeDiscoveryFrame {
            dst_mac: my_mac,
            src_mac: ac_mac,
            code: PPPOE_CODE_PADO,
            session_id: 0,
            service_name: b"chinanet".to_vec(),
            ac_name: Some("BRAS-SH-01".to_string()),
            host_uniq: dec.host_uniq.clone(),
            ac_cookie: Some(vec![1, 2, 3, 4]),
        };
        let pado_dec = PppoeDiscoveryFrame::decode(&pado.encode()).unwrap();
        assert_eq!(pado_dec.ac_name.as_deref(), Some("BRAS-SH-01"));

        let padr = PppoeDiscoveryFrame::new_padr(
            my_mac,
            ac_mac,
            &pado_dec.service_name,
            pado_dec.host_uniq.as_deref().unwrap(),
            pado_dec.ac_cookie.as_deref(),
        );
        assert_eq!(PppoeDiscoveryFrame::decode(&padr.encode()).unwrap().code, PPPOE_CODE_PADR);

        let pads = PppoeDiscoveryFrame {
            dst_mac: my_mac,
            src_mac: ac_mac,
            code: PPPOE_CODE_PADS,
            session_id: 0x042a,
            service_name: b"chinanet".to_vec(),
            ac_name: None,
            host_uniq: dec.host_uniq,
            ac_cookie: None,
        };
        let pads_dec = PppoeDiscoveryFrame::decode(&pads.encode()).unwrap();
        assert_eq!(pads_dec.code, PPPOE_CODE_PADS);
        assert_eq!(pads_dec.session_id, 0x042a);

        let spec = PppoeSessionSpec {
            wan_name: "wan0".to_string(),
            ifname: "pon.41".to_string(),
            ppp_ifname: Some("pppoe-wan".to_string()),
            unit: 0,
            username: "user@isp".to_string(),
            password: "secret".to_string(),
            service: Some("chinanet".to_string()),
            mtu: 1500,
        };
        let args = spec.build_pppd_args();
        assert!(args.contains(&"nic-pon.41".to_string()));
        assert!(args.contains(&"1492".to_string()));
        assert!(args.contains(&"defaultroute".to_string()));
        assert!(args.contains(&"usepeerdns".to_string()));
        assert!(args.contains(&"persist".to_string()));
        assert!(args.contains(&"maxfail".to_string()));
        assert!(args.contains(&"lcp-echo-interval".to_string()));
        assert!(args.contains(&"10".to_string()));
        assert!(args.contains(&"lcp-echo-failure".to_string()));
        assert!(args.contains(&"3".to_string()));
        assert!(args.contains(&"rp_pppoe_service".to_string()));
        assert!(!args.contains(&"nodefaultroute".to_string()));
    }

    #[test]
    fn multiwan_sub500ms_failover_zcam_flush_and_balanced_ecmp() {
        let _guard = ENV_LOCK.lock().unwrap();
        let root = make_temp_sysroot("mw");
        let dbg_dir = root.join("sys/kernel/debug/zx279133-np");
        fs::create_dir_all(&dbg_dir).unwrap();
        let flush_file = dbg_dir.join("flush_wanid");
        fs::write(&flush_file, "").unwrap();
        std::env::set_var("ZTE_SYSROOT", &root);

        let mut wan0 = WanCfg::default_primary();
        wan0.gateway_v4 = Some(Ipv4Addr::new(10, 0, 0, 1));
        wan0.enabled = true;
        let mut wan1 = WanCfg::default_secondary();
        wan1.gateway_v4 = Some(Ipv4Addr::new(10, 1, 0, 1));
        wan1.enabled = true;

        let mw_cfg = MultiWanCfg {
            mode: MultiWanMode::Failover,
            probe_interval_ms: 150,
            probe_timeout_ms: 120,
            fail_threshold: 3, // 3 * 150ms = 450ms < 500ms!
            recover_threshold: 2,
        };
        let mut ctrl = MultiWanController::new(mw_cfg, vec![wan0, wan1]);

        // Both WANs healthy initially
        ctrl.apply_probe_result(0, true, 12_000, 1000, true);
        ctrl.apply_probe_result(1, true, 18_000, 1000, true);
        assert_eq!(ctrl.wans[0].state, WanHealthState::Up);
        assert_eq!(ctrl.wans[1].state, WanHealthState::Up);
        assert_eq!(ctrl.active_primary.as_deref(), Some("wan0"));

        // 3 consecutive probe failures on wan0 within 450ms -> switches to wan1 without guessing a hardware slot.
        assert!(ctrl.apply_probe_result(0, false, 0, 1150, true).is_none());
        assert!(ctrl.apply_probe_result(0, false, 0, 1300, true).is_none());
        let flush = ctrl.apply_probe_result(0, false, 0, 1450, true).unwrap();
        assert_eq!(flush.wan_id, 0);
        assert!(!flush.debugfs_flushed);
        assert_eq!(flush.flushed, 0);
        assert_eq!(fs::read_to_string(&flush_file).unwrap(), "");
        assert_eq!(ctrl.wans[0].state, WanHealthState::Down);
        assert_eq!(ctrl.active_primary.as_deref(), Some("wan1"));
        assert_eq!(ctrl.total_switches, 1);

        // Verify atomic state JSON export
        let state_file = root.join("run/zwrt/net-state.json");
        ctrl.write_state_atomic(&state_file).unwrap();
        let json = fs::read_to_string(&state_file).unwrap();
        assert!(json.contains("\"active_primary\":\"wan1\""));
        assert!(json.contains("\"zcam_flushes\":0"));

        // Switch mode to Balanced and recover wan0 -> ECMP multipath plan
        ctrl.cfg.mode = MultiWanMode::Balanced;
        ctrl.apply_probe_result(0, true, 11_000, 2000, true);
        ctrl.apply_probe_result(0, true, 11_000, 2150, true);
        assert_eq!(ctrl.wans[0].state, WanHealthState::Up);
        match ctrl.compute_route_plan() {
            DefaultRoutePlan::Balanced { members } => {
                assert_eq!(members.len(), 2);
                assert_eq!(members[0].0, "wan0");
                assert_eq!(members[1].0, "wan1");
            }
            other => panic!("expected Balanced ECMP plan, got {other:?}"),
        }

        std::env::remove_var("ZTE_SYSROOT");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn icmp_checksum_and_live_tcp_loopback_probe() {
        let req = build_icmp_echo_request(0x1337, 42, b"ZWRT-FAST");
        assert_eq!(internet_checksum(&req), 0);

        // Convert request to synthetic Echo Reply (type=0) and recompute checksum
        let mut reply = req.clone();
        reply[0] = 0;
        reply[2] = 0;
        reply[3] = 0;
        let csum = internet_checksum(&reply);
        reply[2..4].copy_from_slice(&csum.to_be_bytes());
        assert!(parse_icmp_echo_reply(&reply, 0x1337, 42));
        assert!(!parse_icmp_echo_reply(&reply, 0x9999, 42));

        // Live loopback TCP probe
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let _ = listener.accept();
        });
        let res = probe_target(&format!("tcp://{addr}"), Duration::from_millis(500), None);
        let _ = handle.join();
        assert!(res.reachable, "loopback TCP probe failed: {:?}", res);
        assert!(res.rtt_us < 200_000);
    }

    #[test]
    fn turbo_tun_xdp_discovery_irq_affinity_and_ipsec_258_stats() {
        let _guard = ENV_LOCK.lock().unwrap();
        let root = make_temp_sysroot("turbo");
        std::env::set_var("ZTE_SYSROOT", &root);

        // Mock TUN interface (Meta / sing-box IFF_TUN | IFF_NO_PI | IFF_VNET_HDR)
        let tun_dir = root.join("sys/class/net/Meta");
        fs::create_dir_all(&tun_dir).unwrap();
        fs::write(
            tun_dir.join("tun_flags"),
            format!("0x{:x}\n", IFF_TUN | IFF_NO_PI | IFF_VNET_HDR),
        )
        .unwrap();
        fs::write(tun_dir.join("operstate"), "unknown\n").unwrap();
        fs::write(tun_dir.join("tx_queue_len"), "2048\n").unwrap();

        // Mock /proc/interrupts and /proc/irq/*/smp_affinity
        fs::create_dir_all(root.join("proc/irq/42")).unwrap();
        fs::create_dir_all(root.join("proc/irq/55")).unwrap();
        fs::create_dir_all(root.join("proc/irq/68")).unwrap();
        fs::write(root.join("proc/irq/42/smp_affinity"), "3\n").unwrap();
        fs::write(root.join("proc/irq/55/smp_affinity"), "3\n").unwrap();
        fs::write(root.join("proc/irq/68/smp_affinity"), "3\n").unwrap();
        fs::write(
            root.join("proc/interrupts"),
            "           CPU0       CPU1\n \
             42:       1000          0     GICv3  74 Level     zx279133-np\n \
             55:        500          0     GICv3  87 Level     zx279133-ipsec\n \
             68:          0       9000     GICv3 100 Edge      mt7996e\n",
        )
        .unwrap();

        // Mock patch 258 /sys/kernel/debug/zx279133-ipsec/stats
        let ipsec_dir = root.join("sys/kernel/debug/zx279133-ipsec");
        fs::create_dir_all(&ipsec_dir).unwrap();
        let sample_stats = "\
zx279133-ipsec status:
  pd0_slots_free : 254 / 256 (sw_enc=1 sw_dec=1)
  pd0_bpool      : 126 / 128 free (20 KiB WC-src + cached-dst)
  gcm_dma_paths  : zc_full=400 zc_inpl=200 zc_dual=100 half_dst=150 half_src=50 pool=95 kmalloc=5
  pd0_hw_fifo    : in_cnt=1/1 done=0/0 irqs=1024 tasklets=512 full=0
  pd1_dev_sec    : /dev/zx279133-sec [PD1] (open_fds=1 active_sess=3/256 slots_free=256/256 sw=0/0)
  cdev_crypto    : /dev/crypto [PD1] (open_fds=0 ops=120 bytes=65536 err=0)
";
        fs::write(ipsec_dir.join("stats"), sample_stats).unwrap();

        let cfg = TurboCfg::default();
        let cmd = build_tun_fastpath_cmd(&cfg, Some("Meta"));
        assert!(cmd.contains("enable=1"));
        assert!(cmd.contains("dev=Meta"));
        assert!(cmd.contains("fakeip4=198.18.0.0/15"));

        let snap = collect_turbo_snapshot(&cfg, true);
        assert_eq!(snap.csum_valid_magic, TUN_XDP_META_CSUM_VALID_MAGIC);
        assert_eq!(snap.tun_interfaces.len(), 1);
        assert_eq!(snap.tun_interfaces[0].name, "Meta");
        assert!(snap.tun_interfaces[0].xdp_fastpath_eligible);
        assert!(snap.tun_interfaces[0].vnet_hdr);
        assert_eq!(snap.tun_interfaces[0].tx_queue_len, 2048);

        assert!(snap.ipsec_pd0.available);
        assert_eq!(snap.ipsec_pd0.bpool_total, 128);
        assert_eq!(snap.ipsec_pd0.bpool_free, 126);
        assert_eq!(snap.ipsec_pd0.gcm_pool_bounce, 95);
        assert_eq!(snap.ipsec_pd0.gcm_kmalloc_bounce, 5);
        assert!((snap.ipsec_pd0.zero_copy_pct() - 90.0).abs() < 0.01);
        assert!((snap.ipsec_pd0.bpool_hit_pct() - 95.0).abs() < 0.01);

        // Verify CPU0/CPU1 IRQ affinity writes
        assert_eq!(snap.irq_affinity.len(), 3);
        assert_eq!(fs::read_to_string(root.join("proc/irq/42/smp_affinity")).unwrap().trim(), "1");
        assert_eq!(fs::read_to_string(root.join("proc/irq/55/smp_affinity")).unwrap().trim(), "1");
        assert_eq!(fs::read_to_string(root.join("proc/irq/68/smp_affinity")).unwrap().trim(), "2");

        let parsed = parse_ipsec_pd0_stats(sample_stats);
        assert_eq!(parsed.cdev_bytes, 65536);

        // Exercise CLI turbo-status --json & apply --dry-run --json
        let mut out = Vec::new();
        let mut err = Vec::new();
        let rc = run_cli_with_io(
            &[
                "zwrt-netd".into(),
                "turbo-status".into(),
                "--json".into(),
            ],
            &mut out,
            &mut err,
        );
        assert_eq!(rc, 0);
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("0x5a585456"));
        assert!(text.contains("\"name\":\"Meta\""));

        let mut out2 = Vec::new();
        let mut err2 = Vec::new();
        let rc2 = run_cli_with_io(
            &[
                "zwrt-netd".into(),
                "apply".into(),
                "--dry-run".into(),
                "--json".into(),
            ],
            &mut out2,
            &mut err2,
        );
        assert_eq!(rc2, 0);
        assert!(String::from_utf8(out2).unwrap().contains("\"dry_run\":true"));

        std::env::remove_var("ZTE_SYSROOT");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn toml_config_parses_vlans_and_multiwan() {
        let toml = r#"
[lan]
bridge = "br-lan"
ports = ["lan2", "lan3", "lan4", "lan5"]
ipv4 = "192.168.10.1/24"
stp = false

[wan.wan0]
ifname = "pon.41"
wan_id = 0
proto = "pppoe"
table = 100
metric = 10
username = "fiber@isp"
password = "pw"
probe_targets = ["223.5.5.5:53"]

[wan.wan1]
ifname = "eth0.100"
wan_id = 1
proto = "dhcp"
table = 101
metric = 20
weight = 5

[multiwan]
mode = "balanced"
probe_interval_ms = 120
fail_threshold = 3
"#;
        let cfg = parse_toml_config(toml);
        assert_eq!(cfg.bridges[0].ipv4, Some(Ipv4Addr::new(192, 168, 10, 1)));
        assert_eq!(cfg.bridges[0].ports, vec!["lan2", "lan3", "lan4", "lan5"]);
        assert_eq!(cfg.vlans.len(), 2);
        assert_eq!(cfg.vlans[0].name, "pon.41");
        assert_eq!(cfg.vlans[0].vlan_id, 41);
        assert_eq!(cfg.vlans[1].name, "eth0.100");
        assert_eq!(cfg.vlans[1].vlan_id, 100);
        assert_eq!(cfg.wans.len(), 2);
        assert_eq!(cfg.multiwan.mode, MultiWanMode::Balanced);
        assert_eq!(cfg.multiwan.probe_interval_ms, 120);
    }

    #[test]
    fn live_dhcpv4_client_dora_loopback_exchange() {
        use std::net::{SocketAddrV4, UdpSocket};
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let srv_addr = match srv.local_addr().unwrap() {
            std::net::SocketAddr::V4(v4) => v4,
            _ => unreachable!(),
        };
        srv.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

        let mac = [0x02, 0x55, 0x66, 0x77, 0x88, 0x99];
        let handle = thread::spawn(move || {
            let mut buf = [0u8; 1500];
            for _ in 0..2 {
                let (n, peer) = srv.recv_from(&mut buf).unwrap();
                let req = DhcpV4Message::decode(&buf[..n]).unwrap();
                let reply_type = if req.msg_type == DHCPDISCOVER {
                    DHCPOFFER
                } else {
                    DHCPACK
                };
                let reply = build_server_dhcp_reply(
                    reply_type,
                    req.xid,
                    req.chaddr,
                    Ipv4Addr::new(10, 20, 30, 40),
                    Ipv4Addr::new(10, 20, 30, 1),
                    3600,
                );
                srv.send_to(&reply, peer).unwrap();
            }
        });

        let lease = crate::client::run_dhcp4_dora_exchange(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
            srv_addr,
            mac,
            "zwrt-wan0",
            Duration::from_secs(2),
        )
        .expect("loopback DHCPv4 DORA exchange");
        handle.join().unwrap();
        assert_eq!(lease.ip, Ipv4Addr::new(10, 20, 30, 40));
        assert_eq!(lease.router, Some(Ipv4Addr::new(10, 20, 30, 1)));
        assert_eq!(lease.lease_secs, 3600);
    }

    #[test]
    fn ioctl_flags_mtu_and_cli_subcommands() {
        let _guard = ENV_LOCK.lock().unwrap();
        let root = make_temp_sysroot("cli");
        let dbg_dir = root.join("sys/kernel/debug/zx279133-np");
        fs::create_dir_all(&dbg_dir).unwrap();
        fs::write(dbg_dir.join("flush_wanid"), "").unwrap();
        std::env::set_var("ZTE_SYSROOT", &root);

        let flags = crate::netlink::ioctl_get_flags("lo").unwrap();
        assert_ne!(flags & crate::netlink::IFF_UP, 0);
        let mtu = crate::netlink::ioctl_get_mtu("lo").unwrap();
        assert!(mtu >= 1500);

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_cli_with_io(&["zwrt-netd".into(), "status".into(), "--json".into()], &mut out, &mut err),
            0
        );
        let status_json = String::from_utf8(out).unwrap();
        assert!(status_json.contains("\"netlink_ok\":true"));
        assert!(status_json.contains("\"name\":\"lo\""));

        let mut out2 = Vec::new();
        let mut err2 = Vec::new();
        assert_eq!(
            run_cli_with_io(
                &["zwrt-netd".into(), "flush-wan".into(), "1".into(), "--json".into()],
                &mut out2,
                &mut err2,
            ),
            0
        );
        assert!(String::from_utf8(out2).unwrap().contains("\"debugfs_flushed\":false"));
        assert_eq!(fs::read_to_string(dbg_dir.join("flush_wanid")).unwrap(), "");

        // Live TCP probe via CLI wan-probe --target
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let laddr = listener.local_addr().unwrap();
        let h = thread::spawn(move || {
            let _ = listener.accept();
        });
        let mut out3 = Vec::new();
        let mut err3 = Vec::new();
        let rc3 = run_cli_with_io(
            &[
                "zwrt-netd".into(),
                "wan-probe".into(),
                "--target".into(),
                format!("tcp://{laddr}"),
                "--json".into(),
            ],
            &mut out3,
            &mut err3,
        );
        let _ = h.join();
        assert_eq!(rc3, 0);
        assert!(String::from_utf8(out3).unwrap().contains("\"reachable\":true"));

        // UCI fallback check
        let uci_pkg = zte_sys::uci::UciPackage::parse(
            "config interface 'lan'\n\toption ipaddr '192.168.8.1'\n\toption netmask '255.255.255.0'\n\
             config interface 'wan'\n\toption device 'pon'\n\toption proto 'dhcp'\n",
        );
        let uci_cfg = crate::config::from_uci_network(&uci_pkg);
        assert_eq!(uci_cfg.bridges[0].ipv4, Some(Ipv4Addr::new(192, 168, 8, 1)));
        assert_eq!(uci_cfg.wans[0].ifname, "pon");

        std::env::remove_var("ZTE_SYSROOT");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parses_shipped_build_rootfs_and_txcfg_contract_config_toml() {
        // Exact shipped schema from tools/zwrt-os-2.0/build-rootfs.sh & zwrt-txcfg
        let shipped = r#"
[lan]
bridge = "br-lan"
ipaddr = "192.168.1.1"
netmask = "255.255.254.0"
cidr = "192.168.1.1/23"
ipv6_ula = "fd00:2791:3300::/48"
ports = ["lan2", "lan3", "lan4", "lan5"]
dhcp_enabled = true
dhcp_start = 100
dhcp_limit = 150
dhcp_leasetime = "12h"
dns_cache_size = 2048
local_domain = "lan"

[wan.wan0]
enabled = true
device = "pon"
proto = "dhcp"
vlan_id = 41
dns = ["223.5.5.5", "119.29.29.29"]
mtu = 1500
metric = 10
weight = 10
hw_offload = true
wanid = 0
failover_mode = "balanced"
probe_targets = ["223.5.5.5", "119.29.29.29"]
probe_interval_ms = 250
failover_threshold = 2

[wan.wan1]
enabled = true
device = "lan1"
proto = "static"
ipaddr = "10.99.0.2"
netmask = "255.255.255.252"
gateway = "10.99.0.1"
dns = ["114.114.114.114"]
mtu = 1500
metric = 10
weight = 10
hw_offload = true
wanid = 1
failover_mode = "balanced"
probe_targets = ["114.114.114.114"]
probe_interval_ms = 250
failover_threshold = 2
"#;
        let cfg = parse_toml_config(shipped);
        assert_eq!(cfg.bridges[0].ipv4, Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(cfg.bridges[0].prefix_v4, 23);
        assert_eq!(
            cfg.bridges[0].ipv6,
            Some("fd00:2791:3300::".parse::<Ipv6Addr>().unwrap())
        );
        assert_eq!(cfg.bridges[0].prefix_v6, 48);

        assert_eq!(cfg.vlans.len(), 1);
        assert_eq!(cfg.vlans[0].name, "pon.41");
        assert_eq!(cfg.vlans[0].parent, "pon");
        assert_eq!(cfg.vlans[0].vlan_id, 41);

        assert_eq!(cfg.wans.len(), 2);
        assert_eq!(cfg.wans[0].name, "wan0");
        assert_eq!(cfg.wans[0].ifname, "pon.41");
        assert_eq!(cfg.wans[0].wan_id, 0);

        assert_eq!(cfg.wans[1].name, "wan1");
        assert_eq!(cfg.wans[1].ifname, "lan1");
        assert_eq!(cfg.wans[1].wan_id, 1);
        assert_eq!(cfg.wans[1].ipv4, Some(Ipv4Addr::new(10, 99, 0, 2)));
        assert_eq!(cfg.wans[1].prefix_v4, 30);
        assert_eq!(cfg.wans[1].gateway_v4, Some(Ipv4Addr::new(10, 99, 0, 1)));

        // Multi-WAN fields mapped from [wan.*] for dual-wan-balanced intent
        assert_eq!(cfg.multiwan.mode, MultiWanMode::Balanced);
        assert_eq!(cfg.multiwan.probe_interval_ms, 250);
        assert_eq!(cfg.multiwan.fail_threshold, 2);

        // Verify ipaddr + netmask without cidr also computes non-/24 prefix
        let no_cidr = "[lan]\nipaddr = \"10.10.0.1\"\nnetmask = \"255.255.0.0\"\n";
        let cfg2 = parse_toml_config(no_cidr);
        assert_eq!(cfg2.bridges[0].ipv4, Some(Ipv4Addr::new(10, 10, 0, 1)));
        assert_eq!(cfg2.bridges[0].prefix_v4, 16);
    }

    #[test]
    fn pppoe_config_parsing_username_password_vlan_id_service_and_device() {
        let toml = r#"
[lan]
bridge = "br-lan"
ports = ["lan1", "lan2", "lan3", "lan4", "lan5"]
cidr = "192.168.1.1/24"

[wan.wan0]
enabled = true
device = "lan1"
proto = "pppoe"
vlan_id = 41
username = "02188886666@163.gd"
password = "P@ss#\"word\\1"
service = "chinanet"
mtu = 1492
wanid = 0

[wan.wan1]
enabled = true
device = "lan5"
proto = "pppoe"
vlan_id = "100"
username = "cu_broadband"
password = 'raw#pass\literal'
service = "unicom"
wanid = 1
"#;
        let cfg = parse_toml_config(toml);
        assert_eq!(cfg.wans.len(), 2);

        let w0 = &cfg.wans[0];
        assert_eq!(w0.name, "wan0");
        assert_eq!(w0.proto, WanProto::Pppoe);
        assert_eq!(w0.ifname, "lan1.41");
        assert_eq!(w0.base_device(), "lan1");
        assert_eq!(w0.vlan_id, Some(41));
        assert_eq!(w0.ppp_ifname(), "pppoe-wan");
        assert_eq!(w0.l3_ifname(), "pppoe-wan");
        assert_eq!(w0.pppoe_user.as_deref(), Some("02188886666@163.gd"));
        assert_eq!(w0.pppoe_pass.as_deref(), Some("P@ss#\"word\\1"));
        assert_eq!(w0.pppoe_service.as_deref(), Some("chinanet"));
        assert_eq!(w0.mtu, Some(1492));

        let w1 = &cfg.wans[1];
        assert_eq!(w1.name, "wan1");
        assert_eq!(w1.proto, WanProto::Pppoe);
        assert_eq!(w1.ifname, "lan5.100");
        assert_eq!(w1.base_device(), "lan5");
        assert_eq!(w1.vlan_id, Some(100));
        assert_eq!(w1.ppp_ifname(), "pppoe-wan1");
        assert_eq!(w1.pppoe_user.as_deref(), Some("cu_broadband"));
        assert_eq!(w1.pppoe_pass.as_deref(), Some("raw#pass\\literal"));
        assert_eq!(w1.pppoe_service.as_deref(), Some("unicom"));

        assert_eq!(cfg.vlans.len(), 2);
        assert_eq!(cfg.vlans[0].parent, "lan1");
        assert_eq!(cfg.vlans[0].vlan_id, 41);
        assert_eq!(cfg.vlans[1].parent, "lan5");
        assert_eq!(cfg.vlans[1].vlan_id, 100);

        // vlan_id = 0 must mean untagged base device with no VLAN subinterface
        let untagged = "[wan.wan0]\nenabled = true\ndevice = \"lan1\"\nproto = \"pppoe\"\nvlan_id = 0\nusername = \"u\"\npassword = \"p\"\n";
        let cfg_u = parse_toml_config(untagged);
        assert_eq!(cfg_u.wans[0].ifname, "lan1");
        assert_eq!(cfg_u.wans[0].vlan_id, None);
        assert!(cfg_u.vlans.is_empty());
    }

    #[test]
    fn wan_bridge_removal_planning_apply_order_and_netlink_unslave() {
        let _guard = ENV_LOCK.lock().unwrap();
        let root = make_temp_sysroot("br_delif");
        // Simulate live br-lan having lan1 (enabled WAN) + lan2 (LAN) + lan5 (disabled WAN) enslaved
        fs::create_dir_all(root.join("sys/class/net/br-lan/brif/lan1")).unwrap();
        fs::create_dir_all(root.join("sys/class/net/br-lan/brif/lan2")).unwrap();
        fs::create_dir_all(root.join("sys/class/net/br-lan/brif/lan5")).unwrap();
        std::env::set_var("ZTE_SYSROOT", &root);

        let toml = r#"
[lan]
bridge = "br-lan"
ports = ["lan1", "lan2", "lan3", "lan4", "lan5"]
cidr = "192.168.1.1/24"

[wan.wan0]
enabled = true
device = "lan1"
vlan_id = 41
proto = "pppoe"
username = "test@isp"
password = "secret"

[wan.wan1]
enabled = false
device = "lan5"
proto = "dhcp"
"#;
        let cfg = parse_toml_config(toml);

        // 1. Bridge removal planner MUST remove enabled lan1, NOT disabled lan5 or LAN port lan2
        let ops = plan_wan_bridge_removals(&cfg, Some(&root.join("sys")));
        assert_eq!(
            ops,
            vec![BridgeRemovalOp {
                bridge: "br-lan".to_string(),
                device: "lan1".to_string(),
            }]
        );

        // 2. Effective br-lan ports MUST exclude lan1 so bridge apply never re-enslaves it
        let eff_ports = effective_bridge_ports(&cfg.bridges[0], &cfg.wans);
        assert_eq!(eff_ports, vec!["lan2", "lan3", "lan4", "lan5"]);

        // 3. Dry-run apply MUST execute `bridge delif br-lan dev lan1` BEFORE `vlan create lan1.41` and `wan wan0`
        let rep = apply_network_config(&cfg, true);
        let delif_pos = rep
            .actions
            .iter()
            .position(|a| a == "bridge delif br-lan dev lan1")
            .expect("must plan bridge delif br-lan dev lan1");
        let vlan_pos = rep
            .actions
            .iter()
            .position(|a| a.starts_with("vlan create lan1.41"))
            .expect("must plan vlan create lan1.41");
        let bridge_pos = rep
            .actions
            .iter()
            .position(|a| a.starts_with("bridge create br-lan"))
            .expect("must plan bridge create br-lan");
        let wan_pos = rep
            .actions
            .iter()
            .position(|a| a.starts_with("wan wan0 dev=lan1.41"))
            .expect("must plan wan wan0");
        assert!(delif_pos < vlan_pos, "delif must precede VLAN creation");
        assert!(delif_pos < wan_pos, "delif must precede WAN activation");
        assert!(
            rep.actions[bridge_pos].contains("ports=[lan2,lan3,lan4,lan5]"),
            "br-lan must exclude WAN port lan1: {}",
            rep.actions[bridge_pos]
        );

        // 4. Verify RTNETLINK build_unslave_port encodes RTM_SETLINK with IFLA_MASTER=0
        let msg = crate::netlink::build_unslave_port(42, 7);
        let (hdr, payload) = NlMsgIter::new(&msg).next().unwrap();
        assert_eq!(hdr.nlmsg_type, RTM_SETLINK);
        let master = NlAttrIter::new(&payload[16..])
            .find(|(t, _)| *t == IFLA_MASTER)
            .unwrap()
            .1;
        assert_eq!(i32::from_ne_bytes([master[0], master[1], master[2], master[3]]), 0);

        std::env::remove_var("ZTE_SYSROOT");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn pppd_supervisor_dev_ppp_check_mock_launch_and_resolv_conf_sync() {
        let root = make_temp_sysroot("pppd_sup");
        let spec = PppoeSessionSpec {
            wan_name: "wan0".to_string(),
            ifname: "lan1.41".to_string(),
            ppp_ifname: Some("pppoe-wan".to_string()),
            unit: 0,
            username: "fiber@isp".to_string(),
            password: "pw".to_string(),
            service: None,
            mtu: 1492,
        };

        // 1. Missing /dev/ppp check returns NotFound and logs clear diagnostic
        let missing_log = root.join("ppp-missing.log");
        let mut missing_sup = PppoeSupervisor::new(spec.clone())
            .with_log_path(missing_log.clone())
            .with_dev_ppp_path(root.join("no-such-dev-ppp"));
        let err = missing_sup.start().expect_err("missing /dev/ppp must error");
        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        let missing_txt = fs::read_to_string(&missing_log).unwrap();
        assert!(missing_txt.contains("missing"));

        // 2. Mock pppd script verifies full CLI args, log capture, and graceful SIGTERM stop
        let fake_dev_ppp = root.join("dev-ppp");
        fs::write(&fake_dev_ppp, "").unwrap();
        let argv_dump = root.join("pppd-argv.txt");
        let mock_pppd = root.join("mock-pppd.sh");
        let ppp_log = root.join("ppp-wan0.log");
        fs::write(
            &mock_pppd,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\necho \"pppd-started-ok\"\ntrap 'echo pppd-padt-sigterm; exit 0' TERM\nwhile true; do sleep 1; done\n",
                argv_dump.display()
            ),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&mock_pppd, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let mut sup = PppoeSupervisor::new(spec)
            .with_pppd_bin(mock_pppd)
            .with_dev_ppp_path(fake_dev_ppp)
            .with_log_path(ppp_log.clone())
            .with_backoff_bounds(20, 100);
        assert!(sup.start().is_ok());
        assert!(sup.is_running());

        // Wait for mock pppd to write argv & stdout
        for _ in 0..20 {
            thread::sleep(Duration::from_millis(25));
            if argv_dump.exists() {
                break;
            }
        }
        let argv_txt = fs::read_to_string(&argv_dump).unwrap();
        assert!(argv_txt.contains("nic-lan1.41"));
        assert!(argv_txt.contains("defaultroute"));
        assert!(argv_txt.contains("usepeerdns"));
        assert!(argv_txt.contains("persist"));
        assert!(argv_txt.contains("lcp-echo-interval\n10"));
        assert!(argv_txt.contains("lcp-echo-failure\n3"));
        assert!(argv_txt.contains(&ppp_log.to_string_lossy().into_owned()));

        sup.stop();
        assert!(!sup.is_running());
        let log_txt = fs::read_to_string(&ppp_log).unwrap();
        assert!(log_txt.contains("pppd-started-ok"));
        assert!(log_txt.contains("pppd-padt-sigterm"));

        // 3. DNS sync merges /etc/ppp/resolv.conf + WAN fallback DNS into /etc/resolv.conf idempotently
        let ppp_resolv = root.join("etc/ppp/resolv.conf");
        fs::create_dir_all(ppp_resolv.parent().unwrap()).unwrap();
        fs::write(
            &ppp_resolv,
            "nameserver 202.96.209.133\nnameserver 202.96.209.5\n",
        )
        .unwrap();
        let sys_resolv = root.join("etc/resolv.conf");
        let (changed1, servers1) = sync_resolv_conf(
            &[ppp_resolv.clone()],
            &["223.5.5.5".to_string(), "202.96.209.5".to_string()],
            &sys_resolv,
        )
        .unwrap();
        assert!(changed1);
        assert_eq!(servers1, vec!["202.96.209.133", "202.96.209.5", "223.5.5.5"]);
        let resolv_txt = fs::read_to_string(&sys_resolv).unwrap();
        assert!(resolv_txt.contains("nameserver 202.96.209.133\n"));
        assert!(resolv_txt.contains("nameserver 223.5.5.5\n"));

        // Second sync with identical inputs MUST be a no-op (`changed == false`)
        let (changed2, _) = sync_resolv_conf(
            &[ppp_resolv],
            &["223.5.5.5".to_string()],
            &sys_resolv,
        )
        .unwrap();
        assert!(!changed2);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn config_watcher_detects_mtime_and_content_reload_and_sighup() {
        let root = make_temp_sysroot("watcher");
        let cfg_file = root.join("config.toml");
        fs::write(
            &cfg_file,
            "[wan.wan0]\nenabled = true\ndevice = \"pon\"\nproto = \"dhcp\"\n",
        )
        .unwrap();

        let mut watcher = ConfigWatcher::new(cfg_file.clone(), Duration::from_millis(25));
        assert!(!watcher.check_now());
        assert!(!watcher.poll_changed());

        // Modify config.toml (simulating Cockpit PPPoE save)
        thread::sleep(Duration::from_millis(30));
        fs::write(
            &cfg_file,
            "[wan.wan0]\nenabled = true\ndevice = \"lan1\"\nproto = \"pppoe\"\nvlan_id = 41\nusername = \"a@b\"\npassword = \"pw\"\n",
        )
        .unwrap();

        assert!(
            watcher.poll_changed(),
            "ConfigWatcher must detect updated config.toml after poll interval"
        );
        // Immediate re-poll without further changes returns false
        assert!(!watcher.check_now());

        // Verify SIGHUP signal handler sets RELOAD_FLAG
        RELOAD_FLAG.store(false, Ordering::SeqCst);
        handle_reload_signal(SIGHUP);
        assert!(RELOAD_FLAG.swap(false, Ordering::SeqCst));

        let _ = fs::remove_dir_all(&root);
    }
}
