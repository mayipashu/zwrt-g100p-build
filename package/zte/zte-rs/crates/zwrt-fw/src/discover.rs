// SPDX-License-Identifier: GPL-2.0-only
//! Dynamic sysfs hardware flowtable device discovery for ZX279133 / MT7993.
//!
//! Resolves active LAN ports (`lan1`..`lan5`), ALL active Multi-WAN physical devices
//! (`pon`, `eth*`, `wan*`, resolving VLAN subinterfaces like `pon.41` -> `pon`), and
//! active Wi-Fi 7 VAP / MLD devices (`phy0.0-ap0`, `phy0.1-ap0`, `phy*-ap*`, `wlan*`,
//! `zte-mld*`) while strictly excluding software-only tunnel/bridge/loopback devices.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use zte_sys::sysfs::resolve_path;

use crate::config::{is_valid_ifname, FirewallConfig};

/// Device classification for flowtable hardware offload eligibility.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceKind {
    LanPhysical,
    WanPhysical,
    Wifi7Vap,
    Wifi7Mld,
    ExtraConfigured,
    SoftwareExcluded,
}

/// Discovered flowtable topology breakdown.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DiscoveredFlowDevices {
    pub lan: Vec<String>,
    pub wan: Vec<String>,
    pub wifi_vap: Vec<String>,
    pub wifi_mld: Vec<String>,
    pub extra: Vec<String>,
    pub excluded: Vec<String>,
}

impl DiscoveredFlowDevices {
    /// Sorted, deduplicated device list ready for `flowtable ft { devices = { ... }; }`.
    pub fn all_sorted(&self) -> Vec<String> {
        let mut set = BTreeSet::new();
        for group in [&self.lan, &self.wan, &self.wifi_vap, &self.wifi_mld, &self.extra] {
            for d in group {
                set.insert(d.clone());
            }
        }
        set.into_iter().collect()
    }
}

/// Returns `true` for software-only/tunnel/loopback/bridge devices that MUST NOT enter
/// the hardware offload flowtable (matching patch `004`/`005` semantics).
pub fn is_software_excluded_dev(name: &str) -> bool {
    if name == "lo" {
        return true;
    }
    const EXCLUDED_PREFIXES: &[&str] = &[
        "br-", "pppoe-", "ppp", "tun", "tap", "utun", "wg", "sit", "ip6tnl", "ip6gre", "gre",
        "xfrm", "veth", "docker", "podman", "ifb", "dummy", "teql", "Meta", "sing-",
    ];
    EXCLUDED_PREFIXES.iter().any(|p| name.starts_with(p))
}

/// Match active Wi-Fi 7 MLD interface (`zte-mld0`, `zte-mld1`, ...).
pub fn is_wifi7_mld_dev(name: &str) -> bool {
    match name.strip_prefix("zte-mld") {
        Some(rest) => !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()),
        None => false,
    }
}

/// Match active Wi-Fi 7 VAP/STA interfaces (`phy0.0-ap0`, `phy0.1-ap0`, `phy0-ap0`, `wlan0`, ...).
pub fn is_wifi7_vap_dev(name: &str) -> bool {
    if let Some(rest) = name.strip_prefix("wlan") {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }
    if let Some(rest) = name.strip_prefix("phy") {
        // Accept `phy<N>-ap<M>`, `phy<N>.<B>-ap<M>`, `phy<N>-sta<M>`, `phy<N>.<B>-sta<M>`
        let Some((phy_part, role_part)) = rest.split_once('-') else {
            return false;
        };
        let phy_ok = if let Some((a, b)) = phy_part.split_once('.') {
            !a.is_empty()
                && a.bytes().all(|c| c.is_ascii_digit())
                && !b.is_empty()
                && b.bytes().all(|c| c.is_ascii_digit())
        } else {
            !phy_part.is_empty() && phy_part.bytes().all(|c| c.is_ascii_digit())
        };
        if !phy_ok {
            return false;
        }
        if let Some(idx) = role_part
            .strip_prefix("ap")
            .or_else(|| role_part.strip_prefix("sta"))
        {
            return !idx.is_empty() && idx.bytes().all(|c| c.is_ascii_digit());
        }
    }
    false
}

/// Match physical LAN switch/DSA port (`lan1`..`lan5`).
pub fn is_lan_phys_dev(name: &str) -> bool {
    match name.strip_prefix("lan") {
        Some(rest) => !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()),
        None => false,
    }
}

/// Match physical Multi-WAN Ethernet/PON device (`pon`, `eth*`, `wan*`).
pub fn is_wan_phys_dev(name: &str) -> bool {
    if name == "pon" {
        return true;
    }
    if let Some(rest) = name.strip_prefix("eth") {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }
    if let Some(rest) = name.strip_prefix("wan") {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

/// Classify a physical/resolved device name.
pub fn classify_device(name: &str) -> DeviceKind {
    if is_software_excluded_dev(name) {
        DeviceKind::SoftwareExcluded
    } else if is_wifi7_mld_dev(name) {
        DeviceKind::Wifi7Mld
    } else if is_wifi7_vap_dev(name) {
        DeviceKind::Wifi7Vap
    } else if is_lan_phys_dev(name) {
        DeviceKind::LanPhysical
    } else if is_wan_phys_dev(name) {
        DeviceKind::WanPhysical
    } else {
        DeviceKind::ExtraConfigured
    }
}

/// Resolve a stacked netdev (`br-lan`, `pon.41`, `eth0.100`, macvlan) recursively down to
/// its underlying physical lower devices via `/sys/class/net/<dev>/{brif,lower_*}`.
pub fn resolve_lower_devices(net_root: &Path, dev: &str) -> Vec<String> {
    let mut visited = BTreeSet::new();
    let mut out = BTreeSet::new();
    resolve_lower_recursive(net_root, dev, 0, &mut visited, &mut out);
    out.into_iter().collect()
}

fn resolve_lower_recursive(
    net_root: &Path,
    dev: &str,
    depth: usize,
    visited: &mut BTreeSet<String>,
    out: &mut BTreeSet<String>,
) {
    if depth > 6 || !is_valid_ifname(dev) || !visited.insert(dev.to_string()) {
        return;
    }

    let dev_dir = net_root.join(dev);

    // 1. Bridge master -> recurse into `brif/*` ports.
    let brif_dir = dev_dir.join("brif");
    if brif_dir.is_dir() {
        if let Ok(rd) = fs::read_dir(&brif_dir) {
            let mut found_port = false;
            for entry in rd.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    found_port = true;
                    resolve_lower_recursive(net_root, name, depth + 1, visited, out);
                }
            }
            if found_port {
                return;
            }
        }
    }

    // 2. Stacked device (VLAN / macvlan / PPPoE / bond) -> recurse into `lower_*` links.
    if dev_dir.is_dir() {
        let mut lowers = Vec::new();
        if let Ok(rd) = fs::read_dir(&dev_dir) {
            for entry in rd.flatten() {
                if let Some(fname) = entry.file_name().to_str() {
                    if let Some(lower_name) = fname.strip_prefix("lower_") {
                        lowers.push(lower_name.to_string());
                    }
                }
            }
        }
        if !lowers.is_empty() {
            for lower in lowers {
                resolve_lower_recursive(net_root, &lower, depth + 1, visited, out);
            }
            return;
        }
    }

    // 3. Implicit dotted VLAN subinterface fallback (e.g., `pon.41` -> `pon`, `eth0.100` -> `eth0`)
    //    while preserving Wi-Fi 7 MLO radio names like `phy0.0-ap0` (which contain `-`).
    if !dev.contains('-') {
        if let Some((base, vid)) = dev.rsplit_once('.') {
            if !base.is_empty()
                && !vid.is_empty()
                && vid.bytes().all(|b| b.is_ascii_digit())
                && net_root.join(base).exists()
            {
                resolve_lower_recursive(net_root, base, depth + 1, visited, out);
                return;
            }
        }
    }

    if !is_software_excluded_dev(dev) {
        out.insert(dev.to_string());
    }
}

fn is_netdev_active(dev_dir: &Path) -> bool {
    // Operstate "up" or "unknown" (virtual/pon/wifi APs before carrier) or IFF_UP bit in flags.
    if let Ok(op) = fs::read_to_string(dev_dir.join("operstate")) {
        let s = op.trim();
        if s == "up" || s == "unknown" {
            return true;
        }
    }
    if let Ok(flags_s) = fs::read_to_string(dev_dir.join("flags")) {
        let t = flags_s.trim();
        let hex = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")).unwrap_or(t);
        if let Ok(flags) = u32::from_str_radix(hex, 16) {
            if (flags & 0x1) != 0 {
                return true;
            }
        }
    }
    // If neither operstate nor flags exists in a minimal fixture directory, treat presence as active.
    !dev_dir.join("operstate").exists() && !dev_dir.join("flags").exists()
}

/// Discover all eligible hardware offload flowtable devices from `/sys/class/net`
/// (honoring `ZTE_SYSROOT`) combined with configured zone & Multi-WAN interfaces.
pub fn discover_flowtable_devices(cfg: &FirewallConfig) -> DiscoveredFlowDevices {
    if let Some(ref forced) = cfg.flowtable_devices_override {
        let mut res = DiscoveredFlowDevices::default();
        for d in forced {
            push_classified(&mut res, d);
        }
        return res;
    }

    let net_root = resolve_path("/sys/class/net");
    discover_flowtable_devices_from_root(&net_root, cfg)
}

/// Pure sysfs-root parameterized flowtable device discovery (ideal for unit tests).
pub fn discover_flowtable_devices_from_root(
    net_root: &Path,
    cfg: &FirewallConfig,
) -> DiscoveredFlowDevices {
    let mut res = DiscoveredFlowDevices::default();
    let mut candidates: BTreeSet<String> = BTreeSet::new();

    // 1. Scan active physical LAN, Multi-WAN, and Wi-Fi 7 VAP/MLD netdevs in sysfs.
    if let Ok(rd) = fs::read_dir(net_root) {
        for entry in rd.flatten() {
            let Some(name) = entry.file_name().to_str().map(|s| s.to_string()) else {
                continue;
            };
            let dev_dir = entry.path();
            if !dev_dir.is_dir() && !dev_dir.is_symlink() {
                continue;
            }
            if is_software_excluded_dev(&name) {
                // Still inspect bridge members (e.g., `br-lan`, `br-guest`) for lower physical ports!
                if name.starts_with("br-") && dev_dir.join("brif").is_dir() {
                    for lower in resolve_lower_devices(net_root, &name) {
                        if is_netdev_active(&net_root.join(&lower)) {
                            candidates.insert(lower);
                        }
                    }
                } else {
                    res.excluded.push(name);
                }
                continue;
            }

            if !is_netdev_active(&dev_dir) {
                continue;
            }

            // Resolve VLAN subinterfaces (e.g. `pon.41`, `eth0.100`) to their physical base.
            let resolved = resolve_lower_devices(net_root, &name);
            for r in resolved {
                match classify_device(&r) {
                    DeviceKind::LanPhysical
                    | DeviceKind::WanPhysical
                    | DeviceKind::Wifi7Vap
                    | DeviceKind::Wifi7Mld => {
                        candidates.insert(r);
                    }
                    DeviceKind::SoftwareExcluded => {
                        res.excluded.push(r);
                    }
                    DeviceKind::ExtraConfigured => {}
                }
            }
        }
    }

    // 2. Resolve every configured zone interface (covers Multi-WAN `wan0`/`wan1`/`eth1` or custom ports).
    for zone in &cfg.zones {
        for iface in &zone.interfaces {
            if net_root.join(iface).exists() {
                for lower in resolve_lower_devices(net_root, iface) {
                    if !is_software_excluded_dev(&lower) && is_netdev_active(&net_root.join(&lower)) {
                        candidates.insert(lower);
                    }
                }
            }
        }
    }

    // 3. Explicit user extra flowtable devices (only if not software-excluded).
    for extra in &cfg.extra_flowtable_devices {
        if is_software_excluded_dev(extra) {
            res.excluded.push(extra.clone());
        } else if !net_root.exists() || net_root.join(extra).exists() {
            candidates.insert(extra.clone());
        }
    }

    for dev in candidates {
        push_classified(&mut res, &dev);
    }

    res.excluded.sort();
    res.excluded.dedup();
    res
}

fn push_classified(res: &mut DiscoveredFlowDevices, dev: &str) {
    match classify_device(dev) {
        DeviceKind::LanPhysical => res.lan.push(dev.to_string()),
        DeviceKind::WanPhysical => res.wan.push(dev.to_string()),
        DeviceKind::Wifi7Vap => res.wifi_vap.push(dev.to_string()),
        DeviceKind::Wifi7Mld => res.wifi_mld.push(dev.to_string()),
        DeviceKind::ExtraConfigured => res.extra.push(dev.to_string()),
        DeviceKind::SoftwareExcluded => res.excluded.push(dev.to_string()),
    }
}
