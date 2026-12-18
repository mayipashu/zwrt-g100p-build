// SPDX-License-Identifier: GPL-2.0-only
//! `zx279133-wan-ports`: UCI/netdev/DSA/PON WAN physical port topology resolver
//! and `/dev/zx279133-ctl` `ZTE_NPU_CTL_IOC_SYNC_WAN_PORTS` sync applet.

use crate::npu_ctl::{env_root_prefix, errno_msg, resolve_root_path, LinuxNpuCtl, NpuCtl};
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use zte_sys::libc_ffi::{copy_str_to_buf, cstr_from_buf};
use zte_sys::uapi_npu::{
    wan_binding_device, zte_npu_wan_binding_req, ZTE_NPU_WAN_BIND_F_FLUSH,
    zte_npu_wan_ports_req, ZTE_NPU_CTL_VERSION, ZTE_NPU_WAN_MAX_PORTS, ZTE_NPU_WAN_OP_GET,
    ZTE_NPU_WAN_OP_SYNC,
};
use zte_sys::uci::{UciPackage, UciSection};

const STR_SET_MAX_ITEMS: usize = 32;
const STR_SET_MAX_LEN: usize = 32;

/// Insertion-ordered bounded string set matching `struct str_set` in `wan_ports.c`.
#[derive(Clone, Debug, Default)]
pub struct StrSet {
    items: Vec<String>,
}

impl StrSet {
    pub fn add(&mut self, val: &str) {
        if val.is_empty() || val.len() >= STR_SET_MAX_LEN {
            return;
        }
        if self.items.iter().any(|existing| existing == val) {
            return;
        }
        if self.items.len() < STR_SET_MAX_ITEMS {
            self.items.push(val.to_string());
        }
    }

    pub fn add_words(&mut self, words: &str) {
        if words.is_empty() {
            return;
        }
        // C buffers up to 255 bytes before tokenizing
        let slice = if words.len() > 255 {
            &words[..words.floor_char_boundary(255)]
        } else {
            words
        };
        for tok in slice.split(|c: char| matches!(c, ' ' | '\t' | ',' | '\r' | '\n')) {
            if !tok.is_empty() {
                self.add(tok);
            }
        }
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub fn as_slice(&self) -> &[String] {
        &self.items
    }
}

/// Strips `@link` and `.vlan` suffixes from a Linux interface name.
pub fn strip_vlan_or_link(input: &str) -> &str {
    let s = match input.find('@') {
        Some(idx) => &input[..idx],
        None => input,
    };
    match s.find('.') {
        Some(idx) => &s[..idx],
        None => s,
    }
}

/// Extracts a flat JSON string field (`"key": "value"`) up to 31 bytes (matching `wan_ports.c`).
pub fn extract_json_string_field(json: &str, key: &str, out: &mut StrSet) {
    if json.is_empty() {
        return;
    }
    let pat = format!("\"{key}\"");
    let Some(pos) = json.find(&pat) else {
        return;
    };
    let rest = &json[pos + pat.len()..];
    let rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == ':');
    let Some(rest) = rest.strip_prefix('"') else {
        return;
    };
    let val_bytes = rest.as_bytes();
    let end = val_bytes
        .iter()
        .position(|&b| b == b'"')
        .unwrap_or(val_bytes.len())
        .min(31);
    if end > 0 {
        if let Ok(val) = std::str::from_utf8(&val_bytes[..end]) {
            out.add(val);
        }
    }
}

/// Filesystem and netifd ubus abstraction for pure, fixture-testable topology discovery.
pub trait TopologyFs {
    fn exists(&self, abs_path: &str) -> bool;
    fn read_bytes(&self, abs_path: &str) -> Option<Vec<u8>>;
    fn read_link(&self, abs_path: &str) -> Option<String>;
    fn read_dir_names(&self, abs_path: &str) -> Option<Vec<String>>;
    fn is_mock_root(&self) -> bool;
    fn ubus_network_status(&self, net_name: &str) -> Option<String>;
}

/// Concrete Linux sysfs/procfs/UCI/ubus adapter honoring optional mock root prefix.
#[derive(Clone, Debug, Default)]
pub struct RealTopologyFs {
    root: Option<PathBuf>,
}

impl RealTopologyFs {
    pub fn new() -> Self {
        Self {
            root: env_root_prefix(),
        }
    }

    pub fn with_root(root: PathBuf) -> Self {
        Self { root: Some(root) }
    }

    fn resolve(&self, abs_path: &str) -> PathBuf {
        resolve_root_path(self.root.as_deref(), abs_path)
    }
}

impl TopologyFs for RealTopologyFs {
    fn exists(&self, abs_path: &str) -> bool {
        fs::metadata(self.resolve(abs_path)).is_ok()
    }

    fn read_bytes(&self, abs_path: &str) -> Option<Vec<u8>> {
        fs::read(self.resolve(abs_path)).ok()
    }

    fn read_link(&self, abs_path: &str) -> Option<String> {
        let target = fs::read_link(self.resolve(abs_path)).ok()?;
        Some(target.to_string_lossy().into_owned())
    }

    fn read_dir_names(&self, abs_path: &str) -> Option<Vec<String>> {
        let rd = fs::read_dir(self.resolve(abs_path)).ok()?;
        let mut names = Vec::new();
        for entry in rd.flatten() {
            if let Some(s) = entry.file_name().to_str() {
                names.push(s.to_string());
            }
        }
        Some(names)
    }

    fn is_mock_root(&self) -> bool {
        self.root.is_some()
    }

    fn ubus_network_status(&self, net_name: &str) -> Option<String> {
        if self.is_mock_root() {
            return None;
        }
        let ubus = Path::new("/bin/ubus");
        let meta = fs::metadata(ubus).ok()?;
        if (meta.permissions().mode() & 0o111) == 0 {
            return None;
        }
        let obj = format!("network.interface.{net_name}");
        let output = Command::new(ubus)
            .args(["call", &obj, "status"])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        Some(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

fn read_driver_basename(fs_ops: &dyn TopologyFs, ifname: &str) -> Option<String> {
    let link = fs_ops.read_link(&format!("/sys/class/net/{ifname}/device/driver"))?;
    if link.is_empty() {
        return None;
    }
    let base = match link.rfind('/') {
        Some(idx) => &link[idx + 1..],
        None => link.as_str(),
    };
    Some(base.to_string())
}

/// Detects whether the current host uses a DSA switch topology.
pub fn detect_dsa_topology_with(fs_ops: &dyn TopologyFs) -> bool {
    let Some(entries) = fs_ops.read_dir_names("/sys/class/net") else {
        return false;
    };
    for name in entries {
        if name.starts_with('.') {
            continue;
        }
        let p1 = format!("/sys/class/net/{name}/dsa");
        let p2 = format!("/sys/class/net/{name}/phys_switch_id");
        if fs_ops.exists(&p1) || fs_ops.exists(&p2) {
            // Exclude bare eth master itself which has dsa_ptr
            if read_driver_basename(fs_ops, &name).as_deref() != Some("zx279133-eth") {
                return true;
            }
        }
    }
    false
}

/// Returns true if `ifname` is the companion internal XMAC transport (or its VLANs).
///
/// LAN1 and its XMAC transport share the `zx279133-eth` platform driver; only the
/// DT-labelled transport owns the internal link.
pub fn is_companion_internal_port_with(fs_ops: &dyn TopologyFs, ifname: &str) -> bool {
    const LABEL_PATH: &str = "/proc/device-tree/soc/ethernet@19000000/label";
    const COMPANION_PROP: &str = "/proc/device-tree/soc/ethernet@19000000/zte,companion-lan";

    if ifname.is_empty() || !fs_ops.exists(COMPANION_PROP) {
        return false;
    }
    let base = strip_vlan_or_link(ifname);
    if base == "mini-olt" || base == "fttr0" {
        return true;
    }

    let label = match fs_ops.read_bytes(LABEL_PATH) {
        Some(raw) => {
            let cap = raw.len().min(31);
            let slice = &raw[..cap];
            let nul_end = slice.iter().position(|&b| b == 0).unwrap_or(cap);
            let s = String::from_utf8_lossy(&slice[..nul_end]);
            let trimmed = s.split(['\r', '\n']).next().unwrap_or("");
            if trimmed.is_empty() {
                "eth0".to_string()
            } else {
                trimmed.to_string()
            }
        }
        None => "eth0".to_string(),
    };

    base == label
}

/// Convenience wrapper matching C `zc_is_companion_internal_port`.
pub fn is_companion_internal_port(ifname: &str) -> bool {
    let fs_ops = RealTopologyFs::new();
    is_companion_internal_port_with(&fs_ops, ifname)
}

/// Checks whether a netdev is an eligible physical WAN port for NPU offload.
pub fn is_eligible_wan_port_with(fs_ops: &dyn TopologyFs, ifname: &str, is_dsa: bool) -> bool {
    if ifname.is_empty() || ifname == "lo" || is_companion_internal_port_with(fs_ops, ifname) {
        return false;
    }
    let net_p = format!("/sys/class/net/{ifname}");
    if !fs_ops.exists(&net_p) {
        return false;
    }
    if fs_ops.exists(&format!("{net_p}/bridge")) || fs_ops.exists(&format!("{net_p}/brport")) {
        return false;
    }

    let drv = read_driver_basename(fs_ops, ifname);
    if drv.as_deref() == Some("zx279133-lan-conduit") || fs_ops.exists(&format!("{net_p}/dsa")) {
        return false;
    }

    if matches!(
        drv.as_deref(),
        Some("zx279133-pon" | "zx279133-eth" | "zx279133-sg351-ge")
    ) {
        return true;
    }

    if is_dsa && !ifname.contains('.') {
        if fs_ops.exists(&format!("{net_p}/phys_switch_id")) {
            return true;
        }
        // Fallback: DSA user port whose lower_* points to DSA conduit
        if let Some(entries) = fs_ops.read_dir_names(&net_p) {
            for name in entries {
                if let Some(lower) = name.strip_prefix("lower_") {
                    if read_driver_basename(fs_ops, lower).as_deref()
                        == Some("zx279133-lan-conduit")
                    {
                        return true;
                    }
                }
            }
        }
    }

    false
}

/// Checks whether `ifname` refers to the optical PON netdev.
pub fn is_pon_port_name_with(fs_ops: &dyn TopologyFs, ifname: &str) -> bool {
    if ifname.is_empty() {
        return false;
    }
    if read_driver_basename(fs_ops, ifname).as_deref() == Some("zx279133-pon") {
        return true;
    }
    ifname == "pon"
        && (fs_ops.exists("/proc/device-tree/soc/pon@17000000")
            || fs_ops.exists("/proc/device-tree/soc/ethernet@19000000/pon")
            || fs_ops.exists("/proc/device-tree/soc/pon"))
}

fn resolve_phys_ports_recursive(
    fs_ops: &dyn TopologyFs,
    dev: &str,
    is_dsa: bool,
    via_bridge: bool,
    depth: u32,
    out: &mut StrSet,
) {
    if dev.is_empty() || depth > 6 {
        return;
    }

    let is_br = fs_ops.exists(&format!("/sys/class/net/{dev}/bridge"));
    let is_brport = fs_ops.exists(&format!("/sys/class/net/{dev}/brport"));

    if via_bridge || is_brport {
        // Never promote Ethernet bridge slaves (or bridged Ethernet VLANs such as
        // lan1.10 in br-lan) to WAN. Only bridged `pon` / `pon.<vid>` resolves
        // to the optical `pon` port.
        let base = strip_vlan_or_link(dev);
        if is_pon_port_name_with(fs_ops, base) {
            out.add(base);
            return;
        }
        if !is_br {
            return;
        }
    }

    if !via_bridge && !is_br && !is_brport {
        if is_eligible_wan_port_with(fs_ops, dev, is_dsa) {
            out.add(dev);
            return;
        }
        let base = strip_vlan_or_link(dev);
        if !is_dsa && is_pon_port_name_with(fs_ops, base) {
            out.add(base);
            return;
        }
        if base != dev && is_eligible_wan_port_with(fs_ops, base, is_dsa) {
            out.add(base);
            return;
        }
    }

    // Walk /sys/class/net/<dev>/lower_* symlinks (PPPoE, VLAN, bridge, etc.)
    if let Some(entries) = fs_ops.read_dir_names(&format!("/sys/class/net/{dev}")) {
        for name in entries {
            if let Some(lower) = name.strip_prefix("lower_") {
                if !lower.is_empty() {
                    resolve_phys_ports_recursive(
                        fs_ops,
                        lower,
                        is_dsa,
                        via_bridge || is_br,
                        depth + 1,
                        out,
                    );
                }
            }
        }
    }

    if !via_bridge && !is_br && !is_brport {
        let base = strip_vlan_or_link(dev);
        if base != dev {
            resolve_phys_ports_recursive(fs_ops, base, is_dsa, false, depth + 1, out);
        }
    }
}

fn uci_get_first<'a>(sec: &'a UciSection, key: &str) -> Option<&'a str> {
    sec.get(key)
        .or_else(|| sec.get_list(key).first().map(|s| s.as_str()))
}

fn uci_get_bool(sec: &UciSection, key: &str, defval: bool) -> bool {
    let Some(v) = uci_get_first(sec, key) else {
        return defval;
    };
    if v.is_empty() {
        return defval;
    }
    if v == "1"
        || v.eq_ignore_ascii_case("true")
        || v.eq_ignore_ascii_case("yes")
        || v.eq_ignore_ascii_case("on")
        || v.eq_ignore_ascii_case("enabled")
    {
        return true;
    }
    if v == "0"
        || v.eq_ignore_ascii_case("false")
        || v.eq_ignore_ascii_case("no")
        || v.eq_ignore_ascii_case("off")
        || v.eq_ignore_ascii_case("disabled")
    {
        return false;
    }
    defval
}

fn uci_for_each_val<F: FnMut(&str)>(sec: &UciSection, key: &str, mut f: F) {
    if let Some(v) = sec.get(key) {
        f(v);
    }
    for v in sec.get_list(key) {
        f(v);
    }
}

fn uci_load_file(fs_ops: &dyn TopologyFs, abs_path: &str) -> Option<UciPackage> {
    let raw = fs_ops.read_bytes(abs_path)?;
    let text = String::from_utf8_lossy(&raw);
    Some(UciPackage::parse(&text))
}

fn collect_uci_network_devs(
    fs_ops: &dyn TopologyFs,
    net_doc: &UciPackage,
    net_name: &str,
    cand_devs: &mut StrSet,
) {
    let ifc = net_doc
        .sections
        .iter()
        .find(|s| s.stype == "interface" && s.name.as_deref() == Some(net_name));
    let start_cnt = cand_devs.len();

    if let Some(ifc) = ifc {
        let proto = uci_get_first(ifc, "proto").unwrap_or("");
        if uci_get_bool(ifc, "disabled", false)
            || !uci_get_bool(ifc, "auto", true)
            || proto == "none"
        {
            return;
        }
        uci_for_each_val(ifc, "device", |v| cand_devs.add_words(v));
        uci_for_each_val(ifc, "ifname", |v| cand_devs.add_words(v));
    }

    // Follow named `config device` sections matching collected device names
    let end_cnt = cand_devs.len();
    let collected: Vec<String> = cand_devs.as_slice()[start_cnt..end_cnt].to_vec();
    for dname in &collected {
        let dbase = strip_vlan_or_link(dname);
        for s in &net_doc.sections {
            if s.stype != "device" {
                continue;
            }
            let nm = uci_get_first(s, "name").or(s.name.as_deref());
            let Some(nm) = nm else {
                continue;
            };
            if nm != dname && nm != dbase {
                continue;
            }
            let dtype = uci_get_first(s, "type").unwrap_or("");
            let dev_is_br = dtype == "bridge" || nm.starts_with("br-");

            uci_for_each_val(s, "ifname", |v| cand_devs.add_words(v));
            if !dev_is_br {
                uci_for_each_val(s, "ports", |v| cand_devs.add_words(v));
            } else {
                uci_for_each_val(s, "ports", |v| {
                    for tok in v.split(|c: char| matches!(c, ' ' | '\t' | ',' | '\r' | '\n')) {
                        if tok.is_empty() {
                            continue;
                        }
                        let before_colon = tok.split(':').next().unwrap_or("");
                        let tbase = strip_vlan_or_link(before_colon);
                        if is_pon_port_name_with(fs_ops, tbase) {
                            cand_devs.add(tbase);
                        }
                    }
                });
            }
        }
    }

    // Query live netifd ubus status if not running under mock root
    if let Some(json) = fs_ops.ubus_network_status(net_name) {
        extract_json_string_field(&json, "device", cand_devs);
        extract_json_string_field(&json, "l3_device", cand_devs);
    }
}

fn wan_networks(fs_ops: &dyn TopologyFs, cand_devs: &mut StrSet) -> StrSet {
    let mut wan_nets = StrSet::default();
    if let Some(fw_doc) = uci_load_file(fs_ops, "/etc/config/firewall") {
        for s in &fw_doc.sections {
            if s.stype != "zone" {
                continue;
            }
            let zname = uci_get_first(s, "name").unwrap_or("");
            let masq = uci_get_bool(s, "masq", false);
            if zname != "wan" && !masq {
                continue;
            }
            uci_for_each_val(s, "network", |v| wan_nets.add_words(v));
            uci_for_each_val(s, "device", |v| cand_devs.add_words(v));
        }
    }

    if wan_nets.is_empty() {
        wan_nets.add("wan");
        wan_nets.add("wan6");
    }

    wan_nets
}

/// Resolves all physical WAN ports from UCI firewall/network + sysfs topology.
pub fn collect_wan_phys_ports_with(fs_ops: &dyn TopologyFs) -> zte_npu_wan_ports_req {
    let mut cand_devs = StrSet::default();
    let mut phys_ports = StrSet::default();
    let is_dsa = detect_dsa_topology_with(fs_ops);

    let mut req = zte_npu_wan_ports_req {
        version: ZTE_NPU_CTL_VERSION,
        op: ZTE_NPU_WAN_OP_SYNC,
        ..Default::default()
    };

    let wan_nets = wan_networks(fs_ops, &mut cand_devs);
    if let Some(net_doc) = uci_load_file(fs_ops, "/etc/config/network") {
        for net_name in wan_nets.as_slice() {
            collect_uci_network_devs(fs_ops, &net_doc, net_name, &mut cand_devs);
        }
    }

    for dev in cand_devs.as_slice() {
        resolve_phys_ports_recursive(fs_ops, dev, is_dsa, false, 0, &mut phys_ports);
    }

    // Early-boot L3 PON ONU fallback: if an enabled UCI WAN exists and no
    // physical WAN resolved yet, fall back to `pon` when `pon` exists and is
    // not enslaved to a bridge.
    if phys_ports.is_empty()
        && !cand_devs.is_empty()
        && !is_dsa
        && is_pon_port_name_with(fs_ops, "pon")
        && fs_ops.exists("/sys/class/net/pon")
        && !fs_ops.exists("/sys/class/net/pon/brport")
    {
        phys_ports.add("pon");
    }

    // Keep `pon` first when both PON and an Ethernet secondary WAN are configured
    // simultaneously so `pon` remains Primary WAN (USCH/PPPoE).
    for pass in 0..2 {
        for item in phys_ports.as_slice() {
            if (req.count as usize) >= ZTE_NPU_WAN_MAX_PORTS {
                break;
            }
            let is_pon = item == "pon";
            if (pass == 0) != is_pon {
                continue;
            }
            let idx = req.count as usize;
            copy_str_to_buf(&mut req.ifnames[idx], item);
            req.count += 1;
        }
    }

    req
}

/// Convenience wrapper matching C `zc_collect_wan_phys_ports`.
pub fn collect_wan_phys_ports() -> zte_npu_wan_ports_req {
    let fs_ops = RealTopologyFs::new();
    collect_wan_phys_ports_with(&fs_ops)
}

/// Use the configured L2 name, which survives the disappearance of the
/// PPP interface on ifdown. Never expand an ambiguous shared link to all
/// of its sessions. The device index is always resolved at the event.
fn logical_binding(fs_ops: &dyn TopologyFs, name: &str) -> Option<zte_npu_wan_binding_req> {
    let networks = wan_networks(fs_ops, &mut StrSet::default());
    if !networks.as_slice().iter().any(|n| n == name) {
        return None;
    }
    let network = uci_load_file(fs_ops, "/etc/config/network")?;
    let device = |logical: &str| -> Option<String> {
        let section = network.sections.iter().find(|s| {
            s.stype == "interface" && s.name.as_deref() == Some(logical)
        })?;
        let dev = uci_get_first(section, "device").or_else(|| uci_get_first(section, "ifname"))?;
        // Named 802.1q devices need not follow the parent.VID convention.
        if let Some(vlan) = network.sections.iter().find(|s| {
            s.stype == "device" && uci_get_first(s, "name") == Some(dev)
                && uci_get_first(s, "type") == Some("8021q")
        }) {
            return Some(format!("{}.{}", uci_get_first(vlan, "ifname")?, uci_get_first(vlan, "vid")?));
        }
        Some(dev.to_owned())
    };
    let is_dsa = detect_dsa_topology_with(fs_ops);
    let resolve = |logical: &str| -> Option<(String, u16)> {
        let dev = device(logical)?;
        let (base, vlan_id) = wan_binding_device(&dev)?;
        let mut ports = StrSet::default();
        resolve_phys_ports_recursive(fs_ops, base, is_dsa, false, 0, &mut ports);
        let [port] = ports.as_slice() else { return None };
        Some((port.clone(), vlan_id))
    };
    let target = resolve(name)?;
    if networks.as_slice().iter().any(|n| {
        n != name && resolve(n).as_ref() == Some(&target)
    }) {
        return None;
    }
    let (base, vlan_id) = target;
    let raw = fs_ops.read_bytes(&format!("/sys/class/net/{base}/ifindex"))?;
    let ifindex = std::str::from_utf8(&raw).ok()?.trim().parse::<u32>().ok()?;
    (ifindex > 0 && ifindex <= i32::MAX as u32).then_some(zte_npu_wan_binding_req {
        version: ZTE_NPU_CTL_VERSION,
        ifindex,
        vlan_id,
        ..Default::default()
    })
}

/// Core testable `zx279133-wan-ports` runner (`args[0]` = applet name, `args[1..]` = options).
pub fn run_wan_ports(
    args: &[String],
    fs_ops: &dyn TopologyFs,
    ctl: &dyn NpuCtl,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let command = args.get(1).map(String::as_str);
    if command == Some("--binding") || command == Some("--hotplug") {
        let event = command == Some("--hotplug");
        let name = args.get(2).map(String::as_str).unwrap_or("");
        let mut binding = logical_binding(fs_ops, name);
        let down = event && args.get(3).map(String::as_str) == Some("ifdown");
        if let Some(ref mut req) = binding {
            if down {
                req.flags = ZTE_NPU_WAN_BIND_F_FLUSH;
            }
            match ctl.wan_binding(req) {
                Ok(()) if !event => {
                    let _ = writeln!(stdout, "ifindex={} vlan={} wanid_mask={:#010x} matched={}",
                                     req.ifindex, req.vlan_id, req.wanid_mask, req.matched);
                    return 0;
                }
                Ok(()) => (),
                Err(zte_sys::libc_ffi::ENOTTY | zte_sys::libc_ffi::EOPNOTSUPP) => {
                    if !event {
                        let _ = writeln!(stderr, "当前系统不支持按线路查询加速状态");
                        return 1;
                    }
                }
                Err(_) => {
                    let _ = writeln!(stderr, "未能更新线路加速状态");
                    if !event {
                        return 1;
                    }
                }
            }
        } else if !event {
            let _ = writeln!(stderr, "无法唯一确定外网线路");
            return 1;
        }
        // Old drivers and unresolved links still get the existing role sync.
    }
    if args.get(1).map(|s| s.as_str()) == Some("--status") {
        let mut req = collect_wan_phys_ports_with(fs_ops);
        req.version = ZTE_NPU_CTL_VERSION;
        req.op = ZTE_NPU_WAN_OP_GET;
        if let Err(err) = ctl.sync_wan_ports(&mut req, false) {
            let _ = writeln!(
                stderr,
                "zx279133-wan-ports: status failed: {}",
                errno_msg(err)
            );
            return 1;
        }
        let _ = write!(stdout, "configured=");
        let n_cfg = (req.count as usize).min(ZTE_NPU_WAN_MAX_PORTS);
        for i in 0..n_cfg {
            let _ = write!(
                stdout,
                "{}{}",
                if i > 0 { "," } else { "" },
                cstr_from_buf(&req.ifnames[i])
            );
        }
        let _ = write!(stdout, "\nactive=");
        let n_act = (req.active_count as usize).min(ZTE_NPU_WAN_MAX_PORTS);
        for i in 0..n_act {
            let _ = write!(
                stdout,
                "{}{}",
                if i > 0 { "," } else { "" },
                cstr_from_buf(&req.active_ifnames[i])
            );
        }
        let _ = writeln!(stdout, "\nhas_pon={}", req.has_pon_port);
        return 0;
    }

    let mut req = collect_wan_phys_ports_with(fs_ops);
    let _ = ctl.sync_wan_ports(&mut req, true);
    // Tolerate early boot when kmod-zte-fnoffload is not yet loaded
    0
}

/// Public applet entrypoint (`args[0]` = applet name, `args[1..]` = CLI options).
pub fn main_wan_ports(args: &[String]) -> i32 {
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let fs_ops = RealTopologyFs::new();
    let ctl = LinuxNpuCtl::new();
    run_wan_ports(args, &fs_ops, &ctl, &mut stdout, &mut stderr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};
    use zte_sys::libc_ffi::ENODEV;
    use zte_sys::uapi_npu::{
        zte_npu_client_req, zte_npu_clients_resp, zte_npu_qos_op_req, zte_npu_qos_status,
        zte_npu_tun_op_req,
    };

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new(tag: &str) -> Self {
            let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "zte-npu-ctl-wan-{tag}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn write(&self, rel: &str, data: &[u8]) {
            let full = self.0.join(rel.trim_start_matches('/'));
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(full, data).unwrap();
        }
        fn mkdir(&self, rel: &str) {
            fs::create_dir_all(self.0.join(rel.trim_start_matches('/'))).unwrap();
        }
        fn mk_netdev(&self, dev: &str, driver: Option<&str>) {
            self.mkdir(&format!("sys/class/net/{dev}"));
            if let Some(drv) = driver {
                self.mkdir(&format!("sys/class/net/{dev}/device"));
                let link_path = self.0.join(format!("sys/class/net/{dev}/device/driver"));
                let _ = fs::remove_file(&link_path);
                symlink(format!("../../../bus/platform/drivers/{drv}"), link_path).unwrap();
            }
        }
        fn fs(&self) -> RealTopologyFs {
            RealTopologyFs::with_root(self.0.clone())
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn svec(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[derive(Default)]
    struct MockCtl {
        last_binding: RefCell<Option<zte_npu_wan_binding_req>>,
        last_req: RefCell<Option<(zte_npu_wan_ports_req, bool)>>,
        get_reply: RefCell<Option<zte_npu_wan_ports_req>>,
        fail_errno: Option<i32>,
    }

    impl NpuCtl for MockCtl {
        fn wan_binding(&self, req: &mut zte_npu_wan_binding_req) -> Result<(), i32> {
            *self.last_binding.borrow_mut() = Some(*req);
            if let Some(errno) = self.fail_errno {
                return Err(errno);
            }
            req.wanid_mask = (1 << 11) | (1 << 26);
            req.matched = 2;
            Ok(())
        }

        fn get_qos_status(&self, _st: &mut zte_npu_qos_status) -> Result<(), i32> {
            Ok(())
        }
        fn qos_op(&self, _req: &mut zte_npu_qos_op_req) -> Result<(), i32> {
            Ok(())
        }
        fn tun_op(&self, _req: &mut zte_npu_tun_op_req, _writable: bool) -> Result<(), i32> {
            Ok(())
        }
        fn get_clients(&self, _resp: &mut zte_npu_clients_resp) -> Result<(), i32> {
            Ok(())
        }
        fn set_client(&self, _req: &mut zte_npu_client_req) -> Result<(), i32> {
            Ok(())
        }
        fn sync_wan_ports(
            &self,
            req: &mut zte_npu_wan_ports_req,
            writable: bool,
        ) -> Result<(), i32> {
            *self.last_req.borrow_mut() = Some((*req, writable));
            if let Some(e) = self.fail_errno {
                return Err(e);
            }
            if req.op == ZTE_NPU_WAN_OP_GET {
                if let Some(reply) = *self.get_reply.borrow() {
                    *req = reply;
                }
            }
            Ok(())
        }
    }

    #[test]
    fn logical_wan_uses_real_index_and_rejects_shared_aliases() {
        let root = TempRoot::new("bindings");
        root.mk_netdev("pon", Some("zx279133-pon"));
        root.write("sys/class/net/pon/ifindex", b"17\n");
        root.write("etc/config/network", b"config interface 'wan'\n option device 'pon.41'\n");
        let fs_ops = root.fs();
        let bind = logical_binding(&fs_ops, "wan").unwrap();
        assert_eq!((bind.ifindex, bind.vlan_id, bind.wanid_mask), (17, 41, 0));
        assert!(logical_binding(&fs_ops, "lan").is_none());
        let mut out = Vec::new();
        let mut err = Vec::new();
        let ctl = MockCtl::default();
        let query = svec(&["zx279133-wan-ports", "--binding", "wan"]);
        assert_eq!(run_wan_ports(&query, &fs_ops, &ctl, &mut out, &mut err), 0);
        assert!(String::from_utf8(out.clone()).unwrap().contains("wanid_mask=0x04000800"));
        assert_eq!(ctl.last_binding.borrow().unwrap().flags, 0);
        let down = svec(&["zx279133-wan-ports", "--hotplug", "wan", "ifdown"]);
        assert_eq!(run_wan_ports(&down, &fs_ops, &ctl, &mut out, &mut err), 0);
        assert_eq!(ctl.last_binding.borrow().unwrap().flags, ZTE_NPU_WAN_BIND_F_FLUSH);
        let legacy = MockCtl { fail_errno: Some(zte_sys::libc_ffi::ENOTTY), ..Default::default() };
        assert_eq!(run_wan_ports(&down, &fs_ops, &legacy, &mut out, &mut err), 0);
        assert!(legacy.last_req.borrow().is_some());
        assert!(err.is_empty());
        for name in ["../pon", "pon.0", "pon.4095", "pon.2.3", "pon."] {
            assert!(wan_binding_device(name).is_none());
        }
        root.write("etc/config/network", b"config interface 'wan'\n option device 'pon.41'\nconfig interface 'wan6'\n option device 'pon.41'\n");
        assert!(logical_binding(&fs_ops, "wan").is_none());
    }

    #[test]
    fn test_companion_internal_port_matches_test_companion_py() {
        let root = TempRoot::new("companion");
        for dev in ["eth0", "eth0.2", "lan1", "wan", "mini-olt", "fttr0"] {
            root.mk_netdev(dev, Some("zx279133-eth"));
        }
        let fs_ops = root.fs();
        assert!(is_eligible_wan_port_with(&fs_ops, "eth0", false));

        // Add companion-lan DT property -> default label is eth0
        root.write(
            "proc/device-tree/soc/ethernet@19000000/zte,companion-lan",
            b"present",
        );
        assert!(!is_eligible_wan_port_with(&fs_ops, "eth0", false));

        // NUL-terminated DT label "eth0\0"
        root.write("proc/device-tree/soc/ethernet@19000000/label", b"eth0\0");
        for dev in ["eth0", "eth0.2", "mini-olt", "fttr0"] {
            assert!(
                !is_eligible_wan_port_with(&fs_ops, dev, false),
                "expected {dev} ineligible"
            );
        }
        assert!(is_eligible_wan_port_with(&fs_ops, "lan1", false));
        root.mkdir("sys/class/net/lan1/brport");
        assert!(!is_eligible_wan_port_with(&fs_ops, "lan1", false));

        // Re-label companion conduit to "wan\0" -> wan excluded, eth0 eligible
        root.write("proc/device-tree/soc/ethernet@19000000/label", b"wan\0");
        assert!(!is_eligible_wan_port_with(&fs_ops, "wan", false));
        assert!(is_eligible_wan_port_with(&fs_ops, "eth0", false));
    }

    #[test]
    fn test_dual_wan_pon_sorted_first_and_bridge_slaves_never_promoted() {
        let root = TempRoot::new("dualwan");
        root.mk_netdev("pon", Some("zx279133-pon"));
        root.mk_netdev("lan2", Some("zx279133-eth"));
        root.mk_netdev("lan1", Some("zx279133-eth"));
        root.mkdir("sys/class/net/lan1/brport");
        root.mk_netdev("br-lan", None);
        root.mkdir("sys/class/net/br-lan/bridge");
        // br-lan has lower_lan1 and lower_pon
        symlink(
            "../lan1",
            root.0.join("sys/class/net/br-lan/lower_lan1"),
        )
        .unwrap();
        symlink("../pon", root.0.join("sys/class/net/br-lan/lower_pon")).unwrap();

        root.write(
            "etc/config/firewall",
            b"config zone\n\toption name 'wan'\n\tlist network 'wan_eth'\n\tlist network 'wan_pon'\n\toption masq '1'\n",
        );
        root.write(
            "etc/config/network",
            b"config interface 'wan_eth'\n\toption proto 'dhcp'\n\toption device 'lan2'\n\
              config interface 'wan_pon'\n\toption proto 'pppoe'\n\toption device 'br-lan.41'\n\
              config device\n\toption name 'br-lan'\n\toption type 'bridge'\n\tlist ports 'lan1'\n\tlist ports 'pon:t'\n",
        );

        let fs_ops = root.fs();
        let req = collect_wan_phys_ports_with(&fs_ops);
        assert_eq!(req.version, ZTE_NPU_CTL_VERSION);
        assert_eq!(req.op, ZTE_NPU_WAN_OP_SYNC);
        assert_eq!(req.count, 2);
        // `pon` MUST be sorted first even though wan_eth (lan2) came first in firewall/network
        assert_eq!(cstr_from_buf(&req.ifnames[0]), "pon");
        assert_eq!(cstr_from_buf(&req.ifnames[1]), "lan2");
    }

    #[test]
    fn test_early_boot_pon_fallback_and_disabled_wan_skipped() {
        let root = TempRoot::new("fallback");
        root.mk_netdev("pon", Some("zx279133-pon"));
        root.write(
            "etc/config/network",
            b"config interface 'wan'\n\toption proto 'pppoe'\n\toption device 'pppoe-wan'\n\
              config interface 'wan6'\n\toption proto 'dhcpv6'\n\toption disabled '1'\n\toption device 'lan1'\n",
        );
        let req = collect_wan_phys_ports_with(&root.fs());
        assert_eq!(req.count, 1);
        assert_eq!(cstr_from_buf(&req.ifnames[0]), "pon");
    }

    #[test]
    fn test_dsa_topology_detection_and_port_resolution() {
        let root = TempRoot::new("dsa");
        root.mk_netdev("eth0", Some("zx279133-lan-conduit"));
        root.mkdir("sys/class/net/eth0/dsa");
        root.mk_netdev("wan1", None);
        root.write("sys/class/net/wan1/phys_switch_id", b"01020304\n");
        symlink("../eth0", root.0.join("sys/class/net/wan1/lower_eth0")).unwrap();

        root.write(
            "etc/config/network",
            b"config interface 'wan'\n\toption proto 'dhcp'\n\toption device 'wan1.100'\n",
        );

        let fs_ops = root.fs();
        assert!(detect_dsa_topology_with(&fs_ops));
        assert!(!is_eligible_wan_port_with(&fs_ops, "eth0", true));
        assert!(is_eligible_wan_port_with(&fs_ops, "wan1", true));

        let req = collect_wan_phys_ports_with(&fs_ops);
        assert_eq!(req.count, 1);
        assert_eq!(cstr_from_buf(&req.ifnames[0]), "wan1");
    }

    #[test]
    fn test_status_and_sync_cli_behavior() {
        let root = TempRoot::new("cli");
        root.mk_netdev("pon", Some("zx279133-pon"));
        root.write(
            "etc/config/network",
            b"config interface 'wan'\n\toption proto 'dhcp'\n\toption device 'pon'\n",
        );

        let ctl = MockCtl::default();
        {
            let mut reply = zte_npu_wan_ports_req::default();
            reply.version = 2;
            reply.count = 2;
            copy_str_to_buf(&mut reply.ifnames[0], "pon");
            copy_str_to_buf(&mut reply.ifnames[1], "lan2");
            reply.active_count = 1;
            copy_str_to_buf(&mut reply.active_ifnames[0], "pon");
            reply.has_pon_port = 1;
            *ctl.get_reply.borrow_mut() = Some(reply);
        }

        // --status formats configured, active, has_pon
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_wan_ports(
                &svec(&["zx279133-wan-ports", "--status"]),
                &root.fs(),
                &ctl,
                &mut out,
                &mut err
            ),
            0
        );
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "configured=pon,lan2\nactive=pon\nhas_pon=1\n"
        );
        assert!(!ctl.last_req.borrow().unwrap().1); // read-only fd

        // Default sync tolerates ENODEV on early boot
        let fail_ctl = MockCtl {
            fail_errno: Some(ENODEV),
            ..Default::default()
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_wan_ports(
                &svec(&["zx279133-wan-ports"]),
                &root.fs(),
                &fail_ctl,
                &mut out,
                &mut err
            ),
            0
        );
        assert!(fail_ctl.last_req.borrow().unwrap().1); // writable fd

        // --status returns 1 on ioctl error
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_wan_ports(
                &svec(&["zx279133-wan-ports", "--status"]),
                &root.fs(),
                &fail_ctl,
                &mut out,
                &mut err
            ),
            1
        );
        assert!(String::from_utf8(err)
            .unwrap()
            .contains("zx279133-wan-ports: status failed:"));
    }

    #[test]
    fn test_extract_json_string_field_and_strip() {
        assert_eq!(strip_vlan_or_link("eth0.100@eth0"), "eth0");
        assert_eq!(strip_vlan_or_link("br-lan.41"), "br-lan");
        assert_eq!(strip_vlan_or_link("pon"), "pon");

        let mut s = StrSet::default();
        let json = r#"{"up":true,"device":"pon.41","l3_device":"pppoe-wan"}"#;
        extract_json_string_field(json, "device", &mut s);
        extract_json_string_field(json, "l3_device", &mut s);
        assert_eq!(s.as_slice(), &["pon.41", "pppoe-wan"]);
    }

    #[test]
    fn test_dsa_conduit_lower_fallback_and_non_companion_miniolt() {
        let root = TempRoot::new("dsa_lower");
        // Without zte,companion-lan DT prop, mini-olt is not treated as companion internal
        root.mk_netdev("mini-olt", Some("zx279133-eth"));
        assert!(!is_companion_internal_port_with(&root.fs(), "mini-olt"));

        // DSA user port without phys_switch_id, discovered via lower_<conduit>
        root.mk_netdev("eth0", Some("zx279133-lan-conduit"));
        root.mkdir("sys/class/net/eth0/dsa");
        root.mk_netdev("wan2", None);
        symlink("../eth0", root.0.join("sys/class/net/wan2/lower_eth0")).unwrap();
        assert!(detect_dsa_topology_with(&root.fs()));
        assert!(is_eligible_wan_port_with(&root.fs(), "wan2", true));
        assert!(!is_eligible_wan_port_with(&root.fs(), "wan2.100", true));
    }
}
