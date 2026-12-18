// SPDX-License-Identifier: GPL-2.0-only
//! WAN & LAN physical port topology discovery (mirrors `wan_ports.c` + `sqm_ctl.c` LAN selection).

use std::fs;

use zte_sys::libc_ffi::{copy_str_to_buf, cstr_from_buf};
use zte_sys::uapi_npu::{
    zte_npu_wan_ports_req, ZTE_NPU_CTL_VERSION, ZTE_NPU_WAN_MAX_PORTS, ZTE_NPU_WAN_OP_SYNC,
};

use crate::io_adapter::CtlIo;
use crate::uci::UciDoc;

#[derive(Default)]
struct StrSet {
    items: Vec<String>,
}

impl StrSet {
    fn add(&mut self, val: &str) {
        if val.is_empty() || val.len() >= 32 || self.items.len() >= 32 {
            return;
        }
        if self.items.iter().any(|s| s == val) {
            return;
        }
        self.items.push(val.to_string());
    }

    fn add_words(&mut self, words: &str) {
        for tok in words.split(|c: char| matches!(c, ' ' | '\t' | ',' | '\r' | '\n')) {
            if !tok.is_empty() {
                self.add(tok);
            }
        }
    }
}

fn path_exists_rel(io: &dyn CtlIo, abs_path: &str) -> bool {
    io.resolve_path(abs_path).exists()
}

fn read_driver_basename(io: &dyn CtlIo, ifname: &str) -> Option<String> {
    let link_p = io.resolve_path(&format!("/sys/class/net/{ifname}/device/driver"));
    let target = fs::read_link(link_p).ok()?;
    let base = target
        .file_name()
        .and_then(|s| s.to_str())
        .or_else(|| target.to_str())?;
    Some(base.to_string())
}

fn strip_vlan_or_link(s: &str) -> &str {
    let s = s.split('@').next().unwrap_or(s);
    s.split('.').next().unwrap_or(s)
}

/// Companion internal XMAC transport guard (G100S/G100P ZX279201 conduit).
pub fn is_companion_internal_port(io: &dyn CtlIo, ifname: &str) -> bool {
    const LABEL_PATH: &str = "/proc/device-tree/soc/ethernet@19000000/label";
    const COMP_PATH: &str = "/proc/device-tree/soc/ethernet@19000000/zte,companion-lan";
    if ifname.is_empty() || !path_exists_rel(io, COMP_PATH) {
        return false;
    }
    let base = strip_vlan_or_link(ifname);
    if base == "mini-olt" || base == "fttr0" {
        return true;
    }
    let label = fs::read(io.resolve_path(LABEL_PATH))
        .ok()
        .map(|bytes| {
            let end = bytes.iter().position(|&b| b == 0 || b == b'\r' || b == b'\n').unwrap_or(bytes.len());
            String::from_utf8_lossy(&bytes[..end]).into_owned()
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "eth0".to_string());
    base == label
}

fn detect_dsa_topology(io: &dyn CtlIo) -> bool {
    let net_dir = io.resolve_path("/sys/class/net");
    let Ok(rd) = fs::read_dir(net_dir) else {
        return false;
    };
    for ent in rd.flatten() {
        let fname = ent.file_name();
        let Some(name) = fname.to_str() else { continue };
        if name.starts_with('.') {
            continue;
        }
        let p1 = format!("/sys/class/net/{name}/dsa");
        let p2 = format!("/sys/class/net/{name}/phys_switch_id");
        if path_exists_rel(io, &p1) || path_exists_rel(io, &p2) {
            let drv = read_driver_basename(io, name);
            if drv.as_deref() != Some("zx279133-eth") {
                return true;
            }
        }
    }
    false
}

fn is_eligible_wan_port(io: &dyn CtlIo, ifname: &str, is_dsa: bool) -> bool {
    if ifname.is_empty() || ifname == "lo" || is_companion_internal_port(io, ifname) {
        return false;
    }
    let net_p = format!("/sys/class/net/{ifname}");
    if !path_exists_rel(io, &net_p) {
        return false;
    }
    if path_exists_rel(io, &format!("/sys/class/net/{ifname}/bridge")) {
        return false;
    }
    if path_exists_rel(io, &format!("/sys/class/net/{ifname}/brport")) {
        return false;
    }
    let dsa_p = format!("/sys/class/net/{ifname}/dsa");
    let drv = read_driver_basename(io, ifname).unwrap_or_default();
    if drv == "zx279133-lan-conduit" || path_exists_rel(io, &dsa_p) {
        return false;
    }
    if matches!(
        drv.as_str(),
        "zx279133-pon" | "zx279133-eth" | "zx279133-sg351-ge"
    ) {
        return true;
    }
    if is_dsa && !ifname.contains('.') {
        if path_exists_rel(io, &format!("/sys/class/net/{ifname}/phys_switch_id")) {
            return true;
        }
        if let Ok(rd) = fs::read_dir(io.resolve_path(&net_p)) {
            for ent in rd.flatten() {
                let fname = ent.file_name();
                let Some(n) = fname.to_str() else { continue };
                if let Some(lower) = n.strip_prefix("lower_") {
                    if read_driver_basename(io, lower).as_deref() == Some("zx279133-lan-conduit") {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn is_pon_port_name(io: &dyn CtlIo, ifname: &str) -> bool {
    if ifname.is_empty() {
        return false;
    }
    if read_driver_basename(io, ifname).as_deref() == Some("zx279133-pon") {
        return true;
    }
    ifname == "pon"
        && (path_exists_rel(io, "/proc/device-tree/soc/pon@17000000")
            || path_exists_rel(io, "/proc/device-tree/soc/ethernet@19000000/pon")
            || path_exists_rel(io, "/proc/device-tree/soc/pon"))
}

fn resolve_phys_ports_recursive(
    io: &dyn CtlIo,
    dev: &str,
    is_dsa: bool,
    via_bridge: bool,
    depth: u32,
    out: &mut StrSet,
) {
    if dev.is_empty() || depth > 6 {
        return;
    }
    let is_br = path_exists_rel(io, &format!("/sys/class/net/{dev}/bridge"));
    let is_brport = path_exists_rel(io, &format!("/sys/class/net/{dev}/brport"));

    if via_bridge || is_brport {
        let base = strip_vlan_or_link(dev);
        if is_pon_port_name(io, base) {
            out.add(base);
            return;
        }
        if !is_br {
            return;
        }
    }

    if !via_bridge && !is_br && !is_brport {
        if is_eligible_wan_port(io, dev, is_dsa) {
            out.add(dev);
            return;
        }
        let base = strip_vlan_or_link(dev);
        if !is_dsa && is_pon_port_name(io, base) {
            out.add(base);
            return;
        }
        if base != dev && is_eligible_wan_port(io, base, is_dsa) {
            out.add(base);
            return;
        }
    }

    let net_p = io.resolve_path(&format!("/sys/class/net/{dev}"));
    if let Ok(rd) = fs::read_dir(net_p) {
        for ent in rd.flatten() {
            let fname = ent.file_name();
            let Some(name) = fname.to_str() else { continue };
            if let Some(lower) = name.strip_prefix("lower_") {
                if !lower.is_empty() {
                    resolve_phys_ports_recursive(
                        io,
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
            resolve_phys_ports_recursive(io, base, is_dsa, false, depth + 1, out);
        }
    }
}

fn extract_json_string_field(json: &str, key: &str, out: &mut StrSet) {
    let pat = format!("\"{key}\"");
    let Some(idx) = json.find(&pat) else {
        return;
    };
    let mut rest = &json[idx + pat.len()..];
    rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == ':');
    let Some(after_q) = rest.strip_prefix('"') else {
        return;
    };
    let Some(end_q) = after_q.find('"') else {
        return;
    };
    let val = &after_q[..end_q.min(31)];
    if !val.is_empty() {
        out.add(val);
    }
}

fn collect_uci_network_devs(
    io: &dyn CtlIo,
    net_doc: &UciDoc,
    net_name: &str,
    cand_devs: &mut StrSet,
) {
    let start_cnt = cand_devs.items.len();
    if let Some(ifc) = net_doc.find_named(Some("interface"), Some(net_name)) {
        let proto = ifc.get("proto", "");
        if ifc.get_bool("disabled", false) || !ifc.get_bool("auto", true) || proto == "none" {
            return;
        }
        for o in &ifc.opts {
            if o.key == "device" || o.key == "ifname" {
                cand_devs.add_words(&o.val);
            }
        }
    }

    let end_cnt = cand_devs.items.len();
    let initial: Vec<String> = cand_devs.items[start_cnt..end_cnt].to_vec();
    for dname in &initial {
        let dbase = strip_vlan_or_link(dname);
        for s in &net_doc.secs {
            if s.stype != "device" {
                continue;
            }
            let nm = s.get("name", &s.name);
            if nm.is_empty() || (nm != dname && nm != dbase) {
                continue;
            }
            let dtype = s.get("type", "");
            let dev_is_br = dtype == "bridge" || nm.starts_with("br-");
            for o in &s.opts {
                if o.key == "ifname" {
                    cand_devs.add_words(&o.val);
                } else if o.key == "ports" && !dev_is_br {
                    cand_devs.add_words(&o.val);
                } else if o.key == "ports" && dev_is_br {
                    for tok in o
                        .val
                        .split(|c: char| matches!(c, ' ' | '\t' | ',' | '\r' | '\n'))
                    {
                        if tok.is_empty() {
                            continue;
                        }
                        let t1 = tok.split(':').next().unwrap_or(tok);
                        let tbase = strip_vlan_or_link(t1);
                        if is_pon_port_name(io, tbase) {
                            cand_devs.add(tbase);
                        }
                    }
                }
            }
        }
    }

    if io.root_prefix().is_none() && io.path_executable("/bin/ubus") {
        let obj = format!("network.interface.{net_name}");
        if let Ok(json) = io.exec_capture(&["/bin/ubus", "call", &obj, "status"]) {
            extract_json_string_field(&json, "device", cand_devs);
            extract_json_string_field(&json, "l3_device", cand_devs);
        }
    }
}

pub fn collect_wan_phys_ports(io: &dyn CtlIo) -> zte_npu_wan_ports_req {
    let mut req = zte_npu_wan_ports_req {
        version: ZTE_NPU_CTL_VERSION,
        op: ZTE_NPU_WAN_OP_SYNC,
        ..Default::default()
    };
    let mut wan_nets = StrSet::default();
    let mut cand_devs = StrSet::default();
    let mut phys_ports = StrSet::default();
    let is_dsa = detect_dsa_topology(io);

    if let Ok(fw_doc) = UciDoc::load(io, "/etc/config/firewall") {
        for s in &fw_doc.secs {
            if s.stype != "zone" {
                continue;
            }
            let zname = s.get("name", "");
            let masq = s.get_bool("masq", false);
            if zname != "wan" && !masq {
                continue;
            }
            for o in &s.opts {
                if o.key == "network" {
                    wan_nets.add_words(&o.val);
                } else if o.key == "device" {
                    cand_devs.add_words(&o.val);
                }
            }
        }
    }
    if wan_nets.items.is_empty() {
        wan_nets.add("wan");
        wan_nets.add("wan6");
    }

    if let Ok(net_doc) = UciDoc::load(io, "/etc/config/network") {
        for net in &wan_nets.items {
            collect_uci_network_devs(io, &net_doc, net, &mut cand_devs);
        }
    }

    for dev in &cand_devs.items {
        resolve_phys_ports_recursive(io, dev, is_dsa, false, 0, &mut phys_ports);
    }

    if phys_ports.items.is_empty()
        && !cand_devs.items.is_empty()
        && !is_dsa
        && is_pon_port_name(io, "pon")
        && path_exists_rel(io, "/sys/class/net/pon")
        && !path_exists_rel(io, "/sys/class/net/pon/brport")
    {
        phys_ports.add("pon");
    }

    // Keep `pon` first when both PON and an Ethernet secondary WAN are configured.
    for pass in 0..2 {
        for item in &phys_ports.items {
            if (req.count as usize) >= ZTE_NPU_WAN_MAX_PORTS {
                break;
            }
            let is_pon = item == "pon";
            if (pass == 0) != is_pon {
                continue;
            }
            copy_str_to_buf(&mut req.ifnames[req.count as usize], item);
            req.count += 1;
        }
    }
    req
}

pub fn sqm_is_direct_eth_port(io: &dyn CtlIo, ifname: &str) -> bool {
    if ifname.is_empty()
        || ifname.len() >= 16
        || ifname.starts_with('.')
        || ifname.contains('.')
        || is_companion_internal_port(io, ifname)
    {
        return false;
    }
    if let Some(drv) = read_driver_basename(io, ifname) {
        return drv == "zx279133-eth" || drv == "zx279133-sg351-ge";
    }
    ifname.starts_with("lan")
        && ifname
            .as_bytes()
            .get(3)
            .map(|b| b.is_ascii_digit())
            .unwrap_or(false)
}

fn sqm_port_in_wan_req(ifname: &str, wreq: &zte_npu_wan_ports_req) -> bool {
    if ifname.is_empty() {
        return false;
    }
    for i in 0..(wreq.count as usize).min(ZTE_NPU_WAN_MAX_PORTS) {
        if cstr_from_buf(&wreq.ifnames[i]) == ifname {
            return true;
        }
    }
    for i in 0..(wreq.active_count as usize).min(ZTE_NPU_WAN_MAX_PORTS) {
        if cstr_from_buf(&wreq.active_ifnames[i]) == ifname {
            return true;
        }
    }
    false
}

pub fn collect_lan_shaper_ports(
    io: &dyn CtlIo,
    wan_phys: &str,
    wreq: &zte_npu_wan_ports_req,
) -> Vec<String> {
    let net_dir = io.resolve_path("/sys/class/net");
    let Ok(rd) = fs::read_dir(net_dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = Vec::new();
    let mut has_lan_cpu0 = false;
    for ent in rd.flatten() {
        let fname = ent.file_name();
        let Some(name) = fname.to_str() else { continue };
        if name == "lan-cpu0" {
            has_lan_cpu0 = true;
        }
        names.push(name.to_string());
    }
    if has_lan_cpu0 {
        return if wan_phys != "lan-cpu0" {
            vec!["lan-cpu0".to_string()]
        } else {
            Vec::new()
        };
    }

    let mut out = Vec::new();
    for name in &names {
        if out.len() >= 8 {
            break;
        }
        if !sqm_is_direct_eth_port(io, name) {
            continue;
        }
        if name == wan_phys || sqm_port_in_wan_req(name, wreq) {
            continue;
        }
        out.push(name.clone());
    }
    out
}
