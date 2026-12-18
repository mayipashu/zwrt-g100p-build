// SPDX-License-Identifier: GPL-2.0-only
//! Read-only network/bridge/VLAN/firewall/IPTV/LAN-pool topology inspection
//! and `bind-context` RFC 8259 JSON generator (with WAN password redaction).

use crate::domain::{
    add_unique, is_managed_bridge_section, is_physical_lan_candidate_name, is_valid_vid,
    natural_sort_words, uci_is_enabled, word_in_list, MAX_L2_PON_BRIDGES,
};
use crate::hardware::get_pon_dev;
use crate::sys::{SysCtx, IPTV_CTL_BIN, IPTV_MENU_JSON};
use crate::uci_store::{UciPackage, UciStore};
use std::fs;
use std::path::Path;
use zte_sys::json::JsonWriter;

pub fn is_physical_lan_candidate(ctx: &SysCtx, p: &str) -> bool {
    if !is_physical_lan_candidate_name(p) {
        return false;
    }
    !ctx.is_dir(&format!("/sys/class/net/{p}/wireless"))
}

pub fn detect_iptv_installed(ctx: &SysCtx) -> bool {
    ctx.is_executable(IPTV_CTL_BIN) && ctx.is_file(IPTV_MENU_JSON)
}

pub fn detect_dsa_reserved_vids(ctx: &SysCtx) -> Vec<u16> {
    for ent in ctx.read_dir_sorted("/sys/bus/mdio_bus/drivers/rtl8372n") {
        if let Some(name) = ent.file_name().and_then(|n| n.to_str()) {
            if name.contains(':') && ent.exists() {
                return vec![59, 60, 61, 62];
            }
        }
    }
    for base in ["/proc/device-tree", "/sys/firmware/devicetree/base"] {
        let root = ctx.resolve(base);
        if scan_dt_compatible_for_rtl8372n(&root, 0, 3) {
            return vec![59, 60, 61, 62];
        }
    }
    Vec::new()
}

fn scan_dt_compatible_for_rtl8372n(dir: &Path, depth: usize, max_depth: usize) -> bool {
    if depth > max_depth {
        return false;
    }
    if depth >= 1 {
        let compat = dir.join("compatible");
        if compat.is_file() {
            if let Ok(bytes) = fs::read(&compat) {
                if bytes
                    .windows(b"zte,zx279133-rtl8372n".len())
                    .any(|w| w == b"zte,zx279133-rtl8372n")
                {
                    return true;
                }
            }
        }
    }
    if depth == max_depth {
        return false;
    }
    if let Ok(rd) = fs::read_dir(dir) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_dir() && scan_dt_compatible_for_rtl8372n(&p, depth + 1, max_depth) {
                return true;
            }
        }
    }
    false
}

pub fn is_dsa_reserved_vid(ctx: &SysCtx, v: &str) -> bool {
    let vid: u16 = match v.parse() {
        Ok(n) => n,
        Err(_) => return false,
    };
    detect_dsa_reserved_vids(ctx).contains(&vid)
}

pub fn get_br_lan_name(net: &UciPackage) -> String {
    let raw = net
        .get_opt("lan", "device")
        .filter(|s| !s.is_empty())
        .or_else(|| net.get_opt("lan", "ifname").filter(|s| !s.is_empty()))
        .unwrap_or_default();
    let first = raw.split_whitespace().next().unwrap_or("");
    let base = first.split('.').next().unwrap_or("");
    if base.is_empty() {
        "br-lan".to_string()
    } else {
        base.to_string()
    }
}

pub fn get_br_lan_vlan_id(net: &UciPackage) -> Option<String> {
    let raw = net
        .get_opt("lan", "device")
        .filter(|s| !s.is_empty())
        .or_else(|| net.get_opt("lan", "ifname").filter(|s| !s.is_empty()))
        .unwrap_or_default();
    let first = raw.split_whitespace().next().unwrap_or("");
    first.split_once('.').map(|(_, vid)| vid.to_string())
}

pub fn list_all_uci_bridges(net: &UciPackage) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (sec_id, sec) in net.sections_with_ids() {
        if sec.stype == "device" && sec.get_value("type").as_deref() == Some("bridge") {
            if let Some(name) = sec.get_value("name").filter(|s| !s.is_empty()) {
                out.push((sec_id, name));
            }
        }
    }
    out
}

pub fn find_uci_bridge_section_by_name(net: &UciPackage, want: &str) -> Option<String> {
    if want.is_empty() {
        return None;
    }
    list_all_uci_bridges(net)
        .into_iter()
        .find(|(_, bname)| bname == want)
        .map(|(sec, _)| sec)
}

pub fn find_br_lan_section(net: &UciPackage) -> Option<String> {
    let target = get_br_lan_name(net);
    find_uci_bridge_section_by_name(net, &target)
}

pub fn list_bridge_vlan_sections(net: &UciPackage, want_br: &str) -> Vec<String> {
    if want_br.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (sec_id, sec) in net.sections_with_ids() {
        if sec.stype == "bridge-vlan" && sec.get_value("device").as_deref() == Some(want_br) {
            out.push(sec_id);
        }
    }
    out
}

pub fn is_bridge_vlan_filtered(net: &UciPackage, br_sec: Option<&str>, br_name: &str) -> bool {
    if let Some(sec) = br_sec {
        if !sec.is_empty() {
            let vf = net.get_opt(sec, "vlan_filtering");
            if uci_is_enabled(vf.as_deref(), false) {
                return true;
            }
        }
    }
    if !br_name.is_empty() && !list_bridge_vlan_sections(net, br_name).is_empty() {
        return true;
    }
    false
}

pub fn get_section_ports_raw(net: &UciPackage, sec: &str) -> Vec<String> {
    if sec.is_empty() {
        return Vec::new();
    }
    let s = match net.get_section(sec) {
        Some(s) => s,
        None => return Vec::new(),
    };
    let ports = s.get_list_or_words("ports");
    if !ports.is_empty() {
        ports
    } else {
        s.get_list_or_words("ifname")
    }
}

pub fn get_section_ports(net: &UciPackage, sec: &str) -> Vec<String> {
    let mut out = Vec::new();
    for tok in get_section_ports_raw(net, sec) {
        let base = tok.split(':').next().unwrap_or("");
        add_unique(&mut out, base);
    }
    out
}

pub fn get_bridge_effective_ports(
    net: &UciPackage,
    br_sec: Option<&str>,
    br_name: &str,
) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(sec) = br_sec {
        for tok in get_section_ports(net, sec) {
            add_unique(&mut out, &tok);
        }
    }
    if !br_name.is_empty() {
        for bv in list_bridge_vlan_sections(net, br_name) {
            for tok in get_section_ports(net, &bv) {
                add_unique(&mut out, &tok);
            }
        }
    }
    out
}

pub fn list_managed_bridge_sections(net: &UciPackage) -> Vec<String> {
    let mut items: Vec<(u16, String)> = Vec::new();
    for (sec_id, sec) in net.sections_with_ids() {
        if sec.stype == "device" && is_managed_bridge_section(&sec_id) {
            if let Ok(vid) = sec_id["zte_pon_br_".len()..].parse::<u16>() {
                items.push((vid, sec_id));
            }
        }
    }
    items.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
    items.into_iter().map(|(_, s)| s).collect()
}

fn is_pon_dev_or_vlan(tok: &str, pon_dev: &str) -> bool {
    tok == pon_dev
        || tok
            .strip_prefix(pon_dev)
            .is_some_and(|rest| rest.starts_with('.'))
}

pub fn collect_iptv_active_pon_devs(
    net: &UciPackage,
    iptv: &UciPackage,
    pon_dev: &str,
) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(br_iptv_sec) = find_uci_bridge_section_by_name(net, "br-iptv") {
        for tok in get_bridge_effective_ports(net, Some(&br_iptv_sec), "br-iptv") {
            if is_pon_dev_or_vlan(&tok, pon_dev) {
                add_unique(&mut out, &tok);
            }
        }
    }
    for sec_name in ["zte_iptv_wan", "zte_iptv_mcast"] {
        let dev = net
            .get_opt(sec_name, "device")
            .filter(|s| !s.is_empty())
            .or_else(|| net.get_opt(sec_name, "ifname").filter(|s| !s.is_empty()));
        if let Some(d) = dev {
            if is_pon_dev_or_vlan(&d, pon_dev) {
                add_unique(&mut out, &d);
            }
        }
    }
    if uci_is_enabled(iptv.get_opt("main", "enabled").as_deref(), false) {
        let iptv_wan = iptv
            .get_opt("main", "wan_dev")
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| pon_dev.to_string());
        let iptv_vid = iptv.get_opt("main", "vlan_id").unwrap_or_default();
        let iptv_mvid = iptv.get_opt("main", "mcast_vlan").unwrap_or_default();
        if iptv_wan.split('.').next() == Some(pon_dev) {
            if is_valid_vid(&iptv_vid) {
                add_unique(&mut out, &format!("{pon_dev}.{iptv_vid}"));
            }
            if is_valid_vid(&iptv_mvid) {
                add_unique(&mut out, &format!("{pon_dev}.{iptv_mvid}"));
            }
        }
    }
    out
}

pub fn find_l3_iface_using_dev(
    net: &UciPackage,
    want_dev: &str,
    skip_list: &[&str],
) -> Option<String> {
    if want_dev.is_empty() {
        return None;
    }
    for (sec_id, sec) in net.sections_with_ids() {
        if sec.stype != "interface" {
            continue;
        }
        let proto = sec.get_value("proto").unwrap_or_default();
        if proto == "none" {
            continue;
        }
        let auto_on = uci_is_enabled(sec.get_value("auto").as_deref(), true);
        let dis_on = uci_is_enabled(sec.get_value("disabled").as_deref(), false);
        if !auto_on || dis_on {
            continue;
        }
        let dev = sec.get_value("device").unwrap_or_default();
        let ifn = sec.get_value("ifname").unwrap_or_default();
        if (dev == want_dev || ifn == want_dev) && !skip_list.contains(&sec_id.as_str()) {
            return Some(sec_id);
        }
    }
    None
}

pub fn find_unmanaged_bridge_using_dev(
    net: &UciPackage,
    want_dev: &str,
    skip_br: &str,
) -> Option<String> {
    if want_dev.is_empty() {
        return None;
    }
    for (sec, bname) in list_all_uci_bridges(net) {
        if !skip_br.is_empty() && bname == skip_br {
            continue;
        }
        if bname == "br-iptv" || is_managed_bridge_section(&sec) {
            continue;
        }
        let eff = get_bridge_effective_ports(net, Some(&sec), &bname);
        if word_in_list(&eff, want_dev) {
            return Some(bname);
        }
    }
    None
}

pub fn count_unmanaged_pon_bridges(net: &UciPackage, iptv: &UciPackage, pon_dev: &str) -> usize {
    let br_lan_name = get_br_lan_name(net);
    let mut cnt = 0usize;
    let mut saw_br_iptv = false;
    for (sec, bname) in list_all_uci_bridges(net) {
        if bname == br_lan_name || is_managed_bridge_section(&sec) {
            continue;
        }
        if bname == "br-iptv" {
            saw_br_iptv = true;
        }
        let eff = get_bridge_effective_ports(net, Some(&sec), &bname);
        if eff.iter().any(|tok| is_pon_dev_or_vlan(tok, pon_dev)) {
            cnt += 1;
        }
    }
    if !saw_br_iptv
        && uci_is_enabled(iptv.get_opt("main", "enabled").as_deref(), false)
        && iptv.get_opt("main", "mode").as_deref() == Some("ipoe_bridge")
    {
        let iptv_wan = iptv
            .get_opt("main", "wan_dev")
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| pon_dev.to_string());
        let iptv_vid = iptv.get_opt("main", "vlan_id").unwrap_or_default();
        if iptv_wan.split('.').next() == Some(pon_dev) && is_valid_vid(&iptv_vid) {
            cnt += 1;
        }
    }
    cnt
}

#[derive(Clone, Debug, Default)]
pub struct FirewallZones {
    pub wan_zone_exists: bool,
    pub iface_zones: Vec<(String, String)>,
}

impl FirewallZones {
    pub fn lookup(&self, iface: &str) -> (String, bool) {
        if iface.is_empty() {
            return (String::new(), false);
        }
        let mut first_zone = String::new();
        let mut in_wan = false;
        for (k, z) in &self.iface_zones {
            if k != iface {
                continue;
            }
            if first_zone.is_empty() {
                first_zone = z.clone();
            }
            if z == "wan" {
                in_wan = true;
                first_zone = "wan".to_string();
            }
        }
        (first_zone, in_wan)
    }
}

pub fn collect_firewall_zones(uci: &UciStore<'_>) -> FirewallZones {
    if !uci.pkg_file_exists("firewall") {
        return FirewallZones::default();
    }
    let fw = uci.load_package("firewall");
    let mut res = FirewallZones::default();
    for (_, sec) in fw.sections_with_ids() {
        if sec.stype != "zone" {
            continue;
        }
        let zname = match sec.get_value("name").filter(|s| !s.is_empty()) {
            Some(z) => z,
            None => continue,
        };
        if zname == "wan" {
            res.wan_zone_exists = true;
        }
        for net_if in sec.get_list_or_words("network") {
            if !net_if.is_empty() {
                res.iface_zones.push((net_if, zname.clone()));
            }
        }
    }
    res
}

pub fn list_custom_pon_l3_ifaces(net: &UciPackage, pon_dev: &str) -> Vec<(String, String, String)> {
    const SKIP: &[&str] = &["wan", "wan6", "zte_iptv_wan", "zte_iptv_mcast"];
    let mut out = Vec::new();
    for (sec_id, sec) in net.sections_with_ids() {
        if sec.stype != "interface" {
            continue;
        }
        let proto = sec.get_value("proto").unwrap_or_default();
        if proto == "none" {
            continue;
        }
        let auto_on = uci_is_enabled(sec.get_value("auto").as_deref(), true);
        let dis_on = uci_is_enabled(sec.get_value("disabled").as_deref(), false);
        if !auto_on || dis_on || SKIP.contains(&sec_id.as_str()) {
            continue;
        }
        let dev = sec.get_value("device").unwrap_or_default();
        let ifn = sec.get_value("ifname").unwrap_or_default();
        let edev = if !dev.is_empty() { dev } else { ifn };
        if is_pon_dev_or_vlan(&edev, pon_dev) {
            out.push((sec_id, edev, proto));
        }
    }
    out
}

pub fn collect_external_occupied_ports(
    ctx: &SysCtx,
    net: &UciPackage,
    iptv: &UciPackage,
) -> Vec<String> {
    let mut out = Vec::new();
    let br_lan_name = get_br_lan_name(net);

    if let Some(br_iptv_sec) = find_uci_bridge_section_by_name(net, "br-iptv") {
        for tok in get_bridge_effective_ports(net, Some(&br_iptv_sec), "br-iptv") {
            if is_physical_lan_candidate(ctx, &tok) {
                add_unique(&mut out, &tok);
            }
        }
    }
    if let Some(sec) = iptv.get_section("main") {
        for tok in sec.get_list_or_words("_pulled_ports") {
            let base = tok.split(':').next().unwrap_or("");
            if is_physical_lan_candidate(ctx, base) {
                add_unique(&mut out, base);
            }
        }
    }
    for (sec, bname) in list_all_uci_bridges(net) {
        if bname == br_lan_name || bname == "br-iptv" || is_managed_bridge_section(&sec) {
            continue;
        }
        for tok in get_bridge_effective_ports(net, Some(&sec), &bname) {
            if is_physical_lan_candidate(ctx, &tok) {
                add_unique(&mut out, &tok);
            }
        }
    }
    if net.get_section("wan").is_some() {
        let wan_auto = uci_is_enabled(net.get_opt("wan", "auto").as_deref(), true);
        let wan_dis = uci_is_enabled(net.get_opt("wan", "disabled").as_deref(), false);
        if wan_auto && !wan_dis {
            let wan_dev = net
                .get_opt("wan", "device")
                .filter(|s| !s.is_empty())
                .or_else(|| net.get_opt("wan", "ifname").filter(|s| !s.is_empty()))
                .unwrap_or_default();
            let base = wan_dev.split('.').next().unwrap_or("");
            if is_physical_lan_candidate(ctx, base) {
                add_unique(&mut out, base);
            }
        }
    }
    out
}

pub fn cmd_bind_context(ctx: &SysCtx, uci: &UciStore<'_>) -> String {
    let pon_dev = get_pon_dev(ctx, uci);
    let iptv_inst = detect_iptv_installed(ctx);
    let dsa_vids = detect_dsa_reserved_vids(ctx);

    let net = uci.load_package("network");
    let pon_pkg = uci.load_package("pon");
    let iptv_pkg = uci.load_package("zte_iptv");

    let br_lan_name = get_br_lan_name(&net);
    let br_lan_sec = find_br_lan_section(&net);
    let br_lan_vf = is_bridge_vlan_filtered(&net, br_lan_sec.as_deref(), &br_lan_name);
    let br_lan_ports = get_bridge_effective_ports(&net, br_lan_sec.as_deref(), &br_lan_name);
    let pulled_ports = pon_pkg
        .get_section("main")
        .map(|s| s.get_list_or_words("_l2br_pulled_ports"))
        .unwrap_or_default();
    let managed_secs = list_managed_bridge_sections(&net);
    let all_bridges = list_all_uci_bridges(&net);
    let unmanaged_pon_br_cnt = count_unmanaged_pon_bridges(&net, &iptv_pkg, &pon_dev);
    let fw_zones = collect_firewall_zones(uci);
    let custom_l3 = list_custom_pon_l3_ifaces(&net, &pon_dev);

    // WAN summary (NEVER exposes plaintext password!)
    let mut wan_exists = false;
    let mut wan_auto = true;
    let mut wan_dev = String::new();
    let mut wan_proto = String::new();
    let mut wan_user = String::new();
    let mut wan_has_pw = false;
    let mut wan_ipv6 = String::new();
    let mut wan_fw_zone = String::new();
    let mut wan_in_fw_wan = false;

    if let Some(wan_sec) = net.get_section("wan") {
        wan_exists = true;
        let auto_on = uci_is_enabled(wan_sec.get_value("auto").as_deref(), true);
        let dis_on = uci_is_enabled(wan_sec.get_value("disabled").as_deref(), false);
        wan_auto = auto_on && !dis_on;
        wan_dev = wan_sec
            .get_value("device")
            .filter(|s| !s.is_empty())
            .or_else(|| wan_sec.get_value("ifname").filter(|s| !s.is_empty()))
            .unwrap_or_default();
        wan_proto = wan_sec.get_value("proto").unwrap_or_default();
        wan_user = wan_sec.get_value("username").unwrap_or_default();
        wan_has_pw = wan_sec
            .get_value("password")
            .is_some_and(|pw| !pw.is_empty());
        wan_ipv6 = wan_sec.get_value("ipv6").unwrap_or_default();
        let (fz, in_w) = fw_zones.lookup("wan");
        wan_fw_zone = fz;
        wan_in_fw_wan = in_w;
    }

    let mut wan6_exists = false;
    let mut wan6_bound = false;
    let mut wan6_in_fw_wan = false;
    if let Some(wan6_sec) = net.get_section("wan6") {
        wan6_exists = true;
        let auto_on = uci_is_enabled(wan6_sec.get_value("auto").as_deref(), true);
        let dis_on = uci_is_enabled(wan6_sec.get_value("disabled").as_deref(), false);
        let wan6_dev = wan6_sec
            .get_value("device")
            .filter(|s| !s.is_empty())
            .or_else(|| wan6_sec.get_value("ifname").filter(|s| !s.is_empty()))
            .unwrap_or_default();
        if auto_on
            && !dis_on
            && (wan6_dev == "@wan" || (!wan_dev.is_empty() && wan6_dev == wan_dev))
        {
            wan6_bound = true;
        }
        wan6_in_fw_wan = fw_zones.lookup("wan6").1;
    }

    // IPTV summary
    let mut iptv_en = false;
    let mut iptv_mode = String::new();
    let mut iptv_wan = String::new();
    let mut iptv_vid = String::new();
    let mut iptv_mvid = String::new();
    let mut iptv_pulled = Vec::new();
    if let Some(sec) = iptv_pkg.get_section("main") {
        iptv_en = uci_is_enabled(sec.get_value("enabled").as_deref(), false);
        iptv_mode = sec.get_value("mode").unwrap_or_default();
        iptv_wan = sec.get_value("wan_dev").unwrap_or_default();
        iptv_vid = sec.get_value("vlan_id").unwrap_or_default();
        iptv_mvid = sec.get_value("mcast_vlan").unwrap_or_default();
        iptv_pulled = sec.get_list_or_words("_pulled_ports");
    }

    let mut br_iptv_ports = Vec::new();
    if let Some(br_iptv_sec) = find_uci_bridge_section_by_name(&net, "br-iptv") {
        for tok in get_bridge_effective_ports(&net, Some(&br_iptv_sec), "br-iptv") {
            if is_physical_lan_candidate(ctx, &tok) {
                add_unique(&mut br_iptv_ports, &tok);
            }
        }
    }
    for tok in &iptv_pulled {
        let base = tok.split(':').next().unwrap_or("");
        if is_physical_lan_candidate(ctx, base) {
            add_unique(&mut br_iptv_ports, base);
        }
    }
    let iptv_active_pon = collect_iptv_active_pon_devs(&net, &iptv_pkg, &pon_dev);

    // Discover physical LAN port pool (zero board-name hardcoding)
    let mut lan_pool = Vec::new();
    for tok in br_lan_ports
        .iter()
        .chain(pulled_ports.iter())
        .chain(br_iptv_ports.iter())
    {
        if is_physical_lan_candidate(ctx, tok) {
            add_unique(&mut lan_pool, tok);
        }
    }
    for sec in &managed_secs {
        for tok in get_section_ports(&net, sec) {
            let base = tok.split('.').next().unwrap_or("");
            if is_physical_lan_candidate(ctx, base) {
                add_unique(&mut lan_pool, base);
            }
        }
    }
    for ent in ctx.read_dir_sorted("/sys/class/net") {
        if !ent.is_dir() {
            continue;
        }
        if let Some(name) = ent.file_name().and_then(|n| n.to_str()) {
            if name.starts_with("lan") && is_physical_lan_candidate(ctx, name) {
                add_unique(&mut lan_pool, name);
            }
        }
    }
    let lan_pool = natural_sort_words(&lan_pool);

    // Build JSON response
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("pon_dev", &pon_dev);
    w.kv_bool("iptv_installed", iptv_inst);

    w.key_arr("dsa_reserved_vids");
    for v in &dsa_vids {
        w.val_u64(*v as u64);
    }
    w.end_arr();

    w.kv_u64("max_l2_bridges", MAX_L2_PON_BRIDGES as u64);
    w.kv_u64("unmanaged_pon_bridge_count", unmanaged_pon_br_cnt as u64);
    w.kv_bool("firewall_wan_zone_exists", fw_zones.wan_zone_exists);
    w.kv_str("br_lan_section", br_lan_sec.as_deref().unwrap_or(""));
    w.kv_str("br_lan_name", &br_lan_name);
    w.kv_bool("br_lan_vlan_filtering", br_lan_vf);

    write_str_array(&mut w, "br_lan_ports", &br_lan_ports);
    write_str_array(&mut w, "pulled_ports", &pulled_ports);

    // managed_bridges[]
    w.key_arr("managed_bridges");
    let pon_dot = format!("{pon_dev}.");
    for sec in &managed_secs {
        let m_vid_str = &sec["zte_pon_br_".len()..];
        let m_vid: u64 = m_vid_str.parse().unwrap_or(0);
        let m_name = net
            .get_opt(sec, "name")
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("br-pon-{m_vid_str}"));
        let m_ports = get_section_ports(&net, sec);
        let mut m_pon_dev = format!("{pon_dev}.{m_vid_str}");
        let mut m_mcast_dev = String::new();
        let mut m_mcast_vid: u64 = 0;
        let mut m_mode = "untagged";
        let mut m_lan_vid: u64 = 0;
        let mut m_lan_ports = Vec::new();
        let mut m_lan_ifs = Vec::new();

        for tok in &m_ports {
            if let Some(tok_vid) = tok.strip_prefix(&pon_dot) {
                if tok_vid == m_vid_str {
                    m_pon_dev = tok.clone();
                } else if is_valid_vid(tok_vid) {
                    m_mcast_dev = tok.clone();
                    m_mcast_vid = tok_vid.parse().unwrap_or(0);
                }
            } else if tok == &pon_dev {
                m_pon_dev = tok.clone();
            } else if let Some((tok_base, tok_vid)) = tok.split_once('.') {
                if is_physical_lan_candidate(ctx, tok_base) && is_valid_vid(tok_vid) {
                    m_mode = "tagged";
                    if m_lan_vid == 0 {
                        m_lan_vid = tok_vid.parse().unwrap_or(0);
                    }
                    add_unique(&mut m_lan_ports, tok_base);
                    add_unique(&mut m_lan_ifs, tok);
                }
            } else if is_physical_lan_candidate(ctx, tok) {
                add_unique(&mut m_lan_ports, tok);
                add_unique(&mut m_lan_ifs, tok);
            }
        }

        w.begin_obj();
        w.kv_str("section", sec);
        w.kv_str("bridge", &m_name);
        w.kv_u64("vid", m_vid);
        w.kv_str("pon_dev", &m_pon_dev);
        w.kv_u64("mcast_vid", m_mcast_vid);
        w.kv_str("mcast_dev", &m_mcast_dev);
        w.kv_str("mode", m_mode);
        w.kv_u64("lan_vid", m_lan_vid);
        write_str_array(&mut w, "lan_ports", &m_lan_ports);
        write_str_array(&mut w, "lan_ifnames", &m_lan_ifs);
        write_str_array(&mut w, "ports", &m_ports);
        w.end_obj();
    }
    w.end_arr();

    // lan_pool[]
    w.key_arr("lan_pool");
    for p in &lan_pool {
        let mut present = false;
        let mut operstate = "down".to_string();
        let mut carrier: u64 = 0;
        let mut speed: u64 = 0;
        let mut duplex = String::new();

        let sys_net = format!("/sys/class/net/{p}");
        if ctx.is_dir(&sys_net) {
            present = true;
            operstate = ctx
                .read_trimmed(&format!("{sys_net}/operstate"))
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "unknown".to_string());
            carrier = match ctx
                .read_trimmed(&format!("{sys_net}/carrier"))
                .as_deref()
            {
                Some("1") => 1,
                _ => 0,
            };
            speed = ctx
                .read_trimmed(&format!("{sys_net}/speed"))
                .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            duplex = ctx
                .read_trimmed(&format!("{sys_net}/duplex"))
                .unwrap_or_default();
        }

        let p_in_br_lan = word_in_list(&br_lan_ports, p);
        let p_in_br_iptv = word_in_list(&br_iptv_ports, p);
        let mut p_in_managed = String::new();
        let mut p_other_br = String::new();

        for sec in &managed_secs {
            let m_ports = get_section_ports(&net, sec);
            if word_in_list(&m_ports, p) {
                p_in_managed = net
                    .get_opt(sec, "name")
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("br-pon-{}", &sec["zte_pon_br_".len()..]));
                break;
            }
        }

        for (sec, bname) in &all_bridges {
            if bname == &br_lan_name || bname == "br-iptv" || is_managed_bridge_section(sec) {
                continue;
            }
            let bports = get_bridge_effective_ports(&net, Some(sec), bname);
            if word_in_list(&bports, p) {
                p_other_br = bname.clone();
                break;
            }
        }

        if p_other_br.is_empty() && !p_in_br_lan && !p_in_br_iptv && p_in_managed.is_empty() {
            let master_path = ctx.resolve(&format!("{sys_net}/master"));
            if let Ok(target) = fs::read_link(&master_path) {
                if let Some(bname) = target.file_name().and_then(|n| n.to_str()) {
                    if !bname.is_empty() && bname != br_lan_name && bname != "br-iptv" {
                        if let Some(vid_sfx) = bname.strip_prefix("br-pon-") {
                            if !is_valid_vid(vid_sfx)
                                || net.get_section(&format!("zte_pon_br_{vid_sfx}")).is_none()
                            {
                                p_other_br = bname.to_string();
                            }
                        } else {
                            p_other_br = bname.to_string();
                        }
                    }
                }
            }
        }

        let p_bridge = if p_in_br_lan {
            br_lan_name.clone()
        } else if !p_in_managed.is_empty() {
            p_in_managed.clone()
        } else if p_in_br_iptv {
            "br-iptv".to_string()
        } else if !p_other_br.is_empty() {
            p_other_br.clone()
        } else {
            String::new()
        };

        let p_is_wan = wan_exists
            && wan_auto
            && (wan_dev == *p || wan_dev.split('.').next() == Some(p.as_str()));

        w.begin_obj();
        w.kv_str("name", p);
        w.kv_bool("present", present);
        w.kv_str("operstate", &operstate);
        w.kv_u64("carrier", carrier);
        w.kv_u64("speed", speed);
        w.kv_str("duplex", &duplex);
        w.kv_str("bridge", &p_bridge);
        w.kv_bool("in_br_lan", p_in_br_lan);
        w.kv_bool("in_br_iptv", p_in_br_iptv);
        w.kv_str("in_managed_bridge", &p_in_managed);
        w.kv_str("other_bridge", &p_other_br);
        w.kv_bool("is_wan", p_is_wan);

        w.key_arr("tagged_bridges");
        let p_dot = format!("{p}.");
        for sec in &managed_secs {
            let m_vid_str = &sec["zte_pon_br_".len()..];
            let m_vid: u64 = m_vid_str.parse().unwrap_or(0);
            let m_name = net
                .get_opt(sec, "name")
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("br-pon-{m_vid_str}"));
            for tok in get_section_ports(&net, sec) {
                if let Some(tok_vid) = tok.strip_prefix(&p_dot) {
                    if is_valid_vid(tok_vid) {
                        w.begin_obj();
                        w.kv_str("bridge", &m_name);
                        w.kv_u64("vid", m_vid);
                        w.kv_u64("lan_vid", tok_vid.parse().unwrap_or(0));
                        w.kv_str("ifname", &tok);
                        w.end_obj();
                    }
                }
            }
        }
        w.end_arr();
        w.end_obj();
    }
    w.end_arr();

    // custom_l3_ifaces[]
    w.key_arr("custom_l3_ifaces");
    for (c_name, c_dev, c_proto) in &custom_l3 {
        let (c_fw_zone, c_in_wan) = fw_zones.lookup(c_name);
        w.begin_obj();
        w.kv_str("name", c_name);
        w.kv_str("device", c_dev);
        w.kv_str("proto", c_proto);
        w.kv_str("firewall_zone", &c_fw_zone);
        w.kv_bool("in_firewall_wan", c_in_wan);
        w.end_obj();
    }
    w.end_arr();

    // wan summary
    w.key_obj("wan");
    w.kv_bool("exists", wan_exists);
    w.kv_bool("auto", wan_auto);
    w.kv_str("device", &wan_dev);
    w.kv_str("proto", &wan_proto);
    w.kv_str("username", &wan_user);
    w.kv_bool("has_password", wan_has_pw);
    w.kv_str("ipv6", &wan_ipv6);
    w.kv_bool("wan6_exists", wan6_exists);
    w.kv_bool("wan6_bound", wan6_bound);
    w.kv_str("firewall_zone", &wan_fw_zone);
    w.kv_bool("in_firewall_wan", wan_in_fw_wan);
    w.kv_bool("wan6_in_firewall_wan", wan6_in_fw_wan);
    w.end_obj();

    // iptv summary
    w.key_obj("iptv");
    w.kv_bool("installed", iptv_inst);
    w.kv_bool("enabled", iptv_en);
    w.kv_str("mode", &iptv_mode);
    w.kv_str("wan_dev", &iptv_wan);
    w.kv_str("vlan_id", &iptv_vid);
    w.kv_str("mcast_vlan", &iptv_mvid);
    write_str_array(&mut w, "br_iptv_ports", &br_iptv_ports);
    write_str_array(&mut w, "active_pon_devs", &iptv_active_pon);
    w.end_obj();

    w.end_obj();
    format!("{}\n", w.into_string())
}

pub fn write_str_array(w: &mut JsonWriter, key: &str, items: &[String]) {
    w.key_arr(key);
    for item in items {
        w.val_str(item);
    }
    w.end_arr();
}
