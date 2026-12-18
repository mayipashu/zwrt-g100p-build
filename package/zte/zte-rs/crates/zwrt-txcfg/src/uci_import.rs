// SPDX-License-Identifier: GPL-2.0-only
//! Legacy OpenWrt `/etc/config/*` UCI importer via `zte_sys::uci`.

use std::fs;
use std::path::Path;

use zte_sys::uci::{UciPackage, UciSection};

use crate::schema::{PortForwardRule, StaticLease, WanConfig, WifiRadioConfig, ZwrtConfig};

fn load_uci_file(dir: &Path, name: &str) -> Option<UciPackage> {
    let text = fs::read_to_string(dir.join(name)).ok()?;
    Some(UciPackage::parse(&text))
}

fn uci_bool(val: Option<&str>) -> Option<bool> {
    match val?.trim() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn mask_to_prefix(netmask: &str) -> u8 {
    let parts: Vec<u8> = netmask
        .split('.')
        .filter_map(|p| p.parse::<u8>().ok())
        .collect();
    if parts.len() != 4 {
        return 24;
    }
    let bits = u32::from_be_bytes([parts[0], parts[1], parts[2], parts[3]]);
    bits.count_ones() as u8
}

fn parse_htmode_width(htmode: &str, band: &str) -> u16 {
    let up = htmode.to_ascii_uppercase();
    let raw = if up.contains("320") {
        320
    } else if up.contains("160") {
        160
    } else if up.contains("80") {
        80
    } else if up.contains("40") {
        40
    } else {
        20
    };
    if band == "2g" { raw.min(40) } else { raw.min(160) }
}

fn parse_wan_section(sec: &UciSection, wanid: u8) -> WanConfig {
    let mut w = WanConfig::default();
    w.wanid = wanid;
    if let Some(proto) = sec.get("proto") {
        w.proto = proto.to_string();
    }
    if let Some(dev) = sec.get("device").or_else(|| sec.get("ifname")) {
        if let Some((base, vid_s)) = dev.split_once('.') {
            w.device = base.to_string();
            if let Ok(vid) = vid_s.parse::<u16>() {
                w.vlan_id = Some(vid);
            }
        } else {
            w.device = dev.to_string();
        }
    }
    if let Some(u) = sec.get("username") {
        w.username = u.to_string();
    }
    if let Some(p) = sec.get("password") {
        w.password = p.to_string();
    }
    if let Some(ip) = sec.get("ipaddr") {
        w.ipaddr = ip.to_string();
    }
    if let Some(nm) = sec.get("netmask") {
        w.netmask = nm.to_string();
    }
    if let Some(gw) = sec.get("gateway") {
        w.gateway = gw.to_string();
    }
    if let Some(m) = sec.get("mtu").and_then(|s| s.parse::<u16>().ok()) {
        w.mtu = m;
    }
    if let Some(m) = sec.get("metric").and_then(|s| s.parse::<u32>().ok()) {
        w.metric = m;
    }
    if let Some(dis) = uci_bool(sec.get("disabled")) {
        w.enabled = !dis;
    }
    let dns_list = sec.get_list("dns");
    if !dns_list.is_empty() {
        w.dns = dns_list.to_vec();
    } else if let Some(dns_opt) = sec.get("dns") {
        let parsed: Vec<String> = dns_opt
            .split_ascii_whitespace()
            .map(|s| s.to_string())
            .collect();
        if !parsed.is_empty() {
            w.dns = parsed;
        }
    }
    w
}

/// Import legacy OpenWrt UCI configs from `etc_config_dir` (e.g. `/etc/config`)
/// covering `network`, `wireless`, `dhcp`, `firewall`, `zte_pon`, `zte_sqm`, `zte_iptv`
/// (plus optional `system`, `zte_roam`, `zte_miniolt`).
pub fn import_legacy_uci(etc_config_dir: &Path) -> ZwrtConfig {
    let mut cfg = ZwrtConfig::default();

    // 1. system (optional)
    if let Some(pkg) = load_uci_file(etc_config_dir, "system") {
        if let Some(sys) = pkg.first_by_type("system") {
            if let Some(h) = sys.get("hostname") {
                cfg.system.hostname = h.to_string();
            }
            if let Some(tz) = sys.get("timezone") {
                cfg.system.timezone = tz.to_string();
            }
        }
    }

    // 2. network
    if let Some(pkg) = load_uci_file(etc_config_dir, "network") {
        // Bridge devices (br-lan port list)
        for dev in pkg.sections_by_type("device") {
            if dev.get("name") == Some("br-lan") {
                let ports = dev.get_list("ports");
                if !ports.is_empty() {
                    cfg.lan.ports = ports.to_vec();
                }
            }
        }

        // LAN interface
        if let Some(lan) = pkg.section_by_name("lan") {
            if let Some(dev) = lan.get("device") {
                cfg.lan.bridge = dev.to_string();
            }
            if let Some(ip) = lan.get("ipaddr") {
                cfg.lan.ipaddr = ip.to_string();
            }
            if let Some(nm) = lan.get("netmask") {
                cfg.lan.netmask = nm.to_string();
            }
            let prefix = mask_to_prefix(&cfg.lan.netmask);
            cfg.lan.cidr = format!("{}/{}", cfg.lan.ipaddr, prefix);
            if let Some(ports_str) = lan.get("ifname") {
                let p: Vec<String> = ports_str
                    .split_ascii_whitespace()
                    .map(|s| s.to_string())
                    .collect();
                if !p.is_empty() && cfg.lan.ports.is_empty() {
                    cfg.lan.ports = p;
                }
            }
        }

        // WAN interfaces (wan, wan0, wan1, wan2, ...)
        let mut imported_wans = Vec::new();
        for iface in pkg.sections_by_type("interface") {
            let Some(name) = iface.name.as_deref() else {
                continue;
            };
            if name == "wan"
                || (name.starts_with("wan")
                    && !name.ends_with("6")
                    && name.len() <= 8)
            {
                let wanid = imported_wans.len() as u8;
                let norm_name = if name == "wan" {
                    "wan0".to_string()
                } else {
                    name.to_string()
                };
                imported_wans.push((norm_name, parse_wan_section(iface, wanid)));
            }
        }
        if !imported_wans.is_empty() {
            cfg.wan.clear();
            for (name, w) in imported_wans {
                cfg.wan.insert(name, w);
            }
        }
    }

    // 3. wireless
    if let Some(pkg) = load_uci_file(etc_config_dir, "wireless") {
        let mut radios = std::collections::BTreeMap::new();
        for dev in pkg.sections_by_type("wifi-device") {
            let Some(name) = dev.name.as_deref() else {
                continue;
            };
            let band_raw = dev.get("band").unwrap_or("2g");
            let band = if band_raw.starts_with('5') { "5g" } else { "2g" };
            let mut r = if band == "5g" {
                WifiRadioConfig::default_5g()
            } else {
                WifiRadioConfig::default_2g()
            };
            r.band = band.to_string();
            if let Some(dis) = uci_bool(dev.get("disabled")) {
                r.enabled = !dis;
            }
            if let Some(ch) = dev.get("channel") {
                r.channel = ch.to_string();
            }
            if let Some(ht) = dev.get("htmode") {
                r.width_mhz = parse_htmode_width(ht, band);
            }
            if let Some(cc) = dev.get("country") {
                r.country = cc.to_string();
            }
            if let Some(txp) = dev.get("txpower").and_then(|s| s.parse::<u8>().ok()) {
                r.txpower_dbm = txp;
            }
            if let Some(woe) = uci_bool(dev.get("zte_woe")) {
                r.woe_enabled = woe;
            }
            radios.insert(name.to_string(), r);
        }

        for iface in pkg.sections_by_type("wifi-iface") {
            let Some(dev_name) = iface.get("device") else {
                continue;
            };
            if let Some(r) = radios.get_mut(dev_name) {
                if let Some(ssid) = iface.get("ssid") {
                    r.ssid = ssid.to_string();
                }
                if let Some(enc) = iface.get("encryption") {
                    r.encryption = enc.to_string();
                }
                if let Some(key) = iface.get("key") {
                    r.key = key.to_string();
                }
                if let Some(hid) = uci_bool(iface.get("hidden")) {
                    r.hidden = hid;
                }
                if let Some(ft) = uci_bool(iface.get("ieee80211r")) {
                    r.ft_enabled = ft;
                }
                if let Some(md) = iface.get("mobility_domain") {
                    r.mobility_domain = md.to_string();
                }
                if let Some(mld) = iface.get("mld_id").or_else(|| iface.get("mld")) {
                    r.mlo_enabled = !mld.is_empty() && mld != "0";
                    if !mld.is_empty() {
                        r.mld_group = mld.to_string();
                    }
                }
                if let Some(dis) = uci_bool(iface.get("disabled")) {
                    if dis {
                        r.enabled = false;
                    }
                }
            }
        }

        if !radios.is_empty() {
            cfg.wifi = radios;
        }
    }

    // 4. dhcp
    if let Some(pkg) = load_uci_file(etc_config_dir, "dhcp") {
        if let Some(dnsmasq) = pkg.first_by_type("dnsmasq") {
            if let Some(dom) = dnsmasq.get("domain") {
                cfg.lan.local_domain = dom.to_string();
            }
            if let Some(cs) = dnsmasq
                .get("cachesize")
                .and_then(|s| s.parse::<u32>().ok())
            {
                cfg.lan.dns_cache_size = cs;
            }
        }
        if let Some(lan_dhcp) = pkg.section_by_name("lan") {
            if let Some(ign) = uci_bool(lan_dhcp.get("ignore")) {
                cfg.lan.dhcp_enabled = !ign;
            }
            if let Some(st) = lan_dhcp.get("start").and_then(|s| s.parse::<u32>().ok()) {
                cfg.lan.dhcp_start = st;
            }
            if let Some(lim) = lan_dhcp.get("limit").and_then(|s| s.parse::<u32>().ok()) {
                cfg.lan.dhcp_limit = lim;
            }
            if let Some(lt) = lan_dhcp.get("leasetime") {
                cfg.lan.dhcp_leasetime = lt.to_string();
            }
        }
        for host in pkg.sections_by_type("host") {
            let ip = host.get("ip").unwrap_or("").to_string();
            let mac = host
                .get("mac")
                .map(|s| s.to_string())
                .or_else(|| host.get_list("mac").first().cloned())
                .unwrap_or_default();
            if !ip.is_empty() && !mac.is_empty() {
                cfg.lan.static_leases.push(StaticLease {
                    name: host.get("name").unwrap_or("host").to_string(),
                    mac,
                    ip,
                });
            }
        }
    }

    // 5. firewall
    if let Some(pkg) = load_uci_file(etc_config_dir, "firewall") {
        if let Some(def) = pkg.first_by_type("defaults") {
            if let Some(v) = uci_bool(def.get("flow_offloading")) {
                cfg.firewall.flow_offloading = v;
            }
            if let Some(v) = uci_bool(def.get("flow_offloading_hw")) {
                cfg.firewall.flow_offloading_hw = v;
            }
            if let Some(fc) = def.get("fullcone").and_then(|s| s.parse::<u8>().ok()) {
                cfg.firewall.fullcone = fc;
            }
            if let Some(v) = uci_bool(def.get("synflood_protect")) {
                cfg.firewall.syn_flood = v;
            }
            if let Some(v) = uci_bool(def.get("drop_invalid")) {
                cfg.firewall.drop_invalid = v;
            }
        }
        for zone in pkg.sections_by_type("zone") {
            match zone.get("name") {
                Some("lan") => {
                    if let Some(inp) = zone.get("input") {
                        cfg.firewall.lan_input = inp.to_ascii_lowercase();
                    }
                }
                Some("wan") => {
                    if let Some(inp) = zone.get("input") {
                        cfg.firewall.wan_input = inp.to_ascii_lowercase();
                    }
                    if let Some(fwd) = zone.get("forward") {
                        cfg.firewall.wan_forward = fwd.to_ascii_lowercase();
                    }
                    if let Some(mtu) = uci_bool(zone.get("mtu_fix")) {
                        cfg.firewall.mss_clamping = mtu;
                    }
                }
                _ => {}
            }
        }
        for redir in pkg.sections_by_type("redirect") {
            if redir.get("target").unwrap_or("DNAT").eq_ignore_ascii_case("DNAT") {
                let src_dport = redir
                    .get("src_dport")
                    .and_then(|s| s.parse::<u16>().ok())
                    .unwrap_or(0);
                let dest_ip = redir.get("dest_ip").unwrap_or("").to_string();
                let dest_port = redir
                    .get("dest_port")
                    .and_then(|s| s.parse::<u16>().ok())
                    .unwrap_or(src_dport);
                if src_dport > 0 && !dest_ip.is_empty() {
                    cfg.firewall.port_forwards.push(PortForwardRule {
                        name: redir.get("name").unwrap_or("forward").to_string(),
                        proto: redir.get("proto").unwrap_or("tcp").to_string(),
                        src_dport,
                        dest_ip,
                        dest_port,
                        enabled: uci_bool(redir.get("enabled")).unwrap_or(true),
                    });
                }
            }
        }
    }

    // 6. zte_pon
    if let Some(pkg) = load_uci_file(etc_config_dir, "zte_pon") {
        if let Some(pon) = pkg.section_by_name("main").or_else(|| pkg.first_by_type("pon")) {
            if let Some(v) = uci_bool(pon.get("enabled")) {
                cfg.pon.enabled = v;
            }
            if let Some(v) = pon.get("device") {
                cfg.pon.device = v.to_string();
            }
            if let Some(v) = pon.get("mode") {
                cfg.pon.mode = v.to_string();
            }
            if let Some(v) = pon.get("gemport") {
                cfg.pon.gemport = v.to_string();
            }
            if let Some(v) = uci_bool(pon.get("auto_calibrate")) {
                cfg.pon.auto_calibrate = v;
            }
            if let Some(v) = pon.get("i2c_bus") {
                if !v.is_empty() {
                    cfg.pon.i2c_bus = v.to_string();
                }
            }
            if let Some(v) = pon.get("serial_number") {
                cfg.pon.serial_number = v.to_string();
            }
            if let Some(v) = pon.get("macaddr") {
                cfg.pon.macaddr = v.to_string();
            }
            if let Some(v) = pon.get("registration_id") {
                cfg.pon.registration_id = v.to_string();
            }
            if let Some(v) = pon.get("loid") {
                cfg.pon.loid = v.to_string();
            }
            if let Some(v) = pon.get("loid_password") {
                cfg.pon.loid_password = v.to_string();
            }
            if let Some(v) = pon.get("operator_id") {
                cfg.pon.operator_id = v.to_string();
            }
            if let Some(v) = pon.get("vendor_id") {
                cfg.pon.vendor_id = v.to_string();
            }
            if let Some(v) = pon.get("equipment_id") {
                cfg.pon.equipment_id = v.to_string();
            }
            if let Some(v) = pon.get("hardware_version") {
                cfg.pon.hardware_version = v.to_string();
            }
            if let Some(v) = pon.get("software_version_a") {
                cfg.pon.software_version_a = v.to_string();
            }
            if let Some(v) = pon.get("software_version_b") {
                cfg.pon.software_version_b = v.to_string();
            }
            if let Some(v) = pon.get("enh_sec_mode") {
                cfg.pon.enh_sec_mode = v.to_string();
            }
        }
    }

    // 7. zte_sqm (also checks sqm-npu fallback name)
    if let Some(pkg) = load_uci_file(etc_config_dir, "zte_sqm")
        .or_else(|| load_uci_file(etc_config_dir, "sqm-npu"))
    {
        if let Some(s) = pkg.section_by_name("wan").or_else(|| pkg.first_by_type("wan")) {
            if let Some(v) = uci_bool(s.get("enabled")) {
                cfg.sqm.enabled = v;
            }
            if let Some(v) = s.get("wan_ifname") {
                if !v.is_empty() {
                    cfg.sqm.wan_ifname = v.to_string();
                }
            }
            if let Some(v) = s.get("upload").and_then(|x| x.parse::<u32>().ok()) {
                cfg.sqm.upload_kbps = v;
            }
            if let Some(v) = s.get("download").and_then(|x| x.parse::<u32>().ok()) {
                cfg.sqm.download_kbps = v;
            }
            if let Some(v) = s.get("profile") {
                cfg.sqm.profile = v.to_string();
            }
            if let Some(v) = uci_bool(s.get("strict_q0")) {
                cfg.sqm.strict_q0 = v;
            }
            if let Some(v) = s.get("sensitivity") {
                cfg.sqm.sensitivity = v.to_string();
            }
            if let Some(v) = uci_bool(s.get("trust_dscp")) {
                cfg.sqm.trust_dscp = v;
            }
            if let Some(v) = uci_bool(s.get("wash_dscp_up")) {
                cfg.sqm.wash_dscp_up = v;
            }
            if let Some(v) = uci_bool(s.get("wash_dscp_down")) {
                cfg.sqm.wash_dscp_down = v;
            }
            if let Some(v) = s.get("q0_cap_percent").and_then(|x| x.parse::<u8>().ok()) {
                cfg.sqm.q0_cap_percent = v;
            }
            if let Some(v) = s.get("udp_game_max_pps").and_then(|x| x.parse::<u32>().ok()) {
                cfg.sqm.udp_game_max_pps = v;
            }
            if let Some(v) = uci_bool(s.get("enable_oaf_sigs")) {
                cfg.sqm.enable_oaf_sigs = v;
            }
            if let Some(v) = uci_bool(s.get("preset_wifi_calling")) {
                cfg.sqm.preset_wifi_calling = v;
            }
            if let Some(v) = uci_bool(s.get("preset_cloud_gaming")) {
                cfg.sqm.preset_cloud_gaming = v;
            }
            if let Some(v) = uci_bool(s.get("autorate")) {
                cfg.sqm.autorate = v;
            }
            if let Some(v) = s.get("autorate_reflectors") {
                let refs: Vec<String> = v
                    .split_ascii_whitespace()
                    .map(|x| x.to_string())
                    .collect();
                if !refs.is_empty() {
                    cfg.sqm.autorate_reflectors = refs;
                }
            }
            if let Some(v) = s.get("autorate_min_pct").and_then(|x| x.parse::<u8>().ok()) {
                cfg.sqm.autorate_min_pct = v;
            }
            if let Some(v) = s.get("autorate_max_pct").and_then(|x| x.parse::<u8>().ok()) {
                cfg.sqm.autorate_max_pct = v;
            }
        }
    }

    // 8. zte_iptv
    if let Some(pkg) = load_uci_file(etc_config_dir, "zte_iptv") {
        if let Some(ip) = pkg.section_by_name("main").or_else(|| pkg.first_by_type("iptv")) {
            if let Some(v) = uci_bool(ip.get("enabled")) {
                cfg.sqm.iptv_enabled = v;
            }
            if let Some(v) = ip.get("mode") {
                cfg.sqm.iptv_mode = v.to_string();
            }
            if let Some(v) = ip.get("vlan_id").and_then(|x| x.parse::<u16>().ok()) {
                cfg.sqm.iptv_vlan_id = v;
            }
            if let Some(v) = ip.get("mcast_vlan") {
                cfg.sqm.iptv_mcast_vlan = v.to_string();
            }
        }
    }

    // 9. optional zte_roam -> [mesh] & zte_miniolt -> [fttr]
    if let Some(pkg) = load_uci_file(etc_config_dir, "zte_roam") {
        if let Some(r) = pkg.first_by_type("roam") {
            if let Some(v) = uci_bool(r.get("enabled")) {
                cfg.mesh.enabled = v;
            }
            if let Some(v) = r.get("profile") {
                cfg.mesh.profile = v.to_string();
            }
            if let Some(v) = uci_bool(r.get("fdb_evict_enabled")) {
                cfg.mesh.fdb_evict_enabled = v;
            }
            if let Some(v) = uci_bool(r.get("mld_sta_roam")) {
                cfg.mesh.mld_sta_roam = v;
            }
            if let Some(v) = uci_bool(r.get("legacy_sta_roam")) {
                cfg.mesh.legacy_sta_roam = v;
            }
        }
    }
    if let Some(pkg) = load_uci_file(etc_config_dir, "zte_miniolt") {
        if let Some(m) = pkg.first_by_type("miniolt") {
            if let Some(v) = uci_bool(m.get("enabled")) {
                cfg.fttr.enabled = v;
            }
            if let Some(v) = m.get("bridge") {
                cfg.fttr.bridge = v.to_string();
            }
            if let Some(v) = uci_bool(m.get("auto_calibrate")) {
                cfg.fttr.auto_calibrate = v;
            }
        }
    }

    cfg
}
