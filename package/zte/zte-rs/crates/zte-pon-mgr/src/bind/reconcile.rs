// SPDX-License-Identifier: GPL-2.0-only
//! Shared Quick-Bind request parsing, firewall zone sync, and pulled LAN port reconciliation.

use crate::domain::{
    add_unique, is_valid_vid, merge_port_specs, natural_sort_words, remove_word, word_in_list,
    BindReq,
};
use crate::sys::{BindReqCleanup, SysCtx, BIND_REQ_FILE, FW_INIT, NET_INIT};
use crate::topology::{
    collect_external_occupied_ports, detect_dsa_reserved_vids, find_br_lan_section,
    get_br_lan_name, get_br_lan_vlan_id, get_bridge_effective_ports, get_section_ports,
    get_section_ports_raw, is_physical_lan_candidate, list_bridge_vlan_sections,
    list_managed_bridge_sections,
};
use crate::uci_store::UciStore;

/// Load bind request parameters from `--stdin`, `/tmp/.zte-pon-bind.req`, and/or CLI `key=val` args.
pub(super) fn load_bind_req(
    ctx: &SysCtx,
    args: &[String],
    cleanup: &mut BindReqCleanup<'_>,
) -> Result<BindReq, String> {
    let mut req = BindReq::default();
    let mut rest = args;

    if rest.first().map(|s| s.as_str()) == Some("--stdin") {
        rest = &rest[1..];
        let stdin_data = ctx.read_stdin();
        req.parse_lines(&stdin_data)?;
    } else if rest.is_empty() && ctx.is_regular_non_symlink(BIND_REQ_FILE) {
        if let Some(content) = ctx.read_text(BIND_REQ_FILE) {
            req.parse_lines(&content)?;
        }
        ctx.remove_file(BIND_REQ_FILE);
        cleanup.disarm();
    }

    req.parse_args(rest)?;
    Ok(req)
}

pub(super) fn dsa_vids_display(ctx: &SysCtx) -> String {
    detect_dsa_reserved_vids(ctx)
        .iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join(" ")
}

pub(super) fn reload_network(ctx: &SysCtx) {
    if !ctx.run_ubus_quiet(&["call", "network", "reload"]) {
        let init = ctx.resolve(NET_INIT);
        if SysCtx::is_executable_path(&init) {
            let _ = ctx.run_quiet(&init, &["reload"], &[]);
        }
    }
}

fn set_bridge_ports(
    uci: &mut UciStore<'_>,
    sec: &str,
    ports_list: &[String],
    spec_pool: &[String],
) {
    if sec.is_empty() {
        return;
    }
    let net = uci.load_package("network");
    let cur_raw = get_section_ports_raw(&net, sec);
    let mut new_list = Vec::new();

    for entry in ports_list {
        let base = entry.split(':').next().unwrap_or("");
        if base.is_empty() {
            continue;
        }
        let matched = cur_raw
            .iter()
            .chain(spec_pool.iter())
            .find(|tok| tok.split(':').next() == Some(base))
            .map(|s| s.as_str())
            .unwrap_or(base);
        add_unique(&mut new_list, matched);
    }

    uci.delete_opt("network", sec, "ports");
    uci.delete_opt("network", sec, "ifname");
    for tok in &new_list {
        uci.add_list("network", sec, "ports", tok);
    }
}

pub(super) fn ensure_firewall_wan_zone(ctx: &SysCtx, uci: &mut UciStore<'_>, iface: &str) {
    if iface.is_empty() || !uci.pkg_file_exists("firewall") {
        return;
    }
    let fw = uci.load_package("firewall");
    let zsec = fw
        .sections_with_ids()
        .into_iter()
        .find(|(_, sec)| sec.stype == "zone" && sec.get_value("name").as_deref() == Some("wan"))
        .map(|(id, _)| id);
    let zsec = match zsec {
        Some(s) => s,
        None => return,
    };

    let cur_nets = fw
        .get_section(&zsec)
        .map(|s| s.get_list_or_words("network"))
        .unwrap_or_default();
    if word_in_list(&cur_nets, iface) {
        return;
    }

    uci.delete_opt("firewall", &zsec, "network");
    for tok in &cur_nets {
        if !tok.is_empty() {
            uci.add_list("firewall", &zsec, "network", tok);
        }
    }
    uci.add_list("firewall", &zsec, "network", iface);
    uci.commit("firewall");

    let fw_init = ctx.resolve(FW_INIT);
    if SysCtx::is_executable_path(&fw_init) {
        let _ = ctx.run_quiet(&fw_init, &["reload"], &[]);
    }
}

pub(super) fn remove_managed_bridge_uci(uci: &mut UciStore<'_>, vid: &str) {
    if !is_valid_vid(vid) {
        return;
    }
    uci.delete_section("network", &format!("zte_pon_l2_{vid}"));
    uci.delete_section("network", &format!("zte_pon_br_{vid}"));
    uci.delete_section("network", &format!("zte_pon_v{vid}"));
}

fn remove_port_from_bridge_vlans(uci: &mut UciStore<'_>, br_name: &str, port: &str) {
    if br_name.is_empty() || port.is_empty() {
        return;
    }
    let net = uci.load_package("network");
    let bv_secs = list_bridge_vlan_sections(&net, br_name);
    for bv in bv_secs {
        let cur_raw = get_section_ports_raw(&net, &bv);
        let mut keep_raw = Vec::new();
        let mut changed = false;
        for tok in &cur_raw {
            if tok.split(':').next() == Some(port) {
                changed = true;
            } else {
                add_unique(&mut keep_raw, tok);
            }
        }
        if changed {
            uci.delete_opt("network", &bv, "ports");
            for tok in &keep_raw {
                uci.add_list("network", &bv, "ports", tok);
            }
        }
    }
}

fn restore_port_to_bridge_vlans(
    uci: &mut UciStore<'_>,
    br_name: &str,
    port: &str,
    saved_bvlan: &[String],
) -> bool {
    if br_name.is_empty() || port.is_empty() {
        return false;
    }
    let net = uci.load_package("network");
    let bv_secs = list_bridge_vlan_sections(&net, br_name);
    if bv_secs.is_empty() {
        return false;
    }

    let mut restored = false;
    for entry in saved_bvlan {
        let (bv_sec, bv_spec) = match entry.split_once('|') {
            Some(pair) => pair,
            None => continue,
        };
        if bv_spec.split(':').next() != Some(port) {
            continue;
        }
        if !word_in_list(&bv_secs, bv_sec) {
            continue;
        }
        let cur_net = uci.load_package("network");
        let cur_raw = get_section_ports_raw(&cur_net, bv_sec);
        let exists = cur_raw.iter().any(|t| t.split(':').next() == Some(port));
        if !exists {
            uci.add_list("network", bv_sec, "ports", bv_spec);
        }
        restored = true;
    }

    if !restored {
        let cur_net = uci.load_package("network");
        let lan_vid = get_br_lan_vlan_id(&cur_net);
        let mut fallback_bv: Option<String> = None;
        for bv_sec in &bv_secs {
            if fallback_bv.is_none() {
                fallback_bv = Some(bv_sec.clone());
            }
            if let Some(ref lv) = lan_vid {
                if cur_net.get_opt(bv_sec, "vlan").as_deref() == Some(lv.as_str()) {
                    fallback_bv = Some(bv_sec.clone());
                    break;
                }
            }
        }
        if let Some(fb) = fallback_bv {
            let cur_raw = get_section_ports_raw(&cur_net, &fb);
            let exists = cur_raw.iter().any(|t| t.split(':').next() == Some(port));
            if !exists {
                uci.add_list("network", &fb, "ports", &format!("{port}:u*"));
            }
            restored = true;
        }
    }

    restored
}

/// Reconcile pulled LAN ports across managed bridges, `br-lan`, and `bridge-vlan` sections,
/// and prune orphaned `zte_pon_lt_*`, `zte_pon_m*`, `zte_pon_v*`, `zte_pon_l2_*` sections.
/// Returns the naturally sorted list of ports restored to `br-lan`.
pub fn reconcile_l2br_pulled_ports(ctx: &SysCtx, uci: &mut UciStore<'_>) -> Vec<String> {
    let mut restored_ports = Vec::new();
    let net_snap = uci.load_package("network");
    let managed_secs = list_managed_bridge_sections(&net_snap);

    let mut still_untagged = Vec::new();
    let mut active_subdevs = Vec::new();
    let mut active_vids = Vec::new();

    for sec in &managed_secs {
        let m_vid = &sec["zte_pon_br_".len()..];
        add_unique(&mut active_vids, m_vid);
        for tok in get_section_ports(&net_snap, sec) {
            if tok.contains('.') {
                add_unique(&mut active_subdevs, &tok);
            } else if is_physical_lan_candidate(ctx, &tok) {
                add_unique(&mut still_untagged, &tok);
            }
        }
    }

    // Clean orphaned zte_pon_lt_* and zte_pon_m* explicit 8021q devices
    let mut orphan_lt_m = Vec::new();
    for (sec_id, sec) in net_snap.sections_with_ids() {
        let is_m = sec_id
            .strip_prefix("zte_pon_m")
            .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()));
        if sec.stype == "device" && (sec_id.starts_with("zte_pon_lt_") || is_m) {
            let oname = sec.get_value("name").unwrap_or_default();
            if oname.is_empty() || !word_in_list(&active_subdevs, &oname) {
                orphan_lt_m.push(sec_id);
            }
        }
    }
    for osec in orphan_lt_m {
        uci.delete_section("network", &osec);
    }

    // Clean orphaned zte_pon_v* and zte_pon_l2_* sections
    let net_snap2 = uci.load_package("network");
    let mut orphan_vl2 = Vec::new();
    for (sec_id, _) in net_snap2.sections_with_ids() {
        let ovid = sec_id
            .strip_prefix("zte_pon_l2_")
            .or_else(|| sec_id.strip_prefix("zte_pon_v"));
        if let Some(v) = ovid {
            if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) && !word_in_list(&active_vids, v) {
                orphan_vl2.push(sec_id);
            }
        }
    }
    for osec in orphan_vl2 {
        uci.delete_section("network", &osec);
    }

    let pon_pkg = uci.load_package("pon");
    let tracked_ports = pon_pkg
        .get_section("main")
        .map(|s| s.get_list_or_words("_l2br_pulled_ports"))
        .unwrap_or_default();
    let tracked_specs = pon_pkg
        .get_section("main")
        .map(|s| s.get_list_or_words("_l2br_pulled_specs"))
        .unwrap_or_default();
    let mut tracked_bvlan = pon_pkg
        .get_section("main")
        .map(|s| s.get_list_or_words("_l2br_pulled_bvlan"))
        .unwrap_or_default();

    let mut all_tracked = Vec::new();
    for tok in tracked_ports.iter().chain(still_untagged.iter()) {
        let base = tok.split(':').next().unwrap_or("");
        if is_physical_lan_candidate(ctx, base) {
            add_unique(&mut all_tracked, base);
        }
    }

    let net_cur = uci.load_package("network");
    let iptv_cur = uci.load_package("zte_iptv");
    let elsewhere_ports = collect_external_occupied_ports(ctx, &net_cur, &iptv_cur);
    let br_lan_name = get_br_lan_name(&net_cur);
    let br_lan_sec = find_br_lan_section(&net_cur);
    let br_bv_secs = list_bridge_vlan_sections(&net_cur, &br_lan_name);
    let can_restore_dev = br_lan_sec.is_some();
    let has_bv = !br_bv_secs.is_empty();

    let cur_br_raw = br_lan_sec
        .as_deref()
        .map(|s| get_section_ports_raw(&net_cur, s))
        .unwrap_or_default();
    let cur_br_ports = br_lan_sec
        .as_deref()
        .map(|s| get_section_ports(&net_cur, s))
        .unwrap_or_default();
    let cur_eff_ports = get_bridge_effective_ports(&net_cur, br_lan_sec.as_deref(), &br_lan_name);
    let merged_specs = merge_port_specs(&cur_br_raw, &tracked_specs);
    let mut target_br_ports = cur_br_ports.clone();

    // Snapshot bridge-vlan entries for ports being pulled before removing them
    if has_bv {
        for p in &all_tracked {
            if word_in_list(&still_untagged, p) {
                for bv in &br_bv_secs {
                    for tok in get_section_ports_raw(&net_cur, bv) {
                        if tok.split(':').next() == Some(p.as_str()) {
                            add_unique(&mut tracked_bvlan, &format!("{bv}|{tok}"));
                        }
                    }
                }
            }
        }
    }

    let mut new_pulled_ports = Vec::new();
    for p in &all_tracked {
        if word_in_list(&still_untagged, p) {
            add_unique(&mut new_pulled_ports, p);
            remove_word(&mut target_br_ports, p);
            if has_bv {
                remove_port_from_bridge_vlans(uci, &br_lan_name, p);
            }
        } else if !word_in_list(&elsewhere_ports, p) {
            if !can_restore_dev && !has_bv {
                // Do not drop tracking or falsely claim restoration when br-lan cannot be located
                add_unique(&mut new_pulled_ports, p);
                continue;
            }
            let mut did_restore = false;
            if has_bv && restore_port_to_bridge_vlans(uci, &br_lan_name, p, &tracked_bvlan) {
                did_restore = true;
            }
            if can_restore_dev {
                let spec_in_merged = merged_specs
                    .iter()
                    .any(|spec| spec.split(':').next() == Some(p.as_str()));
                if !has_bv || !cur_br_ports.is_empty() || spec_in_merged {
                    add_unique(&mut target_br_ports, p);
                    did_restore = true;
                }
            }
            if did_restore && !word_in_list(&cur_eff_ports, p) {
                add_unique(&mut restored_ports, p);
            }
        }
    }

    let restored_ports = natural_sort_words(&restored_ports);
    let new_pulled_ports = natural_sort_words(&new_pulled_ports);

    if let Some(ref br_sec) = br_lan_sec {
        if !target_br_ports.is_empty() || has_bv {
            let sorted_cur = natural_sort_words(&cur_br_ports);
            let sorted_target = natural_sort_words(&target_br_ports);
            if sorted_cur != sorted_target {
                set_bridge_ports(uci, br_sec, &sorted_target, &merged_specs);
            }
        }
    }

    let mut new_bvlan_entries = Vec::new();
    for entry in &tracked_bvlan {
        if let Some((bv_sec, bv_spec)) = entry.split_once('|') {
            let base = bv_spec.split(':').next().unwrap_or("");
            if word_in_list(&new_pulled_ports, base) {
                add_unique(&mut new_bvlan_entries, &format!("{bv_sec}|{bv_spec}"));
            }
        }
    }

    uci.ensure_pkg_file("pon");
    if uci.get("pon.main").is_none() {
        uci.set_section("pon", "main", "pon");
    }
    uci.delete_opt("pon", "main", "_l2br_pulled_ports");
    uci.delete_opt("pon", "main", "_l2br_pulled_specs");
    uci.delete_opt("pon", "main", "_l2br_pulled_bvlan");
    for p in &new_pulled_ports {
        uci.add_list("pon", "main", "_l2br_pulled_ports", p);
        if let Some(matched_spec) = merged_specs
            .iter()
            .find(|s| s.split(':').next() == Some(p.as_str()))
        {
            uci.add_list("pon", "main", "_l2br_pulled_specs", matched_spec);
        }
    }
    for entry in &new_bvlan_entries {
        uci.add_list("pon", "main", "_l2br_pulled_bvlan", entry);
    }

    restored_ports
}
