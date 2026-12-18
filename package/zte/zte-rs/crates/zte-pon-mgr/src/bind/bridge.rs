// SPDX-License-Identifier: GPL-2.0-only
//! Transactional OLT Quick-Bind commands for pure-L2 PON bridges (`bind-bridge`, `unbind-bridge`).

use super::reconcile::{
    dsa_vids_display, load_bind_req, reconcile_l2br_pulled_ports, reload_network,
    remove_managed_bridge_uci,
};
use crate::domain::{
    add_unique, is_valid_vid, natural_sort_words, remove_word, sanitize_uci_id, uci_is_enabled,
    word_in_list, MAX_L2_PON_BRIDGES,
};
use crate::hardware::get_pon_dev;
use crate::sys::{BindReqCleanup, MgrLock, SysCtx};
use crate::topology::{
    collect_external_occupied_ports, collect_iptv_active_pon_devs, count_unmanaged_pon_bridges,
    find_br_lan_section, find_l3_iface_using_dev, find_uci_bridge_section_by_name,
    find_unmanaged_bridge_using_dev, get_br_lan_name, get_bridge_effective_ports,
    is_dsa_reserved_vid, is_physical_lan_candidate, list_managed_bridge_sections, write_str_array,
};
use crate::uci_store::UciStore;
use std::process::{Command, Stdio};
use zte_sys::json::JsonWriter;

pub fn cmd_bind_bridge(
    ctx: &SysCtx,
    uci: &mut UciStore<'_>,
    args: &[String],
) -> Result<String, String> {
    let _lock = MgrLock::acquire(ctx)?;
    let mut cleanup = BindReqCleanup::new(ctx, args.is_empty());
    let req = load_bind_req(ctx, args, &mut cleanup)?;

    let pon_dev = get_pon_dev(ctx, uci);
    let pon_dot = format!("{pon_dev}.");

    let mode = match req.mode.as_str() {
        "" | "untagged" => "untagged",
        "tagged" | "trunk" => "tagged",
        other => {
            return Err(format!(
                "不支持的桥接封装模式: {other}（仅支持 untagged 或 tagged）"
            ))
        }
    };

    let req_vid = if !req.vid.is_empty() {
        req.vid.clone()
    } else if let Some(v) = req.dev.strip_prefix(&pon_dot) {
        v.to_string()
    } else {
        String::new()
    };

    if !is_valid_vid(&req_vid) {
        return Err("纯二层光桥接需要有效的数值型 VLAN ID (1~4094)".to_string());
    }
    if is_dsa_reserved_vid(ctx, &req_vid) {
        return Err(format!(
            "VLAN {req_vid} 与内置交换机硬件保留通道 ({}) 冲突，禁止桥接",
            dsa_vids_display(ctx)
        ));
    }

    let net = uci.load_package("network");
    let pon_pkg = uci.load_package("pon");
    let iptv_pkg = uci.load_package("zte_iptv");

    let existing_secs = list_managed_bridge_sections(&net);
    let extra_tokens: Vec<&str> = req
        .extra_vids
        .split(|c: char| c == ',' || c.is_ascii_whitespace())
        .filter(|s| !s.is_empty())
        .collect();
    let extra_l_tokens: Vec<&str> = req
        .extra_lan_vids
        .split(|c: char| c == ',' || c.is_ascii_whitespace())
        .filter(|s| !s.is_empty())
        .collect();

    let mut bridge_pairs: Vec<(String, String)> = Vec::new();
    let mut batch_pon_vids: Vec<String> = Vec::new();
    let mut batch_lan_vids: Vec<String> = Vec::new();

    if mode == "untagged" {
        if !extra_tokens.is_empty() {
            return Err(
                "Untagged 直出模式下单个物理口仅支持透传 1 个 VLAN，多 VLAN 共线请切换为 Tagged (Trunk) 单线复用模式"
                    .to_string(),
            );
        }
        bridge_pairs.push((req_vid.clone(), "0".to_string()));
        batch_pon_vids.push(req_vid.clone());
    } else {
        let lan_vid = if req.lan_vid.is_empty() {
            req_vid.clone()
        } else {
            req.lan_vid.clone()
        };
        if !is_valid_vid(&lan_vid) {
            return Err("LAN 侧 Trunk VLAN ID 必须是 1~4094 的有效数字".to_string());
        }
        if is_dsa_reserved_vid(ctx, &lan_vid) {
            return Err(format!(
                "LAN Trunk VLAN {lan_vid} 与内置交换机硬件保留通道 ({}) 冲突",
                dsa_vids_display(ctx)
            ));
        }
        bridge_pairs.push((req_vid.clone(), lan_vid.clone()));
        batch_pon_vids.push(req_vid.clone());
        batch_lan_vids.push(lan_vid);

        for (idx0, &etok) in extra_tokens.iter().enumerate() {
            let eidx = idx0 + 1;
            let (evid, elvid) = if let Some((v, lv)) = etok.split_once(':') {
                (v.to_string(), lv.to_string())
            } else {
                let evid = etok.to_string();
                let mut found_lv = String::new();
                let evid_colon = format!("{evid}:");
                for (p0, &ltok) in extra_l_tokens.iter().enumerate() {
                    let pos_idx = p0 + 1;
                    if let Some(lv) = ltok.strip_prefix(&evid_colon) {
                        found_lv = lv.to_string();
                        break;
                    } else if !ltok.contains(':') && pos_idx == eidx && found_lv.is_empty() {
                        found_lv = ltok.to_string();
                    }
                }
                if found_lv.is_empty() {
                    found_lv = evid.clone();
                }
                (evid, found_lv)
            };

            if evid == req_vid || word_in_list(&batch_pon_vids, &evid) {
                continue;
            }
            if !is_valid_vid(&evid) {
                return Err(format!("附加桥接 VLAN ID 无效: {evid}（需在 1~4094 之间）"));
            }
            if is_dsa_reserved_vid(ctx, &evid) {
                return Err(format!(
                    "附加 VLAN {evid} 与内置交换机硬件保留通道 ({}) 冲突",
                    dsa_vids_display(ctx)
                ));
            }
            if word_in_list(&existing_secs, &format!("zte_pon_br_{evid}")) {
                return Err(format!(
                    "附加 VLAN {evid} 已存在独立光桥接 (br-pon-{evid})，请直接编辑该网桥或先将其解绑"
                ));
            }
            if !is_valid_vid(&elvid) {
                return Err(format!(
                    "附加 LAN Trunk VLAN ID 无效: {elvid}（需在 1~4094 之间）"
                ));
            }
            if is_dsa_reserved_vid(ctx, &elvid) {
                return Err(format!(
                    "附加 LAN Trunk VLAN {elvid} 与内置交换机硬件保留通道 ({}) 冲突",
                    dsa_vids_display(ctx)
                ));
            }
            if word_in_list(&batch_lan_vids, &elvid) {
                return Err(format!(
                    "单线复用存在重复的 LAN 侧 VLAN ID ({elvid})，请为不同业务流指定不同的 LAN VLAN"
                ));
            }
            batch_pon_vids.push(evid.clone());
            batch_lan_vids.push(elvid.clone());
            bridge_pairs.push((evid, elvid));
        }
    }

    for b_vid in &batch_pon_vids {
        let sub = format!("{pon_dev}.{b_vid}");
        for sec in &existing_secs {
            let other_vid = &sec["zte_pon_br_".len()..];
            if other_vid == req_vid {
                continue;
            }
            let other_name = net
                .get_opt(sec, "name")
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("br-pon-{other_vid}"));
            if word_in_list(&get_bridge_effective_ports(&net, Some(sec), &other_name), &sub) {
                return Err(format!(
                    "光口子接口 {sub} 已并入网桥 {other_name}，同一子接口不可跨多网桥同时挂载"
                ));
            }
        }
    }

    let mut mcast_vid = String::new();
    let mut mcast_num: u64 = 0;
    if !req.mcast_vid.is_empty() && req.mcast_vid != "0" {
        if !is_valid_vid(&req.mcast_vid) {
            return Err("关联组播 VLAN ID 必须是 1~4094 的有效数字".to_string());
        }
        if is_dsa_reserved_vid(ctx, &req.mcast_vid) {
            return Err(format!(
                "关联组播 VLAN {} 与内置交换机硬件保留通道 ({}) 冲突",
                req.mcast_vid,
                dsa_vids_display(ctx)
            ));
        }
        if word_in_list(&batch_pon_vids, &req.mcast_vid) {
            return Err(format!(
                "关联组播 VLAN {} 不能与单播桥接 VLAN 相同",
                req.mcast_vid
            ));
        }
        let msub = format!("{pon_dev}.{}", req.mcast_vid);
        for sec in &existing_secs {
            let other_vid = &sec["zte_pon_br_".len()..];
            if other_vid == req_vid {
                continue;
            }
            let other_name = net
                .get_opt(sec, "name")
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("br-pon-{other_vid}"));
            if word_in_list(&get_bridge_effective_ports(&net, Some(sec), &other_name), &msub) {
                return Err(format!(
                    "组播子接口 {msub} 已并入网桥 {other_name}，同一组播流不可跨多网桥同时挂载"
                ));
            }
        }
        mcast_num = req.mcast_vid.parse().unwrap_or(0);
        mcast_vid = req.mcast_vid.clone();
    }

    let mut union_vids = batch_pon_vids.clone();
    for sec in &existing_secs {
        add_unique(&mut union_vids, &sec["zte_pon_br_".len()..]);
    }
    let unmanaged_br_cnt = count_unmanaged_pon_bridges(&net, &iptv_pkg, &pon_dev);
    let total_br_cnt = union_vids.len() + unmanaged_br_cnt;
    if total_br_cnt > MAX_L2_PON_BRIDGES {
        return Err(format!(
            "纯二层光猫透明桥最多同时支持 {MAX_L2_PON_BRIDGES} 个硬件加速实例（本次操作后将达 {total_br_cnt} 个），请先解绑不再使用的网桥"
        ));
    }

    let br_lan_name = get_br_lan_name(&net);
    let br_lan_sec = match find_br_lan_section(&net) {
        Some(s) => s,
        None => {
            return Err("未找到主路由 br-lan 网桥配置段，拒绝修改以防管理口失联".to_string());
        }
    };
    let cur_br_ports = get_bridge_effective_ports(&net, Some(&br_lan_sec), &br_lan_name);
    let saved_pulled = pon_pkg
        .get_section("main")
        .map(|s| s.get_list_or_words("_l2br_pulled_ports"))
        .unwrap_or_default();
    let elsewhere_ports = collect_external_occupied_ports(ctx, &net, &iptv_pkg);
    let br_iptv_eff_ports = find_uci_bridge_section_by_name(&net, "br-iptv")
        .map(|s| get_bridge_effective_ports(&net, Some(&s), "br-iptv"))
        .unwrap_or_default();

    let mut sel_ports = Vec::new();
    for raw_p in req
        .ports
        .split(|c: char| c == ',' || c.is_ascii_whitespace())
    {
        let p = raw_p.split(':').next().unwrap_or("");
        if p.is_empty() {
            continue;
        }
        if !is_physical_lan_candidate(ctx, p) {
            return Err(format!("无效的物理 LAN 端口名: {p}"));
        }
        if p == pon_dev {
            return Err(format!("不能选择光口父接口 {pon_dev} 作为下行 LAN 口"));
        }
        if !ctx.is_dir(&format!("/sys/class/net/{p}"))
            && !word_in_list(&cur_br_ports, p)
            && !word_in_list(&saved_pulled, p)
        {
            return Err(format!("物理端口 {p} 不存在"));
        }
        if word_in_list(&elsewhere_ports, p) {
            return Err(format!(
                "端口 {p} 当前已被 IPTV 专网、其他网桥或上游三层 WAN 占用"
            ));
        }

        if mode == "untagged" {
            if let Some(other_l3) = find_l3_iface_using_dev(
                &net,
                p,
                &["wan", "wan6", "zte_iptv_wan", "zte_iptv_mcast"],
            ) {
                return Err(format!("端口 {p} 当前已被三层接口 ({other_l3}) 占用"));
            }
        } else {
            for b_lvid in &batch_lan_vids {
                let sub = format!("{p}.{b_lvid}");
                if let Some(other_br) = find_unmanaged_bridge_using_dev(&net, &sub, &br_lan_name) {
                    return Err(format!(
                        "子接口 {sub} 当前已被自定义网桥 ({other_br}) 占用，请先解除后再创建单线复用 Trunk"
                    ));
                }
                if word_in_list(&cur_br_ports, &sub) {
                    return Err(format!(
                        "子接口 {sub} 当前已在 {br_lan_name} 网桥中，请先移除后再创建单线复用 Trunk"
                    ));
                }
                if word_in_list(&br_iptv_eff_ports, &sub) {
                    return Err(format!("子接口 {sub} 当前已被 IPTV 专网网桥 (br-iptv) 占用"));
                }
                if let Some(other_l3) =
                    find_l3_iface_using_dev(&net, &sub, &["zte_iptv_wan", "zte_iptv_mcast"])
                {
                    return Err(format!(
                        "子接口 {sub} 当前已被三层接口 ({other_l3}) 占用，请先调整该接口配置"
                    ));
                }
            }
        }

        let p_dot = format!("{p}.");
        for sec in &existing_secs {
            let other_vid = &sec["zte_pon_br_".len()..];
            if word_in_list(&batch_pon_vids, other_vid) {
                continue;
            }
            let other_name = net
                .get_opt(sec, "name")
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("br-pon-{other_vid}"));
            let other_ports = get_bridge_effective_ports(&net, Some(sec), &other_name);
            if mode == "untagged" {
                if word_in_list(&other_ports, p) {
                    return Err(format!("端口 {p} 已被光桥接 {other_name} 直出占用"));
                }
                for tok in &other_ports {
                    if tok.starts_with(&p_dot) {
                        return Err(format!(
                            "端口 {p} 已挂载单线复用子接口 {tok} ({other_name})，请先解绑后再设为 Untagged 直出"
                        ));
                    }
                }
            } else {
                if word_in_list(&other_ports, p) {
                    return Err(format!(
                        "端口 {p} 当前已被 {other_name} 作为 Untagged 直出口抽离，无法同时挂载单线复用 Trunk"
                    ));
                }
                for b_lvid in &batch_lan_vids {
                    let sub = format!("{p}.{b_lvid}");
                    if word_in_list(&other_ports, &sub) {
                        return Err(format!(
                            "子接口 {sub} 已被另一网桥 {other_name} 占用，同一端口相同 LAN VLAN 禁止跨桥冲突"
                        ));
                    }
                }
            }
        }
        add_unique(&mut sel_ports, p);
    }

    if sel_ports.is_empty() {
        return Err("请至少选择 1 个物理 LAN 端口".to_string());
    }
    let sel_ports = natural_sort_words(&sel_ports);

    // L2 vs L3 / IPTV / unmanaged bridge mutual exclusion checks
    let mut check_pon_vids = batch_pon_vids.clone();
    if !mcast_vid.is_empty() {
        check_pon_vids.push(mcast_vid.clone());
    }

    let mut wan_conflict = false;
    let mut wan6_conflict = false;
    let mut wan_conflict_dev = String::new();

    if let Some(wan_sec) = net.get_section("wan") {
        if wan_sec.stype == "interface" {
            let wan_auto = uci_is_enabled(wan_sec.get_value("auto").as_deref(), true);
            let wan_dis = uci_is_enabled(wan_sec.get_value("disabled").as_deref(), false);
            let wan_dev_cfg = wan_sec
                .get_value("device")
                .filter(|s| !s.is_empty())
                .or_else(|| wan_sec.get_value("ifname").filter(|s| !s.is_empty()))
                .unwrap_or_default();
            if wan_auto && !wan_dis && !wan_dev_cfg.is_empty() {
                for b_vid in &check_pon_vids {
                    if wan_dev_cfg == format!("{pon_dev}.{b_vid}") {
                        wan_conflict = true;
                        wan_conflict_dev = wan_dev_cfg.clone();
                        break;
                    }
                }
            }
        }
    }

    if let Some(wan6_sec) = net.get_section("wan6") {
        if wan6_sec.stype == "interface" {
            let wan6_auto = uci_is_enabled(wan6_sec.get_value("auto").as_deref(), true);
            let wan6_dis = uci_is_enabled(wan6_sec.get_value("disabled").as_deref(), false);
            let wan6_dev_cfg = wan6_sec
                .get_value("device")
                .filter(|s| !s.is_empty())
                .or_else(|| wan6_sec.get_value("ifname").filter(|s| !s.is_empty()))
                .unwrap_or_default();
            if wan6_auto && !wan6_dis && !wan6_dev_cfg.is_empty() {
                if wan6_dev_cfg == "@wan" && wan_conflict {
                    wan6_conflict = true;
                } else {
                    for b_vid in &check_pon_vids {
                        if wan6_dev_cfg == format!("{pon_dev}.{b_vid}") {
                            wan6_conflict = true;
                            if wan_conflict_dev.is_empty() {
                                wan_conflict_dev = wan6_dev_cfg.clone();
                            }
                            break;
                        }
                    }
                }
            }
        }
    }

    if (wan_conflict || wan6_conflict) && !uci_is_enabled(Some(req.detach_wan.as_str()), false) {
        let label = match (wan_conflict, wan6_conflict) {
            (true, true) => "network.wan / wan6",
            (true, false) => "network.wan",
            _ => "network.wan6",
        };
        return Err(format!(
            "光口子接口 {wan_conflict_dev} 当前正被本机 {label} 拨号占用，禁止二三层混绑；请勾选停用本机 WAN 后再创建桥接"
        ));
    }

    let iptv_active_pon = collect_iptv_active_pon_devs(&net, &iptv_pkg, &pon_dev);
    for b_vid in &check_pon_vids {
        let sub = format!("{pon_dev}.{b_vid}");
        if let Some(other_l3) = find_l3_iface_using_dev(
            &net,
            &sub,
            &["wan", "wan6", "zte_iptv_wan", "zte_iptv_mcast"],
        ) {
            return Err(format!(
                "光口子接口 {sub} 当前已被三层接口 ({other_l3}) 占用，请先调整该接口配置后再创建桥接"
            ));
        }
        if word_in_list(&iptv_active_pon, &sub) {
            return Err(format!(
                "子接口 {sub} 当前已被 IPTV 专网 (br-iptv / zte_iptv) 占用，请先在 IPTV 专网页面停用或更换 VLAN"
            ));
        }
        if let Some(other_br) = find_unmanaged_bridge_using_dev(&net, &sub, &br_lan_name) {
            return Err(format!(
                "光口子接口 {sub} 当前已被自定义网桥 ({other_br}) 占用，请先在网络接口中解除后再创建桥接"
            ));
        }
        if word_in_list(&cur_br_ports, &sub) {
            return Err(format!(
                "光口子接口 {sub} 当前已在 {br_lan_name} 网桥中，请先移除后再创建独立透明桥"
            ));
        }
    }

    // Mode A untagged anti-lockout guard: enforce >= 1 physical management port left in br-lan
    if mode == "untagged" {
        let mut other_untagged_ports = Vec::new();
        for sec in &existing_secs {
            let other_vid = &sec["zte_pon_br_".len()..];
            if other_vid == req_vid {
                continue;
            }
            let other_name = net
                .get_opt(sec, "name")
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("br-pon-{other_vid}"));
            for tok in get_bridge_effective_ports(&net, Some(sec), &other_name) {
                if is_physical_lan_candidate(ctx, &tok) {
                    add_unique(&mut other_untagged_ports, &tok);
                }
            }
        }

        let mut avail_lan_pool = cur_br_ports.clone();
        let req_br_ports = get_bridge_effective_ports(
            &net,
            Some(&format!("zte_pon_br_{req_vid}")),
            &format!("br-pon-{req_vid}"),
        );
        for tok in saved_pulled.iter().chain(req_br_ports.iter()) {
            let base = tok.split(':').next().unwrap_or("");
            if is_physical_lan_candidate(ctx, base)
                && !word_in_list(&other_untagged_ports, base)
                && !word_in_list(&elsewhere_ports, base)
            {
                add_unique(&mut avail_lan_pool, base);
            }
        }

        let mut remain_br_ports = avail_lan_pool;
        for p in &sel_ports {
            remove_word(&mut remain_br_ports, p);
        }

        let rem_phys_cnt = remain_br_ports
            .iter()
            .filter(|tok| is_physical_lan_candidate(ctx, tok))
            .count();
        if rem_phys_cnt < 1 {
            return Err(format!(
                "防锁死保护已拦截：抽离所选网口 ({}) 后 br-lan 将无可用物理管理口，请至少为 br-lan 保留 1 个物理 LAN 口",
                sel_ports.join(" ")
            ));
        }
    }

    uci.begin_tx();
    let mut wan_detached = false;
    if wan_conflict {
        uci.set_opt("network", "wan", "auto", "0");
        wan_detached = true;
    }
    if wan6_conflict {
        uci.set_opt("network", "wan6", "auto", "0");
        wan_detached = true;
    }

    let mut created_bridges = Vec::new();
    for (b_vid, b_lvid) in &bridge_pairs {
        let br_name = format!("br-pon-{b_vid}");
        add_unique(&mut created_bridges, &br_name);

        let v_sec = format!("zte_pon_v{b_vid}");
        let br_sec = format!("zte_pon_br_{b_vid}");
        let l2_sec = format!("zte_pon_l2_{b_vid}");
        let pon_sub = format!("{pon_dev}.{b_vid}");

        uci.delete_section("network", &v_sec);
        uci.set_section("network", &v_sec, "device");
        uci.set_opt("network", &v_sec, "type", "8021q");
        uci.set_opt("network", &v_sec, "ifname", &pon_dev);
        uci.set_opt("network", &v_sec, "vid", b_vid);
        uci.set_opt("network", &v_sec, "name", &pon_sub);
        uci.set_opt("network", &v_sec, "ipv6", "0");

        uci.delete_section("network", &br_sec);
        uci.set_section("network", &br_sec, "device");
        uci.set_opt("network", &br_sec, "name", &br_name);
        uci.set_opt("network", &br_sec, "type", "bridge");
        uci.set_opt("network", &br_sec, "igmp_snooping", "0");
        uci.set_opt("network", &br_sec, "multicast_querier", "0");
        uci.set_opt("network", &br_sec, "bridge_empty", "1");
        uci.set_opt("network", &br_sec, "ipv6", "0");
        uci.add_list("network", &br_sec, "ports", &pon_sub);

        if b_vid == &req_vid && !mcast_vid.is_empty() {
            let m_sec = format!("zte_pon_m{mcast_vid}");
            let m_sub = format!("{pon_dev}.{mcast_vid}");
            uci.set_opt("network", &v_sec, "isolate", "1");
            uci.delete_section("network", &m_sec);
            uci.set_section("network", &m_sec, "device");
            uci.set_opt("network", &m_sec, "type", "8021q");
            uci.set_opt("network", &m_sec, "ifname", &pon_dev);
            uci.set_opt("network", &m_sec, "vid", &mcast_vid);
            uci.set_opt("network", &m_sec, "name", &m_sub);
            uci.set_opt("network", &m_sec, "ipv6", "0");
            uci.set_opt("network", &m_sec, "isolate", "1");
            uci.set_opt("network", &m_sec, "learning", "0");
            uci.set_opt("network", &m_sec, "unicast_flood", "0");
            uci.add_list("network", &br_sec, "ports", &m_sub);
        }

        if mode == "untagged" {
            for p in &sel_ports {
                uci.add_list("network", &br_sec, "ports", p);
            }
        } else {
            for p in &sel_ports {
                let psafe = sanitize_uci_id(p);
                let lt_sec = format!("zte_pon_lt_{psafe}_{b_lvid}");
                let p_sub = format!("{p}.{b_lvid}");
                uci.delete_section("network", &lt_sec);
                uci.set_section("network", &lt_sec, "device");
                uci.set_opt("network", &lt_sec, "type", "8021q");
                uci.set_opt("network", &lt_sec, "ifname", p);
                uci.set_opt("network", &lt_sec, "vid", b_lvid);
                uci.set_opt("network", &lt_sec, "name", &p_sub);
                uci.set_opt("network", &lt_sec, "ipv6", "0");
                uci.add_list("network", &br_sec, "ports", &p_sub);
            }
        }

        uci.delete_section("network", &l2_sec);
        uci.set_section("network", &l2_sec, "interface");
        uci.set_opt("network", &l2_sec, "proto", "none");
        uci.set_opt("network", &l2_sec, "device", &br_name);
        uci.set_opt("network", &l2_sec, "auto", "1");
    }

    let restored_ports = reconcile_l2br_pulled_ports(ctx, uci);
    uci.commit("pon");
    if !uci.commit("network") {
        return Err("提交 network UCI 配置失败".to_string());
    }
    uci.end_tx();

    reload_network(ctx);

    for br_name in &created_bridges {
        let br_dir = format!("/sys/class/net/{br_name}/bridge");
        if ctx.is_dir(&br_dir) {
            let _ = ctx.write_text(&format!("{br_dir}/multicast_snooping"), "0\n");
            let _ = ctx.write_text(&format!("{br_dir}/multicast_querier"), "0\n");
        }
    }

    if !mcast_vid.is_empty() {
        let m_sub = format!("{pon_dev}.{mcast_vid}");
        let brif_dir = format!("/sys/class/net/br-pon-{req_vid}/brif/{m_sub}");
        if ctx.is_dir(&brif_dir) {
            let _ = ctx.write_text(&format!("{brif_dir}/learning"), "0\n");
            let _ = ctx.write_text(&format!("{brif_dir}/unicast_flood"), "0\n");
            let _ = ctx.run_bridge_quiet(&["link", "set", "dev", &m_sub, "learning", "off", "flood", "off"]);
        } else if ctx.sysroot.is_none() {
            // Async netifd bringup watcher (detached, safe positional args, zero lock held)
            let _ = Command::new("/bin/sh")
                .args([
                    "-c",
                    "t=10; while [ $t -gt 0 ] && [ ! -d \"$1\" ]; do t=$((t-1)); sleep 1; done; \
                     if [ -d \"$1\" ]; then \
                       [ -w \"$1/learning\" ] && echo 0 > \"$1/learning\" 2>/dev/null || true; \
                       [ -w \"$1/unicast_flood\" ] && echo 0 > \"$1/unicast_flood\" 2>/dev/null || true; \
                       command -v bridge >/dev/null 2>&1 && bridge link set dev \"$2\" learning off flood off 2>/dev/null || true; \
                     fi",
                    "sh",
                    &brif_dir,
                    &m_sub,
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
        }
    }

    ctx.logger(
        None,
        &format!(
            "已创建光口桥接（{}），模式：{mode}，端口：{}，组播：{}",
            created_bridges.join(" "),
            sel_ports.join(" "),
            if mcast_vid.is_empty() { "无" } else { &mcast_vid }
        ),
    );

    let mut w = JsonWriter::with_capacity(256);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("mode", mode);
    write_str_array(&mut w, "bridges", &created_bridges);
    write_str_array(&mut w, "ports", &sel_ports);
    w.kv_u64("mcast_vid", mcast_num);
    w.kv_bool("wan_detached", wan_detached);
    write_str_array(&mut w, "restored_ports", &restored_ports);
    w.end_obj();
    Ok(format!("{}\n", w.into_string()))
}

pub fn cmd_unbind_bridge(
    ctx: &SysCtx,
    uci: &mut UciStore<'_>,
    args: &[String],
) -> Result<String, String> {
    let _lock = MgrLock::acquire(ctx)?;
    let mut cleanup = BindReqCleanup::new(ctx, args.is_empty());
    let req = load_bind_req(ctx, args, &mut cleanup)?;

    let target_vid = if !req.vid.is_empty() {
        if !is_valid_vid(&req.vid) {
            return Err(format!("无效的透明桥 VLAN ID: {}", req.vid));
        }
        req.vid.clone()
    } else if !req.bridge.is_empty() {
        match req.bridge.strip_prefix("br-pon-") {
            Some(v) if is_valid_vid(v) => v.to_string(),
            _ => {
                return Err(format!(
                    "仅允许解绑由 PON 页面托管的透明桥 (br-pon-<VID>): {}",
                    req.bridge
                ));
            }
        }
    } else if !req.section.is_empty() {
        match req.section.strip_prefix("zte_pon_br_") {
            Some(v) if is_valid_vid(v) => v.to_string(),
            _ => {
                return Err(format!("无效的托管透明桥配置段: {}", req.section));
            }
        }
    } else {
        return Err("未指定要解绑的透明网桥".to_string());
    };

    let br_name = format!("br-pon-{target_vid}");
    let br_sec = format!("network.zte_pon_br_{target_vid}");
    if uci.get(&br_sec).is_none() && !ctx.is_dir(&format!("/sys/class/net/{br_name}")) {
        return Err(format!("未找到透明桥 {br_name}，可能已被解绑"));
    }

    uci.begin_tx();
    remove_managed_bridge_uci(uci, &target_vid);
    let restored_ports = reconcile_l2br_pulled_ports(ctx, uci);
    uci.commit("pon");
    if !uci.commit("network") {
        return Err("提交 network UCI 配置失败".to_string());
    }
    uci.end_tx();

    reload_network(ctx);
    let _ = ctx.run_ip_quiet(&["link", "del", &br_name]);

    ctx.logger(
        None,
        &format!(
            "已解除光口桥接 {br_name}，已恢复端口：{}",
            if restored_ports.is_empty() {
                "无".to_string()
            } else {
                restored_ports.join(" ")
            }
        ),
    );

    let vid_num: u64 = target_vid.parse().unwrap_or(0);
    let mut w = JsonWriter::with_capacity(160);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("bridge", &br_name);
    w.kv_u64("vid", vid_num);
    write_str_array(&mut w, "restored_ports", &restored_ports);
    w.end_obj();
    Ok(format!("{}\n", w.into_string()))
}
