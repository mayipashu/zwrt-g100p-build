// SPDX-License-Identifier: GPL-2.0-only
//! Transactional OLT Quick-Bind commands for L3 WAN (`bind-wan`) and IPTV (`bind-iptv`).

use super::reconcile::{
    dsa_vids_display, ensure_firewall_wan_zone, load_bind_req, reconcile_l2br_pulled_ports,
    reload_network, remove_managed_bridge_uci,
};
use crate::domain::{add_unique, is_valid_vid, uci_is_enabled, word_in_list};
use crate::hardware::get_pon_dev;
use crate::sys::{BindReqCleanup, MgrLock, SysCtx, IPTV_CTL_BIN};
use crate::topology::{
    collect_iptv_active_pon_devs, detect_iptv_installed, find_l3_iface_using_dev,
    find_unmanaged_bridge_using_dev, get_bridge_effective_ports, get_section_ports,
    is_dsa_reserved_vid, list_managed_bridge_sections, write_str_array,
};
use crate::uci_store::UciStore;
use zte_sys::json::JsonWriter;

pub fn cmd_bind_wan(ctx: &SysCtx, uci: &mut UciStore<'_>, args: &[String]) -> Result<String, String> {
    let _lock = MgrLock::acquire(ctx)?;
    let mut cleanup = BindReqCleanup::new(ctx, args.is_empty());
    let req = load_bind_req(ctx, args, &mut cleanup)?;

    let pon_dev = get_pon_dev(ctx, uci);
    let pon_dot = format!("{pon_dev}.");

    let (target_dev, target_vid) = if !req.dev.is_empty() {
        if req.dev == pon_dev {
            (pon_dev.clone(), String::new())
        } else if let Some(vid) = req.dev.strip_prefix(&pon_dot) {
            if !is_valid_vid(vid) {
                return Err(format!(
                    "无效的 PON VLAN 子接口: {}（VLAN ID 需在 1~4094 之间）",
                    req.dev
                ));
            }
            (format!("{pon_dev}.{vid}"), vid.to_string())
        } else {
            return Err(format!(
                "仅允许绑定 PON 光口设备 ({pon_dev} 或 {pon_dev}.<VID>): {}",
                req.dev
            ));
        }
    } else if !req.vid.is_empty() {
        match req.vid.as_str() {
            "0" | "untagged" | "bare" => (pon_dev.clone(), String::new()),
            v => {
                if !is_valid_vid(v) {
                    return Err(format!("无效的 WAN VLAN ID: {v}（需在 1~4094 之间）"));
                }
                (format!("{pon_dev}.{v}"), v.to_string())
            }
        }
    } else {
        return Err("未指定要绑定 WAN 的 PON 接口".to_string());
    };

    if !target_vid.is_empty() && is_dsa_reserved_vid(ctx, &target_vid) {
        return Err(format!(
            "VLAN {target_vid} 属于内置交换机硬件保留通道 ({})，禁止绑定为三层 WAN",
            dsa_vids_display(ctx)
        ));
    }

    let proto = if req.proto.is_empty() {
        "pppoe"
    } else {
        req.proto.as_str()
    };
    if !matches!(proto, "pppoe" | "dhcp") {
        return Err(format!(
            "不支持的 WAN 接入协议: {proto}（仅支持 pppoe 或 dhcp）"
        ));
    }

    match req.bind_wan6.as_str() {
        "" | "1" | "true" | "yes" | "on" | "0" | "false" | "no" | "off" | "auto" => {}
        v => {
            return Err(format!(
                "不支持的 bind_wan6 参数值: {v}（仅支持 1/0/auto）"
            ))
        }
    }

    let cur_pw = uci.get("network.wan.password").unwrap_or_default();
    if proto == "pppoe" {
        if req.username.is_empty() {
            return Err("PPPoE 拨号模式下宽带账号不能为空".to_string());
        }
        let keep_pw_val = if req.keep_password.is_empty() {
            "1"
        } else {
            req.keep_password.as_str()
        };
        if req.password.is_empty() && (cur_pw.is_empty() || !uci_is_enabled(Some(keep_pw_val), true))
        {
            return Err("PPPoE 拨号模式下请输入宽带密码".to_string());
        }
    }

    let net = uci.load_package("network");
    let iptv_pkg = uci.load_package("zte_iptv");

    if let Some(other_br) = find_unmanaged_bridge_using_dev(&net, &target_dev, "") {
        return Err(format!(
            "接口 {target_dev} 当前已被自定义网桥 ({other_br}) 占用，请先在网络接口中解除后再绑定 WAN"
        ));
    }
    if let Some(other_l3) = find_l3_iface_using_dev(
        &net,
        &target_dev,
        &["wan", "wan6", "zte_iptv_wan", "zte_iptv_mcast"],
    ) {
        return Err(format!(
            "接口 {target_dev} 当前已被三层接口 ({other_l3}) 占用，请先调整该接口配置后再绑定 WAN"
        ));
    }

    let managed_secs = list_managed_bridge_sections(&net);
    let mut conflict_br_secs = Vec::new();
    let mut conflict_br_names = Vec::new();
    for sec in &managed_secs {
        let m_ports = get_section_ports(&net, sec);
        let is_same_vid_sec = !target_vid.is_empty() && sec == &format!("zte_pon_br_{target_vid}");
        if is_same_vid_sec || word_in_list(&m_ports, &target_dev) {
            add_unique(&mut conflict_br_secs, sec);
            let m_name = net
                .get_opt(sec, "name")
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("br-pon-{}", &sec["zte_pon_br_".len()..]));
            add_unique(&mut conflict_br_names, &m_name);
        }
    }

    let iptv_active_pon = collect_iptv_active_pon_devs(&net, &iptv_pkg, &pon_dev);
    let has_iptv_conflict = word_in_list(&iptv_active_pon, &target_dev);

    if !conflict_br_secs.is_empty() || has_iptv_conflict {
        if !uci_is_enabled(Some(req.detach_conflict.as_str()), false) {
            let mut conflict_desc = String::new();
            if !conflict_br_names.is_empty() {
                conflict_desc = format!("纯二层桥 ({})", conflict_br_names.join(" "));
            }
            if has_iptv_conflict {
                if !conflict_desc.is_empty() {
                    conflict_desc.push_str(" 及 IPTV 专网");
                } else {
                    conflict_desc = "IPTV 专网 (br-iptv / zte_iptv)".to_string();
                }
            }
            return Err(format!(
                "接口 {target_dev} 当前已被 {conflict_desc} 占用，禁止二层桥/专网与三层 WAN 混绑；请勾选自动解除冲突后再提交"
            ));
        }

        // Disable IPTV first BEFORE staging any network UCI edits
        if has_iptv_conflict {
            let iptv_ctl = ctx.resolve(IPTV_CTL_BIN);
            if SysCtx::is_executable_path(&iptv_ctl) {
                if !ctx.run_quiet(&iptv_ctl, &["disable"], &[]) {
                    return Err(
                        "自动停用 IPTV 专网失败，请先在 IPTV 专网页面手动关闭后再重试".to_string(),
                    );
                }
            } else if uci.pkg_file_exists("zte_iptv") {
                uci.set_opt("zte_iptv", "main", "enabled", "0");
                uci.commit("zte_iptv");
            }
            let net_recheck = uci.load_package("network");
            let iptv_recheck = uci.load_package("zte_iptv");
            if word_in_list(
                &collect_iptv_active_pon_devs(&net_recheck, &iptv_recheck, &pon_dev),
                &target_dev,
            ) {
                return Err(format!(
                    "IPTV 专网仍占用 {target_dev}，请先在 IPTV 专网页面手动停用或更换 VLAN"
                ));
            }
        }
    }

    uci.begin_tx();
    let mut restored_ports = Vec::new();
    if !conflict_br_secs.is_empty() {
        for csec in &conflict_br_secs {
            let cvid = &csec["zte_pon_br_".len()..];
            remove_managed_bridge_uci(uci, cvid);
        }
        restored_ports = reconcile_l2br_pulled_ports(ctx, uci);
    }

    // Ensure no stale L2-bridge ipv6='0' device section blocks WAN IPv6
    if !target_vid.is_empty()
        && uci
            .get(&format!("network.zte_pon_br_{target_vid}"))
            .is_none()
    {
        uci.delete_section("network", &format!("zte_pon_v{target_vid}"));
    }

    let old_wan_dev = uci
        .get("network.wan.device")
        .filter(|s| !s.is_empty())
        .or_else(|| uci.get("network.wan.ifname").filter(|s| !s.is_empty()))
        .unwrap_or_default();

    let mut wan6_exists = false;
    let mut wan6_active = false;
    let mut wan6_follows_wan = false;
    if uci.get("network.wan6").as_deref() == Some("interface") {
        wan6_exists = true;
        let wan6_dev_cur = uci
            .get("network.wan6.device")
            .filter(|s| !s.is_empty())
            .or_else(|| uci.get("network.wan6.ifname").filter(|s| !s.is_empty()))
            .unwrap_or_default();
        let wan6_auto_cur = uci.get("network.wan6.auto");
        let wan6_dis_cur = uci.get("network.wan6.disabled");
        if uci_is_enabled(wan6_auto_cur.as_deref(), true)
            && !uci_is_enabled(wan6_dis_cur.as_deref(), false)
        {
            wan6_active = true;
        }
        if wan6_dev_cur == "@wan"
            || (!old_wan_dev.is_empty() && wan6_dev_cur == old_wan_dev)
            || wan6_dev_cur == target_dev
        {
            wan6_follows_wan = true;
        }
    }

    if uci.get("network.wan").as_deref() != Some("interface") {
        uci.set_section("network", "wan", "interface");
    }
    uci.delete_opt("network", "wan", "ifname");
    uci.delete_opt("network", "wan", "disabled");
    uci.set_opt("network", "wan", "device", &target_dev);
    uci.set_opt("network", "wan", "proto", proto);
    uci.set_opt("network", "wan", "auto", "1");

    if proto == "pppoe" {
        uci.set_opt("network", "wan", "username", &req.username);
        if !req.password.is_empty() {
            uci.set_opt("network", "wan", "password", &req.password);
        }
    } else {
        uci.delete_opt("network", "wan", "username");
        uci.delete_opt("network", "wan", "password");
        uci.delete_opt("network", "wan", "ipv6");
    }

    let mut wan6_bound = false;
    match req.bind_wan6.as_str() {
        "1" | "true" | "yes" | "on" => {
            if !wan6_exists {
                uci.set_section("network", "wan6", "interface");
            }
            uci.delete_opt("network", "wan6", "ifname");
            uci.delete_opt("network", "wan6", "disabled");
            uci.set_opt("network", "wan6", "proto", "dhcpv6");
            uci.set_opt("network", "wan6", "device", "@wan");
            uci.set_opt("network", "wan6", "auto", "1");
            wan6_bound = true;
            if proto == "pppoe" {
                uci.set_opt("network", "wan", "ipv6", "1");
            }
        }
        "auto" => {
            if proto == "pppoe" {
                uci.set_opt("network", "wan", "ipv6", "auto");
                if wan6_exists && wan6_follows_wan {
                    uci.set_opt("network", "wan6", "auto", "0");
                }
            } else {
                if !wan6_exists {
                    uci.set_section("network", "wan6", "interface");
                }
                uci.delete_opt("network", "wan6", "ifname");
                uci.delete_opt("network", "wan6", "disabled");
                uci.set_opt("network", "wan6", "proto", "dhcpv6");
                uci.set_opt("network", "wan6", "device", "@wan");
                uci.set_opt("network", "wan6", "auto", "1");
                wan6_bound = true;
            }
        }
        "0" | "false" | "no" | "off" => {
            if wan6_exists && wan6_follows_wan {
                uci.set_opt("network", "wan6", "auto", "0");
            }
            if proto == "pppoe" {
                uci.set_opt("network", "wan", "ipv6", "0");
            }
        }
        "" => {
            if wan6_active && wan6_follows_wan {
                uci.delete_opt("network", "wan6", "ifname");
                uci.set_opt("network", "wan6", "device", "@wan");
                wan6_bound = true;
                if proto == "pppoe" {
                    uci.set_opt("network", "wan", "ipv6", "1");
                }
            }
        }
        _ => {}
    }

    if !conflict_br_secs.is_empty() {
        uci.commit("pon");
    }
    if !uci.commit("network") {
        return Err("提交 network UCI 配置失败".to_string());
    }
    uci.end_tx();

    ensure_firewall_wan_zone(ctx, uci, "wan");
    if wan6_bound {
        ensure_firewall_wan_zone(ctx, uci, "wan6");
    }

    reload_network(ctx);

    for b in &conflict_br_names {
        let _ = ctx.run_ip_quiet(&["link", "del", b]);
    }

    // Security: NEVER log PPPoE username/password!
    ctx.logger(
        None,
        &format!("Bound WAN ({proto}, wan6={wan6_bound}) to {target_dev}"),
    );

    let mut w = JsonWriter::with_capacity(256);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("device", &target_dev);
    w.kv_str("proto", proto);
    w.kv_bool("wan6_bound", wan6_bound);
    write_str_array(&mut w, "detached_bridges", &conflict_br_names);
    write_str_array(&mut w, "restored_ports", &restored_ports);
    w.end_obj();
    Ok(format!("{}\n", w.into_string()))
}

pub fn cmd_bind_iptv(
    ctx: &SysCtx,
    uci: &mut UciStore<'_>,
    args: &[String],
) -> Result<String, String> {
    let _lock = MgrLock::acquire(ctx)?;
    let mut cleanup = BindReqCleanup::new(ctx, args.is_empty());
    let req = load_bind_req(ctx, args, &mut cleanup)?;

    if !detect_iptv_installed(ctx) {
        return Err("未安装 luci-app-zte-iptv 软件包，无法写入 IPTV 专网参数".to_string());
    }

    let pon_dev = get_pon_dev(ctx, uci);
    let raw_wan = if req.wan_dev.is_empty() {
        pon_dev.as_str()
    } else {
        req.wan_dev.as_str()
    };
    let wan_dev = raw_wan.split('.').next().unwrap_or("");
    if wan_dev.is_empty()
        || !wan_dev
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(format!("无效的光口父接口名称: {wan_dev}"));
    }

    let role = if req.role.is_empty() {
        "unicast"
    } else {
        req.role.as_str()
    };

    let mut clear_mcast = false;
    let mut req_mcast_vid = req.mcast_vid.clone();
    let eff_uvid: String;
    let eff_mvid: String;
    let mut mc_vid = String::new();

    match role {
        "unicast" => {
            if !is_valid_vid(&req.vid) {
                return Err("IPTV 业务 VLAN ID 必须是 1~4094 的有效数字".to_string());
            }
            if is_dsa_reserved_vid(ctx, &req.vid) {
                return Err(format!(
                    "VLAN {} 与内置交换机硬件保留通道 ({}) 冲突，禁止用于 IPTV",
                    req.vid,
                    dsa_vids_display(ctx)
                ));
            }
            eff_uvid = req.vid.clone();
            if !req_mcast_vid.is_empty() && req_mcast_vid != "0" {
                if !is_valid_vid(&req_mcast_vid) {
                    return Err("关联组播 VLAN ID 必须是 1~4094 的有效数字".to_string());
                }
                if is_dsa_reserved_vid(ctx, &req_mcast_vid) {
                    return Err(format!(
                        "关联组播 VLAN {req_mcast_vid} 与内置交换机硬件保留通道 ({}) 冲突",
                        dsa_vids_display(ctx)
                    ));
                }
                if req_mcast_vid == req.vid {
                    return Err(format!(
                        "关联组播 VLAN {req_mcast_vid} 不能与 IPTV 业务 VLAN 相同"
                    ));
                }
                eff_mvid = req_mcast_vid.clone();
            } else if uci_is_enabled(Some(req.set_mcast.as_str()), false) || req_mcast_vid == "0" {
                req_mcast_vid.clear();
                clear_mcast = true;
                eff_mvid = String::new();
            } else {
                let cur_mvid = uci.get("zte_iptv.main.mcast_vlan").unwrap_or_default();
                if !cur_mvid.is_empty() && cur_mvid == req.vid {
                    return Err(format!(
                        "IPTV 业务 VLAN {} 与当前已配置的组播 VLAN 相同，请同时修改或清除组播 VLAN",
                        req.vid
                    ));
                }
                eff_mvid = cur_mvid;
            }
        }
        "multicast" => {
            mc_vid = if !req.mcast_vid.is_empty() {
                req.mcast_vid.clone()
            } else {
                req.vid.clone()
            };
            if !is_valid_vid(&mc_vid) {
                return Err("IPTV 组播 VLAN ID 必须是 1~4094 的有效数字".to_string());
            }
            if is_dsa_reserved_vid(ctx, &mc_vid) {
                return Err(format!(
                    "组播 VLAN {mc_vid} 与内置交换机硬件保留通道 ({}) 冲突，禁止用于 IPTV",
                    dsa_vids_display(ctx)
                ));
            }
            let cur_uvid = uci.get("zte_iptv.main.vlan_id").unwrap_or_default();
            if !cur_uvid.is_empty() && mc_vid == cur_uvid {
                return Err(format!(
                    "IPTV 组播 VLAN {mc_vid} 不能与当前 IPTV 业务单播 VLAN ({cur_uvid}) 相同"
                ));
            }
            eff_uvid = cur_uvid;
            eff_mvid = mc_vid.clone();
        }
        _ => return Err(format!("不支持的 IPTV 绑定角色: {role}")),
    }

    let iptv_en = uci.get("zte_iptv.main.enabled");
    if uci_is_enabled(iptv_en.as_deref(), false) {
        let mut check_vids = Vec::new();
        if is_valid_vid(&eff_uvid) {
            add_unique(&mut check_vids, &eff_uvid);
        }
        if is_valid_vid(&eff_mvid) {
            add_unique(&mut check_vids, &eff_mvid);
        }
        let net = uci.load_package("network");
        let managed_secs = list_managed_bridge_sections(&net);

        for cvid in &check_vids {
            let cdev = format!("{wan_dev}.{cvid}");
            if let Some(wan_sec) = net.get_section("wan") {
                let wan_auto = uci_is_enabled(wan_sec.get_value("auto").as_deref(), true);
                let wan_dis = uci_is_enabled(wan_sec.get_value("disabled").as_deref(), false);
                if wan_auto && !wan_dis {
                    let wan_dev_cfg = wan_sec
                        .get_value("device")
                        .filter(|s| !s.is_empty())
                        .or_else(|| wan_sec.get_value("ifname").filter(|s| !s.is_empty()))
                        .unwrap_or_default();
                    if wan_dev_cfg == cdev {
                        return Err(format!(
                            "IPTV 专网当前处于启用状态，接口 {cdev} 正被主 WAN 拨号占用，禁止混绑；请先在 IPTV 专网页面停用或更换 WAN 接口"
                        ));
                    }
                }
            }
            if let Some(other_l3) =
                find_l3_iface_using_dev(&net, &cdev, &["wan", "zte_iptv_wan", "zte_iptv_mcast"])
            {
                return Err(format!(
                    "IPTV 专网当前处于启用状态，接口 {cdev} 已被三层接口 ({other_l3}) 占用，请先解除冲突或停用 IPTV 专网"
                ));
            }
            for sec in &managed_secs {
                let m_name = net
                    .get_opt(sec, "name")
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("br-pon-{}", &sec["zte_pon_br_".len()..]));
                if (wan_dev == pon_dev && sec == &format!("zte_pon_br_{cvid}"))
                    || word_in_list(&get_bridge_effective_ports(&net, Some(sec), &m_name), &cdev)
                {
                    return Err(format!(
                        "IPTV 专网当前处于启用状态，接口 {cdev} 已被纯二层桥 ({m_name}) 占用，禁止混绑；请先解绑该网桥或停用 IPTV 专网"
                    ));
                }
            }
            if let Some(other_br) = find_unmanaged_bridge_using_dev(&net, &cdev, "") {
                return Err(format!(
                    "IPTV 专网当前处于启用状态，接口 {cdev} 已被自定义网桥 ({other_br}) 占用，请先解除冲突或停用 IPTV 专网"
                ));
            }
        }
    }

    uci.ensure_pkg_file("zte_iptv");
    uci.begin_tx();
    if uci.get("zte_iptv.main").as_deref() != Some("iptv") {
        uci.set_section("zte_iptv", "main", "iptv");
    }
    uci.set_opt("zte_iptv", "main", "wan_dev", wan_dev);

    if role == "unicast" {
        uci.set_opt("zte_iptv", "main", "vlan_id", &req.vid);
        if !req_mcast_vid.is_empty() {
            uci.set_opt("zte_iptv", "main", "mcast_vlan", &req_mcast_vid);
        } else if clear_mcast {
            uci.delete_opt("zte_iptv", "main", "mcast_vlan");
        }
    } else {
        uci.set_opt("zte_iptv", "main", "mcast_vlan", &mc_vid);
    }

    if !uci.commit("zte_iptv") {
        return Err("提交 zte_iptv UCI 配置失败".to_string());
    }
    uci.end_tx();

    let out_vid = uci.get("zte_iptv.main.vlan_id").unwrap_or_default();
    let out_mvid = uci.get("zte_iptv.main.mcast_vlan").unwrap_or_default();
    ctx.logger(
        None,
        &format!(
            "Updated zte_iptv.main role={role} wan_dev={wan_dev} vlan_id={} mcast_vlan={}",
            if out_vid.is_empty() { "none" } else { &out_vid },
            if out_mvid.is_empty() { "none" } else { &out_mvid }
        ),
    );

    let mut w = JsonWriter::with_capacity(160);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("role", role);
    w.kv_str("wan_dev", wan_dev);
    w.kv_str("vlan_id", &out_vid);
    w.kv_str("mcast_vlan", &out_mvid);
    w.end_obj();
    Ok(format!("{}\n", w.into_string()))
}
