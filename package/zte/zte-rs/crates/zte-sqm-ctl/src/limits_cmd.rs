// SPDX-License-Identifier: GPL-2.0-only
//! Interactive SQM limit, weight, whitelist, unlearn, and history CLI subcommands.

use std::fs;
use std::os::raw::c_void;

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{cstr_from_buf, ENOENT};
use zte_sys::uapi_npu::{
    zte_npu_client_req, zte_npu_clients_resp, zte_npu_qos_op_req, zte_npu_qos_status,
    zte_npu_sqm_flow_cap_entry, zte_npu_sqm_mac_rec, zte_npu_sqm_mac_snap_req,
    zte_npu_sqm_snap_req, ZTE_NPU_CTL_IOC_GET_CLIENTS, ZTE_NPU_CTL_IOC_GET_QOS_STATUS,
    ZTE_NPU_CTL_IOC_QOS_OP, ZTE_NPU_CTL_IOC_SET_CLIENT, ZTE_NPU_CTL_IOC_SQM_MAC_SNAP,
    ZTE_NPU_CTL_IOC_SQM_SNAP, ZTE_NPU_CTL_MAX_CLIENTS, ZTE_NPU_CTL_VERSION,
    ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED, ZTE_NPU_QOS_F_POLICE_ENABLED, ZTE_NPU_QOS_F_SQM_ENABLED,
    ZTE_NPU_QOS_MAX_SCHEDS, ZTE_NPU_QOS_OP_SET_FLAGS, ZTE_NPU_QOS_OP_SET_SCHED,
    ZTE_NPU_SQM_MAX_FCAP_BATCH,
};

use crate::actions::update_effective_host_limit;
use crate::hist::{
    hist_clear_range, hist_clear_today_mac, hist_flush_live, hist_lock_acquire, hist_today_ymd,
    parse_ymd, prev_ymd, SQM_HIST_BASE_PATH, SQM_HIST_FLAG_PATH, SQM_HIST_MAX_MACS,
};
use crate::io_adapter::{acquire_policy_lock, box_zeroed, errno_desc, vec_zeroed, CtlIo};
use crate::json_views::{append_app_limits_json, load_arp_table, load_dhcp_leases, SQM_UCI_PATH};
use crate::oaf::load_oaf_catalog_tmpfs;
use crate::parse::{
    format_mac_str, make_app_limit_sec_id, parse_l7_target_arg, parse_mac_str, parse_u32_strict,
    resolve_mac_or_ip_pure, truncate_utf8, valid_ip_or_cidr, valid_ip_or_cidr_ex,
    valid_token_no_ctrl, LeaseEntry,
};
use crate::uci::{uci_run_batch, UciDoc};

fn lookup_hostname(mac: &[u8; 6], leases: &[LeaseEntry], doc: Option<&UciDoc>) -> String {
    for l in leases {
        if &l.mac == mac && !l.hostname.is_empty() {
            return l.hostname.clone();
        }
    }
    if let Some(d) = doc {
        let mac_s = format_mac_str(mac);
        for s in &d.secs {
            if s.stype == "mac_policy" && s.get("mac", "").eq_ignore_ascii_case(&mac_s) {
                let nm = s.get("name", "");
                if !nm.is_empty() {
                    return nm.to_string();
                }
                break;
            }
        }
    }
    String::new()
}

fn resolve_mac_or_ip(io: &dyn CtlIo, arg: &str) -> Option<([u8; 6], String)> {
    let arps = load_arp_table(io, 256);
    let leases = load_dhcp_leases(io, 256);
    let doc = UciDoc::load(io, SQM_UCI_PATH).ok();
    resolve_mac_or_ip_pure(arg, &arps, &leases, doc.as_ref())
}

pub fn cmd_hist_flush(io: &dyn CtlIo, force: bool, emit_json: bool, if_active: bool) -> i32 {
    let mut macs = vec_zeroed::<zte_npu_sqm_mac_rec>(SQM_HIST_MAX_MACS);
    let leases = load_dhcp_leases(io, 128);
    let doc = UciDoc::load(io, SQM_UCI_PATH).ok();

    let mut wrote = false;
    let res: Result<(), i32> = (|| {
        let _lock = hist_lock_acquire(io)?;
        if if_active && !io.resolve_path(SQM_HIST_FLAG_PATH).exists() {
            return Ok(());
        }
        let mut mreq = zte_npu_sqm_mac_snap_req {
            version: ZTE_NPU_CTL_VERSION,
            max_macs: SQM_HIST_MAX_MACS as u32,
            macs_ptr: macs.as_mut_ptr() as u64,
            ..Default::default()
        };
        let live_cnt = if io
            .ctl_call(
                ZTE_NPU_CTL_IOC_SQM_MAC_SNAP,
                &mut mreq as *mut _ as *mut c_void,
                false,
            )
            .is_ok()
        {
            (mreq.out_macs as usize).min(SQM_HIST_MAX_MACS)
        } else {
            0
        };
        let lookup = |mac: &[u8; 6]| lookup_hostname(mac, &leases, doc.as_ref());
        wrote = hist_flush_live(io, &macs[..live_cnt], doc.as_ref(), Some(&lookup), force)?;
        Ok(())
    })();

    if emit_json {
        io.write_stdout(&format!(
            "{{\"ok\":{},\"flushed\":{}}}\n",
            if res.is_ok() { "true" } else { "false" },
            if wrote { "true" } else { "false" }
        ));
    }
    if res.is_ok() {
        0
    } else {
        1
    }
}

pub fn cmd_hist_clear(io: &dyn CtlIo, args: &[String]) -> i32 {
    if args.len() < 3 {
        io.write_stderr(
            "Usage: sqm-npu-ctl hist-clear <all|before YYYY-MM-DD|YYYY-MM-DD [YYYY-MM-DD]>\n",
        );
        return 2;
    }
    let (start_ymd, end_ymd) = if args[2] == "all" {
        (2000_0101u32, 2099_1231u32)
    } else if args[2] == "before" && args.len() >= 4 {
        let Some(cutoff) = parse_ymd(&args[3]) else {
            io.write_stderr(&format!(
                "sqm-npu-ctl: invalid date '{}' (expected YYYY-MM-DD)\n",
                args[3]
            ));
            return 2;
        };
        let end = prev_ymd(cutoff);
        if end < 2000_0101 {
            io.write_stdout("{\"deleted_files\":0,\"freed_bytes\":0,\"cleared_live\":false}\n");
            return 0;
        }
        (2000_0101u32, end)
    } else {
        let Some(start) = parse_ymd(&args[2]) else {
            io.write_stderr(&format!(
                "sqm-npu-ctl: invalid start date '{}' (expected YYYY-MM-DD)\n",
                args[2]
            ));
            return 2;
        };
        let end = if args.len() >= 4 {
            match parse_ymd(&args[3]) {
                Some(e) => e,
                None => {
                    io.write_stderr(&format!(
                        "sqm-npu-ctl: invalid end date '{}' (expected YYYY-MM-DD)\n",
                        args[3]
                    ));
                    return 2;
                }
            }
        } else {
            start
        };
        (start, end)
    };

    let (del_cnt, freed, incl_today) =
        hist_clear_range(io, start_ymd, end_ymd).unwrap_or((0, 0, false));
    if incl_today {
        let _ = io.sqm_cmd("mac-stats clear all\n");
    }
    io.write_stdout(&format!(
        "{{\"deleted_files\":{},\"freed_bytes\":{},\"cleared_live\":{}}}\n",
        del_cnt,
        freed,
        if incl_today { "true" } else { "false" }
    ));
    0
}

pub fn cmd_mac_clear(io: &dyn CtlIo, args: &[String]) -> i32 {
    let raw_target = args.get(2).map(|s| s.as_str()).unwrap_or("all");
    let is_all = raw_target == "all";
    let (target_str, parsed_mac) = if is_all {
        ("all".to_string(), [0u8; 6])
    } else {
        if !valid_token_no_ctrl(raw_target, 24) {
            io.write_stderr(&format!(
                "sqm-npu-ctl: invalid mac-clear target '{raw_target}'\n"
            ));
            return 1;
        }
        let Some(mac) = parse_mac_str(raw_target) else {
            io.write_stderr(&format!(
                "sqm-npu-ctl: invalid mac-clear target '{raw_target}'\n"
            ));
            return 1;
        };
        (format_mac_str(&mac), mac)
    };

    let cmd = format!("mac-stats clear {target_str}\n");
    if io.sqm_cmd(&cmd).is_err() {
        return 1;
    }

    if is_all {
        let (today, _) = hist_today_ymd(io);
        if today >= 2024_0101 {
            let _ = hist_clear_range(io, today, today);
        } else {
            let _ = fs::remove_file(io.resolve_path(SQM_HIST_BASE_PATH));
        }
    } else {
        let _ = hist_clear_today_mac(io, &parsed_mac);
    }
    0
}

pub fn cmd_set_weights(io: &dyn CtlIo, args: &[String]) -> i32 {
    if args.len() < 10 || args.len() > 11 {
        io.write_stderr("Usage: sqm-npu-ctl set-weights W0..W7 [0|1]\n");
        return 2;
    }
    let mut w = [0u32; 8];
    for i in 0..8 {
        match parse_u32_strict(&args[2 + i], 1, 262_143) {
            Some(v) => w[i] = v,
            None => {
                io.write_stderr(&format!(
                    "sqm-npu-ctl: invalid weight '{}'\n",
                    args[2 + i]
                ));
                return 2;
            }
        }
    }
    let mut strict = false;
    if args.len() == 11 {
        match parse_u32_strict(&args[10], 0, 1) {
            Some(sv) => strict = sv != 0,
            None => {
                io.write_stderr(&format!(
                    "sqm-npu-ctl: invalid strict flag '{}'\n",
                    args[10]
                ));
                return 2;
            }
        }
    }

    if io.root_prefix().is_none() && io.path_executable("/sbin/uci") {
        let cmds = vec![
            format!(
                "set sqm-npu.wan.wan_weights='{} {} {} {} {} {} {} {}'",
                w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]
            ),
            format!(
                "set sqm-npu.wan.strict_q0='{}'",
                if strict { 1 } else { 0 }
            ),
            "commit sqm-npu".to_string(),
        ];
        let _ = uci_run_batch(io, &cmds);
    }

    let mut qst = box_zeroed::<zte_npu_qos_status>();
    qst.version = ZTE_NPU_CTL_VERSION;
    if io
        .ctl_call(
            ZTE_NPU_CTL_IOC_GET_QOS_STATUS,
            &mut *qst as *mut _ as *mut c_void,
            false,
        )
        .is_ok()
    {
        let scnt = (qst.sched_count as usize).min(ZTE_NPU_QOS_MAX_SCHEDS);
        for sc in &qst.scheds[..scnt] {
            let ifn = cstr_from_buf(&sc.ifname);
            if ifn.is_empty() {
                continue;
            }
            let mut op = zte_npu_qos_op_req {
                version: ZTE_NPU_CTL_VERSION,
                op: ZTE_NPU_QOS_OP_SET_SCHED,
                ifname: sc.ifname,
                strict_queue: if strict { 0 } else { 8 },
                weights: w,
                ..Default::default()
            };
            let _ = io.ctl_call(
                ZTE_NPU_CTL_IOC_QOS_OP,
                &mut op as *mut _ as *mut c_void,
                true,
            );
        }
    }
    0
}

pub fn cmd_flow_limit(io: &dyn CtlIo, args: &[String]) -> i32 {
    if args.len() < 3 {
        return 2;
    }
    let cmd = if args[2] == "clear" {
        "flow-cap clear\n".to_string()
    } else if args[2] == "del" && args.len() >= 4 {
        let Some(id) = parse_u32_strict(&args[3], 1, ZTE_NPU_SQM_MAX_FCAP_BATCH as u32) else {
            io.write_stderr(&format!(
                "sqm-npu-ctl: invalid flow-limit id '{}'\n",
                args[3]
            ));
            return 1;
        };
        format!("flow-cap del {id}\n")
    } else if args[2] == "set" && args.len() >= 11 {
        let scope_s = args[3].as_str();
        let proto_s = args[4].as_str();
        let lip_s = args[5].as_str();
        let lp_s = args[6].as_str();
        let pip_s = args[7].as_str();
        let pp_s = args[8].as_str();
        let up_s = args[9].as_str();
        let dn_s = args[10].as_str();
        let ttl_s = args.get(11).map(|s| s.as_str()).unwrap_or("1800");

        if scope_s != "flow" && scope_s != "group" {
            return 1;
        }
        if proto_s != "tcp" && proto_s != "udp" && proto_s != "any" {
            return 1;
        }
        let Some(l_af) = valid_ip_or_cidr_ex(lip_s, true, true) else {
            return 1;
        };
        if lp_s != "any" && lp_s != "-" && parse_u32_strict(lp_s, 0, 65535).is_none() {
            return 1;
        }
        if pip_s != "any" && pip_s != "-" && pip_s != "0" {
            if valid_ip_or_cidr_ex(pip_s, true, true) != Some(l_af) {
                return 1;
            }
        }
        if pp_s != "any" && pp_s != "-" && parse_u32_strict(pp_s, 0, 65535).is_none() {
            return 1;
        }
        let (Some(up_k), Some(dn_k), Some(ttl_v)) = (
            parse_u32_strict(up_s, 0, 2_500_000),
            parse_u32_strict(dn_s, 0, 2_500_000),
            parse_u32_strict(ttl_s, 0, 86_400),
        ) else {
            return 1;
        };
        format!(
            "flow-cap set {scope_s} {proto_s} {lip_s} {lp_s} {pip_s} {pp_s} {up_k} {dn_k} {ttl_v}\n"
        )
    } else {
        io.write_stderr("Usage: sqm-npu-ctl flow-limit <set|del|clear> ...\n");
        return 2;
    };

    if let Err(rc) = io.sqm_cmd(&cmd) {
        io.write_stderr(&format!(
            "sqm-npu-ctl: flow-limit failed: {}\n",
            errno_desc(rc)
        ));
        return 1;
    }
    0
}

fn commit_host_limit(
    io: &dyn CtlIo,
    mut cmds: Vec<String>,
    mac: Option<&[u8; 6]>,
    replacement: &str,
) -> i32 {
    if !cmds.is_empty() && io.root_prefix().is_none() && io.path_executable("/sbin/uci") {
        cmds.push("commit sqm-npu".to_string());
        if let Err(e) = uci_run_batch(io, &cmds) {
            io.write_stderr(&format!("sqm-npu-ctl: host-limit commit failed: {}\n", errno_desc(e)));
            return 1;
        }
    }
    if let Err(e) = update_effective_host_limit(io, mac, replacement) {
        io.write_stderr(&format!(
            "sqm-npu-ctl: failed to save effective host limit: {}\n",
            errno_desc(e)
        ));
        return 1;
    }
    0
}

fn uci_persist_host_limit(io: &dyn CtlIo, mac: &[u8; 6], ip: &str, up_k: u32, dn_k: u32) -> i32 {
    let sec_id = format!(
        "hl_{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    );
    if up_k == 0 && dn_k == 0 {
        let cmds = vec![format!("delete sqm-npu.{sec_id}")];
        return commit_host_limit(io, cmds, Some(mac), "");
    }
    let mac_s = format_mac_str(mac);
    let safe_ip = if !ip.is_empty() && valid_ip_or_cidr(ip, false) {
        ip
    } else {
        ""
    };
    let cmds = vec![
        format!("set sqm-npu.{sec_id}=host_limit"),
        format!("set sqm-npu.{sec_id}.mac='{mac_s}'"),
        format!("set sqm-npu.{sec_id}.ip='{safe_ip}'"),
        format!("set sqm-npu.{sec_id}.up_kbps='{up_k}'"),
        format!("set sqm-npu.{sec_id}.down_kbps='{dn_k}'"),
    ];
    let entry = format!(
        "config host_limit '{sec_id}'\n\toption mac '{mac_s}'\n\toption ip '{safe_ip}'\n\
         \toption up_kbps '{up_k}'\n\toption down_kbps '{dn_k}'\n"
    );
    commit_host_limit(io, cmds, Some(mac), &entry)
}

pub fn cmd_host_limit(io: &dyn CtlIo, args: &[String]) -> i32 {
    if args.len() < 3 {
        return 2;
    }

    let _lock = match acquire_policy_lock(io) {
        Ok(g) => g,
        Err(e) => {
            io.write_stderr(&format!(
                "sqm-npu-ctl: acquire policy writer lock failed: {}\n",
                errno_desc(e)
            ));
            return 1;
        }
    };

    if args[2] == "clear" {
        let mut resp = box_zeroed::<zte_npu_clients_resp>();
        let mut batch_cmds: Vec<String> = Vec::new();
        resp.version = ZTE_NPU_CTL_VERSION;
        if io
            .ctl_call(
                ZTE_NPU_CTL_IOC_GET_CLIENTS,
                &mut *resp as *mut _ as *mut c_void,
                false,
            )
            .is_ok()
        {
            let cnt = (resp.count as usize).min(ZTE_NPU_CTL_MAX_CLIENTS);
            for ce in &resp.entries[..cnt] {
                let mut req = zte_npu_client_req {
                    mac: ce.mac,
                    ..Default::default()
                };
                let _ = io.ctl_call(
                    ZTE_NPU_CTL_IOC_SET_CLIENT,
                    &mut req as *mut _ as *mut c_void,
                    true,
                );
                if batch_cmds.len() < 96 {
                    batch_cmds.push(format!(
                        "delete sqm-npu.hl_{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                        ce.mac[0], ce.mac[1], ce.mac[2], ce.mac[3], ce.mac[4], ce.mac[5]
                    ));
                }
            }
        }
        if let Ok(doc) = UciDoc::load(io, SQM_UCI_PATH) {
            for s in &doc.secs {
                if batch_cmds.len() >= 96 {
                    break;
                }
                if s.stype == "host_limit" && valid_token_no_ctrl(&s.name, 32) {
                    batch_cmds.push(format!("delete sqm-npu.{}", s.name));
                }
            }
        }
        return commit_host_limit(io, batch_cmds, None, "");
    }

    if args[2] == "del" && args.len() >= 4 {
        let Some((mac, ip_s)) = resolve_mac_or_ip(io, &args[3]) else {
            io.write_stderr(&format!(
                "sqm-npu-ctl: cannot resolve MAC for '{}'\n",
                args[3]
            ));
            return 1;
        };
        let mut req = zte_npu_client_req {
            mac,
            ..Default::default()
        };
        let rc = io.ctl_call(
            ZTE_NPU_CTL_IOC_SET_CLIENT,
            &mut req as *mut _ as *mut c_void,
            true,
        );
        if rc.is_err() && rc != Err(ENOENT) {
            return 1;
        }
        return uci_persist_host_limit(io, &mac, &ip_s, 0, 0);
    }

    if args[2] == "set" && args.len() >= 6 {
        let (Some(up_k), Some(dn_k)) = (
            parse_u32_strict(&args[4], 0, 10_000_000),
            parse_u32_strict(&args[5], 0, 10_000_000),
        ) else {
            io.write_stderr(&format!(
                "sqm-npu-ctl: invalid host-limit rate '{}' '{}'\n",
                args[4], args[5]
            ));
            return 1;
        };
        let Some((mac, ip_s)) = valid_token_no_ctrl(&args[3], 64)
            .then(|| resolve_mac_or_ip(io, &args[3]))
            .flatten()
        else {
            io.write_stderr(&format!(
                "sqm-npu-ctl: cannot resolve MAC for '{}' in ARP table\n",
                args[3]
            ));
            return 1;
        };
        if up_k > 0 || dn_k > 0 {
            let mut fl = zte_npu_qos_op_req {
                version: ZTE_NPU_CTL_VERSION,
                op: ZTE_NPU_QOS_OP_SET_FLAGS,
                flags_mask: ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED,
                flags_val: ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED,
                ..Default::default()
            };
            let _ = io.ctl_call(
                ZTE_NPU_CTL_IOC_QOS_OP,
                &mut fl as *mut _ as *mut c_void,
                true,
            );
        }
        let mut req = zte_npu_client_req {
            mac,
            upload_bps: (up_k as u64) * 125,
            download_bps: (dn_k as u64) * 125,
            ..Default::default()
        };
        if let Err(rc) = io.ctl_call(
            ZTE_NPU_CTL_IOC_SET_CLIENT,
            &mut req as *mut _ as *mut c_void,
            true,
        ) {
            if rc != ENOENT {
                io.write_stderr(&format!(
                    "sqm-npu-ctl: host-limit set failed: {}\n",
                    errno_desc(rc)
                ));
                return 1;
            }
        }
        return uci_persist_host_limit(io, &mac, &ip_s, up_k, dn_k);
    }

    io.write_stderr("Usage: sqm-npu-ctl host-limit <set|del|clear> ...\n");
    2
}

#[allow(clippy::too_many_arguments)]
fn uci_persist_app_limit(
    io: &dyn CtlIo,
    has_mac: bool,
    mac: &[u8; 6],
    app_id: u16,
    cat_id: u8,
    up_k: u32,
    dn_k: u32,
    opt_name: Option<&str>,
) {
    if io.root_prefix().is_some() || !io.path_executable("/sbin/uci") {
        return;
    }
    let sec_id = make_app_limit_sec_id(has_mac, mac, app_id, cat_id);
    if up_k == 0 && dn_k == 0 {
        let cmds = vec![
            format!("delete sqm-npu.{sec_id}"),
            "commit sqm-npu".to_string(),
        ];
        let _ = uci_run_batch(io, &cmds);
        return;
    }

    let mac_s = if has_mac {
        format_mac_str(mac)
    } else {
        String::new()
    };
    let safe_nm: String = opt_name
        .unwrap_or("")
        .chars()
        .filter(|&c| {
            let u = c as u32;
            u >= 0x20 && !matches!(c, '\'' | '"' | '\\' | '`')
        })
        .collect();
    let safe_nm = truncate_utf8(&safe_nm, 47);

    let mut cmds = vec![
        format!("set sqm-npu.{sec_id}=app_limit"),
        format!("set sqm-npu.{sec_id}.enabled='1'"),
        format!("set sqm-npu.{sec_id}.app_id='{app_id}'"),
        format!("set sqm-npu.{sec_id}.cat_id='{cat_id}'"),
        format!("set sqm-npu.{sec_id}.mac='{mac_s}'"),
        format!("set sqm-npu.{sec_id}.up_kbps='{up_k}'"),
        format!("set sqm-npu.{sec_id}.down_kbps='{dn_k}'"),
    ];
    if !safe_nm.is_empty() {
        cmds.push(format!("set sqm-npu.{sec_id}.name='{safe_nm}'"));
    }
    cmds.push("commit sqm-npu".to_string());
    let _ = uci_run_batch(io, &cmds);
}

pub fn cmd_app_limit(io: &dyn CtlIo, args: &[String]) -> i32 {
    if args.len() < 3 {
        return 2;
    }

    if args[2] == "list" {
        let app_cat = load_oaf_catalog_tmpfs(io);
        let mut snap = box_zeroed::<zte_npu_sqm_snap_req>();
        let mut fcaps = vec_zeroed::<zte_npu_sqm_flow_cap_entry>(256);
        snap.version = ZTE_NPU_CTL_VERSION;
        snap.max_flow_caps = 256;
        snap.flow_caps_ptr = fcaps.as_mut_ptr() as u64;
        let _ = io.ctl_call(
            ZTE_NPU_CTL_IOC_SQM_SNAP,
            &mut *snap as *mut _ as *mut c_void,
            false,
        );
        let out_fc = (snap.out_flow_caps as usize).min(256);
        let mut jw = JsonWriter::with_capacity(2048);
        append_app_limits_json(&mut jw, io, &app_cat, None, &fcaps[..out_fc]);
        let mut out = jw.into_string();
        out.push('\n');
        io.write_stdout(&out);
        return 0;
    }

    if args[2] == "clear" {
        let _ = io.sqm_cmd("flow-cap clear-l7\n");
        if io.root_prefix().is_none() && io.path_executable("/sbin/uci") {
            let mut batch_cmds: Vec<String> = Vec::new();
            if let Ok(doc) = UciDoc::load(io, SQM_UCI_PATH) {
                for s in &doc.secs {
                    if batch_cmds.len() >= 128 {
                        break;
                    }
                    if s.stype == "app_limit" && valid_token_no_ctrl(&s.name, 38) {
                        batch_cmds.push(format!("delete sqm-npu.{}", s.name));
                    }
                }
            }
            if !batch_cmds.is_empty() {
                batch_cmds.push("commit sqm-npu".to_string());
                let _ = uci_run_batch(io, &batch_cmds);
            }
        }
        return 0;
    }

    if args[2] == "del" && args.len() >= 4 {
        let Some((app_id, cat_id)) = parse_l7_target_arg(&args[3]) else {
            return 1;
        };
        let mut mac = [0u8; 6];
        let mut has_mac = false;
        if let Some(m_arg) = args.get(4) {
            if !m_arg.is_empty()
                && !m_arg.eq_ignore_ascii_case("any")
                && m_arg != "*"
                && m_arg != "-"
            {
                let Some((m, _)) = resolve_mac_or_ip(io, m_arg) else {
                    return 1;
                };
                mac = m;
                has_mac = true;
            }
        }
        let lip = if has_mac {
            format!("mac:{}", format_mac_str(&mac))
        } else {
            "any".to_string()
        };
        let tag = if app_id > 0 {
            format!("app:{app_id}")
        } else {
            format!("cat:{cat_id}")
        };
        let cmd = format!("flow-cap set group any {lip} any any any 0 0 0 {tag}\n");
        let _ = io.sqm_cmd(&cmd);
        uci_persist_app_limit(io, has_mac, &mac, app_id, cat_id, 0, 0, None);
        return 0;
    }

    if args[2] == "set" && args.len() >= 7 {
        let Some((app_id, cat_id)) = parse_l7_target_arg(&args[3]) else {
            return 1;
        };
        let mut mac = [0u8; 6];
        let mut has_mac = false;
        if !args[4].eq_ignore_ascii_case("any") && args[4] != "*" && args[4] != "-" {
            let Some((m, _)) = resolve_mac_or_ip(io, &args[4]) else {
                io.write_stderr(&format!("sqm-npu-ctl: invalid MAC/IP '{}'\n", args[4]));
                return 1;
            };
            mac = m;
            has_mac = true;
        }
        let (Some(up_k), Some(dn_k)) = (
            parse_u32_strict(&args[5], 0, 2_500_000),
            parse_u32_strict(&args[6], 0, 2_500_000),
        ) else {
            return 1;
        };

        let lip = if has_mac {
            format!("mac:{}", format_mac_str(&mac))
        } else {
            "any".to_string()
        };
        let tag = if app_id > 0 {
            format!("app:{app_id}")
        } else {
            format!("cat:{cat_id}")
        };

        if up_k > 0 || dn_k > 0 {
            let mut fl = zte_npu_qos_op_req {
                version: ZTE_NPU_CTL_VERSION,
                op: ZTE_NPU_QOS_OP_SET_FLAGS,
                flags_mask: ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_POLICE_ENABLED,
                flags_val: ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_POLICE_ENABLED,
                ..Default::default()
            };
            let _ = io.ctl_call(
                ZTE_NPU_CTL_IOC_QOS_OP,
                &mut fl as *mut _ as *mut c_void,
                true,
            );
        }

        let cmd = format!("flow-cap set group any {lip} any any any {up_k} {dn_k} 0 {tag}\n");
        if let Err(rc) = io.sqm_cmd(&cmd) {
            io.write_stderr(&format!(
                "sqm-npu-ctl: app-limit set failed: {}\n",
                errno_desc(rc)
            ));
            return 1;
        }
        uci_persist_app_limit(
            io,
            has_mac,
            &mac,
            app_id,
            cat_id,
            up_k,
            dn_k,
            args.get(7).map(|s| s.as_str()),
        );
        return 0;
    }

    io.write_stderr("Usage: sqm-npu-ctl app-limit <set|del|clear|list> ...\n");
    2
}

pub fn cmd_unlearn(io: &dyn CtlIo, args: &[String]) -> i32 {
    let target = args.get(2).map(|s| s.as_str()).unwrap_or("all");
    if target != "all" && !valid_ip_or_cidr(target, false) {
        io.write_stderr(&format!(
            "sqm-npu-ctl: invalid unlearn target '{target}'\n"
        ));
        return 1;
    }
    let cmd = format!("unlearn {target}\n");
    if io.sqm_cmd(&cmd).is_ok() {
        0
    } else {
        1
    }
}

pub fn cmd_whitelist_add(io: &dyn CtlIo, entry: &str) -> i32 {
    if !valid_ip_or_cidr(entry, true) {
        io.write_stderr(&format!(
            "sqm-npu-ctl: invalid whitelist entry '{entry}'\n"
        ));
        return 1;
    }
    let cmd = format!("whitelist add {entry}\n");
    if io.sqm_cmd(&cmd).is_err() {
        return 1;
    }
    if io.root_prefix().is_none() && io.path_executable("/sbin/uci") {
        let cmds = vec![
            format!("del_list sqm-npu.wan.whitelist_ip='{entry}'"),
            format!("add_list sqm-npu.wan.whitelist_ip='{entry}'"),
            "commit sqm-npu".to_string(),
        ];
        let _ = uci_run_batch(io, &cmds);
    }
    0
}

pub fn cmd_whitelist_del(io: &dyn CtlIo, entry: &str) -> i32 {
    if !valid_ip_or_cidr(entry, true) {
        io.write_stderr(&format!(
            "sqm-npu-ctl: invalid whitelist entry '{entry}'\n"
        ));
        return 1;
    }
    let cmd = format!("whitelist del {entry}\n");
    if io.sqm_cmd(&cmd).is_err() {
        return 1;
    }
    if io.root_prefix().is_none() && io.path_executable("/sbin/uci") {
        let cmds = vec![
            format!("del_list sqm-npu.wan.whitelist_ip='{entry}'"),
            "commit sqm-npu".to_string(),
        ];
        let _ = uci_run_batch(io, &cmds);
    }
    0
}

pub fn cmd_reset_stats(io: &dyn CtlIo) -> i32 {
    if io.sqm_cmd("reset-stats\n").is_ok() {
        0
    } else {
        1
    }
}
