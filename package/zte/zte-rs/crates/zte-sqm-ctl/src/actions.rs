// SPDX-License-Identifier: GPL-2.0-only
//! Policy lifecycle orchestration (`apply`, `start`, `reload`, `stop`,
//! `sync-mac-policy`, `oaf-reload`).

use std::fmt::Write as _;
use std::fs;
use std::os::raw::c_void;
use std::path::Path;

use zte_sqm_engine::oaf_db::custom::build_staged_sqm_cmds_with_root;
use zte_sys::libc_ffi::{copy_str_to_buf, cstr_from_buf, EINVAL, EIO, ENOENT};
use zte_sys::uapi_npu::{
    zte_npu_client_req, zte_npu_clients_resp, zte_npu_qos_op_req, zte_npu_qos_status,
    zte_npu_sqm_snap_req, ZTE_NPU_CTL_IOC_GET_CLIENTS, ZTE_NPU_CTL_IOC_GET_QOS_STATUS,
    ZTE_NPU_CTL_IOC_QOS_OP, ZTE_NPU_CTL_IOC_SET_CLIENT, ZTE_NPU_CTL_IOC_SQM_SNAP,
    ZTE_NPU_CTL_IOC_SYNC_WAN_PORTS, ZTE_NPU_CTL_MAX_CLIENTS, ZTE_NPU_CTL_VERSION,
    ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED, ZTE_NPU_QOS_F_POLICE_ENABLED, ZTE_NPU_QOS_F_QUEUE_SPLIT,
    ZTE_NPU_QOS_F_SQM_ENABLED, ZTE_NPU_QOS_MAX_SCHEDS, ZTE_NPU_QOS_MAX_SHAPERS,
    ZTE_NPU_QOS_OP_CLEAR_SCHED, ZTE_NPU_QOS_OP_CLEAR_SHAPER, ZTE_NPU_QOS_OP_SET_FLAGS,
    ZTE_NPU_QOS_OP_SET_SCHED, ZTE_NPU_QOS_OP_SET_SHAPER,
};

use crate::hist::{hist_load_uci_cfg, hist_lock_acquire, SQM_HIST_FLAG_PATH};
use crate::io_adapter::{
    acquire_policy_lock, box_zeroed, errno_desc, secure_zero, write_atomic, write_small_file,
    CtlIo,
};
use crate::json_views::{
    load_arp_table, load_dhcp_leases, load_ipv6_neigh, AUTORATE_STATE_PATH, SQM_UCI_PATH,
};
use crate::limits_cmd::cmd_hist_flush;
use crate::oaf::{oaf_build_sqm_cmds, oaf_error_to_errno};
use crate::parse::{format_mac_str, parse_mac_str, parse_weights_str, valid_ifname};
use crate::policy::{
    append_mac_nft_set_elements, build_apply_kcmd_prefix, build_autorate_args_content,
    build_mac_guard_sig, build_nft_table, collect_uci_mac_policies_with_leases,
    compute_apply_params, compute_blocked_neigh_sig, dedup_effective_mac_policies,
    doc_has_hostname_mac_policy, emit_kernel_mac_policy_line, find_client_limit_entry,
    find_static_host_limit, EffMacPol,
};
use crate::topology::{
    collect_lan_shaper_ports, collect_wan_phys_ports, is_companion_internal_port,
};
use crate::uci::UciDoc;

const AUTORATE_ARGS_PATH: &str = "/var/run/sqm-npu-autorate.args";
const MAC_GUARD_FLAG_PATH: &str = "/var/run/sqm-npu-mac-guard.enable";
const MAC_GUARD_STATE_PATH: &str = "/var/run/sqm-npu-mac-pol.state";
pub(crate) const EFFECTIVE_POLICY_PATH: &str = "/var/run/sqm-npu-effective.uci";
const DNSMASQ_SET_PATH: &str = "/tmp/dnsmasq.d/sqm-npu-sets.conf";

fn read_qos_status(io: &dyn CtlIo) -> Result<Box<zte_npu_qos_status>, i32> {
    let mut qst = box_zeroed::<zte_npu_qos_status>();
    qst.version = ZTE_NPU_CTL_VERSION;
    io.ctl_call(
        ZTE_NPU_CTL_IOC_GET_QOS_STATUS,
        &mut *qst as *mut _ as *mut c_void,
        false,
    )?;
    Ok(qst)
}

fn read_sqm_snap(io: &dyn CtlIo) -> Result<Box<zte_npu_sqm_snap_req>, i32> {
    let mut snap = box_zeroed::<zte_npu_sqm_snap_req>();
    snap.version = ZTE_NPU_CTL_VERSION;
    io.ctl_call(
        ZTE_NPU_CTL_IOC_SQM_SNAP,
        &mut *snap as *mut _ as *mut c_void,
        false,
    )?;
    Ok(snap)
}

fn read_queue_split(io: &dyn CtlIo) -> Result<bool, i32> {
    Ok(read_qos_status(io)?.flags & ZTE_NPU_QOS_F_QUEUE_SPLIT != 0)
}

fn set_queue_split(io: &dyn CtlIo, enabled: bool) -> Result<(), i32> {
    let mut fl = zte_npu_qos_op_req {
        version: ZTE_NPU_CTL_VERSION,
        op: ZTE_NPU_QOS_OP_SET_FLAGS,
        flags_mask: ZTE_NPU_QOS_F_QUEUE_SPLIT,
        flags_val: if enabled { ZTE_NPU_QOS_F_QUEUE_SPLIT } else { 0 },
        ..Default::default()
    };
    io.ctl_call(
        ZTE_NPU_CTL_IOC_QOS_OP,
        &mut fl as *mut _ as *mut c_void,
        true,
    )?;
    if read_queue_split(io)? != enabled {
        io.write_stderr("sqm-npu-ctl: queue_split readback mismatch\n");
        return Err(EIO);
    }
    Ok(())
}

fn replace_oaf_rules(io: &dyn CtlIo, cmds: &str, has_rules: bool) -> Result<(), i32> {
    // The kernel only supports abort before commit. Keep the old rules live
    // until the new split flag has been written and read back successfully.
    let stage = cmds.strip_suffix("oaf commit\n").ok_or(EINVAL)?;
    let old_split = read_queue_split(io)?;
    let _ = read_sqm_snap(io)?;
    io.sqm_cmd(stage)?;
    let commit = set_queue_split(io, has_rules).and_then(|_| io.sqm_cmd("oaf commit\n"));
    if let Err(e) = commit {
        if io.sqm_cmd("oaf abort\n").is_err() {
            io.write_stderr("sqm-npu-ctl: OAF abort failed\n");
        }
        if read_queue_split(io) != Ok(old_split) && set_queue_split(io, old_split).is_err() {
            io.write_stderr("sqm-npu-ctl: queue_split rollback failed\n");
        }
        return Err(e);
    }

    let snap = read_sqm_snap(io)?;
    let active = snap.domain_rules != 0 || snap.sig_rules != 0;
    if active != has_rules || read_queue_split(io)? != active {
        // Commit is irreversible. Align the flag with the actual live table.
        io.write_stderr("sqm-npu-ctl: OAF post-commit readback mismatch\n");
        set_queue_split(io, active)?;
        return Err(EIO);
    }
    Ok(())
}

fn verify_applied_state(io: &dyn CtlIo, expect_smart: bool, expect_split: bool) -> bool {
    let qst = match read_qos_status(io) {
        Ok(q) => q,
        Err(e) => {
            io.write_stderr(&format!(
                "sqm-npu-ctl: apply readback qos status failed: {}\n",
                errno_desc(e)
            ));
            return false;
        }
    };
    let snap = match read_sqm_snap(io) {
        Ok(s) => s,
        Err(e) => {
            io.write_stderr(&format!(
                "sqm-npu-ctl: apply readback classifier snapshot failed: {}\n",
                errno_desc(e)
            ));
            return false;
        }
    };
    let hw_ok = (qst.flags & ZTE_NPU_QOS_F_SQM_ENABLED) != 0
        && (qst.flags & ZTE_NPU_QOS_F_POLICE_ENABLED) != 0
        && ((qst.flags & ZTE_NPU_QOS_F_QUEUE_SPLIT) != 0) == expect_split;
    if !hw_ok {
        io.write_stderr(&format!(
            "sqm-npu-ctl: apply hardware flags readback mismatch (flags=0x{:x}, expect_split={})\n",
            qst.flags, expect_split
        ));
        return false;
    }
    let cls_enabled = snap.enabled != 0;
    let cls_rules = snap.domain_rules.saturating_add(snap.sig_rules) > 0;
    if cls_enabled != expect_smart || cls_rules != expect_split {
        io.write_stderr(&format!(
            "sqm-npu-ctl: apply classifier readback mismatch (enabled={}, expect_smart={}, domains={}, sigs={}, expect_split={})\n",
            cls_enabled, expect_smart, snap.domain_rules, snap.sig_rules, expect_split
        ));
        return false;
    }
    true
}

fn verify_stopped_state(io: &dyn CtlIo) -> bool {
    let qst = match read_qos_status(io) {
        Ok(q) => q,
        Err(e) => {
            io.write_stderr(&format!(
                "sqm-npu-ctl: stop readback qos status failed: {}\n",
                errno_desc(e)
            ));
            return false;
        }
    };
    let snap = match read_sqm_snap(io) {
        Ok(s) => s,
        Err(e) => {
            io.write_stderr(&format!(
                "sqm-npu-ctl: stop readback classifier snapshot failed: {}\n",
                errno_desc(e)
            ));
            return false;
        }
    };
    let active_mask =
        ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_POLICE_ENABLED | ZTE_NPU_QOS_F_QUEUE_SPLIT;
    if (qst.flags & active_mask) != 0
        || snap.enabled != 0
        || qst.shaper_count != 0
        || qst.sched_count != 0
    {
        io.write_stderr(&format!(
            "sqm-npu-ctl: stop readback mismatch (flags=0x{:x}, classifier_enabled={}, shapers={}, schedulers={})\n",
            qst.flags, snap.enabled, qst.shaper_count, qst.sched_count
        ));
        return false;
    }
    true
}

fn clear_staged_qos_ports(io: &dyn CtlIo, wan_phys: &str, lan_ports: &[String]) {
    if !wan_phys.is_empty() {
        let mut rop = zte_npu_qos_op_req {
            version: ZTE_NPU_CTL_VERSION,
            op: ZTE_NPU_QOS_OP_CLEAR_SHAPER,
            queue: 8,
            ..Default::default()
        };
        copy_str_to_buf(&mut rop.ifname, wan_phys);
        let _ = io.ctl_call(
            ZTE_NPU_CTL_IOC_QOS_OP,
            &mut rop as *mut _ as *mut c_void,
            true,
        );
        rop.queue = 0;
        let _ = io.ctl_call(
            ZTE_NPU_CTL_IOC_QOS_OP,
            &mut rop as *mut _ as *mut c_void,
            true,
        );
        rop.op = ZTE_NPU_QOS_OP_CLEAR_SCHED;
        let _ = io.ctl_call(
            ZTE_NPU_CTL_IOC_QOS_OP,
            &mut rop as *mut _ as *mut c_void,
            true,
        );
    }
    for lp in lan_ports {
        let mut rop = zte_npu_qos_op_req {
            version: ZTE_NPU_CTL_VERSION,
            op: ZTE_NPU_QOS_OP_CLEAR_SHAPER,
            queue: 8,
            ..Default::default()
        };
        copy_str_to_buf(&mut rop.ifname, lp);
        let _ = io.ctl_call(
            ZTE_NPU_CTL_IOC_QOS_OP,
            &mut rop as *mut _ as *mut c_void,
            true,
        );
        rop.op = ZTE_NPU_QOS_OP_CLEAR_SCHED;
        let _ = io.ctl_call(
            ZTE_NPU_CTL_IOC_QOS_OP,
            &mut rop as *mut _ as *mut c_void,
            true,
        );
    }
}

fn reconcile_orphan_mac_policers(io: &dyn CtlIo, doc: &UciDoc, skip_macs: &[[u8; 6]]) {
    let mut resp = box_zeroed::<zte_npu_clients_resp>();
    let cl_doc = UciDoc::load(io, "/etc/config/client_limits").ok();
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
            if skip_macs.iter().any(|m| m == &ce.mac) {
                continue;
            }
            let (sup_k, sdn_k) = find_static_host_limit(doc, &ce.mac);
            let mut want_up = (sup_k as u64) * 125;
            let mut want_dn = (sdn_k as u64) * 125;
            if want_up == 0 && want_dn == 0 {
                if let Some(ref cl) = cl_doc {
                    let (u, d) = find_client_limit_entry(cl, &ce.mac);
                    want_up = u;
                    want_dn = d;
                }
            }
            if ce.upload_bps != want_up || ce.download_bps != want_dn {
                let mut creq = zte_npu_client_req {
                    mac: ce.mac,
                    upload_bps: want_up,
                    download_bps: want_dn,
                    ..Default::default()
                };
                let _ = io.ctl_call(
                    ZTE_NPU_CTL_IOC_SET_CLIENT,
                    &mut creq as *mut _ as *mut c_void,
                    true,
                );
            }
        }
    }
}

fn sync_mac_policy_collect_and_apply_policers(
    io: &dyn CtlIo,
    doc: &UciDoc,
    eff: &[EffMacPol],
) {
    let cl_doc = UciDoc::load(io, "/etc/config/client_limits").ok();
    let mut eff_rates: Vec<(u64, u64)> = Vec::with_capacity(eff.len());
    let mut skip_macs: Vec<[u8; 6]> = Vec::with_capacity(eff.len());
    let mut need_mac_flag = false;

    for e in eff {
        skip_macs.push(e.mac);
        let (up_bps, dn_bps) = if e.act == 2 {
            ((e.up_k as u64) * 125, (e.dn_k as u64) * 125)
        } else {
            let (up_k, dn_k) = find_static_host_limit(doc, &e.mac);
            let mut u = (up_k as u64) * 125;
            let mut d = (dn_k as u64) * 125;
            if u == 0 && d == 0 {
                if let Some(ref cl) = cl_doc {
                    let (cu, cd) = find_client_limit_entry(cl, &e.mac);
                    u = cu;
                    d = cd;
                }
            }
            (u, d)
        };
        eff_rates.push((up_bps, dn_bps));
        if up_bps > 0 || dn_bps > 0 {
            need_mac_flag = true;
        }
    }

    if need_mac_flag {
        let mut fl = zte_npu_qos_op_req {
            version: ZTE_NPU_CTL_VERSION,
            op: ZTE_NPU_QOS_OP_SET_FLAGS,
            flags_mask: ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED,
            flags_val: ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED,
            ..Default::default()
        };
        if let Err(err) = io.ctl_call(
            ZTE_NPU_CTL_IOC_QOS_OP,
            &mut fl as *mut _ as *mut c_void,
            true,
        ) {
            io.write_stderr(&format!(
                "sqm-npu-ctl: enable mac_limit flag failed: {}\n",
                errno_desc(err)
            ));
        }
    }

    for (e, &(up_bps, dn_bps)) in eff.iter().zip(eff_rates.iter()) {
        let mut creq = zte_npu_client_req {
            mac: e.mac,
            upload_bps: up_bps,
            download_bps: dn_bps,
            ..Default::default()
        };
        if let Err(err) = io.ctl_call(
            ZTE_NPU_CTL_IOC_SET_CLIENT,
            &mut creq as *mut _ as *mut c_void,
            true,
        ) {
            if err != ENOENT {
                let ms = format_mac_str(&e.mac);
                io.write_stderr(&format!(
                    "sqm-npu-ctl: apply mac policer {} failed: {}\n",
                    ms,
                    errno_desc(err)
                ));
            }
        }
    }

    reconcile_orphan_mac_policers(io, doc, &skip_macs);
}

// The caller holds the policy lock. Keep the last verified WAN and scheduled
// policies verbatim: copying /etc/config here could revive a failed Apply.
pub(crate) fn update_effective_host_limit(
    io: &dyn CtlIo,
    mac: Option<&[u8; 6]>,
    replacement: &str,
) -> Result<(), i32> {
    let path = io.resolve_path(EFFECTIVE_POLICY_PATH);
    let raw = match UciDoc::read_text(&path) {
        Ok(raw) => raw,
        Err(ENOENT) => return Ok(()), // Sync already falls back to committed UCI.
        Err(e) => return Err(e),
    };
    let mut updated = String::with_capacity(raw.len());
    let mut lines = raw.split_inclusive('\n').peekable();
    while let Some(first) = lines.next() {
        let mut block = first.to_owned();
        while let Some(line) = lines.next_if(|l| l.split_whitespace().next() != Some("config")) {
            block.push_str(line);
        }
        let remove = UciDoc::parse(&block).secs.iter().any(|s| {
            s.stype == "host_limit"
                && (mac.is_none() || parse_mac_str(s.get("mac", "")).as_ref() == mac)
        });
        if !remove {
            updated.push_str(&block);
        }
    }
    if !replacement.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    updated.push_str(replacement);
    write_atomic(&path, updated.as_bytes(), false)
}

pub fn sync_mac_policy_runtime(
    io: &dyn CtlIo,
    opt_doc: Option<&UciDoc>,
    force_apply: bool,
) -> i32 {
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
    // An unsuccessful Apply can leave newer, unverified intent in /etc/config.
    // Never replace a restored runtime policy with that intent during a timer tick.
    let owned_doc;
    let doc = match UciDoc::load(io, EFFECTIVE_POLICY_PATH) {
        Ok(d) => {
            owned_doc = d;
            &owned_doc
        }
        Err(ENOENT) => match opt_doc {
            Some(d) => d,
            None => match UciDoc::load(io, SQM_UCI_PATH) {
                Ok(d) => {
                    owned_doc = d;
                    &owned_doc
                }
                Err(ENOENT) => return 0,
                Err(e) => {
                    io.write_stderr(&format!(
                        "sqm-npu-ctl: failed to read {SQM_UCI_PATH}: {}\n",
                        errno_desc(e)
                    ));
                    return 1;
                }
            },
        },
        Err(e) => {
            io.write_stderr(&format!(
                "sqm-npu-ctl: failed to read {EFFECTIVE_POLICY_PATH}: {}\n",
                errno_desc(e)
            ));
            return 1;
        }
    };

    let (tz_min, lt) = io.tz_offset_minutes();
    let cur_wday = lt.wday;
    let cur_min = lt.hour * 60 + lt.min;
    let has_host_pol = doc_has_hostname_mac_policy(doc);
    let mut leases = if has_host_pol {
        load_dhcp_leases(io, 128)
    } else {
        Vec::new()
    };
    let pols = collect_uci_mac_policies_with_leases(doc, &leases, cur_wday, cur_min);

    let wan = doc.find_named(Some("wan"), Some("wan"));
    let wan_en = wan.map(|w| w.get_bool("enabled", false)).unwrap_or(false);
    let is_smart = wan_en
        && wan
            .map(|w| !w.get("profile", "smart").eq_ignore_ascii_case("balanced"))
            .unwrap_or(false);
    if !wan_en && pols.is_empty() && !has_host_pol {
        return 0;
    }

    let (eff, has_block) = dedup_effective_mac_policies(&pols);
    let arps = if has_block {
        load_arp_table(io, 128)
    } else {
        Vec::new()
    };
    if has_block && !has_host_pol {
        leases = load_dhcp_leases(io, 128);
    }
    let neigh6 = if has_block {
        load_ipv6_neigh(io, 128)
    } else {
        Vec::new()
    };
    let (nh_sum, nh_xor) = if has_block {
        compute_blocked_neigh_sig(&eff, &arps, &leases, &neigh6)
    } else {
        (0, 0)
    };

    let sig_buf = build_mac_guard_sig(tz_min, nh_sum, nh_xor, &eff, &pols);
    let st_path = io.resolve_path(MAC_GUARD_STATE_PATH);
    if !force_apply {
        if let Ok(old) = fs::read(&st_path) {
            if old.len() <= 131_072 && old == sig_buf.as_bytes() {
                return 0;
            }
        }
    }

    let mut sync_ok = true;

    // 1. Sync kernel timezone offset & MAC L7/time rules
    {
        let mut kb = String::with_capacity(1024);
        let _ = write!(kb, "config tz_offset_min={tz_min}\nmac-policy clear\n");
        for p in &pols {
            if !is_smart && p.action != 1 {
                continue;
            }
            emit_kernel_mac_policy_line(&mut kb, p);
        }
        if io.sqm_cmd(&kb).is_err() {
            sync_ok = false;
        }
    }

    // 2. Apply MAC policers & clear orphans
    sync_mac_policy_collect_and_apply_policers(io, doc, &eff);

    // 3. Single-transaction atomic flush + add on nftables MAC sets
    if io.root_prefix().is_some() || io.path_executable("/usr/sbin/nft") {
        let mut nb = String::with_capacity(1024);
        nb.push_str(
            "flush set inet zte_sqm zte_mac_block\n\
             flush set inet zte_sqm zte_block_ip4\n\
             flush set inet zte_sqm zte_block_ip6\n\
             flush set inet zte_sqm zte_mac_noquic\n\
             flush set inet zte_sqm zte_mac_nodoh\n",
        );
        if is_smart {
            nb.push_str("flush set inet zte_sqm zte_mac_vip\n");
        }
        append_mac_nft_set_elements(&mut nb, &eff, &arps, &leases, &neigh6, is_smart);
        if io
            .exec_pipe_stdin(&["/usr/sbin/nft", "-f", "-"], nb.as_bytes())
            .is_err()
        {
            sync_ok = false;
        }
    }

    if sync_ok {
        let _ = write_atomic(&st_path, sig_buf.as_bytes(), false);
        0
    } else {
        1
    }
}

fn sync_dnsmasq_sets(io: &dyn CtlIo, enable_dns: bool, dnsmasq_rules: Option<&str>) {
    let target = io.resolve_path(DNSMASQ_SET_PATH);
    let rules = dnsmasq_rules.unwrap_or("");

    if !enable_dns || rules.is_empty() {
        if fs::remove_file(&target).is_ok()
            && io.root_prefix().is_none()
            && io.path_executable("/etc/init.d/dnsmasq")
        {
            let _ = io.exec_capture(&["/etc/init.d/dnsmasq", "reload"]);
        }
        return;
    }

    if io.root_prefix().is_none() && io.path_executable("/usr/sbin/dnsmasq") {
        let has_nftset = io
            .exec_capture(&["/usr/sbin/dnsmasq", "-v"])
            .map(|out| out.contains(" nftset"))
            .unwrap_or(false);
        if !has_nftset {
            let _ = fs::remove_file(&target);
            return;
        }
    }

    if let Ok(old) = fs::read(&target) {
        if old == rules.as_bytes() {
            return;
        }
    }

    if write_atomic(&target, rules.as_bytes(), false).is_err() {
        return;
    }

    if io.root_prefix().is_none() && io.path_executable("/etc/init.d/dnsmasq") {
        let _ = io.exec_capture(&["/etc/init.d/dnsmasq", "reload"]);
    }
}

pub fn cmd_oaf_reload(io: &dyn CtlIo) -> i32 {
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
    cmd_oaf_reload_locked(io)
}

fn cmd_oaf_reload_locked(io: &dyn CtlIo) -> i32 {
    let doc = match UciDoc::load(io, SQM_UCI_PATH) {
        Ok(d) => d,
        Err(ENOENT) => UciDoc::default(),
        Err(e) => {
            io.write_stderr(&format!(
                "sqm-npu-ctl: failed to read {SQM_UCI_PATH}: {}\n",
                errno_desc(e)
            ));
            return 1;
        }
    };
    let smart = doc.find_named(Some("wan"), Some("wan")).filter(|wan| {
        wan.get_bool("enabled", false)
            && !wan.get("profile", "smart").eq_ignore_ascii_case("balanced")
    });
    let Some(wan) = smart else {
        if let Err(e) = replace_oaf_rules(io, "oaf begin\noaf commit\n", false) {
            io.write_stderr(&format!(
                "sqm-npu-ctl: clear OAF rules and queue_split failed: {}\n",
                errno_desc(e)
            ));
            return 1;
        }
        // Refresh the display catalog without activating any custom rules.
        let mut dummy = String::new();
        let _ = oaf_build_sqm_cmds(io, None, false, None, true, &mut dummy, None);
        unsafe { secure_zero(dummy.as_bytes_mut()) };
        sync_dnsmasq_sets(io, false, None);
        return 0;
    };

    let root = io.root_prefix().map(Path::new);
    let mut built = match build_staged_sqm_cmds_with_root(
        root,
        None,
        wan.get_bool("enable_oaf_sigs", true),
        None,
        wan.get_bool("enable_custom_oaf", true),
        false, // Do not publish the candidate app catalog before commit.
    ) {
        Ok(built) => built,
        Err(e) => {
            io.write_stderr(&format!(
                "sqm-npu-ctl: OAF rule build failed: {}\n",
                errno_desc(oaf_error_to_errno(e))
            ));
            return 1;
        }
    };
    let stats = &built.stats;
    let has_rules = stats.db_domains != 0
        || stats.db_sigs != 0
        || stats.custom_domains != 0
        || stats.custom_sigs != 0;
    let result = replace_oaf_rules(io, &built.cmd_text, has_rules);
    unsafe { secure_zero(built.cmd_text.as_bytes_mut()) };
    if let Err(e) = result {
        io.write_stderr(&format!(
            "sqm-npu-ctl: staged OAF reload and queue_split failed: {}\n",
            errno_desc(e)
        ));
        return 1;
    }
    built.catalog.save_tmpfs(root);
    sync_dnsmasq_sets(
        io,
        wan.get_bool("enable_dns_sets", true),
        Some(&built.dnsmasq_text),
    );
    0
}

fn reapply_saved_host_limits(io: &dyn CtlIo, doc: &UciDoc) {
    let mut any = false;
    for s in &doc.secs {
        if s.stype != "host_limit" {
            continue;
        }
        let Some(mac) = parse_mac_str(s.get("mac", "")) else {
            continue;
        };
        let up_k = s.get_u32("up_kbps", 0);
        let dn_k = s.get_u32("down_kbps", 0);
        if up_k == 0 && dn_k == 0 {
            continue;
        }
        if !any {
            let mut fl = zte_npu_qos_op_req {
                version: ZTE_NPU_CTL_VERSION,
                op: ZTE_NPU_QOS_OP_SET_FLAGS,
                flags_mask: ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED,
                flags_val: ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED,
                ..Default::default()
            };
            if let Err(err) = io.ctl_call(
                ZTE_NPU_CTL_IOC_QOS_OP,
                &mut fl as *mut _ as *mut c_void,
                true,
            ) {
                io.write_stderr(&format!(
                    "sqm-npu-ctl: enable mac_limit flag failed: {}\n",
                    errno_desc(err)
                ));
            }
            any = true;
        }
        let mut creq = zte_npu_client_req {
            mac,
            upload_bps: (up_k as u64) * 125,
            download_bps: (dn_k as u64) * 125,
            ..Default::default()
        };
        if let Err(err) = io.ctl_call(
            ZTE_NPU_CTL_IOC_SET_CLIENT,
            &mut creq as *mut _ as *mut c_void,
            true,
        ) {
            if err != ENOENT {
                io.write_stderr(&format!(
                    "sqm-npu-ctl: reapply host_limit {} failed: {}\n",
                    format_mac_str(&mac),
                    errno_desc(err)
                ));
            }
        }
    }
}

pub fn cmd_stop_policy(io: &dyn CtlIo) -> i32 {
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
    cmd_stop_policy_locked(io)
}

fn cmd_stop_policy_locked(io: &dyn CtlIo) -> i32 {
    let mut err = 0i32;

    {
        let _lock = hist_lock_acquire(io);
        let _ = cmd_hist_flush(io, true, false, false);
        let _ = fs::remove_file(io.resolve_path(SQM_HIST_FLAG_PATH));
    }

    let _ = fs::remove_file(io.resolve_path(AUTORATE_ARGS_PATH));
    let _ = fs::remove_file(io.resolve_path(AUTORATE_STATE_PATH));
    let _ = fs::remove_file(io.resolve_path(MAC_GUARD_FLAG_PATH));
    let _ = fs::remove_file(io.resolve_path(MAC_GUARD_STATE_PATH));
    sync_dnsmasq_sets(io, false, None);

    if io.root_prefix().is_some() || io.path_executable("/usr/sbin/nft") {
        let del_nft = b"table inet zte_sqm\ndelete table inet zte_sqm\n";
        if let Err(e) = io.exec_pipe_stdin(&["/usr/sbin/nft", "-f", "-"], del_nft) {
            io.write_stderr(&format!(
                "sqm-npu-ctl: delete nft table failed: {}\n",
                errno_desc(e)
            ));
            err = 1;
        }
    }

    if let Err(e) = io.sqm_cmd("mac-policy clear\nflow-cap clear\nenable 0\n") {
        io.write_stderr(&format!(
            "sqm-npu-ctl: stop kernel classifier failed: {}\n",
            errno_desc(e)
        ));
        err = 1;
    }

    match read_qos_status(io) {
        Ok(qst) => {
            let scnt = (qst.shaper_count as usize).min(ZTE_NPU_QOS_MAX_SHAPERS);
            for sh in &qst.shapers[..scnt] {
                let mut op = zte_npu_qos_op_req {
                    version: ZTE_NPU_CTL_VERSION,
                    op: ZTE_NPU_QOS_OP_CLEAR_SHAPER,
                    queue: sh.queue,
                    ifname: sh.ifname,
                    ..Default::default()
                };
                if let Err(e) = io.ctl_call(
                    ZTE_NPU_CTL_IOC_QOS_OP,
                    &mut op as *mut _ as *mut c_void,
                    true,
                ) {
                    if e != ENOENT {
                        io.write_stderr(&format!(
                            "sqm-npu-ctl: clear shaper {} failed: {}\n",
                            cstr_from_buf(&sh.ifname),
                            errno_desc(e)
                        ));
                        err = 1;
                    }
                }
            }
            let sccnt = (qst.sched_count as usize).min(ZTE_NPU_QOS_MAX_SCHEDS);
            for sc in &qst.scheds[..sccnt] {
                let mut op = zte_npu_qos_op_req {
                    version: ZTE_NPU_CTL_VERSION,
                    op: ZTE_NPU_QOS_OP_CLEAR_SCHED,
                    ifname: sc.ifname,
                    ..Default::default()
                };
                if let Err(e) = io.ctl_call(
                    ZTE_NPU_CTL_IOC_QOS_OP,
                    &mut op as *mut _ as *mut c_void,
                    true,
                ) {
                    if e != ENOENT {
                        io.write_stderr(&format!(
                            "sqm-npu-ctl: clear sched {} failed: {}\n",
                            cstr_from_buf(&sc.ifname),
                            errno_desc(e)
                        ));
                        err = 1;
                    }
                }
            }
        }
        Err(e) => {
            io.write_stderr(&format!(
                "sqm-npu-ctl: stop read qos status failed: {}\n",
                errno_desc(e)
            ));
            err = 1;
        }
    }

    let mut fl = zte_npu_qos_op_req {
        version: ZTE_NPU_CTL_VERSION,
        op: ZTE_NPU_QOS_OP_SET_FLAGS,
        flags_mask: ZTE_NPU_QOS_F_SQM_ENABLED
            | ZTE_NPU_QOS_F_POLICE_ENABLED
            | ZTE_NPU_QOS_F_QUEUE_SPLIT,
        flags_val: 0,
        ..Default::default()
    };
    if let Err(e) = io.ctl_call(
        ZTE_NPU_CTL_IOC_QOS_OP,
        &mut fl as *mut _ as *mut c_void,
        true,
    ) {
        io.write_stderr(&format!(
            "sqm-npu-ctl: clear qos flags failed: {}\n",
            errno_desc(e)
        ));
        err = 1;
    }

    if err != 0 || !verify_stopped_state(io) {
        return 1;
    }
    // Keep the last verified policy until shutdown itself has been verified.
    if let Err(e) = fs::remove_file(io.resolve_path(EFFECTIVE_POLICY_PATH)) {
        if e.kind() != std::io::ErrorKind::NotFound {
            io.write_stderr(&format!("sqm-npu-ctl: remove effective policy failed: {e}\n"));
            return 1;
        }
    }
    0
}

struct ApplyOutcome {
    ok: bool,
    mutated: bool,
    wan_phys: String,
    lan_ports: Vec<String>,
    autorate_args: Option<String>,
}

fn apply_enabled_policy_once(
    io: &dyn CtlIo,
    doc: &UciDoc,
    was_nf_sqm_enabled: bool,
) -> ApplyOutcome {
    let Some(wan) = doc.find_named(Some("wan"), Some("wan")) else {
        return ApplyOutcome {
            ok: false,
            mutated: false,
            wan_phys: String::new(),
            lan_ports: Vec::new(),
            autorate_args: None,
        };
    };

    let mut wreq = collect_wan_phys_ports(io);

    let mut cfg_wan = wan.get("wan_ifname", "");
    if !cfg_wan.is_empty() && cfg_wan != "auto" {
        if !valid_ifname(cfg_wan) || is_companion_internal_port(io, cfg_wan) {
            io.write_stderr(&format!(
                "sqm-npu-ctl: invalid wan_ifname '{cfg_wan}', falling back to auto\n"
            ));
            cfg_wan = "auto";
        }
    }

    let first_wreq = if wreq.count > 0 {
        let s = cstr_from_buf(&wreq.ifnames[0]);
        if valid_ifname(s) {
            Some(s.to_string())
        } else {
            None
        }
    } else {
        None
    };

    let (wan_l3, wan_phys) = if !cfg_wan.is_empty() && cfg_wan != "auto" {
        let l3 = cfg_wan.to_string();
        let mut phys = cfg_wan.split('.').next().unwrap_or(cfg_wan).to_string();
        if phys.starts_with("pppoe-") {
            if let Some(ref fw) = first_wreq {
                phys = fw.clone();
            }
        }
        (l3, phys)
    } else if let Some(ref fw) = first_wreq {
        (fw.clone(), fw.clone())
    } else {
        ("auto".to_string(), "wan".to_string())
    };

    let params = compute_apply_params(wan);
    let strict_q0 = params.is_smart && wan.get_bool("strict_q0", false);
    let (weights, _) = parse_weights_str(wan.get_opt("wan_weights"));
    let lan_ports = collect_lan_shaper_ports(io, &wan_phys, &wreq);

    // 0. Pure preparation BEFORE mutating hardware shapers, kernel classifier, or nftables
    let (tz_min, lt) = io.tz_offset_minutes();
    let has_host_pol = doc_has_hostname_mac_policy(doc);
    let pre_leases = if has_host_pol {
        load_dhcp_leases(io, 128)
    } else {
        Vec::new()
    };
    let pols = collect_uci_mac_policies_with_leases(doc, &pre_leases, lt.wday, lt.hour * 60 + lt.min);
    let (eff, has_block) = dedup_effective_mac_policies(&pols);

    let en_oaf = params.is_smart && wan.get_bool("enable_oaf_sigs", true);
    let en_cust = params.is_smart && wan.get_bool("enable_custom_oaf", true);
    let en_dns = params.is_smart && wan.get_bool("enable_dns_sets", true);
    let mut dns_buf = String::with_capacity(4096);
    let mut oaf_cmd = String::with_capacity(4096);

    let oaf_rules = match oaf_build_sqm_cmds(
        io,
        None,
        en_oaf,
        None,
        en_cust,
        &mut oaf_cmd,
        Some(&mut dns_buf),
    ) {
        Ok(stats) => stats
            .db_domains
            .saturating_add(stats.db_sigs)
            .saturating_add(stats.custom_domains)
            .saturating_add(stats.custom_sigs),
        Err(oaf_err) => {
            unsafe { secure_zero(oaf_cmd.as_bytes_mut()) };
            io.write_stderr(&format!(
                "sqm-npu-ctl: OAF rule build failed ({}), preserving active kernel DPI rules\n",
                errno_desc(oaf_err)
            ));
            return ApplyOutcome {
                ok: false,
                mutated: false,
                wan_phys,
                lan_ports,
                autorate_args: None,
            };
        }
    };

    let stage_enabled_zero = !was_nf_sqm_enabled || !params.is_smart;
    let mut kcmd = {
        let mut stderr_cb = |msg: &str| io.write_stderr(msg);
        build_apply_kcmd_prefix(
            doc,
            wan,
            &params,
            &wan_l3,
            tz_min,
            &pols,
            stage_enabled_zero,
            &mut stderr_cb,
        )
    };

    let (nft_script, mac_guard_sig) = if params.is_smart || has_block || !pols.is_empty() {
        let arps = if has_block {
            load_arp_table(io, 128)
        } else {
            Vec::new()
        };
        let leases = if has_host_pol {
            pre_leases
        } else if has_block {
            load_dhcp_leases(io, 128)
        } else {
            Vec::new()
        };
        let neigh6 = if has_block {
            load_ipv6_neigh(io, 128)
        } else {
            Vec::new()
        };
        let (nh_sum, nh_xor) = if has_block {
            compute_blocked_neigh_sig(&eff, &arps, &leases, &neigh6)
        } else {
            (0, 0)
        };
        let mut stderr_cb = |msg: &str| io.write_stderr(msg);
        let nb = build_nft_table(
            Some(doc),
            Some(wan),
            params.is_smart,
            &eff,
            &arps,
            &leases,
            &neigh6,
            &mut stderr_cb,
        );
        let sig_buf = build_mac_guard_sig(tz_min, nh_sum, nh_xor, &eff, &pols);
        (Some(nb), Some(sig_buf))
    } else {
        (None, None)
    };

    // 1. Sync WAN ports and stage WAN upload shaper, Q0 safety cap, and Q0..Q7 scheduler
    let mut err = 0i32;
    let _ = io.ctl_call(
        ZTE_NPU_CTL_IOC_SYNC_WAN_PORTS,
        &mut wreq as *mut _ as *mut c_void,
        true,
    );

    if !wan_phys.is_empty() {
        let mut op = zte_npu_qos_op_req {
            version: ZTE_NPU_CTL_VERSION,
            queue: 8,
            ..Default::default()
        };
        copy_str_to_buf(&mut op.ifname, &wan_phys);

        if params.upload > 0 {
            op.op = ZTE_NPU_QOS_OP_SET_SHAPER;
            op.rate_kbps = params.upload;
            if let Err(rc) = io.ctl_call(
                ZTE_NPU_CTL_IOC_QOS_OP,
                &mut op as *mut _ as *mut c_void,
                true,
            ) {
                io.write_stderr(&format!(
                    "sqm-npu-ctl: wan shaper {} ({} kbps) failed: {}\n",
                    wan_phys,
                    params.upload,
                    errno_desc(rc)
                ));
                err = 1;
            }
            let q0_pct = wan.get_u32("q0_cap_percent", 25).min(100);
            let q0_kbps = ((params.upload as u64 * q0_pct as u64) / 100) as u32;
            if err == 0 && params.is_smart && q0_kbps >= 64 {
                op.queue = 0;
                op.rate_kbps = q0_kbps;
                if let Err(rc) = io.ctl_call(
                    ZTE_NPU_CTL_IOC_QOS_OP,
                    &mut op as *mut _ as *mut c_void,
                    true,
                ) {
                    io.write_stderr(&format!(
                        "sqm-npu-ctl: wan q0 cap {} ({} kbps) failed: {}\n",
                        wan_phys,
                        q0_kbps,
                        errno_desc(rc)
                    ));
                    err = 1;
                }
            } else if err == 0 {
                op.op = ZTE_NPU_QOS_OP_CLEAR_SHAPER;
                op.queue = 0;
                let _ = io.ctl_call(
                    ZTE_NPU_CTL_IOC_QOS_OP,
                    &mut op as *mut _ as *mut c_void,
                    true,
                );
            }
        } else {
            op.op = ZTE_NPU_QOS_OP_CLEAR_SHAPER;
            let _ = io.ctl_call(
                ZTE_NPU_CTL_IOC_QOS_OP,
                &mut op as *mut _ as *mut c_void,
                true,
            );
            op.queue = 0;
            let _ = io.ctl_call(
                ZTE_NPU_CTL_IOC_QOS_OP,
                &mut op as *mut _ as *mut c_void,
                true,
            );
        }

        if err == 0 {
            let mut sop = zte_npu_qos_op_req {
                version: ZTE_NPU_CTL_VERSION,
                op: ZTE_NPU_QOS_OP_SET_SCHED,
                strict_queue: if strict_q0 { 0 } else { 8 },
                weights: if params.is_smart { weights } else { [4096; 8] },
                ..Default::default()
            };
            copy_str_to_buf(&mut sop.ifname, &wan_phys);
            if let Err(rc) = io.ctl_call(
                ZTE_NPU_CTL_IOC_QOS_OP,
                &mut sop as *mut _ as *mut c_void,
                true,
            ) {
                io.write_stderr(&format!(
                    "sqm-npu-ctl: wan sched {} failed: {}\n",
                    wan_phys,
                    errno_desc(rc)
                ));
                err = 1;
            }
        }
    }

    // 2. Stage LAN downstream shapers & Q0..Q7 schedulers
    for lp in &lan_ports {
        if err != 0 {
            break;
        }
        let mut op = zte_npu_qos_op_req {
            version: ZTE_NPU_CTL_VERSION,
            queue: 8,
            ..Default::default()
        };
        copy_str_to_buf(&mut op.ifname, lp);
        if params.download > 0 {
            op.op = ZTE_NPU_QOS_OP_SET_SHAPER;
            op.rate_kbps = params.download;
            if let Err(rc) = io.ctl_call(
                ZTE_NPU_CTL_IOC_QOS_OP,
                &mut op as *mut _ as *mut c_void,
                true,
            ) {
                io.write_stderr(&format!(
                    "sqm-npu-ctl: lan shaper {} ({} kbps) failed: {}\n",
                    lp,
                    params.download,
                    errno_desc(rc)
                ));
                err = 1;
                break;
            }
        } else {
            op.op = ZTE_NPU_QOS_OP_CLEAR_SHAPER;
            let _ = io.ctl_call(
                ZTE_NPU_CTL_IOC_QOS_OP,
                &mut op as *mut _ as *mut c_void,
                true,
            );
        }

        let mut sop = zte_npu_qos_op_req {
            version: ZTE_NPU_CTL_VERSION,
            op: ZTE_NPU_QOS_OP_SET_SCHED,
            strict_queue: if strict_q0 { 0 } else { 8 },
            weights: if params.is_smart { weights } else { [4096; 8] },
            ..Default::default()
        };
        copy_str_to_buf(&mut sop.ifname, lp);
        if let Err(rc) = io.ctl_call(
            ZTE_NPU_CTL_IOC_QOS_OP,
            &mut sop as *mut _ as *mut c_void,
            true,
        ) {
            io.write_stderr(&format!(
                "sqm-npu-ctl: lan sched {} failed: {}\n",
                lp,
                errno_desc(rc)
            ));
            err = 1;
            break;
        }
    }

    // 3. Apply kernel SQM config + staged OAF transaction (`oaf begin` ... `oaf commit`)
    if err == 0 {
        if let Err(rc) = io.sqm_cmd(&kcmd) {
            io.write_stderr(&format!(
                "sqm-npu-ctl: kernel sqm config failed: {}\n",
                errno_desc(rc)
            ));
            err = 1;
        }
    }
    unsafe { secure_zero(kcmd.as_bytes_mut()) };

    if err == 0 && !oaf_cmd.is_empty() {
        if let Err(rc) = io.sqm_cmd(&oaf_cmd) {
            io.write_stderr(&format!(
                "sqm-npu-ctl: kernel OAF staged commit failed: {}\n",
                errno_desc(rc)
            ));
            err = 1;
        }
    }
    unsafe { secure_zero(oaf_cmd.as_bytes_mut()) };

    // 4. Single-transaction atomic `nft -f -`
    let gf_path = io.resolve_path(MAC_GUARD_FLAG_PATH);
    let hf_path = io.resolve_path(SQM_HIST_FLAG_PATH);
    let (hist_enabled, hist_flush_min, hist_retain_days) = hist_load_uci_cfg(io, Some(doc));

    if err == 0 {
        if let Some(ref nb) = nft_script {
            if io.root_prefix().is_some() || io.path_executable("/usr/sbin/nft") {
                if let Err(rc) = io.exec_pipe_stdin(&["/usr/sbin/nft", "-f", "-"], nb.as_bytes()) {
                    io.write_stderr(&format!(
                        "sqm-npu-ctl: nft apply failed: {}\n",
                        errno_desc(rc)
                    ));
                    err = 1;
                }
            }
        } else if io.root_prefix().is_some() || io.path_executable("/usr/sbin/nft") {
            let del_nft = b"table inet zte_sqm\ndelete table inet zte_sqm\n";
            if let Err(rc) = io.exec_pipe_stdin(&["/usr/sbin/nft", "-f", "-"], del_nft) {
                io.write_stderr(&format!(
                    "sqm-npu-ctl: nft delete failed: {}\n",
                    errno_desc(rc)
                ));
                err = 1;
            }
        }
    }

    // 5. Activate nf_sqm classifier (in smart mode), program NPU hardware flags, and verify readback
    if err == 0 {
        if params.is_smart {
            if let Err(rc) = io.sqm_cmd("enable 1\n") {
                io.write_stderr(&format!(
                    "sqm-npu-ctl: enable nf_sqm failed: {}\n",
                    errno_desc(rc)
                ));
                err = 1;
            }
        }
        if err == 0 {
            let want_split = params.is_smart && oaf_rules > 0;
            let mut flags_val = ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_POLICE_ENABLED;
            if want_split {
                flags_val |= ZTE_NPU_QOS_F_QUEUE_SPLIT;
            }
            let mut fl = zte_npu_qos_op_req {
                version: ZTE_NPU_CTL_VERSION,
                op: ZTE_NPU_QOS_OP_SET_FLAGS,
                flags_mask: ZTE_NPU_QOS_F_SQM_ENABLED
                    | ZTE_NPU_QOS_F_POLICE_ENABLED
                    | ZTE_NPU_QOS_F_QUEUE_SPLIT,
                flags_val,
                ..Default::default()
            };
            if let Err(rc) = io.ctl_call(
                ZTE_NPU_CTL_IOC_QOS_OP,
                &mut fl as *mut _ as *mut c_void,
                true,
            ) {
                io.write_stderr(&format!(
                    "sqm-npu-ctl: enable qos flags failed: {}\n",
                    errno_desc(rc)
                ));
                err = 1;
            } else if !verify_applied_state(io, params.is_smart, want_split) {
                err = 1;
            }
        }
    }

    if err != 0 {
        return ApplyOutcome {
            ok: false,
            mutated: true,
            wan_phys,
            lan_ports,
            autorate_args: None,
        };
    }

    // 6. Post-commit side effects: persistent MAC host limits, policers, dnsmasq sets, runtime flags
    reapply_saved_host_limits(io, doc);
    if params.is_smart || !pols.is_empty() {
        sync_mac_policy_collect_and_apply_policers(io, doc, &eff);
    } else {
        reconcile_orphan_mac_policers(io, doc, &[]);
    }

    if let Some(ref sig_buf) = mac_guard_sig {
        let _ = write_atomic(
            &io.resolve_path(MAC_GUARD_STATE_PATH),
            sig_buf.as_bytes(),
            false,
        );
    }

    if params.is_smart {
        sync_dnsmasq_sets(io, en_dns, Some(&dns_buf));
    } else {
        sync_dnsmasq_sets(io, false, None);
    }

    if (params.is_smart || has_block) && (!pols.is_empty() || has_host_pol) {
        write_small_file(&gf_path, &format!("{}\n", pols.len().max(1)));
    } else {
        let _ = fs::remove_file(&gf_path);
    }

    if params.is_smart && hist_enabled {
        write_small_file(&hf_path, &format!("{hist_flush_min} {hist_retain_days}\n"));
    } else {
        let _ = fs::remove_file(&hf_path);
    }

    let autorate_args = build_autorate_args_content(wan, &params, &wan_phys, &lan_ports);

    ApplyOutcome {
        ok: true,
        mutated: true,
        wan_phys,
        lan_ports,
        autorate_args,
    }
}

pub fn cmd_apply_policy(io: &dyn CtlIo, notify_procd: bool) -> i32 {
    let policy_lock = match acquire_policy_lock(io) {
        Ok(g) => g,
        Err(e) => {
            io.write_stderr(&format!(
                "sqm-npu-ctl: acquire policy writer lock failed: {}\n",
                errno_desc(e)
            ));
            return 1;
        }
    };
    let rc = cmd_apply_policy_locked(io);
    // A concurrent procd reload holds its service lock while waiting for this one.
    drop(policy_lock);
    if rc == 0
        && notify_procd
        && io.path_executable("/etc/init.d/sqm-npu")
        && io.root_prefix().is_none()
    {
        let _ = io.exec_capture_env(
            &["/etc/init.d/sqm-npu", "reload"],
            "SQM_NPU_SKIP_APPLY",
            "1",
        );
    }
    rc
}

fn cmd_apply_policy_locked(io: &dyn CtlIo) -> i32 {
    // Parse and snapshot the very same bytes even if UCI is committed concurrently.
    let uci_raw = match UciDoc::read_text(&io.resolve_path(SQM_UCI_PATH)) {
        Ok(text) => text,
        Err(ENOENT) => return cmd_stop_policy_locked(io),
        Err(e) => {
            io.write_stderr(&format!(
                "sqm-npu-ctl: failed to read {SQM_UCI_PATH}: {}\n",
                errno_desc(e)
            ));
            return 1;
        }
    };
    let doc = UciDoc::parse(&uci_raw);
    let enabled = doc
        .find_named(Some("wan"), Some("wan"))
        .map(|wan| wan.get_bool("enabled", false))
        .unwrap_or(false);
    if !enabled {
        let stop_rc = cmd_stop_policy_locked(io);
        if stop_rc != 0 {
            return stop_rc;
        }
        reconcile_orphan_mac_policers(io, &doc, &[]);
        reapply_saved_host_limits(io, &doc);
        return 0;
    }

    let prev_qst = read_qos_status(io).ok();
    let prev_snap = read_sqm_snap(io).ok();
    let was_sqm_enabled = prev_qst
        .as_ref()
        .map(|q| (q.flags & ZTE_NPU_QOS_F_SQM_ENABLED) != 0)
        .unwrap_or(false);
    let was_nf_sqm_enabled = prev_snap.as_ref().map(|s| s.enabled != 0).unwrap_or(false);
    let prev_effective_doc = match UciDoc::load(io, EFFECTIVE_POLICY_PATH) {
        Ok(doc) => Some(doc).filter(|d| {
            d.find_named(Some("wan"), Some("wan"))
                .map(|w| w.get_bool("enabled", false))
                .unwrap_or(false)
        }),
        Err(ENOENT) => None,
        Err(e) => {
            io.write_stderr(&format!(
                "sqm-npu-ctl: failed to read {EFFECTIVE_POLICY_PATH}: {}\n",
                errno_desc(e)
            ));
            return 1;
        }
    };

    let mut outcome = apply_enabled_policy_once(io, &doc, was_nf_sqm_enabled);
    if outcome.ok {
        if let Err(e) = write_atomic(
            &io.resolve_path(EFFECTIVE_POLICY_PATH),
            uci_raw.as_bytes(),
            false,
        ) {
            io.write_stderr(&format!(
                "sqm-npu-ctl: failed to save effective policy: {}\n",
                errno_desc(e)
            ));
            outcome.ok = false;
        }
    }
    if !outcome.ok {
        if was_sqm_enabled && !outcome.mutated {
            // Failed before any hardware/kernel/nft mutation: previous policy remains untouched.
            return 1;
        }
        if was_sqm_enabled {
            if let Some(ref prev_doc) = prev_effective_doc {
                clear_staged_qos_ports(io, &outcome.wan_phys, &outcome.lan_ports);
                let restored = apply_enabled_policy_once(io, prev_doc, false);
                if restored.ok {
                    io.write_stderr(
                        "sqm-npu-ctl: warm reapply failed; restored previous effective SQM policy\n",
                    );
                    return 1;
                }
            }
        }
        clear_staged_qos_ports(io, &outcome.wan_phys, &outcome.lan_ports);
        if cmd_stop_policy_locked(io) != 0 {
            io.write_stderr(
                "sqm-npu-ctl: fallback shutdown failed; SQM state is unverified\n",
            );
        } else if was_sqm_enabled {
            io.write_stderr(
                "sqm-npu-ctl: warm reapply failed and previous policy could not be restored; SQM placed in disabled state\n",
            );
        }
        return 1;
    }

    // 7. Refresh supervisor parameters under the policy lock, not the procd call.
    let ar_path = io.resolve_path(AUTORATE_ARGS_PATH);
    if let Some(ar_content) = outcome.autorate_args {
        write_small_file(&ar_path, &ar_content);
    } else {
        let _ = fs::remove_file(&ar_path);
    }

    0
}
