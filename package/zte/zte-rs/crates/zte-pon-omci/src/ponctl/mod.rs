// SPDX-License-Identifier: GPL-2.0-only
//! `zte-ponctl` CLI entrypoint and subcommand handlers (`ponctl.c` parity).

#![allow(dead_code)]

pub mod format;
pub mod io;

use crate::calib_bin;
use crate::ctx::{
    load_uci_cfg_or_default, scrub_factory_secrets, scrub_uci_secrets, ZTE_PON_SOCK_PATH,
};
use zte_pon_core::crypto::secure_zero;
use zte_pon_core::pon_shm::read_epon_fec;
use zte_pon_core::types::{
    enh_mode_to_str, mode_from_str, onu_state_str, parse_mac_str, parse_sn_8b,
};
use zte_pon_core::uci_cfg::load_factory_info;
use zte_pon_core::ux3326s_fttr as fttr;
use crate::os_ffi::{
    close, copy_str_to_buf, cstr_from_buf, ioctl_ptr, sleep_ms, socket, AF_INET, SOCK_DGRAM,
};
use crate::ponctl::format::{
    format_config_json, format_diag_json, format_epon_human, format_epon_json, format_l2br_human,
    format_l2br_json, format_omci_cap_human, format_omci_cap_json, format_status_human,
    format_status_json, mac_add_offset, StatusInputs,
};
use crate::ponctl::io::{
    apply_pon_netdev_mac, collect_lan_and_extra_netdevs, collect_pon_vlan_stats,
    find_pon_netdev_name, load_sysfs_extra, notify_pond_reload, open_pon_rdonly,
    persist_uci_pon_opt, query_kernel_datapath_json, query_pond_ipc, read_diag_snap,
    read_epon_info, read_first_line, read_l2br_status, read_netdev_stat, read_omci_cap,
    read_optical_telemetry, run_calib_script, send_kernel_cfg, set_iface_mac,
};
use std::fs::File;
use std::io::Write;
use zte_sys::sysfs::resolve_path;
use zte_sys::uapi_pon::{
    zte_pon_config, zte_pon_diag_snap, zte_pon_info, zte_pon_l2br_status, ZTE_PON_CFG_F_FORCE_REINIT,
    ZTE_PON_CFG_F_REREGISTER, ZTE_PON_CFG_F_SET_CRED, ZTE_PON_CFG_F_SET_MODE,
    ZTE_PON_CFG_F_SET_TUNING, ZTE_PON_CFG_F_STOP_LASER, ZTE_PON_DEV_PATH, ZTE_PON_IOC_GET_L2BR,
};

fn extract_json_u32(json: &str, key: &str) -> Option<u32> {
    let needle = format!("\"{key}\":");
    let pos = json.find(&needle)?;
    let rest = json[pos + needle.len()..].trim_start();
    let end = rest
        .bytes()
        .take_while(|b| b.is_ascii_digit())
        .count();
    if end == 0 {
        return None;
    }
    rest[..end].parse::<u32>().ok()
}

fn cmd_l2br(dev_path: &str, as_json: bool) -> i32 {
    let l2_opt = read_l2br_status(dev_path);
    if as_json {
        let default_l2 = Box::new(zte_pon_l2br_status::default());
        let (l2_ref, ok) = match l2_opt.as_deref() {
            Some(v) => (v, true),
            None => (default_l2.as_ref(), false),
        };
        println!("{}", format_l2br_json(l2_ref, ok));
        return 0;
    }
    let Some(l2) = l2_opt else {
        eprintln!("zte-ponctl: L2 bridge status unavailable on {dev_path}");
        return 1;
    };
    print!("{}", format_l2br_human(&l2, true));
    0
}

fn cmd_status_json(dev_path: &str, pon_cfg_path: &str, sock_path: &str) -> i32 {
    let mut fac = load_factory_info(false).unwrap_or_default();
    let mut ucfg = load_uci_cfg_or_default(Some(pon_cfg_path), Some("/etc/config/zte-pon"), Some(&fac));

    let mut info = zte_pon_info::default();
    let mut l2st = Box::new(zte_pon_l2br_status::default());
    let mut have_drv = false;
    let mut have_l2br = false;
    let mut fec = 0u8;

    match open_pon_rdonly(dev_path) {
        Ok((fd, drv_info)) => {
            have_drv = true;
            info = drv_info;
            fec = read_epon_fec(fd, &info);
            have_l2br = ioctl_ptr(fd, ZTE_PON_IOC_GET_L2BR, l2st.as_mut()).is_ok();
            unsafe {
                close(fd);
            }
        }
        Err(_) => {
            info.pon_mode = ucfg.pon_mode;
            info.loid_auth_status = 0xff;
        }
    }

    let ex = load_sysfs_extra(&ucfg.netdev);
    let opt = read_optical_telemetry(ucfg.i2c_bus);
    let pon_nd = read_netdev_stat(&ucfg.netdev);
    let vlans = collect_pon_vlan_stats(&ucfg.netdev, 16);

    let pond_json = query_pond_ipc(sock_path, "STATUS\n");
    let dp_json = query_pond_ipc(sock_path, "DATAPATH\n")
        .or_else(|| query_kernel_datapath_json(dev_path));

    let fttr_st = fttr::collect_status(None, None);
    let fttr_json = fttr::format_json(&fttr_st);

    let out = format_status_json(&StatusInputs {
        have_drv,
        info: &info,
        fec,
        fac: &fac,
        ucfg: &ucfg,
        ex: &ex,
        opt: &opt,
        pon_nd: &pon_nd,
        vlans: &vlans,
        pond_json: pond_json.as_deref(),
        datapath_json: dp_json.as_deref(),
        l2br: &l2st,
        have_l2br,
        fttr_json: &fttr_json,
    });
    println!("{out}");

    scrub_factory_secrets(&mut fac);
    scrub_uci_secrets(&mut ucfg);
    0
}

fn cmd_status_human(dev_path: &str, pon_cfg_path: &str, sock_path: &str) -> i32 {
    let mut fac = load_factory_info(false).unwrap_or_default();
    let mut ucfg = load_uci_cfg_or_default(Some(pon_cfg_path), Some("/etc/config/zte-pon"), Some(&fac));

    let (fd, info) = match open_pon_rdonly(dev_path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!(
                "zte-ponctl: {dev_path} unavailable ({})",
                std::io::Error::from_raw_os_error(-e)
            );
            scrub_factory_secrets(&mut fac);
            scrub_uci_secrets(&mut ucfg);
            return 1;
        }
    };
    let mut l2st = Box::new(zte_pon_l2br_status::default());
    let have_l2br = ioctl_ptr(fd, ZTE_PON_IOC_GET_L2BR, l2st.as_mut()).is_ok();
    unsafe {
        close(fd);
    }

    let ex = load_sysfs_extra(&ucfg.netdev);
    let opt = read_optical_telemetry(ucfg.i2c_bus);
    let pon_nd = read_netdev_stat(&ucfg.netdev);
    let vlans = collect_pon_vlan_stats(&ucfg.netdev, 16);
    let pond_json = query_pond_ipc(sock_path, "STATUS\n");
    let dp_json = query_pond_ipc(sock_path, "DATAPATH\n")
        .or_else(|| query_kernel_datapath_json(dev_path));

    let text = format_status_human(&StatusInputs {
        have_drv: true,
        info: &info,
        fec: 0,
        fac: &fac,
        ucfg: &ucfg,
        ex: &ex,
        opt: &opt,
        pon_nd: &pon_nd,
        vlans: &vlans,
        pond_json: pond_json.as_deref(),
        datapath_json: dp_json.as_deref(),
        l2br: &l2st,
        have_l2br,
        fttr_json: "{\"present\":false}",
    });
    print!("{text}");

    scrub_factory_secrets(&mut fac);
    scrub_uci_secrets(&mut ucfg);
    0
}

fn cmd_apply(
    dev_path: &str,
    pon_cfg_path: &str,
    sock_path: &str,
    force_reinit: bool,
    override_mode: Option<&str>,
) -> i32 {
    let mut fac = load_factory_info(false).unwrap_or_default();
    let mut ucfg = load_uci_cfg_or_default(Some(pon_cfg_path), Some("/etc/config/zte-pon"), Some(&fac));

    let mut kcfg = zte_pon_config::default();
    if !ucfg.enabled && override_mode.is_none() {
        kcfg.flags = ZTE_PON_CFG_F_STOP_LASER;
        let rc = send_kernel_cfg(dev_path, &kcfg);
        notify_pond_reload(sock_path);
        scrub_factory_secrets(&mut fac);
        scrub_uci_secrets(&mut ucfg);
        return rc;
    }

    let _ = apply_pon_netdev_mac(Some(&fac), Some(&ucfg), true);

    kcfg.pon_mode = match override_mode {
        Some(m) => mode_from_str(m),
        None => ucfg.pon_mode,
    };
    kcfg.flags = ZTE_PON_CFG_F_SET_MODE | ZTE_PON_CFG_F_SET_TUNING;
    if force_reinit {
        kcfg.flags |= ZTE_PON_CFG_F_FORCE_REINIT;
    }
    kcfg.omci_tx_mode = ucfg.omci_tx_mode;
    kcfg.omci_ik_mode = ucfg.omci_ik_mode;

    if !ucfg.sn.is_empty() {
        kcfg.flags |= ZTE_PON_CFG_F_SET_CRED;
        copy_str_to_buf(&mut kcfg.sn, &ucfg.sn);
        copy_str_to_buf(&mut kcfg.loid, &ucfg.loid);
        copy_str_to_buf(&mut kcfg.loid_passwd, &ucfg.loid_passwd);
        copy_str_to_buf(&mut kcfg.regid, &ucfg.regid);
    }

    let rc = send_kernel_cfg(dev_path, &kcfg);
    if rc == 0 {
        notify_pond_reload(sock_path);
    }

    secure_zero(&mut kcfg.loid_passwd);
    secure_zero(&mut kcfg.regid);
    scrub_factory_secrets(&mut fac);
    scrub_uci_secrets(&mut ucfg);
    rc
}

fn cmd_config(
    dev_path: &str,
    pon_cfg_path: &str,
    sock_path: &str,
    as_json: bool,
    force_reinit: bool,
) -> i32 {
    if force_reinit {
        return cmd_apply(dev_path, pon_cfg_path, sock_path, true, None);
    }
    let mut fac = load_factory_info(false).unwrap_or_default();
    let mut ucfg = load_uci_cfg_or_default(Some(pon_cfg_path), Some("/etc/config/zte-pon"), Some(&fac));
    if as_json {
        println!("{}", format_config_json(&ucfg));
    } else {
        println!(
            "enabled={}\nmode={}\nnetdev={}\nsn={}\npon_mac={}\nloid={}\nhas_loid_password={}\nhas_regid={}\nvendor_id={}\nequipment_id={}\nhw_ver={}\noperator_id={}\nomcc_ver=0x{:02x}\nenh_sec_enable={}\nenh_row_mode={}\noam_profile={}\nepon_auth_mode={}",
            u8::from(ucfg.enabled),
            ucfg.mode_str,
            ucfg.netdev,
            ucfg.sn,
            ucfg.pon_mac,
            ucfg.loid,
            u8::from(!ucfg.loid_passwd.is_empty()),
            u8::from(!ucfg.regid.is_empty()),
            ucfg.vendor_id,
            ucfg.equipment_id,
            ucfg.hw_ver,
            ucfg.operator_id,
            ucfg.omcc_ver,
            u8::from(ucfg.enh_sec_enable),
            enh_mode_to_str(ucfg.enh_row_mode),
            ucfg.oam_profile,
            ucfg.epon_auth_mode
        );
    }
    scrub_factory_secrets(&mut fac);
    scrub_uci_secrets(&mut ucfg);
    0
}

fn cmd_omci_dump(dev_path: &str, as_json: bool) -> i32 {
    let cap = match read_omci_cap(dev_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("zte-ponctl: ZTE_PON_IOC_GET_OMCI_CAP on {dev_path} failed: {e}");
            return 1;
        }
    };
    if as_json {
        println!("{}", format_omci_cap_json(&cap));
    } else {
        print!("{}", format_omci_cap_human(&cap));
    }
    0
}

fn cmd_diag_snap(dev_path: &str, out_path: Option<&str>) -> i32 {
    let snap = match read_diag_snap(dev_path) {
        Ok(s) => s,
        Err(_) => return 1,
    };
    let raw: &[u8] = unsafe {
        std::slice::from_raw_parts(
            snap.as_ref() as *const zte_pon_diag_snap as *const u8,
            std::mem::size_of::<zte_pon_diag_snap>(),
        )
    };
    if let Some(p) = out_path.filter(|p| *p != "-") {
        match File::create(p).and_then(|mut f| f.write_all(raw)) {
            Ok(()) => 0,
            Err(_) => 1,
        }
    } else {
        let mut out = std::io::stdout().lock();
        match out.write_all(raw).and_then(|_| out.flush()) {
            Ok(()) => 0,
            Err(_) => 1,
        }
    }
}

fn cmd_diag(dev_path: &str, as_json: bool, raw_flag: bool, arg1: Option<&str>) -> i32 {
    if raw_flag || (arg1.is_some() && !as_json) {
        return cmd_diag_snap(dev_path, arg1);
    }
    let snap = match read_diag_snap(dev_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("zte-ponctl: ZTE_PON_IOC_GET_DIAG_SNAP on {dev_path} failed: {e}");
            return 1;
        }
    };
    if as_json {
        println!("{}", format_diag_json(&snap));
    } else {
        println!(
            "=== ZTE PON Diagnostic Snapshot (v{}) ===\nirq_cnt={} omci_tx_pkts={} omci_tx_drops={} flows={} scalars={}",
            snap.version, snap.irq_cnt, snap.omci_tx_packets, snap.omci_tx_drops,
            snap.flow_count, snap.scalar_count
        );
    }
    0
}

fn cmd_epon(dev_path: &str, sock_path: &str, as_json: bool) -> i32 {
    let ei = match read_epon_info(dev_path) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("zte-ponctl: ZTE_PON_IOC_GET_EPON_INFO on {dev_path} failed: {e}");
            return 1;
        }
    };
    let alarm_loss = match open_pon_rdonly(dev_path) {
        Ok((fd, info)) => {
            unsafe {
                close(fd);
            }
            info.rx_los != 0
        }
        Err(_) => ei.los_reg != 0,
    };
    let oam_churning_cnt = query_pond_ipc(sock_path, "STATUS\n")
        .and_then(|s| extract_json_u32(&s, "oam_churning_cnt"))
        .unwrap_or(ei.churning_keys_set);

    if as_json {
        println!("{}", format_epon_json(&ei, oam_churning_cnt, alarm_loss));
    } else {
        print!("{}", format_epon_human(&ei, oam_churning_cnt, alarm_loss));
    }
    0
}

fn cmd_ddm(pon_cfg_path: &str) -> i32 {
    let mut ucfg = load_uci_cfg_or_default(Some(pon_cfg_path), Some("/etc/config/zte-pon"), None);
    let opt = read_optical_telemetry(ucfg.i2c_bus);
    scrub_uci_secrets(&mut ucfg);
    println!(
        "chip={}\ni2c_bus={}\ncalib_partition={}\ncalib_status={}\ncalib_bytes={}\ncalib_busy={}\na2_page={}\na2_status={}\napd_lut_head={}",
        opt.chip,
        opt.i2c_bus,
        opt.calib_part,
        opt.calib_status,
        opt.calib_bytes,
        u8::from(opt.calib_busy),
        opt.a2_page,
        opt.a2_status,
        opt.apd_lut_head
    );
    if opt.valid_ddm {
        println!(
            "temp_c={:.2}\nvcc_v={:.3}\ntx_bias_ma={:.2}\ntx_power_dbm={:.2}\nrx_power_dbm={:.2}",
            opt.temp_c, opt.vcc_v, opt.tx_bias_ma, opt.tx_power_dbm, opt.rx_power_dbm
        );
    }
    0
}

fn cmd_factory(refresh: bool) -> i32 {
    let mut fac = match load_factory_info(refresh) {
        Ok(f) => f,
        Err(e) => {
            eprintln!(
                "zte-ponctl: factory parameter partition unavailable ({})",
                std::io::Error::from_raw_os_error(-e)
            );
            return 1;
        }
    };
    println!(
        "param_partition={}\nmodel={}\nhw_ver={}\nsn={}\nvendor_id={}\nvssn={}\nmac={}\nregid={}\nloid={}\nhas_loid_password={}",
        fac.param_part,
        fac.model,
        fac.hw_ver,
        fac.sn,
        fac.vendor_id,
        fac.vssn,
        fac.mac,
        if fac.regid.is_empty() { "" } else { "***SET***" },
        fac.loid,
        u8::from(!fac.loid_passwd.is_empty())
    );
    scrub_factory_secrets(&mut fac);
    0
}

fn cmd_apply_mac(pon_cfg_path: &str, refresh: bool) -> i32 {
    let fac_res = load_factory_info(refresh);
    let (mut fac, base_opt, fac_err) = match fac_res {
        Ok(f) => {
            let b = parse_mac_str(&f.mac);
            (f, b, None)
        }
        Err(e) => (crate::ctx::FactoryInfo::default(), None, Some(e)),
    };
    let mut ucfg = load_uci_cfg_or_default(
        Some(pon_cfg_path),
        Some("/etc/config/zte-pon"),
        if base_opt.is_some() { Some(&fac) } else { None },
    );

    if base_opt.is_none() && !ucfg.pon_mac_set {
        let reason = match fac_err {
            Some(e) => std::io::Error::from_raw_os_error(-e).to_string(),
            None => String::from("invalid MAC"),
        };
        eprintln!("zte-ponctl: valid factory MAC unavailable in parameter tags ({reason})");
        scrub_factory_secrets(&mut fac);
        scrub_uci_secrets(&mut ucfg);
        return 1;
    }
    scrub_factory_secrets(&mut fac);

    let sock = unsafe { socket(AF_INET, SOCK_DGRAM, 0) };
    if sock < 0 {
        eprintln!(
            "zte-ponctl: socket failed: {}",
            std::io::Error::last_os_error()
        );
        scrub_uci_secrets(&mut ucfg);
        return 1;
    }

    if let Some(base) = base_opt {
        print!(
            "base={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            base[0], base[1], base[2], base[3], base[4], base[5]
        );
    } else {
        print!("base=none");
    }

    let mut used_macs: Vec<[u8; 6]> = Vec::new();
    let mut applied = 0usize;
    let mut errors = 0usize;

    let pon_name = find_pon_netdev_name();
    if let Some(ref pname) = pon_name {
        let custom_pon = ucfg.pon_mac_set;
        let mac = if custom_pon {
            ucfg.pon_mac_bytes
        } else {
            mac_add_offset(&base_opt.unwrap_or([0; 6]), 0)
        };
        used_macs.push(mac);
        match set_iface_mac(sock, pname, &mac) {
            Ok(_) => {
                print!(
                    " {pname}={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}{}",
                    mac[0],
                    mac[1],
                    mac[2],
                    mac[3],
                    mac[4],
                    mac[5],
                    if custom_pon { "(custom)" } else { "" }
                );
                applied += 1;
            }
            Err(e) => {
                eprintln!(
                    "\nzte-ponctl: set {pname} MAC failed: {}",
                    std::io::Error::from_raw_os_error(-e)
                );
                errors += 1;
            }
        }
    } else if ucfg.pon_mac_set {
        used_macs.push(ucfg.pon_mac_bytes);
    }

    if let Some(base) = base_opt {
        let (lan_names, extra_names, max_lan_idx) =
            collect_lan_and_extra_netdevs(pon_name.as_deref());
        let mut spare_off = (max_lan_idx + extra_names.len() + 1) as u32;
        if spare_off <= 8 {
            spare_off = 9;
        }

        for (idx, opt_name) in lan_names.iter().enumerate().skip(1) {
            let Some(lname) = opt_name else {
                continue;
            };
            let mut mac = mac_add_offset(&base, idx as u32);
            while used_macs.contains(&mac) {
                mac = mac_add_offset(&base, spare_off);
                spare_off += 1;
            }
            used_macs.push(mac);
            match set_iface_mac(sock, lname, &mac) {
                Ok(_) => {
                    print!(
                        " {lname}={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
                    );
                    applied += 1;
                }
                Err(e) => {
                    eprintln!(
                        "\nzte-ponctl: set {lname} MAC failed: {}",
                        std::io::Error::from_raw_os_error(-e)
                    );
                    errors += 1;
                }
            }
        }

        for (i, ename) in extra_names.iter().enumerate() {
            let off = (max_lan_idx + 1 + i) as u32;
            let mut mac = mac_add_offset(&base, off);
            while used_macs.contains(&mac) {
                mac = mac_add_offset(&base, spare_off);
                spare_off += 1;
            }
            used_macs.push(mac);
            match set_iface_mac(sock, ename, &mac) {
                Ok(_) => {
                    print!(
                        " {ename}={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
                    );
                    applied += 1;
                }
                Err(e) => {
                    eprintln!(
                        "\nzte-ponctl: set {ename} MAC failed: {}",
                        std::io::Error::from_raw_os_error(-e)
                    );
                    errors += 1;
                }
            }
        }

        let mut br_off = 8u32;
        let br_mac = loop {
            let mut candidate = mac_add_offset(&base, br_off);
            br_off += 1;
            candidate[0] = (candidate[0] | 0x02) & 0xfe;
            if !used_macs.contains(&candidate) {
                break candidate;
            }
        };
        print!(
            " br_lan_la={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            br_mac[0], br_mac[1], br_mac[2], br_mac[3], br_mac[4], br_mac[5]
        );
    }

    println!();
    unsafe {
        close(sock);
    }
    scrub_uci_secrets(&mut ucfg);
    if applied == 0 && errors == 0 {
        eprintln!("zte-ponctl: no PON/LAN interfaces found");
        return 1;
    }
    if errors > 0 { 1 } else { 0 }
}

fn cmd_cred_update(
    dev_path: &str,
    pon_cfg_path: &str,
    sock_path: &str,
    field: &str,
    new_val: Option<&str>,
) -> i32 {
    if matches!(field, "mac" | "pon-mac" | "macaddr") {
        let mut fac = load_factory_info(false).unwrap_or_default();
        let mut ucfg =
            load_uci_cfg_or_default(Some(pon_cfg_path), Some("/etc/config/zte-pon"), Some(&fac));
        let Some(val) = new_val else {
            let cur_mac = find_pon_netdev_name()
                .and_then(|pn| read_first_line(&resolve_path(&format!("/sys/class/net/{pn}/address"))))
                .filter(|s| !s.is_empty());
            let disp = if let Some(ref c) = cur_mac {
                c.as_str()
            } else if ucfg.pon_mac_set {
                ucfg.pon_mac.as_str()
            } else if !fac.mac.is_empty() {
                fac.mac.as_str()
            } else {
                "-"
            };
            println!("{disp}");
            scrub_factory_secrets(&mut fac);
            scrub_uci_secrets(&mut ucfg);
            return 0;
        };

        if val.is_empty()
            || val.eq_ignore_ascii_case("factory")
            || val.eq_ignore_ascii_case("default")
            || val.eq_ignore_ascii_case("auto")
        {
            persist_uci_pon_opt("macaddr", "");
            ucfg.pon_mac_set = false;
            ucfg.pon_mac.clear();
        } else {
            let Some(mac) = parse_mac_str(val) else {
                eprintln!("zte-ponctl: invalid unicast MAC '{val}'");
                scrub_factory_secrets(&mut fac);
                scrub_uci_secrets(&mut ucfg);
                return 1;
            };
            let norm = format!(
                "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
            );
            persist_uci_pon_opt("macaddr", &norm);
            ucfg.pon_mac_bytes = mac;
            ucfg.pon_mac = norm;
            ucfg.pon_mac_set = true;
        }
        let res = apply_pon_netdev_mac(Some(&fac), Some(&ucfg), false);
        if res.is_ok() {
            notify_pond_reload(sock_path);
        }
        scrub_factory_secrets(&mut fac);
        scrub_uci_secrets(&mut ucfg);
        return if res.is_ok() { 0 } else { 1 };
    }

    let Some(val) = new_val else {
        let Ok((fd, info)) = open_pon_rdonly(dev_path) else {
            return 1;
        };
        unsafe {
            close(fd);
        }
        match field {
            "sn" => println!("{}", cstr_from_buf(&info.sn)),
            "loid" => println!("{}", cstr_from_buf(&info.loid)),
            _ => println!("configured"),
        }
        return 0;
    };

    let (uci_key, need_rereg) = match field {
        "sn" => {
            if !val.is_empty() && (!zte_sys::pon::valid_sn(val) || parse_sn_8b(val).is_none()) {
                eprintln!("zte-ponctl: {}", zte_sys::pon::SN_DIAGNOSTIC);
                return 1;
            }
            (Some("serial_number"), true)
        }
        "loid" => (Some("loid"), true),
        "loid-password" => (Some("loid_password"), true),
        "regid" => (Some("registration_id"), true),
        _ => (None, false),
    };

    if let Some(key) = uci_key {
        persist_uci_pon_opt(key, val);
    }

    let mut fac = load_factory_info(false).unwrap_or_default();
    let mut ucfg = load_uci_cfg_or_default(Some(pon_cfg_path), Some("/etc/config/zte-pon"), Some(&fac));
    let mut kcfg = zte_pon_config::default();
    kcfg.flags = ZTE_PON_CFG_F_SET_CRED;
    if need_rereg {
        kcfg.flags |= ZTE_PON_CFG_F_REREGISTER;
    }
    copy_str_to_buf(&mut kcfg.sn, &ucfg.sn);
    copy_str_to_buf(&mut kcfg.loid, &ucfg.loid);
    copy_str_to_buf(&mut kcfg.loid_passwd, &ucfg.loid_passwd);
    copy_str_to_buf(&mut kcfg.regid, &ucfg.regid);

    match field {
        "sn" => copy_str_to_buf(&mut kcfg.sn, val),
        "loid" => copy_str_to_buf(&mut kcfg.loid, val),
        "loid-password" => copy_str_to_buf(&mut kcfg.loid_passwd, val),
        "regid" => copy_str_to_buf(&mut kcfg.regid, val),
        _ => {}
    }

    let rc = send_kernel_cfg(dev_path, &kcfg);
    if rc == 0 {
        notify_pond_reload(sock_path);
    }
    secure_zero(&mut kcfg.loid_passwd);
    secure_zero(&mut kcfg.regid);
    scrub_factory_secrets(&mut fac);
    scrub_uci_secrets(&mut ucfg);
    rc
}

fn cmd_watch(dev_path: &str, secs: i32) -> i32 {
    let total = secs.max(1);
    println!(
        "{:<4} {:<16} {:<6} {:<13} {:<13} {:<10} {:<5}",
        "SEC", "STATE", "ONU_ID", "PLOAM_RX/TX", "OMCI_RX/TX", "UGEM_PKT", "READY"
    );
    for s in 0..total {
        let Ok((fd, info)) = open_pon_rdonly(dev_path) else {
            return 1;
        };
        unsafe {
            close(fd);
        }
        println!(
            "{:<4} {:<16} {:<6} {:>6}/{:<6} {:>6}/{:<6} {:<10} {:<5}",
            s + 1,
            onu_state_str(info.onu_state, info.pon_mode),
            info.onu_id,
            info.ploam_rx_cnt,
            info.ploam_tx_cnt,
            info.omci_rx_cnt,
            info.omci_tx_cnt,
            info.ugem_omcc_tx_pkts,
            info.service_ready
        );
        let _ = std::io::stdout().flush();
        if s + 1 < total {
            sleep_ms(1000);
        }
    }
    0
}

fn cmd_fttr_status() -> i32 {
    let st = fttr::collect_status(None, None);
    let json = fttr::format_json(&st);
    println!("{json}");
    0
}

fn cmd_fttr_calibrate(blob_path: Option<&str>, bus: i32, force: bool, auto_mtd3: bool) -> i32 {
    let res = if auto_mtd3 || blob_path == Some("auto") {
        fttr::calibrate_auto_mtd3(bus, force, true)
    } else {
        let Some(p) = blob_path.filter(|s| !s.is_empty()) else {
            eprintln!(
                "zte-ponctl: fttr-calibrate requires --auto-mtd3 or <bob_ux3326s.bin> [bus]"
            );
            return 1;
        };
        fttr::calibrate_from_file(p, bus, force, true)
    };
    match res {
        Ok(r) => {
            println!(
                "fttr_calib_status={}\nfttr_chip={}\nfttr_crc32=0x{:08x}\nfttr_bytes_written={}\nfttr_pages_verified={}",
                if r.already_calibrated {
                    "already-calibrated"
                } else {
                    "calibrated"
                },
                if r.chip_id.is_empty() {
                    "UX3326S"
                } else {
                    &r.chip_id
                },
                r.crc_computed,
                r.bytes_written,
                r.pages_verified
            );
            0
        }
        Err(e) => {
            eprintln!(
                "zte-ponctl: fttr-calibrate failed ({e}: {})",
                std::io::Error::from_raw_os_error(-e)
            );
            1
        }
    }
}

fn print_usage() {
    eprint!(
        "Usage: zte-ponctl <command> [options]\n\
Commands:\n\
  status [--json|-j] | info Show full PON status (human or JSON)\n\
  status-json               Emit <2ms structured telemetry JSON\n\
  fttr | fttr-status        Emit FTTR downstream Mini-OLT / UX3326S JSON\n\
  fttr-calibrate [--force] [--auto-mtd3 | <blob>] [bus]  Load 5744B UX3326S calib (laser stays OFF)\n\
  apply | configure [--reinit]  Apply UCI / factory PON config to kernel & daemon\n\
  config [--json|-j]        Show redacted UCI PON configuration\n\
  reregister | register     Trigger PLOAM / LOID re-registration\n\
  init | reinit [mode]      Initialize or force-reinit PON MAC/SerDes\n\
  laser <on|off> | stop | stop-laser  Enable or shut down BOSA TX laser\n\
  omci-dump | omci-cap [--json|-j]    Dump last 32 OMCI / EPON 0x8809 OAM PDUs from /dev/zte-pon\n\
  diag [--json|-j] | diag-snap [out.bin]  Show or dump hardware diagnostic snapshot\n\
  epon [--json|-j]          Show EPON / 10G-EPON MPCP, FEC, and OAM churning stats\n\
  ddm | i2c | optical       Read Semtech GN28L96/GN28L97 optical DDM telemetry\n\
  factory [--refresh]       Read parameter tags TAGH0201 factory identity\n\
  apply-mac [--refresh]     Apply PON MAC (+0), lan1..lanN (+1..+N), extra GE (+N+1), br-lan LA\n\
  calibrate | recalibrate   Program GN28L96/GN28L97 BOSA LUTs\n\
  calibrate-bin [--force] <blob> [bus]  Program 1028B/1024B binary BOSA image\n\
  flows | datapath | gemport  Show active OMCI T-CONT/GEM/VLAN flows\n\
  l2br [--json|-j]          Show pure-L2 optical bridge offload status\n\
  sn|mac|loid|loid-password|regid [val]  Get or set credential\n\
  watch [secs]              Monitor live PON counters (default 15s)\n"
    );
}

/// Entrypoint for `zte-ponctl` (C-style `argv`: `args[0]` is applet basename).
pub fn main_zte_ponctl(args: &[String]) -> i32 {
    let mut dev_path = ZTE_PON_DEV_PATH;
    let mut pon_cfg_path = "/etc/config/pon";
    let mut sock_path = ZTE_PON_SOCK_PATH;
    let mut sub = "status";
    let mut arg1: Option<&str> = None;
    let mut arg2: Option<&str> = None;
    let mut json_flag = false;
    let mut reinit_flag = false;
    let mut refresh_flag = false;
    let mut auto_mtd3_flag = false;
    let mut raw_flag = false;
    let mut pos = 0usize;

    let mut i = 1usize;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-j" | "--json" => json_flag = true,
            "--reinit" | "--force" => reinit_flag = true,
            "--refresh" => refresh_flag = true,
            "--auto-mtd3" => auto_mtd3_flag = true,
            "--raw" => raw_flag = true,
            "--boot" => {}
            "-d" | "--dev" if i + 1 < args.len() => {
                i += 1;
                dev_path = args[i].as_str();
            }
            "-c" | "--config" if i + 1 < args.len() => {
                i += 1;
                pon_cfg_path = args[i].as_str();
            }
            "-s" | "--sock" if i + 1 < args.len() => {
                i += 1;
                sock_path = args[i].as_str();
            }
            "-h" | "--help" => {
                print_usage();
                return 0;
            }
            _ => {
                if pos == 0 {
                    sub = a;
                    pos += 1;
                } else if pos == 1 {
                    arg1 = Some(a);
                    pos += 1;
                } else if pos == 2 {
                    arg2 = Some(a);
                    pos += 1;
                }
            }
        }
        i += 1;
    }

    match sub {
        "status-json" => cmd_status_json(dev_path, pon_cfg_path, sock_path),
        "fttr" | "fttr-status" | "fttr-status-json" => cmd_fttr_status(),
        "fttr-calibrate" => {
            let bus = arg2.and_then(|s| s.parse::<i32>().ok()).unwrap_or(-1);
            cmd_fttr_calibrate(arg1, bus, reinit_flag, auto_mtd3_flag)
        }
        "l2br-json" => cmd_l2br(dev_path, true),
        "l2br" => cmd_l2br(dev_path, json_flag),
        "status" | "info" => {
            if json_flag {
                cmd_status_json(dev_path, pon_cfg_path, sock_path)
            } else {
                cmd_status_human(dev_path, pon_cfg_path, sock_path)
            }
        }
        "apply" | "configure" => cmd_apply(dev_path, pon_cfg_path, sock_path, reinit_flag, None),
        "config" => cmd_config(dev_path, pon_cfg_path, sock_path, json_flag, reinit_flag),
        "init" => cmd_apply(dev_path, pon_cfg_path, sock_path, false, arg1),
        "reinit" => cmd_apply(dev_path, pon_cfg_path, sock_path, true, arg1),
        "reregister" | "register" => {
            let kcfg = zte_pon_config {
                flags: ZTE_PON_CFG_F_REREGISTER,
                ..zte_pon_config::default()
            };
            send_kernel_cfg(dev_path, &kcfg)
        }
        "stop" | "stop-laser" => {
            let kcfg = zte_pon_config {
                flags: ZTE_PON_CFG_F_STOP_LASER,
                ..zte_pon_config::default()
            };
            send_kernel_cfg(dev_path, &kcfg)
        }
        "laser" => {
            if arg1
                .map(|v| v.eq_ignore_ascii_case("off") || v == "0")
                .unwrap_or(false)
            {
                let kcfg = zte_pon_config {
                    flags: ZTE_PON_CFG_F_STOP_LASER,
                    ..zte_pon_config::default()
                };
                return send_kernel_cfg(dev_path, &kcfg);
            }
            cmd_apply(dev_path, pon_cfg_path, sock_path, false, None)
        }
        "omci-dump" | "omci-cap" => cmd_omci_dump(dev_path, json_flag),
        "diag-snap" => cmd_diag_snap(dev_path, arg1),
        "diag" => cmd_diag(dev_path, json_flag, raw_flag, arg1),
        "epon" => cmd_epon(dev_path, sock_path, json_flag),
        "ddm" | "i2c" | "optical" | "unlock" => cmd_ddm(pon_cfg_path),
        "factory" => cmd_factory(refresh_flag),
        "apply-mac" | "apply_mac" => cmd_apply_mac(pon_cfg_path, refresh_flag),
        "calibrate" => run_calib_script(reinit_flag),
        "recalibrate" => run_calib_script(true),
        "calibrate-bin" => {
            let Some(blob_path) = arg1 else {
                eprintln!("zte-ponctl: calibrate-bin requires <blob> [bus]");
                return 1;
            };
            let bus = arg2.and_then(|s| s.parse::<i32>().ok()).unwrap_or(-1);
            let mut cfg = load_uci_cfg_or_default(Some(pon_cfg_path), Some("/etc/config/zte-pon"), None);
            let mode = zte_sys::pon::parse_mode(&cfg.mode_str).unwrap_or(u8::MAX);
            scrub_uci_secrets(&mut cfg);
            match calib_bin::calibrate_bin_run(blob_path, bus, reinit_flag, mode) {
                Ok(_) => 0,
                Err(code) => code,
            }
        }
        "flows" | "datapath" | "gemport" => {
            if let Some(dp) = query_pond_ipc(sock_path, "DATAPATH\n")
                .or_else(|| query_kernel_datapath_json(dev_path))
            {
                println!("{dp}");
            } else {
                println!("{{\"service_ready\":false,\"count\":0,\"candidates\":[]}}");
            }
            0
        }
        "dump" => {
            let _ = cmd_status_human(dev_path, pon_cfg_path, sock_path);
            cmd_omci_dump(dev_path, false)
        }
        "sn" | "mac" | "pon-mac" | "macaddr" | "loid" | "loid-password" | "regid" => {
            cmd_cred_update(dev_path, pon_cfg_path, sock_path, sub, arg1)
        }
        "watch" => {
            let secs = arg1.and_then(|s| s.parse::<i32>().ok()).unwrap_or(15);
            cmd_watch(dev_path, secs)
        }
        _ => {
            print_usage();
            1
        }
    }
}
