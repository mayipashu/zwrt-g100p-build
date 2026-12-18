// SPDX-License-Identifier: GPL-2.0-only
//! Linux I/O adapters for `zte-ponctl` (ioctl, sysfs, I2C DDM, UNIX IPC, netdev MAC, UCI).

#![allow(dead_code)]

use crate::ctx::{FactoryInfo, UciCfg, ZTE_PON_CALIB_STATE, ZTE_PON_SOCK_PATH};
use zte_pon_core::crypto::secure_zero;
use zte_pon_core::uci_cfg::{find_mtd_dev, find_pon_i2c_bus, is_calib_lock_active, parse_mac_str};
use crate::os_ffi::{
    close, connect, copy_str_to_buf, i2c_reg_read, ioctl_ptr, open_path, read, setsockopt,
    sockaddr_un, socket, socklen_t, timeval, write, AF_INET, AF_UNIX, EINTR, EIO, ENODEV,
    O_CLOEXEC, O_RDONLY, O_RDWR, SOCK_DGRAM, SOCK_STREAM, SOL_SOCKET, SO_RCVTIMEO, SO_SNDTIMEO,
};
#[cfg(target_os = "linux")]
use crate::os_ffi::{ifreq_buf, ARPHRD_ETHER, SIOCGIFHWADDR, SIOCSIFHWADDR};
use crate::ponctl::format::{
    format_kernel_datapath_json, parse_lan_index, NetdevStat, OpticalTelemetry, SysfsExtra,
};
use std::fs;
use std::io;
use std::os::raw::{c_int, c_void};
use std::path::Path;
use std::process::{Command, Stdio};
use zte_sys::sysfs::resolve_path;
use zte_sys::uapi_pon::{
    zte_pon_config, zte_pon_diag_snap, zte_pon_epon_info, zte_pon_info, zte_pon_l2br_status,
    zte_pon_omci_cap, ZTE_PON_IOC_GET_DIAG_SNAP, ZTE_PON_IOC_GET_EPON_INFO, ZTE_PON_IOC_GET_INFO,
    ZTE_PON_IOC_GET_L2BR, ZTE_PON_IOC_GET_OMCI_CAP, ZTE_PON_IOC_SET_CONFIG,
};

pub fn read_first_line(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let line = text.lines().next()?;
    Some(line.trim_end_matches(['\r', '\n', ' ']).to_string())
}

fn read_u64_file(path: &Path) -> u64 {
    read_first_line(path)
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

fn parse_u64_auto(s: &str) -> u64 {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).unwrap_or(0)
    } else {
        t.parse::<u64>().unwrap_or(0)
    }
}

pub fn read_netdev_stat(ifname: &str) -> NetdevStat {
    let mut st = NetdevStat {
        name: ifname.to_string(),
        ..NetdevStat::default()
    };
    let base = resolve_path(&format!("/sys/class/net/{ifname}"));
    if !base.exists() {
        return st;
    }
    st.present = true;
    st.mac = read_first_line(&base.join("address")).unwrap_or_default();
    st.operstate = read_first_line(&base.join("operstate")).unwrap_or_else(|| String::from("unknown"));
    st.carrier = read_first_line(&base.join("carrier"))
        .and_then(|s| s.trim().parse::<i32>().ok())
        .unwrap_or(0);
    let stats = base.join("statistics");
    st.rx_packets = read_u64_file(&stats.join("rx_packets"));
    st.rx_bytes = read_u64_file(&stats.join("rx_bytes"));
    st.tx_packets = read_u64_file(&stats.join("tx_packets"));
    st.tx_bytes = read_u64_file(&stats.join("tx_bytes"));
    st
}

pub fn collect_pon_vlan_stats(base_dev: &str, cap: usize) -> Vec<NetdevStat> {
    let mut out = Vec::new();
    let prefix = format!("{base_dev}.");
    let net_dir = resolve_path("/sys/class/net");
    let Ok(entries) = fs::read_dir(&net_dir) else {
        return out;
    };
    let mut names: Vec<String> = Vec::new();
    for ent in entries.flatten() {
        let name = ent.file_name();
        let ns = name.to_string_lossy();
        if let Some(rest) = ns.strip_prefix(&prefix) {
            if rest.bytes().next().map(|b| b.is_ascii_digit()).unwrap_or(false) {
                names.push(ns.into_owned());
            }
        }
    }
    names.sort();
    for name in names.into_iter().take(cap) {
        out.push(read_netdev_stat(&name));
    }
    out
}

pub fn load_sysfs_extra(netdev: &str) -> SysfsExtra {
    let mut ex = SysfsExtra::default();
    let p1 = resolve_path(&format!("/sys/class/net/{netdev}/device/pon_status"));
    let text = fs::read_to_string(&p1)
        .or_else(|_| fs::read_to_string(resolve_path("/sys/kernel/debug/zx279133_pon/status")));
    let Ok(body) = text else {
        return ex;
    };
    for line in body.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim_end_matches(['\r', '\n']);
        match k {
            "irq_cnt" => ex.irq_cnt = parse_u64_auto(v),
            "sn_burst_tx_cnt" => ex.sn_burst_tx_cnt = parse_u64_auto(v) as u32,
            "key_ctrl_rx" => ex.key_ctrl_rx = parse_u64_auto(v) as u32,
            "key_report_tx" => ex.key_report_tx = parse_u64_auto(v) as u32,
            "xgmac_sn_reg" => ex.xgmac_sn_reg = v.to_string(),
            "last_ploam_id" => ex.last_ploam_id = v.to_string(),
            "serdes_sequence" => ex.serdes_sequence = v.to_string(),
            "init_stage" => ex.init_stage = v.to_string(),
            "regid_set" => ex.regid_set = v == "1",
            _ => {}
        }
    }
    ex
}

fn mw_to_dbm(mw: f64) -> f64 {
    if mw <= 0.0001 {
        -40.0
    } else {
        10.0 * mw.log10()
    }
}

pub fn read_optical_telemetry(bus_override: i32) -> OpticalTelemetry {
    let mut opt = OpticalTelemetry::default();
    if zte_sys::pon::is_n6(&resolve_path("/proc/device-tree/compatible")) {
        opt.chip = "unknown".to_string();
    }

    let mtd_found = find_mtd_dev("GN25L95_datas")
        .or_else(|| find_mtd_dev("GN25L95-datas"))
        .or_else(|| find_mtd_dev("parameter tags"))
        .or_else(|| find_mtd_dev("usercfg"));
    if let Some((_dev, idx)) = mtd_found {
        opt.calib_part = idx.chars().take(15).collect();
        opt.calib_status = String::from("partition_present");
    } else {
        opt.calib_part = String::from("missing");
        opt.calib_status = String::from("missing");
    }

    if let Ok(body) = fs::read_to_string(resolve_path(ZTE_PON_CALIB_STATE)) {
        for line in body.lines() {
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let v = v.trim_end_matches(['\r', '\n']);
            if v.is_empty() {
                continue;
            }
            match k {
                "calib_status" => opt.calib_status = v.to_string(),
                "calib_part" => opt.calib_part = v.chars().take(15).collect(),
                "calib_bytes" => opt.calib_bytes = v.parse::<u32>().unwrap_or(0),
                "apd_lut_head" | "bosa_apd_lut_c0" => opt.apd_lut_head = v.to_string(),
                "calib_chip" | "chip" => opt.chip = v.to_string(),
                _ => {}
            }
        }
    }

    opt.calib_busy = is_calib_lock_active();

    let mut bus = -1;
    if bus_override >= 0 && Path::new(&format!("/dev/i2c-{bus_override}")).exists() {
        bus = bus_override;
    }
    if bus < 0 {
        bus = find_pon_i2c_bus().unwrap_or(-1);
    }
    if bus < 0 {
        return opt;
    }
    opt.i2c_bus = bus.to_string();
    if opt.calib_busy {
        return opt;
    }

    let dev = format!("/dev/i2c-{bus}");
    let Ok(fd) = open_path(&dev, O_RDWR | O_CLOEXEC, 0) else {
        return opt;
    };
    let mut page = [0u8; 1];
    if i2c_reg_read(fd, 0x51, 0x7f, &mut page).is_ok() {
        opt.a2_page = format!("0x{:02x}", page[0]);
    }
    let mut a2 = [0u8; 10];
    if i2c_reg_read(fd, 0x51, 0x60, &mut a2).is_ok() {
        if a2.iter().all(|&b| b == 0) {
            opt.a2_status = String::from("all-zero");
        } else {
            let temp_raw = i16::from_be_bytes([a2[0], a2[1]]);
            let vcc_raw = u16::from_be_bytes([a2[2], a2[3]]);
            let bias_raw = u16::from_be_bytes([a2[4], a2[5]]);
            let tx_raw = u16::from_be_bytes([a2[6], a2[7]]);
            let rx_raw = u16::from_be_bytes([a2[8], a2[9]]);

            opt.a2_status = String::from("raw");
            opt.valid_ddm = true;
            opt.temp_c = (temp_raw as f64) / 256.0;
            opt.vcc_v = (vcc_raw as f64) * 0.0001;
            opt.tx_bias_ma = (bias_raw as f64) * 0.002;
            opt.tx_power_dbm = mw_to_dbm((tx_raw as f64) * 0.0001);
            opt.rx_power_dbm = mw_to_dbm((rx_raw as f64) * 0.0001);
        }
    }
    unsafe {
        close(fd);
    }
    opt
}

pub fn query_pond_ipc(sock_path: &str, cmd: &str) -> Option<String> {
    let fd = unsafe { socket(AF_UNIX, SOCK_STREAM, 0) };
    if fd < 0 {
        return None;
    }

    let tv = timeval {
        tv_sec: 2,
        tv_usec: 0,
    };
    unsafe {
        let _ = setsockopt(
            fd,
            SOL_SOCKET,
            SO_RCVTIMEO,
            &tv as *const timeval as *const c_void,
            std::mem::size_of::<timeval>() as socklen_t,
        );
        let _ = setsockopt(
            fd,
            SOL_SOCKET,
            SO_SNDTIMEO,
            &tv as *const timeval as *const c_void,
            std::mem::size_of::<timeval>() as socklen_t,
        );
    }

    let mut sun = sockaddr_un::default();
    let target = if sock_path.is_empty() {
        ZTE_PON_SOCK_PATH
    } else {
        sock_path
    };
    copy_str_to_buf(&mut sun.sun_path, target);

    let rc = unsafe {
        connect(
            fd,
            &sun as *const sockaddr_un as *const c_void,
            std::mem::size_of::<sockaddr_un>() as socklen_t,
        )
    };
    if rc < 0 {
        unsafe {
            close(fd);
        }
        return None;
    }

    let cmd_bytes = cmd.as_bytes();
    let mut sent = 0usize;
    while sent < cmd_bytes.len() {
        let w = unsafe {
            write(
                fd,
                cmd_bytes[sent..].as_ptr() as *const c_void,
                cmd_bytes.len() - sent,
            )
        };
        if w > 0 {
            sent += w as usize;
        } else if w < 0 && io::Error::last_os_error().raw_os_error() == Some(EINTR) {
            continue;
        } else {
            unsafe {
                close(fd);
            }
            return None;
        }
    }

    let mut resp = Vec::with_capacity(1024);
    let mut buf = [0u8; 2048];
    let mut read_err = false;
    loop {
        let n = unsafe { read(fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
        if n > 0 {
            resp.extend_from_slice(&buf[..n as usize]);
            if resp.len() > 262_144 {
                read_err = true;
                break;
            }
        } else if n == 0 {
            break;
        } else if io::Error::last_os_error().raw_os_error() == Some(EINTR) {
            continue;
        } else {
            read_err = true;
            break;
        }
    }
    unsafe {
        close(fd);
    }
    if read_err {
        return None;
    }
    let s = String::from_utf8(resp).ok()?;
    let trimmed = s.trim_end_matches(['\n', '\r', ' ', '\t']);
    if trimmed.len() < 2 {
        return None;
    }
    let valid_json_envelope = (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'));
    if !valid_json_envelope {
        return None;
    }
    Some(trimmed.to_string())
}

pub fn notify_pond_reload(sock_path: &str) {
    let _ = query_pond_ipc(sock_path, "RELOAD\n");
}

pub fn open_pon_rdonly(dev_path: &str) -> Result<(c_int, zte_pon_info), i32> {
    let fd = open_path(dev_path, O_RDONLY | O_CLOEXEC, 0)
        .map_err(|e| -e.raw_os_error().unwrap_or(EIO))?;
    let mut info = zte_pon_info::default();
    if let Err(e) = ioctl_ptr(fd, ZTE_PON_IOC_GET_INFO, &mut info) {
        let err = -e.raw_os_error().unwrap_or(EIO);
        unsafe {
            close(fd);
        }
        return Err(err);
    }
    Ok((fd, info))
}

pub fn send_kernel_cfg(dev_path: &str, kcfg: &zte_pon_config) -> i32 {
    if kcfg.flags & zte_sys::uapi_pon::ZTE_PON_CFG_F_SET_CRED != 0 {
        let sn = zte_sys::libc_ffi::cstr_from_buf(&kcfg.sn);
        if kcfg.sn[0] != 0 && !zte_sys::pon::valid_sn(sn) {
            eprintln!("zte-ponctl: {}", zte_sys::pon::SN_DIAGNOSTIC);
            return 1;
        }
    }
    let fd = match open_path(dev_path, O_RDONLY | O_CLOEXEC, 0) {
        Ok(fd) => fd,
        Err(e) => {
            eprintln!("zte-ponctl: open {dev_path} failed: {e}");
            return 1;
        }
    };
    let mut req = *kcfg;
    let ret = match ioctl_ptr(fd, ZTE_PON_IOC_SET_CONFIG, &mut req) {
        Ok(_) => 0,
        Err(e) => {
            eprintln!("zte-ponctl: ZTE_PON_IOC_SET_CONFIG failed: {e}");
            1
        }
    };
    unsafe {
        close(fd);
    }
    ret
}

pub fn read_l2br_status(dev_path: &str) -> Option<Box<zte_pon_l2br_status>> {
    let fd = open_path(dev_path, O_RDONLY | O_CLOEXEC, 0).ok()?;
    let mut l2 = Box::new(zte_pon_l2br_status::default());
    let ok = ioctl_ptr(fd, ZTE_PON_IOC_GET_L2BR, l2.as_mut()).is_ok();
    unsafe {
        close(fd);
    }
    if ok { Some(l2) } else { None }
}

pub fn read_omci_cap(dev_path: &str) -> Result<Box<zte_pon_omci_cap>, io::Error> {
    let fd = open_path(dev_path, O_RDONLY | O_CLOEXEC, 0)?;
    let mut cap = Box::new(zte_pon_omci_cap::default());
    let res = ioctl_ptr(fd, ZTE_PON_IOC_GET_OMCI_CAP, cap.as_mut());
    unsafe {
        close(fd);
    }
    res.map(|_| cap)
}

pub fn read_diag_snap(dev_path: &str) -> Result<Box<zte_pon_diag_snap>, io::Error> {
    let fd = open_path(dev_path, O_RDONLY | O_CLOEXEC, 0)?;
    let mut snap = Box::new(zte_pon_diag_snap::default());
    let res = ioctl_ptr(fd, ZTE_PON_IOC_GET_DIAG_SNAP, snap.as_mut());
    unsafe {
        close(fd);
    }
    res.map(|_| snap)
}

pub fn read_epon_info(dev_path: &str) -> Result<zte_pon_epon_info, io::Error> {
    let fd = open_path(dev_path, O_RDONLY | O_CLOEXEC, 0)?;
    let mut ei = zte_pon_epon_info::default();
    let res = ioctl_ptr(fd, ZTE_PON_IOC_GET_EPON_INFO, &mut ei);
    unsafe {
        close(fd);
    }
    res.map(|_| ei)
}

pub fn query_kernel_datapath_json(dev_path: &str) -> Option<String> {
    let (fd, info) = open_pon_rdonly(dev_path).ok()?;
    let mut snap = Box::new(zte_pon_diag_snap::default());
    let ok = ioctl_ptr(fd, ZTE_PON_IOC_GET_DIAG_SNAP, snap.as_mut()).is_ok();
    unsafe {
        close(fd);
    }
    if !ok {
        return None;
    }
    Some(format_kernel_datapath_json(&info, &snap))
}

pub fn netdev_driver_is(ifname: &str, allowed: &[&str]) -> bool {
    let path = resolve_path(&format!("/sys/class/net/{ifname}/device/driver"));
    let Ok(target) = fs::read_link(path) else {
        return false;
    };
    let Some(base) = target.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    allowed.contains(&base)
}

pub fn find_pon_netdev_name() -> Option<String> {
    let drv_dir = resolve_path("/sys/bus/platform/drivers/zx279133-pon");
    if let Ok(entries) = fs::read_dir(&drv_dir) {
        for ent in entries.flatten() {
            let name = ent.file_name();
            let ns = name.to_string_lossy();
            if ns.starts_with('.') {
                continue;
            }
            let net_dir = ent.path().join("net");
            if let Ok(nets) = fs::read_dir(net_dir) {
                for nent in nets.flatten() {
                    let nn = nent.file_name();
                    let nns = nn.to_string_lossy();
                    if !nns.starts_with('.') && nns.len() < 32 {
                        return Some(nns.into_owned());
                    }
                }
            }
        }
    }
    if netdev_driver_is("pon", &["zx279133-pon"]) {
        return Some(String::from("pon"));
    }
    None
}

pub fn collect_lan_and_extra_netdevs(pon_name: Option<&str>) -> ([Option<String>; 16], Vec<String>, usize) {
    const LAN_DRVS: &[&str] = &["zx279133-eth", "zx279133-sg351-ge"];
    let mut lan_names: [Option<String>; 16] = Default::default();
    let mut extra_names: Vec<String> = Vec::new();
    let mut max_lan_idx: usize = 0;

    let net_dir = resolve_path("/sys/class/net");
    if let Ok(entries) = fs::read_dir(net_dir) {
        for ent in entries.flatten() {
            let name = ent.file_name();
            let ns = name.to_string_lossy();
            if ns.starts_with('.') || ns.contains('.') {
                continue;
            }
            if pon_name == Some(ns.as_ref()) {
                continue;
            }
            if !netdev_driver_is(&ns, LAN_DRVS) {
                continue;
            }
            if let Some(idx) = parse_lan_index(&ns) {
                if (1..16).contains(&idx) {
                    lan_names[idx] = Some(format!("lan{idx}"));
                    if idx > max_lan_idx {
                        max_lan_idx = idx;
                    }
                }
            } else if extra_names.len() < 8 {
                extra_names.push(ns.into_owned());
            }
        }
    }
    extra_names.sort();
    (lan_names, extra_names, max_lan_idx)
}

#[cfg(target_os = "linux")]
pub fn set_iface_mac(sock: c_int, ifname: &str, mac: &[u8; 6]) -> Result<bool, i32> {
    let mut ifr = ifreq_buf::with_name(ifname);
    if ioctl_ptr(sock, SIOCGIFHWADDR, &mut ifr).is_ok() && &ifr.hwaddr() == mac {
        return Ok(false);
    }
    let mut req = ifreq_buf::with_name(ifname);
    req.set_hwaddr(ARPHRD_ETHER, mac);
    ioctl_ptr(sock, SIOCSIFHWADDR, &mut req)
        .map(|_| true)
        .map_err(|e| -e.raw_os_error().unwrap_or(EIO))
}

#[cfg(not(target_os = "linux"))]
pub fn set_iface_mac(_sock: c_int, _ifname: &str, _mac: &[u8; 6]) -> Result<bool, i32> {
    Err(-crate::os_ffi::EOPNOTSUPP)
}

pub fn apply_pon_netdev_mac(
    fac: Option<&FactoryInfo>,
    ucfg: Option<&UciCfg>,
    quiet_missing: bool,
) -> Result<(), i32> {
    let mac = if let Some(u) = ucfg.filter(|u| u.pon_mac_set) {
        u.pon_mac_bytes
    } else if let Some(f) = fac.filter(|f| f.valid) {
        match parse_mac_str(&f.mac) {
            Some(m) => m,
            None => return Ok(()),
        }
    } else {
        return Ok(());
    };

    let pon_name = if let Some(name) = find_pon_netdev_name() {
        name
    } else if let Some(u) = ucfg.filter(|u| !u.netdev.is_empty()) {
        let sys_path = resolve_path(&format!("/sys/class/net/{}", u.netdev));
        if sys_path.exists() {
            u.netdev.clone()
        } else {
            return if quiet_missing { Ok(()) } else { Err(-ENODEV) };
        }
    } else {
        return if quiet_missing { Ok(()) } else { Err(-ENODEV) };
    };

    let sock = unsafe { socket(AF_INET, SOCK_DGRAM, 0) };
    if sock < 0 {
        return Err(-io::Error::last_os_error().raw_os_error().unwrap_or(EIO));
    }
    let res = set_iface_mac(sock, &pon_name, &mac);
    unsafe {
        close(sock);
    }
    if let Err(e) = res {
        if !quiet_missing {
            eprintln!(
                "zte-ponctl: set {pon_name} MAC failed: {}",
                io::Error::from_raw_os_error(-e)
            );
        }
        return Err(e);
    }
    Ok(())
}

pub fn persist_uci_pon_opt(uci_key: &str, val: &str) {
    let mut expr = format!("pon.main.{uci_key}={val}");
    let run_quiet = |args: &[&str]| {
        let _ = Command::new("uci")
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    };
    run_quiet(&["-q", "set", "pon.main=pon"]);
    run_quiet(&["-q", "set", &expr]);
    run_quiet(&["-q", "commit", "pon"]);
    unsafe {
        secure_zero(expr.as_bytes_mut());
    }
}

pub fn run_calib_script(force: bool) -> i32 {
    let mut cmd = Command::new("/usr/sbin/zte-pon-calibrate");
    if force {
        cmd.arg("--force");
    }
    match cmd.status() {
        Ok(st) => st.code().unwrap_or(1),
        Err(_) => 1,
    }
}
