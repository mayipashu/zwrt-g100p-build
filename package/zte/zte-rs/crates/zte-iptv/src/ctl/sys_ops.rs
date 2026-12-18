// SPDX-License-Identifier: GPL-2.0-only
//! Low-level Linux UCI, sysfs, procfs, flock, and ip-route adapters for `zte-iptv-ctl`.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use zte_sys::libc_ffi::{
    self, flock, open_path, LOCK_EX, LOCK_NB, LOCK_UN, O_CLOEXEC, O_CREAT, O_WRONLY,
};
use zte_sys::sysfs::{path_exists, read_trimmed, resolve_path, write_text};
use zte_sys::uci::UciPackage;

use crate::ctl::domain::{
    add_unique_word, ascii_to_hex, build_option60_payload_hex, extract_base_port, ipcalc_v4,
    is_candidate_lan_port, normalize_hex_str, order_lan_ports, resolve_bridge_port_specs,
    Opt60Config,
};
use crate::net_ffi::{syslog_close, syslog_msg, syslog_open, LOG_ERR, LOG_INFO};

pub const LOCK_FILE: &str = "/var/lock/zte-iptv.flock";
pub const STATE_DIR: &str = "/var/run/zte-iptv";
pub const OMC_STATUS_FILE: &str = "/var/run/zte-iptv-omcproxy/status.json";
pub const MSD_STATUS_FILE: &str = "/var/run/zte-iptv-msd/status.json";

/// RAII flock guard for `/var/lock/zte-iptv.flock` (`O_CLOEXEC` prevents daemon inheritance).
pub struct FlockGuard {
    fd: i32,
}

impl FlockGuard {
    pub fn acquire() -> Result<Self, String> {
        let lock_path = resolve_path(LOCK_FILE);
        if let Some(parent) = lock_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let path_str = lock_path.to_string_lossy();
        let fd = open_path(&path_str, O_CREAT | O_WRONLY | O_CLOEXEC, 0o644)
            .map_err(|_| "另一个 zte-iptv-ctl 任务正在执行，请稍后重试".to_string())?;

        for tries in (1..=20).rev() {
            if unsafe { flock(fd, LOCK_EX | LOCK_NB) } == 0 {
                return Ok(Self { fd });
            }
            if tries > 1 {
                thread::sleep(Duration::from_secs(1));
            }
        }
        unsafe { libc_ffi::close(fd) };
        Err("另一个 zte-iptv-ctl 任务正在执行，请稍后重试".to_string())
    }
}

impl Drop for FlockGuard {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                flock(self.fd, LOCK_UN);
                libc_ffi::close(self.fd);
            }
            self.fd = -1;
        }
    }
}

pub fn log_info(msg: &str) {
    syslog_open("zte-iptv");
    syslog_msg(LOG_INFO, msg);
    syslog_close();
}

pub fn log_err(msg: &str) {
    syslog_open("zte-iptv");
    syslog_msg(LOG_ERR, msg);
    syslog_close();
}

pub fn is_executable(abs_path: &str) -> bool {
    let p = resolve_path(abs_path);
    fs::metadata(&p)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}

fn use_uci_cli(pkg: &str) -> bool {
    if std::env::var_os("ZTE_UCI_USE_CLI").is_some() {
        return true;
    }
    let delta = resolve_path(&format!("/tmp/.uci/{pkg}"));
    fs::metadata(delta).map(|m| m.len() > 0).unwrap_or(false)
}

/// Fast zero-fork UCI option/list read, deferring to `uci -q get` when staged deltas exist.
pub fn uci_get(spec: &str) -> Option<String> {
    let pkg = spec.split('.').next()?;
    if use_uci_cli(pkg) {
        let out = Command::new("uci").args(["-q", "get", spec]).output().ok()?;
        if !out.status.success() {
            return None;
        }
        return Some(String::from_utf8_lossy(&out.stdout).trim().to_string());
    }
    let mut parts = spec.splitn(3, '.');
    let pkg_name = parts.next()?;
    let sec_spec = parts.next()?;
    let opt = parts.next();
    let p = UciPackage::load(pkg_name)?;
    let sec = find_section(&p, sec_spec)?;
    match opt {
        None => Some(sec.stype.clone()),
        Some(o) => {
            if let Some(v) = sec.get(o) {
                Some(v.to_string())
            } else {
                let list = sec.get_list(o);
                if list.is_empty() {
                    None
                } else {
                    Some(list.join(" "))
                }
            }
        }
    }
}

pub fn uci_get_list(spec: &str) -> Vec<String> {
    let Some(pkg) = spec.split('.').next() else {
        return Vec::new();
    };
    if use_uci_cli(pkg) {
        if let Ok(out) = Command::new("uci").args(["-q", "-d", "\n", "get", spec]).output() {
            if out.status.success() {
                return String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .map(|l| l.trim().to_string())
                    .filter(|l| !l.is_empty())
                    .collect();
            }
        }
        return Vec::new();
    }
    let mut parts = spec.splitn(3, '.');
    let (Some(pkg_name), Some(sec_spec), Some(opt)) = (parts.next(), parts.next(), parts.next())
    else {
        return Vec::new();
    };
    let Some(p) = UciPackage::load(pkg_name) else {
        return Vec::new();
    };
    let Some(sec) = find_section(&p, sec_spec) else {
        return Vec::new();
    };
    let list = sec.get_list(opt);
    if !list.is_empty() {
        return list.to_vec();
    }
    if let Some(v) = sec.get(opt) {
        if !v.is_empty() {
            return vec![v.to_string()];
        }
    }
    Vec::new()
}

pub fn uci_get_words(spec: &str) -> Vec<String> {
    uci_get(spec)
        .unwrap_or_default()
        .split_whitespace()
        .map(|s| s.to_string())
        .collect()
}

pub fn uci_get_or(spec: &str, default: &str) -> String {
    uci_get(spec)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default.to_string())
}

pub fn uci_exists(spec: &str) -> bool {
    uci_get(spec).is_some()
}

fn find_section<'a>(p: &'a UciPackage, sec_spec: &str) -> Option<&'a zte_sys::uci::UciSection> {
    if let Some(rest) = sec_spec.strip_prefix('@') {
        if let Some((stype, idx_part)) = rest.split_once('[') {
            let idx_str = idx_part.trim_end_matches(']');
            if let Ok(idx) = idx_str.parse::<isize>() {
                let matching: Vec<&'a zte_sys::uci::UciSection> =
                    p.sections.iter().filter(|s| s.stype == stype).collect();
                let pos = if idx < 0 {
                    (matching.len() as isize + idx) as usize
                } else {
                    idx as usize
                };
                return matching.get(pos).copied();
            }
        }
    }
    p.section_by_name(sec_spec)
}

pub fn uci_set(spec: &str) -> bool {
    run_quiet("uci", &["-q", "set", spec])
}

pub fn uci_add_list(spec: &str) -> bool {
    run_quiet("uci", &["-q", "add_list", spec])
}

pub fn uci_delete(spec: &str) -> bool {
    run_quiet("uci", &["-q", "delete", spec])
}

pub fn uci_commit(pkg: &str) -> bool {
    run_quiet("uci", &["-q", "commit", pkg])
}

pub fn ensure_uci_config_section(pkg: &str, section: &str, stype: &str) {
    let cfg_path = resolve_path(&format!("/etc/config/{pkg}"));
    if !cfg_path.exists() {
        if let Some(parent) = cfg_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::OpenOptions::new().create(true).write(true).open(&cfg_path);
    }
    if !uci_exists(&format!("{pkg}.{section}")) {
        let _ = uci_set(&format!("{pkg}.{section}={stype}"));
    }
}

pub fn delete_prefixed_sections(pkg: &str) {
    if !path_exists(&format!("/etc/config/{pkg}")) {
        return;
    }
    let mut names: Vec<String> = Vec::new();
    if let Ok(out) = Command::new("uci").args(["-q", "show", pkg]).output() {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                if let Some((lhs, _rhs)) = line.split_once('=') {
                    let parts: Vec<&str> = lhs.split('.').collect();
                    if parts.len() == 2 && parts[1].starts_with("zte_iptv") {
                        add_unique_word(&mut names, parts[1]);
                    }
                }
            }
        }
    } else if let Some(p) = UciPackage::load(pkg) {
        for sec in &p.sections {
            if let Some(name) = sec.name.as_deref() {
                if name.starts_with("zte_iptv") {
                    add_unique_word(&mut names, name);
                }
            }
        }
    }
    for sec in names {
        let _ = uci_delete(&format!("{pkg}.{sec}"));
    }
}

/// Detect DSA switch internal S-VLAN transport VIDs (59..62) via driver/DT (zero board-name hardcoding).
pub fn detect_dsa_reserved_vids() -> Vec<u16> {
    if let Ok(env_val) = std::env::var("ZTE_IPTV_RESERVED_VIDS") {
        let trimmed = env_val.trim();
        if !trimmed.is_empty() {
            return trimmed
                .split_whitespace()
                .filter_map(|t| t.parse::<u16>().ok())
                .collect();
        }
    }

    let mdio_dir = resolve_path("/sys/bus/mdio_bus/drivers/rtl8372n");
    if let Ok(entries) = fs::read_dir(&mdio_dir) {
        for ent in entries.flatten() {
            if let Some(name) = ent.file_name().to_str() {
                if name.contains(':') {
                    return vec![59, 60, 61, 62];
                }
            }
        }
    }

    let dt_root = resolve_path("/proc/device-tree");
    if dt_root.is_dir() && dt_contains_compat(&dt_root, "zte,zx279133-rtl8372n", 3) {
        return vec![59, 60, 61, 62];
    }
    Vec::new()
}

fn dt_contains_compat(dir: &Path, needle: &str, max_depth: usize) -> bool {
    if max_depth == 0 {
        return false;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    for ent in entries.flatten() {
        let path = ent.path();
        if path.is_dir() {
            let compat = path.join("compatible");
            if let Ok(bytes) = fs::read(&compat) {
                if bytes.windows(needle.len()).any(|w| w == needle.as_bytes()) {
                    return true;
                }
            }
            if max_depth > 1 && dt_contains_compat(&path, needle, max_depth - 1) {
                return true;
            }
        }
    }
    false
}

/// Locate anonymous or named `network.@device[*]` section for `br-lan` (zero hardcoding).
pub fn find_br_lan_section() -> Option<String> {
    let target_br = uci_get("network.lan.device")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "br-lan".to_string());

    if use_uci_cli("network") {
        if let Ok(out) = Command::new("uci").args(["-q", "show", "network"]).output() {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                let mut cur = String::new();
                for line in text.lines() {
                    if let Some((lhs, rhs)) = line.split_once('=') {
                        let parts: Vec<&str> = lhs.split('.').collect();
                        if parts.len() == 2 && rhs.trim_matches('\'') == "device" {
                            cur = parts[1].to_string();
                        } else if parts.len() == 3 && parts[2] == "name" {
                            let val = rhs.trim().trim_matches('\'').trim_matches('"');
                            if !cur.is_empty() && parts[1] == cur && val == target_br {
                                return Some(cur);
                            }
                        }
                    }
                }
            }
        }
        return None;
    }

    let pkg = UciPackage::load("network")?;
    for (idx, sec) in pkg.sections_by_type("device").enumerate() {
        if sec.get("name") == Some(target_br.as_str()) {
            return Some(
                sec.name
                    .clone()
                    .unwrap_or_else(|| format!("@device[{idx}]")),
            );
        }
    }
    None
}

pub fn get_section_ports_raw(sec: &str) -> Vec<String> {
    if sec.is_empty() {
        return Vec::new();
    }
    let ports = uci_get_words(&format!("network.{sec}.ports"));
    if !ports.is_empty() {
        return ports;
    }
    uci_get_words(&format!("network.{sec}.ifname"))
}

pub fn get_section_ports(sec: &str) -> Vec<String> {
    let mut out = Vec::new();
    for tok in get_section_ports_raw(sec) {
        add_unique_word(&mut out, extract_base_port(&tok));
    }
    out
}

pub fn get_tracked_pulled_ports() -> Vec<String> {
    let mut out = Vec::new();
    for tok in uci_get_words("zte_iptv.main._pulled_ports") {
        let base = extract_base_port(&tok);
        if is_candidate_lan_port(base) {
            add_unique_word(&mut out, base);
        }
    }
    for tok in uci_get_words("network.zte_iptv_br.ports") {
        let base = extract_base_port(&tok);
        if is_candidate_lan_port(base) {
            add_unique_word(&mut out, base);
        }
    }
    order_lan_ports(&out)
}

pub fn get_full_lan_pool(br_sec: Option<&str>) -> Vec<String> {
    let cur = br_sec.map(get_section_ports).unwrap_or_default();
    let pulled = get_tracked_pulled_ports();
    let mut out = Vec::new();
    for tok in cur.iter().chain(pulled.iter()) {
        let base = extract_base_port(tok);
        if is_candidate_lan_port(base) {
            add_unique_word(&mut out, base);
        }
    }
    order_lan_ports(&out)
}

pub fn find_pon_netdev() -> Option<String> {
    let drv_dir = resolve_path("/sys/bus/platform/drivers/zx279133-pon");
    if let Ok(entries) = fs::read_dir(&drv_dir) {
        let mut dev_dirs: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        dev_dirs.sort();
        for d in dev_dirs {
            let net_dir = d.join("net");
            if let Ok(nets) = fs::read_dir(&net_dir) {
                let mut names: Vec<String> = nets
                    .flatten()
                    .filter(|e| e.path().is_dir())
                    .filter_map(|e| e.file_name().to_str().map(|s| s.to_string()))
                    .collect();
                names.sort();
                if let Some(first) = names.into_iter().next() {
                    return Some(first);
                }
            }
        }
    }
    if let Some(dev) = uci_get("pon.main.device").filter(|s| !s.is_empty()) {
        if resolve_path(&format!("/sys/class/net/{dev}")).is_dir() {
            return Some(dev);
        }
    }
    if resolve_path("/sys/class/net/pon").is_dir() {
        return Some("pon".to_string());
    }
    None
}

pub fn discover_wan_candidates() -> Vec<String> {
    let mut list = Vec::new();
    if let Some(pon_dev) = find_pon_netdev() {
        add_unique_word(&mut list, &pon_dev);
    }
    let wan_u = uci_get("network.wan.device")
        .filter(|s| !s.is_empty())
        .or_else(|| uci_get("network.wan.ifname").filter(|s| !s.is_empty()));
    if let Some(w) = wan_u {
        let base = w.split('.').next().unwrap_or("");
        if !base.is_empty() && !base.starts_with("br-") && !base.starts_with('@') {
            add_unique_word(&mut list, base);
        }
    }
    for p in ["pon", "wan", "eth0", "eth1"] {
        if resolve_path(&format!("/sys/class/net/{p}")).is_dir() {
            add_unique_word(&mut list, p);
        }
    }
    list
}

pub fn resolve_wan_dev() -> String {
    if let Some(cfg_dev) = uci_get("zte_iptv.main.wan_dev").filter(|s| !s.is_empty() && s != "auto") {
        let base = cfg_dev.split('.').next().unwrap_or(&cfg_dev);
        if !base.is_empty() {
            return base.to_string();
        }
    }
    if let Some(pon_dev) = find_pon_netdev() {
        return pon_dev;
    }
    let wan_u = uci_get("network.wan.device")
        .filter(|s| !s.is_empty())
        .or_else(|| uci_get("network.wan.ifname").filter(|s| !s.is_empty()));
    if let Some(w) = wan_u {
        let base = w.split('.').next().unwrap_or("");
        if !base.is_empty() && !base.starts_with("br-") && !base.starts_with('@') {
            return base.to_string();
        }
    }
    "pon".to_string()
}

pub fn get_iface_mac_upper(dev: &str) -> String {
    if dev.is_empty() {
        return String::new();
    }
    read_trimmed(&format!("/sys/class/net/{dev}/address"))
        .map(|s| s.to_ascii_uppercase())
        .unwrap_or_default()
}

pub fn build_current_opt60_hex() -> Result<Option<String>, ()> {
    let mac_cfg = uci_get("zte_iptv.main.macaddr").unwrap_or_default();
    let wan_dev = resolve_wan_dev();
    let eff_mac = if !mac_cfg.is_empty() {
        mac_cfg.to_ascii_uppercase()
    } else {
        get_iface_mac_upper(&wan_dev)
    };
    let cfg = Opt60Config {
        auth_type: uci_get_or("zte_iptv.main.auth_type", "none"),
        vendorid: uci_get("zte_iptv.main.vendorid").unwrap_or_default(),
        opt60_hex: uci_get("zte_iptv.main.opt60_hex").unwrap_or_default(),
        auth_algo: uci_get_or("zte_iptv.main.auth_algo", "plain"),
        auth_user: uci_get("zte_iptv.main.auth_user").unwrap_or_default(),
        auth_pass: uci_get("zte_iptv.main.auth_pass").unwrap_or_default(),
        auth_vendor: uci_get_or("zte_iptv.main.auth_vendor", "CTCIPTV"),
        auth_template: uci_get_or("zte_iptv.main.auth_template", "{vendor}|{user}|{pass}"),
        eff_mac_upper: eff_mac,
        timestamp_sec: libc_ffi::realtime_sec(),
    };
    build_option60_payload_hex(&cfg)
}

pub fn get_active_opt60_hex() -> String {
    let auth_type = uci_get_or("zte_iptv.main.auth_type", "none");
    if auth_type == "ascii" {
        if let Some(vid) = uci_get("network.zte_iptv_wan.vendorid").filter(|s| !s.is_empty()) {
            return ascii_to_hex(&vid);
        }
        return String::new();
    }
    for sopt in uci_get_list("network.zte_iptv_wan.sendopts") {
        let lower = sopt.to_ascii_lowercase();
        if lower.starts_with("0x3c:") || lower.starts_with("3c:") || lower.starts_with("60:") {
            if let Some(hex) = normalize_hex_str(&sopt) {
                return hex;
            }
        }
    }
    String::new()
}

/// Zero-fork `/proc/<pid>/cmdline` check for whether a daemon (`zte-iptv-omcproxy` / `zte-iptv-msd`) is running.
pub fn is_daemon_running(daemon_name: &str) -> bool {
    let my_pid = unsafe { libc_ffi::getpid() } as u32;
    let proc_dir = resolve_path("/proc");
    let Ok(entries) = fs::read_dir(&proc_dir) else {
        return false;
    };
    for ent in entries.flatten() {
        let Some(fname) = ent.file_name().to_str().map(|s| s.to_string()) else {
            continue;
        };
        let Ok(pid) = fname.parse::<u32>() else {
            continue;
        };
        if pid == my_pid {
            continue;
        }
        let Ok(bytes) = fs::read(ent.path().join("cmdline")) else {
            continue;
        };
        if bytes.is_empty() {
            continue;
        }
        let argv: Vec<&str> = bytes
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .filter_map(|s| std::str::from_utf8(s).ok())
            .collect();
        if let Some(a0) = argv.first() {
            let base0 = a0.rsplit('/').next().unwrap_or(a0);
            if base0 == daemon_name {
                return true;
            }
            if base0 == "zte-core" && argv.get(1).copied() == Some(daemon_name) {
                return true;
            }
        }
    }
    false
}

pub fn run_quiet(prog: &str, args: &[&str]) -> bool {
    Command::new(prog)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn write_sysfs_quiet(abs_path: &str, val: &str) {
    let p = resolve_path(abs_path);
    if p.exists() {
        let _ = write_text(abs_path, val);
    }
}

pub fn cleanup_runtime_routes(tbl: u16) {
    let main_opt121 = resolve_path(&format!("{STATE_DIR}/main_opt121.routes"));
    if let Ok(text) = fs::read_to_string(&main_opt121) {
        for line in text.lines() {
            let mut toks = line.split_whitespace();
            let (Some(dst), gw, dev) = (toks.next(), toks.next(), toks.next()) else {
                continue;
            };
            if let (Some(g), Some(d)) = (gw, dev) {
                if !g.is_empty() && g != "0.0.0.0" {
                    let _ = run_quiet("ip", &["-4", "route", "del", dst, "via", g, "dev", d, "metric", "208"]);
                } else if !d.is_empty() {
                    let _ = run_quiet("ip", &["-4", "route", "del", dst, "dev", d, "metric", "208"]);
                }
            }
        }
    }
    let tbl_s = tbl.to_string();
    let _ = run_quiet("ip", &["-4", "route", "flush", "table", &tbl_s]);
    let _ = fs::remove_dir_all(resolve_path(STATE_DIR));
}

pub fn seed_runtime_table_guard(
    tbl: u16,
    mode: &str,
    lan_cidr: &str,
    lan_ip: &str,
    wan_subif: &str,
    auth_type: &str,
) {
    let tbl_s = tbl.to_string();
    let _ = run_quiet(
        "ip",
        &["-4", "route", "replace", "unreachable", "default", "metric", "65535", "table", &tbl_s],
    );

    if mode == "ipoe_route"
        && !lan_cidr.is_empty()
        && !lan_ip.is_empty()
        && resolve_path("/sys/class/net/br-iptv").is_dir()
    {
        let _ = run_quiet(
            "ip",
            &[
                "-4", "route", "replace", lan_cidr, "dev", "br-iptv", "scope", "link", "src",
                lan_ip, "table", &tbl_s,
            ],
        );
    }

    if mode != "ipoe_bridge"
        && auth_type == "static_unauth"
        && !wan_subif.is_empty()
        && resolve_path(&format!("/sys/class/net/{wan_subif}")).is_dir()
    {
        let st_ip = uci_get_or("zte_iptv.main.static_ipaddr", "10.254.253.2");
        let st_mask = uci_get_or("zte_iptv.main.static_netmask", "255.255.255.252");
        let st_gw = uci_get("zte_iptv.main.static_gateway").unwrap_or_default();
        if let Some((net, pfx)) = ipcalc_v4(&st_ip, &st_mask) {
            let cidr = format!("{net}/{pfx}");
            let _ = run_quiet(
                "ip",
                &[
                    "-4", "route", "replace", &cidr, "dev", wan_subif, "scope", "link", "src",
                    &st_ip, "table", &tbl_s,
                ],
            );
        }
        if !st_gw.is_empty() {
            let gw32 = format!("{st_gw}/32");
            let _ = run_quiet(
                "ip",
                &[
                    "-4", "route", "replace", &gw32, "dev", wan_subif, "scope", "link", "src",
                    &st_ip, "table", &tbl_s,
                ],
            );
            let _ = run_quiet(
                "ip",
                &[
                    "-4", "route", "replace", "default", "via", &st_gw, "dev", wan_subif, "src",
                    &st_ip, "table", &tbl_s,
                ],
            );
        }
    }
}

pub fn set_bridge_ports(sec: &str, ports_list: &[String], spec_pool: &[String]) -> bool {
    let cur_raw = get_section_ports_raw(sec);
    let new_list = resolve_bridge_port_specs(ports_list, &cur_raw, spec_pool);
    let _ = uci_delete(&format!("network.{sec}.ports"));
    let _ = uci_delete(&format!("network.{sec}.ifname"));
    let mut ok = true;
    for tok in new_list {
        if !uci_add_list(&format!("network.{sec}.ports={tok}")) {
            ok = false;
        }
    }
    ok
}
