// SPDX-License-Identifier: GPL-2.0-only
//! `npu-qos`: ZX279133/ZX279132 hardware NPU QoS shaper, WRR scheduler,
//! feature-flag, and tunnel offload (`ZTE_NPU_CTL_IOC_TUN_OP`) control applet.

use crate::npu_ctl::{errno_msg, LinuxNpuCtl, NpuCtl};
use std::io::{self, Write};
use zte_sys::libc_ffi::{copy_str_to_buf, cstr_from_buf};
use zte_sys::uapi_npu::{
    zte_npu_qos_op_req, zte_npu_qos_status, zte_npu_tun_op_req, ZTE_NPU_CTL_VERSION,
    ZTE_NPU_QOS_F_4IN6_PPPOE_ENABLED, ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED,
    ZTE_NPU_QOS_F_NAT66_ENABLED, ZTE_NPU_QOS_F_POLICE_ENABLED, ZTE_NPU_QOS_F_SQM_ENABLED,
    ZTE_NPU_QOS_MAX_SCHEDS, ZTE_NPU_QOS_MAX_SHAPERS, ZTE_NPU_QOS_OP_CLEAR_SCHED,
    ZTE_NPU_QOS_OP_CLEAR_SHAPER, ZTE_NPU_QOS_OP_SET_FLAGS, ZTE_NPU_QOS_OP_SET_SCHED,
    ZTE_NPU_QOS_OP_SET_SHAPER, ZTE_NPU_TUN_CMD_MAX, ZTE_NPU_TUN_OP_GET, ZTE_NPU_TUN_OP_SET_CMD,
};

const NPU_QOS_USAGE: &str = "\
Usage:
  npu-qos status
  npu-qos flags [nat66=0|1] [4in6_pppoe=0|1]
  npu-qos set IFACE RATE_KBPS [CAP_RAW [port|QUEUE]]
  npu-qos clear IFACE [port|QUEUE]
  npu-qos schedule IFACE STRICT_QUEUE|none W0 W1 W2 W3 W4 W5 W6 W7
  npu-qos clear-scheduler IFACE
  npu-qos tun [CMD...]
";

/// Parses strict boolean flag value (`1|true|on|Y|y` vs `0|false|off|N|n`).
pub fn parse_bool_strict(s: &str) -> Option<bool> {
    match s {
        "1" | "true" | "on" | "Y" | "y" => Some(true),
        "0" | "false" | "off" | "N" | "n" => Some(false),
        _ => None,
    }
}

/// Parses unsigned 32-bit decimal integer (must start with ASCII digit, no sign/whitespace).
pub fn parse_u32_strict(s: &str) -> Option<u32> {
    let first = s.as_bytes().first()?;
    if !first.is_ascii_digit() {
        return None;
    }
    s.parse::<u32>().ok()
}

/// Parses shaper queue target (`""` or `"port"` -> `8`, `"0".."7"` -> `0..=7`).
pub fn parse_queue_or_port(s: &str) -> Option<u8> {
    if s.is_empty() || s == "port" {
        return Some(8);
    }
    let q = parse_u32_strict(s)?;
    if q > 7 {
        return None;
    }
    Some(q as u8)
}

/// Validates a Linux netdev interface name accepted by `npu-qos` (1..=15 chars, `[A-Za-z0-9._-]`).
pub fn valid_ifname(s: &str) -> bool {
    if s.is_empty() || s.len() >= 16 {
        return false;
    }
    s.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

/// Pure formatting of `ZTE_NPU_CTL_IOC_GET_QOS_STATUS` matching `npu_qos.c` byte-for-byte.
pub fn write_qos_status(st: &zte_npu_qos_status, out: &mut dyn Write) -> io::Result<()> {
    writeln!(
        out,
        "version={} enabled={} seddr_mb={} plcr_buckets={} rate_unit=kbps cap_unit=raw full_sqm=1 nat66={} 4in6_pppoe={}",
        st.version,
        u32::from((st.flags & ZTE_NPU_QOS_F_SQM_ENABLED) != 0),
        st.seddr_mb,
        st.plcr_buckets,
        u32::from((st.flags & ZTE_NPU_QOS_F_NAT66_ENABLED) != 0),
        u32::from((st.flags & ZTE_NPU_QOS_F_4IN6_PPPOE_ENABLED) != 0),
    )?;

    let n_shapers = (st.shaper_count as usize).min(ZTE_NPU_QOS_MAX_SHAPERS);
    for sh in &st.shapers[..n_shapers] {
        let iface = cstr_from_buf(&sh.ifname);
        if sh.queue >= 8 {
            writeln!(
                out,
                "shaper iface={iface} port={} queue=port rate_kbps={} nominal_kbps={} fill_time={} fill={} cap_raw={} bdp_red={} applied={} uncertain={} owner=0x{:x} clock_hz={}",
                sh.port,
                sh.rate_kbps,
                sh.nominal_kbps,
                sh.fill_time,
                sh.fill,
                sh.cap_raw,
                sh.bdp_red,
                sh.applied,
                sh.uncertain,
                sh.owner,
                sh.clock_hz,
            )?;
        } else {
            writeln!(
                out,
                "shaper iface={iface} port={} queue={} rate_kbps={} nominal_kbps={} fill_time={} fill={} cap_raw={} bdp_red={} applied={} uncertain={} owner=0x{:x} clock_hz={}",
                sh.port,
                sh.queue,
                sh.rate_kbps,
                sh.nominal_kbps,
                sh.fill_time,
                sh.fill,
                sh.cap_raw,
                sh.bdp_red,
                sh.applied,
                sh.uncertain,
                sh.owner,
                sh.clock_hz,
            )?;
        }
    }

    let n_scheds = (st.sched_count as usize).min(ZTE_NPU_QOS_MAX_SCHEDS);
    for sc in &st.scheds[..n_scheds] {
        let iface = cstr_from_buf(&sc.ifname);
        if sc.strict_queue >= 8 {
            writeln!(
                out,
                "scheduler iface={iface} port={} strict_queue=none w0={} w1={} w2={} w3={} w4={} w5={} w6={} w7={} applied={} uncertain={} owner=0x{:x}",
                sc.port,
                sc.weights[0],
                sc.weights[1],
                sc.weights[2],
                sc.weights[3],
                sc.weights[4],
                sc.weights[5],
                sc.weights[6],
                sc.weights[7],
                sc.applied,
                sc.uncertain,
                sc.owner,
            )?;
        } else {
            writeln!(
                out,
                "scheduler iface={iface} port={} strict_queue={} w0={} w1={} w2={} w3={} w4={} w5={} w6={} w7={} applied={} uncertain={} owner=0x{:x}",
                sc.port,
                sc.strict_queue,
                sc.weights[0],
                sc.weights[1],
                sc.weights[2],
                sc.weights[3],
                sc.weights[4],
                sc.weights[5],
                sc.weights[6],
                sc.weights[7],
                sc.applied,
                sc.uncertain,
                sc.owner,
            )?;
        }
    }

    Ok(())
}

/// Pure formatting of `npu-qos flags` output matching `npu_qos.c` byte-for-byte.
pub fn write_qos_flags(flags: u32, out: &mut dyn Write) -> io::Result<()> {
    writeln!(
        out,
        "sqm={} police={} mac_limits={} nat66={} 4in6_pppoe={}",
        u32::from((flags & ZTE_NPU_QOS_F_SQM_ENABLED) != 0),
        u32::from((flags & ZTE_NPU_QOS_F_POLICE_ENABLED) != 0),
        u32::from((flags & ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED) != 0),
        u32::from((flags & ZTE_NPU_QOS_F_NAT66_ENABLED) != 0),
        u32::from((flags & ZTE_NPU_QOS_F_4IN6_PPPOE_ENABLED) != 0),
    )
}

/// Pure formatting of `ZTE_NPU_CTL_IOC_TUN_OP` response.
pub fn write_tun_status(req: &zte_npu_tun_op_req, out: &mut dyn Write) -> io::Result<()> {
    writeln!(
        out,
        "version={} enabled={} active={} auto_discover={} route_fib={} ppu_armed={} rss_isolated={} esp_rss_active={} dev_count={} rx_xmit_packets={} rx_xmit_bytes={} rx_csum_valid={} rx_route_hits={} rx_bypass_hits={} rx_ring_drops={} rx_fallbacks={} rx_esp_hash_packets={}",
        req.version,
        req.enabled,
        req.active,
        req.auto_discover,
        req.route_fib,
        req.ppu_armed,
        req.rss_isolated,
        req.esp_rss_active,
        req.dev_count,
        req.rx_xmit_packets,
        req.rx_xmit_bytes,
        req.rx_csum_valid,
        req.rx_route_hits,
        req.rx_bypass_hits,
        req.rx_ring_drops,
        req.rx_fallbacks,
        req.rx_esp_hash_packets,
    )
}

fn cmd_status(ctl: &dyn NpuCtl, stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32 {
    let mut st = Box::new(zte_npu_qos_status::default());
    st.version = ZTE_NPU_CTL_VERSION;
    if let Err(err) = ctl.get_qos_status(&mut st) {
        let _ = writeln!(stderr, "npu-qos: status query failed: {}", errno_msg(err));
        return 1;
    }
    let _ = write_qos_status(&st, stdout);
    0
}

fn cmd_flags(
    args: &[String],
    ctl: &dyn NpuCtl,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let mut mask = 0u32;
    let mut val = 0u32;

    for arg in args.iter().skip(2) {
        let Some((key, raw_val)) = arg.split_once('=') else {
            let _ = writeln!(
                stderr,
                "npu-qos: invalid flag '{arg}' (expected nat66=0|1 or 4in6_pppoe=0|1)"
            );
            return 2;
        };
        if key.is_empty() || raw_val.is_empty() {
            let _ = writeln!(
                stderr,
                "npu-qos: invalid flag '{arg}' (expected nat66=0|1 or 4in6_pppoe=0|1)"
            );
            return 2;
        }
        let bit = match key {
            "nat66" => ZTE_NPU_QOS_F_NAT66_ENABLED,
            "4in6_pppoe" | "4in6-pppoe" => ZTE_NPU_QOS_F_4IN6_PPPOE_ENABLED,
            _ => {
                let _ = writeln!(
                    stderr,
                    "npu-qos: unsupported flag '{key}' (allowed: nat66, 4in6_pppoe)"
                );
                return 2;
            }
        };
        let Some(en) = parse_bool_strict(raw_val) else {
            let _ = writeln!(
                stderr,
                "npu-qos: invalid value '{raw_val}' for '{key}' (expected 0|1)"
            );
            return 2;
        };
        mask |= bit;
        if en {
            val |= bit;
        } else {
            val &= !bit;
        }
    }

    if mask != 0 {
        let mut req = zte_npu_qos_op_req {
            version: ZTE_NPU_CTL_VERSION,
            op: ZTE_NPU_QOS_OP_SET_FLAGS,
            flags_mask: mask,
            flags_val: val,
            ..Default::default()
        };
        if let Err(err) = ctl.qos_op(&mut req) {
            let _ = writeln!(stderr, "npu-qos: flags update failed: {}", errno_msg(err));
            return 1;
        }
    }

    let mut st = Box::new(zte_npu_qos_status::default());
    st.version = ZTE_NPU_CTL_VERSION;
    if let Err(err) = ctl.get_qos_status(&mut st) {
        let _ = writeln!(stderr, "npu-qos: flags query failed: {}", errno_msg(err));
        return 1;
    }

    if mask != 0 && (st.flags & mask) != (val & mask) {
        let _ = writeln!(
            stderr,
            "npu-qos: kernel did not apply requested flags (mask=0x{:x} want=0x{:x} got=0x{:x})",
            mask,
            val & mask,
            st.flags & mask
        );
        return 1;
    }

    let _ = write_qos_flags(st.flags, stdout);
    0
}

fn cmd_tun(
    args: &[String],
    ctl: &dyn NpuCtl,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let mut req = Box::new(zte_npu_tun_op_req::default());
    req.version = ZTE_NPU_CTL_VERSION;

    let sub = &args[2..];
    let writable = if sub.is_empty() || (sub.len() == 1 && sub[0] == "status") {
        req.op = ZTE_NPU_TUN_OP_GET;
        false
    } else {
        let joined = sub.join(" ");
        let bytes = joined.as_bytes();
        if bytes.is_empty() || bytes.len() > ZTE_NPU_TUN_CMD_MAX || bytes.contains(&0) {
            let _ = writeln!(
                stderr,
                "npu-qos: invalid tun command length (1..={ZTE_NPU_TUN_CMD_MAX})"
            );
            return 2;
        }
        req.op = ZTE_NPU_TUN_OP_SET_CMD;
        req.cmd_len = bytes.len() as u32;
        req.cmd[..bytes.len()].copy_from_slice(bytes);
        true
    };

    let res = ctl.tun_op(&mut req, writable);
    // Clear command payload buffer after ioctl (mirrors kernel memzero_explicit)
    req.cmd.fill(0);
    req.cmd_len = 0;

    if let Err(err) = res {
        let _ = writeln!(stderr, "npu-qos: tun failed: {}", errno_msg(err));
        return 1;
    }
    let _ = write_tun_status(&req, stdout);
    0
}

/// Core testable `npu-qos` runner (`args[0]` = applet name, `args[1..]` = subcommand & args).
pub fn run_npu_qos(
    args: &[String],
    ctl: &dyn NpuCtl,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("status");

    if cmd == "-h" || cmd == "--help" {
        let _ = stdout.write_all(NPU_QOS_USAGE.as_bytes());
        return 0;
    }

    if cmd == "status" {
        if args.len() > 2 {
            let _ = stderr.write_all(NPU_QOS_USAGE.as_bytes());
            return 2;
        }
        return cmd_status(ctl, stdout, stderr);
    }

    if cmd == "flags" {
        return cmd_flags(args, ctl, stdout, stderr);
    }

    if cmd == "tun" {
        return cmd_tun(args, ctl, stdout, stderr);
    }

    let mut req = zte_npu_qos_op_req {
        version: ZTE_NPU_CTL_VERSION,
        ..Default::default()
    };

    match cmd {
        "set" => {
            if args.len() < 4 || args.len() > 6 || !valid_ifname(&args[2]) {
                let _ = stderr.write_all(NPU_QOS_USAGE.as_bytes());
                return 2;
            }
            let Some(rate) = parse_u32_strict(&args[3]).filter(|&r| r >= 1 && r <= 10_000_000)
            else {
                let _ = writeln!(
                    stderr,
                    "npu-qos: invalid RATE_KBPS '{}' (1..10000000)",
                    args[3]
                );
                return 2;
            };
            let cap = if args.len() >= 5 {
                let Some(c) = parse_u32_strict(&args[4]).filter(|&c| c <= 0x3fffff) else {
                    let _ = writeln!(
                        stderr,
                        "npu-qos: invalid CAP_RAW '{}' (0..4194303)",
                        args[4]
                    );
                    return 2;
                };
                c
            } else {
                0
            };
            let queue = if args.len() >= 6 {
                let Some(q) = parse_queue_or_port(&args[5]) else {
                    let _ = writeln!(
                        stderr,
                        "npu-qos: invalid target '{}' (port or 0..7)",
                        args[5]
                    );
                    return 2;
                };
                q
            } else {
                8
            };
            req.op = ZTE_NPU_QOS_OP_SET_SHAPER;
            copy_str_to_buf(&mut req.ifname, &args[2]);
            req.queue = queue;
            req.rate_kbps = rate;
            req.cap_raw = cap;
        }
        "clear" => {
            if args.len() < 3 || args.len() > 4 || !valid_ifname(&args[2]) {
                let _ = stderr.write_all(NPU_QOS_USAGE.as_bytes());
                return 2;
            }
            let queue = if args.len() == 4 {
                let Some(q) = parse_queue_or_port(&args[3]) else {
                    let _ = writeln!(
                        stderr,
                        "npu-qos: invalid target '{}' (port or 0..7)",
                        args[3]
                    );
                    return 2;
                };
                q
            } else {
                8
            };
            req.op = ZTE_NPU_QOS_OP_CLEAR_SHAPER;
            copy_str_to_buf(&mut req.ifname, &args[2]);
            req.queue = queue;
        }
        "schedule" => {
            if args.len() != 12 || !valid_ifname(&args[2]) {
                let _ = stderr.write_all(NPU_QOS_USAGE.as_bytes());
                return 2;
            }
            let sq = if args[3] == "none" {
                8u8
            } else {
                let Some(v) = parse_u32_strict(&args[3]).filter(|&v| v <= 7) else {
                    let _ = writeln!(stderr, "npu-qos: invalid STRICT_QUEUE '{}'", args[3]);
                    return 2;
                };
                v as u8
            };
            for i in 0..8 {
                let Some(w) = parse_u32_strict(&args[4 + i]).filter(|&w| (1..=262_143).contains(&w))
                else {
                    let _ = writeln!(
                        stderr,
                        "npu-qos: invalid weight '{}' (1..262143)",
                        args[4 + i]
                    );
                    return 2;
                };
                req.weights[i] = w;
            }
            req.op = ZTE_NPU_QOS_OP_SET_SCHED;
            copy_str_to_buf(&mut req.ifname, &args[2]);
            req.strict_queue = sq;
        }
        "clear-scheduler" => {
            if args.len() != 3 || !valid_ifname(&args[2]) {
                let _ = stderr.write_all(NPU_QOS_USAGE.as_bytes());
                return 2;
            }
            req.op = ZTE_NPU_QOS_OP_CLEAR_SCHED;
            copy_str_to_buf(&mut req.ifname, &args[2]);
        }
        _ => {
            let _ = stderr.write_all(NPU_QOS_USAGE.as_bytes());
            return 2;
        }
    }

    if let Err(err) = ctl.qos_op(&mut req) {
        let _ = writeln!(stderr, "npu-qos: {cmd} failed: {}", errno_msg(err));
        return 1;
    }
    0
}

/// Public applet entrypoint (`args[0]` = applet name, `args[1..]` = CLI subcommand & args).
pub fn main_npu_qos(args: &[String]) -> i32 {
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let ctl = LinuxNpuCtl::new();
    run_npu_qos(args, &ctl, &mut stdout, &mut stderr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use zte_sys::libc_ffi::EACCES;
    use zte_sys::uapi_npu::{
        zte_npu_client_req, zte_npu_clients_resp, zte_npu_qos_sched_entry,
        zte_npu_qos_shaper_entry, zte_npu_wan_ports_req,
    };

    fn svec(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[derive(Default)]
    struct MockCtl {
        status: RefCell<zte_npu_qos_status>,
        last_op: RefCell<Option<zte_npu_qos_op_req>>,
        last_tun: RefCell<Option<(zte_npu_tun_op_req, String, bool)>>,
        tun_resp: RefCell<zte_npu_tun_op_req>,
        ignore_flag_updates: bool,
        fail_errno: Option<i32>,
    }

    impl NpuCtl for MockCtl {
        fn get_qos_status(&self, st: &mut zte_npu_qos_status) -> Result<(), i32> {
            if let Some(e) = self.fail_errno {
                return Err(e);
            }
            *st = *self.status.borrow();
            Ok(())
        }
        fn qos_op(&self, req: &mut zte_npu_qos_op_req) -> Result<(), i32> {
            if let Some(e) = self.fail_errno {
                return Err(e);
            }
            *self.last_op.borrow_mut() = Some(*req);
            if req.op == ZTE_NPU_QOS_OP_SET_FLAGS && !self.ignore_flag_updates {
                let mut st = self.status.borrow_mut();
                st.flags = (st.flags & !req.flags_mask) | (req.flags_val & req.flags_mask);
            }
            Ok(())
        }
        fn tun_op(&self, req: &mut zte_npu_tun_op_req, writable: bool) -> Result<(), i32> {
            if let Some(e) = self.fail_errno {
                return Err(e);
            }
            let cmd_str = String::from_utf8_lossy(&req.cmd[..req.cmd_len as usize]).into_owned();
            *self.last_tun.borrow_mut() = Some((*req, cmd_str, writable));
            *req = *self.tun_resp.borrow();
            Ok(())
        }
        fn get_clients(&self, _resp: &mut zte_npu_clients_resp) -> Result<(), i32> {
            Ok(())
        }
        fn set_client(&self, _req: &mut zte_npu_client_req) -> Result<(), i32> {
            Ok(())
        }
        fn sync_wan_ports(
            &self,
            _req: &mut zte_npu_wan_ports_req,
            _writable: bool,
        ) -> Result<(), i32> {
            Ok(())
        }
    }

    #[test]
    fn test_status_formatting_exact() {
        let ctl = MockCtl::default();
        {
            let mut st = ctl.status.borrow_mut();
            st.version = 2;
            st.flags = ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_NAT66_ENABLED;
            st.seddr_mb = 32;
            st.plcr_buckets = 2028;
            st.shaper_count = 2;
            let mut sh0 = zte_npu_qos_shaper_entry::default();
            copy_str_to_buf(&mut sh0.ifname, "pon");
            sh0.port = 6;
            sh0.queue = 8;
            sh0.rate_kbps = 100000;
            sh0.nominal_kbps = 99980;
            sh0.fill_time = 10;
            sh0.fill = 20;
            sh0.cap_raw = 4096;
            sh0.bdp_red = 1;
            sh0.applied = 1;
            sh0.uncertain = 0;
            sh0.owner = 0x1a2b;
            sh0.clock_hz = 250_000_000;
            st.shapers[0] = sh0;

            let mut sh1 = zte_npu_qos_shaper_entry::default();
            copy_str_to_buf(&mut sh1.ifname, "lan1");
            sh1.port = 4;
            sh1.queue = 3;
            sh1.rate_kbps = 50000;
            sh1.applied = 1;
            st.shapers[1] = sh1;

            st.sched_count = 2;
            let mut sc0 = zte_npu_qos_sched_entry::default();
            copy_str_to_buf(&mut sc0.ifname, "pon");
            sc0.port = 6;
            sc0.strict_queue = 8;
            sc0.weights = [1, 2, 3, 4, 5, 6, 7, 8];
            sc0.applied = 1;
            sc0.owner = 0xdeadbeef;
            st.scheds[0] = sc0;

            let mut sc1 = zte_npu_qos_sched_entry::default();
            copy_str_to_buf(&mut sc1.ifname, "lan1");
            sc1.port = 4;
            sc1.strict_queue = 7;
            sc1.weights = [10, 20, 30, 40, 50, 60, 70, 80];
            sc1.applied = 1;
            st.scheds[1] = sc1;
        }

        // Default (no args) runs status
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run_npu_qos(&svec(&["npu-qos"]), &ctl, &mut out, &mut err), 0);
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines[0],
            "version=2 enabled=1 seddr_mb=32 plcr_buckets=2028 rate_unit=kbps cap_unit=raw full_sqm=1 nat66=1 4in6_pppoe=0"
        );
        assert_eq!(
            lines[1],
            "shaper iface=pon port=6 queue=port rate_kbps=100000 nominal_kbps=99980 fill_time=10 fill=20 cap_raw=4096 bdp_red=1 applied=1 uncertain=0 owner=0x1a2b clock_hz=250000000"
        );
        assert!(lines[2].starts_with("shaper iface=lan1 port=4 queue=3 rate_kbps=50000 "));
        assert_eq!(
            lines[3],
            "scheduler iface=pon port=6 strict_queue=none w0=1 w1=2 w2=3 w3=4 w4=5 w5=6 w6=7 w7=8 applied=1 uncertain=0 owner=0xdeadbeef"
        );
        assert_eq!(
            lines[4],
            "scheduler iface=lan1 port=4 strict_queue=7 w0=10 w1=20 w2=30 w3=40 w4=50 w5=60 w6=70 w7=80 applied=1 uncertain=0 owner=0x0"
        );
    }

    #[test]
    fn test_flags_set_verify_and_errors() {
        let ctl = MockCtl::default();
        ctl.status.borrow_mut().flags = ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_POLICE_ENABLED;

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_npu_qos(
                &svec(&["npu-qos", "flags", "nat66=on", "4in6-pppoe=1"]),
                &ctl,
                &mut out,
                &mut err
            ),
            0
        );
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "sqm=1 police=1 mac_limits=0 nat66=1 4in6_pppoe=1\n"
        );
        let op = ctl.last_op.borrow().unwrap();
        assert_eq!(op.op, ZTE_NPU_QOS_OP_SET_FLAGS);
        assert_eq!(
            op.flags_mask,
            ZTE_NPU_QOS_F_NAT66_ENABLED | ZTE_NPU_QOS_F_4IN6_PPPOE_ENABLED
        );
        assert_eq!(op.flags_val, op.flags_mask);

        // Kernel mismatch detection
        let bad_ctl = MockCtl {
            ignore_flag_updates: true,
            ..Default::default()
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_npu_qos(&svec(&["npu-qos", "flags", "nat66=1"]), &bad_ctl, &mut out, &mut err),
            1
        );
        assert!(String::from_utf8(err)
            .unwrap()
            .contains("kernel did not apply requested flags"));

        // Invalid flags
        for bad in [
            &["npu-qos", "flags", "nat66"][..],
            &["npu-qos", "flags", "nat66="][..],
            &["npu-qos", "flags", "=1"][..],
            &["npu-qos", "flags", "unknown=1"][..],
            &["npu-qos", "flags", "nat66=maybe"][..],
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            assert_eq!(run_npu_qos(&svec(bad), &ctl, &mut out, &mut err), 2);
        }
    }

    #[test]
    fn test_set_clear_schedule_and_clear_scheduler() {
        let ctl = MockCtl::default();
        let mut out = Vec::new();
        let mut err = Vec::new();

        // set shaper with cap and queue
        assert_eq!(
            run_npu_qos(
                &svec(&["npu-qos", "set", "pon", "500000", "65535", "2"]),
                &ctl,
                &mut out,
                &mut err
            ),
            0
        );
        let op = ctl.last_op.borrow().unwrap();
        assert_eq!(op.op, ZTE_NPU_QOS_OP_SET_SHAPER);
        assert_eq!(cstr_from_buf(&op.ifname), "pon");
        assert_eq!(op.rate_kbps, 500000);
        assert_eq!(op.cap_raw, 65535);
        assert_eq!(op.queue, 2);

        // clear shaper (default port -> queue 8)
        assert_eq!(
            run_npu_qos(&svec(&["npu-qos", "clear", "pon"]), &ctl, &mut out, &mut err),
            0
        );
        let op = ctl.last_op.borrow().unwrap();
        assert_eq!(op.op, ZTE_NPU_QOS_OP_CLEAR_SHAPER);
        assert_eq!(op.queue, 8);

        // schedule
        assert_eq!(
            run_npu_qos(
                &svec(&[
                    "npu-qos", "schedule", "pon", "none", "1", "2", "4", "8", "16", "32", "64",
                    "128",
                ]),
                &ctl,
                &mut out,
                &mut err
            ),
            0
        );
        let op = ctl.last_op.borrow().unwrap();
        assert_eq!(op.op, ZTE_NPU_QOS_OP_SET_SCHED);
        assert_eq!(op.strict_queue, 8);
        assert_eq!(op.weights, [1, 2, 4, 8, 16, 32, 64, 128]);

        // clear-scheduler
        assert_eq!(
            run_npu_qos(
                &svec(&["npu-qos", "clear-scheduler", "pon"]),
                &ctl,
                &mut out,
                &mut err
            ),
            0
        );
        assert_eq!(ctl.last_op.borrow().unwrap().op, ZTE_NPU_QOS_OP_CLEAR_SCHED);

        // Reject invalid arguments
        for bad in [
            &["npu-qos", "set", "pon", "0"][..],
            &["npu-qos", "set", "pon", "10000001"][..],
            &["npu-qos", "set", "pon", "1000", "4194304"][..],
            &["npu-qos", "set", "pon", "1000", "0", "8"][..],
            &["npu-qos", "set", "bad/if", "1000"][..],
            &["npu-qos", "set", "ifname_that_is_16", "1000"][..],
            &["npu-qos", "clear", "pon", "9"][..],
            &["npu-qos", "schedule", "pon", "8", "1", "1", "1", "1", "1", "1", "1", "1"][..],
            &["npu-qos", "schedule", "pon", "0", "0", "1", "1", "1", "1", "1", "1", "1"][..],
            &["npu-qos", "schedule", "pon", "0", "262144", "1", "1", "1", "1", "1", "1", "1"][..],
            &["npu-qos", "status", "extra"][..],
            &["npu-qos", "bogus"][..],
        ] {
            let mut o = Vec::new();
            let mut e = Vec::new();
            assert_eq!(run_npu_qos(&svec(bad), &ctl, &mut o, &mut e), 2, "bad={bad:?}");
        }
    }

    #[test]
    fn test_tun_op_get_and_set_cmd() {
        let ctl = MockCtl::default();
        {
            let mut tr = ctl.tun_resp.borrow_mut();
            tr.version = 2;
            tr.enabled = 1;
            tr.active = 1;
            tr.auto_discover = 1;
            tr.route_fib = 1;
            tr.ppu_armed = 1;
            tr.dev_count = 2;
            tr.rx_xmit_packets = 12345;
            tr.rx_xmit_bytes = 999999;
        }

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run_npu_qos(&svec(&["npu-qos", "tun"]), &ctl, &mut out, &mut err), 0);
        let (req, cmd_str, writable) = ctl.last_tun.borrow().clone().unwrap();
        assert_eq!(req.op, ZTE_NPU_TUN_OP_GET);
        assert!(cmd_str.is_empty());
        assert!(!writable);
        let s = String::from_utf8(out).unwrap();
        assert!(s.contains("version=2 enabled=1 active=1 auto_discover=1 route_fib=1 ppu_armed=1"));
        assert!(s.contains("rx_xmit_packets=12345 rx_xmit_bytes=999999"));

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_npu_qos(
                &svec(&["npu-qos", "tun", "enable=1", "auto=1"]),
                &ctl,
                &mut out,
                &mut err
            ),
            0
        );
        let (req, cmd_str, writable) = ctl.last_tun.borrow().clone().unwrap();
        assert_eq!(req.op, ZTE_NPU_TUN_OP_SET_CMD);
        assert_eq!(cmd_str, "enable=1 auto=1");
        assert!(writable);

        // Overlong tun cmd rejected with rc=2
        let too_long = "a".repeat(ZTE_NPU_TUN_CMD_MAX + 1);
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_npu_qos(&svec(&["npu-qos", "tun", &too_long]), &ctl, &mut out, &mut err),
            2
        );

        // Kernel error propagated as rc=1
        let fail_ctl = MockCtl {
            fail_errno: Some(EACCES),
            ..Default::default()
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_npu_qos(&svec(&["npu-qos", "tun", "off"]), &fail_ctl, &mut out, &mut err),
            1
        );
    }

    #[test]
    fn test_help_writes_to_stdout() {
        let ctl = MockCtl::default();
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_npu_qos(&svec(&["npu-qos", "--help"]), &ctl, &mut out, &mut err),
            0
        );
        assert!(String::from_utf8(out).unwrap().contains("npu-qos status"));
        assert!(err.is_empty());
    }

    #[test]
    fn test_flags_readonly_and_override_in_same_call() {
        let ctl = MockCtl::default();
        ctl.status.borrow_mut().flags = ZTE_NPU_QOS_F_SQM_ENABLED | ZTE_NPU_QOS_F_NAT66_ENABLED;

        // Read-only `flags` sends zero QOS_OP ioctls
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_npu_qos(&svec(&["npu-qos", "flags"]), &ctl, &mut out, &mut err),
            0
        );
        assert!(ctl.last_op.borrow().is_none());
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "sqm=1 police=0 mac_limits=0 nat66=1 4in6_pppoe=0\n"
        );

        // Last duplicate flag assignment wins (nat66=1 then nat66=0 -> clears bit)
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_npu_qos(
                &svec(&["npu-qos", "flags", "nat66=1", "nat66=0"]),
                &ctl,
                &mut out,
                &mut err
            ),
            0
        );
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "sqm=1 police=0 mac_limits=0 nat66=0 4in6_pppoe=0\n"
        );
    }
}
