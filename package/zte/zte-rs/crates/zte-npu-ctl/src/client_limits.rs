// SPDX-License-Identifier: GPL-2.0-only
//! ZTE ZX279133/ZX279132 stateless NPU MAC client-limits control applet.
//!
//! Drives `/dev/zx279133-ctl` directly via `ZTE_NPU_CTL_IOC_GET_CLIENTS` and
//! `ZTE_NPU_CTL_IOC_SET_CLIENT` with zero UCI, ARP, or `/etc/config/sqm-npu`
//! side effects.

use crate::npu_ctl::{errno_msg, LinuxNpuCtl, NpuCtl};
use std::io::{self, Write};
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{ENOENT, EOPNOTSUPP};
use zte_sys::uapi_npu::{
    zte_npu_client_req, zte_npu_clients_resp, zte_npu_qos_op_req, ZTE_NPU_CTL_MAX_CLIENTS,
    ZTE_NPU_CTL_VERSION, ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED, ZTE_NPU_QOS_OP_SET_FLAGS,
};

const CLIENT_LIMITS_USAGE: &str = "\
Usage:
  zte-core client-limits [list]
  zte-core client-limits set <MAC> <upload_bps> <download_bps> [burst_bytes]
  zte-core client-limits clear <MAC>
";

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(10 + (b - b'a')),
        b'A'..=b'F' => Some(10 + (b - b'A')),
        _ => None,
    }
}

/// Parses a colon-separated unicast Ethernet MAC (`XX:XX:XX:XX:XX:XX`).
///
/// Rejects all-zero and multicast/broadcast addresses (matching kernel `is_valid_ether_addr`).
pub fn parse_unicast_mac(s: &str) -> Option<[u8; 6]> {
    let bytes = s.as_bytes();
    if bytes.len() != 17 {
        return None;
    }
    let mut mac = [0u8; 6];
    let mut acc = 0u8;
    for i in 0..6 {
        let hi = hex_nibble(bytes[i * 3])?;
        let lo = hex_nibble(bytes[i * 3 + 1])?;
        if i < 5 && bytes[i * 3 + 2] != b':' {
            return None;
        }
        mac[i] = (hi << 4) | lo;
        acc |= mac[i];
    }
    if acc == 0 || (mac[0] & 0x01) != 0 {
        return None;
    }
    Some(mac)
}

/// Parses an unsigned 64-bit decimal integer (digits only, no sign/whitespace).
pub fn parse_u64_strict(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u64>().ok()
}

/// Parses an unsigned 32-bit decimal integer (digits only, no sign/whitespace).
pub fn parse_u32_strict(s: &str) -> Option<u32> {
    let v = parse_u64_strict(s)?;
    u32::try_from(v).ok()
}

/// Formats a 6-byte MAC address as uppercase colon-separated hex.
pub fn format_mac_upper(mac: &[u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Pure JSON encoder for `client-limits list` matching `client_limits.c` byte-for-byte.
pub fn format_clients_list_json(resp: &zte_npu_clients_resp) -> String {
    let count = (resp.count as usize).min(ZTE_NPU_CTL_MAX_CLIENTS);
    let mut jw = JsonWriter::with_capacity(1024);
    jw.begin_obj();
    jw.kv_bool("ready", true);
    jw.kv_u64("version", resp.version as u64);
    jw.kv_bool("experimental", resp.experimental_enabled != 0);
    jw.kv_u64("capacity", resp.capacity as u64);
    jw.kv_u64("count", count as u64);
    jw.key_arr("clients");
    for e in &resp.entries[..count] {
        let mac_s = format_mac_upper(&e.mac);
        jw.begin_obj();
        jw.kv_str("mac", &mac_s);
        jw.kv_u64("slot", e.slot as u64);
        jw.kv_bool("programmed", e.programmed != 0);
        jw.kv_i64("error", e.error as i64);
        jw.kv_u64("upload_bps", e.upload_bps);
        jw.kv_u64("download_bps", e.download_bps);
        jw.kv_u64("burst_bytes", e.burst_bytes as u64);
        jw.end_obj();
    }
    jw.end_arr();
    jw.end_obj();
    let mut out = jw.into_string();
    out.push('\n');
    out
}

/// Pure JSON encoder for `client-limits set` / `clear` matching `client_limits.c` byte-for-byte.
pub fn format_client_ok_json(
    mac: &[u8; 6],
    up_bps: u64,
    dn_bps: u64,
    burst_bytes: u32,
) -> String {
    let mac_s = format_mac_upper(mac);
    let mut jw = JsonWriter::with_capacity(160);
    jw.begin_obj();
    jw.kv_bool("ok", true);
    jw.kv_str("mac", &mac_s);
    jw.kv_u64("upload_bps", up_bps);
    jw.kv_u64("download_bps", dn_bps);
    jw.kv_u64("burst_bytes", burst_bytes as u64);
    jw.end_obj();
    let mut out = jw.into_string();
    out.push('\n');
    out
}

fn cmd_list(ctl: &dyn NpuCtl, stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32 {
    let mut resp = Box::new(zte_npu_clients_resp::default());
    resp.version = ZTE_NPU_CTL_VERSION;
    if let Err(err) = ctl.get_clients(&mut resp) {
        let _ = writeln!(stderr, "client-limits: get failed: {}", errno_msg(err));
        return 1;
    }
    let json = format_clients_list_json(&resp);
    let _ = stdout.write_all(json.as_bytes());
    0
}

fn apply_client_limit(
    mac: [u8; 6],
    up_bps: u64,
    dn_bps: u64,
    burst_bytes: u32,
    ctl: &dyn NpuCtl,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let mut req = zte_npu_client_req {
        mac,
        reserved: 0,
        burst_bytes,
        reserved2: 0,
        upload_bps: up_bps,
        download_bps: dn_bps,
    };

    let mut res = ctl.set_client(&mut req);
    if res == Err(EOPNOTSUPP) && (up_bps != 0 || dn_bps != 0) {
        // Kernels default experimental_mac_limits=false at module load;
        // enable only ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED via ioctl (zero
        // side effect on SQM/police) and retry once.
        let mut fl = zte_npu_qos_op_req {
            version: ZTE_NPU_CTL_VERSION,
            op: ZTE_NPU_QOS_OP_SET_FLAGS,
            flags_mask: ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED,
            flags_val: ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED,
            ..Default::default()
        };
        if ctl.qos_op(&mut fl).is_ok() {
            res = ctl.set_client(&mut req);
        }
    }

    if let Err(err) = res {
        if err != ENOENT {
            let _ = writeln!(stderr, "client-limits: set failed: {}", errno_msg(err));
            return 1;
        }
    }

    let json = format_client_ok_json(&mac, up_bps, dn_bps, burst_bytes);
    let _ = stdout.write_all(json.as_bytes());
    0
}

/// Core testable `client-limits` runner (`args[0]` = applet name, `args[1..]` = subcommand & args).
pub fn run_client_limits(
    args: &[String],
    ctl: &dyn NpuCtl,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("list");

    if cmd == "-h" || cmd == "--help" {
        let _ = stdout.write_all(CLIENT_LIMITS_USAGE.as_bytes());
        return 0;
    }

    if cmd == "list" {
        if args.len() > 2 {
            let _ = stderr.write_all(CLIENT_LIMITS_USAGE.as_bytes());
            return 2;
        }
        return cmd_list(ctl, stdout, stderr);
    }

    if cmd == "clear" {
        if args.len() != 3 {
            let _ = stderr.write_all(CLIENT_LIMITS_USAGE.as_bytes());
            return 2;
        }
        let Some(mac) = parse_unicast_mac(&args[2]) else {
            let _ = stderr.write_all(CLIENT_LIMITS_USAGE.as_bytes());
            return 2;
        };
        return apply_client_limit(mac, 0, 0, 0, ctl, stdout, stderr);
    }

    if cmd == "set" {
        if args.len() != 5 && args.len() != 6 {
            let _ = stderr.write_all(CLIENT_LIMITS_USAGE.as_bytes());
            return 2;
        }
        let Some(mac) = parse_unicast_mac(&args[2]) else {
            let _ = stderr.write_all(CLIENT_LIMITS_USAGE.as_bytes());
            return 2;
        };
        let Some(up_bps) = parse_u64_strict(&args[3]) else {
            let _ = stderr.write_all(CLIENT_LIMITS_USAGE.as_bytes());
            return 2;
        };
        let Some(dn_bps) = parse_u64_strict(&args[4]) else {
            let _ = stderr.write_all(CLIENT_LIMITS_USAGE.as_bytes());
            return 2;
        };
        let burst_bytes = if args.len() == 6 {
            let Some(b) = parse_u32_strict(&args[5]) else {
                let _ = stderr.write_all(CLIENT_LIMITS_USAGE.as_bytes());
                return 2;
            };
            b
        } else {
            0
        };
        return apply_client_limit(mac, up_bps, dn_bps, burst_bytes, ctl, stdout, stderr);
    }

    let _ = stderr.write_all(CLIENT_LIMITS_USAGE.as_bytes());
    2
}

/// Public applet entrypoint (`args[0]` = applet name, `args[1..]` = CLI subcommand & args).
pub fn main_client_limits(args: &[String]) -> i32 {
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let ctl = LinuxNpuCtl::new();
    run_client_limits(args, &ctl, &mut stdout, &mut stderr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use zte_sys::libc_ffi::EINVAL;
    use zte_sys::uapi_npu::{
        zte_npu_client_entry, zte_npu_qos_status, zte_npu_tun_op_req, zte_npu_wan_ports_req,
    };

    fn svec(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[derive(Default)]
    struct MockCtl {
        resp: RefCell<zte_npu_clients_resp>,
        set_reqs: RefCell<Vec<zte_npu_client_req>>,
        qos_ops: RefCell<Vec<zte_npu_qos_op_req>>,
        mac_limit_enabled: Cell<bool>,
        fail_set_errno: Option<i32>,
    }

    impl NpuCtl for MockCtl {
        fn get_qos_status(&self, _st: &mut zte_npu_qos_status) -> Result<(), i32> {
            Ok(())
        }
        fn qos_op(&self, req: &mut zte_npu_qos_op_req) -> Result<(), i32> {
            self.qos_ops.borrow_mut().push(*req);
            if req.op == ZTE_NPU_QOS_OP_SET_FLAGS
                && (req.flags_mask & ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED) != 0
                && (req.flags_val & ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED) != 0
            {
                self.mac_limit_enabled.set(true);
            }
            Ok(())
        }
        fn tun_op(&self, _req: &mut zte_npu_tun_op_req, _writable: bool) -> Result<(), i32> {
            Ok(())
        }
        fn get_clients(&self, resp: &mut zte_npu_clients_resp) -> Result<(), i32> {
            *resp = *self.resp.borrow();
            Ok(())
        }
        fn set_client(&self, req: &mut zte_npu_client_req) -> Result<(), i32> {
            self.set_reqs.borrow_mut().push(*req);
            if let Some(e) = self.fail_set_errno {
                return Err(e);
            }
            if !self.mac_limit_enabled.get() && (req.upload_bps != 0 || req.download_bps != 0) {
                return Err(EOPNOTSUPP);
            }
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
    fn test_parse_unicast_mac() {
        assert_eq!(
            parse_unicast_mac("aa:bb:cc:dd:ee:ff"),
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])
        );
        assert_eq!(
            parse_unicast_mac("02:11:22:33:44:55"),
            Some([0x02, 0x11, 0x22, 0x33, 0x44, 0x55])
        );
        // Reject zero, broadcast, multicast, wrong length/sep/chars
        assert_eq!(parse_unicast_mac("00:00:00:00:00:00"), None);
        assert_eq!(parse_unicast_mac("FF:FF:FF:FF:FF:FF"), None);
        assert_eq!(parse_unicast_mac("01:00:5e:00:00:01"), None);
        assert_eq!(parse_unicast_mac("33:33:00:00:00:01"), None);
        assert_eq!(parse_unicast_mac("aa-bb-cc-dd-ee-ff"), None);
        assert_eq!(parse_unicast_mac("aa:bb:cc:dd:ee"), None);
        assert_eq!(parse_unicast_mac("aa:bb:cc:dd:ee:ff0"), None);
        assert_eq!(parse_unicast_mac("gg:bb:cc:dd:ee:ff"), None);
    }

    #[test]
    fn test_parse_rates_strict() {
        assert_eq!(parse_u64_strict("0"), Some(0));
        assert_eq!(parse_u64_strict("10000000000"), Some(10_000_000_000));
        assert_eq!(parse_u64_strict(""), None);
        assert_eq!(parse_u64_strict("+100"), None);
        assert_eq!(parse_u64_strict("-1"), None);
        assert_eq!(parse_u64_strict("100 "), None);
        assert_eq!(parse_u64_strict("99999999999999999999999"), None);

        assert_eq!(parse_u32_strict("65536"), Some(65536));
        assert_eq!(parse_u32_strict("4294967295"), Some(u32::MAX));
        assert_eq!(parse_u32_strict("4294967296"), None);
    }

    #[test]
    fn test_list_json_exact_format() {
        let ctl = MockCtl::default();
        {
            let mut r = ctl.resp.borrow_mut();
            r.version = 2;
            r.experimental_enabled = 1;
            r.capacity = 32;
            r.count = 2;
            r.entries[0] = zte_npu_client_entry {
                mac: [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee],
                slot: 0,
                programmed: 1,
                error: 0,
                burst_bytes: 65536,
                upload_bps: 10_000_000,
                download_bps: 50_000_000,
            };
            r.entries[1] = zte_npu_client_entry {
                mac: [0x04, 0x11, 0x22, 0x33, 0x44, 0x55],
                slot: 1,
                programmed: 0,
                error: -22,
                burst_bytes: 0,
                upload_bps: 0,
                download_bps: 1_000_000,
            };
        }

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_client_limits(&svec(&["client-limits"]), &ctl, &mut out, &mut err),
            0
        );
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "{\"ready\":true,\"version\":2,\"experimental\":true,\"capacity\":32,\"count\":2,\"clients\":[{\"mac\":\"02:AA:BB:CC:DD:EE\",\"slot\":0,\"programmed\":true,\"error\":0,\"upload_bps\":10000000,\"download_bps\":50000000,\"burst_bytes\":65536},{\"mac\":\"04:11:22:33:44:55\",\"slot\":1,\"programmed\":false,\"error\":-22,\"upload_bps\":0,\"download_bps\":1000000,\"burst_bytes\":0}]}\n"
        );
    }

    #[test]
    fn test_set_auto_enables_mac_limit_flag_on_eopnotsupp() {
        let ctl = MockCtl::default(); // mac_limit_enabled starts false
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_client_limits(
                &svec(&[
                    "client-limits",
                    "set",
                    "02:aa:bb:cc:dd:ee",
                    "1000000",
                    "2000000",
                    "32768",
                ]),
                &ctl,
                &mut out,
                &mut err
            ),
            0
        );
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "{\"ok\":true,\"mac\":\"02:AA:BB:CC:DD:EE\",\"upload_bps\":1000000,\"download_bps\":2000000,\"burst_bytes\":32768}\n"
        );
        // Verified: first set got EOPNOTSUPP, qos_op enabled MAC_LIMIT_ENABLED, second set succeeded
        assert_eq!(ctl.set_reqs.borrow().len(), 2);
        assert_eq!(ctl.qos_ops.borrow().len(), 1);
        let fl = ctl.qos_ops.borrow()[0];
        assert_eq!(fl.op, ZTE_NPU_QOS_OP_SET_FLAGS);
        assert_eq!(fl.flags_mask, ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED);
        assert_eq!(fl.flags_val, ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED);
    }

    #[test]
    fn test_clear_tolerates_enoent_and_other_errors_fail() {
        let ctl_enoent = MockCtl {
            fail_set_errno: Some(ENOENT),
            ..Default::default()
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_client_limits(
                &svec(&["client-limits", "clear", "02:11:22:33:44:55"]),
                &ctl_enoent,
                &mut out,
                &mut err
            ),
            0
        );
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "{\"ok\":true,\"mac\":\"02:11:22:33:44:55\",\"upload_bps\":0,\"download_bps\":0,\"burst_bytes\":0}\n"
        );

        let ctl_einval = MockCtl {
            fail_set_errno: Some(EINVAL),
            ..Default::default()
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_client_limits(
                &svec(&["client-limits", "clear", "02:11:22:33:44:55"]),
                &ctl_einval,
                &mut out,
                &mut err
            ),
            1
        );
        assert!(String::from_utf8(err)
            .unwrap()
            .contains("client-limits: set failed:"));
    }

    #[test]
    fn test_cli_validation_and_help() {
        let ctl = MockCtl::default();
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_client_limits(&svec(&["client-limits", "-h"]), &ctl, &mut out, &mut err),
            0
        );
        assert!(String::from_utf8(out)
            .unwrap()
            .contains("zte-core client-limits [list]"));

        for bad in [
            &["client-limits", "list", "extra"][..],
            &["client-limits", "clear"][..],
            &["client-limits", "clear", "00:00:00:00:00:00"][..],
            &["client-limits", "set", "02:11:22:33:44:55", "100"][..],
            &["client-limits", "set", "01:11:22:33:44:55", "100", "200"][..],
            &["client-limits", "set", "02:11:22:33:44:55", "-1", "200"][..],
            &["client-limits", "set", "02:11:22:33:44:55", "100", "200", "4294967296"][..],
            &["client-limits", "unknown"][..],
        ] {
            let mut o = Vec::new();
            let mut e = Vec::new();
            assert_eq!(
                run_client_limits(&svec(bad), &ctl, &mut o, &mut e),
                2,
                "bad={bad:?}"
            );
        }
    }
}
