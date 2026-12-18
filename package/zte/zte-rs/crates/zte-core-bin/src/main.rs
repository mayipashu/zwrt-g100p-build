// SPDX-License-Identifier: GPL-2.0-only
//! Unified ZWRT-OS 2.0 / ZTE ZX279133 & ZX279132 Pure-Rust multi-call binary
//! (`/sbin/zwrt-core`, `/usr/sbin/zte-core`, `/sbin/init`).

#[cfg(feature = "cockpit")]
mod adapters;
mod dispatch;

use dispatch::{Action, Applet, ENGINE_BANNER};
use std::io::{self, Write};
use zte_sys as _;

static APPLETS: &[Applet] = include!(concat!(env!("OUT_DIR"), "/applets.rs"));

fn run(raw_args: &[String]) -> i32 {
    match dispatch::resolve(APPLETS, raw_args) {
        Action::Run { applet_index, argv } => (APPLETS[applet_index].entry)(&argv),
        Action::List => {
            let _ = io::stdout().write_all(dispatch::format_list(APPLETS).as_bytes());
            0
        }
        Action::Version => {
            let mut out = String::with_capacity(ENGINE_BANNER.len() + 1);
            out.push_str(ENGINE_BANNER);
            out.push('\n');
            let _ = io::stdout().write_all(out.as_bytes());
            0
        }
        Action::Help { exit_code, unknown } => {
            let msg = dispatch::format_usage(APPLETS, unknown.as_deref());
            if exit_code == 0 {
                let _ = io::stdout().write_all(msg.as_bytes());
            } else {
                let _ = io::stderr().write_all(msg.as_bytes());
            }
            exit_code
        }
    }
}

fn main() {
    zte_pon_omci::shm::home::register_apps(zte_sqm_ctl::home_snapshot::collect);
    let args: Vec<String> = std::env::args().collect();
    let code = run(&args);
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "cockpit")]
    use std::collections::HashSet;

    #[cfg(not(feature = "native-os"))]
    #[test]
    fn production_has_no_alternate_init_or_flash_path() {
        assert_eq!(APPLETS.len(), 25);
        for name in ["init", "sysupgrade", "zwrt-netd", "zte-agentd", "zwrt-cockpit"] {
            assert!(dispatch::find_applet(APPLETS, name).is_none());
        }
        assert!(dispatch::find_applet(APPLETS, "zwrt-olt").is_some());
    }

    #[cfg(feature = "cockpit")]
    #[test]
    fn registers_all_41_unique_applets_and_preserves_all_legacy_symlinks() {
        assert_eq!(APPLETS.len(), 41);
        let expected_2_0 = [
            "init",
            "zwrt-init",
            "zte-agentd",
            "zwrt-netd",
            "zwrt-dnsdhcp",
            "zwrt-fw",
            "zwrt-wifid",
            "zte-mesh",
            "zte-miniolt",
            "zte-mcp",
            "zwrt-cfg",
            "zwrt-flight",
            "zwrt-sandbox",
            "zwrt-sysupgrade",
            "zwrt-hal",
            "zwrt-cockpit",
            "zte-ota",
            "zwrt-olt",
        ];
        let expected_legacy = [
            "npu-qos",
            "client-limits",
            "zx279133-wan-ports",
            "cpupin",
            "zte-lowlat",
            "sqm-npu-ctl",
            "sqm-npu-autorate",
            "zte-pon-calibrate",
            "zte-pond",
            "zte-pondctl",
            "pondctl",
            "zte-ponctl",
            "zte-pon-mgr",
            "zte-npu-status",
            "zte-mru",
            "zte-wifi7",
            "zte-diag",
            "zte-fwslot",
            "zte-wlan-caldata",
            "zx-sec-ctl",
            "zte-iptv-omcproxy",
            "zte-iptv-msd",
            "zte-iptv-ctl",
        ];
        let names: HashSet<&str> = APPLETS.iter().map(|a| a.name).collect();
        assert_eq!(names.len(), 41);
        for name in expected_2_0.iter().chain(expected_legacy.iter()) {
            assert!(names.contains(name), "missing applet: {name}");
        }

        // Verify all extra legacy & convenience symlink aliases resolve cleanly
        for alias in [
            "sysupgrade",
            "zte-pon-omci",
            "zte-sqm-ctl",
            "omcproxy",
            "msd",
        ] {
            assert!(
                dispatch::find_applet(APPLETS, alias).is_some(),
                "alias failed to resolve: {alias}"
            );
        }
    }

    #[test]
    fn master_dispatch_accepts_both_zwrt_core_and_zte_core() {
        assert_eq!(run(&["zwrt-core".into(), "--version".into()]), 0);
        assert_eq!(run(&["zte-core".into(), "--version".into()]), 0);
        assert_eq!(run(&["zwrt-core".into(), "--list".into()]), 0);
        assert_eq!(run(&["zte-core".into(), "--list".into()]), 0);
        #[cfg(feature = "cockpit")]
        assert_eq!(run(&["/sbin/zwrt-cockpit".into(), "verify".into()]), 0);
        #[cfg(feature = "native-os")]
        assert_eq!(
            run(&["/sbin/zwrt-core".into(), "zwrt-hal".into(), "boards".into(), "--json".into()]),
            0
        );
        assert_eq!(
            run(&["/usr/sbin/zte-ota".into(), "--help".into()]),
            0
        );
        assert_eq!(
            run(&["/usr/sbin/zwrt-olt".into(), "--help".into()]),
            0
        );
    }
}
