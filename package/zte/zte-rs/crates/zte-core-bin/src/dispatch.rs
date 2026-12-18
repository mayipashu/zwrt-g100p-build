// SPDX-License-Identifier: GPL-2.0-only
//! Pure multi-call argv[0] / subcommand dispatcher for `zwrt-core` / `zte-core`.
//!
//! Separated from process I/O (`std::env::args`, `std::process::exit`) so every
//! invocation mode (symlink basename, alias resolution, `zwrt-core <applet>`,
//! `zte-core <applet>`, `--list`, `--version`, `--help`, unknown applet) is
//! deterministically unit-testable.

pub const ENGINE_BANNER: &str =
    "ZWRT-OS 2.1.0 / ZTE_RS_ENGINE v2.1.0 (zwrt-core/zte-core unified pure-Rust multi-call binary)";
pub const PROG_NAME: &str = "zte-core";
pub const MASTER_PROGS: &[&str] = &["zte-core", "zwrt-core"];

pub type AppletFn = fn(&[String]) -> i32;

#[derive(Clone, Copy)]
pub struct Applet {
    pub name: &'static str,
    pub entry: AppletFn,
}

/// Legacy & convenience symlink aliases resolved to canonical applets in `APPLETS`.
///
/// Covers extra symlinks installed by `tools/zwrt-os-2.0/build-rootfs.sh` and
/// convenience aliases without duplicating entries in `--list`.
pub const SYMLINK_ALIASES: &[(&str, &str)] = &[
    ("sysupgrade", "zwrt-sysupgrade"),
    ("zte-pon-omci", "zte-pond"),
    ("zte-sqm-ctl", "sqm-npu-ctl"),
    ("omcproxy", "zte-iptv-omcproxy"),
    ("msd", "zte-iptv-msd"),
    ("zwrt-agentd", "zte-agentd"),
    ("zwrt-mesh", "zte-mesh"),
    ("zwrt-miniolt", "zte-miniolt"),
    ("zwrt-mcp", "zte-mcp"),
    ("zte-hal", "zwrt-hal"),
    ("zwrt-txcfg", "zwrt-cfg"),
];

#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    Run {
        applet_index: usize,
        argv: Vec<String>,
    },
    List,
    Version,
    Help {
        exit_code: i32,
        unknown: Option<String>,
    },
}

/// Extract the final path component (basename) from an `argv[0]` string.
pub fn basename(path: &str) -> &str {
    match path.rsplit('/').next() {
        Some(name) if !name.is_empty() => name,
        _ => path,
    }
}

/// Check whether `name` is one of the accepted master binary basenames (`zte-core` or `zwrt-core`).
pub fn is_master_prog(name: &str) -> bool {
    MASTER_PROGS.contains(&name)
}

pub fn find_applet(applets: &[Applet], name: &str) -> Option<usize> {
    if name.is_empty() {
        return None;
    }
    if let Some(idx) = applets.iter().position(|ap| ap.name == name) {
        return Some(idx);
    }
    if let Some((_, target)) = SYMLINK_ALIASES.iter().find(|(alias, _)| *alias == name) {
        return applets.iter().position(|ap| ap.name == *target);
    }
    None
}

/// Resolve raw process `argv` into a concrete dispatch `Action`.
///
/// ABI contract (#15, #66): every applet receives C-style `argv` where `argv[0]` is
/// ALWAYS the canonical applet basename (e.g. `"cpupin"`, `"zte-pondctl"`, `"init"`,
/// `"zwrt-init"`), and `argv[1..]` are the CLI flags/arguments after it.
pub fn resolve(applets: &[Applet], raw_args: &[String]) -> Action {
    let prog = raw_args
        .first()
        .map(|s| basename(s.as_str()))
        .unwrap_or(PROG_NAME);

    if let Some(idx) = find_applet(applets, prog) {
        let mut argv = Vec::with_capacity(raw_args.len());
        argv.push(applets[idx].name.to_string());
        if raw_args.len() > 1 {
            argv.extend_from_slice(&raw_args[1..]);
        }
        return Action::Run {
            applet_index: idx,
            argv,
        };
    }

    if is_master_prog(prog) {
        let Some(first) = raw_args.get(1) else {
            return Action::Help {
                exit_code: 2,
                unknown: None,
            };
        };
        match first.as_str() {
            "-h" | "--help" => {
                return Action::Help {
                    exit_code: 0,
                    unknown: None,
                };
            }
            "--list" => return Action::List,
            "-V" | "--version" => return Action::Version,
            sub => {
                if let Some(idx) = find_applet(applets, sub) {
                    let mut argv = Vec::with_capacity(raw_args.len().saturating_sub(1));
                    argv.push(applets[idx].name.to_string());
                    if raw_args.len() > 2 {
                        argv.extend_from_slice(&raw_args[2..]);
                    }
                    return Action::Run {
                        applet_index: idx,
                        argv,
                    };
                }
                return Action::Help {
                    exit_code: 2,
                    unknown: Some(sub.to_string()),
                };
            }
        }
    }

    Action::Help {
        exit_code: 2,
        unknown: Some(prog.to_string()),
    }
}

pub fn format_list(applets: &[Applet]) -> String {
    let mut out = String::new();
    for ap in applets {
        out.push_str(ap.name);
        out.push('\n');
    }
    out
}

pub fn format_usage(applets: &[Applet], unknown: Option<&str>) -> String {
    let mut out = String::new();
    if let Some(name) = unknown {
        out.push_str("zwrt-core: unknown applet: ");
        out.push_str(name);
        out.push('\n');
    }
    out.push_str(ENGINE_BANNER);
    out.push_str("\nUsage: zwrt-core <applet> [args...]   (or zte-core / symlink)\n");
    out.push_str("       zwrt-core --list | --version | --help\n");
    out.push_str("Available applets (");
    out.push_str(&applets.len().to_string());
    out.push_str("):");
    for ap in applets {
        out.push(' ');
        out.push_str(ap.name);
    }
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_a(_args: &[String]) -> i32 {
        11
    }
    fn dummy_b(_args: &[String]) -> i32 {
        22
    }
    fn dummy_c(_args: &[String]) -> i32 {
        33
    }

    const SAMPLE: &[Applet] = &[
        Applet {
            name: "cpupin",
            entry: dummy_a,
        },
        Applet {
            name: "zte-pondctl",
            entry: dummy_b,
        },
        Applet {
            name: "zwrt-init",
            entry: dummy_c,
        },
        Applet {
            name: "init",
            entry: dummy_c,
        },
        Applet {
            name: "zte-iptv-omcproxy",
            entry: dummy_a,
        },
        Applet {
            name: "zwrt-sysupgrade",
            entry: dummy_b,
        },
    ];

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn resolves_symlink_invocation_with_basename_argv0() {
        let act = resolve(SAMPLE, &s(&["/usr/sbin/cpupin", "--cpu", "0"]));
        assert_eq!(
            act,
            Action::Run {
                applet_index: 0,
                argv: s(&["cpupin", "--cpu", "0"]),
            }
        );

        let init_act = resolve(SAMPLE, &s(&["/sbin/init", "--check-plan"]));
        assert_eq!(
            init_act,
            Action::Run {
                applet_index: 3,
                argv: s(&["init", "--check-plan"]),
            }
        );

        let alias_act = resolve(SAMPLE, &s(&["/usr/sbin/omcproxy", "--help"]));
        assert_eq!(
            alias_act,
            Action::Run {
                applet_index: 4,
                argv: s(&["zte-iptv-omcproxy", "--help"]),
            }
        );

        let sysup_act = resolve(SAMPLE, &s(&["/sbin/sysupgrade", "--inspect", "a.bin"]));
        assert_eq!(
            sysup_act,
            Action::Run {
                applet_index: 5,
                argv: s(&["zwrt-sysupgrade", "--inspect", "a.bin"]),
            }
        );
    }

    #[test]
    fn resolves_multicall_subcommand_for_both_zte_core_and_zwrt_core() {
        let act1 = resolve(
            SAMPLE,
            &s(&["/usr/sbin/zte-core", "zte-pondctl", "status"]),
        );
        assert_eq!(
            act1,
            Action::Run {
                applet_index: 1,
                argv: s(&["zte-pondctl", "status"]),
            }
        );

        let act2 = resolve(
            SAMPLE,
            &s(&["/sbin/zwrt-core", "zwrt-init", "--check-plan", "--json"]),
        );
        assert_eq!(
            act2,
            Action::Run {
                applet_index: 2,
                argv: s(&["zwrt-init", "--check-plan", "--json"]),
            }
        );
    }

    #[test]
    fn resolves_list_version_help_and_errors_for_both_master_names() {
        for master in ["zte-core", "zwrt-core", "/sbin/zwrt-core", "/usr/sbin/zte-core"] {
            assert_eq!(resolve(SAMPLE, &s(&[master, "--list"])), Action::List);
            assert_eq!(resolve(SAMPLE, &s(&[master, "--version"])), Action::Version);
            assert_eq!(resolve(SAMPLE, &s(&[master, "-V"])), Action::Version);
            assert_eq!(
                resolve(SAMPLE, &s(&[master, "--help"])),
                Action::Help {
                    exit_code: 0,
                    unknown: None,
                }
            );
            assert_eq!(
                resolve(SAMPLE, &s(&[master])),
                Action::Help {
                    exit_code: 2,
                    unknown: None,
                }
            );
            assert_eq!(
                resolve(SAMPLE, &s(&[master, "bogus"])),
                Action::Help {
                    exit_code: 2,
                    unknown: Some("bogus".to_string()),
                }
            );
        }
        assert_eq!(
            resolve(SAMPLE, &s(&["/usr/sbin/unknown-link"])),
            Action::Help {
                exit_code: 2,
                unknown: Some("unknown-link".to_string()),
            }
        );
    }

    #[test]
    fn formats_list_and_usage_with_engine_banner() {
        let list = format_list(SAMPLE);
        assert!(list.contains("cpupin\n"));
        assert!(list.contains("zwrt-init\n"));
        let usage = format_usage(SAMPLE, Some("nope"));
        assert!(usage.contains("ZWRT-OS 2.1.0"));
        assert!(usage.contains("ZTE_RS_ENGINE"));
        assert!(usage.contains("unknown applet: nope"));
        assert!(usage.contains("cpupin"));
        assert!(usage.contains("zwrt-init"));
    }
}
