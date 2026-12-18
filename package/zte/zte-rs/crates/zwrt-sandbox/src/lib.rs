// SPDX-License-Identifier: GPL-2.0-only
//! `zwrt-sandbox`: cgroup v2 Data-Plane Fortress + Sandboxed Third-Party App Manager
//! + USB Hotplug `ksmbd` Zero-RAM-When-Idle Controller for ZWRT-OS 2.0.

pub mod apps;
pub mod cgroup;
pub mod ksmbd;
pub mod manifest;

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::PathBuf;

use apps::{InstallRequest, SandboxManager, DEFAULT_APPS_ROOT, DEFAULT_RUN_DIR};
use cgroup::{
    format_byte_size, parse_byte_size, parse_cpu_max, AppCgroupLimits, CgroupFortress,
    SystemCorePolicy, DEFAULT_CGROUP_ROOT,
};
use ksmbd::{KsmbdController, KsmbdOps, LiveKsmbdOps, SimKsmbdOps};
use manifest::AppPreset;

struct GlobalFlags {
    cgroup_root: PathBuf,
    apps_root: PathBuf,
    run_dir: PathBuf,
    mount_base: PathBuf,
    json: bool,
    dry_run: bool,
}

impl Default for GlobalFlags {
    fn default() -> Self {
        let sysroot = zte_sys::sysfs::sysroot();
        let resolve = |p: &str| match &sysroot {
            Some(r) => PathBuf::from(r).join(p.trim_start_matches('/')),
            None => PathBuf::from(p),
        };
        Self {
            cgroup_root: resolve(DEFAULT_CGROUP_ROOT),
            apps_root: resolve(DEFAULT_APPS_ROOT),
            run_dir: resolve(DEFAULT_RUN_DIR),
            mount_base: resolve("/mnt/usb"),
            json: false,
            dry_run: false,
        }
    }
}

fn is_applet_argv0(arg: &str) -> bool {
    let base = arg.rsplit('/').next().unwrap_or(arg);
    matches!(base, "zwrt-sandbox" | "sandbox" | "zwrt-core" | "zte-core")
}

fn print_usage() {
    let _ = io::stdout().write_all(
        b"zwrt-sandbox (ZWRT-OS 2.0 cgroup v2 Fortress, App Sandbox & USB ksmbd)\n\
Usage:\n\
  zwrt-sandbox init-fortress [--system-min 128M] [--apps-high 96M] [--apps-max 128M] [--apps-cpu '30000 100000'] [--apps-pids 64]\n\
  zwrt-sandbox install <name> --binary <path> [--preset mihomo|sing-box|adguardhome|alist|custom] [--version 1.0.0] [--memory-high 48M] [--memory-max 64M] [--cpu-max '25000 100000'] [--pids-max 48] [--arg <val>]\n\
  zwrt-sandbox start <name>\n\
  zwrt-sandbox stop <name>\n\
  zwrt-sandbox status [name] [--json]\n\
  zwrt-sandbox limits <name> [--memory-high ...] [--memory-max ...] [--cpu-max ...] [--pids-max ...]\n\
  zwrt-sandbox remove <name>\n\
  zwrt-sandbox usb-attach <dev> [mountpoint] [--dry-run] [--json]\n\
  zwrt-sandbox usb-eject <dev> [--dry-run] [--json]\n\
  zwrt-sandbox usb-sync [--sysroot <dir>] [--dry-run] [--json]\n\
  zwrt-sandbox usb-status [--dry-run] [--json]\n\
Global options:\n\
  --cgroup-root <dir>  --apps-root <dir>  --run-dir <dir>  --mount-base <dir>  --json  --dry-run\n",
    );
}

fn split_global_flags(args: &[String]) -> Result<(GlobalFlags, Vec<String>), String> {
    let slice = match args.first() {
        Some(first) if is_applet_argv0(first) => &args[1..],
        _ => args,
    };
    let mut g = GlobalFlags::default();
    let mut rest = Vec::new();
    let mut i = 0usize;
    while i < slice.len() {
        match slice[i].as_str() {
            "--json" | "-j" => g.json = true,
            "--dry-run" => g.dry_run = true,
            "--cgroup-root" => {
                i += 1;
                g.cgroup_root = PathBuf::from(
                    slice
                        .get(i)
                        .ok_or_else(|| "--cgroup-root requires a path".to_string())?,
                );
            }
            "--apps-root" => {
                i += 1;
                g.apps_root = PathBuf::from(
                    slice
                        .get(i)
                        .ok_or_else(|| "--apps-root requires a path".to_string())?,
                );
            }
            "--run-dir" => {
                i += 1;
                g.run_dir = PathBuf::from(
                    slice
                        .get(i)
                        .ok_or_else(|| "--run-dir requires a path".to_string())?,
                );
            }
            "--mount-base" => {
                i += 1;
                g.mount_base = PathBuf::from(
                    slice
                        .get(i)
                        .ok_or_else(|| "--mount-base requires a path".to_string())?,
                );
            }
            other => rest.push(other.to_string()),
        }
        i += 1;
    }
    Ok((g, rest))
}

/// Public CLI entrypoint for `zwrt-sandbox`.
pub fn run_cli(args: &[String]) -> i32 {
    let (flags, rest) = match split_global_flags(args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("zwrt-sandbox: {e}");
            return 2;
        }
    };

    let Some(cmd) = rest.first().map(|s| s.as_str()) else {
        print_usage();
        return 2;
    };

    if matches!(cmd, "-h" | "--help" | "help") {
        print_usage();
        return 0;
    }
    if matches!(cmd, "-V" | "--version") {
        println!("zwrt-sandbox 2.0.0 (ZWRT-OS 2.0 cgroup v2 Fortress)");
        return 0;
    }

    let mut mgr = SandboxManager::new(
        flags.apps_root.clone(),
        flags.cgroup_root.clone(),
        flags.run_dir.clone(),
    );

    let sub = &rest[1..];
    let res: Result<(), String> = match cmd {
        "init-fortress" => cmd_init_fortress(&mut mgr, sub, flags.json),
        "install" => cmd_install(&mgr, sub, flags.json),
        "start" => cmd_start(&mgr, sub, flags.json),
        "stop" => cmd_stop(&mgr, sub, flags.json),
        "status" => cmd_status(&mgr, sub, flags.json),
        "limits" => cmd_limits(&mgr, sub, flags.json),
        "remove" => cmd_remove(&mgr, sub, flags.json),
        "usb-attach" | "usb-eject" | "usb-sync" | "usb-status" => {
            let live = LiveKsmbdOps;
            let sim = SimKsmbdOps::new();
            let ops: &dyn KsmbdOps = if flags.dry_run { &sim } else { &live };
            let ctrl = KsmbdController::new(
                flags.run_dir.clone(),
                flags.mount_base.clone(),
                CgroupFortress::new(flags.cgroup_root.clone()),
                ops,
            );
            cmd_usb(&ctrl, cmd, sub, flags.json)
        }
        other => Err(format!("unknown subcommand: {other}")),
    };

    match res {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("zwrt-sandbox: {e}");
            1
        }
    }
}

fn cmd_init_fortress(mgr: &mut SandboxManager, args: &[String], json: bool) -> Result<(), String> {
    let mut core = SystemCorePolicy::default();
    let mut apps = AppCgroupLimits::default();
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--system-min" => {
                i += 1;
                core.memory_min_bytes =
                    parse_byte_size(args.get(i).ok_or("--system-min needs value")?)?;
            }
            "--system-weight" => {
                i += 1;
                core.cpu_weight = args
                    .get(i)
                    .ok_or("--system-weight needs value")?
                    .parse::<u32>()
                    .map_err(|_| "invalid --system-weight")?;
            }
            "--apps-high" => {
                i += 1;
                apps.memory_high_bytes =
                    parse_byte_size(args.get(i).ok_or("--apps-high needs value")?)?;
            }
            "--apps-max" => {
                i += 1;
                apps.memory_max_bytes =
                    parse_byte_size(args.get(i).ok_or("--apps-max needs value")?)?;
            }
            "--apps-cpu" => {
                i += 1;
                let (q, p) = parse_cpu_max(args.get(i).ok_or("--apps-cpu needs value")?)?;
                apps.cpu_quota_us = q;
                apps.cpu_period_us = p;
            }
            "--apps-pids" => {
                i += 1;
                apps.pids_max = args
                    .get(i)
                    .ok_or("--apps-pids needs value")?
                    .parse::<u32>()
                    .map_err(|_| "invalid --apps-pids")?;
            }
            other => return Err(format!("unknown init-fortress option: {other}")),
        }
        i += 1;
    }

    mgr.init_fortress(core, apps)?;
    let snap = mgr.snapshot(None)?;
    if json {
        println!("{}", snap.to_json());
    } else {
        print!("{}", snap.to_text());
    }
    Ok(())
}

fn cmd_install(mgr: &SandboxManager, args: &[String], json: bool) -> Result<(), String> {
    let Some(name) = args.first() else {
        return Err("usage: zwrt-sandbox install <name> --binary <path> [...]".to_string());
    };
    let mut binary: Option<PathBuf> = None;
    let mut preset = AppPreset::parse(name).unwrap_or(AppPreset::Custom);
    let mut version = "1.0.0".to_string();
    let mut custom_args: Vec<String> = Vec::new();
    let mut has_custom_args = false;
    let mut mem_high: Option<u64> = None;
    let mut mem_max: Option<u64> = None;
    let mut cpu_max: Option<(u64, u64)> = None;
    let mut pids_max: Option<u32> = None;
    let mut env = BTreeMap::new();

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--binary" | "-b" => {
                i += 1;
                binary = Some(PathBuf::from(
                    args.get(i).ok_or("--binary requires a path")?,
                ));
            }
            "--preset" => {
                i += 1;
                preset = AppPreset::parse(args.get(i).ok_or("--preset requires a value")?)?;
            }
            "--version" => {
                i += 1;
                version = args.get(i).ok_or("--version requires a value")?.clone();
            }
            "--arg" => {
                i += 1;
                has_custom_args = true;
                custom_args.push(args.get(i).ok_or("--arg requires a value")?.clone());
            }
            "--memory-high" => {
                i += 1;
                mem_high = Some(parse_byte_size(
                    args.get(i).ok_or("--memory-high requires a value")?,
                )?);
            }
            "--memory-max" => {
                i += 1;
                mem_max = Some(parse_byte_size(
                    args.get(i).ok_or("--memory-max requires a value")?,
                )?);
            }
            "--cpu-max" => {
                i += 1;
                cpu_max = Some(parse_cpu_max(
                    args.get(i).ok_or("--cpu-max requires a value")?,
                )?);
            }
            "--pids-max" => {
                i += 1;
                pids_max = Some(
                    args.get(i)
                        .ok_or("--pids-max requires a value")?
                        .parse::<u32>()
                        .map_err(|_| "invalid --pids-max")?,
                );
            }
            "--env" => {
                i += 1;
                let pair = args.get(i).ok_or("--env requires KEY=VAL")?;
                let (k, v) = pair
                    .split_once('=')
                    .ok_or_else(|| format!("--env expects KEY=VAL, got {pair}"))?;
                env.insert(k.to_string(), v.to_string());
            }
            other => return Err(format!("unknown install option: {other}")),
        }
        i += 1;
    }

    let binary_src = binary.ok_or("install requires --binary <path>")?;
    let mut lim = preset.default_limits();
    if let Some(v) = mem_high {
        lim.memory_high_bytes = v;
    }
    if let Some(v) = mem_max {
        lim.memory_max_bytes = v;
    }
    if let Some((q, p)) = cpu_max {
        lim.cpu_quota_us = q;
        lim.cpu_period_us = p;
    }
    if let Some(v) = pids_max {
        lim.pids_max = v;
    }

    let req = InstallRequest {
        name: name.clone(),
        binary_src,
        version,
        preset,
        custom_args: if has_custom_args {
            Some(custom_args)
        } else {
            None
        },
        limits_override: Some(lim),
        env,
    };

    let installed = mgr.install(&req)?;
    if json {
        let snap = mgr.snapshot(Some(&installed.name))?;
        println!("{}", snap.to_json());
    } else {
        println!(
            "installed {} (preset={}, mem={}/{}, cpu={}, pids={})",
            installed.name,
            installed.preset.as_str(),
            format_byte_size(installed.limits.memory_high_bytes),
            format_byte_size(installed.limits.memory_max_bytes),
            installed.limits.cpu_max_string(),
            installed.limits.pids_max,
        );
    }
    Ok(())
}

fn cmd_start(mgr: &SandboxManager, args: &[String], json: bool) -> Result<(), String> {
    let name = args.first().ok_or("usage: zwrt-sandbox start <name>")?;
    let pid = mgr.start(name)?;
    if json {
        let snap = mgr.snapshot(Some(name))?;
        println!("{}", snap.to_json());
    } else {
        println!("started {name} (pid={pid})");
    }
    Ok(())
}

fn cmd_stop(mgr: &SandboxManager, args: &[String], json: bool) -> Result<(), String> {
    let name = args.first().ok_or("usage: zwrt-sandbox stop <name>")?;
    let was_running = mgr.stop(name)?;
    if json {
        let snap = mgr.snapshot(Some(name))?;
        println!("{}", snap.to_json());
    } else if was_running {
        println!("stopped {name}");
    } else {
        println!("{name} was not running");
    }
    Ok(())
}

fn cmd_status(mgr: &SandboxManager, args: &[String], json: bool) -> Result<(), String> {
    let filter = args.first().map(|s| s.as_str());
    let snap = mgr.snapshot(filter)?;
    if json {
        println!("{}", snap.to_json());
    } else {
        print!("{}", snap.to_text());
    }
    Ok(())
}

fn cmd_limits(mgr: &SandboxManager, args: &[String], json: bool) -> Result<(), String> {
    let name = args
        .first()
        .ok_or("usage: zwrt-sandbox limits <name> [--memory-high ...] [--memory-max ...] [--cpu-max ...] [--pids-max ...]")?;
    let mut mem_high = None;
    let mut mem_max = None;
    let mut cpu_max = None;
    let mut pids_max = None;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--memory-high" => {
                i += 1;
                mem_high = Some(parse_byte_size(
                    args.get(i).ok_or("--memory-high needs value")?,
                )?);
            }
            "--memory-max" => {
                i += 1;
                mem_max = Some(parse_byte_size(
                    args.get(i).ok_or("--memory-max needs value")?,
                )?);
            }
            "--cpu-max" => {
                i += 1;
                cpu_max = Some(parse_cpu_max(
                    args.get(i).ok_or("--cpu-max needs value")?,
                )?);
            }
            "--pids-max" => {
                i += 1;
                pids_max = Some(
                    args.get(i)
                        .ok_or("--pids-max needs value")?
                        .parse::<u32>()
                        .map_err(|_| "invalid --pids-max")?,
                );
            }
            other => return Err(format!("unknown limits option: {other}")),
        }
        i += 1;
    }

    let eff = mgr.update_app_limits(name, mem_high, mem_max, cpu_max, pids_max)?;
    if json {
        let snap = mgr.snapshot(Some(name))?;
        println!("{}", snap.to_json());
    } else {
        println!(
            "updated {name} limits: memory.high={} memory.max={} cpu.max={} pids.max={}",
            format_byte_size(eff.memory_high_bytes),
            format_byte_size(eff.memory_max_bytes),
            eff.cpu_max_string(),
            eff.pids_max
        );
    }
    Ok(())
}

fn cmd_remove(mgr: &SandboxManager, args: &[String], json: bool) -> Result<(), String> {
    let name = args.first().ok_or("usage: zwrt-sandbox remove <name>")?;
    mgr.remove(name)?;
    if json {
        println!("{{\"removed\":\"{name}\",\"ok\":true}}");
    } else {
        println!("removed {name}");
    }
    Ok(())
}

fn cmd_usb(
    ctrl: &KsmbdController<'_>,
    cmd: &str,
    args: &[String],
    json: bool,
) -> Result<(), String> {
    let st = match cmd {
        "usb-attach" => {
            let dev = args
                .first()
                .ok_or("usage: zwrt-sandbox usb-attach <dev> [mountpoint]")?;
            let mp = args.get(1).map(|s| s.as_str());
            ctrl.on_usb_attach(dev, mp)?
        }
        "usb-eject" => {
            let dev = args
                .first()
                .ok_or("usage: zwrt-sandbox usb-eject <dev>")?;
            ctrl.on_usb_eject(dev)?
        }
        "usb-sync" => {
            let mut sysroot = PathBuf::from("/");
            let mut i = 0usize;
            while i < args.len() {
                if args[i] == "--sysroot" {
                    i += 1;
                    sysroot = PathBuf::from(args.get(i).ok_or("--sysroot needs path")?);
                }
                i += 1;
            }
            ctrl.sync_from_sysroot(&sysroot)?
        }
        "usb-status" => ctrl.status(),
        _ => unreachable!(),
    };

    if json {
        println!("{}", st.to_json());
    } else {
        println!(
            "ksmbd: state={} module_loaded={} pid={} ram={} shares={}",
            if st.active { "active" } else { "idle" },
            st.module_loaded,
            st.daemon_pid
                .map(|p| p.to_string())
                .unwrap_or_else(|| "-".to_string()),
            format_byte_size(st.ram_bytes),
            st.shares.len(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::time::{SystemTime, UNIX_EPOCH};

    use manifest::{validate_app_name, AppManifest};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "zwrt-sandbox-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn cgroup_fortress_writes_system_core_and_apps_optional_and_clamps_child() {
        let dir = temp_dir("fortress");
        let cg_root = dir.join("cgroup");
        fs::create_dir_all(&cg_root).unwrap();
        fs::write(cg_root.join("cgroup.controllers"), "cpu memory pids io\n").unwrap();

        let fortress = CgroupFortress::new(cg_root.clone());
        let core = SystemCorePolicy::default();
        let ceiling = AppCgroupLimits::default();
        fortress.init(&core, &ceiling).unwrap();

        assert_eq!(
            fs::read_to_string(cg_root.join("system-core/memory.min")).unwrap().trim(),
            (128 * 1024 * 1024u64).to_string()
        );
        assert_eq!(
            fs::read_to_string(cg_root.join("system-core/cpu.weight")).unwrap().trim(),
            "1000"
        );
        assert_eq!(
            fs::read_to_string(cg_root.join("apps-optional/memory.high")).unwrap().trim(),
            (96 * 1024 * 1024u64).to_string()
        );
        assert_eq!(
            fs::read_to_string(cg_root.join("apps-optional/memory.max")).unwrap().trim(),
            (128 * 1024 * 1024u64).to_string()
        );
        assert_eq!(
            fs::read_to_string(cg_root.join("apps-optional/cpu.max")).unwrap().trim(),
            "30000 100000"
        );
        assert_eq!(
            fs::read_to_string(cg_root.join("apps-optional/pids.max")).unwrap().trim(),
            "64"
        );

        // Attempt to configure an overly greedy app (512M RAM, 200 pids) -> must clamp to ceiling!
        let greedy = AppCgroupLimits {
            memory_high_bytes: 256 * 1024 * 1024,
            memory_max_bytes: 512 * 1024 * 1024,
            cpu_quota_us: 90_000,
            cpu_period_us: 100_000,
            pids_max: 200,
        };
        let eff = fortress.configure_app("mihomo", &greedy, &ceiling).unwrap();
        assert_eq!(eff.memory_high_bytes, ceiling.memory_high_bytes);
        assert_eq!(eff.memory_max_bytes, ceiling.memory_max_bytes);
        assert_eq!(eff.cpu_quota_us, ceiling.cpu_quota_us);
        assert_eq!(eff.pids_max, ceiling.pids_max);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn manifest_toml_roundtrip_and_name_validation() {
        assert!(validate_app_name("mihomo").is_ok());
        assert!(validate_app_name("sing-box").is_ok());
        assert!(validate_app_name("adguardhome").is_ok());
        assert!(validate_app_name("../escape").is_err());
        assert!(validate_app_name("system-core").is_err());
        assert!(validate_app_name("UPPER").is_err());

        let mut env = BTreeMap::new();
        env.insert("SAFE_PATHS".to_string(), "/overlay/zwrt-apps/mihomo".to_string());
        let orig = AppManifest {
            name: "mihomo".to_string(),
            version: "1.19.0".to_string(),
            preset: AppPreset::Mihomo,
            binary: "/overlay/zwrt-apps/mihomo/bin/mihomo".to_string(),
            args: vec!["-d".to_string(), "/overlay/zwrt-apps/mihomo/config".to_string()],
            workdir: "/overlay/zwrt-apps/mihomo/data".to_string(),
            enabled: true,
            auto_restart: true,
            limits: AppPreset::Mihomo.default_limits(),
            env,
        };
        let toml = orig.to_toml();
        let parsed = AppManifest::from_toml(&toml).expect("roundtrip parse");
        assert_eq!(parsed, orig);
    }

    #[test]
    fn full_app_lifecycle_install_start_limits_status_stop_remove() {
        let dir = temp_dir("lifecycle");
        let cg = dir.join("cgroup");
        let apps = dir.join("zwrt-apps");
        let run = dir.join("run");

        // Create a real tiny executable script simulating a sandboxed daemon
        let fake_bin = dir.join("dummy-singbox.sh");
        fs::write(&fake_bin, "#!/bin/sh\nsleep 30\n").unwrap();
        fs::set_permissions(&fake_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let mgr = SandboxManager::new(apps.clone(), cg.clone(), run.clone());
        let installed = mgr
            .install(&InstallRequest {
                name: "sing-box".to_string(),
                binary_src: fake_bin,
                version: "1.11.0".to_string(),
                preset: AppPreset::SingBox,
                custom_args: Some(vec![]),
                limits_override: None,
                env: BTreeMap::new(),
            })
            .expect("install sing-box");
        assert_eq!(installed.preset, AppPreset::SingBox);
        assert!(apps.join("sing-box/manifest.toml").is_file());

        let pid = mgr.start("sing-box").expect("start sing-box");
        assert!(pid > 1);
        assert!(apps::is_pid_alive(pid));

        // Verify cgroup.procs received the child PID
        let procs = fs::read_to_string(cg.join("apps-optional/sing-box/cgroup.procs")).unwrap();
        assert_eq!(procs.trim(), pid.to_string());

        // Live limits update
        let updated = mgr
            .update_app_limits("sing-box", Some(32 * 1024 * 1024), Some(48 * 1024 * 1024), Some((15_000, 100_000)), Some(20))
            .expect("update limits");
        assert_eq!(updated.memory_max_bytes, 48 * 1024 * 1024);
        assert_eq!(
            fs::read_to_string(cg.join("apps-optional/sing-box/pids.max")).unwrap().trim(),
            "20"
        );

        // Status JSON snapshot
        let snap = mgr.snapshot(Some("sing-box")).unwrap();
        assert_eq!(snap.apps.len(), 1);
        assert!(snap.apps[0].running);
        let json = snap.to_json();
        assert!(json.contains("\"name\":\"sing-box\""));
        assert!(json.contains("\"running\":true"));

        // Stop & remove cleanly
        assert!(mgr.stop("sing-box").expect("stop"));
        mgr.remove("sing-box").expect("remove");
        assert!(!apps.join("sing-box").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn usb_hotplug_ksmbd_uses_zero_ram_when_idle_and_unloads_on_last_eject() {
        let dir = temp_dir("ksmbd");
        let run = dir.join("run");
        let mnt = dir.join("mnt");
        let cg = dir.join("cgroup");
        let sim = SimKsmbdOps::new();
        let ctrl = KsmbdController::new(
            run.clone(),
            mnt.clone(),
            CgroupFortress::new(cg.clone()),
            &sim,
        );

        // Initial idle state: 0 B RAM, module unloaded, no daemon
        let st0 = ctrl.status();
        assert!(!st0.active);
        assert!(!st0.module_loaded);
        assert_eq!(st0.ram_bytes, 0);
        assert!(st0.shares.is_empty());

        // Attach first USB partition -> loads ksmbd.ko + starts ksmbd.mountd
        let st1 = ctrl.on_usb_attach("sda1", None).expect("attach sda1");
        assert!(st1.active);
        assert!(st1.module_loaded);
        assert!(st1.daemon_pid.is_some());
        assert!(st1.ram_bytes > 0);
        assert_eq!(st1.shares.len(), 1);
        let conf1 = fs::read_to_string(ctrl.conf_path()).unwrap();
        assert!(conf1.contains("[usb-sda1]"));

        // Attach second USB partition -> reloads existing daemon without duplicating it
        let st2 = ctrl.on_usb_attach("/dev/sdb1", None).expect("attach sdb1");
        assert_eq!(st2.daemon_pid, st1.daemon_pid);
        assert_eq!(st2.shares.len(), 2);

        // Eject first disk -> stays active for remaining disk
        let st3 = ctrl.on_usb_eject("sda1").expect("eject sda1");
        assert!(st3.active);
        assert!(st3.module_loaded);
        assert_eq!(st3.shares.len(), 1);
        assert_eq!(st3.shares[0].dev, "/dev/sdb1");

        // Eject final disk -> stops ksmbd.mountd + unloads ksmbd.ko -> 0 B RAM!
        let st4 = ctrl.on_usb_eject("/dev/sdb1").expect("eject sdb1");
        assert!(!st4.active);
        assert!(!st4.module_loaded);
        assert_eq!(st4.daemon_pid, None);
        assert_eq!(st4.ram_bytes, 0);
        assert!(st4.shares.is_empty());
        assert!(!ctrl.conf_path().exists());

        let ev = sim.events();
        assert!(ev.iter().any(|s| s == "modprobe:ksmbd"));
        assert!(ev.iter().any(|s| s == "rmmod:ksmbd"));
        assert!(ev.iter().any(|s| s.starts_with("stop:ksmbd.mountd")));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_end_to_end_fortress_and_usb_dry_run() {
        let dir = temp_dir("cli");
        let cg = dir.join("cg").to_string_lossy().into_owned();
        let apps = dir.join("apps").to_string_lossy().into_owned();
        let run = dir.join("run").to_string_lossy().into_owned();
        let mnt = dir.join("mnt").to_string_lossy().into_owned();

        let rc1 = run_cli(&[
            "zwrt-sandbox".into(),
            "--cgroup-root".into(),
            cg.clone(),
            "--apps-root".into(),
            apps.clone(),
            "--run-dir".into(),
            run.clone(),
            "init-fortress".into(),
            "--json".into(),
        ]);
        assert_eq!(rc1, 0);

        let rc2 = run_cli(&[
            "zwrt-sandbox".into(),
            "--cgroup-root".into(),
            cg,
            "--apps-root".into(),
            apps,
            "--run-dir".into(),
            run,
            "--mount-base".into(),
            mnt,
            "--dry-run".into(),
            "--json".into(),
            "usb-attach".into(),
            "sda1".into(),
        ]);
        assert_eq!(rc2, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn usb_sync_discovers_mounted_removable_usb_and_reconciles_to_idle() {
        let dir = temp_dir("usbsync");
        let sysroot = dir.join("sysroot");
        fs::create_dir_all(sysroot.join("proc")).unwrap();
        fs::create_dir_all(sysroot.join("sys/block/sda")).unwrap();
        fs::create_dir_all(sysroot.join("sys/block/mmcblk0")).unwrap();
        fs::write(sysroot.join("sys/block/sda/removable"), "1\n").unwrap();
        fs::write(
            sysroot.join("proc/mounts"),
            "/dev/sda1 /mnt/usb/sda1 ext4 rw 0 0\n/dev/mmcblk0p1 /boot vfat ro 0 0\n",
        )
        .unwrap();

        let sim = SimKsmbdOps::new();
        let ctrl = KsmbdController::new(
            dir.join("run"),
            dir.join("mnt"),
            CgroupFortress::new(dir.join("cg")),
            &sim,
        );

        let st_active = ctrl.sync_from_sysroot(&sysroot).unwrap();
        assert!(st_active.active);
        assert_eq!(st_active.shares.len(), 1);
        assert_eq!(st_active.shares[0].dev, "/dev/sda1");

        // Now simulate USB unplugged (empty /proc/mounts)
        fs::write(sysroot.join("proc/mounts"), "tmpfs /tmp tmpfs rw 0 0\n").unwrap();
        let st_idle = ctrl.sync_from_sysroot(&sysroot).unwrap();
        assert!(!st_idle.active);
        assert!(!st_idle.module_loaded);
        assert_eq!(st_idle.ram_bytes, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ksmbd_modinfo_dependency_parser_resolves_real_ksmbd_ko_if_present() {
        let deps = ksmbd::parse_ko_depends(b"\0name=ksmbd\0depends=libmd5,libarc4,smb_compress\0");
        assert_eq!(deps, vec!["libmd5", "libarc4", "smb_compress"]);

        let real_ksmbd = std::path::Path::new(
            "/home/heroicus.guest/build/iStoreOS-G100S-17N3/build_dir/target-aarch64_cortex-a53_musl/root-zte/lib/modules/7.3.8/ksmbd.ko",
        );
        if real_ksmbd.is_file() {
            let bytes = fs::read(real_ksmbd).unwrap();
            let real_deps = ksmbd::parse_ko_depends(&bytes);
            assert!(
                !real_deps.is_empty(),
                "real ksmbd.ko must report ELF .modinfo depends="
            );
        }
    }
}
