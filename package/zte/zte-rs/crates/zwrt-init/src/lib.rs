// SPDX-License-Identifier: GPL-2.0-only
//! `zwrt-init`: Production-grade pure-Rust PID 1 (`/sbin/zwrt-init` / `/sbin/init`)
//! for ZWRT-OS 2.0 replacing OpenWrt `procd` and `/etc/init.d/*` shell scripts.

pub mod phases;
pub mod supervisor;
pub mod syscall;
pub mod timing;
pub mod watchdog;

use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;

use phases::{
    render_boot_plan, run_phase1, run_phase2, run_phase3_emergency_lan, run_phase3_init_hooks,
    BootReport,
};
use supervisor::{
    build_dropbear_args, default_service_specs, resolve_service_order, ServiceTier, Supervisor,
};
#[cfg(target_os = "linux")]
use syscall::{ensure_boot_path_env, sys_prctl_set_name, sys_prctl_subreaper};
#[cfg(any(target_os = "linux", test))]
use syscall::{LiveSysOps, SignalBus};
use syscall::{SimSysOps, SysOps};
use timing::BootTimeline;

pub const BOOT_TIMING_PATH: &str = "/run/zwrt/boot-timing.json";
pub const SUPERVISOR_STATE_PATH: &str = "/run/zwrt/supervisor-state.json";

#[derive(Debug, Default)]
struct CliOptions {
    sim_root: Option<PathBuf>,
    dry_run: bool,
    check_plan: bool,
    status: bool,
    json: bool,
    simulate_ubifs_fail: bool,
    force_non_pid1: bool,
    help: bool,
    version: bool,
}

fn is_applet_argv0(arg: &str) -> bool {
    let base = arg.rsplit('/').next().unwrap_or(arg);
    matches!(base, "zwrt-init" | "init" | "zwrt-core" | "zte-core")
}

fn parse_args(args: &[String]) -> Result<CliOptions, String> {
    let slice = match args.first() {
        Some(first) if is_applet_argv0(first) => &args[1..],
        _ => args,
    };

    let mut opts = CliOptions::default();
    let mut i = 0usize;
    while i < slice.len() {
        match slice[i].as_str() {
            "-h" | "--help" => opts.help = true,
            "-V" | "--version" => opts.version = true,
            "--dry-run" => opts.dry_run = true,
            "--check-plan" => opts.check_plan = true,
            "--status" | "status" => opts.status = true,
            "--json" | "-j" => opts.json = true,
            "--simulate-ubifs-fail" => opts.simulate_ubifs_fail = true,
            "--force-non-pid1" => opts.force_non_pid1 = true,
            "--sim-root" => {
                i += 1;
                let Some(dir) = slice.get(i) else {
                    return Err("--sim-root requires a directory argument".to_string());
                };
                opts.sim_root = Some(PathBuf::from(dir));
            }
            "boot" => {}
            other => return Err(format!("unknown option: {other}")),
        }
        i += 1;
    }
    Ok(opts)
}

fn print_usage() {
    let _ = io::stdout().write_all(
        b"zwrt-init (ZWRT-OS 2.0 PID 1 & Service Supervisor)\n\
Usage:\n\
  zwrt-init                                     Run live PID 1 boot + supervision\n\
  zwrt-init --sim-root <dir> --dry-run [--json] Execute full boot phases in sandbox\n\
  zwrt-init --check-plan [--json]               Validate mount, kmod DAG & service graph\n\
  zwrt-init status [--sim-root <dir>]           Print /run/zwrt/boot-timing.json\n\
Options:\n\
  --simulate-ubifs-fail                         Test automatic tmpfs rescue overlay fallback\n\
  --force-non-pid1                              Allow live mode when PID != 1\n\
  --json                                        Machine-readable JSON output\n",
    );
}

/// Execute all 3 boot phases and persist `/run/zwrt/boot-timing.json` + supervisor state.
pub fn execute_boot_sequence(
    ops: &dyn SysOps,
    timeline: &BootTimeline,
    supervisor: &mut Supervisor,
) -> io::Result<(BootReport, Option<watchdog::WatchdogController>)> {
    let (wdt, hostname, zram_algo, zram_disksize) = run_phase1(ops, timeline);
    let (overlay_mode, modules_loaded, modules_missing) = run_phase2(ops, timeline);
    let emergency_lan_ip = run_phase3_emergency_lan(ops, timeline);

    // Configure Dropbear (-B for blank root password / rescue mode, fallback host key path if RO)
    let dropbear_args = build_dropbear_args(ops, &overlay_mode);
    supervisor.set_service_args("dropbear", dropbear_args);

    // 1. Emergency SSH + serial console first
    supervisor.start_tier(ops, ServiceTier::Emergency, timeline);
    // 2. One-shot cgroup v2 fortress, initial network apply, nftables firewall apply, and conditional PON init
    run_phase3_init_hooks(ops, timeline);
    // 3. Core OS daemons (including conditional zte-pond & zte-miniolt)
    supervisor.start_tier(ops, ServiceTier::CoreDaemon, timeline);

    let timing_path = ops.resolve(BOOT_TIMING_PATH);
    timeline.write_atomic(&timing_path)?;

    let sup_path = ops.resolve(SUPERVISOR_STATE_PATH);
    supervisor.write_state_json(&sup_path)?;

    Ok((
        BootReport {
            overlay_mode,
            hostname,
            zram_algo,
            zram_disksize,
            modules_loaded,
            modules_missing,
            emergency_lan_ip,
            timing_path,
        },
        wdt,
    ))
}

/// Public CLI entrypoint for multi-call `zte-core` / `/sbin/zwrt-init` / `/sbin/init`.
pub fn run_cli(args: &[String]) -> i32 {
    let opts = match parse_args(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("zwrt-init: {e}");
            return 2;
        }
    };

    if opts.help {
        print_usage();
        return 0;
    }
    if opts.version {
        println!("zwrt-init 2.0.0 (ZWRT-OS 2.0 PID 1)");
        return 0;
    }

    if opts.check_plan {
        let specs = default_service_specs();
        let order = match resolve_service_order(&specs) {
            Ok(o) => o,
            Err(e) => {
                eprintln!("zwrt-init: invalid service graph: {e}");
                return 1;
            }
        };
        let names: Vec<&str> = order.iter().map(|&i| specs[i].name.as_str()).collect();
        match render_boot_plan(&names, opts.json) {
            Ok(text) => {
                println!("{text}");
                return 0;
            }
            Err(e) => {
                eprintln!("zwrt-init: invalid boot plan: {e}");
                return 1;
            }
        }
    }

    if opts.status {
        let root = opts.sim_root.unwrap_or_else(|| PathBuf::from("/"));
        let timing_path = if root == PathBuf::from("/") {
            PathBuf::from(BOOT_TIMING_PATH)
        } else {
            root.join(BOOT_TIMING_PATH.trim_start_matches('/'))
        };
        match fs::read_to_string(&timing_path) {
            Ok(data) => {
                println!("{data}");
                return 0;
            }
            Err(e) => {
                eprintln!("zwrt-init: cannot read {}: {e}", timing_path.display());
                return 1;
            }
        }
    }

    // Dry-run / simulated root mode for ARM64 test harness
    if opts.dry_run || opts.sim_root.is_some() {
        let root = opts
            .sim_root
            .unwrap_or_else(|| std::env::temp_dir().join("zwrt-init-sim"));
        if let Err(e) = fs::create_dir_all(&root) {
            eprintln!("zwrt-init: cannot create sim root {}: {e}", root.display());
            return 1;
        }
        let ops = SimSysOps::new(root, opts.simulate_ubifs_fail);
        let timeline = BootTimeline::new("dry-run");
        let mut sup = match Supervisor::from_specs(default_service_specs(), true) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("zwrt-init: {e}");
                return 1;
            }
        };

        match execute_boot_sequence(&ops, &timeline, &mut sup) {
            Ok((report, mut wdt)) => {
                if let Some(ctrl) = wdt.as_mut() {
                    ctrl.stop();
                }
                if opts.json {
                    println!("{}", timeline.to_json());
                } else {
                    println!(
                        "zwrt-init dry-run complete: hostname={} overlay={} zram={}/{}MiB kmods={}/{} lan={} timing={}",
                        report.hostname,
                        report.overlay_mode.as_str(),
                        report.zram_algo,
                        report.zram_disksize >> 20,
                        report.modules_loaded,
                        report.modules_loaded + report.modules_missing,
                        report.emergency_lan_ip,
                        report.timing_path.display(),
                    );
                }
                return 0;
            }
            Err(e) => {
                eprintln!("zwrt-init: dry-run boot failed: {e}");
                return 1;
            }
        }
    }

    // Never invoke Linux-specific mount and reboot ABIs on a host OS.
    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("zwrt-init: live boot requires Linux");
        1
    }
    #[cfg(target_os = "linux")]
    run_live(opts)
}

#[cfg(target_os = "linux")]
fn run_live(opts: CliOptions) -> i32 {
    // Live PID 1 mode
    let pid = unsafe { zte_sys::libc_ffi::getpid() };
    if pid != 1 && !opts.force_non_pid1 {
        eprintln!(
            "zwrt-init: refusing to run live PID 1 boot as pid={pid} (use --sim-root <dir> --dry-run, --check-plan, or --force-non-pid1)"
        );
        return 1;
    }

    // Guarantee PATH includes /usr/sbin:/sbin:/usr/bin:/bin before spawning any hooks or daemons
    let _ = ensure_boot_path_env();

    let _ = sys_prctl_set_name("zwrt-init");
    if pid != 1 {
        let _ = sys_prctl_subreaper(true);
    }

    let bus = match SignalBus::install() {
        Ok(b) => b,
        Err(e) => {
            eprintln!("zwrt-init: failed to install signal bus: {e}");
            return 1;
        }
    };

    let ops = LiveSysOps::new();
    let timeline = BootTimeline::new("live");
    let mut sup = match Supervisor::from_specs(default_service_specs(), false) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("zwrt-init: invalid service graph: {e}");
            return 1;
        }
    };

    let (_, mut wdt) = match execute_boot_sequence(&ops, &timeline, &mut sup) {
        Ok(res) => res,
        Err(e) => {
            eprintln!("zwrt-init: boot phase warning: {e}");
            (
                BootReport {
                    overlay_mode: phases::OverlayMode::TmpfsRescue,
                    hostname: "ZWRT-G100S".to_string(),
                    zram_algo: "none".to_string(),
                    zram_disksize: 0,
                    modules_loaded: 0,
                    modules_missing: 0,
                    emergency_lan_ip: "192.168.1.1/24".to_string(),
                    timing_path: PathBuf::from(BOOT_TIMING_PATH),
                },
                None,
            )
        }
    };

    let sup_path = ops.resolve(SUPERVISOR_STATE_PATH);
    sup.run_forever(&ops, &bus, &mut wdt, &sup_path);
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::time::{SystemTime, UNIX_EPOCH};

    /// Serialize tests that spawn real child processes and invoke `waitpid(-1)` via `reap_once`.
    static REAL_CHILD_TEST_LOCK: Mutex<()> = Mutex::new(());

    use phases::{
        load_module_with_deps, parse_elf_modinfo_depends, resolve_module_stages, select_zram_algo,
        write_linux_swap_v1_header, OverlayMode, MT7993_CALDATA_PATH, PHASE1_EARLY_MODULES,
        PHASE2_CALDATA_STEP, PHASE2_MODULES, PIVOT_MOVE_MOUNTS,
    };
    use supervisor::{
        build_dropbear_args, compute_backoff_ms, ServiceSpec, ServiceState, ServiceTier,
    };
    use syscall::{normalize_boot_path, DEFAULT_BOOT_PATH};
    use timing::StepStatus;
    use zte_sys::libc_ffi::monotonic_ms;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "zwrt-init-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn module_dag_resolves_all_required_kmods_without_cycles() {
        let early = resolve_module_stages(PHASE1_EARLY_MODULES).expect("valid early DAG");
        assert!(early.iter().flatten().any(|m| m.name == "zram"));
        assert!(early.iter().flatten().any(|m| m.name == "zsmalloc"));

        let stages = resolve_module_stages(PHASE2_MODULES).expect("valid DAG");
        assert!(stages.len() >= 5);
        // Stage 0 has root modules with zero deps (incl. zx279133-ge Ethernet driver & zx279133-np!)
        let s0: Vec<&str> = stages[0].iter().map(|m| m.name).collect();
        assert!(s0.contains(&"zx279133-np"));
        assert!(s0.contains(&"zx279133-ge"));
        assert!(s0.contains(&"nf_tables"));
        assert!(s0.contains(&"tun"));
        // Verify fnoffload & npu-pon aliases exist
        let fnoff = PHASE2_MODULES
            .iter()
            .find(|m| m.name == "zx279133-fnoffload")
            .unwrap();
        assert!(fnoff.aliases.contains(&"fnoffload"));
        let pon = PHASE2_MODULES
            .iter()
            .find(|m| m.name == "zx279133-pon")
            .unwrap();
        assert!(pon.aliases.contains(&"npu-pon"));
        // mt7996e must come after zx279133-np, zx279133-fnoffload, and mt76-connac-lib
        let mt_stage = stages
            .iter()
            .position(|st| st.iter().any(|m| m.name == "mt7996e"))
            .expect("mt7996e present");
        let fn_stage = stages
            .iter()
            .position(|st| st.iter().any(|m| m.name == "zx279133-fnoffload"))
            .expect("fnoffload present");
        let connac_stage = stages
            .iter()
            .position(|st| st.iter().any(|m| m.name == "mt76-connac-lib"))
            .expect("mt76-connac-lib present");
        assert!(mt_stage > fn_stage);
        assert!(mt_stage > connac_stage);
        let total: usize = stages.iter().map(|s| s.len()).sum();
        assert_eq!(total, PHASE2_MODULES.len());
    }

    #[test]
    fn service_graph_places_emergency_before_core_daemons() {
        let specs = default_service_specs();
        let order = resolve_service_order(&specs).expect("valid service graph");
        let names: Vec<&str> = order.iter().map(|&i| specs[i].name.as_str()).collect();
        let dropbear_pos = names.iter().position(|&n| n == "dropbear").unwrap();
        let console_pos = names.iter().position(|&n| n == "serial-console").unwrap();
        let agentd_pos = names.iter().position(|&n| n == "zte-agentd").unwrap();
        let netd_pos = names.iter().position(|&n| n == "zwrt-netd").unwrap();
        let pond_pos = names.iter().position(|&n| n == "zte-pond").unwrap();
        let dns_pos = names.iter().position(|&n| n == "zwrt-dnsdhcp").unwrap();
        let wifi_pos = names.iter().position(|&n| n == "zwrt-wifid").unwrap();
        let miniolt_pos = names.iter().position(|&n| n == "zte-miniolt").unwrap();
        assert!(dropbear_pos < agentd_pos);
        assert!(dropbear_pos < netd_pos);
        assert!(dropbear_pos < pond_pos);
        assert!(console_pos < agentd_pos);
        assert!(netd_pos < dns_pos);
        assert!(netd_pos < wifi_pos);
        assert!(pond_pos < miniolt_pos);
        // Single unified zte-pond entry (no duplicate zte-pon-omci alias daemon!)
        assert_eq!(names.iter().filter(|&&n| n == "zte-pond").count(), 1);
        assert!(!names.contains(&"zte-pon-omci"));
    }

    #[test]
    fn sim_root_dry_run_records_ubifs_boot_and_timing_json() {
        let dir = temp_test_dir("ubifs");
        // Seed simulated /etc/zwrt/config.toml & /proc/meminfo & /sys/block/zram0/comp_algorithm
        fs::create_dir_all(dir.join("etc/zwrt")).unwrap();
        fs::write(
            dir.join("etc/zwrt/config.toml"),
            "[system]\nhostname = \"G100S-LAB\"\n",
        )
        .unwrap();
        fs::create_dir_all(dir.join("proc")).unwrap();
        fs::write(dir.join("proc/meminfo"), "MemTotal:         524288 kB\n").unwrap();
        fs::create_dir_all(dir.join("sys/block/zram0")).unwrap();
        fs::write(
            dir.join("sys/block/zram0/comp_algorithm"),
            "lzo-rle [lz4] zstd\n",
        )
        .unwrap();

        let ops = SimSysOps::new(dir.clone(), false);
        let timeline = BootTimeline::new("dry-run");
        let mut sup = Supervisor::from_specs(default_service_specs(), true).unwrap();
        let (report, mut wdt) = execute_boot_sequence(&ops, &timeline, &mut sup).unwrap();
        if let Some(ctrl) = wdt.as_mut() {
            ctrl.stop();
        }

        assert_eq!(report.overlay_mode, OverlayMode::Ubifs);
        assert_eq!(report.hostname, "G100S-LAB");
        assert_eq!(report.zram_algo, "zstd");
        assert_eq!(report.zram_disksize, 256 * 1024 * 1024);
        assert_eq!(report.modules_loaded, PHASE2_MODULES.len());
        assert_eq!(report.emergency_lan_ip, "192.168.1.1/24");

        let json_text = fs::read_to_string(&report.timing_path).unwrap();
        assert!(json_text.contains("\"schema\":\"zwrt-boot-timing/v1\""));
        assert!(json_text.contains("\"overlay_mode\":\"ubifs\""));
        assert!(json_text.contains("\"mount:/dev\""));
        assert!(json_text.contains("\"mount:/sys/fs/cgroup\""));
        assert!(json_text.contains("\"net:br-lan\""));

        let events = ops.events();
        assert!(events.iter().any(|e| e.op == "net_set_ipv4" && e.detail.contains("192.168.1.1")));
        assert!(events.iter().any(|e| e.op == "sysctl" && e.detail == "kernel.panic=10"));
        assert!(events.iter().any(|e| e.op == "sysctl" && e.detail == "vm.swappiness=100"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ubifs_failure_triggers_automatic_tmpfs_rescue_overlay() {
        let dir = temp_test_dir("rescue");
        let ops = SimSysOps::new(dir.clone(), true);
        let timeline = BootTimeline::new("dry-run");
        let mut sup = Supervisor::from_specs(default_service_specs(), true).unwrap();
        let (report, mut wdt) = execute_boot_sequence(&ops, &timeline, &mut sup).unwrap();
        if let Some(ctrl) = wdt.as_mut() {
            ctrl.stop();
        }

        assert_eq!(report.overlay_mode, OverlayMode::TmpfsRescue);
        assert!(dir.join("overlay/.rescue_mode").exists());
        let json_text = fs::read_to_string(&report.timing_path).unwrap();
        assert!(json_text.contains("\"overlay_mode\":\"tmpfs-rescue\""));
        assert!(json_text.contains("\"status\":\"fallback\""));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn exponential_backoff_and_real_child_reap_restart_work() {
        let _guard = REAL_CHILD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(compute_backoff_ms(500, 30_000, 0), 0);
        assert_eq!(compute_backoff_ms(500, 30_000, 1), 500);
        assert_eq!(compute_backoff_ms(500, 30_000, 2), 1_000);
        assert_eq!(compute_backoff_ms(500, 30_000, 3), 2_000);
        assert_eq!(compute_backoff_ms(500, 30_000, 10), 30_000);

        // Spawn a real short-lived process (/bin/sh -c "exit 42"), reap it, verify backoff & restart
        let mut spec = ServiceSpec::new(
            "flaky-test",
            ServiceTier::CoreDaemon,
            "/bin/sh",
            &["-c", "exit 42"],
            &[],
        );
        spec.base_backoff_ms = 20;
        spec.max_backoff_ms = 200;
        spec.healthy_uptime_ms = 60_000;

        let mut sup = Supervisor::from_specs(vec![spec], false).unwrap();
        let now = monotonic_ms();
        let pid1 = sup.spawn_index(0, now).expect("spawn /bin/sh");
        assert!(pid1 > 0);
        assert_eq!(sup.services[0].state, ServiceState::Running);

        // Wait for child to exit and reap via waitpid(-1, WNOHANG)
        let deadline = monotonic_ms() + 2_000;
        let mut reaped = 0;
        while monotonic_ms() < deadline && reaped == 0 {
            reaped = sup.reap_once(monotonic_ms());
            if reaped == 0 {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        }
        assert!(reaped >= 1, "child must be reaped");
        assert_eq!(sup.services[0].state, ServiceState::Backoff);
        assert_eq!(sup.services[0].last_exit_code, Some(42));
        assert_eq!(sup.services[0].consecutive_failures, 1);

        // After backoff expires, tick_restarts spawns a new PID
        std::thread::sleep(std::time::Duration::from_millis(30));
        let restarted = sup.tick_restarts(monotonic_ms());
        assert_eq!(restarted, 1);
        assert_eq!(sup.services[0].restarts, 1);
        assert!(sup.services[0].pid.is_some());

        sup.stop_all(500);
        assert_eq!(sup.services[0].state, ServiceState::Stopped);
    }

    #[test]
    fn zram_algo_selection_and_swap_v1_header_format() {
        assert_eq!(select_zram_algo("lzo [lz4] zstd"), "zstd");
        assert_eq!(select_zram_algo("lzo [lz4]"), "lz4");
        assert_eq!(select_zram_algo("[lzo-rle]"), "lzo-rle");

        let dir = temp_test_dir("swap");
        let fake_zram = dir.join("zram0");
        fs::write(&fake_zram, vec![0u8; 64 * 1024]).unwrap();
        write_linux_swap_v1_header(&fake_zram, 64 * 1024).unwrap();
        let raw = fs::read(&fake_zram).unwrap();
        assert_eq!(&raw[4086..4096], b"SWAPSPACE2");
        assert_eq!(u32::from_ne_bytes(raw[1024..1028].try_into().unwrap()), 1);
        assert_eq!(u32::from_ne_bytes(raw[1028..1032].try_into().unwrap()), 15);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cli_check_plan_and_sim_root_dry_run_succeed() {
        let rc_plan = run_cli(&[
            "zwrt-init".to_string(),
            "--check-plan".to_string(),
            "--json".to_string(),
        ]);
        assert_eq!(rc_plan, 0);

        let dir = temp_test_dir("cli");
        let rc_sim = run_cli(&[
            "zwrt-init".to_string(),
            "--sim-root".to_string(),
            dir.to_string_lossy().into_owned(),
            "--dry-run".to_string(),
            "--simulate-ubifs-fail".to_string(),
        ]);
        assert_eq!(rc_sim, 0);
        assert!(dir.join("run/zwrt/boot-timing.json").exists());
        let rc_status = run_cli(&[
            "zwrt-init".to_string(),
            "status".to_string(),
            "--sim-root".to_string(),
            dir.to_string_lossy().into_owned(),
        ]);
        assert_eq!(rc_status, 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cycle_detection_and_orphan_reap_and_shutdown_poweroff_work() {
        // Cycle detection in module DAG
        let cyclic_mods = [
            phases::ModuleSpec {
                name: "a",
                aliases: &[],
                deps: &["b"],
                params: "",
            },
            phases::ModuleSpec {
                name: "b",
                aliases: &[],
                deps: &["a"],
                params: "",
            },
        ];
        assert!(resolve_module_stages(&cyclic_mods).is_err());

        // Cycle detection in service DAG
        let cyclic_svcs = vec![
            ServiceSpec::new("s1", ServiceTier::CoreDaemon, "/bin/true", &[], &["s2"]),
            ServiceSpec::new("s2", ServiceTier::CoreDaemon, "/bin/true", &[], &["s1"]),
        ];
        assert!(resolve_service_order(&cyclic_svcs).is_err());

        // Orphan PID reaping increments orphans_reaped cleanly
        let mut sup = Supervisor::from_specs(default_service_specs(), true).unwrap();
        sup.handle_reaped_pid(99999, 0, monotonic_ms());
        assert_eq!(sup.orphans_reaped, 1);

        // Clean shutdown path invokes umount(/overlay) and reboot(LINUX_REBOOT_CMD_POWER_OFF)
        let dir = temp_test_dir("poweroff");
        let ops = SimSysOps::new(dir.clone(), false);
        let bus = SignalBus::install().expect("install signal bus");
        SignalBus::request_shutdown(syscall::ShutdownAction::PowerOff);
        let mut wdt = watchdog::WatchdogController::start(30, true).ok();
        let sup_path = ops.resolve(SUPERVISOR_STATE_PATH);
        let act = sup.run_forever(&ops, &bus, &mut wdt, &sup_path);
        assert_eq!(act, syscall::ShutdownAction::PowerOff);
        let events = ops.events();
        assert!(events.iter().any(|e| e.op == "umount" && e.detail.contains("/overlay")));
        assert!(events
            .iter()
            .any(|e| e.op == "reboot" && e.detail.contains("4321fedc")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pivot_root_uses_mnt_moves_phase1_mounts_and_runs_init_hooks() {
        let dir = temp_test_dir("pivot-hooks");
        fs::create_dir_all(dir.join("etc")).unwrap();
        fs::write(dir.join("etc/shadow"), "root::0:0:99999:7:::\n").unwrap();

        let ops = SimSysOps::new(dir.clone(), false);
        let timeline = BootTimeline::new("dry-run");
        let mut sup = Supervisor::from_specs(default_service_specs(), true).unwrap();
        let (_, mut wdt) = execute_boot_sequence(&ops, &timeline, &mut sup).unwrap();
        if let Some(ctrl) = wdt.as_mut() {
            ctrl.stop();
        }

        let events = ops.events();
        // Overlay mounted directly on /mnt (never /mnt/newroot) and pivoted to /mnt/rom
        assert!(events
            .iter()
            .any(|e| e.op == "mount" && e.detail.contains("overlay overlayfs:/overlay -> /mnt ")));
        assert!(!events
            .iter()
            .any(|e| e.op == "mount" && e.detail.contains("/mnt/newroot")));
        assert!(events
            .iter()
            .any(|e| e.op == "pivot_root" && e.detail == "/mnt -> /mnt/rom"));

        // Every Phase 1 mount + /overlay is MS_MOVE'd from /rom/<d> -> /<d>
        for &d in PIVOT_MOVE_MOUNTS {
            let expected = format!("/rom/{d} -> /{d} (flags=0x2000");
            assert!(
                events.iter().any(|e| e.op == "mount" && e.detail.contains(&expected)),
                "missing MS_MOVE for {d}: {events:?}"
            );
        }

        // One-shot hooks executed in exact order: Phase 2 caldata -> Phase 3 sandbox -> netd -> fw
        // (PON hooks skipped cleanly here because /dev/zte-pon and /sys/class/net/pon are absent)
        let oneshots: Vec<&str> = events
            .iter()
            .filter(|e| e.op == "oneshot")
            .map(|e| e.detail.as_str())
            .collect();
        assert_eq!(
            oneshots,
            vec![
                "/sbin/zwrt-core zwrt-wifid caldata-only",
                "/sbin/zwrt-core zwrt-sandbox init-fortress",
                "/sbin/zwrt-core zwrt-netd apply",
                "/sbin/zwrt-core zwrt-fw apply",
            ]
        );

        // Verify timeline order: pivot_root -> caldata:mt7993 -> mt7996e -> dropbear -> init hooks -> core daemons
        let steps = timeline.steps();
        let pivot_i = steps
            .iter()
            .position(|s| s.name == "overlayfs-pivot-root")
            .unwrap();
        let caldata_i = steps
            .iter()
            .position(|s| s.name == PHASE2_CALDATA_STEP)
            .unwrap();
        let mt7996e_i = steps
            .iter()
            .position(|s| s.name.ends_with(":mt7996e"))
            .unwrap();
        let dropbear_i = steps
            .iter()
            .position(|s| s.name == "svc:emergency:dropbear")
            .unwrap();
        let sandbox_i = steps
            .iter()
            .position(|s| s.name == "init:sandbox-fortress")
            .unwrap();
        let fw_i = steps.iter().position(|s| s.name == "init:fw-apply").unwrap();
        let agentd_i = steps
            .iter()
            .position(|s| s.name == "svc:daemon:zte-agentd")
            .unwrap();
        assert!(pivot_i < caldata_i);
        assert!(caldata_i < mt7996e_i);
        assert!(mt7996e_i < dropbear_i);
        assert!(dropbear_i < sandbox_i);
        assert!(sandbox_i < fw_i);
        assert!(fw_i < agentd_i);

        // Blank root password in /etc/shadow must enable Dropbear -B
        let db = sup
            .services
            .iter()
            .find(|s| s.spec.name == "dropbear")
            .unwrap();
        assert!(db.spec.args.iter().any(|a| a == "-B"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dropbear_args_respect_shadow_password_rescue_mode_and_ro_dir() {
        let dir = temp_test_dir("dropbear");
        fs::create_dir_all(dir.join("etc")).unwrap();

        // 1. Blank root password -> -B enabled
        fs::write(dir.join("etc/shadow"), "root::0:0:99999:7:::\n").unwrap();
        let ops = SimSysOps::new(dir.clone(), false);
        let args_blank = build_dropbear_args(&ops, &OverlayMode::Ubifs);
        assert!(args_blank.iter().any(|a| a == "-B"));
        assert!(!args_blank.iter().any(|a| a == "-r"));

        // 2. Hashed root password + normal UBIFS -> NO -B
        fs::write(dir.join("etc/shadow"), "root:$6$salt$hash:0:0:99999:7:::\n").unwrap();
        let args_pw = build_dropbear_args(&ops, &OverlayMode::Ubifs);
        assert!(!args_pw.iter().any(|a| a == "-B"));

        // 3. Rescue mode + RO /etc/dropbear -> -B AND /tmp/dropbear host key fallback
        let mut ops_ro = SimSysOps::new(dir.clone(), true);
        ops_ro.readonly_etc_dropbear = true;
        let args_rescue = build_dropbear_args(&ops_ro, &OverlayMode::TmpfsRescue);
        assert!(args_rescue.iter().any(|a| a == "-B"));
        assert!(args_rescue.iter().any(|a| a == "-r"));
        assert!(args_rescue
            .iter()
            .any(|a| a == "/tmp/dropbear/dropbear_ed25519_host_key"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recursive_modinfo_depends_loader_loads_prerequisites_before_leaf() {
        let dir = temp_test_dir("modinfo");
        let kdir = dir.join("lib/modules/7.3.8");
        fs::create_dir_all(&kdir).unwrap();
        fs::write(kdir.join("base_mod.ko"), b"\0name=base_mod\0depends=\0").unwrap();
        fs::write(kdir.join("mid_mod.ko"), b"\0name=mid_mod\0depends=base_mod\0").unwrap();
        fs::write(
            kdir.join("leaf_mod.ko"),
            b"\0name=leaf_mod\0depends=mid_mod,base_mod\0",
        )
        .unwrap();

        let ops = SimSysOps::new(dir.clone(), false);
        let loaded = std::sync::Mutex::new(std::collections::HashSet::new());
        let mut visiting = std::collections::HashSet::new();
        load_module_with_deps(&ops, "leaf_mod", &[], "opt=1", &loaded, &mut visiting).unwrap();

        let mods: Vec<String> = ops
            .events()
            .into_iter()
            .filter(|e| e.op == "finit_module")
            .map(|e| e.detail)
            .collect();
        assert_eq!(mods.len(), 3);
        assert!(mods[0].starts_with("base_mod "));
        assert!(mods[1].starts_with("mid_mod "));
        assert!(mods[2].starts_with("leaf_mod ") && mods[2].contains("params='opt=1'"));

        // Verify real ELF64 .modinfo parsing if 7.3.8 target modules exist in Lima VM
        let real_mt = std::path::Path::new(
            "/home/heroicus.guest/build/iStoreOS-G100S-17N3/build_dir/target-aarch64_cortex-a53_musl/root-zte/lib/modules/7.3.8/mt7996e.ko",
        );
        if real_mt.is_file() {
            let bytes = fs::read(real_mt).unwrap();
            let deps = parse_elf_modinfo_depends(&bytes);
            assert!(deps.iter().any(|d| d == "npu"));
            assert!(deps.iter().any(|d| d == "mt76-connac-lib"));
            assert!(deps.iter().any(|d| d == "mac80211"));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn caldata_fallback_ipsec_builtin_and_check_plan_order_work() {
        let dir = temp_test_dir("caldata-ipsec");
        // Seed built-in zx279133-ipsec debugfs marker (kernel =y)
        fs::create_dir_all(dir.join("sys/kernel/debug/zx279133-ipsec")).unwrap();

        let mut ops = SimSysOps::new(dir.clone(), false);
        ops.fail_caldata_primary = true;
        let timeline = BootTimeline::new("dry-run");
        let mut sup = Supervisor::from_specs(default_service_specs(), true).unwrap();
        let (report, mut wdt) = execute_boot_sequence(&ops, &timeline, &mut sup).unwrap();
        if let Some(ctrl) = wdt.as_mut() {
            ctrl.stop();
        }

        // Primary caldata-only failed -> fallback to zte-wlan-caldata -o <eeprom> succeeded
        let oneshots: Vec<String> = ops
            .events()
            .into_iter()
            .filter(|e| e.op == "oneshot")
            .map(|e| e.detail)
            .collect();
        assert_eq!(oneshots[0], "/sbin/zwrt-core zwrt-wifid caldata-only");
        assert_eq!(
            oneshots[1],
            format!("/sbin/zwrt-core zte-wlan-caldata -o {MT7993_CALDATA_PATH}")
        );

        let steps = timeline.steps();
        let cal_step = steps
            .iter()
            .find(|s| s.name == PHASE2_CALDATA_STEP)
            .expect("caldata:mt7993 step recorded");
        assert_eq!(cal_step.status, StepStatus::Fallback);

        // zx279133-ipsec detected as built-in =y (StepStatus::Ok, detail="built-in", no finit_module call)
        let ipsec_step = steps
            .iter()
            .find(|s| s.name.ends_with(":zx279133-ipsec"))
            .expect("zx279133-ipsec step recorded");
        assert_eq!(ipsec_step.status, StepStatus::Ok);
        assert_eq!(ipsec_step.detail, "built-in");
        assert!(!ops
            .events()
            .iter()
            .any(|e| e.op == "finit_module" && e.detail.starts_with("zx279133-ipsec ")));
        assert_eq!(report.modules_loaded, PHASE2_MODULES.len());
        assert_eq!(report.modules_missing, 0);

        // --check-plan (both text & JSON) places caldata:mt7993 BEFORE mt7996e and includes zte-pond + zte-miniolt
        let specs = default_service_specs();
        let order = resolve_service_order(&specs).unwrap();
        let names: Vec<&str> = order.iter().map(|&i| specs[i].name.as_str()).collect();
        for as_json in [false, true] {
            let plan = render_boot_plan(&names, as_json).unwrap();
            let cal_pos = plan.find(PHASE2_CALDATA_STEP).expect("caldata:mt7993 in plan");
            let mt_pos = plan.find("mt7996e").expect("mt7996e in plan");
            assert!(cal_pos < mt_pos, "caldata must precede mt7996e in plan");
            assert!(plan.contains("zte-pond"));
            assert!(plan.contains("zte-miniolt"));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pon_and_miniolt_daemons_gate_cleanly_on_hardware_presence() {
        // Case 1: Pure-Ethernet host (no /dev/zte-pon, no /sys/class/net/pon, no zx279201)
        let dir_no_pon = temp_test_dir("no-pon");
        let ops_no = SimSysOps::new(dir_no_pon.clone(), false);
        let tl_no = BootTimeline::new("dry-run");
        let mut sup_no = Supervisor::from_specs(default_service_specs(), true).unwrap();
        let (_, mut wdt_no) = execute_boot_sequence(&ops_no, &tl_no, &mut sup_no).unwrap();
        if let Some(ctrl) = wdt_no.as_mut() {
            ctrl.stop();
        }
        let pond_no = sup_no
            .services
            .iter()
            .find(|s| s.spec.name == "zte-pond")
            .unwrap();
        let mini_no = sup_no
            .services
            .iter()
            .find(|s| s.spec.name == "zte-miniolt")
            .unwrap();
        assert_eq!(pond_no.state, ServiceState::Unavailable);
        assert_eq!(mini_no.state, ServiceState::Unavailable);
        assert!(!ops_no
            .events()
            .iter()
            .any(|e| e.op == "oneshot" && e.detail.contains("zte-pon")));

        // Case 2: Full G100S/G100P PON + ZX279201 FTTR Mini-OLT hardware present
        let dir_pon = temp_test_dir("with-pon");
        fs::create_dir_all(dir_pon.join("dev")).unwrap();
        fs::write(dir_pon.join("dev/zte-pon"), b"").unwrap();
        fs::create_dir_all(dir_pon.join("sys/class/net/pon")).unwrap();
        fs::create_dir_all(dir_pon.join("sys/bus/spi/drivers/zx279201")).unwrap();

        let ops_yes = SimSysOps::new(dir_pon.clone(), false);
        let tl_yes = BootTimeline::new("dry-run");
        let mut sup_yes = Supervisor::from_specs(default_service_specs(), true).unwrap();
        let (_, mut wdt_yes) = execute_boot_sequence(&ops_yes, &tl_yes, &mut sup_yes).unwrap();
        if let Some(ctrl) = wdt_yes.as_mut() {
            ctrl.stop();
        }

        let pond_yes = sup_yes
            .services
            .iter()
            .find(|s| s.spec.name == "zte-pond")
            .unwrap();
        let mini_yes = sup_yes
            .services
            .iter()
            .find(|s| s.spec.name == "zte-miniolt")
            .unwrap();
        assert_eq!(pond_yes.state, ServiceState::Running);
        assert_eq!(mini_yes.state, ServiceState::Running);

        let events = ops_yes.events();
        assert!(events.iter().any(|e| e.op == "net_link_up" && e.detail == "pon"));
        let oneshots: Vec<&str> = events
            .iter()
            .filter(|e| e.op == "oneshot")
            .map(|e| e.detail.as_str())
            .collect();
        assert_eq!(
            oneshots,
            vec![
                "/sbin/zwrt-core zwrt-wifid caldata-only",
                "/sbin/zwrt-core zwrt-sandbox init-fortress",
                "/sbin/zwrt-core zwrt-netd apply",
                "/sbin/zwrt-core zwrt-fw apply",
                "/sbin/zwrt-core zte-pon-calibrate",
                "/sbin/zwrt-core zte-ponctl apply",
            ]
        );

        let steps = tl_yes.steps();
        let pon_cal_i = steps
            .iter()
            .position(|s| s.name == "init:pon-calibrate")
            .unwrap();
        let pon_apply_i = steps
            .iter()
            .position(|s| s.name == "init:pon-apply")
            .unwrap();
        let pond_i = steps
            .iter()
            .position(|s| s.name == "svc:daemon:zte-pond")
            .unwrap();
        let mini_i = steps
            .iter()
            .position(|s| s.name == "svc:daemon:zte-miniolt")
            .unwrap();
        assert!(pon_cal_i < pon_apply_i);
        assert!(pon_apply_i < pond_i);
        assert!(pond_i < mini_i);

        let _ = fs::remove_dir_all(&dir_no_pon);
        let _ = fs::remove_dir_all(&dir_pon);
    }

    #[test]
    fn boot_path_normalization_includes_usr_sbin_and_is_inherited_by_children() {
        let _guard = REAL_CHILD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(normalize_boot_path(None), DEFAULT_BOOT_PATH);
        assert_eq!(normalize_boot_path(Some("")), DEFAULT_BOOT_PATH);
        assert_eq!(
            normalize_boot_path(Some("/sbin:/bin:/usr/bin")),
            "/usr/sbin:/sbin:/usr/bin:/bin"
        );
        assert_eq!(
            normalize_boot_path(Some("/opt/custom/bin:/bin")),
            "/usr/sbin:/sbin:/usr/bin:/bin:/opt/custom/bin"
        );

        let dir = temp_test_dir("child-path");

        // 1. Verify LiveSysOps::run_oneshot child inherits PATH starting with /usr/sbin:/sbin:/usr/bin:/bin
        let oneshot_out = dir.join("oneshot_path.txt");
        let oneshot_cmd = format!("printf '%s' \"$PATH\" > \"{}\"", oneshot_out.display());
        let live_ops = LiveSysOps::new();
        let rc = live_ops
            .run_oneshot("/bin/sh", &["-c", &oneshot_cmd])
            .expect("run_oneshot /bin/sh");
        assert_eq!(rc, 0);
        let oneshot_path = fs::read_to_string(&oneshot_out).expect("read oneshot PATH");
        assert!(
            oneshot_path.starts_with(DEFAULT_BOOT_PATH),
            "unexpected oneshot PATH: {oneshot_path}"
        );

        // 2. Verify supervised child inherits PATH starting with /usr/sbin:/sbin:/usr/bin:/bin
        let out_file = dir.join("child_path.txt");
        let cmd_str = format!("printf '%s' \"$PATH\" > \"{}\"", out_file.display());
        let mut spec = ServiceSpec::new(
            "path-probe",
            ServiceTier::CoreDaemon,
            "/bin/sh",
            &["-c", &cmd_str],
            &[],
        );
        spec.respawn = false;
        let mut sup = Supervisor::from_specs(vec![spec], false).unwrap();
        sup.spawn_index(0, monotonic_ms()).expect("spawn path-probe");

        let deadline = monotonic_ms() + 2_000;
        while monotonic_ms() < deadline && sup.services[0].pid.is_some() {
            sup.reap_once(monotonic_ms());
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        let child_path = fs::read_to_string(&out_file).expect("read child PATH");
        assert!(
            child_path.starts_with(DEFAULT_BOOT_PATH),
            "unexpected child PATH: {child_path}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn phase1_sets_cpufreq_performance_governor_on_policy0_and_cpu0_fallback() {
        // 1. Primary path: /sys/devices/system/cpu/cpufreq/policy0/scaling_governor
        let dir_pol = temp_test_dir("cpufreq-pol0");
        let pol_gov = dir_pol.join("sys/devices/system/cpu/cpufreq/policy0/scaling_governor");
        fs::create_dir_all(pol_gov.parent().unwrap()).unwrap();
        fs::write(&pol_gov, "userspace\n").unwrap();

        let ops_pol = SimSysOps::new(dir_pol.clone(), false);
        let tl_pol = BootTimeline::new("dry-run");
        let mut sup_pol = Supervisor::from_specs(default_service_specs(), true).unwrap();
        let (_, mut wdt_pol) = execute_boot_sequence(&ops_pol, &tl_pol, &mut sup_pol).unwrap();
        if let Some(ctrl) = wdt_pol.as_mut() {
            ctrl.stop();
        }
        assert_eq!(fs::read_to_string(&pol_gov).unwrap(), "performance\n");
        let steps = tl_pol.steps();
        let sysctl_i = steps
            .iter()
            .position(|s| s.name == "sysctl-tuning")
            .unwrap();
        let cpufreq_i = steps
            .iter()
            .position(|s| s.name == "cpufreq-performance")
            .unwrap();
        assert!(sysctl_i < cpufreq_i);
        assert_eq!(steps[cpufreq_i].status, StepStatus::Ok);

        // 2. Fallback path: /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor
        let dir_cpu0 = temp_test_dir("cpufreq-cpu0");
        let cpu0_gov = dir_cpu0.join("sys/devices/system/cpu/cpu0/cpufreq/scaling_governor");
        fs::create_dir_all(cpu0_gov.parent().unwrap()).unwrap();
        fs::write(&cpu0_gov, "userspace\n").unwrap();

        let ops_cpu0 = SimSysOps::new(dir_cpu0.clone(), false);
        let tl_cpu0 = BootTimeline::new("dry-run");
        let mut sup_cpu0 = Supervisor::from_specs(default_service_specs(), true).unwrap();
        let (_, mut wdt_cpu0) = execute_boot_sequence(&ops_cpu0, &tl_cpu0, &mut sup_cpu0).unwrap();
        if let Some(ctrl) = wdt_cpu0.as_mut() {
            ctrl.stop();
        }
        assert_eq!(fs::read_to_string(&cpu0_gov).unwrap(), "performance\n");
        let step_cpu0 = tl_cpu0
            .steps()
            .into_iter()
            .find(|s| s.name == "cpufreq-performance")
            .unwrap();
        assert_eq!(step_cpu0.status, StepStatus::Ok);

        let _ = fs::remove_dir_all(&dir_pol);
        let _ = fs::remove_dir_all(&dir_cpu0);
    }
}
