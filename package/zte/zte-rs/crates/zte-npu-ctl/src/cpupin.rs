// SPDX-License-Identifier: GPL-2.0-only
//! `cpupin`: Multi-thread CPU affinity + nice priority pinning applet for `zte-core`.
//!
//! Isolates control-plane daemons (`uhttpd`, `rpcd`, `dnsmasq`,
//! `usteerd`, `sqm-npu-autorate`, `zte-pond`) onto CPU0 at nice +5 so CPU1 stays
//! dedicated to MT7993 PCIe Wi-Fi 7 IRQ / TASKLET / NET_RX processing.
//!
//! Matches both `/proc/<pid>/comm` (which Linux truncates to 15 chars, e.g.
//! `"sqm-npu-autorat"`) and `/proc/<pid>/cmdline` `argv[0]` basename, then applies
//! `sched_setaffinity()` + `setpriority()` to every thread in `/proc/<pid>/task/<tid>`.

use crate::npu_ctl::errno_msg;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;
use zte_sys::libc_ffi::{cpu_set_t, pid_t, ESRCH, PRIO_PROCESS};

pub const CPUPIN_MAX_NAMES: usize = 64;
pub const CPUPIN_NAME_LEN: usize = 64;

const CPUPIN_USAGE: &str = "Usage: zte-core cpupin --comm <name1,name2,...> [--cpu <N|all>] [--nice <-20..19>] [--kthread-only] [--proc-root <dir>] [--dry-run] [--verbose]\n";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CpupinCfg {
    pub cpu_all: bool,
    pub target_cpu: i32,
    pub set_nice: bool,
    pub nice_val: i32,
    pub kthread_only: bool,
    pub dry_run: bool,
    pub verbose: bool,
    pub proc_root: String,
    pub custom_proc: bool,
    pub names: Vec<String>,
}

impl Default for CpupinCfg {
    fn default() -> Self {
        Self {
            cpu_all: false,
            target_cpu: 0,
            set_nice: false,
            nice_val: 0,
            kthread_only: false,
            dry_run: false,
            verbose: false,
            proc_root: "/proc".to_string(),
            custom_proc: false,
            names: Vec::new(),
        }
    }
}

/// Pure strict decimal integer parser matching C `strtol` with no leading whitespace.
pub fn parse_strict_int(s: &str, min_v: i64, max_v: i64) -> Option<i32> {
    let first = s.as_bytes().first()?;
    if first.is_ascii_whitespace() {
        return None;
    }
    let v = s.parse::<i64>().ok()?;
    if v < min_v || v > max_v {
        return None;
    }
    Some(v as i32)
}

/// Returns true iff `s` is non-empty and consists solely of ASCII digits.
pub fn is_numeric_name(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Parses a comma-separated list of process names into `cfg.names`.
/// Supports an optional trailing `*` prefix wildcard (e.g. `mt76-tx*`), while
/// rejecting bare `*`, non-trailing `*`, empty tokens (including trailing commas),
/// names >= 64 bytes, or > 64 total names.
pub fn add_comm_list(cfg: &mut CpupinCfg, list: &str) -> bool {
    if list.is_empty() {
        return false;
    }
    for part in list.split(',') {
        if part.is_empty() || part.len() >= CPUPIN_NAME_LEN || cfg.names.len() >= CPUPIN_MAX_NAMES {
            return false;
        }
        if let Some(prefix) = part.strip_suffix('*') {
            if prefix.is_empty() || prefix.contains('*') {
                return false;
            }
        } else if part.contains('*') {
            return false;
        }
        cfg.names.push(part.to_string());
    }
    !cfg.names.is_empty()
}

fn name_matches_pattern(pattern: &str, name: &str) -> bool {
    if let Some(prefix) = pattern.strip_suffix('*') {
        !prefix.is_empty() && name.starts_with(prefix)
    } else {
        pattern == name
    }
}

fn name_in_list(cfg: &CpupinCfg, name: &str) -> bool {
    !name.is_empty() && cfg.names.iter().any(|n| name_matches_pattern(n, name))
}

/// Result of parsing `cpupin` CLI arguments.
#[derive(Debug, PartialEq, Eq)]
pub enum ParseOutcome {
    Run(CpupinCfg),
    Help,
    Error(i32),
}

/// Pure CLI argument parser for `cpupin` (`args[0]` is applet name, `args[1..]` are options).
pub fn parse_args(args: &[String], stderr: &mut dyn Write) -> ParseOutcome {
    let mut cfg = CpupinCfg::default();
    let mut i = 1usize;

    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-h" || arg == "--help" {
            let _ = stderr.write_all(CPUPIN_USAGE.as_bytes());
            return ParseOutcome::Help;
        } else if arg == "--comm" && i + 1 < args.len() {
            i += 1;
            if !add_comm_list(&mut cfg, &args[i]) {
                let _ = writeln!(stderr, "cpupin: invalid --comm list");
                return ParseOutcome::Error(2);
            }
        } else if arg == "--cpu" && i + 1 < args.len() {
            i += 1;
            let val = args[i].as_str();
            if val == "all" {
                cfg.cpu_all = true;
            } else if let Some(cpu) = parse_strict_int(val, 0, 1023) {
                cfg.cpu_all = false;
                cfg.target_cpu = cpu;
            } else {
                let _ = writeln!(stderr, "cpupin: invalid --cpu value: {val}");
                return ParseOutcome::Error(2);
            }
        } else if arg == "--nice" && i + 1 < args.len() {
            i += 1;
            if let Some(nv) = parse_strict_int(&args[i], -20, 19) {
                cfg.nice_val = nv;
                cfg.set_nice = true;
            } else {
                let _ = writeln!(stderr, "cpupin: invalid --nice value");
                return ParseOutcome::Error(2);
            }
        } else if arg == "--kthread-only" {
            cfg.kthread_only = true;
        } else if arg == "--proc-root" && i + 1 < args.len() {
            i += 1;
            cfg.proc_root = args[i].clone();
            cfg.custom_proc = true;
        } else if arg == "--dry-run" {
            cfg.dry_run = true;
        } else if arg == "--verbose" {
            cfg.verbose = true;
        } else {
            let _ = writeln!(stderr, "cpupin: unknown option: {arg}");
            let _ = stderr.write_all(CPUPIN_USAGE.as_bytes());
            return ParseOutcome::Error(2);
        }
        i += 1;
    }

    if cfg.names.is_empty() {
        let _ = writeln!(stderr, "cpupin: --comm is required");
        let _ = stderr.write_all(CPUPIN_USAGE.as_bytes());
        return ParseOutcome::Error(2);
    }

    ParseOutcome::Run(cfg)
}

/// Reads `<proc_root>/<pid>/comm` (first line, trimmed of trailing `\r`/`\n`).
pub fn read_proc_comm(proc_root: &Path, pid_str: &str) -> Option<String> {
    let path = proc_root.join(pid_str).join("comm");
    let mut file = File::open(path).ok()?;
    let mut buf = [0u8; 128];
    let n = file.read(&mut buf[..127]).ok()?;
    if n == 0 {
        return None;
    }
    let slice = &buf[..n];
    let line_end = slice.iter().position(|&b| b == b'\n').unwrap_or(n);
    let mut trimmed = &slice[..line_end];
    while let Some(&last) = trimmed.last() {
        if last == b'\n' || last == b'\r' {
            trimmed = &trimmed[..trimmed.len() - 1];
        } else {
            break;
        }
    }
    if trimmed.is_empty() {
        return None;
    }
    Some(String::from_utf8_lossy(trimmed).into_owned())
}

/// Returns true iff `<proc_root>/<pid>/cmdline` opens cleanly and yields 0 bytes
/// (Linux kernel threads expose an empty `/proc/<pid>/cmdline`).
pub fn is_proc_kthread(proc_root: &Path, pid_str: &str) -> bool {
    let path = proc_root.join(pid_str).join("cmdline");
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(_) => return false,
    };
    let mut buf = [0u8; 1];
    matches!(file.read(&mut buf), Ok(0))
}

/// Reads `<proc_root>/<pid>/cmdline` and returns `argv[0]` basename (up to 127 bytes).
pub fn read_proc_argv0_base(proc_root: &Path, pid_str: &str) -> Option<String> {
    let path = proc_root.join(pid_str).join("cmdline");
    let mut file = File::open(path).ok()?;
    let mut buf = [0u8; 512];
    let rd = file.read(&mut buf[..511]).ok()?;
    if rd == 0 || buf[0] == 0 {
        return None;
    }
    let nul_pos = buf[..rd].iter().position(|&b| b == 0).unwrap_or(rd);
    let argv0 = &buf[..nul_pos];
    let base = match argv0.iter().rposition(|&b| b == b'/') {
        Some(pos) => &argv0[pos + 1..],
        None => argv0,
    };
    if base.is_empty() || base.len() >= 128 {
        return None;
    }
    Some(String::from_utf8_lossy(base).into_owned())
}

/// Linux OS adapter for process affinity, nice priority, CPU count, and self PID.
pub trait ProcessControl {
    fn num_cpus_online(&self) -> i32;
    fn self_pid(&self) -> pid_t;
    fn set_affinity(&self, tid: pid_t, mask: &cpu_set_t) -> Result<(), i32>;
    fn set_priority(&self, tid: pid_t, nice: i32) -> Result<(), i32>;
}

/// Concrete Linux syscall implementation of [`ProcessControl`].
pub struct LinuxProcessControl;

#[cfg(target_os = "linux")]
extern "C" {
    fn sysconf(name: std::os::raw::c_int) -> std::os::raw::c_long;
}

#[cfg(target_os = "linux")]
const SC_NPROCESSORS_ONLN: std::os::raw::c_int = 84;

/// Parse Linux `/sys/devices/system/cpu/online` range list (e.g. `"0-1"`, `"0-3"`, `"0,2-3"`).
/// Unlike musl's `sysconf(_SC_NPROCESSORS_ONLN)` (which inspects the caller's own
/// `sched_getaffinity` mask and returns `1` once a daemon pins itself to CPU 0!),
/// `/sys/devices/system/cpu/online` always reflects the real online CPU count.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_cpu_online_list(text: &str) -> Option<i32> {
    let mut total = 0i32;
    for part in text.trim().split(',') {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some((a, b)) = p.split_once('-') {
            let lo = a.trim().parse::<i32>().ok()?;
            let hi = b.trim().parse::<i32>().ok()?;
            if hi < lo || lo < 0 || hi >= 1024 {
                return None;
            }
            total = total.saturating_add(hi - lo + 1);
        } else {
            let idx = p.parse::<i32>().ok()?;
            if !(0..1024).contains(&idx) {
                return None;
            }
            total = total.saturating_add(1);
        }
    }
    if total > 0 && total <= 1024 {
        Some(total)
    } else {
        None
    }
}

impl ProcessControl for LinuxProcessControl {
    fn num_cpus_online(&self) -> i32 {
        #[cfg(target_os = "linux")]
        {
            if let Ok(online) = fs::read_to_string("/sys/devices/system/cpu/online") {
                if let Some(n) = parse_cpu_online_list(&online) {
                    return n;
                }
            }
            if let Ok(cpuinfo) = fs::read_to_string("/proc/cpuinfo") {
                let n = cpuinfo
                    .lines()
                    .filter(|l| l.starts_with("processor"))
                    .count();
                if n > 0 && n <= 1024 {
                    return n as i32;
                }
            }
            let n = unsafe { sysconf(SC_NPROCESSORS_ONLN) };
            if n > 0 && n <= 1024 {
                n as i32
            } else {
                1
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            std::thread::available_parallelism()
                .map(|n| (n.get().min(1024)) as i32)
                .unwrap_or(1)
        }
    }

    fn self_pid(&self) -> pid_t {
        unsafe { zte_sys::libc_ffi::getpid() }
    }

    fn set_affinity(&self, tid: pid_t, mask: &cpu_set_t) -> Result<(), i32> {
        #[cfg(target_os = "linux")]
        {
            let rc = unsafe {
                zte_sys::libc_ffi::sched_setaffinity(
                    tid,
                    std::mem::size_of::<cpu_set_t>(),
                    mask as *const cpu_set_t,
                )
            };
            if rc != 0 {
                Err(io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(zte_sys::libc_ffi::EIO))
            } else {
                Ok(())
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (tid, mask);
            Ok(())
        }
    }

    fn set_priority(&self, tid: pid_t, nice: i32) -> Result<(), i32> {
        let rc = unsafe {
            zte_sys::libc_ffi::setpriority(PRIO_PROCESS, tid as zte_sys::libc_ffi::uid_t, nice)
        };
        if rc != 0 {
            Err(io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(zte_sys::libc_ffi::EIO))
        } else {
            Ok(())
        }
    }
}

fn apply_tid(
    cfg: &CpupinCfg,
    ncpu: i32,
    pid: pid_t,
    tid: pid_t,
    matched_name: &str,
    ops: &dyn ProcessControl,
    stdout: &mut dyn Write,
) -> bool {
    if cfg.dry_run {
        if cfg.cpu_all {
            let _ = write!(stdout, "match pid={pid} tid={tid} name={matched_name} cpu=all");
        } else {
            let _ = write!(
                stdout,
                "match pid={pid} tid={tid} name={matched_name} cpu={}",
                cfg.target_cpu
            );
        }
        if cfg.set_nice {
            let _ = write!(stdout, " nice={}", cfg.nice_val);
        }
        let _ = writeln!(stdout);
        return true;
    }

    let cpu_setsize = (std::mem::size_of::<cpu_set_t>() * 8) as i32;
    let max_cpu = ncpu.min(cpu_setsize);
    let mut mask = cpu_set_t::zero();
    if cfg.cpu_all {
        for c in 0..max_cpu {
            mask.set(c as usize);
        }
    } else {
        if cfg.target_cpu < 0 || cfg.target_cpu >= max_cpu {
            return false;
        }
        mask.set(cfg.target_cpu as usize);
    }

    if let Err(err) = ops.set_affinity(tid, &mask) {
        if err == ESRCH {
            return false;
        }
    }

    if cfg.set_nice {
        if let Err(err) = ops.set_priority(tid, cfg.nice_val) {
            if err == ESRCH {
                return false;
            }
        }
    }

    true
}

fn pin_process_threads(
    cfg: &CpupinCfg,
    ncpu: i32,
    proc_root: &Path,
    pid_str: &str,
    pid: pid_t,
    matched_name: &str,
    ops: &dyn ProcessControl,
    stdout: &mut dyn Write,
) -> u32 {
    let task_dir = proc_root.join(pid_str).join("task");
    let entries = match fs::read_dir(&task_dir) {
        Ok(rd) => rd,
        Err(_) => {
            return u32::from(apply_tid(cfg, ncpu, pid, pid, matched_name, ops, stdout));
        }
    };

    let mut pinned = 0u32;
    for entry in entries.flatten() {
        let name_os = entry.file_name();
        let Some(name) = name_os.to_str() else {
            continue;
        };
        if !is_numeric_name(name) {
            continue;
        }
        let Some(tid_i) = parse_strict_int(name, 1, i32::MAX as i64) else {
            continue;
        };
        if apply_tid(cfg, ncpu, pid, tid_i, matched_name, ops, stdout) {
            pinned += 1;
        }
    }
    pinned
}

/// Core testable `cpupin` runner.
pub fn run_cpupin(
    args: &[String],
    ops: &dyn ProcessControl,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    let cfg = match parse_args(args, stderr) {
        ParseOutcome::Help => return 0,
        ParseOutcome::Error(rc) => return rc,
        ParseOutcome::Run(cfg) => cfg,
    };

    let ncpu = ops.num_cpus_online();

    if !cfg.dry_run && !cfg.custom_proc {
        if ncpu < 2 {
            return 0;
        }
        if !cfg.cpu_all && cfg.target_cpu >= ncpu {
            return 0;
        }
    }

    let proc_root = Path::new(&cfg.proc_root);
    let entries = match fs::read_dir(proc_root) {
        Ok(rd) => rd,
        Err(e) => {
            let msg = e
                .raw_os_error()
                .map(errno_msg)
                .unwrap_or_else(|| e.to_string());
            let _ = writeln!(stderr, "cpupin: cannot open {}: {msg}", cfg.proc_root);
            return 1;
        }
    };

    let self_pid = ops.self_pid();
    let mut matched_procs = 0u32;
    let mut pinned_tids = 0u32;

    for entry in entries.flatten() {
        let name_os = entry.file_name();
        let Some(pid_str) = name_os.to_str() else {
            continue;
        };
        if !is_numeric_name(pid_str) {
            continue;
        }
        let Some(pid_i) = parse_strict_int(pid_str, 1, i32::MAX as i64) else {
            continue;
        };
        if !cfg.custom_proc && pid_i == self_pid {
            continue;
        }

        if cfg.kthread_only && !is_proc_kthread(proc_root, pid_str) {
            continue;
        }

        let matched = if let Some(comm) = read_proc_comm(proc_root, pid_str) {
            if name_in_list(&cfg, &comm) {
                Some(comm)
            } else if !cfg.kthread_only {
                read_proc_argv0_base(proc_root, pid_str).filter(|a| name_in_list(&cfg, a))
            } else {
                None
            }
        } else if !cfg.kthread_only {
            read_proc_argv0_base(proc_root, pid_str).filter(|a| name_in_list(&cfg, a))
        } else {
            None
        };

        let Some(matched_name) = matched else {
            continue;
        };

        matched_procs += 1;
        pinned_tids += pin_process_threads(
            &cfg,
            ncpu,
            proc_root,
            pid_str,
            pid_i,
            &matched_name,
            ops,
            stdout,
        );
    }

    if cfg.verbose {
        let _ = write!(
            stdout,
            "cpupin: procs={matched_procs} tids={pinned_tids} cpu="
        );
        if cfg.cpu_all {
            let _ = write!(stdout, "all");
        } else {
            let _ = write!(stdout, "{}", cfg.target_cpu);
        }
        if cfg.set_nice {
            let _ = write!(stdout, " nice={}", cfg.nice_val);
        }
        let _ = writeln!(stdout);
    }

    0
}

/// Public applet entrypoint (`args[0]` = applet name, `args[1..]` = CLI options).
pub fn main_cpupin(args: &[String]) -> i32 {
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let ops = LinuxProcessControl;
    run_cpupin(args, &ops, &mut stdout, &mut stderr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "zte-npu-ctl-cpupin-{tag}-{}-{id}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn mk_proc(proc_root: &Path, pid: i32, comm: &str, cmdline: &[u8], tids: &[i32]) {
        let pdir = proc_root.join(pid.to_string());
        fs::create_dir_all(pdir.join("task")).unwrap();
        fs::write(pdir.join("comm"), format!("{comm}\n")).unwrap();
        fs::write(pdir.join("cmdline"), cmdline).unwrap();
        for tid in tids {
            fs::create_dir_all(pdir.join("task").join(tid.to_string())).unwrap();
        }
    }

    fn svec(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[derive(Default)]
    struct MockOps {
        ncpu: i32,
        self_pid: pid_t,
        affinity_calls: RefCell<Vec<(pid_t, cpu_set_t)>>,
        priority_calls: RefCell<Vec<(pid_t, i32)>>,
        esrch_tids: Vec<pid_t>,
    }

    impl ProcessControl for MockOps {
        fn num_cpus_online(&self) -> i32 {
            self.ncpu
        }
        fn self_pid(&self) -> pid_t {
            self.self_pid
        }
        fn set_affinity(&self, tid: pid_t, mask: &cpu_set_t) -> Result<(), i32> {
            if self.esrch_tids.contains(&tid) {
                return Err(ESRCH);
            }
            self.affinity_calls.borrow_mut().push((tid, *mask));
            Ok(())
        }
        fn set_priority(&self, tid: pid_t, nice: i32) -> Result<(), i32> {
            if self.esrch_tids.contains(&tid) {
                return Err(ESRCH);
            }
            self.priority_calls.borrow_mut().push((tid, nice));
            Ok(())
        }
    }

    #[test]
    fn test_lowlat_bundle_exact_proc_matching() {
        let tmp = TempDir::new("lowlat");
        let proc = tmp.path();
        mk_proc(proc, 101, "uhttpd", b"/usr/sbin/uhttpd\0-f\0", &[101]);
        mk_proc(
            proc,
            201,
            "odhcpd",
            b"/usr/sbin/odhcpd\0",
            &[201, 202, 203, 204],
        );
        // Linux truncates /proc/<pid>/comm to 15 chars ("sqm-npu-autorat")
        mk_proc(
            proc,
            301,
            "sqm-npu-autorat",
            b"/usr/sbin/sqm-npu-autorate\0--daemon\0",
            &[301, 302],
        );
        mk_proc(proc, 401, "zte-pond", b"/usr/sbin/zte-pond\0", &[401, 402]);
        mk_proc(proc, 501, "hostapd", b"/usr/sbin/hostapd\0-s\0", &[501]);
        mk_proc(proc, 601, "ksoftirqd/1", b"", &[601]);

        let ops = MockOps {
            ncpu: 2,
            self_pid: 9999,
            ..Default::default()
        };

        // 1) Match by full cmdline argv[0] basename ("sqm-npu-autorate") + comm
        let mut out = Vec::new();
        let mut err = Vec::new();
        let rc = run_cpupin(
            &svec(&[
                "cpupin",
                "--proc-root",
                proc.to_str().unwrap(),
                "--cpu",
                "0",
                "--nice",
                "5",
                "--comm",
                "uhttpd,odhcpd,sqm-npu-autorate,zte-pond",
                "--dry-run",
                "--verbose",
            ]),
            &ops,
            &mut out,
            &mut err,
        );
        assert_eq!(rc, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let stdout_s = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = stdout_s.lines().collect();
        let matches: Vec<&str> = lines
            .iter()
            .copied()
            .filter(|ln| ln.starts_with("match "))
            .collect();
        assert_eq!(matches.len(), 9, "got matches: {matches:?}");
        assert!(matches.contains(&"match pid=101 tid=101 name=uhttpd cpu=0 nice=5"));
        for tid in [201, 202, 203, 204] {
            let expected = format!("match pid=201 tid={tid} name=odhcpd cpu=0 nice=5");
            assert!(matches.contains(&expected.as_str()));
        }
        for tid in [301, 302] {
            let expected = format!("match pid=301 tid={tid} name=sqm-npu-autorate cpu=0 nice=5");
            assert!(matches.contains(&expected.as_str()));
        }
        for tid in [401, 402] {
            let expected = format!("match pid=401 tid={tid} name=zte-pond cpu=0 nice=5");
            assert!(matches.contains(&expected.as_str()));
        }
        assert!(!matches
            .iter()
            .any(|m| m.contains("hostapd") || m.contains("ksoftirqd")));
        assert_eq!(lines.last().copied(), Some("cpupin: procs=4 tids=9 cpu=0 nice=5"));

        // 2) Restore mode: --cpu all --nice 0 matching truncated comm
        let mut out = Vec::new();
        let mut err = Vec::new();
        let rc = run_cpupin(
            &svec(&[
                "cpupin",
                "--proc-root",
                proc.to_str().unwrap(),
                "--cpu",
                "all",
                "--nice",
                "0",
                "--comm",
                "sqm-npu-autorat",
                "--dry-run",
                "--verbose",
            ]),
            &ops,
            &mut out,
            &mut err,
        );
        assert_eq!(rc, 0);
        let stdout_s = String::from_utf8(out).unwrap();
        assert!(stdout_s.contains("match pid=301 tid=301 name=sqm-npu-autorat cpu=all nice=0"));
        assert!(stdout_s.contains("match pid=301 tid=302 name=sqm-npu-autorat cpu=all nice=0"));
        assert!(stdout_s.contains("cpupin: procs=1 tids=2 cpu=all nice=0"));

        // 3) Argument validation rejects bad inputs cleanly (exact test_lowlat_bundle.py cases)
        for bad_args in [
            &["cpupin", "--cpu", "0"][..],
            &["cpupin", "--comm", "uhttpd", "--cpu", "-1"][..],
            &["cpupin", "--comm", "uhttpd", "--cpu", "abc"][..],
            &["cpupin", "--comm", "uhttpd", "--nice", "20"][..],
            &["cpupin", "--comm", "uhttpd", "--nice", "-21"][..],
            &["cpupin", "--comm", "uhttpd,"][..],
            &["cpupin", "--unknown"][..],
            &["cpupin", "--comm", ",uhttpd"][..],
            &["cpupin", "--comm", "a,,b"][..],
            &["cpupin", "--comm"][..],
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let rc = run_cpupin(&svec(bad_args), &ops, &mut out, &mut err);
            assert_eq!(rc, 2, "expected rc=2 for {bad_args:?}");
        }
    }

    #[test]
    fn test_real_pinning_affinity_nice_esrch_and_fallback() {
        let tmp = TempDir::new("apply");
        let proc = tmp.path();
        mk_proc(proc, 10, "dnsmasq", b"/usr/sbin/dnsmasq\0", &[10, 11, 12]);
        // Process without task/ subdir falls back to pinning pid itself
        let p20 = proc.join("20");
        fs::create_dir_all(&p20).unwrap();
        fs::write(p20.join("comm"), "rpcd\n").unwrap();

        let ops = MockOps {
            ncpu: 2,
            self_pid: 999,
            esrch_tids: vec![11],
            ..Default::default()
        };

        let mut out = Vec::new();
        let mut err = Vec::new();
        let rc = run_cpupin(
            &svec(&[
                "cpupin",
                "--proc-root",
                proc.to_str().unwrap(),
                "--cpu",
                "0",
                "--nice",
                "5",
                "--comm",
                "dnsmasq",
                "--comm",
                "rpcd",
                "--verbose",
            ]),
            &ops,
            &mut out,
            &mut err,
        );
        assert_eq!(rc, 0);
        let stdout_s = String::from_utf8(out).unwrap();
        assert_eq!(stdout_s, "cpupin: procs=2 tids=3 cpu=0 nice=5\n");

        let aff = ops.affinity_calls.borrow();
        assert_eq!(aff.len(), 3);
        for (tid, mask) in aff.iter() {
            assert!([10, 12, 20].contains(tid));
            assert!(mask.is_set(0));
            assert!(!mask.is_set(1));
        }

        let prio = ops.priority_calls.borrow();
        assert_eq!(prio.len(), 3);
        for (_, nv) in prio.iter() {
            assert_eq!(*nv, 5);
        }

        // Now test --cpu all mask sets CPU0 and CPU1
        let ops_all = MockOps {
            ncpu: 2,
            self_pid: 999,
            ..Default::default()
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let rc = run_cpupin(
            &svec(&[
                "cpupin",
                "--proc-root",
                proc.to_str().unwrap(),
                "--cpu",
                "all",
                "--comm",
                "rpcd",
            ]),
            &ops_all,
            &mut out,
            &mut err,
        );
        assert_eq!(rc, 0);
        let aff = ops_all.affinity_calls.borrow();
        assert_eq!(aff.len(), 1);
        assert!(aff[0].1.is_set(0));
        assert!(aff[0].1.is_set(1));
        assert!(!aff[0].1.is_set(2));
        assert!(ops_all.priority_calls.borrow().is_empty());
    }

    #[test]
    fn test_help_and_missing_proc_root() {
        let ops = MockOps {
            ncpu: 2,
            self_pid: 1,
            ..Default::default()
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_cpupin(&svec(&["cpupin", "--help"]), &ops, &mut out, &mut err),
            0
        );
        assert!(out.is_empty());
        assert!(String::from_utf8(err).unwrap().contains("Usage: zte-core cpupin"));

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_cpupin(
                &svec(&[
                    "cpupin",
                    "--proc-root",
                    "/nonexistent-zte-proc-root-xyz",
                    "--comm",
                    "uhttpd",
                ]),
                &ops,
                &mut out,
                &mut err,
            ),
            1
        );
        assert!(String::from_utf8(err).unwrap().contains("cannot open"));
    }

    #[test]
    fn test_single_cpu_early_exit_without_custom_proc() {
        let ops = MockOps {
            ncpu: 1,
            self_pid: 1,
            ..Default::default()
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let rc = run_cpupin(&svec(&["cpupin", "--comm", "uhttpd"]), &ops, &mut out, &mut err);
        assert_eq!(rc, 0);
        assert!(ops.affinity_calls.borrow().is_empty());
    }

    #[test]
    fn test_comm_list_bounds_and_target_cpu_out_of_range() {
        let mut cfg = CpupinCfg::default();
        assert!(add_comm_list(&mut cfg, &"a".repeat(63)));
        assert!(!add_comm_list(&mut cfg, &"b".repeat(64)));

        let mut cfg2 = CpupinCfg::default();
        let sixty_four: Vec<String> = (0..64).map(|i| format!("p{i}")).collect();
        assert!(add_comm_list(&mut cfg2, &sixty_four.join(",")));
        assert!(!add_comm_list(&mut cfg2, "overflow"));
        assert_eq!(parse_cpu_online_list("0-1\n"), Some(2));
        assert_eq!(parse_cpu_online_list("0-3\n"), Some(4));
        assert_eq!(parse_cpu_online_list("0,2-3\n"), Some(3));
        assert_eq!(parse_cpu_online_list("0\n"), Some(1));
        assert_eq!(parse_cpu_online_list(""), None);

        // target_cpu >= ncpu without custom_proc exits 0 without pinning
        let ops = MockOps {
            ncpu: 2,
            self_pid: 1,
            ..Default::default()
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run_cpupin(
                &svec(&["cpupin", "--comm", "uhttpd", "--cpu", "2"]),
                &ops,
                &mut out,
                &mut err
            ),
            0
        );
        assert!(ops.affinity_calls.borrow().is_empty());
    }

    #[test]
    fn test_prefix_wildcard_and_kthread_only_mt76_tx() {
        let tmp = TempDir::new("mt76tx");
        let proc = tmp.path();
        mk_proc(proc, 412, "mt76-tx phy0", b"", &[412]);
        mk_proc(proc, 413, "mt76-tx phy1", b"", &[413]);
        mk_proc(proc, 500, "mt76-tx-user", b"/usr/bin/mt76-tx-user\0", &[500]);
        mk_proc(proc, 600, "ksoftirqd/1", b"", &[600]);

        let ops = MockOps {
            ncpu: 2,
            self_pid: 9999,
            ..Default::default()
        };

        // Prefix match + --kthread-only pins only mt76-tx kernel threads to CPU1 without touching nice
        let mut out = Vec::new();
        let mut err = Vec::new();
        let rc = run_cpupin(
            &svec(&[
                "cpupin",
                "--proc-root",
                proc.to_str().unwrap(),
                "--cpu",
                "1",
                "--kthread-only",
                "--comm",
                "mt76-tx*",
                "--verbose",
            ]),
            &ops,
            &mut out,
            &mut err,
        );
        assert_eq!(rc, 0, "stderr: {}", String::from_utf8_lossy(&err));
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "cpupin: procs=2 tids=2 cpu=1\n"
        );
        let aff = ops.affinity_calls.borrow();
        assert_eq!(aff.len(), 2);
        let mut tids: Vec<pid_t> = aff.iter().map(|(tid, _)| *tid).collect();
        tids.sort_unstable();
        assert_eq!(tids, vec![412, 413]);
        for (_, mask) in aff.iter() {
            assert!(!mask.is_set(0));
            assert!(mask.is_set(1));
        }
        assert!(ops.priority_calls.borrow().is_empty());

        // Reject bare or mid-string wildcards cleanly
        for bad in [
            &["cpupin", "--comm", "*"][..],
            &["cpupin", "--comm", "mt76*tx"][..],
            &["cpupin", "--comm", "mt76-tx**"][..],
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            assert_eq!(run_cpupin(&svec(bad), &ops, &mut out, &mut err), 2);
        }
    }
}
