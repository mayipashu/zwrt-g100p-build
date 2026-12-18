// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust PID 1 process supervisor:
//! - Deterministic service dependency ordering & cycle validation
//! - Emergency services (`dropbear` SSH + serial console) launched BEFORE user daemons
//! - `SIGCHLD` zombie reaping (`waitpid(-1, WNOHANG)`) for both managed and orphan PIDs
//! - Exponential backoff restart policy with healthy-uptime reset
//! - Clean `SIGTERM`/`SIGINT`/`SIGUSR1`/`SIGUSR2` graceful shutdown / reboot / poweroff.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};

use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{monotonic_ms, pid_t, SIGTERM};

use crate::phases::{has_miniolt_hardware, has_pon_hardware, OverlayMode};
use crate::syscall::{
    boot_child_path, sys_kill, sys_setsid, sys_waitpid, wexitstatus, wifexited, wifsignaled,
    wtermsig, ShutdownAction, SignalBus, SysOps, LINUX_REBOOT_CMD_POWER_OFF,
    LINUX_REBOOT_CMD_RESTART, MNT_DETACH, SIGKILL, WNOHANG,
};
use crate::timing::{BootTimeline, StepStatus};
use crate::watchdog::WatchdogController;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceTier {
    /// Emergency access services started immediately after br-lan is up.
    Emergency,
    /// Core ZWRT-OS 2.0 userland daemons.
    CoreDaemon,
}

/// Hardware presence condition gating runtime launch of optional board-specific daemons.
/// Every service remains in `default_service_specs()` so `--check-plan` always validates the full DAG.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceCondition {
    /// Always launch on every board.
    Always,
    /// Launch only when upstream PON hardware (`/dev/zte-pon` or `/sys/class/net/pon`) exists.
    PonHardware,
    /// Launch only when ZX279201 FTTR Mini-OLT SPI companion driver (`/sys/bus/spi/drivers/zx279201`) exists.
    MiniOltHardware,
}

impl ServiceCondition {
    pub fn is_met(self, ops: &dyn SysOps) -> bool {
        match self {
            Self::Always => true,
            Self::PonHardware => has_pon_hardware(ops),
            Self::MiniOltHardware => has_miniolt_hardware(ops),
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            Self::Always => "always",
            Self::PonHardware => "/dev/zte-pon or /sys/class/net/pon",
            Self::MiniOltHardware => "/sys/bus/spi/drivers/zx279201",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ServiceSpec {
    pub name: String,
    pub tier: ServiceTier,
    pub binary: String,
    pub args: Vec<String>,
    pub deps: Vec<String>,
    pub condition: ServiceCondition,
    pub respawn: bool,
    pub base_backoff_ms: u64,
    pub max_backoff_ms: u64,
    pub healthy_uptime_ms: u64,
    pub new_session: bool,
}

impl ServiceSpec {
    pub fn new(name: &str, tier: ServiceTier, binary: &str, args: &[&str], deps: &[&str]) -> Self {
        Self {
            name: name.to_string(),
            tier,
            binary: binary.to_string(),
            args: args.iter().map(|s| (*s).to_string()).collect(),
            deps: deps.iter().map(|s| (*s).to_string()).collect(),
            condition: ServiceCondition::Always,
            respawn: true,
            base_backoff_ms: 500,
            max_backoff_ms: 30_000,
            healthy_uptime_ms: 30_000,
            new_session: false,
        }
    }
}

/// Detect whether the `root` account has an empty password hash in `/etc/shadow` (or `/etc/passwd`).
/// Dropbear v2025.89 refuses blank-password logins unless `-B` is explicitly passed.
pub fn root_has_empty_password(ops: &dyn SysOps) -> bool {
    if let Ok(shadow) = ops.read_file("/etc/shadow") {
        for line in shadow.lines() {
            if let Some(rest) = line.strip_prefix("root:") {
                let hash = rest.split(':').next().unwrap_or("");
                return hash.is_empty();
            }
        }
    }
    if let Ok(passwd) = ops.read_file("/etc/passwd") {
        for line in passwd.lines() {
            if let Some(rest) = line.strip_prefix("root:") {
                let hash = rest.split(':').next().unwrap_or("");
                return hash.is_empty();
            }
        }
    }
    false
}

/// Build safe Dropbear arguments for fresh-flash / rescue boot:
/// - Passes `-B` when root has a blank password or the router booted in tmpfs rescue mode.
/// - Ensures `/etc/dropbear` is writable; if RO, falls back to `/tmp/dropbear` host key path.
pub fn build_dropbear_args(ops: &dyn SysOps, overlay_mode: &OverlayMode) -> Vec<String> {
    let mut args = vec![
        "-F".to_string(),
        "-R".to_string(),
        "-p".to_string(),
        "22".to_string(),
    ];
    if root_has_empty_password(ops) || *overlay_mode == OverlayMode::TmpfsRescue {
        args.push("-B".to_string());
    }
    if !ops.is_dir_writable("/etc/dropbear") {
        let _ = ops.ensure_dir("/tmp/dropbear");
        args.push("-r".to_string());
        args.push("/tmp/dropbear/dropbear_ed25519_host_key".to_string());
    }
    args
}

/// Default ZWRT-OS 2.0 service graph (Emergency LAN/SSH + Serial Console first,
/// followed by `zte-agentd`, `zwrt-netd`, `zte-pond` [unified PON+OMCI+EPON-OAM+SHM],
/// `zwrt-dnsdhcp`, `zwrt-wifid`, and conditional `zte-miniolt`).
pub fn default_service_specs() -> Vec<ServiceSpec> {
    default_service_specs_with_dropbear_args(&["-F", "-R", "-p", "22"])
}

/// Service graph with runtime-configured Dropbear arguments (blank-password `-B` & key fallback).
pub fn default_service_specs_with_dropbear_args(dropbear_args: &[&str]) -> Vec<ServiceSpec> {
    let mut console = ServiceSpec::new(
        "serial-console",
        ServiceTier::Emergency,
        "/bin/sh",
        &["-l"],
        &[],
    );
    console.new_session = true;
    console.base_backoff_ms = 1_000;

    // Single unified PON + OMCI + EPON-OAM + SeqLock-SHM daemon (`zte-pon-omci` is an alias
    // to `zte-pond` in `zte-core-bin`, so ONLY one instance must be supervised!).
    let mut pond = ServiceSpec::new(
        "zte-pond",
        ServiceTier::CoreDaemon,
        "/sbin/zwrt-core",
        &["zte-pond"],
        &["dropbear"],
    );
    pond.condition = ServiceCondition::PonHardware;

    // FTTR Mini-OLT supervisor (launched only when ZX279201 SPI driver is present).
    let mut miniolt = ServiceSpec::new(
        "zte-miniolt",
        ServiceTier::CoreDaemon,
        "/sbin/zwrt-core",
        &["zte-miniolt", "daemon"],
        &["zte-pond"],
    );
    miniolt.condition = ServiceCondition::MiniOltHardware;

    vec![
        ServiceSpec::new(
            "dropbear",
            ServiceTier::Emergency,
            "/usr/sbin/dropbear",
            dropbear_args,
            &[],
        ),
        console,
        ServiceSpec::new(
            "zte-agentd",
            ServiceTier::CoreDaemon,
            "/sbin/zwrt-core",
            &["zte-agentd"],
            &["dropbear"],
        ),
        ServiceSpec::new(
            "zwrt-netd",
            ServiceTier::CoreDaemon,
            "/sbin/zwrt-core",
            &["zwrt-netd", "daemon"],
            &["dropbear"],
        ),
        pond,
        ServiceSpec::new(
            "zwrt-dnsdhcp",
            ServiceTier::CoreDaemon,
            "/sbin/zwrt-core",
            &["zwrt-dnsdhcp", "daemon"],
            &["zwrt-netd"],
        ),
        ServiceSpec::new(
            "zwrt-wifid",
            ServiceTier::CoreDaemon,
            "/sbin/zwrt-core",
            &["zwrt-wifid", "daemon"],
            &["zwrt-netd"],
        ),
        miniolt,
    ]
}

/// Topologically sort services so Emergency services always precede CoreDaemon services
/// and every dependency starts before its dependents.
pub fn resolve_service_order(specs: &[ServiceSpec]) -> Result<Vec<usize>, String> {
    let mut index: HashMap<&str, usize> = HashMap::new();
    for (i, s) in specs.iter().enumerate() {
        if index.insert(s.name.as_str(), i).is_some() {
            return Err(format!("duplicate service: {}", s.name));
        }
    }

    let n = specs.len();
    let mut indeg = vec![0usize; n];
    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];

    for (i, s) in specs.iter().enumerate() {
        for dep in &s.deps {
            let Some(&dep_i) = index.get(dep.as_str()) else {
                return Err(format!("service {} depends on unknown service {}", s.name, dep));
            };
            adj[dep_i].push(i);
            indeg[i] += 1;
        }
    }

    // Priority queue emulation: always drain Emergency tier before CoreDaemon tier
    let mut ready_emerg: VecDeque<usize> = VecDeque::new();
    let mut ready_core: VecDeque<usize> = VecDeque::new();
    for (i, s) in specs.iter().enumerate() {
        if indeg[i] == 0 {
            match s.tier {
                ServiceTier::Emergency => ready_emerg.push_back(i),
                ServiceTier::CoreDaemon => ready_core.push_back(i),
            }
        }
    }

    let mut order = Vec::with_capacity(n);
    while let Some(u) = ready_emerg.pop_front().or_else(|| ready_core.pop_front()) {
        order.push(u);
        for &v in &adj[u] {
            indeg[v] -= 1;
            if indeg[v] == 0 {
                match specs[v].tier {
                    ServiceTier::Emergency => ready_emerg.push_back(v),
                    ServiceTier::CoreDaemon => ready_core.push_back(v),
                }
            }
        }
    }

    if order.len() != n {
        return Err("cycle detected in service dependency graph".to_string());
    }
    Ok(order)
}

/// Compute exponential backoff delay in milliseconds: `min(base * 2^(failures - 1), max)`.
pub fn compute_backoff_ms(base_ms: u64, max_ms: u64, consecutive_failures: u32) -> u64 {
    if consecutive_failures == 0 {
        return 0;
    }
    let shift = consecutive_failures.saturating_sub(1).min(20);
    let factor = 1u64 << shift;
    base_ms.saturating_mul(factor).min(max_ms.max(base_ms))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceState {
    Pending,
    Running,
    Backoff,
    Stopped,
    Unavailable,
}

impl ServiceState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Running => "running",
            Self::Backoff => "backoff",
            Self::Stopped => "stopped",
            Self::Unavailable => "unavailable",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ManagedService {
    pub spec: ServiceSpec,
    pub state: ServiceState,
    pub pid: Option<pid_t>,
    pub started_at_ms: u64,
    pub next_restart_ms: u64,
    pub restarts: u64,
    pub consecutive_failures: u32,
    pub last_exit_code: Option<i32>,
    pub last_signal: Option<i32>,
}

impl ManagedService {
    pub fn new(spec: ServiceSpec) -> Self {
        Self {
            spec,
            state: ServiceState::Pending,
            pid: None,
            started_at_ms: 0,
            next_restart_ms: 0,
            restarts: 0,
            consecutive_failures: 0,
            last_exit_code: None,
            last_signal: None,
        }
    }
}

/// Process supervisor with `SIGCHLD` reaping and exponential backoff restarts.
pub struct Supervisor {
    pub services: Vec<ManagedService>,
    pub orphans_reaped: u64,
    pub dry_run: bool,
}

impl Supervisor {
    pub fn from_specs(specs: Vec<ServiceSpec>, dry_run: bool) -> Result<Self, String> {
        let order = resolve_service_order(&specs)?;
        let services = order
            .into_iter()
            .map(|i| ManagedService::new(specs[i].clone()))
            .collect();
        Ok(Self {
            services,
            orphans_reaped: 0,
            dry_run,
        })
    }

    /// Update Dropbear's runtime arguments before starting Emergency services.
    pub fn set_service_args(&mut self, name: &str, args: Vec<String>) {
        if let Some(svc) = self.services.iter_mut().find(|s| s.spec.name == name) {
            svc.spec.args = args;
        }
    }

    /// Launch services belonging to a specific tier in topological order, checking each
    /// service's hardware-presence condition against `ops`.
    pub fn start_tier(
        &mut self,
        ops: &dyn SysOps,
        target_tier: ServiceTier,
        timeline: &BootTimeline,
    ) {
        let now = monotonic_ms();
        for idx in 0..self.services.len() {
            if self.services[idx].spec.tier != target_tier {
                continue;
            }
            let name = self.services[idx].spec.name.clone();
            let binary = self.services[idx].spec.binary.clone();
            let args_preview = self.services[idx].spec.args.join(" ");
            let condition = self.services[idx].spec.condition;
            let step_label = match target_tier {
                ServiceTier::Emergency => format!("svc:emergency:{name}"),
                ServiceTier::CoreDaemon => format!("svc:daemon:{name}"),
            };
            timeline.record_step(3, &step_label, || {
                if !condition.is_met(ops) {
                    self.services[idx].state = ServiceState::Unavailable;
                    return (
                        StepStatus::Skipped,
                        format!(
                            "hardware condition unmet ({}) for {name}",
                            condition.description()
                        ),
                        (),
                    );
                }
                if self.dry_run {
                    self.services[idx].state = ServiceState::Running;
                    self.services[idx].started_at_ms = now;
                    return (
                        StepStatus::Ok,
                        format!("planned launch {binary} {args_preview} (dry-run)"),
                        (),
                    );
                }
                match self.spawn_index(idx, now) {
                    Ok(pid) => (
                        StepStatus::Ok,
                        format!("started {name} pid={pid}"),
                        (),
                    ),
                    Err(e) => {
                        self.services[idx].state = ServiceState::Unavailable;
                        (
                            StepStatus::Skipped,
                            format!("binary {binary} unavailable: {e}"),
                            (),
                        )
                    }
                }
            });
        }
    }

    /// Launch all services in topological order (Emergency tier first, then CoreDaemon tier).
    pub fn start_all(&mut self, ops: &dyn SysOps, timeline: &BootTimeline) {
        self.start_tier(ops, ServiceTier::Emergency, timeline);
        self.start_tier(ops, ServiceTier::CoreDaemon, timeline);
    }

    pub fn spawn_index(&mut self, idx: usize, now_ms: u64) -> io::Result<pid_t> {
        let spec = &self.services[idx].spec;
        if !Path::new(&spec.binary).exists() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{} not found", spec.binary),
            ));
        }

        let mut cmd = Command::new(&spec.binary);
        cmd.args(&spec.args).env("PATH", boot_child_path());
        if spec.new_session {
            // Attach to serial console if available, else /dev/null
            cmd.stdin(Stdio::inherit())
                .stdout(Stdio::inherit())
                .stderr(Stdio::inherit());
            unsafe {
                cmd.pre_exec(|| {
                    let _ = sys_setsid();
                    Ok(())
                });
            }
        } else {
            cmd.stdin(Stdio::null());
        }

        let child = cmd.spawn()?;
        let pid = child.id() as pid_t;
        // Release Child handle without closing anything; supervisor reaps via waitpid(-1)
        std::mem::forget(child);

        let svc = &mut self.services[idx];
        svc.pid = Some(pid);
        svc.state = ServiceState::Running;
        svc.started_at_ms = now_ms;
        svc.next_restart_ms = 0;
        Ok(pid)
    }

    /// Reap ALL exited children via non-blocking `waitpid(-1, WNOHANG)` and schedule
    /// exponential backoff restarts for managed services. Returns number of reaped PIDs.
    pub fn reap_once(&mut self, now_ms: u64) -> usize {
        let mut count = 0usize;
        loop {
            match sys_waitpid(-1, WNOHANG) {
                Ok(Some((pid, status))) => {
                    count += 1;
                    self.handle_reaped_pid(pid, status, now_ms);
                }
                Ok(None) | Err(_) => break,
            }
        }
        count
    }

    /// Record a reaped child exit status and compute exponential backoff if respawn enabled.
    pub fn handle_reaped_pid(&mut self, pid: pid_t, status: i32, now_ms: u64) {
        let Some(svc) = self.services.iter_mut().find(|s| s.pid == Some(pid)) else {
            self.orphans_reaped += 1;
            return;
        };

        svc.pid = None;
        if wifexited(status) {
            svc.last_exit_code = Some(wexitstatus(status));
            svc.last_signal = None;
        } else if wifsignaled(status) {
            svc.last_exit_code = None;
            svc.last_signal = Some(wtermsig(status));
        }

        if !svc.spec.respawn {
            svc.state = ServiceState::Stopped;
            return;
        }

        let lived_ms = now_ms.saturating_sub(svc.started_at_ms);
        if lived_ms >= svc.spec.healthy_uptime_ms {
            svc.consecutive_failures = 1;
        } else {
            svc.consecutive_failures = svc.consecutive_failures.saturating_add(1);
        }

        let delay = compute_backoff_ms(
            svc.spec.base_backoff_ms,
            svc.spec.max_backoff_ms,
            svc.consecutive_failures,
        );
        svc.next_restart_ms = now_ms.saturating_add(delay);
        svc.state = ServiceState::Backoff;
    }

    /// Restart any service whose backoff deadline has elapsed. Returns restart count.
    pub fn tick_restarts(&mut self, now_ms: u64) -> usize {
        let mut restarted = 0usize;
        for idx in 0..self.services.len() {
            if self.services[idx].state == ServiceState::Backoff
                && now_ms >= self.services[idx].next_restart_ms
            {
                if self.spawn_index(idx, now_ms).is_ok() {
                    self.services[idx].restarts += 1;
                    restarted += 1;
                } else {
                    self.services[idx].consecutive_failures =
                        self.services[idx].consecutive_failures.saturating_add(1);
                    let delay = compute_backoff_ms(
                        self.services[idx].spec.base_backoff_ms,
                        self.services[idx].spec.max_backoff_ms,
                        self.services[idx].consecutive_failures,
                    );
                    self.services[idx].next_restart_ms = now_ms.saturating_add(delay);
                }
            }
        }
        restarted
    }

    /// Stop all running services gracefully (`SIGTERM`, wait up to `grace_ms`, then `SIGKILL`).
    pub fn stop_all(&mut self, grace_ms: u64) {
        for svc in &mut self.services {
            svc.spec.respawn = false;
            if let Some(pid) = svc.pid {
                let _ = sys_kill(pid, SIGTERM);
            }
        }

        let deadline = monotonic_ms().saturating_add(grace_ms);
        while monotonic_ms() < deadline {
            let now = monotonic_ms();
            self.reap_once(now);
            if self.services.iter().all(|s| s.pid.is_none()) {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }

        for svc in &self.services {
            if let Some(pid) = svc.pid {
                let _ = sys_kill(pid, SIGKILL);
            }
        }
        let now = monotonic_ms();
        self.reap_once(now);
        for svc in &mut self.services {
            svc.pid = None;
            svc.state = ServiceState::Stopped;
        }
    }

    /// Run live PID 1 supervision loop until `SIGTERM`/`SIGINT`/`SIGUSR1`/`SIGUSR2`.
    pub fn run_forever(
        &mut self,
        ops: &dyn SysOps,
        bus: &SignalBus,
        wdt: &mut Option<WatchdogController>,
        state_path: &Path,
    ) -> ShutdownAction {
        let _ = self.write_state_json(state_path);
        loop {
            let action = bus.shutdown_action();
            if action != ShutdownAction::None {
                self.stop_all(3_000);
                let _ = self.write_state_json(state_path);
                let _ = ops.umount("/overlay", MNT_DETACH);
                if let Some(ctrl) = wdt.as_mut() {
                    ctrl.stop();
                }
                let cmd = match action {
                    ShutdownAction::PowerOff => LINUX_REBOOT_CMD_POWER_OFF,
                    ShutdownAction::Reboot | ShutdownAction::None => LINUX_REBOOT_CMD_RESTART,
                };
                let _ = ops.reboot(cmd);
                return action;
            }

            let now = monotonic_ms();
            let reaped = self.reap_once(now);
            let restarted = self.tick_restarts(now);
            if reaped > 0 || restarted > 0 || bus.take_sigchld() {
                let _ = self.write_state_json(state_path);
            }

            // Compute next poll sleep bounded by nearest backoff timer (max 250ms)
            let mut wait_ms = 250i32;
            for svc in &self.services {
                if svc.state == ServiceState::Backoff {
                    let rem = svc.next_restart_ms.saturating_sub(now);
                    wait_ms = wait_ms.min(rem.clamp(10, 250) as i32);
                }
            }
            bus.wait_ms(wait_ms);
        }
    }

    pub fn to_json(&self) -> String {
        let mut jw = JsonWriter::with_capacity(1024);
        jw.begin_obj();
        jw.kv_str("schema", "zwrt-supervisor/v1");
        jw.kv_bool("dry_run", self.dry_run);
        jw.kv_u64("orphans_reaped", self.orphans_reaped);
        jw.key_arr("services");
        for svc in &self.services {
            jw.begin_obj();
            jw.kv_str("name", &svc.spec.name);
            jw.kv_str(
                "tier",
                match svc.spec.tier {
                    ServiceTier::Emergency => "emergency",
                    ServiceTier::CoreDaemon => "core",
                },
            );
            jw.kv_str("state", svc.state.as_str());
            match svc.pid {
                Some(p) => jw.kv_i64("pid", p as i64),
                None => jw.kv_null("pid"),
            }
            jw.kv_u64("restarts", svc.restarts);
            jw.kv_u64("consecutive_failures", svc.consecutive_failures as u64);
            match svc.last_exit_code {
                Some(c) => jw.kv_i64("last_exit_code", c as i64),
                None => jw.kv_null("last_exit_code"),
            }
            match svc.last_signal {
                Some(s) => jw.kv_i64("last_signal", s as i64),
                None => jw.kv_null("last_signal"),
            }
            jw.end_obj();
        }
        jw.end_arr();
        jw.end_obj();
        jw.into_string()
    }

    pub fn write_state_json(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, self.to_json())?;
        std::fs::rename(&tmp, path)
    }
}
