// SPDX-License-Identifier: GPL-2.0-only
//! 统一多制式 OLT 编排引擎（`OltEngine`）与中文状态 JSON / CLI 子命令解析
//!
//! 职责：
//! 1. 持有 `Box<dyn PonMacHal>` + `Box<dyn OmciTransport>` + `OmciMaster` + `MonitoringPolicy`，
//!    按需驱动单/多 PON 口完整生命周期（零默认后台常驻线程）；
//! 2. 完整打通 **GPON / GPON-Sym**、**XG-PON / XGS-PON**、**1G-EPON / 10G-EPON** 三大制式：
//!    发现窗口 -> 无白名单即插即用识别 -> 测距/EqD 或 LLID 分配 -> BWmap/GATE 带宽授权 ->
//!    三表放通 (`bind_alloc` / `bind_gem_ds` / `bind_gem_route`) -> G.988 OMCI 或 EPON CTC OAM
//!    自动透明桥接下发 -> 周期光功率/偏置/温度轮询与告警 -> 断纤/掉电自动清理；
//! 3. 提供干净中文 JSON 状态快照与 `status` / `onus` / `discover` / `mode` / `policy` /
//!    `alarms` / `isolate` CLI 子命令解析执行入口。

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::auth::{AuthMode, AuthPolicy};
use crate::bus::{read_fttr_sysfs_status, LaserSafetyGuard, Zx279201Bus};
use crate::gpon::{
    send_discovery_overhead, GPON_BROADCAST_GEM_ID, GPON_MULTICAST_GEM_ID,
};
use crate::hal::{
    ControlMsg, GemRoute, GrantEntry, OltError, OnuSerial, OnuState, PonFamily, PonMacHal,
    RangingMeta, Result,
};
use crate::omci::{
    AniGOpticalDiag, LoidMe, OmciFormat, OmciMaster, OmciTransport, ProvisionReport, UniKind,
    VlanTagMode,
};
use crate::policy::{
    AlarmRecord, BusinessMode, MonitoringPolicy, OnuResourcePlan, OpticalHealthLevel, PolicyConfig,
};
use crate::regs::{self, gpon as gpon_reg, top, xgpon as xgpon_reg};
use crate::ux3326::{Ux3326DiagSnapshot, Ux3326Transceiver};

/// Live-verified 150 ms fast ranging poll interval while ONUs are in O2-O4 discovery/ranging.
pub const FAST_RANGING_POLL_MS: u64 = 150;
/// Bound retries when an assigned ONU never replies to a ranging grant.
const RANGING_TIMEOUT_SECS: u64 = 10;
/// Steady-state polling interval when ONUs are online or recently active.
pub const STEADY_POLL_MS: u64 = 2_000;
/// Medium idle backoff polling interval when no slave ONU responds.
pub const IDLE_POLL_MED_MS: u64 = 5_000;
/// Slow idle backoff polling interval when idle or laser disabled.
pub const IDLE_POLL_SLOW_MS: u64 = 10_000;

/// Default atomic state snapshot path for on-demand `zwrt-olt serve`.
pub const DEFAULT_SERVE_STATE_FILE: &str = "/var/run/zwrt-olt/state.json";
/// Default system-wide LED mute flag path (`/var/run/zte-leds-muted`).
pub const DEFAULT_LEDS_MUTED_PATH: &str = "/var/run/zte-leds-muted";
/// Default FTTR downlink PON LED brightness sysfs path.
pub const DEFAULT_PON_LED_BRIGHTNESS_PATH: &str = "/sys/class/leds/green:fttr/brightness";

/// Testable PON LED & mute coordination abstraction (`/var/run/zte-leds-muted`).
pub trait PonLedController: Send + Sync {
    /// Returns `true` when global LED mute flag exists; callers must not light or overwrite the LED.
    fn is_muted(&self) -> bool;
    /// Updates the PON LED brightness (`true` = on, `false` = off).
    fn set_brightness(&self, on: bool) -> Result<()>;
}

/// Real Linux PON LED controller coordinating with `/var/run/zte-leds-muted`.
#[derive(Debug, Clone)]
pub struct LinuxPonLedController {
    mute_flag_path: PathBuf,
    led_brightness_path: PathBuf,
}

impl Default for LinuxPonLedController {
    fn default() -> Self {
        Self::new(DEFAULT_LEDS_MUTED_PATH, DEFAULT_PON_LED_BRIGHTNESS_PATH)
    }
}

impl LinuxPonLedController {
    pub fn new(mute_flag_path: impl Into<PathBuf>, led_brightness_path: impl Into<PathBuf>) -> Self {
        Self {
            mute_flag_path: mute_flag_path.into(),
            led_brightness_path: led_brightness_path.into(),
        }
    }
}

impl PonLedController for LinuxPonLedController {
    fn is_muted(&self) -> bool {
        self.mute_flag_path.exists()
    }

    fn set_brightness(&self, on: bool) -> Result<()> {
        if !self.led_brightness_path.exists() {
            return Ok(());
        }
        let val = if on { "1" } else { "0" };
        fs::write(&self.led_brightness_path, val).map_err(|e| {
            OltError::Io(format!(
                "写入 PON LED 亮度节点 {} 失败: {e}",
                self.led_brightness_path.display()
            ))
        })
    }
}

/// In-memory PON LED controller for deterministic mute & link-state unit tests.
pub struct MemoryPonLedController {
    muted: AtomicBool,
    brightness: AtomicBool,
    write_count: AtomicU64,
}

impl Default for MemoryPonLedController {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryPonLedController {
    pub fn new() -> Self {
        Self {
            muted: AtomicBool::new(false),
            brightness: AtomicBool::new(false),
            write_count: AtomicU64::new(0),
        }
    }

    pub fn set_muted(&self, muted: bool) {
        self.muted.store(muted, Ordering::SeqCst);
    }

    pub fn brightness(&self) -> bool {
        self.brightness.load(Ordering::SeqCst)
    }

    pub fn write_count(&self) -> u64 {
        self.write_count.load(Ordering::SeqCst)
    }
}

impl PonLedController for MemoryPonLedController {
    fn is_muted(&self) -> bool {
        self.muted.load(Ordering::SeqCst)
    }

    fn set_brightness(&self, on: bool) -> Result<()> {
        self.brightness.store(on, Ordering::SeqCst);
        self.write_count.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
}

/// GPON / XG-PON PLOAM 消息编号常量。
pub mod ploam {
    pub const GPON_ONU_BROADCAST: u8 = 0xFF;
    pub const XGPON_ONU_BROADCAST: u16 = 0x03FF;

    // Downstream PLOAMd
    pub const DS_UPSTREAM_OVERHEAD: u8 = 0x01;
    pub const DS_BURST_PROFILE: u8 = 0x01;
    pub const DS_ASSIGN_ONU_ID: u8 = 0x03;
    pub const DS_RANGING_TIME: u8 = 0x04;
    pub const DS_DEACTIVATE_ONU_ID: u8 = 0x05;
    pub const DS_ASSIGN_ALLOC_ID: u8 = 0x0A;
    pub const DS_CONFIGURE_PORT_ID: u8 = 0x0E;
    pub const DS_EXTENDED_BURST_LENGTH: u8 = 0x14;

    // Upstream PLOAMu
    pub const US_SERIAL_NUMBER_ONU: u8 = 0x01;
    pub const US_XGPON_REGISTRATION: u8 = 0x02;
    pub const US_DYING_GASP: u8 = crate::gpon::ploamu::DYING_GASP;
    pub const US_NO_MESSAGE: u8 = crate::gpon::ploamu::NO_MESSAGE;
    pub const US_ACK: u8 = 0x09;
    pub const US_XGPON_DYING_GASP: u8 = 0x12;

    // RangingMeta::raw_status 告警状态位约定
    pub const RAW_STATUS_LOS_BIT: u32 = 1 << 31;
    pub const RAW_STATUS_DYING_GASP_BIT: u32 = 1 << 30;
}

/// EPON MPCP / CTC OAM 常量。
pub mod epon_proto {
    pub const MPCP_GATE: u16 = 0x0002;
    pub const MPCP_REPORT: u16 = 0x0003;
    pub const MPCP_REGISTER_REQ: u16 = 0x0004;
    pub const MPCP_REGISTER: u16 = 0x0005;
    pub const MPCP_REGISTER_ACK: u16 = 0x0006;
    pub const LLID_DISCOVERY_BROADCAST: u16 = 0x7FFF;

    // IEEE 802.3ah OAM Flags
    pub const OAM_FLAG_LINK_FAULT: u16 = 0x0001;
    pub const OAM_FLAG_DYING_GASP: u16 = 0x0002;

    // China Telecom CTC Extended OAM Opcodes
    pub const CTC_EXT_GET_REQ: u8 = 0x01;
    pub const CTC_EXT_GET_RESP: u8 = 0x02;
    pub const CTC_EXT_SET_REQ: u8 = 0x03;
    pub const CTC_EXT_SET_RESP: u8 = 0x04;

    // CTC Branch / Leaf
    pub const CTC_BRANCH_STD: u8 = 0x07;
    pub const CTC_BRANCH_EXT: u8 = 0xC7;
    pub const CTC_LEAF_UNI_ADMIN: u16 = 0x0005;
    pub const CTC_LEAF_OPTICAL_DDM: u16 = 0x0005;
    pub const CTC_LEAF_VLAN_MODE: u16 = 0x0042;
    pub const CTC_LEAF_PORT_ISOLATE: u16 = 0x0013;
}

/// BWmap / GATE 授权标志位（与底层 `hal::grant_flags` 位域严格对齐）。
pub mod grant_flags {
    pub const FIRST_OF_BURST: u16 = 1 << 0;
    pub const LAST_OF_BURST: u16 = 1 << 1;
    pub const PLOAM_EN: u16 = 1 << 2;
    pub const FEC: u16 = 1 << 3;
    pub const DBR_EN: u16 = 1 << 4;
    pub const END_OF_FRAME: u16 = 1 << 12;
    pub const END_OF_MAP: u16 = 1 << 13;
}

/// 单台从光猫运行时档案。
#[derive(Debug, Clone)]
pub struct OnuRecord {
    pub onu_id: u16,
    pub serial: OnuSerial,
    pub serial_str: String,
    pub vendor_oui: String,
    pub epon_mac: Option<[u8; 6]>,
    pub state: OnuState,
    pub auth_status: u8,
    pub auth_me: Option<LoidMe>,
    pub loid: String,
    pub plan: OnuResourcePlan,
    pub rtt_bits: u32,
    pub eqd: u32,
    pub ani_g_instance: u16,
    pub tcont_instance: Option<u16>,
    pub bridged_unis: Vec<(UniKind, u16)>,
    pub unlocked_unis: Vec<(UniKind, u16)>,
    pub ctc_vlan_applied: bool,
    pub last_seen_secs: u64,
    pub provision_steps: Vec<String>,
}

impl OnuRecord {
    fn carries_data(&self) -> bool {
        matches!(
            self.state,
            OnuState::Active | OnuState::Authenticated | OnuState::OmciProvisioned
        )
    }

    fn clear_session(&mut self) {
        self.auth_me = None;
        self.auth_status = 0;
        self.loid.clear();
        self.tcont_instance = None;
        self.bridged_unis.clear();
        self.unlocked_unis.clear();
        self.provision_steps.clear();
    }
}

/// 单轮编排周期执行摘要。
#[derive(Debug, Clone, Default)]
pub struct TickSummary {
    pub control_msgs_processed: usize,
    pub newly_discovered: Vec<u16>,
    pub newly_provisioned: Vec<u16>,
    pub optical_polled: Vec<u16>,
    pub offline_cleaned: Vec<u16>,
    pub alarms_raised: Vec<AlarmRecord>,
}

fn merge_tick_summary(dst: &mut TickSummary, src: TickSummary) {
    dst.control_msgs_processed += src.control_msgs_processed;
    dst.newly_discovered.extend(src.newly_discovered);
    dst.newly_provisioned.extend(src.newly_provisioned);
    dst.optical_polled.extend(src.optical_polled);
    dst.offline_cleaned.extend(src.offline_cleaned);
    dst.alarms_raised.extend(src.alarms_raised);
}

/// Options for the explicit on-demand foreground `serve` subcommand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServeOptions {
    pub state_file: PathBuf,
    pub auth_config: Option<PathBuf>,
    pub policy_mode: BusinessMode,
    pub isolate_override: Option<bool>,
    pub enable_laser: bool,
}

impl Default for ServeOptions {
    fn default() -> Self {
        Self {
            state_file: PathBuf::from(DEFAULT_SERVE_STATE_FILE),
            auth_config: None,
            policy_mode: BusinessMode::TransparentBridge,
            isolate_override: None,
            enable_laser: false,
        }
    }
}

/// CLI 子命令定义。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    Status,
    Diag,
    LaserOff,
    Serve(ServeOptions),
    Onus,
    Discover {
        state_file: PathBuf,
    },
    Mode {
        target: Option<PonFamily>,
    },
    Policy {
        mode: Option<BusinessMode>,
        base_vlan: Option<u16>,
        rate_limit_kbps: Option<u32>,
    },
    Alarms {
        include_history: bool,
    },
    Isolate {
        enable: Option<bool>,
    },
}

/// 解析 CLI 子命令（`status` / `diag` / `laser-off` / `serve` / `onus` / `discover` / `mode` / `policy` / `alarms` / `isolate`）。
pub fn parse_cli_command(args: &[&str]) -> Result<CliCommand> {
    // Reject unsupported credential options without echoing their contents.
    if args
        .iter()
        .any(|v| v.starts_with("--loid-password") || v.starts_with("--loid_password"))
    {
        return Err(OltError::InvalidArg(
            "请通过受保护的认证文件配置下联凭据".into(),
        ));
    }
    if args.is_empty() {
        return Ok(CliCommand::Status);
    }
    match args[0].trim().to_ascii_lowercase().as_str() {
        "status" => Ok(CliCommand::Status),
        "diag" | "optical" => Ok(CliCommand::Diag),
        "laser-off" | "laser_off" | "stop-hw" => Ok(CliCommand::LaserOff),
        "serve" => {
            let mut opts = ServeOptions::default();
            let mut idx = 1usize;
            while idx < args.len() {
                match args[idx] {
                    "--auth-config" => {
                        let path = args.get(idx + 1).filter(|s| !s.is_empty() && !s.starts_with("--"));
                        if opts.auth_config.is_some() || path.is_none() {
                            return Err(OltError::InvalidArg("请指定一个认证文件路径".into()));
                        }
                        opts.auth_config = path.map(PathBuf::from);
                        idx += 2;
                    }
                    "--state-file" => {
                        let raw = args.get(idx + 1).ok_or_else(|| {
                            OltError::InvalidArg("参数 --state-file 缺少路径".to_string())
                        })?;
                        opts.state_file = PathBuf::from(raw);
                        idx += 2;
                    }
                    "--policy" => {
                        let raw = args.get(idx + 1).ok_or_else(|| {
                            OltError::InvalidArg("参数 --policy 缺少模式名称".to_string())
                        })?;
                        opts.policy_mode = BusinessMode::parse(raw)?;
                        idx += 2;
                    }
                    "--isolate" => {
                        let raw = args.get(idx + 1).ok_or_else(|| {
                            OltError::InvalidArg("参数 --isolate 缺少 on/off".to_string())
                        })?;
                        let val = match raw.to_ascii_lowercase().as_str() {
                            "on" | "1" | "true" | "enable" => true,
                            "off" | "0" | "false" | "disable" => false,
                            other => {
                                return Err(OltError::InvalidArg(format!(
                                    "无效 --isolate 参数 '{}'，可选: on / off",
                                    other
                                )));
                            }
                        };
                        opts.isolate_override = Some(val);
                        idx += 2;
                    }
                    "--enable-laser" => {
                        opts.enable_laser = true;
                        idx += 1;
                    }
                    _ => {
                        return Err(OltError::InvalidArg(
                            "serve 可选参数：--state-file, --auth-config, --policy, --isolate, --enable-laser".into(),
                        ));
                    }
                }
            }
            Ok(CliCommand::Serve(opts))
        }
        "onus" | "onu" | "list" => Ok(CliCommand::Onus),
        "discover" | "scan" => {
            let mut state_file = PathBuf::from(DEFAULT_SERVE_STATE_FILE);
            let mut idx = 1usize;
            while idx < args.len() {
                match args[idx] {
                    "--state-file" => {
                        let raw = args.get(idx + 1).ok_or_else(|| {
                            OltError::InvalidArg("参数 --state-file 缺少路径".to_string())
                        })?;
                        state_file = PathBuf::from(raw);
                        idx += 2;
                    }
                    other => {
                        return Err(OltError::InvalidArg(format!(
                            "discover 子命令不支持参数 '{}'，可选: --state-file",
                            other
                        )));
                    }
                }
            }
            Ok(CliCommand::Discover { state_file })
        }
        "mode" => {
            if args.len() == 1 || args[1].eq_ignore_ascii_case("status") {
                Ok(CliCommand::Mode { target: None })
            } else {
                Ok(CliCommand::Mode {
                    target: Some(parse_pon_family(args[1])?),
                })
            }
        }
        "policy" => {
            let mut mode = None;
            let mut base_vlan = None;
            let mut rate_limit_kbps = None;
            let mut idx = 1usize;
            while idx < args.len() {
                match args[idx] {
                    "--vlan" => {
                        let raw = args.get(idx + 1).ok_or_else(|| {
                            OltError::InvalidArg("参数 --vlan 缺少 VLAN 编号".to_string())
                        })?;
                        let v = raw.parse::<u16>().map_err(|_| {
                            OltError::InvalidArg(format!("无效 VLAN 编号: {}", raw))
                        })?;
                        base_vlan = Some(v);
                        idx += 2;
                    }
                    "--rate-kbps" => {
                        let raw = args.get(idx + 1).ok_or_else(|| {
                            OltError::InvalidArg("参数 --rate-kbps 缺少限速数值".to_string())
                        })?;
                        let v = raw.parse::<u32>().map_err(|_| {
                            OltError::InvalidArg(format!("无效限速数值: {}", raw))
                        })?;
                        rate_limit_kbps = Some(v);
                        idx += 2;
                    }
                    "status" => {
                        idx += 1;
                    }
                    tok => {
                        mode = Some(BusinessMode::parse(tok)?);
                        idx += 1;
                    }
                }
            }
            Ok(CliCommand::Policy {
                mode,
                base_vlan,
                rate_limit_kbps,
            })
        }
        "alarms" | "alarm" => {
            let include_history = args[1..]
                .iter()
                .any(|a| *a == "--all" || a.eq_ignore_ascii_case("all"));
            Ok(CliCommand::Alarms { include_history })
        }
        "isolate" => {
            if args.len() == 1 || args[1].eq_ignore_ascii_case("status") {
                Ok(CliCommand::Isolate { enable: None })
            } else {
                let enable = match args[1].to_ascii_lowercase().as_str() {
                    "on" | "1" | "true" | "enable" | "开启" => true,
                    "off" | "0" | "false" | "disable" | "关闭" => false,
                    other => {
                        return Err(OltError::InvalidArg(format!(
                            "无效隔离参数 '{}'，可选: on / off / status",
                            other
                        )));
                    }
                };
                Ok(CliCommand::Isolate {
                    enable: Some(enable),
                })
            }
        }
        other => Err(OltError::InvalidArg(format!(
            "未知子命令 '{}'，支持: status, diag, laser-off, serve, onus, discover, mode, policy, alarms, isolate",
            other
        ))),
    }
}

/// 统一多制式 OLT 编排引擎。
pub struct OltEngine {
    pon_port: u8,
    hal: Box<dyn PonMacHal>,
    omci_transport: Box<dyn OmciTransport>,
    omci_master: OmciMaster,
    auth: AuthPolicy,
    auth_snapshot_file: Option<PathBuf>,
    policy: MonitoringPolicy,
    spi_bus: Option<Arc<dyn Zx279201Bus>>,
    safety_guard: Option<LaserSafetyGuard>,
    ux3326: Option<Ux3326Transceiver>,
    led: Box<dyn PonLedController>,
    last_led_state: Option<bool>,
    initialized: bool,
    laser_enabled: bool,
    fault_state: Option<String>,
    requested_mode: Option<PonFamily>,
    onus: BTreeMap<u16, OnuRecord>,
    serial_index: BTreeMap<[u8; 8], u16>,
    next_onu_id: u16,
    now_secs: u64,
    last_optical_poll_secs: u64,
    optical_poll_interval_secs: u64,
    poll_tick: u64,
}

impl OltEngine {
    pub fn new(
        pon_port: u8,
        hal: Box<dyn PonMacHal>,
        omci_transport: Box<dyn OmciTransport>,
        policy: MonitoringPolicy,
    ) -> Self {
        Self {
            pon_port,
            hal,
            omci_transport,
            omci_master: OmciMaster::new(),
            auth: AuthPolicy::default(),
            auth_snapshot_file: None,
            policy,
            spi_bus: None,
            safety_guard: None,
            ux3326: None,
            led: Box::new(LinuxPonLedController::default()),
            last_led_state: None,
            initialized: false,
            laser_enabled: false,
            fault_state: None,
            requested_mode: None,
            onus: BTreeMap::new(),
            serial_index: BTreeMap::new(),
            next_onu_id: 1,
            now_secs: 0,
            last_optical_poll_secs: 0,
            optical_poll_interval_secs: 30,
            poll_tick: 0,
        }
    }

    /// Attaches the underlying SPI register bus for GPIO6 and fail-safe laser-off control.
    pub fn with_spi_bus(mut self, spi_bus: Arc<dyn Zx279201Bus>) -> Self {
        self.spi_bus = Some(spi_bus);
        self
    }

    /// Attaches the UX3326S BOSA optical transceiver manager.
    pub fn with_ux3326(
        mut self,
        ux3326: Ux3326Transceiver,
        spi_bus: Option<Arc<dyn Zx279201Bus>>,
    ) -> Self {
        self.ux3326 = Some(ux3326);
        if spi_bus.is_some() {
            self.spi_bus = spi_bus;
        }
        self
    }

    /// Attaches an RAII [`LaserSafetyGuard`] bound to GPON/10G TXDisable and GPIO6 reset.
    pub fn with_safety_guard(mut self, guard: LaserSafetyGuard) -> Self {
        self.safety_guard = Some(guard);
        self
    }

    /// Attaches a custom PON LED controller (production Linux sysfs or test memory backend).
    pub fn with_led_controller(mut self, led: Box<dyn PonLedController>) -> Self {
        self.led = led;
        self.last_led_state = None;
        self
    }

    pub fn ux3326(&self) -> Option<&Ux3326Transceiver> {
        self.ux3326.as_ref()
    }

    pub fn ux3326_mut(&mut self) -> Option<&mut Ux3326Transceiver> {
        self.ux3326.as_mut()
    }

    pub fn family(&self) -> PonFamily {
        self.hal.family()
    }

    pub fn pon_port(&self) -> u8 {
        self.pon_port
    }

    pub fn is_initialized(&self) -> bool {
        self.initialized
    }

    pub fn is_laser_enabled(&self) -> bool {
        self.laser_enabled
    }

    pub fn is_faulted(&self) -> bool {
        self.fault_state.is_some()
    }

    pub fn fault_reason(&self) -> Option<&str> {
        self.fault_state.as_deref()
    }

    pub fn policy(&self) -> &MonitoringPolicy {
        &self.policy
    }

    pub fn policy_mut(&mut self) -> &mut MonitoringPolicy {
        &mut self.policy
    }

    pub fn onus(&self) -> &BTreeMap<u16, OnuRecord> {
        &self.onus
    }

    pub fn onu(&self, onu_id: u16) -> Option<&OnuRecord> {
        self.onus.get(&onu_id)
    }

    pub fn set_optical_poll_interval(&mut self, secs: u64) {
        self.optical_poll_interval_secs = secs.max(1);
    }

    pub fn advance_clock(&mut self, secs: u64) {
        self.now_secs = self.now_secs.saturating_add(secs);
    }

    pub fn set_clock(&mut self, secs: u64) {
        self.now_secs = secs;
    }

    /// Returns `true` when at least one ONU is mid-discovery or mid-ranging (`O2-O4`).
    pub fn has_ranging_onus(&self) -> bool {
        self.onus
            .values()
            .any(|o| matches!(o.state, OnuState::Discovered | OnuState::Ranging))
    }

    /// Computes the next polling interval in milliseconds (`150 ms` during fast ranging).
    ///
    /// While the downstream laser is enabled, never back off to 10 s / 30 s between discovery
    /// cycles: keeping `STEADY_POLL_MS` (2 s) guarantees every ONU in `O3-serial-number` receives
    /// multiple SN quiet windows well inside the ITU-T G.984.3 10 s `TO1` timer.
    pub fn recommended_poll_interval_ms(&self) -> u64 {
        if !self.laser_enabled {
            return IDLE_POLL_SLOW_MS;
        }
        if self.has_ranging_onus() {
            return FAST_RANGING_POLL_MS;
        }
        STEADY_POLL_MS
    }

    /// Coordinates PON LED with `/var/run/zte-leds-muted`:
    /// never lights or overwrites the LED while muted; otherwise reflects `laser_enabled && online`.
    pub fn sync_pon_led(&mut self) {
        if self.led.is_muted() {
            // Invalidate cached state so LED immediately reconciles once unmuted, without touching hardware now.
            self.last_led_state = None;
            return;
        }
        let want = self.laser_enabled && self.online_onu_count() > 0;
        if self.last_led_state != Some(want) && self.led.set_brightness(want).is_ok() {
            self.last_led_state = Some(want);
        }
    }

    fn unavailable_gpio6_released(&self) -> bool {
        if let Some(released) = self
            .spi_bus
            .as_deref()
            .and_then(|bus| bus.read32(top::REG_GPIO_DIR_OUT).ok())
            .map(|v| (v & top::GPIO6_UX3326_RST_N_BIT) != 0)
        {
            return released;
        }
        self.safety_guard
            .as_ref()
            .and_then(|g| g.read_sysfs_status().ok().flatten())
            .and_then(|st| st.bob_reset_n)
            .unwrap_or(false)
    }

    /// Probes the attached UX3326S transceiver (read-only) and returns a live diagnostic snapshot.
    pub fn ux3326_diag_snapshot(&mut self) -> Ux3326DiagSnapshot {
        let laser_on = self.effective_laser_state() == Some(true);
        if let Some(ref mut xcvr) = self.ux3326 {
            let spi_ref = self.spi_bus.as_deref();
            return xcvr.probe_readonly(spi_ref, laser_on);
        }
        Ux3326DiagSnapshot::unavailable(laser_on, false, self.unavailable_gpio6_released())
    }

    fn cached_ux3326_snapshot(&self, laser_state: Option<bool>) -> Ux3326DiagSnapshot {
        let laser_on = laser_state == Some(true);
        if let Some(ref xcvr) = self.ux3326 {
            return xcvr.snapshot(laser_on);
        }
        Ux3326DiagSnapshot::unavailable(laser_on, false, self.unavailable_gpio6_released())
    }

    fn interlock_path(&self) -> Option<&Path> {
        self.safety_guard
            .as_ref()
            .and_then(LaserSafetyGuard::fttr_status_path)
            .or_else(|| self.spi_bus.as_deref()?.fttr_status_path())
    }

    fn effective_laser_state(&self) -> Option<bool> {
        if let Some(path) = self.interlock_path() {
            let st = read_fttr_sysfs_status(path).ok()?;
            if st.confirms_laser_off() {
                return Some(false);
            }
            // stop() revokes software intent even when hardware shutdown fails.
            return (self.laser_enabled && st.confirms_laser_allowed_for(self.ux3326.as_ref()))
                .then_some(true);
        }
        // SPI alone can never confirm that the kernel revoked permission.
        (self.laser_enabled && !self.spi_bus.as_deref()?.is_laser_disabled_hw().ok()?)
            .then_some(true)
    }

    /// Stop on fault without claiming that shutdown succeeded before readback.
    fn enter_fault_safe_off(&mut self, reason: String) -> OltError {
        let stop_res = self.stop();
        let full_reason = match stop_res {
            Ok(()) => reason,
            Err(se) => format!("{reason}（安全关光校验附加告警: {}）", format_olt_error_zh(&se)),
        };
        self.fault_state = Some(full_reason.clone());
        self.laser_enabled = false;
        self.initialized = false;
        OltError::SafetyInterlock(full_reason)
    }

    /// 严格按 Fail-Closed 安全联锁顺序初始化（P0-01）：
    /// 1. 校验板级合法端口；开光模式强制要求已挂载 SPI 总线、有效 UX3326S 光模块（含已校验 5744B 标定）
    ///    与已武装 `LaserSafetyGuard`，缺失任意一项前提立即拒绝并安全关光；
    /// 2. 保持关光完成 GPIO6/`bob_reset=1` 释放与 UX3326S 解锁/写表/回读校验，确认 `init_verified=true`；
    /// 3. 保持关光完成 PON MAC 链路初始化与策略下发；
    /// 4. 仅当全部初始化与校验通过且 `enable_laser=true` 时，写 `tx_disable=0` 并完整回读 `fttr_status`
    ///    确认开光许可后再解除 MAC 激光静默；
    /// 5. 任何步骤失败立即调用 `stop()` 安全关光并拉低 GPIO6 退出。
    pub fn start(&mut self, enable_laser: bool) -> Result<()> {
        crate::fabric::validate_pon_port(self.pon_port)?;
        self.try_start(enable_laser).map_err(|e| {
            let error = crate::with_shutdown_error(e, self.stop());
            self.fault_state = Some(format_olt_error_zh(&error));
            error
        })
    }

    fn try_start(&mut self, enable_laser: bool) -> Result<()> {
        self.laser_enabled = false;
        self.initialized = false;
        self.fault_state = None;

        if self.auth.enabled() && self.family().is_epon() {
            return Err(OltError::InvalidArg("EPON 不支持下联 OMCI 认证".into()));
        }
        if enable_laser {
            if self.spi_bus.is_none() {
                return Err(OltError::SafetyInterlock(
                    "缺少 ZX279201 SPI 总线句柄，拒绝开启下行激光器".to_string(),
                ));
            }
            if self.ux3326.is_none() {
                return Err(OltError::SafetyInterlock(
                    "未检测到有效 UX3326S 光模块对象，拒绝开启下行激光器".to_string(),
                ));
            }
            if self.safety_guard.is_none() {
                return Err(OltError::SafetyInterlock(
                    "未武装激光安全联锁守护对象 (LaserSafetyGuard)，拒绝开启下行激光器"
                        .to_string(),
                ));
            }
        }

        if self.ux3326.is_some() {
            let Some(bus) = self.spi_bus.as_deref() else {
                return Err(OltError::SafetyInterlock(
                    "初始化 UX3326S 光模块缺少 SPI 总线句柄，拒绝继续".to_string(),
                ));
            };
            let snap = self
                .ux3326
                .as_mut()
                .expect("ux3326 checked")
                .initialize(bus, false)?;
            if !snap.hw_ready
                || !snap.gpio6_released
                || !snap.cal_loaded
                || !snap.init_verified
                || snap.brownout_alarm
            {
                return Err(OltError::SafetyInterlock(
                    "UX3326S 初始化状态未完整校验通过，拒绝放行开光".to_string(),
                ));
            }
        }

        self.hal.init_link(self.pon_port)?;
        self.policy.apply_isolation_sysfs()?;
        if self.auth.enabled() {
            // A previous supervisor may have exited with active subscriber
            // tables. Scrub only the data slots this MAC can allocate, while
            // TX is still disabled; never perform SPI cleanup after shutdown.
            self.onus.clear();
            self.serial_index.clear();
            self.next_onu_id = 1;
            self.refresh_bwmap_and_gems()?;
            let family = self.family();
            let last = if family.is_gpon() {
                crate::gpon::GPON_MAX_ONU_ID
            } else {
                crate::xgpon::XGPON_MAX_ONU_ID
            };
            for id in 1..=last {
                self.block_subscriber(id, self.policy.plan_onu_resources(family, id)?)?;
            }
        }

        if enable_laser {
            let guard = self.safety_guard.as_ref().expect("safety_guard checked");
            let xcvr = self.ux3326.as_mut().expect("ux3326 checked");
            let bus = self.spi_bus.as_deref().expect("spi_bus checked");
            // MAC setup can reset the module. Check again across the kernel unlock, before TXEN.
            guard.request_laser_on(true, xcvr)?;
            xcvr.verify_for_transmit(bus)?;
        }

        self.hal.set_tx_enable(self.pon_port, true, enable_laser)?;
        self.initialized = true;
        self.laser_enabled = enable_laser;
        self.send_broadcast_overhead()?;
        if enable_laser {
            if let Some(ref mut xcvr) = self.ux3326 {
                match xcvr.sample_ddm() {
                    Ok(Some(_)) => {}
                    Ok(None) => {
                        return Err(OltError::SafetyInterlock(
                            "开光后 UX3326S 标定系数读回异常（未标定态），已请求关光"
                                .to_string(),
                        ));
                    }
                    Err(e) => {
                        return Err(OltError::SafetyInterlock(format!(
                            "开光后 UX3326S DDM 采样失败，已请求关光: {}",
                            format_olt_error_zh(&e)
                        )));
                    }
                }
            }
        }
        self.sync_pon_led();
        Ok(())
    }

    /// 安全关闭激光器（GPON/10G 软关光 + 拉低 GPIO6 硬件复位 + 失活 `fttr_ctrl`）并清空活跃内核 GEM 列表。
    pub fn stop(&mut self) -> Result<()> {
        let mut first_err: Option<OltError> = None;

        if let Err(e) = self.hal.set_tx_enable(self.pon_port, false, false) {
            first_err.get_or_insert(e);
        }

        if let Some(ref guard) = self.safety_guard {
            let shutdown = guard.shutdown_safe_off();
            first_err = match first_err {
                Some(e) => Some(crate::with_shutdown_error(e, shutdown)),
                None => shutdown.err(),
            };
        } else if let Some(ref bus) = self.spi_bus {
            let gpon_cfg = regs::pon_reg(gpon_reg::GDTX_TX_CFG, self.pon_port);
            if let Err(e) = bus.modify32(
                gpon_cfg,
                gpon_reg::GDTX_TX_CFG_TXEN,
                gpon_reg::GDTX_TX_CFG_PONDIS_SOFT,
            ) {
                first_err.get_or_insert(e);
            }
            let xg_cfg = regs::pon_reg(xgpon_reg::XGDTX_TX_CFG, self.pon_port);
            if let Err(e) = bus.modify32(
                xg_cfg,
                xgpon_reg::XGDTX_TX_CFG_TXEN,
                xgpon_reg::XGDTX_TX_CFG_PONDIS,
            ) {
                first_err.get_or_insert(e);
            }
            if let Err(e) = bus.write32(top::REG_GPIO_DIR_OUT, 0) {
                first_err.get_or_insert(e);
            }
        }

        if let (Some(ref mut xcvr), Some(ref bus)) = (&mut self.ux3326, &self.spi_bus) {
            if let Err(e) = xcvr.assert_hw_reset_low(bus.as_ref()) {
                first_err.get_or_insert(e);
            }
        }

        self.laser_enabled = false;
        self.initialized = false;
        self.auth_snapshot_file = None;
        if self.auth.enabled() {
            self.onus.clear();
            self.serial_index.clear();
            self.next_onu_id = 1;
        }
        if let Err(e) = self.policy.sync_active_gems(&[]) {
            first_err.get_or_insert(e);
        }
        self.sync_pon_led();

        if let Some(err) = first_err {
            Err(err)
        } else {
            Ok(())
        }
    }

    fn load_serve_auth(&mut self, opts: &ServeOptions) -> Result<()> {
        let policy = match opts.auth_config.as_deref() {
            Some(path) => AuthPolicy::load(path)?,
            None => AuthPolicy::default(),
        };
        if self.initialized && (policy.enabled() || self.auth.enabled()) {
            return Err(OltError::InvalidArg(
                "切换认证策略前请先停止下联服务".into(),
            ));
        }
        self.auth = policy;
        Ok(())
    }

    /// Advances one service/ranging cycle (150 ms fast ranging during O2-O4, strictly read-only
    /// UX3326S integrity & DDM monitoring with immediate safe laser-off on any fault, and
    /// `/var/run/zte-leds-muted`-aware PON LED sync).
    pub fn ranging_step(&mut self, now_secs: u64) -> Result<(TickSummary, u64)> {
        self.now_secs = now_secs;
        self.poll_tick = self.poll_tick.wrapping_add(1);

        if let Some(ref reason) = self.fault_state {
            return Err(OltError::SafetyInterlock(format!(
                "下联光口已处于安全故障停机态，需受控重新初始化后方可恢复服务: {reason}"
            )));
        }

        if let Some(ref mut xcvr) = self.ux3326 {
            if let Some(bus) = self.spi_bus.as_deref() {
                if let Err(e) = xcvr.check_reset_state(bus) {
                    return Err(self.enter_fault_safe_off(format_olt_error_zh(&e)));
                }
            }
            match xcvr.poll_periodic() {
                Ok(false) => {}
                Ok(true) => {
                    return Err(self.enter_fault_safe_off(
                        "运行期监测到 UX3326S 标定完整性异常或掉电复位，已请求关光并停机（严禁运行期热写标定）"
                            .to_string(),
                    ));
                }
                Err(e) => {
                    return Err(self.enter_fault_safe_off(format!(
                        "运行期 UX3326S 光学通信/全 0xFF 故障监测触发，已请求关光并停机: {}",
                        format_olt_error_zh(&e)
                    )));
                }
            }
        }

        let mut summary = if self.laser_enabled {
            self.tick(now_secs)?
        } else {
            self.policy.refresh_isolate_drops();
            TickSummary::default()
        };

        if self.laser_enabled {
            let ranging_ids: Vec<u16> = self
                .onus
                .values()
                .filter(|o| matches!(o.state, OnuState::Ranging))
                .map(|o| o.onu_id)
                .collect();

            if !ranging_ids.is_empty() {
                for onu_id in ranging_ids {
                    // This call programs the MAC; a hardware timeout here is not ONU silence.
                    self.hal.open_discovery_window(self.pon_port, Some(onu_id))?;
                    let follow = self.tick(now_secs)?;
                    merge_tick_summary(&mut summary, follow);
                }
            } else {
                // Broadcast Upstream_Overhead + Extended_Burst_Length every 3 steady ticks (~6 s)
                // to wake newly attached O2 ONUs without perturbing O3 ONUs on every tick, while
                // opening an SN quiet window on EVERY steady tick (~2 s) so O3 ONUs always receive
                // multiple SN grants inside their 10 s ITU-T G.984.3 TO1 timer.
                if self.poll_tick % 3 == 1 {
                    self.send_broadcast_overhead()?;
                }
                self.hal.open_discovery_window(self.pon_port, None)?;
                let follow = self.tick(now_secs)?;
                merge_tick_summary(&mut summary, follow);
            }
        }

        self.sync_pon_led();
        Ok((summary, self.recommended_poll_interval_ms()))
    }

    /// Handles a pending single-owner discovery IPC request from `discover.req`, if present.
    pub fn handle_discover_ipc_if_pending(&mut self, state_file: &Path, now_secs: u64) -> Result<bool> {
        let req_path = serve_discover_req_path(state_file);
        // Claim before reading: an expired caller can withdraw its request while another
        // caller is publishing a new one. Never unlink the shared slot after reading it.
        let claimed = state_file.with_file_name("discover.active");
        if fs::rename(&req_path, &claimed).is_err() {
            return Ok(false);
        }
        let raw_req = fs::read_to_string(&claimed).unwrap_or_default();
        let _ = fs::remove_file(&claimed);
        let req_id = raw_req.trim();
        if req_id.is_empty() {
            return Ok(false);
        }

        let resp_json = match self.execute_discover_action(now_secs) {
            Ok(summary) => {
                let mut j = JsonWriter::new();
                j.begin_obj();
                j.kv_bool("ok", true);
                j.kv_str("req_id", req_id);
                j.kv_str("操作", "触发光猫发现");
                j.kv_str("结果", "已完成");
                j.kv_str("当前制式编码", family_code(self.family()));
                j.kv_str("当前制式", family_label_zh(self.family()));
                j.kv_u64("已处理控制报文数", summary.control_msgs_processed as u64);
                j.kv_u64("新发现从光猫数", summary.newly_discovered.len() as u64);
                j.kv_u64("新完成下发数", summary.newly_provisioned.len() as u64);
                j.kv_u64("当前在线从光猫数", self.online_onu_count() as u64);
                j.end_obj();
                j.finish()
            }
            // Peer failures were handled at the ONU. Never turn a shared hardware
            // failure during a manual scan into a healthy running snapshot.
            Err(e @ (OltError::Bus(_) | OltError::Io(_) | OltError::Timeout(_))) => return Err(e),
            Err(e) => {
                let mut j = JsonWriter::new();
                j.begin_obj();
                j.kv_bool("ok", false);
                j.kv_str("req_id", req_id);
                j.kv_str("error", &format_olt_error_zh(&e));
                j.end_obj();
                j.finish()
            }
        };

        let resp_path = serve_discover_resp_path(state_file);
        let _ = write_file_atomic(&resp_path, &resp_json);
        let snapshot = self.serve_state_json(true, now_secs);
        let _ = write_file_atomic(state_file, &snapshot);
        Ok(true)
    }

    fn execute_discover_action(&mut self, now_secs: u64) -> Result<TickSummary> {
        self.trigger_discovery()?;
        let mut summary = self.tick(now_secs)?;
        if matches!(
            self.family(),
            PonFamily::Gpon | PonFamily::GponSym | PonFamily::XgPon | PonFamily::XgsPon
        ) && summary.control_msgs_processed == 0
            && summary.newly_discovered.is_empty()
        {
            // A slave ONU waking from O2 -> PHY operational -> O3 after Upstream_Overhead
            // may need >100 ms before answering an SN grant. Probe two follow-up pure quiet
            // windows (~500 ms total, well inside the 5 s discover IPC timeout).
            for _ in 0..2 {
                #[cfg(not(test))]
                thread::sleep(Duration::from_millis(250));
                self.hal.open_discovery_window(self.pon_port, None)?;
                let follow = self.tick(now_secs)?;
                merge_tick_summary(&mut summary, follow);
                if summary.control_msgs_processed > 0 || !summary.newly_discovered.is_empty() {
                    break;
                }
            }
        }
        Ok(summary)
    }

    /// Runs the on-demand foreground service loop until `stop_flag` becomes `true` (or `max_steps` reached).
    ///
    /// Atomically publishes runtime snapshots to `opts.state_file`, services single-owner discovery
    /// IPC requests (`discover.req` -> `discover.resp`), and GUARANTEES `stop()` + state-file
    /// cleanup on EVERY exit path (normal exit, error, or panic unwind).
    pub fn run_serve_loop(
        &mut self,
        opts: &ServeOptions,
        stop_flag: &AtomicBool,
        max_steps: Option<usize>,
    ) -> Result<()> {
        struct ServeFilesGuard<'a>(&'a Path);
        impl Drop for ServeFilesGuard<'_> {
            fn drop(&mut self) {
                cleanup_serve_runtime_files(self.0);
            }
        }

        clear_serve_fault_file(&opts.state_file);
        cleanup_serve_runtime_files(&opts.state_file);
        let files_guard = ServeFilesGuard(&opts.state_file);

        let mut cfg = PolicyConfig::from_mode(opts.policy_mode);
        if let Some(iso) = opts.isolate_override {
            cfg.client_isolate = iso;
        }
        // Auth changes use a supervised restart, never replace credentials
        // underneath an active data plane.
        let startup = self
            .load_serve_auth(opts)
            .and_then(|_| self.policy.set_config(cfg))
            .map_err(|e| crate::with_shutdown_error(e, self.stop()))
            .and_then(|_| self.start(opts.enable_laser));
        if let Err(e) = startup {
            drop(files_guard);
            write_serve_fault_file(&opts.state_file, &format_olt_error_zh(&e));
            return Err(e);
        }

        self.auth_snapshot_file = self.auth.enabled().then(|| opts.state_file.clone());
        let mut loop_res: Result<()> = Ok(());
        let mut steps = 0usize;
        while !stop_flag.load(Ordering::SeqCst) {
            let now_secs = current_unix_secs();
            if let Err(e) = self.handle_discover_ipc_if_pending(&opts.state_file, now_secs) {
                loop_res = Err(e);
                break;
            }
            let next_ms = match self.ranging_step(now_secs) {
                Ok((_summary, ms)) => ms,
                Err(e) => {
                    loop_res = Err(e);
                    break;
                }
            };
            let snapshot = self.serve_state_json(true, now_secs);
            if let Err(e) = write_file_atomic(&opts.state_file, &snapshot) {
                loop_res = Err(e);
                break;
            }

            steps += 1;
            if let Some(limit) = max_steps {
                if steps >= limit {
                    break;
                }
            }

            // Sleep in responsive slices (<= 50 ms) so SIGTERM/SIGINT and single-owner discovery
            // IPC requests are processed promptly.
            let mut remaining = next_ms;
            while remaining > 0 && !stop_flag.load(Ordering::SeqCst) {
                if let Err(e) =
                    self.handle_discover_ipc_if_pending(&opts.state_file, current_unix_secs())
                {
                    loop_res = Err(e);
                    break;
                }
                let slice = remaining.min(50);
                thread::sleep(Duration::from_millis(slice));
                remaining = remaining.saturating_sub(slice);
            }
            if loop_res.is_err() {
                break;
            }
        }

        let stop_res = self.stop();
        drop(files_guard);

        let result = match loop_res {
            Err(e) => Err(crate::with_shutdown_error(e, stop_res)),
            Ok(()) => stop_res,
        };
        if let Err(e) = &result {
            write_serve_fault_file(&opts.state_file, &format_olt_error_zh(e));
        }
        result
    }

    /// 显式触发一轮发现窗口（向未注册光猫开放静默窗口 / MPCP 发现 GATE）。
    ///
    /// **单活安全约束**：严禁离线自动启动硬件！仅当本引擎已处于正常初始化且开光运行态时允许触发。
    pub fn trigger_discovery(&mut self) -> Result<()> {
        if !self.initialized || !self.laser_enabled || self.fault_state.is_some() {
            return Err(OltError::SafetyInterlock(
                "下联光口当前未处于正常运行开光态，拒绝离线触发扫描".to_string(),
            ));
        }
        self.send_broadcast_overhead()?;
        self.hal.open_discovery_window(self.pon_port, None)?;
        if matches!(self.family(), PonFamily::Epon1G | PonFamily::Epon10G) {
            let disc_gate = ControlMsg::EponMpcp {
                opcode: epon_proto::MPCP_GATE,
                timestamp: (self.now_secs & 0xFFFF_FFFF) as u32,
                llid: epon_proto::LLID_DISCOVERY_BROADCAST,
                payload: vec![0x01, 0x00, 0x00, 0x04, 0x00],
            };
            self.hal.send_control(self.pon_port, &disc_gate, 1)?;
        }
        Ok(())
    }

    /// 执行一次非阻塞主编排循环：
    /// 排空控制面队列 -> 完成测距/激活/三表放通/OMCI或CTC下发 -> 按需轮询光功率。
    pub fn tick(&mut self, now_secs: u64) -> Result<TickSummary> {
        self.now_secs = now_secs;
        let mut summary = TickSummary::default();

        // 限制单次循环最大处理消息数，防异常光猫洪泛饿死主循环
        for _ in 0..64 {
            let (msg, meta) = match self.hal.poll_control(self.pon_port) {
                Ok(Some(frame)) => frame,
                Ok(None) => break,
                // The HAL popped this peer's bad CRC/MIC frame, not a failed SPI read.
                Err(OltError::Protocol(_)) => continue,
                Err(e) => return Err(e),
            };
            summary.control_msgs_processed += 1;
            match self.handle_control_msg(msg, meta, &mut summary) {
                Ok(()) | Err(OltError::Protocol(_)) => {}
                Err(e) => return Err(e),
            }
        }

        // Drain queued replies first, then expire only ONUs still waiting for ranging.
        let expired: Vec<_> = self
            .onus
            .values()
            .filter(|onu| {
                onu.state == OnuState::Ranging
                    && now_secs.saturating_sub(onu.last_seen_secs) >= RANGING_TIMEOUT_SECS
            })
            .map(|onu| onu.onu_id)
            .collect();
        for onu_id in expired {
            self.deactivate_unresponsive_onu(onu_id, &mut summary)?;
        }

        // 若到达光功率巡检周期，对所有已下发业务的在线光猫采集光功率/偏置/温度
        if self.now_secs.saturating_sub(self.last_optical_poll_secs)
            >= self.optical_poll_interval_secs
        {
            self.poll_optical_diagnostics(&mut summary)?;
            self.last_optical_poll_secs = self.now_secs;
        }

        self.policy.refresh_isolate_drops();
        self.sync_pon_led();
        Ok(summary)
    }

    /// 立即对所有已上线从光猫采集一轮光学诊断（ANI-G / CTC DDM）并执行光衰告警比对。
    pub fn poll_optical_diagnostics(&mut self, summary: &mut TickSummary) -> Result<()> {
        let family = self.family();
        let targets: Vec<(u16, String, u16)> = self
            .onus
            .values()
            .filter(|o| o.carries_data())
            .map(|o| (o.onu_id, o.serial_str.clone(), o.ani_g_instance))
            .collect();

        match family {
            PonFamily::Gpon | PonFamily::GponSym | PonFamily::XgPon | PonFamily::XgsPon => {
                for (onu_id, serial_str, ani_g_inst) in targets {
                    let diag = match self.omci_master.query_ani_g_diagnostics(
                        self.omci_transport.as_ref(),
                        family,
                        onu_id,
                        OmciFormat::Baseline,
                        ani_g_inst,
                    ) {
                        Ok(diag) => diag,
                        // Optional diagnostic attributes can be unsupported or unanswered.
                        // A missed sample alone is not a failed bridge or a loss of signal.
                        Err(OltError::Timeout(_) | OltError::Protocol(_)) => continue,
                        Err(e) => return Err(e),
                    };
                    let raised = self.policy.record_optical_sample(
                        onu_id,
                        &serial_str,
                        diag,
                        self.now_secs,
                    );
                    summary.optical_polled.push(onu_id);
                    summary.alarms_raised.extend(raised);
                }
            }
            PonFamily::Epon1G | PonFamily::Epon10G => {
                for (onu_id, _, _) in targets {
                    let req = ControlMsg::EponCtcOam {
                        llid: onu_id,
                        flags: 0x0050,
                        ext_opcode: epon_proto::CTC_EXT_GET_REQ,
                        payload: vec![
                            epon_proto::CTC_BRANCH_EXT,
                            (epon_proto::CTC_LEAF_OPTICAL_DDM >> 8) as u8,
                            (epon_proto::CTC_LEAF_OPTICAL_DDM & 0xFF) as u8,
                        ],
                    };
                    self.hal.send_control(self.pon_port, &req, 1)?;
                    summary.optical_polled.push(onu_id);
                }
            }
        }
        Ok(())
    }

    /// 外部中断/告警检测器上报某从光猫断纤 (`LOS`)，触发告警与硬件表项清理。
    pub fn report_los(&mut self, onu_id: u16) -> Result<Option<AlarmRecord>> {
        let Some(serial_str) = self.onus.get(&onu_id).map(|o| o.serial_str.clone()) else {
            return Ok(None);
        };
        let alarm = self.policy.record_los(onu_id, &serial_str, self.now_secs);
        self.cleanup_offline_onu(onu_id, OnuState::Los)?;
        Ok(Some(alarm))
    }

    /// 外部中断/告警检测器上报某从光猫掉电 (`Dying Gasp`)，触发告警与硬件表项清理。
    pub fn report_dying_gasp(&mut self, onu_id: u16) -> Result<Option<AlarmRecord>> {
        let Some(serial_str) = self.onus.get(&onu_id).map(|o| o.serial_str.clone()) else {
            return Ok(None);
        };
        let alarm = self
            .policy
            .record_dying_gasp(onu_id, &serial_str, self.now_secs);
        self.cleanup_offline_onu(onu_id, OnuState::DyingGasp)?;
        Ok(Some(alarm))
    }

    /// 切换业务策略并自动联动内核 `fttr_client_isolate` + 重新规划活跃从光猫策略。
    pub fn apply_policy_config(&mut self, config: PolicyConfig) -> Result<()> {
        self.policy.set_config(config)?;
        let family = self.family();
        let ids: Vec<u16> = self.onus.keys().copied().collect();
        for onu_id in ids {
            let new_plan = self.policy.plan_onu_resources(family, onu_id)?;
            let should_reprovision = if let Some(rec) = self.onus.get_mut(&onu_id) {
                rec.plan = new_plan;
                rec.carries_data()
            } else {
                false
            };
            if should_reprovision {
                self.reprogram_onu_policy(onu_id)?;
            }
        }
        self.refresh_bwmap_and_gems()?;
        Ok(())
    }

    /// 执行 CLI 子命令并返回干净中文 JSON 输出。
    pub fn execute_cli(&mut self, args: &[&str]) -> Result<String> {
        let cmd = parse_cli_command(args)?;
        match cmd {
            CliCommand::Status => {
                let _ = self.ux3326_diag_snapshot();
                Ok(self.status_json())
            }
            CliCommand::Diag => Ok(self.diag_json()),
            CliCommand::LaserOff => {
                self.stop()?;
                let path = self.interlock_path().ok_or_else(|| {
                    OltError::SafetyInterlock("未确认下行激光已关闭".to_string())
                })?;
                read_fttr_sysfs_status(path)?.verify_shutdown()?;
                let mut j = JsonWriter::new();
                j.begin_obj();
                j.kv_str("操作", "安全关光");
                j.kv_str("结果", "已完成");
                j.kv_bool("下行激光已开启", false);
                j.kv_bool("gpio6已释放", false);
                j.kv_str("说明", "已关闭下行激光器并将光模块硬件复位脚拉低");
                j.end_obj();
                Ok(j.finish())
            }
            CliCommand::Serve(opts) => {
                let stop_flag = AtomicBool::new(false);
                self.run_serve_loop(&opts, &stop_flag, Some(1))?;
                let mut j = JsonWriter::new();
                j.begin_obj();
                j.kv_str("操作", "前台光口服务");
                j.kv_str("结果", "已停止");
                j.end_obj();
                Ok(j.finish())
            }
            CliCommand::Onus => Ok(self.onus_json()),
            CliCommand::Discover { .. } => {
                let summary = self.execute_discover_action(self.now_secs)?;
                let mut j = JsonWriter::new();
                j.begin_obj();
                j.kv_str("操作", "触发光猫发现");
                j.kv_str("结果", "已完成");
                j.kv_str("当前制式编码", family_code(self.family()));
                j.kv_str("当前制式", family_label_zh(self.family()));
                j.kv_u64("已处理控制报文数", summary.control_msgs_processed as u64);
                j.kv_u64("新发现从光猫数", summary.newly_discovered.len() as u64);
                j.kv_u64("新完成下发数", summary.newly_provisioned.len() as u64);
                j.kv_u64("当前在线从光猫数", self.online_onu_count() as u64);
                j.end_obj();
                Ok(j.finish())
            }
            CliCommand::Mode { target } => {
                let mut switched_note = "当前运行制式查询成功";
                if let Some(req) = target {
                    self.requested_mode = Some(req);
                    switched_note = if req == self.family() {
                        "当前已运行在目标 PON 制式"
                    } else {
                        "已记录目标 PON 制式切换请求，需重启或重新初始化底层光口生效"
                    };
                }
                let mut j = JsonWriter::new();
                j.begin_obj();
                j.kv_str("当前制式编码", family_code(self.family()));
                j.kv_str("当前制式", family_label_zh(self.family()));
                if let Some(req) = self.requested_mode {
                    j.kv_str("目标制式编码", family_code(req));
                    j.kv_str("目标制式", family_label_zh(req));
                }
                j.kv_str("说明", switched_note);
                j.end_obj();
                Ok(j.finish())
            }
            CliCommand::Policy {
                mode,
                base_vlan,
                rate_limit_kbps,
            } => {
                if mode.is_some() || base_vlan.is_some() || rate_limit_kbps.is_some() {
                    let mut cfg = match mode {
                        Some(m) => PolicyConfig::from_mode(m),
                        None => self.policy.config().clone(),
                    };
                    if let Some(v) = base_vlan {
                        if !(2..=3900).contains(&v) {
                            return Err(OltError::InvalidArg(format!(
                                "起始隔离 VLAN 超出安全范围 (2..=3900): {}",
                                v
                            )));
                        }
                        cfg.surveillance_base_vlan = Some(v);
                    }
                    if let Some(r) = rate_limit_kbps {
                        cfg.upstream_rate_limit_kbps = if r == 0 { None } else { Some(r) };
                    }
                    self.apply_policy_config(cfg)?;
                }
                Ok(self.policy_json())
            }
            CliCommand::Alarms { include_history } => Ok(self.alarms_json(include_history)),
            CliCommand::Isolate { enable } => {
                if let Some(en) = enable {
                    self.policy.set_client_isolate(en)?;
                }
                let drops = self.policy.refresh_isolate_drops();
                let mut j = JsonWriter::new();
                j.begin_obj();
                j.kv_bool("客户端横向隔离已启用", self.policy.client_isolate_enabled());
                j.kv_bool(
                    "内核态隔离状态",
                    self.policy.kernel_client_isolate_state(),
                );
                j.kv_u64("已拦截横向帧数", drops);
                j.kv_str(
                    "说明",
                    if self.policy.client_isolate_enabled() {
                        "已开启室外摄像头横向隔离，阻断从光猫之间二层互访与广播风暴"
                    } else {
                        "已关闭客户端横向隔离，处于普通透传互通模式"
                    },
                );
                j.end_obj();
                Ok(j.finish())
            }
        }
    }

    /// 输出干净中文 OLT 全局状态 JSON 快照。
    pub fn status_json(&self) -> String {
        let laser_state = self.effective_laser_state();
        let diag = format_diag_with_state(&self.cached_ux3326_snapshot(laser_state), laser_state);
        self.status_with_diag(laser_state, &diag)
    }

    fn status_with_diag(&self, laser_state: Option<bool>, diag: &str) -> String {
        let laser_state_code = match laser_state {
            Some(true) => "on",
            Some(false) => "off",
            None => "unknown",
        };
        let run_state = if self.fault_state.is_some() {
            "failed"
        } else if self.initialized && self.laser_enabled {
            "running"
        } else {
            "stopped"
        };
        let mut j = JsonWriter::new();
        j.begin_obj();
        j.kv_str("制式编码", family_code(self.family()));
        j.kv_str("制式名称", family_label_zh(self.family()));
        j.kv_u64("光口号", u64::from(self.pon_port));
        j.kv_bool("已初始化", self.initialized);
        j.kv_str("运行状态", run_state);
        j.kv_bool("故障状态", self.fault_state.is_some());
        if let Some(ref reason) = self.fault_state {
            j.kv_str("故障原因", reason);
        }
        j.kv_opt_bool("下行激光已开启", laser_state);
        j.kv_str("激光状态", laser_state_code);
        j.kv_bool("激光状态已知", laser_state.is_some());
        j.kv_bool("免厂商白名单", true);
        j.kv_str("业务模式编码", self.policy.mode().as_code());
        j.kv_str("业务模式", self.policy.mode().label_zh());
        j.kv_bool("客户端横向隔离", self.policy.client_isolate_enabled());
        j.kv_u64("已拦截横向帧数", self.policy.isolate_drops());
        j.kv_u64("已登记从光猫总数", self.onus.len() as u64);
        j.kv_u64("在线从光猫数", self.online_onu_count() as u64);
        j.kv_u64(
            "已完成桥接下发数",
            self.onus
                .values()
                .filter(|o| matches!(o.state, OnuState::OmciProvisioned))
                .count() as u64,
        );
        j.kv_u64("当前活跃告警数", self.policy.active_alarms().len() as u64);
        j.kv_raw_json("光模块", diag);
        j.end_obj();
        j.finish()
    }

    /// 输出 UX3326S 光模块实时诊断 JSON（与 `status["光模块"]` 同结构）。
    pub fn diag_json(&mut self) -> String {
        let snap = self.ux3326_diag_snapshot();
        format_diag_with_state(&snap, self.effective_laser_state())
    }

    /// 构建 `serve` 运行态原子快照 JSON（`/var/run/zwrt-olt/state.json`）。
    pub fn serve_state_json(&self, running: bool, updated_at: u64) -> String {
        let laser_state = self.effective_laser_state();
        let diag = format_diag_with_state(&self.cached_ux3326_snapshot(laser_state), laser_state);
        let status = self.status_with_diag(laser_state, &diag);
        let onus = self.onus_json();
        let alarms = self.alarms_json(false);
        let policy = self.policy_json();

        let mut j = JsonWriter::new();
        j.begin_obj();
        j.kv_bool("running", running);
        j.kv_u64("pid", u64::from(std::process::id()));
        j.kv_raw_json("status", &status);
        j.kv_raw_json("onus", &onus);
        j.kv_raw_json("alarms", &alarms);
        j.kv_raw_json("diag", &diag);
        j.kv_raw_json("policy", &policy);
        j.kv_u64("updated_at", updated_at);
        j.end_obj();
        j.finish()
    }

    /// 输出所有从光猫详情 JSON（干净中文键名与状态描述）。
    pub fn onus_json(&self) -> String {
        let mut j = JsonWriter::new();
        j.begin_obj();
        j.kv_str("制式名称", family_label_zh(self.family()));
        j.kv_u64("总数", self.onus.len() as u64);
        j.key("从光猫列表");
        j.begin_arr();
        for onu in self.onus.values() {
            j.begin_obj();
            j.kv_u64("编号", u64::from(onu.onu_id));
            j.kv_str("序列号", &onu.serial_str);
            j.kv_str("厂商识别码", &onu.vendor_oui);
            j.kv_str("状态", onu_state_label_zh(&onu.state));
            let auth_state = match onu.state {
                _ if !self.auth.enabled() => "legacy",
                OnuState::AuthPending => "pending",
                OnuState::Rejected => "rejected",
                OnuState::Authenticated | OnuState::OmciProvisioned => "authenticated",
                _ => "none",
            };
            j.kv_str("auth_state", auth_state);
            j.kv_u64("auth_status", u64::from(onu.auth_status));
            j.kv_str("auth_me", onu.auth_me.map_or("none", LoidMe::as_str));
            j.kv_str("loid", &onu.loid);
            j.kv_u64("分配通道ID", u64::from(onu.plan.alloc_id));
            j.kv_u64("业务GEM通道", u64::from(onu.plan.traffic_gem_id));
            if let Some(vid) = onu.plan.isolated_vlan {
                j.kv_u64("隔离VLAN", u64::from(vid));
            }
            j.kv_u64("测距RTT比特", u64::from(onu.rtt_bits));
            j.kv_u64("均衡时延EqD", u64::from(onu.eqd));
            j.kv_u64("已桥接网口数", onu.bridged_unis.len() as u64);
            j.kv_u64("已解锁网口数", onu.unlocked_unis.len() as u64);
            if let Some(opt) = self.policy.optical_state(onu.onu_id) {
                j.kv_str("光链路健康", opt.health.label_zh());
                if let Some(rx) = opt.rx_power_dbm {
                    j.kv_f64("接收光功率dBm", rx);
                }
                if let Some(tx) = opt.tx_power_dbm {
                    j.kv_f64("发射光功率dBm", tx);
                }
                if let Some(bias) = opt.bias_current_ma {
                    j.kv_f64("偏置电流mA", bias);
                }
                if let Some(temp) = opt.temperature_c {
                    j.kv_f64("模块温度C", temp);
                }
                if let Some(drift) = opt.rx_drift_db {
                    j.kv_f64("相对基线光衰dB", drift);
                }
            } else {
                j.kv_str("光链路健康", OpticalHealthLevel::Unknown.label_zh());
            }
            j.end_obj();
        }
        j.end_arr();
        j.end_obj();
        j.finish()
    }

    /// 输出策略配置 JSON。
    pub fn policy_json(&self) -> String {
        let cfg = self.policy.config();
        let mut j = JsonWriter::new();
        j.begin_obj();
        j.kv_str("业务模式编码", cfg.mode.as_code());
        j.kv_str("业务模式", cfg.mode.label_zh());
        j.kv_bool("客户端横向隔离", cfg.client_isolate);
        if let Some(v) = cfg.surveillance_base_vlan {
            j.kv_u64("起始隔离VLAN", u64::from(v));
        }
        if let Some(rate) = cfg.upstream_rate_limit_kbps {
            j.kv_u64("单终端上行限速kbps", u64::from(rate));
        }
        j.kv_u64("广播风暴阈值pps", u64::from(cfg.broadcast_storm_pps_limit));
        j.kv_u64("单终端MAC学习上限", u64::from(cfg.mac_learning_depth));
        j.kv_bool("防环保护", cfg.anti_loop_enabled);
        j.end_obj();
        j.finish()
    }

    /// 输出告警列表 JSON。
    pub fn alarms_json(&self, include_history: bool) -> String {
        let list: Vec<&AlarmRecord> = if include_history {
            self.policy.all_alarms().iter().collect()
        } else {
            self.policy.active_alarms()
        };
        let mut j = JsonWriter::new();
        j.begin_obj();
        j.kv_bool("包含历史已恢复告警", include_history);
        j.kv_u64("告警条数", list.len() as u64);
        j.key("告警列表");
        j.begin_arr();
        for a in list {
            j.begin_obj();
            j.kv_u64("序号", a.id);
            j.kv_u64("时间戳秒", a.timestamp_secs);
            j.kv_u64("从光猫编号", u64::from(a.onu_id));
            j.kv_str("序列号", &a.serial);
            j.kv_str("类型编码", a.kind.as_code());
            j.kv_str("类型", a.kind.label_zh());
            j.kv_str("级别", a.severity.label_zh());
            j.kv_bool("当前活跃", a.active);
            j.kv_str("描述", &a.message_zh);
            j.end_obj();
        }
        j.end_arr();
        j.end_obj();
        j.finish()
    }

    pub fn online_onu_count(&self) -> usize {
        self.onus.values().filter(|o| o.carries_data()).count()
    }

    fn send_broadcast_overhead(&self) -> Result<()> {
        match self.family() {
            PonFamily::Gpon | PonFamily::GponSym => {
                send_discovery_overhead(self.hal.as_ref(), self.pon_port)?;
            }
            PonFamily::XgPon | PonFamily::XgsPon => {
                let mut body = [0u8; 36];
                body[0] = 0x00; // Profile index 0, version 0
                body[1] = 0x01; // FEC on
                body[2] = 0x08; // Delimiter length
                body[3..7].copy_from_slice(&[0xAB, 0x59, 0x83, 0x15]);
                let burst_prof = ControlMsg::XgponPloam {
                    onu_id: ploam::XGPON_ONU_BROADCAST,
                    msg_type: ploam::DS_BURST_PROFILE,
                    seq_no: 1,
                    body,
                    mic: [0u8; 8],
                };
                self.hal.send_control(self.pon_port, &burst_prof, 1)?;
            }
            PonFamily::Epon1G | PonFamily::Epon10G => {}
        }
        Ok(())
    }

    fn handle_control_msg(
        &mut self,
        msg: ControlMsg,
        meta: RangingMeta,
        summary: &mut TickSummary,
    ) -> Result<()> {
        // 先检查底层元信息携带的断纤 / 掉电标记
        if let Some(target_onu) = meta.onu_id {
            if (meta.raw_status & ploam::RAW_STATUS_LOS_BIT) != 0 {
                if let Some(alarm) = self.report_los(target_onu)? {
                    summary.offline_cleaned.push(target_onu);
                    summary.alarms_raised.push(alarm);
                }
                return Ok(());
            }
            if (meta.raw_status & ploam::RAW_STATUS_DYING_GASP_BIT) != 0 {
                if let Some(alarm) = self.report_dying_gasp(target_onu)? {
                    summary.offline_cleaned.push(target_onu);
                    summary.alarms_raised.push(alarm);
                }
                return Ok(());
            }
        }

        match msg {
            ControlMsg::GponPloam {
                onu_id,
                msg_id,
                data,
            } => self.handle_gpon_ploam(onu_id, msg_id, data, meta, summary),
            ControlMsg::XgponPloam {
                onu_id,
                msg_type,
                body,
                ..
            } => self.handle_xgpon_ploam(onu_id, msg_type, body, meta, summary),
            ControlMsg::EponMpcp {
                opcode,
                timestamp,
                llid,
                payload,
            } => self.handle_epon_mpcp(opcode, timestamp, llid, &payload, meta, summary),
            ControlMsg::EponCtcOam {
                llid,
                flags,
                ext_opcode,
                payload,
            } => self.handle_epon_ctc_oam(llid, flags, ext_opcode, &payload, summary),
        }
    }

    fn handle_gpon_ploam(
        &mut self,
        onu_id: u8,
        msg_id: u8,
        data: [u8; 10],
        meta: RangingMeta,
        summary: &mut TickSummary,
    ) -> Result<()> {
        match msg_id {
            ploam::US_SERIAL_NUMBER_ONU => {
                let mut sn = [0u8; 8];
                sn.copy_from_slice(&data[0..8]);
                let is_ranging_resp = onu_id != ploam::GPON_ONU_BROADCAST
                    && self
                        .onus
                        .get(&u16::from(onu_id))
                        .map(|o| matches!(o.state, OnuState::Ranging | OnuState::Discovered))
                        .unwrap_or(false);

                if self.auth.enabled()
                    && is_ranging_resp
                    && self.onus[&u16::from(onu_id)].serial.0 != sn
                {
                    // A delayed ranging reply for another serial cannot claim this slot.
                    return Ok(());
                }
                if !is_ranging_resp {
                    let assigned = self.register_or_reuse_onu(sn, None)?;
                    summary.newly_discovered.push(assigned);

                    // 发送 Assign_ONU-ID (repeat = 3)
                    let mut assign_data = [0u8; 10];
                    assign_data[0] = assigned as u8;
                    assign_data[1..9].copy_from_slice(&sn);
                    let assign = ControlMsg::GponPloam {
                        onu_id: ploam::GPON_ONU_BROADCAST,
                        msg_id: ploam::DS_ASSIGN_ONU_ID,
                        data: assign_data,
                    };
                    self.hal.send_control(self.pon_port, &assign, 3)?;

                    // 开放定向测距窗口
                    if let Some(rec) = self.onus.get_mut(&assigned) {
                        rec.state = OnuState::Ranging;
                        rec.last_seen_secs = self.now_secs;
                    }
                    self.hal
                        .open_discovery_window(self.pon_port, Some(assigned))?;
                } else {
                    let assigned = u16::from(onu_id);
                    let eqd = compute_effective_eqd(&meta, self.family());
                    self.activate_gpon_onu(assigned, meta.rtt_bits, eqd, summary)?;
                }
            }
            ploam::US_NO_MESSAGE => {}
            ploam::US_DYING_GASP => {
                let target = u16::from(onu_id);
                if let Some(alarm) = self.report_dying_gasp(target)? {
                    summary.offline_cleaned.push(target);
                    summary.alarms_raised.push(alarm);
                }
            }
            ploam::US_ACK => {
                if let Some(rec) = self.onus.get_mut(&u16::from(onu_id)) {
                    rec.last_seen_secs = self.now_secs;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn activate_gpon_onu(
        &mut self,
        onu_id: u16,
        rtt_bits: u32,
        eqd: u32,
        summary: &mut TickSummary,
    ) -> Result<()> {
        let plan = self
            .onus
            .get(&onu_id)
            .ok_or_else(|| OltError::Protocol(format!("未知 GPON ONU {}", onu_id)))?
            .plan;

        // 1. 下发 Ranging_Time (msg_id = 0x04, path=0, repeat = 3 -> 0x0304a0=0x07)
        let mut rt_data = [0u8; 10];
        rt_data[0] = 0x00;
        rt_data[1..5].copy_from_slice(&eqd.to_be_bytes());
        self.hal.send_control(
            self.pon_port,
            &ControlMsg::GponPloam {
                onu_id: onu_id as u8,
                msg_id: ploam::DS_RANGING_TIME,
                data: rt_data,
            },
            3,
        )?;

        // 2. 下发 Configure_Port-ID (OMCI GEM = onu_id, repeat = 3)
        let mut cfg_port = [0u8; 10];
        cfg_port[0] = 0x01; // Activate
        cfg_port[1] = (plan.omci_gem_id >> 4) as u8;
        cfg_port[2] = ((plan.omci_gem_id & 0x0F) << 4) as u8;
        self.hal.send_control(
            self.pon_port,
            &ControlMsg::GponPloam {
                onu_id: onu_id as u8,
                msg_id: ploam::DS_CONFIGURE_PORT_ID,
                data: cfg_port,
            },
            3,
        )?;

        // 3. 下发 Assign_Alloc-ID (业务 T-CONT Alloc-ID, repeat = 3)
        let mut alloc_data = [0u8; 10];
        alloc_data[0] = (plan.alloc_id >> 4) as u8;
        alloc_data[1] = ((plan.alloc_id & 0x0F) << 4) as u8;
        alloc_data[2] = 0x01; // GEM payload
        self.hal.send_control(
            self.pon_port,
            &ControlMsg::GponPloam {
                onu_id: onu_id as u8,
                msg_id: ploam::DS_ASSIGN_ALLOC_ID,
                data: alloc_data,
            },
            3,
        )?;

        self.enable_onu_tables_and_provision_omci(onu_id, rtt_bits, eqd, summary)
    }

    fn handle_xgpon_ploam(
        &mut self,
        onu_id: u16,
        msg_type: u8,
        body: [u8; 36],
        meta: RangingMeta,
        summary: &mut TickSummary,
    ) -> Result<()> {
        match msg_type {
            ploam::US_SERIAL_NUMBER_ONU => {
                let mut sn = [0u8; 8];
                sn.copy_from_slice(&body[0..8]);
                let is_ranging_resp = onu_id != ploam::XGPON_ONU_BROADCAST
                    && self
                        .onus
                        .get(&onu_id)
                        .map(|o| matches!(o.state, OnuState::Ranging | OnuState::Discovered))
                        .unwrap_or(false);

                if self.auth.enabled() && is_ranging_resp && self.onus[&onu_id].serial.0 != sn {
                    // A delayed ranging reply for another serial cannot claim this slot.
                    return Ok(());
                }
                if !is_ranging_resp {
                    let assigned = self.register_or_reuse_onu(sn, None)?;
                    summary.newly_discovered.push(assigned);

                    let mut assign_body = [0u8; 36];
                    assign_body[0..2].copy_from_slice(&assigned.to_be_bytes());
                    assign_body[2..10].copy_from_slice(&sn);
                    let assign = ControlMsg::XgponPloam {
                        onu_id: ploam::XGPON_ONU_BROADCAST,
                        msg_type: ploam::DS_ASSIGN_ONU_ID,
                        seq_no: 1,
                        body: assign_body,
                        mic: [0u8; 8],
                    };
                    self.hal.send_control(self.pon_port, &assign, 3)?;

                    if let Some(rec) = self.onus.get_mut(&assigned) {
                        rec.state = OnuState::Ranging;
                        rec.last_seen_secs = self.now_secs;
                    }
                    self.hal
                        .open_discovery_window(self.pon_port, Some(assigned))?;
                } else {
                    let eqd = compute_effective_eqd(&meta, self.family());
                    self.activate_xgpon_onu(onu_id, meta.rtt_bits, eqd, summary)?;
                }
            }
            ploam::US_XGPON_REGISTRATION | ploam::US_ACK => {
                if let Some(rec) = self.onus.get_mut(&onu_id) {
                    rec.last_seen_secs = self.now_secs;
                }
            }
            ploam::US_XGPON_DYING_GASP => {
                if let Some(alarm) = self.report_dying_gasp(onu_id)? {
                    summary.offline_cleaned.push(onu_id);
                    summary.alarms_raised.push(alarm);
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn activate_xgpon_onu(
        &mut self,
        onu_id: u16,
        rtt_bits: u32,
        eqd: u32,
        summary: &mut TickSummary,
    ) -> Result<()> {
        let plan = self
            .onus
            .get(&onu_id)
            .ok_or_else(|| OltError::Protocol(format!("未知 XG(S)-PON ONU {}", onu_id)))?
            .plan;

        // 1. 48B Ranging_Time
        let mut rt_body = [0u8; 36];
        rt_body[0] = 0x01;
        rt_body[1..5].copy_from_slice(&eqd.to_be_bytes());
        self.hal.send_control(
            self.pon_port,
            &ControlMsg::XgponPloam {
                onu_id,
                msg_type: ploam::DS_RANGING_TIME,
                seq_no: 2,
                body: rt_body,
                mic: [0u8; 8],
            },
            3,
        )?;

        // 2. 48B Assign_Alloc-ID
        let mut alloc_body = [0u8; 36];
        alloc_body[0..2].copy_from_slice(&plan.alloc_id.to_be_bytes());
        alloc_body[2] = 0x01;
        self.hal.send_control(
            self.pon_port,
            &ControlMsg::XgponPloam {
                onu_id,
                msg_type: ploam::DS_ASSIGN_ALLOC_ID,
                seq_no: 3,
                body: alloc_body,
                mic: [0u8; 8],
            },
            1,
        )?;

        self.enable_onu_tables_and_provision_omci(onu_id, rtt_bits, eqd, summary)
    }

    fn block_subscriber(&self, onu_id: u16, plan: OnuResourcePlan) -> Result<()> {
        self.hal
            .bind_alloc(self.pon_port, plan.alloc_id, onu_id, false)?;
        self.hal
            .bind_gem_route(self.pon_port, plan.traffic_gem_id, GemRoute::Drop)?;
        if self.auth.enabled() {
            self.hal.unbind_gem_ds(self.pon_port, plan.traffic_gem_id)?;
        }
        Ok(())
    }

    /// Return the wire status, or 0 when no reliable decision was acknowledged.
    /// Only peer protocol failures/timeouts are local. Bus/I/O/interlock errors
    /// must still reach the existing fail-safe shutdown path.
    fn authenticate_onu(&mut self, onu_id: u16) -> Result<u8> {
        let family = self.family();
        let transport = self.omci_transport.as_ref();
        let candidates = match self.auth.me {
            None => &[LoidMe::Ctc65530, LoidMe::Itu256][..],
            Some(ref me) => std::slice::from_ref(me),
        };
        let mut unsupported = 0;
        for &me in candidates {
            let raw = match self.omci_master.get_loid(transport, family, onu_id, me) {
                Ok(Some(raw)) => raw,
                Ok(None) => {
                    unsupported += 1;
                    continue;
                }
                Err(OltError::Protocol(_) | OltError::Timeout(_)) => continue,
                Err(e) => return Err(e),
            };
            // This ME now owns the whole exchange, including negative SETs.
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            let valid = raw[..end].iter().all(|b| (0x20..=0x7e).contains(b))
                && raw[end..].iter().all(|&b| b == 0);
            let rec = self.onus.get_mut(&onu_id).expect("registered ONU");
            rec.auth_me = Some(me);
            if valid {
                rec.loid = String::from_utf8_lossy(&raw[..end]).into_owned();
            }
            let password_ok = if self.auth.mode == AuthMode::LoidPw {
                match self
                    .omci_master
                    .get_loid_password(transport, family, onu_id, me)
                {
                    Ok(pw) => self.auth.matches_password(&pw),
                    Err(OltError::Protocol(_) | OltError::Timeout(_)) => false,
                    Err(e) => return Err(e),
                }
            } else {
                true
            };
            let current = &self.onus[&onu_id];
            let status = if !valid {
                2
            } else if self.auth.mode == AuthMode::AcceptAny {
                1
            } else if raw != self.auth.loid {
                2
            } else if !password_ok {
                3
            } else if self.onus.values().any(|other| {
                other.serial != current.serial
                    && other.carries_data()
                    && other.auth_status == 1
                    && other.loid == current.loid
            }) {
                4
            } else {
                1
            };
            return match self
                .omci_master
                .set_loid_auth_status(transport, family, onu_id, me, status)
            {
                Ok(()) => Ok(status),
                Err(OltError::Protocol(_) | OltError::Timeout(_)) if status == 1 => {
                    // The peer may have applied the positive SET before its
                    // acknowledgement was lost. Revoke it on the same ME.
                    match self
                        .omci_master
                        .set_loid_auth_status(transport, family, onu_id, me, 2)
                    {
                        Ok(()) | Err(OltError::Protocol(_) | OltError::Timeout(_)) => Ok(0),
                        Err(e) => Err(e),
                    }
                }
                Err(OltError::Protocol(_) | OltError::Timeout(_)) => Ok(status),
                Err(e) => Err(e),
            };
        }
        // A timeout, malformed reply or a single forced ME is not evidence
        // that a generic ONU lacks both LOID implementations.
        Ok(u8::from(
            self.auth.mode == AuthMode::AcceptAny && unsupported == 2,
        ))
    }

    /// 通用 GPON / XG(S)-PON 激活后三表放通 + BWmap 刷新 + G.988 OMCI 自动透明桥接下发。
    fn enable_onu_tables_and_provision_omci(
        &mut self,
        onu_id: u16,
        rtt_bits: u32,
        eqd: u32,
        summary: &mut TickSummary,
    ) -> Result<()> {
        let family = self.family();
        let (plan, serial_str) = {
            let rec = self
                .onus
                .get_mut(&onu_id)
                .ok_or_else(|| OltError::Protocol(format!("未知 ONU {}", onu_id)))?;
            rec.rtt_bits = rtt_bits;
            rec.eqd = eqd;
            rec.state = if self.auth.enabled() {
                OnuState::AuthPending
            } else {
                OnuState::Active
            };
            rec.last_seen_secs = self.now_secs;
            (rec.plan, rec.serial_str.clone())
        };

        // Legacy retains the existing table write order. With authentication
        // enabled the default Alloc-ID and OMCI GEM are the only open paths.
        self.hal.bind_alloc(self.pon_port, onu_id, onu_id, true)?;
        if self.auth.enabled() {
            self.block_subscriber(onu_id, plan)?;
            self.hal
                .bind_gem_ds(self.pon_port, plan.omci_gem_id, onu_id, false)?;
            self.hal
                .bind_gem_route(self.pon_port, plan.omci_gem_id, GemRoute::Omci)?;
            self.refresh_bwmap_and_gems()?;
            // A synchronous exchange can span multiple receive deadlines.
            // Publish the closed gate before waiting, not just after the tick.
            if let Some(path) = &self.auth_snapshot_file {
                write_file_atomic(path, &self.serve_state_json(true, self.now_secs))?;
            }
            let status = self.authenticate_onu(onu_id)?;
            let rec = self.onus.get_mut(&onu_id).expect("registered ONU");
            rec.auth_status = status;
            if status != 1 {
                rec.state = OnuState::Rejected;
                // Keep the rejection visible, but release the management burst.
                self.hal.bind_alloc(self.pon_port, onu_id, onu_id, false)?;
                self.hal
                    .bind_gem_route(self.pon_port, plan.omci_gem_id, GemRoute::Drop)?;
                self.hal.unbind_gem_ds(self.pon_port, plan.omci_gem_id)?;
                return self.refresh_bwmap_and_gems();
            }
            rec.state = OnuState::Authenticated;
        }
        self.hal
            .bind_alloc(self.pon_port, plan.alloc_id, onu_id, true)?;
        // 2) 下行 GEM -> ONU-ID（明文默认 aes_en=false）
        if !self.auth.enabled() {
            self.hal
                .bind_gem_ds(self.pon_port, plan.omci_gem_id, onu_id, false)?;
        }
        self.hal
            .bind_gem_ds(self.pon_port, plan.traffic_gem_id, onu_id, false)?;
        // 3) 上行 GEM 路由：OMCI -> 0x0701, 业务 -> 0x0702（GPON 同步放通组播/广播 GEM）
        if !self.auth.enabled() {
            self.hal
                .bind_gem_route(self.pon_port, plan.omci_gem_id, GemRoute::Omci)?;
        }
        self.hal
            .bind_gem_route(self.pon_port, plan.traffic_gem_id, GemRoute::EthData)?;
        if family.is_gpon() {
            self.hal
                .bind_gem_route(self.pon_port, GPON_MULTICAST_GEM_ID, GemRoute::EthData)?;
            self.hal
                .bind_gem_route(self.pon_port, GPON_BROADCAST_GEM_ID, GemRoute::EthData)?;
        }

        self.policy.clear_link_alarms_on_recovery(onu_id);
        self.refresh_bwmap_and_gems()?;

        self.provision_onu_bridge(onu_id, &serial_str, plan, summary)
    }

    fn provision_onu_bridge(
        &mut self,
        onu_id: u16,
        serial_str: &str,
        plan: OnuResourcePlan,
        summary: &mut TickSummary,
    ) -> Result<()> {
        // Scope peer failures to the OMCI exchange. Never swallow Timeout from the
        // MAC, SPI tables or laser interlock, which are shared by all ONUs.
        let report = match self.omci_master.provision_transparent_bridge(
            self.omci_transport.as_ref(),
            self.family(),
            onu_id,
            plan.bridge_spec,
        ) {
            Ok(report) => report,
            Err(OltError::Timeout(_) | OltError::Protocol(_)) => {
                return self.deactivate_unresponsive_onu(onu_id, summary);
            }
            Err(e) => return Err(e),
        };
        self.apply_omci_report(onu_id, serial_str, report, summary);
        summary.newly_provisioned.push(onu_id);
        Ok(())
    }

    fn apply_omci_report(
        &mut self,
        onu_id: u16,
        serial_str: &str,
        report: ProvisionReport,
        summary: &mut TickSummary,
    ) {
        if let Some(rec) = self.onus.get_mut(&onu_id) {
            rec.state = OnuState::OmciProvisioned;
            rec.tcont_instance = Some(report.bound_tcont_instance);
            rec.bridged_unis = report.bridged_unis;
            rec.unlocked_unis = report.unlocked_unis;
            rec.provision_steps = report.steps_executed;
            if let Some(diag) = report.optical_diag {
                rec.ani_g_instance = diag.ani_g_instance;
            }
        }
        if let Some(diag) = report.optical_diag {
            let raised = self
                .policy
                .record_optical_sample(onu_id, serial_str, diag, self.now_secs);
            summary.optical_polled.push(onu_id);
            summary.alarms_raised.extend(raised);
        }
    }

    fn handle_epon_mpcp(
        &mut self,
        opcode: u16,
        timestamp: u32,
        llid: u16,
        payload: &[u8],
        meta: RangingMeta,
        summary: &mut TickSummary,
    ) -> Result<()> {
        match opcode {
            epon_proto::MPCP_REGISTER_REQ => {
                let mut mac = [0u8; 6];
                if payload.len() >= 6 {
                    mac.copy_from_slice(&payload[0..6]);
                }
                let sn = synthesize_epon_serial(mac, payload);
                let assigned_llid = self.register_or_reuse_onu(sn, Some(mac))?;
                summary.newly_discovered.push(assigned_llid);

                if let Some(rec) = self.onus.get_mut(&assigned_llid) {
                    rec.state = OnuState::Ranging;
                    rec.rtt_bits = meta.rtt_bits;
                    rec.last_seen_secs = self.now_secs;
                }

                // 下发 MPCP REGISTER 分配单播 LLID
                let mut reg_payload = Vec::with_capacity(10);
                reg_payload.extend_from_slice(&assigned_llid.to_be_bytes());
                reg_payload.extend_from_slice(&mac);
                reg_payload.push(0x01); // Flag = Register
                let reg_msg = ControlMsg::EponMpcp {
                    opcode: epon_proto::MPCP_REGISTER,
                    timestamp,
                    llid: assigned_llid,
                    payload: reg_payload,
                };
                self.hal.send_control(self.pon_port, &reg_msg, 1)?;

                // 立即发首帧单播 GATE 以便 ONU 回送 REGISTER_ACK
                let gate = ControlMsg::EponMpcp {
                    opcode: epon_proto::MPCP_GATE,
                    timestamp: timestamp.wrapping_add(16),
                    llid: assigned_llid,
                    payload: vec![0x01, 0x00, 0x00, 0x04, 0x00],
                };
                self.hal.send_control(self.pon_port, &gate, 1)?;
            }
            epon_proto::MPCP_REGISTER_ACK => {
                let Some(plan) = self
                    .onus
                    .get(&llid)
                    .filter(|o| o.state == OnuState::Ranging)
                    .map(|o| o.plan)
                else {
                    return Ok(());
                };
                if let Some(rec) = self.onus.get_mut(&llid) {
                    rec.state = OnuState::Active;
                    rec.rtt_bits = meta.rtt_bits;
                    rec.eqd = meta.eqd;
                    rec.last_seen_secs = self.now_secs;
                }

                // 放通 EPON LLID 与数据面通道
                self.hal.bind_alloc(self.pon_port, llid, llid, true)?;
                self.hal
                    .bind_gem_ds(self.pon_port, plan.traffic_gem_id, llid, false)?;
                self.hal.bind_gem_route(
                    self.pon_port,
                    plan.traffic_gem_id,
                    GemRoute::EthData,
                )?;
                self.policy.clear_link_alarms_on_recovery(llid);
                self.refresh_bwmap_and_gems()?;

                // 下发 CTC OAM 透明桥接/隔离策略 + 光模块 DDM 查询
                self.send_epon_ctc_provisioning(llid, plan)?;
            }
            epon_proto::MPCP_REPORT => {
                if let Some(rec) = self.onus.get_mut(&llid) {
                    rec.last_seen_secs = self.now_secs;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn send_epon_ctc_provisioning(&self, llid: u16, plan: OnuResourcePlan) -> Result<()> {
        // 1. CTC Set: UNI VLAN 模式（0x00=透明透传, 0x01=PVID 打标）
        let mut vlan_payload = vec![
            epon_proto::CTC_BRANCH_EXT,
            (epon_proto::CTC_LEAF_VLAN_MODE >> 8) as u8,
            (epon_proto::CTC_LEAF_VLAN_MODE & 0xFF) as u8,
        ];
        match plan.bridge_spec.vlan_mode {
            VlanTagMode::Transparent => {
                vlan_payload.push(0x01); // len=1
                vlan_payload.push(0x00); // Transparent
            }
            VlanTagMode::TagPvid { vlan_id, pbit } => {
                let tci: u16 = ((u16::from(pbit) & 0x07) << 13) | (vlan_id & 0x0FFF);
                vlan_payload.push(0x05); // len=5 (mode + TPID + TCI)
                vlan_payload.push(0x01); // Tag mode
                vlan_payload.extend_from_slice(&0x8100u16.to_be_bytes());
                vlan_payload.extend_from_slice(&tci.to_be_bytes());
            }
        }
        self.hal.send_control(
            self.pon_port,
            &ControlMsg::EponCtcOam {
                llid,
                flags: 0x0050,
                ext_opcode: epon_proto::CTC_EXT_SET_REQ,
                payload: vlan_payload,
            },
            1,
        )?;

        // 2. CTC Set: 解锁以太网 UNI 接口（admin_state = 1 解锁）
        self.hal.send_control(
            self.pon_port,
            &ControlMsg::EponCtcOam {
                llid,
                flags: 0x0050,
                ext_opcode: epon_proto::CTC_EXT_SET_REQ,
                payload: vec![
                    epon_proto::CTC_BRANCH_STD,
                    (epon_proto::CTC_LEAF_UNI_ADMIN >> 8) as u8,
                    (epon_proto::CTC_LEAF_UNI_ADMIN & 0xFF) as u8,
                    0x01,
                    0x01,
                ],
            },
            1,
        )?;

        // 3. 若处于监控隔离模式，下发 CTC 端口防环/隔离属性
        if self.policy.client_isolate_enabled() {
            self.hal.send_control(
                self.pon_port,
                &ControlMsg::EponCtcOam {
                    llid,
                    flags: 0x0050,
                    ext_opcode: epon_proto::CTC_EXT_SET_REQ,
                    payload: vec![
                        epon_proto::CTC_BRANCH_EXT,
                        (epon_proto::CTC_LEAF_PORT_ISOLATE >> 8) as u8,
                        (epon_proto::CTC_LEAF_PORT_ISOLATE & 0xFF) as u8,
                        0x01,
                        0x01,
                    ],
                },
                1,
            )?;
        }

        // 4. CTC Get: 请求光模块 DDM (0xC7 / 0x0005)
        self.hal.send_control(
            self.pon_port,
            &ControlMsg::EponCtcOam {
                llid,
                flags: 0x0050,
                ext_opcode: epon_proto::CTC_EXT_GET_REQ,
                payload: vec![
                    epon_proto::CTC_BRANCH_EXT,
                    (epon_proto::CTC_LEAF_OPTICAL_DDM >> 8) as u8,
                    (epon_proto::CTC_LEAF_OPTICAL_DDM & 0xFF) as u8,
                ],
            },
            1,
        )?;
        Ok(())
    }

    fn handle_epon_ctc_oam(
        &mut self,
        llid: u16,
        flags: u16,
        ext_opcode: u8,
        payload: &[u8],
        summary: &mut TickSummary,
    ) -> Result<()> {
        if (flags & epon_proto::OAM_FLAG_DYING_GASP) != 0 {
            if let Some(alarm) = self.report_dying_gasp(llid)? {
                summary.offline_cleaned.push(llid);
                summary.alarms_raised.push(alarm);
            }
            return Ok(());
        }
        if (flags & epon_proto::OAM_FLAG_LINK_FAULT) != 0 {
            if let Some(alarm) = self.report_los(llid)? {
                summary.offline_cleaned.push(llid);
                summary.alarms_raised.push(alarm);
            }
            return Ok(());
        }

        match ext_opcode {
            epon_proto::CTC_EXT_SET_RESP => {
                // payload: [branch, leaf_hi, leaf_lo, status(0x80=OK)]
                if payload.len() >= 4 && payload[3] == 0x80 {
                    let branch = payload[0];
                    let leaf = u16::from_be_bytes([payload[1], payload[2]]);
                    let mut became_provisioned = false;
                    if let Some(rec) = self.onus.get_mut(&llid) {
                        rec.last_seen_secs = self.now_secs;
                        if branch == epon_proto::CTC_BRANCH_EXT
                            && leaf == epon_proto::CTC_LEAF_VLAN_MODE
                        {
                            rec.ctc_vlan_applied = true;
                            rec.provision_steps
                                .push("EPON CTC VLAN 透明桥接策略下发成功".to_string());
                        }
                        if branch == epon_proto::CTC_BRANCH_STD
                            && leaf == epon_proto::CTC_LEAF_UNI_ADMIN
                        {
                            if rec.bridged_unis.is_empty() {
                                rec.bridged_unis.push((UniKind::PptpEth, 0x0001));
                            }
                            if rec.unlocked_unis.is_empty() {
                                rec.unlocked_unis.push((UniKind::PptpEth, 0x0001));
                            }
                            rec.provision_steps
                                .push("EPON CTC UNI 端口解锁成功".to_string());
                        }
                        if rec.ctc_vlan_applied
                            && !rec.unlocked_unis.is_empty()
                            && !matches!(rec.state, OnuState::OmciProvisioned)
                        {
                            rec.state = OnuState::OmciProvisioned;
                            became_provisioned = true;
                        }
                    }
                    if became_provisioned {
                        summary.newly_provisioned.push(llid);
                    }
                }
            }
            epon_proto::CTC_EXT_GET_RESP => {
                // 解析 CTC 0xC7/0x0005 光模块 DDM 10 字节载荷：
                // [branch(0xC7), leaf_hi(0x00), leaf_lo(0x05), width(10),
                //  temp_i16(1/256 C), vcc_u16(0.1 mV), bias_u16(2 uA),
                //  tx_u16(0.1 uW), rx_u16(0.1 uW)]
                if payload.len() >= 14
                    && payload[0] == epon_proto::CTC_BRANCH_EXT
                    && u16::from_be_bytes([payload[1], payload[2]])
                        == epon_proto::CTC_LEAF_OPTICAL_DDM
                {
                    let d = &payload[4..14];
                    let temp_c = f64::from(i16::from_be_bytes([d[0], d[1]])) / 256.0;
                    let vcc_v = f64::from(u16::from_be_bytes([d[2], d[3]])) * 0.0001;
                    let bias_ma = f64::from(u16::from_be_bytes([d[4], d[5]])) * 0.002;
                    let tx_mw = f64::from(u16::from_be_bytes([d[6], d[7]])) * 0.0001;
                    let rx_mw = f64::from(u16::from_be_bytes([d[8], d[9]])) * 0.0001;
                    let tx_dbm = if tx_mw > 0.0 {
                        Some(10.0 * crate::ux3326::pure_log10(tx_mw))
                    } else {
                        None
                    };
                    let rx_dbm = if rx_mw > 0.0 {
                        Some(10.0 * crate::ux3326::pure_log10(rx_mw))
                    } else {
                        None
                    };
                    let diag = AniGOpticalDiag {
                        ani_g_instance: 0x0001,
                        rx_power_dbm: rx_dbm,
                        tx_power_dbm: tx_dbm,
                        bias_current_ma: Some(bias_ma),
                        temperature_c: Some(temp_c),
                        voltage_v: Some(vcc_v),
                    };
                    if let Some(serial_str) = self.onus.get(&llid).map(|o| o.serial_str.clone()) {
                        let raised = self.policy.record_optical_sample(
                            llid,
                            &serial_str,
                            diag,
                            self.now_secs,
                        );
                        summary.optical_polled.push(llid);
                        summary.alarms_raised.extend(raised);
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// 登记任意品牌从光猫（零厂商 OUI/SN 白名单过滤！）；若该序列号曾在线则复用原 ONU-ID。
    fn register_or_reuse_onu(
        &mut self,
        serial_bytes: [u8; 8],
        epon_mac: Option<[u8; 6]>,
    ) -> Result<u16> {
        let family = self.family();
        if let Some(&existing_id) = self.serial_index.get(&serial_bytes) {
            // Re-discovery can arrive without a preceding LOS or Dying_Gasp.
            // Withdraw the old session before issuing a new ranging grant.
            if self.auth.enabled()
                && self
                    .onus
                    .get(&existing_id)
                    .is_some_and(OnuRecord::carries_data)
            {
                self.cleanup_offline_onu(existing_id, OnuState::Offline)?;
            }
            let plan = self.policy.plan_onu_resources(family, existing_id)?;
            if let Some(rec) = self.onus.get_mut(&existing_id) {
                rec.state = OnuState::Discovered;
                if self.auth.enabled() {
                    rec.clear_session();
                }
                rec.plan = plan;
                rec.epon_mac = epon_mac.or(rec.epon_mac);
                rec.last_seen_secs = self.now_secs;
            }
            return Ok(existing_id);
        }

        let max_id: u16 = match family {
            PonFamily::Gpon | PonFamily::GponSym => 127,
            PonFamily::XgPon | PonFamily::XgsPon => 1020,
            PonFamily::Epon1G | PonFamily::Epon10G => 255,
        };

        let mut candidate = self.next_onu_id;
        let mut attempts = 0u16;
        while self.onus.contains_key(&candidate) {
            candidate = if candidate >= max_id { 1 } else { candidate + 1 };
            attempts += 1;
            if attempts > max_id {
                return Err(OltError::Protocol("从光猫编号池已满".to_string()));
            }
        }
        self.next_onu_id = if candidate >= max_id { 1 } else { candidate + 1 };

        let plan = self.policy.plan_onu_resources(family, candidate)?;
        let vendor_oui = format_vendor_oui(&serial_bytes);
        let serial_str = format_serial_string(&serial_bytes);

        self.onus.insert(
            candidate,
            OnuRecord {
                onu_id: candidate,
                serial: OnuSerial(serial_bytes),
                serial_str,
                vendor_oui,
                epon_mac,
                state: OnuState::Discovered,
                auth_status: 0,
                auth_me: None,
                loid: String::new(),
                plan,
                rtt_bits: 0,
                eqd: 0,
                ani_g_instance: 0x8001,
                tcont_instance: None,
                bridged_unis: Vec::new(),
                unlocked_unis: Vec::new(),
                ctc_vlan_applied: false,
                last_seen_secs: self.now_secs,
                provision_steps: Vec::new(),
            },
        );
        self.serial_index.insert(serial_bytes, candidate);
        Ok(candidate)
    }

    fn reprogram_onu_policy(&mut self, onu_id: u16) -> Result<()> {
        let family = self.family();
        let Some((plan, serial_str)) = self
            .onus
            .get(&onu_id)
            .map(|o| (o.plan, o.serial_str.clone()))
        else {
            return Ok(());
        };
        match family {
            PonFamily::Gpon | PonFamily::GponSym | PonFamily::XgPon | PonFamily::XgsPon => {
                self.provision_onu_bridge(onu_id, &serial_str, plan, &mut TickSummary::default())?;
            }
            PonFamily::Epon1G | PonFamily::Epon10G => {
                self.send_epon_ctc_provisioning(onu_id, plan)?;
            }
        }
        Ok(())
    }

    fn deactivate_unresponsive_onu(&mut self, onu_id: u16, summary: &mut TickSummary) -> Result<()> {
        let deactivate = match self.family() {
            PonFamily::Gpon | PonFamily::GponSym => {
                Some(crate::gpon::msg_deactivate_onu_id(onu_id as u8))
            }
            PonFamily::XgPon | PonFamily::XgsPon => Some(ControlMsg::XgponPloam {
                onu_id,
                msg_type: ploam::DS_DEACTIVATE_ONU_ID,
                seq_no: 4,
                body: [0; 36],
                mic: [0; 8],
            }),
            PonFamily::Epon1G | PonFamily::Epon10G => None,
        };
        if let Some(msg) = deactivate {
            self.hal.send_control(self.pon_port, &msg, 3)?;
        }
        self.cleanup_offline_onu(onu_id, OnuState::Offline)?;
        summary.offline_cleaned.push(onu_id);
        Ok(())
    }

    /// 掉线清理：撤回硬件 Alloc/GEM 路由表、刷新 BWmap 与内核 `fttr_gem_list`。
    fn cleanup_offline_onu(&mut self, onu_id: u16, offline_state: OnuState) -> Result<()> {
        let Some(plan) = self.onus.get(&onu_id).map(|o| o.plan) else {
            return Ok(());
        };
        if let Some(rec) = self.onus.get_mut(&onu_id) {
            rec.state = offline_state;
            if self.auth.enabled() {
                rec.clear_session();
            }
            rec.last_seen_secs = self.now_secs;
        }
        let family = self.family();
        if !matches!(family, PonFamily::Epon1G | PonFamily::Epon10G) {
            self.hal.bind_alloc(self.pon_port, onu_id, onu_id, false)?;
            self.hal
                .bind_gem_route(self.pon_port, plan.omci_gem_id, GemRoute::Drop)?;
        }
        self.block_subscriber(onu_id, plan)?;
        if self.auth.enabled() {
            self.hal.unbind_gem_ds(self.pon_port, plan.omci_gem_id)?;
        }
        self.refresh_bwmap_and_gems()?;
        Ok(())
    }

    /// 按所有在线从光猫重算并下发 BWmap/GATE 授权表，同时同步活跃 GEM 至内核 `fttr_gem_list`。
    fn refresh_bwmap_and_gems(&self) -> Result<()> {
        let family = self.family();
        let mut grants = Vec::new();
        let mut active_gems = Vec::new();
        let mut cursor: u32 = 128; // 留出帧头保护间隔
        let guard_gap: u32 = 64;

        let default_data_grant: u32 = match family {
            PonFamily::Gpon => 1024,
            PonFamily::GponSym | PonFamily::XgPon => 2048,
            PonFamily::XgsPon => 4096,
            PonFamily::Epon1G => 1024,
            PonFamily::Epon10G => 4096,
        };
        let data_grant = self.policy.grant_size_bytes(family, default_data_grant);

        for onu in self.onus.values() {
            if onu.state == OnuState::AuthPending {
                // A standalone OMCC allocation must also terminate its burst.
                grants.push(GrantEntry {
                    alloc_or_llid: onu.onu_id,
                    start_time: cursor,
                    grant_size: 192,
                    flags: grant_flags::FIRST_OF_BURST
                        | grant_flags::LAST_OF_BURST
                        | grant_flags::PLOAM_EN
                        | grant_flags::DBR_EN,
                });
                cursor = cursor.saturating_add(192 + guard_gap);
                continue;
            }
            if !onu.carries_data() {
                continue;
            }
            active_gems.push(onu.plan.traffic_gem_id);
            match family {
                PonFamily::Gpon | PonFamily::GponSym | PonFamily::XgPon | PonFamily::XgsPon => {
                    // 默认 OMCI / PLOAM 授权
                    let omci_size = 192u32;
                    grants.push(GrantEntry {
                        alloc_or_llid: onu.onu_id,
                        start_time: cursor,
                        grant_size: omci_size,
                        flags: grant_flags::FIRST_OF_BURST
                            | grant_flags::PLOAM_EN
                            | grant_flags::DBR_EN,
                    });
                    cursor = cursor.saturating_add(omci_size + 16);

                    // 业务 T-CONT 数据授权
                    grants.push(GrantEntry {
                        alloc_or_llid: onu.plan.alloc_id,
                        start_time: cursor,
                        grant_size: data_grant,
                        flags: grant_flags::LAST_OF_BURST | grant_flags::DBR_EN,
                    });
                    cursor = cursor.saturating_add(data_grant + guard_gap);
                }
                PonFamily::Epon1G | PonFamily::Epon10G => {
                    grants.push(GrantEntry {
                        alloc_or_llid: onu.onu_id,
                        start_time: cursor,
                        grant_size: data_grant,
                        flags: grant_flags::FIRST_OF_BURST | grant_flags::LAST_OF_BURST,
                    });
                    cursor = cursor.saturating_add(data_grant + guard_gap);
                }
            }
        }

        if let Some(last) = grants.last_mut() {
            last.flags |= grant_flags::END_OF_FRAME | grant_flags::END_OF_MAP;
        }
        if self.auth.enabled() && family.is_gpon() && active_gems.is_empty() {
            for gem in [GPON_MULTICAST_GEM_ID, GPON_BROADCAST_GEM_ID] {
                self.hal
                    .bind_gem_route(self.pon_port, gem, GemRoute::Drop)?;
            }
        }
        self.hal.program_bwmap(self.pon_port, &grants)?;
        self.policy.sync_active_gems(&active_gems)
    }
}

fn compute_effective_eqd(meta: &RangingMeta, family: PonFamily) -> u32 {
    if meta.eqd > 0 {
        return meta.eqd;
    }
    let frame_bits: u32 = match family {
        PonFamily::Gpon | PonFamily::GponSym => 19_440 * 8,
        PonFamily::XgPon => 38_880 * 8,
        PonFamily::XgsPon => 155_520 * 8,
        PonFamily::Epon1G | PonFamily::Epon10G => 0,
    };
    if frame_bits == 0 {
        return 0;
    }
    let target_eqd = frame_bits.saturating_mul(2);
    target_eqd.saturating_sub(meta.rtt_bits)
}

fn synthesize_epon_serial(mac: [u8; 6], payload: &[u8]) -> [u8; 8] {
    // 若 REGISTER_REQ 扩展载荷携带 4 字节 ASCII 厂商标识（仿真或扩展 OAM），优先拼装便于统一展示；
    // 否则按 [b'E', b'P', mac[0..6]] 生成唯一 8 字节标识，绝不做任何 OUI 白名单过滤。
    if payload.len() >= 10
        && payload[6..10]
            .iter()
            .all(|&b| b.is_ascii_alphanumeric())
    {
        return [
            payload[6],
            payload[7],
            payload[8],
            payload[9],
            mac[2],
            mac[3],
            mac[4],
            mac[5],
        ];
    }
    [b'E', b'P', mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]]
}

pub fn format_vendor_oui(sn: &[u8; 8]) -> String {
    if sn[0..4].iter().all(|&b| b.is_ascii_graphic()) {
        String::from_utf8_lossy(&sn[0..4]).into_owned()
    } else {
        format!("{:02X}{:02X}{:02X}{:02X}", sn[0], sn[1], sn[2], sn[3])
    }
}

pub fn format_serial_string(sn: &[u8; 8]) -> String {
    let oui = format_vendor_oui(sn);
    format!(
        "{}{:02X}{:02X}{:02X}{:02X}",
        oui, sn[4], sn[5], sn[6], sn[7]
    )
}

pub fn parse_pon_family(s: &str) -> Result<PonFamily> {
    match s.trim().to_ascii_lowercase().as_str() {
        "gpon" => Ok(PonFamily::Gpon),
        "gpon-sym" | "gponsym" | "gpon_sym" => Ok(PonFamily::GponSym),
        "xgpon" | "xg-pon" => Ok(PonFamily::XgPon),
        "xgspon" | "xgs-pon" => Ok(PonFamily::XgsPon),
        "epon" | "epon-1g" | "1g-epon" | "epon1g" => Ok(PonFamily::Epon1G),
        "10gepon" | "epon-10g" | "10g-epon" | "epon10g" => Ok(PonFamily::Epon10G),
        other => Err(OltError::InvalidArg(format!(
            "不支持的 PON 制式 '{}'，可选: gpon, gpon-sym, xgpon, xgspon, epon, 10gepon",
            other
        ))),
    }
}

pub fn family_code(f: PonFamily) -> &'static str {
    match f {
        PonFamily::Gpon => "gpon",
        PonFamily::GponSym => "gpon-sym",
        PonFamily::XgPon => "xgpon",
        PonFamily::XgsPon => "xgspon",
        PonFamily::Epon1G => "epon1g",
        PonFamily::Epon10G => "epon10g",
    }
}

pub fn family_label_zh(f: PonFamily) -> &'static str {
    match f {
        PonFamily::Gpon => "GPON（2.5G下行 / 1.25G上行）",
        PonFamily::GponSym => "对称 GPON（2.5G下行 / 2.5G上行）",
        PonFamily::XgPon => "XG-PON（10G下行 / 2.5G上行）",
        PonFamily::XgsPon => "XGS-PON（10G下行 / 10G上行）",
        PonFamily::Epon1G => "1G-EPON（千兆对称）",
        PonFamily::Epon10G => "10G-EPON（万兆光接入）",
    }
}

pub fn onu_state_label_zh(s: &OnuState) -> &'static str {
    match s {
        OnuState::Offline => "离线",
        OnuState::Discovered => "已发现",
        OnuState::Ranging => "测距中",
        OnuState::AuthPending => "认证中",
        OnuState::Authenticated => "已认证",
        OnuState::Rejected => "认证未通过",
        OnuState::Active => "光路已激活",
        OnuState::OmciProvisioned => "桥接业务已下发",
        OnuState::Los => "光路断纤（LOS）",
        OnuState::DyingGasp => "远端掉电（Dying Gasp）",
    }
}

/// 格式化 `OltError` 为干净中文说明。
pub fn format_olt_error_zh(err: &OltError) -> String {
    match err {
        OltError::Io(m) => format!("系统输入输出错误: {}", m),
        OltError::Bus(m) => format!("总线通信异常: {}", m),
        OltError::Timeout(m) => format!("操作超时: {}", m),
        OltError::SafetyInterlock(m) => format!("光功率安全联锁拦截: {}", m),
        OltError::Protocol(m) => format!("协议交互异常: {}", m),
        OltError::InvalidArg(m) => format!("参数无效: {}", m),
    }
}

/// Formats a [`Ux3326DiagSnapshot`] into the exact `diag` / `status["光模块"]` JSON contract.
pub fn format_ux3326_diag_json(snap: &Ux3326DiagSnapshot) -> String {
    // A stand-alone diagnostic snapshot has no interlock readback proving OFF.
    format_diag_with_state(snap, snap.laser_on.then_some(true))
}

fn format_diag_with_state(snap: &Ux3326DiagSnapshot, laser_state: Option<bool>) -> String {
    let mut j = JsonWriter::new();
    j.begin_obj();
    j.kv_str("光模块型号", snap.model);
    j.kv_bool("硬件就绪", snap.hw_ready);
    j.kv_bool("gpio6已释放", snap.gpio6_released);
    j.kv_bool("初始化校验通过", snap.init_verified);
    j.kv_bool("掉电复位告警", snap.brownout_alarm);
    j.kv_opt_bool("激光已开启", laser_state);
    j.kv_bool("标定已加载", snap.cal_loaded);
    j.kv_opt_f64("发射光功率dBm", snap.tx_power_dbm);
    j.kv_opt_f64("接收光功率dBm", snap.rx_power_dbm);
    j.kv_opt_f64("偏置电流mA", snap.bias_ma);
    j.kv_opt_f64("供电电压V", snap.vcc_v);
    j.kv_opt_f64("模块温度C", snap.temp_c);
    j.kv_str("光衰告警级别", snap.alarm_level.label_zh());
    j.end_obj();
    j.finish()
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn current_unix_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// Returns the sibling discovery IPC request path for `state_file`.
pub fn serve_discover_req_path(state_file: &Path) -> PathBuf {
    state_file.with_file_name("discover.req")
}

/// Returns the sibling discovery IPC response path for `state_file`.
pub fn serve_discover_resp_path(state_file: &Path) -> PathBuf {
    state_file.with_file_name("discover.resp")
}

/// Returns the sibling fault-record path for `state_file`.
pub fn serve_fault_file_path(state_file: &Path) -> PathBuf {
    state_file.with_file_name("fault.json")
}

/// Removes active `serve` state & IPC files cleanly on every exit path.
pub fn cleanup_serve_runtime_files(state_file: &Path) {
    let _ = fs::remove_file(state_file);
    let _ = fs::remove_file(serve_discover_req_path(state_file));
    let _ = fs::remove_file(state_file.with_file_name("discover.active"));
    let _ = fs::remove_file(serve_discover_resp_path(state_file));
    if let Some(name) = state_file.file_name().and_then(|n| n.to_str()) {
        let _ = fs::remove_file(state_file.with_file_name(format!("{name}.tmp")));
        let _ = fs::remove_file(
            state_file.with_file_name(format!(".{name}.tmp.{}", std::process::id())),
        );
    }
}

/// Atomically writes a fault record next to `state_file` so LuCI/rpcd distinguishes `failed`
/// from cleanly `stopped`.
pub fn write_serve_fault_file(state_file: &Path, reason: &str) {
    let mut j = JsonWriter::new();
    j.begin_obj();
    j.kv_bool("failed", true);
    j.kv_str("error", reason);
    j.kv_u64("updated_at", current_unix_secs());
    j.end_obj();
    let _ = write_file_atomic(&serve_fault_file_path(state_file), &j.finish());
}

/// Clears any latched fault record next to `state_file`.
pub fn clear_serve_fault_file(state_file: &Path) {
    let _ = fs::remove_file(serve_fault_file_path(state_file));
}

/// Extracts a simple JSON string value for `"key":"value"` (with RFC 8259 unescaping).
fn extract_json_str_field(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{key}\":\"");
    let start = json.find(&needle)? + needle.len();
    let rest = &json[start..];
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => out.push(other),
            },
            other => out.push(other),
        }
    }
    None
}

// Keep a stable inode across snapshots and service restarts. Closing the descriptor
// releases the lock even when a client is killed before consuming its response.
#[cfg(unix)]
fn lock_discovery(state_file: &Path) -> Result<fs::File> {
    use std::os::unix::io::AsRawFd;
    extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }
    let file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(state_file.with_file_name("discover.lock"))?;
    // SAFETY: file owns this live descriptor; flock(LOCK_EX | LOCK_NB) retains no pointers.
    if unsafe { flock(file.as_raw_fd(), 2 | 4) } != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::WouldBlock {
            return Err(err.into());
        }
        return Err(OltError::Protocol("扫描正忙，请稍后重试".to_string()));
    }
    Ok(file)
}

#[cfg(not(unix))]
fn lock_discovery(_state_file: &Path) -> Result<fs::File> {
    Err(OltError::Io("当前系统不支持扫描请求锁".to_string()))
}

/// Forwards an on-demand discovery scan to the single running `zwrt-olt serve` hardware owner.
/// Strictly rejects offline scans (no running `state.json`) and mode mismatches without ever
/// opening SPI/I2C hardware directly.
pub fn forward_discover_to_running_owner(
    state_file: &Path,
    requested_mode: Option<PonFamily>,
    timeout: Duration,
) -> Result<String> {
    let state_raw = fs::read_to_string(state_file).map_err(|_| {
        OltError::SafetyInterlock(
            "下联光口服务未运行，拒绝离线扫描（请先开启下联光口服务）".to_string(),
        )
    })?;
    if !state_raw.contains("\"running\":true") {
        return Err(OltError::SafetyInterlock(
            "下联光口服务当前未处于正常运行状态，拒绝离线扫描".to_string(),
        ));
    }
    if state_raw.contains("\"故障状态\":true") {
        return Err(OltError::SafetyInterlock(
            "下联光口当前处于故障停机态，请先排查故障并重新启动后再扫描".to_string(),
        ));
    }
    if let Some(req_family) = requested_mode {
        if let Some(active_code) = extract_json_str_field(&state_raw, "制式编码") {
            let active_matches = parse_pon_family(&active_code).ok() == Some(req_family);
            if !active_matches {
                let want_code = family_code(req_family);
                return Err(OltError::InvalidArg(format!(
                    "当前运行制式为 {active_code}，与请求的扫描制式 {want_code} 不一致，请先保存并应用切换制式"
                )));
            }
        }
    }

    // Hold the lock until the matching reply has been consumed or the request withdrawn,
    // not just until serve takes the request out of the slot.
    let _lock = lock_discovery(state_file)?;
    let req_id = format!("{}-{}", std::process::id(), current_unix_nanos());
    let req_path = serve_discover_req_path(state_file);
    let resp_path = serve_discover_resp_path(state_file);
    if req_path.try_exists()? {
        return Err(OltError::Protocol("扫描正忙，请稍后重试".to_string()));
    }
    write_file_atomic(&req_path, &format!("{req_id}\n"))?;

    let deadline = Instant::now() + timeout;
    let marker = format!("\"req_id\":\"{req_id}\"");
    while Instant::now() < deadline {
        if let Ok(resp) = fs::read_to_string(&resp_path) {
            if resp.contains(&marker) {
                let _ = fs::remove_file(&resp_path);
                if resp.contains("\"ok\":false") {
                    let msg = extract_json_str_field(&resp, "error")
                        .unwrap_or_else(|| "运行中下联光口服务执行扫描失败".to_string());
                    return Err(OltError::Protocol(msg));
                }
                return Ok(resp);
            }
        }
        thread::sleep(Duration::from_millis(25));
    }
    let _ = fs::remove_file(&req_path);
    Err(OltError::Timeout(
        "等待运行中下联光口服务响应扫描请求超时".to_string(),
    ))
}

/// Atomically writes `content` to `path` via sibling temp file + `rename`.
pub fn write_file_atomic(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state.json");
    let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{}", std::process::id()));
    fs::write(&tmp_path, content)?;
    fs::rename(&tmp_path, path)?;
    Ok(())
}

/// 零外部依赖纯 Rust JSON 构造器（RFC 8259 转义）。
struct JsonWriter {
    buf: String,
    need_comma: Vec<bool>,
}

impl JsonWriter {
    fn new() -> Self {
        Self {
            buf: String::with_capacity(256),
            need_comma: Vec::new(),
        }
    }

    fn before_value(&mut self) {
        if let Some(flag) = self.need_comma.last_mut() {
            if *flag {
                self.buf.push(',');
            } else {
                *flag = true;
            }
        }
    }

    fn begin_obj(&mut self) {
        self.before_value();
        self.buf.push('{');
        self.need_comma.push(false);
    }

    fn end_obj(&mut self) {
        self.need_comma.pop();
        self.buf.push('}');
    }

    fn begin_arr(&mut self) {
        self.before_value();
        self.buf.push('[');
        self.need_comma.push(false);
    }

    fn end_arr(&mut self) {
        self.need_comma.pop();
        self.buf.push(']');
    }

    fn key(&mut self, k: &str) {
        self.before_value();
        self.write_escaped_str(k);
        self.buf.push(':');
        if let Some(flag) = self.need_comma.last_mut() {
            *flag = false;
        }
    }

    fn kv_str(&mut self, k: &str, v: &str) {
        self.key(k);
        self.write_escaped_str(v);
        if let Some(flag) = self.need_comma.last_mut() {
            *flag = true;
        }
    }

    fn kv_u64(&mut self, k: &str, v: u64) {
        self.key(k);
        let _ = write!(self.buf, "{}", v);
        if let Some(flag) = self.need_comma.last_mut() {
            *flag = true;
        }
    }

    fn kv_f64(&mut self, k: &str, v: f64) {
        self.key(k);
        if v.is_finite() {
            let _ = write!(self.buf, "{:.2}", v);
        } else {
            self.buf.push_str("null");
        }
        if let Some(flag) = self.need_comma.last_mut() {
            *flag = true;
        }
    }

    fn kv_opt_f64(&mut self, k: &str, v: Option<f64>) {
        self.key(k);
        match v {
            Some(val) if val.is_finite() => {
                let _ = write!(self.buf, "{:.2}", val);
            }
            _ => {
                self.buf.push_str("null");
            }
        }
        if let Some(flag) = self.need_comma.last_mut() {
            *flag = true;
        }
    }

    fn kv_raw_json(&mut self, k: &str, raw: &str) {
        self.key(k);
        self.buf.push_str(raw);
        if let Some(flag) = self.need_comma.last_mut() {
            *flag = true;
        }
    }

    fn kv_opt_bool(&mut self, k: &str, v: Option<bool>) {
        match v {
            Some(v) => self.kv_bool(k, v),
            None => self.kv_raw_json(k, "null"),
        }
    }

    fn kv_bool(&mut self, k: &str, v: bool) {
        self.key(k);
        self.buf.push_str(if v { "true" } else { "false" });
        if let Some(flag) = self.need_comma.last_mut() {
            *flag = true;
        }
    }

    fn write_escaped_str(&mut self, s: &str) {
        self.buf.push('"');
        for ch in s.chars() {
            match ch {
                '"' => self.buf.push_str("\\\""),
                '\\' => self.buf.push_str("\\\\"),
                '\n' => self.buf.push_str("\\n"),
                '\r' => self.buf.push_str("\\r"),
                '\t' => self.buf.push_str("\\t"),
                c if (c as u32) < 0x20 => {
                    let _ = write!(self.buf, "\\u{:04x}", c as u32);
                }
                c => self.buf.push(c),
            }
        }
        self.buf.push('"');
    }

    fn finish(self) -> String {
        self.buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::{InMemoryBus, LaserSafetyGuard, MockUx3326I2c};
    use crate::gpon::{gpon_ploam_to_words, ploamu, GponMacHal};
    use crate::policy::MemoryFttrSysfs;
    use crate::regs::GponPloamuInfo;
    use crate::ux3326::{
        Ux3326Calibration, UX3326S_CNT_PAGE81, UX3326S_CNT_PAGE82, UX3326S_CNT_PAGE83,
        UX3326S_CNT_PAGE84, UX3326S_CNT_PAGE85, UX3326S_LEN_LOWER_A2, UX3326S_LEN_PAGE80,
        UX3326S_REG_CALIB_COEFF_START,
    };

    struct DummyOmci;
    impl OmciTransport for DummyOmci {
        fn exchange(&self, _family: PonFamily, _onu_id: u16, _tx_omci: &[u8]) -> Result<Vec<u8>> {
            Err(OltError::Timeout("测试桩无远端 OMCI".to_string()))
        }
    }

    struct SharedLed(Arc<MemoryPonLedController>);
    impl PonLedController for SharedLed {
        fn is_muted(&self) -> bool {
            self.0.is_muted()
        }
        fn set_brightness(&self, on: bool) -> Result<()> {
            self.0.set_brightness(on)
        }
    }

    fn make_test_cal() -> Ux3326Calibration {
        let mut lower_a2 = [0x22u8; UX3326S_LEN_LOWER_A2];
        lower_a2[UX3326S_REG_CALIB_COEFF_START as usize] = 0x5a;
        lower_a2[UX3326S_REG_CALIB_COEFF_START as usize + 39] = 0xa5;
        let mut page80 = [0x33u8; UX3326S_LEN_PAGE80];
        page80[0x10] = 0x40;
        let p81 = [0x155u16; UX3326S_CNT_PAGE81];
        let p82 = [0x2aau16; UX3326S_CNT_PAGE82];
        let p83 = [0x099u16; UX3326S_CNT_PAGE83];
        let p84 = [0x301u16; UX3326S_CNT_PAGE84];
        let p85 = [0x15u8; UX3326S_CNT_PAGE85];
        let blob = Ux3326Calibration::build_5744_blob(&lower_a2, &page80, &p81, &p82, &p83, &p84, &p85);
        Ux3326Calibration::parse_5744(&blob).unwrap()
    }

    #[test]
    fn cli_parser_supports_diag_laser_off_serve_and_epon_aliases() {
        assert_eq!(parse_cli_command(&["diag"]).unwrap(), CliCommand::Diag);
        assert_eq!(
            parse_cli_command(&["laser-off"]).unwrap(),
            CliCommand::LaserOff
        );
        assert_eq!(parse_pon_family("epon-1g").unwrap(), PonFamily::Epon1G);
        assert_eq!(parse_pon_family("epon-10g").unwrap(), PonFamily::Epon10G);

        let cmd = parse_cli_command(&[
            "serve",
            "--auth-config",
            "/tmp/test-auth.conf",
            "--state-file",
            "/tmp/test-olt.json",
            "--policy",
            "surveillance",
            "--isolate",
            "on",
            "--enable-laser",
        ])
        .unwrap();
        assert_eq!(
            cmd,
            CliCommand::Serve(ServeOptions {
                state_file: PathBuf::from("/tmp/test-olt.json"),
                auth_config: Some(PathBuf::from("/tmp/test-auth.conf")),
                policy_mode: BusinessMode::SurveillanceIsolated,
                isolate_override: Some(true),
                enable_laser: true,
            })
        );
    }

    #[test]
    fn fast_150ms_ranging_poll_and_led_mute_coordination() {
        let spi = Arc::new(InMemoryBus::new_zx279201());
        let i2c = Arc::new(MockUx3326I2c::with_gpio6_bus(spi.clone()));
        i2c.seed_ddm_6d([0x28, 0x80, 0x80, 0xe8, 0x18, 0x6a, 0x4e, 0x20, 0x00, 0x64]);
        let guard = LaserSafetyGuard::arm(spi.clone(), 0, None, None).unwrap();
        let xcvr = Ux3326Transceiver::new(i2c.clone(), Some(make_test_cal()))
            .with_sleep_enabled(false);
        spi.set_laser_allowed(true);
        let hal = Box::new(GponMacHal::new(spi.clone(), PonFamily::Gpon).unwrap());
        let policy = MonitoringPolicy::new(
            PolicyConfig::transparent(),
            Box::new(MemoryFttrSysfs::new()),
        );
        let led_ref = Arc::new(MemoryPonLedController::new());
        let mut engine = OltEngine::new(0, hal, Box::new(DummyOmci), policy)
            .with_ux3326(xcvr, Some(spi.clone()))
            .with_safety_guard(guard)
            .with_led_controller(Box::new(SharedLed(led_ref.clone())));

        // Before start (laser off) -> 10s slow interval
        assert_eq!(engine.recommended_poll_interval_ms(), IDLE_POLL_SLOW_MS);

        engine.start(true).unwrap();
        // Inject an unassigned ONU Serial_Number_ONU -> engine moves it to Ranging (O4)
        let sn = [b'Z', b'T', b'E', b'G', 0x11, 0x22, 0x33, 0x44];
        let mut data = [0u8; 10];
        data[..8].copy_from_slice(&sn);
        let words = gpon_ploam_to_words(0xff, ploamu::SERIAL_NUMBER_ONU, data);
        let (f3, f4, f5) = GponPloamuInfo {
            expected_frame: 0,
            actual_frame: 1,
            expected_start: 100,
            actual_sstart: 108,
            up_ds_sn: true,
            ..Default::default()
        }
        .encode();
        let frame = crate::bus::SimulatedGponPloamRx {
            data0: words[0],
            data1: words[1],
            data2: words[2],
            info3: f3,
            info4: f4,
            info5: f5,
        };
        // A corrupt upstream message must not prevent the next ONU from ranging.
        let bad = GponPloamuInfo { crc_error: true, ..Default::default() };
        spi.push_gpon_ploamu(0, crate::bus::SimulatedGponPloamRx {
            info3: bad.encode().0,
            ..frame
        });
        spi.push_gpon_ploamu(0, frame);

        let (summary, next_ms) = engine.ranging_step(10).unwrap();
        assert_eq!(summary.newly_discovered.len(), 1);
        assert!(engine.has_ranging_onus());
        assert_eq!(next_ms, FAST_RANGING_POLL_MS);
        assert_eq!(FAST_RANGING_POLL_MS, 150);

        // Simulate ONU transitioning to Active and test `/var/run/zte-leds-muted` LED behavior:
        let onu_id = summary.newly_discovered[0];
        engine.onus.get_mut(&onu_id).unwrap().state = OnuState::Active;
        // 1. Muted = true -> MUST NOT light or overwrite PON LED!
        led_ref.set_muted(true);
        let writes_before = led_ref.write_count();
        engine.sync_pon_led();
        assert_eq!(led_ref.write_count(), writes_before);
        assert!(!led_ref.brightness());

        // 2. Unmute -> immediately lights PON LED because laser_on && online_onu_count > 0
        led_ref.set_muted(false);
        engine.sync_pon_led();
        assert!(led_ref.brightness());
        let writes_after_on = led_ref.write_count();
        // Repeat sync without state change -> zero redundant writes
        engine.sync_pon_led();
        assert_eq!(led_ref.write_count(), writes_after_on);

        // 3. Re-mute while lit -> must NOT overwrite existing LED state
        led_ref.set_muted(true);
        engine.sync_pon_led();
        assert_eq!(led_ref.write_count(), writes_after_on);

        // 4. Test real file-backed LinuxPonLedController with temp files
        let dir = std::env::temp_dir().join(format!("zwrt_olt_led_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mute_file = dir.join("zte-leds-muted");
        let led_file = dir.join("brightness");
        fs::write(&led_file, "0").unwrap();
        fs::write(&mute_file, "1").unwrap();

        let linux_led = LinuxPonLedController::new(&mute_file, &led_file);
        assert!(linux_led.is_muted());
        let mut engine2 = OltEngine::new(
            0,
            Box::new(GponMacHal::new(spi.clone(), PonFamily::Gpon).unwrap()),
            Box::new(DummyOmci),
            MonitoringPolicy::new(
                PolicyConfig::transparent(),
                Box::new(MemoryFttrSysfs::new()),
            ),
        )
        .with_led_controller(Box::new(linux_led));
        engine2.laser_enabled = true;
        engine2.onus.insert(
            1,
            engine.onus.get(&onu_id).unwrap().clone(),
        );
        // Muted file exists -> brightness stays untouched ("0")
        engine2.sync_pon_led();
        assert_eq!(fs::read_to_string(&led_file).unwrap(), "0");
        // Remove mute file -> brightness updates to "1"
        fs::remove_file(&mute_file).unwrap();
        engine2.sync_pon_led();
        assert_eq!(fs::read_to_string(&led_file).unwrap(), "1");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn diag_status_laser_off_and_serve_lifecycle_json_contracts() {
        let spi = Arc::new(InMemoryBus::new_zx279201());
        let i2c = Arc::new(MockUx3326I2c::with_gpio6_bus(spi.clone()));
        // Real SFF-8472 DDM @ 0x6D..=0x76: +40.50 C, 3.30 V, 12.50 mA, +3.01 dBm, -20.00 dBm
        i2c.seed_ddm_6d([0x28, 0x80, 0x80, 0xe8, 0x18, 0x6a, 0x4e, 0x20, 0x00, 0x64]);

        let guard = LaserSafetyGuard::arm(spi.clone(), 0, None, None).unwrap();
        let xcvr = Ux3326Transceiver::new(i2c.clone(), Some(make_test_cal()))
            .with_sleep_enabled(false);
        let hal = Box::new(GponMacHal::new(spi.clone(), PonFamily::Gpon).unwrap());
        let policy = MonitoringPolicy::new(
            PolicyConfig::transparent(),
            Box::new(MemoryFttrSysfs::new()),
        );
        let mut engine = OltEngine::new(0, hal, Box::new(DummyOmci), policy)
            .with_ux3326(xcvr, Some(spi.clone()))
            .with_safety_guard(guard);

        // Before start (GPIO6 low, hardware in reset): diag degrades cleanly with null metrics
        let diag_cold = engine.execute_cli(&["diag"]).unwrap();
        assert!(diag_cold.contains("\"光模块型号\":\"UX3326S\""));
        assert!(diag_cold.contains("\"硬件就绪\":false"));
        assert!(diag_cold.contains("\"gpio6已释放\":false"));
        assert!(diag_cold.contains("\"发射光功率dBm\":null"));
        assert!(diag_cold.contains("\"光衰告警级别\":\"未知\""));

        // Unlock laser & start -> GPIO6 released, 5744B pages verified, live DDM present in diag & status
        spi.set_laser_allowed(true);
        engine.start(true).unwrap();

        let diag_live = engine.execute_cli(&["diag"]).unwrap();
        assert!(diag_live.contains("\"光模块型号\":\"UX3326S\""));
        assert!(diag_live.contains("\"硬件就绪\":true"));
        assert!(diag_live.contains("\"gpio6已释放\":true"));
        assert!(diag_live.contains("\"初始化校验通过\":true"));
        assert!(diag_live.contains("\"掉电复位告警\":false"));
        assert!(diag_live.contains("\"激光已开启\":true"));
        assert!(diag_live.contains("\"标定已加载\":true"));
        assert!(diag_live.contains("\"发射光功率dBm\":3.01"));
        assert!(diag_live.contains("\"接收光功率dBm\":-20.00"));
        assert!(diag_live.contains("\"偏置电流mA\":12.50"));
        assert!(diag_live.contains("\"供电电压V\":3.30"));
        assert!(diag_live.contains("\"模块温度C\":40.50"));
        assert!(diag_live.contains("\"光衰告警级别\":\"正常\""));

        let status = engine.execute_cli(&["status"]).unwrap();
        assert!(status.contains("\"制式编码\":\"gpon\""));
        assert!(status.contains("\"下行激光已开启\":true"));
        assert!(status.contains("\"光模块\":{\"光模块型号\":\"UX3326S\""));
        assert!(status.contains("\"发射光功率dBm\":3.01"));

        // Run 1-tick serve loop into temp state file -> verifies atomic JSON & cleanup + GPIO6 reset!
        let state_path = std::env::temp_dir().join(format!(
            "zwrt_olt_serve_state_{}.json",
            std::process::id()
        ));
        let _ = fs::remove_file(&state_path);
        let snapshot_before_exit = engine.serve_state_json(true, 1_734_250_000);
        assert!(snapshot_before_exit.contains("\"running\":true"));
        assert!(snapshot_before_exit.contains(&format!("\"pid\":{},", std::process::id())));
        assert!(snapshot_before_exit.contains("\"status\":{"));
        assert!(snapshot_before_exit.contains("\"onus\":{"));
        assert!(snapshot_before_exit.contains("\"alarms\":{"));
        assert!(snapshot_before_exit.contains("\"diag\":{"));
        assert!(snapshot_before_exit.contains("\"policy\":{"));
        assert!(snapshot_before_exit.contains("\"updated_at\":1734250000"));

        let opts = ServeOptions {
            auth_config: None,
            state_file: state_path.clone(),
            policy_mode: BusinessMode::SurveillanceIsolated,
            isolate_override: Some(true),
            enable_laser: true,
        };
        let stop_flag = AtomicBool::new(false);
        engine.run_serve_loop(&opts, &stop_flag, Some(1)).unwrap();

        // After serve loop exits: state file cleaned up, GPON/10G TX disabled, GPIO6 pulled LOW!
        assert!(!state_path.exists());
        assert_eq!(spi.peek_reg(gpon_reg::GDTX_TX_CFG) & 0x03, 0x01);
        assert_eq!(spi.peek_reg(xgpon_reg::XGDTX_TX_CFG) & 0x03, 0x01);
        assert_eq!(
            spi.peek_reg(top::REG_GPIO_DIR_OUT) & top::GPIO6_UX3326_RST_N_BIT,
            0
        );

        // Only a confirmed kernel readback can turn shutdown into an OFF report.
        assert!(engine.execute_cli(&["laser-off"]).is_err());
        fs::write(&state_path, "tx_disable=1 laser_allowed=0\n").unwrap();
        let guard = engine.safety_guard.take().unwrap();
        engine.safety_guard = Some(guard.with_fttr_status_path(Some(state_path.clone())));
        assert!(engine.execute_cli(&["laser-off"]).is_err());
        fs::write(&state_path, "tx_disable=1 laser_allowed=0 bob_reset_n=1\n").unwrap();
        assert!(engine.execute_cli(&["laser-off"]).is_err());
        fs::write(&state_path, "tx_disable=1 laser_allowed=0 bob_reset_n=0\n").unwrap();
        let loff = engine.execute_cli(&["laser-off"]).unwrap();
        assert!(loff.contains("\"操作\":\"安全关光\""));
        assert!(loff.contains("\"下行激光已开启\":false"));
        assert!(loff.contains("\"gpio6已释放\":false"));
        fs::remove_file(&state_path).unwrap();
    }

    #[test]
    fn start_refuses_to_lie_when_sysfs_laser_allowed_is_zero_and_fails_safe_off() {
        let spi = Arc::new(InMemoryBus::new_zx279201());
        let i2c = Arc::new(MockUx3326I2c::with_gpio6_bus(spi.clone()));
        i2c.seed_ddm_6d([0x28, 0x80, 0x80, 0xe8, 0x18, 0x6a, 0x4e, 0x20, 0x00, 0x64]);

        let dir = std::env::temp_dir().join(format!(
            "zwrt_olt_daemon_interlock_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let ctrl_path = dir.join("fttr_ctrl");
        let status_path = dir.join("fttr_status");
        // Kernel still reports laser_allowed=0 (tx_disable=1)
        fs::write(
            &status_path,
            "ready=1 chip_id=0x201d0000 pon_abs=0 bob_reset_n=1 tx_disable=1 fttr_ctrl_en=1 pon_configured=1 compat_active=1 laser_allowed=0\n",
        )
        .unwrap();

        let guard = LaserSafetyGuard::arm(spi.clone(), 0, Some(ctrl_path.clone()), None)
            .unwrap()
            .with_fttr_status_path(Some(status_path.clone()));
        guard.enable_fttr_ctrl().unwrap();
        assert!(!spi.is_laser_allowed());

        let xcvr = Ux3326Transceiver::new(i2c.clone(), Some(make_test_cal()))
            .with_sleep_enabled(false)
            .with_fttr_sysfs(Some(ctrl_path.clone()), Some(status_path.clone()));
        let hal = Box::new(GponMacHal::new(spi.clone(), PonFamily::Gpon).unwrap());
        let policy = MonitoringPolicy::new(
            PolicyConfig::transparent(),
            Box::new(MemoryFttrSysfs::new()),
        );
        let mut engine = OltEngine::new(0, hal, Box::new(DummyOmci), policy)
            .with_ux3326(xcvr, Some(spi.clone()))
            .with_safety_guard(guard);

        // Starting with enable_laser=true MUST FAIL because fttr_status still has laser_allowed=0!
        let err = engine.start(true).unwrap_err();
        assert!(matches!(err, OltError::SafetyInterlock(_)));
        assert!(!engine.is_laser_enabled());
        assert!(!engine.is_initialized());
        assert!(!spi.is_laser_allowed());
        assert_eq!(spi.peek_reg(gpon_reg::GDTX_TX_CFG) & 0x03, 0x01);
        assert_eq!(
            spi.peek_reg(top::REG_GPIO_DIR_OUT) & top::GPIO6_UX3326_RST_N_BIT,
            0
        );
        assert_eq!(fs::read_to_string(&ctrl_path).unwrap(), "disable=1\n");

        // status_json MUST NEVER falsely report laser enabled!
        let status = engine.status_json();
        assert!(status.contains("\"下行激光已开启\":false"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_shutdown_never_reports_off_while_permission_is_asserted() {
        let spi = Arc::new(InMemoryBus::new_zx279201());
        let path = std::env::temp_dir().join(format!("zwrt_olt_stuck_{}", std::process::id()));
        let guard = LaserSafetyGuard::arm(spi.clone(), 0, None, None)
            .unwrap()
            .with_fttr_status_path(Some(path.clone()));
        let hal = Box::new(GponMacHal::new(spi.clone(), PonFamily::Gpon).unwrap());
        let policy = MonitoringPolicy::new(
            PolicyConfig::transparent(),
            Box::new(MemoryFttrSysfs::new()),
        );
        let xcvr = Ux3326Transceiver::new(
            Arc::new(MockUx3326I2c::with_gpio6_bus(spi.clone())),
            Some(make_test_cal()),
        )
        .with_sleep_enabled(false);
        let mut engine = OltEngine::new(0, hal, Box::new(DummyOmci), policy)
            .with_ux3326(xcvr, Some(spi.clone()))
            .with_safety_guard(guard);
        let active = "ready=1 pon_abs=1 bob_reset_n=1 tx_disable=0 fttr_ctrl_en=1 pon_configured=1 compat_active=1 laser_allowed=1";
        fs::write(&path, active).unwrap();
        spi.set_laser_allowed(true);
        engine.start(true).unwrap();
        assert_eq!(engine.effective_laser_state(), Some(true));
        assert!(engine.stop().is_err());
        assert!(!engine.is_laser_enabled());
        let sfp = active.replace("pon_abs=1", "pon_abs=0");
        for raw in [
            active,
            sfp.as_str(),
            "tx_disable=1 laser_allowed=1",
            "ready=0 read_error=1",
            "read_error=1 tx_disable=1 laser_allowed=0",
            "tx_disable=1 laser_allowed=0 dtx_tx_cfg=0xffffffff",
            "tx_disable=0 laser_allowed=0",
            "tx_disable=1",
            "laser_allowed=0",
        ] {
            fs::write(&path, raw).unwrap();
            let status = engine.serve_state_json(false, 1);
            assert!(status.contains("\"激光状态\":\"unknown\""));
            assert!(status.contains("\"激光状态已知\":false"));
            assert!(status.contains("\"下行激光已开启\":null"));
            assert!(status.contains("\"激光已开启\":null"));
            assert!(!status.contains("\"激光已开启\":false"));
        }
        fs::write(&path, "tx_disable=1 laser_allowed=0").unwrap();
        assert_eq!(engine.effective_laser_state(), Some(false));
        assert!(engine.status_json().contains("\"激光状态\":\"off\""));

        // Passive status/diag commands have the Linux bus but no armed guard.
        engine.safety_guard = None;
        engine.spi_bus = Some(Arc::new(crate::bus::LinuxSpiBus::new(
            path.with_extension("unused"), None, Some(path.clone()),
        )));
        assert_eq!(engine.effective_laser_state(), Some(false));
        fs::remove_file(&path).unwrap();
        assert_eq!(engine.effective_laser_state(), None);
    }

    #[test]
    fn serve_persists_startup_and_loop_errors_with_failed_shutdown() {
        let dir = std::env::temp_dir().join(format!("zwrt_olt_fault_{}", std::process::id()));
        let state = dir.join("state.json");
        // A directory forces the service snapshot rename to fail, not the sibling fault file.
        fs::create_dir_all(&state).unwrap();
        let status = dir.join("fttr_status");
        fs::write(&status, "ready=0 read_error=1\n").unwrap();
        let bus = Arc::new(InMemoryBus::new_zx279201());
        let guard = LaserSafetyGuard::arm(bus.clone(), 0, None, None)
            .unwrap()
            .with_fttr_status_path(Some(status));
        let hal = Box::new(GponMacHal::new(bus.clone(), PonFamily::Gpon).unwrap());
        let policy = MonitoringPolicy::new(
            PolicyConfig::transparent(),
            Box::new(MemoryFttrSysfs::new()),
        );
        let mut engine = OltEngine::new(0, hal, Box::new(DummyOmci), policy)
            .with_spi_bus(bus)
            .with_safety_guard(guard)
            .with_led_controller(Box::new(MemoryPonLedController::new()));
        for (enable_laser, cause) in [(true, "未检测到有效 UX3326S"), (false, "系统 I/O 错误")] {
            let opts = ServeOptions {
                auth_config: None,
                state_file: state.clone(),
                policy_mode: BusinessMode::TransparentBridge,
                isolate_override: None,
                enable_laser,
            };
            let err = engine.run_serve_loop(&opts, &AtomicBool::new(false), Some(1)).unwrap_err();
            let fault = fs::read_to_string(serve_fault_file_path(&state)).unwrap();
            for report in [err.to_string(), fault] {
                assert!(report.contains(cause), "{report}");
                assert!(report.contains("安全关光校验失败"), "{report}");
                assert!(!report.contains("已强制关光"));
            }
            assert_eq!(engine.effective_laser_state(), None);
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn p0_01_start_fails_closed_for_every_missing_prerequisite() {
        // 1. Missing spi_bus / ux3326 / safety_guard
        {
            let spi = Arc::new(InMemoryBus::new_zx279201());
            let hal = Box::new(GponMacHal::new(spi.clone(), PonFamily::Gpon).unwrap());
            let policy = MonitoringPolicy::new(
                PolicyConfig::transparent(),
                Box::new(MemoryFttrSysfs::new()),
            );
            let mut eng = OltEngine::new(0, hal, Box::new(DummyOmci), policy);
            assert!(matches!(eng.start(true), Err(OltError::SafetyInterlock(_))));
            assert!(!eng.is_laser_enabled());
        }

        // 2. Has spi_bus + guard, but missing UX3326S transceiver
        {
            let spi = Arc::new(InMemoryBus::new_zx279201());
            let guard = LaserSafetyGuard::arm(spi.clone(), 0, None, None).unwrap();
            spi.set_laser_allowed(true);
            let hal = Box::new(GponMacHal::new(spi.clone(), PonFamily::Gpon).unwrap());
            let policy = MonitoringPolicy::new(
                PolicyConfig::transparent(),
                Box::new(MemoryFttrSysfs::new()),
            );
            let mut eng = OltEngine::new(0, hal, Box::new(DummyOmci), policy)
                .with_spi_bus(spi.clone())
                .with_safety_guard(guard);
            assert!(matches!(eng.start(true), Err(OltError::SafetyInterlock(_))));
            assert!(!eng.is_laser_enabled());
            assert!(!spi.is_laser_allowed());
        }

        // 3. Has spi_bus + UX3326S with valid cal, but missing LaserSafetyGuard
        {
            let spi = Arc::new(InMemoryBus::new_zx279201());
            let i2c = Arc::new(MockUx3326I2c::with_gpio6_bus(spi.clone()));
            i2c.seed_ddm_6d([0x28, 0x80, 0x80, 0xe8, 0x18, 0x6a, 0x4e, 0x20, 0x00, 0x64]);
            let xcvr = Ux3326Transceiver::new(i2c, Some(make_test_cal())).with_sleep_enabled(false);
            let hal = Box::new(GponMacHal::new(spi.clone(), PonFamily::Gpon).unwrap());
            let policy = MonitoringPolicy::new(
                PolicyConfig::transparent(),
                Box::new(MemoryFttrSysfs::new()),
            );
            let mut eng = OltEngine::new(0, hal, Box::new(DummyOmci), policy)
                .with_ux3326(xcvr, Some(spi.clone()));
            assert!(matches!(eng.start(true), Err(OltError::SafetyInterlock(_))));
            assert!(!eng.is_laser_enabled());
        }

        // 4. Has spi_bus + guard + UX3326S, but missing calibration (None)
        {
            let spi = Arc::new(InMemoryBus::new_zx279201());
            let i2c = Arc::new(MockUx3326I2c::with_gpio6_bus(spi.clone()));
            let guard = LaserSafetyGuard::arm(spi.clone(), 0, None, None).unwrap();
            let xcvr = Ux3326Transceiver::new(i2c, None).with_sleep_enabled(false);
            spi.set_laser_allowed(true);
            let hal = Box::new(GponMacHal::new(spi.clone(), PonFamily::Gpon).unwrap());
            let policy = MonitoringPolicy::new(
                PolicyConfig::transparent(),
                Box::new(MemoryFttrSysfs::new()),
            );
            let mut eng = OltEngine::new(0, hal, Box::new(DummyOmci), policy)
                .with_ux3326(xcvr, Some(spi.clone()))
                .with_safety_guard(guard);
            assert!(matches!(eng.start(true), Err(OltError::SafetyInterlock(_))));
            assert!(!eng.is_laser_enabled());
            assert_eq!(
                spi.peek_reg(top::REG_GPIO_DIR_OUT) & top::GPIO6_UX3326_RST_N_BIT,
                0
            );
        }

        // 5. Unsupported board port > 0
        {
            let spi = Arc::new(InMemoryBus::new_zx279201());
            let hal = Box::new(GponMacHal::new(spi.clone(), PonFamily::Gpon).unwrap());
            let policy = MonitoringPolicy::new(
                PolicyConfig::transparent(),
                Box::new(MemoryFttrSysfs::new()),
            );
            let mut eng = OltEngine::new(1, hal, Box::new(DummyOmci), policy);
            assert!(matches!(eng.start(false), Err(OltError::InvalidArg(_))));
        }
    }

    #[test]
    fn p0_02_runtime_brownout_and_all_ff_transition_to_safe_fault_without_hot_write() {
        let spi = Arc::new(InMemoryBus::new_zx279201());
        let i2c = Arc::new(MockUx3326I2c::with_gpio6_bus(spi.clone()));
        i2c.seed_ddm_6d([0x28, 0x80, 0x80, 0xe8, 0x18, 0x6a, 0x4e, 0x20, 0x00, 0x64]);
        let guard = LaserSafetyGuard::arm(spi.clone(), 0, None, None).unwrap();
        let xcvr = Ux3326Transceiver::new(i2c.clone(), Some(make_test_cal()))
            .with_sleep_enabled(false);
        spi.set_laser_allowed(true);

        let hal = Box::new(GponMacHal::new(spi.clone(), PonFamily::Gpon).unwrap());
        let policy = MonitoringPolicy::new(
            PolicyConfig::transparent(),
            Box::new(MemoryFttrSysfs::new()),
        );
        let mut engine = OltEngine::new(0, hal, Box::new(DummyOmci), policy)
            .with_ux3326(xcvr, Some(spi.clone()))
            .with_safety_guard(guard);

        engine.start(true).unwrap();
        assert!(engine.is_laser_enabled());

        // Case A: Runtime POR brownout -> MUST shut down laser immediately with ZERO hot I2C writes!
        i2c.clear_write_log();
        i2c.inject_full_por_wipe();
        let err = engine.ranging_step(10).unwrap_err();
        assert!(matches!(err, OltError::SafetyInterlock(_)));
        assert!(
            i2c.write_log().is_empty(),
            "runtime fault MUST NOT hot-write UX3326S calibration tables"
        );
        assert!(engine.is_faulted());
        assert!(!engine.is_laser_enabled());
        assert!(!spi.is_laser_allowed());
        assert_eq!(spi.peek_reg(gpon_reg::GDTX_TX_CFG) & 0x03, 0x01);
        assert_eq!(spi.peek_reg(xgpon_reg::XGDTX_TX_CFG) & 0x03, 0x01);
        assert_eq!(
            spi.peek_reg(top::REG_GPIO_DIR_OUT) & top::GPIO6_UX3326_RST_N_BIT,
            0
        );
        let st = engine.status_json();
        assert!(st.contains("\"故障状态\":true"));
        assert!(st.contains("\"运行状态\":\"failed\""));
        assert!(st.contains("\"激光状态\":\"unknown\""));
        assert!(st.contains("\"下行激光已开启\":null"));

        // Further ranging ticks stay blocked until controlled reinitialization!
        assert!(matches!(
            engine.ranging_step(11),
            Err(OltError::SafetyInterlock(_))
        ));

        // Controlled recovery via start(true) restores operation
        spi.set_laser_allowed(true);
        engine.start(true).unwrap();
        assert!(!engine.is_faulted());
        assert!(engine.is_laser_enabled());

        // Case B: Runtime all-0xFF I2C fault -> MUST shut down laser immediately with ZERO hot I2C writes!
        for reg in UX3326S_REG_CALIB_COEFF_START..(UX3326S_REG_CALIB_COEFF_START + 40) {
            i2c.inject_stuck_reg(reg, 0xff);
        }
        i2c.clear_write_log();
        let err_ff = engine.ranging_step(20).unwrap_err();
        assert!(matches!(err_ff, OltError::SafetyInterlock(_)));
        assert!(i2c.write_log().is_empty());
        assert!(engine.is_faulted());
        assert!(!engine.is_laser_enabled());
        assert_eq!(
            spi.peek_reg(top::REG_GPIO_DIR_OUT) & top::GPIO6_UX3326_RST_N_BIT,
            0
        );
    }

    #[cfg(unix)]
    #[test]
    fn discover_is_exclusive_until_the_matching_reply_is_consumed() {
        let dir = std::env::temp_dir().join(format!("zwrt_olt_ipc_{}", current_unix_nanos()));
        let state = dir.join("state.json");
        let req = serve_discover_req_path(&state);
        let resp = serve_discover_resp_path(&state);
        write_file_atomic(&state, "{\"running\":true}").unwrap();
        let client_state = state.clone();
        let client = thread::spawn(move || {
            forward_discover_to_running_owner(&client_state, None, Duration::from_secs(5))
        });
        let deadline = Instant::now() + Duration::from_secs(3);
        while !req.exists() {
            assert!(Instant::now() < deadline, "request was not published");
            thread::sleep(Duration::from_millis(5));
        }
        let first = fs::read_to_string(&req).unwrap();
        let assert_busy = || {
            let err = forward_discover_to_running_owner(&state, None, Duration::ZERO).unwrap_err();
            assert!(matches!(err, OltError::Protocol(msg) if msg.contains("正忙")));
        };
        assert_busy();
        assert_eq!(fs::read_to_string(&req).unwrap(), first);
        fs::remove_file(&req).unwrap(); // owner claimed the request
        let late = "{\"ok\":true,\"req_id\":\"expired\"}";
        write_file_atomic(&resp, late).unwrap();
        assert_busy();
        assert!(!req.exists());
        assert_eq!(fs::read_to_string(&resp).unwrap(), late);
        let reply = format!("{{\"ok\":true,\"req_id\":\"{}\"}}", first.trim());
        write_file_atomic(&resp, &reply).unwrap();
        assert_eq!(client.join().unwrap().unwrap(), reply);
        assert!(!resp.exists());
        // An expired request releases the lock and removes only its own unclaimed slot.
        assert!(matches!(
            forward_discover_to_running_owner(&state, None, Duration::ZERO),
            Err(OltError::Timeout(_))
        ));
        assert!(!req.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn p1_serve_loop_error_guarantees_stop_cleanup_and_single_owner_discover_ipc() {
        let dir = std::env::temp_dir().join(format!(
            "zwrt_olt_serve_cleanup_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let state_path = dir.join("state.json");

        let spi = Arc::new(InMemoryBus::new_zx279201());
        let i2c = Arc::new(MockUx3326I2c::with_gpio6_bus(spi.clone()));
        i2c.seed_ddm_6d([0x28, 0x80, 0x80, 0xe8, 0x18, 0x6a, 0x4e, 0x20, 0x00, 0x64]);
        let guard = LaserSafetyGuard::arm(spi.clone(), 0, None, None).unwrap();
        let xcvr = Ux3326Transceiver::new(i2c.clone(), Some(make_test_cal()))
            .with_sleep_enabled(false);

        // Offline discover MUST be rejected!
        let hal = Box::new(GponMacHal::new(spi.clone(), PonFamily::Gpon).unwrap());
        let policy = MonitoringPolicy::new(
            PolicyConfig::transparent(),
            Box::new(MemoryFttrSysfs::new()),
        );
        let mut engine = OltEngine::new(0, hal, Box::new(DummyOmci), policy)
            .with_ux3326(xcvr, Some(spi.clone()))
            .with_safety_guard(guard);
        assert!(matches!(
            engine.trigger_discovery(),
            Err(OltError::SafetyInterlock(_))
        ));
        assert!(matches!(
            forward_discover_to_running_owner(&state_path, None, Duration::from_millis(50)),
            Err(OltError::SafetyInterlock(_))
        ));

        // Start & test single-owner discover IPC handling
        spi.set_laser_allowed(true);
        engine.start(true).unwrap();
        let snap = engine.serve_state_json(true, 100);
        write_file_atomic(&state_path, &snap).unwrap();
        write_file_atomic(&serve_discover_req_path(&state_path), "req-42\n").unwrap();
        assert!(engine
            .handle_discover_ipc_if_pending(&state_path, 101)
            .unwrap());
        let resp = fs::read_to_string(serve_discover_resp_path(&state_path)).unwrap();
        assert!(resp.contains("\"ok\":true"));
        assert!(resp.contains("\"req_id\":\"req-42\""));
        assert!(resp.contains("\"操作\":\"触发光猫发现\""));
        let _ = engine.stop();

        // Now trigger an early error inside `run_serve_loop` by failing on step 2 via brownout:
        // Use a HAL wrapper that injects a brownout right after tick 1 completes!
        struct BrownoutAfterFirstPollHal {
            inner: GponMacHal,
            i2c: Arc<MockUx3326I2c>,
            polls: AtomicU64,
        }
        impl PonMacHal for BrownoutAfterFirstPollHal {
            fn family(&self) -> PonFamily {
                self.inner.family()
            }
            fn init_link(&self, pon: u8) -> Result<()> {
                self.inner.init_link(pon)
            }
            fn set_tx_enable(&self, pon: u8, framing_en: bool, laser_on: bool) -> Result<()> {
                self.inner.set_tx_enable(pon, framing_en, laser_on)
            }
            fn send_control(&self, pon: u8, msg: &ControlMsg, repeat: u8) -> Result<()> {
                self.inner.send_control(pon, msg, repeat)
            }
            fn poll_control(&self, pon: u8) -> Result<Option<(ControlMsg, RangingMeta)>> {
                let n = self.polls.fetch_add(1, Ordering::SeqCst);
                if n == 1 {
                    self.i2c.inject_full_por_wipe();
                }
                self.inner.poll_control(pon)
            }
            fn open_discovery_window(&self, pon: u8, target_alloc: Option<u16>) -> Result<()> {
                self.inner.open_discovery_window(pon, target_alloc)
            }
            fn program_bwmap(&self, pon: u8, grants: &[GrantEntry]) -> Result<()> {
                self.inner.program_bwmap(pon, grants)
            }
            fn bind_alloc(&self, pon: u8, alloc_id: u16, onu_id: u16, enable: bool) -> Result<()> {
                self.inner.bind_alloc(pon, alloc_id, onu_id, enable)
            }
            fn bind_gem_ds(&self, pon: u8, gem_id: u16, onu_id: u16, aes_en: bool) -> Result<()> {
                self.inner.bind_gem_ds(pon, gem_id, onu_id, aes_en)
            }
            fn bind_gem_route(&self, pon: u8, gem_id: u16, route: GemRoute) -> Result<()> {
                self.inner.bind_gem_route(pon, gem_id, route)
            }
        }

        let spi2 = Arc::new(InMemoryBus::new_zx279201());
        let i2c2 = Arc::new(MockUx3326I2c::with_gpio6_bus(spi2.clone()));
        i2c2.seed_ddm_6d([0x28, 0x80, 0x80, 0xe8, 0x18, 0x6a, 0x4e, 0x20, 0x00, 0x64]);
        let guard2 = LaserSafetyGuard::arm(spi2.clone(), 0, None, None).unwrap();
        let xcvr2 = Ux3326Transceiver::new(i2c2.clone(), Some(make_test_cal()))
            .with_sleep_enabled(false);
        spi2.set_laser_allowed(true);

        let hal2 = Box::new(BrownoutAfterFirstPollHal {
            inner: GponMacHal::new(spi2.clone(), PonFamily::Gpon).unwrap(),
            i2c: i2c2.clone(),
            polls: AtomicU64::new(0),
        });
        let policy2 = MonitoringPolicy::new(
            PolicyConfig::transparent(),
            Box::new(MemoryFttrSysfs::new()),
        );
        let mut eng2 = OltEngine::new(0, hal2, Box::new(DummyOmci), policy2)
            .with_ux3326(xcvr2, Some(spi2.clone()))
            .with_safety_guard(guard2);

        let opts = ServeOptions {
            auth_config: None,
            state_file: state_path.clone(),
            policy_mode: BusinessMode::TransparentBridge,
            isolate_override: None,
            enable_laser: true,
        };
        let stop_flag = AtomicBool::new(false);
        // Step 1 writes state.json & triggers brownout via poll_control; step 2 hits SafetyInterlock
        // and MUST still run stop() + delete state.json + write fault.json!
        let err = eng2.run_serve_loop(&opts, &stop_flag, Some(3)).unwrap_err();
        assert!(matches!(err, OltError::SafetyInterlock(_)));
        assert!(!state_path.exists(), "state.json MUST be cleaned up on early error exit");
        assert!(
            serve_fault_file_path(&state_path).exists(),
            "fault.json should record startup/runtime fault"
        );
        assert_eq!(spi2.peek_reg(gpon_reg::GDTX_TX_CFG) & 0x03, 0x01);
        assert_eq!(
            spi2.peek_reg(top::REG_GPIO_DIR_OUT) & top::GPIO6_UX3326_RST_N_BIT,
            0
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn idle_discovery_cadence_opens_quiet_window_every_steady_tick_within_to1() {
        use crate::bus::BusOp;

        let spi = Arc::new(InMemoryBus::new_zx279201());
        let i2c = Arc::new(MockUx3326I2c::with_gpio6_bus(spi.clone()));
        i2c.seed_ddm_6d([0x28, 0x80, 0x80, 0xe8, 0x18, 0x6a, 0x4e, 0x20, 0x00, 0x64]);
        let guard = LaserSafetyGuard::arm(spi.clone(), 0, None, None).unwrap();
        let xcvr = Ux3326Transceiver::new(i2c, Some(make_test_cal())).with_sleep_enabled(false);
        spi.set_laser_allowed(true);
        let hal = Box::new(GponMacHal::new(spi.clone(), PonFamily::Gpon).unwrap());
        let policy = MonitoringPolicy::new(
            PolicyConfig::transparent(),
            Box::new(MemoryFttrSysfs::new()),
        );
        let mut engine = OltEngine::new(0, hal, Box::new(DummyOmci), policy)
            .with_ux3326(xcvr, Some(spi.clone()))
            .with_safety_guard(guard);
        engine.start(true).unwrap();

        // After 20 consecutive idle ticks with 0 online ONUs, polling must NEVER back off
        // past STEADY_POLL_MS (2 s), every tick must trigger an SN quiet window (`0x030aca`),
        // and Upstream_Overhead + EBL must broadcast every 3rd tick (~6 s) so O3 ONUs
        // always receive multiple uninterrupted quiet windows within their 10 s TO1 timer.
        spi.clear_ops();
        let mut sn_triggers = 0usize;
        let mut overhead_txs = 0usize;
        for step in 1u64..=20 {
            spi.clear_ops();
            let (_summary, next_ms) = engine.ranging_step(step * 2).unwrap();
            assert_eq!(next_ms, STEADY_POLL_MS, "step {step} backed off past 2 s");
            let ops = spi.ops();
            let triggers = ops
                .iter()
                .filter(|op| {
                    matches!(
                        op,
                        BusOp::Write {
                            addr: gpon_reg::TDBA_CPU_CTRL,
                            val,
                        } if (val & gpon_reg::TDBA_SN_START) != 0
                    )
                })
                .count();
            assert_eq!(triggers, 1, "step {step} must emit an SN quiet window");
            sn_triggers += triggers;

            let ploam_ctls = ops
                .iter()
                .filter(|op| matches!(op, BusOp::Write { addr: gpon_reg::GDTX_DPLM_CTL, .. }))
                .count();
            if step % 3 == 1 {
                assert_eq!(ploam_ctls, 2, "step {step} must broadcast Upstream_Overhead + EBL");
                overhead_txs += 1;
            } else {
                assert_eq!(ploam_ctls, 0, "step {step} must issue a pure quiet window");
            }
        }
        assert_eq!(sn_triggers, 20);
        assert_eq!(overhead_txs, 7);
    }
}

#[cfg(test)]
mod auth_tests {
    use super::*;
    use crate::bus::{InMemoryBus, SimulatedGponPloamRx};
    use crate::gpon::{gpon_ploam_to_words, GponMacHal};
    use crate::mock_ont::{tests::make_engine, MockAuthFault, MockFiberBus, MockOnt};
    use crate::omci::LoidMe::{Ctc65530 as Ctc, Itu256 as Itu};
    use crate::policy::MemoryFttrSysfs;
    use std::sync::Mutex;

    type Rig = (OltEngine, Arc<Mutex<MockFiberBus>>, Arc<MemoryFttrSysfs>);

    fn discover(family: PonFamily, config: &str, onts: Vec<MockOnt>) -> Rig {
        let (mut engine, bus, gems) = make_engine(family, onts, PolicyConfig::transparent());
        if !config.is_empty() {
            engine.auth = AuthPolicy::parse(config).unwrap();
        }
        engine.start(true).unwrap();
        engine.trigger_discovery().unwrap();
        engine.tick(1).unwrap();
        assert!(engine.is_laser_enabled() && !engine.is_faulted());
        (engine, bus, gems)
    }

    fn assert_data((engine, bus, gems): &Rig, id: u16, allowed: bool) {
        let rec = engine.onu(id).unwrap();
        let plan = rec.plan;
        let bus = bus.lock().unwrap();
        assert_eq!(rec.state == OnuState::OmciProvisioned, allowed);
        assert_eq!(!rec.bridged_unis.is_empty(), allowed);
        assert_eq!(
            bus.alloc_bindings.get(&plan.alloc_id),
            allowed.then_some(&id)
        );
        assert_eq!(
            bus.gem_ds_bindings.get(&plan.traffic_gem_id).copied(),
            allowed.then_some((id, false))
        );
        assert_eq!(
            bus.gem_routes.get(&plan.traffic_gem_id),
            Some(if allowed {
                &GemRoute::EthData
            } else {
                &GemRoute::Drop
            })
        );
        assert_eq!(
            bus.last_bwmap
                .iter()
                .any(|g| g.alloc_or_llid == plan.alloc_id),
            allowed
        );
        assert_eq!(
            gems.gem_list_snapshot().contains(&plan.traffic_gem_id),
            allowed
        );
        assert!(bus.laser_on && engine.is_laser_enabled() && !engine.is_faulted());
    }

    fn preset(me: LoidMe) -> MockOnt {
        MockOnt::zte_zteg().with_loid(me, b"subGateway", b"0000000000")
    }

    #[test]
    fn legacy_upgrade_never_queries_or_requires_credentials() {
        for cfg in ["", "auth_mode=legacy\nauth_me=auto\nauth_profile=ct_fttr"] {
            let rig = discover(PonFamily::Gpon, cfg, vec![MockOnt::zte_zteg()]);
            assert_data(&rig, 1, true);
            assert!(rig.1.lock().unwrap().onts[0].auth_requests.is_empty());
            assert!(rig.0.onus_json().contains(r#""auth_state":"legacy""#));
        }
        for args in [
            vec!["serve", "--auth-config"],
            vec!["serve", "--auth-config", "a", "--auth-config", "b"],
            vec!["serve", "--loid-password", "not-used"],
            vec!["serve", "--loid-password=not-used"],
        ] {
            assert!(!parse_cli_command(&args)
                .unwrap_err()
                .to_string()
                .contains("not-used"));
        }
    }

    #[test]
    fn ct_and_custom_auth_use_one_me_and_do_not_disclose_password() {
        for family in [
            PonFamily::Gpon,
            PonFamily::GponSym,
            PonFamily::XgPon,
            PonFamily::XgsPon,
        ] {
            let rig = discover(family, "auth_mode=loid_pw", vec![preset(Ctc)]);
            assert_data(&rig, 1, true);
            let bus = rig.1.lock().unwrap();
            assert_eq!(
                bus.onts[0].auth_requests,
                [(Ctc, 0x4000), (Ctc, 0x2000), (Ctc, 0x1000)]
            );
            assert_eq!(bus.onts[0].auth_status, Some((Ctc, 1)));
        }
        let cfg = "auth_mode=loid_pw\nauth_profile=custom\nloid=012345678901234567890123\nloid_password=Test!1234567";
        let ont = MockOnt::zte_zteg().with_loid(Ctc, b"012345678901234567890123", b"Test!1234567");
        let rig = discover(PonFamily::Gpon, cfg, vec![ont]);
        assert_data(&rig, 1, true);
        let state = rig.0.serve_state_json(true, 1);
        for field in [
            r#""auth_state":"authenticated""#,
            r#""auth_status":1"#,
            r#""auth_me":"ctc_65530""#,
            r#""loid":"012345678901234567890123""#,
        ] {
            assert!(state.contains(field));
        }
        let output = format!(
            "{state} {:?} {} {:?} {:?}",
            rig.0.auth,
            rig.0.auth,
            rig.0.onus(),
            rig.1.lock().unwrap().onts
        );
        for forbidden in [
            "loid_password",
            "Test!1234567",
            &format!("{:?}", b"Test!1234567"),
        ] {
            assert!(!output.contains(forbidden));
        }
    }

    #[test]
    fn auto_falls_back_only_during_loid_get_and_honors_forced_me() {
        for fault in [
            MockAuthFault::Unsupported,
            MockAuthFault::Timeout,
            MockAuthFault::Error,
        ] {
            for pass in [true, false] {
                let mut ont = if pass {
                    preset(Itu)
                } else {
                    MockOnt::zte_zteg().with_loid(Itu, b"subGateway", b"incorrect")
                };
                ont.auth_fault = Some((Ctc, 0x4000, fault));
                let rig = discover(PonFamily::Gpon, "auth_mode=loid_pw", vec![ont]);
                assert_data(&rig, 1, pass);
                let bus = rig.1.lock().unwrap();
                assert_eq!(
                    bus.onts[0].auth_requests,
                    [(Ctc, 0x4000), (Itu, 0x40), (Itu, 0x20), (Itu, 0x10)]
                );
                assert_eq!(
                    bus.onts[0].auth_status,
                    Some((Itu, if pass { 1 } else { 3 }))
                );
            }
        }
        let both = preset(Itu).with_loid(Ctc, b"other", b"0000000000");
        for (cfg, pass) in [("auto", false), ("ctc_65530", false), ("itu_256", true)] {
            let rig = discover(
                PonFamily::Gpon,
                &format!("auth_mode=loid\nauth_me={cfg}"),
                vec![both.clone()],
            );
            assert_data(&rig, 1, pass);
            let bus = rig.1.lock().unwrap();
            assert_eq!(bus.onts[0].auth_requests.len(), 2); // no password read
            assert_eq!(
                bus.onts[0].auth_status,
                Some(if pass { (Itu, 1) } else { (Ctc, 2) })
            );
        }
    }

    #[test]
    fn accept_any_still_probes_and_only_exempts_two_explicitly_unsupported_mes() {
        for me in [Some(Ctc), Some(Itu), None] {
            let mut ont = MockOnt::zte_zteg();
            if let Some(me) = me {
                ont = ont.with_loid(me, b"different", b"");
            }
            let rig = discover(PonFamily::Gpon, "auth_mode=accept_any", vec![ont]);
            assert_data(&rig, 1, true);
            let rec = rig.0.onu(1).unwrap();
            assert_eq!((rec.auth_me, rec.auth_status), (me, 1));
            let bus = rig.1.lock().unwrap();
            assert_eq!(bus.onts[0].auth_status, me.map(|m| (m, 1)));
            let requests = &bus.onts[0].auth_requests;
            assert_eq!(requests[0], (Ctc, 0x4000));
            assert_eq!(requests.len(), if me == Some(Itu) { 3 } else { 2 });
            if me.is_none() {
                assert_eq!(requests[1], (Itu, 0x40));
                drop(bus);
                assert!(rig.0.onus_json().contains(r#""auth_me":"none""#));
            }
        }
        for cfg in ["auth_mode=loid", "auth_mode=accept_any\nauth_me=ctc_65530"] {
            let rig = discover(PonFamily::Gpon, cfg, vec![MockOnt::zte_zteg()]);
            assert_data(&rig, 1, false);
        }
    }

    #[test]
    fn negative_status_and_noncanonical_padding_keep_data_closed() {
        for (loid, password, status) in [
            (&b"bad"[..], &b"0000000000"[..], 2),
            (b"subGateway", b"wrong", 3),
            (b"subGateway\0x", b"0000000000", 2),
            (b"subGateway", b"0000000000\0x", 3),
            (b"sub\nGateway", b"0000000000", 2),
            (b"subGateway ", b"0000000000", 2),
        ] {
            let ont = MockOnt::zte_zteg().with_loid(Ctc, loid, password);
            let rig = discover(PonFamily::Gpon, "auth_mode=loid_pw", vec![ont]);
            assert_data(&rig, 1, false);
            let rec = rig.0.onu(1).unwrap();
            assert_eq!((rec.state, rec.auth_status), (OnuState::Rejected, status));
            assert!(rec.loid.bytes().all(|b| (0x20..=0x7e).contains(&b)));
            assert!(rig.0.onus_json().contains(r#""auth_state":"rejected""#));
            let bus = rig.1.lock().unwrap();
            assert_eq!(bus.onts[0].auth_status, Some((Ctc, status)));
            assert_eq!(bus.onts[0].state.mib_reset_count, 0);
        }
    }

    #[test]
    fn peer_errors_in_get_password_or_set_cannot_authorize() {
        for fault in [
            MockAuthFault::WrongTci,
            MockAuthFault::WrongOnu,
            MockAuthFault::Malformed,
            MockAuthFault::Timeout,
            MockAuthFault::Error,
        ] {
            for (mode, mask) in [
                ("loid_pw", 0x4000),
                ("accept_any", 0x4000),
                ("loid_pw", 0x2000),
                ("loid_pw", 0x1000),
                ("accept_any", 0x1000),
            ] {
                let mut ont = preset(Ctc);
                ont.auth_fault = Some((Ctc, mask, fault));
                let rig = discover(PonFamily::Gpon, &format!("auth_mode={mode}"), vec![ont]);
                assert_data(&rig, 1, false);
                let rec = rig.0.onu(1).unwrap();
                assert_eq!(rec.state, OnuState::Rejected);
                assert_ne!(rec.auth_status, 1);
                if mask == 0x2000 {
                    assert_eq!(rig.1.lock().unwrap().onts[0].auth_status, Some((Ctc, 3)));
                }
                assert_ne!(rig.1.lock().unwrap().onts[0].auth_status, Some((Ctc, 1)));
            }
        }
    }

    #[test]
    fn duplicate_or_bad_peer_never_disturbs_existing_subscriber() {
        for mode in ["loid", "loid_pw"] {
            for (id, expected) in [(&b"subGateway"[..], 4), (b"other", 2)] {
                let mut rig = discover(
                    PonFamily::Gpon,
                    &format!("auth_mode={mode}"),
                    vec![preset(Ctc)],
                );
                let old_grants = rig.1.lock().unwrap().last_bwmap.clone();
                let second = MockOnt::huawei_hwtc().with_loid(Itu, id, b"0000000000");
                rig.1.lock().unwrap().onts.push(second);
                rig.0.trigger_discovery().unwrap();
                let result = rig.0.tick(2).unwrap();
                assert!(result.newly_provisioned.is_empty());
                assert_data(&rig, 1, true);
                assert_data(&rig, 2, false);
                assert_eq!(rig.0.online_onu_count(), 1);
                assert_eq!(rig.0.onu(2).unwrap().auth_status, expected);
                assert_eq!(
                    rig.1.lock().unwrap().onts[1].auth_status,
                    Some((Itu, expected))
                );
                assert_eq!(rig.1.lock().unwrap().last_bwmap, old_grants);
                rig.0
                    .apply_policy_config(PolicyConfig::surveillance_isolated())
                    .unwrap();
                assert_data(&rig, 1, true);
                assert_data(&rig, 2, false);
            }
        }
    }

    #[test]
    fn disconnect_rediscovery_and_restart_revoke_authorization() {
        let mut rig = discover(PonFamily::Gpon, "auth_mode=loid_pw", vec![preset(Ctc)]);
        let serial = rig.0.onu(1).unwrap().serial.0;
        // Same serial without an intervening LOS must also pass a fresh exchange.
        rig.1.lock().unwrap().reset_ont_for_rejoin(&serial);
        rig.0.trigger_discovery().unwrap();
        assert_eq!(rig.0.tick(2).unwrap().newly_provisioned, vec![1]);
        assert_data(&rig, 1, true);
        assert_eq!(rig.1.lock().unwrap().onts[0].auth_requests.len(), 6);
        rig.1.lock().unwrap().inject_los(1);
        assert_eq!(rig.0.tick(3).unwrap().offline_cleaned, vec![1]);
        assert_data(&rig, 1, false);
        let rec = rig.0.onu(1).unwrap();
        assert!(rec.loid.is_empty() && rec.auth_me.is_none() && rec.auth_status == 0);
        rig.1.lock().unwrap().onts[0] =
            MockOnt::zte_zteg().with_loid(Ctc, b"subGateway", b"changed");
        rig.0.trigger_discovery().unwrap();
        rig.0.tick(4).unwrap();
        assert_data(&rig, 1, false);
        assert_eq!(rig.0.onu(1).unwrap().auth_status, 3);
        rig.0.stop().unwrap();
        assert!(rig.0.onus().is_empty() && rig.2.gem_list_snapshot().is_empty());
    }

    #[test]
    fn pending_snapshot_precedes_the_first_credential_exchange() {
        let (mut engine, _, _) = make_engine(
            PonFamily::Gpon,
            vec![preset(Ctc)],
            PolicyConfig::transparent(),
        );
        engine.auth = AuthPolicy::parse("auth_mode=loid_pw").unwrap();
        engine.start(true).unwrap();
        let path = std::env::temp_dir().join(format!("olt-pending-{}.json", current_unix_nanos()));
        engine.auth_snapshot_file = Some(path.clone());
        engine.trigger_discovery().unwrap();
        engine.tick(1).unwrap();
        let pending = fs::read_to_string(&path).unwrap();
        fs::remove_file(path).unwrap();
        assert!(pending.contains(r#""auth_state":"pending""#));
        assert!(pending.contains(r#""auth_status":0"#));
        assert!(!pending.contains("subGateway") && !pending.contains("loid_password"));
        assert!(engine
            .onus_json()
            .contains(r#""auth_state":"authenticated""#));
    }

    #[test]
    fn gpon_no_message_and_crc_metadata_are_not_dying_gasp() {
        let mut rig = discover(PonFamily::Gpon, "auth_mode=loid", vec![preset(Ctc)]);
        let spi = Arc::new(InMemoryBus::new_zx279201());
        let hal = GponMacHal::new(spi.clone(), PonFamily::Gpon).unwrap();
        for msg in [0x04, 0x03] {
            let [data0, data1, data2] = gpon_ploam_to_words(1, msg, [0; 10]);
            spi.push_gpon_ploamu(
                0,
                SimulatedGponPloamRx {
                    data0,
                    data1,
                    data2,
                    info3: 0xc000_0000,
                    info4: 0,
                    info5: 0,
                },
            );
            let wire = hal.poll_control(0).unwrap().unwrap();
            rig.1.lock().unwrap().upstream_queue.push_back(wire);
            let s = rig.0.tick(2).unwrap();
            if msg == 0x04 {
                assert!(s.offline_cleaned.is_empty());
                assert_data(&rig, 1, true);
            } else {
                assert_eq!(s.offline_cleaned, vec![1]);
                let rec = rig.0.onu(1).unwrap();
                assert_eq!(rec.state, OnuState::DyingGasp);
                assert_eq!(rec.auth_status, 0);
                assert_data(&rig, 1, false);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn supervised_restart_with_changed_policy_does_not_reuse_an_active_grant() {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut rig = discover(PonFamily::Gpon, "auth_mode=loid_pw", vec![preset(Ctc)]);
        assert_data(&rig, 1, true);
        let serial = rig.0.onu(1).unwrap().serial.0;
        rig.0.stop().unwrap();
        assert!(rig.0.onus().is_empty() && rig.2.gem_list_snapshot().is_empty());
        assert!(!rig.1.lock().unwrap().laser_on);

        let dir = std::env::temp_dir().join(format!("olt-restart-{}", current_unix_nanos()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("auth.conf");
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        writeln!(f, "auth_mode=loid_pw\nauth_me=ctc_65530\nauth_profile=custom\nloid=subGateway\nloid_password=Changed!").unwrap();
        let CliCommand::Serve(mut opts) = parse_cli_command(&[
            "serve",
            "--auth-config",
            path.to_str().unwrap(),
            "--enable-laser",
        ])
        .unwrap() else {
            unreachable!()
        };
        opts.state_file = dir.join("state.json");

        // A new owner gets a fresh guard but the same simulated MAC, peer
        // and sysfs, deliberately including the old hardware table entries.
        let (mut next, _, _) = make_engine(PonFamily::Gpon, vec![], PolicyConfig::transparent());
        next.hal = rig.0.hal;
        next.omci_transport = rig.0.omci_transport;
        next.policy = rig.0.policy;
        rig.1.lock().unwrap().reset_ont_for_rejoin(&serial);
        next.run_serve_loop(&opts, &AtomicBool::new(false), Some(1))
            .unwrap();
        let bus = rig.1.lock().unwrap();
        assert_eq!(bus.onts[0].auth_status, Some((Ctc, 3)));
        assert_eq!(bus.onts[0].state.mib_reset_count, 1);
        assert!(bus.last_bwmap.is_empty() && bus.alloc_bindings.is_empty());
        assert!(!bus.gem_ds_bindings.contains_key(&256));
        assert_eq!(bus.gem_routes.get(&256), Some(&GemRoute::Drop));
        assert!(rig.2.gem_list_snapshot().is_empty());
        assert!(!opts.state_file.exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn misdirected_ranging_response_does_not_claim_another_serial() {
        for family in [PonFamily::Gpon, PonFamily::XgPon] {
            let (mut engine, bus, gems) =
                make_engine(family, vec![preset(Ctc)], PolicyConfig::transparent());
            engine.auth = AuthPolicy::parse("auth_mode=loid").unwrap();
            engine.start(true).unwrap();
            engine.trigger_discovery().unwrap();
            let (msg, meta) = engine.hal.poll_control(0).unwrap().unwrap();
            let mut summary = TickSummary::default();
            engine.handle_control_msg(msg, meta, &mut summary).unwrap();
            let (mut reply, meta) = engine.hal.poll_control(0).unwrap().unwrap();
            match &mut reply {
                ControlMsg::GponPloam { data, .. } => data[7] ^= 1,
                ControlMsg::XgponPloam { body, .. } => body[7] ^= 1,
                _ => unreachable!(),
            }
            engine
                .handle_control_msg(reply, meta, &mut summary)
                .unwrap();
            assert_eq!(engine.onu(1).unwrap().state, OnuState::Ranging);
            assert!(bus.lock().unwrap().onts[0].auth_requests.is_empty());
            assert!(gems.gem_list_snapshot().is_empty());
        }
    }

    #[test]
    fn non_omci_families_cannot_silently_bypass_authentication() {
        let (mut engine, bus, gems) =
            make_engine(PonFamily::Epon1G, vec![], PolicyConfig::transparent());
        engine.auth = AuthPolicy::parse("auth_mode=loid").unwrap();
        assert!(matches!(engine.start(true), Err(OltError::InvalidArg(_))));
        assert!(!bus.lock().unwrap().laser_on);
        assert!(gems.gem_list_snapshot().is_empty());
    }
}
