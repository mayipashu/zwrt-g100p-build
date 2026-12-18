// SPDX-License-Identifier: GPL-2.0-only
//! 监控业务策略层与光链路健康告警引擎（纯 Rust 零外部依赖）
//!
//! 职责：
//! 1. 提供两种预设业务模式：
//!    - `TransparentBridge`（通用透传模式）
//!    - `SurveillanceIsolated`（监控摄像头隔离模式：独立 Alloc/GEM/可选隔离 VLAN、
//!      联动内核 `fttr_client_isolate` sysfs 阻断室外摄像头横向互通与广播风暴、限速与防环保护）
//! 2. 按制式（GPON / XG(S)-PON / EPON）无白名单为任意品牌从光猫自动规划无冲突的资源参数；
//! 3. 持续跟踪每台从光猫的收发光功率、偏置电流与温度基线，输出光衰劣化（相对基线下降 `>2.5 dB`
//!    或低于 `-27 dBm`）、断纤 (`LOS`)、掉电 (`Dying Gasp`) 等干净中文告警记录。

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

use crate::hal::{OltError, PonFamily, Result};
use crate::omci::{AniGOpticalDiag, BridgeProvisionSpec, VlanTagMode};

/// 默认 `fttr0` 内核 sysfs 目录路径。
pub const DEFAULT_FTTR_SYSFS_DIR: &str = "/sys/class/net/fttr0";
/// 默认内核客户端隔离开关属性文件名。
pub const FTTR_ISOLATE_ATTR: &str = "fttr_client_isolate";
/// 默认内核 GEM 活跃列表属性文件名。
pub const FTTR_GEM_LIST_ATTR: &str = "fttr_gem_list";
/// 隔离拦截统计只读属性文件名（对应内核 `fttr_isolate_stats`: `enabled=.. tx_drops=.. rx_drops=.. total_drops=..`）。
pub const FTTR_ISOLATE_STATS_ATTR: &str = "fttr_isolate_stats";

/// 光衰相对基线劣化预警阈值（dB）。
pub const RX_DRIFT_WARN_DB: f64 = 2.5;
/// 光衰相对基线严重劣化阈值（dB）。
pub const RX_DRIFT_CRIT_DB: f64 = 4.5;
/// 绝对接收光功率严重偏低阈值（dBm）。
pub const RX_LOW_CRIT_DBM: f64 = -27.0;
/// 绝对接收光功率过载预警阈值（dBm）。
pub const RX_OVERLOAD_WARN_DBM: f64 = -7.0;
/// 激光器偏置电流预警阈值（mA）。
pub const TX_BIAS_WARN_MA: f64 = 70.0;
/// 激光器偏置电流严重阈值（mA）。
pub const TX_BIAS_CRIT_MA: f64 = 85.0;
/// 光模块温度预警阈值（°C）。
pub const TEMP_WARN_C: f64 = 68.0;
/// 光模块温度严重阈值（°C）。
pub const TEMP_CRIT_C: f64 = 78.0;

/// 告警历史保留上限，防止嵌入式常驻内存无限增长。
pub const MAX_ALARM_HISTORY: usize = 512;

/// 预设业务模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BusinessMode {
    /// 通用透传模式：全透明二层桥接，默认不开启横向隔离与 VLAN 改写。
    TransparentBridge,
    /// 监控摄像头隔离模式：独立 Alloc/GEM/可选隔离 VLAN + 内核横向隔离 + 限速防环。
    SurveillanceIsolated,
}

impl BusinessMode {
    pub fn as_code(self) -> &'static str {
        match self {
            Self::TransparentBridge => "transparent",
            Self::SurveillanceIsolated => "surveillance",
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::TransparentBridge => "通用透传模式",
            Self::SurveillanceIsolated => "监控摄像头隔离模式",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "transparent" | "bridge" | "normal" | "透传" | "通用透传" => {
                Ok(Self::TransparentBridge)
            }
            "surveillance" | "monitor" | "isolated" | "camera" | "监控" | "监控隔离" => {
                Ok(Self::SurveillanceIsolated)
            }
            other => Err(OltError::InvalidArg(format!(
                "不支持的业务策略模式 '{}'，可选: transparent / surveillance",
                other
            ))),
        }
    }
}

/// 业务策略完整配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyConfig {
    pub mode: BusinessMode,
    /// 是否启用内核 `fttr_client_isolate` 阻断从光猫间横向互通与广播洪泛。
    pub client_isolate: bool,
    /// 监控隔离模式下可选的起始隔离 VLAN（启用后 ONU k 分配 `base + k`；`None` 表示纯 GEM 隔离透传）。
    pub surveillance_base_vlan: Option<u16>,
    /// 监控隔离打标 802.1p 优先级（0..=7）。
    pub surveillance_pbit: u8,
    /// 单台从光猫上行限速上限（kbps，`None` 表示不限速）。
    pub upstream_rate_limit_kbps: Option<u32>,
    /// 广播风暴阈值（pps，`0` 表示不限制）。
    pub broadcast_storm_pps_limit: u32,
    /// 每台从光猫 MAC 学习上限（`0` 表示不限制）。
    pub mac_learning_depth: u8,
    /// 是否开启防环保护（自动关闭光猫本地 LAN 口互访并监测环路/风暴）。
    pub anti_loop_enabled: bool,
}

impl PolicyConfig {
    pub fn transparent() -> Self {
        Self {
            mode: BusinessMode::TransparentBridge,
            client_isolate: false,
            surveillance_base_vlan: None,
            surveillance_pbit: 0,
            upstream_rate_limit_kbps: None,
            broadcast_storm_pps_limit: 0,
            mac_learning_depth: 0,
            anti_loop_enabled: false,
        }
    }

    pub fn surveillance_isolated() -> Self {
        Self {
            mode: BusinessMode::SurveillanceIsolated,
            client_isolate: true,
            surveillance_base_vlan: None,
            surveillance_pbit: 4,
            upstream_rate_limit_kbps: Some(50_000),
            broadcast_storm_pps_limit: 200,
            mac_learning_depth: 16,
            anti_loop_enabled: true,
        }
    }

    pub fn surveillance_with_vlan(base_vlan: u16) -> Result<Self> {
        if !(2..=3900).contains(&base_vlan) {
            return Err(OltError::InvalidArg(format!(
                "监控隔离起始 VLAN 超出安全范围 (2..=3900): {}",
                base_vlan
            )));
        }
        let mut cfg = Self::surveillance_isolated();
        cfg.surveillance_base_vlan = Some(base_vlan);
        Ok(cfg)
    }

    pub fn from_mode(mode: BusinessMode) -> Self {
        match mode {
            BusinessMode::TransparentBridge => Self::transparent(),
            BusinessMode::SurveillanceIsolated => Self::surveillance_isolated(),
        }
    }
}

/// 为单台从光猫规划的业务与通道资源。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OnuResourcePlan {
    pub onu_id: u16,
    pub omci_gem_id: u16,
    pub alloc_id: u16,
    pub traffic_gem_id: u16,
    pub isolated_vlan: Option<u16>,
    pub upstream_rate_limit_kbps: Option<u32>,
    pub bridge_spec: BridgeProvisionSpec,
}

/// 内核 `fttr0` sysfs 交互抽象（生产环境对接 `/sys/class/net/fttr0`，单测对接内存后端）。
pub trait FttrSysfsBackend: Send + Sync {
    fn set_client_isolate(&self, enabled: bool) -> Result<()>;
    fn get_client_isolate(&self) -> Result<bool>;
    fn read_isolate_drops(&self) -> Result<u64>;
    fn sync_gem_list(&self, gems: &[u16]) -> Result<()>;
}

/// 真实 Linux `/sys/class/net/fttr0` sysfs 后端。
#[derive(Debug, Clone)]
pub struct LinuxFttrSysfs {
    base_dir: PathBuf,
}

impl Default for LinuxFttrSysfs {
    fn default() -> Self {
        Self::new(DEFAULT_FTTR_SYSFS_DIR)
    }
}

impl LinuxFttrSysfs {
    pub fn new(base_dir: impl AsRef<Path>) -> Self {
        Self {
            base_dir: base_dir.as_ref().to_path_buf(),
        }
    }

    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }
}

impl FttrSysfsBackend for LinuxFttrSysfs {
    fn set_client_isolate(&self, enabled: bool) -> Result<()> {
        let path = self.base_dir.join(FTTR_ISOLATE_ATTR);
        let val = if enabled { "1\n" } else { "0\n" };
        fs::write(&path, val).map_err(|e| {
            OltError::Io(format!(
                "写入内核客户端隔离开关 {} 失败: {}",
                path.display(),
                e
            ))
        })
    }

    fn get_client_isolate(&self) -> Result<bool> {
        let path = self.base_dir.join(FTTR_ISOLATE_ATTR);
        let raw = fs::read_to_string(&path).map_err(|e| {
            OltError::Io(format!(
                "读取内核客户端隔离开关 {} 失败: {}",
                path.display(),
                e
            ))
        })?;
        Ok(matches!(raw.trim(), "1" | "y" | "Y" | "true"))
    }

    fn read_isolate_drops(&self) -> Result<u64> {
        let stats_path = self.base_dir.join(FTTR_ISOLATE_STATS_ATTR);
        if let Ok(raw) = fs::read_to_string(&stats_path) {
            if let Some(total) = parse_fttr_isolate_stats_drops(&raw) {
                return Ok(total);
            }
        }
        Ok(0)
    }

    fn sync_gem_list(&self, gems: &[u16]) -> Result<()> {
        let path = self.base_dir.join(FTTR_GEM_LIST_ATTR);
        let mut line = String::new();
        for (i, g) in gems.iter().enumerate() {
            if i > 0 {
                line.push(' ');
            }
            line.push_str(&g.to_string());
        }
        line.push('\n');
        fs::write(&path, line).map_err(|e| {
            OltError::Io(format!(
                "同步内核 GEM 通道列表 {} 失败: {}",
                path.display(),
                e
            ))
        })
    }
}

/// 解析内核 `fttr_isolate_stats` 输出（`enabled=1 tx_drops=12 rx_drops=3 total_drops=15`）。
pub fn parse_fttr_isolate_stats_drops(raw: &str) -> Option<u64> {
    let mut tx_drops = None;
    let mut rx_drops = None;
    for tok in raw.split_whitespace() {
        if let Some(v) = tok.strip_prefix("total_drops=") {
            if let Ok(n) = v.parse::<u64>() {
                return Some(n);
            }
        } else if let Some(v) = tok.strip_prefix("tx_drops=") {
            tx_drops = v.parse::<u64>().ok();
        } else if let Some(v) = tok.strip_prefix("rx_drops=") {
            rx_drops = v.parse::<u64>().ok();
        }
    }
    match (tx_drops, rx_drops) {
        (Some(t), Some(r)) => Some(t.saturating_add(r)),
        (Some(t), None) => Some(t),
        (None, Some(r)) => Some(r),
        (None, None) => None,
    }
}

/// 内存态 `fttr0` sysfs 仿真后端（用于宿主机离线单测与状态验证）。
pub struct MemoryFttrSysfs {
    isolated: AtomicBool,
    drops: AtomicU64,
    gem_list: Mutex<Vec<u16>>,
    write_count: AtomicU64,
}

impl Default for MemoryFttrSysfs {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryFttrSysfs {
    pub fn new() -> Self {
        Self {
            isolated: AtomicBool::new(false),
            drops: AtomicU64::new(0),
            gem_list: Mutex::new(Vec::new()),
            write_count: AtomicU64::new(0),
        }
    }

    pub fn is_isolated(&self) -> bool {
        self.isolated.load(Ordering::Acquire)
    }

    pub fn set_simulated_drops(&self, drops: u64) {
        self.drops.store(drops, Ordering::Release);
    }

    pub fn gem_list_snapshot(&self) -> Vec<u16> {
        self.gem_list
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn isolate_write_count(&self) -> u64 {
        self.write_count.load(Ordering::Acquire)
    }
}

impl FttrSysfsBackend for MemoryFttrSysfs {
    fn set_client_isolate(&self, enabled: bool) -> Result<()> {
        self.isolated.store(enabled, Ordering::Release);
        self.write_count.fetch_add(1, Ordering::AcqRel);
        Ok(())
    }

    fn get_client_isolate(&self) -> Result<bool> {
        Ok(self.isolated.load(Ordering::Acquire))
    }

    fn read_isolate_drops(&self) -> Result<u64> {
        Ok(self.drops.load(Ordering::Acquire))
    }

    fn sync_gem_list(&self, gems: &[u16]) -> Result<()> {
        let mut guard = self
            .gem_list
            .lock()
            .map_err(|_| OltError::Io("内存 sysfs 锁异常".to_string()))?;
        *guard = gems.to_vec();
        Ok(())
    }
}

/// 单台从光猫光链路健康等级。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpticalHealthLevel {
    Unknown,
    Healthy,
    Warning,
    Critical,
}

impl OpticalHealthLevel {
    pub fn as_code(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Healthy => "healthy",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::Unknown => "未知",
            Self::Healthy => "正常",
            Self::Warning => "预警",
            Self::Critical => "严重告警",
        }
    }

    fn escalate(self, other: Self) -> Self {
        let rank = |lvl: Self| match lvl {
            Self::Unknown => 0u8,
            Self::Healthy => 1,
            Self::Warning => 2,
            Self::Critical => 3,
        };
        if rank(other) > rank(self) {
            other
        } else {
            self
        }
    }
}

/// 单台从光猫光学遥测状态与基线跟踪。
#[derive(Debug, Clone, PartialEq)]
pub struct OnuOpticalState {
    pub onu_id: u16,
    pub baseline_rx_dbm: Option<f64>,
    pub rx_power_dbm: Option<f64>,
    pub tx_power_dbm: Option<f64>,
    pub bias_current_ma: Option<f64>,
    pub temperature_c: Option<f64>,
    pub voltage_v: Option<f64>,
    /// 相对基线的光衰增量（`baseline_rx - current_rx`，正值表示光功率下降/劣化）。
    pub rx_drift_db: Option<f64>,
    pub health: OpticalHealthLevel,
    pub last_updated_secs: u64,
}

impl OnuOpticalState {
    fn new(onu_id: u16) -> Self {
        Self {
            onu_id,
            baseline_rx_dbm: None,
            rx_power_dbm: None,
            tx_power_dbm: None,
            bias_current_ma: None,
            temperature_c: None,
            voltage_v: None,
            rx_drift_db: None,
            health: OpticalHealthLevel::Unknown,
            last_updated_secs: 0,
        }
    }
}

/// 告警类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlarmKind {
    OpticalAttenuationDrift,
    OpticalRxLow,
    OpticalRxOverload,
    OpticalBiasHigh,
    OpticalTempHigh,
    LinkLos,
    PowerDyingGasp,
    LoopOrStormDetected,
}

impl AlarmKind {
    pub fn as_code(self) -> &'static str {
        match self {
            Self::OpticalAttenuationDrift => "optical_drift",
            Self::OpticalRxLow => "optical_rx_low",
            Self::OpticalRxOverload => "optical_rx_overload",
            Self::OpticalBiasHigh => "optical_bias_high",
            Self::OpticalTempHigh => "optical_temp_high",
            Self::LinkLos => "los",
            Self::PowerDyingGasp => "dying_gasp",
            Self::LoopOrStormDetected => "loop_or_storm",
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::OpticalAttenuationDrift => "光衰劣化告警",
            Self::OpticalRxLow => "接收光功率过低",
            Self::OpticalRxOverload => "接收光功率过载",
            Self::OpticalBiasHigh => "激光器偏置电流过高",
            Self::OpticalTempHigh => "光模块温度过高",
            Self::LinkLos => "光路断纤告警",
            Self::PowerDyingGasp => "从光猫掉电告警",
            Self::LoopOrStormDetected => "环路或广播风暴告警",
        }
    }
}

/// 告警严重级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlarmSeverity {
    Info,
    Warning,
    Critical,
}

impl AlarmSeverity {
    pub fn as_code(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::Info => "提示",
            Self::Warning => "警告",
            Self::Critical => "严重",
        }
    }
}

/// 告警记录条目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlarmRecord {
    pub id: u64,
    pub timestamp_secs: u64,
    pub onu_id: u16,
    pub serial: String,
    pub kind: AlarmKind,
    pub severity: AlarmSeverity,
    pub active: bool,
    pub message_zh: String,
}

/// 监控业务策略与光链路健康告警管理器。
pub struct MonitoringPolicy {
    config: PolicyConfig,
    sysfs: Box<dyn FttrSysfsBackend>,
    optical_states: BTreeMap<u16, OnuOpticalState>,
    alarms: Vec<AlarmRecord>,
    next_alarm_id: u64,
    isolated_drop_count: u64,
}

impl MonitoringPolicy {
    pub fn new(config: PolicyConfig, sysfs: Box<dyn FttrSysfsBackend>) -> Self {
        Self {
            config,
            sysfs,
            optical_states: BTreeMap::new(),
            alarms: Vec::new(),
            next_alarm_id: 1,
            isolated_drop_count: 0,
        }
    }

    /// 以默认 Linux `/sys/class/net/fttr0` 后端构造策略引擎。
    pub fn with_linux_sysfs(config: PolicyConfig) -> Self {
        Self::new(config, Box::new(LinuxFttrSysfs::default()))
    }

    pub fn config(&self) -> &PolicyConfig {
        &self.config
    }

    pub fn mode(&self) -> BusinessMode {
        self.config.mode
    }

    pub fn client_isolate_enabled(&self) -> bool {
        self.config.client_isolate
    }

    /// 切换业务模式，并立即联动内核 `fttr_client_isolate` sysfs 开关。
    pub fn set_mode(&mut self, mode: BusinessMode) -> Result<()> {
        let mut next = PolicyConfig::from_mode(mode);
        if mode == BusinessMode::SurveillanceIsolated {
            next.surveillance_base_vlan = self.config.surveillance_base_vlan;
        }
        self.config = next;
        self.apply_isolation_sysfs()
    }

    /// 更新完整策略配置并同步内核隔离开关。
    pub fn set_config(&mut self, config: PolicyConfig) -> Result<()> {
        self.config = config;
        self.apply_isolation_sysfs()
    }

    /// 独立切换内核 `fttr_client_isolate` 客户端横向隔离状态。
    pub fn set_client_isolate(&mut self, enabled: bool) -> Result<()> {
        self.config.client_isolate = enabled;
        self.apply_isolation_sysfs()
    }

    /// 将当前隔离配置下发至内核 `fttr_client_isolate` sysfs。
    pub fn apply_isolation_sysfs(&self) -> Result<()> {
        self.sysfs.set_client_isolate(self.config.client_isolate)
    }

    /// 同步活跃业务 GEM 列表至内核 `fttr_gem_list` sysfs。
    pub fn sync_active_gems(&self, active_gems: &[u16]) -> Result<()> {
        self.sysfs.sync_gem_list(active_gems)
    }

    /// 刷新并读取内核侧拦截的横向隔离帧数。
    pub fn refresh_isolate_drops(&mut self) -> u64 {
        if let Ok(drops) = self.sysfs.read_isolate_drops() {
            self.isolated_drop_count = drops;
        }
        self.isolated_drop_count
    }

    pub fn isolate_drops(&self) -> u64 {
        self.isolated_drop_count
    }

    /// 读取内核当前 `fttr_client_isolate` 真实值（不可用时回退策略状态）。
    pub fn kernel_client_isolate_state(&self) -> bool {
        self.sysfs
            .get_client_isolate()
            .unwrap_or(self.config.client_isolate)
    }

    /// 按制式与业务策略为任意品牌从光猫计算独立无冲突的 Alloc-ID / GEM-ID / VLAN 方案。
    ///
    /// 遵循逆向实测与 ITU-T 编号惯例：
    /// - GPON / GPON-Sym：`omci_gem = onu_id`，`alloc_id = 255 + onu_id`，`traffic_gem = 255 + onu_id`；
    /// - XG-PON / XGS-PON：`omci_gem = onu_id`，`alloc_id = 1023 + onu_id`，`traffic_gem = 1023 + onu_id`；
    /// - 1G/10G-EPON：`alloc_id = llid (onu_id)`，`traffic_gem = 255 + onu_id`（用于统一 `fttr0` 标签隔离）。
    pub fn plan_onu_resources(&self, family: PonFamily, onu_id: u16) -> Result<OnuResourcePlan> {
        if onu_id == 0 {
            return Err(OltError::InvalidArg("ONU 编号不能为 0".to_string()));
        }
        let (omci_gem_id, alloc_id, traffic_gem_id) = match family {
            PonFamily::Gpon | PonFamily::GponSym => {
                if onu_id > 127 {
                    return Err(OltError::InvalidArg(format!(
                        "GPON ONU 编号超出 1..=127 范围: {}",
                        onu_id
                    )));
                }
                let id = 255u16 + onu_id;
                (onu_id, id, id)
            }
            PonFamily::XgPon | PonFamily::XgsPon => {
                if onu_id > 1020 {
                    return Err(OltError::InvalidArg(format!(
                        "XG(S)-PON ONU 编号超出 1..=1020 范围: {}",
                        onu_id
                    )));
                }
                let id = 1023u16 + onu_id;
                (onu_id, id, id)
            }
            PonFamily::Epon1G | PonFamily::Epon10G => {
                if onu_id > 255 {
                    return Err(OltError::InvalidArg(format!(
                        "EPON LLID 逻辑编号超出 1..=255 范围: {}",
                        onu_id
                    )));
                }
                (0, onu_id, 255u16 + onu_id)
            }
        };

        let isolated_vlan = match self.config.mode {
            BusinessMode::SurveillanceIsolated => self
                .config
                .surveillance_base_vlan
                .map(|base| base.saturating_add(onu_id).min(4094)),
            BusinessMode::TransparentBridge => None,
        };

        let vlan_mode = match isolated_vlan {
            Some(vid) => VlanTagMode::TagPvid {
                vlan_id: vid,
                pbit: self.config.surveillance_pbit,
            },
            None => VlanTagMode::Transparent,
        };

        let bridge_spec = BridgeProvisionSpec {
            alloc_id,
            gem_port_id: traffic_gem_id,
            gal_profile_id: 0x0001,
            bridge_id: 0x0001,
            max_gem_payload: 1518,
            allow_local_uni_bridging: !self.config.anti_loop_enabled && !self.config.client_isolate,
            mac_learning_depth: self.config.mac_learning_depth,
            vlan_mode,
            prefer_extended: false,
        };

        Ok(OnuResourcePlan {
            onu_id,
            omci_gem_id,
            alloc_id,
            traffic_gem_id,
            isolated_vlan,
            upstream_rate_limit_kbps: self.config.upstream_rate_limit_kbps,
            bridge_spec,
        })
    }

    /// 根据限速策略计算每 125us 帧允许分配的最大授权字节数（防单摄像头跑满上行拥塞）。
    pub fn grant_size_bytes(&self, family: PonFamily, default_grant_bytes: u32) -> u32 {
        let Some(kbps) = self.config.upstream_rate_limit_kbps else {
            return default_grant_bytes;
        };
        // kbps * 1000 / 8 bits/byte / 8000 frames/sec = kbps / 64 bytes per 125us frame
        let limit_bytes = (kbps / 64).max(128);
        let max_frame_bytes = match family {
            PonFamily::Gpon => 19_440,
            PonFamily::GponSym | PonFamily::XgPon => 38_880,
            PonFamily::XgsPon => 155_520,
            PonFamily::Epon1G => 15_625,
            PonFamily::Epon10G => 156_250,
        };
        default_grant_bytes.min(limit_bytes).min(max_frame_bytes / 2)
    }

    /// 记录一次从光猫光模块采样并执行基线比对与告警判定，返回本次新触发的告警列表。
    pub fn record_optical_sample(
        &mut self,
        onu_id: u16,
        serial: &str,
        diag: AniGOpticalDiag,
        timestamp_secs: u64,
    ) -> Vec<AlarmRecord> {
        let state = self
            .optical_states
            .entry(onu_id)
            .or_insert_with(|| OnuOpticalState::new(onu_id));

        state.rx_power_dbm = diag.rx_power_dbm;
        state.tx_power_dbm = diag.tx_power_dbm;
        state.bias_current_ma = diag.bias_current_ma;
        state.temperature_c = diag.temperature_c;
        state.voltage_v = diag.voltage_v;
        state.last_updated_secs = timestamp_secs;

        let mut level = OpticalHealthLevel::Unknown;
        let mut pending: Vec<(AlarmKind, AlarmSeverity, String)> = Vec::new();
        let mut to_clear: Vec<AlarmKind> = Vec::new();

        if let Some(rx) = diag.rx_power_dbm {
            level = level.escalate(OpticalHealthLevel::Healthy);
            // 首次读到健康光功率时锁定基线
            if state.baseline_rx_dbm.is_none()
                && rx >= RX_LOW_CRIT_DBM
                && rx <= RX_OVERLOAD_WARN_DBM
            {
                state.baseline_rx_dbm = Some(rx);
            }

            if let Some(base) = state.baseline_rx_dbm {
                let drift = base - rx;
                state.rx_drift_db = Some(drift);
                if drift > RX_DRIFT_CRIT_DB {
                    level = level.escalate(OpticalHealthLevel::Critical);
                    pending.push((
                        AlarmKind::OpticalAttenuationDrift,
                        AlarmSeverity::Critical,
                        format!(
                            "从光猫 {} ({}) 光衰严重劣化：当前接收光功率 {:.2} dBm，较基线 {:.2} dBm 下降 {:.2} dB，请检查光纤弯折或接头污损",
                            onu_id, serial, rx, base, drift
                        ),
                    ));
                } else if drift > RX_DRIFT_WARN_DB {
                    level = level.escalate(OpticalHealthLevel::Warning);
                    pending.push((
                        AlarmKind::OpticalAttenuationDrift,
                        AlarmSeverity::Warning,
                        format!(
                            "从光猫 {} ({}) 光衰劣化预警：当前接收光功率 {:.2} dBm，较基线 {:.2} dBm 下降 {:.2} dB（超过 2.5 dB 阈值）",
                            onu_id, serial, rx, base, drift
                        ),
                    ));
                } else {
                    to_clear.push(AlarmKind::OpticalAttenuationDrift);
                }
            }

            if rx < RX_LOW_CRIT_DBM {
                level = level.escalate(OpticalHealthLevel::Critical);
                pending.push((
                    AlarmKind::OpticalRxLow,
                    AlarmSeverity::Critical,
                    format!(
                        "从光猫 {} ({}) 接收光功率过低：{:.2} dBm（低于 -27.0 dBm 灵敏度底限），存在断链风险",
                        onu_id, serial, rx
                    ),
                ));
            } else {
                to_clear.push(AlarmKind::OpticalRxLow);
            }

            if rx > RX_OVERLOAD_WARN_DBM {
                level = level.escalate(OpticalHealthLevel::Warning);
                pending.push((
                    AlarmKind::OpticalRxOverload,
                    AlarmSeverity::Warning,
                    format!(
                        "从光猫 {} ({}) 接收光功率过载：{:.2} dBm（高于 -7.0 dBm），请检查分光衰减",
                        onu_id, serial, rx
                    ),
                ));
            } else {
                to_clear.push(AlarmKind::OpticalRxOverload);
            }
        }

        if let Some(bias) = diag.bias_current_ma {
            level = level.escalate(OpticalHealthLevel::Healthy);
            if bias > TX_BIAS_CRIT_MA {
                level = level.escalate(OpticalHealthLevel::Critical);
                pending.push((
                    AlarmKind::OpticalBiasHigh,
                    AlarmSeverity::Critical,
                    format!(
                        "从光猫 {} ({}) 激光器偏置电流过高：{:.1} mA（超过 85 mA 严重阈值），光模块存在老化失效风险",
                        onu_id, serial, bias
                    ),
                ));
            } else if bias > TX_BIAS_WARN_MA {
                level = level.escalate(OpticalHealthLevel::Warning);
                pending.push((
                    AlarmKind::OpticalBiasHigh,
                    AlarmSeverity::Warning,
                    format!(
                        "从光猫 {} ({}) 激光器偏置电流偏高：{:.1} mA（超过 70 mA 预警阈值）",
                        onu_id, serial, bias
                    ),
                ));
            } else {
                to_clear.push(AlarmKind::OpticalBiasHigh);
            }
        }

        if let Some(temp) = diag.temperature_c {
            level = level.escalate(OpticalHealthLevel::Healthy);
            if temp > TEMP_CRIT_C {
                level = level.escalate(OpticalHealthLevel::Critical);
                pending.push((
                    AlarmKind::OpticalTempHigh,
                    AlarmSeverity::Critical,
                    format!(
                        "从光猫 {} ({}) 光模块温度过高：{:.1} °C（超过 78 °C 严重阈值）",
                        onu_id, serial, temp
                    ),
                ));
            } else if temp > TEMP_WARN_C {
                level = level.escalate(OpticalHealthLevel::Warning);
                pending.push((
                    AlarmKind::OpticalTempHigh,
                    AlarmSeverity::Warning,
                    format!(
                        "从光猫 {} ({}) 光模块温度偏高：{:.1} °C（超过 68 °C 预警阈值）",
                        onu_id, serial, temp
                    ),
                ));
            } else {
                to_clear.push(AlarmKind::OpticalTempHigh);
            }
        }

        state.health = level;

        for kind in to_clear {
            self.clear_alarm(onu_id, kind);
        }

        let mut emitted = Vec::new();
        for (kind, sev, msg) in pending {
            emitted.push(self.raise_alarm(onu_id, serial, kind, sev, msg, timestamp_secs));
        }
        emitted
    }

    /// 记录从光猫断纤 `LOS` 告警。
    pub fn record_los(&mut self, onu_id: u16, serial: &str, timestamp_secs: u64) -> AlarmRecord {
        if let Some(st) = self.optical_states.get_mut(&onu_id) {
            st.health = OpticalHealthLevel::Critical;
            st.last_updated_secs = timestamp_secs;
        }
        let msg = format!(
            "从光猫 {} ({}) 发生光路断纤（LOS），光信号丢失，请检查对应分支光纤或冷接头",
            onu_id, serial
        );
        self.raise_alarm(
            onu_id,
            serial,
            AlarmKind::LinkLos,
            AlarmSeverity::Critical,
            msg,
            timestamp_secs,
        )
    }

    /// 记录从光猫掉电 `Dying Gasp` 告警。
    pub fn record_dying_gasp(
        &mut self,
        onu_id: u16,
        serial: &str,
        timestamp_secs: u64,
    ) -> AlarmRecord {
        let msg = format!(
            "从光猫 {} ({}) 上报掉电告警（Dying Gasp），远端设备已断电下线",
            onu_id, serial
        );
        self.raise_alarm(
            onu_id,
            serial,
            AlarmKind::PowerDyingGasp,
            AlarmSeverity::Warning,
            msg,
            timestamp_secs,
        )
    }

    /// 记录环路或广播风暴异常告警。
    pub fn record_loop_or_storm(
        &mut self,
        onu_id: u16,
        serial: &str,
        observed_pps: u32,
        timestamp_secs: u64,
    ) -> AlarmRecord {
        let msg = format!(
            "从光猫 {} ({}) 触发防环/广播风暴告警：观测速率 {} pps（阈值 {} pps），已启用隔离保护",
            onu_id, serial, observed_pps, self.config.broadcast_storm_pps_limit
        );
        self.raise_alarm(
            onu_id,
            serial,
            AlarmKind::LoopOrStormDetected,
            AlarmSeverity::Warning,
            msg,
            timestamp_secs,
        )
    }

    /// 当从光猫重新上线时自动清除历史断纤/掉电活跃告警。
    pub fn clear_link_alarms_on_recovery(&mut self, onu_id: u16) {
        self.clear_alarm(onu_id, AlarmKind::LinkLos);
        self.clear_alarm(onu_id, AlarmKind::PowerDyingGasp);
    }

    /// 重置指定从光猫的光衰基线（换纤或重熔后重新标定）。
    pub fn reset_optical_baseline(&mut self, onu_id: u16) {
        if let Some(st) = self.optical_states.get_mut(&onu_id) {
            st.baseline_rx_dbm = st.rx_power_dbm;
            st.rx_drift_db = Some(0.0);
        }
        self.clear_alarm(onu_id, AlarmKind::OpticalAttenuationDrift);
    }

    pub fn optical_state(&self, onu_id: u16) -> Option<&OnuOpticalState> {
        self.optical_states.get(&onu_id)
    }

    pub fn optical_states(&self) -> &BTreeMap<u16, OnuOpticalState> {
        &self.optical_states
    }

    pub fn active_alarms(&self) -> Vec<&AlarmRecord> {
        self.alarms.iter().filter(|a| a.active).collect()
    }

    pub fn all_alarms(&self) -> &[AlarmRecord] {
        &self.alarms
    }

    fn clear_alarm(&mut self, onu_id: u16, kind: AlarmKind) {
        for rec in &mut self.alarms {
            if rec.onu_id == onu_id && rec.kind == kind && rec.active {
                rec.active = false;
            }
        }
    }

    fn raise_alarm(
        &mut self,
        onu_id: u16,
        serial: &str,
        kind: AlarmKind,
        severity: AlarmSeverity,
        message_zh: String,
        timestamp_secs: u64,
    ) -> AlarmRecord {
        // 先将同 ONU 同类型旧活跃告警归档，避免列表重复刷屏
        self.clear_alarm(onu_id, kind);
        let id = self.next_alarm_id;
        self.next_alarm_id += 1;
        let rec = AlarmRecord {
            id,
            timestamp_secs,
            onu_id,
            serial: serial.to_string(),
            kind,
            severity,
            active: true,
            message_zh,
        };
        if self.alarms.len() >= MAX_ALARM_HISTORY {
            self.alarms.remove(0);
        }
        self.alarms.push(rec.clone());
        rec
    }
}
