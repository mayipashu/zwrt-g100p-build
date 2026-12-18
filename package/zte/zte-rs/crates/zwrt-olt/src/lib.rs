// SPDX-License-Identifier: GPL-2.0-only
//! `zwrt-olt` — Pure Open-Source Multi-PON Mini-OLT HAL & Control Engine for ZX279201.
//!
//! Zero external crates, zero closed-source runtime dependencies, zero vendor OUI/SN
//! whitelist restrictions. Supports all 3 PON MAC families integrated in ZX279201 silicon:
//! - GPON & Symmetric GPON (ITU-T G.984.3) via [`gpon::GponMacHal`]
//! - XG-PON & XGS-PON (ITU-T G.987.3 / G.9807.1) via [`xgpon::XgponMacHal`]
//! - 1G-EPON & 10G-EPON (IEEE 802.3ah / 802.3av + CTC 3.0) via [`epon::EponMacHal`]

mod auth;
pub mod bus;
pub mod daemon;
pub mod epon;
pub mod fabric;
pub mod gpon;
pub mod hal;
#[cfg(any(test, feature = "sim"))]
pub mod mock_ont;
pub mod omci;
pub mod policy;
pub mod regs;
pub mod ux3326;
pub mod xgpon;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::bus::{
    clear_fttr_gem_list_sysfs, read_fttr_sysfs_status, LaserSafetyGuard, LinuxSpiBus,
    LinuxUx3326I2c, MiniOltRawSocket, Zx279201Bus, DEFAULT_FTTR_GEM_LIST_PATH,
    DEFAULT_OMCI_RECV_TIMEOUT_MS,
};
use crate::daemon::{
    format_olt_error_zh, forward_discover_to_running_owner, parse_cli_command, parse_pon_family,
    CliCommand, LinuxPonLedController, OltEngine, PonLedController,
};
use crate::epon::EponMacHal;
use crate::fabric::probe_chip;
use crate::gpon::GponMacHal;
use crate::hal::{OltError, PonFamily, PonMacHal, Result};
use crate::omci::{decode_miniolt_rx_frame, encode_miniolt_tx_frame, OmciTransport};
use crate::policy::{LinuxFttrSysfs, MonitoringPolicy, PolicyConfig};
use crate::regs::{gpon as gpon_reg, top, xgpon as xgpon_reg};
use crate::ux3326::{Ux3326Calibration, Ux3326Transceiver};
use crate::xgpon::XgponMacHal;

/// Process-wide async-signal-safe stop flag for `zwrt-olt serve` (`SIGTERM` / `SIGINT`).
static SERVE_STOP_FLAG: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
mod unix_signals {
    use std::os::raw::c_int;
    use std::sync::atomic::Ordering;

    const SIGINT: c_int = 2;
    const SIGTERM: c_int = 15;

    extern "C" {
        fn signal(sig: c_int, handler: extern "C" fn(c_int)) -> usize;
    }

    extern "C" fn handle_stop_signal(_sig: c_int) {
        super::SERVE_STOP_FLAG.store(true, Ordering::SeqCst);
    }

    pub fn install_serve_stop_handlers() {
        super::SERVE_STOP_FLAG.store(false, Ordering::SeqCst);
        unsafe {
            let _ = signal(SIGINT, handle_stop_signal);
            let _ = signal(SIGTERM, handle_stop_signal);
        }
    }
}

#[cfg(not(unix))]
mod unix_signals {
    use std::sync::atomic::Ordering;

    pub fn install_serve_stop_handlers() {
        super::SERVE_STOP_FLAG.store(false, Ordering::SeqCst);
    }
}

/// 懒绑定 `mini-olt` (`0x0701`) 原始套接字的真实 Linux OMCI 传输实现（带硬超时与协作取消）。
pub struct LinuxOmciTransport {
    iface: String,
    sock: Mutex<Option<MiniOltRawSocket>>,
    timeout: Duration,
    cancel: Option<&'static AtomicBool>,
}

impl LinuxOmciTransport {
    pub fn new(iface: impl Into<String>) -> Self {
        Self {
            iface: iface.into(),
            sock: Mutex::new(None),
            timeout: Duration::from_millis(DEFAULT_OMCI_RECV_TIMEOUT_MS),
            cancel: None,
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout.max(Duration::from_millis(1));
        self
    }

    pub fn with_cancel_flag(mut self, cancel: &'static AtomicBool) -> Self {
        self.cancel = Some(cancel);
        self
    }
}

/// Receives and filters raw `0x0701` OMCI frames until a matching `onu_id` arrives, enforcing a
/// real wall-clock `deadline`, cooperative cancellation, and a flood cap on non-matching traffic.
pub fn exchange_wire_with_deadline<F>(
    onu_id: u16,
    deadline: Instant,
    cancel: Option<&AtomicBool>,
    mut recv_until: F,
) -> Result<Vec<u8>>
where
    F: FnMut(Instant, Option<&AtomicBool>, &mut [u8]) -> Result<usize>,
{
    const MAX_NON_MATCHING_FRAMES: usize = 128;
    let timeout = || OltError::Timeout(format!("等待从光猫 ONU {onu_id} 的 OMCI 响应超时"));
    let mut buf = [0u8; 2048];
    let mut non_matching = 0usize;
    loop {
        if cancel.map_or(false, |c| c.load(Ordering::SeqCst)) {
            return Err(OltError::Io(format!(
                "等待从光猫 ONU {onu_id} 的 OMCI 响应已取消"
            )));
        }
        if Instant::now() >= deadline {
            return Err(timeout());
        }
        // The socket can reach the same deadline inside poll(). Keep that failure
        // attributable to this ONU without reclassifying cancellation or link I/O.
        let n = match recv_until(deadline, cancel, &mut buf) {
            Err(OltError::Timeout(_)) => return Err(timeout()),
            result => result?,
        };
        if let Ok((rx_onu, payload)) = decode_miniolt_rx_frame(&buf[..n]) {
            if rx_onu == onu_id {
                return Ok(payload);
            }
        }
        non_matching += 1;
        if non_matching >= MAX_NON_MATCHING_FRAMES {
            return Err(OltError::Timeout(format!(
                "等待从光猫 ONU {onu_id} 的 OMCI 响应期间收到过多无关报文 ({MAX_NON_MATCHING_FRAMES} 帧)，已超时中止"
            )));
        }
    }
}

impl OmciTransport for LinuxOmciTransport {
    fn exchange(&self, family: PonFamily, onu_id: u16, tx_omci: &[u8]) -> Result<Vec<u8>> {
        let wire = encode_miniolt_tx_frame(family, onu_id, tx_omci)?;
        let mut guard = self
            .sock
            .lock()
            .map_err(|_| OltError::Io("OMCI 传输锁异常".to_string()))?;
        if guard.is_none() {
            *guard = Some(MiniOltRawSocket::bind(&self.iface)?);
        }
        let sock = guard.as_ref().expect("socket initialized");
        sock.send_wire(&wire)?;
        let deadline = Instant::now() + self.timeout;
        exchange_wire_with_deadline(onu_id, deadline, self.cancel, |dl, cancel, buf| {
            sock.recv_wire_deadline(buf, dl, cancel)
        })
    }
}

fn build_hal(bus: Arc<dyn Zx279201Bus>, family: PonFamily) -> Result<Box<dyn PonMacHal>> {
    match family {
        PonFamily::Gpon | PonFamily::GponSym => Ok(Box::new(GponMacHal::new(bus, family)?)),
        PonFamily::XgPon | PonFamily::XgsPon => Ok(Box::new(XgponMacHal::new(bus, family)?)),
        PonFamily::Epon1G | PonFamily::Epon10G => Ok(Box::new(EponMacHal::new(bus, family)?)),
    }
}

fn parse_hex_u32(raw: &str) -> std::result::Result<u32, String> {
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if hex.is_empty() {
        return Err(format!("无效十六进制数值: '{raw}'"));
    }
    u32::from_str_radix(hex, 16).map_err(|_| format!("无效十六进制数值: '{raw}'"))
}

const MAX_SPI_REG_ADDR: u32 = 0x01ff_ffff;

fn parse_spi_reg_addr(raw: &str) -> std::result::Result<u32, String> {
    let addr = parse_hex_u32(raw)?;
    if addr > MAX_SPI_REG_ADDR {
        return Err(format!(
            "寄存器地址超出 25-bit SPI 范围 (<= 0x01ffffff): '0x{addr:08x}'"
        ));
    }
    Ok(addr)
}

fn run_reg_peek(bus: &dyn Zx279201Bus, args: &[&str]) -> i32 {
    if args.len() != 1 {
        eprintln!("用法: zwrt-olt reg-peek <hex_addr>");
        return 2;
    }
    let addr = match parse_spi_reg_addr(args[0]) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    match bus.read32(addr) {
        Ok(val) => {
            println!("{{\"ok\":true,\"addr\":\"0x{addr:06x}\",\"value\":\"0x{val:08x}\"}}");
            0
        }
        Err(e) => {
            eprintln!("{}", format_olt_error_zh(&e));
            1
        }
    }
}

fn run_reg_poke(bus: &dyn Zx279201Bus, args: &[&str]) -> i32 {
    if args.len() != 2 {
        eprintln!("用法: zwrt-olt reg-poke <hex_addr> <hex_val>");
        return 2;
    }
    let addr = match parse_spi_reg_addr(args[0]) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    let val = match parse_hex_u32(args[1]) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    if let Err(e) = bus.write32(addr, val) {
        eprintln!("{}", format_olt_error_zh(&e));
        return 1;
    }
    match bus.read32(addr) {
        Ok(readback) => {
            println!(
                "{{\"ok\":true,\"addr\":\"0x{addr:06x}\",\"written\":\"0x{val:08x}\",\"readback\":\"0x{readback:08x}\"}}"
            );
            0
        }
        Err(e) => {
            eprintln!("{}", format_olt_error_zh(&e));
            1
        }
    }
}

fn print_cli_help() {
    println!(
        "用法: zwrt-olt [选项] <子命令>\n\
         选项:\n\
         \x20 --mode <gpon|gpon-sym|xgpon|xgspon|epon-1g|epon-10g>  指定制式（默认 gpon）\n\
         \x20 --port <0>                                             指定板级 PON 端口（仅支持 0）\n\
         \x20 --spi-dev <路径>                                       SPI 设备路径（默认 /dev/peripheral）\n\
         \x20 --i2c-dev <路径>                                       光模块 I2C 设备路径（默认自动发现）\n\
         \x20 --cal-file <路径>                                      UX3326S 标定文件路径（开光时须与本机出厂标定一致）\n\
         \x20 --omci-iface <网口>                                    OMCI 通道网口（默认 mini-olt）\n\
         \x20 --fttr-sysfs <目录>                                    FTTR 网口 sysfs 目录\n\
         子命令:\n\
         \x20 probe                                                  探测 ZX279201 芯片标识\n\
         \x20 status                                                 输出当前 OLT 状态及光模块 JSON\n\
         \x20 diag                                                   输出 UX3326S 光模块实时诊断 JSON\n\
         \x20 laser-off                                              一次性安全关光并拉低 GPIO6 复位\n\
         \x20 serve [--state-file 路径] [--auth-config 路径] [--policy transparent|surveillance] [--isolate on|off] [--enable-laser]\n\
         \x20                                                        按需前台运行测距与监控服务（开光须由系统服务监管）\n\
         \x20 onus                                                   列出在线从光猫列表 JSON\n\
         \x20 discover [--state-file 路径]                           向运行中服务转发一次静默发现窗口（离线拒绝）\n\
         \x20 mode [制式]                                            查询或请求切换 PON 制式\n\
         \x20 policy [transparent|surveillance] [--vlan N]           查询或设置监控隔离策略\n\
         \x20 alarms [--all]                                         查询光衰/断纤/掉电告警\n\
         \x20 isolate [on|off|status]                                控制或查询 fttr0 客户端隔离\n\
         \x20 reg-peek <hex_addr>                                    读取 ZX279201 SPI 寄存器（调试）\n\
         \x20 reg-poke <hex_addr> <hex_val>                          写入 ZX279201 SPI 寄存器（调试）"
    );
}

// Preserve the initiating error even when the emergency shutdown also fails.
fn with_shutdown_error(cause: OltError, shutdown: Result<()>) -> OltError {
    match shutdown {
        Ok(()) => cause,
        Err(e) => OltError::SafetyInterlock(format!("{cause}；安全关光校验失败: {e}")),
    }
}

fn run_one_shot_laser_off(
    linux_bus: &LinuxSpiBus,
    pon_port: u8,
    gem_list_path: &Path,
    explicit_spi: bool,
) -> i32 {
    if let Err(e) = crate::fabric::validate_pon_port(pon_port) {
        eprintln!("{}", format_olt_error_zh(&e));
        return 2;
    }

    let mut hard_err: Option<String> = None;
    let mut any_hw_channel = false;

    if let Some(ctrl) = linux_bus.fttr_ctrl_path() {
        any_hw_channel = true;
        if let Err(e) = fs::write(ctrl, "tx_disable=1\n") {
            hard_err.get_or_insert_with(|| format!("写入内核关光控制节点失败: {e}"));
        }
    }

    if linux_bus.dev_path().exists() || explicit_spi {
        any_hw_channel = true;
        let gpon_cfg = regs::pon_reg(gpon_reg::GDTX_TX_CFG, pon_port);
        if let Err(e) = linux_bus.modify32(
            gpon_cfg,
            gpon_reg::GDTX_TX_CFG_TXEN,
            gpon_reg::GDTX_TX_CFG_PONDIS_SOFT,
        ) {
            hard_err.get_or_insert_with(|| format_olt_error_zh(&e));
        } else {
            match linux_bus.read32(gpon_cfg) {
                Ok(v) if v == 0xffff_ffff => {
                    hard_err.get_or_insert_with(|| {
                        format!("关光后回读 GPON TX 寄存器异常 (0x{gpon_cfg:06x}=0xffffffff)")
                    });
                }
                Ok(v)
                    if (v & gpon_reg::GDTX_TX_CFG_PONDIS_SOFT) == 0
                        || (v & gpon_reg::GDTX_TX_CFG_TXEN) != 0 =>
                {
                    hard_err.get_or_insert_with(|| {
                        format!("关光后 GPON TX 寄存器未确认关闭 (0x{gpon_cfg:06x}=0x{v:08x})")
                    });
                }
                Ok(_) => {}
                Err(e) => {
                    hard_err.get_or_insert_with(|| format_olt_error_zh(&e));
                }
            }
        }

        let xg_cfg = regs::pon_reg(xgpon_reg::XGDTX_TX_CFG, pon_port);
        if let Err(e) = linux_bus.modify32(
            xg_cfg,
            xgpon_reg::XGDTX_TX_CFG_TXEN,
            xgpon_reg::XGDTX_TX_CFG_PONDIS,
        ) {
            hard_err.get_or_insert_with(|| format_olt_error_zh(&e));
        } else {
            match linux_bus.read32(xg_cfg) {
                Ok(v) if v == 0xffff_ffff => {
                    hard_err.get_or_insert_with(|| {
                        format!("关光后回读 10G TX 寄存器异常 (0x{xg_cfg:06x}=0xffffffff)")
                    });
                }
                Ok(v)
                    if (v & xgpon_reg::XGDTX_TX_CFG_PONDIS) == 0
                        || (v & xgpon_reg::XGDTX_TX_CFG_TXEN) != 0 =>
                {
                    hard_err.get_or_insert_with(|| {
                        format!("关光后 10G TX 寄存器未确认关闭 (0x{xg_cfg:06x}=0x{v:08x})")
                    });
                }
                Ok(_) => {}
                Err(e) => {
                    hard_err.get_or_insert_with(|| format_olt_error_zh(&e));
                }
            }
        }

        if let Err(e) = linux_bus.write32(top::REG_GPIO_DIR_OUT, 0) {
            hard_err.get_or_insert_with(|| format_olt_error_zh(&e));
        } else {
            match linux_bus.read32(top::REG_GPIO_DIR_OUT) {
                Ok(v) if v == 0xffff_ffff => {
                    hard_err.get_or_insert_with(|| {
                        "关光后回读 GPIO6 寄存器异常 (0xffffffff)".to_string()
                    });
                }
                Ok(v) if (v & top::GPIO6_UX3326_RST_N_BIT) != 0 => {
                    hard_err.get_or_insert_with(|| {
                        format!("关光后 GPIO6 硬件复位脚未拉低 (0x{v:08x})")
                    });
                }
                Ok(_) => {}
                Err(e) => {
                    hard_err.get_or_insert_with(|| format_olt_error_zh(&e));
                }
            }
        }

        match linux_bus.read32(top::REG_MINIOLT_TX_DIS) {
            Ok(v) if v == 0xffff_ffff => {
                hard_err.get_or_insert_with(|| {
                    "关光后回读主关光位 0x004400 异常 (0xffffffff)".to_string()
                });
            }
            Ok(v) if (v & top::MINIOLT_TX_DIS_BIT) == 0 => {
                hard_err.get_or_insert_with(|| {
                    format!("关光后硬件主关光位 0x004400 未置 1 (0x{v:08x})")
                });
            }
            Ok(_) => {}
            Err(e) => {
                hard_err.get_or_insert_with(|| format_olt_error_zh(&e));
            }
        }
    }

    if let Some(ctrl) = linux_bus.fttr_ctrl_path() {
        // Deactivate kernel fttr_ctrl (patch 765: `disable=1` asserts laser OFF + clears fttr_ctrl_active).
        if let Err(e) = fs::write(ctrl, "disable=1\n") {
            hard_err.get_or_insert_with(|| format!("停用内核 fttr_ctrl (disable=1) 失败: {e}"));
        }
    }

    if let Some(status_path) = linux_bus.fttr_status_path() {
        any_hw_channel = true;
        // Neither sysfs shutdown command drives GPIO6 when /dev/peripheral is absent.
        if let Err(e) = read_fttr_sysfs_status(status_path).and_then(|st| st.verify_shutdown()) {
            hard_err.get_or_insert_with(|| format_olt_error_zh(&e));
        }
    }

    if gem_list_path.exists() {
        if let Err(e) = clear_fttr_gem_list_sysfs(gem_list_path) {
            hard_err.get_or_insert_with(|| format_olt_error_zh(&e));
        }
    }

    let led = LinuxPonLedController::default();
    if !led.is_muted() {
        let _ = led.set_brightness(false);
    }

    if !any_hw_channel {
        hard_err.get_or_insert_with(|| {
            "未检测到可验证的下联光口关光硬件通道（缺少 fttr_ctrl 与 /dev/peripheral）"
                .to_string()
        });
    } else if linux_bus.fttr_status_path().is_none() {
        // A successful write alone cannot establish that permission was revoked.
        hard_err.get_or_insert_with(|| "缺少内核 fttr_status，无法确认下行激光已关闭".to_string());
    }

    if let Some(err) = hard_err {
        eprintln!("{err}");
        return 1;
    }

    println!(
        "{{\"操作\":\"安全关光\",\"结果\":\"已完成\",\"下行激光已开启\":false,\"gpio6已释放\":false,\"说明\":\"已关闭下行激光器并将光模块硬件复位脚拉低\"}}"
    );
    0
}

/// 按严格安全联锁顺序准备 `serve` 守护对象：
/// 1. 先向 `fttr_ctrl` 写 `"enable=1\n"`（内核配置 PON SerDes 并注册 `/dev/peripheral`，
///    但严格保持 `tx_disable=1` / `laser_allowed=0` 关光态，绝不提前伪造 `laser_allowed=true`）；
/// 2. 武装 `LaserSafetyGuard`（立即强制 `tx_disable=1` + GPON/10G 关光 + 拉低 GPIO6），
///    并绑定 `fttr_status` 供全部初始化完成后执行真实的 `laser_allowed=1` 回读校验；
/// 3. 若武装失败，立即向 `fttr_ctrl` 写 `"tx_disable=1\n"` 与 `"disable=1\n"` 安全收尾。
pub fn arm_serve_safety_guard(
    bus: Arc<dyn Zx279201Bus>,
    pon_port: u8,
    fttr_ctrl_path: Option<PathBuf>,
    fttr_status_path: Option<PathBuf>,
    gem_list_path: Option<PathBuf>,
) -> Result<LaserSafetyGuard> {
    crate::fabric::validate_pon_port(pon_port)?;
    bus.set_laser_allowed_state(false);
    if fttr_ctrl_path.is_some() && fttr_status_path.is_none() {
        return Err(OltError::SafetyInterlock(
            "已绑定 fttr_ctrl 但缺少 fttr_status 回读路径，拒绝启动服务".to_string(),
        ));
    }
    let verify_off = |path: &Path| {
        if read_fttr_sysfs_status(path)?.confirms_laser_off() {
            Ok(())
        } else {
            Err(OltError::SafetyInterlock("内核未确认下行激光已关闭".to_string()))
        }
    };
    let cleanup = |cause| {
        let (Some(ctrl), Some(status)) = (fttr_ctrl_path.as_deref(), fttr_status_path.as_deref())
        else {
            return cause;
        };
        // Attempt both writes even if the first fails.
        let shutdown = fs::write(ctrl, "tx_disable=1\n")
            .and(fs::write(ctrl, "disable=1\n"))
            .map_err(OltError::from)
            .and_then(|_| verify_off(status));
        with_shutdown_error(cause, shutdown)
    };
    if let Some(ref ctrl) = fttr_ctrl_path {
        fs::write(ctrl, "enable=1\n").map_err(|e| {
            cleanup(OltError::SafetyInterlock(format!(
                "激活内核 fttr_ctrl (enable=1) 失败: {e}"
            )))
        })?;
    }

    let guard = LaserSafetyGuard::arm(bus, pon_port, fttr_ctrl_path.clone(), gem_list_path)
        .map_err(cleanup)?
        .with_deactivate_ctrl_on_shutdown(fttr_ctrl_path.is_some())
        .with_fttr_status_path(fttr_status_path);
    if let Some(path) = guard.fttr_status_path() {
        if let Err(e) = verify_off(path) {
            return Err(with_shutdown_error(e, guard.shutdown_safe_off()));
        }
    }
    Ok(guard)
}

/// Configures the ZX279201 (`ChipType 0x201d`) Mini-OLT PON SerDes via sibling `miniolt_power`
/// sysfs. Verified from OEM `plat_132.ko:zx_pon_clk_init_201` (`0x1213c..0x12160`): on chip
/// `0x201d`, BOTH standard 1.244G GPON (`lan_pon_mode_201 == '0'`) and 2.488G GPON-SYM
/// unconditionally use `mode_gpon_syn_cfg_201` (`"gpon-sym"`, 2.488G SerDes) paired with
/// `0x03004a = 0x0f54` (`oversampling_sel=1`, 2x oversampling) + `0x030251 = 0x07fd_07ff`.
/// Falls back cleanly to `"1"` on older kernels that only accept boolean `0`/`1`.
pub fn configure_miniolt_serdes_mode(
    fttr_ctrl_path: Option<&Path>,
    family: PonFamily,
) -> Result<Option<&'static str>> {
    let token = match family {
        PonFamily::Gpon | PonFamily::GponSym => "gpon-sym",
        _ => return Ok(None),
    };
    let Some(ctrl) = fttr_ctrl_path else {
        return Ok(None);
    };
    let power_path = ctrl.with_file_name("miniolt_power");
    if !power_path.exists() {
        return Ok(None);
    }
    write_miniolt_power_with_fallback(&power_path, token, |p, data| fs::write(p, data))
}

fn write_miniolt_power_with_fallback<F>(
    power_path: &Path,
    token: &'static str,
    mut writer: F,
) -> Result<Option<&'static str>>
where
    F: FnMut(&Path, &str) -> std::io::Result<()>,
{
    match writer(power_path, &format!("{token}\n")) {
        Ok(()) => Ok(Some(token)),
        Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => {
            writer(power_path, "1\n").map_err(|e2| {
                OltError::SafetyInterlock(format!(
                    "设置 miniolt_power 回退 1 失败 ({}): {e2}",
                    power_path.display()
                ))
            })?;
            Ok(Some("1"))
        }
        Err(e) => Err(OltError::SafetyInterlock(format!(
            "设置 miniolt_power={token} 失败 ({}): {e}",
            power_path.display()
        ))),
    }
}

// The environment flag alone is not proof: the waiting init supervisor
// records its PID before spawning serve. Never trust a CLI-selected state path.
fn supervised_laser(marker: Option<&str>, status: &Path, owner: &Path) -> bool {
    if marker != Some("1") {
        return false;
    }
    let (Ok(status), Ok(owner)) = (fs::read_to_string(status), fs::read_to_string(owner)) else {
        return false;
    };
    let parent = status
        .lines()
        .find_map(|line| line.strip_prefix("PPid:")?.trim().parse::<u32>().ok());
    let supervisor = owner.lines().next().and_then(|pid| pid.parse::<u32>().ok());
    matches!(parent, Some(pid) if pid > 1 && Some(pid) == supervisor)
}

/// 按需 CLI 主入口（0 常驻后台线程，既可供独立 `zwrt-olt` 调用也可复用为 `zte-core` 多调用子命令）。
pub fn run_cli(args: &[String]) -> i32 {
    let args = match args.first().map(String::as_str) {
        Some(first) if first == "zwrt-olt" || first.ends_with("/zwrt-olt") => &args[1..],
        _ => args,
    };
    let mut family = PonFamily::Gpon;
    let mut explicit_mode: Option<PonFamily> = None;
    let mut pon_port: u8 = 0;
    let mut spi_dev: Option<String> = None;
    let mut i2c_dev: Option<String> = None;
    let mut cal_file: Option<PathBuf> = None;
    let mut omci_iface = String::from("mini-olt");
    let mut fttr_sysfs: Option<String> = None;
    let mut sub_args: Vec<&str> = Vec::new();

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" | "help" => {
                print_cli_help();
                return 0;
            }
            "--mode" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("参数错误: --mode 缺少制式名称");
                    return 2;
                };
                match parse_pon_family(val) {
                    Ok(f) => {
                        family = f;
                        explicit_mode = Some(f);
                    }
                    Err(e) => {
                        eprintln!("{}", format_olt_error_zh(&e));
                        return 2;
                    }
                }
                i += 2;
            }
            "--port" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("参数错误: --port 缺少端口号");
                    return 2;
                };
                match val.parse::<u8>() {
                    Ok(p) if regs::is_supported_pon_port(p) => pon_port = p,
                    _ => {
                        eprintln!("参数错误: 无效 PON 端口号 '{val}'（当前板级仅支持端口 0）");
                        return 2;
                    }
                }
                i += 2;
            }
            "--spi-dev" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("参数错误: --spi-dev 缺少设备路径");
                    return 2;
                };
                spi_dev = Some(val.clone());
                i += 2;
            }
            "--i2c-dev" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("参数错误: --i2c-dev 缺少设备路径");
                    return 2;
                };
                i2c_dev = Some(val.clone());
                i += 2;
            }
            "--cal-file" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("参数错误: --cal-file 缺少文件路径");
                    return 2;
                };
                cal_file = Some(PathBuf::from(val));
                i += 2;
            }
            "--omci-iface" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("参数错误: --omci-iface 缺少网口名称");
                    return 2;
                };
                omci_iface = val.clone();
                i += 2;
            }
            "--fttr-sysfs" => {
                let Some(val) = args.get(i + 1) else {
                    eprintln!("参数错误: --fttr-sysfs 缺少目录路径");
                    return 2;
                };
                fttr_sysfs = Some(val.clone());
                i += 2;
            }
            other => {
                sub_args.push(other);
                i += 1;
            }
        }
    }

    let explicit_spi = spi_dev.is_some();
    let linux_bus = Arc::new(match spi_dev {
        Some(path) => LinuxSpiBus::new(path, None, None),
        None => LinuxSpiBus::open_default(),
    });
    let bus: Arc<dyn Zx279201Bus> = linux_bus.clone();

    if sub_args.first().copied() == Some("probe") {
        return match probe_chip(bus.as_ref()) {
            Ok(info) => {
                println!(
                    "{{\"ok\":true,\"chip_id\":\"0x{:04x}\",\"raw_chip_id\":\"0x{:08x}\",\"version_data\":\"0x{:08x}\",\"init_sta\":\"0x{:08x}\"}}",
                    info.chip_id, info.raw_chip_id, info.version_data, info.init_sta
                );
                0
            }
            Err(e) => {
                eprintln!("{}", format_olt_error_zh(&e));
                1
            }
        };
    }

    if matches!(sub_args.first().copied(), Some("reg-peek" | "reg_peek")) {
        return run_reg_peek(bus.as_ref(), &sub_args[1..]);
    }

    if matches!(sub_args.first().copied(), Some("reg-poke" | "reg_poke")) {
        return run_reg_poke(bus.as_ref(), &sub_args[1..]);
    }

    let gem_list_path = match fttr_sysfs {
        Some(ref dir) => PathBuf::from(dir).join("fttr_gem_list"),
        None => PathBuf::from(DEFAULT_FTTR_GEM_LIST_PATH),
    };

    if matches!(
        sub_args.first().copied(),
        Some("laser-off" | "laser_off" | "stop-hw")
    ) {
        return run_one_shot_laser_off(linux_bus.as_ref(), pon_port, &gem_list_path, explicit_spi);
    }

    let parsed_cmd = match parse_cli_command(&sub_args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{}", format_olt_error_zh(&e));
            return 2;
        }
    };

    if matches!(&parsed_cmd, CliCommand::Serve(opts) if opts.enable_laser)
        && !supervised_laser(
            std::env::var("ZWRT_OLT_SUPERVISED").ok().as_deref(),
            Path::new("/proc/self/status"),
            Path::new("/var/run/zwrt-olt/supervisor"),
        )
    {
        eprintln!("拒绝在无监管的前台进程中开光，请通过下联光口服务启动");
        return 1;
    }

    // Single-owner discovery forwarding (P1): NEVER open hardware or spawn a second hardware-owning
    // OLT engine for `discover`; forward to the running `serve` owner or reject offline scans!
    if let CliCommand::Discover { ref state_file } = parsed_cmd {
        return match forward_discover_to_running_owner(
            state_file,
            explicit_mode,
            Duration::from_secs(5),
        ) {
            Ok(json) => {
                println!("{json}");
                0
            }
            Err(e) => {
                eprintln!("{}", format_olt_error_zh(&e));
                1
            }
        };
    }

    let hal = match build_hal(bus.clone(), family) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("{}", format_olt_error_zh(&e));
            return 1;
        }
    };
    let sysfs = match fttr_sysfs {
        Some(dir) => LinuxFttrSysfs::new(dir),
        None => LinuxFttrSysfs::default(),
    };
    let policy = MonitoringPolicy::new(PolicyConfig::transparent(), Box::new(sysfs));
    let mut engine = OltEngine::new(
        pon_port,
        hal,
        Box::new(LinuxOmciTransport::new(omci_iface).with_cancel_flag(&SERVE_STOP_FLAG)),
        policy,
    )
    .with_spi_bus(bus.clone());

    let needs_transceiver = matches!(
        parsed_cmd,
        CliCommand::Serve(_) | CliCommand::Status | CliCommand::Diag
    ) || cal_file.is_some()
        || i2c_dev.is_some();

    // Fail-closed calibration loading (P0-01) + passive diagnostic fast path (P1):
    // - Explicitly provided `--cal-file` MUST load & validate cleanly (never silently `.ok()` to None).
    // - Full MTD flash scan runs ONLY for active `serve`, NEVER on passive `diag`/`status`.
    let cal = if matches!(parsed_cmd, CliCommand::Serve(_)) {
        Ux3326Calibration::load_for_activation(cal_file.as_deref()).map(Some)
    } else if let Some(path) = cal_file.as_deref() {
        Ux3326Calibration::load_file(path).map(Some)
    } else {
        Ok(needs_transceiver.then(Ux3326Calibration::load_from_filesystem_only).flatten())
    };
    let cal = match cal {
        Ok(cal) => cal,
        Err(e) => {
            eprintln!("{}", format_olt_error_zh(&e));
            return 1;
        }
    };
    let i2c_opt = if needs_transceiver {
        match i2c_dev {
            Some(path) => Some(LinuxUx3326I2c::new(path)),
            None => LinuxUx3326I2c::discover(),
        }
    } else {
        None
    };
    if let Some(i2c) = i2c_opt {
        let xcvr = Ux3326Transceiver::new(Arc::new(i2c), cal).with_fttr_sysfs(
            linux_bus.fttr_ctrl_path().map(Path::to_path_buf),
            linux_bus.fttr_status_path().map(Path::to_path_buf),
        );
        engine = engine.with_ux3326(xcvr, Some(bus.clone()));
    }

    if let CliCommand::Serve(opts) = parsed_cmd {
        unix_signals::install_serve_stop_handlers();

        if opts.enable_laser
            && (linux_bus.fttr_ctrl_path().is_none() || linux_bus.fttr_status_path().is_none())
        {
            eprintln!(
                "{}",
                format_olt_error_zh(&OltError::SafetyInterlock(
                    "缺少内核 fttr_ctrl / fttr_status 安全联锁控制节点，拒绝开启下行激光"
                        .to_string()
                ))
            );
            return 1;
        }

        let guard = match arm_serve_safety_guard(
            bus.clone(),
            pon_port,
            linux_bus.fttr_ctrl_path().map(Path::to_path_buf),
            linux_bus.fttr_status_path().map(Path::to_path_buf),
            Some(gem_list_path),
        ) {
            Ok(g) => g,
            Err(e) => {
                daemon::write_serve_fault_file(&opts.state_file, &format_olt_error_zh(&e));
                eprintln!("{}", format_olt_error_zh(&e));
                return 1;
            }
        };
        if let Err(e) = configure_miniolt_serdes_mode(linux_bus.fttr_ctrl_path(), family) {
            let _ = guard.shutdown_safe_off();
            daemon::write_serve_fault_file(&opts.state_file, &format_olt_error_zh(&e));
            eprintln!("{}", format_olt_error_zh(&e));
            return 1;
        }
        engine = engine.with_safety_guard(guard);

        return match engine.run_serve_loop(&opts, &SERVE_STOP_FLAG, None) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("{}", format_olt_error_zh(&e));
                1
            }
        };
    }

    match engine.execute_cli(&sub_args) {
        Ok(json) => {
            println!("{json}");
            0
        }
        Err(e) => {
            eprintln!("{}", format_olt_error_zh(&e));
            1
        }
    }
}

#[cfg(test)]
mod integration_tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    use crate::arm_serve_safety_guard;
    use crate::bus::{InMemoryBus, LaserSafetyGuard, MockUx3326I2c, Zx279201Bus};
    use crate::daemon::OltEngine;
    use crate::epon::EponMacHal;
    use crate::gpon::GponMacHal;
    use crate::hal::{
        ControlMsg, GemRoute, GrantEntry, OltError, PonFamily, PonMacHal, RangingMeta, Result,
    };
    use crate::omci::OmciTransport;
    use crate::policy::{MemoryFttrSysfs, MonitoringPolicy, PolicyConfig};
    use crate::ux3326::{
        Ux3326Calibration, Ux3326Transceiver, UX3326S_CNT_PAGE81, UX3326S_CNT_PAGE82,
        UX3326S_CNT_PAGE83, UX3326S_CNT_PAGE84, UX3326S_CNT_PAGE85, UX3326S_LEN_LOWER_A2,
        UX3326S_LEN_PAGE80, UX3326S_REG_CALIB_COEFF_START,
    };
    use crate::xgpon::XgponMacHal;

    struct DummyOmci;
    impl OmciTransport for DummyOmci {
        fn exchange(&self, _family: PonFamily, _onu_id: u16, _tx_omci: &[u8]) -> Result<Vec<u8>> {
            Err(OltError::Timeout("测试桩无远端 OMCI".to_string()))
        }
    }

    pub(crate) fn make_v2_cal() -> Ux3326Calibration {
        let mut lower_a2 = [0x11u8; UX3326S_LEN_LOWER_A2];
        lower_a2[UX3326S_REG_CALIB_COEFF_START as usize] = 0x5a;
        lower_a2[UX3326S_REG_CALIB_COEFF_START as usize + 39] = 0xa5;
        let mut page80 = [0x22u8; UX3326S_LEN_PAGE80];
        page80[0x10] = 0x40;
        let p81 = [0x155u16; UX3326S_CNT_PAGE81];
        let p82 = [0x2aau16; UX3326S_CNT_PAGE82];
        let p83 = [0x099u16; UX3326S_CNT_PAGE83];
        let p84 = [0x301u16; UX3326S_CNT_PAGE84];
        let p85 = [0x15u8; UX3326S_CNT_PAGE85];
        let blob =
            Ux3326Calibration::build_5744_blob(&lower_a2, &page80, &p81, &p82, &p83, &p84, &p85);
        Ux3326Calibration::parse_5744(&blob).unwrap()
    }

    #[derive(Clone, Copy)]
    enum LinkFault {
        Timeout,
        ResetLow,
        ResetPulse,
        Brownout,
    }

    /// Wrapper around `GponMacHal` that audits laser-safety ordering during `init_link` & `set_tx_enable`
    /// and optionally simulates kernel `fttr_status` transition or `init_link` failure.
    struct OrderAuditingHal {
        inner: GponMacHal,
        bus: Arc<InMemoryBus>,
        i2c: Arc<MockUx3326I2c>,
        ctrl_path: PathBuf,
        status_path: PathBuf,
        events: Arc<Mutex<Vec<String>>>,
        kernel_grants_laser_after_init: bool,
        link_fault: Option<LinkFault>,
    }

    impl PonMacHal for OrderAuditingHal {
        fn family(&self) -> PonFamily {
            self.inner.family()
        }

        fn init_link(&self, pon: u8) -> Result<()> {
            // HARD INVARIANT: During PON MAC init, UX3326S MUST already be calibrated,
            // AND laser MUST STILL BE OFF (`laser_allowed=false`, NOT `tx_disable=0`)!
            assert!(
                !self.bus.is_laser_allowed(),
                "laser_allowed must remain false during init_link"
            );
            let ctrl_now = fs::read_to_string(&self.ctrl_path).unwrap_or_default();
            assert_ne!(
                ctrl_now, "tx_disable=0\n",
                "tx_disable=0 must NOT be written before init_link succeeds"
            );
            assert!(self.i2c.is_unlocked(), "UX3326S must be unlocked before init_link");
            assert_eq!(self.i2c.latch_pulse_count(), 1, "UX3326S latch must complete before init_link");

            self.events
                .lock()
                .unwrap()
                .push(format!("init_link:ctrl={}", ctrl_now.trim()));

            if matches!(self.link_fault, Some(LinkFault::Timeout)) {
                return Err(OltError::Timeout("模拟 PON MAC 初始化失败".to_string()));
            }
            self.inner.init_link(pon)?;
            use crate::regs::top::{GPIO6_UX3326_RST_N_BIT, REG_GPIO_DIR_OUT};
            match self.link_fault {
                Some(LinkFault::ResetLow) => self.bus.write32(REG_GPIO_DIR_OUT, 0)?,
                Some(LinkFault::ResetPulse) => {
                    self.bus.write32(REG_GPIO_DIR_OUT, 0)?;
                    self.bus.write32(REG_GPIO_DIR_OUT, GPIO6_UX3326_RST_N_BIT)?;
                }
                Some(LinkFault::Brownout) => self.i2c.inject_full_por_wipe(),
                _ => {}
            }

            // Simulate kernel patch 765 accepting the upcoming `tx_disable=0` after init_link succeeds.
            if self.kernel_grants_laser_after_init {
                fs::write(
                    &self.status_path,
                    "ready=1 chip_id=0x201d0000 pon_abs=0 bob_reset_n=1 tx_disable=0 fttr_ctrl_en=1 pon_configured=1 compat_active=1 laser_allowed=1\n",
                )
                .unwrap();
                self.bus.seed_reg(crate::regs::top::REG_MINIOLT_TX_DIS, 0);
            }
            Ok(())
        }

        fn set_tx_enable(&self, pon: u8, framing_en: bool, laser_on: bool) -> Result<()> {
            let ctrl_now = fs::read_to_string(&self.ctrl_path).unwrap_or_default();
            if laser_on {
                assert_eq!(
                    ctrl_now, "tx_disable=0\n",
                    "tx_disable=0 must be written and verified before enabling MAC TX laser"
                );
                assert!(
                    self.bus.is_laser_allowed(),
                    "bus laser_allowed must be true only after fttr_status readback"
                );
            }
            self.events.lock().unwrap().push(format!(
                "set_tx_enable:framing={framing_en}:laser={laser_on}:ctrl={}",
                ctrl_now.trim()
            ));
            self.inner.set_tx_enable(pon, framing_en, laser_on)
        }

        fn send_control(&self, pon: u8, msg: &ControlMsg, repeat: u8) -> Result<()> {
            self.inner.send_control(pon, msg, repeat)
        }

        fn poll_control(&self, pon: u8) -> Result<Option<(ControlMsg, RangingMeta)>> {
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

    #[test]
    fn laser_interlock_strict_order_sysfs_readback_and_fail_safe_shutdown() {
        let root = std::env::temp_dir().join(format!(
            "zwrt_olt_laser_order_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        // --- Scenario A: Happy path strict ordering ---
        // enable=1 (laser OFF) -> bob_reset=1 + UX3326S 5744B init -> PON MAC init (laser OFF)
        // -> tx_disable=0 + fttr_status laser_allowed=1 readback -> MAC laser ON -> safe shutdown on drop!
        {
            let ctrl = root.join("fttr_ctrl");
            let status = root.join("fttr_status");
            let gems = root.join("fttr_gem_list");
            fs::write(
                &status,
                "ready=1 chip_id=0x201d0000 pon_abs=0 bob_reset_n=0 tx_disable=1 fttr_ctrl_en=1 pon_configured=1 compat_active=1 laser_allowed=0\n",
            )
            .unwrap();
            fs::write(&gems, "256\n").unwrap();

            let bus = Arc::new(InMemoryBus::new_zx279201());
            let i2c = Arc::new(MockUx3326I2c::with_gpio6_bus(bus.clone()));
            i2c.seed_ddm_6d([0x28, 0x80, 0x80, 0xe8, 0x18, 0x6a, 0x4e, 0x20, 0x00, 0x64]);
            let events = Arc::new(Mutex::new(Vec::new()));

            let guard = arm_serve_safety_guard(
                bus.clone(),
                0,
                Some(ctrl.clone()),
                Some(status.clone()),
                Some(gems.clone()),
            )
            .unwrap();
            assert!(!bus.is_laser_allowed());
            assert!(!guard.is_laser_active());
            assert_eq!(fs::read_to_string(&ctrl).unwrap(), "tx_disable=1\n");

            let hal = Box::new(OrderAuditingHal {
                inner: GponMacHal::new(bus.clone(), PonFamily::Gpon).unwrap(),
                bus: bus.clone(),
                i2c: i2c.clone(),
                ctrl_path: ctrl.clone(),
                status_path: status.clone(),
                events: events.clone(),
                kernel_grants_laser_after_init: true,
                link_fault: None,
            });
            let xcvr = Ux3326Transceiver::new(i2c.clone(), Some(make_v2_cal()))
                .with_sleep_enabled(false)
                .with_fttr_sysfs(Some(ctrl.clone()), Some(status.clone()));
            let policy = MonitoringPolicy::new(
                PolicyConfig::transparent(),
                Box::new(MemoryFttrSysfs::new()),
            );
            let mut engine = OltEngine::new(0, hal, Box::new(DummyOmci), policy)
                .with_ux3326(xcvr, Some(bus.clone()))
                .with_safety_guard(guard);

            engine.start(true).unwrap();
            assert!(engine.is_laser_enabled());
            assert!(bus.is_laser_allowed());
            assert_eq!(fs::read_to_string(&ctrl).unwrap(), "tx_disable=0\n");

            let st_json = engine.status_json();
            assert!(st_json.contains("\"下行激光已开启\":true"));
            assert!(st_json.contains("\"发射光功率dBm\":3.01"));
            assert!(st_json.contains("\"初始化校验通过\":true"));

            let ev = events.lock().unwrap().clone();
            assert_eq!(ev.len(), 2);
            assert!(ev[0].starts_with("init_link:ctrl=bob_reset=1"));
            assert_eq!(ev[1], "set_tx_enable:framing=true:laser=true:ctrl=tx_disable=0");

            // Drop engine -> LaserSafetyGuard Drop MUST force laser OFF, GPIO6 LOW, disable=1!
            drop(engine);
            assert!(!bus.is_laser_allowed());
            assert_eq!(fs::read_to_string(&ctrl).unwrap(), "disable=1\n");
            assert_eq!(
                bus.peek_reg(crate::regs::gpon::GDTX_TX_CFG)
                    & crate::regs::gpon::GDTX_TX_CFG_PONDIS_SOFT,
                1
            );
            assert_eq!(
                bus.peek_reg(crate::regs::top::REG_GPIO_DIR_OUT)
                    & crate::regs::top::GPIO6_UX3326_RST_N_BIT,
                0
            );
            assert_eq!(fs::read_to_string(&gems).unwrap(), "\n");
        }

        // --- Scenario B: fttr_status readback stays laser_allowed=0 -> MUST fail & NOT lie ---
        {
            let ctrl = root.join("fttr_ctrl_b");
            let status = root.join("fttr_status_b");
            fs::write(
                &status,
                "ready=1 chip_id=0x201d0000 pon_abs=0 bob_reset_n=1 tx_disable=1 fttr_ctrl_en=1 pon_configured=1 compat_active=1 laser_allowed=0\n",
            )
            .unwrap();

            let bus = Arc::new(InMemoryBus::new_zx279201());
            let i2c = Arc::new(MockUx3326I2c::with_gpio6_bus(bus.clone()));
            let events = Arc::new(Mutex::new(Vec::new()));

            let guard = arm_serve_safety_guard(
                bus.clone(),
                0,
                Some(ctrl.clone()),
                Some(status.clone()),
                None,
            )
            .unwrap();
            let hal = Box::new(OrderAuditingHal {
                inner: GponMacHal::new(bus.clone(), PonFamily::Gpon).unwrap(),
                bus: bus.clone(),
                i2c: i2c.clone(),
                ctrl_path: ctrl.clone(),
                status_path: status.clone(),
                events: events.clone(),
                kernel_grants_laser_after_init: false,
                link_fault: None,
            });
            let xcvr = Ux3326Transceiver::new(i2c.clone(), Some(make_v2_cal()))
                .with_sleep_enabled(false)
                .with_fttr_sysfs(Some(ctrl.clone()), Some(status.clone()));
            let policy = MonitoringPolicy::new(
                PolicyConfig::transparent(),
                Box::new(MemoryFttrSysfs::new()),
            );
            let mut engine = OltEngine::new(0, hal, Box::new(DummyOmci), policy)
                .with_ux3326(xcvr, Some(bus.clone()))
                .with_safety_guard(guard);

            let err = engine.start(true).unwrap_err();
            assert!(matches!(err, OltError::SafetyInterlock(_)));
            assert!(!engine.is_laser_enabled());
            assert!(!bus.is_laser_allowed());
            assert!(engine.status_json().contains("\"下行激光已开启\":false"));
            assert_eq!(fs::read_to_string(&ctrl).unwrap(), "disable=1\n");
            assert_eq!(
                bus.peek_reg(crate::regs::top::REG_GPIO_DIR_OUT)
                    & crate::regs::top::GPIO6_UX3326_RST_N_BIT,
                0
            );
        }

        // A reset after calibration must fail even if the kernel would otherwise allow TX.
        for fault in [
            LinkFault::Timeout,
            LinkFault::ResetLow,
            LinkFault::ResetPulse,
            LinkFault::Brownout,
        ] {
            let ctrl = root.join("fttr_ctrl_c");
            let status = root.join("fttr_status_c");
            fs::write(
                &status,
                "ready=1 chip_id=0x201d0000 pon_abs=0 bob_reset_n=1 tx_disable=1 fttr_ctrl_en=1 pon_configured=1 compat_active=1 laser_allowed=0\n",
            )
            .unwrap();

            let bus = Arc::new(InMemoryBus::new_zx279201());
            let i2c = Arc::new(MockUx3326I2c::with_gpio6_bus(bus.clone()));
            let events = Arc::new(Mutex::new(Vec::new()));

            let guard = arm_serve_safety_guard(
                bus.clone(),
                0,
                Some(ctrl.clone()),
                Some(status.clone()),
                None,
            )
            .unwrap();
            let hal = Box::new(OrderAuditingHal {
                inner: GponMacHal::new(bus.clone(), PonFamily::Gpon).unwrap(),
                bus: bus.clone(),
                i2c: i2c.clone(),
                ctrl_path: ctrl.clone(),
                status_path: status.clone(),
                events: events.clone(),
                kernel_grants_laser_after_init: true,
                link_fault: Some(fault),
            });
            let xcvr = Ux3326Transceiver::new(i2c.clone(), Some(make_v2_cal()))
                .with_sleep_enabled(false)
                .with_fttr_sysfs(Some(ctrl.clone()), Some(status.clone()));
            let policy = MonitoringPolicy::new(
                PolicyConfig::transparent(),
                Box::new(MemoryFttrSysfs::new()),
            );
            let mut engine = OltEngine::new(0, hal, Box::new(DummyOmci), policy)
                .with_ux3326(xcvr, Some(bus.clone()))
                .with_safety_guard(guard);

            let err = engine.start(true).unwrap_err();
            if matches!(fault, LinkFault::Timeout) {
                assert!(matches!(err, OltError::Timeout(_)));
            } else {
                assert!(matches!(err, OltError::SafetyInterlock(_)));
                assert_eq!(i2c.latch_pulse_count(), 1, "no hot reprogramming");
            }
            assert!(!engine.is_laser_enabled());
            assert!(!bus.is_laser_allowed());
            // set_tx_enable(true, true) was NEVER called; stop() called set_tx_enable(false, false)
            let ev = events.lock().unwrap().clone();
            assert!(ev.iter().all(|e| !e.contains("laser=true")));
            assert_eq!(fs::read_to_string(&ctrl).unwrap(), "disable=1\n");
            assert_eq!(
                bus.peek_reg(crate::regs::gpon::GDTX_TX_CFG)
                    & crate::regs::gpon::GDTX_TX_CFG_PONDIS_SOFT,
                1
            );
            assert_eq!(
                bus.peek_reg(crate::regs::top::REG_GPIO_DIR_OUT)
                    & crate::regs::top::GPIO6_UX3326_RST_N_BIT,
                0
            );
        }

        let _ = fs::remove_dir_all(&root);
    }

    /// Verifies all 6 `PonFamily` modes initialize cleanly behind the unified `Box<dyn PonMacHal>`
    /// trait boundary and obey the RAII dual-register laser safety interlock.
    #[test]
    fn unified_trait_object_across_all_six_pon_modes() {
        for family in [
            PonFamily::Gpon,
            PonFamily::GponSym,
            PonFamily::XgPon,
            PonFamily::XgsPon,
            PonFamily::Epon1G,
            PonFamily::Epon10G,
        ] {
            let bus = Arc::new(InMemoryBus::new_zx279201());
            let hal: Box<dyn PonMacHal> = match family {
                PonFamily::Gpon | PonFamily::GponSym => {
                    Box::new(GponMacHal::new(bus.clone(), family).unwrap())
                }
                PonFamily::XgPon | PonFamily::XgsPon => {
                    Box::new(XgponMacHal::new(bus.clone(), family).unwrap())
                }
                PonFamily::Epon1G | PonFamily::Epon10G => {
                    Box::new(EponMacHal::new(bus.clone(), family).unwrap())
                }
            };

            assert_eq!(hal.family(), family);
            hal.init_link(0).unwrap();

            // Safety guard keeps laser locked OFF until unlocked and forces OFF on drop
            {
                let guard = LaserSafetyGuard::arm(bus.clone(), 0, None, None).unwrap();
                assert!(hal.set_tx_enable(0, true, true).is_err());

                let i2c = Arc::new(MockUx3326I2c::with_gpio6_bus(bus.clone()));
                let mut xcvr = Ux3326Transceiver::new(i2c, Some(make_v2_cal()))
                    .with_sleep_enabled(false);
                xcvr.initialize(bus.as_ref(), false).unwrap();
                bus.set_laser_allowed(true);
                guard.request_laser_on(true, &mut xcvr).unwrap();
                hal.set_tx_enable(0, true, true).unwrap();

                hal.open_discovery_window(0, None).unwrap();
                let alloc = family.default_traffic_alloc_id(1, 1);
                let gem = family.default_traffic_gem_id(1, 1);
                hal.bind_alloc(0, alloc, 1, true).unwrap();
                hal.bind_gem_ds(0, gem, 1, false).unwrap();
                hal.bind_gem_route(0, gem, GemRoute::EthData).unwrap();
                hal.program_bwmap(0, &[GrantEntry::data_burst(alloc, 128, 256)])
                    .unwrap();
            }

            // Dropping LaserSafetyGuard must re-assert GPON/10G laser disable bits AND pull GPIO6 LOW!
            assert_eq!(
                bus.peek_reg(crate::regs::gpon::GDTX_TX_CFG)
                    & crate::regs::gpon::GDTX_TX_CFG_PONDIS_SOFT,
                1
            );
            assert_eq!(
                bus.peek_reg(crate::regs::gpon::GDTX_TX_CFG)
                    & crate::regs::gpon::GDTX_TX_CFG_TXEN,
                0
            );
            assert_eq!(
                bus.peek_reg(crate::regs::xgpon::XGDTX_TX_CFG)
                    & crate::regs::xgpon::XGDTX_TX_CFG_PONDIS,
                1
            );
            assert_eq!(
                bus.peek_reg(crate::regs::top::REG_GPIO_DIR_OUT)
                    & crate::regs::top::GPIO6_UX3326_RST_N_BIT,
                0
            );
        }
    }

    /// Cross-checks EVERY SPI read/write register across all 6 PON modes (`probe_chip`,
    /// `arm_serve_safety_guard`, `Ux3326Transceiver`, `init_link` Stages A..E, `enable_laser`,
    /// discovery/BWMAP/GEM/Alloc, `stop`, and `Drop`) against kernel patch 765's exact
    /// `zx201_miniolt_reg_allowed()` allowlist, AND verifies zero forbidden TOP writes
    /// (`0x000000..=0x00000a`) and zero unsupported `0x37` (`ReadAlt`) ioctls.
    #[test]
    fn kernel_ioctl_and_fttr_ctrl_contract_all_modes() {
        use crate::bus::{is_kernel_ioctl_allowed, BusOp};

        let root = std::env::temp_dir().join(format!(
            "zwrt_olt_k765_contract_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let allowed_ctrl_cmds = [
            "enable=1\n",
            "bob_reset=1\n",
            "tx_disable=0\n",
            "tx_disable=1\n",
            "disable=1\n",
        ];

        for family in [
            PonFamily::Gpon,
            PonFamily::GponSym,
            PonFamily::XgPon,
            PonFamily::XgsPon,
            PonFamily::Epon1G,
            PonFamily::Epon10G,
        ] {
            let fam_tag = format!("{family:?}");
            let ctrl = root.join(format!("ctrl_{fam_tag}"));
            let status = root.join(format!("status_{fam_tag}"));
            fs::write(
                &status,
                "ready=1 chip_id=0x201d0000 pon_abs=0 bob_reset_n=0 tx_disable=1 fttr_ctrl_en=1 pon_configured=1 compat_active=1 laser_allowed=0\n",
            )
            .unwrap();

            let bus = Arc::new(InMemoryBus::new_zx279201());
            let i2c = Arc::new(MockUx3326I2c::with_gpio6_bus(bus.clone()));
            i2c.seed_ddm_6d([0x28, 0x80, 0x80, 0xe8, 0x18, 0x6a, 0x4e, 0x20, 0x00, 0x64]);

            // 1. Chip probe
            let probe = crate::fabric::probe_chip(bus.as_ref()).unwrap();
            assert_eq!(probe.chip_id, crate::regs::top::CHIP_ID_ZX279201);

            // 2. Arm safety guard (enable=1 + tx_disable=1)
            let guard = arm_serve_safety_guard(
                bus.clone(),
                0,
                Some(ctrl.clone()),
                Some(status.clone()),
                None,
            )
            .unwrap();
            let last_cmd = fs::read_to_string(&ctrl).unwrap();
            assert!(
                allowed_ctrl_cmds.contains(&last_cmd.as_str()),
                "{fam_tag}: unexpected fttr_ctrl cmd after arm: {last_cmd:?}"
            );

            // 3. UX3326S bob_reset=1 + 7-page init + DDM diag
            let mut xcvr = Ux3326Transceiver::new(i2c.clone(), Some(make_v2_cal()))
                .with_sleep_enabled(false)
                .with_fttr_sysfs(Some(ctrl.clone()), Some(status.clone()));
            xcvr.initialize(bus.as_ref(), false).unwrap();
            let _ = xcvr.sample_ddm();
            let last_cmd = fs::read_to_string(&ctrl).unwrap();
            assert!(
                allowed_ctrl_cmds.contains(&last_cmd.as_str()),
                "{fam_tag}: unexpected fttr_ctrl cmd after ux3326 init: {last_cmd:?}"
            );

            // 4. Full PON MAC Stages A..E + data-plane ops + laser ON + safe Drop
            {
                let hal: Box<dyn PonMacHal> = match family {
                    PonFamily::Gpon | PonFamily::GponSym => {
                        Box::new(GponMacHal::new(bus.clone(), family).unwrap())
                    }
                    PonFamily::XgPon | PonFamily::XgsPon => {
                        Box::new(XgponMacHal::new(bus.clone(), family).unwrap())
                    }
                    PonFamily::Epon1G | PonFamily::Epon10G => {
                        Box::new(EponMacHal::new(bus.clone(), family).unwrap())
                    }
                };
                hal.init_link(0).unwrap();

                fs::write(
                    &status,
                    "ready=1 chip_id=0x201d0000 pon_abs=0 bob_reset_n=1 tx_disable=0 fttr_ctrl_en=1 pon_configured=1 compat_active=1 laser_allowed=1\n",
                )
                .unwrap();
                bus.seed_reg(crate::regs::top::REG_MINIOLT_TX_DIS, 0);
                guard.request_laser_on(true, &mut xcvr).unwrap();
                let last_cmd = fs::read_to_string(&ctrl).unwrap();
                assert!(
                    allowed_ctrl_cmds.contains(&last_cmd.as_str()),
                    "{fam_tag}: unexpected fttr_ctrl cmd after laser_on: {last_cmd:?}"
                );

                hal.set_tx_enable(0, true, true).unwrap();
                hal.open_discovery_window(0, None).unwrap();
                let alloc = family.default_traffic_alloc_id(1, 1);
                let gem = family.default_traffic_gem_id(1, 1);
                hal.bind_alloc(0, alloc, 1, true).unwrap();
                hal.bind_gem_ds(0, gem, 1, false).unwrap();
                hal.bind_gem_route(0, gem, GemRoute::EthData).unwrap();
                hal.program_bwmap(0, &[GrantEntry::data_burst(alloc, 128, 256)])
                    .unwrap();
                hal.set_tx_enable(0, false, false).unwrap();
                drop(guard);
            }

            let last_cmd = fs::read_to_string(&ctrl).unwrap();
            assert!(
                allowed_ctrl_cmds.contains(&last_cmd.as_str()),
                "{fam_tag}: unexpected fttr_ctrl cmd after drop: {last_cmd:?}"
            );

            // 5. Audit EVERY recorded SPI bus op against kernel 765 zx201_miniolt_reg_allowed()
            let ops = bus.ops();
            assert!(!ops.is_empty(), "{fam_tag}: expected non-empty SPI ops");
            for op in &ops {
                match *op {
                    BusOp::Read { addr, .. } => {
                        assert!(
                            is_kernel_ioctl_allowed(addr, false),
                            "{fam_tag}: SPI READ 0x{addr:06x} would return -EACCES under kernel patch 765!"
                        );
                    }
                    BusOp::ReadAlt { addr, .. } => {
                        panic!(
                            "{fam_tag}: unsupported ioctl 0x37 ReadAlt on 0x{addr:06x} (not in kernel 433/765)!"
                        );
                    }
                    BusOp::Write { addr, val } => {
                        assert!(
                            addr > crate::regs::top::REG_OPTICAL_STATE,
                            "{fam_tag}: FORBIDDEN TOP CRM WRITE 0x{addr:06x}=0x{val:08x}!"
                        );
                        assert!(
                            is_kernel_ioctl_allowed(addr, true),
                            "{fam_tag}: SPI WRITE 0x{addr:06x}=0x{val:08x} would return -EACCES under kernel patch 765!"
                        );
                    }
                }
            }
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn laser_requires_the_waiting_supervisor_as_parent() {
        let dir = std::env::temp_dir().join(format!("zwrt_olt_supervisor_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let status = dir.join("status");
        let owner = dir.join("supervisor");
        let allowed = |marker| super::supervised_laser(marker, &status, &owner);
        fs::write(&status, "Name:\tzwrt-olt\nPPid:\t42\n").unwrap();
        fs::write(&owner, "42\n/spi0.0\nbr-lan\n").unwrap();
        assert!(!allowed(None));
        assert!(!allowed(Some("0")));
        assert!(allowed(Some("1")));
        fs::write(&status, "PPid:\t43\n").unwrap();
        assert!(!allowed(Some("1")));
        fs::remove_file(&owner).unwrap();
        assert!(!allowed(Some("1")));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn one_shot_without_peripheral_requires_confirmed_gpio6_reset() {
        let dir = std::env::temp_dir().join(format!("zwrt_olt_off_{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let ctrl = dir.join("fttr_ctrl");
        let status = dir.join("fttr_status");
        let bus = crate::bus::LinuxSpiBus::new(
            dir.join("absent"), Some(ctrl.clone()), Some(status.clone()),
        );
        for (gpio, expected) in [("bob_reset_n=1", 1), ("", 1), ("bob_reset_n=0", 0)] {
            fs::write(&status, format!("tx_disable=1 laser_allowed=0 {gpio}")).unwrap();
            assert_eq!(super::run_one_shot_laser_off(&bus, 0, &dir.join("gems"), false), expected);
            assert_eq!(fs::read_to_string(&ctrl).unwrap(), "disable=1\n");
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn p0_01_cli_cal_error_unsupported_port_and_offline_discover_rejected() {
        use crate::run_cli;

        let dir = std::env::temp_dir().join(format!(
            "zwrt_olt_cli_neg_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // 1. Explicitly supplied missing --cal-file MUST fail (never degrade to None!)
        let missing_cal = dir.join("missing_bob.bin");
        let args_missing = vec![
            "zwrt-olt".to_string(),
            "--cal-file".to_string(),
            missing_cal.display().to_string(),
            "status".to_string(),
        ];
        assert_eq!(run_cli(&args_missing), 1);

        // 2. Explicitly supplied corrupt-CRC --cal-file MUST fail!
        let corrupt_cal = dir.join("corrupt_bob.bin");
        fs::write(&corrupt_cal, vec![0x55u8; crate::ux3326::UX3326S_CAL_SIZE]).unwrap();
        let args_corrupt = vec![
            "zwrt-olt".to_string(),
            "--cal-file".to_string(),
            corrupt_cal.display().to_string(),
            "status".to_string(),
        ];
        assert_eq!(run_cli(&args_corrupt), 1);

        // 3. Unsupported board ports (1..=3) MUST fail with exit code 2!
        for bad_port in ["1", "2", "3"] {
            let args_port = vec![
                "zwrt-olt".to_string(),
                "--port".to_string(),
                bad_port.to_string(),
                "status".to_string(),
            ];
            assert_eq!(run_cli(&args_port), 2);
        }

        // 4. Offline CLI discover MUST be rejected (never spawns hardware owner)!
        let missing_state = dir.join("no_state.json");
        let args_disc = vec![
            "zwrt-olt".to_string(),
            "discover".to_string(),
            "--state-file".to_string(),
            missing_state.display().to_string(),
        ];
        assert_eq!(run_cli(&args_disc), 1);

        // 5. Mode mismatch on running owner discover MUST be rejected!
        let running_state = dir.join("running_state.json");
        fs::write(
            &running_state,
            "{\"running\":true,\"status\":{\"制式编码\":\"gpon\",\"故障状态\":false}}",
        )
        .unwrap();
        let args_mismatch = vec![
            "zwrt-olt".to_string(),
            "--mode".to_string(),
            "xgpon".to_string(),
            "discover".to_string(),
            "--state-file".to_string(),
            running_state.display().to_string(),
        ];
        assert_eq!(run_cli(&args_mismatch), 1);

        // 6. arm_serve_safety_guard rejects missing fttr_status when fttr_ctrl is set, and rejects port 1
        let bus = Arc::new(InMemoryBus::new_zx279201());
        let ctrl = dir.join("fttr_ctrl");
        fs::write(&ctrl, "tx_disable=1\n").unwrap();
        assert!(matches!(
            arm_serve_safety_guard(bus.clone(), 0, Some(ctrl.clone()), None, None),
            Err(OltError::SafetyInterlock(_))
        ));
        assert!(matches!(
            arm_serve_safety_guard(bus, 1, None, None, None),
            Err(OltError::InvalidArg(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn p1_omci_exchange_enforces_deadline_cancellation_and_packet_filtering() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::{Duration, Instant};

        use crate::bus::OmciWireFrame;
        use crate::exchange_wire_with_deadline;

        // 1. More than 8 unrelated frames followed by matching ONU reply MUST succeed within deadline
        let other_wire = OmciWireFrame::encode_xgpon_tx(99, &[0x11; 48]).unwrap();
        let match_wire = OmciWireFrame::encode_xgpon_tx(7, &[0x22; 48]).unwrap();
        let mut count = 0usize;
        let payload = exchange_wire_with_deadline(
            7,
            Instant::now() + Duration::from_secs(2),
            None,
            |_dl, _cancel, buf| {
                count += 1;
                let src = if count <= 12 { &other_wire } else { &match_wire };
                buf[..src.len()].copy_from_slice(src);
                Ok(src.len())
            },
        )
        .unwrap();
        assert_eq!(count, 13);
        assert_eq!(payload, vec![0x22; 48]);

        // 2. Cooperative cancellation immediately aborts without waiting
        let cancel = AtomicBool::new(true);
        let cancel_err = exchange_wire_with_deadline(
            7,
            Instant::now() + Duration::from_secs(2),
            Some(&cancel),
            |_dl, _c, _buf| panic!("must not call recv_until once cancelled"),
        )
        .unwrap_err();
        assert!(matches!(cancel_err, OltError::Io(_)));
        cancel.store(false, Ordering::SeqCst);

        // 3. Expired deadline immediately returns Timeout
        let timeout_err = exchange_wire_with_deadline(
            7,
            Instant::now()
                .checked_sub(Duration::from_millis(1))
                .unwrap_or_else(Instant::now),
            None,
            |_dl, _c, _buf| panic!("must not call recv_until past deadline"),
        )
        .unwrap_err();
        assert!(matches!(timeout_err, OltError::Timeout(_)));

        let receive_error = |error: OltError| {
            exchange_wire_with_deadline(
                7,
                Instant::now() + Duration::from_secs(2),
                None,
                |_, _, _| Err(error.clone()),
            )
            .unwrap_err()
        };
        assert!(matches!(
            receive_error(OltError::Timeout("poll".into())),
            OltError::Timeout(msg) if msg.contains("ONU 7")
        ));
        let link_error = OltError::Io("link down".into());
        assert_eq!(receive_error(link_error.clone()), link_error);

        // 4. Unrelated frame flood hits bounded cap cleanly
        let mut flood_cnt = 0usize;
        let flood_err = exchange_wire_with_deadline(
            7,
            Instant::now() + Duration::from_secs(2),
            None,
            |_dl, _c, buf| {
                flood_cnt += 1;
                buf[..other_wire.len()].copy_from_slice(&other_wire);
                Ok(other_wire.len())
            },
        )
        .unwrap_err();
        assert!(matches!(flood_err, OltError::Timeout(_)));
        assert_eq!(flood_cnt, 128);
    }

    #[test]
    fn test_configure_miniolt_serdes_mode_selects_gpon_vs_gpon_sym_with_legacy_fallback() {
        use crate::{configure_miniolt_serdes_mode, write_miniolt_power_with_fallback};
        let dir = std::env::temp_dir().join(format!("zwrt_olt_serdes_mode_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let ctrl = dir.join("fttr_ctrl");
        let power = dir.join("miniolt_power");
        fs::write(&ctrl, "").unwrap();
        fs::write(&power, "0\n").unwrap();

        // 1. Standard GPON on chip 0x201d selects "gpon-sym" (2.488G SerDes + 2x oversampling,
        // matching OEM plat_132.ko:zx_pon_clk_init_201).
        assert_eq!(
            configure_miniolt_serdes_mode(Some(&ctrl), PonFamily::Gpon).unwrap(),
            Some("gpon-sym")
        );
        assert_eq!(fs::read_to_string(&power).unwrap(), "gpon-sym\n");

        // 2. Symmetric GPON also selects "gpon-sym" (2.488G US).
        assert_eq!(
            configure_miniolt_serdes_mode(Some(&ctrl), PonFamily::GponSym).unwrap(),
            Some("gpon-sym")
        );
        assert_eq!(fs::read_to_string(&power).unwrap(), "gpon-sym\n");

        // 3. Older kernel rejecting "gpon-sym" with EINVAL falls back cleanly to "1".
        let mut writes = Vec::new();
        let res = write_miniolt_power_with_fallback(&power, "gpon-sym", |_p, s| {
            writes.push(s.to_string());
            if s == "gpon-sym\n" {
                Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "EINVAL"))
            } else {
                Ok(())
            }
        })
        .unwrap();
        assert_eq!(res, Some("1"));
        assert_eq!(writes, vec!["gpon-sym\n".to_string(), "1\n".to_string()]);

        // 4. Non-GPON family or missing miniolt_power is a clean no-op.
        assert_eq!(
            configure_miniolt_serdes_mode(Some(&ctrl), PonFamily::XgPon).unwrap(),
            None
        );
        let _ = fs::remove_file(&power);
        assert_eq!(
            configure_miniolt_serdes_mode(Some(&ctrl), PonFamily::Gpon).unwrap(),
            None
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reg_peek_and_poke_parse_hex_and_roundtrip_bus() {
        use super::{parse_hex_u32, run_reg_peek, run_reg_poke};

        assert_eq!(parse_hex_u32("0x03004a").unwrap(), 0x03004a);
        assert_eq!(parse_hex_u32("0X0954").unwrap(), 0x0954);
        assert_eq!(parse_hex_u32("07f907ff").unwrap(), 0x07f9_07ff);
        assert!(parse_hex_u32("").is_err());
        assert!(parse_hex_u32("0x").is_err());
        assert!(parse_hex_u32("0xzzzz").is_err());

        let bus = crate::bus::InMemoryBus::new_zx279201();
        bus.seed_reg(0x03004a, 0x0000_0954);
        assert_eq!(run_reg_peek(&bus, &["0x03004a"]), 0);
        assert_eq!(run_reg_peek(&bus, &[]), 2);
        assert_eq!(run_reg_peek(&bus, &["xyz"]), 2);
        assert_eq!(run_reg_peek(&bus, &["0x02000000"]), 2);

        assert_eq!(run_reg_poke(&bus, &["0x03004a", "0x0154"]), 0);
        assert_eq!(bus.peek_reg(0x03004a), 0x0000_0154);
        assert_eq!(run_reg_poke(&bus, &["0x03004a"]), 2);
        assert_eq!(run_reg_poke(&bus, &["0x03004a", "not-hex"]), 2);
        assert_eq!(run_reg_poke(&bus, &["0x02000000", "0x1"]), 2);
    }
}
