// SPDX-License-Identifier: GPL-2.0-only
//! Shared ZX279201 Silicon Fabric Layer (Stage A / Stage B / Stage E).
//!
//! Handles chip identification (`0x00004c >> 16 == 0x201d`), PON-family clock gating
//! (`0x030074`), mode muxing (`0x03004a`), PUB / MOPC / XMAC1 Bridge initialization,
//! MAC hardware/soft resets, and URSM upstream GEM/LLID routing (`rsm_des_0/1`).

use crate::bus::Zx279201Bus;
use crate::hal::{GemRoute, OltError, PonFamily, Result};
use crate::regs::{self, greg, pub_fabric, top, RsmDesEntry};

/// Hardware identity and boot status probed from ZX279201 top registers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChipProbeInfo {
    pub raw_chip_id: u32,
    pub chip_id: u16,
    pub version_data: u32,
    pub init_sta: u32,
    pub serdes_rst_state: u32,
    pub optical_state: u32,
}

impl ChipProbeInfo {
    /// Returns `true` when optical module is seated (`pon_absent[0] == 0`) with no fault (`bit 1 == 0`).
    #[inline]
    pub const fn optical_ready(&self) -> bool {
        (self.optical_state & 0x3) == 0
    }
}

/// Reset hold / post-reset RAM self-clear settle delay matching stock `osa_process_delay(1)`
/// (`Drv_TaskDelay(1)` -> `usleep(10_000)` = 10 ms in `hw_reset_mac_*` / `soft_reset_mac_*`).
#[inline]
fn mac_reset_settle_delay() {
    #[cfg(not(test))]
    std::thread::sleep(std::time::Duration::from_millis(10));
}

/// Verifies ZX279201 SPI bus liveness by reading `REG_CHIP_ID` (`0x00004c`).
///
/// Explicitly flags `0x0000_0000` / `0xffff_ffff` as a total SPI bus hang or chip clock/reset
/// collapse so upper layers immediately abort initialization and keep the laser safely OFF.
pub fn check_chip_alive(bus: &dyn Zx279201Bus, stage: &str) -> Result<u32> {
    let raw_chip_id = bus.read32(top::REG_CHIP_ID)?;
    if raw_chip_id == 0x0000_0000 || raw_chip_id == 0xffff_ffff {
        return Err(OltError::Bus(format!(
            "ZX279201 SPI 总线疑似全芯片挂死 ({stage}): chip_id(0x{:06x})=0x{raw_chip_id:08x}，已中止初始化以保持安全关光（需冷重启恢复芯片）",
            top::REG_CHIP_ID
        )));
    }
    let chip_id = (raw_chip_id >> 16) as u16;
    if chip_id != top::CHIP_ID_ZX279201 {
        return Err(OltError::Bus(format!(
            "未检测到兼容的光接入芯片 ({stage}): 读取 ID=0x{chip_id:04x} (原始值 0x{raw_chip_id:08x})，期望 0x{:04x}",
            top::CHIP_ID_ZX279201
        )));
    }
    Ok(raw_chip_id)
}

/// Probes ZX279201 silicon via `0x00004c` and verifies `(raw >> 16) == 0x201d`.
pub fn probe_chip(bus: &dyn Zx279201Bus) -> Result<ChipProbeInfo> {
    let raw_chip_id = check_chip_alive(bus, "芯片探测")?;
    let chip_id = (raw_chip_id >> 16) as u16;
    let version_data = bus.read32(top::REG_VERSION_DATA)?;
    let init_sta = bus.read32(top::REG_INIT_STA)?;
    let serdes_rst_state = bus.read32(top::REG_SERDES_RST_STATE)?;
    let optical_state = bus.read32(top::REG_OPTICAL_STATE)?;
    Ok(ChipProbeInfo {
        raw_chip_id,
        chip_id,
        version_data,
        init_sta,
        serdes_rst_state,
        optical_state,
    })
}

/// Rejects an all-ones (`0xffff_ffff`) SPI register read sentinel as a bus/chip hang before any
/// readiness bitmask test can falsely interpret all bits as set.
#[inline]
pub fn reject_all_ones_spi(val: u32, addr: u32, stage: &str) -> Result<u32> {
    if val == 0xffff_ffff {
        return Err(OltError::Bus(format!(
            "SPI 寄存器读到全 1 异常值 ({stage}): 0x{addr:06x}=0xffffffff，疑似总线浮空或芯片挂死"
        )));
    }
    Ok(val)
}

/// Validates PON port index against the board-supported port set (G100S/G100P: port `0` only).
#[inline]
pub fn validate_pon_port(pon: u8) -> Result<()> {
    if !regs::is_supported_pon_port(pon) {
        return Err(OltError::InvalidArg(format!(
            "PON 端口编号 {pon} 不受当前硬件支持（板级仅支持端口 0）"
        )));
    }
    Ok(())
}

/// Stage A — Early chip, MOPC EPON filter, XMAC1 bridge FIFOs, PON clock gate & mode mux.
///
/// Mirrors verified `fpp_dev_init` (`0x00014c98`) while adapting `0x04032e`, `0x030074`,
/// and `0x03004a` cleanly to any [`PonFamily`].
pub fn init_stage_a(bus: &dyn Zx279201Bus, pon: u8, family: PonFamily) -> Result<()> {
    validate_pon_port(pon)?;

    // 1. MOPC EPON filter (`0x04032e`): disabled (`0x7`) for GPON/XG(S)-PON, enabled (`0x0`) for EPON.
    let epon_filter_val = if family.is_epon() {
        pub_fabric::MOPC_FILTER_EPON_ENABLE
    } else {
        pub_fabric::MOPC_FILTER_EPON_DISABLE
    };
    bus.write32(regs::ursm_reg(pub_fabric::MOPC_FILTER_EPON_EN_CFG, pon), epon_filter_val)?;

    // 2. XMAC1 Bridge FIFO & framing defaults (global `0x050009..0x050011`).
    bus.write32(pub_fabric::BRIDGE_CFG_11, 0x0000_0004)?;
    bus.write32(pub_fabric::BRIDGE_CFG_09, 0x0000_01ff)?;
    bus.write32(pub_fabric::BRIDGE_CFG_0A, 0x0000_0001)?;
    bus.write32(pub_fabric::BRIDGE_CFG_0B, 0x0000_0001)?;
    bus.write32(pub_fabric::BRIDGE_CFG_0C, 0x0000_0001)?;
    bus.write32(pub_fabric::BRIDGE_CFG_0D, 0x0000_0003)?;
    bus.write32(pub_fabric::BRIDGE_CFG_0E, 0x0000_0001)?;

    // 3. Global PON clock gating (`0x030003`, `0x030074`).
    bus.write32(regs::pon_reg(greg::CHIP_TEST_CFG, pon), 0x0000_0001)?;
    bus.write32(
        regs::pon_reg(greg::PONMAC_CLK_GATING_CTRL, pon),
        family.clock_gate_reg_val(),
    )?;

    // 4. Mode mux (`0x03004a` `xgpon_sel` + XEPON mode selector for 10G-EPON).
    // NOTE: Verified from `xpondrvARM32.bin` (`fpp_dev_init`):
    // - `PonFamily::Gpon` (1.244G US asymmetric GPON): `0x0954` (oversampling_sel=1, gpon_sym_sel=0, gpon_bcdr_ratesel=0).
    // - `PonFamily::GponSym` (2.488G US symmetric FTTR): `0x0f54` (oversampling_sel=1, gpon_sym_sel=1, gpon_bcdr_ratesel=1).
    // NEVER write `0x030018` (`EPON_GPON_CFG`).
    match family {
        PonFamily::Gpon => {
            bus.write32(
                regs::pon_reg(greg::XGPON_SEL, pon),
                greg::XGPON_SEL_GPON_DEFAULT,
            )?;
        }
        PonFamily::GponSym => {
            bus.write32(
                regs::pon_reg(greg::XGPON_SEL, pon),
                greg::XGPON_SEL_GPON_SYM_DEFAULT,
            )?;
        }
        PonFamily::XgPon | PonFamily::XgsPon => {
            bus.write32(
                regs::pon_reg(greg::XGPON_SEL, pon),
                greg::XGPON_SEL_XGPON_DEFAULT | greg::XGPON_SEL_PONMAC_RX_EN,
            )?;
        }
        PonFamily::Epon1G => {
            bus.write32(regs::pon_reg(greg::XGPON_SEL, pon), greg::XGPON_SEL_BIT_ORDER_EN)?;
        }
        PonFamily::Epon10G => {
            bus.write32(regs::pon_reg(greg::XEPON_PON_SEL, pon), 0x0000_0002)?;
            bus.write32(
                regs::pon_reg(greg::XGPON_SEL, pon),
                greg::XGPON_SEL_BIT_ORDER_EN | greg::XGPON_SEL_PONMAC_RX_EN,
            )?;
        }
    }

    check_chip_alive(bus, "Stage A 时钟与模式配置后")?;
    Ok(())
}

/// Pulses a PON family's hardware reset and soft reset registers (`1` -> 10 ms -> `0` -> 10 ms),
/// matching stock `hw_reset_mac_*` / `soft_reset_mac_*` (`osa_process_delay(1)` = 10 ms).
pub fn pulse_mac_reset(bus: &dyn Zx279201Bus, pon: u8, family: PonFamily) -> Result<()> {
    let (hw_rst, soft_rst) = match family {
        PonFamily::Gpon | PonFamily::GponSym => (greg::GPON_GLRST_HW, greg::GPON_GLRST_SOFT),
        PonFamily::XgPon | PonFamily::XgsPon => (greg::XGPON_GLRST_HW, greg::XGPON_GLRST_SOFT),
        PonFamily::Epon1G => (greg::EPON_GLRST_HW, greg::EPON_GLRST_SOFT),
        PonFamily::Epon10G => (greg::XEPON_GLRST_HW, greg::XEPON_GLRST_SOFT),
    };
    let hw_addr = regs::pon_reg(hw_rst, pon);
    let soft_addr = regs::pon_reg(soft_rst, pon);

    bus.write32(hw_addr, 1)?;
    mac_reset_settle_delay();
    bus.write32(hw_addr, 0)?;
    mac_reset_settle_delay();
    bus.write32(soft_addr, 1)?;
    mac_reset_settle_delay();
    bus.write32(soft_addr, 0)?;
    mac_reset_settle_delay();
    check_chip_alive(bus, "Stage B MAC 复位后")?;
    Ok(())
}

/// Stage B — Family MAC reset, MOPC enable, XMAC1 bridge & error mask, and URSM sizing.
///
/// **CRITICAL**:
/// - Never write `top::REG_PON_IRQ_MASK` (`0x000003`): ZX279201 TOP `0x000000..0x0000ff` is
///   4-byte-aligned (`0x000003 & ~3 == 0x000000`), so writing `0` zeroes TOP register `0x000000`
///   (`0x40104051 -> 0`) and causes a permanent total SPI bus hang until cold power cycle.
/// - Never write legacy PCIe FPP `0x041500..0x041502` (`PUB_IRAM_SOFT_RSTB` / clock gates),
///   which have 0 callers in stock `xpondrvARM32.bin` and are absent from ZX279201's PUB map.
pub fn init_stage_b(bus: &dyn Zx279201Bus, pon: u8, family: PonFamily) -> Result<()> {
    validate_pon_port(pon)?;

    // 1. Family-specific MAC HW + soft reset (with 10 ms hold & post-reset settle).
    pulse_mac_reset(bus, pon, family)?;

    // 2. Enable MOPC datapath (`0x040313 = 1`).
    bus.write32(regs::ursm_reg(pub_fabric::MOPC_EN, pon), 1)?;

    // 3. Configure XMAC1 short-frame thresholds (`17` / `21` from `Drv_Mac_PreInitByLink` `0x25622c`)
    //    and mask `err_type10`/`err_type4` via RMW (`0x0b0035 |= 0x0410` from `xmac_cfg_init` `0x25674c`).
    bus.write32(
        pub_fabric::BRIDGE_XMAC1_TX_SHORT_BYTENUM,
        pub_fabric::BRIDGE_XMAC1_TX_SHORT_DEFAULT,
    )?;
    bus.write32(
        pub_fabric::BRIDGE_XMAC1_RX_SHORT_BYTENUM,
        pub_fabric::BRIDGE_XMAC1_RX_SHORT_DEFAULT,
    )?;
    bus.modify32(top::REG_XMAC_ERR_MASK1, 0, top::XMAC_ERR_MASK1_INIT_BITS)?;

    // 4. Configure URSM frame length bounds (port 0 for GPON/EPON, port 1 for XG/XGS-PON).
    let (cfg_len_reg, omcfg_reg) = if family.is_xgpon() {
        (pub_fabric::URSM_RSM_CFG_LEN_1, pub_fabric::URSM_OMCFG_1)
    } else {
        (pub_fabric::URSM_RSM_CFG_LEN_0, pub_fabric::URSM_OMCFG_0)
    };
    bus.write32(
        regs::ursm_reg(cfg_len_reg, pon),
        pub_fabric::URSM_CFG_LEN_DEFAULT,
    )?;
    bus.write32(
        regs::ursm_reg(omcfg_reg, pon),
        pub_fabric::URSM_OMCFG_DEFAULT,
    )?;

    check_chip_alive(bus, "Stage B PUB/Bridge/URSM 配置后")?;
    Ok(())
}

/// Stage E — Enables URSM reassembly engine (`rsmcon_0` for GPON/EPON, `rsmcon_1` for XG/XGS-PON).
pub fn init_stage_e_ursm_enable(bus: &dyn Zx279201Bus, pon: u8, family: PonFamily) -> Result<()> {
    validate_pon_port(pon)?;
    let rsmcon = if family.is_xgpon() {
        pub_fabric::URSM_RSMCON_1
    } else {
        pub_fabric::URSM_RSMCON_0
    };
    bus.write32(
        regs::ursm_reg(rsmcon, pon),
        pub_fabric::URSM_RSMCON_ENABLE,
    )?;
    check_chip_alive(bus, "Stage E URSM 使能后")?;
    Ok(())
}

/// Programs a single GEM Port-ID (or EPON LLID) upstream destination into URSM `rsm_des_0/1`.
///
/// - `0..2048` -> `rsm_des_0` (`mem_id = 0x001`)
/// - `2048..4096` -> `rsm_des_1` (`mem_id = 0x011`)
/// - `GemRoute::Drop = 0`, `GemRoute::EthData = 1` (`fttr0` `0x0702`), `GemRoute::Omci = 2` (`mini-olt` `0x0701`).
pub fn set_ursm_gem_route(
    bus: &dyn Zx279201Bus,
    pon: u8,
    gem_id: u16,
    route: GemRoute,
) -> Result<()> {
    validate_pon_port(pon)?;
    let (mem_id, idx) = RsmDesEntry::target_for_gem(gem_id).ok_or_else(|| {
        OltError::InvalidArg(format!("GEM 端口编号超出硬件范围 (0..=4095): {gem_id}"))
    })?;
    let entry = RsmDesEntry { route };
    bus.ursm_indir_write(pon, mem_id, idx, entry.encode())
}

/// Reads back a GEM Port-ID's upstream route from URSM `rsm_des_0/1` (using PUB bit-29 read).
pub fn get_ursm_gem_route(bus: &dyn Zx279201Bus, pon: u8, gem_id: u16) -> Result<GemRoute> {
    validate_pon_port(pon)?;
    let (mem_id, idx) = RsmDesEntry::target_for_gem(gem_id).ok_or_else(|| {
        OltError::InvalidArg(format!("GEM 端口编号超出硬件范围 (0..=4095): {gem_id}"))
    })?;
    let raw = bus.ursm_indir_read(pon, mem_id, idx)?;
    Ok(RsmDesEntry::decode(raw).route)
}

/// Clears a contiguous range of URSM `rsm_des_0/1` entries to [`GemRoute::Drop`].
pub fn clear_ursm_gem_routes(bus: &dyn Zx279201Bus, pon: u8, start_gem: u16, count: u16) -> Result<()> {
    validate_pon_port(pon)?;
    let end = start_gem.saturating_add(count).min(4096);
    for gem in start_gem..end {
        set_ursm_gem_route(bus, pon, gem, GemRoute::Drop)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::{BusOp, InMemoryBus};

    #[test]
    fn probe_chip_detects_zx279201_and_rejects_mismatch() {
        let bus = InMemoryBus::new_zx279201();
        let info = probe_chip(&bus).unwrap();
        assert_eq!(info.chip_id, 0x201d);
        assert!(info.optical_ready());

        bus.seed_reg(top::REG_CHIP_ID, 0xffff_ffff);
        assert!(probe_chip(&bus).is_err());
    }

    #[test]
    fn stage_a_b_e_register_sequence_across_families() {
        for family in [
            PonFamily::Gpon,
            PonFamily::GponSym,
            PonFamily::XgPon,
            PonFamily::XgsPon,
            PonFamily::Epon1G,
            PonFamily::Epon10G,
        ] {
            let bus = InMemoryBus::new_zx279201();
            // Seed pre-existing XMAC error mask bits to verify RMW preservation.
            bus.seed_reg(top::REG_XMAC_ERR_MASK1, 0x0000_0001);
            init_stage_a(&bus, 0, family).unwrap();
            init_stage_b(&bus, 0, family).unwrap();
            init_stage_e_ursm_enable(&bus, 0, family).unwrap();

            assert_eq!(
                bus.peek_reg(greg::PONMAC_CLK_GATING_CTRL),
                family.clock_gate_reg_val()
            );
            if family == PonFamily::Gpon {
                assert_eq!(bus.peek_reg(greg::XGPON_SEL), greg::XGPON_SEL_GPON_DEFAULT);
            } else if family == PonFamily::GponSym {
                assert_eq!(
                    bus.peek_reg(greg::XGPON_SEL),
                    greg::XGPON_SEL_GPON_SYM_DEFAULT
                );
            }
            assert_eq!(bus.peek_reg(pub_fabric::MOPC_EN), 1);
            assert_eq!(
                bus.peek_reg(pub_fabric::BRIDGE_XMAC1_TX_SHORT_BYTENUM),
                pub_fabric::BRIDGE_XMAC1_TX_SHORT_DEFAULT
            );
            assert_eq!(
                bus.peek_reg(pub_fabric::BRIDGE_XMAC1_RX_SHORT_BYTENUM),
                pub_fabric::BRIDGE_XMAC1_RX_SHORT_DEFAULT
            );
            assert_eq!(
                bus.peek_reg(top::REG_XMAC_ERR_MASK1),
                0x0000_0001 | top::XMAC_ERR_MASK1_INIT_BITS
            );
            let expected_filter = if family.is_epon() {
                pub_fabric::MOPC_FILTER_EPON_ENABLE
            } else {
                pub_fabric::MOPC_FILTER_EPON_DISABLE
            };
            assert_eq!(
                bus.peek_reg(pub_fabric::MOPC_FILTER_EPON_EN_CFG),
                expected_filter
            );

            let rsmcon = if family.is_xgpon() {
                pub_fabric::URSM_RSMCON_1
            } else {
                pub_fabric::URSM_RSMCON_0
            };
            assert_eq!(bus.peek_reg(rsmcon), pub_fabric::URSM_RSMCON_ENABLE);

            // Ensure Stage A bridge writes executed and NO forbidden TOP/legacy PUB registers were written.
            let ops = bus.ops();
            assert!(ops.contains(&BusOp::Write {
                addr: pub_fabric::BRIDGE_CFG_11,
                val: 4
            }));
            assert!(ops.contains(&BusOp::Write {
                addr: pub_fabric::BRIDGE_CFG_09,
                val: 0x1ff
            }));
            for forbidden in [
                top::REG_PON_IRQ_MASK,
                top::REG_PON_IRQ_STA,
                top::REG_OLT_LED0,
                top::REG_OLT_LED1,
                pub_fabric::PUB_IRAM_SOFT_RSTB,
                pub_fabric::PUB_MMCT_MPMG_CLK_GATE_EN,
                pub_fabric::PUB_URSM_CLK_GATE_EN,
                greg::EPON_GPON_CFG,
            ] {
                assert!(
                    !ops.iter().any(|op| matches!(op, BusOp::Write { addr, .. } if *addr == forbidden)),
                    "家族 {family:?} 不应写入危险/非标寄存器 0x{forbidden:06x}"
                );
            }
        }
    }

    #[test]
    fn check_chip_alive_flags_total_spi_hang_and_aborts_stages() {
        for dead_id in [0x0000_0000u32, 0xffff_ffffu32] {
            let bus = InMemoryBus::new_zx279201();
            bus.seed_reg(top::REG_CHIP_ID, dead_id);

            let err = check_chip_alive(&bus, "Stage B 测试").unwrap_err();
            match err {
                OltError::Bus(msg) => {
                    assert!(msg.contains("挂死"), "unexpected msg: {msg}");
                    assert!(
                        msg.contains(&format!("0x{dead_id:08x}")),
                        "expected dead id in msg: {msg}"
                    );
                }
                other => panic!("expected OltError::Bus, got {other:?}"),
            }

            assert!(matches!(
                init_stage_a(&bus, 0, PonFamily::Gpon),
                Err(OltError::Bus(_))
            ));
            assert!(matches!(
                init_stage_b(&bus, 0, PonFamily::Gpon),
                Err(OltError::Bus(_))
            ));
            assert!(matches!(
                init_stage_e_ursm_enable(&bus, 0, PonFamily::Gpon),
                Err(OltError::Bus(_))
            ));
        }

        // Wrong non-zero/non-all-ones chip ID must also fail cleanly
        let bus = InMemoryBus::new_zx279201();
        bus.seed_reg(top::REG_CHIP_ID, 0x1234_0001);
        assert!(matches!(
            check_chip_alive(&bus, "ID 不匹配"),
            Err(OltError::Bus(_))
        ));
    }

    #[test]
    fn ursm_gem_routing_handles_low_and_high_banks() {
        let bus = InMemoryBus::new_zx279201();
        set_ursm_gem_route(&bus, 0, 1, GemRoute::Omci).unwrap();
        set_ursm_gem_route(&bus, 0, 256, GemRoute::EthData).unwrap();
        set_ursm_gem_route(&bus, 0, 2048, GemRoute::EthData).unwrap();
        set_ursm_gem_route(&bus, 0, 4095, GemRoute::Omci).unwrap();

        assert_eq!(get_ursm_gem_route(&bus, 0, 1).unwrap(), GemRoute::Omci);
        assert_eq!(get_ursm_gem_route(&bus, 0, 256).unwrap(), GemRoute::EthData);
        assert_eq!(get_ursm_gem_route(&bus, 0, 2048).unwrap(), GemRoute::EthData);
        assert_eq!(get_ursm_gem_route(&bus, 0, 4095).unwrap(), GemRoute::Omci);

        set_ursm_gem_route(&bus, 0, 2048, GemRoute::Drop).unwrap();
        assert_eq!(get_ursm_gem_route(&bus, 0, 2048).unwrap(), GemRoute::Drop);
        assert!(set_ursm_gem_route(&bus, 0, 4096, GemRoute::EthData).is_err());
    }
}
