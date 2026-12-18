// SPDX-License-Identifier: GPL-2.0-only
//! ZX279201 Multi-PON Silicon Register Map, Indirect RAM Engines & Bitfield Codecs.
//!
//! All SPI word addresses (`byte_addr >> 2`), indirect engine triples `(cmd, sta, dat0)`,
//! sub-table IDs, and bitfield positions in this module are derived directly from the
//! ZX279201 hardware register specification (`ZX279201_RE_SPEC.md`) and silicon database
//! (`fpp_regs.json`, 2,698 registers).

use crate::hal::GemRoute;

/// Maximum PON port index supported by raw ZX279201 silicon indirect stride layout (`0..=15`).
pub const SILICON_MAX_PON_PORT: u8 = 15;

/// Actual board-supported FTTR Mini-OLT PON ports on G100S-17N3 / G100P-17N3 (aligned with kernel
/// patch 765's `0x030000..=0x030fff` single-port ioctl allowlist).
pub const BOARD_SUPPORTED_PON_PORTS: &[u8] = &[0];

/// Maximum board-supported PON port index on this hardware (`0`).
pub const MAX_PON_PORT: u8 = 0;

/// Returns `true` iff `pon` is supported by the board and kernel `/dev/peripheral` ioctl window.
#[inline]
pub const fn is_supported_pon_port(pon: u8) -> bool {
    pon == 0
}

/// Per-PON SPI word stride for `0x030000..0x030fff` PON MAC registers (`0x4000 >> 2`).
pub const PON_SPI_STRIDE: u32 = 0x1000;

/// Per-PON SPI word stride for PUB URSM/MPMG/MOPC registers (`0x2000 >> 2`).
pub const PUB_URSM_SPI_STRIDE: u32 = 0x0800;

/// Per-port SPI word stride for PUB MIPC registers (`0x100 >> 2`).
pub const PUB_MIPC_SPI_STRIDE: u32 = 0x0040;

/// Converts a silicon byte address from `g_fpp_reg_info` into a 25-bit SPI word address.
#[inline]
pub const fn byte_addr_to_spi(byte_addr: u32) -> u32 {
    (byte_addr >> 2) & 0x01ff_ffff
}

/// Computes the per-PON SPI word address (`base + pon * 0x1000`).
#[inline]
pub const fn pon_reg(base_spi: u32, pon: u8) -> u32 {
    base_spi + (pon as u32) * PON_SPI_STRIDE
}

/// Computes the per-PON PUB URSM/MPMG/MOPC SPI word address (`base + pon * 0x0800`).
#[inline]
pub const fn ursm_reg(base_spi: u32, pon: u8) -> u32 {
    base_spi + (pon as u32) * PUB_URSM_SPI_STRIDE
}

/// Extracts a bitfield `[msb:lsb]` from a 32-bit register value.
#[inline]
pub const fn get_bits32(val: u32, msb: u32, lsb: u32) -> u32 {
    let width = msb - lsb + 1;
    let mask = if width >= 32 {
        u32::MAX
    } else {
        (1u32 << width) - 1
    };
    (val >> lsb) & mask
}

/// Encodes a bitfield `[msb:lsb]` shifted into place (masked to width).
#[inline]
pub const fn put_bits32(val: u32, msb: u32, lsb: u32) -> u32 {
    let width = msb - lsb + 1;
    let mask = if width >= 32 {
        u32::MAX
    } else {
        (1u32 << width) - 1
    };
    (val & mask) << lsb
}

/// Extracts a bitfield `[msb:lsb]` from a 64-bit indirect entry word.
#[inline]
pub const fn get_bits64(val: u64, msb: u32, lsb: u32) -> u64 {
    let width = msb - lsb + 1;
    let mask = if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    };
    (val >> lsb) & mask
}

/// Encodes a bitfield `[msb:lsb]` into a 64-bit indirect entry word.
#[inline]
pub const fn put_bits64(val: u64, msb: u32, lsb: u32) -> u64 {
    let width = msb - lsb + 1;
    let mask = if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    };
    (val & mask) << lsb
}

/// Chip-top, safety interlock, SerDes, and XMAC global registers.
///
/// **CRITICAL ZX279201 (`0x201d`) SILICON NOTE**:
/// The `0x000000..0x0000ff` top APB SYSCTRL/CRM block ignores SPI address bits `[1:0]`
/// (4-byte-aligned registers: e.g. `0x000003 & ~3 == 0x000000`, `0x000009 & ~3 == 0x00000a & ~3 == 0x000008`,
/// `0x000010..0x000012` all alias `0x000010`). Legacy PCIe FPP metadata constants (`REG_PON_IRQ_MASK`
/// `0x000003`, `REG_PON_IRQ_STA` `0x000004`, `REG_OLT_LED0` `0x000007`, `REG_OLT_LED1` `0x000008`)
/// are retained for compatibility/diagnostics ONLY and **MUST NEVER BE WRITTEN** on ZX279201:
/// writing `0x000003 = 0` zeroes `0x000000` (`0x40104051 -> 0`) and hangs the entire chip until cold power cycle.
pub mod top {
    pub const REG_VERSION_DATA: u32 = 0x000000;
    pub const REG_CHECK_DATA: u32 = 0x000001;
    /// Legacy FPP offset (`0x000003`); aliases ZX279201 TOP CRM `0x000000`. **DO NOT WRITE!**
    pub const REG_PON_IRQ_MASK: u32 = 0x000003;
    /// Legacy FPP offset (`0x000004`); **DO NOT WRITE** on ZX279201.
    pub const REG_PON_IRQ_STA: u32 = 0x000004;
    pub const REG_INIT_STA: u32 = 0x000005;
    /// Legacy FPP offset (`0x000007`); aliases `0x000004` on ZX279201. **DO NOT WRITE!**
    pub const REG_OLT_LED0: u32 = 0x000007;
    /// Legacy FPP offset (`0x000008`); live TOP register on ZX279201. **DO NOT WRITE!**
    pub const REG_OLT_LED1: u32 = 0x000008;
    pub const REG_SERDES_RST_STATE: u32 = 0x000009;
    pub const REG_OPTICAL_STATE: u32 = 0x00000a;
    pub const REG_CHIP_UID0: u32 = 0x000010;
    pub const REG_CHIP_UID1: u32 = 0x000011;
    pub const REG_CHIP_UID2: u32 = 0x000012;
    pub const REG_CHIP_MODE_CFG: u32 = 0x000024;
    pub const REG_GPIO_DIR_OUT: u32 = 0x000038;
    pub const REG_GPIO_IN: u32 = 0x00003c;
    pub const REG_CHIP_ID: u32 = 0x00004c;

    /// ZX279201 GPIO6 active-low UX3326S reset (`RST_N`):
    /// BIT6 = output data (1 = released/active, 0 = held in reset),
    /// BIT22 = direction (0 = output, 1 = input).
    pub const GPIO6_UX3326_PIN: u32 = 6;
    pub const GPIO6_UX3326_RST_N_BIT: u32 = 1 << 6;
    pub const GPIO6_UX3326_DIR_BIT: u32 = 1 << (16 + 6);
    pub const GPIO6_UX3326_MASK: u32 = GPIO6_UX3326_DIR_BIT | GPIO6_UX3326_RST_N_BIT;

    /// Expected upper 16 bits (`val >> 16`) of `REG_CHIP_ID` for ZX279201 silicon.
    pub const CHIP_ID_ZX279201: u16 = 0x201d;

    /// Legacy hardware laser TXDisable register (bit 0 = 1 forces 1490nm laser OFF).
    /// Read-only via `/dev/peripheral` ioctl; controlled via kernel `fttr_ctrl` sysfs.
    pub const REG_MINIOLT_TX_DIS: u32 = 0x004400;
    pub const MINIOLT_TX_DIS_BIT: u32 = 1 << 0;

    /// Guarded register ignored on write by stock `miniolt_reg_write`.
    pub const REG_GUARDED_NOOP_WRITE: u32 = 0x003504;

    /// SerDes APB reset/enable register (managed by kernel driver; documented for reference).
    pub const REG_SERDES_CTRL: u32 = 0x060054;
    pub const SERDES_CTRL_RESET: u32 = 0x0020_0100;
    pub const SERDES_CTRL_ENABLE: u32 = 0x0020_0101;

    /// XMAC0/1 inner-port link & error monitors.
    pub const REG_INNER_LINK: u32 = 0x0b0021;
    pub const REG_XMAC_ERR_MASK1: u32 = 0x0b0035;
    /// Verified from stock `xmac_cfg_init` (`0x25674c`): RMW sets `err_type10` (BIT10) and `err_type4` (BIT4).
    pub const XMAC_ERR_MASK1_INIT_BITS: u32 = (1 << 10) | (1 << 4);
    pub const REG_XMAC1_ERR: u32 = 0x0b0036;
}

/// Complete indirect RAM engine descriptors for ZX279201.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IndirBase {
    /// Global PON indirect RAM (`0x030005/6/7`, `greg_sn_ram_gpon/epon`).
    PonGreg,
    /// GPON upstream RX indirect RAM (`0x030205/6/7`, `urx_tcont_entry`, alarms, keys).
    GponGurx,
    /// GPON downstream TX indirect RAM (`0x030405/6/7`, `dgem_aesen`, keys).
    GponGdtx,
    /// GPON TDM-DBA indirect RAM (`0x030a05/6/7`, `mapa_gpon`, `mapb_gpon`, `sn_mem_gpon`, `tcont_cfg_ram`).
    GponTdba,
    /// XG/XGS-PON upstream RX indirect RAM (`0x030605/6/7`, `urx_tcont_entry`, keys, alarms).
    XgponXgurx,
    /// XG/XGS-PON downstream TX indirect RAM (`0x030805/6/7`, `dgem_aesen`, `dgem_key`, `plm_key`).
    XgponXgdtx,
    /// XG/XGS-PON ODBA indirect RAM (`0x030c05/6/7`, `mapa`, `mapb`, `sn_mem`, `tcont_cfg_ram`).
    XgponOdba,
    /// 1G-EPON upstream RX indirect RAM (`0x030205/6/7`).
    EponEurx,
    /// 1G-EPON downstream TX indirect RAM (`0x030405/6/7`).
    EponEdtx,
    /// 10G-EPON upstream PCS indirect RAM (`0x030605/6/7`, `llid_onuid_inflection`).
    EponXeurxPcs,
    /// 10G-EPON upstream MAC indirect RAM (`0x030705/6/7`, `sa_table`, `local_tlv`, `aeskey_*`).
    EponXeurxMac,
    /// 10G-EPON downstream PCS indirect RAM (`0x030805/6/7`, `mix3_store`).
    EponXedtxPcs,
    /// 10G-EPON downstream MAC indirect RAM (`0x030905/6/7`, `encrypt_cfg_aes`, `llid_stat_*`).
    EponXedtxMac,
    /// EPON EDBA indirect RAM (`0x030a05/6/7`, `ssa_cfg_ram`, `sla_cfg_ram`, `dynamic_cfg_ram`, `stream_tbl`).
    EponEdba,
    /// EPON MPCP indirect RAM (`0x030e05/6/7`, `llid_cfg_table`, `queue_table`, `rtt_ram`, `localtlv_ram`).
    EponMpcp,
    /// PUB URSM IRAM indirect engine (`0x041005/6/7`, stride `0x0800`, READ bit = **29**).
    PubUrsm,
    /// PUB MOPC IRAM indirect engine (`0x040305/6/7`, stride `0x0800`, READ bit = **29**).
    PubMopc,
    /// PUB MPMG IRAM indirect engine (`0x041105/6/7`, stride `0x0800`, READ bit = 28).
    PubMpmgIram,
    /// PUB MPMG DDR indirect engine (`0x040105/6/7`, stride `0`, READ bit = 28).
    PubMpmgDdr,
    /// PUB MIPC indirect engine (`0x040705/6/7`, stride `0`, READ bit = 28).
    PubMipc,
}

impl IndirBase {
    /// Returns `(cmd_base, sta_base, dat0_base, pon_stride, max_words, read_bit_shift, mem_id_mask)`.
    pub const fn descriptor(self) -> (u32, u32, u32, u32, usize, u32, u32) {
        match self {
            Self::PonGreg => (0x030005, 0x030006, 0x030007, PON_SPI_STRIDE, 3, 28, 0xff),
            Self::GponGurx | Self::EponEurx => {
                (0x030205, 0x030206, 0x030207, PON_SPI_STRIDE, 5, 28, 0xff)
            }
            Self::GponGdtx | Self::EponEdtx => {
                (0x030405, 0x030406, 0x030407, PON_SPI_STRIDE, 5, 28, 0xff)
            }
            Self::XgponXgurx | Self::EponXeurxPcs => {
                (0x030605, 0x030606, 0x030607, PON_SPI_STRIDE, 5, 28, 0xff)
            }
            Self::EponXeurxMac => (0x030705, 0x030706, 0x030707, PON_SPI_STRIDE, 5, 28, 0xff),
            Self::XgponXgdtx | Self::EponXedtxPcs => {
                (0x030805, 0x030806, 0x030807, PON_SPI_STRIDE, 5, 28, 0xff)
            }
            Self::EponXedtxMac => (0x030905, 0x030906, 0x030907, PON_SPI_STRIDE, 5, 28, 0xff),
            Self::GponTdba | Self::EponEdba => {
                (0x030a05, 0x030a06, 0x030a07, PON_SPI_STRIDE, 7, 28, 0xff)
            }
            Self::XgponOdba => (0x030c05, 0x030c06, 0x030c07, PON_SPI_STRIDE, 7, 28, 0xff),
            Self::EponMpcp => (0x030e05, 0x030e06, 0x030e07, PON_SPI_STRIDE, 5, 28, 0xff),
            // PUB URSM / MOPC use bit 29 for read/write and 9-bit ind_mem_id[28:20]
            Self::PubUrsm => (0x041005, 0x041006, 0x041007, PUB_URSM_SPI_STRIDE, 1, 29, 0x1ff),
            Self::PubMopc => (0x040305, 0x040306, 0x040307, PUB_URSM_SPI_STRIDE, 2, 29, 0x1ff),
            Self::PubMpmgIram => (0x041105, 0x041106, 0x041107, PUB_URSM_SPI_STRIDE, 1, 28, 0xff),
            Self::PubMpmgDdr => (0x040105, 0x040106, 0x040107, 0, 1, 28, 0xff),
            Self::PubMipc => (0x040705, 0x040706, 0x040707, 0, 2, 28, 0xff),
        }
    }

    #[inline]
    pub const fn cmd_reg(self, pon: u8) -> u32 {
        let (cmd, _, _, stride, _, _, _) = self.descriptor();
        cmd + (pon as u32) * stride
    }

    #[inline]
    pub const fn sta_reg(self, pon: u8) -> u32 {
        let (_, sta, _, stride, _, _, _) = self.descriptor();
        sta + (pon as u32) * stride
    }

    #[inline]
    pub const fn dat0_reg(self, pon: u8) -> u32 {
        let (_, _, dat0, stride, _, _, _) = self.descriptor();
        dat0 + (pon as u32) * stride
    }

    #[inline]
    pub const fn max_words(self) -> usize {
        self.descriptor().4
    }

    #[inline]
    pub const fn read_bit_shift(self) -> u32 {
        self.descriptor().5
    }

    #[inline]
    pub const fn mem_id_mask(self) -> u32 {
        self.descriptor().6
    }

    /// Encodes the indirect command register word for `read` (`true`) or `write` (`false`).
    #[inline]
    pub const fn encode_cmd(self, read: bool, mem_id: u16, entry_addr: u32) -> u32 {
        let rd_bit = if read { 1u32 << self.read_bit_shift() } else { 0 };
        let masked_mem = (mem_id as u32) & self.mem_id_mask();
        rd_bit | (masked_mem << 20) | (entry_addr & 0x000f_ffff)
    }
}

/// Global PON (`pon_greg`, `0x030000..0x030074`) registers.
pub mod greg {
    pub const GVER0: u32 = 0x030000;
    pub const GVER1: u32 = 0x030001;
    pub const GINT_CFG: u32 = 0x030002;
    pub const CHIP_TEST_CFG: u32 = 0x030003; // [0] greg_clk_gate_en
    pub const GREG_TIMESTAMP: u32 = 0x03000b;

    pub const EPON_GLRST_HW: u32 = 0x030010;
    pub const EPON_GLRST_SOFT: u32 = 0x030011;
    pub const EPON_GINT_STA: u32 = 0x030012;
    pub const EPON_GINT_EN: u32 = 0x030013;
    pub const EPON_INITIAL_DONE: u32 = 0x030015;
    /// Legacy FPP `epon_gpon_cfg` (`0x030018`, 0 callers in stock `xpondrvARM32.bin`; leave untouched in GPON/XG-PON).
    pub const EPON_GPON_CFG: u32 = 0x030018;

    pub const XEPON_GLRST_HW: u32 = 0x030020;
    pub const XEPON_GLRST_SOFT: u32 = 0x030021;
    pub const XEPON_GINT_STA: u32 = 0x030022;
    pub const XEPON_GINT_EN: u32 = 0x030023;
    pub const XEPON_INITIAL_DONE: u32 = 0x030025;
    pub const XEPON_PON_SEL: u32 = 0x030029;

    pub const GPON_GLRST_HW: u32 = 0x030030;
    pub const GPON_GLRST_SOFT: u32 = 0x030031;
    pub const GPON_GINT_STA: u32 = 0x030032;
    pub const GPON_GINT_EN: u32 = 0x030033;
    pub const GPON_INITIAL_DONE: u32 = 0x030035;
    pub const GPON_PLM_INT_CFG: u32 = 0x030037;

    pub const XGPON_GLRST_HW: u32 = 0x030040;
    pub const XGPON_GLRST_SOFT: u32 = 0x030041;
    pub const XGPON_GINT_STA: u32 = 0x030042;
    pub const XGPON_GINT_EN: u32 = 0x030043;
    pub const XGPON_INITIAL_DONE: u32 = 0x030045;
    pub const XGPON_PLM_INT_CFG: u32 = 0x030048;

    /// Mode & polarity mux (`REG 810`):
    /// `ponmac_rx_en[24], oversampling_sel[11], gpon_sym_sel[10], gpon_bcdr_ratesel[9],
    /// bit_order_en[8], xgpon_bcdr_set_pol[6:2], xgpon_bcdr_pol[1], xgpon_sel[0]`.
    ///
    /// Verified from `xpondrvARM32.bin` (`g_ponmac_greg_xgpon_sel_reg` at `0x005b2200`, `fpp_dev_init`
    /// at `0x151f8..0x15258`):
    /// - Asymmetric 1.244G GPON (`PonFamily::Gpon`): `0x0000_0954` (`oversampling_sel=1`,
    ///   `gpon_sym_sel=0`, `gpon_bcdr_ratesel=0`, `bit_order_en=1`, `xgpon_bcdr_set_pol=0x15`).
    /// - Symmetric 2.488G FTTR (`PonFamily::GponSym`): `0x0000_0f54` (`oversampling_sel=1`,
    ///   `gpon_sym_sel=1`, `gpon_bcdr_ratesel=1`, `bit_order_en=1`, `xgpon_bcdr_set_pol=0x15`).
    pub const XGPON_SEL: u32 = 0x03004a;
    pub const XGPON_SEL_GPON_DEFAULT: u32 = 0x0000_0954;
    pub const XGPON_SEL_GPON_SYM_DEFAULT: u32 = 0x0000_0f54;
    pub const XGPON_SEL_XGPON_DEFAULT: u32 = 0x0000_0f55;
    pub const XGPON_SEL_BIT_ORDER_EN: u32 = 1 << 8;
    pub const XGPON_SEL_GPON_SYM_SEL: u32 = 1 << 10;
    pub const XGPON_SEL_PONMAC_RX_EN: u32 = 1 << 24;

    /// Rogue ONU continuous-laser detector configuration (`0x030055`):
    /// write `0x0` so `sd_test_en` (BIT31) does not hijack OPT_SD during GPON registration.
    pub const ROGUE_CFG0: u32 = 0x030055;
    pub const ROGUE_CFG0_SAFE_DEFAULT: u32 = 0x0000_0000;
    pub const ROGUE_RESULT: u32 = 0x030058;

    /// Giant frame enable (`0x030064`).
    pub const GIANT_FRAME_EN: u32 = 0x030064;

    /// Optical control configuration (`0x030065`): `tdm_opt_sel[3]=1, opt_txdis_pol[2]=0, opt_larst_pol[1]=0, opt_rssi_pol[0]=0`.
    /// Verified from `fpp_regs.json` `REG[0x342]` and live ZX279201 GPON hardware (`opt_ctrl_cfg = 0x00000008`).
    /// (`0x0b` is only written by stock `Fpp_Fpga_Register_Add` in XG-PON/TDM combo mode, never GPON.)
    pub const OPT_CTRL_CFG: u32 = 0x030065;
    pub const OPT_CTRL_CFG_GPON_VERIFIED: u32 = 0x0000_0008;
    pub const PONMAC_CLK_GATING_CTRL: u32 = 0x030074;

    /// `pon_greg` indirect sub-table IDs.
    pub const SUB_GREG_GRAB_RAM: u8 = 0;
    pub const SUB_GREG_SN_RAM: u8 = 1; // `greg_sn_ram_gpon` (REG 2408) / `greg_sn_ram_epon` (REG 2409)
}

/// Shared PUB (URSM, MPMG, MOPC, MIPC) & XMAC1 Bridge (`0x040000..0x0500ff`) registers.
pub mod pub_fabric {
    /// URSM port 0 (GPON/EPON) and port 1 (XG/XGS-PON) direct registers (per-PON stride `0x0800`).
    pub const URSM_RSM_CFG_LEN_0: u32 = 0x041008; // gpon0_minps[25:16], gpon0_maxps[13:0]
    pub const URSM_RSMCON_0: u32 = 0x041009; // sfrst[5], omci_crc[4], crc_err_cpu[3:2], crc_dis[1], rsm_en[0]
    pub const URSM_OMCFG_0: u32 = 0x04100a; // gpon0_omci_minps[25:16], gpon0_omci_maxps[13:0]
    pub const URSM_RSM_CFG_LEN_1: u32 = 0x041088;
    pub const URSM_RSMCON_1: u32 = 0x041089;
    pub const URSM_OMCFG_1: u32 = 0x04108a;

    /// URSM indirect `mem_id` values in `ursm_ind_cmd[28:20]` (verified from `fpp_pub_indir_write`):
    /// - `rsm_sta` (`REG 155`, base `0x0000_0000`): `mem_id = 0x000`
    /// - `rsm_des_0` (`REG 156`, base `0x0010_0000`, GEM `0..2047`): `mem_id = 0x001`
    /// - `rsm_des_1` (`REG 157`, base `0x0110_0000`, GEM `2048..4095`): `mem_id = 0x011`
    pub const URSM_MEM_ID_RSM_STA: u16 = 0x000;
    pub const URSM_MEM_ID_RSM_DES_0: u16 = 0x001;
    pub const URSM_MEM_ID_RSM_DES_1: u16 = 0x011;

    /// MOPC direct control registers (`0x040300..0x040335`).
    pub const MOPC_INIT_DONE: u32 = 0x040302;
    pub const MOPC_EN: u32 = 0x040313;
    pub const MOPC_FILTER_EPON_EN_CFG: u32 = 0x04032e;
    /// Value written by `fpp_dev_init` to disable EPON filter in GPON/XG-PON modes.
    pub const MOPC_FILTER_EPON_DISABLE: u32 = 0x0000_0007;
    /// Value enabling EPON packet path in MOPC.
    pub const MOPC_FILTER_EPON_ENABLE: u32 = 0x0000_0000;

    /// Legacy FPP PCIe PUB global clock/init registers (`0x041500..0x041520`).
    /// 0 callers in stock `xpondrvARM32.bin` and absent from ZX279201 PUB map (`0x040000..0x0407f0`);
    /// retained for compatibility only and MUST NOT be written during ZX279201 init.
    pub const PUB_IRAM_SOFT_RSTB: u32 = 0x041500;
    pub const PUB_MMCT_MPMG_CLK_GATE_EN: u32 = 0x041501;
    pub const PUB_URSM_CLK_GATE_EN: u32 = 0x041502;
    pub const PUB_INIT_DONE: u32 = 0x041510;

    /// XMAC1 Bridge FIFO & framing setup (`fpp_dev_init` Stage A + `Drv_Mac_PreInitByLink` Stage B).
    pub const BRIDGE_CFG_09: u32 = 0x050009;
    pub const BRIDGE_CFG_0A: u32 = 0x05000a;
    pub const BRIDGE_CFG_0B: u32 = 0x05000b;
    pub const BRIDGE_CFG_0C: u32 = 0x05000c;
    pub const BRIDGE_CFG_0D: u32 = 0x05000d;
    pub const BRIDGE_CFG_0E: u32 = 0x05000e;
    pub const BRIDGE_CFG_11: u32 = 0x050011;
    pub const BRIDGE_XMAC1_TX_SHORT_BYTENUM: u32 = 0x050023;
    pub const BRIDGE_XMAC1_RX_SHORT_BYTENUM: u32 = 0x050036;
    /// Verified from stock `Drv_Mac_PreInitByLink` (`0x25622c..0x256244`):
    /// `write_pub2ethmac_cfg_xmac1_data_tx_short_bytenum(link, 17)` and
    /// `write_ethmac2pub_cfg_xmac1_data_rx_short_bytenum(link, 21)`.
    pub const BRIDGE_XMAC1_TX_SHORT_DEFAULT: u32 = 17;
    pub const BRIDGE_XMAC1_RX_SHORT_DEFAULT: u32 = 21;

    /// Physical MMCT bank map descriptor (from `phy_mmct_bank_cfg_map` `0x0050b5a0`).
    pub const PHY_MMCT_BANK_CFG_MAP: [(u8, u16, u16); 8] = [
        (1, 0x0008, 0x1fff),
        (5, 0x2000, 0x3fff),
        (9, 0x4000, 0x5fff),
        (13, 0x6000, 0x7fff),
        (17, 0x8000, 0x9fff),
        (21, 0xa000, 0xbfff),
        (25, 0xc000, 0xdfff),
        (29, 0xe000, 0xffff),
    ];

    /// Logical MPMG bank map descriptor (from `log_mpmg_bank_cfg_map` `0x0050b600`).
    pub const LOG_MPMG_BANK_CFG_MAP: [(u8, u16, u16); 8] = [
        (0, 0x0008, 0x0ff8),
        (1, 0x1000, 0x1000),
        (2, 0x2000, 0x1000),
        (3, 0x3000, 0x1000),
        (4, 0x4000, 0x1000),
        (5, 0x5000, 0x1000),
        (6, 0x6000, 0x1000),
        (7, 0x7000, 0x1000),
    ];

    /// Default URSM `rsm_cfg_len_0/1` value: min=64 (`0x40`), max=9600 (`0x2580`).
    pub const URSM_CFG_LEN_DEFAULT: u32 = (64 << 16) | 9600;
    /// Default URSM `omcfg_0/1` value: min=14 (`0x0e`), max=1980 (`0x7bc`).
    pub const URSM_OMCFG_DEFAULT: u32 = (14 << 16) | 1980;
    /// Default URSM `rsmcon_0/1` enable value: `omci_crc_en[4]=1, crc_err_cpu_en[3:2]=2, rsm_en[0]=1`.
    pub const URSM_RSMCON_ENABLE: u32 = (1 << 4) | (2 << 2) | 1;
}

/// GPON (`GURX`, `GDTX`, `TDBA`) registers & sub-table IDs.
///
/// NOTE: ZX279201 GPON uses the `tdba` bank (`REG 2323..2406`, e.g. `dba_cbac = 0x030a44`),
/// NOT the legacy `tdmdba` offsets (`0x030a42`).
pub mod gpon {
    // GURX (`0x030200..0x0302ef`)
    pub const GURX_DELCFG1: u32 = 0x03020c;
    pub const GURX_TRDIS: u32 = 0x030220;
    pub const GURX_RXCFG: u32 = 0x030221;
    pub const GURX_ALARMCFG: u32 = 0x030222;
    pub const GURX_DELCFG: u32 = 0x030223;
    pub const GURX_WINCFG: u32 = 0x030224;
    pub const GURX_PONRST: u32 = 0x030225;
    pub const GURX_UPPPFDT0: u32 = 0x030226;
    pub const GURX_UPPPFDT1: u32 = 0x030227;
    pub const GURX_UPPPFDT2: u32 = 0x030228;
    pub const GURX_UPPPFDT3: u32 = 0x030229;
    pub const GURX_UPPPFDT4: u32 = 0x03022a;
    pub const GURX_UPPPFDT5: u32 = 0x03022b;
    pub const GURX_UPPPFDTS: u32 = 0x03022c;
    pub const GURX_PON_POWER: u32 = 0x03022d;
    pub const GURX_PLM_CRC_FIL_EN: u32 = 0x03022f;
    pub const GURX_PLOAMU_ERR: u32 = 0x030233;
    pub const GURX_PLOAMU_OK: u32 = 0x030234;
    pub const GURX_INIT_DONE: u32 = 0x030236;
    /// `urxr_init_done[0] | udbr_init_done[1]` (`0x3` once GURX RAM self-clear completes after reset).
    pub const GURX_INIT_DONE_MASK: u32 = 0x0000_0003;
    pub const GURX_PON_201: u32 = 0x030251;
    /// `GURX_PON_201` (`REG[0x553]`) bitfields verified from `set_gpon_urx_pon_201` (`0x2c8ab0` on G100S):
    /// `tcont_id_sn_sym[29:19]=0xff`, `urx2urc_sym_mode_sel[18]`, `rg_rst_caltime[17:14]=0x4`,
    /// `urxr2urc_sn_dual_allocid[13:0]`.
    pub const GURX_PON_201_SYM_MODE_SEL: u32 = 1 << 18;
    pub const GURX_PON_201_SN_DUAL_ALLOCID_MASK: u32 = 0x0000_3fff;
    pub const GURX_PON_201_SN_DUAL_ALLOCID_DEFAULT: u32 = 0x0000_07ff;
    pub const GURX_BCDR_PRE_RST: u32 = 0x03028b;
    pub const GURX_OPT_RSTCFG: u32 = 0x030290;
    pub const GURX_BCDR_HARD_RSTCFG: u32 = 0x030291;
    pub const GURX_BCDR_HARD_SETCFG: u32 = 0x030292;
    pub const GURX_UGTC_PLOAM_CNT: u32 = 0x0302a2;
    pub const GURX_AES_SM4: u32 = 0x0302bc;

    // ZX279201 FPP GPON link defaults, not measured H3C burst timing.
    // Sub_GetLinkLogicDistance: 2 frames, zero residual bytes (equal delay offsets).
    pub const GURX_TRDIS_DEFAULT: u32 = 2;
    pub const GURX_DELCFG_DEFAULT: u32 = 0x2fab_5983;
    pub const GURX_WINCFG_DEFAULT: u32 = 0x301d_211d;
    pub const GURX_PONRST_DEFAULT: u32 = 0xa62e_9939;
    pub const GURX_BCDR_PRE_RST_DEFAULT: u32 = 0x0001_0400;
    pub const GURX_OPT_RSTCFG_DEFAULT: u32 = 0x000d_0039;
    pub const GURX_BCDR_HARD_RSTCFG_DEFAULT: u32 = 0x0000_142e;
    pub const GURX_BCDR_HARD_SETCFG_DEFAULT: u32 = 0x0000_1430;
    pub const GURX_ALARMCFG_DEFAULT: u32 = (3 << 8) | (4 << 4) | 4;
    // set_gurx_rx_cfg updates only these fields; GREG.bit_order_en is separate.
    pub const GURX_RXCFG_MASK: u32 = 0x018f;
    pub const GURX_RXCFG_DEFAULT: u32 = 0x010c;

    // GURX indirect sub-table IDs
    pub const SUB_GURX_ONU_INFO: u8 = 0;
    pub const SUB_GURX_TCONT_STAT: u8 = 1;
    pub const SUB_GURX_DBRU_INFO: u8 = 2;
    pub const SUB_GURX_TCONT_ENTRY: u8 = 3; // REG 2474, wcnt=1, n=1152
    pub const SUB_GURX_ONU_ALARM: u8 = 4; // REG 2475, wcnt=1, n=128
    pub const SUB_GURX_AESKEY_ACTIVE: u8 = 5;
    pub const SUB_GURX_AESKEY_UPDATE: u8 = 6;
    pub const SUB_GURX_UGEM_AESEN: u8 = 7;

    // GDTX (`0x030400..0x0304ff`)
    pub const GDTX_TX_CFG: u32 = 0x030400;
    pub const GDTX_TX_CFG_PONDIS_SOFT: u32 = 1 << 0;
    pub const GDTX_TX_CFG_TXEN: u32 = 1 << 1;
    pub const GDTX_TX_CFG_SCREN: u32 = 1 << 2;
    pub const GDTX_TX_CFG_FECEN: u32 = 1 << 3;
    pub const GDTX_TX_CFG_AESEN: u32 = 1 << 4;
    pub const GDTX_TX_CFG_BIT_ORDER: u32 = 1 << 5;
    /// Base GPON TX framing bits (`tx_bit_order=1, aesen=1, scren=1` = `0x34`).
    pub const GDTX_TX_CFG_BASE: u32 =
        GDTX_TX_CFG_BIT_ORDER | GDTX_TX_CFG_AESEN | GDTX_TX_CFG_SCREN;
    /// Live-verified GPON downstream laser-ON register value (`0x36`: `txen=1, pondis_soft=0`).
    pub const GDTX_TX_CFG_LASER_ON: u32 = GDTX_TX_CFG_BASE | GDTX_TX_CFG_TXEN;
    /// Live-verified GPON downstream laser-OFF register value (`0x35`: `BIT0=1, BIT1=0`).
    pub const GDTX_TX_CFG_LASER_OFF: u32 = GDTX_TX_CFG_BASE | GDTX_TX_CFG_PONDIS_SOFT;

    pub const GDTX_SUPERCNT: u32 = 0x030401;
    pub const GDTX_TX_STA: u32 = 0x030403;
    pub const GDTX_PSYNC_CFG: u32 = 0x030410;
    /// ITU-T G.984.3 GPON downstream physical synchronization pattern (`0xb6ab31e0`).
    pub const GDTX_PSYNC_CFG_DEFAULT: u32 = 0xb6ab_31e0;
    pub const GDTX_IDLE_LEVEL: u32 = 0x030413;
    pub const GDTX_IDLE_LEVEL_DEFAULT: u32 = 0x00c0_0080;
    pub const GDTX_PONDIS_HWSEL: u32 = 0x030416;
    pub const GDTX_DPLM_CTL: u32 = 0x0304a0;
    /// Verified 3x PLOAMd burst control word (`[2:1]=3` send 3x, `BIT0=1` trigger -> `0x07`).
    pub const GDTX_DPLM_CTL_SEND_3X: u32 = 0x0000_0007;
    pub const GDTX_DPLM_DATA0: u32 = 0x0304a1;
    pub const GDTX_DPLM_DATA1: u32 = 0x0304a2;
    pub const GDTX_DPLM_DATA2: u32 = 0x0304a3;
    pub const GDTX_DPLM_STA: u32 = 0x0304a4;
    pub const GDTX_DESP_IN_FIFO_GAP: u32 = 0x0304ec;
    pub const GDTX_DESP_IN_FIFO_GAP_DEFAULT: u32 = 0x15;

    // GDTX indirect sub-table IDs
    pub const SUB_GDTX_DGEM_AESEN: u8 = 0; // REG 2479, wcnt=1, n=4096
    pub const SUB_GDTX_DGEM_ACTIVE_KEY: u8 = 1; // REG 2480, wcnt=4, n=128
    pub const SUB_GDTX_DGEM_SHADOW_KEY: u8 = 2; // REG 2481, wcnt=5, n=128
    pub const SUB_GDTX_DGEM_STAT: u8 = 3;

    // TDBA (`0x030a00..0x030b26`, ZX279201 verified `REG 2323..2406`)
    pub const TDBA_CYCMAPA_G: u32 = 0x030a40;
    pub const TDBA_CYCMAPA_XG: u32 = 0x030a41;
    pub const TDBA_CYCMAPB_G: u32 = 0x030a42;
    pub const TDBA_CYCMAPB_XG: u32 = 0x030a43;
    pub const TDBA_CBAC: u32 = 0x030a44; // cbardy_g[16], cbardy_xg[15], swovr[8], cbae[0]
    pub const TDBA_CBAC_SWOVR_EN: u32 = 0x0001_0101;
    pub const TDBA_TMCTRL: u32 = 0x030a45; // timer_cnt[31:17], tmrsel[1], tmren[0]
    pub const TDBA_TMCTRL_RST: u32 = 0;
    pub const TDBA_TMCTRL_EN: u32 = 1;
    pub const TDBA_CBAS: u32 = 0x030a80; // actmap[16] (0=MapA, 1=MapB)
    pub const TDBA_SYM_GPON_CFG: u32 = 0x030a8c; // sym_mode_sel[1], mix_mode_en[0]
    pub const TDBA_ACCESS1: u32 = 0x030ac0;
    pub const TDBA_ACCESS2: u32 = 0x030ac1;
    pub const TDBA_OCFG: u32 = 0x030ac2;
    pub const TDBA_ASC_CFG: u32 = 0x030ac3;
    pub const TDBA_SU_CFG1: u32 = 0x030ac7;
    pub const TDBA_SU_CFG2: u32 = 0x030ac8;
    pub const TDBA_SU_CFG3: u32 = 0x030ac9; // reg2ba_sn_insert[20]
    pub const TDBA_CPU_CTRL: u32 = 0x030aca; // sn_sendnum[22:11], snaccess_cnt_g[10:5], sn_start[4], tbl_req[2], req_bwm[1], force_bwm[0]
    pub const TDBA_SN_START: u32 = 1 << 4;
    pub const TDBA_SN_FIELDS: u32 = 0x1fff_fff0; // XG count, sendnum, G count, start
    pub const TDBA_BR_CFG0: u32 = 0x030acb;
    pub const TDBA_BR_CFG1: u32 = 0x030acc;
    pub const TDBA_PLOAM_CTRL: u32 = 0x030ad2;
    pub const TDBA_TCONT_EN: u32 = 0x030ad3;
    pub const TDBA_PLO_BYTE1_G: u32 = 0x030ad4;
    pub const TDBA_PLO_BYTE1_G2: u32 = 0x030adc;
    pub const TDBA_CHS: u32 = 0x030b00; // sn_end[2], tbl_ack[1], ch_sel[0]
    pub const TDBA_CTRL: u32 = 0x030b23; // shortsn_start[4]

    // TDBA indirect sub-table IDs
    pub const SUB_TDBA_MAPA: u8 = 0; // REG 2547, wcnt=2, n=1280
    pub const SUB_TDBA_MAPB: u8 = 1; // REG 2549, wcnt=2, n=1280
    pub const SUB_TDBA_TCONT_CFG: u8 = 2; // REG 2551, wcnt=7, n=3840
    pub const SUB_TDBA_SN_MEM: u8 = 3; // REG 2552, wcnt=2, n=65
    pub const SUB_TDBA_TCONT_DYN: u8 = 4; // REG 2554, wcnt=1, n=3840
}

/// XG-PON / XGS-PON (`XGURX`, `XGDTX`, `ODBA`) registers & sub-table IDs.
pub mod xgpon {
    // XGURX (`0x030600..0x0307df`)
    pub const XGURX_URX_CFG: u32 = 0x030600;
    pub const XGURX_BPRF00_DEL0: u32 = 0x030611;
    pub const XGURX_BPRF00_DEL1: u32 = 0x030612;
    pub const XGURX_XG1_WIN_CFG: u32 = 0x030633;
    pub const XGURX_XG1_BCDR_HARD_RSTCFG: u32 = 0x030637;
    pub const XGURX_ALARMCFG: u32 = 0x030638;
    pub const XGURX_UPLM_DROP_CFG: u32 = 0x03063a; // mic_enable[2], mic_err_drop_en[1], no_mes_drop_en[0]
    pub const XGURX_UPLM_DEFAULT: u32 = 0x030642;
    pub const XGURX_XG2_WIN_CFG: u32 = 0x030643;
    pub const XGURX_SN_DUAL_ALLOCID: u32 = 0x030647;
    pub const XGURX_OPT_BCDR_SEL_POL: u32 = 0x03064b;
    pub const XGURX_UPLM_STA: u32 = 0x0306d2;
    pub const XGURX_UPLM_DATA0: u32 = 0x0306d3; // ..0x0306de (12 words = 48B PLOAMu)
    pub const XGURX_UPLM_DATA12: u32 = 0x0306df; // metadata + frame numbers + mic flags
    pub const XGURX_UPLM_DATA13: u32 = 0x0306e0; // expected_start[31:16], actual_sstart[15:0]
    pub const XGURX_PLM_STA_ONU0: u32 = 0x030790; // ..0x030797 (256 ONUs)

    // XGURX indirect sub-table IDs
    pub const SUB_XGURX_ONU_INFO: u8 = 0;
    pub const SUB_XGURX_DBRU_INFO: u8 = 1;
    pub const SUB_XGURX_ONU_ALARM: u8 = 2; // REG 2508, wcnt=1, n=256
    pub const SUB_XGURX_TCONT_ENTRY: u8 = 3; // REG 2509, wcnt=1, n=1792: tconten[10], onuid[9:0]
    pub const SUB_XGURX_TCONT_STAT: u8 = 4;
    pub const SUB_XGURX_AESKEY: u8 = 5;

    // XGDTX (`0x030800..0x0309ff`)
    pub const XGDTX_TX_CFG: u32 = 0x030800; // gpon_txen[6], shiften[5], aesen[4], fecen[3], scren[2], txen[1], pondis[0]
    pub const XGDTX_TX_CFG_PONDIS: u32 = 1 << 0;
    pub const XGDTX_TX_CFG_TXEN: u32 = 1 << 1;
    pub const XGDTX_TX_CFG_SCREN: u32 = 1 << 2;
    pub const XGDTX_TX_CFG_FECEN: u32 = 1 << 3;
    pub const XGDTX_TX_CFG_AESEN: u32 = 1 << 4;
    pub const XGDTX_TX_CFG_SHIFTEN: u32 = 1 << 5;
    /// Base XG/XGS-PON framing bits (`shiften|aesen|fecen|scren` = `0x3c`; with `txen` = `0x3e`).
    pub const XGDTX_TX_CFG_BASE: u32 =
        XGDTX_TX_CFG_SHIFTEN | XGDTX_TX_CFG_AESEN | XGDTX_TX_CFG_FECEN | XGDTX_TX_CFG_SCREN;

    pub const XGDTX_DPLM_HARD_MIC_EN: u32 = 0x030818; // hard_mic_en[0]
    pub const XGDTX_DPLM_STA: u32 = 0x030892; // plm_cnt[8:1], status[0]
    pub const XGDTX_DPLM_DAT0: u32 = 0x030893; // ..0x03089e (12 words = 48B PLOAMd)
    pub const XGDTX_DPLM_DEFAULT_KEY0: u32 = 0x0308a8; // ..0x0308ab (128-bit default PLOAM IK)

    // XGDTX indirect sub-table IDs
    pub const SUB_XGDTX_DGEM_AESEN: u8 = 0; // REG 2514, wcnt=1, n=4096: onuid[9:1], aes_en[0]
    pub const SUB_XGDTX_DGEM_KEY: u8 = 1; // REG 2515, wcnt=5, n=264
    pub const SUB_XGDTX_DGEM_STAT: u8 = 2;
    pub const SUB_XGDTX_PLM_KEY: u8 = 3; // REG 2518, wcnt=4, n=256

    // ODBA (`0x030c05..0x030d23`, `REG 2254..2322, 2542..2546`)
    pub const ODBA_CYCMAPA: u32 = 0x030c40;
    pub const ODBA_CYCMAPB: u32 = 0x030c41;
    pub const ODBA_CBAC: u32 = 0x030c42; // cbardy[16], swovr[8], cbae[0]
    pub const ODBA_CBAS: u32 = 0x030c43; // actmap[16], maprp[12:0]
    pub const ODBA_TMCTRL: u32 = 0x030c44;
    pub const ODBA_ACCESS3: u32 = 0x030c58;
    pub const ODBA_ACCESS1: u32 = 0x030cc0;
    pub const ODBA_ACCESS2: u32 = 0x030cc1;
    pub const ODBA_OCFG: u32 = 0x030cc2;
    pub const ODBA_ASC_CFG: u32 = 0x030cc3;
    pub const ODBA_SU_CFG1: u32 = 0x030cc7;
    pub const ODBA_SU_CFG3: u32 = 0x030cc9;
    pub const ODBA_CPU_CTRL: u32 = 0x030cca; // sn_sendnum[22:11], snaccess_cnt[10:5], sn_start[4], tbl_req[2], req_bwm[1], force_bwm[0]
    pub const ODBA_PLOAM: u32 = 0x030cd0;
    pub const ODBA_TCONT_EN: u32 = 0x030cd1;
    pub const ODBA_CHS: u32 = 0x030d00; // sn_end[2], tbl_ack[1], ch_sel[0]

    // ODBA indirect sub-table IDs
    pub const SUB_ODBA_MAPA: u8 = 0; // REG 2542, wcnt=2, n=1280
    pub const SUB_ODBA_MAPB: u8 = 1; // REG 2543, wcnt=2, n=1280
    pub const SUB_ODBA_TCONT_CFG: u8 = 2; // REG 2544, wcnt=7, n=1792
    pub const SUB_ODBA_SN_MEM: u8 = 3; // REG 2545, wcnt=2, n=65
    pub const SUB_ODBA_TCONT_DYN: u8 = 4; // REG 2546, wcnt=1, n=1792
}

/// 1G-EPON & 10G-EPON (`EURX`, `EDTX`, `XEURX`, `XEDTX`, `EDBA`, `MPCP`) registers & sub-tables.
pub mod epon {
    // 1G-EPON EURX (`0x030200..0x0302ff`)
    pub const EURX_EMAC_CFG: u32 = 0x030200; // delim_bypass[9], bypass[8], loop[7], ipg[6:3], bit_order[2], upfec[1], rx_en[0]
    pub const EURX_EMAC_PON_LOS: u32 = 0x030201;
    pub const EURX_RAM_INIT_DONE: u32 = 0x030202;
    pub const EURX_TRANS_CFG: u32 = 0x030210; // pon2tm_en[10], undef[5], pause[4], rpt[3], dg[2], heart[1], reg_ack[0]
    pub const EURX_OAM_LOST_LINK_TIMER: u32 = 0x030211;

    pub const SUB_EURX_AESKEY: u8 = 0;
    pub const SUB_EURX_AES_IV: u8 = 1;
    pub const SUB_EURX_TLV_TBL: u8 = 2;
    pub const SUB_EURX_LLID_STAT: u8 = 3;
    pub const SUB_EURX_HEART_TIMEOUT: u8 = 4;
    pub const SUB_EURX_DG_ALM: u8 = 5;

    // 1G-EPON EDTX (`0x030400..0x0304ff`)
    pub const EDTX_TX_CFG: u32 = 0x030400; // aes_pad_left[6], shiften[5], crypmode[4], crypen[3], txen[1], pondis[0]
    pub const EDTX_TX_CFG_PONDIS: u32 = 1 << 0;
    pub const EDTX_TX_CFG_TXEN: u32 = 1 << 1;
    pub const EDTX_TX_CFG_SHIFTEN: u32 = 1 << 5;
    pub const EDTX_PON_TXDIS_HWSEL: u32 = 0x030401;
    pub const EDTX_IDLECNT: u32 = 0x030410;

    pub const SUB_EDTX_ENCRYPT_CFG: u8 = 0; // REG 2423/2424, wcnt=5, n=1024
    pub const SUB_EDTX_FEC_EN_TBL: u8 = 1; // REG 2425, wcnt=1, n=1024
    pub const SUB_EDTX_IV_CFG_TBL: u8 = 2; // REG 2426, wcnt=4, n=1024
    pub const SUB_EDTX_LLID_ONUID_TBL: u8 = 3; // REG 2427, wcnt=1, n=1024: onuid[6:0]
    pub const SUB_EDTX_LLID_STAT: u8 = 4;

    // 10G-EPON XEURX PCS (`0x030600`) & MAC (`0x030700`)
    pub const XEURX_PCS_URX_CFG: u32 = 0x030600; // urx2udlim_en[3], dsc_en[2], hunt_mode[0]
    pub const XEURX_PCS_RAM_INIT_DONE: u32 = 0x030601;
    pub const XEURX_MAC_TRANS_CFG: u32 = 0x030700;
    pub const XEURX_MAC_RAM_INIT_DONE: u32 = 0x030701;

    pub const SUB_XEURX_PCS_LLID_ONUID: u8 = 1; // REG 2434, wcnt=1, n=1024: onuid[7:0]
    pub const SUB_XEURX_MAC_AESKEY: u8 = 0;
    pub const SUB_XEURX_MAC_SA_TABLE: u8 = 1; // REG 2437, wcnt=2, n=1024: sa[47:0]
    pub const SUB_XEURX_MAC_LOCAL_TLV: u8 = 2;
    pub const SUB_XEURX_MAC_DG_ALM: u8 = 5;

    // 10G-EPON XEDTX PCS (`0x030800`) & MAC (`0x030900`)
    pub const XEDTX_PCS_TX_CFG: u32 = 0x030800; // xechurn[5], brcst[4], shiften[3], fecen[2], scren[1], pondis[0]
    pub const XEDTX_PCS_PONDIS: u32 = 1 << 0;
    pub const XEDTX_PCS_SCREN: u32 = 1 << 1;
    pub const XEDTX_PCS_FECEN: u32 = 1 << 2;
    pub const XEDTX_PCS_SHIFTEN: u32 = 1 << 3;
    pub const XEDTX_MAC_TX_CFG: u32 = 0x030900; // ipg[4], aes_pad_left[3], crypen[2], crypmode[1], txen[0]
    pub const XEDTX_MAC_TXEN: u32 = 1 << 0;
    pub const XEDTX_MAC_DTX_SA0: u32 = 0x030901;
    pub const XEDTX_MAC_DTX_SA1: u32 = 0x030902;
    pub const XEDTX_MAC_INIT_DONE: u32 = 0x030914;
    pub const XEDTX_MAC_LLID_BASE: u32 = 0x0309a5;

    pub const SUB_XEDTX_MAC_ENCRYPT_CFG: u8 = 0; // REG 2446, wcnt=5, n=1024
    pub const SUB_XEDTX_MAC_LLID_STAT: u8 = 1;

    // EPON EDBA (`0x030a05..0x030a50`, REG 2146..2193)
    pub const EDBA_MODE: u32 = 0x030a10; // dba_mode[1], dba_en[0]
    pub const EDBA_CYCMAP: u32 = 0x030a11; // cycctr[29:18], access_cnt[17:12], cyccon[11:0]
    pub const EDBA_CYCLE_LEN: u32 = 0x030a12; // [16:0] in TQ (16ns)
    pub const EDBA_CALC_LEN: u32 = 0x030a13;
    pub const EDBA_MIN_GRANT: u32 = 0x030a14;
    pub const EDBA_DISCY_GATE2_LEN: u32 = 0x030a1a; // op_mode[25], discovery_len[24:8], gate2_len[7:0]
    pub const EDBA_SSA_LEN: u32 = 0x030a1b;
    pub const EDBA_SYNCTIME: u32 = 0x030a1c; // sync_time_10g[31:16], sync_time_1g[15:0]
    pub const EDBA_GUARDTIME: u32 = 0x030a1d; // guard_time[15:0]
    pub const EDBA_CPU_CTRL: u32 = 0x030a1e; // reg2ctrl_tbl_req[0]
    pub const EDBA_CHS: u32 = 0x030a40; // ctrl2reg_tbl_ack[1], ctrl2reg_ch_sel[0]

    pub const SUB_EDBA_SSA_CFG_RAM: u8 = 0; // REG 2532, wcnt=2, n=64
    pub const SUB_EDBA_SLA_CFG_RAM: u8 = 1; // REG 2533, wcnt=7, n=1024
    pub const SUB_EDBA_DYNAMIC_CFG_RAM: u8 = 2; // REG 2534, wcnt=1, n=1024
    pub const SUB_EDBA_STREAM_TBL: u8 = 3; // REG 2535, wcnt=1, n=1024

    // EPON MPCP (`0x030e00..0x030e65`, REG 2194..2253)
    pub const MPCP_UNICAST_DA_EN: u32 = 0x030e00; // rtt_update[5], que_order[4], gate2_force[3], normal_force[2], multi_gate[1], unicast_da[0]
    pub const MPCP_OLT_DISCOV_MODE: u32 = 0x030e0a; // discov_mode[6:0]
    pub const MPCP_OLT_MAC_CFG0: u32 = 0x030e0c; // lower 32b of OLT MAC
    pub const MPCP_OLT_MAC_CFG1: u32 = 0x030e0d; // upper 16b of OLT MAC
    pub const MPCP_DBA_LEADTIME: u32 = 0x030e0e;
    pub const MPCP_OLT_DEADZONE: u32 = 0x030e0f;
    pub const MPCP_DISCOV_RTT_CFG: u32 = 0x030e10; // max_rtt[31:16], min_rtt[15:0]
    pub const MPCP_GATE2_LEN_CFG: u32 = 0x030e11;
    pub const MPCP_GATE2_NUM_CFG: u32 = 0x030e12;
    pub const MPCP_GATE2_INTERVAL: u32 = 0x030e13;
    pub const MPCP_DMPCP_DISCOV_LEN: u32 = 0x030e14;
    pub const MPCP_DISCOV_NUM_CFG: u32 = 0x030e15; // discov_en[31], discov_num_cfg[2:0]
    pub const MPCP_DISCOV_INTERVAL: u32 = 0x030e16;
    pub const MPCP_SYNC_TIME_1G: u32 = 0x030e17;
    pub const MPCP_SYNC_TIME_10G: u32 = 0x030e18;
    pub const MPCP_OAM_SA: u32 = 0x030e29;
    pub const MPCP_OAM_CFG: u32 = 0x030e3a;
    pub const MPCP_OAM_OUI: u32 = 0x030e3c;
    pub const MPCP_LLID_BASE_CONFIG: u32 = 0x030e44;

    pub const SUB_MPCP_LLID_CFG_TABLE: u8 = 0; // REG 2536, wcnt=2, n=1024
    pub const SUB_MPCP_QUEUE_TABLE: u8 = 1; // REG 2537, wcnt=3, n=1024
    pub const SUB_MPCP_RTT_RAM: u8 = 2; // REG 2538, wcnt=2, n=1024
    pub const SUB_MPCP_RPT_TIMEOUT_STATUS: u8 = 3; // REG 2539, wcnt=1, n=1024
    pub const SUB_MPCP_LLID_STATUS_TABLE: u8 = 4; // REG 2540, wcnt=1, n=1024
    pub const SUB_MPCP_LOCALTIV_RAM: u8 = 5; // REG 2541, wcnt=2, n=1024
}

// ============================================================================
// Bitfield Codecs (Verified against `fpp_regs.json` & `ZX279201_RE_SPEC.md`)
// ============================================================================

/// 64-bit GPON BWmap / SN-Window entry (`mapa_gpon` REG 2547, `mapb_gpon` REG 2549, `sn_mem_gpon` REG 2552).
///
/// Word ordering follows `fpp_pon_ind_write`: `words[0]` = bits `[63:32]`, `words[1]` = bits `[31:0]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GponBwmapEntry {
    pub first_of_burst: bool,
    pub last_of_burst: bool,
    pub empty_access: bool,
    pub sn_access: bool,
    pub rang_access: bool,
    pub rang_win: bool,
    pub end_of_map: bool,
    pub end_of_frm: bool,
    pub alloc_id: u16, // 12 bits [55:44]
    pub pls: bool,
    pub ploam_en: bool,
    pub fec: bool,
    pub dbr: u8, // 2 bits [40:39]
    pub fwi: bool,
    pub sym_mode: bool,
    pub pon_mode: bool,
    pub rate_mode: bool,
    pub burst_profile: u8, // 2 bits [33:32]
    pub start_time: u16,   // [31:16]
    pub stop_time: u16,    // [15:0]
}

impl GponBwmapEntry {
    /// Returns an empty end-of-frame + end-of-map terminator entry (`BwMapInitToHW`).
    #[inline]
    pub const fn empty_terminator(rang_win: bool) -> Self {
        Self {
            first_of_burst: false,
            last_of_burst: false,
            empty_access: true,
            sn_access: false,
            rang_access: false,
            rang_win,
            end_of_map: true,
            end_of_frm: true,
            alloc_id: 0,
            pls: false,
            ploam_en: false,
            fec: false,
            dbr: 0,
            fwi: false,
            sym_mode: false,
            pon_mode: false,
            rate_mode: false,
            burst_profile: 0,
            start_time: 0,
            stop_time: 0,
        }
    }

    pub const fn encode_u64(&self) -> u64 {
        put_bits64(self.first_of_burst as u64, 63, 63)
            | put_bits64(self.last_of_burst as u64, 62, 62)
            | put_bits64(self.empty_access as u64, 61, 61)
            | put_bits64(self.sn_access as u64, 60, 60)
            | put_bits64(self.rang_access as u64, 59, 59)
            | put_bits64(self.rang_win as u64, 58, 58)
            | put_bits64(self.end_of_map as u64, 57, 57)
            | put_bits64(self.end_of_frm as u64, 56, 56)
            | put_bits64(self.alloc_id as u64, 55, 44)
            | put_bits64(self.pls as u64, 43, 43)
            | put_bits64(self.ploam_en as u64, 42, 42)
            | put_bits64(self.fec as u64, 41, 41)
            | put_bits64(self.dbr as u64, 40, 39)
            | put_bits64(self.fwi as u64, 38, 38)
            | put_bits64(self.sym_mode as u64, 36, 36)
            | put_bits64(self.pon_mode as u64, 35, 35)
            | put_bits64(self.rate_mode as u64, 34, 34)
            | put_bits64(self.burst_profile as u64, 33, 32)
            | put_bits64(self.start_time as u64, 31, 16)
            | put_bits64(self.stop_time as u64, 15, 0)
    }

    /// Encodes to `[hi_word_63_32, lo_word_31_0]` for `pon_indir_write`.
    #[inline]
    pub const fn encode_words(&self) -> [u32; 2] {
        let v = self.encode_u64();
        [(v >> 32) as u32, v as u32]
    }

    pub const fn decode_u64(v: u64) -> Self {
        Self {
            first_of_burst: get_bits64(v, 63, 63) != 0,
            last_of_burst: get_bits64(v, 62, 62) != 0,
            empty_access: get_bits64(v, 61, 61) != 0,
            sn_access: get_bits64(v, 60, 60) != 0,
            rang_access: get_bits64(v, 59, 59) != 0,
            rang_win: get_bits64(v, 58, 58) != 0,
            end_of_map: get_bits64(v, 57, 57) != 0,
            end_of_frm: get_bits64(v, 56, 56) != 0,
            alloc_id: get_bits64(v, 55, 44) as u16,
            pls: get_bits64(v, 43, 43) != 0,
            ploam_en: get_bits64(v, 42, 42) != 0,
            fec: get_bits64(v, 41, 41) != 0,
            dbr: get_bits64(v, 40, 39) as u8,
            fwi: get_bits64(v, 38, 38) != 0,
            sym_mode: get_bits64(v, 36, 36) != 0,
            pon_mode: get_bits64(v, 35, 35) != 0,
            rate_mode: get_bits64(v, 34, 34) != 0,
            burst_profile: get_bits64(v, 33, 32) as u8,
            start_time: get_bits64(v, 31, 16) as u16,
            stop_time: get_bits64(v, 15, 0) as u16,
        }
    }

    #[inline]
    pub const fn decode_words(words: [u32; 2]) -> Self {
        Self::decode_u64(((words[0] as u64) << 32) | (words[1] as u64))
    }
}

/// 64-bit XG-PON / XGS-PON ODBA BWmap / SN-Window entry (`mapa` REG 2542, `mapb` REG 2543, `sn_mem` REG 2545).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct XgponBwmapEntry {
    pub first_of_burst: bool,
    pub last_of_burst: bool,
    pub empty_access: bool,
    pub sn_access: bool,
    pub rang_access: bool,
    pub rang_win: bool,
    pub end_of_map: bool,
    pub end_of_frm: bool,
    pub alloc_id: u16,     // 14 bits [55:42]
    pub dbr_en: bool,      // [41]
    pub ploam_en: bool,    // [40]
    pub start_time: u16,   // [39:24]
    pub grant_size: u16,   // [23:8]
    pub fwi: bool,         // [7]
    pub burst_profile: u8, // [6:5]
    pub rate_mode: bool,   // [4] (0=2.5G XG-PON, 1=10G XGS-PON)
}

impl XgponBwmapEntry {
    #[inline]
    pub const fn empty_terminator(rang_win: bool, rate_mode_10g: bool) -> Self {
        Self {
            first_of_burst: false,
            last_of_burst: false,
            empty_access: true,
            sn_access: false,
            rang_access: false,
            rang_win,
            end_of_map: true,
            end_of_frm: true,
            alloc_id: 0,
            dbr_en: false,
            ploam_en: false,
            start_time: 0,
            grant_size: 0,
            fwi: false,
            burst_profile: 0,
            rate_mode: rate_mode_10g,
        }
    }

    pub const fn encode_u64(&self) -> u64 {
        put_bits64(self.first_of_burst as u64, 63, 63)
            | put_bits64(self.last_of_burst as u64, 62, 62)
            | put_bits64(self.empty_access as u64, 61, 61)
            | put_bits64(self.sn_access as u64, 60, 60)
            | put_bits64(self.rang_access as u64, 59, 59)
            | put_bits64(self.rang_win as u64, 58, 58)
            | put_bits64(self.end_of_map as u64, 57, 57)
            | put_bits64(self.end_of_frm as u64, 56, 56)
            | put_bits64(self.alloc_id as u64, 55, 42)
            | put_bits64(self.dbr_en as u64, 41, 41)
            | put_bits64(self.ploam_en as u64, 40, 40)
            | put_bits64(self.start_time as u64, 39, 24)
            | put_bits64(self.grant_size as u64, 23, 8)
            | put_bits64(self.fwi as u64, 7, 7)
            | put_bits64(self.burst_profile as u64, 6, 5)
            | put_bits64(self.rate_mode as u64, 4, 4)
    }

    #[inline]
    pub const fn encode_words(&self) -> [u32; 2] {
        let v = self.encode_u64();
        [(v >> 32) as u32, v as u32]
    }

    pub const fn decode_u64(v: u64) -> Self {
        Self {
            first_of_burst: get_bits64(v, 63, 63) != 0,
            last_of_burst: get_bits64(v, 62, 62) != 0,
            empty_access: get_bits64(v, 61, 61) != 0,
            sn_access: get_bits64(v, 60, 60) != 0,
            rang_access: get_bits64(v, 59, 59) != 0,
            rang_win: get_bits64(v, 58, 58) != 0,
            end_of_map: get_bits64(v, 57, 57) != 0,
            end_of_frm: get_bits64(v, 56, 56) != 0,
            alloc_id: get_bits64(v, 55, 42) as u16,
            dbr_en: get_bits64(v, 41, 41) != 0,
            ploam_en: get_bits64(v, 40, 40) != 0,
            start_time: get_bits64(v, 39, 24) as u16,
            grant_size: get_bits64(v, 23, 8) as u16,
            fwi: get_bits64(v, 7, 7) != 0,
            burst_profile: get_bits64(v, 6, 5) as u8,
            rate_mode: get_bits64(v, 4, 4) != 0,
        }
    }

    #[inline]
    pub const fn decode_words(words: [u32; 2]) -> Self {
        Self::decode_u64(((words[0] as u64) << 32) | (words[1] as u64))
    }
}

/// GPON GURX `urx_tcont_entry` (`REG 2474`, `sub=3`, `tconten[8]`, `onuid[7:0]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GponTcontEntry {
    pub enable: bool,
    pub onu_id: u8,
}

impl GponTcontEntry {
    #[inline]
    pub const fn encode(self) -> u32 {
        put_bits32(self.enable as u32, 8, 8) | put_bits32(self.onu_id as u32, 7, 0)
    }

    #[inline]
    pub const fn decode(v: u32) -> Self {
        Self {
            enable: get_bits32(v, 8, 8) != 0,
            onu_id: get_bits32(v, 7, 0) as u8,
        }
    }
}

/// XG/XGS-PON XGURX `urx_tcont_entry` (`REG 2509`, `sub=3`, `tconten[10]`, `onuid[9:0]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct XgponTcontEntry {
    pub enable: bool,
    pub onu_id: u16,
}

impl XgponTcontEntry {
    #[inline]
    pub const fn encode(self) -> u32 {
        put_bits32(self.enable as u32, 10, 10) | put_bits32(self.onu_id as u32, 9, 0)
    }

    #[inline]
    pub const fn decode(v: u32) -> Self {
        Self {
            enable: get_bits32(v, 10, 10) != 0,
            onu_id: get_bits32(v, 9, 0) as u16,
        }
    }
}

/// PUB URSM `rsm_des_0` / `rsm_des_1` (`REG 156`/`157`, `rsm_des[2:0]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RsmDesEntry {
    pub route: GemRoute,
}

impl RsmDesEntry {
    /// Resolves `(ursm_mem_id, entry_index)` for a 12-bit GEM Port-ID (`0..=4095`).
    ///
    /// Verified from `fpp_pub_indir_write`:
    /// - `0..2048` -> `rsm_des_0` (`mem_id = 0x001`, `index = gem_id`)
    /// - `2048..4096` -> `rsm_des_1` (`mem_id = 0x011`, `index = gem_id - 2048`)
    #[inline]
    pub const fn target_for_gem(gem_id: u16) -> Option<(u16, u32)> {
        if gem_id < 2048 {
            Some((pub_fabric::URSM_MEM_ID_RSM_DES_0, gem_id as u32))
        } else if gem_id < 4096 {
            Some((pub_fabric::URSM_MEM_ID_RSM_DES_1, (gem_id - 2048) as u32))
        } else {
            None
        }
    }

    #[inline]
    pub const fn encode(self) -> u32 {
        self.route.to_hw_bits() & 0x7
    }

    #[inline]
    pub const fn decode(v: u32) -> Self {
        Self {
            route: GemRoute::from_hw_bits(v),
        }
    }
}

/// GPON GDTX `dgem_aesen` (`REG 2479`, `sub=0`, `aesfrmflag[8]`, `onuid[7:1]`, `aes_en[0]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GponDgemAesEntry {
    pub aes_frm_flag: bool,
    pub onu_id: u8, // 7 bits (0..=127)
    pub aes_en: bool,
}

impl GponDgemAesEntry {
    #[inline]
    pub const fn encode(self) -> u32 {
        put_bits32(self.aes_frm_flag as u32, 8, 8)
            | put_bits32(self.onu_id as u32, 7, 1)
            | put_bits32(self.aes_en as u32, 0, 0)
    }

    #[inline]
    pub const fn decode(v: u32) -> Self {
        Self {
            aes_frm_flag: get_bits32(v, 8, 8) != 0,
            onu_id: get_bits32(v, 7, 1) as u8,
            aes_en: get_bits32(v, 0, 0) != 0,
        }
    }
}

/// XG/XGS-PON XGDTX `dgem_aesen` (`REG 2514`, `sub=0`, `onuid[9:1]`, `aes_en[0]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct XgponDgemAesEntry {
    pub onu_id: u16, // 9 bits (0..=511)
    pub aes_en: bool,
}

impl XgponDgemAesEntry {
    #[inline]
    pub const fn encode(self) -> u32 {
        put_bits32(self.onu_id as u32, 9, 1) | put_bits32(self.aes_en as u32, 0, 0)
    }

    #[inline]
    pub const fn decode(v: u32) -> Self {
        Self {
            onu_id: get_bits32(v, 9, 1) as u16,
            aes_en: get_bits32(v, 0, 0) != 0,
        }
    }
}

/// Decoded GPON PLOAMu hardware metadata from `upppfdt3` (`0x030229`), `upppfdt4` (`0x03022a`), `upppfdt5` (`0x03022b`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GponPloamuInfo {
    pub rx_crc: u8,
    pub hw_onu_id: u8,
    pub bit_shift: u8,
    pub up_ds_sn: bool,
    pub crc_error: bool,
    pub ranging_access: bool,
    pub actual_frame: u8,
    pub expected_frame: u8,
    pub expected_start: u16,
    pub actual_sstart: u16,
    pub gtc_ind: u8,
}

impl GponPloamuInfo {
    pub const fn decode(upppfdt3: u32, upppfdt4: u32, upppfdt5: u32) -> Self {
        Self {
            rx_crc: get_bits32(upppfdt3, 31, 24) as u8,
            hw_onu_id: get_bits32(upppfdt3, 23, 16) as u8,
            bit_shift: get_bits32(upppfdt3, 15, 13) as u8,
            up_ds_sn: get_bits32(upppfdt3, 10, 10) != 0,
            crc_error: get_bits32(upppfdt3, 9, 9) != 0,
            ranging_access: get_bits32(upppfdt3, 8, 8) != 0,
            actual_frame: get_bits32(upppfdt3, 7, 4) as u8,
            expected_frame: get_bits32(upppfdt3, 3, 0) as u8,
            expected_start: get_bits32(upppfdt4, 31, 16) as u16,
            actual_sstart: get_bits32(upppfdt4, 15, 0) as u16,
            gtc_ind: get_bits32(upppfdt5, 4, 0) as u8,
        }
    }

    pub const fn encode(self) -> (u32, u32, u32) {
        let f3 = put_bits32(self.rx_crc as u32, 31, 24)
            | put_bits32(self.hw_onu_id as u32, 23, 16)
            | put_bits32(self.bit_shift as u32, 15, 13)
            | put_bits32(self.up_ds_sn as u32, 10, 10)
            | put_bits32(self.crc_error as u32, 9, 9)
            | put_bits32(self.ranging_access as u32, 8, 8)
            | put_bits32(self.actual_frame as u32, 7, 4)
            | put_bits32(self.expected_frame as u32, 3, 0);
        let f4 = put_bits32(self.expected_start as u32, 31, 16)
            | put_bits32(self.actual_sstart as u32, 15, 0);
        let f5 = put_bits32(self.gtc_ind as u32, 4, 0);
        (f3, f4, f5)
    }
}

/// Decoded XG/XGS-PON PLOAMu metadata from `uplm_data12` (`0x0306df`) and `uplm_data13` (`0x0306e0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct XgponPloamuInfo {
    pub gtc_ind: u8,
    pub bit_shift: u8,
    pub rate_mode_10g: bool,
    pub sn_access: bool,
    pub mic_hw_check: bool,
    pub mic_error: bool,
    pub ranging_access: bool,
    pub actual_frame: u8,
    pub expected_frame: u8,
    pub expected_start: u16,
    pub actual_sstart: u16,
}

impl XgponPloamuInfo {
    pub const fn decode(data12: u32, data13: u32) -> Self {
        Self {
            gtc_ind: get_bits32(data12, 22, 16) as u8,
            bit_shift: get_bits32(data12, 15, 13) as u8,
            rate_mode_10g: get_bits32(data12, 12, 12) != 0,
            sn_access: get_bits32(data12, 11, 11) != 0,
            mic_hw_check: get_bits32(data12, 10, 10) != 0,
            mic_error: get_bits32(data12, 9, 9) != 0,
            ranging_access: get_bits32(data12, 8, 8) != 0,
            actual_frame: get_bits32(data12, 7, 4) as u8,
            expected_frame: get_bits32(data12, 3, 0) as u8,
            expected_start: get_bits32(data13, 31, 16) as u16,
            actual_sstart: get_bits32(data13, 15, 0) as u16,
        }
    }

    pub const fn encode(self) -> (u32, u32) {
        let d12 = put_bits32(self.gtc_ind as u32, 22, 16)
            | put_bits32(self.bit_shift as u32, 15, 13)
            | put_bits32(self.rate_mode_10g as u32, 12, 12)
            | put_bits32(self.sn_access as u32, 11, 11)
            | put_bits32(self.mic_hw_check as u32, 10, 10)
            | put_bits32(self.mic_error as u32, 9, 9)
            | put_bits32(self.ranging_access as u32, 8, 8)
            | put_bits32(self.actual_frame as u32, 7, 4)
            | put_bits32(self.expected_frame as u32, 3, 0);
        let d13 = put_bits32(self.expected_start as u32, 31, 16)
            | put_bits32(self.actual_sstart as u32, 15, 0);
        (d12, d13)
    }
}

/// EPON MPCP `llid_cfg_table` (`REG 2536`, `sub=0`, `wcnt=2`: `dn_rate_mode[48]`, `mac[47:0]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EponLlidCfgEntry {
    pub dn_rate_10g: bool,
    pub onu_mac: [u8; 6],
}

impl EponLlidCfgEntry {
    pub const fn encode_words(self) -> [u32; 2] {
        let hi = put_bits32(self.dn_rate_10g as u32, 16, 16)
            | ((self.onu_mac[0] as u32) << 8)
            | (self.onu_mac[1] as u32);
        let lo = ((self.onu_mac[2] as u32) << 24)
            | ((self.onu_mac[3] as u32) << 16)
            | ((self.onu_mac[4] as u32) << 8)
            | (self.onu_mac[5] as u32);
        [hi, lo]
    }

    pub const fn decode_words(words: [u32; 2]) -> Self {
        Self {
            dn_rate_10g: get_bits32(words[0], 16, 16) != 0,
            onu_mac: [
                ((words[0] >> 8) & 0xff) as u8,
                (words[0] & 0xff) as u8,
                ((words[1] >> 24) & 0xff) as u8,
                ((words[1] >> 16) & 0xff) as u8,
                ((words[1] >> 8) & 0xff) as u8,
                (words[1] & 0xff) as u8,
            ],
        }
    }
}

/// EPON EDBA `ssa_cfg_ram` (`REG 2532`, `sub=0`, `wcnt=2`):
/// `eoc[51]`, `laser_on[50:43]`, `laser_off[42:35]`, `force_rpt[34]`, `rate_mode[33]`,
/// `grant_lenth[32:15]`, `llid[14:0]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EponSsaGrantEntry {
    pub end_of_cycle: bool,
    pub laser_on: u8,
    pub laser_off: u8,
    pub force_report: bool,
    pub rate_mode_10g: bool,
    pub grant_length_tq: u32, // 18 bits [32:15]
    pub llid: u16,            // 15 bits [14:0]
}

impl EponSsaGrantEntry {
    pub const fn encode_u64(self) -> u64 {
        put_bits64(self.end_of_cycle as u64, 51, 51)
            | put_bits64(self.laser_on as u64, 50, 43)
            | put_bits64(self.laser_off as u64, 42, 35)
            | put_bits64(self.force_report as u64, 34, 34)
            | put_bits64(self.rate_mode_10g as u64, 33, 33)
            | put_bits64(self.grant_length_tq as u64, 32, 15)
            | put_bits64(self.llid as u64, 14, 0)
    }

    #[inline]
    pub const fn encode_words(self) -> [u32; 2] {
        let v = self.encode_u64();
        [(v >> 32) as u32, v as u32]
    }

    pub const fn decode_u64(v: u64) -> Self {
        Self {
            end_of_cycle: get_bits64(v, 51, 51) != 0,
            laser_on: get_bits64(v, 50, 43) as u8,
            laser_off: get_bits64(v, 42, 35) as u8,
            force_report: get_bits64(v, 34, 34) != 0,
            rate_mode_10g: get_bits64(v, 33, 33) != 0,
            grant_length_tq: get_bits64(v, 32, 15) as u32,
            llid: get_bits64(v, 14, 0) as u16,
        }
    }

    #[inline]
    pub const fn decode_words(words: [u32; 2]) -> Self {
        Self::decode_u64(((words[0] as u64) << 32) | (words[1] as u64))
    }
}

/// EPON EDBA `dynamic_cfg_ram` (`REG 2534`, `sub=2`, `wcnt=1`):
/// `rate_mode[17]`, `laser_on[15:9]`, `laser_off[8:2]`, `llid_fec_en_1g[1]`, `llid_alloc_en[0]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EponDynamicCfgEntry {
    pub rate_mode_10g: bool,
    pub laser_on: u8,
    pub laser_off: u8,
    pub fec_en_1g: bool,
    pub alloc_en: bool,
}

impl EponDynamicCfgEntry {
    pub const fn encode(self) -> u32 {
        put_bits32(self.rate_mode_10g as u32, 17, 17)
            | put_bits32(self.laser_on as u32, 15, 9)
            | put_bits32(self.laser_off as u32, 8, 2)
            | put_bits32(self.fec_en_1g as u32, 1, 1)
            | put_bits32(self.alloc_en as u32, 0, 0)
    }

    pub const fn decode(v: u32) -> Self {
        Self {
            rate_mode_10g: get_bits32(v, 17, 17) != 0,
            laser_on: get_bits32(v, 15, 9) as u8,
            laser_off: get_bits32(v, 8, 2) as u8,
            fec_en_1g: get_bits32(v, 1, 1) != 0,
            alloc_en: get_bits32(v, 0, 0) != 0,
        }
    }
}

/// EPON MPCP `localtlv_ram` (`REG 2541`, `sub=5`, `wcnt=2`):
/// `flags[40:25]`, `state[24:17]`, `oam_config[16:1]`, `oamen[0]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EponLocalTlvEntry {
    pub flags: u16,
    pub state: u8,
    pub oam_config: u16,
    pub oam_en: bool,
}

impl EponLocalTlvEntry {
    pub const fn encode_u64(self) -> u64 {
        put_bits64(self.flags as u64, 40, 25)
            | put_bits64(self.state as u64, 24, 17)
            | put_bits64(self.oam_config as u64, 16, 1)
            | put_bits64(self.oam_en as u64, 0, 0)
    }

    #[inline]
    pub const fn encode_words(self) -> [u32; 2] {
        let v = self.encode_u64();
        [(v >> 32) as u32, v as u32]
    }

    pub const fn decode_u64(v: u64) -> Self {
        Self {
            flags: get_bits64(v, 40, 25) as u16,
            state: get_bits64(v, 24, 17) as u8,
            oam_config: get_bits64(v, 16, 1) as u16,
            oam_en: get_bits64(v, 0, 0) != 0,
        }
    }

    #[inline]
    pub const fn decode_words(words: [u32; 2]) -> Self {
        Self::decode_u64(((words[0] as u64) << 32) | (words[1] as u64))
    }
}

/// Global PON `greg_sn_ram_gpon` (`REG 2408`, `sub=1`, `wcnt=3`: `valid[64]`, `sn[63:0]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GponSnRamEntry {
    pub valid: bool,
    pub serial: [u8; 8],
}

impl GponSnRamEntry {
    pub const fn encode_words(self) -> [u32; 3] {
        let w0 = self.valid as u32;
        let w1 = u32::from_be_bytes([self.serial[0], self.serial[1], self.serial[2], self.serial[3]]);
        let w2 = u32::from_be_bytes([self.serial[4], self.serial[5], self.serial[6], self.serial[7]]);
        [w0, w1, w2]
    }

    pub const fn decode_words(words: [u32; 3]) -> Self {
        let hi = words[1].to_be_bytes();
        let lo = words[2].to_be_bytes();
        Self {
            valid: (words[0] & 1) != 0,
            serial: [hi[0], hi[1], hi[2], hi[3], lo[0], lo[1], lo[2], lo[3]],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_and_stride_address_scaling() {
        assert_eq!(byte_addr_to_spi(0x000c_0898), gpon::GURX_UPPPFDT0);
        assert_eq!(byte_addr_to_spi(0x000c_1280), gpon::GDTX_DPLM_CTL);
        assert_eq!(byte_addr_to_spi(0x0010_4014), IndirBase::PubUrsm.cmd_reg(0));
        assert_eq!(pon_reg(gpon::GDTX_TX_CFG, 1), 0x031400);
        assert_eq!(ursm_reg(pub_fabric::URSM_RSMCON_0, 1), 0x041809);
    }

    #[test]
    fn indir_cmd_encoding_read_bits_28_vs_29() {
        assert_eq!(IndirBase::GponTdba.encode_cmd(false, 0, 0x123), 0x0000_0123);
        assert_eq!(IndirBase::GponTdba.encode_cmd(true, 3, 0x005), 0x1030_0005);
        // PUB URSM uses bit 29 for read and 9-bit mem_id[28:20]
        assert_eq!(IndirBase::PubUrsm.encode_cmd(false, 0x01, 256), 0x0010_0100);
        assert_eq!(IndirBase::PubUrsm.encode_cmd(true, 0x01, 256), 0x2010_0100);
        assert_eq!(IndirBase::PubUrsm.encode_cmd(false, 0x11, 5), 0x0110_0005);
        assert_eq!(IndirBase::PubUrsm.encode_cmd(true, 0x11, 5), 0x2110_0005);
    }

    #[test]
    fn gpon_bwmap_entry_roundtrip() {
        let entry = GponBwmapEntry {
            first_of_burst: true,
            last_of_burst: true,
            empty_access: false,
            sn_access: true,
            rang_access: false,
            rang_win: true,
            end_of_map: false,
            end_of_frm: true,
            alloc_id: 254,
            pls: false,
            ploam_en: true,
            fec: true,
            dbr: 1,
            fwi: false,
            sym_mode: true,
            pon_mode: false,
            rate_mode: false,
            burst_profile: 2,
            start_time: 100,
            stop_time: 612,
        };
        let words = entry.encode_words();
        assert_eq!(GponBwmapEntry::decode_words(words), entry);
        // Check critical bits from ZX279201_RE_SPEC.md §4.3
        let raw = entry.encode_u64();
        assert_eq!((raw >> 63) & 1, 1);
        assert_eq!((raw >> 60) & 1, 1);
        assert_eq!((raw >> 44) & 0xfff, 254);
        assert_eq!((raw >> 42) & 1, 1);
        assert_eq!((raw >> 36) & 1, 1);
        assert_eq!((raw >> 16) & 0xffff, 100);
        assert_eq!(raw & 0xffff, 612);
    }

    #[test]
    fn xgpon_bwmap_entry_roundtrip() {
        let entry = XgponBwmapEntry {
            first_of_burst: true,
            last_of_burst: true,
            empty_access: false,
            sn_access: false,
            rang_access: true,
            rang_win: true,
            end_of_map: true,
            end_of_frm: true,
            alloc_id: 1024,
            dbr_en: true,
            ploam_en: true,
            start_time: 512,
            grant_size: 256,
            fwi: true,
            burst_profile: 3,
            rate_mode: true,
        };
        let words = entry.encode_words();
        assert_eq!(XgponBwmapEntry::decode_words(words), entry);
    }

    #[test]
    fn tcont_gem_and_ursm_codecs() {
        let t = GponTcontEntry { enable: true, onu_id: 42 };
        assert_eq!(t.encode(), 0x12a);
        assert_eq!(GponTcontEntry::decode(0x12a), t);

        let xt = XgponTcontEntry { enable: true, onu_id: 300 };
        assert_eq!(XgponTcontEntry::decode(xt.encode()), xt);

        assert_eq!(RsmDesEntry::target_for_gem(0), Some((0x01, 0)));
        assert_eq!(RsmDesEntry::target_for_gem(2047), Some((0x01, 2047)));
        assert_eq!(RsmDesEntry::target_for_gem(2048), Some((0x11, 0)));
        assert_eq!(RsmDesEntry::target_for_gem(4095), Some((0x11, 2047)));
        assert_eq!(RsmDesEntry::target_for_gem(4096), None);

        let dg = GponDgemAesEntry { aes_frm_flag: false, onu_id: 7, aes_en: true };
        assert_eq!(dg.encode(), (7 << 1) | 1);
        assert_eq!(GponDgemAesEntry::decode(dg.encode()), dg);

        let xdg = XgponDgemAesEntry { onu_id: 255, aes_en: false };
        assert_eq!(XgponDgemAesEntry::decode(xdg.encode()), xdg);
    }

    #[test]
    fn epon_indirect_codecs_roundtrip() {
        let llid_cfg = EponLlidCfgEntry {
            dn_rate_10g: true,
            onu_mac: [0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e],
        };
        assert_eq!(EponLlidCfgEntry::decode_words(llid_cfg.encode_words()), llid_cfg);

        let ssa = EponSsaGrantEntry {
            end_of_cycle: true,
            laser_on: 32,
            laser_off: 32,
            force_report: true,
            rate_mode_10g: false,
            grant_length_tq: 4096,
            llid: 0x002a,
        };
        assert_eq!(EponSsaGrantEntry::decode_words(ssa.encode_words()), ssa);

        let dyn_cfg = EponDynamicCfgEntry {
            rate_mode_10g: true,
            laser_on: 16,
            laser_off: 16,
            fec_en_1g: false,
            alloc_en: true,
        };
        assert_eq!(EponDynamicCfgEntry::decode(dyn_cfg.encode()), dyn_cfg);

        let tlv = EponLocalTlvEntry {
            flags: 0x0050,
            state: 0x04,
            oam_config: 0x05ee,
            oam_en: true,
        };
        assert_eq!(EponLocalTlvEntry::decode_words(tlv.encode_words()), tlv);
    }
}
