// SPDX-License-Identifier: GPL-2.0-only
//! Declarative board profile registry for ZTE ZX279133 / ZX279132 hardware.

/// SoC family supported by ZWRT-OS 2.0 HAL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SocFamily {
    Zx279133,
    Zx279132,
}

impl SocFamily {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Zx279133 => "zx279133",
            Self::Zx279132 => "zx279132",
        }
    }

    pub const fn cpu_cores(self) -> u8 {
        match self {
            Self::Zx279133 => 2,
            Self::Zx279132 => 4,
        }
    }
}

/// Logical default role of a physical network port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortRole {
    Wan,
    Lan,
    LanOrWan,
    Pon,
    MiniOlt,
    Conduit,
}

impl PortRole {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Wan => "wan",
            Self::Lan => "lan",
            Self::LanOrWan => "lan_or_wan",
            Self::Pon => "pon",
            Self::MiniOlt => "mini_olt",
            Self::Conduit => "conduit",
        }
    }
}

/// Maximum negotiated link speed of a port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortSpeed {
    Mbps1000,
    Mbps2500,
    Mbps10000,
}

impl PortSpeed {
    pub const fn mbps(self) -> u32 {
        match self {
            Self::Mbps1000 => 1000,
            Self::Mbps2500 => 2500,
            Self::Mbps10000 => 10000,
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::Mbps1000 => "1G",
            Self::Mbps2500 => "2.5G",
            Self::Mbps10000 => "10G",
        }
    }
}

/// Hardware specification of one network interface/port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortSpec {
    pub ifname: &'static str,
    pub panel_label: &'static str,
    pub default_role: PortRole,
    pub max_speed: PortSpeed,
    pub phy_name: &'static str,
    pub hw_port_id: u8,
    pub companion_tagged: bool,
}

/// SPI-NAND flash and UBI partition layout metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlashLayout {
    pub flash_mb: u32,
    pub ubi_mb: u32,
    pub kernel_mb: u32,
    pub kernel_offset: u32,
    pub ubi_offset: u32,
    pub peb_kib: u32,
    pub compat_version: &'static str,
    pub paramtag_mtd: &'static str,
    pub wlan_mtd: &'static str,
}

/// Upstream PON BOSA and optional downstream FTTR Mini-OLT optical bus routing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpticalBusSpec {
    pub upstream_i2c_bus: u8,
    pub upstream_bosa_chip: &'static str,
    pub upstream_i2c_addr: u8,
    pub txp_gpio: &'static str,
    pub pon_power_gpio: Option<&'static str>,
    pub fttr_i2c_bus: Option<u8>,
    pub fttr_bosa_chip: Option<&'static str>,
    pub fttr_i2c_addr: Option<u8>,
    pub fttr_cal_file: Option<&'static str>,
    pub companion_chip: Option<&'static str>,
    pub companion_spi_bus: Option<&'static str>,
}

/// Wi-Fi radio chipset, caldata routing, and WOE/MLO offload capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WifiSpec {
    pub chipset: &'static str,
    pub standard: &'static str,
    pub pci_id: &'static str,
    pub caldata_source: &'static str,
    pub eeprom_file: &'static str,
    pub woe_supported: bool,
    pub woe_tcf_supported: bool,
    pub woe_ext_desc_32b: bool,
    pub mlo_supported: bool,
    pub max_24g_bw_mhz: u16,
    pub max_5g_bw_mhz: u16,
}

/// CPU OPP safety and thermal envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThermalCpuSpec {
    pub hwmon_name: &'static str,
    pub fixed_vcore_rail: bool,
    pub min_cpu_mhz: u32,
    pub max_cpu_mhz: u32,
    pub blocked_mhz: &'static [u32],
    pub throttle_temp_c: u32,
    pub critical_temp_c: u32,
}

/// Complete declarative hardware abstraction profile for one board.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoardProfile {
    pub compatible: &'static str,
    pub aliases: &'static [&'static str],
    pub model: &'static str,
    pub board_vid: u16,
    pub soc: SocFamily,
    pub ram_mb: u32,
    pub flash: FlashLayout,
    pub optical: OpticalBusSpec,
    pub wifi: WifiSpec,
    pub thermal_cpu: ThermalCpuSpec,
    pub ports: &'static [PortSpec],
    pub has_usb2: bool,
    pub has_usb3: bool,
}

static BLOCKED_1300_1400: &[u32] = &[1300, 1400];
static BLOCKED_ZX279132: &[u32] = &[1200, 1300, 1400];

static G100_PORTS: &[PortSpec] = &[
    PortSpec {
        ifname: "pon",
        panel_label: "PON",
        default_role: PortRole::Pon,
        max_speed: PortSpeed::Mbps10000,
        phy_name: "GN28L95-XGPON",
        hw_port_id: 0,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan1",
        panel_label: "LAN1-2.5G",
        default_role: PortRole::LanOrWan,
        max_speed: PortSpeed::Mbps2500,
        phy_name: "RTL8221B@MDIO0:1/ZX279201:XMAC3",
        hw_port_id: 57,
        companion_tagged: true,
    },
    PortSpec {
        ifname: "lan2",
        panel_label: "LAN2",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "ZX279133-GE@MDIO0:0xb",
        hw_port_id: 1,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan3",
        panel_label: "LAN3",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "ZX279133-GE@MDIO0:0xc",
        hw_port_id: 2,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan4",
        panel_label: "LAN4",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "ZX279133-GE@MDIO0:0xd",
        hw_port_id: 3,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan5",
        panel_label: "LAN5",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "ZX279133-GE@MDIO0:0xa",
        hw_port_id: 0,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "eth0",
        panel_label: "CONDUIT-10G",
        default_role: PortRole::Conduit,
        max_speed: PortSpeed::Mbps10000,
        phy_name: "ZX279133-XMAC0/ZX279201-XMAC0",
        hw_port_id: 5,
        companion_tagged: true,
    },
];

static QUAD_PORT_2P5G_PORTS: &[PortSpec] = &[
    PortSpec {
        ifname: "pon",
        panel_label: "PON",
        default_role: PortRole::Pon,
        max_speed: PortSpeed::Mbps10000,
        phy_name: "GN28L97-XGPON",
        hw_port_id: 0,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan1",
        panel_label: "LAN1-2.5G",
        default_role: PortRole::LanOrWan,
        max_speed: PortSpeed::Mbps2500,
        phy_name: "RTL8221B@MDIO0:1",
        hw_port_id: 5,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan2",
        panel_label: "LAN2",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "ZX279133-GE@MDIO0:0xb",
        hw_port_id: 1,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan3",
        panel_label: "LAN3",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "ZX279133-GE@MDIO0:0xc",
        hw_port_id: 2,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan4",
        panel_label: "LAN4",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "ZX279133-GE@MDIO0:0xd",
        hw_port_id: 3,
        companion_tagged: false,
    },
];

static G7715V5_PORTS: &[PortSpec] = &[
    PortSpec {
        ifname: "pon",
        panel_label: "PON",
        default_role: PortRole::Pon,
        max_speed: PortSpeed::Mbps10000,
        phy_name: "GN28L97-XGPON",
        hw_port_id: 0,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan1",
        panel_label: "LAN1-2.5G",
        default_role: PortRole::LanOrWan,
        max_speed: PortSpeed::Mbps2500,
        phy_name: "RTL8221B@MDIO0:1/ZX279201",
        hw_port_id: 5,
        companion_tagged: true,
    },
    PortSpec {
        ifname: "lan4",
        panel_label: "LAN4",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "ZX279133-GE@MDIO0:0xb",
        hw_port_id: 1,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan3",
        panel_label: "LAN3",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "ZX279133-GE@MDIO0:0xc",
        hw_port_id: 2,
        companion_tagged: false,
    },
    PortSpec {
        ifname: "lan2",
        panel_label: "LAN2",
        default_role: PortRole::Lan,
        max_speed: PortSpeed::Mbps1000,
        phy_name: "ZX279133-GE@MDIO0:0xd",
        hw_port_id: 3,
        companion_tagged: false,
    },
];

pub const BOARD_G100S_17N3: BoardProfile = BoardProfile {
    compatible: "zte,g100s-17n3",
    aliases: &["zte,zxen-g100s-17n3", "g100s-17n3"],
    model: "ZTE ZXEN G100S-17N3",
    board_vid: 14,
    soc: SocFamily::Zx279133,
    ram_mb: 512,
    flash: FlashLayout {
        flash_mb: 512,
        ubi_mb: 464,
        kernel_mb: 16,
        kernel_offset: 0x01c0_0000,
        ubi_offset: 0x02c0_0000,
        peb_kib: 256,
        compat_version: "2.0",
        paramtag_mtd: "parameter tags",
        wlan_mtd: "wlan",
    },
    optical: OpticalBusSpec {
        upstream_i2c_bus: 0,
        upstream_bosa_chip: "GN28L95",
        upstream_i2c_addr: 0x50,
        txp_gpio: "gpio2.2",
        pon_power_gpio: Some("gpio2.4"),
        fttr_i2c_bus: Some(1),
        fttr_bosa_chip: Some("UX3326S"),
        fttr_i2c_addr: Some(0x60),
        fttr_cal_file: Some("/bob_ux3326s.bin"),
        companion_chip: Some("ZX279201"),
        companion_spi_bus: Some("ssp0.0"),
    },
    wifi: WifiSpec {
        chipset: "MT7993",
        standard: "Wi-Fi 7 BE3600",
        pci_id: "14c3:7993",
        caldata_source: "jffs2:mtd:wlan:/caldata",
        eeprom_file: "mediatek/mt7996/g100s-17n3-eeprom.bin",
        woe_supported: true,
        woe_tcf_supported: true,
        woe_ext_desc_32b: false,
        mlo_supported: true,
        max_24g_bw_mhz: 40,
        max_5g_bw_mhz: 160,
    },
    thermal_cpu: ThermalCpuSpec {
        hwmon_name: "zx279133_pvt",
        fixed_vcore_rail: true,
        min_cpu_mhz: 500,
        max_cpu_mhz: 1200,
        blocked_mhz: BLOCKED_1300_1400,
        throttle_temp_c: 85,
        critical_temp_c: 100,
    },
    ports: G100_PORTS,
    has_usb2: true,
    has_usb3: true,
};

pub const BOARD_G100P_17N3_256M: BoardProfile = BoardProfile {
    compatible: "zte,g100p-17n3-256m",
    aliases: &["zte,zxen-g100p-17n3-256m", "g100p-17n3-256m", "g100p-17n3"],
    model: "ZTE ZXEN G100P-17N3 (256 MiB NAND)",
    board_vid: 10,
    soc: SocFamily::Zx279133,
    ram_mb: 512,
    flash: FlashLayout {
        flash_mb: 256,
        ubi_mb: 213,
        kernel_mb: 16,
        kernel_offset: 0x0170_0000,
        ubi_offset: 0x0270_0000,
        peb_kib: 128,
        compat_version: "1.0",
        paramtag_mtd: "parameter tags",
        wlan_mtd: "wlan",
    },
    optical: OpticalBusSpec {
        upstream_i2c_bus: 0,
        upstream_bosa_chip: "GN28L95",
        upstream_i2c_addr: 0x50,
        txp_gpio: "gpio2.2",
        pon_power_gpio: Some("gpio2.4"),
        fttr_i2c_bus: Some(1),
        fttr_bosa_chip: Some("UX3326S"),
        fttr_i2c_addr: Some(0x60),
        fttr_cal_file: Some("/bob_ux3326s.bin"),
        companion_chip: Some("ZX279201"),
        companion_spi_bus: Some("ssp0.0"),
    },
    wifi: WifiSpec {
        chipset: "MT7993",
        standard: "Wi-Fi 7 BE3600",
        pci_id: "14c3:7993",
        caldata_source: "jffs2:mtd:wlan:/caldata",
        eeprom_file: "mediatek/mt7996/g100s-17n3-eeprom.bin",
        woe_supported: true,
        woe_tcf_supported: false,
        woe_ext_desc_32b: false,
        mlo_supported: true,
        max_24g_bw_mhz: 40,
        max_5g_bw_mhz: 160,
    },
    thermal_cpu: ThermalCpuSpec {
        hwmon_name: "zx279133_pvt",
        fixed_vcore_rail: true,
        min_cpu_mhz: 500,
        max_cpu_mhz: 1200,
        blocked_mhz: BLOCKED_1300_1400,
        throttle_temp_c: 85,
        critical_temp_c: 100,
    },
    ports: G100_PORTS,
    has_usb2: true,
    has_usb3: true,
};

pub const BOARD_F7715TV3: BoardProfile = BoardProfile {
    compatible: "zte,f7715tv3",
    aliases: &["zte,zxhn-f7715tv3", "f7715tv3"],
    model: "ZTE ZXHN F7715TV3",
    board_vid: 6,
    soc: SocFamily::Zx279133,
    ram_mb: 512,
    flash: FlashLayout {
        flash_mb: 256,
        ubi_mb: 213,
        kernel_mb: 16,
        kernel_offset: 0x0170_0000,
        ubi_offset: 0x0270_0000,
        peb_kib: 128,
        compat_version: "1.0",
        paramtag_mtd: "parameter tags",
        wlan_mtd: "wlan",
    },
    optical: OpticalBusSpec {
        upstream_i2c_bus: 0,
        upstream_bosa_chip: "GN28L95",
        upstream_i2c_addr: 0x50,
        txp_gpio: "gpio2.2",
        pon_power_gpio: Some("gpio2.4"),
        fttr_i2c_bus: None,
        fttr_bosa_chip: None,
        fttr_i2c_addr: None,
        fttr_cal_file: None,
        companion_chip: None,
        companion_spi_bus: None,
    },
    wifi: WifiSpec {
        chipset: "MT7993",
        standard: "Wi-Fi 7 BE3600",
        pci_id: "14c3:7993",
        caldata_source: "jffs2:mtd:wlan:/caldata",
        eeprom_file: "mediatek/mt7996/f7715tv3-eeprom.bin",
        woe_supported: true,
        woe_tcf_supported: false,
        woe_ext_desc_32b: false,
        mlo_supported: true,
        max_24g_bw_mhz: 40,
        max_5g_bw_mhz: 160,
    },
    thermal_cpu: ThermalCpuSpec {
        hwmon_name: "zx279133_pvt",
        fixed_vcore_rail: true,
        min_cpu_mhz: 500,
        max_cpu_mhz: 1200,
        blocked_mhz: BLOCKED_1300_1400,
        throttle_temp_c: 85,
        critical_temp_c: 100,
    },
    ports: QUAD_PORT_2P5G_PORTS,
    has_usb2: true,
    has_usb3: true,
};

pub const BOARD_G100P_17N6: BoardProfile = BoardProfile {
    compatible: "zte,g100p-17n6",
    aliases: &["zte,zxen-g100p-17n6", "g100p-17n6"],
    model: "ZTE ZXEN G100P-17N6",
    board_vid: 11,
    soc: SocFamily::Zx279133,
    ram_mb: 512,
    flash: BOARD_G100S_17N3.flash,
    // GPIO and port assignments are candidates pending RAM-only board validation.
    optical: OpticalBusSpec {
        upstream_i2c_bus: 0,
        upstream_bosa_chip: "GN28L96",
        upstream_i2c_addr: 0x50,
        txp_gpio: "gpio2.2",
        pon_power_gpio: Some("gpio2.4"),
        fttr_i2c_bus: Some(1),
        fttr_bosa_chip: Some("UX3326S"),
        fttr_i2c_addr: Some(0x60),
        fttr_cal_file: Some("/bob_ux3326s.bin"),
        companion_chip: Some("ZX279201"),
        companion_spi_bus: Some("ssp0.0"),
    },
    wifi: WifiSpec {
        chipset: "MT7993",
        standard: "Wi-Fi 7 BE3600",
        pci_id: "14c3:7993",
        caldata_source: "jffs2:mtd:wlan:/caldata",
        eeprom_file: BOARD_G100S_17N3.wifi.eeprom_file,
        woe_supported: true,
        woe_tcf_supported: false,
        woe_ext_desc_32b: false,
        mlo_supported: true,
        max_24g_bw_mhz: 40,
        max_5g_bw_mhz: 160,
    },
    thermal_cpu: ThermalCpuSpec {
        hwmon_name: "zx279133_pvt",
        fixed_vcore_rail: true,
        min_cpu_mhz: 500,
        max_cpu_mhz: 1200,
        blocked_mhz: BLOCKED_1300_1400,
        throttle_temp_c: 85,
        critical_temp_c: 100,
    },
    ports: G100_PORTS,
    has_usb2: true,
    has_usb3: true,
};

pub const BOARD_G7615V2: BoardProfile = BoardProfile {
    compatible: "zte,g7615v2",
    aliases: &["zte,zxhn-g7615v2", "g7615v2"],
    model: "ZTE ZXHN G7615V2",
    board_vid: 77,
    soc: SocFamily::Zx279133,
    ram_mb: 512,
    flash: FlashLayout {
        flash_mb: 256,
        ubi_mb: 216,
        kernel_mb: 16,
        kernel_offset: 0x0170_0000,
        ubi_offset: 0x0270_0000,
        peb_kib: 128,
        compat_version: "1.0",
        paramtag_mtd: "parameter tags",
        wlan_mtd: "wlan",
    },
    optical: OpticalBusSpec {
        upstream_i2c_bus: 0,
        upstream_bosa_chip: "GN28L97",
        upstream_i2c_addr: 0x50,
        txp_gpio: "gpio2.2",
        pon_power_gpio: None,
        fttr_i2c_bus: Some(1),
        fttr_bosa_chip: Some("UX3326"),
        fttr_i2c_addr: Some(0x60),
        fttr_cal_file: None,
        companion_chip: None,
        companion_spi_bus: None,
    },
    wifi: WifiSpec {
        chipset: "MT7916",
        standard: "Wi-Fi 6 AX3000 DBDC",
        pci_id: "14c3:7906",
        caldata_source: "jffs2:mtd:wlan:/MT7916_EEPROM.bin",
        eeprom_file: "mediatek/mt7916_eeprom.bin",
        woe_supported: true,
        woe_tcf_supported: false,
        woe_ext_desc_32b: false,
        mlo_supported: false,
        max_24g_bw_mhz: 40,
        max_5g_bw_mhz: 160,
    },
    thermal_cpu: ThermalCpuSpec {
        hwmon_name: "zx279133_pvt",
        fixed_vcore_rail: true,
        min_cpu_mhz: 500,
        max_cpu_mhz: 1200,
        blocked_mhz: BLOCKED_1300_1400,
        throttle_temp_c: 85,
        critical_temp_c: 100,
    },
    ports: QUAD_PORT_2P5G_PORTS,
    has_usb2: true,
    has_usb3: true,
};

pub const BOARD_G7715V5: BoardProfile = BoardProfile {
    compatible: "zte,g7715v5",
    aliases: &["zte,zxhn-g7715v5", "zte,zx279133-g7715v5", "g7715v5"],
    model: "ZTE ZXHN G7715V5",
    board_vid: 85,
    soc: SocFamily::Zx279133,
    ram_mb: 512,
    flash: FlashLayout {
        flash_mb: 256,
        ubi_mb: 213,
        kernel_mb: 16,
        kernel_offset: 0x0170_0000,
        ubi_offset: 0x0270_0000,
        peb_kib: 128,
        compat_version: "1.0",
        paramtag_mtd: "parameter tags",
        wlan_mtd: "wlan",
    },
    optical: OpticalBusSpec {
        upstream_i2c_bus: 0,
        upstream_bosa_chip: "GN28L97",
        upstream_i2c_addr: 0x50,
        txp_gpio: "gpio2.2",
        pon_power_gpio: None,
        fttr_i2c_bus: Some(1),
        fttr_bosa_chip: Some("UX3326S"),
        fttr_i2c_addr: Some(0x60),
        fttr_cal_file: None,
        companion_chip: Some("ZX279201"),
        companion_spi_bus: Some("ssp0.0"),
    },
    wifi: WifiSpec {
        chipset: "QCN9224",
        standard: "Wi-Fi 7 BE5000",
        pci_id: "17cb:1109",
        caldata_source: "jffs2:mtd:wlan:/caldata",
        eeprom_file: "ath12k/QCN9274/hw2.0/board-2.bin",
        woe_supported: true,
        woe_tcf_supported: false,
        woe_ext_desc_32b: true,
        mlo_supported: true,
        max_24g_bw_mhz: 40,
        max_5g_bw_mhz: 160,
    },
    thermal_cpu: ThermalCpuSpec {
        hwmon_name: "zx279133_pvt",
        fixed_vcore_rail: true,
        min_cpu_mhz: 500,
        max_cpu_mhz: 1200,
        blocked_mhz: BLOCKED_1300_1400,
        throttle_temp_c: 85,
        critical_temp_c: 100,
    },
    ports: G7715V5_PORTS,
    has_usb2: true,
    has_usb3: true,
};

pub const BOARD_G7615_132: BoardProfile = BoardProfile {
    compatible: "zte,g7615",
    aliases: &["zte,g7615-cu", "zte,g7615-ct", "g7615"],
    model: "ZTE ZXHN G7615 (ZX279132)",
    board_vid: 57,
    soc: SocFamily::Zx279132,
    ram_mb: 512,
    flash: FlashLayout {
        flash_mb: 256,
        ubi_mb: 128,
        kernel_mb: 8,
        kernel_offset: 0x0770_0000,
        ubi_offset: 0x07f0_0000,
        peb_kib: 128,
        compat_version: "1.0",
        paramtag_mtd: "parameter tags",
        wlan_mtd: "wlan",
    },
    optical: OpticalBusSpec {
        upstream_i2c_bus: 0,
        upstream_bosa_chip: "GN28L96",
        upstream_i2c_addr: 0x50,
        txp_gpio: "gpio2.2",
        pon_power_gpio: None,
        fttr_i2c_bus: None,
        fttr_bosa_chip: None,
        fttr_i2c_addr: None,
        fttr_cal_file: None,
        companion_chip: None,
        companion_spi_bus: None,
    },
    wifi: WifiSpec {
        chipset: "MT7916",
        standard: "Wi-Fi 6 AX3000 DBDC",
        pci_id: "14c3:7906",
        caldata_source: "jffs2:mtd:wlan:/MT7916_EEPROM.bin",
        eeprom_file: "mediatek/mt7916_eeprom.bin",
        woe_supported: true,
        woe_tcf_supported: false,
        woe_ext_desc_32b: false,
        mlo_supported: false,
        max_24g_bw_mhz: 40,
        max_5g_bw_mhz: 160,
    },
    thermal_cpu: ThermalCpuSpec {
        hwmon_name: "zx279132_pvt",
        fixed_vcore_rail: true,
        min_cpu_mhz: 500,
        max_cpu_mhz: 1100,
        blocked_mhz: BLOCKED_ZX279132,
        throttle_temp_c: 85,
        critical_temp_c: 100,
    },
    ports: QUAD_PORT_2P5G_PORTS,
    has_usb2: true,
    has_usb3: true,
};

/// Canonical registry of all supported ZTE ZX279133 / ZX279132 boards.
pub static ALL_BOARDS: &[BoardProfile] = &[
    BOARD_G100S_17N3,
    BOARD_G100P_17N3_256M,
    BOARD_F7715TV3,
    BOARD_G100P_17N6,
    BOARD_G7615V2,
    BOARD_G7715V5,
    BOARD_G7615_132,
];

impl BoardProfile {
    /// Returns true if this board carries a downstream FTTR Mini-OLT optical bus.
    pub const fn has_fttr_miniolt(&self) -> bool {
        self.optical.fttr_i2c_bus.is_some() && self.optical.companion_chip.is_some()
    }

    /// Returns true if `compat` matches the board's canonical compatible string or any alias.
    pub fn matches_id(&self, compat: &str) -> bool {
        let needle = compat.trim();
        if self.compatible.eq_ignore_ascii_case(needle) {
            return true;
        }
        self.aliases
            .iter()
            .any(|alias| alias.eq_ignore_ascii_case(needle))
    }

    /// Returns the default user LAN ports (excluding PON and internal conduit).
    pub fn default_lan_ports(&self) -> Vec<&'static PortSpec> {
        self.ports
            .iter()
            .filter(|p| matches!(p.default_role, PortRole::Lan | PortRole::LanOrWan))
            .collect()
    }

    /// Returns ports eligible for WAN assignment (PON + 2.5G/GbE user ports).
    pub fn wan_capable_ports(&self) -> Vec<&'static PortSpec> {
        self.ports
            .iter()
            .filter(|p| !matches!(p.default_role, PortRole::Conduit | PortRole::MiniOlt))
            .collect()
    }

    /// Look up a port specification by Linux netdev name.
    pub fn port(&self, ifname: &str) -> Option<&'static PortSpec> {
        self.ports.iter().find(|p| p.ifname == ifname)
    }
}
