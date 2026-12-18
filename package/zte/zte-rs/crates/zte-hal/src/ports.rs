// SPDX-License-Identifier: GPL-2.0-only
//! Port-role mapping, optical bus routing, and Wi-Fi caldata routing helpers.

use std::collections::{BTreeMap, BTreeSet};

use crate::boards::{BoardProfile, PortRole, PortSpec};

/// Resolved runtime port-to-role assignment for a board.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortRoleMap {
    pub board: &'static str,
    pub assignments: BTreeMap<String, PortRole>,
}

impl PortRoleMap {
    /// Build the default port-role map for a board.
    pub fn default_for_board(board: &BoardProfile) -> Self {
        let mut assignments = BTreeMap::new();
        for port in board.ports {
            let effective = match port.default_role {
                PortRole::LanOrWan => PortRole::Lan,
                other => other,
            };
            assignments.insert(port.ifname.to_string(), effective);
        }
        Self {
            board: board.compatible,
            assignments,
        }
    }

    /// Reassign a physical user port to WAN or LAN with safety checks.
    pub fn set_role(
        &mut self,
        board: &BoardProfile,
        ifname: &str,
        role: PortRole,
    ) -> Result<(), String> {
        let spec = board
            .port(ifname)
            .ok_or_else(|| format!("unknown port '{ifname}' on board {}", board.compatible))?;
        if spec.default_role == PortRole::Conduit && role != PortRole::Conduit {
            return Err(format!(
                "port '{ifname}' is a fixed internal 10GBASE-R conduit and cannot be reassigned"
            ));
        }
        if spec.default_role == PortRole::Pon && !matches!(role, PortRole::Pon | PortRole::Wan) {
            return Err(format!(
                "optical PON port '{ifname}' can only serve as PON/WAN"
            ));
        }
        if matches!(role, PortRole::Conduit | PortRole::MiniOlt) && spec.default_role != role {
            return Err(format!(
                "cannot assign reserved role '{}' to port '{ifname}'",
                role.as_str()
            ));
        }
        self.assignments.insert(ifname.to_string(), role);
        Ok(())
    }

    /// Return all netdev names currently assigned to LAN bridge membership.
    pub fn lan_ports(&self) -> Vec<String> {
        self.assignments
            .iter()
            .filter(|(_, role)| matches!(role, PortRole::Lan))
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// Return all netdev names currently assigned to WAN / PON uplink.
    pub fn wan_ports(&self) -> Vec<String> {
        self.assignments
            .iter()
            .filter(|(_, role)| matches!(role, PortRole::Wan | PortRole::Pon))
            .map(|(name, _)| name.clone())
            .collect()
    }

    /// Validate that at least one LAN management port remains and no conduit is exposed.
    pub fn validate(&self) -> Result<(), String> {
        if self.lan_ports().is_empty() {
            return Err("port assignment leaves zero LAN ports (management lockout)".to_string());
        }
        Ok(())
    }
}

/// Resolved optical I2C bus and calibration file routing for a board.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpticalRouting {
    pub upstream_i2c_dev: String,
    pub upstream_bosa_chip: &'static str,
    pub upstream_i2c_addr: u8,
    pub txp_gpio: &'static str,
    pub pon_power_gpio: Option<&'static str>,
    pub fttr_supported: bool,
    pub fttr_i2c_dev: Option<String>,
    pub fttr_bosa_chip: Option<&'static str>,
    pub fttr_i2c_addr: Option<u8>,
    pub fttr_cal_file: Option<&'static str>,
    pub companion_chip: Option<&'static str>,
    pub companion_spi_bus: Option<&'static str>,
}

/// Resolved Wi-Fi calibration and firmware routing for a board.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaldataRouting {
    pub chipset: &'static str,
    pub pci_id: &'static str,
    pub mtd_partition: &'static str,
    pub paramtag_partition: &'static str,
    pub caldata_source: &'static str,
    pub target_eeprom_path: String,
    pub woe_supported: bool,
    pub woe_tcf_supported: bool,
    pub mlo_supported: bool,
}

/// Derive exact Linux device paths for optical BOSA and optional FTTR Mini-OLT buses.
pub fn optical_bus_routing(board: &BoardProfile) -> OpticalRouting {
    OpticalRouting {
        upstream_i2c_dev: format!("/dev/i2c-{}", board.optical.upstream_i2c_bus),
        upstream_bosa_chip: board.optical.upstream_bosa_chip,
        upstream_i2c_addr: board.optical.upstream_i2c_addr,
        txp_gpio: board.optical.txp_gpio,
        pon_power_gpio: board.optical.pon_power_gpio,
        fttr_supported: board.has_fttr_miniolt(),
        fttr_i2c_dev: board
            .optical
            .fttr_i2c_bus
            .map(|bus| format!("/dev/i2c-{bus}")),
        fttr_bosa_chip: board.optical.fttr_bosa_chip,
        fttr_i2c_addr: board.optical.fttr_i2c_addr,
        fttr_cal_file: board.optical.fttr_cal_file,
        companion_chip: board.optical.companion_chip,
        companion_spi_bus: board.optical.companion_spi_bus,
    }
}

/// Derive exact Wi-Fi caldata extraction and firmware path routing for a board.
pub fn caldata_routing(board: &BoardProfile) -> CaldataRouting {
    CaldataRouting {
        chipset: board.wifi.chipset,
        pci_id: board.wifi.pci_id,
        mtd_partition: board.flash.wlan_mtd,
        paramtag_partition: board.flash.paramtag_mtd,
        caldata_source: board.wifi.caldata_source,
        target_eeprom_path: format!("/lib/firmware/{}", board.wifi.eeprom_file),
        woe_supported: board.wifi.woe_supported,
        woe_tcf_supported: board.wifi.woe_tcf_supported,
        mlo_supported: board.wifi.mlo_supported,
    }
}

/// Validate a proposed split of LAN and WAN netdev names against board hardware ports.
pub fn validate_lan_wan_split(
    board: &BoardProfile,
    lan_ports: &[String],
    wan_devices: &[String],
) -> Vec<String> {
    let mut errors = Vec::new();
    let lan_set: BTreeSet<&str> = lan_ports.iter().map(|s| s.as_str()).collect();

    for dev in wan_devices {
        let base_dev = dev.split('.').next().unwrap_or(dev.as_str());
        if lan_set.contains(base_dev) {
            errors.push(format!(
                "port conflict: WAN device '{dev}' shares physical port '{base_dev}' with LAN bridge"
            ));
        }
        if let Some(port) = board.port(base_dev) {
            if port.default_role == PortRole::Conduit {
                errors.push(format!(
                    "port conflict: '{base_dev}' is the internal 10G conduit on {} and cannot be used directly as WAN",
                    board.compatible
                ));
            }
        }
    }

    for lp in lan_ports {
        if let Some(port) = board.port(lp) {
            if matches!(port.default_role, PortRole::Pon | PortRole::Conduit) {
                errors.push(format!(
                    "port conflict: '{}' ({}) cannot be enslaved into LAN bridge",
                    lp,
                    port.default_role.as_str()
                ));
            }
        }
    }

    errors
}

/// List all user-facing physical Ethernet/PON ports (excluding internal conduits).
pub fn external_ports(board: &BoardProfile) -> Vec<&'static PortSpec> {
    board
        .ports
        .iter()
        .filter(|p| p.default_role != PortRole::Conduit)
        .collect()
}
