// SPDX-License-Identifier: GPL-2.0-only
//! Declarative single-file ZWRT-OS 2.0 configuration schema (`/etc/zwrt/config.toml`).

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::Path;

use zte_hal::{BoardProfile, BOARD_G100S_17N3};
use zte_sys::json::JsonWriter;

use crate::toml::{parse_toml, serialize_toml, TomlError, TomlTable, TomlValue};

pub const DEFAULT_CONFIG_PATH: &str = "/etc/zwrt/config.toml";
pub const DEFAULT_STATE_DIR: &str = "/run/zwrt/tx";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SystemConfig {
    pub hostname: String,
    pub timezone: String,
    pub board: String,
    pub cpu_governor: String,
    pub cpu_min_mhz: u32,
    pub cpu_max_mhz: u32,
    pub tcp_cc: String,
    pub ssh_enabled: bool,
    pub ssh_port: u16,
    pub http_port: u16,
    pub https_enabled: bool,
    pub admin_allow_lan: bool,
    pub watchdog_sec: u32,
    pub zram_enabled: bool,
}

impl Default for SystemConfig {
    fn default() -> Self {
        Self {
            hostname: "ZWRT-G100S".to_string(),
            timezone: "CST-8".to_string(),
            board: BOARD_G100S_17N3.compatible.to_string(),
            cpu_governor: "schedutil".to_string(),
            cpu_min_mhz: 500,
            cpu_max_mhz: 1200,
            tcp_cc: "bbr".to_string(),
            ssh_enabled: true,
            ssh_port: 22,
            http_port: 80,
            https_enabled: false,
            admin_allow_lan: true,
            watchdog_sec: 60,
            zram_enabled: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaticLease {
    pub name: String,
    pub mac: String,
    pub ip: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LanConfig {
    pub bridge: String,
    pub ipaddr: String,
    pub netmask: String,
    pub cidr: String,
    pub ipv6_ula: String,
    pub ports: Vec<String>,
    pub dhcp_enabled: bool,
    pub dhcp_start: u32,
    pub dhcp_limit: u32,
    pub dhcp_leasetime: String,
    pub dns_cache_size: u32,
    pub local_domain: String,
    pub static_leases: Vec<StaticLease>,
}

impl Default for LanConfig {
    fn default() -> Self {
        Self {
            bridge: "br-lan".to_string(),
            ipaddr: "192.168.1.1".to_string(),
            netmask: "255.255.255.0".to_string(),
            cidr: "192.168.1.1/24".to_string(),
            ipv6_ula: "fd00:2791:3300::/48".to_string(),
            ports: vec![
                "lan1".to_string(),
                "lan2".to_string(),
                "lan3".to_string(),
                "lan4".to_string(),
                "lan5".to_string(),
            ],
            dhcp_enabled: true,
            dhcp_start: 100,
            dhcp_limit: 150,
            dhcp_leasetime: "12h".to_string(),
            dns_cache_size: 2048,
            local_domain: "lan".to_string(),
            static_leases: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WanConfig {
    pub enabled: bool,
    pub device: String,
    pub proto: String,
    pub vlan_id: Option<u16>,
    pub vlan_prio: Option<u8>,
    pub username: String,
    pub password: String,
    pub ipaddr: String,
    pub netmask: String,
    pub gateway: String,
    pub dns: Vec<String>,
    pub mtu: u16,
    pub metric: u32,
    pub weight: u16,
    pub hw_offload: bool,
    pub wanid: u8,
    pub failover_mode: String,
    pub probe_targets: Vec<String>,
    pub probe_interval_ms: u32,
    pub failover_threshold: u8,
}

impl Default for WanConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            device: "pon".to_string(),
            proto: "dhcp".to_string(),
            vlan_id: None,
            vlan_prio: None,
            username: String::new(),
            password: String::new(),
            ipaddr: String::new(),
            netmask: String::new(),
            gateway: String::new(),
            dns: vec!["223.5.5.5".to_string(), "119.29.29.29".to_string()],
            mtu: 1500,
            metric: 10,
            weight: 10,
            hw_offload: true,
            wanid: 0,
            failover_mode: "failover".to_string(),
            probe_targets: vec!["223.5.5.5".to_string(), "119.29.29.29".to_string()],
            probe_interval_ms: 250,
            failover_threshold: 2,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WifiRadioConfig {
    pub enabled: bool,
    pub band: String,
    pub channel: String,
    pub width_mhz: u16,
    pub country: String,
    pub txpower_dbm: u8,
    pub ssid: String,
    pub encryption: String,
    pub key: String,
    pub hidden: bool,
    pub mlo_enabled: bool,
    pub mld_group: String,
    pub woe_enabled: bool,
    pub aql_enabled: bool,
    pub aql_threshold: u32,
    pub aql_vo_low: u32,
    pub aql_vo_high: u32,
    pub aql_be_low: u32,
    pub aql_be_high: u32,
    pub ft_enabled: bool,
    pub mobility_domain: String,
}

impl WifiRadioConfig {
    pub fn default_2g() -> Self {
        Self {
            enabled: true,
            band: "2g".to_string(),
            channel: "auto".to_string(),
            width_mhz: 40,
            country: "CN".to_string(),
            txpower_dbm: 20,
            ssid: "ZWRT-WiFi7".to_string(),
            encryption: "sae-mixed".to_string(),
            key: "zwrt2026pass".to_string(),
            hidden: false,
            mlo_enabled: true,
            mld_group: "mld0".to_string(),
            woe_enabled: true,
            aql_enabled: true,
            aql_threshold: 12000,
            aql_vo_low: 2000,
            aql_vo_high: 5000,
            aql_be_low: 2000,
            aql_be_high: 5000,
            ft_enabled: true,
            mobility_domain: "4f57".to_string(),
        }
    }

    pub fn default_5g() -> Self {
        Self {
            enabled: true,
            band: "5g".to_string(),
            channel: "36".to_string(),
            width_mhz: 160,
            country: "CN".to_string(),
            txpower_dbm: 23,
            ssid: "ZWRT-WiFi7".to_string(),
            encryption: "sae-mixed".to_string(),
            key: "zwrt2026pass".to_string(),
            hidden: false,
            mlo_enabled: true,
            mld_group: "mld0".to_string(),
            woe_enabled: true,
            aql_enabled: true,
            aql_threshold: 12000,
            aql_vo_low: 2000,
            aql_vo_high: 5000,
            aql_be_low: 2000,
            aql_be_high: 5000,
            ft_enabled: true,
            mobility_domain: "4f57".to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PonConfig {
    pub enabled: bool,
    pub device: String,
    pub mode: String,
    pub gemport: String,
    pub auto_calibrate: bool,
    pub i2c_bus: String,
    pub serial_number: String,
    pub macaddr: String,
    pub registration_id: String,
    pub loid: String,
    pub loid_password: String,
    pub operator_id: String,
    pub vendor_id: String,
    pub equipment_id: String,
    pub hardware_version: String,
    pub software_version_a: String,
    pub software_version_b: String,
    pub enh_sec_mode: String,
}

impl Default for PonConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            device: "pon".to_string(),
            mode: "xgpon".to_string(),
            gemport: "auto".to_string(),
            auto_calibrate: true,
            i2c_bus: "/dev/i2c-0".to_string(),
            serial_number: String::new(),
            macaddr: String::new(),
            registration_id: String::new(),
            loid: String::new(),
            loid_password: String::new(),
            operator_id: "CTC".to_string(),
            vendor_id: String::new(),
            equipment_id: String::new(),
            hardware_version: String::new(),
            software_version_a: "V6.0.10P1N1".to_string(),
            software_version_b: "V6.0.10P1N1".to_string(),
            enh_sec_mode: "auto".to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FttrConfig {
    pub enabled: bool,
    pub bridge: String,
    pub auto_calibrate: bool,
    pub laser_interlock_required: bool,
    pub max_slaves: u16,
}

impl Default for FttrConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            bridge: "br-lan".to_string(),
            auto_calibrate: true,
            laser_interlock_required: true,
            max_slaves: 16,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SqmConfig {
    pub enabled: bool,
    pub wan_ifname: String,
    pub upload_kbps: u32,
    pub download_kbps: u32,
    pub profile: String,
    pub strict_q0: bool,
    pub sensitivity: String,
    pub trust_dscp: bool,
    pub wash_dscp_up: bool,
    pub wash_dscp_down: bool,
    pub q0_cap_percent: u8,
    pub udp_game_max_pps: u32,
    pub enable_oaf_sigs: bool,
    pub preset_wifi_calling: bool,
    pub preset_cloud_gaming: bool,
    pub autorate: bool,
    pub autorate_reflectors: Vec<String>,
    pub autorate_min_pct: u8,
    pub autorate_max_pct: u8,
    pub iptv_enabled: bool,
    pub iptv_mode: String,
    pub iptv_vlan_id: u16,
    pub iptv_mcast_vlan: String,
}

impl Default for SqmConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            wan_ifname: "pon".to_string(),
            upload_kbps: 0,
            download_kbps: 0,
            profile: "smart".to_string(),
            strict_q0: false,
            sensitivity: "medium".to_string(),
            trust_dscp: true,
            wash_dscp_up: true,
            wash_dscp_down: false,
            q0_cap_percent: 25,
            udp_game_max_pps: 450,
            enable_oaf_sigs: true,
            preset_wifi_calling: true,
            preset_cloud_gaming: true,
            autorate: false,
            autorate_reflectors: vec![
                "223.5.5.5".to_string(),
                "119.29.29.29".to_string(),
                "114.114.114.114".to_string(),
            ],
            autorate_min_pct: 35,
            autorate_max_pct: 105,
            iptv_enabled: false,
            iptv_mode: "ipoe_wan_only".to_string(),
            iptv_vlan_id: 45,
            iptv_mcast_vlan: String::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortForwardRule {
    pub name: String,
    pub proto: String,
    pub src_dport: u16,
    pub dest_ip: String,
    pub dest_port: u16,
    pub enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirewallConfig {
    pub flow_offloading: bool,
    pub flow_offloading_hw: bool,
    pub fullcone: u8,
    pub syn_flood: bool,
    pub drop_invalid: bool,
    pub lan_input: String,
    pub wan_input: String,
    pub wan_forward: String,
    pub mss_clamping: bool,
    pub allow_wan_ssh: bool,
    pub allow_wan_http: bool,
    pub dmz_host: String,
    pub guest_isolated: bool,
    pub port_forwards: Vec<PortForwardRule>,
}

impl Default for FirewallConfig {
    fn default() -> Self {
        Self {
            flow_offloading: true,
            flow_offloading_hw: true,
            fullcone: 2,
            syn_flood: true,
            drop_invalid: true,
            lan_input: "accept".to_string(),
            wan_input: "reject".to_string(),
            wan_forward: "reject".to_string(),
            mss_clamping: true,
            allow_wan_ssh: false,
            allow_wan_http: false,
            dmz_host: String::new(),
            guest_isolated: true,
            port_forwards: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeshConfig {
    pub enabled: bool,
    pub role: String,
    pub profile: String,
    pub fdb_evict_enabled: bool,
    pub mld_sta_roam: bool,
    pub legacy_sta_roam: bool,
    pub cluster_key: String,
    pub sync_port: u16,
    pub backhaul: String,
}

impl Default for MeshConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            role: "master".to_string(),
            profile: "balanced".to_string(),
            fdb_evict_enabled: true,
            mld_sta_roam: true,
            legacy_sta_roam: false,
            cluster_key: String::new(),
            sync_port: 19415,
            backhaul: "auto".to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpConfig {
    pub enabled: bool,
    pub bind: String,
    pub port: u16,
    pub allow_writes: bool,
    pub require_confirm_secs: u64,
    pub bearer_token: String,
    pub allow_loopback_noauth: bool,
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bind: "127.0.0.1".to_string(),
            port: 80,
            allow_writes: false,
            require_confirm_secs: 60,
            bearer_token: String::new(),
            allow_loopback_noauth: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxAppConfig {
    pub enabled: bool,
    pub binary: String,
    pub args: Vec<String>,
    pub memory_high_mb: u32,
    pub memory_max_mb: u32,
    pub cpu_quota_pct: u8,
    pub pids_max: u32,
    pub autostart: bool,
    pub tun_xdp_bypass: bool,
}

impl Default for SandboxAppConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            binary: String::new(),
            args: Vec::new(),
            memory_high_mb: 64,
            memory_max_mb: 96,
            cpu_quota_pct: 50,
            pids_max: 64,
            autostart: false,
            tun_xdp_bypass: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageConfig {
    pub usb_automount: bool,
    pub ksmbd_enabled: bool,
    pub ksmbd_idle_unload: bool,
    pub share_name: String,
    pub share_path: String,
    pub read_only: bool,
    pub overlay_fallback_tmpfs: bool,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            usb_automount: true,
            ksmbd_enabled: true,
            ksmbd_idle_unload: true,
            share_name: "zwrt-usb".to_string(),
            share_path: "/mnt/usb".to_string(),
            read_only: false,
            overlay_fallback_tmpfs: true,
        }
    }
}

/// Complete declarative configuration for ZWRT-OS 2.0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ZwrtConfig {
    pub system: SystemConfig,
    pub lan: LanConfig,
    pub wan: BTreeMap<String, WanConfig>,
    pub wifi: BTreeMap<String, WifiRadioConfig>,
    pub pon: PonConfig,
    pub fttr: FttrConfig,
    pub sqm: SqmConfig,
    pub firewall: FirewallConfig,
    pub mesh: MeshConfig,
    pub mcp: McpConfig,
    pub sandbox: BTreeMap<String, SandboxAppConfig>,
    pub storage: StorageConfig,
}

impl Default for ZwrtConfig {
    fn default() -> Self {
        Self::default_for_board(&BOARD_G100S_17N3)
    }
}

impl ZwrtConfig {
    /// Generate a hardware-aware default config for any supported ZX279133 / ZX279132 board.
    pub fn default_for_board(board: &BoardProfile) -> Self {
        let mut system = SystemConfig::default();
        system.board = board.compatible.to_string();
        system.cpu_min_mhz = board.thermal_cpu.min_cpu_mhz;
        system.cpu_max_mhz = board.thermal_cpu.max_cpu_mhz;

        let mut lan = LanConfig::default();
        lan.ports = board
            .default_lan_ports()
            .into_iter()
            .map(|p| p.ifname.to_string())
            .collect();

        let mut wan = BTreeMap::new();
        wan.insert("wan0".to_string(), WanConfig::default());

        let mut wifi = BTreeMap::new();
        let mut r2 = WifiRadioConfig::default_2g();
        let mut r5 = WifiRadioConfig::default_5g();
        r2.mlo_enabled = board.wifi.mlo_supported;
        r5.mlo_enabled = board.wifi.mlo_supported;
        r2.woe_enabled = board.wifi.woe_supported;
        r5.woe_enabled = board.wifi.woe_supported;
        r2.width_mhz = board.wifi.max_24g_bw_mhz.min(40);
        r5.width_mhz = board.wifi.max_5g_bw_mhz.min(160);
        wifi.insert("radio0".to_string(), r2);
        wifi.insert("radio1".to_string(), r5);

        let mut pon = PonConfig::default();
        pon.i2c_bus = format!("/dev/i2c-{}", board.optical.upstream_i2c_bus);

        Self {
            system,
            lan,
            wan,
            wifi,
            pon,
            fttr: FttrConfig::default(),
            sqm: SqmConfig::default(),
            firewall: FirewallConfig::default(),
            mesh: MeshConfig::default(),
            mcp: McpConfig::default(),
            sandbox: BTreeMap::new(),
            storage: StorageConfig::default(),
        }
    }

    pub fn to_toml_table(&self) -> TomlTable {
        let mut root = TomlTable::new();

        // [system]
        let mut sys = TomlTable::new();
        put_str(&mut sys, "hostname", &self.system.hostname);
        put_str(&mut sys, "timezone", &self.system.timezone);
        put_str(&mut sys, "board", &self.system.board);
        put_str(&mut sys, "cpu_governor", &self.system.cpu_governor);
        put_int(&mut sys, "cpu_min_mhz", self.system.cpu_min_mhz as i64);
        put_int(&mut sys, "cpu_max_mhz", self.system.cpu_max_mhz as i64);
        put_str(&mut sys, "tcp_cc", &self.system.tcp_cc);
        put_bool(&mut sys, "ssh_enabled", self.system.ssh_enabled);
        put_int(&mut sys, "ssh_port", self.system.ssh_port as i64);
        put_int(&mut sys, "http_port", self.system.http_port as i64);
        put_bool(&mut sys, "https_enabled", self.system.https_enabled);
        put_bool(&mut sys, "admin_allow_lan", self.system.admin_allow_lan);
        put_int(&mut sys, "watchdog_sec", self.system.watchdog_sec as i64);
        put_bool(&mut sys, "zram_enabled", self.system.zram_enabled);
        root.insert("system".to_string(), TomlValue::Table(sys));

        // [lan]
        let mut lan = TomlTable::new();
        put_str(&mut lan, "bridge", &self.lan.bridge);
        put_str(&mut lan, "ipaddr", &self.lan.ipaddr);
        put_str(&mut lan, "netmask", &self.lan.netmask);
        put_str(&mut lan, "cidr", &self.lan.cidr);
        put_str(&mut lan, "ipv6_ula", &self.lan.ipv6_ula);
        put_str_arr(&mut lan, "ports", &self.lan.ports);
        put_bool(&mut lan, "dhcp_enabled", self.lan.dhcp_enabled);
        put_int(&mut lan, "dhcp_start", self.lan.dhcp_start as i64);
        put_int(&mut lan, "dhcp_limit", self.lan.dhcp_limit as i64);
        put_str(&mut lan, "dhcp_leasetime", &self.lan.dhcp_leasetime);
        put_int(&mut lan, "dns_cache_size", self.lan.dns_cache_size as i64);
        put_str(&mut lan, "local_domain", &self.lan.local_domain);
        if !self.lan.static_leases.is_empty() {
            let arr = self
                .lan
                .static_leases
                .iter()
                .map(|l| {
                    let mut t = TomlTable::new();
                    put_str(&mut t, "name", &l.name);
                    put_str(&mut t, "mac", &l.mac);
                    put_str(&mut t, "ip", &l.ip);
                    TomlValue::Table(t)
                })
                .collect();
            lan.insert("static_leases".to_string(), TomlValue::Array(arr));
        }
        root.insert("lan".to_string(), TomlValue::Table(lan));

        // [wan.*]
        let mut wans = TomlTable::new();
        for (name, w) in &self.wan {
            let mut t = TomlTable::new();
            put_bool(&mut t, "enabled", w.enabled);
            put_str(&mut t, "device", &w.device);
            put_str(&mut t, "proto", &w.proto);
            if let Some(vid) = w.vlan_id {
                put_int(&mut t, "vlan_id", vid as i64);
            }
            if let Some(prio) = w.vlan_prio {
                put_int(&mut t, "vlan_prio", prio as i64);
            }
            put_str(&mut t, "username", &w.username);
            put_str(&mut t, "password", &w.password);
            put_str(&mut t, "ipaddr", &w.ipaddr);
            put_str(&mut t, "netmask", &w.netmask);
            put_str(&mut t, "gateway", &w.gateway);
            put_str_arr(&mut t, "dns", &w.dns);
            put_int(&mut t, "mtu", w.mtu as i64);
            put_int(&mut t, "metric", w.metric as i64);
            put_int(&mut t, "weight", w.weight as i64);
            put_bool(&mut t, "hw_offload", w.hw_offload);
            put_int(&mut t, "wanid", w.wanid as i64);
            put_str(&mut t, "failover_mode", &w.failover_mode);
            put_str_arr(&mut t, "probe_targets", &w.probe_targets);
            put_int(&mut t, "probe_interval_ms", w.probe_interval_ms as i64);
            put_int(&mut t, "failover_threshold", w.failover_threshold as i64);
            wans.insert(name.clone(), TomlValue::Table(t));
        }
        root.insert("wan".to_string(), TomlValue::Table(wans));

        // [wifi.*]
        let mut wifis = TomlTable::new();
        for (name, r) in &self.wifi {
            let mut t = TomlTable::new();
            put_bool(&mut t, "enabled", r.enabled);
            put_str(&mut t, "band", &r.band);
            put_str(&mut t, "channel", &r.channel);
            put_int(&mut t, "width_mhz", r.width_mhz as i64);
            put_str(&mut t, "country", &r.country);
            put_int(&mut t, "txpower_dbm", r.txpower_dbm as i64);
            put_str(&mut t, "ssid", &r.ssid);
            put_str(&mut t, "encryption", &r.encryption);
            put_str(&mut t, "key", &r.key);
            put_bool(&mut t, "hidden", r.hidden);
            put_bool(&mut t, "mlo_enabled", r.mlo_enabled);
            put_str(&mut t, "mld_group", &r.mld_group);
            put_bool(&mut t, "woe_enabled", r.woe_enabled);
            put_bool(&mut t, "aql_enabled", r.aql_enabled);
            put_int(&mut t, "aql_threshold", r.aql_threshold as i64);
            put_int(&mut t, "aql_vo_low", r.aql_vo_low as i64);
            put_int(&mut t, "aql_vo_high", r.aql_vo_high as i64);
            put_int(&mut t, "aql_be_low", r.aql_be_low as i64);
            put_int(&mut t, "aql_be_high", r.aql_be_high as i64);
            put_bool(&mut t, "ft_enabled", r.ft_enabled);
            put_str(&mut t, "mobility_domain", &r.mobility_domain);
            wifis.insert(name.clone(), TomlValue::Table(t));
        }
        root.insert("wifi".to_string(), TomlValue::Table(wifis));

        // [pon]
        let mut pon = TomlTable::new();
        put_bool(&mut pon, "enabled", self.pon.enabled);
        put_str(&mut pon, "device", &self.pon.device);
        put_str(&mut pon, "mode", &self.pon.mode);
        put_str(&mut pon, "gemport", &self.pon.gemport);
        put_bool(&mut pon, "auto_calibrate", self.pon.auto_calibrate);
        put_str(&mut pon, "i2c_bus", &self.pon.i2c_bus);
        put_str(&mut pon, "serial_number", &self.pon.serial_number);
        put_str(&mut pon, "macaddr", &self.pon.macaddr);
        put_str(&mut pon, "registration_id", &self.pon.registration_id);
        put_str(&mut pon, "loid", &self.pon.loid);
        put_str(&mut pon, "loid_password", &self.pon.loid_password);
        put_str(&mut pon, "operator_id", &self.pon.operator_id);
        put_str(&mut pon, "vendor_id", &self.pon.vendor_id);
        put_str(&mut pon, "equipment_id", &self.pon.equipment_id);
        put_str(&mut pon, "hardware_version", &self.pon.hardware_version);
        put_str(&mut pon, "software_version_a", &self.pon.software_version_a);
        put_str(&mut pon, "software_version_b", &self.pon.software_version_b);
        put_str(&mut pon, "enh_sec_mode", &self.pon.enh_sec_mode);
        root.insert("pon".to_string(), TomlValue::Table(pon));

        // [fttr]
        let mut fttr = TomlTable::new();
        put_bool(&mut fttr, "enabled", self.fttr.enabled);
        put_str(&mut fttr, "bridge", &self.fttr.bridge);
        put_bool(&mut fttr, "auto_calibrate", self.fttr.auto_calibrate);
        put_bool(
            &mut fttr,
            "laser_interlock_required",
            self.fttr.laser_interlock_required,
        );
        put_int(&mut fttr, "max_slaves", self.fttr.max_slaves as i64);
        root.insert("fttr".to_string(), TomlValue::Table(fttr));

        // [sqm]
        let mut sqm = TomlTable::new();
        put_bool(&mut sqm, "enabled", self.sqm.enabled);
        put_str(&mut sqm, "wan_ifname", &self.sqm.wan_ifname);
        put_int(&mut sqm, "upload_kbps", self.sqm.upload_kbps as i64);
        put_int(&mut sqm, "download_kbps", self.sqm.download_kbps as i64);
        put_str(&mut sqm, "profile", &self.sqm.profile);
        put_bool(&mut sqm, "strict_q0", self.sqm.strict_q0);
        put_str(&mut sqm, "sensitivity", &self.sqm.sensitivity);
        put_bool(&mut sqm, "trust_dscp", self.sqm.trust_dscp);
        put_bool(&mut sqm, "wash_dscp_up", self.sqm.wash_dscp_up);
        put_bool(&mut sqm, "wash_dscp_down", self.sqm.wash_dscp_down);
        put_int(&mut sqm, "q0_cap_percent", self.sqm.q0_cap_percent as i64);
        put_int(&mut sqm, "udp_game_max_pps", self.sqm.udp_game_max_pps as i64);
        put_bool(&mut sqm, "enable_oaf_sigs", self.sqm.enable_oaf_sigs);
        put_bool(&mut sqm, "preset_wifi_calling", self.sqm.preset_wifi_calling);
        put_bool(&mut sqm, "preset_cloud_gaming", self.sqm.preset_cloud_gaming);
        put_bool(&mut sqm, "autorate", self.sqm.autorate);
        put_str_arr(&mut sqm, "autorate_reflectors", &self.sqm.autorate_reflectors);
        put_int(&mut sqm, "autorate_min_pct", self.sqm.autorate_min_pct as i64);
        put_int(&mut sqm, "autorate_max_pct", self.sqm.autorate_max_pct as i64);
        put_bool(&mut sqm, "iptv_enabled", self.sqm.iptv_enabled);
        put_str(&mut sqm, "iptv_mode", &self.sqm.iptv_mode);
        put_int(&mut sqm, "iptv_vlan_id", self.sqm.iptv_vlan_id as i64);
        put_str(&mut sqm, "iptv_mcast_vlan", &self.sqm.iptv_mcast_vlan);
        root.insert("sqm".to_string(), TomlValue::Table(sqm));

        // [firewall]
        let mut fw = TomlTable::new();
        put_bool(&mut fw, "flow_offloading", self.firewall.flow_offloading);
        put_bool(
            &mut fw,
            "flow_offloading_hw",
            self.firewall.flow_offloading_hw,
        );
        put_int(&mut fw, "fullcone", self.firewall.fullcone as i64);
        put_bool(&mut fw, "syn_flood", self.firewall.syn_flood);
        put_bool(&mut fw, "drop_invalid", self.firewall.drop_invalid);
        put_str(&mut fw, "lan_input", &self.firewall.lan_input);
        put_str(&mut fw, "wan_input", &self.firewall.wan_input);
        put_str(&mut fw, "wan_forward", &self.firewall.wan_forward);
        put_bool(&mut fw, "mss_clamping", self.firewall.mss_clamping);
        put_bool(&mut fw, "allow_wan_ssh", self.firewall.allow_wan_ssh);
        put_bool(&mut fw, "allow_wan_http", self.firewall.allow_wan_http);
        put_str(&mut fw, "dmz_host", &self.firewall.dmz_host);
        put_bool(&mut fw, "guest_isolated", self.firewall.guest_isolated);
        if !self.firewall.port_forwards.is_empty() {
            let arr = self
                .firewall
                .port_forwards
                .iter()
                .map(|r| {
                    let mut t = TomlTable::new();
                    put_str(&mut t, "name", &r.name);
                    put_str(&mut t, "proto", &r.proto);
                    put_int(&mut t, "src_dport", r.src_dport as i64);
                    put_str(&mut t, "dest_ip", &r.dest_ip);
                    put_int(&mut t, "dest_port", r.dest_port as i64);
                    put_bool(&mut t, "enabled", r.enabled);
                    TomlValue::Table(t)
                })
                .collect();
            fw.insert("port_forwards".to_string(), TomlValue::Array(arr));
        }
        root.insert("firewall".to_string(), TomlValue::Table(fw));

        // [mesh]
        let mut mesh = TomlTable::new();
        put_bool(&mut mesh, "enabled", self.mesh.enabled);
        put_str(&mut mesh, "role", &self.mesh.role);
        put_str(&mut mesh, "profile", &self.mesh.profile);
        put_bool(&mut mesh, "fdb_evict_enabled", self.mesh.fdb_evict_enabled);
        put_bool(&mut mesh, "mld_sta_roam", self.mesh.mld_sta_roam);
        put_bool(&mut mesh, "legacy_sta_roam", self.mesh.legacy_sta_roam);
        put_str(&mut mesh, "cluster_key", &self.mesh.cluster_key);
        put_int(&mut mesh, "sync_port", self.mesh.sync_port as i64);
        put_str(&mut mesh, "backhaul", &self.mesh.backhaul);
        root.insert("mesh".to_string(), TomlValue::Table(mesh));

        // [mcp]
        let mut mcp = TomlTable::new();
        put_bool(&mut mcp, "enabled", self.mcp.enabled);
        put_str(&mut mcp, "bind", &self.mcp.bind);
        put_int(&mut mcp, "port", self.mcp.port as i64);
        put_bool(&mut mcp, "allow_writes", self.mcp.allow_writes);
        put_int(
            &mut mcp,
            "require_confirm_secs",
            self.mcp.require_confirm_secs as i64,
        );
        put_str(&mut mcp, "bearer_token", &self.mcp.bearer_token);
        put_bool(
            &mut mcp,
            "allow_loopback_noauth",
            self.mcp.allow_loopback_noauth,
        );
        root.insert("mcp".to_string(), TomlValue::Table(mcp));

        // [sandbox.*]
        let mut sbs = TomlTable::new();
        for (name, app) in &self.sandbox {
            let mut t = TomlTable::new();
            put_bool(&mut t, "enabled", app.enabled);
            put_str(&mut t, "binary", &app.binary);
            put_str_arr(&mut t, "args", &app.args);
            put_int(&mut t, "memory_high_mb", app.memory_high_mb as i64);
            put_int(&mut t, "memory_max_mb", app.memory_max_mb as i64);
            put_int(&mut t, "cpu_quota_pct", app.cpu_quota_pct as i64);
            put_int(&mut t, "pids_max", app.pids_max as i64);
            put_bool(&mut t, "autostart", app.autostart);
            put_bool(&mut t, "tun_xdp_bypass", app.tun_xdp_bypass);
            sbs.insert(name.clone(), TomlValue::Table(t));
        }
        root.insert("sandbox".to_string(), TomlValue::Table(sbs));

        // [storage]
        let mut st = TomlTable::new();
        put_bool(&mut st, "usb_automount", self.storage.usb_automount);
        put_bool(&mut st, "ksmbd_enabled", self.storage.ksmbd_enabled);
        put_bool(&mut st, "ksmbd_idle_unload", self.storage.ksmbd_idle_unload);
        put_str(&mut st, "share_name", &self.storage.share_name);
        put_str(&mut st, "share_path", &self.storage.share_path);
        put_bool(&mut st, "read_only", self.storage.read_only);
        put_bool(
            &mut st,
            "overlay_fallback_tmpfs",
            self.storage.overlay_fallback_tmpfs,
        );
        root.insert("storage".to_string(), TomlValue::Table(st));

        root
    }

    pub fn to_toml(&self) -> String {
        serialize_toml(&self.to_toml_table())
    }

    pub fn from_toml(src: &str) -> Result<Self, TomlError> {
        let root = parse_toml(src)?;
        Ok(Self::from_toml_table(&root))
    }

    pub fn from_toml_table(root: &TomlTable) -> Self {
        let mut cfg = Self::default();

        if let Some(t) = root.get("system").and_then(|v| v.as_table()) {
            load_str(t, "hostname", &mut cfg.system.hostname);
            load_str(t, "timezone", &mut cfg.system.timezone);
            load_str(t, "board", &mut cfg.system.board);
            load_str(t, "cpu_governor", &mut cfg.system.cpu_governor);
            load_u32(t, "cpu_min_mhz", &mut cfg.system.cpu_min_mhz);
            load_u32(t, "cpu_max_mhz", &mut cfg.system.cpu_max_mhz);
            load_str(t, "tcp_cc", &mut cfg.system.tcp_cc);
            load_bool(t, "ssh_enabled", &mut cfg.system.ssh_enabled);
            load_u16(t, "ssh_port", &mut cfg.system.ssh_port);
            load_u16(t, "http_port", &mut cfg.system.http_port);
            load_bool(t, "https_enabled", &mut cfg.system.https_enabled);
            load_bool(t, "admin_allow_lan", &mut cfg.system.admin_allow_lan);
            load_u32(t, "watchdog_sec", &mut cfg.system.watchdog_sec);
            load_bool(t, "zram_enabled", &mut cfg.system.zram_enabled);
        }

        if let Some(t) = root.get("lan").and_then(|v| v.as_table()) {
            load_str(t, "bridge", &mut cfg.lan.bridge);
            load_str(t, "ipaddr", &mut cfg.lan.ipaddr);
            load_str(t, "netmask", &mut cfg.lan.netmask);
            load_str(t, "cidr", &mut cfg.lan.cidr);
            load_str(t, "ipv6_ula", &mut cfg.lan.ipv6_ula);
            load_str_arr(t, "ports", &mut cfg.lan.ports);
            load_bool(t, "dhcp_enabled", &mut cfg.lan.dhcp_enabled);
            load_u32(t, "dhcp_start", &mut cfg.lan.dhcp_start);
            load_u32(t, "dhcp_limit", &mut cfg.lan.dhcp_limit);
            load_str(t, "dhcp_leasetime", &mut cfg.lan.dhcp_leasetime);
            load_u32(t, "dns_cache_size", &mut cfg.lan.dns_cache_size);
            load_str(t, "local_domain", &mut cfg.lan.local_domain);
            if let Some(arr) = t.get("static_leases").and_then(|v| v.as_array()) {
                cfg.lan.static_leases.clear();
                for item in arr {
                    if let Some(st) = item.as_table() {
                        let mut lease = StaticLease {
                            name: String::new(),
                            mac: String::new(),
                            ip: String::new(),
                        };
                        load_str(st, "name", &mut lease.name);
                        load_str(st, "mac", &mut lease.mac);
                        load_str(st, "ip", &mut lease.ip);
                        cfg.lan.static_leases.push(lease);
                    }
                }
            }
        }

        if let Some(wans) = root.get("wan").and_then(|v| v.as_table()) {
            cfg.wan.clear();
            for (name, val) in wans {
                if let Some(t) = val.as_table() {
                    let mut w = WanConfig::default();
                    load_bool(t, "enabled", &mut w.enabled);
                    load_str(t, "device", &mut w.device);
                    load_str(t, "proto", &mut w.proto);
                    if let Some(v) = t.get("vlan_id").and_then(|x| x.as_u64()) {
                        w.vlan_id = Some(v as u16);
                    }
                    if let Some(v) = t.get("vlan_prio").and_then(|x| x.as_u64()) {
                        w.vlan_prio = Some(v as u8);
                    }
                    load_str(t, "username", &mut w.username);
                    load_str(t, "password", &mut w.password);
                    load_str(t, "ipaddr", &mut w.ipaddr);
                    load_str(t, "netmask", &mut w.netmask);
                    load_str(t, "gateway", &mut w.gateway);
                    load_str_arr(t, "dns", &mut w.dns);
                    load_u16(t, "mtu", &mut w.mtu);
                    load_u32(t, "metric", &mut w.metric);
                    load_u16(t, "weight", &mut w.weight);
                    load_bool(t, "hw_offload", &mut w.hw_offload);
                    load_u8(t, "wanid", &mut w.wanid);
                    load_str(t, "failover_mode", &mut w.failover_mode);
                    load_str_arr(t, "probe_targets", &mut w.probe_targets);
                    load_u32(t, "probe_interval_ms", &mut w.probe_interval_ms);
                    load_u8(t, "failover_threshold", &mut w.failover_threshold);
                    cfg.wan.insert(name.clone(), w);
                }
            }
        }

        if let Some(wifis) = root.get("wifi").and_then(|v| v.as_table()) {
            cfg.wifi.clear();
            for (name, val) in wifis {
                if let Some(t) = val.as_table() {
                    let is_5g = t.get("band").and_then(|x| x.as_str()) == Some("5g");
                    let mut r = if is_5g {
                        WifiRadioConfig::default_5g()
                    } else {
                        WifiRadioConfig::default_2g()
                    };
                    load_bool(t, "enabled", &mut r.enabled);
                    load_str(t, "band", &mut r.band);
                    load_str(t, "channel", &mut r.channel);
                    load_u16(t, "width_mhz", &mut r.width_mhz);
                    load_str(t, "country", &mut r.country);
                    load_u8(t, "txpower_dbm", &mut r.txpower_dbm);
                    load_str(t, "ssid", &mut r.ssid);
                    load_str(t, "encryption", &mut r.encryption);
                    load_str(t, "key", &mut r.key);
                    load_bool(t, "hidden", &mut r.hidden);
                    load_bool(t, "mlo_enabled", &mut r.mlo_enabled);
                    load_str(t, "mld_group", &mut r.mld_group);
                    load_bool(t, "woe_enabled", &mut r.woe_enabled);
                    load_bool(t, "aql_enabled", &mut r.aql_enabled);
                    load_u32(t, "aql_threshold", &mut r.aql_threshold);
                    load_u32(t, "aql_vo_low", &mut r.aql_vo_low);
                    load_u32(t, "aql_vo_high", &mut r.aql_vo_high);
                    load_u32(t, "aql_be_low", &mut r.aql_be_low);
                    load_u32(t, "aql_be_high", &mut r.aql_be_high);
                    load_bool(t, "ft_enabled", &mut r.ft_enabled);
                    load_str(t, "mobility_domain", &mut r.mobility_domain);
                    cfg.wifi.insert(name.clone(), r);
                }
            }
        }

        if let Some(t) = root.get("pon").and_then(|v| v.as_table()) {
            load_bool(t, "enabled", &mut cfg.pon.enabled);
            load_str(t, "device", &mut cfg.pon.device);
            load_str(t, "mode", &mut cfg.pon.mode);
            load_str(t, "gemport", &mut cfg.pon.gemport);
            load_bool(t, "auto_calibrate", &mut cfg.pon.auto_calibrate);
            load_str(t, "i2c_bus", &mut cfg.pon.i2c_bus);
            load_str(t, "serial_number", &mut cfg.pon.serial_number);
            load_str(t, "macaddr", &mut cfg.pon.macaddr);
            load_str(t, "registration_id", &mut cfg.pon.registration_id);
            load_str(t, "loid", &mut cfg.pon.loid);
            load_str(t, "loid_password", &mut cfg.pon.loid_password);
            load_str(t, "operator_id", &mut cfg.pon.operator_id);
            load_str(t, "vendor_id", &mut cfg.pon.vendor_id);
            load_str(t, "equipment_id", &mut cfg.pon.equipment_id);
            load_str(t, "hardware_version", &mut cfg.pon.hardware_version);
            load_str(t, "software_version_a", &mut cfg.pon.software_version_a);
            load_str(t, "software_version_b", &mut cfg.pon.software_version_b);
            load_str(t, "enh_sec_mode", &mut cfg.pon.enh_sec_mode);
        }

        if let Some(t) = root.get("fttr").and_then(|v| v.as_table()) {
            load_bool(t, "enabled", &mut cfg.fttr.enabled);
            load_str(t, "bridge", &mut cfg.fttr.bridge);
            load_bool(t, "auto_calibrate", &mut cfg.fttr.auto_calibrate);
            load_bool(
                t,
                "laser_interlock_required",
                &mut cfg.fttr.laser_interlock_required,
            );
            load_u16(t, "max_slaves", &mut cfg.fttr.max_slaves);
        }

        if let Some(t) = root.get("sqm").and_then(|v| v.as_table()) {
            load_bool(t, "enabled", &mut cfg.sqm.enabled);
            load_str(t, "wan_ifname", &mut cfg.sqm.wan_ifname);
            load_u32(t, "upload_kbps", &mut cfg.sqm.upload_kbps);
            load_u32(t, "download_kbps", &mut cfg.sqm.download_kbps);
            load_str(t, "profile", &mut cfg.sqm.profile);
            load_bool(t, "strict_q0", &mut cfg.sqm.strict_q0);
            load_str(t, "sensitivity", &mut cfg.sqm.sensitivity);
            load_bool(t, "trust_dscp", &mut cfg.sqm.trust_dscp);
            load_bool(t, "wash_dscp_up", &mut cfg.sqm.wash_dscp_up);
            load_bool(t, "wash_dscp_down", &mut cfg.sqm.wash_dscp_down);
            load_u8(t, "q0_cap_percent", &mut cfg.sqm.q0_cap_percent);
            load_u32(t, "udp_game_max_pps", &mut cfg.sqm.udp_game_max_pps);
            load_bool(t, "enable_oaf_sigs", &mut cfg.sqm.enable_oaf_sigs);
            load_bool(t, "preset_wifi_calling", &mut cfg.sqm.preset_wifi_calling);
            load_bool(t, "preset_cloud_gaming", &mut cfg.sqm.preset_cloud_gaming);
            load_bool(t, "autorate", &mut cfg.sqm.autorate);
            load_str_arr(t, "autorate_reflectors", &mut cfg.sqm.autorate_reflectors);
            load_u8(t, "autorate_min_pct", &mut cfg.sqm.autorate_min_pct);
            load_u8(t, "autorate_max_pct", &mut cfg.sqm.autorate_max_pct);
            load_bool(t, "iptv_enabled", &mut cfg.sqm.iptv_enabled);
            load_str(t, "iptv_mode", &mut cfg.sqm.iptv_mode);
            load_u16(t, "iptv_vlan_id", &mut cfg.sqm.iptv_vlan_id);
            load_str(t, "iptv_mcast_vlan", &mut cfg.sqm.iptv_mcast_vlan);
        }

        if let Some(t) = root.get("firewall").and_then(|v| v.as_table()) {
            load_bool(t, "flow_offloading", &mut cfg.firewall.flow_offloading);
            load_bool(
                t,
                "flow_offloading_hw",
                &mut cfg.firewall.flow_offloading_hw,
            );
            load_u8(t, "fullcone", &mut cfg.firewall.fullcone);
            load_bool(t, "syn_flood", &mut cfg.firewall.syn_flood);
            load_bool(t, "drop_invalid", &mut cfg.firewall.drop_invalid);
            load_str(t, "lan_input", &mut cfg.firewall.lan_input);
            load_str(t, "wan_input", &mut cfg.firewall.wan_input);
            load_str(t, "wan_forward", &mut cfg.firewall.wan_forward);
            load_bool(t, "mss_clamping", &mut cfg.firewall.mss_clamping);
            load_bool(t, "allow_wan_ssh", &mut cfg.firewall.allow_wan_ssh);
            load_bool(t, "allow_wan_http", &mut cfg.firewall.allow_wan_http);
            load_str(t, "dmz_host", &mut cfg.firewall.dmz_host);
            load_bool(t, "guest_isolated", &mut cfg.firewall.guest_isolated);
            if let Some(arr) = t.get("port_forwards").and_then(|v| v.as_array()) {
                cfg.firewall.port_forwards.clear();
                for item in arr {
                    if let Some(ft) = item.as_table() {
                        let mut rule = PortForwardRule {
                            name: String::new(),
                            proto: "tcp".to_string(),
                            src_dport: 0,
                            dest_ip: String::new(),
                            dest_port: 0,
                            enabled: true,
                        };
                        load_str(ft, "name", &mut rule.name);
                        load_str(ft, "proto", &mut rule.proto);
                        load_u16(ft, "src_dport", &mut rule.src_dport);
                        load_str(ft, "dest_ip", &mut rule.dest_ip);
                        load_u16(ft, "dest_port", &mut rule.dest_port);
                        load_bool(ft, "enabled", &mut rule.enabled);
                        cfg.firewall.port_forwards.push(rule);
                    }
                }
            }
        }

        if let Some(t) = root.get("mesh").and_then(|v| v.as_table()) {
            load_bool(t, "enabled", &mut cfg.mesh.enabled);
            load_str(t, "role", &mut cfg.mesh.role);
            load_str(t, "profile", &mut cfg.mesh.profile);
            load_bool(t, "fdb_evict_enabled", &mut cfg.mesh.fdb_evict_enabled);
            load_bool(t, "mld_sta_roam", &mut cfg.mesh.mld_sta_roam);
            load_bool(t, "legacy_sta_roam", &mut cfg.mesh.legacy_sta_roam);
            load_str(t, "cluster_key", &mut cfg.mesh.cluster_key);
            load_u16(t, "sync_port", &mut cfg.mesh.sync_port);
            load_str(t, "backhaul", &mut cfg.mesh.backhaul);
        }

        if let Some(t) = root.get("mcp").and_then(|v| v.as_table()) {
            load_bool(t, "enabled", &mut cfg.mcp.enabled);
            load_str(t, "bind", &mut cfg.mcp.bind);
            load_u16(t, "port", &mut cfg.mcp.port);
            load_bool(t, "allow_writes", &mut cfg.mcp.allow_writes);
            load_u64(
                t,
                "require_confirm_secs",
                &mut cfg.mcp.require_confirm_secs,
            );
            load_str(t, "bearer_token", &mut cfg.mcp.bearer_token);
            load_bool(
                t,
                "allow_loopback_noauth",
                &mut cfg.mcp.allow_loopback_noauth,
            );
        }

        if let Some(sbs) = root.get("sandbox").and_then(|v| v.as_table()) {
            cfg.sandbox.clear();
            for (name, val) in sbs {
                if let Some(t) = val.as_table() {
                    let mut app = SandboxAppConfig::default();
                    load_bool(t, "enabled", &mut app.enabled);
                    load_str(t, "binary", &mut app.binary);
                    load_str_arr(t, "args", &mut app.args);
                    load_u32(t, "memory_high_mb", &mut app.memory_high_mb);
                    load_u32(t, "memory_max_mb", &mut app.memory_max_mb);
                    load_u8(t, "cpu_quota_pct", &mut app.cpu_quota_pct);
                    load_u32(t, "pids_max", &mut app.pids_max);
                    load_bool(t, "autostart", &mut app.autostart);
                    load_bool(t, "tun_xdp_bypass", &mut app.tun_xdp_bypass);
                    cfg.sandbox.insert(name.clone(), app);
                }
            }
        }

        if let Some(t) = root.get("storage").and_then(|v| v.as_table()) {
            load_bool(t, "usb_automount", &mut cfg.storage.usb_automount);
            load_bool(t, "ksmbd_enabled", &mut cfg.storage.ksmbd_enabled);
            load_bool(t, "ksmbd_idle_unload", &mut cfg.storage.ksmbd_idle_unload);
            load_str(t, "share_name", &mut cfg.storage.share_name);
            load_str(t, "share_path", &mut cfg.storage.share_path);
            load_bool(t, "read_only", &mut cfg.storage.read_only);
            load_bool(
                t,
                "overlay_fallback_tmpfs",
                &mut cfg.storage.overlay_fallback_tmpfs,
            );
        }

        cfg
    }

    pub fn load_file(path: &Path) -> Result<Self, String> {
        let text = fs::read_to_string(path)
            .map_err(|e| format!("failed to read '{}': {e}", path.display()))?;
        Self::from_toml(&text).map_err(|e| e.to_string())
    }

    pub fn save_atomic(&self, path: &Path) -> Result<(), String> {
        write_file_atomic(path, &self.to_toml())
    }

    /// Render the entire configuration as RFC 8259 JSON.
    pub fn to_json(&self) -> String {
        let tbl = self.to_toml_table();
        let mut w = JsonWriter::with_capacity(4096);
        write_toml_table_json(&mut w, &tbl);
        w.into_string()
    }
}

pub fn write_file_atomic(path: &Path, content: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create dir '{}': {e}", parent.display()))?;
        }
    }
    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("zwrt"),
        std::process::id()
    );
    let tmp_path = path.with_file_name(tmp_name);
    {
        let mut f = fs::File::create(&tmp_path)
            .map_err(|e| format!("failed to create '{}': {e}", tmp_path.display()))?;
        f.write_all(content.as_bytes())
            .map_err(|e| format!("failed to write '{}': {e}", tmp_path.display()))?;
        f.sync_all()
            .map_err(|e| format!("failed to fsync '{}': {e}", tmp_path.display()))?;
    }
    fs::rename(&tmp_path, path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        format!(
            "failed to rename '{}' -> '{}': {e}",
            tmp_path.display(),
            path.display()
        )
    })
}

fn write_toml_value_json(w: &mut JsonWriter, v: &TomlValue) {
    match v {
        TomlValue::String(s) => w.val_str(s),
        TomlValue::Int(i) => w.val_i64(*i),
        TomlValue::Float(f) => w.val_f64(*f, 4),
        TomlValue::Bool(b) => w.val_bool(*b),
        TomlValue::Array(arr) => {
            w.begin_arr();
            for item in arr {
                write_toml_value_json(w, item);
            }
            w.end_arr();
        }
        TomlValue::Table(tbl) => write_toml_table_json(w, tbl),
    }
}

fn write_toml_table_json(w: &mut JsonWriter, tbl: &TomlTable) {
    w.begin_obj();
    for (k, v) in tbl {
        w.key(k);
        write_toml_value_json(w, v);
    }
    w.end_obj();
}

fn put_str(t: &mut TomlTable, k: &str, v: &str) {
    t.insert(k.to_string(), TomlValue::String(v.to_string()));
}

fn put_int(t: &mut TomlTable, k: &str, v: i64) {
    t.insert(k.to_string(), TomlValue::Int(v));
}

fn put_bool(t: &mut TomlTable, k: &str, v: bool) {
    t.insert(k.to_string(), TomlValue::Bool(v));
}

fn put_str_arr(t: &mut TomlTable, k: &str, vals: &[String]) {
    let arr = vals.iter().map(|s| TomlValue::String(s.clone())).collect();
    t.insert(k.to_string(), TomlValue::Array(arr));
}

fn load_str(t: &TomlTable, k: &str, dst: &mut String) {
    if let Some(v) = t.get(k).and_then(|x| x.as_str()) {
        *dst = v.to_string();
    }
}

fn load_bool(t: &TomlTable, k: &str, dst: &mut bool) {
    if let Some(v) = t.get(k).and_then(|x| x.as_bool()) {
        *dst = v;
    }
}

fn load_u8(t: &TomlTable, k: &str, dst: &mut u8) {
    if let Some(v) = t.get(k).and_then(|x| x.as_u64()) {
        *dst = v.min(u8::MAX as u64) as u8;
    }
}

fn load_u16(t: &TomlTable, k: &str, dst: &mut u16) {
    if let Some(v) = t.get(k).and_then(|x| x.as_u64()) {
        *dst = v.min(u16::MAX as u64) as u16;
    }
}

fn load_u32(t: &TomlTable, k: &str, dst: &mut u32) {
    if let Some(v) = t.get(k).and_then(|x| x.as_u64()) {
        *dst = v.min(u32::MAX as u64) as u32;
    }
}

fn load_u64(t: &TomlTable, k: &str, dst: &mut u64) {
    if let Some(v) = t.get(k).and_then(|x| x.as_u64()) {
        *dst = v;
    }
}

fn load_str_arr(t: &TomlTable, k: &str, dst: &mut Vec<String>) {
    if let Some(arr) = t.get(k).and_then(|x| x.as_array()) {
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            if let Some(s) = item.as_str() {
                out.push(s.to_string());
            }
        }
        *dst = out;
    }
}
