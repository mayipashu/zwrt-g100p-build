// SPDX-License-Identifier: GPL-2.0-only
//! Declarative Wi-Fi 7 MLO, MT7993 BE3600 radio, security (WPA3-SAE / WPA2-PSK-CCMP / SAE-Mixed),
//! 802.11k/v/r roaming (`zte-mesh`), AQL, and WOE configuration with strict regulatory validation.

use std::fs;
use std::path::Path;
use zte_sys::sysfs::resolve_path;
use zte_sys::uci::UciPackage;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/zwrt/config.toml";
pub const DEFAULT_CTRL_DIR: &str = "/var/run/hostapd";
pub const DEFAULT_HOSTAPD_DIR: &str = "/run/zwrt/hostapd";
pub const DEFAULT_STATE_PATH: &str = "/run/zwrt/wifi-state.json";

/// Radio frequency band.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Band {
    Band2G,
    Band5G,
}

impl Band {
    pub fn as_str(self) -> &'static str {
        match self {
            Band::Band2G => "2g",
            Band::Band5G => "5g",
        }
    }
}

/// Supported security modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EncryptionMode {
    Wpa3Sae,
    Wpa2PskCcmp,
    SaeMixed,
    Open,
}

impl EncryptionMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "sae" | "sae+ccmp" | "wpa3" | "wpa3-sae" | "psk3" => Some(EncryptionMode::Wpa3Sae),
            "psk2" | "psk2+ccmp" | "wpa2" | "wpa2-psk" | "wpa2-psk-ccmp" => {
                Some(EncryptionMode::Wpa2PskCcmp)
            }
            "sae-mixed" | "sae-mixed+ccmp" | "wpa2-wpa3" | "psk3-mixed" | "mixed" => {
                Some(EncryptionMode::SaeMixed)
            }
            "none" | "open" => Some(EncryptionMode::Open),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            EncryptionMode::Wpa3Sae => "sae",
            EncryptionMode::Wpa2PskCcmp => "psk2",
            EncryptionMode::SaeMixed => "sae-mixed",
            EncryptionMode::Open => "none",
        }
    }

    pub fn supports_mlo(self) -> bool {
        matches!(self, EncryptionMode::Wpa3Sae | EncryptionMode::SaeMixed)
    }
}

/// Supported channel widths in MHz.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ChannelWidth {
    Mhz20 = 20,
    Mhz40 = 40,
    Mhz80 = 80,
    Mhz160 = 160,
}

impl ChannelWidth {
    pub fn mhz(self) -> u16 {
        self as u16
    }

    pub fn parse(s: &str) -> Option<Self> {
        let up = s.trim().to_ascii_uppercase();
        let num_part = up
            .strip_prefix("EHT")
            .or_else(|| up.strip_prefix("HE"))
            .or_else(|| up.strip_prefix("VHT"))
            .or_else(|| up.strip_prefix("HT"))
            .unwrap_or(&up)
            .trim_end_matches("MHZ")
            .trim_end_matches('+')
            .trim_end_matches('-');
        match num_part {
            "20" => Some(ChannelWidth::Mhz20),
            "40" => Some(ChannelWidth::Mhz40),
            "80" => Some(ChannelWidth::Mhz80),
            "160" => Some(ChannelWidth::Mhz160),
            _ => None,
        }
    }

    pub fn htmode_eht(self) -> &'static str {
        match self {
            ChannelWidth::Mhz20 => "EHT20",
            ChannelWidth::Mhz40 => "EHT40",
            ChannelWidth::Mhz80 => "EHT80",
            ChannelWidth::Mhz160 => "EHT160",
        }
    }
}

/// Per-radio MT7993 configuration (`radio_2g` or `radio_5g`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RadioConfig {
    pub enabled: bool,
    pub band: Band,
    pub ifname: String,
    pub bridge: String,
    pub country: String,
    pub channel: u16,
    /// Requested width in MHz (stored as raw `u16` so illegal >40 MHz on 2.4G is caught explicitly by `validate()`!).
    pub width_mhz: u16,
    pub txpower_dbm: Option<u8>,
    pub ssid: String,
    pub passphrase: String,
    pub encryption: EncryptionMode,
    pub hidden: bool,
    pub isolate: bool,
    pub bssid: Option<String>,
    pub ieee80211w: u8, // 0=disabled, 1=optional, 2=required
    pub beacon_int: u16,
    pub dtim_period: u8,
}

/// Additional virtual BSS (e.g. Guest or IoT SSID on a radio).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtraBssConfig {
    pub enabled: bool,
    pub band: Band,
    pub ifname: String,
    pub bridge: String,
    pub ssid: String,
    pub passphrase: String,
    pub encryption: EncryptionMode,
    pub hidden: bool,
    pub isolate: bool,
    pub bssid: Option<String>,
}

/// Wi-Fi 7 MLO MLD group configuration (`zte-mld0`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MloConfig {
    pub enabled: bool,
    pub ifname: String,
    pub mld_id: u8,
    pub mld_addr: String,
    pub ssid: String,
    pub passphrase: String,
    pub encryption: EncryptionMode,
    pub bridge: String,
}

/// 802.11r Fast Transition R0KH/R1KH peer entry (for `zte-mesh` synchronized roaming).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FtPeer {
    pub mac: String,
    pub nas_or_r1kh_id: String,
    pub key_hex: String,
}

/// 802.11k (RRM), 802.11v (WNM BSS Transition), and 802.11r (FT) roaming config.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoamingConfig {
    pub ieee80211k: bool,
    pub ieee80211v: bool,
    pub wnm_sleep_mode: bool,
    pub ieee80211r: bool,
    pub mobility_domain: String, // 4 hex digits e.g. "4f57"
    pub nas_identifier: String,
    pub ft_over_ds: bool,
    pub reassociation_deadline: u16,
    pub pmk_r1_push: bool,
    pub r0kh_peers: Vec<FtPeer>,
    pub r1kh_peers: Vec<FtPeer>,
}

/// MT7993 AQL airtime queue limits (microseconds) per WMM Access Category.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AqlBudget {
    pub threshold_us: u32,
    pub vo: (u32, u32), // AC 0: (low_us, high_us)
    pub vi: (u32, u32), // AC 1
    pub be: (u32, u32), // AC 2
    pub bk: (u32, u32), // AC 3
}

impl AqlBudget {
    /// G100S-17N3 MT7993 low-latency AQL budget (compatible with EHT160 256-MPDU & WOE PS wake-drain).
    pub const LOWLAT: Self = Self {
        threshold_us: 12000,
        vo: (2000, 5000),
        vi: (2000, 6000),
        be: (2000, 5000),
        bk: (1500, 3000),
    };

    /// Stock mac80211 default AQL budget.
    pub const DEFAULT_STOCK: Self = Self {
        threshold_us: 24000,
        vo: (5000, 12000),
        vi: (5000, 12000),
        be: (5000, 12000),
        bk: (5000, 12000),
    };
}

/// MT7993 / ZX279133 WOE hardware offload configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WoeConfig {
    pub zte_woe_en: bool,
    pub zte_mld5_direct: bool,
    pub zte_mld5_all: bool,
    pub zte_mld5_mlo: bool,
    pub zte_mld2: bool,
    pub zte_mru: bool,
    pub tune_irqs: bool,
}

impl Default for WoeConfig {
    fn default() -> Self {
        Self {
            zte_woe_en: true,
            zte_mld5_direct: true,
            zte_mld5_all: true,
            zte_mld5_mlo: true,
            zte_mld2: true,
            zte_mru: true,
            tune_irqs: true,
        }
    }
}

/// Complete declarative Wi-Fi 7 controller configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WifiConfig {
    pub ctrl_dir: String,
    pub hostapd_out_dir: String,
    pub state_path: String,
    pub radio_2g: RadioConfig,
    pub radio_5g: RadioConfig,
    pub mlo: MloConfig,
    pub roaming: RoamingConfig,
    pub aql: AqlBudget,
    pub woe: WoeConfig,
    pub extra_bss: Vec<ExtraBssConfig>,
}

impl Default for WifiConfig {
    fn default() -> Self {
        Self {
            ctrl_dir: DEFAULT_CTRL_DIR.to_string(),
            hostapd_out_dir: DEFAULT_HOSTAPD_DIR.to_string(),
            state_path: DEFAULT_STATE_PATH.to_string(),
            radio_2g: RadioConfig {
                enabled: true,
                band: Band::Band2G,
                ifname: "phy0.0-ap0".to_string(),
                bridge: "br-lan".to_string(),
                country: "CN".to_string(),
                channel: 6,
                width_mhz: 20,
                txpower_dbm: None,
                ssid: "ZWRT-WiFi7".to_string(),
                passphrase: "zwrt-change-me-1234".to_string(),
                encryption: EncryptionMode::SaeMixed,
                hidden: false,
                isolate: false,
                bssid: None,
                ieee80211w: 1,
                beacon_int: 100,
                dtim_period: 2,
            },
            radio_5g: RadioConfig {
                enabled: true,
                band: Band::Band5G,
                ifname: "phy0.1-ap0".to_string(),
                bridge: "br-lan".to_string(),
                country: "CN".to_string(),
                channel: 36,
                width_mhz: 160,
                txpower_dbm: None,
                ssid: "ZWRT-WiFi7".to_string(),
                passphrase: "zwrt-change-me-1234".to_string(),
                encryption: EncryptionMode::SaeMixed,
                hidden: false,
                isolate: false,
                bssid: None,
                ieee80211w: 1,
                beacon_int: 100,
                dtim_period: 2,
            },
            mlo: MloConfig {
                enabled: true,
                ifname: "zte-mld0".to_string(),
                mld_id: 0,
                mld_addr: "02:79:93:00:00:01".to_string(),
                ssid: "ZWRT-WiFi7".to_string(),
                passphrase: "zwrt-change-me-1234".to_string(),
                encryption: EncryptionMode::Wpa3Sae,
                bridge: "br-lan".to_string(),
            },
            roaming: RoamingConfig {
                ieee80211k: true,
                ieee80211v: true,
                wnm_sleep_mode: true,
                ieee80211r: true,
                mobility_domain: "4f57".to_string(),
                nas_identifier: "zwrt-g100s".to_string(),
                ft_over_ds: true,
                reassociation_deadline: 20000,
                pmk_r1_push: true,
                r0kh_peers: Vec::new(),
                r1kh_peers: Vec::new(),
            },
            aql: AqlBudget::LOWLAT,
            woe: WoeConfig::default(),
            extra_bss: Vec::new(),
        }
    }
}

/// Convert a 2.4 GHz or 5 GHz channel number to center frequency in MHz.
pub fn channel_to_freq_mhz(band: Band, ch: u16) -> Option<u32> {
    match band {
        Band::Band2G => match ch {
            1..=13 => Some(2407 + (ch as u32) * 5),
            14 => Some(2484),
            _ => None,
        },
        Band::Band5G => match ch {
            36 | 40 | 44 | 48 | 52 | 56 | 60 | 64 | 100 | 104 | 108 | 112 | 116 | 120 | 124
            | 128 | 132 | 136 | 140 | 144 | 149 | 153 | 157 | 161 | 165 => {
                Some(5000 + (ch as u32) * 5)
            }
            _ => None,
        },
    }
}

/// Convert frequency in MHz back to `(Band, channel)`.
pub fn freq_mhz_to_band_channel(freq: u32) -> Option<(Band, u16)> {
    if freq == 2484 {
        return Some((Band::Band2G, 14));
    }
    if (2412..=2472).contains(&freq) && (freq - 2407) % 5 == 0 {
        return Some((Band::Band2G, ((freq - 2407) / 5) as u16));
    }
    if (5180..=5825).contains(&freq) && (freq - 5000) % 5 == 0 {
        let ch = ((freq - 5000) / 5) as u16;
        if channel_to_freq_mhz(Band::Band5G, ch) == Some(freq) {
            return Some((Band::Band5G, ch));
        }
    }
    None
}

/// Return true if `(country, channel)` legally supports 160 MHz EHT160 operation on 5 GHz.
pub fn country_channel_supports_160mhz(country: &str, ch: u16) -> bool {
    let cc = country.trim().to_ascii_uppercase();
    // Contiguous 160 MHz blocks on 5 GHz: UNII-1+2A (36..=64) and UNII-2C (100..=128).
    // Channels 132..=144 and 149..=165 CANNOT form a valid 160 MHz block on MT7993!
    let in_low_160 = matches!(ch, 36 | 40 | 44 | 48 | 52 | 56 | 60 | 64);
    let in_high_160 = matches!(ch, 100 | 104 | 108 | 112 | 116 | 120 | 124 | 128);
    match cc.as_str() {
        // China allows 5150-5350 MHz (ch 36-64, 160 MHz) and 5725-5850 MHz (ch 149-165, max 80 MHz)
        "CN" => in_low_160,
        // US/EU/GB/DE/FR/JP/AU/TW/SG/KR/CA allow both UNII-1+2A and UNII-2C 160 MHz
        "US" | "CA" | "EU" | "GB" | "DE" | "FR" | "NL" | "JP" | "AU" | "SG" | "KR" | "TW"
        | "HK" | "00" => in_low_160 || in_high_160,
        // Unknown country code: conservatively allow only UNII-1+2A if valid
        _ => in_low_160,
    }
}

/// Return true if `(country, channel)` legally supports 80 MHz operation on 5 GHz.
pub fn country_channel_supports_80mhz(country: &str, ch: u16) -> bool {
    if ch == 165 {
        return false; // Channel 165 is 20 MHz only
    }
    let cc = country.trim().to_ascii_uppercase();
    if cc == "CN" {
        return matches!(
            ch,
            36 | 40 | 44 | 48 | 52 | 56 | 60 | 64 | 149 | 153 | 157 | 161
        );
    }
    matches!(
        ch,
        36 | 40
            | 44
            | 48
            | 52
            | 56
            | 60
            | 64
            | 100
            | 104
            | 108
            | 112
            | 116
            | 120
            | 124
            | 128
            | 132
            | 136
            | 140
            | 144
            | 149
            | 153
            | 157
            | 161
    )
}

/// Check if a 2.4 GHz channel is valid for the given ISO-3166 country code.
pub fn is_valid_2g_channel(country: &str, ch: u16) -> bool {
    let cc = country.trim().to_ascii_uppercase();
    match cc.as_str() {
        "US" | "CA" => (1..=11).contains(&ch),
        "JP" => (1..=14).contains(&ch),
        _ => (1..=13).contains(&ch),
    }
}

/// Check if a 5 GHz channel is valid for the given country code.
pub fn is_valid_5g_channel(country: &str, ch: u16) -> bool {
    let cc = country.trim().to_ascii_uppercase();
    if cc == "CN" {
        return matches!(
            ch,
            36 | 40 | 44 | 48 | 52 | 56 | 60 | 64 | 149 | 153 | 157 | 161 | 165
        );
    }
    channel_to_freq_mhz(Band::Band5G, ch).is_some()
}

/// Compute 802.11ac/ax/be `oper_centr_freq_seg0_idx` for a 5 GHz primary channel & width.
pub fn compute_5g_center_seg0(ch: u16, width: ChannelWidth) -> Option<u16> {
    match width {
        ChannelWidth::Mhz20 => Some(ch),
        ChannelWidth::Mhz40 => match ch {
            36 | 40 => Some(38),
            44 | 48 => Some(46),
            52 | 56 => Some(54),
            60 | 64 => Some(62),
            100 | 104 => Some(102),
            108 | 112 => Some(110),
            116 | 120 => Some(118),
            124 | 128 => Some(126),
            132 | 136 => Some(134),
            140 | 144 => Some(142),
            149 | 153 => Some(151),
            157 | 161 => Some(159),
            _ => None,
        },
        ChannelWidth::Mhz80 => match ch {
            36..=48 => Some(42),
            52..=64 => Some(58),
            100..=112 => Some(106),
            116..=128 => Some(122),
            132..=144 => Some(138),
            149..=161 => Some(155),
            _ => None,
        },
        ChannelWidth::Mhz160 => match ch {
            36..=64 => Some(50),
            100..=128 => Some(114),
            _ => None,
        },
    }
}

/// Validate a colon-separated MAC address (`aa:bb:cc:dd:ee:ff`) and lowercase it.
pub fn normalize_mac(s: &str) -> Option<String> {
    let t = s.trim().replace('-', ":");
    let parts: Vec<&str> = t.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = String::with_capacity(17);
    for (i, p) in parts.iter().enumerate() {
        if p.len() != 2 || !p.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        if i > 0 {
            out.push(':');
        }
        out.push_str(&p.to_ascii_lowercase());
    }
    if out == "00:00:00:00:00:00" || out == "ff:ff:ff:ff:ff:ff" {
        return None;
    }
    Some(out)
}

pub fn has_control_or_newline(s: &str) -> bool {
    s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

pub fn is_valid_ifname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

pub fn is_valid_passphrase(s: &str) -> bool {
    if has_control_or_newline(s) {
        return false;
    }
    let len = s.len();
    if (8..=63).contains(&len) {
        return true;
    }
    len == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

impl WifiConfig {
    /// Strict validation enforcing MT7993 hardware limits, 2.4 GHz <= 40 MHz hard cap,
    /// 5 GHz regulatory EHT160 rules, MLO WPA3/SAE constraints, and 802.11r FT key format.
    pub fn validate(&self) -> Result<(), Vec<String>> {
        let mut errs = Vec::new();

        validate_radio(&self.radio_2g, Band::Band2G, &mut errs);
        validate_radio(&self.radio_5g, Band::Band5G, &mut errs);

        if self.mlo.enabled {
            if !is_valid_ifname(&self.mlo.ifname) {
                errs.push(format!("mlo: invalid ifname '{}'", self.mlo.ifname));
            }
            if !is_valid_ifname(&self.mlo.bridge) {
                errs.push(format!("mlo: invalid bridge '{}'", self.mlo.bridge));
            }
            if normalize_mac(&self.mlo.mld_addr).is_none() {
                errs.push(format!("mlo: invalid mld_addr '{}'", self.mlo.mld_addr));
            }
            if self.mlo.ssid.is_empty()
                || self.mlo.ssid.len() > 32
                || has_control_or_newline(&self.mlo.ssid)
            {
                errs.push("mlo: invalid ssid (must be 1..=32 printable bytes)".to_string());
            }
            if !self.mlo.encryption.supports_mlo() {
                errs.push(format!(
                    "mlo: Wi-Fi 7 MLO requires WPA3-SAE or SAE-Mixed, got '{}'",
                    self.mlo.encryption.as_str()
                ));
            }
            if !is_valid_passphrase(&self.mlo.passphrase) {
                errs.push("mlo: passphrase must be 8..=63 chars or 64-hex PSK".to_string());
            }
            if !self.radio_2g.enabled || !self.radio_5g.enabled {
                errs.push("mlo: requires both radio_2g and radio_5g enabled".to_string());
            }
        }

        if self.roaming.ieee80211r {
            let md = self.roaming.mobility_domain.as_str();
            if md.len() != 4 || !md.bytes().all(|b| b.is_ascii_hexdigit()) {
                errs.push(format!(
                    "roaming: mobility_domain '{md}' must be exactly 4 hex digits"
                ));
            }
            if self.roaming.nas_identifier.is_empty()
                || self.roaming.nas_identifier.len() > 48
                || has_control_or_newline(&self.roaming.nas_identifier)
                || self.roaming.nas_identifier.contains(' ')
            {
                errs.push("roaming: invalid nas_identifier".to_string());
            }
            for p in &self.roaming.r0kh_peers {
                if normalize_mac(&p.mac).is_none() {
                    errs.push(format!("roaming.r0kh: invalid mac '{}'", p.mac));
                }
                if !(p.key_hex.len() == 32 || p.key_hex.len() == 64)
                    || !p.key_hex.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    errs.push(format!(
                        "roaming.r0kh: key_hex for '{}' must be 32 or 64 hex chars",
                        p.mac
                    ));
                }
            }
            for p in &self.roaming.r1kh_peers {
                if normalize_mac(&p.mac).is_none() || normalize_mac(&p.nas_or_r1kh_id).is_none() {
                    errs.push(format!(
                        "roaming.r1kh: invalid mac/r1kh_id '{}' / '{}'",
                        p.mac, p.nas_or_r1kh_id
                    ));
                }
                if !(p.key_hex.len() == 32 || p.key_hex.len() == 64)
                    || !p.key_hex.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    errs.push(format!(
                        "roaming.r1kh: key_hex for '{}' must be 32 or 64 hex chars",
                        p.mac
                    ));
                }
            }
        }

        // Validate AQL budgets
        if self.aql.threshold_us < 1000 || self.aql.threshold_us > 100_000 {
            errs.push(format!(
                "aql: threshold_us {} out of safe bounds 1000..=100000",
                self.aql.threshold_us
            ));
        }
        for (name, (lo, hi)) in [
            ("vo", self.aql.vo),
            ("vi", self.aql.vi),
            ("be", self.aql.be),
            ("bk", self.aql.bk),
        ] {
            if lo == 0 || lo > hi || hi > 50_000 {
                errs.push(format!(
                    "aql.{name}: invalid (low={lo}, high={hi}) budget in microseconds"
                ));
            }
        }

        for bss in &self.extra_bss {
            if !bss.enabled {
                continue;
            }
            if !is_valid_ifname(&bss.ifname) || !is_valid_ifname(&bss.bridge) {
                errs.push(format!("extra_bss '{}': invalid ifname/bridge", bss.ifname));
            }
            if bss.ssid.is_empty() || bss.ssid.len() > 32 || has_control_or_newline(&bss.ssid) {
                errs.push(format!("extra_bss '{}': invalid ssid", bss.ifname));
            }
            if bss.encryption != EncryptionMode::Open && !is_valid_passphrase(&bss.passphrase) {
                errs.push(format!("extra_bss '{}': invalid passphrase", bss.ifname));
            }
            if let Some(ref b) = bss.bssid {
                if normalize_mac(b).is_none() {
                    errs.push(format!("extra_bss '{}': invalid bssid '{b}'", bss.ifname));
                }
            }
        }

        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs)
        }
    }

    /// Load from explicit TOML path, `/etc/zwrt/config.toml`, OpenWrt `/etc/config/wireless`, or defaults.
    pub fn load(path_override: Option<&Path>) -> Result<Self, String> {
        if let Some(p) = path_override {
            let text = fs::read_to_string(p)
                .map_err(|e| format!("failed reading wifi config '{}': {e}", p.display()))?;
            return Self::from_toml(&text);
        }
        let toml_path = resolve_path(DEFAULT_CONFIG_PATH);
        if let Ok(text) = fs::read_to_string(&toml_path) {
            return Self::from_toml(&text);
        }
        if let Some(uci) = UciPackage::load("wireless") {
            return Ok(Self::from_uci(&uci));
        }
        Ok(Self::default())
    }

    /// Import OpenWrt `/etc/config/wireless` into `WifiConfig`.
    pub fn from_uci(pkg: &UciPackage) -> Self {
        let mut cfg = Self::default();
        for sec in pkg.sections_by_type("wifi-device") {
            let band = sec.get("band").unwrap_or("");
            let target = match band {
                "2g" => &mut cfg.radio_2g,
                "5g" => &mut cfg.radio_5g,
                _ => continue,
            };
            if let Some(cc) = sec.get("country") {
                target.country = cc.to_ascii_uppercase();
            }
            if let Some(ch) = sec.get("channel").and_then(|s| s.parse::<u16>().ok()) {
                target.channel = ch;
            }
            if let Some(ht) = sec.get("htmode") {
                if let Some(w) = parse_raw_width_mhz(ht) {
                    target.width_mhz = w;
                }
            }
            if let Some(dis) = sec.get("disabled") {
                target.enabled = dis != "1";
            }
        }

        for sec in pkg.sections_by_type("wifi-iface") {
            if sec.get("mode").unwrap_or("ap") != "ap" {
                continue;
            }
            let dev = sec.get("device").unwrap_or("");
            let is_mlo = sec.get("mlo") == Some("1");
            if is_mlo {
                cfg.mlo.enabled = true;
                if let Some(s) = sec.get("ssid") {
                    cfg.mlo.ssid = s.to_string();
                }
                if let Some(k) = sec.get("key") {
                    cfg.mlo.passphrase = k.to_string();
                }
                if let Some(e) = sec.get("encryption").and_then(EncryptionMode::parse) {
                    cfg.mlo.encryption = e;
                }
                if let Some(m) = sec.get("macaddr") {
                    cfg.mlo.mld_addr = m.to_string();
                }
                continue;
            }
            let target = if dev.ends_with('0') || dev.contains("2g") {
                &mut cfg.radio_2g
            } else {
                &mut cfg.radio_5g
            };
            if let Some(s) = sec.get("ssid") {
                target.ssid = s.to_string();
            }
            if let Some(k) = sec.get("key") {
                target.passphrase = k.to_string();
            }
            if let Some(e) = sec.get("encryption").and_then(EncryptionMode::parse) {
                target.encryption = e;
            }
            if let Some(dis) = sec.get("disabled") {
                target.enabled = dis != "1";
            }
            if sec.get("ieee80211k") == Some("1") {
                cfg.roaming.ieee80211k = true;
            }
            if sec.get("bss_transition") == Some("1") {
                cfg.roaming.ieee80211v = true;
            }
            if sec.get("ieee80211r") == Some("1") {
                cfg.roaming.ieee80211r = true;
            }
            if let Some(md) = sec.get("mobility_domain") {
                cfg.roaming.mobility_domain = md.to_string();
            }
        }
        cfg
    }

    /// Zero-dependency TOML parser for `[wifi]`, `[wifi.radio_2g]`, `[wifi.radio_5g]`,
    /// `[wifi.mlo]`, `[wifi.roaming]`, `[wifi.aql]`, `[wifi.woe]`, `[[wifi.r0kh]]`,
    /// `[[wifi.r1kh]]`, and `[[wifi.extra_bss]]`.
    pub fn from_toml(text: &str) -> Result<Self, String> {
        let mut cfg = Self::default();

        #[derive(Clone, Copy)]
        enum Sec {
            Root,
            Wifi,
            Radio2G,
            Radio5G,
            Mlo,
            Roaming,
            Aql,
            Woe,
            R0kh(usize),
            R1kh(usize),
            ExtraBss(usize),
            Other,
        }

        let mut sec = Sec::Root;

        for (lineno, raw_line) in text.lines().enumerate() {
            let line = strip_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }

            if line.starts_with("[[") && line.ends_with("]]") {
                let h = line[2..line.len() - 2].trim();
                sec = match h {
                    "wifi.r0kh" | "wifi.roaming.r0kh" => {
                        cfg.roaming.r0kh_peers.push(FtPeer {
                            mac: String::new(),
                            nas_or_r1kh_id: String::new(),
                            key_hex: String::new(),
                        });
                        Sec::R0kh(cfg.roaming.r0kh_peers.len() - 1)
                    }
                    "wifi.r1kh" | "wifi.roaming.r1kh" => {
                        cfg.roaming.r1kh_peers.push(FtPeer {
                            mac: String::new(),
                            nas_or_r1kh_id: String::new(),
                            key_hex: String::new(),
                        });
                        Sec::R1kh(cfg.roaming.r1kh_peers.len() - 1)
                    }
                    "wifi.extra_bss" | "wifi.bss" => {
                        cfg.extra_bss.push(ExtraBssConfig {
                            enabled: true,
                            band: Band::Band5G,
                            ifname: format!("phy0.1-ap{}", cfg.extra_bss.len() + 1),
                            bridge: "br-guest".to_string(),
                            ssid: "ZWRT-Guest".to_string(),
                            passphrase: String::new(),
                            encryption: EncryptionMode::Wpa2PskCcmp,
                            hidden: false,
                            isolate: true,
                            bssid: None,
                        });
                        Sec::ExtraBss(cfg.extra_bss.len() - 1)
                    }
                    _ => Sec::Other,
                };
                continue;
            }

            if line.starts_with('[') && line.ends_with(']') {
                let h = line[1..line.len() - 1].trim();
                sec = match h {
                    "wifi" => Sec::Wifi,
                    "wifi.radio_2g" | "wifi.2g" | "wifi.radio0" => Sec::Radio2G,
                    "wifi.radio_5g" | "wifi.5g" | "wifi.radio1" => Sec::Radio5G,
                    "wifi.mlo" => Sec::Mlo,
                    "wifi.roaming" => Sec::Roaming,
                    "wifi.aql" => Sec::Aql,
                    "wifi.woe" => Sec::Woe,
                    _ => Sec::Other,
                };
                continue;
            }

            let Some((raw_k, raw_v)) = line.split_once('=') else {
                return Err(format!("line {}: expected key = value", lineno + 1));
            };
            let k = raw_k.trim();
            let v = raw_v.trim();

            match sec {
                Sec::Wifi => match k {
                    "ctrl_dir" => cfg.ctrl_dir = unquote(v),
                    "hostapd_out_dir" => cfg.hostapd_out_dir = unquote(v),
                    "state_path" => cfg.state_path = unquote(v),
                    "country" => {
                        let cc = unquote(v).to_ascii_uppercase();
                        cfg.radio_2g.country = cc.clone();
                        cfg.radio_5g.country = cc;
                    }
                    _ => {}
                },
                Sec::Radio2G => apply_radio_kv_with_shared(&mut cfg, true, k, v, lineno)?,
                Sec::Radio5G => apply_radio_kv_with_shared(&mut cfg, false, k, v, lineno)?,
                Sec::Mlo => match k {
                    "enabled" => cfg.mlo.enabled = parse_bool(v, lineno)?,
                    "ifname" => cfg.mlo.ifname = unquote(v),
                    "mld_id" => cfg.mlo.mld_id = parse_u64(v, lineno)? as u8,
                    "mld_addr" => cfg.mlo.mld_addr = unquote(v),
                    "ssid" => cfg.mlo.ssid = unquote(v),
                    "passphrase" | "key" => cfg.mlo.passphrase = unquote(v),
                    "bridge" => cfg.mlo.bridge = unquote(v),
                    "encryption" => {
                        cfg.mlo.encryption = EncryptionMode::parse(&unquote(v))
                            .ok_or_else(|| format!("line {}: invalid encryption", lineno + 1))?;
                    }
                    _ => {}
                },
                Sec::Roaming => match k {
                    "ieee80211k" | "rrm" => cfg.roaming.ieee80211k = parse_bool(v, lineno)?,
                    "ieee80211v" | "bss_transition" => {
                        cfg.roaming.ieee80211v = parse_bool(v, lineno)?;
                    }
                    "wnm_sleep_mode" => cfg.roaming.wnm_sleep_mode = parse_bool(v, lineno)?,
                    "ieee80211r" | "ft" => cfg.roaming.ieee80211r = parse_bool(v, lineno)?,
                    "mobility_domain" => cfg.roaming.mobility_domain = unquote(v),
                    "nas_identifier" => cfg.roaming.nas_identifier = unquote(v),
                    "ft_over_ds" => cfg.roaming.ft_over_ds = parse_bool(v, lineno)?,
                    "reassociation_deadline" => {
                        cfg.roaming.reassociation_deadline = parse_u64(v, lineno)? as u16;
                    }
                    "pmk_r1_push" => cfg.roaming.pmk_r1_push = parse_bool(v, lineno)?,
                    _ => {}
                },
                Sec::Aql => match k {
                    "threshold_us" | "aql_threshold" => {
                        cfg.aql.threshold_us = parse_u64(v, lineno)? as u32;
                    }
                    "vo_low" => cfg.aql.vo.0 = parse_u64(v, lineno)? as u32,
                    "vo_high" => cfg.aql.vo.1 = parse_u64(v, lineno)? as u32,
                    "vi_low" => cfg.aql.vi.0 = parse_u64(v, lineno)? as u32,
                    "vi_high" => cfg.aql.vi.1 = parse_u64(v, lineno)? as u32,
                    "be_low" => cfg.aql.be.0 = parse_u64(v, lineno)? as u32,
                    "be_high" => cfg.aql.be.1 = parse_u64(v, lineno)? as u32,
                    "bk_low" => cfg.aql.bk.0 = parse_u64(v, lineno)? as u32,
                    "bk_high" => cfg.aql.bk.1 = parse_u64(v, lineno)? as u32,
                    _ => {}
                },
                Sec::Woe => match k {
                    "enabled" | "zte_woe_en" => cfg.woe.zte_woe_en = parse_bool(v, lineno)?,
                    "zte_mld5_direct" => cfg.woe.zte_mld5_direct = parse_bool(v, lineno)?,
                    "zte_mld5_all" => cfg.woe.zte_mld5_all = parse_bool(v, lineno)?,
                    "zte_mld5_mlo" => cfg.woe.zte_mld5_mlo = parse_bool(v, lineno)?,
                    "zte_mld2" => cfg.woe.zte_mld2 = parse_bool(v, lineno)?,
                    "zte_mru" => cfg.woe.zte_mru = parse_bool(v, lineno)?,
                    "tune_irqs" => cfg.woe.tune_irqs = parse_bool(v, lineno)?,
                    _ => {}
                },
                Sec::R0kh(idx) => {
                    let p = &mut cfg.roaming.r0kh_peers[idx];
                    match k {
                        "mac" => p.mac = unquote(v),
                        "nas_id" | "nas_identifier" => p.nas_or_r1kh_id = unquote(v),
                        "key" | "key_hex" => p.key_hex = unquote(v),
                        _ => {}
                    }
                }
                Sec::R1kh(idx) => {
                    let p = &mut cfg.roaming.r1kh_peers[idx];
                    match k {
                        "mac" => p.mac = unquote(v),
                        "r1kh_id" => p.nas_or_r1kh_id = unquote(v),
                        "key" | "key_hex" => p.key_hex = unquote(v),
                        _ => {}
                    }
                }
                Sec::ExtraBss(idx) => {
                    let b = &mut cfg.extra_bss[idx];
                    match k {
                        "enabled" => b.enabled = parse_bool(v, lineno)?,
                        "band" => {
                            b.band = match unquote(v).as_str() {
                                "2g" | "2.4g" => Band::Band2G,
                                _ => Band::Band5G,
                            };
                        }
                        "ifname" => b.ifname = unquote(v),
                        "bridge" => b.bridge = unquote(v),
                        "ssid" => b.ssid = unquote(v),
                        "passphrase" | "key" => b.passphrase = unquote(v),
                        "encryption" => {
                            b.encryption = EncryptionMode::parse(&unquote(v))
                                .ok_or_else(|| format!("line {}: invalid encryption", lineno + 1))?;
                        }
                        "hidden" => b.hidden = parse_bool(v, lineno)?,
                        "isolate" => b.isolate = parse_bool(v, lineno)?,
                        "bssid" => b.bssid = Some(unquote(v)),
                        _ => {}
                    }
                }
                Sec::Root | Sec::Other => {}
            }
        }

        Ok(cfg)
    }
}

fn validate_radio(r: &RadioConfig, expected_band: Band, errs: &mut Vec<String>) {
    let label = match expected_band {
        Band::Band2G => "radio_2g",
        Band::Band5G => "radio_5g",
    };
    if !r.enabled {
        return;
    }
    if r.band != expected_band {
        errs.push(format!("{label}: mismatched band"));
    }
    if !is_valid_ifname(&r.ifname) {
        errs.push(format!("{label}: invalid ifname '{}'", r.ifname));
    }
    if !is_valid_ifname(&r.bridge) {
        errs.push(format!("{label}: invalid bridge '{}'", r.bridge));
    }
    if r.country.len() != 2 || !r.country.bytes().all(|b| b.is_ascii_alphanumeric()) {
        errs.push(format!("{label}: invalid country code '{}'", r.country));
    }
    if r.ssid.is_empty() || r.ssid.len() > 32 || has_control_or_newline(&r.ssid) {
        errs.push(format!("{label}: invalid ssid"));
    }
    if r.encryption != EncryptionMode::Open && !is_valid_passphrase(&r.passphrase) {
        errs.push(format!(
            "{label}: passphrase must be 8..=63 chars or 64-hex PSK"
        ));
    }
    if let Some(ref b) = r.bssid {
        if normalize_mac(b).is_none() {
            errs.push(format!("{label}: invalid bssid '{b}'"));
        }
    }
    if r.ieee80211w > 2 {
        errs.push(format!("{label}: ieee80211w must be 0, 1, or 2"));
    }

    match expected_band {
        Band::Band2G => {
            // HARD MT7993 / 802.11 RULE: 2.4 GHz strictly capped <= 40 MHz!
            if r.width_mhz > 40 || (r.width_mhz != 20 && r.width_mhz != 40) {
                errs.push(format!(
                    "radio_2g: illegal bandwidth {} MHz (2.4 GHz is strictly capped <= 40 MHz; allowed: 20, 40)",
                    r.width_mhz
                ));
            }
            if !is_valid_2g_channel(&r.country, r.channel) {
                errs.push(format!(
                    "radio_2g: channel {} invalid for country '{}'",
                    r.channel, r.country
                ));
            }
        }
        Band::Band5G => {
            if !is_valid_5g_channel(&r.country, r.channel) {
                errs.push(format!(
                    "radio_5g: channel {} invalid for country '{}'",
                    r.channel, r.country
                ));
            }
            match r.width_mhz {
                20 => {}
                40 => {
                    if compute_5g_center_seg0(r.channel, ChannelWidth::Mhz40).is_none() {
                        errs.push(format!(
                            "radio_5g: channel {} does not support 40 MHz",
                            r.channel
                        ));
                    }
                }
                80 => {
                    if !country_channel_supports_80mhz(&r.country, r.channel) {
                        errs.push(format!(
                            "radio_5g: channel {} in '{}' does not support 80 MHz",
                            r.channel, r.country
                        ));
                    }
                }
                160 => {
                    if !country_channel_supports_160mhz(&r.country, r.channel) {
                        errs.push(format!(
                            "radio_5g: channel {} in '{}' does not support EHT160 (160 MHz)",
                            r.channel, r.country
                        ));
                    }
                }
                other => {
                    errs.push(format!(
                        "radio_5g: unsupported bandwidth {other} MHz (MT7993 BE3600 supports 20/40/80/160 MHz)"
                    ));
                }
            }
        }
    }
}

fn apply_radio_kv_with_shared(
    cfg: &mut WifiConfig,
    is_2g: bool,
    k: &str,
    v: &str,
    lineno: usize,
) -> Result<(), String> {
    // Handle `zwrt-txcfg` / `build-rootfs.sh` inline MLO, WOE, AQL, and 802.11r keys inside [wifi.radio0]/[wifi.radio1]
    match k {
        "mlo_enabled" => {
            cfg.mlo.enabled = parse_bool(v, lineno)?;
            return Ok(());
        }
        "mld_group" => {
            let g = unquote(v);
            if !g.is_empty() {
                cfg.mlo.ifname = if g.starts_with("zte-") {
                    g
                } else {
                    format!("zte-{g}")
                };
            }
            return Ok(());
        }
        "woe_enabled" => {
            cfg.woe.zte_woe_en = parse_bool(v, lineno)?;
            return Ok(());
        }
        "aql_threshold" => {
            cfg.aql.threshold_us = parse_u64(v, lineno)? as u32;
            return Ok(());
        }
        "aql_vo_low" => {
            cfg.aql.vo.0 = parse_u64(v, lineno)? as u32;
            return Ok(());
        }
        "aql_vo_high" => {
            cfg.aql.vo.1 = parse_u64(v, lineno)? as u32;
            return Ok(());
        }
        "aql_vi_low" => {
            cfg.aql.vi.0 = parse_u64(v, lineno)? as u32;
            return Ok(());
        }
        "aql_vi_high" => {
            cfg.aql.vi.1 = parse_u64(v, lineno)? as u32;
            return Ok(());
        }
        "aql_be_low" => {
            cfg.aql.be.0 = parse_u64(v, lineno)? as u32;
            return Ok(());
        }
        "aql_be_high" => {
            cfg.aql.be.1 = parse_u64(v, lineno)? as u32;
            return Ok(());
        }
        "aql_bk_low" => {
            cfg.aql.bk.0 = parse_u64(v, lineno)? as u32;
            return Ok(());
        }
        "aql_bk_high" => {
            cfg.aql.bk.1 = parse_u64(v, lineno)? as u32;
            return Ok(());
        }
        "ft_enabled" => {
            cfg.roaming.ieee80211r = parse_bool(v, lineno)?;
            return Ok(());
        }
        "mobility_domain" => {
            cfg.roaming.mobility_domain = unquote(v);
            return Ok(());
        }
        _ => {}
    }

    let r = if is_2g {
        &mut cfg.radio_2g
    } else {
        &mut cfg.radio_5g
    };
    apply_radio_kv(r, k, v, lineno)?;

    // Mirror radio SSID / passphrase / SAE-compatible encryption into MLO defaults if present
    if k == "ssid" {
        cfg.mlo.ssid = r.ssid.clone();
    } else if k == "key" || k == "passphrase" {
        cfg.mlo.passphrase = r.passphrase.clone();
    } else if k == "encryption" && r.encryption.supports_mlo() {
        cfg.mlo.encryption = r.encryption;
    }
    Ok(())
}

fn apply_radio_kv(r: &mut RadioConfig, k: &str, v: &str, lineno: usize) -> Result<(), String> {
    match k {
        "enabled" => r.enabled = parse_bool(v, lineno)?,
        "ifname" => r.ifname = unquote(v),
        "bridge" => r.bridge = unquote(v),
        "country" => r.country = unquote(v).to_ascii_uppercase(),
        "channel" => {
            let s = unquote(v);
            if s.eq_ignore_ascii_case("auto") || s == "0" {
                r.channel = match r.band {
                    Band::Band2G => 6,
                    Band::Band5G => 36,
                };
            } else {
                r.channel = parse_u64(v, lineno)? as u16;
            }
        }
        "width" | "width_mhz" | "htmode" | "bandwidth" => {
            let s = unquote(v);
            r.width_mhz = parse_raw_width_mhz(&s)
                .ok_or_else(|| format!("line {}: invalid channel width '{s}'", lineno + 1))?;
        }
        "txpower_dbm" | "txpower" => r.txpower_dbm = Some(parse_u64(v, lineno)? as u8),
        "ssid" => r.ssid = unquote(v),
        "passphrase" | "key" => r.passphrase = unquote(v),
        "encryption" => {
            r.encryption = EncryptionMode::parse(&unquote(v))
                .ok_or_else(|| format!("line {}: invalid encryption", lineno + 1))?;
        }
        "hidden" => r.hidden = parse_bool(v, lineno)?,
        "isolate" => r.isolate = parse_bool(v, lineno)?,
        "bssid" => r.bssid = Some(unquote(v)),
        "ieee80211w" => r.ieee80211w = parse_u64(v, lineno)? as u8,
        "beacon_int" => r.beacon_int = parse_u64(v, lineno)? as u16,
        "dtim_period" => r.dtim_period = parse_u64(v, lineno)? as u8,
        _ => {}
    }
    Ok(())
}

/// Extract numeric MHz from `"EHT160"`, `"HE80"`, `"HT40"`, `"80"`, `"320"`, etc.
pub fn parse_raw_width_mhz(s: &str) -> Option<u16> {
    let up = s.trim().to_ascii_uppercase();
    let stripped = up
        .strip_prefix("EHT")
        .or_else(|| up.strip_prefix("HE"))
        .or_else(|| up.strip_prefix("VHT"))
        .or_else(|| up.strip_prefix("HT"))
        .unwrap_or(&up)
        .trim_end_matches("MHZ")
        .trim_end_matches('+')
        .trim_end_matches('-');
    stripped.parse::<u16>().ok()
}

fn strip_comment(line: &str) -> &str {
    let mut in_dq = false;
    let mut in_sq = false;
    let mut esc = false;
    for (i, ch) in line.char_indices() {
        if esc {
            esc = false;
            continue;
        }
        if in_dq && ch == '\\' {
            esc = true;
            continue;
        }
        if ch == '"' && !in_sq {
            in_dq = !in_dq;
        } else if ch == '\'' && !in_dq {
            in_sq = !in_sq;
        } else if ch == '#' && !in_dq && !in_sq {
            return &line[..i];
        }
    }
    line
}

fn unquote(val: &str) -> String {
    let t = val.trim();
    if t.len() >= 2 && ((t.starts_with('"') && t.ends_with('"')) || (t.starts_with('\'') && t.ends_with('\''))) {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

fn parse_bool(val: &str, lineno: usize) -> Result<bool, String> {
    match unquote(val).to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(format!("line {}: invalid boolean '{val}'", lineno + 1)),
    }
}

fn parse_u64(val: &str, lineno: usize) -> Result<u64, String> {
    unquote(val)
        .parse::<u64>()
        .map_err(|_| format!("line {}: invalid integer '{val}'", lineno + 1))
}
