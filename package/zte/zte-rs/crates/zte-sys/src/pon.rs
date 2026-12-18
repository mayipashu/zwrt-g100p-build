// SPDX-License-Identifier: GPL-2.0-only
//! Common PON policy for the configuration, management and calibration applets.

use crate::uapi_pon::{
    ZTE_PON_MODE_10GEPON_ASYM, ZTE_PON_MODE_10GEPON_SYM, ZTE_PON_MODE_EPON, ZTE_PON_MODE_GPON,
    ZTE_PON_MODE_XGPON, ZTE_PON_MODE_XGSPON,
};
use std::fs;
use std::path::Path;

pub const SN_DIAGNOSTIC: &str = "PON SN 格式无效，设备标识不能代替 PON SN。请在 光猫管理 -> 光猫配置 -> 基础接入与认证 填写 12 位（4 位 ASCII 字母或数字 + 8 位十六进制）或 16 位纯十六进制的 PON SN。";

/// The kernel accepts only these two wire formats, without separators or prefixes.
pub fn valid_sn(s: &str) -> bool {
    let b = s.as_bytes();
    match b.len() {
        12 => {
            b[..4].iter().all(u8::is_ascii_alphanumeric) && b[4..].iter().all(u8::is_ascii_hexdigit)
        }
        16 => b.iter().all(u8::is_ascii_hexdigit),
        _ => false,
    }
}

/// NUL padding is normal, but removing a malformed byte can turn a DeviceID into an SN.
pub fn identity_tag(value: &[u8]) -> String {
    let raw = value.split(|&b| b == 0).next().unwrap_or_default();
    if raw.iter().all(u8::is_ascii_graphic) && value[raw.len()..].iter().all(|&b| b == 0) {
        String::from_utf8_lossy(raw).into_owned()
    } else {
        // Retain a nonempty, unparseable marker for diagnostics, never the invalid bytes.
        String::from("?")
    }
}

/// Ignore OEM placeholder vendor/VSSN tags; never shorten a barcode into a serial.
pub fn valid_sn12(s: &str) -> bool {
    s.len() == 12
        && valid_sn(s)
        && !s[..4].eq_ignore_ascii_case("RCOM")
        && &s[4..] != "00000000"
        && !s[4..].eq_ignore_ascii_case("FFFFFFFF")
}

pub fn factory_sn(tag: &str, vendor: &str, vssn: &str) -> Option<String> {
    if valid_sn12(tag) || (tag.len() == 16 && valid_sn(tag)) {
        return Some(tag.to_owned());
    }
    if vendor.len() == 4 && vssn.len() == 8 {
        let combined = format!("{vendor}{vssn}");
        if valid_sn12(&combined) {
            return Some(combined);
        }
    }
    None
}

pub fn parse_mode(raw: &str) -> Option<u8> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "0" | "epon" | "epon-1g" | "1gepon" => Some(ZTE_PON_MODE_EPON),
        "1" | "10gepon" | "10gepon_asym" | "10gepon-asym" | "epon-10g" | "xepon" => {
            Some(ZTE_PON_MODE_10GEPON_ASYM)
        }
        "4" | "10gepon_sym" | "10gepon-sym" | "10g-epon" => Some(ZTE_PON_MODE_10GEPON_SYM),
        "6" | "gpon" | "2.5g-gpon" => Some(ZTE_PON_MODE_GPON),
        "7" | "xgpon" | "xg-pon" | "10gpon" => Some(ZTE_PON_MODE_XGPON),
        "8" | "xgspon" | "xgs-pon" => Some(ZTE_PON_MODE_XGSPON),
        _ => None,
    }
}

pub fn mode_name(mode: u8) -> &'static str {
    match mode {
        ZTE_PON_MODE_EPON => "epon",
        ZTE_PON_MODE_10GEPON_ASYM => "10gepon_asym",
        ZTE_PON_MODE_10GEPON_SYM => "10gepon_sym",
        ZTE_PON_MODE_GPON => "gpon",
        ZTE_PON_MODE_XGPON => "xgpon",
        ZTE_PON_MODE_XGSPON => "xgspon",
        _ => "unknown",
    }
}

pub fn is_n6(dt_compatible: &Path) -> bool {
    fs::read(dt_compatible)
        .is_ok_and(|bytes| bytes.split(|&b| b == 0).next() == Some(b"zte,g100p-17n6".as_slice()))
}

/// Match the physical optical controller before falling back to its DT alias.
/// Never treat a GPIO expander bus as a BOSA just because it enumerated first.
pub fn optical_i2c_bus(devices: &Path) -> Option<i32> {
    let mut best = None;
    for entry in fs::read_dir(devices).ok()?.flatten() {
        let Some(idx) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.strip_prefix("i2c-"))
            .and_then(|s| s.parse::<i32>().ok())
            .filter(|&i| i >= 0)
        else {
            continue;
        };
        let path = entry.path();
        let name = fs::read_to_string(path.join("name"))
            .unwrap_or_default()
            .to_ascii_lowercase();
        let node = fs::read_link(path.join("of_node")).unwrap_or_default();
        let node = node.to_string_lossy();
        if name.contains("14f04000")
            || node.ends_with("i2c@14f04000")
            || name.contains("pca9535")
            || node.contains("pca9535")
            || ["0021", "0022"]
                .iter()
                .any(|addr| devices.join(format!("{idx}-{addr}")).exists())
            || (name.contains("gpio") && !name.contains("pon"))
        {
            continue;
        }
        let rank = if name.contains("14f03000") || node.ends_with("i2c@14f03000") {
            0
        } else if idx == 0 {
            1
        } else if name.contains("pon") {
            2
        } else {
            continue;
        };
        best = Some(best.map_or((rank, idx), |prev: (i32, i32)| prev.min((rank, idx))));
    }
    best.map(|(_, bus)| bus)
}

/// Only these GN28L96 factory profiles are evidenced on the N6. "gpon" is XG-PON.
pub fn gn28l96_profile(mode: u8) -> Option<(&'static str, &'static [u8])> {
    match mode {
        ZTE_PON_MODE_10GEPON_SYM => Some(("bob_GN28L96_epons.bin", b"XESPON")),
        ZTE_PON_MODE_XGSPON => Some(("bob_GN28L96_gpons.bin", b"XGSPON")),
        ZTE_PON_MODE_XGPON => Some(("bob_GN28L96_gpon.bin", b"XGPON")),
        _ => None,
    }
}

/// Caller verifies CRC32 over the first 1024 bytes before programming.
/// A recognized embedded label must agree with the selected filename, even if renamed.
pub fn gn28l96_matches(path: &str, data: &[u8], mode: u8, n6: bool) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    if data.len() != 1028 {
        return false;
    }
    let Some((file, label)) = gn28l96_profile(mode).or_else(|| {
        if !n6 && matches!(mode, ZTE_PON_MODE_EPON | ZTE_PON_MODE_10GEPON_ASYM) {
            Some(("bob_GN28L96_epon.bin", b"XEPON".as_slice()))
        } else {
            None
        }
    }) else {
        return false;
    };
    if !name.eq_ignore_ascii_case(file) {
        return false;
    }
    let a0 = &data[..256];
    if n6
        && (!a0.windows(label.len()).any(|w| w == label) || !a0.windows(7).any(|w| w == b"GN28L96"))
    {
        return false;
    }
    if a0[0x28..].starts_with(b"GN") && !a0[0x28..].starts_with(b"GN28L96") {
        return false;
    }
    [b"XESPON".as_slice(), b"XGSPON", b"XGPON", b"XEPON"]
        .iter()
        .all(|&other| label == other || !a0.windows(other.len()).any(|window| window == other))
}

pub fn binary_profile_matches(path: &str, data: &[u8], mode: u8, n6: bool, is_l95: bool) -> bool {
    if !is_l95 {
        return gn28l96_matches(path, data, mode, n6);
    }
    // Retain legacy GN28L95 untagged and 1024-byte sources, never on the N6.
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    if n6 || name.contains("gn28l96") || data.get(0x28..0x2f) == Some(b"GN28L96") {
        return false;
    }
    if name.ends_with("_epon.bin") {
        return matches!(mode, ZTE_PON_MODE_EPON | ZTE_PON_MODE_10GEPON_ASYM);
    }
    if name.ends_with("_gpon.bin") {
        return matches!(mode, ZTE_PON_MODE_GPON | ZTE_PON_MODE_XGPON);
    }
    !name.ends_with("_epons.bin") && !name.ends_with("_gpons.bin")
}
