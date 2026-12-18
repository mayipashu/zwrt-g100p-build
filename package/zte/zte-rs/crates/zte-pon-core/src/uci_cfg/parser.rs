// SPDX-License-Identifier: GPL-2.0-only
//! Pure UCI PON configuration parser, factory cache parser/serializer,
//! `/proc/mtd` lookup parser, and model/hw_ver derivation helpers.

use crate::crypto::hex_to_bytes;
use crate::types::{
    ik_mode_from_str, mode_from_str, mode_to_str, parse_mac_str, parse_sn_8b, tx_mode_from_str,
    EnhPskSrc, EnhRowMode, FactoryInfo, UciCfg,
};
use zte_sys::uapi_pon::ZTE_PON_MODE_GPON;

fn trunc_bytes(s: &str, max_bytes: usize) -> String {
    let bytes = s.as_bytes();
    let mut n = bytes.len().min(max_bytes);
    while n > 0 && !s.is_char_boundary(n) {
        n -= 1;
    }
    s[..n].to_string()
}

pub fn is_enh_mode_token(val: &str) -> bool {
    if val.is_empty() {
        return false;
    }
    val.eq_ignore_ascii_case("auto")
        || val.eq_ignore_ascii_case("zte")
        || val.eq_ignore_ascii_case("itu")
        || val.eq_ignore_ascii_case("itu16")
        || val.eq_ignore_ascii_case("itu-cmac")
        || val.eq_ignore_ascii_case("itu_cmac")
        || val.eq_ignore_ascii_case("itu-aes-cmac")
        || val.eq_ignore_ascii_case("zte17")
        || val.eq_ignore_ascii_case("itu-hmac-sha256")
        || val.eq_ignore_ascii_case("itu_hmac_sha256")
        || val.eq_ignore_ascii_case("hmac-sha256")
        || val.eq_ignore_ascii_case("hmac_sha256")
        || val.eq_ignore_ascii_case("hmac")
        || val.eq_ignore_ascii_case("sha256")
        || matches!(val, "0" | "1" | "2" | "3")
}

pub fn parse_enh_mode_opt(cfg: &mut UciCfg, val: &str) {
    if val.is_empty() {
        return;
    }
    if val.eq_ignore_ascii_case("auto") || val == "2" {
        cfg.enh_row_mode = EnhRowMode::Auto;
    } else if val.eq_ignore_ascii_case("itu-hmac-sha256")
        || val.eq_ignore_ascii_case("itu_hmac_sha256")
        || val.eq_ignore_ascii_case("hmac-sha256")
        || val.eq_ignore_ascii_case("hmac_sha256")
        || val.eq_ignore_ascii_case("hmac")
        || val.eq_ignore_ascii_case("sha256")
        || val == "3"
    {
        cfg.enh_row_mode = EnhRowMode::ItuHmacSha256;
    } else if val.eq_ignore_ascii_case("itu")
        || val.eq_ignore_ascii_case("itu16")
        || val.eq_ignore_ascii_case("itu-cmac")
        || val.eq_ignore_ascii_case("itu_cmac")
        || val.eq_ignore_ascii_case("itu-aes-cmac")
        || val == "1"
    {
        cfg.enh_row_mode = EnhRowMode::Itu16;
    } else {
        cfg.enh_row_mode = EnhRowMode::Zte17;
    }
}

pub fn parse_enh_psk_opt(cfg: &mut UciCfg, val: &str) {
    if val.is_empty() {
        return;
    }
    if val.eq_ignore_ascii_case("zero") || val.eq_ignore_ascii_case("zeros") {
        cfg.enh_psk_src = EnhPskSrc::Zero;
        cfg.enh_psk_invalid = false;
    } else if val.eq_ignore_ascii_case("sn_sn")
        || val.eq_ignore_ascii_case("sn")
        || val.eq_ignore_ascii_case("sn_concat")
        || val.eq_ignore_ascii_case("auto")
    {
        cfg.enh_psk_src = EnhPskSrc::SnSn;
        cfg.enh_psk_invalid = false;
    } else if hex_to_bytes(val, &mut cfg.enh_custom_psk) {
        cfg.enh_psk_src = EnhPskSrc::Custom;
        cfg.enh_psk_invalid = false;
    } else {
        cfg.enh_psk_invalid = true;
    }
}

fn parse_u32_radix_auto(s: &str) -> Option<u32> {
    let trimmed = s.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()
    } else if trimmed.starts_with('0') && trimmed.len() > 1 {
        u32::from_str_radix(&trimmed[1..], 8).ok()
    } else {
        trimmed.parse::<u32>().ok()
    }
}

pub fn apply_common_pon_opt(cfg: &mut UciCfg, key: &str, val: &str, only_if_empty: bool) {
    match key {
        "enabled" => {
            cfg.enabled = val != "0";
        }
        "mode" if !val.is_empty() && (!only_if_empty || cfg.mode_str.is_empty()) => {
            cfg.mode_str = trunc_bytes(val, 23);
            cfg.pon_mode = mode_from_str(val);
        }
        "device" | "netdev" | "pon_netdev" if !val.is_empty() => {
            cfg.netdev = trunc_bytes(val, 15);
        }
        "serial_number" | "sn" if !val.is_empty() && (!only_if_empty || cfg.sn.is_empty()) => {
            cfg.sn = trunc_bytes(val, 19);
        }
        "macaddr" | "pon_mac" if !val.is_empty() && (!only_if_empty || !cfg.pon_mac_set) => {
            if let Some(mac) = parse_mac_str(val) {
                cfg.pon_mac_bytes = mac;
                cfg.pon_mac = format!(
                    "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                    mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
                );
                cfg.pon_mac_set = true;
                cfg.pon_mac_invalid = false;
            } else {
                cfg.pon_mac_invalid = true;
            }
        }
        "registration_id" | "regid"
            if !val.is_empty() && (!only_if_empty || cfg.regid.is_empty()) =>
        {
            cfg.regid = trunc_bytes(val, 75);
        }
        "loid" if !val.is_empty() && (!only_if_empty || cfg.loid.is_empty()) => {
            cfg.loid = trunc_bytes(val, 27);
        }
        "loid_password" | "loid_passwd"
            if !val.is_empty() && (!only_if_empty || cfg.loid_passwd.is_empty()) =>
        {
            cfg.loid_passwd = trunc_bytes(val, 15);
        }
        "omci_tx_mode" if !val.is_empty() && (!only_if_empty || !cfg.omci_tx_mode_set) => {
            cfg.omci_tx_mode = tx_mode_from_str(val);
            cfg.omci_tx_mode_set = true;
        }
        "omci_ik_mode" if !val.is_empty() && (!only_if_empty || !cfg.omci_ik_mode_set) => {
            cfg.omci_ik_mode = ik_mode_from_str(val);
            cfg.omci_ik_mode_set = true;
        }
        "vendor_id" if !val.is_empty() && (!only_if_empty || cfg.vendor_id.is_empty()) => {
            cfg.vendor_id = trunc_bytes(val, 7);
        }
        "equipment_id" if !val.is_empty() && (!only_if_empty || cfg.equipment_id.is_empty()) => {
            cfg.equipment_id = trunc_bytes(val, 23);
        }
        "onu_model" | "short_model"
            if !val.is_empty() && (!only_if_empty || cfg.onu_model.is_empty()) =>
        {
            cfg.onu_model = trunc_bytes(val, 7);
        }
        "hardware_version" if !val.is_empty() && (!only_if_empty || cfg.hw_ver.is_empty()) => {
            cfg.hw_ver = trunc_bytes(val, 15);
        }
        "software_version" if !val.is_empty() => {
            if !cfg.sw_ver_a_explicit {
                cfg.sw_ver_a = trunc_bytes(val, 15);
            }
            if !cfg.sw_ver_b_explicit {
                cfg.sw_ver_b = trunc_bytes(val, 15);
            }
        }
        "software_version_a" | "sw_ver_a" if !val.is_empty() => {
            cfg.sw_ver_a = trunc_bytes(val, 15);
            cfg.sw_ver_a_explicit = true;
        }
        "software_version_b" | "sw_ver_b" if !val.is_empty() => {
            cfg.sw_ver_b = trunc_bytes(val, 15);
            cfg.sw_ver_b_explicit = true;
        }
        "i2c_bus" if !val.is_empty() => {
            if let Ok(b) = val.parse::<i32>() {
                if (0..=15).contains(&b) {
                    cfg.i2c_bus = b;
                }
            }
        }
        "operator_id" if !val.is_empty() => {
            cfg.operator_id = trunc_bytes(val, 7);
        }
        "omcc_version" if !val.is_empty() && (!only_if_empty || !cfg.omcc_ver_explicit) => {
            if let Some(v) = parse_u32_radix_auto(val) {
                if (0x80..=0xff).contains(&v) {
                    cfg.omcc_ver = v as u8;
                    cfg.omcc_ver_explicit = true;
                }
            }
        }
        "disable_enhanced_security" if !val.is_empty() => {
            cfg.enh_sec_enable = val != "1";
        }
        "enh_sec_enable" if !val.is_empty() => {
            cfg.enh_sec_enable = val != "0";
        }
        "enh_sec_mode" | "enh_psk_mode" if !val.is_empty() => {
            if is_enh_mode_token(val) {
                parse_enh_mode_opt(cfg, val);
            } else {
                parse_enh_psk_opt(cfg, val);
            }
        }
        "enh_sec_psk" | "enh_custom_psk" if !val.is_empty() => {
            parse_enh_psk_opt(cfg, val);
        }
        "oam_operator" | "operator" | "profile" | "oam_profile" if !val.is_empty() => {
            cfg.oam_profile = trunc_bytes(val, 15);
        }
        "epon_auth_mode" | "auth_mode" if !val.is_empty() => {
            if val.eq_ignore_ascii_case("mac")
                || val.eq_ignore_ascii_case("mac_only")
                || val.eq_ignore_ascii_case("mac-only")
                || val.eq_ignore_ascii_case("none")
            {
                cfg.epon_auth_mode = String::from("mac");
            } else if val.eq_ignore_ascii_case("loid") {
                cfg.epon_auth_mode = String::from("loid");
            } else {
                cfg.epon_auth_mode = String::from("auto");
            }
        }
        "ctc_oui" if !val.is_empty() => {
            let mut oui = [0u8; 3];
            if hex_to_bytes(val, &mut oui) {
                cfg.ctc_oui = oui;
            }
        }
        "ge_ports" if !val.is_empty() => {
            if let Ok(gp) = val.parse::<u32>() {
                if (1..=8).contains(&gp) {
                    cfg.ge_ports = gp as u8;
                }
            }
        }
        _ => {}
    }
}

pub fn apply_uci_option(
    cfg: &mut UciCfg,
    sec_type: &str,
    sec_name: &str,
    key: &str,
    val: &str,
    is_legacy_zte: bool,
) {
    if is_legacy_zte {
        if sec_type == "pon" || sec_name == "pon" {
            apply_common_pon_opt(cfg, key, val, true);
        }
        return;
    }

    if matches!(sec_type, "pon" | "line" | "omci" | "oam")
        || matches!(
            sec_name,
            "main" | "omci" | "oam" | "line0" | "line0_omci" | "line0_oam"
        )
    {
        apply_common_pon_opt(cfg, key, val, false);
    }
}

fn next_uci_token<'a>(cursor: &mut &'a str) -> String {
    let trimmed = cursor.trim_start_matches(|c: char| c.is_ascii_whitespace());
    *cursor = trimmed;
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() || bytes[0] == b'#' {
        return String::new();
    }
    let mut i = 0usize;
    let mut quote = 0u8;
    if bytes[0] == b'\'' || bytes[0] == b'"' {
        quote = bytes[0];
        i = 1;
    }
    let mut out = String::new();
    while i < bytes.len() {
        let b = bytes[i];
        if quote != 0 {
            if b == quote {
                i += 1;
                break;
            }
            if b == b'\\' && i + 1 < bytes.len() {
                i += 1;
            }
        } else if b.is_ascii_whitespace() || b == b'#' {
            break;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    *cursor = &trimmed[i..];
    out
}

/// Parses raw UCI config text (either `/etc/config/pon` or legacy `/etc/config/zte-pon`)
/// directly into `cfg`.
pub fn parse_uci_text(text: &str, cfg: &mut UciCfg, is_legacy_zte: bool) {
    let mut sec_type = String::new();
    let mut sec_name = String::new();

    for line in text.lines() {
        let mut cur = line;
        let kw = next_uci_token(&mut cur);
        if kw.is_empty() {
            continue;
        }
        if kw == "config" {
            sec_type = next_uci_token(&mut cur);
            sec_name = next_uci_token(&mut cur);
        } else if kw == "option" {
            let k = next_uci_token(&mut cur);
            let v = next_uci_token(&mut cur);
            if !k.is_empty() {
                apply_uci_option(cfg, &sec_type, &sec_name, &k, &v, is_legacy_zte);
            }
        }
    }
}

/// Derives short model ID (word after last space, or full model, or `ZX279133-ONU`).
pub fn derive_model_short_id(model: Option<&str>, max_len: usize) -> String {
    let m = match model {
        Some(s) if !s.is_empty() => s,
        _ => return trunc_bytes("ZX279133-ONU", max_len),
    };
    if let Some(idx) = m.rfind(' ') {
        let tail = &m[idx + 1..];
        if !tail.is_empty() {
            return trunc_bytes(tail, max_len);
        }
    }
    trunc_bytes(m, max_len)
}

/// Derives fallback hardware version from model suffix (e.g. `F7005MV3` -> `V3.0`).
pub fn derive_hw_ver_from_model(model: &str) -> Option<String> {
    let bytes = model.as_bytes();
    if bytes.len() < 2 {
        return None;
    }
    let mut p = bytes.len();
    while p > 0 && bytes[p - 1].is_ascii_digit() {
        p -= 1;
    }
    if p > 0 && p < bytes.len() && (bytes[p - 1] == b'V' || bytes[p - 1] == b'v') {
        Some(format!("V{}.0", &model[p..]))
    } else {
        None
    }
}

/// Finalizes defaults on `cfg` after reading UCI files, matching `zte_load_uci_cfg`.
pub fn finalize_uci_cfg(
    cfg: &mut UciCfg,
    fac: Option<&FactoryInfo>,
    detected_dev: Option<&str>,
    netdev_exists: impl Fn(&str) -> bool,
) {
    if cfg.mode_str.is_empty() {
        cfg.mode_str = mode_to_str(cfg.pon_mode).to_string();
    }

    if cfg.netdev.is_empty() || cfg.netdev == "line0" || cfg.netdev == "omci0" {
        cfg.netdev = detected_dev
            .filter(|s| !s.is_empty())
            .unwrap_or("pon")
            .to_string();
    } else if let Some(det) = detected_dev.filter(|s| !s.is_empty()) {
        if cfg.netdev != det && !netdev_exists(&cfg.netdev) {
            cfg.netdev = det.to_string();
        }
    }

    // Only provide hardware identity defaults (SN / hw_ver / model) when UCI
    // leaves them empty. Never backfill factory RegID/LOID/LOID password.
    if let Some(f) = fac.filter(|f| f.valid) {
        if cfg.sn.is_empty() {
            if zte_sys::pon::valid_sn(&f.sn) && parse_sn_8b(&f.sn).is_some() {
                cfg.sn.clone_from(&f.sn);
            } else if f.invalid_sn || !f.sn.is_empty() {
                eprintln!("zte-pon: {}", zte_sys::pon::SN_DIAGNOSTIC);
            }
        }
        if cfg.hw_ver.is_empty() && !f.hw_ver.is_empty() {
            cfg.hw_ver = trunc_bytes(&f.hw_ver, 14);
        }
    }
    if cfg.hw_ver.is_empty() {
        cfg.hw_ver = String::from("V1.1");
    }

    let sn_parsed = parse_sn_8b(&cfg.sn);
    if let Some(sn8) = sn_parsed {
        cfg.sn_bytes = sn8;
    }

    if cfg.vendor_id.is_empty() {
        if let Some(sn8) = sn_parsed.filter(|b| b[0..4].iter().all(|c| c.is_ascii_alphanumeric())) {
            cfg.vendor_id = String::from_utf8_lossy(&sn8[0..4]).into_owned();
        } else if let Some(f) = fac.filter(|f| !f.vendor_id.is_empty()) {
            cfg.vendor_id = trunc_bytes(&f.vendor_id, 4);
        } else {
            cfg.vendor_id = String::from("ZTEG");
        }
    }

    if cfg.equipment_id.is_empty() {
        cfg.equipment_id = derive_model_short_id(fac.map(|f| f.model.as_str()), 23);
    }

    if sn_parsed.is_none() {
        cfg.sn_bytes = [0u8; 8];
        let vb = cfg.vendor_id.as_bytes();
        let n = vb.len().min(4);
        cfg.sn_bytes[..n].copy_from_slice(&vb[..n]);
    }

    if !cfg.omcc_ver_explicit {
        cfg.omcc_ver = if cfg.pon_mode == ZTE_PON_MODE_GPON {
            0xa0
        } else {
            0xb4
        };
    }
}

/// Parses `/proc/mtd` text and returns `(dev_path, mtd_idx)` for `part_name`.
pub fn parse_mtd_proc_text(text: &str, part_name: &str) -> Option<(String, String)> {
    for line in text.lines() {
        if !line.starts_with("mtd") {
            continue;
        }
        let colon = line.find(':')?;
        let rest = &line[colon..];
        let q1 = rest.find('"')?;
        let after_q1 = &rest[q1 + 1..];
        let q2 = after_q1.find('"')?;
        let name = &after_q1[..q2];
        if name == part_name {
            let idx = line[..colon].to_string();
            let dev = format!("/dev/{idx}");
            return Some((dev, idx));
        }
    }
    None
}

/// Parses `/tmp/zte-pon-factory` cache key=value text.
pub fn parse_factory_cache_str(text: &str) -> Option<FactoryInfo> {
    let mut out = FactoryInfo::default();

    for raw in text.lines() {
        let line = raw.trim_end_matches(['\r', '\n']);
        let (k, v) = match line.split_once('=') {
            Some(pair) => pair,
            None => continue,
        };
        match k {
            "factory_param_part" => out.param_part = trunc_bytes(v, 31),
            "factory_model" => out.model = trunc_bytes(v, 63),
            "factory_hw_ver" => out.hw_ver = trunc_bytes(v, 31),
            "factory_sn" => out.sn = v.to_string(),
            "factory_sn_invalid" => out.invalid_sn = v == "1",
            "factory_vendor_id" => out.vendor_id = trunc_bytes(v, 7),
            "factory_vssn" => out.vssn = trunc_bytes(v, 15),
            "factory_regid" => out.regid = trunc_bytes(v, 79),
            "factory_loid" => out.loid = trunc_bytes(v, 31),
            "factory_loid_password" => out.loid_passwd = trunc_bytes(v, 23),
            "factory_mac" => out.mac = trunc_bytes(v, 23),
            _ => {}
        }
    }

    super::paramtag::resolve_factory_sn(&mut out);
    if !out.sn.is_empty() || out.invalid_sn || !out.mac.is_empty() {
        out.valid = true;
        Some(out)
    } else {
        None
    }
}

/// Formats `FactoryInfo` to the exact `/tmp/zte-pon-factory` cache file layout.
pub fn format_factory_cache(info: &FactoryInfo) -> String {
    format!(
        "factory_param_part={}\n\
         factory_model={}\n\
         factory_hw_ver={}\n\
         factory_sn={}\n\
         factory_sn_invalid={}\n\
         factory_vendor_id={}\n\
         factory_vssn={}\n\
         factory_regid={}\n\
         factory_loid={}\n\
         factory_loid_password={}\n\
         factory_mac={}\n",
        info.param_part,
        info.model,
        info.hw_ver,
        info.sn,
        u8::from(info.invalid_sn),
        info.vendor_id,
        info.vssn,
        info.regid,
        info.loid,
        info.loid_passwd,
        info.mac
    )
}
