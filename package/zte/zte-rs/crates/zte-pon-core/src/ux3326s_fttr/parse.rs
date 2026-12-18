// SPDX-License-Identifier: GPL-2.0-only
//! Pure ZX279201 Mini-OLT sysfs/SPI/state parsers and exact JSON serializer
//! (100% parity with `ux3326s_fttr.c` and `tests/pon/links.c`).

use crate::crypto::bytes_to_hex;
use crate::ux3326s_fttr::{FttrStatus, Ux3326sState, Zx201State};
use zte_sys::json::JsonWriter;
use zte_sys::uapi_shm::{
    ZTE_FTTR_CDR_LOCKED, ZTE_FTTR_ENABLED, ZTE_FTTR_GPON_VALID, ZTE_FTTR_PLL_LOCKED,
    ZTE_FTTR_READY_VALID, ZTE_FTTR_RX_LOS, ZTE_FTTR_SERDES_VALID, ZTE_FTTR_TX_VALID,
    ZTE_FTTR_UDBR_DONE, ZTE_FTTR_URXR_DONE,
};

/// Parses an unsigned 32-bit integer in decimal, `0x`/`0X` hex, or `0` octal.
/// Rejects negative numbers, empty strings, leading/trailing garbage, and overflow.
pub fn parse_u32_auto(s: &str) -> Option<u32> {
    if s.is_empty() || s.starts_with('-') || s.starts_with('+') {
        return None;
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if hex.is_empty() {
            return None;
        }
        u32::from_str_radix(hex, 16).ok()
    } else if s.starts_with('0') && s.len() > 1 {
        u32::from_str_radix(&s[1..], 8).ok()
    } else {
        s.parse::<u32>().ok()
    }
}

fn parse_bit_kv(tok: &str, expected_key: &str) -> Option<bool> {
    let (k, v) = tok.split_once('=')?;
    if k != expected_key {
        return None;
    }
    match v {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

/// Strictly parses `miniolt_serdes` snapshot:
/// `enabled=[01] pll_locked=[01] rx_los=[01] cdr_locked=[01]` with no extra tokens.
pub fn parse_serdes_snapshot(text: &str) -> Option<u16> {
    let mut it = text.split_ascii_whitespace();
    let en = parse_bit_kv(it.next()?, "enabled")?;
    let pll = parse_bit_kv(it.next()?, "pll_locked")?;
    let los = parse_bit_kv(it.next()?, "rx_los")?;
    let cdr = parse_bit_kv(it.next()?, "cdr_locked")?;
    if it.next().is_some() {
        return None;
    }
    let mut flags = ZTE_FTTR_SERDES_VALID;
    if en {
        flags |= ZTE_FTTR_ENABLED;
    }
    if pll {
        flags |= ZTE_FTTR_PLL_LOCKED;
    }
    if los {
        flags |= ZTE_FTTR_RX_LOS;
    }
    if cdr {
        flags |= ZTE_FTTR_CDR_LOCKED;
    }
    Some(flags)
}

/// Strictly parses `miniolt_gpon` snapshot:
/// `urxr_init_done=[01] udbr_init_done=[01]` with no extra tokens.
pub fn parse_gpon_snapshot(text: &str) -> Option<u16> {
    let mut it = text.split_ascii_whitespace();
    let urxr = parse_bit_kv(it.next()?, "urxr_init_done")?;
    let udbr = parse_bit_kv(it.next()?, "udbr_init_done")?;
    if it.next().is_some() {
        return None;
    }
    let mut flags = ZTE_FTTR_GPON_VALID;
    if urxr {
        flags |= ZTE_FTTR_URXR_DONE;
    }
    if udbr {
        flags |= ZTE_FTTR_UDBR_DONE;
    }
    Some(flags)
}

/// Parses `zx279201_fttr` / `fttr_status` key=value text into `Zx201State`.
pub fn parse_fttr_kv_text(text: &str, out: &mut Zx201State) -> bool {
    let mut parsed_any = false;
    for line in text.lines() {
        for tok in line.split([' ', '\t']) {
            if tok.is_empty() {
                continue;
            }
            let (k, v) = match tok.split_once('=') {
                Some(p) => p,
                None => continue,
            };
            if k == "uid" {
                out.uid = v.chars().take(31).collect();
                parsed_any = true;
            } else if let Some(uval) = parse_u32_auto(v) {
                match k {
                    "ready" if uval <= 1 => {
                        out.flags |= ZTE_FTTR_READY_VALID;
                        out.ready = uval != 0;
                        parsed_any = true;
                    }
                    "chip_id" => {
                        out.chip_id = uval;
                        parsed_any = true;
                    }
                    "miniolt_status" => out.miniolt_status = uval,
                    "init_sta" => out.init_sta = uval,
                    "optical_state" => out.optical_state = uval,
                    "serdes_rst" => out.serdes_rst = uval,
                    "pon_abs" => out.pon_abs = uval != 0,
                    "bob_reset_n" => out.bob_reset_n = uval != 0,
                    "tx_disable" if uval <= 1 => {
                        out.flags |= ZTE_FTTR_TX_VALID;
                        out.tx_disable = uval != 0;
                    }
                    "fttr_ctrl_en" => out.fttr_ctrl_en = uval != 0,
                    "pon_serdes_mode" => out.pon_serdes_mode = uval,
                    "serdes_pll" => out.serdes_pll = uval,
                    "serdes_rxlos" => out.serdes_rxlos = uval,
                    "die_temp_efuse" => out.die_temp_efuse = uval,
                    "die_temp_raw" => out.die_temp_raw = uval,
                    _ => {}
                }
            }
        }
    }
    parsed_any
}

/// Parses a `zx279201_fttr` sysfs text body into a fresh `Zx201State`
/// (with fail-safe `tx_disable = true` default).
pub fn parse_sysfs_text(text: &str) -> Option<Zx201State> {
    let mut st = Zx201State {
        tx_disable: true, // fail-safe default: laser OFF
        ..Default::default()
    };
    let parsed_any = parse_fttr_kv_text(text, &mut st);
    st.present = parsed_any && (st.ready || st.chip_id != 0);
    if st.present {
        Some(st)
    } else {
        None
    }
}

/// Parses `/var/run/zte-fttr-calib.state` key=value text into `Ux3326sState`.
pub fn parse_calib_state_text(text: &str, bosa: &mut Ux3326sState) {
    for raw in text.lines() {
        let line = raw.trim_end_matches(['\r', '\n']);
        let (k, v) = match line.split_once('=') {
            Some(p) => p,
            None => continue,
        };
        match k {
            "calib_status" => bosa.calib_status = v.chars().take(23).collect(),
            "calib_part" => bosa.calib_part = v.chars().take(23).collect(),
            "calib_bytes" => {
                if let Some(n) = parse_u32_auto(v) {
                    bosa.calib_bytes = n;
                }
            }
            "chip" if !v.is_empty() => bosa.chip = v.chars().take(15).collect(),
            _ => {}
        }
    }
}

/// Parses `/var/run/zte-miniolt/state.json` (lightweight zero-dep extraction matching C).
pub fn parse_miniolt_runtime_json(text: &str, out: &mut FttrStatus) {
    let parse_field = |needle: &str| -> Option<u32> {
        let idx = text.find(needle)?;
        let rest = &text[idx + needle.len()..];
        let digits: String = rest
            .chars()
            .skip_while(|c| c.is_ascii_whitespace())
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if digits.is_empty() {
            return None;
        }
        let val = digits.parse::<u32>().ok()?;
        (val <= 256).then_some(val)
    };

    let online = parse_field("\"onu_online\":");
    let total = parse_field("\"onu_total\":");
    if let (Some(on), Some(tot)) = (online, total) {
        if on <= tot {
            out.onu_counts_valid = true;
            out.onu_online = on;
            out.onu_total = tot;
        }
    }
    if text.contains("\"active\":true") {
        out.miniolt_phase = String::from("active");
    }
}

fn kv_opt_bool(w: &mut JsonWriter, k: &str, valid: bool, val: bool) {
    w.key(k);
    if valid {
        w.val_bool(val);
    } else {
        w.val_null();
    }
}

fn kv_ddm(w: &mut JsonWriter, k: &str, valid: bool, val: f64, prec: usize) {
    w.key(k);
    if valid && val.is_finite() {
        w.val_f64(val, prec);
    } else {
        w.val_null();
    }
}

/// Serializes `FttrStatus` to JSON with 100% key and formatting parity to `zte_fttr_format_json`.
pub fn format_json(st: &FttrStatus) -> String {
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    w.kv_bool("present", st.present);
    w.kv_str("mode", &st.mode);
    w.kv_str("miniolt_phase", &st.miniolt_phase);

    let flags = st.zx201.flags;
    let counts_valid = st.present && st.onu_counts_valid && st.onu_online <= st.onu_total;
    w.kv_bool("onu_counts_valid", counts_valid);
    if counts_valid {
        w.kv_u64("onu_online", st.onu_online as u64);
        w.kv_u64("onu_total", st.onu_total as u64);
    } else {
        w.kv_null("onu_online");
        w.kv_null("onu_total");
    }

    w.key_obj("zx279201");
    w.kv_bool("present", st.zx201.present);
    kv_opt_bool(
        &mut w,
        "ready",
        (flags & ZTE_FTTR_READY_VALID) != 0,
        st.zx201.ready,
    );
    if st.zx201.chip_id != 0 {
        w.kv_str("chip_id", &format!("0x{:08x}", st.zx201.chip_id));
    } else {
        w.kv_null("chip_id");
    }
    kv_opt_bool(
        &mut w,
        "tx_disable",
        (flags & ZTE_FTTR_TX_VALID) != 0,
        st.zx201.tx_disable,
    );
    let serdes_v = (flags & ZTE_FTTR_SERDES_VALID) != 0;
    kv_opt_bool(
        &mut w,
        "serdes_enabled",
        serdes_v,
        (flags & ZTE_FTTR_ENABLED) != 0,
    );
    kv_opt_bool(
        &mut w,
        "pll_locked",
        serdes_v,
        (flags & ZTE_FTTR_PLL_LOCKED) != 0,
    );
    kv_opt_bool(&mut w, "rx_los", serdes_v, (flags & ZTE_FTTR_RX_LOS) != 0);
    kv_opt_bool(
        &mut w,
        "cdr_locked",
        serdes_v,
        (flags & ZTE_FTTR_CDR_LOCKED) != 0,
    );
    let gpon_v = (flags & ZTE_FTTR_GPON_VALID) != 0;
    kv_opt_bool(
        &mut w,
        "urxr_init_done",
        gpon_v,
        (flags & ZTE_FTTR_URXR_DONE) != 0,
    );
    kv_opt_bool(
        &mut w,
        "udbr_init_done",
        gpon_v,
        (flags & ZTE_FTTR_UDBR_DONE) != 0,
    );

    if (flags & ZTE_FTTR_READY_VALID) != 0 {
        w.kv_str("uid", &st.zx201.uid);
        w.kv_str(
            "miniolt_status",
            &format!("0x{:08x}", st.zx201.miniolt_status),
        );
        w.kv_str("init_sta", &format!("0x{:08x}", st.zx201.init_sta));
        w.kv_str(
            "optical_state",
            &format!("0x{:08x}", st.zx201.optical_state),
        );
        w.kv_str("serdes_rst", &format!("0x{:08x}", st.zx201.serdes_rst));
        w.kv_bool("pon_abs", st.zx201.pon_abs);
        w.kv_bool("bob_reset_n", st.zx201.bob_reset_n);
        w.kv_bool("fttr_ctrl_en", st.zx201.fttr_ctrl_en);
        w.kv_str(
            "pon_serdes_mode",
            &format!("0x{:08x}", st.zx201.pon_serdes_mode),
        );
        w.kv_str("serdes_pll", &format!("0x{:08x}", st.zx201.serdes_pll));
        w.kv_str("serdes_rxlos", &format!("0x{:08x}", st.zx201.serdes_rxlos));
        w.kv_str(
            "die_temp_efuse",
            &format!("0x{:08x}", st.zx201.die_temp_efuse),
        );
        w.kv_str("die_temp_raw", &format!("0x{:08x}", st.zx201.die_temp_raw));
    }
    w.end_obj();

    let hex_ddm = if st.bosa.has_raw_ddm {
        bytes_to_hex(&st.bosa.raw_ddm, false)
    } else {
        String::new()
    };

    w.key_obj("bosa");
    w.kv_bool("present", st.bosa.present);
    w.kv_i64("i2c_bus", st.bosa.i2c_bus as i64);
    w.kv_str("i2c_addr", &format!("0x{:02x}", st.bosa.i2c_addr));
    w.kv_str("chip", if st.bosa.present { &st.bosa.chip } else { "" });
    w.kv_bool("calibrated", st.bosa.calibrated);
    w.kv_str("calib_status", &st.bosa.calib_status);
    w.kv_str("calib_partition", &st.bosa.calib_part);
    w.kv_u64("calib_bytes", st.bosa.calib_bytes as u64);
    w.kv_bool("valid_ddm", st.bosa.valid_ddm);
    w.kv_str("raw_ddm_hex", &hex_ddm);
    kv_ddm(&mut w, "temp_c", st.bosa.valid_ddm, st.bosa.temp_c, 2);
    kv_ddm(&mut w, "vcc_v", st.bosa.valid_ddm, st.bosa.vcc_v, 4);
    kv_ddm(
        &mut w,
        "tx_bias_ma",
        st.bosa.valid_ddm,
        st.bosa.tx_bias_ma,
        2,
    );
    kv_ddm(
        &mut w,
        "tx_power_dbm",
        st.bosa.valid_ddm,
        st.bosa.tx_power_dbm,
        2,
    );
    kv_ddm(
        &mut w,
        "rx_power_dbm",
        st.bosa.valid_ddm,
        st.bosa.rx_power_dbm,
        2,
    );
    w.end_obj();

    w.end_obj();
    w.into_string()
}

/// Checks whether a null-separated OF `compatible` byte blob contains `"zte,zx279201"`.
pub fn of_compatible_matches_zx201(raw: &[u8]) -> bool {
    if raw.len() >= 255 {
        return false;
    }
    for part in raw.split(|&b| b == 0) {
        if part == b"zte,zx279201" {
            return true;
        }
    }
    false
}
