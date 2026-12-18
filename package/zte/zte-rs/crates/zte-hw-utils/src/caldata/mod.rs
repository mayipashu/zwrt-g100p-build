// SPDX-License-Identifier: GPL-2.0-only
//! `zte-wlan-caldata`: Read-only MT7993/MT7916/MT7915 factory calibration extractor
//! supporting raw EEPROM and JFFS2 partitions with CRC32 verification and
//! in-RAM placeholder MAC seeding from `TAGH0201`.

pub mod eeprom;
pub mod jffs2;
pub mod sys;
pub mod zlib;

use self::eeprom::{
    compute_raw_eeprom_len, is_mtk_eeprom_magic, maybe_patch_placeholder_mac, mt76_eeprom_len,
};
use self::jffs2::extract_jffs2_file;
use self::sys::{read_board_factory_mac, slurp_mtd_by_name, slurp_readonly, write_atomic};

#[derive(Debug, Default, PartialEq, Eq)]
pub struct CaldataArgs {
    pub in_path: Option<String>,
    pub out_path: Option<String>,
    pub mt76_eeprom_path: Option<String>,
    pub jffs2_name: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ArgError {
    Usage,
    MissingOutput,
}

/// Parse C `getopt(argc, argv, "i:o:e:n:")` style arguments (with `args[0]` = argv[0]).
pub fn parse_args(args: &[String]) -> Result<CaldataArgs, ArgError> {
    let mut parsed = CaldataArgs {
        in_path: None,
        out_path: None,
        mt76_eeprom_path: None,
        jffs2_name: "caldata".to_string(),
    };

    let mut i = 1usize;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            break;
        }
        if !a.starts_with('-') || a == "-" {
            // POSIX getopt stops at first non-option (or skips); no positional args are used.
            i += 1;
            continue;
        }
        let bytes = a.as_bytes();
        let opt = bytes[1] as char;
        let val = if bytes.len() > 2 {
            a[2..].to_string()
        } else {
            i += 1;
            if i >= args.len() {
                return Err(ArgError::Usage);
            }
            args[i].clone()
        };
        match opt {
            'i' => parsed.in_path = Some(val),
            'o' => parsed.out_path = Some(val),
            'e' => parsed.mt76_eeprom_path = Some(val),
            'n' => parsed.jffs2_name = val,
            _ => return Err(ArgError::Usage),
        }
        i += 1;
    }

    if parsed.out_path.is_none() && parsed.mt76_eeprom_path.is_none() {
        return Err(ArgError::MissingOutput);
    }

    Ok(parsed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtractKind {
    RawEeprom,
    Jffs2,
}

/// Pure extraction from an in-memory partition buffer (raw EEPROM or JFFS2).
pub fn extract_caldata_from_buffer<F>(
    part_buf: &[u8],
    jffs2_name: &str,
    fetch_base_mac: F,
) -> Option<(Vec<u8>, ExtractKind, Vec<String>)>
where
    F: FnOnce() -> Option<[u8; 6]>,
{
    if part_buf.len() < 4096 {
        return None;
    }

    // Case 1: Raw MT7916/MT7915 EEPROM image at offset 0.
    if is_mtk_eeprom_magic(part_buf) && !part_buf.starts_with(&[0x93, 0x79]) {
        let cal_len = compute_raw_eeprom_len(part_buf);
        if cal_len < 4096 {
            return None;
        }
        let mut cal_buf = part_buf[..cal_len].to_vec();
        let logs = maybe_patch_placeholder_mac(&mut cal_buf, fetch_base_mac);
        return Some((cal_buf, ExtractKind::RawEeprom, logs));
    }

    // Case 2: Read-only JFFS2 extraction with CRC32 validation.
    let mut cal_buf = extract_jffs2_file(part_buf, jffs2_name);
    if cal_buf.is_none() && jffs2_name != "MT7916_EEPROM.bin" {
        cal_buf = extract_jffs2_file(part_buf, "MT7916_EEPROM.bin");
    }

    let mut cal_buf = cal_buf?;
    mt76_eeprom_len(&cal_buf)?;

    let logs = maybe_patch_placeholder_mac(&mut cal_buf, fetch_base_mac);
    Some((cal_buf, ExtractKind::Jffs2, logs))
}

/// Entry point matching C-style `argv` (`args[0]` = applet name, `args[1..]` = CLI args).
pub fn main_zte_wlan_caldata(args: &[String]) -> i32 {
    let prog = args
        .first()
        .map(|s| s.as_str())
        .unwrap_or("zte-wlan-caldata");

    let cfg = match parse_args(args) {
        Ok(c) => c,
        Err(ArgError::Usage) => {
            eprintln!(
                "Usage: {prog} [-i mtd_or_file] [-n jffs2_name] [-o full_caldata] [-e mt76_eeprom]"
            );
            return 2;
        }
        Err(ArgError::MissingOutput) => {
            eprintln!("zte-wlan-caldata: missing -o <full_caldata> or -e <mt76_eeprom>");
            return 2;
        }
    };

    let (part_buf, in_desc) = match &cfg.in_path {
        Some(p) => match slurp_readonly(p) {
            Some(buf) => (buf, p.clone()),
            None => {
                eprintln!("zte-wlan-caldata: failed to read {p}");
                return 1;
            }
        },
        None => match slurp_mtd_by_name("wlan") {
            Some((buf, desc)) => (buf, desc),
            None => {
                eprintln!("zte-wlan-caldata: failed to read mtd:wlan");
                return 1;
            }
        },
    };

    if part_buf.len() < 4096 {
        eprintln!("zte-wlan-caldata: failed to read {in_desc}");
        return 1;
    }

    let Some((cal_buf, kind, logs)) =
        extract_caldata_from_buffer(&part_buf, &cfg.jffs2_name, read_board_factory_mac)
    else {
        eprintln!("zte-wlan-caldata: no valid MediaTek caldata found in {in_desc}");
        return 1;
    };

    for line in logs {
        println!("{line}");
    }

    let id_hi = cal_buf[1];
    let id_lo = cal_buf[0];

    if let Some(out_path) = &cfg.out_path {
        if write_atomic(out_path, &cal_buf).is_err() {
            return 1;
        }
        match kind {
            ExtractKind::RawEeprom => {
                println!(
                    "zte-wlan-caldata: extracted raw EEPROM ({} bytes, id=0x{:02x}{:02x}) -> {out_path}",
                    cal_buf.len(),
                    id_hi,
                    id_lo
                );
            }
            ExtractKind::Jffs2 => {
                println!(
                    "zte-wlan-caldata: extracted JFFS2 {} ({} bytes, id=0x{:02x}{:02x}) -> {out_path}",
                    cfg.jffs2_name,
                    cal_buf.len(),
                    id_hi,
                    id_lo
                );
            }
        }
    }

    if let Some(mt76_path) = &cfg.mt76_eeprom_path {
        let Some(len) = mt76_eeprom_len(&cal_buf) else { return 1 };
        if write_atomic(mt76_path, &cal_buf[..len]).is_err() {
            return 1;
        }
        match kind {
            ExtractKind::RawEeprom => {
                println!(
                    "zte-wlan-caldata: extracted mt76 {len}-byte EEPROM (id=0x{:02x}{:02x}) -> {mt76_path}",
                    id_hi, id_lo
                );
            }
            ExtractKind::Jffs2 => {
                println!(
                    "zte-wlan-caldata: extracted mt76 {len}-byte EEPROM from JFFS2 {} (id=0x{:02x}{:02x}) -> {mt76_path}",
                    cfg.jffs2_name, id_hi, id_lo
                );
            }
        }
    }

    0
}
