// SPDX-License-Identifier: GPL-2.0-only
//! Semtech GN28L95 / GN28L96 / GN28L97 1028B/1024B binary BOSA calibration
//! validation, register write predicates, and paced Linux I2C programming
//! (`ponctl.c:cmd_calibrate_bin_ex` parity).

#![allow(dead_code)]

use crate::ctx::BinCalibRes;
use crate::os_ffi::{i2c_reg_read, i2c_write_reg, sleep_us};
#[cfg(target_os = "linux")]
use crate::os_ffi::{close, open_path, O_CLOEXEC, O_RDWR};
use zte_pon_core::uci_cfg::find_pon_i2c_bus;
use zte_pon_core::ux3326s_fttr::crc32_ieee;
use std::fs;
use std::os::raw::c_int;

pub fn gn28l96_lower_writable(reg: u8) -> bool {
    if reg >= 0x80 {
        return false;
    }
    if (0x5c..=0x5e).contains(&reg)
        || (0x60..=0x6d).contains(&reg)
        || reg == 0x72
        || reg == 0x77
        || reg >= 0x7b
    {
        return false;
    }
    true
}

pub fn gn28l96_upper_writable(reg: u8) -> bool {
    reg >= 0x80 && !matches!(reg, 0xfa | 0xfb | 0xfe | 0xff)
}

pub fn gn28l96_page81_writable(reg: u8) -> bool {
    if reg < 0x84 {
        return false;
    }
    if reg == 0x88
        || (0x95..=0x97).contains(&reg)
        || reg == 0xb8
        || matches!(reg, 0xf6 | 0xf7 | 0xfa | 0xfb | 0xfe | 0xff)
    {
        return false;
    }
    true
}

pub fn gn28l96_count_a2_writes() -> u32 {
    let mut n = 128u32 + 96 + 64 + 64 + 32 + 128 + 1;
    for r in 0x00u8..=0x7f {
        if gn28l96_lower_writable(r) {
            n += 1;
        }
    }
    for r in 0x80u8..=0xff {
        if gn28l96_page81_writable(r) {
            n += 1;
        }
        if gn28l96_upper_writable(r) {
            n += 1;
        }
    }
    n
}

static GN28L95_A2_LOWER_MASK: [u8; 128] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0xff,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x6b,
    0xff, 0xc0, 0xf0, 0xff, 0xff, 0xc0, 0x00, 0x00, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00,
];

static GN28L95_TABLE2_MASK: [u8; 128] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0x1f, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0x00, 0xff, 0xff, 0xc0, 0xff, 0xc0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0xff, 0xff, 0xff, 0x0f, 0xff, 0xff, 0xff, 0xff, 0x7f,
    0xff, 0xff, 0xff, 0xff, 0x80, 0xff, 0x0f, 0x0f, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xff, 0x00, 0x8d, 0xff, 0xff, 0xff, 0xff, 0xe7, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0xff, 0xff,
];

pub fn is_gn28l95_blob(blob_path: &str, blob: &[u8]) -> bool {
    let base = blob_path.rsplit('/').next().unwrap_or(blob_path);
    let lc = base.to_ascii_lowercase();
    if lc.contains("gn28l95") || lc.contains("gn25l95") {
        return true;
    }
    blob.len() >= 0x2f && (&blob[0x28..0x2f] == b"GN28L95" || &blob[0x28..0x2f] == b"GN25L95")
}

pub fn gn28l95_count_a2_writes() -> u32 {
    let mut n = 128u32 + 128 + 128 + 64 + 64 + 6 + 32;
    for i in 0..128 {
        if GN28L95_A2_LOWER_MASK[i] != 0 {
            n += 1;
        }
        if GN28L95_TABLE2_MASK[i] != 0 {
            n += 1;
        }
    }
    n
}

fn i2c_write_reg_delay(fd: c_int, addr: u16, reg: u8, val: u8, delay_us: u64) -> Result<(), i32> {
    let mut last_err = -crate::os_ffi::EIO;
    for _ in 0..3 {
        match i2c_write_reg(fd, addr, reg, val) {
            Ok(()) => {
                if delay_us > 0 {
                    sleep_us(delay_us);
                }
                return Ok(());
            }
            Err(e) => {
                last_err = e;
                sleep_us(1000);
            }
        }
    }
    Err(last_err)
}

fn select_page(fd: c_int, page: u8, settle_us: u64) -> Result<(), i32> {
    i2c_write_reg_delay(fd, 0x51, 0x7f, page, settle_us)
}

fn detect_chip_name(fd: c_int) -> Result<String, i32> {
    let mut raw = [0u8; 7];
    select_page(fd, 0xff, 5000)?;
    let read = i2c_reg_read(fd, 0x51, 0x80, &mut raw);
    select_page(fd, 0x00, 5000)?;
    read?;
    if &raw != b"GN28L96" {
        eprintln!("zte-ponctl: GN28L96 chip ID mismatch");
        return Err(1);
    }
    Ok("GN28L96".to_string())
}

fn print_calib_out(
    status: &str,
    bus: i32,
    chip: &str,
    a0_present: Option<bool>,
    crc: u32,
    bytes: u32,
    apd_head: &[u8; 4],
    a2_60: Option<&[u8; 10]>,
) {
    println!("calib_status={status}");
    println!("calib_bus={bus}");
    println!("calib_chip={chip}");
    if let Some(a0) = a0_present {
        println!("calib_a0_eeprom={}", u8::from(a0));
    }
    println!("calib_crc32=0x{crc:08x}");
    println!("calib_bytes={bytes}");
    println!(
        "apd_lut_head=0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x}",
        apd_head[0], apd_head[1], apd_head[2], apd_head[3]
    );
    if let Some(a2) = a2_60 {
        println!(
            "calib_a2_60=0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x} 0x{:02x}",
            a2[0], a2[1], a2[2], a2[3], a2[4], a2[5], a2[6], a2[7], a2[8], a2[9]
        );
    }
}

fn validate_manual_profile(
    blob_path: &str,
    blob: &[u8],
    mode: u8,
    n6: bool,
) -> Result<(bool, u32), i32> {
    if blob.len() != 1028 && blob.len() != 1024 {
        eprintln!(
            "zte-ponctl: invalid BOSA blob size {} (expected 1028 or 1024)",
            blob.len()
        );
        return Err(1);
    }

    let actual_crc = crc32_ieee(&blob[..1024]);
    if blob.len() == 1028 {
        let expected_crc = u32::from_le_bytes([blob[1024], blob[1025], blob[1026], blob[1027]]);
        if actual_crc != expected_crc {
            eprintln!(
                "zte-ponctl: BOSA blob CRC32 mismatch (got 0x{actual_crc:08x}, expected 0x{expected_crc:08x})"
            );
            return Err(1);
        }
    }

    let is_l95 = is_gn28l95_blob(blob_path, blob);
    if !zte_sys::pon::binary_profile_matches(blob_path, blob, mode, n6, is_l95) {
        eprintln!("zte-ponctl: calibration profile does not match the requested PON mode");
        return Err(1);
    }

    Ok((is_l95, actual_crc))
}

pub fn calibrate_bin_run(
    blob_path: &str,
    bus_arg: i32,
    force: bool,
    mode: u8,
) -> Result<BinCalibRes, i32> {
    if blob_path.is_empty() {
        eprintln!("zte-ponctl: calibrate-bin requires <blob_path> [bus]");
        return Err(1);
    }
    let mut bus = bus_arg;
    if bus < 0 {
        bus = find_pon_i2c_bus().unwrap_or(-1);
    }
    if bus < 0 {
        eprintln!("zte-ponctl: optical I2C bus not found");
        return Err(1);
    }

    let blob = match fs::read(blob_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("zte-ponctl: cannot open {blob_path}: {e}");
            return Err(1);
        }
    };
    let n6 = zte_sys::pon::is_n6(&zte_sys::sysfs::resolve_path("/proc/device-tree/compatible"));
    let (is_l95, actual_crc) = validate_manual_profile(blob_path, &blob, mode, n6)?;

    #[cfg(not(target_os = "linux"))]
    {
        let _ = force;
        let chip = if is_l95 { "GN28L95" } else { "GN28L96" };
        let wrote = if is_l95 {
            gn28l95_count_a2_writes()
        } else {
            gn28l96_count_a2_writes()
        };
        let mut apd_head = [0u8; 4];
        apd_head.copy_from_slice(&blob[0x3c0..0x3c4]);
        print_calib_out("verified-host", bus, chip, None, actual_crc, wrote, &apd_head, None);
        return Ok(BinCalibRes {
            chip: chip.to_string(),
            already_calibrated: false,
            wrote,
            apd_head,
            a2_60: [0; 10],
        });
    }

    #[cfg(target_os = "linux")]
    {
        let i2c_dev = format!("/dev/i2c-{bus}");
        let fd = match open_path(&i2c_dev, O_RDWR | O_CLOEXEC, 0) {
            Ok(fd) => fd,
            Err(e) => {
                eprintln!("zte-ponctl: open {i2c_dev} failed: {e}");
                return Err(1);
            }
        };

        let out = if is_l95 {
            program_gn28l95(fd, bus, force, &blob, actual_crc)
        } else {
            program_gn28l96(fd, bus, force || n6, &blob, actual_crc)
        };
        unsafe { close(fd) };
        out
    }
}

#[cfg(target_os = "linux")]
fn program_gn28l95(
    fd: c_int,
    bus: i32,
    force: bool,
    blob: &[u8],
    actual_crc: u32,
) -> Result<BinCalibRes, i32> {
    let mut wrote = 0u32;
    let mut a0_present = false;
    let mut apd_head = [0u8; 4];
    let mut a2_60 = [0u8; 10];

    let step = (|| -> Result<bool, i32> {
        for r in 0x7bu8..=0x7e {
            i2c_write_reg_delay(fd, 0x51, r, 0xff, 3000)?;
        }
        let mut marker = [0u8; 1];
        if !force
            && select_page(fd, 0x02, 5000).is_ok()
            && i2c_reg_read(fd, 0x51, 0x88, &mut marker).is_ok()
            && marker[0] == 0x6a
        {
            if select_page(fd, 0x06, 5000).is_ok() {
                let _ = i2c_reg_read(fd, 0x51, 0xc0, &mut apd_head);
            }
            let _ = select_page(fd, 0x02, 5000);
            let _ = i2c_reg_read(fd, 0x51, 0x60, &mut a2_60);
            return Ok(true);
        }

        let mut probe_a0 = [0u8; 1];
        if i2c_reg_read(fd, 0x50, 0x00, &mut probe_a0).is_ok() {
            a0_present = true;
            for r in 0..256usize {
                i2c_write_reg_delay(fd, 0x50, r as u8, blob[r], 10000)?;
                wrote += 1;
            }
        }

        for &(page, base_off) in &[(0x04u8, 0x280usize), (0x05, 0x300), (0x06, 0x380)] {
            select_page(fd, page, 5000)?;
            for r in 0..128usize {
                i2c_write_reg_delay(fd, 0x51, (0x80 + r) as u8, blob[base_off + r], 3000)?;
                wrote += 1;
            }
        }
        let _ = i2c_reg_read(fd, 0x51, 0xc0, &mut apd_head);

        for &(page, base_off) in &[(0x07u8, 0x300usize), (0x08, 0x280)] {
            select_page(fd, page, 5000)?;
            for r in (1..128usize).step_by(2) {
                i2c_write_reg_delay(fd, 0x51, (0x80 + r) as u8, blob[base_off + r], 3000)?;
                wrote += 1;
            }
        }

        select_page(fd, 0x09, 5000)?;
        for r in 0..6usize {
            i2c_write_reg_delay(fd, 0x51, (0x80 + r) as u8, blob[0x238 + r], 3000)?;
            wrote += 1;
        }

        select_page(fd, 0x0a, 5000)?;
        for r in (65..128usize).step_by(2) {
            i2c_write_reg_delay(fd, 0x51, (0x80 + r) as u8, blob[0x380 + r], 3000)?;
            wrote += 1;
        }

        select_page(fd, 0x02, 5000)?;
        let mut saved_c4 = [0u8; 1];
        let _ = i2c_reg_read(fd, 0x51, 0xc4, &mut saved_c4);
        sleep_us(5000);
        i2c_write_reg_delay(fd, 0x51, 0xc4, 0x00, 3000)?;
        for r in 0..128usize {
            if GN28L95_A2_LOWER_MASK[r] == 0 {
                continue;
            }
            let mut v = blob[0x100 + r];
            if r == 0x6e {
                v &= 0x40;
            }
            i2c_write_reg_delay(fd, 0x51, r as u8, v, 3000)?;
            wrote += 1;
        }
        i2c_write_reg_delay(fd, 0x51, 0xc4, saved_c4[0], 3000)?;

        select_page(fd, 0x02, 5000)?;
        for r in 0..128usize {
            if GN28L95_TABLE2_MASK[r] == 0 {
                continue;
            }
            i2c_write_reg_delay(fd, 0x51, (0x80 + r) as u8, blob[0x200 + r], 3000)?;
            wrote += 1;
        }

        i2c_write_reg_delay(fd, 0x51, 0x94, 0x45, 3000)?;
        let mut cur6e = [0u8; 1];
        let _ = i2c_reg_read(fd, 0x51, 0x6e, &mut cur6e);
        i2c_write_reg_delay(fd, 0x51, 0x6e, cur6e[0] | 0x40, 3000)?;
        sleep_us(200_000);
        i2c_write_reg_delay(fd, 0x51, 0x6e, cur6e[0] & !0x40, 3000)?;
        select_page(fd, 0x02, 5000)?;
        i2c_write_reg_delay(fd, 0x51, 0x88, 0x6a, 50_000)?;
        let _ = i2c_reg_read(fd, 0x51, 0x60, &mut a2_60);
        Ok(false)
    })();

    match step {
        Ok(true) => {
            let cnt = gn28l95_count_a2_writes();
            print_calib_out(
                "already_calibrated",
                bus,
                "GN28L95",
                None,
                actual_crc,
                cnt,
                &apd_head,
                Some(&a2_60),
            );
            Ok(BinCalibRes {
                chip: String::from("GN28L95"),
                already_calibrated: true,
                wrote: cnt,
                apd_head,
                a2_60,
            })
        }
        Ok(false) => {
            print_calib_out(
                "applied",
                bus,
                "GN28L95",
                Some(a0_present),
                actual_crc,
                wrote,
                &apd_head,
                Some(&a2_60),
            );
            Ok(BinCalibRes {
                chip: String::from("GN28L95"),
                already_calibrated: false,
                wrote,
                apd_head,
                a2_60,
            })
        }
        Err(e) => {
            eprintln!(
                "zte-ponctl: GN28L95 binary I2C write failed: {}",
                std::io::Error::from_raw_os_error(-e)
            );
            Err(1)
        }
    }
}

#[cfg(target_os = "linux")]
fn program_gn28l96(
    fd: c_int,
    bus: i32,
    force: bool,
    blob: &[u8],
    actual_crc: u32,
) -> Result<BinCalibRes, i32> {
    const UNLOCK_SEQ: [u8; 5] = [0x5d, 0x2c, 0x6a, 0xc9, 0x8b];
    let chip_name = detect_chip_name(fd)?;
    let mut wrote = 0u32;
    let mut a0_present = false;
    let mut apd_head = [0u8; 4];
    let mut a2_60 = [0u8; 10];

    let step = (|| -> Result<bool, i32> {
        let mut marker = [0u8; 1];
        if !force
            && select_page(fd, 0x81, 5000).is_ok()
            && i2c_reg_read(fd, 0x51, 0x88, &mut marker).is_ok()
            && marker[0] == 0x6a
        {
            let _ = i2c_write_reg_delay(fd, 0x51, 0x8d, 0x01, 10000);
            if select_page(fd, 0x83, 5000).is_ok() {
                let _ = i2c_reg_read(fd, 0x51, 0xc0, &mut apd_head);
            }
            let _ = select_page(fd, 0x00, 5000);
            let _ = i2c_reg_read(fd, 0x51, 0x60, &mut a2_60);
            return Ok(true);
        }

        for (r, &v) in UNLOCK_SEQ.iter().enumerate() {
            i2c_write_reg_delay(fd, 0x51, 0x7b + r as u8, v, 3000)?;
        }
        sleep_us(200_000);

        let mut probe_a0 = [0u8; 1];
        if i2c_reg_read(fd, 0x50, 0x00, &mut probe_a0).is_ok() {
            a0_present = true;
            for r in 0..256usize {
                i2c_write_reg_delay(fd, 0x50, r as u8, blob[r], 10000)?;
                wrote += 1;
            }
        }

        select_page(fd, 0x82, 5000)?;
        for r in 0x80usize..=0xff {
            i2c_write_reg_delay(fd, 0x51, r as u8, blob[0x300 + (r - 0x80)], 3000)?;
            wrote += 1;
        }

        select_page(fd, 0x83, 5000)?;
        for r in 0x80usize..=0xff {
            if r < 0xc0 && (r & 1) == 0 {
                continue;
            }
            i2c_write_reg_delay(fd, 0x51, r as u8, blob[0x380 + (r - 0x80)], 3000)?;
            wrote += 1;
        }
        let _ = i2c_reg_read(fd, 0x51, 0xc0, &mut apd_head);

        select_page(fd, 0x84, 5000)?;
        for r in (0x80usize..=0xfe).step_by(2) {
            i2c_write_reg_delay(fd, 0x51, r as u8, blob[0x300 + (r - 0x80)] >> 2, 3000)?;
            wrote += 1;
        }

        select_page(fd, 0x85, 5000)?;
        for r in (0x80usize..=0xfe).step_by(2) {
            let mut v = blob[0x380 + (r - 0x80)];
            if r >= 0xc0 {
                v >>= 1;
            }
            i2c_write_reg_delay(fd, 0x51, r as u8, v, 3000)?;
            wrote += 1;
        }

        select_page(fd, 0x86, 5000)?;
        for r in (0x80usize..=0xbe).step_by(2) {
            i2c_write_reg_delay(fd, 0x51, r as u8, blob[0x380 + (r - 0x80)] >> 5, 3000)?;
            wrote += 1;
        }

        select_page(fd, 0x00, 5000)?;
        for r in 0x00usize..=0x7f {
            if !gn28l96_lower_writable(r as u8) {
                continue;
            }
            let mut v = blob[0x100 + r];
            if r == 0x6e {
                v &= 0x40;
            }
            i2c_write_reg_delay(fd, 0x51, r as u8, v, 3000)?;
            wrote += 1;
        }

        select_page(fd, 0x81, 5000)?;
        for r in 0x80usize..=0xff {
            if !gn28l96_page81_writable(r as u8) {
                continue;
            }
            i2c_write_reg_delay(fd, 0x51, r as u8, blob[0x280 + (r - 0x80)], 3000)?;
            wrote += 1;
        }

        select_page(fd, 0x80, 5000)?;
        for r in 0x80usize..=0xff {
            i2c_write_reg_delay(fd, 0x51, r as u8, blob[0x200 + (r - 0x80)], 3000)?;
            wrote += 1;
        }
        i2c_write_reg_delay(fd, 0x51, 0xa1, 0x00, 3000)?;
        wrote += 1;

        select_page(fd, 0x00, 5000)?;
        for r in 0x80usize..=0xff {
            if !gn28l96_upper_writable(r as u8) {
                continue;
            }
            i2c_write_reg_delay(fd, 0x51, r as u8, blob[0x180 + (r - 0x80)], 3000)?;
            wrote += 1;
        }

        let mut cur6e = [0u8; 1];
        let _ = i2c_reg_read(fd, 0x51, 0x6e, &mut cur6e);
        i2c_write_reg_delay(fd, 0x51, 0x6e, cur6e[0] | 0x40, 3000)?;
        sleep_us(200_000);
        i2c_write_reg_delay(fd, 0x51, 0x6e, cur6e[0] & !0x40, 3000)?;
        select_page(fd, 0x81, 5000)?;
        i2c_write_reg_delay(fd, 0x51, 0x88, 0x6a, 3000)?;
        select_page(fd, 0x02, 5000)?;
        select_page(fd, 0x00, 5000)?;
        for r in 0x7bu8..=0x7e {
            i2c_write_reg_delay(fd, 0x51, r, 0xff, 3000)?;
        }
        select_page(fd, 0x81, 10000)?;
        i2c_write_reg_delay(fd, 0x51, 0x8d, 0x01, 10000)?;
        let _ = select_page(fd, 0x00, 50000);
        let _ = i2c_reg_read(fd, 0x51, 0x60, &mut a2_60);
        Ok(false)
    })();

    match step {
        Ok(true) => {
            let cnt = gn28l96_count_a2_writes();
            print_calib_out(
                "already_calibrated",
                bus,
                &chip_name,
                None,
                actual_crc,
                cnt,
                &apd_head,
                Some(&a2_60),
            );
            Ok(BinCalibRes {
                chip: chip_name,
                already_calibrated: true,
                wrote: cnt,
                apd_head,
                a2_60,
            })
        }
        Ok(false) => {
            print_calib_out(
                "applied",
                bus,
                &chip_name,
                Some(a0_present),
                actual_crc,
                wrote,
                &apd_head,
                Some(&a2_60),
            );
            Ok(BinCalibRes {
                chip: chip_name,
                already_calibrated: false,
                wrote,
                apd_head,
                a2_60,
            })
        }
        Err(e) => {
            eprintln!(
                "zte-ponctl: BOSA binary I2C write failed: {}",
                std::io::Error::from_raw_os_error(-e)
            );
            Err(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zte_sys::uapi_pon::{ZTE_PON_MODE_XGPON, ZTE_PON_MODE_XGSPON};

    #[test]
    fn manual_calibration_requires_matching_embedded_mode_and_crc() {
        let mut data = vec![0; 1024];
        data[0x28..0x2f].copy_from_slice(b"GN28L96");
        data[0x30..0x36].copy_from_slice(b"XGSPON");
        let crc = crc32_ieee(&data);
        data.extend_from_slice(&crc.to_le_bytes());
        let exact = "bob_GN28L96_gpons.bin";
        let wrong = "bob_GN28L96_gpon.bin";
        assert_eq!(
            validate_manual_profile(exact, &data, ZTE_PON_MODE_XGSPON, true),
            Ok((false, crc))
        );
        assert!(validate_manual_profile(exact, &data, ZTE_PON_MODE_XGPON, true).is_err());
        assert!(validate_manual_profile(wrong, &data, ZTE_PON_MODE_XGPON, true).is_err());
        assert!(validate_manual_profile(exact, &data[..1024], ZTE_PON_MODE_XGSPON, true).is_err());
        data[999] ^= 1;
        assert!(validate_manual_profile(exact, &data, ZTE_PON_MODE_XGSPON, true).is_err());
    }

    #[test]
    fn n3_legacy_gn28l95_no_trailer_is_not_accepted_on_n6() {
        let mut data = vec![0; 1024];
        data[0x28..0x2f].copy_from_slice(b"GN28L95");
        let file = "bob_GN28L95_gpon.bin";
        assert!(validate_manual_profile(file, &data, ZTE_PON_MODE_XGPON, false).is_ok());
        assert!(validate_manual_profile(file, &data, ZTE_PON_MODE_XGPON, true).is_err());
    }
}
