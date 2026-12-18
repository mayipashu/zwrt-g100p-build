// SPDX-License-Identifier: GPL-2.0-only
//! Decoupled I2C BOSA programming trait (`BosaI2c`), Linux `/dev/i2c-N` `I2C_RDWR` adapter,
//! and exact OEM register sequences for GN28L97, GN28L95, GN28L96, UX3361, UX3360, and UX3326S.

use super::format::{
    bytes_all_zero, gn28l95_count_a2_writes, gn28l96_count_a2_writes, gn28l96_lower_writable,
    gn28l96_page81_writable, gn28l96_upper_writable, parse_ascii_reg_table,
    parse_ini_section_bytes, ux3326s_pack_10bit, ux3326s_pack_6bit, ux3326s_validate_calib_blob,
    GN28L95_A2_LOWER_MASK, GN28L95_TABLE2_MASK, UX3326S_CNT_PAGE81, UX3326S_CNT_PAGE82,
    UX3326S_CNT_PAGE83, UX3326S_CNT_PAGE84, UX3326S_CNT_PAGE85, UX3326S_LEN_LOWER_A2,
    UX3326S_LEN_PAGE80, UX3326S_LEN_PAGE81, UX3326S_LEN_PAGE82, UX3326S_LEN_PAGE83,
    UX3326S_LEN_PAGE84, UX3326S_LEN_PAGE85, UX3326S_OFF_LOWER_A2, UX3326S_OFF_PAGE80,
    UX3326S_OFF_PAGE81, UX3326S_OFF_PAGE82, UX3326S_OFF_PAGE83, UX3326S_OFF_PAGE84,
    UX3326S_OFF_PAGE85,
};
use crate::common::{has_mock_root, sleep_us};
use std::fs;
use std::io;
use std::os::raw::c_int;
use std::path::Path;
use zte_sys::libc_ffi;

pub const BOSA_I2C_ADDR_A0: u8 = 0x50;
pub const BOSA_I2C_ADDR_A2: u8 = 0x51;
pub const UX3326S_I2C_ADDR: u8 = 0x60;
const UX3326S_I2C_READ_CHUNK: usize = 16;

/// Hardware-abstract I2C transport trait for deterministic unit testing and real Linux I2C.
pub trait BosaI2c {
    fn read(&mut self, addr: u8, reg: u8, out: &mut [u8]) -> io::Result<()>;
    fn write_byte(&mut self, addr: u8, reg: u8, val: u8) -> io::Result<()>;
    fn delay_us(&mut self, us: u64);
}

/// Linux `/dev/i2c-<bus>` I2C_RDWR adapter with 3x write retry and 16B chunked read safety.
pub struct LinuxI2cDev {
    fd: c_int,
    skip_delays: bool,
}

impl LinuxI2cDev {
    pub fn open(bus: i32) -> io::Result<Self> {
        let dev = format!("/dev/i2c-{bus}");
        let fd = libc_ffi::open_path(&dev, libc_ffi::O_RDWR | libc_ffi::O_CLOEXEC, 0)?;
        Ok(Self {
            fd,
            skip_delays: has_mock_root(),
        })
    }
}

impl Drop for LinuxI2cDev {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                let _ = libc_ffi::close(self.fd);
            }
        }
    }
}

impl BosaI2c for LinuxI2cDev {
    fn read(&mut self, addr: u8, reg: u8, out: &mut [u8]) -> io::Result<()> {
        let mut off = 0usize;
        while off < out.len() {
            let chunk = (out.len() - off).min(UX3326S_I2C_READ_CHUNK);
            let mut r = reg.wrapping_add(off as u8);
            let mut msgs = [
                libc_ffi::i2c_msg {
                    addr: addr as u16,
                    flags: 0,
                    len: 1,
                    buf: &mut r as *mut u8,
                },
                libc_ffi::i2c_msg {
                    addr: addr as u16,
                    flags: libc_ffi::I2C_M_RD,
                    len: chunk as u16,
                    buf: out[off..off + chunk].as_mut_ptr(),
                },
            ];
            let mut rdwr = libc_ffi::i2c_rdwr_ioctl_data {
                msgs: msgs.as_mut_ptr(),
                nmsgs: 2,
            };
            libc_ffi::ioctl_ptr(self.fd, libc_ffi::I2C_RDWR, &mut rdwr)?;
            off += chunk;
        }
        Ok(())
    }

    fn write_byte(&mut self, addr: u8, reg: u8, val: u8) -> io::Result<()> {
        let mut buf = [reg, val];
        let mut msg = libc_ffi::i2c_msg {
            addr: addr as u16,
            flags: 0,
            len: 2,
            buf: buf.as_mut_ptr(),
        };
        let mut rdwr = libc_ffi::i2c_rdwr_ioctl_data {
            msgs: &mut msg as *mut libc_ffi::i2c_msg,
            nmsgs: 1,
        };
        let mut last_err = io::Error::from_raw_os_error(libc_ffi::EIO);
        for _ in 0..3 {
            match libc_ffi::ioctl_ptr(self.fd, libc_ffi::I2C_RDWR, &mut rdwr) {
                Ok(_) => return Ok(()),
                Err(e) => {
                    last_err = e;
                    self.delay_us(1000);
                }
            }
        }
        Err(last_err)
    }

    fn delay_us(&mut self, us: u64) {
        if !self.skip_delays && us > 0 {
            sleep_us(us);
        }
    }
}

/* --- Common Low-Level I2C Helpers --- */

fn write_delay(
    i2c: &mut dyn BosaI2c,
    addr: u8,
    reg: u8,
    val: u8,
    delay_us: u64,
    wrote: Option<&mut u32>,
) -> io::Result<()> {
    i2c.write_byte(addr, reg, val)?;
    if let Some(cnt) = wrote {
        *cnt += 1;
    }
    if delay_us > 0 {
        i2c.delay_us(delay_us);
    }
    Ok(())
}

fn select_page_51(i2c: &mut dyn BosaI2c, page: u8, delay_us: u64) -> io::Result<()> {
    write_delay(i2c, BOSA_I2C_ADDR_A2, 0x7f, page, delay_us, None)
}

fn unlock_ff(i2c: &mut dyn BosaI2c) -> io::Result<()> {
    for r in 0x7bu8..=0x7e {
        write_delay(i2c, BOSA_I2C_ADDR_A2, r, 0xff, 3000, None)?;
    }
    Ok(())
}

fn ux_soft_tx_toggle(i2c: &mut dyn BosaI2c) -> io::Result<()> {
    let mut cur6e = [0u8; 1];
    let _ = i2c.read(BOSA_I2C_ADDR_A2, 0x6e, &mut cur6e);
    write_delay(i2c, BOSA_I2C_ADDR_A2, 0x6e, cur6e[0] | 0x40, 5000, None)?;
    i2c.delay_us(5000);
    write_delay(i2c, BOSA_I2C_ADDR_A2, 0x6e, cur6e[0] & !0x40, 5000, None)
}

#[derive(Clone, Debug, Default)]
pub struct ProgramOutcome {
    pub chip: String,
    pub already_calibrated: bool,
    pub a0_present: bool,
    pub wrote: u32,
    pub apd_head: [u8; 4],
    pub a2_60: [u8; 10],
    pub pages_verified: u32,
    pub crc32: u32,
}

fn first_existing_file(dir: &Path, c1: &str, c2: Option<&str>) -> Option<std::path::PathBuf> {
    let p1 = dir.join(c1);
    if fs::metadata(&p1).ok().is_some_and(|m| m.is_file() && m.len() > 0) {
        return Some(p1);
    }
    if let Some(alt) = c2 {
        let p2 = dir.join(alt);
        if fs::metadata(&p2).ok().is_some_and(|m| m.is_file() && m.len() > 0) {
            return Some(p2);
        }
    }
    None
}

/* --- 1. Semtech GN28L97 ASCII Programmer (7 OEM LUT files) --- */

pub fn program_gn28l97_ascii(
    i2c: &mut dyn BosaI2c,
    base_dir: &Path,
    force: bool,
    step_str: &str,
) -> io::Result<ProgramOutcome> {
    let step = if step_str.is_empty() || step_str.eq_ignore_ascii_case("all") {
        0i32
    } else {
        step_str.parse::<i32>().unwrap_or(0)
    };
    let mut out = ProgramOutcome {
        chip: "GN28L97".to_string(),
        ..ProgramOutcome::default()
    };

    if !force && step == 0 {
        let mut marker = [0u8; 1];
        if select_page_51(i2c, 0x81, 5000).is_ok()
            && i2c.read(BOSA_I2C_ADDR_A2, 0x88, &mut marker).is_ok()
            && marker[0] == 0x6a
        {
            let mut chk_apd = [0u8; 4];
            let mut chk_a2 = [0u8; 10];
            if select_page_51(i2c, 0x83, 5000).is_ok() {
                let _ = i2c.read(BOSA_I2C_ADDR_A2, 0xc0, &mut chk_apd);
            }
            let _ = select_page_51(i2c, 0x00, 5000);
            let _ = i2c.read(BOSA_I2C_ADDR_A2, 0x60, &mut chk_a2);
            if !bytes_all_zero(&chk_apd) && !bytes_all_zero(&chk_a2[..4]) {
                out.already_calibrated = true;
                out.apd_head = chk_apd;
                out.a2_60 = chk_a2;
                return Ok(out);
            }
        }
    }

    if step == 0 || step == 1 {
        unlock_ff(i2c)?;
        i2c.delay_us(5000);
    }

    struct TblSpec {
        step_id: i32,
        page: u8,
        start_reg: u8,
        end_reg: u8,
        is_81: bool,
        c1: &'static str,
        c2: Option<&'static str>,
    }
    const TABLES: &[TblSpec] = &[
        TblSpec { step_id: 2, page: 0x00, start_reg: 0x00, end_reg: 0x7a, is_81: false, c1: "A2_Lower.txt", c2: None },
        TblSpec { step_id: 3, page: 0x82, start_reg: 0x80, end_reg: 0xbf, is_81: false, c1: "Bias_LUT.txt", c2: None },
        TblSpec { step_id: 4, page: 0x82, start_reg: 0xc0, end_reg: 0xff, is_81: false, c1: "Modulation_M01_32_Location.txt", c2: Some("Modulation_LUT.txt") },
        TblSpec { step_id: 5, page: 0x83, start_reg: 0xc0, end_reg: 0xff, is_81: false, c1: "apd_LUT.txt", c2: Some("APD_LUT.txt") },
        TblSpec { step_id: 6, page: 0x84, start_reg: 0xc0, end_reg: 0xdf, is_81: false, c1: "eye_shaping_LUT.txt", c2: None },
        TblSpec { step_id: 7, page: 0x80, start_reg: 0x80, end_reg: 0xff, is_81: false, c1: "A2_Table_80.txt", c2: Some("Table_80.txt") },
        TblSpec { step_id: 8, page: 0x81, start_reg: 0x80, end_reg: 0xff, is_81: true, c1: "A2_Table_81.txt", c2: Some("Table_81.txt") },
    ];

    for t in TABLES {
        if step != 0 && step != t.step_id {
            continue;
        }
        let Some(fp) = first_existing_file(base_dir, t.c1, t.c2) else {
            continue;
        };
        let Ok(text) = fs::read_to_string(&fp) else {
            continue;
        };
        let (vals, pres) = parse_ascii_reg_table(&text, t.start_reg, t.end_reg, t.is_81);
        select_page_51(i2c, t.page, 5000)?;
        for r in (t.start_reg as usize)..=(t.end_reg as usize) {
            if !pres[r] {
                continue;
            }
            // Defer SAFE_MODE_STARTUP (0x88) and EEPROM_CTRL_1 (0x8d) until after 0x8e..0xff
            if t.is_81 && (r == 0x88 || r == 0x8d) {
                continue;
            }
            if t.is_81 && r == 0x8a && (vals[r] & 0xfe) != 0xa2 {
                continue;
            }
            write_delay(i2c, BOSA_I2C_ADDR_A2, r as u8, vals[r], 3000, Some(&mut out.wrote))?;
        }
        if t.is_81 {
            if pres[0x88] {
                write_delay(i2c, BOSA_I2C_ADDR_A2, 0x88, vals[0x88], 3000, Some(&mut out.wrote))?;
            }
            if pres[0x8d] {
                write_delay(i2c, BOSA_I2C_ADDR_A2, 0x8d, vals[0x8d], 3000, Some(&mut out.wrote))?;
            }
        }
        if t.page == 0x83 {
            let _ = i2c.read(BOSA_I2C_ADDR_A2, 0xc0, &mut out.apd_head);
        }
    }

    if step == 0 && out.wrote == 0 {
        eprintln!(
            "zte-pon-calibrate: GN28L97 parsed 0 bytes from {}",
            base_dir.display()
        );
        return Err(io::Error::new(io::ErrorKind::InvalidData, "GN28L97 parsed 0 bytes"));
    }

    i2c.delay_us(200_000);
    let _ = select_page_51(i2c, 0x00, 50_000);
    let _ = i2c.read(BOSA_I2C_ADDR_A2, 0x60, &mut out.a2_60);
    Ok(out)
}

/* --- 2. UX3361 / UX3360 INI Programmer --- */

pub fn program_ux_ini(
    i2c: &mut dyn BosaI2c,
    ini_path: &Path,
    is_ux3361: bool,
) -> io::Result<ProgramOutcome> {
    struct UxSec {
        sec: &'static str,
        page: u8,
        start_reg: u8,
        end_reg: u8,
        skip_reg: Option<u8>,
    }
    const UX61_SECS: &[UxSec] = &[
        UxSec { sec: "A2", page: 0x80, start_reg: 0x00, end_reg: 0x7a, skip_reg: None },
        UxSec { sec: "Table81h", page: 0x81, start_reg: 0x80, end_reg: 0xea, skip_reg: None },
        UxSec { sec: "Table82h", page: 0x82, start_reg: 0x80, end_reg: 0xea, skip_reg: None },
        UxSec { sec: "Table83h", page: 0x83, start_reg: 0x80, end_reg: 0xea, skip_reg: None },
        UxSec { sec: "Table84h", page: 0x84, start_reg: 0x80, end_reg: 0xff, skip_reg: None },
        UxSec { sec: "Table85h", page: 0x85, start_reg: 0x80, end_reg: 0xff, skip_reg: None },
        UxSec { sec: "Table86h", page: 0x86, start_reg: 0x80, end_reg: 0xaa, skip_reg: None },
        UxSec { sec: "A2_Table80h", page: 0x80, start_reg: 0x80, end_reg: 0xff, skip_reg: Some(0xe4) },
    ];
    const UX60_SECS: &[UxSec] = &[
        UxSec { sec: "A2", page: 0x80, start_reg: 0x00, end_reg: 0x7a, skip_reg: None },
        UxSec { sec: "BiasLUT", page: 0x81, start_reg: 0x80, end_reg: 0xe8, skip_reg: None },
        UxSec { sec: "MODLUT", page: 0x82, start_reg: 0x80, end_reg: 0xe8, skip_reg: None },
        UxSec { sec: "APDLUT", page: 0x83, start_reg: 0x80, end_reg: 0xe8, skip_reg: None },
        UxSec { sec: "APC&RE_LUT", page: 0x84, start_reg: 0x80, end_reg: 0xd3, skip_reg: None },
        UxSec { sec: "Dark_Current_LUT", page: 0x85, start_reg: 0x80, end_reg: 0x94, skip_reg: None },
        UxSec { sec: "RX_EQ_LUT", page: 0x85, start_reg: 0xa0, end_reg: 0xaa, skip_reg: None },
        UxSec { sec: "RX_PE_LUT", page: 0x85, start_reg: 0xb0, end_reg: 0xb7, skip_reg: None },
        UxSec { sec: "LOS_LUT", page: 0x85, start_reg: 0xc0, end_reg: 0xd4, skip_reg: None },
        UxSec { sec: "A2_Table80h", page: 0x80, start_reg: 0x80, end_reg: 0xed, skip_reg: Some(0xe3) },
    ];

    let chip = if is_ux3361 { "UX3361" } else { "UX3360" };
    let text = fs::read_to_string(ini_path)?;
    let secs = if is_ux3361 { UX61_SECS } else { UX60_SECS };
    let mut out = ProgramOutcome {
        chip: chip.to_string(),
        ..ProgramOutcome::default()
    };

    unlock_ff(i2c)?;
    select_page_51(i2c, 0x80, 5000)?;
    let mut b7 = [0u8; 1];
    let _ = i2c.read(BOSA_I2C_ADDR_A2, 0xb7, &mut b7);
    write_delay(i2c, BOSA_I2C_ADDR_A2, 0xb7, b7[0] | 0x01, 5000, None)?;

    for s in secs {
        let (vals, pres) = parse_ini_section_bytes(&text, s.sec, s.start_reg, s.end_reg);
        select_page_51(i2c, s.page, 5000)?;
        for r in (s.start_reg as usize)..=(s.end_reg as usize) {
            if !pres[r] || s.skip_reg == Some(r as u8) {
                continue;
            }
            write_delay(i2c, BOSA_I2C_ADDR_A2, r as u8, vals[r], 3000, Some(&mut out.wrote))?;
        }
        if s.page == 0x83 {
            let _ = i2c.read(BOSA_I2C_ADDR_A2, 0xc0, &mut out.apd_head);
        }
    }

    if out.wrote == 0 {
        eprintln!(
            "zte-pon-calibrate: {chip} parsed 0 bytes from {}",
            ini_path.display()
        );
        return Err(io::Error::new(io::ErrorKind::InvalidData, "INI parsed 0 bytes"));
    }

    ux_soft_tx_toggle(i2c)?;
    let _ = select_page_51(i2c, 0x80, 10_000);
    let _ = i2c.read(BOSA_I2C_ADDR_A2, 0x60, &mut out.a2_60);
    Ok(out)
}

/* --- 3. Semtech GN28L95 ASCII Programmer (5 OEM LUT files) --- */

pub fn program_gn28l95_ascii(i2c: &mut dyn BosaI2c, base_dir: &Path) -> io::Result<ProgramOutcome> {
    let mut out = ProgramOutcome {
        chip: "GN28L95".to_string(),
        ..ProgramOutcome::default()
    };
    unlock_ff(i2c)?;

    const TBLS: &[(u8, u8, u8, &str, Option<&str>)] = &[
        (0x00, 0x00, 0x7a, "A2_Lower.txt", None),
        (0x04, 0x80, 0xff, "Bias_LUT.txt", None),
        (0x05, 0x80, 0xff, "Modualtion_LUT.txt", Some("Modulation_LUT.txt")),
        (0x06, 0xc0, 0xff, "APD_LUT.txt", Some("apd_LUT.txt")),
        (0x02, 0x80, 0xff, "A2_Table_2.txt", Some("Table_02.txt")),
    ];

    for &(page, start_reg, end_reg, c1, c2) in TBLS {
        let Some(fp) = first_existing_file(base_dir, c1, c2) else {
            continue;
        };
        let Ok(text) = fs::read_to_string(&fp) else {
            continue;
        };
        let (vals, pres) = parse_ascii_reg_table(&text, start_reg, end_reg, false);
        select_page_51(i2c, page, 5000)?;
        for r in (start_reg as usize)..=(end_reg as usize) {
            if !pres[r] {
                continue;
            }
            write_delay(i2c, BOSA_I2C_ADDR_A2, r as u8, vals[r], 3000, Some(&mut out.wrote))?;
        }
        if page == 0x06 {
            let _ = i2c.read(BOSA_I2C_ADDR_A2, 0xc0, &mut out.apd_head);
        }
    }

    if out.wrote == 0 {
        eprintln!(
            "zte-pon-calibrate: GN28L95 parsed 0 bytes from {}",
            base_dir.display()
        );
        return Err(io::Error::new(io::ErrorKind::InvalidData, "GN28L95 parsed 0 bytes"));
    }

    let _ = select_page_51(i2c, 0x02, 20_000);
    let _ = i2c.read(BOSA_I2C_ADDR_A2, 0x60, &mut out.a2_60);
    Ok(out)
}

/* --- 4. Semtech GN28L95 Binary 1028B/1024B Programmer --- */

pub fn program_gn28l95_bin(
    i2c: &mut dyn BosaI2c,
    blob: &[u8],
    crc32: u32,
    force: bool,
) -> io::Result<ProgramOutcome> {
    if blob.len() < 1024 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "short blob"));
    }
    let mut out = ProgramOutcome {
        chip: "GN28L95".to_string(),
        crc32,
        ..ProgramOutcome::default()
    };

    unlock_ff(i2c)?;

    if !force {
        let mut marker = [0u8; 1];
        if select_page_51(i2c, 0x02, 5000).is_ok()
            && i2c.read(BOSA_I2C_ADDR_A2, 0x88, &mut marker).is_ok()
            && marker[0] == 0x6a
        {
            if select_page_51(i2c, 0x06, 5000).is_ok() {
                let _ = i2c.read(BOSA_I2C_ADDR_A2, 0xc0, &mut out.apd_head);
            }
            let _ = select_page_51(i2c, 0x02, 5000);
            let _ = i2c.read(BOSA_I2C_ADDR_A2, 0x60, &mut out.a2_60);
            out.already_calibrated = true;
            out.wrote = gn28l95_count_a2_writes();
            return Ok(out);
        }
    }

    // 1. Optional A0h (0x50:0x00..0xff)
    let mut probe_a0 = [0u8; 1];
    if i2c.read(BOSA_I2C_ADDR_A0, 0x00, &mut probe_a0).is_ok() {
        out.a0_present = true;
        for r in 0..256usize {
            write_delay(i2c, BOSA_I2C_ADDR_A0, r as u8, blob[r], 10_000, Some(&mut out.wrote))?;
        }
    }

    // 2..4. Pages 0x04, 0x05, 0x06 (128B each)
    for &(page, base_off) in &[(0x04u8, 0x280usize), (0x05, 0x300), (0x06, 0x380)] {
        select_page_51(i2c, page, 5000)?;
        for r in 0..128usize {
            write_delay(
                i2c,
                BOSA_I2C_ADDR_A2,
                (0x80 + r) as u8,
                blob[base_off + r],
                3000,
                Some(&mut out.wrote),
            )?;
        }
        if page == 0x06 {
            let _ = i2c.read(BOSA_I2C_ADDR_A2, 0xc0, &mut out.apd_head);
        }
    }

    // 5. Table 0x07 (64 odd B <- blob[0x300 + r])
    select_page_51(i2c, 0x07, 5000)?;
    for r in (1..128usize).step_by(2) {
        write_delay(i2c, BOSA_I2C_ADDR_A2, (0x80 + r) as u8, blob[0x300 + r], 3000, Some(&mut out.wrote))?;
    }

    // 6. Table 0x08 (64 odd B <- blob[0x280 + r])
    select_page_51(i2c, 0x08, 5000)?;
    for r in (1..128usize).step_by(2) {
        write_delay(i2c, BOSA_I2C_ADDR_A2, (0x80 + r) as u8, blob[0x280 + r], 3000, Some(&mut out.wrote))?;
    }

    // 7. Table 0x09 (6 B <- blob[0x238..0x23d])
    select_page_51(i2c, 0x09, 5000)?;
    for r in 0..6usize {
        write_delay(i2c, BOSA_I2C_ADDR_A2, (0x80 + r) as u8, blob[0x238 + r], 3000, Some(&mut out.wrote))?;
    }

    // 8. Table 0x0a (32 odd B at 0xc1..0xff <- blob[0x380 + r])
    select_page_51(i2c, 0x0a, 5000)?;
    for r in (65..128usize).step_by(2) {
        write_delay(i2c, BOSA_I2C_ADDR_A2, (0x80 + r) as u8, blob[0x380 + r], 3000, Some(&mut out.wrote))?;
    }

    // 9. A2 Lower (Page 0x02, save/clear/restore 0xc4, 104B)
    select_page_51(i2c, 0x02, 5000)?;
    let mut saved_c4 = [0u8; 1];
    let _ = i2c.read(BOSA_I2C_ADDR_A2, 0xc4, &mut saved_c4);
    i2c.delay_us(5000);
    write_delay(i2c, BOSA_I2C_ADDR_A2, 0xc4, 0x00, 3000, None)?;
    for r in 0..128usize {
        if GN28L95_A2_LOWER_MASK[r] == 0 {
            continue;
        }
        let mut v = blob[0x100 + r];
        if r == 0x6e {
            v &= 0x40;
        }
        write_delay(i2c, BOSA_I2C_ADDR_A2, r as u8, v, 3000, Some(&mut out.wrote))?;
    }
    write_delay(i2c, BOSA_I2C_ADDR_A2, 0xc4, saved_c4[0], 3000, None)?;

    // 10. Table 0x02 (102B)
    select_page_51(i2c, 0x02, 5000)?;
    for r in 0..128usize {
        if GN28L95_TABLE2_MASK[r] == 0 {
            continue;
        }
        write_delay(i2c, BOSA_I2C_ADDR_A2, (0x80 + r) as u8, blob[0x200 + r], 3000, Some(&mut out.wrote))?;
    }

    // 11. OEM commit: 0x94=0x45, 200ms 0x6e BIT(6) pulse, 0x02:0x88=0x6a
    write_delay(i2c, BOSA_I2C_ADDR_A2, 0x94, 0x45, 3000, None)?;
    let mut cur6e = [0u8; 1];
    let _ = i2c.read(BOSA_I2C_ADDR_A2, 0x6e, &mut cur6e);
    write_delay(i2c, BOSA_I2C_ADDR_A2, 0x6e, cur6e[0] | 0x40, 3000, None)?;
    i2c.delay_us(200_000);
    write_delay(i2c, BOSA_I2C_ADDR_A2, 0x6e, cur6e[0] & !0x40, 3000, None)?;
    select_page_51(i2c, 0x02, 5000)?;
    write_delay(i2c, BOSA_I2C_ADDR_A2, 0x88, 0x6a, 50_000, None)?;
    let _ = i2c.read(BOSA_I2C_ADDR_A2, 0x60, &mut out.a2_60);
    Ok(out)
}

/* --- 5. Semtech GN28L96 Binary 1028B/1024B Programmer --- */

fn detect_gn28l96_chip_name(i2c: &mut dyn BosaI2c) -> io::Result<String> {
    select_page_51(i2c, 0xff, 5000)?;
    let mut raw = [0u8; 7];
    let read = i2c.read(BOSA_I2C_ADDR_A2, 0x80, &mut raw);
    select_page_51(i2c, 0x00, 5000)?;
    read?;
    if &raw != b"GN28L96" {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "GN28L96 chip ID mismatch",
        ));
    }
    Ok("GN28L96".to_string())
}

pub fn program_gn28l96_bin(
    i2c: &mut dyn BosaI2c,
    blob: &[u8],
    crc32: u32,
    force: bool,
) -> io::Result<ProgramOutcome> {
    if blob.len() != 1028 || blob[1024..] != crc32.to_le_bytes()
        || crate::common::crc32_ieee(&blob[..1024]) != crc32
    {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid GN28L96 CRC trailer"));
    }
    let chip_name = detect_gn28l96_chip_name(i2c)?;
    let mut out = ProgramOutcome {
        chip: chip_name,
        crc32,
        ..ProgramOutcome::default()
    };

    if !force {
        let mut marker = [0u8; 1];
        if select_page_51(i2c, 0x81, 5000).is_ok()
            && i2c.read(BOSA_I2C_ADDR_A2, 0x88, &mut marker).is_ok()
            && marker[0] == 0x6a
        {
            let _ = write_delay(i2c, BOSA_I2C_ADDR_A2, 0x8d, 0x01, 10_000, None);
            if select_page_51(i2c, 0x83, 5000).is_ok() {
                let _ = i2c.read(BOSA_I2C_ADDR_A2, 0xc0, &mut out.apd_head);
            }
            let _ = select_page_51(i2c, 0x00, 5000);
            let _ = i2c.read(BOSA_I2C_ADDR_A2, 0x60, &mut out.a2_60);
            out.already_calibrated = true;
            out.wrote = gn28l96_count_a2_writes();
            return Ok(out);
        }
    }

    // 1. 5-byte OEM unlock sequence on 0x51:0x7b..0x7f + 200ms settle
    const UNLOCK_SEQ: [u8; 5] = [0x5d, 0x2c, 0x6a, 0xc9, 0x8b];
    for (idx, &val) in UNLOCK_SEQ.iter().enumerate() {
        write_delay(i2c, BOSA_I2C_ADDR_A2, 0x7b + idx as u8, val, 3000, None)?;
    }
    i2c.delay_us(200_000);

    // 2. Optional A0h (0x50:0x00..0xff)
    let mut probe_a0 = [0u8; 1];
    if i2c.read(BOSA_I2C_ADDR_A0, 0x00, &mut probe_a0).is_ok() {
        out.a0_present = true;
        for r in 0..256usize {
            write_delay(i2c, BOSA_I2C_ADDR_A0, r as u8, blob[r], 10_000, Some(&mut out.wrote))?;
        }
    }

    // 3. Page 0x82: Bias + Modulation LUTs (128B <- blob[0x300..0x37f])
    select_page_51(i2c, 0x82, 5000)?;
    for r in 0x80u8..=0xff {
        write_delay(i2c, BOSA_I2C_ADDR_A2, r, blob[0x300 + (r - 0x80) as usize], 3000, Some(&mut out.wrote))?;
    }

    // 4. Page 0x83: odd 0x81..0xbf + all 0xc0..0xff (96B <- blob[0x380..0x3ff])
    select_page_51(i2c, 0x83, 5000)?;
    for r in 0x80u8..=0xff {
        if r < 0xc0 && (r & 1) == 0 {
            continue;
        }
        write_delay(i2c, BOSA_I2C_ADDR_A2, r, blob[0x380 + (r - 0x80) as usize], 3000, Some(&mut out.wrote))?;
    }
    let _ = i2c.read(BOSA_I2C_ADDR_A2, 0xc0, &mut out.apd_head);

    // 5. Page 0x84: even 0x80..0xfe (64B <- blob[0x300 + off] >> 2)
    select_page_51(i2c, 0x84, 5000)?;
    for r in (0x80usize..=0xfe).step_by(2) {
        let v = blob[0x300 + (r - 0x80)] >> 2;
        write_delay(i2c, BOSA_I2C_ADDR_A2, r as u8, v, 3000, Some(&mut out.wrote))?;
    }

    // 6. Page 0x85: even 0x80..0xbe + even 0xc0..0xfe >> 1 (64B)
    select_page_51(i2c, 0x85, 5000)?;
    for r in (0x80usize..=0xfe).step_by(2) {
        let mut v = blob[0x380 + (r - 0x80)];
        if r >= 0xc0 {
            v >>= 1;
        }
        write_delay(i2c, BOSA_I2C_ADDR_A2, r as u8, v, 3000, Some(&mut out.wrote))?;
    }

    // 7. Page 0x86: even 0x80..0xbe (32B <- blob[0x380 + off] >> 5)
    select_page_51(i2c, 0x86, 5000)?;
    for r in (0x80usize..=0xbe).step_by(2) {
        let v = blob[0x380 + (r - 0x80)] >> 5;
        write_delay(i2c, BOSA_I2C_ADDR_A2, r as u8, v, 3000, Some(&mut out.wrote))?;
    }

    // 8. A2 Lower (Page 0x00, 104B)
    select_page_51(i2c, 0x00, 5000)?;
    for r in 0x00u8..=0x7f {
        if !gn28l96_lower_writable(r) {
            continue;
        }
        let mut v = blob[0x100 + r as usize];
        if r == 0x6e {
            v &= 0x40;
        }
        write_delay(i2c, BOSA_I2C_ADDR_A2, r, v, 3000, Some(&mut out.wrote))?;
    }

    // 9. Page 0x81 (113B)
    select_page_51(i2c, 0x81, 5000)?;
    for r in 0x80u8..=0xff {
        if !gn28l96_page81_writable(r) {
            continue;
        }
        write_delay(i2c, BOSA_I2C_ADDR_A2, r, blob[0x280 + (r - 0x80) as usize], 3000, Some(&mut out.wrote))?;
    }

    // 10. Page 0x80 (128B) + 0xa1 = 0x00
    select_page_51(i2c, 0x80, 5000)?;
    for r in 0x80u8..=0xff {
        write_delay(i2c, BOSA_I2C_ADDR_A2, r, blob[0x200 + (r - 0x80) as usize], 3000, Some(&mut out.wrote))?;
    }
    write_delay(i2c, BOSA_I2C_ADDR_A2, 0xa1, 0x00, 3000, Some(&mut out.wrote))?;

    // 11. Page 0x00 Upper (124B)
    select_page_51(i2c, 0x00, 5000)?;
    for r in 0x80u8..=0xff {
        if !gn28l96_upper_writable(r) {
            continue;
        }
        write_delay(i2c, BOSA_I2C_ADDR_A2, r, blob[0x180 + (r - 0x80) as usize], 3000, Some(&mut out.wrote))?;
    }

    // 12. 200ms soft-reset pulse (0x6e BIT(6)) + 0x81:0x88=0x6a + lock + I2c_mod=1
    let mut cur6e = [0u8; 1];
    let _ = i2c.read(BOSA_I2C_ADDR_A2, 0x6e, &mut cur6e);
    write_delay(i2c, BOSA_I2C_ADDR_A2, 0x6e, cur6e[0] | 0x40, 3000, None)?;
    i2c.delay_us(200_000);
    write_delay(i2c, BOSA_I2C_ADDR_A2, 0x6e, cur6e[0] & !0x40, 3000, None)?;
    select_page_51(i2c, 0x81, 5000)?;
    write_delay(i2c, BOSA_I2C_ADDR_A2, 0x88, 0x6a, 3000, None)?;
    select_page_51(i2c, 0x02, 5000)?;
    select_page_51(i2c, 0x00, 5000)?;
    unlock_ff(i2c)?;
    select_page_51(i2c, 0x81, 10_000)?;
    write_delay(i2c, BOSA_I2C_ADDR_A2, 0x8d, 0x01, 10_000, None)?;
    let _ = select_page_51(i2c, 0x00, 50_000);
    let _ = i2c.read(BOSA_I2C_ADDR_A2, 0x60, &mut out.a2_60);
    Ok(out)
}

/* --- 6. UX3326S 5744B FTTR Downstream BOSA Programmer --- */

fn ux3326s_write_seq_verify(
    i2c: &mut dyn BosaI2c,
    page: u8,
    start_reg: u8,
    data: &[u8],
    verify: bool,
    out: &mut ProgramOutcome,
) -> io::Result<()> {
    write_delay(i2c, UX3326S_I2C_ADDR, 0x7f, page, 5000, None)?;
    for (i, &b) in data.iter().enumerate() {
        write_delay(
            i2c,
            UX3326S_I2C_ADDR,
            start_reg.wrapping_add(i as u8),
            b,
            1000,
            Some(&mut out.wrote),
        )?;
    }
    if verify {
        let mut rb = vec![0u8; data.len()];
        i2c.read(UX3326S_I2C_ADDR, start_reg, &mut rb)?;
        if rb != data {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("UX3326S readback mismatch on page 0x{page:02x}"),
            ));
        }
        out.pages_verified += 1;
    }
    Ok(())
}

/// Safe UX3326S 5744B programmer (CRC32 verified, 10b/6b bit-packed, chip ID check, latch pulse).
pub fn program_ux3326s_bin(
    i2c: &mut dyn BosaI2c,
    blob: &[u8],
    force: bool,
    verify_readback: bool,
) -> io::Result<ProgramOutcome> {
    let (_stored, calc) = ux3326s_validate_calib_blob(blob)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

    let p81 = ux3326s_pack_10bit(&blob[UX3326S_OFF_PAGE81..], UX3326S_CNT_PAGE81);
    let p82 = ux3326s_pack_10bit(&blob[UX3326S_OFF_PAGE82..], UX3326S_CNT_PAGE82);
    let p83 = ux3326s_pack_10bit(&blob[UX3326S_OFF_PAGE83..], UX3326S_CNT_PAGE83);
    let p84 = ux3326s_pack_10bit(&blob[UX3326S_OFF_PAGE84..], UX3326S_CNT_PAGE84);
    let p85 = ux3326s_pack_6bit(&blob[UX3326S_OFF_PAGE85..], UX3326S_CNT_PAGE85);
    if p81.len() != UX3326S_LEN_PAGE81
        || p82.len() != UX3326S_LEN_PAGE82
        || p83.len() != UX3326S_LEN_PAGE83
        || p84.len() != UX3326S_LEN_PAGE84
        || p85.len() != UX3326S_LEN_PAGE85
    {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "UX3326S pack length mismatch"));
    }

    let mut out = ProgramOutcome {
        chip: "UX3326S".to_string(),
        crc32: calc,
        ..ProgramOutcome::default()
    };

    if !force {
        let mut coeff = [0u8; 40];
        i2c.read(UX3326S_I2C_ADDR, 0x2c, &mut coeff)?;
        if !bytes_all_zero(&coeff) {
            out.already_calibrated = true;
            return Ok(out);
        }
    }

    // Unlock UX3326S (0x7B..0x7E = {0x66, 0x99, 0x55, 0xAA}) & verify "UX3326S" @ Page 0x80:0xC4
    const UNLOCK: [u8; 4] = [0x66, 0x99, 0x55, 0xaa];
    for (i, &b) in UNLOCK.iter().enumerate() {
        write_delay(i2c, UX3326S_I2C_ADDR, 0x7b + i as u8, b, 1000, None)?;
    }
    write_delay(i2c, UX3326S_I2C_ADDR, 0x7f, 0x80, 5000, None)?;
    let mut chip_id = [0u8; 7];
    i2c.read(UX3326S_I2C_ADDR, 0xc4, &mut chip_id)?;
    if &chip_id != b"UX3326S" {
        return Err(io::Error::new(io::ErrorKind::NotFound, "UX3326S chip ID mismatch"));
    }

    // Upload LUTs & tables in exact OEM order
    ux3326s_write_seq_verify(i2c, 0x81, 0x80, &p81, verify_readback, &mut out)?;
    ux3326s_write_seq_verify(i2c, 0x82, 0x80, &p82, verify_readback, &mut out)?;
    ux3326s_write_seq_verify(i2c, 0x83, 0x80, &p83, verify_readback, &mut out)?;
    ux3326s_write_seq_verify(i2c, 0x84, 0x80, &p84, verify_readback, &mut out)?;
    ux3326s_write_seq_verify(i2c, 0x85, 0x80, &p85, verify_readback, &mut out)?;
    ux3326s_write_seq_verify(
        i2c,
        0x80,
        0x80,
        &blob[UX3326S_OFF_PAGE80..UX3326S_OFF_PAGE80 + UX3326S_LEN_PAGE80],
        verify_readback,
        &mut out,
    )?;
    ux3326s_write_seq_verify(
        i2c,
        0x80,
        0x00,
        &blob[UX3326S_OFF_LOWER_A2..UX3326S_OFF_LOWER_A2 + UX3326S_LEN_LOWER_A2],
        verify_readback,
        &mut out,
    )?;

    // Commit latch pulse (Page 0x80 reg 0x90 bit 3)
    write_delay(i2c, UX3326S_I2C_ADDR, 0x7f, 0x80, 5000, None)?;
    let mut reg90 = [0u8; 1];
    i2c.read(UX3326S_I2C_ADDR, 0x90, &mut reg90)?;
    i2c.delay_us(5000);
    write_delay(i2c, UX3326S_I2C_ADDR, 0x90, reg90[0] | 0x08, 5000, None)?;
    write_delay(i2c, UX3326S_I2C_ADDR, 0x90, reg90[0] & !0x08, 5000, None)?;
    let _ = i2c.read(UX3326S_I2C_ADDR, 0x6d, &mut out.a2_60);
    Ok(out)
}
