// SPDX-License-Identifier: GPL-2.0-only
//! Linux SPI sysfs, I2C UX3326S probe/calibration, dual-register hardware laser
//! safety interlock, and `mtd3` RO JFFS2 auto-extraction adapters.

use crate::sys_linux::{i2c_rdwr_read_chunk, i2c_rdwr_write_byte, mount_jffs2_ro, sleep_ms, umount_path};
use crate::ux3326s_fttr::math::{
    coeffs_are_calibrated, decode_ddm, pack_10bit, pack_6bit, validate_calib_blob,
};
use crate::ux3326s_fttr::parse::{
    of_compatible_matches_zx201, parse_calib_state_text, parse_fttr_kv_text, parse_gpon_snapshot,
    parse_miniolt_runtime_json, parse_serdes_snapshot, parse_sysfs_text,
};
use crate::ux3326s_fttr::{
    FttrCalibResult, FttrStatus, Ux3326sState, Zx201State, UX3326S_CHIP_ID_LEN,
    UX3326S_CHIP_ID_MAGIC, UX3326S_CNT_PAGE81, UX3326S_CNT_PAGE82, UX3326S_CNT_PAGE83,
    UX3326S_CNT_PAGE84, UX3326S_CNT_PAGE85, UX3326S_I2C_READ_CHUNK, UX3326S_LEN_LOWER_A2,
    UX3326S_LEN_PAGE80, UX3326S_LEN_PAGE81, UX3326S_LEN_PAGE82, UX3326S_LEN_PAGE83,
    UX3326S_LEN_PAGE84, UX3326S_LEN_PAGE85, UX3326S_OFF_LOWER_A2, UX3326S_OFF_PAGE80,
    UX3326S_OFF_PAGE81, UX3326S_OFF_PAGE82, UX3326S_OFF_PAGE83, UX3326S_OFF_PAGE84,
    UX3326S_OFF_PAGE85, UX3326S_REG_CALIB_COEFF_LEN, UX3326S_REG_CALIB_COEFF_START,
    UX3326S_REG_DDM_LEN, UX3326S_REG_DDM_START, UX3326S_REG_P80_CHIP_ID, UX3326S_REG_P80_LATCH,
    UX3326S_REG_PAGE_SEL, UX3326S_REG_PASSWD0, UX3326S_UNLOCK_SEQ, ZTE_FTTR_CALIB_FILE_SIZE,
    ZTE_FTTR_CALIB_STATE, ZTE_FTTR_CTRL_PATH, ZTE_FTTR_I2C_BUS_DEFAULT, ZTE_FTTR_MINIOLT_STATE,
    ZTE_FTTR_SYSFS_PATH, ZTE_FTTR_UX3326S_ADDR, ZTE_ZX201_SPI_ROOT,
};
use std::fs;
use std::os::raw::c_int;
use std::path::Path;
use zte_sys::libc_ffi::{self, OwnedFd, EACCES, EINVAL, EIO, ENODEV, ENOENT, O_CLOEXEC, O_RDWR};
use zte_sys::uapi_shm::ZTE_FTTR_TX_VALID;

fn read_text_bounded(path: &Path, max_len: usize) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    if bytes.is_empty() || bytes.len() + 1 >= max_len || bytes.contains(&0) {
        return None;
    }
    String::from_utf8(bytes).ok()
}

fn zx201_read_attrs(root: &str, names: &[(&str, usize)]) -> Option<Vec<Option<String>>> {
    let entries = fs::read_dir(root).ok()?;
    for ent in entries.flatten() {
        let fname = ent.file_name().to_string_lossy().into_owned();
        if !fname.starts_with("spi") {
            continue;
        }
        let compat_path = ent.path().join("of_node").join("compatible");
        let compat_bytes = match fs::read(compat_path) {
            Ok(b) => b,
            Err(_) => continue,
        };
        if !of_compatible_matches_zx201(&compat_bytes) {
            continue;
        }
        let mut results = Vec::with_capacity(names.len());
        let mut any = false;
        for &(attr, max_len) in names {
            let val = read_text_bounded(&ent.path().join(attr), max_len);
            if val.is_some() {
                any = true;
            }
            results.push(val);
        }
        if any {
            return Some(results);
        }
    }
    None
}

/// Reads `ethernet_links` from a compatible `zte,zx279201` SPI device under `root`.
pub fn read_zx201_links(root: &str) -> Option<String> {
    let vals = zx201_read_attrs(root, &[("ethernet_links", 512)])?;
    vals.into_iter().next().flatten()
}

/// Finds the full sysfs path to `attr_name` under a compatible `zte,zx279201` SPI device.
pub fn find_spi_attr(root: &str, attr_name: &str) -> Option<String> {
    if root.is_empty() || attr_name.is_empty() {
        return None;
    }
    let entries = fs::read_dir(root).ok()?;
    for ent in entries.flatten() {
        let fname = ent.file_name().to_string_lossy().into_owned();
        if !fname.starts_with("spi") {
            continue;
        }
        let compat_bytes = match fs::read(ent.path().join("of_node").join("compatible")) {
            Ok(b) => b,
            Err(_) => continue,
        };
        if !of_compatible_matches_zx201(&compat_bytes) {
            continue;
        }
        let attr_path = ent.path().join(attr_name);
        if fs::File::open(&attr_path).is_ok() {
            return attr_path.to_str().map(|s| s.to_string());
        }
    }
    None
}

/// Reads `miniolt_serdes`, `miniolt_gpon`, and `fttr_status` from a compatible ZX279201 SPI node.
pub fn read_spi(root: &str) -> Option<Zx201State> {
    let vals = zx201_read_attrs(
        root,
        &[
            ("miniolt_serdes", 128),
            ("miniolt_gpon", 96),
            ("fttr_status", 768),
        ],
    )?;

    let mut st = Zx201State::default();
    if let Some(ref serdes) = vals[0] {
        if let Some(flags) = parse_serdes_snapshot(serdes) {
            st.flags |= flags;
        }
    }
    if let Some(ref gpon) = vals[1] {
        if let Some(flags) = parse_gpon_snapshot(gpon) {
            st.flags |= flags;
        }
    }
    if let Some(ref fstatus) = vals[2] {
        st.tx_disable = true;
        let _ = parse_fttr_kv_text(fstatus, &mut st);
    }
    st.present = st.flags != 0 || st.chip_id != 0;
    st.present.then_some(st)
}

/// Reads and parses a legacy/direct `zx279201_fttr` sysfs file.
pub fn parse_sysfs_file(path: &str) -> Option<Zx201State> {
    if path.is_empty() {
        return None;
    }
    let text = fs::read_to_string(path).ok()?;
    parse_sysfs_text(&text)
}

// --- Linux I2C Chunked Low-Level Helpers ---

fn i2c_open_bus(bus: i32) -> Result<OwnedFd, i32> {
    if !(0..=63).contains(&bus) {
        return Err(-EINVAL);
    }
    let devpath = format!("/dev/i2c-{bus}");
    OwnedFd::open(&devpath, O_RDWR | O_CLOEXEC, 0)
        .map_err(|e| -e.raw_os_error().unwrap_or(ENOENT))
}

/// Reads a register block in `<= 16`-byte chunks (safely below ZX279133 32B I2C FIFO).
pub fn i2c_read_block(fd: c_int, addr: u8, reg: u8, buf: &mut [u8]) -> Result<(), i32> {
    let mut off = 0usize;
    while off < buf.len() {
        let cur_reg = reg.wrapping_add(off as u8);
        let chunk = (buf.len() - off).min(UX3326S_I2C_READ_CHUNK);
        i2c_rdwr_read_chunk(fd, addr, cur_reg, &mut buf[off..off + chunk]).map_err(|e| -e)?;
        off += chunk;
    }
    Ok(())
}

fn i2c_write_byte(fd: c_int, addr: u8, reg: u8, val: u8, post_delay_ms: u32) -> Result<(), i32> {
    i2c_rdwr_write_byte(fd, addr, reg, val).map_err(|e| -e)?;
    if post_delay_ms > 0 {
        sleep_ms(post_delay_ms);
    }
    Ok(())
}

fn i2c_write_seq(
    fd: c_int,
    addr: u8,
    start_reg: u8,
    data: &[u8],
    per_byte_ms: u32,
    bytes_written: Option<&mut u32>,
) -> Result<(), i32> {
    let mut counter = bytes_written;
    for (i, &b) in data.iter().enumerate() {
        i2c_write_byte(fd, addr, start_reg.wrapping_add(i as u8), b, per_byte_ms)?;
        if let Some(ref mut cnt) = counter {
            **cnt += 1;
        }
    }
    Ok(())
}

fn select_page(fd: c_int, addr: u8, page: u8) -> Result<(), i32> {
    i2c_write_byte(fd, addr, UX3326S_REG_PAGE_SEL, page, 5)
}

fn verify_region(fd: c_int, addr: u8, start_reg: u8, expected: &[u8]) -> Result<(), i32> {
    if expected.len() > 112 {
        return Err(-EINVAL);
    }
    let mut rb = [0u8; 112];
    i2c_read_block(fd, addr, start_reg, &mut rb[..expected.len()])?;
    if &rb[..expected.len()] == expected {
        Ok(())
    } else {
        Err(-EIO)
    }
}

fn resolve_fttr_paths() -> (String, String) {
    if let (Some(ctrl), Some(status)) = (
        find_spi_attr(ZTE_ZX201_SPI_ROOT, "fttr_ctrl"),
        find_spi_attr(ZTE_ZX201_SPI_ROOT, "fttr_status"),
    ) {
        return (ctrl, status);
    }
    (
        ZTE_FTTR_CTRL_PATH.to_string(),
        ZTE_FTTR_SYSFS_PATH.to_string(),
    )
}

/// Dual-register hardware laser safety interlock:
/// Writes `tx_disable=1\n` to `ctrl_path` (which asserts both ZX279201 `0x004400` bit 0
/// and FPP GPON `0x030400` bit 0 `pondis_soft`), then reads back `status_path` and
/// rejects calibration with `-EACCES` unless `ZTE_FTTR_TX_VALID` and `tx_disable == true`
/// are both confirmed in hardware.
pub fn assert_laser_tx_disable_paths(ctrl_path: &str, status_path: &str) -> Result<(), i32> {
    fs::write(ctrl_path, "tx_disable=1\n").map_err(|e| -e.raw_os_error().unwrap_or(EIO))?;
    let verify_st = parse_sysfs_file(status_path).ok_or(-EACCES)?;
    if (verify_st.flags & ZTE_FTTR_TX_VALID) == 0 || !verify_st.tx_disable {
        return Err(-EACCES);
    }
    Ok(())
}

pub fn assert_laser_tx_disable(ctrl_override: Option<&str>) -> Result<(), i32> {
    let (ctrl_path, status_path) = match ctrl_override.filter(|s| !s.is_empty()) {
        Some(c) => {
            let st = find_spi_attr(ZTE_ZX201_SPI_ROOT, "fttr_status")
                .unwrap_or_else(|| ZTE_FTTR_SYSFS_PATH.to_string());
            (c.to_string(), st)
        }
        None => resolve_fttr_paths(),
    };
    assert_laser_tx_disable_paths(&ctrl_path, &status_path)
}

fn try_bob_reset_if_enabled() {
    let (ctrl_path, _) = resolve_fttr_paths();
    let _ = fs::write(ctrl_path, "bob_reset=1\n");
}

fn write_calib_state_file(path: &str, res: &FttrCalibResult) {
    let chip = if res.chip_id.is_empty() {
        UX3326S_CHIP_ID_MAGIC
    } else {
        &res.chip_id
    };
    let status = if res.already_calibrated {
        "already_calibrated"
    } else {
        "calibrated"
    };
    let content = format!(
        "chip={chip}\n\
         calib_status={status}\n\
         calib_part=mtd3:parameter tags\n\
         calib_bytes={}\n\
         crc32=0x{:08x}\n",
        res.bytes_written, res.crc_computed
    );
    let _ = fs::write(path, content);
}

/// Strictly READ-ONLY UX3326S I2C probe:
/// - Reads Lower Page `0x2C..0x53` (40 B) to check calibration presence.
/// - Reads Lower Page `0x6D..0x76` (10 B) for live DDM.
/// - NEVER writes unlock password `0x7B..0x7E` or page select `0x7F`!
pub fn probe_ux3326s(bus: i32, addr: u8) -> Ux3326sState {
    let mut out = Ux3326sState {
        i2c_bus: if bus >= 0 {
            bus
        } else {
            ZTE_FTTR_I2C_BUS_DEFAULT
        },
        i2c_addr: if addr != 0 {
            addr
        } else {
            ZTE_FTTR_UX3326S_ADDR
        },
        chip: UX3326S_CHIP_ID_MAGIC.to_string(),
        calib_status: "uncalibrated".to_string(),
        calib_part: "mtd3:parameter tags".to_string(),
        ..Default::default()
    };

    let fd = match i2c_open_bus(out.i2c_bus) {
        Ok(f) => f,
        Err(_) => return out,
    };

    let mut coeff = [0u8; UX3326S_REG_CALIB_COEFF_LEN];
    let mut raw_ddm = [0u8; UX3326S_REG_DDM_LEN];
    if i2c_read_block(fd.raw(), out.i2c_addr, UX3326S_REG_CALIB_COEFF_START, &mut coeff).is_err()
        || i2c_read_block(fd.raw(), out.i2c_addr, UX3326S_REG_DDM_START, &mut raw_ddm).is_err()
    {
        return out;
    }

    out.present = true;
    let cal = coeffs_are_calibrated(&coeff);
    decode_ddm(&raw_ddm, cal, &mut out);
    out.calib_status = if cal {
        "calibrated".to_string()
    } else {
        "uncalibrated".to_string()
    };
    if let Ok(text) = fs::read_to_string(ZTE_FTTR_CALIB_STATE) {
        parse_calib_state_text(&text, &mut out);
    }
    if !cal {
        // Hardware POR always overrides stale state file
        out.calib_status = "uncalibrated".to_string();
    }
    out
}

/// Collects complete FTTR Mini-OLT + UX3326S telemetry status.
pub fn collect_status(bus_override: Option<i32>, sysfs_override: Option<&str>) -> FttrStatus {
    let sysfs_path = sysfs_override
        .filter(|s| !s.is_empty())
        .unwrap_or(ZTE_FTTR_SYSFS_PATH);
    let bus = bus_override
        .filter(|&b| b >= 0)
        .unwrap_or(ZTE_FTTR_I2C_BUS_DEFAULT);

    let mut out = FttrStatus::default();
    let zx_opt = if sysfs_override.is_some_and(|s| !s.is_empty()) {
        parse_sysfs_file(sysfs_path)
    } else {
        read_spi(ZTE_ZX201_SPI_ROOT).or_else(|| parse_sysfs_file(sysfs_path))
    };
    if let Some(zx) = zx_opt {
        out.zx201 = zx;
    }

    out.bosa = probe_ux3326s(bus, ZTE_FTTR_UX3326S_ADDR);
    if out.bosa.calibrated {
        out.miniolt_phase = "calibrated".to_string();
    }
    if let Ok(text) = fs::read_to_string(ZTE_FTTR_MINIOLT_STATE) {
        parse_miniolt_runtime_json(&text, &mut out);
    }
    out.present = out.zx201.present || out.bosa.present;
    out
}

/// Opt-in safe UX3326S calibration from a verified 5,744-byte `bob_ux3326s.bin`.
/// Always enforces dual-register `tx_disable=1` interlock before/during/after calibration
/// and never enables the laser.
pub fn calibrate_from_file(
    blob_path: &str,
    bus: i32,
    force: bool,
    verify_readback: bool,
) -> Result<FttrCalibResult, i32> {
    if blob_path.is_empty() {
        return Err(-EINVAL);
    }
    let meta = fs::metadata(blob_path).map_err(|e| -e.raw_os_error().unwrap_or(ENOENT))?;
    if !meta.is_file() || (meta.len() as usize) != ZTE_FTTR_CALIB_FILE_SIZE {
        return Err(-EINVAL);
    }
    let blob = fs::read(blob_path).map_err(|e| -e.raw_os_error().unwrap_or(ENOENT))?;
    if blob.len() != ZTE_FTTR_CALIB_FILE_SIZE {
        return Err(-EINVAL);
    }

    let (crc_stored, crc_computed) = validate_calib_blob(&blob)?;
    let mut res = FttrCalibResult {
        crc_stored,
        crc_computed,
        ..Default::default()
    };

    // LASER SAFETY GUARD: force ZX279201 tx_disable=1 before I2C writes
    assert_laser_tx_disable(None)?;

    let p81 = pack_10bit(&blob[UX3326S_OFF_PAGE81..], UX3326S_CNT_PAGE81);
    let p82 = pack_10bit(&blob[UX3326S_OFF_PAGE82..], UX3326S_CNT_PAGE82);
    let p83 = pack_10bit(&blob[UX3326S_OFF_PAGE83..], UX3326S_CNT_PAGE83);
    let p84 = pack_10bit(&blob[UX3326S_OFF_PAGE84..], UX3326S_CNT_PAGE84);
    let p85 = pack_6bit(&blob[UX3326S_OFF_PAGE85..], UX3326S_CNT_PAGE85);
    if p81.len() != UX3326S_LEN_PAGE81
        || p82.len() != UX3326S_LEN_PAGE82
        || p83.len() != UX3326S_LEN_PAGE83
        || p84.len() != UX3326S_LEN_PAGE84
        || p85.len() != UX3326S_LEN_PAGE85
    {
        return Err(-EINVAL);
    }

    let fd = i2c_open_bus(if bus >= 0 {
        bus
    } else {
        ZTE_FTTR_I2C_BUS_DEFAULT
    })?;
    let raw_fd = fd.raw();

    if !force {
        let mut coeff = [0u8; UX3326S_REG_CALIB_COEFF_LEN];
        i2c_read_block(raw_fd, ZTE_FTTR_UX3326S_ADDR, UX3326S_REG_CALIB_COEFF_START, &mut coeff)?;
        if coeffs_are_calibrated(&coeff) {
            res.chip_id = UX3326S_CHIP_ID_MAGIC.to_string();
            res.already_calibrated = true;
            write_calib_state_file(ZTE_FTTR_CALIB_STATE, &res);
            return Ok(res);
        }
    }

    // Optional clean POR pulse if fttr_ctrl_en is active; immediately re-assert laser OFF.
    try_bob_reset_if_enabled();
    assert_laser_tx_disable(None)?;

    // Unlock UX3326S (0x7B..0x7E) & verify "UX3326S" @ Page 0x80 0xC4..0xCA
    i2c_write_seq(
        raw_fd,
        ZTE_FTTR_UX3326S_ADDR,
        UX3326S_REG_PASSWD0,
        &UX3326S_UNLOCK_SEQ,
        1,
        None,
    )?;
    select_page(raw_fd, ZTE_FTTR_UX3326S_ADDR, 0x80)?;
    let mut chip_id = [0u8; UX3326S_CHIP_ID_LEN];
    i2c_read_block(raw_fd, ZTE_FTTR_UX3326S_ADDR, UX3326S_REG_P80_CHIP_ID, &mut chip_id)?;
    res.chip_id = String::from_utf8_lossy(&chip_id).into_owned();
    if &chip_id != UX3326S_CHIP_ID_MAGIC.as_bytes() {
        return Err(-ENODEV);
    }

    // Upload LUTs & tables in exact OEM load_A2_Table_to_UX3326S order
    let pages: &[(u8, u8, &[u8])] = &[
        (0x81, 0x80, &p81),
        (0x82, 0x80, &p82),
        (0x83, 0x80, &p83),
        (0x84, 0x80, &p84),
        (0x85, 0x80, &p85),
        (
            0x80,
            0x80,
            &blob[UX3326S_OFF_PAGE80..UX3326S_OFF_PAGE80 + UX3326S_LEN_PAGE80],
        ),
        (
            0x80,
            0x00,
            &blob[UX3326S_OFF_LOWER_A2..UX3326S_OFF_LOWER_A2 + UX3326S_LEN_LOWER_A2],
        ),
    ];

    for &(page, start_reg, data) in pages {
        select_page(raw_fd, ZTE_FTTR_UX3326S_ADDR, page)?;
        i2c_write_seq(
            raw_fd,
            ZTE_FTTR_UX3326S_ADDR,
            start_reg,
            data,
            1,
            Some(&mut res.bytes_written),
        )?;
        if verify_readback {
            verify_region(raw_fd, ZTE_FTTR_UX3326S_ADDR, start_reg, data)?;
            res.pages_verified += 1;
        }
    }

    // Commit latch pulse (OEM init_UX3326S: Page 0x80 reg 0x90 bit 3)
    select_page(raw_fd, ZTE_FTTR_UX3326S_ADDR, 0x80)?;
    let mut reg90 = [0u8; 1];
    i2c_read_block(raw_fd, ZTE_FTTR_UX3326S_ADDR, UX3326S_REG_P80_LATCH, &mut reg90)?;
    sleep_ms(5);
    i2c_write_byte(
        raw_fd,
        ZTE_FTTR_UX3326S_ADDR,
        UX3326S_REG_P80_LATCH,
        reg90[0] | 0x08,
        5,
    )?;
    i2c_write_byte(
        raw_fd,
        ZTE_FTTR_UX3326S_ADDR,
        UX3326S_REG_P80_LATCH,
        reg90[0] & !0x08,
        5,
    )?;

    // Re-assert tx_disable=1 post-calibration (laser stays OFF until OLT start)
    let _ = assert_laser_tx_disable(None);
    write_calib_state_file(ZTE_FTTR_CALIB_STATE, &res);
    Ok(res)
}

/// Locates `bob_ux3326s.bin` inside factory RO JFFS2 MTD partition (`parameter tags` / `usercfg`)
/// or `/etc/bob_ux3326s.bin` and performs safe calibration.
pub fn calibrate_auto_mtd3(
    bus: i32,
    force: bool,
    verify_readback: bool,
) -> Result<FttrCalibResult, i32> {
    const PART_NAMES: &[&str] = &["parameter tags", "parameter_tags", "tagparam", "usercfg"];
    const REL_NAMES: &[&str] = &[
        "bob_ux3326s.bin",
        "BOB_UX3326S.bin",
        "bob/bob_ux3326s.bin",
        "bobdefault_ux3326s.bin",
    ];
    let mut last_err = -ENOENT;

    if let Ok(text) = fs::read_to_string("/proc/mtd") {
        let pid = unsafe { libc_ffi::getpid() };
        for line in text.lines() {
            if !line.starts_with("mtd") {
                continue;
            }
            let colon = match line.find(':') {
                Some(i) => i,
                None => continue,
            };
            let q1 = match line[colon..].find('"') {
                Some(i) => colon + i,
                None => continue,
            };
            let q2 = match line[q1 + 1..].find('"') {
                Some(i) => q1 + 1 + i,
                None => continue,
            };
            let name = &line[q1 + 1..q2];
            if !PART_NAMES.contains(&name) {
                continue;
            }
            let mtd_num: u32 = match line[3..colon].parse() {
                Ok(n) => n,
                Err(_) => continue,
            };

            let blk_dev = format!("/dev/mtdblock{mtd_num}");
            let mnt_dir = format!("/tmp/.zte-fttr-mtd-{pid}-{mtd_num}");
            let _ = fs::create_dir(&mnt_dir);
            if let Err(err) = mount_jffs2_ro(&blk_dev, &mnt_dir) {
                last_err = -err;
                let _ = fs::remove_dir(&mnt_dir);
                continue;
            }

            let mut found = None;
            for &rel in REL_NAMES {
                let cand = format!("{mnt_dir}/{rel}");
                if let Ok(meta) = fs::metadata(&cand) {
                    if meta.is_file() && (meta.len() as usize) == ZTE_FTTR_CALIB_FILE_SIZE {
                        found = Some(cand);
                        break;
                    }
                }
            }
            if let Some(cand) = found {
                let rc = calibrate_from_file(&cand, bus, force, verify_readback);
                let _ = umount_path(&mnt_dir);
                let _ = fs::remove_dir(&mnt_dir);
                return rc;
            }
            let _ = umount_path(&mnt_dir);
            let _ = fs::remove_dir(&mnt_dir);
        }
    }

    if Path::new("/etc/bob_ux3326s.bin").exists() {
        return calibrate_from_file("/etc/bob_ux3326s.bin", bus, force, verify_readback);
    }
    Err(last_err)
}
