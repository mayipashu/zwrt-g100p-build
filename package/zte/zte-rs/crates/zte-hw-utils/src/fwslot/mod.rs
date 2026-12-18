// SPDX-License-Identifier: GPL-2.0-only
//! `zte-fwslot`: flash and select SR1010 firmware slots (dual-slot and single-slot kernel mode).

pub mod format;
pub mod mtd;

use std::io::{self, Write as _};

use self::format::{
    build_verify_regions, bump_header_serial, fmt_c_hex, format_info_json, format_info_text,
    header_matches_scan, parse_mtd_index, prepare_header_for_flash, rd32, slot_index, Package,
    SlotInfo, H_FS_SIZE, H_SERIAL, PRODUCT, SLOT_START, VER_HDR_SIZE,
};
use self::mtd::{LinuxMtdEnv, MtdDevice, MtdEnv};

const ENOSPC: i32 = 28;
const ENODEV: i32 = 19;
const EINVAL: i32 = 22;
const EIO: i32 = 5;

#[derive(Debug)]
pub struct FwError {
    msg: String,
    err: Option<io::Error>,
}

impl FwError {
    fn errno(msg: impl Into<String>, code: i32) -> Self {
        Self {
            msg: msg.into(),
            err: Some(io::Error::from_raw_os_error(code)),
        }
    }

    fn io(msg: impl Into<String>, err: io::Error) -> Self {
        Self {
            msg: msg.into(),
            err: Some(err),
        }
    }

    fn plain(msg: impl Into<String>) -> Self {
        Self {
            msg: msg.into(),
            err: None,
        }
    }

    fn print_stderr(&self) {
        match &self.err {
            Some(e) => eprintln!("zte-fwslot: {}: {}", self.msg, e),
            None => eprintln!("zte-fwslot: {}", self.msg),
        }
    }
}

/// Scan a slot for its version header (block carrying `INNER_MAGIC` at +0xf4 and valid `H_CRC`).
/// Returns `Ok(Some((offset, serial)))` when found, `Ok(None)` if no valid header exists.
pub fn slot_scan<M: MtdDevice>(m: &M) -> Result<Option<(u64, u32)>, io::Error> {
    let mut hdr = [0u8; VER_HDR_SIZE];
    let bs = m.erasesize() as u64;
    let size = m.size();
    let mut ofs = 0u64;
    while ofs + (VER_HDR_SIZE as u64) <= size {
        if m.is_bad(ofs) {
            ofs += bs;
            continue;
        }
        m.read_exact_at(ofs, &mut hdr)?;
        if let Some(serial) = header_matches_scan(&hdr) {
            return Ok(Some((ofs, serial)));
        }
        ofs += bs;
    }
    Ok(None)
}

/// Highest serial across both known slots, or `0` if neither has a valid header.
pub fn max_serial<E: MtdEnv>(env: &E) -> Result<u32, FwError> {
    let mut best = 0u32;
    for &start in &SLOT_START {
        let idx = match env.find_by_offset(start) {
            Ok(Some(i)) => i,
            Ok(None) => continue,
            Err(e) => return Err(FwError::io("open /sys/class/mtd", e)),
        };
        let dev = env
            .open_index(idx, false)
            .map_err(|e| FwError::io(format!("/dev/mtd{idx}"), e))?;
        if let Some((_, serial)) = slot_scan(&dev).map_err(|e| FwError::io("mtd read", e))? {
            if serial > best {
                best = serial;
            }
        }
    }
    Ok(best)
}

/// Verify a slot against its 512-byte version header: header CRCs, U-Boot, kernel,
/// and (when `H_FS_SIZE > 0`) root filesystem CRCs, skipping bad blocks consistently.
pub fn slot_verify<M: MtdDevice>(m: &M, hdr: &[u8; VER_HDR_SIZE]) -> Result<(), &'static str> {
    let bs = m.erasesize() as u64;
    let size = m.size();
    let (body_len, mut regions) = build_verify_regions(hdr, size)?;
    let mut buf = vec![0u8; bs as usize];
    let mut pos = 0u64;
    let mut ofs = 0u64;

    while pos < body_len {
        let n = (body_len - pos).min(bs) as usize;
        if ofs + bs > size {
            return Err("payload runs past the end of the slot");
        }
        if m.is_bad(ofs) {
            ofs += bs;
            continue;
        }
        if m.pread_exact_at(ofs, &mut buf[..n]).is_err() {
            return Err("read error");
        }
        for r in &mut regions {
            r.feed(pos, &buf[..n]);
        }
        pos += n as u64;
        ofs += bs;
    }

    for r in &regions {
        if !r.is_valid() {
            return Err(r.fail);
        }
    }
    Ok(())
}

/// Write one full erase block at or after `ofs`, skipping bad blocks and marking
/// blocks that fail writes as bad. Returns the offset immediately after the written block.
fn write_block<M: MtdDevice>(m: &mut M, mut ofs: u64, buf: &[u8]) -> Result<u64, FwError> {
    let bs = m.erasesize() as u64;
    let size = m.size();

    while ofs < size {
        if m.is_bad(ofs) {
            eprintln!("  skip bad block at {}", fmt_c_hex(ofs));
            ofs += bs;
            continue;
        }
        if m.write_block_at(ofs, buf).is_err() {
            eprintln!(
                "  write failed at {}, marking the block bad",
                fmt_c_hex(ofs)
            );
            if let Err(e) = m.mark_bad(ofs) {
                eprintln!("  could not mark the block bad: {e}");
            }
            ofs += bs;
            continue;
        }
        return Ok(ofs + bs);
    }
    Err(FwError::errno("ran out of good blocks", ENOSPC))
}

fn count_good_blocks<M: MtdDevice>(m: &M) -> u32 {
    let bs = m.erasesize() as u64;
    let size = m.size();
    let mut good = 0u32;
    let mut ofs = 0u64;
    while ofs < size {
        if !m.is_bad(ofs) {
            good += 1;
        }
        ofs += bs;
    }
    good
}

fn erase_slot<M: MtdDevice>(m: &mut M) {
    let bs = m.erasesize() as u64;
    let size = m.size();
    let mut ofs = 0u64;
    while ofs < size {
        if m.is_bad(ofs) {
            ofs += bs;
            continue;
        }
        if m.erase_block(ofs).is_err() {
            eprintln!(
                "  erase failed at {}, marking the block bad",
                fmt_c_hex(ofs)
            );
            if let Err(e) = m.mark_bad(ofs) {
                eprintln!("  could not mark the block bad: {e}");
            }
        }
        ofs += bs;
    }
}

pub fn write_and_verify_slot<M: MtdDevice>(
    m: &mut M,
    pkg: &Package,
    slot_ofs: u32,
    serial: u32,
) -> Result<(), FwError> {
    let bs = m.erasesize() as usize;
    let bs64 = bs as u64;
    let needed_blocks = ((pkg.body_len as u64 + bs64 - 1) / bs64) as u32 + 1;

    let good_blocks = count_good_blocks(m);
    if good_blocks < needed_blocks {
        eprintln!(
            "zte-fwslot: need {needed_blocks} good eraseblocks, only {good_blocks} available; flash untouched"
        );
        return Err(FwError::errno("insufficient good blocks in slot", ENOSPC));
    }

    let hdr = prepare_header_for_flash(pkg.hdr(), slot_ofs, serial);

    erase_slot(m);

    let good_blocks = count_good_blocks(m);
    if good_blocks < needed_blocks {
        eprintln!(
            "zte-fwslot: only {good_blocks} good eraseblocks remain after erase (need {needed_blocks})"
        );
        return Err(FwError::errno("ran out of good blocks after erase", ENOSPC));
    }

    let mut blk = vec![0xffu8; bs];
    let body = pkg.body();
    let mut src_ofs = 0usize;
    let mut ofs = 0u64;

    while src_ofs < body.len() {
        let left = body.len() - src_ofs;
        if left < bs {
            blk.fill(0xff);
            blk[..left].copy_from_slice(&body[src_ofs..]);
            ofs = write_block(m, ofs, &blk)?;
            break;
        } else {
            ofs = write_block(m, ofs, &body[src_ofs..src_ofs + bs])?;
            src_ofs += bs;
        }
    }

    // Version header goes in the next good block after the body.
    blk.fill(0xff);
    blk[..VER_HDR_SIZE].copy_from_slice(&hdr);
    let _ = write_block(m, ofs, &blk)?;

    // Verify both header scan and payload CRCs read back intact.
    match slot_scan(m).map_err(|e| FwError::io("mtd read", e))? {
        Some((_, read_serial)) if read_serial == serial => {}
        _ => return Err(FwError::errno("header verify failed after flash", EIO)),
    }
    if let Err(why) = slot_verify(m, &hdr) {
        return Err(FwError::plain(format!("verify after flash failed: {why}")));
    }
    Ok(())
}

fn load_package_file(path: &str) -> Result<Package, FwError> {
    let data = std::fs::read(path).map_err(|e| FwError::io(path, e))?;
    Package::parse(data).map_err(|msg| FwError::errno(msg, EINVAL))
}

fn cmd_check(path: &str) -> Result<(), FwError> {
    let p = load_package_file(path)?;
    if p.fs_size() == 0 {
        return Err(FwError::errno(
            "kernel-only package cannot be flashed as a standalone dual-slot firmware",
            EINVAL,
        ));
    }
    eprintln!("ok: valid SR1010 package for {PRODUCT}");
    Ok(())
}

fn cmd_check_kernel(path: &str) -> Result<(), FwError> {
    let p = load_package_file(path)?;
    if p.fs_size() != 0 {
        return Err(FwError::errno(
            "expected kernel-only SR1010 slot package (H_FS_SIZE=0)",
            EINVAL,
        ));
    }
    eprintln!("ok: valid SR1010 kernel-slot package for {PRODUCT}");
    Ok(())
}

pub fn cmd_flash<E: MtdEnv>(env: &E, path: &str) -> Result<(), FwError> {
    let p = load_package_file(path)?;
    if p.fs_size() == 0 {
        return Err(FwError::errno(
            "kernel-only package requires flash-single",
            EINVAL,
        ));
    }
    let running = slot_index(env.running_slot_offset());
    if running < 0 {
        return Err(FwError::errno("cannot tell which slot is running", ENODEV));
    }
    let target_slot = (running ^ 1) as usize;

    let idx = env
        .find_by_offset(SLOT_START[target_slot])
        .map_err(|e| FwError::io("open /sys/class/mtd", e))?
        .ok_or_else(|| FwError::errno("target slot partition not found", ENODEV))?;

    let mut dev = env
        .open_index(idx, true)
        .map_err(|e| FwError::io(format!("/dev/mtd{idx}"), e))?;
    let bs = dev.erasesize() as u64;
    if dev.size() < bs || (p.body_len as u64) > dev.size() - bs {
        return Err(FwError::errno("package larger than slot", ENOSPC));
    }

    let serial = max_serial(env)?.wrapping_add(1);
    eprintln!(
        "flashing slot {target_slot} (mtd{idx}), serial {serial}, body {}",
        fmt_c_hex(p.body_len as u64)
    );
    write_and_verify_slot(&mut dev, &p, SLOT_START[target_slot], serial)?;
    eprintln!("ok: slot {target_slot} now holds serial {serial}; reboot to run it");
    Ok(())
}

pub fn cmd_flash_single<E: MtdEnv>(env: &E, dev_arg: &str, path: &str) -> Result<(), FwError> {
    let p = load_package_file(path)?;
    if p.fs_size() != 0 {
        return Err(FwError::errno(
            "flash-single only accepts kernel-only SR1010 Max packages (H_FS_SIZE=0)",
            EINVAL,
        ));
    }

    let idx = parse_mtd_index(dev_arg);
    let devpath = match idx {
        Some(i) if !dev_arg.contains('/') => format!("/dev/mtd{i}"),
        _ => dev_arg.to_string(),
    };

    let mut slot_ofs = SLOT_START[0];
    if let Some(i) = idx {
        if let Some(sys_ofs) = env.sysfs_u(i, "offset") {
            if sys_ofs >= 0 {
                slot_ofs = sys_ofs as u32;
            }
        }
    }

    let mut dev = env
        .open_path(&devpath, true)
        .map_err(|e| FwError::io(&devpath, e))?;
    let bs = dev.erasesize() as u64;
    if dev.size() < bs || (p.body_len as u64) > dev.size() - bs {
        return Err(FwError::errno(
            "package larger than target MTD partition",
            ENOSPC,
        ));
    }

    let mut serial = max_serial(env)?;
    if let Some((_, cur_serial)) = slot_scan(&dev).map_err(|e| FwError::io("mtd read", e))? {
        if cur_serial > serial {
            serial = cur_serial;
        }
    }
    serial = serial.wrapping_add(1);

    eprintln!(
        "flashing single slot {devpath} (start {}), serial {serial}, body {}, fs {}",
        fmt_c_hex(slot_ofs as u64),
        fmt_c_hex(p.body_len as u64),
        fmt_c_hex(rd32(p.hdr(), H_FS_SIZE) as u64)
    );
    write_and_verify_slot(&mut dev, &p, slot_ofs, serial)?;
    eprintln!("ok: {devpath} now holds serial {serial}");
    Ok(())
}

pub fn cmd_switch<E: MtdEnv>(env: &E) -> Result<(), FwError> {
    let running = slot_index(env.running_slot_offset());
    if running < 0 {
        return Err(FwError::errno("cannot tell which slot is running", ENODEV));
    }
    let other = (running ^ 1) as usize;

    let idx = env
        .find_by_offset(SLOT_START[other])
        .map_err(|e| FwError::io("open /sys/class/mtd", e))?
        .ok_or_else(|| FwError::errno("other slot partition not found", ENODEV))?;

    let mut dev = env
        .open_index(idx, true)
        .map_err(|e| FwError::io(format!("/dev/mtd{idx}"), e))?;

    let hpos = match slot_scan(&dev).map_err(|e| FwError::io("mtd read", e))? {
        Some((pos, _)) => pos,
        None => {
            return Err(FwError::plain(format!("slot {other} holds no firmware")));
        }
    };

    let mut hdr = [0u8; VER_HDR_SIZE];
    dev.read_exact_at(hpos, &mut hdr)
        .map_err(|e| FwError::io("mtd read", e))?;

    // The bootloader does not fall back: never point it at a broken slot.
    if let Err(why) = slot_verify(&dev, &hdr) {
        return Err(FwError::plain(format!(
            "slot {other} is damaged ({why}), not switching"
        )));
    }

    let new_serial = max_serial(env)?.wrapping_add(1);
    bump_header_serial(&mut hdr, new_serial);

    let bs = dev.erasesize() as usize;
    let mut blk = vec![0xffu8; bs];
    blk[..VER_HDR_SIZE].copy_from_slice(&hdr);

    dev.erase_block(hpos)
        .map_err(|e| FwError::io("erase header block", e))?;
    dev.write_block_at(hpos, &blk)
        .map_err(|e| FwError::io("write header", e))?;

    eprintln!(
        "ok: next boot selects slot {other} (serial {})",
        rd32(&hdr, H_SERIAL)
    );
    Ok(())
}

pub fn read_slot_info<E: MtdEnv>(env: &E, s: usize) -> Result<SlotInfo, FwError> {
    let mut si = SlotInfo::default();
    let idx = match env
        .find_by_offset(SLOT_START[s])
        .map_err(|e| FwError::io("open /sys/class/mtd", e))?
    {
        Some(i) => i,
        None => return Ok(si),
    };
    si.mtd = idx;
    let dev = env
        .open_index(idx, false)
        .map_err(|e| FwError::io(format!("/dev/mtd{idx}"), e))?;
    if let Some((hpos, _)) = slot_scan(&dev).map_err(|e| FwError::io("mtd read", e))? {
        si.hpos = hpos as i64;
        si.valid = true;
        dev.read_exact_at(hpos, &mut si.hdr)
            .map_err(|e| FwError::io("mtd read", e))?;
    }
    Ok(si)
}

pub fn render_info<E: MtdEnv>(env: &E, json: bool) -> Result<String, FwError> {
    let running = slot_index(env.running_slot_offset());
    let si = [read_slot_info(env, 0)?, read_slot_info(env, 1)?];
    Ok(if json {
        format_info_json(running, &si)
    } else {
        format_info_text(running, &si)
    })
}

fn cmd_info<E: MtdEnv>(env: &E, json: bool) -> Result<(), FwError> {
    let text = render_info(env, json)?;
    let mut out = io::stdout().lock();
    let _ = out.write_all(text.as_bytes());
    let _ = out.flush();
    Ok(())
}

fn print_usage() {
    eprint!(
        "usage: zte-fwslot check <package.bin>               verify a dual-slot package\n\
         \x20      zte-fwslot check-kernel <kernel-slot.bin>    verify a kernel-only slot package\n\
         \x20      zte-fwslot flash <package.bin>               write package to the inactive slot\n\
         \x20      zte-fwslot flash-single <mtd> <package.bin>  write slot package to a single MTD\n\
         \x20      zte-fwslot switch                            check the other slot and select it\n\
         \x20      zte-fwslot info [-j]                         show both slots, -j as JSON\n"
    );
}

/// Entry point matching C-style `argv` (`args[0]` = applet name, `args[1..]` = CLI args).
pub fn main_zte_fwslot(args: &[String]) -> i32 {
    let env = LinuxMtdEnv;
    run_with_env(&env, args)
}

pub fn run_with_env<E: MtdEnv>(env: &E, args: &[String]) -> i32 {
    let cli: Vec<&str> = args.iter().skip(1).map(|s| s.as_str()).collect();
    let res = match cli.as_slice() {
        ["flash", pkg] => cmd_flash(env, pkg),
        ["flash-single", dev, pkg] => cmd_flash_single(env, dev, pkg),
        ["check", pkg] => cmd_check(pkg),
        ["check-kernel", pkg] => cmd_check_kernel(pkg),
        ["switch"] => cmd_switch(env),
        ["info"] => cmd_info(env, false),
        ["info", "-j"] => cmd_info(env, true),
        _ => {
            print_usage();
            return 1;
        }
    };
    match res {
        Ok(()) => 0,
        Err(e) => {
            e.print_stderr();
            1
        }
    }
}
