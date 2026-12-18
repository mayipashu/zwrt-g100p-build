// SPDX-License-Identifier: GPL-2.0-only
//! Comprehensive unit & simulated NAND flash parity tests for `zte-fwslot`,
//! covering every scenario in `package/zte/zte-fwslot/test/run.sh`.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::path::PathBuf;
use std::rc::Rc;

use zte_hw_utils::fwslot::format::{
    crc32, fmt_c_hex, parse_c_long, parse_mtd_index, push_c_json_str, rd32, wr32, Package,
    H_BUILD, H_CRC, H_CRC2, H_FS_CRC, H_FS_FILEOFS, H_FS_SIZE, H_FW_SIZE, H_INNER_MAGIC,
    H_KERNEL_CRC, H_KERNEL_FILEOFS, H_KERNEL_SIZE, H_PRODUCT, H_SERIAL, H_SLOT_START, H_UBOOT_CRC,
    H_VERSION, INNER_MAGIC, KERNEL_MAGIC_SIZE, OUTER_HDR_SIZE, OUTER_MAGIC, PRODUCT, SLOT_START,
    UBOOT_SIZE, VER_HDR_SIZE,
};
use zte_hw_utils::fwslot::mtd::{MtdDevice, MtdEnv};
use zte_hw_utils::fwslot::{render_info, run_with_env};

const ERASESIZE: u32 = 0x20000;

struct FakeMtdState {
    data: Vec<u8>,
    erasesize: u32,
    bad_blocks: BTreeSet<u64>,
    erase_fail_blocks: BTreeSet<u64>,
    write_fail_blocks: BTreeSet<u64>,
    marked_bad: Vec<u64>,
}

impl FakeMtdState {
    fn new(size: usize) -> Self {
        Self {
            data: vec![0xffu8; size],
            erasesize: ERASESIZE,
            bad_blocks: BTreeSet::new(),
            erase_fail_blocks: BTreeSet::new(),
            write_fail_blocks: BTreeSet::new(),
            marked_bad: Vec::new(),
        }
    }

    fn blk(&self, ofs: u64) -> u64 {
        (ofs / self.erasesize as u64) * self.erasesize as u64
    }
}

struct FakeMtdHandle {
    state: Rc<RefCell<FakeMtdState>>,
}

impl MtdDevice for FakeMtdHandle {
    fn size(&self) -> u64 {
        self.state.borrow().data.len() as u64
    }

    fn erasesize(&self) -> u32 {
        self.state.borrow().erasesize
    }

    fn is_bad(&self, ofs: u64) -> bool {
        let s = self.state.borrow();
        let b = s.blk(ofs);
        s.bad_blocks.contains(&b) || s.marked_bad.contains(&b)
    }

    fn mark_bad(&mut self, ofs: u64) -> io::Result<()> {
        let mut s = self.state.borrow_mut();
        let b = s.blk(ofs);
        s.marked_bad.push(b);
        Ok(())
    }

    fn erase_block(&mut self, ofs: u64) -> io::Result<()> {
        let mut s = self.state.borrow_mut();
        let b = s.blk(ofs);
        let bs = s.erasesize as usize;
        if s.erase_fail_blocks.contains(&b) {
            return Err(io::Error::from_raw_os_error(5));
        }
        let start = b as usize;
        s.data[start..start + bs].fill(0xff);
        Ok(())
    }

    fn read_exact_at(&self, ofs: u64, buf: &mut [u8]) -> io::Result<()> {
        let s = self.state.borrow();
        let start = ofs as usize;
        if start + buf.len() > s.data.len() {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
        }
        buf.copy_from_slice(&s.data[start..start + buf.len()]);
        Ok(())
    }

    fn pread_exact_at(&self, ofs: u64, buf: &mut [u8]) -> io::Result<()> {
        self.read_exact_at(ofs, buf)
    }

    fn write_block_at(&mut self, ofs: u64, buf: &[u8]) -> io::Result<()> {
        let mut s = self.state.borrow_mut();
        let b = s.blk(ofs);
        if s.write_fail_blocks.contains(&b) {
            return Err(io::Error::from_raw_os_error(5));
        }
        let start = ofs as usize;
        if start + buf.len() > s.data.len() {
            return Err(io::Error::from_raw_os_error(28));
        }
        s.data[start..start + buf.len()].copy_from_slice(buf);
        Ok(())
    }
}

struct FakeMtdEnv {
    devs: BTreeMap<i32, (u32, Rc<RefCell<FakeMtdState>>)>,
    running_offset: RefCell<i64>,
}

impl FakeMtdEnv {
    fn new_dual() -> Self {
        let mut devs = BTreeMap::new();
        // 4 MiB per simulated slot is plenty for U-Boot (1.5 MiB) + kernel + rootfs + header + bad blocks
        devs.insert(
            1,
            (SLOT_START[0], Rc::new(RefCell::new(FakeMtdState::new(0x400000)))),
        );
        devs.insert(
            2,
            (SLOT_START[1], Rc::new(RefCell::new(FakeMtdState::new(0x400000)))),
        );
        Self {
            devs,
            running_offset: RefCell::new(SLOT_START[0] as i64),
        }
    }

    fn new_single_mtd4() -> Self {
        let mut devs = BTreeMap::new();
        devs.insert(
            4,
            (SLOT_START[0], Rc::new(RefCell::new(FakeMtdState::new(0x400000)))),
        );
        Self {
            devs,
            running_offset: RefCell::new(SLOT_START[0] as i64),
        }
    }

    fn set_running(&self, offset: i64) {
        *self.running_offset.borrow_mut() = offset;
    }

    fn state(&self, idx: i32) -> &RefCell<FakeMtdState> {
        &self.devs.get(&idx).unwrap().1
    }
}

impl MtdEnv for FakeMtdEnv {
    type Dev = FakeMtdHandle;

    fn sysfs_u(&self, index: i32, attr: &str) -> Option<i64> {
        if attr == "offset" {
            self.devs.get(&index).map(|(ofs, _)| *ofs as i64)
        } else {
            None
        }
    }

    fn find_by_offset(&self, offset: u32) -> io::Result<Option<i32>> {
        for (&idx, (ofs, _)) in &self.devs {
            if *ofs == offset {
                return Ok(Some(idx));
            }
        }
        Ok(None)
    }

    fn running_slot_offset(&self) -> i64 {
        *self.running_offset.borrow()
    }

    fn open_path(&self, path: &str, _writable: bool) -> io::Result<Self::Dev> {
        let idx = parse_mtd_index(path)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "bad mtd path"))?;
        let (_, st) = self
            .devs
            .get(&idx)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing mtd"))?;
        Ok(FakeMtdHandle {
            state: Rc::clone(st),
        })
    }
}

/// Build a synthetic valid SR1010 upgrade package (dual-slot when `fs_len > 0`, kernel-only when `0`).
fn build_synthetic_pkg(version: &str, build: &str, seed: u8, fs_len: usize) -> Vec<u8> {
    let kernel_len: usize = 0x20000; // 128 KiB synthetic kernel
    let body_len = UBOOT_SIZE + KERNEL_MAGIC_SIZE + kernel_len + fs_len;
    let hdr_ofs = OUTER_HDR_SIZE;
    let body_ofs = hdr_ofs + VER_HDR_SIZE;
    let total_len = body_ofs + body_len;

    let mut data = vec![0u8; total_len];
    data[..16].copy_from_slice(&OUTER_MAGIC);
    wr32(&mut data, 0x10, 0); // extra outer header bytes = 0

    // Fill deterministic body payload
    for (i, b) in data[body_ofs..].iter_mut().enumerate() {
        *b = seed.wrapping_add((i.wrapping_mul(31) ^ (i >> 7)) as u8);
    }

    let koff = body_ofs + UBOOT_SIZE + KERNEL_MAGIC_SIZE;
    let foff = koff + kernel_len;

    let uboot_crc = crc32(&data[body_ofs..body_ofs + UBOOT_SIZE]);
    let kernel_crc = crc32(&data[koff..koff + kernel_len]);
    let fs_crc = if fs_len > 0 {
        crc32(&data[foff..foff + fs_len])
    } else {
        0
    };

    let mut hdr = [0u8; VER_HDR_SIZE];
    hdr[H_VERSION..H_VERSION + version.len().min(31)]
        .copy_from_slice(&version.as_bytes()[..version.len().min(31)]);
    hdr[H_BUILD..H_BUILD + build.len().min(15)]
        .copy_from_slice(&build.as_bytes()[..build.len().min(15)]);
    hdr[H_PRODUCT..H_PRODUCT + PRODUCT.len()].copy_from_slice(PRODUCT.as_bytes());
    hdr[H_INNER_MAGIC..H_INNER_MAGIC + 16].copy_from_slice(&INNER_MAGIC);

    wr32(&mut hdr, H_FW_SIZE, body_len as u32);
    wr32(&mut hdr, H_KERNEL_SIZE, kernel_len as u32);
    wr32(&mut hdr, H_KERNEL_FILEOFS, koff as u32);
    wr32(&mut hdr, H_KERNEL_CRC, kernel_crc);
    wr32(&mut hdr, H_FS_SIZE, fs_len as u32);
    wr32(&mut hdr, H_FS_FILEOFS, foff as u32);
    wr32(&mut hdr, H_FS_CRC, fs_crc);
    wr32(&mut hdr, H_UBOOT_CRC, uboot_crc);

    let h_crc = crc32(&hdr[..H_CRC]);
    wr32(&mut hdr, H_CRC, h_crc);
    wr32(&mut hdr, H_SLOT_START, SLOT_START[0]);
    wr32(&mut hdr, H_SERIAL, 0);
    let h_crc2 = crc32(&hdr[..H_CRC2]);
    wr32(&mut hdr, H_CRC2, h_crc2);

    data[hdr_ofs..hdr_ofs + VER_HDR_SIZE].copy_from_slice(&hdr);
    data
}

fn temp_file_path(name: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("zte_fwslot_test_{}_{name}", std::process::id()));
    p
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

#[test]
fn test_crc32_and_format_helpers() {
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    assert_eq!(crc32(b""), 0x0000_0000);
    assert_eq!(parse_mtd_index("/dev/mtd4"), Some(4));
    assert_eq!(parse_mtd_index("mtd12"), Some(12));
    assert_eq!(parse_mtd_index("/dev/mtd4ro"), None);
    assert_eq!(parse_mtd_index("mtd256"), None);
    assert_eq!(parse_mtd_index("mtdblock1"), None);

    assert_eq!(parse_c_long("0x600000\n"), Some(0x600000));
    assert_eq!(parse_c_long("  6291456\n"), Some(6291456));
    assert_eq!(parse_c_long("0x2f00000"), Some(0x2f00000));
    assert_eq!(parse_c_long("bad"), None);

    assert_eq!(fmt_c_hex(0), "0");
    assert_eq!(fmt_c_hex(0x600000), "0x600000");

    let mut js = String::new();
    push_c_json_str(&mut js, b"a\"b\\c\x01\x80\0ignored");
    assert_eq!(js, "\"a\\\"b\\\\c\\u0001\\u0080\"");
}

#[test]
fn test_package_validation_errors() {
    let valid_dual = build_synthetic_pkg("V1.0.0", "20260101", 0x11, 0x20000);
    let parsed = Package::parse(valid_dual.clone()).expect("valid dual package");
    assert_eq!(parsed.fs_size(), 0x20000);

    // Bad outer magic
    let mut bad = valid_dual.clone();
    bad[0] ^= 0xff;
    assert_eq!(Package::parse(bad).err(), Some("not an SR1010 upgrade package"));

    // Bad inner magic
    let mut bad = valid_dual.clone();
    bad[OUTER_HDR_SIZE + H_INNER_MAGIC] ^= 0xff;
    assert_eq!(Package::parse(bad).err(), Some("bad version header"));

    // Bad header CRC
    let mut bad = valid_dual.clone();
    bad[OUTER_HDR_SIZE + H_VERSION] ^= 0x01;
    assert_eq!(Package::parse(bad).err(), Some("header CRC mismatch"));

    // Bad U-Boot CRC
    let mut bad = valid_dual.clone();
    bad[OUTER_HDR_SIZE + VER_HDR_SIZE + 16] ^= 0x55;
    assert_eq!(Package::parse(bad).err(), Some("U-Boot CRC mismatch"));

    // Bad kernel CRC
    let mut bad = valid_dual.clone();
    let koff = rd32(&bad[OUTER_HDR_SIZE..], H_KERNEL_FILEOFS) as usize;
    bad[koff + 8] ^= 0x55;
    assert_eq!(Package::parse(bad).err(), Some("kernel CRC mismatch"));

    // Bad rootfs CRC
    let mut bad = valid_dual.clone();
    let foff = rd32(&bad[OUTER_HDR_SIZE..], H_FS_FILEOFS) as usize;
    bad[foff + 8] ^= 0x55;
    assert_eq!(Package::parse(bad).err(), Some("rootfs CRC mismatch"));

    // Kernel-only package with non-zero H_FS_CRC rejected
    let mut konly = build_synthetic_pkg("KOnly-1.0", "20260102", 0x22, 0);
    assert!(Package::parse(konly.clone()).is_ok());
    wr32(&mut konly[OUTER_HDR_SIZE..], H_FS_CRC, 0xdead_beef);
    let c1 = crc32(&konly[OUTER_HDR_SIZE..OUTER_HDR_SIZE + H_CRC]);
    wr32(&mut konly[OUTER_HDR_SIZE..], H_CRC, c1);
    let c2 = crc32(&konly[OUTER_HDR_SIZE..OUTER_HDR_SIZE + H_CRC2]);
    wr32(&mut konly[OUTER_HDR_SIZE..], H_CRC2, c2);
    assert_eq!(
        Package::parse(konly).err(),
        Some("non-zero rootfs CRC on kernel-only package")
    );
}

#[test]
fn test_dual_slot_flash_switch_corruption_and_bad_blocks() {
    let vendor_path = temp_file_path("vendor.bin");
    let owrt_path = temp_file_path("owrt.bin");
    std::fs::write(&vendor_path, build_synthetic_pkg("V2.0.0P1T2", "20250101", 0x10, 0x40000))
        .unwrap();
    std::fs::write(&owrt_path, build_synthetic_pkg("ImmortalWrt-25.12", "20261215", 0x40, 0x40000))
        .unwrap();

    let vendor_s = vendor_path.to_str().unwrap();
    let owrt_s = owrt_path.to_str().unwrap();

    // 1. Fresh flash: empty slots, switch refused
    let env = FakeMtdEnv::new_dual();
    env.set_running(SLOT_START[0] as i64);
    let j = render_info(&env, true).unwrap();
    assert!(j.contains("\"running\":0,\"next\":-1"));
    assert!(j.contains("\"valid\":false"));
    assert_eq!(run_with_env(&env, &s(&["zte-fwslot", "switch"])), 1);

    // 2. Flash vendor into slot 0 (running slot 1), then OpenWrt into slot 1 (running slot 0)
    env.set_running(SLOT_START[1] as i64);
    assert_eq!(run_with_env(&env, &s(&["zte-fwslot", "flash", vendor_s])), 0);
    env.set_running(SLOT_START[0] as i64);
    assert_eq!(run_with_env(&env, &s(&["zte-fwslot", "flash", owrt_s])), 0);

    let j = render_info(&env, true).unwrap();
    assert!(j.contains("\"running\":0,\"next\":1"));
    assert!(j.contains("\"version\":\"V2.0.0P1T2\""));
    assert!(j.contains("\"version\":\"ImmortalWrt-25.12\""));
    assert!(j.contains("\"serial\":1"));
    assert!(j.contains("\"serial\":2"));

    let txt = render_info(&env, false).unwrap();
    assert!(txt.contains("running slot: 0"));
    assert!(txt.contains("[running]"));
    assert!(txt.contains("[next boot]"));

    // 3. Switch back to vendor (booted from slot 1 -> switch selects slot 0 with serial 3)
    env.set_running(SLOT_START[1] as i64);
    assert_eq!(run_with_env(&env, &s(&["zte-fwslot", "switch"])), 0);
    let j = render_info(&env, true).unwrap();
    assert!(j.contains("\"running\":1,\"next\":0"));
    assert!(j.contains("\"serial\":3"));

    // 4. Corruption in U-Boot, kernel, and rootfs caught before serial is touched
    for corrupt_ofs in [100usize, UBOOT_SIZE + KERNEL_MAGIC_SIZE + 4096, UBOOT_SIZE + KERNEL_MAGIC_SIZE + 0x20000 + 1000] {
        let cenv = FakeMtdEnv::new_dual();
        cenv.set_running(SLOT_START[1] as i64);
        assert_eq!(run_with_env(&cenv, &s(&["zte-fwslot", "flash", vendor_s])), 0);
        cenv.set_running(SLOT_START[0] as i64);
        assert_eq!(run_with_env(&cenv, &s(&["zte-fwslot", "flash", owrt_s])), 0);

        let before = render_info(&cenv, true).unwrap();
        cenv.state(1).borrow_mut().data[corrupt_ofs] ^= 0x5a;
        cenv.set_running(SLOT_START[1] as i64);
        assert_eq!(run_with_env(&cenv, &s(&["zte-fwslot", "switch"])), 1);
        let after = render_info(&cenv, true).unwrap();
        // Serial of slot 0 must be completely untouched (still 1)
        assert!(before.contains("\"slot\":0,\"mtd\":1,\"valid\":true,\"serial\":1"));
        assert!(after.contains("\"slot\":0,\"mtd\":1,\"valid\":true,\"serial\":1"));
    }

    // 5. Bad blocks skipped consistently; clearing bad block list makes verification fail
    let benv = FakeMtdEnv::new_dual();
    benv.set_running(SLOT_START[1] as i64);
    assert_eq!(run_with_env(&benv, &s(&["zte-fwslot", "flash", vendor_s])), 0);
    {
        let mut s2 = benv.state(2).borrow_mut();
        s2.bad_blocks.insert(0x40000);
        s2.bad_blocks.insert(0x120000);
    }
    benv.set_running(SLOT_START[0] as i64);
    assert_eq!(run_with_env(&benv, &s(&["zte-fwslot", "flash", owrt_s])), 0);
    // Switch (from slot 0 to slot 1) succeeds when bad blocks are known
    assert_eq!(run_with_env(&benv, &s(&["zte-fwslot", "switch"])), 0);
    // Clearing bad blocks causes read-back verification to fail
    benv.state(2).borrow_mut().bad_blocks.clear();
    assert_eq!(run_with_env(&benv, &s(&["zte-fwslot", "switch"])), 1);

    // 6. Write failure marks block bad and slot still verifies
    let wenv = FakeMtdEnv::new_dual();
    wenv.set_running(SLOT_START[1] as i64);
    assert_eq!(run_with_env(&wenv, &s(&["zte-fwslot", "flash", vendor_s])), 0);
    wenv.state(2).borrow_mut().write_fail_blocks.insert(0x100000);
    wenv.set_running(SLOT_START[0] as i64);
    assert_eq!(run_with_env(&wenv, &s(&["zte-fwslot", "flash", owrt_s])), 0);
    assert!(wenv.state(2).borrow().marked_bad.contains(&0x100000));
    wenv.state(2).borrow_mut().write_fail_blocks.clear();
    assert_eq!(run_with_env(&wenv, &s(&["zte-fwslot", "switch"])), 0);

    // 7. Unknown running slot refused
    let uenv = FakeMtdEnv::new_dual();
    uenv.set_running(-1);
    assert_eq!(run_with_env(&uenv, &s(&["zte-fwslot", "flash", owrt_s])), 1);
    assert_eq!(run_with_env(&uenv, &s(&["zte-fwslot", "switch"])), 1);

    let _ = std::fs::remove_file(&vendor_path);
    let _ = std::fs::remove_file(&owrt_path);
}

#[test]
fn test_single_slot_kernel_mode_and_bad_block_budget() {
    let konly_path = temp_file_path("konly.bin");
    let dual_path = temp_file_path("dual_for_single.bin");
    std::fs::write(&konly_path, build_synthetic_pkg("SR1010-Max-K", "20261215", 0x77, 0)).unwrap();
    std::fs::write(&dual_path, build_synthetic_pkg("DualPkg", "20261215", 0x88, 0x20000)).unwrap();

    let konly_s = konly_path.to_str().unwrap();
    let dual_s = dual_path.to_str().unwrap();

    let env = FakeMtdEnv::new_single_mtd4();

    // check vs check-kernel strict separation
    assert_eq!(run_with_env(&env, &s(&["zte-fwslot", "check-kernel", konly_s])), 0);
    assert_eq!(run_with_env(&env, &s(&["zte-fwslot", "check", konly_s])), 1);
    assert_eq!(run_with_env(&env, &s(&["zte-fwslot", "check-kernel", dual_s])), 1);
    assert_eq!(
        run_with_env(&env, &s(&["zte-fwslot", "flash-single", "/dev/mtd4", dual_s])),
        1
    );

    // Bad block + erase failure + write failure on mtd4
    {
        let mut s4 = env.state(4).borrow_mut();
        s4.bad_blocks.insert(0x40000);
        s4.erase_fail_blocks.insert(0x80000);
        s4.write_fail_blocks.insert(0xc0000);
    }
    assert_eq!(
        run_with_env(&env, &s(&["zte-fwslot", "flash-single", "/dev/mtd4", konly_s])),
        0
    );
    {
        let s4 = env.state(4).borrow();
        assert!(s4.marked_bad.contains(&0x80000));
        assert!(s4.marked_bad.contains(&0xc0000));
    }
    let j1 = render_info(&env, true).unwrap();
    assert!(j1.contains("\"serial\":1"));

    // Second flash-single using short name "mtd4" increments serial to 2
    {
        let mut s4 = env.state(4).borrow_mut();
        s4.erase_fail_blocks.clear();
        s4.write_fail_blocks.clear();
    }
    assert_eq!(
        run_with_env(&env, &s(&["zte-fwslot", "flash-single", "mtd4", konly_s])),
        0
    );
    let j2 = render_info(&env, true).unwrap();
    assert!(j2.contains("\"serial\":2"));

    // Pre-erase bad-block budget refusal leaves existing flash bytes 100% untouched
    let snapshot_before = env.state(4).borrow().data.clone();
    {
        let mut s4 = env.state(4).borrow_mut();
        for blk_idx in 8..32u64 {
            s4.bad_blocks.insert(blk_idx * ERASESIZE as u64);
        }
    }
    assert_eq!(
        run_with_env(&env, &s(&["zte-fwslot", "flash-single", "/dev/mtd4", konly_s])),
        1
    );
    assert_eq!(env.state(4).borrow().data, snapshot_before);

    let _ = std::fs::remove_file(&konly_path);
    let _ = std::fs::remove_file(&dual_path);
}
