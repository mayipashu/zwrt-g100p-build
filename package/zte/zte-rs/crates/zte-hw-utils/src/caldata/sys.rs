// SPDX-License-Identifier: GPL-2.0-only
//! Linux MTD, sysfs, ephemeral mknod, and atomic file write I/O adapter for `zte-wlan-caldata`.

use std::ffi::CString;
use std::io;
use std::os::raw::{c_char, c_int, c_void};

use zte_sys::libc_ffi::{
    self, mode_t, OwnedFd, EINTR, O_CLOEXEC, O_CREAT, O_RDONLY, O_TRUNC, O_WRONLY,
};

use super::eeprom::{parse_sysfs_mac, parse_tagh0201_mac};

pub const MAX_WLAN_PART_BYTES: usize = 8 * 1024 * 1024;
const S_IFCHR: mode_t = 0o020000;

extern "C" {
    fn mknod(pathname: *const c_char, mode: mode_t, dev: u64) -> c_int;
    fn unlink(pathname: *const c_char) -> c_int;
    fn rename(oldpath: *const c_char, newpath: *const c_char) -> c_int;
}

#[inline]
fn makedev(maj: u32, min: u32) -> u64 {
    (((maj as u64) & 0xffff_f000) << 32)
        | (((maj as u64) & 0x0000_0fff) << 8)
        | (((min as u64) & 0xffff_ff00) << 12)
        | ((min as u64) & 0x0000_00ff)
}

fn slurp_fd_readonly(fd: c_int) -> Option<Vec<u8>> {
    let mut buf = Vec::with_capacity(256 * 1024);
    let mut chunk = [0u8; 65536];
    loop {
        if buf.len() >= MAX_WLAN_PART_BYTES {
            break;
        }
        let want = chunk.len().min(MAX_WLAN_PART_BYTES - buf.len());
        let r = unsafe { libc_ffi::read(fd, chunk.as_mut_ptr() as *mut c_void, want) };
        if r < 0 {
            if io::Error::last_os_error().raw_os_error() == Some(EINTR) {
                continue;
            }
            return None;
        }
        if r == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..r as usize]);
    }
    Some(buf)
}

pub fn slurp_readonly(path: &str) -> Option<Vec<u8>> {
    let fd = OwnedFd::open(path, O_RDONLY | O_CLOEXEC, 0).ok()?;
    slurp_fd_readonly(fd.raw())
}

fn open_mtd_with_mknod_fallback(mtd_name: &str) -> Option<OwnedFd> {
    let dev_path = format!("/dev/{mtd_name}");
    if let Ok(fd) = OwnedFd::open(&dev_path, O_RDONLY | O_CLOEXEC, 0) {
        return Some(fd);
    }

    let dev_sysfs = format!("/sys/class/mtd/{mtd_name}/dev");
    let text = std::fs::read_to_string(&dev_sysfs).ok()?;
    let (maj_s, min_s) = text.trim().split_once(':')?;
    let maj: u32 = maj_s.parse().ok()?;
    let min: u32 = min_s.parse().ok()?;
    if maj == 0 {
        return None;
    }

    let pid = unsafe { libc_ffi::getpid() };
    let tmp_node = format!("/tmp/.zte-{mtd_name}.{pid}");
    let c_tmp = CString::new(tmp_node.as_str()).ok()?;
    unsafe {
        unlink(c_tmp.as_ptr());
        if mknod(c_tmp.as_ptr(), S_IFCHR | 0o600, makedev(maj, min)) != 0 {
            return None;
        }
    }
    let fd = OwnedFd::open(&tmp_node, O_RDONLY | O_CLOEXEC, 0).ok();
    unsafe {
        unlink(c_tmp.as_ptr());
    }
    fd
}

/// Locate an MTD partition by `/sys/class/mtd/mtdX/name` and read it read-only.
/// Returns `(bytes, "/dev/mtdX")`.
pub fn slurp_mtd_by_name(want_name: &str) -> Option<(Vec<u8>, String)> {
    let entries = std::fs::read_dir("/sys/class/mtd").ok()?;
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(name_str) = fname.to_str() else {
            continue;
        };
        if !name_str.starts_with("mtd") || name_str.contains('r') {
            continue;
        }
        let sys_path = format!("/sys/class/mtd/{name_str}/name");
        let Ok(raw_name) = std::fs::read_to_string(&sys_path) else {
            continue;
        };
        let trimmed = raw_name.trim_end_matches(&['\n', '\r'][..]);
        if trimmed != want_name {
            continue;
        }
        let desc = format!("/dev/{name_str}");
        let fd = open_mtd_with_mknod_fallback(name_str)?;
        let buf = slurp_fd_readonly(fd.raw())?;
        return Some((buf, desc));
    }
    None
}

/// Read board factory MAC from `"parameter tags"` MTD (`TAGH0201`), falling back to sysfs netdev MACs.
pub fn read_board_factory_mac() -> Option<[u8; 6]> {
    const NETDEV_FALLBACKS: &[&str] = &[
        "/sys/class/net/pon/address",
        "/sys/class/net/eth0/address",
        "/sys/class/net/lan1/address",
        "/sys/class/net/br-lan/address",
    ];

    if let Some((pbuf, _)) = slurp_mtd_by_name("parameter tags") {
        if let Some(mac) = parse_tagh0201_mac(&pbuf) {
            return Some(mac);
        }
    }

    for path in NETDEV_FALLBACKS {
        if let Ok(line) = std::fs::read_to_string(path) {
            if let Some(mac) = parse_sysfs_mac(&line) {
                return Some(mac);
            }
        }
    }

    None
}

/// Atomically write `data` to `out_path` via `{out_path}.tmp.{pid}` + `rename()`.
pub fn write_atomic(out_path: &str, data: &[u8]) -> io::Result<()> {
    let pid = unsafe { libc_ffi::getpid() };
    let tmp_path = format!("{out_path}.tmp.{pid}");
    let c_tmp = CString::new(tmp_path.as_str())
        .map_err(|_| io::Error::from_raw_os_error(libc_ffi::EINVAL))?;
    let c_out = CString::new(out_path)
        .map_err(|_| io::Error::from_raw_os_error(libc_ffi::EINVAL))?;

    let fd = unsafe {
        libc_ffi::open(
            c_tmp.as_ptr(),
            O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
            0o644,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut written = 0usize;
    while written < data.len() {
        let w = unsafe {
            libc_ffi::write(
                fd,
                data[written..].as_ptr() as *const c_void,
                data.len() - written,
            )
        };
        if w < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(EINTR) {
                continue;
            }
            unsafe {
                libc_ffi::close(fd);
                unlink(c_tmp.as_ptr());
            }
            return Err(err);
        }
        written += w as usize;
    }

    if unsafe { libc_ffi::close(fd) } != 0 {
        let err = io::Error::last_os_error();
        unsafe {
            unlink(c_tmp.as_ptr());
        }
        return Err(err);
    }

    if unsafe { rename(c_tmp.as_ptr(), c_out.as_ptr()) } != 0 {
        let err = io::Error::last_os_error();
        unsafe {
            unlink(c_tmp.as_ptr());
        }
        return Err(err);
    }

    Ok(())
}
