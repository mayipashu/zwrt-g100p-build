// SPDX-License-Identifier: GPL-2.0-only
//! MTD & sysfs I/O adapter for `zte-fwslot`.
//!
//! Uses direct libc `open`/`lseek`/`read`/`pread`/`write`/`ioctl`/`close` and
//! `std::fs::read_dir` (`opendir`) so `LD_PRELOAD=fakemtd.so` in
//! `package/zte/zte-fwslot/test/run.sh` intercepts every operation identically
//! to the C binary.

use std::ffi::CString;
use std::io;
use std::os::raw::{c_int, c_ulong, c_void};

use zte_sys::libc_ffi::{
    self, erase_info_user, iow, mtd_info_user, OwnedFd, EINVAL, MEMERASE, MEMGETBADBLOCK,
    MEMGETINFO, O_RDONLY, O_RDWR,
};

use super::format::{parse_c_long, MAX_ERASE_SIZE};

const SEEK_SET: c_int = 0;
pub const MEMUNLOCK: c_ulong = iow::<erase_info_user>(b'M', 6);
pub const MEMSETBADBLOCK: c_ulong = iow::<i64>(b'M', 12);

/// Abstract MTD device interface so core slot algorithms can be unit-tested
/// on simulated NAND flash with bad blocks, erase failures, and write failures.
pub trait MtdDevice {
    fn size(&self) -> u64;
    fn erasesize(&self) -> u32;
    fn is_bad(&self, ofs: u64) -> bool;
    fn mark_bad(&mut self, ofs: u64) -> io::Result<()>;
    fn erase_block(&mut self, ofs: u64) -> io::Result<()>;
    fn read_exact_at(&self, ofs: u64, buf: &mut [u8]) -> io::Result<()>;
    fn pread_exact_at(&self, ofs: u64, buf: &mut [u8]) -> io::Result<()>;
    fn write_block_at(&mut self, ofs: u64, buf: &[u8]) -> io::Result<()>;
}

/// Abstract platform/sysfs environment for discovering MTD partitions and running slot.
pub trait MtdEnv {
    type Dev: MtdDevice;

    fn sysfs_u(&self, index: i32, attr: &str) -> Option<i64>;
    fn find_by_offset(&self, offset: u32) -> io::Result<Option<i32>>;
    fn running_slot_offset(&self) -> i64;
    fn open_path(&self, path: &str, writable: bool) -> io::Result<Self::Dev>;

    fn open_index(&self, index: i32, writable: bool) -> io::Result<Self::Dev> {
        let path = format!("/dev/mtd{index}");
        self.open_path(&path, writable)
    }
}

/// Real Linux `/dev/mtdN` character device backed by direct libc syscalls.
pub struct LinuxMtd {
    fd: OwnedFd,
    info: mtd_info_user,
}

impl LinuxMtd {
    pub fn open(path: &str, writable: bool) -> io::Result<Self> {
        let flags = if writable { O_RDWR } else { O_RDONLY };
        let fd = OwnedFd::open(path, flags, 0)?;
        let mut info = mtd_info_user::default();
        libc_ffi::ioctl_ptr(fd.raw(), MEMGETINFO, &mut info)?;
        if info.erasesize == 0 || (info.erasesize as usize) > MAX_ERASE_SIZE {
            return Err(io::Error::from_raw_os_error(EINVAL));
        }
        Ok(Self { fd, info })
    }
}

impl MtdDevice for LinuxMtd {
    fn size(&self) -> u64 {
        self.info.size as u64
    }

    fn erasesize(&self) -> u32 {
        self.info.erasesize
    }

    fn is_bad(&self, ofs: u64) -> bool {
        let mut o: i64 = ofs as i64;
        let rc = unsafe {
            libc_ffi::ioctl(
                self.fd.raw(),
                MEMGETBADBLOCK,
                &mut o as *mut i64 as *mut c_void,
            )
        };
        rc > 0
    }

    fn mark_bad(&mut self, ofs: u64) -> io::Result<()> {
        let mut o: i64 = ofs as i64;
        libc_ffi::ioctl_ptr(self.fd.raw(), MEMSETBADBLOCK, &mut o).map(|_| ())
    }

    fn erase_block(&mut self, ofs: u64) -> io::Result<()> {
        let mut e = erase_info_user {
            start: ofs as u32,
            length: self.info.erasesize,
        };
        unsafe {
            libc_ffi::ioctl(
                self.fd.raw(),
                MEMUNLOCK,
                &mut e as *mut erase_info_user as *mut c_void,
            );
        }
        libc_ffi::ioctl_ptr(self.fd.raw(), MEMERASE, &mut e).map(|_| ())
    }

    fn read_exact_at(&self, ofs: u64, buf: &mut [u8]) -> io::Result<()> {
        let pos = unsafe { libc_ffi::lseek(self.fd.raw(), ofs as libc_ffi::off_t, SEEK_SET) };
        if pos < 0 {
            return Err(io::Error::last_os_error());
        }
        let n = unsafe {
            libc_ffi::read(self.fd.raw(), buf.as_mut_ptr() as *mut c_void, buf.len())
        };
        if n != buf.len() as isize {
            return Err(if n < 0 {
                io::Error::last_os_error()
            } else {
                io::Error::new(io::ErrorKind::UnexpectedEof, "short mtd read")
            });
        }
        Ok(())
    }

    fn pread_exact_at(&self, ofs: u64, buf: &mut [u8]) -> io::Result<()> {
        let n = unsafe {
            libc_ffi::pread(
                self.fd.raw(),
                buf.as_mut_ptr() as *mut c_void,
                buf.len(),
                ofs as libc_ffi::off_t,
            )
        };
        if n != buf.len() as isize {
            return Err(if n < 0 {
                io::Error::last_os_error()
            } else {
                io::Error::new(io::ErrorKind::UnexpectedEof, "short mtd pread")
            });
        }
        Ok(())
    }

    fn write_block_at(&mut self, ofs: u64, buf: &[u8]) -> io::Result<()> {
        // Must use lseek + write (not pwrite) for parity with C and fakemtd.so's write() hook.
        let pos = unsafe { libc_ffi::lseek(self.fd.raw(), ofs as libc_ffi::off_t, SEEK_SET) };
        if pos < 0 {
            return Err(io::Error::last_os_error());
        }
        let n = unsafe {
            libc_ffi::write(self.fd.raw(), buf.as_ptr() as *const c_void, buf.len())
        };
        if n != buf.len() as isize {
            return Err(if n < 0 {
                io::Error::last_os_error()
            } else {
                io::Error::new(io::ErrorKind::WriteZero, "short mtd write")
            });
        }
        Ok(())
    }
}

/// Real Linux sysfs/devfs environment.
pub struct LinuxMtdEnv;

fn read_small_via_open(path: &str) -> Option<String> {
    let c = CString::new(path).ok()?;
    let fd = unsafe { libc_ffi::open(c.as_ptr(), O_RDONLY, 0) };
    if fd < 0 {
        return None;
    }
    let mut buf = [0u8; 64];
    let n = unsafe { libc_ffi::read(fd, buf.as_mut_ptr() as *mut c_void, buf.len() - 1) };
    unsafe {
        libc_ffi::close(fd);
    }
    if n <= 0 {
        return None;
    }
    std::str::from_utf8(&buf[..n as usize])
        .ok()
        .map(|s| s.to_string())
}

impl MtdEnv for LinuxMtdEnv {
    type Dev = LinuxMtd;

    fn sysfs_u(&self, index: i32, attr: &str) -> Option<i64> {
        let path = format!("/sys/class/mtd/mtd{index}/{attr}");
        let text = read_small_via_open(&path)?;
        parse_c_long(&text)
    }

    fn find_by_offset(&self, offset: u32) -> io::Result<Option<i32>> {
        // std::fs::read_dir calls libc opendir() on Linux, which fakemtd.so intercepts.
        let entries = std::fs::read_dir("/sys/class/mtd")?;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str.contains('r') {
                continue;
            }
            let Some(rest) = name_str.strip_prefix("mtd") else {
                continue;
            };
            let idx_end = rest
                .bytes()
                .position(|b| !b.is_ascii_digit())
                .unwrap_or(rest.len());
            if idx_end == 0 {
                continue;
            }
            let Ok(idx) = rest[..idx_end].parse::<i32>() else {
                continue;
            };
            if self.sysfs_u(idx, "offset") == Some(offset as i64) {
                return Ok(Some(idx));
            }
        }
        Ok(None)
    }

    fn running_slot_offset(&self) -> i64 {
        read_small_via_open("/sys/firmware/zx279133/slot_offset")
            .and_then(|s| parse_c_long(&s))
            .unwrap_or(-1)
    }

    fn open_path(&self, path: &str, writable: bool) -> io::Result<Self::Dev> {
        LinuxMtd::open(path, writable)
    }
}
