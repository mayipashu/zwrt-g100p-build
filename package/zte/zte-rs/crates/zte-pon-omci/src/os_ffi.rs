// SPDX-License-Identifier: GPL-2.0-only
//! Minimal Linux C ABI helpers extending `zte_sys::libc_ffi` for netdev MAC ioctls,
//! I2C BOSA calibration, UNIX IPC sockets, and self-pipe signals.

#![allow(dead_code, non_camel_case_types)]

use std::ffi::CString;
use std::io;
use std::os::raw::{c_char, c_int, c_ulong, c_void};

pub use zte_sys::libc_ffi::*;

pub const F_SETFD: c_int = 2;
pub const FD_CLOEXEC: c_int = 1;

pub const POLLPRI: i16 = 0x0002;
pub const POLLNVAL: i16 = 0x0020;

pub const MSG_NOSIGNAL: c_int = 0x4000;

pub const SIOCGIFHWADDR: c_ulong = 0x8927;
pub const SIOCSIFHWADDR: c_ulong = 0x8924;
pub const ARPHRD_ETHER: u16 = 1;

pub const EBADMSG: c_int = 74;

/// 64-bit Linux `struct ifreq` (40 bytes: 16B name + 24B data).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ifreq_buf {
    pub ifr_name: [u8; 16],
    pub data: [u8; 24],
}

impl Default for ifreq_buf {
    fn default() -> Self {
        Self {
            ifr_name: [0; 16],
            data: [0; 24],
        }
    }
}

impl ifreq_buf {
    pub fn with_name(name: &str) -> Self {
        let mut r = Self::default();
        copy_str_to_buf(&mut r.ifr_name, name);
        r
    }

    pub fn hwaddr(&self) -> [u8; 6] {
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&self.data[2..8]);
        mac
    }

    pub fn set_hwaddr(&mut self, family: u16, mac: &[u8; 6]) {
        self.data.fill(0);
        let fb = family.to_ne_bytes();
        self.data[0] = fb[0];
        self.data[1] = fb[1];
        self.data[2..8].copy_from_slice(mac);
    }
}

extern "C" {
    pub fn send(fd: c_int, buf: *const c_void, len: size_t, flags: c_int) -> ssize_t;
    pub fn pipe(fds: *mut c_int) -> c_int;
    pub fn unlink(path: *const c_char) -> c_int;
}

pub fn set_nonblock_cloexec(fd: c_int) -> io::Result<()> {
    let fl = unsafe { fcntl(fd, F_GETFL, 0) };
    if fl < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { fcntl(fd, F_SETFL, fl | O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { fcntl(fd, F_SETFD, FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn unlink_path(path: &str) {
    if let Ok(c) = CString::new(path) {
        unsafe {
            let _ = unlink(c.as_ptr());
        }
    }
}

pub fn chmod_path(path: &str, mode: mode_t) {
    if let Ok(c) = CString::new(path) {
        unsafe {
            let _ = chmod(c.as_ptr(), mode);
        }
    }
}

pub fn sleep_us(us: u64) {
    if us == 0 {
        return;
    }
    let mut req = timespec {
        tv_sec: (us / 1_000_000) as time_t,
        tv_nsec: ((us % 1_000_000) * 1000) as std::os::raw::c_long,
    };
    let mut rem = timespec::default();
    while unsafe { nanosleep(&req, &mut rem) } < 0 {
        if io::Error::last_os_error().raw_os_error() == Some(EINTR) {
            req = rem;
        } else {
            break;
        }
    }
}

pub fn sleep_ms(ms: u64) {
    sleep_us(ms.saturating_mul(1000));
}

pub fn realtime_ms() -> u64 {
    let mut ts = timespec::default();
    if unsafe { clock_gettime(CLOCK_REALTIME, &mut ts) } != 0 {
        return monotonic_ms();
    }
    (ts.tv_sec.max(0) as u64)
        .saturating_mul(1000)
        .saturating_add((ts.tv_nsec.max(0) as u64) / 1_000_000)
}

#[cfg(target_os = "linux")]
pub fn i2c_reg_read(fd: c_int, addr: u16, reg: u8, out: &mut [u8]) -> Result<(), i32> {
    let mut reg_byte = reg;
    let mut msgs = [
        i2c_msg {
            addr,
            flags: 0,
            len: 1,
            buf: &mut reg_byte as *mut u8,
        },
        i2c_msg {
            addr,
            flags: I2C_M_RD,
            len: out.len() as u16,
            buf: out.as_mut_ptr(),
        },
    ];
    let mut rdwr = i2c_rdwr_ioctl_data {
        msgs: msgs.as_mut_ptr(),
        nmsgs: 2,
    };
    let rc = unsafe { ioctl(fd, I2C_RDWR, &mut rdwr as *mut i2c_rdwr_ioctl_data) };
    if rc < 0 {
        Err(-io::Error::last_os_error().raw_os_error().unwrap_or(EIO))
    } else {
        Ok(())
    }
}

#[cfg(not(target_os = "linux"))]
pub fn i2c_reg_read(_fd: c_int, _addr: u16, _reg: u8, _out: &mut [u8]) -> Result<(), i32> {
    Err(-EOPNOTSUPP)
}

#[cfg(target_os = "linux")]
pub fn i2c_write_reg(fd: c_int, addr: u16, reg: u8, val: u8) -> Result<(), i32> {
    let mut buf = [reg, val];
    let mut msg = i2c_msg {
        addr,
        flags: 0,
        len: 2,
        buf: buf.as_mut_ptr(),
    };
    let mut rdwr = i2c_rdwr_ioctl_data {
        msgs: &mut msg as *mut i2c_msg,
        nmsgs: 1,
    };
    let rc = unsafe { ioctl(fd, I2C_RDWR, &mut rdwr as *mut i2c_rdwr_ioctl_data) };
    if rc < 0 {
        Err(-io::Error::last_os_error().raw_os_error().unwrap_or(EIO))
    } else {
        Ok(())
    }
}

#[cfg(not(target_os = "linux"))]
pub fn i2c_write_reg(_fd: c_int, _addr: u16, _reg: u8, _val: u8) -> Result<(), i32> {
    Err(-EOPNOTSUPP)
}

pub fn fill_urandom(buf: &mut [u8]) -> Result<(), i32> {
    let fd = open_path("/dev/urandom", O_RDONLY | O_CLOEXEC, 0)
        .map_err(|e| -e.raw_os_error().unwrap_or(EIO))?;
    let mut done = 0usize;
    while done < buf.len() {
        let r = unsafe {
            read(
                fd,
                buf[done..].as_mut_ptr() as *mut c_void,
                buf.len() - done,
            )
        };
        if r <= 0 {
            unsafe {
                close(fd);
            }
            return Err(-EIO);
        }
        done += r as usize;
    }
    unsafe {
        close(fd);
    }
    Ok(())
}
