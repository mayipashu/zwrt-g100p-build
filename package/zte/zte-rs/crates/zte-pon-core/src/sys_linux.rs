// SPDX-License-Identifier: GPL-2.0-only
//! Minimal Linux/musl syscall wrappers and constants specific to `zte-pon-core`
//! (NETLINK_ROUTE, AF_PACKET ETH_P_SLOW, read-only JFFS2 mount, I2C RDWR chunked I/O).

#![allow(dead_code, non_camel_case_types)]

#[cfg(target_os = "linux")]
use std::ffi::CString;
use std::io;
use std::os::raw::{c_int, c_ulong};
#[cfg(target_os = "linux")]
use std::os::raw::{c_char, c_void};
use zte_sys::libc_ffi;

// Verified on aarch64 Linux/musl
pub const EPERM: c_int = 1;
pub const ENXIO: c_int = 6;
pub const ENOSPC: c_int = 28;
pub const ENOSYS: c_int = 38;
pub const ENODATA: c_int = 61;
pub const EBADMSG: c_int = 74;
pub const ENETDOWN: c_int = 100;

pub const F_SETFD: c_int = 2;
pub const FD_CLOEXEC: c_int = 1;
pub const MSG_DONTWAIT: c_int = 0x40;
pub const SO_ERROR: c_int = 4;

pub const SOL_PACKET: c_int = 263;
pub const PACKET_ADD_MEMBERSHIP: c_int = 1;
pub const PACKET_MR_MULTICAST: u16 = 0;
pub const ETH_P_SLOW: u16 = 0x8809;

pub const IFF_UP: u16 = 0x0001;
pub const SIOCGIFFLAGS: c_ulong = 0x8913;
pub const SIOCGIFHWADDR: c_ulong = 0x8927;
pub const SIOCGIFINDEX: c_ulong = 0x8933;

pub const NETLINK_ROUTE: c_int = 0;
pub const RTMGRP_LINK: u32 = 1;

pub const MS_RDONLY: c_ulong = 1;
pub const S_IFBLK: u32 = 0o060000;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct sockaddr_nl {
    pub nl_family: u16,
    pub nl_pad: u16,
    pub nl_pid: u32,
    pub nl_groups: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct packet_mreq {
    pub mr_ifindex: c_int,
    pub mr_type: u16,
    pub mr_alen: u16,
    pub mr_address: [u8; 8],
}

/// 40-byte `struct ifreq` layout on 64-bit Linux (aarch64 / x86_64).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ifreq {
    pub ifr_name: [u8; 16],
    pub ifr_data: [u8; 24],
}

impl Default for ifreq {
    fn default() -> Self {
        Self {
            ifr_name: [0u8; 16],
            ifr_data: [0u8; 24],
        }
    }
}

impl ifreq {
    pub fn with_name(name: &str) -> Self {
        let mut r = Self::default();
        libc_ffi::copy_str_to_buf(&mut r.ifr_name, name);
        r
    }

    pub fn flags(&self) -> u16 {
        u16::from_ne_bytes([self.ifr_data[0], self.ifr_data[1]])
    }

    pub fn ifindex(&self) -> i32 {
        i32::from_ne_bytes([
            self.ifr_data[0],
            self.ifr_data[1],
            self.ifr_data[2],
            self.ifr_data[3],
        ])
    }

    pub fn hwaddr_mac(&self) -> [u8; 6] {
        // struct sockaddr { sa_family_t sa_family (2B); char sa_data[14]; }
        [
            self.ifr_data[2],
            self.ifr_data[3],
            self.ifr_data[4],
            self.ifr_data[5],
            self.ifr_data[6],
            self.ifr_data[7],
        ]
    }
}

#[cfg(target_os = "linux")]
extern "C" {
    pub fn mount(
        source: *const c_char,
        target: *const c_char,
        filesystemtype: *const c_char,
        mountflags: c_ulong,
        data: *const c_void,
    ) -> c_int;
    pub fn umount(target: *const c_char) -> c_int;
    pub fn mknod(pathname: *const c_char, mode: u32, dev: u64) -> c_int;
}

/// Standard Linux glibc/musl `makedev(major, minor)` bit encoding.
#[inline]
pub const fn linux_makedev(major: u32, minor: u32) -> u64 {
    let maj = major as u64;
    let min = minor as u64;
    ((maj & 0x0000_0fff) << 8)
        | ((maj & 0xffff_f000) << 32)
        | (min & 0x0000_00ff)
        | ((min & 0xffff_ff00) << 12)
}

pub fn sleep_ms(ms: u32) {
    if ms == 0 {
        return;
    }
    let mut req = libc_ffi::timespec {
        tv_sec: (ms / 1000) as libc_ffi::time_t,
        tv_nsec: ((ms % 1000) as std::os::raw::c_long) * 1_000_000,
    };
    let mut rem = libc_ffi::timespec::default();
    loop {
        let rc = unsafe { libc_ffi::nanosleep(&req, &mut rem) };
        if rc == 0 {
            break;
        }
        let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if err != libc_ffi::EINTR {
            break;
        }
        req = rem;
    }
}

pub fn last_errno() -> i32 {
    io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc_ffi::EIO)
}

#[cfg(target_os = "linux")]
pub fn mount_jffs2_ro(source: &str, target: &str) -> Result<(), i32> {
    let c_src = CString::new(source).map_err(|_| libc_ffi::EINVAL)?;
    let c_tgt = CString::new(target).map_err(|_| libc_ffi::EINVAL)?;
    let c_fs = CString::new("jffs2").map_err(|_| libc_ffi::EINVAL)?;
    let rc = unsafe { mount(c_src.as_ptr(), c_tgt.as_ptr(), c_fs.as_ptr(), MS_RDONLY, std::ptr::null()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(last_errno())
    }
}

#[cfg(not(target_os = "linux"))]
pub fn mount_jffs2_ro(_source: &str, _target: &str) -> Result<(), i32> {
    Err(ENOSYS)
}

#[cfg(target_os = "linux")]
pub fn umount_path(target: &str) -> Result<(), i32> {
    let c_tgt = CString::new(target).map_err(|_| libc_ffi::EINVAL)?;
    let rc = unsafe { umount(c_tgt.as_ptr()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(last_errno())
    }
}

#[cfg(not(target_os = "linux"))]
pub fn umount_path(_target: &str) -> Result<(), i32> {
    Err(ENOSYS)
}

#[cfg(target_os = "linux")]
pub fn mknod_blk(path: &str, major: u32, minor: u32) -> Result<(), i32> {
    let c_path = CString::new(path).map_err(|_| libc_ffi::EINVAL)?;
    let rc = unsafe { mknod(c_path.as_ptr(), S_IFBLK | 0o600, linux_makedev(major, minor)) };
    if rc == 0 {
        Ok(())
    } else {
        Err(last_errno())
    }
}

#[cfg(not(target_os = "linux"))]
pub fn mknod_blk(_path: &str, _major: u32, _minor: u32) -> Result<(), i32> {
    Err(ENOSYS)
}

/// Performs an `I2C_RDWR` combined write-register + read-bytes transaction.
#[cfg(target_os = "linux")]
pub fn i2c_rdwr_read_chunk(fd: c_int, addr: u8, reg: u8, buf: &mut [u8]) -> Result<(), i32> {
    let mut reg_byte = reg;
    let mut msgs = [
        libc_ffi::i2c_msg {
            addr: addr as u16,
            flags: 0,
            len: 1,
            buf: &mut reg_byte as *mut u8,
        },
        libc_ffi::i2c_msg {
            addr: addr as u16,
            flags: libc_ffi::I2C_M_RD,
            len: buf.len() as u16,
            buf: buf.as_mut_ptr(),
        },
    ];
    let mut rdwr = libc_ffi::i2c_rdwr_ioctl_data {
        msgs: msgs.as_mut_ptr(),
        nmsgs: 2,
    };
    let rc = unsafe {
        libc_ffi::ioctl(
            fd,
            libc_ffi::I2C_RDWR,
            &mut rdwr as *mut libc_ffi::i2c_rdwr_ioctl_data as *mut c_void,
        )
    };
    if rc < 0 {
        Err(last_errno())
    } else {
        Ok(())
    }
}

#[cfg(not(target_os = "linux"))]
pub fn i2c_rdwr_read_chunk(_fd: c_int, _addr: u8, _reg: u8, _buf: &mut [u8]) -> Result<(), i32> {
    Err(ENOSYS)
}

/// Performs a single-byte `I2C_RDWR` write (`[reg, val]`).
#[cfg(target_os = "linux")]
pub fn i2c_rdwr_write_byte(fd: c_int, addr: u8, reg: u8, val: u8) -> Result<(), i32> {
    let mut frame = [reg, val];
    let mut msg = libc_ffi::i2c_msg {
        addr: addr as u16,
        flags: 0,
        len: 2,
        buf: frame.as_mut_ptr(),
    };
    let mut rdwr = libc_ffi::i2c_rdwr_ioctl_data {
        msgs: &mut msg as *mut libc_ffi::i2c_msg,
        nmsgs: 1,
    };
    let rc = unsafe {
        libc_ffi::ioctl(
            fd,
            libc_ffi::I2C_RDWR,
            &mut rdwr as *mut libc_ffi::i2c_rdwr_ioctl_data as *mut c_void,
        )
    };
    if rc < 0 {
        Err(last_errno())
    } else {
        Ok(())
    }
}

#[cfg(not(target_os = "linux"))]
pub fn i2c_rdwr_write_byte(_fd: c_int, _addr: u8, _reg: u8, _val: u8) -> Result<(), i32> {
    Err(ENOSYS)
}
