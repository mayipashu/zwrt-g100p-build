// SPDX-License-Identifier: GPL-2.0-only
//! Linux `/dev/zx279133-sec` RAII zero-copy WC arena SDK, `/dev/crypto` ioctl adapter,
//! and kTLS socket/splice I/O wrappers.

use std::io;
use std::os::raw::{c_int, c_uint, c_void};
use std::ptr;

use zte_sys::libc_ffi::{
    self, pid_t, size_t, sockaddr_in, socklen_t, ssize_t, OwnedFd, EINVAL, MAP_FAILED, MAP_SHARED,
    O_CLOEXEC, O_RDWR, PROT_READ, PROT_WRITE,
};

use super::abi::{
    zx_sec_arena_req, zx_sec_batch, zx_sec_info, zx_sec_op, zx_sec_sess_req, ZxSecAlg, ENOSPC,
    EPROTO, ZX_SEC_ABI_VERSION, ZX_SEC_DEV_PATH, ZX_SEC_IOC_ALLOC_SESS, ZX_SEC_IOC_FREE_SESS,
    ZX_SEC_IOC_GET_INFO, ZX_SEC_IOC_INIT_ARENA, ZX_SEC_IOC_SUBMIT_BATCH, ZX_SEC_MAX_BATCH,
    ZX_SEC_MAX_KEY_SIZE, ZX_SEC_MIN_ARENA_SIZE,
};
use super::vectors::wipe_bytes;

extern "C" {
    pub fn fork() -> pid_t;
    pub fn _exit(status: c_int) -> !;
    pub fn waitpid(pid: pid_t, status: *mut c_int, options: c_int) -> pid_t;
    pub fn getsockname(fd: c_int, addr: *mut c_void, len: *mut socklen_t) -> c_int;
    pub fn send(fd: c_int, buf: *const c_void, len: size_t, flags: c_int) -> ssize_t;
    pub fn recv(fd: c_int, buf: *mut c_void, len: size_t, flags: c_int) -> ssize_t;
    pub fn pipe2(fds: *mut c_int, flags: c_int) -> c_int;
    pub fn splice(
        fd_in: c_int,
        off_in: *mut i64,
        fd_out: c_int,
        off_out: *mut i64,
        len: size_t,
        flags: c_uint,
    ) -> ssize_t;
}

/// Safe RAII handle to `/dev/zx279133-sec` with mmap'd Write-Combining arena.
/// Mirrors `struct zx_sec_handle` and `zx_sec_*` inline SDK from `zx_sec_sdk.h`.
pub struct ZxSecHandle {
    fd: OwnedFd,
    arena: *mut u8,
    info: zx_sec_info,
}

impl ZxSecHandle {
    /// Open `/dev/zx279133-sec`, optionally initialize WC arena size, query capabilities,
    /// and mmap the shared WC arena. Returns `-errno` on failure.
    pub fn open(req_arena_size: u32) -> Result<Self, i32> {
        let fd = OwnedFd::open(ZX_SEC_DEV_PATH, O_RDWR | O_CLOEXEC, 0)
            .map_err(|e| -(e.raw_os_error().unwrap_or(EINVAL)))?;

        if req_arena_size > 0 {
            let mut areq = zx_sec_arena_req {
                size: req_arena_size,
                flags: 0,
            };
            libc_ffi::ioctl_ptr(fd.raw(), ZX_SEC_IOC_INIT_ARENA, &mut areq)
                .map_err(|e| -(e.raw_os_error().unwrap_or(EINVAL)))?;
        }

        let mut info = zx_sec_info::default();
        libc_ffi::ioctl_ptr(fd.raw(), ZX_SEC_IOC_GET_INFO, &mut info)
            .map_err(|e| -(e.raw_os_error().unwrap_or(EINVAL)))?;

        if info.abi_version != ZX_SEC_ABI_VERSION
            || info.slot_size == 0
            || (info.arena_size as usize) < ZX_SEC_MIN_ARENA_SIZE
            || info.arena_size < info.slot_size
        {
            return Err(-EPROTO);
        }
        if req_arena_size > 0 && info.arena_size < req_arena_size {
            return Err(-ENOSPC);
        }

        let map = unsafe {
            libc_ffi::mmap(
                ptr::null_mut(),
                info.arena_size as usize,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                fd.raw(),
                0,
            )
        };
        if map == MAP_FAILED {
            let err = io::Error::last_os_error().raw_os_error().unwrap_or(EINVAL);
            return Err(-err);
        }

        Ok(Self {
            fd,
            arena: map as *mut u8,
            info,
        })
    }

    #[inline]
    pub fn info(&self) -> &zx_sec_info {
        &self.info
    }

    #[inline]
    pub fn arena(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.arena, self.info.arena_size as usize) }
    }

    #[inline]
    pub fn arena_mut(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.arena, self.info.arena_size as usize) }
    }

    #[inline]
    pub fn slot_offset(&self, slot_idx: u32) -> Option<u32> {
        if self.info.slot_size == 0 || slot_idx >= self.info.arena_size / self.info.slot_size {
            return None;
        }
        slot_idx.checked_mul(self.info.slot_size)
    }

    /// Allocate a hardware-resident session key slot; wipes stack key buffer before return.
    pub fn sess_alloc(&self, alg: ZxSecAlg, key: &[u8]) -> Result<u32, i32> {
        if key.is_empty() || key.len() > ZX_SEC_MAX_KEY_SIZE {
            return Err(-EINVAL);
        }
        let mut req = zx_sec_sess_req::default();
        req.alg = alg as u32;
        req.key_len = key.len() as u32;
        req.key[..key.len()].copy_from_slice(key);

        let rc = libc_ffi::ioctl_ptr(self.fd.raw(), ZX_SEC_IOC_ALLOC_SESS, &mut req);
        wipe_bytes(&mut req.key);

        match rc {
            Ok(_) => Ok(req.sess_id),
            Err(e) => Err(-(e.raw_os_error().unwrap_or(EINVAL))),
        }
    }

    pub fn sess_free(&self, mut sess_id: u32) -> Result<(), i32> {
        libc_ffi::ioctl_ptr(self.fd.raw(), ZX_SEC_IOC_FREE_SESS, &mut sess_id)
            .map(|_| ())
            .map_err(|e| -(e.raw_os_error().unwrap_or(EINVAL)))
    }

    pub fn submit_batch(&self, ops: &mut [zx_sec_op]) -> Result<bool, i32> {
        if ops.is_empty() || ops.len() > ZX_SEC_MAX_BATCH {
            return Err(-EINVAL);
        }
        let mut batch = zx_sec_batch {
            ops_ptr: ops.as_mut_ptr() as usize as u64,
            count: ops.len() as u32,
            done: 0,
            poll_completed: 0,
            reserved: 0,
        };
        libc_ffi::ioctl_ptr(self.fd.raw(), ZX_SEC_IOC_SUBMIT_BATCH, &mut batch)
            .map_err(|e| -(e.raw_os_error().unwrap_or(EINVAL)))?;
        Ok(batch.poll_completed != 0)
    }
}

impl Drop for ZxSecHandle {
    fn drop(&mut self) {
        if !self.arena.is_null() && self.info.arena_size > 0 {
            unsafe {
                libc_ffi::munmap(self.arena as *mut c_void, self.info.arena_size as usize);
            }
            self.arena = ptr::null_mut();
        }
    }
}

pub fn errno_desc(err: i32) -> String {
    io::Error::from_raw_os_error(err.abs()).to_string()
}

pub fn create_loopback_tcp_pair() -> Option<(OwnedFd, OwnedFd)> {
    let one: c_int = 1;
    let srv_fd = unsafe {
        libc_ffi::socket(
            libc_ffi::AF_INET,
            libc_ffi::SOCK_STREAM | libc_ffi::SOCK_CLOEXEC,
            0,
        )
    };
    if srv_fd < 0 {
        return None;
    }
    let srv = OwnedFd(srv_fd);
    unsafe {
        libc_ffi::setsockopt(
            srv.raw(),
            libc_ffi::SOL_SOCKET,
            libc_ffi::SO_REUSEADDR,
            &one as *const c_int as *const c_void,
            std::mem::size_of::<c_int>() as socklen_t,
        );
    }

    let mut addr = sockaddr_in::default();
    addr.sin_family = libc_ffi::AF_INET as u16;
    addr.sin_addr.s_addr = u32::to_be(0x7f00_0001); // INADDR_LOOPBACK
    addr.sin_port = 0;

    let mut alen = std::mem::size_of::<sockaddr_in>() as socklen_t;
    unsafe {
        if libc_ffi::bind(
            srv.raw(),
            &addr as *const sockaddr_in as *const c_void,
            alen,
        ) < 0
            || libc_ffi::listen(srv.raw(), 1) < 0
            || getsockname(
                srv.raw(),
                &mut addr as *mut sockaddr_in as *mut c_void,
                &mut alen,
            ) < 0
        {
            return None;
        }
    }

    let tx_raw = unsafe {
        libc_ffi::socket(
            libc_ffi::AF_INET,
            libc_ffi::SOCK_STREAM | libc_ffi::SOCK_CLOEXEC,
            0,
        )
    };
    if tx_raw < 0 {
        return None;
    }
    let tx = OwnedFd(tx_raw);
    unsafe {
        if libc_ffi::connect(
            tx.raw(),
            &addr as *const sockaddr_in as *const c_void,
            alen,
        ) < 0
        {
            return None;
        }
    }

    let rx_raw = unsafe { libc_ffi::accept(srv.raw(), ptr::null_mut(), ptr::null_mut()) };
    if rx_raw < 0 {
        return None;
    }
    let rx = OwnedFd(rx_raw);
    Some((tx, rx))
}
