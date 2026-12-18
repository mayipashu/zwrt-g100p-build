// SPDX-License-Identifier: GPL-2.0-only
//! Safe SeqLock mmap writer/reader for `/var/run/zte-pon.shm` (ABI v4, 3224B),
//! EPON directional FEC flag helper (`zte_epon_fec.h`), and FNV-1a static hash.

use crate::sys_linux::last_errno;
use crate::types::mode_is_epon;
use std::fs;
use std::mem::{offset_of, size_of};
use std::os::raw::{c_int, c_void};
use std::path::PathBuf;
use std::ptr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use zte_sys::libc_ffi::{
    self, MAP_FAILED, MAP_SHARED, O_CLOEXEC, O_CREAT, O_RDONLY, O_RDWR, PROT_READ, PROT_WRITE,
};
use zte_sys::uapi_pon::{
    zte_pon_epon_info, zte_pon_info, ZTE_PON_EPON_INFO_VERSION, ZTE_PON_IOC_GET_EPON_INFO,
};
use zte_sys::uapi_shm::{
    shm_read_snapshot, shm_write_begin, shm_write_end, zte_pon_shm, ZTE_EPON_FEC_RX,
    ZTE_EPON_FEC_TX, ZTE_EPON_FEC_VALID, ZTE_PON_SHM_DBM_INVALID, ZTE_PON_SHM_HIST_LEN,
    ZTE_PON_SHM_MAGIC, ZTE_PON_SHM_VERSION,
};

/// Pure directional EPON FEC flag computation matching `zte_epon_fec.h` & `tests/pon/fec.c`.
pub fn compute_epon_fec_flags(info: &zte_pon_info, ep: &zte_pon_epon_info) -> u8 {
    if info.initialized == 0
        || !mode_is_epon(info.pon_mode)
        || ep.version != ZTE_PON_EPON_INFO_VERSION
        || ep.pon_mode != info.pon_mode
        || ep.fec_rx_en > 1
        || ep.fec_tx_en > 1
    {
        return 0;
    }
    let mut flags = ZTE_EPON_FEC_VALID;
    if ep.fec_rx_en != 0 {
        flags |= ZTE_EPON_FEC_RX;
    }
    if ep.fec_tx_en != 0 {
        flags |= ZTE_EPON_FEC_TX;
    }
    flags
}

/// Reads EPON FEC enable flags from `/dev/zte-pon` via `ZTE_PON_IOC_GET_EPON_INFO`.
pub fn read_epon_fec(fd: c_int, info: &zte_pon_info) -> u8 {
    if fd < 0 || info.initialized == 0 || !mode_is_epon(info.pon_mode) {
        return 0;
    }
    let mut ep = zte_pon_epon_info::default();
    if libc_ffi::ioctl_ptr(fd, ZTE_PON_IOC_GET_EPON_INFO, &mut ep).is_err() {
        return 0;
    }
    compute_epon_fec_flags(info, &ep)
}

#[inline]
fn fnv1a_step(mut h: u32, bytes: &[u8]) -> u32 {
    for &b in bytes {
        h ^= b as u32;
        h = h.wrapping_mul(16_777_619);
    }
    h
}

/// Computes FNV-1a hash over static/topology fields to drive `static_gen` delta notifications
/// (100% exact field parity with `shm_compute_static_hash` in `pon_shm.c`).
pub fn compute_static_hash(st: &zte_pon_shm) -> u32 {
    let mut h = 2_166_136_261u32;
    h = fnv1a_step(h, &st.fac_model);
    h = fnv1a_step(h, &st.fac_sn);
    h = fnv1a_step(h, &st.fac_mac);
    h = fnv1a_step(h, &st.mode_str);
    h = fnv1a_step(h, &st.active_sn);
    h = fnv1a_step(h, &st.active_loid);
    h = fnv1a_step(h, &st.olt_vendor_id);
    h = fnv1a_step(h, &[st.flow_count]);

    let fc = (st.flow_count as usize).min(st.flows.len());
    if fc > 0 {
        let fbytes = unsafe {
            std::slice::from_raw_parts(
                st.flows.as_ptr() as *const u8,
                fc * size_of::<zte_sys::uapi_shm::zte_pon_shm_flow>(),
            )
        };
        h = fnv1a_step(h, fbytes);
    }

    h = fnv1a_step(h, &[st.vlan_count]);
    let vc = (st.vlan_count as usize).min(st.vlans.len());
    for k in 0..vc {
        h = fnv1a_step(h, &st.vlans[k].name);
    }

    h = fnv1a_step(h, &[st.l2br_slot_count]);
    let lc = (st.l2br_slot_count as usize).min(st.l2br_slots.len());
    if lc > 0 {
        let lbytes = unsafe {
            std::slice::from_raw_parts(
                st.l2br_slots.as_ptr() as *const u8,
                lc * size_of::<zte_sys::uapi_shm::zte_pon_shm_l2br_slot>(),
            )
        };
        h = fnv1a_step(h, lbytes);
    }
    h
}

/// Initializes a staging `zte_pon_shm` struct with v4 magic, version, `static_gen = 1`,
/// PID, and `ZTE_PON_SHM_DBM_INVALID` sparkline ring sentinels.
pub fn init_stage_shm(pid: u32) -> zte_pon_shm {
    let mut st = zte_pon_shm::default();
    st.magic = ZTE_PON_SHM_MAGIC;
    st.version = ZTE_PON_SHM_VERSION;
    st.static_gen = 1;
    st.pid = pid;
    for idx in 0..ZTE_PON_SHM_HIST_LEN {
        st.rx_dbm_ring[idx] = ZTE_PON_SHM_DBM_INVALID;
        st.tx_dbm_ring[idx] = ZTE_PON_SHM_DBM_INVALID;
    }
    st
}

/// Safe RAII SeqLock mmap writer for `/var/run/zte-pon.shm` (single-writer, lock-free readers).
pub struct ShmWriter {
    fd: c_int,
    map: *mut zte_pon_shm,
    path: PathBuf,
    unlink_on_drop: bool,
}

// SAFETY: `ShmWriter` owns the mmap region exclusively for writing (`seq` + payload).
unsafe impl Send for ShmWriter {}

impl ShmWriter {
    pub fn create(path: &str, unlink_on_drop: bool) -> Result<Self, i32> {
        let fd = libc_ffi::open_path(path, O_RDWR | O_CREAT | O_CLOEXEC, 0o644)
            .map_err(|e| -e.raw_os_error().unwrap_or(libc_ffi::EIO))?;

        let sz = size_of::<zte_pon_shm>();
        if unsafe { libc_ffi::ftruncate(fd, sz as libc_ffi::off_t) } < 0 {
            let err = last_errno();
            unsafe { libc_ffi::close(fd) };
            return Err(-err);
        }

        let m = unsafe {
            libc_ffi::mmap(
                ptr::null_mut(),
                sz,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                fd,
                0,
            )
        };
        if m == MAP_FAILED {
            let err = last_errno();
            unsafe { libc_ffi::close(fd) };
            return Err(-err);
        }

        Ok(Self {
            fd,
            map: m as *mut zte_pon_shm,
            path: PathBuf::from(path),
            unlink_on_drop,
        })
    }

    pub fn load_viewer_ms(&self) -> u64 {
        unsafe {
            let ptr_v = ptr::addr_of!((*self.map).last_viewer_ms) as *const AtomicU64;
            (*ptr_v).load(Ordering::Relaxed)
        }
    }

    pub fn load_seq(&self) -> u32 {
        unsafe {
            let ptr_s = ptr::addr_of!((*self.map).seq) as *const AtomicU32;
            (*ptr_s).load(Ordering::Acquire)
        }
    }

    /// Publishes `stage` atomically via C11-compatible SeqLock without overwriting
    /// either `seq` or the reader-owned `last_viewer_ms` heartbeat field!
    pub fn publish(&mut self, stage: &mut zte_pon_shm) {
        let off_magic = offset_of!(zte_pon_shm, magic);
        let off_viewer = offset_of!(zte_pon_shm, last_viewer_ms);
        let off_after_viewer = offset_of!(zte_pon_shm, sample_interval_ms);
        let total_sz = size_of::<zte_pon_shm>();

        unsafe {
            shm_write_begin(self.map);

            stage.seq = (*(ptr::addr_of!((*self.map).seq) as *const AtomicU32))
                .load(Ordering::Relaxed);
            stage.last_viewer_ms = (*(ptr::addr_of!((*self.map).last_viewer_ms)
                as *const AtomicU64))
                .load(Ordering::Relaxed);

            let dst = self.map as *mut u8;
            let src = stage as *const zte_pon_shm as *const u8;

            // Region 1: magic .. last_viewer_ms (excludes seq at 0..4 and last_viewer_ms at 24..32)
            ptr::copy_nonoverlapping(src.add(off_magic), dst.add(off_magic), off_viewer - off_magic);
            // Region 2: sample_interval_ms .. end
            ptr::copy_nonoverlapping(
                src.add(off_after_viewer),
                dst.add(off_after_viewer),
                total_sz - off_after_viewer,
            );

            shm_write_end(self.map);
        }
    }

    /// Reads back a consistent snapshot from the underlying shared mapping.
    pub fn read_snapshot(&self) -> Option<zte_pon_shm> {
        unsafe { shm_read_snapshot(self.map) }
    }

    /// Raw pointer exposed for low-level interoperability tests.
    pub fn as_ptr(&self) -> *const zte_pon_shm {
        self.map
    }
}

impl Drop for ShmWriter {
    fn drop(&mut self) {
        if !self.map.is_null() {
            unsafe {
                libc_ffi::munmap(self.map as *mut c_void, size_of::<zte_pon_shm>());
            }
            self.map = ptr::null_mut();
        }
        if self.fd >= 0 {
            unsafe {
                libc_ffi::close(self.fd);
            }
            self.fd = -1;
            if self.unlink_on_drop {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

/// Safe lock-free SeqLock mmap reader matching `/usr/lib/rpcd/zte-pon.so`.
pub struct ShmReader {
    fd: c_int,
    map: *mut zte_pon_shm,
    writable: bool,
}

unsafe impl Send for ShmReader {}

impl ShmReader {
    pub fn open(path: &str, try_writable: bool) -> Result<Self, i32> {
        let mut writable = false;
        let fd = if try_writable {
            match libc_ffi::open_path(path, O_RDWR | O_CLOEXEC, 0) {
                Ok(f) => {
                    writable = true;
                    f
                }
                Err(_) => libc_ffi::open_path(path, O_RDONLY | O_CLOEXEC, 0)
                    .map_err(|e| -e.raw_os_error().unwrap_or(libc_ffi::ENOENT))?,
            }
        } else {
            libc_ffi::open_path(path, O_RDONLY | O_CLOEXEC, 0)
                .map_err(|e| -e.raw_os_error().unwrap_or(libc_ffi::ENOENT))?
        };

        let meta = fs::metadata(path).map_err(|e| {
            unsafe { libc_ffi::close(fd) };
            -e.raw_os_error().unwrap_or(libc_ffi::ENOENT)
        })?;
        let sz = size_of::<zte_pon_shm>();
        if (meta.len() as usize) < sz {
            unsafe { libc_ffi::close(fd) };
            return Err(-libc_ffi::EINVAL);
        }

        let mut m = if writable {
            unsafe {
                libc_ffi::mmap(
                    ptr::null_mut(),
                    sz,
                    PROT_READ | PROT_WRITE,
                    MAP_SHARED,
                    fd,
                    0,
                )
            }
        } else {
            MAP_FAILED
        };
        if m == MAP_FAILED {
            writable = false;
            m = unsafe { libc_ffi::mmap(ptr::null_mut(), sz, PROT_READ, MAP_SHARED, fd, 0) };
        }
        if m == MAP_FAILED {
            let err = last_errno();
            unsafe { libc_ffi::close(fd) };
            return Err(-err);
        }

        Ok(Self {
            fd,
            map: m as *mut zte_pon_shm,
            writable,
        })
    }

    pub fn read_snapshot(&self) -> Option<zte_pon_shm> {
        unsafe { shm_read_snapshot(self.map) }
    }

    /// Heartbeats are owned by rpcd, outside the writer's sequence counter.
    pub fn viewer_ms(&self) -> u64 {
        unsafe {
            let p = ptr::addr_of!((*self.map).last_viewer_ms).cast::<AtomicU64>();
            (*p).load(Ordering::Relaxed)
        }
    }

    /// Atomically updates the viewer heartbeat (`last_viewer_ms`) to wake `zte-pond`
    /// into 2,000 ms fast cadence (matches `rpcd_zte_pon.c`).
    pub fn touch_viewer_ms(&self, now_ms: u64) -> bool {
        if !self.writable || self.map.is_null() {
            return false;
        }
        unsafe {
            let ptr_v = ptr::addr_of!((*self.map).last_viewer_ms) as *const AtomicU64;
            (*ptr_v).store(now_ms, Ordering::Relaxed);
        }
        true
    }
}

impl Drop for ShmReader {
    fn drop(&mut self) {
        if !self.map.is_null() {
            unsafe {
                libc_ffi::munmap(self.map as *mut c_void, size_of::<zte_pon_shm>());
            }
            self.map = ptr::null_mut();
        }
        if self.fd >= 0 {
            unsafe {
                libc_ffi::close(self.fd);
            }
            self.fd = -1;
        }
    }
}
