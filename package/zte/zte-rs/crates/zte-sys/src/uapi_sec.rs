// SPDX-License-Identifier: GPL-2.0-only
//! Exact ABI bindings for zx279133_sec.h (/dev/zx279133-sec).

#![allow(non_camel_case_types, dead_code)]

use crate::libc_ffi::{ior, iow, iowr};
use std::os::raw::c_ulong;

pub const ZX_SEC_DEV_PATH: &str = "/dev/zx279133-sec";
pub const ZX_SEC_ABI_VERSION: u32 = 1;
pub const ZX_SEC_IOC_MAGIC: u8 = b'Z';

pub const ZX_SEC_DIR_ENCRYPT: u8 = 0;
pub const ZX_SEC_DIR_DECRYPT: u8 = 1;

pub const ZX_SEC_MAX_BATCH: usize = 64;
pub const ZX_SEC_MAX_KEY_SIZE: usize = 64;
pub const ZX_SEC_MAX_SESSIONS: usize = 256;
pub const ZX_SEC_DEFAULT_SLOT_SZ: usize = 65536;
pub const ZX_SEC_MAX_DATA_LEN: usize = 65280;
pub const ZX_SEC_MIN_ARENA_SIZE: usize = 65536;
pub const ZX_SEC_DEF_ARENA_SIZE: usize = 1024 * 1024;
pub const ZX_SEC_MAX_ARENA_SIZE: usize = 4 * 1024 * 1024;

pub const ZX_SEC_OP_F_SEP_DST: u32 = 1 << 0;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zx_sec_info {
    pub abi_version: u32,
    pub queue_id: u32,
    pub queue_depth: u32,
    pub max_batch: u32,
    pub arena_size: u32,
    pub slot_size: u32,
    pub max_op_len: u32,
    pub max_sessions: u32,
    pub alg_mask: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zx_sec_arena_req {
    pub size: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct zx_sec_sess_req {
    pub alg: u32,
    pub key_len: u32,
    pub sess_id: u32,
    pub flags: u32,
    pub key: [u8; ZX_SEC_MAX_KEY_SIZE],
}

impl Default for zx_sec_sess_req {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zx_sec_op {
    pub sess_id: u32,
    pub dir: u8,
    pub tag_len: u8,
    pub aad_len: u16,
    pub data_off: u32,
    pub dst_off: u32,
    pub aad_off: u32,
    pub payload_len: u32,
    pub flags: u32,
    pub status: i32,
    pub iv: [u8; 16],
    pub user_cookie: u64,
    pub reserved: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zx_sec_batch {
    pub ops_ptr: u64,
    pub count: u32,
    pub done: u32,
    pub poll_completed: u32,
    pub reserved: u32,
}

pub const ZX_SEC_IOC_GET_INFO: c_ulong = ior::<zx_sec_info>(ZX_SEC_IOC_MAGIC, 0x01);
pub const ZX_SEC_IOC_INIT_ARENA: c_ulong = iowr::<zx_sec_arena_req>(ZX_SEC_IOC_MAGIC, 0x02);
pub const ZX_SEC_IOC_ALLOC_SESS: c_ulong = iowr::<zx_sec_sess_req>(ZX_SEC_IOC_MAGIC, 0x03);
pub const ZX_SEC_IOC_FREE_SESS: c_ulong = iow::<u32>(ZX_SEC_IOC_MAGIC, 0x04);
pub const ZX_SEC_IOC_SUBMIT_BATCH: c_ulong = iowr::<zx_sec_batch>(ZX_SEC_IOC_MAGIC, 0x05);
