// SPDX-License-Identifier: GPL-2.0-only
//! Shared zero-dependency Linux/musl FFI, UAPI structs, SeqLock SHM,
//! fast JSON encoder, native UCI parser, and sysfs/procfs helpers for ZTE ZX279133.

pub mod json;
pub mod libc_ffi;
pub mod pon;
pub mod sysfs;
pub mod uapi_npu;
pub mod uapi_pon;
pub mod uapi_sec;
pub mod uapi_shm;
pub mod uci;
