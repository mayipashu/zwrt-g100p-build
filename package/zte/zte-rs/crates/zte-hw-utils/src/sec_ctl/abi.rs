// SPDX-License-Identifier: GPL-2.0-only
//! Exact C-ABI structs, constants, and ioctls for `zx279133_sec.h`, `cryptodev.h`,
//! and Linux kTLS (`SOL_TLS` / `TCP_ULP`) on aarch64 Linux.

#![allow(non_camel_case_types, dead_code)]

use std::os::raw::{c_int, c_ulong};

use zte_sys::libc_ffi::{ior, iow, iowr};
pub use zte_sys::uapi_sec::*;

pub const EBADMSG: c_int = 74;
pub const EPROTO: c_int = 71;
pub const ENOSPC: c_int = 28;

/// Algorithm IDs matching `enum zx_sec_alg` in `zx279133_sec.h`.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZxSecAlg {
    None = 0,
    Aes128Gcm = 1,
    Aes256Gcm = 2,
    Aes128Ccm = 3,
    Aes128Ctr = 4,
    Aes256Ctr = 5,
    Aes128Cbc = 6,
    Aes256Cbc = 7,
    Sm4128Cbc = 8,
    Sm4128Ctr = 9,
    HmacSha256 = 10,
    HmacSm3 = 11,
    Aes192Gcm = 12,
    Aes192Ctr = 13,
    Aes192Cbc = 14,
    DesCbc = 15,
    Des3Cbc = 16,
    Aes128Ecb = 17,
    Aes192Ecb = 18,
    Aes256Ecb = 19,
    Sm4128Ecb = 20,
}

impl ZxSecAlg {
    pub const ALL: [ZxSecAlg; 20] = [
        ZxSecAlg::Aes128Gcm,
        ZxSecAlg::Aes256Gcm,
        ZxSecAlg::Aes128Ccm,
        ZxSecAlg::Aes128Ctr,
        ZxSecAlg::Aes256Ctr,
        ZxSecAlg::Aes128Cbc,
        ZxSecAlg::Aes256Cbc,
        ZxSecAlg::Sm4128Cbc,
        ZxSecAlg::Sm4128Ctr,
        ZxSecAlg::HmacSha256,
        ZxSecAlg::HmacSm3,
        ZxSecAlg::Aes192Gcm,
        ZxSecAlg::Aes192Ctr,
        ZxSecAlg::Aes192Cbc,
        ZxSecAlg::DesCbc,
        ZxSecAlg::Des3Cbc,
        ZxSecAlg::Aes128Ecb,
        ZxSecAlg::Aes192Ecb,
        ZxSecAlg::Aes256Ecb,
        ZxSecAlg::Sm4128Ecb,
    ];

    #[inline]
    pub const fn bit(self) -> u64 {
        1u64 << (self as u32)
    }

    pub const fn name(self) -> &'static str {
        match self {
            ZxSecAlg::Aes128Gcm => "aes-128-gcm",
            ZxSecAlg::Aes192Gcm => "aes-192-gcm",
            ZxSecAlg::Aes256Gcm => "aes-256-gcm",
            ZxSecAlg::Aes128Ccm => "aes-128-ccm",
            ZxSecAlg::Aes128Ctr => "aes-128-ctr",
            ZxSecAlg::Aes192Ctr => "aes-192-ctr",
            ZxSecAlg::Aes256Ctr => "aes-256-ctr",
            ZxSecAlg::Aes128Cbc => "aes-128-cbc",
            ZxSecAlg::Aes192Cbc => "aes-192-cbc",
            ZxSecAlg::Aes256Cbc => "aes-256-cbc",
            ZxSecAlg::Aes128Ecb => "aes-128-ecb",
            ZxSecAlg::Aes192Ecb => "aes-192-ecb",
            ZxSecAlg::Aes256Ecb => "aes-256-ecb",
            ZxSecAlg::DesCbc => "des-cbc",
            ZxSecAlg::Des3Cbc => "3des-cbc",
            ZxSecAlg::Sm4128Cbc => "sm4-128-cbc",
            ZxSecAlg::Sm4128Ctr => "sm4-128-ctr",
            ZxSecAlg::Sm4128Ecb => "sm4-128-ecb",
            ZxSecAlg::HmacSha256 => "hmac-sha256",
            ZxSecAlg::HmacSm3 => "hmac-sm3",
            ZxSecAlg::None => "unknown",
        }
    }
}

// =========================================================================
// cryptodev.h (/dev/crypto) ABI — Linux cryptodev-v1.14 + ZTE SM3/SM4
// =========================================================================

pub const CRYPTODEV_MAX_ALG_NAME: usize = 64;

pub const CRYPTO_DES_CBC: u32 = 1;
pub const CRYPTO_3DES_CBC: u32 = 2;
pub const CRYPTO_RIJNDAEL128_CBC: u32 = 11;
pub const CRYPTO_AES_CBC: u32 = CRYPTO_RIJNDAEL128_CBC;
pub const CRYPTO_SHA2_256_HMAC: u32 = 18;
pub const CRYPTO_AES_CTR: u32 = 21;
pub const CRYPTO_AES_ECB: u32 = 23;
pub const CRYPTO_AES_GCM: u32 = 50;
pub const CRYPTO_AES_CCM: u32 = 51;
pub const CRYPTO_SM4_CBC: u32 = 201;
pub const CRYPTO_SM4_CTR: u32 = 202;
pub const CRYPTO_SM3_HMAC: u32 = 203;
pub const CRYPTO_SM4_ECB: u32 = 204;

pub const SIOP_FLAG_KERNEL_DRIVER_ONLY: u32 = 1;

pub const COP_ENCRYPT: u16 = 0;
pub const COP_DECRYPT: u16 = 1;

pub const COP_FLAG_NONE: u16 = 0;
pub const COP_FLAG_UPDATE: u16 = 1 << 0;
pub const COP_FLAG_FINAL: u16 = 1 << 1;
pub const COP_FLAG_WRITE_IV: u16 = 1 << 2;
pub const COP_FLAG_NO_ZC: u16 = 1 << 3;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct session_op {
    pub cipher: u32,
    pub mac: u32,
    pub keylen: u32,
    pub key: *mut u8,
    pub mackeylen: u32,
    pub mackey: *mut u8,
    pub ses: u32,
}

impl Default for session_op {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct alg_info {
    pub cra_name: [u8; CRYPTODEV_MAX_ALG_NAME],
    pub cra_driver_name: [u8; CRYPTODEV_MAX_ALG_NAME],
}

impl Default for alg_info {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct session_info_op {
    pub ses: u32,
    pub cipher_info: alg_info,
    pub hash_info: alg_info,
    pub alignmask: u16,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct crypt_op {
    pub ses: u32,
    pub op: u16,
    pub flags: u16,
    pub len: u32,
    pub src: *mut u8,
    pub dst: *mut u8,
    pub mac: *mut u8,
    pub iv: *mut u8,
}

impl Default for crypt_op {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct crypt_auth_op {
    pub ses: u32,
    pub op: u16,
    pub flags: u16,
    pub len: u32,
    pub auth_len: u32,
    pub auth_src: *mut u8,
    pub src: *mut u8,
    pub dst: *mut u8,
    pub tag: *mut u8,
    pub tag_len: u32,
    pub iv: *mut u8,
    pub iv_len: u32,
}

impl Default for crypt_auth_op {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

pub const CRIOGET: c_ulong = iowr::<u32>(b'c', 101);
pub const CIOCGSESSION: c_ulong = iowr::<session_op>(b'c', 102);
pub const CIOCFSESSION: c_ulong = iow::<u32>(b'c', 103);
pub const CIOCCRYPT: c_ulong = iowr::<crypt_op>(b'c', 104);
pub const CIOCASYMFEAT: c_ulong = ior::<u32>(b'c', 106);
pub const CIOCGSESSINFO: c_ulong = iowr::<session_info_op>(b'c', 107);
pub const CIOCAUTHCRYPT: c_ulong = iowr::<crypt_auth_op>(b'c', 109);

// =========================================================================
// Linux kTLS (SOL_TLS / TCP_ULP) ABI definitions
// =========================================================================

pub const SOL_TCP: c_int = 6;
pub const TCP_NODELAY: c_int = 1;
pub const TCP_ULP: c_int = 31;
pub const SOL_TLS: c_int = 282;
pub const TLS_TX: c_int = 1;
pub const TLS_RX: c_int = 2;
pub const TLS_1_2_VERSION: u16 = 0x0303;
pub const TLS_1_3_VERSION: u16 = 0x0304;
pub const TLS_CIPHER_AES_GCM_128: u16 = 51;
pub const TLS_CIPHER_AES_GCM_256: u16 = 52;
pub const SPLICE_F_MORE: u32 = 0x04;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zx_tls_crypto_info_hdr {
    pub version: u16,
    pub cipher_type: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zx_tls12_crypto_info_aes_gcm_128 {
    pub info: zx_tls_crypto_info_hdr,
    pub iv: [u8; 8],
    pub key: [u8; 16],
    pub salt: [u8; 4],
    pub rec_seq: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct zx_tls12_crypto_info_aes_gcm_256 {
    pub info: zx_tls_crypto_info_hdr,
    pub iv: [u8; 8],
    pub key: [u8; 32],
    pub salt: [u8; 4],
    pub rec_seq: [u8; 8],
}

// Compile-time ABI size assertions matching zx_sec_ctl.c _Static_assert + Linux aarch64 headers.
const _: () = {
    assert!(std::mem::size_of::<zx_sec_op>() == 64);
    assert!(std::mem::size_of::<zx_sec_batch>() == 24);
    assert!(std::mem::size_of::<zx_sec_info>() == 40);
    assert!(std::mem::size_of::<zx_sec_arena_req>() == 8);
    assert!(std::mem::size_of::<zx_sec_sess_req>() == 80);
    assert!(std::mem::size_of::<session_op>() == 48);
    assert!(std::mem::size_of::<session_info_op>() == 268);
    assert!(std::mem::size_of::<crypt_op>() == 48);
    assert!(std::mem::size_of::<crypt_auth_op>() == 72);
    assert!(std::mem::size_of::<zx_tls12_crypto_info_aes_gcm_128>() == 40);
    assert!(std::mem::size_of::<zx_tls12_crypto_info_aes_gcm_256>() == 56);
};
