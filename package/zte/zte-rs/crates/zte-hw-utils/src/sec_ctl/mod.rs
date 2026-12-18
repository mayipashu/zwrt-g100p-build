// SPDX-License-Identifier: GPL-2.0-only
//! `zx-sec-ctl`: ZTE ZX279133/ZX279132 BTTL SEC (`/dev/zx279133-sec` + `/dev/crypto`)
//! & Native Linux kTLS self-test, zero-copy benchmark, and HW counter verifier.

pub mod abi;
pub mod device;
pub mod vectors;

#[cfg(target_os = "linux")]
use std::io;
#[cfg(target_os = "linux")]
use std::os::raw::c_void;
use std::os::raw::c_int;
use std::ptr;

use zte_sys::libc_ffi::{self, cstr_from_buf, monotonic_ns, OwnedFd, O_CLOEXEC, O_RDWR};

use self::abi::{
    crypt_auth_op, crypt_op, session_info_op, session_op, zx_sec_op,
    ZxSecAlg, CIOCASYMFEAT,
    CIOCAUTHCRYPT, CIOCCRYPT, CIOCFSESSION, CIOCGSESSINFO, CIOCGSESSION, COP_DECRYPT, COP_ENCRYPT,
    COP_FLAG_FINAL, COP_FLAG_WRITE_IV, CRIOGET, CRYPTO_AES_CBC, CRYPTO_AES_CTR, CRYPTO_AES_GCM,
    CRYPTO_SHA2_256_HMAC, CRYPTO_SM4_CBC, EBADMSG, SIOP_FLAG_KERNEL_DRIVER_ONLY,
    ZX_SEC_DEF_ARENA_SIZE, ZX_SEC_DEV_PATH,
    ZX_SEC_DIR_DECRYPT, ZX_SEC_DIR_ENCRYPT, ZX_SEC_MAX_BATCH,
};
use self::device::{
    _exit, errno_desc, fork, waitpid,
    ZxSecHandle,
};
use self::vectors::{
    parse_args, SecCmd, BENCH_KEY32, CTR192_EXP_CT16,
    CTR192_EXP_NEXT_IV, CTR192_IV0, CTR192_KEY, CTR192_PT16, EXP_HMAC_SHA256, GCM256_EXP_CT60,
    GCM256_EXP_TAG16, GCM_AAD20, GCM_IV12, GCM_KEY256, GCM_PT60, RFC4231_KEY, RFC4231_MSG,
    SM4_EXP_CT, SM4_KEY_PT,
};

#[cfg(target_os = "linux")]
use self::vectors::{parse_debugfs_gcm_completed, wipe_struct};
#[cfg(target_os = "linux")]
use self::device::{create_loopback_tcp_pair, pipe2, recv, send, splice};
#[cfg(target_os = "linux")]
use self::abi::{
    zx_tls12_crypto_info_aes_gcm_128, zx_tls12_crypto_info_aes_gcm_256, SOL_TCP, SOL_TLS,
    SPLICE_F_MORE, TCP_NODELAY, TCP_ULP, TLS_1_2_VERSION, TLS_1_3_VERSION, TLS_CIPHER_AES_GCM_128,
    TLS_CIPHER_AES_GCM_256, TLS_RX, TLS_TX,
};
#[cfg(target_os = "linux")]
use zte_sys::libc_ffi::socklen_t;

#[cfg(target_os = "linux")]
fn read_debugfs_gcm_completed() -> Option<(u64, u64)> {
    let text = std::fs::read_to_string("/sys/kernel/debug/zx279133-ipsec/stats").ok()?;
    parse_debugfs_gcm_completed(&text)
}

pub fn cmd_info() -> i32 {
    let h = match ZxSecHandle::open(0) {
        Ok(h) => h,
        Err(rc) => {
            eprintln!("Failed to open {ZX_SEC_DEV_PATH}: {} ({rc})", errno_desc(rc));
            return 1;
        }
    };

    let info = h.info();
    println!("ZX279133/ZX279132 BTTL SEC Userspace Zero-Copy Device ({ZX_SEC_DEV_PATH})");
    println!("  abi_version  : {}", info.abi_version);
    println!(
        "  queue_id     : PD{} ({})",
        info.queue_id,
        if info.queue_id != 0 {
            "dedicated userspace ring"
        } else {
            "shared PD0 mux ring"
        }
    );
    println!("  queue_depth  : {} inflight/dir", info.queue_depth);
    println!("  max_batch    : {} ops/ioctl", info.max_batch);
    println!(
        "  arena_size   : {} KiB (slot_size={} B, slots={})",
        info.arena_size >> 10,
        info.slot_size,
        info.arena_size / info.slot_size
    );
    println!("  max_op_len   : {} B", info.max_op_len);
    println!(
        "  max_sessions : {} hardware-resident ctxStatic slots",
        info.max_sessions
    );
    print!("  algorithms   :");
    for alg in ZxSecAlg::ALL {
        if (info.alg_mask & alg.bit()) != 0 {
            print!(" {}", alg.name());
        }
    }
    println!();

    match OwnedFd::open("/dev/crypto", O_RDWR | O_CLOEXEC, 0) {
        Ok(cfd) => {
            let mut asym = 0u32;
            let _ = libc_ffi::ioctl_ptr(cfd.raw(), CIOCASYMFEAT, &mut asym);
            println!(
                "  /dev/crypto  : ONLINE (OpenSSL devcrypto ABI v1.14, asym_feat=0x{asym:x})"
            );
        }
        Err(e) => {
            println!("  /dev/crypto  : UNAVAILABLE ({e})");
        }
    }

    0
}

pub fn cmd_selftest() -> i32 {
    let mut h = match ZxSecHandle::open(ZX_SEC_DEF_ARENA_SIZE as u32) {
        Ok(h) => h,
        Err(rc) => {
            eprintln!("[FAIL] zx_sec_open: {}", errno_desc(rc));
            return 1;
        }
    };

    let mut fails = 0;

    // 1. AES-256-GCM Encrypt / Decrypt / Tampered-Tag / Batch=16 / Overflow guard
    let sid = match h.sess_alloc(ZxSecAlg::Aes256Gcm, &GCM_KEY256) {
        Ok(s) => s,
        Err(rc) => {
            eprintln!("[FAIL] ALLOC_SESS AES-256-GCM: {rc}");
            return 1;
        }
    };

    {
        let arena = h.arena_mut();
        arena[0..20].copy_from_slice(&GCM_AAD20);
        arena[64..64 + 60].copy_from_slice(&GCM_PT60);
    }

    let mut ops = [zx_sec_op::default(); 16];
    ops[0].sess_id = sid;
    ops[0].dir = ZX_SEC_DIR_ENCRYPT;
    ops[0].tag_len = 16;
    ops[0].aad_len = 20;
    ops[0].aad_off = 0;
    ops[0].data_off = 64;
    ops[0].payload_len = 60;
    ops[0].iv[..12].copy_from_slice(&GCM_IV12);

    let rc = h.submit_batch(&mut ops[..1]);
    if rc.is_err()
        || ops[0].status != 0
        || &h.arena()[64..64 + 60] != &GCM256_EXP_CT60[..]
        || &h.arena()[64 + 60..64 + 76] != &GCM256_EXP_TAG16[..]
    {
        eprintln!(
            "[FAIL] PD AES-256-GCM NIST TC16 encrypt (rc={} st={})",
            rc.err().unwrap_or(0),
            ops[0].status
        );
        fails += 1;
    } else {
        println!("[PASS] /dev/zx279133-sec AES-256-GCM NIST SP800-38D TC16 zero-copy encrypt");
    }

    ops[0].dir = ZX_SEC_DIR_DECRYPT;
    let rc = h.submit_batch(&mut ops[..1]);
    if rc.is_err() || ops[0].status != 0 || &h.arena()[64..64 + 60] != &GCM_PT60[..] {
        eprintln!(
            "[FAIL] PD AES-256-GCM NIST TC16 decrypt (rc={} st={})",
            rc.err().unwrap_or(0),
            ops[0].status
        );
        fails += 1;
    } else {
        println!("[PASS] /dev/zx279133-sec AES-256-GCM NIST SP800-38D TC16 zero-copy decrypt");
    }

    // Tampered tag must return -EBADMSG
    {
        let arena = h.arena_mut();
        arena[64..64 + 60].copy_from_slice(&GCM256_EXP_CT60);
        arena[64 + 60..64 + 76].copy_from_slice(&GCM256_EXP_TAG16);
        arena[64 + 60] ^= 0x01;
    }
    let rc = h.submit_batch(&mut ops[..1]);
    if rc.is_err() || ops[0].status != -EBADMSG {
        eprintln!(
            "[FAIL] PD AES-256-GCM tampered tag expected -EBADMSG, got rc={} st={}",
            rc.err().unwrap_or(0),
            ops[0].status
        );
        fails += 1;
    } else {
        println!("[PASS] /dev/zx279133-sec AES-256-GCM tampered ICV rejected (-EBADMSG)");
    }

    // Batch=16 multi-slot test
    ops.fill(zx_sec_op::default());
    for (i, op) in ops.iter_mut().enumerate() {
        let base = (i as u32) * 4096;
        let b = base as usize;
        {
            let arena = h.arena_mut();
            arena[b..b + 20].copy_from_slice(&GCM_AAD20);
            arena[b + 64..b + 124].copy_from_slice(&GCM_PT60);
        }
        op.sess_id = sid;
        op.dir = ZX_SEC_DIR_ENCRYPT;
        op.tag_len = 16;
        op.aad_len = 20;
        op.aad_off = base;
        op.data_off = base + 64;
        op.payload_len = 60;
        op.iv[..12].copy_from_slice(&GCM_IV12);
    }
    match h.submit_batch(&mut ops) {
        Err(rc) => {
            eprintln!("[FAIL] PD batch=16 submit failed: {rc}");
            fails += 1;
        }
        Ok(_) => {
            let arena = h.arena();
            let all_ok = ops.iter().enumerate().all(|(i, op)| {
                let b = i * 4096 + 64;
                op.status == 0
                    && &arena[b..b + 60] == &GCM256_EXP_CT60[..]
                    && &arena[b + 60..b + 76] == &GCM256_EXP_TAG16[..]
            });
            if !all_ok {
                eprintln!("[FAIL] PD batch=16 output mismatch");
                fails += 1;
            } else {
                println!("[PASS] /dev/zx279133-sec AES-256-GCM batch=16 zero-copy burst");
            }
        }
    }

    // Out-of-bounds overflow check must return -EINVAL
    ops[0] = zx_sec_op::default();
    ops[0].sess_id = sid;
    ops[0].dir = ZX_SEC_DIR_ENCRYPT;
    ops[0].tag_len = 16;
    ops[0].data_off = h.info().arena_size - 32;
    ops[0].payload_len = 64;
    if h.submit_batch(&mut ops[..1]) != Err(-libc_ffi::EINVAL) {
        eprintln!("[FAIL] PD arena overflow guard did not reject out-of-bounds op");
        fails += 1;
    } else {
        println!("[PASS] /dev/zx279133-sec WC arena overflow guard (-EINVAL)");
    }

    let _ = h.sess_free(sid);

    let alg_mask = h.info().alg_mask;

    // 2. AES-192-CTR NIST SP 800-38A F.5.3
    if (alg_mask & ZxSecAlg::Aes192Ctr.bit()) != 0 {
        if let Ok(sid) = h.sess_alloc(ZxSecAlg::Aes192Ctr, &CTR192_KEY) {
            h.arena_mut()[..16].copy_from_slice(&CTR192_PT16);
            ops[0] = zx_sec_op::default();
            ops[0].sess_id = sid;
            ops[0].dir = ZX_SEC_DIR_ENCRYPT;
            ops[0].data_off = 0;
            ops[0].payload_len = 16;
            ops[0].iv.copy_from_slice(&CTR192_IV0);
            let rc = h.submit_batch(&mut ops[..1]);
            if rc.is_err() || ops[0].status != 0 || &h.arena()[..16] != &CTR192_EXP_CT16[..] {
                eprintln!("[FAIL] /dev/zx279133-sec AES-192-CTR NIST F.5.3");
                fails += 1;
            } else {
                println!("[PASS] /dev/zx279133-sec AES-192-CTR NIST SP800-38A F.5.3");
            }
            let _ = h.sess_free(sid);
        }
    }

    // 3. SM4-128-CBC GB/T 32907-2016 roundtrip
    if (alg_mask & ZxSecAlg::Sm4128Cbc.bit()) != 0 {
        if let Ok(sid) = h.sess_alloc(ZxSecAlg::Sm4128Cbc, &SM4_KEY_PT) {
            h.arena_mut()[..16].copy_from_slice(&SM4_KEY_PT);
            ops[0] = zx_sec_op::default();
            ops[0].sess_id = sid;
            ops[0].dir = ZX_SEC_DIR_ENCRYPT;
            ops[0].data_off = 0;
            ops[0].payload_len = 16;
            let rc = h.submit_batch(&mut ops[..1]);
            if rc.is_err() || ops[0].status != 0 || &h.arena()[..16] != &SM4_EXP_CT[..] {
                eprintln!("[FAIL] PD SM4-128-CBC encrypt");
                fails += 1;
            } else {
                ops[0].dir = ZX_SEC_DIR_DECRYPT;
                let rc = h.submit_batch(&mut ops[..1]);
                if rc.is_err() || ops[0].status != 0 || &h.arena()[..16] != &SM4_KEY_PT[..] {
                    eprintln!("[FAIL] PD SM4-128-CBC decrypt");
                    fails += 1;
                } else {
                    println!("[PASS] /dev/zx279133-sec SM4-128-CBC GB/T 32907-2016 roundtrip");
                }
            }
            let _ = h.sess_free(sid);
        }
    }

    // 4. HMAC-SHA256 RFC 4231 Test Case 2
    if (alg_mask & ZxSecAlg::HmacSha256.bit()) != 0 {
        if let Ok(sid) = h.sess_alloc(ZxSecAlg::HmacSha256, &RFC4231_KEY) {
            {
                let arena = h.arena_mut();
                arena[..28].copy_from_slice(RFC4231_MSG);
                arena[28..60].fill(0);
            }
            ops[0] = zx_sec_op::default();
            ops[0].sess_id = sid;
            ops[0].dir = ZX_SEC_DIR_ENCRYPT;
            ops[0].tag_len = 32;
            ops[0].data_off = 0;
            ops[0].payload_len = 28;
            let rc = h.submit_batch(&mut ops[..1]);
            if rc.is_err() || ops[0].status != 0 || &h.arena()[28..60] != &EXP_HMAC_SHA256[..] {
                eprintln!("[FAIL] PD HMAC-SHA256 RFC 4231");
                fails += 1;
            } else {
                println!("[PASS] /dev/zx279133-sec HMAC-SHA256 RFC 4231 Test Case 2");
            }
            let _ = h.sess_free(sid);
        }
    }

    if fails != 0 { 1 } else { 0 }
}

pub fn cmd_cryptodev_selftest() -> i32 {
    let base_fd = match OwnedFd::open("/dev/crypto", O_RDWR | O_CLOEXEC, 0) {
        Ok(fd) => fd,
        Err(e) => {
            eprintln!("[FAIL] open(/dev/crypto): {e}");
            return 1;
        }
    };

    // 1. CRIOGET independent cloned descriptor test
    let mut clone_fd = 0u32;
    if let Err(e) = libc_ffi::ioctl_ptr(base_fd.raw(), CRIOGET, &mut clone_fd) {
        eprintln!("[FAIL] CRIOGET: {e}");
        return 1;
    }
    let cfd = OwnedFd(clone_fd as c_int);
    drop(base_fd);
    println!(
        "[PASS] /dev/crypto CRIOGET anon_inode session clone (fd={})",
        cfd.raw()
    );

    let mut fails = 0;
    let mut unaligned_slab = [0u8; 256];
    let mut tag_buf = [0u8; 16];
    let mut iv_buf = [0u8; 16];

    // 2. CRYPTO_AES_GCM (256-bit NIST TC16) + unaligned user buffer + tampered tag
    let mut sop = session_op {
        cipher: CRYPTO_AES_GCM,
        keylen: GCM_KEY256.len() as u32,
        key: GCM_KEY256.as_ptr() as *mut u8,
        ..Default::default()
    };
    if let Err(e) = libc_ffi::ioctl_ptr(cfd.raw(), CIOCGSESSION, &mut sop) {
        eprintln!("[FAIL] CIOCGSESSION(CRYPTO_AES_GCM): {e}");
        return 1;
    }

    let mut siop = session_info_op {
        ses: sop.ses,
        ..Default::default()
    };
    if libc_ffi::ioctl_ptr(cfd.raw(), CIOCGSESSINFO, &mut siop).is_err()
        || (siop.flags & SIOP_FLAG_KERNEL_DRIVER_ONLY) == 0
    {
        eprintln!("[FAIL] CIOCGSESSINFO(CRYPTO_AES_GCM) missing HW driver flag");
        fails += 1;
    } else {
        println!(
            "[PASS] /dev/crypto CIOCGSESSINFO driver={} (HW-only)",
            cstr_from_buf(&siop.cipher_info.cra_driver_name)
        );
    }

    // Canary bytes around ubuf = unaligned_slab[3..] to verify zero adjacent cacheline corruption
    unaligned_slab.fill(0xa5);
    unaligned_slab[3..3 + 60].copy_from_slice(&GCM_PT60);
    let ubuf_ptr = unsafe { unaligned_slab.as_mut_ptr().add(3) };

    let mut caop = crypt_auth_op {
        ses: sop.ses,
        op: COP_ENCRYPT,
        flags: 0,
        len: 60,
        auth_len: 20,
        auth_src: GCM_AAD20.as_ptr() as *mut u8,
        src: ubuf_ptr,
        dst: ubuf_ptr,
        tag: tag_buf.as_mut_ptr(),
        tag_len: 16,
        iv: GCM_IV12.as_ptr() as *mut u8,
        iv_len: 12,
    };

    if libc_ffi::ioctl_ptr(cfd.raw(), CIOCAUTHCRYPT, &mut caop).is_err()
        || &unaligned_slab[3..3 + 60] != &GCM256_EXP_CT60[..]
        || &tag_buf != &GCM256_EXP_TAG16
        || unaligned_slab[0] != 0xa5
        || unaligned_slab[2] != 0xa5
        || unaligned_slab[3 + 60] != 0xa5
    {
        eprintln!("[FAIL] /dev/crypto CIOCAUTHCRYPT AES-256-GCM encrypt/canary");
        fails += 1;
    } else {
        println!("[PASS] /dev/crypto CIOCAUTHCRYPT AES-256-GCM unaligned encrypt + canary intact");
    }

    // Decrypt with appended tag (tag == NULL ABI used by OpenSSL/cryptodev)
    unaligned_slab[3 + 60..3 + 76].copy_from_slice(&tag_buf);
    caop.op = COP_DECRYPT;
    caop.len = 60 + 16;
    caop.tag = ptr::null_mut();
    if libc_ffi::ioctl_ptr(cfd.raw(), CIOCAUTHCRYPT, &mut caop).is_err()
        || &unaligned_slab[3..3 + 60] != &GCM_PT60[..]
    {
        eprintln!("[FAIL] /dev/crypto CIOCAUTHCRYPT AES-256-GCM appended-tag decrypt");
        fails += 1;
    } else {
        println!("[PASS] /dev/crypto CIOCAUTHCRYPT AES-256-GCM appended-tag decrypt");
    }

    // Tampered tag rejection (-EBADMSG)
    unaligned_slab[3..3 + 60].copy_from_slice(&GCM256_EXP_CT60);
    unaligned_slab[3 + 60..3 + 76].copy_from_slice(&GCM256_EXP_TAG16);
    unaligned_slab[3 + 60] ^= 0x80;
    match libc_ffi::ioctl_ptr(cfd.raw(), CIOCAUTHCRYPT, &mut caop) {
        Err(e) if e.raw_os_error() == Some(EBADMSG) => {
            println!("[PASS] /dev/crypto CIOCAUTHCRYPT tampered ICV rejected (EBADMSG)");
        }
        other => {
            let code = other.err().and_then(|e| e.raw_os_error()).unwrap_or(0);
            eprintln!("[FAIL] /dev/crypto tampered GCM tag expected EBADMSG, got errno={code}");
            fails += 1;
        }
    }
    let _ = libc_ffi::ioctl_ptr(cfd.raw(), CIOCFSESSION, &mut sop.ses);

    // 3. CRYPTO_AES_CBC (256-bit) in-place COP_FLAG_WRITE_IV chaining (N-08) + fork() test (N-04)
    let mut sop = session_op {
        cipher: CRYPTO_AES_CBC,
        keylen: 32,
        key: GCM_KEY256.as_ptr() as *mut u8,
        ..Default::default()
    };
    if let Err(e) = libc_ffi::ioctl_ptr(cfd.raw(), CIOCGSESSION, &mut sop) {
        eprintln!("[FAIL] CIOCGSESSION(CRYPTO_AES_CBC): {e}");
        fails += 1;
    } else {
        let mut orig64 = [0u8; 64];
        for (i, b) in orig64.iter_mut().enumerate() {
            *b = (i.wrapping_mul(7).wrapping_add(3)) as u8;
        }
        let iv0 = [0x33u8; 16];
        iv_buf.copy_from_slice(&iv0);
        let mut work64 = orig64;

        let mut cop = crypt_op {
            ses: sop.ses,
            op: COP_ENCRYPT,
            flags: COP_FLAG_WRITE_IV,
            len: work64.len() as u32,
            src: work64.as_mut_ptr(),
            dst: work64.as_mut_ptr(),
            mac: ptr::null_mut(),
            iv: iv_buf.as_mut_ptr(),
        };

        if libc_ffi::ioctl_ptr(cfd.raw(), CIOCCRYPT, &mut cop).is_err()
            || &iv_buf != &work64[48..64]
        {
            eprintln!("[FAIL] /dev/crypto AES-256-CBC encrypt WRITE_IV mismatch");
            fails += 1;
        } else {
            let mut last_ct16 = [0u8; 16];
            last_ct16.copy_from_slice(&work64[48..64]);
            iv_buf.copy_from_slice(&iv0);
            cop.op = COP_DECRYPT;
            if libc_ffi::ioctl_ptr(cfd.raw(), CIOCCRYPT, &mut cop).is_err()
                || work64 != orig64
                || iv_buf != last_ct16
            {
                eprintln!("[FAIL] /dev/crypto AES-256-CBC in-place decrypt WRITE_IV (N-08)");
                fails += 1;
            } else {
                println!(
                    "[PASS] /dev/crypto AES-256-CBC in-place COP_FLAG_WRITE_IV chaining (N-08)"
                );
            }
        }

        // fork() shared-fd safety check (N-04)
        let pid = unsafe { fork() };
        if pid == 0 {
            let mut cbuf = [0x5au8; 32];
            let mut civ = [0x11u8; 16];
            let mut ccop = crypt_op {
                ses: sop.ses,
                op: COP_ENCRYPT,
                flags: 0,
                len: cbuf.len() as u32,
                src: cbuf.as_mut_ptr(),
                dst: cbuf.as_mut_ptr(),
                mac: ptr::null_mut(),
                iv: civ.as_mut_ptr(),
            };
            let ok = libc_ffi::ioctl_ptr(cfd.raw(), CIOCCRYPT, &mut ccop).is_ok();
            unsafe { _exit(if ok { 0 } else { 2 }) };
        } else if pid > 0 {
            let mut wstatus: c_int = 0;
            unsafe {
                let _ = waitpid(pid, &mut wstatus, 0);
            }
            let exited = (wstatus & 0x7f) == 0;
            let code = (wstatus >> 8) & 0xff;
            if !exited || code != 0 {
                eprintln!("[FAIL] /dev/crypto fork() child CIOCCRYPT failed");
                fails += 1;
            } else {
                println!("[PASS] /dev/crypto fork()-shared descriptor refcount safety (N-04)");
            }
        }

        let _ = libc_ffi::ioctl_ptr(cfd.raw(), CIOCFSESSION, &mut sop.ses);
    }

    // 4. CRYPTO_AES_CTR (192-bit NIST SP 800-38A F.5.3 + counter increment)
    let mut sop = session_op {
        cipher: CRYPTO_AES_CTR,
        keylen: CTR192_KEY.len() as u32,
        key: CTR192_KEY.as_ptr() as *mut u8,
        ..Default::default()
    };
    if let Err(e) = libc_ffi::ioctl_ptr(cfd.raw(), CIOCGSESSION, &mut sop) {
        eprintln!("[FAIL] CIOCGSESSION(CRYPTO_AES_CTR 192b): {e}");
        fails += 1;
    } else {
        unaligned_slab[3..3 + 16].copy_from_slice(&CTR192_PT16);
        iv_buf.copy_from_slice(&CTR192_IV0);
        let ubuf_ptr = unsafe { unaligned_slab.as_mut_ptr().add(3) };
        let mut cop = crypt_op {
            ses: sop.ses,
            op: COP_ENCRYPT,
            flags: COP_FLAG_WRITE_IV,
            len: 16,
            src: ubuf_ptr,
            dst: ubuf_ptr,
            mac: ptr::null_mut(),
            iv: iv_buf.as_mut_ptr(),
        };
        if libc_ffi::ioctl_ptr(cfd.raw(), CIOCCRYPT, &mut cop).is_err()
            || &unaligned_slab[3..3 + 16] != &CTR192_EXP_CT16[..]
            || iv_buf != CTR192_EXP_NEXT_IV
        {
            eprintln!("[FAIL] /dev/crypto AES-192-CTR NIST F.5.3 + WRITE_IV");
            fails += 1;
        } else {
            println!("[PASS] /dev/crypto AES-192-CTR NIST SP800-38A F.5.3 + counter WRITE_IV");
        }
        let _ = libc_ffi::ioctl_ptr(cfd.raw(), CIOCFSESSION, &mut sop.ses);
    }

    // 5. CRYPTO_SM4_CBC (GB/T 32907-2016) & CRYPTO_SHA2_256_HMAC (RFC 4231)
    let mut sop = session_op {
        cipher: CRYPTO_SM4_CBC,
        keylen: 16,
        key: SM4_KEY_PT.as_ptr() as *mut u8,
        ..Default::default()
    };
    if libc_ffi::ioctl_ptr(cfd.raw(), CIOCGSESSION, &mut sop).is_ok() {
        iv_buf.fill(0);
        unaligned_slab[3..3 + 16].copy_from_slice(&SM4_KEY_PT);
        let ubuf_ptr = unsafe { unaligned_slab.as_mut_ptr().add(3) };
        let mut cop = crypt_op {
            ses: sop.ses,
            op: COP_ENCRYPT,
            flags: 0,
            len: 16,
            src: ubuf_ptr,
            dst: ubuf_ptr,
            mac: ptr::null_mut(),
            iv: iv_buf.as_mut_ptr(),
        };
        if libc_ffi::ioctl_ptr(cfd.raw(), CIOCCRYPT, &mut cop).is_err()
            || &unaligned_slab[3..3 + 16] != &SM4_EXP_CT[..]
        {
            eprintln!("[FAIL] /dev/crypto CRYPTO_SM4_CBC");
            fails += 1;
        } else {
            println!("[PASS] /dev/crypto CRYPTO_SM4_CBC GB/T 32907-2016");
        }
        let _ = libc_ffi::ioctl_ptr(cfd.raw(), CIOCFSESSION, &mut sop.ses);
    }

    let mut sop = session_op {
        mac: CRYPTO_SHA2_256_HMAC,
        mackeylen: RFC4231_KEY.len() as u32,
        mackey: RFC4231_KEY.as_ptr() as *mut u8,
        ..Default::default()
    };
    if libc_ffi::ioctl_ptr(cfd.raw(), CIOCGSESSION, &mut sop).is_ok() {
        let mut mac_out = [0u8; 32];
        let mut cop = crypt_op {
            ses: sop.ses,
            op: 0,
            flags: COP_FLAG_FINAL,
            len: 28,
            src: RFC4231_MSG.as_ptr() as *mut u8,
            dst: ptr::null_mut(),
            mac: mac_out.as_mut_ptr(),
            iv: ptr::null_mut(),
        };
        if libc_ffi::ioctl_ptr(cfd.raw(), CIOCCRYPT, &mut cop).is_err()
            || mac_out != EXP_HMAC_SHA256
        {
            eprintln!("[FAIL] /dev/crypto CRYPTO_SHA2_256_HMAC RFC 4231");
            fails += 1;
        } else {
            println!("[PASS] /dev/crypto CRYPTO_SHA2_256_HMAC RFC 4231 TC2");
        }
        let _ = libc_ffi::ioctl_ptr(cfd.raw(), CIOCFSESSION, &mut sop.ses);
    }

    if fails != 0 { 1 } else { 0 }
}

fn bench_cryptodev_one(
    cfd: c_int,
    label: &str,
    cipher: u32,
    key_len: u32,
    is_aead: bool,
    pkt_len: u32,
    dur_sec: f64,
) {
    let mut aad = [0u8; 13];
    let mut iv = [0u8; 16];
    let mut tag = [0u8; 16];

    // 64-byte aligned buffer without unsafe posix_memalign
    let mut raw = vec![0x42u8; (pkt_len as usize) + 128];
    let align_off = (64 - ((raw.as_ptr() as usize) % 64)) % 64;
    let buf_ptr = unsafe { raw.as_mut_ptr().add(align_off) };

    let mut sop = session_op {
        cipher,
        keylen: key_len,
        key: BENCH_KEY32.as_ptr() as *mut u8,
        ..Default::default()
    };
    if libc_ffi::ioctl_ptr(cfd, CIOCGSESSION, &mut sop).is_err() {
        return;
    }

    let start_ns = monotonic_ns();
    let mut end_ns = start_ns;
    let limit_ns = start_ns.saturating_add((dur_sec * 1e9) as u64);
    let mut ops = 0u64;

    loop {
        let ok = if is_aead {
            let mut caop = crypt_auth_op {
                ses: sop.ses,
                op: COP_ENCRYPT,
                flags: 0,
                len: pkt_len,
                auth_len: aad.len() as u32,
                auth_src: aad.as_mut_ptr(),
                src: buf_ptr,
                dst: buf_ptr,
                tag: tag.as_mut_ptr(),
                tag_len: 16,
                iv: iv.as_mut_ptr(),
                iv_len: 12,
            };
            libc_ffi::ioctl_ptr(cfd, CIOCAUTHCRYPT, &mut caop).is_ok()
        } else {
            let mut cop = crypt_op {
                ses: sop.ses,
                op: COP_ENCRYPT,
                flags: 0,
                len: pkt_len,
                src: buf_ptr,
                dst: buf_ptr,
                mac: ptr::null_mut(),
                iv: iv.as_mut_ptr(),
            };
            libc_ffi::ioctl_ptr(cfd, CIOCCRYPT, &mut cop).is_ok()
        };
        if !ok {
            break;
        }
        ops += 1;
        end_ns = monotonic_ns();
        if end_ns >= limit_ns {
            break;
        }
    }

    let _ = libc_ffi::ioctl_ptr(cfd, CIOCFSESSION, &mut sop.ses);

    if ops > 0 && end_ns > start_ns {
        let sec = (end_ns - start_ns) as f64 / 1e9;
        let mbps = ((ops as f64) * (pkt_len as f64) * 8.0) / (sec * 1e6);
        let kpps = (ops as f64) / (sec * 1e3);
        let mode = if pkt_len <= 16384 {
            "WC-bounce"
        } else {
            "SG-direct"
        };
        println!("  {label:<14} {pkt_len:5}B ({mode}): {mbps:7.1} Mbps ({kpps:6.1} kop/s)");
    }
}

pub fn cmd_cryptodev_bench(dur_sec: f64) -> i32 {
    let cfd = match OwnedFd::open("/dev/crypto", O_RDWR | O_CLOEXEC, 0) {
        Ok(fd) => fd,
        Err(e) => {
            eprintln!("Failed to open /dev/crypto: {e}");
            return 1;
        }
    };

    println!(
        "ZX279133/ZX279132 /dev/crypto (OpenSSL devcrypto ABI) Benchmark ({dur_sec:.2}s/case):"
    );
    for &sz in &[1408u32, 16384, 32768] {
        bench_cryptodev_one(cfd.raw(), "aes-256-gcm", CRYPTO_AES_GCM, 32, true, sz, dur_sec);
    }
    bench_cryptodev_one(cfd.raw(), "aes-128-gcm", CRYPTO_AES_GCM, 16, true, 16384, dur_sec);
    bench_cryptodev_one(cfd.raw(), "aes-256-cbc", CRYPTO_AES_CBC, 32, false, 16384, dur_sec);
    bench_cryptodev_one(cfd.raw(), "aes-256-ctr", CRYPTO_AES_CTR, 32, false, 16384, dur_sec);
    bench_cryptodev_one(cfd.raw(), "sm4-128-cbc", CRYPTO_SM4_CBC, 16, false, 16384, dur_sec);
    0
}

#[allow(clippy::too_many_arguments)]
fn bench_one(
    h: &ZxSecHandle,
    alg: ZxSecAlg,
    key_len: usize,
    tag_len: u8,
    aad_len: u16,
    pkt_len: u32,
    batch_sz: u32,
    dur_sec: f64,
) {
    let info = h.info();
    let max_batch = if info.max_batch != 0 {
        info.max_batch
    } else {
        ZX_SEC_MAX_BATCH as u32
    };

    if batch_sz == 0
        || (batch_sz as usize) > ZX_SEC_MAX_BATCH
        || batch_sz > max_batch
        || (info.alg_mask & alg.bit()) == 0
    {
        return;
    }

    if aad_len > 64
        || (info.max_op_len != 0 && pkt_len > info.max_op_len)
        || 64u64 + (pkt_len as u64) + (tag_len as u64) > (info.slot_size as u64)
        || (batch_sz as u64) * (info.slot_size as u64) > (info.arena_size as u64)
    {
        eprintln!(
            "  {:<14} {:5}B (batch={:2}): skipped (arena={} slot={} max_op={})",
            alg.name(),
            pkt_len,
            batch_sz,
            info.arena_size,
            info.slot_size,
            info.max_op_len
        );
        return;
    }

    let sid = match h.sess_alloc(alg, &BENCH_KEY32[..key_len]) {
        Ok(s) => s,
        Err(_) => return,
    };

    let mut ops = vec![zx_sec_op::default(); batch_sz as usize];
    for (i, op) in ops.iter_mut().enumerate() {
        let Some(base) = h.slot_offset(i as u32) else {
            let _ = h.sess_free(sid);
            return;
        };
        op.sess_id = sid;
        op.dir = ZX_SEC_DIR_ENCRYPT;
        op.tag_len = tag_len;
        op.aad_len = aad_len;
        op.aad_off = base;
        op.data_off = base + 64;
        op.payload_len = pkt_len;
        op.iv[11] = i as u8;
    }

    let start_ns = monotonic_ns();
    let mut end_ns = start_ns;
    let limit_ns = start_ns.saturating_add((dur_sec * 1e9) as u64);
    let mut batches = 0u64;
    let mut poll_hits = 0u64;
    let mut total_pkts = 0u64;

    loop {
        match h.submit_batch(&mut ops) {
            Err(rc) => {
                if batches == 0 {
                    eprintln!(
                        "  {:<14} {:5}B (batch={:2}): submit failed: {}",
                        alg.name(),
                        pkt_len,
                        batch_sz,
                        errno_desc(rc)
                    );
                }
                break;
            }
            Ok(poll_hit) => {
                batches += 1;
                if poll_hit {
                    poll_hits += 1;
                }
                total_pkts += batch_sz as u64;
                end_ns = monotonic_ns();
                if end_ns >= limit_ns {
                    break;
                }
            }
        }
    }

    let _ = h.sess_free(sid);

    if batches > 0 && end_ns > start_ns {
        let sec = (end_ns - start_ns) as f64 / 1e9;
        let mbps = ((total_pkts as f64) * (pkt_len as f64) * 8.0) / (sec * 1e6);
        let kpps = (total_pkts as f64) / (sec * 1e3);
        let poll_pct = 100.0 * (poll_hits as f64) / (batches as f64);
        println!(
            "  {:<14} {:5}B (batch={:2}): {:7.1} Mbps ({:6.1} kpps, poll_hit={:5.1}%)",
            alg.name(),
            pkt_len,
            batch_sz,
            mbps,
            kpps,
            poll_pct
        );
    }
}

pub fn cmd_bench(dur_sec: f64) -> i32 {
    // Request 2 MiB arena (32 * 64 KiB slots) so batch=16 has zero slot overlap
    let h = match ZxSecHandle::open(2 * 1024 * 1024) {
        Ok(h) => h,
        Err(rc) => {
            eprintln!("Failed to open {ZX_SEC_DEV_PATH}: {}", errno_desc(rc));
            return 1;
        }
    };

    println!(
        "ZX279133/ZX279132 /dev/zx279133-sec (PD{}) Zero-Copy Benchmark ({dur_sec:.2}s/case):",
        h.info().queue_id
    );
    for &b in &[1u32, 16] {
        for &sz in &[512u32, 1408, 16384] {
            bench_one(&h, ZxSecAlg::Aes256Gcm, 32, 16, 13, sz, b, dur_sec);
        }
    }
    bench_one(&h, ZxSecAlg::Aes128Gcm, 16, 16, 13, 1408, 16, dur_sec);
    bench_one(&h, ZxSecAlg::Aes256Cbc, 32, 0, 0, 1408, 16, dur_sec);
    bench_one(&h, ZxSecAlg::Sm4128Cbc, 16, 0, 0, 1408, 16, dur_sec);
    0
}

#[cfg(target_os = "linux")]
fn run_ktls_pair_test(tls_ver: u16, cipher_type: u16, use_splice: bool, dur_sec: f64) -> i32 {
    const CHUNK: usize = 16384;
    let ver_s = if tls_ver == TLS_1_3_VERSION {
        "TLS1.3"
    } else {
        "TLS1.2"
    };
    let alg_s = if cipher_type == TLS_CIPHER_AES_GCM_128 {
        "AES-128-GCM"
    } else {
        "AES-256-GCM"
    };

    let Some((tx_fd, rx_fd)) = create_loopback_tcp_pair() else {
        return 1;
    };

    let one: c_int = 1;
    let sndrcv: c_int = 512 * 1024;
    unsafe {
        libc_ffi::setsockopt(
            tx_fd.raw(),
            libc_ffi::IPPROTO_TCP,
            TCP_NODELAY,
            &one as *const c_int as *const c_void,
            std::mem::size_of::<c_int>() as socklen_t,
        );
        libc_ffi::setsockopt(
            rx_fd.raw(),
            libc_ffi::IPPROTO_TCP,
            TCP_NODELAY,
            &one as *const c_int as *const c_void,
            std::mem::size_of::<c_int>() as socklen_t,
        );
        libc_ffi::setsockopt(
            tx_fd.raw(),
            libc_ffi::SOL_SOCKET,
            libc_ffi::SO_SNDBUF,
            &sndrcv as *const c_int as *const c_void,
            std::mem::size_of::<c_int>() as socklen_t,
        );
        libc_ffi::setsockopt(
            rx_fd.raw(),
            libc_ffi::SOL_SOCKET,
            libc_ffi::SO_RCVBUF,
            &sndrcv as *const c_int as *const c_void,
            std::mem::size_of::<c_int>() as socklen_t,
        );
    }

    let ulp = b"tls\0";
    let ulp_ok = unsafe {
        libc_ffi::setsockopt(
            tx_fd.raw(),
            SOL_TCP,
            TCP_ULP,
            ulp.as_ptr() as *const c_void,
            ulp.len() as socklen_t,
        ) == 0
            && libc_ffi::setsockopt(
                rx_fd.raw(),
                SOL_TCP,
                TCP_ULP,
                ulp.as_ptr() as *const c_void,
                ulp.len() as socklen_t,
            ) == 0
    };
    if !ulp_ok {
        eprintln!(
            "[FAIL] setsockopt(TCP_ULP, \"tls\"): {}",
            io::Error::last_os_error()
        );
        return 1;
    }

    let mut ci128 = zx_tls12_crypto_info_aes_gcm_128::default();
    let mut ci256 = zx_tls12_crypto_info_aes_gcm_256::default();

    let tls_set_ok = if cipher_type == TLS_CIPHER_AES_GCM_128 {
        ci128.info.version = tls_ver;
        ci128.info.cipher_type = cipher_type;
        ci128.key.fill(0x37);
        ci128.salt.fill(0x11);
        ci128.iv.fill(0x22);
        let len = std::mem::size_of::<zx_tls12_crypto_info_aes_gcm_128>() as socklen_t;
        unsafe {
            libc_ffi::setsockopt(
                tx_fd.raw(),
                SOL_TLS,
                TLS_TX,
                &ci128 as *const _ as *const c_void,
                len,
            ) == 0
                && libc_ffi::setsockopt(
                    rx_fd.raw(),
                    SOL_TLS,
                    TLS_RX,
                    &ci128 as *const _ as *const c_void,
                    len,
                ) == 0
        }
    } else {
        ci256.info.version = tls_ver;
        ci256.info.cipher_type = cipher_type;
        ci256.key.fill(0x42);
        ci256.salt.fill(0x11);
        ci256.iv.fill(0x22);
        let len = std::mem::size_of::<zx_tls12_crypto_info_aes_gcm_256>() as socklen_t;
        unsafe {
            libc_ffi::setsockopt(
                tx_fd.raw(),
                SOL_TLS,
                TLS_TX,
                &ci256 as *const _ as *const c_void,
                len,
            ) == 0
                && libc_ffi::setsockopt(
                    rx_fd.raw(),
                    SOL_TLS,
                    TLS_RX,
                    &ci256 as *const _ as *const c_void,
                    len,
                ) == 0
        }
    };

    let mut rc = 1;
    let mut pipe_fds: Option<(OwnedFd, OwnedFd)> = None;

    'test: {
        if !tls_set_ok {
            eprintln!(
                "[FAIL] setsockopt(SOL_TLS {ver_s} {alg_s}): {}",
                io::Error::last_os_error()
            );
            break 'test;
        }

        if use_splice {
            let mut raw_pfd = [-1 as c_int; 2];
            if unsafe { pipe2(raw_pfd.as_mut_ptr(), O_CLOEXEC) } < 0 {
                break 'test;
            }
            pipe_fds = Some((OwnedFd(raw_pfd[0]), OwnedFd(raw_pfd[1])));
        }

        let mut tx_buf = vec![0u8; CHUNK];
        let mut rx_buf = vec![0u8; CHUNK];
        for (i, b) in tx_buf.iter_mut().enumerate() {
            *b = i.wrapping_mul(131).wrapping_add(17) as u8;
        }

        let dbg_before = read_debugfs_gcm_completed();

        if let Some((ref pr, ref pw)) = pipe_fds {
            let w = unsafe { libc_ffi::write(pw.raw(), tx_buf.as_ptr() as *const c_void, CHUNK) };
            let s = unsafe {
                splice(
                    pr.raw(),
                    ptr::null_mut(),
                    tx_fd.raw(),
                    ptr::null_mut(),
                    CHUNK,
                    0,
                )
            };
            if w != CHUNK as isize || s != CHUNK as isize {
                eprintln!("kTLS splice: {}", io::Error::last_os_error());
                break 'test;
            }
        } else {
            let s = unsafe { send(tx_fd.raw(), tx_buf.as_ptr() as *const c_void, CHUNK, 0) };
            if s != CHUNK as isize {
                eprintln!("kTLS send: {}", io::Error::last_os_error());
                break 'test;
            }
        }

        let mut got = 0usize;
        while got < CHUNK {
            let n = unsafe {
                recv(
                    rx_fd.raw(),
                    rx_buf[got..].as_mut_ptr() as *mut c_void,
                    CHUNK - got,
                    0,
                )
            };
            if n <= 0 {
                break 'test;
            }
            got += n as usize;
        }
        if tx_buf != rx_buf {
            eprintln!(
                "[FAIL] kTLS {ver_s} {alg_s} {} verification mismatch",
                if use_splice { "splice" } else { "send" }
            );
            break 'test;
        }
        println!(
            "[PASS] Native Linux kTLS ({ver_s} {alg_s} {}) 16 KiB integrity verified",
            if use_splice {
                "zero-copy splice"
            } else {
                "TX+RX"
            }
        );

        if dur_sec <= 0.0 {
            rc = 0;
            break 'test;
        }

        let start_ns = monotonic_ns();
        let mut end_ns = start_ns;
        let limit_ns = start_ns.saturating_add((dur_sec * 1e9) as u64);
        let mut total_bytes = 0u64;

        loop {
            let s = if let Some((ref pr, ref pw)) = pipe_fds {
                let w =
                    unsafe { libc_ffi::write(pw.raw(), tx_buf.as_ptr() as *const c_void, CHUNK) };
                if w != CHUNK as isize {
                    break;
                }
                unsafe {
                    splice(
                        pr.raw(),
                        ptr::null_mut(),
                        tx_fd.raw(),
                        ptr::null_mut(),
                        CHUNK,
                        SPLICE_F_MORE,
                    )
                }
            } else {
                unsafe { send(tx_fd.raw(), tx_buf.as_ptr() as *const c_void, CHUNK, 0) }
            };
            if s <= 0 {
                break;
            }
            let mut rem = s as usize;
            while rem > 0 {
                let r = unsafe { recv(rx_fd.raw(), rx_buf.as_mut_ptr() as *mut c_void, rem, 0) };
                if r <= 0 {
                    break;
                }
                rem -= r as usize;
            }
            total_bytes += s as u64;
            end_ns = monotonic_ns();
            if end_ns >= limit_ns {
                break;
            }
        }

        let sec = ((end_ns.saturating_sub(start_ns)).max(1)) as f64 / 1e9;
        let mbps = ((total_bytes as f64) * 8.0) / (sec * 1e6);
        let mode = if use_splice { "splice" } else { "send" };
        println!(
            "  kTLS {ver_s} {alg_s:<11} {mode:<6} (16 KiB): {mbps:7.1} Mbps payload ({:7.1} Mbps TX+RX crypto)",
            mbps * 2.0
        );

        if let (Some((pkts_before, bytes_before)), Some((pkts_after, bytes_after))) =
            (dbg_before, read_debugfs_gcm_completed())
        {
            let d_pkts = pkts_after.saturating_sub(pkts_before);
            let d_bytes = bytes_after.saturating_sub(bytes_before);
            println!(
                "  PD0 gcm(aes) HW delta: +{d_pkts} records, +{d_bytes} bytes ({})",
                if d_pkts > 0 {
                    "HARDWARE OFFLOAD CONFIRMED"
                } else {
                    "WARNING: 0 HW records"
                }
            );
            rc = if d_pkts > 0 { 0 } else { 1 };
        } else {
            rc = 0;
        }
    }

    wipe_struct(&mut ci128);
    wipe_struct(&mut ci256);
    rc
}

#[cfg(not(target_os = "linux"))]
pub fn cmd_ktls_bench(_dur_sec: f64) -> i32 {
    eprintln!("zx-sec-ctl: kTLS benchmark requires Linux");
    1
}

#[cfg(target_os = "linux")]
pub fn cmd_ktls_bench(dur_sec: f64) -> i32 {
    let mut rc = 0;
    rc |= run_ktls_pair_test(TLS_1_2_VERSION, TLS_CIPHER_AES_GCM_128, false, 0.0);
    rc |= run_ktls_pair_test(TLS_1_3_VERSION, TLS_CIPHER_AES_GCM_128, true, dur_sec);
    rc |= run_ktls_pair_test(TLS_1_3_VERSION, TLS_CIPHER_AES_GCM_256, false, dur_sec);
    rc
}

/// Entry point matching C-style `argv` (`args[0]` = applet name, `args[1..]` = CLI args).
pub fn main_zx_sec_ctl(args: &[String]) -> i32 {
    let prog = args.first().map(|s| s.as_str()).unwrap_or("zx-sec-ctl");
    match parse_args(args) {
        Ok(SecCmd::Info) => cmd_info(),
        Ok(SecCmd::Selftest) => cmd_selftest(),
        Ok(SecCmd::Bench(dur)) => cmd_bench(dur),
        Ok(SecCmd::CryptodevSelftest) => cmd_cryptodev_selftest(),
        Ok(SecCmd::CryptodevBench(dur)) => cmd_cryptodev_bench(dur),
        Ok(SecCmd::KtlsBench(dur)) => cmd_ktls_bench(dur),
        Ok(SecCmd::All(dur)) => {
            let mut rc = 0;
            rc |= cmd_info();
            rc |= cmd_selftest();
            rc |= cmd_cryptodev_selftest();
            rc |= cmd_bench(dur);
            rc |= cmd_cryptodev_bench(dur);
            rc |= cmd_ktls_bench(dur);
            rc
        }
        Err(()) => {
            eprintln!(
                "Usage: {prog} [info | selftest | bench [sec] | cryptodev-selftest | cryptodev-bench [sec] | ktls-bench [sec] | all [sec]]"
            );
            1
        }
    }
}
