// SPDX-License-Identifier: GPL-2.0-only
//! Unit tests for `zx-sec-ctl` ABI structs, ioctl encodings, algorithm names,
//! CLI argument parsing, debugfs stats parsing, and volatile key wiping.

use std::mem::{offset_of, size_of};

use zte_hw_utils::sec_ctl::abi::{
    crypt_auth_op, crypt_op, session_info_op, session_op, zx_sec_arena_req, zx_sec_batch,
    zx_sec_info, zx_sec_op, zx_sec_sess_req, zx_tls12_crypto_info_aes_gcm_128,
    zx_tls12_crypto_info_aes_gcm_256, ZxSecAlg, CIOCASYMFEAT, CIOCAUTHCRYPT, CIOCCRYPT,
    CIOCFSESSION, CIOCGSESSINFO, CIOCGSESSION, CRIOGET, ZX_SEC_IOC_ALLOC_SESS,
    ZX_SEC_IOC_FREE_SESS, ZX_SEC_IOC_GET_INFO, ZX_SEC_IOC_INIT_ARENA, ZX_SEC_IOC_SUBMIT_BATCH,
};
use zte_hw_utils::sec_ctl::main_zx_sec_ctl;
use zte_hw_utils::sec_ctl::vectors::{
    parse_args, parse_debugfs_gcm_completed, wipe_bytes, wipe_struct, SecCmd, CTR192_EXP_CT16,
    CTR192_EXP_NEXT_IV, CTR192_IV0, CTR192_KEY, CTR192_PT16, EXP_HMAC_SHA256, GCM256_EXP_CT60,
    GCM256_EXP_TAG16, GCM_AAD20, GCM_IV12, GCM_KEY256, GCM_PT60, RFC4231_KEY, RFC4231_MSG,
    SM4_EXP_CT, SM4_KEY_PT,
};

#[test]
fn test_sec_and_cryptodev_abi_sizes_offsets_and_ioctls() {
    // Exact aarch64 Linux ABI sizes (verified against GCC + musl headers)
    assert_eq!(size_of::<zx_sec_info>(), 40);
    assert_eq!(size_of::<zx_sec_arena_req>(), 8);
    assert_eq!(size_of::<zx_sec_sess_req>(), 80);
    assert_eq!(size_of::<zx_sec_op>(), 64);
    assert_eq!(size_of::<zx_sec_batch>(), 24);
    assert_eq!(size_of::<session_op>(), 48);
    assert_eq!(size_of::<session_info_op>(), 268);
    assert_eq!(size_of::<crypt_op>(), 48);
    assert_eq!(size_of::<crypt_auth_op>(), 72);
    assert_eq!(size_of::<zx_tls12_crypto_info_aes_gcm_128>(), 40);
    assert_eq!(size_of::<zx_tls12_crypto_info_aes_gcm_256>(), 56);

    // Key field offsets
    assert_eq!(offset_of!(zx_sec_op, iv), 32);
    assert_eq!(offset_of!(zx_sec_op, user_cookie), 48);
    assert_eq!(offset_of!(zx_sec_batch, poll_completed), 16);
    assert_eq!(offset_of!(session_op, key), 16);
    assert_eq!(offset_of!(session_op, ses), 40);
    assert_eq!(offset_of!(crypt_auth_op, tag), 40);
    assert_eq!(offset_of!(crypt_auth_op, iv_len), 64);

    // Exact Linux ioctl command encodings
    assert_eq!(ZX_SEC_IOC_GET_INFO, 0x8028_5a01);
    assert_eq!(ZX_SEC_IOC_INIT_ARENA, 0xc008_5a02);
    assert_eq!(ZX_SEC_IOC_ALLOC_SESS, 0xc050_5a03);
    assert_eq!(ZX_SEC_IOC_FREE_SESS, 0x4004_5a04);
    assert_eq!(ZX_SEC_IOC_SUBMIT_BATCH, 0xc018_5a05);

    assert_eq!(CRIOGET, 0xc004_6365);
    assert_eq!(CIOCGSESSION, 0xc030_6366);
    assert_eq!(CIOCFSESSION, 0x4004_6367);
    assert_eq!(CIOCCRYPT, 0xc030_6368);
    assert_eq!(CIOCASYMFEAT, 0x8004_636a);
    assert_eq!(CIOCGSESSINFO, 0xc10c_636b);
    assert_eq!(CIOCAUTHCRYPT, 0xc048_636d);
}

#[test]
fn test_alg_enum_names_and_bits() {
    assert_eq!(ZxSecAlg::ALL.len(), 20);
    for (idx, alg) in ZxSecAlg::ALL.iter().enumerate() {
        let num = (idx + 1) as u32;
        assert_eq!(*alg as u32, num);
        assert_eq!(alg.bit(), 1u64 << num);
        assert_ne!(alg.name(), "unknown");
    }
    assert_eq!(ZxSecAlg::Aes128Gcm.name(), "aes-128-gcm");
    assert_eq!(ZxSecAlg::Aes256Gcm.name(), "aes-256-gcm");
    assert_eq!(ZxSecAlg::Aes192Ctr.name(), "aes-192-ctr");
    assert_eq!(ZxSecAlg::Sm4128Cbc.name(), "sm4-128-cbc");
    assert_eq!(ZxSecAlg::HmacSha256.name(), "hmac-sha256");
    assert_eq!(ZxSecAlg::Sm4128Ecb.name(), "sm4-128-ecb");
    assert_eq!(ZxSecAlg::None.name(), "unknown");
}

#[test]
fn test_cli_arg_parsing() {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();

    assert_eq!(parse_args(&s(&["zx-sec-ctl"])), Ok(SecCmd::All(0.5)));
    assert_eq!(parse_args(&s(&["zx-sec-ctl", "all"])), Ok(SecCmd::All(0.5)));
    assert_eq!(parse_args(&s(&["zx-sec-ctl", "verify", "1.5"])), Ok(SecCmd::All(1.5)));
    assert_eq!(parse_args(&s(&["zx-sec-ctl", "info"])), Ok(SecCmd::Info));
    assert_eq!(parse_args(&s(&["zx-sec-ctl", "selftest"])), Ok(SecCmd::Selftest));
    assert_eq!(parse_args(&s(&["zx-sec-ctl", "bench"])), Ok(SecCmd::Bench(0.5)));
    assert_eq!(parse_args(&s(&["zx-sec-ctl", "bench", "2.25"])), Ok(SecCmd::Bench(2.25)));
    // <= 0.05 clamped back to default 0.5
    assert_eq!(parse_args(&s(&["zx-sec-ctl", "bench", "0.01"])), Ok(SecCmd::Bench(0.5)));
    assert_eq!(parse_args(&s(&["zx-sec-ctl", "bench", "nan"])), Ok(SecCmd::Bench(0.5)));
    assert_eq!(
        parse_args(&s(&["zx-sec-ctl", "cryptodev-selftest"])),
        Ok(SecCmd::CryptodevSelftest)
    );
    assert_eq!(
        parse_args(&s(&["zx-sec-ctl", "cryptodev-bench", "0.8"])),
        Ok(SecCmd::CryptodevBench(0.8))
    );
    assert_eq!(
        parse_args(&s(&["zx-sec-ctl", "ktls-bench", "1.0"])),
        Ok(SecCmd::KtlsBench(1.0))
    );
    assert_eq!(parse_args(&s(&["zx-sec-ctl", "bogus"])), Err(()));

    // Unknown command returns exit code 1 cleanly without touching devices
    assert_eq!(main_zx_sec_ctl(&s(&["zx-sec-ctl", "bogus"])), 1);
}

#[test]
fn test_debugfs_parser_and_key_wipe_and_vectors() {
    let sample = "\
algorithm          enqueued   completed       bytes
cbc(aes)                100         100       65536
gcm(aes)               2048        2045    33505280
hmac(sha256)             10          10         280
";
    assert_eq!(parse_debugfs_gcm_completed(sample), Some((2045, 33_505_280)));
    assert_eq!(parse_debugfs_gcm_completed("cbc(aes) 1 1 16\n"), None);
    assert_eq!(parse_debugfs_gcm_completed("gcm(aes) bad line\n"), None);

    let mut secret = [0x5au8; 32];
    wipe_bytes(&mut secret);
    assert!(secret.iter().all(|&b| b == 0));

    let mut ci = zx_tls12_crypto_info_aes_gcm_256::default();
    ci.key.fill(0x42);
    ci.salt.fill(0x11);
    wipe_struct(&mut ci);
    assert!(ci.key.iter().all(|&b| b == 0));
    assert!(ci.salt.iter().all(|&b| b == 0));

    // Sanity check KAT vector sizes
    assert_eq!(GCM_KEY256.len(), 32);
    assert_eq!(GCM_IV12.len(), 12);
    assert_eq!(GCM_AAD20.len(), 20);
    assert_eq!(GCM_PT60.len(), 60);
    assert_eq!(GCM256_EXP_CT60.len(), 60);
    assert_eq!(GCM256_EXP_TAG16.len(), 16);
    assert_eq!(SM4_KEY_PT.len(), 16);
    assert_eq!(SM4_EXP_CT.len(), 16);
    assert_eq!(RFC4231_KEY.len(), 4);
    assert_eq!(RFC4231_MSG.len(), 28);
    assert_eq!(EXP_HMAC_SHA256.len(), 32);
    assert_eq!(CTR192_KEY.len(), 24);
    assert_eq!(CTR192_IV0.len(), 16);
    assert_eq!(CTR192_PT16.len(), 16);
    assert_eq!(CTR192_EXP_CT16.len(), 16);
    assert_eq!(CTR192_EXP_NEXT_IV.len(), 16);
}
