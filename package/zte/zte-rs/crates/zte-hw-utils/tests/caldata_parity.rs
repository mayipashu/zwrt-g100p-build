// SPDX-License-Identifier: GPL-2.0-only
//! Comprehensive unit tests for `zte-wlan-caldata`:
//! RFC 1950/1951 zlib inflate (stored/fixed/dynamic), JFFS2 CRC32 & extraction
//! (NONE/ZERO/RTIME/ZLIB + obsolete/corrupt node filtering), raw EEPROM sizing,
//! TAGH0201 MAC parsing, placeholder MAC derivation, and CLI atomic writes.

use std::path::PathBuf;

use zte_hw_utils::caldata::eeprom::{
    compute_raw_eeprom_len, derive_la_mac, eeprom_mac_is_placeholder, is_mtk_eeprom_magic,
    maybe_patch_placeholder_mac, parse_sysfs_mac, parse_tagh0201_mac, MT7916_STD_30K_SIZE,
    MT7916_STD_A0K_SIZE, MT_EE_MAC_ADDR, MT_EE_MAC_ADDR2,
};
use zte_hw_utils::caldata::jffs2::{
    extract_jffs2_file, jffs2_crc32, jffs2_rtime_decompress, JFFS2_COMPR_NONE, JFFS2_COMPR_RTIME,
    JFFS2_COMPR_ZERO, JFFS2_COMPR_ZLIB, JFFS2_MAGIC_BITMASK, JFFS2_NODETYPE_DIRENT,
    JFFS2_NODETYPE_INODE,
};
use zte_hw_utils::caldata::zlib::{adler32, decompress_zlib, ZlibError};
use zte_hw_utils::caldata::{
    extract_caldata_from_buffer, main_zte_wlan_caldata, parse_args, ArgError, ExtractKind,
};

fn decode_hex(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    assert_eq!(bytes.len() % 2, 0);
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char).to_digit(16).unwrap() as u8;
        let lo = (bytes[i + 1] as char).to_digit(16).unwrap() as u8;
        out.push((hi << 4) | lo);
    }
    out
}

fn expected_dynamic_eeprom_4k() -> Vec<u8> {
    let mut p = vec![0u8; 4096];
    p[0] = 0x16;
    p[1] = 0x79;
    p[4..10].copy_from_slice(&[0x00, 0x0c, 0x43, 0x26, 0x60, 0x00]);
    p[10..16].copy_from_slice(&[0xff; 6]);
    for i in 16..4096 {
        p[i] = if i % 16 == 0 {
            (i / 16) as u8
        } else if i % 3 == 0 {
            0x5a
        } else if i % 5 == 0 {
            0xa5
        } else {
            0x00
        };
    }
    p
}

// Real Python zlib.compress(expected_dynamic_eeprom_4k(), 9) -> DEFLATE dynamic Huffman (btype=2)
const ZLIB_DYNAMIC_EEPROM_HEX: &str = "\
78da5dcf67188e551cc0e1636445c9162a64ef915914129959f16667cfac50c9\
cc8e0a9559e8b58baccade2a237b656616321a2aa42bdf9efbf970aeeb779df3\
9cf3bf33f40f21a4ac9cbb65b877ff4b1062211e0b21160fffaf21613443a268\
c61247333c10cd789268c6924633248b66481ecd588a68c61f8c664819cd58aa\
688687a2191e8e662c35de47f0a6c19b166f3abce9f166c09b116f26bc99f13e\
8a370bdeac78b3e17d0cefe3789fc09b1d6f0ebc39f13e893717dedc78f3e0cd\
8b371fdefc780be02d88b710dec2788be02d8ab718dee2784be02d89f729bca5\
f096c65b066f59bce5f096c7fb34de67f056c05b11efb3789fc35b096f65bc55\
f03e8fb72ade17f056c35b1def8b786be0ad89b716deda78ebe0ad8bf725bcf5\
f0d6c7db006f43bc8df0be8cb731de2678cd57d86dcae166fcdb9cab5a70734b\
1e6ac5bbad19e355a66ac3906d99b91d84f6883a00ec88b713dece78bbe0ed8a\
b71bdeee785fc3db036f4fbcbdf0f6c6db07efeb78fbe2ed87b73fde37f0be89\
f72dbc03f0be8d7720de417807e31d827728de6178dfc13b1cef08bc23f18ec2\
3b1aef18bc63f1be8b771cdef178dfc3fb3ede0ff04ec03b11ef24bc1fe2fd08\
efc77827e39d82772ade6978a7e39d81f713bc9fe29d897716ded9783fc31bc7\
3b07ef5cbcf3f0cec7bb00ef42bc8bf07e8ef70bbc8bf12ec1fb25dea57897e1\
5d8e7705de9578bfc2fb35de6ff0aec2bb1aef1abc6bf1aec3bb1eef06bc1bf1\
6ec2bb19ef16bc5bf16ec3bb1defb778bfc3fb3dde1d7877e2dd857737de1ff0\
eec1bb17ef3ebcfbf11ec07b10ef21bc87f11ec17b14ef31bc3fe23d8ef704de\
93784fe13d8df70cde9ff09ec57b0eef79bc17f05ec47b09efcf787fc17b19ef\
15bc57f1fe8af71adeeb786fe0bd89f737bcbfe3fd03ef9f786fe1fd0befdf78\
ffc17b1bef1dbc77f1fe8bf71edeff0039199000";

fn push_jffs2_dirent(img: &mut Vec<u8>, version: u32, ino: u32, name: &str) {
    let nb = name.as_bytes();
    let totlen = (40 + nb.len()) as u32;
    let mut node = vec![0u8; totlen as usize];
    node[0..2].copy_from_slice(&JFFS2_MAGIC_BITMASK.to_le_bytes());
    node[2..4].copy_from_slice(&JFFS2_NODETYPE_DIRENT.to_le_bytes());
    node[4..8].copy_from_slice(&totlen.to_le_bytes());
    let hdr_crc = jffs2_crc32(&node[0..8]);
    node[8..12].copy_from_slice(&hdr_crc.to_le_bytes());
    node[12..16].copy_from_slice(&1u32.to_le_bytes()); // pino = root (1)
    node[16..20].copy_from_slice(&version.to_le_bytes());
    node[20..24].copy_from_slice(&ino.to_le_bytes());
    node[28] = nb.len() as u8;
    node[29] = 8; // DT_REG
    let node_crc = jffs2_crc32(&node[0..32]);
    let name_crc = jffs2_crc32(nb);
    node[32..36].copy_from_slice(&node_crc.to_le_bytes());
    node[36..40].copy_from_slice(&name_crc.to_le_bytes());
    node[40..].copy_from_slice(nb);

    img.extend_from_slice(&node);
    while img.len() % 4 != 0 {
        img.push(0xff);
    }
}

#[allow(clippy::too_many_arguments)]
fn push_jffs2_inode(
    img: &mut Vec<u8>,
    ino: u32,
    version: u32,
    isize: u32,
    offset: u32,
    dsize: u32,
    compr: u8,
    payload: &[u8],
) {
    let csize = payload.len() as u32;
    let totlen = 68 + csize;
    let mut node = vec![0u8; totlen as usize];
    node[0..2].copy_from_slice(&JFFS2_MAGIC_BITMASK.to_le_bytes());
    node[2..4].copy_from_slice(&JFFS2_NODETYPE_INODE.to_le_bytes());
    node[4..8].copy_from_slice(&totlen.to_le_bytes());
    let hdr_crc = jffs2_crc32(&node[0..8]);
    node[8..12].copy_from_slice(&hdr_crc.to_le_bytes());
    node[12..16].copy_from_slice(&ino.to_le_bytes());
    node[16..20].copy_from_slice(&version.to_le_bytes());
    node[28..32].copy_from_slice(&isize.to_le_bytes());
    node[44..48].copy_from_slice(&offset.to_le_bytes());
    node[48..52].copy_from_slice(&csize.to_le_bytes());
    node[52..56].copy_from_slice(&dsize.to_le_bytes());
    node[56] = compr;
    let data_crc = if csize > 0 { jffs2_crc32(payload) } else { 0 };
    let node_crc = jffs2_crc32(&node[0..60]);
    node[60..64].copy_from_slice(&data_crc.to_le_bytes());
    node[64..68].copy_from_slice(&node_crc.to_le_bytes());
    node[68..].copy_from_slice(payload);

    img.extend_from_slice(&node);
    while img.len() % 4 != 0 {
        img.push(0xff);
    }
}

#[test]
fn test_zlib_stored_fixed_dynamic_and_errors() {
    assert_eq!(adler32(b"Wikipedia"), 0x11e6_0398);

    // 1. Stored block (btype=0)
    let stored: &[u8] = &[
        120, 1, 1, 36, 0, 219, 255, 72, 101, 108, 108, 111, 32, 74, 70, 70, 83, 50, 32, 115, 116,
        111, 114, 101, 100, 32, 98, 108, 111, 99, 107, 32, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57,
        33, 214, 53, 10, 154,
    ];
    assert_eq!(
        decompress_zlib(stored, 1024).unwrap(),
        b"Hello JFFS2 stored block 0123456789!"
    );

    // 2. Fixed Huffman block (btype=1)
    let fixed: &[u8] = &[
        120, 156, 243, 13, 49, 183, 52, 52, 139, 119, 118, 244, 113, 113, 12, 113, 140, 119, 243,
        140, 112, 117, 137, 247, 8, 117, 115, 243, 117, 244, 139, 15, 113, 13, 14, 137, 119, 4, 1,
        39, 16, 112, 6, 1, 0, 91, 101, 13, 209,
    ];
    assert_eq!(
        decompress_zlib(fixed, 1024).unwrap(),
        b"MT7916_CALDATA_FIXED_HUFFMAN_TEST_AAAAABBBBBCCCCC"
    );

    // 3. Dynamic Huffman block (btype=2) -> 4096B EEPROM
    let dyn_z = decode_hex(ZLIB_DYNAMIC_EEPROM_HEX);
    let dyn_out = decompress_zlib(&dyn_z, 4096).expect("dynamic Huffman inflate");
    assert_eq!(dyn_out, expected_dynamic_eeprom_4k());

    // Error cases
    assert_eq!(decompress_zlib(&[0x78], 16), Err(ZlibError::Truncated));
    assert_eq!(
        decompress_zlib(&[0x78, 0x9d, 0, 0, 0, 0], 16),
        Err(ZlibError::BadHeader)
    );
    let mut bad_cksum = fixed.to_vec();
    *bad_cksum.last_mut().unwrap() ^= 0xff;
    assert_eq!(decompress_zlib(&bad_cksum, 1024), Err(ZlibError::BadChecksum));
    assert_eq!(decompress_zlib(&dyn_z, 100), Err(ZlibError::OutputOverflow));
}

#[test]
fn test_jffs2_rtime_and_multifragment_extraction() {
    // RTIME with overlapping run: 'A', repeat 0 (pos['A']=1), 'A', repeat 5 -> "AAAAAAA"
    let rtime_in = [b'A', 0, b'A', 5, b'B', 0];
    let rtime_out = jffs2_rtime_decompress(&rtime_in, 8).unwrap();
    assert_eq!(rtime_out, b"AAAAAAAB");

    // Build JFFS2 image containing:
    // - obsolete dirent v1 pointing to ino 2 (wrong data)
    // - active dirent v2 pointing to ino 3 ("caldata")
    // - corrupt inode for ino 3 (bad data_crc -> must be skipped!)
    // - ZLIB compressed 4096B fragment (version 1)
    // - NONE override fragment at offset 0x800 (version 2)
    // - ZERO override fragment at offset 0x900..0x940 (version 3)
    // - RTIME override fragment at offset 0x940..0x948 (version 4)
    let mut img = vec![0xffu8; 64]; // leading erased flash garbage
    push_jffs2_dirent(&mut img, 1, 2, "caldata");
    push_jffs2_dirent(&mut img, 2, 3, "caldata");

    let dyn_z = decode_hex(ZLIB_DYNAMIC_EEPROM_HEX);
    push_jffs2_inode(&mut img, 3, 1, 4096, 0, 4096, JFFS2_COMPR_ZLIB, &dyn_z);

    // Corrupt fragment (flip payload byte after CRC calculation)
    let corrupt_start = img.len();
    push_jffs2_inode(&mut img, 3, 99, 4096, 0, 16, JFFS2_COMPR_NONE, &[0xde; 16]);
    img[corrupt_start + 68] ^= 0xff; // breaks data_crc so this v99 node must be ignored!

    push_jffs2_inode(&mut img, 3, 2, 4096, 0x800, 16, JFFS2_COMPR_NONE, &[0x42; 16]);
    push_jffs2_inode(&mut img, 3, 3, 4096, 0x900, 0x40, JFFS2_COMPR_ZERO, &[]);
    push_jffs2_inode(&mut img, 3, 4, 4096, 0x940, 8, JFFS2_COMPR_RTIME, &rtime_in);

    // Pad partition to >= 4096B
    if img.len() < 8192 {
        img.resize(8192, 0xff);
    }

    let extracted = extract_jffs2_file(&img, "caldata").expect("extract caldata");
    let mut expected = expected_dynamic_eeprom_4k();
    expected[0x800..0x810].fill(0x42);
    expected[0x900..0x940].fill(0x00);
    expected[0x940..0x948].copy_from_slice(b"AAAAAAAB");
    assert_eq!(extracted, expected);

    // Extract via extract_caldata_from_buffer with placeholder MAC patching
    let base_mac = [0x34, 0x6b, 0x5b, 0x10, 0x20, 0x30];
    let (cal, kind, logs) =
        extract_caldata_from_buffer(&img, "caldata", || Some(base_mac)).unwrap();
    assert_eq!(kind, ExtractKind::Jffs2);
    assert_eq!(logs.len(), 2);
    assert_eq!(
        &cal[MT_EE_MAC_ADDR..MT_EE_MAC_ADDR + 6],
        &derive_la_mac(base_mac, 16)
    );
    assert_eq!(
        &cal[MT_EE_MAC_ADDR2..MT_EE_MAC_ADDR2 + 6],
        &derive_la_mac(base_mac, 32)
    );
}

#[test]
fn test_jffs2_fallback_to_mt7916_eeprom_bin() {
    let mut img = Vec::new();
    push_jffs2_dirent(&mut img, 1, 7, "MT7916_EEPROM.bin");
    let dyn_z = decode_hex(ZLIB_DYNAMIC_EEPROM_HEX);
    push_jffs2_inode(&mut img, 7, 1, 4096, 0, 4096, JFFS2_COMPR_ZLIB, &dyn_z);
    img.resize(8192, 0xff);

    let (cal, kind, _) = extract_caldata_from_buffer(&img, "caldata", || None).unwrap();
    assert_eq!(kind, ExtractKind::Jffs2);
    assert_eq!(cal.len(), 4096);
    assert!(is_mtk_eeprom_magic(&cal));
}

#[test]
fn test_raw_eeprom_magic_sizing_and_tagh0201_mac() {
    assert!(is_mtk_eeprom_magic(&[0x16, 0x79, 0x00, 0x00]));
    assert!(is_mtk_eeprom_magic(&[0x15, 0x79, 0x00, 0x00]));
    assert!(is_mtk_eeprom_magic(&[0x81, 0x79, 0x00, 0x00]));
    assert!(is_mtk_eeprom_magic(&[0x86, 0x79, 0x00, 0x00]));
    assert!(!is_mtk_eeprom_magic(&[0x00, 0x00, 0x00, 0x00]));
    assert!(!is_mtk_eeprom_magic(&[0x16, 0x79]));

    // Raw 0x0a0000 partition with data only in first 4096B -> trimmed to 0x030000
    let mut part = vec![0xffu8; MT7916_STD_A0K_SIZE];
    part[0] = 0x16;
    part[1] = 0x79;
    part[4095] = 0x12;
    assert_eq!(compute_raw_eeprom_len(&part), MT7916_STD_30K_SIZE);
    // Data beyond 0x030000 -> kept at 0x0a0000
    part[MT7916_STD_30K_SIZE + 10] = 0x55;
    assert_eq!(compute_raw_eeprom_len(&part), MT7916_STD_A0K_SIZE);

    // Placeholder MAC detection & LA derivation
    assert!(eeprom_mac_is_placeholder(&[0, 0, 0, 0, 0, 0]));
    assert!(eeprom_mac_is_placeholder(&[0xff; 6]));
    assert!(eeprom_mac_is_placeholder(&[0x01, 0x22, 0x33, 0x44, 0x55, 0x66]));
    assert!(eeprom_mac_is_placeholder(&[0x00, 0x0c, 0x43, 0x26, 0x60, 0x00]));
    assert!(!eeprom_mac_is_placeholder(&[0x34, 0x6b, 0x5b, 0x01, 0x02, 0x03]));

    assert_eq!(
        derive_la_mac([0x34, 0x6b, 0x5b, 0x00, 0x00, 0xf0], 16),
        [0x36, 0x6b, 0x5b, 0x00, 0x01, 0x00]
    );
    assert_eq!(
        parse_sysfs_mac("34:6b:5b:01:02:03\n"),
        Some([0x34, 0x6b, 0x5b, 0x01, 0x02, 0x03])
    );
    assert_eq!(parse_sysfs_mac("ff:ff:ff:ff:ff:ff\n"), None);

    // TAGH0201 parser with 2-byte padding resync + alt (32769) + primary (256)
    let mut tags = vec![0xffu8; 16];
    tags.extend_from_slice(b"TAGH0201");
    tags.extend_from_slice(&[0u8; 12]); // total 20B header
    // Alt tag 32769 (len=6, mirror=6)
    tags.extend_from_slice(&32769u16.to_le_bytes());
    tags.extend_from_slice(&6u16.to_le_bytes());
    tags.extend_from_slice(&6u16.to_le_bytes());
    tags.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
    // 2 alignment pad bytes before next TLV
    tags.extend_from_slice(&[0x00, 0x00]);
    // Primary tag 256 (len=6, mirror=6)
    tags.extend_from_slice(&256u16.to_le_bytes());
    tags.extend_from_slice(&6u16.to_le_bytes());
    tags.extend_from_slice(&6u16.to_le_bytes());
    tags.extend_from_slice(&[0x34, 0x6b, 0x5b, 0xaa, 0xbb, 0xcc]);

    assert_eq!(
        parse_tagh0201_mac(&tags),
        Some([0x34, 0x6b, 0x5b, 0xaa, 0xbb, 0xcc])
    );

    // Non-placeholder MACs must NOT be overwritten
    let mut keep_buf = vec![0u8; 64];
    keep_buf[4..10].copy_from_slice(&[0x34, 0x6b, 0x5b, 0x11, 0x22, 0x33]);
    keep_buf[10..16].copy_from_slice(&[0x34, 0x6b, 0x5b, 0x44, 0x55, 0x66]);
    let logs = maybe_patch_placeholder_mac(&mut keep_buf, || Some([0x10, 0x20, 0x30, 0x40, 0x50, 0x60]));
    assert!(logs.is_empty());
    assert_eq!(&keep_buf[4..10], &[0x34, 0x6b, 0x5b, 0x11, 0x22, 0x33]);
}

#[test]
fn test_cli_arg_parsing_and_end_to_end_files() {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();

    assert_eq!(
        parse_args(&s(&["zte-wlan-caldata"])),
        Err(ArgError::MissingOutput)
    );
    assert_eq!(
        parse_args(&s(&["zte-wlan-caldata", "-x"])),
        Err(ArgError::Usage)
    );
    let parsed = parse_args(&s(&[
        "zte-wlan-caldata",
        "-i/tmp/in.bin",
        "-n",
        "custom",
        "-o",
        "/tmp/out.bin",
        "-e/tmp/e4k.bin",
    ]))
    .unwrap();
    assert_eq!(parsed.in_path.as_deref(), Some("/tmp/in.bin"));
    assert_eq!(parsed.jffs2_name, "custom");
    assert_eq!(parsed.out_path.as_deref(), Some("/tmp/out.bin"));
    assert_eq!(parsed.mt76_eeprom_path.as_deref(), Some("/tmp/e4k.bin"));

    // End-to-end atomic extraction on real temp files
    let base: PathBuf = std::env::temp_dir();
    let pid = std::process::id();
    let in_p = base.join(format!("zte_cal_in_{pid}.bin"));
    let out_p = base.join(format!("zte_cal_full_{pid}.bin"));
    let e4k_p = base.join(format!("zte_cal_4k_{pid}.bin"));

    let mut raw = vec![0xffu8; 8192];
    raw[0] = 0x16;
    raw[1] = 0x79;
    raw[4..10].copy_from_slice(&[0x34, 0x6b, 0x5b, 0x12, 0x34, 0x56]);
    raw[10..16].copy_from_slice(&[0x34, 0x6b, 0x5b, 0x12, 0x34, 0x57]);
    raw[5000] = 0xab;
    std::fs::write(&in_p, &raw).unwrap();

    let rc = main_zte_wlan_caldata(&s(&[
        "zte-wlan-caldata",
        "-i",
        in_p.to_str().unwrap(),
        "-o",
        out_p.to_str().unwrap(),
        "-e",
        e4k_p.to_str().unwrap(),
    ]));
    assert_eq!(rc, 0);
    assert_eq!(std::fs::read(&out_p).unwrap(), raw);
    assert_eq!(std::fs::read(&e4k_p).unwrap(), &raw[..4096]);

    // Missing output returns 2
    assert_eq!(
        main_zte_wlan_caldata(&s(&["zte-wlan-caldata", "-i", in_p.to_str().unwrap()])),
        2
    );

    let _ = std::fs::remove_file(&in_p);
    let _ = std::fs::remove_file(&out_p);
    let _ = std::fs::remove_file(&e4k_p);
}

#[test]
fn mt7993_uses_complete_jffs2_prefix_only() {
    let mut bytes = vec![0x42; 8192];
    bytes[..2].copy_from_slice(&[0x93, 0x79]);
    assert!(is_mtk_eeprom_magic(&bytes));
    assert!(extract_caldata_from_buffer(&bytes, "caldata", || None).is_none());
    for size in [7679, 7680, 8192] {
        let mut img = vec![0xff; 4096];
        push_jffs2_dirent(&mut img, 1, 7, "caldata");
        push_jffs2_inode(
            &mut img,
            7,
            1,
            size,
            0,
            size,
            JFFS2_COMPR_NONE,
            &bytes[..size as usize],
        );
        let result = extract_caldata_from_buffer(&img, "caldata", || None);
        if size < 7680 {
            assert!(result.is_none());
        } else {
            let (buf, kind, _) = result.unwrap();
            assert_eq!(kind, ExtractKind::Jffs2);
            assert_eq!(buf, &bytes[..size as usize]);
            assert_eq!(
                zte_hw_utils::caldata::eeprom::mt76_eeprom_len(&buf),
                Some(7680)
            );
        }
    }
}
