// SPDX-License-Identifier: GPL-2.0-only
//! `zwrt-sysupgrade`: Pure-Rust safe in-place sysupgrade compatible with BOTH
//! `ZWRT-OS 2.0` AND `v1.5.0` OpenWrt/iStoreOS `.bin` sysupgrade tarballs.

pub mod backup;
pub mod crypto;
pub mod flash;
pub mod fwtool;
pub mod inspect;
pub mod tar;

use std::io::{self, Write};
use std::path::PathBuf;

use backup::create_config_backup;
use flash::{build_flash_plan, DryRunFlashExecutor, FlashExecutor, LiveFlashExecutor};
use inspect::{inspect_image, InspectOptions};

#[derive(Debug, Default)]
struct CliOpts {
    inspect_only: bool,
    test_only: bool,
    dry_run: bool,
    no_preserve_config: bool,
    no_reboot: bool,
    force: bool,
    json: bool,
    sysroot: Option<PathBuf>,
    board: Option<String>,
    expected_sha256: Option<String>,
    backup_out: Option<PathBuf>,
    backup_cmd_out: Option<PathBuf>,
    image_path: Option<PathBuf>,
    help: bool,
    version: bool,
}

fn is_applet_argv0(arg: &str) -> bool {
    let base = arg.rsplit('/').next().unwrap_or(arg);
    matches!(
        base,
        "zwrt-sysupgrade" | "sysupgrade" | "zwrt-core" | "zte-core"
    )
}

fn print_usage() {
    let _ = io::stdout().write_all(
        b"zwrt-sysupgrade (ZWRT-OS 2.0 & v1.5.0 OpenWrt/iStoreOS Safe In-Place Upgrader)\n\
Usage:\n\
  zwrt-sysupgrade --inspect <image.bin> [--json] [--board <board>] [--expected-sha256 <hex>]\n\
  zwrt-sysupgrade --test <image.bin> [-n] [--sysroot <dir>] [--board <board>] [--json]\n\
  zwrt-sysupgrade [-n] [--dry-run] [--force] [--no-reboot] <image.bin>\n\
  zwrt-sysupgrade backup <out.tar> [--sysroot <dir>] [--json]\n\
Options:\n\
  --inspect <bin>          Read-only tar/CONTROL/FIT/SquashFS/fwtool/SHA-256 inspection\n\
  --test / -T              Verify board, compat_version & build flash plan without flashing\n\
  -n / --no-preserve-config  Do not back up /etc/zwrt and /etc/dropbear\n\
  --dry-run / --plan       Execute verification + backup + plan simulation only\n\
  --force / -F             Override board or compat_version mismatch (dangerous)\n\
  --backup-out <path>      Custom config backup tar path (default /tmp/sysupgrade-backup.tar)\n\
  --sysroot <dir>          Override /proc & /sys root for testing\n\
  --board <board>          Override detected board compatible string\n\
  --expected-sha256 <hex>  Verify image matches expected SHA-256 digest\n\
  --json / -j              Machine-readable JSON output\n",
    );
}

fn parse_args(args: &[String]) -> Result<CliOpts, String> {
    let slice = match args.first() {
        Some(first) if is_applet_argv0(first) => &args[1..],
        _ => args,
    };

    let mut opts = CliOpts::default();
    let mut i = 0usize;
    while i < slice.len() {
        match slice[i].as_str() {
            "-h" | "--help" => opts.help = true,
            "-V" | "--version" => opts.version = true,
            "--inspect" => {
                opts.inspect_only = true;
                if let Some(next) = slice.get(i + 1) {
                    if !next.starts_with('-') {
                        i += 1;
                        opts.image_path = Some(PathBuf::from(next));
                    }
                }
            }
            "--test" | "-T" => opts.test_only = true,
            "--dry-run" | "--plan" => opts.dry_run = true,
            "-n" | "--no-preserve-config" => opts.no_preserve_config = true,
            "--no-reboot" => opts.no_reboot = true,
            "--force" | "-F" => opts.force = true,
            "--json" | "-j" => opts.json = true,
            "--sysroot" => {
                i += 1;
                opts.sysroot = Some(PathBuf::from(
                    slice.get(i).ok_or("--sysroot requires a path")?,
                ));
            }
            "--board" => {
                i += 1;
                opts.board = Some(slice.get(i).ok_or("--board requires a value")?.clone());
            }
            "--expected-sha256" => {
                i += 1;
                opts.expected_sha256 = Some(
                    slice
                        .get(i)
                        .ok_or("--expected-sha256 requires a hex digest")?
                        .clone(),
                );
            }
            "--backup-out" => {
                i += 1;
                opts.backup_out = Some(PathBuf::from(
                    slice.get(i).ok_or("--backup-out requires a path")?,
                ));
            }
            "backup" => {
                i += 1;
                opts.backup_cmd_out = Some(PathBuf::from(
                    slice.get(i).ok_or("backup requires <out.tar>")?,
                ));
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option: {other}"));
            }
            pos => {
                if opts.image_path.is_none() {
                    opts.image_path = Some(PathBuf::from(pos));
                } else {
                    return Err(format!("unexpected positional argument: {pos}"));
                }
            }
        }
        i += 1;
    }
    Ok(opts)
}

/// Public CLI entrypoint for `zwrt-sysupgrade`.
pub fn run_cli(args: &[String]) -> i32 {
    let opts = match parse_args(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("zwrt-sysupgrade: {e}");
            return 2;
        }
    };

    if opts.help {
        print_usage();
        return 0;
    }
    if opts.version {
        println!("zwrt-sysupgrade 2.0.0 (ZWRT-OS 2.0 & v1.5.0 compatible)");
        return 0;
    }

    let sysroot = opts
        .sysroot
        .clone()
        .or_else(|| zte_sys::sysfs::sysroot().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("/"));

    if let Some(backup_out) = opts.backup_cmd_out {
        return match create_config_backup(&sysroot, &backup_out, &[]) {
            Ok(summary) => {
                if opts.json {
                    println!("{}", summary.to_json());
                } else {
                    println!(
                        "backup created: {} (files={}, dirs={}, size={} B, sha256={})",
                        summary.archive_path.display(),
                        summary.files_archived,
                        summary.dirs_archived,
                        summary.archive_size_bytes,
                        summary.archive_sha256,
                    );
                }
                0
            }
            Err(e) => {
                eprintln!("zwrt-sysupgrade: {e}");
                1
            }
        };
    }

    let Some(img_path) = opts.image_path else {
        print_usage();
        return 2;
    };

    let inspect_opts = InspectOptions {
        sysroot: sysroot.clone(),
        board_override: opts.board.clone(),
        expected_sha256: opts.expected_sha256.clone(),
        require_device_match: !opts.inspect_only,
        force: opts.force,
    };

    let inspection = match inspect_image(&img_path, &inspect_opts) {
        Ok(rep) => rep,
        Err(e) => {
            eprintln!("zwrt-sysupgrade: image verification failed: {e}");
            return 1;
        }
    };

    if opts.inspect_only {
        if opts.json {
            println!("{}", inspection.to_json());
        } else {
            print!("{}", inspection.to_text());
        }
        return 0;
    }

    let backup_path = opts
        .backup_out
        .unwrap_or_else(|| PathBuf::from("/tmp/sysupgrade-backup.tar"));
    let kernel_tmp = PathBuf::from("/tmp/zwrt-upgrade-kernel.fit");
    let preserve = !opts.no_preserve_config;

    let plan = match build_flash_plan(
        &inspection,
        &sysroot,
        preserve,
        backup_path,
        kernel_tmp,
        !opts.no_reboot,
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("zwrt-sysupgrade: flash plan check failed: {e}");
            return 1;
        }
    };

    if opts.test_only || opts.dry_run {
        if opts.dry_run {
            let dry = DryRunFlashExecutor::new();
            if let Err(e) = dry.execute_plan(&inspection, &plan, &sysroot) {
                eprintln!("zwrt-sysupgrade: dry-run failed: {e}");
                return 1;
            }
        }
        if opts.json {
            println!("{}", plan.to_json());
        } else {
            print!("{}", inspection.to_text());
            print!("{}", plan.to_text());
        }
        return 0;
    }

    let live = LiveFlashExecutor;
    match live.execute_plan(&inspection, &plan, &sysroot) {
        Ok(()) => {
            if opts.json {
                println!("{}", plan.to_json());
            } else {
                println!(
                    "zwrt-sysupgrade: upgrade succeeded (board={}, kernel_sha256={})",
                    plan.board, plan.kernel_sha256
                );
            }
            0
        }
        Err(e) => {
            eprintln!("zwrt-sysupgrade: upgrade aborted: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Cursor;
    use std::path::Path;
    use std::time::{SystemTime, UNIX_EPOCH};

    use backup::restore_config_backup;
    use crypto::{crc32_fwtool_bytes, sha256_bytes, Crc32};
    use fwtool::{append_fwtool_metadata, parse_fwtool_trailer};
    use inspect::{FIT_MAGIC, SQUASHFS_MAGIC};
    use tar::{scan_tar, TarWriter};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "zwrt-sysupgrade-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_synthetic_sysupgrade_bin(
        board: &str,
        compat_version: &str,
        dist: &str,
        kernel_payload: &[u8],
        root_payload: &[u8],
        with_fwtool: bool,
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        {
            let mut tw = TarWriter::new(&mut buf);
            let dir = format!("sysupgrade-{board}");
            tw.append_dir(&dir, 0o755, 1_700_000_000).unwrap();
            let ctrl = format!("BOARD={board}\n");
            tw.append_bytes(&format!("{dir}/CONTROL"), 0o644, 1_700_000_000, ctrl.as_bytes())
                .unwrap();
            tw.append_bytes(&format!("{dir}/kernel"), 0o644, 1_700_000_000, kernel_payload)
                .unwrap();
            tw.append_bytes(&format!("{dir}/root"), 0o644, 1_700_000_000, root_payload)
                .unwrap();
            tw.finish().unwrap();
        }
        if with_fwtool {
            let dt_board = board.replace('_', ",");
            let meta = format!(
                "{{\"metadata_version\":\"1.1\",\"compat_version\":\"{compat_version}\",\"supported_devices\":[\"{dt_board}\"],\"version\":{{\"dist\":\"{dist}\",\"version\":\"2.0.0\",\"revision\":\"r200\",\"target\":\"zte/zx279133\",\"board\":\"{board}\"}}}}"
            );
            append_fwtool_metadata(&mut buf, &meta);
        }
        buf
    }

    fn valid_kernel_bytes() -> Vec<u8> {
        let mut k = vec![0u8; 4096];
        k[0..4].copy_from_slice(&FIT_MAGIC);
        k[4..8].copy_from_slice(&(4096u32).to_be_bytes());
        k
    }

    fn valid_squashfs_bytes() -> Vec<u8> {
        let mut r = vec![0x5au8; 8192];
        r[0..4].copy_from_slice(&SQUASHFS_MAGIC);
        r
    }

    fn create_mock_g100s_sysroot(root: &Path, board_compat: &str, ubi_size_hex: &str, writeable: bool) {
        fs::create_dir_all(root.join("proc/device-tree")).unwrap();
        let mut dt = board_compat.as_bytes().to_vec();
        dt.push(0);
        dt.extend_from_slice(b"zte,zx279133\0");
        fs::write(root.join("proc/device-tree/compatible"), dt).unwrap();

        fs::write(
            root.join("proc/mtd"),
            format!(
                "dev:    size   erasesize  name\n\
                 mtd0: 00100000 00020000 \"u-boot\"\n\
                 mtd7: 01000000 00020000 \"kernel\"\n\
                 mtd8: {ubi_size_hex} 00020000 \"ubi\"\n"
            ),
        )
        .unwrap();

        let flags = if writeable { "0x00000c00\n" } else { "0x00000800\n" };
        for idx in [7, 8] {
            let p = root.join(format!("sys/class/mtd/mtd{idx}"));
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("flags"), flags).unwrap();
        }
        let ubi0_0 = root.join("sys/class/ubi/ubi0_0");
        fs::create_dir_all(&ubi0_0).unwrap();
        fs::write(ubi0_0.join("name"), "rootfs\n").unwrap();
    }

    #[test]
    fn sha256_and_crc32_match_nist_and_fwtool_vectors() {
        assert_eq!(
            sha256_bytes(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_bytes(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_bytes(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );

        let mut c = Crc32::new();
        c.update(b"123456789");
        assert_eq!(c.finalize(), 0xcbf4_3926);
        assert_eq!(crc32_fwtool_bytes(b"123456789"), !0xcbf4_3926);
    }

    #[test]
    fn ustar_roundtrip_and_checksum_corruption_detection() {
        let mut archive = Vec::new();
        {
            let mut w = TarWriter::new(&mut archive);
            w.append_dir("etc/zwrt", 0o755, 1_700_000_000).unwrap();
            w.append_bytes("etc/zwrt/config.toml", 0o600, 1_700_000_000, b"hostname = \"G100S\"\n")
                .unwrap();
            w.finish().unwrap();
        }
        let len = archive.len() as u64;
        let idx = scan_tar(&mut Cursor::new(&archive), len).expect("valid tar");
        assert_eq!(idx.entries.len(), 2);
        assert_eq!(idx.entries[1].name, "etc/zwrt/config.toml");

        // Corrupt a header byte -> checksum must fail
        archive[0] ^= 0xff;
        assert!(scan_tar(&mut Cursor::new(&archive), len).is_err());
    }

    #[test]
    fn inspect_accepts_both_zwrt20_and_v150_and_rejects_mismatches_or_corruption() {
        let dir = temp_dir("inspect");
        let sysroot = dir.join("sysroot");
        create_mock_g100s_sysroot(&sysroot, "zte,g100s-17n3", "1d000000", true);

        // 1. Valid ZWRT-OS 2.0 G100S 464M image (compat 2.0)
        let img20_path = dir.join("zwrt-os-2.0-g100s.bin");
        let img20 = make_synthetic_sysupgrade_bin(
            "zte_g100s-17n3",
            "2.0",
            "ZWRT-OS",
            &valid_kernel_bytes(),
            &valid_squashfs_bytes(),
            true,
        );
        fs::write(&img20_path, &img20).unwrap();

        let rep20 = inspect_image(
            &img20_path,
            &InspectOptions {
                sysroot: sysroot.clone(),
                require_device_match: true,
                ..Default::default()
            },
        )
        .expect("ZWRT-OS 2.0 G100S valid");
        assert_eq!(rep20.board_check, "matched");
        assert_eq!(rep20.compat_check, "matched");
        assert_eq!(rep20.image_format, "zwrt-os-2.0-sysupgrade-tar");
        assert!(rep20.to_json().contains("\"valid\":true"));

        // 2. Valid v1.5.0 iStoreOS G100S rollback image (compat 2.0)
        let img15_path = dir.join("istoreos-v1.5.0-g100s.bin");
        let img15 = make_synthetic_sysupgrade_bin(
            "zte_g100s-17n3",
            "2.0",
            "iStoreOS",
            &valid_kernel_bytes(),
            &valid_squashfs_bytes(),
            true,
        );
        fs::write(&img15_path, &img15).unwrap();
        let rep15 = inspect_image(
            &img15_path,
            &InspectOptions {
                sysroot: sysroot.clone(),
                require_device_match: true,
                ..Default::default()
            },
        )
        .expect("v1.5.0 rollback valid");
        assert_eq!(rep15.board_check, "matched");
        assert_eq!(rep15.compat_check, "matched");

        // 3. Cross-board G100P-256M image (compat 1.0) on G100S-464M must be REJECTED!
        let g100p_path = dir.join("g100p-256m.bin");
        let g100p = make_synthetic_sysupgrade_bin(
            "zte_g100p-17n3-256m",
            "1.0",
            "ZWRT-OS",
            &valid_kernel_bytes(),
            &valid_squashfs_bytes(),
            true,
        );
        fs::write(&g100p_path, &g100p).unwrap();
        assert!(inspect_image(
            &g100p_path,
            &InspectOptions {
                sysroot: sysroot.clone(),
                require_device_match: true,
                ..Default::default()
            },
        )
        .is_err());

        // 4. Corrupted fwtool CRC must be REJECTED!
        let mut bad_crc = img20.clone();
        bad_crc[10] ^= 0x01;
        let bad_crc_path = dir.join("bad-crc.bin");
        fs::write(&bad_crc_path, &bad_crc).unwrap();
        assert!(parse_fwtool_trailer(&mut Cursor::new(&bad_crc), bad_crc.len() as u64).is_err());
        assert!(inspect_image(&bad_crc_path, &InspectOptions::default()).is_err());

        // 5. Bad SquashFS magic must be REJECTED!
        let bad_root_path = dir.join("bad-root.bin");
        let bad_root = make_synthetic_sysupgrade_bin(
            "zte_g100s-17n3",
            "2.0",
            "ZWRT-OS",
            &valid_kernel_bytes(),
            &[0u8; 4096],
            true,
        );
        fs::write(&bad_root_path, &bad_root).unwrap();
        assert!(inspect_image(&bad_root_path, &InspectOptions::default()).is_err());

        // 6. Raw FIT .itb file must be REJECTED!
        let raw_fit_path = dir.join("transit.itb");
        fs::write(&raw_fit_path, valid_kernel_bytes()).unwrap();
        assert!(inspect_image(&raw_fit_path, &InspectOptions::default()).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn config_backup_preserves_zwrt_and_dropbear_and_restores_cleanly() {
        let dir = temp_dir("backup");
        let sysroot = dir.join("sysroot");
        fs::create_dir_all(sysroot.join("etc/zwrt")).unwrap();
        fs::create_dir_all(sysroot.join("etc/dropbear")).unwrap();
        fs::write(sysroot.join("etc/zwrt/config.toml"), "[system]\nhostname = \"G100S\"\n").unwrap();
        fs::write(sysroot.join("etc/dropbear/dropbear_ed25519_host_key"), b"KEYDATA1234").unwrap();

        let tar_path = dir.join("backup.tar");
        let summary = create_config_backup(&sysroot, &tar_path, &[]).expect("create backup");
        assert_eq!(summary.files_archived, 2);
        assert!(summary.entries.iter().any(|e| e == "etc/zwrt/config.toml"));
        assert!(summary
            .entries
            .iter()
            .any(|e| e == "etc/dropbear/dropbear_ed25519_host_key"));

        let restore_dir = dir.join("restored");
        let restored = restore_config_backup(&tar_path, &restore_dir).expect("restore backup");
        assert_eq!(restored, 2);
        assert_eq!(
            fs::read_to_string(restore_dir.join("etc/zwrt/config.toml")).unwrap(),
            "[system]\nhostname = \"G100S\"\n"
        );
        assert_eq!(
            fs::read(restore_dir.join("etc/dropbear/dropbear_ed25519_host_key")).unwrap(),
            b"KEYDATA1234"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn flash_plan_orders_ubi_before_mtd_kernel_and_rejects_readonly_mtd() {
        let dir = temp_dir("flashplan");
        let sysroot = dir.join("sysroot");
        create_mock_g100s_sysroot(&sysroot, "zte,g100s-17n3", "1d000000", true);
        fs::create_dir_all(sysroot.join("etc/zwrt")).unwrap();
        fs::write(sysroot.join("etc/zwrt/config.toml"), "hostname = \"G100S\"\n").unwrap();

        let img_path = dir.join("zwrt-g100s.bin");
        fs::write(
            &img_path,
            make_synthetic_sysupgrade_bin(
                "zte_g100s-17n3",
                "2.0",
                "ZWRT-OS",
                &valid_kernel_bytes(),
                &valid_squashfs_bytes(),
                true,
            ),
        )
        .unwrap();

        let rep = inspect_image(
            &img_path,
            &InspectOptions {
                sysroot: sysroot.clone(),
                require_device_match: true,
                ..Default::default()
            },
        )
        .unwrap();

        let backup_tar = dir.join("saved-cfg.tar");
        let plan = build_flash_plan(
            &rep,
            &sysroot,
            true,
            backup_tar.clone(),
            dir.join("k.fit"),
            true,
        )
        .expect("flash plan");

        let ubi_idx = plan
            .steps
            .iter()
            .position(|s| s.phase == "ubi-flash-rootfs")
            .unwrap();
        let mtd_idx = plan
            .steps
            .iter()
            .position(|s| s.phase == "mtd-flash-kernel")
            .unwrap();
        let verify_idx = plan
            .steps
            .iter()
            .position(|s| s.phase == "verify-readback")
            .unwrap();
        assert!(ubi_idx < mtd_idx, "UBI rootfs MUST be flashed before kernel MTD");
        assert!(mtd_idx < verify_idx, "SHA-256 readback MUST follow kernel MTD write");
        assert!(plan.steps[ubi_idx].command.contains("ubiupdatevol"));
        assert!(plan.steps[mtd_idx].command.contains("mtd write"));

        let dry = DryRunFlashExecutor::new();
        dry.execute_plan(&rep, &plan, &sysroot).unwrap();
        assert!(backup_tar.is_file());

        // -n (preserve_config = false) omits backup & restore-config steps
        let plan_n = build_flash_plan(
            &rep,
            &sysroot,
            false,
            dir.join("unused.tar"),
            dir.join("k.fit"),
            false,
        )
        .unwrap();
        assert!(!plan_n.steps.iter().any(|s| s.phase == "backup"));
        assert!(!plan_n.steps.iter().any(|s| s.phase == "restore-config"));

        // Read-only MTD partition must be refused!
        let ro_root = dir.join("ro_sysroot");
        create_mock_g100s_sysroot(&ro_root, "zte,g100s-17n3", "1d000000", false);
        assert!(build_flash_plan(
            &rep,
            &ro_root,
            false,
            dir.join("unused.tar"),
            dir.join("k.fit"),
            false,
        )
        .is_err());

        // CLI --test & --inspect work end-to-end
        assert_eq!(
            run_cli(&[
                "zwrt-sysupgrade".into(),
                "--inspect".into(),
                img_path.to_string_lossy().into_owned(),
                "--json".into(),
            ]),
            0
        );
        assert_eq!(
            run_cli(&[
                "zwrt-sysupgrade".into(),
                "--test".into(),
                "-n".into(),
                "--sysroot".into(),
                sysroot.to_string_lossy().into_owned(),
                img_path.to_string_lossy().into_owned(),
                "--json".into(),
            ]),
            0
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn real_v150_dual_board_images_inspect_if_staged_on_desktop() {
        let g100s = Path::new(
            "/Users/heroicus/Desktop/G100S-Rust-v1.5.0/istoreos-zte-zx279133-zte_g100s-17n3-squashfs-sysupgrade.bin",
        );
        if g100s.is_file() {
            let rep = inspect_image(
                g100s,
                &InspectOptions {
                    board_override: Some("zte,g100s-17n3".to_string()),
                    ..Default::default()
                },
            )
            .expect("real v1.5.0 G100S-17N3 image must verify cleanly");
            assert_eq!(rep.control_board, "zte_g100s-17n3");
            assert_eq!(rep.image_compat_version.as_deref(), Some("2.0"));
            assert_eq!(rep.board_check, "matched");
            assert_eq!(
                rep.image_sha256,
                "87b4ece107409a9f21be035f6d42139f48fb79504813e8a7129f95abfcda64e8"
            );
        }

        let g100p = Path::new(
            "/Users/heroicus/Desktop/G100S-Rust-v1.5.0/istoreos-zte-zx279133-zte_g100p-17n3-256m-squashfs-sysupgrade.bin",
        );
        if g100p.is_file() {
            let rep = inspect_image(
                g100p,
                &InspectOptions {
                    board_override: Some("zte,g100p-17n3-256m".to_string()),
                    ..Default::default()
                },
            )
            .expect("real v1.5.0 G100P-17N3-256M image must verify cleanly");
            assert_eq!(rep.control_board, "zte_g100p-17n3-256m");
            assert_eq!(rep.image_compat_version.as_deref(), Some("1.0"));
            assert_eq!(rep.board_check, "matched");
            assert_eq!(
                rep.image_sha256,
                "4fed89741d49811525bc4221f0ad20a8731edde2db4c05c9e880cfe9405fca86"
            );
        }
    }

    #[test]
    fn safe_ubi_replace_unmounts_ubiblock_retries_and_recovers_rootfs_data_on_busy_rootfs() {
        use flash::{safe_replace_ubi_volumes, UbiVolumeOps};
        use std::sync::Mutex;

        struct MockUbi {
            state: Mutex<MockUbiState>,
        }
        struct MockUbiState {
            vols: Vec<(String, String)>, // (node e.g. "ubi0_0", name e.g. "rootfs")
            ubiblocks: Vec<String>,      // e.g. "/dev/ubiblock0_0"
            busy_vol: Option<String>,
            transient_fails: usize,
            log: Vec<String>,
        }

        impl UbiVolumeOps for MockUbi {
            fn read_proc_mounts(&self) -> String {
                "/dev/ubiblock0_0 /rom squashfs ro 0 0\nubi0:rootfs_data /overlay ubifs rw 0 0\n"
                    .to_string()
            }
            fn remount_ro(&self, target: &str) {
                self.state
                    .lock()
                    .unwrap()
                    .log
                    .push(format!("remount_ro:{target}"));
            }
            fn umount_target(&self, target: &str, force: bool, lazy: bool) -> bool {
                self.state
                    .lock()
                    .unwrap()
                    .log
                    .push(format!("umount:{target}:f={force}:l={lazy}"));
                true
            }
            fn dev_exists(&self, path: &str) -> bool {
                self.state
                    .lock()
                    .unwrap()
                    .ubiblocks
                    .iter()
                    .any(|p| p == path)
            }
            fn find_ubi_vol(&self, _ubi_dev: &str, vol_name: &str) -> Option<String> {
                self.state
                    .lock()
                    .unwrap()
                    .vols
                    .iter()
                    .find(|(_, n)| n == vol_name)
                    .map(|(node, _)| node.clone())
            }
            fn ubiblock_remove(&self, vol_dev: &str) -> bool {
                let mut g = self.state.lock().unwrap();
                g.log.push(format!("ubiblock-r:{vol_dev}"));
                let blk = vol_dev.replace("/dev/ubi", "/dev/ubiblock");
                g.ubiblocks.retain(|p| p != &blk);
                true
            }
            fn ubirmvol(&self, _ubi_dev_path: &str, vol_name: &str) -> Result<(), String> {
                let mut g = self.state.lock().unwrap();
                g.log.push(format!("ubirmvol:{vol_name}"));
                if g.busy_vol.as_deref() == Some(vol_name) {
                    return Err("EBUSY".to_string());
                }
                if g.transient_fails > 0 {
                    g.transient_fails -= 1;
                    return Err("EBUSY-transient".to_string());
                }
                g.vols.retain(|(_, n)| n != vol_name);
                Ok(())
            }
            fn ubimkvol(
                &self,
                _ubi_dev_path: &str,
                vol_name: &str,
                size_bytes: Option<u64>,
            ) -> Result<(), String> {
                let mut g = self.state.lock().unwrap();
                g.log.push(format!("ubimkvol:{vol_name}:{size_bytes:?}"));
                let idx = g.vols.len();
                g.vols.push((format!("ubi0_{idx}"), vol_name.to_string()));
                Ok(())
            }
            fn sync_and_wait(&self) {
                self.state.lock().unwrap().log.push("sync_wait".to_string());
            }
        }

        // Case 1: Normal upgrade with ubiblock0_0 mounted & 1 transient EBUSY retry succeeds cleanly
        let ok_mock = MockUbi {
            state: Mutex::new(MockUbiState {
                vols: vec![
                    ("ubi0_0".into(), "rootfs".into()),
                    ("ubi0_1".into(), "rootfs_data".into()),
                ],
                ubiblocks: vec!["/dev/ubiblock0_0".into()],
                busy_vol: None,
                transient_fails: 1,
                log: Vec::new(),
            }),
        };
        safe_replace_ubi_volumes(&ok_mock, "ubi0", 8_388_608, 3).expect("should succeed after retry");
        let log1 = ok_mock.state.lock().unwrap().log.clone();
        assert!(log1.iter().any(|s| s == "remount_ro:/overlay"));
        assert!(log1.iter().any(|s| s == "ubiblock-r:/dev/ubi0_0"));
        assert!(log1.iter().any(|s| s == "sync_wait"));
        assert!(log1.iter().any(|s| s == "ubimkvol:rootfs:Some(8388608)"));
        assert!(log1.iter().any(|s| s == "ubimkvol:rootfs_data:None"));

        // Case 2: Busy rootfs_data aborts BEFORE ever touching rootfs!
        let busy_data = MockUbi {
            state: Mutex::new(MockUbiState {
                vols: vec![
                    ("ubi0_0".into(), "rootfs".into()),
                    ("ubi0_1".into(), "rootfs_data".into()),
                ],
                ubiblocks: vec!["/dev/ubiblock0_0".into()],
                busy_vol: Some("rootfs_data".into()),
                transient_fails: 0,
                log: Vec::new(),
            }),
        };
        let err2 = safe_replace_ubi_volumes(&busy_data, "ubi0", 8_388_608, 2).unwrap_err();
        assert!(err2.contains("rootfs_data"));
        let g2 = busy_data.state.lock().unwrap();
        assert!(!g2.log.iter().any(|s| s == "ubirmvol:rootfs"));
        assert!(g2.vols.iter().any(|(_, n)| n == "rootfs"));

        // Case 3: Busy rootfs (after rootfs_data removed) RECREATES rootfs_data so router stays bootable!
        let busy_root = MockUbi {
            state: Mutex::new(MockUbiState {
                vols: vec![
                    ("ubi0_0".into(), "rootfs".into()),
                    ("ubi0_1".into(), "rootfs_data".into()),
                ],
                ubiblocks: vec!["/dev/ubiblock0_0".into()],
                busy_vol: Some("rootfs".into()),
                transient_fails: 0,
                log: Vec::new(),
            }),
        };
        let err3 = safe_replace_ubi_volumes(&busy_root, "ubi0", 8_388_608, 2).unwrap_err();
        assert!(err3.contains("recreated empty rootfs_data"));
        let g3 = busy_root.state.lock().unwrap();
        assert!(g3.log.iter().any(|s| s == "ubiblock-r:/dev/ubi0_0"));
        assert!(g3.log.iter().any(|s| s == "ubimkvol:rootfs_data:None"));
        assert!(g3.vols.iter().any(|(_, n)| n == "rootfs"));
        assert!(g3.vols.iter().any(|(_, n)| n == "rootfs_data"));
    }
}
