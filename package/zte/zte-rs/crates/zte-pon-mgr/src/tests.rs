// SPDX-License-Identifier: GPL-2.0-only
//! Comprehensive unit & offline ZTE_SYSROOT fixture tests for zte-pon-mgr.

use crate::dispatch;
use crate::domain::{
    clamp_supported_pon_mode_from_list, derive_short_equip_id, derive_vendor_id,
    extract_driver_mode_from_status_json, find_mtd_dev_in_proc,
    inject_capabilities_into_status_json, is_physical_lan_candidate_name, is_valid_vid,
    natural_sort_words, normalize_pon_mode_name, normalize_unicast_mac, parse_known_pon_mode,
    parse_supported_modes_bytes, pon_mode_to_id, BindReq,
};
use crate::hardware::migrate_legacy_pon_mac;
use crate::strip_argv0;
use crate::sys::{MgrLock, SysCtx, APPLY_STATE_FILE, BIND_REQ_FILE, MGR_LOCK_DIR};
use crate::uci_store::{UciPackage, UciStore};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use zte_sys::libc_ffi;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = unsafe { libc_ffi::getpid() };
        // Keep temporary AF_UNIX addresses below Darwin's 104-byte limit.
        let path = std::env::temp_dir().join(format!("pm-{pid}-{id}-{}", &tag[..tag.len().min(5)]));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp test dir");
        Self { path }
    }

    fn write(&self, rel: &str, content: &[u8]) -> PathBuf {
        let p = self.path.join(rel.trim_start_matches('/'));
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).expect("create parent dirs");
        }
        fs::write(&p, content).expect("write fixture file");
        p
    }

    fn write_exec(&self, rel: &str, script: &str) -> PathBuf {
        let p = self.write(rel, script.as_bytes());
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).expect("chmod 755");
        p
    }

    fn mkdir(&self, rel: &str) -> PathBuf {
        let p = self.path.join(rel.trim_start_matches('/'));
        fs::create_dir_all(&p).expect("mkdir fixture dir");
        p
    }

    fn ctx(&self) -> SysCtx {
        SysCtx::with_sysroot(self.path.clone())
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

fn setup_base_router_uci(td: &TempDir) {
    td.mkdir("/etc/config");
    td.mkdir("/var/log");
    td.mkdir("/sys/class/net/pon");
    td.mkdir("/sys/class/net/lan1");
    td.mkdir("/sys/class/net/lan2");
    td.mkdir("/sys/class/net/lan3");
    td.mkdir("/sys/class/net/lan4");
    td.write("/sys/class/net/lan1/operstate", b"up\n");
    td.write("/sys/class/net/lan1/carrier", b"1\n");
    td.write("/sys/class/net/lan1/speed", b"2500\n");
    td.write("/sys/class/net/lan1/duplex", b"full\n");
    td.write("/sys/class/net/lan2/operstate", b"up\n");
    td.write("/sys/class/net/lan2/carrier", b"1\n");
    td.write("/sys/class/net/lan2/speed", b"1000\n");
    td.write("/sys/class/net/lan2/duplex", b"full\n");
    td.write("/sys/class/net/lan3/operstate", b"down\n");
    td.write("/sys/class/net/lan3/carrier", b"0\n");
    td.write("/sys/class/net/lan3/speed", b"-1\n");
    td.write("/sys/class/net/lan4/operstate", b"down\n");
    td.write("/sys/class/net/lan4/carrier", b"0\n");

    td.write(
        "/etc/config/pon",
        br#"config pon 'main'
	option enabled '1'
	option mode 'xgpon'
	option device 'pon'
"#,
    );
    td.write(
        "/etc/config/network",
        br#"config device
	option name 'br-lan'
	option type 'bridge'
	list ports 'lan1'
	list ports 'lan2'
	list ports 'lan3'
	list ports 'lan4'

config interface 'lan'
	option device 'br-lan'
	option proto 'static'

config interface 'wan'
	option device 'pon.41'
	option proto 'pppoe'
	option username 'broadband_user@isp'
	option password 'SuperSecretPppoePass!99'
	option auto '1'
	option ipv6 '1'

config interface 'wan6'
	option device '@wan'
	option proto 'dhcpv6'
	option auto '1'
"#,
    );
    td.write(
        "/etc/config/firewall",
        br#"config zone
	option name 'lan'
	list network 'lan'

config zone
	option name 'wan'
	list network 'wan'
	list network 'wan6'
"#,
    );
}

#[test]
fn test_pon_mode_parsing_clamping_and_ids() {
    assert_eq!(parse_known_pon_mode("0"), Some("epon"));
    assert_eq!(parse_known_pon_mode("1gepon"), Some("epon"));
    assert_eq!(parse_known_pon_mode("10GEPON"), Some("10gepon_asym"));
    assert_eq!(parse_known_pon_mode("xepon"), Some("10gepon_asym"));
    assert_eq!(parse_known_pon_mode("4"), Some("10gepon_sym"));
    assert_eq!(parse_known_pon_mode("2.5g-gpon"), Some("gpon"));
    assert_eq!(parse_known_pon_mode("xg-pon"), Some("xgpon"));
    assert_eq!(parse_known_pon_mode("xgs-pon"), Some("xgspon"));
    assert_eq!(parse_known_pon_mode("bogus"), None);

    assert_eq!(normalize_pon_mode_name("bogus"), "xgpon");
    assert_eq!(pon_mode_to_id("epon"), "0");
    assert_eq!(pon_mode_to_id("10gepon_asym"), "1");
    assert_eq!(pon_mode_to_id("10gepon_sym"), "4");
    assert_eq!(pon_mode_to_id("gpon"), "6");
    assert_eq!(pon_mode_to_id("xgpon"), "7");
    assert_eq!(pon_mode_to_id("xgspon"), "8");

    assert_eq!(
        clamp_supported_pon_mode_from_list("10gepon_sym", &["xgpon", "10gepon_asym"]),
        "10gepon_asym"
    );
    assert_eq!(
        clamp_supported_pon_mode_from_list("xgspon", &["xgpon", "10gepon_asym"]),
        "xgpon"
    );
    assert_eq!(
        clamp_supported_pon_mode_from_list("epon", &["gpon", "xgspon"]),
        "gpon"
    );
}

#[test]
fn test_dt_supported_modes_parity_with_verify_py() {
    assert_eq!(
        parse_supported_modes_bytes(b"xgpon\010gepon\0"),
        vec!["xgpon", "10gepon_asym"]
    );
    assert_eq!(
        parse_supported_modes_bytes(b"gpon,xgpon,invalid,gpon,xgspon"),
        vec!["gpon", "xgpon", "xgspon"]
    );
    assert_eq!(
        parse_supported_modes_bytes(b"epon,10gepon_sym"),
        vec!["epon", "10gepon_sym"]
    );

    let td = TempDir::new("caps");
    let dt_dir = td.mkdir("/dt");
    let mut ctx = td.ctx();
    ctx.dt_dir_override = Some(dt_dir.clone());

    for (raw, expected) in [
        (&b"xgpon\010gepon\0"[..], r#"["xgpon","10gepon_asym"]"#),
        (
            &b"gpon,xgpon,invalid,gpon,xgspon"[..],
            r#"["gpon","xgpon","xgspon"]"#,
        ),
        (&b"epon,10gepon_sym"[..], r#"["epon","10gepon_sym"]"#),
    ] {
        fs::write(dt_dir.join("zte,supported-pon-modes"), raw).unwrap();
        let (rc, stdout, stderr) = dispatch(&ctx, &args(&["zte-pon-mgr", "capabilities"]), true);
        assert_eq!(rc, 0, "stderr: {stderr}");
        assert!(
            stdout.contains(&format!("\"supported_modes\":{expected}")),
            "stdout was: {stdout}"
        );
    }

    // Remove DT override file and test UCI symmetric_10g=1 + dual_bob + aux-bob-epon
    fs::remove_file(dt_dir.join("zte,supported-pon-modes")).unwrap();
    fs::write(dt_dir.join("zte,gpon-i2c"), b"").unwrap();
    fs::write(dt_dir.join("zte,aux-bob-epon"), b"").unwrap();
    td.write(
        "/etc/config/pon",
        b"config pon 'main'\n\toption symmetric_10g '1'\n",
    );
    let (rc, stdout, _) = dispatch(&ctx, &args(&["zte-pon-mgr", "capabilities"]), true);
    assert_eq!(rc, 0);
    assert_eq!(
        stdout.trim(),
        r#"{"dual_bob":true,"symmetric_10g":true,"supported_modes":["xgpon","gpon","xgspon","epon","10gepon_asym","10gepon_sym"]}"#
    );

    // Also test calib_chip UX3362 detection when UCI symmetric_10g is unset
    td.write("/etc/config/pon", b"config pon 'main'\n");
    td.write("/var/run/zte-pon-calib.state", b"calib_chip=UX3362S\n");
    let (rc, stdout, _) = dispatch(&ctx, &args(&["capabilities"]), true);
    assert_eq!(rc, 0);
    assert!(stdout.contains("\"symmetric_10g\":true"));
    assert!(stdout.contains("\"10gepon_sym\""));
}

#[test]
fn test_vendor_id_and_short_equip_id_derivation() {
    assert_eq!(derive_vendor_id("ZTEG12345678", ""), "ZTEG");
    assert_eq!(derive_vendor_id("DEMO00000001", "ZTEG"), "DEMO");
    assert_eq!(derive_vendor_id("5A54454712345678", ""), "ZTEG");
    assert_eq!(derive_vendor_id("0001020312345678", "HWTC"), "HWTC");
    assert_eq!(derive_vendor_id("short", "ZTEG"), "ZTEG");
    assert_eq!(derive_vendor_id("short", "bad"), "");

    assert_eq!(derive_short_equip_id("ZTE G100S-17N3"), "G100S-17N3");
    assert_eq!(
        derive_short_equip_id("MODEL VERYLONGMODELNAME1234567890"),
        "VERYLONGMODELNAME123"
    );
    assert_eq!(derive_short_equip_id("trailing "), "trailing ");
}

#[test]
fn test_mac_normalization_and_migration() {
    assert_eq!(
        normalize_unicast_mac("aa:bb:cc:dd:ee:ff"),
        Some("AA:BB:CC:DD:EE:FF".to_string())
    );
    assert_eq!(
        normalize_unicast_mac("02-11-22-33-44-55"),
        Some("02:11:22:33:44:55".to_string())
    );
    assert_eq!(
        normalize_unicast_mac(" 001122334455\n"),
        Some("00:11:22:33:44:55".to_string())
    );
    assert_eq!(normalize_unicast_mac("00:00:00:00:00:00"), None);
    assert_eq!(normalize_unicast_mac("01:11:22:33:44:55"), None); // multicast bit set

    let td = TempDir::new("mac-mig");
    td.write(
        "/etc/config/pon",
        b"config pon 'main'\n\toption pon_mac '02-aa-bb-cc-dd-ee'\n",
    );
    td.write(
        "/etc/config/network",
        b"config device\n\toption name 'br-lan'\n\toption type 'bridge'\n",
    );
    let ctx = td.ctx();
    let mut uci = UciStore::new(&ctx);
    assert!(migrate_legacy_pon_mac(&ctx, &mut uci, "pon"));
    assert_eq!(uci.get("pon.main.pon_mac"), None);
    let net = uci.load_package("network");
    let pon_dev_sec = net
        .sections
        .iter()
        .find(|s| s.stype == "device" && s.get_value("name").as_deref() == Some("pon"))
        .expect("pon device section created");
    assert_eq!(
        pon_dev_sec.get_value("macaddr").as_deref(),
        Some("02:AA:BB:CC:DD:EE")
    );
}

#[test]
fn test_natural_sort_and_lan_candidates() {
    let words = args(&["lan10", "lan2", "lan1", "eth12", "eth2", "lan3"]);
    assert_eq!(
        natural_sort_words(&words),
        args(&["eth2", "eth12", "lan1", "lan2", "lan3", "lan10"])
    );

    assert!(is_physical_lan_candidate_name("lan1"));
    assert!(is_physical_lan_candidate_name("eth0"));
    assert!(!is_physical_lan_candidate_name("lo"));
    assert!(!is_physical_lan_candidate_name("pon"));
    assert!(!is_physical_lan_candidate_name("pon0"));
    assert!(!is_physical_lan_candidate_name("br-lan"));
    assert!(!is_physical_lan_candidate_name("wan"));
    assert!(!is_physical_lan_candidate_name("wan0"));
    assert!(!is_physical_lan_candidate_name("ra0"));
    assert!(!is_physical_lan_candidate_name("rai0"));
    assert!(!is_physical_lan_candidate_name("rax1"));
    assert!(!is_physical_lan_candidate_name("wl0"));
    assert!(!is_physical_lan_candidate_name("wlan0"));
    assert!(!is_physical_lan_candidate_name("lan1.41"));
    assert!(is_valid_vid("1"));
    assert!(is_valid_vid("4094"));
    assert!(!is_valid_vid("0"));
    assert!(!is_valid_vid("041"));
    assert!(!is_valid_vid("4095"));
}

#[test]
fn test_uci_parser_roundtrip_and_tx_rollback() {
    let sample = r#"# comment
config device
	option name 'br-lan'
	option type 'bridge'
	list ports 'lan1:u*'
	list ports 'lan2:u*'

config interface 'wan'
	option username 'user'\''name-中文'
	option proto "pppoe"
"#;
    let parsed = UciPackage::parse(sample);
    assert_eq!(parsed.get_opt("@device[0]", "name").as_deref(), Some("br-lan"));
    assert_eq!(
        parsed.get_opt("@device[0]", "ports").as_deref(),
        Some("lan1:u* lan2:u*")
    );
    assert_eq!(
        parsed.get_opt("wan", "username").as_deref(),
        Some("user'name-中文")
    );
    let reparsed = UciPackage::parse(&parsed.serialize());
    assert_eq!(parsed, reparsed);

    // Transactional revert leaves disk untouched
    let td = TempDir::new("uci-tx");
    td.write("/etc/config/pon", b"config pon 'main'\n\toption mode 'xgpon'\n");
    let ctx = td.ctx();
    {
        let mut uci = UciStore::new(&ctx);
        uci.begin_tx();
        uci.set_opt("pon", "main", "mode", "epon");
        assert_eq!(uci.get("pon.main.mode").as_deref(), Some("epon"));
        // Drop without commit -> reverts
    }
    let uci2 = UciStore::new(&ctx);
    assert_eq!(uci2.get("pon.main.mode").as_deref(), Some("xgpon"));
}

#[test]
fn test_status_json_capabilities_injection_and_driver_mode() {
    let caps = r#"{"dual_bob":false,"symmetric_10g":false,"supported_modes":["xgpon","10gepon_asym"]}"#;
    assert_eq!(
        inject_capabilities_into_status_json("{}", caps),
        format!("{{\"capabilities\":{caps}}}")
    );
    assert_eq!(
        inject_capabilities_into_status_json(r#"{"driver":{"mode":"xgpon"}}  "#, caps),
        format!(r#"{{"driver":{{"mode":"xgpon"}},"capabilities":{caps}}}"#)
    );
    let already = format!(r#"{{"driver":{{}},"capabilities":{caps}}}"#);
    assert_eq!(inject_capabilities_into_status_json(&already, caps), already);

    assert_eq!(
        extract_driver_mode_from_status_json(r#"{"ok":true,"driver":{"present":true,"mode":"10gepon"}}"#),
        Some("10gepon_asym")
    );

    let td = TempDir::new("status-json");
    let ctx = td.ctx();
    // Missing ponctl returns schema_version=2 + capabilities
    let (rc, stdout, _) = dispatch(&ctx, &args(&["zte-pon-mgr", "status-json"]), true);
    assert_eq!(rc, 0);
    assert!(stdout.contains("\"schema_version\":2"));
    assert!(stdout.contains("\"capabilities\":{"));

    // Executable ponctl injects capabilities into returned JSON
    td.write_exec(
        "/usr/sbin/zte-ponctl",
        "#!/bin/sh\necho '{\"driver\":{\"present\":true,\"mode\":\"xgpon\"}}'\n",
    );
    let (rc, stdout, _) = dispatch(&ctx, &args(&["zte-pon-mgr", "status-json"]), true);
    assert_eq!(rc, 0);
    assert!(stdout.contains("\"driver\":{\"present\":true,\"mode\":\"xgpon\"}"));
    assert!(stdout.contains("\"capabilities\":{\"dual_bob\":"));
}

#[test]
fn test_stop_and_apply_parity_with_manager_py() {
    for cmd in ["stop", "apply"] {
        for fail_mode in ["daemon", "netdev", "driver", ""] {
            let td = TempDir::new(&format!("mgr-{cmd}-{fail_mode}"));
            td.write("/dev/zte-pon", b"");
            td.mkdir("/sys/class/net/pon");
            td.write("/tmp/zte-pon-factory", b"fixture\n");
            td.write(
                "/etc/config/pon",
                b"config pon 'main'\n\toption enabled '0'\n",
            );
            let trace = td.path.join("trace");
            let running = td.path.join("running");
            fs::write(&trace, b"").unwrap();
            fs::write(&running, b"").unwrap();

            td.write_exec(
                "/etc/init.d/zte-pond",
                &format!(
                    "#!/bin/sh\ncase \"$1\" in\n running) test -f '{}' ;;\n stop) test \"$2\" = instance1 && test '{}' != daemon && rm '{}' ;;\n *) exit 3 ;;\nesac\n",
                    running.display(),
                    fail_mode,
                    running.display()
                ),
            );
            td.write_exec(
                "/sbin/ip",
                &format!("#!/bin/sh\ntest '{}' != netdev\n", fail_mode),
            );
            td.write_exec(
                "/usr/sbin/zte-ponctl",
                &format!(
                    "#!/bin/sh\ntest \"$1\" = stop || exit 3\necho stop >> '{}'\ntest '{}' != driver\n",
                    trace.display(),
                    fail_mode
                ),
            );

            let ctx = td.ctx();
            let (rc, stdout, stderr) = dispatch(&ctx, &args(&["zte-pon-mgr", cmd]), true);
            assert_eq!(
                fs::read_to_string(&trace).unwrap(),
                "stop\n",
                "driver stop must always execute for cmd={cmd} fail={fail_mode}"
            );
            let state_path = ctx.resolve(APPLY_STATE_FILE);
            if !fail_mode.is_empty() {
                assert_ne!(rc, 0, "expected failure for cmd={cmd} fail={fail_mode}");
                assert!(stdout.is_empty(), "failed stdout must be empty");
                assert!(!stderr.is_empty(), "failed stderr must be non-empty");
                if cmd == "apply" {
                    assert_eq!(
                        fs::read_to_string(&state_path).unwrap().trim(),
                        "failed",
                        "apply failure marker must be exactly 'failed'"
                    );
                }
            } else {
                assert_eq!(rc, 0, "expected success for cmd={cmd}, stderr={stderr}");
                assert_eq!(stdout.trim(), r#"{"ok":true}"#);
                assert!(!state_path.exists(), "apply marker must be removed on ok");
            }
        }
    }
}

#[test]
fn test_apply_mode_clamp_autoload_and_hup() {
    let td = TempDir::new("apply-enabled");
    td.write("/dev/zte-pon", b"");
    td.mkdir("/sys/class/net/pon");
    td.write("/sys/class/net/pon/address", b"00:11:22:33:44:55\n");
    td.write("/tmp/zte-pon-factory", b"factory_sn=ZTEG12345678\n");
    td.write("/etc/modules.d/32-zte-npu-pon", b"npu-pon initial_mode=6\n");
    // Pretend zte-pond is running at pid 42424 in synthetic /proc
    td.write("/proc/42424/cmdline", b"/usr/sbin/zte-pond\0-c\0/etc/config/pon\0");
    // Request unsupported xgspon on hardware supporting only xgpon & 10gepon_asym -> clamps to xgpon
    td.write(
        "/etc/config/pon",
        b"config pon 'main'\n\toption enabled '1'\n\toption mode 'xgspon'\n\toption auto_calibrate '1'\n",
    );
    td.write(
        "/var/run/zte-pon-calib.state",
        b"calib_format=bin\ncalib_requested_mode=epon\n",
    );
    let cal_flag = td.path.join("cal_ran");
    td.write_exec(
        "/usr/sbin/zte-pon-calibrate",
        &format!("#!/bin/sh\necho ran > '{}'\n", cal_flag.display()),
    );
    td.write_exec(
        "/usr/sbin/zte-ponctl",
        "#!/bin/sh\ncase \"$1\" in\n status) echo '{\"driver\":{\"mode\":\"xgpon\"}}' ;;\n apply) exit 0 ;;\n *) exit 0 ;;\nesac\n",
    );
    td.write_exec("/etc/init.d/zte-pond", "#!/bin/sh\nexit 0\n");

    let ctx = td.ctx();
    let (rc, stdout, stderr) = dispatch(&ctx, &args(&["zte-pon-mgr", "apply"]), true);
    assert_eq!(rc, 0, "stderr: {stderr}");
    assert_eq!(stdout.trim(), r#"{"ok":true}"#);
    // Clamped mode persisted in UCI
    let uci = UciStore::new(&ctx);
    assert_eq!(uci.get("pon.main.mode").as_deref(), Some("xgpon"));
    // Autoload file updated to default mode 7 -> "npu-pon"
    assert_eq!(ctx.read_trimmed("/etc/modules.d/32-zte-npu-pon").as_deref(), Some("npu-pon"));
    // Auto-calibrate re-triggered because calib_requested_mode=epon != gpon
    assert!(cal_flag.exists());
    // Existing zte-pond received SIGHUP (recorded in /var/run/zte-pond.hup under sysroot)
    assert_eq!(ctx.read_trimmed("/var/run/zte-pond.hup").as_deref(), Some("42424"));
}

#[test]
fn test_sync_factory_redaction_and_non_overwrite() {
    let td = TempDir::new("sync-factory");
    td.write(
        "/tmp/zte-pon-factory",
        b"factory_model=ZTE G100S-17N3\nfactory_hw_ver=V1.0.234567890123456\nfactory_sn=ZTEG99887766\nfactory_vendor_id=ZTEG\nfactory_regid=TOP_SECRET_REGID_999\nfactory_loid=TOP_SECRET_LOID_888\n",
    );
    td.write(
        "/etc/config/pon",
        b"config pon 'main'\n\toption hardware_version 'USER_EDITED'\n",
    );
    let ctx = td.ctx();
    let (rc, stdout, stderr) = dispatch(&ctx, &args(&["zte-pon-mgr", "sync-factory"]), true);
    assert_eq!(rc, 0, "stderr: {stderr}");

    // Security redaction: plaintext regid & loid must NEVER appear in stdout or UCI!
    assert!(!stdout.contains("TOP_SECRET_REGID_999"));
    assert!(!stdout.contains("TOP_SECRET_LOID_888"));
    assert!(stdout.contains("\"regid_set\":true"));
    assert!(stdout.contains("\"loid_set\":true"));
    assert!(stdout.contains("\"sn\":\"ZTEG99887766\""));
    assert!(stdout.contains("\"equipment_id\":\"G100S-17N3\""));
    assert!(stdout.contains("\"vendor_id\":\"ZTEG\""));

    let uci = UciStore::new(&ctx);
    assert_eq!(uci.get("pon.main.serial_number").as_deref(), Some("ZTEG99887766"));
    assert_eq!(uci.get("pon.main.vendor_id").as_deref(), Some("ZTEG"));
    assert_eq!(uci.get("pon.main.equipment_id").as_deref(), Some("G100S-17N3"));
    // Never overwrote user-edited hardware_version, never backfilled regid/loid!
    assert_eq!(uci.get("pon.main.hardware_version").as_deref(), Some("USER_EDITED"));
    assert_eq!(uci.get("pon.main.registration_id"), None);
    assert_eq!(uci.get("pon.main.loid"), None);
}

#[test]
fn test_mtd_backup_param_and_calib_0600_permissions() {
    let proc_mtd = "dev:    size   erasesize  name\nmtd0: 00100000 00020000 \"u-boot\"\nmtd3: 00080000 00020000 \"parameter tags\"\nmtd5: 00040000 00020000 \"GN25L95_datas\"\n";
    assert_eq!(
        find_mtd_dev_in_proc(proc_mtd, "parameter tags").as_deref(),
        Some("/dev/mtd3")
    );
    assert_eq!(
        find_mtd_dev_in_proc(proc_mtd, "GN25L95_datas").as_deref(),
        Some("/dev/mtd5")
    );

    let td = TempDir::new("mtd-backup");
    td.write("/proc/mtd", proc_mtd.as_bytes());
    td.write("/dev/mtd3", b"TAGH0201_PARAM_PAYLOAD");
    td.write("/dev/mtd5", b"BOSA_CALIB_BINARY_DATA");
    td.write("/var/run/zte-pon-calib.state", b"calib_part_name=GN25L95_datas\n");

    let ctx = td.ctx();
    let (rc, stdout, stderr) = dispatch(&ctx, &args(&["zte-pon-mgr", "backup-param"]), true);
    assert_eq!(rc, 0, "stderr: {stderr}");
    assert_eq!(
        stdout.trim(),
        r#"{"ok":true,"path":"/tmp/zte-pon-mtd-param.bin","device":"/dev/mtd3","partition":"parameter tags"}"#
    );
    let out_param = ctx.resolve("/tmp/zte-pon-mtd-param.bin");
    assert_eq!(fs::read(&out_param).unwrap(), b"TAGH0201_PARAM_PAYLOAD");
    assert_eq!(fs::metadata(&out_param).unwrap().permissions().mode() & 0o777, 0o600);

    let (rc, stdout, stderr) = dispatch(&ctx, &args(&["zte-pon-mgr", "backup-calib"]), true);
    assert_eq!(rc, 0, "stderr: {stderr}");
    assert_eq!(
        stdout.trim(),
        r#"{"ok":true,"path":"/tmp/zte-pon-mtd-calib.bin","device":"/dev/mtd5","partition":"GN25L95_datas"}"#
    );
    let out_calib = ctx.resolve("/tmp/zte-pon-mtd-calib.bin");
    assert_eq!(fs::read(&out_calib).unwrap(), b"BOSA_CALIB_BINARY_DATA");
    assert_eq!(fs::metadata(&out_calib).unwrap().permissions().mode() & 0o777, 0o600);
}

#[test]
fn test_bind_context_full_schema_and_password_redaction() {
    let td = TempDir::new("bind-ctx");
    setup_base_router_uci(&td);
    // Add IPTV installed markers, DSA rtl8372n marker, managed tagged bridge, custom L3 iface, and wireless exclusion
    td.write_exec("/usr/sbin/zte-iptv-ctl", "#!/bin/sh\nexit 0\n");
    td.write("/usr/share/luci/menu.d/luci-app-zte-iptv.json", b"{}");
    td.mkdir("/sys/bus/mdio_bus/drivers/rtl8372n/mdio:00");
    td.mkdir("/sys/class/net/lan99/wireless");
    td.write(
        "/etc/config/zte_iptv",
        b"config iptv 'main'\n\toption enabled '1'\n\toption mode 'ipoe_bridge'\n\toption wan_dev 'pon'\n\toption vlan_id '43'\n\toption mcast_vlan '4000'\n",
    );
    let mut net_extra = fs::read_to_string(td.path.join("etc/config/network")).unwrap();
    net_extra.push_str(
        r#"
config device 'zte_pon_br_45'
	option name 'br-pon-45'
	option type 'bridge'
	list ports 'pon.45'
	list ports 'lan1.145'

config interface 'voip'
	option device 'pon.46'
	option proto 'dhcp'
	option auto '1'
"#,
    );
    td.write("/etc/config/network", net_extra.as_bytes());

    let ctx = td.ctx();
    let (rc, stdout, stderr) = dispatch(&ctx, &args(&["zte-pon-mgr", "bind-context"]), true);
    assert_eq!(rc, 0, "stderr: {stderr}");

    // CRITICAL SECURITY CHECK: WAN PPPoE password must NEVER leak into bind-context!
    assert!(!stdout.contains("SuperSecretPppoePass!99"));
    assert!(stdout.contains("\"has_password\":true"));
    assert!(stdout.contains("\"username\":\"broadband_user@isp\""));
    assert!(stdout.contains("\"ok\":true"));
    assert!(stdout.contains("\"pon_dev\":\"pon\""));
    assert!(stdout.contains("\"iptv_installed\":true"));
    assert!(stdout.contains("\"dsa_reserved_vids\":[59,60,61,62]"));
    assert!(stdout.contains("\"max_l2_bridges\":4"));
    assert!(stdout.contains("\"unmanaged_pon_bridge_count\":1"));
    assert!(stdout.contains("\"firewall_wan_zone_exists\":true"));
    assert!(stdout.contains("\"br_lan_section\":\"@device[0]\""));
    assert!(stdout.contains("\"br_lan_name\":\"br-lan\""));
    assert!(stdout.contains("\"mode\":\"tagged\",\"lan_vid\":145"));
    assert!(stdout.contains("\"tagged_bridges\":[{\"bridge\":\"br-pon-45\",\"vid\":45,\"lan_vid\":145,\"ifname\":\"lan1.145\"}]"));
    assert!(stdout.contains("\"custom_l3_ifaces\":[{\"name\":\"voip\",\"device\":\"pon.46\",\"proto\":\"dhcp\",\"firewall_zone\":\"\",\"in_firewall_wan\":false}]"));
    assert!(stdout.contains("\"wan6_exists\":true,\"wan6_bound\":true"));
    assert!(stdout.contains("\"active_pon_devs\":[\"pon.43\",\"pon.4000\"]"));
    // Wireless candidate lan99 excluded from lan_pool
    assert!(!stdout.contains("\"lan99\""));
}

#[test]
fn test_bind_wan_pppoe_conflicts_stdin_and_redaction() {
    let td = TempDir::new("bind-wan");
    setup_base_router_uci(&td);
    td.mkdir("/sys/bus/mdio_bus/drivers/rtl8372n/mdio:00");

    // Verify CR/LF injection is rejected via BindReq
    let mut bad_req = BindReq::default();
    assert!(bad_req.assign_kv("username", "foo\nbar").is_err());

    let ctx = td.ctx();
    // DSA reserved VID rejected
    let (rc, _, stderr) = dispatch(
        &ctx,
        &args(&["zte-pon-mgr", "bind-wan", "vid=60", "proto=dhcp"]),
        true,
    );
    assert_eq!(rc, 1);
    assert!(stderr.contains("硬件保留通道"));
    assert!(!stderr.starts_with("zte-pon-mgr:")); // fail_bind omits prefix!

    // Create an untagged bridge on VID 100 holding lan2 first
    let (rc, stdout, stderr) = dispatch(
        &ctx,
        &args(&[
            "zte-pon-mgr",
            "bind-bridge",
            "vid=100",
            "mode=untagged",
            "ports=lan2",
        ]),
        true,
    );
    assert_eq!(rc, 0, "stderr: {stderr}");
    assert!(stdout.contains("\"bridges\":[\"br-pon-100\"]"));

    // Binding WAN to pon.100 without detach_conflict must fail cleanly
    let (rc, _, stderr) = dispatch(
        &ctx,
        &args(&["zte-pon-mgr", "bind-wan", "dev=pon.100", "proto=dhcp"]),
        true,
    );
    assert_eq!(rc, 1);
    assert!(stderr.contains("br-pon-100"));

    // Binding WAN via --stdin with detach_conflict=1 succeeds, tears down br-pon-100, restores lan2, never logs password!
    let mut stdin_ctx = td.ctx();
    stdin_ctx.stdin_override = Some(
        "dev=pon.100\nproto=pppoe\nusername=new_user\npassword=UltraSecretNewPw#42\nbind_wan6=1\ndetach_conflict=1\n"
            .to_string(),
    );
    let (rc, stdout, stderr) = dispatch(&stdin_ctx, &args(&["zte-pon-mgr", "bind-wan", "--stdin"]), true);
    assert_eq!(rc, 0, "stderr: {stderr}");
    assert!(!stdout.contains("UltraSecretNewPw#42"));
    assert_eq!(
        stdout.trim(),
        r#"{"ok":true,"device":"pon.100","proto":"pppoe","wan6_bound":true,"detached_bridges":["br-pon-100"],"restored_ports":["lan2"]}"#
    );

    // Verify log does not contain password
    let log = stdin_ctx.read_text("/var/log/zte-pon.log").unwrap_or_default();
    assert!(!log.contains("UltraSecretNewPw#42"));
    assert!(log.contains("Bound WAN (pppoe, wan6=true) to pon.100"));

    // Verify UCI state updated cleanly
    let uci = UciStore::new(&stdin_ctx);
    assert_eq!(uci.get("network.wan.device").as_deref(), Some("pon.100"));
    assert_eq!(uci.get("network.wan.username").as_deref(), Some("new_user"));
    assert_eq!(uci.get("network.wan.password").as_deref(), Some("UltraSecretNewPw#42"));
    assert_eq!(uci.get("network.zte_pon_br_100"), None);
    let br_ports = uci.get("network.@device[0].ports").unwrap_or_default();
    assert!(br_ports.contains("lan2"), "lan2 should be restored to br-lan: {br_ports}");
}

#[test]
fn test_bind_iptv_unicast_multicast_and_conflicts() {
    let td = TempDir::new("bind-iptv");
    setup_base_router_uci(&td);
    td.write_exec("/usr/sbin/zte-iptv-ctl", "#!/bin/sh\nexit 0\n");
    td.write("/usr/share/luci/menu.d/luci-app-zte-iptv.json", b"{}");

    let ctx = td.ctx();
    let (rc, stdout, stderr) = dispatch(
        &ctx,
        &args(&["zte-pon-mgr", "bind-iptv", "role=unicast", "vid=43", "mcast_vid=4000"]),
        true,
    );
    assert_eq!(rc, 0, "stderr: {stderr}");
    assert_eq!(
        stdout.trim(),
        r#"{"ok":true,"role":"unicast","wan_dev":"pon","vlan_id":"43","mcast_vlan":"4000"}"#
    );

    // Clear mcast via mcast_vid=0
    let (rc, stdout, stderr) = dispatch(
        &ctx,
        &args(&["zte-pon-mgr", "bind-iptv", "role=unicast", "vid=43", "mcast_vid=0"]),
        true,
    );
    assert_eq!(rc, 0, "stderr: {stderr}");
    assert_eq!(
        stdout.trim(),
        r#"{"ok":true,"role":"unicast","wan_dev":"pon","vlan_id":"43","mcast_vlan":""}"#
    );

    // Enable IPTV and test active conflict with WAN (pon.41)
    {
        let mut uci = UciStore::new(&ctx);
        uci.set_opt("zte_iptv", "main", "enabled", "1");
        uci.commit("zte_iptv");
    }
    let (rc, _, stderr) = dispatch(
        &ctx,
        &args(&["zte-pon-mgr", "bind-iptv", "role=unicast", "vid=41"]),
        true,
    );
    assert_eq!(rc, 1);
    assert!(stderr.contains("正被主 WAN 拨号占用"));
}

#[test]
fn test_bind_bridge_antilockout_bvlan_mcast_and_unbind() {
    let td = TempDir::new("bind-br-bvlan");
    setup_base_router_uci(&td);
    // Add bridge-vlan filtering on br-lan
    td.write(
        "/etc/config/network",
        br#"config device
	option name 'br-lan'
	option type 'bridge'
	option vlan_filtering '1'
	list ports 'lan1'
	list ports 'lan2'

config bridge-vlan
	option device 'br-lan'
	option vlan '1'
	list ports 'lan1:u*'
	list ports 'lan2:u*'

config interface 'lan'
	option device 'br-lan.1'
	option proto 'static'
"#,
    );
    // Prepare sysfs bridge dirs so zero-fork multicast writes are verified
    td.mkdir("/sys/class/net/br-pon-85/bridge");
    td.mkdir("/sys/class/net/br-pon-85/brif/pon.4000");

    let ctx = td.ctx();
    // Anti-lockout guard: pulling BOTH lan1 and lan2 must fail!
    let (rc, _, stderr) = dispatch(
        &ctx,
        &args(&["zte-pon-mgr", "bind-bridge", "vid=85", "mode=untagged", "ports=lan1,lan2"]),
        true,
    );
    assert_eq!(rc, 1);
    assert!(stderr.contains("防锁死保护已拦截"));

    // Pull lan2 with multicast VID 4000
    let (rc, stdout, stderr) = dispatch(
        &ctx,
        &args(&[
            "zte-pon-mgr",
            "bind-bridge",
            "vid=85",
            "mcast_vid=4000",
            "mode=untagged",
            "ports=lan2",
        ]),
        true,
    );
    assert_eq!(rc, 0, "stderr: {stderr}");
    assert_eq!(
        stdout.trim(),
        r#"{"ok":true,"mode":"untagged","bridges":["br-pon-85"],"ports":["lan2"],"mcast_vid":4000,"wan_detached":false,"restored_ports":[]}"#
    );

    // Check sysfs bridge multicast controls were written directly (zero-fork)
    assert_eq!(ctx.read_trimmed("/sys/class/net/br-pon-85/bridge/multicast_snooping").as_deref(), Some("0"));
    assert_eq!(ctx.read_trimmed("/sys/class/net/br-pon-85/bridge/multicast_querier").as_deref(), Some("0"));
    assert_eq!(ctx.read_trimmed("/sys/class/net/br-pon-85/brif/pon.4000/learning").as_deref(), Some("0"));
    assert_eq!(ctx.read_trimmed("/sys/class/net/br-pon-85/brif/pon.4000/unicast_flood").as_deref(), Some("0"));

    // Verify lan2 removed from bridge-vlan and tracked in _l2br_pulled_bvlan
    let uci = UciStore::new(&ctx);
    assert_eq!(uci.get("network.@bridge-vlan[0].ports").as_deref(), Some("lan1:u*"));
    assert_eq!(
        uci.get("pon.main._l2br_pulled_bvlan").as_deref(),
        Some("@bridge-vlan[0]|lan2:u*")
    );
    assert_eq!(uci.get("network.zte_pon_m4000.learning").as_deref(), Some("0"));
    assert_eq!(uci.get("network.zte_pon_v85.isolate").as_deref(), Some("1"));

    // Unbind bridge -> restores lan2:u* to bridge-vlan AND cleans up zte_pon_m4000/v85/l2_85!
    let (rc, stdout, stderr) = dispatch(
        &ctx,
        &args(&["zte-pon-mgr", "unbind-bridge", "bridge=br-pon-85"]),
        true,
    );
    assert_eq!(rc, 0, "stderr: {stderr}");
    assert_eq!(
        stdout.trim(),
        r#"{"ok":true,"bridge":"br-pon-85","vid":85,"restored_ports":["lan2"]}"#
    );
    let uci2 = UciStore::new(&ctx);
    assert_eq!(uci2.get("network.zte_pon_br_85"), None);
    assert_eq!(uci2.get("network.zte_pon_m4000"), None);
    assert_eq!(uci2.get("network.zte_pon_v85"), None);
    assert_eq!(uci2.get("network.zte_pon_l2_85"), None);
    let bv_ports = uci2.get("network.@bridge-vlan[0].ports").unwrap_or_default();
    assert!(bv_ports.contains("lan2:u*"), "expected lan2:u* restored, got: {bv_ports}");
}

#[test]
fn test_bind_bridge_tagged_trunk_extra_vids_and_max_cap() {
    let td = TempDir::new("bind-trunk");
    setup_base_router_uci(&td);
    let ctx = td.ctx();

    // Trunk mode with primary vid=41 (conflicts with wan -> detach_wan=1) + extra_vids 42:142 & 43 + extra_lan_vids 43:143
    let (rc, stdout, stderr) = dispatch(
        &ctx,
        &args(&[
            "zte-pon-mgr",
            "bind-bridge",
            "vid=41",
            "mode=trunk",
            "lan_vid=141",
            "extra_vids=42:142,43",
            "extra_lan_vids=43:143",
            "ports=lan1",
            "detach_wan=1",
        ]),
        true,
    );
    assert_eq!(rc, 0, "stderr: {stderr}");
    assert_eq!(
        stdout.trim(),
        r#"{"ok":true,"mode":"tagged","bridges":["br-pon-41","br-pon-42","br-pon-43"],"ports":["lan1"],"mcast_vid":0,"wan_detached":true,"restored_ports":[]}"#
    );

    let uci = UciStore::new(&ctx);
    assert_eq!(uci.get("network.wan.auto").as_deref(), Some("0"));
    assert_eq!(uci.get("network.wan6.auto").as_deref(), Some("0"));
    assert_eq!(uci.get("network.zte_pon_lt_lan1_141.vid").as_deref(), Some("141"));
    assert_eq!(uci.get("network.zte_pon_lt_lan1_142.vid").as_deref(), Some("142"));
    assert_eq!(uci.get("network.zte_pon_lt_lan1_143.vid").as_deref(), Some("143"));

    // Adding 2 more bridges would reach 5 > MAX_L2_PON_BRIDGES(4) -> rejected!
    let (rc, _, stderr) = dispatch(
        &ctx,
        &args(&[
            "zte-pon-mgr",
            "bind-bridge",
            "vid=44",
            "mode=tagged",
            "extra_vids=45",
            "ports=lan1",
        ]),
        true,
    );
    assert_eq!(rc, 1);
    assert!(stderr.contains("最多同时支持 4 个硬件加速实例"));
}

#[test]
fn test_mgr_lock_stale_pid_and_live_contention() {
    let td = TempDir::new("lock");
    let ctx = td.ctx();

    // Seed stale lock with invalid PID -> auto-recovered
    let lock_dir = ctx.resolve(MGR_LOCK_DIR);
    fs::create_dir_all(&lock_dir).unwrap();
    fs::write(lock_dir.join("pid"), b"not-a-pid\n").unwrap();
    {
        let _guard = MgrLock::acquire(&ctx).expect("should recover stale lock");
        assert!(lock_dir.join("pid").is_file());
        // Live contention while held by current PID
        let err = MgrLock::acquire(&ctx).err().expect("must fail while held");
        assert!(err.contains("another zte-pon-mgr operation is currently running"));
    }
    assert!(!lock_dir.exists(), "lock must be released on Drop");
}

#[test]
fn test_cli_argv0_delegation_bind_req_cleanup_and_usage() {
    assert_eq!(
        strip_argv0(&args(&["/usr/sbin/zte-pon-mgr", "capabilities"])),
        &args(&["capabilities"])[..]
    );
    assert_eq!(strip_argv0(&args(&["zte-pon-mgr"])), &args(&[])[..]);
    assert_eq!(
        strip_argv0(&args(&["capabilities"])),
        &args(&["capabilities"])[..]
    );

    let td = TempDir::new("cli-misc");
    td.write("/dev/zte-pon", b"");
    td.mkdir("/sys/class/net/pon");
    td.write_exec("/usr/sbin/zte-ponctl", "#!/bin/sh\necho \"ponctl:$*\"\n");
    td.write_exec(
        "/usr/sbin/zte-pon-debug",
        &format!(
            "#!/bin/sh\ncase \"$1\" in\n collect) echo '/tmp/zte-pon-debug.tar.gz' ;;\n summary) echo 'DBG_SUMMARY' ;;\n regs) echo 'DBG_REGS' ;;\nesac\n"
        ),
    );
    td.write("/tmp/zte-pon-debug.tar.gz", b"FAKE_TGZ");

    let ctx = td.ctx();
    // Default subcommand when empty -> `status` -> `ponctl dump`
    let (rc, stdout, _) = dispatch(&ctx, &args(&["zte-pon-mgr"]), true);
    assert_eq!(rc, 0);
    assert_eq!(stdout.trim(), "ponctl:dump");

    // Check delegations
    for (sub, expected) in [
        ("capture-omci", "ponctl:omci-dump"),
        ("capture-omci-json", "ponctl:omci-dump --json"),
        ("l2br", "ponctl:l2br"),
        ("l2br-json", "ponctl:l2br-json"),
        ("fttr-status", "ponctl:fttr-status"),
        ("factory", "ponctl:factory"),
        ("ddm", "ponctl:ddm"),
        ("i2c", "ponctl:ddm"),
        ("datapath", "ponctl:datapath"),
        ("gemport", "ponctl:datapath"),
        ("mib", "ponctl:mib-dump"),
    ] {
        let (rc, stdout, _) = dispatch(&ctx, &args(&["zte-pon-mgr", sub]), true);
        assert_eq!(rc, 0);
        assert_eq!(stdout.trim(), expected);
    }

    // register & calibrate
    let (rc, stdout, _) = dispatch(&ctx, &args(&["zte-pon-mgr", "register"]), true);
    assert_eq!(rc, 0);
    assert_eq!(stdout.trim(), r#"{"ok":true}"#);

    let (rc, stdout, _) = dispatch(&ctx, &args(&["zte-pon-mgr", "calibrate"]), true);
    assert_eq!(rc, 0);
    assert_eq!(stdout.trim(), r#"{"ok":true}"#);

    // collect-debug enforces 0600 permissions
    let (rc, stdout, stderr) = dispatch(&ctx, &args(&["zte-pon-mgr", "collect-debug"]), true);
    assert_eq!(rc, 0, "stderr: {stderr}");
    assert_eq!(
        stdout.trim(),
        r#"{"ok":true,"path":"/tmp/zte-pon-debug.tar.gz","filename":"zte-pon-debug.tar.gz"}"#
    );
    assert_eq!(
        fs::metadata(ctx.resolve("/tmp/zte-pon-debug.tar.gz"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    // hw-regs combines summary + header + regs
    let (rc, stdout, _) = dispatch(&ctx, &args(&["zte-pon-mgr", "hw-regs"]), true);
    assert_eq!(rc, 0);
    assert!(stdout.contains("DBG_SUMMARY"));
    assert!(stdout.contains("=== [4] ZX279133 PON / NPU Hardware Registers ==="));
    assert!(stdout.contains("DBG_REGS"));

    // events fails cleanly when socket absent
    let (rc, _, stderr) = dispatch(&ctx, &args(&["zte-pon-mgr", "events"]), true);
    assert_eq!(rc, 1);
    assert!(stderr.contains("zte-pond 事件服务不可用"));

    // Failed bind-wan reading /tmp/.zte-pon-bind.req MUST still delete req file so secrets never linger!
    let req_path = ctx.resolve(BIND_REQ_FILE);
    td.write(BIND_REQ_FILE, b"vid=99999\npassword=LeakedIfNotDeleted\n");
    assert!(req_path.exists());
    let (rc, _, _) = dispatch(&ctx, &args(&["zte-pon-mgr", "bind-wan"]), true);
    assert_eq!(rc, 1);
    assert!(!req_path.exists(), "BIND_REQ_FILE must be deleted on error");

    // Symlink at BIND_REQ_FILE must NOT be read (symlink attack protection!)
    let secret_file = td.write("/etc/shadow_mock", b"vid=41\nproto=dhcp\n");
    symlink(&secret_file, &req_path).unwrap();
    let (rc, _, stderr) = dispatch(&ctx, &args(&["zte-pon-mgr", "bind-wan"]), true);
    assert_eq!(rc, 1);
    assert!(stderr.contains("未指定要绑定 WAN 的 PON 接口"));
    assert!(Path::new(&secret_file).exists());

    // Unknown command prints Usage and exits 1
    let (rc, _, stderr) = dispatch(&ctx, &args(&["zte-pon-mgr", "nonexistent-cmd"]), true);
    assert_eq!(rc, 1);
    assert!(stderr.starts_with("Usage: zte-pon-mgr {"));
}

#[test]
fn test_bridge_edit_port_swap_and_wan_keep_password_auto_v6() {
    let td = TempDir::new("swap-and-v6");
    setup_base_router_uci(&td);
    let ctx = td.ctx();

    // 1) Bind bridge VID 200 on lan2, then edit VID 200 to lan3 -> lan2 must be restored automatically!
    let (rc, _, stderr) = dispatch(
        &ctx,
        &args(&["zte-pon-mgr", "bind-bridge", "vid=200", "mode=untagged", "ports=lan2"]),
        true,
    );
    assert_eq!(rc, 0, "stderr: {stderr}");
    let (rc, stdout, stderr) = dispatch(
        &ctx,
        &args(&["zte-pon-mgr", "bind-bridge", "vid=200", "mode=untagged", "ports=lan3"]),
        true,
    );
    assert_eq!(rc, 0, "stderr: {stderr}");
    assert!(
        stdout.contains("\"restored_ports\":[\"lan2\"]"),
        "expected lan2 restored on port swap, got: {stdout}"
    );
    let uci = UciStore::new(&ctx);
    let br_ports = uci.get("network.@device[0].ports").unwrap_or_default();
    assert!(br_ports.contains("lan2"));
    assert!(!br_ports.contains("lan3"));

    // 2) bind-wan with keep_password=1 preserves existing password & bind_wan6=auto sets ipv6='auto', wan6.auto='0'
    let (rc, stdout, stderr) = dispatch(
        &ctx,
        &args(&[
            "zte-pon-mgr",
            "bind-wan",
            "vid=41",
            "proto=pppoe",
            "username=kept_user",
            "keep_password=1",
            "bind_wan6=auto",
        ]),
        true,
    );
    assert_eq!(rc, 0, "stderr: {stderr}");
    assert!(stdout.contains("\"wan6_bound\":false"));
    let uci2 = UciStore::new(&ctx);
    assert_eq!(uci2.get("network.wan.password").as_deref(), Some("SuperSecretPppoePass!99"));
    assert_eq!(uci2.get("network.wan.ipv6").as_deref(), Some("auto"));
    assert_eq!(uci2.get("network.wan6.auto").as_deref(), Some("0"));

    // 3) bind-wan with keep_password=0 and empty password must fail
    let (rc, _, stderr) = dispatch(
        &ctx,
        &args(&[
            "zte-pon-mgr",
            "bind-wan",
            "vid=41",
            "proto=pppoe",
            "username=kept_user",
            "keep_password=0",
        ]),
        true,
    );
    assert_eq!(rc, 1);
    assert!(stderr.contains("请输入宽带密码"));

    // 4) bind-wan proto=dhcp bare untagged clears username/password/ipv6
    let (rc, stdout, stderr) = dispatch(
        &ctx,
        &args(&["zte-pon-mgr", "bind-wan", "vid=untagged", "proto=dhcp", "bind_wan6=auto"]),
        true,
    );
    assert_eq!(rc, 0, "stderr: {stderr}");
    assert!(stdout.contains("\"device\":\"pon\""));
    assert!(stdout.contains("\"wan6_bound\":true"));
    let uci3 = UciStore::new(&ctx);
    assert_eq!(uci3.get("network.wan.username"), None);
    assert_eq!(uci3.get("network.wan.password"), None);
    assert_eq!(uci3.get("network.wan.ipv6"), None);
    assert_eq!(uci3.get("network.wan6.auto").as_deref(), Some("1"));
}

#[test]
fn test_events_with_unix_socket() {
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    let td = TempDir::new("events-sock");
    td.mkdir("/var/run");
    let sock_path = td.path.join("var/run/zte-pond.sock");
    // Dispatch checks the socket type, then runs pondctl. Use a real socket
    // without binding a listening address on the offline test host.
    let (socket, _peer) = UnixStream::pair().expect("create socket pair");
    symlink(format!("/dev/fd/{}", socket.as_raw_fd()), &sock_path).expect("link fixture socket");
    td.write_exec(
        "/usr/bin/zte-pondctl",
        "#!/bin/sh\necho \"[{\\\"sequence\\\":1,\\\"args\\\":\\\"$*\\\"}]\"\n",
    );
    let ctx = td.ctx();
    let (rc, stdout, stderr) = dispatch(&ctx, &args(&["zte-pon-mgr", "events"]), true);
    assert_eq!(rc, 0, "stderr: {stderr}");
    assert!(stdout.contains("events --after 0"));
}

#[test]
fn n6_preserves_symmetric_modes_even_before_first_calibration() {
    use crate::hardware::{clamp_supported_pon_mode, has_symmetric_10g_optics, needs_calibration};
    let td = TempDir::new("n6-modes");
    let ctx = td.ctx();
    let uci = UciStore::new(&ctx);
    assert!(!has_symmetric_10g_optics(&ctx, &uci));
    td.write("/var/run/zte-pon-calib.state", b"calib_chip=GN28L96\n");
    assert!(has_symmetric_10g_optics(&ctx, &uci));
    td.write("/var/run/zte-pon-calib.state", b"");
    td.write(
        "/proc/device-tree/compatible",
        b"zte,g100p-17n6\0zte,zx279133\0",
    );
    assert!(has_symmetric_10g_optics(&ctx, &uci));
    for (alias, expected) in [
        ("10g-epon", "10gepon_sym"),
        ("4", "10gepon_sym"),
        ("xgs-pon", "xgspon"),
    ] {
        assert_eq!(clamp_supported_pon_mode(&ctx, &uci, alias), expected);
    }
    for mode in [
        "epon",
        "10gepon_asym",
        "10gepon_sym",
        "gpon",
        "xgpon",
        "xgspon",
    ] {
        let state = format!("calib_status=applied\ncalib_chip=GN28L96\ncalib_format=bin\ncalib_requested_mode={mode}\n");
        for requested in [
            "epon",
            "10gepon_asym",
            "10gepon_sym",
            "gpon",
            "xgpon",
            "xgspon",
        ] {
            assert_eq!(
                needs_calibration(&state, requested, true),
                mode != requested
            );
        }
        assert!(needs_calibration(
            &state.replace("applied", "failed"),
            mode,
            true
        ));
        assert!(needs_calibration(
            &state.replace("GN28L96", "GN28L95"),
            mode,
            true
        ));
    }
}

#[test]
fn sync_factory_never_persists_device_id_or_overwrites_uci() {
    use crate::hardware::sync_factory_defaults;
    let td = TempDir::new("factory-sn");
    let ctx = td.ctx();
    let mut uci = UciStore::new(&ctx);
    td.write("/tmp/zte-pon-factory", b"factory_sn=TEST123456789ABCD\n");
    let err = sync_factory_defaults(&ctx, &mut uci, false).unwrap_err();
    assert!(err.contains("光猫管理 -> 光猫配置 -> 基础接入与认证"));
    assert!(err.contains("12") && err.contains("16") && !err.contains("TEST"));
    assert_eq!(uci.get("pon.main.serial_number"), None);
    td.write(
        "/tmp/zte-pon-factory",
        b"factory_sn=TEST123456789ABCD\nfactory_vendor_id=MOCK\nfactory_vssn=89ABCDEF\n",
    );
    sync_factory_defaults(&ctx, &mut uci, false).unwrap();
    assert_eq!(
        uci.get("pon.main.serial_number").as_deref(),
        Some("MOCK89ABCDEF")
    );
    td.write("/tmp/zte-pon-factory", b"factory_sn_invalid=1\n");
    sync_factory_defaults(&ctx, &mut uci, false).unwrap();
    assert_eq!(
        uci.get("pon.main.serial_number").as_deref(),
        Some("MOCK89ABCDEF")
    );
}

#[test]
fn n6_apply_forces_mode_change_and_stops_on_missing_calibration() {
    let td = TempDir::new("n6-apply");
    let ctx = td.ctx();
    td.write("/dev/zte-pon", b"");
    td.write(
        "/proc/device-tree/compatible",
        b"zte,g100p-17n6\0zte,zx279133\0",
    );
    td.write(
        "/etc/config/pon",
        b"config pon 'main'\n option mode 'xgspon'\n option enabled '1'\n",
    );
    td.write(
        "/var/run/zte-pon-calib.state",
        b"calib_status=applied\ncalib_chip=GN28L96\ncalib_format=bin\ncalib_requested_mode=xgpon\n",
    );
    let stop = td.path.join("stop");
    let flags = td.path.join("flags");
    td.write_exec(
        "/usr/sbin/zte-ponctl",
        &format!(
            "#!/bin/sh\ncase \"$1\" in stop) echo stop > '{}' ;; esac\nexit 0\n",
            stop.display()
        ),
    );
    td.write_exec(
        "/usr/sbin/zte-pon-calibrate",
        &format!("#!/bin/sh\necho \"$*\" > '{}'\nexit 1\n", flags.display()),
    );
    let (rc, _, err) = dispatch(&ctx, &args(&["zte-pon-mgr", "apply"]), true);
    assert_ne!(rc, 0);
    assert!(err.contains("xgspon"), "{err}");
    assert_eq!(fs::read_to_string(&flags).unwrap().trim(), "--force");
    assert!(stop.exists());
    assert_eq!(
        UciStore::new(&ctx).get("pon.main.mode").as_deref(),
        Some("xgspon")
    );
}

#[test]
fn n6_rejects_unsupported_mode_without_rewriting_uci() {
    let td = TempDir::new("n6-no-profile");
    let ctx = td.ctx();
    td.write("/dev/zte-pon", b"");
    td.write("/proc/device-tree/compatible", b"zte,g100p-17n6\0zte,zx279133\0");
    for mode in ["gpon", "10gepon_asym", "epon"] {
        let config = format!("config pon 'main'\n option mode '{mode}'\n option enabled '1'\n");
        td.write("/etc/config/pon", config.as_bytes());
        let (rc, _, err) = dispatch(&ctx, &args(&["zte-pon-mgr", "apply"]), true);
        assert_ne!(rc, 0);
        assert!(err.contains("校准数据"), "{err}");
        assert_eq!(UciStore::new(&ctx).get("pon.main.mode").as_deref(), Some(mode));
    }
}
