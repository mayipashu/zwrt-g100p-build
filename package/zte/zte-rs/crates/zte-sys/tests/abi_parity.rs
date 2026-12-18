// SPDX-License-Identifier: GPL-2.0-only
//! Exhaustive C-vs-Rust ABI parity verification for zte-sys on aarch64 Linux.
//!
//! Verifies EVERY struct `sizeof`, `alignof`, EVERY field `offsetof`, EVERY ioctl
//! request number, and EVERY ABI constant across:
//!   1. `include/uapi/linux/zte_npu_ctl.h` (+ patch 768 `ZTE_NPU_FLOW_F_STAT_SHARED`)
//!   2. `include/uapi/linux/zte_pon.h`
//!   3. `package/zte/zte-pon-tools/src/zte_pon_shm.h`
//!   4. `package/zte/zx-sec-ctl/src/zx279133_sec.h`
//!   5. `zte_sys::libc_ffi` (aarch64 Linux glibc + OpenWrt musl headers)
//!
//! Also runs a live bidirectional C11 <-> Rust SeqLock mmap interoperability test
//! for `struct zte_pon_shm` and verifies compile-time `_Static_assert` parity
//! directly against `aarch64-openwrt-linux-musl-gcc` when `$STAGING_DIR` is set.

use std::collections::BTreeMap;
use std::env;
use std::fmt::Write as _;
use std::fs;
use std::mem::{align_of, offset_of, size_of};
use std::path::{Path, PathBuf};
use std::process::Command;

use zte_sys::libc_ffi;
use zte_sys::uapi_npu;
use zte_sys::uapi_pon;
use zte_sys::uapi_sec;
use zte_sys::uapi_shm;

#[derive(Clone)]
struct Expectation {
    key: String,
    c_expr: String,
    rust_val: u64,
    signed: bool,
}

#[derive(Default)]
struct ParitySpec {
    items: Vec<Expectation>,
}

impl ParitySpec {
    fn push_u64(&mut self, key: impl Into<String>, c_expr: impl Into<String>, rust_val: u64) {
        self.items.push(Expectation {
            key: key.into(),
            c_expr: c_expr.into(),
            rust_val,
            signed: false,
        });
    }

    fn push_i64(&mut self, key: impl Into<String>, c_expr: impl Into<String>, rust_val: i64) {
        self.items.push(Expectation {
            key: key.into(),
            c_expr: c_expr.into(),
            rust_val: rust_val as u64,
            signed: true,
        });
    }

    fn emit_c_prints(&self) -> String {
        let mut s = String::with_capacity(self.items.len() * 96);
        for item in &self.items {
            if item.signed {
                let _ = writeln!(
                    s,
                    "    printf(\"{}=%lld\\n\", (long long)({}));",
                    item.key, item.c_expr
                );
            } else {
                let _ = writeln!(
                    s,
                    "    printf(\"{}=%llu\\n\", (unsigned long long)({}));",
                    item.key, item.c_expr
                );
            }
        }
        s
    }

    fn emit_static_asserts(&self) -> String {
        let mut s = String::with_capacity(self.items.len() * 110);
        for item in &self.items {
            if item.signed {
                let _ = writeln!(
                    s,
                    "_Static_assert((long long)({}) == {}LL, \"ABI mismatch: {}\");",
                    item.c_expr, item.rust_val as i64, item.key
                );
            } else {
                let _ = writeln!(
                    s,
                    "_Static_assert((unsigned long long)({}) == {}ULL, \"ABI mismatch: {}\");",
                    item.c_expr, item.rust_val, item.key
                );
            }
        }
        s
    }

    fn assert_matches(&self, c_map: &BTreeMap<String, String>) {
        let mut mismatches = Vec::new();
        for item in &self.items {
            match c_map.get(&item.key) {
                None => mismatches.push(format!("MISSING from C probe output: {}", item.key)),
                Some(raw) => {
                    if item.signed {
                        let c_val: i64 = raw.parse().unwrap_or_else(|e| {
                            panic!("Failed to parse C i64 for {}='{}': {}", item.key, raw, e)
                        });
                        let r_val = item.rust_val as i64;
                        if c_val != r_val {
                            mismatches.push(format!(
                                "MISMATCH {}: C={} (0x{:x}) != Rust={} (0x{:x})",
                                item.key, c_val, c_val, r_val, r_val
                            ));
                        }
                    } else {
                        let c_val: u64 = raw.parse().unwrap_or_else(|e| {
                            panic!("Failed to parse C u64 for {}='{}': {}", item.key, raw, e)
                        });
                        if c_val != item.rust_val {
                            mismatches.push(format!(
                                "MISMATCH {}: C={} (0x{:x}) != Rust={} (0x{:x})",
                                item.key, c_val, c_val, item.rust_val, item.rust_val
                            ));
                        }
                    }
                }
            }
        }
        assert!(
            mismatches.is_empty(),
            "Found {} ABI mismatch(es):\n{}",
            mismatches.len(),
            mismatches.join("\n")
        );
    }
}

macro_rules! check_struct {
    ($spec:expr, $rust_ty:ty, $c_ty:expr, [ $( $field:ident $( => $c_field:expr )? ),* $(,)? ]) => {{
        let c_ty = $c_ty;
        $spec.push_u64(
            format!("sizeof({})", c_ty),
            format!("sizeof({})", c_ty),
            size_of::<$rust_ty>() as u64,
        );
        $spec.push_u64(
            format!("alignof({})", c_ty),
            format!("_Alignof({})", c_ty),
            align_of::<$rust_ty>() as u64,
        );
        $(
            {
                let c_name = check_struct!(@cname $field $(, $c_field)?);
                $spec.push_u64(
                    format!("offsetof({}.{})", c_ty, c_name),
                    format!("offsetof({}, {})", c_ty, c_name),
                    offset_of!($rust_ty, $field) as u64,
                );
            }
        )*
    }};
    (@cname $field:ident) => { stringify!($field) };
    (@cname $field:ident, $c_field:expr) => { $c_field };
}

macro_rules! check_u64 {
    ($spec:expr, $name:expr, $rust_val:expr) => {
        $spec.push_u64($name, $name, ($rust_val) as u64);
    };
}

macro_rules! check_i64 {
    ($spec:expr, $name:expr, $rust_val:expr) => {
        $spec.push_i64($name, $name, ($rust_val) as i64);
    };
}

fn repo_root() -> PathBuf {
    // CARGO_MANIFEST_DIR = <repo>/package/zte/zte-rs/crates/zte-sys
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .expect("could not locate repo root from CARGO_MANIFEST_DIR")
        .to_path_buf()
}

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = env::temp_dir().join(format!(
        "zte-abi-parity-{}-{}-{}",
        tag,
        std::process::id(),
        zte_sys::libc_ffi::monotonic_ns()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

/// Extract a newly added file `+++ b/<target_rel>` from a unified diff patch.
fn extract_new_file_from_patch(patch_path: &Path, target_rel: &str) -> String {
    let content = fs::read_to_string(patch_path)
        .unwrap_or_else(|e| panic!("failed to read patch {}: {}", patch_path.display(), e));
    let marker = format!("+++ b/{}", target_rel);
    let mut out = String::new();
    let mut in_file = false;
    for line in content.split_inclusive('\n') {
        if line.starts_with("+++ b/") {
            in_file = line.trim_end() == marker;
            continue;
        }
        if in_file {
            if line.starts_with("--- ") || line.starts_with("diff --git") {
                break;
            }
            if line.starts_with("@@") {
                continue;
            }
            if let Some(rest) = line.strip_prefix('+') {
                out.push_str(rest);
            }
        }
    }
    assert!(
        !out.is_empty(),
        "failed to extract {} from {}",
        target_rel,
        patch_path.display()
    );
    out
}

/// Prepare an include directory containing `linux/zte_npu_ctl.h` (including
/// patch 768 `ZTE_NPU_FLOW_F_STAT_SHARED`) and `linux/zte_pon.h`, verifying
/// parity against `/tmp/zte-uapi-extract/linux/` and the VM kernel build tree
/// whenever present.
fn prepare_uapi_headers(tmp_root: &Path) -> PathBuf {
    let repo = repo_root();
    let inc_root = tmp_root.join("uapi_inc");
    let linux_dir = inc_root.join("linux");
    fs::create_dir_all(&linux_dir).expect("create uapi_inc/linux");

    let patch_npu = repo.join("target/linux/zte/patches-7.3/425-net-zx279133-ctl-ioctl.patch");
    let patch_pon = repo.join("target/linux/zte/patches-7.3/420-net-zx279133-pon.patch");

    let npu_base = extract_new_file_from_patch(&patch_npu, "include/uapi/linux/zte_npu_ctl.h");
    let pon_hdr = extract_new_file_from_patch(&patch_pon, "include/uapi/linux/zte_pon.h");

    // Verify patch 425 defines ZTE_NPU_FLOW_F_STAT_SHARED (1U << 5)
    assert!(
        npu_base.contains("#define ZTE_NPU_FLOW_F_STAT_SHARED\t(1U << 5)"),
        "patch 425 missing expected ZTE_NPU_FLOW_F_STAT_SHARED definition"
    );

    // Cross-check against /tmp/zte-uapi-extract/linux if present
    let ext_npu = Path::new("/tmp/zte-uapi-extract/linux/zte_npu_ctl.h");
    let ext_pon = Path::new("/tmp/zte-uapi-extract/linux/zte_pon.h");
    if ext_npu.exists() {
        let disk = fs::read_to_string(ext_npu).expect("read /tmp/zte-uapi-extract/linux/zte_npu_ctl.h");
        assert!(
            disk == npu_base || disk.contains("ZTE_NPU_FLOW_F_STAT_SHARED"),
            "/tmp/zte-uapi-extract/linux/zte_npu_ctl.h diverged from patch 425"
        );
    }
    if ext_pon.exists() {
        let disk = fs::read_to_string(ext_pon).expect("read /tmp/zte-uapi-extract/linux/zte_pon.h");
        assert_eq!(
            disk, pon_hdr,
            "/tmp/zte-uapi-extract/linux/zte_pon.h diverged from patch 420"
        );
    }

    // Cross-check against VM Linux 7.3.8 build tree if present
    if let Ok(home) = env::var("HOME") {
        let vm_uapi = Path::new(&home)
            .join("build/iStoreOS-G100S-17N3/build_dir/target-aarch64_cortex-a53_musl/linux-zte_zx279133/linux-7.3.8/include/uapi/linux");
        let vm_npu = vm_uapi.join("zte_npu_ctl.h");
        let vm_pon = vm_uapi.join("zte_pon.h");
        if vm_npu.exists() {
            let disk = fs::read_to_string(&vm_npu).expect("read VM zte_npu_ctl.h");
            assert!(
                disk == npu_base || disk.contains("ZTE_NPU_FLOW_F_STAT_SHARED"),
                "VM kernel zte_npu_ctl.h diverged from patch 425"
            );
        }
        if vm_pon.exists() {
            let disk = fs::read_to_string(&vm_pon).expect("read VM zte_pon.h");
            assert_eq!(disk, pon_hdr, "VM kernel zte_pon.h diverged from patch 420");
        }
    }

    // Apply patch 768's ZTE_NPU_FLOW_F_STAT_SHARED hunk into our staged zte_npu_ctl.h
    let anchor = "#define ZTE_NPU_FLOW_F_POLICE_SET\t(1U << 4)\n";
    let npu_patched = if npu_base.contains("ZTE_NPU_FLOW_F_STAT_SHARED") {
        npu_base
    } else {
        assert!(
            npu_base.contains(anchor),
            "anchor ZTE_NPU_FLOW_F_POLICE_SET not found in zte_npu_ctl.h"
        );
        npu_base.replacen(
            anchor,
            "#define ZTE_NPU_FLOW_F_POLICE_SET\t(1U << 4)\n#define ZTE_NPU_FLOW_F_STAT_SHARED\t(1U << 5)\n",
            1,
        )
    };

    // Include only the additive UAPI hunk; never mirror its definitions in test code.
    let wan_patch = fs::read_to_string(repo.join(
        "target/linux/zte/patches-7.3/749-net-zx279133-dual-wan-binding-and-offload-summary.patch"
    )).expect("read WAN binding patch");
    let uapi = wan_patch.split_once("+++ b/include/uapi/linux/zte_npu_ctl.h\n")
        .expect("missing WAN UAPI hunk").1.split("\n--- a/").next().unwrap();
    let additions: String = uapi.lines().filter_map(|line| line.strip_prefix('+'))
        .map(|line| format!("{line}\n")).collect();
    let end = "#endif /* _UAPI_LINUX_ZTE_NPU_CTL_H */";
    assert!(npu_patched.contains(end) && additions.contains("ZTE_NPU_CTL_IOC_WAN_BINDING"));
    let npu_patched = npu_patched.replacen(end, &format!("{additions}{end}"), 1);
    if let Some(staged) = env::var_os("ZWRT_KERNEL_UAPI") {
        let installed = fs::read_to_string(PathBuf::from(staged).join("linux/zte_npu_ctl.h"))
            .expect("read explicitly supplied Linux UAPI");
        assert_eq!(installed, npu_patched, "built WAN UAPI differs from patch series");
    }
    fs::write(linux_dir.join("zte_npu_ctl.h"), npu_patched).expect("write zte_npu_ctl.h");
    fs::write(linux_dir.join("zte_pon.h"), pon_hdr).expect("write zte_pon.h");
    inc_root
}

fn compile_and_run_c(
    compiler: &str,
    src_path: &Path,
    bin_path: &Path,
    include_dirs: &[&Path],
) -> BTreeMap<String, String> {
    let mut cmd = Command::new(compiler);
    cmd.arg("-std=gnu11")
        .arg("-Wall")
        .arg("-Wextra")
        .arg("-Werror");
    for inc in include_dirs {
        cmd.arg("-I").arg(inc);
    }
    cmd.arg(src_path).arg("-o").arg(bin_path);
    let out = cmd
        .output()
        .unwrap_or_else(|e| panic!("failed to invoke {}: {}", compiler, e));
    assert!(
        out.status.success(),
        "{} failed compiling {}:\nstdout:\n{}\nstderr:\n{}",
        compiler,
        src_path.display(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let run = Command::new(bin_path)
        .output()
        .unwrap_or_else(|e| panic!("failed to execute {}: {}", bin_path.display(), e));
    assert!(
        run.status.success(),
        "C probe {} exited with {:?}:\nstderr:\n{}",
        bin_path.display(),
        run.status,
        String::from_utf8_lossy(&run.stderr)
    );

    let stdout = String::from_utf8(run.stdout).expect("UTF-8 probe output");
    let mut map = BTreeMap::new();
    for line in stdout.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        }
    }
    map
}

fn build_uapi_spec() -> ParitySpec {
    let mut s = ParitySpec::default();

    // =========================================================================
    // 1. linux/zte_npu_ctl.h (+ patch 768 ZTE_NPU_FLOW_F_STAT_SHARED)
    // =========================================================================
    check_u64!(s, "ZTE_NPU_CTL_VERSION", uapi_npu::ZTE_NPU_CTL_VERSION);
    check_u64!(s, "ZTE_NPU_CTL_MAX_CLIENTS", uapi_npu::ZTE_NPU_CTL_MAX_CLIENTS);
    check_u64!(s, "ZTE_NPU_CTL_MAX_FLOWS_BATCH", uapi_npu::ZTE_NPU_CTL_MAX_FLOWS_BATCH);
    check_u64!(s, "ZTE_NPU_QOS_MAX_SHAPERS", uapi_npu::ZTE_NPU_QOS_MAX_SHAPERS);
    check_u64!(s, "ZTE_NPU_QOS_MAX_SCHEDS", uapi_npu::ZTE_NPU_QOS_MAX_SCHEDS);
    check_u64!(s, "ZTE_NPU_WAN_MAX_PORTS", uapi_npu::ZTE_NPU_WAN_MAX_PORTS);
    check_u64!(s, "ZTE_NPU_SQM_MAX_WL_BATCH", uapi_npu::ZTE_NPU_SQM_MAX_WL_BATCH);
    check_u64!(s, "ZTE_NPU_SQM_MAX_APPHIT_BATCH", uapi_npu::ZTE_NPU_SQM_MAX_APPHIT_BATCH);
    check_u64!(s, "ZTE_NPU_SQM_MAX_FCAP_BATCH", uapi_npu::ZTE_NPU_SQM_MAX_FCAP_BATCH);
    check_u64!(s, "ZTE_NPU_SQM_MAX_CLIENT_BATCH", uapi_npu::ZTE_NPU_SQM_MAX_CLIENT_BATCH);
    check_u64!(s, "ZTE_NPU_SQM_MAX_PORT_BATCH", uapi_npu::ZTE_NPU_SQM_MAX_PORT_BATCH);
    check_u64!(s, "ZTE_NPU_SQM_MAX_MAC_BATCH", uapi_npu::ZTE_NPU_SQM_MAX_MAC_BATCH);
    check_u64!(s, "ZTE_NPU_SQM_MAC_TOP_APPS", uapi_npu::ZTE_NPU_SQM_MAC_TOP_APPS);
    check_u64!(s, "ZTE_NPU_SQM_MAC_SLOTS_48", uapi_npu::ZTE_NPU_SQM_MAC_SLOTS_48);
    check_u64!(s, "ZTE_NPU_SQM_MAX_MPOL_BATCH", uapi_npu::ZTE_NPU_SQM_MAX_MPOL_BATCH);
    check_u64!(s, "ZTE_NPU_SQM_RULE_APPS_MAX", uapi_npu::ZTE_NPU_SQM_RULE_APPS_MAX);
    check_u64!(s, "ZTE_NPU_SQM_MAX_AUDIT_BATCH", uapi_npu::ZTE_NPU_SQM_MAX_AUDIT_BATCH);
    check_u64!(s, "ZTE_NPU_SQM_MAX_CMD_BYTES", uapi_npu::ZTE_NPU_SQM_MAX_CMD_BYTES);

    check_u64!(s, "ZTE_NPU_FLOW_F_UPSTREAM", uapi_npu::ZTE_NPU_FLOW_F_UPSTREAM);
    check_u64!(s, "ZTE_NPU_FLOW_F_LAN_ROUTED", uapi_npu::ZTE_NPU_FLOW_F_LAN_ROUTED);
    check_u64!(s, "ZTE_NPU_FLOW_F_IN_DDR", uapi_npu::ZTE_NPU_FLOW_F_IN_DDR);
    check_u64!(s, "ZTE_NPU_FLOW_F_HAS_STAT", uapi_npu::ZTE_NPU_FLOW_F_HAS_STAT);
    check_u64!(s, "ZTE_NPU_FLOW_F_POLICE_SET", uapi_npu::ZTE_NPU_FLOW_F_POLICE_SET);
    check_u64!(s, "ZTE_NPU_FLOW_F_STAT_SHARED", uapi_npu::ZTE_NPU_FLOW_F_STAT_SHARED);

    check_u64!(s, "ZTE_NPU_QOS_F_SQM_ENABLED", uapi_npu::ZTE_NPU_QOS_F_SQM_ENABLED);
    check_u64!(s, "ZTE_NPU_QOS_F_POLICE_ENABLED", uapi_npu::ZTE_NPU_QOS_F_POLICE_ENABLED);
    check_u64!(s, "ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED", uapi_npu::ZTE_NPU_QOS_F_MAC_LIMIT_ENABLED);
    check_u64!(s, "ZTE_NPU_QOS_F_NAT66_ENABLED", uapi_npu::ZTE_NPU_QOS_F_NAT66_ENABLED);
    check_u64!(s, "ZTE_NPU_QOS_F_4IN6_PPPOE_ENABLED", uapi_npu::ZTE_NPU_QOS_F_4IN6_PPPOE_ENABLED);
    check_u64!(s, "ZTE_NPU_QOS_F_QUEUE_SPLIT", uapi_npu::ZTE_NPU_QOS_F_QUEUE_SPLIT);
    check_u64!(s, "ZTE_NPU_QOS_F_ALL_MASK", uapi_npu::ZTE_NPU_QOS_F_ALL_MASK);

    check_u64!(s, "ZTE_NPU_QOS_OP_SET_SHAPER", uapi_npu::ZTE_NPU_QOS_OP_SET_SHAPER);
    check_u64!(s, "ZTE_NPU_QOS_OP_CLEAR_SHAPER", uapi_npu::ZTE_NPU_QOS_OP_CLEAR_SHAPER);
    check_u64!(s, "ZTE_NPU_QOS_OP_SET_SCHED", uapi_npu::ZTE_NPU_QOS_OP_SET_SCHED);
    check_u64!(s, "ZTE_NPU_QOS_OP_CLEAR_SCHED", uapi_npu::ZTE_NPU_QOS_OP_CLEAR_SCHED);
    check_u64!(s, "ZTE_NPU_QOS_OP_SET_FLAGS", uapi_npu::ZTE_NPU_QOS_OP_SET_FLAGS);

    check_u64!(s, "ZTE_NPU_WAN_OP_GET", uapi_npu::ZTE_NPU_WAN_OP_GET);
    check_u64!(s, "ZTE_NPU_WAN_OP_SYNC", uapi_npu::ZTE_NPU_WAN_OP_SYNC);
    check_u64!(s, "ZTE_NPU_WAN_OP_SET_ONE", uapi_npu::ZTE_NPU_WAN_OP_SET_ONE);

    check_u64!(s, "ZTE_NPU_TUN_OP_GET", uapi_npu::ZTE_NPU_TUN_OP_GET);
    check_u64!(s, "ZTE_NPU_TUN_OP_SET_CMD", uapi_npu::ZTE_NPU_TUN_OP_SET_CMD);
    check_u64!(s, "ZTE_NPU_TUN_CMD_MAX", uapi_npu::ZTE_NPU_TUN_CMD_MAX);
    check_u64!(s, "ZTE_NPU_CTL_IOC_MAGIC", uapi_npu::ZTE_NPU_CTL_IOC_MAGIC);

    check_struct!(s, uapi_npu::zte_npu_client_entry, "struct zte_npu_client_entry", [
        mac, slot, programmed, error, burst_bytes, upload_bps, download_bps
    ]);
    check_struct!(s, uapi_npu::zte_npu_clients_resp, "struct zte_npu_clients_resp", [
        version, count, capacity, experimental_enabled, entries
    ]);
    check_struct!(s, uapi_npu::zte_npu_client_req, "struct zte_npu_client_req", [
        mac, reserved, burst_bytes, reserved2, upload_bps, download_bps
    ]);
    check_struct!(s, uapi_npu::zte_npu_flow_record, "struct zte_npu_flow_record", [
        key, flags, queue, meter_bucket, packets, bytes
    ]);
    check_struct!(s, uapi_npu::zte_npu_flows_req, "struct zte_npu_flows_req", [
        version, max_records, count, total_zcam, total_ddr, reserved, records_ptr
    ]);
    check_struct!(s, uapi_npu::zte_npu_qos_shaper_entry, "struct zte_npu_qos_shaper_entry", [
        ifname, port, queue, applied, uncertain, bdp_red, reserved,
        rate_kbps, nominal_kbps, fill_time, fill, cap_raw, owner, clock_hz
    ]);
    check_struct!(s, uapi_npu::zte_npu_qos_sched_entry, "struct zte_npu_qos_sched_entry", [
        ifname, port, strict_queue, applied, uncertain, reserved, owner, weights
    ]);
    check_struct!(s, uapi_npu::zte_npu_qos_status, "struct zte_npu_qos_status", [
        version, flags, seddr_mb, plcr_buckets, shaper_count, sched_count, shapers, scheds
    ]);
    check_struct!(s, uapi_npu::zte_npu_qos_op_req, "struct zte_npu_qos_op_req", [
        version, op, ifname, queue, strict_queue, reserved,
        rate_kbps, cap_raw, flags_mask, flags_val, reserved2, weights
    ]);
    check_struct!(s, uapi_npu::zte_npu_wan_ports_req, "struct zte_npu_wan_ports_req", [
        version, op, count, active_count, wan_enable, has_pon_port, ifnames, active_ifnames
    ]);
    check_struct!(s, uapi_npu::zte_npu_sqm_wl_entry, "struct zte_npu_sqm_wl_entry", [
        family, prefixlen, pad, addr
    ]);
    check_struct!(s, uapi_npu::zte_npu_sqm_app_hit, "struct zte_npu_sqm_app_hit", [
        kind, queue, app_id, hits, name
    ]);
    check_struct!(s, uapi_npu::zte_npu_sqm_flow_cap_entry, "struct zte_npu_sqm_flow_cap_entry", [
        id, flows, ttl_s, scope, family, proto, has_peer, lport, pport,
        cat_id, pad0, app_id, mac, pad1, lan_addr, peer_addr, up_kbps, down_kbps
    ]);
    check_struct!(s, uapi_npu::zte_npu_sqm_client_entry, "struct zte_npu_sqm_client_entry", [
        family, active, reason, pad, fanout, pad2, bt_hits, ttl_s, addr
    ]);
    check_struct!(s, uapi_npu::zte_npu_sqm_port_entry, "struct zte_npu_sqm_port_entry", [
        family, source, port, hits, ttl_s, pad, addr
    ]);
    check_struct!(s, uapi_npu::zte_npu_sqm_qstat, "struct zte_npu_sqm_qstat", [
        flows, pad, pkts, bytes
    ]);
    check_struct!(s, uapi_npu::zte_npu_sqm_snap_req, "struct zte_npu_sqm_snap_req", [
        version, enabled, sensitivity, ds_bt_mode, ds_bt_active, trust_dscp,
        wash_dscp_up, wash_dscp_down, hi_prio_level, obs_pkts, fanout_thresh,
        port_ttl, p2p_ttl, udp_game_max_pps, ack_demote_ratio, domain_rules,
        sig_rules, active_probes, whitelist_count, learned_ports, active_p2p_clients,
        policy_gen, flow_caps, cap_buckets, cap_buckets_max, seddr_mb, probes_max,
        custom_rules, ds_bt_rate_kbps, ds_bulk_rate_kbps, elephant_mb, port_hw_hits,
        wan_dev, counters, queues,
        max_whitelist, out_whitelist, whitelist_ptr,
        max_app_hits, out_app_hits, app_hits_ptr,
        max_flow_caps, out_flow_caps, flow_caps_ptr,
        max_clients, out_clients, clients_ptr,
        max_ports, out_ports, ports_ptr
    ]);
    check_struct!(s, uapi_npu::zte_npu_sqm_cmd_req, "struct zte_npu_sqm_cmd_req", [
        version, flags, len, reserved, buf_ptr
    ]);
    check_struct!(s, uapi_npu::zte_npu_sqm_mac_app, "struct zte_npu_sqm_mac_app", [
        cat_id, queue, app_id, hits, active_sec, pad, bytes
    ]);
    check_struct!(s, uapi_npu::zte_npu_sqm_mac_rec, "struct zte_npu_sqm_mac_rec", [
        mac, policy_state, is_p2p, ipv4_be, idle_sec,
        rx_bytes, tx_bytes, rx_pkts, tx_pkts, slot_bytes, apps
    ]);
    check_struct!(s, uapi_npu::zte_npu_sqm_mac_rule_rec, "struct zte_npu_sqm_mac_rule_rec", [
        mac, action, days_mask, start_min, end_min, active_now, flags,
        cat_mask, app_ids, quota_min, quota_mb, used_sec, used_mb, up_kbps, down_kbps
    ]);
    check_struct!(s, uapi_npu::zte_npu_sqm_audit_rec, "struct zte_npu_sqm_audit_rec", [
        age_sec, mac, event, cat_id, app_id, action_val, bytes_or_lim
    ]);
    check_struct!(s, uapi_npu::zte_npu_sqm_mac_snap_req, "struct zte_npu_sqm_mac_snap_req", [
        version, tz_offset_min, cur_slot, cur_wday, cur_min_of_day,
        max_macs, out_macs, macs_ptr,
        max_rules, out_rules, rules_ptr,
        max_audits, out_audits, audits_ptr
    ]);
    check_struct!(s, uapi_npu::zte_npu_tun_op_req, "struct zte_npu_tun_op_req", [
        version, op, flags, reserved0,
        enabled, active, auto_discover, route_fib, ppu_armed, rss_isolated, esp_rss_active, dev_count,
        rx_xmit_packets, rx_xmit_bytes, rx_csum_valid, rx_route_hits,
        rx_bypass_hits, rx_ring_drops, rx_fallbacks, rx_esp_hash_packets,
        cmd_len, reserved, cmd
    ]);

    // All 10 NPU ioctl numbers
    check_u64!(s, "ZTE_NPU_CTL_IOC_GET_CLIENTS", uapi_npu::ZTE_NPU_CTL_IOC_GET_CLIENTS);
    check_u64!(s, "ZTE_NPU_CTL_IOC_SET_CLIENT", uapi_npu::ZTE_NPU_CTL_IOC_SET_CLIENT);
    check_u64!(s, "ZTE_NPU_CTL_IOC_DUMP_FLOWS", uapi_npu::ZTE_NPU_CTL_IOC_DUMP_FLOWS);
    check_u64!(s, "ZTE_NPU_CTL_IOC_GET_QOS_STATUS", uapi_npu::ZTE_NPU_CTL_IOC_GET_QOS_STATUS);
    check_u64!(s, "ZTE_NPU_CTL_IOC_QOS_OP", uapi_npu::ZTE_NPU_CTL_IOC_QOS_OP);
    check_struct!(s, uapi_npu::zte_npu_wan_binding_req, "struct zte_npu_wan_binding_req", [
        version, flags, ifindex, vlan_id, pppoe_sid, wanid_mask, matched, flushed, reserved
    ]);
    check_u64!(s, "ZTE_NPU_WAN_BIND_F_FLUSH", uapi_npu::ZTE_NPU_WAN_BIND_F_FLUSH);
    check_u64!(s, "ZTE_NPU_CTL_IOC_WAN_BINDING", uapi_npu::ZTE_NPU_CTL_IOC_WAN_BINDING);
    check_u64!(s, "ZTE_NPU_CTL_IOC_SYNC_WAN_PORTS", uapi_npu::ZTE_NPU_CTL_IOC_SYNC_WAN_PORTS);
    check_u64!(s, "ZTE_NPU_CTL_IOC_SQM_SNAP", uapi_npu::ZTE_NPU_CTL_IOC_SQM_SNAP);
    check_u64!(s, "ZTE_NPU_CTL_IOC_SQM_CMD", uapi_npu::ZTE_NPU_CTL_IOC_SQM_CMD);
    check_u64!(s, "ZTE_NPU_CTL_IOC_SQM_MAC_SNAP", uapi_npu::ZTE_NPU_CTL_IOC_SQM_MAC_SNAP);
    check_u64!(s, "ZTE_NPU_CTL_IOC_TUN_OP", uapi_npu::ZTE_NPU_CTL_IOC_TUN_OP);

    // =========================================================================
    // 2. linux/zte_pon.h
    // =========================================================================
    check_u64!(s, "ZTE_PON_ABI_VERSION", uapi_pon::ZTE_PON_ABI_VERSION);
    check_u64!(s, "ZTE_PON_IOC_MAGIC", uapi_pon::ZTE_PON_IOC_MAGIC);
    check_u64!(s, "ZTE_PON_MAX_FLOWS", uapi_pon::ZTE_PON_MAX_FLOWS);
    check_u64!(s, "ZTE_PON_OMCI_CAP_RING_SIZE", uapi_pon::ZTE_PON_OMCI_CAP_RING_SIZE);
    check_u64!(s, "ZTE_PON_OMCI_MAX_PDU", uapi_pon::ZTE_PON_OMCI_MAX_PDU);
    check_u64!(s, "ZTE_PON_DIAG_SNAP_VERSION", uapi_pon::ZTE_PON_DIAG_SNAP_VERSION);
    check_u64!(s, "ZTE_PON_DIAG_SCALAR_COUNT", uapi_pon::ZTE_PON_DIAG_SCALAR_COUNT);
    check_u64!(s, "ZTE_PON_L2BR_STATUS_VERSION", uapi_pon::ZTE_PON_L2BR_STATUS_VERSION);
    check_u64!(s, "ZTE_PON_MAX_L2BR_SLOTS", uapi_pon::ZTE_PON_MAX_L2BR_SLOTS);
    check_u64!(s, "ZTE_PON_EPON_INFO_VERSION", uapi_pon::ZTE_PON_EPON_INFO_VERSION);
    check_u64!(s, "ZTE_PON_VLAN_UNSPEC", uapi_pon::ZTE_PON_VLAN_UNSPEC);
    check_u64!(s, "ZTE_PON_VLAN_UNTAGGED", uapi_pon::ZTE_PON_VLAN_UNTAGGED);

    check_u64!(s, "ZTE_PON_MODE_EPON", uapi_pon::ZTE_PON_MODE_EPON);
    check_u64!(s, "ZTE_PON_MODE_10GEPON_ASYM", uapi_pon::ZTE_PON_MODE_10GEPON_ASYM);
    check_u64!(s, "ZTE_PON_MODE_10GEPON_SYM", uapi_pon::ZTE_PON_MODE_10GEPON_SYM);
    check_u64!(s, "ZTE_PON_MODE_GPON", uapi_pon::ZTE_PON_MODE_GPON);
    check_u64!(s, "ZTE_PON_MODE_XGPON", uapi_pon::ZTE_PON_MODE_XGPON);
    check_u64!(s, "ZTE_PON_MODE_XGSPON", uapi_pon::ZTE_PON_MODE_XGSPON);

    check_u64!(s, "ZTE_PON_VLAN_PASS", uapi_pon::ZTE_PON_VLAN_PASS);
    check_u64!(s, "ZTE_PON_VLAN_TRANSLATE", uapi_pon::ZTE_PON_VLAN_TRANSLATE);
    check_u64!(s, "ZTE_PON_VLAN_PUSH_ANI", uapi_pon::ZTE_PON_VLAN_PUSH_ANI);

    check_u64!(s, "ZTE_PON_CFG_F_SET_MODE", uapi_pon::ZTE_PON_CFG_F_SET_MODE);
    check_u64!(s, "ZTE_PON_CFG_F_SET_CRED", uapi_pon::ZTE_PON_CFG_F_SET_CRED);
    check_u64!(s, "ZTE_PON_CFG_F_FORCE_REINIT", uapi_pon::ZTE_PON_CFG_F_FORCE_REINIT);
    check_u64!(s, "ZTE_PON_CFG_F_REREGISTER", uapi_pon::ZTE_PON_CFG_F_REREGISTER);
    check_u64!(s, "ZTE_PON_CFG_F_STOP_LASER", uapi_pon::ZTE_PON_CFG_F_STOP_LASER);
    check_u64!(s, "ZTE_PON_CFG_F_SET_TUNING", uapi_pon::ZTE_PON_CFG_F_SET_TUNING);

    check_u64!(s, "ZTE_PON_IK_IMMEDIATE", uapi_pon::ZTE_PON_IK_IMMEDIATE);
    check_u64!(s, "ZTE_PON_IK_AFTER_NEXT_TX", uapi_pon::ZTE_PON_IK_AFTER_NEXT_TX);
    check_u64!(s, "ZTE_PON_IK_AFTER_TWO_TX", uapi_pon::ZTE_PON_IK_AFTER_TWO_TX);

    check_u64!(s, "ZTE_PON_EPON_CTRL_F_FEC_TX", uapi_pon::ZTE_PON_EPON_CTRL_F_FEC_TX);
    check_u64!(s, "ZTE_PON_EPON_CTRL_F_FEC_RX", uapi_pon::ZTE_PON_EPON_CTRL_F_FEC_RX);
    check_u64!(s, "ZTE_PON_EPON_CTRL_F_SILENCE", uapi_pon::ZTE_PON_EPON_CTRL_F_SILENCE);
    check_u64!(s, "ZTE_PON_EPON_CTRL_F_WAN_EN", uapi_pon::ZTE_PON_EPON_CTRL_F_WAN_EN);

    check_struct!(s, uapi_pon::zte_pon_info, "struct zte_pon_info", [
        abi_version, pon_mode, onu_state, initialized, tx_enabled, rx_los,
        cdr_locked, pll_locked, ds_synced, keys_derived, omci_mic_verified,
        service_ready, loid_auth_status, onu_id, flow_count, eqd, state_seq,
        ploam_rx_cnt, ploam_tx_cnt, omci_rx_cnt, omci_tx_cnt,
        omci_fifo_recoveries, deactivate_cnt, disable_sn_cnt, o5_stall_recoveries,
        ugem_omcc_tx_pkts, serdes_pll_reg, serdes_rx_reg,
        active_tx_path, omci_tx_mode, omci_ik_mode, bosa_opsd,
        sn, loid, pon_tag
    ]);
    check_struct!(s, uapi_pon::zte_pon_config, "struct zte_pon_config", [
        flags, pon_mode, omci_tx_mode, omci_ik_mode, reserved,
        sn, loid, loid_passwd, regid
    ]);
    check_struct!(s, uapi_pon::zte_pon_msk, "struct zte_pon_msk", [
        msk, ik_mode, reserved
    ]);
    check_struct!(s, uapi_pon::zte_pon_flow, "struct zte_pon_flow", [
        alloc_id, gem_id, uni_vid, ani_vid, pbit_mask, vlan_act, multicast, aes_enable
    ]);
    check_struct!(s, uapi_pon::zte_pon_datapath, "struct zte_pon_datapath", [
        count, service_ready, reserved, flows
    ]);
    check_struct!(s, uapi_pon::zte_pon_omci_cap_entry, "struct zte_pon_omci_cap_entry", [
        mono_ns, len, dir, mic_ok, pdu, reserved
    ]);
    check_struct!(s, uapi_pon::zte_pon_omci_cap, "struct zte_pon_omci_cap", [
        total_captured, count, entries
    ]);
    check_struct!(s, uapi_pon::zte_pon_diag_flow, "struct zte_pon_diag_flow", [
        alloc_id, gem_id, uni_vid, ani_vid, vlan_act, tcont_idx,
        multicast, aes_enable, tx_slot, rx_slot, ugem_cnt, drsmt_cnt
    ]);
    check_struct!(s, uapi_pon::zte_pon_diag_snap, "struct zte_pon_diag_snap", [
        version, flags, irq_cnt, omci_tx_packets, omci_tx_drops,
        flow_count, scalar_count, last_omci_hdr, scalars, flows
    ]);
    check_struct!(s, uapi_pon::zte_pon_l2br_slot_info, "struct zte_pon_l2br_slot_info", [
        active, vlan_filtered, vlan_act, pon_pcp, lan_pcp, tcont_idx,
        lan_port_mask, lan_tag_mask, br_vid, uni_vid, wire_vid, mcast_vid,
        lan_vid, gem_id, usch_qid, pon_tci, lan_tci, fdb_learned, fdb_hw_active,
        tx_mon_slot, rx_mon_slot, reserved, ugem_cnt, drsmt_cnt,
        br_name, pon_ifname, mcast_ifname, lan_ports
    ]);
    check_struct!(s, uapi_pon::zte_pon_l2br_status, "struct zte_pon_l2br_status", [
        version, ppu_armed, vid_key_active, active_wan_port, active_count,
        fdb_cache_used, fdb_hw_programmed, sdet_pon_in_ok, sdet_pon_eop_out,
        pon_sta_tx_pkts, pon_sta_rx_pkts, slots
    ]);
    check_struct!(s, uapi_pon::zte_pon_epon_churning, "struct zte_pon_epon_churning", [
        llid_idx, key_idx, key_len, mode, key
    ]);
    check_struct!(s, uapi_pon::zte_pon_epon_ctrl, "struct zte_pon_epon_ctrl", [
        flags, fec_tx, fec_rx, wan_en, reserved, silence_sec
    ]);
    check_struct!(s, uapi_pon::zte_pon_epon_info, "struct zte_pon_epon_info", [
        version, pon_mode, llid_idx, registered, ds_sync, fec_rx_en, fec_tx_en,
        churning_active, churning_key_idx, assigned_llid, reserved, mac_addr, pad,
        mpcp_rx_disgate, mpcp_rx_norgate, mpcp_rx_register, mpcp_tx_reg_req,
        mpcp_tx_reg_ack, mpcp_tx_report, fec_ok_blocks, fec_corr_cwds,
        fec_uncorr_blks, rx_crc32_errs, rx_oam_cnt, tx_oam_cnt, mpcp_nack_cnt,
        mpcp_dereg_cnt, churning_keys_set, reg_state_reg, dn_sync_reg, los_reg,
        eop_err_cnt, l1_recov_cnt, l2_recov_cnt, uopc_pre_gap, uopc_fifo_sel0,
        red_fec_en
    ]);

    // All 11 PON ioctl numbers
    check_u64!(s, "ZTE_PON_IOC_GET_INFO", uapi_pon::ZTE_PON_IOC_GET_INFO);
    check_u64!(s, "ZTE_PON_IOC_SET_CONFIG", uapi_pon::ZTE_PON_IOC_SET_CONFIG);
    check_u64!(s, "ZTE_PON_IOC_SET_MSK", uapi_pon::ZTE_PON_IOC_SET_MSK);
    check_u64!(s, "ZTE_PON_IOC_SET_DATAPATH", uapi_pon::ZTE_PON_IOC_SET_DATAPATH);
    check_u64!(s, "ZTE_PON_IOC_SET_AUTH_STATE", uapi_pon::ZTE_PON_IOC_SET_AUTH_STATE);
    check_u64!(s, "ZTE_PON_IOC_GET_OMCI_CAP", uapi_pon::ZTE_PON_IOC_GET_OMCI_CAP);
    check_u64!(s, "ZTE_PON_IOC_GET_DIAG_SNAP", uapi_pon::ZTE_PON_IOC_GET_DIAG_SNAP);
    check_u64!(s, "ZTE_PON_IOC_GET_L2BR", uapi_pon::ZTE_PON_IOC_GET_L2BR);
    check_u64!(s, "ZTE_PON_IOC_SET_EPON_CHURNING", uapi_pon::ZTE_PON_IOC_SET_EPON_CHURNING);
    check_u64!(s, "ZTE_PON_IOC_SET_EPON_CTRL", uapi_pon::ZTE_PON_IOC_SET_EPON_CTRL);
    check_u64!(s, "ZTE_PON_IOC_GET_EPON_INFO", uapi_pon::ZTE_PON_IOC_GET_EPON_INFO);

    // =========================================================================
    // 3. package/zte/zte-pon-tools/src/zte_pon_shm.h
    // =========================================================================
    check_u64!(s, "ZTE_PON_SHM_MAGIC", uapi_shm::ZTE_PON_SHM_MAGIC);
    check_u64!(s, "ZTE_PON_SHM_VERSION", uapi_shm::ZTE_PON_SHM_VERSION);
    check_u64!(s, "ZTE_PON_SHM_HIST_LEN", uapi_shm::ZTE_PON_SHM_HIST_LEN);
    check_u64!(s, "ZTE_PON_SHM_MAX_PORTS", uapi_shm::ZTE_PON_SHM_MAX_PORTS);
    check_u64!(s, "ZTE_PON_SHM_MAX_VLANS", uapi_shm::ZTE_PON_SHM_MAX_VLANS);
    check_u64!(s, "ZTE_PON_SHM_MAX_FLOWS", uapi_shm::ZTE_PON_SHM_MAX_FLOWS);
    check_u64!(s, "ZTE_PON_SHM_MAX_L2BR", uapi_shm::ZTE_PON_SHM_MAX_L2BR);
    check_i64!(s, "ZTE_PON_SHM_DBM_INVALID", uapi_shm::ZTE_PON_SHM_DBM_INVALID as i64);

    check_u64!(s, "ZTE_EPON_FEC_VALID", uapi_shm::ZTE_EPON_FEC_VALID);
    check_u64!(s, "ZTE_EPON_FEC_RX", uapi_shm::ZTE_EPON_FEC_RX);
    check_u64!(s, "ZTE_EPON_FEC_TX", uapi_shm::ZTE_EPON_FEC_TX);

    check_u64!(s, "ZTE_ZX201_READY_VALID", uapi_shm::ZTE_ZX201_READY_VALID);
    check_u64!(s, "ZTE_ZX201_CPU_VALID", uapi_shm::ZTE_ZX201_CPU_VALID);
    check_u64!(s, "ZTE_ZX201_PHY_VALID", uapi_shm::ZTE_ZX201_PHY_VALID);
    check_u64!(s, "ZTE_ZX201_XMAC3_VALID", uapi_shm::ZTE_ZX201_XMAC3_VALID);
    check_u64!(s, "ZTE_ZX201_XMAC3_UP", uapi_shm::ZTE_ZX201_XMAC3_UP);
    check_u64!(s, "ZTE_ZX201_SPI_LINKS", uapi_shm::ZTE_ZX201_SPI_LINKS);
    check_u64!(s, "ZTE_ZX201_LAN1_INDEX", uapi_shm::ZTE_ZX201_LAN1_INDEX);

    check_u64!(s, "ZTE_FTTR_COUNTS_VALID", uapi_shm::ZTE_FTTR_COUNTS_VALID);
    check_u64!(s, "ZTE_FTTR_TX_VALID", uapi_shm::ZTE_FTTR_TX_VALID);
    check_u64!(s, "ZTE_FTTR_SERDES_VALID", uapi_shm::ZTE_FTTR_SERDES_VALID);
    check_u64!(s, "ZTE_FTTR_ENABLED", uapi_shm::ZTE_FTTR_ENABLED);
    check_u64!(s, "ZTE_FTTR_PLL_LOCKED", uapi_shm::ZTE_FTTR_PLL_LOCKED);
    check_u64!(s, "ZTE_FTTR_RX_LOS", uapi_shm::ZTE_FTTR_RX_LOS);
    check_u64!(s, "ZTE_FTTR_CDR_LOCKED", uapi_shm::ZTE_FTTR_CDR_LOCKED);
    check_u64!(s, "ZTE_FTTR_GPON_VALID", uapi_shm::ZTE_FTTR_GPON_VALID);
    check_u64!(s, "ZTE_FTTR_URXR_DONE", uapi_shm::ZTE_FTTR_URXR_DONE);
    check_u64!(s, "ZTE_FTTR_UDBR_DONE", uapi_shm::ZTE_FTTR_UDBR_DONE);
    check_u64!(s, "ZTE_FTTR_READY_VALID", uapi_shm::ZTE_FTTR_READY_VALID);

    check_struct!(s, uapi_shm::zte_pon_shm_port, "struct zte_pon_shm_port", [
        name, cap, duplex, operstate, present, up, pad0, speed_mbps,
        rx_bytes, tx_bytes, rx_bps, tx_bps
    ]);
    check_struct!(s, uapi_shm::zte_pon_shm_vlan, "struct zte_pon_shm_vlan", [
        name, operstate, present, carrier, vid,
        rx_packets, rx_bytes, tx_packets, tx_bytes
    ]);
    check_struct!(s, uapi_shm::zte_pon_shm_flow, "struct zte_pon_shm_flow", [
        alloc_id, gem_id, uni_vid, ani_vid, vlan_act, pbit_mask, multicast, aes_enable
    ]);
    check_struct!(s, uapi_shm::zte_pon_shm_l2br_slot, "struct zte_pon_shm_l2br_slot", [
        active, vlan_filtered, vlan_act, pon_pcp,
        uni_vid, wire_vid, mcast_vid, lan_vid, gem_id, usch_qid,
        fdb_learned, fdb_hw_active, rx_pkts, tx_pkts,
        bridge, pon_ifname, mcast_ifname, lan_ports
    ]);
    check_struct!(s, uapi_shm::zte_pon_shm, "struct zte_pon_shm", [
        seq, magic, version, static_gen, mono_ms, last_viewer_ms, sample_interval_ms, pid,
        drv_present, pon_mode_id, onu_state_num, initialized, tx_enabled, rx_los,
        bosa_opsd, pll_locked, cdr_locked, ds_synced, keys_derived, omci_mic_verified,
        service_ready, regid_set, loid_auth_status, omci_tx_mode, omci_ik_mode,
        epon_fec_flags, onu_id, eqd, drv_flow_count, ploam_rx_cnt, ploam_tx_cnt,
        omci_rx_cnt, omci_tx_cnt, omci_fifo_recoveries, deactivate_cnt, disable_sn_cnt,
        o5_stall_recoveries, ugem_omcc_tx_pkts, irq_cnt,
        mode_str, onu_state_str, onu_id_str, pon_netdev, active_sn, active_loid,
        pon_tag_hex, serdes_seq, init_stage,
        pond_channel_avail, pond_loid_cfg, pond_enh_sec, pond_enh_state,
        pond_msk_active, pond_omcc_ver, pond_auth_status, active_alloc_id,
        active_gem_id, mib_count, tcont_count, gem_port_count, vlan_rule_count,
        vlan_id_cnt, mcast_vid_cnt, vlan_ids, mcast_vids,
        pond_rx_msgs, pond_tx_msgs, pond_parse_errs,
        pond_version, pond_protocol, pond_state, pond_auth_meaning, pond_enh_mode,
        olt_vendor_id, olt_equip_id, olt_version,
        fac_has_loid_pw, fac_has_regid, pad_fac,
        fac_param_part, fac_model, fac_hw_ver, fac_sn, fac_vendor_id, fac_vssn, fac_mac, fac_loid,
        opt_valid_ddm, opt_calib_busy, opt_ring_head, opt_ring_count, pad_opt,
        opt_calib_bytes, opt_temp_x100, opt_vcc_mv, opt_bias_ua10,
        opt_tx_dbm_x100, opt_rx_dbm_x100, rx_dbm_ring, tx_dbm_ring,
        opt_i2c_bus, opt_chip, opt_calib_part, opt_calib_status, opt_a2_status,
        fttr_present, fttr_zx201_ready, fttr_pon_abs, fttr_bob_rst_n, fttr_tx_disable,
        fttr_ctrl_en, fttr_bosa_present, fttr_bosa_calibrated, fttr_bosa_valid_ddm,
        fttr_bosa_bus, fttr_bosa_addr, fttr_zx201_chip_id, fttr_die_temp_raw,
        fttr_onu_online, fttr_onu_total, fttr_temp_x100, fttr_vcc_mv, fttr_bias_ua10,
        fttr_tx_dbm_x100, fttr_rx_dbm_x100, fttr_raw_ddm, fttr_flags,
        fttr_mode, fttr_phase, fttr_bosa_chip, fttr_calib_part,
        npu_flow_offload, npu_flow_offload_hw, npu_fullcone, npu_fullcone_active,
        npu_ready, npu_qos_enabled, npu_l2br_armed, npu_zx201_ready,
        npu_zx201_10g_link, npu_zx201_phy_link, npu_api, npu_seddr_mb, npu_ddr_mb,
        npu_zcam_used, npu_conntrack_total, npu_conntrack_offload,
        npu_tcp_cc, npu_wan_ports, npu_zx201_id,
        sys_cpu_cur_khz, sys_cpu_max_khz, sys_temp_cpu_x10, sys_temp_wifi24_x10,
        sys_temp_wifi5_x10, sys_mem_total_kb, sys_mem_used_kb, sys_mem_avail_kb,
        sys_zram_total_kb, sys_zram_used_kb, sys_uptime_sec, sys_cpu_gov, sys_load1,
        port_count, vlan_count, flow_count, l2br_supported, l2br_ppu_armed,
        l2br_slot_count, l2br_fdb_hw, l2br_fdb_used, npu_zx201_flags,
        l2br_pon_rx_pkts, l2br_pon_tx_pkts,
        ports, vlans, flows, l2br_slots
    ]);

    // =========================================================================
    // 4. package/zte/zx-sec-ctl/src/zx279133_sec.h
    // =========================================================================
    check_u64!(s, "ZX_SEC_ABI_VERSION", uapi_sec::ZX_SEC_ABI_VERSION);
    check_u64!(s, "ZX_SEC_IOC_MAGIC", uapi_sec::ZX_SEC_IOC_MAGIC);
    check_u64!(s, "ZX_SEC_DIR_ENCRYPT", uapi_sec::ZX_SEC_DIR_ENCRYPT);
    check_u64!(s, "ZX_SEC_DIR_DECRYPT", uapi_sec::ZX_SEC_DIR_DECRYPT);
    check_u64!(s, "ZX_SEC_MAX_BATCH", uapi_sec::ZX_SEC_MAX_BATCH);
    check_u64!(s, "ZX_SEC_MAX_KEY_SIZE", uapi_sec::ZX_SEC_MAX_KEY_SIZE);
    check_u64!(s, "ZX_SEC_MAX_SESSIONS", uapi_sec::ZX_SEC_MAX_SESSIONS);
    check_u64!(s, "ZX_SEC_DEFAULT_SLOT_SZ", uapi_sec::ZX_SEC_DEFAULT_SLOT_SZ);
    check_u64!(s, "ZX_SEC_MAX_DATA_LEN", uapi_sec::ZX_SEC_MAX_DATA_LEN);
    check_u64!(s, "ZX_SEC_MIN_ARENA_SIZE", uapi_sec::ZX_SEC_MIN_ARENA_SIZE);
    check_u64!(s, "ZX_SEC_DEF_ARENA_SIZE", uapi_sec::ZX_SEC_DEF_ARENA_SIZE);
    check_u64!(s, "ZX_SEC_MAX_ARENA_SIZE", uapi_sec::ZX_SEC_MAX_ARENA_SIZE);
    check_u64!(s, "ZX_SEC_OP_F_SEP_DST", uapi_sec::ZX_SEC_OP_F_SEP_DST);

    check_struct!(s, uapi_sec::zx_sec_info, "struct zx_sec_info", [
        abi_version, queue_id, queue_depth, max_batch, arena_size,
        slot_size, max_op_len, max_sessions, alg_mask
    ]);
    check_struct!(s, uapi_sec::zx_sec_arena_req, "struct zx_sec_arena_req", [
        size, flags
    ]);
    check_struct!(s, uapi_sec::zx_sec_sess_req, "struct zx_sec_sess_req", [
        alg, key_len, sess_id, flags, key
    ]);
    check_struct!(s, uapi_sec::zx_sec_op, "struct zx_sec_op", [
        sess_id, dir, tag_len, aad_len, data_off, dst_off, aad_off,
        payload_len, flags, status, iv, user_cookie, reserved
    ]);
    check_struct!(s, uapi_sec::zx_sec_batch, "struct zx_sec_batch", [
        ops_ptr, count, done, poll_completed, reserved
    ]);

    // All 5 SEC ioctl numbers
    check_u64!(s, "ZX_SEC_IOC_GET_INFO", uapi_sec::ZX_SEC_IOC_GET_INFO);
    check_u64!(s, "ZX_SEC_IOC_INIT_ARENA", uapi_sec::ZX_SEC_IOC_INIT_ARENA);
    check_u64!(s, "ZX_SEC_IOC_ALLOC_SESS", uapi_sec::ZX_SEC_IOC_ALLOC_SESS);
    check_u64!(s, "ZX_SEC_IOC_FREE_SESS", uapi_sec::ZX_SEC_IOC_FREE_SESS);
    check_u64!(s, "ZX_SEC_IOC_SUBMIT_BATCH", uapi_sec::ZX_SEC_IOC_SUBMIT_BATCH);

    s
}

fn build_libc_ffi_spec(is_musl: bool) -> ParitySpec {
    let mut s = ParitySpec::default();

    // Open / mmap / flock / priority / clocks / signals
    check_i64!(s, "O_RDONLY", libc_ffi::O_RDONLY as i64);
    check_i64!(s, "O_WRONLY", libc_ffi::O_WRONLY as i64);
    check_i64!(s, "O_RDWR", libc_ffi::O_RDWR as i64);
    check_i64!(s, "O_CREAT", libc_ffi::O_CREAT as i64);
    check_i64!(s, "O_EXCL", libc_ffi::O_EXCL as i64);
    check_i64!(s, "O_TRUNC", libc_ffi::O_TRUNC as i64);
    check_i64!(s, "O_APPEND", libc_ffi::O_APPEND as i64);
    check_i64!(s, "O_NONBLOCK", libc_ffi::O_NONBLOCK as i64);
    check_i64!(s, "O_CLOEXEC", libc_ffi::O_CLOEXEC as i64);
    check_i64!(s, "F_GETFL", libc_ffi::F_GETFL as i64);
    check_i64!(s, "F_SETFL", libc_ffi::F_SETFL as i64);

    check_i64!(s, "PROT_NONE", libc_ffi::PROT_NONE as i64);
    check_i64!(s, "PROT_READ", libc_ffi::PROT_READ as i64);
    check_i64!(s, "PROT_WRITE", libc_ffi::PROT_WRITE as i64);
    check_i64!(s, "MAP_SHARED", libc_ffi::MAP_SHARED as i64);
    check_i64!(s, "MAP_PRIVATE", libc_ffi::MAP_PRIVATE as i64);

    check_i64!(s, "LOCK_SH", libc_ffi::LOCK_SH as i64);
    check_i64!(s, "LOCK_EX", libc_ffi::LOCK_EX as i64);
    check_i64!(s, "LOCK_NB", libc_ffi::LOCK_NB as i64);
    check_i64!(s, "LOCK_UN", libc_ffi::LOCK_UN as i64);

    check_i64!(s, "PRIO_PROCESS", libc_ffi::PRIO_PROCESS as i64);
    check_i64!(s, "CLOCK_REALTIME", libc_ffi::CLOCK_REALTIME as i64);
    check_i64!(s, "CLOCK_MONOTONIC", libc_ffi::CLOCK_MONOTONIC as i64);

    check_i64!(s, "SIGHUP", libc_ffi::SIGHUP as i64);
    check_i64!(s, "SIGINT", libc_ffi::SIGINT as i64);
    check_i64!(s, "SIGPIPE", libc_ffi::SIGPIPE as i64);
    check_i64!(s, "SIGTERM", libc_ffi::SIGTERM as i64);
    check_i64!(s, "SIGUSR1", libc_ffi::SIGUSR1 as i64);
    check_i64!(s, "SIGUSR2", libc_ffi::SIGUSR2 as i64);

    // Sockets & multicast routing
    check_i64!(s, "AF_UNIX", libc_ffi::AF_UNIX as i64);
    check_i64!(s, "AF_INET", libc_ffi::AF_INET as i64);
    check_i64!(s, "AF_INET6", libc_ffi::AF_INET6 as i64);
    check_i64!(s, "AF_NETLINK", libc_ffi::AF_NETLINK as i64);
    check_i64!(s, "AF_PACKET", libc_ffi::AF_PACKET as i64);
    check_i64!(s, "SOCK_STREAM", libc_ffi::SOCK_STREAM as i64);
    check_i64!(s, "SOCK_DGRAM", libc_ffi::SOCK_DGRAM as i64);
    check_i64!(s, "SOCK_RAW", libc_ffi::SOCK_RAW as i64);
    check_i64!(s, "SOCK_NONBLOCK", libc_ffi::SOCK_NONBLOCK as i64);
    check_i64!(s, "SOCK_CLOEXEC", libc_ffi::SOCK_CLOEXEC as i64);

    check_i64!(s, "IPPROTO_ICMP", libc_ffi::IPPROTO_ICMP as i64);
    check_i64!(s, "IPPROTO_IGMP", libc_ffi::IPPROTO_IGMP as i64);
    check_i64!(s, "IPPROTO_TCP", libc_ffi::IPPROTO_TCP as i64);
    check_i64!(s, "IPPROTO_UDP", libc_ffi::IPPROTO_UDP as i64);
    check_i64!(s, "IPPROTO_IPV6", libc_ffi::IPPROTO_IPV6 as i64);
    check_i64!(s, "IPPROTO_ICMPV6", libc_ffi::IPPROTO_ICMPV6 as i64);
    check_i64!(s, "IPPROTO_RAW", libc_ffi::IPPROTO_RAW as i64);

    check_i64!(s, "SOL_SOCKET", libc_ffi::SOL_SOCKET as i64);
    check_i64!(s, "SO_REUSEADDR", libc_ffi::SO_REUSEADDR as i64);
    check_i64!(s, "SO_BROADCAST", libc_ffi::SO_BROADCAST as i64);
    check_i64!(s, "SO_SNDBUF", libc_ffi::SO_SNDBUF as i64);
    check_i64!(s, "SO_RCVBUF", libc_ffi::SO_RCVBUF as i64);
    check_i64!(s, "SO_KEEPALIVE", libc_ffi::SO_KEEPALIVE as i64);
    check_i64!(s, "SO_REUSEPORT", libc_ffi::SO_REUSEPORT as i64);
    check_i64!(s, "SO_RCVTIMEO", libc_ffi::SO_RCVTIMEO as i64);
    check_i64!(s, "SO_SNDTIMEO", libc_ffi::SO_SNDTIMEO as i64);
    check_i64!(s, "SO_BINDTODEVICE", libc_ffi::SO_BINDTODEVICE as i64);

    check_i64!(s, "IP_TOS", libc_ffi::IP_TOS as i64);
    check_i64!(s, "IP_TTL", libc_ffi::IP_TTL as i64);
    check_i64!(s, "IP_HDRINCL", libc_ffi::IP_HDRINCL as i64);
    check_i64!(s, "IP_PKTINFO", libc_ffi::IP_PKTINFO as i64);
    check_i64!(s, "IP_MULTICAST_IF", libc_ffi::IP_MULTICAST_IF as i64);
    check_i64!(s, "IP_MULTICAST_TTL", libc_ffi::IP_MULTICAST_TTL as i64);
    check_i64!(s, "IP_MULTICAST_LOOP", libc_ffi::IP_MULTICAST_LOOP as i64);
    check_i64!(s, "IP_ADD_MEMBERSHIP", libc_ffi::IP_ADD_MEMBERSHIP as i64);
    check_i64!(s, "IP_DROP_MEMBERSHIP", libc_ffi::IP_DROP_MEMBERSHIP as i64);
    check_i64!(s, "IP_ADD_SOURCE_MEMBERSHIP", libc_ffi::IP_ADD_SOURCE_MEMBERSHIP as i64);
    check_i64!(s, "IP_DROP_SOURCE_MEMBERSHIP", libc_ffi::IP_DROP_SOURCE_MEMBERSHIP as i64);
    check_i64!(s, "MRT_INIT", libc_ffi::MRT_INIT as i64);
    check_i64!(s, "MRT_DONE", libc_ffi::MRT_DONE as i64);
    check_i64!(s, "MRT_ADD_VIF", libc_ffi::MRT_ADD_VIF as i64);
    check_i64!(s, "MRT_DEL_VIF", libc_ffi::MRT_DEL_VIF as i64);
    check_i64!(s, "MRT_ADD_MFC", libc_ffi::MRT_ADD_MFC as i64);
    check_i64!(s, "MRT_DEL_MFC", libc_ffi::MRT_DEL_MFC as i64);

    check_i64!(s, "IPV6_UNICAST_HOPS", libc_ffi::IPV6_UNICAST_HOPS as i64);
    check_i64!(s, "IPV6_MULTICAST_IF", libc_ffi::IPV6_MULTICAST_IF as i64);
    check_i64!(s, "IPV6_MULTICAST_HOPS", libc_ffi::IPV6_MULTICAST_HOPS as i64);
    check_i64!(s, "IPV6_MULTICAST_LOOP", libc_ffi::IPV6_MULTICAST_LOOP as i64);
    check_i64!(s, "IPV6_ADD_MEMBERSHIP", libc_ffi::IPV6_ADD_MEMBERSHIP as i64);
    check_i64!(s, "IPV6_DROP_MEMBERSHIP", libc_ffi::IPV6_DROP_MEMBERSHIP as i64);
    check_i64!(s, "IPV6_V6ONLY", libc_ffi::IPV6_V6ONLY as i64);
    check_i64!(s, "IPV6_RECVPKTINFO", libc_ffi::IPV6_RECVPKTINFO as i64);
    check_i64!(s, "IPV6_PKTINFO", libc_ffi::IPV6_PKTINFO as i64);
    check_i64!(s, "IPV6_RECVHOPLIMIT", libc_ffi::IPV6_RECVHOPLIMIT as i64);
    check_i64!(s, "IPV6_HOPLIMIT", libc_ffi::IPV6_HOPLIMIT as i64);
    check_i64!(s, "IPV6_HOPOPTS", libc_ffi::IPV6_HOPOPTS as i64);
    check_i64!(s, "MRT6_INIT", libc_ffi::MRT6_INIT as i64);
    check_i64!(s, "MRT6_DONE", libc_ffi::MRT6_DONE as i64);
    check_i64!(s, "MRT6_ADD_MIF", libc_ffi::MRT6_ADD_MIF as i64);
    check_i64!(s, "MRT6_DEL_MIF", libc_ffi::MRT6_DEL_MIF as i64);
    check_i64!(s, "MRT6_ADD_MFC", libc_ffi::MRT6_ADD_MFC as i64);
    check_i64!(s, "MRT6_DEL_MFC", libc_ffi::MRT6_DEL_MFC as i64);
    check_i64!(s, "ICMP6_FILTER", libc_ffi::ICMP6_FILTER as i64);

    // epoll / poll / I2C / MTD / errno
    check_i64!(s, "EPOLL_CLOEXEC", libc_ffi::EPOLL_CLOEXEC as i64);
    check_i64!(s, "EPOLL_CTL_ADD", libc_ffi::EPOLL_CTL_ADD as i64);
    check_i64!(s, "EPOLL_CTL_DEL", libc_ffi::EPOLL_CTL_DEL as i64);
    check_i64!(s, "EPOLL_CTL_MOD", libc_ffi::EPOLL_CTL_MOD as i64);
    check_u64!(s, "EPOLLIN", libc_ffi::EPOLLIN);
    check_u64!(s, "EPOLLOUT", libc_ffi::EPOLLOUT);
    check_u64!(s, "EPOLLERR", libc_ffi::EPOLLERR);
    check_u64!(s, "EPOLLHUP", libc_ffi::EPOLLHUP);
    check_u64!(s, "EPOLLRDHUP", libc_ffi::EPOLLRDHUP);
    check_u64!(s, "EPOLLET", libc_ffi::EPOLLET);

    check_i64!(s, "POLLIN", libc_ffi::POLLIN as i64);
    check_i64!(s, "POLLOUT", libc_ffi::POLLOUT as i64);
    check_i64!(s, "POLLERR", libc_ffi::POLLERR as i64);
    check_i64!(s, "POLLHUP", libc_ffi::POLLHUP as i64);

    check_u64!(s, "I2C_SLAVE", libc_ffi::I2C_SLAVE);
    check_u64!(s, "I2C_SLAVE_FORCE", libc_ffi::I2C_SLAVE_FORCE);
    check_u64!(s, "I2C_RDWR", libc_ffi::I2C_RDWR);
    check_u64!(s, "I2C_M_RD", libc_ffi::I2C_M_RD);

    check_u64!(s, "MEMGETINFO", libc_ffi::MEMGETINFO);
    check_u64!(s, "MEMERASE", libc_ffi::MEMERASE);
    check_u64!(s, "MEMGETBADBLOCK", libc_ffi::MEMGETBADBLOCK);

    check_i64!(s, "ENOENT", libc_ffi::ENOENT as i64);
    check_i64!(s, "ESRCH", libc_ffi::ESRCH as i64);
    check_i64!(s, "EINTR", libc_ffi::EINTR as i64);
    check_i64!(s, "EIO", libc_ffi::EIO as i64);
    check_i64!(s, "EAGAIN", libc_ffi::EAGAIN as i64);
    check_i64!(s, "EWOULDBLOCK", libc_ffi::EWOULDBLOCK as i64);
    check_i64!(s, "ENOMEM", libc_ffi::ENOMEM as i64);
    check_i64!(s, "EACCES", libc_ffi::EACCES as i64);
    check_i64!(s, "EBUSY", libc_ffi::EBUSY as i64);
    check_i64!(s, "EEXIST", libc_ffi::EEXIST as i64);
    check_i64!(s, "ENODEV", libc_ffi::ENODEV as i64);
    check_i64!(s, "EINVAL", libc_ffi::EINVAL as i64);
    check_i64!(s, "ENOTTY", libc_ffi::ENOTTY as i64);
    check_i64!(s, "EPIPE", libc_ffi::EPIPE as i64);
    check_i64!(s, "EOPNOTSUPP", libc_ffi::EOPNOTSUPP as i64);
    check_i64!(s, "EINPROGRESS", libc_ffi::EINPROGRESS as i64);

    // Core Linux/POSIX structs
    check_struct!(s, libc_ffi::timespec, "struct timespec", [tv_sec, tv_nsec]);
    check_struct!(s, libc_ffi::timeval, "struct timeval", [tv_sec, tv_usec]);
    check_struct!(s, libc_ffi::cpu_set_t, "cpu_set_t", []);
    check_struct!(s, libc_ffi::pollfd, "struct pollfd", [fd, events, revents]);
    check_struct!(s, libc_ffi::epoll_event, "struct epoll_event", [events, data]);
    check_struct!(s, libc_ffi::in_addr, "struct in_addr", [s_addr]);
    check_struct!(s, libc_ffi::sockaddr_in, "struct sockaddr_in", [
        sin_family, sin_port, sin_addr, sin_zero
    ]);
    check_struct!(s, libc_ffi::in6_addr, "struct in6_addr", [s6_addr]);
    check_struct!(s, libc_ffi::sockaddr_in6, "struct sockaddr_in6", [
        sin6_family, sin6_port, sin6_flowinfo, sin6_addr, sin6_scope_id
    ]);
    check_struct!(s, libc_ffi::sockaddr_un, "struct sockaddr_un", [sun_family, sun_path]);
    check_struct!(s, libc_ffi::sockaddr_ll, "struct sockaddr_ll", [
        sll_family, sll_protocol, sll_ifindex, sll_hatype, sll_pkttype, sll_halen, sll_addr
    ]);
    check_struct!(s, libc_ffi::ip_mreqn, "struct ip_mreqn", [
        imr_multiaddr, imr_address, imr_ifindex
    ]);
    check_struct!(s, libc_ffi::ipv6_mreq, "struct ipv6_mreq", [
        ipv6mr_multiaddr, ipv6mr_interface
    ]);
    check_struct!(s, libc_ffi::iovec, "struct iovec", [iov_base, iov_len]);
    check_struct!(s, libc_ffi::msghdr, "struct msghdr", [
        msg_name, msg_namelen, msg_iov, msg_iovlen, msg_control, msg_controllen, msg_flags
    ]);
    // On musl 64-bit, POSIX requires `socklen_t cmsg_len; int __pad1;`, making
    // _Alignof(struct cmsghdr) == 4 while Linux kernel & glibc use `size_t cmsg_len`
    // (align 8) and CMSG_ALIGN aligns to sizeof(size_t) == 8. Verify exact sizeof,
    // all field offsets, CMSG_ALIGN, and exact alignof on glibc (divisible on musl).
    s.push_u64(
        "sizeof(struct cmsghdr)",
        "sizeof(struct cmsghdr)",
        size_of::<libc_ffi::cmsghdr>() as u64,
    );
    s.push_u64(
        "CMSG_ALIGN(sizeof(struct cmsghdr))",
        "CMSG_ALIGN(sizeof(struct cmsghdr))",
        size_of::<libc_ffi::cmsghdr>() as u64,
    );
    if !is_musl {
        s.push_u64(
            "alignof(struct cmsghdr)",
            "_Alignof(struct cmsghdr)",
            align_of::<libc_ffi::cmsghdr>() as u64,
        );
    } else {
        s.push_u64(
            "alignof(struct cmsghdr) divides Rust align",
            format!("({}U % _Alignof(struct cmsghdr))", align_of::<libc_ffi::cmsghdr>()),
            0,
        );
    }
    s.push_u64(
        "offsetof(struct cmsghdr.cmsg_len)",
        "offsetof(struct cmsghdr, cmsg_len)",
        offset_of!(libc_ffi::cmsghdr, cmsg_len) as u64,
    );
    s.push_u64(
        "offsetof(struct cmsghdr.cmsg_level)",
        "offsetof(struct cmsghdr, cmsg_level)",
        offset_of!(libc_ffi::cmsghdr, cmsg_level) as u64,
    );
    s.push_u64(
        "offsetof(struct cmsghdr.cmsg_type)",
        "offsetof(struct cmsghdr, cmsg_type)",
        offset_of!(libc_ffi::cmsghdr, cmsg_type) as u64,
    );
    check_struct!(s, libc_ffi::i2c_msg, "struct i2c_msg", [addr, flags, len, buf]);
    check_struct!(s, libc_ffi::i2c_rdwr_ioctl_data, "struct i2c_rdwr_ioctl_data", [
        msgs, nmsgs
    ]);
    check_struct!(s, libc_ffi::mtd_info_user, "struct mtd_info_user", [
        mtd_type => "type", flags, size, erasesize, writesize, oobsize, padding
    ]);
    check_struct!(s, libc_ffi::erase_info_user, "struct erase_info_user", [start, length]);

    s
}

const UAPI_INCLUDES: &str = r#"
#define _GNU_SOURCE
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <sys/ioctl.h>
#include <linux/zte_npu_ctl.h>
#include <linux/zte_pon.h>
#include "zte_pon_shm.h"
#include "zx279133_sec.h"
"#;

const LIBC_FFI_INCLUDES: &str = r#"
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <time.h>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <netinet/icmp6.h>
#include <linux/if_packet.h>
#include <linux/i2c.h>
#include <linux/i2c-dev.h>
#include <linux/mroute.h>
#include <linux/mroute6.h>
#include <mtd/mtd-abi.h>
"#;

// These native probes require Linux UAPI and libc headers. The portable C/Rust
// SeqLock roundtrip below continues to exercise the frozen SHM layout on macOS.
#[cfg(target_os = "linux")]
#[test]
fn uapi_npu_pon_shm_sec_abi_parity() {
    let tmp = make_temp_dir("uapi");
    let uapi_inc = prepare_uapi_headers(&tmp);
    let repo = repo_root();
    let shm_inc = repo.join("package/zte/zte-pon-tools/src");
    let sec_inc = repo.join("package/zte/zx-sec-ctl/src");

    let spec = build_uapi_spec();
    assert!(
        spec.items.len() >= 550,
        "expected exhaustive coverage (>550 checks), got {}",
        spec.items.len()
    );

    let c_src = format!(
        "{}\nint main(void) {{\n{}\n    return 0;\n}}\n",
        UAPI_INCLUDES,
        spec.emit_c_prints()
    );
    let src_path = tmp.join("uapi_probe.c");
    let bin_path = tmp.join("uapi_probe");
    fs::write(&src_path, c_src).expect("write uapi_probe.c");

    let c_map = compile_and_run_c("gcc", &src_path, &bin_path, &[&uapi_inc, &shm_inc, &sec_inc]);
    spec.assert_matches(&c_map);

    let _ = fs::remove_dir_all(&tmp);
}

#[cfg(target_os = "linux")]
#[test]
fn libc_ffi_aarch64_linux_abi_parity() {
    let tmp = make_temp_dir("libc");
    let spec = build_libc_ffi_spec(false);

    let c_src = format!(
        "{}\nint main(void) {{\n{}\n    return 0;\n}}\n",
        LIBC_FFI_INCLUDES,
        spec.emit_c_prints()
    );
    let src_path = tmp.join("libc_probe.c");
    let bin_path = tmp.join("libc_probe");
    fs::write(&src_path, c_src).expect("write libc_probe.c");

    let c_map = compile_and_run_c("gcc", &src_path, &bin_path, &[]);
    spec.assert_matches(&c_map);

    let _ = fs::remove_dir_all(&tmp);
}


#[cfg(target_os = "macos")]
#[test]
fn darwin_host_io_abi_parity() {
    let tmp = make_temp_dir("darwin");
    let mut s = ParitySpec::default();
    macro_rules! check_host_flags {
        ($($flag:ident),*) => {
            $(check_i64!(s, stringify!($flag), libc_ffi::$flag);)*
        };
    }
    check_host_flags!(
        O_CREAT,
        O_EXCL,
        O_TRUNC,
        O_APPEND,
        O_CLOEXEC,
        O_NONBLOCK,
        CLOCK_MONOTONIC,
        SOL_SOCKET,
        SO_SNDTIMEO,
        SO_RCVTIMEO,
        EAGAIN,
        EWOULDBLOCK
    );
    check_struct!(
        s,
        libc_ffi::sockaddr_un,
        "struct sockaddr_un",
        [sun_len, sun_family, sun_path]
    );
    let src_path = tmp.join("host_io.c");
    fs::write(
        &src_path,
        format!(
            r#"
#include <stddef.h>
#include <stdio.h>
#include <errno.h>
#include <fcntl.h>
#include <time.h>
#include <sys/socket.h>
#include <sys/un.h>
int main(void) {{
{}
    return 0;
}}
"#,
            s.emit_c_prints()
        ),
    )
    .unwrap();
    s.assert_matches(&compile_and_run_c(
        "cc",
        &src_path,
        &tmp.join("host_io"),
        &[],
    ));
    fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn openwrt_musl_toolchain_static_assert_parity() {
    let staging = match env::var("STAGING_DIR") {
        Ok(v) if !v.is_empty() => PathBuf::from(v),
        _ => match env::var("HOME") {
            Ok(h) => PathBuf::from(h).join("build/iStoreOS-G100S-17N3/staging_dir"),
            Err(_) => return,
        },
    };
    let musl_gcc = staging.join(
        "toolchain-aarch64_cortex-a53_gcc-14.3.0_musl/bin/aarch64-openwrt-linux-musl-gcc",
    );
    if !musl_gcc.exists() {
        eprintln!(
            "skipping musl _Static_assert check: {} not found",
            musl_gcc.display()
        );
        return;
    }

    let tmp = make_temp_dir("musl");
    let uapi_inc = prepare_uapi_headers(&tmp);
    let repo = repo_root();
    let shm_inc = repo.join("package/zte/zte-pon-tools/src");
    let sec_inc = repo.join("package/zte/zx-sec-ctl/src");

    let uapi_spec = build_uapi_spec();
    let libc_spec = build_libc_ffi_spec(true);

    let uapi_src = format!("{}\n{}\n", UAPI_INCLUDES, uapi_spec.emit_static_asserts());
    let uapi_path = tmp.join("musl_uapi_asserts.c");
    fs::write(&uapi_path, uapi_src).expect("write musl_uapi_asserts.c");

    let out1 = Command::new(&musl_gcc)
        .env("STAGING_DIR", &staging)
        .args(["-std=gnu11", "-Wall", "-Wextra", "-Werror", "-fsyntax-only"])
        .arg("-I")
        .arg(&uapi_inc)
        .arg("-I")
        .arg(&shm_inc)
        .arg("-I")
        .arg(&sec_inc)
        .arg(&uapi_path)
        .output()
        .expect("run musl gcc on uapi asserts");
    assert!(
        out1.status.success(),
        "aarch64-openwrt-linux-musl-gcc UAPI _Static_assert failed:\n{}",
        String::from_utf8_lossy(&out1.stderr)
    );

    let libc_src = format!("{}\n{}\n", LIBC_FFI_INCLUDES, libc_spec.emit_static_asserts());
    let libc_path = tmp.join("musl_libc_asserts.c");
    fs::write(&libc_path, libc_src).expect("write musl_libc_asserts.c");

    let out2 = Command::new(&musl_gcc)
        .env("STAGING_DIR", &staging)
        .args(["-std=gnu11", "-Wall", "-Wextra", "-Werror", "-fsyntax-only"])
        .arg(&libc_path)
        .output()
        .expect("run musl gcc on libc asserts");
    assert!(
        out2.status.success(),
        "aarch64-openwrt-linux-musl-gcc libc_ffi _Static_assert failed:\n{}",
        String::from_utf8_lossy(&out2.stderr)
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn pon_shm_c_rust_seqlock_bidirectional_interop() {
    let tmp = make_temp_dir("shm_interop");
    let repo = repo_root();
    let shm_inc = repo.join("package/zte/zte-pon-tools/src");
    let shm_file = tmp.join("zte-pon.shm");

    let c_helper = r#"
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include "zte_pon_shm.h"

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    const char *mode = argv[1];
    const char *path = argv[2];
    int fd = open(path, O_RDWR | O_CREAT, 0644);
    if (fd < 0) { perror("open"); return 3; }
    if (ftruncate(fd, (off_t)sizeof(struct zte_pon_shm)) != 0) { perror("ftruncate"); return 4; }
    struct zte_pon_shm *shm = mmap(NULL, sizeof(*shm), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    if (shm == MAP_FAILED) { perror("mmap"); return 5; }

    if (strcmp(mode, "write") == 0) {
        memset(shm, 0, sizeof(*shm));
        zte_pon_shm_write_begin(shm);
        shm->magic = ZTE_PON_SHM_MAGIC;
        shm->version = ZTE_PON_SHM_VERSION;
        shm->static_gen = 7;
        shm->mono_ms = 0x1122334455667788ULL;
        shm->pid = 4242;
        shm->drv_present = 1;
        shm->epon_fec_flags = ZTE_EPON_FEC_VALID | ZTE_EPON_FEC_RX | ZTE_EPON_FEC_TX;
        shm->onu_id = 1234;
        shm->irq_cnt = 9876543210ULL;
        snprintf(shm->mode_str, sizeof(shm->mode_str), "XGS-PON");
        snprintf(shm->init_stage, sizeof(shm->init_stage), "ready");
        shm->pond_auth_status = -3;
        shm->vlan_ids[15] = 4094;
        shm->mcast_vids[15] = 3999;
        shm->pond_parse_errs = 42;
        snprintf(shm->olt_version, sizeof(shm->olt_version), "V2.1.3-OLT");
        shm->fac_has_loid_pw = 1;
        shm->pad_fac = 0x1234;
        snprintf(shm->fac_loid, sizeof(shm->fac_loid), "LOID123456");
        shm->opt_rx_dbm_x100 = -1845;
        shm->rx_dbm_ring[59] = -1845;
        shm->tx_dbm_ring[59] = 245;
        shm->fttr_flags = ZTE_FTTR_READY_VALID | ZTE_FTTR_ENABLED;
        shm->fttr_raw_ddm[9] = 0xAB;
        shm->npu_api = 2;
        shm->npu_zcam_used = 777;
        shm->sys_temp_cpu_x10 = 512;
        shm->npu_zx201_flags = ZTE_ZX201_READY_VALID | ZTE_ZX201_XMAC3_UP;
        shm->port_count = 6;
        snprintf(shm->ports[5].name, sizeof(shm->ports[5].name), "lan5");
        shm->ports[5].speed_mbps = 2500;
        shm->ports[5].tx_bps = 1234567890ULL;
        shm->vlan_count = 8;
        shm->vlans[7].vid = 41;
        shm->vlans[7].tx_bytes = 99887766ULL;
        shm->flow_count = 16;
        shm->flows[15].gem_id = 2048;
        shm->flows[15].aes_enable = 1;
        shm->l2br_slot_count = 4;
        shm->l2br_slots[3].active = 1;
        shm->l2br_slots[3].tx_pkts = 55555;
        snprintf(shm->l2br_slots[3].lan_ports, sizeof(shm->l2br_slots[3].lan_ports), "lan1 lan2");
        zte_pon_shm_write_end(shm);
    } else if (strcmp(mode, "verify") == 0) {
        struct zte_pon_shm snap;
        if (!zte_pon_shm_read_snapshot(shm, &snap)) {
            fprintf(stderr, "C zte_pon_shm_read_snapshot failed\n");
            return 10;
        }
        if (snap.static_gen != 99 || snap.mono_ms != 0xAABBCCDDEEFF0011ULL ||
            snap.onu_id != 567 || snap.opt_rx_dbm_x100 != -2130 ||
            snap.rx_dbm_ring[59] != -2130 || snap.fttr_flags != ZTE_FTTR_GPON_VALID ||
            snap.npu_zx201_flags != ZTE_ZX201_SPI_LINKS ||
            snap.ports[5].speed_mbps != 10000 || snap.vlans[7].vid != 85 ||
            snap.flows[15].alloc_id != 300 || snap.l2br_slots[3].tx_pkts != 88888 ||
            strcmp(snap.l2br_slots[3].lan_ports, "lan3 lan4") != 0 ||
            strcmp(snap.olt_version, "RUST-OLT-9") != 0) {
            fprintf(stderr, "C verify sentinel mismatch\n");
            return 11;
        }
    } else {
        return 2;
    }

    munmap(shm, sizeof(*shm));
    close(fd);
    return 0;
}
"#;
    let c_path = tmp.join("shm_interop.c");
    let c_bin = tmp.join("shm_interop");
    fs::write(&c_path, c_helper).expect("write shm_interop.c");

    let cc = Command::new("gcc")
        .args(["-std=gnu11", "-Wall", "-Wextra", "-Werror"])
        .arg("-I")
        .arg(&shm_inc)
        .arg(&c_path)
        .arg("-o")
        .arg(&c_bin)
        .output()
        .expect("compile shm_interop");
    assert!(
        cc.status.success(),
        "failed to compile shm_interop:\n{}",
        String::from_utf8_lossy(&cc.stderr)
    );

    // Direction A: C writes SHM -> Rust reads via shm_read_snapshot
    let w_out = Command::new(&c_bin)
        .arg("write")
        .arg(&shm_file)
        .output()
        .expect("run C writer");
    assert!(
        w_out.status.success(),
        "C writer failed: {}",
        String::from_utf8_lossy(&w_out.stderr)
    );

    let fd = libc_ffi::OwnedFd::open(
        shm_file.to_str().unwrap(),
        libc_ffi::O_RDWR,
        0,
    )
    .expect("open shm file");
    let ptr = unsafe {
        libc_ffi::mmap(
            std::ptr::null_mut(),
            size_of::<uapi_shm::zte_pon_shm>(),
            libc_ffi::PROT_READ | libc_ffi::PROT_WRITE,
            libc_ffi::MAP_SHARED,
            fd.raw(),
            0,
        )
    };
    assert_ne!(ptr, libc_ffi::MAP_FAILED, "mmap failed");
    let shm_ptr = ptr as *mut uapi_shm::zte_pon_shm;

    let snap = unsafe { uapi_shm::shm_read_snapshot(shm_ptr) }
        .expect("Rust shm_read_snapshot failed on C-written SHM");
    assert_eq!(snap.magic, uapi_shm::ZTE_PON_SHM_MAGIC);
    assert_eq!(snap.version, uapi_shm::ZTE_PON_SHM_VERSION);
    assert_eq!(snap.static_gen, 7);
    assert_eq!(snap.mono_ms, 0x1122_3344_5566_7788);
    assert_eq!(snap.pid, 4242);
    assert_eq!(snap.drv_present, 1);
    assert_eq!(
        snap.epon_fec_flags,
        uapi_shm::ZTE_EPON_FEC_VALID | uapi_shm::ZTE_EPON_FEC_RX | uapi_shm::ZTE_EPON_FEC_TX
    );
    assert_eq!(snap.onu_id, 1234);
    assert_eq!(snap.irq_cnt, 9_876_543_210);
    assert_eq!(libc_ffi::cstr_from_buf(&snap.mode_str), "XGS-PON");
    assert_eq!(libc_ffi::cstr_from_buf(&snap.init_stage), "ready");
    assert_eq!(snap.pond_auth_status, -3);
    assert_eq!(snap.vlan_ids[15], 4094);
    assert_eq!(snap.mcast_vids[15], 3999);
    assert_eq!(snap.pond_parse_errs, 42);
    assert_eq!(libc_ffi::cstr_from_buf(&snap.olt_version), "V2.1.3-OLT");
    assert_eq!(snap.fac_has_loid_pw, 1);
    assert_eq!(snap.pad_fac, 0x1234);
    assert_eq!(libc_ffi::cstr_from_buf(&snap.fac_loid), "LOID123456");
    assert_eq!(snap.opt_rx_dbm_x100, -1845);
    assert_eq!(snap.rx_dbm_ring[59], -1845);
    assert_eq!(snap.tx_dbm_ring[59], 245);
    assert_eq!(
        snap.fttr_flags,
        uapi_shm::ZTE_FTTR_READY_VALID | uapi_shm::ZTE_FTTR_ENABLED
    );
    assert_eq!(snap.fttr_raw_ddm[9], 0xAB);
    assert_eq!(snap.npu_api, 2);
    assert_eq!(snap.npu_zcam_used, 777);
    assert_eq!(snap.sys_temp_cpu_x10, 512);
    assert_eq!(
        snap.npu_zx201_flags,
        uapi_shm::ZTE_ZX201_READY_VALID | uapi_shm::ZTE_ZX201_XMAC3_UP
    );
    assert_eq!(snap.port_count, 6);
    assert_eq!(libc_ffi::cstr_from_buf(&snap.ports[5].name), "lan5");
    assert_eq!(snap.ports[5].speed_mbps, 2500);
    assert_eq!(snap.ports[5].tx_bps, 1_234_567_890);
    assert_eq!(snap.vlan_count, 8);
    assert_eq!(snap.vlans[7].vid, 41);
    assert_eq!(snap.vlans[7].tx_bytes, 99_887_766);
    assert_eq!(snap.flow_count, 16);
    assert_eq!(snap.flows[15].gem_id, 2048);
    assert_eq!(snap.flows[15].aes_enable, 1);
    assert_eq!(snap.l2br_slot_count, 4);
    assert_eq!(snap.l2br_slots[3].active, 1);
    assert_eq!(snap.l2br_slots[3].tx_pkts, 55555);
    assert_eq!(libc_ffi::cstr_from_buf(&snap.l2br_slots[3].lan_ports), "lan1 lan2");

    // Direction B: Rust writes SHM via shm_write_begin/end -> C verifies via zte_pon_shm_read_snapshot
    unsafe {
        uapi_shm::shm_write_begin(shm_ptr);
        (*shm_ptr).magic = uapi_shm::ZTE_PON_SHM_MAGIC;
        (*shm_ptr).version = uapi_shm::ZTE_PON_SHM_VERSION;
        (*shm_ptr).static_gen = 99;
        (*shm_ptr).mono_ms = 0xAABB_CCDD_EEFF_0011;
        (*shm_ptr).onu_id = 567;
        (*shm_ptr).opt_rx_dbm_x100 = -2130;
        (*shm_ptr).rx_dbm_ring[59] = -2130;
        (*shm_ptr).fttr_flags = uapi_shm::ZTE_FTTR_GPON_VALID;
        (*shm_ptr).npu_zx201_flags = uapi_shm::ZTE_ZX201_SPI_LINKS;
        (*shm_ptr).ports[5].speed_mbps = 10000;
        (*shm_ptr).vlans[7].vid = 85;
        (*shm_ptr).flows[15].alloc_id = 300;
        (*shm_ptr).l2br_slots[3].tx_pkts = 88888;
        libc_ffi::copy_str_to_buf(&mut (*shm_ptr).l2br_slots[3].lan_ports, "lan3 lan4");
        libc_ffi::copy_str_to_buf(&mut (*shm_ptr).olt_version, "RUST-OLT-9");
        uapi_shm::shm_write_end(shm_ptr);
        libc_ffi::munmap(ptr, size_of::<uapi_shm::zte_pon_shm>());
    }
    drop(fd);

    let v_out = Command::new(&c_bin)
        .arg("verify")
        .arg(&shm_file)
        .output()
        .expect("run C verifier");
    assert!(
        v_out.status.success(),
        "C verifier failed on Rust-written SHM: {}",
        String::from_utf8_lossy(&v_out.stderr)
    );

    let _ = fs::remove_dir_all(&tmp);
}
