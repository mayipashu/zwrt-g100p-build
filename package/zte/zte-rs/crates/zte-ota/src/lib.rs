// SPDX-License-Identifier: GPL-2.0-only
//! `zte-ota`: Pure-Rust, zero-idle-RAM, 5-layer anti-brick OTA upgrade engine for ZWRT 2.0.

pub mod board;
pub mod config;
pub mod engine;
pub mod json;
pub mod semver;
pub mod sha256;
pub mod state;
mod transaction;
mod transport;

use std::io::{self, Read, Write};
use std::path::Path;

use crate::engine::{
    apply, cancel, check, config_get, config_set, download, json_error, status, verify,
    ApplyRequest, CheckRequest, DownloadRequest, LinuxOtaOps, OtaOps, VerifyRequest,
};
use crate::json::{parse_rpc_input, JsonValue};

fn is_applet_argv0(arg: &str) -> bool {
    let base = arg.rsplit('/').next().unwrap_or(arg);
    matches!(base, "zte-ota" | "zwrt-ota" | "zte-core" | "zwrt-core")
}

fn print_usage() {
    let _ = io::stdout().write_all(
        b"zte-ota (ZWRT 2.0 Anti-Brick OTA Upgrade Engine)\n\
Usage:\n\
  zte-ota status\n\
  zte-ota check [--force] [--background] [--channel <stable|beta>]\n\
  zte-ota download [--background] [--source <auto|direct|proxy|custom>] [--keep-config|--no-keep-config]\n\
  zte-ota verify [--keep-config|--no-keep-config]\n\
  zte-ota apply [--keep-config|--no-keep-config]\n\
  zte-ota cancel\n\
  zte-ota config-get\n\
  zte-ota config-set --stdin\n\
  zte-ota rpc <status|check|download|verify|apply|cancel|config_get|config_set>\n\
  zte-ota --help\n",
    );
}

fn read_all_stdin() -> Result<String, String> {
    let mut buf = String::new();
    io::stdin().take(16385)
        .read_to_string(&mut buf)
        .map_err(|e| format!("failed to read stdin: {e}"))?;
    if buf.len() > 16384 { return Err("请求内容过大".into()); }
    Ok(buf)
}

fn write_line(s: &str) {
    let mut out = io::stdout();
    let _ = out.write_all(s.as_bytes());
    if !s.ends_with('\n') {
        let _ = out.write_all(b"\n");
    }
    let _ = out.flush();
}

/// Execute an `rpcd` / `ubus` method with optional JSON object stdin, ALWAYS returning a single
/// valid JSON object string (never panicking; operational errors become `{"ok":false,"error":"..."}`).
pub fn run_rpc_dispatch(
    method: &str,
    stdin_json: &str,
    sysroot: Option<&Path>,
    ops: &dyn OtaOps,
) -> String {
    let res = (|| -> Result<String, String> {
        let params = parse_rpc_input(stdin_json)?;
        match method {
            "status" => status(sysroot, ops),
            "check" => {
                let force = params
                    .get("force")
                    .and_then(JsonValue::as_bool_lenient)
                    .unwrap_or(false);
                let background = params
                    .get("background")
                    .and_then(JsonValue::as_bool_lenient)
                    .unwrap_or(false);
                let channel = params
                    .get("channel")
                    .and_then(JsonValue::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                check(
                    sysroot,
                    ops,
                    CheckRequest {
                        force,
                        background,
                        channel,
                    },
                )
            }
            "download" => {
                let background = params
                    .get("background")
                    .and_then(JsonValue::as_bool_lenient)
                    .unwrap_or(false);
                let source = params
                    .get("source")
                    .and_then(JsonValue::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let keep_config = params
                    .get("keep_config")
                    .and_then(JsonValue::as_bool_lenient)
                    .unwrap_or(true);
                download(
                    sysroot,
                    ops,
                    DownloadRequest {
                        background,
                        source,
                        keep_config,
                        is_worker: false,
                    },
                )
            }
            "verify" => {
                let keep_config = params
                    .get("keep_config")
                    .and_then(JsonValue::as_bool_lenient)
                    .unwrap_or(true);
                verify(sysroot, ops, VerifyRequest { keep_config })
            }
            "apply" => {
                let keep_config = params
                    .get("keep_config")
                    .and_then(JsonValue::as_bool_lenient)
                    .unwrap_or(true);
                apply(sysroot, ops, ApplyRequest { keep_config })
            }
            "cancel" => cancel(sysroot, ops),
            "config_get" => config_get(sysroot),
            "config_set" => config_set(sysroot, ops, &params),
            _ => Err(format!("unknown RPC method '{method}'")),
        }
    })();

    match res {
        Ok(json) => json,
        Err(err) => json_error(&err),
    }
}

fn parse_check_args(args: &[String], force_sync: bool) -> Result<CheckRequest, String> {
    let mut req = CheckRequest::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--force" | "-f" => req.force = true,
            "--background" | "-b" => {
                if !force_sync {
                    req.background = true;
                }
            }
            "--channel" | "-c" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--channel requires a value (stable|beta)".to_string())?;
                req.channel = Some(val.clone());
            }
            other => return Err(format!("unknown check option '{other}'")),
        }
        i += 1;
    }
    if force_sync {
        req.background = false;
    }
    Ok(req)
}

fn parse_download_args(args: &[String], force_sync: bool) -> Result<DownloadRequest, String> {
    let mut req = DownloadRequest::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--background" | "-b" => {
                if !force_sync {
                    req.background = true;
                }
            }
            "--source" | "-s" => {
                i += 1;
                let val = args.get(i).ok_or_else(|| {
                    "--source requires a value (auto|direct|proxy|custom)".to_string()
                })?;
                req.source = Some(val.clone());
            }
            "--keep-config" => req.keep_config = true,
            "--no-keep-config" | "-n" => req.keep_config = false,
            other => return Err(format!("unknown download option '{other}'")),
        }
        i += 1;
    }
    if force_sync {
        req.background = false;
        req.is_worker = true;
    }
    Ok(req)
}

fn parse_keep_config_args(args: &[String], cmd_name: &str) -> Result<bool, String> {
    let mut keep_config = true;
    for arg in args {
        match arg.as_str() {
            "--keep-config" => keep_config = true,
            "--no-keep-config" | "-n" => keep_config = false,
            other => return Err(format!("unknown {cmd_name} option '{other}'")),
        }
    }
    Ok(keep_config)
}

/// Multi-call CLI entrypoint wired into `zte-core` as applet `"zte-ota"`.
pub fn run_cli(args: &[String]) -> i32 {
    let slice = match args.first() {
        Some(first) if is_applet_argv0(first) => &args[1..],
        _ => args,
    };

    let Some(subcmd) = slice.first().map(String::as_str) else {
        print_usage();
        return 2;
    };

    if matches!(subcmd, "-h" | "--help" | "help") {
        print_usage();
        return 0;
    }

    let rest = &slice[1..];
    let ops = LinuxOtaOps;

    if subcmd == "rpc" {
        let Some(method) = rest.first().map(String::as_str) else {
            write_line(&json_error("missing RPC method name"));
            return 0;
        };
        let raw_in = match read_all_stdin() {
            Ok(s) => s,
            Err(e) => {
                write_line(&json_error(&e));
                return 0;
            }
        };
        let out = run_rpc_dispatch(method, &raw_in, None, &ops);
        write_line(&out);
        // Always exit 0 on `rpc` so OpenWrt `rpcd` cleanly forwards structured JSON errors.
        return 0;
    }

    let result: Result<String, (i32, String)> = match subcmd {
        "_apply-worker" if rest.len() == 1 => transaction::launch_flash(&rest[0], &ops).map_err(|e| (1, e)),
        "_boot-probe" if rest.is_empty() => transaction::confirm_attempt(None, &ops, false).map_err(|e| (1, e)),
        "boot-confirm" if rest.is_empty() => transaction::boot_confirm(None, &ops).map_err(|e| (1, e)),
        "status" => {
            if !rest.is_empty() {
                Err((2, format!("unexpected argument '{}'", rest[0])))
            } else {
                status(None, &ops).map_err(|e| (1, e))
            }
        }
        "check" => match parse_check_args(rest, false) {
            Ok(req) => check(None, &ops, req).map_err(|e| (1, e)),
            Err(e) => Err((2, e)),
        },
        "_check-worker" => match parse_check_args(rest, true) {
            Ok(req) => check(None, &ops, req).map_err(|e| (1, e)),
            Err(e) => Err((2, e)),
        },
        "download" => match parse_download_args(rest, false) {
            Ok(req) => download(None, &ops, req).map_err(|e| (1, e)),
            Err(e) => Err((2, e)),
        },
        "_download-worker" => match parse_download_args(rest, true) {
            Ok(req) => download(None, &ops, req).map_err(|e| (1, e)),
            Err(e) => Err((2, e)),
        },
        "verify" => match parse_keep_config_args(rest, "verify") {
            Ok(keep_config) => verify(None, &ops, VerifyRequest { keep_config }).map_err(|e| (1, e)),
            Err(e) => Err((2, e)),
        },
        "apply" => match parse_keep_config_args(rest, "apply") {
            Ok(keep_config) => apply(None, &ops, ApplyRequest { keep_config }).map_err(|e| (1, e)),
            Err(e) => Err((2, e)),
        },
        "cancel" => {
            if !rest.is_empty() {
                Err((2, format!("unexpected argument '{}'", rest[0])))
            } else {
                cancel(None, &ops).map_err(|e| (1, e))
            }
        }
        "config-get" | "config_get" => {
            if !rest.is_empty() {
                Err((2, format!("unexpected argument '{}'", rest[0])))
            } else {
                config_get(None).map_err(|e| (1, e))
            }
        }
        "config-set" | "config_set" => {
            let mut use_stdin = false;
            let mut bad_arg: Option<String> = None;
            for arg in rest {
                if arg == "--stdin" {
                    use_stdin = true;
                } else {
                    bad_arg = Some(arg.clone());
                    break;
                }
            }
            if let Some(arg) = bad_arg {
                Err((2, format!("unknown config-set option '{arg}'")))
            } else if !use_stdin {
                Err((2, "config-set requires --stdin with JSON payload".to_string()))
            } else {
                match read_all_stdin().and_then(|s| parse_rpc_input(&s)) {
                    Ok(patch) => config_set(None, &ops, &patch).map_err(|e| (1, e)),
                    Err(e) => Err((1, e)),
                }
            }
        }
        other => Err((2, format!("unknown subcommand '{other}'"))),
    };

    match result {
        Ok(json) => {
            write_line(&json);
            0
        }
        Err((code, msg)) => {
            write_line(&json_error(&msg));
            code
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::DownloadProgressContext;
    use crate::json::parse_json;
    use crate::sha256::sha256_hex;
    use std::cell::RefCell;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    struct RpcMockOps {
        manifest: String,
        fw_bytes: Vec<u8>,
        flashed: RefCell<Vec<bool>>,
    }

    impl OtaOps for RpcMockOps {
        fn now_sec(&self) -> u64 {
            1_734_200_100
        }

        fn fetch_text(&self, _url: &str) -> Result<String, String> {
            Ok(self.manifest.clone())
        }

        fn download_file(
            &self,
            _url: &str,
            dest_path: &Path,
            ctx: &mut DownloadProgressContext<'_>,
        ) -> Result<(), String> {
            if let Some(p) = dest_path.parent() {
                fs::create_dir_all(p).map_err(|e| e.to_string())?;
            }
            fs::write(dest_path, &self.fw_bytes).map_err(|e| e.to_string())?;
            ctx.state.bytes_done = self.fw_bytes.len() as u64;
            ctx.state.percent = 100;
            Ok(())
        }

        fn run_sysupgrade_test(&self, _image_path: &Path, _keep_config: bool) -> Result<(), String> {
            Ok(())
        }

        fn spawn_sysupgrade_flash(
            &self,
            _image_path: &Path,
            keep_config: bool,
        ) -> Result<(), String> {
            self.flashed.borrow_mut().push(keep_config);
            Ok(())
        }

        fn spawn_background_worker(&self, _worker_args: &[String]) -> Result<u32, String> {
            Ok(8888)
        }

        fn authenticate(&self, _: &Path, _: &Path) -> Result<(), String> { Ok(()) }
    }

    fn make_rpc_sysroot(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "zte-ota-rpc-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("proc/device-tree")).unwrap();
        fs::create_dir_all(root.join("etc/config")).unwrap();
        fs::create_dir_all(root.join("var/run/zte-ota")).unwrap();
        fs::create_dir_all(root.join("tmp/zte-ota")).unwrap();
        fs::write(
            root.join("proc/device-tree/compatible"),
            b"zte,g100s-17n3\0zte,zx279133\0",
        )
        .unwrap();
        fs::write(
            root.join("proc/mtd"),
            "dev: size erasesize name\nmtd4: 01000000 00020000 \"kernel\"\nmtd5: 1d000000 00020000 \"ubi\"\n",
        )
        .unwrap();
        fs::write(
            root.join("proc/meminfo"),
            "MemTotal: 475136 kB\nMemAvailable: 300000 kB\n",
        )
        .unwrap();
        fs::write(root.join("etc/zwrt_version"), "2.0.0\n").unwrap();
        fs::create_dir_all(root.join("rom/etc")).unwrap();
        fs::create_dir_all(root.join("proc/sys/kernel/random")).unwrap();
        fs::copy(root.join("etc/zwrt_version"), root.join("rom/etc/zwrt_version")).unwrap();
        fs::write(root.join("rom/etc/zwrt_sequence"), "200").unwrap();
        fs::write(root.join("proc/sys/kernel/random/boot_id"), "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa").unwrap();
        fs::write(root.join("proc/sys/kernel/random/uuid"), "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb").unwrap();
        root
    }

    #[test]
    fn rpc_dispatch_handles_all_8_methods_and_structured_errors() {
        let root = make_rpc_sysroot("all8");
        let fw = vec![0xAAu8; 4096];
        let sha = sha256_hex(&fw);
        let manifest = format!(
            r#"{{
              "schema": "zwrt-ota-manifest/v1",
              "generated_at": "2026-12-15T12:00:00Z",
              "channels": {{
                "stable": {{
                  "release_sequence": 202, "expires_at": 2000000000,
                  "build_id": "123456789abcdef0123456789abcdef012345678",
                  "version": "2.0.2",
                  "published_at": "2026-12-15T12:00:00Z",
                  "notes": "Security and stability updates.",
                  "min_version": "1.0.0",
                  "boards": {{
                    "zte,g100s-17n3": {{
                      "filename": "zwrt-2.0.2.bin",
                      "size": {},
                      "sha256": "{sha}",
                      "compat_version": "2.0",
                      "url": "https://github.com/Heroicus/ZWRT-G100S-17N3/releases/download/v2.0.2/zwrt-2.0.2.bin"
                    }}
                  }}
                }},
                "beta": null
              }}
            }}"#,
            fw.len()
        );
        let ops = RpcMockOps {
            manifest,
            fw_bytes: fw,
            flashed: RefCell::new(Vec::new()),
        };

        // 1. status
        let s = parse_json(&run_rpc_dispatch("status", "", Some(&root), &ops)).unwrap();
        assert_eq!(s.get_bool("ok"), Some(true));
        assert_eq!(s.get_str("phase"), Some("idle"));

        // 2. config_get + config_set
        let cg = parse_json(&run_rpc_dispatch("config_get", "{}", Some(&root), &ops)).unwrap();
        assert_eq!(cg.get_bool("ok"), Some(true));
        let cs = parse_json(&run_rpc_dispatch(
            "config_set",
            r#"{"channel":"stable","mirror_mode":"auto","check_interval_hours":6}"#,
            Some(&root),
            &ops,
        ))
        .unwrap();
        assert_eq!(cs.get_bool("ok"), Some(true));
        assert_eq!(
            cs.get("config").and_then(|c| c.get_u64("check_interval_hours")),
            Some(6)
        );

        // 3. check
        let ck = parse_json(&run_rpc_dispatch("check", r#"{"force":true}"#, Some(&root), &ops)).unwrap();
        assert_eq!(ck.get_bool("ok"), Some(true));
        assert_eq!(ck.get_bool("update_available"), Some(true));

        // 4. download
        let dl = parse_json(&run_rpc_dispatch(
            "download",
            r#"{"background":false,"source":"auto","keep_config":true}"#,
            Some(&root),
            &ops,
        ))
        .unwrap();
        assert_eq!(dl.get_bool("ok"), Some(true));
        assert_eq!(dl.get_str("phase"), Some("ready"));

        // 5. verify
        let vf = parse_json(&run_rpc_dispatch("verify", r#"{"keep_config":false}"#, Some(&root), &ops)).unwrap();
        assert_eq!(vf.get_bool("ok"), Some(true));
        assert_eq!(vf.get_bool("ready_to_flash"), Some(true));

        // 6. apply (passes keep_config=false -> -n)
        let ap = parse_json(&run_rpc_dispatch("apply", r#"{"keep_config":false}"#, Some(&root), &ops)).unwrap();
        assert_eq!(ap.get_bool("ok"), Some(true));
        assert_eq!(ap.get_str("phase"), Some("flashing"));
        assert_eq!(ap.get_bool("keep_config"), Some(false));
        assert_eq!(*ops.flashed.borrow(), vec![false]);

        // 7. cancel during flashing returns structured ok=false error
        let cn = parse_json(&run_rpc_dispatch("cancel", "{}", Some(&root), &ops)).unwrap();
        assert_eq!(cn.get_bool("ok"), Some(false));
        assert!(cn.get_str("error").unwrap().contains("无法取消"));

        // 8. unknown method & malformed JSON return structured ok=false errors
        let unk = parse_json(&run_rpc_dispatch("drop_table", "{}", Some(&root), &ops)).unwrap();
        assert_eq!(unk.get_bool("ok"), Some(false));
        let bad = parse_json(&run_rpc_dispatch("status", "{not json", Some(&root), &ops)).unwrap();
        assert_eq!(bad.get_bool("ok"), Some(false));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cli_arg_parsers_and_help_exit_codes() {
        assert_eq!(run_cli(&["zte-ota".into(), "--help".into()]), 0);
        assert_eq!(run_cli(&["zte-ota".into(), "-h".into()]), 0);
        assert_eq!(run_cli(&["zte-ota".into()]), 2);

        let chk = parse_check_args(
            &[
                "--force".into(),
                "--background".into(),
                "--channel".into(),
                "beta".into(),
            ],
            false,
        )
        .unwrap();
        assert!(chk.force);
        assert!(chk.background);
        assert_eq!(chk.channel.as_deref(), Some("beta"));

        let chk_worker = parse_check_args(&["--background".into()], true).unwrap();
        assert!(!chk_worker.background);

        let dl = parse_download_args(
            &[
                "--background".into(),
                "--source".into(),
                "proxy".into(),
                "--no-keep-config".into(),
            ],
            false,
        )
        .unwrap();
        assert!(dl.background);
        assert_eq!(dl.source.as_deref(), Some("proxy"));
        assert!(!dl.keep_config);

        assert!(parse_keep_config_args(&["--keep-config".into()], "apply").unwrap());
        assert!(!parse_keep_config_args(&["--no-keep-config".into()], "apply").unwrap());
        assert!(parse_keep_config_args(&["--bogus".into()], "apply").is_err());
    }
}
