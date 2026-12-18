// SPDX-License-Identifier: GPL-2.0-only
//! Wi-Fi 7 MLO controller (`zte-wifi7`): flock concurrency guard, JSON reply, and detached worker.

pub mod engine;
pub mod parsers;

use std::ffi::CString;
use std::fs;
use std::io::Write;
use std::os::raw::c_int;
use std::os::unix::ffi::OsStrExt;
use zte_sys::json::JsonWriter;
use zte_sys::libc_ffi::{
    close, flock, open, signal, LOCK_EX, LOCK_NB, O_CLOEXEC, O_CREAT, O_RDWR, O_WRONLY, SIGHUP,
    SIG_IGN,
};

use crate::common::{read_first_line, resolve_path, UmaskGuard};
use self::engine::{MloState, Wifi7Context, STATE_DIR};
use self::parsers::sanitize_ssid_for_json;

extern "C" {
    fn fork() -> c_int;
    fn dup2(oldfd: c_int, newfd: c_int) -> c_int;
    fn _exit(status: c_int) -> !;
}

pub fn render_reply_json(st: &MloState, err: &str) -> String {
    let ok = err.is_empty();
    let clean_ssid = sanitize_ssid_for_json(&st.ssid);
    let mut w = JsonWriter::with_capacity(384);
    w.begin_obj();
    w.kv_bool("ok", ok);
    w.kv_str("error", err);
    w.key_obj("mlo");
    w.kv_bool("supported", st.supported);
    w.kv_bool("configured", st.configured);
    w.kv_bool("managed", st.managed);
    w.kv_bool("legacy", st.legacy);
    w.kv_bool("active", st.active);
    w.kv_u64("links", st.links as u64);
    w.kv_bool("pending", st.pending);
    w.kv_str("ssid", &clean_ssid);
    w.kv_str("reason", &st.reason);
    w.kv_str("last_error", &st.last_error);
    w.end_obj();
    w.end_obj();
    w.into_string()
}

fn print_reply(st: &MloState, err: &str) {
    let out = render_reply_json(st, err);
    let mut stdout = std::io::stdout().lock();
    let _ = writeln!(stdout, "{out}");
    let _ = stdout.flush();
}

/// Execution strategy for `set-mlo` background work (`Fork` in production CLI, `Sync` in unit tests).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyMode {
    Fork,
    Sync,
}

pub fn run(cli_args: &[String]) -> i32 {
    run_with_mode(cli_args, ApplyMode::Fork)
}

pub fn run_with_mode(cli_args: &[String], mode: ApplyMode) -> i32 {
    let _umask = UmaskGuard::set(0o077);
    let mut ctx = Wifi7Context::new();
    let cmd = cli_args.first().map(|s| s.as_str()).unwrap_or("");
    // Only the synchronous defaults hook uses the process exit status.
    let mut exit_code = i32::from(cmd == "migrate-lowlat");

    let state_dir = resolve_path(STATE_DIR);
    if fs::create_dir_all(&state_dir).is_err() {
        print_reply(&ctx.state, "无法建立运行状态目录");
        return exit_code;
    }

    let lock_path = state_dir.join("lock");
    let Ok(c_lock) = CString::new(lock_path.as_os_str().as_bytes()) else {
        print_reply(&ctx.state, "无法建立运行状态目录");
        return exit_code;
    };
    let lock_fd = unsafe { open(c_lock.as_ptr(), O_WRONLY | O_CREAT | O_CLOEXEC, 0o600) };
    if lock_fd < 0 {
        print_reply(&ctx.state, "无法建立运行状态目录");
        return exit_code;
    }

    let locked = unsafe { flock(lock_fd, LOCK_EX | LOCK_NB) == 0 };
    if !locked {
        ctx.state.pending = true;
    }

    let arg = cli_args.get(1).map(|s| s.as_str()).unwrap_or("");
    if locked && matches!((cmd, cli_args.len(), arg),
        ("migrate-lowlat", 1, _) | ("heal", 1, _) | ("set-mlo", 2, "0" | "1"))
    {
        ctx.prepare_for_write();
    } else {
        ctx.prepare();
    }
    if !ctx.state.pending {
        let res_path = state_dir.join("result");
        if let Ok(meta) = fs::metadata(&res_path) {
            if meta.len() > 0 {
                if let Some(line) = read_first_line(&res_path) {
                    ctx.state.last_error = line;
                }
            }
        }
    }

    match (cmd, cli_args.len(), arg) {
        ("status", 1, _) => {
            print_reply(&ctx.state, "");
        }
        ("heal", 1, _) => {
            if ctx.state.pending {
                print_reply(&ctx.state, "已有无线操作正在处理");
                exit_code = 1;
            } else {
                match ctx.heal_mlo() {
                    Ok(_) => {
                        print_reply(&ctx.state, "");
                        exit_code = 0;
                    }
                    Err(err) => {
                        print_reply(&ctx.state, err);
                        exit_code = 1;
                    }
                }
            }
        }
        ("migrate-lowlat", 1, _) => match ctx.migrate_lowlat() {
            Ok(()) => {
                print_reply(&ctx.state, "");
                exit_code = 0;
            }
            Err(err) => print_reply(&ctx.state, err),
        },
        ("set-mlo", 2, "0") | ("set-mlo", 2, "1") => {
            let target: u8 = if arg == "1" { 1 } else { 0 };
            if ctx.state.pending {
                print_reply(&ctx.state, "已有无线操作正在处理");
            } else if !ctx.state.supported {
                let err = ctx.state.reason.clone();
                print_reply(&ctx.state, &err);
            } else if target == 1 && ctx.state.legacy {
                let err = ctx.state.reason.clone();
                print_reply(&ctx.state, &err);
            } else if target == 1 && ctx.state.managed {
                if ctx.state.active {
                    print_reply(&ctx.state, "");
                } else {
                    let err = ctx.state.reason.clone();
                    print_reply(&ctx.state, &err);
                }
            } else if target == 0 && !ctx.state.managed {
                print_reply(&ctx.state, "");
            } else {
                let previous: u8 = if ctx.state.configured { 1 } else { 0 };
                ctx.state.pending = true;
                ctx.state.last_error.clear();

                match mode {
                    ApplyMode::Sync => {
                        print_reply(&ctx.state, "");
                        ctx.run_apply(target, previous);
                    }
                    ApplyMode::Fork => {
                        let _ = std::io::stdout().flush();
                        let pid = unsafe { fork() };
                        if pid < 0 {
                            ctx.state.pending = false;
                            print_reply(&ctx.state, "无法启动无线切换任务");
                        } else if pid == 0 {
                            // Detached child holds lock_fd until apply() + finish() complete.
                            unsafe {
                                signal(SIGHUP, SIG_IGN);
                                let devnull = b"/dev/null\0".as_ptr() as *const _;
                                let null_fd = open(devnull, O_RDWR, 0);
                                if null_fd >= 0 {
                                    let _ = dup2(null_fd, 0);
                                    let _ = dup2(null_fd, 1);
                                    let _ = dup2(null_fd, 2);
                                    if null_fd > 2 {
                                        close(null_fd);
                                    }
                                }
                            }
                            ctx.run_apply(target, previous);
                            unsafe {
                                close(lock_fd);
                                _exit(0);
                            }
                        } else {
                            // Parent prints immediate pending reply and closes its dup of lock_fd.
                            print_reply(&ctx.state, "");
                        }
                    }
                }
            }
        }
        _ => {
            print_reply(&ctx.state, "参数无效");
        }
    }

    unsafe {
        close(lock_fd);
    }
    exit_code
}
