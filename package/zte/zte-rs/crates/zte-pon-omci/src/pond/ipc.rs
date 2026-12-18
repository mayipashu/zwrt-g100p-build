// SPDX-License-Identifier: GPL-2.0-only
//! Non-blocking 8-slot UNIX socket IPC server and `zte-pondctl` client (`main.c` parity).

#![allow(dead_code)]

use crate::ctx::{PondCtx, ZTE_PON_SOCK_PATH};
use crate::omci_flow::{format_datapath_json, format_events_json, format_status_json};
use crate::os_ffi::{
    accept, bind, chmod_path, close, connect, copy_str_to_buf, listen, monotonic_ms, read, send,
    set_nonblock_cloexec, sockaddr_un, socket, socklen_t, unlink_path, write, AF_UNIX, EAGAIN,
    EINTR, EIO, EWOULDBLOCK, MSG_NOSIGNAL, SOCK_STREAM,
};
use std::fs;
use std::io::{self, Write};
use std::os::raw::{c_int, c_void};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

pub const ZTE_IPC_MAX_CLIENTS: usize = 8;
pub const ZTE_IPC_READ_TIMEOUT_MS: u64 = 2000;
pub const ZTE_IPC_WRITE_TIMEOUT_MS: u64 = 5000;

/// Pure IPC command dispatcher (testable without sockets).
pub fn dispatch_ipc_command<F>(ctx: &mut PondCtx, cmd_raw: &str, on_reload: F) -> String
where
    F: FnOnce(&mut PondCtx),
{
    let cmd = cmd_raw.trim_end_matches(['\n', '\r', ' ']);
    let mut out = if cmd.eq_ignore_ascii_case("STATUS") {
        format_status_json(ctx)
    } else if cmd.eq_ignore_ascii_case("DATAPATH") {
        format_datapath_json(ctx)
    } else if cmd
        .as_bytes()
        .get(..6)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"EVENTS"))
    {
        let after = if cmd.len() > 6 && cmd.as_bytes()[6] == b' ' {
            cmd[7..].trim().parse::<u32>().unwrap_or(0)
        } else {
            0
        };
        format_events_json(ctx, after)
    } else if cmd.eq_ignore_ascii_case("RELOAD") {
        on_reload(ctx);
        String::from("{\"ok\":true}")
    } else {
        String::from("{\"error\":\"unknown_command\"}")
    };
    out.push('\n');
    out
}

pub struct PondIpcClient {
    pub fd: c_int,
    pub writing: bool,
    pub req: Vec<u8>,
    pub resp: Vec<u8>,
    pub resp_off: usize,
    pub deadline_ms: u64,
}

impl Default for PondIpcClient {
    fn default() -> Self {
        Self {
            fd: -1,
            writing: false,
            req: Vec::with_capacity(128),
            resp: Vec::new(),
            resp_off: 0,
            deadline_ms: 0,
        }
    }
}

impl PondIpcClient {
    pub fn close_slot(&mut self) {
        if self.fd >= 0 {
            unsafe {
                close(self.fd);
            }
            self.fd = -1;
        }
        self.writing = false;
        self.req.clear();
        self.resp.clear();
        self.resp_off = 0;
        self.deadline_ms = 0;
    }

    pub fn try_write(&mut self) {
        if self.fd < 0 || !self.writing {
            return;
        }
        while self.resp_off < self.resp.len() {
            let w = unsafe {
                send(
                    self.fd,
                    self.resp[self.resp_off..].as_ptr() as *const c_void,
                    self.resp.len() - self.resp_off,
                    MSG_NOSIGNAL,
                )
            };
            if w > 0 {
                self.resp_off += w as usize;
                continue;
            }
            if w < 0 {
                let err = io::Error::last_os_error().raw_os_error().unwrap_or(EIO);
                if err == EINTR {
                    continue;
                }
                if err == EAGAIN || err == EWOULDBLOCK {
                    return;
                }
            }
            self.close_slot();
            return;
        }
        self.close_slot();
    }

    fn dispatch<F>(&mut self, ctx: &mut PondCtx, on_reload: F)
    where
        F: FnOnce(&mut PondCtx),
    {
        let cmd_str = String::from_utf8_lossy(&self.req).into_owned();
        let reply = dispatch_ipc_command(ctx, &cmd_str, on_reload);
        self.resp = reply.into_bytes();
        self.writing = true;
        self.resp_off = 0;
        self.deadline_ms = monotonic_ms() + ZTE_IPC_WRITE_TIMEOUT_MS;
        self.try_write();
    }

    pub fn try_read<F>(&mut self, ctx: &mut PondCtx, mut on_reload: F)
    where
        F: FnMut(&mut PondCtx),
    {
        const MAX_REQ: usize = 127;
        while self.fd >= 0 && !self.writing {
            if self.req.len() >= MAX_REQ {
                self.dispatch(ctx, &mut on_reload);
                return;
            }
            let mut buf = [0u8; 128];
            let avail = (MAX_REQ - self.req.len()).min(buf.len());
            let n = unsafe { read(self.fd, buf.as_mut_ptr() as *mut c_void, avail) };
            if n > 0 {
                self.req.extend_from_slice(&buf[..n as usize]);
                if self.req.contains(&b'\n') || self.req.len() >= MAX_REQ {
                    self.dispatch(ctx, &mut on_reload);
                    return;
                }
                continue;
            }
            if n == 0 {
                if !self.req.is_empty() {
                    self.dispatch(ctx, &mut on_reload);
                } else {
                    self.close_slot();
                }
                return;
            }
            let err = io::Error::last_os_error().raw_os_error().unwrap_or(EIO);
            if err == EINTR {
                continue;
            }
            if err == EAGAIN || err == EWOULDBLOCK {
                return;
            }
            self.close_slot();
            return;
        }
    }
}

pub fn open_ipc_server(sock_path: &str) -> Result<(c_int, u64, u64), i32> {
    if let Some(parent) = Path::new(sock_path).parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    unlink_path(sock_path);

    let fd = unsafe { socket(AF_UNIX, SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(-io::Error::last_os_error().raw_os_error().unwrap_or(EIO));
    }
    let _ = set_nonblock_cloexec(fd);

    let mut sun = sockaddr_un::default();
    copy_str_to_buf(&mut sun.sun_path, sock_path);

    if unsafe {
        bind(
            fd,
            &sun as *const sockaddr_un as *const c_void,
            std::mem::size_of::<sockaddr_un>() as socklen_t,
        )
    } < 0
    {
        let err = -io::Error::last_os_error().raw_os_error().unwrap_or(EIO);
        unsafe {
            close(fd);
        }
        return Err(err);
    }

    chmod_path(sock_path, 0o600);

    if unsafe { listen(fd, ZTE_IPC_MAX_CLIENTS as c_int) } < 0 {
        let err = -io::Error::last_os_error().raw_os_error().unwrap_or(EIO);
        unsafe {
            close(fd);
        }
        unlink_path(sock_path);
        return Err(err);
    }

    let (dev, ino) = match fs::metadata(sock_path) {
        Ok(m) => (m.dev(), m.ino()),
        Err(_) => (0, 0),
    };
    Ok((fd, dev, ino))
}

pub fn ensure_ipc_server_alive(ctx: &mut PondCtx, sock_path: &str, now_ms: u64) {
    if now_ms < ctx.next_sock_check_ms {
        return;
    }
    ctx.next_sock_check_ms = now_ms + 2000;

    let need_rebind = if ctx.sock_fd < 0 {
        true
    } else {
        match fs::metadata(sock_path) {
            Ok(m) => ctx.sock_ino != 0 && (m.dev() != ctx.sock_dev || m.ino() != ctx.sock_ino),
            Err(_) => true,
        }
    };
    if !need_rebind {
        return;
    }

    if ctx.sock_fd >= 0 {
        unsafe {
            close(ctx.sock_fd);
        }
        ctx.sock_fd = -1;
    }
    if let Ok((fd, dev, ino)) = open_ipc_server(sock_path) {
        ctx.sock_fd = fd;
        ctx.sock_dev = dev;
        ctx.sock_ino = ino;
        ctx.log_event("init", format!("IPC socket {sock_path} ready"));
    }
}

pub fn handle_ipc_accept<F>(
    ctx: &mut PondCtx,
    clients: &mut [PondIpcClient],
    mut on_reload: F,
) where
    F: FnMut(&mut PondCtx),
{
    if ctx.sock_fd < 0 {
        return;
    }
    loop {
        let cfd = unsafe { accept(ctx.sock_fd, std::ptr::null_mut(), std::ptr::null_mut()) };
        if cfd < 0 {
            if io::Error::last_os_error().raw_os_error() == Some(EINTR) {
                continue;
            }
            return;
        }
        if set_nonblock_cloexec(cfd).is_err() {
            unsafe {
                close(cfd);
            }
            continue;
        }
        let Some(slot) = clients.iter_mut().find(|c| c.fd < 0) else {
            unsafe {
                close(cfd);
            }
            continue;
        };
        slot.close_slot();
        slot.fd = cfd;
        slot.deadline_ms = monotonic_ms() + ZTE_IPC_READ_TIMEOUT_MS;
        slot.try_read(ctx, &mut on_reload);
    }
}

pub fn run_pondctl_request(sock_path: &str, cmd: &str, after_seq: u32) -> Result<String, i32> {
    let req = if cmd.eq_ignore_ascii_case("status") {
        String::from("STATUS\n")
    } else if cmd.eq_ignore_ascii_case("datapath") {
        String::from("DATAPATH\n")
    } else if cmd.eq_ignore_ascii_case("events") {
        format!("EVENTS {after_seq}\n")
    } else if cmd.eq_ignore_ascii_case("reload") {
        String::from("RELOAD\n")
    } else {
        return Err(-crate::os_ffi::EINVAL);
    };

    let fd = unsafe { socket(AF_UNIX, SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(-io::Error::last_os_error().raw_os_error().unwrap_or(EIO));
    }

    let mut sun = sockaddr_un::default();
    copy_str_to_buf(&mut sun.sun_path, sock_path);

    if unsafe {
        connect(
            fd,
            &sun as *const sockaddr_un as *const c_void,
            std::mem::size_of::<sockaddr_un>() as socklen_t,
        )
    } < 0
    {
        let err = -io::Error::last_os_error().raw_os_error().unwrap_or(EIO);
        unsafe {
            close(fd);
        }
        return Err(err);
    }

    let req_bytes = req.as_bytes();
    let mut off = 0usize;
    while off < req_bytes.len() {
        let w = unsafe {
            write(
                fd,
                req_bytes[off..].as_ptr() as *const c_void,
                req_bytes.len() - off,
            )
        };
        if w > 0 {
            off += w as usize;
        } else if w < 0 && io::Error::last_os_error().raw_os_error() == Some(EINTR) {
            continue;
        } else {
            let err = -io::Error::last_os_error().raw_os_error().unwrap_or(EIO);
            unsafe {
                close(fd);
            }
            return Err(err);
        }
    }

    let mut out = Vec::with_capacity(1024);
    let mut buf = [0u8; 4096];
    loop {
        let n = unsafe { read(fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
        if n > 0 {
            out.extend_from_slice(&buf[..n as usize]);
        } else if n == 0 {
            break;
        } else if io::Error::last_os_error().raw_os_error() == Some(EINTR) {
            continue;
        } else {
            break;
        }
    }
    unsafe {
        close(fd);
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// Built-in `zte-pondctl` UNIX socket client (C-style `argv`).
pub fn main_zte_pondctl(args: &[String]) -> i32 {
    let mut sock_path = ZTE_PON_SOCK_PATH;
    let mut cmd = "status";
    let mut after_seq: u32 = 0;

    let mut i = 1usize;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--sock" | "-s" if i + 1 < args.len() => {
                i += 1;
                sock_path = args[i].as_str();
            }
            "--line" | "-l" if i + 1 < args.len() => {
                i += 1;
            }
            "--after" if i + 1 < args.len() => {
                i += 1;
                after_seq = args[i].parse::<u32>().unwrap_or(0);
            }
            "--ctl" => {}
            _ if !a.starts_with('-') => {
                cmd = a;
            }
            _ => {}
        }
        i += 1;
    }

    match run_pondctl_request(sock_path, cmd, after_seq) {
        Ok(resp) => {
            let mut out = io::stdout().lock();
            let _ = out.write_all(resp.as_bytes());
            let _ = out.flush();
            0
        }
        Err(e) if e == -crate::os_ffi::EINVAL => {
            eprintln!("Usage: zte-pondctl <status|datapath|events|reload> [--after N]");
            1
        }
        Err(_) => 1,
    }
}
