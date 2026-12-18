// SPDX-License-Identifier: GPL-2.0-only
//! Shared zero-dependency utilities: sysroot path resolution, pure-Rust SHA-256,
//! poll()-bounded subprocess runner, PATH lookup, and atomic file helpers.

use std::env;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::raw::{c_char, c_int};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use zte_sys::libc_ffi::{
    chmod, fcntl, getpid, monotonic_ms, poll, pollfd, umask, EAGAIN, EINTR, EWOULDBLOCK, F_GETFL,
    F_SETFL, O_NONBLOCK, POLLIN,
};
use zte_sys::sysfs;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

extern "C" {
    fn access(path: *const c_char, mode: c_int) -> c_int;
}

const W_OK: c_int = 2;
const X_OK: c_int = 1;

/// Resolve an absolute path against optional `ZTE_SYSROOT`.
#[inline]
pub fn resolve_path(abs_path: &str) -> PathBuf {
    sysfs::resolve_path(abs_path)
}

/// Returns true when `ZTE_SYSROOT` is configured (offline fixture test mode).
#[inline]
pub fn has_sysroot() -> bool {
    sysfs::sysroot().is_some()
}

/// Returns true when `ZTE_UCI_USE_CLI` explicitly requests UCI CLI reads.
#[inline]
pub fn uci_use_cli() -> bool {
    matches!(
        env::var("ZTE_UCI_USE_CLI").ok().as_deref(),
        Some("1") | Some("true") | Some("yes")
    )
}

/// Check if an executable file exists in `PATH` (zero-fork `command -v`).
pub fn command_exists(name: &str) -> bool {
    if name.is_empty() {
        return false;
    }
    if name.contains('/') {
        return is_executable_file(Path::new(name));
    }
    let Some(path_var) = env::var_os("PATH") else {
        return false;
    };
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if is_executable_file(&candidate) {
            return true;
        }
    }
    false
}

pub fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe { access(cpath.as_ptr(), X_OK) == 0 }
}

pub fn is_writable_regular_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    unsafe { access(cpath.as_ptr(), W_OK) == 0 }
}

/// Read first line of a file, stripped of trailing `\r`/`\n` (zero fork).
pub fn read_first_line(path: &Path) -> Option<String> {
    let f = File::open(path).ok()?;
    let mut reader = io::BufReader::new(f);
    let mut line = String::new();
    use io::BufRead;
    let n = reader.read_line(&mut line).ok()?;
    if n == 0 {
        return None;
    }
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    Some(line)
}

/// Read trimmed file content via `ZTE_SYSROOT`.
pub fn read_trimmed(abs_path: &str) -> Option<String> {
    sysfs::read_trimmed(abs_path)
}

/// Read full file content via `ZTE_SYSROOT`.
pub fn read_text(abs_path: &str) -> Option<String> {
    sysfs::read_text(abs_path)
}

/// Collapse ASCII whitespace into single spaces, matching `set -- $v; echo "$*"`.
pub fn collapse_whitespace(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for tok in s.split_ascii_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(tok);
    }
    out
}

/// Sort directory entries matching a prefix under a resolved directory path.
pub fn list_dir_prefixed(abs_dir: &str, prefix: &str) -> Vec<PathBuf> {
    let dir = resolve_path(abs_dir);
    let Ok(rd) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut entries: Vec<PathBuf> = rd
        .flatten()
        .filter_map(|e| {
            let name = e.file_name();
            let s = name.to_string_lossy();
            if prefix.is_empty() || s.starts_with(prefix) {
                Some(e.path())
            } else {
                None
            }
        })
        .collect();
    entries.sort();
    entries
}

/// Run a command with stdout captured, stdin/stderr `/dev/null`, bounded by `timeout_ms`.
/// Uses non-blocking `poll(2)` on the stdout pipe (zero extra threads or sleep guards).
/// Returns `Some(stdout)` ONLY if the process exited cleanly with code 0 within `timeout_ms`.
pub fn run_cmd_timeout(prog: &str, args: &[&str], timeout_ms: u64) -> Option<String> {
    let mut child = Command::new(prog)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;

    let mut stdout = child.stdout.take()?;
    let fd = stdout.as_raw_fd();
    unsafe {
        let fl = fcntl(fd, F_GETFL);
        if fl >= 0 {
            fcntl(fd, F_SETFL, fl | O_NONBLOCK);
        }
    }

    let deadline = monotonic_ms().saturating_add(timeout_ms);
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let mut eof = false;

    while !eof {
        let now = monotonic_ms();
        if now >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        let rem = (deadline - now).min(i32::MAX as u64) as c_int;
        let mut pfd = pollfd {
            fd,
            events: POLLIN,
            revents: 0,
        };
        let rc = unsafe { poll(&mut pfd, 1, rem) };
        if rc < 0 {
            let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err == EINTR {
                continue;
            }
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        if rc == 0 {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        loop {
            match stdout.read(&mut chunk) {
                Ok(0) => {
                    eof = true;
                    break;
                }
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    // Hard safety cap (2 MiB) to prevent runaway command output.
                    if buf.len() > 2 * 1024 * 1024 {
                        let _ = child.kill();
                        let _ = child.wait();
                        return None;
                    }
                }
                Err(e) => {
                    let raw = e.raw_os_error().unwrap_or(0);
                    if raw == EAGAIN || raw == EWOULDBLOCK {
                        break;
                    }
                    if raw == EINTR {
                        continue;
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
            }
        }
    }
    drop(stdout);

    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return if status.success() {
                    Some(String::from_utf8_lossy(&buf).into_owned())
                } else {
                    None
                };
            }
            Ok(None) => {
                if monotonic_ms() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

/// Run a command without timeout (for short CLI queries like `nft`, `ubus`, `uci`).
/// Returns `Some(stdout)` if exit code is 0.
pub fn run_cmd_stdout(prog: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(prog)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if out.status.success() {
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        None
    }
}

/// Run a command and return its exit code (stdout/stderr suppressed).
pub fn run_cmd_status_code(prog: &str, args: &[&str]) -> i32 {
    match Command::new(prog)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        Ok(st) => st.code().unwrap_or(1),
        Err(_) => 127,
    }
}

/// Pure-Rust FIPS 180-4 / RFC 6234 SHA-256 implementation (zero forks, zero deps).
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(((data.len() + 9 + 63) / 64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in padded.chunks_exact(64) {
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256_bytes(data);
    let mut s = String::with_capacity(64);
    for b in digest {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

/// Create a unique temporary file in `dir` with `prefix` and `mode` (using `create_new`).
pub fn create_temp_file(dir: &Path, prefix: &str, mode: u32) -> io::Result<(PathBuf, File)> {
    let pid = unsafe { getpid() };
    for _ in 0..64 {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let ts = monotonic_ms();
        let name = format!("{prefix}{pid:x}.{ts:x}.{seq:x}");
        let path = dir.join(name);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(f) => {
                set_mode(&path, mode)?;
                return Ok((path, f));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed to allocate unique temp file",
    ))
}

/// Create a unique private temporary directory (mode 0700) in `dir` with `prefix`.
pub fn create_temp_dir(dir: &Path, prefix: &str) -> io::Result<PathBuf> {
    let pid = unsafe { getpid() };
    for _ in 0..64 {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let ts = monotonic_ms();
        let name = format!("{prefix}{pid:x}.{ts:x}.{seq:x}");
        let path = dir.join(name);
        match fs::create_dir(&path) {
            Ok(()) => {
                let _ = set_mode(&path, 0o700);
                return Ok(path);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed to allocate unique temp dir",
    ))
}

pub fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "nul in path"))?;
    let rc = unsafe { chmod(cpath.as_ptr(), mode) };
    if rc == 0 {
        Ok(())
    } else {
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
    }
}

/// Write `data` to a new file with `mode` (chmod applied immediately).
pub fn write_file_mode(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    let mut f = File::create(path)?;
    f.write_all(data)?;
    f.flush()?;
    drop(f);
    set_mode(path, mode)
}

/// RAII guard for setting umask temporarily (e.g., 0o077 for private wireless files).
pub struct UmaskGuard {
    old: u32,
}

impl UmaskGuard {
    pub fn set(new_mask: u32) -> Self {
        let old = unsafe { umask(new_mask) };
        Self { old }
    }
}

impl Drop for UmaskGuard {
    fn drop(&mut self) {
        unsafe {
            umask(self.old);
        }
    }
}

/// Trigger filesystem sync (direct syscall on router, `sync` command when under `ZTE_SYSROOT`
/// so fixture tests that trace `sync` calls observe it).
pub fn fs_sync() -> bool {
    if has_sysroot() && command_exists("sync") {
        return run_cmd_status_code("sync", &[]) == 0;
    }
    unsafe {
        zte_sys::libc_ffi::sync();
    }
    true
}
