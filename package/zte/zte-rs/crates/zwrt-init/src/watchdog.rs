// SPDX-License-Identifier: GPL-2.0-only
//! Hardware watchdog (`/dev/watchdog0`) keepalive controller with background thread.

use std::io;
use std::os::raw::c_int;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use zte_sys::libc_ffi::close;

use crate::syscall::{
    sys_watchdog_disable, sys_watchdog_keepalive, sys_watchdog_open,
    sys_watchdog_set_timeout,
};

pub const DEFAULT_WDT_TIMEOUT_SECS: u32 = 30;
pub const WDT_CANDIDATES: &[&str] = &["/dev/watchdog0", "/dev/watchdog"];

struct WdtShared {
    stop: AtomicBool,
    kicks: AtomicU64,
    cv_lock: Mutex<bool>,
    cv: Condvar,
}

/// Manages `/dev/watchdog0` (or dry-run simulated watchdog) with a clean background keeper.
pub struct WatchdogController {
    device: String,
    timeout_secs: u32,
    simulated: bool,
    shared: Arc<WdtShared>,
    worker: Option<JoinHandle<()>>,
}

impl WatchdogController {
    /// Start watchdog keepalive thread. In `dry_run` mode, no hardware device is touched.
    pub fn start(timeout_secs: u32, dry_run: bool) -> io::Result<Self> {
        let timeout = timeout_secs.clamp(5, 300);
        let shared = Arc::new(WdtShared {
            stop: AtomicBool::new(false),
            kicks: AtomicU64::new(0),
            cv_lock: Mutex::new(false),
            cv: Condvar::new(),
        });

        if dry_run {
            shared.kicks.fetch_add(1, Ordering::Relaxed);
            return Ok(Self {
                device: "/dev/watchdog0 (dry-run)".to_string(),
                timeout_secs: timeout,
                simulated: true,
                shared,
                worker: None,
            });
        }

        let mut opened: Option<(String, c_int)> = None;
        let mut last_err = io::Error::from_raw_os_error(zte_sys::libc_ffi::ENOENT);
        for &cand in WDT_CANDIDATES {
            match sys_watchdog_open(cand) {
                Ok(fd) => {
                    opened = Some((cand.to_string(), fd));
                    break;
                }
                Err(e) => last_err = e,
            }
        }
        let (device, fd) = match opened {
            Some(v) => v,
            None => return Err(last_err),
        };

        let effective_timeout = match sys_watchdog_set_timeout(fd, timeout as c_int) {
            Ok(actual) if actual > 0 => actual as u32,
            _ => timeout,
        };
        let _ = sys_watchdog_keepalive(fd);
        shared.kicks.fetch_add(1, Ordering::Relaxed);

        let kick_interval = Duration::from_secs((effective_timeout / 3).max(2) as u64);
        let shared_bg = Arc::clone(&shared);

        let handle = thread::Builder::new()
            .name("zwrt-wdt".to_string())
            .spawn(move || {
                #[cfg(target_os = "linux")]
                let _ = crate::syscall::sys_prctl_set_name("zwrt-wdt");
                loop {
                    let guard = match shared_bg.cv_lock.lock() {
                        Ok(g) => g,
                        Err(p) => p.into_inner(),
                    };
                    if *guard || shared_bg.stop.load(Ordering::Acquire) {
                        break;
                    }
                    let _ = shared_bg.cv.wait_timeout(guard, kick_interval);
                    if shared_bg.stop.load(Ordering::Acquire) {
                        break;
                    }
                    if sys_watchdog_keepalive(fd).is_ok() {
                        shared_bg.kicks.fetch_add(1, Ordering::Relaxed);
                    }
                }
                let _ = sys_watchdog_disable(fd);
                unsafe {
                    close(fd);
                }
            })?;

        Ok(Self {
            device,
            timeout_secs: effective_timeout,
            simulated: false,
            shared,
            worker: Some(handle),
        })
    }

    pub fn device(&self) -> &str {
        &self.device
    }

    pub fn timeout_secs(&self) -> u32 {
        self.timeout_secs
    }

    pub fn kick_count(&self) -> u64 {
        self.shared.kicks.load(Ordering::Relaxed)
    }

    pub fn is_simulated(&self) -> bool {
        self.simulated
    }

    /// Disarm watchdog cleanly and join background keepalive thread.
    pub fn stop(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        if let Ok(mut g) = self.shared.cv_lock.lock() {
            *g = true;
            self.shared.cv.notify_all();
        }
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for WatchdogController {
    fn drop(&mut self) {
        self.stop();
    }
}
