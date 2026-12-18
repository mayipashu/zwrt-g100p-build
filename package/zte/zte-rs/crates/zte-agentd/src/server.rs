// SPDX-License-Identifier: GPL-2.0-only
//! Single-process unified Linux `epoll` + `timerfd` + `signalfd` event loop for `zte-agentd`.
//!
//! Guarantees **0% background CPU when idle**:
//! - The 500ms `timerfd` is DISARMED whenever `sse_clients == 0`.
//! - `epoll_wait(..., -1)` blocks cleanly in the kernel with zero polling wakeups.
//! - Connecting >= 1 SSE client arms the 500ms `timerfd`; disconnecting the last client
//!   immediately disarms it again.

use crate::auth::{AuthConfig, AuthLayer};
use crate::epoll_sys::{
    close_fd, ignore_sigpipe, recv_nonblock, send_nonblock, Epoll, EventFd, SignalFd,
    TcpListenerFd, TimerFd, UnixListenerFd,
};
use crate::http::{
    dispatch_http, format_http_response, format_sse_frame, try_parse_http_request,
    DispatchContext, ParseResult, RouteAction, MAX_HEADER_BYTES, MAX_SYSUPGRADE_BODY_BYTES,
};
use crate::ipc::{dispatch_ipc_command, DEFAULT_UNIX_SOCK_PATH};
use crate::telemetry::TelemetrySampler;
use crate::traits::{CockpitAssetProvider, McpHandler, SubsystemHooks};
use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::os::raw::c_int;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use zte_sys::libc_ffi::{
    self, epoll_event, EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLRDHUP, SIGHUP, SIGINT, SIGTERM,
};

const TOK_HTTP_LISTEN: u64 = 1;
const TOK_UNIX_LISTEN: u64 = 2;
const TOK_SSE_TIMER: u64 = 3;
const TOK_TX_TIMER: u64 = 4;
const TOK_SIGNAL: u64 = 5;
const TOK_WAKE: u64 = 6;
const TOK_CLIENT_BASE: u64 = 100;

const MAX_HTTP_CONNS: usize = 64;
const MAX_SSE_CONNS: usize = 16;
const MAX_UNIX_CONNS: usize = 32;
const MAX_SSE_OUTBUF_BYTES: usize = 64 * 1024;
const MAX_IPC_LINE_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug)]
pub struct AgentConfig {
    pub bind_addr: String,
    pub unix_sock_path: Option<String>,
    pub sse_interval_ms: u64,
    pub sysroot: Option<PathBuf>,
    pub auth: AuthConfig,
    /// Enable `signalfd` for `SIGINT`/`SIGTERM`/`SIGHUP` (disable in parallel unit tests).
    pub install_signalfd: bool,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            bind_addr: "0.0.0.0:80".to_string(),
            unix_sock_path: Some(DEFAULT_UNIX_SOCK_PATH.to_string()),
            sse_interval_ms: 500,
            sysroot: None,
            auth: AuthConfig::default(),
            install_signalfd: true,
        }
    }
}

/// Shared runtime observability & graceful shutdown handle.
pub struct AgentHandle {
    http_addr: SocketAddr,
    unix_path: Option<String>,
    stop_flag: Arc<AtomicBool>,
    wake_fd: Arc<EventFd>,
    sse_clients: Arc<AtomicUsize>,
    sse_timer_armed: Arc<AtomicBool>,
    sample_count: Arc<AtomicU64>,
    request_count: Arc<AtomicU64>,
    tx_auto_rollbacks: Arc<AtomicU64>,
}

impl AgentHandle {
    pub fn http_addr(&self) -> SocketAddr {
        self.http_addr
    }

    pub fn unix_path(&self) -> Option<&str> {
        self.unix_path.as_deref()
    }

    pub fn sse_clients(&self) -> usize {
        self.sse_clients.load(Ordering::Relaxed)
    }

    pub fn sse_timer_armed(&self) -> bool {
        self.sse_timer_armed.load(Ordering::Relaxed)
    }

    pub fn sample_count(&self) -> u64 {
        self.sample_count.load(Ordering::Relaxed)
    }

    pub fn request_count(&self) -> u64 {
        self.request_count.load(Ordering::Relaxed)
    }

    pub fn tx_auto_rollbacks(&self) -> u64 {
        self.tx_auto_rollbacks.load(Ordering::Relaxed)
    }

    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::Release);
        self.wake_fd.notify();
    }
}

struct SharedMetrics {
    stop_flag: Arc<AtomicBool>,
    wake_fd: Arc<EventFd>,
    sse_clients: Arc<AtomicUsize>,
    sse_timer_armed: Arc<AtomicBool>,
    sample_count: Arc<AtomicU64>,
    request_count: Arc<AtomicU64>,
    tx_auto_rollbacks: Arc<AtomicU64>,
}

enum ConnState {
    Http {
        is_loopback: bool,
        read_buf: Vec<u8>,
        write_buf: Vec<u8>,
        write_off: usize,
        close_after: bool,
    },
    Sse {
        write_buf: Vec<u8>,
        write_off: usize,
    },
    UnixIpc {
        read_buf: Vec<u8>,
        write_buf: Vec<u8>,
        write_off: usize,
    },
}

impl ConnState {
    fn is_sse(&self) -> bool {
        matches!(self, ConnState::Sse { .. })
    }

    fn is_unix(&self) -> bool {
        matches!(self, ConnState::UnixIpc { .. })
    }

    fn has_pending_write(&self) -> bool {
        match self {
            ConnState::Http {
                write_buf,
                write_off,
                ..
            }
            | ConnState::Sse {
                write_buf,
                write_off,
            }
            | ConnState::UnixIpc {
                write_buf,
                write_off,
                ..
            } => *write_off < write_buf.len(),
        }
    }
}

/// Prepared single-process `epoll` server ready to run its event loop.
pub struct AgentServer {
    cfg: AgentConfig,
    epoll: Epoll,
    http_listener: TcpListenerFd,
    unix_listener: Option<UnixListenerFd>,
    sse_timer: TimerFd,
    tx_timer: TimerFd,
    signal_fd: Option<SignalFd>,
    auth: AuthLayer,
    sampler: TelemetrySampler,
    metrics: SharedMetrics,
    daemon_start_ms: u64,
    conns: HashMap<c_int, ConnState>,
    sse_count: usize,
    unix_count: usize,
}

impl AgentServer {
    pub fn bind(cfg: AgentConfig) -> io::Result<(Self, AgentHandle)> {
        ignore_sigpipe();

        let epoll = Epoll::new()?;
        let http_listener = TcpListenerFd::bind(&cfg.bind_addr)?;
        let http_addr = http_listener.local_addr();
        epoll.add(http_listener.raw_fd(), EPOLLIN, TOK_HTTP_LISTEN)?;

        let unix_listener = match cfg.unix_sock_path.as_deref() {
            Some(path) if !path.is_empty() => {
                let u = UnixListenerFd::bind(path)?;
                epoll.add(u.raw_fd(), EPOLLIN, TOK_UNIX_LISTEN)?;
                Some(u)
            }
            _ => None,
        };

        let sse_timer = TimerFd::new()?;
        // NOTE: sse_timer intentionally starts DISARMED => 0% background CPU when idle!
        epoll.add(sse_timer.raw_fd(), EPOLLIN, TOK_SSE_TIMER)?;

        let tx_timer = TimerFd::new()?;
        epoll.add(tx_timer.raw_fd(), EPOLLIN, TOK_TX_TIMER)?;

        let signal_fd = if cfg.install_signalfd {
            let sfd = SignalFd::default_daemon()?;
            epoll.add(sfd.raw_fd(), EPOLLIN, TOK_SIGNAL)?;
            Some(sfd)
        } else {
            None
        };

        let wake_fd = Arc::new(EventFd::new()?);
        epoll.add(wake_fd.raw_fd(), EPOLLIN, TOK_WAKE)?;

        let stop_flag = Arc::new(AtomicBool::new(false));
        let sse_clients = Arc::new(AtomicUsize::new(0));
        let sse_timer_armed = Arc::new(AtomicBool::new(false));
        let sample_count = Arc::new(AtomicU64::new(0));
        let request_count = Arc::new(AtomicU64::new(0));
        let tx_auto_rollbacks = Arc::new(AtomicU64::new(0));

        let handle = AgentHandle {
            http_addr,
            unix_path: unix_listener.as_ref().map(|u| u.path().to_string()),
            stop_flag: Arc::clone(&stop_flag),
            wake_fd: Arc::clone(&wake_fd),
            sse_clients: Arc::clone(&sse_clients),
            sse_timer_armed: Arc::clone(&sse_timer_armed),
            sample_count: Arc::clone(&sample_count),
            request_count: Arc::clone(&request_count),
            tx_auto_rollbacks: Arc::clone(&tx_auto_rollbacks),
        };

        let auth = AuthLayer::new(cfg.auth.clone());
        let sampler = TelemetrySampler::new(cfg.sysroot.clone());

        let server = Self {
            cfg,
            epoll,
            http_listener,
            unix_listener,
            sse_timer,
            tx_timer,
            signal_fd,
            auth,
            sampler,
            metrics: SharedMetrics {
                stop_flag,
                wake_fd,
                sse_clients,
                sse_timer_armed,
                sample_count,
                request_count,
                tx_auto_rollbacks,
            },
            daemon_start_ms: libc_ffi::monotonic_ms(),
            conns: HashMap::with_capacity(32),
            sse_count: 0,
            unix_count: 0,
        };
        Ok((server, handle))
    }

    /// Runs the unified single-threaded `epoll` loop until stopped by signal or `AgentHandle::stop()`.
    pub fn run(
        mut self,
        assets: &dyn CockpitAssetProvider,
        mcp: &dyn McpHandler,
        hooks: &dyn SubsystemHooks,
    ) -> io::Result<()> {
        let mut events = [epoll_event::default(); 64];
        self.sync_tx_timer(hooks);

        while !self.metrics.stop_flag.load(Ordering::Acquire) {
            // Blocks cleanly in the kernel with timeout = -1 (0% CPU when idle!)
            let n = self.epoll.wait(&mut events, -1)?;
            for ev in &events[..n] {
                match ev.data {
                    TOK_HTTP_LISTEN => self.accept_http_clients(),
                    TOK_UNIX_LISTEN => self.accept_unix_clients(),
                    TOK_SSE_TIMER => self.on_sse_timer(hooks),
                    TOK_TX_TIMER => self.on_tx_timer(hooks),
                    TOK_SIGNAL => {
                        if let Some(ref sfd) = self.signal_fd {
                            for sig in sfd.drain_signals() {
                                if sig == SIGINT || sig == SIGTERM {
                                    self.metrics.stop_flag.store(true, Ordering::Release);
                                } else if sig == SIGHUP {
                                    // Refresh snapshot on SIGHUP
                                    let tx = hooks.tx_status_json();
                                    self.sampler.sample_now(self.sse_count, &tx);
                                    self.metrics
                                        .sample_count
                                        .store(self.sampler.cached_seq(), Ordering::Relaxed);
                                }
                            }
                        }
                    }
                    TOK_WAKE => {
                        self.metrics.wake_fd.drain();
                    }
                    tok if tok >= TOK_CLIENT_BASE => {
                        let fd = (tok - TOK_CLIENT_BASE) as c_int;
                        self.on_client_event(fd, ev.events, assets, mcp, hooks);
                    }
                    _ => {}
                }
            }
        }

        // Cleanly close all remaining client connections
        let fds: Vec<c_int> = self.conns.keys().copied().collect();
        for fd in fds {
            self.close_conn(fd);
        }
        Ok(())
    }

    fn accept_http_clients(&mut self) {
        loop {
            match self.http_listener.accept_nonblock() {
                Ok(Some((fd, peer))) => {
                    let http_active = self.conns.len().saturating_sub(self.unix_count);
                    if http_active >= MAX_HTTP_CONNS {
                        close_fd(fd);
                        continue;
                    }
                    let token = TOK_CLIENT_BASE + (fd as u64);
                    if self
                        .epoll
                        .add(fd, EPOLLIN | EPOLLRDHUP, token)
                        .is_err()
                    {
                        close_fd(fd);
                        continue;
                    }
                    self.conns.insert(
                        fd,
                        ConnState::Http {
                            is_loopback: peer.ip().is_loopback(),
                            read_buf: Vec::with_capacity(1024),
                            write_buf: Vec::new(),
                            write_off: 0,
                            close_after: false,
                        },
                    );
                }
                Ok(None) => break,
                Err(_) => break,
            }
        }
    }

    fn accept_unix_clients(&mut self) {
        let Some(ref ulisten) = self.unix_listener else {
            return;
        };
        loop {
            match ulisten.accept_nonblock() {
                Ok(Some(fd)) => {
                    if self.unix_count >= MAX_UNIX_CONNS {
                        close_fd(fd);
                        continue;
                    }
                    let token = TOK_CLIENT_BASE + (fd as u64);
                    if self.epoll.add(fd, EPOLLIN | EPOLLRDHUP, token).is_err() {
                        close_fd(fd);
                        continue;
                    }
                    self.unix_count += 1;
                    self.conns.insert(
                        fd,
                        ConnState::UnixIpc {
                            read_buf: Vec::with_capacity(256),
                            write_buf: Vec::new(),
                            write_off: 0,
                        },
                    );
                }
                Ok(None) => break,
                Err(_) => break,
            }
        }
    }

    fn on_sse_timer(&mut self, hooks: &dyn SubsystemHooks) {
        let _ = self.sse_timer.drain();
        if self.sse_count == 0 {
            self.sync_sse_timer();
            return;
        }
        let tx_json = hooks.tx_status_json();
        let seq = self.sampler.sample_now(self.sse_count, &tx_json);
        self.metrics
            .sample_count
            .store(self.sampler.cached_seq(), Ordering::Relaxed);
        let frame = format_sse_frame("xray", seq, self.sampler.cached_xray());
        let frame_bytes = frame.as_bytes();

        let sse_fds: Vec<c_int> = self
            .conns
            .iter()
            .filter_map(|(&fd, st)| if st.is_sse() { Some(fd) } else { None })
            .collect();

        for fd in sse_fds {
            let mut drop_client = false;
            if let Some(ConnState::Sse {
                write_buf,
                write_off,
            }) = self.conns.get_mut(&fd)
            {
                let pending = write_buf.len().saturating_sub(*write_off);
                if pending + frame_bytes.len() > MAX_SSE_OUTBUF_BYTES {
                    // Slow/stalled browser client — drop to keep memory strictly bounded
                    drop_client = true;
                } else {
                    if *write_off > 0 && *write_off == write_buf.len() {
                        write_buf.clear();
                        *write_off = 0;
                    }
                    write_buf.extend_from_slice(frame_bytes);
                }
            }
            if drop_client {
                self.close_conn(fd);
            } else {
                self.flush_conn(fd);
            }
        }
        self.sync_sse_timer();
    }

    fn on_tx_timer(&mut self, hooks: &dyn SubsystemHooks) {
        let _ = self.tx_timer.drain();
        if hooks.check_tx_expired() {
            self.metrics
                .tx_auto_rollbacks
                .fetch_add(1, Ordering::Relaxed);
        }
        self.sync_tx_timer(hooks);
    }

    fn on_client_event(
        &mut self,
        fd: c_int,
        ev_mask: u32,
        assets: &dyn CockpitAssetProvider,
        mcp: &dyn McpHandler,
        hooks: &dyn SubsystemHooks,
    ) {
        if (ev_mask & (EPOLLERR | EPOLLHUP)) != 0 {
            self.close_conn(fd);
            return;
        }
        if (ev_mask & EPOLLOUT) != 0 {
            self.flush_conn(fd);
            if !self.conns.contains_key(&fd) {
                return;
            }
        }
        if (ev_mask & (EPOLLIN | EPOLLRDHUP)) != 0 {
            self.read_conn(fd, assets, mcp, hooks);
        }
    }

    fn read_conn(
        &mut self,
        fd: c_int,
        assets: &dyn CockpitAssetProvider,
        mcp: &dyn McpHandler,
        hooks: &dyn SubsystemHooks,
    ) {
        let mut tmp = [0u8; 4096];
        let mut eof = false;

        loop {
            match recv_nonblock(fd, &mut tmp) {
                Ok(0) => {
                    eof = true;
                    break;
                }
                Ok(n) => {
                    let Some(conn) = self.conns.get_mut(&fd) else {
                        return;
                    };
                    match conn {
                        ConnState::Http { read_buf, .. } => {
                            if read_buf.len() + n > MAX_HEADER_BYTES + MAX_SYSUPGRADE_BODY_BYTES {
                                self.close_conn(fd);
                                return;
                            }
                            read_buf.extend_from_slice(&tmp[..n]);
                        }
                        ConnState::UnixIpc { read_buf, .. } => {
                            if read_buf.len() + n > MAX_IPC_LINE_BYTES {
                                self.close_conn(fd);
                                return;
                            }
                            read_buf.extend_from_slice(&tmp[..n]);
                        }
                        ConnState::Sse { .. } => {
                            // SSE clients don't send data after upgrade; ignore stray bytes
                        }
                    }
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => {
                    self.close_conn(fd);
                    return;
                }
            }
        }

        // Handle client state transitions after reading available bytes
        let kind_tag = match self.conns.get(&fd) {
            Some(ConnState::Http { .. }) => 1,
            Some(ConnState::UnixIpc { .. }) => 2,
            Some(ConnState::Sse { .. }) => 3,
            None => return,
        };

        if kind_tag == 3 {
            if eof {
                self.close_conn(fd);
            }
            return;
        }

        if kind_tag == 2 {
            // Unix Domain Socket IPC line command
            let maybe_line = match self.conns.get_mut(&fd) {
                Some(ConnState::UnixIpc { read_buf, .. }) => {
                    if let Some(pos) = read_buf.iter().position(|&b| b == b'\n') {
                        let line = String::from_utf8_lossy(&read_buf[..pos]).into_owned();
                        read_buf.drain(..=pos);
                        Some(line)
                    } else if eof && !read_buf.is_empty() {
                        let line = String::from_utf8_lossy(read_buf).into_owned();
                        read_buf.clear();
                        Some(line)
                    } else {
                        None
                    }
                }
                _ => None,
            };
            if let Some(line) = maybe_line {
                let mut reply = dispatch_ipc_command(
                    &line,
                    self.sse_count,
                    self.sse_timer.is_armed(),
                    self.daemon_start_ms,
                    &mut self.sampler,
                    mcp,
                    hooks,
                );
                self.metrics
                    .sample_count
                    .store(self.sampler.cached_seq(), Ordering::Relaxed);
                reply.push('\n');
                if let Some(ConnState::UnixIpc {
                    write_buf,
                    write_off,
                    ..
                }) = self.conns.get_mut(&fd)
                {
                    *write_buf = reply.into_bytes();
                    *write_off = 0;
                }
                self.flush_conn(fd);
            } else if eof {
                self.close_conn(fd);
            }
            return;
        }

        // HTTP/1.1 incremental parse & route dispatch
        loop {
            let (parse_res, is_loopback) = match self.conns.get(&fd) {
                Some(ConnState::Http {
                    is_loopback,
                    read_buf,
                    ..
                }) => {
                    if read_buf.is_empty() {
                        break;
                    }
                    (try_parse_http_request(read_buf), *is_loopback)
                }
                _ => break,
            };

            match parse_res {
                ParseResult::Incomplete => break,
                ParseResult::Error(code, msg) => {
                    let body = format!(r#"{{"ok":false,"error":"{msg}"}}"#);
                    let resp = format_http_response(code, "application/json", body.as_bytes(), &[], true);
                    if let Some(ConnState::Http {
                        read_buf,
                        write_buf,
                        write_off,
                        close_after,
                        ..
                    }) = self.conns.get_mut(&fd)
                    {
                        read_buf.clear();
                        write_buf.extend_from_slice(&resp);
                        *write_off = 0;
                        *close_after = true;
                    }
                    self.flush_conn(fd);
                    return;
                }
                ParseResult::Complete(req) => {
                    if let Some(ConnState::Http { read_buf, .. }) = self.conns.get_mut(&fd) {
                        read_buf.drain(..req.consumed_bytes);
                    }
                    self.metrics.request_count.fetch_add(1, Ordering::Relaxed);

                    // Reject excess SSE streams gracefully with 503 if at cap
                    if req.method == "GET"
                        && req.path == "/api/v2/stream"
                        && self.sse_count >= MAX_SSE_CONNS
                    {
                        let resp = format_http_response(
                            503,
                            "application/json",
                            br#"{"ok":false,"error":"Too many concurrent SSE streams"}"#,
                            &[],
                            true,
                        );
                        if let Some(ConnState::Http {
                            write_buf,
                            close_after,
                            ..
                        }) = self.conns.get_mut(&fd)
                        {
                            write_buf.extend_from_slice(&resp);
                            *close_after = true;
                        }
                        self.flush_conn(fd);
                        return;
                    }

                    let mut ctx = DispatchContext {
                        is_loopback,
                        sse_clients: self.sse_count,
                        sse_timer_armed: self.sse_timer.is_armed(),
                        daemon_start_ms: self.daemon_start_ms,
                        sampler: &mut self.sampler,
                        auth: &self.auth,
                        assets,
                        mcp,
                        hooks,
                    };
                    let action = dispatch_http(&req, &mut ctx);
                    self.metrics
                        .sample_count
                        .store(self.sampler.cached_seq(), Ordering::Relaxed);
                    self.sync_tx_timer(hooks);

                    match action {
                        RouteAction::Response { bytes, close_after } => {
                            if let Some(ConnState::Http {
                                write_buf,
                                close_after: conn_close,
                                ..
                            }) = self.conns.get_mut(&fd)
                            {
                                write_buf.extend_from_slice(&bytes);
                                if close_after {
                                    *conn_close = true;
                                }
                            }
                            self.flush_conn(fd);
                            if close_after || !self.conns.contains_key(&fd) {
                                return;
                            }
                        }
                        RouteAction::UpgradeSse { initial_bytes } => {
                            self.sse_count += 1;
                            self.metrics
                                .sse_clients
                                .store(self.sse_count, Ordering::Relaxed);
                            self.conns.insert(
                                fd,
                                ConnState::Sse {
                                    write_buf: initial_bytes,
                                    write_off: 0,
                                },
                            );
                            self.sync_sse_timer();
                            self.flush_conn(fd);
                            return;
                        }
                    }
                }
            }
        }

        if eof && !self.conns.get(&fd).map(|c| c.has_pending_write()).unwrap_or(false) {
            self.close_conn(fd);
        }
    }

    fn flush_conn(&mut self, fd: c_int) {
        let mut should_close = false;
        let mut need_epollout = false;

        if let Some(conn) = self.conns.get_mut(&fd) {
            let (buf, off, close_when_done) = match conn {
                ConnState::Http {
                    write_buf,
                    write_off,
                    close_after,
                    ..
                } => (write_buf, write_off, *close_after),
                ConnState::Sse {
                    write_buf,
                    write_off,
                } => (write_buf, write_off, false),
                ConnState::UnixIpc {
                    write_buf,
                    write_off,
                    ..
                } => (write_buf, write_off, true),
            };

            while *off < buf.len() {
                match send_nonblock(fd, &buf[*off..]) {
                    Ok(0) => {
                        should_close = true;
                        break;
                    }
                    Ok(n) => {
                        *off += n;
                    }
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                        need_epollout = true;
                        break;
                    }
                    Err(_) => {
                        should_close = true;
                        break;
                    }
                }
            }

            if !should_close && *off >= buf.len() {
                buf.clear();
                *off = 0;
                if close_when_done {
                    should_close = true;
                }
            }
        }

        if should_close {
            self.close_conn(fd);
            return;
        }

        let token = TOK_CLIENT_BASE + (fd as u64);
        let mask = if need_epollout {
            EPOLLIN | EPOLLOUT | EPOLLRDHUP
        } else {
            EPOLLIN | EPOLLRDHUP
        };
        if self.epoll.modify(fd, mask, token).is_err() {
            self.close_conn(fd);
        }
    }

    fn close_conn(&mut self, fd: c_int) {
        if let Some(old) = self.conns.remove(&fd) {
            if old.is_sse() {
                self.sse_count = self.sse_count.saturating_sub(1);
                self.metrics
                    .sse_clients
                    .store(self.sse_count, Ordering::Relaxed);
                self.sync_sse_timer();
            } else if old.is_unix() {
                self.unix_count = self.unix_count.saturating_sub(1);
            }
            self.epoll.del(fd);
            close_fd(fd);
        }
    }

    /// Arms the 500 ms SSE `timerfd` ONLY while >= 1 SSE client is connected;
    /// disarms it immediately when 0 clients remain (0% background CPU when idle!).
    fn sync_sse_timer(&mut self) {
        if self.sse_count > 0 && !self.sse_timer.is_armed() {
            let _ = self.sse_timer.set_periodic_ms(self.cfg.sse_interval_ms);
            self.metrics
                .sse_timer_armed
                .store(self.sse_timer.is_armed(), Ordering::Relaxed);
        } else if self.sse_count == 0 && self.sse_timer.is_armed() {
            let _ = self.sse_timer.disarm();
            self.metrics
                .sse_timer_armed
                .store(self.sse_timer.is_armed(), Ordering::Relaxed);
        }
    }

    /// Arms a one-shot `timerfd` ONLY when a `commit confirmed` transaction is active.
    fn sync_tx_timer(&mut self, hooks: &dyn SubsystemHooks) {
        match hooks.tx_next_deadline_ms() {
            Some(delay_ms) => {
                let _ = self.tx_timer.set_oneshot_ms(delay_ms);
            }
            None => {
                if self.tx_timer.is_armed() {
                    let _ = self.tx_timer.disarm();
                }
            }
        }
    }
}
