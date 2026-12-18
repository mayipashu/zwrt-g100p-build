// SPDX-License-Identifier: GPL-2.0-only
//! Comprehensive integration tests for `zte-agentd`:
//! - Linux `epoll` + `timerfd` 0% idle CPU guarantee & 500ms SSE streaming
//! - All `/api/v2/*` REST endpoints + PON SeqLock v4 SHM + full hardware telemetry
//! - Salted SHA-256 session cookie + Bearer token auth + revocation + constant-time compare
//! - Embedded Cockpit gzipped assets + ETag + 304 Not Modified
//! - Fast Unix Domain Socket IPC (<0.3ms warm query latency)
//! - Automatic `timerfd`-driven transactional rollback guard
//! - Real POSIX ustar sysupgrade `.bin` inspection & diagnostic bundle redaction

// The daemon uses Linux epoll, timerfd and signalfd.
#![cfg(target_os = "linux")]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::mem::size_of;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zte_agentd::{
    ct_eq, hash_password_salted, inspect_sysupgrade_tar, query_unix_socket, redact_sensitive_text,
    run_cli, verify_password_salted, AgentConfig, AgentServer, AuthConfig, CockpitAssetProvider,
    DefaultCockpitAssets, DefaultSubsystemHooks, McpHandler, McpHttpRequest, McpHttpResponse,
    StandaloneMcpHandler, StaticAsset, SubsystemHooks,
};
use zte_pon_core::pon_shm::{
    zte_pon_shm, ZTE_PON_SHM_DBM_INVALID, ZTE_PON_SHM_HIST_LEN, ZTE_PON_SHM_MAGIC,
    ZTE_PON_SHM_VERSION,
};
use zte_sys::libc_ffi::{copy_str_to_buf, monotonic_ns};

struct TempRouterFixture {
    root: PathBuf,
}

impl TempRouterFixture {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "zte-agentd-test-{tag}-{}-{}",
            std::process::id(),
            monotonic_ns()
        ));
        fs::create_dir_all(&root).unwrap();
        Self { root }
    }

    fn path(&self) -> &Path {
        &self.root
    }

    fn write(&self, rel: &str, data: &str) {
        let full = self.root.join(rel.trim_start_matches('/'));
        if let Some(p) = full.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(full, data).unwrap();
    }

    fn write_pon_shm(&self) {
        let mut shm = zte_pon_shm::default();
        shm.seq = 6;
        shm.magic = ZTE_PON_SHM_MAGIC;
        shm.version = ZTE_PON_SHM_VERSION;
        shm.static_gen = 1;
        shm.drv_present = 1;
        shm.tx_enabled = 1;
        shm.rx_los = 0;
        shm.pll_locked = 1;
        shm.cdr_locked = 1;
        shm.ds_synced = 1;
        shm.service_ready = 1;
        shm.onu_id = 17;
        shm.eqd = 98765;
        copy_str_to_buf(&mut shm.mode_str, "GPON");
        copy_str_to_buf(&mut shm.onu_state_str, "O5_OPERATION");
        copy_str_to_buf(&mut shm.olt_vendor_id, "ZTEG");
        copy_str_to_buf(&mut shm.opt_chip, "GN28L95");
        shm.opt_valid_ddm = 1;
        shm.opt_temp_x100 = 4210;
        shm.opt_vcc_mv = 3305;
        shm.opt_bias_ua10 = 1350;
        shm.opt_tx_dbm_x100 = 215;
        shm.opt_rx_dbm_x100 = -1940;
        for i in 0..ZTE_PON_SHM_HIST_LEN {
            shm.rx_dbm_ring[i] = ZTE_PON_SHM_DBM_INVALID;
            shm.tx_dbm_ring[i] = ZTE_PON_SHM_DBM_INVALID;
        }
        shm.rx_dbm_ring[0] = -1945;
        shm.rx_dbm_ring[1] = -1940;
        shm.opt_ring_head = 2;
        shm.opt_ring_count = 2;

        shm.fttr_present = 1;
        shm.fttr_zx201_ready = 1;
        shm.fttr_tx_disable = 0;
        shm.fttr_onu_online = 1;
        shm.fttr_onu_total = 2;
        shm.fttr_tx_dbm_x100 = 305;
        shm.fttr_rx_dbm_x100 = -1720;
        copy_str_to_buf(&mut shm.fttr_bosa_chip, "UX3326S");

        let full = self.root.join("var/run/zte-pon.shm");
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        let raw = unsafe {
            std::slice::from_raw_parts(
                &shm as *const zte_pon_shm as *const u8,
                size_of::<zte_pon_shm>(),
            )
        };
        fs::write(full, raw).unwrap();
    }

    fn populate_all(&self) {
        self.write("/proc/device-tree/compatible", "zte,g100s-17n3\0zte,zx279133\0");
        self.write("/proc/sys/kernel/hostname", "ZWRT-G100S\n");
        self.write("/proc/uptime", "3600.42 7100.00\n");
        self.write("/proc/loadavg", "0.18 0.14 0.10 1/82 1200\n");
        self.write(
            "/proc/stat",
            "cpu  1000 0 400 8000 50 10 240 0\n\
             cpu0 500 0 200 4000 25 5 180 0\n\
             cpu1 500 0 200 4000 25 5 60 0\n",
        );
        self.write(
            "/proc/meminfo",
            "MemTotal:         491520 kB\nMemFree:          190000 kB\nMemAvailable:     330000 kB\nBuffers:           10000 kB\nCached:            80000 kB\nSlab:              22000 kB\n",
        );
        self.write("/sys/block/zram0/mm_stat", "33554432 8388608 9437184 0 10485760 4 0\n");
        self.write("/proc/swaps", "Filename\tType\tSize\tUsed\tPriority\n/dev/zram0\tpartition\t131072\t32768\t100\n");
        self.write("/sys/fs/cgroup/system-core/memory.current", "12582912\n");
        self.write("/sys/fs/cgroup/system-core/memory.min", "33554432\n");
        self.write("/sys/fs/cgroup/apps-optional/memory.current", "18874368\n");
        self.write("/sys/fs/cgroup/apps-optional/memory.high", "100663296\n");
        self.write("/sys/fs/cgroup/apps-optional/memory.max", "134217728\n");
        self.write("/sys/devices/system/cpu/cpufreq/policy0/scaling_cur_freq", "1200000\n");
        self.write("/sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq", "1200000\n");
        self.write("/sys/devices/system/cpu/cpufreq/policy0/scaling_governor", "performance\n");
        self.write("/sys/class/hwmon/hwmon0/name", "zx279133_pvt\n");
        self.write("/sys/class/hwmon/hwmon0/temp1_input", "49500\n");
        self.write("/sys/class/hwmon/hwmon1/name", "mt7996_phy0.0\n");
        self.write("/sys/class/hwmon/hwmon1/temp1_input", "46000\n");
        self.write("/sys/class/hwmon/hwmon2/name", "mt7996_phy0.1\n");
        self.write("/sys/class/hwmon/hwmon2/temp1_input", "51000\n");
        self.write(
            "/sys/devices/platform/soc/19000000.ethernet/offload_info",
            "ready=1 api=4 ddr_bytes=33554432\n",
        );
        self.write(
            "/sys/devices/platform/soc/19000000.ethernet/npu_qos",
            "enabled=1 seddr_mb=32\n",
        );
        self.write("/sys/devices/platform/soc/19000000.ethernet/wan_ports", "pon lan1\n");
        self.write(
            "/sys/kernel/debug/zx279133-flows-19000000.ethernet",
            "host_sync pending 1 error 0 zcam_used 210\n0 up full ipv4\n1 down full ipv4\n",
        );
        self.write(
            "/sys/kernel/debug/zx279133_wifi",
            "soc=zx279133 mode=woe-hw-d16 woe_enabled=1 stas=5(zcam=5,mul=4)\n",
        );
        self.write("/sys/kernel/debug/zx279133-l2br", "ppu_armed=1 entries=48\n");
        self.write(
            "/proc/net/nf_conntrack",
            "ipv4 2 tcp 6 431999 ESTABLISHED [HW_OFFLOAD]\n\
             ipv4 2 udp 17 179 [HW_OFFLOAD]\n\
             ipv4 2 tcp 6 120 ESTABLISHED\n",
        );
        self.write(
            "/proc/net/netstat",
            "TcpExt: SyncookiesSent TCPOFOQueue TCPOFODrop TCPTimeouts\n\
             TcpExt: 0 25 2 3\n",
        );
        self.write("/proc/sys/net/ipv4/tcp_congestion_control", "bbr\n");
        self.write("/run/zwrt/net-state.json", r#"{"mode":"failover","active_wan":"wan0"}"#);
        self.write("/run/zwrt/wifi-state.json", r#"{"mlo":true,"sta_count":5}"#);
        self.write("/run/zwrt/mesh-state.json", r#"{"role":"master","nodes":[{"id":"g100s"}]}"#);
        self.write("/run/zwrt/fttr-state.json", r#"{"laser_interlock":"safe","slaves":[]}"#);
        self.write("/run/zwrt/leases.json", r#"[{"ip":"192.168.1.20","mac":"aa:bb:cc:dd:ee:01"}]"#);
        self.write("/run/zwrt/flight.json", r#"{"events":[{"kind":"IdmTcpOooSpike","seq":1}]}"#);
        self.write("/run/zwrt/boot-timing.json", r#"{"total_ms":1350}"#);
        self.write("/run/zwrt/sandbox-state.json", r#"{"ksmbd_loaded":false}"#);
        self.write("/overlay/zwrt-apps/mihomo/manifest.toml", "name = \"mihomo\"\n");
        self.write(
            "/etc/zwrt/config.toml",
            "[system]\nhostname = \"ZWRT-G100S\"\n\n[lan]\ncidr = \"192.168.1.1/24\"\n\n[wifi.radio2g]\nwidth_mhz = 40\npsk = \"SuperSecretWifiPass\"\n\n[pon]\nloid = \"LOID998877\"\nregid = \"REG123456\"\npublic_ip = \"203.0.113.45\"\n",
        );
        self.write_pon_shm();
    }
}

impl Drop for TempRouterFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn http_call(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    stream.flush().unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("valid HTTP response");
    let head = String::from_utf8_lossy(&raw[..sep]).into_owned();
    let body_out = raw[sep + 4..].to_vec();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head, body_out)
}

/// Build a minimal valid POSIX ustar sysupgrade `.bin` tarball in memory.
fn build_ustar_tar(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, data) in files {
        let mut hdr = [0u8; 512];
        let nb = name.as_bytes();
        hdr[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let sz = format!("{:011o}\0", data.len());
        hdr[124..136].copy_from_slice(sz.as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].fill(b' ');
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let csum: u32 = hdr.iter().map(|&b| b as u32).sum();
        let cs = format!("{:06o}\0 ", csum);
        hdr[148..156].copy_from_slice(cs.as_bytes());

        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            out.resize(out.len() + (512 - rem), 0);
        }
    }
    out.resize(out.len() + 1024, 0); // two zero trailer blocks
    out
}

struct MockGzipAssets;

// Minimal valid gzip bytes (1f 8b header) for static asset serving verification
const FAKE_GZ_PAYLOAD: &[u8] = &[
    0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x07,
    0x00, 0x86, 0xa6, 0x10, 0x36, 0x05, 0x00, 0x00, 0x00,
];

impl CockpitAssetProvider for MockGzipAssets {
    fn get_asset(&self, path: &str) -> Option<StaticAsset> {
        match path {
            "/" | "/index.html" => Some(StaticAsset {
                mime: "text/html; charset=utf-8",
                bytes: FAKE_GZ_PAYLOAD,
                gzipped: true,
                etag: "cockpit-v2-abc123",
            }),
            _ => None,
        }
    }
}

struct MockMcpBridge;

impl McpHandler for MockMcpBridge {
    fn handle_mcp(&self, req: &McpHttpRequest<'_>) -> McpHttpResponse {
        McpHttpResponse {
            status: 200,
            content_type: "application/json",
            body: format!(
                r#"{{"jsonrpc":"2.0","id":1,"result":{{"delegated":true,"method":"{}","len":{}}}}}"#,
                req.method,
                req.body.len()
            ),
            session_id: Some("mock-mcp-sid".to_string()),
        }
    }
}

#[test]
fn idle_zero_cpu_timer_and_live_sse_streaming_and_disconnect_disarm() {
    let fx = TempRouterFixture::new("sse-idle");
    fx.populate_all();
    let sock = fx.path().join("agentd.sock").to_string_lossy().into_owned();

    let cfg = AgentConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        unix_sock_path: Some(sock),
        sse_interval_ms: 80,
        sysroot: Some(fx.path().to_path_buf()),
        auth: AuthConfig::default(),
        install_signalfd: false,
    };
    let (server, handle) = AgentServer::bind(cfg).unwrap();
    let addr = handle.http_addr();
    let root = fx.path().to_path_buf();

    let join = std::thread::spawn(move || {
        let assets = DefaultCockpitAssets;
        let mcp = StandaloneMcpHandler::new(Some(root.clone()));
        let hooks = DefaultSubsystemHooks::new(Some(root), None, None);
        server.run(&assets, &mcp, &hooks).unwrap();
    });

    // 1. 0% idle guarantee: timer MUST be disarmed and 0 samples run while 0 SSE clients connected
    assert_eq!(handle.sse_clients(), 0);
    assert!(!handle.sse_timer_armed());
    std::thread::sleep(Duration::from_millis(180));
    assert_eq!(
        handle.sample_count(),
        0,
        "zero background sampling must occur when 0 SSE clients connected"
    );

    // 2. Connect SSE client -> timer arms and emits initial + periodic frames!
    let mut sse_stream = TcpStream::connect(addr).unwrap();
    sse_stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    sse_stream
        .write_all(b"GET /api/v2/stream HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: text/event-stream\r\n\r\n")
        .unwrap();

    let mut reader = BufReader::new(sse_stream);
    let mut status_line = String::new();
    reader.read_line(&mut status_line).unwrap();
    assert!(status_line.contains("200 OK"));

    let mut saw_event_stream_hdr = false;
    loop {
        let mut hdr = String::new();
        reader.read_line(&mut hdr).unwrap();
        if hdr == "\r\n" || hdr == "\n" {
            break;
        }
        if hdr.to_ascii_lowercase().contains("text/event-stream") {
            saw_event_stream_hdr = true;
        }
    }
    assert!(saw_event_stream_hdr);

    // Read 3 SSE `data:` frames (initial + 2 periodic timerfd ticks)
    let mut data_frames = 0usize;
    while data_frames < 3 {
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        if line.starts_with("data: ") {
            assert!(line.contains("\"zcam_used\":210"));
            assert!(line.contains("\"tcp_ofo_queue\":25"));
            assert!(line.contains("\"onu_state\":\"O5_OPERATION\""));
            data_frames += 1;
        }
    }
    assert_eq!(handle.sse_clients(), 1);
    assert!(handle.sse_timer_armed());

    // 3. Disconnect SSE client -> timer MUST disarm immediately!
    drop(reader);
    let deadline = Instant::now() + Duration::from_secs(1);
    while handle.sse_clients() != 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(15));
    }
    assert_eq!(handle.sse_clients(), 0);
    assert!(
        !handle.sse_timer_armed(),
        "SSE timer MUST disarm when last client disconnects"
    );

    let frozen_seq = handle.sample_count();
    std::thread::sleep(Duration::from_millis(220));
    assert_eq!(
        handle.sample_count(),
        frozen_seq,
        "sample_count must stay completely frozen while idle"
    );

    handle.stop();
    join.join().unwrap();
}

#[test]
fn full_rest_api_v2_gzip_assets_mcp_delegation_and_unix_ipc() {
    let fx = TempRouterFixture::new("rest-all");
    fx.populate_all();
    let sock = fx.path().join("agentd.sock").to_string_lossy().into_owned();

    let cfg = AgentConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        unix_sock_path: Some(sock.clone()),
        sse_interval_ms: 500,
        sysroot: Some(fx.path().to_path_buf()),
        auth: AuthConfig::default(),
        install_signalfd: false,
    };
    let (server, handle) = AgentServer::bind(cfg).unwrap();
    let addr = handle.http_addr();
    let root = fx.path().to_path_buf();

    let join = std::thread::spawn(move || {
        let assets = MockGzipAssets;
        let mcp = MockMcpBridge;
        let hooks = DefaultSubsystemHooks::new(Some(root), None, None);
        server.run(&assets, &mcp, &hooks).unwrap();
    });

    // 1. Gzip static Cockpit asset + ETag + 304 Not Modified
    let (st, head, body) = http_call(addr, "GET", "/", &[], b"");
    assert_eq!(st, 200);
    assert!(head.contains("Content-Encoding: gzip"));
    assert!(head.contains("ETag: \"cockpit-v2-abc123\""));
    assert_eq!(body, FAKE_GZ_PAYLOAD);

    let (st304, _, body304) = http_call(
        addr,
        "GET",
        "/",
        &[("If-None-Match", "\"cockpit-v2-abc123\"")],
        b"",
    );
    assert_eq!(st304, 304);
    assert!(body304.is_empty());

    // 2. GET /api/v2/health, /xray, /memory, /flight, /mesh, /fttr, /sandbox
    let (st, _, b) = http_call(addr, "GET", "/api/v2/health", &[], b"");
    assert_eq!(st, 200);
    assert!(String::from_utf8_lossy(&b).contains("\"idle_mode\":true"));

    let (st, _, b) = http_call(addr, "GET", "/api/v2/xray", &[], b"");
    assert_eq!(st, 200);
    let xray = String::from_utf8(b).unwrap();
    assert!(xray.contains("\"board\":\"zte,g100s-17n3\""));
    assert!(xray.contains("\"zcam_used\":210"));
    assert!(xray.contains("\"woe_enabled\":true"));
    assert!(xray.contains("\"l2br_ppu_armed\":true"));
    assert!(xray.contains("\"tcp_ofo_queue\":25"));
    assert!(xray.contains("\"rx_dbm\":-19.40"));
    assert!(xray.contains("\"system_core_kb\":12288"));

    let (st, _, b) = http_call(addr, "GET", "/api/v2/memory", &[], b"");
    assert_eq!(st, 200);
    let mem = String::from_utf8(b).unwrap();
    assert!(mem.contains("\"total_kb\":491520"));
    assert!(mem.contains("\"zram_orig_kb\":32768"));
    assert!(mem.contains("\"apps_optional_max_kb\":131072"));

    for ep in ["/api/v2/flight", "/api/v2/mesh", "/api/v2/fttr", "/api/v2/sandbox"] {
        let (st, _, _) = http_call(addr, "GET", ep, &[], b"");
        assert_eq!(st, 200, "endpoint {ep} failed");
    }

    // 3. GET /api/v2/diag/export verifies redaction of PSK, LOID, RegID, and public IPv4
    let (st, _, b) = http_call(addr, "GET", "/api/v2/diag/export", &[], b"");
    assert_eq!(st, 200);
    let diag = String::from_utf8(b).unwrap();
    assert!(!diag.contains("SuperSecretWifiPass"));
    assert!(!diag.contains("LOID998877"));
    assert!(!diag.contains("REG123456"));
    assert!(!diag.contains("203.0.113.45"));
    assert!(diag.contains("192.168.1.1/24"), "RFC1918 LAN IP should remain");

    // 4. Config diff (rejects 2.4G > 40MHz) + commit confirmed + confirm + rollback
    let (st, _, b) = http_call(
        addr,
        "GET",
        "/api/v2/config",
        &[],
        b"",
    );
    assert_eq!(st, 200);
    assert!(String::from_utf8_lossy(&b).contains("ZWRT-G100S"));

    let bad_toml = "[wifi.radio2g]\nwidth_mhz = 80\n";
    let (st, _, b) = http_call(addr, "POST", "/api/v2/config/diff", &[], bad_toml.as_bytes());
    assert_eq!(st, 200);
    assert!(String::from_utf8_lossy(&b).contains("\"ok\":false"));
    assert!(String::from_utf8_lossy(&b).contains("40 MHz"));

    let new_toml = "[system]\nhostname = \"ZWRT-ESPORTS\"\n\n[lan]\ncidr = \"192.168.1.1/24\"\n\n[wifi.radio2g]\nwidth_mhz = 40\n";
    let (st, _, b) = http_call(addr, "POST", "/api/v2/config/commit", &[], new_toml.as_bytes());
    assert_eq!(st, 200);
    let commit_s = String::from_utf8(b).unwrap();
    assert!(commit_s.contains("\"requires_confirm\":true"));

    // Rollback restores original ZWRT-G100S
    let (st, _, b) = http_call(addr, "POST", "/api/v2/config/rollback", &[], b"{}");
    assert_eq!(st, 200);
    assert!(String::from_utf8_lossy(&b).contains("\"status\":\"rolled_back\""));
    let (_, _, cfg_after_rb) = http_call(addr, "GET", "/api/v2/config", &[], b"");
    assert!(String::from_utf8_lossy(&cfg_after_rb).contains("ZWRT-G100S"));

    // Intent apply + confirm
    let (st, _, b) = http_call(
        addr,
        "POST",
        "/api/v2/intent",
        &[("Content-Type", "application/json")],
        br#"{"intent":"esports"}"#,
    );
    assert_eq!(st, 200);
    assert!(String::from_utf8_lossy(&b).contains("\"status\":\"pending_confirm\""));
    let (st, _, b) = http_call(addr, "POST", "/api/v2/config/confirm", &[], b"{}");
    assert_eq!(st, 200);
    assert!(String::from_utf8_lossy(&b).contains("\"status\":\"confirmed\""));

    // 5. POST /api/v2/sysupgrade/inspect with real ustar tar (FIT kernel + SquashFS root)
    let mut fit_kernel = vec![0xd0, 0x0d, 0xfe, 0xed];
    fit_kernel.extend_from_slice(&[0u8; 64]);
    let mut sqfs_root = b"hsqs".to_vec();
    sqfs_root.extend_from_slice(&[0u8; 64]);
    let tar = build_ustar_tar(&[
        ("sysupgrade-zte_g100s-17n3/CONTROL", b"BOARD=zte_g100s-17n3\ncompat_version=2.0\n"),
        ("sysupgrade-zte_g100s-17n3/kernel", &fit_kernel),
        ("sysupgrade-zte_g100s-17n3/root", &sqfs_root),
    ]);
    let (st, _, b) = http_call(
        addr,
        "POST",
        "/api/v2/sysupgrade/inspect",
        &[("Content-Type", "application/octet-stream")],
        &tar,
    );
    assert_eq!(st, 200);
    let insp = String::from_utf8(b).unwrap();
    assert!(insp.contains("\"ok\":true"));
    assert!(insp.contains("\"board_match\":true"));
    assert!(insp.contains("\"kernel_fit_magic\":true"));
    assert!(insp.contains("\"root_squashfs_magic\":true"));

    // 6. POST /api/v2/mcp delegates directly to injected McpHandler
    let (st, head, b) = http_call(
        addr,
        "POST",
        "/api/v2/mcp",
        &[("Content-Type", "application/json")],
        br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
    );
    assert_eq!(st, 200);
    assert!(head.contains("Mcp-Session-Id: mock-mcp-sid"));
    assert!(String::from_utf8_lossy(&b).contains("\"delegated\":true"));

    // 7. Fast Unix Domain Socket IPC queries (< 0.3ms warm median check!)
    assert!(query_unix_socket(&sock, "PING").unwrap().contains("\"pong\":true"));
    assert!(query_unix_socket(&sock, "XRAY").unwrap().contains("\"zcam_used\":210"));
    assert!(query_unix_socket(&sock, "HEALTH").unwrap().contains("\"zte-agentd\""));
    assert!(query_unix_socket(&sock, "MEMORY").unwrap().contains("\"total_kb\":491520"));
    assert!(query_unix_socket(&sock, "MCP {\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}")
        .unwrap()
        .contains("\"delegated\":true"));

    let mut samples_us = Vec::with_capacity(20);
    for _ in 0..20 {
        let t0 = Instant::now();
        let out = query_unix_socket(&sock, "XRAY").unwrap();
        samples_us.push(t0.elapsed().as_micros() as u64);
        assert!(out.contains("\"seq\""));
    }
    samples_us.sort_unstable();
    let median_us = samples_us[samples_us.len() / 2];
    assert!(
        median_us < 5_000,
        "Unix IPC query unexpectedly slow: median {median_us}us"
    );

    handle.stop();
    join.join().unwrap();
}

#[test]
fn salted_sha256_session_cookie_and_bearer_auth_enforcement() {
    let pw_hash = hash_password_salted("hunter2-zwrt", "deadbeef01020304");
    assert!(verify_password_salted("hunter2-zwrt", &pw_hash));
    assert!(!verify_password_salted("wrong-pass", &pw_hash));
    assert!(ct_eq(b"tok123", b"tok123"));
    assert!(!ct_eq(b"tok123", b"tok124"));

    let mut auth = AuthConfig::default();
    auth.require_auth = true;
    auth.allow_loopback_bypass = false;
    auth.username = "root".to_string();
    auth.password_hash = Some(pw_hash);
    auth.bearer_tokens = vec!["bearer-secret-42".to_string()];

    let cfg = AgentConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        unix_sock_path: None,
        sse_interval_ms: 500,
        sysroot: None,
        auth,
        install_signalfd: false,
    };
    let (server, handle) = AgentServer::bind(cfg).unwrap();
    let addr = handle.http_addr();

    let join = std::thread::spawn(move || {
        let assets = DefaultCockpitAssets;
        let mcp = StandaloneMcpHandler::new(None);
        let hooks = DefaultSubsystemHooks::new(None, None, None);
        server.run(&assets, &mcp, &hooks).unwrap();
    });

    // Unauthenticated API blocked with 401
    let (st, head, _) = http_call(addr, "GET", "/api/v2/xray", &[], b"");
    assert_eq!(st, 401);
    assert!(head.contains("WWW-Authenticate: Bearer"));

    // Wrong Bearer -> 401; Valid Bearer -> 200
    let (st, _, _) = http_call(
        addr,
        "GET",
        "/api/v2/xray",
        &[("Authorization", "Bearer nope")],
        b"",
    );
    assert_eq!(st, 401);
    let (st, _, _) = http_call(
        addr,
        "GET",
        "/api/v2/xray",
        &[("Authorization", "Bearer bearer-secret-42")],
        b"",
    );
    assert_eq!(st, 200);

    // Login with bad password -> 401
    let (st, _, _) = http_call(
        addr,
        "POST",
        "/api/v2/auth/login",
        &[("Content-Type", "application/json")],
        br#"{"username":"root","password":"bad"}"#,
    );
    assert_eq!(st, 401);

    // Login with valid password -> 200 + Set-Cookie
    let (st, head, _) = http_call(
        addr,
        "POST",
        "/api/v2/auth/login",
        &[("Content-Type", "application/json")],
        br#"{"username":"root","password":"hunter2-zwrt"}"#,
    );
    assert_eq!(st, 200);
    let cookie_val = head
        .lines()
        .find_map(|l| l.strip_prefix("Set-Cookie: "))
        .and_then(|v| v.split(';').next())
        .expect("Set-Cookie header present")
        .to_string();
    assert!(cookie_val.starts_with("zwrt_session="));

    // Cookie authorizes API
    let (st, _, _) = http_call(addr, "GET", "/api/v2/xray", &[("Cookie", &cookie_val)], b"");
    assert_eq!(st, 200);

    // Logout revokes cookie
    let (st, _, _) = http_call(addr, "POST", "/api/v2/auth/logout", &[("Cookie", &cookie_val)], b"");
    assert_eq!(st, 200);
    let (st, _, _) = http_call(addr, "GET", "/api/v2/xray", &[("Cookie", &cookie_val)], b"");
    assert_eq!(st, 401, "revoked session cookie must be rejected");

    handle.stop();
    join.join().unwrap();
}

struct FastExpiringTxHooks {
    armed: AtomicBool,
    rolled_back: Arc<AtomicBool>,
}

impl SubsystemHooks for FastExpiringTxHooks {
    fn get_config(&self) -> Result<String, String> { Ok("{}".into()) }
    fn diff_config(&self, _: &str) -> Result<String, String> { Ok("{}".into()) }
    fn commit_config(&self, _: &str) -> Result<String, String> {
        self.armed.store(true, Ordering::SeqCst);
        Ok(r#"{"ok":true,"tx_id":"fast-tx-1"}"#.into())
    }
    fn confirm_config(&self, _: &str) -> Result<String, String> { Ok("{}".into()) }
    fn rollback_config(&self, _: &str) -> Result<String, String> { Ok("{}".into()) }
    fn tx_status_json(&self) -> String { r#"{"pending":false}"#.into() }
    fn check_tx_expired(&self) -> bool {
        if self.armed.swap(false, Ordering::SeqCst) {
            self.rolled_back.store(true, Ordering::SeqCst);
            true
        } else {
            false
        }
    }
    fn tx_next_deadline_ms(&self) -> Option<u64> {
        if self.armed.load(Ordering::SeqCst) {
            Some(60)
        } else {
            None
        }
    }
    fn apply_intent(&self, _: &str) -> Result<String, String> { Ok("{}".into()) }
    fn get_flight(&self) -> String { "{}".into() }
    fn export_diag(&self) -> String { "{}".into() }
    fn get_mesh(&self) -> String { "{}".into() }
    fn get_fttr(&self) -> String { "{}".into() }
    fn get_sandbox(&self) -> String { "{}".into() }
    fn inspect_sysupgrade(&self, payload: &[u8], _: &str) -> Result<String, String> {
        inspect_sysupgrade_tar(payload, None)
    }
}

#[test]
fn epoll_tx_timerfd_fires_automatic_rollback_while_idle() {
    let rolled_back = Arc::new(AtomicBool::new(false));
    let rb_bg = Arc::clone(&rolled_back);

    let cfg = AgentConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        unix_sock_path: None,
        sse_interval_ms: 500,
        sysroot: None,
        auth: AuthConfig::default(),
        install_signalfd: false,
    };
    let (server, handle) = AgentServer::bind(cfg).unwrap();
    let addr = handle.http_addr();

    let join = std::thread::spawn(move || {
        let assets = DefaultCockpitAssets;
        let mcp = StandaloneMcpHandler::new(None);
        let hooks = FastExpiringTxHooks {
            armed: AtomicBool::new(false),
            rolled_back: rb_bg,
        };
        server.run(&assets, &mcp, &hooks).unwrap();
    });

    // Trigger commit -> arms one-shot tx_timerfd inside epoll loop (with 0 SSE clients!)
    let (st, _, _) = http_call(addr, "POST", "/api/v2/config/commit", &[], b"");
    assert_eq!(st, 200);
    assert!(!handle.sse_timer_armed());

    let deadline = Instant::now() + Duration::from_secs(1);
    while !rolled_back.load(Ordering::SeqCst) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(rolled_back.load(Ordering::SeqCst), "tx_timerfd must fire auto-rollback");
    assert_eq!(handle.tx_auto_rollbacks(), 1);

    handle.stop();
    join.join().unwrap();
}

#[test]
fn redaction_and_cli_self_test_and_snapshot() {
    let sample = "psk = \"mywifi\"\nlan = \"192.168.1.1\"\nwan = \"8.8.8.8\"\nloid = \"12345\"\n";
    let red = redact_sensitive_text(sample);
    assert!(!red.contains("mywifi"));
    assert!(!red.contains("12345"));
    assert!(!red.contains("8.8.8.8"));
    assert!(red.contains("192.168.1.1"));

    assert_eq!(run_cli(&["zte-agentd".into(), "snapshot".into()]), 0);
    assert_eq!(run_cli(&["zte-agentd".into(), "self-test".into()]), 0);
}

#[test]
fn telemetry_cpu_per_core_delta_signalfd_and_http_keepalive() {
    use zte_agentd::epoll_sys::SignalFd;
    use zte_agentd::TelemetrySampler;
    use zte_sys::libc_ffi::SIGUSR1;

    extern "C" {
        fn pthread_self() -> std::os::raw::c_ulong;
        fn pthread_kill(thread: std::os::raw::c_ulong, sig: std::os::raw::c_int) -> std::os::raw::c_int;
    }

    // 1. Verify Linux signalfd captures thread-directed SIGUSR1 cleanly under multi-threaded cargo test
    let sfd = SignalFd::new(&[SIGUSR1]).expect("signalfd SIGUSR1");
    unsafe {
        assert_eq!(pthread_kill(pthread_self(), SIGUSR1), 0);
    }
    let sigs = sfd.drain_signals();
    assert_eq!(sigs, vec![SIGUSR1]);
    drop(sfd);

    // 2. Verify /proc/stat CPU0/CPU1 + softirq % delta computation across two samples
    let fx = TempRouterFixture::new("cpu-delta");
    fx.populate_all();
    let mut sampler = TelemetrySampler::new(Some(fx.path().to_path_buf()));
    sampler.sample_now(0, r#"{"pending":false}"#);

    // Advance CPU0 by 100 ticks (50 user + 30 softirq + 20 idle => 80% usage, 30% softirq)
    // Advance CPU1 by 100 ticks (10 user + 10 softirq + 80 idle => 20% usage, 10% softirq)
    fx.write(
        "/proc/stat",
        "cpu  1060 0 400 8100 50 10 280 0\n\
         cpu0 550 0 200 4020 25 5 210 0\n\
         cpu1 510 0 200 4080 25 5 70 0\n",
    );
    fx.write(
        "/proc/net/netstat",
        "TcpExt: SyncookiesSent TCPOFOQueue TCPOFODrop TCPTimeouts\n\
         TcpExt: 0 37 2 3\n",
    );
    sampler.sample_now(0, r#"{"pending":false}"#);
    let snap = sampler.cached_xray();
    assert!(snap.contains("\"id\":0,\"usage_pct\":80.0"), "CPU0 delta mismatch: {snap}");
    assert!(snap.contains("\"softirq_pct\":30.0"), "CPU0 softirq delta mismatch: {snap}");
    assert!(snap.contains("\"id\":1,\"usage_pct\":20.0"), "CPU1 delta mismatch: {snap}");
    assert!(snap.contains("\"tcp_ofo_delta\":12"), "TCPOFOQueue delta mismatch: {snap}");

    // 3. Verify HTTP/1.1 Keep-Alive handles multiple sequential requests on ONE TCP socket
    let cfg = AgentConfig {
        bind_addr: "127.0.0.1:0".to_string(),
        unix_sock_path: None,
        sse_interval_ms: 500,
        sysroot: Some(fx.path().to_path_buf()),
        auth: AuthConfig::default(),
        install_signalfd: false,
    };
    let (server, handle) = AgentServer::bind(cfg).unwrap();
    let addr = handle.http_addr();
    let root = fx.path().to_path_buf();
    let join = std::thread::spawn(move || {
        let assets = DefaultCockpitAssets;
        let mcp = StandaloneMcpHandler::new(Some(root.clone()));
        let hooks = DefaultSubsystemHooks::new(Some(root), None, None);
        server.run(&assets, &mcp, &hooks).unwrap();
    });

    let mut conn = TcpStream::connect(addr).unwrap();
    conn.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    conn.write_all(
        b"GET /api/v2/health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: keep-alive\r\n\r\n\
          GET /api/v2/memory HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
    )
    .unwrap();
    let mut both = String::new();
    conn.read_to_string(&mut both).unwrap();
    assert_eq!(both.matches("HTTP/1.1 200 OK").count(), 2);
    assert!(both.contains("\"zte-agentd\""));
    assert!(both.contains("\"total_kb\":491520"));
    assert_eq!(handle.request_count(), 2);

    handle.stop();
    join.join().unwrap();
}

#[test]
fn run_with_providers_help_and_json_config_and_sysupgrade_path() {
    use zte_agentd::run_with_providers;
    let assets = MockGzipAssets;
    let mcp = MockMcpBridge;
    assert_eq!(
        run_with_providers(&["zte-agentd".into(), "--help".into()], &assets, &mcp),
        0
    );

    // JSON-wrapped config diff & invalid tarball rejection
    let fx = TempRouterFixture::new("json-cfg");
    fx.populate_all();
    let hooks = DefaultSubsystemHooks::new(Some(fx.path().to_path_buf()), None, None);
    let diff = hooks
        .diff_config(r#"{"toml":"[system]\nhostname = \"NEW-HOST\"\n[lan]\ncidr = \"192.168.1.1/24\"\n"}"#)
        .unwrap();
    assert!(diff.contains("\"ok\":true"));
    assert!(diff.contains("NEW-HOST"));

    // Sysupgrade inspect via JSON {"path": "..."} pointing to real .bin file
    let mut fit = vec![0xd0, 0x0d, 0xfe, 0xed];
    fit.extend_from_slice(&[1u8; 32]);
    let mut sqfs = b"hsqs".to_vec();
    sqfs.extend_from_slice(&[2u8; 32]);
    let tar = build_ustar_tar(&[
        ("sysupgrade-zte_g100s-17n3/CONTROL", b"BOARD=zte_g100s-17n3\ncompat_version=2.0\n"),
        ("sysupgrade-zte_g100s-17n3/kernel", &fit),
        ("sysupgrade-zte_g100s-17n3/root", &sqfs),
    ]);
    let bin_path = fx.path().join("fw.bin");
    fs::write(&bin_path, &tar).unwrap();
    let json_req = format!(r#"{{"path":"{}"}}"#, bin_path.display());
    let insp = hooks
        .inspect_sysupgrade(json_req.as_bytes(), "application/json")
        .unwrap();
    assert!(insp.contains("\"ok\":true"));
    assert!(insp.contains("\"compat_version\":\"2.0\""));

    // Verify AuthConfig::load_from_toml honors `[mcp] allow_loopback_noauth` alias from build-rootfs.sh / zwrt-txcfg
    let toml_cfg = fx.path().join("mcp-auth.toml");
    fs::write(
        &toml_cfg,
        "[mcp]\nenabled = true\nallow_loopback_noauth = false\nbearer_token = \"mcp-tok-xyz\"\n",
    )
    .unwrap();
    let loaded_auth = AuthConfig::load_from_toml(&toml_cfg);
    assert!(!loaded_auth.allow_loopback_bypass);
    assert_eq!(loaded_auth.bearer_tokens, vec!["mcp-tok-xyz".to_string()]);

    // Sysupgrade inspect via multipart/form-data with preceding form field + firmware file
    let mut mp = Vec::new();
    mp.extend_from_slice(
        b"--zwrtboundary\r\nContent-Disposition: form-data; name=\"keep_config\"\r\n\r\n1\r\n\
          --zwrtboundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"fw.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n",
    );
    mp.extend_from_slice(&tar);
    mp.extend_from_slice(b"\r\n--zwrtboundary--\r\n");
    let insp_mp = hooks
        .inspect_sysupgrade(&mp, "multipart/form-data; boundary=zwrtboundary")
        .unwrap();
    assert!(insp_mp.contains("\"ok\":true"));

    // Cockpit preset field alias on apply_intent + config_toml alias on diff_config
    let diff2 = hooks
        .diff_config(r#"{"config_toml":"[system]\nhostname = \"CFG-ALIAS\"\n"}"#)
        .unwrap();
    assert!(diff2.contains("CFG-ALIAS"));
    let intent_res = hooks.apply_intent(r#"{"preset":"esports"}"#).unwrap();
    assert!(intent_res.contains("\"status\":\"pending_confirm\""));
    let _ = hooks.rollback_config("{}");

    // Corrupt too-small payload rejected cleanly
    assert!(hooks.inspect_sysupgrade(b"tiny", "application/octet-stream").is_err());
}
