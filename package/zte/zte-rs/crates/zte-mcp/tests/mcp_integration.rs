// SPDX-License-Identifier: GPL-2.0-only
//! Comprehensive unit and live HTTP JSON-RPC integration tests for `zte-mcp`.

use std::fs;
use std::io::{Cursor, Read, Write};
use std::mem::size_of;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zte_mcp::{
    ct_eq, parse_json, run_cli, AuthContext, EmbeddedHttpMcpServer, JsonValue, LiveSystemBackend,
    McpSecurityPolicy, McpServer, TransactionGuard, ALL_RESOURCES, ALL_TOOLS,
};
use zte_sys::libc_ffi::{copy_str_to_buf, monotonic_ns};
use zte_sys::uapi_shm::{
    zte_pon_shm, ZTE_PON_SHM_DBM_INVALID, ZTE_PON_SHM_HIST_LEN, ZTE_PON_SHM_MAGIC,
    ZTE_PON_SHM_VERSION,
};

struct TempFixture {
    root: PathBuf,
}

impl TempFixture {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "zte-mcp-test-{tag}-{}-{}",
            std::process::id(),
            monotonic_ns()
        ));
        fs::create_dir_all(&root).unwrap();
        Self { root }
    }

    fn write(&self, rel: &str, content: &str) {
        let full = self.root.join(rel.trim_start_matches('/'));
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(full, content).unwrap();
    }

    fn write_pon_shm(&self) {
        let mut shm = zte_pon_shm::default();
        shm.seq = 4; // even seq => consistent snapshot
        shm.magic = ZTE_PON_SHM_MAGIC;
        shm.version = ZTE_PON_SHM_VERSION;
        shm.static_gen = 2;
        shm.drv_present = 1;
        shm.tx_enabled = 1;
        shm.rx_los = 0;
        shm.pll_locked = 1;
        shm.cdr_locked = 1;
        shm.ds_synced = 1;
        shm.service_ready = 1;
        shm.onu_id = 42;
        shm.eqd = 123456;
        copy_str_to_buf(&mut shm.mode_str, "XG-PON");
        copy_str_to_buf(&mut shm.onu_state_str, "O5_OPERATION");
        copy_str_to_buf(&mut shm.olt_vendor_id, "HWTC");
        copy_str_to_buf(&mut shm.opt_chip, "GN28L95");
        shm.opt_valid_ddm = 1;
        shm.opt_temp_x100 = 4350;
        shm.opt_vcc_mv = 3310;
        shm.opt_bias_ua10 = 1420;
        shm.opt_tx_dbm_x100 = 245;
        shm.opt_rx_dbm_x100 = -1825;
        for i in 0..ZTE_PON_SHM_HIST_LEN {
            shm.rx_dbm_ring[i] = ZTE_PON_SHM_DBM_INVALID;
            shm.tx_dbm_ring[i] = ZTE_PON_SHM_DBM_INVALID;
        }
        shm.rx_dbm_ring[0] = -1830;
        shm.rx_dbm_ring[1] = -1825;
        shm.opt_ring_head = 2;
        shm.opt_ring_count = 2;

        shm.fttr_present = 1;
        shm.fttr_zx201_ready = 1;
        shm.fttr_tx_disable = 0;
        shm.fttr_bosa_calibrated = 1;
        shm.fttr_onu_online = 2;
        shm.fttr_onu_total = 3;
        shm.fttr_tx_dbm_x100 = 310;
        shm.fttr_rx_dbm_x100 = -1650;
        shm.fttr_temp_x100 = 4120;
        copy_str_to_buf(&mut shm.fttr_mode, "FTTR-GPON");
        copy_str_to_buf(&mut shm.fttr_phase, "READY");
        copy_str_to_buf(&mut shm.fttr_bosa_chip, "UX3326S");

        let full = self.root.join("var/run/zte-pon.shm");
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        let bytes = unsafe {
            std::slice::from_raw_parts(&shm as *const zte_pon_shm as *const u8, size_of::<zte_pon_shm>())
        };
        fs::write(full, bytes).unwrap();
    }

    fn populate_router_sysroot(&self) {
        self.write("/proc/device-tree/compatible", "zte,g100s-17n3\0zte,zx279133\0");
        self.write(
            "/proc/meminfo",
            "MemTotal:         491520 kB\nMemFree:          180000 kB\nMemAvailable:     320000 kB\nBuffers:           12000 kB\nCached:            88000 kB\nSlab:              24000 kB\n",
        );
        self.write("/sys/block/zram0/mm_stat", "16777216 4194304 4718592 0 5242880 12 0\n");
        self.write("/proc/swaps", "Filename\tType\tSize\tUsed\tPriority\n/dev/zram0\tpartition\t131072\t16384\t100\n");
        self.write("/sys/fs/cgroup/system-core/memory.current", "14680064\n");
        self.write("/sys/fs/cgroup/apps-optional/memory.current", "25165824\n");
        self.write("/sys/fs/cgroup/apps-optional/memory.max", "134217728\n");
        self.write(
            "/sys/kernel/debug/zx279133-flows-19000000.ethernet",
            "host_sync pending 2 error 0 zcam_used 184\n\
             0 up full ipv4\n\
             1 down full ipv4\n\
             2 lan multi ipv6\n",
        );
        self.write(
            "/sys/kernel/debug/zx279133_wifi",
            "soc=zx279133 mode=woe-hw-d16 woe_enabled=1 stas=7(zcam=7,mul=5)\n",
        );
        self.write("/sys/kernel/debug/zx279133-l2br", "ppu_armed=1 entries=64\n");
        self.write(
            "/proc/net/nf_conntrack",
            "ipv4 2 tcp 6 431999 ESTABLISHED [HW_OFFLOAD]\n\
             ipv4 2 udp 17 179 [HW_OFFLOAD]\n\
             ipv4 2 tcp 6 300 ESTABLISHED [OFFLOAD]\n\
             ipv4 2 tcp 6 120 ESTABLISHED\n",
        );
        self.write(
            "/proc/net/netstat",
            "TcpExt: SyncookiesSent TCPOFOQueue TCPOFODrop TCPOFOMerge TCPTimeouts TCPLostRetransmit\n\
             TcpExt: 0 12 1 3 4 2\n",
        );
        self.write("/sys/class/hwmon/hwmon0/name", "zx279133_pvt\n");
        self.write("/sys/class/hwmon/hwmon0/temp1_input", "51200\n");
        self.write("/sys/class/hwmon/hwmon1/name", "mt7996_phy0.0\n");
        self.write("/sys/class/hwmon/hwmon1/temp1_input", "47800\n");
        self.write("/sys/class/hwmon/hwmon2/name", "mt7996_phy0.1\n");
        self.write("/sys/class/hwmon/hwmon2/temp1_input", "53100\n");
        self.write("/sys/kernel/debug/ieee80211/phy0/aql_threshold", "12000\n");
        self.write(
            "/sys/devices/platform/soc/19000000.ethernet/offload_info",
            "ready=1 api=4 ddr_bytes=33554432\n",
        );
        self.write(
            "/sys/devices/platform/soc/19000000.ethernet/npu_qos",
            "enabled=1 seddr_mb=32\n",
        );
        self.write("/sys/devices/platform/soc/19000000.ethernet/wan_ports", "pon lan1\n");
        self.write("/proc/sys/net/ipv4/tcp_congestion_control", "bbr\n");
        self.write(
            "/run/zwrt/net-state.json",
            r#"{"mode":"failover","active_wan":"wan0","wans":[{"name":"wan0","up":true,"rtt_ms":4.2}]}"#,
        );
        self.write(
            "/run/zwrt/wifi-state.json",
            r#"{"mlo_enabled":true,"clients":[{"mac":"aa:bb:cc:dd:ee:01","band":"5g+2g","rssi":-54}]}"#,
        );
        self.write(
            "/run/zwrt/mesh-state.json",
            r#"{"role":"master","nodes":[{"id":"g100s-master","role":"master","backhaul":"root"},{"id":"f7715-slave","role":"slave","backhaul":"2.5g-eth"}]}"#,
        );
        self.write(
            "/run/zwrt/fttr-state.json",
            r#"{"laser_interlock":"safe","slaves":[{"sn":"ZTEG11223344","rx_dbm":-17.4}]}"#,
        );
        self.write(
            "/run/zwrt/flight.json",
            r#"{"events":[{"seq":1,"kind":"IdmTcpOooSpike","detail":"ofo=12"},{"seq":2,"kind":"OpticalDrift","detail":"rx=-18.25"}]}"#,
        );
        self.write(
            "/run/zwrt/sqm-state.json",
            r#"{"profile":"esports","autorate":true,"bufferbloat_ms":2.1}"#,
        );
        self.write(
            "/run/zwrt/boot-timing.json",
            r#"{"total_ms":1420,"phases":{"mount_ms":120,"kmods_ms":680,"lan_ready_ms":1100}}"#,
        );
        self.write(
            "/etc/zwrt/config.toml",
            "[system]\nhostname = \"ZWRT-G100S\"\n\n[mcp]\nenabled = true\nallow_writes = false\nbearer_token = \"cfg-tok-123\"\ntx_timeout_secs = 60\n",
        );
        self.write_pon_shm();
    }

    fn path(&self) -> &Path {
        &self.root
    }
}

impl Drop for TempFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: &str,
    bearer: Option<&str>,
    session_id: Option<&str>,
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(tok) = bearer {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if let Some(sid) = session_id {
        req.push_str(&format!("Mcp-Session-Id: {sid}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(body.as_bytes()).unwrap();
    stream.flush().unwrap();

    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let (head, resp_body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, head.to_string(), resp_body.to_string())
}

fn extract_tool_text(resp_body: &str) -> (bool, JsonValue) {
    let root = parse_json(resp_body).expect("valid JSON-RPC response");
    let result = root.get("result").expect("result field present");
    let is_err = result.get_bool("isError").unwrap_or(false);
    let text = result
        .get("content")
        .and_then(|c| c.as_array())
        .and_then(|a| a.first())
        .and_then(|item| item.get_str("text"))
        .expect("content[0].text present");
    let inner = parse_json(text).expect("tool text is valid JSON");
    (is_err, inner)
}

#[test]
fn json_parser_handles_escapes_surrogates_numbers_and_errors() {
    let val = parse_json(
        r#"{"str":"hello\n\"world\" \u4e2d\u6587 \uD83D\uDE80","neg":-42,"flt":3.14,"arr":[true,false,null,0]}"#,
    )
    .unwrap();
    assert_eq!(val.get_str("str"), Some("hello\n\"world\" 中文 🚀"));
    assert_eq!(val.get_i64("neg"), Some(-42));
    assert!((val.get("flt").unwrap().as_f64().unwrap() - 3.14).abs() < 1e-9);
    assert_eq!(val.get("arr").unwrap().as_array().unwrap().len(), 4);

    assert!(parse_json("{unquoted:1}").is_err());
    assert!(parse_json("[1,2,]").is_err());
    // Depth limit guard
    let deep = format!("{}{}", "[".repeat(80), "]".repeat(80));
    assert!(parse_json(&deep).is_err());
}

#[test]
fn policy_defaults_toml_parsing_and_constant_time_auth() {
    let fx = TempFixture::new("policy");
    fx.populate_router_sysroot();

    let default_pol = McpSecurityPolicy::default();
    assert!(default_pol.read_enabled);
    assert!(!default_pol.allow_writes, "writes MUST be disabled by default");
    assert_eq!(default_pol.tx_timeout_secs, 60);

    let loaded = McpSecurityPolicy::load_from_config(Some(&fx.path().join("etc/zwrt/config.toml")));
    assert!(loaded.read_enabled);
    assert!(!loaded.allow_writes);
    assert_eq!(loaded.bearer_tokens, vec!["cfg-tok-123".to_string()]);
    assert_eq!(loaded.tx_timeout_secs, 60);

    // Verify build-rootfs.sh / zwrt-txcfg `require_confirm_secs` alias
    let mut alias_pol = McpSecurityPolicy::default();
    alias_pol.apply_toml_text("[mcp]\nenabled = true\nallow_writes = true\nrequire_confirm_secs = 45\nallow_loopback_noauth = false\n");
    assert!(alias_pol.allow_writes);
    assert_eq!(alias_pol.tx_timeout_secs, 45);
    assert!(!alias_pol.allow_loopback_noauth);

    assert!(ct_eq(b"secret-abc", b"secret-abc"));
    assert!(!ct_eq(b"secret-abc", b"secret-abd"));
    assert!(!ct_eq(b"secret-abc", b"secret-ab"));

    // Non-loopback HTTP requires exact Bearer token
    assert!(loaded.authorize(&AuthContext::http(None, false)).is_err());
    assert!(loaded
        .authorize(&AuthContext::http(Some("wrong-tok"), false))
        .is_err());
    assert!(loaded
        .authorize(&AuthContext::http(Some("cfg-tok-123"), false))
        .is_ok());
    // Stdio is always authorized (SSH pipe already authenticated)
    assert!(loaded.authorize(&AuthContext::stdio()).is_ok());
}

#[test]
fn all_nine_read_tools_and_resources_return_real_fixture_data() {
    let fx = TempFixture::new("read-tools");
    fx.populate_router_sysroot();

    let policy = McpSecurityPolicy {
        state_dir: fx.path().join("run/zwrt/mcp"),
        ..McpSecurityPolicy::default()
    };
    let backend = LiveSystemBackend::with_paths(Some(fx.path().to_path_buf()), policy.state_dir.clone());
    let server = McpServer::new(policy, Box::new(backend));

    assert_eq!(ALL_TOOLS.len(), 16);

    // 1. get_pipeline_xray
    let r = server
        .handle_jsonrpc(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_pipeline_xray","arguments":{}}}"#,
            AuthContext::stdio(),
        )
        .unwrap()
        .unwrap();
    let (is_err, v) = extract_tool_text(&r);
    assert!(!is_err);
    assert_eq!(v.get_str("board"), Some("zte,g100s-17n3"));
    let pipe = v.get("pipeline").unwrap();
    assert_eq!(pipe.get_u64("zcam_used"), Some(184));
    assert_eq!(pipe.get_u64("hw_flows"), Some(3));
    assert_eq!(pipe.get_bool("l2br_ppu_armed"), Some(true));
    assert_eq!(pipe.get_bool("woe_enabled"), Some(true));
    assert_eq!(pipe.get_u64("conntrack_total"), Some(4));
    assert_eq!(pipe.get_u64("conntrack_hw"), Some(2));
    assert_eq!(pipe.get_u64("tcp_ofo_queue"), Some(12));

    // 2. get_npu_zcam_stats
    let r = server
        .handle_jsonrpc(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_npu_zcam_stats"}}"#,
            AuthContext::stdio(),
        )
        .unwrap()
        .unwrap();
    let (is_err, v) = extract_tool_text(&r);
    assert!(!is_err);
    assert_eq!(v.get_u64("zcam_used"), Some(184));
    assert_eq!(v.get_u64("l2br_entries"), Some(64));
    assert_eq!(v.get_str("tcp_congestion_control"), Some("bbr"));

    // 3. get_wifi_woe_clients
    let r = server
        .handle_jsonrpc(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_wifi_woe_clients"}}"#,
            AuthContext::stdio(),
        )
        .unwrap()
        .unwrap();
    let (is_err, v) = extract_tool_text(&r);
    assert!(!is_err);
    assert_eq!(v.get_bool("woe_enabled"), Some(true));
    assert_eq!(v.get_u64("woe_stas"), Some(7));
    assert_eq!(v.get_u64("aql_threshold"), Some(12000));

    // 4. get_optical_health (from live binary SeqLock v4 SHM!)
    let r = server
        .handle_jsonrpc(
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_optical_health"}}"#,
            AuthContext::stdio(),
        )
        .unwrap()
        .unwrap();
    let (is_err, v) = extract_tool_text(&r);
    assert!(!is_err);
    assert_eq!(v.get_bool("shm_valid"), Some(true));
    assert_eq!(v.get_str("health"), Some("healthy"));
    assert_eq!(v.get_str("mode"), Some("XG-PON"));
    assert_eq!(v.get_str("olt_vendor"), Some("HWTC"));
    assert!((v.get("rx_dbm").unwrap().as_f64().unwrap() - (-18.25)).abs() < 0.01);
    assert_eq!(v.get("rx_dbm_history").unwrap().as_array().unwrap().len(), 2);

    // 5. get_fttr_topology
    let r = server
        .handle_jsonrpc(
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"get_fttr_topology"}}"#,
            AuthContext::stdio(),
        )
        .unwrap()
        .unwrap();
    let (is_err, v) = extract_tool_text(&r);
    assert!(!is_err);
    assert_eq!(v.get_bool("fttr_present"), Some(true));
    assert_eq!(v.get_u64("onu_online"), Some(2));
    assert_eq!(v.get_str("bosa_chip"), Some("UX3326S"));

    // 6. get_flight_recorder_events (with kind filter)
    let r = server
        .handle_jsonrpc(
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"get_flight_recorder_events","arguments":{"limit":10,"kind":"IdmTcpOooSpike"}}}"#,
            AuthContext::stdio(),
        )
        .unwrap()
        .unwrap();
    let (is_err, v) = extract_tool_text(&r);
    assert!(!is_err);
    assert_eq!(v.get_u64("matched_count"), Some(1));
    assert_eq!(v.get_u64("tcp_ofo_queue"), Some(12));

    // 7. get_sqm_bufferbloat
    let r = server
        .handle_jsonrpc(
            r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"get_sqm_bufferbloat"}}"#,
            AuthContext::stdio(),
        )
        .unwrap()
        .unwrap();
    let (is_err, v) = extract_tool_text(&r);
    assert!(!is_err);
    assert_eq!(v.get_str("tcp_congestion_control"), Some("bbr"));
    assert_eq!(v.get_u64("tcp_lost_retransmit"), Some(2));

    // 8. get_memory_budget
    let r = server
        .handle_jsonrpc(
            r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"get_memory_budget"}}"#,
            AuthContext::stdio(),
        )
        .unwrap()
        .unwrap();
    let (is_err, v) = extract_tool_text(&r);
    assert!(!is_err);
    assert_eq!(v.get_u64("total_kb"), Some(491520));
    assert_eq!(v.get_u64("zram_orig_kb"), Some(16384));
    assert_eq!(v.get_u64("zram_compr_kb"), Some(4096));
    assert_eq!(
        v.get("cgroups").unwrap().get_u64("system_core_kb"),
        Some(14336)
    );

    // 9. get_mesh_nodes
    let r = server
        .handle_jsonrpc(
            r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"get_mesh_nodes"}}"#,
            AuthContext::stdio(),
        )
        .unwrap()
        .unwrap();
    let (is_err, v) = extract_tool_text(&r);
    assert!(!is_err);
    assert_eq!(v.get_str("role"), Some("master"));
    assert_eq!(v.get("nodes").unwrap().as_array().unwrap().len(), 2);

    // resources/list & resources/read for every registered resource
    let rlist = server
        .handle_jsonrpc(
            r#"{"jsonrpc":"2.0","id":10,"method":"resources/list"}"#,
            AuthContext::stdio(),
        )
        .unwrap()
        .unwrap();
    let parsed_rl = parse_json(&rlist).unwrap();
    let res_arr = parsed_rl
        .get("result")
        .unwrap()
        .get("resources")
        .unwrap()
        .as_array()
        .unwrap();
    assert_eq!(res_arr.len(), ALL_RESOURCES.len());

    for spec in ALL_RESOURCES {
        let req = format!(
            r#"{{"jsonrpc":"2.0","id":11,"method":"resources/read","params":{{"uri":"{}"}}}}"#,
            spec.uri
        );
        let resp = server
            .handle_jsonrpc(&req, AuthContext::stdio())
            .unwrap()
            .unwrap();
        let parsed = parse_json(&resp).unwrap();
        let content_uri = parsed
            .get("result")
            .unwrap()
            .get("contents")
            .unwrap()
            .as_array()
            .unwrap()[0]
            .get_str("uri");
        assert_eq!(content_uri, Some(spec.uri));
    }
}

#[test]
fn write_tools_blocked_by_default_and_transactional_when_enabled() {
    let fx = TempFixture::new("writes");
    fx.populate_router_sysroot();

    // Default read-only blocks ALL mutating writes
    let ro_pol = McpSecurityPolicy {
        allow_writes: false,
        state_dir: fx.path().join("run/zwrt/mcp-ro"),
        ..McpSecurityPolicy::default()
    };
    let ro_srv = McpServer::new(
        ro_pol.clone(),
        Box::new(LiveSystemBackend::with_paths(
            Some(fx.path().to_path_buf()),
            ro_pol.state_dir.clone(),
        )),
    );
    for req in [
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"apply_intent_policy","arguments":{"intent":"esports"}}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"pin_gaming_client","arguments":{"ip":"192.168.1.50"}}}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"switch_wan_policy","arguments":{"mode":"balanced"}}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"trigger_wifi_channel_opt","arguments":{"band":"5g","channel":36,"width_mhz":160}}}"#,
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"quarantine_client","arguments":{"mac":"aa:bb:cc:dd:ee:ff","reason":"flood"}}}"#,
    ] {
        let resp = ro_srv.handle_jsonrpc(req, AuthContext::stdio()).unwrap().unwrap();
        let (is_err, v) = extract_tool_text(&resp);
        assert!(is_err, "read-only mode must block write: {resp}");
        assert!(v.get_str("error").unwrap().contains("DISABLED"));
    }

    // Opt-in write mode: every write tool creates a pending tx requiring confirm within 60s
    let rw_dir = fx.path().join("run/zwrt/mcp-rw");
    let rw_pol = McpSecurityPolicy {
        allow_writes: true,
        state_dir: rw_dir.clone(),
        ..McpSecurityPolicy::default()
    };
    let rw_srv = McpServer::new(
        rw_pol,
        Box::new(LiveSystemBackend::with_paths(
            Some(fx.path().to_path_buf()),
            rw_dir.clone(),
        )),
    );

    // 1. Illegal 2.4GHz > 40 MHz rejected before arming tx
    let bad_2g = rw_srv
        .handle_jsonrpc(
            r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"trigger_wifi_channel_opt","arguments":{"band":"2g","width_mhz":80}}}"#,
            AuthContext::stdio(),
        )
        .unwrap()
        .unwrap();
    assert!(bad_2g.contains("-32602"));
    assert!(rw_srv.tx_guard().current().is_none());

    // 2. Stage pin_gaming_client -> returns tx_id
    let pin_resp = rw_srv
        .handle_jsonrpc(
            r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"pin_gaming_client","arguments":{"mac":"aa:bb:cc:dd:ee:01","dscp":46,"queue":7,"label":"ps5"}}}"#,
            AuthContext::stdio(),
        )
        .unwrap()
        .unwrap();
    let (is_err, pin_v) = extract_tool_text(&pin_resp);
    assert!(!is_err);
    let tx_id = pin_v.get_str("tx_id").unwrap().to_string();
    assert_eq!(pin_v.get_bool("requires_confirm"), Some(true));
    assert_eq!(pin_v.get_u64("confirm_within_secs"), Some(60));

    // 3. Second concurrent write while tx is pending MUST be blocked
    let dup_resp = rw_srv
        .handle_jsonrpc(
            r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"switch_wan_policy","arguments":{"mode":"balanced"}}}"#,
            AuthContext::stdio(),
        )
        .unwrap()
        .unwrap();
    let (is_err, _) = extract_tool_text(&dup_resp);
    assert!(is_err, "concurrent pending tx must be blocked");

    // 4. Rollback restores previous active-policy.json verbatim
    let rb_req = format!(
        r#"{{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{{"name":"rollback_transaction","arguments":{{"tx_id":"{tx_id}"}}}}}}"#
    );
    let rb_resp = rw_srv.handle_jsonrpc(&rb_req, AuthContext::stdio()).unwrap().unwrap();
    let (is_err, rb_v) = extract_tool_text(&rb_resp);
    assert!(!is_err);
    assert_eq!(rb_v.get_str("status"), Some("rolled_back"));
    assert_eq!(fs::read_to_string(rw_dir.join("active-policy.json")).unwrap(), "{}");

    // 5. Stage switch_wan_policy + confirm_transaction -> persists confirmed:true
    let wan_resp = rw_srv
        .handle_jsonrpc(
            r#"{"jsonrpc":"2.0","id":14,"method":"tools/call","params":{"name":"switch_wan_policy","arguments":{"mode":"policy","primary_wan":"wan1","flush_zcam":true}}}"#,
            AuthContext::stdio(),
        )
        .unwrap()
        .unwrap();
    let (is_err, wan_v) = extract_tool_text(&wan_resp);
    assert!(!is_err);
    let wan_tx = wan_v.get_str("tx_id").unwrap().to_string();
    let c_req = format!(
        r#"{{"jsonrpc":"2.0","id":15,"method":"tools/call","params":{{"name":"confirm_transaction","arguments":{{"tx_id":"{wan_tx}"}}}}}}"#
    );
    let c_resp = rw_srv.handle_jsonrpc(&c_req, AuthContext::stdio()).unwrap().unwrap();
    let (is_err, c_v) = extract_tool_text(&c_resp);
    assert!(!is_err);
    assert_eq!(c_v.get_str("status"), Some("confirmed"));
    let persisted = fs::read_to_string(rw_dir.join("active-policy.json")).unwrap();
    assert!(persisted.contains("\"confirmed\":true"));

    // 6. Quarantine client + confirm
    let q_resp = rw_srv
        .handle_jsonrpc(
            r#"{"jsonrpc":"2.0","id":16,"method":"tools/call","params":{"name":"quarantine_client","arguments":{"ip":"192.168.1.99","reason":"syn-flood","duration_secs":300}}}"#,
            AuthContext::stdio(),
        )
        .unwrap()
        .unwrap();
    let (is_err, q_v) = extract_tool_text(&q_resp);
    assert!(!is_err);
    let q_tx = q_v.get_str("tx_id").unwrap().to_string();
    let rb_q = rw_srv
        .handle_jsonrpc(
            &format!(r#"{{"jsonrpc":"2.0","id":17,"method":"tools/call","params":{{"name":"rollback_transaction","arguments":{{"tx_id":"{q_tx}"}}}}}}"#),
            AuthContext::stdio(),
        )
        .unwrap()
        .unwrap();
    let (is_err, _) = extract_tool_text(&rb_q);
    assert!(!is_err);
}

#[test]
fn transaction_guard_auto_expires_after_60s_deadline() {
    let fx = TempFixture::new("tx-expire");
    let guard = TransactionGuard::new(fx.path().join("tx"));
    let tx = guard
        .begin_at(
            "apply_intent_policy",
            "esports",
            60,
            r#"{"prev":"clean"}"#.to_string(),
            10_000,
            1_700_000_000,
        )
        .unwrap();
    // Before 60s -> not expired
    assert!(guard.take_if_expired_at(69_999, 1_700_000_059).is_none());
    // At 60s -> confirm fails and returns expired snapshot for rollback!
    let err = guard.confirm_at(&tx.tx_id, 70_000, 1_700_000_060).unwrap_err();
    assert!(err.0.contains("expired"));
    let exp = err.1.expect("expired tx info returned for rollback");
    assert_eq!(exp.tx_id, tx.tx_id);
    assert_eq!(exp.rollback_snapshot, r#"{"prev":"clean"}"#);
    assert!(guard.current().is_none());
}

#[test]
fn live_http_streamable_jsonrpc_and_stdio_and_cli_integration() {
    let fx = TempFixture::new("http-live");
    fx.populate_router_sysroot();

    let policy = McpSecurityPolicy {
        read_enabled: true,
        allow_writes: true,
        bearer_tokens: vec!["lan-bearer-999".to_string()],
        require_bearer: true,
        allow_loopback_noauth: false,
        tx_timeout_secs: 60,
        state_dir: fx.path().join("run/zwrt/mcp"),
    };
    let backend = LiveSystemBackend::with_paths(Some(fx.path().to_path_buf()), policy.state_dir.clone());
    let server = Arc::new(McpServer::new(policy, Box::new(backend)));
    let http = EmbeddedHttpMcpServer::start("127.0.0.1:0", Arc::clone(&server)).unwrap();
    let addr = http.addr();

    // 1. Unauthenticated -> 401
    let (st, _, _) = http_request(
        addr,
        "POST",
        "/api/v2/mcp",
        r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
        None,
        None,
    );
    assert_eq!(st, 401);

    // 2. Initialize (2025-03-26) returns 200 + Mcp-Session-Id header
    let tok = Some("lan-bearer-999");
    let (st, head, body) = http_request(
        addr,
        "POST",
        "/api/v2/mcp",
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}"#,
        tok,
        None,
    );
    assert_eq!(st, 200);
    assert!(head.contains("Mcp-Session-Id: zwrt-mcp-"));
    let parsed_init = parse_json(&body).unwrap();
    assert_eq!(
        parsed_init.get("result").unwrap().get_str("protocolVersion"),
        Some("2025-03-26")
    );

    // 3. Negotiate 2024-11-05 compatibility
    let (st, _, body24) = http_request(
        addr,
        "POST",
        "/api/v2/mcp",
        r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}"#,
        tok,
        None,
    );
    assert_eq!(st, 200);
    assert_eq!(
        parse_json(&body24).unwrap().get("result").unwrap().get_str("protocolVersion"),
        Some("2024-11-05")
    );

    // 4. notifications/initialized -> 202 Accepted, empty body
    let (st, _, notif_body) = http_request(
        addr,
        "POST",
        "/api/v2/mcp",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        tok,
        None,
    );
    assert_eq!(st, 202);
    assert!(notif_body.is_empty());

    // 5. Batch JSON-RPC over HTTP ([ping, tools/call, notification] -> 2 responses)
    let batch = r#"[
        {"jsonrpc":"2.0","id":"b1","method":"ping"},
        {"jsonrpc":"2.0","id":"b2","method":"tools/call","params":{"name":"get_npu_zcam_stats"}},
        {"jsonrpc":"2.0","method":"notifications/initialized"}
    ]"#;
    let (st, _, batch_body) = http_request(addr, "POST", "/api/v2/mcp", batch, tok, None);
    assert_eq!(st, 200);
    let batch_arr = parse_json(&batch_body).unwrap();
    assert_eq!(batch_arr.as_array().unwrap().len(), 2);

    // 6. GET discovery & DELETE session teardown
    let (st, _, get_body) = http_request(addr, "GET", "/api/v2/mcp", "", tok, None);
    assert_eq!(st, 200);
    assert_eq!(parse_json(&get_body).unwrap().get_u64("tool_count"), Some(16));
    let (st, _, _) = http_request(addr, "DELETE", "/api/v2/mcp", "", tok, Some("sid-1"));
    assert_eq!(st, 204);

    // 7. stdio transport test
    let input = concat!(
        r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#, "\n",
        r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#, "\n",
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#, "\n",
    );
    let mut out_buf = Vec::new();
    server
        .serve_stdio(Cursor::new(input.as_bytes()), &mut out_buf)
        .unwrap();
    let out_str = String::from_utf8(out_buf).unwrap();
    let lines: Vec<&str> = out_str.lines().collect();
    assert_eq!(lines.len(), 2, "notification must not emit a response line");
    assert!(lines[0].contains(r#""result":{}"#));
    assert!(lines[1].contains("get_pipeline_xray"));

    http.stop();

    // 8. CLI entrypoints
    assert_eq!(run_cli(&["zte-mcp".into(), "tools".into(), "--json".into()]), 0);
    assert_eq!(run_cli(&["zte-mcp".into(), "self-test".into()]), 0);
}

#[test]
fn rpc_error_handling_param_validation_and_custom_backend_decoupling() {
    let fx = TempFixture::new("validation");
    let rw_dir = fx.path().join("mcp-val");
    let pol = McpSecurityPolicy {
        allow_writes: true,
        state_dir: rw_dir.clone(),
        ..McpSecurityPolicy::default()
    };
    let srv = McpServer::new(
        pol,
        Box::new(LiveSystemBackend::with_paths(
            Some(fx.path().to_path_buf()),
            rw_dir,
        )),
    );

    // Parse error (-32700)
    let r = srv.handle_jsonrpc("{bad json", AuthContext::stdio()).unwrap().unwrap();
    assert!(r.contains("-32700"));

    // Empty batch (-32600)
    let r = srv.handle_jsonrpc("[]", AuthContext::stdio()).unwrap().unwrap();
    assert!(r.contains("-32600"));

    // Unknown method (-32601)
    let r = srv
        .handle_jsonrpc(r#"{"jsonrpc":"2.0","id":1,"method":"does/not/exist"}"#, AuthContext::stdio())
        .unwrap()
        .unwrap();
    assert!(r.contains("-32601"));

    // Unknown tool (-32601)
    let r = srv
        .handle_jsonrpc(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"nonexistent_tool"}}"#,
            AuthContext::stdio(),
        )
        .unwrap()
        .unwrap();
    assert!(r.contains("-32601"));

    // Unknown resource (-32602)
    let r = srv
        .handle_jsonrpc(
            r#"{"jsonrpc":"2.0","id":3,"method":"resources/read","params":{"uri":"zwrt://unknown"}}"#,
            AuthContext::stdio(),
        )
        .unwrap()
        .unwrap();
    assert!(r.contains("-32602"));

    // Parameter validation checks (-32602)
    for bad_call in [
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"pin_gaming_client","arguments":{"mac":"not-a-mac"}}}"#,
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"pin_gaming_client","arguments":{"ip":"999.1.1.1"}}}"#,
        r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"pin_gaming_client","arguments":{"ip":"192.168.1.5","dscp":99}}}"#,
        r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"pin_gaming_client","arguments":{"ip":"192.168.1.5","queue":9}}}"#,
        r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"apply_intent_policy","arguments":{"intent":"invalid_mode"}}}"#,
        r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"switch_wan_policy","arguments":{"mode":"invalid_wan"}}}"#,
        r#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"quarantine_client","arguments":{"reason":"missing target"}}}"#,
        r#"{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"confirm_transaction","arguments":{}}}"#,
    ] {
        let resp = srv.handle_jsonrpc(bad_call, AuthContext::stdio()).unwrap().unwrap();
        assert!(resp.contains("-32602"), "expected -32602 for {bad_call}, got {resp}");
    }

    // Valid trigger_wifi_channel_opt on 5GHz EHT160 + confirm
    let r = srv
        .handle_jsonrpc(
            r#"{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"trigger_wifi_channel_opt","arguments":{"band":"5g","channel":36,"width_mhz":160}}}"#,
            AuthContext::stdio(),
        )
        .unwrap()
        .unwrap();
    let (is_err, v) = extract_tool_text(&r);
    assert!(!is_err);
    let tx_id = v.get_str("tx_id").unwrap().to_string();
    let c = srv
        .handle_jsonrpc(
            &format!(r#"{{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{{"name":"confirm_transaction","arguments":{{"tx_id":"{tx_id}"}}}}}}"#),
            AuthContext::stdio(),
        )
        .unwrap()
        .unwrap();
    let (is_err, cv) = extract_tool_text(&c);
    assert!(!is_err);
    assert_eq!(cv.get_str("status"), Some("confirmed"));
}
