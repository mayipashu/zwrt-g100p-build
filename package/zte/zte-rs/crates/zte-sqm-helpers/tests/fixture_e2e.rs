// SPDX-License-Identifier: GPL-2.0-only
//! End-to-end fixture tests (with `ZTE_SYSROOT` & `ZTE_UCI_USE_CLI`) for `zte-npu-status`,
//! `zte-mru`, `zte-wifi7`, plus a latency benchmark of `zte-npu-status` on a full fixture tree.

use std::collections::HashSet;
use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

use zte_sqm_helpers::common::{create_temp_dir, sha256_hex};
use zte_sqm_helpers::main_zte_mru;
use zte_sqm_helpers::main_zte_npu_status;
use zte_sqm_helpers::npu_status::render_status_json;
use zte_sqm_helpers::npu_status::runtime::collect_status;
use zte_sqm_helpers::uci_compat::UciDoc;
use zte_sqm_helpers::wifi7::parsers::{allocate_addresses_from_seed, OWNER};
use zte_sqm_helpers::wifi7::{run_with_mode, ApplyMode};

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct Fixture {
    root: PathBuf,
    old_sysroot: Option<String>,
    old_uci_cli: Option<String>,
    old_path: Option<String>,
    old_poll_ms: Option<String>,
}

impl Fixture {
    fn new(prefix: &str, use_uci_cli: bool) -> Self {
        let base = env::temp_dir();
        let root = create_temp_dir(&base, prefix).expect("temp dir");
        let old_sysroot = env::var("ZTE_SYSROOT").ok();
        let old_uci_cli = env::var("ZTE_UCI_USE_CLI").ok();
        let old_path = env::var("PATH").ok();
        let old_poll_ms = env::var("ZTE_WIFI7_POLL_MS").ok();

        env::set_var("ZTE_SYSROOT", &root);
        if use_uci_cli {
            env::set_var("ZTE_UCI_USE_CLI", "1");
        } else {
            env::remove_var("ZTE_UCI_USE_CLI");
        }
        let new_path = match &old_path {
            Some(p) => format!("{}:{p}", root.display()),
            None => format!("{}:/usr/bin:/bin", root.display()),
        };
        env::set_var("PATH", new_path);
        env::set_var("ZTE_WIFI7_POLL_MS", "0");

        Self {
            root,
            old_sysroot,
            old_uci_cli,
            old_path,
            old_poll_ms,
        }
    }

    fn write(&self, rel: &str, content: &str, exec: bool) {
        let path = self.root.join(rel);
        if let Some(p) = path.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(&path, content).unwrap();
        if exec {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        match &self.old_sysroot {
            Some(v) => env::set_var("ZTE_SYSROOT", v),
            None => env::remove_var("ZTE_SYSROOT"),
        }
        match &self.old_uci_cli {
            Some(v) => env::set_var("ZTE_UCI_USE_CLI", v),
            None => env::remove_var("ZTE_UCI_USE_CLI"),
        }
        match &self.old_path {
            Some(v) => env::set_var("PATH", v),
            None => env::remove_var("PATH"),
        }
        match &self.old_poll_ms {
            Some(v) => env::set_var("ZTE_WIFI7_POLL_MS", v),
            None => env::remove_var("ZTE_WIFI7_POLL_MS"),
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn svec(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

fn populate_full_npu_fixture(fx: &Fixture) {
    fx.write(
        "etc/config/firewall",
        "config defaults\n\toption flow_offloading '1'\n\toption flow_offloading_hw '1'\n\toption fullcone '2'\n",
        false,
    );
    fx.write(
        "etc/config/cpufreq",
        "config cpufreq\n\toption governor 'schedutil'\n\toption minfreq '688128'\n\toption maxfreq '1200000'\n",
        false,
    );
    fx.write("etc/sysctl.d/95-g100s-opt.conf", "# opt\nnet.ipv4.tcp_congestion_control=bbr\n", false);
    fx.write("proc/sys/net/ipv4/tcp_congestion_control", "bbr\n", false);
    fx.write("proc/sys/net/ipv4/tcp_available_congestion_control", "reno cubic bbr\n", false);

    let eth = "sys/devices/platform/soc/19000000.ethernet/";
    fx.write(&format!("{eth}offload_info"), "api=2 ready=1 ikey_depth=512 stat_depth=256 age_depth=128 ddr_bytes=16777216\n", false);
    fx.write(&format!("{eth}npu_qos"), "enabled=1 seddr_mb=32 plcr_buckets=2028\n", false);
    fx.write(&format!("{eth}npu_esp_rss"), "active=1 ipv6=1\n", false);
    fx.write(&format!("{eth}wan_ports"), "pon\nlan1\n", false);

    let mut flows = String::with_capacity(32 * 1024);
    for i in 0..256u32 {
        let dir = if i % 2 == 0 { "up" } else { "down" };
        flows.push_str(&format!(
            "{i:032x} {dir} full wanid 1 pppoe 1 tun4in6 0 snat 1 snat6 0 dnat6 0 age 1 wan_vlan 0 queue 4 zcam 0/0/{i}\n"
        ));
    }
    flows.push_str("host_sync pending 2 error -5 zcam_used 142\n");
    flows.push_str("host 02:00:00:00:00:aa port 1 zcam 0/0/3 flows 3\n");
    fx.write("sys/kernel/debug/zx279133-flows-19000000.ethernet", &flows, false);
    fx.write("sys/kernel/debug/zx279133-l2br", "ppu_armed=1 entries=64\n", false);

    let mut ct = String::with_capacity(24 * 1024);
    for i in 0..500u32 {
        match i % 4 {
            0 => ct.push_str("ipv4 2 tcp 6 [OFFLOAD] [HW_OFFLOAD]\n"),
            1 => ct.push_str("ipv4 2 tcp 6 [OFFLOAD]\n"),
            2 => ct.push_str("ipv4 2 udp 17 [HW_OFFLOAD]\n"),
            _ => ct.push_str("ipv4 2 tcp 6 ESTABLISHED\n"),
        }
    }
    fx.write("proc/net/nf_conntrack", &ct, false);

    let pol = "sys/devices/system/cpu/cpufreq/policy0/";
    fx.write(&format!("{pol}scaling_cur_freq"), "1000000\n", false);
    fx.write(&format!("{pol}scaling_min_freq"), "688128\n", false);
    fx.write(&format!("{pol}scaling_max_freq"), "1200000\n", false);
    fx.write(&format!("{pol}scaling_governor"), "schedutil\n", false);
    fx.write(&format!("{pol}scaling_available_governors"), "performance schedutil\n", false);
    fx.write(&format!("{pol}scaling_available_frequencies"), "500000 688128 1000000 1100000 1200000 1300000\n", false);

    fx.write("sys/class/hwmon/hwmon0/name", "zx279133_pvt\n", false);
    fx.write("sys/class/hwmon/hwmon0/temp1_input", "49350\n", false);
    fx.write("sys/class/hwmon/hwmon1/name", "mt7996_phy0.0\n", false);
    fx.write("sys/class/hwmon/hwmon1/temp1_input", "41240\n", false);
    fx.write("sys/class/hwmon/hwmon2/name", "mt7996_phy0.1\n", false);
    fx.write("sys/class/hwmon/hwmon2/temp1_input", "45960\n", false);

    fx.write("proc/meminfo", "MemTotal:       496000 kB\nMemAvailable:   310000 kB\n", false);
    fx.write("proc/swaps", "Filename\tType\tSize\tUsed\tPriority\n/dev/zram0\tpartition\t100000\t1200\t100\n", false);
    fx.write("proc/loadavg", "0.18 0.12 0.08 1/92 420\n", false);
    fx.write("proc/uptime", "5960.42 11000.00\n", false);

    fx.write("sys/kernel/debug/zx279133_wifi", "soc=zx279133 mode=woe-hw-d16 woe_enabled=1 stas=7(zcam=7,mul=7)\nprivate_fixture\n", false);
    fx.write("sys/kernel/debug/zx279133_woe", "woe0: en=1 batches=27\nwoe1: en=1 batches=4\n", false);
    fx.write("sys/module/mt7996e/parameters/zte_qidx", "woe0: tx_calls=48 hw_free=51\nwoe1: tx_calls=12 hw_free=19\n", false);

    fx.write("sys/bus/spi/devices/spi7.2/of_node/compatible", "vendor,other\0zte,zx279201\0", false);
    fx.write(
        "sys/bus/spi/devices/spi7.2/ethernet_links",
        "cpu_10g_pll_locked=1 cpu_10g_cdr_locked=1 rj45_2500basex_pll_locked=1\n\
         innerport_xmac0_link=1 rj45_xmac3_link=1 rj45_link=1 rj45_speed_mbps=2500 rj45_duplex=full\n",
        false,
    );

    for dev in ["pon", "lan1", "lan2", "lan3", "lan4", "lan5"] {
        let p = format!("sys/class/net/{dev}/");
        fx.write(&format!("{p}carrier"), "1\n", false);
        fx.write(&format!("{p}speed"), "1000\n", false);
        fx.write(&format!("{p}duplex"), "full\n", false);
        fx.write(&format!("{p}operstate"), "up\n", false);
        fx.write(&format!("{p}statistics/rx_bytes"), "123456\n", false);
        fx.write(&format!("{p}statistics/tx_bytes"), "654321\n", false);
    }
}

#[test]
fn test_npu_status_full_json_schema_and_benchmark() {
    let _guard = ENV_LOCK.lock().unwrap();
    let fx = Fixture::new("zte-npu-bench-", false);
    populate_full_npu_fixture(&fx);
    // Avoid calling host `iw`/`nft` if present in VM PATH by restricting PATH to empty temp bin.
    let empty_bin = fx.path("empty_bin");
    fs::create_dir_all(&empty_bin).unwrap();
    env::set_var("PATH", &empty_bin);

    let st = collect_status();
    let json = render_status_json(&st);

    // Zero private leak
    assert!(!json.contains("private_fixture"));
    assert!(!json.contains("02:00:00:00:00:aa"));

    // Verify key schema markers & values
    for needle in [
        r#""wifi":{"mode":"woe-hw-d16","woe_enabled":true,"stas":7,"zcam":7,"bands":["#,
        r#""en":true,"batches":27,"hw_free":51"#,
        r#""flow_offloading":true,"flow_offloading_hw":true,"fullcone":2"#,
        r#""ready":true,"api":2,"ikey_depth":512,"stat_depth":256,"age_depth":128,"ddr_mb":16"#,
        r#""zcam_used":142,"hw_flows":256,"pending":2,"error":-5"#,
        r#""conntrack_total":500,"conntrack_offload":375,"conntrack_hw":250"#,
        r#""wan_ports":"pon lan1","qos_enabled":true,"seddr_mb":32,"plcr_buckets":2028"#,
        r#""esp_rss":true,"esp_ipv6":true,"l2br_armed":true"#,
        r#""tcp_cc":"bbr","tcp_available":"reno cubic bbr""#,
        r#""zx279201_ready":true,"zx279201_10g_link":true,"zx279201_phy_link":true,"zx279201_2500basex_link":true,"zx279201_speed_mbps":2500,"zx279201_duplex":"full""#,
        r#""cpu_configurable":true,"cpu_saved_gov":"schedutil","cpu_saved_min":"688128","cpu_saved_max":"1200000""#,
        r#""temp_cpu_c":49.4,"temp_wifi24_c":41.2,"temp_wifi5_c":46.0"#,
        r#""mem_total_kb":496000,"mem_used_kb":186000,"mem_avail_kb":310000,"zram_total_kb":100000,"zram_used_kb":1200"#,
        r#""load1":"0.18","uptime_sec":5960"#,
        r#""name":"lan1","role":"2.5G 高速电口","cap":"2.5G","up":true,"speed":2500"#,
    ] {
        assert!(json.contains(needle), "missing {needle} in:\n{json}");
    }

    // Benchmark 50 polls on the full fixture tree; target < 5 ms/poll.
    let iters = 50usize;
    let mut samples_us = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        let snap = collect_status();
        let out = render_status_json(&snap);
        assert!(out.len() > 500);
        samples_us.push(t0.elapsed().as_micros());
    }
    samples_us.sort_unstable();
    let median_us = samples_us[iters / 2];
    let min_us = samples_us[0];
    let max_us = samples_us[iters - 1];
    eprintln!(
        "[bench] zte-npu-status full fixture (256 flows + 500 ct + hwmon + SPI + 6 ports, n={iters}): min={min_us}us median={median_us}us max={max_us}us ({:.3} ms)",
        median_us as f64 / 1000.0
    );
    assert!(
        median_us < 5_000,
        "median latency {}us exceeded 5ms target!",
        median_us
    );
}

#[test]
fn test_npu_status_actions_and_cli_mode() {
    let _guard = ENV_LOCK.lock().unwrap();
    let fx = Fixture::new("zte-npu-act-", true);
    let uci_dir = fx.path("uci_kv");
    fs::create_dir_all(&uci_dir).unwrap();
    let uci_script = format!(
        "#!/bin/sh\n[ \"$1\" != -q ] || shift\ncase \"$1\" in\n\
         changes) [ ! -e \"{d}/dirty\" ] || echo pending ;;\n\
         get) case \"$2\" in\n\
           cpufreq.global) exit 1 ;;\n\
           \"cpufreq.@cpufreq[0]\"|\"firewall.@defaults[0]\") echo section ;;\n\
           *) cat \"{d}/$2\" 2>/dev/null ;;\n\
         esac ;;\n\
         set) echo \"${{2#*=}}\" > \"{d}/${{2%%=*}}\" ;;\n\
         commit|delete) exit 0 ;;\n\
         *) exit 1 ;;\nesac\n",
        d = uci_dir.display()
    );
    fx.write("uci", &uci_script, true);
    fx.write("etc/init.d/firewall", "#!/bin/sh\nexit 7\n", true);
    fx.write("nft", "#!/bin/sh\nexit 1\n", true);

    let pol = "sys/devices/system/cpu/cpufreq/policy0/";
    fx.write(&format!("{pol}scaling_available_governors"), "performance schedutil\n", false);
    fx.write(&format!("{pol}scaling_available_frequencies"), "500000 688128 1000000 1100000 1200000 1300000\n", false);
    fx.write(&format!("{pol}scaling_governor"), "schedutil\n", false);
    fx.write(&format!("{pol}scaling_min_freq"), "500000\n", false);
    fx.write(&format!("{pol}scaling_max_freq"), "1000000\n", false);

    // Firewall reload exit code 7 propagates verbatim.
    assert_eq!(main_zte_npu_status(&svec(&["zte-npu-status", "set-offload", "0"])), 7);
    assert_eq!(main_zte_npu_status(&svec(&["zte-npu-status", "set-fullcone", "0"])), 7);
    assert_ne!(main_zte_npu_status(&svec(&["zte-npu-status", "set-offload", "9"])), 0);

    // Invalid frequencies rejected (1300000 > 1200000 cap, 800000 unsupported, min > max).
    assert_ne!(main_zte_npu_status(&svec(&["zte-npu-status", "set-cpufreq", "performance", "1300000"])), 0);
    assert_ne!(main_zte_npu_status(&svec(&["zte-npu-status", "set-cpufreq", "-", "688128", "1000000"])), 0);
    assert_ne!(main_zte_npu_status(&svec(&["zte-npu-status", "set-cpufreq", "-", "-", "-"])), 0);

    // Valid cpufreq transitions: raise both bounds, lower both bounds, min-only update.
    assert_eq!(main_zte_npu_status(&svec(&["zte-npu-status", "set-cpufreq", "performance", "500000"])), 0);
    assert_eq!(main_zte_npu_status(&svec(&["zte-npu-status", "set-cpufreq", "schedutil", "1200000", "688128"])), 0);
    assert_eq!(main_zte_npu_status(&svec(&["zte-npu-status", "set-cpufreq", "-", "500000", "500000"])), 0);

    // Dirty UCI blocks writes.
    fs::write(uci_dir.join("dirty"), "").unwrap();
    assert_ne!(main_zte_npu_status(&svec(&["zte-npu-status", "set-cpufreq", "performance"])), 0);
    assert_ne!(main_zte_npu_status(&svec(&["zte-npu-status", "set-offload", "1"])), 0);
    fs::remove_file(uci_dir.join("dirty")).unwrap();

    // TCP CC persistence via /proc/sys
    fx.write("proc/sys/net/ipv4/tcp_available_congestion_control", "reno cubic\n", false);
    fx.write("proc/sys/net/ipv4/tcp_congestion_control", "cubic\n", false);
    assert_ne!(main_zte_npu_status(&svec(&["zte-npu-status", "set-tcp-cc", "reno"])), 0);
    fx.write("etc/sysctl.d/95-g100s-opt.conf", "# unrelated\n", false);
    assert_ne!(main_zte_npu_status(&svec(&["zte-npu-status", "set-tcp-cc", "bbr"])), 0);
    assert_eq!(main_zte_npu_status(&svec(&["zte-npu-status", "set-tcp-cc", "reno"])), 0);
    let cfg = fs::read_to_string(fx.path("etc/sysctl.d/95-g100s-opt.conf")).unwrap();
    assert!(cfg.contains("# unrelated") && cfg.contains("net.ipv4.tcp_congestion_control=reno"));
}

#[test]
fn test_mru_end_to_end_transitions() {
    let _guard = ENV_LOCK.lock().unwrap();
    let fx = Fixture::new("zte-mru-e2e-", false);
    fx.write("sys/kernel/debug/ieee80211/phy0/mt76/zte_mru", "2\n", false);
    fx.write(
        "etc/modules.d/mt7996e",
        "# retain\nmt7996e zte_woe_en=1 zte_woe_poll_ms=10 # keep\n",
        false,
    );

    assert_eq!(main_zte_mru(&svec(&["zte-mru", "status"])), 0);
    for req in ["1", "0", "0", "1"] {
        assert_eq!(main_zte_mru(&svec(&["zte-mru", "set", req])), 0);
        let conf = fs::read_to_string(fx.path("etc/modules.d/mt7996e")).unwrap();
        assert_eq!(
            conf,
            format!("# retain\nmt7996e zte_mru={req} zte_woe_en=1 zte_woe_poll_ms=10 # keep\n")
        );
        let node = fs::read_to_string(fx.path("sys/kernel/debug/ieee80211/phy0/mt76/zte_mru")).unwrap();
        assert_eq!(node.trim(), req);
    }

    // Invalid inputs rejected.
    assert_eq!(main_zte_mru(&svec(&["zte-mru", "set", "-1"])), 1);
    assert_eq!(main_zte_mru(&svec(&["zte-mru", "set", "1", "0"])), 1);
    assert_eq!(main_zte_mru(&svec(&["zte-mru"])), 1);

    // No active EHT BSS (3) blocks set.
    fx.write("sys/kernel/debug/ieee80211/phy0/mt76/zte_mru", "3\n", false);
    assert_eq!(main_zte_mru(&svec(&["zte-mru", "set", "1"])), 1);

    // Duplicate zte_mru option in config blocks set.
    fx.write("sys/kernel/debug/ieee80211/phy0/mt76/zte_mru", "2\n", false);
    fx.write("etc/modules.d/mt7996e", "mt7996e zte_mru=1 zte_mru=0\n", false);
    assert_eq!(main_zte_mru(&svec(&["zte-mru", "set", "1"])), 1);
    assert_eq!(
        fs::read_to_string(fx.path("sys/kernel/debug/ieee80211/phy0/mt76/zte_mru")).unwrap(),
        "2\n"
    );
}

fn setup_wifi7_fixture(fx: &Fixture) -> (String, String, [String; 3]) {
    let seed = "02:00:00:00:00:4d".to_string();
    let digest = sha256_hex(format!("{OWNER}:{seed}").as_bytes());
    let prefix = format!(
        "02:{}:{}:{}:{}",
        &digest[0..2], &digest[2..4], &digest[4..6], &digest[6..8]
    );
    let cand = |v: u8| format!("{prefix}:{v:02x}");

    let base_cfg = format!(
        "# Original user AP configuration\n\
config wifi-device 'lowradio'\n\
 option type 'mac80211'\n\
 option path 'test/phy'\n\
 option band '2g'\n\
 option radio '0'\n\
 option htmode 'EHT20'\n\n\
config wifi-device 'highradio'\n\
 option type 'mac80211'\n\
 option path 'test/phy'\n\
 option band '5g'\n\
 option radio '1'\n\
 option htmode 'EHT80'\n\n\
config wifi-iface\n\
 option mode 'ap'\n\
 option device 'lowradio'\n\
 option macaddr '{}'\n\
 option network 'lan'\n\
 option encryption 'sae-mixed'\n\
 option ssid 'Home'\\''s \"test\"'\n\
 option key 'fixture'\\''$home\\test!#&'\n\
 option ieee80211r '0'\n\
 option ieee80211w '1'\n\
 option ieee80211k '1'\n\
 option ocv '0'\n\
 option disabled '0'\n\
 option bss_transition '1'\n\n\
config wifi-iface\n\
 option mode 'ap'\n\
 option device 'highradio'\n\
 option macaddr '{seed}'\n\
 option network 'lan'\n\
 option encryption 'sae-mixed'\n\
 option ssid 'Home'\\''s \"test\"'\n\
 option key 'fixture'\\''$home\\test!#&'\n\
 option ieee80211r '0'\n\
 option ieee80211w '1'\n\
 option ieee80211k '1'\n\
 option ocv '0'\n\
 option disabled '0'\n\
 option bss_transition '1'\n",
        cand(0)
    );

    fx.write("etc/config/wireless", &base_cfg, false);
    fx.write("sys/class/net/ethernet/address", &format!("{}\n", cand(1).to_uppercase()), false);
    fx.write("sys/class/ieee80211/phy0/addresses", &format!("{}\n", cand(2)), false);

    let root_s = fx.root.display().to_string();
    let iw_script = format!(
        "#!/bin/sh\nR=\"{root_s}\"\n\
if [ \"$#\" = 1 ] && [ \"$1\" = dev ]; then\n\
    [ ! -e \"$R/live\" ] || [ -e \"$R/legacy\" ] || exit 0\n\
    echo 'phy#0\n Interface phy0-ap0\n  type AP\n  channel 1 (2412 MHz), width: 20 MHz\n Interface phy0-ap1\n  type AP\n  channel 149 (5745 MHz), width: 80 MHz'\n\
    exit 0\n\
fi\n\
[ \"$*\" = \"dev zte-mld0 info\" ] && [ -e \"$R/live\" ] || exit 1\n\
echo 'Interface zte-mld0\n type AP\n MLD with links:\n  - link ID  0 link addr omitted\n    channel 1 (2412 MHz), width: 20 MHz'\n\
[ -e \"$R/partial\" ] || echo '  - link ID  1 link addr omitted\n    channel 149 (5745 MHz), width: 80 MHz'\n\
exit 0\n"
    );
    let wifi_script = format!(
        "#!/bin/sh\nR=\"{root_s}\"\n\
[ \"$*\" = reload ] || exit 2\n\
echo reload >> \"$R/calls\"\n\
if [ -e \"$R/fail\" ]; then rm \"$R/fail\"; exit 1; fi\n\
if [ -e \"$R/conflict\" ]; then echo '# concurrent edit' >> \"$R/etc/config/wireless\"; exit 1; fi\n\
if grep -q 'zte_wifi7_mlo' \"$R/etc/config/wireless\"; then touch \"$R/live\"; else rm -f \"$R/live\"; fi\n\
exit 0\n"
    );
    let hostapd_script = format!(
        "#!/bin/sh\nR=\"{root_s}\"\n\
if [ \"$1 $2 $3 $5\" = \"-i zte-mld0 -l status\" ]; then\n\
    if [ \"$4\" = 1 ] && [ -f \"$R/dfs\" ]; then echo state=DFS; else echo state=ENABLED; fi\n\
    exit 0\n\
fi\n\
[ \"$1 $3\" = \"-i status\" ] || exit 1\n\
case \"$2\" in\n\
    phy0-ap0) freq=2412; addr=\"{low}\" ;;\n\
    phy0-ap1) freq=5745; addr=\"{seed}\" ;;\n\
    *) exit 1 ;;\n\
esac\n\
state=ENABLED\n\
if [ \"$2\" = phy0-ap0 ] && [ -e \"$R/wrong-ap\" ]; then addr=unrelated; fi\n\
echo \"state=$state\"\necho \"freq=$freq\"\necho \"bss[0]=$2\"\necho \"bssid[0]=$addr\"\n\
printf '%s\\n' 'ssid[0]=Home'\\''s \\\"test\\\"'\n",
        low = cand(0)
    );

    fx.write("iw", &iw_script, true);
    fx.write("wifi", &wifi_script, true);
    fx.write("hostapd_cli", &hostapd_script, true);
    fx.write("ubus", "#!/bin/sh\necho '\"mld_set\": {}'\n", true);
    fx.write("sync", &format!("#!/bin/sh\necho sync >> \"{root_s}/sync.calls\"\n"), true);
    fx.write("sleep", "#!/bin/sh\nexit 0\n", true);

    let mut used = HashSet::new();
    for i in 0..3u8 {
        used.insert(cand(i));
    }
    let expected_macs = allocate_addresses_from_seed(OWNER, &seed, &used).unwrap();
    (base_cfg, seed, expected_macs)
}

#[test]
fn test_wifi7_mlo_enable_disable_merge_and_rollback() {
    let _guard = ENV_LOCK.lock().unwrap();
    let fx = Fixture::new("zte-wifi7-e2e-", false);
    let (base_cfg, _seed, expected_macs) = setup_wifi7_fixture(&fx);
    let cfg_path = fx.path("etc/config/wireless");
    let backup_dir = fx.path("etc/config/.zte-wifi7-original");

    // 1. Enable MLO synchronously
    assert_eq!(run_with_mode(&svec(&["set-mlo", "1"]), ApplyMode::Sync), 0);
    let result_err = fs::read_to_string(fx.path("var/run/zte-wifi7/result")).unwrap();
    assert_eq!(result_err.trim(), "", "enable failed: {result_err}");

    let enabled_cfg = fs::read_to_string(&cfg_path).unwrap();
    assert_eq!(enabled_cfg.matches("config wifi-iface").count(), 1);
    assert!(!enabled_cfg.contains(concat!("-", "MLO")));
    assert_eq!(fs::read_to_string(backup_dir.join("original")).unwrap(), base_cfg);
    assert!(fx.path("sync.calls").exists());

    // Backup permissions must be 0700 / 0600 (zero group/world bits).
    let bmode = fs::metadata(&backup_dir).unwrap().permissions().mode();
    assert_eq!(bmode & 0o077, 0);
    for entry in fs::read_dir(&backup_dir).unwrap() {
        let mode = entry.unwrap().metadata().unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0);
    }

    // Verify synthesized MLO UCI fields & allocated MAC addresses.
    let doc = UciDoc::parse_strict(&enabled_cfg).unwrap();
    let sec = doc.section_by_name("zte_wifi7_mlo").unwrap();
    assert_eq!(sec.get_option("zte_owner"), Some("zte-wifi7-v2"));
    assert_eq!(sec.get_option("encryption"), Some("sae"));
    assert_eq!(sec.get_option("ieee80211w"), Some("2"));
    assert_eq!(sec.get_option("ieee80211r"), Some("0"));
    assert_eq!(sec.get_option("gcmp256"), Some("1"));
    assert_eq!(sec.get_option("sae_ext_key"), Some("1"));
    assert_eq!(sec.get_option("ssid"), Some("Home's \"test\""));
    assert_eq!(sec.get_option("key"), Some("fixture'$home\\test!#&"));
    assert_eq!(sec.get_option("macaddr"), Some(expected_macs[0].as_str()));
    assert_eq!(
        sec.get_str_joined("radio_macaddr").as_deref(),
        Some(format!("{} {}", expected_macs[1], expected_macs[2]).as_str())
    );

    // 2. Disable MLO restores EXACT original bytes and removes backup directory.
    assert_eq!(run_with_mode(&svec(&["set-mlo", "0"]), ApplyMode::Sync), 0);
    assert_eq!(
        fs::read_to_string(fx.path("var/run/zte-wifi7/result"))
            .unwrap()
            .trim(),
        ""
    );
    assert_eq!(fs::read_to_string(&cfg_path).unwrap(), base_cfg);
    assert!(!backup_dir.exists());

    // 3. Re-enable, simulate LuCI adding an extra section, then disable preserves custom section!
    assert_eq!(run_with_mode(&svec(&["set-mlo", "1"]), ApplyMode::Sync), 0);
    let reformatted = fs::read_to_string(&cfg_path)
        .unwrap()
        .replace("\toption", "  option")
        + "\nconfig wifi-iface 'custom'\n option ssid 'unrelated'\n";
    fs::write(&cfg_path, &reformatted).unwrap();
    assert_eq!(run_with_mode(&svec(&["set-mlo", "0"]), ApplyMode::Sync), 0);
    assert_eq!(
        fs::read_to_string(fx.path("var/run/zte-wifi7/result"))
            .unwrap()
            .trim(),
        ""
    );
    let merged = fs::read_to_string(&cfg_path).unwrap();
    let merged_doc = UciDoc::parse_strict(&merged).unwrap();
    assert_eq!(
        merged_doc.section_by_name("custom").unwrap().get_option("ssid"),
        Some("unrelated")
    );
    assert_eq!(merged_doc.sections_by_type("wifi-iface").count(), 3);
    assert!(!backup_dir.exists());

    // 4. Rollback on failed wifi reload during enable restores BASE and cleans backup.
    fs::write(&cfg_path, &base_cfg).unwrap();
    fs::write(fx.path("fail"), "").unwrap();
    assert_eq!(run_with_mode(&svec(&["set-mlo", "1"]), ApplyMode::Sync), 0);
    let fail_msg = fs::read_to_string(fx.path("var/run/zte-wifi7/result")).unwrap();
    assert!(!fail_msg.trim().is_empty());
    assert_eq!(fs::read_to_string(&cfg_path).unwrap(), base_cfg);
    assert!(!backup_dir.exists());

    // 5. Tampered backup blocks disable.
    assert_eq!(run_with_mode(&svec(&["set-mlo", "1"]), ApplyMode::Sync), 0);
    let orig_aps = fs::read_to_string(backup_dir.join("aps")).unwrap();
    fs::write(backup_dir.join("aps"), format!("{orig_aps}# tamper\n")).unwrap();
    assert_eq!(run_with_mode(&svec(&["set-mlo", "0"]), ApplyMode::Sync), 0);
    // Config stays managed because preflight refused tampered snapshot.
    assert!(fs::read_to_string(&cfg_path).unwrap().contains("zte_wifi7_mlo"));
    fs::write(backup_dir.join("aps"), &orig_aps).unwrap();

    // 6. Wrong AP BSSID during disable times out WITHOUT rolling back or deleting backup.
    fs::write(fx.path("wrong-ap"), "").unwrap();
    let calls_before = fs::read_to_string(fx.path("calls")).unwrap().lines().count();
    assert_eq!(run_with_mode(&svec(&["set-mlo", "0"]), ApplyMode::Sync), 0);
    let calls_after = fs::read_to_string(fx.path("calls")).unwrap().lines().count();
    assert_eq!(calls_after, calls_before + 1);
    assert_eq!(fs::read_to_string(&cfg_path).unwrap(), base_cfg);
    assert!(backup_dir.exists());
    let timeout_msg = fs::read_to_string(fx.path("var/run/zte-wifi7/result")).unwrap();
    assert!(!timeout_msg.trim().is_empty());
    fs::remove_file(fx.path("wrong-ap")).unwrap();
    fs::remove_dir_all(&backup_dir).unwrap();

    // 7. Concurrent edit during failed enable does NOT overwrite user's concurrent edit.
    fs::write(fx.path("conflict"), "").unwrap();
    assert_eq!(run_with_mode(&svec(&["set-mlo", "1"]), ApplyMode::Sync), 0);
    assert!(fs::read_to_string(&cfg_path).unwrap().contains("# concurrent edit"));
    assert!(Path::new(&backup_dir.join("original")).is_file());
}

#[test]
fn test_npu_status_radio_timeout_and_woe_bracketing() {
    let _guard = ENV_LOCK.lock().unwrap();
    let fx = Fixture::new("zte-npu-radio-", false);
    let tx_rel = "sys/kernel/debug/ieee80211/phy3/mt76/woe_tx";
    let tx_abs = fx.path(tx_rel);
    let next_abs = fx.path("next_woe");

    let row = |mac: u8, wcid: u16, link: u8, hw: u64, host: u64, mlo: u8, links: u16, port: u16| {
        format!(
            "02:00:00:00:00:{mac:02x} wcid={wcid} band={link} sta_hw={hw} sta_host={host} \
             stat1=0 peer_mlo={mlo} valid_links={links} link_valid={} \
             link_id={link} mld5_ptk_ready=1 woe_vport={port}\n",
            u8::from(links > 0)
        )
    };
    let header = "polls=120 deferred=0\n";
    let first = format!(
        "{header}{}{}",
        row(1, 3, 0, 8, 10, 1, 3, 0),
        row(1, 4, 1, 2, 20, 1, 3, 17),
    );
    let second = format!(
        "{header}{}{}",
        row(1, 4, 1, 5, 20, 1, 3, 17),
        row(1, 3, 0, 9, 17, 1, 3, 0),
    );
    fx.write(tx_rel, &first, false);
    fx.write("next_woe", &second, false);

    // Mock iw copies next_woe into woe_tx during radio inventory and returns an AP on band 0.
    fx.write(
        "iw",
        &format!(
            "#!/bin/sh\ncp \"{}\" \"{}\"\nif [ \"$1\" = dev ] && [ \"$#\" = 1 ]; then\n\
             echo 'Interface ap2'\necho 'type AP'\necho 'channel 6 (2437 MHz), width: 20 MHz'\nexit 0\nfi\nexit 1\n",
            next_abs.display(),
            tx_abs.display()
        ),
        true,
    );
    // Mock hostapd_cli hangs for 6s after printing partial output -> must be killed at 1s timeout.
    fx.write(
        "hostapd_cli",
        "#!/bin/sh\necho state=ENABLED\necho freq=2437\necho channel=6\necho 'bss[0]=ap2'\nexec sleep 6\n",
        true,
    );

    let t0 = Instant::now();
    let snap = collect_status();
    let elapsed = t0.elapsed();
    assert!(
        elapsed.as_millis() >= 900 && elapsed.as_millis() < 3000,
        "expected ~1s radio timeout, got {}ms",
        elapsed.as_millis()
    );
    let band0 = snap.wifi.bands[0].radio.as_ref().expect("band0 present");
    assert_eq!(band0.channel, 6);
    assert_eq!(band0.ap_state, None, "hung hostapd_cli must yield null ap_state");

    let peers = snap.wifi.peers.as_ref().expect("bracketed woe_tx peers");
    assert_eq!(peers.mlo.seen, 1);
    assert_eq!(peers.mlo.requested, 1);
    assert_eq!(peers.mlo.hw_free, 14);
    assert_eq!(peers.mlo.hw_delta, Some(4));
    assert_eq!(peers.mlo.host_delta, Some(7));
}

#[test]
fn test_wifi7_rejection_matrix_and_legacy_v1() {
    let _guard = ENV_LOCK.lock().unwrap();
    let fx = Fixture::new("zte-wifi7-rej-", false);
    let (base_cfg, _seed, _macs) = setup_wifi7_fixture(&fx);
    let cfg_path = fx.path("etc/config/wireless");
    let backup_dir = fx.path("etc/config/.zte-wifi7-original");

    // 1. OCV enabled or mismatched blocks enable with "OCV" reason.
    for blocked in [
        base_cfg.replacen("ocv '0'", "ocv '1'", 1),
        base_cfg.replace("ocv '0'", "ocv '2'"),
        base_cfg.replacen("option ocv '0'\n", "", 1),
    ] {
        fs::write(&cfg_path, &blocked).unwrap();
        let mut ctx = zte_sqm_helpers::wifi7::engine::Wifi7Context::new();
        ctx.prepare();
        assert!(!ctx.state.supported);
        assert!(ctx.state.reason.contains("OCV"), "reason: {}", ctx.state.reason);
    }

    // 2. Staged UCI file blocks enable.
    fs::write(&cfg_path, &base_cfg).unwrap();
    fx.write("tmp/.uci/wireless", "pending", false);
    {
        let mut ctx = zte_sqm_helpers::wifi7::engine::Wifi7Context::new();
        ctx.prepare();
        assert!(!ctx.state.supported);
    }
    fs::remove_file(fx.path("tmp/.uci/wireless")).unwrap();

    // 3. Occupied backup dir blocks enable without touching unrelated files.
    fx.write("etc/config/.zte-wifi7-original/unrelated", "preserve", false);
    {
        let mut ctx = zte_sqm_helpers::wifi7::engine::Wifi7Context::new();
        ctx.prepare();
        assert!(!ctx.state.supported);
        assert_eq!(
            fs::read_to_string(backup_dir.join("unrelated")).unwrap(),
            "preserve"
        );
    }
    fs::remove_dir_all(&backup_dir).unwrap();

    // 4. Legacy zte-wifi7-v1 section: detected as legacy, refuses enable, removes cleanly on disable.
    let legacy_cfg = format!(
        "{base_cfg}\nconfig wifi-iface 'zte_wifi7_mlo'\n option ifname 'zte-mld0'\n \
         option zte_owner 'zte-wifi7-v1'\n option mode 'ap'\n option mlo '1'\n option ssid 'legacy'\n"
    );
    fs::write(&cfg_path, &legacy_cfg).unwrap();
    fs::write(fx.path("legacy"), "").unwrap();
    {
        let mut ctx = zte_sqm_helpers::wifi7::engine::Wifi7Context::new();
        ctx.prepare();
        assert!(ctx.state.legacy && ctx.state.managed && ctx.state.supported);
    }
    assert_eq!(run_with_mode(&svec(&["set-mlo", "0"]), ApplyMode::Sync), 0);
    assert_eq!(
        fs::read_to_string(fx.path("var/run/zte-wifi7/result"))
            .unwrap()
            .trim(),
        ""
    );
    assert!(!fs::read_to_string(&cfg_path).unwrap().contains("zte_wifi7_mlo"));
}
