// SPDX-License-Identifier: GPL-2.0-only
//! `zwrt-fw`: Pure Rust Firewall, Broadcom Fullcone NAT (`fullcone=2`), Multi-WAN Hardware
//! Offload Flowtable, Intent-to-HQoS, Quarantine, and TUN-XDP Bypass Compiler for ZWRT-OS 2.0.

pub mod cli;
pub mod compiler;
pub mod config;
pub mod discover;
pub mod parser;
pub mod runtime;

pub use cli::run_cli;
pub use compiler::{compile_ruleset, CompileOptions};
pub use config::{
    hqos_queue_ctmark, hqos_target_ctmark, DmzConfig, Family, FilterRule, FirewallConfig,
    ForwardingRule, FullconeMode, GamingClient, HqosRule, Policy, PortForwardRule, Proto,
    ProxyBypassConfig, QuarantineEntry, ZoneConfig,
};
pub use discover::{
    discover_flowtable_devices, discover_flowtable_devices_from_root, resolve_lower_devices,
    DiscoveredFlowDevices,
};
pub use parser::{parse_nft_table_list, FlowtableStatus, LiveQuarantineItem, LiveTableStatus};
pub use runtime::{
    apply_firewall, quarantine_addr, query_live_status, resolve_nft_binary,
    resolve_nft_binary_from_candidates, unquarantine_addr, ApplyReport, NFT_CANDIDATE_PATHS,
};

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use zte_sys::uci::UciPackage;

    fn temp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "zwrt-fw-test-{}-{}-{}",
            tag,
            std::process::id(),
            zte_sys::libc_ffi::monotonic_ns()
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn mk_netdev(root: &std::path::Path, name: &str, operstate: &str) {
        let dir = root.join(name);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("operstate"), format!("{operstate}\n")).unwrap();
        fs::write(
            dir.join("flags"),
            if operstate == "up" || operstate == "unknown" {
                "0x1003\n"
            } else {
                "0x1002\n"
            },
        )
        .unwrap();
    }

    #[test]
    fn discovers_lan_multiwan_vlan_wifi7_vap_and_mld_excluding_tunnels() {
        let tmp = temp_dir("discover");
        let net = tmp.join("sys/class/net");
        fs::create_dir_all(&net).unwrap();

        // Physical LAN ports + bridge br-lan
        for lan in ["lan1", "lan2", "lan3", "lan4", "lan5"] {
            mk_netdev(&net, lan, "up");
        }
        mk_netdev(&net, "br-lan", "up");
        fs::create_dir_all(net.join("br-lan/brif")).unwrap();
        for port in ["lan1", "lan2", "phy0.0-ap0", "phy0.1-ap0", "zte-mld0"] {
            fs::write(net.join("br-lan/brif").join(port), "").unwrap();
        }

        // Multi-WAN: PON + VLAN pon.41 + secondary Ethernet WAN eth1 / wan1
        mk_netdev(&net, "pon", "up");
        mk_netdev(&net, "pon.41", "up");
        fs::write(net.join("pon.41/lower_pon"), "").unwrap();
        mk_netdev(&net, "eth1", "up");
        mk_netdev(&net, "wan1", "up");

        // Wi-Fi 7 VAP & MLD interfaces
        mk_netdev(&net, "phy0.0-ap0", "up");
        mk_netdev(&net, "phy0.1-ap0", "up");
        mk_netdev(&net, "zte-mld0", "up");

        // Software-only / tunnel interfaces that MUST be excluded
        for sw in ["lo", "pppoe-wan", "tun0", "utun0", "wg0", "ifb0", "veth0"] {
            mk_netdev(&net, sw, "up");
        }

        // Inactive LAN port (operstate=down, IFF_UP cleared)
        mk_netdev(&net, "lan9", "down");

        let cfg = FirewallConfig::default();
        let found = discover_flowtable_devices_from_root(&net, &cfg);
        let all = found.all_sorted();

        for expected in [
            "eth1",
            "lan1",
            "lan2",
            "lan3",
            "lan4",
            "lan5",
            "phy0.0-ap0",
            "phy0.1-ap0",
            "pon",
            "wan1",
            "zte-mld0",
        ] {
            assert!(
                all.contains(&expected.to_string()),
                "missing flowtable device '{expected}' in {all:?}"
            );
        }
        for forbidden in ["lo", "br-lan", "pppoe-wan", "tun0", "utun0", "wg0", "pon.41", "lan9"] {
            assert!(
                !all.contains(&forbidden.to_string()),
                "software/inactive device '{forbidden}' leaked into flowtable: {all:?}"
            );
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn compiles_full_ruleset_with_fullcone_984_hqos_quarantine_and_tun_bypass() {
        let mut cfg = FirewallConfig::default();
        cfg.port_forwards.push(PortForwardRule {
            name: "GameServer".to_string(),
            enabled: true,
            src_zone: "wan".to_string(),
            proto: Proto::Udp,
            src_dport: "27015-27030".to_string(),
            dest_ip: "192.168.1.50".to_string(),
            dest_port: None,
            reflection: true,
        });
        cfg.dmz = Some(DmzConfig {
            enabled: true,
            src_zone: "wan".to_string(),
            dest_ip: "192.168.1.99".to_string(),
            exclude_tcp_ports: vec![22, 80, 443],
            exclude_udp_ports: vec![51820],
        });
        cfg.gaming_clients.push(GamingClient {
            name: "PS5-Pro".to_string(),
            mac: Some("AA:BB:CC:DD:EE:01".to_string()),
            ipv4: Some("192.168.1.88".to_string()),
            ipv6: None,
            queue: 1,
            dscp: Some("ef".to_string()),
        });
        cfg.hqos_rules.push(HqosRule {
            name: "VoIP-RTP".to_string(),
            enabled: true,
            family: Family::Ipv4,
            proto: Proto::Udp,
            src_ip: None,
            dst_ip: None,
            src_port: None,
            dst_port: Some("500,4500".to_string()),
            target: "voice".to_string(),
            set_dscp: Some("ef".to_string()),
        });
        cfg.quarantine_v4.push(QuarantineEntry {
            addr: "192.168.1.222".to_string(),
            timeout_secs: 300,
            reason: "syn-flood".to_string(),
        });
        cfg.proxy_bypass.cn_cidrs_v4 = vec!["114.114.114.0/24".to_string(), "223.5.5.0/24".to_string()];

        let opts = CompileOptions {
            flowtable_devices: vec![
                "eth1".to_string(),
                "lan1".to_string(),
                "lan2".to_string(),
                "phy0.0-ap0".to_string(),
                "phy0.1-ap0".to_string(),
                "pon".to_string(),
                "zte-mld0".to_string(),
            ],
            hw_offload_supported: true,
            fullcone_supported: true,
        };

        let ruleset = compile_ruleset(&cfg, &opts).expect("compile must succeed");

        // Atomic table replacement
        assert!(ruleset.contains("table inet zwrt\ndelete table inet zwrt\ntable inet zwrt {"));
        // Hardware offload flowtable with LAN + Multi-WAN + Wi-Fi 7 VAP & MLD
        assert!(ruleset.contains(
            "devices = { eth1, lan1, lan2, phy0.0-ap0, phy0.1-ap0, pon, zte-mld0 };"
        ));
        assert!(ruleset.contains("flags offload;"));
        assert!(ruleset.contains("counter;"));
        // Fullcone BCM-NAT (`fullcone=2`) + Patch 984 UDP HW offload coexistence
        assert!(ruleset.contains("masquerade fullcone comment \"zwrt:masq-fullcone-wan\""));
        assert!(ruleset.contains("ip daddr != 224.0.0.0/4 flow add @ft counter comment \"zwrt:hw-offload-v4-fullcone-984\""));
        assert!(ruleset.contains("ip6 daddr != ff00::/8 flow add @ft counter comment \"zwrt:hw-offload-v6\""));
        // Anti-spoofing + MSS clamping
        assert!(ruleset.contains("fib saddr . iif oif missing counter drop comment \"zwrt:anti-spoof-rpf\""));
        assert!(ruleset.contains("tcp flags syn tcp option maxseg size set rt mtu counter comment \"zwrt:mss-clamp-out\""));
        // Zone isolation (guest & iot blocked from lan)
        assert!(ruleset.contains("comment \"zwrt:isolate-guest-to-lan\""));
        assert!(ruleset.contains("comment \"zwrt:isolate-iot-to-lan\""));
        assert!(ruleset.contains("comment \"zwrt:guest-isolate\""));
        assert!(ruleset.contains("comment \"zwrt:iot-isolate\""));
        // Intent-to-HQoS NPU 8-queue marks & DSCP
        assert!(ruleset.contains("aa:bb:cc:dd:ee:01"));
        assert!(ruleset.contains("ct mark set 0x535128d1"));
        assert!(ruleset.contains("ip dscp set ef"));
        assert!(ruleset.contains("ct mark set 0x535108d0"));
        // Quarantine sets
        assert!(ruleset.contains("set quarantine_v4 {"));
        assert!(ruleset.contains("192.168.1.222 timeout 300s"));
        assert!(ruleset.contains("ip saddr @quarantine_v4 counter drop"));
        // DNAT + hairpin reflection + DMZ exclusion
        assert!(ruleset.contains("udp dport 27015-27030 counter dnat ip to 192.168.1.50 comment \"zwrt:dnat:GameServer\""));
        assert!(ruleset.contains("comment \"zwrt:dnat-reflect:GameServer\""));
        assert!(ruleset.contains("comment \"zwrt:snat-reflect\""));
        assert!(ruleset.contains("tcp dport { 22, 80, 443 } return comment \"zwrt:dmz-exclude-tcp\""));
        assert!(ruleset.contains("dnat ip to 192.168.1.99 comment \"zwrt:dmz\""));
        // TUN-XDP proxy bypass sets preserving ZCAM hardware offload
        assert!(ruleset.contains("set bypass_lan_v4 {"));
        assert!(ruleset.contains("set bypass_cn_v4 {"));
        assert!(ruleset.contains("114.114.114.0/24, 223.5.5.0/24"));
        assert!(ruleset.contains("meta mark & 0x0000ff00 != 0x00000100"));
        assert!(ruleset.contains("iifname != \"tun0\" oifname != \"tun0\""));
    }

    #[test]
    fn rejects_invalid_config_and_injection_attempts() {
        let mut cfg = FirewallConfig::default();
        cfg.zones[0].interfaces.push("br-lan; drop".to_string());
        cfg.gaming_clients.push(GamingClient {
            name: "bad".to_string(),
            mac: Some("not-a-mac".to_string()),
            ipv4: None,
            ipv6: None,
            queue: 9,
            dscp: Some("invalid_dscp".to_string()),
        });
        cfg.quarantine_v4.push(QuarantineEntry {
            addr: "999.999.1.1".to_string(),
            timeout_secs: 60,
            reason: "x".to_string(),
        });

        let errs = cfg.validate().expect_err("must reject invalid config");
        assert!(errs.iter().any(|e| e.contains("invalid interface")));
        assert!(errs.iter().any(|e| e.contains("out of NPU range")));
        assert!(errs.iter().any(|e| e.contains("invalid mac")));
        assert!(errs.iter().any(|e| e.contains("invalid dscp")));
        assert!(errs.iter().any(|e| e.contains("invalid quarantine_v4")));
    }

    #[test]
    fn parses_toml_and_legacy_uci_configs() {
        let toml = r#"
[firewall]
fullcone = 2
flow_offloading = true
flow_offloading_hw = true
mss_clamping = true
anti_spoof = true
quarantine_timeout = 900

[wan.secondary]
device = "eth1"

[firewall.proxy_bypass]
enabled = true
tun_interfaces = ["tun0", "Meta"]
cn_cidrs_v4 = ["1.2.4.0/24"]

[[firewall.port_forward]]
name = "HTTPS"
proto = "tcp"
src_dport = "443"
dest_ip = "192.168.1.10"
dest_port = "8443"
reflection = true

[[firewall.gaming_clients]]
name = "Rig"
mac = "12:34:56:78:9a:bc"
ipv4 = "192.168.1.66"
queue = 0
dscp = "cs5"
"#;
        let cfg = FirewallConfig::from_toml(toml).expect("valid TOML");
        assert_eq!(cfg.fullcone_mode, FullconeMode::BcmFullcone);
        assert_eq!(cfg.quarantine_default_timeout_secs, 900);
        assert!(cfg.wan_interfaces().contains(&"eth1".to_string()));
        assert_eq!(cfg.port_forwards.len(), 1);
        assert_eq!(cfg.port_forwards[0].dest_port.as_deref(), Some("8443"));
        assert_eq!(cfg.gaming_clients.len(), 1);
        assert_eq!(cfg.gaming_clients[0].queue, 0);
        assert_eq!(cfg.proxy_bypass.tun_interfaces, vec!["tun0", "Meta"]);
        assert!(cfg.validate().is_ok());

        let uci_text = r#"
config defaults
	option input 'REJECT'
	option output 'ACCEPT'
	option forward 'DROP'
	option synflood_protect '1'
	option flow_offloading '1'
	option flow_offloading_hw '1'
	option fullcone '2'

config zone
	option name 'lan'
	list network 'lan'
	option input 'ACCEPT'
	option output 'ACCEPT'
	option forward 'ACCEPT'

config zone
	option name 'wan'
	list network 'wan'
	option input 'DROP'
	option output 'ACCEPT'
	option forward 'DROP'
	option masq '1'
	option mtu_fix '1'

config forwarding
	option src 'lan'
	option dest 'wan'
"#;
        let pkg = UciPackage::parse(uci_text);
        let uci_cfg = FirewallConfig::from_uci(&pkg);
        assert_eq!(uci_cfg.fullcone_mode, FullconeMode::BcmFullcone);
        assert!(uci_cfg.flow_offloading_hw);
        assert_eq!(uci_cfg.zones.len(), 2);
        assert!(uci_cfg.validate().is_ok());
    }

    #[test]
    fn parses_live_nft_table_counters_flowtable_and_quarantine_sets() {
        let sample = r#"
table inet zwrt {
	flowtable ft {
		hook ingress priority filter
		devices = { lan1, lan2, phy0.0-ap0, phy0.1-ap0, pon, zte-mld0 }
		flags offload
		counter packets 184230 bytes 210489120
	}

	set quarantine_v4 {
		type ipv4_addr
		flags interval,timeout
		timeout 10m
		elements = { 192.168.1.201 expires 4m12s, 10.0.0.99 expires 9m50s }
	}

	set quarantine_v6 {
		type ipv6_addr
		flags interval,timeout
		timeout 10m
		elements = { fe80::dead:beef expires 2m10s }
	}

	chain raw_prerouting {
		type filter hook prerouting priority raw; policy accept;
		ip saddr @quarantine_v4 counter packets 42 bytes 2520 drop comment "zwrt:quarantine-raw-v4"
		iifname "pon" fib saddr . iif oif missing counter packets 7 bytes 448 drop comment "zwrt:anti-spoof-rpf"
	}

	chain mangle_forward {
		type filter hook forward priority mangle - 5; policy accept;
		oifname "pon" tcp flags syn tcp option maxseg size set rt mtu counter packets 99 bytes 5940 comment "zwrt:mss-clamp-out"
	}

	chain forward {
		type filter hook forward priority filter; policy drop;
		ct state established meta nfproto ipv4 meta l4proto { tcp, udp } ip daddr != 224.0.0.0/4 flow add @ft counter packets 5120 bytes 409600 comment "zwrt:hw-offload-v4-fullcone-984"
	}

	chain srcnat {
		type nat hook postrouting priority srcnat; policy accept;
		oifname "pon" meta nfproto ipv4 counter packets 300 bytes 18000 masquerade fullcone comment "zwrt:masq-fullcone-wan"
	}
}
"#;
        let st = parse_nft_table_list("zwrt", sample);
        assert!(st.table_present);
        assert!(st.flowtable.present);
        assert!(st.flowtable.hw_offload);
        assert_eq!(
            st.flowtable.devices,
            vec!["lan1", "lan2", "phy0.0-ap0", "phy0.1-ap0", "pon", "zte-mld0"]
        );
        assert_eq!(st.flowtable.packets, 184_230);
        assert_eq!(st.flowtable.bytes, 210_489_120);
        assert!(st.fullcone_active);
        assert!(st.mss_clamp_active);
        assert!(st.anti_spoof_active);
        assert_eq!(st.quarantine_v4.len(), 2);
        assert_eq!(st.quarantine_v4[0].addr, "192.168.1.201");
        assert_eq!(st.quarantine_v4[0].expires.as_deref(), Some("4m12s"));
        assert_eq!(st.quarantine_v6.len(), 1);
        assert_eq!(st.total_quarantine_drops, 42);
        assert_eq!(st.total_anti_spoof_drops, 7);
        assert_eq!(st.total_offloaded_rule_hits, 5120);
    }

    #[test]
    fn cli_render_and_dry_run_quarantine_work_cleanly() {
        let tmp = temp_dir("cli");
        let cfg_file = tmp.join("config.toml");
        fs::write(
            &cfg_file,
            "[firewall]\nfullcone = 2\nflowtable_devices = [\"lan1\", \"pon\", \"phy0.0-ap0\", \"zte-mld0\"]\n",
        )
        .unwrap();

        let args = vec![
            "zwrt-fw".to_string(),
            "render".to_string(),
            "--config".to_string(),
            cfg_file.to_string_lossy().into_owned(),
            "--json".to_string(),
        ];
        assert_eq!(run_cli(&args), 0);

        let q_args = vec![
            "zwrt-fw".to_string(),
            "quarantine".to_string(),
            "192.168.1.77".to_string(),
            "--timeout".to_string(),
            "180".to_string(),
            "--dry-run".to_string(),
            "--json".to_string(),
        ];
        assert_eq!(run_cli(&q_args), 0);

        let uq_args = vec![
            "zwrt-fw".to_string(),
            "unquarantine".to_string(),
            "fe80::1234".to_string(),
            "--dry-run".to_string(),
        ];
        assert_eq!(run_cli(&uq_args), 0);

        let bad_q = vec![
            "zwrt-fw".to_string(),
            "quarantine".to_string(),
            "not-an-ip".to_string(),
            "--dry-run".to_string(),
        ];
        assert_eq!(run_cli(&bad_q), 1);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn handles_fullcone_modes_and_sw_offload_fallback() {
        let mut cfg = FirewallConfig::default();
        cfg.fullcone_mode = FullconeMode::Symmetric;
        let opts = CompileOptions {
            flowtable_devices: vec!["lan1".to_string(), "pon".to_string()],
            hw_offload_supported: false,
            fullcone_supported: false,
        };
        let sym = compile_ruleset(&cfg, &opts).unwrap();
        assert!(sym.contains("flowtable ft {"));
        assert!(!sym.contains("flags offload;"));
        assert!(sym.contains("masquerade random,fully-random"));
        assert!(!sym.contains("masquerade fullcone"));
        assert!(sym.contains("comment \"zwrt:hw-offload-v4\""));

        cfg.fullcone_mode = FullconeMode::Off;
        cfg.flow_offloading = false;
        let off = compile_ruleset(&cfg, &opts).unwrap();
        assert!(!off.contains("flowtable ft {"));
        assert!(!off.contains("flow add @ft"));
        assert!(off.contains("masquerade comment \"zwrt:masq-wan\""));
    }

    #[test]
    fn custom_filter_rules_and_ipv6_masq_compile_cleanly() {
        let mut cfg = FirewallConfig::default();
        if let Some(wan) = cfg.zones.iter_mut().find(|z| z.name == "wan") {
            wan.masq6 = true;
        }
        cfg.custom_rules.push(FilterRule {
            name: "Allow-WG".to_string(),
            enabled: true,
            chain: "input".to_string(),
            src_zone: Some("wan".to_string()),
            dest_zone: None,
            family: Family::Any,
            proto: Proto::Udp,
            src_ip: None,
            dst_ip: None,
            dst_port: Some("51820".to_string()),
            target: Policy::Accept,
        });
        let opts = CompileOptions::from_config(&cfg, vec!["lan1".to_string(), "pon".to_string()]);
        let ruleset = compile_ruleset(&cfg, &opts).unwrap();
        assert!(ruleset.contains("udp dport 51820 counter accept comment \"zwrt:rule:Allow-WG\""));
        assert!(ruleset.contains("meta nfproto ipv6 counter masquerade comment \"zwrt:masq6-wan\""));
    }

    #[test]
    fn quarantine_validation_handles_ipv4_ipv6_and_cidrs() {
        let cmd4 = quarantine_addr("zwrt", "192.168.1.99", 120, "flood", true).unwrap();
        assert_eq!(
            cmd4,
            "add element inet zwrt quarantine_v4 { 192.168.1.99 timeout 120s }"
        );
        let cmd6 = quarantine_addr("zwrt", "2001:db8::/64", 0, "scan", true).unwrap();
        assert_eq!(cmd6, "add element inet zwrt quarantine_v6 { 2001:db8::/64 }");
        let del6 = unquarantine_addr("zwrt", "2001:db8::/64", true).unwrap();
        assert_eq!(
            del6,
            "delete element inet zwrt quarantine_v6 { 2001:db8::/64 }"
        );
        assert!(quarantine_addr("zwrt", "bad;ip", 60, "x", true).is_err());
    }

    #[test]
    fn parses_zwrt_os_20_default_config_toml_1to1() {
        let shipped = r#"
[lan]
bridge = "br-lan"
ports = ["lan1", "lan2", "lan3", "lan4", "lan5"]

[wan.wan0]
enabled = true
device = "pon"

[firewall]
flow_offloading = true
flow_offloading_hw = true
fullcone = 2
syn_flood = true
drop_invalid = true
lan_input = "accept"
wan_input = "reject"
wan_forward = "reject"
mss_clamping = true
allow_wan_ssh = false
allow_wan_http = false
guest_isolated = true
"#;
        let cfg = FirewallConfig::from_toml(shipped).expect("shipped config.toml must parse");
        assert!(cfg.validate().is_ok());
        assert_eq!(cfg.fullcone_mode, FullconeMode::BcmFullcone);
        assert_eq!(cfg.zone("wan").unwrap().input, Policy::Reject);
        assert_eq!(cfg.zone("wan").unwrap().forward, Policy::Reject);
        assert!(cfg.zone("guest").unwrap().isolate_clients);
        let opts = CompileOptions::from_config(&cfg, vec!["lan1".into(), "pon".into()]);
        let rules = compile_ruleset(&cfg, &opts).unwrap();
        assert!(rules.contains("masquerade fullcone"));
        assert!(rules.contains("flags offload;"));
    }

    #[test]
    fn parses_firewall_dmz_host_from_zwrt_txcfg_schema() {
        let with_dmz = r#"
[firewall]
fullcone = 2
dmz_host = "192.168.1.188"
"#;
        let cfg = FirewallConfig::from_toml(with_dmz).expect("valid dmz_host");
        assert!(cfg.validate().is_ok());
        let dmz = cfg.dmz.as_ref().expect("dmz must be populated");
        assert!(dmz.enabled);
        assert_eq!(dmz.src_zone, "wan");
        assert_eq!(dmz.dest_ip, "192.168.1.188");
        assert_eq!(dmz.exclude_tcp_ports, vec![22, 80, 443]);

        let opts = CompileOptions::from_config(&cfg, vec!["lan1".into(), "pon".into()]);
        let rules = compile_ruleset(&cfg, &opts).unwrap();
        assert!(rules.contains("dnat ip to 192.168.1.188 comment \"zwrt:dmz\""));
        assert!(rules.contains("tcp dport { 22, 80, 443 } return comment \"zwrt:dmz-exclude-tcp\""));

        // Empty dmz_host clears DMZ cleanly
        let empty_dmz = "[firewall]\ndmz_host = \"\"\n";
        let cfg_empty = FirewallConfig::from_toml(empty_dmz).unwrap();
        assert!(cfg_empty.dmz.is_none());
        assert!(cfg_empty.validate().is_ok());

        // Invalid dmz_host fails validation cleanly
        let bad_dmz = "[firewall]\ndmz_host = \"not-an-ip\"\n";
        let cfg_bad = FirewallConfig::from_toml(bad_dmz).unwrap();
        assert!(cfg_bad.validate().is_err());
    }

    #[test]
    fn resolves_nft_binary_preferring_usr_sbin_then_sbin_then_path() {
        assert_eq!(NFT_CANDIDATE_PATHS, &["/usr/sbin/nft", "/sbin/nft"]);

        let tmp = temp_dir("nft-bin");
        let usr_sbin_nft = tmp.join("usr/sbin/nft");
        let sbin_nft = tmp.join("sbin/nft");
        fs::create_dir_all(usr_sbin_nft.parent().unwrap()).unwrap();
        fs::create_dir_all(sbin_nft.parent().unwrap()).unwrap();

        let usr_str = usr_sbin_nft.to_string_lossy().into_owned();
        let sbin_str = sbin_nft.to_string_lossy().into_owned();

        // Neither exists -> fallback to "nft" in PATH
        assert_eq!(
            resolve_nft_binary_from_candidates(&[usr_str.as_str(), sbin_str.as_str()]),
            PathBuf::from("nft")
        );

        // Only /sbin/nft exists -> picks /sbin/nft
        fs::write(&sbin_nft, b"#!/bin/sh\n").unwrap();
        assert_eq!(
            resolve_nft_binary_from_candidates(&[usr_str.as_str(), sbin_str.as_str()]),
            sbin_nft
        );

        // Both exist -> prefers /usr/sbin/nft first
        fs::write(&usr_sbin_nft, b"#!/bin/sh\n").unwrap();
        assert_eq!(
            resolve_nft_binary_from_candidates(&[usr_str.as_str(), sbin_str.as_str()]),
            usr_sbin_nft
        );

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn default_wan_zone_covers_single_and_dual_pppoe_ifaces_while_excluding_from_hw_flowtable() {
        let cfg = FirewallConfig::default();
        let wan_ifaces = cfg.wan_interfaces();
        for expected in ["pon", "pppoe-wan", "pppoe-wan0", "pppoe-wan1", "ppp0", "ppp1"] {
            assert!(
                wan_ifaces.contains(&expected.to_string()),
                "missing WAN interface '{expected}' in {wan_ifaces:?}"
            );
        }
        let opts = CompileOptions::from_config(&cfg, vec!["lan1".into(), "pon".into()]);
        let rules = compile_ruleset(&cfg, &opts).unwrap();
        assert!(rules.contains("\"pppoe-wan0\""));
        assert!(rules.contains("\"pppoe-wan1\""));
        assert!(rules.contains("\"ppp0\""));
        assert!(rules.contains("\"ppp1\""));
        assert!(discover::is_software_excluded_dev("pppoe-wan0"));
        assert!(discover::is_software_excluded_dev("pppoe-wan1"));
        assert!(discover::is_software_excluded_dev("ppp0"));
        assert!(discover::is_software_excluded_dev("ppp1"));
    }
}
