// SPDX-License-Identifier: GPL-2.0-only
//! Comprehensive unit & offline fixture tests for `zte-iptv`
//! (omcproxy IGMPv2/v3 & RFC 3810 MLDv2, msd HTTP/RTP/FCC/RTSP/RingBuffer,
//! and ctl Option60/MD5/ports/CIDR/JSON/flock).

use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;

use crate::ctl::domain::{
    ascii_to_hex, build_option60_payload_hex, format_dns_csv, ipcalc_v4, is_candidate_lan_port,
    is_valid_json_object, md5_hex, merge_port_specs, normalize_hex_str, order_lan_ports,
    parse_msd_port, parse_table_id, parse_ubus_wan_status, plan_lan_port_partition,
    resolve_bridge_port_specs, resolve_clientid_hex, sanitize_reqopts, validate_macaddr,
    validate_vlan_id, Opt60Config, PortPlanOutcome,
};
use crate::ctl::status::build_status_json;
use crate::ctl::sys_ops::{FlockGuard, LOCK_FILE};
use crate::ctl::{
    format_apply_json, format_error_json, format_preview_opt60_json, format_restored_json,
    parse_ctl_command, CtlCommand,
};
use crate::msd::proto::{
    encode_fcc_request, encode_fcc_term, ep_make_token, ep_token_gen, ep_token_kind, ep_token_slot,
    extract_query_param, extract_sdp_control_uri, parse_fcc_rtcp, parse_http_request,
    parse_ip_port, parse_msd_args, parse_port_strict, parse_rtsp_response, parse_rtsp_url,
    round_pow2, strip_rtp_payload, EpKind, FccRtcpMsg, HttpParsedRoute, RingBuffer,
};
use crate::net_ffi::{
    cmsg_len, cmsg_space, group_req, if_set, ifaddrs, ifreq, in6_pktinfo, in_pktinfo, itimerspec,
    mf6cctl, mfcctl, mif6ctl, mmsghdr, sioc_sg_req, sockaddr_storage, vifctl,
};
use crate::omcproxy::proto::{
    encode_igmp_query, encode_mldv2_query, encode_qqic, inet_cksum_be, is_proxyable_v4_group,
    is_proxyable_v6_group, parse_igmp_packet, parse_mld_packet, parse_omc_args, parse_v6_scope,
    IgmpAction, IgmpPacketEvent, MldAction, MldPacketEvent, OmcCliError, IPV4_ROUTER_ALERT_OPT,
    IPV6_HBH_ROUTER_ALERT_MLD,
};

static ENV_LOCK: Mutex<()> = Mutex::new(());

/* ==================== 1. Linux ABI Layout Tests ==================== */

#[test]
fn test_linux_mroute_abi_sizes() {
    assert_eq!(std::mem::size_of::<vifctl>(), 16);
    assert_eq!(std::mem::size_of::<mfcctl>(), 60);
    assert_eq!(std::mem::size_of::<sioc_sg_req>(), 32);
    assert_eq!(std::mem::size_of::<mif6ctl>(), 12);
    assert_eq!(std::mem::size_of::<if_set>(), 32);
    assert_eq!(std::mem::size_of::<mf6cctl>(), 92);
    assert_eq!(std::mem::size_of::<sockaddr_storage>(), 128);
    assert_eq!(std::mem::size_of::<group_req>(), 136);
    assert_eq!(std::mem::size_of::<in_pktinfo>(), 12);
    assert_eq!(std::mem::size_of::<in6_pktinfo>(), 20);
    assert_eq!(std::mem::size_of::<ifreq>(), 40);
    assert_eq!(std::mem::size_of::<mmsghdr>(), 64);
    assert_eq!(std::mem::size_of::<itimerspec>(), 32);
    assert_eq!(std::mem::size_of::<ifaddrs>(), 56);
    assert_eq!(cmsg_len(std::mem::size_of::<in6_pktinfo>()), 36);
    assert_eq!(cmsg_space(std::mem::size_of::<in6_pktinfo>()), 40);
}

/* ==================== 2. omcproxy IGMPv2/v3 & RFC 3810 MLDv2 Tests ==================== */

#[test]
fn test_omcproxy_igmp_query_encoding_and_checksum() {
    // IGMPv2 General Query (8 bytes)
    let (pkt2, len2) = encode_igmp_query(Ipv4Addr::UNSPECIFIED, 100, true, 2, 60);
    assert_eq!(len2, 8);
    assert_eq!(pkt2[0], 0x11);
    assert_eq!(pkt2[1], 100);
    assert_eq!(&pkt2[4..8], &[0, 0, 0, 0]);
    // Recomputing Internet checksum over valid packet yields 0x0000
    assert_eq!(inet_cksum_be(&pkt2[..len2]), [0x00, 0x00]);

    // IGMPv3 General Query (12 bytes)
    let (pkt3, len3) = encode_igmp_query(Ipv4Addr::UNSPECIFIED, 100, false, 2, 60);
    assert_eq!(len3, 12);
    assert_eq!(pkt3[0], 0x11);
    assert_eq!(pkt3[1], 100);
    assert_eq!(pkt3[8], 2);  // QRV
    assert_eq!(pkt3[9], 60); // QQIC
    assert_eq!(pkt3[10], 0);
    assert_eq!(pkt3[11], 0);
    assert_eq!(inet_cksum_be(&pkt3[..len3]), [0x00, 0x00]);

    // IGMPv3 Group-Specific Query with high query_interval clamped to 125
    let grp = Ipv4Addr::new(239, 3, 1, 1);
    let (pkt_gs, len_gs) = encode_igmp_query(grp, 10, false, 9, 300);
    assert_eq!(len_gs, 12);
    assert_eq!(&pkt_gs[4..8], &[239, 3, 1, 1]);
    assert_eq!(pkt_gs[8], 7);   // clamped QRV
    assert_eq!(pkt_gs[9], 125); // clamped QQIC
    assert_eq!(inet_cksum_be(&pkt_gs[..len_gs]), [0x00, 0x00]);

    // IPv4 Router Alert option bytes (RFC 2113)
    assert_eq!(IPV4_ROUTER_ALERT_OPT, [0x94, 0x04, 0x00, 0x00]);
}

#[test]
fn test_omcproxy_mldv2_rfc3810_query_and_router_alert() {
    // RFC 3810 §6.2 Hop-by-Hop Router Alert option (MLD=0)
    assert_eq!(IPV6_HBH_ROUTER_ALERT_MLD, [0, 0, 5, 2, 0, 0, 1, 0]);

    // RFC 3810 MLDv2 General Query (28 bytes)
    let pkt = encode_mldv2_query(Ipv6Addr::UNSPECIFIED, 10000, 2, 60);
    assert_eq!(pkt.len(), 28);
    assert_eq!(pkt[0], 130); // MLD_LISTENER_QUERY
    assert_eq!(pkt[1], 0);
    assert_eq!(u16::from_be_bytes([pkt[4], pkt[5]]), 10000);
    assert_eq!(&pkt[8..24], &[0u8; 16]);
    assert_eq!(pkt[24], 2);  // QRV
    assert_eq!(pkt[25], 60); // QQIC
    assert_eq!(&pkt[26..28], &[0, 0]);

    // Max resp code clamp >= 32768 -> 32767
    let grp = "ff0e::1:2:3".parse::<Ipv6Addr>().unwrap();
    let pkt_gs = encode_mldv2_query(grp, 50000, 0, 256);
    assert_eq!(u16::from_be_bytes([pkt_gs[4], pkt_gs[5]]), 32767);
    assert_eq!(&pkt_gs[8..24], &grp.octets());
    assert_eq!(pkt_gs[24], 2); // robustness < 1 defaults to 2
    // QQIC for 256: val=256>>3=32 -> exp=1, val=16 -> 0x80 | 0x10 | 0x00 = 0x90
    assert_eq!(pkt_gs[25], 0x90);
    assert_eq!(encode_qqic(0), 1);
    assert_eq!(encode_qqic(127), 127);
    assert_eq!(encode_qqic(128), 0x80);
    assert_eq!(encode_qqic(40000), 0xff);
}

#[test]
fn test_omcproxy_igmp_and_mld_packet_parsing() {
    // 1. IGMPv2 Membership Report inside 24-byte IPv4 header (with 4B Router Alert option, IHL=6)
    let mut ip_v2 = vec![0u8; 24 + 8];
    ip_v2[0] = 0x46; // v4, IHL=6 (24B)
    ip_v2[9] = 2;    // IPPROTO_IGMP
    ip_v2[24] = 0x16; // IGMPv2 Report
    ip_v2[28..32].copy_from_slice(&[239, 3, 1, 10]);
    assert_eq!(
        parse_igmp_packet(&ip_v2),
        Some(IgmpPacketEvent::Membership(vec![IgmpAction::Join(
            Ipv4Addr::new(239, 3, 1, 10)
        )]))
    );

    // 2. IGMPv3 Report with 3 records: TO_EX (join), TO_IN({}) (leave), BLOCK_OLD_SOURCES (ignored)
    let mut ip_v3 = vec![0u8; 20 + 8 + 8 + 8 + 12];
    ip_v3[0] = 0x45;
    ip_v3[9] = 2;
    let igmp = &mut ip_v3[20..];
    igmp[0] = 0x22; // IGMPv3 Report
    igmp[6..8].copy_from_slice(&3u16.to_be_bytes());
    // Record 1: CHANGE_TO_EXCLUDE (4), aux=0, nsrc=0, grp=239.3.1.1
    igmp[8] = 4;
    igmp[12..16].copy_from_slice(&[239, 3, 1, 1]);
    // Record 2: CHANGE_TO_INCLUDE (3), aux=0, nsrc=0, grp=239.3.1.2 (leave!)
    igmp[16] = 3;
    igmp[20..24].copy_from_slice(&[239, 3, 1, 2]);
    // Record 3: BLOCK_OLD_SOURCES (6), aux=0, nsrc=1, grp=239.3.1.3 + 1 src (ignored)
    igmp[24] = 6;
    igmp[26..28].copy_from_slice(&1u16.to_be_bytes());
    igmp[28..32].copy_from_slice(&[239, 3, 1, 3]);
    igmp[32..36].copy_from_slice(&[10, 0, 0, 1]);

    assert_eq!(
        parse_igmp_packet(&ip_v3),
        Some(IgmpPacketEvent::Membership(vec![
            IgmpAction::Join(Ipv4Addr::new(239, 3, 1, 1)),
            IgmpAction::Leave(Ipv4Addr::new(239, 3, 1, 2)),
        ]))
    );

    // 3. Kernel ipmr IGMPMSG_NOCACHE upcall (proto == 0)
    let mut nocache4 = [0u8; 20];
    nocache4[8] = 1; // IGMPMSG_NOCACHE
    nocache4[9] = 0; // im_mbz (proto == 0)
    nocache4[10] = 0; // vif 0
    nocache4[12..16].copy_from_slice(&[10, 10, 1, 2]);
    nocache4[16..20].copy_from_slice(&[239, 3, 1, 1]);
    assert_eq!(
        parse_igmp_packet(&nocache4),
        Some(IgmpPacketEvent::KernelNocache {
            vif: 0,
            src: Ipv4Addr::new(10, 10, 1, 2),
            dst: Ipv4Addr::new(239, 3, 1, 1),
        })
    );

    // 4. MLDv2 Report (RFC 3810) with 2 records: TO_EX (join) + TO_IN({}) (leave)
    let g1: Ipv6Addr = "ff0e::101".parse().unwrap();
    let g2: Ipv6Addr = "ff0e::102".parse().unwrap();
    let mut mld2 = vec![0u8; 8 + 20 + 20];
    mld2[0] = 143; // MLD2_LISTENER_REPORT
    mld2[6..8].copy_from_slice(&2u16.to_be_bytes());
    mld2[8] = 4; // TO_EX
    mld2[12..28].copy_from_slice(&g1.octets());
    mld2[28] = 3; // TO_IN, nsrc=0
    mld2[32..48].copy_from_slice(&g2.octets());
    assert_eq!(
        parse_mld_packet(&mld2),
        Some(MldPacketEvent::Membership(vec![
            MldAction::Join(g1),
            MldAction::Leave(g2),
        ]))
    );

    // 5. Kernel mrt6msg MRT6MSG_NOCACHE upcall
    let src6: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let mut mrt6 = [0u8; 40];
    mrt6[0] = 0;
    mrt6[1] = 1; // MRT6MSG_NOCACHE
    mrt6[2..4].copy_from_slice(&0u16.to_ne_bytes());
    mrt6[8..24].copy_from_slice(&src6.octets());
    mrt6[24..40].copy_from_slice(&g1.octets());
    assert_eq!(
        parse_mld_packet(&mrt6),
        Some(MldPacketEvent::KernelNocache {
            mif: 0,
            src: src6,
            dst: g1,
        })
    );
}

#[test]
fn test_omcproxy_group_filters_and_cli() {
    assert!(!is_proxyable_v4_group(Ipv4Addr::new(192, 168, 1, 1)));
    assert!(!is_proxyable_v4_group(Ipv4Addr::new(224, 0, 0, 1)));
    assert!(!is_proxyable_v4_group(Ipv4Addr::new(224, 0, 0, 22)));
    assert!(!is_proxyable_v4_group(Ipv4Addr::new(239, 255, 255, 250))); // SSDP
    assert!(is_proxyable_v4_group(Ipv4Addr::new(239, 3, 1, 1)));

    assert!(!is_proxyable_v6_group("ff0e::1".parse().unwrap(), 0));
    assert!(!is_proxyable_v6_group("ff02::1".parse().unwrap(), 0x05));
    assert!(!is_proxyable_v6_group("ff05::c".parse().unwrap(), 0x05)); // SSDP v6
    assert!(is_proxyable_v6_group("ff05::100".parse().unwrap(), 0x05));
    assert!(is_proxyable_v6_group("ff0e::100".parse().unwrap(), 0x0e));

    assert_eq!(parse_v6_scope("none"), 0);
    assert_eq!(parse_v6_scope("site"), 0x05);
    assert_eq!(parse_v6_scope("organization"), 0x08);
    assert_eq!(parse_v6_scope("global"), 0x0e);

    let args: Vec<String> = ["-u", "pon.45", "-d", "br-lan", "-d", "br-iptv", "-L2", "-q", "5", "-r", "9", "-6", "site"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let cfg = parse_omc_args(&args).unwrap();
    assert_eq!(cfg.up_name, "pon.45");
    assert_eq!(cfg.down_names, vec!["br-lan", "br-iptv"]);
    assert!(cfg.quickleave);
    assert!(cfg.force_igmpv2);
    assert_eq!(cfg.query_interval, 10); // clamped from 5
    assert_eq!(cfg.robustness, 7);      // clamped from 9
    assert_eq!(cfg.ipv6_min_scope, 0x05);

    assert_eq!(
        parse_omc_args(&["-u".to_string(), "pon.45".to_string()]).unwrap_err(),
        OmcCliError::MissingInterfaces
    );
    assert_eq!(
        parse_omc_args(&["-h".to_string()]).unwrap_err(),
        OmcCliError::Usage
    );
}

/* ==================== 3. msd RingBuffer, RTP, FCC, HTTP & RTSP Tests ==================== */

#[test]
fn test_msd_ring_buffer_bounded_wraparound_and_ts_align() {
    assert_eq!(round_pow2(1000), 65536);
    assert_eq!(round_pow2(2048 * 1024), 2048 * 1024);
    assert_eq!(round_pow2(3000 * 1024), 4096 * 1024);

    let mut ring = RingBuffer::new(65536);
    assert_eq!(ring.len(), 65536);

    // Advance near the end of ring so TS packets wrap across boundary
    let filler = vec![0xaa; 65500];
    ring.write_bytes(&filler);
    assert_eq!(ring.write_pos, 65500);

    // Write 17 garbage bytes + 2 MPEG-TS 188-byte packets starting with 0x47
    let mut stream = vec![0x11; 17];
    let mut ts1 = vec![0x22; 188];
    ts1[0] = 0x47;
    let mut ts2 = vec![0x33; 188];
    ts2[0] = 0x47;
    stream.extend_from_slice(&ts1);
    stream.extend_from_slice(&ts2);
    ring.write_bytes(&stream);
    assert_eq!(ring.len(), 65536); // Strictly bounded! Never grows!

    let mut rpos = 65500u64;
    ring.align_precache_ts(&mut rpos);
    assert_eq!(rpos, 65500 + 17);

    let (s1, s2) = ring.readable_slices(rpos, 376);
    assert_eq!(s1.len() + s2.len(), 376);
    let mut combined = Vec::new();
    combined.extend_from_slice(s1);
    combined.extend_from_slice(s2);
    assert_eq!(combined[0], 0x47);
    assert_eq!(combined[188], 0x47);

    // Oversized write (> ring_size) keeps trailing ring_size bytes without reallocating
    let huge = vec![0x5a; 100_000];
    ring.write_bytes(&huge);
    assert_eq!(ring.len(), 65536);
}

#[test]
fn test_msd_rtp_header_depacketizer() {
    // 1. Raw MPEG-TS (7 * 188 = 1316 bytes) -> header_len = 0, seq = None
    let mut ts = vec![0u8; 7 * 188];
    for i in 0..7 {
        ts[i * 188] = 0x47;
    }
    let r_ts = strip_rtp_payload(&ts);
    assert_eq!(r_ts.header_len, 0);
    assert_eq!(r_ts.seq, None);

    // 2. Standard 12-byte RTP v2 wrapping 188-byte TS payload
    let mut rtp = vec![0u8; 12 + 188];
    rtp[0] = 0x80; // V=2
    rtp[1] = 33;   // PT=MP2T
    rtp[2..4].copy_from_slice(&0x1234u16.to_be_bytes());
    rtp[12] = 0x47;
    let r_std = strip_rtp_payload(&rtp);
    assert_eq!(r_std.header_len, 12);
    assert_eq!(r_std.seq, Some(0x1234));

    // 3. RTP v2 with 2 CSRCs (8B) + 1-word extension (8B) + valid padding
    let mut rtp_ext = vec![0u8; 12 + 8 + 8 + 188 + 4];
    rtp_ext[0] = 0x80 | 0x20 | 0x10 | 0x02; // V=2, P=1, X=1, CC=2
    rtp_ext[2..4].copy_from_slice(&42u16.to_be_bytes());
    rtp_ext[20 + 2..20 + 4].copy_from_slice(&1u16.to_be_bytes()); // ext_words = 1 (4B payload)
    let end = rtp_ext.len() - 1;
    rtp_ext[end] = 4; // pad_len = 4
    let r_ext = strip_rtp_payload(&rtp_ext);
    assert_eq!(r_ext.header_len, 28);
    assert_eq!(r_ext.seq, Some(42));

    // 4. Malformed RTP (pad_len == 0 when P bit set) -> dropped (header_len == len)
    rtp_ext[end] = 0;
    let r_bad = strip_rtp_payload(&rtp_ext);
    assert_eq!(r_bad.header_len, rtp_ext.len());
    assert_eq!(r_bad.seq, None);
}

#[test]
fn test_msd_fcc_rtcp_and_http_rtsp_parsing() {
    let mcast = Ipv4Addr::new(239, 3, 1, 1);
    let req_pkt = encode_fcc_request(mcast, 8000, 32100);
    assert_eq!(req_pkt[0], 0x82);
    assert_eq!(req_pkt[1], 205);
    assert_eq!(req_pkt[3], 9);
    assert_eq!(&req_pkt[8..12], &[239, 3, 1, 1]);
    assert_eq!(u16::from_be_bytes([req_pkt[16], req_pkt[17]]), 32100);
    assert_eq!(u16::from_be_bytes([req_pkt[18], req_pkt[19]]), 8000);

    let term_pkt = encode_fcc_term(mcast, true, 0xabcd);
    assert_eq!(term_pkt[0], 0x85);
    assert_eq!(term_pkt[12], 0);
    assert_eq!(u16::from_be_bytes([term_pkt[14], term_pkt[15]]), 0xabcd);

    // 36-byte FMT=3 response (action=2 accept unicast burst)
    let mut r36 = [0u8; 36];
    r36[0] = 0x83;
    r36[1] = 205;
    r36[12] = 0; // result OK
    r36[13] = 2; // action accept
    r36[14..16].copy_from_slice(&8027u16.to_be_bytes());
    r36[16..18].copy_from_slice(&18000u16.to_be_bytes());
    r36[20..24].copy_from_slice(&[10, 255, 1, 10]);
    r36[24..28].copy_from_slice(&30u32.to_be_bytes());
    assert_eq!(
        parse_fcc_rtcp(&r36),
        Some(FccRtcpMsg::Response36 {
            result: 0,
            action: 2,
            sig_port: 8027,
            media_port: 18000,
            server_ip: Ipv4Addr::new(10, 255, 1, 10),
            valid_time: 30,
            speed: 0,
            speed_after_sync: 0,
        })
    );

    // FMT=4 Sync Notify
    let mut r4 = [0u8; 12];
    r4[0] = 0x84;
    r4[1] = 205;
    assert_eq!(parse_fcc_rtcp(&r4), Some(FccRtcpMsg::SyncNotify));

    // HTTP parsing & routing
    assert_eq!(parse_port_strict("4022"), Some(4022));
    assert_eq!(parse_port_strict("0"), None);
    assert_eq!(parse_port_strict("70000"), None);
    assert_eq!(
        parse_ip_port("@239.3.1.1:8000"),
        Some((Ipv4Addr::new(239, 3, 1, 1), 8000))
    );
    assert_eq!(extract_query_param("fcc=10.1.1.1:8027&token=abc", "token"), Some("abc"));

    let route1 = parse_http_request(
        "GET /rtp/239.3.1.1:8000?fcc=10.1.1.1:8027&r2h-token=sec HTTP/1.1\r\n\r\n",
        "sec",
        None,
        true,
    )
    .unwrap();
    assert_eq!(
        route1,
        HttpParsedRoute::Multicast {
            mcast_addr: Ipv4Addr::new(239, 3, 1, 1),
            mcast_port: 8000,
            fcc_addr: Some(Ipv4Addr::new(10, 1, 1, 1)),
            fcc_port: 8027,
            explicit_fcc_route: false,
            is_head: false,
        }
    );

    // Token mismatch -> 403
    let err403 = parse_http_request("GET /status.json HTTP/1.1\r\n\r\n", "sec", None, true).unwrap_err();
    assert_eq!(err403.code, 403);

    // Non-multicast IP -> 400
    let err400 = parse_http_request("GET /udp/192.168.1.1:8000 HTTP/1.1\r\n\r\n", "", None, true).unwrap_err();
    assert_eq!(err400.code, 400);

    // /fcc/<srv>/<mcast> route
    let route_fcc = parse_http_request(
        "GET /fcc/10.2.2.2:8027/239.4.5.6:9000 HTTP/1.1\r\n\r\n",
        "",
        None,
        true,
    )
    .unwrap();
    assert_eq!(
        route_fcc,
        HttpParsedRoute::Multicast {
            mcast_addr: Ipv4Addr::new(239, 4, 5, 6),
            mcast_port: 9000,
            fcc_addr: Some(Ipv4Addr::new(10, 2, 2, 2)),
            fcc_port: 8027,
            explicit_fcc_route: true,
            is_head: false,
        }
    );

    // RTSP URL, response, SDP a=control
    let rtsp_u = parse_rtsp_url("10.10.20.30/PLTV/88888888/224/3221225/10000100000000060000000000000001.smil?playseek=20260101").unwrap();
    assert_eq!(rtsp_u.host, "10.10.20.30");
    assert_eq!(rtsp_u.port, 554);
    assert!(rtsp_u.uri.starts_with("rtsp://10.10.20.30:554/PLTV/"));

    let raw_resp = b"RTSP/1.0 200 OK\r\nCSeq: 2\r\nSession: 12345678;timeout=60\r\nContent-Length: 24\r\n\r\nv=0\r\na=control:trackID=1";
    let parsed_r = parse_rtsp_response(raw_resp).unwrap();
    assert_eq!(parsed_r.status_code, 200);
    assert_eq!(parsed_r.session_id.as_deref(), Some("12345678"));
    let sdp = std::str::from_utf8(&raw_resp[parsed_r.header_len..parsed_r.total_len]).unwrap();
    assert_eq!(
        extract_sdp_control_uri(sdp, "rtsp://10.10.20.30:554/live?x=1").as_deref(),
        Some("rtsp://10.10.20.30:554/live/trackID=1")
    );

    // Epoll generation token round-trip
    let tok = ep_make_token(EpKind::HubFccRtp, 42, 0x123456789a);
    assert_eq!(ep_token_kind(tok), Some(EpKind::HubFccRtp));
    assert_eq!(ep_token_slot(tok), 42);
    assert_eq!(ep_token_gen(tok), 0x123456789a);

    // MSD CLI flags
    let msd_args: Vec<String> = ["-b", "192.168.1.1", "-p", "4022", "-m", "pon.45", "-g", "pon.43", "-R", "3000", "-P", "9999", "-D", "-N"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let mcfg = parse_msd_args(&msd_args).unwrap();
    assert_eq!(mcfg.bind_ip, "192.168.1.1");
    assert_eq!(mcfg.mcast_ifname, "pon.45");
    assert_eq!(mcfg.igmp_ifname, "pon.43");
    assert_eq!(mcfg.ring_bytes, 4096 * 1024);     // rounded up to pow2
    assert_eq!(mcfg.precache_bytes, 2048 * 1024); // capped at ring_bytes / 2
    assert!(mcfg.drop_slow);
    assert!(!mcfg.enable_fcc);
}

/* ==================== 4. zte-iptv-ctl Domain, MD5, Option60 & JSON Tests ==================== */

#[test]
fn test_ctl_rfc1321_md5_vectors() {
    assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(md5_hex(b"a"), "0cc175b9c0f1b6a831c399e269772661");
    assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
    assert_eq!(md5_hex(b"message digest"), "f96b697d7cb7938d525a2f31aaf161d0");
    assert_eq!(
        md5_hex(b"abcdefghijklmnopqrstuvwxyz"),
        "c3fcd3d76192e4007dfb496cca67e13b"
    );
}

#[test]
fn test_ctl_opt60_and_hex_normalization() {
    assert_eq!(ascii_to_hex("CTCIPTV"), "43544349505456");
    assert_eq!(
        normalize_hex_str("  0x3c:43:54:43-49 50:54:56  ").as_deref(),
        Some("43544349505456")
    );
    assert_eq!(normalize_hex_str("60:AABBCC").as_deref(), Some("aabbcc"));
    assert_eq!(normalize_hex_str("0x123"), None); // odd length rejected
    assert_eq!(normalize_hex_str("0xzzzz"), None);

    // TLV MD5 mode
    let cfg_tlv = Opt60Config {
        auth_type: "auth".to_string(),
        auth_algo: "tlv_md5".to_string(),
        auth_vendor: "CTC".to_string(),
        auth_user: "u1".to_string(),
        auth_pass: "p1".to_string(),
        ..Default::default()
    };
    let expected_md5 = md5_hex(b"u1p1");
    assert_eq!(
        build_option60_payload_hex(&cfg_tlv).unwrap(),
        Some(format!("435443010275310210{expected_md5}"))
    );

    // Template mode with {mac_raw} and {ts}
    let cfg_tpl = Opt60Config {
        auth_type: "auth".to_string(),
        auth_algo: "plain".to_string(),
        auth_vendor: "CTCIPTV".to_string(),
        auth_user: "user".to_string(),
        auth_pass: "pass".to_string(),
        auth_template: "{vendor}|{user}|{mac_raw}|{ts}".to_string(),
        eff_mac_upper: "AA:BB:CC:DD:EE:FF".to_string(),
        timestamp_sec: 1700000000,
        ..Default::default()
    };
    assert_eq!(
        build_option60_payload_hex(&cfg_tpl).unwrap(),
        Some(ascii_to_hex("CTCIPTV|user|aabbccddeeff|1700000000"))
    );

    assert_eq!(
        resolve_clientid_hex("", true, "AA:BB:CC:DD:EE:FF").as_deref(),
        Some("01aabbccddeeff")
    );
    assert_eq!(sanitize_reqopts("1, 3, 6, foo, 121"), "1 3 6 121");
    assert_eq!(format_dns_csv("202.96.128.86, 202.96.128.166"), "202.96.128.86,202.96.128.166");
}

#[test]
fn test_ctl_ports_validation_and_ipcalc() {
    assert!(is_candidate_lan_port("lan1"));
    assert!(is_candidate_lan_port("eth1"));
    assert!(!is_candidate_lan_port("br-lan"));
    assert!(!is_candidate_lan_port("pon"));
    assert!(!is_candidate_lan_port("pon.45"));
    assert!(!is_candidate_lan_port("wlan0"));
    assert!(!is_candidate_lan_port("lo"));

    let ordered = order_lan_ports(&[
        "lan4".into(),
        "eth2".into(),
        "lan1".into(),
        "lan4".into(),
        "lan2".into(),
    ]);
    assert_eq!(ordered, vec!["lan1", "lan2", "lan4", "eth2"]);

    // Preserve :t/:u VLAN suffixes across port merges
    let merged = merge_port_specs(
        &["lan1:u".into(), "lan2".into(), "pon.45".into()],
        &["lan3:t".into(), "lan1".into()],
    );
    assert_eq!(merged, vec!["lan1:u", "lan2", "lan3:t"]);
    let resolved = resolve_bridge_port_specs(
        &["lan1".into(), "lan3".into()],
        &["lan1:u".into()],
        &merged,
    );
    assert_eq!(resolved, vec!["lan1:u", "lan3:t"]);

    // Anti-lockout protection: cannot pull all ports from br-lan
    let pool = vec!["lan1".into(), "lan2".into()];
    assert!(plan_lan_port_partition("ipoe_bridge", false, "pon", &pool, &pool).is_err());

    // Pure bridge with 0 ports -> DisableNoPorts
    assert_eq!(
        plan_lan_port_partition("ipoe_bridge", false, "pon", &pool, &[]).unwrap(),
        PortPlanOutcome::DisableNoPorts
    );

    // ipoe_route with 0 ports -> auto-downgrade to ipoe_wan_only
    assert_eq!(
        plan_lan_port_partition("ipoe_route", false, "pon", &pool, &[]).unwrap(),
        PortPlanOutcome::Proceed {
            effective_mode: "ipoe_wan_only".into(),
            sel_ports: vec![],
            remain_ports: pool.clone(),
            downgraded_wan_only: true,
        }
    );

    // DSA reserved VID rejection (59..62)
    assert!(validate_vlan_id("60", &[59, 60, 61, 62], false).is_err());
    assert_eq!(validate_vlan_id("45", &[59, 60, 61, 62], false).unwrap(), 45);
    assert!(validate_vlan_id("0", &[], false).is_err());
    assert!(validate_vlan_id("4095", &[], false).is_err());

    // MAC validation
    assert!(validate_macaddr("AA:bb:CC:11:22:33"));
    assert!(!validate_macaddr("AA:bb:CC:11:22"));
    assert!(!validate_macaddr("GG:00:00:00:00:00"));

    // ipcalc_v4
    assert_eq!(
        ipcalc_v4("192.168.88.1", "255.255.255.0"),
        Some((Ipv4Addr::new(192, 168, 88, 0), 24))
    );
    assert_eq!(
        ipcalc_v4("10.254.253.2", "255.255.255.252"),
        Some((Ipv4Addr::new(10, 254, 253, 0), 30))
    );
    assert_eq!(ipcalc_v4("192.168.1.1", "255.0.255.0"), None);
    assert_eq!(parse_table_id(Some("108")), 108);
    assert_eq!(parse_table_id(Some("999")), 108);
    assert_eq!(parse_msd_port(Some("4022")), 4022);
    assert_eq!(parse_msd_port(Some("bad")), 4022);
}

#[test]
fn test_ctl_commands_ubus_and_json_helpers() {
    assert_eq!(
        parse_ctl_command(&["zte-iptv-ctl".into()]).unwrap(),
        CtlCommand::Status
    );
    assert_eq!(
        parse_ctl_command(&["/usr/sbin/zte-iptv-ctl".into(), "apply".into()]).unwrap(),
        CtlCommand::Apply
    );
    assert_eq!(
        parse_ctl_command(&["zte-iptv-ctl".into(), "stop".into()]).unwrap(),
        CtlCommand::Disable
    );
    assert_eq!(
        parse_ctl_command(&["zte-iptv-ctl".into(), "disable-all".into()]).unwrap(),
        CtlCommand::DisableAll
    );
    assert_eq!(
        parse_ctl_command(&["zte-iptv-ctl".into(), "preview-opt60".into()]).unwrap(),
        CtlCommand::PreviewOpt60
    );
    assert!(parse_ctl_command(&["zte-iptv-ctl".into(), "bogus".into()]).is_err());

    let ubus_sample = r#"{"up":true,"pending":false,"l3_device":"pon.45","uptime":321,"ipv4-address":[{"address":"10.12.34.56","mask":24}]}"#;
    let st = parse_ubus_wan_status(ubus_sample).unwrap();
    assert!(st.up);
    assert!(!st.pending);
    assert_eq!(st.device, "pon.45");
    assert_eq!(st.uptime, 321);
    assert_eq!(st.ipaddr, "10.12.34.56");
    assert_eq!(st.mask, "24");

    assert!(is_valid_json_object(ubus_sample));
    assert!(!is_valid_json_object("{broken"));
    assert!(!is_valid_json_object("{\"a\":1}{\"b\":2}"));

    assert_eq!(format_error_json("err \"quoted\"\nline"), r#"{"ok":false,"error":"err \"quoted\"\nline"}"#);
    assert_eq!(
        format_apply_json("applied", &["lan3".into()]),
        r#"{"ok":true,"action":"applied","restored_ports":["lan3"]}"#
    );
    assert_eq!(
        format_restored_json(&["lan3".into(), "lan4".into()]),
        r#"{"ok":true,"restored_ports":["lan3","lan4"]}"#
    );
    assert_eq!(
        format_preview_opt60_json("435443"),
        r#"{"ok":true,"opt60_hex":"435443"}"#
    );
}

#[test]
fn test_ctl_status_json_fixture_and_flock() {
    let _guard = ENV_LOCK.lock().unwrap();
    let root = std::env::temp_dir().join(format!(
        "zte_iptv_test_{}_{}",
        std::process::id(),
        zte_sys::libc_ffi::monotonic_ns()
    ));
    let _ = fs::remove_dir_all(&root);

    // Populate offline OpenWrt sysroot fixture
    fs::create_dir_all(root.join("etc/config")).unwrap();
    fs::create_dir_all(root.join("sys/class/net/lan1")).unwrap();
    fs::create_dir_all(root.join("sys/class/net/lan2")).unwrap();
    fs::create_dir_all(root.join("sys/class/net/lan3")).unwrap();
    fs::create_dir_all(root.join("sys/class/net/pon")).unwrap();
    fs::create_dir_all(root.join("sys/class/net/br-iptv/bridge")).unwrap();
    fs::create_dir_all(root.join("sys/class/net/br-iptv/brif/pon.45")).unwrap();
    fs::create_dir_all(root.join("sys/class/net/br-iptv/brif/lan3")).unwrap();
    fs::create_dir_all(root.join("sys/bus/mdio_bus/drivers/rtl8372n/mdio:0")).unwrap();
    fs::create_dir_all(root.join("var/run/zte-iptv")).unwrap();

    fs::write(
        root.join("etc/config/network"),
        "config device\n\
         \toption name 'br-lan'\n\
         \toption type 'bridge'\n\
         \tlist ports 'lan1'\n\
         \tlist ports 'lan2'\n\
         \n\
         config interface 'lan'\n\
         \toption device 'br-lan'\n\
         \toption ipaddr '192.168.1.1/24'\n\
         \n\
         config device 'zte_iptv_br'\n\
         \toption name 'br-iptv'\n\
         \toption type 'bridge'\n\
         \tlist ports 'pon.45'\n\
         \tlist ports 'lan3'\n",
    )
    .unwrap();

    fs::write(
        root.join("etc/config/zte_iptv"),
        "config iptv 'main'\n\
         \toption enabled '1'\n\
         \toption mode 'ipoe_bridge'\n\
         \toption vlan_id '45'\n\
         \toption mcast_vlan '85'\n\
         \toption bridge_igmp_snooping '0'\n\
         \toption bridge_router_ipoe '0'\n\
         \toption auth_type 'ascii'\n\
         \toption vendorid 'CTCIPTV'\n\
         \tlist _pulled_ports 'lan3'\n",
    )
    .unwrap();

    fs::write(
        root.join("etc/config/zte_omcproxy"),
        "config omcproxy 'main'\n\toption enabled '1'\n\toption uplink 'auto'\n\toption downlink 'lan'\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/config/zte_msd"),
        "config msd 'main'\n\toption enabled '1'\n\toption port '4022'\n\toption profile '4k_stable'\n",
    )
    .unwrap();

    fs::write(root.join("sys/class/net/lan1/operstate"), "up\n").unwrap();
    fs::write(root.join("sys/class/net/lan1/carrier"), "1\n").unwrap();
    fs::write(root.join("sys/class/net/lan1/speed"), "2500\n").unwrap();
    fs::write(root.join("sys/class/net/lan1/duplex"), "full\n").unwrap();
    fs::write(root.join("sys/class/net/br-iptv/operstate"), "up\n").unwrap();
    fs::write(root.join("sys/class/net/br-iptv/carrier"), "1\n").unwrap();
    fs::write(root.join("sys/class/net/br-iptv/bridge/multicast_snooping"), "0\n").unwrap();
    fs::write(root.join("sys/class/net/br-iptv/bridge/multicast_querier"), "0\n").unwrap();

    std::env::set_var("ZTE_SYSROOT", &root);
    std::env::remove_var("ZTE_UCI_USE_CLI");

    let json = build_status_json();
    assert!(is_valid_json_object(&json), "Invalid JSON: {json}");
    assert!(json.contains(r#""ok":true"#));
    assert!(json.contains(r#""enabled":true"#));
    assert!(json.contains(r#""active":true"#));
    assert!(json.contains(r#""mode":"ipoe_bridge""#));
    assert!(json.contains(r#""bridge_igmp_snooping":false"#));
    assert!(json.contains(r#""reserved_vids":[59,60,61,62]"#));
    assert!(json.contains(r#""section":"@device[0]""#));
    assert!(json.contains(r#""current_ports":["lan1","lan2"]"#));
    assert!(json.contains(r#""pulled_ports":["lan3"]"#));
    assert!(json.contains(r#""igmp_snooping":0,"multicast_querier":0"#));
    assert!(json.contains(r#""speed":2500,"duplex":"full""#));
    assert!(json.contains(r#""url_lan":"http://192.168.1.1:4022""#));

    // Verify shared /var/lock/zte-iptv.flock acquisition & release
    {
        let _lock = FlockGuard::acquire().expect("should acquire flock");
        assert!(root.join(LOCK_FILE.trim_start_matches('/')).exists());
    }
    // Can re-acquire immediately after drop
    {
        let _lock2 = FlockGuard::acquire().expect("should re-acquire flock after drop");
    }

    std::env::remove_var("ZTE_SYSROOT");
    let _ = fs::remove_dir_all(&root);
}

/* ==================== 5. Extended Protocol, CMSG, Status & Entry-Point Tests ==================== */

#[test]
fn test_net_ffi_cmsg_pktinfo_parsing() {
    use crate::net_ffi::{cmsg_align, parse_cmsg_ifindex, IPPROTO_IP};
    use zte_sys::libc_ffi::{cmsghdr, IPPROTO_IPV6, IPV6_PKTINFO, IP_PKTINFO};

    // Synthetic IPv4 IP_PKTINFO cmsg
    let mut cbuf4 = [0u8; 64];
    let cm4 = cmsghdr {
        cmsg_len: cmsg_len(std::mem::size_of::<in_pktinfo>()),
        cmsg_level: IPPROTO_IP,
        cmsg_type: IP_PKTINFO,
    };
    let pi4 = in_pktinfo {
        ipi_ifindex: 7,
        ..Default::default()
    };
    unsafe {
        std::ptr::write(cbuf4.as_mut_ptr().cast::<cmsghdr>(), cm4);
        let doff = cmsg_align(std::mem::size_of::<cmsghdr>());
        std::ptr::write_unaligned(cbuf4.as_mut_ptr().add(doff).cast::<in_pktinfo>(), pi4);
    }
    assert_eq!(
        parse_cmsg_ifindex(&cbuf4, cmsg_space(std::mem::size_of::<in_pktinfo>()), IPPROTO_IP, IP_PKTINFO),
        7
    );

    // Synthetic IPv6 IPV6_PKTINFO cmsg
    let mut cbuf6 = [0u8; 64];
    let cm6 = cmsghdr {
        cmsg_len: cmsg_len(std::mem::size_of::<in6_pktinfo>()),
        cmsg_level: IPPROTO_IPV6,
        cmsg_type: IPV6_PKTINFO,
    };
    let pi6 = in6_pktinfo {
        ipi6_ifindex: 12,
        ..Default::default()
    };
    unsafe {
        std::ptr::write(cbuf6.as_mut_ptr().cast::<cmsghdr>(), cm6);
        let doff = cmsg_align(std::mem::size_of::<cmsghdr>());
        std::ptr::write_unaligned(cbuf6.as_mut_ptr().add(doff).cast::<in6_pktinfo>(), pi6);
    }
    assert_eq!(
        parse_cmsg_ifindex(
            &cbuf6,
            cmsg_space(std::mem::size_of::<in6_pktinfo>()),
            IPPROTO_IPV6,
            IPV6_PKTINFO
        ),
        12
    );
}

#[test]
fn test_omcproxy_and_msd_status_json_rendering() {
    use crate::msd::http::{render_status_payload, ClientMode, HttpClient};
    use crate::msd::hub::ChannelHub;
    use crate::msd::proto::{FccState, MsdConfig};
    use crate::omcproxy::mroute::{DownlinkIface, OmcRuntime};
    use crate::omcproxy::proto::OmcConfig;

    // 1. omcproxy status JSON
    let mut ocfg = OmcConfig::default();
    ocfg.up_name = "pon.45".into();
    ocfg.down_names = vec!["br-lan".into()];
    ocfg.quickleave = true;
    ocfg.ipv6_min_scope = 0x05;
    ocfg.status_path.clear();

    let downs = vec![DownlinkIface {
        name: "br-lan".into(),
        ifindex: 5,
        vif4: 1,
        mif6: 1,
        addr4: Ipv4Addr::new(192, 168, 1, 1),
        addr6_ll: Some("fe80::1".parse().unwrap()),
    }];
    let mut ort = OmcRuntime::new(ocfg, 3, downs);
    ort.groups4[0].used = true;
    ort.groups4[0].grp = Ipv4Addr::new(239, 3, 1, 1);
    ort.groups4[0].down_mask = 1;
    ort.groups6[0].used = true;
    ort.groups6[0].grp = "ff0e::101".parse().unwrap();
    ort.groups6[0].down_mask = 1;
    ort.mfcs4[0].used = true;
    ort.mfcs4[0].src = Ipv4Addr::new(10, 1, 2, 3);
    ort.mfcs4[0].grp = Ipv4Addr::new(239, 3, 1, 1);

    let ojson = ort.render_status_json();
    assert!(is_valid_json_object(&ojson), "Bad omcproxy JSON: {ojson}");
    assert!(ojson.contains(r#""uplink":"pon.45""#));
    assert!(ojson.contains(r#""downlinks":["br-lan"]"#));
    assert!(ojson.contains(r#""igmp_version":3"#));
    assert!(ojson.contains(r#""quickleave":true"#));
    assert!(ojson.contains(r#""ipv6_enabled":true"#));
    assert!(ojson.contains(r#""group":"239.3.1.1""#));
    assert!(ojson.contains(r#""group":"ff0e::101""#));
    assert!(ojson.contains(r#""active_groups":2"#));
    assert!(ojson.contains(r#""active_routes":1"#));

    // 2. msd status JSON + HTML
    let mut mcfg = MsdConfig::default();
    mcfg.mcast_ifname = "pon.85".into();
    mcfg.igmp_ifname = "pon.45".into();
    mcfg.ucast_ifname = "pon.45".into();
    mcfg.bind_port = 4022;

    let mut hub = ChannelHub::new(0, Ipv4Addr::new(239, 3, 1, 1), 8000, None, 0, 65536);
    hub.fcc_st = FccState::McastActive;
    hub.bitrate_kbps = 12500;
    hub.total_bytes = 2_097_152;
    hub.attach_client(0);

    let mut cli = HttpClient::new(0, -1, Ipv4Addr::new(192, 168, 1, 50), 0, 1);
    cli.mode = ClientMode::HubStream;
    cli.req_label = "239.3.1.1:8000".into();
    cli.bytes_sent = 1_048_576;

    let hubs = vec![Some(hub)];
    let clients = vec![Some(cli)];
    let mjson = render_status_payload(&mcfg, 0, 1, &hubs, &clients, false);
    assert!(is_valid_json_object(&mjson), "Bad msd JSON: {mjson}");
    assert!(mjson.contains(r#""mcast_iface":"pon.85""#));
    assert!(mjson.contains(r#""igmp_iface":"pon.45""#));
    assert!(mjson.contains(r#""active_channels":1"#));
    assert!(mjson.contains(r#""active_clients":1"#));
    assert!(mjson.contains(r#""total_kbps":12500"#));
    assert!(mjson.contains(r#""group":"239.3.1.1:8000""#));
    assert!(mjson.contains(r#""ip":"192.168.1.50""#));

    let mhtml = render_status_payload(&mcfg, 0, 1, &hubs, &clients, true);
    assert!(mhtml.contains("<!doctype html>"));
    assert!(mhtml.contains("239.3.1.1:8000"));
    assert!(mhtml.contains("12.50 Mbps"));
}

#[test]
fn test_ctl_ipoe_route_lease_fixture_and_entrypoints() {
    let _guard = ENV_LOCK.lock().unwrap();
    let root = std::env::temp_dir().join(format!(
        "zte_iptv_route_test_{}_{}",
        std::process::id(),
        zte_sys::libc_ffi::monotonic_ns()
    ));
    let _ = fs::remove_dir_all(&root);

    fs::create_dir_all(root.join("etc/config")).unwrap();
    fs::create_dir_all(root.join("var/run/zte-iptv")).unwrap();
    fs::create_dir_all(root.join("sys/class/net/pon")).unwrap();

    fs::write(
        root.join("etc/config/network"),
        "config device\n\toption name 'br-lan'\n\tlist ports 'lan1'\n\tlist ports 'lan2'\n\
         config interface 'lan'\n\toption device 'br-lan'\n\toption ipaddr '192.168.1.1'\n\
         config interface 'zte_iptv_wan'\n\toption proto 'dhcp'\n\toption device 'pon.45'\n\
         \tlist sendopts '0x3c:43544349505456'\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/config/zte_iptv"),
        "config iptv 'main'\n\
         \toption enabled '1'\n\
         \toption mode 'ipoe_route'\n\
         \toption vlan_id '45'\n\
         \toption auth_type 'hex'\n\
         \toption opt60_hex '0x3c:43544349505456'\n\
         \toption lan_ipaddr '192.168.88.1'\n",
    )
    .unwrap();
    fs::write(
        root.join("var/run/zte-iptv/lease.env"),
        "l3_device=pon.45\nip=10.10.20.30\nmask=24\nrouter=10.10.20.1\ndns=202.96.128.86 202.96.128.166\nlease=43200\n",
    )
    .unwrap();
    fs::write(
        root.join("var/run/zte-iptv/opt121.routes"),
        "10.0.0.0/8 10.10.20.1\n172.16.0.0/12 10.10.20.1\n",
    )
    .unwrap();

    std::env::set_var("ZTE_SYSROOT", &root);
    std::env::remove_var("ZTE_UCI_USE_CLI");

    let json = build_status_json();
    assert!(is_valid_json_object(&json));
    assert!(json.contains(r#""mode":"ipoe_route""#));
    assert!(json.contains(r#""up":true"#));
    assert!(json.contains(r#""ipaddr":"10.10.20.30""#));
    assert!(json.contains(r#""gateway":"10.10.20.1""#));
    assert!(json.contains(r#""dns":["202.96.128.86","202.96.128.166"]"#));
    assert!(json.contains(r#""lease":43200"#));
    assert!(json.contains(r#""opt121_count":2"#));
    assert!(json.contains(r#""opt60_hex":"43544349505456""#));
    assert!(json.contains(r#""opt60_active_hex":"43544349505456""#));

    // Verify public applet entry points handle C-style argv[0] cleanly
    assert_eq!(
        crate::main_zte_iptv_ctl(&["zte-iptv-ctl".into(), "preview-opt60".into()]),
        0
    );
    assert_eq!(
        crate::main_zte_iptv_ctl(&["zte-iptv-ctl".into(), "status".into()]),
        0
    );
    assert_eq!(
        crate::main_zte_iptv_ctl(&["zte-iptv-ctl".into(), "invalid-cmd".into()]),
        1
    );
    assert_eq!(
        crate::main_zte_iptv_omcproxy(&["zte-iptv-omcproxy".into(), "-h".into()]),
        1
    );
    assert_eq!(
        crate::main_zte_iptv_msd(&["zte-iptv-msd".into(), "-h".into()]),
        1
    );

    std::env::remove_var("ZTE_SYSROOT");
    let _ = fs::remove_dir_all(&root);
}
