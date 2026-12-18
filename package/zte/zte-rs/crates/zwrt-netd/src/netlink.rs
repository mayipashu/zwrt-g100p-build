// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust Linux RTNETLINK (`AF_NETLINK` / `NETLINK_ROUTE`) encoder/decoder
//! and socket `ioctl` helpers for `zwrt-netd` (zero external crates).

#![allow(dead_code)]

use std::ffi::CString;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::raw::{c_char, c_int, c_uint, c_ulong, c_void};
use zte_sys::libc_ffi::{
    bind, close, copy_str_to_buf, cstr_from_buf, if_nametoindex, ioctl, recvfrom, sendto,
    setsockopt, socket, socklen_t, AF_INET, AF_INET6, AF_NETLINK, EINTR, EINVAL, SOCK_CLOEXEC,
    SOCK_DGRAM, SOCK_RAW, SOL_SOCKET, SO_RCVBUF, SO_RCVTIMEO, SO_SNDBUF,
};

// Netlink protocol & message constants
pub const NETLINK_ROUTE: c_int = 0;

pub const NLMSG_NOOP: u16 = 1;
pub const NLMSG_ERROR: u16 = 2;
pub const NLMSG_DONE: u16 = 3;
pub const NLMSG_OVERRUN: u16 = 4;

pub const NLM_F_REQUEST: u16 = 0x0001;
pub const NLM_F_MULTI: u16 = 0x0002;
pub const NLM_F_ACK: u16 = 0x0004;
pub const NLM_F_ROOT: u16 = 0x0100;
pub const NLM_F_MATCH: u16 = 0x0200;
pub const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;
pub const NLM_F_REPLACE: u16 = 0x0100;
pub const NLM_F_EXCL: u16 = 0x0200;
pub const NLM_F_CREATE: u16 = 0x0400;
pub const NLM_F_APPEND: u16 = 0x0800;

// RTNETLINK message types
pub const RTM_NEWLINK: u16 = 16;
pub const RTM_DELLINK: u16 = 17;
pub const RTM_GETLINK: u16 = 18;
pub const RTM_SETLINK: u16 = 19;

pub const RTM_NEWADDR: u16 = 20;
pub const RTM_DELADDR: u16 = 21;
pub const RTM_GETADDR: u16 = 22;

pub const RTM_NEWROUTE: u16 = 24;
pub const RTM_DELROUTE: u16 = 25;
pub const RTM_GETROUTE: u16 = 26;

pub const RTM_NEWNEIGH: u16 = 28;
pub const RTM_DELNEIGH: u16 = 29;
pub const RTM_GETNEIGH: u16 = 30;

pub const RTM_NEWRULE: u16 = 32;
pub const RTM_DELRULE: u16 = 33;
pub const RTM_GETRULE: u16 = 34;

pub const AF_UNSPEC: u8 = 0;
pub const AF_BRIDGE: u8 = 7;

// Interface flags (linux/if.h)
pub const IFF_UP: u32 = 0x0001;
pub const IFF_BROADCAST: u32 = 0x0002;
pub const IFF_LOOPBACK: u32 = 0x0008;
pub const IFF_POINTOPOINT: u32 = 0x0010;
pub const IFF_RUNNING: u32 = 0x0040;
pub const IFF_NOARP: u32 = 0x0080;
pub const IFF_PROMISC: u32 = 0x0100;
pub const IFF_MULTICAST: u32 = 0x1000;
pub const IFF_LOWER_UP: u32 = 0x10000;

// NLA flags
pub const NLA_F_NESTED: u16 = 1 << 15;
pub const NLA_TYPE_MASK: u16 = !(NLA_F_NESTED | (1 << 14));

// IFLA attributes
pub const IFLA_ADDRESS: u16 = 1;
pub const IFLA_BROADCAST: u16 = 2;
pub const IFLA_IFNAME: u16 = 3;
pub const IFLA_MTU: u16 = 4;
pub const IFLA_LINK: u16 = 5;
pub const IFLA_MASTER: u16 = 10;
pub const IFLA_OPERSTATE: u16 = 16;
pub const IFLA_LINKINFO: u16 = 18;

pub const IFLA_INFO_KIND: u16 = 1;
pub const IFLA_INFO_DATA: u16 = 2;

pub const IFLA_VLAN_ID: u16 = 1;
pub const IFLA_BR_STP_STATE: u16 = 14;
pub const IFLA_BR_FORWARD_DELAY: u16 = 1;

// IFA attributes
pub const IFA_ADDRESS: u16 = 1;
pub const IFA_LOCAL: u16 = 2;
pub const IFA_LABEL: u16 = 3;
pub const IFA_BROADCAST: u16 = 4;

// Route attributes & constants
pub const RTA_DST: u16 = 1;
pub const RTA_SRC: u16 = 2;
pub const RTA_IIF: u16 = 3;
pub const RTA_OIF: u16 = 4;
pub const RTA_GATEWAY: u16 = 5;
pub const RTA_PRIORITY: u16 = 6;
pub const RTA_PREFSRC: u16 = 7;
pub const RTA_MULTIPATH: u16 = 9;
pub const RTA_TABLE: u16 = 15;
pub const RTA_MARK: u16 = 16;

pub const RT_TABLE_UNSPEC: u32 = 0;
pub const RT_TABLE_DEFAULT: u32 = 253;
pub const RT_TABLE_MAIN: u32 = 254;
pub const RT_TABLE_LOCAL: u32 = 255;

pub const RTPROT_KERNEL: u8 = 2;
pub const RTPROT_BOOT: u8 = 3;
pub const RTPROT_STATIC: u8 = 4;

pub const RT_SCOPE_UNIVERSE: u8 = 0;
pub const RT_SCOPE_SITE: u8 = 200;
pub const RT_SCOPE_LINK: u8 = 253;
pub const RT_SCOPE_HOST: u8 = 254;

pub const RTN_UNICAST: u8 = 1;
pub const FR_ACT_TO_TBL: u8 = 1;

// FIB rule attributes (linux/fib_rules.h)
pub const FRA_DST: u16 = 1;
pub const FRA_SRC: u16 = 2;
pub const FRA_IIFNAME: u16 = 3;
pub const FRA_PRIORITY: u16 = 6;
pub const FRA_FWMARK: u16 = 10;
pub const FRA_TABLE: u16 = 15;
pub const FRA_FWMASK: u16 = 16;
pub const FRA_OIFNAME: u16 = 17;

// Neighbor / FDB attributes (linux/neighbour.h)
pub const NDA_DST: u16 = 1;
pub const NDA_LLADDR: u16 = 2;
pub const NDA_VLAN: u16 = 5;
pub const NDA_MASTER: u16 = 9;

pub const NUD_INCOMPLETE: u16 = 0x01;
pub const NUD_REACHABLE: u16 = 0x02;
pub const NUD_STALE: u16 = 0x04;
pub const NUD_DELAY: u16 = 0x08;
pub const NUD_PROBE: u16 = 0x10;
pub const NUD_FAILED: u16 = 0x20;
pub const NUD_NOARP: u16 = 0x40;
pub const NUD_PERMANENT: u16 = 0x80;

// Socket ioctl numbers (linux/sockios.h)
pub const SIOCGIFFLAGS: c_ulong = 0x8913;
pub const SIOCSIFFLAGS: c_ulong = 0x8914;
pub const SIOCGIFMTU: c_ulong = 0x8921;
pub const SIOCSIFMTU: c_ulong = 0x8922;
pub const SIOCGIFHWADDR: c_ulong = 0x8927;
pub const SIOCGIFINDEX: c_ulong = 0x8933;
pub const SIOCBRADDIF: c_ulong = 0x89a2;
pub const SIOCBRDELIF: c_ulong = 0x89a3;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SockAddrNl {
    pub nl_family: u16,
    pub nl_pad: u16,
    pub nl_pid: u32,
    pub nl_groups: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct NlMsgHdr {
    pub nlmsg_len: u32,
    pub nlmsg_type: u16,
    pub nlmsg_flags: u16,
    pub nlmsg_seq: u32,
    pub nlmsg_pid: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct IfInfoMsg {
    pub ifi_family: u8,
    pub ifi_pad: u8,
    pub ifi_type: u16,
    pub ifi_index: i32,
    pub ifi_flags: u32,
    pub ifi_change: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct IfAddrMsg {
    pub ifa_family: u8,
    pub ifa_prefixlen: u8,
    pub ifa_flags: u8,
    pub ifa_scope: u8,
    pub ifa_index: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct RtMsg {
    pub rtm_family: u8,
    pub rtm_dst_len: u8,
    pub rtm_src_len: u8,
    pub rtm_tos: u8,
    pub rtm_table: u8,
    pub rtm_protocol: u8,
    pub rtm_scope: u8,
    pub rtm_type: u8,
    pub rtm_flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct FibRuleHdr {
    pub family: u8,
    pub dst_len: u8,
    pub src_len: u8,
    pub tos: u8,
    pub table: u8,
    pub res1: u8,
    pub res2: u8,
    pub action: u8,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct NdMsg {
    pub ndm_family: u8,
    pub ndm_pad1: u8,
    pub ndm_pad2: u16,
    pub ndm_ifindex: i32,
    pub ndm_state: u16,
    pub ndm_flags: u8,
    pub ndm_type: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub struct RtNexthop {
    pub rtnh_len: u16,
    pub rtnh_flags: u8,
    pub rtnh_hops: u8,
    pub rtnh_ifindex: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IfReqFlags {
    ifr_name: [u8; 16],
    ifr_flags: i16,
    _pad: [u8; 22],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IfReqInt {
    ifr_name: [u8; 16],
    ifr_val: c_int,
    _pad: [u8; 20],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct IfReqSockAddr {
    ifr_name: [u8; 16],
    sa_family: u16,
    sa_data: [u8; 14],
    _pad: [u8; 8],
}

#[inline]
pub const fn nlmsg_align(len: usize) -> usize {
    (len + 3) & !3
}

#[inline]
pub const fn nla_align(len: usize) -> usize {
    (len + 3) & !3
}

/// Safe aligned RTNETLINK message encoder with nested attribute support.
pub struct NlMsgBuilder {
    buf: Vec<u8>,
}

impl NlMsgBuilder {
    pub fn new(msg_type: u16, flags: u16, seq: u32) -> Self {
        let mut buf = Vec::with_capacity(128);
        buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_len patched on finish
        buf.extend_from_slice(&msg_type.to_ne_bytes());
        buf.extend_from_slice(&flags.to_ne_bytes());
        buf.extend_from_slice(&seq.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid = 0 (kernel assigns)
        Self { buf }
    }

    pub fn push_struct<T: Copy>(&mut self, val: &T) {
        let bytes = unsafe {
            std::slice::from_raw_parts(val as *const T as *const u8, std::mem::size_of::<T>())
        };
        self.buf.extend_from_slice(bytes);
        self.pad_to_4();
    }

    fn pad_to_4(&mut self) {
        let rem = self.buf.len() & 3;
        if rem != 0 {
            self.buf.resize(self.buf.len() + (4 - rem), 0);
        }
    }

    pub fn put_attr(&mut self, attr_type: u16, payload: &[u8]) {
        let len = (4 + payload.len()) as u16;
        self.buf.extend_from_slice(&len.to_ne_bytes());
        self.buf.extend_from_slice(&attr_type.to_ne_bytes());
        self.buf.extend_from_slice(payload);
        self.pad_to_4();
    }

    pub fn put_attr_u16(&mut self, attr_type: u16, val: u16) {
        self.put_attr(attr_type, &val.to_ne_bytes());
    }

    pub fn put_attr_u32(&mut self, attr_type: u16, val: u32) {
        self.put_attr(attr_type, &val.to_ne_bytes());
    }

    pub fn put_attr_i32(&mut self, attr_type: u16, val: i32) {
        self.put_attr(attr_type, &val.to_ne_bytes());
    }

    pub fn put_attr_str(&mut self, attr_type: u16, s: &str) {
        let mut bytes = Vec::with_capacity(s.len() + 1);
        bytes.extend_from_slice(s.as_bytes());
        bytes.push(0);
        self.put_attr(attr_type, &bytes);
    }

    pub fn begin_nested(&mut self, attr_type: u16) -> usize {
        let offset = self.buf.len();
        self.buf.extend_from_slice(&0u16.to_ne_bytes());
        self.buf
            .extend_from_slice(&(attr_type | NLA_F_NESTED).to_ne_bytes());
        offset
    }

    pub fn end_nested(&mut self, offset: usize) {
        let len = (self.buf.len() - offset) as u16;
        self.buf[offset..offset + 2].copy_from_slice(&len.to_ne_bytes());
        self.pad_to_4();
    }

    pub fn finish(mut self) -> Vec<u8> {
        self.pad_to_4();
        let total = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&total.to_ne_bytes());
        self.buf
    }
}

/// Iterator over aligned `nlattr` TLVs inside a byte slice.
pub struct NlAttrIter<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> NlAttrIter<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }
}

impl<'a> Iterator for NlAttrIter<'a> {
    type Item = (u16, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.offset + 4 > self.data.len() {
            return None;
        }
        let len = u16::from_ne_bytes([self.data[self.offset], self.data[self.offset + 1]]) as usize;
        let ty = u16::from_ne_bytes([self.data[self.offset + 2], self.data[self.offset + 3]]);
        if len < 4 || self.offset + len > self.data.len() {
            self.offset = self.data.len();
            return None;
        }
        let payload = &self.data[self.offset + 4..self.offset + len];
        let step = nla_align(len);
        self.offset = self.offset.saturating_add(step);
        Some((ty & NLA_TYPE_MASK, payload))
    }
}

/// Iterator over top-level Netlink messages in a receive buffer.
pub struct NlMsgIter<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> NlMsgIter<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }
}

impl<'a> Iterator for NlMsgIter<'a> {
    type Item = (NlMsgHdr, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.offset + 16 > self.data.len() {
            return None;
        }
        let s = &self.data[self.offset..];
        let hdr = NlMsgHdr {
            nlmsg_len: u32::from_ne_bytes([s[0], s[1], s[2], s[3]]),
            nlmsg_type: u16::from_ne_bytes([s[4], s[5]]),
            nlmsg_flags: u16::from_ne_bytes([s[6], s[7]]),
            nlmsg_seq: u32::from_ne_bytes([s[8], s[9], s[10], s[11]]),
            nlmsg_pid: u32::from_ne_bytes([s[12], s[13], s[14], s[15]]),
        };
        let len = hdr.nlmsg_len as usize;
        if len < 16 || self.offset + len > self.data.len() {
            self.offset = self.data.len();
            return None;
        }
        let payload = &self.data[self.offset + 16..self.offset + len];
        self.offset = self.offset.saturating_add(nlmsg_align(len));
        Some((hdr, payload))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkInfo {
    pub ifindex: i32,
    pub name: String,
    pub mtu: u32,
    pub flags: u32,
    pub up: bool,
    pub running: bool,
    pub lower_up: bool,
    pub mac: Option<[u8; 6]>,
    pub master_ifindex: Option<i32>,
    pub operstate: u8,
    pub kind: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IpAddrKind {
    V4(Ipv4Addr),
    V6(Ipv6Addr),
}

impl IpAddrKind {
    pub fn to_string_repr(&self) -> String {
        match self {
            IpAddrKind::V4(v4) => v4.to_string(),
            IpAddrKind::V6(v6) => v6.to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddrInfo {
    pub ifindex: u32,
    pub family: u8,
    pub prefix_len: u8,
    pub addr: IpAddrKind,
    pub label: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteInfo {
    pub family: u8,
    pub table: u32,
    pub dst_len: u8,
    pub protocol: u8,
    pub dst: Option<IpAddrKind>,
    pub gateway: Option<IpAddrKind>,
    pub oif: Option<u32>,
    pub priority: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NeighborInfo {
    pub ifindex: i32,
    pub family: u8,
    pub state: u16,
    pub dst: Option<IpAddrKind>,
    pub lladdr: Option<[u8; 6]>,
    pub vlan: Option<u16>,
    pub master: Option<i32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EcmpNextHop {
    pub gateway: Option<Ipv4Addr>,
    pub oif: u32,
    pub weight: u8, // 1..=255 (encoded as rtnh_hops = weight - 1)
}

pub fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(out)
}

// ============================================================================
// Pure RTNETLINK Message Builders (testable without root / kernel sockets)
// ============================================================================

pub fn build_create_bridge(seq: u32, name: &str, stp_enabled: bool) -> Vec<u8> {
    let mut b = NlMsgBuilder::new(
        RTM_NEWLINK,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        seq,
    );
    b.push_struct(&IfInfoMsg::default());
    b.put_attr_str(IFLA_IFNAME, name);
    let li = b.begin_nested(IFLA_LINKINFO);
    b.put_attr_str(IFLA_INFO_KIND, "bridge");
    let data = b.begin_nested(IFLA_INFO_DATA);
    b.put_attr_u32(IFLA_BR_STP_STATE, u32::from(stp_enabled));
    b.end_nested(data);
    b.end_nested(li);
    b.finish()
}

pub fn build_enslave_port(seq: u32, port_ifindex: i32, master_ifindex: i32) -> Vec<u8> {
    let mut b = NlMsgBuilder::new(RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
    b.push_struct(&IfInfoMsg {
        ifi_index: port_ifindex,
        ..Default::default()
    });
    b.put_attr_i32(IFLA_MASTER, master_ifindex);
    b.finish()
}

/// Build an `RTM_SETLINK` message with `IFLA_MASTER = 0` to detach `port_ifindex` from its bridge.
pub fn build_unslave_port(seq: u32, port_ifindex: i32) -> Vec<u8> {
    build_enslave_port(seq, port_ifindex, 0)
}

pub fn build_create_vlan(seq: u32, name: &str, parent_ifindex: i32, vlan_id: u16) -> Vec<u8> {
    let mut b = NlMsgBuilder::new(
        RTM_NEWLINK,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL,
        seq,
    );
    b.push_struct(&IfInfoMsg::default());
    b.put_attr_i32(IFLA_LINK, parent_ifindex);
    b.put_attr_str(IFLA_IFNAME, name);
    let li = b.begin_nested(IFLA_LINKINFO);
    b.put_attr_str(IFLA_INFO_KIND, "vlan");
    let data = b.begin_nested(IFLA_INFO_DATA);
    b.put_attr_u16(IFLA_VLAN_ID, vlan_id);
    b.end_nested(data);
    b.end_nested(li);
    b.finish()
}

pub fn build_del_link(seq: u32, ifindex: i32) -> Vec<u8> {
    let mut b = NlMsgBuilder::new(RTM_DELLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
    b.push_struct(&IfInfoMsg {
        ifi_index: ifindex,
        ..Default::default()
    });
    b.finish()
}

pub fn build_set_link(
    seq: u32,
    ifindex: i32,
    up: Option<bool>,
    mtu: Option<u32>,
    mac: Option<[u8; 6]>,
) -> Vec<u8> {
    let mut b = NlMsgBuilder::new(RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK, seq);
    let (ifi_flags, ifi_change) = match up {
        Some(true) => (IFF_UP, IFF_UP),
        Some(false) => (0, IFF_UP),
        None => (0, 0),
    };
    b.push_struct(&IfInfoMsg {
        ifi_index: ifindex,
        ifi_flags,
        ifi_change,
        ..Default::default()
    });
    if let Some(m) = mtu {
        b.put_attr_u32(IFLA_MTU, m);
    }
    if let Some(hw) = mac {
        b.put_attr(IFLA_ADDRESS, &hw);
    }
    b.finish()
}

pub fn build_addr_v4(
    seq: u32,
    add: bool,
    ifindex: u32,
    ip: Ipv4Addr,
    prefix_len: u8,
    broadcast: Option<Ipv4Addr>,
) -> Vec<u8> {
    let (mtype, flags) = if add {
        (RTM_NEWADDR, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE)
    } else {
        (RTM_DELADDR, NLM_F_REQUEST | NLM_F_ACK)
    };
    let mut b = NlMsgBuilder::new(mtype, flags, seq);
    b.push_struct(&IfAddrMsg {
        ifa_family: AF_INET as u8,
        ifa_prefixlen: prefix_len,
        ifa_flags: 0,
        ifa_scope: RT_SCOPE_UNIVERSE,
        ifa_index: ifindex,
    });
    let octets = ip.octets();
    b.put_attr(IFA_LOCAL, &octets);
    b.put_attr(IFA_ADDRESS, &octets);
    if let Some(bcast) = broadcast {
        b.put_attr(IFA_BROADCAST, &bcast.octets());
    }
    b.finish()
}

pub fn build_addr_v6(seq: u32, add: bool, ifindex: u32, ip: Ipv6Addr, prefix_len: u8) -> Vec<u8> {
    let (mtype, flags) = if add {
        (RTM_NEWADDR, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE)
    } else {
        (RTM_DELADDR, NLM_F_REQUEST | NLM_F_ACK)
    };
    let mut b = NlMsgBuilder::new(mtype, flags, seq);
    b.push_struct(&IfAddrMsg {
        ifa_family: AF_INET6 as u8,
        ifa_prefixlen: prefix_len,
        ifa_flags: 0,
        ifa_scope: RT_SCOPE_UNIVERSE,
        ifa_index: ifindex,
    });
    b.put_attr(IFA_LOCAL, &ip.octets());
    b.put_attr(IFA_ADDRESS, &ip.octets());
    b.finish()
}

#[allow(clippy::too_many_arguments)]
pub fn build_route_v4(
    seq: u32,
    add: bool,
    dst: Option<(Ipv4Addr, u8)>,
    gateway: Option<Ipv4Addr>,
    oif: Option<u32>,
    table: u32,
    metric: Option<u32>,
    prefsrc: Option<Ipv4Addr>,
) -> Vec<u8> {
    let (mtype, flags) = if add {
        (RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE)
    } else {
        (RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK)
    };
    let dst_len = dst.map(|(_, p)| p).unwrap_or(0);
    let rtm_table = if table <= 255 { table as u8 } else { 0 };
    let scope = if gateway.is_some() {
        RT_SCOPE_UNIVERSE
    } else {
        RT_SCOPE_LINK
    };
    let mut b = NlMsgBuilder::new(mtype, flags, seq);
    b.push_struct(&RtMsg {
        rtm_family: AF_INET as u8,
        rtm_dst_len: dst_len,
        rtm_src_len: 0,
        rtm_tos: 0,
        rtm_table,
        rtm_protocol: RTPROT_STATIC,
        rtm_scope: scope,
        rtm_type: RTN_UNICAST,
        rtm_flags: 0,
    });
    if let Some((ip, p)) = dst {
        if p > 0 {
            b.put_attr(RTA_DST, &ip.octets());
        }
    }
    if let Some(gw) = gateway {
        b.put_attr(RTA_GATEWAY, &gw.octets());
    }
    if let Some(idx) = oif {
        b.put_attr_u32(RTA_OIF, idx);
    }
    if let Some(m) = metric {
        b.put_attr_u32(RTA_PRIORITY, m);
    }
    if let Some(src) = prefsrc {
        b.put_attr(RTA_PREFSRC, &src.octets());
    }
    if table > 255 || table != RT_TABLE_MAIN {
        b.put_attr_u32(RTA_TABLE, table);
    }
    b.finish()
}

pub fn build_ecmp_default_route_v4(
    seq: u32,
    table: u32,
    metric: Option<u32>,
    nexthops: &[EcmpNextHop],
) -> Vec<u8> {
    let mut b = NlMsgBuilder::new(
        RTM_NEWROUTE,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        seq,
    );
    let rtm_table = if table <= 255 { table as u8 } else { 0 };
    b.push_struct(&RtMsg {
        rtm_family: AF_INET as u8,
        rtm_dst_len: 0,
        rtm_src_len: 0,
        rtm_tos: 0,
        rtm_table,
        rtm_protocol: RTPROT_STATIC,
        rtm_scope: RT_SCOPE_UNIVERSE,
        rtm_type: RTN_UNICAST,
        rtm_flags: 0,
    });
    if let Some(m) = metric {
        b.put_attr_u32(RTA_PRIORITY, m);
    }
    if table > 255 || table != RT_TABLE_MAIN {
        b.put_attr_u32(RTA_TABLE, table);
    }
    let mut mp = Vec::with_capacity(nexthops.len() * 16);
    for nh in nexthops {
        let start = mp.len();
        let nh_hdr = RtNexthop {
            rtnh_len: 0,
            rtnh_flags: 0,
            rtnh_hops: nh.weight.saturating_sub(1),
            rtnh_ifindex: nh.oif as i32,
        };
        let hdr_bytes = unsafe {
            std::slice::from_raw_parts(
                &nh_hdr as *const RtNexthop as *const u8,
                std::mem::size_of::<RtNexthop>(),
            )
        };
        mp.extend_from_slice(hdr_bytes);
        if let Some(gw) = nh.gateway {
            let attr_len: u16 = 8;
            mp.extend_from_slice(&attr_len.to_ne_bytes());
            mp.extend_from_slice(&RTA_GATEWAY.to_ne_bytes());
            mp.extend_from_slice(&gw.octets());
        }
        let rem = mp.len() & 3;
        if rem != 0 {
            mp.resize(mp.len() + (4 - rem), 0);
        }
        let total = (mp.len() - start) as u16;
        mp[start..start + 2].copy_from_slice(&total.to_ne_bytes());
    }
    b.put_attr(RTA_MULTIPATH, &mp);
    b.finish()
}

pub fn build_route_v6(
    seq: u32,
    add: bool,
    dst: Option<(Ipv6Addr, u8)>,
    gateway: Option<Ipv6Addr>,
    oif: Option<u32>,
    table: u32,
    metric: Option<u32>,
) -> Vec<u8> {
    let (mtype, flags) = if add {
        (RTM_NEWROUTE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE)
    } else {
        (RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK)
    };
    let dst_len = dst.map(|(_, p)| p).unwrap_or(0);
    let rtm_table = if table <= 255 { table as u8 } else { 0 };
    let mut b = NlMsgBuilder::new(mtype, flags, seq);
    b.push_struct(&RtMsg {
        rtm_family: AF_INET6 as u8,
        rtm_dst_len: dst_len,
        rtm_src_len: 0,
        rtm_tos: 0,
        rtm_table,
        rtm_protocol: RTPROT_STATIC,
        rtm_scope: RT_SCOPE_UNIVERSE,
        rtm_type: RTN_UNICAST,
        rtm_flags: 0,
    });
    if let Some((ip, p)) = dst {
        if p > 0 {
            b.put_attr(RTA_DST, &ip.octets());
        }
    }
    if let Some(gw) = gateway {
        b.put_attr(RTA_GATEWAY, &gw.octets());
    }
    if let Some(idx) = oif {
        b.put_attr_u32(RTA_OIF, idx);
    }
    if let Some(m) = metric {
        b.put_attr_u32(RTA_PRIORITY, m);
    }
    if table > 255 || table != RT_TABLE_MAIN {
        b.put_attr_u32(RTA_TABLE, table);
    }
    b.finish()
}

#[allow(clippy::too_many_arguments)]
pub fn build_rule_v4(
    seq: u32,
    add: bool,
    table: u32,
    priority: u32,
    src: Option<(Ipv4Addr, u8)>,
    fwmark: Option<u32>,
    fwmask: Option<u32>,
    iifname: Option<&str>,
    oifname: Option<&str>,
) -> Vec<u8> {
    let (mtype, flags) = if add {
        (RTM_NEWRULE, NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_EXCL)
    } else {
        (RTM_DELRULE, NLM_F_REQUEST | NLM_F_ACK)
    };
    let mut b = NlMsgBuilder::new(mtype, flags, seq);
    b.push_struct(&FibRuleHdr {
        family: AF_INET as u8,
        dst_len: 0,
        src_len: src.map(|(_, p)| p).unwrap_or(0),
        tos: 0,
        table: if table <= 255 { table as u8 } else { 0 },
        res1: 0,
        res2: 0,
        action: FR_ACT_TO_TBL,
        flags: 0,
    });
    b.put_attr_u32(FRA_PRIORITY, priority);
    b.put_attr_u32(FRA_TABLE, table);
    if let Some((ip, _)) = src {
        b.put_attr(FRA_SRC, &ip.octets());
    }
    if let Some(mark) = fwmark {
        b.put_attr_u32(FRA_FWMARK, mark);
    }
    if let Some(mask) = fwmask {
        b.put_attr_u32(FRA_FWMASK, mask);
    }
    if let Some(iif) = iifname {
        b.put_attr_str(FRA_IIFNAME, iif);
    }
    if let Some(oif) = oifname {
        b.put_attr_str(FRA_OIFNAME, oif);
    }
    b.finish()
}

pub fn build_dump_links(seq: u32) -> Vec<u8> {
    let mut b = NlMsgBuilder::new(RTM_GETLINK, NLM_F_REQUEST | NLM_F_DUMP, seq);
    b.push_struct(&IfInfoMsg {
        ifi_family: AF_UNSPEC,
        ..Default::default()
    });
    b.finish()
}

pub fn build_dump_addrs(seq: u32, family: u8) -> Vec<u8> {
    let mut b = NlMsgBuilder::new(RTM_GETADDR, NLM_F_REQUEST | NLM_F_DUMP, seq);
    b.push_struct(&IfAddrMsg {
        ifa_family: family,
        ..Default::default()
    });
    b.finish()
}

pub fn build_dump_routes(seq: u32, family: u8) -> Vec<u8> {
    let mut b = NlMsgBuilder::new(RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, seq);
    b.push_struct(&RtMsg {
        rtm_family: family,
        ..Default::default()
    });
    b.finish()
}

pub fn build_dump_neigh(seq: u32, family: u8) -> Vec<u8> {
    let mut b = NlMsgBuilder::new(RTM_GETNEIGH, NLM_F_REQUEST | NLM_F_DUMP, seq);
    b.push_struct(&NdMsg {
        ndm_family: family,
        ..Default::default()
    });
    b.finish()
}

// ============================================================================
// Pure RTNETLINK Parsers
// ============================================================================

pub fn parse_ack(buf: &[u8], expected_seq: u32) -> Result<bool, i32> {
    for (hdr, payload) in NlMsgIter::new(buf) {
        if hdr.nlmsg_seq != expected_seq && expected_seq != 0 {
            continue;
        }
        if hdr.nlmsg_type == NLMSG_ERROR && payload.len() >= 4 {
            let err = i32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
            if err == 0 {
                return Ok(true);
            }
            return Err(-err);
        }
        if hdr.nlmsg_type == NLMSG_DONE {
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn parse_links(buf: &[u8]) -> (Vec<LinkInfo>, bool) {
    let mut out = Vec::new();
    let mut done = false;
    for (hdr, payload) in NlMsgIter::new(buf) {
        if hdr.nlmsg_type == NLMSG_DONE {
            done = true;
            break;
        }
        if hdr.nlmsg_type != RTM_NEWLINK || payload.len() < std::mem::size_of::<IfInfoMsg>() {
            continue;
        }
        let ifi: IfInfoMsg =
            unsafe { std::ptr::read_unaligned(payload.as_ptr() as *const IfInfoMsg) };
        let attrs = &payload[std::mem::size_of::<IfInfoMsg>()..];
        let mut info = LinkInfo {
            ifindex: ifi.ifi_index,
            name: String::new(),
            mtu: 0,
            flags: ifi.ifi_flags,
            up: (ifi.ifi_flags & IFF_UP) != 0,
            running: (ifi.ifi_flags & IFF_RUNNING) != 0,
            lower_up: (ifi.ifi_flags & IFF_LOWER_UP) != 0,
            mac: None,
            master_ifindex: None,
            operstate: 0,
            kind: None,
        };
        for (ty, val) in NlAttrIter::new(attrs) {
            match ty {
                IFLA_IFNAME => info.name = cstr_from_buf(val).to_string(),
                IFLA_MTU if val.len() >= 4 => {
                    info.mtu = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
                }
                IFLA_ADDRESS if val.len() == 6 => {
                    let mut m = [0u8; 6];
                    m.copy_from_slice(val);
                    info.mac = Some(m);
                }
                IFLA_MASTER if val.len() >= 4 => {
                    info.master_ifindex = Some(i32::from_ne_bytes([val[0], val[1], val[2], val[3]]));
                }
                IFLA_OPERSTATE if !val.is_empty() => info.operstate = val[0],
                IFLA_LINKINFO => {
                    for (sub_ty, sub_val) in NlAttrIter::new(val) {
                        if sub_ty == IFLA_INFO_KIND {
                            info.kind = Some(cstr_from_buf(sub_val).to_string());
                        }
                    }
                }
                _ => {}
            }
        }
        if !info.name.is_empty() {
            out.push(info);
        }
    }
    (out, done)
}

pub fn parse_addrs(buf: &[u8]) -> (Vec<AddrInfo>, bool) {
    let mut out = Vec::new();
    let mut done = false;
    for (hdr, payload) in NlMsgIter::new(buf) {
        if hdr.nlmsg_type == NLMSG_DONE {
            done = true;
            break;
        }
        if hdr.nlmsg_type != RTM_NEWADDR || payload.len() < std::mem::size_of::<IfAddrMsg>() {
            continue;
        }
        let ifa: IfAddrMsg =
            unsafe { std::ptr::read_unaligned(payload.as_ptr() as *const IfAddrMsg) };
        let attrs = &payload[std::mem::size_of::<IfAddrMsg>()..];
        let mut local: Option<IpAddrKind> = None;
        let mut address: Option<IpAddrKind> = None;
        let mut label: Option<String> = None;
        for (ty, val) in NlAttrIter::new(attrs) {
            match ty {
                IFA_LOCAL => local = decode_ip(ifa.ifa_family, val),
                IFA_ADDRESS => address = decode_ip(ifa.ifa_family, val),
                IFA_LABEL => label = Some(cstr_from_buf(val).to_string()),
                _ => {}
            }
        }
        if let Some(addr) = local.or(address) {
            out.push(AddrInfo {
                ifindex: ifa.ifa_index,
                family: ifa.ifa_family,
                prefix_len: ifa.ifa_prefixlen,
                addr,
                label,
            });
        }
    }
    (out, done)
}

pub fn parse_routes(buf: &[u8]) -> (Vec<RouteInfo>, bool) {
    let mut out = Vec::new();
    let mut done = false;
    for (hdr, payload) in NlMsgIter::new(buf) {
        if hdr.nlmsg_type == NLMSG_DONE {
            done = true;
            break;
        }
        if hdr.nlmsg_type != RTM_NEWROUTE || payload.len() < std::mem::size_of::<RtMsg>() {
            continue;
        }
        let rtm: RtMsg = unsafe { std::ptr::read_unaligned(payload.as_ptr() as *const RtMsg) };
        let attrs = &payload[std::mem::size_of::<RtMsg>()..];
        let mut info = RouteInfo {
            family: rtm.rtm_family,
            table: rtm.rtm_table as u32,
            dst_len: rtm.rtm_dst_len,
            protocol: rtm.rtm_protocol,
            dst: None,
            gateway: None,
            oif: None,
            priority: None,
        };
        for (ty, val) in NlAttrIter::new(attrs) {
            match ty {
                RTA_DST => info.dst = decode_ip(rtm.rtm_family, val),
                RTA_GATEWAY => info.gateway = decode_ip(rtm.rtm_family, val),
                RTA_OIF if val.len() >= 4 => {
                    info.oif = Some(u32::from_ne_bytes([val[0], val[1], val[2], val[3]]));
                }
                RTA_PRIORITY if val.len() >= 4 => {
                    info.priority = Some(u32::from_ne_bytes([val[0], val[1], val[2], val[3]]));
                }
                RTA_TABLE if val.len() >= 4 => {
                    info.table = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
                }
                _ => {}
            }
        }
        out.push(info);
    }
    (out, done)
}

pub fn parse_neighbors(buf: &[u8]) -> (Vec<NeighborInfo>, bool) {
    let mut out = Vec::new();
    let mut done = false;
    for (hdr, payload) in NlMsgIter::new(buf) {
        if hdr.nlmsg_type == NLMSG_DONE {
            done = true;
            break;
        }
        if hdr.nlmsg_type != RTM_NEWNEIGH || payload.len() < std::mem::size_of::<NdMsg>() {
            continue;
        }
        let ndm: NdMsg = unsafe { std::ptr::read_unaligned(payload.as_ptr() as *const NdMsg) };
        let attrs = &payload[std::mem::size_of::<NdMsg>()..];
        let mut info = NeighborInfo {
            ifindex: ndm.ndm_ifindex,
            family: ndm.ndm_family,
            state: ndm.ndm_state,
            dst: None,
            lladdr: None,
            vlan: None,
            master: None,
        };
        for (ty, val) in NlAttrIter::new(attrs) {
            match ty {
                NDA_DST => info.dst = decode_ip(ndm.ndm_family, val),
                NDA_LLADDR if val.len() == 6 => {
                    let mut m = [0u8; 6];
                    m.copy_from_slice(val);
                    info.lladdr = Some(m);
                }
                NDA_VLAN if val.len() >= 2 => {
                    info.vlan = Some(u16::from_ne_bytes([val[0], val[1]]));
                }
                NDA_MASTER if val.len() >= 4 => {
                    info.master = Some(i32::from_ne_bytes([val[0], val[1], val[2], val[3]]));
                }
                _ => {}
            }
        }
        out.push(info);
    }
    (out, done)
}

fn decode_ip(family: u8, bytes: &[u8]) -> Option<IpAddrKind> {
    if family == AF_INET as u8 && bytes.len() == 4 {
        Some(IpAddrKind::V4(Ipv4Addr::new(
            bytes[0], bytes[1], bytes[2], bytes[3],
        )))
    } else if family == AF_INET6 as u8 && bytes.len() == 16 {
        let mut b = [0u8; 16];
        b.copy_from_slice(bytes);
        Some(IpAddrKind::V6(Ipv6Addr::from(b)))
    } else {
        None
    }
}

// ============================================================================
// Live RTNETLINK Socket Wrapper
// ============================================================================

pub struct RtNetlinkSocket {
    fd: c_int,
    seq: u32,
}

impl RtNetlinkSocket {
    pub fn open() -> io::Result<Self> {
        let fd = unsafe { socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let buf_sz: c_int = 256 * 1024;
        unsafe {
            setsockopt(
                fd,
                SOL_SOCKET,
                SO_RCVBUF,
                &buf_sz as *const c_int as *const c_void,
                std::mem::size_of::<c_int>() as socklen_t,
            );
            setsockopt(
                fd,
                SOL_SOCKET,
                SO_SNDBUF,
                &buf_sz as *const c_int as *const c_void,
                std::mem::size_of::<c_int>() as socklen_t,
            );
            let tv = zte_sys::libc_ffi::timeval {
                tv_sec: 2,
                tv_usec: 0,
            };
            setsockopt(
                fd,
                SOL_SOCKET,
                SO_RCVTIMEO,
                &tv as *const _ as *const c_void,
                std::mem::size_of::<zte_sys::libc_ffi::timeval>() as socklen_t,
            );
        }

        let sa = SockAddrNl {
            nl_family: AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0, // Let kernel auto-assign unique port ID (safe for concurrent sockets)
            nl_groups: 0,
        };
        let rc = unsafe {
            bind(
                fd,
                &sa as *const SockAddrNl as *const c_void,
                std::mem::size_of::<SockAddrNl>() as socklen_t,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            unsafe { close(fd) };
            return Err(err);
        }
        Ok(Self { fd, seq: 1 })
    }

    fn next_seq(&mut self) -> u32 {
        let s = self.seq;
        self.seq = self.seq.wrapping_add(1).max(1);
        s
    }

    fn send_msg(&self, msg: &[u8]) -> io::Result<()> {
        let dst = SockAddrNl {
            nl_family: AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: 0,
        };
        let n = unsafe {
            sendto(
                self.fd,
                msg.as_ptr() as *const c_void,
                msg.len(),
                0,
                &dst as *const SockAddrNl as *const c_void,
                std::mem::size_of::<SockAddrNl>() as socklen_t,
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn recv_chunk(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let n = unsafe {
                recvfrom(
                    self.fd,
                    buf.as_mut_ptr() as *mut c_void,
                    buf.len(),
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(EINTR) {
                    continue;
                }
                return Err(err);
            }
            return Ok(n as usize);
        }
    }

    pub fn send_and_ack(&self, msg: &[u8], expected_seq: u32) -> io::Result<()> {
        self.send_msg(msg)?;
        let mut buf = vec![0u8; 8192];
        loop {
            let n = self.recv_chunk(&mut buf)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "netlink socket closed",
                ));
            }
            match parse_ack(&buf[..n], expected_seq) {
                Ok(true) => return Ok(()),
                Ok(false) => continue,
                Err(errno) => return Err(io::Error::from_raw_os_error(errno)),
            }
        }
    }

    pub fn create_bridge(&mut self, name: &str, stp_enabled: bool) -> io::Result<()> {
        let seq = self.next_seq();
        let msg = build_create_bridge(seq, name, stp_enabled);
        match self.send_and_ack(&msg, seq) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(zte_sys::libc_ffi::EEXIST) => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub fn enslave_port(&mut self, port_ifindex: i32, master_ifindex: i32) -> io::Result<()> {
        let seq = self.next_seq();
        let msg = build_enslave_port(seq, port_ifindex, master_ifindex);
        self.send_and_ack(&msg, seq)
    }

    /// Detach `port_ifindex` from its current bridge/master via RTNETLINK `IFLA_MASTER = 0`.
    pub fn unslave_port(&mut self, port_ifindex: i32) -> io::Result<()> {
        let seq = self.next_seq();
        let msg = build_unslave_port(seq, port_ifindex);
        self.send_and_ack(&msg, seq)
    }

    pub fn create_vlan(&mut self, name: &str, parent_ifindex: i32, vlan_id: u16) -> io::Result<()> {
        let seq = self.next_seq();
        let msg = build_create_vlan(seq, name, parent_ifindex, vlan_id);
        match self.send_and_ack(&msg, seq) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(zte_sys::libc_ffi::EEXIST) => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub fn set_link(
        &mut self,
        ifindex: i32,
        up: Option<bool>,
        mtu: Option<u32>,
        mac: Option<[u8; 6]>,
    ) -> io::Result<()> {
        let seq = self.next_seq();
        let msg = build_set_link(seq, ifindex, up, mtu, mac);
        self.send_and_ack(&msg, seq)
    }

    pub fn add_addr_v4(
        &mut self,
        ifindex: u32,
        ip: Ipv4Addr,
        prefix_len: u8,
        broadcast: Option<Ipv4Addr>,
    ) -> io::Result<()> {
        let seq = self.next_seq();
        let msg = build_addr_v4(seq, true, ifindex, ip, prefix_len, broadcast);
        match self.send_and_ack(&msg, seq) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(zte_sys::libc_ffi::EEXIST) => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub fn add_addr_v6(&mut self, ifindex: u32, ip: Ipv6Addr, prefix_len: u8) -> io::Result<()> {
        let seq = self.next_seq();
        let msg = build_addr_v6(seq, true, ifindex, ip, prefix_len);
        match self.send_and_ack(&msg, seq) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(zte_sys::libc_ffi::EEXIST) => Ok(()),
            Err(e) => Err(e),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn replace_route_v4(
        &mut self,
        dst: Option<(Ipv4Addr, u8)>,
        gateway: Option<Ipv4Addr>,
        oif: Option<u32>,
        table: u32,
        metric: Option<u32>,
        prefsrc: Option<Ipv4Addr>,
    ) -> io::Result<()> {
        let seq = self.next_seq();
        let msg = build_route_v4(seq, true, dst, gateway, oif, table, metric, prefsrc);
        self.send_and_ack(&msg, seq)
    }

    pub fn replace_ecmp_default_v4(
        &mut self,
        table: u32,
        metric: Option<u32>,
        nexthops: &[EcmpNextHop],
    ) -> io::Result<()> {
        let seq = self.next_seq();
        let msg = build_ecmp_default_route_v4(seq, table, metric, nexthops);
        self.send_and_ack(&msg, seq)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_rule_v4(
        &mut self,
        table: u32,
        priority: u32,
        src: Option<(Ipv4Addr, u8)>,
        fwmark: Option<u32>,
        fwmask: Option<u32>,
        iifname: Option<&str>,
        oifname: Option<&str>,
    ) -> io::Result<()> {
        let seq = self.next_seq();
        let msg = build_rule_v4(seq, true, table, priority, src, fwmark, fwmask, iifname, oifname);
        match self.send_and_ack(&msg, seq) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(zte_sys::libc_ffi::EEXIST) => Ok(()),
            Err(e) => Err(e),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn del_rule_v4(
        &mut self,
        table: u32,
        priority: u32,
        src: Option<(Ipv4Addr, u8)>,
        fwmark: Option<u32>,
        fwmask: Option<u32>,
        iifname: Option<&str>,
        oifname: Option<&str>,
    ) -> io::Result<()> {
        let seq = self.next_seq();
        let msg = build_rule_v4(seq, false, table, priority, src, fwmark, fwmask, iifname, oifname);
        match self.send_and_ack(&msg, seq) {
            Ok(()) => Ok(()),
            Err(e) if e.raw_os_error() == Some(zte_sys::libc_ffi::ENOENT) => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub fn dump_links(&mut self) -> io::Result<Vec<LinkInfo>> {
        let seq = self.next_seq();
        self.send_msg(&build_dump_links(seq))?;
        let mut out = Vec::new();
        let mut buf = vec![0u8; 32768];
        loop {
            let n = self.recv_chunk(&mut buf)?;
            if n == 0 {
                break;
            }
            let (mut chunk, done) = parse_links(&buf[..n]);
            out.append(&mut chunk);
            if done {
                break;
            }
        }
        Ok(out)
    }

    pub fn dump_addrs(&mut self, family: u8) -> io::Result<Vec<AddrInfo>> {
        let seq = self.next_seq();
        self.send_msg(&build_dump_addrs(seq, family))?;
        let mut out = Vec::new();
        let mut buf = vec![0u8; 32768];
        loop {
            let n = self.recv_chunk(&mut buf)?;
            if n == 0 {
                break;
            }
            let (mut chunk, done) = parse_addrs(&buf[..n]);
            out.append(&mut chunk);
            if done {
                break;
            }
        }
        Ok(out)
    }

    pub fn dump_routes(&mut self, family: u8) -> io::Result<Vec<RouteInfo>> {
        let seq = self.next_seq();
        self.send_msg(&build_dump_routes(seq, family))?;
        let mut out = Vec::new();
        let mut buf = vec![0u8; 32768];
        loop {
            let n = self.recv_chunk(&mut buf)?;
            if n == 0 {
                break;
            }
            let (mut chunk, done) = parse_routes(&buf[..n]);
            out.append(&mut chunk);
            if done {
                break;
            }
        }
        Ok(out)
    }

    pub fn dump_neighbors(&mut self, family: u8) -> io::Result<Vec<NeighborInfo>> {
        let seq = self.next_seq();
        self.send_msg(&build_dump_neigh(seq, family))?;
        let mut out = Vec::new();
        let mut buf = vec![0u8; 32768];
        loop {
            let n = self.recv_chunk(&mut buf)?;
            if n == 0 {
                break;
            }
            let (mut chunk, done) = parse_neighbors(&buf[..n]);
            out.append(&mut chunk);
            if done {
                break;
            }
        }
        Ok(out)
    }

    pub fn dump_fdb(&mut self) -> io::Result<Vec<NeighborInfo>> {
        self.dump_neighbors(AF_BRIDGE)
    }
}

impl Drop for RtNetlinkSocket {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe { close(self.fd) };
        }
    }
}

// ============================================================================
// Socket ioctl helpers
// ============================================================================

fn open_inet_dgram() -> io::Result<c_int> {
    let fd = unsafe { socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(fd)
    }
}

pub fn ioctl_ifindex(ifname: &str) -> io::Result<u32> {
    let c = CString::new(ifname).map_err(|_| io::Error::from_raw_os_error(EINVAL))?;
    let idx = unsafe { if_nametoindex(c.as_ptr() as *const c_char) };
    if idx != 0 {
        return Ok(idx);
    }
    let fd = open_inet_dgram()?;
    let mut req = IfReqInt {
        ifr_name: [0; 16],
        ifr_val: 0,
        _pad: [0; 20],
    };
    copy_str_to_buf(&mut req.ifr_name, ifname);
    let rc = unsafe { ioctl(fd, SIOCGIFINDEX, &mut req as *mut _ as *mut c_void) };
    let err = io::Error::last_os_error();
    unsafe { close(fd) };
    if rc < 0 {
        Err(err)
    } else {
        Ok(req.ifr_val as c_uint)
    }
}

pub fn ioctl_get_flags(ifname: &str) -> io::Result<u32> {
    let fd = open_inet_dgram()?;
    let mut req = IfReqFlags {
        ifr_name: [0; 16],
        ifr_flags: 0,
        _pad: [0; 22],
    };
    copy_str_to_buf(&mut req.ifr_name, ifname);
    let rc = unsafe { ioctl(fd, SIOCGIFFLAGS, &mut req as *mut _ as *mut c_void) };
    let err = io::Error::last_os_error();
    unsafe { close(fd) };
    if rc < 0 {
        Err(err)
    } else {
        Ok((req.ifr_flags as u16) as u32)
    }
}

pub fn ioctl_set_flags(ifname: &str, flags: u32) -> io::Result<()> {
    let fd = open_inet_dgram()?;
    let mut req = IfReqFlags {
        ifr_name: [0; 16],
        ifr_flags: (flags & 0xffff) as i16,
        _pad: [0; 22],
    };
    copy_str_to_buf(&mut req.ifr_name, ifname);
    let rc = unsafe { ioctl(fd, SIOCSIFFLAGS, &mut req as *mut _ as *mut c_void) };
    let err = io::Error::last_os_error();
    unsafe { close(fd) };
    if rc < 0 {
        Err(err)
    } else {
        Ok(())
    }
}

pub fn ioctl_get_mtu(ifname: &str) -> io::Result<u32> {
    let fd = open_inet_dgram()?;
    let mut req = IfReqInt {
        ifr_name: [0; 16],
        ifr_val: 0,
        _pad: [0; 20],
    };
    copy_str_to_buf(&mut req.ifr_name, ifname);
    let rc = unsafe { ioctl(fd, SIOCGIFMTU, &mut req as *mut _ as *mut c_void) };
    let err = io::Error::last_os_error();
    unsafe { close(fd) };
    if rc < 0 {
        Err(err)
    } else {
        Ok(req.ifr_val.max(0) as u32)
    }
}

pub fn ioctl_set_mtu(ifname: &str, mtu: u32) -> io::Result<()> {
    let fd = open_inet_dgram()?;
    let mut req = IfReqInt {
        ifr_name: [0; 16],
        ifr_val: mtu as c_int,
        _pad: [0; 20],
    };
    copy_str_to_buf(&mut req.ifr_name, ifname);
    let rc = unsafe { ioctl(fd, SIOCSIFMTU, &mut req as *mut _ as *mut c_void) };
    let err = io::Error::last_os_error();
    unsafe { close(fd) };
    if rc < 0 {
        Err(err)
    } else {
        Ok(())
    }
}

pub fn ioctl_get_mac(ifname: &str) -> io::Result<[u8; 6]> {
    let fd = open_inet_dgram()?;
    let mut req = IfReqSockAddr {
        ifr_name: [0; 16],
        sa_family: 0,
        sa_data: [0; 14],
        _pad: [0; 8],
    };
    copy_str_to_buf(&mut req.ifr_name, ifname);
    let rc = unsafe { ioctl(fd, SIOCGIFHWADDR, &mut req as *mut _ as *mut c_void) };
    let err = io::Error::last_os_error();
    unsafe { close(fd) };
    if rc < 0 {
        Err(err)
    } else {
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&req.sa_data[..6]);
        Ok(mac)
    }
}

/// Remove `port` from `bridge` via legacy `SIOCBRDELIF` ioctl (fallback for RTNETLINK `IFLA_MASTER=0`).
pub fn ioctl_bridge_del_if(bridge: &str, port: &str) -> io::Result<()> {
    let port_idx = ioctl_ifindex(port)?;
    let fd = open_inet_dgram()?;
    let mut req = IfReqInt {
        ifr_name: [0; 16],
        ifr_val: port_idx as c_int,
        _pad: [0; 20],
    };
    copy_str_to_buf(&mut req.ifr_name, bridge);
    let rc = unsafe { ioctl(fd, SIOCBRDELIF, &mut req as *mut _ as *mut c_void) };
    let err = io::Error::last_os_error();
    unsafe { close(fd) };
    if rc < 0 {
        Err(err)
    } else {
        Ok(())
    }
}

/// Compute IPv4 broadcast address from IP and prefix length.
pub fn ipv4_broadcast(ip: Ipv4Addr, prefix_len: u8) -> Ipv4Addr {
    if prefix_len >= 32 {
        return ip;
    }
    let ip_u = u32::from(ip);
    let host_mask = if prefix_len == 0 {
        u32::MAX
    } else {
        u32::MAX >> prefix_len
    };
    Ipv4Addr::from(ip_u | host_mask)
}
