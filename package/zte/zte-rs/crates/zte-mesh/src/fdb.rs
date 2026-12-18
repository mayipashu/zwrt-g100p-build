// SPDX-License-Identifier: GPL-2.0-only
//! Cross-AP Kernel Bridge FDB (`br-lan` / `fttr0`) 3-Factor Stale STA Eviction Engine.
//!
//! Directly queries Linux `NETLINK_ROUTE` `RTM_GETNEIGH` (`AF_BRIDGE`) with zero external
//! binaries, matching the exact anti-spoofing 3-factor contract from `101-fttr-intelligent-roaming`:
//!   1. Factor 1 (Freshness): `remote_connected_age_ms < 15_000` and
//!      `remote_connected_age_ms + 500 < local_connected_age_ms`
//!   2. Factor 2 (Kernel FDB): MAC is learned on a non-local-WiFi bridge port (`lan1..5`/`fttr0`)
//!      AND NOT still present on any local AP Wi-Fi ifindex (prevents LAN UDP spoofing DoS)
//!   3. Factor 3 (Air Silence): local STA `inactive_ms >= fdb_evict_inactive_ms` (default 200 ms)

use crate::roam::{RoamEngine, RoamEvent, RoamReason, NO_SIGNAL};
use std::collections::HashSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FdbEntry {
    pub mac: [u8; 6],
    pub ifindex: i32,
    pub flags: u8,
    pub state: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FdbEvictVerdict {
    EvictSilent {
        moved_to_ifindex: i32,
    },
    IgnoredDisabled,
    IgnoredStaleBroadcast,
    DeniedStillOnLocalWifi,
    DeniedStillActive {
        inactive_ms: u32,
    },
}

/// Bridge FDB query abstraction (implemented by real Linux `NETLINK_ROUTE` + in-memory test table).
pub trait FdbSource {
    fn query_bridge_fdb(&self) -> Vec<FdbEntry>;
}

/// Pure-memory FDB table for deterministic offline unit testing & CLI dry-run simulation.
#[derive(Clone, Debug, Default)]
pub struct InMemoryFdb {
    pub entries: Vec<FdbEntry>,
}

impl FdbSource for InMemoryFdb {
    fn query_bridge_fdb(&self) -> Vec<FdbEntry> {
        self.entries.clone()
    }
}

// Linux bridge neighbour constants (linux/rtnetlink.h & linux/neighbour.h)
pub const NTF_SELF: u8 = 0x02;
pub const NUD_FAILED: u16 = 0x20;
pub const NUD_NOARP: u16 = 0x40;
pub const NUD_PERMANENT: u16 = 0x80;

/// Checks whether `mac` has definitively migrated off every local AP Wi-Fi ifindex in `entries`.
pub fn fdb_moved_off_local_wifi(
    entries: &[FdbEntry],
    mac: &[u8; 6],
    local_ap_ifindexes: &HashSet<i32>,
) -> Option<i32> {
    let mut on_local_wifi = false;
    let mut moved_ifindex: Option<i32> = None;

    for e in entries {
        if e.ifindex <= 0 || &e.mac != mac {
            continue;
        }
        if (e.flags & NTF_SELF) != 0 {
            continue;
        }
        if (e.state & (NUD_FAILED | NUD_NOARP | NUD_PERMANENT)) != 0 {
            continue;
        }
        if local_ap_ifindexes.contains(&e.ifindex) {
            on_local_wifi = true;
        } else {
            moved_ifindex = Some(e.ifindex);
        }
    }

    if !on_local_wifi {
        moved_ifindex
    } else {
        None
    }
}

/// Evaluates the full 3-factor stale STA eviction policy and updates `RoamEngine` counters/events.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_fdb_eviction<F: FdbSource>(
    engine: &mut RoamEngine,
    fdb: &F,
    sta_mac: [u8; 6],
    local_bssid: [u8; 6],
    remote_bssid: [u8; 6],
    local_ap_ifindexes: &HashSet<i32>,
    local_connected_age_ms: u32,
    remote_connected_age_ms: u32,
    local_inactive_ms: u32,
    local_rssi: i16,
    now_ms: u64,
) -> FdbEvictVerdict {
    if !engine.cfg.fdb_evict_enabled {
        return FdbEvictVerdict::IgnoredDisabled;
    }

    // Factor 1: remote association must be recent (< 15s) and strictly newer than local (+500ms margin)
    if remote_connected_age_ms >= 15_000
        || (remote_connected_age_ms as u64).saturating_add(500) >= (local_connected_age_ms as u64)
    {
        return FdbEvictVerdict::IgnoredStaleBroadcast;
    }

    // Factor 2: kernel bridge FDB must confirm MAC moved off local Wi-Fi onto lan*/fttr0
    let entries = fdb.query_bridge_fdb();
    let Some(moved_ifindex) = fdb_moved_off_local_wifi(&entries, &sta_mac, local_ap_ifindexes) else {
        engine.counters.fdb_evict_denied_fdb =
            engine.counters.fdb_evict_denied_fdb.saturating_add(1);
        return FdbEvictVerdict::DeniedStillOnLocalWifi;
    };

    // Factor 3: local air inactivity check (>= fdb_evict_inactive_ms, default 200ms)
    if local_inactive_ms < engine.cfg.fdb_evict_inactive_ms {
        engine.counters.fdb_evict_denied_active =
            engine.counters.fdb_evict_denied_active.saturating_add(1);
        return FdbEvictVerdict::DeniedStillActive {
            inactive_ms: local_inactive_ms,
        };
    }

    // All 3 factors verified -> silent eviction (`del_client(reason=3, deauth=0, ban_time=0)`)
    let st = engine.sta_states.entry(sta_mac).or_default();
    st.fdb_evict_count = st.fdb_evict_count.saturating_add(1);
    st.btm_gentle_tries = 0;

    engine.counters.fdb_evict_ok = engine.counters.fdb_evict_ok.saturating_add(1);
    engine.record_event(RoamEvent {
        timestamp_ms: now_ms,
        sta: sta_mac,
        from_bssid: local_bssid,
        to_bssid: remote_bssid,
        reason: RoamReason::FdbEvict,
        cur_rssi: local_rssi,
        target_rssi: NO_SIGNAL,
        from_11k: false,
        disassoc_imminent: false,
        composite_score: 0,
    });

    FdbEvictVerdict::EvictSilent {
        moved_to_ifindex: moved_ifindex,
    }
}

/// Live Linux `NETLINK_ROUTE` `RTM_GETNEIGH` (`AF_BRIDGE`) FDB table reader.
#[derive(Clone, Copy, Debug, Default)]
pub struct KernelFdbSource;

#[cfg(target_os = "linux")]
impl FdbSource for KernelFdbSource {
    fn query_bridge_fdb(&self) -> Vec<FdbEntry> {
        query_kernel_bridge_fdb_linux()
    }
}

#[cfg(not(target_os = "linux"))]
impl FdbSource for KernelFdbSource {
    fn query_bridge_fdb(&self) -> Vec<FdbEntry> {
        Vec::new()
    }
}

/// Parses raw `RTM_NEWNEIGH` (`AF_BRIDGE`) netlink reply messages into `Vec<FdbEntry>`.
/// Separated as pure function so netlink framing/attribute parsing is unit-testable on any host.
pub fn parse_rtm_newneigh_buffer(buf: &[u8]) -> (Vec<FdbEntry>, bool) {
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;
    const RTM_NEWNEIGH: u16 = 28;
    const AF_BRIDGE: u8 = 7;
    const NDA_LLADDR: u16 = 2;
    const NLMSG_HDRLEN: usize = 16;
    const NDMSG_LEN: usize = 12;

    let mut out = Vec::new();
    let mut done = false;
    let mut off = 0usize;

    while off + NLMSG_HDRLEN <= buf.len() {
        let nlmsg_len = u32::from_ne_bytes([
            buf[off],
            buf[off + 1],
            buf[off + 2],
            buf[off + 3],
        ]) as usize;
        let nlmsg_type = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);

        if nlmsg_len < NLMSG_HDRLEN || off + nlmsg_len > buf.len() {
            break;
        }
        if nlmsg_type == NLMSG_DONE || nlmsg_type == NLMSG_ERROR {
            done = true;
            break;
        }

        if nlmsg_type == RTM_NEWNEIGH && nlmsg_len >= NLMSG_HDRLEN + NDMSG_LEN {
            let ndm = &buf[off + NLMSG_HDRLEN..off + nlmsg_len];
            let ndm_family = ndm[0];
            let ndm_ifindex = i32::from_ne_bytes([ndm[4], ndm[5], ndm[6], ndm[7]]);
            let ndm_state = u16::from_ne_bytes([ndm[8], ndm[9]]);
            let ndm_flags = ndm[10];

            if ndm_family == AF_BRIDGE && ndm_ifindex > 0 {
                let mut aoff = (NDMSG_LEN + 3) & !3;
                while aoff + 4 <= ndm.len() {
                    let rta_len = u16::from_ne_bytes([ndm[aoff], ndm[aoff + 1]]) as usize;
                    let rta_type = u16::from_ne_bytes([ndm[aoff + 2], ndm[aoff + 3]]);
                    if rta_len < 4 || aoff + rta_len > ndm.len() {
                        break;
                    }
                    if rta_type == NDA_LLADDR && rta_len == 4 + 6 {
                        let mut mac = [0u8; 6];
                        mac.copy_from_slice(&ndm[aoff + 4..aoff + 10]);
                        out.push(FdbEntry {
                            mac,
                            ifindex: ndm_ifindex,
                            flags: ndm_flags,
                            state: ndm_state,
                        });
                    }
                    aoff += (rta_len + 3) & !3;
                }
            }
        }

        off += (nlmsg_len + 3) & !3;
    }

    (out, done)
}

#[cfg(target_os = "linux")]
fn query_kernel_bridge_fdb_linux() -> Vec<FdbEntry> {
    use std::mem::size_of;
    use std::os::raw::{c_int, c_void};
    use zte_sys::libc_ffi::{
        self, sockaddr_in, timeval, AF_NETLINK, SOCK_CLOEXEC, SOCK_RAW, SOL_SOCKET, SO_RCVTIMEO,
        SO_SNDTIMEO,
    };

    const NETLINK_ROUTE: c_int = 0;
    const RTM_GETNEIGH: u16 = 30;
    const NLM_F_REQUEST: u16 = 0x0001;
    const NLM_F_DUMP: u16 = 0x0300;
    const AF_BRIDGE: u8 = 7;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct SockaddrNl {
        nl_family: u16,
        nl_pad: u16,
        nl_pid: u32,
        nl_groups: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct NlReq {
        nlmsg_len: u32,
        nlmsg_type: u16,
        nlmsg_flags: u16,
        nlmsg_seq: u32,
        nlmsg_pid: u32,
        ndm_family: u8,
        ndm_pad1: u8,
        ndm_pad2: u16,
        ndm_ifindex: i32,
        ndm_state: u16,
        ndm_flags: u8,
        ndm_type: u8,
    }

    let _ = size_of::<sockaddr_in>(); // keep import parity
    let fd = unsafe { libc_ffi::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE) };
    if fd < 0 {
        return Vec::new();
    }
    let _guard = libc_ffi::OwnedFd(fd);

    let tv = timeval {
        tv_sec: 0,
        tv_usec: 100_000,
    };
    unsafe {
        libc_ffi::setsockopt(
            fd,
            SOL_SOCKET,
            SO_RCVTIMEO,
            &tv as *const timeval as *const c_void,
            size_of::<timeval>() as u32,
        );
        libc_ffi::setsockopt(
            fd,
            SOL_SOCKET,
            SO_SNDTIMEO,
            &tv as *const timeval as *const c_void,
            size_of::<timeval>() as u32,
        );
    }

    let sa = SockaddrNl {
        nl_family: AF_NETLINK as u16,
        ..Default::default()
    };
    if unsafe {
        libc_ffi::bind(
            fd,
            &sa as *const SockaddrNl as *const c_void,
            size_of::<SockaddrNl>() as u32,
        )
    } < 0
    {
        return Vec::new();
    }

    let req = NlReq {
        nlmsg_len: size_of::<NlReq>() as u32,
        nlmsg_type: RTM_GETNEIGH,
        nlmsg_flags: NLM_F_REQUEST | NLM_F_DUMP,
        nlmsg_seq: 1,
        nlmsg_pid: 0,
        ndm_family: AF_BRIDGE,
        ..Default::default()
    };
    let sent = unsafe {
        libc_ffi::sendto(
            fd,
            &req as *const NlReq as *const c_void,
            size_of::<NlReq>(),
            0,
            std::ptr::null(),
            0,
        )
    };
    if sent != size_of::<NlReq>() as isize {
        return Vec::new();
    }

    let mut all = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = unsafe {
            libc_ffi::recvfrom(
                fd,
                buf.as_mut_ptr() as *mut c_void,
                buf.len(),
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if n <= 0 {
            break;
        }
        let (mut chunk, done) = parse_rtm_newneigh_buffer(&buf[..n as usize]);
        all.append(&mut chunk);
        if done {
            break;
        }
    }
    all
}
