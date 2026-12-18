// SPDX-License-Identifier: GPL-2.0-only
//! `zte-pond` OMCI / EPON-OAM / SeqLock-SHM daemon (`main.c` parity).

#![allow(dead_code)]

pub mod ipc;

pub use ipc::main_zte_pondctl;

use crate::ctx::{
    load_uci_cfg_or_default, PondCtx, ZTE_POND_VERSION, ZTE_PON_SOCK_PATH,
};
use crate::omci_flow::{build_datapath, resolve_flows, scan_subif_hash};
use crate::omci_mib;
use crate::os_ffi::{
    close, ioctl_ptr, monotonic_ms, open_path, pipe, poll, pollfd, read, set_nonblock_cloexec,
    signal, sleep_us, unlink_path, write, EINTR, O_CLOEXEC, O_NONBLOCK, O_RDWR, O_WRONLY, POLLERR,
    POLLHUP, POLLIN, POLLNVAL, POLLOUT, POLLPRI, SIGHUP, SIGINT, SIGPIPE, SIGTERM, SIG_IGN,
};
use crate::pond::ipc::{
    ensure_ipc_server_alive, handle_ipc_accept, open_ipc_server, PondIpcClient,
    ZTE_IPC_MAX_CLIENTS,
};
use zte_pon_core::crypto::secure_zero;
use zte_pon_core::epon_oam;
use zte_pon_core::pon_shm::ShmEngine;
use zte_pon_core::types::{mode_is_epon, mode_to_str, parse_mac_str};
use zte_pon_core::uci_cfg::load_factory_info;
use std::fs;
use std::io;
use std::os::raw::{c_int, c_ulong, c_void};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use zte_sys::sysfs::resolve_path;
use zte_sys::uapi_pon::{
    zte_pon_config, zte_pon_datapath, zte_pon_epon_info, zte_pon_info, zte_pon_msk,
    ZTE_PON_CFG_F_REREGISTER, ZTE_PON_DEV_PATH, ZTE_PON_IOC_GET_EPON_INFO, ZTE_PON_IOC_GET_INFO,
    ZTE_PON_IOC_SET_AUTH_STATE, ZTE_PON_IOC_SET_CONFIG, ZTE_PON_IOC_SET_DATAPATH,
    ZTE_PON_IOC_SET_MSK, ZTE_PON_MODE_GPON, ZTE_PON_OMCI_MAX_PDU,
};
use zte_sys::uapi_shm::ZTE_PON_SHM_PATH;

static STOP_FLAG: AtomicBool = AtomicBool::new(false);
static RELOAD_FLAG: AtomicBool = AtomicBool::new(false);
static SIG_PIPE_WR: AtomicI32 = AtomicI32::new(-1);

extern "C" fn on_signal(sig: c_int) {
    let byte: u8 = if sig == SIGHUP {
        RELOAD_FLAG.store(true, Ordering::Relaxed);
        b'R'
    } else {
        STOP_FLAG.store(true, Ordering::Relaxed);
        b'S'
    };
    let wfd = SIG_PIPE_WR.load(Ordering::Relaxed);
    if wfd >= 0 {
        unsafe {
            let _ = write(wfd, &byte as *const u8 as *const c_void, 1);
        }
    }
}

fn load_local_mac(ctx: &mut PondCtx) {
    if ctx.cfg.pon_mac_set {
        ctx.local_mac = ctx.cfg.pon_mac_bytes;
        return;
    }
    let path = resolve_path(&format!("/sys/class/net/{}/address", ctx.cfg.netdev));
    if let Ok(line) = fs::read_to_string(path) {
        if let Some(m) = parse_mac_str(line.trim()) {
            ctx.local_mac = m;
            return;
        }
    }
    if !ctx.fac.mac.is_empty() {
        if let Some(m) = parse_mac_str(&ctx.fac.mac) {
            ctx.local_mac = m;
            return;
        }
    }
    ctx.local_mac = [0x02, 0x27, 0x91, 0x33, 0x00, 0x01];
}

fn log_cfg_warnings(ctx: &mut PondCtx) {
    if ctx.cfg.enh_psk_invalid {
        ctx.log_event(
            "security",
            "WARNING: invalid enh_sec_psk ignored (use 'sn_sn', 'zero', or 32-char hex); using sn_sn",
        );
    }
    if ctx.cfg.pon_mac_invalid {
        ctx.log_event(
            "config",
            "WARNING: invalid macaddr ignored (must be unicast XX:XX:XX:XX:XX:XX); using factory MAC",
        );
    }
}

fn shm_refresh(ctx: &mut PondCtx, shm: &mut Option<ShmEngine>, now_ms: u64, force: bool) {
    if let Some(ref mut eng) = shm {
        ctx.sync_rt_counts();
        eng.refresh(&ctx.rt, now_ms, force);
    }
}

fn push_auth_state_to_kernel(ctx: &mut PondCtx, shm: &mut Option<ShmEngine>) {
    if !ctx.auth_status_dirty || ctx.pon_fd < 0 {
        return;
    }
    ctx.auth_status_dirty = false;
    let mut st: u32 = if ctx.auth_status >= 0 {
        ctx.auth_status as u32
    } else {
        0xff
    };
    let _ = ioctl_ptr(ctx.pon_fd, ZTE_PON_IOC_SET_AUTH_STATE, &mut st);
    shm_refresh(ctx, shm, monotonic_ms(), true);
}

fn push_datapath_to_kernel(ctx: &mut PondCtx, shm: &mut Option<ShmEngine>) {
    if ctx.pon_fd < 0 {
        return;
    }

    if !mode_is_epon(ctx.cfg.pon_mode) {
        resolve_flows(ctx);
    }

    let mut dp = if ctx.channel_available {
        build_datapath(ctx)
    } else {
        zte_pon_datapath::default()
    };

    match ioctl_ptr(ctx.pon_fd, ZTE_PON_IOC_SET_DATAPATH, &mut dp) {
        Ok(_) => {
            if dp.service_ready != 0 {
                ctx.backend_state = String::from("ready");
            } else if ctx.channel_available {
                ctx.backend_state = String::from(if mode_is_epon(ctx.cfg.pon_mode) {
                    "oam_auth"
                } else {
                    "provisioning"
                });
            }
            ctx.log_event(
                "datapath",
                format!(
                    "Applied {} flow(s), service_ready={}",
                    dp.count, dp.service_ready
                ),
            );
        }
        Err(e) => {
            ctx.log_event(
                "datapath",
                format!(
                    "SET_DATAPATH failed (count={}, ready={}, errno={})",
                    dp.count,
                    dp.service_ready,
                    e.raw_os_error().unwrap_or(0)
                ),
            );
            return;
        }
    }
    ctx.datapath_dirty = false;
    shm_refresh(ctx, shm, monotonic_ms(), true);
}

fn write_sysfs_str(dir: &str, attr: &str, val: &str) {
    if dir.is_empty() || attr.is_empty() {
        return;
    }
    let path = format!("{dir}/{attr}");
    let Ok(fd) = open_path(&path, O_WRONLY | O_CLOEXEC, 0) else {
        return;
    };
    unsafe {
        let _ = write(fd, val.as_ptr() as *const c_void, val.len());
        close(fd);
    }
}

fn find_led_dir_suffix(suffix: &str) -> String {
    if suffix.is_empty() {
        return String::new();
    }
    let root = resolve_path("/sys/class/leds");
    let Ok(entries) = fs::read_dir(&root) else {
        return String::new();
    };
    for ent in entries.flatten() {
        let name = ent.file_name();
        let ns = name.to_string_lossy();
        if !ns.starts_with('.') && ns.len() > suffix.len() && ns.ends_with(suffix) {
            return ent.path().to_string_lossy().into_owned();
        }
    }
    String::new()
}

fn pon_leds_init(ctx: &mut PondCtx) {
    ctx.led_pon_dir = find_led_dir_suffix(":pon");
    ctx.led_los_dir = find_led_dir_suffix(":los");
    ctx.led_pon_mode = -1;
    ctx.led_los_mode = -1;
}

fn pon_leds_apply(ctx: &mut PondCtx, pon_mode: i8, los_mode: i8) {
    if !ctx.led_los_dir.is_empty() && los_mode != ctx.led_los_mode {
        write_sysfs_str(&ctx.led_los_dir, "trigger", "none");
        write_sysfs_str(
            &ctx.led_los_dir,
            "brightness",
            if los_mode != 0 { "1" } else { "0" },
        );
        ctx.led_los_mode = los_mode;
    }

    if !ctx.led_pon_dir.is_empty() && pon_mode != ctx.led_pon_mode {
        if pon_mode == 1 {
            write_sysfs_str(&ctx.led_pon_dir, "trigger", "timer");
            write_sysfs_str(&ctx.led_pon_dir, "delay_on", "250");
            write_sysfs_str(&ctx.led_pon_dir, "delay_off", "250");
        } else {
            write_sysfs_str(&ctx.led_pon_dir, "trigger", "none");
            write_sysfs_str(
                &ctx.led_pon_dir,
                "brightness",
                if pon_mode == 2 { "1" } else { "0" },
            );
        }
        ctx.led_pon_mode = pon_mode;
    }
}

fn try_open_oam_socket(ctx: &mut PondCtx, now_ms: u64) {
    if !ctx.cfg.enabled
        || !mode_is_epon(ctx.cfg.pon_mode)
        || ctx.oam_fd >= 0
        || now_ms < ctx.next_oam_open_ms
    {
        return;
    }
    if epon_oam::oam_open_socket(&mut ctx.rt).is_ok() {
        ctx.next_oam_open_ms = 0;
    } else {
        ctx.next_oam_open_ms = now_ms + 1000;
    }
}

fn maybe_reregister_epon_mac(ctx: &mut PondCtx, now_ms: u64) {
    if !ctx.cfg.enabled
        || ctx.pon_fd < 0
        || !mode_is_epon(ctx.cfg.pon_mode)
        || now_ms < ctx.next_epon_rereg_ms
    {
        return;
    }
    let mut info = zte_pon_info::default();
    if ioctl_ptr(ctx.pon_fd, ZTE_PON_IOC_GET_INFO, &mut info).is_err() {
        return;
    }
    if !mode_is_epon(info.pon_mode) || info.initialized == 0 || info.rx_los != 0 {
        return;
    }
    if info.onu_state >= 5 && info.state_seq != ctx.last_state_seq {
        ctx.epon_reg_mac = ctx.local_mac;
        ctx.epon_reg_mac_valid = true;
        return;
    }
    if info.onu_state >= 5 && ctx.epon_reg_mac_valid && ctx.epon_reg_mac == ctx.local_mac {
        return;
    }

    let mut rcfg = zte_pon_config {
        flags: ZTE_PON_CFG_F_REREGISTER,
        ..zte_pon_config::default()
    };
    if ioctl_ptr(ctx.pon_fd, ZTE_PON_IOC_SET_CONFIG, &mut rcfg).is_ok() {
        ctx.epon_reg_mac = ctx.local_mac;
        ctx.epon_reg_mac_valid = true;
        ctx.next_epon_rereg_ms = now_ms + 3000;
        ctx.log_event(
            "state",
            format!(
                "EPON MAC changed to {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} (state={}), triggered EMAC soft-reset re-registration",
                ctx.local_mac[0],
                ctx.local_mac[1],
                ctx.local_mac[2],
                ctx.local_mac[3],
                ctx.local_mac[4],
                ctx.local_mac[5],
                info.onu_state
            ),
        );
    }
}

fn reset_on_pon_mode_change(ctx: &mut PondCtx, new_mode: u8) {
    let now_epon = mode_is_epon(new_mode);
    let had_dp = ctx.service_ready || !ctx.flows.is_empty();

    if !ctx.cfg.omcc_ver_explicit {
        ctx.cfg.omcc_ver = if new_mode == ZTE_PON_MODE_GPON {
            0xa0
        } else {
            0xb0
        };
    }

    ctx.channel_available = false;
    ctx.service_ready = false;
    ctx.flows.clear();
    ctx.active_alloc_id = 0;
    ctx.active_gem_id = 0;
    ctx.auth_status = -1;
    ctx.auth_status_dirty = false;
    ctx.datapath_dirty = false;
    ctx.last_onu_state = 0;
    ctx.last_onu_id = 0;
    ctx.last_epon_cnt_valid = false;
    ctx.epon_o5_since_ms = 0;
    epon_oam::oam_reset_state(&mut ctx.rt);
    if had_dp && ctx.pon_fd >= 0 {
        let mut dp = zte_pon_datapath::default();
        let _ = ioctl_ptr(ctx.pon_fd, ZTE_PON_IOC_SET_DATAPATH, &mut dp);
    }
    if now_epon {
        ctx.mibs.clear();
        ctx.backend_state = String::from("waiting_link");
    } else {
        epon_oam::oam_close_socket(&mut ctx.rt);
        ctx.next_oam_open_ms = 0;
        omci_mib::mib_reset(ctx);
        ctx.backend_state = String::from("waiting_o5");
    }
}

const CARRIER_DEBOUNCE_MS: u64 = 3_000;
const CARRIER_RETRY_INTERVAL_MS: u64 = 5_000;
const CARRIER_WATCHDOG_MAX_RETRIES: u8 = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PonLinkState {
    is_up: bool,
    carrier: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CarrierAction {
    None,
    BringUp,
    ResyncDatapath,
}

#[derive(Debug, Default)]
struct CarrierWatchdog {
    unhealthy_since_ms: u64,
    last_action_ms: u64,
    retries: u8,
}

impl CarrierWatchdog {
    fn reset(&mut self) {
        self.unhealthy_since_ms = 0;
        self.last_action_ms = 0;
        self.retries = 0;
    }

    fn evaluate(
        &mut self,
        now_ms: u64,
        ready_online: bool,
        link_state: Option<PonLinkState>,
    ) -> CarrierAction {
        if !ready_online {
            self.reset();
            return CarrierAction::None;
        }
        let Some(st) = link_state else {
            return CarrierAction::None;
        };
        if st.is_up && st.carrier {
            self.reset();
            return CarrierAction::None;
        }
        if self.unhealthy_since_ms == 0 {
            self.unhealthy_since_ms = now_ms;
            return CarrierAction::None;
        }
        if now_ms.saturating_sub(self.unhealthy_since_ms) < CARRIER_DEBOUNCE_MS {
            return CarrierAction::None;
        }
        if self.retries >= CARRIER_WATCHDOG_MAX_RETRIES {
            return CarrierAction::None;
        }
        if self.last_action_ms != 0
            && now_ms.saturating_sub(self.last_action_ms) < CARRIER_RETRY_INTERVAL_MS
        {
            return CarrierAction::None;
        }
        self.retries = self.retries.saturating_add(1);
        self.last_action_ms = now_ms;
        if !st.is_up {
            CarrierAction::BringUp
        } else {
            CarrierAction::ResyncDatapath
        }
    }
}

fn read_pon_link_state(netdev: &str) -> Option<PonLinkState> {
    let base = resolve_path(&format!("/sys/class/net/{netdev}"));
    let flags_raw = fs::read_to_string(base.join("flags")).ok()?;
    let trimmed = flags_raw.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let flags = u32::from_str_radix(hex, 16).ok()?;
    let is_up = (flags & 0x1) != 0;
    let carrier = if is_up {
        fs::read_to_string(base.join("carrier"))
            .map(|s| s.trim() == "1")
            .unwrap_or(false)
    } else {
        false
    };
    Some(PonLinkState { is_up, carrier })
}

#[cfg(target_os = "linux")]
fn bring_pon_netdev_up(netdev: &str) -> Result<(), i32> {
    use crate::os_ffi::{socket, AF_INET, SOCK_DGRAM};
    const SIOCGIFFLAGS: c_ulong = 0x8913;
    const SIOCSIFFLAGS: c_ulong = 0x8914;
    const IFF_UP: i16 = 0x1;

    #[repr(C)]
    struct IfreqFlags {
        ifr_name: [u8; 16],
        ifr_flags: i16,
        _pad: [u8; 22],
    }

    let bytes = netdev.as_bytes();
    if bytes.is_empty() || bytes.len() >= 16 {
        return Err(22); // EINVAL
    }
    let sock = unsafe { socket(AF_INET, SOCK_DGRAM, 0) };
    if sock < 0 {
        return Err(io::Error::last_os_error().raw_os_error().unwrap_or(5));
    }
    let mut ifr = IfreqFlags {
        ifr_name: [0u8; 16],
        ifr_flags: 0,
        _pad: [0u8; 22],
    };
    ifr.ifr_name[..bytes.len()].copy_from_slice(bytes);
    let res = match ioctl_ptr(sock, SIOCGIFFLAGS, &mut ifr) {
        Err(e) => Err(e.raw_os_error().unwrap_or(5)),
        Ok(_) => {
            ifr.ifr_flags |= IFF_UP;
            ioctl_ptr(sock, SIOCSIFFLAGS, &mut ifr)
                .map(|_| ())
                .map_err(|e| e.raw_os_error().unwrap_or(5))
        }
    };
    unsafe {
        close(sock);
    }
    res
}

#[cfg(not(target_os = "linux"))]
fn bring_pon_netdev_up(_netdev: &str) -> Result<(), i32> {
    Ok(())
}

fn run_carrier_watchdog(
    ctx: &mut PondCtx,
    shm: &mut Option<ShmEngine>,
    carrier_wd: &mut CarrierWatchdog,
    ready_online: bool,
    now_ms: u64,
) {
    let dev = if ctx.cfg.netdev.is_empty() {
        "pon"
    } else {
        ctx.cfg.netdev.as_str()
    };
    let link_state = if ready_online {
        read_pon_link_state(dev)
    } else {
        None
    };
    match carrier_wd.evaluate(now_ms, ready_online, link_state) {
        CarrierAction::None => {}
        CarrierAction::BringUp => {
            let res = bring_pon_netdev_up(dev);
            ctx.log_event(
                "lifecycle",
                format!(
                    "PON carrier watchdog: {dev} admin-down while service_ready=1 (retry {}/{}), IFF_UP -> {:?}",
                    carrier_wd.retries, CARRIER_WATCHDOG_MAX_RETRIES, res
                ),
            );
        }
        CarrierAction::ResyncDatapath => {
            ctx.log_event(
                "lifecycle",
                format!(
                    "PON carrier watchdog: {dev} UP but carrier=0 while service_ready=1 (retry {}/{}), re-syncing datapath",
                    carrier_wd.retries, CARRIER_WATCHDOG_MAX_RETRIES
                ),
            );
            push_datapath_to_kernel(ctx, shm);
        }
    }
}

fn sync_kernel_state(
    ctx: &mut PondCtx,
    shm: &mut Option<ShmEngine>,
    carrier_wd: &mut CarrierWatchdog,
) {
    if ctx.pon_fd < 0 {
        return;
    }
    let mut info = zte_pon_info::default();
    if ioctl_ptr(ctx.pon_fd, ZTE_PON_IOC_GET_INFO, &mut info).is_err() {
        return;
    }

    /* Update OMCI ANI-G optical alarm_loss state */
    omci_mib::set_alarm_loss(ctx, info.rx_los != 0);

    let mut state_changed =
        ctx.last_state_seq != info.state_seq || ctx.last_onu_state != info.onu_state;
    ctx.last_state_seq = info.state_seq;

    if info.initialized != 0 && ctx.cfg.pon_mode != info.pon_mode {
        ctx.cfg.pon_mode = info.pon_mode;
        ctx.cfg.mode_str = mode_to_str(info.pon_mode).to_string();
        reset_on_pon_mode_change(ctx, info.pon_mode);
        let mstr = ctx.cfg.mode_str.clone();
        ctx.log_event("state", format!("Synced live kernel PON mode -> {mstr}"));
        state_changed = true;
    }

    let is_epon = mode_is_epon(info.pon_mode);
    if is_epon {
        let mpcp_up = info.initialized != 0 && info.rx_los == 0 && info.onu_state >= 5;
        let no_signal = info.rx_los != 0 || info.ds_synced == 0;

        let (pon_mode, los_mode) = if mpcp_up {
            (2, 0)
        } else if no_signal {
            (0, 1)
        } else {
            (if info.initialized != 0 { 1 } else { 0 }, 0)
        };
        pon_leds_apply(ctx, pon_mode, los_mode);

        if mpcp_up {
            let mut ei = zte_pon_epon_info::default();
            let mut fast_rereg = false;
            let prev_ack = ctx.last_epon_reg_ack;
            let prev_dereg = ctx.last_epon_dereg_cnt;

            if ioctl_ptr(ctx.pon_fd, ZTE_PON_IOC_GET_EPON_INFO, &mut ei).is_ok() {
                if ctx.last_onu_state >= 5
                    && ctx.last_epon_cnt_valid
                    && (ei.mpcp_tx_reg_ack != ctx.last_epon_reg_ack
                        || ei.mpcp_dereg_cnt != ctx.last_epon_dereg_cnt)
                {
                    fast_rereg = true;
                }
                ctx.last_epon_reg_ack = ei.mpcp_tx_reg_ack;
                ctx.last_epon_dereg_cnt = ei.mpcp_dereg_cnt;
                ctx.last_epon_cnt_valid = true;
            }
            if ctx.last_onu_state < 5 {
                load_local_mac(ctx);
                ctx.epon_reg_mac = ctx.local_mac;
                ctx.epon_reg_mac_valid = true;
                ctx.next_oam_open_ms = 0;
            }
            try_open_oam_socket(ctx, monotonic_ms());
            if ctx.last_onu_state < 5 {
                ctx.service_ready = false;
                ctx.flows.clear();
                epon_oam::oam_reset_state(&mut ctx.rt);
                ctx.epon_o5_since_ms = monotonic_ms();
                ctx.auth_status = -1;
                ctx.auth_status_dirty = false;
                ctx.backend_state = String::from("oam_discovery");
                ctx.log_event(
                    "state",
                    format!(
                        "EPON MPCP link up (llid_idx={}), awaiting OAM discovery",
                        info.onu_id
                    ),
                );
                state_changed = true;
            } else if fast_rereg {
                ctx.channel_available = false;
                ctx.service_ready = false;
                ctx.flows.clear();
                ctx.auth_status = -1;
                ctx.auth_status_dirty = false;
                epon_oam::oam_reset_state(&mut ctx.rt);
                ctx.epon_o5_since_ms = monotonic_ms();
                push_datapath_to_kernel(ctx, shm);
                ctx.backend_state = String::from("oam_discovery");
                let cur_ack = ctx.last_epon_reg_ack;
                let cur_dereg = ctx.last_epon_dereg_cnt;
                ctx.log_event(
                    "state",
                    format!(
                        "EPON fast MPCP re-registration (reg_ack={prev_ack}->{cur_ack}, dereg={prev_dereg}->{cur_dereg}), resetting OAM"
                    ),
                );
                state_changed = true;
            } else if ctx.service_ready && info.service_ready == 0 {
                ctx.datapath_dirty = true;
                ctx.datapath_due_ms = monotonic_ms();
                push_datapath_to_kernel(ctx, shm);
                state_changed = true;
            } else if ctx.backend_state.is_empty()
                || ctx.backend_state == "starting"
                || ctx.backend_state == "waiting_link"
            {
                ctx.backend_state = String::from("oam_discovery");
            }
        } else {
            ctx.epon_reg_mac_valid = false;
            ctx.last_epon_cnt_valid = false;
            ctx.epon_o5_since_ms = 0;
            if ctx.channel_available || ctx.last_onu_state >= 5 || ctx.oam_remote_seen {
                ctx.channel_available = false;
                ctx.service_ready = false;
                ctx.flows.clear();
                ctx.auth_status = -1;
                ctx.auth_status_dirty = false;
                epon_oam::oam_reset_state(&mut ctx.rt);
                push_datapath_to_kernel(ctx, shm);
                ctx.log_event("state", "EPON MPCP link down");
                state_changed = true;
            }
            ctx.backend_state = String::from("waiting_link");
        }
        ctx.last_onu_state = info.onu_state;
        ctx.last_onu_id = info.onu_id;
        let ready_online = mpcp_up && info.rx_los == 0 && ctx.service_ready && info.service_ready != 0;
        run_carrier_watchdog(ctx, shm, carrier_wd, ready_online, monotonic_ms());
        if state_changed {
            shm_refresh(ctx, shm, monotonic_ms(), true);
        }
        return;
    }

    let los_mode = if info.rx_los != 0 { 1 } else { 0 };
    let pon_mode = if info.onu_state == 5 {
        2
    } else if info.rx_los == 0 && (2..=4).contains(&info.onu_state) {
        1
    } else {
        0
    };
    pon_leds_apply(ctx, pon_mode, los_mode);

    if info.onu_state == 5 {
        if !ctx.channel_available || ctx.last_onu_id != info.onu_id {
            ctx.channel_available = true;
            ctx.last_onu_state = 5;
            ctx.last_onu_id = info.onu_id;
            ctx.auth_status = -1;
            ctx.auth_status_dirty = false;
            omci_mib::mib_reset(ctx);
            ctx.backend_state = String::from("provisioning");
            ctx.log_event(
                "state",
                format!(
                    "Entered O5 Operation (ONU-ID={}, EqD={})",
                    info.onu_id, info.eqd
                ),
            );
            state_changed = true;
        }
    } else {
        if ctx.channel_available || ctx.last_onu_state == 5 {
            ctx.channel_available = false;
            ctx.service_ready = false;
            ctx.flows.clear();
            ctx.active_alloc_id = 0;
            ctx.active_gem_id = 0;
            ctx.auth_status = -1;
            ctx.auth_status_dirty = false;
            omci_mib::mib_reset(ctx);
            ctx.backend_state = String::from("waiting_o5");
            push_datapath_to_kernel(ctx, shm);
            ctx.log_event("state", format!("Left O5 -> state O{}", info.onu_state));
            state_changed = true;
        } else if ctx.backend_state.is_empty() {
            ctx.backend_state = String::from("waiting_o5");
        }
        ctx.last_onu_state = info.onu_state;
        ctx.last_onu_id = info.onu_id;
    }

    let ready_online =
        info.onu_state == 5 && info.rx_los == 0 && ctx.service_ready && info.service_ready != 0;
    run_carrier_watchdog(ctx, shm, carrier_wd, ready_online, monotonic_ms());

    if state_changed {
        shm_refresh(ctx, shm, monotonic_ms(), true);
    }
}

fn drain_omci_channel(
    ctx: &mut PondCtx,
    shm: &mut Option<ShmEngine>,
    rx_buf: &mut [u8],
    tx_buf: &mut [u8],
) {
    if ctx.pon_fd < 0 {
        return;
    }

    loop {
        let n = unsafe { read(ctx.pon_fd, rx_buf.as_mut_ptr() as *mut c_void, rx_buf.len()) };
        if n < 0 {
            if io::Error::last_os_error().raw_os_error() == Some(EINTR) {
                continue;
            }
            break;
        }
        if n == 0 {
            break;
        }
        let rx_slice = &rx_buf[..n as usize];

        /* EPON Slow Protocol 0x8809 OAMPDUs share /dev/zte-pon RX ring with OMCI */
        if mode_is_epon(ctx.cfg.pon_mode) {
            epon_oam::oam_process_frame(&mut ctx.rt, rx_slice);
            push_auth_state_to_kernel(ctx, shm);
            continue;
        }

        if !ctx.channel_available {
            ctx.channel_available = true;
            ctx.last_onu_state = 5;
            ctx.backend_state = String::from("provisioning");
        }

        let rx_dev_id = if rx_slice.len() >= 4 && rx_slice[3] == 0x0b {
            0x0b
        } else {
            0x0a
        };

        if let Ok(tx_len) = omci_mib::handle_pdu(ctx, rx_slice, tx_buf) {
            if tx_len > 0 {
                if ctx.esc_pending_msk_push {
                    let mut msk_req = zte_pon_msk {
                        msk: ctx.esc_pending_msk,
                        ik_mode: ctx.cfg.omci_ik_mode,
                        reserved: [0; 3],
                    };
                    if let Err(e) = ioctl_ptr(ctx.pon_fd, ZTE_PON_IOC_SET_MSK, &mut msk_req) {
                        ctx.log_event(
                            "omci",
                            format!(
                                "SET_MSK ioctl failed (errno={})",
                                e.raw_os_error().unwrap_or(0)
                            ),
                        );
                    }
                    secure_zero(&mut msk_req.msk);
                    secure_zero(&mut ctx.esc_pending_msk);
                    ctx.esc_pending_msk_push = false;
                }

                if unsafe { write(ctx.pon_fd, tx_buf.as_ptr() as *const c_void, tx_len) } > 0 {
                    ctx.tx_messages += 1;
                }

                while !ctx.test_results.is_empty() {
                    let tr_len = omci_mib::pop_test_result_pdu(ctx, tx_buf);
                    if tr_len == 0 {
                        break;
                    }
                    if unsafe { write(ctx.pon_fd, tx_buf.as_ptr() as *const c_void, tr_len) } > 0 {
                        ctx.tx_messages += 1;
                    }
                }

                while !ctx.avcs.is_empty() {
                    let avc_len = omci_mib::pop_avc_pdu(ctx, rx_dev_id, tx_buf);
                    if avc_len == 0 {
                        break;
                    }
                    if unsafe { write(ctx.pon_fd, tx_buf.as_ptr() as *const c_void, avc_len) } > 0 {
                        ctx.tx_messages += 1;
                    }
                }
            }
        }

        push_auth_state_to_kernel(ctx, shm);
    }
}

fn reload_runtime_cfg(ctx: &mut PondCtx, shm: &mut Option<ShmEngine>, pon_cfg_path: &str) {
    let old_mode = ctx.cfg.pon_mode;
    let old_netdev = ctx.cfg.netdev.clone();
    let old_loid = ctx.cfg.loid.clone();
    let mut old_loid_passwd = ctx.cfg.loid_passwd.clone();
    let old_oam_profile = ctx.cfg.oam_profile.clone();
    let old_epon_auth_mode = ctx.cfg.epon_auth_mode.clone();
    let old_mac = ctx.local_mac;

    if let Ok(fac) = load_factory_info(false) {
        ctx.fac = fac;
    }
    let new_cfg = load_uci_cfg_or_default(
        Some(pon_cfg_path),
        Some("/etc/config/zte-pon"),
        Some(&ctx.fac),
    );
    crate::ctx::scrub_uci_secrets(&mut ctx.cfg);
    ctx.cfg = new_cfg;
    load_local_mac(ctx);

    let mode_changed = old_mode != ctx.cfg.pon_mode;
    if mode_changed {
        let nm = ctx.cfg.pon_mode;
        reset_on_pon_mode_change(ctx, nm);
    }

    let auth_cfg_changed = old_loid != ctx.cfg.loid
        || old_loid_passwd != ctx.cfg.loid_passwd
        || old_oam_profile != ctx.cfg.oam_profile
        || old_epon_auth_mode != ctx.cfg.epon_auth_mode;
    unsafe {
        secure_zero(old_loid_passwd.as_bytes_mut());
    }
    old_loid_passwd.clear();

    if !ctx.cfg.enabled || !mode_is_epon(ctx.cfg.pon_mode) || old_netdev != ctx.cfg.netdev {
        epon_oam::oam_close_socket(&mut ctx.rt);
        ctx.next_oam_open_ms = 0;
    }
    if ctx.cfg.enabled && mode_is_epon(ctx.cfg.pon_mode) {
        let mac_changed = old_mac != ctx.local_mac;
        if mac_changed {
            maybe_reregister_epon_mac(ctx, monotonic_ms());
        } else if auth_cfg_changed || ctx.auth_status >= 2 {
            ctx.auth_status = -1;
            ctx.auth_status_dirty = false;
            let mut rcfg = zte_pon_config {
                flags: ZTE_PON_CFG_F_REREGISTER,
                ..zte_pon_config::default()
            };
            if ctx.pon_fd >= 0 && ioctl_ptr(ctx.pon_fd, ZTE_PON_IOC_SET_CONFIG, &mut rcfg).is_ok() {
                ctx.next_epon_rereg_ms = monotonic_ms() + 3000;
                let am = ctx.cfg.epon_auth_mode.clone();
                let loid_st = if ctx.cfg.loid.is_empty() { "empty" } else { "set" };
                ctx.log_event(
                    "reload",
                    format!(
                        "EPON auth config updated (auth_mode={am}, loid={loid_st}), cancelled silence and triggered re-registration"
                    ),
                );
            }
        }
        if ctx.oam_fd < 0 {
            ctx.next_oam_open_ms = 0;
            try_open_oam_socket(ctx, monotonic_ms());
        }
    }

    if !mode_is_epon(ctx.cfg.pon_mode) {
        if !mode_changed {
            if !ctx.channel_available {
                omci_mib::mib_reset(ctx);
            } else {
                omci_mib::refresh_identity(ctx);
                ctx.datapath_dirty = true;
            }
        }
    } else {
        ctx.mibs.clear();
    }

    let summary = format!(
        "Reloaded config (mode={}, sn={}, mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, auth_mode={}, loid={})",
        ctx.cfg.mode_str,
        if ctx.cfg.sn.is_empty() { "-" } else { &ctx.cfg.sn },
        ctx.local_mac[0],
        ctx.local_mac[1],
        ctx.local_mac[2],
        ctx.local_mac[3],
        ctx.local_mac[4],
        ctx.local_mac[5],
        ctx.cfg.epon_auth_mode,
        if ctx.cfg.loid.is_empty() { "empty" } else { "set" }
    );
    ctx.log_event("reload", summary);
    log_cfg_warnings(ctx);
    shm_refresh(ctx, shm, monotonic_ms(), true);
}

/// Entrypoint for `zte-pond` daemon (and `zte-pondctl` / `--ctl` client; C-style `argv`).
pub fn main_zte_pond(args: &[String]) -> i32 {
    STOP_FLAG.store(false, Ordering::Relaxed);
    RELOAD_FLAG.store(false, Ordering::Relaxed);

    let prog = args
        .first()
        .map(|s| {
            Path::new(s)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(s.as_str())
        })
        .unwrap_or("zte-pond");

    if prog.contains("pondctl") || args.get(1).map(|s| s.as_str()) == Some("--ctl") {
        return main_zte_pondctl(args);
    }

    let mut pon_cfg_path = "/etc/config/pon";
    let mut dev_path = ZTE_PON_DEV_PATH;
    let mut sock_path = ZTE_PON_SOCK_PATH;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-c" | "--config" if i + 1 < args.len() => {
                i += 1;
                pon_cfg_path = args[i].as_str();
            }
            "-d" | "--dev" if i + 1 < args.len() => {
                i += 1;
                dev_path = args[i].as_str();
            }
            "-s" | "--sock" if i + 1 < args.len() => {
                i += 1;
                sock_path = args[i].as_str();
            }
            "-v" | "--version" => {
                println!("zte-pond {ZTE_POND_VERSION}");
                return 0;
            }
            _ => {}
        }
        i += 1;
    }

    /* Setup async-signal-safe self-pipe for instant poll() wakeup on SIGINT/SIGTERM/SIGHUP */
    let mut sig_fds = [-1 as c_int; 2];
    if unsafe { pipe(sig_fds.as_mut_ptr()) } == 0 {
        let _ = set_nonblock_cloexec(sig_fds[0]);
        let _ = set_nonblock_cloexec(sig_fds[1]);
        SIG_PIPE_WR.store(sig_fds[1], Ordering::Release);
    }
    unsafe {
        signal(SIGINT, on_signal as *const () as usize);
        signal(SIGTERM, on_signal as *const () as usize);
        signal(SIGHUP, on_signal as *const () as usize);
        signal(SIGPIPE, SIG_IGN);
    }

    let mut ctx = PondCtx::new_boxed();
    let mut ipc_clients: [PondIpcClient; ZTE_IPC_MAX_CLIENTS] = Default::default();
    let mut rx_buf = vec![0u8; ZTE_PON_OMCI_MAX_PDU + 16];
    let mut tx_buf = vec![0u8; ZTE_PON_OMCI_MAX_PDU + 16];

    if let Ok(fac) = load_factory_info(false) {
        ctx.fac = fac;
    }
    ctx.cfg = load_uci_cfg_or_default(
        Some(pon_cfg_path),
        Some("/etc/config/zte-pon"),
        Some(&ctx.fac),
    );
    load_local_mac(&mut ctx);
    pon_leds_init(&mut ctx);
    omci_mib::mib_reset(&mut ctx);
    epon_oam::oam_reset_state(&mut ctx.rt);
    ctx.subif_vlan_hash = scan_subif_hash(&ctx.cfg.netdev);
    ctx.backend_state = String::from(if ctx.cfg.enabled { "starting" } else { "disabled" });

    match open_ipc_server(sock_path) {
        Ok((fd, dev, ino)) => {
            ctx.sock_fd = fd;
            ctx.sock_dev = dev;
            ctx.sock_ino = ino;
        }
        Err(e) => {
            eprintln!("zte-pond: warning: IPC socket {sock_path} failed ({e})");
        }
    }
    ctx.next_sock_check_ms = monotonic_ms() + 2000;

    ctx.sync_rt_counts();
    let mut shm = match ShmEngine::init(&ctx.rt) {
        Ok(eng) => Some(eng),
        Err(_) => {
            eprintln!("zte-pond: warning: shm {ZTE_PON_SHM_PATH} unavailable");
            None
        }
    };

    let start_msg = format!(
        "zte-pond v{ZTE_POND_VERSION} started (mode={}, dev={dev_path}, shm={ZTE_PON_SHM_PATH})",
        ctx.cfg.mode_str
    );
    ctx.log_event("init", start_msg);
    log_cfg_warnings(&mut ctx);
    let mut carrier_wd = CarrierWatchdog::default();

    while !STOP_FLAG.load(Ordering::Relaxed) {
        let mut pfds = [pollfd::default(); 5 + ZTE_IPC_MAX_CLIENTS];
        let mut nfds = 0usize;
        let mut pon_slot: Option<usize> = None;
        let mut sock_slot: Option<usize> = None;
        let mut oam_slot: Option<usize> = None;
        let mut nl_slot: Option<usize> = None;
        let mut sig_slot: Option<usize> = None;
        let mut ipc_slots: [Option<usize>; ZTE_IPC_MAX_CLIENTS] = [None; ZTE_IPC_MAX_CLIENTS];
        let mut timeout_ms: i32 = 1000;

        if RELOAD_FLAG.swap(false, Ordering::Relaxed) {
            reload_runtime_cfg(&mut ctx, &mut shm, pon_cfg_path);
        }

        if ctx.cfg.enabled && ctx.pon_fd < 0 {
            if let Ok(fd) = open_path(dev_path, O_RDWR | O_NONBLOCK | O_CLOEXEC, 0) {
                ctx.pon_fd = fd;
                sync_kernel_state(&mut ctx, &mut shm, &mut carrier_wd);
                drain_omci_channel(&mut ctx, &mut shm, &mut rx_buf, &mut tx_buf);
                shm_refresh(&mut ctx, &mut shm, monotonic_ms(), true);
            }
        } else if !ctx.cfg.enabled && (ctx.pon_fd >= 0 || ctx.oam_fd >= 0) {
            if ctx.pon_fd >= 0 {
                unsafe {
                    close(ctx.pon_fd);
                }
                ctx.pon_fd = -1;
            }
            epon_oam::oam_close_socket(&mut ctx.rt);
            ctx.next_oam_open_ms = 0;
            ctx.channel_available = false;
            ctx.service_ready = false;
            pon_leds_apply(&mut ctx, 0, 0);
            ctx.backend_state = String::from("disabled");
            shm_refresh(&mut ctx, &mut shm, monotonic_ms(), true);
        }

        let now_ms = monotonic_ms();
        if ctx.cfg.enabled && mode_is_epon(ctx.cfg.pon_mode) {
            try_open_oam_socket(&mut ctx, now_ms);
        } else if ctx.oam_fd >= 0 {
            epon_oam::oam_close_socket(&mut ctx.rt);
        }
        ensure_ipc_server_alive(&mut ctx, sock_path, now_ms);

        if ctx.pon_fd >= 0 && now_ms >= ctx.next_led_poll_ms {
            ctx.next_led_poll_ms = now_ms + 1000;
            sync_kernel_state(&mut ctx, &mut shm, &mut carrier_wd);
        }
        if ctx.datapath_dirty {
            if now_ms >= ctx.datapath_due_ms {
                push_datapath_to_kernel(&mut ctx, &mut shm);
            } else {
                let rem = (ctx.datapath_due_ms - now_ms).min(timeout_ms as u64) as i32;
                if rem < timeout_ms {
                    timeout_ms = rem.max(1);
                }
            }
        }

        if ctx.channel_available
            && !mode_is_epon(ctx.cfg.pon_mode)
            && now_ms >= ctx.next_subif_poll_ms
        {
            let nh = scan_subif_hash(&ctx.cfg.netdev);
            ctx.next_subif_poll_ms = now_ms + 1000;
            if nh != ctx.subif_vlan_hash {
                ctx.subif_vlan_hash = nh;
                ctx.datapath_dirty = true;
                ctx.datapath_due_ms = now_ms + 50;
            }
        }

        if let Some(ref mut eng) = shm {
            let mut shm_due_ms = eng.next_due_ms(now_ms);
            if now_ms >= shm_due_ms {
                ctx.sync_rt_counts();
                eng.refresh(&ctx.rt, now_ms, false);
                shm_due_ms = eng.next_due_ms(now_ms);
            }
            if shm_due_ms > now_ms {
                let diff = shm_due_ms - now_ms;
                if diff < timeout_ms as u64 {
                    timeout_ms = diff.max(1) as i32;
                }
            }
        }

        if sig_fds[0] >= 0 {
            sig_slot = Some(nfds);
            pfds[nfds] = pollfd {
                fd: sig_fds[0],
                events: POLLIN,
                revents: 0,
            };
            nfds += 1;
        }
        if ctx.pon_fd >= 0 {
            pon_slot = Some(nfds);
            pfds[nfds] = pollfd {
                fd: ctx.pon_fd,
                events: POLLIN | POLLPRI,
                revents: 0,
            };
            nfds += 1;
        }
        if ctx.sock_fd >= 0 {
            sock_slot = Some(nfds);
            pfds[nfds] = pollfd {
                fd: ctx.sock_fd,
                events: POLLIN,
                revents: 0,
            };
            nfds += 1;
        }
        if ctx.oam_fd >= 0 {
            oam_slot = Some(nfds);
            pfds[nfds] = pollfd {
                fd: ctx.oam_fd,
                events: POLLIN,
                revents: 0,
            };
            nfds += 1;
        }
        if let Some(nl_fd) = shm.as_ref().map(|e| e.netlink_fd()).filter(|&fd| fd >= 0) {
            nl_slot = Some(nfds);
            pfds[nfds] = pollfd {
                fd: nl_fd,
                events: POLLIN,
                revents: 0,
            };
            nfds += 1;
        }
        for (ci, client) in ipc_clients.iter_mut().enumerate() {
            if client.fd < 0 {
                continue;
            }
            if now_ms >= client.deadline_ms {
                client.close_slot();
                continue;
            }
            ipc_slots[ci] = Some(nfds);
            pfds[nfds] = pollfd {
                fd: client.fd,
                events: if client.writing { POLLOUT } else { POLLIN },
                revents: 0,
            };
            nfds += 1;

            let rem = (client.deadline_ms - now_ms)
                .min(timeout_ms as u64)
                .max(1) as i32;
            if rem < timeout_ms {
                timeout_ms = rem;
            }
        }

        let prc = unsafe { poll(pfds.as_mut_ptr(), nfds as c_ulong, timeout_ms) };
        if prc < 0 {
            if io::Error::last_os_error().raw_os_error() == Some(EINTR) {
                continue;
            }
            sleep_us(100_000);
            continue;
        }

        if let Some(slot) = sig_slot {
            if (pfds[slot].revents & POLLIN) != 0 {
                let mut drain = [0u8; 32];
                while unsafe { read(sig_fds[0], drain.as_mut_ptr() as *mut c_void, drain.len()) } > 0 {}
            }
        }

        if let Some(slot) = pon_slot {
            let rev = pfds[slot].revents;
            if (rev & (POLLHUP | POLLERR | POLLNVAL)) != 0 {
                unsafe {
                    close(ctx.pon_fd);
                }
                ctx.pon_fd = -1;
                ctx.channel_available = false;
            } else {
                if (rev & POLLPRI) != 0 {
                    sync_kernel_state(&mut ctx, &mut shm, &mut carrier_wd);
                }
                if (rev & POLLIN) != 0 {
                    drain_omci_channel(&mut ctx, &mut shm, &mut rx_buf, &mut tx_buf);
                }
            }
        }

        if let Some(slot) = oam_slot {
            let rev = pfds[slot].revents;
            let mut rx_err = false;
            if (rev & POLLIN) != 0 {
                if epon_oam::oam_handle_rx(&mut ctx.rt).is_err() {
                    rx_err = true;
                }
                push_auth_state_to_kernel(&mut ctx, &mut shm);
            }
            if (rev & (POLLERR | POLLHUP | POLLNVAL)) != 0 || rx_err {
                epon_oam::oam_close_socket(&mut ctx.rt);
                ctx.next_oam_open_ms = monotonic_ms() + 1000;
            }
        }

        if let Some(slot) = nl_slot {
            if (pfds[slot].revents & POLLIN) != 0 {
                if let Some(ref mut eng) = shm {
                    ctx.sync_rt_counts();
                    eng.drain_netlink(&ctx.rt, monotonic_ms());
                }
            }
        }

        if let Some(slot) = sock_slot {
            let rev = pfds[slot].revents;
            if (rev & POLLIN) != 0 {
                handle_ipc_accept(&mut ctx, &mut ipc_clients, |c| {
                    reload_runtime_cfg(c, &mut shm, pon_cfg_path);
                });
            }
            if (rev & (POLLERR | POLLHUP | POLLNVAL)) != 0 && ctx.sock_fd >= 0 {
                unsafe {
                    close(ctx.sock_fd);
                }
                ctx.sock_fd = -1;
            }
        }

        for (ci, client) in ipc_clients.iter_mut().enumerate() {
            let Some(slot) = ipc_slots[ci] else {
                continue;
            };
            if client.fd < 0 {
                continue;
            }
            let rev = pfds[slot].revents;
            if rev == 0 {
                continue;
            }
            if (rev & (POLLERR | POLLNVAL)) != 0 {
                client.close_slot();
                continue;
            }
            if client.writing {
                if (rev & POLLHUP) != 0 {
                    client.close_slot();
                    continue;
                }
                if (rev & POLLOUT) != 0 {
                    client.try_write();
                }
            } else if (rev & (POLLIN | POLLHUP)) != 0 {
                client.try_read(&mut ctx, |c| {
                    reload_runtime_cfg(c, &mut shm, pon_cfg_path);
                });
            }
        }

        if mode_is_epon(ctx.cfg.pon_mode) {
            epon_oam::oam_periodic(&mut ctx.rt, monotonic_ms());
        }
    }

    for client in &mut ipc_clients {
        client.close_slot();
    }
    pon_leds_apply(&mut ctx, 0, 0);
    epon_oam::oam_close_socket(&mut ctx.rt);
    drop(shm);

    if ctx.sock_fd >= 0 {
        unsafe {
            close(ctx.sock_fd);
        }
        ctx.sock_fd = -1;
        if let Ok(m) = fs::metadata(sock_path) {
            if ctx.sock_ino == 0 || (m.dev() == ctx.sock_dev && m.ino() == ctx.sock_ino) {
                unlink_path(sock_path);
            }
        }
    }
    if ctx.pon_fd >= 0 {
        unsafe {
            close(ctx.pon_fd);
        }
        ctx.pon_fd = -1;
    }

    SIG_PIPE_WR.store(-1, Ordering::Release);
    if sig_fds[0] >= 0 {
        unsafe {
            close(sig_fds[0]);
        }
    }
    if sig_fds[1] >= 0 {
        unsafe {
            close(sig_fds[1]);
        }
    }

    ctx.scrub_secrets();
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carrier_watchdog_brings_up_admin_down_after_debounce() {
        let mut wd = CarrierWatchdog::default();
        let down = Some(PonLinkState {
            is_up: false,
            carrier: false,
        });
        // First observation arms debounce timer
        assert_eq!(wd.evaluate(1_000, true, down), CarrierAction::None);
        assert_eq!(wd.evaluate(3_999, true, down), CarrierAction::None);
        // At >=3000ms debounce, triggers BringUp
        assert_eq!(wd.evaluate(4_000, true, down), CarrierAction::BringUp);
        // Rate-limited for 5000ms
        assert_eq!(wd.evaluate(8_999, true, down), CarrierAction::None);
        assert_eq!(wd.evaluate(9_000, true, down), CarrierAction::BringUp);
    }

    #[test]
    fn carrier_watchdog_resyncs_up_no_carrier_with_rate_limit_and_cap() {
        let mut wd = CarrierWatchdog::default();
        let no_carrier = Some(PonLinkState {
            is_up: true,
            carrier: false,
        });
        assert_eq!(wd.evaluate(10_000, true, no_carrier), CarrierAction::None);
        assert_eq!(wd.evaluate(12_500, true, no_carrier), CarrierAction::None);
        // 4 bounded retries spaced 5s apart
        assert_eq!(
            wd.evaluate(13_000, true, no_carrier),
            CarrierAction::ResyncDatapath
        );
        assert_eq!(wd.evaluate(17_999, true, no_carrier), CarrierAction::None);
        assert_eq!(
            wd.evaluate(18_000, true, no_carrier),
            CarrierAction::ResyncDatapath
        );
        assert_eq!(
            wd.evaluate(23_000, true, no_carrier),
            CarrierAction::ResyncDatapath
        );
        assert_eq!(
            wd.evaluate(28_000, true, no_carrier),
            CarrierAction::ResyncDatapath
        );
        // Capped at CARRIER_WATCHDOG_MAX_RETRIES (4)
        assert_eq!(wd.evaluate(33_000, true, no_carrier), CarrierAction::None);
        assert_eq!(wd.evaluate(100_000, true, no_carrier), CarrierAction::None);
    }

    #[test]
    fn carrier_watchdog_resets_on_healthy_carrier_and_offline() {
        let mut wd = CarrierWatchdog::default();
        let no_carrier = Some(PonLinkState {
            is_up: true,
            carrier: false,
        });
        let healthy = Some(PonLinkState {
            is_up: true,
            carrier: true,
        });
        assert_eq!(wd.evaluate(1_000, true, no_carrier), CarrierAction::None);
        assert_eq!(
            wd.evaluate(4_000, true, no_carrier),
            CarrierAction::ResyncDatapath
        );
        assert_eq!(wd.retries, 1);

        // Healthy carrier resets watchdog completely
        assert_eq!(wd.evaluate(5_000, true, healthy), CarrierAction::None);
        assert_eq!(wd.retries, 0);
        assert_eq!(wd.unhealthy_since_ms, 0);

        // service_ready=0 / offline is a no-op and resets state
        assert_eq!(wd.evaluate(6_000, true, no_carrier), CarrierAction::None);
        assert_eq!(wd.evaluate(7_000, false, no_carrier), CarrierAction::None);
        assert_eq!(wd.retries, 0);
        assert_eq!(wd.unhealthy_since_ms, 0);
    }
}
