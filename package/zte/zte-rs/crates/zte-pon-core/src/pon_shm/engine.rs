// SPDX-License-Identifier: GPL-2.0-only
//! Adaptive Linux telemetry aggregator & SeqLock mmap producer engine (`pon_shm.c`).
//!
//! Cadence:
//! - Active LuCI viewer (`<= 15s` since `last_viewer_ms`): 2,000 ms fast cadence
//! - Background idle (`> 15s` without viewer): 30,000 ms deep-sleep cadence
//! - Physical link/carrier changes: 0 ms instant wakeup via `NETLINK_ROUTE` (`RTMGRP_LINK`)

use crate::crypto::bytes_to_hex_buf;
use crate::pon_shm::samplers::{
    compute_port_rates, extract_kv_token, parse_firewall_uci, parse_meminfo_text,
    parse_swaps_text, parse_temp_x10, push_optical_ddm_sample, parse_offload_summary,
    sample_zx201_into, store_fttr_into, PortPrev,
};
use crate::pon_shm::seqlock::{compute_static_hash, init_stage_shm, read_epon_fec, ShmWriter};
use crate::sys_linux::MSG_DONTWAIT;
#[cfg(target_os = "linux")]
use crate::sys_linux::{sockaddr_nl, NETLINK_ROUTE, RTMGRP_LINK};
use crate::types::{
    auth_meaning_str, enh_mode_to_str, mode_is_epon, mode_to_str, onu_state_str, PonRuntimeState,
    ZTE_POND_VERSION, ZTE_PON_CALIB_STATE,
};
use crate::uci_cfg::{find_mtd_dev, is_calib_lock_active, read_bosa_ddm_raw};
use crate::ux3326s_fttr::{collect_status as fttr_collect_status, read_zx201_links, ZTE_ZX201_SPI_ROOT};
use std::fs;
use std::os::raw::{c_int, c_void};
use zte_sys::libc_ffi::{self, copy_str_to_buf, cstr_from_buf};
#[cfg(target_os = "linux")]
use zte_sys::libc_ffi::{AF_NETLINK, SOCK_CLOEXEC, SOCK_NONBLOCK, SOCK_RAW};
use zte_sys::sysfs;
use zte_sys::uapi_pon::{
    zte_pon_info, zte_pon_l2br_status, ZTE_PON_IOC_GET_INFO, ZTE_PON_IOC_GET_L2BR,
    ZTE_PON_MAX_L2BR_SLOTS,
};
use zte_sys::uapi_shm::{
    zte_pon_shm, zte_pon_shm_l2br_slot, zte_pon_shm_port, zte_pon_shm_vlan, ZTE_PON_SHM_MAX_FLOWS,
    ZTE_PON_SHM_MAX_L2BR, ZTE_PON_SHM_MAX_PORTS, ZTE_PON_SHM_MAX_VLANS, ZTE_PON_SHM_PATH,
};

pub const ETH_SYS_DIR: &str = "/sys/devices/platform/soc/19000000.ethernet";
pub const L2BR_DBG_PATH: &str = "/sys/kernel/debug/zx279133-l2br";
pub const CPU_POL_DIR: &str = "/sys/devices/system/cpu/cpufreq/policy0";

pub const SHM_FAST_INTERVAL_MS: u64 = 2_000;
pub const SHM_IDLE_INTERVAL_MS: u64 = 30_000;
pub const SHM_VIEWER_LEASE_MS: u64 = 15_000;
pub const SHM_SLOW_SUB_INTERVAL: u64 = 6_000;

/// Single-writer adaptive telemetry engine backed by SeqLock mmap shared memory.
pub struct ShmEngine {
    writer: ShmWriter,
    home: super::home::Sampler,
    nl_fd: c_int,
    stage: zte_pon_shm,

    next_sample_ms: u64,
    last_slow_ms: u64,
    last_static_hash: u32,
    port_prev: [PortPrev; ZTE_PON_SHM_MAX_PORTS],

    fw_mtime_sec: i64,
    fw_ino: u64,
    fw_flow_sw: u8,
    fw_flow_hw: u8,
    fw_fullcone: u8,

    hwmon_scanned: bool,
    hwmon_cpu: String,
    hwmon_w24: String,
    hwmon_w5: String,
}

impl ShmEngine {
    /// Initializes the production SHM engine at `/var/run/zte-pon.shm` with `NETLINK_ROUTE`.
    pub fn init(ctx: &PonRuntimeState) -> Result<Self, i32> {
        Self::init_at(ZTE_PON_SHM_PATH, ctx, true, true)
    }

    /// Initializes an SHM engine at a custom path (e.g. temp file in tests).
    pub fn init_at(
        path: &str,
        ctx: &PonRuntimeState,
        open_netlink: bool,
        unlink_on_drop: bool,
    ) -> Result<Self, i32> {
        let writer = ShmWriter::create(path, unlink_on_drop)?;
        let pid = unsafe { libc_ffi::getpid() } as u32;
        let stage = init_stage_shm(pid);
        let nl_fd = if open_netlink {
            open_netlink_route_sock()
        } else {
            -1
        };

        let mut eng = Self {
            writer,
            home: super::home::Sampler::new(path),
            nl_fd,
            stage,
            next_sample_ms: 0,
            last_slow_ms: 0,
            last_static_hash: 0,
            port_prev: [PortPrev::default(); ZTE_PON_SHM_MAX_PORTS],
            fw_mtime_sec: 0,
            fw_ino: 0,
            fw_flow_sw: 0,
            fw_flow_hw: 0,
            fw_fullcone: 0,
            hwmon_scanned: false,
            hwmon_cpu: String::new(),
            hwmon_w24: String::new(),
            hwmon_w5: String::new(),
        };
        eng.refresh(ctx, libc_ffi::monotonic_ms(), true);
        Ok(eng)
    }

    pub fn netlink_fd(&self) -> c_int {
        self.nl_fd
    }

    pub fn stage(&self) -> &zte_pon_shm {
        &self.stage
    }

    pub fn writer(&self) -> &ShmWriter {
        &self.writer
    }

    /// Drains pending `RTMGRP_LINK` netlink notifications and forces an immediate refresh.
    pub fn drain_netlink(&mut self, ctx: &PonRuntimeState, now_ms: u64) {
        if self.nl_fd < 0 {
            return;
        }
        let mut nlbuf = [0u8; 2048];
        let mut saw_msg = false;
        loop {
            let n = unsafe {
                libc_ffi::recvfrom(
                    self.nl_fd,
                    nlbuf.as_mut_ptr() as *mut c_void,
                    nlbuf.len(),
                    MSG_DONTWAIT,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if n > 0 {
                saw_msg = true;
            } else {
                break;
            }
        }
        if saw_msg {
            self.refresh(ctx, now_ms, true);
        }
    }

    /// Computes next wakeup timestamp (ms) dynamically respecting viewer heartbeat lease.
    pub fn next_due_ms(&mut self, now_ms: u64) -> u64 {
        let viewer_ms = self.writer.load_viewer_ms();
        let iv = if super::home::viewer_alive(viewer_ms, now_ms) {
            SHM_FAST_INTERVAL_MS
        } else {
            SHM_IDLE_INTERVAL_MS
        };
        if self.next_sample_ms == 0 {
            return now_ms;
        }
        let cap = now_ms.saturating_add(iv);
        if self.next_sample_ms > cap {
            self.next_sample_ms = cap;
        }
        self.next_sample_ms.min(now_ms.saturating_add(SHM_FAST_INTERVAL_MS))
    }

    /// Samples all PON, optical, FTTR, NPU, system, port, VLAN, flow, and L2BR telemetry
    /// and publishes atomically via SeqLock.
    pub fn refresh(&mut self, ctx: &PonRuntimeState, now_ms: u64, force: bool) {
        let viewer_ms = self.writer.load_viewer_ms();
        let viewer_active =
            super::home::viewer_alive(viewer_ms, now_ms);
        let iv = if viewer_active {
            SHM_FAST_INTERVAL_MS
        } else {
            SHM_IDLE_INTERVAL_MS
        };

        if !force && self.next_sample_ms > 0 && now_ms < self.next_sample_ms {
            return;
        }
        self.next_sample_ms = now_ms.saturating_add(iv);

        let slow_iv = if viewer_active {
            SHM_SLOW_SUB_INTERVAL
        } else {
            SHM_IDLE_INTERVAL_MS
        };
        let do_slow = force
            || self.last_slow_ms == 0
            || now_ms >= self.last_slow_ms.saturating_add(slow_iv);
        if do_slow {
            self.last_slow_ms = now_ms;
        }

        self.stage.mono_ms = now_ms;
        self.stage.sample_interval_ms = iv as u32;
        self.stage.pid = unsafe { libc_ffi::getpid() } as u32;

        // 1. Kernel /dev/zte-pon driver & D-13 L2BR ioctl snapshot
        let mut info = zte_pon_info::default();
        let mut l2st = zte_pon_l2br_status::default();
        let mut have_drv = false;
        let mut have_l2br = false;
        if ctx.pon_fd >= 0 && libc_ffi::ioctl_ptr(ctx.pon_fd, ZTE_PON_IOC_GET_INFO, &mut info).is_ok()
        {
            have_drv = true;
            have_l2br = libc_ffi::ioctl_ptr(ctx.pon_fd, ZTE_PON_IOC_GET_L2BR, &mut l2st).is_ok();
        } else {
            info.pon_mode = ctx.cfg.pon_mode;
            info.loid_auth_status = 0xff;
        }

        self.stage.drv_present = u8::from(have_drv);
        self.stage.epon_fec_flags = if have_drv {
            read_epon_fec(ctx.pon_fd, &info)
        } else {
            0
        };
        self.stage.pon_mode_id = info.pon_mode;
        self.stage.onu_state_num = info.onu_state;
        self.stage.initialized = u8::from(info.initialized != 0);
        self.stage.tx_enabled = u8::from(info.tx_enabled != 0);
        self.stage.rx_los = u8::from(!have_drv || info.rx_los != 0);
        self.stage.bosa_opsd = u8::from(info.bosa_opsd != 0);
        self.stage.pll_locked = u8::from(info.pll_locked != 0);
        self.stage.cdr_locked = u8::from(info.cdr_locked != 0);
        self.stage.ds_synced = u8::from(info.ds_synced != 0);
        self.stage.keys_derived = u8::from(info.keys_derived != 0);
        self.stage.omci_mic_verified = u8::from(info.omci_mic_verified != 0);
        self.stage.service_ready = u8::from(info.service_ready != 0 || ctx.service_ready);
        self.stage.regid_set = u8::from(!ctx.cfg.regid.is_empty());
        self.stage.loid_auth_status = info.loid_auth_status;
        self.stage.omci_tx_mode = info.omci_tx_mode;
        self.stage.omci_ik_mode = info.omci_ik_mode;
        self.stage.onu_id = info.onu_id;
        self.stage.eqd = info.eqd;
        self.stage.drv_flow_count = info.flow_count as u32;
        self.stage.ploam_rx_cnt = info.ploam_rx_cnt;
        self.stage.ploam_tx_cnt = info.ploam_tx_cnt;
        self.stage.omci_rx_cnt = info.omci_rx_cnt;
        self.stage.omci_tx_cnt = info.omci_tx_cnt;
        self.stage.omci_fifo_recoveries = info.omci_fifo_recoveries;
        self.stage.deactivate_cnt = info.deactivate_cnt;
        self.stage.disable_sn_cnt = info.disable_sn_cnt;
        self.stage.o5_stall_recoveries = info.o5_stall_recoveries;
        self.stage.ugem_omcc_tx_pkts = info.ugem_omcc_tx_pkts;

        copy_str_to_buf(&mut self.stage.mode_str, mode_to_str(info.pon_mode));
        copy_str_to_buf(
            &mut self.stage.onu_state_str,
            if have_drv {
                onu_state_str(info.onu_state, info.pon_mode)
            } else {
                "Driver Unloaded"
            },
        );
        if !have_drv || info.onu_id >= 0x3fe {
            copy_str_to_buf(&mut self.stage.onu_id_str, "-");
        } else {
            copy_str_to_buf(
                &mut self.stage.onu_id_str,
                &format!("{} (0x{:03x})", info.onu_id, info.onu_id),
            );
        }
        copy_str_to_buf(&mut self.stage.pon_netdev, &ctx.cfg.netdev);
        let drv_sn = cstr_from_buf(&info.sn);
        copy_str_to_buf(
            &mut self.stage.active_sn,
            if !drv_sn.is_empty() {
                drv_sn
            } else {
                &ctx.cfg.sn
            },
        );
        let drv_loid = cstr_from_buf(&info.loid);
        copy_str_to_buf(
            &mut self.stage.active_loid,
            if !drv_loid.is_empty() {
                drv_loid
            } else {
                &ctx.cfg.loid
            },
        );
        bytes_to_hex_buf(&info.pon_tag, &mut self.stage.pon_tag_hex, false);
        if self.stage.serdes_seq[0] == 0 {
            copy_str_to_buf(&mut self.stage.serdes_seq, "native");
        }
        if self.stage.init_stage[0] == 0 {
            copy_str_to_buf(&mut self.stage.init_stage, "ready");
        }

        // 2. zte-pond in-memory control plane state
        self.stage.pond_channel_avail = u8::from(ctx.channel_available);
        self.stage.pond_loid_cfg = u8::from(!ctx.cfg.loid.is_empty());
        self.stage.pond_enh_sec = u8::from(ctx.cfg.enh_sec_enable);
        self.stage.pond_enh_state = ctx.esc_auth_state;
        self.stage.pond_msk_active = u8::from(ctx.esc_msk_active);
        self.stage.pond_omcc_ver = ctx.cfg.omcc_ver;
        self.stage.pond_auth_status = ctx.auth_status as i16;
        self.stage.active_alloc_id = ctx.active_alloc_id;
        self.stage.active_gem_id = ctx.active_gem_id;
        self.stage.mib_count = ctx.mib_used_count;
        self.stage.tcont_count = ctx.tcont_count;
        self.stage.gem_port_count = ctx.gem_port_count;
        self.stage.vlan_rule_count = ctx.vlan_rule_count;

        let ucnt = ctx.unicast_vids.len().min(16);
        self.stage.vlan_id_cnt = ucnt as u8;
        self.stage.vlan_ids[..ucnt].copy_from_slice(&ctx.unicast_vids[..ucnt]);
        let mcnt = ctx.mcast_vids.len().min(16);
        self.stage.mcast_vid_cnt = mcnt as u8;
        self.stage.mcast_vids[..mcnt].copy_from_slice(&ctx.mcast_vids[..mcnt]);

        self.stage.pond_rx_msgs = ctx.rx_messages;
        self.stage.pond_tx_msgs = ctx.tx_messages;
        self.stage.pond_parse_errs = ctx.parse_errors;
        copy_str_to_buf(&mut self.stage.pond_version, ZTE_POND_VERSION);
        copy_str_to_buf(
            &mut self.stage.pond_protocol,
            if mode_is_epon(ctx.cfg.pon_mode) {
                "oam"
            } else {
                "omci"
            },
        );
        copy_str_to_buf(
            &mut self.stage.pond_state,
            if ctx.backend_state.is_empty() {
                "idle"
            } else {
                &ctx.backend_state
            },
        );
        copy_str_to_buf(
            &mut self.stage.pond_auth_meaning,
            auth_meaning_str(ctx.auth_status),
        );
        copy_str_to_buf(
            &mut self.stage.pond_enh_mode,
            enh_mode_to_str(ctx.esc_active_mode),
        );
        copy_str_to_buf(&mut self.stage.olt_vendor_id, &ctx.olt_vendor_id);
        copy_str_to_buf(&mut self.stage.olt_equip_id, &ctx.olt_equipment_id);
        copy_str_to_buf(&mut self.stage.olt_version, &ctx.olt_version);

        // 3. Redacted Factory Identity (never stores passwords or regid!)
        self.stage.fac_has_loid_pw = u8::from(!ctx.fac.loid_passwd.is_empty());
        self.stage.fac_has_regid = u8::from(!ctx.fac.regid.is_empty());
        copy_str_to_buf(
            &mut self.stage.fac_param_part,
            if ctx.fac.param_part.is_empty() {
                "mtd3"
            } else {
                &ctx.fac.param_part
            },
        );
        copy_str_to_buf(&mut self.stage.fac_model, &ctx.fac.model);
        copy_str_to_buf(&mut self.stage.fac_hw_ver, &ctx.fac.hw_ver);
        copy_str_to_buf(&mut self.stage.fac_sn, &ctx.fac.sn);
        copy_str_to_buf(&mut self.stage.fac_vendor_id, &ctx.fac.vendor_id);
        copy_str_to_buf(&mut self.stage.fac_vssn, &ctx.fac.vssn);
        copy_str_to_buf(&mut self.stage.fac_mac, &ctx.fac.mac);
        copy_str_to_buf(&mut self.stage.fac_loid, &ctx.fac.loid);

        // 4. Provisioned Flows & D-13 L2 Bridge Slots
        let fcnt = ctx.flows.len().min(ZTE_PON_SHM_MAX_FLOWS);
        self.stage.flow_count = fcnt as u8;
        for fi in 0..fcnt {
            let src = &ctx.flows[fi];
            let dst = &mut self.stage.flows[fi];
            dst.alloc_id = src.alloc_id;
            dst.gem_id = src.gem_id;
            dst.uni_vid = src.uni_vid;
            dst.ani_vid = src.ani_vid;
            dst.vlan_act = src.vlan_act;
            dst.pbit_mask = src.pbit_mask;
            dst.multicast = src.multicast;
            dst.aes_enable = src.aes_enable;
        }

        self.stage.l2br_supported = u8::from(have_l2br);
        self.stage.l2br_ppu_armed = u8::from(l2st.ppu_armed != 0);
        self.stage.l2br_fdb_hw = l2st.fdb_hw_programmed;
        self.stage.l2br_fdb_used = l2st.fdb_cache_used;
        self.stage.l2br_pon_rx_pkts = l2st.pon_sta_rx_pkts;
        self.stage.l2br_pon_tx_pkts = l2st.pon_sta_tx_pkts;
        self.stage.l2br_slot_count = 0;
        if have_l2br {
            for si in 0..ZTE_PON_MAX_L2BR_SLOTS {
                if (self.stage.l2br_slot_count as usize) >= ZTE_PON_SHM_MAX_L2BR {
                    break;
                }
                let src = &l2st.slots[si];
                if src.active == 0 {
                    continue;
                }
                let out_idx = self.stage.l2br_slot_count as usize;
                self.stage.l2br_slot_count += 1;
                let dst = &mut self.stage.l2br_slots[out_idx];
                *dst = zte_pon_shm_l2br_slot::default();
                dst.active = 1;
                dst.vlan_filtered = src.vlan_filtered;
                dst.vlan_act = src.vlan_act;
                dst.pon_pcp = src.pon_pcp;
                dst.uni_vid = src.uni_vid;
                dst.wire_vid = src.wire_vid;
                dst.mcast_vid = src.mcast_vid;
                dst.lan_vid = src.lan_vid;
                dst.gem_id = src.gem_id;
                dst.usch_qid = src.usch_qid;
                dst.fdb_learned = src.fdb_learned;
                dst.fdb_hw_active = src.fdb_hw_active;
                dst.rx_pkts = src.drsmt_cnt[0];
                dst.tx_pkts = src.ugem_cnt[1];
                copy_str_to_buf(&mut dst.bridge, cstr_from_buf(&src.br_name));
                copy_str_to_buf(&mut dst.pon_ifname, cstr_from_buf(&src.pon_ifname));
                copy_str_to_buf(&mut dst.mcast_ifname, cstr_from_buf(&src.mcast_ifname));
                copy_str_to_buf(&mut dst.lan_ports, cstr_from_buf(&src.lan_ports));
            }
        }

        // 5. Optical DDM, FTTR (slow cadence), NPU/System, 6-Port Matrix, ZX201, PON VLANs
        self.sample_optical(ctx, do_slow);
        if do_slow {
            let ft = fttr_collect_status(None, None);
            store_fttr_into(&mut self.stage, &ft);
        }
        self.sample_npu_and_system(do_slow);
        let counts = self.home.poll(viewer_ms, now_ms);
        self.stage.npu_conntrack_total = counts.map_or(u32::MAX, |c| c.total);
        self.stage.npu_conntrack_offload = counts.map_or(u32::MAX, |c| c.hw + c.sw);
        self.sample_ports(&ctx.cfg.netdev, now_ms);
        let spi_links = read_zx201_links(ZTE_ZX201_SPI_ROOT);
        let legacy_zx = read_first_line(&format!("{ETH_SYS_DIR}/zx279201_status"));
        sample_zx201_into(
            &mut self.stage,
            spi_links.as_deref(),
            legacy_zx.as_deref(),
        );
        if do_slow {
            self.sample_pon_vlans(&ctx.cfg.netdev);
        }

        let new_hash = compute_static_hash(&self.stage);
        if new_hash != self.last_static_hash {
            self.last_static_hash = new_hash;
            self.stage.static_gen = self.stage.static_gen.wrapping_add(1);
            if self.stage.static_gen == 0 {
                self.stage.static_gen = 1;
            }
        }

        // 6. Publish atomically via SeqLock without clobbering reader's last_viewer_ms
        self.writer.publish(&mut self.stage);
    }

    fn discover_hwmon_paths(&mut self) {
        if self.hwmon_scanned {
            return;
        }
        self.hwmon_scanned = true;
        let dir = sysfs::resolve_path("/sys/class/hwmon");
        let entries = match fs::read_dir(dir) {
            Ok(e) => e,
            Err(_) => return,
        };
        for ent in entries.flatten() {
            let fname = ent.file_name().to_string_lossy().into_owned();
            if !fname.starts_with("hwmon") {
                continue;
            }
            let npath = format!("/sys/class/hwmon/{fname}/name");
            let tpath = format!("/sys/class/hwmon/{fname}/temp1_input");
            let hname = match read_first_line(&npath) {
                Some(s) => s,
                None => continue,
            };
            if !sysfs::path_exists(&tpath) {
                continue;
            }
            match hname.as_str() {
                "zx279133_pvt" => self.hwmon_cpu = tpath,
                "mt7996_phy0.0" => self.hwmon_w24 = tpath,
                "mt7996_phy0.1" => self.hwmon_w5 = tpath,
                _ => {}
            }
        }
    }

    fn refresh_firewall_uci(&mut self) {
        let p = sysfs::resolve_path("/etc/config/firewall");
        let meta = match fs::metadata(&p) {
            Ok(m) => m,
            Err(_) => return,
        };
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mtime = meta.mtime();
            let ino = meta.ino();
            if mtime == self.fw_mtime_sec && ino == self.fw_ino {
                return;
            }
            if let Ok(text) = fs::read_to_string(&p) {
                self.fw_mtime_sec = mtime;
                self.fw_ino = ino;
                let (sw, hw, fc) = parse_firewall_uci(&text);
                self.fw_flow_sw = sw;
                self.fw_flow_hw = hw;
                self.fw_fullcone = fc;
            }
        }
        #[cfg(not(unix))]
        {
            if let Ok(text) = fs::read_to_string(&p) {
                let (sw, hw, fc) = parse_firewall_uci(&text);
                self.fw_flow_sw = sw;
                self.fw_flow_hw = hw;
                self.fw_fullcone = fc;
            }
        }
    }

    fn sample_npu_and_system(&mut self, do_slow: bool) {
        self.refresh_firewall_uci();
        self.stage.npu_flow_offload = self.fw_flow_sw;
        self.stage.npu_flow_offload_hw = self.fw_flow_hw;
        self.stage.npu_fullcone = self.fw_fullcone;
        self.stage.npu_fullcone_active = 0;

        self.stage.npu_ready = 0;
        if let Some(buf) = read_first_line(&format!("{ETH_SYS_DIR}/offload_info")) {
            if let Some(tok) = extract_kv_token(&buf, "ready") {
                self.stage.npu_ready = u8::from(tok.parse::<i32>().unwrap_or(0) != 0);
            }
            if let Some(tok) = extract_kv_token(&buf, "api") {
                self.stage.npu_api = tok.parse::<u16>().unwrap_or(0);
            }
            if let Some(tok) = extract_kv_token(&buf, "ddr_bytes") {
                self.stage.npu_ddr_mb = (tok.parse::<u64>().unwrap_or(0) >> 20) as u32;
            }
        }
        if let Some(buf) = read_first_line(&format!("{ETH_SYS_DIR}/npu_qos")) {
            if let Some(tok) = extract_kv_token(&buf, "enabled") {
                self.stage.npu_qos_enabled = u8::from(tok.parse::<i32>().unwrap_or(0) != 0);
            }
            if let Some(tok) = extract_kv_token(&buf, "seddr_mb") {
                self.stage.npu_seddr_mb = tok.parse::<u32>().unwrap_or(0);
            }
        }
        if let Some(wp) = read_first_line(&format!("{ETH_SYS_DIR}/wan_ports")) {
            copy_str_to_buf(&mut self.stage.npu_wan_ports, &wp);
        }

        self.stage.npu_zcam_used = read_first_line(&format!("{ETH_SYS_DIR}/offload_summary"))
            .and_then(|line| parse_offload_summary(&line))
            .unwrap_or(u32::MAX);
        if let Some(buf) = read_first_line(L2BR_DBG_PATH) {
            if let Some(tok) = extract_kv_token(&buf, "ppu_armed") {
                self.stage.npu_l2br_armed = u8::from(tok.parse::<i32>().unwrap_or(0) != 0);
            }
        }

        if let Some(cc) = read_first_line("/proc/sys/net/ipv4/tcp_congestion_control") {
            copy_str_to_buf(&mut self.stage.npu_tcp_cc, &cc);
        } else {
            self.stage.npu_tcp_cc[0] = 0;
        }

        self.stage.sys_cpu_cur_khz =
            sysfs::read_u64(&format!("{CPU_POL_DIR}/scaling_cur_freq")).unwrap_or(0) as u32;
        self.stage.sys_cpu_max_khz =
            sysfs::read_u64(&format!("{CPU_POL_DIR}/scaling_max_freq")).unwrap_or(0) as u32;
        if let Some(gov) = read_first_line(&format!("{CPU_POL_DIR}/scaling_governor")) {
            copy_str_to_buf(&mut self.stage.sys_cpu_gov, &gov);
        } else {
            self.stage.sys_cpu_gov[0] = 0;
        }

        self.discover_hwmon_paths();
        let cpu_t = read_temp_x10(&self.hwmon_cpu);
        self.stage.sys_temp_cpu_x10 = if cpu_t <= -1000 {
            read_temp_x10("/sys/class/thermal/thermal_zone0/temp")
        } else {
            cpu_t
        };
        self.stage.sys_temp_wifi24_x10 = read_temp_x10(&self.hwmon_w24);
        self.stage.sys_temp_wifi5_x10 = read_temp_x10(&self.hwmon_w5);

        if let Some(mi) = sysfs::read_text("/proc/meminfo") {
            let (tot, used, avail) = parse_meminfo_text(&mi);
            self.stage.sys_mem_total_kb = tot;
            self.stage.sys_mem_used_kb = used;
            self.stage.sys_mem_avail_kb = avail;
        }

        if do_slow {
            if let Some(sw) = sysfs::read_text("/proc/swaps") {
                let (ztot, zused) = parse_swaps_text(&sw);
                self.stage.sys_zram_total_kb = ztot;
                self.stage.sys_zram_used_kb = zused;
            }
        }

        if let Some(la) = read_first_line("/proc/loadavg") {
            let first = la.split_ascii_whitespace().next().unwrap_or("");
            copy_str_to_buf(&mut self.stage.sys_load1, first);
        }
        if let Some(up) = read_first_line("/proc/uptime") {
            let first = up.split([' ', '.']).next().unwrap_or("0");
            self.stage.sys_uptime_sec = first.parse::<u32>().unwrap_or(0);
        }
    }

    fn sample_ports(&mut self, pon_dev: &str, now_ms: u64) {
        const LAN_DEVS: [&str; 5] = ["lan1", "lan2", "lan3", "lan4", "lan5"];
        const LAN_CAPS: [&str; 5] = ["2.5G", "1G", "1G", "1G", "1G"];

        let p0 = if pon_dev.is_empty() { "pon" } else { pon_dev };
        let pnames: [&str; ZTE_PON_SHM_MAX_PORTS] = [
            p0,
            LAN_DEVS[0],
            LAN_DEVS[1],
            LAN_DEVS[2],
            LAN_DEVS[3],
            LAN_DEVS[4],
        ];
        let pcaps: [&str; ZTE_PON_SHM_MAX_PORTS] = [
            "10G/2.5G",
            LAN_CAPS[0],
            LAN_CAPS[1],
            LAN_CAPS[2],
            LAN_CAPS[3],
            LAN_CAPS[4],
        ];

        self.stage.port_count = ZTE_PON_SHM_MAX_PORTS as u8;
        for idx in 0..ZTE_PON_SHM_MAX_PORTS {
            let pt = &mut self.stage.ports[idx];
            let pv = &mut self.port_prev[idx];
            *pt = zte_pon_shm_port::default();
            copy_str_to_buf(&mut pt.name, pnames[idx]);
            copy_str_to_buf(&mut pt.cap, pcaps[idx]);

            let net_base = format!("/sys/class/net/{}", pnames[idx]);
            if !sysfs::path_exists(&net_base) {
                copy_str_to_buf(&mut pt.operstate, "absent");
                pv.valid = false;
                continue;
            }
            pt.present = 1;

            let op = read_first_line(&format!("{net_base}/operstate"))
                .unwrap_or_else(|| "down".to_string());
            copy_str_to_buf(&mut pt.operstate, &op);

            pt.up = u8::from(sysfs::read_i64(&format!("{net_base}/carrier")).unwrap_or(0) == 1);
            pt.speed_mbps = if pt.up != 0 {
                sysfs::read_i64(&format!("{net_base}/speed")).unwrap_or(-1) as i32
            } else {
                -1
            };
            if idx == 0 && pt.up != 0 && pt.speed_mbps <= 0 {
                pt.speed_mbps = 10_000;
            }

            let dup = read_first_line(&format!("{net_base}/duplex"))
                .unwrap_or_else(|| "unknown".to_string());
            copy_str_to_buf(&mut pt.duplex, &dup);

            pt.rx_bytes = sysfs::read_u64(&format!("{net_base}/statistics/rx_bytes")).unwrap_or(0);
            pt.tx_bytes = sysfs::read_u64(&format!("{net_base}/statistics/tx_bytes")).unwrap_or(0);

            let (rx_bps, tx_bps) = compute_port_rates(pv, pt.rx_bytes, pt.tx_bytes, now_ms);
            pt.rx_bps = rx_bps;
            pt.tx_bps = tx_bps;
        }
    }

    fn sample_pon_vlans(&mut self, base_dev: &str) {
        self.stage.vlan_count = 0;
        let prefix = format!("{}.", if base_dev.is_empty() { "pon" } else { base_dev });
        let entries = match fs::read_dir(sysfs::resolve_path("/sys/class/net")) {
            Ok(e) => e,
            Err(_) => return,
        };
        let mut cnt = 0usize;
        for ent in entries.flatten() {
            if cnt >= ZTE_PON_SHM_MAX_VLANS {
                break;
            }
            let fname = ent.file_name().to_string_lossy().into_owned();
            let rest = match fname.strip_prefix(&prefix) {
                Some(r) if r.as_bytes().first().is_some_and(|b| b.is_ascii_digit()) => r,
                _ => continue,
            };
            let vid_digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            let vid: u16 = match vid_digits.parse::<u32>() {
                Ok(v) if (1..=4094).contains(&v) => v as u16,
                _ => continue,
            };

            let v = &mut self.stage.vlans[cnt];
            cnt += 1;
            *v = zte_pon_shm_vlan::default();
            v.present = 1;
            v.vid = vid;
            copy_str_to_buf(&mut v.name, &fname);

            let base = format!("/sys/class/net/{fname}");
            let op =
                read_first_line(&format!("{base}/operstate")).unwrap_or_else(|| "down".to_string());
            copy_str_to_buf(&mut v.operstate, &op);
            v.carrier = u8::from(sysfs::read_i64(&format!("{base}/carrier")).unwrap_or(0) == 1);
            v.rx_packets = sysfs::read_u64(&format!("{base}/statistics/rx_packets")).unwrap_or(0);
            v.rx_bytes = sysfs::read_u64(&format!("{base}/statistics/rx_bytes")).unwrap_or(0);
            v.tx_packets = sysfs::read_u64(&format!("{base}/statistics/tx_packets")).unwrap_or(0);
            v.tx_bytes = sysfs::read_u64(&format!("{base}/statistics/tx_bytes")).unwrap_or(0);
        }
        self.stage.vlan_count = cnt as u8;
    }

    fn sample_optical(&mut self, ctx: &PonRuntimeState, do_slow: bool) {
        if do_slow || self.stage.opt_calib_part[0] == 0 {
            let n6 = zte_sys::pon::is_n6(&sysfs::resolve_path("/proc/device-tree/compatible"));
            copy_str_to_buf(&mut self.stage.opt_chip, if n6 { "unknown" } else { "GN28L95" });
            let found_part = find_mtd_dev("GN25L95_datas")
                .or_else(|| find_mtd_dev("parameter tags"))
                .or_else(|| find_mtd_dev("usercfg"));
            if let Some((_, mtd_idx)) = found_part {
                copy_str_to_buf(&mut self.stage.opt_calib_part, &mtd_idx);
                if self.stage.opt_calib_status[0] == 0 {
                    copy_str_to_buf(&mut self.stage.opt_calib_status, "partition_present");
                }
            } else {
                copy_str_to_buf(&mut self.stage.opt_calib_part, "missing");
                copy_str_to_buf(&mut self.stage.opt_calib_status, "missing");
            }

            if let Some(text) = sysfs::read_text(ZTE_PON_CALIB_STATE) {
                for raw in text.lines() {
                    let line = raw.trim_end_matches(['\r', '\n']);
                    let (k, v) = match line.split_once('=') {
                        Some(p) if !p.1.is_empty() => p,
                        _ => continue,
                    };
                    match k {
                        "calib_status" => copy_str_to_buf(&mut self.stage.opt_calib_status, v),
                        "calib_part" => copy_str_to_buf(&mut self.stage.opt_calib_part, v),
                        "calib_bytes" => {
                            self.stage.opt_calib_bytes = v.parse::<u32>().unwrap_or(0);
                        }
                        "calib_chip" | "chip" => copy_str_to_buf(&mut self.stage.opt_chip, v),
                        _ => {}
                    }
                }
            }
        }

        self.stage.opt_calib_busy = u8::from(is_calib_lock_active());
        let bus_ov = (ctx.cfg.i2c_bus >= 0).then_some(ctx.cfg.i2c_bus);
        match read_bosa_ddm_raw(bus_ov) {
            (Some(a2), Some(bus)) => {
                push_optical_ddm_sample(&mut self.stage, &a2, bus);
            }
            (_, bus_opt) => {
                if let Some(bus) = bus_opt {
                    copy_str_to_buf(&mut self.stage.opt_i2c_bus, &bus.to_string());
                } else if self.stage.opt_i2c_bus[0] == 0 {
                    copy_str_to_buf(&mut self.stage.opt_i2c_bus, "unavailable");
                }
                self.stage.opt_valid_ddm = 0;
            }
        }
    }
}

impl Drop for ShmEngine {
    fn drop(&mut self) {
        if self.nl_fd >= 0 {
            unsafe { libc_ffi::close(self.nl_fd) };
            self.nl_fd = -1;
        }
    }
}

#[cfg(target_os = "linux")]
fn open_netlink_route_sock() -> c_int {
    let fd = unsafe {
        libc_ffi::socket(
            AF_NETLINK,
            SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC,
            NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return -1;
    }
    let snl = sockaddr_nl {
        nl_family: AF_NETLINK as u16,
        nl_pad: 0,
        nl_pid: 0,
        nl_groups: RTMGRP_LINK,
    };
    let rc = unsafe {
        libc_ffi::bind(
            fd,
            &snl as *const sockaddr_nl as *const c_void,
            std::mem::size_of::<sockaddr_nl>() as libc_ffi::socklen_t,
        )
    };
    if rc < 0 {
        unsafe { libc_ffi::close(fd) };
        return -1;
    }
    fd
}

#[cfg(not(target_os = "linux"))]
fn open_netlink_route_sock() -> c_int {
    -1
}

fn read_first_line(abs_path: &str) -> Option<String> {
    let text = sysfs::read_text(abs_path)?;
    let line = text.lines().next()?;
    let trimmed = line.trim_end_matches(['\r', '\n', ' ', '\t']);
    Some(trimmed.to_string())
}

fn read_temp_x10(path: &str) -> i32 {
    if path.is_empty() {
        return -1000;
    }
    match sysfs::read_i64(path) {
        Some(raw) => parse_temp_x10(raw as i32),
        None => -1000,
    }
}
