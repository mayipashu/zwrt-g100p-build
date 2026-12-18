// SPDX-License-Identifier: GPL-2.0-only
//! OMCI-specific MIB/daemon runtime context embedding `zte_pon_core::types::PonRuntimeState`.

#![allow(dead_code)]

use crate::os_ffi::realtime_ms;
use std::ops::{Deref, DerefMut};
use std::os::raw::c_int;
use zte_pon_core::crypto::secure_zero;
pub use zte_pon_core::types::{
    EnhPskSrc, EnhRowMode, EscCrypto, FactoryInfo, PonRuntimeState, PondEvent, UciCfg, LOG_INFO,
    ZTE_MAX_EVENTS, ZTE_POND_VERSION, ZTE_PON_CALIB_LOCK, ZTE_PON_CALIB_STATE,
    ZTE_PON_FACTORY_CACHE, ZTE_PON_SOCK_PATH,
};
use zte_pon_core::uci_cfg::{finalize_uci_cfg, load_uci_cfg};

pub const ZTE_MAX_MIBS: usize = 512;
pub const ZTE_MAX_ATTRS: usize = 16;
pub const ZTE_MAX_SCALAR_LEN: usize = 28;
pub const ZTE_MAX_TABLE_SLOTS: usize = 128;
pub const ZTE_MAX_TABLE_ROWS: usize = 64;
pub const ZTE_MAX_ROW_LEN: usize = 64;
pub const ZTE_MAX_SNAP_BYTES: usize = 4096;
pub const ZTE_MAX_UPLOAD_RECS: usize = 1024;
pub const ZTE_MAX_AVC_QUEUE: usize = 16;
pub const ZTE_MAX_TEST_RES_QUEUE: usize = 4;

pub fn scrub_factory_secrets(fac: &mut FactoryInfo) {
    unsafe {
        secure_zero(fac.loid_passwd.as_bytes_mut());
        secure_zero(fac.regid.as_bytes_mut());
    }
    fac.loid_passwd.clear();
    fac.regid.clear();
}

pub fn scrub_uci_secrets(cfg: &mut UciCfg) {
    secure_zero(&mut cfg.enh_custom_psk);
    unsafe {
        secure_zero(cfg.loid_passwd.as_bytes_mut());
        secure_zero(cfg.regid.as_bytes_mut());
    }
    cfg.loid_passwd.clear();
    cfg.regid.clear();
}

/// Loads `/etc/config/pon` (+ legacy `/etc/config/zte-pon` fallback) via `zte-pon-core`,
/// returning a properly finalized default `UciCfg` if neither config file exists.
pub fn load_uci_cfg_or_default(
    pon_cfg_path: Option<&str>,
    legacy_zte_cfg_path: Option<&str>,
    fac: Option<&FactoryInfo>,
) -> UciCfg {
    match load_uci_cfg(pon_cfg_path, legacy_zte_cfg_path, fac) {
        Ok(cfg) => cfg,
        Err(_) => {
            let mut cfg = UciCfg::default();
            finalize_uci_cfg(&mut cfg, fac, None, |_| false);
            cfg
        }
    }
}

#[derive(Clone, Debug)]
pub struct OmciRow {
    pub key: [u8; 8],
    pub key_len: u8,
    pub data: [u8; ZTE_MAX_ROW_LEN],
    pub data_len: u8,
}

impl Default for OmciRow {
    fn default() -> Self {
        Self {
            key: [0; 8],
            key_len: 0,
            data: [0; ZTE_MAX_ROW_LEN],
            data_len: 0,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct OmciTable {
    pub used: bool,
    pub rows: Vec<OmciRow>,
}

#[derive(Clone, Copy, Debug)]
pub struct OmciAttr {
    pub present: bool,
    pub writable: bool,
    pub is_table: bool,
    pub upload: bool,
    pub len: u8,
    pub tbl_idx: i16,
    pub val: [u8; ZTE_MAX_SCALAR_LEN],
}

impl Default for OmciAttr {
    fn default() -> Self {
        Self {
            present: false,
            writable: false,
            is_table: false,
            upload: false,
            len: 0,
            tbl_idx: -1,
            val: [0; ZTE_MAX_SCALAR_LEN],
        }
    }
}

#[derive(Clone, Debug)]
pub struct OmciMe {
    pub used: bool,
    pub olt_created: bool,
    pub class_id: u16,
    pub entity_id: u16,
    pub attrs: [OmciAttr; ZTE_MAX_ATTRS + 1],
}

impl Default for OmciMe {
    fn default() -> Self {
        Self {
            used: false,
            olt_created: false,
            class_id: 0,
            entity_id: 0,
            attrs: [OmciAttr::default(); ZTE_MAX_ATTRS + 1],
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct OmciUploadRec {
    pub class_id: u16,
    pub entity_id: u16,
    pub mask: u16,
    pub vals: [u8; 26],
    pub val_len: u8,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct OmciAlarmRec {
    pub class_id: u16,
    pub entity_id: u16,
    pub bitmap: [u8; 28],
}

#[derive(Clone, Copy, Debug, Default)]
pub struct OmciAvc {
    pub class_id: u16,
    pub entity_id: u16,
    pub mask: u16,
    pub val: [u8; 28],
    pub val_len: u8,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct OmciTestRes {
    pub tci: u16,
    pub dev_id: u8,
    pub class_id: u16,
    pub entity_id: u16,
    pub body: [u8; 28],
    pub body_len: u8,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct PondLastTx {
    pub valid: bool,
    pub tci: u16,
    pub class_id: u16,
    pub entity_id: u16,
    pub action: u8,
    pub result: u8,
}

#[derive(Clone, Debug, Default)]
pub struct BinCalibRes {
    pub chip: String,
    pub already_calibrated: bool,
    pub wrote: u32,
    pub apd_head: [u8; 4],
    pub a2_60: [u8; 10],
}

/// Full `zte-pond` OMCI + EPON-OAM + IPC daemon context.
/// Embeds `zte_pon_core::types::PonRuntimeState` via `Deref`/`DerefMut` so
/// `epon_oam` and `pon_shm` operate on shared state with zero duplication.
pub struct PondCtx {
    pub rt: PonRuntimeState,

    /* UNIX IPC socket bookkeeping */
    pub sock_fd: c_int,
    pub sock_dev: u64,
    pub sock_ino: u64,
    pub next_sock_check_ms: u64,

    /* Optical LOS alarm tracking (reported via OMCI GetAllAlarms + status JSON) */
    pub alarm_loss: bool,
    pub alarm_recs: Vec<OmciAlarmRec>,

    /* OMCI MIB & compact table pool */
    pub mibs: Vec<OmciMe>,
    pub tables: Vec<OmciTable>,
    pub mib_data_sync: u8,

    /* MIB Upload & GetNext snapshots */
    pub upload_recs: Vec<OmciUploadRec>,
    pub has_table_snap: bool,
    pub snap_class_id: u16,
    pub snap_entity_id: u16,
    pub snap_mask: u16,
    pub snap_bytes: Vec<u8>,

    /* Software download state */
    pub sw_dl_active: bool,
    pub sw_dl_entity_id: u16,
    pub sw_dl_size: u32,
    pub sw_dl_window: u8,

    /* Autonomous AVC & Test Result queues */
    pub avcs: Vec<OmciAvc>,
    pub avc_seq: u16,
    pub test_results: Vec<OmciTestRes>,
    pub last_tx: PondLastTx,

    /* ME 332 Enhanced Security pending MSK material */
    pub esc_pending_msk_push: bool,
    pub esc_pending_msk: [u8; 16],
    pub esc_msk_name: [u8; 16],

    /* VLAN subif polling */
    pub next_subif_poll_ms: u64,
    pub subif_vlan_hash: u32,

    /* Optional board-agnostic optical status LEDs */
    pub led_pon_dir: String,
    pub led_los_dir: String,
    pub led_pon_mode: i8,
    pub led_los_mode: i8,
    pub next_led_poll_ms: u64,

    pub log_to_stderr: bool,
}

impl Deref for PondCtx {
    type Target = PonRuntimeState;
    fn deref(&self) -> &Self::Target {
        &self.rt
    }
}

impl DerefMut for PondCtx {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.rt
    }
}

impl PondCtx {
    pub fn new_boxed() -> Box<Self> {
        let mut rt = PonRuntimeState::default();
        rt.local_mac = [0x02, 0x27, 0x91, 0x33, 0x00, 0x01];
        Box::new(Self {
            rt,
            sock_fd: -1,
            sock_dev: 0,
            sock_ino: 0,
            next_sock_check_ms: 0,
            alarm_loss: false,
            alarm_recs: Vec::new(),
            mibs: Vec::with_capacity(128),
            tables: Vec::with_capacity(16),
            mib_data_sync: 0,
            upload_recs: Vec::new(),
            has_table_snap: false,
            snap_class_id: 0,
            snap_entity_id: 0,
            snap_mask: 0,
            snap_bytes: Vec::new(),
            sw_dl_active: false,
            sw_dl_entity_id: 0,
            sw_dl_size: 0,
            sw_dl_window: 0,
            avcs: Vec::new(),
            avc_seq: 0,
            test_results: Vec::new(),
            last_tx: PondLastTx::default(),
            esc_pending_msk_push: false,
            esc_pending_msk: [0; 16],
            esc_msk_name: [0; 16],
            next_subif_poll_ms: 0,
            subif_vlan_hash: 0,
            led_pon_dir: String::new(),
            led_los_dir: String::new(),
            led_pon_mode: -1,
            led_los_mode: -1,
            next_led_poll_ms: 0,
            log_to_stderr: true,
        })
    }

    pub fn log_event(&mut self, kind: &str, msg: impl Into<String>) {
        let detail = msg.into();
        let norm = zte_pon_core::types::normalize_event_kind(kind);
        self.rt
            .log_event_prio(LOG_INFO, kind, detail.clone(), realtime_ms());
        if self.log_to_stderr {
            eprintln!("zte-pond: [{norm}] {detail}");
        }
    }

    pub fn used_mib_count(&self) -> usize {
        self.mibs.iter().filter(|m| m.used).count()
    }

    pub fn sync_rt_counts(&mut self) {
        self.rt.mib_used_count = self.used_mib_count() as u16;
    }

    pub fn scrub_secrets(&mut self) {
        scrub_uci_secrets(&mut self.rt.cfg);
        scrub_factory_secrets(&mut self.rt.fac);
        secure_zero(&mut self.esc_pending_msk);
        secure_zero(&mut self.rt.oam_churning_key);
    }
}
