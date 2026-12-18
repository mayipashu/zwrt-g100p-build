// SPDX-License-Identifier: GPL-2.0-only
//! Atomic MLO in-place merge, backup integrity verification, hostapd readiness, and rollback engine.

use std::collections::HashSet;
use std::ffi::CString;
use std::fs;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use zte_sys::libc_ffi::{flock, LOCK_EX, LOCK_NB};

use crate::common::{
    command_exists, create_temp_dir, create_temp_file, fs_sync, has_sysroot, list_dir_prefixed,
    resolve_path, run_cmd_status_code, run_cmd_stdout, set_mode, sha256_bytes, sha256_hex,
    write_file_mode,
};
use crate::uci_compat::{uci_quote, UciDoc, UciEntry, UciOrderedSection, UciValue};
use crate::wifi7::parsers::{
    allocate_addresses_from_seed, check_hostapd_original_ap, extract_macs_into,
    format_sha256_manifest, has_control_bytes, is_allowed_ap_option, is_supported_encryption,
    is_supported_htmode, is_valid_copyable_bool_val, normalize_uci_bool, parse_dtim_period,
    parse_existing_aps, parse_iw_mld_links, parse_valid_seed_mac, COPYABLE_OPTIONS, IFNAME,
    LEGACY_OWNER, OWNER, SECTION,
};

pub const CFG_PATH: &str = "/etc/config/wireless";
pub const STATE_DIR: &str = "/var/run/zte-wifi7";
pub const BACKUP_DIR: &str = "/etc/config/.zte-wifi7-original";
const MIGRATION_UNDO: &str = "migrate-lowlat.undo";
const MIGRATION_SWAP: &str = "migrate-lowlat.swap";
type FileId = (u64, u64);
const BACKUP_FILES: [&str; 5] = ["original", "aps", "enabled", "owner", "manifest"];

#[derive(Clone, Debug, Default)]
pub struct MloState {
    pub supported: bool,
    pub configured: bool,
    pub managed: bool,
    pub legacy: bool,
    pub active: bool,
    pub links: u32,
    pub pending: bool,
    pub ssid: String,
    pub reason: String,
    pub last_error: String,
}

#[derive(Clone, Debug, Default)]
pub struct ExpectedAp {
    pub ssid: String,
    pub addr_lower: String,
}

#[derive(Clone, Debug, Default)]
pub struct PreflightPlan {
    pub snapshot_bytes: Vec<u8>,
    snapshot_id: FileId,
    pub snapshot_doc: UciDoc,
    pub low_dev: String,
    pub high_dev: String,
    pub low_ap_idx: Option<usize>,
    pub source_ap_idx: Option<usize>,
    pub copy_opts: Vec<(String, String)>,
}

pub struct Wifi7Context {
    pub state: MloState,
    pub plan: PreflightPlan,
    pub saved: bool,
    pub saved_manifest: Option<Vec<u8>>,
    pub changed: bool,
    pub before_aps: Vec<(String, u8)>,
    pub expect_2: Option<ExpectedAp>,
    pub expect_5: Option<ExpectedAp>,
    pub aps_bytes: Vec<u8>,
    pub original_bytes: Vec<u8>,
    pub candidate_bytes: Vec<u8>,
    pub failure: String,
}

impl Default for Wifi7Context {
    fn default() -> Self {
        Self::new()
    }
}

impl Wifi7Context {
    pub fn new() -> Self {
        Self {
            state: MloState::default(),
            plan: PreflightPlan::default(),
            saved: false,
            saved_manifest: None,
            changed: false,
            before_aps: Vec::new(),
            expect_2: None,
            expect_5: None,
            aps_bytes: Vec::new(),
            original_bytes: Vec::new(),
            candidate_bytes: Vec::new(),
            failure: String::new(),
        }
    }

    // Only a mutating command holding the controller lock may undo a migration.
    pub(super) fn prepare_for_write(&mut self) {
        if resolve_path(BACKUP_DIR).join(MIGRATION_UNDO).exists() {
            // A crash can occur after reload but before journal removal. Do not
            // start radios on early boot when there is no running MLD.
            let running = iw_dev_info_ok(IFNAME)
                || resolve_path(&format!("/sys/class/net/{IFNAME}")).exists();
            let other_aps = running.then(current_existing_aps);
            if has_staged_uci() || !recover_migration(other_aps.as_deref(), None) {
                self.state.pending = true;
                self.state.reason = "无线配置或运行参数尚未恢复，已保留迁移记录".to_string();
                return;
            }
        }
        self.prepare();
    }

    pub fn prepare(&mut self) {
        self.plan = PreflightPlan::default();
        self.state = MloState {
            pending: self.state.pending,
            ..MloState::default()
        };
        if fs::symlink_metadata(resolve_path(BACKUP_DIR).join(MIGRATION_UNDO)).is_ok() {
            self.state.pending = true;
            self.state.reason = "无线迁移尚未完成，需恢复配置并核对热点运行参数".to_string();
            return;
        }
        let cfg = resolve_path(CFG_PATH);
        let Ok(meta) = fs::symlink_metadata(&cfg) else {
            self.state.reason = "无线配置不可读取或格式异常".to_string();
            return;
        };
        if !meta.is_file() || meta.file_type().is_symlink() {
            self.state.reason = "无线配置不可读取或格式异常".to_string();
            return;
        }
        let Ok(bytes) = fs::read(&cfg) else {
            self.state.reason = "无线配置不可读取或格式异常".to_string();
            return;
        };
        let Ok(text) = String::from_utf8(bytes.clone()) else {
            self.state.reason = "无线配置不可读取或格式异常".to_string();
            return;
        };
        let Ok(doc) = UciDoc::parse_strict(&text) else {
            self.state.reason = "无线配置不可读取或格式异常".to_string();
            return;
        };
        self.plan.snapshot_id = (meta.dev(), meta.ino());
        self.plan.snapshot_bytes = bytes;
        self.plan.snapshot_doc = doc;
        self.preflight();
        if has_staged_uci() {
            self.state.supported = false;
            self.state.reason = "请先应用或撤销其他待提交的 UCI 配置".to_string();
        }
    }

    fn is_mlo_ap(sec: &UciOrderedSection) -> bool {
        sec.stype == "wifi-iface"
            && sec.get_option("ifname") == Some(IFNAME)
            && sec.get_option("mode") == Some("ap")
            && sec.get_option("mlo") == Some("1")
    }

    fn preflight(&mut self) {
        // Case 1: Managed (or conflicting) zte_wifi7_mlo section already exists.
        if let Some(sec) = self.plan.snapshot_doc.section_by_name(SECTION).cloned() {
            match sec.get_option("zte_owner") {
                Some(LEGACY_OWNER) => self.state.legacy = true,
                Some(OWNER) => {}
                _ => {
                    self.state.reason = "同名配置由其他工具管理，未修改".to_string();
                    return;
                }
            }
            if !Self::is_mlo_ap(&sec) {
                self.state.reason = "专用配置名称已被占用，未修改现有接口".to_string();
                return;
            }
            self.state.managed = true;
            self.state.configured = sec.is_enabled();
            self.state.ssid = sec.get_option("ssid").unwrap_or("").to_string();
            self.refresh_runtime();
            if self.state.legacy {
                self.state.reason = "检测到旧版独立热点，只能关闭并移除旧配置".to_string();
            } else if !Self::intact_snapshot() {
                self.state.reason = "恢复快照缺失或损坏，已停止自动切换".to_string();
                return;
            } else if !self.state.active {
                let auto_5g = self
                    .plan
                    .snapshot_doc
                    .sections_by_type("wifi-device")
                    .any(|dev| {
                        dev.get_option("type") == Some("mac80211")
                            && dev.get_option("band") == Some("5g")
                            && dev.get_option("channel") == Some("auto")
                    });
                self.state.reason = if auto_5g {
                    "5G 信道设为 auto 会导致 MLO 5G 链路无法就绪，请改用固定信道（如 149）或关闭 MLO"
                } else {
                    "双频 MLO 尚未就绪，请检查两条链路或关闭以恢复原热点"
                }
                .to_string();
            } else if !Self::owner_matches(&sec) {
                self.state.reason =
                    "托管热点已被手动修改；关闭将恢复开启 MLO 前的原双频配置".to_string();
            }
            self.state.supported = true;
            return;
        }

        // Case 2: Candidate preflight for enabling in-place MLO.
        let backup = resolve_path(BACKUP_DIR);
        if fs::symlink_metadata(&backup).is_ok() {
            self.state.reason = "发现未完成操作的恢复快照，请先核对原无线配置".to_string();
            return;
        }
        if !command_exists("hostapd_cli") {
            self.state.reason = "缺少无线状态或配置校验工具".to_string();
            return;
        }
        if !command_exists("iw") || !command_exists("wifi") || !ubus_has_mld_set() {
            self.state.reason = "无线服务尚未提供 MLD 接口，请先检查双频热点和 hostapd".to_string();
            return;
        }
        if iw_dev_info_ok(IFNAME) || resolve_path(&format!("/sys/class/net/{IFNAME}")).exists() {
            self.state.reason = "专用接口名已被占用，未修改现有接口".to_string();
            return;
        }

        // Discover unambiguous 2g & 5g mac80211 EHT radios.
        let mut low_sec: Option<&UciOrderedSection> = None;
        let mut high_sec: Option<&UciOrderedSection> = None;
        for dev in self.plan.snapshot_doc.sections_by_type("wifi-device") {
            if !dev.is_enabled() || dev.get_option("type") != Some("mac80211") {
                continue;
            }
            let Some(ht) = dev.get_option("htmode") else {
                continue;
            };
            if !is_supported_htmode(ht) {
                continue;
            }
            match dev.get_option("band") {
                Some("2g") => {
                    if low_sec.is_some() {
                        self.state.reason = "检测到多个 2.4 GHz 射频，无法安全选择".to_string();
                        return;
                    }
                    low_sec = Some(dev);
                }
                Some("5g") => {
                    if high_sec.is_some() {
                        self.state.reason = "检测到多个 5 GHz 射频，无法安全选择".to_string();
                        return;
                    }
                    high_sec = Some(dev);
                }
                _ => {}
            }
        }

        let (Some(low), Some(high)) = (low_sec, high_sec) else {
            self.state.reason =
                "请先开启 2.4 GHz 和 5 GHz，并将两路均设为 802.11be（EHT）".to_string();
            return;
        };
        let path2 = low.get_option("path").or_else(|| low.get_option("phy"));
        let path5 = high.get_option("path").or_else(|| high.get_option("phy"));
        let idx2 = low.get_option("radio");
        let idx5 = high.get_option("radio");
        let radios_pair_ok = matches!((idx2, idx5), (Some("0"), Some("1")) | (Some("1"), Some("0")));
        if path2.map_or(true, |s| s.is_empty()) || path2 != path5 || !radios_pair_ok {
            self.state.reason =
                "两路射频需要位于同一无线设备，且 radio 编号应分别为 0 和 1".to_string();
            return;
        }
        let low_name = low.id().to_string();
        let high_name = high.id().to_string();

        // Refuse wifi-vlan / wifi-station policies.
        if self
            .plan
            .snapshot_doc
            .sections
            .iter()
            .any(|s| s.stype == "wifi-vlan" || s.stype == "wifi-station")
        {
            self.state.reason = "存在无线 VLAN 或单站策略，无法无损合并".to_string();
            return;
        }

        // Validate every wifi-iface and select the unambiguous 2g & 5g LAN AP pair.
        let mut low_ap_idx: Option<usize> = None;
        let mut source_ap_idx: Option<usize> = None;
        let mut occupied = false;

        for (idx, sec) in self.plan.snapshot_doc.sections.iter().enumerate() {
            if sec.stype != "wifi-iface" {
                continue;
            }
            let devices = sec.get_str_joined("device").unwrap_or_default();
            if matches!(
                sec.get_str_joined("mlo").as_deref(),
                Some("1" | "true" | "on" | "yes")
            ) || devices.contains(' ')
            {
                occupied = true;
            }
            if occupied || sec.get_option("ifname") == Some(IFNAME) {
                self.state.reason = "检测到自建多链路配置或同名接口，已保留原配置".to_string();
                return;
            }
            if !sec.is_enabled() || sec.get_option("mode") != Some("ap") {
                continue;
            }
            if devices == low_name {
                if low_ap_idx.is_some() {
                    self.state.reason = "2.4 GHz 有多个运行热点，无法安全合并".to_string();
                    return;
                }
                low_ap_idx = Some(idx);
            } else if devices == high_name {
                if source_ap_idx.is_some() {
                    self.state.reason = "5 GHz 有多个运行热点，无法安全合并".to_string();
                    return;
                }
                source_ap_idx = Some(idx);
            } else {
                continue;
            }

            if sec.get_option("network") != Some("lan") {
                self.state.reason =
                    "两个热点都必须直接接入 LAN，不能自动切换 VLAN 或访客网络".to_string();
                return;
            }
            if !sec
                .get_option("encryption")
                .map_or(false, is_supported_encryption)
            {
                self.state.reason = "仅支持同名的 WPA3-SAE 或 WPA2/WPA3 混合热点".to_string();
                return;
            }
            match sec.get_option("ocv") {
                None | Some("") | Some("0") => {}
                _ => {
                    self.state.reason =
                        "已启用或无法识别 OCV，不能降低信道验证策略，未合并".to_string();
                    return;
                }
            }
            match sec.get_option("ieee80211r") {
                None | Some("") | Some("0") | Some("off") | Some("no") | Some("false") => {}
                _ => {
                    self.state.reason =
                        "原热点启用了 802.11r，当前 MLO 无法保留快速漫游".to_string();
                    return;
                }
            }
            for opt in sec.option_keys() {
                if !is_allowed_ap_option(opt) {
                    self.state.reason =
                        "热点含访问控制、VLAN 或其他无法安全合并的设置，请保留原配置".to_string();
                    return;
                }
            }
        }

        let (Some(src_idx), Some(low_idx)) = (source_ap_idx, low_ap_idx) else {
            self.state.reason = "需启用一对同名同口令的 2.4 GHz 和 5 GHz 主热点".to_string();
            return;
        };

        let src_sec = &self.plan.snapshot_doc.sections[src_idx];
        let low_sec = &self.plan.snapshot_doc.sections[low_idx];
        let key = src_sec.get_option("key").unwrap_or("");
        let ssid = src_sec.get_option("ssid").unwrap_or("");
        let low_key = low_sec.get_option("key").unwrap_or("");
        let low_ssid = low_sec.get_option("ssid").unwrap_or("");

        self.state.ssid = ssid.to_string();

        let key_len = key.len();
        let ssid_len = ssid.len();
        if !(8..=63).contains(&key_len)
            || ssid_len == 0
            || ssid_len > 32
            || ssid != low_ssid
            || key != low_key
            || has_control_bytes(key)
            || has_control_bytes(ssid)
            || !is_single_line_option(src_sec, "key")
            || !is_single_line_option(src_sec, "ssid")
            || !is_single_line_option(low_sec, "key")
            || !is_single_line_option(low_sec, "ssid")
        {
            self.state.reason =
                "两路热点名称和共享口令必须一致，口令长度为 8 至 63 字节".to_string();
            return;
        }

        let mut copy_opts = Vec::new();
        for opt in COPYABLE_OPTIONS {
            if matches!(opt, "dtim_period" | "uapsd" | "uapsd_advertisement_enabled") {
                continue;
            }
            let v_src = src_sec.get_str_joined(opt).unwrap_or_default();
            let v_low = low_sec.get_str_joined(opt).unwrap_or_default();
            if v_src != v_low {
                self.state.reason =
                    "两路热点的 OCV、可见性、隔离或漫游选项不一致，无法无损合并".to_string();
                return;
            }
            if !v_src.is_empty() {
                if !is_valid_copyable_bool_val(&v_src) {
                    self.state.reason = "存在不支持的热点选项值".to_string();
                    return;
                }
                copy_opts.push((opt.to_string(), v_src));
            }
        }
        match resolve_lowlat_copy_opts(src_sec, low_sec) {
            Ok(lowlat_opts) => copy_opts.extend(lowlat_opts),
            Err(msg) => {
                self.state.reason = msg.to_string();
                return;
            }
        }

        self.plan.low_dev = low_name;
        self.plan.high_dev = high_name;
        self.plan.low_ap_idx = Some(low_idx);
        self.plan.source_ap_idx = Some(src_idx);
        self.plan.copy_opts = copy_opts;
        self.state.supported = true;
        self.state.reason =
            "原位合并为双频 WPA3-SAE 热点，强制 PMF；仅支持 WPA2 的终端将断开".to_string();
    }

    pub fn refresh_runtime(&mut self) {
        self.state.links = 0;
        self.state.active = false;
        if !self.state.managed {
            return;
        }
        let links = run_cmd_stdout("iw", &["dev", IFNAME, "info"])
            .map(|s| parse_iw_mld_links(&s))
            .unwrap_or(0);
        self.state.links = links;
        if links == 2
            && self.state.configured
            && hostapd_link_enabled(IFNAME, "0")
            && hostapd_link_enabled(IFNAME, "1")
        {
            self.state.active = true;
        }
    }

    fn owner_digest(sec: &UciOrderedSection) -> String {
        let shown = UciDoc::show_section("snapshot", sec);
        sha256_hex(shown.as_bytes())
    }

    pub fn intact_snapshot() -> bool {
        let backup = resolve_path(BACKUP_DIR);
        let Ok(meta) = fs::symlink_metadata(&backup) else {
            return false;
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return false;
        }
        for name in BACKUP_FILES {
            let p = backup.join(name);
            let Ok(m) = fs::symlink_metadata(&p) else {
                return false;
            };
            if !m.is_file() || m.file_type().is_symlink() || m.len() == 0 {
                return false;
            }
        }
        let Ok(owner) = fs::read(backup.join("owner")) else {
            return false;
        };
        let Ok(manifest) = fs::read(backup.join("manifest")) else {
            return false;
        };
        Self::backup_manifest(&backup, &owner)
            .is_ok_and(|expected| manifest == expected.as_bytes())
    }

    fn backup_manifest(backup: &Path, owner: &[u8]) -> std::io::Result<String> {
        Ok(format_sha256_manifest(&[
            ("original", &fs::read(backup.join("original"))?),
            ("aps", &fs::read(backup.join("aps"))?),
            ("enabled", &fs::read(backup.join("enabled"))?),
            ("owner", owner),
        ]))
    }

    fn owner_matches(sec: &UciOrderedSection) -> bool {
        let backup = resolve_path(BACKUP_DIR);
        let Ok(stored_owner) = fs::read_to_string(backup.join("owner")) else {
            return false;
        };
        Self::owner_digest(sec) == stored_owner.trim()
    }

    // Only automatic migration requires the AP itself to be unedited.
    fn valid_backup(&self, sec: &UciOrderedSection) -> bool {
        Self::intact_snapshot() && Self::owner_matches(sec)
    }

    /// Upgrade only an existing, verified in-place AP under the normal Wi-Fi lock.
    pub fn migrate_lowlat(&mut self) -> Result<(), &'static str> {
        const INVALID: &str = "托管热点或恢复快照不匹配，未更改配置";
        const BUSY: &str = "存在待提交的配置或无线操作，请稍后重试";
        let cfg = resolve_path(CFG_PATH);
        if self.state.pending
            || has_staged_uci()
            || !matches_snapshot(&cfg, self.plan.snapshot_id, &self.plan.snapshot_bytes)
        {
            return Err(BUSY);
        }
        // prepare() checks owner, type, ifname, mode and MLO. Reject ambiguous identities.
        let mut matches = self.plan.snapshot_doc.sections.iter().enumerate().filter(|(_, s)| {
            s.name.as_deref() == Some(SECTION) || s.get_option("ifname") == Some(IFNAME)
        });
        let (idx, sec) = matches.next().ok_or(INVALID)?;
        if !self.state.supported
            || !self.state.managed
            || self.state.legacy
            || matches.next().is_some()
            || !self.valid_backup(sec)
        {
            return Err(INVALID);
        }
        // Radio sections are outside the managed AP digest. Check that the
        // two referenced radios still identify one 2.4 GHz and one 5 GHz link.
        let devices = sec.get_str_joined("device").ok_or(INVALID)?;
        let bands = devices.split_ascii_whitespace().map(|id| {
            self.plan.snapshot_doc.section_by_id(id)
                .filter(|radio| radio.stype == "wifi-device")
                .and_then(|radio| radio.get_option("band"))
        }).collect::<Vec<_>>();
        if !matches!(bands.as_slice(), [Some("2g"), Some("5g")] | [Some("5g"), Some("2g")]) {
            return Err(INVALID);
        }
        let mut additions = String::new();
        if sec.get_entry("dtim_period").is_none() {
            additions.push_str("\toption dtim_period '1'\n");
        }
        if sec.get_entry("uapsd").is_none()
            && sec.get_entry("uapsd_advertisement_enabled").is_none()
        {
            additions.push_str("\toption uapsd '0'\n");
        }
        // Before netifd starts there is no interface to verify. A partially live
        // MLD is not that case: do not claim success or restart a link in CAC.
        if !self.state.active
            && (iw_dev_info_ok(IFNAME) || resolve_path(&format!("/sys/class/net/{IFNAME}")).exists())
        {
            return Err("双频热点尚未就绪，请稍后重试");
        }
        if additions.is_empty() {
            let settings = lowlat_settings(sec).ok_or(INVALID)?;
            if self.state.active && !hostapd_lowlat_matches(settings) {
                return Err("热点运行参数与配置不一致，请稍后重试");
            }
            return Ok(());
        }

        // Splice at the next section boundary, retaining comments and unrelated bytes.
        let original = self.plan.snapshot_bytes.clone();
        let mut text = String::from_utf8(original.clone()).map_err(|_| INVALID)?;
        let mut headers = 0;
        let mut end = 0;
        for line in text.split_inclusive('\n') {
            if line.split_ascii_whitespace().next() == Some("config") {
                if headers == idx + 1 {
                    break;
                }
                headers += 1;
            }
            end += line.len();
        }
        if !text[..end].ends_with('\n') {
            additions.insert(0, '\n');
        }
        text.insert_str(end, &additions);
        let doc = UciDoc::parse_strict(&text).map_err(|_| INVALID)?;
        let migrated = doc.section_by_name(SECTION).ok_or(INVALID)?;
        let settings = lowlat_settings(migrated).ok_or(INVALID)?;

        let backup = resolve_path(BACKUP_DIR);
        let owner = backup.join("owner");
        let manifest = backup.join("manifest");
        let old_owner = fs::read(&owner).map_err(|_| INVALID)?;
        let old_manifest = fs::read(&manifest).map_err(|_| INVALID)?;
        let digest = format!("{}\n", Self::owner_digest(migrated));
        let updated = Self::backup_manifest(&backup, digest.as_bytes()).map_err(|_| INVALID)?;
        let files: [(&Path, &[u8], &[u8]); 3] = [
            (&cfg, &original, text.as_bytes()),
            (&owner, &old_owner, digest.as_bytes()),
            (&manifest, &old_manifest, updated.as_bytes()),
        ];

        if !self.valid_backup(sec) || !save_migration(&backup, &files) {
            return Err("无法保存无线迁移记录，未更改配置");
        }
        let mut installed = self.plan.snapshot_id;
        let committed = files.iter().all(|&(path, old, new)| {
            if has_staged_uci() {
                return false;
            }
            let wireless = path == cfg.as_path();
            let Some(id) = install_file_atomic(path, new, old, wireless.then_some(installed)) else {
                return false;
            };
            if wireless {
                installed = id;
            }
            true
        }) && fs_sync()
            && self.valid_backup(migrated)
            && matches_snapshot(&cfg, installed, text.as_bytes())
            && !has_staged_uci();

        // uci-defaults runs before netifd. Never start radios at boot.
        let reload = committed && self.state.active;
        let other_aps = if reload { current_existing_aps() } else { Vec::new() };
        let ok = committed
            && (!reload
                || (run_cmd_status_code("wifi", &["reload"]) == 0
                    && self.check_running(1, text.as_bytes(), &other_aps, Some(settings))
                    && self.valid_backup(migrated)
                    && matches_snapshot(&cfg, installed, text.as_bytes())
                    && !has_staged_uci()));
        if !ok {
            if !recover_migration(reload.then_some(other_aps.as_slice()), Some(installed)) {
                return Err("无线配置或运行参数尚未恢复，已保留迁移记录");
            }
            if fs::read(&cfg).ok().as_deref() != Some(original.as_slice()) {
                return Err("无线配置被并发修改，已保留新配置和匹配的恢复快照");
            }
            return Err("无线配置迁移失败，已恢复原配置");
        }
        if !finish_migration(&backup) {
            return Err("无法确认无线迁移已完成，请稍后重试");
        }
        self.plan.snapshot_doc = doc;
        self.plan.snapshot_bytes = text.into_bytes();
        self.plan.snapshot_id = installed;
        Ok(())
    }

    fn save_backup(&mut self, candidate_sec: &UciOrderedSection) -> bool {
        let backup = resolve_path(BACKUP_DIR);
        if fs::symlink_metadata(&backup).is_ok() {
            return false;
        }
        let Some(cfg_dir) = backup.parent() else {
            return false;
        };
        let Ok(tmp_dir) = create_temp_dir(cfg_dir, ".zte-mlo-save.") else {
            return false;
        };

        let enabled_hex = format!("{}\n", sha256_hex(&self.candidate_bytes));
        let owner_hex = format!("{}\n", Self::owner_digest(candidate_sec));
        let manifest_str = format_sha256_manifest(&[
            ("original", &self.original_bytes),
            ("aps", &self.aps_bytes),
            ("enabled", enabled_hex.as_bytes()),
            ("owner", owner_hex.as_bytes()),
        ]);

        let ok = write_file_mode(&tmp_dir.join("original"), &self.original_bytes, 0o600).is_ok()
            && write_file_mode(&tmp_dir.join("aps"), &self.aps_bytes, 0o600).is_ok()
            && write_file_mode(&tmp_dir.join("enabled"), enabled_hex.as_bytes(), 0o600).is_ok()
            && write_file_mode(&tmp_dir.join("owner"), owner_hex.as_bytes(), 0o600).is_ok()
            && write_file_mode(&tmp_dir.join("manifest"), manifest_str.as_bytes(), 0o600).is_ok()
            && fs::create_dir(&backup).is_ok()
            && set_mode(&backup, 0o700).is_ok()
            && BACKUP_FILES
                .iter()
                .all(|f| fs::rename(tmp_dir.join(f), backup.join(f)).is_ok())
            && fs::remove_dir(&tmp_dir).is_ok();

        if ok {
            self.saved = true;
            self.saved_manifest = Some(manifest_str.into_bytes());
            return Self::intact_snapshot() && fs_sync();
        }
        let _ = fs::remove_dir_all(&tmp_dir);
        false
    }

    fn release_backup(&self) -> bool {
        if !Self::intact_snapshot() {
            return false;
        }
        let backup = resolve_path(BACKUP_DIR);
        let Some(ref expected_manifest) = self.saved_manifest else {
            return false;
        };
        if fs::read(backup.join("manifest")).ok().as_deref() != Some(expected_manifest.as_slice()) {
            return false;
        }
        if !fs_sync() {
            return false;
        }
        for name in BACKUP_FILES {
            if fs::remove_file(backup.join(name)).is_err() {
                return false;
            }
        }
        fs::remove_dir(&backup).is_ok()
    }

    fn allocate_addresses(&self) -> Option<[String; 3]> {
        let src_idx = self.plan.source_ap_idx?;
        let src_sec = &self.plan.snapshot_doc.sections[src_idx];

        // 1. Find seed MAC in exact precedence order.
        let mut seed: Option<String> = None;
        if let Some(m) = src_sec.get_option("macaddr") {
            seed = parse_valid_seed_mac(m);
        }
        if seed.is_none() {
            let mut candidates: Vec<PathBuf> = Vec::new();
            for phy in list_dir_prefixed("/sys/class/ieee80211", "phy") {
                candidates.push(phy.join("macaddress"));
            }
            for eth in list_dir_prefixed("/sys/class/net", "eth") {
                candidates.push(eth.join("address"));
            }
            for net in list_dir_prefixed("/sys/class/net", "") {
                candidates.push(net.join("address"));
            }
            for p in candidates {
                if let Ok(text) = fs::read_to_string(&p) {
                    for line in text.lines() {
                        if let Some(m) = parse_valid_seed_mac(line) {
                            seed = Some(m);
                            break;
                        }
                    }
                    if seed.is_some() {
                        break;
                    }
                }
            }
        }
        let seed = seed?;

        // 2. Collect all used MACs from snapshot UCI, sysfs net/ieee80211, and live `iw dev`.
        let mut used: HashSet<String> = HashSet::new();
        for sec in &self.plan.snapshot_doc.sections {
            for entry in &sec.entries {
                if matches!(
                    entry.key.as_str(),
                    "radio_macaddr" | "macaddr_base" | "macaddr" | "bssid"
                ) {
                    match &entry.value {
                        UciValue::Option(v) => extract_macs_into(v, &mut used),
                        UciValue::List(items) => {
                            for item in items {
                                extract_macs_into(item, &mut used);
                            }
                        }
                    }
                }
            }
        }
        for net in list_dir_prefixed("/sys/class/net", "") {
            if let Ok(t) = fs::read_to_string(net.join("address")) {
                extract_macs_into(&t, &mut used);
            }
        }
        for phy in list_dir_prefixed("/sys/class/ieee80211", "phy") {
            for fname in ["macaddress", "addresses"] {
                if let Ok(t) = fs::read_to_string(phy.join(fname)) {
                    extract_macs_into(&t, &mut used);
                }
            }
        }
        if let Some(iw_out) = run_cmd_stdout("iw", &["dev"]) {
            for line in iw_out.lines() {
                let mut toks = line.split_ascii_whitespace();
                let t1 = toks.next();
                let t2 = toks.next();
                if t1 == Some("addr") || (t1 == Some("-") && t2 == Some("link")) {
                    extract_macs_into(line, &mut used);
                }
            }
        }

        allocate_addresses_from_seed(OWNER, &seed, &used)
    }

    fn make_candidate(&mut self, target: u8) -> bool {
        if target == 1 {
            let Some([mld_addr, low_addr, high_addr]) = self.allocate_addresses() else {
                self.failure = "无法分配独立的 MLO 与链路地址，未更改配置".to_string();
                return false;
            };
            let (Some(low_idx), Some(src_idx)) = (self.plan.low_ap_idx, self.plan.source_ap_idx)
            else {
                return false;
            };
            let orig_ssid = self.plan.snapshot_doc.sections[src_idx]
                .get_option("ssid")
                .unwrap_or("")
                .to_string();
            let orig_key = self.plan.snapshot_doc.sections[src_idx]
                .get_option("key")
                .unwrap_or("")
                .to_string();

            // Preserve the two original AP blocks in their original file order.
            let mut aps_str = String::new();
            let mut ap_count = 0usize;
            for (idx, sec) in self.plan.snapshot_doc.sections.iter().enumerate() {
                if idx == low_idx || idx == src_idx {
                    if ap_count > 0 {
                        aps_str.push('\n');
                    }
                    aps_str.push_str(&UciDoc::export_section(sec));
                    ap_count += 1;
                }
            }
            if ap_count != 2 {
                return false;
            }
            self.aps_bytes = aps_str.into_bytes();

            // Build candidate document removing the 2 AP sections and appending zte_wifi7_mlo.
            let mut remaining = UciDoc::default();
            for (idx, sec) in self.plan.snapshot_doc.sections.iter().enumerate() {
                if idx == low_idx || idx == src_idx {
                    continue;
                }
                let mut sec = sec.clone();
                // ACS can leave the 5 GHz MLD link down. Pin only the candidate radio.
                if sec.stype == "wifi-device"
                    && sec.id() == self.plan.high_dev
                    && (sec.get_entry("channel").is_none() || sec.get_option("channel") == Some("auto"))
                {
                    sec.entries.retain(|entry| entry.key != "channel");
                    sec.entries.push(UciEntry {
                        key: "channel".into(),
                        value: UciValue::Option("149".into()),
                    });
                }
                remaining.sections.push(sec);
            }
            let mut cand = remaining.export_all();
            let quoted_ssid = uci_quote(&orig_ssid);
            let quoted_key = uci_quote(&orig_key);

            cand.push_str(&format!(
                "\nconfig wifi-iface '{SECTION}'\n\
                 \toption zte_owner '{OWNER}'\n\
                 \toption ifname '{IFNAME}'\n\
                 \tlist device '{}'\n\
                 \tlist device '{}'\n\
                 \toption macaddr '{mld_addr}'\n\
                 \tlist radio_macaddr '{low_addr}'\n\
                 \tlist radio_macaddr '{high_addr}'\n\
                 \toption mode 'ap'\n\
                 \toption network 'lan'\n\
                 \toption mlo '1'\n\
                 \toption ssid {quoted_ssid}\n\
                 \toption encryption 'sae'\n\
                 \toption key {quoted_key}\n\
                 \toption ieee80211w '2'\n\
                 \toption ieee80211r '0'\n\
                 \toption gcmp256 '1'\n\
                 \toption sae_ext_key '1'\n\
                 \toption disabled '0'\n",
                self.plan.low_dev, self.plan.high_dev
            ));
            for (opt, val) in &self.plan.copy_opts {
                cand.push_str(&format!("\toption {opt} '{val}'\n"));
            }

            // Round-trip verify candidate UCI syntax and every critical field.
            let Ok(parsed_cand) = UciDoc::parse_strict(&cand) else {
                return false;
            };
            let Some(mlo_sec) = parsed_cand.section_by_name(SECTION) else {
                return false;
            };
            let expected_devs = format!("{} {}", self.plan.low_dev, self.plan.high_dev);
            let expected_rmacs = format!("{low_addr} {high_addr}");
            if mlo_sec.get_str_joined("device").as_deref() != Some(expected_devs.as_str())
                || mlo_sec.get_option("macaddr") != Some(mld_addr.as_str())
                || mlo_sec.get_str_joined("radio_macaddr").as_deref()
                    != Some(expected_rmacs.as_str())
                || mlo_sec.get_option("ssid") != Some(orig_ssid.as_str())
                || mlo_sec.get_option("key") != Some(orig_key.as_str())
            {
                return false;
            }

            self.candidate_bytes = cand.into_bytes();
            return self.save_backup(mlo_sec);
        }

        if self.state.legacy {
            let mut doc = self.plan.snapshot_doc.clone();
            doc.sections.retain(|s| s.name.as_deref() != Some(SECTION));
            let cand = doc.export_all();
            if UciDoc::parse_strict(&cand).is_err() {
                return false;
            }
            self.candidate_bytes = cand.into_bytes();
            return true;
        }

        // Explicit disable requires the managed identity, not unchanged AP settings.
        let Some(cur_sec) = self.plan.snapshot_doc.section_by_name(SECTION) else {
            return false;
        };
        if cur_sec.get_option("zte_owner") != Some(OWNER)
            || !Self::is_mlo_ap(cur_sec)
            || !Self::intact_snapshot()
        {
            return false;
        }
        let backup = resolve_path(BACKUP_DIR);
        let Ok(manifest_bytes) = fs::read(backup.join("manifest")) else {
            return false;
        };
        self.saved_manifest = Some(manifest_bytes);

        let Ok(stored_enabled) = fs::read_to_string(backup.join("enabled")) else {
            return false;
        };
        let cur_hash = sha256_hex(&self.plan.snapshot_bytes);
        let cand_bytes = if cur_hash == stored_enabled.trim() {
            let Ok(orig) = fs::read(backup.join("original")) else {
                return false;
            };
            orig
        } else {
            // Preserve independent changes: delete managed section and append preserved APs.
            let mut doc = self.plan.snapshot_doc.clone();
            doc.sections.retain(|s| s.name.as_deref() != Some(SECTION));

            let Ok(aps_text) = fs::read_to_string(backup.join("aps")) else {
                return false;
            };
            let Ok(restored_doc) = UciDoc::parse_strict(&aps_text) else {
                return false;
            };
            for sec in restored_doc.sections_by_type("wifi-iface") {
                if let Some(ref name) = sec.name {
                    if doc.section_by_name(name).is_some() {
                        self.failure =
                            "原热点配置名称被其他接口占用，已保留当前配置及备份".to_string();
                        return false;
                    }
                }
            }
            let mut merged = doc.export_all();
            if !merged.is_empty() && !merged.ends_with('\n') {
                merged.push('\n');
            }
            if !merged.is_empty() {
                merged.push('\n');
            }
            merged.push_str(&aps_text);
            merged.into_bytes()
        };

        let Ok(cand_str) = std::str::from_utf8(&cand_bytes) else {
            return false;
        };
        let Ok(parsed) = UciDoc::parse_strict(cand_str) else {
            return false;
        };
        if parsed.section_by_name(SECTION).is_some() {
            return false;
        }
        self.candidate_bytes = cand_bytes;
        true
    }

    fn prepare_original_aps(&mut self) -> bool {
        if self.aps_bytes.is_empty() {
            let backup = resolve_path(BACKUP_DIR);
            let Ok(bytes) = fs::read(backup.join("aps")) else {
                return false;
            };
            self.aps_bytes = bytes;
        }
        let Ok(aps_str) = std::str::from_utf8(&self.aps_bytes) else {
            return false;
        };
        let Ok(aps_doc) = UciDoc::parse_strict(aps_str) else {
            return false;
        };
        let ifaces: Vec<&UciOrderedSection> = aps_doc.sections_by_type("wifi-iface").collect();
        if ifaces.len() < 2 {
            return false;
        }
        self.expect_2 = None;
        self.expect_5 = None;

        for sec in &ifaces[..2] {
            let Some(dev) = sec.get_option("device") else {
                return false;
            };
            let Some(dev_sec) = self.plan.snapshot_doc.section_by_id(dev) else {
                return false;
            };
            let Some(band) = dev_sec.get_option("band") else {
                return false;
            };
            let Some(ssid) = sec.get_option("ssid") else {
                return false;
            };
            let addr_raw = sec.get_option("macaddr").unwrap_or("");
            let addr_lower = if matches!(addr_raw, "" | "random" | "auto") {
                String::new()
            } else {
                addr_raw.to_ascii_lowercase()
            };
            let exp = ExpectedAp {
                ssid: ssid.to_string(),
                addr_lower,
            };
            match band {
                "2g" => self.expect_2 = Some(exp),
                "5g" => self.expect_5 = Some(exp),
                _ => return false,
            }
        }
        self.expect_2.is_some() && self.expect_5.is_some()
    }

    /// Verify both restored original APs are live and `state=ENABLED` on the right band/BSSID/SSID.
    pub fn original_aps_ready(&self, after_aps: &[(String, u8)]) -> bool {
        // Keep release verification marker live against LTO + strip.
        let _ = std::hint::black_box(b"zte-wifi7-v2 original_aps_ready");
        let mut seen2 = false;
        let mut seen5 = false;

        for (dev, band) in after_aps {
            let exp = match *band {
                2 => self.expect_2.as_ref(),
                5 => self.expect_5.as_ref(),
                _ => continue,
            };
            let Some(exp) = exp else { continue };
            let Some(status) = run_cmd_stdout("hostapd_cli", &["-i", dev, "status"]) else {
                continue;
            };
            if check_hostapd_original_ap(&status, dev, *band, &exp.ssid, &exp.addr_lower) {
                if *band == 2 {
                    seen2 = true;
                } else {
                    seen5 = true;
                }
            }
        }
        seen2 && seen5
    }

    fn check_running(
        &mut self,
        target: u8,
        expected_cfg: &[u8],
        other_aps: &[(String, u8)],
        lowlat: Option<(u16, bool)>,
    ) -> bool {
        let cfg = resolve_path(CFG_PATH);
        let mld_net = resolve_path(&format!("/sys/class/net/{IFNAME}"));
        for _ in 0..150 {
            if fs::read(&cfg).ok().as_deref() != Some(expected_cfg) {
                return false;
            }
            let after = current_existing_aps();
            if target == 1 {
                self.state.managed = true;
                self.state.configured = true;
                self.refresh_runtime();
                if self.state.active
                    && (self.state.legacy || after.as_slice() == other_aps)
                    && lowlat.map_or(true, hostapd_lowlat_matches)
                {
                    return true;
                }
            } else if !iw_dev_info_ok(IFNAME) && !mld_net.exists() {
                if self.state.legacy {
                    if self.before_aps == after {
                        return true;
                    }
                } else if self.original_aps_ready(&after) {
                    return true;
                }
            }
            poll_sleep_tick();
        }
        false
    }

    /// Execute the full atomic apply + verify + rollback lifecycle (called inside background worker
    /// or directly in synchronous unit tests).
    pub fn run_apply(&mut self, target: u8, previous: u8) {
        self.failure = "无线配置准备失败，未应用变更".to_string();

        if !command_exists("iw") || !command_exists("wifi") || !command_exists("hostapd_cli") {
            self.failure = "缺少无线状态或重载工具，未应用配置".to_string();
            self.finish(previous);
            return;
        }

        self.before_aps = current_existing_aps();
        if target == 1 {
            let has2 = self.before_aps.iter().any(|(_, b)| *b == 2);
            let has5 = self.before_aps.iter().any(|(_, b)| *b == 5);
            if self.before_aps.len() != 2 || !has2 || !has5 {
                self.failure = "请先确认现有 2.4 GHz 和 5 GHz 热点均在运行".to_string();
                self.finish(previous);
                return;
            }
        }

        self.original_bytes = self.plan.snapshot_bytes.clone();
        if !self.make_candidate(target) {
            self.finish(previous);
            return;
        }
        if !self.state.legacy && !self.prepare_original_aps() {
            self.failure = "原热点快照与射频配置不匹配，未应用变更".to_string();
            self.finish(previous);
            return;
        }
        if has_staged_uci() || !install_cfg_atomic(&self.candidate_bytes, &self.original_bytes) {
            self.failure = "检测到暂存或并发变更，未应用无线配置".to_string();
            self.finish(previous);
            return;
        }
        self.changed = true;

        if run_cmd_status_code("wifi", &["reload"]) != 0 {
            self.finish(previous);
            return;
        }

        let cfg = resolve_path(CFG_PATH);
        let cand_clone = self.candidate_bytes.clone();
        let mut ready = self.check_running(target, &cand_clone, &[], None);
        // OpenWrt partial `wifi reload` can leave `zte-mld0` degraded at links=1;
        // escalate once to full `wifi down && wifi up` unless DFS CAC is active.
        if !ready
            && target == 1
            && self.state.links == 1
            && !hostapd_any_dfs_cac(IFNAME)
            && fs::read(&cfg).ok().as_deref() == Some(cand_clone.as_slice())
        {
            let _ = run_cmd_status_code("wifi", &["down"]);
            if run_cmd_status_code("wifi", &["up"]) == 0 {
                ready = self.check_running(target, &cand_clone, &[], None);
            }
        }
        if !ready || fs::read(&cfg).ok().as_deref() != Some(cand_clone.as_slice()) {
            // Never interrupt a partially restored AP pair or restart DFS CAC on timeout.
            if target == 0 && !iw_dev_info_ok(IFNAME) {
                self.changed = false;
                self.failure =
                    "未确认原热点全部恢复，已保留当前配置。请通过有线连接核对两个频段的 hostapd 状态。"
                        .to_string();
            }
            self.finish(previous);
            return;
        }

        self.changed = false;
        self.failure.clear();
        if target == 0 && !self.state.legacy && !self.release_backup() {
            self.failure = "已恢复原热点，快照未完全清理，请检查快照目录".to_string();
        }
        self.finish(previous);
    }

    fn finish(&mut self, previous: u8) {
        let cfg = resolve_path(CFG_PATH);
        if self.changed {
            if install_cfg_atomic(&self.original_bytes, &self.candidate_bytes) {
                self.changed = false;
                let orig_clone = self.original_bytes.clone();
                if run_cmd_status_code("wifi", &["reload"]) == 0
                    && self.check_running(previous, &orig_clone, &[], None)
                    && fs::read(&cfg).ok().as_deref() == Some(orig_clone.as_slice())
                {
                    self.failure = "未确认无线变更生效，已恢复原配置".to_string();
                } else {
                    self.failure =
                        "已恢复原配置，但无线运行状态尚未恢复，请通过有线连接检查".to_string();
                }
            } else {
                self.failure =
                    "无线配置被并发修改或恢复失败，未覆盖新配置，请人工检查".to_string();
            }
        }

        if self.saved
            && !self.changed
            && !self.failure.is_empty()
            && fs::read(&cfg).ok().as_deref() == Some(self.original_bytes.as_slice())
            && !self.release_backup()
        {
            self.failure = "已保留原配置，恢复快照发生变化，请检查快照目录".to_string();
        }

        let state_dir = resolve_path(STATE_DIR);
        let _ = fs::create_dir_all(&state_dir);
        let res_new = state_dir.join("result.new");
        let res_final = state_dir.join("result");
        if fs::write(&res_new, format!("{}\n", self.failure)).is_ok() {
            let _ = fs::rename(&res_new, &res_final);
        }
    }

    /// Heal degraded MLO (`links < 2`) after partial `wifi reload` by issuing full
    /// `wifi down && wifi up`, refusing to interrupt active DFS CAC.
    pub fn heal_mlo(&mut self) -> Result<bool, &'static str> {
        if !self.state.configured || !self.state.managed {
            return Err("当前未启用受管 MLO，无需修复");
        }
        if has_staged_uci() {
            return Err("请先应用或撤销其他待提交的 UCI 配置");
        }
        if !command_exists("iw") || !command_exists("wifi") || !command_exists("hostapd_cli") {
            return Err("缺少无线状态或重载工具，无法执行 MLO 修复");
        }
        self.refresh_runtime();
        if self.state.active && self.state.links >= 2 {
            return Ok(false);
        }
        if hostapd_any_dfs_cac(IFNAME) {
            return Err("DFS 雷达检测进行中，暂不重启无线");
        }
        let _ = run_cmd_status_code("wifi", &["down"]);
        if run_cmd_status_code("wifi", &["up"]) != 0 {
            return Err("完整重启无线失败，请检查无线配置");
        }
        for _ in 0..40 {
            self.refresh_runtime();
            if self.state.active && self.state.links >= 2 {
                self.state.last_error.clear();
                return Ok(true);
            }
            if hostapd_any_dfs_cac(IFNAME) {
                return Err("已触发完整无线重启，5 GHz 正在进行 DFS 雷达检测");
            }
            poll_sleep_tick();
        }
        Err("完整重启无线后仍未恢复双链路，请检查射频信道与带宽配置")
    }
}

fn hostapd_any_dfs_cac(ifname: &str) -> bool {
    let mut got_any_status = false;
    for link_id in ["0", "1"] {
        if let Some(status) = run_cmd_stdout("hostapd_cli", &["-i", ifname, "-l", link_id, "status"])
        {
            got_any_status = true;
            if status.lines().any(|l| {
                matches!(
                    l,
                    "state=DFS" | "state=COUNTRY_UPDATE" | "state=HT_SCAN" | "cac_time_left_seconds=1"
                ) || (l.starts_with("cac_time_left_seconds=") && l != "cac_time_left_seconds=0")
            }) {
                return true;
            }
        }
    }
    // Fail closed if hostapd_cli could not query either link (e.g. hostapd busy/restarting).
    !got_any_status
}

fn lowlat_settings(sec: &UciOrderedSection) -> Option<(u16, bool)> {
    // The original managed AP can omit either option. Use the same defaults
    // as wifi-scripts' wireless.wifi-iface schema, not the migration values.
    let dtim = match sec.get_entry("dtim_period") {
        None => 2,
        Some(_) => parse_dtim_period(sec.get_option("dtim_period")?)?,
    };
    let uapsd = match extract_ap_uapsd(sec).ok()? {
        Some((_, _, value)) => value,
        None if sec.get_entry("uapsd").is_none()
            && sec.get_entry("uapsd_advertisement_enabled").is_none() => true,
        None => return None,
    };
    Some((dtim, uapsd))
}

fn hostapd_lowlat_matches((dtim, uapsd): (u16, bool)) -> bool {
    // Query each running BSS, not netifd's input files or an old ENABLED AP.
    ["", ".link1"].iter().enumerate().all(|(id, suffix)| {
        let object = format!("hostapd.{IFNAME}{suffix}");
        let Some(status) = run_cmd_stdout("ubus", &["call", &object, "get_status"]) else {
            return false;
        };
        let values = run_cmd_stdout("jsonfilter", &[
            "-s", &status, "-e", "@.ifname", "-e", "@.mld_link_id", "-e", "@.status",
            "-e", "@.dtim_period", "-e", "@.uapsd_advertisement_enabled",
        ]);
        let expected = format!("{IFNAME}\n{id}\nENABLED\n{dtim}\n{}", u8::from(uapsd));
        values.is_some_and(|s| s.trim_end() == expected)
    })
}

fn extract_ap_uapsd(
    sec: &UciOrderedSection,
) -> Result<Option<(String, String, bool)>, &'static str> {
    let u_short = sec.get_str_joined("uapsd").unwrap_or_default();
    let u_long = sec
        .get_str_joined("uapsd_advertisement_enabled")
        .unwrap_or_default();

    let parsed_short = if u_short.is_empty() {
        None
    } else {
        let Some(b) = normalize_uci_bool(&u_short) else {
            return Err("存在不支持的热点选项值");
        };
        Some((u_short, b))
    };

    let parsed_long = if u_long.is_empty() {
        None
    } else {
        let Some(b) = normalize_uci_bool(&u_long) else {
            return Err("存在不支持的热点选项值");
        };
        Some((u_long, b))
    };

    match (parsed_short, parsed_long) {
        (None, None) => Ok(None),
        (Some((v, b)), None) => Ok(Some(("uapsd".to_string(), v, b))),
        (None, Some((v, b))) => Ok(Some(("uapsd_advertisement_enabled".to_string(), v, b))),
        (Some((_, bs)), Some((vl, bl))) => {
            if bs != bl {
                Err("同一热点的 U-APSD 选项存在冲突，无法无损合并")
            } else {
                Ok(Some(("uapsd_advertisement_enabled".to_string(), vl, bl)))
            }
        }
    }
}

fn resolve_lowlat_copy_opts(
    src_sec: &UciOrderedSection,
    low_sec: &UciOrderedSection,
) -> Result<Vec<(String, String)>, &'static str> {
    let mut out = Vec::with_capacity(2);

    let dtim_src = src_sec.get_str_joined("dtim_period").unwrap_or_default();
    let dtim_low = low_sec.get_str_joined("dtim_period").unwrap_or_default();
    let p_src = if dtim_src.is_empty() {
        None
    } else {
        let Some(n) = parse_dtim_period(&dtim_src) else {
            return Err("存在不支持的热点选项值");
        };
        Some(n)
    };
    let p_low = if dtim_low.is_empty() {
        None
    } else {
        let Some(n) = parse_dtim_period(&dtim_low) else {
            return Err("存在不支持的热点选项值");
        };
        Some(n)
    };
    let resolved_dtim = match (p_src, p_low) {
        (None, None) => "1".to_string(),
        (Some(n), None) | (None, Some(n)) => n.to_string(),
        (Some(n5), Some(n2)) if n5 == n2 => n5.to_string(),
        (Some(_), Some(_)) => {
            return Err("两路热点的 DTIM 周期或 U-APSD 选项不一致，无法无损合并");
        }
    };
    out.push(("dtim_period".to_string(), resolved_dtim));

    let u_src = extract_ap_uapsd(src_sec)?;
    let u_low = extract_ap_uapsd(low_sec)?;
    match (u_src, u_low) {
        (None, None) => out.push(("uapsd".to_string(), "0".to_string())),
        (Some((k, v, _)), None) | (None, Some((k, v, _))) => out.push((k, v)),
        (Some((k5, v5, b5)), Some((_, _, b2))) if b5 == b2 => out.push((k5, v5)),
        (Some(_), Some(_)) => {
            return Err("两路热点的 DTIM 周期或 U-APSD 选项不一致，无法无损合并");
        }
    }

    Ok(out)
}

fn is_single_line_option(sec: &UciOrderedSection, key: &str) -> bool {
    match sec.get_entry(key) {
        Some(UciValue::Option(s)) => !s.contains('\n'),
        _ => false,
    }
}

fn ubus_has_mld_set() -> bool {
    run_cmd_stdout("ubus", &["-v", "list", "hostapd"])
        .map(|s| s.contains("\"mld_set\""))
        .unwrap_or(false)
}

fn iw_dev_info_ok(ifname: &str) -> bool {
    run_cmd_status_code("iw", &["dev", ifname, "info"]) == 0
}

fn hostapd_link_enabled(ifname: &str, link_id: &str) -> bool {
    run_cmd_stdout("hostapd_cli", &["-i", ifname, "-l", link_id, "status"])
        .map(|s| s.lines().any(|l| l == "state=ENABLED"))
        .unwrap_or(false)
}

fn current_existing_aps() -> Vec<(String, u8)> {
    run_cmd_stdout("iw", &["dev"])
        .map(|s| parse_existing_aps(&s, IFNAME))
        .unwrap_or_default()
}

pub fn has_staged_uci() -> bool {
    // 1. /tmp/.uci/*
    if dir_has_nonempty_file(&resolve_path("/tmp/.uci")) {
        return true;
    }
    // 2. /var/run/rpcd/uci-*/*
    for d in list_dir_prefixed("/var/run/rpcd", "uci-") {
        if dir_has_nonempty_file(&d) {
            return true;
        }
    }
    // 3. /var/run/rpcd/snapshot-files/*
    if dir_has_nonempty_file(&resolve_path("/var/run/rpcd/snapshot-files")) {
        return true;
    }
    // 4. /var/run/uci/wireless
    let uci_w = resolve_path("/var/run/uci/wireless");
    if let Ok(m) = fs::metadata(&uci_w) {
        if m.is_file() && m.len() > 0 {
            return true;
        }
    }
    false
}

fn dir_has_nonempty_file(dir: &Path) -> bool {
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    for entry in rd.flatten() {
        if let Ok(meta) = fs::metadata(entry.path()) {
            if meta.is_file() && meta.len() > 0 {
                return true;
            }
        }
    }
    false
}

fn sync_directory(dir: &Path) -> bool {
    fs::File::open(dir).and_then(|f| f.sync_all()).is_ok()
}

// The six text fields are the old/new pairs for wireless, owner and manifest.
// Publish one checksummed, private undo record before changing any of them.
fn save_migration(backup: &Path, files: &[(&Path, &[u8], &[u8]); 3]) -> bool {
    let journal = backup.join(MIGRATION_UNDO);
    let fields: Vec<_> = files.iter().flat_map(|&(_, old, new)| [old, new]).collect();
    if fields.iter().any(|v| v.contains(&0)) || fs::symlink_metadata(&journal).is_ok() {
        return false;
    }
    let data = fields.join(&0);
    let Some(dir) = backup.parent() else { return false };
    let Ok((tmp, mut f)) = create_temp_file(dir, ".zte-mlo-undo.", 0o600) else {
        return false;
    };
    let ok = f.write_all(&sha256_bytes(&data)).is_ok()
        && f.write_all(&data).is_ok()
        && f.sync_all().is_ok()
        && fs::rename(&tmp, &journal).is_ok()
        && sync_directory(backup);
    if !ok {
        let _ = fs::remove_file(tmp);
    }
    ok
}

fn finish_migration(backup: &Path) -> bool {
    fs::remove_file(backup.join(MIGRATION_UNDO)).is_ok() && sync_directory(backup)
}

fn recover_migration(reload: Option<&[(String, u8)]>, installed: Option<FileId>) -> bool {
    let backup = resolve_path(BACKUP_DIR);
    let journal = backup.join(MIGRATION_UNDO);
    match fs::symlink_metadata(&backup) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return false,
        Err(e) => return e.kind() == std::io::ErrorKind::NotFound,
    }
    match fs::symlink_metadata(&journal) {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return false,
        Err(e) => return e.kind() == std::io::ErrorKind::NotFound,
    }
    let Ok(data) = fs::read(&journal) else { return false };
    if data.len() < 32 || data[..32] != sha256_bytes(&data[32..]) {
        return false;
    }
    let fields = data[32..].split(|&b| b == 0).collect::<Vec<_>>();
    let Ok([old, new, owner0, owner1, manifest0, manifest1]): Result<[&[u8]; 6], _> =
        fields.try_into()
    else {
        return false;
    };

    let cfg = resolve_path(CFG_PATH);
    let Ok(cfg_meta) = fs::symlink_metadata(&cfg) else { return false };
    if !cfg_meta.is_file()
        || !BACKUP_FILES.iter().all(|name| {
            fs::symlink_metadata(backup.join(name)).is_ok_and(|m| m.is_file() && m.len() > 0)
        })
    {
        return false;
    }
    // Validate the *entire* replacement set before the first rollback rename.
    // An interrupted rollback can itself leave any mix of old and new files.
    let owner = backup.join("owner");
    let manifest = backup.join("manifest");
    let (Ok(live), Ok(own), Ok(meta)) = (fs::read(&cfg), fs::read(&owner), fs::read(&manifest))
    else {
        return false;
    };
    if (own != owner0 && own != owner1) || (meta != manifest0 && meta != manifest1) {
        return false;
    }
    // Never overwrite a concurrent edit. Only repair metadata for a
    // managed AP whose digest is one of the two journalled identities.
    let live_id = (cfg_meta.dev(), cfg_meta.ino());
    let edited = live != old && (live != new || installed.is_some_and(|id| id != live_id));
    let wanted = if edited { live.as_slice() } else { old };
    let Ok(text) = std::str::from_utf8(wanted) else { return false };
    let Ok(doc) = UciDoc::parse_strict(text) else { return false };
    let Some(sec) = doc.section_by_name(SECTION) else { return false };
    let actual = Wifi7Context::owner_digest(sec);
    let (digest, record) = if actual == String::from_utf8_lossy(owner0).trim() {
        (owner0, manifest0)
    } else if edited && actual == String::from_utf8_lossy(owner1).trim() {
        (owner1, manifest1)
    } else {
        return false;
    };
    if !Wifi7Context::backup_manifest(&backup, digest).is_ok_and(|m| m.as_bytes() == record) {
        return false;
    }
    let restore: [(&Path, &[u8], &[u8]); 3] = [
        (&cfg, &live, wanted),
        (&owner, &own, digest),
        (&manifest, &meta, record),
    ];
    // An interrupted exchange may hold a displaced external edit. Never
    // discard it or remove the journal unless it is one of our two versions.
    let swap = backup.join(MIGRATION_SWAP);
    match fs::symlink_metadata(&swap) {
        Ok(m) if m.is_file() && fs::read(&swap).is_ok_and(|v| v == old || v == new)
            && fs::remove_file(&swap).is_ok() => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        _ => return false,
    }
    let matches = || restore.iter().all(|&(path, _, target)| {
        fs::read(path).ok().as_deref() == Some(target)
    });
    if !restore.iter().all(|&(path, current, target)| {
        let id = (path == cfg.as_path()).then_some(live_id);
        current == target || install_file_atomic(path, target, current, id).is_some()
    }) || !fs_sync() || !matches() {
        return false;
    }
    if let Some(other_aps) = reload {
        let Some(settings) = lowlat_settings(sec) else { return false };
        // Do not apply another writer's changes. In that case only attest
        // the already running AP, retaining the journal on a mismatch.
        if has_staged_uci()
            || (!edited && run_cmd_status_code("wifi", &["reload"]) != 0)
            || !Wifi7Context::new().check_running(1, wanted, other_aps, Some(settings))
            || !matches()
            || has_staged_uci()
        {
            return false;
        }
    }
    finish_migration(&backup)
}

fn install_cfg_atomic(new_bytes: &[u8], expected_current: &[u8]) -> bool {
    install_file_atomic(&resolve_path(CFG_PATH), new_bytes, expected_current, None).is_some()
}

// libuci locks the package inode but drops that lock *before* its rename.
// Exchange keeps the actual displaced inode available for post-commit checks.
fn exchange_files(a: &Path, b: &Path) -> bool {
    use std::os::raw::c_char;
    let (Ok(a), Ok(b)) = (
        CString::new(a.as_os_str().as_bytes()),
        CString::new(b.as_os_str().as_bytes()),
    ) else {
        return false;
    };
    #[cfg(target_os = "macos")]
    {
        extern "C" {
            fn renamex_np(from: *const c_char, to: *const c_char, flags: u32) -> i32;
        }
        const RENAME_SWAP: u32 = 0x0000_0002;
        unsafe { renamex_np(a.as_ptr(), b.as_ptr(), RENAME_SWAP) == 0 }
    }
    #[cfg(not(target_os = "macos"))]
    {
        extern "C" {
            fn renameat2(afd: i32, a: *const c_char, bfd: i32, b: *const c_char, flags: u32) -> i32;
        }
        const AT_FDCWD: i32 = -100;
        const RENAME_EXCHANGE: u32 = 2;
        unsafe { renameat2(AT_FDCWD, a.as_ptr(), AT_FDCWD, b.as_ptr(), RENAME_EXCHANGE) == 0 }
    }
}

fn matches_snapshot(path: &Path, id: FileId, expected: &[u8]) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && (m.dev(), m.ino()) == id)
        && fs::read(path).ok().as_deref() == Some(expected)
}

fn matches_file(path: &Path, file: &fs::File, expected: &[u8]) -> bool {
    file.metadata().is_ok_and(|m| matches_snapshot(path, (m.dev(), m.ino()), expected))
}

fn install_file_atomic(
    cfg: &Path, new_bytes: &[u8], expected_current: &[u8], snapshot: Option<FileId>,
) -> Option<FileId> {
    let old = fs::File::open(cfg).ok()?;
    if unsafe { flock(old.as_raw_fd(), LOCK_EX | LOCK_NB) } != 0
        || snapshot.is_some_and(|id| !old.metadata().is_ok_and(|m| (m.dev(), m.ino()) == id))
    {
        return None;
    }
    let wireless = resolve_path(CFG_PATH);
    let (tmp, mut f) = create_temp_file(wireless.parent()?, ".zte-wifi7.", 0o600).ok()?;
    if unsafe { flock(f.as_raw_fd(), LOCK_EX | LOCK_NB) } != 0
        || f.write_all(new_bytes).is_err()
        || f.sync_all().is_err()
        || !matches_file(cfg, &old, expected_current)
    {
        let _ = fs::remove_file(tmp);
        return None;
    }
    // The journalled wireless replacement must remain discoverable if killed
    // between the exchange and verification. Never replace an unresolved swap.
    let staged = if snapshot.is_some() {
        let swap = resolve_path(BACKUP_DIR).join(MIGRATION_SWAP);
        let linked = fs::hard_link(&tmp, &swap).is_ok();
        let _ = fs::remove_file(tmp);
        if !linked { return None; }
        swap
    } else {
        tmp
    };
    if !publish_checked(cfg, &old, expected_current, &staged, &f, new_bytes) {
        return None;
    }
    f.metadata().ok().map(|m| (m.dev(), m.ino()))
}

fn publish_checked(
    cfg: &Path, old: &fs::File, expected: &[u8], staged: &Path, new: &fs::File, replacement: &[u8],
) -> bool {
    if !exchange_files(staged, cfg) {
        let _ = fs::remove_file(staged);
        return false;
    }
    if matches_file(staged, old, expected) {
        return fs::remove_file(staged).is_ok() && matches_file(cfg, new, replacement);
    }
    // A writer won the gap after our last check. Swap its file back only
    // while ours is still installed. Keep any subsequent competing edit.
    if matches_file(cfg, new, replacement)
        && exchange_files(staged, cfg)
        && matches_file(staged, new, replacement)
    {
        let _ = fs::remove_file(staged);
    }
    false
}

fn poll_sleep_tick() {
    if let Ok(ms_str) = std::env::var("ZTE_WIFI7_POLL_MS") {
        if let Ok(ms) = ms_str.parse::<u64>() {
            if ms > 0 {
                std::thread::sleep(Duration::from_millis(ms));
            }
            return;
        }
    }
    if has_sysroot() && command_exists("sleep") {
        let _ = run_cmd_status_code("sleep", &["1"]);
        return;
    }
    std::thread::sleep(Duration::from_secs(1));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::env;
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Mutex;

    static TEST_ENV_LOCK: Mutex<()> = Mutex::new(());

    struct TestEnvGuard {
        root: PathBuf,
        old_sysroot: Option<String>,
        old_path: Option<String>,
        old_poll_ms: Option<String>,
    }

    impl TestEnvGuard {
        fn new(prefix: &str) -> Self {
            let root = create_temp_dir(&env::temp_dir(), prefix).expect("temp dir");
            let old_sysroot = env::var("ZTE_SYSROOT").ok();
            let old_path = env::var("PATH").ok();
            let old_poll_ms = env::var("ZTE_WIFI7_POLL_MS").ok();

            env::set_var("ZTE_SYSROOT", &root);
            let new_path = match &old_path {
                Some(p) => format!("{}:{p}", root.display()),
                None => format!("{}:/usr/bin:/bin", root.display()),
            };
            env::set_var("PATH", new_path);
            env::set_var("ZTE_WIFI7_POLL_MS", "0");

            Self {
                root,
                old_sysroot,
                old_path,
                old_poll_ms,
            }
        }

        fn write(&self, rel: &str, content: &str, exec: bool) {
            let path = self.root.join(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).expect("create parent");
            }
            fs::write(&path, content).expect("write fixture file");
            if exec {
                fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod");
            }
        }

        fn install_mock_bins(&self) {
            self.write("iw", "#!/bin/sh\n[ \"$1\" = dev ] && [ \"$#\" = 1 ] && exit 0\nexit 1\n", true);
            self.write("wifi", "#!/bin/sh\nexit 0\n", true);
            self.write("hostapd_cli", "#!/bin/sh\nexit 0\n", true);
            self.write("ubus", "#!/bin/sh\necho '\"mld_set\": {}'\n", true);
            self.write("sync", "#!/bin/sh\nexit 0\n", true);
            self.write("sleep", "#!/bin/sh\nexit 0\n", true);
        }
    }

    impl Drop for TestEnvGuard {
        fn drop(&mut self) {
            match &self.old_sysroot {
                Some(v) => env::set_var("ZTE_SYSROOT", v),
                None => env::remove_var("ZTE_SYSROOT"),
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

    fn make_wireless_cfg(extra_2g: &str, extra_5g: &str) -> String {
        format!(
            "config wifi-device 'radio0'\n\
             \toption type 'mac80211'\n\
             \toption path 'test/phy'\n\
             \toption band '2g'\n\
             \toption radio '0'\n\
             \toption htmode 'EHT20'\n\n\
             config wifi-device 'radio1'\n\
             \toption type 'mac80211'\n\
             \toption path 'test/phy'\n\
             \toption band '5g'\n\
             \toption radio '1'\n\
             \toption htmode 'EHT160'\n\n\
             config wifi-iface 'default_radio0'\n\
             \toption device 'radio0'\n\
             \toption mode 'ap'\n\
             \toption network 'lan'\n\
             \toption ssid 'ParityHome'\n\
             \toption key '12345678'\n\
             \toption encryption 'sae-mixed'\n\
             \toption ocv '0'\n\
             \toption ieee80211r '0'\n\
             \toption disabled '0'\n\
             {extra_2g}\n\
             config wifi-iface 'default_radio1'\n\
             \toption device 'radio1'\n\
             \toption macaddr '02:00:00:00:00:4d'\n\
             \toption mode 'ap'\n\
             \toption network 'lan'\n\
             \toption ssid 'ParityHome'\n\
             \toption key '12345678'\n\
             \toption encryption 'sae-mixed'\n\
             \toption ocv '0'\n\
             \toption ieee80211r '0'\n\
             \toption disabled '0'\n\
             {extra_5g}"
        )
    }

    fn parse_pair(extra_2g: &str, extra_5g: &str) -> (UciOrderedSection, UciOrderedSection) {
        let doc = UciDoc::parse_strict(&make_wireless_cfg(extra_2g, extra_5g)).expect("valid uci");
        let low = doc.section_by_name("default_radio0").expect("2g").clone();
        let src = doc.section_by_name("default_radio1").expect("5g").clone();
        (src, low)
    }

    #[test]
    fn test_resolve_lowlat_copy_opts_defaults_and_user_overrides() {
        // 1. Both unset -> defaults dtim_period='1', uapsd='0'
        let (src, low) = parse_pair("", "");
        assert_eq!(
            resolve_lowlat_copy_opts(&src, &low).unwrap(),
            vec![
                ("dtim_period".to_string(), "1".to_string()),
                ("uapsd".to_string(), "0".to_string()),
            ]
        );

        // 2. 5G AP has dtim_period='1', uapsd='0' while 2.4G AP unset -> allowed and preserved
        let (src, low) = parse_pair("", "\toption dtim_period '1'\n\toption uapsd '0'\n");
        assert_eq!(
            resolve_lowlat_copy_opts(&src, &low).unwrap(),
            vec![
                ("dtim_period".to_string(), "1".to_string()),
                ("uapsd".to_string(), "0".to_string()),
            ]
        );

        // 3. Explicit user custom values on both APs -> preserved
        let (src, low) = parse_pair(
            "\toption dtim_period '3'\n\toption uapsd '1'\n",
            "\toption dtim_period '3'\n\toption uapsd '1'\n",
        );
        assert_eq!(
            resolve_lowlat_copy_opts(&src, &low).unwrap(),
            vec![
                ("dtim_period".to_string(), "3".to_string()),
                ("uapsd".to_string(), "1".to_string()),
            ]
        );

        // 3b. Explicit user custom values on 2.4G AP only (5G AP left unset to stay compatible) -> preserved
        let (src, low) = parse_pair("\toption dtim_period '3'\n\toption uapsd '1'\n", "");
        assert_eq!(
            resolve_lowlat_copy_opts(&src, &low).unwrap(),
            vec![
                ("dtim_period".to_string(), "3".to_string()),
                ("uapsd".to_string(), "1".to_string()),
            ]
        );

        // 4. Canonical uapsd_advertisement_enabled on 5G AP only -> preserved without injecting uapsd
        let (src, low) = parse_pair(
            "",
            "\toption dtim_period '4'\n\toption uapsd_advertisement_enabled '1'\n",
        );
        assert_eq!(
            resolve_lowlat_copy_opts(&src, &low).unwrap(),
            vec![
                ("dtim_period".to_string(), "4".to_string()),
                ("uapsd_advertisement_enabled".to_string(), "1".to_string()),
            ]
        );

        // 5. Semantically equivalent alias across bands -> allowed
        let (src, low) = parse_pair(
            "\toption uapsd_advertisement_enabled 'off'\n",
            "\toption uapsd '0'\n",
        );
        assert_eq!(
            resolve_lowlat_copy_opts(&src, &low).unwrap(),
            vec![
                ("dtim_period".to_string(), "1".to_string()),
                ("uapsd".to_string(), "0".to_string()),
            ]
        );

        // 6. Conflicting explicit values across bands or within one AP -> rejected
        let (src, low) = parse_pair("\toption dtim_period '3'\n", "\toption dtim_period '1'\n");
        assert!(resolve_lowlat_copy_opts(&src, &low).is_err());

        let (src, low) = parse_pair("\toption uapsd '1'\n", "\toption uapsd '0'\n");
        assert!(resolve_lowlat_copy_opts(&src, &low).is_err());

        let (src, low) = parse_pair(
            "",
            "\toption uapsd '0'\n\toption uapsd_advertisement_enabled '1'\n",
        );
        assert!(resolve_lowlat_copy_opts(&src, &low).is_err());

        // 7. Invalid values rejected
        let (src, low) = parse_pair("", "\toption dtim_period '0'\n");
        assert!(resolve_lowlat_copy_opts(&src, &low).is_err());
        let (src, low) = parse_pair("", "\toption dtim_period '256'\n");
        assert!(resolve_lowlat_copy_opts(&src, &low).is_err());
        let (src, low) = parse_pair("", "\toption uapsd '2'\n");
        assert!(resolve_lowlat_copy_opts(&src, &low).is_err());
    }

    fn migration_files() -> Vec<Vec<u8>> {
        let mut files = vec![fs::read(resolve_path(CFG_PATH)).unwrap()];
        for name in BACKUP_FILES {
            files.push(fs::read(resolve_path(BACKUP_DIR).join(name)).unwrap());
        }
        files
    }

    fn managed_ap(env: &TestEnvGuard, opts: &[(&str, &str)]) -> Wifi7Context {
        env.install_mock_bins();
        env.write("etc/config/wireless", &make_wireless_cfg("", ""), false);
        let mut ctx = Wifi7Context::new();
        ctx.prepare();
        assert!(ctx.state.supported, "{}", ctx.state.reason);
        ctx.original_bytes = ctx.plan.snapshot_bytes.clone();
        ctx.plan.copy_opts = opts.iter().map(|&(k, v)| (k.into(), v.into())).collect();
        assert!(ctx.make_candidate(1));
        let mut cfg = String::from_utf8(ctx.candidate_bytes).unwrap();
        cfg.push_str("# preserve independent edits\nconfig wifi-iface 'guest'\n option mode 'ap'\n");
        env.write("etc/config/wireless", &cfg, false);
        let mut managed = Wifi7Context::new();
        managed.prepare();
        assert!(managed.state.managed && managed.state.supported);
        managed
    }

    #[test]
    fn edited_mlo_allows_explicit_disable_but_not_migration() {
        let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let env = TestEnvGuard::new("wifi7-manual-");
        let mut ctx = managed_ap(&env, &[]);
        let cfg = resolve_path(CFG_PATH);
        let edited = fs::read_to_string(&cfg).unwrap()
            .replace("ParityHome", "Edited")
            .replace("channel '149'", "channel '36'")
            + "\nconfig wifi-iface 'uplink'\n\toption mode 'sta'\n";
        fs::write(&cfg, edited).unwrap();
        mock_live_ap(&env);
        ctx.prepare();
        assert!(ctx.state.active && ctx.state.supported);
        assert_eq!(ctx.state.reason, "托管热点已被手动修改；关闭将恢复开启 MLO 前的原双频配置");
        let before = migration_files();
        assert!(ctx.migrate_lowlat().is_err());
        assert_eq!(migration_files(), before);

        // After reload both original BSSes must be live before the snapshot is removed.
        env.write("iw", r#"#!/bin/sh
[ "$*" = dev ] || exit 1
echo 'Interface ap0
 type AP
 channel 1 (2412 MHz)
Interface ap1
 type AP
 channel 36 (5180 MHz)'
"#, true);
        env.write("hostapd_cli", r#"#!/bin/sh
case "$2" in ap0) freq=2412 ;; ap1) freq=5180 ;; *) exit 1 ;; esac
echo "state=ENABLED
freq=$freq
bss[0]=$2
bssid[0]=02:00:00:00:00:4d
ssid[0]=ParityHome"
"#, true);
        ctx.run_apply(0, 1);
        assert!(ctx.failure.is_empty(), "{}", ctx.failure);
        assert!(!resolve_path(BACKUP_DIR).exists());
        let restored = UciDoc::load_file(&cfg).unwrap();
        assert!(restored.section_by_name(SECTION).is_none());
        for name in ["default_radio0", "default_radio1"] {
            let ap = restored.section_by_name(name).unwrap();
            assert_eq!(ap.get_option("ssid"), Some("ParityHome"));
            assert_eq!(ap.get_option("key"), Some("12345678"));
        }
        assert_eq!(restored.section_by_name("radio1").unwrap().get_option("channel"), Some("36"));
        assert_eq!(restored.section_by_name("uplink").unwrap().get_option("mode"), Some("sta"));
        assert!(restored.section_by_name("guest").is_some());
    }

    #[test]
    fn disable_requires_intact_snapshot_and_managed_identity() {
        let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let env = TestEnvGuard::new("wifi7-restore-");
        let mut ctx = managed_ap(&env, &[]);
        let backup = resolve_path(BACKUP_DIR);
        let cfg = fs::read_to_string(resolve_path(CFG_PATH)).unwrap();
        for name in ["original", "manifest", "owner"] {
            let file = backup.join(name);
            let saved = env.root.join(name);
            fs::rename(&file, &saved).unwrap();
            match name {
                "original" => fs::write(&file, "corrupted").unwrap(),
                "owner" => std::os::unix::fs::symlink(&saved, &file).unwrap(),
                _ => {} // missing manifest
            }
            assert!(!ctx.make_candidate(0));
            ctx.prepare();
            assert!(!ctx.state.supported);
            assert_eq!(ctx.state.reason, "恢复快照缺失或损坏，已停止自动切换");
            fs::rename(&saved, &file).unwrap();
        }
        assert!(Wifi7Context::intact_snapshot());
        for (from, to) in [(OWNER, "other"), (IFNAME, "wlan9"), ("mlo '1'", "mlo '0'")] {
            env.write("etc/config/wireless", &cfg.replace(from, to), false);
            ctx.prepare();
            assert!(!ctx.state.supported && !ctx.make_candidate(0));
        }
    }

    #[test]
    fn enable_pins_only_automatic_5g_channel_and_disable_restores_original() {
        let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        for (channel, expected) in [("auto", "149"), ("", "149"), ("36", "36")] {
            let env = TestEnvGuard::new("wifi7-channel-");
            env.install_mock_bins();
            let mut cfg = make_wireless_cfg("", "").replace("band '2g'", "band '2g'\n\toption channel 'auto'");
            if !channel.is_empty() {
                cfg = cfg.replace("band '5g'", &format!("band '5g'\n\toption channel '{channel}'"));
            }
            env.write("etc/config/wireless", &cfg, false);
            let mut ctx = Wifi7Context::new();
            ctx.prepare();
            assert!(ctx.state.supported, "{}", ctx.state.reason);
            ctx.original_bytes = ctx.plan.snapshot_bytes.clone();
            assert!(ctx.make_candidate(1));
            assert_eq!(fs::read_to_string(resolve_path(BACKUP_DIR).join("original")).unwrap(), cfg);
            fs::write(resolve_path(CFG_PATH), &ctx.candidate_bytes).unwrap();
            ctx.prepare();
            let doc = &ctx.plan.snapshot_doc;
            assert_eq!(doc.section_by_name("radio0").unwrap().get_option("channel"), Some("auto"));
            assert_eq!(doc.section_by_name("radio1").unwrap().get_option("channel"), Some(expected));
            assert!(!ctx.state.reason.contains("auto"));
            assert!(ctx.make_candidate(0));
            assert_eq!(ctx.candidate_bytes, cfg.as_bytes());
        }
    }

    #[test]
    fn inactive_mlo_with_auto_5g_explains_how_to_recover() {
        let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let env = TestEnvGuard::new("wifi7-auto-");
        let mut ctx = managed_ap(&env, &[]);
        let cfg = fs::read_to_string(resolve_path(CFG_PATH)).unwrap()
            .replace("channel '149'", "channel 'auto'")
            .replace("ParityHome", "Edited");
        env.write("etc/config/wireless", &cfg, false);
        ctx.prepare();
        assert!(ctx.state.managed && !ctx.state.active && ctx.state.supported);
        assert_eq!(ctx.state.reason, "5G 信道设为 auto 会导致 MLO 5G 链路无法就绪，请改用固定信道（如 149）或关闭 MLO");
        assert!(ctx.make_candidate(0));
    }

    #[test]
    fn migration_honours_uci_flock_and_preflight_inode() {
        let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let env = TestEnvGuard::new("wifi7-uci-lock-");
        let mut ctx = managed_ap(&env, &[]);
        let before = migration_files();
        let cfg = resolve_path(CFG_PATH);
        let writer = fs::File::open(&cfg).unwrap();
        assert_eq!(unsafe { flock(writer.as_raw_fd(), LOCK_EX | LOCK_NB) }, 0);
        assert!(ctx.migrate_lowlat().is_err());
        assert_eq!(migration_files(), before);
        drop(writer);

        // A new inode is a concurrent commit even when bytes happen to match.
        let tmp = env.root.join("uci-commit");
        fs::write(&tmp, &before[0]).unwrap();
        fs::rename(tmp, &cfg).unwrap();
        let ino = fs::metadata(&cfg).unwrap().ino();
        assert!(ctx.migrate_lowlat().is_err());
        assert_eq!(fs::metadata(&cfg).unwrap().ino(), ino);
        assert_eq!(migration_files(), before);
    }

    #[test]
    fn migration_exchange_preserves_edits_after_last_check_in_both_directions() {
        let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let env = TestEnvGuard::new("wifi7-uci-rename-");
        let cfg = env.root.join("wireless");
        let stage = env.root.join("stage");
        let tmp = env.root.join("uci");
        for (before, after) in [("original", "migrated"), ("migrated", "original")] {
            for in_place in [false, true] {
                fs::write(&cfg, before).unwrap();
                fs::write(&stage, after).unwrap();
                let old = fs::File::open(&cfg).unwrap();
                let new = fs::File::open(&stage).unwrap();
                assert!(matches_file(&cfg, &old, before.as_bytes()));
                // Reproduce exactly the interval after the final comparison.
                if in_place {
                    fs::write(&cfg, "independent").unwrap();
                } else {
                    fs::write(&tmp, "independent").unwrap();
                    fs::rename(&tmp, &cfg).unwrap();
                }
                let ino = fs::metadata(&cfg).unwrap().ino();
                assert!(!publish_checked(&cfg, &old, before.as_bytes(), &stage, &new, after.as_bytes()));
                assert_eq!(fs::metadata(&cfg).unwrap().ino(), ino);
                assert_eq!(fs::read_to_string(&cfg).unwrap(), "independent");
                assert!(!stage.exists());
            }
        }
    }

    #[test]
    fn migrate_recovers_every_interrupted_replacement_before_preflight() {
        let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let env = TestEnvGuard::new("wifi7-undo-");
        let mut ctx = managed_ap(&env, &[]);
        let before = migration_files();
        ctx.migrate_lowlat().unwrap();
        let after = migration_files();
        let backup = resolve_path(BACKUP_DIR);
        let journal = backup.join(MIGRATION_UNDO);
        let cfg = resolve_path(CFG_PATH);
        let owner = backup.join("owner");
        let manifest = backup.join("manifest");
        let files: [(&Path, &[u8], &[u8]); 3] = [
            (&cfg, &before[0], &after[0]),
            (&owner, &before[4], &after[4]),
            (&manifest, &before[5], &after[5]),
        ];
        // Include a crash after wireless only, during rollback, or after all
        // three durable renames but before the final commit (journal unlink).
        for mask in 0..8 {
            assert!(save_migration(&backup, &files));
            assert_eq!(fs::metadata(&journal).unwrap().permissions().mode() & 0o077, 0);
            for (i, &(path, old, new)) in files.iter().enumerate() {
                fs::write(path, if mask & (1 << i) == 0 { old } else { new }).unwrap();
            }
            let cut = migration_files();
            let mut reader = Wifi7Context::new();
            reader.prepare();
            assert!(reader.state.pending);
            assert_eq!(migration_files(), cut);
            assert!(journal.exists());

            let mut restarted = Wifi7Context::new();
            restarted.prepare_for_write();
            assert!(restarted.state.supported, "mask={mask}: {}", restarted.state.reason);
            assert_eq!(migration_files(), before);
            assert!(!journal.exists());
            assert!(restarted.make_candidate(0));
        }

        // A concurrent commit can have byte-identical content. A live rollback
        // must not undo a replacement inode that this process did not publish.
        assert!(save_migration(&backup, &files));
        let prior = fs::metadata(&cfg).unwrap();
        let tmp = env.root.join("uci-replaced");
        fs::write(&tmp, &after[0]).unwrap();
        fs::rename(&tmp, &cfg).unwrap();
        assert!(recover_migration(None, Some((prior.dev(), prior.ino()))));
        assert_eq!(migration_files(), after);

        // Unknown metadata must stop rollback before touching either other file.
        assert!(save_migration(&backup, &files));
        fs::write(&cfg, &after[0]).unwrap();
        fs::write(&owner, &after[4]).unwrap();
        fs::write(&manifest, "concurrent").unwrap();
        let conflict = migration_files();
        assert!(!recover_migration(None, None));
        assert_eq!(migration_files(), conflict);
        assert!(journal.exists());
        fs::write(&manifest, &after[5]).unwrap();
        // Power loss between exchange and checking the displaced inode.
        let swap = backup.join(MIGRATION_SWAP);
        fs::write(&swap, "external edit").unwrap();
        assert!(!recover_migration(None, None));
        assert_eq!(fs::read_to_string(&swap).unwrap(), "external edit");
        assert_eq!(migration_files(), after);
        assert!(journal.exists());
        fs::remove_file(swap).unwrap();
        fs::write(&journal, "truncated").unwrap();
        assert!(!recover_migration(None, None));
        assert_eq!(migration_files(), after);
    }

    fn mock_live_ap(env: &TestEnvGuard) {
        env.write("iw", r#"#!/bin/sh
[ "$*" = "dev zte-mld0 info" ] || exit 0
echo 'type AP
MLD with links:
- link ID 0
  channel 1 (2412 MHz)
- link ID 1
  channel 149 (5745 MHz)'
"#, true);
        env.write("hostapd_cli", "#!/bin/sh\necho state=ENABLED\n", true);
        env.write("ubus", r#"#!/bin/sh
[ "$1 $3" = "call get_status" ] || exit 1
case "$2" in
    hostapd.zte-mld0) id=0 ;;
    hostapd.zte-mld0.link1) id=1 ;;
    *) exit 1 ;;
esac
echo "$id" >> "$ZTE_SYSROOT/checked"
cat "$ZTE_SYSROOT/status$id"
"#, true);
        env.write("jsonfilter", r#"#!/bin/sh
[ "$3 $4 $5 $6 $7 $8 $9" = "-e @.ifname -e @.mld_link_id -e @.status -e" ] || exit 1
[ "${10} ${11} ${12}" = "@.dtim_period -e @.uapsd_advertisement_enabled" ] || exit 1
printf '%s\n' "$2"
"#, true);
        env.write("status0", "zte-mld0\n0\nENABLED\n1\n0\n", false);
        env.write("status1", "zte-mld0\n1\nENABLED\n1\n0\n", false);
    }

    #[test]
    fn interrupted_live_reload_waits_for_writer_and_restores_runtime_before_unlink() {
        let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let env = TestEnvGuard::new("wifi7-reload-crash-");
        let mut ctx = managed_ap(&env, &[("dtim_period", "3")]);
        let before = migration_files();
        ctx.migrate_lowlat().unwrap();
        let after = migration_files();
        let backup = resolve_path(BACKUP_DIR);
        let journal = backup.join(MIGRATION_UNDO);
        assert!(save_migration(&backup, &[
            (&resolve_path(CFG_PATH), &before[0], &after[0]),
            (&backup.join("owner"), &before[4], &after[4]),
            (&backup.join("manifest"), &before[5], &after[5]),
        ]));
        mock_live_ap(&env);
        for id in 0..2 {
            env.write(&format!("status{id}"), &format!("zte-mld0\n{id}\nENABLED\n3\n0\n"), false);
        }
        env.write("wifi", r#"#!/bin/sh
[ "$1" = reload ] || exit 1
[ -f "$ZTE_SYSROOT/etc/config/.zte-wifi7-original/migrate-lowlat.undo" ] || exit 1
for id in 0 1; do
    printf 'zte-mld0\n%s\nENABLED\n3\n1\n' "$id" > "$ZTE_SYSROOT/status$id"
done
"#, true);
        assert_eq!(crate::wifi7::run(&["status".into()]), 0);
        assert_eq!(migration_files(), after);
        assert!(journal.exists());
        assert!(hostapd_lowlat_matches((3, false)));

        let mut restarted = Wifi7Context::new();
        restarted.prepare_for_write();
        assert!(restarted.state.supported && restarted.state.active);
        assert_eq!(migration_files(), before);
        assert!(hostapd_lowlat_matches((3, true)));
        assert!(!journal.exists());
    }

    #[test]
    fn migrate_preserves_matching_metadata_after_concurrent_radio_edit() {
        let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let env = TestEnvGuard::new("wifi7-edited-");
        let mut ctx = managed_ap(&env, &[]);
        mock_live_ap(&env);
        ctx.prepare();
        assert!(ctx.state.active);
        env.write("wifi", r#"#!/bin/sh
cfg="$ZTE_SYSROOT/etc/config/wireless"
sed "s/htmode 'EHT20'/htmode 'EHT40'/" "$cfg" > "$cfg.changed"
mv "$cfg.changed" "$cfg"
exit 1
"#, true);
        assert!(ctx.migrate_lowlat().is_err());
        let mut recheck = Wifi7Context::new();
        recheck.prepare();
        assert!(recheck.state.supported, "{}", recheck.state.reason);
        assert!(!resolve_path(BACKUP_DIR).join(MIGRATION_UNDO).exists());
        let ap = recheck.plan.snapshot_doc.section_by_name(SECTION).unwrap();
        assert_eq!(lowlat_settings(ap), Some((1, false)));
        assert!(recheck.valid_backup(ap));
        assert!(recheck.make_candidate(0));
        assert!(String::from_utf8(recheck.candidate_bytes).unwrap().contains("EHT40"));
    }

    #[test]
    fn migrate_checks_both_live_links_and_rejects_ineffective_reload() {
        let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let env = TestEnvGuard::new("wifi7-running-");
        let mut ctx = managed_ap(&env, &[]);
        mock_live_ap(&env);
        ctx.prepare();
        assert!(ctx.state.active);
        let before = migration_files();
        env.write("status1", "zte-mld0\n1\nENABLED\n2\n1\n", false);
        let journal = resolve_path(BACKUP_DIR).join(MIGRATION_UNDO);
        // Both APs are ENABLED, but the ineffective rollback left link 0 migrated.
        assert!(ctx.migrate_lowlat().unwrap_err().contains("运行参数尚未恢复"));
        assert_eq!(migration_files(), before);
        assert!(journal.exists());
        assert!(fs::read_to_string(env.root.join("checked")).unwrap().starts_with("0\n1\n"));
        env.write("status0", "zte-mld0\n0\nENABLED\n2\n1\n", false);
        ctx = Wifi7Context::new();
        ctx.prepare_for_write();
        assert!(!ctx.state.pending && !journal.exists());
        env.write("status1", "zte-mld0\n1\nENABLED\n1\n1\n", false);
        assert!(!hostapd_lowlat_matches((1, false)));
        env.write("status1", "zte-mld0\n1\nENABLED\n1\n0\n", false);
        env.write("status0", "zte-mld0\n0\nENABLED\n3\n0\n", false);
        assert!(!hostapd_lowlat_matches((1, false)));
        env.write("status0", "zte-mld0\n0\nENABLED\n1\n0\n", false);
        ctx.migrate_lowlat().unwrap();
        env.write("status1", "zte-mld0\n1\nENABLED\n1\n", false);
        assert!(ctx.migrate_lowlat().is_err()); // idempotent path must not falsely stamp
        for id in 0..2 {
            env.write(&format!("status{id}"), &format!("zte-mld0\n{id}\nENABLED\n3\n1\n"), false);
        }
        assert!(hostapd_lowlat_matches((3, true)));
    }

    #[test]
    fn migrate_respects_explicit_dtim_and_both_uapsd_aliases() {
        let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        for opts in [
            &[("dtim_period", "3"), ("uapsd", "1")][..],
            &[("uapsd_advertisement_enabled", "on")],
            &[("dtim_period", "4")],
        ] {
            let env = TestEnvGuard::new("wifi7-custom-");
            let mut ctx = managed_ap(&env, opts);
            let before = migration_files();
            ctx.migrate_lowlat().unwrap();
            let doc = UciDoc::load_file(&resolve_path(CFG_PATH)).unwrap();
            let sec = doc.section_by_name(SECTION).unwrap();
            assert!(ctx.valid_backup(sec));
            for &(k, v) in opts {
                assert_eq!(sec.get_option(k), Some(v));
            }
            if opts.len() == 2 {
                assert_eq!(before, migration_files());
            } else if sec.get_entry("uapsd_advertisement_enabled").is_some() {
                assert!(sec.get_entry("uapsd").is_none());
                assert_eq!(sec.get_option("dtim_period"), Some("1"));
            } else {
                assert_eq!(sec.get_option("uapsd"), Some("0"));
            }
            assert_eq!(doc.section_by_name("guest").unwrap().entries.len(), 1);
        }
    }

    #[test]
    fn migrate_rejects_changed_radio_identity_even_with_intact_ap_digest() {
        let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let env = TestEnvGuard::new("wifi7-identity-");
        let mut ctx = managed_ap(&env, &[]);
        let cfg = fs::read_to_string(resolve_path(CFG_PATH)).unwrap();
        let changed = cfg.replace("band '5g'", "band '2g'");
        assert_ne!(changed, cfg);
        env.write("etc/config/wireless", &changed, false);
        ctx.prepare();
        let before = migration_files();
        assert!(ctx.migrate_lowlat().is_err());
        assert_eq!(migration_files(), before);
    }

    #[test]
    fn migrate_rejects_pending_or_invalid_and_rolls_back_all_files() {
        let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let env = TestEnvGuard::new("wifi7-rollback-");
        let mut ctx = managed_ap(&env, &[]);
        let before = migration_files();
        env.write("tmp/.uci/wireless", "pending", false);
        assert!(ctx.migrate_lowlat().is_err());
        assert_ne!(crate::wifi7::run(&["migrate-lowlat".into()]), 0);
        assert_eq!(migration_files(), before);
        fs::remove_file(env.root.join("tmp/.uci/wireless")).unwrap();

        // Fail the first sync, after all three replacements have been made.
        env.write("sync", "#!/bin/sh\n[ -e \"$ZTE_SYSROOT/failed\" ] && exit 0\n: > \"$ZTE_SYSROOT/failed\"\nexit 1\n", true);
        assert!(ctx.migrate_lowlat().is_err());
        assert!(env.root.join("failed").exists());
        assert_eq!(migration_files(), before);
        assert!(ctx.valid_backup(ctx.plan.snapshot_doc.section_by_name(SECTION).unwrap()));

        env.write("etc/config/.zte-wifi7-original/manifest", "invalid", false);
        let invalid = migration_files();
        assert!(ctx.migrate_lowlat().is_err());
        assert_eq!(migration_files(), invalid);
    }

    #[test]
    fn test_mlo_merge_allows_5g_dtim1_uapsd0_and_preserves_custom_values() {
        let _guard = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let env = TestEnvGuard::new("wifi7-lowlat-unit-");
        env.install_mock_bins();
        let backup = env.root.join("etc/config/.zte-wifi7-original");

        // Case A: 5G AP already has dtim_period='1' and uapsd='0' (v2.1.2/v2.1.3 default) while 2.4G unset
        env.write(
            "etc/config/wireless",
            &make_wireless_cfg("", "\toption dtim_period '1'\n\toption uapsd '0'\n"),
            false,
        );
        let mut ctx = Wifi7Context::new();
        ctx.prepare();
        assert!(ctx.state.supported, "unexpected block: {}", ctx.state.reason);
        ctx.original_bytes = ctx.plan.snapshot_bytes.clone();
        assert!(ctx.make_candidate(1), "make_candidate failed: {}", ctx.failure);
        let cand_str = std::str::from_utf8(&ctx.candidate_bytes).expect("utf8");
        let cand_doc = UciDoc::parse_strict(cand_str).expect("valid candidate uci");
        let mlo = cand_doc.section_by_name(SECTION).expect("mlo section");
        assert_eq!(mlo.get_option("dtim_period"), Some("1"));
        assert_eq!(mlo.get_option("uapsd"), Some("0"));
        let _ = fs::remove_dir_all(&backup);

        // Case B: Neither AP specifies dtim_period or uapsd -> defaults injected into zte_wifi7_mlo
        env.write("etc/config/wireless", &make_wireless_cfg("", ""), false);
        let mut ctx = Wifi7Context::new();
        ctx.prepare();
        assert!(ctx.state.supported, "unexpected block: {}", ctx.state.reason);
        ctx.original_bytes = ctx.plan.snapshot_bytes.clone();
        assert!(ctx.make_candidate(1), "make_candidate failed: {}", ctx.failure);
        let cand_doc =
            UciDoc::parse_strict(std::str::from_utf8(&ctx.candidate_bytes).expect("utf8"))
                .expect("valid candidate uci");
        let mlo = cand_doc.section_by_name(SECTION).expect("mlo section");
        assert_eq!(mlo.get_option("dtim_period"), Some("1"));
        assert_eq!(mlo.get_option("uapsd"), Some("0"));
        let _ = fs::remove_dir_all(&backup);

        // Case C: User custom dtim_period='3' and uapsd='1' respected on zte_wifi7_mlo
        env.write(
            "etc/config/wireless",
            &make_wireless_cfg(
                "\toption dtim_period '3'\n\toption uapsd '1'\n",
                "\toption dtim_period '3'\n\toption uapsd '1'\n",
            ),
            false,
        );
        let mut ctx = Wifi7Context::new();
        ctx.prepare();
        assert!(ctx.state.supported, "unexpected block: {}", ctx.state.reason);
        ctx.original_bytes = ctx.plan.snapshot_bytes.clone();
        assert!(ctx.make_candidate(1), "make_candidate failed: {}", ctx.failure);
        let cand_doc =
            UciDoc::parse_strict(std::str::from_utf8(&ctx.candidate_bytes).expect("utf8"))
                .expect("valid candidate uci");
        let mlo = cand_doc.section_by_name(SECTION).expect("mlo section");
        assert_eq!(mlo.get_option("dtim_period"), Some("3"));
        assert_eq!(mlo.get_option("uapsd"), Some("1"));
        let _ = fs::remove_dir_all(&backup);

        // Case D: Automatic migration requires an exact digest, unlike explicit disable,
        // while a verified migration that updates owner + manifest remains valid and cleanly restores APs.
        let legacy_mlo_str = format!(
            "config wifi-device 'radio0'\n\
             \toption type 'mac80211'\n\
             \toption band '2g'\n\
             \toption he_mu_edca_ac_vo_aifsn '2'\n\n\
             config wifi-device 'radio1'\n\
             \toption type 'mac80211'\n\
             \toption band '5g'\n\
             \toption he_mu_edca_ac_vo_aifsn '2'\n\n\
             config wifi-iface '{SECTION}'\n\
             \toption zte_owner '{OWNER}'\n\
             \toption ifname '{IFNAME}'\n\
             \tlist device 'radio0'\n\
             \tlist device 'radio1'\n\
             \toption mode 'ap'\n\
             \toption network 'lan'\n\
             \toption mlo '1'\n\
             \toption ssid 'ParityHome'\n\
             \toption disabled '0'\n"
        );
        let legacy_doc = UciDoc::parse_strict(&legacy_mlo_str).expect("legacy doc");
        let legacy_sec = legacy_doc.section_by_name(SECTION).expect("legacy sec");
        let orig_bytes = make_wireless_cfg("", "").into_bytes();
        let aps_bytes = concat!(
            "config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ssid 'ParityHome'\n\n",
            "config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption ssid 'ParityHome'\n",
        )
        .as_bytes()
        .to_vec();
        let enabled_bytes = format!("{}\n", sha256_hex(legacy_mlo_str.as_bytes())).into_bytes();
        let owner_bytes = format!("{}\n", Wifi7Context::owner_digest(legacy_sec)).into_bytes();
        let manifest_str = format_sha256_manifest(&[
            ("original", &orig_bytes),
            ("aps", &aps_bytes),
            ("enabled", &enabled_bytes),
            ("owner", &owner_bytes),
        ]);
        fs::create_dir_all(&backup).expect("backup dir");
        fs::write(backup.join("original"), &orig_bytes).expect("orig");
        fs::write(backup.join("aps"), &aps_bytes).expect("aps");
        fs::write(backup.join("enabled"), &enabled_bytes).expect("enabled");
        fs::write(backup.join("owner"), &owner_bytes).expect("owner");
        fs::write(backup.join("manifest"), manifest_str.as_bytes()).expect("manifest");

        // Adding dtim_period='1' / uapsd='0' WITHOUT updating recorded owner digest MUST fail verification
        let migrated_str = format!("{legacy_mlo_str}\toption dtim_period '1'\n\toption uapsd '0'\n");
        let migrated_doc = UciDoc::parse_strict(&migrated_str).expect("migrated doc");
        let migrated_sec = migrated_doc.section_by_name(SECTION).expect("migrated sec");
        let ctx = Wifi7Context::new();
        assert!(
            !ctx.valid_backup(migrated_sec),
            "unrecorded dtim_period/uapsd additions must NOT bypass exact owner digest verification"
        );

        // The real upgrade path must re-sign only the managed AP, even before
        // netifd is up, and never touch the original APs or enabled-file hash.
        env.write("etc/config/wireless", &legacy_mlo_str, false);
        let mut migration = Wifi7Context::new();
        migration.prepare();
        migration.migrate_lowlat().expect("upgrade managed AP");
        assert_eq!(fs::read_to_string(resolve_path(CFG_PATH)).unwrap(), migrated_str);
        assert_eq!(fs::read(backup.join("original")).unwrap(), orig_bytes);
        assert_eq!(fs::read(backup.join("aps")).unwrap(), aps_bytes);
        assert_eq!(fs::read(backup.join("enabled")).unwrap(), enabled_bytes);
        let once = migration_files();
        assert_eq!(crate::wifi7::run(&["migrate-lowlat".into()]), 0);
        assert_eq!(migration_files(), once);

        let mut ctx_migrated = Wifi7Context::new();
        ctx_migrated.prepare();
        assert!(ctx_migrated.state.managed);
        assert!(ctx_migrated.state.supported, "recorded migrated digest must pass preflight: {}", ctx_migrated.state.reason);
        assert!(ctx_migrated.valid_backup(migrated_sec));
        assert!(ctx_migrated.make_candidate(0), "disable after recorded migration must succeed");
        let restored_str = std::str::from_utf8(&ctx_migrated.candidate_bytes).expect("utf8");
        let restored_doc = UciDoc::parse_strict(restored_str).expect("restored uci");
        assert!(restored_doc.section_by_name(SECTION).is_none());
        assert!(restored_doc.section_by_name("default_radio0").is_some());
        assert!(restored_doc.section_by_name("default_radio1").is_some());
        assert_eq!(
            restored_doc.section_by_name("radio1").and_then(|s| s.get_option("he_mu_edca_ac_vo_aifsn")),
            Some("2"),
            "disabling migrated MLO must preserve independent radio lowlat tuning"
        );

        // Subsequent user edits must still invalidate the automatic migration digest.
        let tampered_dtim = UciDoc::parse_strict(&format!(
            "{legacy_mlo_str}\toption dtim_period '3'\n\toption uapsd '0'\n"
        ))
        .expect("tampered doc");
        assert!(
            !ctx_migrated.valid_backup(tampered_dtim.section_by_name(SECTION).expect("sec")),
            "modified dtim_period must fail backup owner verification"
        );

        let tampered_ssid = UciDoc::parse_strict(&migrated_str.replace("ParityHome", "EvilHome"))
            .expect("tampered ssid");
        assert!(
            !ctx_migrated.valid_backup(tampered_ssid.section_by_name(SECTION).expect("sec")),
            "modified ssid must fail backup owner verification"
        );
        let _ = fs::remove_dir_all(&backup);

        // Foreign zte_wifi7_mlo (missing zte_owner or wrong ifname) must be rejected by preflight
        let foreign_mlo = format!(
            "config wifi-iface '{SECTION}'\n\
             \toption ifname 'wlan0'\n\
             \toption mode 'ap'\n\
             \toption mlo '1'\n\
             \toption ssid 'UserMLO'\n"
        );
        env.write("etc/config/wireless", &foreign_mlo, false);
        let mut ctx_foreign = Wifi7Context::new();
        ctx_foreign.prepare();
        assert!(!ctx_foreign.state.managed);
        assert!(!ctx_foreign.state.supported);
    }

    #[test]
    fn heal_mlo_handles_healthy_dfs_cac_and_single_link_recovery() {
        let _lock = TEST_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let env = TestEnvGuard::new("zte-wifi7-heal.");
        env.install_mock_bins();

        let mlo_cfg = format!(
            "config wifi-device 'radio0'\n\
             \toption type 'mac80211'\n\
             \toption path 'test/phy'\n\
             \toption band '2g'\n\
             \toption radio '0'\n\
             \toption htmode 'EHT20'\n\n\
             config wifi-device 'radio1'\n\
             \toption type 'mac80211'\n\
             \toption path 'test/phy'\n\
             \toption band '5g'\n\
             \toption radio '1'\n\
             \toption htmode 'EHT80'\n\
             \toption channel '149'\n\n\
             config wifi-iface '{SECTION}'\n\
             \tlist device 'radio0'\n\
             \tlist device 'radio1'\n\
             \toption mode 'ap'\n\
             \toption network 'lan'\n\
             \toption ifname 'zte-mld0'\n\
             \toption mlo '1'\n\
             \toption ssid 'ParityHome'\n\
             \toption zte_owner '{OWNER}'\n"
        );
        env.write("etc/config/wireless", &mlo_cfg, false);
        env.write("var/run/hostapd/phy0-ap0", "", false);

        let wifi_log = env.root.join("wifi.log");
        let links_file = env.root.join("mlo_links");
        let cac_file = env.root.join("dfs_cac");
        env.write(
            "iw",
            &format!(
                "#!/bin/sh\n\
                 if [ \"$1\" = \"dev\" ] && [ \"$2\" = \"zte-mld0\" ] && [ \"$3\" = \"info\" ]; then\n\
                   n=$(cat \"{}\" 2>/dev/null || echo 2)\n\
                   echo \"Interface zte-mld0\"\n\
                   echo \"    type AP\"\n\
                   echo \"    MLD with links:\"\n\
                   echo \"     - link ID  0 link addr omitted\"\n\
                   echo \"       channel 1 (2412 MHz), width: 20 MHz\"\n\
                   if [ \"$n\" = \"2\" ]; then\n\
                     echo \"     - link ID  1 link addr omitted\"\n\
                     echo \"       channel 149 (5745 MHz), width: 80 MHz\"\n\
                   fi\n\
                   exit 0\n\
                 fi\n\
                 [ \"$1\" = \"dev\" ] && exit 0\n\
                 exit 1\n",
                links_file.display()
            ),
            true,
        );
        env.write(
            "hostapd_cli",
            &format!(
                "#!/bin/sh\n\
                 if [ -f \"{}\" ]; then\n\
                   echo \"state=DFS\"\n\
                   echo \"cac_time_left_seconds=42\"\n\
                 else\n\
                   echo \"state=ENABLED\"\n\
                 fi\n",
                cac_file.display()
            ),
            true,
        );
        env.write(
            "wifi",
            &format!(
                "#!/bin/sh\n\
                 printf '%s\\n' \"$*\" >> \"{}\"\n\
                 if [ \"$1\" = \"up\" ]; then\n\
                   printf '2\\n' > \"{}\"\n\
                 fi\n\
                 exit 0\n",
                wifi_log.display(),
                links_file.display()
            ),
            true,
        );

        // 1. Healthy 2-link MLO: no-op, wifi never called.
        fs::write(&links_file, "2\n").unwrap();
        let mut ctx = Wifi7Context::new();
        ctx.prepare();
        assert_eq!(ctx.heal_mlo(), Ok(false));
        assert!(ctx.state.active && ctx.state.links == 2);
        assert!(!wifi_log.exists(), "healthy MLO must not trigger wifi down/up");

        // 2. Degraded links=1 during active DFS CAC: MUST refuse to interrupt CAC.
        fs::write(&links_file, "1\n").unwrap();
        fs::write(&cac_file, "1\n").unwrap();
        let mut ctx_cac = Wifi7Context::new();
        ctx_cac.prepare();
        let cac_err = ctx_cac.heal_mlo().expect_err("DFS CAC must refuse heal");
        assert!(cac_err.contains("DFS"), "unexpected error: {cac_err}");
        assert!(!wifi_log.exists(), "DFS CAC must not be interrupted");
        let _ = fs::remove_file(&cac_file);

        // 3. Degraded links=1 outside DFS CAC: executes full wifi down && wifi up -> recovers links=2.
        let mut ctx_heal = Wifi7Context::new();
        ctx_heal.prepare();
        assert_eq!(ctx_heal.heal_mlo(), Ok(true));
        assert!(ctx_heal.state.active && ctx_heal.state.links == 2);
        let calls = fs::read_to_string(&wifi_log).unwrap();
        assert_eq!(calls.lines().collect::<Vec<_>>(), vec!["down", "up"]);
    }
}
