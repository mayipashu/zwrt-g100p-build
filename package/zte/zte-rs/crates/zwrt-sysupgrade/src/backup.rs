// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust POSIX ustar configuration backup creator & safe restorer
//! preserving `/etc/zwrt/` and `/etc/dropbear/` across sysupgrade flashes.

use std::fs::{self, File};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::time::UNIX_EPOCH;

use zte_sys::json::JsonWriter;

use crate::crypto::sha256_reader_range;
use crate::tar::{scan_tar, stream_entry, TarWriter};

/// Default directories preserved across ZWRT-OS 2.0 sysupgrades (unless `-n` is passed).
pub const DEFAULT_BACKUP_PATHS: &[&str] = &["/etc/zwrt", "/etc/dropbear"];

#[derive(Debug, Clone)]
pub struct BackupSummary {
    pub archive_path: PathBuf,
    pub files_archived: usize,
    pub dirs_archived: usize,
    pub total_payload_bytes: u64,
    pub archive_size_bytes: u64,
    pub archive_sha256: String,
    pub entries: Vec<String>,
}

impl BackupSummary {
    pub fn to_json(&self) -> String {
        let mut jw = JsonWriter::with_capacity(512);
        jw.begin_obj();
        jw.kv_str("schema", "zwrt-sysupgrade-backup/v1");
        jw.kv_str("archive_path", &self.archive_path.to_string_lossy());
        jw.kv_u64("files_archived", self.files_archived as u64);
        jw.kv_u64("dirs_archived", self.dirs_archived as u64);
        jw.kv_u64("total_payload_bytes", self.total_payload_bytes);
        jw.kv_u64("archive_size_bytes", self.archive_size_bytes);
        jw.kv_str("sha256", &self.archive_sha256);
        jw.key_arr("entries");
        for e in &self.entries {
            jw.val_str(e);
        }
        jw.end_arr();
        jw.end_obj();
        jw.into_string()
    }
}

/// Create a deterministic POSIX ustar config backup archive from `<sysroot>/etc/zwrt/`
/// and `<sysroot>/etc/dropbear/` (plus optional extra paths).
pub fn create_config_backup(
    sysroot: &Path,
    out_path: &Path,
    extra_paths: &[&str],
) -> Result<BackupSummary, String> {
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("cannot create backup dir {}: {e}", parent.display()))?;
    }

    let mut roots: Vec<&str> = DEFAULT_BACKUP_PATHS.to_vec();
    for &p in extra_paths {
        if !roots.contains(&p) {
            roots.push(p);
        }
    }

    let mut collected_dirs: Vec<(String, u32, u64)> = Vec::new();
    let mut collected_files: Vec<(String, PathBuf, u32, u64)> = Vec::new();

    for abs in roots {
        let rel_root = abs.trim_start_matches('/');
        let full = if sysroot == Path::new("/") {
            PathBuf::from(abs)
        } else {
            sysroot.join(rel_root)
        };
        if !full.exists() {
            continue;
        }
        collect_recursive(
            &full,
            rel_root,
            &mut collected_dirs,
            &mut collected_files,
        )?;
    }

    collected_dirs.sort_by(|a, b| a.0.cmp(&b.0));
    collected_files.sort_by(|a, b| a.0.cmp(&b.0));

    let out_file = File::create(out_path)
        .map_err(|e| format!("cannot create backup archive {}: {e}", out_path.display()))?;
    let mut writer = TarWriter::new(out_file);
    let mut entries = Vec::with_capacity(collected_dirs.len() + collected_files.len());
    let mut total_payload_bytes = 0u64;

    for (rel, mode, mtime) in &collected_dirs {
        writer
            .append_dir(rel, *mode, *mtime)
            .map_err(|e| format!("failed to write dir {rel} to backup tar: {e}"))?;
        entries.push(format!("{rel}/"));
    }

    for (rel, src, mode, mtime) in &collected_files {
        let sz = writer
            .append_file(rel, src, *mode, *mtime)
            .map_err(|e| format!("failed to write file {rel} to backup tar: {e}"))?;
        total_payload_bytes = total_payload_bytes.saturating_add(sz);
        entries.push(rel.clone());
    }

    writer
        .finish()
        .map_err(|e| format!("failed to finalize backup tar: {e}"))?;

    let mut verify_f = File::open(out_path)
        .map_err(|e| format!("cannot reopen backup archive: {e}"))?;
    let archive_size_bytes = verify_f
        .metadata()
        .map_err(|e| format!("cannot stat backup archive: {e}"))?
        .len();
    let archive_sha256 = sha256_reader_range(&mut verify_f, 0, archive_size_bytes)
        .map_err(|e| format!("failed to hash backup archive: {e}"))?;

    Ok(BackupSummary {
        archive_path: out_path.to_path_buf(),
        files_archived: collected_files.len(),
        dirs_archived: collected_dirs.len(),
        total_payload_bytes,
        archive_size_bytes,
        archive_sha256,
        entries,
    })
}

fn collect_recursive(
    disk_path: &Path,
    rel_path: &str,
    dirs: &mut Vec<(String, u32, u64)>,
    files: &mut Vec<(String, PathBuf, u32, u64)>,
) -> Result<(), String> {
    let meta = fs::symlink_metadata(disk_path)
        .map_err(|e| format!("stat failed for {}: {e}", disk_path.display()))?;
    let mode = meta.permissions().mode() & 0o7777;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);

    if meta.is_dir() {
        dirs.push((rel_path.to_string(), mode, mtime));
        let mut children: Vec<PathBuf> = fs::read_dir(disk_path)
            .map_err(|e| format!("read_dir failed for {}: {e}", disk_path.display()))?
            .flatten()
            .map(|e| e.path())
            .collect();
        children.sort();
        for child in children {
            let Some(fname) = child.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            let child_rel = format!("{rel_path}/{fname}");
            collect_recursive(&child, &child_rel, dirs, files)?;
        }
    } else if meta.is_file() {
        files.push((rel_path.to_string(), disk_path.to_path_buf(), mode, mtime));
    }
    Ok(())
}

/// Safely restore a config backup tar archive into `target_root`, rejecting any
/// path traversal (`..`) or absolute path escape.
pub fn restore_config_backup(archive_path: &Path, target_root: &Path) -> Result<usize, String> {
    let mut f = File::open(archive_path)
        .map_err(|e| format!("cannot open backup {}: {e}", archive_path.display()))?;
    let size = f
        .metadata()
        .map_err(|e| format!("cannot stat backup {}: {e}", archive_path.display()))?
        .len();
    let idx = scan_tar(&mut f, size)?;
    let mut restored_files = 0usize;

    for entry in &idx.entries {
        let rel = sanitize_tar_relpath(&entry.name)?;
        let dst = target_root.join(&rel);
        if entry.is_dir() {
            fs::create_dir_all(&dst)
                .map_err(|e| format!("cannot create dir {}: {e}", dst.display()))?;
        } else if entry.is_file() {
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("cannot create parent {}: {e}", parent.display()))?;
            }
            let mut out = File::create(&dst)
                .map_err(|e| format!("cannot create {}: {e}", dst.display()))?;
            stream_entry(&mut f, entry, &mut out)
                .map_err(|e| format!("cannot extract {}: {e}", entry.name))?;
            let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(entry.mode & 0o777));
            restored_files += 1;
        }
    }
    Ok(restored_files)
}

fn sanitize_tar_relpath(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim_start_matches("./").trim_end_matches('/');
    let p = Path::new(trimmed);
    let mut clean = PathBuf::new();
    for comp in p.components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("unsafe path in backup tar: {raw:?}"));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(format!("empty path in backup tar: {raw:?}"));
    }
    Ok(clean)
}
