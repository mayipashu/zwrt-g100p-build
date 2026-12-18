// SPDX-License-Identifier: GPL-2.0-only
//! Linux `/dev/zx279133-ctl` ioctl adapter and path-root resolution helpers.
//!
//! Pure CLI/domain modules depend only on the [`NpuCtl`] trait so every applet
//! can be unit-tested deterministically without touching kernel device nodes.

use std::io;
use std::path::{Path, PathBuf};
use zte_sys::libc_ffi::{ioctl_ptr, OwnedFd, O_CLOEXEC, O_RDONLY, O_RDWR};
use zte_sys::uapi_npu::{
    zte_npu_wan_binding_req, ZTE_NPU_CTL_IOC_WAN_BINDING, ZTE_NPU_WAN_BIND_F_FLUSH,
    zte_npu_client_req, zte_npu_clients_resp, zte_npu_qos_op_req, zte_npu_qos_status,
    zte_npu_tun_op_req, zte_npu_wan_ports_req, ZTE_NPU_CTL_DEV_PATH,
    ZTE_NPU_CTL_IOC_GET_CLIENTS, ZTE_NPU_CTL_IOC_GET_QOS_STATUS, ZTE_NPU_CTL_IOC_QOS_OP,
    ZTE_NPU_CTL_IOC_SET_CLIENT, ZTE_NPU_CTL_IOC_SYNC_WAN_PORTS, ZTE_NPU_CTL_IOC_TUN_OP,
};

/// Formats a positive POSIX `errno` identically to C `strerror(errno)`,
/// stripping Rust's trailing `" (os error N)"` suffix.
pub fn errno_msg(errno: i32) -> String {
    let raw = io::Error::from_raw_os_error(errno).to_string();
    if let Some(idx) = raw.rfind(" (os error ") {
        if raw.ends_with(')') {
            return raw[..idx].to_string();
        }
    }
    raw
}

/// Returns the active sysroot override from `ZTE_SYSROOT` (or legacy
/// `ZTE_CORE_MOCK_ROOT`), trimmed of redundant trailing slashes.
pub fn env_root_prefix() -> Option<PathBuf> {
    let raw = std::env::var("ZTE_SYSROOT")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var("ZTE_CORE_MOCK_ROOT")
                .ok()
                .filter(|s| !s.is_empty())
        })?;
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        Some(PathBuf::from("/"))
    } else {
        Some(PathBuf::from(trimmed))
    }
}

/// Resolves an absolute path against an optional root prefix (matching C `zc_rel_path`).
pub fn resolve_root_path(root: Option<&Path>, abs_path: &str) -> PathBuf {
    let Some(pfx) = root else {
        return PathBuf::from(abs_path);
    };
    if !abs_path.starts_with('/') {
        return PathBuf::from(abs_path);
    }
    let pfx_str = pfx.to_string_lossy();
    if pfx_str.is_empty() || pfx_str == "/" {
        return PathBuf::from(abs_path);
    }
    if abs_path == pfx_str.as_ref()
        || (abs_path.starts_with(pfx_str.as_ref())
            && abs_path.as_bytes().get(pfx_str.len()) == Some(&b'/'))
    {
        return PathBuf::from(abs_path);
    }
    pfx.join(abs_path.trim_start_matches('/'))
}

/// Abstraction over `/dev/zx279133-ctl` ioctls used by `zte-npu-ctl` applets.
///
/// All error returns are positive POSIX `errno` values (e.g. `ENOENT`, `EOPNOTSUPP`).
pub trait NpuCtl {
    fn wan_binding(&self, _req: &mut zte_npu_wan_binding_req) -> Result<(), i32> {
        Err(zte_sys::libc_ffi::ENOTTY)
    }
    fn get_qos_status(&self, st: &mut zte_npu_qos_status) -> Result<(), i32>;
    fn qos_op(&self, req: &mut zte_npu_qos_op_req) -> Result<(), i32>;
    fn tun_op(&self, req: &mut zte_npu_tun_op_req, writable: bool) -> Result<(), i32>;
    fn get_clients(&self, resp: &mut zte_npu_clients_resp) -> Result<(), i32>;
    fn set_client(&self, req: &mut zte_npu_client_req) -> Result<(), i32>;
    fn sync_wan_ports(&self, req: &mut zte_npu_wan_ports_req, writable: bool) -> Result<(), i32>;
}

/// Concrete Linux `/dev/zx279133-ctl` ioctl adapter.
#[derive(Clone, Debug, Default)]
pub struct LinuxNpuCtl {
    dev_override: Option<PathBuf>,
    root_override: Option<PathBuf>,
}

impl LinuxNpuCtl {
    pub fn new() -> Self {
        Self {
            dev_override: std::env::var("ZTE_NPU_CTL_DEV")
                .ok()
                .filter(|s| !s.is_empty())
                .map(PathBuf::from),
            root_override: env_root_prefix(),
        }
    }

    pub fn with_device(path: PathBuf) -> Self {
        Self {
            dev_override: Some(path),
            root_override: None,
        }
    }

    fn device_path(&self) -> PathBuf {
        if let Some(dev) = &self.dev_override {
            return dev.clone();
        }
        resolve_root_path(self.root_override.as_deref(), ZTE_NPU_CTL_DEV_PATH)
    }

    fn call<T>(&self, request: std::os::raw::c_ulong, arg: &mut T, writable: bool) -> Result<(), i32> {
        let path = self.device_path();
        let path_str = path.to_string_lossy();
        let flags = (if writable { O_RDWR } else { O_RDONLY }) | O_CLOEXEC;
        let fd = OwnedFd::open(&path_str, flags, 0)
            .map_err(|e| e.raw_os_error().unwrap_or(zte_sys::libc_ffi::EIO))?;
        ioctl_ptr(fd.raw(), request, arg)
            .map(|_| ())
            .map_err(|e| e.raw_os_error().unwrap_or(zte_sys::libc_ffi::EIO))
    }
}

impl NpuCtl for LinuxNpuCtl {
    fn wan_binding(&self, req: &mut zte_npu_wan_binding_req) -> Result<(), i32> {
        let write = req.flags & ZTE_NPU_WAN_BIND_F_FLUSH != 0;
        self.call(ZTE_NPU_CTL_IOC_WAN_BINDING, req, write)
    }

    fn get_qos_status(&self, st: &mut zte_npu_qos_status) -> Result<(), i32> {
        self.call(ZTE_NPU_CTL_IOC_GET_QOS_STATUS, st, false)
    }

    fn qos_op(&self, req: &mut zte_npu_qos_op_req) -> Result<(), i32> {
        self.call(ZTE_NPU_CTL_IOC_QOS_OP, req, true)
    }

    fn tun_op(&self, req: &mut zte_npu_tun_op_req, writable: bool) -> Result<(), i32> {
        self.call(ZTE_NPU_CTL_IOC_TUN_OP, req, writable)
    }

    fn get_clients(&self, resp: &mut zte_npu_clients_resp) -> Result<(), i32> {
        self.call(ZTE_NPU_CTL_IOC_GET_CLIENTS, resp, false)
    }

    fn set_client(&self, req: &mut zte_npu_client_req) -> Result<(), i32> {
        self.call(ZTE_NPU_CTL_IOC_SET_CLIENT, req, true)
    }

    fn sync_wan_ports(&self, req: &mut zte_npu_wan_ports_req, writable: bool) -> Result<(), i32> {
        self.call(ZTE_NPU_CTL_IOC_SYNC_WAN_PORTS, req, writable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_errno_msg_clean() {
        let msg = errno_msg(zte_sys::libc_ffi::ENOENT);
        assert!(!msg.is_empty());
        assert!(!msg.contains("(os error"));
    }

    #[test]
    fn test_resolve_root_path() {
        assert_eq!(
            resolve_root_path(None, "/dev/zx279133-ctl"),
            PathBuf::from("/dev/zx279133-ctl")
        );
        let root = Path::new("/tmp/mockroot");
        assert_eq!(
            resolve_root_path(Some(root), "/dev/zx279133-ctl"),
            PathBuf::from("/tmp/mockroot/dev/zx279133-ctl")
        );
        // Already prefixed path should not be double-prefixed
        assert_eq!(
            resolve_root_path(Some(root), "/tmp/mockroot/etc/config/network"),
            PathBuf::from("/tmp/mockroot/etc/config/network")
        );
        // Relative path stays relative
        assert_eq!(
            resolve_root_path(Some(root), "relative/path"),
            PathBuf::from("relative/path")
        );
    }
}
