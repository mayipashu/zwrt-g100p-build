// SPDX-License-Identifier: GPL-2.0-only
//! Downstream credentials are local to one supervised serve instance. Never
//! serialize the policy or include rejected input in a diagnostic.

use crate::hal::{OltError, Result};
use crate::omci::{LoidMe, LoidPassword};
use std::fmt;
use std::path::Path;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum AuthMode {
    #[default]
    Legacy,
    Loid,
    LoidPw,
    AcceptAny,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Profile {
    #[default]
    CtFttr,
    Custom,
}

#[derive(Default)]
pub(crate) struct AuthPolicy {
    pub mode: AuthMode,
    pub me: Option<LoidMe>, // None: probe CTC first, then ONU-G.
    profile: Profile,
    pub loid: [u8; 24],
    password: [u8; 12],
}

impl fmt::Debug for AuthPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthPolicy")
            .field("mode", &self.mode)
            .field("me", &self.me)
            .field("profile", &self.profile)
            .finish_non_exhaustive()
    }
}

impl fmt::Display for AuthPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(self, f)
    }
}

fn invalid() -> OltError {
    OltError::InvalidArg("下联光猫认证配置无效，请检查模式、字段长度和可打印字符".into())
}

fn padded<const N: usize>(value: &str) -> Result<[u8; N]> {
    if value.len() > N || !value.bytes().all(|c| (0x20..=0x7e).contains(&c)) {
        return Err(invalid());
    }
    let mut field = [0; N];
    field[..value.len()].copy_from_slice(value.as_bytes());
    Ok(field)
}

impl AuthPolicy {
    pub fn enabled(&self) -> bool {
        self.mode != AuthMode::Legacy
    }

    pub fn matches_password(&self, received: &LoidPassword) -> bool {
        received.matches(&self.password)
    }

    #[cfg(unix)]
    pub fn load(path: &Path) -> Result<Self> {
        use std::fs;
        use std::io::Read;
        use std::os::unix::fs::MetadataExt;

        // Reject symlinks and non-regular files before opening (including FIFOs).
        // Validate the actual descriptor before reading, not just the pathname.
        let before = fs::symlink_metadata(path)?;
        if !before.is_file() {
            return Err(invalid());
        }
        let file = fs::File::open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file()
            || (before.dev(), before.ino()) != (meta.dev(), meta.ino())
            || meta.nlink() != 1
            || meta.mode() & 0o7777 != 0o600
        {
            return Err(OltError::InvalidArg(
                "下联认证文件必须为独立的 0600 普通文件".into(),
            ));
        }
        #[cfg(target_os = "linux")]
        if meta.uid() != fs::metadata("/proc/self")?.uid() {
            return Err(invalid());
        }
        let mut raw = String::new();
        file.take(513)
            .read_to_string(&mut raw)
            .map_err(|_| invalid())?;
        Self::parse(&raw)
    }

    #[cfg(not(unix))]
    pub fn load(_: &Path) -> Result<Self> {
        Err(invalid())
    }

    pub fn parse(raw: &str) -> Result<Self> {
        if raw.len() > 512 {
            return Err(invalid());
        }
        let mut fields = std::collections::BTreeMap::new();
        for line in raw.split_terminator('\n') {
            let (key, value) = line.split_once('=').ok_or_else(invalid)?;
            if fields.insert(key, value).is_some() {
                return Err(invalid());
            }
        }
        // Absence of --auth-config is the upgrade path. An empty or damaged
        // explicitly selected file must never silently turn authentication off.
        let mode = match fields.remove("auth_mode") {
            Some("legacy") => AuthMode::Legacy,
            Some("loid") => AuthMode::Loid,
            Some("loid_pw") => AuthMode::LoidPw,
            Some("accept_any") => AuthMode::AcceptAny,
            _ => return Err(invalid()),
        };
        let me = match fields.remove("auth_me").unwrap_or("auto") {
            "auto" => None,
            "ctc_65530" => Some(LoidMe::Ctc65530),
            "itu_256" => Some(LoidMe::Itu256),
            _ => return Err(invalid()),
        };
        let mut loid = padded(fields.remove("loid").unwrap_or(""))?;
        let mut password = padded(fields.remove("loid_password").unwrap_or(""))?;
        let profile = match fields.remove("auth_profile").unwrap_or("ct_fttr") {
            "ct_fttr" => {
                loid = padded("subGateway")?;
                password = padded("0000000000")?;
                Profile::CtFttr
            }
            "custom" => Profile::Custom,
            _ => return Err(invalid()),
        };
        if !fields.is_empty()
            || (matches!(mode, AuthMode::Loid | AuthMode::LoidPw) && loid[0] == 0)
            || (mode == AuthMode::LoidPw && password[0] == 0)
        {
            return Err(invalid());
        }
        Ok(Self {
            mode,
            me,
            profile,
            loid,
            password,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_printable_fixed_width_config_and_redaction() {
        let raw = "auth_mode=loid_pw\nauth_profile=custom\nloid= id = \nloid_password=Hidden%09!\n";
        let policy = AuthPolicy::parse(raw).unwrap();
        assert_eq!(&policy.loid[..7], b" id = \0");
        assert!(!format!("{policy} {policy:?}").contains("Hidden"));
        for bad in [
            "",
            "auth_mode=invalid",
            "auth_mode=legacy\nauth_me=bad",
            "auth_mode=loid\nauth_profile=bad",
            "auth_mode=loid\nauth_profile=custom",
            "auth_mode=loid_pw\nauth_profile=custom\nloid=x",
            "auth_mode=legacy\nother=a",
            "auth_mode=loid\nauth_mode=legacy",
            "auth_mode=loid\nloid=x\ry",
            "auth_mode=loid\nloid=中文",
            "auth_mode=loid\nloid=1234567890123456789012345",
            "auth_mode=legacy\nloid_password=Hidden\nline",
            "auth_mode=legacy\nloid=\x7f",
            "auth_mode=legacy\nloid_password=Hidden1234567",
            "auth_mode=loid\nloid_password=\t",
            "auth_mode=loid_pw\nloid_password=Hidden\0",
            "auth_mode=loid\nloid_password=é",
        ] {
            let error = AuthPolicy::parse(bad).unwrap_err();
            assert!(!format!("{error} {error:?}").contains("Hidden"));
        }
    }

    #[test]
    #[cfg(unix)]
    fn protected_config_requires_private_regular_file() {
        use std::fs::{self, OpenOptions, Permissions};
        use std::io::Write;
        use std::os::unix::fs::{symlink, OpenOptionsExt, PermissionsExt};
        let dir = std::env::temp_dir().join(format!("olt-auth-test-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("auth.conf");
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        writeln!(f, "auth_mode=loid_pw").unwrap();
        let policy = AuthPolicy::load(&path).unwrap();
        assert_eq!(policy.mode, AuthMode::LoidPw);
        assert_eq!(&policy.loid[..11], b"subGateway\0");
        let link = dir.join("alias");
        symlink(&path, &link).unwrap();
        assert!(AuthPolicy::load(&link).is_err());
        fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
        assert!(AuthPolicy::load(&path).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}
