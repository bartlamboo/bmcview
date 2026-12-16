//! Where bmcview keeps its files.

use std::path::{Path, PathBuf};

/// All on-disk locations. Passwords are in none of them (see `secrets`).
#[derive(Debug, Clone)]
pub struct Paths {
    /// `config.toml`, `known_hosts.toml` and the audit log.
    pub config_dir: PathBuf,
    /// Thumbnails, last-known system info and the log file; safe to delete.
    pub cache_dir: PathBuf,
}

impl Paths {
    /// Platform locations (`~/.config/bmcview`, `~/Library/Application
    /// Support/bmcview`, `%APPDATA%\bmcview\config`, …).
    pub fn platform() -> Option<Self> {
        let d = directories::ProjectDirs::from("", "", "bmcview")?;
        Some(Self {
            config_dir: d.config_dir().to_path_buf(),
            cache_dir: d.cache_dir().to_path_buf(),
        })
    }

    /// Everything under one directory (tests, `--data-dir`).
    pub fn under(root: &Path) -> Self {
        Self {
            config_dir: root.join("config"),
            cache_dir: root.join("cache"),
        }
    }

    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }

    pub fn known_hosts_file(&self) -> PathBuf {
        self.config_dir.join("known_hosts.toml")
    }

    pub fn log_file(&self) -> PathBuf {
        self.cache_dir.join("bmcview.log")
    }

    /// The browser profiles of sign-in windows, one directory per server.
    /// In the cache: losing one means signing in again, nothing more.
    pub fn sign_in_dir(&self) -> PathBuf {
        self.cache_dir.join("sign-in")
    }

    pub fn thumbnail_dir(&self) -> PathBuf {
        self.cache_dir.join("thumbnails")
    }

    /// The audit log. Not in the cache: clearing the cache must not erase it.
    pub fn audit_file(&self) -> PathBuf {
        self.config_dir.join("audit.jsonl")
    }

    /// Last-known system information, one file per BMC.
    pub fn inventory_dir(&self) -> PathBuf {
        self.cache_dir.join("inventory")
    }
}

/// Writes `data` to `path` through a temporary file + rename, so a crash never
/// leaves a half-written file.
pub(crate) fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, path)
}
