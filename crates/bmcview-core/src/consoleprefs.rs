//! What the console windows remember: the user's settings for them (part of
//! the config) and where each window was (a file of its own, because it
//! changes all the time and is not worth a config write).

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Pause after every typed key, in milliseconds.
pub const TYPING_NORMAL_MS: u32 = 8;
/// For firmware setup screens, which drop keys that come faster.
pub const TYPING_SLOW_MS: u32 = 60;
pub const IDLE_DEFAULT_MINUTES: u32 = 30;

/// A macro the user wrote; see `macros` for the lines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserMacro {
    pub name: String,
    pub steps: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ConsolePrefs {
    /// A console nobody types into is left after this many minutes; 0 = never.
    pub idle_minutes: u32,
    /// Pause after every typed key (paste, typed secrets), in milliseconds.
    pub typing_ms: u32,
    /// Where screenshots go.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub screenshot_dir: Option<String>,
    /// Where recordings go. Never the cache.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recording_dir: Option<String>,
    #[serde(rename = "macro", skip_serializing_if = "Vec::is_empty")]
    pub macros: Vec<UserMacro>,
    /// Names of the secrets that can be typed into a console. The values
    /// are in the keychain, under [`typed_entry`].
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<String>,
    /// A console does not show the keys it has sent. Off by default: a
    /// config without this line shows them.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub sent_keys_off: bool,
}

impl Default for ConsolePrefs {
    fn default() -> Self {
        Self {
            idle_minutes: IDLE_DEFAULT_MINUTES,
            typing_ms: TYPING_NORMAL_MS,
            screenshot_dir: None,
            recording_dir: None,
            macros: Vec::new(),
            secrets: Vec::new(),
            sent_keys_off: false,
        }
    }
}

impl ConsolePrefs {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    pub fn idle_limit(&self) -> Option<Duration> {
        (self.idle_minutes > 0).then(|| Duration::from_secs(u64::from(self.idle_minutes) * 60))
    }

    pub fn pace(&self) -> Duration {
        Duration::from_millis(u64::from(self.typing_ms.clamp(1, 1000)))
    }
}

/// Keychain entry of a typed secret. BMC passwords are stored under the bare
/// BMC id, profiles and proxies under their own prefixes: no name the user
/// gives a typed secret can reach one of those.
pub fn typed_entry(name: &str) -> String {
    format!("typed:{name}")
}

/// True for a name a typed secret may have.
pub fn typed_name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' '))
        && name.trim() == name
}

/// Position and size of a window, in points.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Geometry {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
}

impl Geometry {
    /// A window smaller than this was not placed by a person.
    fn plausible(&self) -> bool {
        [self.x, self.y, self.width, self.height]
            .iter()
            .all(|v| v.is_finite())
            && self.width >= 100.0
            && self.height >= 100.0
    }
}

/// Where the console window of each BMC was, by BMC id.
pub struct GeometryStore {
    path: PathBuf,
    windows: BTreeMap<String, Geometry>,
}

impl GeometryStore {
    /// The file next to the config.
    pub fn file_beside(config_file: &Path) -> PathBuf {
        config_file.with_file_name("windows.json")
    }

    /// Reads the file; one that is missing or unreadable is an empty store
    /// (the windows open where the system puts them).
    pub fn load(path: &Path) -> Self {
        let windows = std::fs::read(path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();
        Self {
            path: path.to_owned(),
            windows,
        }
    }

    pub fn get(&self, bmc_id: &str) -> Option<Geometry> {
        self.windows
            .get(bmc_id)
            .copied()
            .filter(Geometry::plausible)
    }

    /// Remembers a window and writes the file when something changed.
    /// Returns whether it wrote.
    pub fn set(&mut self, bmc_id: &str, geometry: Geometry) -> io::Result<bool> {
        if !geometry.plausible() || self.windows.get(bmc_id) == Some(&geometry) {
            return Ok(false);
        }
        self.windows.insert(bmc_id.to_owned(), geometry);
        self.save()?;
        Ok(true)
    }

    pub fn forget(&mut self, bmc_id: &str) -> io::Result<()> {
        if self.windows.remove(bmc_id).is_some() {
            self.save()?;
        }
        Ok(())
    }

    fn save(&self) -> io::Result<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let text = serde_json::to_vec_pretty(&self.windows).map_err(io::Error::other)?;
        let part = self.path.with_extension("json.part");
        std::fs::write(&part, text)?;
        std::fs::rename(&part, &self.path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::credentials::{bmc_entry, profile_entry, proxy_entry};

    #[test]
    fn a_config_without_console_settings_has_the_defaults_and_stays_as_it_was() {
        let config: Config = toml::from_str("version = 2\n").unwrap();
        assert_eq!(config.console, ConsolePrefs::default());
        assert_eq!(config.console.idle_limit(), Some(Duration::from_secs(1800)));
        assert_eq!(config.console.pace(), Duration::from_millis(8));
        let text = toml::to_string(&config).unwrap();
        assert!(!text.contains("console"), "{text}");
    }

    #[test]
    fn console_settings_survive_the_file() {
        let mut config = Config::default();
        config.console.idle_minutes = 0;
        config.console.typing_ms = TYPING_SLOW_MS;
        config.console.recording_dir = Some("/somewhere/else".into());
        config.console.secrets = vec!["luks".into()];
        config.console.macros = vec![UserMacro {
            name: "setup".into(),
            steps: vec!["f2 every 500 for 20000".into()],
        }];
        let text = toml::to_string(&config).unwrap();
        let back: Config = toml::from_str(&text).unwrap();
        assert_eq!(back.console, config.console);
        assert_eq!(back.console.idle_limit(), None);
        assert!(toml::from_str::<Config>("[console]\nvolume = 3\n").is_err());
    }

    #[test]
    fn a_typed_secret_can_never_name_a_login_password() {
        // Whatever name is allowed, its entry is none of the other kinds.
        for name in ["luks", "a b", "typed", "profile.x", "x-1_2"] {
            assert!(typed_name_ok(name), "{name}");
            let entry = typed_entry(name);
            assert!(entry.starts_with("typed:"));
            for other in [bmc_entry(name), profile_entry(name), proxy_entry(name)] {
                assert_ne!(entry, other);
            }
        }
        for name in ["", " x", "x ", "a:b", "a/b", "é", &"x".repeat(65)] {
            assert!(!typed_name_ok(name), "{name:?}");
        }
        // A BMC id cannot look like a typed entry: ids have no colon.
        assert!(!crate::config::id_is_safe(&typed_entry("x")));
    }

    #[test]
    fn window_places_are_kept_on_disk_per_bmc() {
        let dir = tempfile::tempdir().unwrap();
        let path = GeometryStore::file_beside(&dir.path().join("sub").join("config.toml"));
        let a = Geometry {
            x: 10.0,
            y: 20.0,
            width: 800.0,
            height: 600.0,
        };
        let b = Geometry { x: -300.5, ..a };
        let mut store = GeometryStore::load(&path);
        assert_eq!(store.get("one"), None);
        assert!(!path.exists());
        assert!(store.set("one", a).unwrap());
        assert!(store.set("two", b).unwrap());
        // The same again writes nothing.
        let written = std::fs::metadata(&path).unwrap().modified().unwrap();
        assert!(!store.set("one", a).unwrap());
        assert_eq!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            written
        );
        // A window of no size is not remembered.
        assert!(!store.set("one", Geometry { width: 0.0, ..a }).unwrap());
        assert!(!store.set("one", Geometry { x: f32::NAN, ..a }).unwrap());

        let mut again = GeometryStore::load(&path);
        assert_eq!(again.get("one"), Some(a));
        assert_eq!(again.get("two"), Some(b));
        again.forget("one").unwrap();
        assert_eq!(GeometryStore::load(&path).get("one"), None);
        assert_eq!(GeometryStore::load(&path).get("two"), Some(b));

        std::fs::write(&path, b"not json").unwrap();
        assert_eq!(GeometryStore::load(&path).get("two"), None);
    }
}
