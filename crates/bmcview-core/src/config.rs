//! The config file: saved BMCs and settings, as TOML.
//!
//! There is deliberately no password field anywhere in these types, and
//! unknown keys are rejected on load, so a password cannot enter the file
//! through this code.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::launchers::Launcher;
use crate::paths::write_atomic;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error("cannot write {path}: {source}")]
    Write {
        path: String,
        source: std::io::Error,
    },
    #[error("{path} is not a valid bmcview config: {message}")]
    Parse { path: String, message: String },
    #[error("{0}")]
    Invalid(String),
    #[error("the {what} {name:?} is still used by: {}", users.join(", "))]
    InUse {
        what: &'static str,
        name: String,
        users: Vec<String>,
    },
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    #[default]
    System,
    Dark,
    Light,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Layout {
    #[default]
    Grid,
    List,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Settings {
    pub theme: Theme,
    pub layout: Layout,
    /// Keep the last console picture of each BMC as its card thumbnail.
    pub thumbnails: bool,
    /// Path of a read-only shared catalog (see `catalog`), if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catalog: Option<String>,
    /// Path of a PEM file with certificate authorities that apply to every
    /// BMC (see `tofu::CaBundle`), if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ca_bundle: Option<String>,
    /// Switches the background reachability check of the list off (see
    /// `fleet`). Off = nothing is contacted until the user asks.
    #[serde(skip_serializing_if = "is_false")]
    pub background_check_off: bool,
    /// Consoles open as tabs of the main window, not as windows of their
    /// own.
    #[serde(skip_serializing_if = "is_false")]
    pub console_tabs: bool,
    /// Closing a console window also leaves the console. Off by default:
    /// the window goes, the session stays on its entry in the list.
    #[serde(skip_serializing_if = "is_false")]
    pub close_disconnects: bool,
    /// The first certificate a BMC shows is pinned without asking. A
    /// certificate that differs from the pinned one is asked about as ever.
    #[serde(skip_serializing_if = "is_false")]
    pub accept_first_certificate: bool,
    /// Switches the update check off (see `update`). Off = the place where
    /// releases are published is never contacted.
    #[serde(skip_serializing_if = "is_false")]
    pub update_check_off: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            theme: Theme::System,
            layout: Layout::Grid,
            thumbnails: true,
            catalog: None,
            ca_bundle: None,
            background_check_off: false,
            console_tabs: false,
            close_disconnects: false,
            accept_first_certificate: false,
            update_check_off: false,
        }
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// One saved BMC. `id` is the stable key for the keychain entry, the
/// certificate pin and the thumbnail; it never changes when the entry is
/// edited.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bmc {
    pub id: String,
    pub name: String,
    pub host: String,
    /// HTTPS port; `None` = the driver's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// `Descriptor::id` of the driver (the "vendor" of the brief). Empty =
    /// not known yet (an imported entry before detection).
    pub driver: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub favourite: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub site: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rack: String,
    /// Position in the rack, as the user writes it ("12", "U12-13").
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub unit: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub notes: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub asset_tag: String,
    /// Name of a `[[profile]]`; `None` = this BMC has its own credential.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Name of a `[[proxy]]`; `None` = connect directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<String>,
    /// Open the console without keyboard and mouse by default.
    #[serde(default, skip_serializing_if = "is_false")]
    pub view_only: bool,
    /// Keyboard layout of the remote machine; `None` = the app's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keyboard_layout: Option<String>,
}

impl Bmc {
    pub fn new(name: &str, host: &str, driver: &str, username: &str) -> Self {
        Self {
            id: uuid::Uuid::new_v4().simple().to_string(),
            name: name.trim().to_owned(),
            host: host.trim().to_owned(),
            port: None,
            driver: driver.to_owned(),
            username: username.trim().to_owned(),
            favourite: false,
            tags: Vec::new(),
            site: String::new(),
            rack: String::new(),
            unit: String::new(),
            notes: String::new(),
            asset_tag: String::new(),
            profile: None,
            proxy: None,
            view_only: false,
            keyboard_layout: None,
        }
    }

    /// The name shown on a card: the name, or the host when there is none.
    pub fn title(&self) -> &str {
        if self.name.is_empty() {
            &self.host
        } else {
            &self.name
        }
    }

    /// What the "edit BMC" form requires: a usable entry with a driver.
    pub fn validate(&self) -> Result<(), ConfigError> {
        self.validate_entry()?;
        if self.driver.is_empty() {
            return Err(ConfigError::Invalid("Choose a BMC type.".into()));
        }
        Ok(())
    }

    /// Everything except the driver, which an imported entry may still lack.
    pub fn validate_entry(&self) -> Result<(), ConfigError> {
        if self.host.is_empty() {
            return Err(ConfigError::Invalid("Host is required.".into()));
        }
        if self.host.chars().any(|c| c.is_whitespace() || c == '/') {
            return Err(ConfigError::Invalid(
                "Host must be a name or IP address, without spaces or a path.".into(),
            ));
        }
        if self.port == Some(0) {
            return Err(ConfigError::Invalid("Port 0 is not a port.".into()));
        }
        for tag in &self.tags {
            if tag.trim().is_empty() || tag.contains([',', ';']) || tag.trim() != tag {
                return Err(ConfigError::Invalid(format!(
                    "Tag {tag:?} is empty or contains a comma, semicolon or outer space."
                )));
            }
        }
        Ok(())
    }
}

/// Where the secret of a credential profile comes from.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum Source {
    /// The system keychain (entry named after the profile).
    #[default]
    Keychain,
    /// Asked at first use, kept in memory until the app exits, written
    /// nowhere.
    Prompt,
    /// A helper program prints it. `argv` is run directly, never through a
    /// shell; `{profile}`, `{host}` and `{user}` are filled in inside an
    /// argument without ever splitting it.
    Command {
        argv: Vec<String>,
        #[serde(default = "default_command_timeout")]
        timeout_secs: u64,
    },
}

pub const DEFAULT_COMMAND_TIMEOUT_SECS: u64 = 10;
const MAX_COMMAND_TIMEOUT_SECS: u64 = 300;

fn default_command_timeout() -> u64 {
    DEFAULT_COMMAND_TIMEOUT_SECS
}

/// A credential shared by any number of BMCs: one user name, one secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub name: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub source: Source,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProxyKind {
    Socks5,
    HttpConnect,
    SshJump,
}

/// How to log in to an SSH jump host. A password is in the keychain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub enum JumpAuth {
    Agent,
    KeyFile { path: String },
    Password,
}

/// A named way to reach BMCs that are not directly reachable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyDef {
    pub name: String,
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub username: String,
    /// Only for `ssh-jump`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<JumpAuth>,
    /// Used by every BMC that no other rule covers. At most one proxy.
    #[serde(default, skip_serializing_if = "is_false")]
    pub default: bool,
    /// Used by every BMC that carries one of these tags.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Used by every BMC at one of these sites.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sites: Vec<String>,
    /// Path of a PEM file with certificate authorities for the BMCs behind
    /// this proxy (see `tofu::CaBundle`), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_bundle: Option<String>,
    /// Only for `ssh-jump`: the jump host's address as the BMCs behind it
    /// see it, when that differs from `host` (a BMC that fetches an image
    /// itself is given this address). Unset = `host`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advertise_host: Option<String>,
}

/// What a BMC's `proxy` says to opt out of every tag, site and default rule.
pub const DIRECT: &str = "direct";

/// A saved search. Every part that is set must match.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedFilter {
    pub name: String,
    /// Free text; every word must occur somewhere in the entry.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub text: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rack: Option<String>,
    /// "BMC firmware below this version".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub firmware_below: Option<String>,
}

/// The file format this build writes. Version 1 (no `version` key) had only
/// settings and the first seven BMC fields; it loads and is written back as
/// version 2.
pub const CONFIG_VERSION: u32 = 2;

fn version_of_a_file_without_one() -> u32 {
    1
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    #[serde(default = "version_of_a_file_without_one")]
    pub version: u32,
    pub settings: Settings,
    #[serde(rename = "bmc")]
    pub bmcs: Vec<Bmc>,
    #[serde(rename = "profile", skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<Profile>,
    #[serde(rename = "proxy", skip_serializing_if = "Vec::is_empty")]
    pub proxies: Vec<ProxyDef>,
    #[serde(rename = "filter", skip_serializing_if = "Vec::is_empty")]
    pub filters: Vec<SavedFilter>,
    /// External commands (see `launchers`). Only this file can define them.
    #[serde(rename = "launcher", skip_serializing_if = "Vec::is_empty")]
    pub launchers: Vec<Launcher>,
    /// Settings of the console windows (see `consoleprefs`).
    #[serde(skip_serializing_if = "crate::consoleprefs::ConsolePrefs::is_default")]
    pub console: crate::consoleprefs::ConsolePrefs,
    /// Servers that list BMCs and hand out their logins (see `remote`).
    #[serde(rename = "remote", skip_serializing_if = "Vec::is_empty")]
    pub remotes: Vec<crate::remote::RemoteDef>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: CONFIG_VERSION,
            settings: Settings::default(),
            bmcs: Vec::new(),
            profiles: Vec::new(),
            proxies: Vec::new(),
            filters: Vec::new(),
            launchers: Vec::new(),
            console: crate::consoleprefs::ConsolePrefs::default(),
            remotes: Vec::new(),
        }
    }
}

/// True for an id that is safe as a file name and as a keychain entry name
/// (which use `kind:name` for everything that is not a BMC).
pub(crate) fn id_is_safe(id: &str) -> bool {
    !id.is_empty()
        && !id.starts_with('.')
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

fn unique<'a>(what: &str, names: impl Iterator<Item = &'a str>) -> Result<(), String> {
    let mut seen = std::collections::HashSet::new();
    for name in names {
        if name.trim().is_empty() {
            return Err(format!("a {what} has no name"));
        }
        if !seen.insert(name) {
            return Err(format!("duplicate {what} {name:?}"));
        }
    }
    Ok(())
}

impl Profile {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.name.trim().is_empty() {
            return Err(ConfigError::Invalid("A profile needs a name.".into()));
        }
        if let Source::Command { argv, timeout_secs } = &self.source {
            let Some(program) = argv.first() else {
                return Err(ConfigError::Invalid(format!(
                    "Profile {:?}: the command is empty.",
                    self.name
                )));
            };
            if !Path::new(program).is_absolute() {
                return Err(ConfigError::Invalid(format!(
                    "Profile {:?}: the command must be an absolute path, not {program:?}.",
                    self.name
                )));
            }
            if !(1..=MAX_COMMAND_TIMEOUT_SECS).contains(timeout_secs) {
                return Err(ConfigError::Invalid(format!(
                    "Profile {:?}: the timeout must be 1 to {MAX_COMMAND_TIMEOUT_SECS} seconds.",
                    self.name
                )));
            }
        }
        Ok(())
    }
}

impl ProxyDef {
    /// A proxy without user name that no rule assigns to any BMC.
    pub fn new(
        name: impl Into<String>,
        kind: ProxyKind,
        host: impl Into<String>,
        port: u16,
    ) -> Self {
        Self {
            name: name.into(),
            kind,
            host: host.into(),
            port,
            username: String::new(),
            auth: None,
            default: false,
            tags: Vec::new(),
            sites: Vec::new(),
            ca_bundle: None,
            advertise_host: None,
        }
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.name.trim().is_empty() {
            return Err(ConfigError::Invalid("A proxy needs a name.".into()));
        }
        if self.name == DIRECT {
            return Err(ConfigError::Invalid(format!(
                "A proxy cannot be called {DIRECT:?}: a BMC uses that word to say it needs none."
            )));
        }
        if self.host.is_empty() || self.host.chars().any(|c| c.is_whitespace() || c == '/') {
            return Err(ConfigError::Invalid(format!(
                "Proxy {:?}: the host must be a name or IP address.",
                self.name
            )));
        }
        if self.port == 0 {
            return Err(ConfigError::Invalid(format!(
                "Proxy {:?}: port 0 is not a port.",
                self.name
            )));
        }
        if let Some(host) = &self.advertise_host {
            if self.kind != ProxyKind::SshJump {
                return Err(ConfigError::Invalid(format!(
                    "Proxy {:?}: only an SSH jump host has an address for the BMCs.",
                    self.name
                )));
            }
            if host.is_empty() || host.chars().any(|c| c.is_whitespace() || c == '/') {
                return Err(ConfigError::Invalid(format!(
                    "Proxy {:?}: the address for the BMCs must be a name or IP address.",
                    self.name
                )));
            }
        }
        if self.auth.is_some() && self.kind != ProxyKind::SshJump {
            return Err(ConfigError::Invalid(format!(
                "Proxy {:?}: only an SSH jump host has an auth setting.",
                self.name
            )));
        }
        Ok(())
    }
}

impl Config {
    /// Loads the file; a missing file is an empty config.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(source) => {
                return Err(ConfigError::Read {
                    path: path.display().to_string(),
                    source,
                });
            }
        };
        Self::from_toml(&text).map_err(|message| ConfigError::Parse {
            path: path.display().to_string(),
            message,
        })
    }

    /// Parses and checks a config of any supported version; the result is
    /// always the current version.
    pub fn from_toml(text: &str) -> Result<Self, String> {
        let cfg = Self::parse(text)?;
        cfg.check()?;
        Ok(cfg)
    }

    /// Parses and migrates without the cross-reference checks (a shared
    /// catalog names profiles that only exist in the personal file).
    pub(crate) fn parse(text: &str) -> Result<Self, String> {
        let mut cfg: Self = toml::from_str(text).map_err(|e| e.to_string())?;
        match cfg.version {
            // Version 1 → 2: every new field is optional, so nothing to move.
            1 => cfg.version = CONFIG_VERSION,
            CONFIG_VERSION => {}
            other => {
                return Err(format!(
                    "config version {other} is not supported by this bmcview (it reads up to {CONFIG_VERSION})"
                ));
            }
        }
        Ok(cfg)
    }

    /// Everything a file must satisfy beyond its syntax.
    pub fn check(&self) -> Result<(), String> {
        self.check_entries()?;
        for b in &self.bmcs {
            self.check_references(b).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// The checks that need no other table.
    pub(crate) fn check_entries(&self) -> Result<(), String> {
        let mut seen = std::collections::HashSet::new();
        for b in &self.bmcs {
            if !id_is_safe(&b.id) {
                return Err(format!(
                    "BMC id {:?} may only contain letters, digits, '-', '_' and '.'",
                    b.id
                ));
            }
            if !seen.insert(b.id.as_str()) {
                return Err(format!("duplicate BMC id {:?}", b.id));
            }
        }
        unique("profile", self.profiles.iter().map(|p| p.name.as_str()))?;
        unique("proxy", self.proxies.iter().map(|p| p.name.as_str()))?;
        unique("filter", self.filters.iter().map(|f| f.name.as_str()))?;
        unique("launcher", self.launchers.iter().map(|l| l.name.as_str()))?;
        unique("remote", self.remotes.iter().map(|r| r.name.as_str()))?;
        for r in &self.remotes {
            r.validate().map_err(|e| e.to_string())?;
        }
        for l in &self.launchers {
            l.validate().map_err(|e| e.to_string())?;
        }
        for p in &self.profiles {
            p.validate().map_err(|e| e.to_string())?;
        }
        for p in &self.proxies {
            p.validate().map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn check_references(&self, bmc: &Bmc) -> Result<(), ConfigError> {
        if let Some(name) = &bmc.profile
            && self.profile(name).is_none()
        {
            return Err(ConfigError::Invalid(format!(
                "BMC {:?} names the profile {name:?}, which does not exist.",
                bmc.title()
            )));
        }
        if let Some(name) = &bmc.proxy
            && name != DIRECT
            && self.proxy(name).is_none()
        {
            return Err(ConfigError::Invalid(format!(
                "BMC {:?} names the proxy {name:?}, which does not exist.",
                bmc.title()
            )));
        }
        Ok(())
    }

    pub fn to_toml(&self) -> String {
        toml::to_string_pretty(self).expect("config types always serialise")
    }

    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        write_atomic(path, self.to_toml().as_bytes()).map_err(|source| ConfigError::Write {
            path: path.display().to_string(),
            source,
        })
    }

    pub fn get(&self, id: &str) -> Option<&Bmc> {
        self.bmcs.iter().find(|b| b.id == id)
    }

    /// Adds a new entry or replaces the one with the same id.
    pub fn upsert(&mut self, bmc: Bmc) -> Result<(), ConfigError> {
        bmc.validate()?;
        self.put(bmc)
    }

    /// Like [`Config::upsert`] for an entry whose driver is not known yet.
    pub fn upsert_without_driver(&mut self, bmc: Bmc) -> Result<(), ConfigError> {
        bmc.validate_entry()?;
        self.put(bmc)
    }

    fn put(&mut self, bmc: Bmc) -> Result<(), ConfigError> {
        if !id_is_safe(&bmc.id) {
            return Err(ConfigError::Invalid(format!("Unusable id {:?}.", bmc.id)));
        }
        self.check_references(&bmc)?;
        match self.bmcs.iter_mut().find(|b| b.id == bmc.id) {
            Some(slot) => *slot = bmc,
            None => self.bmcs.push(bmc),
        }
        Ok(())
    }

    pub fn remove(&mut self, id: &str) -> Option<Bmc> {
        let i = self.bmcs.iter().position(|b| b.id == id)?;
        Some(self.bmcs.remove(i))
    }

    pub fn profile(&self, name: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.name == name)
    }

    pub fn proxy(&self, name: &str) -> Option<&ProxyDef> {
        self.proxies.iter().find(|p| p.name == name)
    }

    pub fn launcher(&self, name: &str) -> Option<&Launcher> {
        self.launchers.iter().find(|l| l.name == name)
    }

    pub fn filter(&self, name: &str) -> Option<&SavedFilter> {
        self.filters.iter().find(|f| f.name == name)
    }

    /// Titles of the BMCs that use the profile.
    pub fn profile_users(&self, name: &str) -> Vec<String> {
        self.users(|b| b.profile.as_deref() == Some(name))
    }

    /// Titles of the BMCs that use the proxy.
    pub fn proxy_users(&self, name: &str) -> Vec<String> {
        self.users(|b| b.proxy.as_deref() == Some(name))
    }

    fn users(&self, uses: impl Fn(&Bmc) -> bool) -> Vec<String> {
        self.bmcs
            .iter()
            .filter(|b| uses(b))
            .map(|b| b.title().to_owned())
            .collect()
    }

    /// Adds a profile or replaces the one with the same name.
    pub fn upsert_profile(&mut self, profile: Profile) -> Result<(), ConfigError> {
        profile.validate()?;
        match self.profiles.iter_mut().find(|p| p.name == profile.name) {
            Some(slot) => *slot = profile,
            None => self.profiles.push(profile),
        }
        Ok(())
    }

    /// Removes a profile. Refused while a BMC uses it.
    pub fn remove_profile(&mut self, name: &str) -> Result<Profile, ConfigError> {
        let users = self.profile_users(name);
        if !users.is_empty() {
            return Err(ConfigError::InUse {
                what: "profile",
                name: name.to_owned(),
                users,
            });
        }
        match self.profiles.iter().position(|p| p.name == name) {
            Some(i) => Ok(self.profiles.remove(i)),
            None => Err(ConfigError::Invalid(format!("No profile {name:?}."))),
        }
    }

    /// Adds a proxy or replaces the one with the same name.
    pub fn upsert_proxy(&mut self, proxy: ProxyDef) -> Result<(), ConfigError> {
        proxy.validate()?;
        match self.proxies.iter_mut().find(|p| p.name == proxy.name) {
            Some(slot) => *slot = proxy,
            None => self.proxies.push(proxy),
        }
        Ok(())
    }

    /// Removes a proxy. Refused while a BMC uses it.
    pub fn remove_proxy(&mut self, name: &str) -> Result<ProxyDef, ConfigError> {
        let users = self.proxy_users(name);
        if !users.is_empty() {
            return Err(ConfigError::InUse {
                what: "proxy",
                name: name.to_owned(),
                users,
            });
        }
        match self.proxies.iter().position(|p| p.name == name) {
            Some(i) => Ok(self.proxies.remove(i)),
            None => Err(ConfigError::Invalid(format!("No proxy {name:?}."))),
        }
    }

    /// Adds a saved filter or replaces the one with the same name.
    pub fn upsert_filter(&mut self, filter: SavedFilter) -> Result<(), ConfigError> {
        if filter.name.trim().is_empty() {
            return Err(ConfigError::Invalid("A filter needs a name.".into()));
        }
        match self.filters.iter_mut().find(|f| f.name == filter.name) {
            Some(slot) => *slot = filter,
            None => self.filters.push(filter),
        }
        Ok(())
    }

    pub fn remove_filter(&mut self, name: &str) -> Option<SavedFilter> {
        let i = self.filters.iter().position(|f| f.name == name)?;
        Some(self.filters.remove(i))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Config {
        let mut c = Config::default();
        c.settings.theme = Theme::Dark;
        c.settings.layout = Layout::List;
        c.settings.thumbnails = false;
        let mut a = Bmc::new("rack 4 node 2", "10.0.0.5", "some-driver", "admin");
        a.port = Some(8443);
        a.favourite = true;
        c.upsert(a).unwrap();
        c.upsert(Bmc::new("", "bmc.example", "other-driver", ""))
            .unwrap();
        c
    }

    #[test]
    fn round_trip_through_toml_text() {
        let c = sample();
        assert_eq!(Config::from_toml(&c.to_toml()).unwrap(), c);
    }

    #[test]
    fn round_trip_through_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("config.toml");
        let c = sample();
        c.save(&path).unwrap();
        assert_eq!(Config::load(&path).unwrap(), c);
        assert!(!dir.path().join("nested").join("config.toml.tmp").exists());
    }

    #[test]
    fn missing_file_is_empty_config() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            Config::load(&dir.path().join("nope.toml")).unwrap(),
            Config::default()
        );
    }

    #[test]
    fn a_password_key_in_the_file_is_rejected() {
        let text =
            "[[bmc]]\nid = \"a\"\nname = \"n\"\nhost = \"h\"\ndriver = \"d\"\npassword = \"x\"\n";
        let err = Config::from_toml(text).unwrap_err();
        assert!(err.contains("password"), "{err}");
    }

    #[test]
    fn serialised_form_has_exactly_the_expected_keys() {
        let text = sample().to_toml();
        let value: toml::Value = toml::from_str(&text).unwrap();
        let first = &value["bmc"].as_array().unwrap()[0];
        let mut keys: Vec<_> = first.as_table().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "driver",
                "favourite",
                "host",
                "id",
                "name",
                "port",
                "username"
            ]
        );
    }

    #[test]
    fn upsert_replaces_by_id_and_remove_deletes() {
        let mut c = sample();
        let mut edited = c.bmcs[0].clone();
        edited.name = "renamed".into();
        c.upsert(edited).unwrap();
        assert_eq!(c.bmcs.len(), 2);
        assert_eq!(c.bmcs[0].name, "renamed");
        let id = c.bmcs[0].id.clone();
        assert!(c.remove(&id).is_some());
        assert!(c.get(&id).is_none());
        assert!(c.remove(&id).is_none());
    }

    #[test]
    fn validation_rejects_bad_hosts() {
        assert!(Bmc::new("n", "", "d", "u").validate().is_err());
        assert!(Bmc::new("n", "https://x/", "d", "u").validate().is_err());
        assert!(Bmc::new("n", "a b", "d", "u").validate().is_err());
        assert!(Bmc::new("n", "10.1.2.3", "d", "u").validate().is_ok());
    }

    #[test]
    fn duplicate_ids_are_rejected() {
        let text = "[[bmc]]\nid=\"a\"\nname=\"\"\nhost=\"h\"\ndriver=\"d\"\n[[bmc]]\nid=\"a\"\nname=\"\"\nhost=\"i\"\ndriver=\"d\"\n";
        assert!(Config::from_toml(text).unwrap_err().contains("duplicate"));
    }
}
