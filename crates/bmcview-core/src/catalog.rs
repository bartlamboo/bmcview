//! The shared catalog: a read-only list of BMCs a team keeps in one place.
//!
//! It has the shape of a config file (`[[bmc]]`, `[[profile]]`, `[[proxy]]`)
//! and is merged under the personal config: a personal entry with the same
//! id (or, for profiles and proxies, the same name) wins. bmcview only ever
//! reads it. Because other people write this file, it may not carry anything
//! that runs a program or hands out a login: no password, no `command`
//! credential source, no launcher, no proxy with a user name.

use std::collections::HashSet;
use std::path::Path;

use serde::Deserialize;

use crate::config::{Bmc, CONFIG_VERSION, Config, Profile, ProxyDef, Source};
use crate::import::looks_like_secret;

#[derive(Debug, thiserror::Error)]
pub enum CatalogError {
    #[error("cannot read the shared catalog {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error("the shared catalog {path} is not used: {rejection}")]
    Rejected { path: String, rejection: Rejection },
}

/// Why a catalog is refused as a whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
    /// Line in the file (1-based), where it could be found.
    pub line: Option<usize>,
    pub reason: String,
}

impl std::fmt::Display for Rejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.line {
            Some(line) => write!(f, "line {line}: {}", self.reason),
            None => f.write_str(&self.reason),
        }
    }
}

/// The accepted content of a catalog file.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Catalog {
    pub bmcs: Vec<Bmc>,
    pub profiles: Vec<Profile>,
    pub proxies: Vec<ProxyDef>,
}

/// The file as written. Tables bmcview does not know (a launcher, anything
/// from a newer version) fail the parse rather than being skipped. Settings
/// and saved filters are personal: accepted, so a copied config works as a
/// catalog, and ignored.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CatalogFile {
    #[serde(default)]
    version: Option<u32>,
    #[serde(default, rename = "bmc")]
    bmcs: Vec<Bmc>,
    #[serde(default, rename = "profile")]
    profiles: Vec<Profile>,
    #[serde(default, rename = "proxy")]
    proxies: Vec<ProxyDef>,
    #[serde(default, rename = "settings")]
    _settings: Option<toml::Table>,
    #[serde(default, rename = "filter")]
    _filters: Option<Vec<toml::Table>>,
}

/// One `key = ...` or `[table]` line, as far as a line scan can tell.
struct Line<'a> {
    number: usize,
    /// `[[proxy]]` → `proxy`; the table the line is in.
    table: String,
    /// Key names on the line: a table header's path parts, or the key of an
    /// assignment plus the keys of an inline table after it.
    keys: Vec<&'a str>,
}

fn key_names(text: &str) -> Vec<&str> {
    // Names in front of `=`, and the parts of a dotted or bracketed path.
    let mut keys = Vec::new();
    let mut rest = text;
    while let Some(eq) = rest.find('=') {
        let before = rest[..eq].trim_end();
        let start = before
            .rfind(|c: char| !(c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '"' | '\'')))
            .map_or(0, |i| i + 1);
        keys.extend(
            before[start..]
                .split('.')
                .map(|k| k.trim_matches(['"', '\'']))
                .filter(|k| !k.is_empty()),
        );
        rest = &rest[eq + 1..];
    }
    keys
}

fn scan(text: &str) -> Vec<Line<'_>> {
    let mut table = String::new();
    let mut lines = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let keys = if line.starts_with('[') {
            let path = line
                .trim_start_matches('[')
                .split(']')
                .next()
                .unwrap_or("")
                .trim();
            table = path.to_owned();
            path.split('.')
                .map(|k| k.trim().trim_matches(['"', '\'']))
                .collect()
        } else {
            key_names(line)
        };
        lines.push(Line {
            number: i + 1,
            table: table.clone(),
            keys,
        });
    }
    lines
}

fn reject(line: Option<usize>, reason: impl Into<String>) -> Rejection {
    Rejection {
        line,
        reason: reason.into(),
    }
}

const NO_PASSWORD: &str = "a shared catalog must not contain a password";
const NO_COMMAND: &str = "a shared catalog must not define a `command` credential source (it would run a program \
     on every computer that loads the catalog)";
const NO_LAUNCHER: &str = "a shared catalog must not define a launcher";
const NO_PROXY_USER: &str = "a proxy in a shared catalog must not carry a user name; define the proxy in your own \
     config instead";

/// Parses and vets catalog text. Nothing of a refused catalog is used.
pub fn parse(text: &str) -> Result<Catalog, Rejection> {
    let lines = scan(text);
    // The forbidden things first, by name, so the message says what is wrong
    // rather than "unknown field". The structural checks below do not depend
    // on this scan; it supplies line numbers.
    for l in &lines {
        if let Some(key) = l.keys.iter().find(|k| looks_like_secret(k)) {
            return Err(reject(Some(l.number), format!("{NO_PASSWORD} ({key:?})")));
        }
        if l.keys.iter().any(|k| k.to_lowercase().contains("launcher")) {
            return Err(reject(Some(l.number), NO_LAUNCHER));
        }
    }
    let line_where =
        |wanted: &dyn Fn(&Line) -> bool| lines.iter().find(|l| wanted(l)).map(|l| l.number);

    let file: CatalogFile = toml::from_str(text).map_err(|e| {
        let line = e
            .span()
            .map(|span| text[..span.start.min(text.len())].matches('\n').count() + 1);
        reject(line, e.message().to_owned())
    })?;
    match file.version {
        None | Some(1) | Some(CONFIG_VERSION) => {}
        Some(other) => {
            return Err(reject(
                line_where(&|l| l.table.is_empty() && l.keys.first() == Some(&"version")),
                format!(
                    "catalog version {other} is not supported by this bmcview (it reads up to {CONFIG_VERSION})"
                ),
            ));
        }
    }
    if file
        .profiles
        .iter()
        .any(|p| matches!(p.source, Source::Command { .. }))
    {
        let line = line_where(&|l| {
            l.table.starts_with("profile") && l.keys.iter().any(|k| *k == "command" || *k == "argv")
        });
        return Err(reject(line, NO_COMMAND));
    }
    if file.proxies.iter().any(|p| !p.username.is_empty()) {
        let line = line_where(&|l| l.table.starts_with("proxy") && l.keys.contains(&"username"));
        return Err(reject(line, NO_PROXY_USER));
    }
    // The same rules as for a personal file, except that a BMC may name a
    // profile or proxy that only exists in the reader's own config.
    let as_config = Config {
        bmcs: file.bmcs,
        profiles: file.profiles,
        proxies: file.proxies,
        ..Config::default()
    };
    as_config.check_entries().map_err(|e| reject(None, e))?;
    for b in &as_config.bmcs {
        b.validate_entry()
            .map_err(|e| reject(None, format!("BMC {:?}: {e}", b.title())))?;
    }
    Ok(Catalog {
        bmcs: as_config.bmcs,
        profiles: as_config.profiles,
        proxies: as_config.proxies,
    })
}

/// Reads and vets a catalog file. The file is opened for reading only.
pub fn load(path: &Path) -> Result<Catalog, CatalogError> {
    let text = std::fs::read_to_string(path).map_err(|source| CatalogError::Read {
        path: path.display().to_string(),
        source,
    })?;
    parse(&text).map_err(|rejection| CatalogError::Rejected {
        path: path.display().to_string(),
        rejection,
    })
}

/// The personal config with a catalog underneath: what the list shows.
///
/// This is a view. Changes go to the personal [`Config`], which is what gets
/// saved; a shared entry is edited by saving a personal entry with its id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Merged {
    view: Config,
    shared_bmcs: HashSet<String>,
    shared_profiles: HashSet<String>,
    shared_proxies: HashSet<String>,
    /// Problems that do not stop the catalog from being used (a shared BMC
    /// naming a profile nobody defines).
    pub warnings: Vec<String>,
}

impl Merged {
    /// Personal entries first, then the catalog entries they do not hide.
    pub fn bmcs(&self) -> &[Bmc] {
        &self.view.bmcs
    }

    /// For lookups (`profile`, `proxy`, credential resolution). Never save
    /// this: it contains the catalog's entries.
    pub fn as_config(&self) -> &Config {
        &self.view
    }

    /// True for an entry that comes from the catalog (read-only).
    pub fn is_shared(&self, bmc_id: &str) -> bool {
        self.shared_bmcs.contains(bmc_id)
    }

    pub fn is_shared_profile(&self, name: &str) -> bool {
        self.shared_profiles.contains(name)
    }

    pub fn is_shared_proxy(&self, name: &str) -> bool {
        self.shared_proxies.contains(name)
    }
}

/// Lays `catalog` under `personal`. Neither is changed.
pub fn merge(personal: &Config, catalog: &Catalog) -> Merged {
    let mut view = personal.clone();
    let mut merged_names = (HashSet::new(), HashSet::new(), HashSet::new());
    for p in &catalog.profiles {
        if personal.profile(&p.name).is_none() {
            merged_names.1.insert(p.name.clone());
            view.profiles.push(p.clone());
        }
    }
    for p in &catalog.proxies {
        if personal.proxy(&p.name).is_none() {
            merged_names.2.insert(p.name.clone());
            view.proxies.push(p.clone());
        }
    }
    let mut warnings = Vec::new();
    for b in &catalog.bmcs {
        if personal.get(&b.id).is_some() {
            continue;
        }
        if let Some(name) = &b.profile
            && view.profile(name).is_none()
        {
            warnings.push(format!(
                "Shared BMC {:?} names the profile {name:?}, which neither the catalog nor your config defines.",
                b.title()
            ));
        }
        if let Some(name) = &b.proxy
            && name != crate::config::DIRECT
            && view.proxy(name).is_none()
        {
            warnings.push(format!(
                "Shared BMC {:?} names the proxy {name:?}, which neither the catalog nor your config defines.",
                b.title()
            ));
        }
        merged_names.0.insert(b.id.clone());
        view.bmcs.push(b.clone());
    }
    Merged {
        view,
        shared_bmcs: merged_names.0,
        shared_profiles: merged_names.1,
        shared_proxies: merged_names.2,
        warnings,
    }
}
