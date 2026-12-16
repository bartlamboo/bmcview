//! What is known about each machine, and finding a machine in it.
//!
//! The last system information a BMC reported is kept per BMC id in the
//! cache directory, with the moment it was read ("as of"). The search runs
//! over the saved entries plus that cache; it never contacts a BMC.

use std::cmp::Ordering;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use bmcview_driver_api::SystemInfo;
use serde::{Deserialize, Serialize};

use crate::config::{Bmc, SavedFilter, id_is_safe};
use crate::paths::write_atomic;
use crate::timefmt;

#[derive(Debug, thiserror::Error)]
pub enum InventoryError {
    #[error("{0:?} is not usable as a BMC id")]
    BadId(String),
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
    #[error("{path} is not a valid inventory record: {message}")]
    Parse { path: String, message: String },
}

/// The last-known facts about one machine. Power state is left out on
/// purpose: it is stale the moment it is stored.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct InfoRecord {
    /// When the BMC was asked: UTC, RFC 3339.
    pub as_of: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manufacturer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_serial: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chassis_serial: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_tag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bmc_mac: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nic_macs: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bios_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bmc_firmware: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
    /// Where the data came from (`SystemInfo::source`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
}

impl InfoRecord {
    /// A record of `info` as read at `at`.
    pub fn at(info: &SystemInfo, at: SystemTime) -> Self {
        Self {
            as_of: timefmt::to_rfc3339(at),
            manufacturer: info.manufacturer.clone(),
            model: info.model.clone(),
            serial: info.serial.clone(),
            board_serial: info.board_serial.clone(),
            chassis_serial: info.chassis_serial.clone(),
            asset_tag: info.asset_tag.clone(),
            hostname: info.hostname.clone(),
            bmc_mac: info.bmc_mac.clone(),
            nic_macs: info.nic_macs.clone(),
            bios_version: info.bios_version.clone(),
            bmc_firmware: info.bmc_firmware.clone(),
            variant: info.variant.clone(),
            source: info.source.to_owned(),
        }
    }

    /// The moment of `as_of`, if it can be read.
    pub fn as_of_time(&self) -> Option<SystemTime> {
        timefmt::from_rfc3339(&self.as_of)
    }
}

/// A record of `info` as read just now.
impl From<&SystemInfo> for InfoRecord {
    fn from(info: &SystemInfo) -> Self {
        Self::at(info, SystemTime::now())
    }
}

/// The cache on disk: one small JSON file per BMC id.
#[derive(Debug, Clone)]
pub struct InfoCache {
    dir: PathBuf,
}

impl InfoCache {
    /// `dir` is `Paths::inventory_dir()`. It is created on first save.
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_owned(),
        }
    }

    fn file(&self, bmc_id: &str) -> Result<PathBuf, InventoryError> {
        if !id_is_safe(bmc_id) {
            return Err(InventoryError::BadId(bmc_id.to_owned()));
        }
        Ok(self.dir.join(format!("{bmc_id}.json")))
    }

    /// The record of one BMC; `None` when nothing was ever stored.
    pub fn load(&self, bmc_id: &str) -> Result<Option<InfoRecord>, InventoryError> {
        let path = self.file(bmc_id)?;
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(InventoryError::Read {
                    path: path.display().to_string(),
                    source,
                });
            }
        };
        serde_json::from_str(&text)
            .map(Some)
            .map_err(|e| InventoryError::Parse {
                path: path.display().to_string(),
                message: e.to_string(),
            })
    }

    pub fn save(&self, bmc_id: &str, record: &InfoRecord) -> Result<(), InventoryError> {
        let path = self.file(bmc_id)?;
        let text = serde_json::to_string_pretty(record).map_err(|e| InventoryError::Parse {
            path: path.display().to_string(),
            message: e.to_string(),
        })?;
        write_atomic(&path, text.as_bytes()).map_err(|source| InventoryError::Write {
            path: path.display().to_string(),
            source,
        })
    }

    /// Removing a missing record is not an error.
    pub fn remove(&self, bmc_id: &str) -> Result<(), InventoryError> {
        let path = self.file(bmc_id)?;
        match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(InventoryError::Write {
                path: path.display().to_string(),
                source,
            }),
        }
    }

    /// Every readable record, by BMC id, plus the files that could not be
    /// read (a damaged cache file must not hide the rest).
    pub fn load_all(&self) -> (HashMap<String, InfoRecord>, Vec<InventoryError>) {
        let mut records = HashMap::new();
        let mut errors = Vec::new();
        let dir = match std::fs::read_dir(&self.dir) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (records, errors),
            Err(source) => {
                errors.push(InventoryError::Read {
                    path: self.dir.display().to_string(),
                    source,
                });
                return (records, errors);
            }
        };
        for entry in dir.flatten() {
            let name = entry.file_name();
            let Some(id) = name.to_str().and_then(|n| n.strip_suffix(".json")) else {
                continue;
            };
            match self.load(id) {
                Ok(Some(record)) => {
                    records.insert(id.to_owned(), record);
                }
                Ok(None) => {}
                Err(e) => errors.push(e),
            }
        }
        (records, errors)
    }
}

/// Compares two dotted numeric versions ("1.30.2" against "1.4"). A missing
/// trailing part counts as zero. `None` when either side is anything else
/// (letters, a build suffix, empty): better no answer than a wrong one.
pub fn compare_versions(a: &str, b: &str) -> Option<Ordering> {
    fn parts(v: &str) -> Option<Vec<u64>> {
        let v = v.trim();
        if v.is_empty() {
            return None;
        }
        v.split('.')
            .map(|p| {
                if p.is_empty() || !p.bytes().all(|c| c.is_ascii_digit()) {
                    None
                } else {
                    p.parse().ok()
                }
            })
            .collect()
    }
    let (a, b) = (parts(a)?, parts(b)?);
    for i in 0..a.len().max(b.len()) {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        match x.cmp(&y) {
            Ordering::Equal => {}
            other => return Some(other),
        }
    }
    Some(Ordering::Equal)
}

/// "Is this firmware older than `limit`?" `None` = unknown: no version is
/// known, or one of the two is not a plain dotted number.
pub fn firmware_below(version: Option<&str>, limit: &str) -> Option<bool> {
    compare_versions(version?, limit).map(|o| o == Ordering::Less)
}

/// What to look for. Every part that is set must match.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Query {
    /// Words; each must occur somewhere in the entry (any letter case).
    pub text: String,
    /// The entry must carry every one of these tags.
    pub tags: Vec<String>,
    pub site: Option<String>,
    pub rack: Option<String>,
    /// BMC firmware older than this version.
    pub firmware_below: Option<String>,
}

impl Query {
    pub fn text(text: &str) -> Self {
        Self {
            text: text.to_owned(),
            ..Self::default()
        }
    }
}

impl From<&SavedFilter> for Query {
    fn from(f: &SavedFilter) -> Self {
        Self {
            text: f.text.clone(),
            tags: f.tags.clone(),
            site: f.site.clone(),
            rack: f.rack.clone(),
            firmware_below: f.firmware_below.clone(),
        }
    }
}

/// The outcome of a search, as BMC ids in the order of the index.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Found {
    pub matches: Vec<String>,
    /// Entries that pass every other part of the query but whose firmware
    /// version cannot be compared with `firmware_below`. They are neither a
    /// match nor a miss; show them apart.
    pub unknown: Vec<String>,
}

struct Indexed {
    id: String,
    /// All searchable text, lower case, one field per line.
    text: String,
    /// The MAC addresses as bare lower-case hex, one per line.
    macs: String,
    tags: Vec<String>,
    site: String,
    rack: String,
    firmware: Option<String>,
}

/// A prepared search over a set of entries. Build it once per change of the
/// list; searching it does not allocate per entry.
pub struct Index {
    entries: Vec<Indexed>,
}

fn bare_hex(s: &str) -> String {
    s.chars()
        .filter(|c| !matches!(c, ':' | '-' | '.'))
        .flat_map(char::to_lowercase)
        .collect()
}

impl Index {
    /// `info` maps BMC id to its cached record (see [`InfoCache::load_all`]).
    pub fn build<'a>(
        bmcs: impl IntoIterator<Item = &'a Bmc>,
        info: &HashMap<String, InfoRecord>,
    ) -> Self {
        let entries = bmcs
            .into_iter()
            .map(|bmc| {
                let record = info.get(&bmc.id);
                let mut text = String::new();
                let mut macs = String::new();
                let mut add = |field: &str| {
                    if !field.is_empty() {
                        text.push_str(&field.to_lowercase());
                        text.push('\n');
                    }
                };
                add(&bmc.name);
                add(&bmc.host);
                add(&bmc.asset_tag);
                add(&bmc.notes);
                add(&bmc.site);
                add(&bmc.rack);
                for tag in &bmc.tags {
                    add(tag);
                }
                if let Some(r) = record {
                    for field in [
                        &r.manufacturer,
                        &r.model,
                        &r.serial,
                        &r.board_serial,
                        &r.chassis_serial,
                        &r.asset_tag,
                        &r.hostname,
                    ]
                    .into_iter()
                    .flatten()
                    {
                        add(field);
                    }
                    for mac in r.bmc_mac.iter().chain(&r.nic_macs) {
                        add(mac);
                        macs.push_str(&bare_hex(mac));
                        macs.push('\n');
                    }
                }
                Indexed {
                    id: bmc.id.clone(),
                    text,
                    macs,
                    tags: bmc.tags.iter().map(|t| t.to_lowercase()).collect(),
                    site: bmc.site.to_lowercase(),
                    rack: bmc.rack.to_lowercase(),
                    firmware: record.and_then(|r| r.bmc_firmware.clone()),
                }
            })
            .collect();
        Self { entries }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn search(&self, query: &Query) -> Found {
        // A word made of hex digits and MAC separators is also tried against
        // the MAC addresses with the separators removed, so `aa-bb-cc`,
        // `aabb.cc` and a whole `aabbccddeeff` find `AA:BB:CC:...`.
        let words: Vec<(String, Option<String>)> = query
            .text
            .split_whitespace()
            .map(|w| {
                let word = w.to_lowercase();
                let bare = bare_hex(&word);
                // Without separators only a whole address counts, or every
                // number in a query would also be looked up as a MAC part.
                let as_mac = (bare.bytes().all(|c| c.is_ascii_hexdigit())
                    && if bare.len() == word.len() {
                        bare.len() == 12
                    } else {
                        bare.len() >= 4
                    })
                .then_some(bare);
                (word, as_mac)
            })
            .collect();
        let tags: Vec<String> = query.tags.iter().map(|t| t.trim().to_lowercase()).collect();
        let site = query.site.as_ref().map(|s| s.trim().to_lowercase());
        let rack = query.rack.as_ref().map(|s| s.trim().to_lowercase());
        let mut found = Found::default();
        for e in &self.entries {
            if site.as_ref().is_some_and(|s| *s != e.site)
                || rack.as_ref().is_some_and(|r| *r != e.rack)
                || !tags.iter().all(|t| e.tags.contains(t))
            {
                continue;
            }
            let all_words = words.iter().all(|(word, as_mac)| {
                e.text.contains(word.as_str())
                    || as_mac.as_ref().is_some_and(|m| e.macs.contains(m.as_str()))
            });
            if !all_words {
                continue;
            }
            match &query.firmware_below {
                None => found.matches.push(e.id.clone()),
                Some(limit) => match firmware_below(e.firmware.as_deref(), limit) {
                    Some(true) => found.matches.push(e.id.clone()),
                    Some(false) => {}
                    None => found.unknown.push(e.id.clone()),
                },
            }
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        use Ordering::*;
        assert_eq!(compare_versions("1.30", "1.4"), Some(Greater));
        assert_eq!(compare_versions("1.4", "1.30.0"), Some(Less));
        assert_eq!(compare_versions("2", "2.0.0"), Some(Equal));
        assert_eq!(compare_versions(" 12.61.06 ", "12.61.6"), Some(Equal));
        for odd in ["", "1.2b", "v1.2", "1..2", "1.2.", "1.2-rc1", "F15", "1 2"] {
            assert_eq!(compare_versions(odd, "1.0"), None, "{odd:?}");
            assert_eq!(compare_versions("1.0", odd), None, "{odd:?}");
        }
    }

    #[test]
    fn below() {
        assert_eq!(firmware_below(Some("1.9"), "1.10"), Some(true));
        assert_eq!(firmware_below(Some("1.10"), "1.10"), Some(false));
        assert_eq!(firmware_below(Some("1.11"), "1.10"), Some(false));
        assert_eq!(firmware_below(None, "1.10"), None);
        assert_eq!(firmware_below(Some("R22_F15"), "1.10"), None);
        assert_eq!(firmware_below(Some("1.9"), "latest"), None);
    }
}
