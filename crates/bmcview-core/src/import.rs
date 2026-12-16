//! Import and export of BMC entries as CSV or JSON.
//!
//! An import is a two-step affair: [`preview_csv`] / [`preview_json`] read a
//! file and say what would be added and which rows are wrong, without
//! changing anything; [`apply`] then adds the good rows. A file that has
//! anything looking like a password column is refused as a whole: bmcview
//! keeps no password in a file, and silently dropping the column would leave
//! the user thinking it was imported. Exports never contain a secret, because
//! the entries do not hold one.

use std::collections::{HashMap, HashSet};

use serde_json::{Map, Value};

use crate::config::{Bmc, Config, ConfigError};
use crate::csvio;
use crate::inventory::InfoRecord;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ImportError {
    /// Nothing is imported from such a file.
    #[error(
        "line {line}: {column:?} looks like a password. bmcview does not import passwords; \
         remove it from the file and enter passwords in bmcview (they go to the system keychain)"
    )]
    Secret { line: usize, column: String },
    #[error("line {line}: {message}")]
    Syntax { line: usize, message: String },
    #[error("the file has no {0:?} column, which holds the BMC address")]
    NoHostColumn(String),
    #[error("the file is empty")]
    Empty,
}

/// True for a column or key name that suggests a secret: it contains
/// `password`, `passwd`, `passphrase`, `secret` or `pwd`, is or ends in
/// `pass`, or has `pass` as a word. Letter case is ignored. This errs on the
/// side of refusing (a column named "Bypass" is refused too).
pub fn looks_like_secret(name: &str) -> bool {
    let n = name.trim().to_lowercase();
    ["password", "passwd", "passphrase", "secret", "pwd"]
        .iter()
        .any(|w| n.contains(w))
        || n.ends_with("pass")
        || n.split(|c: char| !c.is_ascii_alphanumeric())
            .any(|word| word == "pass")
}

/// Which column of a CSV file feeds which field. Header names are compared
/// without regard to letter case or outer spaces. `None` = not imported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapping {
    pub name: Option<String>,
    /// Required.
    pub host: String,
    pub port: Option<String>,
    pub driver: Option<String>,
    pub username: Option<String>,
    pub profile: Option<String>,
    /// One cell, tags separated by `,` or `;`.
    pub tags: Option<String>,
    pub site: Option<String>,
    pub rack: Option<String>,
    pub unit: Option<String>,
    pub notes: Option<String>,
    pub asset_tag: Option<String>,
    /// Cut a `/24`-style prefix length off the host (inventory tools export
    /// addresses that way).
    pub host_has_prefix_length: bool,
}

/// The column names of bmcview's own format, in export order.
pub const COLUMNS: [&str; 12] = [
    "name",
    "host",
    "port",
    "driver",
    "username",
    "profile",
    "tags",
    "site",
    "rack",
    "unit",
    "notes",
    "asset_tag",
];

impl Mapping {
    /// bmcview's own format: the columns of [`COLUMNS`].
    pub fn standard() -> Self {
        let some = |s: &str| Some(s.to_owned());
        Self {
            name: some("name"),
            host: "host".into(),
            port: some("port"),
            driver: some("driver"),
            username: some("username"),
            profile: some("profile"),
            tags: some("tags"),
            site: some("site"),
            rack: some("rack"),
            unit: some("unit"),
            notes: some("notes"),
            asset_tag: some("asset_tag"),
            host_has_prefix_length: false,
        }
    }

    /// A NetBox device export (CSV, default English headers): the BMC address
    /// is the device's out-of-band IP.
    pub fn netbox() -> Self {
        let some = |s: &str| Some(s.to_owned());
        Self {
            name: some("Name"),
            host: "OOB IP".into(),
            port: None,
            driver: None,
            username: None,
            profile: None,
            tags: some("Tags"),
            site: some("Site"),
            rack: some("Rack"),
            unit: some("Position"),
            notes: some("Description"),
            asset_tag: some("Asset tag"),
            host_has_prefix_length: true,
        }
    }
}

/// A row that cannot be imported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowError {
    /// Line in the file (1-based) where the row starts.
    pub line: usize,
    pub message: String,
}

/// A row that can be imported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub line: usize,
    /// The entry as it would be added (with a fresh id).
    pub bmc: Bmc,
}

/// What an import would do. Making one changes nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Preview {
    pub rows: Vec<Row>,
    pub errors: Vec<RowError>,
}

/// The fields of one row before checking, as text.
#[derive(Default)]
struct Raw {
    name: String,
    host: String,
    port: String,
    driver: String,
    username: String,
    profile: String,
    tags: Vec<String>,
    site: String,
    rack: String,
    unit: String,
    notes: String,
    asset_tag: String,
}

fn endpoint(host: &str, port: Option<u16>) -> (String, Option<u16>) {
    (host.to_lowercase(), port)
}

/// Checks rows against the config and against each other.
struct Checker<'a> {
    config: &'a Config,
    seen: HashMap<(String, Option<u16>), usize>,
    existing: HashSet<(String, Option<u16>)>,
    preview: Preview,
}

impl<'a> Checker<'a> {
    fn new(config: &'a Config) -> Self {
        Self {
            config,
            seen: HashMap::new(),
            existing: config
                .bmcs
                .iter()
                .map(|b| endpoint(&b.host, b.port))
                .collect(),
            preview: Preview::default(),
        }
    }

    fn reject(&mut self, line: usize, message: impl Into<String>) {
        self.preview.errors.push(RowError {
            line,
            message: message.into(),
        });
    }

    fn row(&mut self, line: usize, raw: Raw) {
        match self.check(line, raw) {
            Ok(bmc) => self.preview.rows.push(Row { line, bmc }),
            Err(message) => self.reject(line, message),
        }
    }

    fn check(&mut self, line: usize, raw: Raw) -> Result<Bmc, String> {
        let host = raw.host.trim();
        if host.is_empty() {
            return Err("no host".into());
        }
        let port = match raw.port.trim() {
            "" => None,
            p => Some(
                p.parse::<u16>()
                    .ok()
                    .filter(|p| *p != 0)
                    .ok_or_else(|| format!("{p:?} is not a port number"))?,
            ),
        };
        let mut bmc = Bmc::new(&raw.name, host, raw.driver.trim(), &raw.username);
        bmc.port = port;
        bmc.tags = raw.tags;
        bmc.site = raw.site.trim().to_owned();
        bmc.rack = raw.rack.trim().to_owned();
        bmc.unit = raw.unit.trim().to_owned();
        bmc.notes = raw.notes.trim().to_owned();
        bmc.asset_tag = raw.asset_tag.trim().to_owned();
        let profile = raw.profile.trim();
        if !profile.is_empty() {
            if self.config.profile(profile).is_none() {
                return Err(format!(
                    "the profile {profile:?} does not exist; create it first"
                ));
            }
            bmc.profile = Some(profile.to_owned());
        }
        bmc.validate_entry().map_err(|e| e.to_string())?;
        let key = endpoint(&bmc.host, bmc.port);
        if self.existing.contains(&key) {
            return Err(format!("{} is already in bmcview", bmc.host));
        }
        if let Some(first) = self.seen.get(&key) {
            return Err(format!("same address as line {first}"));
        }
        self.seen.insert(key, line);
        Ok(bmc)
    }
}

fn split_tags(cell: &str) -> Vec<String> {
    cell.split([',', ';'])
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The column names of a CSV file (its first line), trimmed, for a mapping
/// step. Refuses a file with a secret column, as [`preview_csv`] does.
pub fn csv_columns(text: &str) -> Result<Vec<String>, ImportError> {
    let records =
        csvio::parse(text).map_err(|(line, message)| ImportError::Syntax { line, message })?;
    let Some(header) = records.first() else {
        return Err(ImportError::Empty);
    };
    if let Some(column) = header.fields.iter().find(|h| looks_like_secret(h)) {
        return Err(ImportError::Secret {
            line: header.line,
            column: column.trim().to_owned(),
        });
    }
    Ok(header.fields.iter().map(|h| h.trim().to_owned()).collect())
}

/// Reads a CSV file (separator `,`, `;` or tab; first line = header).
pub fn preview_csv(text: &str, mapping: &Mapping, config: &Config) -> Result<Preview, ImportError> {
    let records =
        csvio::parse(text).map_err(|(line, message)| ImportError::Syntax { line, message })?;
    let Some((header, rows)) = records.split_first() else {
        return Err(ImportError::Empty);
    };
    // Every column counts, mapped or not: an ignored password column is
    // still a password in a file the user thinks was imported.
    if let Some(column) = header.fields.iter().find(|h| looks_like_secret(h)) {
        return Err(ImportError::Secret {
            line: header.line,
            column: column.trim().to_owned(),
        });
    }
    let find = |wanted: &str| {
        header
            .fields
            .iter()
            .position(|h| h.trim().eq_ignore_ascii_case(wanted.trim()))
    };
    let col = |wanted: &Option<String>| wanted.as_deref().and_then(find);
    let host =
        find(&mapping.host).ok_or_else(|| ImportError::NoHostColumn(mapping.host.clone()))?;
    let columns = [
        col(&mapping.name),
        col(&mapping.port),
        col(&mapping.driver),
        col(&mapping.username),
        col(&mapping.profile),
        col(&mapping.tags),
        col(&mapping.site),
        col(&mapping.rack),
        col(&mapping.unit),
        col(&mapping.notes),
        col(&mapping.asset_tag),
    ];
    let mut checker = Checker::new(config);
    for record in rows {
        if record.fields.len() > header.fields.len() {
            checker.reject(
                record.line,
                format!(
                    "{} fields, but the header has {}",
                    record.fields.len(),
                    header.fields.len()
                ),
            );
            continue;
        }
        let cell = |i: Option<usize>| {
            i.and_then(|i| record.fields.get(i))
                .map(String::as_str)
                .unwrap_or("")
        };
        let mut host_text = cell(Some(host)).trim();
        if mapping.host_has_prefix_length
            && let Some((address, length)) = host_text.rsplit_once('/')
            && !length.is_empty()
            && length.bytes().all(|c| c.is_ascii_digit())
        {
            host_text = address;
        }
        let [
            name,
            port,
            driver,
            username,
            profile,
            tags,
            site,
            rack,
            unit,
            notes,
            asset_tag,
        ] = columns.map(cell);
        checker.row(
            record.line,
            Raw {
                name: name.to_owned(),
                host: host_text.to_owned(),
                port: port.to_owned(),
                driver: driver.to_owned(),
                username: username.to_owned(),
                profile: profile.to_owned(),
                tags: split_tags(tags),
                site: site.to_owned(),
                rack: rack.to_owned(),
                unit: unit.to_owned(),
                notes: notes.to_owned(),
                asset_tag: asset_tag.to_owned(),
            },
        );
    }
    Ok(checker.preview)
}

/// The line each element of the top-level array starts on.
fn element_lines(text: &str) -> Vec<usize> {
    let mut lines = Vec::new();
    let (mut line, mut depth) = (1usize, 0usize);
    let (mut in_string, mut escaped, mut in_element) = (false, false, false);
    for c in text.chars() {
        if c == '\n' {
            line += 1;
        }
        if in_string {
            match c {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => in_string = false,
                _ => {}
            }
            continue;
        }
        if depth == 1 && !in_element && !c.is_whitespace() && !matches!(c, ',' | ']') {
            lines.push(line);
            in_element = true;
        }
        match c {
            '"' => in_string = true,
            '[' | '{' => depth += 1,
            ']' | '}' => depth = depth.saturating_sub(1),
            ',' if depth == 1 => in_element = false,
            _ => {}
        }
    }
    lines
}

/// The first key anywhere inside `value` that looks like a secret.
fn secret_key(value: &Value) -> Option<&str> {
    match value {
        Value::Object(map) => map.iter().find_map(|(k, v)| {
            if looks_like_secret(k) {
                Some(k.as_str())
            } else {
                secret_key(v)
            }
        }),
        Value::Array(items) => items.iter().find_map(secret_key),
        _ => None,
    }
}

/// Reads a JSON file: an array of objects with the keys of [`COLUMNS`]
/// (`tags` as an array of strings or as one string, `port` as a number or a
/// string). Keys bmcview does not know are ignored, unless they look like a
/// password.
pub fn preview_json(text: &str, config: &Config) -> Result<Preview, ImportError> {
    let value: Value = serde_json::from_str(text).map_err(|e| ImportError::Syntax {
        line: e.line(),
        message: e.to_string(),
    })?;
    let Value::Array(items) = value else {
        return Err(ImportError::Syntax {
            line: 1,
            message: "expected a list of entries: [ { \"host\": ... }, ... ]".into(),
        });
    };
    let lines = element_lines(text);
    let line_of = |i: usize| lines.get(i).copied().unwrap_or(1);
    for (i, item) in items.iter().enumerate() {
        if let Some(key) = secret_key(item) {
            return Err(ImportError::Secret {
                line: line_of(i),
                column: key.to_owned(),
            });
        }
    }
    let mut checker = Checker::new(config);
    for (i, item) in items.iter().enumerate() {
        let line = line_of(i);
        let Value::Object(map) = item else {
            checker.reject(line, "not an object");
            continue;
        };
        match raw_from_json(map) {
            Ok(raw) => checker.row(line, raw),
            Err(message) => checker.reject(line, message),
        }
    }
    Ok(checker.preview)
}

fn raw_from_json(map: &Map<String, Value>) -> Result<Raw, String> {
    let text = |key: &str| -> Result<String, String> {
        match map.get(key) {
            None | Some(Value::Null) => Ok(String::new()),
            Some(Value::String(s)) => Ok(s.clone()),
            Some(Value::Number(n)) => Ok(n.to_string()),
            Some(_) => Err(format!("{key:?} must be text")),
        }
    };
    let tags = match map.get("tags") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(s)) => split_tags(s),
        Some(Value::Array(items)) => items
            .iter()
            .map(|t| match t {
                Value::String(s) => Ok(s.clone()),
                _ => Err("\"tags\" must be a list of text".to_owned()),
            })
            .collect::<Result<_, _>>()?,
        Some(_) => return Err("\"tags\" must be a list of text".into()),
    };
    Ok(Raw {
        name: text("name")?,
        host: text("host")?,
        port: text("port")?,
        driver: text("driver")?,
        username: text("username")?,
        profile: text("profile")?,
        tags,
        site: text("site")?,
        rack: text("rack")?,
        unit: text("unit")?,
        notes: text("notes")?,
        asset_tag: text("asset_tag")?,
    })
}

/// Adds the importable rows of a preview to `config` (in memory; the caller
/// saves). All or nothing: on an error `config` is as it was. Returns the
/// number of entries added.
pub fn apply(preview: &Preview, config: &mut Config) -> Result<usize, ConfigError> {
    let mut next = config.clone();
    for row in &preview.rows {
        next.upsert_without_driver(row.bmc.clone())?;
    }
    *config = next;
    Ok(preview.rows.len())
}

fn port_text(bmc: &Bmc) -> String {
    bmc.port.map(|p| p.to_string()).unwrap_or_default()
}

/// The entries in bmcview's own CSV format ([`COLUMNS`]). Ids, favourites and
/// per-user settings are left out; there is no secret to leave out.
pub fn export_csv<'a>(bmcs: impl IntoIterator<Item = &'a Bmc>) -> String {
    let mut out = String::new();
    csvio::write_row(&mut out, &COLUMNS);
    for b in bmcs {
        let port = port_text(b);
        let tags = b.tags.join(";");
        csvio::write_row(
            &mut out,
            &[
                b.name.as_str(),
                b.host.as_str(),
                port.as_str(),
                b.driver.as_str(),
                b.username.as_str(),
                b.profile.as_deref().unwrap_or(""),
                tags.as_str(),
                b.site.as_str(),
                b.rack.as_str(),
                b.unit.as_str(),
                b.notes.as_str(),
                b.asset_tag.as_str(),
            ],
        );
    }
    out
}

/// The entries as a JSON array with the keys of [`COLUMNS`]; empty fields are
/// left out.
pub fn export_json<'a>(bmcs: impl IntoIterator<Item = &'a Bmc>) -> String {
    let items: Vec<Value> = bmcs
        .into_iter()
        .map(|b| {
            let mut map = Map::new();
            let mut put = |key: &str, value: &str| {
                if !value.is_empty() {
                    map.insert(key.to_owned(), Value::from(value));
                }
            };
            put("name", &b.name);
            put("host", &b.host);
            put("driver", &b.driver);
            put("username", &b.username);
            put("profile", b.profile.as_deref().unwrap_or(""));
            put("site", &b.site);
            put("rack", &b.rack);
            put("unit", &b.unit);
            put("notes", &b.notes);
            put("asset_tag", &b.asset_tag);
            if let Some(port) = b.port {
                map.insert("port".into(), Value::from(port));
            }
            if !b.tags.is_empty() {
                map.insert("tags".into(), Value::from(b.tags.clone()));
            }
            Value::Object(map)
        })
        .collect();
    serde_json::to_string_pretty(&items).unwrap_or_else(|_| "[]".to_owned())
}

/// The columns of [`export_inventory_csv`].
pub const INVENTORY_COLUMNS: [&str; 23] = [
    "name",
    "host",
    "port",
    "driver",
    "username",
    "tags",
    "site",
    "rack",
    "unit",
    "asset_tag",
    "notes",
    "manufacturer",
    "model",
    "serial",
    "board_serial",
    "chassis_serial",
    "reported_asset_tag",
    "hostname",
    "bmc_mac",
    "nic_macs",
    "bios_version",
    "bmc_firmware",
    "as_of",
];

/// The inventory table: every entry with what its BMC last reported (empty
/// where nothing is cached). `as_of` says how old those facts are.
pub fn export_inventory_csv<'a>(
    bmcs: impl IntoIterator<Item = &'a Bmc>,
    info: &HashMap<String, InfoRecord>,
) -> String {
    let mut out = String::new();
    csvio::write_row(&mut out, &INVENTORY_COLUMNS);
    let empty = InfoRecord::default();
    for b in bmcs {
        let r = info.get(&b.id).unwrap_or(&empty);
        let port = port_text(b);
        let tags = b.tags.join(";");
        let nics = r.nic_macs.join(";");
        csvio::write_row(
            &mut out,
            &[
                b.name.as_str(),
                b.host.as_str(),
                port.as_str(),
                b.driver.as_str(),
                b.username.as_str(),
                tags.as_str(),
                b.site.as_str(),
                b.rack.as_str(),
                b.unit.as_str(),
                b.asset_tag.as_str(),
                b.notes.as_str(),
                r.manufacturer.as_deref().unwrap_or(""),
                r.model.as_deref().unwrap_or(""),
                r.serial.as_deref().unwrap_or(""),
                r.board_serial.as_deref().unwrap_or(""),
                r.chassis_serial.as_deref().unwrap_or(""),
                r.asset_tag.as_deref().unwrap_or(""),
                r.hostname.as_deref().unwrap_or(""),
                r.bmc_mac.as_deref().unwrap_or(""),
                nics.as_str(),
                r.bios_version.as_deref().unwrap_or(""),
                r.bmc_firmware.as_deref().unwrap_or(""),
                r.as_of.as_str(),
            ],
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn column_names_of_a_file() {
        assert_eq!(
            csv_columns("Name; OOB IP ;\"Asset tag\"\nA;10.0.0.1/24;x\n").unwrap(),
            ["Name", "OOB IP", "Asset tag"]
        );
        assert!(matches!(csv_columns(""), Err(ImportError::Empty)));
        assert!(matches!(
            csv_columns("name,host,Password\n"),
            Err(ImportError::Secret { line: 1, column }) if column == "Password"
        ));
    }

    #[test]
    fn secret_like_names() {
        for yes in [
            "password",
            "Password",
            "BMC Password",
            "passwd",
            "ipmi_pwd",
            "PWD",
            "secret",
            "Secret key",
            "pass",
            "Pass",
            "bmc pass",
            "bmc_pass",
            "userPass",
            "passphrase",
        ] {
            assert!(looks_like_secret(yes), "{yes}");
        }
        for no in [
            "name",
            "host",
            "Position",
            "Asset tag",
            "passive cooling",
            "Description",
        ] {
            assert!(!looks_like_secret(no), "{no}");
        }
    }

    #[test]
    fn json_element_lines() {
        let text = "[\n  {\"a\": \"x]\\\"{\"},\n\n  {\n   \"b\": [1,\n 2]},\n  3, {}\n]";
        assert_eq!(element_lines(text), vec![2, 4, 7, 7]);
    }
}
