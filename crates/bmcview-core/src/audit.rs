//! The local audit log: who did what to which BMC, and how it ended.
//!
//! One JSON object per line, appended to a file next to the config. It is a
//! local record, not tamper-proof. It never holds a secret: pasted text and
//! typed secrets are recorded by length (and the secret's name) only, and
//! the constructors for those events take no free text at all.

use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

use bmcview_driver_api::{Error, ErrorKind};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::config::Bmc;
use crate::csvio;
use crate::timefmt;

#[derive(Debug, thiserror::Error)]
pub enum AuditError {
    #[error("cannot write the audit log {path}: {source}")]
    Write {
        path: String,
        source: std::io::Error,
    },
    #[error("cannot read the audit log {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
}

/// Everything the log can record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    Connect,
    Leave,
    Power,
    BootOverride,
    Indicator,
    Mount,
    Eject,
    SessionEnd,
    BmcReset,
    TypedSecret,
    Paste,
    Repin,
    Scan,
    Import,
    Export,
    PasswordCopy,
    Serial,
    Bulk,
    /// A program of the user's, or the browser, was started for a BMC.
    Launch,
    /// A remote source was asked for the login of a BMC.
    CredentialFetch,
}

impl Action {
    pub const ALL: [Action; 20] = [
        Action::Connect,
        Action::Leave,
        Action::Power,
        Action::BootOverride,
        Action::Indicator,
        Action::Mount,
        Action::Eject,
        Action::SessionEnd,
        Action::BmcReset,
        Action::TypedSecret,
        Action::Paste,
        Action::Repin,
        Action::Scan,
        Action::Import,
        Action::Export,
        Action::PasswordCopy,
        Action::Serial,
        Action::Bulk,
        Action::Launch,
        Action::CredentialFetch,
    ];

    /// The name in the file.
    pub fn name(self) -> &'static str {
        match self {
            Action::Connect => "connect",
            Action::Leave => "leave",
            Action::Power => "power",
            Action::BootOverride => "boot-override",
            Action::Indicator => "indicator",
            Action::Mount => "mount",
            Action::Eject => "eject",
            Action::SessionEnd => "session-end",
            Action::BmcReset => "bmc-reset",
            Action::TypedSecret => "typed-secret",
            Action::Paste => "paste",
            Action::Repin => "repin",
            Action::Scan => "scan",
            Action::Import => "import",
            Action::Export => "export",
            Action::PasswordCopy => "password-copy",
            Action::Serial => "serial",
            Action::Bulk => "bulk",
            Action::Launch => "launch",
            Action::CredentialFetch => "credential-fetch",
        }
    }
}

/// The actions that may carry free parameters. The three that touch a secret
/// (paste, typed secret, password copy) are not in this list; they have their
/// own constructors on [`Event`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Open {
    Connect,
    Leave,
    Power,
    BootOverride,
    Indicator,
    Mount,
    Eject,
    SessionEnd,
    BmcReset,
    Repin,
    Scan,
    Import,
    Export,
    Serial,
    Bulk,
    /// A program of the user's, or the browser, was started for a BMC.
    Launch,
    /// A remote source was asked for the login of a BMC.
    CredentialFetch,
}

impl From<Open> for Action {
    fn from(open: Open) -> Self {
        match open {
            Open::Connect => Action::Connect,
            Open::Leave => Action::Leave,
            Open::Power => Action::Power,
            Open::BootOverride => Action::BootOverride,
            Open::Indicator => Action::Indicator,
            Open::Mount => Action::Mount,
            Open::Eject => Action::Eject,
            Open::SessionEnd => Action::SessionEnd,
            Open::BmcReset => Action::BmcReset,
            Open::Repin => Action::Repin,
            Open::Scan => Action::Scan,
            Open::Import => Action::Import,
            Open::Export => Action::Export,
            Open::Serial => Action::Serial,
            Open::Bulk => Action::Bulk,
            Open::Launch => Action::Launch,
            Open::CredentialFetch => Action::CredentialFetch,
        }
    }
}

/// The BMC an entry is about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BmcRef {
    pub id: String,
    pub name: String,
    pub host: String,
}

impl From<&Bmc> for BmcRef {
    fn from(bmc: &Bmc) -> Self {
        Self {
            id: bmc.id.clone(),
            name: bmc.name.clone(),
            host: bmc.host.clone(),
        }
    }
}

/// One line of the log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// UTC, RFC 3339 with milliseconds.
    pub time: String,
    /// The local operating-system user.
    pub user: String,
    /// `None` for actions that are not about one BMC (scan, import, export).
    pub bmc: Option<BmcRef>,
    pub action: Action,
    pub params: Map<String, Value>,
    /// `ok`, or the name of the `ErrorKind`.
    pub outcome: String,
    /// Technical detail of a failure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl Entry {
    pub fn is_ok(&self) -> bool {
        self.outcome == "ok"
    }
}

struct Draft {
    bmc: Option<BmcRef>,
    action: Action,
    params: Map<String, Value>,
}

/// An event that is ready to be appended.
pub struct Event {
    draft: Draft,
    outcome: &'static str,
    detail: Option<String>,
}

/// An event that still takes parameters. Finish it with an outcome.
pub struct EventBuilder(Draft);

/// An event about a secret: its parameters are fixed by the constructor and
/// nothing can be added. Finish it with an outcome.
pub struct SealedBuilder(Draft);

impl Event {
    /// Starts an event for any action that does not touch a secret.
    pub fn of(action: Open, bmc: Option<&Bmc>) -> EventBuilder {
        EventBuilder(Draft {
            bmc: bmc.map(BmcRef::from),
            action: action.into(),
            params: Map::new(),
        })
    }

    /// Text was pasted into a console. Only its length is recorded.
    pub fn paste(bmc: &Bmc, length: usize) -> SealedBuilder {
        let mut params = Map::new();
        params.insert("length".into(), Value::from(length));
        SealedBuilder(Draft {
            bmc: Some(bmc.into()),
            action: Action::Paste,
            params,
        })
    }

    /// A stored secret was typed into a console. Its name (the label of the
    /// keychain entry, never its value) and its length are recorded.
    pub fn typed_secret(bmc: &Bmc, secret_name: &str, length: usize) -> SealedBuilder {
        let mut params = Map::new();
        params.insert("secret".into(), Value::from(secret_name));
        params.insert("length".into(), Value::from(length));
        SealedBuilder(Draft {
            bmc: Some(bmc.into()),
            action: Action::TypedSecret,
            params,
        })
    }

    /// The BMC's password was copied to the clipboard.
    pub fn password_copy(bmc: &Bmc) -> SealedBuilder {
        SealedBuilder(Draft {
            bmc: Some(bmc.into()),
            action: Action::PasswordCopy,
            params: Map::new(),
        })
    }

    pub fn action(&self) -> Action {
        self.draft.action
    }
}

impl EventBuilder {
    /// Adds a parameter. Never pass a secret or text a user typed into a
    /// console.
    pub fn param(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.0.params.insert(key.to_owned(), value.into());
        self
    }

    pub fn ok(self) -> Event {
        Event {
            draft: self.0,
            outcome: "ok",
            detail: None,
        }
    }

    pub fn failed(self, error: &Error) -> Event {
        self.failed_with(error.kind, &error.detail)
    }

    /// A failure that did not come from a driver (a local file, a refused
    /// import).
    pub fn failed_with(self, kind: ErrorKind, detail: &str) -> Event {
        Event {
            draft: self.0,
            outcome: kind.name(),
            detail: Some(detail.to_owned()),
        }
    }

    pub fn result<T>(self, result: &Result<T, Error>) -> Event {
        match result {
            Ok(_) => self.ok(),
            Err(e) => self.failed(e),
        }
    }
}

impl SealedBuilder {
    pub fn ok(self) -> Event {
        Event {
            draft: self.0,
            outcome: "ok",
            detail: None,
        }
    }

    /// Records the kind only: no free text enters a sealed event.
    pub fn failed(self, kind: ErrorKind) -> Event {
        Event {
            draft: self.0,
            outcome: kind.name(),
            detail: None,
        }
    }

    pub fn result<T>(self, result: &Result<T, Error>) -> Event {
        match result {
            Ok(_) => self.ok(),
            Err(e) => self.failed(e.kind),
        }
    }
}

/// Which entries to read. Unset parts match everything.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    /// At or after this moment.
    pub from: Option<SystemTime>,
    /// Before this moment.
    pub until: Option<SystemTime>,
    pub bmc_id: Option<String>,
    pub action: Option<Action>,
}

impl Filter {
    fn matches(&self, entry: &Entry) -> bool {
        if let Some(action) = self.action
            && entry.action != action
        {
            return false;
        }
        if let Some(id) = &self.bmc_id
            && entry.bmc.as_ref().map(|b| &b.id) != Some(id)
        {
            return false;
        }
        if self.from.is_none() && self.until.is_none() {
            return true;
        }
        // An entry whose time cannot be read is in no time range.
        let Some(time) = timefmt::from_rfc3339(&entry.time) else {
            return false;
        };
        self.from.is_none_or(|from| time >= from) && self.until.is_none_or(|until| time < until)
    }
}

/// What a read found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Entries {
    /// In file order (oldest first).
    pub entries: Vec<Entry>,
    /// Line numbers that are not valid entries (a write cut off by a crash,
    /// or a hand edit). Shown to the user, never hidden.
    pub unreadable_lines: Vec<usize>,
}

/// The name of the operating-system user running bmcview.
pub fn os_user() -> String {
    ["USER", "LOGNAME", "USERNAME"]
        .iter()
        .find_map(|v| std::env::var(v).ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "unknown".to_owned())
}

/// The audit log file. Appends only; nothing here rewrites or truncates it.
pub struct AuditLog {
    path: PathBuf,
    user: String,
    write: Mutex<()>,
}

impl AuditLog {
    /// `path` is `Paths::audit_file()`. The file is created on first append.
    pub fn new(path: &Path) -> Self {
        Self::with_user(path, &os_user())
    }

    pub fn with_user(path: &Path, user: &str) -> Self {
        Self {
            path: path.to_owned(),
            user: user.to_owned(),
            write: Mutex::new(()),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Appends an event with the current time and returns the line's content.
    pub fn append(&self, event: Event) -> Result<Entry, AuditError> {
        self.append_at(event, SystemTime::now())
    }

    /// Appends an event with a given time.
    pub fn append_at(&self, event: Event, at: SystemTime) -> Result<Entry, AuditError> {
        let entry = Entry {
            time: timefmt::to_rfc3339(at),
            user: self.user.clone(),
            bmc: event.draft.bmc,
            action: event.draft.action,
            params: event.draft.params,
            outcome: event.outcome.to_owned(),
            detail: event.detail,
        };
        self.write_line(&entry)
            .map_err(|source| AuditError::Write {
                path: self.path.display().to_string(),
                source,
            })?;
        Ok(entry)
    }

    fn write_line(&self, entry: &Entry) -> std::io::Result<()> {
        let mut line = serde_json::to_string(entry).map_err(std::io::Error::other)?;
        line.push('\n');
        let _guard = self.write.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut options = OpenOptions::new();
        options.create(true).append(true).read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&self.path)?;
        // A line cut off by a crash must not swallow this one.
        if file.seek(SeekFrom::End(0))? > 0 {
            let mut last = [0u8; 1];
            file.seek(SeekFrom::End(-1))?;
            file.read_exact(&mut last)?;
            if last[0] != b'\n' {
                line.insert(0, '\n');
            }
        }
        // One write per line, so two processes cannot interleave.
        file.write_all(line.as_bytes())?;
        file.sync_data()
    }

    /// Reads the entries that match. A missing file is an empty log.
    pub fn read(&self, filter: &Filter) -> Result<Entries, AuditError> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Entries::default()),
            Err(source) => {
                return Err(AuditError::Read {
                    path: self.path.display().to_string(),
                    source,
                });
            }
        };
        let mut found = Entries::default();
        for (n, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            match serde_json::from_str::<Entry>(line) {
                Ok(entry) => {
                    if filter.matches(&entry) {
                        found.entries.push(entry);
                    }
                }
                Err(_) => found.unreadable_lines.push(n + 1),
            }
        }
        Ok(found)
    }
}

/// The entries as one JSON array (pretty-printed).
pub fn to_json(entries: &[Entry]) -> String {
    serde_json::to_string_pretty(entries).unwrap_or_else(|_| "[]".to_owned())
}

pub const CSV_HEADER: [&str; 9] = [
    "time", "user", "bmc_id", "bmc_name", "bmc_host", "action", "outcome", "detail", "params",
];

/// The entries as CSV; the parameters are one JSON cell.
pub fn to_csv(entries: &[Entry]) -> String {
    let mut out = String::new();
    csvio::write_row(&mut out, &CSV_HEADER);
    for e in entries {
        let (id, name, host) = match &e.bmc {
            Some(b) => (b.id.as_str(), b.name.as_str(), b.host.as_str()),
            None => ("", "", ""),
        };
        let params = if e.params.is_empty() {
            String::new()
        } else {
            Value::Object(e.params.clone()).to_string()
        };
        csvio::write_row(
            &mut out,
            &[
                e.time.as_str(),
                e.user.as_str(),
                id,
                name,
                host,
                e.action.name(),
                e.outcome.as_str(),
                e.detail.as_deref().unwrap_or(""),
                params.as_str(),
            ],
        );
    }
    out
}
