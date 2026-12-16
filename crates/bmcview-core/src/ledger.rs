//! The session ledger: which sessions on which BMC this program opened.
//!
//! "Ours" means "in this file", never "same user name" or "same address": a
//! colleague's session with the shared account is not ours. A driver writes
//! a session here as soon as the BMC has handed it out and before its login
//! returns ([`SessionLedger`]), so the record survives a crash; the line is
//! taken off again when the BMC has confirmed the logout. What is left on
//! record from an earlier run is a leftover, and [`Ledger::cleanup`] ends
//! exactly those and nothing else.
//!
//! The file holds no token and no password: the id of a session (a path or
//! a number the BMC lists openly to every logged-in user), the BMC's
//! address, the user name and a time.

use std::fs::OpenOptions;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;

use bmcview_driver_api::{
    Credentials, Driver, Error, ErrorKind, OpenedSession, SessionInfo, SessionLedger, Target,
};
use serde::{Deserialize, Serialize};

use crate::timefmt;

/// Above this size the file is rewritten without its closed sessions when
/// it is opened.
const COMPACT_ABOVE: u64 = 256 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum LedgerError {
    #[error("session ledger {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "kebab-case")]
enum Line {
    Open {
        time: String,
        run: String,
        host: String,
        port: u16,
        id: String,
        user: String,
    },
    Close {
        host: String,
        port: u16,
        id: String,
    },
}

/// A session this program opened and has not seen end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub host: String,
    pub port: u16,
    /// As the BMC named it at the login.
    pub id: String,
    pub user: String,
    /// UTC, RFC 3339.
    pub opened: String,
    /// Opened by this run of the program (it may be in use right now)
    /// rather than left behind by an earlier one.
    pub this_run: bool,
}

/// Whose a listed session is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    /// Not in the ledger: somebody else's, or a session of ours opened
    /// through a route that keeps no record. Never ended by a clean-up.
    Foreign,
    /// Ours, opened by this run.
    ThisRun,
    /// Ours, left behind by an earlier run.
    Leftover,
}

/// A listed session with its owner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub session: SessionInfo,
    pub owner: Owner,
}

/// What a clean-up may end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Only what an earlier run left behind. The safe choice while this run
    /// has a console or a mount open.
    Leftovers,
    /// Everything in the ledger for this BMC, sessions of this run included
    /// (except the one the clean-up itself is using).
    AllOurs,
}

/// What a clean-up did, by session id.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CleanupReport {
    /// Ended, and the BMC no longer lists them.
    pub ended: Vec<String>,
    /// On record but no longer on the BMC (expired); taken off the record.
    pub expired: Vec<String>,
    /// On record, but the BMC now lists that id for another user: the id
    /// was handed out again. Left alone and taken off the record.
    pub reassigned: Vec<String>,
    /// Ours, of this run, left alone because of [`Scope::Leftovers`].
    pub in_use: Vec<String>,
    /// The BMC did not end these.
    pub failed: Vec<(String, Error)>,
    /// Other people's sessions on the BMC: not in the ledger. Not touched.
    pub foreign: usize,
}

fn same(a: &str, b: &str) -> bool {
    a.trim_end_matches('/') == b.trim_end_matches('/')
}

pub struct Ledger {
    path: PathBuf,
    run: String,
    write: Mutex<()>,
}

impl Ledger {
    /// The ledger in `path`, for a new run of the program: everything
    /// already in the file counts as left behind.
    pub fn open(path: &Path) -> Self {
        let ledger = Self {
            path: path.to_owned(),
            run: uuid::Uuid::new_v4().simple().to_string(),
            write: Mutex::new(()),
        };
        if std::fs::metadata(path).is_ok_and(|m| m.len() > COMPACT_ABOVE)
            && let Err(e) = ledger.compact()
        {
            tracing::warn!(error = %e, "session ledger not compacted");
        }
        ledger
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn io(&self, source: std::io::Error) -> LedgerError {
        LedgerError::Io {
            path: self.path.display().to_string(),
            source,
        }
    }

    fn append(&self, line: &Line) -> std::io::Result<()> {
        let mut text = serde_json::to_string(line).map_err(std::io::Error::other)?;
        text.push('\n');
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
                text.insert(0, '\n');
            }
        }
        file.write_all(text.as_bytes())?;
        // On disk before the caller goes on: that is the point of a ledger.
        file.sync_data()
    }

    fn replay(&self) -> Result<Vec<(String, Record)>, LedgerError> {
        let text = match std::fs::read_to_string(&self.path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(self.io(e)),
        };
        let mut open: Vec<(String, Record)> = Vec::new();
        // A line that does not parse (cut off by a crash) is skipped: it
        // can only make the ledger name fewer sessions, never a wrong one.
        for line in text.lines().filter_map(|l| serde_json::from_str(l).ok()) {
            match line {
                Line::Open {
                    time,
                    run,
                    host,
                    port,
                    id,
                    user,
                } => {
                    open.retain(|(_, r)| !(r.host == host && r.port == port && same(&r.id, &id)));
                    let this_run = run == self.run;
                    open.push((
                        run,
                        Record {
                            host,
                            port,
                            id,
                            user,
                            opened: time,
                            this_run,
                        },
                    ));
                }
                Line::Close { host, port, id } => {
                    open.retain(|(_, r)| !(r.host == host && r.port == port && same(&r.id, &id)));
                }
            }
        }
        Ok(open)
    }

    /// Every session on record, oldest first.
    pub fn records(&self) -> Result<Vec<Record>, LedgerError> {
        Ok(self.replay()?.into_iter().map(|(_, r)| r).collect())
    }

    /// The sessions on record for one BMC.
    pub fn ours(&self, host: &str, port: u16) -> Result<Vec<Record>, LedgerError> {
        let mut records = self.records()?;
        records.retain(|r| r.host == host && r.port == port);
        Ok(records)
    }

    /// Marks each session of a BMC's list as ours or not. A session whose
    /// id is on record but that the BMC lists for another user is not ours
    /// (the BMC handed the id out again).
    pub fn annotate(
        &self,
        host: &str,
        port: u16,
        sessions: Vec<SessionInfo>,
    ) -> Result<Vec<Listed>, LedgerError> {
        let ours = self.ours(host, port)?;
        Ok(sessions
            .into_iter()
            .map(|session| {
                let owner = match ours.iter().find(|r| same(&r.id, &session.id)) {
                    Some(r) if session.user.as_deref().is_some_and(|u| u != r.user) => {
                        let _ = r;
                        Owner::Foreign
                    }
                    Some(r) if r.this_run => Owner::ThisRun,
                    Some(_) => Owner::Leftover,
                    None => Owner::Foreign,
                };
                Listed { session, owner }
            })
            .collect())
    }

    /// Takes a session off the record without asking the BMC.
    pub fn forget(&self, host: &str, port: u16, id: &str) -> Result<(), LedgerError> {
        self.append(&Line::Close {
            host: host.to_owned(),
            port,
            id: id.to_owned(),
        })
        .map_err(|e| self.io(e))
    }

    /// Rewrites the file with only the sessions still on record.
    pub fn compact(&self) -> Result<(), LedgerError> {
        // Held from the read to the write: a session opened in between
        // must not be dropped from the record.
        let _guard = self.write.lock().unwrap_or_else(|e| e.into_inner());
        let open = self.replay()?;
        let mut text = String::new();
        for (run, r) in open {
            let line = Line::Open {
                time: r.opened,
                run,
                host: r.host,
                port: r.port,
                id: r.id,
                user: r.user,
            };
            text.push_str(&serde_json::to_string(&line).map_err(|e| self.io(e.into()))?);
            text.push('\n');
        }
        crate::paths::write_atomic(&self.path, text.as_bytes()).map_err(|e| self.io(e))
    }

    /// Ends the sessions of ours that are still on the BMC, one at a time,
    /// and nothing else: a session that is not in the ledger is never
    /// touched, whoever its user is.
    ///
    /// `target` should carry this ledger (`Target::with_sessions`) like
    /// every target the application hands to a driver.
    pub async fn cleanup(
        &self,
        driver: &dyn Driver,
        target: &Target,
        creds: &Credentials,
        scope: Scope,
    ) -> Result<CleanupReport, Error> {
        let local = |e: LedgerError| Error::new(ErrorKind::Local, e.to_string());
        // The record as it is before this clean-up logs in itself.
        let ours = self.ours(&target.host, target.port).map_err(local)?;
        let mut report = CleanupReport::default();
        if ours.is_empty() {
            // Nothing of ours: no reason to log in at all.
            return Ok(report);
        }
        let listed = driver.sessions(target, creds).await?;
        report.foreign = listed
            .iter()
            // The session this very listing was made with is ours, and it
            // is gone again when the driver call returns.
            .filter(|s| !s.current && !ours.iter().any(|r| same(&r.id, &s.id)))
            .count();
        for record in ours {
            let Some(session) = listed.iter().find(|s| same(&s.id, &record.id)) else {
                self.forget(&record.host, record.port, &record.id)
                    .map_err(local)?;
                report.expired.push(record.id);
                continue;
            };
            if session.user.as_deref().is_some_and(|u| u != record.user) {
                self.forget(&record.host, record.port, &record.id)
                    .map_err(local)?;
                report.reassigned.push(record.id);
                report.foreign += 1;
                continue;
            }
            if session.current || (record.this_run && scope == Scope::Leftovers) {
                report.in_use.push(record.id);
                continue;
            }
            match driver.end_session(target, creds, &session.id).await {
                Ok(()) => {
                    self.forget(&record.host, record.port, &record.id)
                        .map_err(local)?;
                    report.ended.push(record.id);
                }
                // A refused login must not be repeated for the next one.
                Err(e) if e.kind.is_auth_failure() => return Err(e),
                Err(e) => report.failed.push((record.id, e)),
            }
        }
        Ok(report)
    }
}

impl SessionLedger for Ledger {
    fn opened(&self, session: &OpenedSession) -> Result<(), Error> {
        self.append(&Line::Open {
            time: timefmt::to_rfc3339(SystemTime::now()),
            run: self.run.clone(),
            host: session.host.clone(),
            port: session.port,
            id: session.id.clone(),
            user: session.user.clone(),
        })
        .map_err(|e| Error::new(ErrorKind::Local, self.io(e).to_string()))
    }

    fn closed(&self, host: &str, port: u16, id: &str) {
        if let Err(e) = self.forget(host, port, id) {
            // The session stays on record; a clean-up finds it gone.
            tracing::warn!(error = %e, "session ledger not updated");
        }
    }
}
