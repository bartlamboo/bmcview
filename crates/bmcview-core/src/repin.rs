//! Bulk re-pin: after a firmware day many BMCs present a new certificate.
//!
//! This is the place where a careless "trust all" would hide an
//! interception, so the shape is deliberately narrow:
//!
//! * [`survey`] does one TLS handshake per BMC and nothing else: no
//!   credentials, no request, nothing changes on the BMC or in the pin file;
//! * the result is a table of old and new fingerprint per BMC;
//! * several BMCs presenting the *same* certificate is reported
//!   ([`Survey::duplicates`]): real BMCs each have their own, a box in the
//!   middle has one;
//! * [`apply`] pins only the rows the caller names, and only the fingerprint
//!   the survey showed. There is no way to say "all" or "always".

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use crate::tofu::{self, PinStore, Route, TofuError, Verdict};

/// How many handshakes run at once unless the caller says otherwise.
pub const DEFAULT_PARALLEL: usize = 8;

/// One BMC to look at.
#[derive(Debug, Clone)]
pub struct Subject {
    /// The BMC's config id.
    pub id: String,
    /// What the user calls it.
    pub name: String,
    pub host: String,
    pub port: u16,
    /// Proxy and authorities, as for any other connection to this BMC.
    pub route: Route,
}

/// What the handshake showed, against the pin file as it was then.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    /// The pinned certificate is still presented.
    Unchanged { fingerprint: String },
    /// Another certificate than the pinned one.
    Changed { old: String, new: String },
    /// No pin yet.
    New { fingerprint: String },
    /// Chains to a user-supplied authority with the right name; needs no
    /// pin and gets none.
    CaTrusted { fingerprint: String },
    /// No handshake: unreachable, timeout, proxy trouble. Technical English.
    Failed { error: String },
}

impl State {
    /// The certificate the BMC presents now, if a handshake got that far.
    pub fn presented(&self) -> Option<&str> {
        match self {
            State::Unchanged { fingerprint }
            | State::New { fingerprint }
            | State::CaTrusted { fingerprint } => Some(fingerprint),
            State::Changed { new, .. } => Some(new),
            State::Failed { .. } => None,
        }
    }

    /// True for the rows a user can tick.
    pub fn can_pin(&self) -> bool {
        matches!(self, State::Changed { .. } | State::New { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub id: String,
    pub name: String,
    /// `host:port`, the key in the pin file.
    pub endpoint: String,
    pub state: State,
}

/// Several BMCs at different addresses presenting one certificate, at least
/// one of them as a new or changed one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Duplicate {
    pub fingerprint: String,
    /// Config ids, in the order of the survey.
    pub ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Survey {
    /// One row per subject, in the order given.
    pub rows: Vec<Row>,
    pub duplicates: Vec<Duplicate>,
}

impl Survey {
    /// True when ticking this row deserves the duplicate warning.
    pub fn is_duplicate(&self, id: &str) -> bool {
        self.duplicates
            .iter()
            .any(|d| d.ids.iter().any(|i| i == id))
    }
}

/// Fetches the certificate every subject presents now: one handshake each,
/// at most `parallel` at a time. Never writes the pin file.
pub async fn survey(
    pins: Arc<PinStore>,
    subjects: Vec<Subject>,
    timeout: Duration,
    parallel: usize,
) -> Survey {
    let gate = Arc::new(tokio::sync::Semaphore::new(parallel.max(1)));
    let mut tasks = tokio::task::JoinSet::new();
    for (n, subject) in subjects.iter().cloned().enumerate() {
        let (pins, gate) = (pins.clone(), gate.clone());
        tasks.spawn(async move {
            let _permit = gate.acquire_owned().await;
            let checked =
                tofu::check_route(pins, &subject.host, subject.port, &subject.route, timeout).await;
            let state = match checked {
                Ok(c) if c.trusted_by_ca => State::CaTrusted {
                    fingerprint: fingerprint_of(c.verdict),
                },
                Ok(c) => match c.verdict {
                    Verdict::Trusted { fingerprint } => State::Unchanged { fingerprint },
                    Verdict::NewCertificate { fingerprint } => State::New { fingerprint },
                    Verdict::CertificateChanged { pinned, presented } => State::Changed {
                        old: pinned,
                        new: presented,
                    },
                },
                Err(e) => State::Failed {
                    error: e.to_string(),
                },
            };
            (n, state)
        });
    }
    let mut states: Vec<Option<State>> = vec![None; subjects.len()];
    while let Some(done) = tasks.join_next().await {
        match done {
            Ok((n, state)) => states[n] = Some(state),
            Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
            Err(_) => {}
        }
    }
    let rows: Vec<Row> = subjects
        .into_iter()
        .zip(states)
        .map(|(s, state)| Row {
            endpoint: tofu::endpoint(&s.host, s.port),
            id: s.id,
            name: s.name,
            state: state.unwrap_or(State::Failed {
                error: "the check was cancelled".into(),
            }),
        })
        .collect();
    let duplicates = duplicates(&rows);
    Survey { rows, duplicates }
}

fn fingerprint_of(verdict: Verdict) -> String {
    match verdict {
        Verdict::Trusted { fingerprint } | Verdict::NewCertificate { fingerprint } => fingerprint,
        Verdict::CertificateChanged { presented, .. } => presented,
    }
}

fn duplicates(rows: &[Row]) -> Vec<Duplicate> {
    let mut by_cert: BTreeMap<&str, Vec<&Row>> = BTreeMap::new();
    for row in rows {
        if let Some(fingerprint) = row.state.presented() {
            by_cert.entry(fingerprint).or_default().push(row);
        }
    }
    by_cert
        .into_iter()
        .filter(|(_, rows)| {
            // Two entries for one address are one BMC, not a duplicate.
            rows.iter().any(|r| r.endpoint != rows[0].endpoint)
                && rows.iter().any(|r| r.state.can_pin())
        })
        .map(|(fingerprint, rows)| Duplicate {
            fingerprint: fingerprint.to_owned(),
            ids: rows.iter().map(|r| r.id.clone()).collect(),
        })
        .collect()
}

/// Why a ticked row was not pinned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Skipped {
    /// The id is not in the survey.
    NotInSurvey,
    /// The row has nothing to pin (unchanged, CA-trusted or failed).
    NothingToPin,
    /// The pin file no longer holds what the survey saw for this BMC:
    /// somebody decided in the meantime. Survey again.
    PinMoved,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Applied {
    /// Ids whose endpoint now carries the surveyed fingerprint.
    pub pinned: Vec<String>,
    pub skipped: Vec<(String, Skipped)>,
}

/// Pins the surveyed new certificate of exactly the ticked rows. Rows that
/// are not ticked are not touched, whatever their state. Opens no
/// connection: what gets pinned is what the user was shown.
pub fn apply(pins: &PinStore, survey: &Survey, ticked: &[&str]) -> Result<Applied, TofuError> {
    let mut applied = Applied::default();
    for id in ticked {
        let skip = |why| ((*id).to_owned(), why);
        let Some(row) = survey.rows.iter().find(|r| r.id == *id) else {
            applied.skipped.push(skip(Skipped::NotInSurvey));
            continue;
        };
        let (expected, new) = match &row.state {
            State::Changed { old, new } => (Some(old.as_str()), new),
            State::New { fingerprint } => (None, fingerprint),
            _ => {
                applied.skipped.push(skip(Skipped::NothingToPin));
                continue;
            }
        };
        let current = pins.get(&row.endpoint);
        if current.as_deref() == Some(new.as_str()) {
            // A second entry for the same address, pinned a moment ago.
            applied.pinned.push((*id).to_owned());
            continue;
        }
        if current.as_deref() != expected {
            applied.skipped.push(skip(Skipped::PinMoved));
            continue;
        }
        pins.trust(&row.endpoint, new)?;
        applied.pinned.push((*id).to_owned());
    }
    Ok(applied)
}
