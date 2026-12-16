//! Fleet status: one dot per BMC.
//!
//! Two things, kept apart on purpose:
//!
//! * **Reachability** may run in the background. One check is a TCP connect
//!   and a TLS handshake against the pinned certificate, nothing more: no
//!   HTTP request, no login. At most [`MAX_IN_FLIGHT`] checks run at once,
//!   one BMC is checked at most once per [`MIN_INTERVAL`], and the background
//!   loop ([`Fleet::run`]) only works while the window is open.
//! * **Power and health** need a login. They are read only when the user
//!   asks ([`Fleet::refresh`]), through the bulk runner with its canary and
//!   credential breaker. Nothing here logs in by itself, nothing is kept as
//!   a history, nothing alerts.
//!
//! This module also holds the two network primitives the other fleet
//! functions (scan, diagnostics, watch) share: [`Dialer`] and the handshake
//! ([`connect`], [`handshake`], [`reach`]).

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bmcview_driver_api::{
    Credentials, Driver, Error, ErrorKind, PowerState, Severity, SystemInfo, Target, async_trait,
};
use rustls::pki_types::ServerName;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};

use crate::guard::{AuthGuard, Clock, SystemClock};
use crate::jobs::{CancelToken, Done, JobOptions, JobRunner, JobTarget, Progress, TargetResult};
use crate::tofu::{self, PinStore, Verdict};

/// Most reachability checks in flight at once.
pub const MAX_IN_FLIGHT: usize = 8;
/// One BMC is checked in the background at most once per this.
pub const MIN_INTERVAL: Duration = Duration::from_secs(300);
/// How long one reachability check may take (connect and handshake each).
pub const CHECK_TIMEOUT: Duration = Duration::from_secs(5);

/// Makes the TCP connection to a BMC. The application implements it with the
/// one dial function that knows about proxies; core never opens a socket
/// itself. Tests implement it with a table of fake addresses.
#[async_trait]
pub trait Dialer: Send + Sync {
    /// A TCP connection to `target.host:port`, through `target.proxy` when
    /// there is one.
    async fn dial(&self, target: &Target, port: u16) -> Result<TcpStream, Error>;

    /// The addresses of a host name (used by diagnostics only, and only for
    /// a BMC without a proxy).
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, Error> {
        let unresolved = |why: String| {
            Error::new(
                ErrorKind::Unreachable,
                format!("cannot resolve {host}: {why}"),
            )
        };
        let found = tokio::net::lookup_host((host, 0))
            .await
            .map_err(|e| unresolved(e.to_string()))?;
        let addresses: Vec<IpAddr> = found.map(|a| a.ip()).collect();
        if addresses.is_empty() {
            return Err(unresolved("no address".into()));
        }
        Ok(addresses)
    }
}

/// The dialer of the running program: the shared dial function, which goes
/// through the BMC's proxy when it has one.
pub struct NetDialer;

#[async_trait]
impl Dialer for NetDialer {
    async fn dial(&self, target: &Target, port: u16) -> Result<TcpStream, Error> {
        bmcview_kit::net::dial(target, port).await
    }
}

/// Dials with a time limit.
pub async fn connect(
    dialer: &dyn Dialer,
    target: &Target,
    timeout: Duration,
) -> Result<TcpStream, Error> {
    match tokio::time::timeout(timeout, dialer.dial(target, target.port)).await {
        Ok(result) => result,
        Err(_) => Err(Error::new(
            ErrorKind::Timeout,
            format!("no connection within {} s", timeout.as_secs()),
        )),
    }
}

/// What a TLS handshake showed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handshake {
    pub verdict: Verdict,
    /// See [`tofu::VerdictCell::weak_rsa_bits`].
    pub weak_rsa_bits: Option<usize>,
}

/// Performs a TLS handshake on `stream` and reports what `pins` thinks of the
/// certificate. A certificate that is new or has changed is an `Ok` verdict,
/// not an error. Sends no application data.
pub async fn handshake(
    stream: TcpStream,
    pins: Arc<PinStore>,
    target: &Target,
    timeout: Duration,
) -> Result<Handshake, Error> {
    let name = ServerName::try_from(target.host.clone())
        .map_err(|_| Error::new(ErrorKind::Local, "bad host name"))?;
    let (config, cell) = tofu::client_config(pins, &tofu::endpoint(&target.host, target.port));
    let connecting = tokio_rustls::TlsConnector::from(config).connect(name, stream);
    let result = match tokio::time::timeout(timeout, connecting).await {
        Ok(Ok(mut tls)) => {
            let _ = tls.shutdown().await;
            Ok(())
        }
        Ok(Err(e)) => Err(bmcview_kit::net::io_error("TLS handshake failed", &e)),
        Err(_) => Err(Error::new(
            ErrorKind::Timeout,
            format!("no TLS handshake within {} s", timeout.as_secs()),
        )),
    };
    let found = |verdict| Handshake {
        verdict,
        weak_rsa_bits: cell.weak_rsa_bits(),
    };
    match (result, cell.get()) {
        (Ok(()), Some(verdict)) => Ok(found(verdict)),
        // Refused by the verifier: the verdict is the answer.
        (Err(_), Some(verdict)) if !matches!(verdict, Verdict::Trusted { .. }) => {
            Ok(found(verdict))
        }
        (Err(e), _) => Err(e),
        (Ok(()), None) => Err(Error::protocol(
            "TLS handshake finished without a certificate",
        )),
    }
}

/// What a reachability check found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Reach {
    /// Not checked yet.
    #[default]
    Unknown,
    /// No TCP connection or no TLS handshake.
    Unreachable(ErrorKind),
    /// It answers, with a certificate that is not the pinned one.
    CertificateChanged { pinned: String, presented: String },
    /// It answers; no certificate has been accepted for it yet.
    NotTrusted { fingerprint: String },
    /// It answers with the pinned certificate.
    Reachable,
}

/// One reachability check: connect, handshake, hang up.
pub async fn reach(dialer: &dyn Dialer, pins: Arc<PinStore>, target: &Target) -> Reach {
    let stream = match connect(dialer, target, CHECK_TIMEOUT).await {
        Ok(stream) => stream,
        Err(e) => return Reach::Unreachable(e.kind),
    };
    match handshake(stream, pins, target, CHECK_TIMEOUT).await {
        Ok(Handshake { verdict, .. }) => match verdict {
            Verdict::Trusted { .. } => Reach::Reachable,
            Verdict::NewCertificate { fingerprint } => Reach::NotTrusted { fingerprint },
            Verdict::CertificateChanged { pinned, presented } => {
                Reach::CertificateChanged { pinned, presented }
            }
        },
        Err(e) => Reach::Unreachable(e.kind),
    }
}

/// What a refresh read after a login.
#[derive(Debug, Clone, PartialEq)]
pub struct Reading {
    pub info: SystemInfo,
    /// `None` when the driver has no health read-out.
    pub health: Option<Severity>,
}

/// The read a refresh makes for one BMC: system information, and the health
/// roll-up where the driver has one.
pub async fn read(
    driver: &dyn Driver,
    target: &Target,
    creds: &Credentials,
) -> Result<Reading, Error> {
    let info = driver.system_info(target, creds).await?;
    let health = if driver.descriptor().capabilities.health {
        Some(driver.health(target, creds).await?.rollup)
    } else {
        None
    };
    Ok(Reading { info, health })
}

/// Everything the fleet view knows about one BMC.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    pub reach: Reach,
    /// When `reach` was established (on the fleet's clock).
    pub checked_at: Option<Instant>,
    /// From the last refresh; `None` = never refreshed.
    pub power: Option<PowerState>,
    /// From the last refresh, where the driver reads health.
    pub health: Option<Severity>,
    pub refreshed_at: Option<Instant>,
    /// Why the last refresh of this BMC failed.
    pub refresh_error: Option<ErrorKind>,
}

/// The dot. Ordered from "look at this first" to "fine".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Dot {
    CertificateChanged,
    Unreachable,
    Critical,
    Warning,
    NotTrusted,
    Unknown,
    /// Reachable and powered off (known from a refresh).
    Off,
    /// Reachable; power and health not read, or read and fine.
    Reachable,
}

impl Status {
    pub fn dot(&self) -> Dot {
        match &self.reach {
            Reach::CertificateChanged { .. } => Dot::CertificateChanged,
            Reach::Unreachable(_) => Dot::Unreachable,
            Reach::NotTrusted { .. } => Dot::NotTrusted,
            Reach::Unknown => Dot::Unknown,
            Reach::Reachable => match (self.health, self.power) {
                (Some(Severity::Critical), _) => Dot::Critical,
                (Some(Severity::Warning), _) => Dot::Warning,
                (_, Some(PowerState::Off)) => Dot::Off,
                _ => Dot::Reachable,
            },
        }
    }
}

/// One line of the fleet view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    pub bmc_id: String,
    pub label: String,
    pub status: Status,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SortBy {
    /// By label, case-insensitive.
    #[default]
    Label,
    /// Worst dot first, then by label.
    Dot,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Filter {
    #[default]
    All,
    /// Everything that is not [`Dot::Reachable`] or [`Dot::Off`].
    Problems,
    Only(Dot),
}

impl Filter {
    pub fn admits(self, dot: Dot) -> bool {
        match self {
            Filter::All => true,
            Filter::Problems => !matches!(dot, Dot::Reachable | Dot::Off),
            Filter::Only(wanted) => dot == wanted,
        }
    }
}

/// Filters and sorts rows for display.
pub fn arrange(mut rows: Vec<Row>, filter: Filter, sort: SortBy) -> Vec<Row> {
    rows.retain(|row| filter.admits(row.status.dot()));
    let label = |row: &Row| (row.label.to_lowercase(), row.bmc_id.clone());
    match sort {
        SortBy::Label => rows.sort_by_key(label),
        SortBy::Dot => rows.sort_by_key(|row| (row.status.dot(), label(row))),
    }
    rows
}

/// One BMC as the poller needs it.
#[derive(Clone)]
pub struct Member {
    pub bmc_id: String,
    pub label: String,
    pub target: Target,
}

#[derive(Default)]
struct State {
    status: HashMap<String, Status>,
    /// When the last background check of a BMC was started.
    started: HashMap<String, Instant>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Waits until the window is `open` (or not). False: there is no window any
/// more.
async fn until(window_open: &mut watch::Receiver<bool>, open: bool) -> bool {
    window_open.wait_for(|now| *now == open).await.is_ok()
}

/// The fleet's status and the two ways it is filled.
pub struct Fleet {
    dialer: Arc<dyn Dialer>,
    pins: Arc<PinStore>,
    runner: JobRunner,
    clock: Arc<dyn Clock>,
    state: Arc<Mutex<State>>,
    /// One pass at a time, so the in-flight cap holds for the whole program.
    pass: tokio::sync::Mutex<()>,
}

impl Fleet {
    pub fn new(dialer: Arc<dyn Dialer>, pins: Arc<PinStore>, guard: Arc<AuthGuard>) -> Self {
        Self::with_clock(dialer, pins, guard, Arc::new(SystemClock))
    }

    pub fn with_clock(
        dialer: Arc<dyn Dialer>,
        pins: Arc<PinStore>,
        guard: Arc<AuthGuard>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            dialer,
            pins,
            runner: JobRunner::new(guard),
            clock,
            state: Arc::default(),
            pass: tokio::sync::Mutex::new(()),
        }
    }

    /// The fleet's clock, for showing how old a status is.
    pub fn now(&self) -> Instant {
        self.clock.now()
    }

    pub fn status(&self, bmc_id: &str) -> Status {
        lock(&self.state)
            .status
            .get(bmc_id)
            .cloned()
            .unwrap_or_default()
    }

    pub fn snapshot(&self) -> HashMap<String, Status> {
        lock(&self.state).status.clone()
    }

    /// The rows for `members`, filtered and sorted.
    pub fn rows(&self, members: &[Member], filter: Filter, sort: SortBy) -> Vec<Row> {
        let rows = {
            let state = lock(&self.state);
            members
                .iter()
                .map(|m| Row {
                    bmc_id: m.bmc_id.clone(),
                    label: m.label.clone(),
                    status: state.status.get(&m.bmc_id).cloned().unwrap_or_default(),
                })
                .collect()
        };
        arrange(rows, filter, sort)
    }

    /// Drops what is known about a BMC (it was deleted or its address
    /// changed). Its next background check is still not earlier than
    /// [`MIN_INTERVAL`] after the previous one.
    pub fn forget(&self, bmc_id: &str) {
        lock(&self.state).status.remove(bmc_id);
    }

    /// Checks the reachability of every member that is due: never checked,
    /// or last checked at least [`MIN_INTERVAL`] ago. Returns how many checks
    /// were started. `changed` is called after each result.
    pub async fn poll_due(
        &self,
        members: Vec<Member>,
        cancel: CancelToken,
        changed: Option<Arc<dyn Fn() + Send + Sync>>,
    ) -> usize {
        let _pass = self.pass.lock().await;
        let now = self.clock.now();
        let mut due: HashMap<String, Member> = HashMap::new();
        let mut targets = Vec::new();
        {
            let state = lock(&self.state);
            for member in members {
                let waited = state
                    .started
                    .get(&member.bmc_id)
                    .is_none_or(|at| now.saturating_duration_since(*at) >= MIN_INTERVAL);
                if waited && !due.contains_key(&member.bmc_id) {
                    targets.push(JobTarget {
                        bmc_id: member.bmc_id.clone(),
                        label: member.label.clone(),
                        key: None,
                    });
                    due.insert(member.bmc_id.clone(), member);
                }
            }
        }
        if targets.is_empty() {
            return 0;
        }
        let options = JobOptions {
            concurrency: MAX_IN_FLIGHT,
            stagger: Duration::ZERO,
            canary: false,
            halt_on_failure: false,
            block: None,
        };
        let (dialer, pins, state, clock) = (
            self.dialer.clone(),
            self.pins.clone(),
            self.state.clone(),
            self.clock.clone(),
        );
        let started = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = started.clone();
        let due = Arc::new(due);
        self.runner
            .run(targets, options, cancel, None, move |job| {
                let (dialer, pins, state, clock) =
                    (dialer.clone(), pins.clone(), state.clone(), clock.clone());
                let (due, count, changed) = (due.clone(), count.clone(), changed.clone());
                async move {
                    let Some(member) = due.get(&job.bmc_id) else {
                        return Ok(Done::Done);
                    };
                    // Marked before the check: a BMC that hangs is not asked
                    // again any sooner.
                    lock(&state).started.insert(job.bmc_id.clone(), clock.now());
                    count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let reach = reach(dialer.as_ref(), pins, &member.target).await;
                    {
                        let mut state = lock(&state);
                        let status = state.status.entry(job.bmc_id.clone()).or_default();
                        status.reach = reach;
                        status.checked_at = Some(clock.now());
                    }
                    if let Some(changed) = changed {
                        changed();
                    }
                    Ok(Done::Done)
                }
            })
            .await;
        started.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The background loop: while `window_open` is true, looks every `tick`
    /// for members that are due and checks them. A pass under way is cut
    /// short when the window closes (checks already started finish). Ends
    /// when the sender of `window_open` is dropped.
    pub async fn run(
        &self,
        members: impl Fn() -> Vec<Member>,
        mut window_open: watch::Receiver<bool>,
        tick: Duration,
        changed: Option<Arc<dyn Fn() + Send + Sync>>,
    ) {
        loop {
            if !until(&mut window_open, true).await {
                return;
            }
            let cancel = CancelToken::new();
            let mut closing = window_open.clone();
            let pass = self.poll_due(members(), cancel.clone(), changed.clone());
            tokio::pin!(pass);
            let gone = tokio::select! {
                _ = &mut pass => false,
                still_there = until(&mut closing, false) => {
                    cancel.cancel();
                    pass.await;
                    !still_there
                }
            };
            if gone {
                return;
            }
            tokio::select! {
                _ = tokio::time::sleep(tick) => {}
                changed = window_open.changed() => {
                    if changed.is_err() {
                        return;
                    }
                }
            }
        }
    }

    /// The explicit "Refresh": logs in to every target through the bulk
    /// runner (one at a time per credential until its first BMC has
    /// succeeded, credential breaker, per-BMC back-off) and stores power and
    /// health. `read` does the login and the read for one BMC, usually with
    /// [`read`]. A BMC that answers is also marked reachable.
    pub async fn refresh<F, Fut>(
        &self,
        targets: Vec<JobTarget>,
        cancel: CancelToken,
        progress: Option<mpsc::UnboundedSender<Progress>>,
        read: F,
    ) -> Refreshed
    where
        F: Fn(JobTarget) -> Fut,
        Fut: Future<Output = Result<Reading, Error>> + Send + 'static,
    {
        let options = JobOptions {
            concurrency: MAX_IN_FLIGHT,
            stagger: Duration::from_millis(100),
            canary: true,
            halt_on_failure: false,
            block: None,
        };
        let (state, clock) = (self.state.clone(), self.clock.clone());
        let infos: Arc<Mutex<HashMap<String, SystemInfo>>> = Arc::default();
        let collected = infos.clone();
        let results = self
            .runner
            .run(targets, options, cancel, progress, move |job| {
                let reading = read(job.clone());
                let (state, clock, collected) = (state.clone(), clock.clone(), collected.clone());
                async move {
                    let result = reading.await;
                    let now = clock.now();
                    let mut state = lock(&state);
                    let status = state.status.entry(job.bmc_id.clone()).or_default();
                    match result {
                        Ok(reading) => {
                            status.power = Some(reading.info.power);
                            status.health = reading.health;
                            status.refreshed_at = Some(now);
                            status.refresh_error = None;
                            status.reach = Reach::Reachable;
                            status.checked_at = Some(now);
                            lock(&collected).insert(job.bmc_id, reading.info);
                            Ok(Done::Done)
                        }
                        Err(e) => {
                            status.refresh_error = Some(e.kind);
                            Err(e)
                        }
                    }
                }
            })
            .await;
        let infos = std::mem::take(&mut *lock(&infos));
        Refreshed { results, infos }
    }
}

/// What a refresh returns besides the stored status.
#[derive(Debug, Clone, PartialEq)]
pub struct Refreshed {
    /// One result per target, in the order given.
    pub results: Vec<TargetResult>,
    /// The system information read, by BMC id, for the inventory cache.
    pub infos: HashMap<String, SystemInfo>,
}
