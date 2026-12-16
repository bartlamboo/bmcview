//! A watch: "tell me when this BMC is reachable / powers on / shows video".
//!
//! This is the one place where the program looks at a BMC repeatedly without
//! the user pressing something each time, so it is narrow on purpose:
//!
//! * The user sets a watch on ONE BMC. At most one watch per BMC and
//!   [`MAX_WATCHES`] in all.
//! * It looks every [`INTERVAL`] and stops itself after [`LIMIT`], whatever
//!   happened. Neither can be changed by a caller.
//! * A watch that needs a login logs in ONCE, through the bulk runner and
//!   the credential guard, and reuses that session for every look. When the
//!   BMC drops the session, the watch ends; it never logs in again.
//! * It tells exactly once: one [`Notification`] when the condition holds,
//!   then it is over. No history, no repeated alerts.
//!
//! The operating system's notification is behind [`Notifier`]; the
//! application supplies it. The in-app bell reads [`Watches::snapshot`].

use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use bmcview_driver_api::{
    Console, EndReason, Error, ErrorKind, Event as ConsoleEvent, Monitor, Phase, PowerState,
    Target, async_trait,
};
use tokio::sync::mpsc::error::TryRecvError;
use tokio::time::Instant;

use crate::fleet::{self, Dialer, Reach};
use crate::guard::AuthGuard;
use crate::jobs::{CancelToken, Done, JobOptions, JobRunner, JobTarget, Outcome};
use crate::tofu::PinStore;

/// Time between two looks.
pub const INTERVAL: Duration = Duration::from_secs(30);
/// A watch ends itself this long after it started looking.
pub const LIMIT: Duration = Duration::from_secs(30 * 60);
/// Most watches at once.
pub const MAX_WATCHES: usize = 8;

/// What the user waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WatchFor {
    /// The BMC answers a TLS handshake with its pinned certificate. No login.
    Reachable,
    /// The host is powered on.
    PowerOn,
    /// The console shows a picture.
    Video,
}

/// One look at the BMC, over whatever the probe holds open.
#[async_trait]
pub trait WatchProbe: Send {
    /// Does the condition hold now? Must not log in.
    async fn check(&mut self) -> Result<bool, Error>;
    /// Gives back what the probe holds (logs the session out). Called
    /// exactly once, however the watch ends.
    async fn close(self: Box<Self>);
}

/// [`WatchFor::Reachable`]: a handshake against the pin per look.
pub struct ReachProbe {
    pub dialer: Arc<dyn Dialer>,
    pub pins: Arc<PinStore>,
    pub target: Target,
}

#[async_trait]
impl WatchProbe for ReachProbe {
    async fn check(&mut self) -> Result<bool, Error> {
        let reach = fleet::reach(self.dialer.as_ref(), self.pins.clone(), &self.target).await;
        Ok(reach == Reach::Reachable)
    }

    async fn close(self: Box<Self>) {}
}

/// [`WatchFor::PowerOn`]: reads the power state over the one session a
/// driver's `open_monitor` created.
pub struct PowerProbe(pub Box<dyn Monitor>);

#[async_trait]
impl WatchProbe for PowerProbe {
    async fn check(&mut self) -> Result<bool, Error> {
        Ok(self.0.power().await? == PowerState::On)
    }

    async fn close(self: Box<Self>) {
        self.0.close().await;
    }
}

/// [`WatchFor::Video`]: holds one open console and waits for it to go live.
/// Note that this occupies the BMC's console for as long as the watch runs.
pub struct VideoProbe(pub Console);

#[async_trait]
impl WatchProbe for VideoProbe {
    async fn check(&mut self) -> Result<bool, Error> {
        let mut live = false;
        loop {
            match self.0.events.try_recv() {
                Ok(ConsoleEvent::Phase(Phase::Live)) => live = true,
                Ok(ConsoleEvent::Phase(_)) => live = false,
                Ok(ConsoleEvent::Ended(EndReason::Failed(e))) => return Err(e),
                Ok(ConsoleEvent::Ended(_)) | Err(TryRecvError::Disconnected) => {
                    return Err(Error::new(
                        ErrorKind::Disconnected,
                        "the console session ended",
                    ));
                }
                Ok(_) => {}
                Err(TryRecvError::Empty) => return Ok(live),
            }
        }
    }

    async fn close(self: Box<Self>) {
        self.0.leave().await;
    }
}

/// What is told when a watch fires.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notification {
    pub bmc_id: String,
    /// The BMC's title, for the text.
    pub bmc_name: String,
    pub what: WatchFor,
}

/// Shows a notification outside the window. Must not block.
pub trait Notifier: Send + Sync {
    fn notify(&self, notification: &Notification);
}

/// A notifier that does nothing (no OS notification available).
pub struct NoNotifier;

impl Notifier for NoNotifier {
    fn notify(&self, _: &Notification) {}
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchState {
    /// Logging in / opening the probe.
    Opening,
    /// Looking every [`INTERVAL`].
    Waiting {
        /// Looks made so far.
        checks: u32,
        /// Why the last look gave no answer, if it did not.
        last_error: Option<ErrorKind>,
    },
    /// The condition held; the notification was sent. Final.
    Fired,
    /// [`LIMIT`] passed without the condition holding. Final.
    Expired,
    /// The probe could not be opened, or the session was lost. Final.
    Failed { kind: ErrorKind, detail: String },
    /// The login was not attempted (credential stopped, BMC in back-off);
    /// the text is the runner's reason. Final.
    Refused(String),
    /// The user stopped it. Final.
    Cancelled,
}

impl WatchState {
    pub fn is_final(&self) -> bool {
        !matches!(self, WatchState::Opening | WatchState::Waiting { .. })
    }
}

/// One watch, for display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchView {
    pub bmc_id: String,
    pub bmc_name: String,
    pub what: WatchFor,
    pub state: WatchState,
    /// When the watch stops itself; `None` while it is still opening.
    pub ends_at: Option<Instant>,
}

/// What to watch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchSpec {
    pub bmc_id: String,
    pub bmc_name: String,
    pub what: WatchFor,
    /// The guard key of the credential the probe logs in with; `None` for a
    /// probe that does not log in ([`WatchFor::Reachable`]).
    pub key: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum WatchError {
    #[error("this BMC is already being watched")]
    AlreadyWatching,
    #[error("too many watches (at most {MAX_WATCHES})")]
    TooMany,
}

struct Entry {
    view: WatchView,
    cancel: CancelToken,
    /// Tells one watch on a BMC from the next.
    serial: u64,
}

#[derive(Default)]
struct Table {
    entries: HashMap<String, Entry>,
    next_serial: u64,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Transient: the BMC may just be restarting. Anything else means the
/// session is gone or was never usable.
fn worth_waiting(kind: ErrorKind) -> bool {
    matches!(kind, ErrorKind::Timeout | ErrorKind::Unreachable)
}

/// The watches of the application.
#[derive(Clone)]
pub struct Watches {
    guard: Arc<AuthGuard>,
    notifier: Arc<dyn Notifier>,
    table: Arc<Mutex<Table>>,
    /// Called after every change of a watch's state (to repaint).
    changed: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl Watches {
    pub fn new(guard: Arc<AuthGuard>, notifier: Arc<dyn Notifier>) -> Self {
        Self {
            guard,
            notifier,
            table: Arc::default(),
            changed: None,
        }
    }

    pub fn on_change(mut self, changed: Arc<dyn Fn() + Send + Sync>) -> Self {
        self.changed = Some(changed);
        self
    }

    /// All watches, running and finished, by BMC title.
    pub fn snapshot(&self) -> Vec<WatchView> {
        let mut views: Vec<WatchView> = lock(&self.table)
            .entries
            .values()
            .map(|e| e.view.clone())
            .collect();
        views.sort_by(|a, b| (&a.bmc_name, &a.bmc_id).cmp(&(&b.bmc_name, &b.bmc_id)));
        views
    }

    pub fn get(&self, bmc_id: &str) -> Option<WatchView> {
        lock(&self.table)
            .entries
            .get(bmc_id)
            .map(|e| e.view.clone())
    }

    /// Stops a running watch. Its session is logged out by its task.
    pub fn cancel(&self, bmc_id: &str) {
        if let Some(entry) = lock(&self.table).entries.get(bmc_id) {
            entry.cancel.cancel();
        }
    }

    /// Removes a finished watch from the list (the user has seen it).
    /// Returns false for a watch that is still running.
    pub fn dismiss(&self, bmc_id: &str) -> bool {
        let mut table = lock(&self.table);
        match table.entries.get(bmc_id) {
            Some(entry) if entry.view.state.is_final() => {
                table.entries.remove(bmc_id);
                true
            }
            _ => false,
        }
    }

    /// Starts a watch. `open` makes the probe: for a watch that needs a
    /// login this is the one login of the whole watch. Must be called inside
    /// a tokio runtime; the watch runs as a task of its own.
    pub fn start<F, Fut>(&self, spec: WatchSpec, open: F) -> Result<(), WatchError>
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = Result<Box<dyn WatchProbe>, Error>> + Send + 'static,
    {
        let cancel = CancelToken::new();
        let serial = {
            let mut table = lock(&self.table);
            if let Some(entry) = table.entries.get(&spec.bmc_id)
                && !entry.view.state.is_final()
            {
                return Err(WatchError::AlreadyWatching);
            }
            let running = table
                .entries
                .values()
                .filter(|e| !e.view.state.is_final())
                .count();
            if running >= MAX_WATCHES {
                return Err(WatchError::TooMany);
            }
            table.next_serial += 1;
            let serial = table.next_serial;
            table.entries.insert(
                spec.bmc_id.clone(),
                Entry {
                    view: WatchView {
                        bmc_id: spec.bmc_id.clone(),
                        bmc_name: spec.bmc_name.clone(),
                        what: spec.what,
                        state: WatchState::Opening,
                        ends_at: None,
                    },
                    cancel: cancel.clone(),
                    serial,
                },
            );
            serial
        };
        self.tell();
        let watches = self.clone();
        tokio::spawn(async move {
            let last = watches.watch(&spec, serial, cancel, open).await;
            watches.set(&spec.bmc_id, serial, last, None);
        });
        Ok(())
    }

    fn tell(&self) {
        if let Some(changed) = &self.changed {
            changed();
        }
    }

    fn set(&self, bmc_id: &str, serial: u64, state: WatchState, ends_at: Option<Instant>) {
        {
            let mut table = lock(&self.table);
            let Some(entry) = table.entries.get_mut(bmc_id) else {
                return;
            };
            if entry.serial != serial {
                return;
            }
            entry.view.state = state;
            if ends_at.is_some() {
                entry.view.ends_at = ends_at;
            }
        }
        self.tell();
    }

    /// The whole life of one watch; returns its final state.
    async fn watch<F, Fut>(
        &self,
        spec: &WatchSpec,
        serial: u64,
        cancel: CancelToken,
        open: F,
    ) -> WatchState
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: Future<Output = Result<Box<dyn WatchProbe>, Error>> + Send + 'static,
    {
        // The one login, as a one-target run of the bulk runner: it asks the
        // guard first and reports the result to it.
        let opened: Arc<Mutex<Option<Box<dyn WatchProbe>>>> = Arc::default();
        let open = Arc::new(Mutex::new(Some(open)));
        let slot = opened.clone();
        let target = JobTarget {
            bmc_id: spec.bmc_id.clone(),
            label: spec.bmc_name.clone(),
            key: spec.key.clone(),
        };
        let options = JobOptions {
            concurrency: 1,
            stagger: Duration::ZERO,
            canary: false,
            halt_on_failure: false,
            block: None,
        };
        let results = JobRunner::new(self.guard.clone())
            .run(vec![target], options, cancel.clone(), None, move |_| {
                let open = lock(&open).take();
                let slot = slot.clone();
                async move {
                    let Some(open) = open else {
                        return Err(Error::new(ErrorKind::Local, "a watch opens only once"));
                    };
                    let probe = open().await?;
                    *lock(&slot) = Some(probe);
                    Ok(Done::Done)
                }
            })
            .await;
        let probe = lock(&opened).take();
        let outcome = results.into_iter().next().map(|r| r.outcome);
        let Some(mut probe) = probe else {
            return match outcome {
                Some(Outcome::Failed { kind, detail }) => WatchState::Failed { kind, detail },
                Some(Outcome::Cancelled) => WatchState::Cancelled,
                Some(Outcome::NotRun(reason)) => WatchState::Refused(reason),
                _ => WatchState::Failed {
                    kind: ErrorKind::Local,
                    detail: "the watch could not be opened".into(),
                },
            };
        };

        let deadline = Instant::now() + LIMIT;
        let mut checks = 0u32;
        let last = loop {
            if cancel.is_cancelled() {
                break WatchState::Cancelled;
            }
            let answer = tokio::select! {
                answer = tokio::time::timeout(INTERVAL, probe.check()) => answer
                    .unwrap_or_else(|_| Err(Error::new(ErrorKind::Timeout, "no answer"))),
                _ = cancel.cancelled() => break WatchState::Cancelled,
            };
            checks += 1;
            let last_error = match answer {
                Ok(true) => {
                    self.notifier.notify(&Notification {
                        bmc_id: spec.bmc_id.clone(),
                        bmc_name: spec.bmc_name.clone(),
                        what: spec.what,
                    });
                    break WatchState::Fired;
                }
                Ok(false) => None,
                Err(e) if worth_waiting(e.kind) => Some(e.kind),
                Err(e) => {
                    break WatchState::Failed {
                        kind: e.kind,
                        detail: e.detail,
                    };
                }
            };
            self.set(
                &spec.bmc_id,
                serial,
                WatchState::Waiting { checks, last_error },
                Some(deadline),
            );
            let next = Instant::now() + INTERVAL;
            if next > deadline {
                break WatchState::Expired;
            }
            tokio::select! {
                _ = tokio::time::sleep_until(next) => {}
                _ = cancel.cancelled() => break WatchState::Cancelled,
            }
        };
        probe.close().await;
        last
    }
}
