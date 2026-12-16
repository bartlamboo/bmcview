//! The one runner for work on several BMCs.
//!
//! Every multi-BMC feature (bulk power, refresh, detection, mounting on a
//! selection) hands its targets and one operation to [`JobRunner::run`]; no
//! feature loops over BMCs itself. The runner owns the rails: a frozen target
//! list, a cap on work in flight, a minimum time between starts, a canary per
//! credential, halt on the first failure, cancel, and the lockout guard.
//!
//! Work that is already in flight is never cut off: cancel, halt and a
//! tripped credential only stop targets that have not started. (A power
//! action or a login that is half done must finish and leave cleanly.) For
//! the same reason, do not drop the future of `run`; cancel it.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use bmcview_driver_api::{Error, ErrorKind};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

use crate::guard::{AuthGuard, Blocked};

/// Reason texts of [`Outcome::NotRun`].
pub const CREDENTIAL_STOPPED: &str = "credential stopped";
pub const CANARY_FAILED: &str = "the first BMC of this credential failed";
pub const HALTED: &str = "halted after a failure";

/// One BMC in a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobTarget {
    pub bmc_id: String,
    /// What the result table shows (the BMC's title).
    pub label: String,
    /// The credential the operation logs in with (see
    /// `credentials::guard_key`). `None` = the operation does not log in
    /// (an unauthenticated probe): no guard, no canary.
    pub key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobOptions {
    /// Most operations in flight at once (at least 1).
    pub concurrency: usize,
    /// Least time between two starts.
    pub stagger: Duration,
    /// The first target of each credential runs alone and must succeed
    /// before the others with that credential start.
    pub canary: bool,
    /// The first failure of any kind stops everything not yet started.
    pub halt_on_failure: bool,
    /// Countdown for a BMC that refuses a login; `None` = the guard's
    /// default.
    pub block: Option<Duration>,
}

impl Default for JobOptions {
    /// The careful setting: one at a time, 2 s apart, canary, halt.
    fn default() -> Self {
        Self {
            concurrency: 1,
            stagger: Duration::from_secs(2),
            canary: true,
            halt_on_failure: true,
            block: None,
        }
    }
}

/// What an operation that did not fail reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Done {
    Done,
    /// Nothing was needed (e.g. already in the requested state).
    Skipped(String),
}

/// The result for one target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    Failed {
        kind: ErrorKind,
        detail: String,
    },
    /// The operation ran and found nothing to do.
    Skipped(String),
    /// Not started because the run was cancelled.
    Cancelled,
    /// Not started, for the reason given; the operation was not called.
    NotRun(String),
}

impl Outcome {
    pub fn is_failure(&self) -> bool {
        matches!(self, Outcome::Failed { .. })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetResult {
    pub target: JobTarget,
    pub outcome: Outcome,
}

/// What a run reports while it runs. `index` is the position in the target
/// list. Every target gets exactly one `Finished`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Progress {
    Started { index: usize },
    Finished { index: usize, outcome: Outcome },
}

/// Stops a run from outside. Clones share the state.
#[derive(Clone)]
pub struct CancelToken(Arc<watch::Sender<bool>>);

impl CancelToken {
    pub fn new() -> Self {
        Self(Arc::new(watch::Sender::new(false)))
    }

    pub fn cancel(&self) {
        self.0.send_replace(true);
    }

    pub fn is_cancelled(&self) -> bool {
        *self.0.borrow()
    }

    /// Resolves once cancelled.
    pub async fn cancelled(&self) {
        let mut rx = self.0.subscribe();
        // The sender lives in `self`, so this cannot fail.
        let _ = rx.wait_for(|cancelled| *cancelled).await;
    }
}

impl Default for CancelToken {
    fn default() -> Self {
        Self::new()
    }
}

enum Canary {
    Running(usize),
    Passed,
    Failed,
}

enum Pick {
    Start,
    Wait,
    Drop(Outcome),
}

pub struct JobRunner {
    guard: Arc<AuthGuard>,
}

struct Run<'a> {
    guard: &'a AuthGuard,
    targets: &'a [JobTarget],
    options: &'a JobOptions,
    outcomes: Vec<Option<Outcome>>,
    pending: VecDeque<usize>,
    canaries: HashMap<String, Canary>,
    progress: Option<mpsc::UnboundedSender<Progress>>,
}

impl Run<'_> {
    fn tell(&self, progress: Progress) {
        if let Some(tx) = &self.progress {
            let _ = tx.send(progress);
        }
    }

    fn finish(&mut self, index: usize, outcome: Outcome) {
        self.tell(Progress::Finished {
            index,
            outcome: outcome.clone(),
        });
        self.outcomes[index] = Some(outcome);
    }

    fn drain(&mut self, outcome: Outcome) {
        while let Some(index) = self.pending.pop_front() {
            self.finish(index, outcome.clone());
        }
    }

    /// May this target start now?
    fn pick(&self, index: usize) -> Pick {
        let target = &self.targets[index];
        let Some(key) = &target.key else {
            return Pick::Start;
        };
        match self.guard.permit_bmc(key, &target.bmc_id) {
            Err(Blocked::CredentialStopped { .. }) => {
                return Pick::Drop(Outcome::NotRun(CREDENTIAL_STOPPED.into()));
            }
            Err(blocked @ Blocked::Countdown { .. }) => {
                return Pick::Drop(Outcome::NotRun(blocked.to_string()));
            }
            // The permit is for the login the operation is about to make.
            Ok(_permit) => {}
        }
        if !self.options.canary {
            return Pick::Start;
        }
        match self.canaries.get(key) {
            None | Some(Canary::Passed) => Pick::Start,
            Some(Canary::Running(_)) => Pick::Wait,
            Some(Canary::Failed) => Pick::Drop(Outcome::NotRun(CANARY_FAILED.into())),
        }
    }

    /// Position in `pending` of the first target that may start, after
    /// removing the ones that never will.
    fn next(&mut self) -> Option<usize> {
        let mut at = 0;
        while at < self.pending.len() {
            let index = self.pending[at];
            match self.pick(index) {
                Pick::Start => return Some(at),
                Pick::Wait => at += 1,
                Pick::Drop(outcome) => {
                    self.pending.remove(at);
                    self.finish(index, outcome);
                }
            }
        }
        None
    }

    fn completed(&mut self, index: usize, result: Result<Done, Error>) {
        let target = &self.targets[index];
        if let Some(key) = &target.key {
            self.guard
                .report_bmc(key, &target.bmc_id, &result, self.options.block);
            if matches!(self.canaries.get(key), Some(Canary::Running(i)) if *i == index) {
                match &result {
                    Ok(Done::Done) => {
                        self.canaries.insert(key.clone(), Canary::Passed);
                    }
                    // A skip proved nothing: the next target is the canary.
                    Ok(Done::Skipped(_)) => {
                        self.canaries.remove(key);
                    }
                    Err(_) => {
                        self.canaries.insert(key.clone(), Canary::Failed);
                    }
                }
            }
        }
        let outcome = match result {
            Ok(Done::Done) => Outcome::Ok,
            Ok(Done::Skipped(reason)) => Outcome::Skipped(reason),
            Err(e) => Outcome::Failed {
                kind: e.kind,
                detail: e.detail,
            },
        };
        let failed = outcome.is_failure();
        self.finish(index, outcome);
        if failed && self.options.halt_on_failure {
            self.drain(Outcome::NotRun(HALTED.into()));
        }
    }
}

impl JobRunner {
    pub fn new(guard: Arc<AuthGuard>) -> Self {
        Self { guard }
    }

    /// Runs `operation` for every target and returns one result per target,
    /// in the order of `targets`. The list is taken by value: it cannot
    /// change while the run is under way.
    pub async fn run<F, Fut>(
        &self,
        targets: Vec<JobTarget>,
        options: JobOptions,
        cancel: CancelToken,
        progress: Option<mpsc::UnboundedSender<Progress>>,
        operation: F,
    ) -> Vec<TargetResult>
    where
        F: Fn(JobTarget) -> Fut,
        Fut: Future<Output = Result<Done, Error>> + Send + 'static,
    {
        let cap = options.concurrency.max(1);
        let mut run = Run {
            guard: &self.guard,
            targets: &targets,
            options: &options,
            outcomes: vec![None; targets.len()],
            pending: (0..targets.len()).collect(),
            canaries: HashMap::new(),
            progress,
        };
        let mut in_flight: JoinSet<Result<Done, Error>> = JoinSet::new();
        let mut task_index = HashMap::new();
        let mut last_start: Option<Instant> = None;
        let mut cancel_seen = false;

        loop {
            let next = if in_flight.len() < cap {
                run.next()
            } else {
                None
            };
            if next.is_none() && in_flight.is_empty() {
                break;
            }
            let ready_at = last_start.map_or_else(Instant::now, |t| t + options.stagger);
            tokio::select! {
                biased;
                _ = cancel.cancelled(), if !cancel_seen => {
                    cancel_seen = true;
                    run.drain(Outcome::Cancelled);
                }
                Some(joined) = in_flight.join_next_with_id(), if !in_flight.is_empty() => {
                    let (id, result) = match joined {
                        Ok((id, result)) => (id, result),
                        Err(e) => (
                            e.id(),
                            Err(Error::new(ErrorKind::Local, "the operation panicked")),
                        ),
                    };
                    if let Some(index) = task_index.remove(&id) {
                        run.completed(index, result);
                    }
                }
                _ = tokio::time::sleep_until(ready_at), if next.is_some() => {
                    let Some(at) = next else { continue };
                    let index = run.pending[at];
                    // The guard may have been tripped from outside this run
                    // while we waited for the stagger.
                    match run.pick(index) {
                        Pick::Start => {}
                        Pick::Wait => continue,
                        Pick::Drop(outcome) => {
                            run.pending.remove(at);
                            run.finish(index, outcome);
                            continue;
                        }
                    }
                    run.pending.remove(at);
                    let target = targets[index].clone();
                    if options.canary
                        && let Some(key) = &target.key
                        && !run.canaries.contains_key(key)
                    {
                        run.canaries.insert(key.clone(), Canary::Running(index));
                    }
                    last_start = Some(Instant::now());
                    run.tell(Progress::Started { index });
                    let handle = in_flight.spawn(operation(target));
                    task_index.insert(handle.id(), index);
                }
            }
        }
        // Nothing can be left here; if a mistake above leaves something, say
        // so instead of reporting a success that did not happen.
        run.drain(Outcome::NotRun("not scheduled".into()));
        let outcomes = run.outcomes;
        targets
            .into_iter()
            .zip(outcomes)
            .map(|(target, outcome)| TargetResult {
                target,
                outcome: outcome.unwrap_or_else(|| Outcome::NotRun("not scheduled".into())),
            })
            .collect()
    }
}
