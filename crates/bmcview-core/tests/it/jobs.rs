//! The bulk runner, checked against a fake operation that records when it
//! was started and when it ended for which BMC. Those recorded instants (on
//! tokio's paused clock, so they are exact) are the artefact.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bmcview_core::guard::AuthGuard;
use bmcview_core::jobs::{
    CANARY_FAILED, CREDENTIAL_STOPPED, CancelToken, Done, HALTED, JobOptions, JobRunner, JobTarget,
    Outcome, Progress, TargetResult,
};
use bmcview_driver_api::{Error, ErrorKind};
use tokio::sync::mpsc;
use tokio::time::Instant;

#[derive(Debug, Clone)]
struct Call {
    bmc: String,
    start: Instant,
    end: Option<Instant>,
}

/// The fake side: records every invocation and answers as scripted.
#[derive(Clone)]
struct Fake {
    calls: Arc<Mutex<Vec<Call>>>,
    answers: Arc<Mutex<HashMap<String, Result<Done, Error>>>>,
    takes: Duration,
}

impl Fake {
    fn new(takes: Duration) -> Self {
        Self {
            calls: Arc::default(),
            answers: Arc::default(),
            takes,
        }
    }

    fn answer(&self, bmc: &str, result: Result<Done, Error>) {
        self.answers.lock().unwrap().insert(bmc.to_owned(), result);
    }

    fn fail(&self, bmc: &str, kind: ErrorKind) {
        self.answer(bmc, Err(Error::new(kind, "scripted failure")));
    }

    async fn operate(self, target: JobTarget) -> Result<Done, Error> {
        let slot = {
            let mut calls = self.calls.lock().unwrap();
            calls.push(Call {
                bmc: target.bmc_id.clone(),
                start: Instant::now(),
                end: None,
            });
            calls.len() - 1
        };
        tokio::time::sleep(self.takes).await;
        self.calls.lock().unwrap()[slot].end = Some(Instant::now());
        self.answers
            .lock()
            .unwrap()
            .get(&target.bmc_id)
            .cloned()
            .unwrap_or(Ok(Done::Done))
    }

    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }

    fn count(&self, bmc: &str) -> usize {
        self.calls().iter().filter(|c| c.bmc == bmc).count()
    }

    fn call(&self, bmc: &str) -> Call {
        let calls: Vec<Call> = self.calls().into_iter().filter(|c| c.bmc == bmc).collect();
        assert_eq!(calls.len(), 1, "{bmc} was called {} times", calls.len());
        calls[0].clone()
    }

    /// The most calls that were under way at one moment.
    fn max_in_flight(&self) -> usize {
        let calls = self.calls();
        calls
            .iter()
            .map(|c| {
                calls
                    .iter()
                    .filter(|o| o.start <= c.start && o.end.expect("ended") > c.start)
                    .count()
            })
            .max()
            .unwrap_or(0)
    }

    /// The least time between two consecutive starts.
    fn min_spacing(&self) -> Duration {
        let mut starts: Vec<Instant> = self.calls().iter().map(|c| c.start).collect();
        starts.sort();
        starts
            .windows(2)
            .map(|w| w[1] - w[0])
            .min()
            .expect("at least two calls")
    }
}

fn target(bmc: &str, key: Option<&str>) -> JobTarget {
    JobTarget {
        bmc_id: bmc.to_owned(),
        label: format!("label of {bmc}"),
        key: key.map(str::to_owned),
    }
}

fn options(concurrency: usize, stagger_ms: u64, canary: bool, halt: bool) -> JobOptions {
    JobOptions {
        concurrency,
        stagger: Duration::from_millis(stagger_ms),
        canary,
        halt_on_failure: halt,
        block: None,
    }
}

async fn run(
    guard: &Arc<AuthGuard>,
    fake: &Fake,
    targets: Vec<JobTarget>,
    options: JobOptions,
) -> Vec<TargetResult> {
    let fake = fake.clone();
    JobRunner::new(guard.clone())
        .run(targets, options, CancelToken::new(), None, move |t| {
            fake.clone().operate(t)
        })
        .await
}

fn outcomes(results: &[TargetResult]) -> Vec<Outcome> {
    results.iter().map(|r| r.outcome.clone()).collect()
}

fn not_run(reason: &str) -> Outcome {
    Outcome::NotRun(reason.to_owned())
}

#[tokio::test(start_paused = true)]
async fn the_cap_and_the_stagger_hold() {
    let guard = Arc::new(AuthGuard::new());
    let fake = Fake::new(Duration::from_secs(1));
    let targets: Vec<JobTarget> = (0..10).map(|n| target(&format!("b{n}"), None)).collect();
    let results = run(&guard, &fake, targets.clone(), options(3, 100, false, true)).await;

    // One result per target, in the order given, and one call each.
    assert_eq!(results.len(), 10);
    for (r, t) in results.iter().zip(&targets) {
        assert_eq!(&r.target, t);
        assert_eq!(r.outcome, Outcome::Ok);
        assert_eq!(fake.count(&t.bmc_id), 1);
    }
    // The cap is reached (so the run really is concurrent) and never passed.
    assert_eq!(fake.max_in_flight(), 3);
    assert!(
        fake.min_spacing() >= Duration::from_millis(100),
        "{:?}",
        fake.min_spacing()
    );
    // And the stagger is not simply "one after the other".
    assert!(fake.min_spacing() < Duration::from_secs(1));
}

#[tokio::test(start_paused = true)]
async fn the_stagger_holds_when_operations_are_instant() {
    let guard = Arc::new(AuthGuard::new());
    let fake = Fake::new(Duration::ZERO);
    let targets: Vec<JobTarget> = (0..6).map(|n| target(&format!("b{n}"), None)).collect();
    let begun = Instant::now();
    run(&guard, &fake, targets, options(4, 2000, false, true)).await;
    assert_eq!(fake.calls().len(), 6);
    assert_eq!(fake.min_spacing(), Duration::from_secs(2));
    assert_eq!(begun.elapsed(), Duration::from_secs(10));
}

#[tokio::test(start_paused = true)]
async fn the_default_options_are_the_careful_ones() {
    let o = JobOptions::default();
    assert_eq!(o.concurrency, 1);
    assert_eq!(o.stagger, Duration::from_secs(2));
    assert!(o.canary && o.halt_on_failure);
    let guard = Arc::new(AuthGuard::new());
    let fake = Fake::new(Duration::from_millis(500));
    let targets: Vec<JobTarget> = (0..4)
        .map(|n| target(&format!("b{n}"), Some("k")))
        .collect();
    run(&guard, &fake, targets, o).await;
    assert_eq!(fake.max_in_flight(), 1);
    assert_eq!(fake.min_spacing(), Duration::from_secs(2));
}

#[tokio::test(start_paused = true)]
async fn the_canary_of_each_credential_ends_before_the_rest_starts() {
    let guard = Arc::new(AuthGuard::new());
    let fake = Fake::new(Duration::from_secs(1));
    let a = ["a0", "a1", "a2", "a3", "a4"];
    let b = ["b0", "b1", "b2"];
    // Interleaved, so neither key is simply first.
    let order = ["a0", "b0", "a1", "b1", "a2", "b2", "a3", "a4"];
    let targets: Vec<JobTarget> = order
        .iter()
        .map(|id| target(id, Some(if id.starts_with('a') { "A" } else { "B" })))
        .collect();
    let results = run(&guard, &fake, targets, options(4, 10, true, true)).await;
    assert!(results.iter().all(|r| r.outcome == Outcome::Ok));

    for group in [&a[..], &b[..]] {
        let canary_end = fake.call(group[0]).end.unwrap();
        for rest in &group[1..] {
            let start = fake.call(rest).start;
            assert!(
                start >= canary_end,
                "{rest} started before its canary ended"
            );
        }
    }
    // The two canaries ran side by side (a canary holds back only its own
    // key), and after them the rest ran concurrently.
    assert!(fake.call("b0").start < fake.call("a0").end.unwrap());
    assert_eq!(fake.max_in_flight(), 4);
}

#[tokio::test(start_paused = true)]
async fn a_failed_canary_stops_its_credential_only() {
    let guard = Arc::new(AuthGuard::new());
    let fake = Fake::new(Duration::from_secs(1));
    // Not an authentication failure: the guard stays out of it.
    fake.fail("a0", ErrorKind::Timeout);
    let targets = vec![
        target("a0", Some("A")),
        target("a1", Some("A")),
        target("b0", Some("B")),
        target("a2", Some("A")),
        target("b1", Some("B")),
        target("n0", None),
    ];
    let results = run(&guard, &fake, targets, options(4, 10, true, false)).await;
    assert_eq!(
        outcomes(&results),
        [
            Outcome::Failed {
                kind: ErrorKind::Timeout,
                detail: "scripted failure".into()
            },
            not_run(CANARY_FAILED),
            Outcome::Ok,
            not_run(CANARY_FAILED),
            Outcome::Ok,
            Outcome::Ok,
        ]
    );
    assert_eq!(fake.count("a0"), 1);
    assert_eq!(fake.count("a1") + fake.count("a2"), 0);
    assert_eq!(fake.count("b0") + fake.count("b1") + fake.count("n0"), 3);
    assert_eq!(guard.tripped("A"), None);
}

#[tokio::test(start_paused = true)]
async fn a_canary_that_did_nothing_proves_nothing() {
    let guard = Arc::new(AuthGuard::new());
    let fake = Fake::new(Duration::from_secs(1));
    fake.answer("a0", Ok(Done::Skipped("already off".into())));
    let targets: Vec<JobTarget> = ["a0", "a1", "a2", "a3"]
        .iter()
        .map(|id| target(id, Some("A")))
        .collect();
    let results = run(&guard, &fake, targets, options(4, 0, true, true)).await;
    assert_eq!(results[0].outcome, Outcome::Skipped("already off".into()));
    assert!(results[1..].iter().all(|r| r.outcome == Outcome::Ok));
    // a1 took over as canary: a2 and a3 waited for it.
    let a1_end = fake.call("a1").end.unwrap();
    assert!(fake.call("a1").start >= fake.call("a0").end.unwrap());
    assert!(fake.call("a2").start >= a1_end);
    assert!(fake.call("a3").start >= a1_end);
}

#[tokio::test(start_paused = true)]
async fn nothing_starts_after_cancel() {
    let guard = Arc::new(AuthGuard::new());
    let fake = Fake::new(Duration::from_secs(1));
    let targets: Vec<JobTarget> = (0..6).map(|n| target(&format!("b{n}"), None)).collect();
    let cancel = CancelToken::new();
    let (tx, mut rx) = mpsc::unbounded_channel();
    let runner = JobRunner::new(guard.clone());
    let op = fake.clone();
    let running = runner.run(
        targets,
        options(1, 0, false, true),
        cancel.clone(),
        Some(tx),
        move |t| op.clone().operate(t),
    );
    let cancelling = async {
        // In the middle of the second operation.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        cancel.cancel();
        Instant::now()
    };
    let (results, cancelled_at) = tokio::join!(running, cancelling);

    assert_eq!(
        outcomes(&results),
        [
            Outcome::Ok,
            // Under way when cancel came: it is allowed to finish.
            Outcome::Ok,
            Outcome::Cancelled,
            Outcome::Cancelled,
            Outcome::Cancelled,
            Outcome::Cancelled,
        ]
    );
    let calls = fake.calls();
    assert_eq!(calls.len(), 2, "{calls:?}");
    assert!(calls.iter().all(|c| c.start < cancelled_at));
    assert!(calls.iter().all(|c| c.end.is_some()));
    for n in 2..6 {
        assert_eq!(fake.count(&format!("b{n}")), 0);
    }
    assert!(cancel.is_cancelled());

    // The progress stream tells the same story: two starts, and exactly one
    // "finished" per target.
    let mut started = Vec::new();
    let mut finished = HashMap::new();
    while let Ok(p) = rx.try_recv() {
        match p {
            Progress::Started { index } => started.push(index),
            Progress::Finished { index, outcome } => {
                assert!(
                    finished.insert(index, outcome).is_none(),
                    "{index} finished twice"
                );
            }
        }
    }
    assert_eq!(started, [0, 1]);
    assert_eq!(finished.len(), 6);
    for (i, r) in results.iter().enumerate() {
        assert_eq!(finished[&i], r.outcome);
    }
}

#[tokio::test(start_paused = true)]
async fn a_run_cancelled_beforehand_calls_nothing() {
    let guard = Arc::new(AuthGuard::new());
    let fake = Fake::new(Duration::from_secs(1));
    let cancel = CancelToken::new();
    cancel.cancel();
    let op = fake.clone();
    let results = JobRunner::new(guard)
        .run(
            vec![target("b0", Some("k")), target("b1", None)],
            options(2, 0, true, true),
            cancel,
            None,
            move |t| op.clone().operate(t),
        )
        .await;
    assert_eq!(outcomes(&results), [Outcome::Cancelled, Outcome::Cancelled]);
    assert_eq!(fake.calls().len(), 0);
}

#[tokio::test(start_paused = true)]
async fn the_first_failure_halts_the_run() {
    let guard = Arc::new(AuthGuard::new());
    let fake = Fake::new(Duration::from_secs(1));
    fake.fail("b1", ErrorKind::Protocol);
    let targets: Vec<JobTarget> = (0..5).map(|n| target(&format!("b{n}"), None)).collect();
    let results = run(&guard, &fake, targets.clone(), options(1, 0, false, true)).await;
    assert_eq!(
        outcomes(&results),
        [
            Outcome::Ok,
            Outcome::Failed {
                kind: ErrorKind::Protocol,
                detail: "scripted failure".into()
            },
            not_run(HALTED),
            not_run(HALTED),
            not_run(HALTED),
        ]
    );
    assert_eq!(fake.calls().len(), 2);
    for n in 2..5 {
        assert_eq!(fake.count(&format!("b{n}")), 0);
    }

    // The same run without the rail goes on.
    let fake = Fake::new(Duration::from_secs(1));
    fake.fail("b1", ErrorKind::Protocol);
    let results = run(&guard, &fake, targets, options(1, 0, false, false)).await;
    assert_eq!(
        results.iter().filter(|r| r.outcome == Outcome::Ok).count(),
        4
    );
    assert_eq!(fake.calls().len(), 5);
}

#[tokio::test(start_paused = true)]
async fn a_halt_lets_work_in_flight_finish() {
    let guard = Arc::new(AuthGuard::new());
    let fake = Fake::new(Duration::from_secs(1));
    fake.fail("b0", ErrorKind::Unreachable);
    let targets: Vec<JobTarget> = (0..6).map(|n| target(&format!("b{n}"), None)).collect();
    let results = run(&guard, &fake, targets, options(3, 100, false, true)).await;
    // b0, b1, b2 were under way when b0 failed at t=1 s.
    assert!(results[0].outcome.is_failure());
    assert_eq!(results[1].outcome, Outcome::Ok);
    assert_eq!(results[2].outcome, Outcome::Ok);
    assert_eq!(outcomes(&results[3..]), vec![not_run(HALTED); 3]);
    assert_eq!(fake.calls().len(), 3);
    assert!(fake.calls().iter().all(|c| c.end.is_some()));
}

#[tokio::test(start_paused = true)]
async fn a_refused_login_stops_its_credential_and_not_another() {
    let guard = Arc::new(AuthGuard::new());
    let fake = Fake::new(Duration::from_secs(1));
    fake.fail("a0", ErrorKind::AuthFailed);
    let order = ["a0", "b0", "a1", "b1", "a2", "b2", "n0"];
    let key = |id: &str| match &id[..1] {
        "a" => Some("A"),
        "b" => Some("B"),
        _ => None,
    };
    let targets: Vec<JobTarget> = order.iter().map(|id| target(id, key(id))).collect();
    // No canary and no halt: this is the guard alone.
    let results = run(&guard, &fake, targets, options(1, 0, false, false)).await;
    assert_eq!(
        outcomes(&results),
        [
            Outcome::Failed {
                kind: ErrorKind::AuthFailed,
                detail: "scripted failure".into()
            },
            Outcome::Ok,
            not_run(CREDENTIAL_STOPPED),
            Outcome::Ok,
            not_run(CREDENTIAL_STOPPED),
            Outcome::Ok,
            Outcome::Ok,
        ]
    );
    assert_eq!(fake.count("a0"), 1);
    assert_eq!(
        fake.count("a1") + fake.count("a2"),
        0,
        "the BMCs never saw a login"
    );
    for id in ["b0", "b1", "b2", "n0"] {
        assert_eq!(fake.count(id), 1);
    }
    // The guard is left tripped for the whole application, not just this run.
    assert_eq!(
        guard.tripped("A").map(|t| t.kind),
        Some(ErrorKind::AuthFailed)
    );
    assert_eq!(guard.tripped("B"), None);
    assert!(guard.blocked_for("a0").is_some());

    // A second run with the same key calls nothing until someone re-arms.
    let again = Fake::new(Duration::from_secs(1));
    let targets = vec![target("a1", Some("A")), target("a2", Some("A"))];
    let results = run(&guard, &again, targets.clone(), JobOptions::default()).await;
    assert_eq!(outcomes(&results), vec![not_run(CREDENTIAL_STOPPED); 2]);
    assert_eq!(again.calls().len(), 0);
    guard.rearm("A");
    let results = run(&guard, &again, targets, JobOptions::default()).await;
    assert_eq!(outcomes(&results), [Outcome::Ok, Outcome::Ok]);
    assert_eq!(again.calls().len(), 2);
}

#[tokio::test(start_paused = true)]
async fn with_a_canary_a_wrong_password_reaches_exactly_one_bmc() {
    let guard = Arc::new(AuthGuard::new());
    let fake = Fake::new(Duration::from_secs(1));
    let ids: Vec<String> = (0..50).map(|n| format!("b{n}")).collect();
    for id in &ids {
        fake.fail(id, ErrorKind::AuthFailed);
    }
    let targets: Vec<JobTarget> = ids
        .iter()
        .map(|id| target(id, Some("profile:lab")))
        .collect();
    let results = run(&guard, &fake, targets, options(8, 0, true, false)).await;
    assert_eq!(fake.calls().len(), 1, "one failed login in the whole fleet");
    assert_eq!(fake.count("b0"), 1);
    assert!(results[0].outcome.is_failure());
    assert_eq!(
        outcomes(&results[1..]),
        vec![not_run(CREDENTIAL_STOPPED); 49]
    );
}

#[tokio::test(start_paused = true)]
async fn a_panicking_operation_is_a_failure_not_a_crash() {
    let guard = Arc::new(AuthGuard::new());
    let results = JobRunner::new(guard)
        .run(
            vec![target("b0", None), target("b1", None)],
            options(1, 0, false, false),
            CancelToken::new(),
            None,
            |t| async move {
                if t.bmc_id == "b0" {
                    panic!("scripted panic");
                }
                Ok(Done::Done)
            },
        )
        .await;
    assert!(matches!(
        &results[0].outcome,
        Outcome::Failed {
            kind: ErrorKind::Local,
            ..
        }
    ));
    assert_eq!(results[1].outcome, Outcome::Ok);
}
