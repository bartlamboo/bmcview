//! Fleet status against fake BMCs on loopback: what the background check
//! may do (a handshake, nothing else, rarely) and what only a refresh does
//! (log in, through the bulk runner). The servers' records are the artefact.

use crate::fleetkit;

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bmcview_core::fleet::{
    self, Dot, Filter, Fleet, MAX_IN_FLIGHT, MIN_INTERVAL, Member, RETRY_INTERVAL, Reach, Row,
    SortBy, Status,
};
use bmcview_core::guard::{AuthGuard, ManualClock};
use bmcview_core::jobs::{CREDENTIAL_STOPPED, CancelToken, JobTarget, Outcome};
use bmcview_core::tofu::{self, PinStore};
use bmcview_driver_api::{ErrorKind, PowerState, Severity};
use fleetkit::{
    EVERYTHING, FakeHost, Gauge, HostOptions, Identity, Net, PASSWORD, TestDriver, creds,
    eventually, target,
};

struct Bench {
    net: Arc<Net>,
    pins: Arc<PinStore>,
    clock: Arc<ManualClock>,
    fleet: Arc<Fleet>,
}

fn bench() -> Bench {
    let net = Net::new();
    let pins = Arc::new(PinStore::in_memory());
    let clock = Arc::new(ManualClock::new());
    let fleet = Arc::new(Fleet::with_clock(
        net.clone(),
        pins.clone(),
        Arc::new(AuthGuard::new()),
        clock.clone(),
    ));
    Bench {
        net,
        pins,
        clock,
        fleet,
    }
}

impl Bench {
    fn member(&self, host: &str) -> Member {
        Member {
            bmc_id: format!("id-{host}"),
            label: host.to_owned(),
            target: target(host, &self.pins),
        }
    }

    /// Maps `address` to `host` and pins its certificate.
    fn add_pinned(&self, address: &str, host: &FakeHost) -> Member {
        self.net.map(address, host.port);
        self.pins
            .trust(&tofu::endpoint(address, 443), &host.fingerprint)
            .unwrap();
        self.member(address)
    }

    fn reach(&self, address: &str) -> Reach {
        self.fleet.status(&format!("id-{address}")).reach
    }
}

#[tokio::test]
async fn background_check_is_a_handshake_rarely_and_a_failed_one_is_tried_again_sooner() {
    assert_eq!(MIN_INTERVAL, Duration::from_secs(300));
    let b = bench();
    let good = FakeHost::start(&Identity::new()).await;
    let changed = FakeHost::start(&Identity::new()).await;
    let unpinned = FakeHost::start(&Identity::new()).await;
    let no_tls = FakeHost::start_with(
        &Identity::new(),
        HostOptions {
            tls: false,
            ..HostOptions::default()
        },
    )
    .await;
    let other = Identity::new().fingerprint();
    let mut members = vec![b.add_pinned("192.0.2.1", &good)];
    b.net.map("192.0.2.2", changed.port);
    b.pins
        .trust(&tofu::endpoint("192.0.2.2", 443), &other)
        .unwrap();
    b.net.map("192.0.2.3", unpinned.port);
    b.net.map("192.0.2.4", no_tls.port);
    b.net.map("192.0.2.5", fleetkit::closed_port().await);
    for address in [
        "192.0.2.2",
        "192.0.2.3",
        "192.0.2.4",
        "192.0.2.5",
        "192.0.2.6",
    ] {
        members.push(b.member(address));
    }
    let hosts = [&good, &changed, &unpinned, &no_tls];
    let changes = Arc::new(AtomicUsize::new(0));
    let counter = changes.clone();
    let on_change: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        counter.fetch_add(1, Ordering::SeqCst);
    });

    let poll = || {
        b.fleet
            .poll_due(members.clone(), CancelToken::new(), Some(on_change.clone()))
    };
    assert_eq!(poll().await, 6);
    assert_eq!(changes.load(Ordering::SeqCst), 6);

    assert_eq!(b.reach("192.0.2.1"), Reach::Reachable);
    assert_eq!(
        b.reach("192.0.2.2"),
        Reach::CertificateChanged {
            pinned: other.clone(),
            presented: changed.fingerprint.clone()
        }
    );
    assert_eq!(
        b.reach("192.0.2.3"),
        Reach::NotTrusted {
            fingerprint: unpinned.fingerprint.clone()
        }
    );
    assert!(matches!(b.reach("192.0.2.4"), Reach::Unreachable(_)));
    assert_eq!(
        b.reach("192.0.2.5"),
        Reach::Unreachable(ErrorKind::Unreachable)
    );
    assert_eq!(
        b.reach("192.0.2.6"),
        Reach::Unreachable(ErrorKind::Unreachable)
    );
    // Looking pins nothing and changes no pin.
    assert_eq!(b.pins.get(&tofu::endpoint("192.0.2.3", 443)), None);
    assert_eq!(b.pins.get(&tofu::endpoint("192.0.2.2", 443)), Some(other));

    // Nothing is due at once, however often the loop looks.
    for _ in 0..5 {
        assert_eq!(poll().await, 0);
    }
    let answered = ["192.0.2.1", "192.0.2.2", "192.0.2.3"];
    let silent = ["192.0.2.4", "192.0.2.5", "192.0.2.6"];
    let dials = |addresses: [&str; 3]| addresses.map(|a| b.net.dials_to(a));

    // The three that did not answer are tried again after 30 s, then after
    // 60 s, 120 s and 240 s more; the three that answered (a certificate
    // nobody trusted is an answer) only after five minutes.
    assert_eq!(RETRY_INTERVAL, Duration::from_secs(30));
    let mut at = 0;
    for (due, checks) in [(30, 2), (90, 3), (210, 4)] {
        b.clock.advance(Duration::from_secs(due - 1 - at));
        assert_eq!(poll().await, 0, "one second before {due} s");
        b.clock.advance(Duration::from_secs(1));
        at = due;
        assert_eq!(poll().await, 3, "at {due} s");
        assert_eq!(poll().await, 0);
        assert_eq!(dials(silent), [checks; 3]);
        assert_eq!(dials(answered), [1; 3]);
        assert!(matches!(b.reach("192.0.2.4"), Reach::Unreachable(_)));
    }
    b.clock.advance(Duration::from_secs(299 - at));
    assert_eq!(poll().await, 0);
    b.clock.advance(Duration::from_secs(1));
    assert_eq!(poll().await, 3);
    assert_eq!(dials(answered), [2; 3]);
    assert_eq!(dials(silent), [4; 3]);
    b.clock.advance(Duration::from_secs(149));
    assert_eq!(poll().await, 0);
    b.clock.advance(Duration::from_secs(1));
    assert_eq!(poll().await, 3);
    assert_eq!(dials(silent), [5; 3]);
    // From here on a BMC that stays silent is tried every five minutes too.
    b.clock.advance(Duration::from_secs(299));
    assert_eq!(poll().await, 3, "the three that answered");
    assert_eq!(dials(silent), [5; 3]);
    b.clock.advance(Duration::from_secs(1));
    assert_eq!(poll().await, 3);
    assert_eq!(dials(silent), [6; 3]);
    assert_eq!(dials(answered), [3; 3]);

    // The servers: a connection per check, and not one HTTP request.
    for (i, host) in hosts.iter().enumerate() {
        let requests = host.settled().await;
        assert_eq!(requests.len(), 0, "host {i} got {requests:?}");
    }
    assert_eq!(
        hosts.map(FakeHost::accepts),
        [3, 3, 3, 6],
        "connections per host"
    );
    // A handshake completes only with a certificate the pin store accepts.
    assert_eq!(good.handshakes(), 3);
    assert_eq!(no_tls.handshakes(), 0);
    assert_eq!(b.net.driver_dials().len(), 0);
}

#[test]
fn a_failed_check_waits_twice_as_long_each_time_up_to_five_minutes() {
    let seconds: Vec<u64> = (0..12).map(|n| fleet::wait_after(n).as_secs()).collect();
    assert_eq!(
        seconds,
        [300, 30, 60, 120, 240, 300, 300, 300, 300, 300, 300, 300]
    );
    assert_eq!(fleet::wait_after(u32::MAX), MIN_INTERVAL);
}

/// A connection that worked for something else (a console, a mount, a
/// diagnosis) turns the dot to reachable without a check, and the BMC is
/// then left alone for five minutes like one that passed its check.
#[tokio::test]
async fn a_connection_that_worked_makes_the_dot_reachable_and_postpones_the_check() {
    let b = bench();
    b.net.map("192.0.2.1", fleetkit::closed_port().await);
    let members = vec![b.member("192.0.2.1")];
    let poll = || b.fleet.poll_due(members.clone(), CancelToken::new(), None);

    // Never checked at all: the status is there all the same.
    b.fleet.seen("id-192.0.2.9");
    assert_eq!(b.reach("192.0.2.9"), Reach::Reachable);
    assert!(b.fleet.status("id-192.0.2.9").checked_at.is_some());

    assert_eq!(poll().await, 1);
    assert_eq!(
        b.reach("192.0.2.1"),
        Reach::Unreachable(ErrorKind::Unreachable)
    );
    b.clock.advance(Duration::from_secs(20));
    b.fleet.seen("id-192.0.2.1");
    assert_eq!(b.reach("192.0.2.1"), Reach::Reachable);
    assert_eq!(b.fleet.status("id-192.0.2.1").dot(), Dot::Reachable);

    // Not after the 30 s of a failed check, but five minutes after it was seen.
    b.clock.advance(Duration::from_secs(299));
    assert_eq!(poll().await, 0);
    assert_eq!(b.net.dials_to("192.0.2.1"), 1);
    b.clock.advance(Duration::from_secs(1));
    assert_eq!(poll().await, 1);
    // The check is believed again, and its failure is the first of a new row.
    assert_eq!(
        b.reach("192.0.2.1"),
        Reach::Unreachable(ErrorKind::Unreachable)
    );
    b.clock.advance(Duration::from_secs(29));
    assert_eq!(poll().await, 0);
    b.clock.advance(Duration::from_secs(1));
    assert_eq!(poll().await, 1);
}

/// The dot must not turn red next to a console that just came up: a check
/// that was under way and fails after the connection worked is dropped.
#[tokio::test]
async fn a_check_that_fails_while_a_connection_worked_is_not_believed() {
    for seen_meanwhile in [true, false] {
        let b = bench();
        // Accepts, waits, and hangs up without TLS: a check that fails late.
        let host = FakeHost::start_with(
            &Identity::new(),
            HostOptions {
                hold: Duration::from_millis(400),
                tls: false,
                ..HostOptions::default()
            },
        )
        .await;
        b.net.map("192.0.2.1", host.port);
        let members = vec![b.member("192.0.2.1")];
        let fleet = b.fleet.clone();
        let check =
            tokio::spawn(async move { fleet.poll_due(members, CancelToken::new(), None).await });
        eventually("the check is under way", || host.accepts() == 1).await;
        if seen_meanwhile {
            b.fleet.seen("id-192.0.2.1");
        }
        assert_eq!(check.await.unwrap(), 1);
        assert_eq!(
            b.reach("192.0.2.1") == Reach::Reachable,
            seen_meanwhile,
            "{:?}",
            b.reach("192.0.2.1")
        );
        // And the check that was not believed does not count as a failure.
        b.clock.advance(Duration::from_secs(30));
        let again = b
            .fleet
            .poll_due(vec![b.member("192.0.2.1")], CancelToken::new(), None)
            .await;
        assert_eq!(again, usize::from(!seen_meanwhile));
    }
}

#[tokio::test]
async fn at_most_eight_checks_in_flight_also_across_passes() {
    assert_eq!(MAX_IN_FLIGHT, 8);
    let b = bench();
    let identity = Identity::new();
    let gauge = Arc::new(Gauge::default());
    let mut hosts = Vec::new();
    let mut members = Vec::new();
    for i in 0..24 {
        let options = HostOptions {
            hold: Duration::from_millis(500),
            gauge: Some(gauge.clone()),
            tls: true,
        };
        let host = FakeHost::start_with(&identity, options).await;
        members.push(b.add_pinned(&format!("192.0.2.{}", i + 1), &host));
        hosts.push(host);
    }
    let second = members.split_off(12);
    // Two passes asked for at the same time (the loop and a second caller).
    let (one, two) = tokio::join!(
        b.fleet.poll_due(members, CancelToken::new(), None),
        b.fleet.poll_due(second, CancelToken::new(), None)
    );
    assert_eq!((one, two), (12, 12));
    assert_eq!(gauge.max(), 8);
    for host in &hosts {
        assert_eq!(host.settled().await.len(), 0);
        assert_eq!(host.accepts(), 1);
    }
    assert!(
        b.fleet
            .snapshot()
            .values()
            .all(|s| s.reach == Reach::Reachable)
    );
}

#[tokio::test]
async fn the_loop_checks_only_while_the_window_is_open() {
    let b = bench();
    let host = FakeHost::start(&Identity::new()).await;
    let members = vec![b.add_pinned("192.0.2.1", &host)];
    let (open, window) = tokio::sync::watch::channel(false);
    let fleet = b.fleet.clone();
    let task = tokio::spawn(async move {
        fleet
            .run(
                move || members.clone(),
                window,
                Duration::from_millis(10),
                None,
            )
            .await;
    });
    let quiet = Duration::from_millis(200);

    tokio::time::sleep(quiet).await;
    assert_eq!(b.net.dials().len(), 0, "checked with the window closed");

    open.send(true).unwrap();
    eventually("first check", || b.net.dials().len() == 1).await;
    // The loop ticks every 10 ms; the interval gate still holds.
    tokio::time::sleep(quiet).await;
    assert_eq!(b.net.dials().len(), 1);
    b.clock.advance(MIN_INTERVAL);
    eventually("second check", || b.net.dials().len() == 2).await;

    open.send(false).unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    b.clock.advance(MIN_INTERVAL);
    tokio::time::sleep(quiet).await;
    assert_eq!(b.net.dials().len(), 2, "checked with the window closed");

    open.send(true).unwrap();
    eventually("third check", || b.net.dials().len() == 3).await;

    drop(open);
    tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("the loop ends with the window")
        .unwrap();
    assert_eq!(host.settled().await.len(), 0);
    assert_eq!(host.accepts(), 3);
}

fn system(
    power: &'static str,
    health: &'static str,
    sessions_status: u16,
) -> impl Fn(&fleetkit::Seen) -> (u16, String) + Send + Sync {
    move |seen| match seen.path.as_str() {
        "/system" => (sessions_status, power.to_owned()),
        "/health" => (200, health.to_owned()),
        _ => (404, String::new()),
    }
}

#[tokio::test]
async fn refresh_logs_in_through_the_runner_and_a_wrong_password_is_tried_once() {
    let b = bench();
    let on = FakeHost::start(&Identity::new()).await;
    on.handle(system("on", "ok", 200));
    let off = FakeHost::start(&Identity::new()).await;
    off.handle(system("off", "critical", 200));
    let refuses = FakeHost::start(&Identity::new()).await;
    refuses.handle(system("on", "ok", 401));
    let never_asked = FakeHost::start(&Identity::new()).await;
    never_asked.handle(system("on", "ok", 200));

    let mut targets = HashMap::new();
    let mut jobs = Vec::new();
    for (address, host, key) in [
        ("192.0.2.1", &on, "profile-a"),
        ("192.0.2.2", &off, "profile-a"),
        ("192.0.2.3", &refuses, "profile-b"),
        ("192.0.2.4", &never_asked, "profile-b"),
    ] {
        let member = b.add_pinned(address, host);
        jobs.push(JobTarget {
            bmc_id: member.bmc_id.clone(),
            label: member.label.clone(),
            key: Some(key.to_owned()),
        });
        targets.insert(member.bmc_id, member.target);
    }
    let driver = Arc::new(TestDriver::new("alpha", b.net.clone(), EVERYTHING));
    let targets = Arc::new(targets);

    // Before the refresh nothing is known and nothing was sent.
    assert_eq!(b.fleet.status("id-192.0.2.1"), Status::default());

    let (reader, map) = (driver.clone(), targets.clone());
    let refreshed = b
        .fleet
        .refresh(jobs, CancelToken::new(), None, move |job| {
            let (driver, target) = (reader.clone(), map[&job.bmc_id].clone());
            async move { fleet::read(driver.as_ref(), &target, &creds()).await }
        })
        .await;

    let outcomes: Vec<&Outcome> = refreshed.results.iter().map(|r| &r.outcome).collect();
    assert_eq!(outcomes[0], &Outcome::Ok);
    assert_eq!(outcomes[1], &Outcome::Ok);
    assert!(
        matches!(
            outcomes[2],
            Outcome::Failed {
                kind: ErrorKind::AuthFailed,
                ..
            }
        ),
        "{:?}",
        outcomes[2]
    );
    assert_eq!(outcomes[3], &Outcome::NotRun(CREDENTIAL_STOPPED.into()));

    // The servers. The refused password went out exactly once, and the next
    // BMC of that credential was not contacted at all.
    assert_eq!(on.settled().await.len(), 2);
    assert_eq!(
        (on.count("GET", "/system"), on.count("GET", "/health")),
        (1, 1)
    );
    assert_eq!(off.settled().await.len(), 2);
    assert_eq!(refuses.settled().await.len(), 1);
    assert_eq!(refuses.count("GET", "/system"), 1);
    assert_eq!(never_asked.accepts(), 0);

    // The status.
    let first = b.fleet.status("id-192.0.2.1");
    assert_eq!(
        (first.power, first.health, first.refresh_error),
        (Some(PowerState::On), Some(Severity::Ok), None)
    );
    assert_eq!(
        (first.reach.clone(), first.dot()),
        (Reach::Reachable, Dot::Reachable)
    );
    assert!(first.refreshed_at.is_some());
    let second = b.fleet.status("id-192.0.2.2");
    assert_eq!(
        (second.power, second.health, second.dot()),
        (
            Some(PowerState::Off),
            Some(Severity::Critical),
            Dot::Critical
        )
    );
    let third = b.fleet.status("id-192.0.2.3");
    assert_eq!(
        (third.power, third.health, third.refresh_error),
        (None, None, Some(ErrorKind::AuthFailed))
    );
    assert_eq!(b.fleet.status("id-192.0.2.4"), Status::default());
    assert_eq!(refreshed.infos.len(), 2);
    assert_eq!(refreshed.infos["id-192.0.2.2"].power, PowerState::Off);
    assert!(!format!("{refreshed:?}").contains(PASSWORD));

    // The background check that follows still sends no request and no
    // credential: the request counts do not move.
    let members: Vec<Member> = ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"]
        .iter()
        .map(|a| b.member(a))
        .collect();
    // The two the refresh reached are not checked on top of that: only the
    // one that refused the login and the one that was never contacted.
    let poll = || b.fleet.poll_due(members.clone(), CancelToken::new(), None);
    let before = (on.accepts(), off.accepts());
    assert_eq!(poll().await, 2);
    assert_eq!(never_asked.settled().await.len(), 0);
    assert_eq!(never_asked.handshakes(), 1);
    b.clock.advance(Duration::from_secs(299));
    assert_eq!(poll().await, 0);
    assert_eq!((on.accepts(), off.accepts()), before);
    b.clock.advance(Duration::from_secs(1));
    assert_eq!(poll().await, 4);
    assert_eq!((on.accepts(), off.accepts()), (before.0 + 1, before.1 + 1));
    assert_eq!(on.settled().await.len(), 2);
    assert_eq!(refuses.settled().await.len(), 1);
    assert_eq!(never_asked.settled().await.len(), 0);
    assert_eq!(never_asked.handshakes(), 2);
    // Power and health from the refresh survive a reachability check.
    assert_eq!(
        b.fleet.status("id-192.0.2.2").health,
        Some(Severity::Critical)
    );
    assert_eq!(
        driver
            .calls()
            .iter()
            .filter(|c| *c == "system_info")
            .count(),
        3
    );
}

fn row(label: &str, status: Status) -> Row {
    Row {
        bmc_id: format!("id-{label}"),
        label: label.to_owned(),
        status,
    }
}

#[test]
fn rows_sort_and_filter_by_dot() {
    let reachable = Status {
        reach: Reach::Reachable,
        ..Status::default()
    };
    let rows = vec![
        row("delta", reachable.clone()),
        row("Alpha", Status::default()),
        row(
            "echo",
            Status {
                health: Some(Severity::Warning),
                ..reachable.clone()
            },
        ),
        row(
            "bravo",
            Status {
                reach: Reach::Unreachable(ErrorKind::Timeout),
                // Stale read-outs do not outrank "does not answer".
                health: Some(Severity::Critical),
                ..Status::default()
            },
        ),
        row(
            "charlie",
            Status {
                power: Some(PowerState::Off),
                ..reachable.clone()
            },
        ),
        row(
            "foxtrot",
            Status {
                reach: Reach::CertificateChanged {
                    pinned: "a".into(),
                    presented: "b".into(),
                },
                ..Status::default()
            },
        ),
    ];
    let labels = |rows: Vec<Row>| -> Vec<String> { rows.into_iter().map(|r| r.label).collect() };
    assert_eq!(
        labels(fleet::arrange(rows.clone(), Filter::All, SortBy::Label)),
        ["Alpha", "bravo", "charlie", "delta", "echo", "foxtrot"]
    );
    assert_eq!(
        labels(fleet::arrange(rows.clone(), Filter::All, SortBy::Dot)),
        ["foxtrot", "bravo", "echo", "Alpha", "charlie", "delta"]
    );
    assert_eq!(
        labels(fleet::arrange(
            rows.clone(),
            Filter::Problems,
            SortBy::Label
        )),
        ["Alpha", "bravo", "echo", "foxtrot"]
    );
    assert_eq!(
        labels(fleet::arrange(rows, Filter::Only(Dot::Off), SortBy::Dot)),
        ["charlie"]
    );
}
