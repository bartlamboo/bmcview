//! Bulk actions (ruling R1) through the job runner, against a fleet of fake
//! Redfish services. What counts is what each fake recorded: a BMC that
//! must not be touched has seen no request at all.

use crate::common;

use std::sync::Arc;
use std::time::Duration;

use bmcview_core::audit::AuditLog;
use bmcview_core::bulk::{
    self, ALREADY_IN_STATE, BulkAction, BulkPlan, BulkPower, BulkReport, BulkSettings, BulkTarget,
    MIN_STAGGER, MediaShelf, NOTHING_MOUNTED, Refusal,
};
use bmcview_core::config::Bmc;
use bmcview_core::guard::AuthGuard;
use bmcview_core::jobs::{
    CANARY_FAILED, CREDENTIAL_STOPPED, CancelToken, HALTED, JobRunner, Outcome,
};
use bmcview_driver_api::{BootTarget, Credentials, ErrorKind, PowerState, RemoteUrl};
use bmcview_driver_generic_redfish::Plugin;
use bmcview_kit::testkit::{FAST, FakeBmc, fast_clock};
use common::a::*;
use common::*;
use serde_json::json;

const INSERT: &str =
    "/redfish/v1/Systems/system/VirtualMedia/Slot_0/Actions/VirtualMedia.InsertMedia";
const EJECT: &str =
    "/redfish/v1/Systems/system/VirtualMedia/Slot_0/Actions/VirtualMedia.EjectMedia";
const REMOTE: &str = "https://images.example.net/iso/installer.iso?sig=c2VjcmV0LXNpZw";

struct Node {
    /// Keeps the fake alive.
    _bmc: FakeBmc,
    state: S,
    target: BulkTarget,
}

async fn node(n: usize, profile: &str, creds: Credentials, change: impl FnOnce(&mut Fake)) -> Node {
    let (bmc, state) = start(openbmc_like(), change).await;
    let config: Bmc = serde_json::from_value(json!({
        "id": format!("id-{n}"),
        "name": format!("node-{n}"),
        "host": "localhost",
        "port": bmc.port,
        "driver": "redfish",
        "username": USER,
        "profile": profile,
    }))
    .unwrap();
    let target = BulkTarget {
        bmc: config,
        driver: Arc::new(Plugin),
        target: bmc.target(),
        creds,
        variant: None,
    };
    Node {
        _bmc: bmc,
        state,
        target,
    }
}

async fn fleet(n: usize) -> Vec<Node> {
    let mut nodes = Vec::new();
    for i in 0..n {
        nodes.push(node(i, "lab", creds(), |_| {}).await);
    }
    nodes
}

fn targets(nodes: &[Node]) -> Vec<BulkTarget> {
    nodes.iter().map(|n| n.target.clone()).collect()
}

fn requests(node: &Node) -> usize {
    node.state.lock().unwrap().seen.len()
}

fn write_paths(node: &Node) -> Vec<String> {
    node.state
        .lock()
        .unwrap()
        .writes()
        .iter()
        .map(|s| format!("{} {}", s.method, s.path))
        .collect()
}

struct Bench {
    guard: Arc<AuthGuard>,
    runner: JobRunner,
    shelf: Arc<MediaShelf>,
    settings: BulkSettings,
}

fn bench() -> Bench {
    let guard = Arc::new(AuthGuard::new());
    Bench {
        runner: JobRunner::new(guard.clone()),
        guard,
        shelf: Arc::new(MediaShelf::new()),
        settings: BulkSettings {
            power_confirm: Duration::from_secs(2),
            ..BulkSettings::default()
        },
    }
}

impl Bench {
    async fn go(&self, action: BulkAction, nodes: &[Node], typed: Option<&str>) -> BulkReport {
        let confirmed = BulkPlan::new(action, targets(nodes))
            .unwrap()
            .confirm(typed)
            .unwrap_or_else(|r| panic!("not confirmed: {r:?}"));
        bulk::run(
            &self.runner,
            confirmed,
            &self.settings,
            self.shelf.clone(),
            CancelToken::new(),
            None,
        )
        .await
    }
}

fn outcomes(report: &BulkReport) -> Vec<Outcome> {
    report.rows.iter().map(|r| r.outcome.clone()).collect()
}

fn failed_kind(outcome: &Outcome) -> Option<ErrorKind> {
    match outcome {
        Outcome::Failed { kind, .. } => Some(*kind),
        _ => None,
    }
}

// -------------------------------------------------------- the typed count

#[tokio::test]
async fn a_wrong_count_sends_nothing_anywhere() {
    let nodes = fleet(3).await;
    for power in BulkPower::ALL {
        if power == BulkPower::On {
            continue;
        }
        let plan = BulkPlan::new(BulkAction::Power(power), targets(&nodes)).unwrap();
        assert!(plan.needs_typed_count(), "{power:?}");
        assert_eq!(plan.count(), 3);
        for typed in [
            None,
            Some(""),
            Some("2"),
            Some("4"),
            Some("03"),
            Some("+3"),
            Some("3.0"),
            Some("three"),
            Some("3 3"),
            Some("-3"),
        ] {
            let r = plan.clone().confirm(typed);
            assert_eq!(r.err(), Some(Refusal::Count), "{power:?} {typed:?}");
        }
    }
    // Without a confirmed plan there is nothing `run` accepts; and nothing
    // was sent while it was being refused.
    for n in &nodes {
        assert_eq!(requests(n), 0);
    }
    // The right number confirms (spaces around it are the user's thumb).
    let plan = BulkPlan::new(BulkAction::Power(BulkPower::ForceOff), targets(&nodes)).unwrap();
    assert!(plan.clone().confirm(Some(" 3 ")).is_ok());
    for n in &nodes {
        assert_eq!(requests(n), 0);
    }
}

#[tokio::test]
async fn the_count_is_asked_exactly_for_disruptive_power_on_more_than_one() {
    let nodes = fleet(2).await;
    let one = vec![nodes[0].target.clone()];
    let needs = |action: BulkAction, t: Vec<BulkTarget>| {
        BulkPlan::new(action, t).unwrap().needs_typed_count()
    };
    assert!(!needs(BulkAction::Power(BulkPower::ForceOff), one));
    assert!(needs(
        BulkAction::Power(BulkPower::PowerCycle),
        targets(&nodes)
    ));
    for action in [
        BulkAction::RefreshInfo,
        BulkAction::Indicator(true),
        BulkAction::Power(BulkPower::On),
        BulkAction::BootOnce(BootTarget::Pxe),
        BulkAction::MountUrl(RemoteUrl::parse(REMOTE).unwrap()),
        BulkAction::Eject,
    ] {
        assert!(!needs(action.clone(), targets(&nodes)), "{action:?}");
    }
    // A BMC selected twice is one BMC: the count is of machines.
    let mut twice = targets(&nodes);
    twice.push(nodes[0].target.clone());
    let plan = BulkPlan::new(BulkAction::Power(BulkPower::ForceOff), twice).unwrap();
    assert_eq!(plan.count(), 2);
    assert_eq!(plan.clone().confirm(Some("3")).err(), Some(Refusal::Count));
    assert!(plan.confirm(Some("2")).is_ok());
    assert_eq!(
        BulkPlan::new(BulkAction::Eject, Vec::new()).err(),
        Some(Refusal::Empty)
    );
}

// ------------------------------------------------------------ the canary

#[tokio::test]
async fn a_failing_canary_means_no_request_to_the_others() {
    let mut nodes = vec![
        node(0, "lab", creds(), |f| {
            f.fail.push(("PATCH", SYSTEM.to_owned(), 500));
        })
        .await,
    ];
    for i in 1..4 {
        nodes.push(node(i, "lab", creds(), |_| {}).await);
    }
    let b = bench();
    let report = b.go(BulkAction::Indicator(true), &nodes, None).await;
    let got = outcomes(&report);
    assert!(got[0].is_failure(), "{:?}", got[0]);
    for o in &got[1..] {
        assert_eq!(*o, Outcome::NotRun(CANARY_FAILED.into()));
    }
    assert_eq!(nodes[0].state.lock().unwrap().count("PATCH", SYSTEM), 1);
    for n in &nodes[1..] {
        assert_eq!(requests(n), 0);
    }
}

#[tokio::test]
async fn a_refused_login_stops_its_profile_and_not_the_other() {
    let _clock = fast_clock(FAST);
    let mut nodes = Vec::new();
    // Interleaved, so that the order of the list is not what saves anyone.
    for i in 0..6 {
        let (profile, c) = if i % 2 == 0 {
            ("stale", wrong_creds())
        } else {
            ("lab", creds())
        };
        nodes.push(node(i, profile, c, |_| {}).await);
    }
    let b = bench();
    let report = b.go(BulkAction::Indicator(true), &nodes, None).await;
    let got = outcomes(&report);

    // The stale profile: one login on its first BMC, refused; the rest of
    // it was never contacted.
    assert_eq!(failed_kind(&got[0]), Some(ErrorKind::AuthFailed));
    let stale: Vec<&Node> = nodes.iter().step_by(2).collect();
    assert_eq!(stale[0].state.lock().unwrap().logins(), 1);
    assert_eq!(requests(stale[1]) + requests(stale[2]), 0);
    for i in [2, 4] {
        assert!(
            matches!(&got[i], Outcome::NotRun(why) if why == CREDENTIAL_STOPPED || why == CANARY_FAILED),
            "{:?}",
            got[i]
        );
    }
    assert!(b.guard.tripped("profile:stale").is_some());

    // The other profile ran to its end: the light is on on every one.
    assert!(b.guard.tripped("profile:lab").is_none());
    for i in [1, 3, 5] {
        assert_eq!(got[i], Outcome::Ok, "node {i}");
        let f = nodes[i].state.lock().unwrap();
        assert_eq!(f.docs[SYSTEM]["LocationIndicatorActive"], true);
        assert_eq!(f.count("PATCH", SYSTEM), 1);
    }

    // The wrong password is in no result, no export and no audit line.
    let csv = report.to_csv();
    assert!(!csv.contains(WRONG) && !csv.contains(PASSWORD), "{csv}");
    let dir = tempfile::tempdir().unwrap();
    let log = AuditLog::with_user(&dir.path().join("audit.jsonl"), "tester");
    let events = report.audit_events();
    assert_eq!(events.len(), 6);
    for e in events {
        log.append(e).unwrap();
    }
    let audit = std::fs::read_to_string(log.path()).unwrap();
    assert_eq!(audit.lines().count(), 6);
    assert!(
        !audit.contains(WRONG) && !audit.contains(PASSWORD),
        "{audit}"
    );
    for i in 0..6 {
        assert!(audit.contains(&format!("\"id-{i}\"")), "no entry for {i}");
    }

    // A second run does not try the stale credential again.
    let again = b.go(BulkAction::Indicator(false), &nodes, None).await;
    for i in [0, 2, 4] {
        assert_eq!(
            outcomes(&again)[i],
            Outcome::NotRun(CREDENTIAL_STOPPED.into())
        );
    }
    let logins: usize = stale.iter().map(|n| n.state.lock().unwrap().logins()).sum();
    assert_eq!(logins, 1, "a wrong password is tried exactly once");
}

// ------------------------------------------- one at a time, staggered, halt

#[tokio::test]
async fn disruptive_power_goes_one_bmc_at_a_time_and_staggered() {
    let _clock = fast_clock(FAST);
    let mut nodes = Vec::new();
    for i in 0..3 {
        // Slow enough that one BMC takes longer than the stagger: started
        // on the stagger alone, two of them would be at work at once.
        nodes.push(
            node(i, "lab", creds(), |f| {
                f.apply_resets = true;
                f.slow = Duration::from_millis(150);
            })
            .await,
        );
    }
    let b = bench();
    let report = b
        .go(BulkAction::Power(BulkPower::ForceOff), &nodes, Some("3"))
        .await;
    assert_eq!(outcomes(&report), vec![Outcome::Ok; 3]);

    // From the servers' clocks: (first request, the reset, last request).
    let spans: Vec<_> = nodes
        .iter()
        .map(|n| {
            let f = n.state.lock().unwrap();
            assert_eq!(f.count("POST", SYSTEM_RESET), 1);
            assert_eq!(f.docs[SYSTEM]["PowerState"], "Off");
            let reset = f
                .seen
                .iter()
                .find(|s| s.method == "POST" && s.path == SYSTEM_RESET)
                .unwrap();
            assert_eq!(reset.body, json!({"ResetType": "ForceOff"}));
            (f.seen[0].at, reset.at, f.seen.last().unwrap().at)
        })
        .collect();
    for span in &spans {
        // Otherwise the check below could not tell "one at a time" from
        // "staggered".
        assert!(
            span.2.duration_since(span.0) > MIN_STAGGER,
            "the fake is too fast"
        );
    }
    for pair in spans.windows(2) {
        let (earlier, later) = (pair[0], pair[1]);
        // One at a time: the next BMC hears nothing before the one before
        // it has heard its last request (the runner starts a BMC only
        // after the previous one returned, so this order is causal).
        assert!(later.0 >= earlier.2, "two BMCs were worked on at once");
        // Staggered: a start is at least the stagger after the start
        // before it. Both instants are taken on arrival of the first
        // request, a few milliseconds after the start; 100 ms covers that.
        let gap = later.0.duration_since(earlier.0);
        assert!(gap >= MIN_STAGGER - Duration::from_millis(100), "{gap:?}");
        assert!(later.1.duration_since(earlier.1) >= Duration::from_millis(1500));
    }
}

#[tokio::test]
async fn a_disruptive_run_halts_on_a_failure_and_goes_on_only_when_asked() {
    let _clock = fast_clock(FAST);
    let mut nodes = vec![node(0, "lab", creds(), |_| {}).await];
    nodes.push(
        node(1, "lab", creds(), |f| {
            f.fail.push(("POST", SYSTEM_RESET.to_owned(), 500));
        })
        .await,
    );
    nodes.push(node(2, "lab", creds(), |_| {}).await);
    nodes.push(node(3, "lab", creds(), |_| {}).await);
    let b = bench();
    let report = b
        .go(
            BulkAction::Power(BulkPower::ForceRestart),
            &nodes,
            Some("4"),
        )
        .await;
    let got = outcomes(&report);
    assert_eq!(got[0], Outcome::Ok);
    assert!(got[1].is_failure());
    assert_eq!(got[2], Outcome::NotRun(HALTED.into()));
    assert_eq!(got[3], Outcome::NotRun(HALTED.into()));
    assert_eq!(
        nodes[1].state.lock().unwrap().count("POST", SYSTEM_RESET),
        1
    );
    assert_eq!(requests(&nodes[2]) + requests(&nodes[3]), 0);
    assert!(report.halted());

    // "Continue": exactly the BMCs that were left out, nothing redone.
    let before: Vec<usize> = nodes.iter().map(requests).collect();
    let rest = report.continue_plan().expect("something to continue");
    assert_eq!(rest.plan().count(), 2);
    let ids: Vec<&str> = rest.plan().bmcs().map(|b| b.id.as_str()).collect();
    assert_eq!(ids, ["id-2", "id-3"]);
    let second = bulk::run(
        &b.runner,
        rest,
        &b.settings,
        b.shelf.clone(),
        CancelToken::new(),
        None,
    )
    .await;
    assert_eq!(outcomes(&second), vec![Outcome::Ok; 2]);
    assert!(!second.halted() && second.continue_plan().is_none());
    assert_eq!(requests(&nodes[0]), before[0]);
    assert_eq!(requests(&nodes[1]), before[1]);
    for n in &nodes[2..] {
        assert_eq!(n.state.lock().unwrap().count("POST", SYSTEM_RESET), 1);
    }
}

#[tokio::test]
async fn a_cancelled_run_contacts_nobody() {
    let nodes = fleet(3).await;
    let b = bench();
    let confirmed = BulkPlan::new(BulkAction::Indicator(true), targets(&nodes))
        .unwrap()
        .confirm(None)
        .unwrap();
    let cancel = CancelToken::new();
    cancel.cancel();
    let report = bulk::run(
        &b.runner,
        confirmed,
        &b.settings,
        b.shelf.clone(),
        cancel,
        None,
    )
    .await;
    assert_eq!(outcomes(&report), vec![Outcome::Cancelled; 3]);
    for n in &nodes {
        assert_eq!(requests(n), 0);
    }
}

// ------------------------------------------------ skipped: already there

#[tokio::test]
async fn a_bmc_already_in_the_state_is_read_and_not_written() {
    let _clock = fast_clock(FAST);
    let mut nodes = vec![
        // The first one is already lit: a skip proves nothing, so the next
        // one is the canary and the run still reaches everybody.
        node(0, "lab", creds(), |f| {
            f.docs.get_mut(SYSTEM).unwrap()["LocationIndicatorActive"] = json!(true);
        })
        .await,
    ];
    nodes.push(node(1, "lab", creds(), |_| {}).await);
    nodes.push(
        node(2, "lab", creds(), |f| {
            f.docs.get_mut(SYSTEM).unwrap()["LocationIndicatorActive"] = json!(true);
        })
        .await,
    );
    let b = bench();
    let report = b.go(BulkAction::Indicator(true), &nodes, None).await;
    assert_eq!(
        outcomes(&report),
        [
            Outcome::Skipped(ALREADY_IN_STATE.into()),
            Outcome::Ok,
            Outcome::Skipped(ALREADY_IN_STATE.into()),
        ]
    );
    for i in [0, 2] {
        assert!(requests(&nodes[i]) > 0, "it was read");
        assert_eq!(write_paths(&nodes[i]), Vec::<String>::new());
        assert_eq!(nodes[i].state.lock().unwrap().open_sessions(), 0);
    }
    assert_eq!(write_paths(&nodes[1]), [format!("PATCH {SYSTEM}")]);
}

#[tokio::test]
async fn power_already_as_asked_posts_no_reset() {
    let mut nodes = vec![
        node(0, "lab", creds(), |f| {
            f.apply_resets = true;
            f.docs.get_mut(SYSTEM).unwrap()["PowerState"] = json!("Off");
        })
        .await,
    ];
    nodes.push(node(1, "lab", creds(), |f| f.apply_resets = true).await);
    let b = bench();
    // Power on: node 0 is off and is switched on, node 1 already runs.
    let report = b.go(BulkAction::Power(BulkPower::On), &nodes, None).await;
    assert_eq!(
        outcomes(&report),
        [Outcome::Ok, Outcome::Skipped(ALREADY_IN_STATE.into())]
    );
    assert_eq!(
        nodes[0].state.lock().unwrap().count("POST", SYSTEM_RESET),
        1
    );
    assert_eq!(write_paths(&nodes[1]), Vec::<String>::new());
    assert_eq!(
        nodes[0].state.lock().unwrap().docs[SYSTEM]["PowerState"],
        "On"
    );
}

#[tokio::test]
async fn a_power_on_that_does_not_show_is_a_failure() {
    // The twin: the BMC answers 2xx to the reset and stays off.
    let nodes = vec![
        node(0, "lab", creds(), |f| {
            f.docs.get_mut(SYSTEM).unwrap()["PowerState"] = json!("Off");
        })
        .await,
    ];
    let b = bench();
    let report = b.go(BulkAction::Power(BulkPower::On), &nodes, None).await;
    assert_eq!(
        failed_kind(&outcomes(&report)[0]),
        Some(ErrorKind::Protocol)
    );
    // Asked once; waiting for the effect does not ask again.
    assert_eq!(
        nodes[0].state.lock().unwrap().count("POST", SYSTEM_RESET),
        1
    );
}

#[tokio::test]
async fn a_power_action_the_bmc_does_not_offer_is_not_sent() {
    let nodes = vec![
        node(0, "lab", creds(), |f| {
            f.docs
                .get_mut("/redfish/v1/Systems/system/ResetActionInfo")
                .unwrap()["Parameters"][0]["AllowableValues"] = json!(["On", "ForceOff"]);
        })
        .await,
    ];
    let b = bench();
    let report = b
        .go(BulkAction::Power(BulkPower::GracefulRestart), &nodes, None)
        .await;
    assert_eq!(
        failed_kind(&outcomes(&report)[0]),
        Some(ErrorKind::Unsupported)
    );
    assert_eq!(write_paths(&nodes[0]), Vec::<String>::new());
}

// ------------------------------------------------- the quiet bulk actions

#[tokio::test]
async fn refresh_reads_every_bmc_and_writes_nothing() {
    let nodes = fleet(5).await;
    let b = bench();
    let report = b.go(BulkAction::RefreshInfo, &nodes, None).await;
    assert_eq!(outcomes(&report), vec![Outcome::Ok; 5]);
    for (row, n) in report.rows.iter().zip(&nodes) {
        let info = row.info.as_ref().expect("the information");
        assert_eq!(info.model.as_deref(), Some("Tree-A"));
        assert_eq!(info.power, PowerState::On);
        assert_eq!(write_paths(n), Vec::<String>::new());
        let f = n.state.lock().unwrap();
        assert_eq!((f.logins(), f.open_sessions()), (1, 0));
    }
}

#[tokio::test]
async fn boot_once_is_written_where_needed_and_checked() {
    let mut nodes = vec![node(0, "lab", creds(), |_| {}).await];
    nodes.push(
        node(1, "lab", creds(), |f| {
            let boot = &mut f.docs.get_mut(SYSTEM).unwrap()["Boot"];
            boot["BootSourceOverrideEnabled"] = json!("Once");
            boot["BootSourceOverrideTarget"] = json!("Pxe");
        })
        .await,
    );
    // The twin: answers 200 and changes nothing.
    nodes.push(node(2, "lab", creds(), |f| f.ignore_writes = true).await);
    let b = bench();
    let report = b
        .go(BulkAction::BootOnce(BootTarget::Pxe), &nodes, None)
        .await;
    let got = outcomes(&report);
    assert_eq!(got[0], Outcome::Ok);
    assert_eq!(got[1], Outcome::Skipped(ALREADY_IN_STATE.into()));
    assert!(got[2].is_failure(), "{:?}", got[2]);
    let f = nodes[0].state.lock().unwrap();
    assert_eq!(f.docs[SYSTEM]["Boot"]["BootSourceOverrideTarget"], "Pxe");
    assert_eq!(f.docs[SYSTEM]["Boot"]["BootSourceOverrideEnabled"], "Once");
    drop(f);
    assert_eq!(write_paths(&nodes[1]), Vec::<String>::new());
}

#[tokio::test]
async fn mount_from_a_url_and_eject_only_what_was_mounted() {
    let nodes = fleet(3).await;
    let b = bench();
    let url = RemoteUrl::parse(REMOTE).unwrap();
    let report = b
        .go(BulkAction::MountUrl(url.clone()), &nodes[..2], None)
        .await;
    assert_eq!(outcomes(&report), vec![Outcome::Ok; 2]);
    for n in &nodes[..2] {
        let f = n.state.lock().unwrap();
        assert_eq!(f.count("POST", INSERT), 1);
        let sent = f.seen.iter().find(|s| s.path == INSERT).unwrap();
        assert_eq!(sent.body["Image"], REMOTE);
        assert_eq!(f.docs[SLOT]["Inserted"], true);
    }
    assert_eq!(b.shelf.bmc_ids(), ["id-0", "id-1"]);
    // The signature in the query stays out of the table and the audit log.
    let csv = report.to_csv();
    assert!(csv.contains("https://images.example.net/iso/installer.iso"));
    assert!(!csv.contains("c2VjcmV0"), "{csv}");
    let dir = tempfile::tempdir().unwrap();
    let log = AuditLog::with_user(&dir.path().join("audit.jsonl"), "tester");
    for e in report.audit_events() {
        log.append(e).unwrap();
    }
    assert!(
        !std::fs::read_to_string(log.path())
            .unwrap()
            .contains("c2VjcmV0")
    );

    // Mounting again does not insert a second time.
    let again = b.go(BulkAction::MountUrl(url), &nodes[..2], None).await;
    assert!(
        outcomes(&again)
            .iter()
            .all(|o| matches!(o, Outcome::Skipped(_)))
    );
    assert_eq!(nodes[0].state.lock().unwrap().count("POST", INSERT), 1);

    // Eject on all three: the third holds nothing of ours and is not asked.
    let ejected = b.go(BulkAction::Eject, &nodes, None).await;
    assert_eq!(
        outcomes(&ejected),
        [
            Outcome::Ok,
            Outcome::Ok,
            Outcome::Skipped(NOTHING_MOUNTED.into())
        ]
    );
    for n in &nodes[..2] {
        let f = n.state.lock().unwrap();
        assert_eq!(f.count("POST", EJECT), 1);
        assert_eq!(f.docs[SLOT]["Inserted"], false);
        assert_eq!(f.open_sessions(), 0);
    }
    assert_eq!(requests(&nodes[2]), 0);
    assert!(b.shelf.bmc_ids().is_empty());
}

#[tokio::test]
async fn media_somebody_else_inserted_is_not_ejected_in_bulk() {
    let nodes = vec![
        node(0, "lab", creds(), |f| {
            let slot = f.docs.get_mut(SLOT).unwrap();
            slot["Image"] = json!(FOREIGN);
            slot["Inserted"] = json!(true);
        })
        .await,
    ];
    let b = bench();
    let report = b.go(BulkAction::Eject, &nodes, None).await;
    assert_eq!(
        outcomes(&report),
        [Outcome::Skipped(NOTHING_MOUNTED.into())]
    );
    assert_eq!(requests(&nodes[0]), 0);
    assert_eq!(nodes[0].state.lock().unwrap().docs[SLOT]["Image"], FOREIGN);
}

// ------------------------------------------------------- the result table

#[tokio::test]
async fn the_result_table_exports_one_line_per_bmc() {
    let mut nodes = vec![node(0, "lab", creds(), |_| {}).await];
    nodes.push(
        node(1, "lab", creds(), |f| {
            f.fail.push(("POST", SYSTEM_RESET.to_owned(), 500));
        })
        .await,
    );
    nodes.push(node(2, "lab", creds(), |_| {}).await);
    let b = bench();
    let report = b
        .go(
            BulkAction::Power(BulkPower::ForceRestart),
            &nodes,
            Some("3"),
        )
        .await;
    let csv = report.to_csv();
    let lines: Vec<&str> = csv.split("\r\n").filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 4, "{csv}");
    assert_eq!(lines[0], BulkReport::CSV_HEADER.join(","));
    assert!(lines[1].starts_with("id-0,node-0,localhost,power,ForceRestart,ok,"));
    assert!(lines[2].starts_with("id-1,node-1,localhost,power,ForceRestart,"));
    assert!(!lines[2].contains(",ok,"));
    assert!(lines[3].starts_with("id-2,node-2,localhost,power,ForceRestart,not-run,"));
    assert_eq!(report.audit_events().len(), 3);
}
