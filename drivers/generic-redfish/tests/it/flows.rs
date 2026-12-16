//! Mounting from a URL, the session ledger and the guided install flow,
//! with the generic Redfish driver against the fake service. Assertions are
//! on what the fake recorded and on the state it holds.

use crate::common;

use std::sync::{Arc, Mutex};

use bmcview_core::flows::{self, InstallPlan, Restart, Step, StepState};
use bmcview_core::ledger::{CleanupReport, Ledger, Owner, Scope};
use bmcview_driver_api::{
    Driver, Error, ErrorKind, MediaRequest, OpenedSession, PowerAction, SessionLedger, Target,
};
use bmcview_driver_generic_redfish::Plugin;
use bmcview_kit::testkit::{FAST, fast_clock};
use common::a::*;
use common::*;
use serde_json::json;

const REMOTE: &str = "https://images.example.net/iso/installer.iso?sig=Zm9vYmFy";
const INSERT: &str =
    "/redfish/v1/Systems/system/VirtualMedia/Slot_0/Actions/VirtualMedia.InsertMedia";
const EJECT: &str =
    "/redfish/v1/Systems/system/VirtualMedia/Slot_0/Actions/VirtualMedia.EjectMedia";

fn session(n: u32) -> String {
    format!("{SESSIONS}/{n}")
}

fn position(f: &Fake, method: &str, path: &str) -> usize {
    f.seen
        .iter()
        .position(|s| s.method == method && s.path == path)
        .unwrap_or_else(|| panic!("no {method} {path}"))
}

fn quiet(_: Step, _: StepState) {}

// ------------------------------------------------------------- URL mount

#[tokio::test]
async fn a_url_goes_to_the_bmc_verbatim_and_nothing_is_published() {
    let (bmc, state) = start(openbmc_like(), |_| {}).await;
    assert!(Plugin.accepts_media_url(None));
    let media = Plugin
        .mount_iso(
            &bmc.target(),
            &creds(),
            None,
            MediaRequest::url(REMOTE).unwrap(),
        )
        .await
        .unwrap();
    {
        let f = state.lock().unwrap();
        assert_eq!(f.count("POST", INSERT), 1);
        let sent = &f.seen[position(&f, "POST", INSERT)].body;
        // Query included: the BMC needs it to fetch the image.
        assert_eq!(sent["Image"], REMOTE);
        assert_eq!(f.docs[SLOT]["Image"], REMOTE);
        assert_eq!(f.docs[SLOT]["Inserted"], true);
    }
    media.eject().await.unwrap();
    let f = state.lock().unwrap();
    assert_eq!(f.count("POST", EJECT), 1);
    assert_eq!(f.docs[SLOT]["Inserted"], false);
    assert_eq!(f.open_sessions(), 0);
}

#[tokio::test]
async fn a_url_the_bmc_accepts_but_does_not_insert_is_a_failure() {
    let _clock = fast_clock(FAST);
    let (bmc, state) = start(openbmc_like(), |f| f.ignore_insert = true).await;
    let r = Plugin
        .mount_iso(
            &bmc.target(),
            &creds(),
            None,
            MediaRequest::url(REMOTE).unwrap(),
        )
        .await;
    assert_eq!(r.err().map(|e| e.kind), Some(ErrorKind::Protocol));
    let f = state.lock().unwrap();
    assert_eq!(f.count("POST", INSERT), 1);
    assert_eq!(f.docs[SLOT]["Inserted"], false);
    assert_eq!(f.open_sessions(), 0);
}

#[tokio::test]
async fn a_url_with_credentials_is_refused_before_any_request() {
    let (_bmc, state) = start(openbmc_like(), |_| {}).await;
    for url in [
        "http://installer:hunter2-not-real@images.example.net/a.iso",
        "https://installer@images.example.net/a.iso",
        "nfs://installer:hunter2-not-real@10.0.0.1/export/a.iso",
    ] {
        // There is no request to hand to a driver: the value cannot be made.
        let e = MediaRequest::url(url).err().expect("refused");
        assert!(!e.detail.contains("hunter2"), "{}", e.detail);
        assert!(!e.detail.contains("installer"), "{}", e.detail);
    }
    assert!(state.lock().unwrap().seen.is_empty());
}

// ------------------------------------------------------------ the ledger

/// A ledger that notes, at the moment a driver reports a session, what the
/// BMC had been asked by then and whether the record is on disk.
struct Witness {
    inner: Arc<Ledger>,
    state: S,
    /// (the last request was the login, the id is in the file)
    at_open: Mutex<Vec<(bool, bool)>>,
}

impl SessionLedger for Witness {
    fn opened(&self, session: &OpenedSession) -> Result<(), Error> {
        self.inner.opened(session)?;
        let last_is_login = {
            let f = self.state.lock().unwrap();
            f.seen
                .last()
                .is_some_and(|s| s.method == "POST" && s.path == SESSIONS)
        };
        let text = std::fs::read_to_string(self.inner.path()).unwrap_or_default();
        self.at_open
            .lock()
            .unwrap()
            .push((last_is_login, text.contains(&session.id)));
        Ok(())
    }

    fn closed(&self, host: &str, port: u16, id: &str) {
        self.inner.closed(host, port, id);
    }
}

fn with_ledger(target: Target, ledger: &Arc<Ledger>) -> Target {
    target.with_sessions(Some(ledger.clone() as Arc<dyn SessionLedger>))
}

#[tokio::test]
async fn a_session_is_on_disk_before_the_login_returns_and_off_after_logout() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sessions.jsonl");
    let (bmc, state) = start(openbmc_like(), |_| {}).await;
    let ledger = Arc::new(Ledger::open(&path));
    let witness = Arc::new(Witness {
        inner: ledger.clone(),
        state: state.clone(),
        at_open: Mutex::default(),
    });
    let target = bmc
        .target()
        .with_sessions(Some(witness.clone() as Arc<dyn SessionLedger>));

    let media = Plugin
        .mount_iso(&target, &creds(), None, MediaRequest::url(REMOTE).unwrap())
        .await
        .unwrap();
    // Reported once, when the login was the last thing the BMC had seen,
    // and by then the file named it.
    assert_eq!(*witness.at_open.lock().unwrap(), [(true, true)]);
    // While the mount holds its session, another process reading the file
    // (the next run after a crash) finds it as a leftover.
    let next_run = Ledger::open(&path);
    let records = next_run.records().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].id, session(1));
    assert_eq!(records[0].user, USER);
    assert_eq!(records[0].port, bmc.port);
    assert!(!records[0].this_run);
    assert!(ledger.records().unwrap()[0].this_run);
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(!text.contains(PASSWORD) && !text.contains("tok-"), "{text}");

    media.eject().await.unwrap();
    assert_eq!(state.lock().unwrap().count("DELETE", &session(1)), 1);
    assert!(ledger.records().unwrap().is_empty());
}

#[tokio::test]
async fn a_logout_the_bmc_refuses_stays_on_record() {
    let dir = tempfile::tempdir().unwrap();
    let (bmc, state) = start(openbmc_like(), |f| {
        f.fail.push(("DELETE", session(1), 500));
    })
    .await;
    let ledger = Arc::new(Ledger::open(&dir.path().join("s.jsonl")));
    let target = with_ledger(bmc.target(), &ledger);
    Plugin.system_info(&target, &creds()).await.unwrap();
    assert_eq!(state.lock().unwrap().count("DELETE", &session(1)), 1);
    let records = ledger.records().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].id, session(1));
}

/// Leaves session 1 on the fake and on record, as a crash would, and hands
/// back the ledger of the next run.
async fn after_a_crash(
    dir: &std::path::Path,
    bmc: &bmcview_kit::testkit::FakeBmc,
    state: &S,
) -> Arc<Ledger> {
    let path = dir.join("sessions.jsonl");
    state.lock().unwrap().fail.push(("DELETE", session(1), 500));
    let crashed = Arc::new(Ledger::open(&path));
    Plugin
        .system_info(&with_ledger(bmc.target(), &crashed), &creds())
        .await
        .unwrap();
    let mut f = state.lock().unwrap();
    f.fail.clear();
    assert!(f.docs.contains_key(&session(1)));
    f.seen.clear();
    Arc::new(Ledger::open(&path))
}

#[tokio::test]
async fn a_clean_up_ends_what_is_on_record_and_nothing_else() {
    let dir = tempfile::tempdir().unwrap();
    let (bmc, state) = start(openbmc_like(), |_| {}).await;
    let ledger = after_a_crash(dir.path(), &bmc, &state).await;
    // A colleague with the same account from another desk, and somebody
    // else: neither is on record.
    let (colleague, other) = {
        let mut f = state.lock().unwrap();
        (
            f.add_session(USER, "192.0.2.50"),
            f.add_session("auditor", "192.0.2.51"),
        )
    };
    let target = with_ledger(bmc.target(), &ledger);

    // What a session list shows.
    let listed = ledger
        .annotate(
            &target.host,
            target.port,
            Plugin.sessions(&target, &creds()).await.unwrap(),
        )
        .unwrap();
    let owner = |id: &str| listed.iter().find(|l| l.session.id == id).unwrap().owner;
    assert_eq!(owner(&session(1)), Owner::Leftover);
    assert_eq!(owner(&colleague), Owner::Foreign);
    assert_eq!(owner(&other), Owner::Foreign);

    let report = ledger
        .cleanup(&Plugin, &target, &creds(), Scope::Leftovers)
        .await
        .unwrap();
    assert_eq!(report.ended, [session(1)]);
    assert_eq!(report.foreign, 2);
    assert!(report.failed.is_empty() && report.expired.is_empty());

    let f = state.lock().unwrap();
    assert_eq!(f.count("DELETE", &session(1)), 1);
    assert_eq!(f.count("DELETE", &colleague), 0);
    assert_eq!(f.count("DELETE", &other), 0);
    assert!(!f.docs.contains_key(&session(1)));
    assert!(f.docs.contains_key(&colleague) && f.docs.contains_key(&other));
    // The clean-up's own sessions are gone too; only the two foreign ones
    // are left.
    assert_eq!(f.open_sessions(), 0);
    let left: Vec<&String> = f
        .docs
        .keys()
        .filter(|k| k.starts_with(&format!("{SESSIONS}/")))
        .collect();
    assert_eq!(left, [&colleague, &other]);
    drop(f);
    assert!(ledger.records().unwrap().is_empty());
}

#[tokio::test]
async fn a_session_the_bmc_does_not_end_stays_on_record_as_failed() {
    let dir = tempfile::tempdir().unwrap();
    let (bmc, state) = start(openbmc_like(), |_| {}).await;
    let ledger = after_a_crash(dir.path(), &bmc, &state).await;
    state.lock().unwrap().ignore_delete = true;
    let target = with_ledger(bmc.target(), &ledger);
    let report = ledger
        .cleanup(&Plugin, &target, &creds(), Scope::Leftovers)
        .await
        .unwrap();
    assert!(report.ended.is_empty());
    assert_eq!(report.failed.len(), 1);
    assert_eq!(report.failed[0].0, session(1));
    assert_eq!(state.lock().unwrap().count("DELETE", &session(1)), 1);
    let records = ledger.records().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].id, session(1));
}

#[tokio::test]
async fn an_id_the_bmc_handed_out_again_is_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let (bmc, state) = start(openbmc_like(), |_| {}).await;
    let ledger = after_a_crash(dir.path(), &bmc, &state).await;
    // The BMC restarted and gave the same id to somebody else.
    state.lock().unwrap().docs.get_mut(&session(1)).unwrap()["UserName"] = json!("auditor");
    let target = with_ledger(bmc.target(), &ledger);
    let listed = ledger
        .annotate(
            &target.host,
            target.port,
            Plugin.sessions(&target, &creds()).await.unwrap(),
        )
        .unwrap();
    assert!(listed.iter().all(|l| l.owner != Owner::Leftover));
    let report = ledger
        .cleanup(&Plugin, &target, &creds(), Scope::AllOurs)
        .await
        .unwrap();
    assert_eq!(report.reassigned, [session(1)]);
    assert!(report.ended.is_empty());
    let f = state.lock().unwrap();
    assert_eq!(f.count("DELETE", &session(1)), 0);
    assert!(f.docs.contains_key(&session(1)));
    drop(f);
    assert!(ledger.records().unwrap().is_empty());
}

#[tokio::test]
async fn nothing_on_record_means_no_login_at_all() {
    let dir = tempfile::tempdir().unwrap();
    let (bmc, state) = start(openbmc_like(), |f| {
        f.add_session(USER, "192.0.2.50");
    })
    .await;
    let ledger = Arc::new(Ledger::open(&dir.path().join("s.jsonl")));
    let report = ledger
        .cleanup(
            &Plugin,
            &with_ledger(bmc.target(), &ledger),
            &creds(),
            Scope::AllOurs,
        )
        .await
        .unwrap();
    assert_eq!(report, CleanupReport::default());
    assert!(state.lock().unwrap().seen.is_empty());
}

#[tokio::test]
async fn a_session_this_run_still_uses_survives_a_clean_up_of_leftovers() {
    let dir = tempfile::tempdir().unwrap();
    let (bmc, state) = start(openbmc_like(), |_| {}).await;
    let ledger = Arc::new(Ledger::open(&dir.path().join("s.jsonl")));
    let target = with_ledger(bmc.target(), &ledger);
    let media = Plugin
        .mount_iso(&target, &creds(), None, MediaRequest::url(REMOTE).unwrap())
        .await
        .unwrap();
    let report = ledger
        .cleanup(&Plugin, &target, &creds(), Scope::Leftovers)
        .await
        .unwrap();
    assert_eq!(report.in_use, [session(1)]);
    assert!(report.ended.is_empty());
    {
        let f = state.lock().unwrap();
        assert_eq!(f.count("DELETE", &session(1)), 0);
        assert_eq!(f.docs[SLOT]["Inserted"], true);
    }
    assert!(!media.is_finished());
    media.eject().await.unwrap();
    assert_eq!(state.lock().unwrap().open_sessions(), 0);
}

// ------------------------------------------------------- the install flow

fn plan(restart: Restart) -> InstallPlan {
    InstallPlan {
        media: MediaRequest::url(REMOTE).unwrap(),
        restart,
    }
}

#[tokio::test]
async fn install_mounts_then_sets_the_boot_then_restarts() {
    let (bmc, state) = start(openbmc_like(), |_| {}).await;
    let steps = Mutex::new(Vec::new());
    let report = flows::install_os(
        &Plugin,
        &bmc.target(),
        &creds(),
        None,
        plan(Restart::Auto),
        &|step, state| {
            if state == StepState::Done {
                steps.lock().unwrap().push(step);
            }
        },
    )
    .await;
    assert!(report.succeeded(), "{:?}", report.failed);
    assert_eq!(report.done, Step::ALL);
    assert_eq!(*steps.lock().unwrap(), Step::ALL);
    assert_eq!(report.applied.restarted, Some(PowerAction::ForceRestart));
    {
        let f = state.lock().unwrap();
        // One client, one request after the other: the order is causal.
        let insert = position(&f, "POST", INSERT);
        let boot = position(&f, "PATCH", SYSTEM);
        let reset = position(&f, "POST", SYSTEM_RESET);
        assert!(insert < boot && boot < reset, "{insert} {boot} {reset}");
        assert_eq!(f.count("POST", INSERT), 1);
        assert_eq!(f.count("PATCH", SYSTEM), 1);
        assert_eq!(f.count("POST", SYSTEM_RESET), 1);
        assert_eq!(f.seen[reset].body, json!({"ResetType": "ForceRestart"}));
        assert_eq!(f.docs[SLOT]["Image"], REMOTE);
        assert_eq!(f.docs[SYSTEM]["Boot"]["BootSourceOverrideTarget"], "Cd");
        assert_eq!(f.docs[SYSTEM]["Boot"]["BootSourceOverrideEnabled"], "Once");
    }

    // Undo: eject and clear the override; the restart is not taken back.
    let undone = flows::undo(
        &Plugin,
        &bmc.target(),
        &creds(),
        report.applied,
        report.media,
    )
    .await;
    assert!(undone.succeeded(), "{undone:?}");
    let f = state.lock().unwrap();
    assert_eq!(f.count("POST", EJECT), 1);
    assert_eq!(f.docs[SLOT]["Inserted"], false);
    assert_eq!(
        f.docs[SYSTEM]["Boot"]["BootSourceOverrideEnabled"],
        "Disabled"
    );
    assert_eq!(f.count("POST", SYSTEM_RESET), 1);
    assert_eq!(f.open_sessions(), 0);
}

#[tokio::test]
async fn a_host_that_is_off_is_powered_on() {
    let (bmc, state) = start(openbmc_like(), |f| {
        f.docs.get_mut(SYSTEM).unwrap()["PowerState"] = json!("Off");
    })
    .await;
    let report = flows::install_os(
        &Plugin,
        &bmc.target(),
        &creds(),
        None,
        plan(Restart::Auto),
        &quiet,
    )
    .await;
    assert!(report.succeeded(), "{:?}", report.failed);
    {
        let f = state.lock().unwrap();
        let reset = position(&f, "POST", SYSTEM_RESET);
        assert_eq!(f.seen[reset].body, json!({"ResetType": "On"}));
    }
    report.media.unwrap().eject().await.unwrap();
}

#[tokio::test]
async fn leaving_the_power_alone_sends_no_reset() {
    let (bmc, state) = start(openbmc_like(), |_| {}).await;
    let report = flows::install_os(
        &Plugin,
        &bmc.target(),
        &creds(),
        None,
        plan(Restart::Leave),
        &quiet,
    )
    .await;
    assert!(report.succeeded());
    assert_eq!(report.applied.restarted, None);
    assert!(!report.done.contains(&Step::Restart));
    assert_eq!(state.lock().unwrap().count("POST", SYSTEM_RESET), 0);
    report.media.unwrap().eject().await.unwrap();
}

#[tokio::test]
async fn a_failed_mount_sets_no_boot_and_restarts_nothing() {
    let _clock = fast_clock(FAST);
    let (bmc, state) = start(openbmc_like(), |f| f.ignore_insert = true).await;
    let report = flows::install_os(
        &Plugin,
        &bmc.target(),
        &creds(),
        None,
        plan(Restart::Auto),
        &quiet,
    )
    .await;
    assert_eq!(report.failed.as_ref().map(|(s, _)| *s), Some(Step::Mount));
    assert_eq!(report.done, [Step::Check]);
    assert_eq!(report.applied, flows::Applied::default());
    assert!(report.media.is_none());
    let f = state.lock().unwrap();
    assert_eq!(f.count("PATCH", SYSTEM), 0);
    assert_eq!(f.count("POST", SYSTEM_RESET), 0);
}

#[tokio::test]
async fn a_boot_override_that_does_not_stick_restarts_nothing_and_keeps_the_mount() {
    let (bmc, state) = start(openbmc_like(), |f| f.ignore_writes = true).await;
    let report = flows::install_os(
        &Plugin,
        &bmc.target(),
        &creds(),
        None,
        plan(Restart::Auto),
        &quiet,
    )
    .await;
    assert_eq!(
        report.failed.as_ref().map(|(s, _)| *s),
        Some(Step::BootOnce)
    );
    assert_eq!(report.done, [Step::Check, Step::Mount]);
    assert!(report.applied.mounted && !report.applied.boot_once);
    assert_eq!(report.applied.restarted, None);
    {
        let f = state.lock().unwrap();
        assert_eq!(f.count("POST", SYSTEM_RESET), 0);
        // Not undone behind the user's back.
        assert_eq!(f.docs[SLOT]["Inserted"], true);
        assert_eq!(f.count("POST", EJECT), 0);
    }
    let patches = state.lock().unwrap().count("PATCH", SYSTEM);
    let undone = flows::undo(
        &Plugin,
        &bmc.target(),
        &creds(),
        report.applied,
        report.media,
    )
    .await;
    assert_eq!(undone.ejected, Some(Ok(())));
    // The override was never applied: nothing to clear, nothing sent.
    assert_eq!(undone.boot_cleared, None);
    let f = state.lock().unwrap();
    assert_eq!(f.docs[SLOT]["Inserted"], false);
    assert_eq!(f.count("PATCH", SYSTEM), patches);
}

#[tokio::test]
async fn a_refused_restart_reports_what_is_applied() {
    let (bmc, state) = start(openbmc_like(), |f| {
        f.fail.push(("POST", SYSTEM_RESET.to_owned(), 500));
    })
    .await;
    let report = flows::install_os(
        &Plugin,
        &bmc.target(),
        &creds(),
        None,
        plan(Restart::Auto),
        &quiet,
    )
    .await;
    assert_eq!(report.failed.as_ref().map(|(s, _)| *s), Some(Step::Restart));
    assert!(report.applied.mounted && report.applied.boot_once);
    assert!(report.applied.boot_once_confirmed);
    assert_eq!(report.applied.restarted, None);
    {
        let f = state.lock().unwrap();
        // Tried once, not again.
        assert_eq!(f.count("POST", SYSTEM_RESET), 1);
        assert_eq!(f.docs[SLOT]["Inserted"], true);
        assert_eq!(f.docs[SYSTEM]["Boot"]["BootSourceOverrideEnabled"], "Once");
    }
    let undone = flows::undo(
        &Plugin,
        &bmc.target(),
        &creds(),
        report.applied,
        report.media,
    )
    .await;
    assert!(undone.succeeded(), "{undone:?}");
    let f = state.lock().unwrap();
    assert_eq!(f.docs[SLOT]["Inserted"], false);
    assert_eq!(
        f.docs[SYSTEM]["Boot"]["BootSourceOverrideEnabled"],
        "Disabled"
    );
}

#[tokio::test]
async fn a_restart_that_is_none_is_refused_before_any_request() {
    for action in [
        PowerAction::Nmi,
        PowerAction::ForceOff,
        PowerAction::GracefulShutdown,
    ] {
        let (bmc, state) = start(openbmc_like(), |_| {}).await;
        let report = flows::install_os(
            &Plugin,
            &bmc.target(),
            &creds(),
            None,
            plan(Restart::With(action)),
            &quiet,
        )
        .await;
        assert_eq!(report.failed.as_ref().map(|(s, _)| *s), Some(Step::Check));
        assert!(report.done.is_empty());
        assert!(state.lock().unwrap().seen.is_empty(), "{action:?}");
    }
}

#[tokio::test]
async fn a_restart_the_bmc_does_not_offer_stops_before_the_mount() {
    let (bmc, state) = start(openbmc_like(), |f| {
        f.docs
            .get_mut("/redfish/v1/Systems/system/ResetActionInfo")
            .unwrap()["Parameters"][0]["AllowableValues"] = json!(["On", "ForceOff"]);
    })
    .await;
    let report = flows::install_os(
        &Plugin,
        &bmc.target(),
        &creds(),
        None,
        plan(Restart::Auto),
        &quiet,
    )
    .await;
    let (step, error) = report.failed.expect("a failure");
    assert_eq!((step, error.kind), (Step::Check, ErrorKind::Unsupported));
    let f = state.lock().unwrap();
    assert!(f.writes().is_empty());
    assert_eq!(f.open_sessions(), 0);
}
