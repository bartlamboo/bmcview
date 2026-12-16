//! The session ledger as a file: what a later run finds in it.

use bmcview_core::ledger::{Ledger, Owner};
use bmcview_driver_api::{OpenedSession, SessionInfo, SessionLedger};

fn opened(id: &str, user: &str) -> OpenedSession {
    OpenedSession {
        host: "bmc.example".into(),
        port: 443,
        id: id.into(),
        user: user.into(),
    }
}

fn listed(id: &str, user: &str) -> SessionInfo {
    SessionInfo {
        id: id.into(),
        user: Some(user.into()),
        client: None,
        kind: None,
        current: false,
    }
}

fn ids(ledger: &Ledger) -> Vec<String> {
    ledger
        .records()
        .unwrap()
        .into_iter()
        .map(|r| r.id)
        .collect()
}

#[test]
fn what_one_run_leaves_open_the_next_run_finds_as_a_leftover() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("deep/er/sessions.jsonl");
    let first = Ledger::open(&path);
    first.opened(&opened("/s/1", "admin")).unwrap();
    first.opened(&opened("/s/2", "admin")).unwrap();
    first.closed("bmc.example", 443, "/s/1");
    // Another BMC, another port on the same host: not the same session.
    first.closed("bmc.example", 8443, "/s/2");
    first.closed("other.example", 443, "/s/2");
    assert_eq!(ids(&first), ["/s/2"]);
    assert!(first.records().unwrap()[0].this_run);

    let second = Ledger::open(&path);
    let records = second.records().unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(
        (records[0].id.as_str(), records[0].this_run),
        ("/s/2", false)
    );
    assert!(second.ours("bmc.example", 8443).unwrap().is_empty());
    assert_eq!(second.ours("bmc.example", 443).unwrap().len(), 1);

    second.forget("bmc.example", 443, "/s/2").unwrap();
    assert!(ids(&Ledger::open(&path)).is_empty());
}

#[test]
fn a_line_cut_off_by_a_crash_costs_only_itself() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sessions.jsonl");
    let first = Ledger::open(&path);
    first.opened(&opened("/s/1", "admin")).unwrap();
    // The process died in the middle of the next line.
    let mut text = std::fs::read_to_string(&path).unwrap();
    text.push_str("{\"op\":\"open\",\"time\":\"2026-01-01T00:00:00Z\",\"ho");
    std::fs::write(&path, text).unwrap();

    let second = Ledger::open(&path);
    second.opened(&opened("/s/3", "admin")).unwrap();
    assert_eq!(ids(&second), ["/s/1", "/s/3"]);
    second.closed("bmc.example", 443, "/s/1");
    assert_eq!(ids(&Ledger::open(&path)), ["/s/3"]);
}

#[test]
fn compaction_keeps_exactly_the_open_sessions_and_whose_run_they_are() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sessions.jsonl");
    let first = Ledger::open(&path);
    first.opened(&opened("/s/old", "admin")).unwrap();
    let second = Ledger::open(&path);
    for n in 0..200 {
        let id = format!("/s/{n}");
        second.opened(&opened(&id, "admin")).unwrap();
        second.closed("bmc.example", 443, &id);
    }
    second.opened(&opened("/s/new", "admin")).unwrap();
    let before = std::fs::metadata(&path).unwrap().len();
    second.compact().unwrap();
    let after = std::fs::read_to_string(&path).unwrap();
    assert_eq!(after.lines().count(), 2, "{after}");
    assert!((after.len() as u64) < before / 10);
    let records = second.records().unwrap();
    let seen: Vec<(&str, bool)> = records
        .iter()
        .map(|r| (r.id.as_str(), r.this_run))
        .collect();
    assert_eq!(seen, [("/s/old", false), ("/s/new", true)]);
    // And it still takes lines.
    second.closed("bmc.example", 443, "/s/old");
    assert_eq!(ids(&second), ["/s/new"]);
}

#[test]
fn a_large_file_is_compacted_when_it_is_opened() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sessions.jsonl");
    let first = Ledger::open(&path);
    first.opened(&opened("/s/kept", "admin")).unwrap();
    let mut text = std::fs::read_to_string(&path).unwrap();
    let pair = "{\"op\":\"open\",\"time\":\"2026-01-01T00:00:00Z\",\"run\":\"r\",\"host\":\"h\",\"port\":1,\"id\":\"x\",\"user\":\"u\"}\n{\"op\":\"close\",\"host\":\"h\",\"port\":1,\"id\":\"x\"}\n";
    while text.len() <= 256 * 1024 {
        text.push_str(pair);
    }
    std::fs::write(&path, &text).unwrap();
    let second = Ledger::open(&path);
    assert!(std::fs::metadata(&path).unwrap().len() < 1024);
    assert_eq!(ids(&second), ["/s/kept"]);
}

#[test]
fn only_what_is_on_record_is_marked_as_ours() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sessions.jsonl");
    let first = Ledger::open(&path);
    first.opened(&opened("/s/1", "admin")).unwrap();
    first.opened(&opened("/s/4", "admin")).unwrap();
    let second = Ledger::open(&path);
    second.opened(&opened("/s/2/", "admin")).unwrap();

    let got = second
        .annotate(
            "bmc.example",
            443,
            vec![
                listed("/s/1", "admin"),
                // The id as the list spells it, without the slash.
                listed("/s/2", "admin"),
                // Same account, not on record: somebody else's.
                listed("/s/3", "admin"),
                // On record, but the BMC now names another user: the id
                // was handed out again.
                listed("/s/4", "auditor"),
            ],
        )
        .unwrap();
    let owners: Vec<Owner> = got.iter().map(|l| l.owner).collect();
    assert_eq!(
        owners,
        [
            Owner::Leftover,
            Owner::ThisRun,
            Owner::Foreign,
            Owner::Foreign
        ]
    );
    // The same list from another BMC: nothing is ours there.
    let elsewhere = second
        .annotate("other.example", 443, vec![listed("/s/1", "admin")])
        .unwrap();
    assert_eq!(elsewhere[0].owner, Owner::Foreign);
}

#[test]
fn the_file_holds_no_more_than_who_where_and_which() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sessions.jsonl");
    let ledger = Ledger::open(&path);
    ledger.opened(&opened("/s/1", "admin")).unwrap();
    let line: serde_json::Value =
        serde_json::from_str(std::fs::read_to_string(&path).unwrap().trim()).unwrap();
    let mut keys: Vec<&str> = line
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(keys, ["host", "id", "op", "port", "run", "time", "user"]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
