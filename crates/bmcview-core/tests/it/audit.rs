//! The audit log. Every assertion about a recorded event is made on the
//! bytes of the file, parsed here as plain JSON, not on what `append`
//! returned and not through the log's own reader.

use crate::common;

use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use bmcview_core::audit::{self, Action, AuditLog, Event, Filter, Open};
use bmcview_core::config::Bmc;
use bmcview_core::paths::Paths;
use bmcview_driver_api::{Error, ErrorKind};
use serde_json::{Value, json};

/// 2026-01-02T03:04:05.678Z
fn moment() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_millis(1_767_323_045_678)
}

const MOMENT: &str = "2026-01-02T03:04:05.678Z";

fn bmc() -> Bmc {
    let mut b = Bmc::new("rack 4 node 7", "bmc-r4n7.example", "generic", "admin");
    b.id = "id-r4n7".into();
    b
}

struct Fixture {
    _dir: tempfile::TempDir,
    root: PathBuf,
    log: AuditLog,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_owned();
    let log = AuditLog::with_user(&Paths::under(&root).audit_file(), "operator");
    Fixture {
        _dir: dir,
        root,
        log,
    }
}

/// The lines of the file, each parsed as JSON.
fn file_lines(path: &Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{l:?}: {e}")))
        .collect()
}

/// Appends one event and returns the single line it left in the file.
fn recorded(event: Event) -> Value {
    let f = fixture();
    f.log.append_at(event, moment()).unwrap();
    let text = std::fs::read_to_string(f.log.path()).unwrap();
    assert!(text.ends_with('\n'));
    assert_eq!(text.lines().count(), 1, "{text}");
    let lines = file_lines(f.log.path());
    lines.into_iter().next().unwrap()
}

fn expect(
    action: &str,
    with_bmc: bool,
    params: Value,
    outcome: &str,
    detail: Option<&str>,
) -> Value {
    let mut v = json!({
        "time": MOMENT,
        "user": "operator",
        "bmc": null,
        "action": action,
        "params": params,
        "outcome": outcome,
    });
    if with_bmc {
        v["bmc"] = json!({"id": "id-r4n7", "name": "rack 4 node 7", "host": "bmc-r4n7.example"});
    }
    if let Some(d) = detail {
        v["detail"] = json!(d);
    }
    v
}

#[test]
fn connect() {
    let line = recorded(
        Event::of(Open::Connect, Some(&bmc()))
            .param("view_only", true)
            .ok(),
    );
    assert_eq!(
        line,
        expect("connect", true, json!({"view_only": true}), "ok", None)
    );
}

#[test]
fn leave() {
    let line = recorded(
        Event::of(Open::Leave, Some(&bmc()))
            .param("seconds", 754)
            .ok(),
    );
    assert_eq!(
        line,
        expect("leave", true, json!({"seconds": 754}), "ok", None)
    );
}

#[test]
fn power() {
    let e = Error::new(ErrorKind::Timeout, "no answer to the reset request in 30 s");
    let line = recorded(
        Event::of(Open::Power, Some(&bmc()))
            .param("action", "force-off")
            .failed(&e),
    );
    assert_eq!(
        line,
        expect(
            "power",
            true,
            json!({"action": "force-off"}),
            "timeout",
            Some("no answer to the reset request in 30 s")
        )
    );
    assert_eq!(ErrorKind::Timeout.name(), "timeout");
}

#[test]
fn boot_override() {
    let line = recorded(
        Event::of(Open::BootOverride, Some(&bmc()))
            .param("target", "pxe")
            .param("once", true)
            .ok(),
    );
    assert_eq!(
        line,
        expect(
            "boot-override",
            true,
            json!({"target": "pxe", "once": true}),
            "ok",
            None
        )
    );
}

#[test]
fn indicator() {
    let line = recorded(
        Event::of(Open::Indicator, Some(&bmc()))
            .param("state", "blinking")
            .ok(),
    );
    assert_eq!(
        line,
        expect("indicator", true, json!({"state": "blinking"}), "ok", None)
    );
}

#[test]
fn mount() {
    let result: Result<(), Error> = Err(Error::new(ErrorKind::Busy, "the media slot is in use"));
    let line = recorded(
        Event::of(Open::Mount, Some(&bmc()))
            .param("image", "installer.iso")
            .param("bytes", 1_474_560)
            .result(&result),
    );
    assert_eq!(
        line,
        expect(
            "mount",
            true,
            json!({"image": "installer.iso", "bytes": 1_474_560}),
            "busy",
            Some("the media slot is in use")
        )
    );
}

#[test]
fn eject() {
    let result: Result<u8, Error> = Ok(1);
    let line = recorded(Event::of(Open::Eject, Some(&bmc())).result(&result));
    assert_eq!(line, expect("eject", true, json!({}), "ok", None));
}

#[test]
fn session_end() {
    let line = recorded(
        Event::of(Open::SessionEnd, Some(&bmc()))
            .param("session", "3")
            .param("owner", "someone-else")
            .ok(),
    );
    assert_eq!(
        line,
        expect(
            "session-end",
            true,
            json!({"session": "3", "owner": "someone-else"}),
            "ok",
            None
        )
    );
}

#[test]
fn bmc_reset() {
    let line = recorded(
        Event::of(Open::BmcReset, Some(&bmc()))
            .failed_with(ErrorKind::Unsupported, "no reset action"),
    );
    assert_eq!(
        line,
        expect(
            "bmc-reset",
            true,
            json!({}),
            "unsupported",
            Some("no reset action")
        )
    );
}

#[test]
fn typed_secret() {
    let line = recorded(Event::typed_secret(&bmc(), "disk unlock", 23).ok());
    assert_eq!(
        line,
        expect(
            "typed-secret",
            true,
            json!({"secret": "disk unlock", "length": 23}),
            "ok",
            None
        )
    );
}

#[test]
fn paste() {
    let line = recorded(Event::paste(&bmc(), 1024).ok());
    assert_eq!(
        line,
        expect("paste", true, json!({"length": 1024}), "ok", None)
    );
    // A failed paste records the kind and no free text.
    let line = recorded(Event::paste(&bmc(), 5).failed(ErrorKind::Disconnected));
    assert_eq!(
        line,
        expect("paste", true, json!({"length": 5}), "disconnected", None)
    );
}

#[test]
fn repin() {
    let line = recorded(
        Event::of(Open::Repin, Some(&bmc()))
            .param("old", "sha256:aa11")
            .param("new", "sha256:bb22")
            .ok(),
    );
    assert_eq!(
        line,
        expect(
            "repin",
            true,
            json!({"old": "sha256:aa11", "new": "sha256:bb22"}),
            "ok",
            None
        )
    );
}

#[test]
fn scan() {
    let line = recorded(
        Event::of(Open::Scan, None)
            .param("range", "192.0.2.0/24")
            .param("found", 12)
            .ok(),
    );
    assert_eq!(
        line,
        expect(
            "scan",
            false,
            json!({"range": "192.0.2.0/24", "found": 12}),
            "ok",
            None
        )
    );
}

#[test]
fn import() {
    let line = recorded(
        Event::of(Open::Import, None)
            .param("file", "bmcs.csv")
            .param("added", 40)
            .param("rejected", 2)
            .ok(),
    );
    assert_eq!(
        line,
        expect(
            "import",
            false,
            json!({"file": "bmcs.csv", "added": 40, "rejected": 2}),
            "ok",
            None
        )
    );
}

#[test]
fn export() {
    let line = recorded(
        Event::of(Open::Export, None)
            .param("file", "inventory.csv")
            .failed_with(ErrorKind::Local, "permission denied"),
    );
    assert_eq!(
        line,
        expect(
            "export",
            false,
            json!({"file": "inventory.csv"}),
            "local",
            Some("permission denied")
        )
    );
}

#[test]
fn password_copy() {
    let line = recorded(Event::password_copy(&bmc()).ok());
    assert_eq!(line, expect("password-copy", true, json!({}), "ok", None));
}

#[test]
fn serial() {
    let line = recorded(
        Event::of(Open::Serial, Some(&bmc()))
            .param("log", "serial-r4n7.log")
            .ok(),
    );
    assert_eq!(
        line,
        expect(
            "serial",
            true,
            json!({"log": "serial-r4n7.log"}),
            "ok",
            None
        )
    );
}

#[test]
fn bulk() {
    let line = recorded(
        Event::of(Open::Bulk, None)
            .param("operation", "power force-off")
            .param("targets", 16)
            .param("ok", 15)
            .param("failed", 1)
            .ok(),
    );
    assert_eq!(
        line,
        expect(
            "bulk",
            false,
            json!({"operation": "power force-off", "targets": 16, "ok": 15, "failed": 1}),
            "ok",
            None
        )
    );
}

#[test]
fn launch() {
    let line = recorded(
        Event::of(Open::Launch, Some(&bmc()))
            .param("launcher", "terminal")
            .ok(),
    );
    assert_eq!(
        line,
        expect("launch", true, json!({"launcher": "terminal"}), "ok", None)
    );
}

#[test]
fn a_credential_fetch_names_the_source_the_account_and_the_machine() {
    let line = recorded(
        Event::of(Open::CredentialFetch, Some(&bmc()))
            .param("source", "lab")
            .param("account", "alice")
            .param("mac", "aa:bb:cc:dd:ee:ff")
            .ok(),
    );
    assert_eq!(
        line,
        expect(
            "credential-fetch",
            true,
            json!({"source": "lab", "account": "alice", "mac": "aa:bb:cc:dd:ee:ff"}),
            "ok",
            None
        )
    );
}

#[test]
fn every_action_has_its_own_name_in_the_file() {
    // The tests above cover each action; this pins the list they cover.
    let names: Vec<&str> = Action::ALL.iter().map(|a| a.name()).collect();
    assert_eq!(
        names,
        [
            "connect",
            "leave",
            "power",
            "boot-override",
            "indicator",
            "mount",
            "eject",
            "session-end",
            "bmc-reset",
            "typed-secret",
            "paste",
            "repin",
            "scan",
            "import",
            "export",
            "password-copy",
            "serial",
            "bulk",
            "launch",
            "credential-fetch",
        ]
    );
    for action in Action::ALL {
        assert_eq!(serde_json::to_value(action).unwrap(), json!(action.name()));
    }
}

#[test]
fn the_time_is_utc_now_and_the_user_is_the_os_user() {
    let dir = tempfile::tempdir().unwrap();
    let log = AuditLog::new(&dir.path().join("audit.jsonl"));
    let before = SystemTime::now();
    log.append(Event::of(Open::Scan, None).ok()).unwrap();
    let after = SystemTime::now();
    let line = &file_lines(log.path())[0];
    let time = line["time"].as_str().unwrap();
    assert!(time.ends_with('Z') && time.len() == 24, "{time}");
    let parsed = bmcview_core::timefmt::from_rfc3339(time).unwrap();
    // The file keeps milliseconds.
    assert!(parsed + Duration::from_millis(1) >= before && parsed <= after);
    assert_eq!(line["user"].as_str().unwrap(), audit::os_user());
    assert!(!audit::os_user().is_empty());
}

#[test]
fn pasted_text_and_typed_secrets_are_nowhere_on_disk() {
    let f = fixture();
    let pasted = "NEEDLE-pasted-text-4f1c9d";
    let typed = "NEEDLE-typed-secret-88e2a0";
    let known = "NEEDLE-secret-label-51b7";
    let mut bmc = bmc();
    bmc.name = "NEEDLE-bmc-name-c03e".into();

    f.log.append(Event::paste(&bmc, pasted.len()).ok()).unwrap();
    f.log
        .append(Event::typed_secret(&bmc, known, typed.len()).ok())
        .unwrap();
    f.log
        .append(Event::typed_secret(&bmc, known, typed.len()).failed(ErrorKind::Disconnected))
        .unwrap();
    f.log.append(Event::password_copy(&bmc).ok()).unwrap();

    // The search works: it finds the two needles that are meant to be there.
    let audit_file = Paths::under(&f.root).audit_file();
    assert_eq!(
        common::files_containing(&f.root, "NEEDLE-bmc-name-c03e"),
        std::slice::from_ref(&audit_file)
    );
    assert_eq!(common::files_containing(&f.root, known), [audit_file]);
    // And finds neither text.
    assert_eq!(
        common::files_containing(&f.root, pasted),
        Vec::<PathBuf>::new()
    );
    assert_eq!(
        common::files_containing(&f.root, typed),
        Vec::<PathBuf>::new()
    );

    // What is there instead: the lengths.
    let lines = file_lines(f.log.path());
    assert_eq!(lines[0]["params"], json!({"length": pasted.len()}));
    assert_eq!(
        lines[1]["params"],
        json!({"secret": known, "length": typed.len()})
    );
    assert_eq!(lines.len(), 4);
}

#[test]
fn the_log_only_grows() {
    let f = fixture();
    let mut previous = Vec::new();
    for n in 0..20 {
        f.log
            .append(Event::of(Open::Power, Some(&bmc())).param("n", n).ok())
            .unwrap();
        let now = std::fs::read(f.log.path()).unwrap();
        assert!(
            now.starts_with(&previous),
            "earlier bytes changed at append {n}"
        );
        assert!(now.len() > previous.len());
        previous = now;
    }
    // A second handle on the same file (another window, a restart) appends.
    let second = AuditLog::with_user(f.log.path(), "operator");
    second.append(Event::of(Open::Scan, None).ok()).unwrap();
    let now = std::fs::read(f.log.path()).unwrap();
    assert!(now.starts_with(&previous));
    assert_eq!(file_lines(f.log.path()).len(), 21);
}

#[test]
fn appends_from_many_threads_stay_whole_lines() {
    let f = fixture();
    let log = std::sync::Arc::new(f.log);
    let threads: Vec<_> = (0..8)
        .map(|t| {
            let log = log.clone();
            std::thread::spawn(move || {
                for n in 0..50 {
                    log.append(
                        Event::of(Open::Bulk, None)
                            .param("thread", t)
                            .param("n", n)
                            .param("padding", "x".repeat(300))
                            .ok(),
                    )
                    .unwrap();
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    // file_lines panics on any line that is not one whole JSON object.
    let lines = file_lines(log.path());
    assert_eq!(lines.len(), 400);
    for t in 0..8 {
        let ns: Vec<i64> = lines
            .iter()
            .filter(|l| l["params"]["thread"] == json!(t))
            .map(|l| l["params"]["n"].as_i64().unwrap())
            .collect();
        assert_eq!(ns, (0..50).collect::<Vec<_>>());
    }
}

#[cfg(unix)]
#[test]
fn the_file_is_private_to_the_user() {
    use std::os::unix::fs::PermissionsExt;
    let f = fixture();
    f.log.append(Event::of(Open::Scan, None).ok()).unwrap();
    let mode = std::fs::metadata(f.log.path())
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o077, 0, "{mode:o}");
}

fn at(seconds: u64) -> SystemTime {
    moment() + Duration::from_secs(seconds)
}

/// Five entries: two BMCs, three actions, 10 s apart.
fn filled() -> (Fixture, Bmc, Bmc) {
    let f = fixture();
    let a = bmc();
    let mut b = Bmc::new("spare", "192.0.2.9", "generic", "admin");
    b.id = "id-spare".into();
    let e = Error::new(ErrorKind::AuthFailed, "401 from the login request");
    f.log
        .append_at(Event::of(Open::Connect, Some(&a)).ok(), at(0))
        .unwrap();
    f.log
        .append_at(
            Event::of(Open::Power, Some(&a)).param("action", "on").ok(),
            at(10),
        )
        .unwrap();
    f.log
        .append_at(Event::of(Open::Connect, Some(&b)).failed(&e), at(20))
        .unwrap();
    f.log
        .append_at(Event::of(Open::Scan, None).param("found", 2).ok(), at(30))
        .unwrap();
    f.log.append_at(Event::paste(&b, 7).ok(), at(40)).unwrap();
    (f, a, b)
}

#[test]
fn reading_back_with_filters() {
    let (f, a, b) = filled();
    let read = |filter: Filter| {
        let found = f.log.read(&filter).unwrap();
        assert_eq!(found.unreadable_lines, Vec::<usize>::new());
        found
            .entries
            .iter()
            .map(|e| format!("{} {}", &e.time[17..19], e.action.name()))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        read(Filter::default()),
        [
            "05 connect",
            "15 power",
            "25 connect",
            "35 scan",
            "45 paste"
        ]
    );
    assert_eq!(
        read(Filter {
            action: Some(Action::Connect),
            ..Filter::default()
        }),
        ["05 connect", "25 connect"]
    );
    assert_eq!(
        read(Filter {
            bmc_id: Some(a.id.clone()),
            ..Filter::default()
        }),
        ["05 connect", "15 power"]
    );
    assert_eq!(
        read(Filter {
            bmc_id: Some(b.id.clone()),
            action: Some(Action::Paste),
            ..Filter::default()
        }),
        ["45 paste"]
    );
    // From is inclusive, until is exclusive.
    assert_eq!(
        read(Filter {
            from: Some(at(10)),
            until: Some(at(30)),
            ..Filter::default()
        }),
        ["15 power", "25 connect"]
    );
    assert_eq!(
        read(Filter {
            from: Some(at(41)),
            ..Filter::default()
        }),
        Vec::<String>::new()
    );
    assert_eq!(
        read(Filter {
            until: Some(at(1)),
            ..Filter::default()
        }),
        ["05 connect"]
    );
    assert_eq!(
        read(Filter {
            bmc_id: Some("nobody".into()),
            ..Filter::default()
        }),
        Vec::<String>::new()
    );

    // The entries carry what the file carries.
    let all = f.log.read(&Filter::default()).unwrap().entries;
    assert_eq!(all[2].outcome, "auth-failed");
    assert_eq!(all[2].detail.as_deref(), Some("401 from the login request"));
    assert!(!all[2].is_ok() && all[0].is_ok());
    assert_eq!(all[2].bmc.as_ref().unwrap().host, "192.0.2.9");
    assert_eq!(all[3].bmc, None);
    assert_eq!(
        serde_json::to_value(&all).unwrap(),
        Value::Array(file_lines(f.log.path()))
    );
}

#[test]
fn a_missing_log_is_empty_and_a_damaged_line_is_reported() {
    let f = fixture();
    assert_eq!(f.log.read(&Filter::default()).unwrap().entries.len(), 0);

    let (f, ..) = filled();
    // A write cut off by a crash: half a line and no line end.
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(f.log.path())
        .unwrap();
    file.write_all(b"{\"time\":\"2026-01-02T03:0").unwrap();
    drop(file);
    f.log
        .append_at(Event::of(Open::Scan, None).ok(), at(50))
        .unwrap();

    let found = f.log.read(&Filter::default()).unwrap();
    assert_eq!(found.unreadable_lines, [6]);
    assert_eq!(
        found.entries.len(),
        6,
        "the entry after the damage is intact"
    );
    assert_eq!(found.entries[5].time, "2026-01-02T03:04:55.678Z");
}

#[test]
fn export_as_json_and_csv() {
    let (f, ..) = filled();
    let entries = f.log.read(&Filter::default()).unwrap().entries;

    let json_text = audit::to_json(&entries);
    let exported: Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(exported, Value::Array(file_lines(f.log.path())));

    let csv = audit::to_csv(&entries);
    let lines: Vec<&str> = csv.split("\r\n").collect();
    assert_eq!(
        lines.len(),
        7,
        "header, five entries, and the end of the last line"
    );
    assert_eq!(
        lines[0],
        "time,user,bmc_id,bmc_name,bmc_host,action,outcome,detail,params"
    );
    assert_eq!(
        lines[1],
        "2026-01-02T03:04:05.678Z,operator,id-r4n7,rack 4 node 7,bmc-r4n7.example,connect,ok,,"
    );
    assert_eq!(
        lines[2],
        "2026-01-02T03:04:15.678Z,operator,id-r4n7,rack 4 node 7,bmc-r4n7.example,power,ok,,\"{\"\"action\"\":\"\"on\"\"}\""
    );
    assert_eq!(
        lines[3],
        "2026-01-02T03:04:25.678Z,operator,id-spare,spare,192.0.2.9,connect,auth-failed,401 from the login request,"
    );
    assert_eq!(
        lines[4],
        "2026-01-02T03:04:35.678Z,operator,,,,scan,ok,,\"{\"\"found\"\":2}\""
    );
    assert_eq!(
        lines[5],
        "2026-01-02T03:04:45.678Z,operator,id-spare,spare,192.0.2.9,paste,ok,,\"{\"\"length\"\":7}\""
    );
    assert_eq!(lines[6], "");
}
