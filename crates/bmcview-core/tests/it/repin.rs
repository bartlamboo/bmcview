//! F36 (ruling R15): bulk re-pin. Fakes "restarted" with new certificates;
//! the survey is handshake-only (no fake records a request or a byte of
//! application data), only ticked rows are re-pinned (the pin file is
//! compared), and one certificate on several BMCs raises the warning.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use bmcview_core::repin::{self, Applied, Duplicate, Skipped, State, Subject};
use bmcview_core::tofu::{self, CaBundle, PinStore, Route, Verdict};
use bmcview_kit::testkit::{FakeHttpProxy, FakeTls, TestCa, TlsIdentity};

const TIMEOUT: Duration = Duration::from_secs(10);

fn subject(id: &str, port: u16) -> Subject {
    Subject {
        id: id.to_owned(),
        name: format!("BMC {id}"),
        host: "127.0.0.1".to_owned(),
        port,
        route: Route::default(),
    }
}

fn ep(port: u16) -> String {
    tofu::endpoint("127.0.0.1", port)
}

async fn fake() -> FakeTls {
    FakeTls::start(TlsIdentity::self_signed(&["localhost"])).await
}

fn print(server: &FakeTls) -> String {
    tofu::fingerprint(&server.leaf_der())
}

/// The pin file as a fresh process would read it.
fn pins_on_disk(path: &Path, ports: &[u16]) -> BTreeMap<u16, Option<String>> {
    let store = PinStore::load(path).unwrap();
    ports.iter().map(|p| (*p, store.get(&ep(*p)))).collect()
}

fn vacant_port() -> u16 {
    bmcview_kit::testkit::vacant_port()
}

#[tokio::test]
async fn only_ticked_rows_are_re_pinned_and_nothing_but_handshakes_happens() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("known_hosts.toml");
    let pins = Arc::new(PinStore::load(&path).unwrap());

    // a, b: changed, each to its own new certificate. c, d: changed to the
    // SAME certificate. e: unchanged. f: gone. g: never pinned.
    let (a, b, c, d, e, g) = (
        fake().await,
        fake().await,
        fake().await,
        fake().await,
        fake().await,
        fake().await,
    );
    let f = vacant_port();
    let mut old = BTreeMap::new();
    for server in [&a, &b, &c, &d, &e] {
        pins.trust(&ep(server.port), &print(server)).unwrap();
        old.insert(server.port, print(server));
    }
    pins.trust(&ep(f), "sha256:00").unwrap();

    // Firmware day.
    a.set_identity(TlsIdentity::self_signed(&["localhost"]));
    b.set_identity(TlsIdentity::self_signed(&["localhost"]));
    let shared = TlsIdentity::self_signed(&["localhost"]);
    c.set_identity(shared.clone());
    d.set_identity(shared);
    let ports = [a.port, b.port, c.port, d.port, e.port, f, g.port];
    let before_text = std::fs::read_to_string(&path).unwrap();
    let before = pins_on_disk(&path, &ports);

    let subjects = vec![
        subject("a", a.port),
        subject("b", b.port),
        subject("c", c.port),
        subject("d", d.port),
        subject("e", e.port),
        subject("f", f),
        subject("g", g.port),
    ];
    let survey = repin::survey(pins.clone(), subjects, TIMEOUT, 3).await;

    let state = |id: &str| &survey.rows.iter().find(|r| r.id == id).unwrap().state;
    let changed = |server: &FakeTls| State::Changed {
        old: old[&server.port].clone(),
        new: print(server),
    };
    assert_eq!(
        survey
            .rows
            .iter()
            .map(|r| r.id.as_str())
            .collect::<Vec<_>>(),
        ["a", "b", "c", "d", "e", "f", "g"],
        "rows keep the order given"
    );
    assert_eq!(state("a"), &changed(&a));
    assert_eq!(state("b"), &changed(&b));
    assert_eq!(state("c"), &changed(&c));
    assert_eq!(state("d"), &changed(&d));
    assert_eq!(
        state("e"),
        &State::Unchanged {
            fingerprint: print(&e)
        }
    );
    assert!(
        matches!(state("f"), State::Failed { .. }),
        "{:?}",
        state("f")
    );
    assert_eq!(
        state("g"),
        &State::New {
            fingerprint: print(&g)
        }
    );
    assert_ne!(
        print(&a),
        old[&a.port],
        "the fake really has a new certificate"
    );

    // The warning: c and d present one certificate; a and b do not.
    assert_eq!(
        survey.duplicates,
        vec![Duplicate {
            fingerprint: print(&c),
            ids: vec!["c".into(), "d".into()],
        }]
    );
    assert!(survey.is_duplicate("c") && survey.is_duplicate("d"));
    assert!(!survey.is_duplicate("a") && !survey.is_duplicate("e"));

    // Looking changed nothing.
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before_text);

    // The user ticks a (and nothing else).
    let applied = repin::apply(&pins, &survey, &["a"]).unwrap();
    assert_eq!(
        applied,
        Applied {
            pinned: vec!["a".into()],
            skipped: vec![],
        }
    );
    let mut expected = before.clone();
    expected.insert(a.port, Some(print(&a)));
    assert_eq!(pins_on_disk(&path, &ports), expected);
    assert_ne!(expected, before);

    // What every fake recorded: one connection each (the survey; applying
    // opens none), no request, not a byte of application data.
    for (name, server) in [
        ("a", &a),
        ("b", &b),
        ("c", &c),
        ("d", &d),
        ("e", &e),
        ("g", &g),
    ] {
        server.settled(1).await;
        assert_eq!(server.connections(), 1, "{name}");
        assert!(
            server.requests().is_empty(),
            "{name}: {:?}",
            server.requests()
        );
        assert_eq!(server.app_bytes(), 0, "{name}");
    }

    // And it means what it says: a is trusted now, b still is not.
    let check = async |port| {
        tofu::check(pins.clone(), "127.0.0.1", port, TIMEOUT)
            .await
            .unwrap()
    };
    assert!(matches!(check(a.port).await, Verdict::Trusted { .. }));
    assert!(matches!(
        check(b.port).await,
        Verdict::CertificateChanged { .. }
    ));
}

#[tokio::test]
async fn apply_pins_what_the_user_saw_or_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("known_hosts.toml");
    let pins = Arc::new(PinStore::load(&path).unwrap());
    let (a, b, e) = (fake().await, fake().await, fake().await);
    let gone = vacant_port();
    for server in [&a, &b, &e] {
        pins.trust(&ep(server.port), &print(server)).unwrap();
    }
    a.set_identity(TlsIdentity::self_signed(&["localhost"]));
    b.set_identity(TlsIdentity::self_signed(&["localhost"]));
    let shown_for_a = print(&a);
    let subjects = vec![
        subject("a", a.port),
        subject("b", b.port),
        subject("e", e.port),
        subject("gone", gone),
    ];
    let survey = repin::survey(pins.clone(), subjects, TIMEOUT, repin::DEFAULT_PARALLEL).await;

    // After the survey: a's certificate changes AGAIN (what the user was
    // shown is no longer what is there), and somebody re-pins b by hand.
    a.set_identity(TlsIdentity::self_signed(&["localhost"]));
    pins.trust(&ep(b.port), "sha256:decided-elsewhere").unwrap();
    let ports = [a.port, b.port, e.port, gone];
    let before = pins_on_disk(&path, &ports);

    let applied = repin::apply(&pins, &survey, &["a", "b", "e", "gone", "nobody"]).unwrap();
    assert_eq!(applied.pinned, vec!["a".to_owned()]);
    assert_eq!(
        applied.skipped,
        vec![
            ("b".to_owned(), Skipped::PinMoved),
            ("e".to_owned(), Skipped::NothingToPin),
            ("gone".to_owned(), Skipped::NothingToPin),
            ("nobody".to_owned(), Skipped::NotInSurvey),
        ]
    );
    let mut expected = before.clone();
    // The fingerprint from the table, not whatever is presented now.
    expected.insert(a.port, Some(shown_for_a));
    assert_eq!(pins_on_disk(&path, &ports), expected);
    assert_eq!(a.connections(), 1, "apply opened no connection");
    // So the certificate that appeared after the survey is still refused.
    let now = tofu::check(pins.clone(), "127.0.0.1", a.port, TIMEOUT)
        .await
        .unwrap();
    assert!(matches!(now, Verdict::CertificateChanged { .. }), "{now:?}");
}

/// The survey takes the BMC's route: its proxy and its authorities.
#[tokio::test]
async fn survey_goes_through_the_proxy_and_knows_the_authorities() {
    let ca = TestCa::new("bmcview test CA");
    let behind = fake().await;
    let signed = FakeTls::start(ca.issue(&["127.0.0.1"])).await;
    let proxy = FakeHttpProxy::start(None).await;
    let port = vacant_port();
    proxy.route("127.0.0.1", port, behind.port);
    let pins = Arc::new(PinStore::in_memory());
    pins.trust(&ep(signed.port), "sha256:an-old-pin").unwrap();

    let mut via = subject("via", port);
    via.route.proxy = Some(proxy.proxy(None));
    let direct = subject("direct", port);
    let mut by_ca = subject("ca", signed.port);
    by_ca.route.anchors = Some(Arc::new(
        CaBundle::from_pem(ca.pem().as_bytes(), "test").unwrap(),
    ));
    let survey = repin::survey(pins.clone(), vec![via, direct, by_ca], TIMEOUT, 8).await;

    assert_eq!(
        survey.rows[0].state,
        State::New {
            fingerprint: print(&behind)
        }
    );
    assert_eq!(proxy.connects(), vec![format!("127.0.0.1:{port}")]);
    assert!(matches!(survey.rows[1].state, State::Failed { .. }));
    assert_eq!(
        survey.rows[2].state,
        State::CaTrusted {
            fingerprint: print(&signed)
        }
    );
    // CA-trusted rows cannot be pinned: there is nothing to decide.
    let applied = repin::apply(&pins, &survey, &["ca"]).unwrap();
    assert_eq!(
        applied.skipped,
        vec![("ca".to_owned(), Skipped::NothingToPin)]
    );
    assert_eq!(
        pins.get(&ep(signed.port)).as_deref(),
        Some("sha256:an-old-pin")
    );
    behind.settled(1).await;
    signed.settled(1).await;
    assert_eq!(behind.connections(), 1);
    assert!(behind.requests().is_empty() && signed.requests().is_empty());
    assert_eq!(behind.app_bytes() + signed.app_bytes(), 0);
}

/// Two entries for one address are one BMC; an unchanged BMC whose
/// certificate turns up on another address is a duplicate.
#[tokio::test]
async fn what_counts_as_the_same_certificate() {
    let (a, b) = (fake().await, fake().await);
    let pins = Arc::new(PinStore::in_memory());
    pins.trust(&ep(a.port), &print(&a)).unwrap();
    let twice = vec![subject("b1", b.port), subject("b2", b.port)];
    let survey = repin::survey(pins.clone(), twice, TIMEOUT, 8).await;
    assert!(survey.duplicates.is_empty(), "{:?}", survey.duplicates);
    // Both entries share the pin; ticking both is not a conflict.
    let applied = repin::apply(&pins, &survey, &["b1", "b2"]).unwrap();
    assert_eq!(applied.pinned, vec!["b1".to_owned(), "b2".to_owned()]);

    // b now presents a's certificate: a itself is unchanged, b changed.
    let pins = Arc::new(PinStore::in_memory());
    pins.trust(&ep(a.port), &print(&a)).unwrap();
    let identity = TlsIdentity::self_signed(&["localhost"]);
    a.set_identity(identity.clone());
    pins.trust(&ep(a.port), &print(&a)).unwrap();
    b.set_identity(identity);
    let survey = repin::survey(
        pins,
        vec![subject("a", a.port), subject("b", b.port)],
        TIMEOUT,
        8,
    )
    .await;
    assert!(matches!(survey.rows[0].state, State::Unchanged { .. }));
    assert!(matches!(survey.rows[1].state, State::New { .. }));
    assert_eq!(survey.duplicates.len(), 1);
    assert_eq!(survey.duplicates[0].ids, ["a", "b"]);
}
