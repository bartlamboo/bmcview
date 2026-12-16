//! The Carlo client against a recording fake server on localhost. What is
//! asserted is what the fake received: which requests, how many, and how
//! many connections.

use std::sync::Arc;

use bmcview_carlo::testkit::{AccessRoute, FakeCarlo, FakeHost, FakeUser, TunnelRoute, Tunnelled};
use bmcview_carlo::{CarloConnector, KIND, NO_TUNNEL, TOO_OLD, driver_for};
use bmcview_core::remote::{Connector, Context, Reach, RemoteDef, Session};
use bmcview_core::secrets::Secret;
use bmcview_core::tofu::{self, CaBundle, PinStore, Verdict};
use bmcview_driver_api::ErrorKind;

const ANNA_PASSWORD: &str = "anna-carlo-pass-7Q";

fn users() -> Vec<FakeUser> {
    vec![
        FakeUser {
            name: "anna".into(),
            password: ANNA_PASSWORD.into(),
            sees: vec![1, 2, 3],
        },
        FakeUser {
            name: "ben".into(),
            password: "ben-carlo-pass".into(),
            sees: vec![4],
        },
    ]
}

fn hosts() -> Vec<FakeHost> {
    let mut one = FakeHost::new(1, "AA:BB:CC:00:00:01", "node001", "192.0.2.1");
    one.flavor = Some("megarac-spx".into());
    let mut two = FakeHost::new(2, "aa:bb:cc:00:00:02", "node002", "192.0.2.2");
    two.status = "offline".into();
    let mut three = FakeHost::new(3, "aa:bb:cc:00:00:03", "", "192.0.2.3");
    three.bmc_ip = None;
    three.access_ip = None;
    three.status = "no_lease".into();
    let four = FakeHost::new(4, "aa:bb:cc:00:00:04", "other-company", "192.0.2.4");
    vec![one, two, three, four]
}

struct World {
    fake: FakeCarlo,
    connector: CarloConnector,
    cx: Context,
}

impl World {
    /// The fake's authority stands in for the system's trust store.
    async fn trusted() -> Self {
        let fake = FakeCarlo::start(users(), hosts()).await;
        let roots = CaBundle::from_pem(fake.ca_pem().as_bytes(), "test").unwrap();
        Self {
            connector: CarloConnector::with_roots(Some(Arc::new(roots))),
            cx: Context {
                pins: Arc::new(PinStore::in_memory()),
                anchors: None,
            },
            fake,
        }
    }

    /// Nothing vouches for the fake's certificate.
    async fn unknown() -> Self {
        let mut world = Self::trusted().await;
        world.connector = CarloConnector::with_roots(None);
        world
    }

    fn def(&self, user: &str) -> RemoteDef {
        RemoteDef {
            name: "lab".into(),
            kind: KIND.into(),
            url: self.fake.url(),
            username: user.into(),
            browser_sign_in: false,
            proxy: None,
        }
    }

    async fn anna(&self) -> Arc<dyn Session> {
        self.connector
            .sign_in(&self.def("anna"), &Secret::new(ANNA_PASSWORD), &self.cx)
            .await
            .expect("sign-in")
    }
}

#[tokio::test]
async fn an_http_address_is_refused_without_a_connection() {
    let w = World::trusted().await;
    let mut def = w.def("anna");
    def.url = format!("http://localhost:{}", w.fake.port);

    let e = w.connector.check(&def, &w.cx).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Local);
    assert!(e.detail.contains("https://"), "{}", e.detail);
    let e = w
        .connector
        .sign_in(&def, &Secret::new(ANNA_PASSWORD), &w.cx)
        .await
        .err()
        .expect("refused");
    assert_eq!(e.kind, ErrorKind::Local);
    assert!(!e.detail.contains(ANNA_PASSWORD));

    assert_eq!(w.fake.connections(), 0, "nothing may be connected");
    assert!(w.fake.seen().is_empty());
}

/// The twin: the same calls with `https://` do arrive.
#[tokio::test]
async fn an_https_address_is_connected() {
    let w = World::trusted().await;
    w.connector.check(&w.def("anna"), &w.cx).await.unwrap();
    w.anna().await;
    assert!(w.fake.connections() >= 2);
    assert_eq!(w.fake.count("POST", "/api/auth/login"), 1);
}

#[tokio::test]
async fn a_wrong_password_is_tried_exactly_once() {
    let w = World::trusted().await;
    let wrong = "not-annas-password-X9";
    let e = w
        .connector
        .sign_in(&w.def("anna"), &Secret::new(wrong), &w.cx)
        .await
        .err()
        .expect("refused");
    assert_eq!(e.kind, ErrorKind::AuthFailed);
    assert!(!e.detail.contains(wrong), "{}", e.detail);
    assert!(!format!("{e:?}").contains(wrong));

    let seen = w.fake.seen();
    assert_eq!(seen.len(), 1, "one request, no retry: {seen:?}");
    assert_eq!(seen[0].method, "POST");
    assert_eq!(seen[0].path, "/api/auth/login");
    // What was sent is what the user typed, as JSON.
    let body: serde_json::Value = serde_json::from_str(&seen[0].body).unwrap();
    assert_eq!(body["username"], "anna");
    assert_eq!(body["password"], wrong);
    assert!(w.fake.tokens().is_empty());
}

#[tokio::test]
async fn the_right_password_signs_in_with_one_request() {
    let w = World::trusted().await;
    w.anna().await;
    let seen = w.fake.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(w.fake.tokens().len(), 1);
}

#[tokio::test]
async fn the_list_is_what_the_server_shows_this_account() {
    let w = World::trusted().await;
    let session = w.anna().await;
    let list = session.hosts().await.unwrap();

    let keys: Vec<&str> = list.iter().map(|h| h.key.as_str()).collect();
    assert_eq!(
        keys,
        [
            "aa:bb:cc:00:00:01",
            "aa:bb:cc:00:00:02",
            "aa:bb:cc:00:00:03"
        ],
        "ben's machine is in the status answer and must not leak into the list"
    );
    assert_eq!(list[0].name, "node001");
    assert_eq!(list[0].handle, "1");
    assert_eq!(list[0].address, "192.0.2.1");
    assert_eq!(list[0].model, "Model X");
    assert_eq!(list[0].reach, Reach::Reachable);
    assert_eq!(list[0].status, "on");
    assert_eq!(list[1].reach, Reach::Unreachable);
    assert_eq!(list[1].status, "offline");
    // No host name: the MAC stands in. No lease: no address.
    assert_eq!(list[2].name, "aa:bb:cc:00:00:03");
    assert_eq!(list[2].address, "");
    assert_eq!(list[2].reach, Reach::Unreachable);

    // Listing twice asked for the list twice and for no login at all.
    session.hosts().await.unwrap();
    assert_eq!(w.fake.count("GET", "/api/hosts"), 2);
    assert_eq!(w.fake.count("GET", "/api/ipmi/status"), 2);
    assert_eq!(w.fake.count_containing("bmc-access"), 0);
    assert_eq!(w.fake.count_containing("bmc-proxy"), 0);
    assert_eq!(w.fake.count("POST", "/api/auth/login"), 1);
    // The light list, hidden hosts left out, with the token.
    let get = w
        .fake
        .seen()
        .into_iter()
        .find(|s| s.path == "/api/hosts")
        .unwrap();
    assert_eq!(get.query, "include_hidden=false&light=true");
    assert_eq!(get.bearer.as_deref(), Some(w.fake.tokens()[0].as_str()));
}

/// Seen on a real server: a BMC without a lease reports the unspecified
/// address, the server's ping of that address succeeds, and the server calls
/// the BMC alive.
#[tokio::test]
async fn a_bmc_at_the_unspecified_address_is_unreachable_whatever_the_server_says() {
    let w = World::trusted().await;
    let mut v4 = FakeHost::new(1, "aa:bb:cc:00:00:01", "nowhere4", "0.0.0.0");
    v4.status = "no_ipmi".into();
    let mut v6 = FakeHost::new(2, "aa:bb:cc:00:00:02", "nowhere6", "::");
    v6.status = "on".into();
    let real = FakeHost::new(3, "aa:bb:cc:00:00:03", "real", "192.0.2.3");
    w.fake.set_hosts(vec![v4, v6, real]);
    let list = w.anna().await.hosts().await.unwrap();

    assert_eq!(list.len(), 3);
    for nowhere in &list[..2] {
        assert_eq!(nowhere.address, "", "{}", nowhere.name);
        assert_eq!(nowhere.reach, Reach::Unreachable, "{}", nowhere.name);
    }
    assert_eq!(list[2].address, "192.0.2.3");
    assert_eq!(list[2].reach, Reach::Reachable);
}

#[tokio::test]
async fn another_account_sees_its_own_machines() {
    let w = World::trusted().await;
    let session = w
        .connector
        .sign_in(&w.def("ben"), &Secret::new("ben-carlo-pass"), &w.cx)
        .await
        .unwrap();
    let list = session.hosts().await.unwrap();
    let keys: Vec<&str> = list.iter().map(|h| h.key.as_str()).collect();
    assert_eq!(keys, ["aa:bb:cc:00:00:04"]);
}

#[tokio::test]
async fn a_login_is_fetched_with_one_request_for_that_machine() {
    let w = World::trusted().await;
    let session = w.anna().await;
    let list = session.hosts().await.unwrap();
    let before = w.fake.seen().len();

    let access = session.access(&list[0]).await.unwrap();
    assert_eq!(access.address, "192.0.2.1");
    assert_eq!(access.username, "fleet");
    assert_eq!(access.secret.expose(), "bmc-secret-1");
    assert_eq!(access.driver.as_deref(), Some("ami-megarac"));
    assert!(!format!("{access:?}").contains("bmc-secret-1"));

    let seen = w.fake.seen();
    assert_eq!(seen.len(), before + 1, "{seen:?}");
    let last = seen.last().unwrap();
    assert_eq!(last.method, "GET");
    assert_eq!(last.path, "/api/hosts/1/bmc-access");
    assert_eq!(last.bearer.as_deref(), Some(w.fake.tokens()[0].as_str()));
    assert_eq!(w.fake.count_containing("bmc-proxy"), 0);

    // No flavor: no driver hint.
    let access = session.access(&list[1]).await.unwrap();
    assert_eq!(access.driver, None);
    assert_eq!(w.fake.count("GET", "/api/hosts/2/bmc-access"), 1);
}

#[tokio::test]
async fn a_server_without_the_endpoint_is_called_too_old_and_nothing_else_is_tried() {
    for route in [AccessRoute::Missing, AccessRoute::NotAllowed] {
        let w = World::trusted().await;
        let session = w.anna().await;
        let list = session.hosts().await.unwrap();
        w.fake.set_access(route);
        let before = w.fake.seen().len();

        let e = session.access(&list[0]).await.unwrap_err();
        assert_eq!(e.kind, ErrorKind::Unsupported, "{route:?}");
        assert!(e.detail.contains(TOO_OLD), "{}", e.detail);

        let seen = w.fake.seen();
        assert_eq!(seen.len(), before + 1, "{route:?}: {seen:?}");
        assert_eq!(seen.last().unwrap().path, "/api/hosts/1/bmc-access");
        assert_eq!(w.fake.count_containing("bmc-proxy"), 0);
        assert!(seen.iter().filter(|s| s.method == "POST").count() == 1);
    }
}

#[tokio::test]
async fn a_machine_without_an_address_says_so_in_the_servers_words() {
    let w = World::trusted().await;
    let session = w.anna().await;
    let list = session.hosts().await.unwrap();
    let e = session.access(&list[2]).await.unwrap_err();
    assert_ne!(e.kind, ErrorKind::Unsupported);
    assert!(!e.kind.is_auth_failure());
    assert!(e.detail.contains("No BMC IP found"), "{}", e.detail);
    assert_eq!(w.fake.count("GET", "/api/hosts/3/bmc-access"), 1);
}

#[tokio::test]
async fn the_login_of_another_machine_is_refused() {
    let w = World::trusted().await;
    let mut changed = hosts();
    changed[0].access_mac = Some("aa:bb:cc:00:00:99".into());
    w.fake.set_hosts(changed);
    let session = w.anna().await;
    let list = session.hosts().await.unwrap();
    let e = session.access(&list[0]).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Protocol);
    assert!(!e.detail.contains("bmc-secret-1"), "{}", e.detail);
    // The twin is `a_login_is_fetched_with_one_request_for_that_machine`,
    // where the MAC differs from the key only in case.
}

#[tokio::test]
async fn an_expired_sign_in_is_reported_and_nothing_signs_in_again() {
    let w = World::trusted().await;
    let session = w.anna().await;
    let list = session.hosts().await.unwrap();
    w.fake.expire_tokens();
    let before = w.fake.seen().len();

    let e = session.hosts().await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::AuthFailed);
    let seen = w.fake.seen();
    assert_eq!(
        seen.len(),
        before + 1,
        "one refused request, then nothing: {seen:?}"
    );
    assert_eq!(seen.last().unwrap().path, "/api/hosts");

    let e = session.access(&list[0]).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::AuthFailed);
    assert_eq!(w.fake.seen().len(), before + 2);
    assert_eq!(w.fake.count("POST", "/api/auth/login"), 1);
    for token in w.fake.tokens() {
        assert!(!e.detail.contains(&token));
    }
}

#[tokio::test]
async fn an_unknown_certificate_gets_a_verdict_and_no_request() {
    let w = World::unknown().await;
    let def = w.def("anna");

    let checked = w.connector.check(&def, &w.cx).await.unwrap();
    let Verdict::NewCertificate { fingerprint } = checked.verdict else {
        panic!(
            "expected a first-contact verdict, got {:?}",
            checked.verdict
        );
    };
    assert_eq!(fingerprint, tofu::fingerprint(w.fake.leaf_der()));
    assert!(w.fake.seen().is_empty(), "a handshake, no request");

    // Signing in without having accepted it does not get through either.
    let e = w
        .connector
        .sign_in(&def, &Secret::new(ANNA_PASSWORD), &w.cx)
        .await
        .err()
        .expect("refused");
    assert_eq!(e.kind, ErrorKind::Certificate, "{}", e.detail);
    assert!(w.fake.seen().is_empty(), "{:?}", w.fake.seen());

    // Accepted (pinned): now the same call arrives.
    w.cx.pins
        .trust(&tofu::endpoint("localhost", w.fake.port), &fingerprint)
        .unwrap();
    let checked = w.connector.check(&def, &w.cx).await.unwrap();
    assert!(matches!(checked.verdict, Verdict::Trusted { .. }));
    w.anna().await;
    assert_eq!(w.fake.count("POST", "/api/auth/login"), 1);
}

#[tokio::test]
async fn a_certificate_from_a_trusted_authority_needs_no_pin() {
    let w = World::trusted().await;
    let checked = w.connector.check(&w.def("anna"), &w.cx).await.unwrap();
    assert!(matches!(checked.verdict, Verdict::Trusted { .. }));
    assert!(checked.trusted_by_ca);
    assert_eq!(
        w.cx.pins.get(&tofu::endpoint("localhost", w.fake.port)),
        None
    );

    // The user's own bundle counts as well as the system's.
    let mut own = World::unknown().await;
    own.cx.anchors = Some(Arc::new(
        CaBundle::from_pem(own.fake.ca_pem().as_bytes(), "test").unwrap(),
    ));
    let checked = own
        .connector
        .check(&own.def("anna"), &own.cx)
        .await
        .unwrap();
    assert!(checked.trusted_by_ca);
    own.anna().await;
}

#[tokio::test]
async fn an_answer_beyond_the_bound_is_an_error_not_a_long_read() {
    let w = World::trusted().await;
    let session = w.anna().await;
    w.fake.pad_list(1024 * 1024);
    assert_eq!(session.hosts().await.unwrap().len(), 3);
    w.fake.pad_list(16 * 1024 * 1024 + 1);
    let e = session.hosts().await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Protocol);
    assert!(e.detail.contains("longer than"), "{}", e.detail);
}

#[tokio::test]
async fn a_failing_server_is_an_error_and_not_a_lost_sign_in() {
    let w = World::trusted().await;
    let session = w.anna().await;
    w.fake.fail_with(Some(503));
    let e = session.hosts().await.unwrap_err();
    assert!(!e.kind.is_auth_failure());
    w.fake.fail_with(None);
    // The same session still works: nothing was thrown away.
    assert_eq!(session.hosts().await.unwrap().len(), 3);
    assert_eq!(w.fake.count("POST", "/api/auth/login"), 1);
}

#[test]
fn flavors_map_to_drivers_and_unknown_ones_to_none() {
    assert_eq!(driver_for(Some("megarac-spx")), Some("ami-megarac"));
    assert_eq!(driver_for(Some("asrock-rack")), Some("ami-megarac"));
    assert_eq!(driver_for(Some("aten")), Some("supermicro-aten"));
    assert_eq!(driver_for(Some("dell-idrac")), Some("dell-idrac"));
    assert_eq!(driver_for(Some("unknown")), None);
    assert_eq!(driver_for(Some("something-new")), None);
    assert_eq!(driver_for(None), None);
}

#[tokio::test]
async fn the_system_trust_store_is_read_without_a_connection() {
    // Only that reading it does not fail or dial: whether a public
    // certificate validates against it cannot be shown on localhost.
    let w = World::trusted().await;
    let connector = CarloConnector::new();
    let mut def = w.def("anna");
    def.url = "http://localhost:1".into();
    assert!(connector.check(&def, &w.cx).await.is_err());
    assert_eq!(w.fake.connections(), 0);
}

// ---- connections to a BMC go through the server ----

use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A stand-in BMC on localhost: answers every byte complemented, counts
/// who connected.
struct Bmc {
    port: u16,
    accepted: Arc<std::sync::atomic::AtomicUsize>,
    closed: Arc<tokio::sync::Notify>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Bmc {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Bmc {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let closed = Arc::new(tokio::sync::Notify::new());
        let (count, done) = (accepted.clone(), closed.clone());
        let task = tokio::spawn(async move {
            while let Ok((mut tcp, _)) = listener.accept().await {
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let done = done.clone();
                tokio::spawn(async move {
                    let mut buffer = vec![0u8; 16 * 1024];
                    loop {
                        match tcp.read(&mut buffer).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                // "hang up" makes the BMC leave first.
                                if &buffer[..n] == b"hang up" {
                                    break;
                                }
                                let back: Vec<u8> = buffer[..n].iter().map(|b| !b).collect();
                                if tcp.write_all(&back).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    done.notify_one();
                });
            }
        });
        Self {
            port,
            accepted,
            closed,
            task,
        }
    }

    fn accepted(&self) -> usize {
        self.accepted.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// The listed addresses stay 192.0.2.x, where nothing answers: only the
/// server knows that the BMCs are really on localhost.
fn relayed(w: &World) {
    let mut all = hosts();
    for host in &mut all {
        if host.access_ip.is_some() {
            host.relay_ip = Some("127.0.0.1".into());
        }
    }
    w.fake.set_hosts(all);
}

#[tokio::test]
async fn a_carlo_session_says_its_bmcs_are_reached_through_the_server() {
    let w = World::trusted().await;
    assert!(w.anna().await.relays());
}

#[tokio::test]
async fn a_connection_to_a_bmc_is_one_websocket_to_the_server_and_carries_bytes_both_ways() {
    let w = World::trusted().await;
    relayed(&w);
    let bmc = Bmc::start().await;
    let session = w.anna().await;
    let list = session.hosts().await.unwrap();
    assert_eq!(list[0].address, "192.0.2.1");
    let before = w.fake.seen().len();

    let mut stream = session.connect(&list[0], bmc.port).await.unwrap();
    stream.write_all(b"\x00\x01\x02").await.unwrap();
    let mut back = [0u8; 3];
    stream.read_exact(&mut back).await.unwrap();
    assert_eq!(back, [0xff, 0xfe, 0xfd]);

    // Much more than one websocket message or one buffer.
    let blob: Vec<u8> = (0..700_000u32).map(|i| (i % 251) as u8).collect();
    let (mut reader, mut writer) = tokio::io::split(stream);
    let sent = blob.clone();
    let writing = tokio::spawn(async move {
        writer.write_all(&sent).await.unwrap();
        writer
    });
    let mut got = vec![0u8; blob.len()];
    reader.read_exact(&mut got).await.unwrap();
    assert!(got.iter().zip(&blob).all(|(a, b)| *a == !*b));
    let writer = writing.await.unwrap();

    // What the server saw: one upgrade, for this machine and this port,
    // with the sign-in in a header and nothing about it in the address.
    let seen = w.fake.seen();
    assert_eq!(seen.len(), before + 1, "{seen:?}");
    let last = seen.last().unwrap();
    assert_eq!(last.path, "/ws/bmc-tunnel/1");
    assert_eq!(last.query, format!("port={}", bmc.port));
    assert_eq!(last.bearer.as_deref(), Some(w.fake.tokens()[0].as_str()));
    assert_eq!(
        w.fake.tunnels(),
        vec![Tunnelled {
            host: 1,
            port: bmc.port
        }]
    );
    assert_eq!(bmc.accepted(), 1);

    // Letting go here ends the server's connection to the BMC.
    drop((reader, writer));
    tokio::time::timeout(std::time::Duration::from_secs(10), bmc.closed.notified())
        .await
        .expect("the BMC's connection is closed");
}

#[tokio::test]
async fn a_bmc_that_hangs_up_ends_the_stream() {
    let w = World::trusted().await;
    relayed(&w);
    let bmc = Bmc::start().await;
    let session = w.anna().await;
    let list = session.hosts().await.unwrap();
    let mut stream = session.connect(&list[0], bmc.port).await.unwrap();
    stream.write_all(b"hang up").await.unwrap();
    let mut rest = Vec::new();
    let read = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        stream.read_to_end(&mut rest),
    )
    .await
    .expect("the stream ends");
    assert_eq!(read.unwrap(), 0);
}

#[tokio::test]
async fn a_server_without_the_tunnel_is_called_too_old_and_no_bmc_is_connected() {
    let w = World::trusted().await;
    relayed(&w);
    let bmc = Bmc::start().await;
    w.fake.set_tunnel(TunnelRoute::Missing);
    let session = w.anna().await;
    let list = session.hosts().await.unwrap();
    let e = session.connect(&list[0], bmc.port).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Unsupported, "{e}");
    assert!(e.detail.contains(NO_TUNNEL), "{e}");
    assert_eq!(bmc.accepted(), 0);
    assert!(w.fake.tunnels().is_empty());
}

#[tokio::test]
async fn a_refused_tunnel_says_why() {
    let w = World::trusted().await;
    relayed(&w);
    let bmc = Bmc::start().await;
    let session = w.anna().await;
    let list = session.hosts().await.unwrap();

    // A port nothing listens on: the BMC did not answer the server.
    let dead = {
        let l = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        l.local_addr().unwrap().port()
    };
    let e = session.connect(&list[0], dead).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Unreachable, "{e}");
    assert!(e.detail.contains("did not answer Carlo"), "{e}");

    // A machine without an address (the third one has no lease).
    let e = session.connect(&list[2], bmc.port).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Unreachable, "{e}");
    assert!(e.detail.contains("no address"), "{e}");

    // A machine of another company, named by its id.
    let mut theirs = list[0].clone();
    theirs.handle = "4".into();
    let e = session.connect(&theirs, bmc.port).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::AccessDenied, "{e}");

    // Something that is not a host id never becomes a request.
    let before = w.fake.seen().len();
    let mut odd = list[0].clone();
    odd.handle = "1/../2?port=1".into();
    let e = session.connect(&odd, bmc.port).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Protocol, "{e}");
    assert_eq!(w.fake.seen().len(), before);

    w.fake.set_tunnel(TunnelRoute::Closes(4429));
    let e = session.connect(&list[0], bmc.port).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Busy, "{e}");
    w.fake.set_tunnel(TunnelRoute::Present);

    // A sign-in the server no longer accepts; nothing signs in again.
    w.fake.expire_tokens();
    let e = session.connect(&list[0], bmc.port).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::AuthFailed, "{e}");
    assert_eq!(w.fake.count("POST", "/api/auth/login"), 1);

    // None of this reached the BMC.
    assert_eq!(bmc.accepted(), 0);
    assert!(w.fake.tunnels().is_empty());
}

// ------------------------------------------- signing in on the server's page

use bmcview_carlo::testkit::Sso;
use bmcview_kit::browser_window::{self, Answer, Family, Launch, Page};

fn sso_def(w: &World) -> RemoteDef {
    let mut def = w.def("");
    def.browser_sign_in = true;
    def
}

#[tokio::test]
async fn a_server_without_a_sign_in_page_says_so() {
    let w = World::trusted().await;
    let page = w.connector.sign_in_page(&sso_def(&w), &w.cx).await.unwrap();
    assert_eq!(page, None);
    assert_eq!(w.fake.count("GET", "/api/auth/options"), 1);
    assert_eq!(w.fake.seen().len(), 1, "one question and nothing else");
}

#[tokio::test]
async fn the_sign_in_page_is_the_servers_own() {
    let w = World::trusted().await;
    w.fake.set_sso(Some(Sso::for_user("ben")));
    let page = w.connector.sign_in_page(&sso_def(&w), &w.cx).await.unwrap();
    let origin = format!("https://localhost:{}", w.fake.port);
    assert_eq!(
        page,
        Some(Page {
            start: format!("{origin}/sso-login"),
            origin,
            exchange: "/api/auth/sso".into(),
            waiting: 401,
        })
    );
    // Asking where the page is sends no login and signs nothing in.
    assert_eq!(w.fake.seen().len(), 1);
    assert_eq!(w.fake.count("POST", "/api/auth/login"), 0);
    assert_eq!(w.fake.count("POST", "/api/auth/sso"), 0);
}

#[tokio::test]
async fn a_sign_in_page_that_is_somewhere_else_is_refused() {
    let w = World::trusted().await;
    let port = w.fake.port;
    for elsewhere in [
        "https://login.elsewhere.test/sso-login".to_owned(),
        format!("http://localhost:{port}/sso-login"),
        format!(
            "https://localhost:{}/sso-login",
            port.wrapping_add(1).max(1)
        ),
        format!("https://localhost.elsewhere.test:{port}/sso-login"),
        format!("https://user@localhost:{port}/sso-login"),
        format!("https://localhost:{port}/sso-login?next=https://elsewhere.test"),
        "javascript:alert(1)".to_owned(),
    ] {
        let mut sso = Sso::for_user("ben");
        sso.page = Some(elsewhere.clone());
        w.fake.set_sso(Some(sso));
        let e = w
            .connector
            .sign_in_page(&sso_def(&w), &w.cx)
            .await
            .expect_err(&elsewhere);
        assert_eq!(e.kind, ErrorKind::Protocol, "{elsewhere}: {e}");
        assert!(!e.detail.contains("elsewhere"), "{e}");
    }
}

#[tokio::test]
async fn an_http_address_has_no_sign_in_page_either() {
    let w = World::trusted().await;
    w.fake.set_sso(Some(Sso::for_user("ben")));
    let mut def = sso_def(&w);
    def.url = format!("http://localhost:{}", w.fake.port);
    let e = w.connector.sign_in_page(&def, &w.cx).await.unwrap_err();
    assert_eq!(e.kind, ErrorKind::Local);
    assert_eq!(w.fake.connections(), 0, "nothing may be connected");
}

#[tokio::test]
async fn what_the_window_brought_back_decides() {
    let w = World::trusted().await;
    let def = sso_def(&w);
    let answer = |status, body: &str| Answer {
        status,
        body: body.to_owned(),
    };
    // A refusal: Carlo's own reason reaches the user.
    for status in [403, 409] {
        let e = w
            .connector
            .sign_in_with(
                &def,
                &answer(
                    status,
                    r#"{"detail":"someone@example.test has no Carlo account."}"#,
                ),
                &w.cx,
            )
            .await
            .err()
            .expect("refused");
        assert_eq!(e.kind, ErrorKind::AuthFailed);
        assert!(
            e.detail
                .contains("someone@example.test has no Carlo account."),
            "{e}"
        );
    }
    // Not a token.
    for (status, body) in [
        (200, r#"{"access_token":""}"#),
        (200, "<html>not json</html>"),
        (500, r#"{"detail":"boom"}"#),
        (0, ""),
    ] {
        let e = w
            .connector
            .sign_in_with(&def, &answer(status, body), &w.cx)
            .await
            .err()
            .expect("no session");
        assert_eq!(e.kind, ErrorKind::Protocol, "{status} {body}: {e}");
    }
    // Deciding asks the server nothing.
    assert!(w.fake.seen().is_empty());
}

/// The whole way with a real browser (no visible window): the fake's
/// sign-in page sets an `HttpOnly` cookie, the window asks the exchange from
/// inside the page, and the token that comes back lists exactly what that
/// account may see. Without a Chromium-family browser this test FAILS:
/// name one in `BMCVIEW_BROWSER`.
#[tokio::test(flavor = "multi_thread")]
async fn signing_in_through_a_real_browser_window() {
    let w = World::trusted().await;
    w.fake.set_sso(Some(Sso::for_user("ben")));
    let def = sso_def(&w);
    let page = w
        .connector
        .sign_in_page(&def, &w.cx)
        .await
        .unwrap()
        .expect("a sign-in page");

    let dir = tempfile::tempdir().unwrap();
    // The flags below are those of one family; the default browser of the
    // machine may be of the other.
    let browser = browser_window::find_browser()
        .filter(|p| Family::of(p) != Some(Family::Firefox))
        .or_else(|| browser_window::installed(Family::Chromium))
        .expect(
            "no Chromium-family browser found: install one or name its program in BMCVIEW_BROWSER",
        );
    let mut launch = Launch::new(browser, dir.path().to_owned());
    launch.family = Family::Chromium;
    launch.extra = vec![
        "--headless=new".into(),
        "--no-sandbox".into(),
        "--disable-gpu".into(),
        // The fake's certificate is from an authority made up for the test.
        "--ignore-certificate-errors".into(),
    ];
    launch.limit = std::time::Duration::from_secs(60);
    let answer = browser_window::sign_in(launch, page).await.unwrap();
    assert_eq!(answer.status, 200);

    let session = w
        .connector
        .sign_in_with(&def, &answer, &w.cx)
        .await
        .unwrap();
    let hosts = session.hosts().await.unwrap();
    let names: Vec<&str> = hosts.iter().map(|h| h.name.as_str()).collect();
    assert_eq!(names, ["other-company"], "ben sees his own machine only");

    // No password was sent anywhere, and the list was asked for with the
    // token the exchange handed out.
    assert_eq!(w.fake.count("POST", "/api/auth/login"), 0);
    assert_eq!(w.fake.count("POST", "/api/auth/sso"), 1);
    assert_eq!(w.fake.tokens().len(), 1);
    let listed = w
        .fake
        .seen()
        .into_iter()
        .find(|s| s.path == "/api/hosts")
        .unwrap();
    assert_eq!(
        listed.bearer.as_deref(),
        w.fake.tokens().first().map(String::as_str)
    );
}
