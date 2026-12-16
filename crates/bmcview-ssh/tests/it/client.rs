//! The SSH client against the scripted test server on 127.0.0.1. Every
//! assertion that matters is on what the server recorded.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use bmcview_driver_api::ErrorKind;
use bmcview_kit::net;
use bmcview_ssh::testserver::{
    ForwardMode, Record, Script, TestSshServer, generate_key, key_file_text,
};
use bmcview_ssh::{
    HostKeyVerdict, MemoryHostKeys, SshAuth, SshClient, SshOptions, endpoint, probe_host_key,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const PASSWORD: &str = "test-ssh-secret";

fn password() -> SshAuth {
    SshAuth::Password(PASSWORD.into())
}

async fn tcp(server: &TestSshServer) -> TcpStream {
    net::connect_tcp("127.0.0.1", server.port(), "test server")
        .await
        .unwrap()
}

fn ep(server: &TestSshServer) -> String {
    endpoint("127.0.0.1", server.port())
}

fn trusting(server: &TestSshServer) -> Arc<MemoryHostKeys> {
    let keys = Arc::new(MemoryHostKeys::new());
    keys.trust(&ep(server), &server.fingerprint());
    keys
}

async fn connect(
    server: &TestSshServer,
    keys: Arc<MemoryHostKeys>,
    auth: &SshAuth,
) -> Result<SshClient, bmcview_driver_api::Error> {
    SshClient::connect(
        tcp(server).await,
        &ep(server),
        keys,
        "operator",
        auth,
        &SshOptions::default(),
        "jump host",
    )
    .await
}

fn passwords(record: &Record) -> Vec<(String, bool)> {
    record
        .auth
        .iter()
        .filter(|a| a.method == "password")
        .map(|a| (a.password.clone().unwrap_or_default(), a.accepted))
        .collect()
}

/// An echo service on 127.0.0.1; returns its port.
async fn echo() -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });
    port
}

#[tokio::test]
async fn unknown_host_key_is_refused_before_any_credential() {
    let server = TestSshServer::start(Script::default()).await;
    let keys = Arc::new(MemoryHostKeys::new());

    let Err(e) = connect(&server, keys.clone(), &password()).await else {
        panic!("connected to a server whose key nobody trusted");
    };
    assert_eq!(e.kind, ErrorKind::Certificate, "{e}");
    assert!(e.detail.contains(&server.fingerprint()), "{e}");
    // The server saw a connection but not one authentication request.
    let record = server.record();
    assert_eq!(record.connections, 1);
    assert!(record.auth.is_empty(), "{:?}", record.auth);

    // The prompt is fed from the probe, which authenticates nothing either.
    let verdict = probe_host_key(
        tcp(&server).await,
        &ep(&server),
        keys.clone(),
        &SshOptions::default(),
        "jump host",
    )
    .await
    .unwrap();
    assert_eq!(
        verdict,
        HostKeyVerdict::New {
            fingerprint: server.fingerprint()
        }
    );
    assert!(server.record().auth.is_empty());

    // Trusted: now it connects, with exactly one accepted password.
    keys.trust(&ep(&server), &server.fingerprint());
    let client = connect(&server, keys.clone(), &password()).await.unwrap();
    assert_eq!(
        passwords(&server.record()),
        vec![(PASSWORD.to_owned(), true)]
    );
    assert_eq!(
        probe_host_key(
            tcp(&server).await,
            &ep(&server),
            keys,
            &SshOptions::default(),
            "jump host",
        )
        .await
        .unwrap(),
        HostKeyVerdict::Trusted
    );
    client.disconnect().await;
}

#[tokio::test]
async fn changed_host_key_is_refused_before_any_credential() {
    let server = TestSshServer::start(Script::default()).await;
    let keys = trusting(&server);
    let old = server.fingerprint();
    connect(&server, keys.clone(), &password())
        .await
        .unwrap()
        .disconnect()
        .await;
    let before = server.record().auth.len();

    server.replace_host_key();
    let new = server.fingerprint();
    assert_ne!(old, new);
    let Err(e) = connect(&server, keys.clone(), &password()).await else {
        panic!("connected to a server whose host key changed");
    };
    assert_eq!(e.kind, ErrorKind::Certificate, "{e}");
    assert!(e.detail.contains("CHANGED"), "{e}");
    assert!(e.detail.contains(&old) && e.detail.contains(&new), "{e}");
    // Nothing was sent to the impostor.
    assert_eq!(server.record().auth.len(), before);

    let verdict = probe_host_key(
        tcp(&server).await,
        &ep(&server),
        keys,
        &SshOptions::default(),
        "jump host",
    )
    .await
    .unwrap();
    assert_eq!(
        verdict,
        HostKeyVerdict::Changed {
            pinned: old,
            presented: new
        }
    );
}

#[tokio::test]
async fn wrong_password_is_tried_exactly_once() {
    let server = TestSshServer::start(Script::default()).await;
    let wrong = "wrong-Pa55-phrase";
    let Err(e) = connect(&server, trusting(&server), &SshAuth::Password(wrong.into())).await else {
        panic!("a wrong password was accepted");
    };
    assert_eq!(e.kind, ErrorKind::AuthFailed, "{e}");
    assert!(!format!("{e} {e:?}").contains(wrong), "password in: {e:?}");

    // The client hangs up after the refusal; give the server a moment so a
    // late second attempt would be on the record.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let record = server.record();
    assert_eq!(passwords(&record), vec![(wrong.to_owned(), false)]);
    // And no other method was tried with or instead of it.
    let others: Vec<_> = record
        .auth
        .iter()
        .filter(|a| a.method != "password")
        .collect();
    assert!(others.is_empty(), "{others:?}");
    assert_eq!(record.keys_offered, 0);
    assert_eq!(record.connections, 1);
}

#[tokio::test]
async fn password_refused_by_keyboard_interactive_only_server_is_not_retried() {
    let server = TestSshServer::start(Script {
        password: None,
        methods_after_reject: vec![russh::MethodKind::KeyboardInteractive],
        ..Script::default()
    })
    .await;
    let Err(e) = connect(&server, trusting(&server), &password()).await else {
        panic!("accepted");
    };
    assert_eq!(e.kind, ErrorKind::AuthFailed, "{e}");
    assert!(e.detail.contains("does not offer"), "{e}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let record = server.record();
    assert_eq!(record.auth.len(), 1, "{:?}", record.auth);
    assert_eq!(record.auth[0].method, "password");
}

#[tokio::test]
async fn key_file_login_and_a_refused_key() {
    let key = generate_key();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("id_test");
    std::fs::write(&path, key_file_text(&key)).unwrap();
    let auth = SshAuth::KeyFile {
        path: path.clone(),
        passphrase: None,
    };

    let server = TestSshServer::start(Script {
        password: None,
        authorized_keys: vec![key.public_key().clone()],
        ..Script::default()
    })
    .await;
    connect(&server, trusting(&server), &auth)
        .await
        .unwrap()
        .disconnect()
        .await;
    let record = server.record();
    assert_eq!(record.auth.len(), 1, "{:?}", record.auth);
    assert_eq!(record.auth[0].method, "publickey");
    assert!(record.auth[0].accepted);

    // A server that does not know the key: refused, no password fallback.
    let other = TestSshServer::start(Script::default()).await;
    let Err(e) = connect(&other, trusting(&other), &auth).await else {
        panic!("an unknown key was accepted");
    };
    assert_eq!(e.kind, ErrorKind::AuthFailed, "{e}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    let record = other.record();
    assert!(passwords(&record).is_empty());
    assert!(record.auth.iter().all(|a| !a.accepted));

    // A file that is no key: a local error, the server is not bothered.
    std::fs::write(&path, "not a key").unwrap();
    let before = other.record().auth.len();
    let Err(e) = connect(&other, trusting(&other), &auth).await else {
        panic!("no key, yet accepted");
    };
    assert_eq!(e.kind, ErrorKind::Local, "{e}");
    assert_eq!(other.record().auth.len(), before);
}

#[tokio::test]
async fn direct_tcpip_channels_are_what_the_server_was_asked_for() {
    let port = echo().await;
    let server = TestSshServer::start(Script {
        known_hosts: vec!["bmc-17.lab.example".into()],
        ..Script::default()
    })
    .await;
    let client = connect(&server, trusting(&server), &password())
        .await
        .unwrap();

    let mut stream = client
        .direct_tcpip("bmc-17.lab.example", port)
        .await
        .unwrap();
    stream.write_all(b"through the jump host").await.unwrap();
    let mut back = [0u8; 21];
    stream.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"through the jump host");

    // A second channel shares the connection.
    let mut second = client.direct_tcpip("127.0.0.1", port).await.unwrap();
    second.write_all(b"x").await.unwrap();
    second.read_exact(&mut back[..1]).await.unwrap();

    // A name the server cannot reach is reported, not papered over.
    let Err(e) = client.direct_tcpip("nowhere.lab.example", 443).await else {
        panic!("a channel to an unknown host opened");
    };
    assert_eq!(e.kind, ErrorKind::Unreachable, "{e}");

    let record = server.record();
    assert_eq!(
        record.direct,
        vec![
            ("bmc-17.lab.example".to_owned(), u32::from(port), true),
            ("127.0.0.1".to_owned(), u32::from(port), true),
            ("nowhere.lab.example".to_owned(), 443, false),
        ]
    );
    assert_eq!(record.connections, 1);
    assert!(!client.is_closed());
    client.disconnect().await;
}

#[tokio::test]
async fn legacy_algorithms_are_off_unless_asked_for() {
    let server = TestSshServer::start(Script {
        legacy_only: true,
        ..Script::default()
    })
    .await;
    let keys = trusting(&server);
    let Err(e) = connect(&server, keys.clone(), &password()).await else {
        panic!("negotiated SHA-1 / CBC without being asked to");
    };
    assert_eq!(e.kind, ErrorKind::Protocol, "{e}");
    assert!(passwords(&server.record()).is_empty());

    let client = SshClient::connect(
        tcp(&server).await,
        &ep(&server),
        keys,
        "operator",
        &password(),
        &SshOptions {
            legacy_algorithms: true,
            ..SshOptions::default()
        },
        "BMC",
    )
    .await
    .unwrap();
    assert_eq!(
        passwords(&server.record()),
        vec![(PASSWORD.to_owned(), true)]
    );
    client.disconnect().await;
}

#[tokio::test]
async fn remote_forward_carries_bytes_to_the_local_service() {
    let port = echo().await;
    let local = (Ipv4Addr::LOCALHOST, port).into();
    let server = TestSshServer::start(Script::default()).await;
    let client = connect(&server, trusting(&server), &password())
        .await
        .unwrap();

    let forward = client.remote_forward("", local).await.unwrap();
    let record = server.record();
    assert_eq!(record.forwards.len(), 1);
    assert_eq!(record.forwards[0].0, "");
    assert_eq!(record.forwards[0].1, 0, "the server picks the port");
    assert_eq!(record.forwards[0].2, Some(u32::from(forward.port)));

    // Somebody on the server's side connects to the forwarded port.
    let mut far = net::connect_tcp("127.0.0.1", forward.port, "forward")
        .await
        .unwrap();
    far.write_all(b"pull").await.unwrap();
    let mut back = [0u8; 4];
    far.read_exact(&mut back).await.unwrap();
    assert_eq!(&back, b"pull");
    assert_eq!(forward.connections(), 1);
    assert_eq!(server.record().forwarded_connections, 1);

    client.cancel_remote_forward(&forward).await;
    assert_eq!(
        server.record().cancelled_forwards,
        vec![(String::new(), u32::from(forward.port))]
    );
    client.disconnect().await;
}

#[tokio::test]
async fn refused_remote_forward_is_access_denied() {
    let server = TestSshServer::start(Script {
        forward: ForwardMode::Refuse,
        ..Script::default()
    })
    .await;
    let client = connect(&server, trusting(&server), &password())
        .await
        .unwrap();
    let local = (Ipv4Addr::LOCALHOST, 9).into();
    let Err(e) = client.remote_forward("", local).await else {
        panic!("a refused forward was reported as made");
    };
    assert_eq!(e.kind, ErrorKind::AccessDenied, "{e}");
    assert_eq!(server.record().forwards, vec![(String::new(), 0, None)]);
    client.disconnect().await;
}
