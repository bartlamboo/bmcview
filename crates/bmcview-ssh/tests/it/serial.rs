//! The serial console transport against the scripted SSH server and a fake
//! management interface. Assertions are on what the two servers recorded.

use crate::common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bmcview_driver_api::{
    Credentials, Error, ErrorKind, Provenance, Serial, SerialEnd, SerialInput, SerialPhase,
    SerialProfile, SerialRequest, SerialTransport, Target,
};
use bmcview_kit::testkit::FakeBmc;
use bmcview_ssh::testserver::{Record, Script, SerialScript, TestSshServer};
use bmcview_ssh::{MemoryHostKeys, SshSerial, endpoint};
use common::{Fake, PASSWORD, Seen, Shared, USER, router};
use serde_json::json;

const COMMAND: &str = "connect host-serial";
const EXIT: &[u8] = &[0x1d, b'q'];
const LIVE: &[u8] = b"\r\nhost login: ";

fn serial_script() -> SerialScript {
    SerialScript {
        banner: b"Management Controller 1.2\r\n\r\n".to_vec(),
        prompt: b"bmc> ".to_vec(),
        command: COMMAND.into(),
        live_output: LIVE.to_vec(),
        echo: true,
        exit_sequence: EXIT.to_vec(),
        honour_exit: true,
        no_prompt: false,
    }
}

struct Rig {
    ssh: TestSshServer,
    bmc: FakeBmc,
    state: Shared,
    keys: Arc<MemoryHostKeys>,
    profile: SerialProfile,
}

impl Rig {
    async fn new(serial: SerialScript, fake: Fake) -> Self {
        let ssh = TestSshServer::start(Script {
            serial: Some(serial),
            ..Script::default()
        })
        .await;
        let state = Arc::new(Mutex::new(fake));
        let bmc = FakeBmc::start(router(state.clone())).await;
        let keys = Arc::new(MemoryHostKeys::new());
        keys.trust(&endpoint("localhost", ssh.port()), &ssh.fingerprint());
        let profile = SerialProfile {
            ssh_port: ssh.port(),
            prompts: vec!["bmc>".into()],
            command: COMMAND.into(),
            exit_sequence: EXIT.to_vec(),
            check_service_state: true,
            discover: false,
            legacy_algorithms: false,
            provenance: Provenance::Documented,
        };
        Self {
            ssh,
            bmc,
            state,
            keys,
            profile,
        }
    }

    fn transport(&self) -> SshSerial {
        let mut t = SshSerial::new(self.keys.clone());
        t.prompt_timeout = Duration::from_secs(10);
        t.leave_timeout = Duration::from_secs(5);
        t
    }

    fn target(&self) -> Target {
        self.bmc.target()
    }

    async fn open_with(
        &self,
        transport: SshSerial,
        creds: &Credentials,
        log: Option<std::path::PathBuf>,
    ) -> Result<Serial, Error> {
        let transport: Arc<dyn SerialTransport> = Arc::new(transport);
        let request = SerialRequest {
            transport: transport.clone(),
            cols: 100,
            rows: 30,
            log,
        };
        transport
            .open(&self.target(), creds, &self.profile, &request)
            .await
    }

    async fn open(&self) -> Result<Serial, Error> {
        self.open_with(self.transport(), &Credentials::new(USER, PASSWORD), None)
            .await
    }

    fn record(&self) -> Record {
        self.ssh.record()
    }
}

/// Takes events until `done`, at most 10 s.
async fn until(serial: &mut Serial, seen: &mut Seen, done: impl Fn(&Seen) -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while !done(seen) {
        match tokio::time::timeout_at(deadline, serial.events.recv()).await {
            Ok(Some(event)) => seen.take(event),
            Ok(None) => panic!("the session ended before the expected event: {seen:?}"),
            Err(_) => panic!("timed out waiting for an event: {seen:?}"),
        }
    }
}

/// Waits until the server has recorded what `done` looks for, at most 10 s.
async fn recorded(server: &TestSshServer, done: impl Fn(&Record) -> bool) -> Record {
    for _ in 0..500 {
        let record = server.record();
        if done(&record) {
            return record;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the server never recorded it: {:?}", server.record());
}

fn has(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[tokio::test]
async fn session_types_the_command_and_leaves_with_the_exit_sequence() {
    let rig = Rig::new(
        serial_script(),
        Fake {
            manager_console: Some(json!({
                "ServiceEnabled": true,
                "ConnectTypesSupported": ["IPMI", "SSH"]
            })),
            ..Fake::default()
        },
    )
    .await;
    let mut serial = rig.open().await.unwrap();
    let mut seen = Seen::default();
    until(&mut serial, &mut seen, |s| has(&s.live, LIVE)).await;
    assert_eq!(
        seen.phases,
        vec![SerialPhase::WaitingForPrompt, SerialPhase::Live]
    );
    assert!(has(&seen.before_live, b"bmc> "));

    // What the BMC got so far: one password, a terminal of the asked size,
    // and the command, once.
    let record = rig.record();
    assert_eq!(record.connections, 1);
    assert_eq!(record.auth.len(), 1, "{:?}", record.auth);
    assert_eq!(record.auth[0].method, "password");
    assert!(record.auth[0].accepted);
    assert_eq!(record.ptys, vec![("vt100".to_owned(), 100, 30)]);
    assert_eq!(record.shells, 1);
    assert_eq!(record.commands, vec![COMMAND.to_owned()]);
    assert!(record.console_input.is_empty());
    assert_eq!(record.exits, 0);

    // Keys go to the host, its echo comes back.
    serial
        .input
        .send(SerialInput::Data(b"root\r".to_vec()))
        .await
        .unwrap();
    until(&mut serial, &mut seen, |s| has(&s.live, b"root\r")).await;
    serial
        .input
        .send(SerialInput::Resize {
            cols: 132,
            rows: 43,
        })
        .await
        .unwrap();
    let record = recorded(&rig.ssh, |r| !r.window_changes.is_empty()).await;
    assert_eq!(record.window_changes, vec![(132, 43)]);
    assert_eq!(record.console_input, b"root\r");

    // Leaving sends the exit sequence and the BMC's prompt confirms it.
    assert_eq!(serial.leave().await, Some(SerialEnd::Left));
    let record = recorded(&rig.ssh, |r| r.channels_closed == 1).await;
    assert_eq!(record.exits, 1);
    assert_eq!(record.console_input, [b"root\r", EXIT].concat());
    assert_eq!(record.commands, vec![COMMAND.to_owned()]);
    assert_eq!(record.auth.len(), 1);

    // The management interface was read, logged out of, and not changed.
    let f = rig.state.lock().unwrap();
    assert_eq!(f.logins, vec![PASSWORD.to_owned()]);
    assert_eq!(f.logouts, 1);
    assert!(f.live_sessions.is_empty());
    assert!(f.writes.is_empty(), "{:?}", f.writes);
}

/// The twin: a BMC that takes the exit sequence and does nothing with it.
#[tokio::test]
async fn exit_sequence_without_effect_is_not_reported_as_left() {
    let rig = Rig::new(
        SerialScript {
            honour_exit: false,
            ..serial_script()
        },
        Fake::default(),
    )
    .await;
    let mut transport = rig.transport();
    transport.leave_timeout = Duration::from_millis(700);
    let mut serial = rig
        .open_with(transport, &Credentials::new(USER, PASSWORD), None)
        .await
        .unwrap();
    let mut seen = Seen::default();
    until(&mut serial, &mut seen, |s| has(&s.live, LIVE)).await;
    assert_eq!(serial.leave().await, Some(SerialEnd::LeftUnconfirmed));
    // It was sent, exactly once.
    let record = recorded(&rig.ssh, |r| r.channels_closed == 1).await;
    assert_eq!(record.exits, 1);
    assert_eq!(record.console_input, EXIT);
}

#[tokio::test]
async fn wrong_password_reaches_the_bmc_once_over_ssh() {
    // No management interface that would judge the password first.
    let mut rig = Rig::new(serial_script(), Fake::default()).await;
    rig.profile.check_service_state = false;
    let wrong = "wrong-Pa55-phrase";
    let Err(e) = rig
        .open_with(rig.transport(), &Credentials::new(USER, wrong), None)
        .await
    else {
        panic!("a wrong password opened a serial console");
    };
    assert_eq!(e.kind, ErrorKind::AuthFailed, "{e}");
    assert!(!format!("{e} {e:?}").contains(wrong));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let record = rig.record();
    assert_eq!(record.auth.len(), 1, "{:?}", record.auth);
    assert_eq!(record.auth[0].password.as_deref(), Some(wrong));
    assert_eq!(record.connections, 1);
    assert_eq!(record.shells, 0);
    assert!(rig.state.lock().unwrap().logins.is_empty());
}

#[tokio::test]
async fn password_refused_by_the_management_interface_is_not_tried_over_ssh() {
    let rig = Rig::new(serial_script(), Fake::default()).await;
    let wrong = "wrong-Pa55-phrase";
    let Err(e) = rig
        .open_with(rig.transport(), &Credentials::new(USER, wrong), None)
        .await
    else {
        panic!("a wrong password opened a serial console");
    };
    assert_eq!(e.kind, ErrorKind::AuthFailed, "{e}");
    assert!(!format!("{e} {e:?}").contains(wrong));
    tokio::time::sleep(Duration::from_millis(300)).await;
    // One attempt in total: the SSH service never saw a connection.
    assert_eq!(rig.state.lock().unwrap().logins, vec![wrong.to_owned()]);
    assert_eq!(rig.record().connections, 0);
}

#[tokio::test]
async fn disabled_service_is_reported_and_never_enabled() {
    let rig = Rig::new(
        serial_script(),
        Fake {
            manager_console: Some(json!({
                "ServiceEnabled": false,
                "ConnectTypesSupported": ["SSH"]
            })),
            ..Fake::default()
        },
    )
    .await;
    let Err(e) = rig.open().await else {
        panic!("opened a serial console the BMC reports as switched off");
    };
    assert_eq!(e.kind, ErrorKind::DisabledOnBmc, "{e}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(rig.record().connections, 0);
    let f = rig.state.lock().unwrap();
    assert!(f.writes.is_empty(), "the BMC was changed: {:?}", f.writes);
    assert_eq!(f.logouts, 1);
    assert!(f.live_sessions.is_empty());
}

#[tokio::test]
async fn console_without_ssh_is_unsupported() {
    let rig = Rig::new(
        serial_script(),
        Fake {
            manager_console: Some(json!({
                "ServiceEnabled": true,
                "ConnectTypesSupported": ["IPMI"]
            })),
            ..Fake::default()
        },
    )
    .await;
    let Err(e) = rig.open().await else {
        panic!("opened");
    };
    assert_eq!(e.kind, ErrorKind::Unsupported, "{e}");
    assert_eq!(rig.record().connections, 0);
    assert!(rig.state.lock().unwrap().live_sessions.is_empty());
}

#[tokio::test]
async fn unknown_host_key_stops_before_the_password() {
    let rig = Rig::new(serial_script(), Fake::default()).await;
    let transport = SshSerial::new(Arc::new(MemoryHostKeys::new()));
    let Err(e) = rig
        .open_with(transport, &Credentials::new(USER, PASSWORD), None)
        .await
    else {
        panic!("opened a serial console on an untrusted host key");
    };
    assert_eq!(e.kind, ErrorKind::Certificate, "{e}");
    assert!(e.detail.contains(&rig.ssh.fingerprint()), "{e}");
    let record = rig.record();
    assert_eq!(record.connections, 1);
    assert!(record.auth.is_empty(), "{:?}", record.auth);
}

#[tokio::test]
async fn advertised_port_and_entry_command_are_used() {
    let mut rig = Rig::new(serial_script(), Fake::default()).await;
    let port = rig.ssh.port();
    rig.state.lock().unwrap().system_console = Some(json!({
        "SSH": {"ServiceEnabled": true, "Port": port, "ConsoleEntryCommand": COMMAND}
    }));
    // The profile knows neither port nor command nor prompt.
    rig.profile.ssh_port = 1;
    rig.profile.command = String::new();
    rig.profile.prompts = Vec::new();
    rig.profile.exit_sequence = Vec::new();
    rig.profile.discover = true;

    let mut serial = rig.open().await.unwrap();
    let mut seen = Seen::default();
    until(&mut serial, &mut seen, |s| has(&s.live, LIVE)).await;
    assert_eq!(rig.record().commands, vec![COMMAND.to_owned()]);
    // No exit sequence known: leaving closes the connection.
    assert_eq!(serial.leave().await, Some(SerialEnd::Left));
    let record = recorded(&rig.ssh, |r| r.channels_closed == 1).await;
    assert_eq!(record.exits, 0);
    assert!(record.console_input.is_empty());
}

#[tokio::test]
async fn nothing_advertised_is_unsupported_and_disabled_is_disabled() {
    let mut rig = Rig::new(serial_script(), Fake::default()).await;
    rig.profile.discover = true;
    let Err(e) = rig.open().await else {
        panic!("opened without an advertised console");
    };
    assert_eq!(e.kind, ErrorKind::Unsupported, "{e}");

    rig.state.lock().unwrap().system_console = Some(json!({
        "SSH": {"ServiceEnabled": false, "Port": rig.ssh.port()}
    }));
    let Err(e) = rig.open().await else {
        panic!("opened a console advertised as switched off");
    };
    assert_eq!(e.kind, ErrorKind::DisabledOnBmc, "{e}");

    assert_eq!(rig.record().connections, 0);
    let f = rig.state.lock().unwrap();
    assert!(f.writes.is_empty(), "{:?}", f.writes);
    assert_eq!(f.logouts, 2);
}

#[tokio::test]
async fn command_is_not_typed_when_the_prompt_never_shows() {
    let rig = Rig::new(
        SerialScript {
            no_prompt: true,
            ..serial_script()
        },
        Fake::default(),
    )
    .await;
    let mut transport = rig.transport();
    transport.prompt_timeout = Duration::from_millis(800);
    let mut serial = rig
        .open_with(transport, &Credentials::new(USER, PASSWORD), None)
        .await
        .unwrap();
    let mut seen = Seen::default();
    until(&mut serial, &mut seen, |s| s.end.is_some()).await;
    let Some(SerialEnd::Failed(e)) = &seen.end else {
        panic!("{:?}", seen.end);
    };
    assert_eq!(e.kind, ErrorKind::Timeout);
    assert_eq!(seen.phases, vec![SerialPhase::WaitingForPrompt]);
    let record = recorded(&rig.ssh, |r| r.channels_closed == 1).await;
    assert!(record.commands.is_empty(), "{:?}", record.commands);
    assert!(record.console_input.is_empty());
}

#[tokio::test]
async fn log_file_holds_exactly_the_bytes_received() {
    let rig = Rig::new(serial_script(), Fake::default()).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("serial.log");
    std::fs::write(&path, b"earlier session\n").unwrap();
    let mut serial = rig
        .open_with(
            rig.transport(),
            &Credentials::new(USER, PASSWORD),
            Some(path.clone()),
        )
        .await
        .unwrap();
    let mut seen = Seen::default();
    until(&mut serial, &mut seen, |s| has(&s.live, LIVE)).await;
    serial
        .input
        .send(SerialInput::Data(b"uname -a\r".to_vec()))
        .await
        .unwrap();
    until(&mut serial, &mut seen, |s| has(&s.live, b"uname -a\r")).await;
    serial.input.send(SerialInput::Leave).await.unwrap();
    until(&mut serial, &mut seen, |s| s.end.is_some()).await;
    assert_eq!(seen.end, Some(SerialEnd::Left));
    assert_eq!(seen.log_failures, 0);

    let logged = std::fs::read(&path).unwrap();
    // Appended, and byte for byte what the session reported.
    assert_eq!(
        logged,
        [b"earlier session\n".as_slice(), &seen.all()].concat()
    );
    assert!(has(&logged, LIVE));
    // What was typed is in the log only as the host echoed it.
    assert!(!has(&logged, PASSWORD.as_bytes()));
}

#[tokio::test]
async fn log_that_cannot_be_written_stops_before_any_login() {
    let rig = Rig::new(serial_script(), Fake::default()).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("no-such-directory").join("serial.log");
    let Err(e) = rig
        .open_with(
            rig.transport(),
            &Credentials::new(USER, PASSWORD),
            Some(path),
        )
        .await
    else {
        panic!("opened without the log that was asked for");
    };
    assert_eq!(e.kind, ErrorKind::Local, "{e}");
    assert_eq!(rig.record().connections, 0);
    assert!(rig.state.lock().unwrap().logins.is_empty());
}
