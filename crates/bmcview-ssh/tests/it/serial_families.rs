//! Every driver's serial console data, run through `Driver::open_serial`
//! against an SSH server scripted to behave as that data says the family
//! does. This proves the transport does with the data what the data says;
//! it does NOT prove the data matches real firmware (see each driver's
//! `Provenance`).

use crate::common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bmcview_driver_api::{
    Credentials, ErrorKind, Provenance, Serial, SerialEnd, SerialInput, SerialRequest,
};
use bmcview_kit::testkit::{FakeBmc, FakeSocks};
use bmcview_ssh::testserver::{Script, SerialScript, TestSshServer};
use bmcview_ssh::{MemoryHostKeys, SshSerial, endpoint};
use common::{Fake, PASSWORD, Seen, USER, router};
use serde_json::json;

const LIVE: &[u8] = b"\r\nserver42 login: ";
/// The command the fake BMC advertises to drivers that ask the BMC.
const ADVERTISED: &str = "console-entry --host";

fn has(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

async fn until(serial: &mut Serial, seen: &mut Seen, done: impl Fn(&Seen) -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    while !done(seen) {
        match tokio::time::timeout_at(deadline, serial.events.recv()).await {
            Ok(Some(event)) => seen.take(event),
            Ok(None) => panic!("ended early: {seen:?}"),
            Err(_) => panic!("timed out: {seen:?}"),
        }
    }
}

#[tokio::test]
async fn every_family_logs_in_once_types_its_command_and_leaves_its_way() {
    let registry = bmcview_drivers::registry();
    let mut families = 0;
    for driver in registry.iter() {
        let id = driver.descriptor().id;
        let Some(profile) = driver.serial_profile(None) else {
            continue;
        };
        families += 1;
        // Nothing here was seen on hardware; a driver may only say otherwise
        // together with a live check.
        assert_eq!(profile.provenance, Provenance::Documented, "{id}");

        let command = if profile.discover {
            ADVERTISED.to_owned()
        } else {
            profile.command.clone()
        };
        assert!(!command.is_empty(), "{id}");
        let prompt = profile.prompts.first().cloned().unwrap_or("# ".into());
        // The server only knows one prompt/command/exit: the family's.
        let ssh = TestSshServer::start(Script {
            serial: Some(SerialScript {
                banner: b"\r\nWelcome\r\n".to_vec(),
                prompt: format!("{prompt} ").into_bytes(),
                command: command.clone(),
                live_output: LIVE.to_vec(),
                echo: true,
                exit_sequence: profile.exit_sequence.clone(),
                honour_exit: true,
                no_prompt: false,
            }),
            legacy_only: profile.legacy_algorithms,
            ..Script::default()
        })
        .await;

        // The family's SSH port leads to the test server, and nowhere else.
        let socks = FakeSocks::start(None).await;
        let advertised_port = 2200;
        socks.route("localhost", profile.ssh_port, ssh.port());
        socks.route("localhost", advertised_port, ssh.port());
        let state = Arc::new(Mutex::new(Fake {
            manager_console: Some(json!({"ServiceEnabled": true})),
            system_console: profile.discover.then(|| {
                json!({"SSH": {
                    "ServiceEnabled": true,
                    "Port": advertised_port,
                    "ConsoleEntryCommand": ADVERTISED
                }})
            }),
            ..Fake::default()
        }));
        let bmc = FakeBmc::start(router(state.clone())).await;
        let target = bmc.target().with_proxy(Some(socks.proxy(None)));
        let port = if profile.discover {
            advertised_port
        } else {
            profile.ssh_port
        };
        let keys = Arc::new(MemoryHostKeys::new());
        keys.trust(&endpoint("localhost", port), &ssh.fingerprint());

        let request = SerialRequest {
            transport: Arc::new(SshSerial::new(keys)),
            cols: 80,
            rows: 24,
            log: None,
        };
        let creds = Credentials::new(USER, PASSWORD);
        let mut serial = driver
            .open_serial(&target, &creds, None, request)
            .await
            .unwrap_or_else(|e| panic!("{id}: {e}"));
        let mut seen = Seen::default();
        until(&mut serial, &mut seen, |s| has(&s.live, LIVE)).await;
        serial
            .input
            .send(SerialInput::Data(b"x".to_vec()))
            .await
            .unwrap();
        until(&mut serial, &mut seen, |s| s.live.ends_with(b"x")).await;
        assert_eq!(serial.leave().await, Some(SerialEnd::Left), "{id}");

        let mut record = ssh.record();
        for _ in 0..500 {
            if record.channels_closed == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            record = ssh.record();
        }
        assert_eq!(record.connections, 1, "{id}");
        assert_eq!(record.auth.len(), 1, "{id}: {:?}", record.auth);
        assert_eq!(record.auth[0].method, "password", "{id}");
        assert_eq!(record.auth[0].user, USER, "{id}");
        assert!(record.auth[0].accepted, "{id}");
        assert_eq!(record.commands, vec![command], "{id}");
        let mut typed = b"x".to_vec();
        typed.extend_from_slice(&profile.exit_sequence);
        assert_eq!(record.console_input, typed, "{id}");
        assert_eq!(
            record.exits,
            usize::from(!profile.exit_sequence.is_empty()),
            "{id}"
        );
        assert_eq!(record.channels_closed, 1, "{id}");
        // The SSH connection went where the family's data says.
        assert!(
            socks.connects().contains(&format!("localhost:{port}")),
            "{id}: {:?}",
            socks.connects()
        );
        let f = state.lock().unwrap();
        assert!(f.writes.is_empty(), "{id}: {:?}", f.writes);
        assert!(f.live_sessions.is_empty(), "{id}");
    }
    assert_eq!(families, 5, "every driver supplies serial console data");
}

#[tokio::test]
async fn driver_without_serial_data_is_unsupported() {
    struct Bare;
    #[bmcview_driver_api::async_trait]
    impl bmcview_driver_api::Driver for Bare {
        fn descriptor(&self) -> &bmcview_driver_api::Descriptor {
            bmcview_drivers::registry()
                .iter()
                .next()
                .map(|d| Box::leak(Box::new(d.descriptor().clone())))
                .unwrap()
        }
    }
    let bmc = FakeBmc::start(axum::Router::new()).await;
    let request = SerialRequest {
        transport: Arc::new(SshSerial::new(Arc::new(MemoryHostKeys::new()))),
        cols: 80,
        rows: 24,
        log: None,
    };
    let Err(e) = bmcview_driver_api::Driver::open_serial(
        &Bare,
        &bmc.target(),
        &Credentials::new(USER, PASSWORD),
        None,
        request,
    )
    .await
    else {
        panic!("opened");
    };
    assert_eq!(e.kind, ErrorKind::Unsupported);
}
