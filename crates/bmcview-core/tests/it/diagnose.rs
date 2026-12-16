//! Diagnostics against one fake BMC per failure class. For each: the right
//! stage fails, the stages after it are reported as not run, and the
//! server's record shows what was (not) sent, above all that a login
//! happened at most once.

use crate::fleetkit;

use std::sync::Arc;

use bmcview_core::diagnose::{
    Diagnostics, Login, NextStep, NotRun, Report, Request, Stage, StageState,
};
use bmcview_core::guard::{AuthGuard, Blocked};
use bmcview_core::tofu::{self, PinStore};
use bmcview_driver_api::{Capabilities, Driver, ErrorKind, Registry};
use fleetkit::{
    DefaultHook, EVERYTHING, FakeHost, Identity, Net, PASSWORD, Seen, TestDriver, creds, target,
};
use tokio::sync::mpsc;

const ADDRESS: &str = "192.0.2.20";

struct Bench {
    net: Arc<Net>,
    pins: Arc<PinStore>,
    guard: Arc<AuthGuard>,
    driver: Arc<TestDriver>,
    /// A second driver, registered before `driver`, that recognises nothing
    /// the fakes serve.
    other: Arc<TestDriver>,
    diagnostics: Diagnostics,
}

fn bench() -> Bench {
    let net = Net::new();
    let pins = Arc::new(PinStore::in_memory());
    let guard = Arc::new(AuthGuard::new());
    let other = Arc::new(TestDriver::new("other", net.clone(), EVERYTHING));
    let driver = Arc::new(TestDriver::new("alpha", net.clone(), EVERYTHING));
    let mut registry = Registry::new();
    registry.register(other.clone());
    registry.register(driver.clone());
    Bench {
        diagnostics: Diagnostics {
            dialer: net.clone(),
            pins: pins.clone(),
            guard: guard.clone(),
            registry,
        },
        net,
        pins,
        guard,
        driver,
        other,
    }
}

impl Bench {
    /// A fake BMC at [`ADDRESS`] with its certificate pinned.
    async fn host(
        &self,
        handler: impl Fn(&Seen) -> (u16, String) + Send + Sync + 'static,
    ) -> FakeHost {
        let host = FakeHost::start(&Identity::new()).await;
        host.handle(handler);
        self.net.map(ADDRESS, host.port);
        self.pins
            .trust(&tofu::endpoint(ADDRESS, 443), &host.fingerprint)
            .unwrap();
        host
    }

    fn request(&self, login: bool) -> Request {
        Request {
            target: target(ADDRESS, &self.pins),
            driver: None,
            variant: None,
            login: login.then(|| Login {
                creds: creds(),
                key: "profile-a".into(),
                bmc_id: "bmc-1".into(),
            }),
        }
    }

    async fn run(&self, login: bool) -> Report {
        self.diagnostics.run(self.request(login), None).await
    }
}

/// A BMC in order: `alpha`, login accepted, everything free, 3 sessions.
fn healthy(seen: &Seen) -> (u16, String) {
    match (seen.method.as_str(), seen.path.as_str()) {
        ("GET", "/id") => (200, "alpha 2.1".into()),
        ("POST", "/session") | ("DELETE", "/session") => (200, String::new()),
        ("GET", "/console") | ("GET", "/media") => (200, String::new()),
        ("GET", "/sessions") => (200, "3".into()),
        ("GET", "/system") => (200, "on".into()),
        _ => (404, String::new()),
    }
}

/// `healthy`, except that `method path` answers `status`.
fn except(
    method: &'static str,
    path: &'static str,
    status: u16,
) -> impl Fn(&Seen) -> (u16, String) + Send + Sync {
    move |seen| {
        if seen.method == method && seen.path == path {
            (status, String::new())
        } else {
            healthy(seen)
        }
    }
}

fn kinds(report: &Report) -> Vec<String> {
    report
        .stages
        .iter()
        .map(|s| match &s.state {
            StageState::Passed(_) => "passed".to_owned(),
            StageState::Failed { kind, .. } => format!("failed:{kind:?}"),
            StageState::NotRun(why) => format!("not-run:{why:?}"),
        })
        .collect()
}

/// The stages are all there, in order; `failed` failed with `kind`; all
/// before it passed; all after it did not run because of it.
fn assert_fails_at(report: &Report, failed: Stage, kind: ErrorKind) {
    let order: Vec<Stage> = report.stages.iter().map(|s| s.stage).collect();
    assert_eq!(order, Stage::ALL, "{:?}", kinds(report));
    let at = Stage::ALL.iter().position(|s| *s == failed).unwrap();
    for (i, result) in report.stages.iter().enumerate() {
        match i.cmp(&at) {
            std::cmp::Ordering::Less => {
                assert!(
                    result.state.passed(),
                    "{:?}: {:?}",
                    result.stage,
                    kinds(report)
                )
            }
            std::cmp::Ordering::Equal => {
                assert_eq!(result.state.failed(), Some(kind), "{:?}", kinds(report))
            }
            std::cmp::Ordering::Greater => assert_eq!(
                result.state,
                StageState::NotRun(NotRun::EarlierStageFailed(failed)),
                "{:?}",
                result.stage
            ),
        }
    }
    assert_eq!(report.first_failure().map(|s| s.stage), Some(failed));
}

fn logins(host: &FakeHost) -> usize {
    host.count("POST", "/session")
}

/// Requests that carried a credential.
fn with_credentials(requests: &[Seen]) -> usize {
    requests
        .iter()
        .filter(|r| r.header("authorization").is_some())
        .count()
}

#[tokio::test]
async fn closed_port_fails_at_tcp() {
    let b = bench();
    b.net.map(ADDRESS, fleetkit::closed_port().await);
    let report = b.run(true).await;
    assert_fails_at(&report, Stage::Tcp, ErrorKind::Unreachable);
    assert_eq!(report.next_steps, []);
    assert_eq!(b.net.dials_to(ADDRESS), 1);
    // No driver was asked anything, let alone to log in.
    assert!(b.driver.calls().is_empty() && b.other.calls().is_empty());
    assert!(b.net.driver_dials().is_empty());
    assert_eq!(b.guard.tripped("profile-a"), None);
}

#[tokio::test]
async fn unknown_name_fails_at_resolve_and_nothing_is_dialled() {
    let b = bench();
    let mut request = b.request(true);
    request.target = target("bmc.example.test", &b.pins);
    let report = b.diagnostics.run(request, None).await;
    assert_fails_at(&report, Stage::Resolve, ErrorKind::Unreachable);
    assert_eq!(b.net.resolves(), ["bmc.example.test"]);
    assert_eq!(b.net.dials().len(), 0);

    // A name that resolves: the stage shows what it resolved to.
    let host = FakeHost::start(&Identity::new()).await;
    host.handle(healthy);
    b.net.name("bmc2.example.test", &["192.0.2.77"]);
    b.net.map("bmc2.example.test", host.port);
    b.pins
        .trust(&tofu::endpoint("bmc2.example.test", 443), &host.fingerprint)
        .unwrap();
    let mut request = b.request(false);
    request.target = target("bmc2.example.test", &b.pins);
    let report = b.diagnostics.run(request, None).await;
    assert_eq!(
        report.stage(Stage::Resolve),
        &StageState::Passed("192.0.2.77".into())
    );
    assert!(report.stage(Stage::Probe).passed(), "{:?}", kinds(&report));
}

#[tokio::test]
async fn changed_certificate_fails_at_tls_and_sends_nothing() {
    let b = bench();
    let host = b.host(healthy).await;
    let pinned = Identity::new().fingerprint();
    let endpoint = tofu::endpoint(ADDRESS, 443);
    b.pins.trust(&endpoint, &pinned).unwrap();

    let report = b.run(true).await;
    assert_fails_at(&report, Stage::Tls, ErrorKind::Certificate);
    assert_eq!(
        report.next_steps,
        [NextStep::Repin {
            pinned: pinned.clone(),
            presented: host.fingerprint.clone()
        }]
    );
    // Offered, not done: the pin is unchanged.
    assert_eq!(b.pins.get(&endpoint), Some(pinned));
    // Not one request reached the BMC with the wrong certificate.
    assert_eq!(host.settled().await.len(), 0);
    assert_eq!(host.accepts(), 1);
    assert!(b.driver.calls().is_empty() && b.other.calls().is_empty());
}

#[tokio::test]
async fn first_contact_fails_at_tls_and_offers_to_trust() {
    let b = bench();
    let host = b.host(healthy).await;
    let endpoint = tofu::endpoint(ADDRESS, 443);
    b.pins.forget(&endpoint).unwrap();
    let report = b.run(true).await;
    assert_fails_at(&report, Stage::Tls, ErrorKind::Certificate);
    assert_eq!(
        report.next_steps,
        [NextStep::TrustCertificate {
            fingerprint: host.fingerprint.clone()
        }]
    );
    assert_eq!(b.pins.get(&endpoint), None);
    assert_eq!(host.settled().await.len(), 0);
    assert!(b.driver.calls().is_empty());
}

#[tokio::test]
async fn unrecognised_bmc_fails_at_probe_without_credentials() {
    let b = bench();
    let host = b.host(|_| (404, String::new())).await;
    let report = b.run(true).await;
    assert_fails_at(&report, Stage::Probe, ErrorKind::Unsupported);
    assert_eq!(report.next_steps, [NextStep::ChooseDriver]);
    assert_eq!(report.driver, None);
    let requests = host.settled().await;
    // One unauthenticated question per registered driver.
    assert_eq!(requests.len(), 2);
    assert_eq!(host.count("GET", "/id"), 2);
    assert_eq!(with_credentials(&requests), 0);
    assert_eq!(b.driver.calls(), ["probe"]);
    assert_eq!(b.other.calls(), ["probe"]);
}

#[tokio::test]
async fn without_a_login_request_nothing_authenticated_is_sent() {
    let b = bench();
    let host = b.host(healthy).await;
    let (progress, mut stages) = mpsc::unbounded_channel();
    let report = b.diagnostics.run(b.request(false), Some(progress)).await;

    assert_eq!(
        kinds(&report),
        [
            "passed",
            "passed",
            "passed",
            "passed",
            "not-run:LoginNotRequested",
            "not-run:LoginNotRequested",
            "not-run:LoginNotRequested",
            "not-run:LoginNotRequested"
        ]
    );
    assert_eq!(report.first_failure(), None);
    assert_eq!(report.next_steps, []);
    assert_eq!(report.driver.as_deref(), Some("alpha"));
    assert_eq!(report.variant.as_deref(), Some("v1"));
    assert_eq!(report.firmware.as_deref(), Some("2.1"));
    assert_eq!(
        report.stage(Stage::Tls),
        &StageState::Passed(host.fingerprint.clone())
    );
    assert_eq!(report.session_count, None);

    let requests = host.settled().await;
    assert_eq!(requests.len(), 2);
    assert_eq!(host.count("GET", "/id"), 2);
    assert_eq!(with_credentials(&requests), 0);
    assert_eq!(logins(&host), 0);
    assert_eq!(b.driver.calls(), ["probe"]);

    // The progress channel carried the same stages in the same order.
    let mut sent = Vec::new();
    while let Ok(stage) = stages.try_recv() {
        sent.push(stage);
    }
    assert_eq!(sent, report.stages);
}

#[tokio::test]
async fn the_configured_driver_is_probed_first() {
    let b = bench();
    let host = b.host(healthy).await;
    let mut request = b.request(false);
    let configured: Arc<dyn Driver> = b.driver.clone();
    request.driver = Some(configured);
    let report = b.diagnostics.run(request, None).await;
    assert_eq!(report.driver.as_deref(), Some("alpha"));
    // It claimed the BMC, so the driver registered before it was not asked.
    assert_eq!(host.settled().await.len(), 1);
    assert!(b.other.calls().is_empty());
}

#[tokio::test]
async fn refused_login_fails_at_login_and_the_password_is_tried_once() {
    let b = bench();
    let host = b.host(except("POST", "/session", 401)).await;

    let report = b.run(true).await;
    assert_fails_at(&report, Stage::Login, ErrorKind::AuthFailed);
    assert_eq!(report.next_steps, [NextStep::EditCredentials]);
    let requests = host.settled().await;
    assert_eq!(logins(&host), 1);
    assert_eq!(with_credentials(&requests), 1);
    for path in ["/console", "/media", "/sessions"] {
        assert_eq!(host.count("GET", path), 0, "{path} after a refused login");
    }
    assert!(!format!("{report:?}").contains(PASSWORD));

    // Asking again does not send the password again: the guard has stopped
    // the credential, and the report says so.
    let again = b.run(true).await;
    assert!(matches!(
        again.stage(Stage::Login),
        StageState::NotRun(NotRun::Blocked(Blocked::CredentialStopped { .. }))
    ));
    assert_eq!(again.next_steps, [NextStep::Wait]);
    for stage in [Stage::Console, Stage::Media, Stage::Sessions] {
        assert_eq!(
            again.stage(stage),
            &StageState::NotRun(NotRun::EarlierStageFailed(Stage::Login))
        );
    }
    assert!(again.stage(Stage::Probe).passed());
    let requests = host.settled().await;
    assert_eq!(logins(&host), 1, "the refused password was sent again");
    assert_eq!(with_credentials(&requests), 1);
    assert_eq!(
        b.driver.calls().iter().filter(|c| *c == "diagnose").count(),
        1
    );
}

#[tokio::test]
async fn full_session_table_fails_at_login_and_offers_the_way_out() {
    let b = bench();
    let host = b.host(except("POST", "/session", 503)).await;
    let report = b.run(true).await;
    assert_fails_at(&report, Stage::Login, ErrorKind::SessionLimit);
    assert_eq!(
        report.next_steps,
        [NextStep::ShowSessions, NextStep::ResetBmc]
    );
    host.settled().await;
    assert_eq!(logins(&host), 1);
    // Not an authentication failure: the credential is not stopped.
    assert_eq!(b.guard.tripped("profile-a"), None);
}

#[tokio::test]
async fn held_console_slot_fails_only_the_console_stage() {
    let b = bench();
    let host = b.host(except("GET", "/console", 409)).await;
    let report = b.run(true).await;

    assert_eq!(
        kinds(&report),
        [
            "passed",
            "passed",
            "passed",
            "passed",
            "passed",
            "failed:Busy",
            "passed",
            "passed"
        ]
    );
    assert_eq!(
        report.first_failure().map(|s| s.stage),
        Some(Stage::Console)
    );
    assert_eq!(
        report.next_steps,
        [NextStep::ShowSessions, NextStep::ResetBmc]
    );
    assert_eq!(report.session_count, Some(3));
    assert_eq!(
        report.stage(Stage::Sessions),
        &StageState::Passed("3".into())
    );
    assert_eq!(
        report.stage(Stage::Login),
        &StageState::Passed("admin".into())
    );

    let requests = host.settled().await;
    // One login for all three checks, and the session given back.
    assert_eq!(logins(&host), 1);
    assert_eq!(host.count("DELETE", "/session"), 1);
    for path in ["/console", "/media", "/sessions"] {
        assert_eq!(host.count("GET", path), 1, "{path}");
    }
    // The password went out with the login only.
    let with_password = requests
        .iter()
        .filter(|r| {
            r.header("authorization")
                .is_some_and(|a| a.contains(PASSWORD))
        })
        .count();
    assert_eq!(with_password, 1);
    assert!(!format!("{report:?}").contains(PASSWORD));
    // Nothing was changed on the BMC: no request other than these.
    assert_eq!(requests.len(), 2 + 1 + 3 + 1);
}

#[tokio::test]
async fn healthy_bmc_passes_every_stage_with_one_login() {
    let b = bench();
    let host = b.host(healthy).await;
    let report = b.run(true).await;
    assert_eq!(kinds(&report), ["passed"; 8]);
    assert_eq!(report.next_steps, []);
    host.settled().await;
    assert_eq!(logins(&host), 1);
    assert_eq!(b.guard.tripped("profile-a"), None);
}

/// A driver without a hook of its own: the default logs in once by reading
/// the session list and leaves the two services it cannot look at alone.
#[tokio::test]
async fn the_default_hook_reads_the_sessions_once() {
    let net = Net::new();
    let pins = Arc::new(PinStore::in_memory());
    let host = FakeHost::start(&Identity::new()).await;
    host.handle(healthy);
    net.map(ADDRESS, host.port);
    pins.trust(&tofu::endpoint(ADDRESS, 443), &host.fingerprint)
        .unwrap();
    let run = |capabilities: Capabilities| {
        let (net, pins) = (net.clone(), pins.clone());
        async move {
            let mut registry = Registry::new();
            registry.register(Arc::new(DefaultHook(TestDriver::new(
                "alpha",
                net.clone(),
                capabilities,
            ))));
            let diagnostics = Diagnostics {
                dialer: net,
                pins: pins.clone(),
                guard: Arc::new(AuthGuard::new()),
                registry,
            };
            let request = Request {
                target: target(ADDRESS, &pins),
                driver: None,
                variant: None,
                login: Some(Login {
                    creds: creds(),
                    key: "profile-a".into(),
                    bmc_id: "bmc-1".into(),
                }),
            };
            diagnostics.run(request, None).await
        }
    };

    let report = run(EVERYTHING).await;
    assert_eq!(
        kinds(&report),
        [
            "passed",
            "passed",
            "passed",
            "passed",
            "passed",
            "not-run:NotChecked",
            "not-run:NotChecked",
            "passed"
        ]
    );
    assert_eq!(report.session_count, Some(3));
    let requests = host.settled().await;
    assert_eq!(host.count("GET", "/sessions"), 1);
    assert_eq!(with_credentials(&requests), 1);
    assert_eq!(logins(&host), 0);

    // No session list on this kind of BMC: the login is shown by one read
    // of the system information instead.
    let without_sessions = Capabilities {
        sessions: false,
        ..EVERYTHING
    };
    let report = run(without_sessions).await;
    assert!(report.stage(Stage::Login).passed());
    assert_eq!(
        report.stage(Stage::Sessions),
        &StageState::NotRun(NotRun::NotChecked)
    );
    assert_eq!(report.session_count, None);
    let requests = host.settled().await;
    assert_eq!(host.count("GET", "/system"), 1);
    assert_eq!(host.count("GET", "/sessions"), 1);
    assert_eq!(with_credentials(&requests), 2);
}
