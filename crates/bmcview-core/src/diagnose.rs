//! "Diagnose" on one BMC: why does it not work?
//!
//! The stages run in a fixed order, each only when the one before it passed:
//!
//! resolve → TCP (through the proxy, when there is one) → TLS and pin →
//! probe → login → console service, media slot, session count.
//!
//! Every stage ends as passed, failed with an `ErrorKind`, or not run with
//! the reason. The login stage runs only when the caller hands in
//! credentials (the user asked for it), makes exactly one attempt through
//! the credential guard and reports the result back to the guard; everything
//! before it is unauthenticated. The three service checks come from the
//! driver's `diagnose` hook and share that one login.
//!
//! Diagnostics change nothing: no pin is stored, no session is ended, no BMC
//! is restarted. What would help is offered as [`NextStep`]s for the user to
//! choose.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use bmcview_driver_api::{Check, Credentials, Driver, Error, ErrorKind, Registry, Target};
use tokio::sync::mpsc;

use crate::fleet::{self, Dialer};
use crate::guard::{AuthGuard, Blocked};
use crate::tofu::{PinStore, Verdict};

/// How long the connection and the handshake may each take.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);
/// How long one driver's probe may take.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the login and the service checks may take together.
pub const LOGIN_TIMEOUT: Duration = Duration::from_secs(45);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Stage {
    Resolve,
    Tcp,
    Tls,
    Probe,
    Login,
    Console,
    Media,
    Sessions,
}

impl Stage {
    /// All stages, in the order they run and are shown.
    pub const ALL: [Stage; 8] = [
        Stage::Resolve,
        Stage::Tcp,
        Stage::Tls,
        Stage::Probe,
        Stage::Login,
        Stage::Console,
        Stage::Media,
        Stage::Sessions,
    ];
}

/// Why a stage did not run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotRun {
    /// This stage failed first.
    EarlierStageFailed(Stage),
    /// The login was not asked for; the stages after it need one.
    LoginNotRequested,
    /// The host name is resolved by the proxy, not here.
    ResolvedByProxy,
    /// The credential guard refuses a login now.
    Blocked(Blocked),
    /// The driver cannot look at this service without using it, or does not
    /// have it.
    NotChecked,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StageState {
    /// With a detail for the report (an address, a fingerprint, a name).
    /// Technical text, not translated.
    Passed(String),
    Failed {
        kind: ErrorKind,
        detail: String,
    },
    NotRun(NotRun),
}

impl StageState {
    pub fn passed(&self) -> bool {
        matches!(self, StageState::Passed(_))
    }

    pub fn failed(&self) -> Option<ErrorKind> {
        match self {
            StageState::Failed { kind, .. } => Some(*kind),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageResult {
    pub stage: Stage,
    pub state: StageState,
}

/// What the user can do about a finding. Offered, never done here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NextStep {
    /// First contact: look at the fingerprint and accept the certificate.
    TrustCertificate { fingerprint: String },
    /// The certificate changed: compare and re-pin.
    Repin { pinned: String, presented: String },
    /// Correct the user name or password.
    EditCredentials,
    /// Look at who is logged in to the BMC (and end a session).
    ShowSessions,
    /// Restart the BMC.
    ResetBmc,
    /// The credential guard or the BMC wants a pause.
    Wait,
    /// Choose the driver by hand: no driver recognised the BMC.
    ChooseDriver,
}

/// The result of a diagnosis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// One entry per stage of [`Stage::ALL`], in that order.
    pub stages: Vec<StageResult>,
    pub next_steps: Vec<NextStep>,
    /// `Descriptor::id` of the driver whose probe claimed the BMC.
    pub driver: Option<String>,
    pub variant: Option<String>,
    pub firmware: Option<String>,
    /// Sessions on the BMC, when the login stage ran and the BMC says.
    pub session_count: Option<usize>,
}

impl Report {
    pub fn stage(&self, stage: Stage) -> &StageState {
        self.stages
            .iter()
            .find(|s| s.stage == stage)
            .map(|s| &s.state)
            .expect("a report has every stage")
    }

    /// The first stage that failed.
    pub fn first_failure(&self) -> Option<&StageResult> {
        self.stages.iter().find(|s| s.state.failed().is_some())
    }
}

/// The explicit login of a diagnosis.
pub struct Login {
    pub creds: Credentials,
    /// The credential's guard key (`credentials::guard_key`).
    pub key: String,
    pub bmc_id: String,
}

pub struct Request {
    pub target: Target,
    /// The driver configured for this BMC, probed first. `None` = not known.
    pub driver: Option<Arc<dyn Driver>>,
    /// The variant stored for this BMC, passed on to the driver's checks
    /// when the probe names none.
    pub variant: Option<String>,
    /// `Some` only when the user asked for the login stage.
    pub login: Option<Login>,
}

/// What a diagnosis works with.
pub struct Diagnostics {
    pub dialer: Arc<dyn Dialer>,
    pub pins: Arc<PinStore>,
    pub guard: Arc<AuthGuard>,
    pub registry: Registry,
}

struct Run {
    stages: Vec<StageResult>,
    next_steps: Vec<NextStep>,
    progress: Option<mpsc::UnboundedSender<StageResult>>,
}

impl Run {
    fn set(&mut self, stage: Stage, state: StageState) {
        let result = StageResult { stage, state };
        if let Some(progress) = &self.progress {
            let _ = progress.send(result.clone());
        }
        self.stages.push(result);
    }

    fn pass(&mut self, stage: Stage, detail: impl Into<String>) {
        self.set(stage, StageState::Passed(detail.into()));
    }

    fn fail(&mut self, stage: Stage, error: &Error) {
        self.set(
            stage,
            StageState::Failed {
                kind: error.kind,
                detail: error.detail.clone(),
            },
        );
    }

    fn skip(&mut self, stage: Stage, why: NotRun) {
        self.set(stage, StageState::NotRun(why));
    }

    fn offer(&mut self, step: NextStep) {
        if !self.next_steps.contains(&step) {
            self.next_steps.push(step);
        }
    }

    /// Marks every stage that has no result yet and builds the report.
    fn finish(mut self, why: Option<NotRun>, found: Found) -> Report {
        for stage in Stage::ALL {
            if !self.stages.iter().any(|s| s.stage == stage) {
                let why = why.clone().unwrap_or(NotRun::NotChecked);
                self.skip(stage, why);
            }
        }
        Report {
            stages: self.stages,
            next_steps: self.next_steps,
            driver: found.driver.map(|d| d.descriptor().id.to_owned()),
            variant: found.variant,
            firmware: found.firmware,
            session_count: found.session_count,
        }
    }
}

#[derive(Default)]
struct Found {
    driver: Option<Arc<dyn Driver>>,
    variant: Option<String>,
    firmware: Option<String>,
    session_count: Option<usize>,
}

impl Diagnostics {
    /// Runs the stages. Each finished stage is also sent to `progress`.
    pub async fn run(
        &self,
        request: Request,
        progress: Option<mpsc::UnboundedSender<StageResult>>,
    ) -> Report {
        let mut run = Run {
            stages: Vec::new(),
            next_steps: Vec::new(),
            progress,
        };
        let mut found = Found::default();
        let target = &request.target;
        let after = |stage| Some(NotRun::EarlierStageFailed(stage));

        // Resolve.
        if target.proxy.is_some() {
            run.skip(Stage::Resolve, NotRun::ResolvedByProxy);
        } else if target.host.parse::<IpAddr>().is_ok() {
            run.pass(Stage::Resolve, target.host.clone());
        } else {
            match self.dialer.resolve(&target.host).await {
                Ok(addresses) => {
                    let list: Vec<String> = addresses.iter().map(|a| a.to_string()).collect();
                    run.pass(Stage::Resolve, list.join(", "));
                }
                Err(e) => {
                    run.fail(Stage::Resolve, &e);
                    return run.finish(after(Stage::Resolve), found);
                }
            }
        }

        // TCP.
        let stream = match fleet::connect(self.dialer.as_ref(), target, CONNECT_TIMEOUT).await {
            Ok(stream) => {
                let via = match &target.proxy {
                    Some(proxy) => format!(
                        "{}:{} through the proxy {}:{}",
                        target.host, target.port, proxy.host, proxy.port
                    ),
                    None => format!("{}:{}", target.host, target.port),
                };
                run.pass(Stage::Tcp, via);
                stream
            }
            Err(e) => {
                run.fail(Stage::Tcp, &e);
                return run.finish(after(Stage::Tcp), found);
            }
        };

        // TLS and pin.
        match fleet::handshake(stream, self.pins.clone(), target, CONNECT_TIMEOUT).await {
            Ok(shake) => match shake.verdict {
                Verdict::Trusted { fingerprint } => {
                    let detail = match shake.weak_rsa_bits {
                        Some(bits) => format!("{fingerprint} (RSA key of only {bits} bits)"),
                        None => fingerprint,
                    };
                    run.pass(Stage::Tls, detail);
                }
                Verdict::NewCertificate { fingerprint } => {
                    run.fail(
                        Stage::Tls,
                        &Error::new(
                            ErrorKind::Certificate,
                            format!("no certificate accepted yet; it presents {fingerprint}"),
                        ),
                    );
                    run.offer(NextStep::TrustCertificate { fingerprint });
                    return run.finish(after(Stage::Tls), found);
                }
                Verdict::CertificateChanged { pinned, presented } => {
                    run.fail(
                        Stage::Tls,
                        &Error::new(
                            ErrorKind::Certificate,
                            format!("certificate changed: pinned {pinned}, presented {presented}"),
                        ),
                    );
                    run.offer(NextStep::Repin { pinned, presented });
                    return run.finish(after(Stage::Tls), found);
                }
            },
            Err(e) => {
                run.fail(Stage::Tls, &e);
                return run.finish(after(Stage::Tls), found);
            }
        }

        // Probe: the configured driver first, then the others in registry
        // order, one at a time.
        let configured = request.driver.as_ref().map(|d| d.descriptor().id);
        let candidates = request.driver.iter().chain(
            self.registry
                .iter()
                .filter(|d| Some(d.descriptor().id) != configured),
        );
        let mut probe_error: Option<Error> = None;
        for driver in candidates {
            let answer = tokio::time::timeout(PROBE_TIMEOUT, driver.probe(target)).await;
            match answer {
                Ok(Ok(Some(probe))) => {
                    found.variant = Some(probe.variant);
                    found.firmware = probe.firmware;
                    found.driver = Some(driver.clone());
                    break;
                }
                Ok(Ok(None)) => {}
                Ok(Err(e)) => {
                    probe_error.get_or_insert(e);
                }
                Err(_) => {
                    probe_error
                        .get_or_insert(Error::new(ErrorKind::Timeout, "the probe got no answer"));
                }
            }
        }
        let Some(driver) = found.driver.clone() else {
            let error = probe_error.unwrap_or_else(|| {
                Error::new(ErrorKind::Unsupported, "no driver recognises this BMC")
            });
            if error.kind == ErrorKind::Unsupported {
                run.offer(NextStep::ChooseDriver);
            }
            run.fail(Stage::Probe, &error);
            return run.finish(after(Stage::Probe), found);
        };
        let mut detail = driver.descriptor().name.to_owned();
        for part in [&found.variant, &found.firmware].into_iter().flatten() {
            if !part.is_empty() {
                detail.push_str(", ");
                detail.push_str(part);
            }
        }
        run.pass(Stage::Probe, detail);

        // Login: once, and only when asked for.
        let Some(login) = request.login else {
            run.skip(Stage::Login, NotRun::LoginNotRequested);
            return run.finish(Some(NotRun::LoginNotRequested), found);
        };
        if let Err(blocked) = self.guard.permit_bmc(&login.key, &login.bmc_id) {
            run.offer(NextStep::Wait);
            run.skip(Stage::Login, NotRun::Blocked(blocked));
            return run.finish(after(Stage::Login), found);
        }
        let variant = found.variant.clone().or(request.variant);
        let checks = tokio::time::timeout(
            LOGIN_TIMEOUT,
            driver.diagnose(target, &login.creds, variant.as_deref()),
        )
        .await
        .unwrap_or_else(|_| {
            Err(Error::new(
                ErrorKind::Timeout,
                "the BMC did not answer the login in time",
            ))
        });
        self.guard
            .report_bmc(&login.key, &login.bmc_id, &checks, None);
        let diagnosis = match checks {
            Ok(diagnosis) => diagnosis,
            Err(e) => {
                match e.kind {
                    ErrorKind::AuthFailed => run.offer(NextStep::EditCredentials),
                    ErrorKind::LockedOut => run.offer(NextStep::Wait),
                    ErrorKind::SessionLimit => {
                        run.offer(NextStep::ShowSessions);
                        run.offer(NextStep::ResetBmc);
                    }
                    _ => {}
                }
                run.fail(Stage::Login, &e);
                return run.finish(after(Stage::Login), found);
            }
        };
        run.pass(Stage::Login, login.creds.username.clone());
        found.session_count = diagnosis.session_count;

        // Service checks: independent of each other.
        let capabilities = driver.descriptor().capabilities;
        let services = [
            (Stage::Console, capabilities.console, diagnosis.console),
            (Stage::Media, capabilities.virtual_media, diagnosis.media),
            (Stage::Sessions, capabilities.sessions, diagnosis.sessions),
        ];
        for (stage, supported, check) in services {
            match check {
                Check::Passed => {
                    let detail = match (stage, diagnosis.session_count) {
                        (Stage::Sessions, Some(n)) => n.to_string(),
                        _ => String::new(),
                    };
                    run.pass(stage, detail);
                }
                Check::Failed(e) => {
                    match e.kind {
                        ErrorKind::Busy | ErrorKind::SessionLimit => {
                            if capabilities.sessions {
                                run.offer(NextStep::ShowSessions);
                            }
                            if capabilities.bmc_reset {
                                run.offer(NextStep::ResetBmc);
                            }
                        }
                        ErrorKind::Disconnected | ErrorKind::Timeout | ErrorKind::Protocol
                            if supported && capabilities.bmc_reset =>
                        {
                            run.offer(NextStep::ResetBmc);
                        }
                        _ => {}
                    }
                    run.fail(stage, &e);
                }
                Check::NotChecked => run.skip(stage, NotRun::NotChecked),
            }
        }
        run.finish(None, found)
    }
}
