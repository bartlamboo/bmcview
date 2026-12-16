//! Everything that talks to a BMC, off the UI thread.
//!
//! One rule holds for every request: probe through the registry, take the
//! credential from the resolver, ask the lockout guard for a permit, make the
//! one call, report its result to the guard. Nothing here retries.

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use bmcview_core::audit::{self, AuditLog, Open};
use bmcview_core::config::{Bmc, Config, ProxyDef};
use bmcview_core::credentials::Resolver;
use bmcview_core::guard::{AuthGuard, Blocked, Clock};
use bmcview_core::jump::HostKeyVerdict;
use bmcview_core::tofu::{self, Checked, PinStore, TofuError, Verdict};
use bmcview_driver_api::{
    BmcReset, BmcResetOptions, BootState, BootTarget, Console, Credentials, Driver, Error,
    ErrorKind, Health, Indicator, LogPage, Media, MediaRequest, PowerAction, Proxy, Publisher,
    Registry, SessionInfo, SystemInfo, Target,
};
use bmcview_kit::isoserver::IsoServer;

/// How long the certificate look may take.
const CERT_TIMEOUT: Duration = Duration::from_secs(10);

/// What the user asked for. Kept so that it can run again after the
/// certificate was trusted.
#[derive(Clone, Debug, PartialEq)]
pub(super) enum Op {
    Connect,
    Mount { image: PathBuf, bind: SocketAddr },
    Refresh,
    Power(PowerAction),
    BootOnce(BootTarget),
    Indicator(bool),
    Log(Option<String>),
    Sessions,
    EndSession(String),
    ResetOptions,
    ResetBmc(BmcReset, bool),
}

impl Op {
    /// Does the management view wait for this?
    pub fn is_management(&self) -> bool {
        !matches!(self, Op::Connect | Op::Mount { .. })
    }
}

/// Why a request did not happen or did not work.
#[derive(Debug)]
pub(super) enum Failure {
    /// The certificate is new or has changed: the user decides first.
    Trust {
        endpoint: String,
        checked: Checked,
    },
    /// The lockout guard refused the login.
    Blocked(Blocked),
    /// The key of the SSH jump host on the way is new or has changed: the
    /// user decides first. Nothing has logged in there.
    HostKey {
        proxy: Box<ProxyDef>,
        verdict: Box<HostKeyVerdict>,
    },
    Error(Error),
}

impl Failure {
    /// For the audit log.
    pub fn to_error(&self) -> Error {
        match self {
            Failure::Trust { .. } => {
                Error::new(ErrorKind::Certificate, "certificate not trusted yet")
            }
            Failure::Blocked(b) => Error::new(
                match b {
                    Blocked::CredentialStopped { kind, .. } => *kind,
                    Blocked::Countdown { .. } => ErrorKind::LockedOut,
                },
                format!("not attempted: {b}"),
            ),
            Failure::HostKey { proxy, .. } => Error::new(
                ErrorKind::Certificate,
                super::net::host_key_detail(&proxy.name),
            ),
            Failure::Error(e) => e.clone(),
        }
    }
}

/// One part of the management view.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Part {
    Info,
    Health,
    Boot,
    Indicator,
    Log,
    Sessions,
    Reset,
}

/// The state read back after an action.
#[derive(Debug)]
pub(super) enum Done {
    Power {
        action: PowerAction,
        read: Option<Box<Result<SystemInfo, Error>>>,
    },
    Boot {
        wanted: BootTarget,
        read: Result<BootState, Error>,
    },
    Indicator {
        wanted: bool,
        read: Result<Indicator, Error>,
    },
    SessionEnded {
        id: String,
        read: Result<Vec<SessionInfo>, Error>,
    },
    BmcReset(BmcReset),
}

#[derive(Debug)]
pub(super) enum Update {
    Info(Box<SystemInfo>),
    Health(Health),
    Boot(BootState),
    Indicator(Indicator),
    Log { page: LogPage, append: bool },
    Sessions(Vec<SessionInfo>),
    Reset(BmcResetOptions),
    PartFailed(Part, Error),
    Done(Done),
}

pub(super) enum Msg {
    Cert {
        bmc_id: String,
        endpoint: String,
        result: Result<Checked, String>,
    },
    /// The probe found another driver than the entry named.
    Detected {
        bmc_id: String,
        driver: String,
    },
    Failed {
        bmc: Bmc,
        op: Op,
        failure: Failure,
    },
    Console {
        bmc_id: String,
        console: Console,
    },
    Mounted {
        bmc_id: String,
        media: Media,
        addr: SocketAddr,
        server: Arc<dyn Publisher>,
    },
    Ejected {
        bmc: Bmc,
        result: Result<(), Error>,
    },
    Manage {
        bmc_id: String,
        update: Update,
    },
    /// Typing a pasted text has ended.
    Pasted {
        bmc_id: String,
        typed: usize,
        total: usize,
        error: Option<Error>,
    },
    /// The task of `op` has ended, whatever it sent before.
    Finished {
        bmc_id: String,
        op: Op,
    },
}

#[derive(Clone)]
struct Probed {
    endpoint: String,
    driver: String,
    variant: Option<String>,
}

/// What one request gets to work with.
pub(super) struct Ready {
    pub driver: Arc<dyn Driver>,
    pub target: Target,
    pub creds: Credentials,
    pub variant: Option<String>,
}

struct Prepared {
    driver: Arc<dyn Driver>,
    target: Target,
    variant: Option<String>,
    route: tofu::Route,
    endpoint: String,
    port: u16,
    /// Other ports of the BMC that refused a certificate.
    refused: tofu::Refused,
}

/// The parts of the application that tasks use.
pub(super) struct Shared {
    pub registry: Registry,
    pub pins: Arc<PinStore>,
    /// Proxies, jump hosts, authorities and what is handed to other programs.
    pub net: Arc<super::net::Net>,
    pub guard: Arc<AuthGuard>,
    pub resolver: Arc<Resolver>,
    /// Fetches what an entry of a remote source needs before a request.
    pub lender: super::remote::Lender,
    /// Where drivers write down the sessions they open; set once by the
    /// window. Every target built here carries it.
    pub ledger: std::sync::OnceLock<Arc<dyn bmcview_driver_api::SessionLedger>>,
    audit: Arc<AuditLog>,
    tx: mpsc::Sender<Msg>,
    ctx: Mutex<Option<eframe::egui::Context>>,
    /// What the probe found, per BMC id, for this run. The variant has no
    /// place in the saved entry; the driver id is saved.
    probes: Mutex<HashMap<String, Probed>>,
    /// One request at a time per BMC, so that a refused login is known to
    /// the guard before the next request asks for a permit.
    turns: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn tofu_error(e: &TofuError) -> Error {
    let kind = match e {
        TofuError::Connect { .. } => ErrorKind::Unreachable,
        TofuError::Timeout { .. } => ErrorKind::Timeout,
        TofuError::Tls { .. } => ErrorKind::Protocol,
        TofuError::NoCommonEncryption { .. } => ErrorKind::Unsupported,
        // The proxy said what went wrong; a file of authorities that cannot
        // be read is a matter of this machine.
        TofuError::Proxy { kind, .. } => *kind,
        TofuError::CaBundle { .. } => ErrorKind::Local,
        _ => ErrorKind::Local,
    };
    Error::new(kind, e.to_string())
}

/// After these, asking the same BMC for the next thing is pointless.
fn stops_everything(kind: ErrorKind) -> bool {
    kind.is_auth_failure()
        || matches!(
            kind,
            ErrorKind::Unreachable | ErrorKind::Timeout | ErrorKind::Certificate
        )
}

impl Shared {
    pub fn new(
        registry: Registry,
        pins: Arc<PinStore>,
        resolver: Arc<Resolver>,
        audit: AuditLog,
        clock: Arc<dyn Clock>,
        tx: mpsc::Sender<Msg>,
        net: Arc<super::net::Net>,
    ) -> Self {
        Self {
            registry,
            pins,
            net,
            guard: Arc::new(AuthGuard::with_clock(clock)),
            resolver,
            lender: super::remote::Lender::default(),
            ledger: std::sync::OnceLock::new(),
            audit: Arc::new(audit),
            tx,
            ctx: Mutex::new(None),
            probes: Mutex::new(HashMap::new()),
            turns: Mutex::new(HashMap::new()),
        }
    }

    /// The one audit log of the application, for code that writes its own
    /// lines (the scanner).
    pub fn audit_log(&self) -> Arc<AuditLog> {
        self.audit.clone()
    }

    pub fn audit(&self, event: audit::Event) {
        if let Err(e) = self.audit.append(event) {
            tracing::error!(error = %e, "writing the audit log failed");
        }
    }

    /// The port of an entry: its own, else the default of its driver.
    pub fn port_of(&self, bmc: &Bmc) -> u16 {
        bmc.port
            .or_else(|| {
                self.registry
                    .get(&bmc.driver)
                    .map(|d| d.descriptor().default_port)
            })
            .unwrap_or(443)
    }

    pub fn forget_probe(&self, bmc_id: &str) {
        lock(&self.probes).remove(bmc_id);
    }

    /// The window to wake when a message is waiting.
    pub fn set_context(&self, ctx: &eframe::egui::Context) {
        let mut slot = lock(&self.ctx);
        if slot.is_none() {
            *slot = Some(ctx.clone());
        }
    }

    pub fn send(&self, msg: Msg) {
        let _ = self.tx.send(msg);
        if let Some(ctx) = lock(&self.ctx).as_ref() {
            ctx.request_repaint();
        }
    }

    /// The proxy a BMC is reached through, as its entry, its tags, its site
    /// or the default say (`bmcview_core::proxies`); a jump host is set up
    /// on the way.
    pub(super) async fn proxy(
        self: &Arc<Self>,
        config: &Config,
        bmc: &Bmc,
    ) -> Result<Option<Proxy>, Error> {
        match self.net.routed(config, bmc).await {
            Ok(routed) => Ok(routed.route.proxy),
            Err(failure) => Err(failure.to_error()),
        }
    }

    /// Looks at the certificate; `Err` when the user has to decide about it.
    /// A certificate that one of the user's authorities vouches for needs
    /// no decision and gets no pin.
    async fn certificate(
        &self,
        bmc: &Bmc,
        port: u16,
        endpoint: &str,
        route: &tofu::Route,
        accept_first: bool,
    ) -> Result<(), Failure> {
        let checked = tofu::check_route(self.pins.clone(), &bmc.host, port, route, CERT_TIMEOUT)
            .await
            .map_err(|e| Failure::Error(tofu_error(&e)))?;
        if checked.trusted_by_ca {
            self.net.vouch(endpoint);
            return Ok(());
        }
        match &checked.verdict {
            Verdict::Trusted { .. } => Ok(()),
            // The setting covers a first certificate only. One that differs
            // from the pinned one is the case pinning exists for.
            Verdict::NewCertificate { fingerprint } if accept_first => {
                self.pins
                    .trust(endpoint, fingerprint)
                    .map_err(|e| Failure::Error(tofu_error(&e)))?;
                tracing::info!(bmc = %bmc.id, %endpoint, %fingerprint, "first certificate trusted without asking, as the setting says");
                Ok(())
            }
            _ => Err(Failure::Trust {
                endpoint: endpoint.to_owned(),
                checked,
            }),
        }
    }

    /// Finds the driver of a BMC: the one the probe recognises, else the one
    /// the entry names.
    async fn prepare(self: &Arc<Self>, config: &Config, bmc: &Bmc) -> Result<Prepared, Failure> {
        let prepared = self.prepare_unexplained(config, bmc).await;
        prepared.map_err(|f| self.explained(bmc, f))
    }

    /// A connection that the entry's server was to make and refused fails
    /// in the driver as "the proxy said no"; the server's reason is the
    /// one to show.
    fn explained(&self, bmc: &Bmc, failure: Failure) -> Failure {
        match failure {
            Failure::Error(e) => Failure::Error(self.net.relays.refusal(&bmc.id).unwrap_or(e)),
            other => other,
        }
    }

    async fn prepare_unexplained(
        self: &Arc<Self>,
        config: &Config,
        bmc: &Bmc,
    ) -> Result<Prepared, Failure> {
        let port = self.port_of(bmc);
        let endpoint = tofu::endpoint(&bmc.host, port);
        let route = self.net.routed(config, bmc).await?.route;
        // A first connection: show the certificate before anything is sent,
        // on the same way the driver will take. Once an authority vouched
        // for it in this run, the driver checks the chain by itself.
        let accept = config.settings.accept_first_certificate;
        if self.pins.get(&endpoint).is_none() && !self.net.is_vouched(&endpoint, &route) {
            self.certificate(bmc, port, &endpoint, &route, accept)
                .await?;
        }
        let trust = self.net.trust_bmc(&route, port, accept);
        let refused = trust.refused.clone();
        let target = Target::new(bmc.host.clone(), port, trust)
            .with_proxy(route.proxy.clone())
            .with_sessions(self.ledger.get().cloned());
        let prepared = |driver: Arc<dyn Driver>, variant: Option<String>| Prepared {
            driver,
            target: target.clone(),
            variant,
            route: route.clone(),
            endpoint: endpoint.clone(),
            port,
            refused: refused.clone(),
        };

        let known = lock(&self.probes)
            .get(&bmc.id)
            .filter(|p| p.endpoint == endpoint)
            .cloned();
        if let Some(p) = known
            && let Some(driver) = self.registry.get(&p.driver)
        {
            return Ok(prepared(driver.clone(), p.variant));
        }

        let configured = self.registry.get(&bmc.driver).cloned();
        let mut order: Vec<Arc<dyn Driver>> = configured.iter().cloned().collect();
        order.extend(
            self.registry
                .iter()
                .filter(|d| d.descriptor().id != bmc.driver)
                .cloned(),
        );
        let mut found = None;
        let mut first_error = None;
        for driver in order {
            match driver.probe(&target).await {
                Ok(Some(probe)) => {
                    found = Some((driver, probe));
                    break;
                }
                Ok(None) => {}
                Err(e) if e.kind == ErrorKind::Certificate => {
                    self.certificate(bmc, port, &endpoint, &route, false)
                        .await?;
                    return Err(Failure::Error(e));
                }
                Err(e) if stops_everything(e.kind) => return Err(Failure::Error(e)),
                Err(e) => {
                    tracing::debug!(driver = driver.descriptor().id, error = %e, "probe failed");
                    first_error.get_or_insert(e);
                }
            }
        }
        let (driver, variant) = match (found, configured) {
            (Some((driver, probe)), _) => (driver, Some(probe.variant)),
            // Nobody recognised it: the entry's own choice stands.
            (None, Some(driver)) => (driver, None),
            (None, None) => {
                return Err(Failure::Error(first_error.unwrap_or_else(|| {
                    Error::new(
                        ErrorKind::Unsupported,
                        "no installed driver recognises this BMC",
                    )
                })));
            }
        };
        let id = driver.descriptor().id;
        tracing::info!(bmc = %bmc.id, driver = id, variant = ?variant, "BMC type detected");
        lock(&self.probes).insert(
            bmc.id.clone(),
            Probed {
                endpoint: endpoint.clone(),
                driver: id.to_owned(),
                variant: variant.clone(),
            },
        );
        if id != bmc.driver {
            self.send(Msg::Detected {
                bmc_id: bmc.id.clone(),
                driver: id.to_owned(),
            });
        }
        Ok(prepared(driver, variant))
    }

    fn turn(&self, bmc_id: &str) -> Arc<tokio::sync::Mutex<()>> {
        lock(&self.turns)
            .entry(bmc_id.to_owned())
            .or_default()
            .clone()
    }

    /// The variant the probe of this run found for a BMC, if it ran.
    pub fn probed_variant(&self, bmc_id: &str) -> Option<String> {
        lock(&self.probes)
            .get(bmc_id)
            .and_then(|p| p.variant.clone())
    }

    /// Driver, target and credential of a BMC without asking the guard and
    /// without a request that logs in: for callers that bring their own
    /// permit (the job runner) or only need to know what the BMC is.
    pub async fn ready(self: &Arc<Self>, config: &Config, bmc: &Bmc) -> Result<Ready, Failure> {
        let _hold = self.lender.hold(bmc);
        let bmc = &self
            .lender
            .ensure(self, bmc)
            .await
            .map_err(Failure::Error)?;
        let prepared = self.prepare(config, bmc).await?;
        let this = self.clone();
        let (config, entry) = (config.clone(), bmc.clone());
        let resolved = tokio::task::spawn_blocking(move || this.resolver.resolve(&config, &entry))
            .await
            .map_err(|e| Failure::Error(Error::new(ErrorKind::Local, e.to_string())))?
            .map_err(|e| Failure::Error(e.to_error()))?;
        Ok(Ready {
            driver: prepared.driver,
            target: prepared.target,
            creds: resolved.credentials(),
            variant: prepared.variant,
        })
    }

    /// One request that logs in: at most one login attempt, guarded.
    pub async fn login<T, F, Fut>(
        self: &Arc<Self>,
        config: &Config,
        bmc: &Bmc,
        call: F,
    ) -> Result<T, Failure>
    where
        F: FnOnce(Ready) -> Fut,
        Fut: Future<Output = Result<T, Error>>,
    {
        let turn = self.turn(&bmc.id);
        let _turn = turn.lock().await;
        let _hold = self.lender.hold(bmc);
        let bmc = &self
            .lender
            .ensure(self, bmc)
            .await
            .map_err(Failure::Error)?;
        let prepared = self.prepare(config, bmc).await?;
        let resolved = {
            let this = self.clone();
            let config = config.clone();
            let bmc = bmc.clone();
            tokio::task::spawn_blocking(move || this.resolver.resolve(&config, &bmc))
                .await
                .map_err(|e| Failure::Error(Error::new(ErrorKind::Local, e.to_string())))?
                .map_err(|e| Failure::Error(e.to_error()))?
        };
        let permit = self
            .guard
            .permit_bmc(&resolved.guard_key, &bmc.id)
            .map_err(Failure::Blocked)?;
        let result = call(Ready {
            driver: prepared.driver,
            target: prepared.target,
            creds: resolved.credentials(),
            variant: prepared.variant,
        })
        .await;
        self.guard.report_bmc(permit.key(), &bmc.id, &result, None);
        match result {
            Ok(value) => Ok(value),
            Err(e) if e.kind == ErrorKind::Certificate => {
                // Show which certificate it is now, so the user can decide.
                self.certificate(
                    bmc,
                    prepared.port,
                    &prepared.endpoint,
                    &prepared.route,
                    false,
                )
                .await?;
                // Or it was another port of this BMC, a console port with a
                // certificate of its own: the question is about that port.
                for port in prepared.refused.take() {
                    let endpoint = tofu::endpoint(&bmc.host, port);
                    self.certificate(bmc, port, &endpoint, &prepared.route, false)
                        .await?;
                }
                Err(Failure::Error(e))
            }
            Err(e) => Err(self.explained(bmc, Failure::Error(e))),
        }
    }

    /// Runs `op` and reports with messages. Never retries.
    pub async fn execute(self: &Arc<Self>, config: &Config, bmc: &Bmc, op: Op) {
        if let Err(failure) = self.run(config, bmc, &op).await {
            self.send(Msg::Failed {
                bmc: bmc.clone(),
                op: op.clone(),
                failure,
            });
        }
        self.send(Msg::Finished {
            bmc_id: bmc.id.clone(),
            op,
        });
    }

    fn update(&self, bmc: &Bmc, update: Update) {
        self.send(Msg::Manage {
            bmc_id: bmc.id.clone(),
            update,
        });
    }

    /// Writes the audit line of an action and hands its result on.
    fn record<T>(
        &self,
        event: audit::EventBuilder,
        result: Result<T, Failure>,
    ) -> Result<T, Failure> {
        let outcome = match &result {
            Ok(_) => Ok(()),
            Err(f) => Err(f.to_error()),
        };
        self.audit(event.result(&outcome));
        result
    }

    /// A read for the management view: a failure that does not make further
    /// requests pointless is shown in its part of the view.
    fn part<T>(
        &self,
        bmc: &Bmc,
        part: Part,
        result: Result<T, Failure>,
        show: impl FnOnce(T) -> Update,
    ) -> Result<(), Failure> {
        match result {
            Ok(value) => self.update(bmc, show(value)),
            Err(Failure::Error(e)) if !stops_everything(e.kind) => {
                self.update(bmc, Update::PartFailed(part, e));
            }
            Err(f) => return Err(f),
        }
        Ok(())
    }

    /// What was read back, as something to show.
    fn read_back<T>(result: Result<T, Failure>) -> Result<T, Error> {
        result.map_err(|f| f.to_error())
    }

    async fn run(self: &Arc<Self>, config: &Config, bmc: &Bmc, op: &Op) -> Result<(), Failure> {
        match op.clone() {
            Op::Connect => {
                let result = self
                    .login(config, bmc, |r| async move {
                        r.driver
                            .open_console(&r.target, &r.creds, r.variant.as_deref())
                            .await
                    })
                    .await;
                let console = self.record(audit::Event::of(Open::Connect, Some(bmc)), result)?;
                self.send(Msg::Console {
                    bmc_id: bmc.id.clone(),
                    console,
                });
            }
            Op::Mount { image, bind } => {
                let name = image
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let event = audit::Event::of(Open::Mount, Some(bmc)).param("image", name);
                let server = match IsoServer::start(bind, None).await {
                    Ok(server) => server,
                    Err(e) => return self.record(event, Err(Failure::Error(e))),
                };
                let addr = server.local_addr();
                let server = Arc::new(server);
                // Behind an SSH jump host the BMC cannot reach this machine:
                // the jump host listens for it and hands the image on.
                let server: Arc<dyn Publisher> = match self.net.routed(config, bmc).await {
                    Ok(super::net::Routed {
                        jump: Some(jump), ..
                    }) => {
                        let password = jump.password.as_ref().map(|p| p.expose());
                        let advertise = jump.def.advertise_host.as_deref();
                        match self
                            .net
                            .jumps
                            .publisher(&jump.def, password, server, advertise)
                            .await
                        {
                            Ok(publisher) => Arc::new(publisher),
                            Err(e) => return self.record(event, Err(Failure::Error(e))),
                        }
                    }
                    Ok(super::net::Routed {
                        relayed: Some(source),
                        ..
                    }) => Arc::new(super::net::NotFromHere(source)),
                    Ok(_) => server,
                    Err(failure) => return self.record(event, Err(failure)),
                };
                let request = MediaRequest::Local {
                    image,
                    publisher: server.clone(),
                };
                let result = self
                    .login(config, bmc, |r| async move {
                        r.driver
                            .mount_iso(&r.target, &r.creds, r.variant.as_deref(), request)
                            .await
                    })
                    .await;
                let media = self.record(event, result)?;
                self.send(Msg::Mounted {
                    bmc_id: bmc.id.clone(),
                    media,
                    addr,
                    server,
                });
            }
            Op::Refresh => {
                let caps = self
                    .prepare(config, bmc)
                    .await?
                    .driver
                    .descriptor()
                    .capabilities;
                if caps.system_info {
                    let r = self
                        .login(config, bmc, |r| async move {
                            r.driver.system_info(&r.target, &r.creds).await
                        })
                        .await;
                    self.part(bmc, Part::Info, r, |info| Update::Info(Box::new(info)))?;
                }
                if caps.health {
                    let r = self
                        .login(config, bmc, |r| async move {
                            r.driver.health(&r.target, &r.creds).await
                        })
                        .await;
                    self.part(bmc, Part::Health, r, Update::Health)?;
                }
                if caps.boot_override {
                    let r = self
                        .login(config, bmc, |r| async move {
                            r.driver.boot_state(&r.target, &r.creds).await
                        })
                        .await;
                    self.part(bmc, Part::Boot, r, Update::Boot)?;
                }
                if caps.indicator {
                    let r = self
                        .login(config, bmc, |r| async move {
                            r.driver.indicator(&r.target, &r.creds).await
                        })
                        .await;
                    self.part(bmc, Part::Indicator, r, Update::Indicator)?;
                }
            }
            Op::Power(action) => {
                let result = self
                    .login(config, bmc, |r| async move {
                        let info = r.driver.descriptor().capabilities.system_info;
                        r.driver.power(&r.target, &r.creds, action).await?;
                        Ok(info)
                    })
                    .await;
                let event =
                    audit::Event::of(Open::Power, Some(bmc)).param("action", format!("{action:?}"));
                let can_read = self.record(event, result)?;
                let read = if can_read {
                    let r = self
                        .login(config, bmc, |r| async move {
                            r.driver.system_info(&r.target, &r.creds).await
                        })
                        .await;
                    Some(Self::read_back(r))
                } else {
                    None
                };
                let read = read.map(Box::new);
                self.update(bmc, Update::Done(Done::Power { action, read }));
            }
            Op::BootOnce(wanted) => {
                let result = self
                    .login(config, bmc, |r| async move {
                        r.driver.set_boot_once(&r.target, &r.creds, wanted).await
                    })
                    .await;
                let event = audit::Event::of(Open::BootOverride, Some(bmc))
                    .param("target", format!("{wanted:?}"));
                self.record(event, result)?;
                let read = self
                    .login(config, bmc, |r| async move {
                        r.driver.boot_state(&r.target, &r.creds).await
                    })
                    .await;
                let read = Self::read_back(read);
                self.update(bmc, Update::Done(Done::Boot { wanted, read }));
            }
            Op::Indicator(wanted) => {
                let result = self
                    .login(config, bmc, |r| async move {
                        r.driver.set_indicator(&r.target, &r.creds, wanted).await
                    })
                    .await;
                let event = audit::Event::of(Open::Indicator, Some(bmc)).param("on", wanted);
                self.record(event, result)?;
                let read = self
                    .login(config, bmc, |r| async move {
                        r.driver.indicator(&r.target, &r.creds).await
                    })
                    .await;
                let read = Self::read_back(read);
                self.update(bmc, Update::Done(Done::Indicator { wanted, read }));
            }
            Op::Log(cursor) => {
                let append = cursor.is_some();
                let r = self
                    .login(config, bmc, |r| async move {
                        r.driver
                            .event_log(&r.target, &r.creds, cursor.as_deref())
                            .await
                    })
                    .await;
                self.part(bmc, Part::Log, r, |page| Update::Log { page, append })?;
            }
            Op::Sessions => {
                let r = self
                    .login(config, bmc, |r| async move {
                        r.driver.sessions(&r.target, &r.creds).await
                    })
                    .await;
                self.part(bmc, Part::Sessions, r, Update::Sessions)?;
            }
            Op::EndSession(id) => {
                let session = id.clone();
                let result = self
                    .login(config, bmc, |r| async move {
                        r.driver.end_session(&r.target, &r.creds, &session).await
                    })
                    .await;
                let event =
                    audit::Event::of(Open::SessionEnd, Some(bmc)).param("session", id.clone());
                self.record(event, result)?;
                let read = self
                    .login(config, bmc, |r| async move {
                        r.driver.sessions(&r.target, &r.creds).await
                    })
                    .await;
                let read = Self::read_back(read);
                self.update(bmc, Update::Done(Done::SessionEnded { id, read }));
            }
            Op::ResetOptions => {
                let r = self
                    .login(config, bmc, |r| async move {
                        r.driver.bmc_reset_options(&r.target, &r.creds).await
                    })
                    .await;
                self.part(bmc, Part::Reset, r, Update::Reset)?;
            }
            Op::ResetBmc(kind, despite_unknown_tasks) => {
                let result = self
                    .login(config, bmc, |r| async move {
                        r.driver
                            .reset_bmc(&r.target, &r.creds, kind, despite_unknown_tasks)
                            .await
                    })
                    .await;
                let event = audit::Event::of(Open::BmcReset, Some(bmc))
                    .param("kind", format!("{kind:?}"))
                    .param("despite_unknown_tasks", despite_unknown_tasks);
                self.record(event, result)?;
                // The BMC is restarting: there is nothing to read back now.
                self.update(bmc, Update::Done(Done::BmcReset(kind)));
            }
        }
        Ok(())
    }
}
