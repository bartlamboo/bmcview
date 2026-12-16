//! The window's request path without a window (module `ui::headless`).
//!
//! The command line must not have a second way to talk to a BMC. This module
//! therefore owns no driver call at all: it hands every request to the same
//! `Shared::execute` the window uses (probe, certificate pin, credential,
//! lockout guard, the one call, the audit line) and turns the messages the
//! window would draw into plain values. It lives below `ui` so that it can
//! see that path; nothing here is used by the window itself.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, mpsc};

use bmcview_core::audit::{self, AuditLog};
use bmcview_core::config::{Bmc, Config};
use bmcview_core::credentials::{NoPrompt, Resolver};
use bmcview_core::guard::{Blocked, Clock};
use bmcview_driver_api::{
    BootState, BootTarget, Console, Error, ErrorKind, Health, Indicator, LogPage, Media,
    PowerAction, Publisher, SystemInfo,
};

use super::Deps;
use super::work::{Done, Failure, Msg, Op, Shared, Update};

/// What a verb asks of one BMC.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Request {
    /// Everything the management view reads when it opens.
    Info,
    /// One page of the event log; `None` = the newest.
    Log(Option<String>),
    Power(PowerAction),
    BootOnce(BootTarget),
    Led(bool),
    Console,
    Mount {
        image: PathBuf,
        bind: SocketAddr,
    },
}

impl Request {
    fn op(self) -> Op {
        match self {
            Request::Info => Op::Refresh,
            Request::Log(cursor) => Op::Log(cursor),
            Request::Power(action) => Op::Power(action),
            Request::BootOnce(target) => Op::BootOnce(target),
            Request::Led(on) => Op::Indicator(on),
            Request::Console => Op::Connect,
            Request::Mount { image, bind } => Op::Mount { image, bind },
        }
    }
}

/// What came back.
pub(crate) enum Reply {
    Info(Box<SystemInfo>),
    Health(Health),
    Boot(BootState),
    Indicator(Indicator),
    Log(LogPage),
    /// One read of several failed; the others are still there.
    PartFailed(Error),
    /// The action was accepted; the state read back afterwards, when the
    /// BMC can be read.
    PowerDone(Option<Box<Result<SystemInfo, Error>>>),
    BootDone(Result<BootState, Error>),
    LedDone(Result<Indicator, Error>),
    Console(Console),
    Mounted {
        media: Media,
        addr: SocketAddr,
        server: Arc<dyn Publisher>,
    },
}

/// Why a request did not happen or did not work.
#[derive(Debug)]
pub(crate) enum Refusal {
    /// The certificate is new or has changed. Only a person looking at the
    /// fingerprint can decide that; a command never does.
    Trust {
        endpoint: String,
    },
    /// The lockout guard refused the login: nothing was sent.
    Blocked(Blocked),
    Error(Error),
}

impl Refusal {
    pub fn kind(&self) -> ErrorKind {
        match self {
            Refusal::Trust { .. } => ErrorKind::Certificate,
            Refusal::Blocked(Blocked::CredentialStopped { kind, .. }) => *kind,
            Refusal::Blocked(Blocked::Countdown { .. }) => ErrorKind::LockedOut,
            Refusal::Error(e) => e.kind,
        }
    }
}

#[derive(Default)]
pub(crate) struct Outcome {
    pub replies: Vec<Reply>,
    pub refusal: Option<Refusal>,
}

struct Inbox {
    rx: mpsc::Receiver<Msg>,
    /// Messages of other BMCs, when several requests are under way.
    waiting: Vec<Msg>,
}

pub(crate) struct Engine {
    shared: Arc<Shared>,
    inbox: Mutex<Inbox>,
    pub config: Config,
}

fn bmc_of(msg: &Msg) -> &str {
    match msg {
        Msg::Cert { bmc_id, .. }
        | Msg::Detected { bmc_id, .. }
        | Msg::Console { bmc_id, .. }
        | Msg::Mounted { bmc_id, .. }
        | Msg::Manage { bmc_id, .. }
        | Msg::Pasted { bmc_id, .. }
        | Msg::Finished { bmc_id, .. } => bmc_id,
        Msg::Failed { bmc, .. } | Msg::Ejected { bmc, .. } => &bmc.id,
    }
}

impl Engine {
    /// The same parts the window is built from. An unreadable config file is
    /// an error here: a command has nobody to show a warning to and must not
    /// act on an empty list as if that were the user's.
    pub fn new(deps: &Deps, clock: Arc<dyn Clock>) -> Result<Self, String> {
        let config = Config::load(&deps.paths.config_file()).map_err(|e| e.to_string())?;
        let (tx, rx) = mpsc::channel();
        let resolver = Arc::new(Resolver::new(deps.secrets.clone(), Arc::new(NoPrompt)));
        let shared = Arc::new(Shared::new(
            deps.registry.clone(),
            deps.pins.clone(),
            resolver,
            AuditLog::new(&deps.paths.audit_file()),
            clock,
            tx,
            Arc::new(super::net::Net::new(
                deps.secrets.clone(),
                deps.pins.clone(),
            )),
        ));
        Ok(Self {
            shared,
            inbox: Mutex::new(Inbox {
                rx,
                waiting: Vec::new(),
            }),
            config,
        })
    }

    pub fn audit(&self, event: audit::Event) {
        self.shared.audit(event);
    }

    /// Ends a console the way the window does when its window is closed,
    /// with the same audit line. No key was pressed here, so there is none
    /// to release.
    pub async fn leave(&self, bmc: &Bmc, console: Console) -> bool {
        let clean = console.leave().await;
        let event = audit::Event::of(audit::Open::Leave, Some(bmc));
        self.shared.audit(if clean {
            event.ok()
        } else {
            event.failed_with(
                ErrorKind::Timeout,
                "the BMC did not confirm that the session ended",
            )
        });
        clean
    }

    /// Takes an image out again the way the window's "Eject" does.
    pub async fn eject(
        &self,
        bmc: &Bmc,
        media: Media,
        server: Arc<dyn Publisher>,
    ) -> Result<(), Error> {
        let result = media.eject().await;
        drop(server);
        self.shared
            .audit(audit::Event::of(audit::Open::Eject, Some(bmc)).result(&result));
        result
    }

    /// Runs one request the way the window does and collects what the
    /// window would have been told.
    pub async fn run(&self, bmc: &Bmc, request: Request) -> Outcome {
        self.shared.execute(&self.config, bmc, request.op()).await;
        // `execute` has sent everything by the time it returns.
        let mine: Vec<Msg> = {
            let mut inbox = self.inbox.lock().unwrap_or_else(|e| e.into_inner());
            while let Ok(msg) = inbox.rx.try_recv() {
                inbox.waiting.push(msg);
            }
            let (mine, others) = std::mem::take(&mut inbox.waiting)
                .into_iter()
                .partition(|m| bmc_of(m) == bmc.id);
            inbox.waiting = others;
            mine
        };
        let mut out = Outcome::default();
        for msg in mine {
            match msg {
                Msg::Failed { failure, .. } => {
                    out.refusal = Some(match failure {
                        Failure::Trust { endpoint, .. } => Refusal::Trust { endpoint },
                        Failure::Blocked(b) => Refusal::Blocked(b),
                        Failure::Error(e) => Refusal::Error(e),
                        // Nobody is there to decide about a jump host's key.
                        failure @ Failure::HostKey { .. } => Refusal::Error(failure.to_error()),
                    });
                }
                Msg::Console { console, .. } => out.replies.push(Reply::Console(console)),
                Msg::Mounted {
                    media,
                    addr,
                    server,
                    ..
                } => out.replies.push(Reply::Mounted {
                    media,
                    addr,
                    server,
                }),
                Msg::Manage { update, .. } => out.replies.extend(match update {
                    Update::Info(info) => Some(Reply::Info(info)),
                    Update::Health(h) => Some(Reply::Health(h)),
                    Update::Boot(b) => Some(Reply::Boot(b)),
                    Update::Indicator(i) => Some(Reply::Indicator(i)),
                    Update::Log { page, .. } => Some(Reply::Log(page)),
                    Update::PartFailed(_, e) => Some(Reply::PartFailed(e)),
                    Update::Done(Done::Power { read, .. }) => Some(Reply::PowerDone(read)),
                    Update::Done(Done::Boot { read, .. }) => Some(Reply::BootDone(read)),
                    Update::Done(Done::Indicator { read, .. }) => Some(Reply::LedDone(read)),
                    // Sessions and BMC restart have no command.
                    Update::Sessions(_)
                    | Update::Reset(_)
                    | Update::Done(Done::SessionEnded { .. })
                    | Update::Done(Done::BmcReset(_)) => None,
                }),
                // The window saves a newly detected type into the entry. A
                // command leaves the config file alone.
                Msg::Detected { .. }
                | Msg::Cert { .. }
                | Msg::Ejected { .. }
                | Msg::Pasted { .. }
                | Msg::Finished { .. } => {}
            }
        }
        out
    }
}
