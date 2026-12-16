//! Remote inventory sources in the window: servers that list BMCs and hand
//! out the address and login of one of them when the user connects.
//!
//! What is kept and where:
//! - the server (name, address, user name, proxy for its BMCs) is in the
//!   config; its password is in the keychain;
//! - what the server hands out after signing in, the list it returned and
//!   every BMC login fetched from it are in memory only;
//! - a BMC login is fetched when the user connects (one request, one audit
//!   line), lent to the credential resolver for as long as something is open
//!   on that BMC, and taken back afterwards.
//!
//! Nothing here signs in by itself: when the server stops accepting the
//! session, the source says so and waits for the user.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use bmcview_core::audit::{self, Open};
use bmcview_core::catalog::Catalog;
use bmcview_core::config::Bmc;
use bmcview_core::remote::{
    self, Access, Connector, Context, Reach, RemoteDef, RemoteHost, Session, remote_entry,
};
use bmcview_core::secrets::Secret;
use bmcview_core::tofu::{self, CaBundle, Checked, Verdict};
use bmcview_driver_api::{Error, ErrorKind};
use bmcview_kit::browser_window::{self, Answer, Launch};
use eframe::egui::{self, RichText};

use super::MainUi;
use super::console::Show;
use super::work::{Failure, Msg, Op};
use crate::i18n::{self, tr, tr_args};

/// A login that was fetched and never used (the connection stopped at a
/// question the user did not answer) is dropped after this long.
const UNUSED_FOR: Duration = Duration::from_secs(300);

/// A login fetched for a job or a flow stays this long after a request on
/// its BMC ended, so that the steps of one piece of work share one fetch.
const KEPT_FOR: Duration = Duration::from_secs(20);

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Where a source stands.
#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    SignedOut,
    /// Checking the certificate, signing in or reading the first list.
    Working,
    SignedIn,
    /// The server no longer accepts the session. Only the user signs in
    /// again.
    Expired,
}

#[derive(Default)]
struct Source {
    state: Option<State>,
    session: Option<Arc<dyn Session>>,
    hosts: Vec<RemoteHost>,
    /// The list is older than the last attempt to read it.
    stale: bool,
    refreshing: bool,
    error: Option<String>,
}

impl Source {
    fn state(&self) -> State {
        self.state.unwrap_or(State::SignedOut)
    }
}

enum Told {
    /// The certificate needs the user's decision; nothing was requested.
    Ask { name: String, checked: Checked },
    Signed {
        name: String,
        result: Result<Arc<dyn Session>, Error>,
    },
    Listed {
        name: String,
        result: Result<Vec<RemoteHost>, Error>,
    },
    Access {
        bmc: Box<Bmc>,
        source: String,
        result: Result<Access, Error>,
        /// The login is with the resolver already (see [`Lender`]).
        lent: bool,
    },
}

#[derive(Clone)]
struct Tell {
    tx: mpsc::Sender<Told>,
    ctx: Arc<Mutex<Option<egui::Context>>>,
}

impl Tell {
    fn send(&self, told: Told) {
        let _ = self.tx.send(told);
        if let Some(ctx) = lock(&self.ctx).as_ref() {
            ctx.request_repaint();
        }
    }
}

/// One entry of a source as a task needs it to ask for its login.
struct Page {
    def: RemoteDef,
    host: RemoteHost,
    /// `None` = the source is not signed in.
    session: Option<Arc<dyn Session>>,
}

/// Where a fetched login leads, for the requests that follow.
#[derive(Clone)]
struct Place {
    address: String,
    driver: Option<String>,
}

/// Gets an entry of a remote source ready for a request that does not go
/// through the window's own queue (a job, a flow, a mount from an address):
/// when no login is held for it, it is fetched the same way, with the same
/// audit line, and the window is told so that it takes it back afterwards.
#[derive(Default)]
pub(super) struct Lender {
    book: Mutex<HashMap<String, Page>>,
    places: Mutex<HashMap<String, Place>>,
    turns: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    tell: Mutex<Option<Tell>>,
    uses: Mutex<HashMap<String, Use>>,
    /// `None` = [`KEPT_FOR`].
    kept_for: Mutex<Option<Duration>>,
}

/// The requests on one entry that asked the [`Lender`].
#[derive(Default)]
struct Use {
    active: usize,
    ended: Option<Instant>,
    /// The login held now was fetched by the lender, for a request the
    /// window does not see.
    own: bool,
}

/// While a request runs on an entry, its login is not taken back.
pub(super) struct Hold<'a> {
    lender: &'a Lender,
    id: String,
}

impl Drop for Hold<'_> {
    fn drop(&mut self) {
        if let Some(u) = lock(&self.lender.uses).get_mut(&self.id) {
            u.active = u.active.saturating_sub(1);
            u.ended = Some(Instant::now());
        }
    }
}

impl Lender {
    /// To be kept for as long as one request on `bmc` takes; nothing for an
    /// entry of no source.
    pub(super) fn hold(&self, bmc: &Bmc) -> Option<Hold<'_>> {
        if !lock(&self.book).contains_key(&bmc.id) {
            return None;
        }
        lock(&self.uses).entry(bmc.id.clone()).or_default().active += 1;
        Some(Hold {
            lender: self,
            id: bmc.id.clone(),
        })
    }

    /// A request runs on the entry, or one the lender fetched the login for
    /// ended a moment ago and the next step of the same work may follow.
    fn busy(&self, id: &str) -> bool {
        let kept = lock(&self.kept_for).unwrap_or(KEPT_FOR);
        lock(&self.uses).get(id).is_some_and(|u| {
            u.active > 0 || (u.own && u.ended.is_none_or(|at| at.elapsed() < kept))
        })
    }

    fn forget(&self, id: &str) {
        lock(&self.places).remove(id);
        let mut uses = lock(&self.uses);
        if uses.get(id).is_some_and(|u| u.active == 0) {
            uses.remove(id);
        } else if let Some(u) = uses.get_mut(id) {
            u.own = false;
        }
    }

    fn placed(&self, bmc: &Bmc, registry: &bmcview_driver_api::Registry) -> Bmc {
        let mut bmc = bmc.clone();
        if let Some(place) = lock(&self.places).get(&bmc.id) {
            bmc.host = place.address.clone();
            if let Some(driver) = place.driver.as_ref().filter(|d| registry.get(d).is_some()) {
                bmc.driver = driver.clone();
            }
        }
        bmc
    }

    /// The entry with the address and type its source gave, and its login
    /// with the resolver. An entry of no source comes back as it is.
    pub(super) async fn ensure(
        &self,
        shared: &super::work::Shared,
        bmc: &Bmc,
    ) -> Result<Bmc, Error> {
        let (def, host, session) = match lock(&self.book).get(&bmc.id) {
            None => return Ok(bmc.clone()),
            Some(page) => (page.def.clone(), page.host.clone(), page.session.clone()),
        };
        let turn = lock(&self.turns).entry(bmc.id.clone()).or_default().clone();
        let _turn = turn.lock().await;
        if shared.resolver.lent_unused(&bmc.id).is_some() {
            return Ok(self.placed(bmc, &shared.registry));
        }
        let Some(session) = session else {
            return Err(Error::new(
                ErrorKind::Local,
                tr_args("remote.not-signed-in", &[("name", &def.name)]),
            ));
        };
        let result = session.access(&host).await;
        let event = audit::Event::of(Open::CredentialFetch, Some(bmc))
            .param("source", def.name.as_str())
            .param("account", def.username.as_str())
            .param("mac", host.key.as_str());
        shared.audit(match &result {
            Ok(_) => event.ok(),
            Err(e) => event.failed(e),
        });
        if let Ok(access) = &result {
            shared
                .resolver
                .lend(&bmc.id, &access.username, access.secret.clone());
            lock(&self.places).insert(
                bmc.id.clone(),
                Place {
                    address: access.address.clone(),
                    driver: access.driver.clone(),
                },
            );
            lock(&self.uses).entry(bmc.id.clone()).or_default().own = true;
        }
        let answer = match &result {
            Ok(_) => Ok(self.placed(bmc, &shared.registry)),
            Err(e) if e.kind == ErrorKind::AuthFailed => Err(Error::new(
                ErrorKind::Local,
                tr_args("remote.session-ended", &[("name", &def.name)]),
            )),
            Err(e) => Err(e.clone()),
        };
        if let Some(tell) = lock(&self.tell).as_ref() {
            tell.send(Told::Access {
                bmc: Box::new(bmc.clone()),
                source: def.name,
                result,
                lent: true,
            });
        }
        answer
    }
}

/// What was fetched for one BMC, beside the login the resolver holds.
struct Granted {
    address: String,
    driver: Option<String>,
    at: Instant,
    /// The count of started requests when the BMC was last seen idle.
    idle_mark: Option<u64>,
}

/// Requests running on one BMC, and how many were ever started.
#[derive(Default, Clone, Copy)]
struct Load {
    active: usize,
    started: u64,
}

struct Form {
    /// The name of the server being edited; `None` = a new one.
    original: Option<String>,
    name: String,
    kind: String,
    url: String,
    username: String,
    password: String,
    /// Sign in on the server's own page, in a browser window.
    browser: bool,
    proxy: String,
    error: Option<String>,
}

/// Shows a server's sign-in page in a browser window with the given
/// profile directory and returns what the server answered there.
pub type SignInWindow = Arc<
    dyn Fn(
            PathBuf,
            browser_window::Page,
        ) -> Pin<Box<dyn Future<Output = Result<Answer, Error>> + Send>>
        + Send
        + Sync,
>;

/// The real one: a window of the default browser of this computer, or of
/// another installed one when that one cannot be driven.
fn browser_sign_in_window() -> SignInWindow {
    Arc::new(|profile, page| {
        Box::pin(async move {
            // Finding it may ask a helper program of the system.
            let found = tokio::task::spawn_blocking(browser_window::find_browser).await;
            let Some(browser) = found.ok().flatten() else {
                return Err(Error::new(ErrorKind::Unsupported, tr("remote.no-browser")));
            };
            browser_window::sign_in(Launch::new(browser, profile), page).await
        })
    })
}

struct Ask {
    name: String,
    endpoint: String,
    checked: Checked,
}

pub(super) struct RemoteUi {
    connectors: BTreeMap<&'static str, Arc<dyn Connector>>,
    window: SignInWindow,
    tell: Tell,
    rx: mpsc::Receiver<Told>,
    sources: BTreeMap<String, Source>,
    /// Hide what the server calls unreachable.
    reachable_only: bool,
    /// The type of an entry as far as it is known, by entry id.
    drivers: HashMap<String, String>,
    /// Requests waiting for the login of their BMC, by entry id.
    fetching: HashMap<String, Vec<Op>>,
    granted: HashMap<String, Granted>,
    load: Arc<Mutex<HashMap<String, Load>>>,
    /// What the [`Lender`]'s book was last made from.
    book_key: u64,
    /// Sources whose server was seen to relay, by name.
    relaying: std::collections::HashSet<String>,
    form: Option<Form>,
    ask: Option<Ask>,
    remove: Option<String>,
}

impl Default for RemoteUi {
    fn default() -> Self {
        let (tx, rx) = mpsc::channel();
        Self {
            connectors: BTreeMap::new(),
            window: browser_sign_in_window(),
            tell: Tell {
                tx,
                ctx: Arc::default(),
            },
            rx,
            sources: BTreeMap::new(),
            reachable_only: true,
            drivers: HashMap::new(),
            fetching: HashMap::new(),
            granted: HashMap::new(),
            load: Arc::default(),
            book_key: 0,
            relaying: std::collections::HashSet::new(),
            form: None,
            ask: None,
            remove: None,
        }
    }
}

impl RemoteUi {
    fn shown(&self, host: &RemoteHost) -> bool {
        !(self.reachable_only && host.reach == Reach::Unreachable)
    }

    /// The catalog with the entries of every source added: they are listed,
    /// searched and opened like shared entries, and like those they cannot
    /// be edited.
    pub(super) fn over(&self, defs: &[RemoteDef], catalog: &Catalog) -> Catalog {
        let mut all = catalog.clone();
        for def in defs {
            let Some(source) = self.sources.get(&def.name) else {
                continue;
            };
            for host in &source.hosts {
                // Without an address there is nothing to connect to yet.
                if host.address.is_empty() || !self.shown(host) {
                    continue;
                }
                let id = def.entry_id(&host.key);
                let driver = self
                    .drivers
                    .get(&id)
                    .or(host.driver.as_ref())
                    .map(String::as_str)
                    .unwrap_or("");
                all.bmcs.push(remote::entry(def, host, driver));
            }
        }
        all
    }

    fn find(&self, defs: &[RemoteDef], id: &str) -> Option<(RemoteDef, RemoteHost)> {
        if !id.starts_with("remote.") {
            return None;
        }
        defs.iter().find_map(|def| {
            let source = self.sources.get(&def.name)?;
            let host = source.hosts.iter().find(|h| def.entry_id(&h.key) == id)?;
            Some((def.clone(), host.clone()))
        })
    }
}

fn state_text(state: State) -> String {
    match state {
        State::SignedOut => tr("remote.state-out"),
        State::Working => tr("remote.state-working"),
        State::SignedIn => tr("remote.state-in"),
        State::Expired => tr("remote.state-expired"),
    }
}

fn reach_text(host: &RemoteHost) -> String {
    let word = match host.reach {
        Reach::Reachable => tr("remote.reach-yes"),
        Reach::Unreachable => tr("remote.reach-no"),
        Reach::Unknown => tr("remote.reach-unknown"),
    };
    if host.status.is_empty() {
        word
    } else {
        tr_args(
            "remote.reach-with-status",
            &[("reach", &word), ("status", &host.status)],
        )
    }
}

fn field(ui: &mut egui::Ui, label: String, value: &mut String, hint: &str, enabled: bool) {
    let l = ui.label(label);
    ui.add_enabled(
        enabled,
        egui::TextEdit::singleline(value)
            .hint_text(hint)
            .desired_width(380.0),
    )
    .labelled_by(l.id);
}

fn fingerprint_lines(ui: &mut egui::Ui, title: String, fingerprint: &str) {
    ui.add_space(4.0);
    ui.label(RichText::new(title).small().weak());
    let (a, b) = fingerprint.split_at(fingerprint.len().min(48));
    ui.label(RichText::new(a.trim_end_matches(':')).monospace());
    if !b.is_empty() {
        ui.label(RichText::new(b).monospace());
    }
}

/// The authorities the user configured for everything.
fn user_anchors(path: Option<&str>) -> Result<Option<Arc<CaBundle>>, Error> {
    match path {
        None => Ok(None),
        Some(path) => CaBundle::load(Path::new(path))
            .map(|b| Some(Arc::new(b)))
            .map_err(|e| Error::new(ErrorKind::Local, e.to_string())),
    }
}

impl MainUi {
    /// Makes one kind of remote source available. The window itself knows
    /// none.
    pub fn add_remote_connector(&mut self, connector: Arc<dyn Connector>) {
        self.remote.connectors.insert(connector.kind(), connector);
    }

    /// Replaces the browser window a server's sign-in page is shown in
    /// (tests have no browser to show).
    pub fn set_sign_in_window(&mut self, window: SignInWindow) {
        self.remote.window = window;
    }

    /// Is this entry one a remote source listed?
    pub(super) fn is_remote(&self, id: &str) -> bool {
        // A personal copy of such an entry is the user's own from then on.
        id.starts_with("remote.") && self.inv.merged.is_shared(id) && self.config.get(id).is_none()
    }

    /// The type of a remote entry was found out by connecting.
    pub(super) fn remote_detected(&mut self, bmc_id: &str, driver: &str) {
        if self.is_remote(bmc_id)
            && self.remote.drivers.get(bmc_id).map(String::as_str) != Some(driver)
        {
            self.remote
                .drivers
                .insert(bmc_id.to_owned(), driver.to_owned());
            self.inv.stale = true;
        }
    }

    // ------------------------------------------------------------ signing in

    fn remote_sign_in(&mut self, name: &str) {
        let Some(def) = self.config.remotes.iter().find(|r| r.name == name).cloned() else {
            return;
        };
        let source = self.remote.sources.entry(name.to_owned()).or_default();
        if source.state() == State::Working {
            return;
        }
        let Some(connector) = self.remote.connectors.get(def.kind.as_str()).cloned() else {
            source.error = Some(tr_args("remote.no-connector", &[("kind", &def.kind)]));
            return;
        };
        source.state = Some(State::Working);
        source.session = None;
        source.error = None;
        let tell = self.remote.tell.clone();
        let secrets = self.deps.secrets.clone();
        let pins = self.deps.pins.clone();
        let ca = self.config.settings.ca_bundle.clone();
        let window = self.remote.window.clone();
        let profile = browser_window::profile_dir(&self.deps.paths.sign_in_dir(), &def.name);
        self.deps.runtime.spawn(async move {
            let name = def.name.clone();
            let fail = |e: Error| Told::Signed {
                name: name.clone(),
                result: Err(e),
            };
            let anchors = match tokio::task::spawn_blocking(move || user_anchors(ca.as_deref()))
                .await
                .unwrap_or_else(|e| Err(Error::new(ErrorKind::Local, e.to_string())))
            {
                Ok(a) => a,
                Err(e) => return tell.send(fail(e)),
            };
            let cx = Context { pins, anchors };
            // The handshake first: before the user has seen an unknown
            // certificate, the server is asked nothing.
            let checked = match connector.check(&def, &cx).await {
                Ok(c) => c,
                Err(e) => return tell.send(fail(e)),
            };
            if !(checked.trusted_by_ca || matches!(checked.verdict, Verdict::Trusted { .. })) {
                return tell.send(Told::Ask {
                    name: name.clone(),
                    checked,
                });
            }
            let session = if def.browser_sign_in {
                // The server's own page, in a browser window. No password
                // of this account passes through here.
                let page = match connector.sign_in_page(&def, &cx).await {
                    Ok(Some(page)) => page,
                    Ok(None) => {
                        return tell.send(fail(Error::new(
                            ErrorKind::Unsupported,
                            tr_args("remote.no-page", &[("name", &def.name)]),
                        )));
                    }
                    Err(e) => return tell.send(fail(e)),
                };
                let answer = match window(profile, page).await {
                    Ok(a) => a,
                    Err(e) => return tell.send(fail(e)),
                };
                connector.sign_in_with(&def, &answer, &cx).await
            } else {
                let entry = remote_entry(&def.name);
                let stored = tokio::task::spawn_blocking(move || secrets.get(&entry)).await;
                let password = match stored {
                    Ok(Ok(Some(p))) => p,
                    Ok(Ok(None)) => {
                        return tell
                            .send(fail(Error::new(ErrorKind::Local, tr("remote.no-password"))));
                    }
                    Ok(Err(e)) => {
                        return tell.send(fail(Error::new(ErrorKind::Local, e.to_string())));
                    }
                    Err(e) => return tell.send(fail(Error::new(ErrorKind::Local, e.to_string()))),
                };
                // Once. A refusal goes to the user, not into another attempt.
                connector.sign_in(&def, &password, &cx).await
            };
            let session = match session {
                Ok(s) => s,
                Err(e) => return tell.send(fail(e)),
            };
            tell.send(Told::Signed {
                name: name.clone(),
                result: Ok(session.clone()),
            });
            let result = session.hosts().await;
            tell.send(Told::Listed { name, result });
        });
    }

    fn remote_refresh(&mut self, name: &str) {
        let Some(source) = self.remote.sources.get_mut(name) else {
            return;
        };
        let Some(session) = source.session.clone() else {
            return;
        };
        if source.refreshing {
            return;
        }
        source.refreshing = true;
        let tell = self.remote.tell.clone();
        let name = name.to_owned();
        self.deps.runtime.spawn(async move {
            let result = session.hosts().await;
            tell.send(Told::Listed { name, result });
        });
    }

    fn remote_sign_out(&mut self, name: &str) {
        // What the sign-in window remembers goes too: otherwise the next
        // sign-in is the same account again without a question.
        let profile = browser_window::profile_dir(&self.deps.paths.sign_in_dir(), name);
        self.deps.runtime.spawn_blocking(move || {
            if let Err(e) = std::fs::remove_dir_all(&profile)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                tracing::warn!(error = %e, "removing the profile of a sign-in window");
            }
        });
        self.remote.sources.remove(name);
        self.remote_take_back(|id| id.starts_with(&["remote.", name, "."].concat()));
        self.inv.stale = true;
    }

    /// Forgets every fetched login whose entry id `which` picks.
    fn remote_take_back(&mut self, which: impl Fn(&str) -> bool) {
        let ids: Vec<String> = self
            .remote
            .granted
            .keys()
            .filter(|id| which(id))
            .cloned()
            .collect();
        for id in ids {
            self.shared.resolver.take_back(&id);
            self.remote.granted.remove(&id);
            self.shared.lender.forget(&id);
        }
    }

    /// The application ends: nothing fetched outlives it.
    pub(super) fn remote_shutdown(&mut self) {
        self.remote_take_back(|_| true);
        self.remote.sources.clear();
    }

    // ------------------------------------------------------------ connecting

    /// A request for an entry of a remote source: its address and login are
    /// fetched first. `false` = not such an entry, carry on as usual.
    pub(super) fn remote_start(&mut self, bmc: &Bmc, op: &Op) -> bool {
        if self.config.get(&bmc.id).is_some() {
            return false;
        }
        let Some((def, host)) = self.remote.find(&self.config.remotes, &bmc.id) else {
            return false;
        };
        if let Some(waiting) = self.remote.fetching.get_mut(&bmc.id) {
            waiting.push(op.clone());
            return true;
        }
        // A login that is already here is used by a request that goes on
        // after a question (certificate, host key), and by what the
        // management view asks while it is open. Opening a console or
        // mounting an image fetches a fresh one.
        let reuse = match self.shared.resolver.lent_unused(&bmc.id) {
            Some(true) => true,
            Some(false) => op.is_management(),
            None => false,
        };
        if reuse && self.remote.granted.contains_key(&bmc.id) {
            self.remote_run(bmc, op.clone());
            return true;
        }
        let session = self
            .remote
            .sources
            .get(&def.name)
            .and_then(|s| s.session.clone());
        let Some(session) = session else {
            self.remote_refuse(
                bmc,
                op.clone(),
                Error::new(
                    ErrorKind::Local,
                    tr_args("remote.not-signed-in", &[("name", &def.name)]),
                ),
            );
            return true;
        };
        self.remote
            .fetching
            .insert(bmc.id.clone(), vec![op.clone()]);
        let tell = self.remote.tell.clone();
        let shared = self.shared.clone();
        let bmc = bmc.clone();
        self.deps.runtime.spawn(async move {
            let result = session.access(&host).await;
            // One line per fetch: who asked which server for which BMC.
            let event = audit::Event::of(Open::CredentialFetch, Some(&bmc))
                .param("source", def.name.as_str())
                .param("account", def.username.as_str())
                .param("mac", host.key.as_str());
            shared.audit(match &result {
                Ok(_) => event.ok(),
                Err(e) => event.failed(e),
            });
            tell.send(Told::Access {
                bmc: Box::new(bmc),
                source: def.name,
                result,
                lent: false,
            });
        });
        true
    }

    fn remote_refuse(&mut self, bmc: &Bmc, op: Op, error: Error) {
        self.shared.send(Msg::Failed {
            bmc: bmc.clone(),
            op: op.clone(),
            failure: Failure::Error(error),
        });
        self.shared.send(Msg::Finished {
            bmc_id: bmc.id.clone(),
            op,
        });
    }

    /// Runs a request with what was fetched for its BMC.
    fn remote_run(&mut self, bmc: &Bmc, op: Op) {
        let mut bmc = bmc.clone();
        if let Some(granted) = self.remote.granted.get(&bmc.id) {
            bmc.host = granted.address.clone();
            if let Some(driver) = &granted.driver {
                bmc.driver = driver.clone();
            }
        }
        {
            let mut load = lock(&self.remote.load);
            let entry = load.entry(bmc.id.clone()).or_default();
            entry.active += 1;
            entry.started += 1;
        }
        let load = self.remote.load.clone();
        let shared = self.shared.clone();
        let config = self.inv.merged.as_config().clone();
        self.deps.runtime.spawn(async move {
            shared.execute(&config, &bmc, op).await;
            if let Some(entry) = lock(&load).get_mut(&bmc.id) {
                entry.active = entry.active.saturating_sub(1);
            }
        });
    }

    fn remote_access(
        &mut self,
        bmc: Bmc,
        source: String,
        result: Result<Access, Error>,
        lent: bool,
    ) {
        let waiting = self.remote.fetching.remove(&bmc.id).unwrap_or_default();
        match result {
            Ok(access) => {
                // What the server knows about the type is used when that
                // driver is here; otherwise the BMC is asked as usual.
                let driver = access
                    .driver
                    .clone()
                    .filter(|id| self.deps.registry.get(id).is_some());
                if let Some(driver) = &driver {
                    self.remote_learn(&bmc.id, driver);
                }
                if !lent {
                    self.shared
                        .resolver
                        .lend(&bmc.id, &access.username, access.secret);
                    lock(&self.shared.lender.places).insert(
                        bmc.id.clone(),
                        Place {
                            address: access.address.clone(),
                            driver: access.driver,
                        },
                    );
                }
                self.remote.granted.insert(
                    bmc.id.clone(),
                    Granted {
                        address: access.address,
                        driver,
                        at: Instant::now(),
                        idle_mark: None,
                    },
                );
                for op in waiting {
                    self.remote_run(&bmc, op);
                }
            }
            Err(e) => {
                let e = if e.kind == ErrorKind::AuthFailed {
                    // The server's refusal, not the BMC's: the source goes
                    // back to "sign in again" and the BMC's login guard
                    // hears nothing of it.
                    if let Some(s) = self.remote.sources.get_mut(&source) {
                        s.state = Some(State::Expired);
                        s.session = None;
                        s.stale = true;
                    }
                    Error::new(
                        ErrorKind::Local,
                        tr_args("remote.session-ended", &[("name", &source)]),
                    )
                } else {
                    e
                };
                for op in waiting {
                    self.remote_refuse(&bmc, op, e.clone());
                }
            }
        }
    }

    fn remote_learn(&mut self, bmc_id: &str, driver: &str) {
        if self.remote.drivers.get(bmc_id).map(String::as_str) != Some(driver) {
            self.remote
                .drivers
                .insert(bmc_id.to_owned(), driver.to_owned());
            self.inv.stale = true;
        }
    }

    /// Whether a login fetched from a server is held for this entry right
    /// now. Held means in memory, for as long as something is open on it.
    pub fn remote_login_held(&self, bmc_id: &str) -> bool {
        self.shared.resolver.lent_unused(bmc_id).is_some()
    }

    /// Takes back the login of every BMC nothing is open on any more.
    fn remote_sweep(&mut self) {
        let load = lock(&self.remote.load).clone();
        let mut done = Vec::new();
        for (id, granted) in &mut self.remote.granted {
            let now = load.get(id).copied().unwrap_or_default();
            let open = now.active > 0
                || self.sessions.contains_key(id)
                || self.mounts.contains_key(id)
                || self.manage.as_ref().is_some_and(|m| &m.bmc_id == id)
                || self.remote.fetching.contains_key(id)
                || self.shared.lender.busy(id);
            if open {
                granted.idle_mark = None;
                continue;
            }
            // Idle twice in a row with nothing started in between: what the
            // last request reported has been taken in by now.
            if granted.idle_mark != Some(now.started) {
                granted.idle_mark = Some(now.started);
                continue;
            }
            let waiting = self.shared.resolver.lent_unused(id) == Some(true);
            if !waiting || granted.at.elapsed() > UNUSED_FOR {
                done.push(id.clone());
            }
        }
        for id in done {
            self.shared.resolver.take_back(&id);
            self.remote.granted.remove(&id);
            self.shared.lender.forget(&id);
            lock(&self.remote.load).remove(&id);
        }
    }

    /// How long a login fetched for a job or a flow is kept after its last
    /// request. Tests shorten it instead of waiting.
    #[doc(hidden)]
    pub fn set_remote_kept_for(&mut self, kept: Duration) {
        *lock(&self.shared.lender.kept_for) = Some(kept);
    }

    /// Keeps the [`Lender`] told which entries come from a source and
    /// whether that source is signed in.
    fn remote_publish(&mut self) {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        for def in &self.config.remotes {
            (&def.name, &def.url, &def.username).hash(&mut hasher);
            if let Some(source) = self.remote.sources.get(&def.name) {
                source.session.is_some().hash(&mut hasher);
                for host in &source.hosts {
                    (&host.key, &host.handle, &host.address, &host.driver).hash(&mut hasher);
                }
            }
        }
        // Never 0: that is "not made yet".
        let key = hasher.finish() | 1;
        if key == self.remote.book_key {
            return;
        }
        self.remote.book_key = key;
        let mut book = HashMap::new();
        for def in &self.config.remotes {
            let Some(source) = self.remote.sources.get(&def.name) else {
                continue;
            };
            for host in &source.hosts {
                let id = def.entry_id(&host.key);
                // The user's own entry of that id is the user's own.
                if self.config.get(&id).is_some() {
                    continue;
                }
                book.insert(
                    id,
                    Page {
                        def: def.clone(),
                        host: host.clone(),
                        session: source.session.clone(),
                    },
                );
            }
        }
        // A source whose server relays keeps doing so while signed out:
        // its BMCs do not become reachable from here by signing out.
        for def in &self.config.remotes {
            if let Some(session) = self
                .remote
                .sources
                .get(&def.name)
                .and_then(|s| s.session.as_ref())
                && session.relays()
            {
                self.remote.relaying.insert(def.name.clone());
            }
        }
        let relayed = book
            .iter()
            .filter(|(_, page)| self.remote.relaying.contains(&page.def.name))
            .map(|(id, page)| {
                let via = super::net::Via {
                    source: page.def.name.clone(),
                    host: page.host.clone(),
                    session: page.session.clone(),
                };
                (id.clone(), via)
            })
            .collect();
        self.shared.net.set_relayed(relayed);
        *lock(&self.shared.lender.book) = book;
        let mut tell = lock(&self.shared.lender.tell);
        if tell.is_none() {
            *tell = Some(self.remote.tell.clone());
        }
    }

    // ------------------------------------------------------------ each frame

    /// Takes in what the tasks reported. Runs after the window's own
    /// messages were taken in.
    pub(super) fn remote_tick(&mut self, ctx: &egui::Context) {
        {
            let mut slot = lock(&self.remote.tell.ctx);
            if slot.is_none() {
                *slot = Some(ctx.clone());
            }
        }
        while let Ok(told) = self.remote.rx.try_recv() {
            match told {
                Told::Ask { name, checked } => {
                    let def = self.config.remotes.iter().find(|r| r.name == name);
                    let endpoint = def
                        .and_then(|d| d.https().ok())
                        .map(|h| tofu::endpoint(&h.host, h.port));
                    if let (Some(source), Some(endpoint)) =
                        (self.remote.sources.get_mut(&name), endpoint)
                    {
                        source.state = Some(State::SignedOut);
                        self.remote.ask = Some(Ask {
                            name,
                            endpoint,
                            checked,
                        });
                    }
                }
                Told::Signed { name, result } => {
                    let Some(source) = self.remote.sources.get_mut(&name) else {
                        continue;
                    };
                    match result {
                        Ok(session) => {
                            source.state = Some(State::SignedIn);
                            source.session = Some(session);
                            source.refreshing = true;
                        }
                        Err(e) => {
                            source.state = Some(State::SignedOut);
                            let text = problem_text(&e);
                            source.error = Some(text.clone());
                            // Also where the user is: the button above the
                            // list would otherwise seem to do nothing.
                            self.notice = Some(tr_args(
                                "remote.sign-in-failed",
                                &[("name", &name), ("problem", &text)],
                            ));
                        }
                    }
                }
                Told::Listed { name, result } => {
                    let Some(source) = self.remote.sources.get_mut(&name) else {
                        continue;
                    };
                    source.refreshing = false;
                    match result {
                        Ok(hosts) => {
                            source.hosts = hosts;
                            source.stale = false;
                            source.error = None;
                        }
                        Err(e) => {
                            // The last list stays, marked as old.
                            source.stale = true;
                            if e.kind == ErrorKind::AuthFailed {
                                source.state = Some(State::Expired);
                                source.session = None;
                                source.error = None;
                            } else {
                                source.error = Some(problem_text(&e));
                            }
                        }
                    }
                    self.inv.stale = true;
                }
                Told::Access {
                    bmc,
                    source,
                    result,
                    lent,
                } => self.remote_access(*bmc, source, result, lent),
            }
        }
        self.remote_sweep();
        self.remote_publish();
    }

    /// The dialogs of this part.
    pub(super) fn remote_frame(&mut self, ctx: &egui::Context) {
        self.remote_form(ctx);
        self.remote_ask(ctx);
        self.remote_remove(ctx);
    }

    // ------------------------------------------------------------- the view

    pub(super) fn remote_view(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        ui.label(RichText::new(tr("remote.title")).strong());
        ui.label(RichText::new(tr("remote.about")).weak());
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let kinds: Vec<(&'static str, &'static str)> = self
                .remote
                .connectors
                .values()
                .map(|c| (c.kind(), c.label()))
                .collect();
            for (kind, label) in kinds {
                if ui
                    .button(tr_args("remote.add", &[("product", label)]))
                    .clicked()
                {
                    self.remote.form = Some(Form {
                        original: None,
                        name: String::new(),
                        kind: kind.to_owned(),
                        url: String::new(),
                        username: String::new(),
                        password: String::new(),
                        browser: false,
                        proxy: String::new(),
                        error: None,
                    });
                }
            }
            if ui
                .checkbox(&mut self.remote.reachable_only, tr("remote.reachable-only"))
                .changed()
            {
                self.inv.stale = true;
            }
        });
        if self.remote.connectors.is_empty() {
            ui.label(RichText::new(tr("remote.no-kinds")).weak());
        }
        ui.add_space(8.0);
        let defs = self.config.remotes.clone();
        if defs.is_empty() {
            ui.label(RichText::new(tr("remote.none")).weak());
            return;
        }
        egui::ScrollArea::vertical().show(ui, |ui| {
            for def in &defs {
                ui.separator();
                self.remote_source(ui, def);
                ui.add_space(8.0);
            }
        });
    }

    fn remote_source(&mut self, ui: &mut egui::Ui, def: &RemoteDef) {
        let (state, stale, refreshing, error, hosts) = match self.remote.sources.get(&def.name) {
            Some(s) => (
                s.state(),
                s.stale,
                s.refreshing,
                s.error.clone(),
                s.hosts.clone(),
            ),
            None => (State::SignedOut, false, false, None, Vec::new()),
        };
        let product = self
            .remote
            .connectors
            .get(def.kind.as_str())
            .map(|c| c.label())
            .unwrap_or(def.kind.as_str());
        ui.label(RichText::new(&def.name).strong());
        let line = if def.browser_sign_in {
            tr_args(
                "remote.line-browser",
                &[("product", product), ("url", &def.url)],
            )
        } else {
            tr_args(
                "remote.line",
                &[
                    ("product", product),
                    ("url", &def.url),
                    ("user", &def.username),
                ],
            )
        };
        ui.label(RichText::new(line).weak());
        if let Some(proxy) = &def.proxy {
            ui.label(RichText::new(tr_args("remote.via", &[("proxy", proxy)])).weak());
        }
        ui.label(state_text(state));
        if state == State::Working && def.browser_sign_in {
            ui.label(tr("remote.window-open"));
        }
        if state == State::Expired {
            ui.colored_label(ui.visuals().warn_fg_color, tr("remote.expired"));
        }
        if let Some(error) = &error {
            ui.colored_label(ui.visuals().error_fg_color, error);
        }
        ui.horizontal(|ui| {
            match state {
                State::Working => {
                    ui.spinner();
                }
                State::SignedIn => {
                    if ui
                        .add_enabled(
                            !refreshing,
                            egui::Button::new(tr_args("remote.refresh", &[("name", &def.name)])),
                        )
                        .clicked()
                    {
                        self.remote_refresh(&def.name);
                    }
                    if ui
                        .button(tr_args("remote.sign-out", &[("name", &def.name)]))
                        .clicked()
                    {
                        self.remote_sign_out(&def.name);
                    }
                }
                State::SignedOut | State::Expired => {
                    let key = if state == State::Expired {
                        "remote.sign-in-again"
                    } else {
                        "remote.sign-in"
                    };
                    if ui.button(tr_args(key, &[("name", &def.name)])).clicked() {
                        self.remote_sign_in(&def.name);
                    }
                }
            }
            if ui
                .button(tr_args("remote.edit", &[("name", &def.name)]))
                .clicked()
            {
                self.remote.form = Some(Form {
                    original: Some(def.name.clone()),
                    name: def.name.clone(),
                    kind: def.kind.clone(),
                    url: def.url.clone(),
                    username: def.username.clone(),
                    password: String::new(),
                    browser: def.browser_sign_in,
                    proxy: def.proxy.clone().unwrap_or_default(),
                    error: None,
                });
            }
            if ui
                .button(tr_args("remote.remove", &[("name", &def.name)]))
                .clicked()
            {
                self.remote.remove = Some(def.name.clone());
            }
        });
        if hosts.is_empty() {
            return;
        }
        if stale {
            ui.colored_label(ui.visuals().warn_fg_color, tr("remote.stale"));
        }
        let shown: Vec<&RemoteHost> = hosts.iter().filter(|h| self.remote.shown(h)).collect();
        ui.label(
            RichText::new(tr_args(
                "remote.count",
                &[
                    ("shown", &shown.len().to_string()),
                    ("all", &hosts.len().to_string()),
                ],
            ))
            .weak(),
        );
        let mut connect = None;
        egui::Grid::new(("remote-hosts", &def.name))
            .striped(true)
            .num_columns(6)
            .show(ui, |ui| {
                for key in [
                    "remote.col-name",
                    "remote.col-mac",
                    "remote.col-address",
                    "remote.col-model",
                    "remote.col-status",
                ] {
                    ui.label(RichText::new(tr(key)).small().weak());
                }
                ui.end_row();
                for host in shown {
                    ui.label(&host.name);
                    ui.label(RichText::new(&host.key).monospace());
                    if host.address.is_empty() {
                        ui.label(RichText::new(tr("remote.no-address")).weak());
                    } else {
                        ui.label(&host.address);
                    }
                    ui.label(&host.model);
                    ui.label(reach_text(host));
                    if !host.address.is_empty()
                        && ui
                            .button(tr_args("remote.connect", &[("name", &host.name)]))
                            .clicked()
                    {
                        connect = Some(def.entry_id(&host.key));
                    }
                    ui.end_row();
                }
            });
        if let Some(id) = connect
            && let Some(bmc) = self.entry(&id).cloned()
        {
            self.connect(&bmc, Show::InWindow, ui.ctx());
        }
    }

    // ---------------------------------------------------------- the dialogs

    fn remote_form(&mut self, ctx: &egui::Context) {
        let Some(mut form) = self.remote.form.take() else {
            return;
        };
        let editing = form.original.is_some();
        let (product, hint) = self
            .remote
            .connectors
            .get(form.kind.as_str())
            .map(|c| (c.label(), c.url_hint()))
            .unwrap_or(("", ""));
        let proxies: Vec<String> = self
            .inv
            .merged
            .as_config()
            .proxies
            .iter()
            .map(|p| p.name.clone())
            .collect();
        let mut keep = true;
        let mut save = false;
        let response = egui::Modal::new(egui::Id::unique("remote-form")).show(ctx, |ui| {
            ui.set_width(400.0);
            ui.heading(if editing {
                tr_args("remote.form-edit", &[("product", product)])
            } else {
                tr_args("remote.form-add", &[("product", product)])
            });
            ui.add_space(8.0);
            field(ui, tr("remote.form-name"), &mut form.name, "", !editing);
            field(ui, tr("remote.form-url"), &mut form.url, hint, true);
            ui.label(RichText::new(tr("remote.form-url-about")).small().weak());
            ui.checkbox(&mut form.browser, tr("remote.form-browser"));
            ui.label(
                RichText::new(tr("remote.form-browser-about"))
                    .small()
                    .weak(),
            );
            if !form.browser {
                field(ui, tr("field.user"), &mut form.username, "", true);
                let l = ui.label(tr("field.password"));
                ui.add(
                    egui::TextEdit::singleline(&mut form.password)
                        .password(true)
                        .desired_width(380.0),
                )
                .labelled_by(l.id);
                ui.label(
                    RichText::new(if editing {
                        tr("remote.form-password-keep")
                    } else {
                        tr("remote.form-password-about")
                    })
                    .small()
                    .weak(),
                );
            }
            let l = ui.label(tr("remote.form-proxy"));
            let none = tr("remote.form-proxy-none");
            egui::ComboBox::from_id_salt("remote-proxy")
                .width(380.0)
                .selected_text(if form.proxy.is_empty() {
                    none.clone()
                } else {
                    form.proxy.clone()
                })
                .show_ui(ui, |ui| {
                    ui.selectable_value(&mut form.proxy, String::new(), none.clone());
                    for name in &proxies {
                        ui.selectable_value(&mut form.proxy, name.clone(), name);
                    }
                })
                .response
                .labelled_by(l.id);
            ui.label(RichText::new(tr("remote.form-proxy-about")).small().weak());
            if let Some(error) = &form.error {
                ui.add_space(6.0);
                ui.colored_label(ui.visuals().error_fg_color, error);
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button(tr("button.save")).clicked() {
                    save = true;
                }
                if ui.button(tr("button.cancel")).clicked() {
                    keep = false;
                }
            });
        });
        if save {
            match self.remote_save(&form) {
                Ok(()) => keep = false,
                Err(e) => form.error = Some(e),
            }
        }
        if keep && !response.should_close() {
            self.remote.form = Some(form);
        }
    }

    fn remote_save(&mut self, form: &Form) -> Result<(), String> {
        let def = RemoteDef {
            name: form.name.trim().to_owned(),
            kind: form.kind.clone(),
            url: form.url.trim().to_owned(),
            // A server signed in to through its own page has no user name
            // or password here.
            username: if form.browser {
                String::new()
            } else {
                form.username.trim().to_owned()
            },
            browser_sign_in: form.browser,
            proxy: (!form.proxy.is_empty()).then(|| form.proxy.clone()),
        };
        def.validate().map_err(|e| e.to_string())?;
        let taken = self.config.remotes.iter().any(|r| r.name == def.name);
        if form.original.is_none() {
            if taken {
                return Err(tr_args("remote.form-taken", &[("name", &def.name)]));
            }
            if !form.browser && form.password.is_empty() {
                return Err(tr("remote.form-password-needed"));
            }
        }
        if form.browser {
            // A password stored for it earlier has no use any more.
            self.deps
                .secrets
                .delete(&remote_entry(&def.name))
                .map_err(|e| e.to_string())?;
        } else if !form.password.is_empty() {
            // The password goes to the keychain and nowhere else.
            self.deps
                .secrets
                .set(
                    &remote_entry(&def.name),
                    &Secret::new(form.password.as_str()),
                )
                .map_err(|e| e.to_string())?;
        }
        // Whatever was signed in or fetched belonged to the old settings.
        self.remote_sign_out(&def.name);
        match self.config.remotes.iter_mut().find(|r| r.name == def.name) {
            Some(slot) => *slot = def,
            None => self.config.remotes.push(def),
        }
        self.save_config();
        Ok(())
    }

    fn remote_ask(&mut self, ctx: &egui::Context) {
        let Some(ask) = self.remote.ask.take() else {
            return;
        };
        let mut close = false;
        let mut trust: Option<String> = None;
        let response = egui::Modal::new(egui::Id::unique("remote-cert")).show(ctx, |ui| {
            ui.set_width(420.0);
            ui.heading(tr_args("cert.title", &[("title", &ask.name)]));
            ui.label(RichText::new(&ask.endpoint).weak());
            ui.add_space(8.0);
            match &ask.checked.verdict {
                Verdict::Trusted { fingerprint } => {
                    ui.label(tr("cert.trusted-earlier"));
                    fingerprint_lines(ui, tr("cert.sha256"), fingerprint);
                }
                Verdict::NewCertificate { fingerprint } => {
                    ui.label(tr("remote.cert-first"));
                    fingerprint_lines(ui, tr("cert.sha256"), fingerprint);
                }
                Verdict::CertificateChanged { pinned, presented } => {
                    ui.colored_label(ui.visuals().error_fg_color, tr("cert.changed"));
                    ui.label(tr("remote.cert-changed-why"));
                    fingerprint_lines(ui, tr("cert.pinned"), pinned);
                    fingerprint_lines(ui, tr("cert.presented"), presented);
                }
            }
            if let Some(bits) = ask.checked.weak_rsa_bits {
                ui.add_space(6.0);
                ui.colored_label(
                    ui.visuals().warn_fg_color,
                    tr_args("cert.weak-key", &[("bits", &bits.to_string())]),
                );
            }
            ui.add_space(8.0);
            match &ask.checked.verdict {
                Verdict::Trusted { .. } => {}
                Verdict::NewCertificate { fingerprint } => {
                    if ui.button(tr("cert.trust")).clicked() {
                        trust = Some(fingerprint.clone());
                    }
                }
                Verdict::CertificateChanged { presented, .. } => {
                    if ui.button(tr("cert.trust-new")).clicked() {
                        trust = Some(presented.clone());
                    }
                }
            }
            ui.add_space(8.0);
            if ui.button(tr("button.close")).clicked() {
                close = true;
            }
        });
        if let Some(fingerprint) = trust {
            match self.deps.pins.trust(&ask.endpoint, &fingerprint) {
                Ok(()) => {
                    tracing::info!(endpoint = %ask.endpoint, fingerprint = %fingerprint, "certificate trusted");
                    self.remote_sign_in(&ask.name);
                }
                Err(e) => self.notice = Some(e.to_string()),
            }
            close = true;
        }
        if !(close || response.should_close()) {
            self.remote.ask = Some(ask);
        }
    }

    fn remote_remove(&mut self, ctx: &egui::Context) {
        let Some(name) = self.remote.remove.take() else {
            return;
        };
        let mut keep = true;
        let mut remove = false;
        let response = egui::Modal::new(egui::Id::unique("remote-remove")).show(ctx, |ui| {
            ui.set_width(360.0);
            ui.heading(tr_args("remote.remove-title", &[("name", &name)]));
            ui.add_space(6.0);
            ui.label(tr("remote.remove-about"));
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button(tr("remote.remove-confirm")).clicked() {
                    remove = true;
                }
                if ui.button(tr("button.cancel")).clicked() {
                    keep = false;
                }
            });
        });
        if remove {
            self.remote_sign_out(&name);
            self.config.remotes.retain(|r| r.name != name);
            if let Err(e) = self.deps.secrets.delete(&remote_entry(&name)) {
                self.notice = Some(e.to_string());
            }
            self.save_config();
            keep = false;
        }
        if keep && !response.should_close() {
            self.remote.remove = Some(name);
        }
    }

    pub(super) fn remote_dialog_pending(&self) -> bool {
        self.remote.form.is_some() || self.remote.ask.is_some() || self.remote.remove.is_some()
    }

    /// In the bar above the list: a button for every server that is not
    /// signed in, so signing in does not need the settings.
    pub(super) fn remote_sign_in_buttons(&mut self, ui: &mut egui::Ui) {
        let mut sign_in = None;
        for def in &self.config.remotes {
            let state = self
                .remote
                .sources
                .get(&def.name)
                .map_or(State::SignedOut, |s| s.state());
            let key = match state {
                State::SignedOut => "remote.sign-in",
                State::Expired => "remote.sign-in-again",
                State::Working | State::SignedIn => continue,
            };
            if ui.button(tr_args(key, &[("name", &def.name)])).clicked() {
                sign_in = Some(def.name.clone());
            }
        }
        if let Some(name) = sign_in {
            self.remote_sign_in(&name);
        }
    }
}

/// An error as one line: what kind it is, and what the other side said.
fn problem_text(e: &Error) -> String {
    tr_args(
        "remote.problem",
        &[("what", &i18n::error_title(e.kind)), ("detail", &e.detail)],
    )
}
