//! How a BMC is reached and what is handed to other programs: the route
//! (named proxy, SSH jump host, certificate authorities), the question
//! about a jump host's key, the web interface in the browser, the user's
//! own programs and the password on the clipboard.
//!
//! One [`Net`] exists per application. It owns the forwards and the jump
//! host connections, so that both are closed when the application ends.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use bmcview_core::audit::{self, Open};
use bmcview_core::config::{Bmc, Config, DIRECT, JumpAuth, ProxyDef};
use bmcview_core::forward::{self, BrowserLauncher, Forwards, SystemBrowser};
use bmcview_core::jump::{self, HostKeyVerdict, JumpHosts};
use bmcview_core::launchers::{LaunchError, Launcher, Vars};
use bmcview_core::proxies::{self, ProxyError, Why};
use bmcview_core::relay::Relays;
use bmcview_core::remote::{RemoteHost, Session};
use bmcview_core::repin::Survey;
use bmcview_core::secrets::{Secret, SecretStore};
use bmcview_core::tofu::{self, CaPinTrust, PinStore};
use bmcview_driver_api::{Error, ErrorKind, Proxy, Published, Publisher, Target};
use eframe::egui::{self, RichText};

use super::MainUi;
use super::work::{Failure, Op};
use crate::i18n::{tr, tr_args};

/// Starts a program of the user's. Tests record instead.
pub trait Spawner: Send + Sync {
    fn spawn(&self, launcher: &Launcher, vars: &Vars) -> Result<(), LaunchError>;
}

struct SystemSpawner;

impl Spawner for SystemSpawner {
    fn spawn(&self, launcher: &Launcher, vars: &Vars) -> Result<(), LaunchError> {
        let mut child = launcher.spawn(vars)?;
        // The program runs on its own; somebody has to take its exit status.
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        Ok(())
    }
}

/// A jump host on the way to a BMC, and the password to log in there with
/// when its definition asks for one.
#[derive(Clone)]
pub(super) struct Jump {
    pub def: ProxyDef,
    pub password: Option<Secret>,
}

/// The way to one BMC, ready to connect with.
pub(super) struct Routed {
    pub route: tofu::Route,
    pub jump: Option<Jump>,
    /// The source whose server makes every connection to this BMC, when
    /// that is how it is reached. Nothing on the BMC's side can connect
    /// back to this computer then.
    pub relayed: Option<String>,
}

/// One entry of a source whose server relays, as the window last saw it.
#[derive(Clone)]
pub(super) struct Via {
    pub source: String,
    pub host: RemoteHost,
    /// `None` = the source is not signed in.
    pub session: Option<Arc<dyn Session>>,
}

/// Stands where an image would be served from this computer, for a BMC
/// that cannot connect to this computer: says so instead of handing out a
/// URL the BMC would wait on.
pub(super) struct NotFromHere(pub String);

impl Publisher for NotFromHere {
    fn publish(&self, _path: &std::path::Path, _bmc_host: &str) -> Result<Published, Error> {
        Err(Error::new(
            ErrorKind::Unsupported,
            tr_args("remote.no-publish", &[("name", &self.0)]),
        ))
    }
}

/// What a task of this module has to tell the window.
pub(super) enum Told {
    WebUi {
        bmc: Box<Bmc>,
        result: Result<String, Failure>,
    },
    Survey(Survey),
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

pub(super) struct Net {
    secrets: Arc<dyn SecretStore>,
    pub pins: Arc<PinStore>,
    pub forwards: Forwards,
    pub jumps: JumpHosts,
    browser: Mutex<Arc<dyn BrowserLauncher>>,
    spawner: Mutex<Arc<dyn Spawner>>,
    /// Jump hosts whose key was looked at in this run and found pinned.
    keys_seen: Mutex<HashSet<String>>,
    /// Definitions that were edited or whose key was decided about: their
    /// connection is dropped before the next use.
    stale: Mutex<Vec<ProxyDef>>,
    /// Endpoints whose certificate an authority vouched for in this run.
    vouched: Mutex<HashSet<String>>,
    told: Mutex<Vec<Told>>,
    /// The loopback ends of the connections a source's server relays.
    pub relays: Relays,
    /// Entries reached through their source's server, by entry id.
    relayed: Mutex<HashMap<String, Via>>,
}

enum Plan {
    Proxy(Option<Proxy>),
    Jump(Jump),
}

impl Net {
    pub fn new(secrets: Arc<dyn SecretStore>, pins: Arc<PinStore>) -> Self {
        Self {
            secrets,
            jumps: JumpHosts::new(pins.clone()),
            pins,
            forwards: Forwards::default(),
            browser: Mutex::new(Arc::new(SystemBrowser)),
            spawner: Mutex::new(Arc::new(SystemSpawner)),
            keys_seen: Mutex::new(HashSet::new()),
            stale: Mutex::new(Vec::new()),
            vouched: Mutex::new(HashSet::new()),
            told: Mutex::new(Vec::new()),
            relays: Relays::default(),
            relayed: Mutex::new(HashMap::new()),
        }
    }

    /// Tells which entries are reached through their source's server. For
    /// those, [`Self::routed`] hands out that way and no other.
    pub fn set_relayed(&self, entries: HashMap<String, Via>) {
        // An entry without a sign-in loses its endpoint now: whatever
        // still holds that endpoint's address sends nothing more.
        self.relays
            .keep(|id| entries.get(id).is_some_and(|via| via.session.is_some()));
        *lock(&self.relayed) = entries;
    }

    /// Changes when the way to a relayed entry does: another sign-in, or
    /// none. `None` for an entry that is not relayed.
    pub fn relayed_mark(&self, id: &str) -> Option<usize> {
        let relayed = lock(&self.relayed);
        let via = relayed.get(id)?;
        Some(
            via.session
                .as_ref()
                .map_or(0, |s| Arc::as_ptr(s).cast::<()>() as usize),
        )
    }

    pub fn browser(&self) -> Arc<dyn BrowserLauncher> {
        lock(&self.browser).clone()
    }

    pub fn spawner(&self) -> Arc<dyn Spawner> {
        lock(&self.spawner).clone()
    }

    pub fn tell(&self, told: Told, ctx: &egui::Context) {
        lock(&self.told).push(told);
        ctx.request_repaint();
    }

    /// A proxy definition changed, went away or had its key decided about.
    /// Nothing that was set up for the old one is used again.
    pub fn changed(&self, old: Option<&ProxyDef>) {
        if let Some(def) = old {
            lock(&self.stale).push(def.clone());
        }
        self.forwards.close_all();
        lock(&self.vouched).clear();
    }

    /// Did an authority vouch for this endpoint earlier in this run? Only
    /// asked while authorities still apply to the BMC.
    pub fn is_vouched(&self, endpoint: &str, route: &tofu::Route) -> bool {
        route.anchors.is_some() && lock(&self.vouched).contains(endpoint)
    }

    pub fn vouch(&self, endpoint: &str) {
        lock(&self.vouched).insert(endpoint.to_owned());
    }

    /// The trust source for a connection over `route`.
    pub fn trust(&self, route: &tofu::Route) -> Arc<CaPinTrust> {
        Arc::new(CaPinTrust {
            pins: self.pins.clone(),
            anchors: route.anchors.clone(),
        })
    }

    /// The trust source for the requests to a BMC whose web port is `port`.
    pub fn trust_bmc(
        &self,
        route: &tofu::Route,
        port: u16,
        accept_first: bool,
    ) -> Arc<tofu::BmcTrust> {
        Arc::new(tofu::BmcTrust {
            pins: self.pins.clone(),
            anchors: route.anchors.clone(),
            port,
            accept_first,
            refused: tofu::Refused::default(),
        })
    }

    /// Works out how `bmc` is reached and sets up what that needs. Through
    /// a jump host this looks at the host's key first: nothing logs in
    /// there before the key is pinned.
    pub async fn routed(&self, config: &Config, bmc: &Bmc) -> Result<Routed, Failure> {
        let stale = std::mem::take(&mut *lock(&self.stale));
        for def in stale {
            lock(&self.keys_seen).remove(&jump::pin_endpoint(&def));
            self.jumps.forget(&def).await;
        }
        // The secret store may wait for the user's keychain: off the
        // runtime's own threads, with only the parts of the config it needs.
        let slim = Config {
            proxies: config.proxies.clone(),
            settings: config.settings.clone(),
            ..Config::default()
        };
        let via = lock(&self.relayed).get(&bmc.id).cloned();
        if let Some(via) = via {
            return self.relayed_route(slim, bmc, via).await;
        }
        let entry = bmc.clone();
        let secrets = self.secrets.clone();
        let found = tokio::task::spawn_blocking(move || -> Result<_, ProxyError> {
            let anchors = proxies::anchors_for(&slim, &entry)?;
            let plan = match proxies::route(&slim, &entry, secrets.as_ref())? {
                proxies::Route::Jump(def) => {
                    let password = match def.auth {
                        Some(JumpAuth::Password) => proxies::password(secrets.as_ref(), &def.name)?,
                        _ => None,
                    };
                    Plan::Jump(Jump {
                        def: def.clone(),
                        password,
                    })
                }
                proxies::Route::Direct => Plan::Proxy(None),
                proxies::Route::Proxy { proxy, .. } => Plan::Proxy(Some(proxy)),
            };
            Ok((plan, anchors))
        })
        .await
        .map_err(|e| Failure::Error(Error::new(ErrorKind::Local, e.to_string())))?;
        let (plan, anchors) = found.map_err(|e| Failure::Error(e.to_error()))?;
        let (proxy, jump) = match plan {
            Plan::Proxy(proxy) => (proxy, None),
            Plan::Jump(jump) => (Some(self.through(&jump).await?), Some(jump)),
        };
        Ok(Routed {
            route: tofu::Route { proxy, anchors },
            jump,
            relayed: None,
        })
    }

    /// The way to a BMC only its source's server can reach: through that
    /// server, whatever proxy the entry names. Without a sign-in there is
    /// no way at all; a direct connection is never the fallback.
    async fn relayed_route(&self, slim: Config, bmc: &Bmc, via: Via) -> Result<Routed, Failure> {
        let Some(session) = via.session else {
            return Err(Failure::Error(Error::new(
                ErrorKind::Local,
                tr_args("remote.not-signed-in", &[("name", &via.source)]),
            )));
        };
        let entry = bmc.clone();
        let anchors = tokio::task::spawn_blocking(move || proxies::anchors_for(&slim, &entry))
            .await
            .map_err(|e| Failure::Error(Error::new(ErrorKind::Local, e.to_string())))?
            .map_err(|e| Failure::Error(e.to_error()))?;
        let keep: HashSet<String> = lock(&self.relayed).keys().cloned().collect();
        self.relays.retain(|id| keep.contains(id)).await;
        let proxy = self
            .relays
            .proxy(&bmc.id, &session, &via.host)
            .await
            .map_err(Failure::Error)?;
        Ok(Routed {
            route: tofu::Route {
                proxy: Some(proxy),
                anchors,
            },
            jump: None,
            relayed: Some(via.source),
        })
    }

    /// The loopback end of the tunnel through a jump host.
    async fn through(&self, jump: &Jump) -> Result<Proxy, Failure> {
        let endpoint = jump::pin_endpoint(&jump.def);
        if !lock(&self.keys_seen).contains(&endpoint) {
            match self
                .jumps
                .host_key(&jump.def)
                .await
                .map_err(Failure::Error)?
            {
                HostKeyVerdict::Trusted => {
                    lock(&self.keys_seen).insert(endpoint.clone());
                }
                verdict => {
                    return Err(Failure::HostKey {
                        proxy: Box::new(jump.def.clone()),
                        verdict: Box::new(verdict),
                    });
                }
            }
        }
        let password = jump.password.as_ref().map(Secret::expose);
        self.jumps.proxy(&jump.def, password).await.map_err(|e| {
            // Whatever went wrong, the key is looked at again next time.
            lock(&self.keys_seen).remove(&endpoint);
            Failure::Error(e)
        })
    }

    /// Everything this module holds open (application exit).
    pub async fn close_all(&self) {
        self.forwards.close_all();
        self.jumps.close_all().await;
        self.relays.close_all().await;
    }
}

/// The technical detail for "the key of this jump host is not pinned".
pub(super) fn host_key_detail(proxy: &str) -> String {
    let mut text = String::from("the key of the SSH jump host ");
    text.push_str(proxy);
    text.push_str(" is not trusted yet");
    text
}

/// Which proxy an entry with these fields would use, and why: one line for
/// the form of a BMC.
pub(super) fn effective_proxy(
    config: &Config,
    own: Option<&str>,
    tags: &str,
    site: &str,
) -> String {
    let mut probe = Bmc::new("", "", "", "");
    probe.proxy = own.map(str::to_owned);
    probe.tags = tags
        .split(',')
        .map(|t| t.trim().to_owned())
        .filter(|t| !t.is_empty())
        .collect();
    probe.site = site.trim().to_owned();
    match proxies::choose(config, &probe) {
        Ok(None) if own == Some(DIRECT) => tr("route.direct-own"),
        Ok(None) => tr("route.direct"),
        Ok(Some(choice)) => {
            let name = choice.proxy.name.as_str();
            match &choice.why {
                Why::Bmc => tr_args("route.why-own", &[("proxy", name)]),
                Why::Tag(tag) => tr_args("route.why-tag", &[("proxy", name), ("tag", tag)]),
                Why::Site(site) => tr_args("route.why-site", &[("proxy", name), ("site", site)]),
                Why::Default => tr_args("route.why-default", &[("proxy", name)]),
            }
        }
        Err(ProxyError::Unknown { proxy, .. }) => {
            tr_args("route.error-unknown", &[("proxy", &proxy)])
        }
        Err(ProxyError::Ambiguous { proxies, .. }) => {
            tr_args("route.error-ambiguous", &[("proxies", &proxies.join(", "))])
        }
        Err(e) => e.to_string(),
    }
}

/// What to do once a jump host's key is trusted.
#[derive(Clone)]
enum Resume {
    Op(Op),
    WebUi,
}

/// The question about the key of a jump host.
pub(super) struct HostKeyDialog {
    bmc: Bmc,
    resume: Resume,
    proxy: ProxyDef,
    verdict: HostKeyVerdict,
    /// For a changed key: the user ticked "I checked this myself".
    checked: bool,
}

/// What this module and its two neighbours keep between frames.
#[derive(Default)]
pub(super) struct NetUi {
    pub host_key: Option<HostKeyDialog>,
    pub proxies: super::proxies_ui::ProxiesUi,
    pub repin: Option<super::repin_ui::RepinDialog>,
}

fn key_label(ui: &mut egui::Ui, title: &str, fingerprint: &str) {
    ui.add_space(4.0);
    ui.label(RichText::new(title).small().weak());
    ui.label(RichText::new(fingerprint).monospace());
}

impl MainUi {
    /// Tests look at the URL instead of starting a browser.
    #[doc(hidden)]
    pub fn set_browser(&mut self, browser: Arc<dyn BrowserLauncher>) {
        *lock(&self.shared.net.browser) = browser;
    }

    /// Tests record the command instead of running it.
    #[doc(hidden)]
    pub fn set_spawner(&mut self, spawner: Arc<dyn Spawner>) {
        *lock(&self.shared.net.spawner) = spawner;
    }

    /// Forwards for the web interface that are open now, for tests.
    #[doc(hidden)]
    pub fn live_forwards(&self) -> usize {
        self.shared.net.forwards.live()
    }

    /// A request stopped at the key of a jump host.
    pub(super) fn host_key_failed(
        &mut self,
        bmc: Bmc,
        op: Op,
        proxy: ProxyDef,
        verdict: HostKeyVerdict,
    ) {
        self.net.host_key = Some(HostKeyDialog {
            bmc,
            resume: Resume::Op(op),
            proxy,
            verdict,
            checked: false,
        });
    }

    /// The entries of this module in the menu of one BMC.
    pub(super) fn net_menu(&mut self, ui: &mut egui::Ui, bmc: &Bmc) {
        if ui.button(tr("menu.web-interface")).clicked() {
            self.open_web_interface(bmc, ui.ctx());
        }
        // Only the user's own file can name programs to start.
        if !self.config.launchers.is_empty() {
            let names: Vec<String> = self
                .config
                .launchers
                .iter()
                .map(|l| l.name.clone())
                .collect();
            let mut picked = None;
            ui.menu_button(tr("menu.open-with"), |ui| {
                for name in &names {
                    if ui.button(name.as_str()).clicked() {
                        picked = Some(name.clone());
                    }
                }
            });
            if let Some(name) = picked {
                self.launch(bmc, &name);
            }
        }
        if ui.button(tr("menu.copy-password")).clicked()
            && let Some(refusal) = self.copy_password(bmc, ui.ctx())
        {
            self.notice = Some(refusal);
        }
    }

    /// Hands the web interface of a BMC to the browser: its own address
    /// when it is reachable directly, a local forward otherwise.
    pub(super) fn open_web_interface(&mut self, bmc: &Bmc, ctx: &egui::Context) {
        let shared = self.shared.clone();
        let config = self.inv.merged.as_config().clone();
        let bmc = bmc.clone();
        let port = self.shared.port_of(&bmc);
        let ctx = ctx.clone();
        self.deps.runtime.spawn(async move {
            let net = &shared.net;
            let result = match net.routed(&config, &bmc).await {
                Ok(routed) => {
                    let target = Target::new(bmc.host.clone(), port, net.trust(&routed.route))
                        .with_proxy(routed.route.proxy);
                    let browser = net.browser();
                    forward::open_web_ui(&net.forwards, &bmc.id, &target, browser.as_ref())
                        .await
                        .map_err(Failure::Error)
                }
                Err(failure) => Err(failure),
            };
            let event = audit::Event::of(Open::Launch, Some(&bmc)).param("target", "web-interface");
            match &result {
                Ok(_) => shared.audit(event.ok()),
                // Nothing was started and nothing refused it: the user is
                // asked about the key first.
                Err(Failure::HostKey { .. }) => {}
                Err(failure) => shared.audit(event.failed(&failure.to_error())),
            }
            net.tell(
                Told::WebUi {
                    bmc: Box::new(bmc),
                    result,
                },
                &ctx,
            );
        });
    }

    /// Starts one of the user's programs for a BMC.
    fn launch(&mut self, bmc: &Bmc, name: &str) {
        let Some(launcher) = self.config.launcher(name).cloned() else {
            return;
        };
        let vars = Vars::of(self.inv.merged.as_config(), bmc, self.shared.port_of(bmc));
        let event = audit::Event::of(Open::Launch, Some(bmc)).param("launcher", name);
        match self.shared.net.spawner().spawn(&launcher, &vars) {
            Ok(()) => {
                self.shared.audit(event.ok());
                self.notice = Some(tr_args("launch.started", &[("name", name)]));
            }
            Err(e) => {
                let detail = e.to_string();
                self.shared
                    .audit(event.failed_with(ErrorKind::Local, &detail));
                self.notice = Some(tr_args("launch.failed", &[("error", &detail)]));
            }
        }
    }

    /// What the tasks of this module found, and its dialogs. Once a frame.
    pub(super) fn net_frame(&mut self, ctx: &egui::Context) {
        let told = std::mem::take(&mut *lock(&self.shared.net.told));
        for told in told {
            match told {
                Told::WebUi { bmc, result } => match result {
                    Ok(url) => {
                        self.notice = Some(tr_args(
                            "web.opened",
                            &[("title", bmc.title()), ("url", &url)],
                        ));
                    }
                    Err(Failure::HostKey { proxy, verdict }) => {
                        self.net.host_key = Some(HostKeyDialog {
                            bmc: *bmc,
                            resume: Resume::WebUi,
                            proxy: *proxy,
                            verdict: *verdict,
                            checked: false,
                        });
                    }
                    Err(failure) => {
                        let error = failure.to_error();
                        self.notice = Some(tr_args(
                            "web.failed",
                            &[
                                ("title", bmc.title()),
                                ("reason", &crate::i18n::error_title(error.kind)),
                                ("error", &error.detail),
                            ],
                        ));
                    }
                },
                Told::Survey(survey) => self.repin_surveyed(survey),
            }
        }
        self.host_key_dialog(ctx);
        self.repin_dialog(ctx);
    }

    fn host_key_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut dialog) = self.net.host_key.take() else {
            return;
        };
        let mut close = false;
        let mut trust: Option<(String, bool)> = None;
        let address = tofu::endpoint(&dialog.proxy.host, dialog.proxy.port);
        let response = egui::Modal::new(egui::Id::unique("host-key")).show(ctx, |ui| {
            ui.set_width(440.0);
            match &dialog.verdict {
                HostKeyVerdict::Trusted => close = true,
                HostKeyVerdict::New { fingerprint } => {
                    ui.heading(tr_args("hostkey.title", &[("name", &dialog.proxy.name)]));
                    ui.label(RichText::new(&address).weak());
                    ui.add_space(8.0);
                    ui.label(tr("hostkey.first"));
                    key_label(ui, &tr("hostkey.fingerprint"), fingerprint);
                    ui.add_space(4.0);
                    ui.label(RichText::new(tr("hostkey.compare")).small().weak());
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui.button(tr("hostkey.trust")).clicked() {
                            trust = Some((fingerprint.clone(), false));
                        }
                        if ui.button(tr("button.cancel")).clicked() {
                            close = true;
                        }
                    });
                }
                HostKeyVerdict::Changed { pinned, presented } => {
                    let alarm = ui.visuals().error_fg_color;
                    egui::Frame::new()
                        .stroke(egui::Stroke::new(2.0, alarm))
                        .inner_margin(10)
                        .corner_radius(6)
                        .show(ui, |ui| {
                            ui.heading(
                                RichText::new(tr_args(
                                    "hostkey.changed-title",
                                    &[("name", &dialog.proxy.name)],
                                ))
                                .color(alarm),
                            );
                            ui.label(RichText::new(&address).weak());
                            ui.add_space(8.0);
                            ui.colored_label(alarm, tr("hostkey.changed"));
                            ui.label(tr("hostkey.changed-why"));
                            key_label(ui, &tr("hostkey.pinned"), pinned);
                            key_label(ui, &tr("hostkey.presented"), presented);
                            ui.add_space(8.0);
                            ui.label(RichText::new(tr("hostkey.nothing-sent")).strong());
                        });
                    ui.add_space(10.0);
                    ui.checkbox(&mut dialog.checked, tr("hostkey.changed-confirm"));
                    ui.add_space(6.0);
                    ui.horizontal(|ui| {
                        // The way out comes first; replacing a key is the
                        // exception and needs the tick above.
                        if ui.button(tr("hostkey.refuse")).clicked() {
                            close = true;
                        }
                        let replace = egui::Button::new(tr("hostkey.trust-new"));
                        if ui.add_enabled(dialog.checked, replace).clicked() {
                            trust = Some((presented.clone(), true));
                        }
                    });
                }
            }
        });
        if let Some((fingerprint, replaces)) = trust {
            match self.shared.net.jumps.trust(&dialog.proxy, &fingerprint) {
                Ok(()) => {
                    tracing::info!(
                        jump_host = %dialog.proxy.name,
                        fingerprint = %fingerprint,
                        "jump host key trusted"
                    );
                    if replaces {
                        self.shared.audit(
                            audit::Event::of(Open::Repin, Some(&dialog.bmc))
                                .param("jump-host", dialog.proxy.name.as_str())
                                .ok(),
                        );
                    }
                    // A connection made under the old key is not used again.
                    self.shared.net.changed(Some(&dialog.proxy));
                    let bmc = dialog.bmc.clone();
                    match dialog.resume.clone() {
                        Resume::Op(op) => self.rerun(&bmc, op, ctx),
                        Resume::WebUi => self.open_web_interface(&bmc, ctx),
                    }
                }
                Err(e) => self.notice = Some(e.to_string()),
            }
            close = true;
        }
        if !(close || response.should_close()) {
            self.net.host_key = Some(dialog);
        }
    }

    /// Closes the forwards and the jump host connections (application exit).
    pub(super) fn net_shutdown(&mut self) {
        let net = self.shared.net.clone();
        let _ = self.deps.runtime.block_on(async move {
            tokio::time::timeout(std::time::Duration::from_secs(5), net.close_all()).await
        });
    }
}
