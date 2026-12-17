//! The main window. This file holds the frame (menus, toolbar, message
//! pump); the parts live in the modules below.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;

use bmcview_core::audit::AuditLog;
use bmcview_core::config::{Bmc, Config, Layout, Theme};
use bmcview_core::credentials::Resolver;
use bmcview_core::guard::{Clock, SystemClock};
use bmcview_core::paths::Paths;
use bmcview_core::secrets::SecretStore;
use bmcview_core::tofu::{self, PinStore};
use bmcview_driver_api::{Capabilities, Registry};
use eframe::egui;

use crate::i18n::{tr, tr_args};

mod app_icon;
mod aspect;
mod audit_ui;
mod bulk_ui;
mod clip;
mod console;
mod diagnose_ui;
mod dialogs;
mod find;
mod fleet_ui;
mod fx;
mod import_ui;
mod install;
mod inventory;
mod keys;
mod leftovers;
mod list;
mod manage;
mod media;
mod menu;
mod net;
mod paste;
mod pick;
mod prefs_ui;
mod profiles;
mod proxies_ui;
mod record_ui;
mod remote;
mod repin_ui;
mod scan_ui;
mod serial_ui;
mod shot;
mod side;
mod tools;
mod type_icon;
mod update_ui;
mod urlmount;
mod wall;
mod watch_ui;
mod work;

pub use app_icon::app_icon;
pub use menu::{Mark, Menu, MenuItem, QUIT, SystemMenu};
#[doc(hidden)]
pub use net::Spawner;
#[doc(hidden)]
pub use pick::{Chosen, FilePicker};
pub use remote::SignInWindow;

// The command line and the link handler see the window's request path
// through these two; their files live with the rest of that code.
#[path = "cli/engine.rs"]
pub(crate) mod headless;
#[path = "deeplink/ask.rs"]
mod link;

use work::{Failure, Msg, Op, Shared};

/// Everything the window needs from outside; tests pass their own.
pub struct Deps {
    pub paths: Paths,
    pub secrets: Arc<dyn SecretStore>,
    pub pins: Arc<PinStore>,
    pub registry: Registry,
    pub runtime: tokio::runtime::Handle,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    Favourites,
    All,
    Media,
    Audit,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sort {
    Name,
    Host,
}

/// What we know about the stored password of one BMC.
#[derive(Clone, PartialEq, Eq)]
enum Cred {
    Stored,
    Missing,
    Unavailable(String),
}

/// Where closing the main window stands.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Quit {
    No,
    /// ISO images are mounted: the user is asked first.
    Asking,
    /// Waiting for the BMCs to confirm the ejects.
    Ejecting,
    Ready,
}

pub struct MainUi {
    deps: Deps,
    shared: Arc<Shared>,
    config: Config,
    section: Section,
    sort: Sort,
    search: String,
    /// Driver id to show, empty = all.
    type_filter: String,
    creds: HashMap<String, Cred>,
    form: Option<dialogs::Form>,
    confirm_delete: Option<String>,
    cert: Option<dialogs::CertDialog>,
    problem: Option<dialogs::Problem>,
    notice: Option<String>,
    rx: mpsc::Receiver<Msg>,
    /// Open consoles, by BMC id.
    sessions: BTreeMap<String, console::Session>,
    /// Mounted ISO images, by BMC id.
    mounts: BTreeMap<String, media::Mount>,
    mount_form: Option<media::MountForm>,
    /// The BMC whose management view fills the window.
    manage: Option<manage::Manage>,
    confirm: Option<manage::Confirm>,
    quit: Quit,
    /// The merged list, the search over it and the views built on them.
    inv: inventory::Inventory,
    /// A link or `bmcview open` handed over at start.
    pending: Option<link::Pending>,
    /// What the console features keep beside the sessions.
    cx: console::Extras,
    /// Proxies, authorities and the questions about jump host keys.
    net: net::NetUi,
    /// The status dots, the scan, the diagnosis and the watches.
    fleet: fleet_ui::FleetUi,
    /// URL mounts, leftover sessions, the install flow, bulk actions and
    /// the serial console.
    fx: fx::Fx,
    /// Servers that list BMCs and hand out their logins.
    remote: remote::RemoteUi,
    /// The check for a newer version.
    update: update_ui::UpdateUi,
    /// The menu bar of the system, where the menus are shown there.
    system_menu: Option<Box<dyn SystemMenu>>,
    /// The title the main window was last given.
    title: String,
}

/// What a test may want to know about one console window.
#[doc(hidden)]
#[derive(Debug, Clone, PartialEq)]
pub struct ConsoleFacts {
    /// How often a picture was handed to the graphics card.
    pub uploads: u64,
    /// Size of the texture on screen.
    pub texture: Option<[usize; 2]>,
    /// Where the picture is drawn.
    pub picture: Option<egui::Rect>,
    pub first_frame: Option<Duration>,
    /// The console has a window of its own; without one it shows on its
    /// entry in the main window.
    pub in_window: bool,
}

impl MainUi {
    pub fn new(deps: Deps) -> Self {
        Self::with_clock(deps, Arc::new(SystemClock))
    }

    /// As [`MainUi::new`], with the clock the login guard counts a BMC's
    /// waiting time on. Tests move that clock instead of waiting.
    pub fn with_clock(deps: Deps, clock: Arc<dyn Clock>) -> Self {
        let (config, notice) = match Config::load(&deps.paths.config_file()) {
            Ok(c) => (c, None),
            // Keep the unreadable file as it is: nothing is saved until the
            // user changes something.
            Err(e) => (Config::default(), Some(e.to_string())),
        };
        let (tx, rx) = mpsc::channel();
        // A profile whose password is typed asks through a dialog of this
        // window.
        let (prompts, prompter) = profiles::Prompts::new();
        let resolver = Arc::new(Resolver::new(deps.secrets.clone(), prompter));
        let inv = inventory::Inventory::new(&deps.paths, &config, prompts);
        let cx = console::Extras::new(&deps.paths, clock.clone());
        let fleet_clock = clock.clone();
        let update = update_ui::UpdateUi::new(clock.clone());
        let shared = Arc::new(Shared::new(
            deps.registry.clone(),
            deps.pins.clone(),
            resolver,
            AuditLog::new(&deps.paths.audit_file()),
            clock,
            tx,
            Arc::new(net::Net::new(deps.secrets.clone(), deps.pins.clone())),
        ));
        let fleet = fleet_ui::FleetUi::new(&shared, fleet_clock);
        let fx = fx::Fx::new(&deps.paths, &shared);
        Self {
            deps,
            shared,
            config,
            section: Section::All,
            sort: Sort::Name,
            search: String::new(),
            type_filter: String::new(),
            creds: HashMap::new(),
            form: None,
            confirm_delete: None,
            cert: None,
            problem: None,
            notice,
            rx,
            sessions: BTreeMap::new(),
            mounts: BTreeMap::new(),
            mount_form: None,
            manage: None,
            confirm: None,
            quit: Quit::No,
            inv,
            pending: None,
            cx,
            net: net::NetUi::default(),
            fleet,
            fx,
            remote: remote::RemoteUi::default(),
            update,
            system_menu: None,
            title: String::new(),
        }
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    #[doc(hidden)]
    pub fn console_facts(&self, bmc_id: &str) -> Option<ConsoleFacts> {
        self.sessions.get(bmc_id).map(console::Session::facts)
    }

    /// True once the window may close: nothing is mounted any more.
    #[doc(hidden)]
    pub fn ready_to_quit(&self) -> bool {
        self.quit == Quit::Ready
    }

    fn refresh_cred(&mut self, id: &str) {
        let state = match self.deps.secrets.has(id) {
            Ok(true) => Cred::Stored,
            Ok(false) => Cred::Missing,
            Err(e) => Cred::Unavailable(e.to_string()),
        };
        self.creds.insert(id.to_owned(), state);
    }

    fn save_config(&mut self) {
        if let Err(e) = self.config.save(&self.deps.paths.config_file()) {
            tracing::error!(error = %e, "saving the config failed");
            self.notice = Some(e.to_string());
        }
        self.inv.stale = true;
    }

    fn endpoint_of(&self, bmc: &Bmc) -> String {
        tofu::endpoint(&bmc.host, self.shared.port_of(bmc))
    }

    fn badge_of(&self, bmc: &Bmc) -> String {
        match self.deps.registry.get(&bmc.driver) {
            Some(d) => d.descriptor().badge.to_owned(),
            None if bmc.driver.is_empty() => tr("card.type-unknown"),
            None => tr_args("card.driver-missing", &[("id", &bmc.driver)]),
        }
    }

    /// What the driver of an entry can do; nothing when it is not known.
    fn caps_of(&self, bmc: &Bmc) -> Capabilities {
        self.deps
            .registry
            .get(&bmc.driver)
            .map(|d| d.descriptor().capabilities)
            .unwrap_or(Capabilities::NONE)
    }

    /// Starts `op` for a BMC on the runtime; the answer comes as messages.
    fn start(&mut self, bmc: &Bmc, op: Op) {
        if op.is_management()
            && let Some(m) = &mut self.manage
            && m.bmc_id == bmc.id
        {
            m.busy += 1;
        }
        // An entry of a remote source gets its address and login first.
        if self.remote_start(bmc, &op) {
            return;
        }
        let shared = self.shared.clone();
        // With the shared catalog underneath: an entry may name a profile
        // or a proxy that only the catalog has.
        let config = self.inv.merged.as_config().clone();
        let bmc = bmc.clone();
        self.deps.runtime.spawn(async move {
            shared.execute(&config, &bmc, op).await;
        });
    }

    fn drain(&mut self, ctx: &egui::Context) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                Msg::Cert {
                    bmc_id,
                    endpoint,
                    result,
                } => self.cert_checked(&bmc_id, &endpoint, result),
                Msg::Detected { bmc_id, driver } => self.detected(&bmc_id, &driver),
                Msg::Failed { bmc, op, failure } => self.failed(bmc, op, failure),
                // A console or a mount that worked also tells the dot that the
                // BMC answers.
                Msg::Console { bmc_id, console } => {
                    self.fleet.seen(&bmc_id);
                    self.attach_console(&bmc_id, console, ctx);
                }
                Msg::Mounted {
                    bmc_id,
                    media,
                    addr,
                    server,
                } => {
                    self.fleet.seen(&bmc_id);
                    self.mounted(&bmc_id, media, addr, server);
                }
                Msg::Ejected { bmc, result } => self.ejected(&bmc, result),
                Msg::Manage { bmc_id, update } => {
                    // What a BMC reports about itself also feeds the list.
                    if let work::Update::Info(info) = &update {
                        self.remember_info(&bmc_id, info);
                    }
                    self.manage_update(&bmc_id, update);
                }
                Msg::Pasted {
                    bmc_id,
                    typed,
                    total,
                    error,
                } => self.pasted(&bmc_id, typed, total, error),
                Msg::Finished { bmc_id, op } => {
                    if op.is_management()
                        && let Some(m) = &mut self.manage
                        && m.bmc_id == bmc_id
                    {
                        m.busy = m.busy.saturating_sub(1);
                    }
                    if matches!(op, Op::Mount { .. })
                        && let Some(mount) = self.mounts.get(&bmc_id)
                        && mount.is_pending()
                    {
                        self.mounts.remove(&bmc_id);
                    }
                }
            }
        }
        if self.quit == Quit::Ejecting && self.mounts.is_empty() {
            self.quit = Quit::Ready;
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }

    /// The probe recognised another type than the entry named.
    fn detected(&mut self, bmc_id: &str, driver: &str) {
        let Some(mut bmc) = self.config.get(bmc_id).cloned() else {
            self.remote_detected(bmc_id, driver);
            return;
        };
        if bmc.driver == driver {
            return;
        }
        bmc.driver = driver.to_owned();
        let title = bmc.title().to_owned();
        if self.config.upsert(bmc).is_ok() {
            self.save_config();
            let name = self
                .deps
                .registry
                .get(driver)
                .map(|d| d.descriptor().name)
                .unwrap_or(driver);
            self.notice = Some(tr_args(
                "notice.detected",
                &[("title", &title), ("type", name)],
            ));
        }
    }

    /// A request did not happen or did not work.
    fn failed(&mut self, bmc: Bmc, op: Op, failure: Failure) {
        if op == Op::Connect && self.reconnect_failed(&bmc.id, &failure) {
            return;
        }
        if op == Op::Connect
            && self
                .sessions
                .get(&bmc.id)
                .is_some_and(console::Session::is_connecting)
        {
            self.sessions.remove(&bmc.id);
        }
        match failure {
            Failure::Trust { endpoint, checked } => {
                self.cert = Some(dialogs::CertDialog::decide(&bmc, endpoint, checked, op));
            }
            Failure::HostKey { proxy, verdict } => self.host_key_failed(bmc, op, *proxy, *verdict),
            failure => {
                if matches!(op, Op::Mount { .. }) || matches!(self.quit, Quit::Ejecting) {
                    self.quit = Quit::No;
                }
                self.problem = Some(dialogs::Problem { bmc, failure });
            }
        }
    }

    /// The main window is asked to close. With ISO images mounted the user
    /// decides first; the BMC would be left with a drive whose image is gone.
    pub fn request_quit(&mut self, ctx: &egui::Context) {
        if self.quit == Quit::Ready {
            return;
        }
        if self.mounts.is_empty() {
            self.quit = Quit::Ready;
            return;
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        if self.quit == Quit::No {
            self.quit = Quit::Asking;
        }
    }

    /// Leaves every console and ejects every image, waiting a bounded time.
    /// For when the application ends.
    pub fn shutdown(&mut self) {
        self.net_shutdown();
        self.remote_shutdown();
        let mut tasks = Vec::new();
        for (_, session) in std::mem::take(&mut self.sessions) {
            if let Some(task) = self.leave_session(session) {
                tasks.push(task);
            }
        }
        let ids: Vec<String> = self.mounts.keys().cloned().collect();
        for id in ids {
            if let Some(task) = self.eject(&id) {
                tasks.push(task);
            }
        }
        self.fx_shutdown(&mut tasks);
        if tasks.is_empty() {
            return;
        }
        let all = async move {
            for task in tasks {
                let _ = task.await;
            }
        };
        let _ = self
            .deps
            .runtime
            .block_on(async { tokio::time::timeout(Duration::from_secs(25), all).await });
    }

    // ---- drawing -------------------------------------------------------

    pub fn show(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        self.shared.set_context(&ctx);
        self.drain(&ctx);
        self.remote_tick(&ctx);
        self.drain_detect();
        self.refresh_inventory(&ctx);
        self.fleet_tick(&ctx);
        self.update_tick(&ctx);
        ctx.set_theme(match self.config.settings.theme {
            Theme::System => egui::ThemePreference::System,
            Theme::Dark => egui::ThemePreference::Dark,
            Theme::Light => egui::ThemePreference::Light,
        });
        if ui.input(|i| i.viewport().close_requested()) {
            self.request_quit(&ctx);
        }

        self.menu_frame(ui);
        self.active_bar(ui);
        self.fleet_panels(ui);
        if !self.tabbed().is_empty() {
            egui::Panel::top("console-tabs").show(ui, |ui| self.tab_bar(ui));
        }
        let tab = self.chosen_tab();
        let lists = tab.is_none()
            && matches!(
                self.section,
                Section::Favourites | Section::All | Section::Media
            );
        if self.manage.is_none() && lists {
            egui::Panel::top("toolbar").show(ui, |ui| self.toolbar(ui));
        }
        egui::CentralPanel::default().show(ui, |ui| {
            if let Some(text) = self.notice.clone() {
                ui.horizontal_wrapped(|ui| {
                    ui.colored_label(ui.visuals().warn_fg_color, text);
                    if ui.small_button(tr("notice.dismiss")).clicked() {
                        self.notice = None;
                    }
                });
                ui.separator();
            }
            self.update_line(ui);
            if let Some(id) = tab {
                self.tab_view(ui, id);
            } else if self.cx.wall {
                self.wall_view(ui);
            } else if self.manage.is_some() {
                self.manage_view(ui);
            } else {
                match self.section {
                    Section::Media => self.media_view(ui),
                    Section::Audit => self.audit_view(ui),
                    Section::Favourites | Section::All => self.bmc_list(ui),
                }
            }
        });

        self.go_to_dialog(&ctx);
        self.link_dialog(&ctx);
        self.form_dialog(&ctx);
        self.prompt_dialog(&ctx);
        self.settings_dialogs_frame(&ctx);
        self.delete_dialog(&ctx);
        self.mount_dialog(&ctx);
        self.confirm_dialog(&ctx);
        self.cert_dialog(&ctx);
        self.problem_dialog(&ctx);
        self.quit_dialog(&ctx);
        self.fleet_windows(&ctx);
        self.net_frame(&ctx);
        self.fx_frame(&ctx);
        self.console_windows(&ctx);

        // Console events and mount counters arrive without a wake-up.
        if !self.sessions.is_empty() || !self.mounts.is_empty() {
            ctx.request_repaint_after(Duration::from_millis(200));
        }
    }

    /// The one bar above a list: what is used all the time. The rest is in
    /// the menus.
    fn toolbar(&mut self, ui: &mut egui::Ui) {
        let fleet = self.fleet_shown();
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if ui.button(tr("toolbar.add")).clicked() {
                self.open_add();
            }
            ui.separator();
            // A long list starts as a table until the user picks.
            let shown = self.layout();
            let mut picked = shown;
            ui.selectable_value(&mut picked, Layout::Grid, tr("toolbar.grid"));
            ui.selectable_value(&mut picked, Layout::List, tr("toolbar.list"));
            if picked != shown {
                self.pick_layout(picked);
            }
            ui.separator();
            if fleet {
                self.fleet_filter(ui);
            }
            let filter_text = match self.deps.registry.get(&self.type_filter) {
                Some(d) => d.descriptor().badge.to_owned(),
                None => tr("toolbar.all-types"),
            };
            let combo_label = ui.label(tr("field.type"));
            egui::ComboBox::from_id_salt("type-filter")
                .selected_text(filter_text)
                .show_ui(ui, |ui| {
                    ui.selectable_value(
                        &mut self.type_filter,
                        String::new(),
                        tr("toolbar.all-types"),
                    );
                    for d in self.deps.registry.iter() {
                        let desc = d.descriptor();
                        ui.selectable_value(&mut self.type_filter, desc.id.to_owned(), desc.badge);
                    }
                })
                .response
                .labelled_by(combo_label.id);
            if fleet {
                ui.separator();
                self.fleet_refresh_button(ui);
                self.remote_sign_in_buttons(ui);
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.search)
                        .hint_text(tr("toolbar.search"))
                        .desired_width(180.0),
                );
                if fleet {
                    // What is left of the bar; cut off rather than wrapped.
                    ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                        self.fleet_notes(ui);
                    });
                }
            });
        });
        ui.add_space(6.0);
    }
}
