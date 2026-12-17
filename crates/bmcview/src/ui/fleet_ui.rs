//! The status dot of every entry, and what feeds it.
//!
//! Two sources, kept apart. The background check makes a TLS handshake per
//! BMC against its pinned certificate and nothing else: no request, no
//! login. It runs only while the window is open and the user has not
//! switched it off. Power and health need a login, so they are read only
//! when the user asks ("Refresh status"), through the bulk runner and the
//! lockout guard every other login goes through.
//!
//! The state the scan dialog, the diagnostics window and the watches keep
//! lives here as well, so that the main window carries one field for all
//! four.

use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::time::Duration;

use bmcview_core::config::{Bmc, Config};
use bmcview_core::credentials::guard_key;
use bmcview_core::fleet::{
    self, Dialer, Dot, Filter, Fleet, Member, NetDialer, Reach, Row, SortBy,
};
use bmcview_core::guard::Clock;
use bmcview_core::jobs::{CancelToken, JobTarget, Outcome, TargetResult};
use bmcview_core::tofu::{self, PinTrust};
use bmcview_core::watch::{Notification, WatchView, Watches};
use bmcview_driver_api::{Credentials, Driver, Error, ErrorKind, SystemInfo, Target};
use eframe::egui::{self, Color32, RichText, Sense, Stroke, vec2};

use super::work::Shared;
use super::{MainUi, Section, diagnose_ui, scan_ui, watch_ui};
use crate::i18n::{self, tr, tr_args};

/// How often the background loop looks for entries that are due. What is
/// due is decided by the fleet itself (once per five minutes per BMC,
/// sooner after a check that failed).
const TICK: Duration = Duration::from_secs(2);
/// Width and height of the dot.
pub(super) const DOT: f32 = 14.0;

pub(super) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// What the tasks of this module and its three neighbours report back.
pub(super) enum Told {
    Refreshed {
        results: Vec<TargetResult>,
        infos: HashMap<String, SystemInfo>,
    },
    Scan(scan_ui::Told),
    Diagnose(diagnose_ui::Told),
}

/// Sends to the window and wakes it.
#[derive(Clone)]
pub(super) struct Teller {
    tx: mpsc::Sender<Told>,
    ctx: Arc<Mutex<Option<egui::Context>>>,
}

impl Teller {
    pub fn send(&self, told: Told) {
        let _ = self.tx.send(told);
        self.wake();
    }

    pub fn wake(&self) {
        if let Some(ctx) = lock(&self.ctx).as_ref() {
            ctx.request_repaint();
        }
    }

    pub fn context(&self) -> Option<egui::Context> {
        lock(&self.ctx).clone()
    }
}

pub(super) struct FleetUi {
    /// Makes every connection of the status check, the scan and the
    /// diagnosis. Tests put a table of loopback addresses here.
    pub dialer: Arc<dyn Dialer>,
    clock: Arc<dyn Clock>,
    fleet: Arc<Fleet>,
    /// The background loop exists.
    started: bool,
    /// "The window is open and the background check is wanted."
    open: tokio::sync::watch::Sender<bool>,
    /// What the background loop checks, with the number of the build that
    /// made the list.
    members: Arc<Mutex<(u64, Vec<Member>)>>,
    members_key: Option<u64>,
    builds: u64,
    ids: HashSet<String>,
    filter: Filter,
    worst_first: bool,
    /// How many entries the list showed last.
    listed: usize,
    rx: mpsc::Receiver<Told>,
    teller: Teller,
    refreshing: usize,
    /// How the last refresh of an entry ended.
    outcomes: HashMap<String, Outcome>,
    summary: Option<String>,
    pub scan: Option<scan_ui::ScanDialog>,
    pub diagnose: Option<diagnose_ui::Window>,
    pub watches: Watches,
    /// What the watches told and the user has not dismissed yet.
    pub notes: Arc<Mutex<Vec<Notification>>>,
}

impl FleetUi {
    pub fn new(shared: &Arc<Shared>, clock: Arc<dyn Clock>) -> Self {
        let (tx, rx) = mpsc::channel();
        let teller = Teller {
            tx,
            ctx: Arc::default(),
        };
        let dialer: Arc<dyn Dialer> = Arc::new(NetDialer);
        let notes: Arc<Mutex<Vec<Notification>>> = Arc::default();
        let wake = teller.clone();
        let watches = Watches::new(
            shared.guard.clone(),
            Arc::new(watch_ui::InApp::new(notes.clone(), teller.clone())),
        )
        .on_change(Arc::new(move || wake.wake()));
        Self {
            fleet: Arc::new(Fleet::with_clock(
                dialer.clone(),
                shared.pins.clone(),
                shared.guard.clone(),
                clock.clone(),
            )),
            dialer,
            clock,
            started: false,
            open: tokio::sync::watch::Sender::new(false),
            members: Arc::default(),
            members_key: None,
            builds: 0,
            ids: HashSet::new(),
            filter: Filter::All,
            worst_first: false,
            listed: 0,
            rx,
            teller,
            refreshing: 0,
            outcomes: HashMap::new(),
            summary: None,
            scan: None,
            diagnose: None,
            watches,
            notes,
        }
    }

    pub fn teller(&self) -> Teller {
        self.teller.clone()
    }

    /// The status of the fleet, for a task that finds a BMC answering.
    pub fn fleet(&self) -> Arc<Fleet> {
        self.fleet.clone()
    }

    /// A connection to this BMC worked just now: its dot says so.
    pub fn seen(&self, bmc_id: &str) {
        self.fleet.seen(bmc_id);
    }
}

// ---- what a task needs to reach a BMC ---------------------------------------
//
// None of these contacts anything.

/// Where a BMC is: host, port, its pin as the only trust, its proxy.
pub(super) async fn target_of(
    shared: &Arc<Shared>,
    config: &Config,
    bmc: &Bmc,
) -> Result<Target, Error> {
    let proxy = shared.proxy(config, bmc).await?;
    let trust = Arc::new(PinTrust(shared.pins.clone()));
    Ok(Target::new(bmc.host.clone(), shared.port_of(bmc), trust)
        .with_proxy(proxy)
        .with_sessions(shared.ledger.get().cloned()))
}

/// A login is only sent to a BMC whose certificate the user has accepted.
pub(super) fn pinned(shared: &Shared, bmc: &Bmc) -> Result<(), Error> {
    let endpoint = tofu::endpoint(&bmc.host, shared.port_of(bmc));
    match shared.pins.get(&endpoint) {
        Some(_) => Ok(()),
        None => Err(Error::new(
            ErrorKind::Certificate,
            "the certificate of this BMC is not trusted yet",
        )),
    }
}

pub(super) fn driver_of(shared: &Shared, bmc: &Bmc) -> Result<Arc<dyn Driver>, Error> {
    shared.registry.get(&bmc.driver).cloned().ok_or_else(|| {
        Error::new(
            ErrorKind::Unsupported,
            "the type of this BMC is not known yet",
        )
    })
}

/// The credential of a BMC and the key the lockout guard knows it by.
pub(super) async fn credentials_of(
    shared: &Arc<Shared>,
    config: &Arc<Config>,
    bmc: &Bmc,
) -> Result<(Credentials, String), Error> {
    let (this, config, entry) = (shared.clone(), config.clone(), bmc.clone());
    let resolved = tokio::task::spawn_blocking(move || this.resolver.resolve(&config, &entry))
        .await
        .map_err(|e| Error::new(ErrorKind::Local, e.to_string()))?
        .map_err(|e| e.to_error())?;
    Ok((resolved.credentials(), resolved.guard_key))
}

/// The login and the read of one refresh.
async fn read_one(
    shared: &Arc<Shared>,
    config: &Arc<Config>,
    bmc: &Bmc,
) -> Result<fleet::Reading, Error> {
    pinned(shared, bmc)?;
    // An entry of a server: its login is fetched now, and what was handed
    // out may name another address than the list did.
    let _hold = shared.lender.hold(bmc);
    let bmc = &shared.lender.ensure(shared, bmc).await?;
    pinned(shared, bmc)?;
    let driver = driver_of(shared, bmc)?;
    let target = target_of(shared, config, bmc).await?;
    let (creds, _) = credentials_of(shared, config, bmc).await?;
    fleet::read(driver.as_ref(), &target, &creds).await
}

// ---- texts --------------------------------------------------------------------

pub(super) fn dot_text(dot: Dot) -> String {
    tr(match dot {
        Dot::CertificateChanged => "fleet.dot.certificate-changed",
        Dot::Unreachable => "fleet.dot.unreachable",
        Dot::Critical => "fleet.dot.critical",
        Dot::Warning => "fleet.dot.warning",
        Dot::NotTrusted => "fleet.dot.not-trusted",
        Dot::Unknown => "fleet.dot.unknown",
        Dot::Off => "fleet.dot.off",
        Dot::Reachable => "fleet.dot.reachable",
    })
}

fn filter_text(filter: Filter) -> String {
    match filter {
        Filter::All => tr("fleet.filter-all"),
        Filter::Problems => tr("fleet.filter-problems"),
        Filter::Only(dot) => dot_text(dot),
    }
}

/// What can be picked in the status filter.
const FILTERS: [Filter; 10] = [
    Filter::All,
    Filter::Problems,
    Filter::Only(Dot::CertificateChanged),
    Filter::Only(Dot::Unreachable),
    Filter::Only(Dot::Critical),
    Filter::Only(Dot::Warning),
    Filter::Only(Dot::NotTrusted),
    Filter::Only(Dot::Unknown),
    Filter::Only(Dot::Off),
    Filter::Only(Dot::Reachable),
];

fn dot_colour(dot: Dot) -> Color32 {
    match dot {
        Dot::CertificateChanged => Color32::from_rgb(200, 60, 200),
        Dot::Unreachable => Color32::from_rgb(210, 50, 50),
        Dot::Critical => Color32::from_rgb(235, 90, 30),
        Dot::Warning => Color32::from_rgb(225, 180, 30),
        Dot::NotTrusted => Color32::from_rgb(70, 130, 220),
        Dot::Unknown | Dot::Off => Color32::from_gray(140),
        Dot::Reachable => Color32::from_rgb(60, 170, 80),
    }
}

/// "3 min ago" for a time that has passed.
pub(super) fn age_text(age: Duration) -> String {
    let minutes = age.as_secs() / 60;
    let (key, count) = match minutes {
        0 => return tr("age.now"),
        1..60 => ("age.minutes", minutes),
        60..1440 => ("age.hours", minutes / 60),
        _ => ("age.days", minutes / 1440),
    };
    tr_args(key, &[("count", &count.to_string())])
}

impl MainUi {
    /// Once per frame: keeps the background loop told what there is to
    /// check and whether it may, and takes what the tasks report.
    pub(super) fn fleet_tick(&mut self, ctx: &egui::Context) {
        {
            let mut slot = lock(&self.fleet.teller.ctx);
            if slot.is_none() {
                *slot = Some(ctx.clone());
            }
        }
        let minimized = ctx.input(|i| i.viewport().minimized).unwrap_or(false);
        let open = !self.config.settings.background_check_off && !minimized;
        self.fleet.open.send_if_modified(|was| {
            let changed = *was != open;
            *was = open;
            changed
        });
        let key = self.fleet_members_key();
        if self.fleet.members_key != Some(key) {
            self.fleet.members_key = Some(key);
            self.fleet_build_members();
        }
        while let Ok(told) = self.fleet.rx.try_recv() {
            match told {
                Told::Refreshed { results, infos } => self.fleet_refreshed(results, infos),
                Told::Scan(told) => self.scan_told(told),
                Told::Diagnose(told) => self.diagnose_told(told),
            }
        }
        // A console that is up is a connection that works: its BMC is not
        // shown as unreachable, and needs no check of its own meanwhile.
        for (bmc_id, session) in &self.sessions {
            if session.is_live() {
                self.fleet.seen(bmc_id);
            }
        }
        self.watch_tick(ctx);
    }

    /// Changes whenever the list of members would.
    fn fleet_members_key(&self) -> u64 {
        let mut hasher = DefaultHasher::new();
        for bmc in self.inv.merged.bmcs() {
            (&bmc.id, bmc.title(), &bmc.host, self.shared.port_of(bmc)).hash(&mut hasher);
            bmc.proxy.hash(&mut hasher);
            // A target made for one sign-in is of no use to the next.
            self.shared.net.relayed_mark(&bmc.id).hash(&mut hasher);
        }
        for proxy in &self.inv.merged.as_config().proxies {
            (&proxy.name, &proxy.host, proxy.port, &proxy.username).hash(&mut hasher);
        }
        hasher.finish()
    }

    /// Builds the member list off the UI thread (a proxy may need its
    /// password from the keychain). The first build also starts the loop.
    fn fleet_build_members(&mut self) {
        let bmcs: Vec<Bmc> = self.inv.merged.bmcs().to_vec();
        let ids: HashSet<String> = bmcs.iter().map(|b| b.id.clone()).collect();
        for gone in self.fleet.ids.difference(&ids) {
            self.fleet.fleet.forget(gone);
            self.fleet.outcomes.remove(gone);
        }
        self.fleet.ids = ids;
        self.fleet.builds += 1;
        let serial = self.fleet.builds;
        let first = !self.fleet.started;
        self.fleet.started = true;
        let shared = self.shared.clone();
        let config = self.inv.merged.as_config().clone();
        let slot = self.fleet.members.clone();
        let fleet = self.fleet.fleet.clone();
        let open = self.fleet.open.subscribe();
        let teller = self.fleet.teller();
        self.deps.runtime.spawn(async move {
            let mut members = Vec::with_capacity(bmcs.len());
            for bmc in &bmcs {
                // An entry whose proxy cannot be used is left out: it must
                // not be reached around its proxy.
                match target_of(&shared, &config, bmc).await {
                    Ok(target) => members.push(Member {
                        bmc_id: bmc.id.clone(),
                        label: bmc.title().to_owned(),
                        target,
                    }),
                    Err(e) => tracing::debug!(bmc = %bmc.id, error = %e, "not status-checked"),
                }
            }
            {
                let mut slot = lock(&slot);
                if slot.0 < serial {
                    *slot = (serial, members);
                }
            }
            if first {
                let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(move || teller.wake());
                fleet
                    .run(move || lock(&slot).1.clone(), open, TICK, Some(wake))
                    .await;
            }
        });
    }

    /// The list as the status filter and "worst first" want it.
    pub(super) fn fleet_arrange(&mut self, list: &[usize]) -> Vec<usize> {
        let arranged = if self.fleet.filter == Filter::All && !self.fleet.worst_first {
            list.to_vec()
        } else {
            let snapshot = self.fleet.fleet.snapshot();
            let bmcs = self.inv.merged.bmcs();
            // The row carries the position in the merged list as its id and
            // the place in the list as its label, so that entries of one
            // kind keep the order the list had.
            let rows: Vec<Row> = list
                .iter()
                .enumerate()
                .filter_map(|(place, position)| {
                    let bmc = bmcs.get(*position)?;
                    Some(Row {
                        bmc_id: position.to_string(),
                        label: format!("{place:010}"),
                        status: snapshot.get(&bmc.id).cloned().unwrap_or_default(),
                    })
                })
                .collect();
            let sort = if self.fleet.worst_first {
                SortBy::Dot
            } else {
                SortBy::Label
            };
            fleet::arrange(rows, self.fleet.filter, sort)
                .into_iter()
                .filter_map(|row| row.bmc_id.parse().ok())
                .collect()
        };
        self.fleet.listed = arranged.len();
        arranged
    }

    /// The ids of the entries the list shows now.
    fn fleet_listed_ids(&mut self) -> Vec<String> {
        let list = if self.inv.find.show_unknown {
            self.inv.unknown.clone()
        } else {
            self.inv.visible.clone()
        };
        let arranged = self.fleet_arrange(&list);
        let bmcs = self.inv.merged.bmcs();
        arranged
            .iter()
            .filter_map(|position| Some(bmcs.get(*position)?.id.clone()))
            .collect()
    }

    /// The explicit refresh: one login per entry, guarded.
    pub(super) fn fleet_refresh(&mut self, ids: Vec<String>) {
        let bmcs: Vec<Bmc> = ids
            .iter()
            .filter_map(|id| self.entry(id).cloned())
            .collect();
        if bmcs.is_empty() {
            return;
        }
        let targets: Vec<JobTarget> = bmcs
            .iter()
            .map(|bmc| JobTarget {
                bmc_id: bmc.id.clone(),
                label: bmc.title().to_owned(),
                key: Some(guard_key(bmc)),
            })
            .collect();
        for bmc in &bmcs {
            self.fleet.outcomes.remove(&bmc.id);
        }
        let by_id: Arc<HashMap<String, Bmc>> =
            Arc::new(bmcs.into_iter().map(|b| (b.id.clone(), b)).collect());
        let shared = self.shared.clone();
        let config = Arc::new(self.inv.merged.as_config().clone());
        let fleet = self.fleet.fleet.clone();
        let teller = self.fleet.teller();
        self.fleet.refreshing += 1;
        self.fleet.summary = None;
        self.deps.runtime.spawn(async move {
            let read = move |job: JobTarget| {
                let (shared, config, by_id) = (shared.clone(), config.clone(), by_id.clone());
                async move {
                    let Some(bmc) = by_id.get(&job.bmc_id) else {
                        return Err(Error::new(ErrorKind::Local, "the entry is gone"));
                    };
                    read_one(&shared, &config, bmc).await
                }
            };
            let done = fleet.refresh(targets, CancelToken::new(), None, read).await;
            teller.send(Told::Refreshed {
                results: done.results,
                infos: done.infos,
            });
        });
    }

    fn fleet_refreshed(&mut self, results: Vec<TargetResult>, infos: HashMap<String, SystemInfo>) {
        self.fleet.refreshing = self.fleet.refreshing.saturating_sub(1);
        for (id, info) in &infos {
            self.remember_info(id, info);
        }
        let ok = results
            .iter()
            .filter(|r| matches!(r.outcome, Outcome::Ok))
            .count();
        let failed = results.len() - ok;
        for result in results {
            self.fleet
                .outcomes
                .insert(result.target.bmc_id, result.outcome);
        }
        self.fleet.summary = Some(tr_args(
            "fleet.refreshed",
            &[("ok", &ok.to_string()), ("failed", &failed.to_string())],
        ));
    }

    /// The notifications and watches.
    pub(super) fn fleet_panels(&mut self, ui: &mut egui::Ui) {
        self.watch_panel(ui);
    }

    /// Whether the window shows a list of BMCs with their status.
    pub(super) fn fleet_shown(&self) -> bool {
        matches!(self.section, Section::Favourites | Section::All)
            && self.manage.is_none()
            && !self.cx.wall
    }

    /// The status filter, in the bar above the list.
    pub(super) fn fleet_filter(&mut self, ui: &mut egui::Ui) {
        let combo_label = ui.label(tr("fleet.filter"));
        egui::ComboBox::from_id_salt("fleet-filter")
            .selected_text(filter_text(self.fleet.filter))
            .show_ui(ui, |ui| {
                for filter in FILTERS {
                    ui.selectable_value(&mut self.fleet.filter, filter, filter_text(filter));
                }
            })
            .response
            .labelled_by(combo_label.id);
    }

    /// The text of "refresh what is listed", for the bar and the menu.
    pub(super) fn fleet_refresh_text(&self) -> String {
        let count = self.fleet.listed;
        tr_args("fleet.refresh-listed", &[("count", &count.to_string())])
    }

    /// Whether a refresh of what is listed can start now.
    pub(super) fn fleet_can_refresh(&self) -> bool {
        self.fleet.listed > 0 && self.fleet.refreshing == 0
    }

    pub(super) fn fleet_refresh_listed(&mut self) {
        let ids = self.fleet_listed_ids();
        self.fleet_refresh(ids);
    }

    pub(super) fn fleet_refresh_button(&mut self, ui: &mut egui::Ui) {
        let text = self.fleet_refresh_text();
        if ui
            .add_enabled(self.fleet_can_refresh(), egui::Button::new(text))
            .on_hover_text(tr("fleet.refresh-hover"))
            .clicked()
        {
            self.fleet_refresh_listed();
        }
    }

    /// How the last refresh went and whether the background check runs.
    pub(super) fn fleet_notes(&mut self, ui: &mut egui::Ui) {
        let note = |ui: &mut egui::Ui, text: &str| {
            ui.add(egui::Label::new(RichText::new(text).weak()).truncate());
        };
        if self.fleet.refreshing != 0 {
            ui.spinner();
            note(ui, &tr("fleet.refreshing"));
        } else if let Some(summary) = &self.fleet.summary {
            note(ui, summary);
        }
        if self.config.settings.background_check_off {
            note(ui, &tr("fleet.background-off"));
        }
    }

    pub(super) fn worst_first(&self) -> bool {
        self.fleet.worst_first
    }

    pub(super) fn toggle_worst_first(&mut self) {
        self.fleet.worst_first = !self.fleet.worst_first;
    }

    /// The entries of the per-BMC menu that belong to this module and its
    /// neighbours.
    pub(super) fn fleet_menu(&mut self, ui: &mut egui::Ui, bmc: &Bmc) {
        if ui.button(tr("menu.diagnose")).clicked() {
            self.open_diagnose(bmc);
        }
        if ui
            .button(tr("menu.refresh-status"))
            .on_hover_text(tr("fleet.refresh-hover"))
            .clicked()
        {
            self.fleet_refresh(vec![bmc.id.clone()]);
        }
        self.watch_menu(ui, bmc);
    }

    /// The dot of one entry.
    pub(super) fn fleet_dot(&mut self, ui: &mut egui::Ui, bmc: &Bmc) {
        let status = self.fleet.fleet.status(&bmc.id);
        let dot = status.dot();
        let (rect, response) = ui.allocate_exact_size(vec2(DOT, DOT), Sense::hover());
        let colour = dot_colour(dot);
        let radius = DOT / 2.0 - 2.0;
        // Not by colour alone: what is not known or switched off is a ring.
        if matches!(dot, Dot::Unknown | Dot::Off) {
            ui.painter()
                .circle_stroke(rect.center(), radius, Stroke::new(1.5, colour));
        } else {
            ui.painter().circle_filled(rect.center(), radius, colour);
        }
        let label = tr_args(
            "fleet.dot-label",
            &[("name", bmc.title()), ("state", &dot_text(dot))],
        );
        response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Label, true, &label));
        if response.hovered() {
            let lines = self.fleet_lines(bmc, &status);
            response.on_hover_ui(|ui| {
                for (strong, line) in lines {
                    let text = RichText::new(line);
                    ui.label(if strong { text.strong() } else { text });
                }
            });
        }
    }

    /// Everything known about the status of an entry, a line each.
    fn fleet_lines(&self, bmc: &Bmc, status: &fleet::Status) -> Vec<(bool, String)> {
        let now = self.fleet.fleet.now();
        let ago = |at: std::time::Instant| age_text(now.saturating_duration_since(at));
        let mut lines = vec![(true, dot_text(status.dot()))];
        match &status.reach {
            Reach::Unreachable(kind) => lines.push((false, i18n::error_title(*kind))),
            Reach::CertificateChanged { pinned, presented } => lines.push((
                false,
                tr_args(
                    "fleet.reach-changed",
                    &[("pinned", pinned), ("presented", presented)],
                ),
            )),
            Reach::NotTrusted { fingerprint } => lines.push((
                false,
                tr_args("fleet.reach-presents", &[("fingerprint", fingerprint)]),
            )),
            Reach::Unknown | Reach::Reachable => {}
        }
        lines.push((
            false,
            match status.checked_at {
                Some(at) => tr_args("fleet.checked", &[("age", &ago(at))]),
                None if self.config.settings.background_check_off => tr("fleet.not-checked-off"),
                None => tr("fleet.not-checked"),
            },
        ));
        match status.refreshed_at {
            Some(at) => {
                if let Some(power) = status.power {
                    lines.push((
                        false,
                        tr_args(
                            "fleet.power",
                            &[("state", &i18n::power_state(power)), ("age", &ago(at))],
                        ),
                    ));
                }
                if let Some(health) = status.health {
                    lines.push((
                        false,
                        tr_args(
                            "fleet.health",
                            &[("state", &i18n::severity(health)), ("age", &ago(at))],
                        ),
                    ));
                }
            }
            None => lines.push((false, tr("fleet.not-refreshed"))),
        }
        match self.fleet.outcomes.get(&bmc.id) {
            Some(Outcome::Failed { kind, detail }) => {
                lines.push((
                    false,
                    tr_args(
                        "fleet.refresh-failed",
                        &[("reason", &i18n::error_title(*kind))],
                    ),
                ));
                if !detail.is_empty() {
                    lines.push((false, detail.clone()));
                }
            }
            Some(Outcome::NotRun(reason) | Outcome::Skipped(reason)) => {
                lines.push((
                    false,
                    tr_args("fleet.refresh-not-run", &[("reason", reason)]),
                ));
            }
            Some(Outcome::Ok | Outcome::Cancelled) | None => {}
        }
        lines
    }

    /// The scan dialog and the diagnostics window.
    pub(super) fn fleet_windows(&mut self, ctx: &egui::Context) {
        self.scan_dialog(ctx);
        self.diagnose_window(ctx);
    }

    // ---- for tests -----------------------------------------------------------

    /// Replaces what makes the connections of the status check, the scan,
    /// the diagnosis and the "reachable" watch. Before the first frame.
    #[doc(hidden)]
    pub fn set_fleet_dialer(&mut self, dialer: Arc<dyn Dialer>) {
        assert!(!self.fleet.started, "the status check has started already");
        self.fleet.fleet = Arc::new(Fleet::with_clock(
            dialer.clone(),
            self.shared.pins.clone(),
            self.shared.guard.clone(),
            self.fleet.clock.clone(),
        ));
        self.fleet.dialer = dialer;
    }

    #[doc(hidden)]
    pub fn fleet_status(&self, bmc_id: &str) -> fleet::Status {
        self.fleet.fleet.status(bmc_id)
    }

    /// The text the status dot of an entry shows on hover.
    #[doc(hidden)]
    pub fn fleet_hover(&self, bmc_id: &str) -> Vec<String> {
        let Some(bmc) = self.entry(bmc_id) else {
            return Vec::new();
        };
        let status = self.fleet.fleet.status(bmc_id);
        self.fleet_lines(bmc, &status)
            .into_iter()
            .map(|(_, line)| line)
            .collect()
    }

    #[doc(hidden)]
    pub fn watch_view(&self, bmc_id: &str) -> Option<WatchView> {
        self.fleet.watches.get(bmc_id)
    }

    /// What the watches have told and the user has not dismissed.
    #[doc(hidden)]
    pub fn watch_notifications(&self) -> Vec<Notification> {
        lock(&self.fleet.notes).clone()
    }
}
