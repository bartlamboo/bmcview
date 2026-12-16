//! "Notify me when…": one BMC watched for one thing, for at most half an
//! hour, and told inside the window when it happens.
//!
//! "Reachable" makes a handshake against the pinned certificate per look and
//! never logs in. "Powered on" and "video" log in once and keep that one
//! session for the whole watch.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bmcview_core::config::Bmc;
use bmcview_core::credentials::guard_key;
use bmcview_core::watch::{
    LIMIT, MAX_WATCHES, Notification, Notifier, PowerProbe, ReachProbe, VideoProbe, WatchError,
    WatchFor, WatchProbe, WatchSpec, WatchState, WatchView,
};
use bmcview_driver_api::Error;
use eframe::egui::{self, RichText};

use super::MainUi;
use super::fleet_ui::{self, Teller, lock};
use crate::i18n::{self, tr, tr_args};

/// Tells inside the window: a line that stays until dismissed, and the
/// window asks for attention.
pub(super) struct InApp {
    notes: Arc<Mutex<Vec<Notification>>>,
    teller: Teller,
}

impl InApp {
    pub fn new(notes: Arc<Mutex<Vec<Notification>>>, teller: Teller) -> Self {
        Self { notes, teller }
    }
}

impl Notifier for InApp {
    fn notify(&self, notification: &Notification) {
        lock(&self.notes).push(notification.clone());
        if let Some(ctx) = self.teller.context() {
            ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                egui::UserAttentionType::Informational,
            ));
            ctx.request_repaint();
        }
    }
}

fn fired_text(note: &Notification) -> String {
    let key = match note.what {
        WatchFor::Reachable => "watch.fired.reachable",
        WatchFor::PowerOn => "watch.fired.power-on",
        WatchFor::Video => "watch.fired.video",
    };
    tr_args(key, &[("name", &note.bmc_name)])
}

fn what_text(what: WatchFor) -> String {
    tr(match what {
        WatchFor::Reachable => "watch.what.reachable",
        WatchFor::PowerOn => "watch.what.power-on",
        WatchFor::Video => "watch.what.video",
    })
}

impl MainUi {
    pub(super) fn watch_tick(&mut self, ctx: &egui::Context) {
        let views = self.fleet.watches.snapshot();
        let mut running = false;
        for view in &views {
            match view.state {
                // The user stopped it: nothing to tell.
                WatchState::Cancelled => {
                    self.fleet.watches.dismiss(&view.bmc_id);
                }
                WatchState::Opening | WatchState::Waiting { .. } => running = true,
                _ => {}
            }
        }
        if running {
            // The time left counts down.
            ctx.request_repaint_after(Duration::from_secs(10));
        }
    }

    fn watch_start(&mut self, bmc: &Bmc, what: WatchFor) {
        let spec = WatchSpec {
            bmc_id: bmc.id.clone(),
            bmc_name: bmc.title().to_owned(),
            what,
            key: (what != WatchFor::Reachable).then(|| guard_key(bmc)),
        };
        let shared = self.shared.clone();
        let config = Arc::new(self.inv.merged.as_config().clone());
        let dialer = self.fleet.dialer.clone();
        let entry = bmc.clone();
        let open = move || async move {
            // Without an accepted certificate there is nothing to compare
            // with and no login to send.
            fleet_ui::pinned(&shared, &entry)?;
            let target = fleet_ui::target_of(&shared, &config, &entry).await?;
            let probe: Box<dyn WatchProbe> = match what {
                WatchFor::Reachable => Box::new(ReachProbe {
                    dialer,
                    pins: shared.pins.clone(),
                    target,
                }),
                WatchFor::PowerOn => {
                    let driver = fleet_ui::driver_of(&shared, &entry)?;
                    let (creds, _) = fleet_ui::credentials_of(&shared, &config, &entry).await?;
                    Box::new(PowerProbe(driver.open_monitor(&target, &creds).await?))
                }
                WatchFor::Video => {
                    let driver = fleet_ui::driver_of(&shared, &entry)?;
                    let (creds, _) = fleet_ui::credentials_of(&shared, &config, &entry).await?;
                    let variant = shared.probed_variant(&entry.id);
                    let console = driver
                        .open_console(&target, &creds, variant.as_deref())
                        .await?;
                    Box::new(VideoProbe(console))
                }
            };
            Ok::<_, Error>(probe)
        };
        let started = {
            let _runtime = self.deps.runtime.enter();
            self.fleet.watches.start(spec, open)
        };
        match started {
            Ok(()) => lock(&self.fleet.notes).retain(|n| n.bmc_id != bmc.id),
            Err(WatchError::AlreadyWatching) => {
                self.notice = Some(tr_args("watch.error.already", &[("name", bmc.title())]));
            }
            Err(WatchError::TooMany) => {
                self.notice = Some(tr_args(
                    "watch.error.too-many",
                    &[("max", &MAX_WATCHES.to_string())],
                ));
            }
        }
    }

    /// The watch entries of the per-BMC menu.
    pub(super) fn watch_menu(&mut self, ui: &mut egui::Ui, bmc: &Bmc) {
        ui.separator();
        ui.label(RichText::new(tr("watch.menu")).weak());
        let console = self.caps_of(bmc).console;
        for (what, key, offered) in [
            (WatchFor::Reachable, "watch.menu-reachable", true),
            (WatchFor::PowerOn, "watch.menu-power-on", true),
            (WatchFor::Video, "watch.menu-video", console),
        ] {
            if offered && ui.button(tr(key)).clicked() {
                self.watch_start(bmc, what);
            }
        }
        let running = self
            .fleet
            .watches
            .get(&bmc.id)
            .is_some_and(|view| !view.state.is_final());
        if running && ui.button(tr("watch.stop")).clicked() {
            self.fleet.watches.cancel(&bmc.id);
        }
        ui.separator();
    }

    fn watch_line(&self, view: &WatchView) -> Option<(String, String)> {
        let what = what_text(view.what);
        let args = [("name", view.bmc_name.as_str()), ("what", what.as_str())];
        Some(match &view.state {
            WatchState::Opening => (tr_args("watch.opening", &args), String::new()),
            WatchState::Waiting { last_error, .. } => {
                let left = view.ends_at.map(|at| {
                    let _runtime = self.deps.runtime.enter();
                    at.saturating_duration_since(tokio::time::Instant::now())
                });
                let minutes = left.map_or(LIMIT.as_secs() / 60, |d| d.as_secs().div_ceil(60));
                (
                    tr_args(
                        "watch.waiting",
                        &[
                            ("name", view.bmc_name.as_str()),
                            ("what", what.as_str()),
                            ("minutes", &minutes.to_string()),
                        ],
                    ),
                    last_error.map(i18n::error_title).unwrap_or_default(),
                )
            }
            WatchState::Expired => (
                tr_args(
                    "watch.expired",
                    &[
                        ("name", view.bmc_name.as_str()),
                        ("what", what.as_str()),
                        ("minutes", &(LIMIT.as_secs() / 60).to_string()),
                    ],
                ),
                String::new(),
            ),
            WatchState::Failed { kind, detail } => (
                tr_args(
                    "watch.failed",
                    &[
                        ("name", view.bmc_name.as_str()),
                        ("reason", &i18n::error_title(*kind)),
                    ],
                ),
                detail.clone(),
            ),
            WatchState::Refused(reason) => (
                tr_args("watch.refused", &[("name", view.bmc_name.as_str())]),
                reason.clone(),
            ),
            WatchState::Fired | WatchState::Cancelled => return None,
        })
    }

    /// What the watches told, and the watches that run or ended without
    /// their event. Everything stays until the user dismisses it.
    pub(super) fn watch_panel(&mut self, ui: &mut egui::Ui) {
        let notes = lock(&self.fleet.notes).clone();
        let mut views = self.fleet.watches.snapshot();
        views.sort_by(|a, b| (&a.bmc_name, &a.bmc_id).cmp(&(&b.bmc_name, &b.bmc_id)));
        let lines: Vec<(WatchView, String, String)> = views
            .into_iter()
            .filter_map(|view| {
                let (line, detail) = self.watch_line(&view)?;
                Some((view, line, detail))
            })
            .collect();
        if notes.is_empty() && lines.is_empty() {
            return;
        }
        let mut dismissed: Option<String> = None;
        let mut stopped: Option<String> = None;
        egui::Panel::top("watch-panel").show(ui, |ui| {
            ui.add_space(4.0);
            for note in &notes {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(fired_text(note)).strong());
                    if ui.small_button(tr("notice.dismiss")).clicked() {
                        dismissed = Some(note.bmc_id.clone());
                    }
                });
            }
            for (view, line, detail) in &lines {
                ui.horizontal(|ui| {
                    ui.label(line);
                    if !detail.is_empty() {
                        ui.label(RichText::new(detail).weak().small());
                    }
                    if view.state.is_final() {
                        if ui.small_button(tr("notice.dismiss")).clicked() {
                            dismissed = Some(view.bmc_id.clone());
                        }
                    } else if ui.small_button(tr("watch.stop")).clicked() {
                        stopped = Some(view.bmc_id.clone());
                    }
                });
            }
            ui.add_space(4.0);
        });
        if let Some(id) = dismissed {
            lock(&self.fleet.notes).retain(|n| n.bmc_id != id);
            self.fleet.watches.dismiss(&id);
        }
        if let Some(id) = stopped {
            self.fleet.watches.cancel(&id);
        }
    }
}
