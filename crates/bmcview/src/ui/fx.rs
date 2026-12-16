//! What the window builds on the core's session ledger, install flow and
//! bulk runner, and the serial console. This file holds their shared state
//! and message pump; each feature has a file of its own:
//! `urlmount`, `leftovers`, `install`, `bulk_ui`, `serial_ui`.

use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use bmcview_core::bulk::MediaShelf;
use bmcview_core::config::Bmc;
use bmcview_core::jobs::JobRunner;
use bmcview_core::ledger::Ledger;
use bmcview_core::paths::Paths;
use bmcview_driver_api::SessionLedger;
use eframe::egui;
use tokio::task::JoinHandle;

use super::work::Shared;
use super::{MainUi, bulk_ui, install, leftovers, serial_ui, urlmount};
use crate::i18n::tr;

/// An answer from the runtime to one of the features here.
pub(super) enum FxMsg {
    Url(urlmount::Msg),
    Leftovers(leftovers::Msg),
    Install(install::Msg),
    Bulk(bulk_ui::Msg),
    Serial(serial_ui::Msg),
}

/// Sends an answer to the window and wakes it.
#[derive(Clone)]
pub(super) struct Tell {
    tx: mpsc::Sender<FxMsg>,
    ctx: Arc<Mutex<Option<egui::Context>>>,
}

impl Tell {
    pub fn send(&self, msg: FxMsg) {
        let _ = self.tx.send(msg);
        if let Some(ctx) = self.ctx.lock().unwrap().as_ref() {
            ctx.request_repaint();
        }
    }
}

pub(super) struct Fx {
    rx: mpsc::Receiver<FxMsg>,
    pub tell: Tell,
    /// The sessions this program opened, on disk: one file for every run.
    pub ledger: Arc<Ledger>,
    /// The images bulk mounts hold, for as long as the program runs.
    pub shelf: Arc<MediaShelf>,
    pub runner: Arc<JobRunner>,
    pub url_form: Option<urlmount::Form>,
    pub leftovers: leftovers::State,
    pub install: Option<install::Wizard>,
    pub bulk: Option<bulk_ui::Dialog>,
    pub serial: serial_ui::State,
}

impl Fx {
    pub fn new(paths: &Paths, shared: &Arc<Shared>) -> Self {
        let (tx, rx) = mpsc::channel();
        let file = paths.config_dir.join("sessions").with_extension("jsonl");
        let ledger = Arc::new(Ledger::open(&file));
        // Every target the window builds carries the ledger from here on.
        let _ = shared.ledger.set(ledger.clone() as Arc<dyn SessionLedger>);
        Self {
            rx,
            tell: Tell {
                tx,
                ctx: Arc::new(Mutex::new(None)),
            },
            ledger,
            shelf: Arc::new(MediaShelf::new()),
            runner: Arc::new(JobRunner::new(shared.guard.clone())),
            url_form: None,
            leftovers: leftovers::State::default(),
            install: None,
            bulk: None,
            serial: serial_ui::State::default(),
        }
    }
}

impl MainUi {
    /// The entries these features add to the menu of one BMC.
    pub(super) fn fx_menu(&mut self, ui: &mut egui::Ui, bmc: &Bmc) {
        let Some(driver) = self.deps.registry.get(&bmc.driver).cloned() else {
            return;
        };
        let caps = driver.descriptor().capabilities;
        let variant = self.shared.probed_variant(&bmc.id);
        let variant = variant.as_deref();
        let free = !self.mounts.contains_key(&bmc.id);
        if caps.virtual_media
            && free
            && driver.accepts_media_url(variant)
            && ui.button(tr("menu.mount-url")).clicked()
        {
            self.open_url_mount(bmc);
        }
        if caps.virtual_media
            && caps.boot_override
            && free
            && ui.button(tr("menu.install")).clicked()
        {
            self.open_install(bmc);
        }
        if driver.serial_profile(variant).is_some() && ui.button(tr("menu.serial")).clicked() {
            self.open_serial(bmc);
        }
    }

    /// Takes the answers in and draws every dialog and window of the
    /// features here.
    pub(super) fn fx_frame(&mut self, ctx: &egui::Context) {
        {
            let mut slot = self.fx.tell.ctx.lock().unwrap();
            if slot.is_none() {
                *slot = Some(ctx.clone());
            }
        }
        while let Ok(msg) = self.fx.rx.try_recv() {
            match msg {
                FxMsg::Url(m) => self.url_mount_answer(m),
                FxMsg::Leftovers(m) => self.leftovers_answer(m),
                FxMsg::Install(m) => self.install_answer(m),
                FxMsg::Bulk(m) => self.bulk_answer(m),
                FxMsg::Serial(m) => self.serial_answer(m),
            }
        }
        self.url_mount_dialog(ctx);
        self.leftovers_dialogs(ctx);
        self.install_dialog(ctx);
        self.bulk_dialog(ctx);
        self.serial_dialogs(ctx);
        self.serial_windows(ctx);
        // Serial bytes arrive without a wake-up.
        if self.fx.serial.is_active() {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
    }

    /// For when the application ends: leaves the serial consoles and ejects
    /// what bulk mounts hold.
    pub(super) fn fx_shutdown(&mut self, tasks: &mut Vec<JoinHandle<()>>) {
        tasks.extend(self.leave_all_serials());
        for id in self.fx.shelf.bmc_ids() {
            if let Some(media) = self.fx.shelf.take(&id) {
                tasks.push(self.deps.runtime.spawn(async move {
                    let _ = media.eject().await;
                }));
            }
        }
    }
}
