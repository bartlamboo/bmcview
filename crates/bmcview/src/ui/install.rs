//! The guided "install an operating system" flow of one BMC: choose the
//! image, choose how the host restarts, read exactly what will change, type
//! the BMC's name, and watch the steps run. The steps themselves are the
//! core's (`flows::install_os`); this file only asks, shows and records.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use bmcview_core::audit::{self, Open};
use bmcview_core::config::{Bmc, Config};
use bmcview_core::flows::{self, Applied, InstallPlan, InstallReport, Restart, Step, StepState};
use bmcview_driver_api::{
    BootTarget, Error, Media, MediaRequest, PowerAction, Publisher, RemoteUrl,
};
use bmcview_kit::isoserver::IsoServer;
use eframe::egui::{self, RichText};

use super::dialogs::Problem;
use super::fx::FxMsg;
use super::media::Mount;
use super::urlmount;
use super::work::{Failure, Shared};
use super::{MainUi, Section};
use crate::i18n::{self, tr, tr_args};

/// The restarts the flow takes, in the order they are offered.
const RESTARTS: [PowerAction; 4] = [
    PowerAction::On,
    PowerAction::GracefulRestart,
    PowerAction::ForceRestart,
    PowerAction::PowerCycle,
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Media,
    Restart,
    Summary,
    Running,
    Done,
}

/// What the wizard has checked and will run with.
enum Chosen {
    File { path: PathBuf, bind: SocketAddr },
    Url(RemoteUrl),
}

impl Chosen {
    /// The image as the logs name it: a file name, or the URL without its
    /// query.
    fn name(&self) -> String {
        match self {
            Chosen::File { path, .. } => path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
            Chosen::Url(url) => url.without_query().to_owned(),
        }
    }

    fn shown(&self) -> PathBuf {
        match self {
            Chosen::File { path, .. } => path.clone(),
            Chosen::Url(url) => PathBuf::from(url.without_query()),
        }
    }
}

/// What is left on the BMC after a flow that stopped half-way.
struct Left {
    applied: Applied,
    media: Option<Media>,
    addr: Option<SocketAddr>,
    server: Option<Arc<dyn Publisher>>,
}

pub(super) struct Wizard {
    bmc: Bmc,
    page: Page,
    /// Does this BMC fetch an image from a URL by itself?
    url_offered: bool,
    from_url: bool,
    path: String,
    field: super::pick::PathField,
    bind: String,
    url: String,
    chosen: Option<Chosen>,
    restart: Restart,
    /// The restarts the BMC said it offers, once asked.
    offered: Option<Vec<PowerAction>>,
    asking: bool,
    typed: String,
    error: Option<String>,
    steps: Vec<(Step, Option<StepState>)>,
    failed: Option<(Step, Error)>,
    left: Option<Left>,
    undoing: bool,
    undone: Option<flows::UndoReport>,
}

pub(super) struct Finished {
    report: Option<InstallReport>,
    /// Why the flow did not even start (certificate, lockout guard).
    refused: Option<Failure>,
    addr: Option<SocketAddr>,
    server: Option<Arc<dyn Publisher>>,
    shown: PathBuf,
}

// One message at a time crosses the channel; the size of a failure is
// not worth a box on every other message.
#[allow(clippy::large_enum_variant)]
pub(super) enum Msg {
    Offered {
        bmc_id: String,
        result: Result<Vec<PowerAction>, Failure>,
    },
    Step {
        bmc_id: String,
        step: Step,
        state: StepState,
    },
    Finished {
        bmc: Bmc,
        finished: Box<Finished>,
    },
    Undone {
        bmc: Bmc,
        result: Result<flows::UndoReport, Failure>,
        /// The image, when the undo never got to it.
        media: Option<Media>,
    },
}

fn step_name(step: Step) -> String {
    tr(match step {
        Step::Check => "install.step.check",
        Step::Mount => "install.step.mount",
        Step::BootOnce => "install.step.boot-once",
        Step::ReadBack => "install.step.read-back",
        Step::Restart => "install.step.restart",
    })
}

fn restart_text(restart: Restart) -> String {
    match restart {
        Restart::Auto => tr("install.restart.auto"),
        Restart::Leave => tr("install.restart.leave"),
        Restart::With(action) => tr_args(
            "install.restart.with",
            &[("action", &i18n::power_action(action))],
        ),
    }
}

fn restart_effect(restart: Restart) -> String {
    match restart {
        Restart::Auto => tr("install.summary.restart-auto"),
        Restart::Leave => tr("install.summary.restart-leave"),
        Restart::With(action) => tr_args(
            "install.summary.restart-with",
            &[
                ("action", &i18n::power_action(action)),
                ("effect", &i18n::power_effect(action)),
            ],
        ),
    }
}

/// Serves a local image for one BMC: from this computer, or through the
/// SSH jump host on the way to the BMC.
async fn publish(
    shared: &Arc<Shared>,
    config: &Config,
    bmc: &Bmc,
    bind: SocketAddr,
) -> Result<(SocketAddr, Arc<dyn Publisher>), Failure> {
    let server = IsoServer::start(bind, None).await.map_err(Failure::Error)?;
    let addr = server.local_addr();
    let server = Arc::new(server);
    let routed = shared.net.routed(config, bmc).await?;
    let publisher: Arc<dyn Publisher> = match (routed.relayed, routed.jump) {
        (Some(source), _) => Arc::new(super::net::NotFromHere(source)),
        (None, Some(jump)) => {
            let password = jump.password.as_ref().map(|p| p.expose());
            let advertise = jump.def.advertise_host.as_deref();
            Arc::new(
                shared
                    .net
                    .jumps
                    .publisher(&jump.def, password, server, advertise)
                    .await
                    .map_err(Failure::Error)?,
            )
        }
        (None, None) => server,
    };
    Ok((addr, publisher))
}

impl MainUi {
    pub(super) fn open_install(&mut self, bmc: &Bmc) {
        let url_offered =
            self.deps.registry.get(&bmc.driver).is_some_and(|d| {
                d.accepts_media_url(self.shared.probed_variant(&bmc.id).as_deref())
            });
        self.fx.install = Some(Wizard {
            bmc: bmc.clone(),
            page: Page::Media,
            url_offered,
            from_url: false,
            path: String::new(),
            field: super::pick::PathField::default(),
            bind: "0.0.0.0:0".to_owned(),
            url: String::new(),
            chosen: None,
            restart: Restart::Auto,
            offered: None,
            asking: false,
            typed: String::new(),
            error: None,
            steps: Vec::new(),
            failed: None,
            left: None,
            undoing: false,
            undone: None,
        });
    }

    /// One read: which restarts does the BMC offer right now?
    fn install_ask_restarts(&mut self, bmc: &Bmc) {
        let shared = self.shared.clone();
        let tell = self.fx.tell.clone();
        let config = self.inv.merged.as_config().clone();
        let bmc = bmc.clone();
        self.deps.runtime.spawn(async move {
            let result = shared
                .login(&config, &bmc, |r| async move {
                    r.driver.system_info(&r.target, &r.creds).await
                })
                .await
                .map(|info| info.power_actions);
            tell.send(FxMsg::Install(Msg::Offered {
                bmc_id: bmc.id.clone(),
                result,
            }));
        });
    }

    fn install_run(&mut self, bmc: &Bmc, chosen: &Chosen, restart: Restart) {
        let shared = self.shared.clone();
        let tell = self.fx.tell.clone();
        let config = self.inv.merged.as_config().clone();
        let bmc = bmc.clone();
        let image = chosen.name();
        let shown = chosen.shown();
        let chosen = match chosen {
            Chosen::File { path, bind } => Chosen::File {
                path: path.clone(),
                bind: *bind,
            },
            Chosen::Url(url) => Chosen::Url(url.clone()),
        };
        self.deps.runtime.spawn(async move {
            let mut finished = Finished {
                report: None,
                refused: None,
                addr: None,
                server: None,
                shown,
            };
            let media = match chosen {
                Chosen::Url(url) => MediaRequest::Url(url),
                Chosen::File { path, bind } => match publish(&shared, &config, &bmc, bind).await {
                    Ok((addr, publisher)) => {
                        finished.addr = Some(addr);
                        finished.server = Some(publisher.clone());
                        MediaRequest::Local {
                            image: path,
                            publisher,
                        }
                    }
                    Err(failure) => {
                        finished.refused = Some(failure);
                        tell.send(FxMsg::Install(Msg::Finished {
                            bmc,
                            finished: Box::new(finished),
                        }));
                        return;
                    }
                },
            };
            let plan = InstallPlan { media, restart };
            let slot: Arc<Mutex<Option<InstallReport>>> = Arc::new(Mutex::new(None));
            let result = {
                let slot = slot.clone();
                let tell = tell.clone();
                let bmc_id = bmc.id.clone();
                shared
                    .login(&config, &bmc, |r| async move {
                        let progress = move |step: Step, state: StepState| {
                            tell.send(FxMsg::Install(Msg::Step {
                                bmc_id: bmc_id.clone(),
                                step,
                                state,
                            }));
                        };
                        let report = flows::install_os(
                            &*r.driver,
                            &r.target,
                            &r.creds,
                            r.variant.as_deref(),
                            plan,
                            &progress,
                        )
                        .await;
                        // The guard learns of a refused login through the
                        // error; the window gets the whole report.
                        let failed = report.failed.as_ref().map(|(_, e)| e.clone());
                        *slot.lock().unwrap() = Some(report);
                        match failed {
                            Some(e) => Err(e),
                            None => Ok(()),
                        }
                    })
                    .await
            };
            finished.report = slot.lock().unwrap().take();
            match &finished.report {
                Some(report) => {
                    for event in report.audit_events(&bmc, &image) {
                        shared.audit(event);
                    }
                }
                None => finished.refused = result.err(),
            }
            tell.send(FxMsg::Install(Msg::Finished {
                bmc,
                finished: Box::new(finished),
            }));
        });
    }

    fn install_undo(&mut self, bmc: &Bmc, left: Left) {
        let shared = self.shared.clone();
        let tell = self.fx.tell.clone();
        let config = self.inv.merged.as_config().clone();
        let bmc = bmc.clone();
        self.deps.runtime.spawn(async move {
            let Left {
                applied,
                media,
                server,
                ..
            } = left;
            let had_media = media.is_some();
            // Kept outside the login: a login that is refused must not
            // lose the mounted image.
            let media = Arc::new(Mutex::new(media));
            let result = {
                let media = media.clone();
                shared
                    .login(&config, &bmc, |r| async move {
                        let media = media.lock().unwrap().take();
                        Ok(flows::undo(&*r.driver, &r.target, &r.creds, applied, media).await)
                    })
                    .await
            };
            if let Ok(report) = &result {
                if let Some(ejected) = &report.ejected {
                    shared.audit(
                        audit::Event::of(Open::Eject, Some(&bmc))
                            .param("flow", "install-undo")
                            .result(ejected),
                    );
                }
                if let Some(cleared) = &report.boot_cleared {
                    shared.audit(
                        audit::Event::of(Open::BootOverride, Some(&bmc))
                            .param("target", format!("{:?}", BootTarget::None))
                            .param("flow", "install-undo")
                            .result(cleared),
                    );
                }
            }
            let media = media.lock().unwrap().take();
            debug_assert!(had_media || media.is_none());
            drop(server);
            tell.send(FxMsg::Install(Msg::Undone { bmc, result, media }));
        });
    }

    pub(super) fn install_answer(&mut self, msg: Msg) {
        match msg {
            Msg::Offered { bmc_id, result } => {
                let Some(w) = self.fx.install.as_mut().filter(|w| w.bmc.id == bmc_id) else {
                    return;
                };
                w.asking = false;
                match result {
                    Ok(actions) => {
                        w.offered = Some(
                            RESTARTS
                                .into_iter()
                                .filter(|a| actions.contains(a))
                                .collect(),
                        );
                    }
                    Err(failure) => {
                        let bmc = w.bmc.clone();
                        self.problem = Some(Problem { bmc, failure });
                    }
                }
            }
            Msg::Step {
                bmc_id,
                step,
                state,
            } => {
                if let Some(w) = self.fx.install.as_mut().filter(|w| w.bmc.id == bmc_id)
                    && let Some(row) = w.steps.iter_mut().find(|(s, _)| *s == step)
                {
                    row.1 = Some(state);
                }
            }
            Msg::Finished { bmc, finished } => self.install_finished(bmc, *finished),
            Msg::Undone { bmc, result, media } => {
                let Some(w) = self.fx.install.as_mut().filter(|w| w.bmc.id == bmc.id) else {
                    return;
                };
                w.undoing = false;
                match result {
                    Ok(report) => w.undone = Some(report),
                    Err(failure) => {
                        // Nothing was taken back: the offer stands.
                        w.left = Some(Left {
                            applied: w.left.as_ref().map(|l| l.applied).unwrap_or_default(),
                            media,
                            addr: None,
                            server: None,
                        });
                        self.problem = Some(Problem { bmc, failure });
                    }
                }
            }
        }
    }

    fn install_finished(&mut self, bmc: Bmc, finished: Finished) {
        let Finished {
            report,
            refused,
            addr,
            server,
            shown,
        } = finished;
        let open = self.fx.install.as_ref().is_some_and(|w| w.bmc.id == bmc.id);
        let Some(report) = report else {
            // Not started: nothing was changed.
            if open && let Some(w) = self.fx.install.as_mut() {
                w.page = Page::Summary;
                w.steps.clear();
            }
            if let Some(failure) = refused {
                self.problem = Some(Problem { bmc, failure });
            }
            return;
        };
        let InstallReport {
            failed,
            applied,
            media,
            ..
        } = report;
        if failed.is_none() || !open {
            // Done (or nobody is looking): the image stays mounted and is
            // listed with the others, where it can be ejected.
            if let Some(media) = media {
                self.mounts.insert(
                    bmc.id.clone(),
                    Mount::held(&bmc, shown, Some(media), addr, server),
                );
            }
            if let Some(w) = self.fx.install.as_mut().filter(|_| open) {
                w.page = Page::Done;
            }
            return;
        }
        if let Some(w) = self.fx.install.as_mut() {
            w.page = Page::Done;
            w.failed = failed;
            w.left = Some(Left {
                applied,
                media,
                addr,
                server,
            });
        }
    }

    /// Checks the media page. `Err` = what to tell the user; nothing was
    /// sent.
    fn install_check_media(w: &Wizard) -> Result<Chosen, String> {
        if w.from_url {
            return RemoteUrl::parse(&w.url)
                .map(Chosen::Url)
                .map_err(|e| urlmount::refusal(&e));
        }
        let path = PathBuf::from(w.path.trim());
        let bind = w
            .bind
            .trim()
            .parse::<SocketAddr>()
            .map_err(|_| tr("mount.error.bind"))?;
        if !path.is_file() {
            return Err(tr("mount.error.path"));
        }
        Ok(Chosen::File { path, bind })
    }

    pub(super) fn install_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut w) = self.fx.install.take() else {
            return;
        };
        let mut keep = true;
        let mut ask = false;
        let mut start = false;
        let mut undo = false;
        let mut keep_left = false;
        let picker = self.cx.picker.clone();
        let runtime = self.deps.runtime.clone();
        let response = egui::Modal::new(egui::Id::unique("install")).show(ctx, |ui| {
            ui.set_width(520.0);
            ui.heading(tr_args("install.title", &[("title", w.bmc.title())]));
            ui.add_space(8.0);
            match w.page {
                Page::Media => {
                    ui.label(RichText::new(tr("install.media")).strong());
                    if w.url_offered {
                        ui.radio_value(&mut w.from_url, false, tr("install.media-file"));
                        ui.radio_value(&mut w.from_url, true, tr("install.media-url"));
                    }
                    if w.from_url {
                        let l = ui.label(tr("urlmount.url"));
                        ui.add(
                            egui::TextEdit::singleline(&mut w.url)
                                .hint_text(tr("urlmount.url-hint"))
                                .desired_width(500.0),
                        )
                        .labelled_by(l.id);
                        ui.label(RichText::new(tr("urlmount.help")).weak());
                    } else {
                        let l = ui.label(tr("mount.path"));
                        w.field.show(ui, &picker, &runtime, &l, &mut w.path, 500.0);
                        let l = ui.label(tr("mount.bind"));
                        ui.add(egui::TextEdit::singleline(&mut w.bind).desired_width(500.0))
                            .labelled_by(l.id);
                        ui.label(RichText::new(tr("mount.bind-help")).weak());
                    }
                }
                Page::Restart => {
                    ui.label(RichText::new(tr("install.restart-title")).strong());
                    ui.radio_value(&mut w.restart, Restart::Auto, restart_text(Restart::Auto));
                    for action in w.offered.clone().unwrap_or_default() {
                        let choice = Restart::With(action);
                        ui.radio_value(&mut w.restart, choice, restart_text(choice));
                    }
                    ui.radio_value(&mut w.restart, Restart::Leave, restart_text(Restart::Leave));
                    ui.add_space(6.0);
                    match &w.offered {
                        None => {
                            let button = egui::Button::new(tr("install.restart-ask"));
                            if ui.add_enabled(!w.asking, button).clicked() {
                                ask = true;
                            }
                            ui.label(RichText::new(tr("install.restart-ask-help")).weak());
                        }
                        Some(offered) if offered.is_empty() => {
                            ui.label(RichText::new(tr("install.restart-none-offered")).weak());
                        }
                        Some(_) => {
                            ui.label(RichText::new(tr("install.restart-offered")).weak());
                        }
                    }
                }
                Page::Summary => {
                    ui.label(RichText::new(tr("install.summary-title")).strong());
                    if let Some(chosen) = &w.chosen {
                        match chosen {
                            Chosen::File { bind, .. } => {
                                ui.label(tr_args(
                                    "install.summary.mount-file",
                                    &[("image", &chosen.name()), ("address", &bind.to_string())],
                                ));
                            }
                            Chosen::Url(_) => {
                                ui.label(tr_args(
                                    "install.summary.mount-url",
                                    &[("image", &chosen.name())],
                                ));
                            }
                        }
                    }
                    ui.label(tr("install.summary.boot-once"));
                    ui.label(restart_effect(w.restart));
                    ui.label(RichText::new(tr("install.summary.stops")).weak());
                    ui.add_space(8.0);
                    let l = ui.label(tr_args("install.confirm", &[("title", w.bmc.title())]));
                    ui.add(egui::TextEdit::singleline(&mut w.typed).desired_width(500.0))
                        .labelled_by(l.id);
                }
                Page::Running | Page::Done => {
                    for (step, state) in &w.steps {
                        let state = match state {
                            None => tr("install.state.waiting"),
                            Some(StepState::Started) => tr("install.state.running"),
                            Some(StepState::Done) => tr("install.state.done"),
                            Some(StepState::Failed(_)) => tr("install.state.failed"),
                        };
                        ui.label(tr_args(
                            "install.step-row",
                            &[("step", &step_name(*step)), ("state", &state)],
                        ));
                    }
                    ui.add_space(6.0);
                    if w.page == Page::Running {
                        ui.label(RichText::new(tr("install.running")).weak());
                    } else if let Some((step, e)) = &w.failed {
                        let colour = ui.visuals().error_fg_color;
                        ui.colored_label(
                            colour,
                            tr_args(
                                "install.failed",
                                &[
                                    ("step", &step_name(*step)),
                                    ("title", &i18n::error_title(e.kind)),
                                    ("detail", &e.detail),
                                ],
                            ),
                        );
                        ui.label(i18n::what_now(e.kind));
                        ui.add_space(6.0);
                        if let Some(report) = &w.undone {
                            undone_lines(ui, report);
                        } else if let Some(left) = &w.left {
                            applied_lines(ui, &left.applied);
                        }
                    } else {
                        ui.label(tr("install.done"));
                    }
                }
            }
            if let Some(e) = &w.error {
                ui.add_space(4.0);
                ui.colored_label(ui.visuals().error_fg_color, e);
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| match w.page {
                Page::Media => {
                    if ui.button(tr("install.next")).clicked() {
                        match Self::install_check_media(&w) {
                            Ok(chosen) => {
                                w.chosen = Some(chosen);
                                w.error = None;
                                w.page = Page::Restart;
                            }
                            Err(e) => w.error = Some(e),
                        }
                    }
                    if ui.button(tr("button.cancel")).clicked() {
                        keep = false;
                    }
                }
                Page::Restart => {
                    if ui.button(tr("install.next")).clicked() {
                        w.error = None;
                        w.page = Page::Summary;
                    }
                    if ui.button(tr("install.back")).clicked() {
                        w.page = Page::Media;
                    }
                    if ui.button(tr("button.cancel")).clicked() {
                        keep = false;
                    }
                }
                Page::Summary => {
                    if ui.button(tr("install.start")).clicked() {
                        start = true;
                    }
                    if ui.button(tr("install.back")).clicked() {
                        w.error = None;
                        w.page = Page::Restart;
                    }
                    if ui.button(tr("button.cancel")).clicked() {
                        keep = false;
                    }
                }
                Page::Running => {}
                Page::Done => {
                    let pending = w.failed.is_some() && w.undone.is_none() && w.left.is_some();
                    if pending {
                        let button = egui::Button::new(tr("install.undo"));
                        if ui.add_enabled(!w.undoing, button).clicked() {
                            undo = true;
                        }
                        let button = egui::Button::new(tr("install.keep"));
                        if ui.add_enabled(!w.undoing, button).clicked() {
                            keep_left = true;
                        }
                    } else if ui.button(tr("button.close")).clicked() {
                        keep = false;
                    }
                }
            });
        });
        // A flow that runs, or one that left something behind, is not
        // dismissed by a click next to the dialog.
        let closable = matches!(w.page, Page::Media | Page::Restart | Page::Summary)
            || (w.page == Page::Done && (w.failed.is_none() || w.undone.is_some()));
        if response.should_close() && closable {
            keep = false;
        }
        if ask {
            w.asking = true;
            let bmc = w.bmc.clone();
            self.install_ask_restarts(&bmc);
        }
        if start {
            // The typed name is the last gate: a wrong one sends nothing.
            if w.typed.trim() != w.bmc.title() {
                w.error = Some(tr("install.confirm-wrong"));
            } else if self.mounts.contains_key(&w.bmc.id) {
                w.error = Some(tr("install.error.mounted"));
            } else if let Some(chosen) = &w.chosen {
                w.error = None;
                w.page = Page::Running;
                w.steps = Step::ALL.into_iter().map(|s| (s, None)).collect();
                let bmc = w.bmc.clone();
                self.install_run(&bmc, chosen, w.restart);
            }
        }
        if undo && let Some(left) = w.left.take() {
            w.undoing = true;
            // What was applied stays known while the undo runs.
            w.left = Some(Left {
                applied: left.applied,
                media: None,
                addr: None,
                server: None,
            });
            let bmc = w.bmc.clone();
            self.install_undo(&bmc, left);
        }
        if keep_left && let Some(left) = w.left.take() {
            // Left as it is: the image is listed with the mounted ones.
            if let Some(media) = left.media {
                let shown = w.chosen.as_ref().map(Chosen::shown).unwrap_or_default();
                self.mounts.insert(
                    w.bmc.id.clone(),
                    Mount::held(&w.bmc, shown, Some(media), left.addr, left.server),
                );
                self.section = Section::Media;
            }
            keep = false;
        }
        if keep {
            self.fx.install = Some(w);
        }
    }
}

fn applied_lines(ui: &mut egui::Ui, applied: &Applied) {
    ui.label(RichText::new(tr("install.applied-title")).strong());
    let mut any = false;
    if applied.mounted {
        ui.label(tr("install.applied.mounted"));
        any = true;
    }
    if applied.boot_once {
        ui.label(tr(if applied.boot_once_confirmed {
            "install.applied.boot-once"
        } else {
            "install.applied.boot-once-unconfirmed"
        }));
        any = true;
    }
    if let Some(action) = applied.restarted {
        ui.label(tr_args(
            "install.applied.restarted",
            &[("action", &i18n::power_action(action))],
        ));
        any = true;
    }
    if !any {
        ui.label(tr("install.applied.nothing"));
    }
}

fn undone_lines(ui: &mut egui::Ui, report: &flows::UndoReport) {
    ui.label(RichText::new(tr("install.undone-title")).strong());
    let line =
        |ui: &mut egui::Ui, ok: &str, bad: &str, result: &Option<Result<(), Error>>| match result {
            None => {}
            Some(Ok(())) => {
                ui.label(tr(ok));
            }
            Some(Err(e)) => {
                let colour = ui.visuals().error_fg_color;
                ui.colored_label(
                    colour,
                    tr_args(
                        bad,
                        &[("title", &i18n::error_title(e.kind)), ("detail", &e.detail)],
                    ),
                );
            }
        };
    line(
        ui,
        "install.undone.ejected",
        "install.undone.eject-failed",
        &report.ejected,
    );
    line(
        ui,
        "install.undone.boot-cleared",
        "install.undone.boot-failed",
        &report.boot_cleared,
    );
    if report.ejected.is_none() && report.boot_cleared.is_none() {
        ui.label(tr("install.undone.nothing"));
    }
}
