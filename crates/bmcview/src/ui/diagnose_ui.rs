//! The diagnostics window: why can this BMC not be reached?
//!
//! Opening it runs the stages that need no login. The login stage (and the
//! read-only checks behind it) runs only when the user asks for it, once,
//! through the lockout guard. What the diagnosis suggests is offered as
//! buttons that open the action; nothing is done by itself.

use std::sync::Arc;

use bmcview_core::audit::{Event, Open};
use bmcview_core::config::Bmc;
use bmcview_core::diagnose::{
    Diagnostics, Login, NextStep, NotRun, Report, Request, Stage, StageResult, StageState,
};
use bmcview_core::guard::Blocked;
use bmcview_driver_api::Error;
use eframe::egui::{self, RichText};

use super::MainUi;
use super::fleet_ui::{self, Told as FleetTold};
use crate::i18n::{self, tr, tr_args};

pub(super) enum Told {
    Stage(u64, StageResult),
    Done(u64, Result<Report, Error>),
}

pub(super) struct Window {
    bmc_id: String,
    title: String,
    /// Tells one run of this window from the next.
    serial: u64,
    running: bool,
    stages: Vec<StageResult>,
    report: Option<Report>,
    error: Option<Error>,
}

fn stage_text(stage: Stage) -> String {
    tr(match stage {
        Stage::Resolve => "diagnose.stage.resolve",
        Stage::Tcp => "diagnose.stage.tcp",
        Stage::Tls => "diagnose.stage.tls",
        Stage::Probe => "diagnose.stage.probe",
        Stage::Login => "diagnose.stage.login",
        Stage::Console => "diagnose.stage.console",
        Stage::Media => "diagnose.stage.media",
        Stage::Sessions => "diagnose.stage.sessions",
    })
}

fn not_run_text(why: &NotRun) -> String {
    match why {
        NotRun::EarlierStageFailed(stage) => {
            tr_args("diagnose.why.earlier", &[("stage", &stage_text(*stage))])
        }
        NotRun::LoginNotRequested => tr("diagnose.why.no-login"),
        NotRun::ResolvedByProxy => tr("diagnose.why.proxy"),
        NotRun::Blocked(Blocked::CredentialStopped { kind, .. }) => tr_args(
            "problem.stopped-earlier",
            &[("reason", &i18n::error_title(*kind))],
        ),
        NotRun::Blocked(Blocked::Countdown { remaining, .. }) => tr_args(
            "problem.countdown",
            &[("seconds", &remaining.as_secs().max(1).to_string())],
        ),
        NotRun::NotChecked => tr("diagnose.why.not-checked"),
    }
}

fn step_text(step: &NextStep) -> String {
    tr(match step {
        NextStep::TrustCertificate { .. } => "diagnose.step.trust",
        NextStep::Repin { .. } => "diagnose.step.repin",
        NextStep::EditCredentials => "diagnose.step.credentials",
        NextStep::ShowSessions => "diagnose.step.sessions",
        NextStep::ResetBmc => "diagnose.step.reset",
        NextStep::Wait => "diagnose.step.wait",
        NextStep::ChooseDriver => "diagnose.step.driver",
    })
}

impl MainUi {
    pub(super) fn open_diagnose(&mut self, bmc: &Bmc) {
        self.fleet.diagnose = Some(Window {
            bmc_id: bmc.id.clone(),
            title: bmc.title().to_owned(),
            serial: self.fleet.diagnose.as_ref().map_or(0, |w| w.serial),
            running: false,
            stages: Vec::new(),
            report: None,
            error: None,
        });
        self.diagnose_run(false);
    }

    /// Runs the stages; with `login` also the one login and what is behind
    /// it.
    fn diagnose_run(&mut self, login: bool) {
        let Some(window) = &mut self.fleet.diagnose else {
            return;
        };
        window.serial += 1;
        window.running = true;
        window.stages.clear();
        window.report = None;
        window.error = None;
        let serial = window.serial;
        let id = window.bmc_id.clone();
        let Some(bmc) = self.entry(&id).cloned() else {
            self.fleet.diagnose = None;
            return;
        };
        let shared = self.shared.clone();
        let config = Arc::new(self.inv.merged.as_config().clone());
        let diagnostics = Diagnostics {
            dialer: self.fleet.dialer.clone(),
            pins: self.shared.pins.clone(),
            guard: self.shared.guard.clone(),
            registry: self.deps.registry.clone(),
        };
        let teller = self.fleet.teller();
        let fleet = self.fleet.fleet();
        self.deps.runtime.spawn(async move {
            let prepared = async {
                let target = fleet_ui::target_of(&shared, &config, &bmc).await?;
                let login = if login {
                    let (creds, key) = fleet_ui::credentials_of(&shared, &config, &bmc).await?;
                    Some(Login {
                        creds,
                        key,
                        bmc_id: bmc.id.clone(),
                    })
                } else {
                    None
                };
                Ok::<_, Error>(Request {
                    target,
                    driver: shared.registry.get(&bmc.driver).cloned(),
                    variant: shared.probed_variant(&bmc.id),
                    login,
                })
            }
            .await;
            let request = match prepared {
                Ok(request) => request,
                Err(e) => {
                    teller.send(FleetTold::Diagnose(Told::Done(serial, Err(e))));
                    return;
                }
            };
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let stages = teller.clone();
            let forward = tokio::spawn(async move {
                while let Some(stage) = rx.recv().await {
                    stages.send(FleetTold::Diagnose(Told::Stage(serial, stage)));
                }
            });
            let report = diagnostics.run(request, Some(tx)).await;
            let _ = forward.await;
            // It answered with its pinned certificate: the dot says so too,
            // also when this window is closed by now.
            if matches!(report.stage(Stage::Tls), StageState::Passed(_)) {
                fleet.seen(&bmc.id);
            }
            // A login was sent to the BMC: that is written down.
            let event = Event::of(Open::Connect, Some(&bmc)).param("purpose", "diagnose");
            let event = match report.stage(Stage::Login) {
                StageState::Passed(_) => Some(event.ok()),
                StageState::Failed { kind, detail } => Some(event.failed_with(*kind, detail)),
                StageState::NotRun(_) => None,
            };
            if let Some(event) = event
                && let Err(e) = shared.audit_log().append(event)
            {
                tracing::error!(error = %e, "the diagnosis could not be written to the audit log");
            }
            teller.send(FleetTold::Diagnose(Told::Done(serial, Ok(report))));
        });
    }

    pub(super) fn diagnose_told(&mut self, told: Told) {
        let Some(window) = &mut self.fleet.diagnose else {
            return;
        };
        match told {
            Told::Stage(serial, _) | Told::Done(serial, _) if serial != window.serial => {}
            Told::Stage(_, stage) => window.stages.push(stage),
            Told::Done(_, Ok(report)) => {
                window.running = false;
                window.stages = report.stages.clone();
                window.report = Some(report);
            }
            Told::Done(_, Err(e)) => {
                window.running = false;
                window.error = Some(e);
            }
        }
    }

    pub(super) fn diagnose_window(&mut self, ctx: &egui::Context) {
        let Some(window) = &self.fleet.diagnose else {
            return;
        };
        let mut open = true;
        let mut login = false;
        let mut again = false;
        let mut chosen: Option<NextStep> = None;
        egui::Window::new(tr_args("diagnose.title", &[("title", &window.title)]))
            .id(egui::Id::unique("diagnose"))
            .open(&mut open)
            .collapsible(false)
            .default_width(520.0)
            .show(ctx, |ui| {
                ui.label(RichText::new(tr("diagnose.help")).weak());
                ui.add_space(6.0);
                for stage in Stage::ALL {
                    let found = window.stages.iter().find(|s| s.stage == stage);
                    let (state, detail, colour) = match found.map(|s| &s.state) {
                        Some(StageState::Passed(detail)) => {
                            (tr("diagnose.passed"), detail.clone(), None)
                        }
                        Some(StageState::Failed { kind, detail }) => (
                            tr_args("diagnose.failed", &[("reason", &i18n::error_title(*kind))]),
                            detail.clone(),
                            Some(ui.visuals().error_fg_color),
                        ),
                        Some(StageState::NotRun(why)) => {
                            (tr("diagnose.not-run"), not_run_text(why), None)
                        }
                        None if window.running => (tr("diagnose.waiting"), String::new(), None),
                        None => (tr("diagnose.not-run"), String::new(), None),
                    };
                    let line = tr_args(
                        "diagnose.row",
                        &[("stage", &stage_text(stage)), ("state", &state)],
                    );
                    let mut text = RichText::new(line);
                    if let Some(colour) = colour {
                        text = text.color(colour).strong();
                    }
                    ui.label(text);
                    if !detail.is_empty() {
                        ui.indent(("diagnose-detail", stage), |ui| {
                            ui.label(RichText::new(detail).weak().small());
                        });
                    }
                }
                if let Some(e) = &window.error {
                    ui.add_space(6.0);
                    ui.colored_label(ui.visuals().error_fg_color, i18n::error_title(e.kind));
                    ui.label(i18n::what_now(e.kind));
                    ui.label(RichText::new(&e.detail).weak().small());
                }
                if let Some(report) = &window.report {
                    if let Some(firmware) = &report.firmware {
                        ui.label(tr_args("diagnose.firmware", &[("firmware", firmware)]));
                    }
                    if let Some(count) = report.session_count {
                        ui.label(tr_args(
                            "diagnose.session-count",
                            &[("count", &count.to_string())],
                        ));
                    }
                    if !report.next_steps.is_empty() {
                        ui.add_space(8.0);
                        ui.label(RichText::new(tr("diagnose.next")).strong());
                        for step in &report.next_steps {
                            match step {
                                // Nothing to open: waiting is all there is.
                                NextStep::Wait => {
                                    ui.label(step_text(step));
                                }
                                _ => {
                                    if ui.button(step_text(step)).clicked() {
                                        chosen = Some(step.clone());
                                    }
                                }
                            }
                        }
                    }
                }
                ui.add_space(8.0);
                ui.separator();
                if window.running {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(tr("diagnose.running"));
                    });
                } else {
                    ui.horizontal(|ui| {
                        if ui.button(tr("diagnose.again")).clicked() {
                            again = true;
                        }
                        if ui
                            .button(tr("diagnose.with-login"))
                            .on_hover_text(tr("diagnose.with-login-hover"))
                            .clicked()
                        {
                            login = true;
                        }
                    });
                    ui.label(
                        RichText::new(tr("diagnose.with-login-hover"))
                            .weak()
                            .small(),
                    );
                }
            });
        if let Some(step) = chosen {
            let id = window.bmc_id.clone();
            self.fleet.diagnose = None;
            match step {
                NextStep::TrustCertificate { .. } | NextStep::Repin { .. } => {
                    self.check_certificate(&id);
                }
                NextStep::EditCredentials | NextStep::ChooseDriver => self.open_edit(&id),
                NextStep::ShowSessions | NextStep::ResetBmc => {
                    if let Some(bmc) = self.entry(&id).cloned() {
                        self.open_manage(&bmc);
                    }
                }
                NextStep::Wait => {}
            }
        } else if !open {
            self.fleet.diagnose = None;
        } else if login || again {
            self.diagnose_run(login);
        }
    }
}
