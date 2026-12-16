//! Whose a session on a BMC is, and ending what an earlier run of this
//! program left behind. Only sessions on the program's own record are ever
//! ended from here; everything else is somebody else's and stays.

use std::time::{Duration, Instant};

use bmcview_core::audit::{self, Open};
use bmcview_core::config::Bmc;
use bmcview_core::ledger::{CleanupReport, Ledger, Owner, Scope};
use bmcview_driver_api::SessionInfo;
use eframe::egui::{self, RichText};

use super::MainUi;
use super::dialogs::Problem;
use super::fx::{Fx, FxMsg};
use super::work::{Failure, Op};
use crate::i18n::{self, tr, tr_args};

/// How long a look at the record is good for.
const FRESH: Duration = Duration::from_secs(1);

struct Looked {
    key: (String, u16, Vec<String>),
    at: Instant,
    owners: Vec<Owner>,
}

/// The sessions a clean-up will end, as the user is shown them.
struct Ask {
    bmc: Bmc,
    sessions: Vec<SessionInfo>,
    foreign: usize,
}

#[derive(Default)]
pub(super) struct State {
    looked: Option<Looked>,
    ask: Option<Ask>,
    /// A clean-up is running for this BMC id.
    busy: Option<String>,
    report: Option<(Bmc, CleanupReport)>,
}

pub(super) struct Msg {
    bmc: Bmc,
    result: Result<CleanupReport, Failure>,
}

fn describe(session: &SessionInfo) -> String {
    let part = |v: &Option<String>| v.clone().unwrap_or_else(|| "—".to_owned());
    tr_args(
        "leftovers.session",
        &[
            ("user", &part(&session.user)),
            ("client", &part(&session.client)),
            ("kind", &part(&session.kind)),
            ("id", &session.id),
        ],
    )
}

fn owners_of(ledger: &Ledger, host: &str, port: u16, sessions: &[SessionInfo]) -> Vec<Owner> {
    match ledger.annotate(host, port, sessions.to_vec()) {
        Ok(listed) => listed.into_iter().map(|l| l.owner).collect(),
        Err(e) => {
            // Without the record nothing is ours: nothing gets ended.
            tracing::warn!(error = %e, "the session record could not be read");
            vec![Owner::Foreign; sessions.len()]
        }
    }
}

impl Fx {
    /// Whose each of these sessions is, in their order.
    pub fn owners(&mut self, host: &str, port: u16, sessions: &[SessionInfo]) -> Vec<Owner> {
        let key = (
            host.to_owned(),
            port,
            sessions.iter().map(|s| s.id.clone()).collect::<Vec<_>>(),
        );
        if let Some(l) = &self.leftovers.looked
            && l.key == key
            && l.at.elapsed() < FRESH
        {
            return l.owners.clone();
        }
        let owners = owners_of(&self.ledger, host, port, sessions);
        self.leftovers.looked = Some(Looked {
            key,
            at: Instant::now(),
            owners: owners.clone(),
        });
        owners
    }

    /// The button under a BMC's session list.
    pub fn leftovers_button(
        &mut self,
        ui: &mut egui::Ui,
        bmc: &Bmc,
        sessions: &[SessionInfo],
        owners: &[Owner],
    ) {
        let mine = |owner: Owner| {
            sessions
                .iter()
                .zip(owners)
                .filter(|(s, o)| **o == owner && !s.current)
                .map(|(s, _)| s.clone())
                .collect::<Vec<_>>()
        };
        let leftovers = mine(Owner::Leftover);
        let busy = self.leftovers.busy.as_deref() == Some(bmc.id.as_str());
        let button = egui::Button::new(tr("leftovers.end"));
        let response = ui
            .add_enabled(!leftovers.is_empty() && !busy, button)
            .on_disabled_hover_text(tr("leftovers.none"));
        if response.clicked() {
            self.leftovers.ask = Some(Ask {
                bmc: bmc.clone(),
                foreign: mine(Owner::Foreign).len(),
                sessions: leftovers,
            });
        }
    }
}

/// The mark behind one session row.
pub(super) fn mark(ui: &mut egui::Ui, session: &SessionInfo, owner: Option<&Owner>) {
    // The session a listing was made with is marked as such already.
    if session.current {
        return;
    }
    let key = match owner {
        Some(Owner::ThisRun) => "leftovers.owner.this-run",
        Some(Owner::Leftover) => "leftovers.owner.leftover",
        Some(Owner::Foreign) | None => "leftovers.owner.foreign",
    };
    ui.label(RichText::new(tr(key)).weak());
}

impl MainUi {
    fn end_leftovers(&mut self, bmc: &Bmc) {
        self.fx.leftovers.busy = Some(bmc.id.clone());
        let shared = self.shared.clone();
        let tell = self.fx.tell.clone();
        let ledger = self.fx.ledger.clone();
        let config = self.inv.merged.as_config().clone();
        let bmc = bmc.clone();
        self.deps.runtime.spawn(async move {
            let result = shared
                .login(&config, &bmc, |r| async move {
                    ledger
                        .cleanup(&*r.driver, &r.target, &r.creds, Scope::Leftovers)
                        .await
                })
                .await;
            let event = |id: &str| {
                audit::Event::of(Open::SessionEnd, Some(&bmc))
                    .param("session", id)
                    .param("leftover", true)
            };
            match &result {
                Ok(report) => {
                    for id in &report.ended {
                        shared.audit(event(id).ok());
                    }
                    for (id, e) in &report.failed {
                        shared.audit(event(id).failed(e));
                    }
                }
                Err(f) => shared.audit(event("").failed(&f.to_error())),
            }
            tell.send(FxMsg::Leftovers(Msg { bmc, result }));
        });
    }

    pub(super) fn leftovers_answer(&mut self, msg: Msg) {
        let Msg { bmc, result } = msg;
        self.fx.leftovers.busy = None;
        self.fx.leftovers.looked = None;
        match result {
            Ok(report) => {
                // The list on screen is from before.
                if self.manage.as_ref().is_some_and(|m| m.bmc_id == bmc.id) {
                    self.start(&bmc, Op::Sessions);
                }
                self.fx.leftovers.report = Some((bmc, report));
            }
            Err(failure) => self.problem = Some(Problem { bmc, failure }),
        }
    }

    pub(super) fn leftovers_dialogs(&mut self, ctx: &egui::Context) {
        if let Some(ask) = self.fx.leftovers.ask.take() {
            let mut keep = true;
            let mut go = false;
            let response = egui::Modal::new(egui::Id::unique("leftovers-ask")).show(ctx, |ui| {
                ui.set_width(520.0);
                ui.heading(tr_args(
                    "leftovers.ask-title",
                    &[("title", ask.bmc.title())],
                ));
                ui.add_space(6.0);
                ui.label(tr_args(
                    "leftovers.ask-about",
                    &[("count", &ask.sessions.len().to_string())],
                ));
                for session in &ask.sessions {
                    ui.label(describe(session));
                }
                ui.add_space(6.0);
                ui.label(
                    RichText::new(tr_args(
                        "leftovers.ask-foreign",
                        &[("count", &ask.foreign.to_string())],
                    ))
                    .weak(),
                );
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    if ui.button(tr("leftovers.ask-go")).clicked() {
                        go = true;
                    }
                    if ui.button(tr("button.cancel")).clicked() {
                        keep = false;
                    }
                });
            });
            if response.should_close() {
                keep = false;
            }
            if go {
                let bmc = ask.bmc.clone();
                self.end_leftovers(&bmc);
            } else if keep {
                self.fx.leftovers.ask = Some(ask);
            }
        }

        let Some((bmc, report)) = self.fx.leftovers.report.take() else {
            return;
        };
        let mut keep = true;
        let response = egui::Modal::new(egui::Id::unique("leftovers-report")).show(ctx, |ui| {
            ui.set_width(520.0);
            ui.heading(tr_args("leftovers.report-title", &[("title", bmc.title())]));
            ui.add_space(6.0);
            let lists = [
                ("leftovers.report.ended", &report.ended),
                ("leftovers.report.expired", &report.expired),
                ("leftovers.report.reassigned", &report.reassigned),
                ("leftovers.report.in-use", &report.in_use),
            ];
            for (key, ids) in lists {
                if !ids.is_empty() {
                    ui.label(tr_args(key, &[("count", &ids.len().to_string())]));
                    for id in ids {
                        ui.label(RichText::new(id).weak());
                    }
                }
            }
            if !report.failed.is_empty() {
                let colour = ui.visuals().error_fg_color;
                ui.colored_label(
                    colour,
                    tr_args(
                        "leftovers.report.failed",
                        &[("count", &report.failed.len().to_string())],
                    ),
                );
                for (id, e) in &report.failed {
                    ui.label(tr_args(
                        "leftovers.report.failed-row",
                        &[
                            ("id", id),
                            ("title", &i18n::error_title(e.kind)),
                            ("detail", &e.detail),
                        ],
                    ));
                }
            }
            ui.label(
                RichText::new(tr_args(
                    "leftovers.report.foreign",
                    &[("count", &report.foreign.to_string())],
                ))
                .weak(),
            );
            ui.add_space(10.0);
            if ui.button(tr("button.close")).clicked() {
                keep = false;
            }
        });
        if response.should_close() {
            keep = false;
        }
        if keep {
            self.fx.leftovers.report = Some((bmc, report));
        }
    }
}
