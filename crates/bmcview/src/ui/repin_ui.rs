//! Pinning many certificates at once, after a fleet got new ones: a table
//! of what every BMC presents now against what is pinned, and nothing is
//! pinned that the user did not tick.

use std::collections::BTreeSet;
use std::time::Duration;

use bmcview_core::audit::{self, Open};
use bmcview_core::repin::{self, Row, Skipped, State, Subject, Survey};
use eframe::egui::{self, RichText};

use super::MainUi;
use super::net::Told;
use crate::i18n::{tr, tr_args};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) struct RepinDialog {
    /// Nothing while the handshakes run.
    survey: Option<Survey>,
    ticked: BTreeSet<String>,
    /// What the last "pin" did.
    outcome: Option<String>,
}

fn state_text(state: &State) -> String {
    match state {
        State::Unchanged { .. } => tr("repin.state-unchanged"),
        State::Changed { .. } => tr("repin.state-changed"),
        State::New { .. } => tr("repin.state-new"),
        State::CaTrusted { .. } => tr("repin.state-ca"),
        State::Failed { .. } => tr("repin.state-failed"),
    }
}

fn mono(ui: &mut egui::Ui, text: &str) {
    ui.label(RichText::new(text).monospace().small());
}

impl MainUi {
    /// Opens the dialog and looks at every BMC once: a handshake without a
    /// login, on the route that BMC is normally reached by.
    pub(super) fn open_repin(&mut self, ctx: &egui::Context) {
        self.net.repin = Some(RepinDialog {
            survey: None,
            ticked: BTreeSet::new(),
            outcome: None,
        });
        let shared = self.shared.clone();
        let config = self.inv.merged.as_config().clone();
        let ctx = ctx.clone();
        self.deps.runtime.spawn(async move {
            let net = &shared.net;
            let mut subjects = Vec::new();
            // Entries that cannot be routed at all still get their row.
            let mut unroutable = Vec::new();
            for (n, bmc) in config.bmcs.iter().enumerate() {
                let port = shared.port_of(bmc);
                match net.routed(&config, bmc).await {
                    Ok(routed) => subjects.push(Subject {
                        id: bmc.id.clone(),
                        name: bmc.title().to_owned(),
                        host: bmc.host.clone(),
                        port,
                        route: routed.route,
                    }),
                    Err(failure) => unroutable.push((
                        n,
                        Row {
                            id: bmc.id.clone(),
                            name: bmc.title().to_owned(),
                            endpoint: bmcview_core::tofu::endpoint(&bmc.host, port),
                            state: State::Failed {
                                error: failure.to_error().detail,
                            },
                        },
                    )),
                }
            }
            let mut survey = repin::survey(
                net.pins.clone(),
                subjects,
                HANDSHAKE_TIMEOUT,
                repin::DEFAULT_PARALLEL,
            )
            .await;
            for (n, row) in unroutable {
                survey.rows.insert(n.min(survey.rows.len()), row);
            }
            net.tell(Told::Survey(survey), &ctx);
        });
    }

    pub(super) fn repin_surveyed(&mut self, survey: Survey) {
        // An answer for a dialog that was closed meanwhile is dropped.
        if let Some(dialog) = &mut self.net.repin
            && dialog.survey.is_none()
        {
            dialog.ticked.clear();
            dialog.survey = Some(survey);
        }
    }

    pub(super) fn repin_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut dialog) = self.net.repin.take() else {
            return;
        };
        let mut close = false;
        let mut apply = false;
        let mut again = false;
        let response = egui::Modal::new(egui::Id::unique("repin")).show(ctx, |ui| {
            ui.set_width(900.0);
            ui.heading(tr("repin.title"));
            ui.label(RichText::new(tr("repin.dialog-about")).weak());
            ui.add_space(8.0);
            match &dialog.survey {
                None => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(tr("repin.surveying"));
                    });
                }
                Some(survey) => {
                    for duplicate in &survey.duplicates {
                        let names: Vec<&str> = survey
                            .rows
                            .iter()
                            .filter(|r| duplicate.ids.contains(&r.id))
                            .map(|r| r.name.as_str())
                            .collect();
                        ui.colored_label(
                            ui.visuals().warn_fg_color,
                            tr_args(
                                "repin.duplicate",
                                &[
                                    ("count", &names.len().to_string()),
                                    ("names", &names.join(", ")),
                                ],
                            ),
                        );
                    }
                    if survey.rows.is_empty() {
                        ui.label(tr("repin.nothing"));
                    }
                    egui::ScrollArea::vertical()
                        .max_height(520.0)
                        .show(ui, |ui| {
                            egui::Grid::new("repin-rows")
                                .num_columns(5)
                                .spacing([14.0, 6.0])
                                .striped(true)
                                .show(ui, |ui| {
                                    for key in [
                                        "repin.col-pin",
                                        "repin.col-address",
                                        "repin.col-state",
                                        "repin.col-pinned",
                                        "repin.col-presented",
                                    ] {
                                        ui.label(RichText::new(tr(key)).small().weak());
                                    }
                                    ui.end_row();
                                    for row in &survey.rows {
                                        if row.state.can_pin() {
                                            let mut on = dialog.ticked.contains(&row.id);
                                            if ui.checkbox(&mut on, row.name.as_str()).changed() {
                                                if on {
                                                    dialog.ticked.insert(row.id.clone());
                                                } else {
                                                    dialog.ticked.remove(&row.id);
                                                }
                                            }
                                        } else {
                                            ui.label(row.name.as_str());
                                        }
                                        ui.label(RichText::new(&row.endpoint).weak());
                                        ui.vertical(|ui| {
                                            match &row.state {
                                                State::Changed { .. } => {
                                                    ui.colored_label(
                                                        ui.visuals().error_fg_color,
                                                        state_text(&row.state),
                                                    );
                                                }
                                                State::Failed { error } => {
                                                    ui.label(state_text(&row.state));
                                                    ui.label(RichText::new(error).small().weak());
                                                }
                                                state => {
                                                    ui.label(state_text(state));
                                                }
                                            }
                                            if survey.is_duplicate(&row.id) {
                                                ui.colored_label(
                                                    ui.visuals().warn_fg_color,
                                                    tr("repin.row-duplicate"),
                                                );
                                            }
                                        });
                                        match &row.state {
                                            State::Changed { old, new } => {
                                                mono(ui, old);
                                                mono(ui, new);
                                            }
                                            State::Unchanged { fingerprint } => {
                                                mono(ui, fingerprint);
                                                mono(ui, fingerprint);
                                            }
                                            State::New { fingerprint }
                                            | State::CaTrusted { fingerprint } => {
                                                ui.label("");
                                                mono(ui, fingerprint);
                                            }
                                            State::Failed { .. } => {
                                                ui.label("");
                                                ui.label("");
                                            }
                                        }
                                        ui.end_row();
                                    }
                                });
                        });
                }
            }
            if let Some(outcome) = &dialog.outcome {
                ui.add_space(6.0);
                ui.label(RichText::new(outcome).strong());
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                let count = dialog.ticked.len();
                let label = tr_args("repin.apply", &[("count", &count.to_string())]);
                if ui
                    .add_enabled(count > 0, egui::Button::new(label))
                    .clicked()
                {
                    apply = true;
                }
                if ui
                    .add_enabled(
                        dialog.survey.is_some(),
                        egui::Button::new(tr("repin.again")),
                    )
                    .clicked()
                {
                    again = true;
                }
                if ui.button(tr("button.close")).clicked() {
                    close = true;
                }
            });
        });
        if apply && let Some(survey) = &dialog.survey {
            let ticked: Vec<&str> = dialog.ticked.iter().map(String::as_str).collect();
            match repin::apply(&self.deps.pins, survey, &ticked) {
                Ok(applied) => {
                    for id in &applied.pinned {
                        let bmc = self.entry(id).cloned();
                        let replaced = survey
                            .rows
                            .iter()
                            .any(|r| &r.id == id && matches!(r.state, State::Changed { .. }));
                        tracing::info!(bmc = %id, replaced, "certificate pinned from the survey");
                        if replaced {
                            self.shared
                                .audit(audit::Event::of(Open::Repin, bmc.as_ref()).ok());
                        }
                    }
                    let moved = applied
                        .skipped
                        .iter()
                        .filter(|(_, why)| *why == Skipped::PinMoved)
                        .count();
                    let mut text = tr_args(
                        "repin.done",
                        &[("count", &applied.pinned.len().to_string())],
                    );
                    if moved > 0 {
                        text.push(' ');
                        text.push_str(&tr_args("repin.moved", &[("count", &moved.to_string())]));
                    }
                    dialog.outcome = Some(text);
                }
                Err(e) => dialog.outcome = Some(e.to_string()),
            }
            // What was shown is used up: the table is read again.
            again = true;
        }
        if close || response.should_close() {
            return;
        }
        if again {
            let outcome = dialog.outcome.take().filter(|_| apply);
            self.open_repin(ctx);
            if let Some(d) = &mut self.net.repin {
                d.outcome = outcome;
            }
            return;
        }
        self.net.repin = Some(dialog);
    }
}
