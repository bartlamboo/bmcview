//! One action on many BMCs: pick the BMCs and the action, read the plan,
//! confirm (by typing the count when the action is disruptive), watch it
//! run, read the result. The rails are the core's (`bulk`): this file never
//! builds a list or a confirmation of its own.

use std::path::PathBuf;

use bmcview_core::bulk::{
    self, BulkAction, BulkPlan, BulkPower, BulkReport, BulkSettings, BulkTarget, Confirmed, Refusal,
};
use bmcview_core::config::Bmc;
use bmcview_core::jobs::{self, CancelToken, Outcome, Progress};
use bmcview_driver_api::{BootTarget, RemoteUrl};
use eframe::egui::{self, RichText};

use super::MainUi;
use super::fx::FxMsg;
use super::urlmount;
use crate::i18n::{self, tr, tr_args};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Choose,
    Preparing,
    Plan,
    Running,
    Report,
}

/// One line of the progress table.
struct Line {
    bmc: Bmc,
    state: Option<LineState>,
}

enum LineState {
    Running,
    Finished(Outcome),
}

pub(super) struct Dialog {
    page: Page,
    /// The list as it was when the dialog opened, with the user's ticks.
    /// Not looked up again.
    items: Vec<(Bmc, bool)>,
    url: String,
    error: Option<String>,
    plan: Option<BulkPlan>,
    /// The BMCs of the selection the action cannot run on, and why.
    left_out: Vec<(Bmc, String)>,
    typed: String,
    lines: Vec<Line>,
    cancel: Option<CancelToken>,
    /// The runs so far: the first, then each "continue".
    reports: Vec<BulkReport>,
    csv_path: String,
    csv_note: Option<Result<String, String>>,
}

pub(super) enum Msg {
    Prepared {
        action: BulkAction,
        targets: Vec<BulkTarget>,
        left_out: Vec<(Bmc, String)>,
    },
    Progress(Progress),
    Done(Box<BulkReport>),
}

/// The name of an action as the plan and the result show it.
fn action_text(action: &BulkAction) -> String {
    match action {
        BulkAction::RefreshInfo => tr("bulk.action.refresh"),
        BulkAction::Indicator(true) => tr("bulk.action.indicator-on"),
        BulkAction::Indicator(false) => tr("bulk.action.indicator-off"),
        BulkAction::Power(p) => tr_args(
            "bulk.action.power",
            &[("action", &i18n::power_action(p.action()))],
        ),
        BulkAction::BootOnce(target) => tr_args(
            "bulk.action.boot-once",
            &[("target", &i18n::boot_target(*target))],
        ),
        BulkAction::MountUrl(url) => {
            tr_args("bulk.action.mount-url", &[("image", url.without_query())])
        }
        BulkAction::Eject => tr("bulk.action.eject"),
    }
}

/// Why a BMC was skipped or not run, in the words of the catalogue.
fn reason_text(reason: &str) -> String {
    let key = match reason {
        bulk::ALREADY_IN_STATE => "bulk.reason.already-in-state",
        bulk::ALREADY_MOUNTED => "bulk.reason.already-mounted",
        bulk::NOTHING_MOUNTED => "bulk.reason.nothing-mounted",
        jobs::HALTED => "bulk.reason.halted",
        jobs::CREDENTIAL_STOPPED => "bulk.reason.credential-stopped",
        jobs::CANARY_FAILED => "bulk.reason.canary-failed",
        other => return other.to_owned(),
    };
    tr(key)
}

fn outcome_text(outcome: &Outcome) -> String {
    match outcome {
        Outcome::Ok => tr("bulk.outcome.ok"),
        Outcome::Failed { kind, detail } => tr_args(
            "bulk.outcome.failed",
            &[("title", &i18n::error_title(*kind)), ("detail", detail)],
        ),
        Outcome::Skipped(why) => tr_args("bulk.outcome.skipped", &[("why", &reason_text(why))]),
        Outcome::Cancelled => tr("bulk.outcome.cancelled"),
        Outcome::NotRun(why) => tr_args("bulk.outcome.not-run", &[("why", &reason_text(why))]),
    }
}

impl Dialog {
    fn ticked(&self) -> usize {
        self.items.iter().filter(|(_, on)| *on).count()
    }

    fn lines_of(plan: &BulkPlan) -> Vec<Line> {
        plan.bmcs()
            .map(|bmc| Line {
                bmc: bmc.clone(),
                state: None,
            })
            .collect()
    }
}

impl MainUi {
    /// Opens the dialog on the BMCs the list shows right now.
    pub(super) fn open_bulk(&mut self) {
        let items = self
            .listed()
            .iter()
            .filter_map(|id| self.entry(id).cloned())
            .map(|bmc| (bmc, true))
            .collect();
        self.fx.bulk = Some(Dialog {
            page: Page::Choose,
            items,
            url: String::new(),
            error: None,
            plan: None,
            left_out: Vec::new(),
            typed: String::new(),
            lines: Vec::new(),
            cancel: None,
            reports: Vec::new(),
            csv_path: String::new(),
            csv_note: None,
        });
    }

    /// Why `action` cannot run on this BMC, if it cannot.
    fn bulk_unfit(&self, bmc: &Bmc, action: &BulkAction) -> Option<String> {
        let Some(driver) = self.deps.registry.get(&bmc.driver) else {
            return Some(tr("bulk.unfit.no-type"));
        };
        let caps = driver.descriptor().capabilities;
        let fits = match action {
            BulkAction::RefreshInfo => caps.system_info,
            BulkAction::Indicator(_) => caps.indicator,
            BulkAction::Power(_) => caps.power_control,
            BulkAction::BootOnce(_) => caps.boot_override,
            BulkAction::Eject => caps.virtual_media,
            BulkAction::MountUrl(_) => {
                caps.virtual_media
                    && driver.accepts_media_url(self.shared.probed_variant(&bmc.id).as_deref())
            }
        };
        (!fits).then(|| tr("bulk.unfit.not-offered"))
    }

    /// Makes the targets of the ticked BMCs. Sends no action.
    fn bulk_prepare(&mut self, action: BulkAction, ticked: Vec<Bmc>) {
        let mut left_out = Vec::new();
        let mut fit = Vec::new();
        for bmc in ticked {
            match self.bulk_unfit(&bmc, &action) {
                Some(why) => left_out.push((bmc, why)),
                None => fit.push(bmc),
            }
        }
        let shared = self.shared.clone();
        let tell = self.fx.tell.clone();
        let config = self.inv.merged.as_config().clone();
        self.deps.runtime.spawn(async move {
            let mut targets = Vec::new();
            for bmc in fit {
                match shared.ready(&config, &bmc).await {
                    Ok(r) => targets.push(BulkTarget {
                        bmc,
                        driver: r.driver,
                        target: r.target,
                        creds: r.creds,
                        variant: r.variant,
                    }),
                    Err(failure) => {
                        let e = failure.to_error();
                        left_out.push((bmc, i18n::error_title(e.kind)));
                    }
                }
            }
            tell.send(FxMsg::Bulk(Msg::Prepared {
                action,
                targets,
                left_out,
            }));
        });
    }

    fn bulk_run(&mut self, confirmed: Confirmed) -> CancelToken {
        let cancel = CancelToken::new();
        let runner = self.fx.runner.clone();
        let shelf = self.fx.shelf.clone();
        let tell = self.fx.tell.clone();
        let token = cancel.clone();
        self.deps.runtime.spawn(async move {
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let forward = {
                let tell = tell.clone();
                tokio::spawn(async move {
                    while let Some(progress) = rx.recv().await {
                        tell.send(FxMsg::Bulk(Msg::Progress(progress)));
                    }
                })
            };
            let settings = BulkSettings::default();
            let report = bulk::run(&runner, confirmed, &settings, shelf, token, Some(tx)).await;
            // Every progress line is on its way before the result is.
            let _ = forward.await;
            tell.send(FxMsg::Bulk(Msg::Done(Box::new(report))));
        });
        cancel
    }

    pub(super) fn bulk_answer(&mut self, msg: Msg) {
        match msg {
            Msg::Prepared {
                action,
                targets,
                left_out,
            } => {
                let Some(d) = self.fx.bulk.as_mut().filter(|d| d.page == Page::Preparing) else {
                    return;
                };
                d.left_out = left_out;
                match BulkPlan::new(action, targets) {
                    Ok(plan) => {
                        d.plan = Some(plan);
                        d.typed.clear();
                        d.error = None;
                        d.page = Page::Plan;
                    }
                    Err(_) => {
                        d.plan = None;
                        d.error = Some(tr("bulk.error.empty"));
                        d.page = Page::Choose;
                    }
                }
            }
            Msg::Progress(progress) => {
                let Some(d) = self.fx.bulk.as_mut() else {
                    return;
                };
                match progress {
                    Progress::Started { index } => {
                        if let Some(line) = d.lines.get_mut(index) {
                            line.state = Some(LineState::Running);
                        }
                    }
                    Progress::Finished { index, outcome } => {
                        if let Some(line) = d.lines.get_mut(index) {
                            line.state = Some(LineState::Finished(outcome));
                        }
                    }
                }
            }
            Msg::Done(report) => {
                // The record is written whether or not the dialog is open.
                for event in report.audit_events() {
                    self.shared.audit(event);
                }
                for row in &report.rows {
                    if let Some(info) = &row.info {
                        self.remember_info(&row.bmc.id, info);
                    }
                }
                if let Some(d) = self.fx.bulk.as_mut() {
                    d.lines = report
                        .rows
                        .iter()
                        .map(|row| Line {
                            bmc: row.bmc.clone(),
                            state: Some(LineState::Finished(row.outcome.clone())),
                        })
                        .collect();
                    d.reports.push(*report);
                    d.cancel = None;
                    d.page = Page::Report;
                }
            }
        }
    }

    /// Writes every run of this dialog to one CSV file. Never over a file
    /// that is there.
    fn bulk_export(reports: &[BulkReport], path: &str) -> Result<String, String> {
        let path = PathBuf::from(path.trim());
        if path.as_os_str().is_empty() {
            return Err(tr("bulk.csv.error.path"));
        }
        if path.exists() {
            return Err(tr("bulk.csv.error.exists"));
        }
        let mut text = String::new();
        for (i, report) in reports.iter().enumerate() {
            let csv = report.to_csv();
            if i == 0 {
                text.push_str(&csv);
            } else if let Some((_, rows)) = csv.split_once('\n') {
                text.push_str(rows);
            }
        }
        std::fs::write(&path, text)
            .map_err(|e| tr_args("bulk.csv.error.write", &[("error", &e.to_string())]))?;
        Ok(tr_args(
            "bulk.csv.written",
            &[("path", &path.display().to_string())],
        ))
    }

    pub(super) fn bulk_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut d) = self.fx.bulk.take() else {
            return;
        };
        let mut keep = true;
        let mut pick: Option<BulkAction> = None;
        let mut run = false;
        let mut go_on = false;
        let response = egui::Modal::new(egui::Id::unique("bulk")).show(ctx, |ui| {
            ui.set_width(620.0);
            ui.heading(tr("bulk.title"));
            ui.add_space(6.0);
            match d.page {
                Page::Choose => {
                    ui.label(tr_args(
                        "bulk.choose.count",
                        &[
                            ("ticked", &d.ticked().to_string()),
                            ("all", &d.items.len().to_string()),
                        ],
                    ));
                    ui.label(RichText::new(tr("bulk.choose.frozen")).weak());
                    egui::ScrollArea::vertical()
                        .id_salt("bulk-items")
                        .max_height(260.0)
                        .show(ui, |ui| {
                            for (bmc, on) in &mut d.items {
                                ui.checkbox(
                                    on,
                                    tr_args(
                                        "bulk.item",
                                        &[("title", bmc.title()), ("host", &bmc.host)],
                                    ),
                                );
                            }
                        });
                    ui.add_space(8.0);
                    ui.label(RichText::new(tr("bulk.choose.action")).strong());
                    ui.horizontal_wrapped(|ui| {
                        if ui.button(tr("bulk.do.refresh")).clicked() {
                            pick = Some(BulkAction::RefreshInfo);
                        }
                        if ui.button(tr("bulk.do.indicator-on")).clicked() {
                            pick = Some(BulkAction::Indicator(true));
                        }
                        if ui.button(tr("bulk.do.indicator-off")).clicked() {
                            pick = Some(BulkAction::Indicator(false));
                        }
                        // The list is the core's: it has no NMI.
                        ui.menu_button(tr("bulk.do.power"), |ui| {
                            for power in BulkPower::ALL {
                                if ui.button(i18n::power_action(power.action())).clicked() {
                                    pick = Some(BulkAction::Power(power));
                                }
                            }
                        });
                        ui.menu_button(tr("bulk.do.boot-once"), |ui| {
                            for target in BootTarget::ALL {
                                if ui.button(i18n::boot_target(target)).clicked() {
                                    pick = Some(BulkAction::BootOnce(target));
                                }
                            }
                        });
                        if ui.button(tr("bulk.do.eject")).clicked() {
                            pick = Some(BulkAction::Eject);
                        }
                    });
                    ui.add_space(4.0);
                    let l = ui.label(tr("bulk.url"));
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut d.url)
                                .hint_text(tr("urlmount.url-hint"))
                                .desired_width(440.0),
                        )
                        .labelled_by(l.id);
                        if ui.button(tr("bulk.do.mount-url")).clicked() {
                            match RemoteUrl::parse(&d.url) {
                                Ok(url) => pick = Some(BulkAction::MountUrl(url)),
                                Err(e) => d.error = Some(urlmount::refusal(&e)),
                            }
                        }
                    });
                }
                Page::Preparing => {
                    ui.label(tr("bulk.preparing"));
                }
                Page::Plan => {
                    if let Some(plan) = &d.plan {
                        ui.label(RichText::new(action_text(plan.action())).strong());
                        if let BulkAction::Power(p) = plan.action() {
                            ui.label(i18n::power_effect(p.action()));
                        }
                        ui.label(tr_args(
                            "bulk.plan.count",
                            &[("count", &plan.count().to_string())],
                        ));
                        egui::ScrollArea::vertical()
                            .id_salt("bulk-plan")
                            .max_height(220.0)
                            .show(ui, |ui| {
                                for bmc in plan.bmcs() {
                                    ui.label(tr_args(
                                        "bulk.item",
                                        &[("title", bmc.title()), ("host", &bmc.host)],
                                    ));
                                }
                            });
                        if !d.left_out.is_empty() {
                            ui.add_space(6.0);
                            ui.label(tr_args(
                                "bulk.plan.left-out",
                                &[("count", &d.left_out.len().to_string())],
                            ));
                            for (bmc, why) in &d.left_out {
                                ui.label(
                                    RichText::new(tr_args(
                                        "bulk.plan.left-out-row",
                                        &[("title", bmc.title()), ("why", why)],
                                    ))
                                    .weak(),
                                );
                            }
                        }
                        if plan.action().is_disruptive() {
                            ui.add_space(6.0);
                            ui.label(RichText::new(tr("bulk.plan.one-by-one")).weak());
                        }
                        if plan.needs_typed_count() {
                            ui.add_space(6.0);
                            let l = ui.label(tr("bulk.plan.type-count"));
                            ui.add(egui::TextEdit::singleline(&mut d.typed).desired_width(120.0))
                                .labelled_by(l.id);
                        }
                    }
                }
                Page::Running | Page::Report => {
                    if let Some(report) = d.reports.last().filter(|_| d.page == Page::Report) {
                        ui.label(RichText::new(action_text(report.action())).strong());
                    } else if let Some(plan) = &d.plan {
                        ui.label(RichText::new(action_text(plan.action())).strong());
                    }
                    egui::ScrollArea::vertical()
                        .id_salt("bulk-lines")
                        .max_height(320.0)
                        .show(ui, |ui| {
                            // What earlier runs of this dialog finished.
                            let earlier = d.reports.len().saturating_sub(usize::from(
                                d.page == Page::Report,
                            ));
                            for report in &d.reports[..earlier] {
                                for row in &report.rows {
                                    if matches!(&row.outcome, Outcome::NotRun(w) if w == jobs::HALTED)
                                    {
                                        continue;
                                    }
                                    ui.label(tr_args(
                                        "bulk.line",
                                        &[
                                            ("title", row.bmc.title()),
                                            ("state", &outcome_text(&row.outcome)),
                                        ],
                                    ));
                                }
                            }
                            for line in &d.lines {
                                let state = match &line.state {
                                    None => tr("bulk.state.waiting"),
                                    Some(LineState::Running) => tr("bulk.state.running"),
                                    Some(LineState::Finished(outcome)) => outcome_text(outcome),
                                };
                                ui.label(tr_args(
                                    "bulk.line",
                                    &[("title", line.bmc.title()), ("state", &state)],
                                ));
                            }
                        });
                    if d.page == Page::Report {
                        let last = d.reports.last();
                        let remaining = last
                            .and_then(BulkReport::continue_plan)
                            .map_or(0, |c| c.plan().count());
                        if remaining > 0 {
                            ui.add_space(6.0);
                            let colour = ui.visuals().warn_fg_color;
                            ui.colored_label(colour, tr("bulk.halted"));
                            if ui
                                .button(tr_args(
                                    "bulk.continue",
                                    &[("count", &remaining.to_string())],
                                ))
                                .clicked()
                            {
                                go_on = true;
                            }
                        }
                        ui.add_space(8.0);
                        let l = ui.label(tr("bulk.csv.path"));
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut d.csv_path)
                                    .hint_text(tr("transfer.path-hint"))
                                    .desired_width(440.0),
                            )
                            .labelled_by(l.id);
                            if ui.button(tr("bulk.csv.export")).clicked() {
                                d.csv_note = Some(Self::bulk_export(&d.reports, &d.csv_path));
                            }
                        });
                        match &d.csv_note {
                            Some(Ok(note)) => {
                                ui.label(note);
                            }
                            Some(Err(e)) => {
                                ui.colored_label(ui.visuals().error_fg_color, e);
                            }
                            None => {}
                        }
                    }
                }
            }
            if let Some(e) = &d.error {
                ui.add_space(4.0);
                ui.colored_label(ui.visuals().error_fg_color, e);
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| match d.page {
                Page::Choose | Page::Preparing => {
                    if ui.button(tr("button.cancel")).clicked() {
                        keep = false;
                    }
                }
                Page::Plan => {
                    let count = d.plan.as_ref().map_or(0, BulkPlan::count);
                    if ui
                        .button(tr_args("bulk.plan.run", &[("count", &count.to_string())]))
                        .clicked()
                    {
                        run = true;
                    }
                    if ui.button(tr("install.back")).clicked() {
                        d.error = None;
                        d.page = Page::Choose;
                    }
                    if ui.button(tr("button.cancel")).clicked() {
                        keep = false;
                    }
                }
                Page::Running => {
                    if ui.button(tr("bulk.stop")).clicked()
                        && let Some(cancel) = &d.cancel
                    {
                        cancel.cancel();
                    }
                }
                Page::Report => {
                    if ui.button(tr("button.close")).clicked() {
                        keep = false;
                    }
                }
            });
        });
        // A click next to the dialog does not hide a run or its result.
        if response.should_close() && matches!(d.page, Page::Choose | Page::Plan) {
            keep = false;
        }
        if let Some(action) = pick {
            let ticked: Vec<Bmc> = d
                .items
                .iter()
                .filter(|(_, on)| *on)
                .map(|(bmc, _)| bmc.clone())
                .collect();
            if ticked.is_empty() {
                d.error = Some(tr("bulk.error.none-ticked"));
            } else {
                d.error = None;
                d.page = Page::Preparing;
                self.bulk_prepare(action, ticked);
            }
        }
        if run && let Some(plan) = &d.plan {
            let typed = plan.needs_typed_count().then_some(d.typed.as_str());
            // The plan is confirmed by the core or not at all: a wrong
            // count leaves the dialog as it is and sends nothing.
            match plan.clone().confirm(typed) {
                Ok(confirmed) => {
                    d.error = None;
                    d.lines = Dialog::lines_of(confirmed.plan());
                    d.cancel = Some(self.bulk_run(confirmed));
                    d.page = Page::Running;
                }
                Err(Refusal::Count) => {
                    d.error = Some(tr_args(
                        "bulk.error.count",
                        &[("count", &plan.count().to_string())],
                    ));
                }
                Err(Refusal::Empty) => d.error = Some(tr("bulk.error.empty")),
            }
        }
        if go_on && let Some(confirmed) = d.reports.last().and_then(BulkReport::continue_plan) {
            d.csv_note = None;
            d.lines = Dialog::lines_of(confirmed.plan());
            d.cancel = Some(self.bulk_run(confirmed));
            d.page = Page::Running;
        }
        // While a run is on its way the dialog stays, whatever was clicked.
        if keep || d.page == Page::Running {
            self.fx.bulk = Some(d);
        }
    }
}
