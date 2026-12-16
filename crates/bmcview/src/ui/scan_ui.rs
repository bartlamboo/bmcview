//! The scan dialog: finding BMCs in a range of addresses the user types.
//!
//! Nothing is scanned that the user did not type: the field starts empty,
//! there is no "my subnet" shortcut, and Start stays disabled until the text
//! is a valid range. A scan connects, reads the certificate and asks who is
//! there without a login. What it finds is a review list; adding an entry
//! stores its address and type, no credential and no trust.

use std::collections::HashSet;
use std::net::IpAddr;

use bmcview_core::config::Bmc;
use bmcview_core::jobs::CancelToken;
use bmcview_core::scan::{
    Known, MAX_ADDRESSES, RangeError, ScanError, ScanEvent, ScanHit, ScanOptions, ScanRange,
    ScanReport, Scanner,
};
use eframe::egui::{self, RichText};

use super::MainUi;
use super::fleet_ui::Told as FleetTold;
use crate::i18n::{tr, tr_args};

pub(super) enum Told {
    Event(u64, ScanEvent),
    Done(u64, Result<ScanReport, ScanError>),
}

pub(super) struct ScanDialog {
    typed: String,
    /// Tells one scan of this dialog from the next.
    serial: u64,
    running: Option<CancelToken>,
    progress: Option<(usize, usize)>,
    hits: Vec<ScanHit>,
    ticked: HashSet<IpAddr>,
    report: Option<ScanReport>,
    error: Option<String>,
    added: Option<usize>,
}

fn range_error(error: &RangeError) -> Option<String> {
    Some(match error {
        RangeError::Empty => return None,
        RangeError::Invalid(_) => tr("scan.error.invalid"),
        RangeError::Backwards => tr("scan.error.backwards"),
        RangeError::TooLarge { .. } => tr_args(
            "scan.error.too-large",
            &[("max", &MAX_ADDRESSES.to_string())],
        ),
    })
}

impl MainUi {
    pub(super) fn open_scan(&mut self) {
        if self.fleet.scan.is_none() {
            self.fleet.scan = Some(ScanDialog {
                typed: String::new(),
                serial: 0,
                running: None,
                progress: None,
                hits: Vec::new(),
                ticked: HashSet::new(),
                report: None,
                error: None,
                added: None,
            });
        }
    }

    fn scan_start(&mut self, range: ScanRange) {
        let known: Vec<Known> = self
            .inv
            .merged
            .bmcs()
            .iter()
            .map(|bmc| Known {
                bmc_id: bmc.id.clone(),
                host: bmc.host.clone(),
                port: self.shared.port_of(bmc),
            })
            .collect();
        let Some(dialog) = &mut self.fleet.scan else {
            return;
        };
        let cancel = CancelToken::new();
        dialog.serial += 1;
        dialog.running = Some(cancel.clone());
        dialog.progress = Some((0, range.count()));
        dialog.hits.clear();
        dialog.ticked.clear();
        dialog.report = None;
        dialog.error = None;
        dialog.added = None;
        let serial = dialog.serial;
        let scanner = Scanner::new(
            self.fleet.dialer.clone(),
            self.deps.registry.clone(),
            self.shared.audit_log(),
        );
        let teller = self.fleet.teller();
        self.deps.runtime.spawn(async move {
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let events = teller.clone();
            let forward = tokio::spawn(async move {
                while let Some(event) = rx.recv().await {
                    events.send(FleetTold::Scan(Told::Event(serial, event)));
                }
            });
            let result = scanner
                .scan(&range, ScanOptions::default(), &known, cancel, Some(tx))
                .await;
            // Every event before the end.
            let _ = forward.await;
            teller.send(FleetTold::Scan(Told::Done(serial, result)));
        });
    }

    pub(super) fn scan_told(&mut self, told: Told) {
        let Some(dialog) = &mut self.fleet.scan else {
            return;
        };
        match told {
            Told::Event(serial, _) | Told::Done(serial, _) if serial != dialog.serial => {}
            Told::Event(_, ScanEvent::Checked { done, total }) => {
                dialog.progress = Some((done, total));
            }
            Told::Event(_, ScanEvent::Found(hit)) => dialog.hits.push(hit),
            Told::Done(_, Ok(report)) => {
                dialog.running = None;
                dialog.hits = report.hits.clone();
                dialog.report = Some(report);
            }
            Told::Done(_, Err(ScanError::Audit(e))) => {
                tracing::error!(error = %e, "scan refused: the audit log is not writable");
                dialog.running = None;
                dialog.progress = None;
                dialog.error = Some(tr("scan.error.audit"));
            }
        }
    }

    /// Adds the ticked hits as entries: address and type, nothing else.
    fn scan_add(&mut self) {
        let Some(dialog) = &mut self.fleet.scan else {
            return;
        };
        let mut added = 0;
        let mut error = None;
        for hit in &mut dialog.hits {
            if hit.saved.is_some() || !dialog.ticked.contains(&hit.address) {
                continue;
            }
            let address = hit.address.to_string();
            let mut bmc = Bmc::new("", &address, hit.driver.as_deref().unwrap_or(""), "");
            if hit.port != 443 {
                bmc.port = Some(hit.port);
            }
            let id = bmc.id.clone();
            match self.config.upsert_without_driver(bmc) {
                Ok(()) => {
                    hit.saved = Some(id);
                    added += 1;
                }
                Err(e) => error = Some(e.to_string()),
            }
        }
        dialog.ticked.clear();
        dialog.added = Some(added);
        if error.is_some() {
            dialog.error = error;
        }
        if added > 0 {
            self.save_config();
        }
    }

    pub(super) fn scan_dialog(&mut self, ctx: &egui::Context) {
        let Some(dialog) = &mut self.fleet.scan else {
            return;
        };
        let parsed = ScanRange::parse(&dialog.typed);
        let running = dialog.running.is_some();
        let (mut start, mut add, mut close) = (false, false, false);
        let registry = &self.deps.registry;
        let response = egui::Modal::new(egui::Id::unique("scan-range")).show(ctx, |ui| {
            ui.set_width(560.0);
            ui.heading(tr("scan.title"));
            ui.label(RichText::new(tr("scan.help")).weak());
            ui.add_space(8.0);
            let l = ui.label(tr("scan.range"));
            ui.add_enabled(
                !running,
                egui::TextEdit::singleline(&mut dialog.typed)
                    .hint_text(tr("scan.range-hint"))
                    .desired_width(560.0),
            )
            .labelled_by(l.id);
            match &parsed {
                Ok(range) => {
                    ui.label(tr_args(
                        "scan.count",
                        &[
                            ("count", &range.count().to_string()),
                            ("first", &range.first().to_string()),
                            ("last", &range.last().to_string()),
                        ],
                    ));
                }
                Err(e) => match range_error(e) {
                    Some(text) => {
                        ui.colored_label(ui.visuals().error_fg_color, text);
                    }
                    None => {
                        ui.label(RichText::new(tr("scan.nothing-typed")).weak());
                    }
                },
            }
            if let Some(error) = &dialog.error {
                ui.colored_label(ui.visuals().error_fg_color, error);
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(
                        parsed.is_ok() && !running,
                        egui::Button::new(tr("scan.start")),
                    )
                    .clicked()
                {
                    start = true;
                }
                if running
                    && ui.button(tr("scan.cancel")).clicked()
                    && let Some(cancel) = &dialog.running
                {
                    cancel.cancel();
                }
                if let Some((done, total)) = dialog.progress {
                    if running {
                        ui.spinner();
                    }
                    ui.label(tr_args(
                        "scan.progress",
                        &[("done", &done.to_string()), ("total", &total.to_string())],
                    ));
                }
            });
            if let Some(report) = &dialog.report {
                let key = if report.cancelled {
                    "scan.done-cancelled"
                } else {
                    "scan.done"
                };
                ui.label(tr_args(
                    key,
                    &[
                        ("tried", &report.tried.to_string()),
                        ("total", &report.total.to_string()),
                        ("hits", &report.hits.len().to_string()),
                    ],
                ));
            }
            if !dialog.hits.is_empty() {
                ui.add_space(6.0);
                egui::ScrollArea::vertical()
                    .max_height(320.0)
                    .show(ui, |ui| {
                        egui::Grid::new("scan-hits")
                            .striped(true)
                            .num_columns(4)
                            .show(ui, |ui| {
                                ui.label(RichText::new(tr("scan.col-address")).strong());
                                ui.label(RichText::new(tr("scan.col-type")).strong());
                                ui.label(RichText::new(tr("scan.col-firmware")).strong());
                                ui.label(RichText::new(tr("scan.col-saved")).strong());
                                ui.end_row();
                                for hit in &dialog.hits {
                                    let address = hit.address.to_string();
                                    if hit.saved.is_some() {
                                        ui.label(&address);
                                    } else {
                                        let mut on = dialog.ticked.contains(&hit.address);
                                        if ui.checkbox(&mut on, &address).changed() {
                                            if on {
                                                dialog.ticked.insert(hit.address);
                                            } else {
                                                dialog.ticked.remove(&hit.address);
                                            }
                                        }
                                    }
                                    let kind = match &hit.driver {
                                        Some(id) => match registry.get(id) {
                                            Some(d) => d.descriptor().badge.to_owned(),
                                            None => id.clone(),
                                        },
                                        None if hit.fingerprint.is_none() => tr("scan.no-tls"),
                                        None => tr("scan.type-unknown"),
                                    };
                                    ui.label(kind);
                                    ui.label(hit.firmware.as_deref().unwrap_or("-"));
                                    ui.label(if hit.saved.is_some() {
                                        tr("scan.saved")
                                    } else {
                                        tr("scan.not-saved")
                                    });
                                    ui.end_row();
                                }
                            });
                    });
                ui.label(RichText::new(tr("scan.add-help")).weak());
            }
            if let Some(added) = dialog.added {
                ui.label(tr_args("scan.added", &[("count", &added.to_string())]));
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let count = dialog.ticked.len();
                if ui
                    .add_enabled(
                        count > 0,
                        egui::Button::new(tr_args("scan.add", &[("count", &count.to_string())])),
                    )
                    .clicked()
                {
                    add = true;
                }
                if ui.button(tr("scan.close")).clicked() {
                    close = true;
                }
            });
        });
        if start && let Ok(range) = parsed {
            self.scan_start(range);
        }
        if add {
            self.scan_add();
        }
        if (close || response.should_close())
            && let Some(dialog) = self.fleet.scan.take()
            && let Some(cancel) = dialog.running
        {
            cancel.cancel();
        }
    }
}
