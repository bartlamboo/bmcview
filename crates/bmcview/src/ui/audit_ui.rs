//! The audit log on screen: what was done from this installation, filtered
//! and exported. The log is a local file; the view says so.

use std::time::SystemTime;

use bmcview_core::audit::{self, Action, AuditLog, Entry, Event, Filter, Open};
use bmcview_core::timefmt;
use eframe::egui::{self, RichText};

use super::MainUi;
use super::import_ui::write_new;
use crate::i18n::{tr, tr_args};

/// Column widths of the table.
const WIDTHS: [f32; 6] = [190.0, 110.0, 180.0, 120.0, 110.0, 420.0];

/// What the log file looked like: `None` = there was none.
type FileStamp = Option<(Option<SystemTime>, u64)>;

#[derive(Default)]
pub(super) struct AuditView {
    action: Option<Action>,
    /// Part of a BMC's name, host or id.
    bmc: String,
    from: String,
    until: String,
    export_path: String,
    message: Option<String>,
    /// What the entries on screen were read with.
    read_with: Option<(Filter, FileStamp)>,
    shown_for: String,
    entries: Vec<Entry>,
    unreadable: usize,
    error: Option<String>,
}

/// A moment typed by the user: a full RFC 3339 time, or a day (its start).
fn moment(text: &str) -> Result<Option<SystemTime>, ()> {
    let text = text.trim();
    if text.is_empty() {
        return Ok(None);
    }
    let full = if text.len() == 10 {
        [text, "T00:00:00Z"].concat()
    } else {
        text.to_owned()
    };
    timefmt::from_rfc3339(&full).map(Some).ok_or(())
}

fn about_bmc(entry: &Entry, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    entry.bmc.as_ref().is_some_and(|b| {
        [&b.id, &b.name, &b.host]
            .iter()
            .any(|field| field.to_lowercase().contains(needle))
    })
}

impl MainUi {
    /// The entries the audit view lists now, oldest first.
    #[doc(hidden)]
    pub fn audit_listed(&self) -> &[Entry] {
        &self.inv.audit.entries
    }

    fn read_audit(&mut self) {
        let path = self.deps.paths.audit_file();
        let view = &mut self.inv.audit;
        let (from, until) = match (moment(&view.from), moment(&view.until)) {
            (Ok(from), Ok(until)) => (from, until),
            _ => {
                view.error = Some(tr("audit.error.time"));
                view.entries.clear();
                view.read_with = None;
                return;
            }
        };
        let filter = Filter {
            from,
            until,
            bmc_id: None,
            action: view.action,
        };
        let stamp = std::fs::metadata(&path)
            .ok()
            .map(|m| (m.modified().ok(), m.len()));
        let needle = view.bmc.trim().to_lowercase();
        let key = (filter, stamp);
        if view.read_with.as_ref() == Some(&key) && view.shown_for == needle {
            return;
        }
        match AuditLog::new(&path).read(&key.0) {
            Ok(read) => {
                view.entries = read
                    .entries
                    .into_iter()
                    .filter(|e| about_bmc(e, &needle))
                    .collect();
                view.unreadable = read.unreadable_lines.len();
                view.error = None;
            }
            Err(e) => {
                view.entries.clear();
                view.unreadable = 0;
                view.error = Some(e.to_string());
            }
        }
        view.read_with = Some(key);
        view.shown_for = needle;
    }

    fn export_audit(&mut self, json: bool) {
        let view = &self.inv.audit;
        let path = view.export_path.trim().to_owned();
        let count = view.entries.len();
        let text = if json {
            audit::to_json(&view.entries)
        } else {
            audit::to_csv(&view.entries)
        };
        let message = match write_new(&path, &text) {
            Ok(()) => {
                self.shared.audit(
                    Event::of(Open::Export, None)
                        .param("file", path.as_str())
                        .param("what", if json { "audit-json" } else { "audit-csv" })
                        .param("entries", count)
                        .ok(),
                );
                tr_args(
                    "transfer.exported",
                    &[("count", &count.to_string()), ("path", &path)],
                )
            }
            Err(e) => tr_args(
                "transfer.error.write",
                &[("path", &path), ("error", &e.to_string())],
            ),
        };
        self.inv.audit.message = Some(message);
    }

    pub(super) fn audit_view(&mut self, ui: &mut egui::Ui) {
        self.read_audit();
        ui.add_space(4.0);
        ui.label(RichText::new(tr("audit.title")).strong());
        ui.label(RichText::new(tr("audit.local")).weak());
        ui.add_space(4.0);
        let mut export = None;
        {
            let view = &mut self.inv.audit;
            ui.horizontal_wrapped(|ui| {
                let l = ui.label(tr("audit.action"));
                let chosen = match view.action {
                    Some(a) => a.name().to_owned(),
                    None => tr("audit.any-action"),
                };
                egui::ComboBox::from_id_salt("audit-action")
                    .selected_text(chosen)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut view.action, None, tr("audit.any-action"));
                        for action in Action::ALL {
                            ui.selectable_value(&mut view.action, Some(action), action.name());
                        }
                    })
                    .response
                    .labelled_by(l.id);
                let l = ui.label(tr("audit.bmc"));
                ui.add(egui::TextEdit::singleline(&mut view.bmc).desired_width(140.0))
                    .labelled_by(l.id);
                let l = ui.label(tr("audit.from"));
                ui.add(
                    egui::TextEdit::singleline(&mut view.from)
                        .hint_text(tr("audit.time-hint"))
                        .desired_width(170.0),
                )
                .labelled_by(l.id);
                let l = ui.label(tr("audit.until"));
                ui.add(
                    egui::TextEdit::singleline(&mut view.until)
                        .hint_text(tr("audit.time-hint"))
                        .desired_width(170.0),
                )
                .labelled_by(l.id);
            });
            ui.horizontal_wrapped(|ui| {
                let l = ui.label(tr("audit.export-path"));
                ui.add(
                    egui::TextEdit::singleline(&mut view.export_path)
                        .hint_text(tr("transfer.path-hint"))
                        .desired_width(360.0),
                )
                .labelled_by(l.id);
                let usable = !view.export_path.trim().is_empty() && view.error.is_none();
                ui.add_enabled_ui(usable, |ui| {
                    if ui.button(tr("audit.export-json")).clicked() {
                        export = Some(true);
                    }
                    if ui.button(tr("audit.export-csv")).clicked() {
                        export = Some(false);
                    }
                });
            });
        }
        if let Some(json) = export {
            self.export_audit(json);
        }
        let view = &self.inv.audit;
        if let Some(message) = &view.message {
            ui.colored_label(ui.visuals().warn_fg_color, message);
        }
        if let Some(error) = &view.error {
            ui.colored_label(ui.visuals().error_fg_color, error);
            return;
        }
        ui.label(tr_args(
            "audit.count",
            &[("count", &view.entries.len().to_string())],
        ));
        if view.unreadable > 0 {
            ui.colored_label(
                ui.visuals().warn_fg_color,
                tr_args(
                    "audit.unreadable",
                    &[("count", &view.unreadable.to_string())],
                ),
            );
        }
        ui.separator();
        let cell = |ui: &mut egui::Ui, width: f32, text: RichText| {
            ui.add_sized(
                [width, ui.text_style_height(&egui::TextStyle::Body)],
                egui::Label::new(text).truncate().halign(egui::Align::LEFT),
            );
        };
        egui::ScrollArea::horizontal()
            .id_salt("audit-table")
            .auto_shrink(false)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let heads = [
                        "audit.col.time",
                        "audit.col.user",
                        "audit.col.bmc",
                        "audit.col.action",
                        "audit.col.outcome",
                        "audit.col.detail",
                    ];
                    for (key, width) in heads.iter().zip(WIDTHS) {
                        cell(ui, width, RichText::new(tr(key)).strong());
                    }
                });
                let row_height = ui.text_style_height(&egui::TextStyle::Body);
                egui::ScrollArea::vertical()
                    .id_salt("audit-rows")
                    .auto_shrink(false)
                    .show_rows(ui, row_height, view.entries.len(), |ui, range| {
                        // Newest first: the file is oldest first.
                        let count = view.entries.len();
                        for i in range {
                            let e = &view.entries[count - 1 - i];
                            ui.horizontal(|ui| {
                                let bmc = e.bmc.as_ref().map(|b| b.name.as_str()).unwrap_or("");
                                let mut detail = e.detail.clone().unwrap_or_default();
                                for (key, value) in &e.params {
                                    if !detail.is_empty() {
                                        detail.push_str("  ");
                                    }
                                    detail.push_str(key);
                                    detail.push('=');
                                    detail.push_str(&value.to_string());
                                }
                                let outcome = if e.is_ok() {
                                    RichText::new(e.outcome.as_str())
                                } else {
                                    RichText::new(e.outcome.as_str())
                                        .color(ui.visuals().error_fg_color)
                                };
                                cell(ui, WIDTHS[0], RichText::new(e.time.as_str()));
                                cell(ui, WIDTHS[1], RichText::new(e.user.as_str()));
                                cell(ui, WIDTHS[2], RichText::new(bmc));
                                cell(ui, WIDTHS[3], RichText::new(e.action.name()));
                                cell(ui, WIDTHS[4], outcome);
                                cell(ui, WIDTHS[5], RichText::new(detail).weak());
                            });
                        }
                    });
            });
    }
}
