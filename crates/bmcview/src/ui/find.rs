//! Finding entries in a long list: the filters above the list, saved
//! filters, and the "go to" box (Ctrl+K).

use bmcview_core::config::SavedFilter;
use bmcview_core::inventory::Query;
use eframe::egui::{self, Key, Modifiers, RichText};

use super::{MainUi, Section};
use crate::i18n::{tr, tr_args};

/// How many entries the "go to" box offers at once.
const OFFERED: usize = 12;

#[derive(Default)]
pub(super) struct Find {
    /// Tags, separated by commas or blanks; an entry must carry all.
    pub tags: String,
    pub site: String,
    pub rack: String,
    /// "BMC firmware below this version".
    pub firmware: String,
    /// The name a filter is saved under.
    pub name: String,
    /// Show the entries whose firmware version cannot be compared.
    pub show_unknown: bool,
    /// The one entry picked in the "go to" box.
    pub focus: Option<String>,
    go_to: Option<GoTo>,
}

struct GoTo {
    text: String,
    selected: usize,
    fresh: bool,
}

fn some(text: &str) -> Option<String> {
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

fn tags_of(text: &str) -> Vec<String> {
    text.split(|c: char| c == ',' || c == ';' || c.is_whitespace())
        .filter(|t| !t.is_empty())
        .map(str::to_owned)
        .collect()
}

impl Find {
    /// What to look for, with the text of the search field.
    pub fn query(&self, text: &str) -> Query {
        Query {
            text: text.trim().to_owned(),
            tags: tags_of(&self.tags),
            site: some(&self.site),
            rack: some(&self.rack),
            firmware_below: some(&self.firmware),
        }
    }

    fn is_set(&self) -> bool {
        !(self.tags.trim().is_empty()
            && self.site.trim().is_empty()
            && self.rack.trim().is_empty()
            && self.firmware.trim().is_empty())
    }

    fn clear(&mut self) {
        self.tags.clear();
        self.site.clear();
        self.rack.clear();
        self.firmware.clear();
        self.show_unknown = false;
    }
}

fn small_field(ui: &mut egui::Ui, label: &str, text: &mut String, width: f32) {
    let l = ui.label(RichText::new(label).small());
    ui.add(egui::TextEdit::singleline(text).desired_width(width))
        .labelled_by(l.id);
}

impl MainUi {
    fn apply_filter(&mut self, filter: &SavedFilter) {
        self.search = filter.text.clone();
        let find = &mut self.inv.find;
        find.tags = filter.tags.join(", ");
        find.site = filter.site.clone().unwrap_or_default();
        find.rack = filter.rack.clone().unwrap_or_default();
        find.firmware = filter.firmware_below.clone().unwrap_or_default();
        find.name = filter.name.clone();
        find.show_unknown = false;
        find.focus = None;
    }

    /// The filter fields and the saved filters, above the list.
    pub(super) fn find_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            let find = &mut self.inv.find;
            small_field(ui, &tr("find.tags"), &mut find.tags, 100.0);
            small_field(ui, &tr("find.site"), &mut find.site, 80.0);
            small_field(ui, &tr("find.rack"), &mut find.rack, 80.0);
            small_field(ui, &tr("find.firmware-below"), &mut find.firmware, 70.0);
            if find.is_set() && ui.small_button(tr("find.clear")).clicked() {
                find.clear();
            }
        });
        let current = self.inv.find.query(&self.search);
        let mut apply = None;
        let mut save = false;
        let mut remove = false;
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(tr("find.saved")).small());
            for filter in &self.config.filters {
                let active = Query::from(filter) == current;
                if ui
                    .add(egui::Button::selectable(active, filter.name.as_str()).small())
                    .clicked()
                {
                    apply = Some(filter.clone());
                }
            }
            small_field(ui, &tr("find.filter-name"), &mut self.inv.find.name, 110.0);
            let name = self.inv.find.name.trim();
            if ui
                .add_enabled(!name.is_empty(), egui::Button::new(tr("find.save")).small())
                .clicked()
            {
                save = true;
            }
            if self.config.filter(name).is_some() && ui.small_button(tr("find.remove")).clicked() {
                remove = true;
            }
        });
        if let Some(filter) = apply {
            self.apply_filter(&filter);
        }
        if save {
            let filter = SavedFilter {
                name: self.inv.find.name.trim().to_owned(),
                text: current.text.clone(),
                tags: current.tags.clone(),
                site: current.site.clone(),
                rack: current.rack.clone(),
                firmware_below: current.firmware_below.clone(),
            };
            match self.config.upsert_filter(filter) {
                Ok(()) => self.save_config(),
                Err(e) => self.notice = Some(e.to_string()),
            }
        }
        if remove {
            let name = self.inv.find.name.trim().to_owned();
            if self.config.remove_filter(&name).is_some() {
                self.save_config();
            }
        }
        if self.inv.find.focus.is_some() {
            ui.horizontal(|ui| {
                ui.label(tr("find.one-entry"));
                if ui.small_button(tr("find.show-all")).clicked() {
                    self.inv.find.focus = None;
                }
            });
        }
        // The firmware filter has three answers, not two.
        if let Some(limit) = current.firmware_below.as_deref()
            && self.inv.find.focus.is_none()
        {
            let below = self.inv.visible.len().to_string();
            let unknown = self.inv.unknown.len().to_string();
            ui.horizontal(|ui| {
                let find = &mut self.inv.find;
                ui.selectable_value(
                    &mut find.show_unknown,
                    false,
                    tr_args("find.below", &[("version", limit), ("count", &below)]),
                );
                ui.selectable_value(
                    &mut find.show_unknown,
                    true,
                    tr_args("find.unknown", &[("count", &unknown)]),
                );
            });
        } else {
            self.inv.find.show_unknown = false;
        }
    }

    /// The "go to" box: opened with Ctrl+K, it finds an entry by anything
    /// known about it and shows that entry alone.
    pub(super) fn go_to_dialog(&mut self, ctx: &egui::Context) {
        if self.inv.find.go_to.is_none() {
            // A console that has the keyboard keeps the key for its host.
            let free = ctx.memory(|m| m.focused().is_none()) || ctx.text_edit_focused();
            let other_dialog = self.form.is_some() || self.problem.is_some() || self.cert.is_some();
            if free && !other_dialog && ctx.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::K))
            {
                self.inv.find.go_to = Some(GoTo {
                    text: String::new(),
                    selected: 0,
                    fresh: true,
                });
            }
        }
        let Some(mut go) = self.inv.find.go_to.take() else {
            return;
        };
        let offered: Vec<(String, String)> = self
            .inv
            .quick_find(&go.text, OFFERED)
            .into_iter()
            .map(|b| (b.id.clone(), [b.title(), b.host.as_str()].join("   ")))
            .collect();
        go.selected = go.selected.min(offered.len().saturating_sub(1));
        let mut picked = None;
        let response = egui::Modal::new(egui::Id::unique("go-to")).show(ctx, |ui| {
            ui.set_width(420.0);
            let label = ui.label(RichText::new(tr("find.go-to")).strong());
            let edit = ui
                .add(
                    egui::TextEdit::singleline(&mut go.text)
                        .hint_text(tr("find.go-to-hint"))
                        .desired_width(420.0),
                )
                .labelled_by(label.id);
            if go.fresh {
                go.fresh = false;
                edit.request_focus();
            }
            let (down, up, enter) = ui.input(|i| {
                (
                    i.key_pressed(Key::ArrowDown),
                    i.key_pressed(Key::ArrowUp),
                    i.key_pressed(Key::Enter),
                )
            });
            if down && go.selected + 1 < offered.len() {
                go.selected += 1;
            }
            if up {
                go.selected = go.selected.saturating_sub(1);
            }
            ui.add_space(6.0);
            if offered.is_empty() {
                ui.label(RichText::new(tr("list.no-match")).weak());
            }
            for (i, (id, text)) in offered.iter().enumerate() {
                let button = egui::Button::selectable(i == go.selected, text.as_str())
                    .min_size(egui::vec2(420.0, 22.0));
                if ui.add(button).clicked() {
                    picked = Some(id.clone());
                }
            }
            if enter && let Some((id, _)) = offered.get(go.selected) {
                picked = Some(id.clone());
            }
            ui.add_space(6.0);
            ui.label(RichText::new(tr("find.go-to-keys")).small().weak());
        });
        if let Some(id) = picked {
            self.inv.find.focus = Some(id);
            self.inv.find.show_unknown = false;
            self.section = Section::All;
            self.type_filter.clear();
            self.manage = None;
            return;
        }
        if !response.should_close() {
            self.inv.find.go_to = Some(go);
        }
    }
}
