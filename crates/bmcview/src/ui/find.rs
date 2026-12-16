//! Finding entries in a long list: the filters above the list, saved
//! filters, and the "go to" box (Ctrl+K).

use std::collections::BTreeSet;

use bmcview_core::config::{Bmc, SavedFilter};
use bmcview_core::inventory::{Query, compare_versions, firmware_below};
use eframe::egui::{self, Key, Modifiers, RichText};

use super::{MainUi, Section};
use crate::i18n::{tr, tr_args};

/// How many entries the "go to" box offers at once.
const OFFERED: usize = 12;

#[derive(Default)]
pub(super) struct Find {
    /// The tags picked in the list of tags; an entry must carry all.
    pub tags: Vec<String>,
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

impl Find {
    /// What to look for, with the text of the search field.
    pub fn query(&self, text: &str) -> Query {
        Query {
            text: text.trim().to_owned(),
            tags: self.tags.clone(),
            site: some(&self.site),
            rack: some(&self.rack),
            firmware_below: some(&self.firmware),
        }
    }

    fn is_set(&self) -> bool {
        !(self.tags.is_empty()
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
    /// The entries a query leaves, of the section and the type shown: the
    /// ones a filter list draws its choices from.
    fn left_by(&self, query: &Query) -> Vec<&Bmc> {
        let inv = &self.inv;
        let bmcs = inv.merged.bmcs();
        let found = inv.index.search(query);
        found
            .matches
            .iter()
            .chain(&found.unknown)
            .filter_map(|id| inv.by_id.get(id).and_then(|i| bmcs.get(*i)))
            .filter(|b| {
                (self.section != Section::Favourites || b.favourite)
                    && (self.type_filter.is_empty() || b.driver == self.type_filter)
            })
            .collect()
    }

    /// The tags that can still be added: those of the entries the whole
    /// query leaves (an entry must carry every picked tag).
    fn tag_options(&self, query: &Query) -> Vec<String> {
        let tags: BTreeSet<&str> = self
            .left_by(query)
            .into_iter()
            .flat_map(|b| b.tags.iter())
            .map(String::as_str)
            .collect();
        tags.into_iter().map(str::to_owned).collect()
    }

    /// The values of one field among the entries the other filters leave.
    fn field_options(&self, others: &Query, field: impl Fn(&Bmc) -> &String) -> Vec<String> {
        let values: BTreeSet<&str> = self
            .left_by(others)
            .into_iter()
            .map(|b| field(b).trim())
            .filter(|v| !v.is_empty())
            .collect();
        values.into_iter().map(str::to_owned).collect()
    }

    /// The firmware versions that have an entry below them, among the
    /// entries the other filters leave; oldest first.
    fn firmware_options(&self, query: &Query) -> Vec<String> {
        let others = Query {
            firmware_below: None,
            ..query.clone()
        };
        let mut versions: Vec<&str> = self
            .left_by(&others)
            .into_iter()
            .filter_map(|b| self.inv.info.get(&b.id)?.bmc_firmware.as_deref())
            .collect();
        versions.sort_by(|a, b| compare_versions(a, b).unwrap_or_else(|| a.cmp(b)));
        versions.dedup();
        versions
            .iter()
            .filter(|limit| {
                versions
                    .iter()
                    .any(|v| firmware_below(Some(v), limit) == Some(true))
            })
            .map(|v| (*v).to_owned())
            .collect()
    }

    /// One filter as a list to pick from. `picked` is what is set now (an
    /// empty text is nothing). Answers a click: `Some(None)` for "all",
    /// `Some(Some(value))` for a value. A list of `many` stays open.
    #[allow(clippy::too_many_arguments)]
    fn facet(
        &self,
        ui: &mut egui::Ui,
        salt: &str,
        label: &str,
        width: f32,
        picked: &[String],
        all: &str,
        many: bool,
        options: impl FnOnce() -> Vec<String>,
    ) -> Option<Option<String>> {
        let picked: Vec<&str> = picked
            .iter()
            .map(|p| p.trim())
            .filter(|p| !p.is_empty())
            .collect();
        let shown = if picked.is_empty() {
            all.to_owned()
        } else {
            picked.join(", ")
        };
        let label = ui.label(RichText::new(label).small());
        let mut clicked = None;
        let mut combo = egui::ComboBox::from_id_salt(salt)
            .selected_text(shown)
            .width(width);
        if many {
            combo = combo.close_behavior(egui::PopupCloseBehavior::CloseOnClickOutside);
        }
        combo
            .show_ui(ui, |ui| {
                if ui
                    .add(egui::Button::selectable(picked.is_empty(), all))
                    .clicked()
                {
                    clicked = Some(None);
                }
                // What is picked is listed even when nothing carries it any
                // more, so that it can be seen and taken out.
                let mut options = options();
                for p in &picked {
                    if !options.iter().any(|o| o.eq_ignore_ascii_case(p)) {
                        options.push((*p).to_owned());
                    }
                }
                for option in options {
                    let on = picked.iter().any(|p| p.eq_ignore_ascii_case(&option));
                    if ui.add(egui::Button::selectable(on, &option)).clicked() {
                        clicked = Some(Some(option));
                    }
                }
            })
            .response
            .labelled_by(label.id);
        clicked
    }

    fn apply_filter(&mut self, filter: &SavedFilter) {
        self.search = filter.text.clone();
        let find = &mut self.inv.find;
        find.tags = filter.tags.clone();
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
            // Each list offers what the entries left over by the OTHER
            // filters carry, so no choice leads to an empty list.
            let query = self.inv.find.query(&self.search);
            let tags = self.facet(
                ui,
                "tag-filter",
                &tr("find.tags"),
                100.0,
                &self.inv.find.tags,
                &tr("find.all"),
                true,
                || self.tag_options(&query),
            );
            let site = self.facet(
                ui,
                "site-filter",
                &tr("find.site"),
                80.0,
                std::slice::from_ref(&self.inv.find.site),
                &tr("find.all"),
                false,
                || {
                    let others = Query {
                        site: None,
                        ..query.clone()
                    };
                    self.field_options(&others, |b| &b.site)
                },
            );
            let rack = self.facet(
                ui,
                "rack-filter",
                &tr("find.rack"),
                80.0,
                std::slice::from_ref(&self.inv.find.rack),
                &tr("find.all"),
                false,
                || {
                    let others = Query {
                        rack: None,
                        ..query.clone()
                    };
                    self.field_options(&others, |b| &b.rack)
                },
            );
            let firmware = self.facet(
                ui,
                "firmware-filter",
                &tr("find.firmware-below"),
                70.0,
                std::slice::from_ref(&self.inv.find.firmware),
                &tr("find.any-version"),
                false,
                || self.firmware_options(&query),
            );
            let find = &mut self.inv.find;
            match tags {
                None => {}
                Some(None) => find.tags.clear(),
                Some(Some(tag)) => match find.tags.iter().position(|t| *t == tag) {
                    Some(at) => {
                        find.tags.remove(at);
                    }
                    None => {
                        find.tags.push(tag);
                        find.tags.sort();
                    }
                },
            }
            for (picked, field) in [
                (site, &mut find.site),
                (rack, &mut find.rack),
                (firmware, &mut find.firmware),
            ] {
                if let Some(value) = picked {
                    *field = value.unwrap_or_default();
                }
            }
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
