//! The list of BMCs: cards, the table, and the menu of one entry. Both
//! draw only the entries in view, so a list of thousands costs what a
//! screenful costs.

use std::time::SystemTime;

use bmcview_core::config::{Bmc, Layout};
use bmcview_core::inventory::InfoRecord;
use eframe::egui::{self, Color32, RichText, Sense, Stroke, vec2};

use super::console::{self, Show};
use super::{Cred, MainUi, Section};
use crate::i18n::{tr, tr_args};

const CARD: egui::Vec2 = vec2(240.0, 206.0);
const GAP: f32 = 12.0;
/// The smallest size a card sets a title in; a title that does not fit at
/// this size is cut short.
const TITLE_FLOOR: f32 = 9.0;

/// The size to set a card title in: `base` when it fits in `room`, else as
/// much smaller as it takes, and never below [`TITLE_FLOOR`]. `natural` is
/// the width of the title at `base`.
fn title_size(natural: f32, room: f32, base: f32) -> f32 {
    if natural <= room || natural <= 0.0 {
        return base;
    }
    // Half-point steps, rounded down: text does not scale exactly with its
    // size, and a title a hair too wide would still be cut.
    let fitted = (base * room / natural * 2.0).floor() / 2.0;
    fitted.clamp(TITLE_FLOOR.min(base), base)
}

/// The table: heading and width of each column after the menu button.
const COLUMNS: [(&str, f32); 10] = [
    ("list.col.name", 200.0),
    ("list.col.type", 110.0),
    ("list.col.host", 160.0),
    ("list.col.login", 220.0),
    ("list.col.certificate", 190.0),
    ("list.col.model", 180.0),
    ("list.col.serial", 150.0),
    ("list.col.firmware", 110.0),
    ("list.col.mac", 150.0),
    ("list.col.as-of", 110.0),
];
const MENU_WIDTH: f32 = 34.0;
const ROW: f32 = 22.0;

/// How long ago `record` was read, in words.
fn age(record: &InfoRecord, now: SystemTime) -> String {
    let Some(at) = record.as_of_time() else {
        return String::new();
    };
    let minutes = now.duration_since(at).map_or(0, |d| d.as_secs() / 60);
    let (key, count) = match minutes {
        0 => return tr("age.now"),
        1..60 => ("age.minutes", minutes),
        60..1440 => ("age.hours", minutes / 60),
        _ => ("age.days", minutes / 1440),
    };
    tr_args(key, &[("count", &count.to_string())])
}

fn cell(ui: &mut egui::Ui, width: f32, text: RichText) {
    ui.add_sized(
        [width, ROW],
        egui::Label::new(text).truncate().halign(egui::Align::LEFT),
    );
}

impl MainUi {
    pub(super) fn bmc_list(&mut self, ui: &mut egui::Ui) {
        self.update_view();
        ui.add_space(4.0);
        ui.label(RichText::new(tr("list.title")).strong());
        if let Some(e) = &self.inv.catalog_error {
            ui.colored_label(ui.visuals().warn_fg_color, e);
        }
        ui.add_space(4.0);
        if self.inv.merged.bmcs().is_empty() {
            ui.add_space(24.0);
            ui.label(tr("list.empty"));
            return;
        }
        self.find_bar(ui);
        // The bar may have changed what is looked for.
        self.update_view();
        ui.add_space(4.0);
        let unknown = self.inv.find.show_unknown;
        let list = if unknown {
            std::mem::take(&mut self.inv.unknown)
        } else {
            std::mem::take(&mut self.inv.visible)
        };
        // The status filter and "worst first" work on what the search left.
        let kept = list;
        let list = self.fleet_arrange(&kept);
        if list.is_empty() {
            ui.add_space(24.0);
            ui.label(tr("list.no-match"));
        } else {
            match self.layout() {
                Layout::Grid => self.cards(ui, &list),
                Layout::List => self.table(ui, &list),
            }
        }
        let list = kept;
        if unknown {
            self.inv.unknown = list;
        } else {
            self.inv.visible = list;
        }
    }

    /// The entry at `position` of the merged list, with its password state
    /// looked up the first time it is drawn.
    fn drawn(&mut self, position: usize) -> Option<Bmc> {
        let bmc = self.inv.merged.bmcs().get(position)?.clone();
        if bmc.profile.is_none() && !self.creds.contains_key(&bmc.id) {
            self.refresh_cred(&bmc.id);
        }
        Some(bmc)
    }

    fn cards(&mut self, ui: &mut egui::Ui, list: &[usize]) {
        let columns = (((ui.available_width() + GAP) / (CARD.x + GAP)) as usize).max(1);
        let rows = list.len().div_ceil(columns);
        ui.spacing_mut().item_spacing.y = GAP;
        egui::ScrollArea::vertical()
            .auto_shrink(false)
            .show_rows(ui, CARD.y, rows, |ui, range| {
                for row in range {
                    let from = row * columns;
                    let to = (from + columns).min(list.len());
                    ui.allocate_ui(vec2(ui.available_width(), CARD.y), |ui| {
                        ui.set_min_height(CARD.y);
                        ui.horizontal_top(|ui| {
                            ui.spacing_mut().item_spacing.x = GAP;
                            for position in &list[from..to] {
                                if let Some(bmc) = self.drawn(*position) {
                                    self.card(ui, &bmc);
                                }
                            }
                        });
                    });
                }
            });
    }

    fn table(&mut self, ui: &mut egui::Ui, list: &[usize]) {
        let now = SystemTime::now();
        let width = MENU_WIDTH
            + COLUMNS.iter().map(|c| c.1).sum::<f32>()
            + ui.spacing().item_spacing.x * COLUMNS.len() as f32;
        egui::ScrollArea::horizontal()
            .id_salt("bmc-table")
            .auto_shrink(false)
            .show(ui, |ui| {
                ui.set_min_width(width);
                ui.horizontal(|ui| {
                    ui.add_space(MENU_WIDTH + ui.spacing().item_spacing.x);
                    ui.add_space(super::fleet_ui::DOT + ui.spacing().item_spacing.x);
                    for (key, width) in COLUMNS {
                        cell(ui, width, RichText::new(tr(key)).small().strong());
                    }
                });
                ui.separator();
                egui::ScrollArea::vertical()
                    .id_salt("bmc-rows")
                    .auto_shrink(false)
                    .show_rows(ui, ROW, list.len(), |ui, range| {
                        for position in &list[range] {
                            if let Some(bmc) = self.drawn(*position) {
                                self.row(ui, &bmc, now);
                            }
                        }
                    });
            });
    }

    fn cred_text(&self, bmc: &Bmc) -> String {
        if self.is_remote(&bmc.id) {
            return tr("remote.card-login");
        }
        if let Some(profile) = &bmc.profile {
            return tr_args("card.profile", &[("profile", profile)]);
        }
        let user = if bmc.username.is_empty() {
            tr("card.no-user")
        } else {
            bmc.username.clone()
        };
        let key = match self.creds.get(&bmc.id) {
            Some(Cred::Stored) => "card.password-saved",
            Some(Cred::Unavailable(_)) => "card.keychain-unavailable",
            _ => "card.no-password",
        };
        tr_args(key, &[("user", &user)])
    }

    fn cert_text(&self, bmc: &Bmc) -> String {
        if self.deps.pins.get(&self.endpoint_of(bmc)).is_some() {
            tr("card.cert-trusted")
        } else {
            tr("card.cert-untrusted")
        }
    }

    /// The name as listed: a mark for a favourite, the name or the host.
    fn title_text(&self, bmc: &Bmc) -> String {
        let star = if bmc.favourite { "* " } else { "" };
        [star, bmc.title()].concat()
    }

    /// The type of an entry, with a mark when it comes from the shared
    /// catalog.
    fn type_text(&self, bmc: &Bmc) -> String {
        let badge = self.badge_of(bmc);
        if self.inv.merged.is_shared(&bmc.id) {
            tr_args("list.shared-type", &[("type", &badge)])
        } else {
            badge
        }
    }

    /// The actions of one entry. An action its BMC type cannot do is not
    /// offered at all; an entry of the shared catalog cannot be changed.
    fn menu(&mut self, ui: &mut egui::Ui, bmc: &Bmc) {
        let shared = self.inv.merged.is_shared(&bmc.id);
        let caps = self.caps_of(bmc);
        // An entry without a type yet finds out what it is by connecting.
        let can_connect = caps.console || bmc.driver.is_empty();
        if can_connect && ui.button(tr("menu.connect")).clicked() {
            self.connect(bmc, Show::OnEntry, ui.ctx());
        }
        // In the table Connect opens the window already.
        if can_connect
            && self.layout() == Layout::Grid
            && ui.button(tr("menu.connect-window")).clicked()
        {
            self.connect(bmc, Show::InWindow, ui.ctx());
        }
        if self.sessions.contains_key(&bmc.id)
            && ui.button(tr("menu.disconnect")).clicked()
            && let Some(session) = self.sessions.remove(&bmc.id)
        {
            self.leave_session(session);
        }
        if caps.virtual_media {
            if self.mounts.contains_key(&bmc.id) {
                if ui.button(tr("menu.show-iso")).clicked() {
                    self.section = Section::Media;
                }
            } else if ui.button(tr("menu.mount")).clicked() {
                self.open_mount(bmc);
            }
        }
        if super::manage::any(&caps) && ui.button(tr("menu.manage")).clicked() {
            self.open_manage(bmc);
        }
        if ui.button(tr("menu.check-certificate")).clicked() {
            self.check_certificate(&bmc.id);
        }
        self.net_menu(ui, bmc);
        self.fleet_menu(ui, bmc);
        self.fx_menu(ui, bmc);
        if shared {
            ui.label(RichText::new(tr("list.shared")).weak())
                .on_hover_text(tr("list.shared-hover"));
            if ui.button(tr("menu.personal-copy")).clicked() {
                self.open_edit(&bmc.id);
            }
            return;
        }
        if ui.button(tr("menu.edit")).clicked() {
            self.open_edit(&bmc.id);
        }
        let fav = if bmc.favourite {
            tr("menu.unfavourite")
        } else {
            tr("menu.favourite")
        };
        if ui.button(fav).clicked() {
            let mut changed = bmc.clone();
            changed.favourite = !bmc.favourite;
            if self.config.upsert_without_driver(changed).is_ok() {
                self.save_config();
            }
        }
        if ui.button(tr("menu.remove")).clicked() {
            self.confirm_delete = Some(bmc.id.clone());
        }
    }

    fn card(&mut self, ui: &mut egui::Ui, bmc: &Bmc) {
        let fill = ui.visuals().faint_bg_color;
        let stroke = ui.visuals().widgets.noninteractive.bg_stroke;
        let mut own = Vec::new();
        let card =
            ui.allocate_ui_with_layout(CARD, egui::Layout::top_down(egui::Align::Min), |ui| {
                egui::Frame::new()
                    .fill(fill)
                    .stroke(stroke)
                    .corner_radius(10)
                    .inner_margin(10)
                    .show(ui, |ui| {
                        ui.set_width(CARD.x - 20.0);
                        ui.set_min_height(CARD.y - 20.0);
                        ui.vertical(|ui| {
                            // 16:10 picture area for the last console picture.
                            let w = ui.available_width();
                            let (rect, _) =
                                ui.allocate_exact_size(vec2(w, w / 1.6), Sense::hover());
                            ui.painter().rect_filled(rect, 6, Color32::from_gray(24));
                            ui.painter().rect_stroke(
                                rect,
                                6,
                                Stroke::new(1.0, Color32::from_gray(60)),
                                egui::StrokeKind::Inside,
                            );
                            if !self.card_picture(ui, bmc, rect) {
                                let waiting = self
                                    .sessions
                                    .get(&bmc.id)
                                    .and_then(console::Session::waiting_text);
                                ui.painter().text(
                                    rect.center(),
                                    egui::Align2::CENTER_CENTER,
                                    waiting.unwrap_or_else(|| tr("card.no-picture")),
                                    egui::FontId::proportional(11.0),
                                    Color32::from_gray(120),
                                );
                            }
                            ui.add_space(4.0);
                            ui.spacing_mut().item_spacing.y = 3.0;
                            ui.horizontal(|ui| {
                                let dot = ui.cursor().left_top();
                                self.fleet_dot(ui, bmc);
                                own.push(egui::Rect::from_two_pos(
                                    dot,
                                    egui::pos2(ui.cursor().left(), dot.y + ui.available_height()),
                                ));
                                // The menu and the type first, from the right: the
                                // title gets what is left and is cut short there.
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        let menu = ui
                                            .menu_button(tr("menu.button"), |ui| self.menu(ui, bmc))
                                            .response
                                            .on_hover_text(tr("menu.hover"));
                                        own.push(menu.rect);
                                        self.type_mark(ui, bmc);
                                        ui.with_layout(
                                            egui::Layout::left_to_right(egui::Align::Center),
                                            |ui| {
                                                // A long title is set smaller, down
                                                // to TITLE_FLOOR, before it is cut.
                                                let title = self.title_text(bmc);
                                                let base =
                                                    egui::TextStyle::Body.resolve(ui.style()).size;
                                                let natural = ui
                                                    .painter()
                                                    .layout_no_wrap(
                                                        title.clone(),
                                                        egui::FontId::proportional(base),
                                                        ui.visuals().strong_text_color(),
                                                    )
                                                    .size()
                                                    .x;
                                                let size =
                                                    title_size(natural, ui.available_width(), base);
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(title).strong().size(size),
                                                    )
                                                    .truncate(),
                                                );
                                            },
                                        );
                                    },
                                );
                            });
                            ui.label(RichText::new(&bmc.host).weak());
                        });
                    });
            });
        self.connect_on_double_click(ui, bmc, card.response.rect, &own);
    }

    /// The picture of the entry's running console, as it is now. False
    /// when there is none to show.
    fn card_picture(&mut self, ui: &egui::Ui, bmc: &Bmc, rect: egui::Rect) -> bool {
        let Some(session) = self.sessions.get_mut(&bmc.id) else {
            return false;
        };
        // With its window open the picture is the one that window shows;
        // without it this is where the picture is shown.
        if session.docked {
            session.upload(ui.ctx());
        }
        let Some((texture, size)) = session.texture() else {
            return false;
        };
        let size = vec2(size[0] as f32, size[1] as f32);
        let room = rect.shrink(1.0);
        let scale = (room.width() / size.x).min(room.height() / size.y);
        let shown = egui::Rect::from_center_size(room.center(), size * scale);
        ui.painter().image(
            texture,
            shown,
            egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
            Color32::WHITE,
        );
        let label = tr_args("card.picture", &[("title", bmc.title())]);
        ui.interact(
            rect,
            egui::Id::unique(("card-picture", &bmc.id)),
            Sense::hover(),
        )
        .on_hover_text(tr("card.picture-hint"))
        .widget_info(|| egui::WidgetInfo::labeled(egui::Role::Image, true, &label));
        true
    }

    /// The type of an entry as a small mark; its full name on hover.
    fn type_mark(&self, ui: &mut egui::Ui, bmc: &Bmc) {
        let name = self.type_text(bmc);
        let known = self.deps.registry.get(&bmc.driver).is_some();
        let mark = if known {
            self.badge_of(bmc)
        } else {
            "?".to_owned()
        };
        // A type with an icon is drawn as that; its name is in the hover
        // text and is what a screen reader gets.
        let icon = self
            .deps
            .registry
            .get(&bmc.driver)
            .and_then(|d| d.descriptor().icon);
        if let Some(icon) = icon.map(super::type_icon::TypeIcon::from) {
            let (rect, response) = ui.allocate_exact_size(icon.size(ui), Sense::hover());
            response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Label, true, &name));
            icon.paint(ui, rect, self.inv.merged.is_shared(&bmc.id));
            response.on_hover_text(name);
            return;
        }
        let font = egui::FontId::proportional(10.0);
        let text =
            ui.painter()
                .layout_no_wrap(mark.clone(), font.clone(), ui.visuals().text_color());
        let width = (text.size().x + 12.0).max(30.0);
        let (rect, response) = ui.allocate_exact_size(vec2(width, 18.0), Sense::hover());
        response.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Label, true, &name));
        let visuals = ui.visuals();
        ui.painter()
            .rect_filled(rect, 4, visuals.widgets.inactive.bg_fill);
        ui.painter().text(
            rect.center(),
            egui::Align2::CENTER_CENTER,
            mark,
            font,
            visuals.text_color(),
        );
        response.on_hover_text(name);
    }

    /// A double click on an entry opens its console, like the first action
    /// of its menu. `own` are the parts with clicks of their own.
    ///
    /// Read from the pointer itself: the texts are labels that can be
    /// selected, and they take the clicks of a widget laid over them.
    fn connect_on_double_click(
        &mut self,
        ui: &egui::Ui,
        bmc: &Bmc,
        rect: egui::Rect,
        own: &[egui::Rect],
    ) {
        let double = ui.rect_contains_pointer(rect)
            && !own.iter().any(|part| ui.rect_contains_pointer(*part))
            && ui.input(|i| {
                i.pointer
                    .button_double_clicked(egui::PointerButton::Primary)
            });
        if double && (self.caps_of(bmc).console || bmc.driver.is_empty()) {
            self.connect(bmc, Show::InWindow, ui.ctx());
        }
    }

    fn row(&mut self, ui: &mut egui::Ui, bmc: &Bmc, now: SystemTime) {
        let mut text_from = ui.cursor().left();
        let row = ui.horizontal(|ui| {
            ui.set_height(ROW);
            ui.allocate_ui(vec2(MENU_WIDTH, ROW), |ui| {
                ui.menu_button(tr("menu.button"), |ui| self.menu(ui, bmc))
                    .response
                    .on_hover_text(tr("menu.hover"));
            });
            self.fleet_dot(ui, bmc);
            let info = self.inv.info.get(&bmc.id);
            let known = |field: fn(&InfoRecord) -> &Option<String>| -> RichText {
                RichText::new(info.and_then(|i| field(i).as_deref()).unwrap_or("")).weak()
            };
            let widths = COLUMNS.map(|c| c.1);
            text_from = ui.cursor().left();
            cell(ui, widths[0], RichText::new(self.title_text(bmc)).strong());
            cell(ui, widths[1], RichText::new(self.type_text(bmc)));
            cell(ui, widths[2], RichText::new(&bmc.host).weak());
            cell(ui, widths[3], RichText::new(self.cred_text(bmc)).weak());
            cell(ui, widths[4], RichText::new(self.cert_text(bmc)).weak());
            cell(ui, widths[5], known(|i| &i.model));
            cell(ui, widths[6], known(|i| &i.serial));
            cell(ui, widths[7], known(|i| &i.bmc_firmware));
            cell(ui, widths[8], known(|i| &i.bmc_mac));
            let as_of = info.map(|i| age(i, now)).unwrap_or_default();
            cell(ui, widths[9], RichText::new(as_of).weak());
        });
        let mut text = row.response.rect;
        text.min.x = text_from;
        self.connect_on_double_click(ui, bmc, text, &[]);
    }
}

#[cfg(test)]
mod tests {
    use super::{TITLE_FLOOR, title_size};

    #[test]
    fn a_title_that_fits_keeps_its_size() {
        assert_eq!(title_size(80.0, 120.0, 12.5), 12.5);
        assert_eq!(title_size(120.0, 120.0, 12.5), 12.5);
        assert_eq!(title_size(0.0, 0.0, 12.5), 12.5);
    }

    #[test]
    fn a_title_that_is_too_wide_is_set_smaller_and_fits() {
        let size = title_size(150.0, 120.0, 12.5);
        assert!((TITLE_FLOOR..12.5).contains(&size), "{size}");
        // At the new size the title is no wider than the room.
        assert!(150.0 * size / 12.5 <= 120.0, "{size}");
    }

    #[test]
    fn a_title_is_never_set_below_the_floor() {
        assert_eq!(title_size(1000.0, 120.0, 12.5), TITLE_FLOOR);
        assert_eq!(title_size(1000.0, 0.0, 12.5), TITLE_FLOOR);
        // A base below the floor is left as it is.
        assert_eq!(title_size(1000.0, 120.0, 8.0), 8.0);
    }
}
