//! The menus of the main window: what the left panel used to hold, and
//! what is not used often enough for the bar above the list.
//!
//! The menus are described once ([`MainUi::menus`]). Where the system has a
//! menu bar of its own they are handed to it ([`SystemMenu`]); elsewhere
//! they are drawn as a bar at the top of the window. Either way a chosen
//! entry comes back as its id.

use eframe::egui::{self, RichText};

use super::{MainUi, Section, Sort};
use crate::i18n::{tr, tr_args};

/// How an entry shows that it is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    /// An entry that does something.
    None,
    /// A switch.
    Check(bool),
    /// One of several, of which one is chosen.
    Choice(bool),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MenuItem {
    pub id: String,
    pub label: String,
    pub mark: Mark,
    pub enabled: bool,
    /// A line above this entry.
    pub line_above: bool,
    /// What the entry means, shown where the bar can show it; may be empty.
    pub hint: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Menu {
    pub title: String,
    pub items: Vec<MenuItem>,
}

/// The entry that ends the program; a system menu bar may have its own
/// place for it.
pub const QUIT: &str = "file:quit";

/// The menu bar of the system, where there is one.
pub trait SystemMenu {
    /// Shows these menus. Called every frame; an implementation compares
    /// with what it shows.
    fn show(&mut self, menus: &[Menu]);
    /// The ids of the entries chosen since the last call.
    fn chosen(&mut self) -> Vec<String>;
}

const SECTIONS: [(Section, &str, &str); 4] = [
    (Section::Favourites, "go:favourites", "sidebar.favourites"),
    (Section::All, "go:bmcs", "sidebar.bmcs"),
    (Section::Media, "go:media", "sidebar.media"),
    (Section::Audit, "go:audit", "sidebar.audit"),
];

const SORTS: [(Sort, &str, &str); 2] = [
    (Sort::Name, "sort:name", "menu.sort-name"),
    (Sort::Host, "sort:host", "menu.sort-host"),
];

fn item(id: &str, label: String, mark: Mark) -> MenuItem {
    MenuItem {
        id: id.to_owned(),
        label,
        mark,
        enabled: true,
        line_above: false,
        hint: String::new(),
    }
}

impl MainUi {
    /// Hands the menus to the system's menu bar; the window then draws no
    /// bar of its own.
    pub fn set_system_menu(&mut self, menu: Box<dyn SystemMenu>) {
        self.system_menu = Some(menu);
    }

    /// The name of what the window shows, for its title.
    fn showing(&self) -> String {
        if self.cx.wall {
            return tr("wall.title");
        }
        SECTIONS
            .iter()
            .find(|(s, _, _)| *s == self.section)
            .map(|(_, _, key)| tr(key))
            .unwrap_or_default()
    }

    #[doc(hidden)]
    pub fn menus(&self) -> Vec<Menu> {
        let lists = self.manage.is_none()
            && matches!(
                self.section,
                Section::Favourites | Section::All | Section::Media
            );
        let fleet = self.fleet_shown();
        let file = vec![
            MenuItem {
                enabled: lists,
                ..item("file:add", tr("menu.add"), Mark::None)
            },
            MenuItem {
                enabled: fleet,
                hint: tr("fleet.scan-hover"),
                ..item("file:scan", tr("fleet.scan"), Mark::None)
            },
            MenuItem {
                line_above: true,
                enabled: lists,
                ..item("file:bulk", tr("toolbar.bulk"), Mark::None)
            },
            MenuItem {
                enabled: fleet && self.fleet_can_refresh(),
                hint: tr("fleet.refresh-hover"),
                ..item("file:refresh", self.fleet_refresh_text(), Mark::None)
            },
            MenuItem {
                line_above: true,
                ..item("file:settings", tr("tools.settings"), Mark::None)
            },
            MenuItem {
                line_above: true,
                ..item(QUIT, tr("menu.quit"), Mark::None)
            },
        ];

        let mut view: Vec<MenuItem> = SORTS
            .iter()
            .map(|(sort, id, key)| MenuItem {
                enabled: lists,
                ..item(id, tr(key), Mark::Choice(self.sort == *sort))
            })
            .collect();
        view.push(MenuItem {
            enabled: fleet,
            ..item(
                "view:worst-first",
                tr("fleet.worst-first"),
                Mark::Check(self.worst_first()),
            )
        });
        view.push(MenuItem {
            line_above: true,
            enabled: !self.sessions.is_empty(),
            ..item("view:wall", tr("wall.open"), Mark::Check(self.cx.wall))
        });

        let go = SECTIONS
            .iter()
            .map(|(section, id, key)| {
                let here = self.section == *section && self.manage.is_none() && !self.cx.wall;
                item(id, tr(key), Mark::Choice(here))
            })
            .collect();

        let mut window: Vec<MenuItem> = self.active().collect();
        if window.is_empty() {
            window.push(MenuItem {
                enabled: false,
                ..item("window:none", tr("sidebar.active-none"), Mark::None)
            });
        }

        [
            ("menu.file", file),
            ("menu.view", view),
            ("menu.go", go),
            ("menu.window", window),
        ]
        .into_iter()
        .map(|(key, items)| Menu {
            title: tr(key),
            items,
        })
        .collect()
    }

    /// What is open right now: the consoles and the mounted images.
    fn active(&self) -> impl Iterator<Item = MenuItem> + '_ {
        let consoles = self.sessions.values().map(|s| {
            let id = ["console:", &s.bmc.id].concat();
            item(&id, s.sidebar_label(), Mark::None)
        });
        let images = self.mounts.values().map(|m| {
            let label = tr_args("sidebar.iso", &[("title", m.bmc.title())]);
            item(&["iso:", &m.bmc.id].concat(), label, Mark::None)
        });
        consoles.chain(images)
    }

    /// Does what the entry with this id stands for.
    #[doc(hidden)]
    pub fn menu_chosen(&mut self, ctx: &egui::Context, id: &str) {
        if let Some((section, _, _)) = SECTIONS.iter().find(|(_, i, _)| *i == id) {
            self.section = *section;
            self.cx.tab = None;
            self.manage = None;
            self.cx.wall = false;
        } else if let Some((sort, _, _)) = SORTS.iter().find(|(_, i, _)| *i == id) {
            self.sort = *sort;
        } else if let Some(bmc) = id.strip_prefix("console:") {
            let bmc = bmc.to_owned();
            self.bring_forward(&bmc, ctx);
        } else if id.starts_with("iso:") {
            self.section = Section::Media;
            self.manage = None;
            self.cx.wall = false;
        } else {
            match id {
                "file:add" => self.open_add(),
                "file:scan" => self.open_scan(),
                "file:bulk" => self.open_bulk(),
                "file:refresh" => {
                    if self.fleet_shown() && self.fleet_can_refresh() {
                        self.fleet_refresh_listed();
                    }
                }
                "view:worst-first" => self.toggle_worst_first(),
                "file:settings" => self.open_settings_window(),
                QUIT => {
                    ctx.send_viewport_cmd_to(egui::ViewportId::ROOT, egui::ViewportCommand::Close)
                }
                "view:wall" => self.cx.wall = !self.cx.wall && !self.sessions.is_empty(),
                _ => {}
            }
        }
    }

    /// The menus: in the system's bar, or as a bar at the top of the window.
    pub(super) fn menu_frame(&mut self, ui: &mut egui::Ui) {
        if self.sessions.is_empty() {
            self.cx.wall = false;
        }
        let ctx = ui.ctx().clone();
        let title = format!("{} — {}", tr("app.name"), self.showing());
        if self.title != title {
            ctx.send_viewport_cmd_to(
                egui::ViewportId::ROOT,
                egui::ViewportCommand::Title(title.clone()),
            );
            self.title = title;
        }
        let menus = self.menus();
        let mut chosen = Vec::new();
        if let Some(system) = &mut self.system_menu {
            system.show(&menus);
            chosen = system.chosen();
        } else {
            egui::Panel::top("menubar").show(ui, |ui| {
                egui::MenuBar::new().ui(ui, |ui| {
                    for menu in &menus {
                        ui.menu_button(&menu.title, |ui| {
                            for entry in &menu.items {
                                if entry.line_above {
                                    ui.separator();
                                }
                                if draw(ui, entry) {
                                    chosen.push(entry.id.clone());
                                    ui.close();
                                }
                            }
                        });
                    }
                });
            });
        }
        for id in chosen {
            self.menu_chosen(&ctx, &id);
        }
    }

    /// A row at the bottom with what is open, as long as something is.
    pub(super) fn active_bar(&mut self, ui: &mut egui::Ui) {
        let active: Vec<MenuItem> = self.active().collect();
        if active.is_empty() {
            return;
        }
        let ctx = ui.ctx().clone();
        let mut chosen = None;
        egui::Panel::bottom("active").show(ui, |ui| {
            ui.add_space(3.0);
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(tr("sidebar.active-title")).small().strong());
                for entry in &active {
                    if ui.small_button(&entry.label).clicked() {
                        chosen = Some(entry.id.clone());
                    }
                }
            });
            ui.add_space(3.0);
        });
        if let Some(id) = chosen {
            self.menu_chosen(&ctx, &id);
        }
    }
}

/// Draws one entry and says whether it was chosen.
fn draw(ui: &mut egui::Ui, entry: &MenuItem) -> bool {
    ui.add_enabled_ui(entry.enabled, |ui| {
        let mut response = match entry.mark {
            Mark::None => ui.button(&entry.label),
            Mark::Check(mut on) => ui.checkbox(&mut on, &entry.label),
            Mark::Choice(on) => ui.add(egui::Button::selectable(on, &entry.label)),
        };
        if !entry.hint.is_empty() {
            response = response.on_hover_text(&entry.hint);
        }
        response.clicked()
    })
    .inner
}
