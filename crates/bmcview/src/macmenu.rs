//! The menus in the menu bar of macOS, at the top of the screen.
//!
//! The first menu there belongs to the program itself (it carries the
//! program's name) and is where Quit lives; the menus of the window follow.
//! The bar is rebuilt whenever the menus differ from what it shows, and
//! after every choice: the system flips the mark of an entry by itself,
//! whatever the program then decides.

use std::sync::{Arc, Mutex};

use bmcview::i18n::tr;
use bmcview::{Mark, Menu, QUIT, SystemMenu};
use eframe::egui;
use muda::accelerator::KeyAccelerator;
use muda::{CheckMenuItem, IsMenuItem, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};

/// What one row of a menu in the bar is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Row {
    Line,
    Entry {
        id: String,
        label: String,
        enabled: bool,
    },
    Marked {
        id: String,
        label: String,
        enabled: bool,
        on: bool,
    },
}

/// The rows of one menu. Quit is left out: it has its own place in the
/// first menu of the bar. A line never comes first.
pub fn rows(menu: &Menu) -> Vec<Row> {
    let mut rows = Vec::new();
    for item in menu.items.iter().filter(|i| i.id != QUIT) {
        if item.line_above && !rows.is_empty() {
            rows.push(Row::Line);
        }
        let (id, label, enabled) = (item.id.clone(), item.label.clone(), item.enabled);
        rows.push(match item.mark {
            Mark::None => Row::Entry { id, label, enabled },
            Mark::Check(on) | Mark::Choice(on) => Row::Marked {
                id,
                label,
                enabled,
                on,
            },
        });
    }
    rows
}

pub struct MacMenu {
    bar: muda::Menu,
    shown: Option<Vec<Menu>>,
    chosen: Arc<Mutex<Vec<String>>>,
}

impl MacMenu {
    /// Puts the bar in place, with the menu of the program itself. Must be
    /// called on the main thread, once the program is known to the system.
    pub fn new(ctx: egui::Context) -> Result<Self, String> {
        let fail = |e: muda::Error| e.to_string();
        let bar = muda::Menu::new();
        let quit = MenuItem::with_id(QUIT, tr("menu.quit"), true, None);
        let key: KeyAccelerator = "Cmd+Q".parse().map_err(|_| "Cmd+Q".to_owned())?;
        quit.set_key_accelerator(Some(key)).map_err(fail)?;
        let own = Submenu::new(tr("app.name"), true);
        own.append_items(&[
            &PredefinedMenuItem::hide(None),
            &PredefinedMenuItem::hide_others(None),
            &PredefinedMenuItem::show_all(None),
            &PredefinedMenuItem::separator(),
            &quit,
        ])
        .map_err(fail)?;
        bar.append(&own).map_err(fail)?;
        bar.init_for_nsapp();

        let chosen = Arc::new(Mutex::new(Vec::new()));
        let sink = chosen.clone();
        MenuEvent::set_event_handler(Some(Arc::new(move |event: MenuEvent| {
            if let Ok(mut list) = sink.lock() {
                list.push(event.id().0.clone());
            }
            // The window may be asleep: wake it to act on the choice.
            ctx.request_repaint();
        })));
        Ok(Self {
            bar,
            shown: None,
            chosen,
        })
    }

    fn rebuild(&self, menus: &[Menu]) -> Result<(), muda::Error> {
        // Everything after the menu of the program itself.
        while self.bar.items().len() > 1 {
            self.bar.remove_at(1);
        }
        for menu in menus {
            let sub = Submenu::new(&menu.title, true);
            for row in rows(menu) {
                let entry: Box<dyn IsMenuItem> = match row {
                    Row::Line => Box::new(PredefinedMenuItem::separator()),
                    Row::Entry { id, label, enabled } => {
                        Box::new(MenuItem::with_id(id, label, enabled, None))
                    }
                    Row::Marked {
                        id,
                        label,
                        enabled,
                        on,
                    } => Box::new(CheckMenuItem::with_id(id, label, enabled, on, None)),
                };
                sub.append(entry.as_ref())?;
            }
            self.bar.append(&sub)?;
        }
        Ok(())
    }
}

impl SystemMenu for MacMenu {
    fn show(&mut self, menus: &[Menu]) {
        if self.shown.as_deref() == Some(menus) {
            return;
        }
        if let Err(e) = self.rebuild(menus) {
            tracing::warn!(error = %e, "the menu bar could not be filled");
        }
        self.shown = Some(menus.to_vec());
    }

    fn chosen(&mut self) -> Vec<String> {
        let ids = match self.chosen.lock() {
            Ok(mut list) => std::mem::take(&mut *list),
            Err(_) => Vec::new(),
        };
        if !ids.is_empty() {
            // The system has flipped the mark of what was chosen.
            self.shown = None;
        }
        ids
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bmcview::MenuItem as Item;

    fn item(id: &str, mark: Mark, line_above: bool) -> Item {
        Item {
            id: id.to_owned(),
            label: id.to_uppercase(),
            mark,
            enabled: id != "off",
            line_above,
            hint: String::new(),
        }
    }

    #[test]
    fn quit_is_left_to_the_first_menu_and_no_line_comes_first() {
        let menu = Menu {
            title: "File".to_owned(),
            items: vec![
                item("a", Mark::None, true),
                item("off", Mark::Check(true), false),
                item("c", Mark::Choice(false), true),
                item(QUIT, Mark::None, true),
            ],
        };
        let entry = |id: &str| Row::Entry {
            id: id.to_owned(),
            label: id.to_uppercase(),
            enabled: true,
        };
        let marked = |id: &str, enabled, on| Row::Marked {
            id: id.to_owned(),
            label: id.to_uppercase(),
            enabled,
            on,
        };
        assert_eq!(
            rows(&menu),
            vec![
                entry("a"),
                marked("off", false, true),
                Row::Line,
                marked("c", true, false),
            ]
        );
    }
}
