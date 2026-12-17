//! The menus of the main window: a bar in the window, or the menu bar of
//! the system. Everything the window offers apart from its content is
//! reached through them.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;

use bmcview::{Deps, MainUi, Mark, Menu, QUIT, SystemMenu};
use bmcview_core::config::{Config, Settings, Theme};
use bmcview_core::paths::Paths;
use bmcview_core::secrets::MemoryStore;
use bmcview_core::tofu::PinStore;
use bmcview_driver_api::Registry;
use eframe::egui;
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;

type Ui = Harness<'static, MainUi>;

struct World {
    dir: tempfile::TempDir,
    _runtime: tokio::runtime::Runtime,
    h: Ui,
}

fn world(system: Option<Box<dyn SystemMenu>>) -> World {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::under(dir.path());
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let mut ui = MainUi::new(Deps {
        pins: Arc::new(PinStore::load(&paths.known_hosts_file()).unwrap()),
        paths,
        secrets: Arc::new(MemoryStore::new()),
        registry: Registry::new(),
        runtime: runtime.handle().clone(),
    });
    if let Some(system) = system {
        ui.set_system_menu(system);
    }
    let mut h = Harness::builder()
        .with_size([1000.0, 700.0])
        .build_ui_state(|ui, state: &mut MainUi| state.show(ui), ui);
    pump(&mut h, 3);
    World {
        dir,
        _runtime: runtime,
        h,
    }
}

impl World {
    fn saved(&self) -> Config {
        Config::load(&Paths::under(self.dir.path()).config_file()).unwrap()
    }
}

fn pump(h: &mut Ui, n: usize) {
    for _ in 0..n {
        h.step();
    }
}

fn has(h: &Ui, role: egui::accesskit::Role, label: &str) -> bool {
    h.query_all_by_role_and_label(role, label).next().is_some()
}

fn button(h: &Ui, label: &str) -> bool {
    has(h, egui::accesskit::Role::Button, label)
}

fn press(h: &mut Ui, label: &str) {
    h.get_by_role_and_label(egui::accesskit::Role::Button, label)
        .click();
    pump(h, 4);
}

fn shows(h: &Ui, text: &str) -> bool {
    h.query_all_by_label_contains(text).next().is_some()
}

/// What stood in the panel on the left, by the id of its menu entry.
const EVERYTHING: [&str; 7] = [
    "file:settings",
    "file:quit",
    "view:wall",
    "go:favourites",
    "go:bmcs",
    "go:media",
    "go:audit",
];

fn entry<'a>(menus: &'a [Menu], id: &str) -> &'a bmcview::MenuItem {
    menus
        .iter()
        .flat_map(|m| &m.items)
        .find(|i| i.id == id)
        .unwrap_or_else(|| panic!("no entry {id}"))
}

#[test]
fn the_menus_hold_everything_the_left_panel_held() {
    let w = world(None);
    let menus = w.h.state().menus();
    let titles: Vec<&str> = menus.iter().map(|m| m.title.as_str()).collect();
    assert_eq!(titles, ["File", "View", "Go", "Window"]);
    let ids: Vec<&str> = menus
        .iter()
        .flat_map(|m| &m.items)
        .map(|i| i.id.as_str())
        .collect();
    for id in EVERYTHING {
        assert!(ids.contains(&id), "{id} is missing: {ids:?}");
    }
    assert_eq!(QUIT, "file:quit");
    // Nothing is open: the wall cannot be chosen, the Window menu says so.
    assert!(!entry(&menus, "view:wall").enabled);
    let window = &menus[3].items;
    assert_eq!(window.len(), 1);
    assert!(!window[0].enabled);
    // The window starts on the list of BMCs, and the menu marks it.
    assert_eq!(entry(&menus, "go:bmcs").mark, Mark::Choice(true));
    assert_eq!(entry(&menus, "go:audit").mark, Mark::Choice(false));
}

#[test]
fn the_window_has_a_bar_at_the_top_and_no_panel_on_the_left() {
    let mut w = world(None);
    let h = &mut w.h;
    for title in ["File", "View", "Go", "Window"] {
        assert!(button(h, title), "{title}");
    }
    // The parts of the window are in the Go menu, not on screen.
    assert!(!button(h, "Audit log"));
    assert!(!button(h, "Network"));
    assert!(!has(
        h,
        egui::accesskit::Role::CheckBox,
        "Check reachability in the background"
    ));
    // The bar lies at the top over the whole width.
    use egui_kittest::kittest::NodeT;
    let file = h
        .get_by_role_and_label(egui::accesskit::Role::Button, "File")
        .accesskit_node()
        .raw_bounds()
        .unwrap();
    assert!(file.y1 < 40.0 && file.x0 < 20.0, "{file:?}");

    press(h, "Go");
    press(h, "Audit log");
    assert!(!button(h, "Audit log"), "the menu closed");
    assert_eq!(
        entry(&h.state().menus(), "go:audit").mark,
        Mark::Choice(true)
    );
    assert!(!button(h, "Add BMC"), "the list of BMCs is gone");

    press(h, "Go");
    press(h, "BMCs");
    assert!(button(h, "Add BMC"));
}

/// What is set once is not in a menu: it is on the first page of the
/// settings window, and saved when it is chosen.
#[test]
fn the_settings_of_the_program_are_in_the_settings_window_and_saved_when_chosen() {
    use egui::accesskit::Role;
    let mut w = world(None);
    let ids: Vec<String> =
        w.h.state()
            .menus()
            .iter()
            .flat_map(|m| &m.items)
            .map(|i| i.id.clone())
            .collect();
    for gone in ["theme", "background-check", "thumbnails", "console-tabs"] {
        assert!(!ids.iter().any(|id| id.contains(gone)), "{gone}: {ids:?}");
    }
    assert_eq!(w.saved().settings, Settings::default());

    press(&mut w.h, "File");
    press(&mut w.h, "Settings…");
    for tab in [
        "General",
        "Console",
        "Network",
        "Credential profiles",
        "Import and export",
        "Servers",
    ] {
        assert!(button(&w.h, tab), "{tab}");
    }
    w.h.get_by_role_and_label(Role::RadioButton, "Dark").click();
    pump(&mut w.h, 4);
    assert_eq!(w.h.state().config().settings.theme, Theme::Dark);
    let mut expected = Settings {
        theme: Theme::Dark,
        ..Settings::default()
    };
    assert_eq!(w.saved().settings, expected);

    for (label, set) in [
        (
            "Check reachability in the background",
            (|s: &mut Settings| s.background_check_off = true) as fn(&mut Settings),
        ),
        ("Keep thumbnails", |s: &mut Settings| s.thumbnails = false),
        ("Open consoles in tabs", |s: &mut Settings| {
            s.console_tabs = true
        }),
        ("Check for a new version", |s: &mut Settings| {
            s.update_check_off = true
        }),
    ] {
        w.h.get_by_role_and_label(Role::CheckBox, label).click();
        pump(&mut w.h, 4);
        set(&mut expected);
        assert_eq!(
            w.saved().settings,
            expected,
            "{label}: that and nothing else"
        );
    }
    // And back.
    w.h.get_by_role_and_label(Role::CheckBox, "Keep thumbnails")
        .click();
    pump(&mut w.h, 4);
    expected.thumbnails = true;
    assert_eq!(w.saved().settings, expected);
}

#[derive(Default)]
struct Bar {
    shown: Vec<Menu>,
    chosen: Vec<String>,
}

struct Fake(Rc<RefCell<Bar>>);

impl SystemMenu for Fake {
    fn show(&mut self, menus: &[Menu]) {
        self.0.borrow_mut().shown = menus.to_vec();
    }
    fn chosen(&mut self) -> Vec<String> {
        std::mem::take(&mut self.0.borrow_mut().chosen)
    }
}

#[test]
fn with_a_menu_bar_of_the_system_the_window_draws_none_and_obeys_it() {
    let bar = Rc::new(RefCell::new(Bar::default()));
    let mut w = world(Some(Box::new(Fake(bar.clone()))));
    for title in ["File", "View", "Go", "Window"] {
        assert!(!button(&w.h, title), "{title} is drawn in the window");
    }
    // The system's bar was given the same menus.
    assert_eq!(bar.borrow().shown, w.h.state().menus());
    for id in EVERYTHING {
        entry(&bar.borrow().shown, id);
    }
    assert!(button(&w.h, "Add BMC"));

    bar.borrow_mut().chosen.push("go:audit".to_owned());
    pump(&mut w.h, 3);
    assert!(!button(&w.h, "Add BMC"));
    assert_eq!(
        entry(&bar.borrow().shown, "go:audit").mark,
        Mark::Choice(true),
        "the system's bar is told what is chosen now"
    );
    assert!(bar.borrow().chosen.is_empty(), "taken once");

    bar.borrow_mut().chosen.push("sort:host".to_owned());
    pump(&mut w.h, 3);
    assert_eq!(
        entry(&bar.borrow().shown, "sort:host").mark,
        Mark::Choice(true)
    );
    assert_eq!(
        entry(&bar.borrow().shown, "sort:name").mark,
        Mark::Choice(false)
    );

    bar.borrow_mut().chosen.push("file:settings".to_owned());
    pump(&mut w.h, 3);
    assert!(shows(&w.h, "Keep thumbnails"));
}

#[test]
fn quit_asks_the_main_window_to_close() {
    let bar = Rc::new(RefCell::new(Bar::default()));
    let mut w = world(Some(Box::new(Fake(bar.clone()))));
    bar.borrow_mut().chosen.push(QUIT.to_owned());
    w.h.step();
    let asked = w.h.output().viewport_output[&egui::ViewportId::ROOT]
        .commands
        .iter()
        .any(|c| matches!(c, egui::ViewportCommand::Close));
    assert!(asked, "no close asked of the main window");
}

/// One bar above the list. What is not used all the time is in the menus,
/// and works from there.
#[test]
fn the_list_has_one_bar_and_the_rest_is_in_the_menus() {
    use egui::accesskit::Role;
    use egui_kittest::kittest::NodeT;
    let mut w = world(None);
    let h = &mut w.h;
    let row = |h: &Ui, role: Role, label: &str| {
        let b = h
            .get_by_role_and_label(role, label)
            .accesskit_node()
            .raw_bounds()
            .unwrap();
        (b.y0 + b.y1) / 2.0
    };
    let bar = row(h, Role::Button, "Add BMC");
    for (role, label) in [
        (Role::Button, "Refresh status (0)"),
        (Role::ComboBox, "Status"),
        (Role::ComboBox, "Type"),
    ] {
        let y = row(h, role, label);
        assert!((y - bar).abs() < 6.0, "{label} is at {y}, the bar at {bar}");
    }
    for gone in ["Scan a range…", "Act on several…"] {
        assert!(!button(h, gone), "{gone} is still on the bar");
    }
    assert!(!has(h, Role::CheckBox, "Worst first"));
    assert!(!has(h, Role::ComboBox, "Sort"));

    press(h, "File");
    press(h, "Scan a range…");
    assert!(shows(h, "Scan a range of addresses"));
    press(h, "Close");

    press(h, "File");
    press(h, "Act on several…");
    assert!(shows(h, "Act on several BMCs"));
    press(h, "Cancel");

    press(h, "File");
    press(h, "Add BMC…");
    assert!(button(h, "Cancel"), "the form to add a BMC");
    press(h, "Cancel");

    assert_eq!(
        entry(&h.state().menus(), "sort:name").mark,
        Mark::Choice(true)
    );
    press(h, "View");
    press(h, "Sort by host");
    let menus = h.state().menus();
    assert_eq!(entry(&menus, "sort:host").mark, Mark::Choice(true));
    assert_eq!(entry(&menus, "sort:name").mark, Mark::Choice(false));

    press(h, "View");
    h.get_by_role_and_label(Role::CheckBox, "Worst first")
        .click();
    pump(h, 4);
    assert_eq!(
        entry(&h.state().menus(), "view:worst-first").mark,
        Mark::Check(true)
    );
    // Nothing is listed: there is nothing to refresh.
    assert!(!entry(&h.state().menus(), "file:refresh").enabled);

    // Away from the lists these entries cannot be chosen.
    press(h, "Go");
    press(h, "Audit log");
    let menus = h.state().menus();
    for id in [
        "file:add",
        "file:scan",
        "file:bulk",
        "file:refresh",
        "sort:name",
        "sort:host",
        "view:worst-first",
    ] {
        assert!(!entry(&menus, id).enabled, "{id}");
    }
}
