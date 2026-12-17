//! The update check in the main window, against a made-up release server
//! on 127.0.0.1. What is asserted is what that server recorded and what
//! the window shows; no test of this program asks the real place.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use axum::Router;
use axum::routing::get;
use bmcview::{Deps, MainUi};
use bmcview_core::config::Config;
use bmcview_core::guard::ManualClock;
use bmcview_core::paths::Paths;
use bmcview_core::secrets::MemoryStore;
use bmcview_core::tofu::PinStore;
use bmcview_core::update::Source;
use bmcview_driver_api::Registry;
use bmcview_kit::testkit::FakeBmc;
use eframe::egui::accesskit::Role;
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;

use crate::program_log;

type Ui = Harness<'static, MainUi>;

const PATH: &str = "/repos/someone/program/releases/latest";
const THIS: &str = env!("CARGO_PKG_VERSION");
const SWITCH: &str = "Check for a new version";

struct World {
    _dir: tempfile::TempDir,
    paths: Paths,
    runtime: tokio::runtime::Runtime,
    clock: Arc<ManualClock>,
    server: FakeBmc,
    /// How often the server was asked.
    asked: Arc<AtomicUsize>,
    /// The tag it answers with.
    tag: Arc<std::sync::Mutex<String>>,
}

impl World {
    /// A release server whose newest release is `tag`.
    fn new(tag: &str) -> Self {
        program_log();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let asked = Arc::new(AtomicUsize::new(0));
        let tag = Arc::new(std::sync::Mutex::new(tag.to_owned()));
        let (count, answer) = (asked.clone(), tag.clone());
        let router = Router::new().route(
            PATH,
            get(move || {
                count.fetch_add(1, Ordering::SeqCst);
                let tag = answer.lock().unwrap().clone();
                async move { format!(r#"{{"tag_name":"{tag}"}}"#) }
            }),
        );
        let server = runtime.block_on(FakeBmc::start(router));
        Self {
            paths: Paths::under(dir.path()),
            _dir: dir,
            runtime,
            clock: Arc::new(ManualClock::new()),
            server,
            asked,
            tag,
        }
    }

    fn window(&self) -> MainUi {
        let deps = Deps {
            paths: self.paths.clone(),
            secrets: Arc::new(MemoryStore::new()),
            pins: Arc::new(PinStore::in_memory()),
            registry: Registry::new(),
            runtime: self.runtime.handle().clone(),
        };
        MainUi::with_clock(deps, self.clock.clone())
    }

    /// The window, asking this world's server.
    fn ui(&self) -> Ui {
        let mut ui = self.window();
        ui.check_for_updates(Source::at(self.server.target(), PATH));
        harness(ui)
    }

    fn asked(&self) -> usize {
        self.asked.load(Ordering::SeqCst)
    }

    fn saved(&self) -> Config {
        Config::load(&self.paths.config_file()).unwrap()
    }

    fn switch_off_on_disk(&self) {
        let mut config = Config::default();
        config.settings.update_check_off = true;
        config.save(&self.paths.config_file()).unwrap();
    }
}

fn harness(ui: MainUi) -> Ui {
    let mut h = Harness::builder()
        .with_size([1500.0, 1000.0])
        .build_ui_state(|ui, state: &mut MainUi| state.show(ui), ui);
    pump(&mut h, 3);
    h
}

fn pump(h: &mut Ui, frames: usize) {
    for _ in 0..frames {
        h.step();
    }
}

fn until(h: &mut Ui, what: &str, done: impl Fn(&Ui) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        h.step();
        if done(h) {
            pump(h, 3);
            return;
        }
        assert!(Instant::now() < deadline, "never happened: {what}");
        std::thread::sleep(Duration::from_millis(8));
    }
}

/// Keeps the window running for `time`: for "this must not happen".
fn idle(h: &mut Ui, time: Duration) {
    let end = Instant::now() + time;
    while Instant::now() < end {
        h.step();
        std::thread::sleep(Duration::from_millis(8));
    }
}

fn shows(h: &Ui, text: &str) -> bool {
    h.query_all_by_label_contains(text).next().is_some()
}

fn press(h: &mut Ui, label: &str) {
    h.get_by_role_and_label(Role::Button, label).click();
    pump(h, 4);
}

/// Opens the settings, clicks the switch of the update check and closes
/// them again.
fn flip_the_switch(h: &mut Ui) {
    press(h, "File");
    press(h, "Settings…");
    h.get_by_role_and_label(Role::CheckBox, SWITCH).click();
    pump(h, 4);
    h.state_mut().close_settings();
    pump(h, 2);
}

fn line(new: &str) -> String {
    format!("bmcview {new} is available. This is {THIS}.")
}

#[test]
fn a_newer_version_is_announced_with_the_settings_as_they_come() {
    let w = World::new("v99.1.2");
    let mut h = w.ui();
    until(&mut h, "the line about 99.1.2", |h| {
        shows(h, &line("99.1.2"))
    });
    assert_eq!(
        h.state().update_offer(),
        Some((
            "99.1.2".to_owned(),
            "https://github.com/bartlamboo/bmcview/releases/tag/v99.1.2".to_owned()
        ))
    );
    assert!(
        h.query_all_by_role_and_label(Role::Link, "Open the release page")
            .next()
            .is_some()
    );
    // Asked once, and not again while the window just runs.
    idle(&mut h, Duration::from_millis(500));
    assert_eq!(w.asked(), 1);
    // Nothing was written: on is what no setting means.
    assert!(!w.paths.config_file().exists());
    assert!(!Config::default().settings.update_check_off);
}

#[test]
fn the_same_or_an_older_version_is_not_announced() {
    for tag in [format!("v{THIS}"), "v0.0.1".to_owned()] {
        let w = World::new(&tag);
        let mut h = w.ui();
        until(&mut h, "the question", |_| w.asked() == 1);
        idle(&mut h, Duration::from_millis(500));
        assert_eq!(h.state().update_offer(), None, "{tag}");
        assert!(!shows(&h, "is available"), "{tag}");
        assert_eq!(w.asked(), 1, "{tag}");
    }
}

#[test]
fn switched_off_nobody_is_asked() {
    let w = World::new("v99.1.2");
    w.switch_off_on_disk();
    let mut h = w.ui();
    idle(&mut h, Duration::from_millis(1500));
    // Not after a day either.
    w.clock.advance(Duration::from_secs(25 * 60 * 60));
    idle(&mut h, Duration::from_millis(1000));
    assert_eq!(w.asked(), 0);
    assert_eq!(h.state().update_offer(), None);
    assert!(!shows(&h, "is available"));

    // Switched on in the settings: asked at once, and the choice is saved
    // as the absence of the setting.
    flip_the_switch(&mut h);
    until(&mut h, "the line about 99.1.2", |h| {
        shows(h, &line("99.1.2"))
    });
    assert_eq!(w.asked(), 1);
    assert!(!w.saved().settings.update_check_off);
    let text = std::fs::read_to_string(w.paths.config_file()).unwrap();
    assert!(!text.contains("update_check_off"), "{text}");
}

#[test]
fn switching_it_off_takes_the_line_away_and_stops_the_asking() {
    let w = World::new("v99.1.2");
    let mut h = w.ui();
    until(&mut h, "the line about 99.1.2", |h| {
        shows(h, &line("99.1.2"))
    });

    flip_the_switch(&mut h);
    assert!(w.saved().settings.update_check_off);
    let text = std::fs::read_to_string(w.paths.config_file()).unwrap();
    assert!(text.contains("update_check_off = true"), "{text}");
    assert!(!shows(&h, "is available"));
    assert_eq!(h.state().update_offer(), None);

    w.clock.advance(Duration::from_secs(25 * 60 * 60));
    idle(&mut h, Duration::from_millis(1000));
    assert_eq!(w.asked(), 1, "asked while switched off");
}

#[test]
fn the_question_is_asked_again_after_a_day_and_not_before() {
    let w = World::new(&format!("v{THIS}"));
    let mut h = w.ui();
    until(&mut h, "the first question", |_| w.asked() == 1);
    // The day counts from the moment the window has the answer.
    idle(&mut h, Duration::from_millis(500));

    w.clock.advance(Duration::from_secs(23 * 60 * 60));
    idle(&mut h, Duration::from_millis(700));
    assert_eq!(w.asked(), 1, "asked within the day");

    *w.tag.lock().unwrap() = "v99.0.0".to_owned();
    w.clock.advance(Duration::from_secs(2 * 60 * 60));
    until(&mut h, "the line about 99.0.0", |h| {
        shows(h, &line("99.0.0"))
    });
    assert_eq!(w.asked(), 2);
}

#[test]
fn a_dismissed_line_stays_away_until_something_still_newer_appears() {
    let w = World::new("v99.0.0");
    let mut h = w.ui();
    until(&mut h, "the line about 99.0.0", |h| {
        shows(h, &line("99.0.0"))
    });
    press(&mut h, "Dismiss");
    assert!(!shows(&h, "is available"));
    assert_eq!(h.state().update_offer(), None);

    // The next day's answer is the same: still away.
    w.clock.advance(Duration::from_secs(25 * 60 * 60));
    until(&mut h, "the second question", |_| w.asked() == 2);
    idle(&mut h, Duration::from_millis(500));
    assert!(!shows(&h, "is available"));

    *w.tag.lock().unwrap() = "v99.0.1".to_owned();
    w.clock.advance(Duration::from_secs(25 * 60 * 60));
    until(&mut h, "the line about 99.0.1", |h| {
        shows(h, &line("99.0.1"))
    });
    // Dismissing changes no setting.
    assert!(!w.paths.config_file().exists());
}

/// A server that does not answer the question is tried again after an
/// hour, and the window says nothing about it.
#[test]
fn a_failed_check_is_silent_and_tried_again_after_an_hour() {
    let w = World::new("not a version");
    let mut h = w.ui();
    until(&mut h, "the first question", |_| w.asked() == 1);
    idle(&mut h, Duration::from_millis(500));
    assert_eq!(h.state().update_offer(), None);
    for text in ["is available", "update check", "version of three numbers"] {
        assert!(!shows(&h, text), "{text}");
    }

    w.clock.advance(Duration::from_secs(50 * 60));
    idle(&mut h, Duration::from_millis(700));
    assert_eq!(w.asked(), 1, "asked within the hour");

    *w.tag.lock().unwrap() = "v99.0.0".to_owned();
    w.clock.advance(Duration::from_secs(20 * 60));
    until(&mut h, "the line about 99.0.0", |h| {
        shows(h, &line("99.0.0"))
    });
    assert_eq!(w.asked(), 2);
}

/// A window that was not told whom to ask (every other test of this
/// program) asks nobody, whatever the setting says.
#[test]
fn a_window_without_a_source_asks_nobody() {
    let w = World::new("v99.1.2");
    let mut h = harness(w.window());
    idle(&mut h, Duration::from_millis(1000));
    assert_eq!(w.asked(), 0);
    assert_eq!(h.state().update_offer(), None);
}
