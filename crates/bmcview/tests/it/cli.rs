//! The command line against the fake driver (F40), deep links (F39) and the
//! config directory switch (F37).
//!
//! The rule of these tests: what a verb did is read from the record of the
//! fake, and it must be what the window's path left there for the same
//! action. A verb that must not act is checked by an empty record, never by
//! its own message alone. Nothing leaves this machine.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bmcview::cli::{self, Command, Exit, Options, Start};
use bmcview::{Deps, MainUi};
use bmcview_core::audit::{Action, AuditLog, Entry, Filter};
use bmcview_core::config::{Bmc, Config, Profile, Source};
use bmcview_core::credentials;
use bmcview_core::guard::ManualClock;
use bmcview_core::jobs::CancelToken;
use bmcview_core::paths::Paths;
use bmcview_core::secrets::{MemoryStore, Secret, SecretStore};
use bmcview_core::tofu::{self, PinStore};
use bmcview_driver_api::{
    BmcReset, BmcResetOptions, BootState, BootTarget, Capabilities, Console, ConsoleBackend,
    Credentials, Descriptor, Driver, EndReason, Error, ErrorKind, Event, EventSink, Framebuffer,
    Health, Indicator, Input, LogEntry, LogPage, Media, MediaBackend, MediaRequest, MediaState,
    PowerAction, PowerState, Probe, Registry, Sensor, SensorKind, SessionInfo, Severity,
    SystemInfo, Target, TaskCheck, async_trait,
};
use eframe::egui::accesskit::Role;
use eframe::egui::{self, Key};
use egui_kittest::Harness;
use egui_kittest::kittest::{NodeT, Queryable};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

include!("cli/support.rs");

// ------------------------------------------------------------ running a verb

struct Ran {
    exit: Exit,
    out: String,
    err: String,
}

impl Ran {
    fn code(&self) -> i32 {
        match &self.exit {
            Exit::Code(code) => *code,
            Exit::Gui(start) => panic!("the window was asked for: {start:?}"),
        }
    }
}

fn deps(w: &World) -> Deps {
    Deps {
        paths: w.paths.clone(),
        secrets: w.secrets.clone(),
        pins: w.pins.clone(),
        registry: w.registry.clone(),
        runtime: w.runtime.handle().clone(),
    }
}

fn options(w: &World) -> Options {
    Options {
        clock: w.clock.clone(),
        stagger: Duration::ZERO,
        poll: Duration::from_millis(5),
        eject_wait: Duration::from_secs(10),
        cancel: CancelToken::new(),
    }
}

/// What `main` does with a command line, without the window.
fn run_with(w: &World, args: &[&str], options: &Options) -> Ran {
    let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let exit = match cli::parse(&args) {
        Ok((_, command)) => cli::run(command, &deps(w), options, &mut out, &mut err),
        Err(text) => {
            err.extend_from_slice(text.as_bytes());
            Exit::Code(cli::EXIT_USAGE)
        }
    };
    Ran {
        exit,
        out: String::from_utf8(out).unwrap(),
        err: String::from_utf8(err).unwrap(),
    }
}

fn run(w: &World, args: &[&str]) -> Ran {
    run_with(w, args, &options(w))
}

/// The audit log without what differs between two runs (time, user).
fn audit_shape(w: &World) -> Vec<(Action, Option<String>, String, bool)> {
    w.audit()
        .into_iter()
        .map(|e| {
            (
                e.action,
                e.bmc.as_ref().map(|b| b.name.clone()),
                serde_json::Value::Object(e.params.clone()).to_string(),
                e.is_ok(),
            )
        })
        .collect()
}

fn wait_for(what: &str, done: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < deadline, "never happened: {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn manage_world() -> World {
    World::new(caps(|c| {
        c.system_info = true;
        c.power_control = true;
    }))
}

fn media_world() -> World {
    World::new(caps(|c| {
        c.virtual_media = true;
        c.console = true;
        c.keyboard = true;
    }))
}

fn open_manage(h: &mut Ui, w: &World) {
    menu(h, "Manage…");
    see(h, "Manage rack-1");
    until(h, "first read", |_| w.count("system_info") >= 1);
    pump(h, 4);
}

fn open_manage_all(h: &mut Ui, w: &World) {
    menu(h, "Manage…");
    until(h, "all parts read", |_| w.count("indicator") == 1);
    see(h, "LED is off");
}

// ------------------------------------------- the same requests as the window

#[test]
fn info_sends_what_opening_the_manage_view_sends() {
    let gui = World::new(everything());
    gui.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = gui.ui();
    open_manage_all(&mut h, &gui);
    settle(&mut h);

    let w = World::new(everything());
    w.add("rack-1", PORT, "fake", PASSWORD);
    let ran = run(&w, &["info", "rack-1", "--json"]);
    assert_eq!(ran.code(), 0, "{}", ran.err);
    assert_eq!(w.calls(), gui.calls());
    assert_eq!(
        w.calls(),
        vec![
            "fake:probe",
            "fake:system_info",
            "fake:health",
            "fake:boot_state",
            "fake:indicator"
        ]
    );

    let json: serde_json::Value = serde_json::from_str(&ran.out).unwrap();
    let one = &json[0];
    assert_eq!(one["ok"], true);
    assert_eq!(one["bmc"]["name"], "rack-1");
    assert_eq!(one["info"]["model"], "Model-From-The-Fake");
    assert_eq!(one["info"]["serial"], "SER-0001");
    assert_eq!(one["info"]["power"], "on");
    assert_eq!(one["health"]["rollup"], "warning");
    assert_eq!(one["health"]["sensors"][0]["name"], "Inlet-From-The-Fake");
    assert_eq!(
        one["boot"]["allowed"],
        serde_json::json!(["none", "pxe", "cd"])
    );
    assert_eq!(one["indicator"], "off");
    assert_eq!(json.as_array().unwrap().len(), 1);

    // The table carries the same values.
    let table = run(&w, &["info", "rack-1"]);
    assert_eq!(table.code(), 0);
    for text in ["rack-1", "Model-From-The-Fake", "SER-0001"] {
        assert!(
            table.out.contains(text),
            "{text} missing in:\n{}",
            table.out
        );
    }
    w.assert_not_on_disk(PASSWORD);
    assert!(!ran.out.contains(PASSWORD) && !table.out.contains(PASSWORD));
}

#[test]
fn logs_send_what_the_event_log_of_the_window_sends() {
    let gui = World::new(everything());
    gui.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = gui.ui();
    open_manage_all(&mut h, &gui);
    let mark = gui.calls().len();
    press(&mut h, "Load event log");
    see(&mut h, "log line first-2");
    press(&mut h, "Load more");
    see(&mut h, "log line second-1");
    settle(&mut h);
    let from_window = gui.calls()[mark..].to_vec();

    let w = World::new(everything());
    w.add("rack-1", PORT, "fake", PASSWORD);
    let ran = run(&w, &["logs", "rack-1", "--pages", "2", "--json"]);
    assert_eq!(ran.code(), 0, "{}", ran.err);
    // The command does not open the manage view first; apart from the
    // recognition step every request is the window's.
    assert_eq!(w.calls()[0], "fake:probe");
    assert_eq!(w.calls()[1..], from_window[..]);
    assert_eq!(from_window, ["fake:event_log -", "fake:event_log page-2"]);
    let json: serde_json::Value = serde_json::from_str(&ran.out).unwrap();
    let ids: Vec<&str> = json[0]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["first-1", "first-2", "second-1"]);
    assert_eq!(json[0]["more"], false);
    assert_eq!(json[0]["bmc_time"], "2001-02-03 04:06");

    // One page is the default, and says that there is more.
    let w = World::new(everything());
    w.add("rack-1", PORT, "fake", PASSWORD);
    let ran = run(&w, &["logs", "rack-1"]);
    assert_eq!(ran.code(), 0);
    assert_eq!(w.calls(), ["fake:probe", "fake:event_log -"]);
    assert!(ran.out.contains("log line first-2"), "{}", ran.out);
    assert!(!ran.out.contains("log line second-1"));
}

#[test]
fn led_sends_what_the_window_sends_and_is_audited_alike() {
    let gui = World::new(everything());
    gui.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = gui.ui();
    open_manage_all(&mut h, &gui);
    press(&mut h, "Switch LED on");
    see(&mut h, "The BMC reports: LED is on.");
    settle(&mut h);

    let w = World::new(everything());
    w.add("rack-1", PORT, "fake", PASSWORD);
    let ran = run(&w, &["led", "rack-1", "on"]);
    assert_eq!(ran.code(), 0, "{}", ran.err);
    assert_eq!(w.calls(), gui.calls());
    assert_eq!(
        w.calls()[5..],
        ["fake:set_indicator true", "fake:indicator"]
    );
    assert_eq!(w.count("set_indicator"), 1);
    assert_eq!(w.rec().indicator, Indicator::On);
    assert_eq!(audit_shape(&w), audit_shape(&gui));
    assert_eq!(w.audit_of(Action::Indicator).len(), 1);
    assert!(ran.out.contains("rack-1"), "{}", ran.out);
}

#[test]
fn power_sends_what_the_confirmed_dialog_sends_and_is_audited_alike() {
    let gui = manage_world();
    gui.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = gui.ui();
    open_manage(&mut h, &gui);
    press(&mut h, "Power action…");
    press(&mut h, "Force power off");
    h.get_by_role_and_label(Role::CheckBox, "Yes, do this to rack-1")
        .click();
    pump(&mut h, 4);
    press(&mut h, "Confirm: Force power off");
    until(&mut h, "read back", |_| gui.count("system_info") == 2);
    settle(&mut h);

    let w = manage_world();
    w.add("rack-1", PORT, "fake", PASSWORD);
    let ran = run(&w, &["power", "rack-1", "force-off", "--confirm", "rack-1"]);
    assert_eq!(ran.code(), 0, "{}", ran.err);
    assert_eq!(w.calls(), gui.calls());
    assert_eq!(
        w.calls(),
        vec![
            "fake:probe",
            "fake:system_info",
            "fake:power ForceOff",
            "fake:system_info"
        ]
    );
    assert_eq!(w.rec().power, PowerState::Off);
    assert_eq!(audit_shape(&w), audit_shape(&gui));
    let audit = w.audit_of(Action::Power);
    assert_eq!(audit.len(), 1);
    assert_eq!(
        audit[0].params.get("action").and_then(|v| v.as_str()),
        Some("ForceOff")
    );
    assert!(ran.out.contains("Off"), "the state read back: {}", ran.out);
}

#[test]
fn boot_once_sends_what_the_confirmed_dialog_sends_and_is_audited_alike() {
    let gui = World::new(everything());
    gui.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = gui.ui();
    open_manage_all(&mut h, &gui);
    press(&mut h, "Boot once from…");
    press(&mut h, "Network (PXE)");
    press(&mut h, "Confirm: Boot once from Network (PXE)");
    see(&mut h, "Set for the next boot: Network (PXE)");
    settle(&mut h);

    let w = World::new(everything());
    w.add("rack-1", PORT, "fake", PASSWORD);
    let ran = run(&w, &["boot-once", "rack-1", "pxe", "--confirm", "rack-1"]);
    assert_eq!(ran.code(), 0, "{}", ran.err);
    assert_eq!(w.calls(), gui.calls());
    assert_eq!(
        w.calls()[5..],
        ["fake:set_boot_once Pxe", "fake:boot_state"]
    );
    assert_eq!(w.rec().boot.pending, Some(BootTarget::Pxe));
    assert_eq!(audit_shape(&w), audit_shape(&gui));
    assert_eq!(w.audit_of(Action::BootOverride).len(), 1);
}

#[test]
fn a_bmc_that_lists_no_boot_targets_is_still_offered_them() {
    // Seen live on two firmwares: the override is there and works, the list
    // of targets is not. The BMC judges the write; the window and the
    // command both send it.
    let gui = World::new(everything());
    gui.add("rack-1", PORT, "fake", PASSWORD);
    gui.rec().boot.allowed = Vec::new();
    let mut h = gui.ui();
    open_manage_all(&mut h, &gui);
    press(&mut h, "Boot once from…");
    press(&mut h, "Network (PXE)");
    press(&mut h, "Confirm: Boot once from Network (PXE)");
    see(&mut h, "Set for the next boot: Network (PXE)");
    settle(&mut h);
    assert_eq!(gui.count("set_boot_once"), 1);

    let w = World::new(everything());
    w.add("rack-1", PORT, "fake", PASSWORD);
    w.rec().boot.allowed = Vec::new();
    let ran = run(&w, &["boot-once", "rack-1", "pxe", "--confirm", "rack-1"]);
    assert_eq!(ran.code(), 0, "{}", ran.err);
    assert_eq!(w.count("set_boot_once"), 1);
    assert_eq!(w.rec().boot.pending, Some(BootTarget::Pxe));
}

#[test]
fn an_action_the_bmc_does_not_offer_is_not_sent() {
    // The window does not show a button for it; the command does not send it.
    let w = World::new(everything());
    w.add("rack-1", PORT, "fake", PASSWORD);
    w.rec().power_actions = vec![PowerAction::On];
    let ran = run(&w, &["power", "rack-1", "nmi", "--confirm", "rack-1"]);
    assert_eq!(ran.code(), cli::exit_code(ErrorKind::Unsupported));
    assert_eq!(w.count("power"), 0);
    // "hdd" is not among what the fake allows.
    let ran = run(&w, &["boot-once", "rack-1", "hdd", "--confirm", "rack-1"]);
    assert_eq!(ran.code(), cli::exit_code(ErrorKind::Unsupported));
    assert_eq!(w.count("set_boot_once"), 0);
    // Twin: what is offered goes out.
    let ran = run(&w, &["power", "rack-1", "on", "--confirm", "rack-1"]);
    assert_eq!(ran.code(), 0, "{}", ran.err);
    assert_eq!(w.count("power"), 1);
}

#[test]
fn mount_holds_the_image_until_eject_and_sends_what_the_window_sends() {
    let gui = media_world();
    gui.add("rack-1", PORT, "fake", PASSWORD);
    let (path, _) = iso_file(&gui);
    let mut h = gui.ui();
    mount(&mut h, &gui, &path);
    press(&mut h, "Eject");
    until(&mut h, "eject reached the driver", |_| {
        gui.count("eject") == 1
    });
    settle(&mut h);

    let w = Arc::new(media_world());
    w.add("rack-1", PORT, "fake", PASSWORD);
    let (path, bytes) = iso_file(&w);
    let image = path.to_str().unwrap().to_owned();
    let holder = {
        let w = w.clone();
        std::thread::spawn(move || {
            run(
                &w,
                &[
                    "mount",
                    "rack-1",
                    &image,
                    "--bind",
                    "127.0.0.1:0",
                    "--confirm",
                    "rack-1",
                ],
            )
        })
    };
    wait_for("the fake fetched the image", || !w.rec().fetched.is_empty());
    let (url, body) = w.rec().fetched[0].clone();
    assert!(url.starts_with("http://127.0.0.1:"), "{url}");
    assert_eq!(body, bytes);
    // The command marks the mount as held only after the BMC took it. A
    // second mount before that mark is not refused: it holds the image too,
    // and nothing here would ever end it.
    wait_for("the mount is marked as held", || {
        std::fs::read_dir(w.dir.path().join("cache").join("mounts"))
            .map(|dir| {
                dir.flatten()
                    .any(|f| f.file_name().to_string_lossy().ends_with("-mounted"))
            })
            .unwrap_or(false)
    });
    // Held: nothing ends by itself.
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(w.count("eject"), 0);
    assert!(!holder.is_finished());
    // A second mount for the same BMC is refused without a request.
    let before = w.calls().len();
    let second = run(
        &w,
        &[
            "mount",
            "rack-1",
            path.to_str().unwrap(),
            "--confirm",
            "rack-1",
        ],
    );
    assert_eq!(second.code(), cli::EXIT_USAGE);
    assert_eq!(w.calls().len(), before);

    let eject = run(&w, &["eject", "rack-1", "--confirm", "rack-1"]);
    assert_eq!(eject.code(), 0, "{}", eject.err);
    let held = holder.join().unwrap();
    assert_eq!(held.code(), 0, "{}", held.err);
    assert_eq!(w.calls(), gui.calls());
    assert_eq!(
        w.calls(),
        vec![
            "fake:probe",
            "fake:mount_iso install disk.iso variant=-",
            "fake:eject"
        ]
    );
    assert_eq!(audit_shape(&w), audit_shape(&gui));
    assert_eq!(w.audit_of(Action::Mount).len(), 1);
    assert_eq!(w.audit_of(Action::Eject).len(), 1);
    // The file is no longer served.
    assert!(w.runtime.block_on(http_get(&url)).is_err());

    // Nothing is mounted now: eject says so and sends nothing.
    let before = w.calls().len();
    let again = run(&w, &["eject", "rack-1", "--confirm", "rack-1"]);
    assert_eq!(again.code(), cli::EXIT_USAGE);
    assert_eq!(w.calls().len(), before);
}

#[test]
fn an_interrupted_mount_ejects_before_it_ends() {
    let w = Arc::new(media_world());
    w.add("rack-1", PORT, "fake", PASSWORD);
    let (path, _) = iso_file(&w);
    let image = path.to_str().unwrap().to_owned();
    let opts = options(&w);
    let cancel = opts.cancel.clone();
    let holder = {
        let w = w.clone();
        std::thread::spawn(move || {
            run_with(
                &w,
                &[
                    "mount",
                    "rack-1",
                    &image,
                    "--bind=127.0.0.1:0",
                    "--confirm=rack-1",
                ],
                &opts,
            )
        })
    };
    wait_for("the fake fetched the image", || !w.rec().fetched.is_empty());
    assert_eq!(w.count("eject"), 0);
    cancel.cancel();
    let held = holder.join().unwrap();
    assert_eq!(held.code(), 0, "{}", held.err);
    assert_eq!(w.count("eject"), 1);
    assert_eq!(w.audit_of(Action::Eject).len(), 1);
}

#[test]
fn screenshot_opens_the_console_like_the_window_saves_the_picture_and_leaves() {
    let gui = World::new(keyboard_only());
    gui.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = gui.ui();
    open_console(&mut h, &gui, PORT);
    gui.frame(PORT, 64, 48, [200, 40, 10], [10, 40, 200]);
    see(&mut h, "Console picture");
    disconnect(&mut h, &gui, PORT);
    settle(&mut h);

    let w = Arc::new(World::new(keyboard_only()));
    w.add("rack-1", PORT, "fake", PASSWORD);
    let file = w.dir.path().join("shot.png");
    let taker = {
        let w = w.clone();
        let file = file.to_str().unwrap().to_owned();
        std::thread::spawn(move || run(&w, &["screenshot", "rack-1", "-o", &file]))
    };
    wait_for("the fake has a console", || {
        w.rec().screens.contains_key(&PORT)
    });
    // No picture yet: the command waits.
    std::thread::sleep(Duration::from_millis(200));
    assert!(!taker.is_finished());
    assert!(!file.exists());
    w.frame(PORT, 64, 48, [200, 40, 10], [10, 40, 200]);
    let ran = taker.join().unwrap();
    assert_eq!(ran.code(), 0, "{}", ran.err);

    wait_for("the fake got Leave", || {
        w.inputs(PORT).last() == Some(&Input::Leave)
    });
    assert_eq!(w.inputs(PORT), vec![Input::Leave], "no key, no pointer");
    assert_eq!(w.calls(), gui.calls());
    assert_eq!(w.calls(), ["fake:probe", "fake:open_console variant=-"]);
    assert_eq!(w.count("console-dropped"), 0);
    assert_eq!(audit_shape(&w), audit_shape(&gui));
    assert_eq!(w.audit_of(Action::Connect).len(), 1);
    assert_eq!(w.audit_of(Action::Leave).len(), 1);

    let decoder = png::Decoder::new(std::io::BufReader::new(std::fs::File::open(&file).unwrap()));
    let mut reader = decoder.read_info().unwrap();
    let mut pixels = vec![0; reader.output_buffer_size().unwrap()];
    let frame = reader.next_frame(&mut pixels).unwrap();
    assert_eq!((frame.width, frame.height), (64, 48));
    assert_eq!(pixels[..4], [200, 40, 10, 255]);
    let last = pixels.len() - 4;
    assert_eq!(pixels[last..], [10, 40, 200, 255]);
}

/// Seen on a real BMC: it announces the screen size first and draws after;
/// the file held 1024x768 black pixels and the command said it was done.
#[test]
fn a_screen_size_alone_is_not_a_picture() {
    let w = Arc::new(World::new(keyboard_only()));
    w.add("rack-1", PORT, "fake", PASSWORD);
    let file = w.dir.path().join("shot.png");
    let taker = {
        let w = w.clone();
        let file = file.to_str().unwrap().to_owned();
        std::thread::spawn(move || run(&w, &["screenshot", "rack-1", "-o", &file]))
    };
    wait_for("the fake has a console", || {
        w.rec().screens.contains_key(&PORT)
    });
    w.rec().screens[&PORT].framebuffer.resize(64, 48);
    std::thread::sleep(Duration::from_millis(1500));
    assert!(
        !taker.is_finished(),
        "a black screen was taken for a picture"
    );
    assert!(!file.exists());
    w.frame(PORT, 64, 48, [200, 40, 10], [10, 40, 200]);
    let ran = taker.join().unwrap();
    assert_eq!(ran.code(), 0, "{}", ran.err);
    let decoder = png::Decoder::new(std::io::BufReader::new(std::fs::File::open(&file).unwrap()));
    let mut reader = decoder.read_info().unwrap();
    let mut pixels = vec![0; reader.output_buffer_size().unwrap()];
    reader.next_frame(&mut pixels).unwrap();
    assert_eq!(pixels[..4], [200, 40, 10, 255]);
}

#[test]
fn a_screenshot_without_a_picture_times_out_and_still_leaves() {
    let w = World::new(keyboard_only());
    w.add("rack-1", PORT, "fake", PASSWORD);
    let file = w.dir.path().join("shot.png");
    let ran = run(
        &w,
        &[
            "screenshot",
            "rack-1",
            "-o",
            file.to_str().unwrap(),
            "--timeout",
            "1",
        ],
    );
    assert_eq!(ran.code(), cli::exit_code(ErrorKind::Timeout));
    assert!(!file.exists());
    wait_for("the fake got Leave", || {
        w.inputs(PORT).last() == Some(&Input::Leave)
    });
    assert_eq!(w.count("console-dropped"), 0);
    assert_eq!(w.audit_of(Action::Leave).len(), 1);
}

// --------------------------------------------------------------- the rails

/// Every way to ask for something disruptive without naming the machine.
#[test]
fn a_disruptive_verb_without_the_exact_confirmation_or_with_a_tag_sends_nothing() {
    let w = World::new(everything());
    let mut bmc = Bmc::new("rack-1", "127.0.0.1", "fake", "operator");
    bmc.port = Some(PORT);
    bmc.tags = vec!["lab".into()];
    w.add_bmc(bmc, PASSWORD);
    let (path, _) = iso_file(&w);
    let iso = path.to_str().unwrap();

    let verbs: [&[&str]; 4] = [
        &["power", "rack-1", "force-off"],
        &["boot-once", "rack-1", "pxe"],
        &["mount", "rack-1", iso],
        &["eject", "rack-1"],
    ];
    let mut refused = 0;
    for verb in verbs {
        let wrong: [&[&str]; 5] = [
            &[],
            &["--confirm", "rack-2"],
            &["--confirm", "RACK-1"],
            &["--confirm", "127.0.0.1"],
            &["--confirm", ""],
        ];
        for extra in wrong {
            let args: Vec<&str> = verb.iter().chain(extra).copied().collect();
            let ran = run(&w, &args);
            assert_eq!(ran.code(), cli::EXIT_USAGE, "{args:?}: {}", ran.err);
            assert!(
                ran.err.contains("--confirm") && ran.err.contains("\"rack-1\""),
                "{args:?}: {}",
                ran.err
            );
            assert_eq!(ran.out, "", "{args:?}");
            refused += 1;
        }
        // By tag: with and without a confirmation, and instead of the BMC.
        let by_tag: [Vec<&str>; 3] = [
            verb.iter().chain(&["--tag", "lab"]).copied().collect(),
            verb.iter()
                .chain(&["--tag", "lab", "--confirm", "rack-1"])
                .copied()
                .collect(),
            [verb[0], "--tag", "lab", "--confirm", "rack-1"]
                .iter()
                .chain(&verb[2..])
                .copied()
                .collect(),
        ];
        for args in by_tag {
            let ran = run(&w, &args);
            assert_eq!(ran.code(), cli::EXIT_USAGE, "{args:?}: {}", ran.err);
            assert!(ran.err.contains("--tag"), "{args:?}: {}", ran.err);
            refused += 1;
        }
    }
    assert_eq!(refused, 32);
    // Not one request, not even the recognition step, and nothing to audit.
    assert_eq!(w.calls(), Vec::<String>::new());
    assert_eq!(w.audit().len(), 0);
    assert!(w.rec().fetched.is_empty());

    // Twin: the same command with the exact name goes out.
    let ran = run(&w, &["power", "rack-1", "force-off", "--confirm", "rack-1"]);
    assert_eq!(ran.code(), 0, "{}", ran.err);
    assert_eq!(w.count("power"), 1);
}

#[test]
fn there_is_no_verb_for_bmc_restart_sessions_recording_or_bulk() {
    let w = World::new(everything());
    w.add("rack-1", PORT, "fake", PASSWORD);
    for verb in [
        "reset-bmc",
        "bmc-reset",
        "restart-bmc",
        "sessions",
        "end-session",
        "record",
        "recording",
        "bulk",
        "paste",
        "type",
        "trust",
        "repin",
    ] {
        for args in [
            vec![verb, "rack-1"],
            vec![verb, "rack-1", "--confirm", "rack-1"],
            vec![verb],
        ] {
            let ran = run(&w, &args);
            assert_eq!(ran.code(), cli::EXIT_USAGE, "{args:?}");
        }
    }
    // Power takes one action and one BMC; a second BMC is not a second target.
    let ran = run(
        &w,
        &[
            "power",
            "rack-1",
            "rack-1",
            "force-off",
            "--confirm",
            "rack-1",
        ],
    );
    assert_eq!(ran.code(), cli::EXIT_USAGE);
    assert_eq!(w.calls(), Vec::<String>::new());
    assert_eq!(w.audit().len(), 0);
}

fn two_fakes() -> World {
    let rec = Shared::default();
    let mut registry = Registry::new();
    registry.register(Fake::new("fake", everything(), &rec));
    registry.register(Fake::new("fake2", everything(), &rec));
    World::with(registry, rec)
}

fn tagged(w: &World, name: &str, port: u16, driver: &str, password: &str) -> Bmc {
    let mut bmc = Bmc::new(name, "127.0.0.1", driver, "operator");
    bmc.port = Some(port);
    bmc.tags = vec!["lab".into()];
    w.add_bmc(bmc, password)
}

fn of_driver(w: &World, id: &str) -> Vec<String> {
    let prefix = format!("{id}:");
    w.calls()
        .into_iter()
        .filter(|c| c.starts_with(&prefix) && !c.ends_with(":probe"))
        .collect()
}

#[test]
fn a_tag_selects_several_bmcs_for_reading_and_for_the_led_only() {
    let w = two_fakes();
    tagged(&w, "rack-1", PORT, "fake", PASSWORD);
    tagged(&w, "rack-2", PORT_2, "fake2", PASSWORD);
    w.add("other", 4003, "fake", PASSWORD);

    let ran = run(&w, &["info", "--tag", "lab", "--json"]);
    assert_eq!(ran.code(), 0, "{}", ran.err);
    let json: serde_json::Value = serde_json::from_str(&ran.out).unwrap();
    let names: Vec<&str> = json
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["bmc"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["rack-1", "rack-2"]);
    assert_eq!(w.count("system_info"), 2, "the untagged one is not asked");

    let ran = run(&w, &["led", "--tag", "lab", "on"]);
    assert_eq!(ran.code(), 0, "{}", ran.err);
    assert_eq!(
        of_driver(&w, "fake2")[4..],
        [
            "fake2:system_info",
            "fake2:health",
            "fake2:boot_state",
            "fake2:indicator",
            "fake2:set_indicator true",
            "fake2:indicator"
        ]
    );
    assert_eq!(w.count("set_indicator"), 2);
    assert_eq!(w.audit_of(Action::Indicator).len(), 2);

    let ran = run(&w, &["list", "--tag", "lab"]);
    assert!(ran.out.contains("rack-1") && ran.out.contains("rack-2"));
    assert!(!ran.out.contains("other"), "{}", ran.out);

    let ran = run(&w, &["info", "--tag", "nobody-has-this"]);
    assert_eq!(ran.code(), cli::EXIT_USAGE);
}

#[test]
fn a_tag_run_of_the_led_stops_at_the_first_failure() {
    let w = two_fakes();
    tagged(&w, "rack-1", PORT, "fake", PASSWORD);
    tagged(&w, "rack-2", PORT_2, "fake2", PASSWORD);
    w.rec()
        .fail
        .insert("set_indicator", ErrorKind::AccessDenied);
    let ran = run(&w, &["led", "--tag", "lab", "on"]);
    assert_eq!(ran.code(), cli::exit_code(ErrorKind::AccessDenied));
    assert_eq!(w.count("set_indicator"), 1);
    assert_eq!(of_driver(&w, "fake2"), Vec::<String>::new());
    assert!(
        ran.err.contains("rack-2"),
        "the one not run is named: {}",
        ran.err
    );

    // Twin: reading goes on after a failure.
    let w = two_fakes();
    tagged(&w, "rack-1", PORT, "fake", PASSWORD);
    tagged(&w, "rack-2", PORT_2, "fake2", PASSWORD);
    w.rec().fail.insert("system_info", ErrorKind::AccessDenied);
    let ran = run(&w, &["info", "--tag", "lab"]);
    assert_eq!(ran.code(), cli::exit_code(ErrorKind::AccessDenied));
    assert_eq!(w.count("system_info"), 2);
}

/// Two BMCs on one credential profile whose password is wrong.
fn shared_profile(password: &str) -> World {
    let w = two_fakes();
    let file = w.paths.config_file();
    let mut config = Config::load(&file).unwrap();
    config
        .upsert_profile(Profile {
            name: "lab-login".into(),
            username: "operator".into(),
            source: Source::Keychain,
        })
        .unwrap();
    config.save(&file).unwrap();
    w.secrets
        .set(
            &credentials::profile_entry("lab-login"),
            &Secret::new(password),
        )
        .unwrap();
    for (name, port, driver) in [("rack-1", PORT, "fake"), ("rack-2", PORT_2, "fake2")] {
        let mut bmc = Bmc::new(name, "127.0.0.1", driver, "");
        bmc.port = Some(port);
        bmc.tags = vec!["lab".into()];
        bmc.profile = Some("lab-login".into());
        w.add_bmc(bmc, "made-up-unused-own-pw");
    }
    w
}

#[test]
fn a_wrong_password_is_tried_once_and_the_breaker_spares_the_next_bmc() {
    let w = shared_profile(WRONG);
    let ran = run(&w, &["info", "--tag", "lab"]);
    assert_eq!(ran.code(), cli::exit_code(ErrorKind::AuthFailed));
    assert_eq!(w.rec().wrong_passwords, 1);
    assert_eq!(w.logins(), 1, "{:?}", w.calls());
    assert_eq!(of_driver(&w, "fake2"), Vec::<String>::new());
    assert!(!ran.err.contains(WRONG) && !ran.out.contains(WRONG));
    w.assert_not_on_disk(WRONG);

    // One BMC, a verb that would go on to act: one attempt, no action.
    let w = World::new(everything());
    w.add("rack-1", PORT, "fake", WRONG);
    let ran = run(&w, &["power", "rack-1", "force-off", "--confirm", "rack-1"]);
    assert_eq!(ran.code(), cli::exit_code(ErrorKind::AuthFailed));
    assert_eq!(w.rec().wrong_passwords, 1);
    assert_eq!(w.logins(), 1);
    assert_eq!(w.count("power"), 0);
    assert!(!ran.err.contains(WRONG));

    // Twin: with the right password on the profile both are read.
    let w = shared_profile(PASSWORD);
    let ran = run(&w, &["info", "--tag", "lab"]);
    assert_eq!(ran.code(), 0, "{}", ran.err);
    assert_eq!(w.count("system_info"), 2);
}

/// A TLS server on loopback with a certificate nobody has accepted.
fn tls_server(rt: &tokio::runtime::Runtime) -> (u16, String) {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert = ck.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
    let fingerprint = tofu::fingerprint(cert.as_ref());
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = rt
        .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    rt.spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let _ = acceptor.accept(tcp).await;
            });
        }
    });
    (port, fingerprint)
}

#[test]
fn an_unknown_or_changed_certificate_ends_the_command_before_any_login() {
    let w = World::new(everything());
    let (port, fingerprint) = tls_server(&w.runtime);
    let endpoint = tofu::endpoint("127.0.0.1", port);
    // Saved, but its certificate was never accepted.
    let mut bmc = Bmc::new("rack-9", "127.0.0.1", "fake", "operator");
    bmc.port = Some(port);
    let file = w.paths.config_file();
    let mut config = Config::load(&file).unwrap();
    config.upsert_without_driver(bmc.clone()).unwrap();
    config.save(&file).unwrap();
    w.secrets.set(&bmc.id, &Secret::new(PASSWORD)).unwrap();

    let commands = [
        vec!["info", "rack-9"],
        vec!["logs", "rack-9"],
        vec!["led", "rack-9", "on"],
        vec!["power", "rack-9", "force-off", "--confirm", "rack-9"],
        vec!["boot-once", "rack-9", "pxe", "--confirm", "rack-9"],
        vec!["screenshot", "rack-9", "-o", "never-written.png"],
    ];
    for args in &commands {
        let ran = run(&w, args);
        assert_eq!(
            ran.code(),
            cli::exit_code(ErrorKind::Certificate),
            "{args:?}: {}",
            ran.err
        );
        assert!(ran.err.contains(&endpoint), "{args:?}: {}", ran.err);
    }
    assert_eq!(w.logins(), 0, "{:?}", w.calls());
    assert_eq!(w.pins.get(&endpoint), None, "a command never trusts");

    // A certificate other than the accepted one. A driver notices that
    // inside TLS and reports it (the fake is told to); the command then
    // ends the same way and still accepts nothing.
    let other = tofu::fingerprint(b"another certificate");
    w.pins.trust(&endpoint, &other).unwrap();
    for method in ["system_info", "event_log", "open_console"] {
        w.rec().fail.insert(method, ErrorKind::Certificate);
    }
    for args in &commands {
        let ran = run(&w, args);
        assert_eq!(
            ran.code(),
            cli::exit_code(ErrorKind::Certificate),
            "{args:?}: {}",
            ran.err
        );
    }
    assert_eq!(w.count("power") + w.count("set_boot_once"), 0);
    assert_eq!(w.count("set_indicator"), 0);
    assert_eq!(w.pins.get(&endpoint), Some(other));
    w.rec().fail.clear();

    // Twin: once this certificate is the accepted one, the request goes out.
    w.pins.trust(&endpoint, &fingerprint).unwrap();
    let before = w.count("system_info");
    let ran = run(&w, &["info", "rack-9"]);
    assert_eq!(ran.code(), 0, "{}", ran.err);
    assert_eq!(w.count("system_info"), before + 1);
}

// -------------------------------------------------------------- exit codes

#[test]
fn every_kind_of_failure_has_its_own_exit_code() {
    let mut seen = HashMap::new();
    for kind in ErrorKind::ALL {
        let code = cli::exit_code(kind);
        assert!((10..=125).contains(&code), "{kind:?}: {code}");
        assert_eq!(seen.insert(code, kind), None, "{kind:?} shares {code}");
        // A driver that reports a certificate problem makes the window's
        // path look at the certificate itself; that case has its own test
        // with a TLS server (above).
        if kind == ErrorKind::Certificate {
            continue;
        }

        // A read that fails this way.
        let w = manage_world();
        w.add("rack-1", PORT, "fake", PASSWORD);
        w.rec().fail.insert("system_info", kind);
        let ran = run(&w, &["info", "rack-1"]);
        assert_eq!(ran.code(), code, "info, {kind:?}: {}", ran.err);
        let json = run(&w, &["info", "rack-1", "--json"]);
        assert_eq!(json.code(), code, "info --json, {kind:?}");
        let value: serde_json::Value = serde_json::from_str(&json.out).unwrap();
        assert_eq!(value[0]["ok"], false);
        assert_eq!(value[0]["errors"][0]["kind"], kind.name());

        // An action that fails this way.
        let w = manage_world();
        w.add("rack-1", PORT, "fake", PASSWORD);
        w.rec().fail.insert("power", kind);
        let ran = run(&w, &["power", "rack-1", "force-off", "--confirm", "rack-1"]);
        assert_eq!(ran.code(), code, "power, {kind:?}: {}", ran.err);
        assert_eq!(w.count("power"), 1);
        let audit = w.audit_of(Action::Power);
        assert_eq!(audit.len(), 1);
        assert!(!audit[0].is_ok());
    }
    assert_eq!(seen.len(), ErrorKind::ALL.len());
    // Taken by "fine", "interrupted" and "wrong command line".
    for taken in [cli::EXIT_OK, cli::EXIT_INTERRUPTED, cli::EXIT_USAGE] {
        assert!(!seen.contains_key(&taken));
    }
}

// ------------------------------------------------------------ list, export

#[test]
fn list_and_export_read_the_list_and_contact_nothing() {
    let w = World::new(everything());
    tagged(&w, "rack-1", PORT, "fake", PASSWORD);
    w.add("rack-2", PORT_2, "fake", PASSWORD);

    let ran = run(&w, &["list", "--json"]);
    assert_eq!(ran.code(), 0);
    let json: serde_json::Value = serde_json::from_str(&ran.out).unwrap();
    assert_eq!(json.as_array().unwrap().len(), 2);
    assert_eq!(json[0]["name"], "rack-1");
    assert_eq!(json[0]["tags"], serde_json::json!(["lab"]));
    assert_eq!(json[1]["port"], PORT_2);

    let table = run(&w, &["list"]);
    let lines: Vec<&str> = table.out.lines().collect();
    assert_eq!(lines.len(), 3, "{}", table.out);
    assert!(lines[1].starts_with("rack-1") && lines[1].ends_with("lab"));

    let file = w.dir.path().join("out.csv");
    let ran = run(&w, &["export", "--output", file.to_str().unwrap()]);
    assert_eq!(ran.code(), 0, "{}", ran.err);
    let csv = std::fs::read_to_string(&file).unwrap();
    assert!(csv.contains("rack-1") && csv.contains("rack-2"), "{csv}");
    let ran = run(&w, &["export", "--format", "json", "--tag", "lab"]);
    assert!(ran.out.contains("rack-1") && !ran.out.contains("rack-2"));

    let exports = w.audit_of(Action::Export);
    assert_eq!(exports.len(), 2);
    assert_eq!(
        exports[1].params.get("count").and_then(|v| v.as_u64()),
        Some(1)
    );
    assert_eq!(w.calls(), Vec::<String>::new());
    for text in [&ran.out, &csv, &table.out] {
        assert!(!text.contains(PASSWORD));
    }
}

#[test]
fn open_asks_for_the_window_and_names_the_bmc_by_id() {
    let w = World::new(keyboard_only());
    let bmc = w.add("rack-1", PORT, "fake", PASSWORD);
    let ran = run(&w, &["open", "rack-1"]);
    assert_eq!(
        ran.exit,
        Exit::Gui(Start {
            connect: Some(bmc.id.clone()),
            link: None
        })
    );
    assert_eq!(run(&w, &["open", "nobody"]).code(), cli::EXIT_USAGE);
    assert_eq!(w.calls(), Vec::<String>::new());

    // The window then opens that console, as "Connect" does.
    let mut h = w.ui();
    h.state_mut().connect_on_start(&bmc.id);
    until(&mut h, "the fake has a console", |_| {
        w.rec().screens.contains_key(&PORT)
    });
    assert_eq!(w.count("open_console"), 1);
}

// --------------------------------------------------------------- deep links

#[test]
fn a_link_asks_and_does_nothing_before_the_answer() {
    let w = World::new(everything());
    let bmc = w.add("rack-1", PORT, "fake", PASSWORD);

    // The command line turns a link into "the window, asking": no file, no
    // request.
    let (_, command) = cli::parse(&["bmcview://open/rack-1".to_owned()]).unwrap();
    assert_eq!(command, Command::Link("bmcview://open/rack-1".into()));
    let ran = run(&w, &["bmcview://open/rack-1"]);
    assert_eq!(
        ran.exit,
        Exit::Gui(Start {
            connect: None,
            link: Some("bmcview://open/rack-1".into())
        })
    );

    for selector in ["rack-1", bmc.id.as_str()] {
        let before = w.calls().len();
        let mut h = w.ui();
        h.state_mut()
            .deep_link(&format!("bmcview://open/{selector}"));
        see(&mut h, "Connect?");
        assert_eq!(h.state().link_question(), Some(bmc.id.as_str()));
        assert!(shows(&h, "rack-1"));
        // Time passes with the question open.
        settle(&mut h);
        assert_eq!(w.calls().len(), before, "{:?}", w.calls());
        assert_eq!(w.audit().len(), 0);
        press(&mut h, "Cancel");
        settle(&mut h);
        assert!(!shows(&h, "Connect?"));
        assert_eq!(w.calls().len(), before, "declined: {:?}", w.calls());
        assert_eq!(w.audit().len(), 0);
    }

    // Twin: the answer "Connect" is what connects, once.
    let mut h = w.ui();
    h.state_mut().deep_link("bmcview://open/rack-1");
    see(&mut h, "Connect?");
    h.get_by_role_and_label(Role::Button, "Connect").click();
    until(&mut h, "the fake has a console", |_| {
        w.rec().screens.contains_key(&PORT)
    });
    settle(&mut h);
    assert_eq!(w.count("open_console"), 1);
    assert_eq!(w.calls(), ["fake:probe", "fake:open_console variant=-"]);
}

#[test]
fn a_link_with_any_other_verb_or_an_unknown_bmc_is_rejected_without_a_request() {
    let w = World::new(everything());
    w.add("rack-1", PORT, "fake", PASSWORD);
    let links = [
        "bmcview://power/rack-1",
        "bmcview://power/rack-1/force-off",
        "bmcview://mount/rack-1",
        "bmcview://eject/rack-1",
        "bmcview://boot-once/rack-1",
        "bmcview://led/rack-1",
        "bmcview://screenshot/rack-1",
        "bmcview://record/rack-1",
        "bmcview://reset/rack-1",
        "bmcview://connect/rack-1",
        "bmcview://open/rack-1/power",
        "bmcview://open/rack-1?confirm=rack-1",
        "bmcview://open/rack-1?action=power",
        "bmcview://open/rack-1#power",
        "bmcview://open/",
        "bmcview://open",
        "bmcview://",
        "bmcview://open/nobody-has-this-name",
        "bmcview:open/rack-1",
        "https://open/rack-1",
    ];
    for link in links {
        let mut h = w.ui();
        h.state_mut().deep_link(link);
        settle(&mut h);
        assert_eq!(h.state().link_question(), None, "{link}");
        assert!(!shows(&h, "Connect?"), "{link}");
        assert!(
            !has_button(&h, "Connect"),
            "{link}: nothing to click that connects"
        );
    }
    assert_eq!(w.calls(), Vec::<String>::new());
    assert_eq!(w.audit().len(), 0);
}

// --------------------------------------------------------- the command line

fn parsed(args: &[&str]) -> Result<(cli::Globals, Command), String> {
    let args: Vec<String> = args.iter().map(|a| (*a).to_owned()).collect();
    cli::parse(&args)
}

#[test]
fn the_command_line_is_read_strictly() {
    use cli::Target as T;
    let ok = |args: &[&str]| parsed(args).unwrap().1;
    assert_eq!(ok(&[]), Command::Gui);
    assert_eq!(ok(&["--software"]), Command::Gui);
    assert_eq!(ok(&["--help"]), Command::Help);
    assert_eq!(ok(&["power", "--help"]), Command::Help);
    assert_eq!(ok(&["-V"]), Command::Version);
    assert_eq!(
        ok(&["info", "rack-1", "--json"]),
        Command::Info {
            target: T::One("rack-1".into()),
            json: true
        }
    );
    assert_eq!(
        ok(&["led", "--tag=lab", "off"]),
        Command::Led {
            target: T::Tag("lab".into()),
            on: false
        }
    );
    assert_eq!(
        ok(&["power", "--confirm", "rack 1", "rack 1", "cycle"]),
        Command::Power {
            bmc: "rack 1".into(),
            action: PowerAction::PowerCycle,
            confirm: Some("rack 1".into())
        }
    );
    // A name that looks like an option goes behind "--".
    assert_eq!(
        ok(&["eject", "--confirm=-odd", "--", "-odd"]),
        Command::Eject {
            bmc: "-odd".into(),
            confirm: Some("-odd".into())
        }
    );

    for wrong in [
        vec!["info"],
        vec!["info", "a", "b"],
        vec!["info", "a", "--tag", "lab"],
        vec!["info", "a", "--confirm", "a"],
        vec!["led", "a", "blink"],
        vec!["power", "a", "explode", "--confirm", "a"],
        vec!["power", "a", "on", "--confirm"],
        vec!["power", "a", "on", "--confirm", "a", "--confirm", "a"],
        vec!["power", "a", "on", "--yes"],
        vec!["power", "a", "on", "--force"],
        vec!["power", "a", "on", "-y"],
        vec!["boot-once", "a", "floppy", "--confirm", "a"],
        vec![
            "mount",
            "a",
            "x.iso",
            "--bind",
            "not-an-address",
            "--confirm",
            "a",
        ],
        vec!["screenshot", "a"],
        vec!["screenshot", "--tag", "lab", "-o", "x.png"],
        vec!["open", "--tag", "lab"],
        vec!["logs", "a", "--pages", "0"],
        vec!["export", "--format", "xml"],
        vec!["list", "--json=yes"],
        vec!["--config-dir", "a", "--data-dir", "b", "list"],
        vec!["bmcview://open/a", "--software"],
        vec!["bmcview://open/a", "power"],
        vec!["power", "bmcview://open/a"],
    ] {
        assert!(parsed(&wrong).is_err(), "{wrong:?} was accepted");
    }
    // No password can be given on a command line at all.
    for option in [
        "--password",
        "--pass",
        "-p",
        "--user",
        "--trust",
        "--insecure",
    ] {
        assert!(parsed(&["info", "a", option, "x"]).is_err(), "{option}");
    }
}

#[test]
fn help_names_every_verb_and_needs_no_file() {
    let (_, command) = parsed(&["help"]).unwrap();
    let mut out = Vec::new();
    let mut err = Vec::new();
    let exit = cli::without_files(&command, &mut out, &mut err);
    assert_eq!(exit, Some(Exit::Code(0)));
    let help = String::from_utf8(out.clone()).unwrap();
    for verb in [
        "list",
        "info",
        "open",
        "screenshot",
        "mount",
        "eject",
        "logs",
        "export",
        "power",
        "boot-once",
        "led",
        "--confirm",
        "--tag",
        "--json",
        "--config-dir",
        "BMCVIEW_CONFIG_DIR",
        "--software",
    ] {
        assert!(help.contains(verb), "{verb} is not in the help");
    }
    let (_, list) = parsed(&["list"]).unwrap();
    assert_eq!(cli::without_files(&list, &mut out, &mut err), None);
}

// ------------------------------------------------------ where files are kept

#[test]
fn config_dir_wins_over_the_variable_and_keeps_everything_in_one_place() {
    use std::ffi::OsStr;
    let globals = |args: &[&str]| parsed(args).unwrap().0;
    let dir = Path::new("some").join("where");
    let dir_text = dir.to_str().unwrap();

    let flag = cli::paths(
        &globals(&["--config-dir", dir_text]),
        Some(OsStr::new("from-the-variable")),
    )
    .unwrap();
    assert_eq!(flag.config_dir, dir);
    assert_eq!(flag.cache_dir, dir.join("cache"));
    for file in [
        flag.config_file(),
        flag.known_hosts_file(),
        flag.audit_file(),
        flag.log_file(),
        flag.thumbnail_dir(),
        flag.inventory_dir(),
    ] {
        assert!(file.starts_with(&dir), "{}", file.display());
    }

    let variable = cli::paths(&globals(&[]), Some(OsStr::new(dir_text))).unwrap();
    assert_eq!(variable.config_dir, flag.config_dir);
    assert_eq!(variable.cache_dir, flag.cache_dir);

    // The older switch keeps its layout, so that its users find their files.
    let old = cli::paths(
        &globals(&["--data-dir", dir_text]),
        Some(OsStr::new("from-the-variable")),
    )
    .unwrap();
    assert_eq!(old.config_dir, Paths::under(&dir).config_dir);
    assert_eq!(old.cache_dir, Paths::under(&dir).cache_dir);

    // An empty variable is no variable.
    let platform = cli::paths(&globals(&[]), Some(OsStr::new("")));
    assert_eq!(
        platform.map(|p| p.config_dir),
        Paths::platform().map(|p| p.config_dir)
    );
}

/// Every file below `root`, relative to it.
fn listing(root: &Path) -> Vec<String> {
    let mut files = Vec::new();
    if root.is_dir() {
        all_files(root, &mut files);
    }
    let mut names: Vec<String> = files
        .into_iter()
        .map(|(path, bytes)| {
            let name = path.strip_prefix(root).unwrap().to_string_lossy();
            format!("{} ({} bytes)", name.replace('\\', "/"), bytes.len())
        })
        .collect();
    names.sort();
    names
}

/// The real program, with every place it could fall back to pointed at
/// `home`. On Windows the platform's folders do not follow the environment,
/// so the real ones are compared before and after instead.
fn program(home: &Path) -> std::process::Command {
    // The release workflow points this at the binary it is about to publish.
    let exe = std::env::var_os("BMCVIEW_TEST_BINARY")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_bmcview").into());
    let mut command = std::process::Command::new(exe);
    command
        .env_remove("BMCVIEW_CONFIG_DIR")
        .env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join("xdg-config"))
        .env("XDG_CACHE_HOME", home.join("xdg-cache"))
        .env("XDG_DATA_HOME", home.join("xdg-data"))
        .env("XDG_STATE_HOME", home.join("xdg-state"))
        .current_dir(home);
    command
}

fn platform_listing() -> Vec<String> {
    let Some(paths) = Paths::platform() else {
        return Vec::new();
    };
    let mut all = listing(&paths.config_dir);
    all.extend(listing(&paths.cache_dir));
    all
}

fn one_saved_bmc(file: &Path, name: &str) {
    let mut config = Config::default();
    let mut bmc = Bmc::new(name, "127.0.0.1", "", "operator");
    bmc.port = Some(PORT);
    config.upsert_without_driver(bmc).unwrap();
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    config.save(file).unwrap();
}

#[test]
fn with_a_config_dir_the_program_writes_nowhere_else() {
    let sandbox = tempfile::tempdir().unwrap();
    let home = sandbox.path().join("home");
    let by_flag = sandbox.path().join("by-flag");
    let by_variable = sandbox.path().join("by-variable");
    let by_data_dir = sandbox.path().join("by-data-dir");
    std::fs::create_dir_all(&home).unwrap();
    one_saved_bmc(&by_flag.join("config.toml"), "from-the-flag");
    one_saved_bmc(&by_variable.join("config.toml"), "from-the-variable");
    one_saved_bmc(
        &by_data_dir.join("config").join("config.toml"),
        "from-the-data-dir",
    );
    let real_before = platform_listing();

    let names = |output: &std::process::Output| -> Vec<String> {
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        json.as_array()
            .unwrap()
            .iter()
            .map(|b| b["name"].as_str().unwrap().to_owned())
            .collect()
    };

    // The flag; the variable points elsewhere and loses.
    let exported = by_flag.join("exported.csv");
    for args in [
        vec!["list", "--json"],
        vec!["export", "--output", exported.to_str().unwrap()],
    ] {
        let output = program(&home)
            .arg("--config-dir")
            .arg(&by_flag)
            .args(&args)
            .env("BMCVIEW_CONFIG_DIR", &by_variable)
            .output()
            .unwrap();
        assert!(output.status.success());
        if args[0] == "list" {
            assert_eq!(names(&output), ["from-the-flag"]);
        }
    }
    // A verb that fails still stays inside.
    let output = program(&home)
        .arg("--config-dir")
        .arg(&by_flag)
        .args(["info", "nobody-has-this-name"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(cli::EXIT_USAGE));
    let flag_files = listing(&by_flag);
    assert!(
        flag_files.iter().any(|f| f.starts_with("audit.jsonl ")),
        "the export is audited inside the directory: {flag_files:?}"
    );
    assert!(
        flag_files
            .iter()
            .any(|f| f.starts_with("cache/bmcview.log "))
    );
    assert_eq!(
        listing(&by_variable),
        ["config.toml"].map(|f| format!(
            "{f} ({} bytes)",
            std::fs::metadata(by_variable.join(f)).unwrap().len()
        )),
        "the losing directory was written to"
    );

    // The variable alone.
    let output = program(&home)
        .args(["list", "--json"])
        .env("BMCVIEW_CONFIG_DIR", &by_variable)
        .output()
        .unwrap();
    assert_eq!(names(&output), ["from-the-variable"]);
    assert!(by_variable.join("cache").join("bmcview.log").exists());

    // The older switch, with its own layout.
    let output = program(&home)
        .arg("--data-dir")
        .arg(&by_data_dir)
        .args(["list", "--json"])
        .output()
        .unwrap();
    assert_eq!(names(&output), ["from-the-data-dir"]);
    assert!(by_data_dir.join("cache").join("bmcview.log").exists());

    // Nothing was written anywhere else.
    assert_eq!(listing(&home), Vec::<String>::new());
    assert_eq!(platform_listing(), real_before);
    let mut top: Vec<String> = std::fs::read_dir(sandbox.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    top.sort();
    assert_eq!(top, ["by-data-dir", "by-flag", "by-variable", "home"]);

    // Twin (where the platform's folders follow the environment): without
    // the switch the same command does write below the home directory, so
    // the empty listing above is not empty by accident.
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let output = program(&home).args(["list", "--json"]).output().unwrap();
        assert_eq!(names(&output), Vec::<String>::new());
        assert_ne!(listing(&home), Vec::<String>::new());
    }
}

#[test]
fn the_program_reports_usage_errors_and_help_by_exit_code() {
    let sandbox = tempfile::tempdir().unwrap();
    let home = sandbox.path().join("home");
    std::fs::create_dir_all(&home).unwrap();
    let run = |args: &[&str]| program(&home).args(args).output().unwrap();

    let help = run(&["--help"]);
    assert_eq!(help.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&help.stdout).contains("boot-once"));
    let version = run(&["--version"]);
    assert!(String::from_utf8_lossy(&version.stdout).contains(env!("CARGO_PKG_VERSION")));
    for wrong in [
        vec!["no-such-verb"],
        vec!["power", "x", "force-off", "--tag", "lab"],
        vec!["bmcview://open/x", "--software"],
    ] {
        let output = run(&wrong);
        assert_eq!(output.status.code(), Some(cli::EXIT_USAGE), "{wrong:?}");
        assert_eq!(output.stdout, b"", "{wrong:?}");
        assert_ne!(output.stderr, b"", "{wrong:?}");
    }
    // None of these needed a file, and none was created.
    assert_eq!(listing(&home), Vec::<String>::new());
}
