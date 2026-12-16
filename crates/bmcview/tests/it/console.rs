//! The console window's extras: view-only, screenshots, layouts and pace,
//! macros, typed secrets, the copied password, recordings, text from the
//! screen, reconnecting, the idle countdown and the wall.
//!
//! The driver is a fake that records every call and every input with the
//! time it arrived; the clipboard is one that records what it was given.
//! The tests assert on those records, on files on disk and on decoded
//! pictures. Nothing leaves this machine.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bmcview::{Deps, MainUi};
use bmcview_core::audit::{Action, AuditLog, Entry, Filter};
use bmcview_core::clipboard::Clipboard;
use bmcview_core::config::{Bmc, Config};
use bmcview_core::consoleprefs::{ConsolePrefs, Geometry, GeometryStore, UserMacro, typed_entry};
use bmcview_core::guard::ManualClock;
use bmcview_core::paths::Paths;
use bmcview_core::record::{Player, Recording};
use bmcview_core::secrets::{MemoryStore, Secret, SecretStore};
use bmcview_core::tofu::{self, PinStore};
use bmcview_driver_api::{
    Access, Capabilities, Console, ConsoleBackend, Credentials, Descriptor, Driver, EndReason,
    Error, ErrorKind, Event, Framebuffer, Input, Macro, MacroStep, Registry, Target, async_trait,
};
use bmcview_kit::textscreen;
use eframe::egui::accesskit::Role;
use eframe::egui::{self, Key, Modifiers};
use egui_kittest::Harness;
use egui_kittest::kittest::{NodeT, Queryable};
use tokio::sync::mpsc;

/// Made-up strings; no BMC has these.
const PASSWORD: &str = "made-up-RIGHT-pw-7731";
/// A secret to type: z q 7 M a r k ! x on a US keyboard.
const SECRET: &str = "zq7Mark!x";

const PORT: u16 = 4001;

// ---------------------------------------------------------------- the fake

struct Screen {
    framebuffer: Framebuffer,
    end: mpsc::UnboundedSender<EndReason>,
    say: mpsc::UnboundedSender<Event>,
}

#[derive(Default)]
struct Rec {
    /// Every call, in order: `"<method> port=<port>"`.
    calls: Vec<String>,
    /// Every input a console received, by BMC port, with its arrival time.
    inputs: HashMap<u16, Vec<(Instant, Input)>>,
    screens: HashMap<u16, Screen>,
    /// What `open_console` answers instead of a console.
    fail_open: Option<ErrorKind>,
    /// What a console emits right after it opened.
    opening: Vec<Event>,
    /// What the driver offers as macros of its family.
    macros: Vec<Macro>,
    /// The console takes key presses without saying it wrote them to the
    /// BMC: a driver that left them out.
    keys_unconfirmed: bool,
}

type Shared = Arc<Mutex<Rec>>;

struct Fake {
    descriptor: Descriptor,
    rec: Shared,
}

#[async_trait]
impl Driver for Fake {
    fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }

    fn macros(&self) -> Vec<Macro> {
        self.rec.lock().unwrap().macros.clone()
    }

    async fn open_console(
        &self,
        target: &Target,
        creds: &Credentials,
        _variant: Option<&str>,
    ) -> Result<Console, Error> {
        let port = target.port;
        {
            let mut rec = self.rec.lock().unwrap();
            rec.calls.push(format!("open_console port={port}"));
            if creds.password() != PASSWORD {
                return Err(Error::new(
                    ErrorKind::AuthFailed,
                    "the fake refused the login",
                ));
            }
            if let Some(kind) = rec.fail_open {
                return Err(Error::new(kind, "made-up detail from the fake"));
            }
        }
        let rec = self.rec.clone();
        Ok(ConsoleBackend::spawn(move |mut backend| async move {
            let (end_tx, mut end_rx) = mpsc::unbounded_channel();
            let (say_tx, mut say_rx) = mpsc::unbounded_channel();
            {
                let mut r = rec.lock().unwrap();
                for event in r.opening.clone() {
                    backend.emit(event);
                }
                r.inputs.entry(port).or_default();
                r.screens.insert(
                    port,
                    Screen {
                        framebuffer: backend.framebuffer.clone(),
                        end: end_tx,
                        say: say_tx,
                    },
                );
            }
            loop {
                tokio::select! {
                    input = backend.input.recv() => match input {
                        Some(input) => {
                            let leave = input == Input::Leave;
                            let pressed = match &input {
                                Input::Key { usage, down: true } => Some(*usage),
                                _ => None,
                            };
                            let confirm = {
                                let mut r = rec.lock().unwrap();
                                r.inputs
                                    .entry(port)
                                    .or_default()
                                    .push((Instant::now(), input));
                                !r.keys_unconfirmed
                            };
                            if let Some(usage) = pressed.filter(|_| confirm) {
                                backend.emit(Event::KeySent { usage });
                            }
                            if leave {
                                break EndReason::Left;
                            }
                        }
                        None => {
                            rec.lock().unwrap().calls.push(format!("console-dropped port={port}"));
                            break EndReason::ClosedByBmc;
                        }
                    },
                    Some(reason) = end_rx.recv() => break reason,
                    Some(event) = say_rx.recv() => backend.emit(event),
                }
            }
        }))
    }
}

/// What the application did with the clipboard.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ClipCall {
    Text {
        text: String,
        sensitive: bool,
    },
    Image {
        width: u32,
        height: u32,
        rgba: Vec<u8>,
    },
    Clear,
}

#[derive(Default)]
struct Clip {
    text: Mutex<Option<String>>,
    calls: Mutex<Vec<ClipCall>>,
}

impl Clip {
    fn calls(&self) -> Vec<ClipCall> {
        self.calls.lock().unwrap().clone()
    }

    fn clears(&self) -> usize {
        self.calls()
            .iter()
            .filter(|c| **c == ClipCall::Clear)
            .count()
    }

    fn text(&self) -> Option<String> {
        self.text.lock().unwrap().clone()
    }

    /// The user copies something else, in another program.
    fn user_copies(&self, text: &str) {
        *self.text.lock().unwrap() = Some(text.to_owned());
    }
}

impl Clipboard for Clip {
    fn set_text(&self, text: &str, sensitive: bool) -> Result<(), String> {
        *self.text.lock().unwrap() = Some(text.to_owned());
        self.calls.lock().unwrap().push(ClipCall::Text {
            text: text.to_owned(),
            sensitive,
        });
        Ok(())
    }

    fn get_text(&self) -> Option<String> {
        self.text()
    }

    fn set_image(&self, width: u32, height: u32, rgba: &[u8]) -> Result<(), String> {
        *self.text.lock().unwrap() = None;
        self.calls.lock().unwrap().push(ClipCall::Image {
            width,
            height,
            rgba: rgba.to_vec(),
        });
        Ok(())
    }

    fn clear(&self) -> Result<(), String> {
        *self.text.lock().unwrap() = None;
        self.calls.lock().unwrap().push(ClipCall::Clear);
        Ok(())
    }
}

// --------------------------------------------------------------- the world

fn keyboard_only() -> Capabilities {
    let mut c = Capabilities::NONE;
    c.console = true;
    c.keyboard = true;
    c
}

fn keyboard_and_mouse() -> Capabilities {
    let mut c = keyboard_only();
    c.mouse = true;
    c
}

type Ui = Harness<'static, MainUi>;

struct World {
    dir: tempfile::TempDir,
    paths: Paths,
    secrets: Arc<MemoryStore>,
    pins: Arc<PinStore>,
    registry: Registry,
    rec: Shared,
    clock: Arc<ManualClock>,
    clip: Arc<Clip>,
    runtime: tokio::runtime::Runtime,
}

impl World {
    fn new(capabilities: Capabilities) -> Self {
        let rec = Shared::default();
        let mut registry = Registry::new();
        registry.register(Arc::new(Fake {
            descriptor: Descriptor {
                id: "fake",
                name: "Fake",
                badge: "FK",
                icon: None,
                default_port: 443,
                variants: &[],
                capabilities,
            },
            rec: rec.clone(),
        }));
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::under(dir.path());
        let pins = Arc::new(PinStore::load(&paths.known_hosts_file()).unwrap());
        Self {
            paths,
            secrets: Arc::new(MemoryStore::new()),
            pins,
            registry,
            rec,
            clock: Arc::new(ManualClock::new()),
            clip: Arc::new(Clip::default()),
            runtime: tokio::runtime::Runtime::new().unwrap(),
            dir,
        }
    }

    fn add(&self, name: &str, port: u16) -> Bmc {
        let mut bmc = Bmc::new(name, "127.0.0.1", "fake", "operator");
        bmc.port = Some(port);
        self.add_bmc(bmc)
    }

    fn add_bmc(&self, bmc: Bmc) -> Bmc {
        let port = bmc.port.unwrap();
        self.edit_config(|config| config.upsert_without_driver(bmc.clone()).unwrap());
        self.secrets.set(&bmc.id, &Secret::new(PASSWORD)).unwrap();
        self.pins
            .trust(
                &tofu::endpoint("127.0.0.1", port),
                &tofu::fingerprint(b"a made-up certificate"),
            )
            .unwrap();
        bmc
    }

    fn edit_config(&self, edit: impl FnOnce(&mut Config)) {
        let file = self.paths.config_file();
        let mut config = Config::load(&file).unwrap();
        edit(&mut config);
        config.save(&file).unwrap();
    }

    /// The console settings as they are on disk before the window starts.
    fn prefs(&self, edit: impl FnOnce(&mut ConsolePrefs)) {
        self.edit_config(|config| edit(&mut config.console));
    }

    fn config_on_disk(&self) -> Config {
        Config::load(&self.paths.config_file()).unwrap()
    }

    /// A folder of the user's own, outside the application's directories.
    fn folder(&self, name: &str) -> PathBuf {
        let path = self.dir.path().join(name);
        std::fs::create_dir_all(&path).unwrap();
        path
    }

    fn ui(&self) -> Ui {
        let deps = Deps {
            paths: self.paths.clone(),
            secrets: self.secrets.clone(),
            pins: self.pins.clone(),
            registry: self.registry.clone(),
            runtime: self.runtime.handle().clone(),
        };
        let mut ui = MainUi::with_clock(deps, self.clock.clone());
        ui.set_clipboard(self.clip.clone());
        Harness::builder()
            .with_size([1500.0, 1100.0])
            .build_ui_state(|ui, state: &mut MainUi| state.show(ui), ui)
    }

    fn rec(&self) -> std::sync::MutexGuard<'_, Rec> {
        self.rec.lock().unwrap()
    }

    /// How many times a console was asked for (= logins on a real BMC).
    fn opens(&self) -> usize {
        self.rec()
            .calls
            .iter()
            .filter(|c| c.starts_with("open_console "))
            .count()
    }

    fn inputs(&self, port: u16) -> Vec<Input> {
        self.timed(port).into_iter().map(|(_, i)| i).collect()
    }

    fn timed(&self, port: u16) -> Vec<(Instant, Input)> {
        self.rec().inputs.get(&port).cloned().unwrap_or_default()
    }

    /// Keys and pointer events only: what view-only must keep at zero.
    fn keys_and_pointer(&self, port: u16) -> Vec<Input> {
        self.inputs(port)
            .into_iter()
            .filter(|i| matches!(i, Input::Key { .. } | Input::Pointer { .. }))
            .collect()
    }

    fn end(&self, port: u16, reason: EndReason) {
        self.rec().screens[&port].end.send(reason).unwrap();
    }

    /// The console reports this, as a driver would.
    fn says(&self, port: u16, event: Event) {
        self.rec().screens[&port].say.send(event).unwrap();
    }

    fn drop_connection(&self, port: u16) {
        self.end(
            port,
            EndReason::Failed(Error::new(ErrorKind::Disconnected, "the fake let go")),
        );
    }

    fn picture(&self, port: u16, width: u32, height: u32, rgba: &[u8]) {
        self.rec().screens[&port]
            .framebuffer
            .put_frame(width, height, rgba);
    }

    /// A picture in which no two neighbouring pixels are alike, so that a
    /// shifted, scaled or cropped copy cannot pass for it.
    fn pattern(&self, port: u16, width: u32, height: u32, seed: u32) -> Vec<u8> {
        let mut rgba = Vec::with_capacity((width * height * 4) as usize);
        for y in 0..height {
            for x in 0..width {
                let n = x * 31 + y * 57 + seed * 101;
                rgba.extend_from_slice(&[n as u8, (n >> 3) as u8, (x ^ y ^ seed) as u8, 255]);
            }
        }
        self.picture(port, width, height, &rgba);
        rgba
    }

    /// What the fake's framebuffer holds: the reference for every picture
    /// the application saves.
    fn snapshot(&self, port: u16) -> (u32, u32, Vec<u8>) {
        self.rec().screens[&port].framebuffer.snapshot()
    }

    fn audit_of(&self, action: Action) -> Vec<Entry> {
        let read = AuditLog::new(&self.paths.audit_file())
            .read(&Filter::default())
            .unwrap();
        assert_eq!(read.unreadable_lines, Vec::<usize>::new());
        read.entries
            .into_iter()
            .filter(|e| e.action == action)
            .collect()
    }

    fn files(&self) -> Vec<(PathBuf, Vec<u8>)> {
        let mut files = Vec::new();
        all_files(self.dir.path(), &mut files);
        files
    }

    fn files_ending(&self, extension: &str) -> Vec<PathBuf> {
        self.files()
            .into_iter()
            .map(|(path, _)| path)
            .filter(|p| p.extension().is_some_and(|e| e == extension))
            .collect()
    }

    /// No file under the test's directory contains `needle`, and neither
    /// does the program log.
    fn assert_not_on_disk(&self, needle: &str) {
        let mut files = self.files();
        assert!(!files.is_empty(), "nothing was written at all");
        files.push(crate::program_log_file());
        for (path, bytes) in files {
            assert!(
                !bytes.windows(needle.len()).any(|w| w == needle.as_bytes()),
                "{} contains {needle:?}",
                path.display()
            );
        }
    }
}

fn all_files(root: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
    for entry in std::fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            all_files(&path, out);
        } else {
            out.push((path.clone(), std::fs::read(&path).unwrap()));
        }
    }
}

fn decode_png(path: &Path) -> (u32, u32, Vec<u8>) {
    let decoder = png::Decoder::new(std::io::BufReader::new(std::fs::File::open(path).unwrap()));
    let mut reader = decoder.read_info().unwrap();
    let mut pixels = vec![0; reader.output_buffer_size().unwrap()];
    let info = reader.next_frame(&mut pixels).unwrap();
    assert_eq!(info.color_type, png::ColorType::Rgba);
    assert_eq!(info.bit_depth, png::BitDepth::Eight);
    pixels.truncate(info.buffer_size());
    (info.width, info.height, pixels)
}

// -------------------------------------------------------- driving the window

fn pump(h: &mut Ui, frames: usize) {
    for _ in 0..frames {
        h.step();
        std::thread::sleep(Duration::from_millis(8));
    }
}

fn until(h: &mut Ui, what: &str, done: impl Fn(&Ui) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        h.step();
        if done(h) {
            pump(h, 4);
            return;
        }
        if Instant::now() >= deadline {
            panic!("never happened: {what}\non screen: {:?}", texts(h));
        }
        std::thread::sleep(Duration::from_millis(8));
    }
}

/// Every text a label shows.
fn texts(h: &Ui) -> Vec<String> {
    h.query_all_by_role(Role::Label)
        .filter_map(|n| n.accesskit_node().value())
        .collect()
}

fn shows(h: &Ui, text: &str) -> bool {
    h.query_all_by_label_contains(text).next().is_some()
}

fn has_button(h: &Ui, label: &str) -> bool {
    h.query_all_by_role_and_label(Role::Button, label)
        .next()
        .is_some()
}

fn see(h: &mut Ui, text: &str) {
    until(h, &format!("{text:?} on screen"), |h| shows(h, text));
}

fn press(h: &mut Ui, label: &str) {
    h.get_by_role_and_label(Role::Button, label).click();
    pump(h, 4);
}

/// Real time passes and the window keeps drawing; used before asserting
/// that something did NOT happen.
fn settle(h: &mut Ui) {
    pump(h, 30);
}

fn open_console(h: &mut Ui, w: &World, port: u16) {
    press(h, "…");
    press(h, "Open console window");
    until(h, "the fake has a console", |_| {
        w.rec().screens.contains_key(&port)
    });
}

/// Connects and shows a picture.
fn console_with_picture(h: &mut Ui, w: &World, port: u16) {
    open_console(h, w, port);
    w.pattern(port, 64, 48, 1);
    see(h, "Console picture");
}

/// Connects, shows a picture and gives the picture the keyboard.
fn console_with_focus(h: &mut Ui, w: &World, port: u16) {
    console_with_picture(h, w, port);
    focus_picture(h);
}

fn focus_picture(h: &mut Ui) {
    h.get_by_label("Console picture").click();
    pump(h, 4);
    assert!(h.get_by_label("Console picture").is_focused());
}

/// Opens the console settings from the File menu. The console window may
/// lie over the menu in the test's one surface, so the clicks go by name.
fn settings(h: &mut Ui) {
    h.get_by_role_and_label(Role::Button, "File")
        .click_accesskit();
    pump(h, 4);
    h.get_by_role_and_label(Role::Button, "Settings…")
        .click_accesskit();
    pump(h, 4);
    h.get_by_role_and_label(Role::Button, "Console")
        .click_accesskit();
    pump(h, 4);
}

/// Gives a text field the keyboard and types into it.
fn fill(h: &mut Ui, role: Role, label: &str, text: &str) {
    h.get_by_role_and_label(role, label).focus();
    pump(h, 2);
    h.get_by_role_and_label(role, label).type_text(text);
    pump(h, 2);
}

/// Picks an entry of the console window's Tools menu.
fn tool(h: &mut Ui, entry: &str) {
    press(h, "Tools");
    press(h, entry);
}

/// Tools -> Type a secret -> the name.
fn pick_secret(h: &mut Ui, name: &str) {
    press(h, "Tools");
    press(h, "Type a secret");
    press(h, name);
}

fn key(usage: u8, down: bool) -> Input {
    Input::Key { usage, down }
}

/// Press and release of one key.
fn tap(usage: u8) -> [Input; 2] {
    [key(usage, true), key(usage, false)]
}

/// Shift held around one key.
fn shifted(usage: u8) -> [Input; 4] {
    [
        key(0xE1, true),
        key(usage, true),
        key(usage, false),
        key(0xE1, false),
    ]
}

/// What typing [`SECRET`] on a US keyboard sends, after the opening
/// `ReleaseAll`. Written out by hand from the HID usage table.
fn secret_keys() -> Vec<Input> {
    let mut keys = vec![Input::ReleaseAll];
    keys.extend(tap(0x1D)); // z
    keys.extend(tap(0x14)); // q
    keys.extend(tap(0x24)); // 7
    keys.extend(shifted(0x10)); // M
    keys.extend(tap(0x04)); // a
    keys.extend(tap(0x15)); // r
    keys.extend(tap(0x0E)); // k
    keys.extend(shifted(0x1E)); // !
    keys.extend(tap(0x1B)); // x
    keys
}

// ============================================================ F14 view-only

#[test]
fn f14_view_only_sends_no_key_and_no_pointer_by_any_path() {
    let w = World::new(keyboard_and_mouse());
    w.rec().macros = vec![Macro::new("Fake setup", vec![MacroStep::Keys(vec![0x3B])])];
    w.prefs(|p| p.secrets = vec!["boot-pass".into()]);
    w.secrets
        .set(&typed_entry("boot-pass"), &Secret::new(SECRET))
        .unwrap();
    w.add("rack-1", PORT);
    let mut h = w.ui();
    console_with_focus(&mut h, &w, PORT);

    // The twin first: with the guard off the same actions DO arrive, so the
    // zero below is not the harness being deaf.
    h.key_down(Key::A);
    h.key_up(Key::A);
    until(&mut h, "the key arrives", |_| {
        w.inputs(PORT).ends_with(&tap(0x04))
    });
    assert!(
        w.inputs(PORT)
            .iter()
            .any(|i| matches!(i, Input::Pointer { .. })),
        "the click on the picture reached the fake"
    );

    h.get_by_label("Do not send keys or pointer").click();
    see(&mut h, "it is not access control");
    settle(&mut h);
    let switched = w.inputs(PORT);
    assert_eq!(
        switched.last(),
        Some(&Input::ReleaseAll),
        "what was held is released when the guard goes on"
    );
    let before = w.keys_and_pointer(PORT).len();

    // Keys and pointer on the picture.
    h.get_by_label("Console picture").click();
    pump(&mut h, 4);
    h.key_down(Key::B);
    h.key_up(Key::B);
    let centre = h.get_by_label("Console picture").rect().center();
    h.hover_at(centre);
    h.event(egui::Event::MouseWheel {
        unit: egui::MouseWheelUnit::Line,
        delta: egui::vec2(0.0, 1.0),
        phase: egui::TouchPhase::Move,
        source: egui::MouseWheelSource::Wheel,
        modifiers: Modifiers::NONE,
    });
    pump(&mut h, 4);
    // Paste, by the clipboard event and by the button.
    h.event(egui::Event::Paste("abc".into()));
    pump(&mut h, 4);
    h.get_by_role_and_label(Role::Button, "Paste as keystrokes")
        .click();
    pump(&mut h, 4);
    h.event(egui::Event::Paste("def".into()));
    pump(&mut h, 4);
    assert!(!has_button(&h, "Type it"));
    // A macro.
    h.get_by_role_and_label(Role::Button, "Macros").click();
    pump(&mut h, 4);
    assert!(
        !has_button(&h, "Fake setup"),
        "the macro menu does not open while nothing may be sent"
    );
    // A typed secret.
    pick_secret(&mut h, "boot-pass");
    see(
        &mut h,
        "The secret \"boot-pass\" was not typed: this window does not send keys.",
    );
    assert!(!has_button(&h, "Type it"));
    settle(&mut h);

    assert_eq!(
        w.keys_and_pointer(PORT).len(),
        before,
        "inputs: {:?}",
        w.inputs(PORT)
    );
    assert_eq!(w.inputs(PORT), switched, "nothing at all was sent");
    assert_eq!(w.audit_of(Action::TypedSecret), vec![]);
    assert_eq!(w.audit_of(Action::Paste), vec![]);

    // Off again: the same key is sent.
    h.get_by_label("Do not send keys or pointer").click();
    pump(&mut h, 4);
    focus_picture(&mut h);
    h.key_down(Key::B);
    h.key_up(Key::B);
    until(&mut h, "the key arrives again", |_| {
        w.inputs(PORT).ends_with(&tap(0x05))
    });
}

#[test]
fn f14_default_of_the_entry_starts_the_window_view_only() {
    let w = World::new(keyboard_and_mouse());
    w.rec().macros = vec![Macro::new("Fake setup", vec![MacroStep::Keys(vec![0x3B])])];
    let mut bmc = Bmc::new("rack-1", "127.0.0.1", "fake", "operator");
    bmc.port = Some(PORT);
    bmc.view_only = true;
    w.add_bmc(bmc);
    let mut h = w.ui();
    console_with_picture(&mut h, &w, PORT);
    see(&mut h, "it is not access control");

    h.get_by_label("Console picture").click();
    pump(&mut h, 4);
    h.key_down(Key::A);
    h.key_up(Key::A);
    h.event(egui::Event::Paste("abc".into()));
    settle(&mut h);
    assert_eq!(w.inputs(PORT), vec![], "not even a ReleaseAll");

    press(&mut h, "Disconnect");
    until(&mut h, "the fake got Leave", |_| {
        w.inputs(PORT).last() == Some(&Input::Leave)
    });
}

// ============================================================ F17 screenshot

#[test]
fn f17_screenshot_file_holds_the_framebuffer_pixel_for_pixel() {
    let w = World::new(keyboard_only());
    let shots = w.folder("my shots");
    w.prefs(|p| p.screenshot_dir = Some(shots.to_str().unwrap().to_owned()));
    w.add("rack 1/a", PORT);
    let mut h = w.ui();
    open_console(&mut h, &w, PORT);
    // Not the size of the window, and not a size a scaled copy would have.
    let sent = w.pattern(PORT, 131, 77, 5);
    see(&mut h, "Console picture");
    assert_eq!(w.files_ending("png"), Vec::<PathBuf>::new());

    tool(&mut h, "Screenshot to file");
    see(&mut h, "Saved ");
    let files = w.files_ending("png");
    assert_eq!(files.len(), 1, "{files:?}");
    assert_eq!(files[0].parent().unwrap(), shots);
    // <name>-<UTC>.png, the name made safe for a file system.
    let name = files[0].file_name().unwrap().to_str().unwrap().to_owned();
    let stamp = name
        .strip_prefix("rack_1_a-")
        .and_then(|rest| rest.strip_suffix(".png"))
        .unwrap_or_else(|| panic!("{name}"));
    assert_eq!(stamp.len(), 16, "{name}");
    assert!(
        stamp.ends_with('Z') && stamp.as_bytes()[8] == b'T',
        "{name}"
    );
    assert!(
        stamp.starts_with("20") && stamp[..8].bytes().all(|b| b.is_ascii_digit()),
        "{name}"
    );

    let (width, height, pixels) = decode_png(&files[0]);
    assert_eq!((width, height), (131, 77));
    assert_eq!((width, height, pixels.clone()), w.snapshot(PORT));
    assert_eq!(pixels, sent);

    // The shortcut takes the picture as it is NOW; the first file stays.
    let sent_2 = w.pattern(PORT, 131, 77, 9);
    until(&mut h, "the new picture is in", |h| {
        h.state()
            .console_facts(&h.state().config().bmcs[0].id)
            .is_some_and(|f| f.uploads >= 2)
    });
    h.key_press_modifiers(
        Modifiers {
            ctrl: true,
            alt: true,
            shift: true,
            ..Modifiers::NONE
        },
        Key::S,
    );
    until(&mut h, "a second file", |_| {
        w.files_ending("png").len() == 2
    });
    let mut second = w.files_ending("png");
    second.retain(|p| *p != files[0]);
    assert_eq!(decode_png(&second[0]).2, sent_2);
    assert_eq!(decode_png(&files[0]).2, sent, "the first file is untouched");
}

#[test]
fn f17_screenshot_to_clipboard_is_the_framebuffer() {
    let w = World::new(keyboard_only());
    w.add("rack-1", PORT);
    let mut h = w.ui();
    open_console(&mut h, &w, PORT);
    let sent = w.pattern(PORT, 90, 50, 3);
    see(&mut h, "Console picture");

    tool(&mut h, "Screenshot to clipboard");
    see(&mut h, "The picture is on the clipboard.");
    assert_eq!(
        w.clip.calls(),
        vec![ClipCall::Image {
            width: 90,
            height: 50,
            rgba: sent
        }]
    );
    assert_eq!(w.files_ending("png"), Vec::<PathBuf>::new());
}

#[test]
fn f17_without_a_folder_nothing_is_written() {
    let w = World::new(keyboard_only());
    w.add("rack-1", PORT);
    let mut h = w.ui();
    console_with_picture(&mut h, &w, PORT);

    tool(&mut h, "Screenshot to file");
    see(&mut h, "No folder for screenshots is set.");
    // The settings open so that one can be set.
    see(&mut h, "Folder for screenshots");
    settle(&mut h);
    assert_eq!(w.files_ending("png"), Vec::<PathBuf>::new());
    assert_eq!(w.clip.calls(), vec![]);
}

// ===================================================== F20 layouts and pace

#[test]
fn f20_paste_uses_the_key_positions_of_the_entrys_layout() {
    let w = World::new(keyboard_only());
    let mut bmc = Bmc::new("rack-1", "127.0.0.1", "fake", "operator");
    bmc.port = Some(PORT);
    bmc.keyboard_layout = Some("de".into());
    w.add_bmc(bmc);
    let mut h = w.ui();
    console_with_focus(&mut h, &w, PORT);

    // On a German keyboard: z sits where a US keyboard has y (0x1C), y
    // where it has z (0x1D); @ is AltGr+q; é is the dead acute (the key
    // right of ß, US "=" = 0x2E) followed by e.
    h.event(egui::Event::Paste("zy@é".into()));
    see(&mut h, "Typed 4 of 4 characters.");
    settle(&mut h);
    let mut expected = vec![Input::ReleaseAll];
    expected.extend(tap(0x1C));
    expected.extend(tap(0x1D));
    expected.extend([
        key(0xE6, true),
        key(0x14, true),
        key(0x14, false),
        key(0xE6, false),
    ]);
    expected.extend(tap(0x2E));
    expected.extend(tap(0x08));
    assert_eq!(w.inputs(PORT), expected);
}

#[test]
fn f20_text_the_layout_cannot_type_sends_nothing() {
    let w = World::new(keyboard_only());
    let mut bmc = Bmc::new("rack-1", "127.0.0.1", "fake", "operator");
    bmc.port = Some(PORT);
    bmc.keyboard_layout = Some("fr".into());
    w.add_bmc(bmc);
    let mut h = w.ui();
    console_with_focus(&mut h, &w, PORT);

    // Long enough to need a confirmation if it were typable.
    let text = format!("{}Ж{}", "a".repeat(30), "b".repeat(30));
    h.event(egui::Event::Paste(text));
    see(
        &mut h,
        "Nothing was typed: 1 character(s) cannot be typed on the FR layout: Ж",
    );
    assert!(!has_button(&h, "Type it"));
    settle(&mut h);
    assert_eq!(w.inputs(PORT), vec![], "not even the opening ReleaseAll");
    assert_eq!(w.audit_of(Action::Paste), vec![]);

    // The twin: without that one character the same text is offered.
    h.event(egui::Event::Paste(format!(
        "{}{}",
        "a".repeat(30),
        "b".repeat(30)
    )));
    see(&mut h, "Type 60 characters into the machine?");
    assert!(shows(&h, "Typed as on a FR keyboard"));
}

#[test]
fn f20_a_layout_this_version_does_not_have_types_nothing() {
    let w = World::new(keyboard_only());
    let mut bmc = Bmc::new("rack-1", "127.0.0.1", "fake", "operator");
    bmc.port = Some(PORT);
    bmc.keyboard_layout = Some("xx-made-up".into());
    w.add_bmc(bmc);
    let mut h = w.ui();
    console_with_focus(&mut h, &w, PORT);

    h.event(egui::Event::Paste("abc".into()));
    see(&mut h, "this version has no keyboard layout \"xx-made-up\"");
    settle(&mut h);
    assert_eq!(w.inputs(PORT), vec![]);
}

/// The time between the key-downs of consecutive characters.
fn gaps(timed: &[(Instant, Input)]) -> Vec<Duration> {
    let downs: Vec<Instant> = timed
        .iter()
        .filter(|(_, i)| matches!(i, Input::Key { down: true, .. }))
        .map(|(at, _)| *at)
        .collect();
    downs.windows(2).map(|w| w[1] - w[0]).collect()
}

#[test]
fn f20_slow_preset_is_saved_and_paces_the_typing() {
    let w = World::new(keyboard_only());
    w.add("rack-1", PORT);
    let mut h = w.ui();
    console_with_focus(&mut h, &w, PORT);

    // At the normal pace first: 8 ms a key.
    h.event(egui::Event::Paste("abcde".into()));
    see(&mut h, "Typed 5 of 5 characters.");
    let normal: Duration = gaps(&w.timed(PORT)).iter().sum();
    assert_eq!(gaps(&w.timed(PORT)).len(), 4);
    assert!(normal >= Duration::from_millis(4 * 8 - 8), "{normal:?}");

    settings(&mut h);
    see(&mut h, "Pause between typed keys (ms)");
    press(&mut h, "Slow (firmware screens)");
    press(&mut h, "Save");
    until(&mut h, "the pace is on disk", |_| {
        w.config_on_disk().console.typing_ms == 60
    });

    let before = w.timed(PORT).len();
    focus_picture(&mut h);
    h.event(egui::Event::Paste("abcde".into()));
    until(&mut h, "five more keys", |_| {
        w.timed(PORT).len() == before + 11
    });
    let timed = w.timed(PORT)[before..].to_vec();
    assert_eq!(timed[0].1, Input::ReleaseAll);
    let slow = gaps(&timed);
    assert_eq!(slow.len(), 4);
    let total: Duration = slow.iter().sum();
    // The sender waits 60 ms after every key; the arrival times at the
    // fake may jitter by a few ms either way, the sum of four cannot fall
    // far below 240.
    assert!(total >= Duration::from_millis(225), "{slow:?}");
    for gap in &slow {
        assert!(*gap >= Duration::from_millis(40), "{slow:?}");
    }
}

// =============================================================== F19 macros

#[test]
fn f19_driver_macro_sends_exactly_its_keys_with_its_waits() {
    let w = World::new(keyboard_only());
    w.rec().macros = vec![Macro::new(
        "Fake console 2",
        vec![
            MacroStep::Keys(vec![0xE0, 0xE2, 0x3B]),
            MacroStep::Wait(Duration::from_millis(300)),
            MacroStep::Keys(vec![0x28]),
        ],
    )];
    w.add("rack-1", PORT);
    let mut h = w.ui();
    console_with_picture(&mut h, &w, PORT);

    press(&mut h, "Macros");
    press(&mut h, "Fake console 2");
    see(&mut h, "Macro \"Fake console 2\" played: 2 of 2 steps.");
    let timed = w.timed(PORT);
    let inputs: Vec<Input> = timed.iter().map(|(_, i)| i.clone()).collect();
    assert_eq!(
        inputs,
        vec![
            Input::ReleaseAll,
            key(0xE0, true),
            key(0xE2, true),
            key(0x3B, true),
            key(0x3B, false),
            key(0xE2, false),
            key(0xE0, false),
            key(0x28, true),
            key(0x28, false),
        ]
    );
    // Both events come from the one task that plays the macro, in order.
    let wait = timed[7].0 - timed[6].0;
    assert!(
        wait >= Duration::from_millis(280) && wait < Duration::from_millis(1500),
        "{wait:?}"
    );
    let chord = timed[6].0 - timed[1].0;
    assert!(chord < wait, "the chord took {chord:?}, the wait {wait:?}");
    // Key positions hold no text: nothing about a macro is audited as
    // typed text.
    assert_eq!(w.audit_of(Action::Paste), vec![]);
    assert_eq!(w.audit_of(Action::TypedSecret), vec![]);
}

#[test]
fn f19_user_macro_from_the_settings_repeats_and_stops_within_a_step() {
    let w = World::new(keyboard_only());
    w.add("rack-1", PORT);
    let mut h = w.ui();
    console_with_picture(&mut h, &w, PORT);

    // Made in the settings window, as a user would.
    settings(&mut h);
    see(&mut h, "Macro name");
    fill(&mut h, Role::TextInput, "Macro name", "Setup");
    fill(
        &mut h,
        Role::MultilineTextInput,
        "Macro steps",
        "f2 every 200 for 60000",
    );
    pump(&mut h, 4);
    press(&mut h, "Add macro");
    until(&mut h, "the macro is on disk", |_| {
        w.config_on_disk().console.macros
            == vec![UserMacro {
                name: "Setup".into(),
                steps: vec!["f2 every 200 for 60000".into()],
            }]
    });

    press(&mut h, "Macros");
    press(&mut h, "Setup");
    until(&mut h, "three taps", |_| w.inputs(PORT).len() >= 7);
    press(&mut h, "Stop typing");
    let at_stop = Instant::now();
    see(&mut h, "Macro \"Setup\" stopped after");
    let seen = w.timed(PORT);
    // Nothing more comes: well under the minute the macro would have run.
    std::thread::sleep(Duration::from_millis(600));
    settle(&mut h);
    let timed = w.timed(PORT);
    assert_eq!(timed.len(), seen.len(), "taps went on after the stop");
    // At most the one tap that was under way arrived after the click.
    let late = timed
        .iter()
        .filter(|(at, _)| *at > at_stop + Duration::from_millis(200))
        .count();
    assert_eq!(late, 0, "a step began after the stop");

    let inputs: Vec<Input> = timed.iter().map(|(_, i)| i.clone()).collect();
    assert_eq!(inputs[0], Input::ReleaseAll);
    let taps = &inputs[1..];
    assert!(
        taps.len() >= 6 && taps.len().is_multiple_of(2),
        "{inputs:?}"
    );
    for pair in taps.chunks(2) {
        assert_eq!(pair, tap(0x3B), "{inputs:?}");
    }
    // The taps are 200 ms apart.
    let downs: Vec<Instant> = timed
        .iter()
        .filter(|(_, i)| *i == key(0x3B, true))
        .map(|(at, _)| *at)
        .collect();
    let span = downs[2] - downs[0];
    assert!(
        span >= Duration::from_millis(370) && span < Duration::from_millis(1500),
        "{span:?}"
    );
}

#[test]
fn f19_a_macro_that_names_text_is_refused_by_the_settings() {
    let w = World::new(keyboard_only());
    w.add("rack-1", PORT);
    let mut h = w.ui();
    console_with_picture(&mut h, &w, PORT);

    settings(&mut h);
    see(&mut h, "Macro name");
    fill(&mut h, Role::TextInput, "Macro name", "Login");
    fill(
        &mut h,
        Role::MultilineTextInput,
        "Macro steps",
        "type hunter-made-up",
    );
    pump(&mut h, 4);
    press(&mut h, "Add macro");
    settle(&mut h);
    // The settings say why, and keep nothing.
    assert!(shows(&h, "step 1: unknown key"));
    assert_eq!(w.config_on_disk().console.macros, vec![]);
    press(&mut h, "Macros");
    assert!(!has_button(&h, "Login"));
    assert_eq!(w.inputs(PORT), vec![]);
}

// ======================================================== F21 typed secrets

#[test]
fn f21_secret_is_typed_after_a_confirmation_and_written_nowhere() {
    let w = World::new(keyboard_only());
    crate::program_log();
    let recordings = w.folder("recordings");
    w.prefs(|p| p.recording_dir = Some(recordings.to_str().unwrap().to_owned()));
    let bmc = w.add("rack-1", PORT);
    let mut h = w.ui();
    console_with_focus(&mut h, &w, PORT);

    // Stored through the settings window.
    settings(&mut h);
    see(&mut h, "Secret name");
    fill(&mut h, Role::TextInput, "Secret name", "boot-pass");
    fill(&mut h, Role::PasswordInput, "Secret value", SECRET);
    pump(&mut h, 4);
    // Below the fold of the settings' scroll area: clicked by name.
    h.get_by_role_and_label(Role::Button, "Store secret")
        .click_accesskit();
    pump(&mut h, 4);
    until(&mut h, "the name is on disk", |_| {
        w.config_on_disk().console.secrets == vec!["boot-pass".to_owned()]
    });
    // In the keychain under a name of its own, apart from the BMC's entry.
    assert_eq!(
        w.secrets
            .get(&typed_entry("boot-pass"))
            .unwrap()
            .map(|s| s.expose().to_owned()),
        Some(SECRET.to_owned())
    );
    assert_eq!(
        w.secrets
            .get(&bmc.id)
            .unwrap()
            .map(|s| s.expose().to_owned()),
        Some(PASSWORD.to_owned())
    );

    // A recording runs meanwhile: its file is searched below as well.
    tool(&mut h, "Start recording");
    until(&mut h, "the recording runs", |h| {
        h.state().recorded_frames(&bmc.id) == Some(1)
    });

    focus_picture(&mut h);
    pick_secret(&mut h, "boot-pass");
    see(
        &mut h,
        "Type the secret \"boot-pass\" (9 characters) into rack-1, as on a US keyboard?",
    );
    settle(&mut h);
    assert_eq!(
        w.keys_and_pointer(PORT),
        vec![],
        "nothing before the user agrees"
    );
    assert!(
        !texts(&h).iter().any(|t| t.contains(SECRET)),
        "the confirmation shows the secret"
    );

    press(&mut h, "Type it");
    see(&mut h, "Typed the secret \"boot-pass\": 9 of 9 characters.");
    settle(&mut h);
    assert!(
        w.inputs(PORT).ends_with(&secret_keys()),
        "{:?}",
        w.inputs(PORT)
    );
    // And no key besides: 9 characters, 2 of them with shift.
    assert_eq!(w.keys_and_pointer(PORT).len(), 9 * 2 + 2 * 2);

    let audit = w.audit_of(Action::TypedSecret);
    assert_eq!(audit.len(), 1);
    assert!(audit[0].is_ok());
    assert_eq!(
        audit[0].params.get("secret").and_then(|v| v.as_str()),
        Some("boot-pass")
    );
    assert_eq!(
        audit[0].params.get("length").and_then(|v| v.as_u64()),
        Some(9)
    );
    assert_eq!(audit[0].params.len(), 2, "the name, the length, no more");

    press(&mut h, "Stop recording");
    settle(&mut h);
    assert_eq!(w.files_ending("bmcrec").len(), 1);
    assert!(w.paths.audit_file().exists());
    // Config, audit, log, recording, window places: none holds the secret,
    // and none the BMC's password.
    w.assert_not_on_disk(SECRET);
    w.assert_not_on_disk(PASSWORD);
    assert_eq!(w.clip.calls(), vec![], "a typed secret is not copied");
}

/// A console with the secret `boot-pass` stored and a picture on screen.
fn world_with_secret(value: &str) -> World {
    let w = World::new(keyboard_only());
    w.prefs(|p| p.secrets = vec!["boot-pass".into()]);
    w.secrets
        .set(&typed_entry("boot-pass"), &Secret::new(value))
        .unwrap();
    w.add("rack-1", PORT);
    w
}

#[test]
fn f21_refused_when_the_bmc_gives_read_only() {
    let w = world_with_secret(SECRET);
    w.rec().opening = vec![Event::Access(Access::ReadOnly)];
    let mut h = w.ui();
    console_with_picture(&mut h, &w, PORT);
    see(&mut h, "Read-only:");

    pick_secret(&mut h, "boot-pass");
    see(
        &mut h,
        "The secret \"boot-pass\" was not typed: the BMC lets this session watch only.",
    );
    assert!(!has_button(&h, "Type it"));
    settle(&mut h);
    assert_eq!(w.inputs(PORT), vec![]);
    assert_eq!(w.audit_of(Action::TypedSecret), vec![]);
}

#[test]
fn f21_refused_when_the_window_does_not_have_the_keyboard() {
    let w = world_with_secret(SECRET);
    let mut h = w.ui();
    console_with_picture(&mut h, &w, PORT);

    h.input_mut().focused = false;
    pump(&mut h, 2);
    pick_secret(&mut h, "boot-pass");
    see(
        &mut h,
        "The secret \"boot-pass\" was not typed: this window does not have the keyboard.",
    );
    assert!(!has_button(&h, "Type it"));
    settle(&mut h);
    assert_eq!(w.inputs(PORT), vec![]);

    // The twin: the same clicks in a window that has the keyboard ask.
    h.input_mut().focused = true;
    pump(&mut h, 2);
    pick_secret(&mut h, "boot-pass");
    see(&mut h, "Type the secret \"boot-pass\" (9 characters)");
    assert!(has_button(&h, "Type it"));
    assert_eq!(w.inputs(PORT), vec![]);
}

#[test]
fn f21_refused_whole_when_one_character_cannot_be_typed() {
    // Eight typable characters and one the US layout does not have.
    let value = "zq7MЖark!";
    let w = world_with_secret(value);
    let mut h = w.ui();
    console_with_picture(&mut h, &w, PORT);

    pick_secret(&mut h, "boot-pass");
    see(
        &mut h,
        "The secret \"boot-pass\" was not typed: 1 of its characters cannot be typed on the US layout.",
    );
    assert!(!has_button(&h, "Type it"));
    settle(&mut h);
    assert_eq!(w.inputs(PORT), vec![], "not one of the typable ones either");
    // Which character it was is not said: that would show part of it.
    assert!(!texts(&h).iter().any(|t| t.contains('Ж')));
    assert_eq!(w.audit_of(Action::TypedSecret), vec![]);
}

#[test]
fn f21_the_bmc_password_cannot_be_picked_as_a_secret() {
    let w = World::new(keyboard_only());
    let bmc = w.add("rack-1", PORT);
    // Somebody writes the BMC's keychain name into the list of secrets.
    w.prefs(|p| p.secrets = vec![bmc.id.clone(), "rack-1".into()]);
    let mut h = w.ui();
    console_with_picture(&mut h, &w, PORT);

    for name in [bmc.id.as_str(), "rack-1"] {
        press(&mut h, "Tools");
        press(&mut h, "Type a secret");
        if !has_button(&h, name) {
            // Not offered at all (not a name a secret may have).
            h.key_press(Key::Escape);
            pump(&mut h, 4);
            continue;
        }
        press(&mut h, name);
        see(&mut h, "is not in the keychain any more");
        assert!(!has_button(&h, "Type it"));
    }
    settle(&mut h);
    assert_eq!(w.inputs(PORT), vec![]);
}

#[test]
fn f21_losing_the_keyboard_withdraws_the_question() {
    let w = world_with_secret(SECRET);
    let mut h = w.ui();
    console_with_picture(&mut h, &w, PORT);

    pick_secret(&mut h, "boot-pass");
    see(&mut h, "Type the secret \"boot-pass\" (9 characters)");
    h.input_mut().focused = false;
    see(&mut h, "Not typed: the window lost the keyboard.");
    assert!(!has_button(&h, "Type it"));
    h.input_mut().focused = true;
    settle(&mut h);
    assert!(!has_button(&h, "Type it"), "it does not come back");
    assert_eq!(w.inputs(PORT), vec![]);
}

#[test]
fn f21_losing_the_keyboard_stops_the_typing() {
    let w = world_with_secret(&"a".repeat(40));
    // 100 ms a key: 4 s for the whole secret.
    w.prefs(|p| p.typing_ms = 100);
    let mut h = w.ui();
    console_with_picture(&mut h, &w, PORT);

    pick_secret(&mut h, "boot-pass");
    see(&mut h, "Type the secret \"boot-pass\" (40 characters)");
    press(&mut h, "Type it");
    until(&mut h, "three characters", |_| w.inputs(PORT).len() >= 7);
    h.input_mut().focused = false;
    pump(&mut h, 4);
    let lost = Instant::now();
    see(&mut h, "Stopped: typed");
    std::thread::sleep(Duration::from_millis(500));
    settle(&mut h);
    let timed = w.timed(PORT);
    let downs = timed.iter().filter(|(_, i)| *i == key(0x04, true)).count();
    assert!((3..20).contains(&downs), "{downs} of 40 were typed");
    let late = timed
        .iter()
        .filter(|(at, _)| *at > lost + Duration::from_millis(250))
        .count();
    assert_eq!(late, 0, "keys went on after the window lost the keyboard");
    // Every key that went down came up again.
    let ups = timed.iter().filter(|(_, i)| *i == key(0x04, false)).count();
    assert_eq!(ups, downs);
    // The audit says how far it got, under the secret's name.
    let audit = w.audit_of(Action::TypedSecret);
    assert_eq!(audit.len(), 1);
    assert_eq!(
        audit[0].params.get("length").and_then(|v| v.as_u64()),
        Some(downs as u64)
    );
}

// ======================================================= F22 copy password

#[test]
fn f22_password_is_copied_marked_sensitive_and_cleared_after_20_s() {
    let w = World::new(keyboard_only());
    w.add("rack-1", PORT);
    let mut h = w.ui();
    console_with_picture(&mut h, &w, PORT);
    assert_eq!(w.clip.calls(), vec![], "nothing is copied by connecting");

    tool(&mut h, "Copy BMC password");
    see(
        &mut h,
        "The BMC's password is on the clipboard and is taken off again after 20 s.",
    );
    assert_eq!(
        w.clip.calls(),
        vec![ClipCall::Text {
            text: PASSWORD.into(),
            sensitive: true
        }]
    );
    assert!(h.state().password_on_clipboard());

    w.clock.advance(Duration::from_secs(19));
    settle(&mut h);
    assert_eq!(w.clip.clears(), 0, "cleared a second early");
    assert_eq!(w.clip.text().as_deref(), Some(PASSWORD));

    w.clock.advance(Duration::from_secs(1));
    until(&mut h, "the clipboard is cleared", |_| w.clip.clears() == 1);
    assert_eq!(w.clip.text(), None);
    assert!(!h.state().password_on_clipboard());
    settle(&mut h);
    assert_eq!(w.clip.clears(), 1, "cleared once, not again and again");

    let audit = w.audit_of(Action::PasswordCopy);
    assert_eq!(audit.len(), 1);
    assert!(audit[0].is_ok());
    assert_eq!(audit[0].params.len(), 0, "no value, nothing about it");
    w.assert_not_on_disk(PASSWORD);
    // One login for the console, none for the copy.
    assert_eq!(w.opens(), 1);
}

#[test]
fn f22_what_the_user_copied_since_is_left_alone() {
    let w = World::new(keyboard_only());
    w.add("rack-1", PORT);
    let mut h = w.ui();
    console_with_picture(&mut h, &w, PORT);

    tool(&mut h, "Copy BMC password");
    until(&mut h, "the password is copied", |_| {
        w.clip.text().as_deref() == Some(PASSWORD)
    });
    w.clip.user_copies("something of the user's own");
    w.clock.advance(Duration::from_secs(60));
    until(&mut h, "the application has let go", |h| {
        !h.state().password_on_clipboard()
    });
    settle(&mut h);
    assert_eq!(w.clip.clears(), 0);
    assert_eq!(
        w.clip.text().as_deref(),
        Some("something of the user's own")
    );
}

#[cfg(unix)]
#[test]
fn f22_a_password_from_a_helper_program_is_not_copied_and_the_helper_not_run() {
    use bmcview_core::config::{Profile, Source};

    let w = World::new(keyboard_only());
    let runs = w.dir.path().join("helper-runs");
    let helper = w.dir.path().join("helper.sh");
    std::fs::write(
        &helper,
        format!("echo run >> '{}'\necho '{PASSWORD}'\n", runs.display()),
    )
    .unwrap();
    w.edit_config(|config| {
        config
            .upsert_profile(Profile {
                name: "helper".into(),
                username: "operator".into(),
                source: Source::Command {
                    argv: vec!["/bin/sh".into(), helper.to_str().unwrap().to_owned()],
                    timeout_secs: 10,
                },
            })
            .unwrap();
    });
    let mut bmc = Bmc::new("rack-1", "127.0.0.1", "fake", "operator");
    bmc.port = Some(PORT);
    bmc.profile = Some("helper".into());
    w.add_bmc(bmc);
    let mut h = w.ui();
    console_with_picture(&mut h, &w, PORT);
    let runs_of = || {
        std::fs::read_to_string(&runs)
            .unwrap_or_default()
            .lines()
            .count()
    };
    assert_eq!(runs_of(), 1, "the helper ran once, for the login");

    tool(&mut h, "Copy BMC password");
    see(
        &mut h,
        "Not copied: this password comes from a helper program",
    );
    settle(&mut h);
    assert_eq!(runs_of(), 1, "the helper was run to fill the clipboard");
    assert_eq!(w.clip.calls(), vec![]);
    let audit = w.audit_of(Action::PasswordCopy);
    assert_eq!(audit.len(), 1);
    assert!(!audit[0].is_ok());
}

// ============================================================ F18 recording

#[test]
fn f18_nothing_is_recorded_unless_started_and_replay_equals_the_live_pictures() {
    let w = World::new(keyboard_only());
    let folder = w.folder("my recordings");
    w.prefs(|p| p.recording_dir = Some(folder.to_str().unwrap().to_owned()));
    let bmc = w.add("rack-1", PORT);
    let mut h = w.ui();
    open_console(&mut h, &w, PORT);

    // Pictures come and go without a recording: no file appears.
    w.pattern(PORT, 64, 48, 1);
    see(&mut h, "Console picture");
    w.pattern(PORT, 64, 48, 2);
    settle(&mut h);
    assert_eq!(w.files_ending("bmcrec"), Vec::<PathBuf>::new());
    assert!(!shows(&h, "Recording"));
    assert!(has_button(&h, "Console · rack-1"));
    assert_eq!(h.state().recorded_frames(&bmc.id), None);

    let mut live = vec![w.snapshot(PORT)];
    tool(&mut h, "Start recording");
    until(&mut h, "the first picture is recorded", |h| {
        h.state().recorded_frames(&bmc.id) == Some(1)
    });
    // The indicator: in the window and on the entry under Active.
    assert!(shows(&h, "Recording"));
    assert!(has_button(&h, "Console · rack-1 · recording"));
    assert!(!has_button(&h, "Console · rack-1"));
    let files = w.files_ending("bmcrec");
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].parent().unwrap(), folder, "not in the cache");

    // A small change, a full change, another resolution, back again.
    for (n, (width, height, seed)) in [(64, 48, 3), (64, 48, 40), (100, 30, 5), (64, 48, 6)]
        .into_iter()
        .enumerate()
    {
        w.pattern(PORT, width, height, seed);
        live.push(w.snapshot(PORT));
        let want = n as u64 + 2;
        until(&mut h, "the picture is recorded", |h| {
            h.state().recorded_frames(&bmc.id) == Some(want)
        });
    }
    // A change of a few pixels away from every edge: stored as a small
    // rectangle, and it has to land in the right place on replay.
    let (width, height, mut rgba) = w.snapshot(PORT);
    for y in 10..13usize {
        for x in 20..25usize {
            let at = (y * width as usize + x) * 4;
            rgba[at] ^= 0xFF;
            rgba[at + 1] ^= 0x55;
        }
    }
    w.picture(PORT, width, height, &rgba);
    live.push(w.snapshot(PORT));
    until(&mut h, "the small change is recorded", |h| {
        h.state().recorded_frames(&bmc.id) == Some(6)
    });
    // Time passes without a new picture: nothing is added.
    settle(&mut h);
    assert_eq!(h.state().recorded_frames(&bmc.id), Some(6));

    press(&mut h, "Stop recording");
    see(&mut h, "Recording saved:");
    assert!(!has_button(&h, "Console · rack-1 · recording"));
    assert!(has_button(&h, "Console · rack-1"));
    // After the stop nothing is added to the file.
    let size = std::fs::metadata(&files[0]).unwrap().len();
    w.pattern(PORT, 64, 48, 77);
    settle(&mut h);
    assert_eq!(std::fs::metadata(&files[0]).unwrap().len(), size);
    assert_eq!(w.files_ending("bmcrec").len(), 1);

    // The file, read back by the library: every picture as it was live.
    let recording = Recording::open(&files[0]).unwrap();
    assert!(!recording.cut_short);
    assert_eq!(recording.len(), live.len());
    let times: Vec<Duration> = (0..recording.len())
        .map(|i| recording.at(i).unwrap())
        .collect();
    assert!(times.windows(2).all(|w| w[0] <= w[1]), "{times:?}");
    let mut player = Player::new(recording);
    for (i, want) in live.iter().enumerate() {
        assert_eq!(player.picture(i).unwrap(), want, "picture {i}");
    }
    // Backwards too: the player does not depend on being read in order.
    assert_eq!(player.picture(1).unwrap(), &live[1]);

    // The player in the window: step to the last picture and export it.
    press(&mut h, "Play");
    see(&mut h, "Picture 1 of 6");
    for _ in 0..5 {
        press(&mut h, "Next");
    }
    see(&mut h, "Picture 6 of 6");
    press(&mut h, "Export as PNG");
    until(&mut h, "the exported file", |_| {
        w.files_ending("png").len() == 1
    });
    let exported = w.files_ending("png");
    assert_eq!(exported[0].parent().unwrap(), folder);
    assert_eq!(decode_png(&exported[0]), live[5]);
    assert_ne!(live[5], live[4]);
}

#[test]
fn f18_without_a_folder_no_recording_starts() {
    let w = World::new(keyboard_only());
    let bmc = w.add("rack-1", PORT);
    let mut h = w.ui();
    console_with_picture(&mut h, &w, PORT);

    tool(&mut h, "Start recording");
    see(&mut h, "No folder for recordings is set.");
    settle(&mut h);
    assert_eq!(h.state().recorded_frames(&bmc.id), None);
    assert_eq!(w.files_ending("bmcrec"), Vec::<PathBuf>::new());
    assert!(!has_button(&h, "Console · rack-1 · recording"));
}

// ============================================================ F32 text copy

fn text_frame(lines: &[&str]) -> (u32, u32, Vec<u8>) {
    textscreen::render(lines, 80, 25, (8, 16), [170, 170, 170], [0, 0, 0])
}

#[test]
fn f32_text_screen_goes_to_a_review_box_and_to_the_clipboard_only_from_there() {
    let w = World::new(keyboard_only());
    w.add("rack-1", PORT);
    let mut h = w.ui();
    open_console(&mut h, &w, PORT);
    let (width, height, rgba) = text_frame(&[
        "Press F2 to enter setup, F12 for network boot",
        "",
        "  Boot device: NVMe-0 [made-up]",
    ]);
    w.picture(PORT, width, height, &rgba);
    see(&mut h, "Console picture");

    tool(&mut h, "Copy text from screen");
    see(
        &mut h,
        "Text read from the screen: check it before you copy it",
    );
    settle(&mut h);
    assert_eq!(w.clip.calls(), vec![], "copied before the review");
    assert!(!shows(&h, "could not be read"));

    press(&mut h, "Copy to clipboard");
    see(&mut h, "The text is on the clipboard.");
    let calls = w.clip.calls();
    assert_eq!(calls.len(), 1);
    let ClipCall::Text { text, sensitive } = &calls[0] else {
        panic!("{calls:?}");
    };
    assert!(!sensitive);
    let lines: Vec<&str> = text.lines().map(str::trim_end).collect();
    assert_eq!(
        lines[..3],
        [
            "Press F2 to enter setup, F12 for network boot",
            "",
            "  Boot device: NVMe-0 [made-up]",
        ]
    );
    assert!(lines[3..].iter().all(|l| l.is_empty()), "{lines:?}");
}

#[test]
fn f32_cells_that_match_no_glyph_are_counted_and_marked() {
    let w = World::new(keyboard_only());
    w.add("rack-1", PORT);
    let mut h = w.ui();
    open_console(&mut h, &w, PORT);
    let (width, height, mut rgba) = text_frame(&["Total memory: 512 GB", "System ready"]);
    // The cell of the "5" (column 14, row 0) gets a shape no character
    // has: a thick diagonal over the whole cell and a block in a corner.
    for y in 0..16usize {
        for x in 0..8usize {
            let on = x == y / 2 || x + 1 == y / 2 || (x >= 5 && y <= 2);
            let at = (y * width as usize + 14 * 8 + x) * 4;
            let colour = if on { [170, 170, 170] } else { [0, 0, 0] };
            rgba[at..at + 3].copy_from_slice(&colour);
        }
    }
    w.picture(PORT, width, height, &rgba);
    see(&mut h, "Console picture");

    tool(&mut h, "Copy text from screen");
    see(&mut h, "1 cell(s) could not be read and are marked");
    press(&mut h, "Copy to clipboard");
    let calls = w.clip.calls();
    let ClipCall::Text { text, .. } = &calls[0] else {
        panic!("{calls:?}");
    };
    let first = text.lines().next().unwrap().trim_end();
    // The damaged cell is not guessed: a 512 that reads as 12 or 612 is
    // worse than a mark.
    let chars: Vec<char> = first.chars().collect();
    assert_eq!(chars.len(), "Total memory: 512 GB".len(), "{first:?}");
    assert_eq!(chars[..14].iter().collect::<String>(), "Total memory: ");
    assert!(!chars[14].is_ascii_alphanumeric(), "{first:?}");
    assert_eq!(chars[15..].iter().collect::<String>(), "12 GB");
}

#[test]
fn f32_graphical_screen_reports_no_text_and_copies_nothing() {
    let w = World::new(keyboard_only());
    w.add("rack-1", PORT);
    let mut h = w.ui();
    open_console(&mut h, &w, PORT);
    w.pattern(PORT, 640, 400, 4);
    see(&mut h, "Console picture");

    tool(&mut h, "Copy text from screen");
    see(&mut h, "No text-mode screen detected.");
    assert!(!has_button(&h, "Copy to clipboard"));
    settle(&mut h);
    assert_eq!(w.clip.calls(), vec![]);
}

// ==================================================== F45 session behaviour

const SECOND: Duration = Duration::from_secs(1);

#[test]
fn f45_broken_session_is_retried_after_2_5_15_30_30_s_and_then_no_more() {
    let w = World::new(keyboard_only());
    w.add("rack-1", PORT);
    let mut h = w.ui();
    console_with_picture(&mut h, &w, PORT);
    assert_eq!(w.opens(), 1);

    // The BMC is gone: every further attempt fails the same way.
    w.rec().fail_open = Some(ErrorKind::Unreachable);
    w.drop_connection(PORT);
    see(&mut h, "Trying again in 2 s (attempt 1 of 5).");

    let mut opens = 1;
    for (n, wait) in [2u64, 5, 15, 30, 30].into_iter().enumerate() {
        see(
            &mut h,
            &format!("Trying again in {wait} s (attempt {} of 5).", n + 1),
        );
        w.clock.advance(Duration::from_secs(wait) - SECOND);
        settle(&mut h);
        assert_eq!(w.opens(), opens, "attempt {} came a second early", n + 1);
        w.clock.advance(SECOND);
        opens += 1;
        until(&mut h, "the attempt reaches the fake", |_| {
            w.opens() >= opens
        });
        settle(&mut h);
        assert_eq!(
            w.opens(),
            opens,
            "attempt {} was more than one login",
            n + 1
        );
    }
    see(&mut h, "Trying again by itself has stopped.");
    assert!(!shows(&h, "Trying again in"));
    w.clock.advance(Duration::from_secs(600));
    settle(&mut h);
    assert_eq!(w.opens(), 6, "one connect and five attempts, no more");
    // The user can still do it by hand.
    assert!(has_button(&h, "Reconnect"));
}

#[test]
fn f45_reconnect_that_works_asks_for_a_full_picture_and_starts_the_waits_afresh() {
    let w = World::new(keyboard_only());
    w.add("rack-1", PORT);
    let mut h = w.ui();
    console_with_picture(&mut h, &w, PORT);
    settle(&mut h);
    assert_eq!(w.inputs(PORT), vec![], "a first connect asks for nothing");

    w.drop_connection(PORT);
    see(&mut h, "Trying again in 2 s (attempt 1 of 5).");
    w.clock.advance(2 * SECOND);
    until(&mut h, "the full picture is asked for", |_| {
        w.inputs(PORT) == vec![Input::RequestFullFrame]
    });
    assert_eq!(w.opens(), 2);
    assert!(!shows(&h, "Trying again"));
    settle(&mut h);
    assert_eq!(w.inputs(PORT), vec![Input::RequestFullFrame], "asked once");

    // A later break begins at 2 s again, not at 5.
    w.rec().fail_open = Some(ErrorKind::Timeout);
    w.drop_connection(PORT);
    see(&mut h, "Trying again in 2 s (attempt 1 of 5).");
    w.clock.advance(2 * SECOND);
    until(&mut h, "the attempt", |_| w.opens() == 3);
    see(&mut h, "Trying again in 5 s (attempt 2 of 5).");
}

#[test]
fn f45_refused_login_on_an_attempt_ends_the_retrying() {
    for kind in [
        ErrorKind::AuthFailed,
        ErrorKind::LockedOut,
        ErrorKind::Busy,
        ErrorKind::AccessDenied,
    ] {
        let w = World::new(keyboard_only());
        w.add("rack-1", PORT);
        let mut h = w.ui();
        console_with_picture(&mut h, &w, PORT);

        w.rec().fail_open = Some(kind);
        w.drop_connection(PORT);
        see(&mut h, "Trying again in 2 s (attempt 1 of 5).");
        w.clock.advance(2 * SECOND);
        until(&mut h, "the second login", |_| w.opens() == 2);
        see(&mut h, "Trying again by itself has stopped.");
        w.clock.advance(Duration::from_secs(600));
        settle(&mut h);
        assert_eq!(w.opens(), 2, "{kind:?}: there was a third login");
    }
}

#[test]
fn f45_sessions_that_ended_otherwise_are_not_reconnected() {
    for reason in [
        EndReason::ClosedByBmc,
        EndReason::TakenOver,
        EndReason::Denied,
        EndReason::Failed(Error::new(ErrorKind::Protocol, "made-up")),
        EndReason::Failed(Error::new(ErrorKind::AuthFailed, "made-up")),
    ] {
        let w = World::new(keyboard_only());
        w.add("rack-1", PORT);
        let mut h = w.ui();
        console_with_picture(&mut h, &w, PORT);

        w.end(PORT, reason.clone());
        until(&mut h, "the end is shown", |h| has_button(h, "Reconnect"));
        assert!(!shows(&h, "Trying again"), "{reason:?}");
        w.clock.advance(Duration::from_secs(600));
        settle(&mut h);
        assert_eq!(w.opens(), 1, "{reason:?}");
    }
}

#[test]
fn f45_first_connect_that_fails_is_never_retried() {
    for kind in [ErrorKind::Unreachable, ErrorKind::Timeout] {
        let w = World::new(keyboard_only());
        w.add("rack-1", PORT);
        w.rec().fail_open = Some(kind);
        let mut h = w.ui();
        press(&mut h, "…");
        press(&mut h, "Open console window");
        until(&mut h, "the one login", |_| w.opens() == 1);
        settle(&mut h);
        w.clock.advance(Duration::from_secs(600));
        settle(&mut h);
        assert_eq!(w.opens(), 1, "{kind:?}");
        assert!(!shows(&h, "Trying again in"));
    }
}

#[test]
fn f45_leaving_by_hand_is_not_reconnected() {
    let w = World::new(keyboard_only());
    w.add("rack-1", PORT);
    let mut h = w.ui();
    console_with_picture(&mut h, &w, PORT);
    press(&mut h, "Disconnect");
    until(&mut h, "the fake got Leave", |_| {
        w.inputs(PORT).last() == Some(&Input::Leave)
    });
    w.clock.advance(Duration::from_secs(600));
    settle(&mut h);
    assert_eq!(w.opens(), 1);
}

#[test]
fn f45_idle_console_counts_down_and_is_left_cleanly() {
    let w = World::new(keyboard_only());
    w.prefs(|p| p.idle_minutes = 3);
    w.add("rack-1", PORT);
    let mut h = w.ui();
    console_with_focus(&mut h, &w, PORT);

    // Two minutes in: nothing yet. The countdown is the last 60 s.
    w.clock.advance(Duration::from_secs(119));
    settle(&mut h);
    assert!(!shows(&h, "Nobody has used this console"));
    w.clock.advance(Duration::from_secs(11));
    see(&mut h, "Nobody has used this console: it is left in 50 s.");

    // "Stay connected" starts the three minutes afresh.
    press(&mut h, "Stay connected");
    assert!(!shows(&h, "Nobody has used this console"));
    w.clock.advance(Duration::from_secs(119));
    settle(&mut h);
    assert!(!shows(&h, "Nobody has used this console"));
    focus_picture(&mut h);

    // So does a key.
    h.key_down(Key::A);
    h.key_up(Key::A);
    until(&mut h, "the key arrives", |_| {
        w.inputs(PORT).ends_with(&tap(0x04))
    });
    w.clock.advance(Duration::from_secs(119));
    settle(&mut h);
    assert!(!shows(&h, "Nobody has used this console"));
    assert!(!w.inputs(PORT).contains(&Input::Leave));

    w.clock.advance(Duration::from_secs(31));
    see(&mut h, "Nobody has used this console: it is left in 30 s.");
    w.clock.advance(Duration::from_secs(29));
    settle(&mut h);
    assert!(
        !w.inputs(PORT).contains(&Input::Leave),
        "left a second early"
    );
    w.clock.advance(SECOND);
    until(&mut h, "the fake got Leave", |_| {
        w.inputs(PORT).last() == Some(&Input::Leave)
    });
    see(&mut h, "It was left because nobody used it for 3 minutes.");
    // A clean goodbye: keys released, then Leave, and the session was not
    // just dropped.
    let inputs = w.inputs(PORT);
    assert_eq!(
        inputs[inputs.len() - 2..],
        [Input::ReleaseAll, Input::Leave]
    );
    assert_eq!(inputs.iter().filter(|i| **i == Input::Leave).count(), 1);
    assert!(
        !w.rec()
            .calls
            .iter()
            .any(|c| c.starts_with("console-dropped")),
        "{:?}",
        w.rec().calls
    );
    until(&mut h, "the leave is audited", |_| {
        w.audit_of(Action::Leave).len() == 1
    });
    assert!(w.audit_of(Action::Leave)[0].is_ok());

    // Being left for idleness is not a broken session.
    w.clock.advance(Duration::from_secs(600));
    settle(&mut h);
    assert_eq!(w.opens(), 1);
}

#[test]
fn f45_idle_limit_can_be_switched_off() {
    let w = World::new(keyboard_only());
    w.prefs(|p| p.idle_minutes = 0);
    w.add("rack-1", PORT);
    let mut h = w.ui();
    console_with_picture(&mut h, &w, PORT);
    w.clock.advance(Duration::from_secs(48 * 3600));
    settle(&mut h);
    assert_eq!(w.inputs(PORT), vec![]);
    assert!(!shows(&h, "Nobody has used this console"));
}

#[test]
fn f45_default_idle_limit_is_30_minutes() {
    let w = World::new(keyboard_only());
    w.add("rack-1", PORT);
    let mut h = w.ui();
    console_with_picture(&mut h, &w, PORT);
    w.clock.advance(Duration::from_secs(29 * 60 - 1));
    settle(&mut h);
    assert!(!shows(&h, "Nobody has used this console"));
    w.clock.advance(Duration::from_secs(60));
    settle(&mut h);
    assert!(shows(&h, "Nobody has used this console"));
    assert_eq!(w.inputs(PORT), vec![]);
    w.clock.advance(SECOND);
    until(&mut h, "the fake got Leave", |_| {
        w.inputs(PORT).last() == Some(&Input::Leave)
    });
}

#[test]
fn f45_hidden_window_takes_pictures_but_uploads_no_texture() {
    let w = World::new(keyboard_only());
    let folder = w.folder("rec");
    w.prefs(|p| p.recording_dir = Some(folder.to_str().unwrap().to_owned()));
    let bmc = w.add("rack-1", PORT);
    let mut h = w.ui();
    console_with_picture(&mut h, &w, PORT);
    tool(&mut h, "Start recording");
    until(&mut h, "recording", |h| {
        h.state().recorded_frames(&bmc.id) == Some(1)
    });
    let uploads = |h: &Ui| h.state().console_facts(&bmc.id).unwrap().uploads;

    // The twin: shown, a new picture is uploaded.
    let shown = uploads(&h);
    w.pattern(PORT, 64, 48, 20);
    until(&mut h, "an upload", |h| uploads(h) > shown);

    h.state_mut().set_console_hidden(&bmc.id, true);
    pump(&mut h, 2);
    let hidden = uploads(&h);
    for seed in 30..33 {
        w.pattern(PORT, 64, 48, seed);
        // The picture is still taken in: the recording grows.
        let want = seed as u64 - 30 + 3;
        until(&mut h, "the hidden window records", |h| {
            h.state().recorded_frames(&bmc.id) == Some(want)
        });
    }
    settle(&mut h);
    assert_eq!(uploads(&h), hidden, "a hidden window uploaded textures");

    h.state_mut().set_console_hidden(&bmc.id, false);
    until(&mut h, "an upload once it shows again", |h| {
        uploads(h) > hidden
    });
}

// ================================================================= F44 wall

#[test]
fn f44_wall_has_a_tile_per_console_that_sends_nothing_and_focuses_on_click() {
    let w = World::new(keyboard_and_mouse());
    let ports = [4001u16, 4002, 4003];
    let mut bmcs = Vec::new();
    for (n, port) in ports.iter().enumerate() {
        bmcs.push(w.add(&format!("rack-{}", n + 1), *port));
    }
    // Small windows, so that they do not cover the wall.
    let file = GeometryStore::file_beside(&w.paths.config_file());
    let mut store = GeometryStore::load(&file);
    for bmc in &bmcs {
        store
            .set(
                &bmc.id,
                Geometry {
                    x: 0.0,
                    y: 0.0,
                    width: 260.0,
                    height: 200.0,
                },
            )
            .unwrap();
    }
    let mut h = w.ui();
    for index in 0..ports.len() {
        h.query_all_by_role_and_label(Role::Button, "…")
            .nth(index)
            .unwrap()
            .click_accesskit();
        pump(&mut h, 4);
        h.get_by_role_and_label(Role::Button, "Open console window")
            .click_accesskit();
        pump(&mut h, 4);
    }
    until(&mut h, "three consoles", |_| w.rec().screens.len() == 3);
    for (n, port) in ports.iter().enumerate() {
        w.pattern(*port, 64, 48, n as u32);
    }
    until(&mut h, "three pictures", |h| {
        h.query_all_by_label("Console picture").count() == 3
    });
    assert!(!has_button(&h, "Show console rack-1"), "no wall yet");

    h.get_by_role_and_label(Role::Button, "View")
        .click_accesskit();
    pump(&mut h, 4);
    h.get_by_role_and_label(Role::CheckBox, "Wall")
        .click_accesskit();
    see(&mut h, "Wall of consoles");
    for n in 1..=3 {
        assert_eq!(
            h.query_all_by_role_and_label(Role::Button, &format!("Show console rack-{n}"))
                .count(),
            1
        );
    }
    assert_eq!(h.query_all_by_label_contains("Show console ").count(), 3);
    settle(&mut h);
    let before: Vec<Vec<Input>> = ports.iter().map(|p| w.inputs(*p)).collect();
    assert_eq!(h.state().focus_requests(), Vec::<String>::new());

    // Keys and wheel while the pointer is on a tile, then clicks on it.
    for (n, bmc) in bmcs.iter().enumerate() {
        let label = format!("Show console rack-{}", n + 1);
        let centre = h
            .get_by_role_and_label(Role::Button, &label)
            .rect()
            .center();
        h.hover_at(centre);
        pump(&mut h, 2);
        h.key_down(Key::A);
        h.key_up(Key::A);
        h.event(egui::Event::MouseWheel {
            unit: egui::MouseWheelUnit::Line,
            delta: egui::vec2(0.0, 1.0),
            phase: egui::TouchPhase::Move,
            source: egui::MouseWheelSource::Wheel,
            modifiers: Modifiers::NONE,
        });
        h.event(egui::Event::Paste("abc".into()));
        pump(&mut h, 4);
        h.get_by_role_and_label(Role::Button, &label)
            .click_accesskit();
        pump(&mut h, 4);
        assert_eq!(
            h.state().focus_requests().last(),
            Some(&bmc.id),
            "the click asks for that console's window"
        );
    }
    assert_eq!(h.state().focus_requests().len(), 3);
    settle(&mut h);
    let after: Vec<Vec<Input>> = ports.iter().map(|p| w.inputs(*p)).collect();
    assert_eq!(after, before, "a tile sent input to a machine");
}

#[test]
fn f44_window_place_is_written_to_disk_per_bmc_and_used_again() {
    let w = World::new(keyboard_only());
    let bmc = w.add("rack-1", PORT);
    let file = GeometryStore::file_beside(&w.paths.config_file());
    assert!(!file.exists());
    {
        let mut h = w.ui();
        console_with_picture(&mut h, &w, PORT);
        // The place is saved once it has stood still for half a second.
        until(&mut h, "the place is on disk", |_| {
            GeometryStore::load(&file).get(&bmc.id).is_some()
        });
        let saved = GeometryStore::load(&file).get(&bmc.id).unwrap();
        assert!(saved.width > 300.0 && saved.height > 200.0, "{saved:?}");
        assert_ne!((saved.width, saved.height), (612.0, 431.0));
        press(&mut h, "Disconnect");
        until(&mut h, "the fake got Leave", |_| {
            w.inputs(PORT).last() == Some(&Input::Leave)
        });
    }

    // Another size is on disk when the application starts the next time.
    let mut store = GeometryStore::load(&file);
    let mut place = store.get(&bmc.id).unwrap();
    place.width = 612.0;
    place.height = 431.0;
    store.set(&bmc.id, place).unwrap();
    w.rec().screens.clear();
    let mut h = w.ui();
    console_with_picture(&mut h, &w, PORT);
    // What the window measures now is what it was given: were the stored
    // size ignored, the default would be measured and written back.
    std::thread::sleep(Duration::from_millis(700));
    settle(&mut h);
    let again = GeometryStore::load(&file).get(&bmc.id).unwrap();
    assert_eq!((again.width, again.height), (612.0, 431.0), "{again:?}");
}

#[test]
fn a_narrow_console_keeps_its_bar_in_one_row() {
    let w = World::new(keyboard_only());
    let bmc = w.add("rack-1", PORT);
    let place = Geometry {
        x: 16.0,
        y: 16.0,
        width: 440.0,
        height: 480.0,
    };
    let file = GeometryStore::file_beside(&w.paths.config_file());
    GeometryStore::load(&file).set(&bmc.id, place).unwrap();
    let mut h = w.ui();
    console_with_picture(&mut h, &w, PORT);
    settle(&mut h);

    let rect = |h: &Ui, role: Role, label: &str| {
        h.get_by_role_and_label(role, label)
            .accesskit_node()
            .raw_bounds()
            .unwrap()
    };
    // One row: everything in the bar stands at the same height, and the
    // picture starts right under it.
    let first = rect(&h, Role::Button, "Disconnect");
    for label in ["Send keys", "More"] {
        let other = rect(&h, Role::Button, label);
        assert!((other.y0 - first.y0).abs() < 1.0, "{label}: {other:?}");
    }
    let picture = h
        .get_by_label("Console picture")
        .accesskit_node()
        .raw_bounds()
        .unwrap();
    assert!(picture.y0 - first.y1 < 24.0, "{first:?} {picture:?}");
    // Nothing made the window wider than it was opened.
    assert!(picture.x1 - picture.x0 <= 440.0, "{picture:?}");

    // What does not fit is not in the bar, and is in the menu.
    for label in [DOCK, "Paste as keystrokes", "Tools", "Macros"] {
        assert!(!has_button(&h, label), "{label}");
    }
    press(&mut h, "More");
    for label in [DOCK, "Paste as keystrokes", "Tools", "Macros", "Fit"] {
        assert!(has_button(&h, label), "{label}");
    }
    h.get_by_label("Do not send keys or pointer");
    h.get_by_label("Show sent keys");
    press(&mut h, DOCK);
    until(&mut h, "the window is gone", |h| {
        !shows(h, "Console picture")
    });
    h.get_by_label("Live picture of rack-1");
    assert!(!w.inputs(PORT).contains(&Input::Leave));
}

// ================================================================ sent keys

fn type_key(h: &mut Ui, w: &World, key: Key, usage: u8) {
    h.key_down(key);
    h.key_up(key);
    until(h, "the key arrives", |_| {
        w.inputs(PORT).ends_with(&tap(usage))
    });
}

#[test]
fn a_sent_key_shows_once_the_driver_wrote_it_and_goes_away() {
    let w = World::new(keyboard_only());
    w.add("rack-1", PORT);
    let mut h = w.ui();
    console_with_focus(&mut h, &w, PORT);
    assert!(!shows(&h, "Sent:"), "nothing was typed yet");

    type_key(&mut h, &w, Key::A, 0x04);
    see(&mut h, "Sent: A");
    h.key_down(Key::F2);
    h.key_up(Key::F2);
    see(&mut h, "Sent: F2");
    // Two small marks side by side at the top left of the picture, each as
    // large as its text and no larger.
    let picture = h.get_by_label("Console picture").rect();
    let (a, f2) = (
        h.get_by_label("Sent: A").rect(),
        h.get_by_label("Sent: F2").rect(),
    );
    for mark in [a, f2] {
        assert!(picture.contains_rect(mark), "{mark:?} in {picture:?}");
        assert!(mark.height() < 30.0 && mark.width() < 60.0, "{mark:?}");
        assert!(mark.top() - picture.top() < 10.0, "{mark:?} in {picture:?}");
    }
    assert!(a.left() - picture.left() < 10.0 && f2.left() > a.right());

    // It stays for a moment and goes by itself.
    w.clock.advance(Duration::from_millis(1500));
    pump(&mut h, 4);
    assert!(shows(&h, "Sent: A"));
    w.clock.advance(Duration::from_millis(200));
    pump(&mut h, 4);
    assert!(!shows(&h, "Sent:"), "{:?}", texts(&h));

    // A press the driver took but did not write to the BMC is not shown:
    // the line says "sent", not "pressed".
    w.rec().keys_unconfirmed = true;
    type_key(&mut h, &w, Key::B, 0x05);
    settle(&mut h);
    assert!(!shows(&h, "Sent:"), "{:?}", texts(&h));

    // And the next one that was written shows again, alone.
    w.rec().keys_unconfirmed = false;
    type_key(&mut h, &w, Key::C, 0x06);
    see(&mut h, "Sent: C");
    assert!(!shows(&h, "Sent: B"));
}

#[test]
fn sent_keys_are_on_by_default_and_the_switch_is_kept() {
    let w = World::new(keyboard_only());
    w.add("rack-1", PORT);
    let mut h = w.ui();
    console_with_focus(&mut h, &w, PORT);
    assert!(!w.config_on_disk().console.sent_keys_off);

    h.get_by_label("Show sent keys").click();
    until(&mut h, "the choice is on disk", |_| {
        w.config_on_disk().console.sent_keys_off
    });
    focus_picture(&mut h);
    type_key(&mut h, &w, Key::A, 0x04);
    settle(&mut h);
    assert!(!shows(&h, "Sent:"), "{:?}", texts(&h));

    // Another start of the program reads the same choice. The first
    // console's screen goes first, so that the picture below is given to
    // the new one.
    drop(h);
    w.rec().screens.remove(&PORT);
    let mut h = w.ui();
    console_with_focus(&mut h, &w, PORT);
    type_key(&mut h, &w, Key::D, 0x07);
    settle(&mut h);
    assert!(!shows(&h, "Sent:"), "{:?}", texts(&h));

    h.get_by_label("Show sent keys").click();
    until(&mut h, "the choice is on disk", |_| {
        !w.config_on_disk().console.sent_keys_off
    });
    focus_picture(&mut h);
    type_key(&mut h, &w, Key::E, 0x08);
    see(&mut h, "Sent: E");
    assert!(!shows(&h, "Sent: D"), "what was typed while off stays off");
}

#[test]
fn a_typed_secret_and_a_pasted_text_never_show_as_sent_keys() {
    let w = world_with_secret(SECRET);
    let mut h = w.ui();
    console_with_focus(&mut h, &w, PORT);

    pick_secret(&mut h, "boot-pass");
    see(&mut h, "Type it");
    h.get_by_role_and_label(Role::Button, "Type it").click();
    until(&mut h, "the secret is typed", |h| {
        assert!(!shows(h, "Sent:"), "{:?}", texts(h));
        shows(h, "Typed the secret \"boot-pass\": 9 of 9 characters.")
    });
    for _ in 0..30 {
        pump(&mut h, 1);
        assert!(!shows(&h, "Sent:"), "{:?}", texts(&h));
    }
    assert!(w.inputs(PORT).ends_with(&secret_keys()));

    focus_picture(&mut h);
    h.event(egui::Event::Paste("zq".into()));
    until(&mut h, "the text is typed", |h| {
        assert!(!shows(h, "Sent:"), "{:?}", texts(h));
        shows(h, "Typed 2 of 2 characters.")
    });
    for _ in 0..30 {
        pump(&mut h, 1);
        assert!(!shows(&h, "Sent:"), "{:?}", texts(&h));
    }

    // The twin: in this very console a key typed by hand does show, so the
    // silence above is not a fake that confirms nothing.
    focus_picture(&mut h);
    type_key(&mut h, &w, Key::A, 0x04);
    see(&mut h, "Sent: A");
}

// ============================================== settings before the console

/// Whether the console settings lie before the console window, both drawn
/// inside the test's one surface.
fn settings_lie_in_front(h: &Ui) -> bool {
    let picture = h.get_by_label("Console picture").rect();
    let field = h.get_by_label("Folder for screenshots").rect();
    h.ctx.memory(|m| {
        let windows: Vec<(usize, egui::Rect)> = m
            .layer_ids()
            .enumerate()
            .filter(|(_, l)| l.order == egui::Order::Middle)
            .filter_map(|(n, l)| Some((n, m.area_rect(l.id)?)))
            .collect();
        let console = windows
            .iter()
            .find(|(_, r)| r.contains_rect(picture))
            .expect("the console window");
        let settings = windows
            .iter()
            .find(|(n, r)| *n != console.0 && r.contains_rect(field))
            .expect("the settings window");
        settings.0 > console.0
    })
}

/// Tools -> Console settings…, the entry in the console's own menu (the
/// main window has a button of the same name).
fn settings_from_the_console(h: &mut Ui) {
    press(h, "Tools");
    let sidebar = h.get_by_label("Console picture").rect().left();
    let entry = h
        .get_all_by_role_and_label(Role::Button, "Settings…")
        .find(|n| n.rect().left() >= sidebar)
        .expect("the entry in the console's menu");
    entry.click();
    pump(h, 4);
}

#[test]
fn console_settings_asked_from_a_console_come_before_it_every_time() {
    let w = World::new(keyboard_only());
    w.add("rack-1", PORT);
    let mut h = w.ui();
    console_with_picture(&mut h, &w, PORT);

    settings_from_the_console(&mut h);
    see(&mut h, "Folder for screenshots");
    pump(&mut h, 4);
    assert!(settings_lie_in_front(&h));

    // The console is used again and lies on top.
    focus_picture(&mut h);
    until(&mut h, "the console is on top", |h| {
        !settings_lie_in_front(h)
    });

    // Asked for again while still open: forward again, not left behind.
    settings_from_the_console(&mut h);
    until(&mut h, "the settings are on top", settings_lie_in_front);
}

/// Two clicks in one frame: the test window's clock moves a quarter of a
/// second per event, too coarse for two clicks to be one double click.
fn double_click(h: &mut Ui, label: &str) {
    let at = h.get_by_label(label).rect().center();
    let events = &mut h.input_mut().events;
    events.push(egui::Event::PointerMoved(at));
    for pressed in [true, false, true, false] {
        events.push(egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::default(),
        });
    }
}

/// In both layouts: one click on an entry opens nothing, a double click
/// its console.
#[test]
fn a_double_click_on_an_entry_opens_its_console() {
    for layout in ["Grid", "List"] {
        let w = World::new(keyboard_only());
        w.add("rack-1", PORT);
        let mut h = w.ui();
        if layout == "List" {
            press(&mut h, "List");
        }

        h.get_by_label("rack-1").click();
        settle(&mut h);
        assert!(!w.rec().screens.contains_key(&PORT), "{layout}");

        std::thread::sleep(Duration::from_millis(700));
        pump(&mut h, 4);
        double_click(&mut h, "rack-1");
        until(&mut h, "the fake has a console", |_| {
            w.rec().screens.contains_key(&PORT)
        });
        w.pattern(PORT, 64, 48, 1);
        see(&mut h, "Console picture");
    }
}

const READ_ONLY: &str = "Read-only: you see the picture, but keyboard and mouse are not sent.";
const RESERVED: &str = "Read-only for now: the BMC keeps full access for an earlier session";

#[test]
fn read_only_because_of_a_lost_session_says_so_until_access_comes() {
    let w = World::new(keyboard_only());
    w.add("rack-1", PORT);
    let mut h = w.ui();
    console_with_picture(&mut h, &w, PORT);
    w.says(PORT, Event::Access(Access::ReadOnly));
    see(&mut h, READ_ONLY);
    assert!(!shows(&h, RESERVED));

    w.says(PORT, Event::AccessReserved);
    see(&mut h, RESERVED);
    assert!(!shows(&h, READ_ONLY), "one reason, not two");

    w.says(PORT, Event::Access(Access::Full));
    until(&mut h, "the notice goes", |h| !shows(h, RESERVED));
    assert!(!shows(&h, READ_ONLY));

    // Read-only for another reason later is not blamed on the lost session.
    w.says(PORT, Event::Access(Access::ReadOnly));
    see(&mut h, READ_ONLY);
    assert!(!shows(&h, RESERVED));
}

/// How often a text is on screen.
fn times(h: &Ui, text: &str) -> usize {
    h.query_all_by_label_contains(text).count()
}

#[test]
fn a_picture_that_is_not_the_hosts_says_so_over_the_picture() {
    const NO_SIGNAL: &str = "No video signal (the machine may be off)";
    const RECONNECTING: &str = "Connection lost, taking up the session again";
    let w = World::new(keyboard_only());
    w.add("rack-1", PORT);
    let mut h = w.ui();
    console_with_picture(&mut h, &w, PORT);
    w.says(PORT, Event::Phase(bmcview_driver_api::Phase::Live));
    pump(&mut h, 6);
    assert_eq!((times(&h, NO_SIGNAL), times(&h, RECONNECTING)), (0, 0));

    // Once in the status line, once over the picture.
    let over_the_picture = |h: &Ui, text: &str| {
        let picture = h.get_by_label("Console picture").rect();
        h.query_all_by_label_contains(text)
            .filter(|n| picture.contains(n.rect().center()))
            .count()
    };
    w.says(PORT, Event::Phase(bmcview_driver_api::Phase::NoSignal));
    until(&mut h, "no signal shown", |h| times(h, NO_SIGNAL) == 2);
    assert_eq!(over_the_picture(&h, NO_SIGNAL), 1);

    w.says(PORT, Event::Phase(bmcview_driver_api::Phase::Reconnecting));
    until(&mut h, "reconnecting shown", |h| {
        times(h, RECONNECTING) == 2
    });
    assert_eq!(over_the_picture(&h, RECONNECTING), 1);
    assert_eq!(times(&h, NO_SIGNAL), 0);

    w.says(PORT, Event::Phase(bmcview_driver_api::Phase::Live));
    until(&mut h, "the veil goes", |h| times(h, RECONNECTING) == 0);
}

const DOCK: &str = "Close window, keep connected";
/// The badge of the fake driver.
const TYPE_NAME: &str = "FK";

/// The window can go while the session stays: the picture is then on the
/// entry, the window comes back by opening the console again, and the
/// session ends from the entry's menu.
#[test]
fn a_console_without_its_window_keeps_running_on_the_entry() {
    let w = World::new(keyboard_only());
    let bmc = w.add("rack-1", PORT);
    let mut h = w.ui();
    console_with_focus(&mut h, &w, PORT);
    let uploads = |h: &Ui| h.state().console_facts(&bmc.id).unwrap().uploads;

    // A key is held when the window goes: the machine gets it back.
    h.key_down(Key::B);
    pump(&mut h, 4);
    assert_eq!(w.inputs(PORT).last(), Some(&key(0x05, true)));
    press(&mut h, DOCK);
    until(&mut h, "the held key is released", |_| {
        w.inputs(PORT).last() == Some(&Input::ReleaseAll)
    });

    // The window is gone, the session is not.
    assert!(!shows(&h, "Console picture"));
    assert!(!has_button(&h, DOCK));
    settle(&mut h);
    assert!(!w.inputs(PORT).contains(&Input::Leave));
    assert_eq!(w.opens(), 1);

    // New pictures arrive on the entry.
    h.get_by_label("Live picture of rack-1");
    let before = uploads(&h);
    w.pattern(PORT, 64, 48, 7);
    until(&mut h, "the entry shows the new picture", |h| {
        uploads(h) > before
    });

    // Nothing typed in the main window reaches the machine.
    let sent = w.inputs(PORT).len();
    h.key_down(Key::A);
    h.key_up(Key::A);
    settle(&mut h);
    assert_eq!(w.inputs(PORT).len(), sent);

    // Opening the console again is the same session in its window.
    std::thread::sleep(Duration::from_millis(700));
    pump(&mut h, 4);
    double_click(&mut h, "rack-1");
    see(&mut h, "Console picture");
    assert!(has_button(&h, DOCK));
    assert_eq!(w.opens(), 1, "no second session");

    // Without its window the session is ended from the entry.
    press(&mut h, DOCK);
    assert!(!shows(&h, "Console picture"));
    h.get_by_role_and_label(Role::Button, "…").click_accesskit();
    pump(&mut h, 4);
    press(&mut h, "Disconnect");
    until(&mut h, "the fake got Leave", |_| {
        w.inputs(PORT).last() == Some(&Input::Leave)
    });
    assert!(h.state().console_facts(&bmc.id).is_none());
    assert!(!shows(&h, "Live picture of rack-1"));
}

/// "Connect" shows the console on its entry and opens no window; the
/// window is a double click away and is the same session.
#[test]
fn connect_shows_the_console_on_the_entry_and_a_double_click_opens_its_window() {
    let w = World::new(keyboard_only());
    let bmc = w.add("rack-1", PORT);
    let mut h = w.ui();
    let in_window = |h: &Ui| h.state().console_facts(&bmc.id).unwrap().in_window;

    press(&mut h, "…");
    press(&mut h, "Connect");
    until(&mut h, "the fake has a console", |_| {
        w.rec().screens.contains_key(&PORT)
    });
    w.pattern(PORT, 64, 48, 1);
    see(&mut h, "Live picture of rack-1");
    assert!(!in_window(&h));
    assert!(!shows(&h, "Console picture"), "a window opened");
    assert!(!has_button(&h, DOCK));

    // Nothing typed in the main window reaches the machine.
    h.key_down(Key::A);
    h.key_up(Key::A);
    settle(&mut h);
    assert!(w.inputs(PORT).is_empty(), "{:?}", w.inputs(PORT));

    // "Connect" once more changes nothing: one session, still no window.
    press(&mut h, "…");
    press(&mut h, "Connect");
    settle(&mut h);
    assert_eq!(w.opens(), 1);
    assert!(!in_window(&h));

    std::thread::sleep(Duration::from_millis(700));
    pump(&mut h, 4);
    double_click(&mut h, "rack-1");
    see(&mut h, "Console picture");
    assert!(in_window(&h));
    assert_eq!(w.opens(), 1, "no second session");
    assert!(!w.inputs(PORT).contains(&Input::Leave));
}

/// With "Open consoles in tabs" a console is a tab of the main window:
/// the same session, the same bar, no window of its own.
#[test]
fn with_the_setting_a_console_opens_as_a_tab_of_the_main_window() {
    let w = World::new(keyboard_only());
    let bmc = w.add("rack-1", PORT);
    let mut h = w.ui();
    press(&mut h, "File");
    press(&mut h, "Settings…");
    h.get_by_role_and_label(Role::CheckBox, "Open consoles in tabs")
        .click();
    settle(&mut h);
    h.state_mut().close_settings();
    settle(&mut h);
    assert!(h.state().config().settings.console_tabs);
    assert!(!has_button(&h, "BMCs"), "tabs without a console");

    press(&mut h, "…");
    press(&mut h, "Open console window");
    until(&mut h, "the fake has a console", |_| {
        w.rec().screens.contains_key(&PORT)
    });
    w.pattern(PORT, 64, 48, 1);
    see(&mut h, "Console picture");
    assert!(h.state().console_facts(&bmc.id).unwrap().in_window);
    // The tab has the place of the list.
    assert!(has_button(&h, "BMCs"));
    assert!(has_button(&h, "rack-1"));
    assert!(!has_button(&h, "Add BMC"));
    assert!(!shows(&h, "Live picture of rack-1"));
    // The picture has the width of the main window, not of a small window.
    let picture = h.get_by_label("Console picture").rect();
    let tab = h.get_by_role_and_label(Role::Button, "BMCs").rect();
    assert!(picture.top() > tab.bottom(), "{picture:?} under {tab:?}");

    // What is typed reaches the machine.
    focus_picture(&mut h);
    h.key_down(Key::A);
    h.key_up(Key::A);
    until(&mut h, "the key arrived", |_| !w.inputs(PORT).is_empty());

    // The list is one tab away and the session goes on.
    press(&mut h, "BMCs");
    assert!(has_button(&h, "Add BMC"));
    assert!(!shows(&h, "Console picture"));
    let typed = w.inputs(PORT).len();
    h.key_down(Key::B);
    h.key_up(Key::B);
    settle(&mut h);
    assert_eq!(w.inputs(PORT).len(), typed, "typed into a hidden tab");
    assert!(!w.inputs(PORT).contains(&Input::Leave));

    // Back on its tab; from there to the card and the tabs are gone.
    press(&mut h, "rack-1");
    see(&mut h, "Console picture");
    press(&mut h, "Close tab, keep connected");
    see(&mut h, "Live picture of rack-1");
    assert!(!has_button(&h, "BMCs"));
    assert!(!h.state().console_facts(&bmc.id).unwrap().in_window);

    // A double click brings the tab back, chosen; Disconnect ends it.
    std::thread::sleep(Duration::from_millis(700));
    pump(&mut h, 4);
    double_click(&mut h, "rack-1");
    see(&mut h, "Console picture");
    assert_eq!(w.opens(), 1, "one session all along");
    press(&mut h, "Disconnect");
    until(&mut h, "the fake got Leave", |_| {
        w.inputs(PORT).last() == Some(&Input::Leave)
    });
    settle(&mut h);
    assert!(!has_button(&h, "BMCs"));
    assert!(has_button(&h, "Add BMC"));
}

/// The menu has the window too, for a console that runs on its entry and
/// for one that does not run yet.
#[test]
fn the_menu_opens_the_console_window_as_well() {
    let w = World::new(keyboard_only());
    let bmc = w.add("rack-1", PORT);
    let mut h = w.ui();
    press(&mut h, "…");
    press(&mut h, "Connect");
    until(&mut h, "the fake has a console", |_| {
        w.rec().screens.contains_key(&PORT)
    });
    w.pattern(PORT, 64, 48, 1);
    see(&mut h, "Live picture of rack-1");
    press(&mut h, "…");
    press(&mut h, "Open console window");
    see(&mut h, "Console picture");
    assert!(h.state().console_facts(&bmc.id).unwrap().in_window);
    assert_eq!(w.opens(), 1, "no second session");
}

/// A table row has no room for a picture: there "Connect" opens the
/// window, and the menu does not offer the same thing twice.
#[test]
fn in_the_table_connect_opens_the_window() {
    let w = World::new(keyboard_only());
    let bmc = w.add("rack-1", PORT);
    let mut h = w.ui();
    press(&mut h, "List");
    press(&mut h, "…");
    assert!(!has_button(&h, "Open console window"));
    press(&mut h, "Connect");
    until(&mut h, "the fake has a console", |_| {
        w.rec().screens.contains_key(&PORT)
    });
    w.pattern(PORT, 64, 48, 1);
    see(&mut h, "Console picture");
    assert!(h.state().console_facts(&bmc.id).unwrap().in_window);
}

/// Somebody who asks to join gets an answer only from the console window,
/// and the BMC does not wait long: the window comes by itself.
#[test]
fn a_request_to_join_brings_the_window_of_a_console_on_its_entry() {
    let w = World::new(keyboard_only());
    let bmc = w.add("rack-1", PORT);
    let mut h = w.ui();
    press(&mut h, "…");
    press(&mut h, "Connect");
    until(&mut h, "the fake has a console", |_| {
        w.rec().screens.contains_key(&PORT)
    });
    w.pattern(PORT, 64, 48, 1);
    see(&mut h, "Live picture of rack-1");
    assert!(!has_button(&h, "Allow read-only"));
    w.says(
        PORT,
        Event::ShareRequest {
            request: 7,
            user: "eve".into(),
            address: "192.0.2.9".into(),
        },
    );
    until(&mut h, "the question shows", |h| {
        has_button(h, "Allow read-only")
    });
    assert!(h.state().console_facts(&bmc.id).unwrap().in_window);
}

/// A card names the entry and its address; the type is a mark next to the
/// menu, with its name for whoever cannot see the mark.
#[test]
fn a_card_shows_the_type_as_a_mark_and_no_login_or_certificate() {
    let w = World::new(keyboard_only());
    w.add("rack-1", PORT);
    let mut h = w.ui();
    pump(&mut h, 4);
    let on_screen = texts(&h);
    for gone in ["password", "ertificate", "keychain"] {
        assert!(
            !on_screen.iter().any(|t| t.contains(gone)),
            "{gone:?} on a card: {on_screen:?}"
        );
    }
    let mark = h.get_by_label(TYPE_NAME).rect();
    let menu = h.get_by_role_and_label(Role::Button, "…").rect();
    assert!(mark.right() <= menu.left(), "{mark:?} {menu:?}");
    assert!((mark.center().y - menu.center().y).abs() < 6.0);
}
