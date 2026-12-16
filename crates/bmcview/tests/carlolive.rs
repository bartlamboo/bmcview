//! The window against a real inventory server and real BMCs. Never part of
//! a normal test run: it is ignored and does nothing without its
//! environment.
//!
//! ```text
//! BMCVIEW_LIVE_URL    address of the server (https)
//! BMCVIEW_LIVE_USER   account on the server
//! BMCVIEW_LIVE_PASS   its password (memory only)
//! BMCVIEW_LIVE_MAC    MAC address of the one BMC this run may touch
//! BMCVIEW_LIVE_DIR    data directory, kept between steps (accepted
//!                     certificates live there)
//! BMCVIEW_LIVE_STEP   menu | console | card | refresh | led-on | led-off |
//!                     mount | mount-url | serial | input | install
//! BMCVIEW_LIVE_ISO    image file for the steps `mount` and `install`
//! BMCVIEW_LIVE_IMAGE_URL  address the BMC fetches, for `mount-url`
//! BMCVIEW_LIVE_INPUT  for `input`: commands separated by `;` —
//!                     shot:<name>  wait:<ms>  key:<name>
//!                     move:<x>,<y>  click:<x>,<y>  (fractions of the picture)
//! BMCVIEW_LIVE_SHOTS  for `install`: console pictures to take
//! BMCVIEW_LIVE_EVERY  for `install`: seconds between them (25)
//! BMCVIEW_LIVE_LOG    a file for the debug log of the run
//! ```
//!
//! The background check is switched off before the window exists, so the
//! entries of the list that are not asked for are never dialled. Every step
//! narrows the list to one entry first and stops when it is not exactly one.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bmcview::{Deps, MainUi};
use bmcview_carlo::CarloConnector;
use bmcview_core::audit::{AuditLog, Filter};
use bmcview_core::config::Config;
use bmcview_core::paths::Paths;
use bmcview_core::remote::{Connector, Context, RemoteDef, remote_entry};
use bmcview_core::secrets::{MemoryStore, Secret, SecretStore};
use bmcview_core::tofu::PinStore;
use eframe::egui;
use eframe::egui::accesskit::Role;
use eframe::egui::{Key, Modifiers};
use egui_kittest::Harness;
use egui_kittest::kittest::{NodeT, Queryable};

type Ui = Harness<'static, MainUi>;

fn env(key: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| panic!("{key} is not set"))
}

fn pump(h: &mut Ui, frames: usize) {
    for _ in 0..frames {
        h.step();
    }
}

fn settle(h: &mut Ui, time: Duration) {
    let end = Instant::now() + time;
    while Instant::now() < end {
        h.step();
        std::thread::sleep(Duration::from_millis(15));
    }
}

fn buttons(h: &Ui) -> Vec<String> {
    h.query_all_by_role(Role::Button)
        .filter_map(|n| n.accesskit_node().label())
        .collect()
}

fn texts(h: &Ui) -> Vec<String> {
    h.query_all_by_role(Role::Label)
        .filter_map(|n| n.accesskit_node().value().or(n.accesskit_node().label()))
        .collect()
}

fn until(h: &mut Ui, secs: u64, what: &str, done: impl Fn(&Ui) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        h.step();
        if done(h) {
            pump(h, 3);
            return;
        }
        if Instant::now() >= deadline {
            panic!(
                "never happened: {what}\nbuttons: {:?}\ntexts: {:?}",
                buttons(h),
                texts(h)
            );
        }
        std::thread::sleep(Duration::from_millis(15));
    }
}

fn shows(h: &Ui, text: &str) -> bool {
    h.query_all_by_label_contains(text).next().is_some()
}

fn has(h: &Ui, label: &str) -> bool {
    h.query_all_by_role_and_label(Role::Button, label)
        .next()
        .is_some()
}

fn press(h: &mut Ui, label: &str) {
    if !has(h, label) {
        panic!("no button {label:?}; buttons: {:?}", buttons(h));
    }
    h.get_by_role_and_label(Role::Button, label).click();
    pump(h, 4);
}

/// Chooses a part of the main window in its Go menu.
fn go(h: &mut Ui, label: &str) {
    // What is set up once is a page of the settings window; the rest is a
    // part of the main window.
    if matches!(
        label,
        "Network" | "Servers" | "Credential profiles" | "Import and export"
    ) {
        press(h, "File");
        press(h, "Settings…");
        press(h, label);
    } else {
        h.state_mut().close_settings();
        press(h, "Go");
        press(h, label);
    }
}

/// Replaces what the text field with this label holds.
fn field(h: &mut Ui, label: &str, text: &str) {
    h.get_by_role_and_label(Role::TextInput, label).focus();
    pump(h, 2);
    h.key_press_modifiers(Modifiers::COMMAND, Key::A);
    pump(h, 2);
    h.get_by_role_and_label(Role::TextInput, label)
        .type_text(text);
    pump(h, 4);
}

/// Trusts the BMC's certificate when the window asks about it.
fn trust_if_asked(h: &mut Ui) {
    if has(h, "Trust this certificate") {
        println!("the certificate was asked about");
        press(h, "Trust this certificate");
    }
}

/// Replaces what the unlabelled search field of the toolbar holds.
fn search(h: &mut Ui, text: &str) {
    fn the_field<'a>(h: &'a Ui) -> egui_kittest::Node<'a> {
        let mut fields = h.query_all_by_role(Role::TextInput).filter(|n| {
            let node = n.accesskit_node();
            node.placeholder() == Some("Search") || node.label().unwrap_or_default().is_empty()
        });
        let field = fields.next().expect("the search field");
        assert!(fields.next().is_none(), "two fields look like the search");
        field
    }
    the_field(h).focus();
    pump(h, 2);
    h.key_press_modifiers(Modifiers::COMMAND, Key::A);
    pump(h, 2);
    the_field(h).type_text(text);
    pump(h, 4);
}

fn shoot(h: &mut Ui, dir: &std::path::Path, name: &str) -> PathBuf {
    h.event(egui::Event::PointerGone);
    pump(h, 6);
    let image = h.render().expect("rendering needs a graphics adapter");
    let path = dir.join(format!("{name}.png"));
    image.save(&path).unwrap();
    println!("picture: {}", path.display());
    path
}

struct Live {
    paths: Paths,
    pins: Arc<PinStore>,
    id: String,
    name: String,
    address: String,
    dir: PathBuf,
    runtime: tokio::runtime::Runtime,
}

fn start() -> (Live, Ui) {
    let dir = PathBuf::from(env("BMCVIEW_LIVE_DIR"));
    std::fs::create_dir_all(&dir).unwrap();
    let paths = Paths::under(&dir);
    let mac = env("BMCVIEW_LIVE_MAC").to_ascii_lowercase();
    let def = RemoteDef {
        name: "lab".into(),
        kind: bmcview_carlo::KIND.into(),
        url: env("BMCVIEW_LIVE_URL"),
        username: env("BMCVIEW_LIVE_USER"),
        browser_sign_in: false,
        proxy: None,
    };
    let file = paths.config_file();
    let mut config = if file.exists() {
        Config::load(&file).unwrap()
    } else {
        Config::default()
    };
    // Before the window exists: nothing of the list is dialled unasked.
    config.settings.background_check_off = true;
    config.remotes.retain(|r| r.name != def.name);
    config.remotes.push(def.clone());
    config.save(&file).unwrap();

    let secrets = Arc::new(MemoryStore::new());
    let password = Secret::new(env("BMCVIEW_LIVE_PASS"));
    secrets.set(&remote_entry("lab"), &password).unwrap();
    let pins = Arc::new(PinStore::load(&paths.known_hosts_file()).unwrap());
    let runtime = tokio::runtime::Runtime::new().unwrap();

    // What the server calls this machine, read the way the window reads it.
    let connector = CarloConnector::new();
    let host = runtime.block_on(async {
        let cx = Context {
            pins: Arc::new(PinStore::in_memory()),
            anchors: None,
        };
        let session = connector.sign_in(&def, &password, &cx).await.unwrap();
        let hosts = session.hosts().await.unwrap();
        println!("the server lists {} BMCs", hosts.len());
        hosts
            .into_iter()
            .find(|h| h.key == mac)
            .expect("the server does not list this MAC")
    });
    println!(
        "entry: {} address {} type in the list: {:?}",
        host.name, host.address, host.driver
    );

    let deps = Deps {
        paths: paths.clone(),
        secrets,
        pins: pins.clone(),
        registry: bmcview_drivers::registry(),
        runtime: runtime.handle().clone(),
    };
    let mut ui = MainUi::new(deps);
    ui.add_remote_connector(Arc::new(CarloConnector::new()));
    let mut h = Harness::builder()
        .with_size([1500.0, 1100.0])
        .build_ui_state(|ui, state: &mut MainUi| state.show(ui), ui);
    pump(&mut h, 3);

    go(&mut h, "Servers");
    press(&mut h, "Sign in to lab");
    until(&mut h, 60, "signed in", |h| has(h, "Refresh lab"));
    until(&mut h, 60, "the list is taken in", |h| {
        shows(h, "BMCs shown")
    });
    go(&mut h, "BMCs");
    search(&mut h, &host.name);
    settle(&mut h, Duration::from_millis(300));
    let rows = h.query_all_by_role_and_label(Role::Button, "…").count();
    assert_eq!(
        rows, 1,
        "the search for {:?} leaves {rows} entries",
        host.name
    );
    println!("row buttons: {:?}", buttons(&h));
    let live = Live {
        paths,
        pins,
        id: def.entry_id(&mac),
        name: host.name.clone(),
        address: host.address.clone(),
        dir,
        runtime,
    };
    (live, h)
}

/// Opens the console of the one entry and waits for its picture.
fn open_console(h: &mut Ui, id: &str) {
    press(h, "…");
    press(h, "Open console window");
    until(h, 90, "certificate question or a picture", |h| {
        has(h, "Trust this certificate")
            || h.state()
                .console_facts(id)
                .is_some_and(|f| f.texture.is_some())
    });
    trust_if_asked(h);
    until(h, 120, "a picture", |h| {
        h.state()
            .console_facts(id)
            .is_some_and(|f| f.texture.is_some() && f.uploads >= 1)
    });
}

fn radio(h: &mut Ui, label: &str) {
    h.get_by_role_and_label(Role::RadioButton, label).click();
    pump(h, 4);
}

/// A point of the console picture, given as fractions of its size.
fn in_picture(h: &Ui, id: &str, at: &str) -> egui::Pos2 {
    let (x, y) = at.split_once(',').expect("x,y");
    let (x, y): (f32, f32) = (x.parse().unwrap(), y.parse().unwrap());
    let rect = h
        .state()
        .console_facts(id)
        .and_then(|f| f.picture)
        .expect("the picture is on screen");
    rect.min + egui::vec2(rect.width() * x, rect.height() * y)
}

/// The image is in: the run outside reads the BMC itself, then lets this
/// go on to the eject.
fn while_mounted_then_eject(h: &mut Ui, live: &Live, name: &str) {
    std::fs::write(live.dir.join("mounted"), b"").unwrap();
    let go = live.dir.join("go");
    let started = Instant::now();
    while !go.exists() {
        assert!(
            started.elapsed() < Duration::from_secs(180),
            "never told to go on"
        );
        settle(h, Duration::from_millis(500));
    }
    let _ = std::fs::remove_file(&go);
    let _ = std::fs::remove_file(live.dir.join("mounted"));
    println!("while mounted: {:?}", texts(h));
    shoot(h, &live.dir, name);
    eject(h, live);
}

fn eject(h: &mut Ui, live: &Live) {
    if !has(h, "Eject") {
        go(h, "Media");
    }
    press(h, "Eject");
    let id = live.id.clone();
    until(h, 120, "the login was given back", |h| {
        !h.state().remote_login_held(&id)
    });
    println!("after the eject: {:?}", texts(h));
}

/// Every line of the audit log is about the one BMC of this run, and no
/// parameter names another address.
fn only_this_bmc(live: &Live) {
    let read = AuditLog::new(&live.paths.audit_file())
        .read(&Filter::default())
        .unwrap();
    let mut seen = std::collections::BTreeMap::new();
    for e in &read.entries {
        *seen
            .entry((format!("{:?}", e.action), e.outcome.clone()))
            .or_insert(0u32) += 1;
        if let Some(bmc) = &e.bmc {
            assert_eq!(bmc.host, live.address, "an audit line is about another BMC");
        }
        // The address of an image the BMC fetches is not a BMC that was
        // spoken to; everything else in the parameters is checked.
        let mut params = e.params.clone();
        params.remove("image");
        let text = serde_json::to_string(&params).unwrap();
        for word in text.split(|c: char| !(c.is_ascii_digit() || c == '.')) {
            let dotted =
                word.split('.').count() == 4 && word.split('.').all(|p| p.parse::<u8>().is_ok());
            assert!(
                !dotted || word == live.address,
                "the audit log names {word}, not the BMC of this run"
            );
        }
    }
    println!("audit: {seen:?}");
    let _ = &live.pins;
}

#[test]
#[ignore = "talks to a real server and a real BMC; see the top of the file"]
fn one_step_in_the_window() {
    if std::env::var("BMCVIEW_LIVE_URL").is_err() {
        println!("not asked for");
        return;
    }
    let step = env("BMCVIEW_LIVE_STEP");
    if let Ok(path) = std::env::var("BMCVIEW_LIVE_LOG") {
        let file = std::fs::File::create(path).unwrap();
        let _ = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(std::sync::Mutex::new(file))
            .try_init();
    }
    let (live, mut h) = start();
    let id = live.id.clone();
    assert!(!h.state().remote_login_held(&id), "a login before any step");

    match step.as_str() {
        "menu" => {
            press(&mut h, "…");
            println!("menu: {:?}", buttons(&h));
            shoot(&mut h, &live.dir, "menu");
            assert!(
                !h.state().remote_login_held(&id),
                "the menu fetched a login"
            );
        }
        "console" => {
            press(&mut h, "…");
            press(&mut h, "Open console window");
            until(&mut h, 90, "certificate question or a picture", |h| {
                has(h, "Trust this certificate")
                    || h.state()
                        .console_facts(&id)
                        .is_some_and(|f| f.texture.is_some())
            });
            if has(&h, "Trust this certificate") {
                println!("the certificate was asked about");
                press(&mut h, "Trust this certificate");
            }
            until(&mut h, 120, "a picture", |h| {
                h.state()
                    .console_facts(&id)
                    .is_some_and(|f| f.texture.is_some() && f.uploads >= 1)
            });
            settle(&mut h, Duration::from_secs(4));
            let facts = h.state().console_facts(&id).unwrap();
            println!(
                "console: texture {:?} uploads {} first frame after {:?}",
                facts.texture, facts.uploads, facts.first_frame
            );
            assert!(h.state().remote_login_held(&id));
            shoot(&mut h, &live.dir, "console");
            println!("buttons: {:?}", buttons(&h));
            press(&mut h, "Disconnect");
            until(&mut h, 60, "the login was given back", |h| {
                !h.state().remote_login_held(&id)
            });
        }
        "card" => {
            let in_window = |h: &Ui| h.state().console_facts(&id).is_some_and(|f| f.in_window);
            press(&mut h, "…");
            press(&mut h, "Connect");
            until(&mut h, 90, "certificate question or a picture", |h| {
                has(h, "Trust this certificate")
                    || h.state()
                        .console_facts(&id)
                        .is_some_and(|f| f.texture.is_some())
            });
            trust_if_asked(&mut h);
            until(&mut h, 120, "a picture", |h| {
                h.state()
                    .console_facts(&id)
                    .is_some_and(|f| f.texture.is_some() && f.uploads >= 1)
            });
            settle(&mut h, Duration::from_secs(4));
            assert!(!in_window(&h), "the console opened a window");
            assert!(!has(&h, "Disconnect"), "buttons: {:?}", buttons(&h));
            let before = h.state().console_facts(&id).unwrap();
            println!("on the entry: uploads {}", before.uploads);
            shoot(&mut h, &live.dir, "card-on-entry");

            let label = format!("Live picture of {}", live.name);
            let at = h.get_by_label(&label).rect().center();
            let events = &mut h.input_mut().events;
            events.push(egui::Event::PointerMoved(at));
            for pressed in [true, false, true, false] {
                events.push(egui::Event::PointerButton {
                    pos: at,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: Modifiers::NONE,
                });
            }
            until(&mut h, 20, "the console window", |h| has(h, "Disconnect"));
            assert!(in_window(&h));
            settle(&mut h, Duration::from_secs(3));
            let after = h.state().console_facts(&id).unwrap();
            println!("in the window: uploads {}", after.uploads);
            assert!(
                after.uploads >= before.uploads && after.first_frame == before.first_frame,
                "another session: {:?} then {:?}",
                before.first_frame,
                after.first_frame
            );
            shoot(&mut h, &live.dir, "card-in-window");
            press(&mut h, "Disconnect");
            until(&mut h, 60, "the login was given back", |h| {
                !h.state().remote_login_held(&id)
            });
        }
        "refresh" => {
            press(&mut h, "…");
            press(&mut h, "Refresh status");
            until(&mut h, 90, "power was read", |h| {
                h.state()
                    .fleet_hover(&id)
                    .iter()
                    .any(|l| l.starts_with("Power:") || l.starts_with("The last refresh"))
            });
            settle(&mut h, Duration::from_secs(1));
            println!("status: {:?}", h.state().fleet_hover(&id));
            assert!(
                h.state()
                    .fleet_hover(&id)
                    .iter()
                    .any(|l| l.starts_with("Power:")),
                "no power state was read"
            );
        }
        "mount" => {
            let iso = env("BMCVIEW_LIVE_ISO");
            let bind = env("BMCVIEW_LIVE_BIND");
            press(&mut h, "…");
            press(&mut h, "Mount ISO…");
            until(&mut h, 10, "the dialog", |h| has(h, "Mount"));
            field(&mut h, "ISO file", &iso);
            field(&mut h, "Serve from address", &bind);
            press(&mut h, "Mount");
            let mounted = |h: &Ui| texts(h).iter().any(|t| t == "Mounted");
            let over = |h: &Ui| texts(h).iter().any(|t| t.starts_with("Failed"));
            until(&mut h, 120, "mounted, a question or an error", |h| {
                mounted(h) || has(h, "Trust this certificate") || over(h)
            });
            trust_if_asked(&mut h);
            until(&mut h, 180, "mounted or an error", |h| {
                mounted(h) || over(h)
            });
            assert!(mounted(&h), "texts: {:?}", texts(&h));
            println!("at mounted: {:?}", texts(&h));
            assert!(h.state().remote_login_held(&id));
            while_mounted_then_eject(&mut h, &live, "mount");
        }
        "mount-url" => {
            let url = env("BMCVIEW_LIVE_IMAGE_URL");
            press(&mut h, "…");
            press(&mut h, "Mount from URL…");
            until(&mut h, 10, "the dialog", |h| has(h, "Mount"));
            assert!(!h.state().remote_login_held(&id), "a login before Mount");
            field(&mut h, "Address of the image", &url);
            press(&mut h, "Mount");
            let mounted = |h: &Ui| texts(h).iter().any(|t| t == "Mounted");
            let over = |h: &Ui| texts(h).iter().any(|t| t.starts_with("Failed"));
            until(&mut h, 120, "mounted, a question or an error", |h| {
                mounted(h) || has(h, "Trust this certificate") || over(h)
            });
            trust_if_asked(&mut h);
            until(&mut h, 180, "mounted or an error", |h| {
                mounted(h) || over(h)
            });
            assert!(mounted(&h), "texts: {:?}", texts(&h));
            println!("at mounted: {:?}", texts(&h));
            while_mounted_then_eject(&mut h, &live, "mount-url");
        }
        "input" => {
            let script = env("BMCVIEW_LIVE_INPUT");
            open_console(&mut h, &id);
            settle(&mut h, Duration::from_secs(3));
            h.get_by_label("Console picture").focus();
            pump(&mut h, 4);
            println!(
                "picture focused: {}",
                h.get_by_label("Console picture").is_focused()
            );
            for command in script.split(';') {
                let (verb, arg) = command.split_once(':').unwrap_or((command, ""));
                match verb {
                    "shot" => {
                        shoot(&mut h, &live.dir, arg);
                    }
                    "wait" => settle(&mut h, Duration::from_millis(arg.parse().unwrap())),
                    "key" => {
                        let key = Key::from_name(arg).expect("a key name");
                        h.key_down(key);
                        pump(&mut h, 3);
                        h.key_up(key);
                        pump(&mut h, 3);
                    }
                    "move" | "click" => {
                        let pos = in_picture(&h, &id, arg);
                        h.hover_at(pos);
                        pump(&mut h, 4);
                        if verb == "click" {
                            for pressed in [true, false] {
                                h.event(egui::Event::PointerButton {
                                    pos,
                                    button: egui::PointerButton::Primary,
                                    pressed,
                                    modifiers: Modifiers::NONE,
                                });
                                pump(&mut h, 4);
                            }
                        }
                    }
                    other => panic!("unknown input command {other:?}"),
                }
                println!("input: {command}");
            }
            press(&mut h, "Disconnect");
            until(&mut h, 60, "the login was given back", |h| {
                !h.state().remote_login_held(&id)
            });
        }
        "install" => {
            let iso = env("BMCVIEW_LIVE_ISO");
            let bind = env("BMCVIEW_LIVE_BIND");
            let shots: usize = std::env::var("BMCVIEW_LIVE_SHOTS")
                .ok()
                .and_then(|n| n.parse().ok())
                .unwrap_or(12);
            press(&mut h, "…");
            press(&mut h, "Install an operating system…");
            until(&mut h, 10, "the first page", |h| {
                shows(h, "Where is the installation image?")
            });
            // A type that cannot fetch an address itself has no choice here.
            if h.query_by_role_and_label(Role::RadioButton, "A file on this computer")
                .is_some()
            {
                radio(&mut h, "A file on this computer");
            }
            field(&mut h, "ISO file", &iso);
            field(&mut h, "Serve from address", &bind);
            press(&mut h, "Next");
            until(&mut h, 10, "the restart page", |h| {
                shows(h, "Restart it for me")
            });
            press(&mut h, "Next");
            let confirm = format!("Type the name of the BMC, {}, to go ahead", live.name);
            until(&mut h, 10, "the summary", |h| shows(h, &confirm));
            println!("summary: {:?}", texts(&h));
            shoot(&mut h, &live.dir, "install-summary");
            assert!(!h.state().remote_login_held(&id), "a login before Start");
            field(&mut h, &confirm, &live.name);
            press(&mut h, "Start");
            let over = |h: &Ui| shows(h, "All steps are done.") || shows(h, "Stopped at");
            until(&mut h, 300, "the end or a question", |h| {
                over(h) || has(h, "Trust this certificate")
            });
            trust_if_asked(&mut h);
            until(&mut h, 600, "the end of the flow", over);
            settle(&mut h, Duration::from_millis(500));
            println!("flow: {:?}", texts(&h));
            shoot(&mut h, &live.dir, "install-end");
            if !shows(&h, "All steps are done.") {
                // The flow's own refusal or failure; take back what it did.
                if has(&h, "Undo what was applied") {
                    press(&mut h, "Undo what was applied");
                    until(&mut h, 180, "undone", |h| has(h, "Close"));
                    println!("undone: {:?}", texts(&h));
                }
                press(&mut h, "Close");
                until(&mut h, 60, "the login was given back", |h| {
                    !h.state().remote_login_held(&id)
                });
                only_this_bmc(&live);
                return;
            }
            press(&mut h, "Close");
            // What the machine does after the restart, seen in this window.
            open_console(&mut h, &id);
            let go = live.dir.join("go");
            let every: u64 = std::env::var("BMCVIEW_LIVE_EVERY")
                .ok()
                .and_then(|n| n.parse().ok())
                .unwrap_or(25);
            for n in 1..=shots {
                settle(&mut h, Duration::from_secs(every));
                shoot(&mut h, &live.dir, &format!("install-console-{n:02}"));
                if go.exists() {
                    break;
                }
            }
            let _ = std::fs::remove_file(&go);
            press(&mut h, "Disconnect");
            pump(&mut h, 6);
            eject(&mut h, &live);
        }
        "serial" => {
            press(&mut h, "…");
            press(&mut h, "Serial console…");
            until(&mut h, 10, "the window", |h| has(h, "Open"));
            press(&mut h, "Open");
            until(&mut h, 60, "the key question or a console", |h| {
                has(h, "Trust this key and connect")
                    || has(h, "Leave")
                    || shows(h, "this did not work")
            });
            if has(&h, "Trust this key and connect") {
                println!(
                    "key asked: {:?}",
                    texts(&h).iter().find(|t| t.starts_with("SHA256:"))
                );
                press(&mut h, "Trust this key and connect");
            }
            until(&mut h, 120, "output, a question or an error", |h| {
                has(h, "Trust this certificate")
                    || h.state()
                        .serial_rows(&id)
                        .is_some_and(|r| r.iter().any(|l| !l.trim().is_empty()))
                    || shows(h, "this did not work")
                    || has(h, "Leave")
            });
            if shows(&h, "this did not work") {
                // The BMC's answer, shown as it is; the login must still
                // go back.
                println!("refused: {:?}", &texts(&h)[21..]);
                shoot(&mut h, &live.dir, "serial-refused");
                press(&mut h, "Close");
                until(&mut h, 60, "the login was given back", |h| {
                    !h.state().remote_login_held(&id)
                });
                only_this_bmc(&live);
                return;
            }
            println!("serial: {:?}", texts(&h));
            settle(&mut h, Duration::from_secs(6));
            println!("rows: {:?}", h.state().serial_rows(&id));
            println!("buttons: {:?}", buttons(&h));
            shoot(&mut h, &live.dir, "serial");
            if has(&h, "Leave") {
                press(&mut h, "Leave");
                settle(&mut h, Duration::from_secs(3));
            }
            println!("after leaving: {:?}", texts(&h));
            if has(&h, "Close window") {
                press(&mut h, "Close window");
            }
            until(&mut h, 60, "the login was given back", |h| {
                !h.state().remote_login_held(&id)
            });
        }
        "led-on" | "led-off" => {
            let action = if step == "led-on" {
                "Turn the indicator light on"
            } else {
                "Turn the indicator light off"
            };
            press(&mut h, "File");
            press(&mut h, "Act on several…");
            until(&mut h, 10, "the dialog", |h| {
                shows(h, "Act on several BMCs")
            });
            assert!(shows(&h, "1 of 1 selected"), "texts: {:?}", texts(&h));
            press(&mut h, action);
            until(&mut h, 90, "the plan", |h| {
                has(h, "Run on 1 BMCs") || shows(h, "No BMC is left to act on.")
            });
            if !has(&h, "Run on 1 BMCs") {
                // Not a failure of the window: this type has no such light.
                println!("not offered: {:?}", texts(&h));
                shoot(&mut h, &live.dir, &format!("{step}-not-offered"));
                assert!(!h.state().remote_login_held(&id));
                only_this_bmc(&live);
                return;
            }
            shoot(&mut h, &live.dir, &format!("{step}-plan"));
            press(&mut h, "Run on 1 BMCs");
            until(&mut h, 90, "an outcome", |h| {
                shows(h, ": done") || shows(h, "failed") || shows(h, "skipped")
            });
            settle(&mut h, Duration::from_millis(500));
            shoot(&mut h, &live.dir, &format!("{step}-result"));
            println!("result: {:?}", texts(&h));
            assert!(shows(&h, ": done") || shows(&h, "skipped"));
        }
        other => panic!("unknown step {other:?}"),
    }
    settle(&mut h, Duration::from_secs(1));
    only_this_bmc(&live);
    h.state_mut().shutdown();
    drop(h);
    live.runtime.shutdown_timeout(Duration::from_secs(5));
}
