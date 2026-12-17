//! How BMCs are reached and what is handed to other programs: named
//! proxies, certificate authorities, pinning many certificates at once, the
//! web interface in the browser, SSH jump hosts (with an ISO behind one),
//! the user's own programs, the password on the clipboard, and entries of
//! the shared catalog.
//!
//! Everything listens on 127.0.0.1: a fake SOCKS proxy, fake TLS servers
//! standing in for BMCs, a scripted SSH server standing in for a jump host.
//! The tests assert on what those recorded, on what the fake driver was
//! called with and on files on disk.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::program_log;
use std::time::{Duration, Instant};

use bmcview::{Deps, MainUi, Spawner};
use bmcview_core::audit::{Action, AuditLog, Entry, Filter};
use bmcview_core::clipboard::Clipboard;
use bmcview_core::config::{Bmc, Config, JumpAuth, Profile, ProxyDef, ProxyKind, Source};
use bmcview_core::forward::BrowserLauncher;
use bmcview_core::guard::ManualClock;
use bmcview_core::jump;
use bmcview_core::launchers::{LaunchError, Launcher, Vars};
use bmcview_core::paths::Paths;
use bmcview_core::proxies;
use bmcview_core::secrets::{MemoryStore, Secret, SecretStore};
use bmcview_core::tofu::{self, CaBundle, PinStore};
use bmcview_driver_api::{
    Capabilities, Console, ConsoleBackend, Credentials, Descriptor, Driver, EndReason, Error,
    Input, Media, MediaBackend, MediaRequest, MediaState, Registry, SystemInfo, Target,
    async_trait,
};
use bmcview_kit::testkit::{FakeSocks, FakeTls, TestCa, TlsIdentity};
use bmcview_ssh::testserver::{ForwardMode, Script, TestSshServer};
use eframe::egui::accesskit::Role;
use eframe::egui::{Key, Modifiers};
use egui_kittest::Harness;
use egui_kittest::kittest::{NodeT, Queryable};

/// Made-up strings; nothing real has these.
const PASSWORD: &str = "made-up-BMC-pw-9154";
const PROXY_PASSWORD: &str = "made-up-PROXY-pw-2267";
/// What the scripted SSH server accepts.
const JUMP_PASSWORD: &str = "test-ssh-secret";
const WRONG_JUMP_PASSWORD: &str = "made-up-WRONG-jump-pw-4410";

type Ui = Harness<'static, MainUi>;

// ---------------------------------------------------------------- the fake

#[derive(Default)]
struct Rec {
    /// Every call, in order: `"<method> <port>"`.
    calls: Vec<String>,
    /// The user name and password of every call that carried credentials.
    logins: Vec<(String, String)>,
    /// `system_info` really connects, the way a driver would: TLS to the
    /// target, through its proxy, checked by its trust.
    dial: bool,
    /// What each of those connections came to, by port.
    dials: Vec<(u16, Result<(), String>)>,
    /// After its web port `system_info` connects to this port of the same
    /// BMC too, the way a console on a port of its own does.
    console_port: Option<u16>,
    /// The URL a mount was given for its image.
    urls: Vec<String>,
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

    async fn system_info(&self, target: &Target, creds: &Credentials) -> Result<SystemInfo, Error> {
        let (dial, console_port) = {
            let mut rec = self.rec.lock().unwrap();
            rec.calls.push(format!("system_info {}", target.port));
            rec.logins
                .push((creds.username.clone(), creds.password().to_owned()));
            (rec.dial, rec.console_port)
        };
        if dial {
            let result = bmcview_kit::net::dial_tls(target, target.port).await;
            self.rec.lock().unwrap().dials.push((
                target.port,
                result.as_ref().map(|_| ()).map_err(|e| e.to_string()),
            ));
            result?;
        }
        if let Some(port) = console_port {
            let result = bmcview_kit::net::dial_tls(target, port).await;
            self.rec
                .lock()
                .unwrap()
                .dials
                .push((port, result.as_ref().map(|_| ()).map_err(|e| e.to_string())));
            result?;
        }
        Ok(SystemInfo {
            serial: Some(format!("SER-{}", target.port)),
            ..SystemInfo::default()
        })
    }

    async fn open_console(
        &self,
        target: &Target,
        _creds: &Credentials,
        _variant: Option<&str>,
    ) -> Result<Console, Error> {
        self.rec
            .lock()
            .unwrap()
            .calls
            .push(format!("open_console {}", target.port));
        Ok(ConsoleBackend::spawn(|mut backend| async move {
            loop {
                match backend.input.recv().await {
                    Some(Input::Leave) => break EndReason::Left,
                    Some(_) => {}
                    None => break EndReason::ClosedByBmc,
                }
            }
        }))
    }

    async fn mount_iso(
        &self,
        target: &Target,
        _creds: &Credentials,
        _variant: Option<&str>,
        request: MediaRequest,
    ) -> Result<Media, Error> {
        self.rec
            .lock()
            .unwrap()
            .calls
            .push(format!("mount_iso {}", target.port));
        let MediaRequest::Local { image, publisher } = request else {
            return Err(Error::unsupported("an image by URL"));
        };
        // A BMC that fetches its media itself: it is told a URL.
        let published = publisher.publish(&image, &target.host)?;
        self.rec.lock().unwrap().urls.push(published.url.clone());
        Ok(MediaBackend::spawn(move |backend| async move {
            backend.set_state(MediaState::Mounted);
            let _ = backend.stop.await;
            drop(published);
            Ok(())
        }))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ClipCall {
    Text { text: String, sensitive: bool },
    Image,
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

    fn set_image(&self, _: u32, _: u32, _: &[u8]) -> Result<(), String> {
        *self.text.lock().unwrap() = None;
        self.calls.lock().unwrap().push(ClipCall::Image);
        Ok(())
    }

    fn clear(&self) -> Result<(), String> {
        *self.text.lock().unwrap() = None;
        self.calls.lock().unwrap().push(ClipCall::Clear);
        Ok(())
    }
}

/// Stands in for the system browser: keeps the URLs it was handed.
#[derive(Default)]
struct Browser {
    urls: Mutex<Vec<String>>,
}

impl Browser {
    fn urls(&self) -> Vec<String> {
        self.urls.lock().unwrap().clone()
    }
}

impl BrowserLauncher for Browser {
    fn open(&self, url: &str) -> Result<(), String> {
        self.urls.lock().unwrap().push(url.to_owned());
        Ok(())
    }
}

/// Stands in for starting a program: keeps the command lines.
#[derive(Default)]
struct Spawned {
    argv: Mutex<Vec<Vec<String>>>,
    /// The program "is not installed".
    fail: AtomicBool,
}

impl Spawned {
    fn argv(&self) -> Vec<Vec<String>> {
        self.argv.lock().unwrap().clone()
    }
}

impl Spawner for Spawned {
    fn spawn(&self, launcher: &Launcher, vars: &Vars) -> Result<(), LaunchError> {
        let argv = launcher.argv_for(vars)?;
        if self.fail.load(Ordering::SeqCst) {
            return Err(LaunchError::Spawn {
                launcher: launcher.name.clone(),
                reason: "made-up: no such program".into(),
            });
        }
        self.argv.lock().unwrap().push(argv);
        Ok(())
    }
}

// --------------------------------------------------------------- the world

struct World {
    dir: tempfile::TempDir,
    /// For files the user would keep elsewhere.
    outside: tempfile::TempDir,
    paths: Paths,
    secrets: Arc<MemoryStore>,
    pins: Arc<PinStore>,
    registry: Registry,
    rec: Shared,
    clock: Arc<ManualClock>,
    clip: Arc<Clip>,
    browser: Arc<Browser>,
    spawned: Arc<Spawned>,
    runtime: tokio::runtime::Runtime,
}

impl World {
    fn new() -> Self {
        program_log();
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
                capabilities: Capabilities {
                    system_info: true,
                    console: true,
                    keyboard: true,
                    virtual_media: true,
                    ..Capabilities::NONE
                },
            },
            rec: rec.clone(),
        }));
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::under(dir.path());
        let pins = Arc::new(PinStore::load(&paths.known_hosts_file()).unwrap());
        Self {
            paths,
            outside: tempfile::tempdir().unwrap(),
            secrets: Arc::new(MemoryStore::new()),
            pins,
            registry,
            rec,
            clock: Arc::new(ManualClock::new()),
            clip: Arc::new(Clip::default()),
            browser: Arc::new(Browser::default()),
            spawned: Arc::new(Spawned::default()),
            runtime: tokio::runtime::Runtime::new().unwrap(),
            dir,
        }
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
        ui.set_browser(self.browser.clone());
        ui.set_spawner(self.spawned.clone());
        let mut h = Harness::builder()
            .with_size([1500.0, 1100.0])
            .build_ui_state(|ui, state: &mut MainUi| state.show(ui), ui);
        pump(&mut h, 3);
        h
    }

    fn saved(&self) -> Config {
        Config::load(&self.paths.config_file()).unwrap()
    }

    fn edit_config(&self, change: impl FnOnce(&mut Config)) {
        let file = self.paths.config_file();
        let mut config = Config::load(&file).unwrap();
        change(&mut config);
        config.save(&file).unwrap();
    }

    /// An entry at 127.0.0.1 with a password in the keychain.
    fn add(&self, name: &str, port: u16) -> Bmc {
        let mut bmc = Bmc::new(name, "127.0.0.1", "fake", "operator");
        bmc.port = Some(port);
        self.add_bmc(bmc)
    }

    fn add_bmc(&self, bmc: Bmc) -> Bmc {
        self.edit_config(|c| c.upsert_without_driver(bmc.clone()).unwrap());
        self.secrets.set(&bmc.id, &Secret::new(PASSWORD)).unwrap();
        bmc
    }

    /// The certificate of `127.0.0.1:port` counts as trusted, so nothing is
    /// contacted before the driver is called.
    fn pin(&self, port: u16) {
        self.pins
            .trust(
                &tofu::endpoint("127.0.0.1", port),
                &tofu::fingerprint(b"a made-up certificate"),
            )
            .unwrap();
    }

    fn pin_of(&self, port: u16) -> Option<String> {
        self.pins.get(&tofu::endpoint("127.0.0.1", port))
    }

    fn pin_file(&self) -> Vec<u8> {
        std::fs::read(self.paths.known_hosts_file()).unwrap_or_default()
    }

    fn calls(&self) -> Vec<String> {
        self.rec.lock().unwrap().calls.clone()
    }

    fn calls_of(&self, call: &str) -> usize {
        self.calls().iter().filter(|c| *c == call).count()
    }

    fn dials(&self) -> Vec<(u16, Result<(), String>)> {
        self.rec.lock().unwrap().dials.clone()
    }

    fn really_dial(&self) {
        self.rec.lock().unwrap().dial = true;
    }

    fn audit(&self, action: Action) -> Vec<Entry> {
        let read = AuditLog::new(&self.paths.audit_file())
            .read(&Filter::default())
            .unwrap();
        assert_eq!(read.unreadable_lines, Vec::<usize>::new());
        read.entries
            .into_iter()
            .filter(|e| e.action == action)
            .collect()
    }

    fn outside(&self, name: &str) -> PathBuf {
        self.outside.path().join(name)
    }

    /// Whether any file the application wrote contains `needle`.
    fn on_disk(&self, needle: &str) -> bool {
        let mut files = Vec::new();
        all_files(self.dir.path(), &mut files);
        assert!(!files.is_empty(), "nothing was written at all");
        let log = std::fs::read(program_log()).unwrap();
        assert!(!log.is_empty(), "the program log is not written");
        files.push((program_log().to_owned(), log));
        files
            .iter()
            .any(|(_, bytes)| bytes.windows(needle.len()).any(|w| w == needle.as_bytes()))
    }

    fn tls(&self, identity: TlsIdentity) -> FakeTls {
        self.runtime.block_on(FakeTls::start(identity))
    }

    fn ssh(&self, script: Script) -> TestSshServer {
        self.runtime.block_on(TestSshServer::start(script))
    }

    /// A jump host definition for the scripted SSH server, password login.
    fn jump_host(&self, ssh: &TestSshServer, password: &str) -> ProxyDef {
        let mut def = ProxyDef::new("bastion", ProxyKind::SshJump, "127.0.0.1", ssh.port());
        def.username = "operator".into();
        def.auth = Some(JumpAuth::Password);
        self.edit_config(|c| c.upsert_proxy(def.clone()).unwrap());
        proxies::set_password(self.secrets.as_ref(), &def.name, &Secret::new(password)).unwrap();
        def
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

/// A port on loopback nothing listens on.
fn closed_port() -> u16 {
    bmcview_kit::testkit::vacant_port()
}

fn self_signed() -> TlsIdentity {
    TlsIdentity::self_signed(&["127.0.0.1"])
}

// -------------------------------------------------------- driving the window

fn pump(h: &mut Ui, frames: usize) {
    for _ in 0..frames {
        h.step();
    }
}

/// Real time passes and the window keeps drawing; used before asserting
/// that something did NOT happen.
fn settle(h: &mut Ui) {
    for _ in 0..40 {
        h.step();
        std::thread::sleep(Duration::from_millis(8));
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

fn shows(h: &Ui, text: &str) -> bool {
    h.query_all_by_label_contains(text).next().is_some()
}

fn see(h: &mut Ui, text: &str) {
    until(h, &format!("{text:?} on screen"), |h| shows(h, text));
}

fn has(h: &Ui, role: Role, label: &str) -> bool {
    h.query_all_by_role_and_label(role, label).next().is_some()
}

fn press(h: &mut Ui, label: &str) {
    // A menu or dialog opened by the previous step may need a few frames on
    // a loaded machine; wait for the button instead of assuming it is there.
    until(h, &format!("button {label:?} on screen"), |h| {
        has(h, Role::Button, label)
    });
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

fn tick(h: &mut Ui, label: &str) {
    // A dialog that was just filled may still be finding its size.
    pump(h, 8);
    let on = |h: &Ui| {
        h.get_by_role_and_label(Role::CheckBox, label)
            .accesskit_node()
            .toggled()
            == Some(eframe::egui::accesskit::Toggled::True)
    };
    // A click that lands while the dialog is still moving is lost (seen on
    // the Windows runner); click until the box itself says it is ticked.
    let deadline = Instant::now() + Duration::from_secs(20);
    while !on(h) {
        assert!(Instant::now() < deadline, "the box {label:?} never ticked");
        h.get_by_role_and_label(Role::CheckBox, label).click();
        pump(h, 4);
        if !on(h) {
            std::thread::sleep(Duration::from_millis(50));
            pump(h, 4);
        }
    }
}

fn type_into(h: &mut Ui, role: Role, label: &str, text: &str) {
    h.get_by_role_and_label(role, label).focus();
    pump(h, 2);
    h.get_by_role_and_label(role, label).type_text(text);
    pump(h, 3);
}

fn field(h: &mut Ui, label: &str, text: &str) {
    type_into(h, Role::TextInput, label, text);
}

/// Replaces what a text field holds.
fn retype(h: &mut Ui, label: &str, text: &str) {
    h.get_by_role_and_label(Role::TextInput, label).focus();
    pump(h, 2);
    h.key_press_modifiers(Modifiers::COMMAND, Key::A);
    pump(h, 2);
    h.get_by_role_and_label(Role::TextInput, label)
        .type_text(text);
    pump(h, 3);
}

fn choose(h: &mut Ui, combo: &str, item: &str) {
    h.get_by_role_and_label(Role::ComboBox, combo).click();
    pump(h, 4);
    press(h, item);
}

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
    pump(h, 3);
}

/// Opens the menu of the one entry `name` finds.
fn menu(h: &mut Ui, name: &str) {
    search(h, name);
    press(h, "…");
}

fn manage(h: &mut Ui, name: &str) {
    menu(h, name);
    press(h, "Manage…");
}

fn enabled(h: &Ui, label: &str) -> bool {
    !h.get_by_role_and_label(Role::Button, label)
        .accesskit_node()
        .is_disabled()
}

// ============================================================ F06a proxies

#[test]
fn a_named_proxy_carries_every_connection_and_its_password_stays_in_the_keychain() {
    let w = World::new();
    w.really_dial();
    // `direct` is what answers at the BMC's address from this machine;
    // `behind` is what the proxy leads to under the same address.
    let direct = w.tls(self_signed());
    let behind = w.tls(self_signed());
    let socks = w
        .runtime
        .block_on(FakeSocks::start(Some(("proxyuser", PROXY_PASSWORD))));
    socks.route("127.0.0.1", direct.port, behind.port);
    let bmc = w.add("node-1", direct.port);
    let named = format!("127.0.0.1:{}", direct.port);

    let mut h = w.ui();
    go(&mut h, "Network");
    assert!(shows(&h, "No proxies yet."));
    press(&mut h, "Add proxy");
    field(&mut h, "Proxy name", "lab");
    field(&mut h, "Proxy host", "127.0.0.1");
    retype(&mut h, "Proxy port", &socks.port.to_string());
    field(&mut h, "Proxy user name", "proxyuser");
    type_into(
        &mut h,
        Role::PasswordInput,
        "Proxy password",
        PROXY_PASSWORD,
    );
    press(&mut h, "Save proxy");

    let saved = w.saved();
    let def = saved.proxy("lab").expect("the proxy is in the config");
    assert_eq!(
        (def.kind, def.host.as_str(), def.port, def.username.as_str()),
        (ProxyKind::Socks5, "127.0.0.1", socks.port, "proxyuser")
    );
    assert_eq!(
        proxies::password(w.secrets.as_ref(), "lab")
            .unwrap()
            .map(|s| s.expose().to_owned())
            .as_deref(),
        Some(PROXY_PASSWORD),
        "the password went to the keychain"
    );
    assert!(
        !w.on_disk(PROXY_PASSWORD),
        "the proxy password is in a file"
    );

    // The entry names the proxy; the form says what that means.
    go(&mut h, "BMCs");
    menu(&mut h, "node-1");
    press(&mut h, "Edit");
    assert!(shows(
        &h,
        "Connects directly: no proxy rule covers this entry."
    ));
    choose(&mut h, "Proxy", "lab");
    assert!(shows(&h, "Goes through lab: this entry names it."));
    press(&mut h, "Save");
    assert_eq!(
        w.saved().get(&bmc.id).unwrap().proxy.as_deref(),
        Some("lab")
    );

    // Until here the entry had no proxy and the reachability check in the
    // background may have looked at it directly. From here on nothing may.
    settle(&mut h);
    let past_before = direct.connections();

    // First connection: the certificate is fetched through the proxy too.
    manage(&mut h, "node-1");
    until(&mut h, "the certificate is asked about", |h| {
        has(h, Role::Button, "Trust this certificate")
    });
    assert!(socks.connects().contains(&named), "{:?}", socks.connects());
    assert_eq!(
        w.calls(),
        Vec::<String>::new(),
        "a login before the certificate was trusted"
    );
    press(&mut h, "Trust this certificate");
    until(&mut h, "the driver connected", |_| !w.dials().is_empty());
    assert_eq!(w.dials(), vec![(direct.port, Ok(()))]);
    assert_eq!(
        w.pin_of(direct.port),
        Some(tofu::fingerprint(&behind.leaf_der())),
        "the pinned certificate is the one behind the proxy"
    );

    // Every connection went through the proxy, none past it.
    let connects = socks.connects();
    assert!(connects.len() >= 2, "{connects:?}");
    assert!(connects.iter().all(|c| *c == named), "{connects:?}");
    assert!(behind.connections() >= 2);
    until(&mut h, "the handshake of the driver is counted", |_| {
        behind.handshakes() >= 1
    });
    assert_eq!(
        direct.connections(),
        past_before,
        "a connection went past the proxy"
    );
    assert!(
        !w.on_disk(PROXY_PASSWORD),
        "the proxy password is in a file"
    );

    // The twin: "never through a proxy" on the same entry connects
    // directly, and the proxy sees nothing more.
    press(&mut h, "Back");
    menu(&mut h, "node-1");
    press(&mut h, "Edit");
    choose(&mut h, "Proxy", "Never through a proxy");
    assert!(shows(&h, "Connects directly: this entry says so."));
    press(&mut h, "Save");
    settle(&mut h);
    let through_proxy = socks.connects().len();
    manage(&mut h, "node-1");
    until(&mut h, "the driver connected again", |_| {
        w.dials().len() == 2
    });
    assert!(
        direct.connections() > past_before,
        "nothing connected directly"
    );
    assert_eq!(socks.connects().len(), through_proxy);
    // What answers there directly is not what was pinned: refused.
    assert!(w.dials()[1].1.is_err(), "{:?}", w.dials()[1]);
}

#[test]
fn a_proxy_in_use_cannot_be_removed_and_a_rule_is_explained_in_the_form() {
    let w = World::new();
    let mut tagged = ProxyDef::new("edge", ProxyKind::HttpConnect, "127.0.0.1", 3128);
    tagged.tags = vec!["dmz".into()];
    let named = ProxyDef::new("lab", ProxyKind::Socks5, "127.0.0.1", 1080);
    w.edit_config(|c| {
        c.upsert_proxy(tagged.clone()).unwrap();
        c.upsert_proxy(named.clone()).unwrap();
    });
    proxies::set_password(w.secrets.as_ref(), "edge", &Secret::new(PROXY_PASSWORD)).unwrap();
    let mut bmc = Bmc::new("node-1", "127.0.0.1", "fake", "operator");
    bmc.port = Some(closed_port());
    bmc.proxy = Some("lab".into());
    bmc.tags = vec!["dmz".into()];
    w.add_bmc(bmc);

    let mut h = w.ui();
    go(&mut h, "Network");
    press(&mut h, "Remove lab");
    assert!(!has(&h, Role::Button, "Remove proxy"));
    assert!(shows(&h, "lab cannot be removed: it is named by"));
    assert!(w.saved().proxy("lab").is_some(), "removed while in use");

    // One nobody names goes, and its password with it.
    press(&mut h, "Remove edge");
    press(&mut h, "Remove proxy");
    assert!(w.saved().proxy("edge").is_none());
    assert_eq!(
        proxies::password(w.secrets.as_ref(), "edge")
            .unwrap()
            .map(|s| s.expose().to_owned()),
        None,
        "the password of a removed proxy stayed in the keychain"
    );
}

#[test]
fn the_form_of_a_bmc_says_which_rule_picks_its_proxy() {
    let w = World::new();
    let mut tagged = ProxyDef::new("edge", ProxyKind::HttpConnect, "127.0.0.1", 3128);
    tagged.tags = vec!["dmz".into()];
    let mut fallback = ProxyDef::new("office", ProxyKind::Socks5, "127.0.0.1", 1080);
    fallback.default = true;
    w.edit_config(|c| {
        c.upsert_proxy(tagged.clone()).unwrap();
        c.upsert_proxy(fallback.clone()).unwrap();
    });
    w.add("node-1", closed_port());

    let mut h = w.ui();
    menu(&mut h, "node-1");
    press(&mut h, "Edit");
    assert!(shows(&h, "Goes through office: it is the default."));
    field(&mut h, "Tags", "dmz");
    assert!(shows(&h, "Goes through edge: it serves the tag dmz."));
    choose(&mut h, "Proxy", "Never through a proxy");
    assert!(shows(&h, "Connects directly: this entry says so."));
}

// ======================================================== F35 authorities

#[test]
fn a_bmc_an_authority_vouches_for_connects_unasked_and_gets_no_pin() {
    let w = World::new();
    w.really_dial();
    let ca = TestCa::new("made-up test authority");
    let stranger = TestCa::new("made-up other authority");
    let good = w.tls(ca.issue(&["127.0.0.1"]));
    let bad = w.tls(stranger.issue(&["127.0.0.1"]));
    w.add("good-node", good.port);
    w.add("bad-node", bad.port);
    let file = w.outside("authorities.pem");
    std::fs::write(&file, ca.pem()).unwrap();
    let fingerprints = CaBundle::load(&file).unwrap().fingerprints();
    assert_eq!(fingerprints.len(), 1);

    let mut h = w.ui();
    go(&mut h, "Network");
    assert!(shows(&h, "No authorities in use."));
    // A file that is no bundle is refused and nothing is saved.
    let junk = w.outside("junk.pem");
    std::fs::write(&junk, "not a certificate").unwrap();
    field(&mut h, "File with authorities", junk.to_str().unwrap());
    press(&mut h, "Use this file");
    assert!(shows(&h, "The file with authorities cannot be used"));
    assert_eq!(w.saved().settings.ca_bundle, None);

    retype(&mut h, "File with authorities", file.to_str().unwrap());
    press(&mut h, "Use this file");
    assert_eq!(
        w.saved().settings.ca_bundle.as_deref(),
        Some(file.to_str().unwrap())
    );
    assert!(shows(&h, &fingerprints[0]), "the fingerprint is not shown");

    // The vouched-for BMC: straight to the driver, no question, no pin.
    go(&mut h, "BMCs");
    manage(&mut h, "good-node");
    let deadline = Instant::now() + Duration::from_secs(20);
    while w.dials().is_empty() {
        h.step();
        assert!(
            !has(&h, Role::Button, "Trust this certificate"),
            "asked about a certificate an authority vouches for"
        );
        assert!(Instant::now() < deadline, "the driver never connected");
        std::thread::sleep(Duration::from_millis(8));
    }
    assert_eq!(w.dials(), vec![(good.port, Ok(()))]);
    assert_eq!(w.pin_of(good.port), None, "a pin was written");
    assert!(
        !String::from_utf8_lossy(&w.pin_file()).contains(&good.port.to_string()),
        "a pin was written to the file"
    );

    // Signed by somebody else: asked as ever, and no login before a yes.
    press(&mut h, "Back");
    manage(&mut h, "bad-node");
    until(&mut h, "the certificate is asked about", |h| {
        has(h, Role::Button, "Trust this certificate")
    });
    settle(&mut h);
    assert_eq!(w.calls_of(&format!("system_info {}", bad.port)), 0);
    assert_eq!(w.pin_of(bad.port), None);
    assert_eq!(w.dials().len(), 1);
}

/// The setting: a first certificate is pinned without the question, a
/// changed one is asked about as ever.
#[test]
fn with_the_setting_a_first_certificate_is_pinned_unasked_and_a_changed_one_is_not() {
    let w = World::new();
    w.really_dial();
    let ca = TestCa::new("made-up test authority");
    let first = w.tls(ca.issue(&["127.0.0.1"]));
    let changed = w.tls(ca.issue(&["127.0.0.1"]));
    w.add("first-node", first.port);
    w.add("changed-node", changed.port);
    // What was pinned for the second one is not what it shows now.
    let old = "00:11:22";
    w.pins
        .trust(&tofu::endpoint("127.0.0.1", changed.port), old)
        .unwrap();

    let mut h = w.ui();
    go(&mut h, "Network");
    assert!(
        !w.saved().settings.accept_first_certificate,
        "on by default"
    );
    tick(
        &mut h,
        "Trust the first certificate of a BMC without asking",
    );
    assert!(w.saved().settings.accept_first_certificate);

    go(&mut h, "BMCs");
    manage(&mut h, "first-node");
    let deadline = Instant::now() + Duration::from_secs(20);
    while w.dials().is_empty() {
        h.step();
        assert!(
            !has(&h, Role::Button, "Trust this certificate"),
            "asked although the setting is on"
        );
        assert!(Instant::now() < deadline, "the driver never connected");
        std::thread::sleep(Duration::from_millis(8));
    }
    assert_eq!(w.dials(), vec![(first.port, Ok(()))]);
    assert_eq!(
        w.pin_of(first.port),
        Some(tofu::fingerprint(&first.leaf_der())),
        "the pinned certificate is the one the BMC showed"
    );

    press(&mut h, "Back");
    manage(&mut h, "changed-node");
    until(&mut h, "the changed certificate is asked about", |h| {
        has(h, Role::Button, "Trust the new certificate")
    });
    settle(&mut h);
    assert_eq!(w.pin_of(changed.port).as_deref(), Some(old), "re-pinned");
    let dials = w.dials();
    // An address with a pin is dialled at once and the pin itself refuses.
    assert!(
        dials
            .iter()
            .all(|(port, result)| *port == first.port || result.is_err()),
        "connected past a changed certificate: {dials:?}"
    );
}

/// A console on a port of its own that shows the certificate of the web
/// port: the user trusted that certificate for this BMC already.
#[test]
fn another_port_with_the_certificate_of_the_web_port_is_not_asked_about() {
    let w = World::new();
    w.really_dial();
    let ca = TestCa::new("made-up test authority");
    let identity = ca.issue(&["127.0.0.1"]);
    let web = w.tls(identity.clone());
    let console = w.tls(identity);
    w.add("node", web.port);
    w.rec.lock().unwrap().console_port = Some(console.port);

    let mut h = w.ui();
    manage(&mut h, "node");
    until(&mut h, "the certificate is asked about", |h| {
        has(h, Role::Button, "Trust this certificate")
    });
    press(&mut h, "Trust this certificate");
    until(&mut h, "both ports were dialled", |_| w.dials().len() >= 2);
    assert_eq!(
        w.dials(),
        vec![(web.port, Ok(())), (console.port, Ok(()))],
        "the console port was refused"
    );
    settle(&mut h);
    assert!(!has(&h, Role::Button, "Trust this certificate"));
    assert_eq!(w.pin_of(console.port), None, "a pin nobody asked for");
}

/// A console on a port of its own with a certificate of its own: the
/// question is about that port, and a yes carries the request through.
#[test]
fn another_port_with_its_own_certificate_is_asked_about_by_its_own_address() {
    let w = World::new();
    w.really_dial();
    let ca = TestCa::new("made-up test authority");
    let web = w.tls(ca.issue(&["127.0.0.1"]));
    let console = w.tls(ca.issue(&["127.0.0.1"]));
    w.add("node", web.port);
    w.rec.lock().unwrap().console_port = Some(console.port);
    w.pins
        .trust(
            &tofu::endpoint("127.0.0.1", web.port),
            &tofu::fingerprint(&web.leaf_der()),
        )
        .unwrap();

    let mut h = w.ui();
    manage(&mut h, "node");
    until(
        &mut h,
        "the certificate of the console port is asked about",
        |h| has(h, Role::Button, "Trust this certificate"),
    );
    assert!(
        shows(&h, &tofu::endpoint("127.0.0.1", console.port)),
        "the question does not name the console port"
    );
    assert_eq!(
        w.dials(),
        vec![(web.port, Ok(())), (console.port, w.dials()[1].1.clone())]
    );
    assert!(w.dials()[1].1.is_err(), "connected before the yes");
    assert_eq!(w.pin_of(console.port), None);

    press(&mut h, "Trust this certificate");
    until(&mut h, "the request ran again", |_| w.dials().len() >= 4);
    assert_eq!(
        w.dials()[2..],
        [(web.port, Ok(())), (console.port, Ok(()))],
        "the request did not go through after the yes"
    );
    assert_eq!(
        w.pin_of(console.port),
        Some(tofu::fingerprint(&console.leaf_der()))
    );
}

/// The same BMC with the setting on: both certificates are pinned unasked.
#[test]
fn with_the_setting_the_own_certificate_of_another_port_is_pinned_unasked() {
    let w = World::new();
    w.really_dial();
    let ca = TestCa::new("made-up test authority");
    let web = w.tls(ca.issue(&["127.0.0.1"]));
    let console = w.tls(ca.issue(&["127.0.0.1"]));
    w.add("node", web.port);
    w.rec.lock().unwrap().console_port = Some(console.port);

    let mut h = w.ui();
    go(&mut h, "Network");
    tick(
        &mut h,
        "Trust the first certificate of a BMC without asking",
    );
    go(&mut h, "BMCs");
    assert!(w.saved().settings.accept_first_certificate);
    manage(&mut h, "node");
    let deadline = Instant::now() + Duration::from_secs(20);
    while w.dials().len() < 2 {
        h.step();
        assert!(
            !has(&h, Role::Button, "Trust this certificate"),
            "asked although the setting is on"
        );
        assert!(Instant::now() < deadline, "the driver never connected");
        std::thread::sleep(Duration::from_millis(8));
    }
    assert_eq!(w.dials(), vec![(web.port, Ok(())), (console.port, Ok(()))]);
    assert_eq!(w.pin_of(web.port), Some(tofu::fingerprint(&web.leaf_der())));
    assert_eq!(
        w.pin_of(console.port),
        Some(tofu::fingerprint(&console.leaf_der()))
    );
}

#[test]
fn without_the_authority_the_same_bmc_is_asked_about() {
    // The twin of the test above: same server, no bundle.
    let w = World::new();
    w.really_dial();
    let ca = TestCa::new("made-up test authority");
    let good = w.tls(ca.issue(&["127.0.0.1"]));
    w.add("good-node", good.port);
    let mut h = w.ui();
    manage(&mut h, "good-node");
    until(&mut h, "the certificate is asked about", |h| {
        has(h, Role::Button, "Trust this certificate")
    });
    settle(&mut h);
    assert_eq!(w.calls(), Vec::<String>::new());
}

#[test]
fn check_certificate_says_an_authority_vouches_and_offers_no_pin() {
    let w = World::new();
    let ca = TestCa::new("made-up test authority");
    let good = w.tls(ca.issue(&["127.0.0.1"]));
    w.add("good-node", good.port);
    let file = w.outside("authorities.pem");
    std::fs::write(&file, ca.pem()).unwrap();
    w.edit_config(|c| c.settings.ca_bundle = Some(file.to_str().unwrap().to_owned()));

    let mut h = w.ui();
    menu(&mut h, "good-node");
    press(&mut h, "Check certificate");
    see(
        &mut h,
        "One of your certificate authorities vouches for this certificate.",
    );
    // The dialog breaks the fingerprint over two lines.
    assert!(shows(&h, &tofu::fingerprint(&good.leaf_der())[..47]));
    assert!(!has(&h, Role::Button, "Trust this certificate"));
    assert_eq!(w.pin_of(good.port), None);
}

// ============================================================ F36 re-pin

#[test]
fn many_new_certificates_are_pinned_only_where_ticked() {
    let w = World::new();
    let a = w.tls(self_signed());
    let b = w.tls(self_signed());
    let c = w.tls(self_signed());
    let silent = closed_port();
    for (name, port) in [
        ("node-a", a.port),
        ("node-b", b.port),
        ("node-c", c.port),
        ("node-d", silent),
    ] {
        w.add(name, port);
    }
    let old: Vec<String> = [&a, &b, &c]
        .iter()
        .map(|s| tofu::fingerprint(&s.leaf_der()))
        .collect();
    for (server, fingerprint) in [&a, &b, &c].iter().zip(&old) {
        w.pins
            .trust(&tofu::endpoint("127.0.0.1", server.port), fingerprint)
            .unwrap();
    }
    // A and C come back from a firmware update with one and the same
    // certificate; B kept its own.
    let factory = self_signed();
    a.set_identity(factory.clone());
    c.set_identity(factory.clone());
    let new = tofu::fingerprint(factory.leaf_der());
    let before = w.pin_file();
    assert!(!before.is_empty());

    let mut h = w.ui();
    go(&mut h, "Network");
    press(&mut h, "Compare certificates…");
    until(&mut h, "the table is there", |h| {
        has(h, Role::CheckBox, "node-a")
    });
    // What can be pinned has a box; what is unchanged or silent has none.
    assert!(has(&h, Role::CheckBox, "node-c"));
    assert!(!has(&h, Role::CheckBox, "node-b"));
    assert!(!has(&h, Role::CheckBox, "node-d"));
    assert!(shows(&h, "CHANGED"));
    assert!(shows(&h, "no answer"));
    assert!(shows(&h, &old[0]) && shows(&h, &new));
    assert!(
        shows(
            &h,
            "2 BMCs at different addresses present one and the same certificate: node-a, node-c"
        ),
        "no warning about the shared certificate"
    );
    // Looking pins nothing, and nothing can be applied with no box ticked.
    assert_eq!(w.pin_file(), before);
    assert!(!enabled(&h, "Pin the 0 ticked"));
    assert_eq!(w.calls(), Vec::<String>::new(), "a login during the survey");

    tick(&mut h, "node-a");
    assert_eq!(w.pin_file(), before, "ticking pinned something");
    press(&mut h, "Pin the 1 ticked");
    see(&mut h, "1 certificates pinned.");
    assert_eq!(w.pin_of(a.port), Some(new.clone()));
    assert_eq!(w.pin_of(c.port), Some(old[2].clone()), "pinned unticked");
    assert_eq!(w.pin_of(b.port), Some(old[1].clone()));
    assert_eq!(w.pin_of(silent), None);
    let audit = w.audit(Action::Repin);
    assert_eq!(audit.len(), 1, "{audit:?}");
    assert_eq!(
        audit[0].bmc.as_ref().map(|b| b.name.as_str()),
        Some("node-a")
    );

    // The table was read again: A is unchanged now, C still waits.
    until(&mut h, "the table is read again", |h| {
        has(h, Role::CheckBox, "node-c") && !has(h, Role::CheckBox, "node-a")
    });
    assert_eq!(w.calls(), Vec::<String>::new());
}

#[test]
fn a_certificate_that_changed_again_after_the_table_is_not_pinned() {
    let w = World::new();
    let a = w.tls(self_signed());
    w.add("node-a", a.port);
    let old = tofu::fingerprint(&a.leaf_der());
    let endpoint = tofu::endpoint("127.0.0.1", a.port);
    w.pins.trust(&endpoint, &old).unwrap();
    a.set_identity(self_signed());

    let mut h = w.ui();
    go(&mut h, "Network");
    press(&mut h, "Compare certificates…");
    until(&mut h, "the table is there", |h| {
        has(h, Role::CheckBox, "node-a")
    });
    tick(&mut h, "node-a");
    // Somebody else pins something for this address meanwhile.
    let other = tofu::fingerprint(b"pinned by another window");
    w.pins.trust(&endpoint, &other).unwrap();
    press(&mut h, "Pin the 1 ticked");
    see(&mut h, "0 certificates pinned.");
    assert!(shows(&h, "1 left alone"));
    assert_eq!(w.pin_of(a.port), Some(other));
    assert_eq!(w.audit(Action::Repin).len(), 0);
}

// ====================================================== F30 web interface

#[test]
fn the_web_interface_opens_at_the_bmc_itself_when_it_is_reachable() {
    let w = World::new();
    let port = closed_port();
    w.add("node-1", port);
    let mut h = w.ui();
    menu(&mut h, "node-1");
    press(&mut h, "Open web interface");
    until(&mut h, "the browser was handed a URL", |_| {
        !w.browser.urls().is_empty()
    });
    assert_eq!(w.browser.urls(), vec![format!("https://127.0.0.1:{port}/")]);
    assert_eq!(h.state().live_forwards(), 0, "a forward nobody needs");
    see(&mut h, "handed to the browser");
    let audit = w.audit(Action::Launch);
    assert_eq!(audit.len(), 1, "{audit:?}");
    assert_eq!(audit[0].outcome, "ok");
    assert_eq!(w.calls(), Vec::<String>::new(), "a login for a hand-off");
}

#[test]
fn behind_a_proxy_the_browser_gets_a_local_forward_that_ends_with_the_app() {
    let w = World::new();
    let direct = w.tls(self_signed());
    let behind = w.tls(self_signed());
    let socks = w.runtime.block_on(FakeSocks::start(None));
    socks.route("127.0.0.1", direct.port, behind.port);
    let lab = ProxyDef::new("lab", ProxyKind::Socks5, "127.0.0.1", socks.port);
    w.edit_config(|c| c.upsert_proxy(lab.clone()).unwrap());
    let mut bmc = Bmc::new("node-1", "127.0.0.1", "fake", "operator");
    bmc.port = Some(direct.port);
    bmc.proxy = Some("lab".into());
    w.add_bmc(bmc);
    // The certificate was accepted at an earlier connection.
    w.pins
        .trust(
            &tofu::endpoint("127.0.0.1", direct.port),
            &tofu::fingerprint(&behind.leaf_der()),
        )
        .unwrap();

    let mut h = w.ui();
    menu(&mut h, "node-1");
    press(&mut h, "Open web interface");
    until(&mut h, "the browser was handed a URL", |_| {
        !w.browser.urls().is_empty()
    });
    let urls = w.browser.urls();
    assert_eq!(urls.len(), 1);
    let local: u16 = urls[0]
        .strip_prefix("https://127.0.0.1:")
        .and_then(|rest| rest.strip_suffix('/'))
        .and_then(|port| port.parse().ok())
        .unwrap_or_else(|| panic!("not a local URL: {}", urls[0]));
    assert_ne!(local, direct.port, "the BMC's own address was handed over");
    assert_eq!(h.state().live_forwards(), 1);

    // What connects to the forward comes out behind the proxy. The forward
    // ends TLS itself (the browser sees its certificate, not the BMC's) and
    // holds the BMC to the application's pin.
    let browser_pins = Arc::new(PinStore::load(&w.outside("browser-pins")).unwrap());
    let shown = w
        .runtime
        .block_on(tofu::check(
            browser_pins.clone(),
            "127.0.0.1",
            local,
            Duration::from_secs(10),
        ))
        .unwrap();
    let tofu::Verdict::NewCertificate { fingerprint } = shown else {
        panic!("{shown:?}");
    };
    assert_ne!(fingerprint, tofu::fingerprint(&behind.leaf_der()));
    browser_pins
        .trust(&tofu::endpoint("127.0.0.1", local), &fingerprint)
        .unwrap();
    let browser = Target::new("127.0.0.1", local, Arc::new(tofu::PinTrust(browser_pins)));
    let page = w.runtime.block_on(async {
        bmcview_kit::http::client(&browser)
            .unwrap()
            .get(format!("{}/", browser.base_url()))
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap()
    });
    assert_eq!(page, FakeTls::BODY);
    assert_eq!(behind.requests(), vec!["GET / HTTP/1.1"]);
    let named = format!("127.0.0.1:{}", direct.port);
    assert!(socks.connects().contains(&named), "{:?}", socks.connects());
    assert!(socks.connects().iter().all(|c| *c == named));
    assert_eq!(direct.connections(), 0, "the forward went past the proxy");

    // Asked for again: the same forward, not a second one.
    press(&mut h, "…");
    press(&mut h, "Open web interface");
    until(&mut h, "the browser was handed a URL again", |_| {
        w.browser.urls().len() == 2
    });
    assert_eq!(w.browser.urls()[1], urls[0]);
    assert_eq!(h.state().live_forwards(), 1);
    assert_eq!(w.audit(Action::Launch).len(), 2);

    // The application ends: the forward is gone.
    h.state_mut().shutdown();
    assert_eq!(h.state().live_forwards(), 0);
    let deadline = Instant::now() + Duration::from_secs(10);
    while w
        .runtime
        .block_on(tokio::net::TcpStream::connect(("127.0.0.1", local)))
        .is_ok()
    {
        assert!(Instant::now() < deadline, "the forward still listens");
        std::thread::sleep(Duration::from_millis(20));
    }
}

// =================================================== F06b SSH jump host

/// A BMC behind the scripted jump host, its certificate not pinned yet.
fn behind_jump(w: &World, ssh: &TestSshServer, password: &str) -> (ProxyDef, FakeTls, Bmc) {
    let def = w.jump_host(ssh, password);
    let tls = w.tls(self_signed());
    let mut bmc = Bmc::new("node-1", "127.0.0.1", "fake", "operator");
    bmc.port = Some(tls.port);
    bmc.proxy = Some(def.name.clone());
    let bmc = w.add_bmc(bmc);
    (def, tls, bmc)
}

#[test]
fn an_unknown_jump_host_key_is_asked_about_before_anything_logs_in() {
    let w = World::new();
    w.really_dial();
    let ssh = w.ssh(Script::default());
    let (def, tls, _bmc) = behind_jump(&w, &ssh, JUMP_PASSWORD);
    let key_pin = jump::pin_endpoint(&def);

    let mut h = w.ui();
    manage(&mut h, "node-1");
    until(&mut h, "the host key is asked about", |h| {
        has(h, Role::Button, "Trust this host key")
    });
    assert!(
        shows(&h, &ssh.fingerprint()),
        "the fingerprint is not shown"
    );
    settle(&mut h);
    assert_eq!(ssh.record().auth.len(), 0, "{:?}", ssh.record().auth);
    assert_eq!(ssh.record().direct.len(), 0);
    assert_eq!(w.calls(), Vec::<String>::new());
    assert_eq!(tls.connections(), 0);
    assert_eq!(w.pins.get(&key_pin), None, "pinned without a yes");

    // Yes: the key is pinned, one login, and the BMC is reached through it.
    press(&mut h, "Trust this host key");
    assert_eq!(w.pins.get(&key_pin), Some(ssh.fingerprint()));
    until(&mut h, "the certificate of the BMC is asked about", |h| {
        has(h, Role::Button, "Trust this certificate")
    });
    press(&mut h, "Trust this certificate");
    until(&mut h, "the driver connected", |_| !w.dials().is_empty());
    assert_eq!(w.dials(), vec![(tls.port, Ok(()))]);
    let record = ssh.record();
    assert_eq!(record.auth.len(), 1, "{:?}", record.auth);
    assert!(record.auth[0].accepted);
    assert_eq!(record.auth[0].method, "password");
    assert!(
        record
            .direct
            .iter()
            .all(|d| *d == ("127.0.0.1".to_owned(), u32::from(tls.port), true)),
        "{:?}",
        record.direct
    );
    assert!(record.direct.len() >= 2, "{:?}", record.direct);
    assert!(
        !w.on_disk(JUMP_PASSWORD),
        "the jump host password is in a file"
    );
    h.state_mut().shutdown();
}

#[test]
fn a_cancelled_host_key_question_pins_nothing_and_sends_nothing() {
    let w = World::new();
    let ssh = w.ssh(Script::default());
    let (def, tls, _bmc) = behind_jump(&w, &ssh, JUMP_PASSWORD);
    let mut h = w.ui();
    manage(&mut h, "node-1");
    until(&mut h, "the host key is asked about", |h| {
        has(h, Role::Button, "Trust this host key")
    });
    press(&mut h, "Cancel");
    settle(&mut h);
    assert!(!has(&h, Role::Button, "Trust this host key"));
    assert_eq!(w.pins.get(&jump::pin_endpoint(&def)), None);
    assert_eq!(ssh.record().auth.len(), 0);
    assert_eq!(tls.connections(), 0);
    assert_eq!(w.calls(), Vec::<String>::new());
}

#[test]
fn a_changed_jump_host_key_is_refused_until_the_user_replaces_it_knowingly() {
    let w = World::new();
    let ssh = w.ssh(Script::default());
    let (def, tls, _bmc) = behind_jump(&w, &ssh, JUMP_PASSWORD);
    w.pin(tls.port);
    let key_pin = jump::pin_endpoint(&def);
    let old = ssh.fingerprint();
    w.pins.trust(&key_pin, &old).unwrap();

    // With the pinned key everything just works: one login.
    let mut h = w.ui();
    manage(&mut h, "node-1");
    until(&mut h, "the driver was called", |_| {
        w.calls_of(&format!("system_info {}", tls.port)) == 1
    });
    assert_eq!(ssh.record().auth.len(), 1);
    h.state_mut().shutdown();
    drop(h);

    // Something else answers at the jump host's address.
    ssh.replace_host_key();
    let new = ssh.fingerprint();
    assert_ne!(old, new);
    let mut h = w.ui();
    manage(&mut h, "node-1");
    until(&mut h, "the changed key is shown", |h| {
        shows(h, "has CHANGED")
    });
    assert!(shows(&h, &old) && shows(&h, &new));
    assert!(shows(&h, "Nothing was sent to this host"));
    // Not the first-time question, and no way on without the tick.
    assert!(!has(&h, Role::Button, "Trust this host key"));
    assert!(!enabled(&h, "Replace the trusted key"));
    settle(&mut h);
    assert_eq!(ssh.record().auth.len(), 1, "a login at the changed host");
    assert_eq!(w.calls_of(&format!("system_info {}", tls.port)), 1);
    assert_eq!(w.pins.get(&key_pin), Some(old.clone()));

    press(&mut h, "Do not connect");
    settle(&mut h);
    assert_eq!(ssh.record().auth.len(), 1);
    assert_eq!(w.calls_of(&format!("system_info {}", tls.port)), 1);
    assert_eq!(w.pins.get(&key_pin), Some(old.clone()), "replaced unasked");
    assert_eq!(w.audit(Action::Repin).len(), 0);

    // The twin: the user says the key was replaced, and it goes through.
    press(&mut h, "Back");
    manage(&mut h, "node-1");
    until(&mut h, "the changed key is shown again", |h| {
        shows(h, "has CHANGED")
    });
    tick(
        &mut h,
        "I checked with the administrator that the host key was replaced",
    );
    press(&mut h, "Replace the trusted key");
    assert_eq!(w.pins.get(&key_pin), Some(new));
    until(&mut h, "the driver was called again", |_| {
        w.calls_of(&format!("system_info {}", tls.port)) == 2
    });
    assert_eq!(ssh.record().auth.len(), 2);
    assert_eq!(w.audit(Action::Repin).len(), 1);
    h.state_mut().shutdown();
}

#[test]
fn a_wrong_jump_host_password_is_tried_once_and_written_nowhere() {
    let w = World::new();
    let ssh = w.ssh(Script::default());
    let (def, tls, _bmc) = behind_jump(&w, &ssh, WRONG_JUMP_PASSWORD);
    w.pin(tls.port);
    w.pins
        .trust(&jump::pin_endpoint(&def), &ssh.fingerprint())
        .unwrap();

    let mut h = w.ui();
    manage(&mut h, "node-1");
    until(&mut h, "the jump host refused", |_| {
        ssh.record().auth.iter().any(|a| a.method == "password")
    });
    settle(&mut h);
    assert_eq!(w.calls(), Vec::<String>::new(), "the BMC was logged in to");
    // Asked for again: the refused password is not sent a second time.
    press(&mut h, "Close");
    press(&mut h, "Back");
    menu(&mut h, "node-1");
    press(&mut h, "Open web interface");
    settle(&mut h);
    let passwords: Vec<_> = ssh
        .record()
        .auth
        .into_iter()
        .filter(|a| a.method == "password")
        .collect();
    assert_eq!(passwords.len(), 1, "{passwords:?}");
    assert!(!passwords[0].accepted);
    assert_eq!(w.calls(), Vec::<String>::new(), "the BMC was logged in to");
    assert_eq!(w.browser.urls(), Vec::<String>::new());
    assert!(!w.on_disk(WRONG_JUMP_PASSWORD));
    h.state_mut().shutdown();
}

// ============================================= F08 ISO behind a jump host

fn iso_behind_jump(w: &World, ssh: &TestSshServer) -> PathBuf {
    let mut def = w.jump_host(ssh, JUMP_PASSWORD);
    def.advertise_host = Some("bastion.inside".into());
    w.edit_config(|c| c.upsert_proxy(def.clone()).unwrap());
    w.pins
        .trust(&jump::pin_endpoint(&def), &ssh.fingerprint())
        .unwrap();
    let port = closed_port();
    let mut bmc = Bmc::new("node-1", "127.0.0.1", "fake", "operator");
    bmc.port = Some(port);
    bmc.proxy = Some(def.name.clone());
    w.add_bmc(bmc);
    w.pin(port);
    let image = w.outside("made-up.iso");
    std::fs::write(&image, vec![7u8; 4096]).unwrap();
    image
}

fn mount(h: &mut Ui, image: &Path) {
    menu(h, "node-1");
    press(h, "Mount ISO…");
    field(h, "ISO file", image.to_str().unwrap());
    press(h, "Mount");
}

/// Stands in for the file window of the system: answers at once with the
/// next answer it was given, and writes down where it was opened.
#[derive(Default)]
struct Picker {
    answers: Mutex<Vec<Option<PathBuf>>>,
    opened_in: Mutex<Vec<Option<PathBuf>>>,
}

impl bmcview::FilePicker for Picker {
    fn pick_iso(
        &self,
        _runtime: &tokio::runtime::Handle,
        _title: &str,
        folder: Option<&Path>,
        chosen: bmcview::Chosen,
    ) {
        self.opened_in
            .lock()
            .unwrap()
            .push(folder.map(Path::to_path_buf));
        chosen(self.answers.lock().unwrap().remove(0));
    }
}

#[test]
fn an_iso_is_chosen_in_the_file_window_and_nothing_is_typed() {
    let w = World::new();
    let ssh = w.ssh(Script {
        known_hosts: vec!["bastion.inside".into()],
        ..Script::default()
    });
    let image = iso_behind_jump(&w, &ssh);
    let picker = Arc::new(Picker::default());
    // Closed without a choice, a file chosen, closed without a choice.
    *picker.answers.lock().unwrap() = vec![None, Some(image.clone()), None];
    let mut h = w.ui();
    h.state_mut().set_file_picker(picker.clone());
    menu(&mut h, "node-1");
    press(&mut h, "Mount ISO…");

    press(&mut h, "Browse…");
    press(&mut h, "Mount");
    until(&mut h, "no file is said", |h| {
        h.query_by_label("There is no file at this path.").is_some()
    });
    assert!(w.rec.lock().unwrap().urls.is_empty());

    press(&mut h, "Browse…");
    // Closing the file window keeps the file that was chosen before.
    press(&mut h, "Browse…");
    let folder = image.parent().map(Path::to_path_buf);
    assert_eq!(
        *picker.opened_in.lock().unwrap(),
        vec![None, None, folder],
        "the file window opens where the chosen file is"
    );
    press(&mut h, "Mount");
    until(&mut h, "the driver was given a URL", |_| {
        !w.rec.lock().unwrap().urls.is_empty()
    });
    h.state_mut().shutdown();
}

#[test]
fn an_iso_for_a_bmc_behind_a_jump_host_is_published_at_the_jump_host() {
    let w = World::new();
    let ssh = w.ssh(Script {
        known_hosts: vec!["bastion.inside".into()],
        ..Script::default()
    });
    let image = iso_behind_jump(&w, &ssh);
    let mut h = w.ui();
    mount(&mut h, &image);
    until(&mut h, "the driver was given a URL", |_| {
        !w.rec.lock().unwrap().urls.is_empty()
    });
    let record = ssh.record();
    assert_eq!(record.forwards.len(), 1, "{:?}", record.forwards);
    let port = record.forwards[0].2.expect("the jump host listens");
    let url = w.rec.lock().unwrap().urls[0].clone();
    assert!(
        url.starts_with(&format!("http://bastion.inside:{port}/")),
        "the BMC was told {url}"
    );
    assert!(
        record.forwarded_connections >= 1,
        "the way back was not tried"
    );
    // The audit line is written when the mount is done, after the driver
    // was given its URL.
    until(&mut h, "the mount is in the audit log", |_| {
        !w.audit(Action::Mount).is_empty()
    });
    assert_eq!(w.audit(Action::Mount)[0].outcome, "ok");
    h.state_mut().shutdown();
}

#[test]
fn a_jump_host_that_refuses_to_listen_stops_the_mount_before_the_bmc() {
    let w = World::new();
    let ssh = w.ssh(Script {
        forward: ForwardMode::Refuse,
        ..Script::default()
    });
    let image = iso_behind_jump(&w, &ssh);
    let mut h = w.ui();
    mount(&mut h, &image);
    until(&mut h, "the refusal is in the audit log", |_| {
        !w.audit(Action::Mount).is_empty()
    });
    settle(&mut h);
    let audit = w.audit(Action::Mount);
    assert_eq!(audit.len(), 1);
    assert_ne!(audit[0].outcome, "ok");
    let detail = audit[0].detail.clone().unwrap_or_default();
    assert!(
        detail.contains("remote forwarding is switched off"),
        "{detail}"
    );
    assert_eq!(w.calls(), Vec::<String>::new(), "the BMC was told to mount");
    h.state_mut().shutdown();
}

// =========================================================== F31 launchers

fn with_launcher(w: &World) -> Bmc {
    w.edit_config(|c| {
        c.launchers.push(Launcher {
            name: "Terminal".into(),
            argv: [
                "made-up-term",
                "-e",
                "ssh",
                "{user}@{host}",
                "-p",
                "{port}",
                "{name}",
            ]
            .map(String::from)
            .to_vec(),
        });
    });
    w.add("node-1", 4022)
}

#[test]
fn open_with_starts_the_users_program_with_exactly_its_arguments() {
    let w = World::new();
    with_launcher(&w);
    let mut h = w.ui();
    menu(&mut h, "node-1");
    press(&mut h, "Open with…");
    press(&mut h, "Terminal");
    assert_eq!(
        w.spawned.argv(),
        vec![
            [
                "made-up-term",
                "-e",
                "ssh",
                "operator@127.0.0.1",
                "-p",
                "4022",
                "node-1"
            ]
            .map(String::from)
            .to_vec()
        ]
    );
    let audit = w.audit(Action::Launch);
    assert_eq!(audit.len(), 1, "{audit:?}");
    assert_eq!(audit[0].outcome, "ok");
    assert_eq!(
        audit[0].params.get("launcher").and_then(|v| v.as_str()),
        Some("Terminal")
    );
    assert_eq!(
        audit[0].bmc.as_ref().map(|b| b.name.as_str()),
        Some("node-1")
    );
    assert!(shows(&h, "Started Terminal."));
    assert_eq!(w.calls(), Vec::<String>::new());
}

#[test]
fn a_program_that_does_not_start_is_reported_and_audited_as_failed() {
    let w = World::new();
    with_launcher(&w);
    w.spawned.fail.store(true, Ordering::SeqCst);
    let mut h = w.ui();
    menu(&mut h, "node-1");
    press(&mut h, "Open with…");
    press(&mut h, "Terminal");
    assert_eq!(w.spawned.argv(), Vec::<Vec<String>>::new());
    assert!(shows(&h, "The program could not be started"));
    assert!(!shows(&h, "Started Terminal."));
    let audit = w.audit(Action::Launch);
    assert_eq!(audit.len(), 1, "{audit:?}");
    assert_ne!(audit[0].outcome, "ok");
}

#[test]
fn without_launchers_there_is_no_open_with() {
    let w = World::new();
    w.add("node-1", 4022);
    let mut h = w.ui();
    menu(&mut h, "node-1");
    assert!(has(&h, Role::Button, "Open web interface"));
    assert!(!has(&h, Role::Button, "Open with…"));
}

// ======================================================= F22 copy password

#[test]
fn copy_password_in_the_list_fills_the_clipboard_for_20_s() {
    let w = World::new();
    w.add("node-1", 4001);
    let mut h = w.ui();
    menu(&mut h, "node-1");
    assert_eq!(w.clip.calls(), vec![], "copied by opening the menu");
    press(&mut h, "Copy password");
    until(&mut h, "the clipboard was filled", |_| {
        !w.clip.calls().is_empty()
    });
    assert_eq!(
        w.clip.calls(),
        vec![ClipCall::Text {
            text: PASSWORD.into(),
            sensitive: true
        }]
    );
    let audit = w.audit(Action::PasswordCopy);
    assert_eq!(audit.len(), 1, "{audit:?}");
    assert_eq!(audit[0].outcome, "ok");
    assert!(!w.on_disk(PASSWORD), "the password is in a file");
    assert_eq!(
        w.calls(),
        Vec::<String>::new(),
        "a login to copy a password"
    );

    w.clock.advance(Duration::from_secs(19));
    settle(&mut h);
    assert_eq!(w.clip.clears(), 0, "cleared a second early");
    assert_eq!(w.clip.text().as_deref(), Some(PASSWORD));
    w.clock.advance(Duration::from_secs(1));
    until(&mut h, "the clipboard is cleared", |_| w.clip.clears() == 1);
    assert_eq!(w.clip.text(), None);
    settle(&mut h);
    assert_eq!(w.clip.clears(), 1, "cleared once, not again and again");
}

#[test]
fn a_password_from_a_helper_program_is_not_copied() {
    let w = World::new();
    w.edit_config(|c| {
        c.upsert_profile(Profile {
            name: "vault".into(),
            username: "svc-user".into(),
            source: Source::Command {
                // Any absolute path will do: it must not be run.
                argv: vec![
                    std::env::current_exe()
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .to_owned(),
                ],
                timeout_secs: 10,
            },
        })
        .unwrap();
    });
    let mut bmc = Bmc::new("node-1", "127.0.0.1", "fake", "");
    bmc.port = Some(4001);
    bmc.profile = Some("vault".into());
    w.edit_config(|c| c.upsert_without_driver(bmc.clone()).unwrap());
    let mut h = w.ui();
    menu(&mut h, "node-1");
    press(&mut h, "Copy password");
    settle(&mut h);
    assert_eq!(w.clip.calls(), vec![]);
    assert!(shows(&h, "Not copied"));
    let audit = w.audit(Action::PasswordCopy);
    assert_eq!(audit.len(), 1, "{audit:?}");
    assert_ne!(audit[0].outcome, "ok");
}

// ==================================================== shared catalog entries

fn shared_world() -> (World, Bmc) {
    let w = World::new();
    let mut shared = Bmc::new("shared-node", "127.0.0.1", "fake", "operator");
    shared.port = Some(4055);
    let catalog = Config {
        bmcs: vec![shared.clone()],
        ..Config::default()
    };
    let file = w.outside("catalog.toml");
    std::fs::write(&file, catalog.to_toml()).unwrap();
    w.edit_config(|c| c.settings.catalog = Some(file.to_str().unwrap().to_owned()));
    w.secrets.set(&shared.id, &Secret::new(PASSWORD)).unwrap();
    w.pin(4055);
    (w, shared)
}

#[test]
fn an_entry_of_the_shared_catalog_can_be_connected_to() {
    let (w, shared) = shared_world();
    let mut h = w.ui();
    until(&mut h, "the catalog is read", |h| {
        h.state().is_shared(&shared.id)
    });
    assert_eq!(w.saved().bmcs.len(), 0, "the entry is not a personal one");
    menu(&mut h, "shared-node");
    press(&mut h, "Open console window");
    until(&mut h, "the driver opened a console", |_| {
        w.calls_of("open_console 4055") == 1
    });
    assert_eq!(w.calls(), vec!["open_console 4055".to_owned()]);
    assert_eq!(w.audit(Action::Connect).len(), 1);
    assert_eq!(w.saved().bmcs.len(), 0, "connecting made a personal copy");
}

#[test]
fn an_entry_of_the_shared_catalog_can_be_managed() {
    let (w, shared) = shared_world();
    let mut h = w.ui();
    until(&mut h, "the catalog is read", |h| {
        h.state().is_shared(&shared.id)
    });
    manage(&mut h, "shared-node");
    until(&mut h, "the driver was asked", |_| {
        w.calls_of("system_info 4055") == 1
    });
    // The view stays (it used to close in the same frame) and shows what
    // the BMC said.
    see(&mut h, "SER-4055");
    assert!(has(&h, Role::Button, "Back"));
    assert_eq!(
        w.rec.lock().unwrap().logins,
        vec![("operator".to_owned(), PASSWORD.to_owned())]
    );
}
