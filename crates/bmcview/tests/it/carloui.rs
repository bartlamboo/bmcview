//! BMCs listed by an inventory server: signing in, the read-only list, and
//! connecting with an address and a login that are fetched at that moment.
//!
//! Everything listens on 127.0.0.1: a fake Carlo server (TLS, recording
//! every request), fake TLS servers standing in for BMCs, a fake SOCKS
//! proxy. The tests assert on what those recorded, on what the fake driver
//! was called with and on files on disk.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::program_log;
use std::time::{Duration, Instant};

use bmcview::{Deps, MainUi};
use bmcview_carlo::CarloConnector;
use bmcview_carlo::testkit::{AccessRoute, FakeCarlo, FakeHost, FakeUser, TunnelRoute, Tunnelled};
use bmcview_core::audit::{Action, AuditLog, Entry, Filter};
use bmcview_core::config::{Config, ProxyDef, ProxyKind};
use bmcview_core::fleet::Dot;
use bmcview_core::guard::ManualClock;
use bmcview_core::paths::Paths;
use bmcview_core::remote::{RemoteDef, remote_entry};
use bmcview_core::secrets::{MemoryStore, Secret, SecretStore};
use bmcview_core::tofu::{self, CaBundle, PinStore};
use bmcview_driver_api::{
    Capabilities, Console, ConsoleBackend, Credentials, Descriptor, Driver, EndReason, Error,
    Indicator, Input, Media, MediaBackend, MediaRequest, MediaState, Registry, SystemInfo, Target,
    async_trait,
};
use bmcview_kit::testkit::{FakeSocks, FakeTls, TlsIdentity};
use eframe::egui::accesskit::Role;
use eframe::egui::{Key, Modifiers};
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;

/// Made-up strings; nothing real has these.
const CARLO_PASSWORD: &str = "made-up-CARLO-pw-7731";
const WRONG_PASSWORD: &str = "made-up-WRONG-carlo-pw-0462";
const BMC_PASSWORD: &str = "made-up-BMC-pw-5521";
const BMC_USER: &str = "fleet-admin";
/// The type the fake server names, and the driver that stands for it here.
const FLAVOR: &str = "megarac-spx";
const DRIVER: &str = "ami-megarac";

const MAC_A: &str = "00:00:5e:00:53:0a";
const MAC_B: &str = "00:00:5e:00:53:0b";
const MAC_C: &str = "00:00:5e:00:53:0c";
const MAC_D: &str = "00:00:5e:00:53:0d";

type Ui = Harness<'static, MainUi>;

// ---------------------------------------------------------------- the fake

/// One call of the driver that carried a login.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Call {
    method: &'static str,
    host: String,
    port: u16,
    user: String,
    password: String,
}

#[derive(Default)]
struct Rec {
    calls: Vec<Call>,
    /// `open_console` really connects first, the way a driver would: TLS to
    /// the target, through its proxy, checked by its trust.
    dial: bool,
    /// What each of those connections came to.
    dials: Vec<Result<(), String>>,
}

type Shared = Arc<Mutex<Rec>>;

struct Fake {
    descriptor: Descriptor,
    rec: Shared,
}

impl Fake {
    fn note(&self, method: &'static str, target: &Target, creds: &Credentials) {
        self.rec.lock().unwrap().calls.push(Call {
            method,
            host: target.host.clone(),
            port: target.port,
            user: creds.username.clone(),
            password: creds.password().to_owned(),
        });
    }
}

#[async_trait]
impl Driver for Fake {
    fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }

    async fn system_info(&self, target: &Target, creds: &Credentials) -> Result<SystemInfo, Error> {
        self.note("system_info", target, creds);
        Ok(SystemInfo::default())
    }

    async fn open_console(
        &self,
        target: &Target,
        creds: &Credentials,
        _variant: Option<&str>,
    ) -> Result<Console, Error> {
        self.note("open_console", target, creds);
        let dial = self.rec.lock().unwrap().dial;
        if dial {
            let result = bmcview_kit::net::dial_tls(target, target.port).await;
            self.rec
                .lock()
                .unwrap()
                .dials
                .push(result.as_ref().map(|_| ()).map_err(|e| e.to_string()));
            result?;
        }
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

    fn accepts_media_url(&self, _variant: Option<&str>) -> bool {
        true
    }

    async fn mount_iso(
        &self,
        target: &Target,
        creds: &Credentials,
        _variant: Option<&str>,
        request: MediaRequest,
    ) -> Result<Media, Error> {
        self.note("mount_iso", target, creds);
        // A BMC that fetches its media itself: a local file has to be
        // published for it first.
        let _published = match &request {
            MediaRequest::Local { image, publisher } => {
                Some(publisher.publish(image, &target.host)?)
            }
            MediaRequest::Url(_) => None,
        };
        Ok(MediaBackend::spawn(move |backend| async move {
            backend.set_state(MediaState::Mounted);
            let _ = backend.stop.await;
            Ok(())
        }))
    }

    async fn indicator(&self, target: &Target, creds: &Credentials) -> Result<Indicator, Error> {
        self.note("indicator", target, creds);
        Ok(Indicator::Off)
    }

    async fn set_indicator(
        &self,
        target: &Target,
        creds: &Credentials,
        _on: bool,
    ) -> Result<(), Error> {
        self.note("set_indicator", target, creds);
        Ok(())
    }
}

// --------------------------------------------------------------- the world

struct World {
    dir: tempfile::TempDir,
    paths: Paths,
    secrets: Arc<MemoryStore>,
    pins: Arc<PinStore>,
    registry: Registry,
    rec: Shared,
    clock: Arc<ManualClock>,
    /// What answers on the web port of every BMC: the fake driver's default
    /// port leads here.
    bmc: FakeTls,
    runtime: tokio::runtime::Runtime,
}

impl World {
    fn new() -> Self {
        program_log();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let bmc = runtime.block_on(FakeTls::start(TlsIdentity::self_signed(&[
            "127.0.0.1",
            "localhost",
        ])));
        let rec = Shared::default();
        let mut registry = Registry::new();
        registry.register(Arc::new(Fake {
            descriptor: Descriptor {
                id: DRIVER,
                name: "Fake",
                badge: "FK",
                icon: None,
                default_port: bmc.port,
                variants: &[],
                capabilities: Capabilities {
                    system_info: true,
                    console: true,
                    keyboard: true,
                    virtual_media: true,
                    indicator: true,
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
            secrets: Arc::new(MemoryStore::new()),
            pins,
            registry,
            rec,
            clock: Arc::new(ManualClock::new()),
            bmc,
            runtime,
            dir,
        }
    }

    fn carlo(&self, users: Vec<FakeUser>, hosts: Vec<FakeHost>) -> FakeCarlo {
        self.runtime.block_on(FakeCarlo::start(users, hosts))
    }

    /// The window, with a connector that trusts the authority of `trusted`
    /// (or no authority at all).
    fn ui(&self, trusted: Option<&FakeCarlo>) -> Ui {
        let deps = Deps {
            paths: self.paths.clone(),
            secrets: self.secrets.clone(),
            pins: self.pins.clone(),
            registry: self.registry.clone(),
            runtime: self.runtime.handle().clone(),
        };
        let roots = trusted
            .map(|c| Arc::new(CaBundle::from_pem(c.ca_pem().as_bytes(), "the fake's CA").unwrap()));
        let mut ui = MainUi::with_clock(deps, self.clock.clone());
        ui.add_remote_connector(Arc::new(CarloConnector::with_roots(roots)));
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

    /// The server "lab" in the config, its password in the keychain.
    fn server(&self, url: &str, user: &str, password: &str, proxy: Option<&str>) -> RemoteDef {
        let def = RemoteDef {
            name: "lab".into(),
            kind: bmcview_carlo::KIND.into(),
            url: url.into(),
            username: user.into(),
            browser_sign_in: false,
            proxy: proxy.map(str::to_owned),
        };
        self.edit_config(|c| c.remotes.push(def.clone()));
        self.secrets
            .set(&remote_entry("lab"), &Secret::new(password))
            .unwrap();
        def
    }

    /// As if the user had accepted the certificate of the fake BMC before,
    /// under the address of the list and under the one handed out.
    fn trust_bmc(&self) {
        // 443: where an entry of unknown type is taken to listen.
        for (name, port) in [
            ("127.0.0.1", self.bmc.port),
            ("localhost", self.bmc.port),
            ("127.0.0.1", 443),
        ] {
            self.pins
                .trust(
                    &tofu::endpoint(name, port),
                    &tofu::fingerprint(b"a made-up certificate"),
                )
                .unwrap();
        }
    }

    /// The call the fake driver must have got: the address and the login
    /// the server handed out.
    fn handed_out(&self, method: &'static str) -> Call {
        Call {
            method,
            host: "localhost".into(),
            port: self.bmc.port,
            user: BMC_USER.into(),
            password: BMC_PASSWORD.into(),
        }
    }

    fn calls(&self) -> Vec<Call> {
        self.rec.lock().unwrap().calls.clone()
    }

    fn dials(&self) -> Vec<Result<(), String>> {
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

fn alice(sees: &[i64]) -> FakeUser {
    FakeUser {
        name: "alice".into(),
        password: CARLO_PASSWORD.into(),
        sees: sees.to_vec(),
    }
}

/// A machine whose BMC is of the type the fake driver stands for. The list
/// says `127.0.0.1`; what is handed out on connect says `localhost`, so a
/// test can tell which of the two was used.
fn host(id: i64, mac: &str, name: &str) -> FakeHost {
    let mut host = FakeHost::new(id, mac, name, "127.0.0.1");
    host.access_ip = Some("localhost".into());
    host.username = BMC_USER.into();
    host.password = BMC_PASSWORD.into();
    host.flavor = Some(FLAVOR.into());
    host
}

/// The same machine on a server whose list names the type already.
fn typed(id: i64, mac: &str, name: &str) -> FakeHost {
    let mut host = host(id, mac, name);
    host.listed_flavor = Some(FLAVOR.into());
    host
}

fn access_path(id: i64) -> String {
    format!("/api/hosts/{id}/bmc-access")
}

fn logins(carlo: &FakeCarlo) -> usize {
    carlo.count("POST", "/api/auth/login")
}

fn lists(carlo: &FakeCarlo) -> usize {
    carlo.count("GET", "/api/hosts")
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

fn has(h: &Ui, label: &str) -> bool {
    h.query_all_by_role_and_label(Role::Button, label)
        .next()
        .is_some()
}

fn press(h: &mut Ui, label: &str) {
    h.get_by_role_and_label(Role::Button, label).click();
    pump(h, 4);
}

/// Back to the main window alone: the settings window is closed.
fn main_window(h: &mut Ui) {
    h.state_mut().close_settings();
    pump(h, 2);
}

/// Chooses a part of the main window in its Go menu.
fn go(h: &mut Ui, label: &str) {
    // What is set up once is a page of the settings window; the rest is a
    // part of the main window.
    if matches!(
        label,
        "Network" | "Servers" | "Credential profiles" | "Import and export"
    ) {
        // Inside the test's one window the settings window lies over the
        // menu bar; as a window of its own it does not.
        main_window(h);
        press(h, "File");
        press(h, "Settings…");
        press(h, label);
    } else {
        main_window(h);
        press(h, "Go");
        press(h, label);
    }
}

fn type_into(h: &mut Ui, role: Role, label: &str, text: &str) {
    h.get_by_role_and_label(role, label).focus();
    pump(h, 2);
    h.get_by_role_and_label(role, label).type_text(text);
    pump(h, 3);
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

/// Signs in to "lab" with the button in the bar above the list and waits
/// for its list on the page of the servers.
fn sign_in(h: &mut Ui, carlo: &FakeCarlo) {
    press(h, "Sign in to lab");
    until(h, "the list was read", |_| lists(carlo) == 1);
    until(h, "the bar stops offering it", |h| {
        !has(h, "Sign in to lab")
    });
    go(h, "Servers");
    until(h, "signed in", |h| has(h, "Refresh lab"));
    until(h, "the list is taken in", |h| shows(h, "BMCs shown"));
}

/// Connects to an entry whose BMC certificate is new: the question comes
/// first, then the driver is called.
fn connect_trusting(h: &mut Ui, w: &World, name: &str) {
    let before = w.calls().len();
    press(h, &format!("Connect to {name}"));
    until(h, "the certificate is asked about", |h| {
        has(h, "Trust this certificate")
    });
    assert_eq!(
        w.calls().len(),
        before,
        "a login before the certificate was trusted"
    );
    press(h, "Trust this certificate");
    until(h, "the driver was called", |_| w.calls().len() > before);
}

// ================================================================ the list

#[test]
fn the_list_is_what_the_server_shows_this_user_and_listing_asks_for_no_login() {
    let w = World::new();
    let mut offline = host(2, MAC_B, "node-b");
    offline.status = "offline".into();
    let mut no_address = host(4, MAC_D, "node-d");
    no_address.bmc_ip = None;
    let carlo = w.carlo(
        vec![
            alice(&[1, 2, 4]),
            FakeUser {
                name: "bob".into(),
                password: CARLO_PASSWORD.into(),
                sees: vec![3],
            },
        ],
        vec![
            host(1, MAC_A, "node-a"),
            offline,
            host(3, MAC_C, "node-c"),
            no_address,
        ],
    );
    let def = w.server(&carlo.url(), "alice", CARLO_PASSWORD, None);
    let mut h = w.ui(Some(&carlo));
    assert_eq!(carlo.connections(), 0, "contacted before anyone signed in");

    sign_in(&mut h, &carlo);
    assert_eq!(logins(&carlo), 1);
    assert!(shows(&h, "node-a") && shows(&h, MAC_A));
    assert!(shows(&h, "node-d") && shows(&h, "no address"));
    assert!(!has(&h, "Connect to node-d"), "nothing to connect to");
    // What the server calls unreachable is left out until asked for.
    assert!(!shows(&h, "node-b"));
    assert!(shows(&h, "2 of 3 BMCs shown"));
    // What this account may not see is not there at all.
    assert!(!shows(&h, "node-c") && !shows(&h, MAC_C));
    // An authority vouches for the server: no question, no pin.
    assert!(!has(&h, "Trust this certificate"));
    assert_eq!(w.pins.get(&tofu::endpoint("localhost", carlo.port)), None);

    h.get_by_role_and_label(Role::CheckBox, "Reachable only")
        .click();
    pump(&mut h, 4);
    assert!(shows(&h, "node-b") && shows(&h, "3 of 3 BMCs shown"));
    assert!(!shows(&h, "node-c"));

    press(&mut h, "Refresh lab");
    until(&mut h, "the list was read again", |_| lists(&carlo) == 2);
    settle(&mut h);

    // The entries are in the inventory, read-only, and not in the config.
    let id = def.entry_id(MAC_A);
    assert!(h.state().is_shared(&id));
    assert!(!h.state().is_shared(&def.entry_id(MAC_C)));
    assert!(
        !h.state().is_shared(&def.entry_id(MAC_D)),
        "an entry without an address"
    );
    assert_eq!(w.saved().bmcs.len(), 0);
    go(&mut h, "BMCs");
    assert!(shows(&h, "node-a"));
    assert!(!shows(&h, "node-c"));

    // Listing and refreshing asked for nobody's login, twice over.
    assert_eq!(carlo.count_containing("bmc-access"), 0);
    assert_eq!(carlo.count_containing("bmc-proxy"), 0);
    assert_eq!(logins(&carlo), 1);
    assert_eq!(w.calls(), vec![]);
}

#[test]
fn another_account_sees_its_own_machines_only() {
    let w = World::new();
    let carlo = w.carlo(
        vec![
            alice(&[1]),
            FakeUser {
                name: "bob".into(),
                password: CARLO_PASSWORD.into(),
                sees: vec![3],
            },
        ],
        vec![host(1, MAC_A, "node-a"), host(3, MAC_C, "node-c")],
    );
    w.server(&carlo.url(), "bob", CARLO_PASSWORD, None);
    let mut h = w.ui(Some(&carlo));
    sign_in(&mut h, &carlo);
    assert!(shows(&h, "node-c") && shows(&h, "1 of 1 BMCs shown"));
    assert!(!shows(&h, "node-a"));
}

// ============================================================== connecting

#[test]
fn connecting_fetches_the_login_once_uses_it_and_leaves_nothing_on_disk() {
    let w = World::new();
    let carlo = w.carlo(
        vec![alice(&[1, 2])],
        vec![host(1, MAC_A, "node-a"), host(2, MAC_B, "node-b")],
    );
    let def = w.server(&carlo.url(), "alice", CARLO_PASSWORD, None);
    let id = def.entry_id(MAC_A);
    let mut h = w.ui(Some(&carlo));
    sign_in(&mut h, &carlo);
    assert_eq!(carlo.count_containing("bmc-access"), 0);

    connect_trusting(&mut h, &w, "node-a");
    // The driver got the address and the login the server handed out, not
    // the address of the list.
    let expected = Call {
        method: "open_console",
        host: "localhost".into(),
        port: w.bmc.port,
        user: BMC_USER.into(),
        password: BMC_PASSWORD.into(),
    };
    assert_eq!(w.calls(), vec![expected.clone()]);
    settle(&mut h);
    // One fetch, for this machine, although the certificate question came
    // in between.
    assert_eq!(carlo.count("GET", &access_path(1)), 1);
    assert_eq!(carlo.count_containing("bmc-access"), 1);
    assert_eq!(carlo.count_containing("/api/hosts/2"), 0);
    assert_eq!(carlo.count_containing("bmc-proxy"), 0);
    assert_eq!(logins(&carlo), 1);

    // One audit line for the fetch: who, which server, which BMC.
    let fetched = w.audit(Action::CredentialFetch);
    assert_eq!(fetched.len(), 1, "{fetched:?}");
    let line = &fetched[0];
    assert_eq!(line.outcome, "ok");
    assert_eq!(line.bmc.as_ref().map(|b| b.id.as_str()), Some(id.as_str()));
    assert_eq!(line.params["source"], "lab");
    assert_eq!(line.params["account"], "alice");
    assert_eq!(line.params["mac"], MAC_A);
    // The first try stopped at the certificate question; one went through.
    let connects = w.audit(Action::Connect);
    assert_eq!(
        connects.iter().filter(|e| e.outcome == "ok").count(),
        1,
        "{connects:?}"
    );

    assert!(
        h.state().remote_login_held(&id),
        "the session is open and its login is not held"
    );
    press(&mut h, "Disconnect");
    until(&mut h, "the login was given back", |h| {
        !h.state().remote_login_held(&id)
    });
    settle(&mut h);

    // Nothing of it stayed anywhere.
    assert!(
        w.on_disk("credential-fetch"),
        "the scan reads the audit log"
    );
    assert!(!w.on_disk(BMC_PASSWORD), "the BMC password is in a file");
    assert!(
        !w.on_disk(CARLO_PASSWORD),
        "the server password is in a file"
    );
    let tokens = carlo.tokens();
    assert_eq!(tokens.len(), 1);
    assert!(!w.on_disk(&tokens[0]), "the token is in a file");
    assert!(!w.on_disk("fake-carlo-token"));
    assert_eq!(w.secrets.get(&id).unwrap().map(|_| ()), None);
    assert_eq!(w.saved().bmcs.len(), 0, "connecting made a personal copy");

    // The next connection asks the server again.
    go(&mut h, "Servers");
    press(&mut h, "Connect to node-a");
    until(&mut h, "the driver was called again", |_| {
        w.calls().len() == 2
    });
    assert_eq!(w.calls(), vec![expected.clone(), expected]);
    settle(&mut h);
    assert_eq!(carlo.count("GET", &access_path(1)), 2);
    assert_eq!(carlo.count_containing("bmc-access"), 2);
    assert_eq!(w.audit(Action::CredentialFetch).len(), 2);
    assert_eq!(logins(&carlo), 1);
}

/// A question that comes between "Connect" and the console does not move
/// the console to a window: it still shows on its entry afterwards.
#[test]
fn connect_on_the_entry_stays_on_the_entry_after_the_certificate_question() {
    let w = World::new();
    let carlo = w.carlo(vec![alice(&[1])], vec![host(1, MAC_A, "node-a")]);
    let def = w.server(&carlo.url(), "alice", CARLO_PASSWORD, None);
    let mut h = w.ui(Some(&carlo));
    sign_in(&mut h, &carlo);
    let id = def.entry_id(MAC_A);

    menu(&mut h, "Connect");
    until(&mut h, "the certificate is asked about", |h| {
        has(h, "Trust this certificate")
    });
    assert!(w.calls().is_empty());
    press(&mut h, "Trust this certificate");
    until(&mut h, "the driver was called", |_| !w.calls().is_empty());
    settle(&mut h);
    let facts = h.state().console_facts(&id).expect("a console");
    assert!(!facts.in_window, "the console moved to a window");
}

/// A console that came up says that the BMC answers. With the background
/// check switched off nothing else can have turned the dot to reachable.
#[test]
fn a_console_that_came_up_makes_the_dot_reachable() {
    let w = World::new();
    without_background_check(&w);
    let (_carlo, id, mut h) = one_trusted(&w);
    settle(&mut h);
    assert_eq!(h.state().fleet_status(&id).dot(), Dot::Unknown);
    assert_eq!(w.calls(), vec![]);

    press(&mut h, "Connect to node-a");
    until(&mut h, "the dot follows the console", |h| {
        h.state().fleet_status(&id).dot() == Dot::Reachable
    });
    assert!(h.state().console_facts(&id).is_some(), "no console");
}

/// A machine whose BMC is on a network this computer is not in: the list
/// and the hand-out name an address nothing here can connect to
/// (192.0.2.0/24 is reserved for documentation). Only the server knows the
/// way, and for the fake that is localhost.
fn far(id: i64, mac: &str, name: &str) -> FakeHost {
    let mut host = host(id, mac, name);
    host.bmc_ip = Some(FAR.into());
    host.access_ip = Some(FAR.into());
    host.relay_ip = Some("127.0.0.1".into());
    host
}

const FAR: &str = "192.0.2.10";

#[test]
fn every_connection_to_a_bmc_of_the_server_is_made_by_the_server() {
    let w = World::new();
    w.really_dial();
    without_background_check(&w);
    let carlo = w.carlo(vec![alice(&[1])], vec![far(1, MAC_A, "node-a")]);
    w.server(&carlo.url(), "alice", CARLO_PASSWORD, None);
    let mut h = w.ui(Some(&carlo));
    sign_in(&mut h, &carlo);
    assert_eq!(carlo.tunnels(), vec![], "listing connected to a BMC");

    connect_trusting(&mut h, &w, "node-a");
    until(&mut h, "the driver connected", |_| !w.dials().is_empty());
    // The driver was given the BMC's own address, and its connection there
    // worked although nothing here can reach that address.
    assert_eq!(w.calls()[0].host, FAR);
    assert_eq!(w.dials(), vec![Ok(())]);
    assert_eq!(
        w.pins.get(&tofu::endpoint(FAR, w.bmc.port)),
        Some(tofu::fingerprint(&w.bmc.leaf_der())),
        "the certificate that was asked about is the BMC's"
    );
    // Every connection the BMC got is one the server made: the certificate
    // check and the driver's own, each a tunnel for this machine and port.
    until(&mut h, "the BMC counted what the server opened", |_| {
        w.bmc.connections() >= 2 && w.bmc.connections() == carlo.tunnels().len()
    });
    settle(&mut h);
    let tunnels = carlo.tunnels();
    assert_eq!(w.bmc.connections(), tunnels.len(), "{tunnels:?}");
    assert!(
        tunnels.iter().all(|t| *t
            == Tunnelled {
                host: 1,
                port: w.bmc.port
            }),
        "{tunnels:?}"
    );
    // Each tunnel was one upgrade with the sign-in in a header.
    let token = carlo.tokens()[0].clone();
    let upgrades: Vec<_> = carlo
        .seen()
        .into_iter()
        .filter(|s| s.path == "/ws/bmc-tunnel/1")
        .collect();
    assert_eq!(upgrades.len(), tunnels.len());
    assert!(
        upgrades
            .iter()
            .all(|s| s.bearer.as_deref() == Some(token.as_str())
                && s.query == format!("port={}", w.bmc.port)),
        "{upgrades:?}"
    );
    assert!(!w.on_disk(&token), "the token is in a file");
}

#[test]
fn the_reachability_check_of_such_a_bmc_asks_the_server_too() {
    // The twin (second round): the server does not get through, while the
    // BMC itself is up and, for the fake, even reachable from here.
    for relayed in [true, false] {
        let w = World::new();
        // The list names the type, so the port is known without a login.
        let mut a = far(1, MAC_A, "node-a");
        a.listed_flavor = Some(FLAVOR.into());
        if !relayed {
            a.bmc_ip = Some("127.0.0.1".into());
        }
        let host = a.bmc_ip.clone().unwrap();
        let carlo = w.carlo(vec![alice(&[1])], vec![a]);
        if !relayed {
            carlo.set_tunnel(TunnelRoute::Closes(4502));
        }
        let def = w.server(&carlo.url(), "alice", CARLO_PASSWORD, None);
        w.pins
            .trust(
                &tofu::endpoint(&host, w.bmc.port),
                &tofu::fingerprint(&w.bmc.leaf_der()),
            )
            .unwrap();
        let id = def.entry_id(MAC_A);
        let mut h = w.ui(Some(&carlo));
        sign_in(&mut h, &carlo);
        until(&mut h, "the BMC was checked", |h| {
            h.state().fleet_status(&id).checked_at.is_some()
        });
        settle(&mut h);
        let dot = h.state().fleet_status(&id).dot();
        assert_eq!(dot == Dot::Reachable, relayed, "{dot:?}");
        assert_eq!(w.bmc.connections(), carlo.tunnels().len());
        assert_eq!(carlo.tunnels().is_empty(), !relayed);
        assert!(carlo.count_containing("/ws/bmc-tunnel/1") >= 1);
        assert_eq!(w.calls(), vec![], "a reachability check logged in");
        assert_eq!(carlo.count_containing("bmc-access"), 0);
    }
}

#[test]
fn a_proxy_named_for_the_server_does_not_lead_around_it() {
    let w = World::new();
    w.really_dial();
    without_background_check(&w);
    let socks = w.runtime.block_on(FakeSocks::start(None));
    w.edit_config(|c| {
        c.upsert_proxy(ProxyDef::new(
            "tunnel",
            ProxyKind::Socks5,
            "127.0.0.1",
            socks.port,
        ))
        .unwrap()
    });
    let carlo = w.carlo(vec![alice(&[1])], vec![far(1, MAC_A, "node-a")]);
    w.server(&carlo.url(), "alice", CARLO_PASSWORD, Some("tunnel"));
    let mut h = w.ui(Some(&carlo));
    sign_in(&mut h, &carlo);

    connect_trusting(&mut h, &w, "node-a");
    until(&mut h, "the driver connected", |_| !w.dials().is_empty());
    assert_eq!(w.dials(), vec![Ok(())]);
    settle(&mut h);
    assert_eq!(socks.connects(), Vec::<String>::new());
    assert_eq!(w.bmc.connections(), carlo.tunnels().len());
    assert!(carlo.tunnels().len() >= 2);
}

#[test]
fn a_server_that_cannot_relay_is_called_too_old_and_no_bmc_is_connected_directly() {
    let w = World::new();
    w.really_dial();
    without_background_check(&w);
    // Here the BMC IS reachable from this computer, under the address the
    // server names: a fallback to a direct connection would succeed.
    let mut a = host(1, MAC_A, "node-a");
    a.access_ip = Some("127.0.0.1".into());
    let carlo = w.carlo(vec![alice(&[1])], vec![a]);
    carlo.set_tunnel(TunnelRoute::Missing);
    w.server(&carlo.url(), "alice", CARLO_PASSWORD, None);
    let mut h = w.ui(Some(&carlo));
    sign_in(&mut h, &carlo);

    press(&mut h, "Connect to node-a");
    see(&mut h, "no bmc-tunnel endpoint");
    settle(&mut h);
    assert!(carlo.count_containing("/ws/bmc-tunnel/1") >= 1);
    assert_eq!(carlo.tunnels(), vec![]);
    assert_eq!(w.bmc.connections(), 0, "a connection went past the server");
    assert_eq!(w.calls(), vec![], "a login was sent");
}

#[test]
fn an_image_on_this_computer_is_refused_for_a_bmc_that_cannot_reach_it() {
    let w = World::new();
    without_background_check(&w);
    let (_carlo, _id, mut h) = one_trusted(&w);
    let image = w.dir.path().join("made-up.iso");
    std::fs::write(&image, vec![7u8; 4096]).unwrap();
    menu(&mut h, "Mount ISO…");
    type_into(&mut h, Role::TextInput, "ISO file", image.to_str().unwrap());
    press(&mut h, "Mount");
    // The BMC would be told a URL on this computer and wait on it.
    see(&mut h, "cannot fetch an image from this computer");
    let mounts = w.audit(Action::Mount);
    assert_eq!(mounts.len(), 1, "{mounts:?}");
    assert_ne!(mounts[0].outcome, "ok");
}

// ============================================================== signing in

#[test]
fn a_wrong_password_is_tried_once() {
    let w = World::new();
    let carlo = w.carlo(vec![alice(&[1])], vec![host(1, MAC_A, "node-a")]);
    w.server(&carlo.url(), "alice", WRONG_PASSWORD, None);
    let mut h = w.ui(Some(&carlo));
    press(&mut h, "Sign in to lab");
    until(&mut h, "the login was refused", |h| {
        logins(&carlo) == 1 && has(h, "Sign in to lab")
    });
    // Said on the page the button is on, not only under Servers.
    assert!(shows(&h, "Signing in to lab did not work."));
    settle(&mut h);
    w.clock.advance(Duration::from_secs(600));
    settle(&mut h);
    assert_eq!(logins(&carlo), 1, "the refused login was tried again");
    assert_eq!(carlo.seen().len(), 1, "{:?}", carlo.seen());
    assert!(!shows(&h, "node-a"));
    go(&mut h, "Servers");
    assert!(!has(&h, "Refresh lab"));
    assert!(shows(&h, "Not signed in."));
    assert_eq!(carlo.tokens(), Vec::<String>::new());
    assert!(!w.on_disk(WRONG_PASSWORD), "the password is in a file");
    assert!(!shows(&h, WRONG_PASSWORD));
}

#[test]
fn a_plain_http_address_is_refused_and_nothing_connects() {
    let w = World::new();
    let carlo = w.carlo(vec![alice(&[1])], vec![host(1, MAC_A, "node-a")]);
    let plain = format!("http://localhost:{}", carlo.port);
    let mut h = w.ui(Some(&carlo));
    go(&mut h, "Servers");
    assert!(shows(&h, "No server yet."));

    press(&mut h, "Add a Carlo server…");
    type_into(&mut h, Role::TextInput, "Name", "lab");
    type_into(&mut h, Role::TextInput, "Address (https)", &plain);
    type_into(&mut h, Role::TextInput, "User name", "alice");
    type_into(&mut h, Role::PasswordInput, "Password", CARLO_PASSWORD);
    press(&mut h, "Save");
    settle(&mut h);
    assert!(has(&h, "Save"), "the form closed on an http address");
    assert_eq!(w.saved().remotes, vec![]);
    assert_eq!(
        w.secrets.get(&remote_entry("lab")).unwrap().map(|_| ()),
        None
    );
    assert_eq!(carlo.connections(), 0);

    // The twin: the same form with https is saved, and signing in works.
    retype(&mut h, "Address (https)", &carlo.url());
    press(&mut h, "Save");
    assert!(!has(&h, "Save"));
    let saved = w.saved();
    assert_eq!(saved.remotes.len(), 1);
    assert_eq!(
        (
            saved.remotes[0].name.as_str(),
            saved.remotes[0].url.as_str(),
            saved.remotes[0].username.as_str(),
            saved.remotes[0].proxy.as_deref(),
        ),
        ("lab", carlo.url().as_str(), "alice", None)
    );
    assert_eq!(
        w.secrets
            .get(&remote_entry("lab"))
            .unwrap()
            .map(|s| s.expose().to_owned())
            .as_deref(),
        Some(CARLO_PASSWORD),
        "the password went to the keychain"
    );
    assert!(
        !w.on_disk(CARLO_PASSWORD),
        "the server password is in a file"
    );
    assert_eq!(carlo.connections(), 0, "saving contacted the server");
    main_window(&mut h);
    press(&mut h, "Sign in to lab");
    see(&mut h, "node-a");
    assert_eq!(logins(&carlo), 1);
}

#[test]
fn an_http_address_in_the_config_file_is_not_contacted_either() {
    let w = World::new();
    let carlo = w.carlo(vec![alice(&[1])], vec![host(1, MAC_A, "node-a")]);
    // Written past the form: such a config is not taken as it is, so there
    // is no server to sign in to. (That the connector itself refuses an
    // http address without connecting is shown in the connector's tests.)
    w.server(
        &format!("http://localhost:{}", carlo.port),
        "alice",
        CARLO_PASSWORD,
        None,
    );
    let mut h = w.ui(Some(&carlo));
    go(&mut h, "Servers");
    settle(&mut h);
    assert!(!has(&h, "Sign in to lab"));
    assert!(!shows(&h, "node-a"));
    assert_eq!(carlo.connections(), 0);
}

#[test]
fn an_unknown_certificate_is_asked_about_before_anything_is_sent() {
    let w = World::new();
    let carlo = w.carlo(vec![alice(&[1])], vec![host(1, MAC_A, "node-a")]);
    w.server(&carlo.url(), "alice", CARLO_PASSWORD, None);
    let endpoint = tofu::endpoint("localhost", carlo.port);
    // No authority vouches for this server.
    let mut h = w.ui(None);
    press(&mut h, "Sign in to lab");
    until(&mut h, "the certificate is asked about", |h| {
        has(h, "Trust this certificate")
    });
    assert!(shows(&h, "Nothing has been sent to it yet."));
    settle(&mut h);
    assert!(
        carlo.connections() >= 1,
        "the certificate was never fetched"
    );
    assert_eq!(carlo.seen().len(), 0, "{:?}", carlo.seen());

    // Not trusting it sends nothing and pins nothing.
    press(&mut h, "Close");
    settle(&mut h);
    assert_eq!(carlo.seen().len(), 0, "{:?}", carlo.seen());
    assert_eq!(w.pins.get(&endpoint), None);
    assert!(!shows(&h, "node-a"));

    // The twin: trusting it signs in, once.
    press(&mut h, "Sign in to lab");
    until(&mut h, "the certificate is asked about again", |h| {
        has(h, "Trust this certificate")
    });
    assert_eq!(carlo.seen().len(), 0);
    press(&mut h, "Trust this certificate");
    see(&mut h, "node-a");
    assert_eq!(logins(&carlo), 1);
    assert_eq!(
        w.pins.get(&endpoint),
        Some(tofu::fingerprint(carlo.leaf_der()))
    );

    // From then on it is known.
    go(&mut h, "Servers");
    press(&mut h, "Sign out of lab");
    assert!(!shows(&h, "node-a"));
    main_window(&mut h);
    press(&mut h, "Sign in to lab");
    until(&mut h, "signed in again", |_| logins(&carlo) == 2);
    see(&mut h, "node-a");
    assert!(!has(&h, "Trust this certificate"));
}

// ================================================= when the server says no

#[test]
fn an_expired_sign_in_asks_for_a_new_one_and_sends_nothing_more() {
    let w = World::new();
    let carlo = w.carlo(vec![alice(&[1])], vec![typed(1, MAC_A, "node-a")]);
    let def = w.server(&carlo.url(), "alice", CARLO_PASSWORD, None);
    // By the list's address (the check) and by the login's (connecting).
    for name in ["127.0.0.1", "localhost"] {
        w.pins
            .trust(
                &tofu::endpoint(name, w.bmc.port),
                &tofu::fingerprint(&w.bmc.leaf_der()),
            )
            .unwrap();
    }
    let mut h = w.ui(Some(&carlo));
    sign_in(&mut h, &carlo);
    // The first check of the new entry asks the server for a connection;
    // it is over before the count below starts.
    let id = def.entry_id(MAC_A);
    until(&mut h, "the BMC was checked", |h| {
        h.state().fleet_status(&id).checked_at.is_some()
    });
    settle(&mut h);
    assert_eq!(h.state().fleet_status(&id).dot(), Dot::Reachable);

    carlo.expire_tokens();
    press(&mut h, "Refresh lab");
    until(&mut h, "the refusal is shown", |h| {
        has(h, "Sign in again to lab")
    });
    let sent = carlo.seen().len();
    assert_eq!(lists(&carlo), 2);
    assert!(!has(&h, "Refresh lab"));
    // The last list stays, and says that it is old.
    assert!(shows(&h, "node-a") && shows(&h, "This list is old"));

    settle(&mut h);
    w.clock.advance(Duration::from_secs(600));
    for _ in 0..8 {
        settle(&mut h);
    }
    let paths: Vec<String> = carlo.seen().iter().map(|s| s.path.clone()).collect();
    assert_eq!(paths.len(), sent, "sent by itself: {paths:?}");
    assert_eq!(logins(&carlo), 1, "signed in again without being asked");

    // Connecting does not reach the server or the BMC either.
    press(&mut h, "Connect to node-a");
    see(&mut h, "Not signed in to lab.");
    for _ in 0..8 {
        settle(&mut h);
    }
    let paths: Vec<String> = carlo.seen().iter().map(|s| s.path.clone()).collect();
    assert_eq!(paths.len(), sent, "sent after the refusal: {paths:?}");
    assert_eq!(w.calls(), vec![]);
    press(&mut h, "Close");

    // The twin: asked for, a new sign-in happens, once, and works.
    carlo.accept_tokens();
    main_window(&mut h);
    press(&mut h, "Sign in again to lab");
    go(&mut h, "Servers");
    until(&mut h, "signed in again", |h| has(h, "Refresh lab"));
    until(&mut h, "the list is fresh", |h| {
        lists(&carlo) == 3 && !shows(h, "This list is old")
    });
    assert_eq!(logins(&carlo), 2);
    // The check that runs by itself goes the new sign-in's way, not to
    // where the old one's was.
    let tunnels = carlo.count("GET", "/ws/bmc-tunnel/1");
    settle(&mut h);
    w.clock.advance(Duration::from_secs(600));
    until(&mut h, "checked through the new sign-in", |_| {
        carlo.count("GET", "/ws/bmc-tunnel/1") > tunnels
    });
    settle(&mut h);
    assert_eq!(h.state().fleet_status(&id).dot(), Dot::Reachable);
    press(&mut h, "Connect to node-a");
    until(&mut h, "the driver was called", |_| w.calls().len() == 1);
    assert_eq!(carlo.count("GET", &access_path(1)), 1);
}

#[test]
fn a_sign_in_that_expired_is_noticed_on_connect_and_not_repeated() {
    let w = World::new();
    without_background_check(&w);
    let carlo = w.carlo(vec![alice(&[1])], vec![host(1, MAC_A, "node-a")]);
    w.server(&carlo.url(), "alice", CARLO_PASSWORD, None);
    let mut h = w.ui(Some(&carlo));
    sign_in(&mut h, &carlo);

    carlo.expire_tokens();
    press(&mut h, "Connect to node-a");
    see(&mut h, "lab no longer accepts the sign-in.");
    press(&mut h, "Close");
    go(&mut h, "Servers");
    assert!(has(&h, "Sign in again to lab"));
    settle(&mut h);
    assert_eq!(carlo.count("GET", &access_path(1)), 1, "asked again");
    assert_eq!(logins(&carlo), 1, "signed in again without being asked");

    // Asking again goes nowhere: the sign-in is gone until the user renews it.
    let before = carlo.seen().len();
    press(&mut h, "Connect to node-a");
    see(&mut h, "Not signed in to lab.");
    press(&mut h, "Close");
    settle(&mut h);
    assert_eq!(carlo.seen().len(), before, "{:?}", carlo.seen());
    assert_eq!(carlo.count("GET", &access_path(1)), 1);
    assert_eq!(w.calls(), vec![], "the BMC was contacted without a login");
    assert_eq!(w.bmc.connections(), 0);
    let fetched = w.audit(Action::CredentialFetch);
    assert_eq!(fetched.len(), 1);
    assert_ne!(fetched[0].outcome, "ok");
}

#[test]
fn a_server_without_the_endpoint_is_called_too_old_and_nothing_else_is_tried() {
    for route in [AccessRoute::Missing, AccessRoute::NotAllowed] {
        let w = World::new();
        without_background_check(&w);
        let carlo = w.carlo(vec![alice(&[1])], vec![host(1, MAC_A, "node-a")]);
        carlo.set_access(route);
        w.server(&carlo.url(), "alice", CARLO_PASSWORD, None);
        let mut h = w.ui(Some(&carlo));
        sign_in(&mut h, &carlo);

        press(&mut h, "Connect to node-a");
        see(&mut h, "this Carlo server is too old for bmcview");
        settle(&mut h);
        assert_eq!(carlo.count("GET", &access_path(1)), 1, "{route:?}");
        assert_eq!(carlo.count_containing("bmc-proxy"), 0, "{route:?}");
        assert_eq!(
            carlo.seen().iter().filter(|s| s.method != "GET").count(),
            1,
            "{route:?}: only the login may be something other than a GET"
        );
        assert_eq!(w.calls(), vec![], "{route:?}");
        assert_eq!(w.bmc.connections(), 0, "{route:?}");
        let fetched = w.audit(Action::CredentialFetch);
        assert_eq!(fetched.len(), 1, "{route:?}");
        assert_ne!(fetched[0].outcome, "ok", "{route:?}");
        // Still signed in: the server did not refuse the account.
        press(&mut h, "Close");
        go(&mut h, "Servers");
        assert!(has(&h, "Refresh lab"), "{route:?}");
    }
}

#[test]
fn a_server_that_cannot_be_read_leaves_the_last_list_marked_as_old() {
    let w = World::new();
    let carlo = w.carlo(vec![alice(&[1, 5])], vec![host(1, MAC_A, "node-a")]);
    let def = w.server(&carlo.url(), "alice", CARLO_PASSWORD, None);
    let mut h = w.ui(Some(&carlo));
    sign_in(&mut h, &carlo);
    assert!(!shows(&h, "This list is old"));

    carlo.fail_with(Some(503));
    press(&mut h, "Refresh lab");
    see(&mut h, "This list is old");
    assert_eq!(lists(&carlo), 2);
    assert!(shows(&h, "node-a"));
    assert!(h.state().is_shared(&def.entry_id(MAC_A)));
    // Not a refusal of the account: still signed in, nothing repeated.
    assert!(has(&h, "Refresh lab"));
    settle(&mut h);
    assert_eq!(lists(&carlo), 2, "read again by itself");
    assert_eq!(logins(&carlo), 1);

    // The twin: once the server answers, the list is the new one.
    carlo.fail_with(None);
    carlo.set_hosts(vec![host(5, MAC_B, "node-z")]);
    press(&mut h, "Refresh lab");
    see(&mut h, "node-z");
    assert!(!shows(&h, "This list is old"));
    assert!(!shows(&h, "node-a"));
    assert!(!h.state().is_shared(&def.entry_id(MAC_A)));
    assert!(h.state().is_shared(&def.entry_id(MAC_B)));
}

#[test]
fn removing_a_server_takes_its_entries_and_its_password_along() {
    let w = World::new();
    let carlo = w.carlo(vec![alice(&[1])], vec![host(1, MAC_A, "node-a")]);
    let def = w.server(&carlo.url(), "alice", CARLO_PASSWORD, None);
    let id = def.entry_id(MAC_A);
    let mut h = w.ui(Some(&carlo));
    sign_in(&mut h, &carlo);
    pump(&mut h, 4);
    assert!(h.state().is_shared(&id));

    press(&mut h, "Remove lab…");
    press(&mut h, "Cancel");
    assert_eq!(w.saved().remotes.len(), 1, "cancelled, and removed anyway");
    assert!(w.secrets.get(&remote_entry("lab")).unwrap().is_some());

    press(&mut h, "Remove lab…");
    press(&mut h, "Remove");
    pump(&mut h, 4);
    assert_eq!(w.saved().remotes, vec![]);
    assert_eq!(
        w.secrets.get(&remote_entry("lab")).unwrap().map(|_| ()),
        None
    );
    assert!(!h.state().is_shared(&id));
    assert!(shows(&h, "No server yet."));
}

// ================================= what does not start at the connect button

/// Opens the "…" menu of the only entry in the list and presses `item`.
fn menu(h: &mut Ui, item: &str) {
    go(h, "BMCs");
    press(h, "…");
    press(h, item);
}

const KEPT: Duration = Duration::from_millis(60);

/// For a test that counts connections to the BMC: the reachability check in
/// the background opens one of its own (no login), a second or so after the
/// window appears, which made such a count depend on how fast the test ran.
fn without_background_check(w: &World) {
    w.edit_config(|c| c.settings.background_check_off = true);
}

/// One listed machine, its certificate accepted before, signed in.
fn one_trusted(w: &World) -> (FakeCarlo, String, Ui) {
    let carlo = w.carlo(vec![alice(&[1])], vec![typed(1, MAC_A, "node-a")]);
    let def = w.server(&carlo.url(), "alice", CARLO_PASSWORD, None);
    w.trust_bmc();
    let mut h = w.ui(Some(&carlo));
    sign_in(&mut h, &carlo);
    (carlo, def.entry_id(MAC_A), h)
}

#[test]
fn a_mount_from_an_address_fetches_the_login_and_gives_it_back_after_the_eject() {
    let w = World::new();
    let (carlo, id, mut h) = one_trusted(&w);
    h.state_mut().set_remote_kept_for(KEPT);
    menu(&mut h, "Mount from URL…");
    see(&mut h, "Mount an image from a URL on node-a");
    settle(&mut h);
    assert_eq!(carlo.count_containing("bmc-access"), 0, "before the button");

    type_into(
        &mut h,
        Role::TextInput,
        "Address of the image",
        "https://images.example/rocky.iso",
    );
    press(&mut h, "Mount");
    until(&mut h, "the driver got the mount", |_| {
        !w.calls().is_empty()
    });
    assert_eq!(w.calls(), vec![w.handed_out("mount_iso")]);
    settle(&mut h);
    assert_eq!(carlo.count("GET", &access_path(1)), 1);
    assert_eq!(carlo.count_containing("bmc-access"), 1);
    let fetched = w.audit(Action::CredentialFetch);
    assert_eq!(fetched.len(), 1, "{fetched:?}");
    assert_eq!(fetched[0].outcome, "ok");
    assert_eq!(fetched[0].params["mac"], MAC_A);

    // Longer than a finished request is kept: what holds the login now is
    // the mounted image.
    std::thread::sleep(KEPT * 3);
    settle(&mut h);
    assert!(h.state().remote_login_held(&id), "mounted, login gone");
    press(&mut h, "Eject");
    until(&mut h, "the login was given back", |h| {
        !h.state().remote_login_held(&id)
    });
    assert!(!w.on_disk(BMC_PASSWORD), "the BMC password is in a file");
}

#[test]
fn a_status_refresh_fetches_the_login_and_the_next_one_within_a_moment_reuses_it() {
    let w = World::new();
    let (carlo, id, mut h) = one_trusted(&w);
    menu(&mut h, "Refresh status");
    until(&mut h, "the driver was asked", |_| !w.calls().is_empty());
    assert_eq!(w.calls(), vec![w.handed_out("system_info")]);
    settle(&mut h);
    assert_eq!(carlo.count("GET", &access_path(1)), 1);
    assert!(
        h.state().remote_login_held(&id),
        "kept for the next step of the same work"
    );

    // The next request follows at once: the same login, no second fetch.
    menu(&mut h, "Refresh status");
    until(&mut h, "the driver was asked again", |_| {
        w.calls().len() == 2
    });
    settle(&mut h);
    assert_eq!(carlo.count_containing("bmc-access"), 1);
    assert_eq!(w.audit(Action::CredentialFetch).len(), 1);

    // Once that moment is over it goes back, and the next request asks the
    // server again.
    h.state_mut().set_remote_kept_for(KEPT);
    std::thread::sleep(KEPT * 2);
    until(&mut h, "the login was given back", |h| {
        !h.state().remote_login_held(&id)
    });
    menu(&mut h, "Refresh status");
    until(&mut h, "the driver was asked a third time", |_| {
        w.calls().len() == 3
    });
    settle(&mut h);
    assert_eq!(carlo.count("GET", &access_path(1)), 2);
    assert_eq!(w.audit(Action::CredentialFetch).len(), 2);
    assert_eq!(w.calls(), vec![w.handed_out("system_info"); 3]);
    assert_eq!(logins(&carlo), 1);
}

#[test]
fn an_action_on_several_fetches_one_login_for_each_and_none_for_the_rest() {
    let w = World::new();
    let carlo = w.carlo(
        vec![alice(&[1, 2, 3])],
        vec![
            typed(1, MAC_A, "node-a"),
            typed(2, MAC_B, "node-b"),
            typed(3, MAC_C, "node-c"),
        ],
    );
    w.server(&carlo.url(), "alice", CARLO_PASSWORD, None);
    w.trust_bmc();
    let mut h = w.ui(Some(&carlo));
    sign_in(&mut h, &carlo);
    go(&mut h, "BMCs");
    press(&mut h, "File");
    press(&mut h, "Act on several…");
    see(&mut h, "Act on several BMCs");
    h.get_by_role_and_label(Role::CheckBox, "node-b (127.0.0.1)")
        .click();
    pump(&mut h, 4);
    see(&mut h, "2 of 3 selected");
    assert_eq!(carlo.count_containing("bmc-access"), 0, "before a choice");
    press(&mut h, "Turn the indicator light on");
    see(&mut h, "Run on 2 BMCs");
    settle(&mut h);
    // The plan holds a complete target for each ticked BMC, login included;
    // nothing went to a BMC yet.
    assert_eq!(carlo.count_containing("bmc-access"), 2, "the plan");
    assert_eq!(w.calls(), vec![]);

    press(&mut h, "Run on 2 BMCs");
    until(&mut h, "both lights are on", |_| {
        w.calls()
            .iter()
            .filter(|c| c.method == "set_indicator")
            .count()
            == 2
    });
    settle(&mut h);
    assert_eq!(carlo.count("GET", &access_path(1)), 1);
    assert_eq!(carlo.count("GET", &access_path(3)), 1);
    assert_eq!(carlo.count("GET", &access_path(2)), 0, "unticked");
    assert_eq!(carlo.count_containing("bmc-access"), 2);
    for call in w.calls() {
        assert_eq!(call, w.handed_out(call.method));
    }
    let fetched = w.audit(Action::CredentialFetch);
    let mut macs: Vec<&str> = fetched
        .iter()
        .filter_map(|e| e.params["mac"].as_str())
        .collect();
    macs.sort_unstable();
    assert_eq!(macs, vec![MAC_A, MAC_C]);
}

#[test]
fn an_expired_sign_in_stops_a_refresh_before_the_bmc_and_is_not_repeated() {
    let w = World::new();
    without_background_check(&w);
    let (carlo, id, mut h) = one_trusted(&w);
    carlo.expire_tokens();
    menu(&mut h, "Refresh status");
    until(&mut h, "the server was asked", |_| {
        carlo.count("GET", &access_path(1)) == 1
    });
    settle(&mut h);
    assert_eq!(w.calls(), vec![], "the BMC was contacted without a login");
    assert!(!h.state().remote_login_held(&id));
    go(&mut h, "Servers");
    until(&mut h, "the source asks for a new sign-in", |h| {
        has(h, "Sign in again to lab")
    });

    let before = carlo.seen().len();
    menu(&mut h, "Refresh status");
    settle(&mut h);
    assert_eq!(carlo.seen().len(), before, "{:?}", carlo.seen());
    assert_eq!(w.calls(), vec![]);
    assert_eq!(w.bmc.connections(), 0);
    assert_eq!(logins(&carlo), 1, "signed in again without being asked");
    let fetched = w.audit(Action::CredentialFetch);
    assert_eq!(fetched.len(), 1);
    assert_ne!(fetched[0].outcome, "ok");
}

/// A server older than the type in its list: what depends on the type is
/// not offered until the first login was handed out, which names it.
#[test]
fn a_list_without_types_offers_the_rest_after_the_first_hand_out() {
    let w = World::new();
    let carlo = w.carlo(vec![alice(&[1])], vec![host(1, MAC_A, "node-a")]);
    w.server(&carlo.url(), "alice", CARLO_PASSWORD, None);
    w.trust_bmc();
    let mut h = w.ui(Some(&carlo));
    sign_in(&mut h, &carlo);
    go(&mut h, "BMCs");
    press(&mut h, "…");
    assert!(!has(&h, "Mount from URL…"), "offered for an unknown type");
    press(&mut h, "Refresh status");
    until(&mut h, "the driver was asked", |_| !w.calls().is_empty());
    assert_eq!(w.calls(), vec![w.handed_out("system_info")]);
    settle(&mut h);
    press(&mut h, "…");
    assert!(has(&h, "Mount from URL…"));
    assert_eq!(carlo.count_containing("bmc-access"), 1);
}

/// With the type in the list, the menu is complete before any login was
/// asked for.
#[test]
fn a_list_with_types_offers_everything_at_once_and_asks_for_no_login() {
    let w = World::new();
    let (carlo, id, mut h) = one_trusted(&w);
    go(&mut h, "BMCs");
    press(&mut h, "…");
    assert!(has(&h, "Mount from URL…"));
    settle(&mut h);
    assert_eq!(carlo.count_containing("bmc-access"), 0);
    assert!(!h.state().remote_login_held(&id));
    assert_eq!(w.calls(), vec![]);
}

// ==================================== signing in on the server's own page

use bmcview::SignInWindow;
use bmcview_carlo::testkit::Sso;
use bmcview_driver_api::ErrorKind;
use bmcview_kit::browser_window::{Answer, Page};

/// What the stand-in for the browser window was asked to show.
#[derive(Default)]
struct Windows {
    shown: Vec<(PathBuf, Page)>,
}

/// A window in which the sign-in is completed at once: it leaves a file
/// in its profile directory, like a browser, and brings back what the
/// fake server answers a signed-in browser.
fn completing(carlo: &Arc<FakeCarlo>, windows: &Arc<Mutex<Windows>>) -> SignInWindow {
    let carlo = carlo.clone();
    let windows = windows.clone();
    Arc::new(move |profile, page| {
        std::fs::create_dir_all(&profile).unwrap();
        std::fs::write(profile.join("Cookies"), b"what a browser keeps").unwrap();
        windows.lock().unwrap().shown.push((profile, page));
        let (status, body) = carlo.signed_in_answer();
        Box::pin(async move { Ok(Answer { status, body }) })
    })
}

/// A window the user closes without signing in.
fn closed(windows: &Arc<Mutex<Windows>>) -> SignInWindow {
    let windows = windows.clone();
    Arc::new(move |profile, page| {
        windows.lock().unwrap().shown.push((profile, page));
        Box::pin(async {
            Err(Error::new(
                ErrorKind::Disconnected,
                "the sign-in window was closed",
            ))
        })
    })
}

fn ben(sees: &[i64]) -> FakeUser {
    let mut user = alice(sees);
    user.name = "ben".into();
    user
}

#[test]
fn a_server_with_a_sign_in_page_is_signed_in_to_through_the_window_without_a_password() {
    let w = World::new();
    let carlo = Arc::new(w.carlo(
        vec![alice(&[1]), ben(&[2])],
        vec![host(1, MAC_A, "node-a"), host(2, MAC_B, "node-b")],
    ));
    carlo.set_sso(Some(Sso::for_user("ben")));
    let windows = Arc::new(Mutex::new(Windows::default()));
    let mut h = w.ui(Some(&carlo));
    h.state_mut()
        .set_sign_in_window(completing(&carlo, &windows));

    // The form: with the box ticked there is no user name and no password
    // to type, and none is asked for.
    go(&mut h, "Servers");
    press(&mut h, "Add a Carlo server…");
    type_into(&mut h, Role::TextInput, "Name", "lab");
    type_into(&mut h, Role::TextInput, "Address (https)", &carlo.url());
    assert!(
        h.query_all_by_role_and_label(Role::PasswordInput, "Password")
            .next()
            .is_some()
    );
    h.get_by_role_and_label(
        Role::CheckBox,
        "Sign in on the server's own page (single sign-on)",
    )
    .click();
    pump(&mut h, 4);
    assert!(
        h.query_all_by_role_and_label(Role::PasswordInput, "Password")
            .next()
            .is_none(),
        "a password is asked for a server that signs in on its own page"
    );
    press(&mut h, "Save");
    assert!(!has(&h, "Save"), "the form did not close");
    let saved = w.saved();
    assert_eq!(saved.remotes.len(), 1);
    assert!(saved.remotes[0].browser_sign_in);
    assert_eq!(saved.remotes[0].username, "");
    assert_eq!(
        w.secrets.get(&remote_entry("lab")).unwrap().map(|_| ()),
        None
    );
    assert_eq!(carlo.connections(), 0, "saving contacted the server");

    // Signing in: the window shows the server's page, and the list is the
    // one of the account that signed in there.
    main_window(&mut h);
    press(&mut h, "Sign in to lab");
    see(&mut h, "node-b");
    assert!(!shows(&h, "node-a"), "the list of another account");
    assert_eq!(logins(&carlo), 0, "a password login was sent");
    let profile = {
        let seen = windows.lock().unwrap();
        assert_eq!(seen.shown.len(), 1);
        let (profile, page) = &seen.shown[0];
        let origin = carlo.url().trim_end_matches('/').to_owned();
        assert_eq!(page.start, format!("{origin}{}", Sso::PAGE));
        assert_eq!(page.origin, origin);
        assert_eq!(page.exchange, "/api/auth/sso");
        assert!(
            profile.starts_with(w.paths.sign_in_dir()),
            "{}",
            profile.display()
        );
        profile.clone()
    };
    assert!(profile.join("Cookies").exists());
    let tokens = carlo.tokens();
    assert_eq!(tokens.len(), 1);
    assert!(!w.on_disk(&tokens[0]), "the token is in a file");

    // Signing out takes what the window remembered along.
    go(&mut h, "Servers");
    press(&mut h, "Sign out of lab");
    until(&mut h, "the profile of the window is gone", |_| {
        !profile.exists()
    });
    assert!(shows(&h, "Not signed in."));
}

#[test]
fn a_closed_sign_in_window_is_not_opened_again_by_itself() {
    let w = World::new();
    let carlo = w.carlo(vec![ben(&[2])], vec![host(2, MAC_B, "node-b")]);
    carlo.set_sso(Some(Sso::for_user("ben")));
    let windows = Arc::new(Mutex::new(Windows::default()));
    w.edit_config(|c| {
        c.remotes.push(RemoteDef {
            name: "lab".into(),
            kind: bmcview_carlo::KIND.into(),
            url: carlo.url(),
            username: String::new(),
            browser_sign_in: true,
            proxy: None,
        });
    });
    let mut h = w.ui(Some(&carlo));
    h.state_mut().set_sign_in_window(closed(&windows));
    press(&mut h, "Sign in to lab");
    until(&mut h, "the window was shown and closed", |h| {
        windows.lock().unwrap().shown.len() == 1 && has(h, "Sign in to lab")
    });
    settle(&mut h);
    w.clock.advance(Duration::from_secs(600));
    settle(&mut h);
    assert_eq!(windows.lock().unwrap().shown.len(), 1, "opened again");
    assert_eq!(carlo.tokens(), Vec::<String>::new());
    assert!(!shows(&h, "node-b"));
    go(&mut h, "Servers");
    assert!(shows(&h, "the sign-in window was closed"));
    assert!(shows(&h, "Not signed in."));
}

#[test]
fn a_server_without_a_sign_in_page_opens_no_window() {
    let w = World::new();
    let carlo = Arc::new(w.carlo(vec![alice(&[1])], vec![host(1, MAC_A, "node-a")]));
    let windows = Arc::new(Mutex::new(Windows::default()));
    w.edit_config(|c| {
        c.remotes.push(RemoteDef {
            name: "lab".into(),
            kind: bmcview_carlo::KIND.into(),
            url: carlo.url(),
            username: String::new(),
            browser_sign_in: true,
            proxy: None,
        });
    });
    let mut h = w.ui(Some(&carlo));
    h.state_mut()
        .set_sign_in_window(completing(&carlo, &windows));
    press(&mut h, "Sign in to lab");
    until(&mut h, "the server was asked for its page", |h| {
        carlo.count("GET", "/api/auth/options") == 1 && has(h, "Sign in to lab")
    });
    settle(&mut h);
    assert_eq!(windows.lock().unwrap().shown.len(), 0);
    go(&mut h, "Servers");
    assert!(shows(&h, "lab has no sign-in page of its own"));
}

#[test]
fn changing_a_server_to_its_own_sign_in_page_removes_the_stored_password() {
    let w = World::new();
    let carlo = w.carlo(vec![alice(&[1])], vec![host(1, MAC_A, "node-a")]);
    w.server(&carlo.url(), "alice", CARLO_PASSWORD, None);
    let mut h = w.ui(Some(&carlo));
    go(&mut h, "Servers");
    press(&mut h, "Edit lab…");
    h.get_by_role_and_label(
        Role::CheckBox,
        "Sign in on the server's own page (single sign-on)",
    )
    .click();
    pump(&mut h, 4);
    press(&mut h, "Save");
    assert!(!has(&h, "Save"));
    let saved = w.saved();
    assert!(saved.remotes[0].browser_sign_in);
    assert_eq!(saved.remotes[0].username, "");
    assert_eq!(
        w.secrets.get(&remote_entry("lab")).unwrap().map(|_| ()),
        None,
        "the password stayed in the keychain"
    );
}
