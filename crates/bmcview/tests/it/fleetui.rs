//! Status dots, the scan dialog, the diagnostics window and "notify me
//! when…", driven through the accessibility tree of the main window.
//!
//! What is asserted is what the fake BMCs recorded (connections, handshakes,
//! requests and their headers), what the fake network was asked to dial, and
//! what ended up on disk. Every connection of these tests goes to 127.0.0.1:
//! the window gets a dialer that knows a table of loopback ports and nothing
//! else, and the entries carry loopback addresses.

#[path = "../../../bmcview-core/tests/it/fleetkit/mod.rs"]
mod fleetkit;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crate::program_log;
use std::time::{Duration, Instant};

use bmcview::{Deps, MainUi};
use bmcview_core::audit::{Action, AuditLog, Entry, Filter};
use bmcview_core::config::{Bmc, Config};
use bmcview_core::credentials::bmc_entry;
use bmcview_core::fleet::Dot;
use bmcview_core::guard::ManualClock;
use bmcview_core::paths::Paths;
use bmcview_core::secrets::{MemoryStore, Secret, SecretStore};
use bmcview_core::tofu::{self, PinStore};
use bmcview_core::watch::{WatchFor, WatchState};
use bmcview_driver_api::{
    Capabilities, Credentials, Descriptor, Driver, Error, Monitor, PowerState, Probe, Registry,
    Target, async_trait,
};
use eframe::egui::Key;
use eframe::egui::accesskit::Role;
use egui_kittest::Harness;
use egui_kittest::kittest::{NodeT, Queryable};

use fleetkit::{EVERYTHING, FakeHost, Identity, Net, PASSWORD, Seen, TestDriver, closed_port};

type Ui = Harness<'static, MainUi>;

// --------------------------------------------------------------- the world

struct World {
    dir: tempfile::TempDir,
    paths: Paths,
    secrets: Arc<MemoryStore>,
    pins: Arc<PinStore>,
    registry: Registry,
    net: Arc<Net>,
    runtime: tokio::runtime::Runtime,
}

impl World {
    fn new() -> Self {
        Self::on(tokio::runtime::Runtime::new().unwrap(), None)
    }

    fn on(runtime: tokio::runtime::Runtime, extra: Option<Arc<dyn Driver>>) -> Self {
        program_log();
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::under(dir.path());
        let pins = Arc::new(PinStore::load(&paths.known_hosts_file()).unwrap());
        let net = Net::new();
        let mut registry = Registry::new();
        registry.register(Arc::new(TestDriver::new("alpha", net.clone(), EVERYTHING)));
        if let Some(driver) = extra {
            registry.register(driver);
        }
        Self {
            paths,
            secrets: Arc::new(MemoryStore::new()),
            pins,
            registry,
            net,
            runtime,
            dir,
        }
    }

    /// The window, with the fake network in place before its first frame.
    fn ui(&self) -> Ui {
        let deps = Deps {
            paths: self.paths.clone(),
            secrets: self.secrets.clone(),
            pins: self.pins.clone(),
            registry: self.registry.clone(),
            runtime: self.runtime.handle().clone(),
        };
        let mut ui = MainUi::with_clock(deps, Arc::new(ManualClock::new()));
        ui.set_fleet_dialer(self.net.clone());
        let mut h = Harness::builder()
            .with_size([1500.0, 1000.0])
            .build_ui_state(|ui, state: &mut MainUi| state.show(ui), ui);
        pump(&mut h, 3);
        h
    }

    fn host(&self, identity: &Identity) -> FakeHost {
        self.runtime.block_on(FakeHost::start(identity))
    }

    fn settled(&self, host: &FakeHost) {
        self.runtime.block_on(host.settled());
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

    /// A saved entry named `name` at the loopback address `host`, served by
    /// the fake on `port`, with a stored password.
    fn entry(&self, name: &str, host: &str, port: u16, driver: &str) -> Bmc {
        let bmc = Bmc::new(name, host, driver, "admin");
        self.edit_config(|c| c.upsert_without_driver(bmc.clone()).unwrap());
        self.secrets
            .set(&bmc_entry(&bmc.id), &Secret::new(PASSWORD))
            .unwrap();
        self.net.map(host, port);
        bmc
    }

    fn trust(&self, host: &str, fingerprint: &str) {
        self.pins
            .trust(&tofu::endpoint(host, 443), fingerprint)
            .unwrap();
    }

    fn audit(&self, action: Action) -> Vec<Entry> {
        let read = AuditLog::new(&self.paths.audit_file())
            .read(&Filter::default())
            .unwrap();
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

/// What a recognisable, healthy BMC answers.
fn healthy(power: &'static str, health: &'static str) -> impl Fn(&Seen) -> (u16, String) {
    move |seen: &Seen| match (seen.method.as_str(), seen.path.as_str()) {
        ("GET", "/id") => (200, "alpha 1.02.03".to_owned()),
        ("GET", "/system") => (200, power.to_owned()),
        ("GET", "/health") => (200, health.to_owned()),
        ("POST", "/session") | ("DELETE", "/session") => (200, String::new()),
        ("GET", "/console") | ("GET", "/media") => (200, String::new()),
        ("GET", "/sessions") => (200, "2".to_owned()),
        _ => (404, String::new()),
    }
}

fn with_credentials(host: &FakeHost) -> Vec<Seen> {
    host.requests()
        .into_iter()
        .filter(|r| r.header("authorization").is_some())
        .collect()
}

// -------------------------------------------------------- driving the window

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

fn has(h: &Ui, role: Role, label: &str) -> bool {
    h.query_all_by_role_and_label(role, label).next().is_some()
}

fn disabled(h: &Ui, label: &str) -> bool {
    h.get_by_role_and_label(Role::Button, label)
        .accesskit_node()
        .is_disabled()
}

fn press(h: &mut Ui, label: &str) {
    h.get_by_role_and_label(Role::Button, label).click();
    pump(h, 4);
}

/// Flips the background check on the first page of the settings window.
fn background_check(h: &mut Ui) {
    press(h, "File");
    press(h, "Settings…");
    tick(h, "Check reachability in the background");
    h.state_mut().close_settings();
    pump(h, 2);
}

fn tick(h: &mut Ui, label: &str) {
    h.get_by_role_and_label(Role::CheckBox, label).click();
    pump(h, 4);
}

fn field(h: &mut Ui, label: &str, text: &str) {
    h.get_by_role_and_label(Role::TextInput, label).focus();
    pump(h, 2);
    h.get_by_role_and_label(Role::TextInput, label)
        .type_text(text);
    pump(h, 3);
}

/// Opens the menu of the only entry in the list and presses `item`.
fn menu(h: &mut Ui, item: &str) {
    press(h, "…");
    press(h, item);
}

// ------------------------------------------------------------------- scan

/// With nothing typed, or with something that is not a range, there is no
/// way to start: the button is disabled, pressing it and Enter do nothing,
/// and the network was never asked for a connection.
#[test]
fn a_scan_cannot_start_without_a_typed_range() {
    let w = World::new();
    let alive = w.host(&Identity::new());
    w.net.map("127.0.0.9", alive.port);
    let mut h = w.ui();

    press(&mut h, "File");
    press(&mut h, "Scan a range…");
    assert!(shows(&h, "Nothing is scanned that you did not type."));
    // The field is empty: nothing was filled in for the user.
    let typed = h.get_by_role_and_label(Role::TextInput, "Range");
    assert_eq!(typed.accesskit_node().value().unwrap_or_default(), "");
    assert!(disabled(&h, "Start scan"));
    press(&mut h, "Start scan");
    h.key_press(Key::Enter);
    idle(&mut h, Duration::from_millis(300));

    // Not a range.
    field(&mut h, "Range", "banana");
    assert!(shows(&h, "This is not an address range."));
    assert!(disabled(&h, "Start scan"));
    press(&mut h, "Start scan");

    idle(&mut h, Duration::from_millis(300));
    assert!(w.net.dials().is_empty(), "{:?}", w.net.dials());
    assert!(w.net.resolves().is_empty());
    assert_eq!(alive.accepts(), 0);
    assert!(w.audit(Action::Scan).is_empty());
    assert!(!shows(&h, "addresses checked"));
}

/// A range larger than the cap is refused before anything is sent.
#[test]
fn a_range_over_the_cap_cannot_be_started() {
    let w = World::new();
    let mut h = w.ui();
    press(&mut h, "File");
    press(&mut h, "Scan a range…");
    field(&mut h, "Range", "127.0.0.0/8");
    assert!(shows(&h, "at most 4096 addresses"));
    assert!(disabled(&h, "Start scan"));
    press(&mut h, "Start scan");
    idle(&mut h, Duration::from_millis(300));
    assert!(w.net.dials().is_empty());
    assert!(w.audit(Action::Scan).is_empty());
}

/// A typed /30 is shown with its count before the start, dials exactly its
/// two addresses, sends no credential, and what is added to the inventory
/// carries neither a user name nor a pin.
#[test]
fn a_typed_range_is_scanned_without_credentials_and_added_without_trust() {
    let w = World::new();
    let known = w.host(&Identity::new());
    known.handle(healthy("on", "ok"));
    // Answers, but is nothing a driver recognises.
    let stranger = w.host(&Identity::new());
    w.net.map("127.0.0.9", known.port);
    w.net.map("127.0.0.10", stranger.port);
    // Next to the range: must not be touched.
    let neighbour = w.host(&Identity::new());
    w.net.map("127.0.0.8", neighbour.port);
    w.net.map("127.0.0.11", neighbour.port);
    w.net.map("127.0.0.12", neighbour.port);
    let mut h = w.ui();

    press(&mut h, "File");
    press(&mut h, "Scan a range…");
    field(&mut h, "Range", "127.0.0.8/30");
    assert!(shows(&h, "2 addresses, 127.0.0.9 to 127.0.0.10."));
    assert!(w.net.dials().is_empty(), "typing a range dialled");
    assert!(!disabled(&h, "Start scan"));
    press(&mut h, "Start scan");
    until(&mut h, "the scan is done", |h| {
        shows(h, "Done: 2 of 2 addresses tried, 2 answered.")
    });
    w.settled(&known);
    w.settled(&stranger);

    let mut dialled: Vec<(String, u16)> = w
        .net
        .dials()
        .into_iter()
        .map(|d| (d.host, d.port))
        .collect();
    dialled.sort();
    assert_eq!(
        dialled,
        [
            ("127.0.0.10".to_owned(), 443),
            ("127.0.0.9".to_owned(), 443)
        ]
    );
    let mut probed = w.net.driver_dials();
    probed.sort();
    probed.dedup();
    assert_eq!(probed, ["127.0.0.10", "127.0.0.9"]);
    assert_eq!(neighbour.accepts(), 0);
    // The question "who are you" was asked, and no request of the scan
    // carried a credential.
    assert_eq!(known.count("GET", "/id"), 1);
    assert_eq!(stranger.count("GET", "/id"), 1);
    for host in [&known, &stranger] {
        assert!(with_credentials(host).is_empty());
        assert!(host.requests().iter().all(|r| r.method == "GET"));
    }
    // The scan is written down: its start and its end, with the range.
    let scans = w.audit(Action::Scan);
    let phases: Vec<Option<&str>> = scans
        .iter()
        .map(|e| e.params.get("phase").and_then(|v| v.as_str()))
        .collect();
    assert_eq!(phases, [Some("start"), Some("end")], "{scans:?}");
    assert!(
        scans
            .iter()
            .all(|e| { e.params.get("range").and_then(|v| v.as_str()) == Some("127.0.0.8/30") })
    );

    // The review list: type and firmware of the one that was recognised.
    assert!(shows(&h, "1.02.03"));
    assert!(shows(&h, "not recognised"));
    assert!(w.saved().bmcs.is_empty(), "a hit was saved by itself");
    assert!(disabled(&h, "Add selected to inventory (0)"));
    let requests_before = known.requests().len();

    tick(&mut h, "127.0.0.9");
    press(&mut h, "Add selected to inventory (1)");
    assert!(shows(&h, "1 added."));
    assert!(shows(&h, "already saved"));

    let saved = w.saved();
    assert_eq!(saved.bmcs.len(), 1, "{:?}", saved.bmcs);
    let added = &saved.bmcs[0];
    assert_eq!(added.host, "127.0.0.9");
    assert_eq!(added.driver, "alpha");
    assert_eq!(added.username, "");
    assert_eq!(added.profile, None);
    assert_eq!(added.port, None);
    assert_eq!(w.secrets.get(&bmc_entry(&added.id)).unwrap(), None);
    // Nothing was pinned: not by the scan and not by adding.
    for host in ["127.0.0.9", "127.0.0.10"] {
        assert_eq!(w.pins.get(&tofu::endpoint(host, 443)), None);
    }
    let pins_file = std::fs::read_to_string(w.paths.known_hosts_file()).unwrap_or_default();
    assert!(!pins_file.contains(&known.fingerprint));
    // Adding asked the BMC nothing.
    idle(&mut h, Duration::from_millis(200));
    assert_eq!(known.requests().len(), requests_before);
    assert!(with_credentials(&known).is_empty());
}

/// Without a writable audit log the scan is refused and says so; nothing is
/// dialled.
#[test]
fn a_scan_is_refused_when_the_audit_log_cannot_be_written() {
    let w = World::new();
    let alive = w.host(&Identity::new());
    alive.handle(healthy("on", "ok"));
    w.net.map("127.0.0.9", alive.port);
    w.net.map("127.0.0.10", alive.port);
    // A directory where the audit file belongs: it cannot be appended to.
    std::fs::create_dir_all(w.paths.audit_file()).unwrap();
    let mut h = w.ui();

    press(&mut h, "File");
    press(&mut h, "Scan a range…");
    field(&mut h, "Range", "127.0.0.8/30");
    press(&mut h, "Start scan");
    until(&mut h, "the refusal is shown", |h| {
        shows(h, "Scan refused: the audit log is not writable.")
    });
    idle(&mut h, Duration::from_millis(300));
    assert!(w.net.dials().is_empty(), "{:?}", w.net.dials());
    assert_eq!(alive.accepts(), 0);
    assert!(!shows(&h, "answered"));
}

// --------------------------------------------------------------- diagnose

/// Opening the diagnosis sends no login. Asking for the login sends exactly
/// one; a refused login is shown as such, what lies behind it is "not run",
/// and the attempt is in the audit log without the password.
#[test]
fn diagnose_tries_a_refused_login_exactly_once() {
    let w = World::new();
    let identity = Identity::new();
    let host = w.host(&identity);
    host.handle(
        |seen: &Seen| match (seen.method.as_str(), seen.path.as_str()) {
            ("GET", "/id") => (200, "alpha 1.02.03".to_owned()),
            _ => (401, String::new()),
        },
    );
    let bmc = w.entry("refuser", "127.0.0.21", host.port, "alpha");
    w.trust("127.0.0.21", &host.fingerprint);
    w.edit_config(|c| c.settings.background_check_off = true);
    let mut h = w.ui();

    menu(&mut h, "Diagnose…");
    until(&mut h, "the stages without login", |h| {
        has(h, Role::Button, "Check with login")
    });
    assert!(shows(&h, "Diagnose refuser"));
    for passed in [
        "Connection: passed",
        "Certificate: passed",
        "BMC type: passed",
    ] {
        assert!(shows(&h, passed), "{passed}");
    }
    assert!(shows(&h, "Login: not run"));
    assert!(shows(&h, "Needs a login, which was not asked for."));
    // The diagnosis got through the handshake: the dot says so, although the
    // background check that would have is switched off.
    assert_eq!(h.state().fleet_status(&bmc.id).dot(), Dot::Reachable);
    w.settled(&host);
    assert!(
        with_credentials(&host).is_empty(),
        "a login nobody asked for"
    );
    assert_eq!(host.count("POST", "/session"), 0);
    assert!(w.audit(Action::Connect).is_empty());

    press(&mut h, "Check with login");
    until(&mut h, "the login stage", |h| shows(h, "Login: failed"));
    until(&mut h, "the run is over", |h| {
        has(h, Role::Button, "Check with login")
    });
    w.settled(&host);
    assert_eq!(host.count("POST", "/session"), 1);
    let sent = with_credentials(&host);
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(
        sent[0].header("authorization"),
        Some(format!("Basic admin:{PASSWORD}").as_str())
    );
    for later in [
        "Console: not run",
        "Virtual media: not run",
        "Sessions: not run",
    ] {
        assert!(shows(&h, later), "{later}");
    }
    assert!(shows(&h, "The step \"Login\" failed first."));
    assert!(has(&h, Role::Button, "Edit the credentials…"));
    assert_eq!(host.count("GET", "/console"), 0);
    assert_eq!(host.count("GET", "/media"), 0);

    let written = w.audit(Action::Connect);
    assert_eq!(written.len(), 1, "{written:?}");
    assert_eq!(
        written[0].bmc.as_ref().map(|b| b.id.as_str()),
        Some(bmc.id.as_str())
    );
    assert_ne!(written[0].outcome, "ok");
    assert_eq!(
        written[0].params.get("purpose").and_then(|v| v.as_str()),
        Some("diagnose")
    );
    assert!(!w.on_disk(PASSWORD));
}

/// The twin: a BMC that lets the login in gets one login, the three looks
/// and one logout, and nothing else.
#[test]
fn diagnose_with_login_looks_and_logs_out() {
    let w = World::new();
    let host = w.host(&Identity::new());
    host.handle(healthy("on", "ok"));
    w.entry("fine", "127.0.0.22", host.port, "alpha");
    w.trust("127.0.0.22", &host.fingerprint);
    w.edit_config(|c| c.settings.background_check_off = true);
    let mut h = w.ui();

    menu(&mut h, "Diagnose…");
    until(&mut h, "the stages without login", |h| {
        has(h, Role::Button, "Check with login")
    });
    press(&mut h, "Check with login");
    until(&mut h, "the sessions stage", |h| {
        shows(h, "Sessions: passed")
    });
    until(&mut h, "the run is over", |h| {
        has(h, Role::Button, "Check with login")
    });
    w.settled(&host);
    for passed in ["Login: passed", "Console: passed", "Virtual media: passed"] {
        assert!(shows(&h, passed), "{passed}");
    }
    assert!(shows(&h, "Sessions on the BMC: 2"));
    assert_eq!(host.count("POST", "/session"), 1);
    assert_eq!(host.count("DELETE", "/session"), 1);
    // Read-only: besides the login and the logout only GETs.
    let other: Vec<Seen> = host
        .requests()
        .into_iter()
        .filter(|r| r.method != "GET" && r.path != "/session")
        .collect();
    assert!(other.is_empty(), "{other:?}");
    let written = w.audit(Action::Connect);
    assert_eq!(written.len(), 1, "{written:?}");
    assert_eq!(written[0].outcome, "ok");
    assert!(!w.on_disk(PASSWORD));
}

/// A BMC that presents another certificate than the accepted one: the
/// diagnosis offers the comparison and no request reaches it, with or
/// without the login being asked for.
#[test]
fn diagnose_offers_repin_for_a_changed_certificate_and_sends_nothing() {
    let w = World::new();
    let host = w.host(&Identity::new());
    host.handle(healthy("on", "ok"));
    let bmc = w.entry("swapped", "127.0.0.23", host.port, "alpha");
    w.trust("127.0.0.23", &Identity::new().fingerprint());
    w.edit_config(|c| c.settings.background_check_off = true);
    let mut h = w.ui();

    menu(&mut h, "Diagnose…");
    until(&mut h, "the certificate stage", |h| {
        shows(h, "Certificate: failed")
    });
    until(&mut h, "the run is over", |h| {
        has(h, Role::Button, "Check with login")
    });
    // It answered, but not as the BMC that was accepted: no green dot.
    assert_eq!(h.state().fleet_status(&bmc.id).dot(), Dot::Unknown);
    assert!(has(&h, Role::Button, "Compare the changed certificate…"));
    assert!(!has(
        &h,
        Role::Button,
        "Look at the certificate and accept it…"
    ));
    assert!(shows(&h, "Login: not run"));

    press(&mut h, "Check with login");
    until(&mut h, "the certificate stage again", |h| {
        shows(h, "Certificate: failed")
    });
    until(&mut h, "the second run is over", |h| {
        has(h, Role::Button, "Check with login")
    });
    assert!(has(&h, Role::Button, "Compare the changed certificate…"));
    w.settled(&host);
    assert!(host.accepts() >= 1, "the fake was never reached");
    assert!(host.requests().is_empty(), "{:?}", host.requests());
    assert!(w.audit(Action::Connect).is_empty());
    // The accepted certificate is still the accepted one.
    assert_ne!(
        w.pins.get(&tofu::endpoint("127.0.0.23", 443)),
        Some(host.fingerprint.clone())
    );
}

// ------------------------------------------------------------------ fleet

/// Six BMCs that behave differently get the six dots that say so. The
/// background check is a handshake and nothing else: no fake saw a request
/// until "Refresh status" was pressed, and the refresh sent the password
/// only to BMCs whose certificate is the accepted one.
#[test]
fn dots_come_from_handshakes_and_power_only_from_a_refresh() {
    let w = World::new();
    let hosts: Vec<FakeHost> = (0..5).map(|_| w.host(&Identity::new())).collect();
    let [fine, off, critical, swapped, fresh] = &hosts[..] else {
        unreachable!()
    };
    fine.handle(healthy("on", "ok"));
    off.handle(healthy("off", "ok"));
    critical.handle(healthy("on", "critical"));
    swapped.handle(healthy("on", "ok"));
    fresh.handle(healthy("on", "ok"));
    let dead = w.runtime.block_on(closed_port());

    let b_fine = w.entry("a-fine", "127.0.0.31", fine.port, "alpha");
    let b_off = w.entry("b-off", "127.0.0.32", off.port, "alpha");
    let b_critical = w.entry("c-critical", "127.0.0.33", critical.port, "alpha");
    let b_swapped = w.entry("d-swapped", "127.0.0.34", swapped.port, "alpha");
    let b_fresh = w.entry("e-fresh", "127.0.0.35", fresh.port, "alpha");
    let b_dead = w.entry("f-dead", "127.0.0.36", dead, "alpha");
    w.trust("127.0.0.31", &fine.fingerprint);
    w.trust("127.0.0.32", &off.fingerprint);
    w.trust("127.0.0.33", &critical.fingerprint);
    w.trust("127.0.0.34", &Identity::new().fingerprint());
    w.trust("127.0.0.36", &Identity::new().fingerprint());
    let all = [&b_fine, &b_off, &b_critical, &b_swapped, &b_fresh, &b_dead];
    let mut h = w.ui();

    until(&mut h, "every entry was checked once", |h| {
        all.iter()
            .all(|b| h.state().fleet_status(&b.id).dot() != Dot::Unknown)
    });
    let dots = |h: &Ui| -> Vec<Dot> {
        all.iter()
            .map(|b| h.state().fleet_status(&b.id).dot())
            .collect()
    };
    assert_eq!(
        dots(&h),
        [
            Dot::Reachable,
            Dot::Reachable,
            Dot::Reachable,
            Dot::CertificateChanged,
            Dot::NotTrusted,
            Dot::Unreachable
        ]
    );
    for label in [
        "Status of a-fine: Reachable",
        "Status of b-off: Reachable",
        "Status of d-swapped: Certificate changed",
        "Status of e-fresh: Certificate not accepted yet",
        "Status of f-dead: Not reachable",
    ] {
        assert!(shows(&h, label), "{label}");
    }
    // Nothing more comes by itself: the window keeps running, and each
    // BMC was dialled once.
    idle(&mut h, Duration::from_millis(2500));
    for host in &hosts {
        w.settled(host);
    }
    for (bmc, host) in all.iter().zip(&hosts) {
        assert_eq!(w.net.dials_to(&bmc.host), 1, "{}", bmc.name);
        assert_eq!(host.accepts(), 1, "{}", bmc.name);
        assert!(
            host.requests().is_empty(),
            "{}: {:?}",
            bmc.name,
            host.requests()
        );
    }
    assert_eq!(w.net.dials_to("127.0.0.36"), 1);
    assert!(w.net.driver_dials().is_empty());
    for host in [fine, off, critical] {
        assert_eq!(host.handshakes(), 1);
    }
    // Power and health are not known and not guessed.
    let status = h.state().fleet_status(&b_off.id);
    assert_eq!((status.power, status.health), (None, None));
    let hover = h.state().fleet_hover(&b_off.id).join("\n");
    assert!(hover.contains("Checked"), "{hover}");
    assert!(
        hover.contains("Power and health are read only when you refresh the status."),
        "{hover}"
    );
    assert!(!hover.contains("Power:"), "{hover}");

    press(&mut h, "Refresh status (6)");
    until(&mut h, "the refresh is over", |h| shows(h, "Status read:"));
    for host in &hosts {
        w.settled(host);
    }
    assert!(shows(&h, "Status read: 3 ok, 3 not."));
    assert_eq!(
        dots(&h),
        [
            Dot::Reachable,
            Dot::Off,
            Dot::Critical,
            Dot::CertificateChanged,
            Dot::NotTrusted,
            Dot::Unreachable
        ]
    );
    assert!(shows(&h, "Status of b-off: Host powered off"));
    assert!(shows(&h, "Status of c-critical: Critical health"));
    let hover = h.state().fleet_hover(&b_off.id).join("\n");
    assert!(
        hover.contains("Power:") && hover.contains("(read "),
        "{hover}"
    );
    let basic = format!("Basic admin:{PASSWORD}");
    for host in [fine, off, critical] {
        assert_eq!(host.count("GET", "/system"), 1);
        assert_eq!(host.count("GET", "/health"), 1);
        let sent = with_credentials(host);
        assert_eq!(sent.len(), 2, "{sent:?}");
        assert!(
            sent.iter()
                .all(|r| r.header("authorization") == Some(&basic))
        );
    }
    // The password went to no BMC whose certificate is not the accepted one.
    assert!(swapped.requests().is_empty(), "{:?}", swapped.requests());
    assert!(fresh.requests().is_empty(), "{:?}", fresh.requests());
    assert_eq!(
        fresh.accepts(),
        1,
        "an untrusted BMC was dialled for a login"
    );
    assert!(!w.on_disk(PASSWORD));
}

/// Sorting and filtering by dot: "Problems" leaves the entries that need a
/// look, "Worst first" puts the changed certificate on top.
#[test]
fn the_list_filters_and_sorts_by_dot() {
    let w = World::new();
    let fine = w.host(&Identity::new());
    let swapped = w.host(&Identity::new());
    let b_fine = w.entry("a-fine", "127.0.0.41", fine.port, "alpha");
    let b_swapped = w.entry("b-swapped", "127.0.0.42", swapped.port, "alpha");
    let b_dead = w.entry(
        "c-dead",
        "127.0.0.43",
        w.runtime.block_on(closed_port()),
        "alpha",
    );
    w.trust("127.0.0.41", &fine.fingerprint);
    w.trust("127.0.0.42", &Identity::new().fingerprint());
    w.trust("127.0.0.43", &Identity::new().fingerprint());
    let all = [&b_fine, &b_swapped, &b_dead];
    let mut h = w.ui();
    until(&mut h, "every entry was checked once", |h| {
        all.iter()
            .all(|b| h.state().fleet_status(&b.id).dot() != Dot::Unknown)
    });
    let order = |h: &Ui| -> Vec<&str> {
        let mut seen: Vec<((f32, f32), &str)> = ["a-fine", "b-swapped", "c-dead"]
            .into_iter()
            .filter_map(|name| {
                let label = format!("Status of {name}: ");
                let node = h.query_all_by_label_contains(&label).next()?;
                // Cards stand next to each other, rows below each other.
                let at = node.rect().min;
                Some(((at.y, at.x), name))
            })
            .collect();
        seen.sort_by(|a, b| a.0.0.total_cmp(&b.0.0).then(a.0.1.total_cmp(&b.0.1)));
        seen.into_iter().map(|(_, name)| name).collect()
    };
    assert_eq!(order(&h), ["a-fine", "b-swapped", "c-dead"]);
    assert!(has(&h, Role::Button, "Refresh status (3)"));

    press(&mut h, "View");
    tick(&mut h, "Worst first");
    assert_eq!(order(&h), ["b-swapped", "c-dead", "a-fine"]);

    h.get_by_role_and_label(Role::ComboBox, "Status").click();
    pump(&mut h, 4);
    press(&mut h, "Problems");
    assert_eq!(order(&h), ["b-swapped", "c-dead"]);
    // The refresh is for what the list shows.
    assert!(has(&h, Role::Button, "Refresh status (2)"));
    assert!(fine.requests().is_empty() && swapped.requests().is_empty());
}

/// A wrong password is tried once: the refresh that follows is held back by
/// the lockout guard and sends nothing.
#[test]
fn a_refused_refresh_is_not_repeated() {
    let w = World::new();
    let host = w.host(&Identity::new());
    host.handle(|seen: &Seen| match seen.path.as_str() {
        "/id" => (200, "alpha 1".to_owned()),
        _ => (401, String::new()),
    });
    let bmc = w.entry("refuser", "127.0.0.51", host.port, "alpha");
    w.trust("127.0.0.51", &host.fingerprint);
    let mut h = w.ui();
    until(&mut h, "checked once", |h| {
        h.state().fleet_status(&bmc.id).dot() == Dot::Reachable
    });

    press(&mut h, "Refresh status (1)");
    until(&mut h, "the refresh is over", |h| {
        shows(h, "Status read: 0 ok, 1 not.")
    });
    w.settled(&host);
    assert_eq!(with_credentials(&host).len(), 1, "{:?}", host.requests());
    let hover = h.state().fleet_hover(&bmc.id).join("\n");
    assert!(hover.contains("The last refresh failed:"), "{hover}");

    press(&mut h, "Refresh status (1)");
    until(&mut h, "the second refresh is over", |h| {
        h.state()
            .fleet_hover(&bmc.id)
            .join("\n")
            .contains("The last refresh was not attempted:")
    });
    w.settled(&host);
    assert_eq!(with_credentials(&host).len(), 1, "{:?}", host.requests());
    assert!(!w.on_disk(PASSWORD));
}

/// With the background check switched off nothing is dialled; switching it
/// on in the same window makes the handshake that was held back.
#[test]
fn the_background_check_can_be_switched_off() {
    let w = World::new();
    let host = w.host(&Identity::new());
    host.handle(healthy("on", "ok"));
    let bmc = w.entry("quiet", "127.0.0.61", host.port, "alpha");
    w.trust("127.0.0.61", &host.fingerprint);
    w.edit_config(|c| c.settings.background_check_off = true);
    let mut h = w.ui();

    idle(&mut h, Duration::from_millis(3000));
    assert!(w.net.dials().is_empty(), "{:?}", w.net.dials());
    assert_eq!(host.accepts(), 0);
    assert_eq!(h.state().fleet_status(&bmc.id).dot(), Dot::Unknown);
    assert!(shows(&h, "Status of quiet: Not checked"));
    assert!(shows(&h, "The background check is switched off."));
    let hover = h.state().fleet_hover(&bmc.id).join("\n");
    assert!(
        hover.contains("the background check is switched off"),
        "{hover}"
    );

    background_check(&mut h);
    until(&mut h, "the check that was held back", |h| {
        h.state().fleet_status(&bmc.id).dot() == Dot::Reachable
    });
    w.settled(&host);
    assert_eq!(w.net.dials_to("127.0.0.61"), 1);
    assert_eq!(host.handshakes(), 1);
    assert!(host.requests().is_empty());
    assert!(!w.saved().settings.background_check_off);

    // And off again: the setting is saved.
    background_check(&mut h);
    assert!(w.saved().settings.background_check_off);
}

// ------------------------------------------------------------------ watch

/// The BMC's side of a watch: what the power looks answer, in order (the
/// last one repeats), and how often it was logged in to and out of.
#[derive(Default)]
struct Watched {
    script: Mutex<Vec<PowerState>>,
    logins: AtomicUsize,
    logouts: AtomicUsize,
    looks: AtomicUsize,
    passwords: Mutex<Vec<String>>,
}

struct Session(Arc<Watched>);

#[async_trait]
impl Monitor for Session {
    async fn power(&mut self) -> Result<PowerState, Error> {
        let look = self.0.looks.fetch_add(1, Ordering::SeqCst);
        let script = self.0.script.lock().unwrap();
        Ok(script[look.min(script.len() - 1)])
    }

    async fn close(self: Box<Self>) {
        self.0.logouts.fetch_add(1, Ordering::SeqCst);
    }
}

struct MonitorDriver {
    descriptor: Descriptor,
    bmc: Arc<Watched>,
}

#[async_trait]
impl Driver for MonitorDriver {
    fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }

    async fn probe(&self, _: &Target) -> Result<Option<Probe>, Error> {
        Ok(None)
    }

    async fn open_monitor(
        &self,
        _: &Target,
        creds: &Credentials,
    ) -> Result<Box<dyn Monitor>, Error> {
        self.bmc.logins.fetch_add(1, Ordering::SeqCst);
        self.bmc
            .passwords
            .lock()
            .unwrap()
            .push(creds.password().to_owned());
        Ok(Box::new(Session(self.bmc.clone())))
    }
}

struct WatchWorld {
    w: World,
    watched: Arc<Watched>,
    bmc: Bmc,
}

/// A world on a clock the test moves: a watch looks every 30 s.
fn watch_world(script: &[PowerState]) -> WatchWorld {
    watch_world_with(script, true)
}

/// `trusted`: whether the user has accepted a certificate for this BMC.
fn watch_world_with(script: &[PowerState], trusted: bool) -> WatchWorld {
    let watched = Arc::new(Watched {
        script: Mutex::new(script.to_vec()),
        ..Watched::default()
    });
    let driver = Arc::new(MonitorDriver {
        descriptor: Descriptor {
            id: "mon",
            name: "mon",
            badge: "mon",
            icon: None,
            default_port: 443,
            variants: &[],
            capabilities: Capabilities::NONE,
        },
        bmc: watched.clone(),
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    let w = World::on(runtime, Some(driver));
    // No fake host: this driver opens no connection, and the dialer has
    // nothing in its table.
    let bmc = Bmc::new("sleeper", "127.0.0.71", "mon", "admin");
    w.edit_config(|c| {
        c.upsert_without_driver(bmc.clone()).unwrap();
        c.settings.background_check_off = true;
    });
    w.secrets
        .set(&bmc_entry(&bmc.id), &Secret::new(PASSWORD))
        .unwrap();
    if trusted {
        w.trust("127.0.0.71", &Identity::new().fingerprint());
    }
    WatchWorld { w, watched, bmc }
}

impl WatchWorld {
    /// Lets `seconds` of the runtime's own time pass and shows the result.
    fn pass(&self, h: &mut Ui, seconds: u64) {
        self.w
            .runtime
            .block_on(async { tokio::time::sleep(Duration::from_secs(seconds)).await });
        pump(h, 3);
    }

    /// Runs the tasks without letting a look interval pass.
    fn settle(&self, h: &mut Ui, what: &str, done: impl Fn(&Self, &Ui) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            self.w
                .runtime
                .block_on(async { tokio::time::sleep(Duration::from_millis(1)).await });
            pump(h, 2);
            if done(self, h) {
                return;
            }
            assert!(Instant::now() < deadline, "never happened: {what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn logins(&self) -> usize {
        self.watched.logins.load(Ordering::SeqCst)
    }

    fn logouts(&self) -> usize {
        self.watched.logouts.load(Ordering::SeqCst)
    }

    fn looks(&self) -> usize {
        self.watched.looks.load(Ordering::SeqCst)
    }
}

/// Off, off, on: one login, three looks half a minute apart, exactly one
/// notification in the window, one logout. A second watch on the same BMC is
/// refused while the first runs and sends no login.
#[test]
fn a_watch_tells_once_and_a_second_one_is_refused() {
    let ww = watch_world(&[PowerState::Off, PowerState::Off, PowerState::On]);
    let mut h = ww.w.ui();
    let id = ww.bmc.id.clone();
    assert!(h.state().watch_view(&id).is_none());

    menu(&mut h, "…the host is powered on");
    ww.settle(&mut h, "the first look", |ww, _| ww.looks() == 1);
    assert_eq!((ww.logins(), ww.logouts()), (1, 0));
    assert!(matches!(
        h.state().watch_view(&id).map(|v| v.state),
        Some(WatchState::Waiting { .. })
    ));
    assert!(shows(
        &h,
        "sleeper: watching until the host is powered on; 30 min left."
    ));
    assert!(h.state().watch_notifications().is_empty());

    // A second watch on the same BMC, for the same and for another thing.
    for again in ["…the host is powered on", "…the BMC is reachable"] {
        if has(&h, Role::Button, "…") {
            menu(&mut h, again);
        } else {
            // The menu is still open.
            press(&mut h, again);
        }
        ww.settle(&mut h, "the refusal", |_, h| {
            shows(
                h,
                "sleeper is already being watched. Stop that watch first.",
            )
        });
        // The refusal is a notice of its own; it goes when dismissed, so
        // the next one is a new one.
        press(&mut h, "Dismiss");
        assert!(!shows(&h, "is already being watched"));
        h.key_press(Key::Escape);
        pump(&mut h, 3);
    }
    assert_eq!((ww.logins(), ww.looks()), (1, 1));
    assert!(ww.w.net.dials().is_empty());

    ww.pass(&mut h, 31);
    assert_eq!(ww.looks(), 2);
    assert!(h.state().watch_notifications().is_empty());
    assert!(shows(&h, "min left."));
    assert_eq!(ww.logouts(), 0, "the session is kept between looks");

    ww.pass(&mut h, 31);
    ww.settle(&mut h, "the watch fired", |ww, _| ww.logouts() == 1);
    assert_eq!((ww.logins(), ww.looks(), ww.logouts()), (1, 3, 1));
    let told = h.state().watch_notifications();
    assert_eq!(told.len(), 1, "{told:?}");
    assert_eq!(told[0].bmc_id, id);
    assert_eq!(told[0].what, WatchFor::PowerOn);
    assert_eq!(
        h.query_all_by_label("The host of sleeper is powered on.")
            .count(),
        1
    );

    // It stays, and nothing more is asked of the BMC.
    ww.pass(&mut h, 300);
    assert_eq!((ww.logins(), ww.looks(), ww.logouts()), (1, 3, 1));
    assert_eq!(h.state().watch_notifications().len(), 1);
    assert!(shows(&h, "The host of sleeper is powered on."));

    press(&mut h, "Dismiss");
    assert!(!shows(&h, "The host of sleeper is powered on."));
    assert!(h.state().watch_notifications().is_empty());
    assert!(h.state().watch_view(&id).is_none());

    // The twin of the refusal: with no watch running, one starts.
    menu(&mut h, "…the host is powered on");
    ww.settle(&mut h, "the second watch logged in", |ww, _| {
        ww.logins() == 2
    });
    assert!(!shows(&h, "is already being watched"));
    assert_eq!(
        *ww.watched.passwords.lock().unwrap(),
        [PASSWORD, PASSWORD],
        "the stored password is what the login carries"
    );
    assert!(!ww.w.on_disk(PASSWORD));
}

/// A watch that never sees its event ends after half an hour, says so, and
/// has logged out; "Stop watching" ends one at once.
#[test]
fn a_watch_expires_and_can_be_stopped() {
    let ww = watch_world(&[PowerState::Off]);
    let mut h = ww.w.ui();
    let id = ww.bmc.id.clone();

    menu(&mut h, "…the host is powered on");
    ww.settle(&mut h, "the first look", |ww, _| ww.looks() == 1);
    ww.pass(&mut h, 10 * 60);
    assert!(shows(&h, "20 min left."), "the time left is not shown");
    press(&mut h, "Stop watching");
    ww.settle(&mut h, "the stopped watch logged out", |ww, _| {
        ww.logouts() == 1
    });
    let looked = ww.looks();
    ww.pass(&mut h, 120);
    assert_eq!(ww.looks(), looked, "a stopped watch looked again");
    assert!(h.state().watch_view(&id).is_none());
    assert!(h.state().watch_notifications().is_empty());
    assert!(!shows(&h, "sleeper: watching"));

    let before = ww.looks();
    menu(&mut h, "…the host is powered on");
    ww.settle(&mut h, "the second watch looked", |ww, _| ww.logins() == 2);
    ww.pass(&mut h, 31 * 60);
    ww.settle(&mut h, "the expired watch logged out", |ww, _| {
        ww.logouts() == 2
    });
    assert_eq!(
        h.state().watch_view(&id).map(|v| v.state),
        Some(WatchState::Expired)
    );
    assert!(shows(&h, "sleeper: stopped watching after 30 min"));
    assert!(h.state().watch_notifications().is_empty());
    let looked = ww.looks();
    // At most one look per 30 s over the half hour.
    let made = looked - before;
    assert!((55..=61).contains(&made), "{made} looks in half an hour");
    ww.pass(&mut h, 600);
    assert_eq!(ww.looks(), looked);
    assert_eq!((ww.logins(), ww.logouts()), (2, 2));
}

/// The twin of the watches above: the same BMC, the same script, but no
/// certificate accepted. Nothing may be sent to it.
#[test]
fn a_watch_sends_no_login_to_an_untrusted_bmc() {
    let ww = watch_world_with(&[PowerState::On], false);
    let mut h = ww.w.ui();
    let id = ww.bmc.id.clone();

    menu(&mut h, "…the host is powered on");
    ww.settle(&mut h, "the watch ended", |_, h| {
        h.state()
            .watch_view(&id)
            .is_some_and(|view| view.state.is_final())
    });
    ww.pass(&mut h, 120);
    assert!(shows(&h, "sleeper: watching stopped"), "no reason shown");
    assert_eq!((ww.logins(), ww.looks(), ww.logouts()), (0, 0, 0));
    assert!(ww.watched.passwords.lock().unwrap().is_empty());
    assert!(h.state().watch_notifications().is_empty());
}
