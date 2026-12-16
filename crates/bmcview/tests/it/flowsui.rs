//! The window wired to the session ledger, the install flow, bulk actions,
//! URL mounts and the serial console. The driver is a fake that records
//! every call it gets, per BMC (by port); the serial console talks to the
//! scripted SSH server of `bmcview-ssh` on loopback. Assertions are on what
//! those two recorded and on the files the application wrote, not on what
//! the window believes it did.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bmcview::{Deps, MainUi};
use bmcview_core::audit::{Action, AuditLog, Entry, Filter};
use bmcview_core::config::{Bmc, Config};
use bmcview_core::guard::ManualClock;
use bmcview_core::ledger::Ledger;
use bmcview_core::paths::Paths;
use bmcview_core::secrets::{MemoryStore, Secret, SecretStore};
use bmcview_core::tofu::{self, PinStore};
use bmcview_driver_api::{
    BootState, BootTarget, Capabilities, Console, ConsoleBackend, Credentials, Descriptor, Driver,
    EndReason, Error, ErrorKind, Indicator, Input, Media, MediaBackend, MediaRequest, MediaState,
    OpenedSession, PowerAction, PowerState, Probe, Provenance, Registry, SerialProfile,
    SessionInfo, SessionLedger, SystemInfo, Target, async_trait,
};
use bmcview_ssh::testserver::{Record, Script, SerialScript, TestSshServer};
use eframe::egui::accesskit::Role;
use eframe::egui::{Key, Modifiers};
use egui_kittest::Harness;
use egui_kittest::kittest::{NodeT, Queryable};

/// Made-up strings; no BMC has these.
const PASSWORD: &str = "made-up-RIGHT-pw-7731";
const TOKEN: &str = "made-up-token-5519";
const URL: &str = "https://files.example/images/install.iso?token=made-up-token-5519";
const URL_PLAIN: &str = "https://files.example/images/install.iso";

const P1: u16 = 4001;
const P2: u16 = 4002;
const P3: u16 = 4003;

const COMMAND: &str = "connect host-serial";
const EXIT: &[u8] = &[0x1d, b'q'];

// ---------------------------------------------------------------- the fake

struct Rec {
    /// Every call, in order, with the port of the BMC it went to.
    calls: Vec<(u16, String)>,
    wrong_passwords: usize,
    /// Calls with credentials whose target carried no session ledger.
    without_ledger: usize,
    /// (BMC port or any, method, error).
    fail: Vec<(Option<u16>, &'static str, ErrorKind)>,
    power: HashMap<u16, PowerState>,
    power_actions: Vec<PowerAction>,
    indicator: HashMap<u16, bool>,
    boot: HashMap<u16, BootTarget>,
    sessions: Vec<SessionInfo>,
    /// A session id the fake "opens and keeps" at `system_info`.
    open_on_info: Option<&'static str>,
}

impl Default for Rec {
    fn default() -> Self {
        Self {
            calls: Vec::new(),
            wrong_passwords: 0,
            without_ledger: 0,
            fail: Vec::new(),
            power: HashMap::new(),
            power_actions: PowerAction::ALL.to_vec(),
            indicator: HashMap::new(),
            boot: HashMap::new(),
            sessions: Vec::new(),
            open_on_info: None,
        }
    }
}

type Shared = Arc<Mutex<Rec>>;

struct Fake {
    descriptor: Descriptor,
    rec: Shared,
    /// The BMC fetches media by itself.
    fetches: bool,
    serial: Option<SerialProfile>,
}

impl Fake {
    fn enter(
        &self,
        target: &Target,
        method: &'static str,
        args: &str,
        creds: &Credentials,
    ) -> Result<(), Error> {
        let mut rec = self.rec.lock().unwrap();
        rec.calls.push((
            target.port,
            format!("{method} {args}").trim_end().to_owned(),
        ));
        if target.sessions.is_none() {
            rec.without_ledger += 1;
        }
        if creds.password() != PASSWORD {
            rec.wrong_passwords += 1;
            return Err(Error::new(ErrorKind::AuthFailed, "the fake refused"));
        }
        let hit = rec
            .fail
            .iter()
            .find(|(port, m, _)| *m == method && port.is_none_or(|p| p == target.port));
        match hit {
            Some((_, _, kind)) => Err(Error::new(*kind, "made-up detail from the fake")),
            None => Ok(()),
        }
    }

    fn note_session(&self, target: &Target, id: &str) {
        if let Some(ledger) = &target.sessions {
            ledger
                .opened(&OpenedSession {
                    host: target.host.clone(),
                    port: target.port,
                    id: id.to_owned(),
                    user: "operator".into(),
                })
                .unwrap();
        }
    }
}

#[async_trait]
impl Driver for Fake {
    fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }

    async fn probe(&self, target: &Target) -> Result<Option<Probe>, Error> {
        let mut rec = self.rec.lock().unwrap();
        rec.calls.push((target.port, "probe".into()));
        Ok(None)
    }

    async fn system_info(&self, target: &Target, creds: &Credentials) -> Result<SystemInfo, Error> {
        self.enter(target, "system_info", "", creds)?;
        let open = self.rec.lock().unwrap().open_on_info;
        if let Some(id) = open {
            self.note_session(target, id);
        }
        let rec = self.rec.lock().unwrap();
        Ok(SystemInfo {
            model: Some("Model-From-The-Fake".into()),
            power: *rec.power.get(&target.port).unwrap_or(&PowerState::On),
            power_actions: rec.power_actions.clone(),
            ..SystemInfo::default()
        })
    }

    async fn power(
        &self,
        target: &Target,
        creds: &Credentials,
        action: PowerAction,
    ) -> Result<(), Error> {
        self.enter(target, "power", &format!("{action:?}"), creds)?;
        let mut rec = self.rec.lock().unwrap();
        match action {
            PowerAction::On => rec.power.insert(target.port, PowerState::On),
            PowerAction::ForceOff => rec.power.insert(target.port, PowerState::Off),
            _ => None,
        };
        Ok(())
    }

    async fn open_console(
        &self,
        target: &Target,
        creds: &Credentials,
        _variant: Option<&str>,
    ) -> Result<Console, Error> {
        self.enter(target, "open_console", "", creds)?;
        // What a driver does once the BMC handed out a session.
        self.note_session(target, "sess-console-7");
        Ok(ConsoleBackend::spawn(move |mut backend| async move {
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
        self.fetches
    }

    async fn mount_iso(
        &self,
        target: &Target,
        creds: &Credentials,
        _variant: Option<&str>,
        request: MediaRequest,
    ) -> Result<Media, Error> {
        let (what, local) = match request {
            MediaRequest::Url(url) => (url.as_str().to_owned(), None),
            MediaRequest::Local { image, publisher } => (
                image.file_name().unwrap().to_string_lossy().into_owned(),
                Some((image, publisher)),
            ),
        };
        self.enter(target, "mount_iso", &what, creds)?;
        let rec = self.rec.clone();
        let host = target.host.clone();
        let port = target.port;
        Ok(MediaBackend::spawn(move |backend| async move {
            let published = match &local {
                Some((image, publisher)) => Some(publisher.publish(image, &host)?),
                None => None,
            };
            backend.set_state(MediaState::Mounted);
            let _ = backend.stop.await;
            rec.lock().unwrap().calls.push((port, "eject".into()));
            drop(published);
            Ok(())
        }))
    }

    async fn boot_state(&self, target: &Target, creds: &Credentials) -> Result<BootState, Error> {
        self.enter(target, "boot_state", "", creds)?;
        Ok(BootState {
            allowed: vec![BootTarget::None, BootTarget::Pxe, BootTarget::Cd],
            pending: self.rec.lock().unwrap().boot.get(&target.port).copied(),
            continuous: false,
            mode: None,
        })
    }

    async fn set_boot_once(
        &self,
        target: &Target,
        creds: &Credentials,
        boot: BootTarget,
    ) -> Result<(), Error> {
        self.enter(target, "set_boot_once", &format!("{boot:?}"), creds)?;
        self.rec.lock().unwrap().boot.insert(target.port, boot);
        Ok(())
    }

    async fn indicator(&self, target: &Target, creds: &Credentials) -> Result<Indicator, Error> {
        self.enter(target, "indicator", "", creds)?;
        let on = *self
            .rec
            .lock()
            .unwrap()
            .indicator
            .get(&target.port)
            .unwrap_or(&false);
        Ok(if on { Indicator::On } else { Indicator::Off })
    }

    async fn set_indicator(
        &self,
        target: &Target,
        creds: &Credentials,
        on: bool,
    ) -> Result<(), Error> {
        self.enter(target, "set_indicator", &on.to_string(), creds)?;
        self.rec.lock().unwrap().indicator.insert(target.port, on);
        Ok(())
    }

    async fn sessions(
        &self,
        target: &Target,
        creds: &Credentials,
    ) -> Result<Vec<SessionInfo>, Error> {
        self.enter(target, "sessions", "", creds)?;
        Ok(self.rec.lock().unwrap().sessions.clone())
    }

    async fn end_session(
        &self,
        target: &Target,
        creds: &Credentials,
        id: &str,
    ) -> Result<(), Error> {
        self.enter(target, "end_session", id, creds)?;
        self.rec.lock().unwrap().sessions.retain(|s| s.id != id);
        Ok(())
    }

    fn serial_profile(&self, _variant: Option<&str>) -> Option<SerialProfile> {
        self.serial.clone()
    }
}

fn everything() -> Capabilities {
    Capabilities {
        system_info: true,
        power_control: true,
        console: true,
        keyboard: true,
        mouse: true,
        virtual_media: true,
        boot_override: true,
        indicator: true,
        health: true,
        event_log: true,
        sessions: true,
        bmc_reset: true,
    }
}

fn session(id: &str, user: &str, current: bool) -> SessionInfo {
    SessionInfo {
        id: id.into(),
        user: Some(user.into()),
        client: Some("192.0.2.9".into()),
        kind: Some("web".into()),
        current,
    }
}

// --------------------------------------------------------------- the world

type Ui = Harness<'static, MainUi>;

struct World {
    dir: tempfile::TempDir,
    paths: Paths,
    secrets: Arc<MemoryStore>,
    pins: Arc<PinStore>,
    registry: Registry,
    rec: Shared,
    clock: Arc<ManualClock>,
    ssh: Option<TestSshServer>,
    runtime: tokio::runtime::Runtime,
}

impl World {
    /// Two drivers: `fake`, whose BMC fetches media from a URL by itself,
    /// and `push`, whose BMC does not. Neither has a serial console.
    fn new() -> Self {
        Self::make(None)
    }

    /// As [`World::new`], and `fake` has a serial console on a scripted SSH
    /// server.
    fn with_serial(serial: SerialScript) -> Self {
        Self::make(Some(serial))
    }

    fn make(serial: Option<SerialScript>) -> Self {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let ssh = serial.map(|serial| {
            runtime.block_on(TestSshServer::start(Script {
                user: "operator".into(),
                password: Some(PASSWORD.into()),
                serial: Some(serial),
                ..Script::default()
            }))
        });
        let profile = ssh.as_ref().map(|ssh| SerialProfile {
            ssh_port: ssh.port(),
            prompts: vec!["bmc>".into()],
            command: COMMAND.into(),
            exit_sequence: EXIT.to_vec(),
            check_service_state: false,
            discover: false,
            legacy_algorithms: false,
            provenance: Provenance::Documented,
        });
        let rec = Shared::default();
        let driver = |id: &'static str, name: &'static str, fetches: bool, serial| {
            Arc::new(Fake {
                descriptor: Descriptor {
                    id,
                    name,
                    badge: "FK",
                    icon: None,
                    default_port: 443,
                    variants: &["v1"],
                    capabilities: everything(),
                },
                rec: rec.clone(),
                fetches,
                serial,
            })
        };
        let mut registry = Registry::new();
        registry.register(driver("fake", "Fake", true, profile));
        registry.register(driver("push", "Fake Push", false, None));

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
            ssh,
            runtime,
            dir,
        }
    }

    fn add(&self, name: &str, port: u16, driver: &str) -> Bmc {
        let mut bmc = Bmc::new(name, "127.0.0.1", driver, "operator");
        bmc.port = Some(port);
        self.add_bmc(bmc)
    }

    fn add_bmc(&self, bmc: Bmc) -> Bmc {
        let port = bmc.port.unwrap();
        let file = self.paths.config_file();
        let mut config = Config::load(&file).unwrap();
        config.upsert_without_driver(bmc.clone()).unwrap();
        config.save(&file).unwrap();
        self.secrets.set(&bmc.id, &Secret::new(PASSWORD)).unwrap();
        self.pins
            .trust(
                &tofu::endpoint("127.0.0.1", port),
                &tofu::fingerprint(b"a made-up certificate"),
            )
            .unwrap();
        bmc
    }

    fn ui(&self) -> Ui {
        let deps = Deps {
            paths: self.paths.clone(),
            secrets: self.secrets.clone(),
            pins: self.pins.clone(),
            registry: self.registry.clone(),
            runtime: self.runtime.handle().clone(),
        };
        let ui = MainUi::with_clock(deps, self.clock.clone());
        Harness::builder()
            .with_size([1500.0, 1100.0])
            .build_ui_state(|ui, state: &mut MainUi| state.show(ui), ui)
    }

    fn rec(&self) -> std::sync::MutexGuard<'_, Rec> {
        self.rec.lock().unwrap()
    }

    /// What the fake was asked on one BMC, without the probes (a probe
    /// carries no credentials and changes nothing).
    fn calls(&self, port: u16) -> Vec<String> {
        self.rec()
            .calls
            .iter()
            .filter(|(p, c)| *p == port && c != "probe")
            .map(|(_, c)| c.clone())
            .collect()
    }

    /// Everything but probes, on every BMC.
    fn all_calls(&self) -> Vec<(u16, String)> {
        self.rec()
            .calls
            .iter()
            .filter(|(_, c)| c != "probe")
            .cloned()
            .collect()
    }

    fn count(&self, port: u16, method: &str) -> usize {
        self.rec()
            .calls
            .iter()
            .filter(|(p, c)| *p == port && c.split(' ').next() == Some(method))
            .count()
    }

    fn ledger_file(&self) -> PathBuf {
        self.paths.config_dir.join("sessions.jsonl")
    }

    /// A session an earlier run of the program opened and never closed.
    fn leftover(&self, port: u16, id: &str) {
        let earlier = Ledger::open(&self.ledger_file());
        earlier
            .opened(&OpenedSession {
                host: "127.0.0.1".into(),
                port,
                id: id.into(),
                user: "operator".into(),
            })
            .unwrap();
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

    /// No file the application wrote contains `needle`.
    fn assert_not_on_disk(&self, needle: &str) {
        let mut files = Vec::new();
        all_files(self.dir.path(), &mut files);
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

    fn ssh(&self) -> &TestSshServer {
        self.ssh.as_ref().unwrap()
    }

    fn ssh_record(&self) -> Record {
        self.ssh().record()
    }

    fn trust_ssh_key(&self) {
        self.pins
            .trust(
                &bmcview_ssh::endpoint("127.0.0.1", self.ssh().port()),
                &self.ssh().fingerprint(),
            )
            .unwrap();
    }
}

impl Drop for World {
    fn drop(&mut self) {
        // Whatever a test did: every call came with the right password and
        // a target that carried the ledger.
        if !std::thread::panicking() {
            let rec = self.rec.lock().unwrap();
            assert_eq!(rec.wrong_passwords, 0);
            assert_eq!(rec.without_ledger, 0, "a target without the ledger");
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

// -------------------------------------------------------- driving the window

fn pump(h: &mut Ui, frames: usize) {
    for _ in 0..frames {
        h.step();
        std::thread::sleep(Duration::from_millis(8));
    }
}

fn until_within(h: &mut Ui, secs: u64, what: &str, done: impl Fn(&Ui) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        h.step();
        if done(h) {
            pump(h, 4);
            return;
        }
        if Instant::now() >= deadline {
            let texts: Vec<String> = h
                .query_all_by_role(Role::Label)
                .filter_map(|n| n.accesskit_node().value())
                .collect();
            panic!("never happened: {what}\non screen: {texts:?}");
        }
        std::thread::sleep(Duration::from_millis(8));
    }
}

fn until(h: &mut Ui, what: &str, done: impl Fn(&Ui) -> bool) {
    until_within(h, 10, what, done);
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

/// Opens the "…" menu of the only BMC and picks an entry.
fn menu(h: &mut Ui, entry: &str) {
    press(h, "…");
    press(h, entry);
}

fn field(h: &mut Ui, label: &str, text: &str) {
    h.get_by_role_and_label(Role::TextInput, label).focus();
    pump(h, 2);
    h.get_by_role_and_label(Role::TextInput, label)
        .type_text(text);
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

fn radio(h: &mut Ui, label: &str) {
    h.get_by_role_and_label(Role::RadioButton, label).click();
    pump(h, 4);
}

/// Every text the accessibility tree carries, as label or as value.
fn all_texts(h: &Ui) -> Vec<String> {
    h.query_all(egui_kittest::kittest::By::new())
        .flat_map(|n| {
            let node = n.accesskit_node();
            [node.label(), node.value()]
        })
        .flatten()
        .collect()
}

// ---------------------------------------------------------------- URL mount

#[test]
fn url_mount_sends_one_insert_with_the_exact_url_and_logs_no_query() {
    let w = World::new();
    w.add("rack-1", P1, "fake");
    let mut h = w.ui();
    menu(&mut h, "Mount from URL…");
    see(&mut h, "Mount an image from a URL on rack-1");
    settle(&mut h);
    assert_eq!(w.all_calls(), vec![], "nothing before the button");

    field(&mut h, "Address of the image", URL);
    press(&mut h, "Mount");
    until(&mut h, "the fake got the insert", |_| {
        w.count(P1, "mount_iso") == 1
    });
    see(&mut h, "Mounted");
    settle(&mut h);
    assert_eq!(w.calls(P1), vec![format!("mount_iso {URL}")]);

    let audit = w.audit_of(Action::Mount);
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].outcome, "ok");
    assert_eq!(audit[0].params["image"], URL_PLAIN);
    w.assert_not_on_disk(TOKEN);
    assert!(!all_texts(&h).iter().any(|t| t.contains(TOKEN)));

    // The mount is the window's to eject.
    press(&mut h, "Eject");
    until(&mut h, "the fake saw the eject", |_| {
        w.count(P1, "eject") == 1
    });
    assert_eq!(
        w.calls(P1),
        vec![format!("mount_iso {URL}"), "eject".into()]
    );
}

#[test]
fn url_with_a_password_in_it_is_refused_before_anything_is_sent() {
    let w = World::new();
    w.add("rack-1", P1, "fake");
    let mut h = w.ui();
    menu(&mut h, "Mount from URL…");
    field(
        &mut h,
        "Address of the image",
        "https://alice:made-up-url-pw-31@files.example/install.iso",
    );
    press(&mut h, "Mount");
    see(&mut h, "This address is refused, nothing was sent");
    see(&mut h, "must not contain a user name or password");
    settle(&mut h);
    // Not even a probe.
    assert_eq!(w.rec().calls, vec![]);
    assert_eq!(w.audit_of(Action::Mount).len(), 0);
    w.assert_not_on_disk("made-up-url-pw-31");
    // The dialog is still there for a better address.
    assert!(has_button(&h, "Mount"));
}

#[test]
fn a_bmc_that_does_not_fetch_gets_no_url_entry() {
    let w = World::new();
    w.add("rack-1", P1, "push");
    let mut h = w.ui();
    press(&mut h, "…");
    assert!(has_button(&h, "Mount ISO…"), "the menu is open");
    assert!(!has_button(&h, "Mount from URL…"));
    assert!(!has_button(&h, "Serial console…"));

    // The twin: the same menu on a BMC that fetches has it.
    let w = World::new();
    w.add("rack-1", P1, "fake");
    let mut h = w.ui();
    press(&mut h, "…");
    assert!(has_button(&h, "Mount ISO…"));
    assert!(has_button(&h, "Mount from URL…"));
}

// ------------------------------------------------------------------- ledger

#[test]
fn a_connect_puts_the_session_on_the_record_on_disk() {
    let w = World::new();
    w.add("rack-1", P1, "fake");
    let mut h = w.ui();
    settle(&mut h);
    let on_record = |w: &World| {
        std::fs::read_to_string(w.ledger_file())
            .unwrap_or_default()
            .contains("sess-console-7")
    };
    assert!(!on_record(&w));

    menu(&mut h, "Open console window");
    until(&mut h, "the console is open", |_| {
        w.count(P1, "open_console") == 1
    });
    until(&mut h, "the session is on record", |_| on_record(&w));
    let text = std::fs::read_to_string(w.ledger_file()).unwrap();
    assert!(text.contains("127.0.0.1"));
    assert!(text.contains(&P1.to_string()));
    assert!(!text.contains(PASSWORD));
}

/// Draws on until the fake was asked nothing new for a while.
fn stands_still(h: &mut Ui, w: &World) {
    let deadline = Instant::now() + Duration::from_secs(20);
    let (mut calls, mut quiet) = (w.calls(P1).len(), 0);
    while quiet < 30 {
        assert!(Instant::now() < deadline, "the page never stood still");
        pump(h, 1);
        let now = w.calls(P1).len();
        quiet = if now == calls { quiet + 1 } else { 0 };
        calls = now;
    }
}

fn open_sessions(h: &mut Ui, w: &World) {
    menu(h, "Manage…");
    see(h, "Manage rack-1");
    until(h, "first read", |_| w.count(P1, "system_info") >= 1);
    // The page moves while the first answers come in, and a click aimed
    // at a button that moves misses it: wait until it stands still.
    see(h, "Model-From-The-Fake");
    stands_still(h, w);
    press(h, "Load sessions");
    until(h, "sessions listed", |_| w.count(P1, "sessions") == 1);
    pump(h, 6);
}

#[test]
fn the_button_ends_exactly_the_leftover_session() {
    let w = World::new();
    w.add("rack-1", P1, "fake");
    {
        let mut rec = w.rec();
        rec.sessions = vec![
            session("cur-0", "operator", true),
            session("left-1", "operator", false),
            session("foreign-2", "operator", false),
            session("now-3", "operator", false),
        ];
        // The fake opens (and keeps) a session in this run.
        rec.open_on_info = Some("now-3");
    }
    w.leftover(P1, "left-1");
    let mut h = w.ui();
    open_sessions(&mut h, &w);

    // Each row says whose it is.
    see(&mut h, "left behind by an earlier run of this program");
    assert!(shows(&h, "not opened by this program"));
    assert!(shows(&h, "opened by this program, in use"));
    let mark = w.calls(P1).len();

    press(&mut h, "End my leftover sessions…");
    see(&mut h, "End leftover sessions on rack-1?");
    // Exactly the one that will be ended is listed.
    assert!(shows(&h, "session left-1"));
    assert!(!shows(&h, "session foreign-2"));
    assert!(!shows(&h, "session now-3"));
    assert!(shows(&h, "These 1 sessions were opened by an earlier run"));
    settle(&mut h);
    assert_eq!(w.calls(P1)[mark..], Vec::<String>::new(), "not before yes");

    press(&mut h, "End these sessions");
    see(&mut h, "Ended: 1");
    assert!(shows(&h, "Sessions of others, not touched: 1"));
    assert!(shows(&h, "Left alone, in use by this program: 1"));
    settle(&mut h);
    assert_eq!(w.count(P1, "end_session"), 1);
    let ended: Vec<String> = w
        .calls(P1)
        .into_iter()
        .filter(|c| c.starts_with("end_session"))
        .collect();
    assert_eq!(ended, vec!["end_session left-1"]);
    let left: Vec<String> = w.rec().sessions.iter().map(|s| s.id.clone()).collect();
    assert_eq!(left, vec!["cur-0", "foreign-2", "now-3"]);

    let audit = w.audit_of(Action::SessionEnd);
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].params["session"], "left-1");
    assert_eq!(audit[0].outcome, "ok");
}

#[test]
fn without_a_leftover_the_button_ends_nothing() {
    let w = World::new();
    w.add("rack-1", P1, "fake");
    w.rec().sessions = vec![
        session("cur-0", "operator", true),
        session("foreign-2", "operator", false),
    ];
    // On record for ANOTHER BMC: not this one's leftover.
    w.leftover(P2, "foreign-2");
    let mut h = w.ui();
    open_sessions(&mut h, &w);
    see(&mut h, "not opened by this program");
    let button = h.get_by_role_and_label(Role::Button, "End my leftover sessions…");
    assert!(button.accesskit_node().is_disabled());
    button.click();
    settle(&mut h);
    assert!(!shows(&h, "End leftover sessions on rack-1?"));
    assert_eq!(w.count(P1, "end_session"), 0);
}

// ------------------------------------------------------------------ install

/// Walks the wizard with an image the BMC fetches, up to the summary page.
fn install_to_summary(h: &mut Ui) {
    menu(h, "Install an operating system…");
    see(h, "Where is the installation image?");
    radio(h, "An address the BMC fetches itself");
    field(h, "Address of the image", URL);
    press(h, "Next");
    see(h, "Restart it for me (the gentlest way the BMC offers)");
}

const TYPE_NAME: &str = "Type the name of the BMC, rack-1, to go ahead";

#[test]
fn install_runs_insert_then_boot_once_then_restart() {
    let w = World::new();
    w.add("rack-1", P1, "fake");
    let mut h = w.ui();
    install_to_summary(&mut h);
    press(&mut h, "Next");
    // The summary says what will change, without the query of the URL.
    see(&mut h, TYPE_NAME);
    assert!(shows(&h, URL_PLAIN));
    assert!(!all_texts(&h).iter().any(|t| t.contains(TOKEN)));
    settle(&mut h);
    assert_eq!(w.rec().calls, vec![], "nothing before Start");

    field(&mut h, TYPE_NAME, "rack-1");
    press(&mut h, "Start");
    see(&mut h, "All steps are done.");
    settle(&mut h);
    assert_eq!(
        w.calls(P1),
        vec![
            "system_info".to_owned(),
            format!("mount_iso {URL}"),
            "set_boot_once Cd".to_owned(),
            "boot_state".to_owned(),
            "power ForceRestart".to_owned(),
        ]
    );
    for step in [
        "Check the BMC",
        "Mount the image",
        "Set the next start to the CD",
        "Read the setting back",
        "Restart the machine",
    ] {
        assert!(shows(&h, &format!("{step}: done")), "{step}");
    }

    let mount = w.audit_of(Action::Mount);
    assert_eq!(mount.len(), 1);
    assert_eq!(mount[0].params["image"], URL_PLAIN);
    assert_eq!(w.audit_of(Action::BootOverride).len(), 1);
    let power = w.audit_of(Action::Power);
    assert_eq!(power.len(), 1);
    assert_eq!(power[0].outcome, "ok");
    w.assert_not_on_disk(TOKEN);
    w.assert_not_on_disk(PASSWORD);
}

#[test]
fn cancel_on_the_summary_page_sends_nothing() {
    let w = World::new();
    w.add("rack-1", P1, "fake");
    let image = w.dir.path().join("install.iso");
    std::fs::write(&image, b"made-up image").unwrap();
    let mut h = w.ui();
    menu(&mut h, "Install an operating system…");
    see(&mut h, "Where is the installation image?");
    // A path that is no file does not get past the first page.
    field(
        &mut h,
        "ISO file",
        &image.with_extension("none").to_string_lossy(),
    );
    press(&mut h, "Next");
    see(&mut h, "There is no file at this path.");
    retype(&mut h, "ISO file", &image.to_string_lossy());
    retype(&mut h, "Serve from address", "127.0.0.1:0");
    press(&mut h, "Next");
    see(&mut h, "Do not restart; I do that myself");
    press(&mut h, "Next");
    see(&mut h, TYPE_NAME);
    assert!(shows(&h, "install.iso"));
    field(&mut h, TYPE_NAME, "rack-1");
    press(&mut h, "Cancel");
    settle(&mut h);
    assert!(!shows(&h, TYPE_NAME));
    assert_eq!(w.rec().calls, vec![]);
    assert_eq!(w.audit_of(Action::Mount).len(), 0);
}

#[test]
fn a_wrong_typed_name_sends_nothing() {
    let w = World::new();
    w.add("rack-1", P1, "fake");
    let mut h = w.ui();
    install_to_summary(&mut h);
    press(&mut h, "Next");
    see(&mut h, TYPE_NAME);

    // Nothing typed.
    press(&mut h, "Start");
    see(
        &mut h,
        "That is not the name of this BMC. Nothing was sent.",
    );
    // Another name.
    field(&mut h, TYPE_NAME, "rack-2");
    press(&mut h, "Start");
    settle(&mut h);
    assert!(shows(
        &h,
        "That is not the name of this BMC. Nothing was sent."
    ));
    assert!(!shows(&h, "Mount the image: "));
    assert_eq!(w.rec().calls, vec![]);
    // The twin with the right name is
    // `install_runs_insert_then_boot_once_then_restart`.
}

#[test]
fn a_failing_boot_step_stops_the_flow_and_undo_ejects() {
    let w = World::new();
    w.add("rack-1", P1, "fake");
    w.rec()
        .fail
        .push((None, "set_boot_once", ErrorKind::Protocol));
    let mut h = w.ui();
    install_to_summary(&mut h);
    press(&mut h, "Next");
    see(&mut h, TYPE_NAME);
    field(&mut h, TYPE_NAME, "rack-1");
    press(&mut h, "Start");
    see(&mut h, "Stopped at \"Set the next start to the CD\"");
    settle(&mut h);
    assert_eq!(
        w.calls(P1),
        vec![
            "system_info".to_owned(),
            format!("mount_iso {URL}"),
            "set_boot_once Cd".to_owned(),
        ],
        "it stops at the failing step: no read-back, no restart"
    );
    // What was applied is said.
    assert!(shows(&h, "The image is mounted."));
    assert!(shows(&h, "Mount the image: done"));
    assert!(shows(&h, "Set the next start to the CD: failed"));
    assert!(shows(&h, "Restart the machine: waiting"));

    press(&mut h, "Undo what was applied");
    until(&mut h, "the fake saw the eject", |_| {
        w.count(P1, "eject") == 1
    });
    see(&mut h, "The image was ejected.");
    settle(&mut h);
    assert_eq!(w.count(P1, "power"), 0);
    assert_eq!(w.count(P1, "mount_iso"), 1);
    assert_eq!(w.count(P1, "eject"), 1);
    assert_eq!(w.audit_of(Action::Eject).len(), 1);
}

#[test]
fn restart_choices_are_what_the_bmc_offers_and_leave_restarts_nothing() {
    let w = World::new();
    w.add("rack-1", P1, "fake");
    w.rec().power_actions = vec![PowerAction::On, PowerAction::ForceRestart, PowerAction::Nmi];
    let mut h = w.ui();
    install_to_summary(&mut h);
    let radios = |h: &Ui| -> Vec<String> {
        h.query_all_by_role(Role::RadioButton)
            .filter_map(|n| n.accesskit_node().label())
            .collect()
    };
    // Before the BMC was asked: only the two that need no knowledge.
    assert_eq!(
        radios(&h),
        vec![
            "Restart it for me (the gentlest way the BMC offers)",
            "Do not restart; I do that myself"
        ]
    );
    press(&mut h, "Ask the BMC what it offers");
    until(&mut h, "the BMC was asked", |_| {
        w.count(P1, "system_info") == 1
    });
    see(&mut h, "Force restart");
    assert_eq!(
        radios(&h),
        vec![
            "Restart it for me (the gentlest way the BMC offers)",
            "Power on",
            "Force restart",
            "Do not restart; I do that myself"
        ],
        "no power cycle, no restart it does not offer, never an NMI"
    );

    radio(&mut h, "Do not restart; I do that myself");
    press(&mut h, "Next");
    see(&mut h, TYPE_NAME);
    field(&mut h, TYPE_NAME, "rack-1");
    press(&mut h, "Start");
    see(&mut h, "All steps are done.");
    settle(&mut h);
    assert_eq!(
        w.calls(P1)[1..],
        vec![
            format!("mount_iso {URL}"),
            "set_boot_once Cd".to_owned(),
            "boot_state".to_owned(),
        ]
    );
    assert_eq!(w.count(P1, "power"), 0);
}

// --------------------------------------------------------------------- bulk

fn three(w: &World) {
    w.add("rack-1", P1, "fake");
    w.add("rack-2", P2, "fake");
    w.add("rack-3", P3, "fake");
}

fn open_bulk(h: &mut Ui) {
    press(h, "File");
    press(h, "Act on several…");
    see(h, "Act on several BMCs");
}

const TYPE_COUNT: &str = "Type the number of BMCs to go ahead";

#[test]
fn bulk_power_menu_has_no_nmi_and_the_single_bmc_menu_has() {
    let w = World::new();
    w.add("rack-1", P1, "fake");
    let mut h = w.ui();
    open_bulk(&mut h);
    press(&mut h, "Power");
    see(&mut h, "Force power off");
    for label in [
        "Power on",
        "Shut down",
        "Force power off",
        "Restart",
        "Force restart",
        "Power cycle",
    ] {
        assert!(has_button(&h, label), "{label}");
    }
    let nmi: Vec<String> = all_texts(&h)
        .into_iter()
        .filter(|t| t.to_lowercase().contains("nmi"))
        .collect();
    assert_eq!(nmi, Vec::<String>::new());

    // The twin: one BMC's own power menu does offer it (the fake offers
    // every action).
    let w = World::new();
    w.add("rack-1", P1, "fake");
    let mut h = w.ui();
    menu(&mut h, "Manage…");
    until(&mut h, "first read", |_| w.count(P1, "system_info") >= 1);
    see(&mut h, "Power action…");
    press(&mut h, "Power action…");
    see(&mut h, "Force power off");
    assert!(has_button(&h, "Send NMI"));
}

#[test]
fn a_wrong_typed_count_sends_nothing_and_the_right_one_runs_each_once() {
    let w = World::new();
    w.add("rack-1", P1, "fake");
    w.add("rack-2", P2, "fake");
    let mut h = w.ui();
    open_bulk(&mut h);
    assert!(shows(&h, "2 of 2 selected"));
    press(&mut h, "Power");
    press(&mut h, "Force power off");
    see(&mut h, "This will be done on 2 BMCs:");
    assert!(shows(&h, "Power: Force power off"));
    assert!(shows(&h, "rack-1 (127.0.0.1)"));
    assert!(shows(&h, "rack-2 (127.0.0.1)"));

    // Nothing typed, then a wrong number.
    press(&mut h, "Run on 2 BMCs");
    see(
        &mut h,
        "That is not the number of BMCs (2). Nothing was sent.",
    );
    field(&mut h, TYPE_COUNT, "3");
    press(&mut h, "Run on 2 BMCs");
    settle(&mut h);
    assert!(shows(
        &h,
        "That is not the number of BMCs (2). Nothing was sent."
    ));
    assert_eq!(w.all_calls(), vec![], "nothing with a password was sent");

    retype(&mut h, TYPE_COUNT, "2");
    press(&mut h, "Run on 2 BMCs");
    until_within(&mut h, 30, "both are off", |_| {
        w.count(P1, "power") == 1 && w.count(P2, "power") == 1
    });
    see(&mut h, "rack-2: done");
    assert!(shows(&h, "rack-1: done"));
    settle(&mut h);
    for port in [P1, P2] {
        let power: Vec<String> = w
            .calls(port)
            .into_iter()
            .filter(|c| c.starts_with("power"))
            .collect();
        assert_eq!(power, vec!["power ForceOff"]);
    }
    assert_eq!(w.audit_of(Action::Power).len(), 2);
}

#[test]
fn a_failure_halts_and_continue_runs_exactly_the_rest() {
    let w = World::new();
    three(&w);
    w.rec().fail.push((Some(P2), "power", ErrorKind::Protocol));
    let mut h = w.ui();
    open_bulk(&mut h);
    press(&mut h, "Power");
    press(&mut h, "Force power off");
    see(&mut h, "This will be done on 3 BMCs:");
    field(&mut h, TYPE_COUNT, "3");
    press(&mut h, "Run on 3 BMCs");
    until_within(&mut h, 30, "the halt", |h| {
        shows(h, "Stopped after a failure.")
    });
    assert!(shows(&h, "rack-1: done"));
    assert!(shows(&h, "rack-2: failed"));
    assert!(shows(
        &h,
        "rack-3: not run: stopped after a failure before it"
    ));
    settle(&mut h);
    let powers = |w: &World| [P1, P2, P3].map(|p| w.count(p, "power"));
    assert_eq!(powers(&w), [1, 1, 0]);
    assert_eq!(w.calls(P3), Vec::<String>::new(), "untouched");

    press(&mut h, "Continue with the remaining 1");
    until_within(&mut h, 30, "the third ran", |_| w.count(P3, "power") == 1);
    see(&mut h, "rack-3: done");
    settle(&mut h);
    assert_eq!(powers(&w), [1, 1, 1], "only the rest ran again");
    assert!(!has_button(&h, "Continue with the remaining 1"));

    // The table as a file: every BMC once, and no password.
    let csv = w.dir.path().join("result.csv");
    field(&mut h, "Save the result as", &csv.to_string_lossy());
    press(&mut h, "Save as CSV");
    see(&mut h, "Saved to");
    let text = std::fs::read_to_string(&csv).unwrap();
    assert!(text.starts_with("bmc_id,bmc_name,bmc_host,action,argument,outcome,detail"));
    // Both runs are in it: the third BMC first as not run, then as done.
    let outcomes: Vec<(&str, &str)> = text
        .lines()
        .skip(1)
        .map(|l| {
            let cells: Vec<&str> = l.split(',').collect();
            (cells[1], cells[5])
        })
        .collect();
    assert_eq!(
        outcomes,
        vec![
            ("rack-1", "ok"),
            ("rack-2", "protocol"),
            ("rack-3", "not-run"),
            ("rack-3", "ok"),
        ],
        "{text}"
    );
    assert!(!text.contains(PASSWORD));
    w.assert_not_on_disk(PASSWORD);
}

#[test]
fn bulk_indicator_runs_only_after_run_and_only_on_the_ticked() {
    let w = World::new();
    three(&w);
    let mut h = w.ui();
    open_bulk(&mut h);
    h.get_by_role_and_label(Role::CheckBox, "rack-2 (127.0.0.1)")
        .click();
    pump(&mut h, 4);
    see(&mut h, "2 of 3 selected");
    press(&mut h, "Turn the indicator light on");
    see(&mut h, "This will be done on 2 BMCs:");
    // Nothing disruptive: no number to type.
    assert!(!shows(&h, TYPE_COUNT));
    settle(&mut h);
    assert_eq!(w.all_calls(), vec![], "the plan alone sends nothing");

    press(&mut h, "Run on 2 BMCs");
    until(&mut h, "both lights are on", |_| {
        w.count(P1, "set_indicator") == 1 && w.count(P3, "set_indicator") == 1
    });
    see(&mut h, "rack-3: done");
    settle(&mut h);
    assert_eq!(w.calls(P1), vec!["indicator", "set_indicator true"]);
    assert_eq!(w.calls(P3), vec!["indicator", "set_indicator true"]);
    assert_eq!(w.calls(P2), Vec::<String>::new(), "unticked");
    assert_eq!(w.audit_of(Action::Indicator).len(), 2);
}

#[test]
fn bulk_mount_url_leaves_out_what_cannot_fetch_and_eject_takes_it_out() {
    let w = World::new();
    w.add("rack-1", P1, "fake");
    w.add("rack-2", P2, "push");
    let mut h = w.ui();
    open_bulk(&mut h);
    // A refused address goes nowhere.
    field(
        &mut h,
        "Address of the image",
        "https://bob:made-up-url-pw-32@files.example/install.iso",
    );
    press(&mut h, "Mount an image from this address");
    see(&mut h, "This address is refused, nothing was sent");
    settle(&mut h);
    assert_eq!(w.rec().calls, vec![]);

    retype(&mut h, "Address of the image", URL);
    press(&mut h, "Mount an image from this address");
    see(&mut h, "This will be done on 1 BMCs:");
    assert!(shows(&h, "rack-2: its type does not offer this"));
    assert!(shows(&h, &format!("Mount {URL_PLAIN}")));
    press(&mut h, "Run on 1 BMCs");
    until(&mut h, "the insert", |_| w.count(P1, "mount_iso") == 1);
    see(&mut h, "rack-1: done");
    settle(&mut h);
    assert_eq!(w.calls(P1), vec![format!("mount_iso {URL}")]);
    assert_eq!(w.calls(P2), Vec::<String>::new());
    press(&mut h, "Close");

    open_bulk(&mut h);
    press(&mut h, "Eject the mounted image");
    see(&mut h, "This will be done on 2 BMCs:");
    press(&mut h, "Run on 2 BMCs");
    until(&mut h, "the eject", |_| w.count(P1, "eject") == 1);
    see(
        &mut h,
        "rack-2: skipped: nothing from this program is mounted",
    );
    assert_eq!(w.calls(P2), Vec::<String>::new());
    w.assert_not_on_disk(TOKEN);
    w.assert_not_on_disk("made-up-url-pw-32");
}

// ------------------------------------------------------------------- serial

/// What the host "prints" when the console starts: a cleared screen with a
/// bold word, a plain word, an inverse word and a login prompt.
const LIVE: &[u8] = b"\x1b[2J\x1b[H\x1b[1mBOLD\x1b[0m plain\r\n\x1b[7mINV\x1b[0m\r\nhost login: ";

fn serial_script() -> SerialScript {
    SerialScript {
        banner: b"Management Controller 1.2\r\n\r\n".to_vec(),
        prompt: b"bmc> ".to_vec(),
        command: COMMAND.into(),
        live_output: LIVE.to_vec(),
        echo: true,
        exit_sequence: EXIT.to_vec(),
        honour_exit: true,
        no_prompt: false,
    }
}

fn rows(h: &Ui, bmc: &Bmc) -> Vec<String> {
    h.state().serial_rows(&bmc.id).unwrap_or_default()
}

/// Opens the serial console and waits for the host's output on the grid.
fn open_serial(h: &mut Ui, bmc: &Bmc) {
    menu(h, "Serial console…");
    see(h, "Serial console of rack-1");
    press(h, "Open");
    until(h, "the host's output is on the grid", |h| {
        rows(h, bmc).iter().any(|r| r.starts_with("host login:"))
    });
}

fn focus_screen(h: &mut Ui) {
    h.get_by_label("Serial console screen").click();
    pump(h, 4);
    assert!(h.get_by_label("Serial console screen").is_focused());
}

#[test]
fn serial_keys_arrive_the_grid_shows_the_screen_and_leaving_sends_the_exit() {
    let w = World::with_serial(serial_script());
    let bmc = w.add("rack-1", P1, "fake");
    w.trust_ssh_key();
    let mut h = w.ui();
    menu(&mut h, "Serial console…");
    see(&mut h, "Serial console of rack-1");
    // The driver's knowledge is from documentation; the window says so.
    assert!(shows(&h, "taken from documentation, unverified"));
    settle(&mut h);
    assert_eq!(w.ssh_record().connections, 0, "nothing before Open");
    press(&mut h, "Open");
    until(&mut h, "the host's output is on the grid", |h| {
        rows(h, &bmc).iter().any(|r| r.starts_with("host login:"))
    });

    // The scripted screen, cell by cell.
    let expected = ["BOLD plain", "INV", "host login:"];
    let state = h.state();
    for (r, line) in expected.iter().enumerate() {
        for (c, ch) in line.chars().enumerate() {
            let (text, bold, inverse) = state.serial_cell(&bmc.id, r as u16, c as u16).unwrap();
            assert_eq!(text, ch.to_string(), "row {r} column {c}");
            assert_eq!(bold, r == 0 && c < 4, "bold at row {r} column {c}");
            assert_eq!(inverse, r == 1 && c < 3, "inverse at row {r} column {c}");
        }
    }
    let grid = rows(&h, &bmc);
    assert_eq!(grid[0].trim_end(), "BOLD plain");
    assert_eq!(grid[1].trim_end(), "INV");
    assert!(grid[3..].iter().all(|r| r.trim().is_empty()));

    let rec = w.ssh_record();
    assert_eq!(rec.commands, vec![COMMAND.to_owned()]);
    assert_eq!(rec.console_input, Vec::<u8>::new());
    assert_eq!(rec.exits, 0);
    let accepted: Vec<_> = rec.auth.iter().filter(|a| a.method == "password").collect();
    assert_eq!(accepted.len(), 1, "one password attempt: {:?}", rec.auth);
    assert!(accepted[0].accepted);

    // Typing.
    focus_screen(&mut h);
    h.get_by_label("Serial console screen").type_text("ls");
    pump(&mut h, 3);
    h.key_press(Key::Enter);
    until(&mut h, "the keys arrived", |_| {
        w.ssh_record().console_input == b"ls\r"
    });
    // The host echoes; the grid shows it.
    until(&mut h, "the echo is on the grid", |h| {
        rows(h, &bmc)
            .iter()
            .any(|r| r.starts_with("host login: ls"))
    });
    h.key_press_modifiers(Modifiers::CTRL, Key::C);
    h.key_press(Key::ArrowUp);
    until(&mut h, "control keys arrived", |_| {
        w.ssh_record().console_input == b"ls\r\x03\x1b[A"
    });
    assert_eq!(w.ssh_record().exits, 0);

    // Leaving.
    press(&mut h, "Leave");
    until(&mut h, "the exit sequence arrived", |_| {
        w.ssh_record().exits == 1
    });
    see(&mut h, "The console was left.");
    let rec = w.ssh_record();
    assert_eq!(rec.exits, 1);
    // The server's record of the input ends with the exit sequence itself.
    assert_eq!(rec.console_input, b"ls\r\x03\x1b[A\x1dq", "nothing else");
    press(&mut h, "Close window");
    settle(&mut h);
    assert!(h.state().serial_rows(&bmc.id).is_none());

    assert_eq!(w.audit_of(Action::Serial).len(), 1);
    assert_eq!(w.audit_of(Action::Leave).len(), 1);
    assert_eq!(w.audit_of(Action::Leave)[0].outcome, "ok");
    w.assert_not_on_disk(PASSWORD);
}

#[test]
fn an_unknown_ssh_key_is_shown_before_any_login_attempt() {
    let w = World::with_serial(serial_script());
    let bmc = w.add("rack-1", P1, "fake");
    let endpoint = bmcview_ssh::endpoint("127.0.0.1", w.ssh().port());
    let mut h = w.ui();
    menu(&mut h, "Serial console…");
    press(&mut h, "Open");
    see(&mut h, "Unknown SSH key of rack-1");
    assert!(shows(&h, &w.ssh().fingerprint()));
    settle(&mut h);
    let rec = w.ssh_record();
    assert_eq!(
        rec.auth,
        vec![],
        "no login attempt before the key is accepted"
    );
    assert_eq!(rec.shells, 0);
    assert!(w.pins.get(&endpoint).is_none());

    press(&mut h, "Trust this key and connect");
    until(&mut h, "the host's output is on the grid", |h| {
        rows(h, &bmc).iter().any(|r| r.starts_with("host login:"))
    });
    let rec = w.ssh_record();
    assert_eq!(rec.auth.iter().filter(|a| a.accepted).count(), 1);
    assert_eq!(w.pins.get(&endpoint), Some(w.ssh().fingerprint()));
    assert_eq!(w.audit_of(Action::Repin).len(), 1);
}

#[test]
fn a_changed_ssh_key_is_refused_with_no_way_past() {
    let w = World::with_serial(serial_script());
    w.add("rack-1", P1, "fake");
    let endpoint = bmcview_ssh::endpoint("127.0.0.1", w.ssh().port());
    let other = tofu::fingerprint(b"another made-up key");
    w.pins.trust(&endpoint, &other).unwrap();
    let mut h = w.ui();
    menu(&mut h, "Serial console…");
    press(&mut h, "Open");
    see(&mut h, "The SSH key of rack-1 has CHANGED");
    assert!(shows(
        &h,
        "The serial console is refused while the keys differ."
    ));
    assert!(!has_button(&h, "Trust this key and connect"));
    settle(&mut h);
    let rec = w.ssh_record();
    assert_eq!(rec.auth, vec![]);
    assert_eq!(rec.shells, 0);
    assert_eq!(w.pins.get(&endpoint), Some(other), "the pin stays");
    press(&mut h, "Close");
    settle(&mut h);
    assert_eq!(w.ssh_record().auth, vec![]);
}

#[test]
fn a_view_only_bmc_sends_no_serial_input() {
    let w = World::with_serial(serial_script());
    let mut bmc = Bmc::new("rack-1", "127.0.0.1", "fake", "operator");
    bmc.port = Some(P1);
    bmc.view_only = true;
    let bmc = w.add_bmc(bmc);
    w.trust_ssh_key();
    let mut h = w.ui();
    open_serial(&mut h, &bmc);
    assert!(shows(&h, "View only: nothing you type is sent."));
    focus_screen(&mut h);
    h.get_by_label("Serial console screen").type_text("ls");
    pump(&mut h, 3);
    h.key_press(Key::Enter);
    h.key_press_modifiers(Modifiers::CTRL, Key::C);
    settle(&mut h);
    settle(&mut h);
    assert_eq!(w.ssh_record().console_input, Vec::<u8>::new());
    // Leaving still works, and still says goodbye properly.
    press(&mut h, "Leave");
    until(&mut h, "the exit sequence arrived", |_| {
        w.ssh_record().exits == 1
    });
    // Only the exit sequence ever went to the console.
    assert_eq!(w.ssh_record().console_input, EXIT);
    // The twin that types on a BMC that may is
    // `serial_keys_arrive_the_grid_shows_the_screen_and_leaving_sends_the_exit`.
}
