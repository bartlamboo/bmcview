//! The window wired to drivers. The driver here is a fake that records every
//! call it gets; the tests assert on that record, not on what the window
//! believes it did. Nothing leaves this machine: the fake never opens a
//! connection except to the application's own ISO server on loopback.

use std::collections::HashMap;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bmcview::i18n::{self, tr, tr_args};
use bmcview::{Deps, MainUi};
use bmcview_core::audit::{Action, AuditLog, Entry, Filter};
use bmcview_core::config::{Bmc, Config};
use bmcview_core::guard::ManualClock;
use bmcview_core::paths::Paths;
use bmcview_core::secrets::{MemoryStore, Secret, SecretStore};
use bmcview_core::tofu::{self, PinStore};
use bmcview_driver_api::{
    Access, BmcReset, BmcResetOptions, BootState, BootTarget, Capabilities, Console,
    ConsoleBackend, Credentials, Descriptor, Driver, EndReason, Error, ErrorKind, Event, EventSink,
    Framebuffer, Health, Indicator, Input, LogEntry, LogPage, Media, MediaBackend, MediaRequest,
    MediaState, Phase, PowerAction, PowerState, Probe, Registry, Sensor, SensorKind, SessionInfo,
    Severity, ShareAnswer, SystemInfo, Target, TaskCheck, async_trait,
};
use eframe::egui::accesskit::Role;
use eframe::egui::{self, Key};
use egui_kittest::Harness;
use egui_kittest::kittest::{NodeT, Queryable};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

/// Made-up strings; no BMC has these.
const PASSWORD: &str = "made-up-RIGHT-pw-7731";
const WRONG: &str = "made-up-WRONG-pw-0042";

const PORT: u16 = 4001;
const PORT_2: u16 = 4002;

// ---------------------------------------------------------------- the fake

/// The test's handle on a console the fake has opened.
struct Screen {
    events: EventSink,
    framebuffer: Framebuffer,
    end: mpsc::UnboundedSender<EndReason>,
}

/// What the fake was told and what it answers.
struct Rec {
    /// Every call, in order: `"<driver id>:<method> <arguments>"`.
    calls: Vec<String>,
    /// Every input a console received, by BMC port, in order.
    inputs: HashMap<u16, Vec<Input>>,
    screens: HashMap<u16, Screen>,
    /// Calls that came with another password than [`PASSWORD`].
    wrong_passwords: usize,
    /// Method name -> the error it returns.
    fail: HashMap<&'static str, ErrorKind>,
    /// What a console emits right after it opened.
    opening: Vec<Event>,
    /// While set, `open_console` does not return.
    hold_open: bool,
    power: PowerState,
    power_actions: Vec<PowerAction>,
    indicator: Indicator,
    /// The light ignores what it is told.
    indicator_stuck: bool,
    boot: BootState,
    sessions: Vec<SessionInfo>,
    /// What the fake fetched from the published URL.
    fetched: Vec<(String, Vec<u8>)>,
}

impl Default for Rec {
    fn default() -> Self {
        Self {
            calls: Vec::new(),
            inputs: HashMap::new(),
            screens: HashMap::new(),
            wrong_passwords: 0,
            fail: HashMap::new(),
            opening: Vec::new(),
            hold_open: false,
            power: PowerState::On,
            power_actions: PowerAction::ALL.to_vec(),
            indicator: Indicator::Off,
            indicator_stuck: false,
            boot: BootState {
                allowed: vec![BootTarget::None, BootTarget::Pxe, BootTarget::Cd],
                pending: None,
                continuous: false,
                mode: None,
            },
            sessions: vec![
                SessionInfo {
                    id: "s1".into(),
                    user: Some("operator".into()),
                    client: Some("192.0.2.1".into()),
                    kind: Some("web".into()),
                    current: true,
                },
                SessionInfo {
                    id: "s2".into(),
                    user: Some("bob".into()),
                    client: Some("192.0.2.2".into()),
                    kind: Some("console".into()),
                    current: false,
                },
            ],
            fetched: Vec::new(),
        }
    }
}

type Shared = Arc<Mutex<Rec>>;

struct Fake {
    descriptor: Descriptor,
    /// What `probe` answers.
    probe: Option<&'static str>,
    rec: Shared,
}

impl Fake {
    fn new(id: &'static str, capabilities: Capabilities, rec: &Shared) -> Arc<Self> {
        Arc::new(Self {
            descriptor: Descriptor {
                id,
                name: if id == "fake" { "Fake" } else { "Fake Two" },
                badge: "FK",
                icon: None,
                default_port: 443,
                variants: &["v1", "v2"],
                capabilities,
            },
            probe: None,
            rec: rec.clone(),
        })
    }

    fn probing(
        id: &'static str,
        caps: Capabilities,
        variant: &'static str,
        rec: &Shared,
    ) -> Arc<Self> {
        let mut fake = Arc::into_inner(Self::new(id, caps, rec)).unwrap();
        fake.probe = Some(variant);
        Arc::new(fake)
    }

    /// Records a call that carries credentials (= one login on a real BMC)
    /// and decides whether it succeeds.
    fn enter(&self, method: &'static str, args: &str, creds: &Credentials) -> Result<(), Error> {
        let mut rec = self.rec.lock().unwrap();
        let id = self.descriptor.id;
        rec.calls
            .push(format!("{id}:{method} {args}").trim_end().to_owned());
        if creds.password() != PASSWORD {
            rec.wrong_passwords += 1;
            return Err(Error::new(
                ErrorKind::AuthFailed,
                "the fake refused the login",
            ));
        }
        match rec.fail.get(method) {
            Some(kind) => Err(Error::new(*kind, "made-up detail from the fake")),
            None => Ok(()),
        }
    }
}

#[async_trait]
impl Driver for Fake {
    fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }

    async fn probe(&self, _target: &Target) -> Result<Option<Probe>, Error> {
        let mut rec = self.rec.lock().unwrap();
        rec.calls.push(format!("{}:probe", self.descriptor.id));
        if let Some(kind) = rec.fail.get("probe") {
            return Err(Error::new(*kind, "made-up detail from the fake"));
        }
        Ok(self.probe.map(|variant| Probe {
            variant: variant.to_owned(),
            firmware: None,
        }))
    }

    async fn system_info(
        &self,
        _target: &Target,
        creds: &Credentials,
    ) -> Result<SystemInfo, Error> {
        self.enter("system_info", "", creds)?;
        let rec = self.rec.lock().unwrap();
        Ok(SystemInfo {
            model: Some("Model-From-The-Fake".into()),
            serial: Some("SER-0001".into()),
            power: rec.power,
            power_actions: rec.power_actions.clone(),
            ..SystemInfo::default()
        })
    }

    async fn power(
        &self,
        _target: &Target,
        creds: &Credentials,
        action: PowerAction,
    ) -> Result<(), Error> {
        self.enter("power", &format!("{action:?}"), creds)?;
        let mut rec = self.rec.lock().unwrap();
        match action {
            PowerAction::On => rec.power = PowerState::On,
            PowerAction::ForceOff => rec.power = PowerState::Off,
            // A real machine takes its time over these.
            _ => {}
        }
        Ok(())
    }

    async fn open_console(
        &self,
        target: &Target,
        creds: &Credentials,
        variant: Option<&str>,
    ) -> Result<Console, Error> {
        self.enter(
            "open_console",
            &format!("variant={}", variant.unwrap_or("-")),
            creds,
        )?;
        while self.rec.lock().unwrap().hold_open {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let rec = self.rec.clone();
        let port = target.port;
        let id = self.descriptor.id;
        Ok(ConsoleBackend::spawn(move |mut backend| async move {
            let (end_tx, mut end_rx) = mpsc::unbounded_channel();
            {
                let mut r = rec.lock().unwrap();
                for event in r.opening.clone() {
                    backend.emit(event);
                }
                r.inputs.entry(port).or_default();
                r.screens.insert(
                    port,
                    Screen {
                        events: backend.events(),
                        framebuffer: backend.framebuffer.clone(),
                        end: end_tx,
                    },
                );
            }
            loop {
                tokio::select! {
                    input = backend.input.recv() => match input {
                        Some(Input::Leave) => {
                            rec.lock().unwrap().inputs.entry(port).or_default().push(Input::Leave);
                            break EndReason::Left;
                        }
                        Some(input) => {
                            rec.lock().unwrap().inputs.entry(port).or_default().push(input);
                        }
                        // The application let go of the console without
                        // saying goodbye. A real BMC would keep the session.
                        None => {
                            rec.lock().unwrap().calls.push(format!("{id}:console-dropped"));
                            break EndReason::ClosedByBmc;
                        }
                    },
                    Some(reason) = end_rx.recv() => break reason,
                }
            }
        }))
    }

    async fn mount_iso(
        &self,
        target: &Target,
        creds: &Credentials,
        variant: Option<&str>,
        request: MediaRequest,
    ) -> Result<Media, Error> {
        let MediaRequest::Local { image, publisher } = request else {
            return Err(Error::unsupported("mounting from a URL"));
        };
        let name = image.file_name().unwrap().to_string_lossy().into_owned();
        self.enter(
            "mount_iso",
            &format!("{name} variant={}", variant.unwrap_or("-")),
            creds,
        )?;
        let rec = self.rec.clone();
        let host = target.host.clone();
        let id = self.descriptor.id;
        Ok(MediaBackend::spawn(move |backend| async move {
            backend.set_state(MediaState::Connecting);
            let published = publisher.publish(&image, &host)?;
            // What a BMC does with the URL: fetch the image.
            let body = http_get(&published.url)
                .await
                .map_err(|e| Error::new(ErrorKind::Unreachable, e))?;
            backend.count_read(body.len() as u64);
            rec.lock()
                .unwrap()
                .fetched
                .push((published.url.clone(), body));
            backend.set_state(MediaState::Mounted);
            let _ = backend.stop.await;
            rec.lock().unwrap().calls.push(format!("{id}:eject"));
            drop(published);
            Ok(())
        }))
    }

    async fn boot_state(&self, _target: &Target, creds: &Credentials) -> Result<BootState, Error> {
        self.enter("boot_state", "", creds)?;
        Ok(self.rec.lock().unwrap().boot.clone())
    }

    async fn set_boot_once(
        &self,
        _target: &Target,
        creds: &Credentials,
        boot: BootTarget,
    ) -> Result<(), Error> {
        self.enter("set_boot_once", &format!("{boot:?}"), creds)?;
        self.rec.lock().unwrap().boot.pending = Some(boot);
        Ok(())
    }

    async fn indicator(&self, _target: &Target, creds: &Credentials) -> Result<Indicator, Error> {
        self.enter("indicator", "", creds)?;
        Ok(self.rec.lock().unwrap().indicator)
    }

    async fn set_indicator(
        &self,
        _target: &Target,
        creds: &Credentials,
        on: bool,
    ) -> Result<(), Error> {
        self.enter("set_indicator", &on.to_string(), creds)?;
        let mut rec = self.rec.lock().unwrap();
        if !rec.indicator_stuck {
            rec.indicator = if on { Indicator::On } else { Indicator::Off };
        }
        Ok(())
    }

    async fn health(&self, _target: &Target, creds: &Credentials) -> Result<Health, Error> {
        self.enter("health", "", creds)?;
        Ok(Health {
            rollup: Severity::Warning,
            sensors: vec![Sensor {
                name: "Inlet-From-The-Fake".into(),
                kind: SensorKind::Temperature,
                reading: Some(23.5),
                unit: "°C".into(),
                state: Severity::Ok,
            }],
            boot_progress: None,
        })
    }

    async fn event_log(
        &self,
        _target: &Target,
        creds: &Credentials,
        cursor: Option<&str>,
    ) -> Result<LogPage, Error> {
        self.enter("event_log", cursor.unwrap_or("-"), creds)?;
        let entry = |id: &str| LogEntry {
            id: id.to_owned(),
            time: Some("2001-02-03 04:05".into()),
            severity: Severity::Ok,
            message: format!("log line {id}"),
            log: "sel".into(),
        };
        Ok(match cursor {
            None => LogPage {
                entries: vec![entry("first-1"), entry("first-2")],
                bmc_time: Some("2001-02-03 04:06".into()),
                next: Some("page-2".into()),
            },
            Some("page-2") => LogPage {
                entries: vec![entry("second-1")],
                bmc_time: None,
                next: None,
            },
            Some(other) => return Err(Error::new(ErrorKind::Protocol, format!("cursor {other}"))),
        })
    }

    async fn sessions(
        &self,
        _target: &Target,
        creds: &Credentials,
    ) -> Result<Vec<SessionInfo>, Error> {
        self.enter("sessions", "", creds)?;
        Ok(self.rec.lock().unwrap().sessions.clone())
    }

    async fn end_session(
        &self,
        _target: &Target,
        creds: &Credentials,
        id: &str,
    ) -> Result<(), Error> {
        self.enter("end_session", id, creds)?;
        self.rec.lock().unwrap().sessions.retain(|s| s.id != id);
        Ok(())
    }

    async fn bmc_reset_options(
        &self,
        _target: &Target,
        creds: &Credentials,
    ) -> Result<BmcResetOptions, Error> {
        self.enter("bmc_reset_options", "", creds)?;
        Ok(BmcResetOptions {
            kinds: vec![BmcReset::Graceful],
            tasks: TaskCheck::Unknown,
        })
    }

    async fn reset_bmc(
        &self,
        _target: &Target,
        creds: &Credentials,
        kind: BmcReset,
        despite_unknown_tasks: bool,
    ) -> Result<(), Error> {
        self.enter(
            "reset_bmc",
            &format!("{kind:?} {despite_unknown_tasks}"),
            creds,
        )
    }
}

/// A plain HTTP GET over loopback; returns the body of a 200 answer.
async fn http_get(url: &str) -> Result<Vec<u8>, String> {
    let rest = url.strip_prefix("http://").ok_or("not an http URL")?;
    let (authority, path) = rest.split_once('/').ok_or("no path")?;
    if !authority.starts_with("127.0.0.1:") {
        return Err(format!("the test must stay on loopback, got {authority}"));
    }
    let mut stream = tokio::net::TcpStream::connect(authority)
        .await
        .map_err(|e| e.to_string())?;
    let request = format!("GET /{path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    let mut answer = Vec::new();
    stream
        .read_to_end(&mut answer)
        .await
        .map_err(|e| e.to_string())?;
    let split = answer
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("no header end")?;
    let head = String::from_utf8_lossy(&answer[..split]).into_owned();
    if !head.starts_with("HTTP/1.1 200") {
        return Err(head.lines().next().unwrap_or_default().to_owned());
    }
    Ok(answer[split + 4..].to_vec())
}

// --------------------------------------------------------------- the world

fn caps(set: impl FnOnce(&mut Capabilities)) -> Capabilities {
    let mut c = Capabilities::NONE;
    set(&mut c);
    c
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

/// A console with a keyboard and nothing else: no pointer input mixes into
/// the record.
fn keyboard_only() -> Capabilities {
    caps(|c| {
        c.console = true;
        c.keyboard = true;
    })
}

type Ui = Harness<'static, MainUi>;

struct World {
    dir: tempfile::TempDir,
    paths: Paths,
    secrets: Arc<MemoryStore>,
    pins: Arc<PinStore>,
    registry: Registry,
    rec: Shared,
    /// The clock of the login guard; it stands still unless a test moves it.
    clock: Arc<ManualClock>,
    runtime: tokio::runtime::Runtime,
}

impl World {
    /// One driver, id `fake`, that does not recognise anything by probing.
    fn new(capabilities: Capabilities) -> Self {
        let rec = Shared::default();
        let mut registry = Registry::new();
        registry.register(Fake::new("fake", capabilities, &rec));
        Self::with(registry, rec)
    }

    fn with(registry: Registry, rec: Shared) -> Self {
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
            runtime: tokio::runtime::Runtime::new().unwrap(),
            dir,
        }
    }

    /// A saved BMC on loopback whose certificate counts as trusted already,
    /// so that nothing is contacted before the driver is called.
    fn add(&self, name: &str, port: u16, driver: &str, password: &str) -> Bmc {
        let mut bmc = Bmc::new(name, "127.0.0.1", driver, "operator");
        bmc.port = Some(port);
        self.add_bmc(bmc, password)
    }

    fn add_bmc(&self, bmc: Bmc, password: &str) -> Bmc {
        let port = bmc.port.unwrap();
        let file = self.paths.config_file();
        let mut config = Config::load(&file).unwrap();
        config.upsert_without_driver(bmc.clone()).unwrap();
        config.save(&file).unwrap();
        self.secrets.set(&bmc.id, &Secret::new(password)).unwrap();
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

    fn calls(&self) -> Vec<String> {
        self.rec().calls.clone()
    }

    /// How many calls of this method (on any driver) were made.
    fn count(&self, method: &str) -> usize {
        self.rec()
            .calls
            .iter()
            .filter(|c| {
                let call = c.split_once(':').unwrap().1;
                call.split(' ').next() == Some(method)
            })
            .count()
    }

    /// Calls that would be a login on a real BMC: everything but the probe
    /// and the notes the fake makes for itself.
    fn logins(&self) -> usize {
        let notes = ["probe", "eject", "console-dropped"];
        self.rec()
            .calls
            .iter()
            .filter(|c| !notes.contains(&c.split_once(':').unwrap().1))
            .count()
    }

    fn inputs(&self, port: u16) -> Vec<Input> {
        self.rec().inputs.get(&port).cloned().unwrap_or_default()
    }

    fn emit(&self, port: u16, event: Event) {
        self.rec().screens[&port].events.send(event);
    }

    fn end(&self, port: u16, reason: EndReason) {
        self.rec().screens[&port].end.send(reason).unwrap();
    }

    /// A picture whose left half has one colour and whose right half another.
    fn frame(&self, port: u16, width: u32, height: u32, left: [u8; 3], right: [u8; 3]) {
        let mut rgba = Vec::with_capacity((width * height * 4) as usize);
        for _ in 0..height {
            for x in 0..width {
                let c = if x < width / 2 { left } else { right };
                rgba.extend_from_slice(&[c[0], c[1], c[2], 255]);
            }
        }
        self.rec().screens[&port]
            .framebuffer
            .put_frame(width, height, &rgba);
    }

    fn audit(&self) -> Vec<Entry> {
        let read = AuditLog::new(&self.paths.audit_file())
            .read(&Filter::default())
            .unwrap();
        assert_eq!(read.unreadable_lines, Vec::<usize>::new());
        read.entries
    }

    fn audit_of(&self, action: Action) -> Vec<Entry> {
        self.audit()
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
}

fn all_files(root: &Path, out: &mut Vec<(std::path::PathBuf, Vec<u8>)>) {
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

/// Frames with real time in between: the work runs on other threads.
fn pump(h: &mut Ui, frames: usize) {
    for _ in 0..frames {
        h.step();
        std::thread::sleep(Duration::from_millis(8));
    }
}

/// Steps until `done` holds; fails after ten seconds.
fn until(h: &mut Ui, what: &str, done: impl Fn(&Ui) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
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

/// Connects the only BMC and waits until the fake has the console.
fn open_console(h: &mut Ui, w: &World, port: u16) {
    menu(h, "Open console window");
    until(h, "the fake has a console", |_| {
        w.rec().screens.contains_key(&port)
    });
}

/// Connects, shows a picture and gives the picture the keyboard.
fn console_with_focus(h: &mut Ui, w: &World, port: u16) {
    open_console(h, w, port);
    w.frame(port, 64, 48, [200, 40, 10], [10, 40, 200]);
    see(h, "Console picture");
    h.get_by_label("Console picture").click();
    pump(h, 4);
    assert!(h.get_by_label("Console picture").is_focused());
}

fn key(usage: u8, down: bool) -> Input {
    Input::Key { usage, down }
}

/// Disconnects and waits for the goodbye to reach the fake.
fn disconnect(h: &mut Ui, w: &World, port: u16) {
    press(h, "Disconnect");
    until(h, "the fake got Leave", |_| {
        w.inputs(port).last() == Some(&Input::Leave)
    });
}

// ------------------------------------------------------------------ console

#[test]
fn typing_a_sends_exactly_press_and_release_of_usage_4() {
    let w = World::new(keyboard_only());
    w.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = w.ui();
    console_with_focus(&mut h, &w, PORT);
    assert_eq!(w.inputs(PORT), vec![]);

    h.key_down(Key::A);
    pump(&mut h, 3);
    assert_eq!(w.inputs(PORT), vec![key(0x04, true)]);
    h.key_up(Key::A);
    until(&mut h, "both key events arrived", |_| {
        w.inputs(PORT).len() >= 2
    });
    settle(&mut h);
    assert_eq!(w.inputs(PORT), vec![key(0x04, true), key(0x04, false)]);

    // One login, with the variant the probe gave (none: the fake does not
    // recognise by probing).
    assert_eq!(w.calls(), vec!["fake:probe", "fake:open_console variant=-"]);
}

#[test]
fn physical_key_wins_and_modifiers_are_their_own_usages() {
    let w = World::new(keyboard_only());
    w.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = w.ui();
    console_with_focus(&mut h, &w, PORT);

    // A French keyboard: the key in the position of Q produces "a".
    for pressed in [true, false] {
        h.event(egui::Event::Key {
            key: Key::A,
            physical_key: Some(Key::Q),
            pressed,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        });
        pump(&mut h, 2);
    }
    // A held key repeats on this machine; the host gets one press and
    // repeats by itself.
    for pressed in [true, true, true, false] {
        h.event(egui::Event::Key {
            key: Key::B,
            physical_key: None,
            pressed,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        });
        pump(&mut h, 2);
    }
    // Shift held while Num1 goes down and up.
    h.event(egui::Event::ModifiersChanged(egui::Modifiers::SHIFT));
    for pressed in [true, false] {
        h.event(egui::Event::Key {
            key: Key::Num1,
            physical_key: None,
            pressed,
            repeat: false,
            modifiers: egui::Modifiers::SHIFT,
        });
    }
    pump(&mut h, 2);
    h.event(egui::Event::ModifiersChanged(egui::Modifiers::NONE));
    until(&mut h, "shift released", |_| {
        w.inputs(PORT).last() == Some(&key(0xE1, false))
    });
    settle(&mut h);
    assert_eq!(
        w.inputs(PORT),
        vec![
            key(0x14, true),
            key(0x14, false),
            key(0x05, true),
            key(0x05, false),
            key(0xE1, true),
            key(0x1E, true),
            key(0x1E, false),
            key(0xE1, false),
        ]
    );
}

#[test]
fn losing_focus_releases_everything_and_closing_says_goodbye() {
    let w = World::new(keyboard_only());
    w.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = w.ui();
    console_with_focus(&mut h, &w, PORT);

    // A key is held when the window loses the keyboard.
    h.key_down(Key::A);
    pump(&mut h, 3);
    h.input_mut().focused = false;
    until(&mut h, "release after focus loss", |_| {
        w.inputs(PORT).len() >= 2
    });
    settle(&mut h);
    assert_eq!(w.inputs(PORT), vec![key(0x04, true), Input::ReleaseAll]);

    // Keys pressed while the window is not focused go nowhere.
    h.key_down(Key::B);
    h.key_up(Key::B);
    settle(&mut h);
    assert_eq!(w.inputs(PORT).len(), 2);

    disconnect(&mut h, &w, PORT);
    settle(&mut h);
    let inputs = w.inputs(PORT);
    assert_eq!(
        inputs[2..],
        [Input::ReleaseAll, Input::Leave],
        "closing releases, then leaves: {inputs:?}"
    );
    assert_eq!(w.count("console-dropped"), 0);
    assert!(
        !shows(&h, "Console · rack-1"),
        "the session is gone from Active"
    );
    until(&mut h, "nothing open any more", |h| !shows(h, "Active"));

    let leave = w.audit_of(Action::Leave);
    assert_eq!(leave.len(), 1);
    assert!(leave[0].is_ok());
    assert_eq!(w.audit_of(Action::Connect).len(), 1);
}

#[test]
fn read_only_session_sends_no_input_at_all() {
    let w = World::new(everything());
    w.rec().opening = vec![Event::Phase(Phase::Live), Event::Access(Access::ReadOnly)];
    w.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = w.ui();
    open_console(&mut h, &w, PORT);
    w.frame(PORT, 64, 48, [200, 40, 10], [10, 40, 200]);
    see(&mut h, "Console picture");
    see(&mut h, "Read-only: you see the picture");

    // Everything a user can do to the picture.
    let rect = h.get_by_label("Console picture").rect();
    h.get_by_label("Console picture").click();
    pump(&mut h, 3);
    h.key_down(Key::A);
    h.key_up(Key::A);
    pump(&mut h, 3);
    h.hover_at(rect.center() + egui::vec2(10.0, 10.0));
    pump(&mut h, 2);
    h.drag_at(rect.center());
    pump(&mut h, 2);
    h.drop_at(rect.center());
    pump(&mut h, 2);
    h.event(egui::Event::Paste("some text".into()));
    pump(&mut h, 3);
    h.input_mut().focused = false;
    pump(&mut h, 3);
    h.input_mut().focused = true;
    settle(&mut h);
    assert!(!shows(&h, "Type it"), "a paste must not even be offered");
    assert_eq!(w.inputs(PORT), vec![]);

    // The one thing that is allowed: asking for more.
    press(&mut h, "Request full access");
    until(&mut h, "the request arrived", |_| {
        !w.inputs(PORT).is_empty()
    });

    disconnect(&mut h, &w, PORT);
    settle(&mut h);
    // No key, no pointer, and no release either: nothing was ours to release.
    assert_eq!(w.inputs(PORT), vec![Input::RequestFullAccess, Input::Leave]);
}

#[test]
fn full_access_after_read_only_lets_input_through_again() {
    let w = World::new(keyboard_only());
    w.rec().opening = vec![Event::Access(Access::ReadOnly)];
    w.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = w.ui();
    console_with_focus(&mut h, &w, PORT);
    h.key_down(Key::A);
    h.key_up(Key::A);
    pump(&mut h, 2);
    settle(&mut h);
    assert_eq!(w.inputs(PORT), vec![]);
    assert!(has_button(&h, "Request full access"));

    w.emit(PORT, Event::Access(Access::Full));
    see(&mut h, "Full access");
    assert!(!has_button(&h, "Request full access"));
    assert!(!shows(&h, "Read-only: you see the picture"));
    h.key_down(Key::A);
    h.key_up(Key::A);
    until(&mut h, "keys arrive", |_| w.inputs(PORT).len() >= 2);
    assert_eq!(w.inputs(PORT), vec![key(0x04, true), key(0x04, false)]);
}

#[test]
fn view_only_entry_sends_no_input() {
    let w = World::new(everything());
    let mut bmc = Bmc::new("rack-1", "127.0.0.1", "fake", "operator");
    bmc.port = Some(PORT);
    bmc.view_only = true;
    w.add_bmc(bmc, PASSWORD);
    let mut h = w.ui();
    open_console(&mut h, &w, PORT);
    w.frame(PORT, 64, 48, [200, 40, 10], [10, 40, 200]);
    see(&mut h, "Console picture");
    see(&mut h, "View only");
    let rect = h.get_by_label("Console picture").rect();
    h.get_by_label("Console picture").click();
    pump(&mut h, 3);
    h.key_down(Key::A);
    h.key_up(Key::A);
    h.hover_at(rect.center() + egui::vec2(5.0, 5.0));
    h.event(egui::Event::Paste("text".into()));
    settle(&mut h);
    assert!(!has_button(&h, "Request full access"));
    disconnect(&mut h, &w, PORT);
    assert_eq!(w.inputs(PORT), vec![Input::Leave]);
}

#[test]
fn mouse_is_scaled_to_the_picture_of_the_host() {
    let w = World::new(everything());
    w.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = w.ui();
    open_console(&mut h, &w, PORT);
    w.frame(PORT, 100, 50, [200, 40, 10], [10, 40, 200]);
    see(&mut h, "Console picture");
    let rect = h.get_by_label("Console picture").rect();
    // The middle of host pixel (x, y), in window coordinates.
    let at = |x: f32, y: f32| {
        egui::pos2(
            rect.left() + rect.width() * (x + 0.5) / 100.0,
            rect.top() + rect.height() * (y + 0.5) / 50.0,
        )
    };
    let pointer = |x, y, buttons, wheel| Input::Pointer {
        x,
        y,
        buttons,
        wheel,
    };
    // The click that gives the picture the keyboard lands on pixel (50, 25).
    // The first click gives the picture keyboard and mouse; the host only
    // learns where the pointer is.
    h.get_by_label("Console picture").click();
    until(&mut h, "the pointer arrived", |_| {
        !w.inputs(PORT).is_empty()
    });
    settle(&mut h);
    assert_eq!(w.inputs(PORT), vec![pointer(50, 25, 0, 0)]);
    // Press and release within one frame, as a tap on a touchpad does:
    // the host still gets both.
    h.get_by_label("Console picture").click();
    until(&mut h, "the click arrived", |_| w.inputs(PORT).len() >= 3);
    settle(&mut h);
    let start = w.inputs(PORT);
    assert_eq!(start[1..], [pointer(50, 25, 1, 0), pointer(50, 25, 0, 0)]);
    let mut seen = start.len();
    let mut next = |h: &mut Ui, what: &str| -> Vec<Input> {
        until(h, what, |_| w.inputs(PORT).len() > seen);
        pump(h, 4);
        let all = w.inputs(PORT);
        let new = all[seen..].to_vec();
        seen = all.len();
        new
    };

    h.hover_at(at(10.0, 40.0));
    assert_eq!(next(&mut h, "move"), vec![pointer(10, 40, 0, 0)]);

    // Left button down and up at another place.
    h.hover_at(at(99.0, 0.0));
    assert_eq!(
        next(&mut h, "move to the corner"),
        vec![pointer(99, 0, 0, 0)]
    );
    h.drag_at(at(99.0, 0.0));
    assert_eq!(next(&mut h, "left down"), vec![pointer(99, 0, 1, 0)]);
    h.event(egui::Event::PointerButton {
        pos: at(99.0, 0.0),
        button: egui::PointerButton::Primary,
        pressed: false,
        modifiers: egui::Modifiers::NONE,
    });
    assert_eq!(next(&mut h, "left up"), vec![pointer(99, 0, 0, 0)]);

    // Right button is its own bit.
    for (pressed, buttons) in [(true, 2), (false, 0)] {
        h.event(egui::Event::PointerButton {
            pos: at(99.0, 0.0),
            button: egui::PointerButton::Secondary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        });
        assert_eq!(
            next(&mut h, "right button"),
            vec![pointer(99, 0, buttons, 0)]
        );
    }

    // The wheel, away from the user and back.
    for (delta, wheel) in [(1.0, 1), (-1.0, -1)] {
        h.event(egui::Event::MouseWheel {
            unit: egui::MouseWheelUnit::Line,
            delta: egui::vec2(0.0, delta),
            phase: egui::TouchPhase::Move,
            source: egui::MouseWheelSource::Wheel,
            modifiers: egui::Modifiers::NONE,
        });
        assert_eq!(next(&mut h, "wheel"), vec![pointer(99, 0, 0, wheel)]);
    }
}

#[test]
fn picture_shows_the_frame_of_the_driver_and_uploads_only_changes() {
    let w = World::new(keyboard_only());
    w.rec().opening = vec![Event::Phase(Phase::WaitingForVideo)];
    let bmc = w.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = w.ui();
    open_console(&mut h, &w, PORT);

    // No picture yet: the phase is shown, nothing was uploaded.
    see(&mut h, "Waiting for the picture…");
    let facts = h.state().console_facts(&bmc.id).unwrap();
    assert_eq!(
        (facts.uploads, facts.texture, facts.first_frame),
        (0, None, None)
    );
    assert!(!shows(&h, "First picture after"));

    w.frame(PORT, 64, 48, [200, 40, 10], [10, 40, 200]);
    w.emit(PORT, Event::Phase(Phase::Live));
    see(&mut h, "Console picture");
    see(&mut h, "Live");
    let facts = h.state().console_facts(&bmc.id).unwrap();
    assert_eq!(facts.texture, Some([64, 48]));
    assert_eq!(facts.uploads, 1);
    assert!(facts.first_frame.is_some());
    assert!(shows(&h, "First picture after"));
    assert!(shows(&h, "64×48"));

    // Fit: as large as it goes, never distorted.
    let rect = facts.picture.unwrap();
    assert!(rect.width() > 64.0 * 4.0, "{rect:?}");
    assert!(
        (rect.width() / rect.height() - 64.0 / 48.0).abs() < 0.01,
        "{rect:?}"
    );

    // What is on the screen is what the driver put in the framebuffer.
    let pixel = |h: &mut Ui, rect: egui::Rect, fx: f32, fy: f32| -> [u8; 3] {
        let image = h.render().expect("headless rendering");
        let scale = image.width() as f32 / 1500.0;
        let x = (rect.left() + rect.width() * fx) * scale;
        let y = (rect.top() + rect.height() * fy) * scale;
        let p = image.get_pixel(x as u32, y as u32).0;
        [p[0], p[1], p[2]]
    };
    let near = |a: [u8; 3], b: [u8; 3]| a.iter().zip(b).all(|(a, b)| a.abs_diff(b) <= 3);
    let left = pixel(&mut h, rect, 0.25, 0.5);
    let right = pixel(&mut h, rect, 0.75, 0.5);
    assert!(near(left, [200, 40, 10]), "left half is {left:?}");
    assert!(near(right, [10, 40, 200]), "right half is {right:?}");

    // Many frames of the window, no new picture: no new upload.
    settle(&mut h);
    assert_eq!(h.state().console_facts(&bmc.id).unwrap().uploads, 1);

    // A new picture is uploaded once and shown.
    w.frame(PORT, 64, 48, [0, 250, 0], [250, 250, 0]);
    until(&mut h, "second upload", |h| {
        h.state().console_facts(&bmc.id).unwrap().uploads >= 2
    });
    settle(&mut h);
    assert_eq!(h.state().console_facts(&bmc.id).unwrap().uploads, 2);
    let left = pixel(&mut h, rect, 0.25, 0.5);
    assert!(near(left, [0, 250, 0]), "left half is now {left:?}");

    // A picture of another size replaces the texture.
    w.frame(PORT, 80, 20, [9, 9, 9], [90, 90, 90]);
    until(&mut h, "new size", |h| {
        h.state().console_facts(&bmc.id).unwrap().texture == Some([80, 20])
    });
    let rect = h.state().console_facts(&bmc.id).unwrap().picture.unwrap();
    assert!(
        (rect.width() / rect.height() - 4.0).abs() < 0.02,
        "{rect:?}"
    );

    // 1:1: one pixel of the host is one point here.
    h.get_by_label("1:1").click();
    pump(&mut h, 4);
    let rect = h.state().console_facts(&bmc.id).unwrap().picture.unwrap();
    assert_eq!((rect.width(), rect.height()), (80.0, 20.0));
}

#[test]
fn connecting_shows_progress_and_a_window_closed_early_still_leaves() {
    let w = World::new(keyboard_only());
    w.rec().hold_open = true;
    w.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = w.ui();
    menu(&mut h, "Open console window");
    until(&mut h, "the driver was called", |_| {
        w.count("open_console") == 1
    });
    // The login hangs; the window keeps drawing and says what it is doing.
    see(&mut h, "Connecting…");
    assert!(
        has_button(&h, "Console · rack-1"),
        "listed under Active while connecting"
    );

    // The user gives up before the driver returns.
    press(&mut h, "Disconnect");
    settle(&mut h);
    w.rec().hold_open = false;
    // The console that arrives for a window that is gone is left properly.
    until(&mut h, "the late console got Leave", |_| {
        w.inputs(PORT) == vec![Input::Leave]
    });
    settle(&mut h);
    assert_eq!(w.count("console-dropped"), 0);
    assert_eq!(w.count("open_console"), 1);
}

#[test]
fn share_requests_are_answered_through_the_driver() {
    let w = World::new(keyboard_only());
    w.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = w.ui();
    open_console(&mut h, &w, PORT);
    let ask = |request, user: &str| Event::ShareRequest {
        request,
        user: user.into(),
        address: "192.0.2.77".into(),
    };

    w.emit(PORT, ask(7, "alice"));
    see(&mut h, "alice (192.0.2.77) asks to join this console.");
    settle(&mut h);
    assert_eq!(
        w.inputs(PORT),
        vec![],
        "no answer before the user gives one"
    );
    press(&mut h, "Allow read-only");
    until(&mut h, "answer", |_| !w.inputs(PORT).is_empty());
    assert!(!shows(&h, "alice"));

    w.emit(PORT, ask(8, "carol"));
    see(&mut h, "carol");
    press(&mut h, "Allow full access");
    w.emit(PORT, ask(9, "dave"));
    see(&mut h, "dave");
    press(&mut h, "Deny");
    until(&mut h, "three answers", |_| w.inputs(PORT).len() >= 3);

    // A request that went away by itself is no longer offered.
    w.emit(PORT, ask(10, "erin"));
    see(&mut h, "erin");
    w.emit(PORT, Event::ShareRequestGone { request: 10 });
    until(&mut h, "request gone", |h| !shows(h, "erin"));
    settle(&mut h);

    let answer = |request, answer| Input::AnswerShare { request, answer };
    assert_eq!(
        w.inputs(PORT),
        vec![
            answer(7, ShareAnswer::ReadOnly),
            answer(8, ShareAnswer::FullAccess),
            answer(9, ShareAnswer::Deny),
        ]
    );
}

#[test]
fn every_end_reason_is_shown_with_what_to_do_and_reconnect_logs_in_once() {
    let reasons = [
        EndReason::ClosedByBmc,
        EndReason::TakenOver,
        EndReason::Denied,
        EndReason::Failed(Error::new(
            ErrorKind::Disconnected,
            "made-up: socket closed",
        )),
    ];
    for reason in reasons {
        let w = World::new(keyboard_only());
        w.add("rack-1", PORT, "fake", PASSWORD);
        let mut h = w.ui();
        console_with_focus(&mut h, &w, PORT);
        w.end(PORT, reason.clone());
        see(&mut h, &i18n::end_reason(&reason));
        see(&mut h, &i18n::end_what_now(&reason));
        if let EndReason::Failed(e) = &reason {
            assert!(shows(&h, &i18n::error_title(e.kind)));
            assert!(shows(&h, "made-up: socket closed"));
            assert!(shows(&h, &i18n::what_now(e.kind)));
        }
        // Keys after the end go nowhere.
        h.key_down(Key::A);
        h.key_up(Key::A);
        settle(&mut h);
        assert_eq!(w.inputs(PORT), vec![], "{reason:?}");
        assert_eq!(w.count("open_console"), 1, "no reconnect by itself");

        w.rec().screens.clear();
        press(&mut h, "Reconnect");
        until(&mut h, "a second console", |_| {
            w.rec().screens.contains_key(&PORT)
        });
        settle(&mut h);
        assert_eq!(w.count("open_console"), 2, "{reason:?}");
        assert!(!shows(&h, &i18n::end_reason(&reason)));
    }
}

#[test]
fn send_keys_menu_sends_the_combination_this_machine_would_swallow() {
    let w = World::new(keyboard_only());
    w.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = w.ui();
    console_with_focus(&mut h, &w, PORT);
    press(&mut h, "Send keys");
    press(&mut h, "Ctrl+Alt+Del");
    until(&mut h, "six key events", |_| {
        w.inputs(PORT)
            .iter()
            .filter(|i| matches!(i, Input::Key { .. }))
            .count()
            >= 6
    });
    settle(&mut h);
    let keys: Vec<Input> = w
        .inputs(PORT)
        .into_iter()
        .filter(|i| *i != Input::ReleaseAll)
        .collect();
    assert_eq!(
        keys,
        vec![
            key(0xE0, true),
            key(0xE2, true),
            key(0x4C, true),
            key(0x4C, false),
            key(0xE2, false),
            key(0xE0, false),
        ]
    );
}

#[test]
fn two_consoles_at_once_and_keys_go_to_one_only() {
    let w = World::new(keyboard_only());
    w.add("rack-1", PORT, "fake", PASSWORD);
    w.add("rack-2", PORT_2, "fake", PASSWORD);
    let mut h = w.ui();
    for index in 0..2 {
        let button = h
            .query_all_by_role_and_label(Role::Button, "…")
            .nth(index)
            .unwrap();
        button.click_accesskit();
        pump(&mut h, 4);
        h.get_by_role_and_label(Role::Button, "Open console window")
            .click_accesskit();
        pump(&mut h, 4);
    }
    until(&mut h, "two consoles", |_| w.rec().screens.len() == 2);
    assert_eq!(w.count("open_console"), 2);
    // Both are listed under Active, each with its own window.
    assert!(has_button(&h, "Console · rack-1"));
    assert!(has_button(&h, "Console · rack-2"));
    w.frame(PORT, 64, 48, [200, 40, 10], [10, 40, 200]);
    w.frame(PORT_2, 64, 48, [1, 2, 3], [4, 5, 6]);
    until(&mut h, "two pictures", |h| {
        h.query_all_by_label("Console picture").count() == 2
    });

    // The menus were chosen from without a pointer and stayed open; they
    // lie over the consoles in the test's one surface.
    for _ in 0..2 {
        h.key_press(Key::Escape);
        pump(&mut h, 4);
    }
    assert!(!has_button(&h, "Connect"), "a menu is still open");
    assert!(w.inputs(PORT).is_empty() && w.inputs(PORT_2).is_empty());

    let picture = h.query_all_by_label("Console picture").next().unwrap();
    picture.click();
    pump(&mut h, 4);
    h.key_down(Key::A);
    h.key_up(Key::A);
    until(&mut h, "keys arrive", |_| {
        w.inputs(PORT).len() + w.inputs(PORT_2).len() >= 2
    });
    settle(&mut h);
    let (a, b) = (w.inputs(PORT), w.inputs(PORT_2));
    let typed = vec![key(0x04, true), key(0x04, false)];
    assert!(
        (a == typed && b.is_empty()) || (b == typed && a.is_empty()),
        "one console gets the keys, the other nothing: {a:?} / {b:?}"
    );

    // Quitting leaves both.
    h.state_mut().shutdown();
    assert_eq!(w.inputs(PORT).last(), Some(&Input::Leave));
    assert_eq!(w.inputs(PORT_2).last(), Some(&Input::Leave));
    assert_eq!(w.count("console-dropped"), 0);
    assert_eq!(w.audit_of(Action::Leave).len(), 2);
}

// -------------------------------------------------------------------- paste

#[test]
fn paste_with_a_line_end_waits_for_confirmation_then_types_exactly_that() {
    let w = World::new(keyboard_only());
    w.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = w.ui();
    console_with_focus(&mut h, &w, PORT);

    h.event(egui::Event::Paste("Ab\n".into()));
    see(&mut h, "Type 3 characters into the machine?");
    assert!(shows(&h, "every line end presses Enter"));
    assert!(shows(&h, "Typed as on a US keyboard"));
    settle(&mut h);
    assert_eq!(
        w.inputs(PORT),
        vec![],
        "nothing is typed before the user agrees"
    );

    press(&mut h, "Type it");
    see(&mut h, "Typed 3 of 3 characters.");
    settle(&mut h);
    assert_eq!(
        w.inputs(PORT),
        vec![
            Input::ReleaseAll,
            key(0xE1, true),
            key(0x04, true),
            key(0x04, false),
            key(0xE1, false),
            key(0x05, true),
            key(0x05, false),
            key(0x28, true),
            key(0x28, false),
        ]
    );
    let audit = w.audit_of(Action::Paste);
    assert_eq!(audit.len(), 1);
    assert!(audit[0].is_ok());
    assert_eq!(
        audit[0].params.get("length").and_then(|v| v.as_u64()),
        Some(3)
    );
    assert_eq!(audit[0].params.len(), 1, "the length and nothing else");
}

#[test]
fn short_paste_is_typed_at_once_and_its_text_is_never_written_down() {
    let w = World::new(keyboard_only());
    crate::program_log();
    w.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = w.ui();
    console_with_focus(&mut h, &w, PORT);

    h.event(egui::Event::Paste("zq7mark".into()));
    see(&mut h, "Typed 7 of 7 characters.");
    settle(&mut h);
    let mut expected = vec![Input::ReleaseAll];
    for usage in [0x1D, 0x14, 0x24, 0x10, 0x04, 0x15, 0x0E] {
        expected.push(key(usage, true));
        expected.push(key(usage, false));
    }
    assert_eq!(w.inputs(PORT), expected);

    let audit = w.audit_of(Action::Paste);
    assert_eq!(audit.len(), 1);
    assert_eq!(
        audit[0].params.get("length").and_then(|v| v.as_u64()),
        Some(7)
    );
    w.assert_not_on_disk("zq7mark");
    w.assert_not_on_disk(PASSWORD);
}

#[test]
fn paste_button_takes_the_clipboard_text_without_focus_on_the_picture() {
    let w = World::new(keyboard_only());
    w.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = w.ui();
    open_console(&mut h, &w, PORT);
    w.frame(PORT, 64, 48, [200, 40, 10], [10, 40, 200]);
    see(&mut h, "Console picture");

    // A clipboard text that arrives unasked while the picture has no focus
    // is not for the host.
    h.event(egui::Event::Paste("no".into()));
    settle(&mut h);
    assert_eq!(w.inputs(PORT), vec![]);

    press(&mut h, "Paste as keystrokes");
    // What the window system answers to the paste request.
    h.event(egui::Event::Paste("ok".into()));
    see(&mut h, "Typed 2 of 2 characters.");
    assert_eq!(
        w.inputs(PORT),
        vec![
            Input::ReleaseAll,
            key(0x12, true),
            key(0x12, false),
            key(0x0E, true),
            key(0x0E, false),
        ]
    );
}

#[test]
fn untypable_characters_are_reported_and_nothing_is_typed() {
    let w = World::new(keyboard_only());
    w.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = w.ui();
    console_with_focus(&mut h, &w, PORT);
    let before = w.inputs(PORT);

    // All or nothing: a text with holes in it is not what was meant.
    h.event(egui::Event::Paste("aé€b".into()));
    see(
        &mut h,
        "Nothing was typed: 2 character(s) cannot be typed on the US layout: é €",
    );
    settle(&mut h);
    assert!(!shows(&h, "into the machine?"), "nothing is offered");
    assert!(!has_button(&h, "Type it"));
    assert_eq!(w.inputs(PORT), before, "not one event went to the machine");
    assert_eq!(w.audit_of(Action::Paste).len(), 0);
}

#[test]
fn a_running_paste_can_be_stopped() {
    let w = World::new(keyboard_only());
    w.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = w.ui();
    console_with_focus(&mut h, &w, PORT);

    let text = "abcdefghij".repeat(40);
    h.event(egui::Event::Paste(text));
    see(&mut h, "Type 400 characters into the machine?");
    press(&mut h, "Type it");
    see(&mut h, "Typing…");
    press(&mut h, "Stop typing");
    see(&mut h, "Stopped: typed");
    settle(&mut h);

    let inputs = w.inputs(PORT);
    let typed = (inputs.len() - 1) / 2;
    assert_eq!(inputs[0], Input::ReleaseAll);
    assert_eq!(inputs.len(), 1 + 2 * typed, "whole key presses only");
    assert!(typed > 0 && typed < 400, "typed {typed}");
    // Every key that went down came up again.
    for pair in inputs[1..].chunks(2) {
        let (
            Input::Key {
                usage: a,
                down: true,
            },
            Input::Key {
                usage: b,
                down: false,
            },
        ) = (&pair[0], &pair[1])
        else {
            panic!("{pair:?}");
        };
        assert_eq!(a, b);
    }
    assert!(shows(
        &h,
        &format!("Stopped: typed {typed} of 400 characters.")
    ));
    let audit = w.audit_of(Action::Paste);
    assert_eq!(
        audit[0].params.get("length").and_then(|v| v.as_u64()),
        Some(typed as u64)
    );
}

// ------------------------------------------------------------ login and errors

#[test]
fn wrong_password_is_tried_exactly_once() {
    let w = World::new(everything());
    crate::program_log();
    w.add("rack-1", PORT, "fake", WRONG);
    let mut h = w.ui();

    menu(&mut h, "Open console window");
    see(&mut h, "rack-1: this did not work");
    assert!(shows(&h, "Wrong user name or password."));
    assert!(shows(&h, &i18n::what_now(ErrorKind::AuthFailed)));
    assert!(shows(
        &h,
        "No further login is tried with these credentials"
    ));
    settle(&mut h);
    assert_eq!(w.logins(), 1);
    assert!(
        !shows(&h, "Console · rack-1"),
        "no console window stays behind"
    );
    press(&mut h, "Close");

    // Again at once: the BMC is left alone for a while.
    menu(&mut h, "Open console window");
    see(&mut h, "Nothing was sent to the BMC.");
    assert!(shows(&h, "Logins with these credentials are stopped"));
    press(&mut h, "Close");
    // Much later, and through other functions: still nothing reaches the
    // BMC, because nobody corrected the credentials.
    w.clock.advance(Duration::from_secs(3600));
    menu(&mut h, "Open console window");
    see(&mut h, "Nothing was sent to the BMC.");
    assert!(shows(&h, "Logins with these credentials are stopped"));
    press(&mut h, "Close");
    menu(&mut h, "Manage…");
    see(&mut h, "Nothing was sent to the BMC.");
    press(&mut h, "Close");
    settle(&mut h);
    assert_eq!(w.logins(), 1, "{:?}", w.calls());
    assert_eq!(w.rec().wrong_passwords, 1);
    assert_eq!(w.calls(), vec!["fake:probe", "fake:open_console variant=-"]);

    // The failure is in the audit log, the password is nowhere.
    // The failure and the refused attempts are in the audit log, the
    // password is nowhere.
    let connect = w.audit_of(Action::Connect);
    assert_eq!(connect.len(), 3);
    assert_eq!(connect[0].outcome, "auth-failed");
    assert!(connect.iter().all(|e| !e.is_ok()));
    w.assert_not_on_disk(WRONG);
    assert_eq!(
        h.query_all_by_label_contains(WRONG).count(),
        0,
        "the password is on screen"
    );
}

#[test]
fn after_the_user_says_so_exactly_one_new_attempt_is_made() {
    let w = World::new(keyboard_only());
    let bmc = w.add("rack-1", PORT, "fake", WRONG);
    let mut h = w.ui();
    menu(&mut h, "Open console window");
    see(&mut h, "rack-1: this did not work");
    assert_eq!(w.logins(), 1);

    // The user corrects the password (here: behind the window's back) and
    // allows one new attempt.
    w.secrets.set(&bmc.id, &Secret::new(PASSWORD)).unwrap();
    press(&mut h, &tr("problem.rearm"));
    settle(&mut h);
    assert_eq!(w.logins(), 1, "allowing an attempt is not an attempt");
    if has_button(&h, "Close") {
        press(&mut h, "Close");
    }
    // The BMC that refused is still left alone for its waiting time.
    menu(&mut h, "Open console window");
    see(&mut h, "This BMC refused a login recently.");
    press(&mut h, "Close");
    settle(&mut h);
    assert_eq!(w.logins(), 1);

    w.clock.advance(Duration::from_secs(61));
    open_console(&mut h, &w, PORT);
    settle(&mut h);
    assert_eq!(w.logins(), 2);
    assert_eq!(w.rec().wrong_passwords, 1);
}

#[test]
fn every_kind_of_error_is_shown_with_what_to_do_and_never_retried() {
    for kind in ErrorKind::ALL {
        // A certificate error makes the application look at the certificate
        // itself, over the network: covered in `ui.rs` with a local server.
        if kind == ErrorKind::Certificate {
            continue;
        }
        let w = World::new(keyboard_only());
        w.rec().fail.insert("open_console", kind);
        w.add("rack-1", PORT, "fake", PASSWORD);
        let mut h = w.ui();
        menu(&mut h, "Open console window");
        see(&mut h, "rack-1: this did not work");
        assert!(shows(&h, &i18n::error_title(kind)), "{kind:?}: title");
        assert!(shows(&h, &i18n::what_now(kind)), "{kind:?}: what now");
        assert!(
            shows(&h, "made-up detail from the fake"),
            "{kind:?}: detail"
        );
        settle(&mut h);
        assert_eq!(w.count("open_console"), 1, "{kind:?}");
        assert_eq!(w.logins(), 1, "{kind:?}");
        let connect = w.audit_of(Action::Connect);
        assert_eq!(connect.len(), 1, "{kind:?}");
        assert!(!connect[0].is_ok(), "{kind:?}");

        // Only the two login failures stop further logins.
        press(&mut h, "Close");
        menu(&mut h, "Open console window");
        if kind.is_auth_failure() {
            see(&mut h, "Nothing was sent to the BMC.");
            settle(&mut h);
            assert_eq!(w.logins(), 1, "{kind:?}");
        } else {
            until(&mut h, "a second attempt by hand", |_| w.logins() == 2);
        }
    }
}

#[test]
fn detected_driver_is_saved_and_its_variant_reaches_the_driver() {
    let rec = Shared::default();
    let mut registry = Registry::new();
    registry.register(Fake::new("fake", keyboard_only(), &rec));
    registry.register(Fake::probing("fake2", keyboard_only(), "v2", &rec));
    let w = World::with(registry, rec);
    // Saved as the wrong type.
    let bmc = w.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = w.ui();

    open_console(&mut h, &w, PORT);
    see(&mut h, "rack-1 is a Fake Two BMC.");
    assert_eq!(
        w.calls(),
        vec!["fake:probe", "fake2:probe", "fake2:open_console variant=v2"]
    );
    let saved = Config::load(&w.paths.config_file()).unwrap();
    assert_eq!(saved.get(&bmc.id).unwrap().driver, "fake2");
    assert_eq!(h.state().config().get(&bmc.id).unwrap().driver, "fake2");

    // The second connection does not probe again.
    disconnect(&mut h, &w, PORT);
    w.rec().screens.clear();
    open_console(&mut h, &w, PORT);
    assert_eq!(w.count("probe"), 2);
    assert_eq!(w.count("open_console"), 2);
    assert_eq!(w.calls().last().unwrap(), "fake2:open_console variant=v2");
}

#[test]
fn entry_without_a_type_finds_it_by_connecting_or_says_it_cannot() {
    // Recognised.
    let rec = Shared::default();
    let mut registry = Registry::new();
    registry.register(Fake::new("fake", keyboard_only(), &rec));
    registry.register(Fake::probing("fake2", keyboard_only(), "v1", &rec));
    let w = World::with(registry, rec);
    let bmc = w.add("rack-1", PORT, "", PASSWORD);
    let mut h = w.ui();
    open_console(&mut h, &w, PORT);
    assert_eq!(w.calls().last().unwrap(), "fake2:open_console variant=v1");
    let saved = Config::load(&w.paths.config_file()).unwrap();
    assert_eq!(saved.get(&bmc.id).unwrap().driver, "fake2");

    // Recognised by nobody: no login is made on a guess.
    let w = World::new(everything());
    w.add("rack-1", PORT, "", PASSWORD);
    let mut h = w.ui();
    menu(&mut h, "Open console window");
    see(&mut h, "rack-1: this did not work");
    assert!(shows(&h, &i18n::error_title(ErrorKind::Unsupported)));
    settle(&mut h);
    assert_eq!(w.calls(), vec!["fake:probe"]);
    assert_eq!(w.logins(), 0);
}

// ------------------------------------------------------------- capabilities

#[test]
fn a_function_the_driver_lacks_has_no_control() {
    // Nothing at all.
    let w = World::new(Capabilities::NONE);
    w.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = w.ui();
    press(&mut h, "…");
    assert!(has_button(&h, "Edit"), "the menu is open");
    for absent in ["Connect", "Open console window", "Mount ISO…", "Manage…"] {
        assert!(!has_button(&h, absent), "{absent}");
    }

    // Power only.
    let w = World::new(caps(|c| c.power_control = true));
    w.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = w.ui();
    press(&mut h, "…");
    for absent in ["Connect", "Open console window", "Mount ISO…"] {
        assert!(!has_button(&h, absent), "{absent}");
    }
    press(&mut h, "Manage…");
    see(&mut h, "Manage rack-1");
    settle(&mut h);
    for absent in [
        "Boot once from…",
        "Switch LED on",
        "Switch LED off",
        "Load event log",
        "Load sessions",
        "Check whether the BMC can be restarted",
    ] {
        assert!(!has_button(&h, absent), "{absent}");
    }
    for absent in ["System", "Health", "Next boot", "Identify LED", "Event log"] {
        assert!(h.query_all_by_label(absent).next().is_none(), "{absent}");
    }
    // Without system information nothing says which actions the machine
    // takes: all are offered. And nothing was read.
    press(&mut h, "Power action…");
    for action in PowerAction::ALL {
        assert!(has_button(&h, &i18n::power_action(action)), "{action:?}");
    }
    assert_eq!(w.logins(), 0);

    // Everything.
    let w = World::new(everything());
    w.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = w.ui();
    press(&mut h, "…");
    for present in ["Connect", "Open console window", "Mount ISO…", "Manage…"] {
        assert!(has_button(&h, present), "{present}");
    }
    press(&mut h, "Manage…");
    see(&mut h, "Model-From-The-Fake");
    until(&mut h, "all parts read", |_| w.count("indicator") == 1);
    for present in [
        "Power action…",
        "Boot once from…",
        "Switch LED on",
        "Switch LED off",
        "Load event log",
        "Load sessions",
        "Check whether the BMC can be restarted",
    ] {
        assert!(has_button(&h, present), "{present}");
    }
    assert!(shows(&h, "Inlet-From-The-Fake"));
    assert!(shows(&h, "23.5 °C"));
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
}

#[test]
fn console_without_keyboard_or_mouse_sends_neither() {
    let w = World::new(caps(|c| c.console = true));
    w.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = w.ui();
    open_console(&mut h, &w, PORT);
    w.frame(PORT, 64, 48, [200, 40, 10], [10, 40, 200]);
    see(&mut h, "Console picture");
    let rect = h.get_by_label("Console picture").rect();
    h.get_by_label("Console picture").click();
    pump(&mut h, 3);
    h.key_down(Key::A);
    h.key_up(Key::A);
    h.hover_at(rect.center() + egui::vec2(9.0, 9.0));
    h.event(egui::Event::Paste("text".into()));
    settle(&mut h);
    let inputs = w.inputs(PORT);
    assert!(
        inputs.iter().all(|i| *i == Input::ReleaseAll),
        "no key and no pointer: {inputs:?}"
    );
    assert!(!shows(&h, "Typed"));
}

// --------------------------------------------------------------- management

fn open_manage(h: &mut Ui, w: &World) {
    menu(h, "Manage…");
    see(h, "Manage rack-1");
    until(h, "first read", |_| w.count("system_info") >= 1);
    pump(h, 4);
}

fn manage_world() -> World {
    World::new(caps(|c| {
        c.system_info = true;
        c.power_control = true;
    }))
}

#[test]
fn power_action_is_sent_only_after_confirmation_and_exactly_once() {
    let w = manage_world();
    let bmc = w.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = w.ui();
    open_manage(&mut h, &w);
    see(&mut h, "On");

    press(&mut h, "Power action…");
    press(&mut h, "Force power off");
    // The dialog names the machine and what happens to it.
    see(&mut h, "Force power off: rack-1");
    assert!(shows(&h, "Power is cut at once."));
    assert!(shows(&h, "127.0.0.1"));
    let confirm = "Confirm: Force power off";
    assert!(
        h.get_by_role_and_label(Role::Button, confirm)
            .accesskit_node()
            .is_disabled(),
        "a destructive action needs the second step first"
    );
    // Clicking the button anyway does nothing.
    h.get_by_role_and_label(Role::Button, confirm).click();
    settle(&mut h);
    assert_eq!(w.count("power"), 0);

    h.get_by_role_and_label(Role::CheckBox, "Yes, do this to rack-1")
        .click();
    settle(&mut h);
    assert_eq!(w.count("power"), 0, "ticking is not confirming");
    assert!(
        !h.get_by_role_and_label(Role::Button, confirm)
            .accesskit_node()
            .is_disabled()
    );

    press(&mut h, confirm);
    // The state is read back from the BMC and shown.
    see(
        &mut h,
        "Force power off: accepted. The BMC now reports power: Off.",
    );
    settle(&mut h);
    assert_eq!(w.count("power"), 1);
    assert_eq!(
        w.calls(),
        vec![
            "fake:probe",
            "fake:system_info",
            "fake:power ForceOff",
            "fake:system_info"
        ]
    );
    assert!(!shows(&h, confirm), "the dialog is gone");

    let audit = w.audit_of(Action::Power);
    assert_eq!(audit.len(), 1);
    assert!(audit[0].is_ok());
    assert_eq!(
        audit[0].params.get("action").and_then(|v| v.as_str()),
        Some("ForceOff")
    );
    let about = audit[0].bmc.as_ref().unwrap();
    assert_eq!(
        (about.id.as_str(), about.name.as_str()),
        (bmc.id.as_str(), "rack-1")
    );
}

#[test]
fn cancelled_power_action_sends_nothing_and_power_on_needs_one_step() {
    let w = manage_world();
    w.rec().power = PowerState::Off;
    w.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = w.ui();
    open_manage(&mut h, &w);

    press(&mut h, "Power action…");
    press(&mut h, "Power cycle");
    h.get_by_role_and_label(Role::CheckBox, "Yes, do this to rack-1")
        .click();
    pump(&mut h, 4);
    press(&mut h, "Cancel");
    settle(&mut h);
    assert!(!shows(&h, "Confirm: Power cycle"));
    assert_eq!(w.count("power"), 0);

    // Switching on harms nothing: one confirmation, no tick box.
    press(&mut h, "Power action…");
    press(&mut h, "Power on");
    see(&mut h, "Power on: rack-1");
    assert!(!shows(&h, "Yes, do this to rack-1"));
    settle(&mut h);
    assert_eq!(w.count("power"), 0);
    press(&mut h, "Confirm: Power on");
    see(&mut h, "Power on: accepted. The BMC now reports power: On.");
    assert_eq!(w.count("power"), 1);
    assert_eq!(
        w.calls()
            .iter()
            .filter(|c| c.contains(":power"))
            .collect::<Vec<_>>(),
        vec!["fake:power On"]
    );
}

#[test]
fn read_back_that_disagrees_is_said_so() {
    let w = manage_world();
    w.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = w.ui();
    open_manage(&mut h, &w);
    // The fake accepts a shutdown and stays on, as a busy system would.
    press(&mut h, "Power action…");
    press(&mut h, "Shut down");
    h.get_by_role_and_label(Role::CheckBox, "Yes, do this to rack-1")
        .click();
    pump(&mut h, 4);
    press(&mut h, "Confirm: Shut down");
    see(
        &mut h,
        "Shut down: accepted, but the BMC still reports power: On.",
    );
    assert_eq!(w.count("power"), 1);
}

#[test]
fn only_the_power_actions_the_machine_reports_are_offered() {
    let w = manage_world();
    w.rec().power_actions = vec![PowerAction::On, PowerAction::ForceOff];
    w.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = w.ui();
    open_manage(&mut h, &w);
    press(&mut h, "Power action…");
    assert!(has_button(&h, "Power on"));
    assert!(has_button(&h, "Force power off"));
    for absent in [
        "Shut down",
        "Restart",
        "Force restart",
        "Power cycle",
        "Send NMI",
    ] {
        assert!(!has_button(&h, absent), "{absent}");
    }
}

#[test]
fn failed_power_action_is_reported_and_audited_and_not_repeated() {
    let w = manage_world();
    w.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = w.ui();
    open_manage(&mut h, &w);
    w.rec().fail.insert("power", ErrorKind::AccessDenied);
    press(&mut h, "Power action…");
    press(&mut h, "Power on");
    press(&mut h, "Confirm: Power on");
    see(&mut h, "This account may not do that.");
    assert!(shows(&h, &i18n::what_now(ErrorKind::AccessDenied)));
    settle(&mut h);
    assert_eq!(w.count("power"), 1);
    assert_eq!(
        w.count("system_info"),
        1,
        "nothing to read back after a refusal"
    );
    let audit = w.audit_of(Action::Power);
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].outcome, "access-denied");
}

#[test]
fn boot_override_led_log_sessions_and_bmc_restart() {
    let w = World::new(everything());
    w.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = w.ui();
    menu(&mut h, "Manage…");
    until(&mut h, "all parts read", |_| w.count("indicator") == 1);
    see(&mut h, "Set for the next boot: No override");
    see(&mut h, "LED is off");
    let from = |w: &World, n: usize| w.calls()[n..].to_vec();

    // --- boot once
    let mark = w.calls().len();
    press(&mut h, "Boot once from…");
    press(&mut h, "Network (PXE)");
    see(&mut h, "Boot once from Network (PXE): rack-1");
    assert!(!shows(&h, "Yes, do this to rack-1"));
    settle(&mut h);
    assert_eq!(
        from(&w, mark),
        Vec::<String>::new(),
        "not before confirmation"
    );
    press(&mut h, "Confirm: Boot once from Network (PXE)");
    see(&mut h, "The BMC reports for the next boot: Network (PXE).");
    see(&mut h, "Set for the next boot: Network (PXE)");
    assert_eq!(
        from(&w, mark),
        vec!["fake:set_boot_once Pxe", "fake:boot_state"]
    );
    let audit = w.audit_of(Action::BootOverride);
    assert_eq!(audit.len(), 1);
    assert_eq!(
        audit[0].params.get("target").and_then(|v| v.as_str()),
        Some("Pxe")
    );

    // --- identify LED, read back
    let mark = w.calls().len();
    press(&mut h, "Switch LED on");
    see(&mut h, "The BMC reports: LED is on.");
    assert_eq!(
        from(&w, mark),
        vec!["fake:set_indicator true", "fake:indicator"]
    );
    // A light that does not obey is not reported as switched.
    w.rec().indicator_stuck = true;
    press(&mut h, "Switch LED off");
    see(&mut h, "Accepted, but not set: the BMC reports: LED is on.");
    let audit = w.audit_of(Action::Indicator);
    assert_eq!(audit.len(), 2);
    assert_eq!(
        audit[0].params.get("on").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        audit[1].params.get("on").and_then(|v| v.as_bool()),
        Some(false)
    );

    // --- event log, page by page
    let mark = w.calls().len();
    assert!(!has_button(&h, "Load more"));
    press(&mut h, "Load event log");
    see(&mut h, "log line first-2");
    assert!(shows(&h, "BMC clock: 2001-02-03 04:06"));
    assert!(!shows(&h, "log line second-1"));
    press(&mut h, "Load more");
    see(&mut h, "log line second-1");
    assert!(shows(&h, "log line first-1"), "the first page stays");
    assert!(!has_button(&h, "Load more"), "the last page has no next");
    assert_eq!(
        from(&w, mark),
        vec!["fake:event_log -", "fake:event_log page-2"]
    );

    // --- sessions
    let mark = w.calls().len();
    press(&mut h, "Load sessions");
    see(&mut h, "bob · 192.0.2.2 · console");
    assert!(shows(&h, "(this one)"));
    assert!(
        !has_button(&h, "End session of operator"),
        "never the own session"
    );
    press(&mut h, "End session of bob");
    see(&mut h, "End session: rack-1");
    settle(&mut h);
    assert_eq!(
        from(&w, mark),
        vec!["fake:sessions"],
        "not before confirmation"
    );
    press(&mut h, "Confirm: End session");
    see(&mut h, "The session is gone from the BMC's list.");
    assert_eq!(
        from(&w, mark),
        vec!["fake:sessions", "fake:end_session s2", "fake:sessions"]
    );
    assert!(!shows(&h, "bob · 192.0.2.2"));
    let audit = w.audit_of(Action::SessionEnd);
    assert_eq!(audit.len(), 1);
    assert_eq!(
        audit[0].params.get("session").and_then(|v| v.as_str()),
        Some("s2")
    );

    // --- BMC restart: warning when the BMC cannot tell about tasks, tick box
    let mark = w.calls().len();
    press(&mut h, "Check whether the BMC can be restarted");
    see(&mut h, "The BMC does not tell whether a task");
    let restart = i18n::bmc_reset(BmcReset::Graceful);
    press(&mut h, &restart);
    let confirm = tr_args("confirm.go", &[("action", &restart)]);
    assert!(
        h.get_by_role_and_label(Role::Button, &confirm)
            .accesskit_node()
            .is_disabled()
    );
    settle(&mut h);
    assert_eq!(from(&w, mark), vec!["fake:bmc_reset_options"]);
    h.get_by_role_and_label(Role::CheckBox, "Yes, do this to rack-1")
        .click();
    pump(&mut h, 4);
    press(&mut h, &confirm);
    until(&mut h, "restart sent", |_| w.count("reset_bmc") == 1);
    settle(&mut h);
    assert_eq!(
        from(&w, mark),
        vec!["fake:bmc_reset_options", "fake:reset_bmc Graceful true"]
    );
    assert_eq!(w.audit_of(Action::BmcReset).len(), 1);
}

#[test]
fn one_failing_part_does_not_hide_the_others() {
    let w = World::new(everything());
    w.rec().fail.insert("health", ErrorKind::Protocol);
    w.add("rack-1", PORT, "fake", PASSWORD);
    let mut h = w.ui();
    menu(&mut h, "Manage…");
    until(&mut h, "all parts read", |_| w.count("indicator") == 1);
    see(&mut h, "Model-From-The-Fake");
    see(&mut h, "The BMC answered in an unexpected way.");
    assert!(shows(&h, "LED is off"));
    assert!(!shows(&h, "this did not work"), "no dialog for one part");
    assert_eq!(w.count("health"), 1);
}

// ------------------------------------------------------------- virtual media

fn clear_and_type(h: &mut Ui, label: &str, text: &str) {
    h.get_by_role_and_label(Role::TextInput, label).focus();
    pump(h, 2);
    h.key_press_modifiers(egui::Modifiers::COMMAND, Key::A);
    pump(h, 2);
    h.get_by_role_and_label(Role::TextInput, label)
        .type_text(text);
    pump(h, 2);
    assert_eq!(
        h.get_by_role_and_label(Role::TextInput, label)
            .value()
            .as_deref(),
        Some(text)
    );
}

fn iso_file(w: &World) -> (std::path::PathBuf, Vec<u8>) {
    let bytes: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
    let dir = w.dir.path().join("images");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("install disk.iso");
    std::fs::write(&path, &bytes).unwrap();
    (path, bytes)
}

fn mount(h: &mut Ui, w: &World, path: &Path) {
    menu(h, "Mount ISO…");
    see(h, "Mount an ISO image on rack-1");
    clear_and_type(h, "ISO file", path.to_str().unwrap());
    clear_and_type(h, "Serve from address", "127.0.0.1:0");
    press(h, "Mount");
    until(h, "the fake fetched the image", |_| {
        !w.rec().fetched.is_empty()
    });
    see(h, "Mounted");
}

fn media_world() -> World {
    World::new(caps(|c| {
        c.virtual_media = true;
        c.console = true;
        c.keyboard = true;
    }))
}

#[test]
fn mount_serves_the_file_shows_the_counters_and_eject_reaches_the_driver() {
    let w = media_world();
    w.add("rack-1", PORT, "fake", PASSWORD);
    let (path, bytes) = iso_file(&w);
    let mut h = w.ui();
    mount(&mut h, &w, &path);

    // The driver got a publisher that really serves the file.
    let (url, body) = w.rec().fetched[0].clone();
    assert!(url.starts_with("http://127.0.0.1:"), "{url}");
    assert!(url.ends_with("/install_disk.iso"), "{url}");
    assert_eq!(body, bytes);
    assert_eq!(
        w.calls(),
        vec!["fake:probe", "fake:mount_iso install disk.iso variant=-"]
    );

    // Live status from the driver, and where it is served from.
    see(&mut h, "1 reads · 4.9 KiB");
    assert!(shows(&h, "served from 127.0.0.1:"));
    assert!(shows(&h, path.to_str().unwrap()));
    assert!(has_button(&h, "ISO · rack-1"), "listed under Active");
    go(&mut h, "BMCs");
    press(&mut h, "…");
    assert!(has_button(&h, "Show mounted ISO"));
    assert!(!has_button(&h, "Mount ISO…"), "one image per BMC");
    press(&mut h, "Show mounted ISO");

    settle(&mut h);
    assert_eq!(w.count("eject"), 0);

    press(&mut h, "Eject");
    until(&mut h, "eject reached the driver", |_| {
        w.count("eject") == 1
    });
    until(&mut h, "the mount is gone", |h| {
        !has_button(h, "ISO · rack-1")
    });
    settle(&mut h);
    assert_eq!(w.count("eject"), 1);
    assert_eq!(w.count("mount_iso"), 1);

    // The file is no longer served.
    let gone = w.runtime.block_on(http_get(&url));
    assert!(gone.is_err(), "still served after eject");

    let mounted = w.audit_of(Action::Mount);
    assert_eq!(mounted.len(), 1);
    assert!(mounted[0].is_ok());
    assert_eq!(
        mounted[0].params.get("image").and_then(|v| v.as_str()),
        Some("install disk.iso")
    );
    let ejected = w.audit_of(Action::Eject);
    assert_eq!(ejected.len(), 1);
    assert!(ejected[0].is_ok());
}

#[test]
fn mount_dialog_refuses_a_bad_address_and_a_missing_file_before_any_call() {
    let w = media_world();
    w.add("rack-1", PORT, "fake", PASSWORD);
    let (path, _) = iso_file(&w);
    let mut h = w.ui();
    menu(&mut h, "Mount ISO…");
    see(&mut h, "Mount an ISO image on rack-1");
    // The default serves on every interface, any free port.
    assert_eq!(
        h.get_by_role_and_label(Role::TextInput, "Serve from address")
            .value()
            .as_deref(),
        Some("0.0.0.0:0")
    );

    clear_and_type(&mut h, "ISO file", path.to_str().unwrap());
    clear_and_type(&mut h, "Serve from address", "not-an-address");
    press(&mut h, "Mount");
    see(&mut h, "Not an address.");

    clear_and_type(&mut h, "Serve from address", "127.0.0.1:0");
    clear_and_type(&mut h, "ISO file", "/nonexistent/made-up.iso");
    press(&mut h, "Mount");
    see(&mut h, "There is no file at this path.");

    press(&mut h, "Cancel");
    settle(&mut h);
    assert_eq!(w.calls(), Vec::<String>::new());
    assert_eq!(w.audit().len(), 0);
}

#[test]
fn failed_mount_is_reported_and_leaves_nothing_mounted() {
    let w = media_world();
    w.rec().fail.insert("mount_iso", ErrorKind::LicenceRequired);
    w.add("rack-1", PORT, "fake", PASSWORD);
    let (path, _) = iso_file(&w);
    let mut h = w.ui();
    menu(&mut h, "Mount ISO…");
    clear_and_type(&mut h, "ISO file", path.to_str().unwrap());
    clear_and_type(&mut h, "Serve from address", "127.0.0.1:0");
    press(&mut h, "Mount");
    see(&mut h, "rack-1: this did not work");
    assert!(shows(&h, "The BMC needs a licence for this."));
    assert!(shows(&h, &i18n::what_now(ErrorKind::LicenceRequired)));
    settle(&mut h);
    assert_eq!(w.count("mount_iso"), 1);
    assert!(!has_button(&h, "ISO · rack-1"));
    let mounted = w.audit_of(Action::Mount);
    assert_eq!(mounted.len(), 1);
    assert_eq!(mounted[0].outcome, "licence-required");
}

#[test]
fn quitting_with_a_mounted_image_asks_first_and_ejects_before_it_goes() {
    let w = media_world();
    w.add("rack-1", PORT, "fake", PASSWORD);
    let (path, _) = iso_file(&w);
    let mut h = w.ui();

    // Nothing mounted: quitting needs no question.
    let ctx = h.ctx.clone();
    {
        let other = World::new(Capabilities::NONE);
        let mut plain = other.ui();
        let ctx = plain.ctx.clone();
        plain.state_mut().request_quit(&ctx);
        assert!(plain.state().ready_to_quit());
    }

    mount(&mut h, &w, &path);
    h.state_mut().request_quit(&ctx);
    see(&mut h, "ISO images are still mounted");
    assert!(shows(&h, "1 ISO image(s) are still mounted."));
    settle(&mut h);
    assert!(!h.state().ready_to_quit());
    assert_eq!(w.count("eject"), 0, "not before the user decided");

    press(&mut h, "Cancel");
    settle(&mut h);
    assert!(!h.state().ready_to_quit());
    assert_eq!(w.count("eject"), 0);
    assert!(has_button(&h, "ISO · rack-1"), "still mounted after Cancel");

    h.state_mut().request_quit(&ctx);
    see(&mut h, "ISO images are still mounted");
    press(&mut h, "Eject all and quit");
    until(&mut h, "ready to quit", |h| h.state().ready_to_quit());
    assert_eq!(w.count("eject"), 1, "ejected before the window may go");
    assert_eq!(w.audit_of(Action::Eject).len(), 1);
}

#[test]
fn shutdown_leaves_consoles_and_ejects_images() {
    let w = media_world();
    w.add("rack-1", PORT, "fake", PASSWORD);
    let (path, _) = iso_file(&w);
    let mut h = w.ui();
    mount(&mut h, &w, &path);
    go(&mut h, "BMCs");
    open_console(&mut h, &w, PORT);
    assert_eq!(w.count("eject"), 0);

    // What the window does when it is closed for good.
    h.state_mut().shutdown();
    assert_eq!(w.inputs(PORT), vec![Input::ReleaseAll, Input::Leave]);
    assert_eq!(w.count("eject"), 1);
    assert_eq!(w.count("console-dropped"), 0);
    assert_eq!(w.audit_of(Action::Leave).len(), 1);
    assert_eq!(w.audit_of(Action::Eject).len(), 1);
}
