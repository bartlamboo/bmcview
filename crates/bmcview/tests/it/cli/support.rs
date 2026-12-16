// The fake driver and the test world of `tests/it/drivers.rs`, copied so that
// the command line is measured against the very same fake as the window:
// same record format, same answers. Included by `tests/it/cli.rs`.

const PASSWORD: &str = "made-up-RIGHT-pw-7731";
const WRONG: &str = "made-up-WRONG-pw-0042";

const PORT: u16 = 4001;
const PORT_2: u16 = 4002;

// ---------------------------------------------------------------- the fake

/// The test's handle on a console the fake has opened. Not every test here
/// uses every handle; the fake fills them all, as in `tests/it/drivers.rs`.
#[allow(dead_code)]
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

/// Disconnects and waits for the goodbye to reach the fake.
fn disconnect(h: &mut Ui, w: &World, port: u16) {
    press(h, "Disconnect");
    until(h, "the fake got Leave", |_| {
        w.inputs(port).last() == Some(&Input::Leave)
    });
}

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
