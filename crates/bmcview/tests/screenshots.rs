//! The pictures in the README, rendered from the application itself.
//!
//! Every test builds the real window (`MainUi`) with demo data, drives it
//! the way the other UI tests do, renders it off screen and writes one PNG
//! to `docs/screenshots/`. They are `#[ignore]`d because rendering needs a
//! graphics adapter (a software one is enough); run them with
//!
//! ```text
//! cargo test -p bmcview --test screenshots -- --ignored
//! ```
//!
//! What is real and what is not: the window, its texts and its layout are
//! the application's own. The driver behind it is a stand-in that borrows
//! the type names of the built-in drivers and answers every question from
//! memory with made-up data, so no BMC is contacted. The only sockets are on
//! loopback: the certificate prompt needs something that presents a
//! certificate, and the mounted image is fetched once from the
//! application's own ISO server.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use bmcview::{Deps, MainUi};
use bmcview_core::config::{Bmc, Config};
use bmcview_core::inventory::{InfoCache, InfoRecord};
use bmcview_core::paths::Paths;
use bmcview_core::secrets::{MemoryStore, Secret, SecretStore};
use bmcview_core::tofu::{self, PinStore};
use bmcview_driver_api::{
    Access, BmcReset, BmcResetOptions, BootState, BootTarget, Console, ConsoleBackend, Credentials,
    Descriptor, Driver, EndReason, Error, ErrorKind, Event, Health, Indicator, Input, LogEntry,
    LogPage, Media, MediaBackend, MediaRequest, MediaState, Phase, PowerAction, PowerState, Probe,
    Registry, Sensor, SensorKind, SessionInfo, Severity, SystemInfo, Target, TaskCheck,
    async_trait,
};
use eframe::egui::accesskit::Role;
use eframe::egui::{self, Key, Modifiers};
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// A made-up string; no BMC has this password.
const PASSWORD: &str = "made-up-demo-pw-5512";

const SIZE: [f32; 2] = [1280.0, 800.0];

/// Where two entries of the demo inventory stand on screen (sorted by name).
const NODE01: usize = 2;
const NODE03: usize = 4;

// ------------------------------------------------------------ the demo data

/// One line of the demo inventory. Hosts are from the address ranges and
/// the domain reserved for documentation; serial numbers and MAC addresses
/// (also from the documentation range) are invented.
struct Entry {
    name: &'static str,
    host: &'static str,
    /// Index into the built-in drivers, in probe order.
    driver: usize,
    rack: &'static str,
    unit: &'static str,
    tags: &'static [&'static str],
    favourite: bool,
    model: &'static str,
    serial: &'static str,
    firmware: &'static str,
    mac: &'static str,
}

const INVENTORY: &[Entry] = &[
    Entry {
        name: "rack12-node01",
        host: "rack12-node01.example.net",
        driver: 2,
        rack: "r12",
        unit: "U01",
        tags: &["prod", "db"],
        favourite: true,
        model: "Demo Server 2U",
        serial: "DEMO-0001",
        firmware: "1.30.10",
        mac: "00:00:5e:00:53:01",
    },
    Entry {
        name: "rack12-node02",
        host: "rack12-node02.example.net",
        driver: 2,
        rack: "r12",
        unit: "U03",
        tags: &["prod", "db"],
        favourite: false,
        model: "Demo Server 2U",
        serial: "DEMO-0002",
        firmware: "1.30.10",
        mac: "00:00:5e:00:53:02",
    },
    Entry {
        name: "rack12-node03",
        host: "rack12-node03.example.net",
        driver: 3,
        rack: "r12",
        unit: "U05",
        tags: &["prod", "gpu"],
        favourite: true,
        model: "Demo GPU Server 4U",
        serial: "DEMO-0003",
        firmware: "12.61.08",
        mac: "00:00:5e:00:53:03",
    },
    Entry {
        name: "rack12-node04",
        host: "rack12-node04.example.net",
        driver: 3,
        rack: "r12",
        unit: "U09",
        tags: &["prod", "gpu"],
        favourite: false,
        model: "Demo GPU Server 4U",
        serial: "DEMO-0004",
        firmware: "12.60.39",
        mac: "00:00:5e:00:53:04",
    },
    Entry {
        name: "rack14-store01",
        host: "192.0.2.41",
        driver: 0,
        rack: "r14",
        unit: "U20",
        tags: &["storage"],
        favourite: false,
        model: "Demo Storage 36-bay",
        serial: "DEMO-0005",
        firmware: "3.66",
        mac: "00:00:5e:00:53:05",
    },
    Entry {
        name: "rack14-store02",
        host: "192.0.2.42",
        driver: 0,
        rack: "r14",
        unit: "U24",
        tags: &["storage"],
        favourite: false,
        model: "Demo Storage 36-bay",
        serial: "DEMO-0006",
        firmware: "3.66",
        mac: "00:00:5e:00:53:06",
    },
    Entry {
        name: "lab-legacy01",
        host: "198.51.100.17",
        driver: 1,
        rack: "lab",
        unit: "U02",
        tags: &["lab"],
        favourite: false,
        model: "Demo Server 1U (2015)",
        serial: "DEMO-0007",
        firmware: "2.83.83",
        mac: "00:00:5e:00:53:07",
    },
    Entry {
        name: "lab-edge01",
        host: "198.51.100.23",
        driver: 4,
        rack: "lab",
        unit: "U04",
        tags: &["lab", "edge"],
        favourite: false,
        model: "Demo Edge Node",
        serial: "DEMO-0008",
        firmware: "1.4.2",
        mac: "00:00:5e:00:53:08",
    },
];

fn info_of(entry: &Entry) -> SystemInfo {
    SystemInfo {
        manufacturer: Some("Example Corp".into()),
        model: Some(entry.model.into()),
        serial: Some(entry.serial.into()),
        asset_tag: Some(format!("asset-{}", &entry.serial[5..])),
        hostname: Some(entry.name.into()),
        bmc_mac: Some(entry.mac.into()),
        bios_version: Some("2.4.1".into()),
        bmc_firmware: Some(entry.firmware.into()),
        power: PowerState::On,
        power_actions: PowerAction::ALL.to_vec(),
        ..SystemInfo::default()
    }
}

/// A picture for the console: a frame this application decoded from a real
/// console earlier (kept under `tests/fixtures/console-frames`), served again by the
/// stand-in driver.
fn console_frame() -> (u32, u32, Vec<u8>) {
    let path = repo()
        .join("tests")
        .join("fixtures")
        .join("console-frames")
        .join("dell-idrac10.png");
    let file = std::io::BufReader::new(std::fs::File::open(&path).unwrap());
    let mut decoder = png::Decoder::new(file);
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().unwrap();
    let mut buf = vec![0; reader.output_buffer_size().unwrap()];
    let frame = reader.next_frame(&mut buf).unwrap();
    buf.truncate(frame.buffer_size());
    let rgba = match frame.color_type {
        png::ColorType::Rgba => buf,
        png::ColorType::Rgb => buf
            .as_chunks::<3>()
            .0
            .iter()
            .flat_map(|p| [p[0], p[1], p[2], 255])
            .collect(),
        png::ColorType::Grayscale => buf.iter().flat_map(|g| [*g, *g, *g, 255]).collect(),
        other => panic!("{}: unexpected colour type {other:?}", path.display()),
    };
    assert_eq!(rgba.len(), (frame.width * frame.height * 4) as usize);
    (frame.width, frame.height, rgba)
}

// ------------------------------------------------------- the stand-in driver

/// Answers from memory. It carries the descriptor of a built-in driver, so
/// the window shows the type names and offers the functions a user gets.
struct Demo {
    descriptor: Descriptor,
    info: Arc<HashMap<String, SystemInfo>>,
}

impl Demo {
    fn login(&self, creds: &Credentials) -> Result<(), Error> {
        if creds.password() == PASSWORD {
            Ok(())
        } else {
            Err(Error::new(ErrorKind::AuthFailed, "not the demo password"))
        }
    }
}

#[async_trait]
impl Driver for Demo {
    fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }

    async fn probe(&self, _target: &Target) -> Result<Option<Probe>, Error> {
        Ok(None)
    }

    async fn system_info(&self, target: &Target, creds: &Credentials) -> Result<SystemInfo, Error> {
        self.login(creds)?;
        Ok(self.info.get(&target.host).cloned().unwrap_or_default())
    }

    async fn power(
        &self,
        _target: &Target,
        _creds: &Credentials,
        _action: PowerAction,
    ) -> Result<(), Error> {
        Err(Error::unsupported("the demo switches nothing"))
    }

    async fn open_console(
        &self,
        _target: &Target,
        creds: &Credentials,
        _variant: Option<&str>,
    ) -> Result<Console, Error> {
        self.login(creds)?;
        Ok(ConsoleBackend::spawn(move |mut backend| async move {
            backend.emit(Event::Access(Access::Full));
            backend.emit(Event::Phase(Phase::Live));
            let (width, height, rgba) = console_frame();
            backend.framebuffer.put_frame(width, height, &rgba);
            loop {
                match backend.input.recv().await {
                    Some(Input::Leave) => break EndReason::Left,
                    Some(Input::Key { usage, down: true }) => {
                        backend.emit(Event::KeySent { usage });
                    }
                    Some(_) => {}
                    None => break EndReason::ClosedByBmc,
                }
            }
        }))
    }

    async fn mount_iso(
        &self,
        _target: &Target,
        creds: &Credentials,
        _variant: Option<&str>,
        request: MediaRequest,
    ) -> Result<Media, Error> {
        self.login(creds)?;
        let MediaRequest::Local { image, publisher } = request else {
            return Err(Error::unsupported("mounting from a URL"));
        };
        Ok(MediaBackend::spawn(move |backend| async move {
            backend.set_state(MediaState::Connecting);
            // Published towards loopback, not towards the made-up host of
            // the entry: nothing is resolved or routed.
            let published = publisher.publish(&image, "127.0.0.1")?;
            // What a BMC does with the URL: fetch the image.
            let body = http_get(&published.url)
                .await
                .map_err(|e| Error::new(ErrorKind::Unreachable, e))?;
            backend.count_read(body.len() as u64);
            backend.set_state(MediaState::Mounted);
            let _ = backend.stop.await;
            drop(published);
            Ok(())
        }))
    }

    async fn boot_state(&self, _target: &Target, creds: &Credentials) -> Result<BootState, Error> {
        self.login(creds)?;
        Ok(BootState {
            allowed: vec![
                BootTarget::None,
                BootTarget::Pxe,
                BootTarget::Cd,
                BootTarget::Hdd,
                BootTarget::BiosSetup,
            ],
            pending: Some(BootTarget::Cd),
            continuous: false,
            mode: Some("UEFI".into()),
        })
    }

    async fn indicator(&self, _target: &Target, creds: &Credentials) -> Result<Indicator, Error> {
        self.login(creds)?;
        Ok(Indicator::Off)
    }

    async fn health(&self, _target: &Target, creds: &Credentials) -> Result<Health, Error> {
        self.login(creds)?;
        let sensor = |name: &str, kind, reading: f64, unit: &str, state| Sensor {
            name: name.into(),
            kind,
            reading: Some(reading),
            unit: unit.into(),
            state,
        };
        Ok(Health {
            rollup: Severity::Warning,
            sensors: vec![
                sensor("Inlet", SensorKind::Temperature, 23.5, "°C", Severity::Ok),
                sensor("CPU 1", SensorKind::Temperature, 61.0, "°C", Severity::Ok),
                sensor("Fan 3", SensorKind::Fan, 2100.0, "RPM", Severity::Warning),
                sensor("PSU 1 input", SensorKind::Power, 412.0, "W", Severity::Ok),
            ],
            boot_progress: Some("OS running".into()),
        })
    }

    async fn event_log(
        &self,
        _target: &Target,
        creds: &Credentials,
        _cursor: Option<&str>,
    ) -> Result<LogPage, Error> {
        self.login(creds)?;
        let entry = |id: &str, time: &str, severity, message: &str| LogEntry {
            id: id.into(),
            time: Some(time.into()),
            severity,
            message: message.into(),
            log: "sel".into(),
        };
        Ok(LogPage {
            entries: vec![
                entry(
                    "104",
                    "2026-03-02 09:14",
                    Severity::Warning,
                    "Fan 3 speed below the lower threshold",
                ),
                entry(
                    "103",
                    "2026-03-02 08:51",
                    Severity::Ok,
                    "System boot completed",
                ),
                entry(
                    "102",
                    "2026-03-02 08:47",
                    Severity::Ok,
                    "Power button pressed",
                ),
                entry(
                    "101",
                    "2026-02-27 17:30",
                    Severity::Ok,
                    "Virtual media image ejected",
                ),
            ],
            bmc_time: Some("2026-03-02 09:20".into()),
            next: None,
        })
    }

    async fn sessions(
        &self,
        _target: &Target,
        creds: &Credentials,
    ) -> Result<Vec<SessionInfo>, Error> {
        self.login(creds)?;
        let session = |id: &str, user: &str, client: &str, kind: &str, current| SessionInfo {
            id: id.into(),
            user: Some(user.into()),
            client: Some(client.into()),
            kind: Some(kind.into()),
            current,
        };
        Ok(vec![
            session("s1", "admin", "192.0.2.10", "web", true),
            session("s2", "operator", "192.0.2.11", "console", false),
        ])
    }

    async fn bmc_reset_options(
        &self,
        _target: &Target,
        creds: &Credentials,
    ) -> Result<BmcResetOptions, Error> {
        self.login(creds)?;
        Ok(BmcResetOptions {
            kinds: vec![BmcReset::Graceful],
            tasks: TaskCheck::Idle,
        })
    }
}

/// A plain HTTP GET over loopback; returns the body of a 200 answer.
async fn http_get(url: &str) -> Result<Vec<u8>, String> {
    let rest = url.strip_prefix("http://").ok_or("not an http URL")?;
    let (authority, path) = rest.split_once('/').ok_or("no path")?;
    if !authority.starts_with("127.0.0.1:") {
        return Err(format!("the demo must stay on loopback, got {authority}"));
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

// ---------------------------------------------------------------- the world

type Ui = Harness<'static, MainUi>;

struct World {
    dir: tempfile::TempDir,
    paths: Paths,
    secrets: Arc<MemoryStore>,
    pins: Arc<PinStore>,
    registry: Registry,
    /// Ids of the built-in drivers, in probe order.
    drivers: Vec<&'static str>,
    runtime: tokio::runtime::Runtime,
}

impl World {
    /// The demo inventory, every certificate trusted already, so that the
    /// application has no reason to open a connection.
    fn new() -> Self {
        let w = Self::empty();
        for entry in INVENTORY {
            w.add(entry, entry.host, None);
        }
        w
    }

    fn empty() -> Self {
        let info: HashMap<String, SystemInfo> = INVENTORY
            .iter()
            .map(|e| (e.host.to_owned(), info_of(e)))
            .collect();
        let info = Arc::new(info);
        // The names, badges and capabilities of the built-in drivers; their
        // code is never called.
        let mut registry = Registry::new();
        let mut drivers = Vec::new();
        for real in bmcview_drivers::registry().iter() {
            let d = real.descriptor();
            drivers.push(d.id);
            registry.register(Arc::new(Demo {
                descriptor: Descriptor {
                    id: d.id,
                    name: d.name,
                    badge: d.badge,
                    icon: d.icon,
                    default_port: d.default_port,
                    variants: d.variants,
                    capabilities: d.capabilities,
                },
                info: info.clone(),
            }));
        }
        assert_eq!(drivers.len(), 5, "the demo inventory names five drivers");
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::under(dir.path());
        let pins = Arc::new(PinStore::load(&paths.known_hosts_file()).unwrap());
        Self {
            paths,
            secrets: Arc::new(MemoryStore::new()),
            pins,
            registry,
            drivers,
            runtime: tokio::runtime::Runtime::new().unwrap(),
            dir,
        }
    }

    /// Saves one entry. With `untrusted_port` the entry points at a port on
    /// this machine and its certificate is not trusted yet.
    fn add(&self, entry: &Entry, host: &str, untrusted_port: Option<u16>) -> Bmc {
        let mut bmc = Bmc::new(entry.name, host, self.drivers[entry.driver], "admin");
        bmc.port = untrusted_port;
        bmc.favourite = entry.favourite;
        bmc.tags = entry.tags.iter().map(|t| (*t).to_owned()).collect();
        bmc.site = "ams1".into();
        bmc.rack = entry.rack.into();
        bmc.unit = entry.unit.into();
        let file = self.paths.config_file();
        let mut config = Config::load(&file).unwrap();
        config.upsert_without_driver(bmc.clone()).unwrap();
        config.save(&file).unwrap();
        self.secrets.set(&bmc.id, &Secret::new(PASSWORD)).unwrap();
        if untrusted_port.is_none() {
            let port = self
                .registry
                .get(&bmc.driver)
                .unwrap()
                .descriptor()
                .default_port;
            self.pins
                .trust(
                    &tofu::endpoint(host, port),
                    &tofu::fingerprint(b"a made-up certificate"),
                )
                .unwrap();
        }
        // What the application keeps after it has asked a BMC once.
        InfoCache::new(&self.paths.inventory_dir())
            .save(&bmc.id, &InfoRecord::at(&info_of(entry), SystemTime::now()))
            .unwrap();
        bmc
    }

    fn ui(&self, size: [f32; 2]) -> Ui {
        let deps = Deps {
            paths: self.paths.clone(),
            secrets: self.secrets.clone(),
            pins: self.pins.clone(),
            registry: self.registry.clone(),
            runtime: self.runtime.handle().clone(),
        };
        let mut h = Harness::builder()
            .with_size(size)
            .build_ui_state(|ui, state: &mut MainUi| state.show(ui), MainUi::new(deps));
        pump(&mut h, 6);
        h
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

fn shows(h: &Ui, text: &str) -> bool {
    h.query_all_by_label_contains(text).next().is_some()
}

/// Steps until `text` is on screen; fails after ten seconds.
fn see(h: &mut Ui, text: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        h.step();
        if shows(h, text) {
            pump(h, 6);
            return;
        }
        assert!(Instant::now() < deadline, "{text:?} never appeared");
        std::thread::sleep(Duration::from_millis(8));
    }
}

fn press(h: &mut Ui, label: &str) {
    h.get_by_role_and_label(Role::Button, label).click();
    pump(h, 4);
}

/// Presses a button that another window may cover in the one test surface.
fn press_by_name(h: &mut Ui, label: &str) {
    h.get_by_role_and_label(Role::Button, label)
        .click_accesskit();
    pump(h, 4);
}

/// Opens the "…" menu of the entry at `index` (in the order on screen) and
/// picks an entry of it.
fn menu(h: &mut Ui, index: usize, entry: &str) {
    h.query_all_by_role_and_label(Role::Button, "…")
        .nth(index)
        .unwrap()
        .click();
    pump(h, 4);
    press(h, entry);
}

fn field(h: &mut Ui, role: Role, label: &str, text: &str) {
    h.get_by_role_and_label(role, label).focus();
    pump(h, 2);
    h.get_by_role_and_label(role, label).type_text(text);
    pump(h, 3);
}

fn replace(h: &mut Ui, label: &str, text: &str) {
    h.get_by_role_and_label(Role::TextInput, label).focus();
    pump(h, 2);
    h.key_press_modifiers(Modifiers::COMMAND, Key::A);
    pump(h, 2);
    h.get_by_role_and_label(Role::TextInput, label)
        .type_text(text);
    pump(h, 3);
}

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .unwrap()
        .to_owned()
}

/// Renders the window as it is now and writes `docs/screenshots/<name>.png`.
fn shoot(h: &mut Ui, name: &str) {
    // The pointer goes out of the picture, so that nothing is drawn as
    // hovered, and a tooltip that was up goes away.
    h.event(egui::Event::PointerGone);
    pump(h, 6);
    let dir = repo().join("docs").join("screenshots");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("{name}.png"));
    let image = h
        .render()
        .unwrap_or_else(|e| panic!("rendering {name} needs a graphics adapter: {e}"));
    assert!(
        image.pixels().any(|p| p.0 != image.get_pixel(0, 0).0),
        "{name}: the picture is one flat colour"
    );
    // Opaque, so three channels, and packed as tightly as the encoder can:
    // these files are kept in the repository.
    let file = std::io::BufWriter::new(std::fs::File::create(&path).unwrap());
    let mut encoder = png::Encoder::new(file, image.width(), image.height());
    encoder.set_color(png::ColorType::Rgb);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.set_compression(png::Compression::High);
    let rgb: Vec<u8> = image
        .pixels()
        .flat_map(|p| [p.0[0], p.0[1], p.0[2]])
        .collect();
    let mut writer = encoder.write_header().unwrap();
    writer.write_image_data(&rgb).unwrap();
    writer.finish().unwrap();
    println!("wrote {}", path.display());
}

/// A TLS server on loopback with a self-signed certificate: what the
/// certificate prompt shows has to come from a real handshake.
fn tls_server(rt: &tokio::runtime::Runtime) -> u16 {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert = ck.cert.der().clone();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der()));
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
    port
}

// ----------------------------------------------------------- the screenshots

#[test]
#[ignore = "renders with a graphics adapter; run with -- --ignored"]
fn main_window() {
    let w = World::new();
    let mut h = w.ui(SIZE);
    see(&mut h, "rack12-node03");
    shoot(&mut h, "main-window");
}

#[test]
#[ignore = "renders with a graphics adapter; run with -- --ignored"]
fn list_view_with_a_filter() {
    let w = World::new();
    let mut h = w.ui(SIZE);
    press(&mut h, "List");
    see(&mut h, "DEMO-0003");
    for (combo, item) in [("With tags", "prod"), ("BMC firmware below", "12.61.08")] {
        h.get_by_role_and_label(Role::ComboBox, combo).click();
        pump(&mut h, 4);
        press(&mut h, item);
    }
    // A click next to the list of tags closes it.
    h.get_by_label("Saved BMCs").click();
    pump(&mut h, 6);
    assert!(shows(&h, "rack12-node04"));
    assert!(!shows(&h, "lab-edge01"), "the filter left everything in");
    shoot(&mut h, "list-filter");
}

#[test]
#[ignore = "renders with a graphics adapter; run with -- --ignored"]
fn go_to_a_bmc() {
    let w = World::new();
    let mut h = w.ui(SIZE);
    see(&mut h, "rack12-node03");
    h.key_press_modifiers(Modifiers::COMMAND, Key::K);
    pump(&mut h, 3);
    field(&mut h, Role::TextInput, "Go to a BMC", "store");
    pump(&mut h, 4);
    shoot(&mut h, "go-to");
}

#[test]
#[ignore = "renders with a graphics adapter; run with -- --ignored"]
fn add_dialog() {
    let w = World::new();
    let mut h = w.ui(SIZE);
    press(&mut h, "Add BMC");
    field(&mut h, Role::TextInput, "Name", "rack12-node05");
    field(&mut h, Role::TextInput, "Host", "rack12-node05.example.net");
    field(&mut h, Role::TextInput, "User name", "admin");
    field(&mut h, Role::PasswordInput, "Password", PASSWORD);
    shoot(&mut h, "add-bmc");
}

#[test]
#[ignore = "renders with a graphics adapter; run with -- --ignored"]
fn certificate_prompt() {
    let w = World::empty();
    let port = tls_server(&w.runtime);
    // The one entry that is dialled: it has to be on this machine.
    w.add(&INVENTORY[2], "localhost", Some(port));
    let mut h = w.ui(SIZE);
    see(&mut h, "rack12-node03");
    menu(&mut h, 0, "Check certificate");
    see(&mut h, "Trust this certificate");
    shoot(&mut h, "certificate-prompt");
}

#[test]
#[ignore = "renders with a graphics adapter; run with -- --ignored"]
fn console_window() {
    let w = World::new();
    let mut h = w.ui([1280.0, 960.0]);
    see(&mut h, "rack12-node03");
    menu(&mut h, NODE01, "Open console window");
    see(&mut h, "Console picture");
    pump(&mut h, 10);
    // Two keys typed by hand: they show at the top of the picture once the
    // console said it wrote them.
    h.get_by_label("Console picture").click();
    pump(&mut h, 4);
    for key in [Key::F2, Key::Enter] {
        h.key_down(key);
        h.key_up(key);
    }
    see(&mut h, "Sent: Enter");
    shoot(&mut h, "console");
}

/// With "Open consoles in tabs": two consoles as tabs of the main window.
#[test]
#[ignore = "renders with a graphics adapter; run with -- --ignored"]
fn console_tabs() {
    let w = World::new();
    let mut h = w.ui([1280.0, 960.0]);
    see(&mut h, "rack12-node03");
    press(&mut h, "File");
    press(&mut h, "Settings…");
    h.get_by_role_and_label(Role::CheckBox, "Open consoles in tabs")
        .click();
    pump(&mut h, 6);
    h.state_mut().close_settings();
    pump(&mut h, 6);
    menu(&mut h, NODE01 + 1, "Open console window");
    see(&mut h, "Console picture");
    press(&mut h, "BMCs");
    menu(&mut h, NODE01, "Open console window");
    see(&mut h, "Console picture");
    pump(&mut h, 10);
    shoot(&mut h, "console-tabs");
}

/// A console in a small window: the bar stays one row, the rest of it is
/// in "More".
#[test]
#[ignore = "renders with a graphics adapter; run with -- --ignored"]
fn console_window_narrow() {
    use bmcview_core::consoleprefs::{Geometry, GeometryStore};
    let w = World::new();
    let config = Config::load(&w.paths.config_file()).unwrap();
    let place = Geometry {
        x: 24.0,
        y: 24.0,
        width: 440.0,
        height: 400.0,
    };
    let file = GeometryStore::file_beside(&w.paths.config_file());
    let mut store = GeometryStore::load(&file);
    for bmc in &config.bmcs {
        store.set(&bmc.id, place).unwrap();
    }
    let mut h = w.ui([1000.0, 640.0]);
    see(&mut h, "rack12-node03");
    menu(&mut h, NODE01, "Open console window");
    see(&mut h, "Console picture");
    pump(&mut h, 10);
    press_by_name(&mut h, "More");
    pump(&mut h, 6);
    shoot(&mut h, "console-narrow");
}

#[test]
#[ignore = "renders with a graphics adapter; run with -- --ignored"]
fn console_settings() {
    let w = World::new();
    let mut h = w.ui(SIZE);
    see(&mut h, "rack12-node03");
    press_by_name(&mut h, "File");
    press_by_name(&mut h, "Settings…");
    press_by_name(&mut h, "Console");
    see(&mut h, "Folder for screenshots");
    shoot(&mut h, "console-settings");
}

#[test]
#[ignore = "renders with a graphics adapter; run with -- --ignored"]
fn mount_an_iso() {
    let w = World::new();
    let iso = w.dir.path().join("rocky-10-minimal.iso");
    std::fs::write(&iso, vec![0u8; 256 * 2048]).unwrap();
    let mut h = w.ui(SIZE);
    see(&mut h, "rack12-node03");
    menu(&mut h, NODE03, "Mount ISO…");
    see(&mut h, "Mount an ISO image on");
    replace(&mut h, "ISO file", "/srv/iso/rocky-10-minimal.iso");
    replace(&mut h, "Serve from address", "0.0.0.0:0");
    shoot(&mut h, "mount-iso");

    // The real mount, from loopback only.
    replace(&mut h, "ISO file", iso.to_str().unwrap());
    replace(&mut h, "Serve from address", "127.0.0.1:0");
    press(&mut h, "Mount");
    see(&mut h, "Mounted");
    see(&mut h, "served from 127.0.0.1");
    shoot(&mut h, "media");
}

#[test]
#[ignore = "renders with a graphics adapter; run with -- --ignored"]
fn manage_view() {
    let w = World::new();
    let mut h = w.ui([1280.0, 1000.0]);
    see(&mut h, "rack12-node03");
    menu(&mut h, NODE03, "Manage…");
    see(&mut h, "Manage ");
    see(&mut h, "Inlet");
    press(&mut h, "Load event log");
    see(&mut h, "System boot completed");
    press(&mut h, "Load sessions");
    see(&mut h, "operator");
    shoot(&mut h, "manage");
}
