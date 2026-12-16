//! Inventory at scale: profiles, import and export, the shared catalog,
//! finding entries, the inventory table and the audit view. The window is
//! driven through its accessibility tree; what is asserted is what ended up
//! on disk, in the secret store and in the record of a fake driver. Nothing
//! leaves this machine: the only connections go to 127.0.0.1.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::program_log;
use std::time::{Duration, Instant, SystemTime};

use bmcview::{Deps, MainUi};
use bmcview_core::audit::{self, Action, AuditLog, Entry, Event as AuditEvent, Filter, Open};
use bmcview_core::config::{Bmc, Config, Profile, SavedFilter, Source};
use bmcview_core::credentials::profile_entry;
use bmcview_core::guard::ManualClock;
use bmcview_core::inventory::{InfoCache, InfoRecord};
use bmcview_core::paths::Paths;
use bmcview_core::secrets::{MemoryStore, Secret, SecretError, SecretStore};
use bmcview_core::tofu::{self, PinStore};
use bmcview_driver_api::{
    Capabilities, Credentials, Descriptor, Driver, Error, Probe, Registry, SystemInfo, Target,
    async_trait,
};
use eframe::egui::accesskit::Role;
use eframe::egui::{Key, Modifiers};
use egui_kittest::Harness;
use egui_kittest::kittest::{NodeT, Queryable};

/// Made-up strings; no BMC has these.
const PASSWORD: &str = "made-up-PROFILE-pw-5519";
const FILE_PASSWORD: &str = "made-up-FILE-pw-3306";

type Ui = Harness<'static, MainUi>;

// ---------------------------------------------------------------- the fake

#[derive(Default)]
struct Rec {
    /// Every call, in order: `"<driver id>:<method> <port>"`.
    calls: Vec<String>,
    /// The user name and password of every call that carried credentials.
    logins: Vec<(String, String)>,
}

type Shared = Arc<Mutex<Rec>>;

/// A driver that claims the BMCs on certain ports and answers one
/// credentialed call.
struct Fake {
    descriptor: Descriptor,
    claims: Vec<u16>,
    rec: Shared,
}

impl Fake {
    fn new(id: &'static str, name: &'static str, claims: &[u16], rec: &Shared) -> Arc<Self> {
        Arc::new(Self {
            descriptor: Descriptor {
                id,
                name,
                badge: "FK",
                icon: None,
                default_port: 443,
                variants: &["v1"],
                capabilities: Capabilities {
                    system_info: true,
                    ..Capabilities::NONE
                },
            },
            claims: claims.to_vec(),
            rec: rec.clone(),
        })
    }
}

#[async_trait]
impl Driver for Fake {
    fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }

    async fn probe(&self, target: &Target) -> Result<Option<Probe>, Error> {
        let mut rec = self.rec.lock().unwrap();
        rec.calls
            .push(format!("{}:probe {}", self.descriptor.id, target.port));
        Ok(self.claims.contains(&target.port).then(|| Probe {
            variant: "v1".to_owned(),
            firmware: None,
        }))
    }

    async fn system_info(&self, target: &Target, creds: &Credentials) -> Result<SystemInfo, Error> {
        let mut rec = self.rec.lock().unwrap();
        rec.calls.push(format!(
            "{}:system_info {}",
            self.descriptor.id, target.port
        ));
        rec.logins
            .push((creds.username.clone(), creds.password().to_owned()));
        Ok(SystemInfo {
            serial: Some(format!("SER-{}", target.port)),
            bmc_firmware: Some("3.2.1".to_owned()),
            ..SystemInfo::default()
        })
    }
}

/// A secret store that says "saved" and keeps nothing.
#[derive(Default)]
struct Forgetful;

impl SecretStore for Forgetful {
    fn get(&self, _: &str) -> Result<Option<Secret>, SecretError> {
        Ok(None)
    }
    fn set(&self, _: &str, _: &Secret) -> Result<(), SecretError> {
        Ok(())
    }
    fn delete(&self, _: &str) -> Result<(), SecretError> {
        Ok(())
    }
}

// --------------------------------------------------------------- the world

struct World {
    dir: tempfile::TempDir,
    /// For files the user would keep elsewhere: import sources, exports, the
    /// shared catalog.
    outside: tempfile::TempDir,
    paths: Paths,
    secrets: Arc<MemoryStore>,
    pins: Arc<PinStore>,
    registry: Registry,
    rec: Shared,
    runtime: tokio::runtime::Runtime,
}

impl World {
    fn new() -> Self {
        let rec = Shared::default();
        let mut registry = Registry::new();
        registry.register(Fake::new("alpha", "Alpha", &[], &rec));
        Self::with(registry, rec)
    }

    fn with(registry: Registry, rec: Shared) -> Self {
        program_log();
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
            runtime: tokio::runtime::Runtime::new().unwrap(),
            dir,
        }
    }

    fn ui(&self) -> Ui {
        self.ui_with(self.secrets.clone())
    }

    fn ui_with(&self, secrets: Arc<dyn SecretStore>) -> Ui {
        let deps = Deps {
            paths: self.paths.clone(),
            secrets,
            pins: self.pins.clone(),
            registry: self.registry.clone(),
            runtime: self.runtime.handle().clone(),
        };
        let ui = MainUi::with_clock(deps, Arc::new(ManualClock::new()));
        let mut h = Harness::builder()
            .with_size([1500.0, 1000.0])
            .build_ui_state(|ui, state: &mut MainUi| state.show(ui), ui);
        pump(&mut h, 3);
        h
    }

    fn saved(&self) -> Config {
        Config::load(&self.paths.config_file()).unwrap()
    }

    fn config_bytes(&self) -> Vec<u8> {
        std::fs::read(self.paths.config_file()).unwrap_or_default()
    }

    /// Changes the config file as if an earlier run had.
    fn edit_config(&self, change: impl FnOnce(&mut Config)) {
        let file = self.paths.config_file();
        let mut config = Config::load(&file).unwrap();
        change(&mut config);
        config.save(&file).unwrap();
    }

    fn add(&self, bmc: &Bmc) {
        self.edit_config(|c| c.upsert_without_driver(bmc.clone()).unwrap());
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

    fn remember(&self, bmc: &Bmc, info: &SystemInfo) {
        InfoCache::new(&self.paths.inventory_dir())
            .save(&bmc.id, &InfoRecord::at(info, SystemTime::now()))
            .unwrap();
    }

    fn calls(&self) -> Vec<String> {
        self.rec.lock().unwrap().calls.clone()
    }

    fn logins(&self) -> Vec<(String, String)> {
        self.rec.lock().unwrap().logins.clone()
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

fn bmc(name: &str, host: &str) -> Bmc {
    Bmc::new(name, host, "alpha", "operator")
}

fn local(name: &str, port: u16, driver: &str) -> Bmc {
    let mut b = Bmc::new(name, "127.0.0.1", driver, "");
    b.port = Some(port);
    b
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

fn shows(h: &Ui, text: &str) -> bool {
    h.query_all_by_label_contains(text).next().is_some()
}

fn has(h: &Ui, role: Role, label: &str) -> bool {
    h.query_all_by_role_and_label(role, label).next().is_some()
}

fn press(h: &mut Ui, label: &str) {
    h.get_by_role_and_label(Role::Button, label).click();
    pump(h, 4);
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

fn choose(h: &mut Ui, combo: &str, item: &str) {
    h.get_by_role_and_label(Role::ComboBox, combo).click();
    pump(h, 4);
    press(h, item);
}

fn section(h: &mut Ui, label: &str) {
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

/// Replaces what a text field holds.
fn retype(h: &mut Ui, label: &str, text: &str) {
    h.get_by_role_and_label(Role::TextInput, label).focus();
    pump(h, 2);
    h.key_press_modifiers(Modifiers::COMMAND, Key::A);
    pump(h, 2);
    if text.is_empty() {
        h.key_press(Key::Backspace);
    } else {
        h.get_by_role_and_label(Role::TextInput, label)
            .type_text(text);
    }
    pump(h, 3);
}

/// Replaces what the search field of the toolbar holds: the one text field
/// of the list that has no label.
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
    if text.is_empty() {
        h.key_press(Key::Backspace);
    } else {
        the_field(h).type_text(text);
    }
    pump(h, 3);
}

fn listed(h: &Ui) -> Vec<String> {
    h.state().listed()
}

fn ids(bmcs: &[&Bmc]) -> Vec<String> {
    bmcs.iter().map(|b| b.id.clone()).collect()
}

/// A CSV text as rows of cells (quotes understood), to check a file cell by
/// cell without the code that wrote it.
fn csv(text: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut cell = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                chars.next();
                cell.push('"');
            }
            '"' => quoted = !quoted,
            ',' if !quoted => row.push(std::mem::take(&mut cell)),
            '\r' if !quoted => {}
            '\n' if !quoted => {
                row.push(std::mem::take(&mut cell));
                rows.push(std::mem::take(&mut row));
            }
            c => cell.push(c),
        }
    }
    if !cell.is_empty() || !row.is_empty() {
        row.push(cell);
        rows.push(row);
    }
    rows
}

fn strings(row: &[&str]) -> Vec<String> {
    row.iter().map(|s| (*s).to_owned()).collect()
}

// ------------------------------------------------------------- F03: finding

/// 5,000 entries, each with facts its BMC reported.
fn big_world(count: usize) -> (World, Vec<Bmc>) {
    let w = World::new();
    let mut bmcs = Vec::with_capacity(count);
    for i in 0..count {
        let mut b = bmc(&format!("node-{i:05}"), &format!("bmc-{i:05}.example"));
        b.asset_tag = format!("AT-{i:05}");
        b.notes = format!("note{i:05}");
        bmcs.push(b);
    }
    w.edit_config(|c| c.bmcs = bmcs.clone());
    let cache = InfoCache::new(&w.paths.inventory_dir());
    for (i, b) in bmcs.iter().enumerate() {
        let info = SystemInfo {
            model: Some("Model-X".to_owned()),
            serial: Some(format!("SN{i:05}Z")),
            board_serial: Some(format!("BS{i:05}Q")),
            bmc_mac: Some(format!("02:00:00:00:{:02x}:{:02x}", i / 256, i % 256)),
            bmc_firmware: Some("1.2.3".to_owned()),
            ..SystemInfo::default()
        };
        cache
            .save(&b.id, &InfoRecord::at(&info, SystemTime::now()))
            .unwrap();
    }
    (w, bmcs)
}

#[test]
fn five_thousand_entries_are_a_table_that_stays_fast_and_finds_one_by_serial() {
    let (w, bmcs) = big_world(5000);
    let started = Instant::now();
    let mut h = w.ui();
    let startup = started.elapsed();

    // Nobody picked a layout: a long list is a table.
    assert!(h.state().shows_table());
    assert_eq!(listed(&h).len(), 5000);
    h.get_by_label("node-00000");

    // Only what is on screen is drawn: the tree does not grow with the list.
    let nodes = h.query_all_by_role(Role::Label).count();
    assert!(nodes < 1500, "{nodes} labels for 5,000 entries");
    assert!(nodes > 100, "the table shows rows ({nodes} labels)");

    // Frame time, unchanged list.
    let mut frames: Vec<Duration> = (0..40)
        .map(|_| {
            let t = Instant::now();
            h.step();
            t.elapsed()
        })
        .collect();
    frames.sort();
    let median = frames[frames.len() / 2];
    eprintln!(
        "5000 entries: start {startup:?}, frame median {median:?}, worst {:?}, {nodes} labels",
        frames[frames.len() - 1]
    );
    // A bound for an unoptimised build on a shared CI runner (110 ms was
    // seen there); drawing all 5,000 rows would take seconds.
    assert!(
        median < Duration::from_millis(300),
        "a frame takes {median:?}"
    );

    // By serial number: exactly that entry.
    let t = Instant::now();
    search(&mut h, "SN04321Z");
    let took = t.elapsed();
    eprintln!("5000 entries: search typed and drawn in {took:?}");
    assert_eq!(listed(&h), ids(&[&bmcs[4321]]));
    assert!(took < Duration::from_secs(3), "the search took {took:?}");
    h.get_by_label("node-04321");
    assert!(!shows(&h, "node-04320"));

    // Every other listed field finds its one entry too.
    for (text, index) in [
        ("BS00017Q", 17),
        ("02:00:00:00:03:e8", 1000),
        ("AT-02999", 2999),
        ("note00042", 42),
        ("bmc-04999.example", 4999),
        ("node-00007", 7),
    ] {
        search(&mut h, text);
        assert_eq!(listed(&h), ids(&[&bmcs[index]]), "searching {text}");
    }
    // The model is searched as well: every entry has this one.
    search(&mut h, "Model-X");
    assert_eq!(listed(&h).len(), 5000);
    search(&mut h, "SN99999Z");
    assert_eq!(listed(&h), Vec::<String>::new());
    search(&mut h, "");
    assert_eq!(listed(&h).len(), 5000);
}

#[test]
fn the_table_is_the_default_above_200_entries_and_the_users_choice_wins() {
    for (count, table) in [(200, false), (201, true)] {
        let (w, _) = big_world(count);
        let mut h = w.ui();
        assert_eq!(h.state().shows_table(), table, "{count} entries");
        if table {
            press(&mut h, "Grid");
            assert!(!h.state().shows_table());
            pump(&mut h, 5);
            assert!(!h.state().shows_table());
            // The cards are drawn row by row as well.
            let nodes = h.query_all_by_role(Role::Label).count();
            assert!(nodes < 600, "{nodes} labels for cards of {count} entries");
        }
    }
}

fn tagged_world() -> (World, [Bmc; 4]) {
    let w = World::new();
    let mut a = bmc("db-1", "192.0.2.1");
    a.tags = vec!["prod".into(), "db".into()];
    a.site = "ams".into();
    a.rack = "r12".into();
    let mut b = bmc("db-2", "192.0.2.2");
    b.tags = vec!["prod".into()];
    b.site = "ams".into();
    b.rack = "r13".into();
    let mut c = bmc("web-1", "192.0.2.3");
    c.tags = vec!["prod".into()];
    c.site = "fra".into();
    let d = bmc("lab-1", "192.0.2.4");
    for x in [&a, &b, &c, &d] {
        w.add(x);
    }
    (w, [a, b, c, d])
}

#[test]
fn tag_site_and_rack_filters_and_a_saved_filter_that_survives_a_restart() {
    let (w, [a, b, c, d]) = tagged_world();
    let mut h = w.ui();
    assert_eq!(listed(&h), ids(&[&a, &b, &d, &c]));

    choose(&mut h, "With tags", "prod");
    assert_eq!(listed(&h), ids(&[&a, &b, &c]));
    choose(&mut h, "At site", "ams");
    assert_eq!(listed(&h), ids(&[&a, &b]));
    choose(&mut h, "In rack", "r12");
    assert_eq!(listed(&h), ids(&[&a]));
    press(&mut h, "Clear filters");
    assert_eq!(listed(&h).len(), 4);

    choose(&mut h, "With tags", "prod");
    choose(&mut h, "At site", "ams");
    assert!(w.saved().filters.is_empty());
    field(&mut h, "Filter name", "prod-ams");
    press(&mut h, "Save filter");
    // On disk, field by field.
    assert_eq!(
        w.saved().filters,
        vec![SavedFilter {
            name: "prod-ams".into(),
            text: String::new(),
            tags: vec!["prod".into()],
            site: Some("ams".into()),
            rack: None,
            firmware_below: None,
        }]
    );
    drop(h);

    // A new run: nothing filtered until the saved filter is picked.
    let mut h = w.ui();
    assert_eq!(listed(&h).len(), 4);
    press(&mut h, "prod-ams");
    assert_eq!(listed(&h), ids(&[&a, &b]));

    press(&mut h, "Remove filter");
    assert!(w.saved().filters.is_empty());
    assert!(!has(&h, Role::Button, "prod-ams"));
    let _ = (c, d);
}

/// The choices one filter list offers, read with the list open.
fn offered(h: &mut Ui, combo: &str, of: &[&str]) -> Vec<String> {
    h.get_by_role_and_label(Role::ComboBox, combo).click();
    pump(h, 4);
    let there = of
        .iter()
        .filter(|o| has(h, Role::Button, o))
        .map(|o| (*o).to_owned())
        .collect();
    h.key_press(Key::Escape);
    pump(h, 4);
    there
}

#[test]
fn a_filter_list_offers_only_what_the_other_filters_leave() {
    let (w, _) = tagged_world();
    let mut h = w.ui();
    let tags = ["prod", "db"];
    let sites = ["ams", "fra"];
    let racks = ["r12", "r13"];
    // Nothing picked: everything any entry carries.
    assert_eq!(offered(&mut h, "With tags", &tags), tags);
    assert_eq!(offered(&mut h, "At site", &sites), sites);
    assert_eq!(offered(&mut h, "In rack", &racks), racks);

    // At fra stands one entry: tagged prod, in no rack.
    choose(&mut h, "At site", "fra");
    assert_eq!(listed(&h).len(), 1);
    assert_eq!(offered(&mut h, "With tags", &tags), ["prod"]);
    assert!(offered(&mut h, "In rack", &racks).is_empty());
    // Its own list still offers the other site, to change to.
    assert_eq!(offered(&mut h, "At site", &sites), sites);

    // The tag db is on one entry: at ams, in r12.
    choose(&mut h, "At site", "All");
    choose(&mut h, "With tags", "db");
    h.key_press(Key::Escape);
    pump(&mut h, 4);
    assert_eq!(listed(&h).len(), 1);
    assert_eq!(offered(&mut h, "At site", &sites), ["ams"]);
    assert_eq!(offered(&mut h, "In rack", &racks), ["r12"]);
    // Every tag that is listed can be added without emptying the list.
    assert_eq!(offered(&mut h, "With tags", &tags), tags);

    // A rack narrows the tags and the sites as well.
    choose(&mut h, "With tags", "All");
    h.key_press(Key::Escape);
    pump(&mut h, 4);
    choose(&mut h, "In rack", "r13");
    assert_eq!(offered(&mut h, "With tags", &tags), ["prod"]);
    assert_eq!(offered(&mut h, "At site", &sites), ["ams"]);
}

#[test]
fn ctrl_k_goes_to_one_entry_found_by_what_its_bmc_reported() {
    let (w, [a, b, _, _]) = tagged_world();
    w.remember(
        &b,
        &SystemInfo {
            serial: Some("QX-7781".into()),
            ..SystemInfo::default()
        },
    );
    let mut h = w.ui();
    h.key_press_modifiers(Modifiers::COMMAND, Key::K);
    pump(&mut h, 3);
    field(&mut h, "Go to a BMC", "QX-7781");
    h.key_press(Key::Enter);
    pump(&mut h, 4);
    assert_eq!(listed(&h), ids(&[&b]));
    assert!(!has(&h, Role::TextInput, "Go to a BMC"));
    // Going there is all it does: no BMC was asked anything.
    assert_eq!(w.calls(), Vec::<String>::new());
    press(&mut h, "Show all");
    assert_eq!(listed(&h).len(), 4);
    let _ = a;
}

// ---------------------------------------------- F27: columns, firmware, CSV

#[test]
fn firmware_below_has_three_answers_and_the_table_is_exported_cell_by_cell() {
    let w = World::new();
    let mut old = bmc("a-old", "192.0.2.1");
    old.port = Some(8443);
    old.tags = vec!["prod".into(), "db".into()];
    old.site = "ams".into();
    old.rack = "r12".into();
    old.unit = "U7".into();
    old.asset_tag = "AT-1".into();
    old.notes = "left, of the door".into();
    let older = bmc("b-older", "192.0.2.2");
    let new = bmc("c-new", "192.0.2.3");
    let never = bmc("d-never-asked", "192.0.2.4");
    let odd = bmc("e-odd", "192.0.2.5");
    for x in [&old, &older, &new, &never, &odd] {
        w.add(x);
    }
    let firmware = |v: &str| SystemInfo {
        bmc_firmware: Some(v.to_owned()),
        ..SystemInfo::default()
    };
    w.remember(
        &old,
        &SystemInfo {
            manufacturer: Some("Maker".into()),
            model: Some("M-1".into()),
            serial: Some("S-1".into()),
            board_serial: Some("B-1".into()),
            chassis_serial: Some("C-1".into()),
            asset_tag: Some("RAT-1".into()),
            hostname: Some("host-1".into()),
            bmc_mac: Some("02:00:00:00:00:01".into()),
            nic_macs: vec!["02:00:00:00:01:01".into(), "02:00:00:00:01:02".into()],
            bios_version: Some("F12".into()),
            ..firmware("1.10.0")
        },
    );
    w.remember(&older, &firmware("1.9.2"));
    w.remember(&new, &firmware("2.0.1"));
    w.remember(&odd, &firmware("1.2-beta"));
    let as_of = InfoCache::new(&w.paths.inventory_dir())
        .load(&old.id)
        .unwrap()
        .unwrap()
        .as_of;

    let mut h = w.ui();
    press(&mut h, "List");
    // The columns show what the BMC reported and how old that is.
    h.get_by_label("S-1");
    h.get_by_label("1.10.0");
    h.get_by_label("02:00:00:00:00:01");
    assert_eq!(h.query_all_by_label("just now").count(), 4);

    // The versions to pick from are the ones that have an entry below
    // them. 1.9.2 is below 1.10.0 as a version, above it as text.
    choose(&mut h, "BMC firmware below", "1.10.0");
    assert_eq!(listed(&h), ids(&[&older]));
    choose(&mut h, "BMC firmware below", "2.0.1");
    assert_eq!(listed(&h), ids(&[&old, &older]));
    // Not known is not "below" and not "fine": its own group.
    assert_eq!(h.state().listed_unknown(), ids(&[&never, &odd]));
    h.get_by_label("Below 2.0.1: 2");
    h.get_by_label("Version unknown: 2");
    assert!(!shows(&h, "c-new"));
    assert!(!shows(&h, "d-never-asked"));
    press(&mut h, "Version unknown: 2");
    h.get_by_label("d-never-asked");
    assert!(!shows(&h, "a-old"));
    press(&mut h, "Below 2.0.1: 2");

    // Export what is listed now.
    section(&mut h, "Import and export");
    let out = w.outside("table.csv");
    field(&mut h, "Export to file", out.to_str().unwrap());
    press(&mut h, "Export the listed table as CSV");
    let rows = csv(&std::fs::read_to_string(&out).unwrap());
    assert_eq!(
        rows,
        vec![
            strings(&[
                "name",
                "host",
                "port",
                "driver",
                "username",
                "tags",
                "site",
                "rack",
                "unit",
                "asset_tag",
                "notes",
                "manufacturer",
                "model",
                "serial",
                "board_serial",
                "chassis_serial",
                "reported_asset_tag",
                "hostname",
                "bmc_mac",
                "nic_macs",
                "bios_version",
                "bmc_firmware",
                "as_of",
            ]),
            strings(&[
                "a-old",
                "192.0.2.1",
                "8443",
                "alpha",
                "operator",
                "prod;db",
                "ams",
                "r12",
                "U7",
                "AT-1",
                "left, of the door",
                "Maker",
                "M-1",
                "S-1",
                "B-1",
                "C-1",
                "RAT-1",
                "host-1",
                "02:00:00:00:00:01",
                "02:00:00:00:01:01;02:00:00:00:01:02",
                "F12",
                "1.10.0",
                as_of.as_str(),
            ]),
            strings(&[
                "b-older",
                "192.0.2.2",
                "",
                "alpha",
                "operator",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "",
                "1.9.2",
                rows[2][22].as_str(),
            ]),
        ]
    );
    assert!(!rows[2][22].is_empty(), "b-older has an as-of time");

    // The export is in the audit log, and an existing file is not replaced.
    let exports = w.audit(Action::Export);
    assert_eq!(exports.len(), 1);
    assert_eq!(exports[0].params["what"], "inventory-csv");
    assert_eq!(exports[0].params["entries"], 2);
    let before = std::fs::read(&out).unwrap();
    press(&mut h, "Export entries as CSV");
    assert_eq!(std::fs::read(&out).unwrap(), before);
    assert!(shows(&h, "Cannot write"));
    assert_eq!(w.audit(Action::Export).len(), 1);
}

// ------------------------------------------------------- F02: import/export

#[test]
fn a_csv_file_is_previewed_with_its_row_errors_and_imported_field_by_field() {
    let w = World::new();
    let source = w.outside("fleet.csv");
    std::fs::write(
        &source,
        "name,host,port,driver,username,profile,tags,site,rack,unit,notes,asset_tag\n\
         db-1,192.0.2.21,8443,alpha,operator,,prod;db,ams,r12,U7,\"left, door\",AT-21\n\
         no-host,,,,,,,,,,,\n\
         db-2,192.0.2.22,,,,,,fra,,,,\n\
         bad-port,192.0.2.23,99999,,,,,,,,,\n",
    )
    .unwrap();
    let before = w.config_bytes();
    let mut h = w.ui();
    section(&mut h, "Import and export");
    field(&mut h, "File to import", source.to_str().unwrap());
    press(&mut h, "Read file");

    // The preview: nothing is saved yet.
    h.get_by_label("2 rows can be imported, 2 cannot.");
    assert!(shows(&h, "Line 3:"));
    assert!(shows(&h, "Line 5:"));
    assert_eq!(w.config_bytes(), before);

    press(&mut h, "Import 2 entries");
    let cfg = w.saved();
    assert_eq!(cfg.bmcs.len(), 2);
    let one = cfg.bmcs.iter().find(|b| b.name == "db-1").unwrap();
    assert_eq!(one.host, "192.0.2.21");
    assert_eq!(one.port, Some(8443));
    assert_eq!(one.driver, "alpha");
    assert_eq!(one.username, "operator");
    assert_eq!(one.profile, None);
    assert_eq!(one.tags, vec!["prod".to_owned(), "db".to_owned()]);
    assert_eq!(
        (one.site.as_str(), one.rack.as_str(), one.unit.as_str()),
        ("ams", "r12", "U7")
    );
    assert_eq!(one.notes, "left, door");
    assert_eq!(one.asset_tag, "AT-21");
    let two = cfg.bmcs.iter().find(|b| b.name == "db-2").unwrap();
    assert_eq!((two.host.as_str(), two.port), ("192.0.2.22", None));
    assert_eq!((two.driver.as_str(), two.site.as_str()), ("", "fra"));
    let imports = w.audit(Action::Import);
    assert_eq!(imports.len(), 1);
    assert_eq!(imports[0].params["entries"], 2);
    assert_eq!(imports[0].params["file"], source.to_str().unwrap());
    // Importing asks no BMC anything.
    assert_eq!(w.calls(), Vec::<String>::new());

    // Out again: the entries as CSV, cell by cell.
    let out = w.outside("out.csv");
    field(&mut h, "Export to file", out.to_str().unwrap());
    press(&mut h, "Export entries as CSV");
    let rows = csv(&std::fs::read_to_string(&out).unwrap());
    assert_eq!(rows.len(), 3);
    assert_eq!(
        rows[0],
        strings(&[
            "name",
            "host",
            "port",
            "driver",
            "username",
            "profile",
            "tags",
            "site",
            "rack",
            "unit",
            "notes",
            "asset_tag"
        ])
    );
    let row = rows.iter().find(|r| r[0] == "db-1").unwrap();
    assert_eq!(
        row,
        &strings(&[
            "db-1",
            "192.0.2.21",
            "8443",
            "alpha",
            "operator",
            "",
            "prod;db",
            "ams",
            "r12",
            "U7",
            "left, door",
            "AT-21"
        ])
    );
    let out_json = w.outside("out.json");
    retype(&mut h, "Export to file", out_json.to_str().unwrap());
    press(&mut h, "Export entries as JSON");
    let json = std::fs::read_to_string(&out_json).unwrap();
    assert!(json.contains("\"192.0.2.22\"") && json.contains("\"left, door\""));
    assert_eq!(w.audit(Action::Export).len(), 2);
    section(&mut h, "BMCs");
    assert_eq!(listed(&h).len(), 2);
}

#[test]
fn the_netbox_preset_maps_a_device_export_and_cuts_the_prefix_length() {
    let w = World::new();
    let source = w.outside("devices.csv");
    std::fs::write(
        &source,
        "Name,Status,Site,Rack,Position,OOB IP,Tags,Description,Asset tag\n\
         srv-1,Active,ams,r12,7,192.0.2.31/24,\"prod,db\",first one,AT-31\n\
         srv-2,Active,fra,r02,9,192.0.2.32/24,,,\n\
         srv-3,Planned,fra,r02,11,,,,\n",
    )
    .unwrap();
    let mut h = w.ui();
    section(&mut h, "Import and export");
    field(&mut h, "File to import", source.to_str().unwrap());
    press(&mut h, "Read file");
    // The file fits the NetBox preset better, so that one is chosen; the
    // button gives the same mapping.
    h.get_by_label("2 rows can be imported, 1 cannot.");
    press(&mut h, "Standard columns");
    assert!(!has(&h, Role::Button, "Import 2 entries"));
    press(&mut h, "NetBox export");
    h.get_by_label("2 rows can be imported, 1 cannot.");
    press(&mut h, "Import 2 entries");

    let cfg = w.saved();
    assert_eq!(cfg.bmcs.len(), 2);
    let one = cfg.bmcs.iter().find(|b| b.name == "srv-1").unwrap();
    assert_eq!(one.host, "192.0.2.31");
    assert_eq!(one.tags, vec!["prod".to_owned(), "db".to_owned()]);
    assert_eq!(
        (one.site.as_str(), one.rack.as_str(), one.unit.as_str()),
        ("ams", "r12", "7")
    );
    assert_eq!(
        (one.notes.as_str(), one.asset_tag.as_str()),
        ("first one", "AT-31")
    );
    assert_eq!((one.driver.as_str(), one.username.as_str()), ("", ""));
    let two = cfg.bmcs.iter().find(|b| b.name == "srv-2").unwrap();
    assert_eq!(two.host, "192.0.2.32");
}

#[test]
fn a_file_with_a_password_column_imports_nothing() {
    let w = World::new();
    w.add(&bmc("kept", "192.0.2.1"));
    let source = w.outside("with-secrets.csv");
    std::fs::write(
        &source,
        format!("name,host,password\nx-1,192.0.2.41,{FILE_PASSWORD}\nx-2,192.0.2.42,\n"),
    )
    .unwrap();
    let before = w.config_bytes();
    let mut h = w.ui();
    section(&mut h, "Import and export");
    field(&mut h, "File to import", source.to_str().unwrap());
    press(&mut h, "Read file");

    assert!(shows(&h, "Nothing was imported"));
    assert!(shows(&h, "column password"));
    // No way to import it anyway: no mapping, no import button.
    assert!(h.query_all_by_role(Role::Button).all(|n| {
        let label = n.accesskit_node().label().unwrap_or_default();
        !(label.starts_with("Import ") && label.contains("entr"))
    }));
    assert!(!has(&h, Role::Button, "NetBox export"));
    pump(&mut h, 5);
    assert_eq!(w.config_bytes(), before);
    assert_eq!(w.audit(Action::Import).len(), 0);
    assert!(w.on_disk("192.0.2.1"), "the search does find what is there");
    assert!(!w.on_disk(FILE_PASSWORD));
    assert!(!w.on_disk("192.0.2.41"));
    assert!(!shows(&h, FILE_PASSWORD));
}

// ------------------------------------------------ F02: finding the BMC type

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

/// A port on loopback nothing listens on.
fn closed_port() -> u16 {
    bmcview_kit::testkit::vacant_port()
}

#[test]
fn detection_finds_each_type_without_a_login_and_without_trusting_a_certificate() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (p_alpha, p_beta, p_nobody, p_typed) = (
        tls_server(&runtime),
        tls_server(&runtime),
        tls_server(&runtime),
        tls_server(&runtime),
    );
    let p_dead = closed_port();
    let rec = Shared::default();
    let mut registry = Registry::new();
    registry.register(Fake::new("alpha", "Alpha", &[p_alpha, p_typed], &rec));
    registry.register(Fake::new("beta", "Beta", &[p_beta], &rec));
    let w = World::with(registry, rec);

    let a = local("is-alpha", p_alpha, "");
    let b = local("is-beta", p_beta, "");
    let n = local("is-nothing", p_nobody, "");
    let dead = local("is-dead", p_dead, "");
    // Has a type already (a wrong one, even): not asked, not changed.
    let typed = local("has-type", p_typed, "beta");
    for x in [&a, &b, &n, &dead, &typed] {
        w.add(x);
    }
    let pins_before = std::fs::read(w.paths.known_hosts_file()).ok();

    let mut h = w.ui();
    section(&mut h, "Import and export");
    press(&mut h, "Find the type of 4 entries");
    until(&mut h, "detection is over", |h| !h.state().detecting());

    let cfg = w.saved();
    let driver = |x: &Bmc| cfg.get(&x.id).unwrap().driver.clone();
    assert_eq!(driver(&a), "alpha");
    assert_eq!(driver(&b), "beta");
    assert_eq!(driver(&n), "");
    assert_eq!(driver(&dead), "");
    assert_eq!(driver(&typed), "beta");
    h.get_by_label("is-alpha   Alpha");
    h.get_by_label("is-beta   Beta");
    h.get_by_label("is-nothing   not recognised");
    assert!(!shows(&h, "is-dead   not recognised"));
    assert!(shows(&h, "is-dead   "));

    // What the fake saw: probes only, none for the typed or the dead entry.
    let calls = w.calls();
    assert!(!calls.is_empty());
    assert!(
        calls.iter().all(|c| c.contains(":probe ")),
        "only probes: {calls:?}"
    );
    assert_eq!(w.logins(), Vec::<(String, String)>::new());
    for port in [p_typed, p_dead] {
        let asked = calls
            .iter()
            .filter(|c| c.ends_with(&format!(" {port}")))
            .count();
        assert_eq!(asked, 0, "port {port} was probed");
    }
    for port in [p_alpha, p_beta, p_nobody] {
        assert!(
            calls.iter().any(|c| c.ends_with(&format!(" {port}"))),
            "port {port} was not probed"
        );
    }

    // No certificate became trusted, in memory or on disk.
    for port in [p_alpha, p_beta, p_nobody, p_typed, p_dead] {
        assert_eq!(w.pins.get(&tofu::endpoint("127.0.0.1", port)), None);
    }
    assert_eq!(std::fs::read(w.paths.known_hosts_file()).ok(), pins_before);
    let reloaded = PinStore::load(&w.paths.known_hosts_file()).unwrap();
    assert_eq!(reloaded.get(&tofu::endpoint("127.0.0.1", p_alpha)), None);

    // Nothing left to ask but the two that stayed unknown.
    assert!(has(&h, Role::Button, "Find the type of 2 entries"));
}

// --------------------------------------------------------- F41: the catalog

fn catalog_text(bmcs: &[&Bmc], profiles: &[Profile]) -> String {
    let c = Config {
        bmcs: bmcs.iter().map(|b| (*b).clone()).collect(),
        profiles: profiles.to_vec(),
        ..Config::default()
    };
    c.to_toml()
}

#[test]
fn shared_entries_are_listed_cannot_be_changed_and_the_file_is_never_written() {
    let w = World::new();
    let mine = bmc("mine", "192.0.2.1");
    let mut both_personal = bmc("my-own-name", "192.0.2.2");
    let mut shared_1 = bmc("shared-one", "192.0.2.51");
    shared_1.profile = Some("team".into());
    shared_1.site = "ams".into();
    let shared_2 = bmc("shared-two", "192.0.2.52");
    let mut both_shared = bmc("catalog-name", "192.0.2.53");
    both_personal.id = "same-id".into();
    both_shared.id = "same-id".into();
    w.add(&mine);
    w.add(&both_personal);
    let team = Profile {
        name: "team".into(),
        username: "operator".into(),
        source: Source::Keychain,
    };
    let file = w.outside("catalog.toml");
    std::fs::write(
        &file,
        catalog_text(&[&shared_1, &shared_2, &both_shared], &[team]),
    )
    .unwrap();
    let bytes = std::fs::read(&file).unwrap();
    let mtime = std::fs::metadata(&file).unwrap().modified().unwrap();

    let mut h = w.ui();
    assert_eq!(listed(&h).len(), 2);
    section(&mut h, "Import and export");
    field(&mut h, "Shared catalog file", file.to_str().unwrap());
    press(&mut h, "Use this file");
    h.get_by_label("2 shared entries in the list.");
    assert_eq!(
        w.saved().settings.catalog.as_deref(),
        Some(file.to_str().unwrap())
    );

    section(&mut h, "BMCs");
    assert_eq!(
        listed(&h),
        ids(&[&mine, &both_personal, &shared_1, &shared_2])
    );
    assert!(h.state().is_shared(&shared_1.id));
    assert!(h.state().is_shared(&shared_2.id));
    assert!(!h.state().is_shared(&mine.id));
    // Same id in both: the personal entry is the one listed.
    assert!(!h.state().is_shared("same-id"));
    h.get_by_label("my-own-name");
    assert!(!shows(&h, "catalog-name"));
    // The personal config did not take the shared entries in.
    assert_eq!(w.saved().bmcs.len(), 2);

    // A shared entry offers no edit, no favourite, no remove.
    search(&mut h, "192.0.2.51");
    assert_eq!(listed(&h), ids(&[&shared_1]));
    // The login and the certificate are columns of the table, not on a card.
    press(&mut h, "List");
    h.get_by_label("profile team");
    press(&mut h, "…");
    assert!(has(&h, Role::Button, "Check certificate"));
    for absent in ["Edit", "Remove", "Add to favourites"] {
        assert!(!has(&h, Role::Button, absent), "{absent} is offered");
    }
    h.get_by_label("From the shared catalog");

    // A personal entry next to it has them (the test can see the menu).
    h.key_press(Key::Escape);
    pump(&mut h, 3);
    search(&mut h, "192.0.2.1");
    press(&mut h, "…");
    assert!(has(&h, Role::Button, "Edit"));
    assert!(has(&h, Role::Button, "Remove"));
    h.key_press(Key::Escape);
    pump(&mut h, 3);

    // A personal copy goes into the personal config, under the same id.
    search(&mut h, "192.0.2.52");
    press(&mut h, "…");
    press(&mut h, "Make a personal copy…");
    field(&mut h, "Site", "fra");
    press(&mut h, "Save");
    let cfg = w.saved();
    let copy = cfg.get(&shared_2.id).expect("the copy is personal now");
    assert_eq!(
        (copy.name.as_str(), copy.site.as_str()),
        ("shared-two", "fra")
    );
    assert!(!h.state().is_shared(&shared_2.id));

    // Through all of that the catalog file stayed as it was.
    assert_eq!(std::fs::read(&file).unwrap(), bytes);
    assert_eq!(std::fs::metadata(&file).unwrap().modified().unwrap(), mtime);

    // The team changes the file: seen without a restart.
    let shared_3 = bmc("shared-three", "192.0.2.54");
    std::fs::write(&file, catalog_text(&[&shared_1, &shared_3], &[])).unwrap();
    search(&mut h, "");
    until(&mut h, "the changed catalog is read", |h| {
        h.state().is_shared(&shared_3.id)
    });
    assert!(listed(&h).contains(&shared_3.id));
    // shared-two is a personal copy by now and stays.
    assert!(listed(&h).contains(&shared_2.id));

    // A catalog with a password in it is refused whole and says so.
    let mut text = catalog_text(&[&shared_1, &shared_3], &[]);
    text.push_str("\n[[bmc]]\nid = \"x\"\nhost = \"192.0.2.60\"\npassword = \"made-up\"\n");
    std::fs::write(&file, text).unwrap();
    until(&mut h, "the refused catalog is dropped", |h| {
        !h.state().is_shared(&shared_3.id)
    });
    assert!(!listed(&h).contains(&shared_1.id));
    assert!(!listed(&h).contains(&"x".to_owned()));
    assert!(shows(&h, "The shared catalog is not used"));
    assert_eq!(w.saved().bmcs.len(), 3);
}

// ---------------------------------------------------------- F01: profiles

fn to_profiles(h: &mut Ui) {
    section(h, "Credential profiles");
}

fn add_keychain_profile(h: &mut Ui, name: &str, user: &str, password: &str) {
    to_profiles(h);
    press(h, "Add profile");
    field(h, "Profile name", name);
    field(h, "Profile user name", user);
    type_into(h, Role::PasswordInput, "Profile password", password);
    press(h, "Save profile");
}

#[test]
fn a_keychain_profile_is_saved_assigned_and_cannot_be_removed_while_in_use() {
    let w = World::new();
    let node = bmc("node-1", "192.0.2.1");
    w.add(&node);
    let mut h = w.ui();

    add_keychain_profile(&mut h, "ops", "svc-user", PASSWORD);
    assert_eq!(
        w.saved().profiles,
        vec![Profile {
            name: "ops".into(),
            username: "svc-user".into(),
            source: Source::Keychain,
        }]
    );
    // The password is in the keychain under the profile's entry, not on disk.
    let stored = w.secrets.get(&profile_entry("ops")).unwrap();
    assert_eq!(stored.as_ref().map(Secret::expose), Some(PASSWORD));
    assert!(w.on_disk("svc-user"), "the search does find what is there");
    assert!(!w.on_disk(PASSWORD));
    h.get_by_label("password saved");

    // A second profile of the same name is refused.
    press(&mut h, "Add profile");
    field(&mut h, "Profile name", "ops");
    press(&mut h, "Save profile");
    assert!(shows(&h, "exists already"));
    press(&mut h, "Cancel");
    assert_eq!(w.saved().profiles.len(), 1);

    // Give the BMC the profile.
    section(&mut h, "BMCs");
    press(&mut h, "…");
    press(&mut h, "Edit");
    choose(&mut h, "Credential profile", "ops");
    press(&mut h, "Save");
    assert_eq!(
        w.saved().get(&node.id).unwrap().profile.as_deref(),
        Some("ops")
    );
    // The login and the certificate are columns of the table, not on a card.
    press(&mut h, "List");
    h.get_by_label("profile ops");

    // In use: removal is refused, and nothing is asked that could be confirmed.
    to_profiles(&mut h);
    let before = w.config_bytes();
    press(&mut h, "Remove ops");
    assert!(shows(&h, "still used by: node-1"));
    assert!(!has(&h, Role::Button, "Remove profile"));
    pump(&mut h, 5);
    assert_eq!(w.config_bytes(), before);
    assert!(w.secrets.get(&profile_entry("ops")).unwrap().is_some());

    // Free the profile, then it goes: from the config and from the keychain.
    section(&mut h, "BMCs");
    press(&mut h, "…");
    press(&mut h, "Edit");
    choose(
        &mut h,
        "Credential profile",
        "None: own user name and password",
    );
    press(&mut h, "Save");
    assert_eq!(w.saved().get(&node.id).unwrap().profile, None);
    to_profiles(&mut h);
    press(&mut h, "Remove ops");
    assert_eq!(w.saved().profiles.len(), 1, "not before the confirmation");
    press(&mut h, "Remove profile");
    assert_eq!(w.saved().profiles, Vec::<Profile>::new());
    assert_eq!(w.secrets.get(&profile_entry("ops")).unwrap(), None);
    assert!(!w.on_disk(PASSWORD));
}

#[test]
fn a_keychain_that_keeps_nothing_is_reported_when_a_profile_password_is_saved() {
    let w = World::new();
    let mut h = w.ui_with(Arc::new(Forgetful));
    add_keychain_profile(&mut h, "ops", "svc-user", PASSWORD);
    // The store said "saved" and has nothing: the window must not say saved.
    assert!(shows(&h, "The password was not saved"));
    h.get_by_label("no password saved");
    assert!(!has(&h, Role::Label, "password saved"));
    assert!(!w.on_disk(PASSWORD));
}

/// A profile of the shared catalog: the team defines it, each user keeps
/// the password in their own keychain.
fn shared_profile_world() -> (World, PathBuf) {
    let w = World::new();
    let mut node = bmc("shared-one", "192.0.2.51");
    node.profile = Some("team".into());
    let team = Profile {
        name: "team".into(),
        username: "operator".into(),
        source: Source::Keychain,
    };
    let file = w.outside("catalog.toml");
    std::fs::write(&file, catalog_text(&[&node], &[team])).unwrap();
    w.edit_config(|c| c.settings.catalog = Some(file.to_str().unwrap().to_owned()));
    (w, file)
}

#[test]
fn the_password_of_a_shared_profile_goes_to_the_users_keychain_only() {
    let (w, file) = shared_profile_world();
    let bytes = std::fs::read(&file).unwrap();
    let config = w.config_bytes();
    let mut h = w.ui();
    to_profiles(&mut h);
    press(&mut h, "Edit team");
    type_into(&mut h, Role::PasswordInput, "Profile password", PASSWORD);
    press(&mut h, "Save profile");
    let stored = w.secrets.get(&profile_entry("team")).unwrap();
    assert_eq!(stored.as_ref().map(Secret::expose), Some(PASSWORD));
    h.get_by_label("password saved");
    // The profile stays the catalog's: neither file changed.
    assert_eq!(std::fs::read(&file).unwrap(), bytes);
    assert_eq!(w.config_bytes(), config);
    assert!(w.saved().profiles.is_empty());
    // Nor can it be removed from here.
    assert!(!has(&h, Role::Button, "Remove team"));
}

#[test]
fn a_keychain_that_keeps_nothing_is_reported_for_a_shared_profile_too() {
    let (w, _file) = shared_profile_world();
    let mut h = w.ui_with(Arc::new(Forgetful));
    to_profiles(&mut h);
    press(&mut h, "Edit team");
    type_into(&mut h, Role::PasswordInput, "Profile password", PASSWORD);
    press(&mut h, "Save profile");
    assert!(shows(&h, "The password was not saved"));
    assert!(!has(&h, Role::Label, "password saved"));
}

#[test]
fn a_command_profile_is_saved_with_its_arguments_and_timeout() {
    let w = World::new();
    let mut h = w.ui();
    to_profiles(&mut h);
    press(&mut h, "Add profile");
    field(&mut h, "Profile name", "vault");
    h.get_by_role_and_label(Role::RadioButton, "Run a command")
        .click();
    pump(&mut h, 3);
    // A relative program name is refused: nothing is looked up on the PATH.
    type_into(&mut h, Role::MultilineTextInput, "Command", "getpw");
    press(&mut h, "Save profile");
    assert!(shows(&h, "must be an absolute path"));
    assert!(w.saved().profiles.is_empty());
    // Any absolute path will do here; saving a profile runs nothing.
    let program = std::env::current_exe().unwrap();
    let program = program.to_str().unwrap();
    h.get_by_role_and_label(Role::MultilineTextInput, "Command")
        .focus();
    pump(&mut h, 2);
    h.key_press_modifiers(Modifiers::COMMAND, Key::A);
    pump(&mut h, 2);
    h.get_by_role_and_label(Role::MultilineTextInput, "Command")
        .type_text(&format!("{program}\n--for\n{{host}}"));
    pump(&mut h, 3);
    field(&mut h, "Timeout in seconds", "x");
    press(&mut h, "Save profile");
    assert!(shows(&h, "The timeout must be a number"));
    assert!(w.saved().profiles.is_empty());
    retype(&mut h, "Timeout in seconds", "7");
    press(&mut h, "Save profile");
    assert_eq!(
        w.saved().profiles,
        vec![Profile {
            name: "vault".into(),
            username: String::new(),
            source: Source::Command {
                argv: vec![program.to_owned(), "--for".into(), "{host}".into()],
                timeout_secs: 7,
            },
        }]
    );
    // Saving a profile runs nothing.
    assert_eq!(w.calls(), Vec::<String>::new());
}

/// Two BMCs on one "ask once per run" profile.
fn prompt_world() -> (World, Bmc, Bmc) {
    let w = World::new();
    w.edit_config(|c| {
        c.upsert_profile(Profile {
            name: "ops".into(),
            username: "svc-user".into(),
            source: Source::Prompt,
        })
        .unwrap();
    });
    let mut one = local("node-1", 4001, "alpha");
    let mut two = local("node-2", 4002, "alpha");
    one.profile = Some("ops".into());
    two.profile = Some("ops".into());
    for b in [&one, &two] {
        w.add(b);
        w.pin(b.port.unwrap());
    }
    (w, one, two)
}

/// The calls that carried credentials (asking which variant a BMC is does
/// not).
fn credentialed(w: &World) -> Vec<String> {
    w.calls()
        .into_iter()
        .filter(|c| !c.contains(":probe "))
        .collect()
}

fn manage(h: &mut Ui, name: &str) {
    search(h, name);
    press(h, "…");
    press(h, "Manage…");
}

#[test]
fn a_prompt_profile_asks_once_for_all_its_bmcs_and_the_password_is_written_nowhere() {
    let (w, one, _two) = prompt_world();
    let mut h = w.ui();
    manage(&mut h, "node-1");
    until(&mut h, "the password is asked for", |h| {
        has(h, Role::PasswordInput, "Password for this run")
    });
    assert!(shows(&h, "profile ops"));
    assert!(shows(&h, "svc-user"));
    // No login reached the BMC while the question is open.
    pump(&mut h, 10);
    assert_eq!(w.logins(), Vec::<(String, String)>::new());
    assert_eq!(credentialed(&w), Vec::<String>::new());

    type_into(
        &mut h,
        Role::PasswordInput,
        "Password for this run",
        PASSWORD,
    );
    press(&mut h, "Use password");
    until(&mut h, "the fake got a login", |_| w.logins().len() == 1);
    assert_eq!(
        w.logins(),
        vec![("svc-user".to_owned(), PASSWORD.to_owned())]
    );

    // The second BMC of the profile: same password, no second question.
    press(&mut h, "Back");
    manage(&mut h, "node-2");
    let deadline = Instant::now() + Duration::from_secs(20);
    while w.logins().len() < 2 {
        h.step();
        assert!(
            !shows(&h, "Password needed"),
            "the password was asked for a second time"
        );
        assert!(Instant::now() < deadline, "node-2 was never asked");
        std::thread::sleep(Duration::from_millis(8));
    }
    assert_eq!(
        w.logins(),
        vec![
            ("svc-user".to_owned(), PASSWORD.to_owned()),
            ("svc-user".to_owned(), PASSWORD.to_owned()),
        ]
    );
    assert_eq!(
        credentialed(&w),
        vec!["alpha:system_info 4001", "alpha:system_info 4002"]
    );
    pump(&mut h, 10);

    // What the BMC reported is kept for the table and the search.
    let record = InfoCache::new(&w.paths.inventory_dir())
        .load(&one.id)
        .unwrap()
        .expect("a record for node-1");
    assert_eq!(record.serial.as_deref(), Some("SER-4001"));
    assert!(record.as_of_time().is_some());

    // Typed, used, and in no file: config, inventory, audit log, program log.
    assert!(w.on_disk("svc-user"), "the search does find what is there");
    assert!(w.on_disk("SER-4001"));
    assert!(!w.on_disk(PASSWORD));
    assert_eq!(w.secrets.get(&profile_entry("ops")).unwrap(), None);
}

#[test]
fn declining_the_prompt_sends_nothing_to_the_bmc() {
    let (w, _, _) = prompt_world();
    let mut h = w.ui();
    manage(&mut h, "node-1");
    until(&mut h, "the password is asked for", |h| {
        has(h, Role::PasswordInput, "Password for this run")
    });
    // An empty password cannot be sent.
    assert!(
        h.get_by_role_and_label(Role::Button, "Use password")
            .accesskit_node()
            .is_disabled()
    );
    press(&mut h, "Do not log in");
    for _ in 0..40 {
        h.step();
        std::thread::sleep(Duration::from_millis(8));
    }
    assert!(!has(&h, Role::PasswordInput, "Password for this run"));
    assert_eq!(credentialed(&w), Vec::<String>::new());
    assert_eq!(w.logins(), Vec::<(String, String)>::new());
}

// ------------------------------------------------- the edit dialog, config v2

#[test]
fn the_edit_dialog_saves_the_new_fields_and_an_untouched_edit_keeps_them() {
    let w = World::new();
    let mut h = w.ui();
    press(&mut h, "Add BMC");
    field(&mut h, "Name", "rack-1");
    field(&mut h, "Host", "192.0.2.10");
    field(&mut h, "User name", "operator");
    field(&mut h, "Tags", "prod, db");
    field(&mut h, "Site", "ams");
    field(&mut h, "Rack", "r12");
    field(&mut h, "Unit", "U7");
    field(&mut h, "Asset tag", "AT-9");
    field(&mut h, "Notes", "left of the door");
    choose(&mut h, "Proxy", "Never through a proxy");
    choose(&mut h, "Keyboard layout", "de");
    h.get_by_role_and_label(Role::CheckBox, "Open the console view-only")
        .click();
    pump(&mut h, 3);
    press(&mut h, "Save");

    let check = |cfg: &Config| {
        assert_eq!(cfg.bmcs.len(), 1);
        let b = &cfg.bmcs[0];
        assert_eq!(
            (b.name.as_str(), b.host.as_str(), b.username.as_str()),
            ("rack-1", "192.0.2.10", "operator")
        );
        assert_eq!(b.tags, vec!["prod".to_owned(), "db".to_owned()]);
        assert_eq!(
            (b.site.as_str(), b.rack.as_str(), b.unit.as_str()),
            ("ams", "r12", "U7")
        );
        assert_eq!(
            (b.asset_tag.as_str(), b.notes.as_str()),
            ("AT-9", "left of the door")
        );
        assert_eq!(b.proxy.as_deref(), Some("direct"));
        assert_eq!(b.keyboard_layout.as_deref(), Some("de"));
        assert!(b.view_only);
        assert_eq!(b.profile, None);
    };
    check(&w.saved());
    let id = w.saved().bmcs[0].id.clone();
    drop(h);

    // After a restart: open the dialog, change the name only.
    let mut h = w.ui();
    press(&mut h, "…");
    press(&mut h, "Edit");
    field(&mut h, "Name", "");
    press(&mut h, "Save");
    let cfg = w.saved();
    check(&cfg);
    assert_eq!(cfg.bmcs[0].id, id);

    // And the fields can be cleared again.
    press(&mut h, "…");
    press(&mut h, "Edit");
    retype(&mut h, "Tags", "");
    h.get_by_role_and_label(Role::CheckBox, "Open the console view-only")
        .click();
    pump(&mut h, 2);
    choose(&mut h, "Proxy", "Default route");
    press(&mut h, "Save");
    let cfg = w.saved();
    let b = &cfg.bmcs[0];
    assert_eq!(b.tags, Vec::<String>::new());
    assert!(!b.view_only);
    assert_eq!(b.proxy, None);
    assert_eq!(b.site, "ams");
}

// ------------------------------------------------------------ F13: the log

#[test]
fn the_audit_view_filters_exports_and_says_what_the_log_is_not() {
    let w = World::new();
    let one = bmc("node-1", "192.0.2.1");
    let two = bmc("node-2", "192.0.2.2");
    w.add(&one);
    w.add(&two);
    let log = AuditLog::with_user(&w.paths.audit_file(), "tester");
    let at = |day: u64| SystemTime::UNIX_EPOCH + Duration::from_secs(1_750_000_000 + day * 86_400);
    let events = [
        (AuditEvent::of(Open::Connect, Some(&one)).ok(), 0),
        (
            AuditEvent::of(Open::Power, Some(&one))
                .param("action", "off")
                .ok(),
            1,
        ),
        (
            AuditEvent::of(Open::Power, Some(&two))
                .param("action", "on")
                .ok(),
            2,
        ),
        (AuditEvent::of(Open::Connect, Some(&two)).ok(), 3),
    ];
    for (event, day) in events {
        log.append_at(event, at(day)).unwrap();
    }
    // A line that is no entry: counted, not shown, not fatal.
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(w.paths.audit_file())
            .unwrap();
        writeln!(f, "this is not an entry").unwrap();
    }
    let all = log.read(&Filter::default()).unwrap().entries;
    assert_eq!(all.len(), 4);
    let log_bytes = std::fs::read(w.paths.audit_file()).unwrap();

    let mut h = w.ui();
    section(&mut h, "Audit log");
    assert!(shows(&h, "not tamper-proof"));
    assert!(shows(&h, "local file"));
    assert_eq!(h.state().audit_listed(), &all[..]);
    h.get_by_label("4 entries");
    assert!(shows(&h, "1 lines of the log file are not readable"));

    choose(&mut h, "Action", "power");
    assert_eq!(h.state().audit_listed(), &all[1..3]);
    field(&mut h, "BMC contains", "node-2");
    assert_eq!(h.state().audit_listed(), &all[2..3]);
    h.get_by_label("1 entries");

    // Export what is listed.
    let out = w.outside("audit.csv");
    field(&mut h, "Export the log to file", out.to_str().unwrap());
    press(&mut h, "Export log as CSV");
    let rows = csv(&std::fs::read_to_string(&out).unwrap());
    assert_eq!(rows.len(), 2, "a header and the one listed entry");
    assert_eq!(rows[0].len(), 9);
    assert!(rows[1].contains(&"tester".to_owned()));
    assert!(rows[1].contains(&"node-2".to_owned()));
    assert!(rows[1].contains(&"power".to_owned()));
    assert!(rows[1].contains(&"ok".to_owned()));
    assert!(rows[1].contains(&all[2].time));
    assert!(!rows[1].contains(&"node-1".to_owned()));

    // The export is itself logged; nothing else in the log changed.
    let now = std::fs::read(w.paths.audit_file()).unwrap();
    assert!(now.starts_with(&log_bytes), "the log only grows");
    let exports = w.audit(Action::Export);
    assert_eq!(exports.len(), 1);
    assert_eq!(exports[0].params["what"], "audit-csv");
    assert_eq!(exports[0].params["entries"], 1);
    pump(&mut h, 3);

    // By time: from the third day on, any action, any BMC.
    choose(&mut h, "Action", "any action");
    retype(&mut h, "BMC contains", "");
    let day = &all[2].time[..10];
    field(&mut h, "From", day);
    // The two old entries from that day on, and the export logged just now.
    let listed = h.state().audit_listed();
    assert_eq!(listed.len(), 3);
    assert_eq!(&listed[..2], &all[2..4]);
    assert_eq!(listed[2].action, Action::Export);

    // A time that is none lists nothing and says why.
    field(&mut h, "From", "x");
    assert!(shows(&h, "A time must look like"));
    assert_eq!(h.state().audit_listed().len(), 0);

    // JSON: the same entries as the core writes them.
    retype(&mut h, "From", day);
    let out_json = w.outside("audit.json");
    retype(&mut h, "Export the log to file", out_json.to_str().unwrap());
    let listed = h.state().audit_listed().to_vec();
    press(&mut h, "Export log as JSON");
    assert_eq!(
        std::fs::read_to_string(&out_json).unwrap(),
        audit::to_json(&listed)
    );
    assert_eq!(w.audit(Action::Export).len(), 2);
}
