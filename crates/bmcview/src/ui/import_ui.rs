//! Import and export of entries, the shared catalog file, and finding the
//! type of entries that came without one.

use std::path::Path;
use std::sync::{Arc, mpsc};
use std::time::Duration;

use bmcview_core::audit::{Event, Open};
use bmcview_core::config::Config;
use bmcview_core::guard::AuthGuard;
use bmcview_core::import::{self, ImportError, Mapping, Preview};
use bmcview_core::jobs::{CancelToken, Done, JobOptions, JobRunner, JobTarget, Outcome};
use bmcview_core::tofu::{self, PinStore, PinTrust, Verdict};
use bmcview_driver_api::{Error, ErrorKind, Registry, Target};
use eframe::egui::{self, RichText};

use super::MainUi;
use crate::i18n::{self, tr, tr_args};

/// The fields a column can feed, in the order of the mapping step.
const FIELDS: [&str; 12] = [
    "transfer.field.name",
    "transfer.field.host",
    "transfer.field.port",
    "transfer.field.type",
    "transfer.field.user",
    "transfer.field.profile",
    "transfer.field.tags",
    "transfer.field.site",
    "transfer.field.rack",
    "transfer.field.unit",
    "transfer.field.notes",
    "transfer.field.asset-tag",
];
const HOST: usize = 1;

/// Type detection asks a few BMCs at a time, a little apart.
const DETECT_AT_ONCE: usize = 4;
const DETECT_SPACING: Duration = Duration::from_millis(250);
const DETECT_TIMEOUT: Duration = Duration::from_secs(8);

fn slots(m: &Mapping) -> [Option<String>; 12] {
    [
        m.name.clone(),
        Some(m.host.clone()).filter(|h| !h.is_empty()),
        m.port.clone(),
        m.driver.clone(),
        m.username.clone(),
        m.profile.clone(),
        m.tags.clone(),
        m.site.clone(),
        m.rack.clone(),
        m.unit.clone(),
        m.notes.clone(),
        m.asset_tag.clone(),
    ]
}

fn mapping_of(slots: [Option<String>; 12], host_has_prefix_length: bool) -> Mapping {
    let [
        name,
        host,
        port,
        driver,
        username,
        profile,
        tags,
        site,
        rack,
        unit,
        notes,
        asset_tag,
    ] = slots;
    Mapping {
        name,
        host: host.unwrap_or_default(),
        port,
        driver,
        username,
        profile,
        tags,
        site,
        rack,
        unit,
        notes,
        asset_tag,
        host_has_prefix_length,
    }
}

/// A mapping that names only columns the file has.
fn fitted(mapping: &Mapping, columns: &[String]) -> Mapping {
    let has = |name: &String| columns.iter().any(|c| c.eq_ignore_ascii_case(name.trim()));
    let kept = slots(mapping).map(|slot| slot.filter(has));
    mapping_of(kept, mapping.host_has_prefix_length)
}

/// A file that was read and what an import of it would do.
struct Loaded {
    text: String,
    json: bool,
    columns: Vec<String>,
    /// The file cannot be imported at all.
    refused: Option<String>,
    preview: Option<Preview>,
    stale: bool,
}

enum Found {
    Waiting,
    Running,
    Type(String),
    NotRecognised,
    Failed(ErrorKind),
    NotAsked,
}

enum DetectMsg {
    Started(String),
    Type(String, String),
    NotRecognised(String),
    Done(Vec<(String, Outcome)>),
}

struct Detect {
    rows: Vec<(String, String, Found)>,
    rx: mpsc::Receiver<DetectMsg>,
    cancel: CancelToken,
    running: bool,
}

pub(super) struct Transfer {
    path: String,
    loaded: Option<Loaded>,
    mapping: Mapping,
    message: Option<String>,
    export_path: String,
    catalog_path: String,
    detect: Option<Detect>,
}

impl Transfer {
    pub fn new(config: &Config) -> Self {
        Self {
            path: String::new(),
            loaded: None,
            mapping: Mapping::standard(),
            message: None,
            export_path: String::new(),
            catalog_path: config.settings.catalog.clone().unwrap_or_default(),
            detect: None,
        }
    }
}

fn import_error(e: &ImportError) -> String {
    match e {
        ImportError::Secret { line, column } => tr_args(
            "transfer.error.secret",
            &[("column", column), ("line", &line.to_string())],
        ),
        ImportError::NoHostColumn(_) => tr("transfer.error.no-host"),
        ImportError::Empty => tr("transfer.error.empty"),
        ImportError::Syntax { .. } => e.to_string(),
    }
}

/// Which installed driver recognises the BMC at `host:port`. No login: the
/// drivers' unauthenticated probe only.
async fn recognise(
    registry: Registry,
    pins: Arc<PinStore>,
    host: String,
    port: u16,
) -> Result<Option<String>, Error> {
    let endpoint = tofu::endpoint(&host, port);
    // A certificate the user has not trusted yet is accepted for these
    // probes only, in a store that is dropped with them: nothing is pinned.
    // A BMC with a pin is held to it.
    let trust = if pins.get(&endpoint).is_some() {
        pins
    } else {
        let scratch = Arc::new(PinStore::in_memory());
        let verdict = tofu::check(scratch.clone(), &host, port, DETECT_TIMEOUT)
            .await
            .map_err(|e| {
                let kind = match e {
                    tofu::TofuError::Timeout { .. } => ErrorKind::Timeout,
                    tofu::TofuError::Tls { .. } => ErrorKind::Protocol,
                    tofu::TofuError::NoCommonEncryption { .. } => ErrorKind::Unsupported,
                    tofu::TofuError::Connect { .. } => ErrorKind::Unreachable,
                    _ => ErrorKind::Local,
                };
                Error::new(kind, e.to_string())
            })?;
        let fingerprint = match verdict {
            Verdict::Trusted { fingerprint } | Verdict::NewCertificate { fingerprint } => {
                fingerprint
            }
            Verdict::CertificateChanged { presented, .. } => presented,
        };
        scratch
            .trust(&endpoint, &fingerprint)
            .map_err(|e| Error::new(ErrorKind::Local, e.to_string()))?;
        scratch
    };
    let target = Target::new(host, port, Arc::new(PinTrust(trust)));
    let mut first_error = None;
    for driver in registry.iter() {
        match tokio::time::timeout(DETECT_TIMEOUT, driver.probe(&target)).await {
            Ok(Ok(Some(_))) => return Ok(Some(driver.descriptor().id.to_owned())),
            Ok(Ok(None)) => {}
            Ok(Err(e)) => {
                first_error.get_or_insert(e);
            }
            Err(_) => {
                first_error.get_or_insert(Error::new(ErrorKind::Timeout, String::new()));
            }
        }
    }
    match first_error {
        Some(e) if matches!(e.kind, ErrorKind::Certificate | ErrorKind::Unreachable) => Err(e),
        _ => Ok(None),
    }
}

/// Writes a new file; an existing one is never written over.
pub(super) fn write_new(path: &str, content: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(Path::new(path))?;
    file.write_all(content.as_bytes())?;
    file.sync_all()
}

impl MainUi {
    /// True while type detection is under way.
    #[doc(hidden)]
    pub fn detecting(&self) -> bool {
        self.inv.transfer.detect.as_ref().is_some_and(|d| d.running)
    }

    fn read_import_file(&mut self) {
        let t = &mut self.inv.transfer;
        t.message = None;
        t.loaded = None;
        let path = t.path.trim().to_owned();
        let text = match std::fs::read_to_string(Path::new(&path)) {
            Ok(text) => text,
            Err(e) => {
                t.message = Some(tr_args(
                    "transfer.error.read",
                    &[("path", &path), ("error", &e.to_string())],
                ));
                return;
            }
        };
        let json = Path::new(&path)
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("json"));
        let mut loaded = Loaded {
            text,
            json,
            columns: Vec::new(),
            refused: None,
            preview: None,
            stale: true,
        };
        if !json {
            match import::csv_columns(&loaded.text) {
                Ok(columns) => {
                    // Start from the preset the file fits best.
                    let fits = |m: &Mapping| slots(&fitted(m, &columns)).iter().flatten().count();
                    let (standard, netbox) = (Mapping::standard(), Mapping::netbox());
                    let best = if fits(&netbox) > fits(&standard) {
                        netbox
                    } else {
                        standard
                    };
                    t.mapping = fitted(&best, &columns);
                    loaded.columns = columns;
                }
                Err(e) => loaded.refused = Some(import_error(&e)),
            }
        }
        t.loaded = Some(loaded);
    }

    fn refresh_preview(&mut self) {
        let t = &mut self.inv.transfer;
        let Some(loaded) = &mut t.loaded else {
            return;
        };
        if !loaded.stale || loaded.refused.is_some() {
            return;
        }
        loaded.stale = false;
        let result = if loaded.json {
            import::preview_json(&loaded.text, &self.config)
        } else {
            import::preview_csv(&loaded.text, &t.mapping, &self.config)
        };
        match result {
            Ok(preview) => {
                loaded.preview = Some(preview);
                t.message = None;
            }
            Err(e @ ImportError::Secret { .. }) => {
                loaded.preview = None;
                loaded.refused = Some(import_error(&e));
            }
            Err(e) => {
                loaded.preview = None;
                t.message = Some(import_error(&e));
            }
        }
    }

    fn apply_import(&mut self) {
        let Some(preview) = self
            .inv
            .transfer
            .loaded
            .as_ref()
            .and_then(|l| l.preview.clone())
        else {
            return;
        };
        let file = self.inv.transfer.path.trim().to_owned();
        match import::apply(&preview, &mut self.config) {
            Ok(count) => {
                self.save_config();
                self.shared.audit(
                    Event::of(Open::Import, None)
                        .param("file", file)
                        .param("entries", count)
                        .ok(),
                );
                let t = &mut self.inv.transfer;
                t.loaded = None;
                t.message = Some(tr_args(
                    "transfer.imported",
                    &[("count", &count.to_string())],
                ));
            }
            Err(e) => self.inv.transfer.message = Some(e.to_string()),
        }
    }

    /// Writes `content` to the export path; never over an existing file.
    fn export(&mut self, content: String, what: &str, count: usize) {
        let path = self.inv.transfer.export_path.trim().to_owned();
        let written = write_new(&path, &content);
        self.inv.transfer.message = Some(match written {
            Ok(()) => {
                self.shared.audit(
                    Event::of(Open::Export, None)
                        .param("file", path.as_str())
                        .param("what", what)
                        .param("entries", count)
                        .ok(),
                );
                tr_args(
                    "transfer.exported",
                    &[("count", &count.to_string()), ("path", &path)],
                )
            }
            Err(e) => tr_args(
                "transfer.error.write",
                &[("path", &path), ("error", &e.to_string())],
            ),
        });
    }

    fn start_detect(&mut self) {
        let entries: Vec<(String, String, String, u16)> = self
            .config
            .bmcs
            .iter()
            .filter(|b| b.driver.is_empty() && b.proxy.is_none())
            .map(|b| {
                (
                    b.id.clone(),
                    b.title().to_owned(),
                    b.host.clone(),
                    self.shared.port_of(b),
                )
            })
            .collect();
        if entries.is_empty() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        let cancel = CancelToken::new();
        let targets: Vec<JobTarget> = entries
            .iter()
            .map(|(id, title, _, _)| JobTarget {
                bmc_id: id.clone(),
                label: title.clone(),
                // No login: nothing for the login guard to watch.
                key: None,
            })
            .collect();
        let rows = entries
            .iter()
            .map(|(id, title, _, _)| (id.clone(), title.clone(), Found::Waiting))
            .collect();
        let where_: Arc<std::collections::HashMap<String, (String, u16)>> = Arc::new(
            entries
                .into_iter()
                .map(|(id, _, host, port)| (id, (host, port)))
                .collect(),
        );
        let (registry, pins) = (self.shared.registry.clone(), self.shared.pins.clone());
        let ctx = self.inv.ctx.clone();
        let wake = move || {
            if let Some(ctx) = &ctx {
                ctx.request_repaint();
            }
        };
        let stop = cancel.clone();
        self.deps.runtime.spawn(async move {
            let runner = JobRunner::new(Arc::new(AuthGuard::new()));
            let options = JobOptions {
                concurrency: DETECT_AT_ONCE,
                stagger: DETECT_SPACING,
                canary: false,
                halt_on_failure: false,
                block: None,
            };
            let report = tx.clone();
            let woken = wake.clone();
            let results = runner
                .run(targets, options, stop, None, move |target| {
                    let (registry, pins) = (registry.clone(), pins.clone());
                    let (report, wake) = (report.clone(), woken.clone());
                    let place = where_.get(&target.bmc_id).cloned();
                    async move {
                        let id = target.bmc_id;
                        let Some((host, port)) = place else {
                            return Ok(Done::Done);
                        };
                        let _ = report.send(DetectMsg::Started(id.clone()));
                        wake();
                        let found = recognise(registry, pins, host, port).await;
                        let done = match found {
                            Ok(Some(driver)) => {
                                let _ = report.send(DetectMsg::Type(id, driver));
                                Ok(Done::Done)
                            }
                            Ok(None) => {
                                let _ = report.send(DetectMsg::NotRecognised(id));
                                Ok(Done::Done)
                            }
                            Err(e) => Err(e),
                        };
                        wake();
                        done
                    }
                })
                .await;
            let _ = tx.send(DetectMsg::Done(
                results
                    .into_iter()
                    .map(|r| (r.target.bmc_id, r.outcome))
                    .collect(),
            ));
            wake();
        });
        self.inv.transfer.detect = Some(Detect {
            rows,
            rx,
            cancel,
            running: true,
        });
    }

    /// Takes what detection found so far; a found type is saved at once.
    pub(super) fn drain_detect(&mut self) {
        let Some(detect) = &mut self.inv.transfer.detect else {
            return;
        };
        let mut found = Vec::new();
        while let Ok(msg) = detect.rx.try_recv() {
            let mut set = |id: &str, state: Found| {
                if let Some(row) = detect.rows.iter_mut().find(|r| r.0 == id) {
                    row.2 = state;
                }
            };
            match msg {
                DetectMsg::Started(id) => set(&id, Found::Running),
                DetectMsg::NotRecognised(id) => set(&id, Found::NotRecognised),
                DetectMsg::Type(id, driver) => {
                    set(&id, Found::Type(driver.clone()));
                    found.push((id, driver));
                }
                DetectMsg::Done(results) => {
                    for (id, outcome) in results {
                        match outcome {
                            Outcome::Failed { kind, .. } => set(&id, Found::Failed(kind)),
                            Outcome::Cancelled | Outcome::NotRun(_) => set(&id, Found::NotAsked),
                            Outcome::Ok | Outcome::Skipped(_) => {}
                        }
                    }
                    detect.running = false;
                }
            }
        }
        let mut changed = false;
        for (id, driver) in found {
            // Only an entry that still has no type: the user may have set
            // one in the meantime.
            if let Some(mut bmc) = self.config.get(&id).cloned()
                && bmc.driver.is_empty()
            {
                bmc.driver = driver;
                changed |= self.config.upsert(bmc).is_ok();
            }
        }
        if changed {
            self.save_config();
        }
    }

    pub(super) fn transfer_view(&mut self, ui: &mut egui::Ui) {
        self.refresh_preview();
        egui::ScrollArea::vertical()
            .auto_shrink(false)
            .show(ui, |ui| {
                ui.add_space(4.0);
                if let Some(message) = self.inv.transfer.message.clone() {
                    ui.colored_label(ui.visuals().warn_fg_color, message);
                    ui.add_space(4.0);
                }
                self.import_part(ui);
                ui.separator();
                self.detect_part(ui);
                ui.separator();
                self.export_part(ui);
                ui.separator();
                self.catalog_part(ui);
            });
    }

    fn import_part(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new(tr("transfer.import-title")).strong());
        ui.label(RichText::new(tr("transfer.import-about")).weak());
        let mut read = false;
        ui.horizontal(|ui| {
            let l = ui.label(tr("transfer.import-path"));
            ui.add(
                egui::TextEdit::singleline(&mut self.inv.transfer.path)
                    .hint_text(tr("transfer.path-hint"))
                    .desired_width(420.0),
            )
            .labelled_by(l.id);
            let usable = !self.inv.transfer.path.trim().is_empty();
            read = ui
                .add_enabled(usable, egui::Button::new(tr("transfer.read")))
                .clicked();
        });
        if read {
            self.read_import_file();
            self.refresh_preview();
        }
        let t = &mut self.inv.transfer;
        let Some(loaded) = &mut t.loaded else {
            return;
        };
        if let Some(refused) = &loaded.refused {
            // Nothing of such a file is taken, so no import is offered.
            ui.colored_label(ui.visuals().error_fg_color, refused);
            return;
        }
        if !loaded.json {
            ui.add_space(4.0);
            ui.label(tr("transfer.mapping"));
            ui.horizontal(|ui| {
                if ui.button(tr("transfer.preset-standard")).clicked() {
                    t.mapping = fitted(&Mapping::standard(), &loaded.columns);
                    loaded.stale = true;
                }
                if ui.button(tr("transfer.preset-netbox")).clicked() {
                    t.mapping = fitted(&Mapping::netbox(), &loaded.columns);
                    loaded.stale = true;
                }
            });
            let before = t.mapping.clone();
            let mut chosen = slots(&t.mapping);
            let mut prefix = t.mapping.host_has_prefix_length;
            egui::Grid::new("mapping")
                .num_columns(4)
                .spacing([12.0, 4.0])
                .show(ui, |ui| {
                    for (i, key) in FIELDS.iter().enumerate() {
                        let l = ui.label(tr(key));
                        let text = match &chosen[i] {
                            Some(column) => column.clone(),
                            None if i == HOST => tr("transfer.column-needed"),
                            None => tr("transfer.column-none"),
                        };
                        egui::ComboBox::from_id_salt(("mapping", i))
                            .selected_text(text)
                            .width(180.0)
                            .show_ui(ui, |ui| {
                                ui.selectable_value(
                                    &mut chosen[i],
                                    None,
                                    tr("transfer.column-none"),
                                );
                                for column in &loaded.columns {
                                    ui.selectable_value(
                                        &mut chosen[i],
                                        Some(column.clone()),
                                        column.as_str(),
                                    );
                                }
                            })
                            .response
                            .labelled_by(l.id);
                        if i % 2 == 1 {
                            ui.end_row();
                        }
                    }
                });
            ui.checkbox(&mut prefix, tr("transfer.prefix-length"));
            t.mapping = mapping_of(chosen, prefix);
            if t.mapping != before {
                loaded.stale = true;
            }
        }
        let Some(preview) = &loaded.preview else {
            return;
        };
        ui.add_space(4.0);
        ui.label(tr_args(
            "transfer.preview",
            &[
                ("rows", &preview.rows.len().to_string()),
                ("errors", &preview.errors.len().to_string()),
            ],
        ));
        let row_height = ui.text_style_height(&egui::TextStyle::Body);
        if !preview.errors.is_empty() {
            egui::ScrollArea::vertical()
                .id_salt("import-errors")
                .max_height(110.0)
                .show_rows(ui, row_height, preview.errors.len(), |ui, range| {
                    for e in &preview.errors[range] {
                        ui.colored_label(
                            ui.visuals().error_fg_color,
                            tr_args(
                                "transfer.row-error",
                                &[("line", &e.line.to_string()), ("message", &e.message)],
                            ),
                        );
                    }
                });
        }
        egui::ScrollArea::vertical()
            .id_salt("import-rows")
            .max_height(160.0)
            .show_rows(ui, row_height, preview.rows.len(), |ui, range| {
                for row in &preview.rows[range] {
                    let b = &row.bmc;
                    let line = row.line.to_string();
                    let cells = [
                        line.as_str(),
                        b.title(),
                        b.host.as_str(),
                        b.site.as_str(),
                        b.rack.as_str(),
                    ];
                    ui.label(RichText::new(cells.join("   ")).weak());
                }
            });
        let count = preview.rows.len();
        let label = tr_args("transfer.import", &[("count", &count.to_string())]);
        if ui
            .add_enabled(count > 0, egui::Button::new(label))
            .clicked()
        {
            self.apply_import();
        }
    }

    fn detect_part(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new(tr("transfer.detect-title")).strong());
        ui.label(RichText::new(tr("transfer.detect-about")).weak());
        let untyped = self
            .config
            .bmcs
            .iter()
            .filter(|b| b.driver.is_empty() && b.proxy.is_none())
            .count();
        let running = self.detecting();
        ui.horizontal(|ui| {
            let label = tr_args("transfer.detect", &[("count", &untyped.to_string())]);
            if ui
                .add_enabled(untyped > 0 && !running, egui::Button::new(label))
                .clicked()
            {
                self.start_detect();
            }
            if running
                && ui.button(tr("transfer.detect-stop")).clicked()
                && let Some(d) = &self.inv.transfer.detect
            {
                d.cancel.cancel();
            }
        });
        let Some(detect) = &self.inv.transfer.detect else {
            return;
        };
        let registry = &self.deps.registry;
        let row_height = ui.text_style_height(&egui::TextStyle::Body);
        egui::ScrollArea::vertical()
            .id_salt("detect-rows")
            .max_height(160.0)
            .show_rows(ui, row_height, detect.rows.len(), |ui, range| {
                for (_, title, state) in &detect.rows[range] {
                    let text = match state {
                        Found::Waiting => tr("transfer.detect-waiting"),
                        Found::Running => tr("transfer.detect-running"),
                        Found::Type(id) => registry
                            .get(id)
                            .map(|d| d.descriptor().name.to_owned())
                            .unwrap_or_else(|| id.clone()),
                        Found::NotRecognised => tr("transfer.detect-unknown"),
                        Found::Failed(kind) => i18n::error_title(*kind),
                        Found::NotAsked => tr("transfer.detect-not-asked"),
                    };
                    ui.label([title.as_str(), text.as_str()].join("   "));
                }
            });
    }

    fn export_part(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new(tr("transfer.export-title")).strong());
        ui.label(RichText::new(tr("transfer.export-about")).weak());
        ui.horizontal(|ui| {
            let l = ui.label(tr("transfer.export-path"));
            ui.add(
                egui::TextEdit::singleline(&mut self.inv.transfer.export_path)
                    .hint_text(tr("transfer.path-hint"))
                    .desired_width(420.0),
            )
            .labelled_by(l.id);
        });
        let usable = !self.inv.transfer.export_path.trim().is_empty();
        let mut job = None;
        ui.horizontal_wrapped(|ui| {
            ui.add_enabled_ui(usable, |ui| {
                if ui.button(tr("transfer.export-csv")).clicked() {
                    job = Some(0);
                }
                if ui.button(tr("transfer.export-json")).clicked() {
                    job = Some(1);
                }
                if ui.button(tr("transfer.export-table")).clicked() {
                    job = Some(2);
                }
            });
        });
        match job {
            Some(0) => {
                let text = import::export_csv(&self.config.bmcs);
                self.export(text, "entries-csv", self.config.bmcs.len());
            }
            Some(1) => {
                let text = import::export_json(&self.config.bmcs);
                self.export(text, "entries-json", self.config.bmcs.len());
            }
            Some(_) => {
                // The table as the list shows it now: same entries, same
                // order, shared ones included.
                self.update_view();
                let all = self.inv.merged.bmcs();
                let listed: Vec<_> = self
                    .inv
                    .visible
                    .iter()
                    .filter_map(|i| all.get(*i))
                    .collect();
                let count = listed.len();
                let text = import::export_inventory_csv(listed, &self.inv.info);
                self.export(text, "inventory-csv", count);
            }
            None => {}
        }
    }

    fn catalog_part(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new(tr("catalog.title")).strong());
        ui.label(RichText::new(tr("catalog.about")).weak());
        let mut set = false;
        let mut again = false;
        ui.horizontal(|ui| {
            let l = ui.label(tr("catalog.path"));
            ui.add(
                egui::TextEdit::singleline(&mut self.inv.transfer.catalog_path)
                    .hint_text(tr("transfer.path-hint"))
                    .desired_width(420.0),
            )
            .labelled_by(l.id);
            set = ui.button(tr("catalog.use")).clicked();
            again = ui.button(tr("catalog.read-again")).clicked();
        });
        if set {
            let path = self.inv.transfer.catalog_path.trim().to_owned();
            let path = (!path.is_empty()).then_some(path);
            if self.config.settings.catalog != path {
                self.config.settings.catalog = path;
                self.save_config();
            }
            self.inv.recheck_catalog();
        }
        if again {
            self.inv.reread_catalog();
        }
        if let Some(e) = &self.inv.catalog_error {
            ui.colored_label(ui.visuals().error_fg_color, e);
        } else if self.config.settings.catalog.is_some() {
            let shared = self
                .inv
                .merged
                .bmcs()
                .iter()
                .filter(|b| self.inv.merged.is_shared(&b.id))
                .count();
            ui.label(tr_args("catalog.in-use", &[("count", &shared.to_string())]));
        }
        for warning in &self.inv.merged.warnings {
            ui.colored_label(ui.visuals().warn_fg_color, warning);
        }
    }
}
