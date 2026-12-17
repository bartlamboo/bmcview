//! The settings window: what is set up once. A general page (theme, what
//! the list does by itself, where a console opens), a page for the console (idle
//! time, typing pace, folders, macros and the secrets that can be typed)
//! and the pages for the network, the credential profiles, import and
//! export, and the servers.

use std::path::Path;

use bmcview_core::config::Theme;
use bmcview_core::consoleprefs::{
    ConsolePrefs, TYPING_NORMAL_MS, TYPING_SLOW_MS, UserMacro, typed_entry, typed_name_ok,
};
use bmcview_core::macros;
use bmcview_core::secrets::Secret;
use eframe::egui::{self, RichText};

use super::MainUi;
use super::tools;
use crate::i18n::{tr, tr_args};

/// The longest idle time that can be set: a day.
const IDLE_MAX_MINUTES: u32 = 24 * 60;
/// The slowest typing that can be set, per key.
const TYPING_MAX_MS: u32 = 1000;

/// The pages of the settings window.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Tab {
    General,
    Console,
    Network,
    Profiles,
    Transfer,
    Servers,
}

const TABS: [(Tab, &str); 6] = [
    (Tab::General, "prefs.tab-general"),
    (Tab::Console, "prefs.tab-console"),
    (Tab::Network, "sidebar.network"),
    (Tab::Profiles, "sidebar.profiles"),
    (Tab::Transfer, "sidebar.transfer"),
    (Tab::Servers, "sidebar.remote"),
];

const THEMES: [(Theme, &str); 3] = [
    (Theme::System, "settings.theme-system"),
    (Theme::Dark, "settings.theme-dark"),
    (Theme::Light, "settings.theme-light"),
];

pub(super) struct Settings {
    tab: Tab,
    idle: String,
    typing: String,
    screenshots: String,
    recordings: String,
    error: Option<String>,
    macro_name: String,
    macro_steps: String,
    macro_error: Option<String>,
    secret_name: String,
    secret_value: String,
    secret_error: Option<String>,
}

impl Settings {
    pub fn new(prefs: &ConsolePrefs) -> Self {
        Self {
            tab: Tab::General,
            idle: prefs.idle_minutes.to_string(),
            typing: prefs.typing_ms.to_string(),
            screenshots: prefs.screenshot_dir.clone().unwrap_or_default(),
            recordings: prefs.recording_dir.clone().unwrap_or_default(),
            error: None,
            macro_name: String::new(),
            macro_steps: String::new(),
            macro_error: None,
            secret_name: String::new(),
            secret_value: String::new(),
            secret_error: None,
        }
    }
}

/// A whole number from a text field, within its bounds.
fn number(text: &str, max: u32) -> Option<u32> {
    text.trim().parse::<u32>().ok().filter(|n| *n <= max)
}

fn folder(text: &str) -> Option<String> {
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

fn field(ui: &mut egui::Ui, label: String, text: &mut String, width: f32) {
    let label = ui.label(label);
    ui.add(egui::TextEdit::singleline(text).desired_width(width))
        .labelled_by(label.id);
    ui.end_row();
}

enum Change {
    None,
    Save,
    AddMacro,
    RemoveMacro(usize),
    AddSecret,
    RemoveSecret(String),
    Play(std::path::PathBuf),
}

impl MainUi {
    pub(super) fn open_console_settings(&mut self) {
        self.open_settings(Tab::Console);
    }

    /// Opens the settings window on the page it showed last; the general
    /// page the first time.
    pub(super) fn open_settings_window(&mut self) {
        let tab = self.cx.settings.as_ref().map_or(Tab::General, |s| s.tab);
        self.open_settings(tab);
    }

    /// Opens the settings window on this page. A window that is open
    /// already keeps what was typed in it.
    pub(super) fn open_settings(&mut self, tab: Tab) {
        let form = self
            .cx
            .settings
            .get_or_insert_with(|| Settings::new(&self.config.console));
        form.tab = tab;
        // Also when it is open already: it may lie behind another window.
        self.cx.settings_front = true;
    }

    /// Closes the settings window. For tests.
    #[doc(hidden)]
    pub fn close_settings(&mut self) {
        self.cx.settings = None;
    }

    fn settings_dialog_pending(&self) -> bool {
        self.profile_dialog_pending() || self.proxy_dialog_pending() || self.remote_dialog_pending()
    }

    fn settings_dialogs(&mut self, ctx: &egui::Context) {
        self.profile_dialogs(ctx);
        self.proxy_dialogs(ctx);
        self.remote_frame(ctx);
    }

    /// The dialogs of the settings pages, in the main window: unless they
    /// were asked for in the settings window, which then draws them itself
    /// (in the main window they would open behind it).
    pub(super) fn settings_dialogs_frame(&mut self, ctx: &egui::Context) {
        let pending = self.settings_dialog_pending();
        if pending && !self.cx.settings_dialog_was_pending {
            self.cx.settings_dialogs = self.cx.settings_focused;
        }
        if !pending || self.cx.settings.is_none() {
            self.cx.settings_dialogs = false;
        }
        self.cx.settings_dialog_was_pending = pending;
        if !self.cx.settings_dialogs {
            self.settings_dialogs(ctx);
        }
    }

    pub(super) fn settings_window(&mut self, ctx: &egui::Context) {
        let Some(mut form) = self.cx.settings.take() else {
            self.cx.settings_focused = false;
            return;
        };
        let mut change = Change::None;
        let front = std::mem::take(&mut self.cx.settings_front);
        let open = super::side::show(
            ctx,
            super::side::SETTINGS,
            tr("prefs.title"),
            [860.0, 680.0],
            front,
            |ui| {
                self.cx.settings_focused = ui.input(|i| i.viewport().focused) == Some(true);
                ui.horizontal(|ui| {
                    for (tab, key) in TABS {
                        ui.selectable_value(&mut form.tab, tab, tr(key));
                    }
                });
                ui.separator();
                if let Some(text) = self.notice.clone() {
                    ui.horizontal_wrapped(|ui| {
                        ui.colored_label(ui.visuals().warn_fg_color, text);
                    });
                    ui.separator();
                }
                match form.tab {
                    Tab::General => self.general_page(ui),
                    Tab::Console => self.console_page(ui, &mut form, &mut change),
                    Tab::Network => self.network_view(ui),
                    Tab::Profiles => self.profiles_view(ui),
                    Tab::Transfer => self.transfer_view(ui),
                    Tab::Servers => self.remote_view(ui),
                }
                if self.cx.settings_dialogs {
                    let ctx = ui.ctx().clone();
                    self.settings_dialogs(&ctx);
                }
            },
        );
        match change {
            Change::None => {}
            Change::Save => self.save_console_settings(&mut form),
            Change::AddMacro => self.add_macro(&mut form),
            Change::RemoveMacro(i) => {
                if i < self.config.console.macros.len() {
                    self.config.console.macros.remove(i);
                    self.save_config();
                }
            }
            Change::AddSecret => self.add_secret(&mut form),
            Change::RemoveSecret(name) => self.remove_secret(&name, &mut form),
            Change::Play(path) => self.open_player(&path),
        }
        if open {
            self.cx.settings = Some(form);
        }
    }

    /// What is chosen once for the whole program. Every choice is saved
    /// when it is made.
    fn general_page(&mut self, ui: &mut egui::Ui) {
        let before = self.config.settings.clone();
        let settings = &mut self.config.settings;
        let mut tabs_changed = false;
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.label(RichText::new(tr("settings.theme")).strong());
            ui.horizontal(|ui| {
                for (theme, key) in THEMES {
                    ui.radio_value(&mut settings.theme, theme, tr(key));
                }
            });
            ui.add_space(10.0);
            ui.separator();
            ui.add_space(6.0);
            let mut check = !settings.background_check_off;
            ui.checkbox(&mut check, tr("settings.background-check"));
            settings.background_check_off = !check;
            ui.label(RichText::new(tr("settings.background-check-hover")).weak());
            ui.add_space(8.0);
            ui.checkbox(&mut settings.thumbnails, tr("settings.thumbnails"));
            ui.label(RichText::new(tr("settings.thumbnails-about")).weak());
            ui.add_space(8.0);
            tabs_changed = ui
                .checkbox(&mut settings.console_tabs, tr("settings.console-tabs"))
                .changed();
            ui.label(RichText::new(tr("settings.console-tabs-hover")).weak());
            ui.add_space(8.0);
            ui.checkbox(
                &mut settings.close_disconnects,
                tr("settings.close-disconnects"),
            );
            ui.label(RichText::new(tr("settings.close-disconnects-hover")).weak());
            ui.add_space(8.0);
            let mut check = !settings.update_check_off;
            ui.checkbox(&mut check, tr("settings.update-check"));
            settings.update_check_off = !check;
            ui.label(RichText::new(tr("settings.update-check-about")).weak());
        });
        if tabs_changed {
            self.cx.tab = None;
        }
        if self.config.settings != before {
            self.save_config();
        }
    }

    fn console_page(&self, ui: &mut egui::Ui, form: &mut Settings, change: &mut Change) {
        let prefs = &self.config.console;
        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("console-prefs")
                .num_columns(2)
                .show(ui, |ui| {
                    field(ui, tr("prefs.idle"), &mut form.idle, 60.0);
                    field(ui, tr("prefs.typing"), &mut form.typing, 60.0);
                    ui.label("");
                    ui.horizontal(|ui| {
                        if ui.button(tr("prefs.typing-normal")).clicked() {
                            form.typing = TYPING_NORMAL_MS.to_string();
                        }
                        if ui.button(tr("prefs.typing-slow")).clicked() {
                            form.typing = TYPING_SLOW_MS.to_string();
                        }
                    });
                    ui.end_row();
                    field(ui, tr("prefs.screenshots"), &mut form.screenshots, 320.0);
                    field(ui, tr("prefs.recordings"), &mut form.recordings, 320.0);
                });
            ui.label(RichText::new(tr("prefs.idle-note")).weak());
            ui.label(RichText::new(tr("prefs.recording-note")).weak());
            if let Some(error) = &form.error {
                ui.colored_label(ui.visuals().error_fg_color, error);
            }
            if ui.button(tr("button.save")).clicked() {
                *change = Change::Save;
            }

            ui.separator();
            ui.label(RichText::new(tr("prefs.macros")).strong());
            ui.label(RichText::new(tr("prefs.macros-note")).weak());
            for (i, m) in prefs.macros.iter().enumerate() {
                ui.horizontal_wrapped(|ui| {
                    ui.label(&m.name);
                    ui.label(RichText::new(m.steps.join(" / ")).weak());
                    let remove = tr_args("prefs.macro-remove", &[("name", &m.name)]);
                    if ui.small_button(remove).clicked() {
                        *change = Change::RemoveMacro(i);
                    }
                });
            }
            let label = ui.label(tr("prefs.macro-name"));
            ui.add(egui::TextEdit::singleline(&mut form.macro_name).desired_width(240.0))
                .labelled_by(label.id);
            let label = ui.label(tr("prefs.macro-steps"));
            ui.add(
                egui::TextEdit::multiline(&mut form.macro_steps)
                    .desired_rows(3)
                    .desired_width(360.0),
            )
            .labelled_by(label.id);
            if let Some(error) = &form.macro_error {
                ui.colored_label(ui.visuals().error_fg_color, error);
            }
            if ui.button(tr("prefs.macro-add")).clicked() {
                *change = Change::AddMacro;
            }

            ui.separator();
            ui.label(RichText::new(tr("prefs.secrets")).strong());
            ui.label(RichText::new(tr("prefs.secrets-note")).weak());
            for name in &prefs.secrets {
                ui.horizontal_wrapped(|ui| {
                    ui.label(name);
                    let remove = tr_args("prefs.secret-remove", &[("name", name)]);
                    if ui.small_button(remove).clicked() {
                        *change = Change::RemoveSecret(name.clone());
                    }
                });
            }
            let label = ui.label(tr("prefs.secret-name"));
            ui.add(egui::TextEdit::singleline(&mut form.secret_name).desired_width(240.0))
                .labelled_by(label.id);
            let label = ui.label(tr("prefs.secret-value"));
            ui.add(
                egui::TextEdit::singleline(&mut form.secret_value)
                    .password(true)
                    .desired_width(240.0),
            )
            .labelled_by(label.id);
            if let Some(error) = &form.secret_error {
                ui.colored_label(ui.visuals().error_fg_color, error);
            }
            if ui.button(tr("prefs.secret-add")).clicked() {
                *change = Change::AddSecret;
            }

            if let Some(dir) = prefs.recording_dir.as_deref() {
                let found = tools::recordings_in(Path::new(dir));
                if !found.is_empty() {
                    ui.separator();
                    ui.label(RichText::new(tr("prefs.recorded")).strong());
                }
                for path in found {
                    let name = path
                        .file_name()
                        .map(|n| n.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    if ui.button(name).clicked() {
                        *change = Change::Play(path);
                    }
                }
            }
        });
    }

    fn save_console_settings(&mut self, form: &mut Settings) {
        let (Some(idle), Some(typing)) = (
            number(&form.idle, IDLE_MAX_MINUTES),
            number(&form.typing, TYPING_MAX_MS),
        ) else {
            form.error = Some(tr_args(
                "prefs.bad-number",
                &[
                    ("idle", &IDLE_MAX_MINUTES.to_string()),
                    ("typing", &TYPING_MAX_MS.to_string()),
                ],
            ));
            return;
        };
        form.error = None;
        let prefs = &mut self.config.console;
        prefs.idle_minutes = idle;
        prefs.typing_ms = typing;
        prefs.screenshot_dir = folder(&form.screenshots);
        prefs.recording_dir = folder(&form.recordings);
        self.save_config();
    }

    fn add_macro(&mut self, form: &mut Settings) {
        let name = form.macro_name.trim().to_owned();
        let steps: Vec<String> = form
            .macro_steps
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_owned)
            .collect();
        let taken = self.config.console.macros.iter().any(|m| m.name == name);
        let checked = if name.is_empty() || taken {
            Err(tr("prefs.macro-name-bad"))
        } else {
            macros::parse(&name, &steps).map(|_| ())
        };
        match checked {
            Ok(()) => {
                self.config.console.macros.push(UserMacro { name, steps });
                self.save_config();
                form.macro_name.clear();
                form.macro_steps.clear();
                form.macro_error = None;
            }
            Err(error) => form.macro_error = Some(error),
        }
    }

    fn add_secret(&mut self, form: &mut Settings) {
        let name = form.secret_name.trim().to_owned();
        let taken = self.config.console.secrets.contains(&name);
        if !typed_name_ok(&name) || taken {
            form.secret_error = Some(tr("prefs.secret-name-bad"));
            return;
        }
        if form.secret_value.is_empty() {
            form.secret_error = Some(tr("prefs.secret-empty"));
            return;
        }
        let value = Secret::new(std::mem::take(&mut form.secret_value));
        match self.deps.secrets.set(&typed_entry(&name), &value) {
            Ok(()) => {
                self.config.console.secrets.push(name);
                self.save_config();
                form.secret_name.clear();
                form.secret_error = None;
            }
            Err(e) => {
                form.secret_error =
                    Some(tr_args("prefs.secret-failed", &[("error", &e.to_string())]));
            }
        }
    }

    fn remove_secret(&mut self, name: &str, form: &mut Settings) {
        match self.deps.secrets.delete(&typed_entry(name)) {
            Ok(_) => {
                self.config.console.secrets.retain(|n| n != name);
                self.save_config();
                form.secret_error = None;
            }
            Err(e) => {
                form.secret_error =
                    Some(tr_args("prefs.secret-failed", &[("error", &e.to_string())]));
            }
        }
    }
}
