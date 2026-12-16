//! Credential profiles: one user name and password for many BMCs. The view
//! that manages them, and the question for a password that is asked for at
//! first use and kept in memory only.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, mpsc};

use bmcview_core::config::{Bmc, DEFAULT_COMMAND_TIMEOUT_SECS, Profile, Source};
use bmcview_core::credentials::{PromptRequest, Prompter, guard_key, profile_entry};
use bmcview_core::secrets::Secret;
use eframe::egui::{self, RichText};

use super::MainUi;
use crate::i18n::{tr, tr_args};

type Wake = Arc<Mutex<Option<egui::Context>>>;

/// One open question. Dropping it answers "cancelled".
struct Ask {
    request: PromptRequest,
    reply: mpsc::Sender<Option<Secret>>,
}

/// Hands the resolver's question to the window and waits for the answer.
pub(super) struct UiPrompter {
    tx: Mutex<mpsc::Sender<Ask>>,
    wake: Wake,
}

impl Prompter for UiPrompter {
    fn ask(&self, request: &PromptRequest) -> Option<Secret> {
        let (reply, answer) = mpsc::channel();
        let ask = Ask {
            request: request.clone(),
            reply,
        };
        self.tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .send(ask)
            .ok()?;
        if let Some(ctx) = self.wake.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            ctx.request_repaint();
        }
        // Ends with `None` when the window is gone.
        answer.recv().ok().flatten()
    }
}

/// The window's side of [`UiPrompter`].
pub(super) struct Prompts {
    rx: mpsc::Receiver<Ask>,
    wake: Wake,
    /// The question on screen and what was typed so far.
    open: Option<(Ask, String)>,
}

impl Prompts {
    pub fn new() -> (Self, Arc<UiPrompter>) {
        let (tx, rx) = mpsc::channel();
        let wake = Wake::default();
        let prompter = Arc::new(UiPrompter {
            tx: Mutex::new(tx),
            wake: wake.clone(),
        });
        (
            Self {
                rx,
                wake,
                open: None,
            },
            prompter,
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Keychain,
    Prompt,
    Command,
}

struct ProfileForm {
    editing: bool,
    name: String,
    username: String,
    kind: Kind,
    /// One argument per line.
    command: String,
    timeout: String,
    password: String,
    remove_password: bool,
    stored: bool,
    error: Option<String>,
}

#[derive(Default)]
pub(super) struct ProfilesUi {
    form: Option<ProfileForm>,
    confirm_remove: Option<String>,
    message: Option<String>,
    /// Whether the keychain holds a password, per profile name.
    stored: HashMap<String, bool>,
}

fn key_of(profile: &str) -> String {
    let mut bmc = Bmc::new("", "", "", "");
    bmc.profile = Some(profile.to_owned());
    guard_key(&bmc)
}

fn source_text(source: &Source) -> String {
    match source {
        Source::Keychain => tr("profiles.source-keychain"),
        Source::Prompt => tr("profiles.source-prompt"),
        Source::Command { .. } => tr("profiles.source-command"),
    }
}

impl MainUi {
    fn profile_stored(&mut self, name: &str) -> bool {
        if let Some(known) = self.inv.profiles.stored.get(name) {
            return *known;
        }
        let stored = matches!(self.deps.secrets.has(&profile_entry(name)), Ok(true));
        self.inv.profiles.stored.insert(name.to_owned(), stored);
        stored
    }

    fn open_profile(&mut self, profile: Option<&Profile>) {
        let stored = profile.is_some_and(|p| self.profile_stored(&p.name));
        let (kind, command, timeout) = match profile.map(|p| &p.source) {
            Some(Source::Prompt) => (Kind::Prompt, String::new(), String::new()),
            Some(Source::Command { argv, timeout_secs }) => {
                (Kind::Command, argv.join("\n"), timeout_secs.to_string())
            }
            _ => (Kind::Keychain, String::new(), String::new()),
        };
        self.inv.profiles.message = None;
        self.inv.profiles.form = Some(ProfileForm {
            editing: profile.is_some(),
            name: profile.map(|p| p.name.clone()).unwrap_or_default(),
            username: profile.map(|p| p.username.clone()).unwrap_or_default(),
            kind,
            command,
            timeout,
            password: String::new(),
            remove_password: false,
            stored,
            error: None,
        });
    }

    /// Applies the form. Returns the error to show in the dialog, if any.
    fn submit_profile(&mut self, form: &ProfileForm) -> Result<(), String> {
        let name = form.name.trim().to_owned();
        if !form.editing && self.config.profile(&name).is_some() {
            return Err(tr_args("profiles.error.exists", &[("name", &name)]));
        }
        let source = match form.kind {
            Kind::Keychain => Source::Keychain,
            Kind::Prompt => Source::Prompt,
            Kind::Command => {
                let timeout_secs = match form.timeout.trim() {
                    "" => DEFAULT_COMMAND_TIMEOUT_SECS,
                    text => text.parse().map_err(|_| tr("profiles.error.timeout"))?,
                };
                Source::Command {
                    argv: form
                        .command
                        .lines()
                        .map(str::trim)
                        .filter(|l| !l.is_empty())
                        .map(str::to_owned)
                        .collect(),
                    timeout_secs,
                }
            }
        };
        let before = self.config.profile(&name).cloned();
        let profile = Profile {
            name: name.clone(),
            username: form.username.trim().to_owned(),
            source,
        };
        let mut changed = before.as_ref() != Some(&profile);
        self.config
            .upsert_profile(profile)
            .map_err(|e| e.to_string())?;
        self.save_config();
        tracing::info!(profile = %name, "saved credential profile");

        let entry = profile_entry(&name);
        if form.kind != Kind::Keychain || form.remove_password {
            // A password no profile reads any more must not stay behind.
            if form.stored {
                changed = true;
                if let Err(e) = self.deps.secrets.delete(&entry) {
                    self.notice = Some(tr_args(
                        "form.error.password-not-removed",
                        &[("error", &e.to_string())],
                    ));
                }
            }
        } else if !form.password.is_empty() {
            changed = true;
            let secret = Secret::new(form.password.as_str());
            // Believe the store only after reading the value back.
            let stored = self
                .deps
                .secrets
                .set(&entry, &secret)
                .and_then(|()| self.deps.secrets.get(&entry));
            match stored {
                Ok(Some(back)) if back == secret => {}
                Ok(_) => self.notice = Some(tr("form.error.password-not-returned")),
                Err(e) => {
                    self.notice = Some(tr_args(
                        "form.error.password-not-saved",
                        &[("error", &e.to_string())],
                    ));
                }
            }
        }
        self.inv.profiles.stored.remove(&name);
        // The user gave a new credential: a login may be tried again, and a
        // password typed earlier is asked for anew.
        if changed {
            self.shared.guard.rearm(&key_of(&name));
            self.shared.resolver.forget_prompted(&name);
        }
        Ok(())
    }

    /// Asks before removing; a profile that is still used is not removable.
    fn ask_remove_profile(&mut self, name: &str) {
        let users = self.inv.merged.as_config().profile_users(name);
        if users.is_empty() {
            self.inv.profiles.message = None;
            self.inv.profiles.confirm_remove = Some(name.to_owned());
        } else {
            self.inv.profiles.message = Some(tr_args(
                "profiles.in-use",
                &[("name", name), ("users", &users.join(", "))],
            ));
        }
    }

    fn remove_profile(&mut self, name: &str) {
        // The config refuses by itself too, should an entry have taken the
        // profile since the question was asked.
        if let Err(e) = self.config.remove_profile(name) {
            self.inv.profiles.message = Some(e.to_string());
            return;
        }
        self.save_config();
        if let Err(e) = self.deps.secrets.delete(&profile_entry(name)) {
            self.notice = Some(tr_args(
                "delete.error.password-left",
                &[("error", &e.to_string())],
            ));
        }
        self.inv.profiles.stored.remove(name);
        self.shared.resolver.forget_prompted(name);
        self.shared.guard.rearm(&key_of(name));
        tracing::info!(profile = %name, "removed credential profile");
    }

    pub(super) fn profiles_view(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        ui.label(RichText::new(tr("profiles.title")).strong());
        ui.label(RichText::new(tr("profiles.about")).weak());
        ui.add_space(6.0);
        if ui.button(tr("profiles.add")).clicked() {
            self.open_profile(None);
        }
        if let Some(message) = self.inv.profiles.message.clone() {
            ui.add_space(4.0);
            ui.colored_label(ui.visuals().error_fg_color, message);
        }
        ui.add_space(8.0);
        let profiles = self.inv.merged.as_config().profiles.clone();
        if profiles.is_empty() {
            ui.label(tr("profiles.none"));
            return;
        }
        let mut edit = None;
        let mut remove = None;
        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("profiles")
                .num_columns(6)
                .spacing([16.0, 6.0])
                .striped(true)
                .show(ui, |ui| {
                    for key in [
                        "profiles.name",
                        "field.user",
                        "profiles.source",
                        "profiles.password",
                        "profiles.used-by",
                    ] {
                        ui.label(RichText::new(tr(key)).small().weak());
                    }
                    ui.end_row();
                    for p in &profiles {
                        let shared = self.inv.merged.is_shared_profile(&p.name);
                        let users = self.inv.merged.as_config().profile_users(&p.name).len();
                        ui.label(RichText::new(&p.name).strong());
                        ui.label(if p.username.is_empty() {
                            tr("profiles.user-of-entry")
                        } else {
                            p.username.clone()
                        });
                        ui.label(source_text(&p.source));
                        ui.label(match &p.source {
                            Source::Keychain if self.profile_stored(&p.name) => {
                                tr("profiles.password-saved")
                            }
                            Source::Keychain => tr("profiles.password-missing"),
                            _ => String::new(),
                        });
                        ui.label(users.to_string());
                        ui.horizontal(|ui| {
                            if shared {
                                ui.label(RichText::new(tr("list.shared")).weak())
                                    .on_hover_text(tr("list.shared-hover"));
                            }
                            // A shared profile has no secret in the file; its
                            // password is this user's own, so it can be set.
                            let label = tr_args("profiles.edit", &[("name", &p.name)]);
                            if ui.small_button(label).clicked() {
                                edit = Some(p.clone());
                            }
                            if !shared {
                                let label = tr_args("profiles.remove", &[("name", &p.name)]);
                                if ui.small_button(label).clicked() {
                                    remove = Some(p.name.clone());
                                }
                            }
                        });
                        ui.end_row();
                    }
                });
        });
        if let Some(p) = edit {
            self.open_profile(Some(&p));
        }
        if let Some(name) = remove {
            self.ask_remove_profile(&name);
        }
    }

    pub(super) fn profile_dialogs(&mut self, ctx: &egui::Context) {
        self.profile_form(ctx);
        self.profile_remove_dialog(ctx);
    }

    pub(super) fn profile_dialog_pending(&self) -> bool {
        self.inv.profiles.form.is_some() || self.inv.profiles.confirm_remove.is_some()
    }

    fn profile_form(&mut self, ctx: &egui::Context) {
        let Some(mut form) = self.inv.profiles.form.take() else {
            return;
        };
        let shared = self.inv.merged.is_shared_profile(&form.name) && form.editing;
        let mut keep = true;
        let mut save = false;
        let response = egui::Modal::new(egui::Id::unique("profile-form")).show(ctx, |ui| {
            ui.set_width(360.0);
            ui.heading(if form.editing {
                tr("profiles.title-edit")
            } else {
                tr("profiles.title-add")
            });
            ui.add_space(8.0);
            let l = ui.label(tr("profiles.name"));
            ui.add_enabled(
                !form.editing,
                egui::TextEdit::singleline(&mut form.name).desired_width(360.0),
            )
            .labelled_by(l.id);
            if shared {
                ui.label(RichText::new(tr("profiles.shared-note")).small().weak());
            }
            ui.add_enabled_ui(!shared, |ui| {
                let l = ui.label(tr("profiles.user"));
                ui.add(
                    egui::TextEdit::singleline(&mut form.username)
                        .hint_text(tr("profiles.user-hint"))
                        .desired_width(360.0),
                )
                .labelled_by(l.id);
                ui.add_space(4.0);
                ui.label(tr("profiles.source"));
                ui.radio_value(
                    &mut form.kind,
                    Kind::Keychain,
                    tr("profiles.source-keychain"),
                );
                ui.radio_value(&mut form.kind, Kind::Prompt, tr("profiles.source-prompt"));
                ui.radio_value(&mut form.kind, Kind::Command, tr("profiles.source-command"));
            });
            ui.add_space(4.0);
            match form.kind {
                Kind::Keychain => {
                    let l = ui.label(tr("profiles.password"));
                    let hint = if form.stored {
                        tr("form.password-keep")
                    } else {
                        tr("form.password-keychain")
                    };
                    ui.add(
                        egui::TextEdit::singleline(&mut form.password)
                            .password(true)
                            .hint_text(hint)
                            .desired_width(360.0),
                    )
                    .labelled_by(l.id);
                    if form.stored {
                        ui.checkbox(&mut form.remove_password, tr("form.remove-password"));
                    }
                }
                Kind::Prompt => {
                    ui.label(RichText::new(tr("profiles.prompt-note")).weak());
                }
                Kind::Command => {
                    ui.add_enabled_ui(!shared, |ui| {
                        let l = ui.label(tr("profiles.command"));
                        ui.add(
                            egui::TextEdit::multiline(&mut form.command)
                                .desired_rows(3)
                                .desired_width(360.0),
                        )
                        .labelled_by(l.id);
                        ui.label(RichText::new(tr("profiles.command-note")).small().weak());
                        let l = ui.label(tr("profiles.timeout"));
                        ui.add(
                            egui::TextEdit::singleline(&mut form.timeout)
                                .hint_text(DEFAULT_COMMAND_TIMEOUT_SECS.to_string())
                                .desired_width(80.0),
                        )
                        .labelled_by(l.id);
                    });
                }
            }
            if let Some(e) = &form.error {
                ui.add_space(4.0);
                ui.colored_label(ui.visuals().error_fg_color, e);
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button(tr("profiles.save")).clicked() {
                    save = true;
                }
                if ui.button(tr("button.cancel")).clicked() {
                    keep = false;
                }
            });
        });
        if response.should_close() {
            keep = false;
        }
        if save {
            let result = if shared {
                self.submit_shared_password(&form)
            } else {
                self.submit_profile(&form)
            };
            match result {
                Ok(()) => keep = false,
                Err(e) => form.error = Some(e),
            }
        }
        if keep {
            self.inv.profiles.form = Some(form);
        }
        // Otherwise `form` (and the typed password) is dropped here.
    }

    /// A profile of the shared catalog: only its password is this user's to
    /// set; the profile itself stays as the catalog has it.
    fn submit_shared_password(&mut self, form: &ProfileForm) -> Result<(), String> {
        let name = form.name.trim().to_owned();
        let entry = profile_entry(&name);
        if form.kind != Kind::Keychain {
            return Ok(());
        }
        if form.remove_password {
            self.deps
                .secrets
                .delete(&entry)
                .map_err(|e| e.to_string())?;
        } else if !form.password.is_empty() {
            let secret = Secret::new(form.password.as_str());
            let stored = self
                .deps
                .secrets
                .set(&entry, &secret)
                .and_then(|()| self.deps.secrets.get(&entry));
            match stored {
                Ok(Some(back)) if back == secret => {}
                Ok(_) => return Err(tr("form.error.password-not-returned")),
                Err(e) => return Err(e.to_string()),
            }
        } else {
            return Ok(());
        }
        self.inv.profiles.stored.remove(&name);
        self.shared.guard.rearm(&key_of(&name));
        Ok(())
    }

    fn profile_remove_dialog(&mut self, ctx: &egui::Context) {
        let Some(name) = self.inv.profiles.confirm_remove.clone() else {
            return;
        };
        let mut close = false;
        let mut remove = false;
        let response = egui::Modal::new(egui::Id::unique("profile-remove")).show(ctx, |ui| {
            ui.set_width(340.0);
            ui.heading(tr("profiles.remove-title"));
            ui.label(tr_args("profiles.remove-text", &[("name", &name)]));
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button(tr("profiles.remove-title")).clicked() {
                    remove = true;
                }
                if ui.button(tr("button.cancel")).clicked() {
                    close = true;
                }
            });
        });
        if remove {
            self.remove_profile(&name);
            close = true;
        }
        if close || response.should_close() {
            self.inv.profiles.confirm_remove = None;
        }
    }

    /// The question for a password that is kept in memory only.
    pub(super) fn prompt_dialog(&mut self, ctx: &egui::Context) {
        let prompts = &mut self.inv.prompts;
        {
            let mut wake = prompts.wake.lock().unwrap_or_else(|e| e.into_inner());
            if wake.is_none() {
                *wake = Some(ctx.clone());
            }
        }
        if prompts.open.is_none()
            && let Ok(ask) = prompts.rx.try_recv()
        {
            prompts.open = Some((ask, String::new()));
        }
        let Some((ask, mut text)) = prompts.open.take() else {
            return;
        };
        let mut answer = None;
        let response = egui::Modal::new(egui::Id::unique("profile-prompt")).show(ctx, |ui| {
            ui.set_width(360.0);
            ui.heading(tr("prompt.title"));
            ui.label(tr_args(
                "prompt.text",
                &[
                    ("profile", &ask.request.profile),
                    ("user", &ask.request.username),
                ],
            ));
            ui.add_space(6.0);
            let l = ui.label(tr("prompt.password"));
            let edit = ui
                .add(
                    egui::TextEdit::singleline(&mut text)
                        .password(true)
                        .desired_width(360.0),
                )
                .labelled_by(l.id);
            let enter = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            ui.label(RichText::new(tr("profiles.prompt-note")).small().weak());
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                let usable = !text.is_empty();
                if ui
                    .add_enabled(usable, egui::Button::new(tr("prompt.use")))
                    .clicked()
                    || (usable && enter)
                {
                    answer = Some(true);
                }
                if ui.button(tr("prompt.cancel")).clicked() {
                    answer = Some(false);
                }
            });
        });
        if response.should_close() && answer.is_none() {
            answer = Some(false);
        }
        match answer {
            Some(true) => {
                let _ = ask.reply.send(Some(Secret::new(text)));
            }
            Some(false) => {
                let _ = ask.reply.send(None);
            }
            None => self.inv.prompts.open = Some((ask, text)),
        }
    }
}
