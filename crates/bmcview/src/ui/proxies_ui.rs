//! The "Network" view: the certificate authorities the user trusts for
//! BMCs, and the named proxies and SSH jump hosts BMCs are reached through.

use std::path::Path;

use bmcview_core::config::{JumpAuth, ProxyDef, ProxyKind};
use bmcview_core::proxies;
use bmcview_core::secrets::Secret;
use bmcview_core::tofu::CaBundle;
use eframe::egui::{self, RichText};

use super::MainUi;
use crate::i18n::{tr, tr_args};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Auth {
    Agent,
    KeyFile,
    Password,
}

/// The form of one proxy. The password is never read back into it.
pub(super) struct ProxyForm {
    /// What is being edited; nothing for a new proxy.
    original: Option<ProxyDef>,
    name: String,
    kind: ProxyKind,
    host: String,
    port: String,
    username: String,
    auth: Auth,
    key_file: String,
    password: String,
    stored: bool,
    remove_password: bool,
    default: bool,
    tags: String,
    sites: String,
    ca_bundle: String,
    advertise_host: String,
    error: Option<String>,
}

#[derive(Default)]
pub(super) struct ProxiesUi {
    form: Option<ProxyForm>,
    /// The proxy the user is asked about before it is removed.
    remove: Option<String>,
    message: Option<String>,
    /// The path in the field for the authorities; filled from the config
    /// when the view is first shown.
    ca_path: Option<String>,
    ca_error: Option<String>,
    /// Fingerprints of the authorities in use, read once per change.
    ca_listed: Option<Result<Vec<String>, String>>,
}

fn kind_text(kind: ProxyKind) -> String {
    match kind {
        ProxyKind::Socks5 => tr("proxies.kind-socks5"),
        ProxyKind::HttpConnect => tr("proxies.kind-http"),
        ProxyKind::SshJump => tr("proxies.kind-ssh"),
    }
}

fn auth_text(auth: Auth) -> String {
    match auth {
        Auth::Agent => tr("proxies.auth-agent"),
        Auth::KeyFile => tr("proxies.auth-key"),
        Auth::Password => tr("proxies.auth-password"),
    }
}

fn words(text: &str) -> Vec<String> {
    text.split(',')
        .map(|w| w.trim().to_owned())
        .filter(|w| !w.is_empty())
        .collect()
}

fn optional(text: &str) -> Option<String> {
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_owned())
}

/// Reads a file of authorities; the error is one line for the user.
fn load_bundle(path: &str) -> Result<Vec<String>, String> {
    CaBundle::load(Path::new(path))
        .map(|b| b.fingerprints())
        .map_err(|e| e.to_string())
}

fn text_field(ui: &mut egui::Ui, label: String, value: &mut String, hint: &str, enabled: bool) {
    let l = ui.label(label);
    ui.add_enabled(
        enabled,
        egui::TextEdit::singleline(value)
            .hint_text(hint)
            .desired_width(380.0),
    )
    .labelled_by(l.id);
}

impl ProxyForm {
    fn new(original: Option<ProxyDef>, stored: bool) -> Self {
        let def = original
            .clone()
            .unwrap_or_else(|| ProxyDef::new("", ProxyKind::Socks5, "", 1080));
        let (auth, key_file) = match &def.auth {
            Some(JumpAuth::KeyFile { path }) => (Auth::KeyFile, path.clone()),
            Some(JumpAuth::Password) => (Auth::Password, String::new()),
            Some(JumpAuth::Agent) | None => (Auth::Agent, String::new()),
        };
        Self {
            port: if original.is_some() {
                def.port.to_string()
            } else {
                String::new()
            },
            original,
            name: def.name,
            kind: def.kind,
            host: def.host,
            username: def.username,
            auth,
            key_file,
            password: String::new(),
            stored,
            remove_password: false,
            default: def.default,
            tags: def.tags.join(", "),
            sites: def.sites.join(", "),
            ca_bundle: def.ca_bundle.unwrap_or_default(),
            advertise_host: def.advertise_host.unwrap_or_default(),
            error: None,
        }
    }

    /// True when this kind of proxy logs in with a password at all.
    fn takes_password(&self) -> bool {
        self.kind != ProxyKind::SshJump || self.auth == Auth::Password
    }

    fn definition(&self) -> Result<ProxyDef, String> {
        let port = match self.port.trim() {
            "" => match self.kind {
                ProxyKind::Socks5 => 1080,
                ProxyKind::HttpConnect => 3128,
                ProxyKind::SshJump => 22,
            },
            text => text
                .parse::<u16>()
                .ok()
                .filter(|p| *p != 0)
                .ok_or_else(|| tr("proxies.bad-port"))?,
        };
        let jump = self.kind == ProxyKind::SshJump;
        let mut def = ProxyDef::new(self.name.trim(), self.kind, self.host.trim(), port);
        def.username = self.username.trim().to_owned();
        def.auth = jump.then(|| match self.auth {
            Auth::Agent => JumpAuth::Agent,
            Auth::KeyFile => JumpAuth::KeyFile {
                path: self.key_file.trim().to_owned(),
            },
            Auth::Password => JumpAuth::Password,
        });
        if jump && self.auth == Auth::KeyFile && self.key_file.trim().is_empty() {
            return Err(tr("proxies.key-file-missing"));
        }
        def.default = self.default;
        def.tags = words(&self.tags);
        def.sites = words(&self.sites);
        def.ca_bundle = optional(&self.ca_bundle);
        def.advertise_host = if jump {
            optional(&self.advertise_host)
        } else {
            None
        };
        Ok(def)
    }
}

impl MainUi {
    fn proxy_password_stored(&self, name: &str) -> bool {
        matches!(
            proxies::password(self.deps.secrets.as_ref(), name),
            Ok(Some(_))
        )
    }

    pub(super) fn network_view(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        ui.label(RichText::new(tr("network.title")).strong());
        ui.label(RichText::new(tr("network.about")).weak());
        ui.add_space(8.0);
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.label(RichText::new(tr("first-cert.title")).strong());
            ui.label(RichText::new(tr("first-cert.about")).weak());
            ui.add_space(4.0);
            let mut on = self.config.settings.accept_first_certificate;
            if ui.checkbox(&mut on, tr("first-cert.accept")).changed() {
                self.config.settings.accept_first_certificate = on;
                self.save_config();
            }
            ui.add_space(10.0);
            ui.separator();
            ui.add_space(6.0);
            self.ca_section(ui);
            ui.add_space(10.0);
            ui.separator();
            ui.add_space(6.0);
            ui.label(RichText::new(tr("repin.title")).strong());
            ui.label(RichText::new(tr("repin.about")).weak());
            ui.add_space(4.0);
            if ui.button(tr("repin.open")).clicked() {
                self.open_repin(ui.ctx());
            }
            ui.add_space(10.0);
            ui.separator();
            ui.add_space(6.0);
            self.proxy_section(ui);
        });
    }

    fn ca_section(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new(tr("ca.title")).strong());
        ui.label(RichText::new(tr("ca.about")).weak());
        ui.add_space(4.0);
        let current = self.config.settings.ca_bundle.clone();
        let state = &mut self.net.proxies;
        let path = state
            .ca_path
            .get_or_insert_with(|| current.clone().unwrap_or_default());
        let l = ui.label(tr("ca.path"));
        ui.add(egui::TextEdit::singleline(path).desired_width(480.0))
            .labelled_by(l.id);
        let mut apply = false;
        let mut clear = false;
        ui.horizontal(|ui| {
            if ui.button(tr("ca.use")).clicked() {
                apply = true;
            }
            if ui
                .add_enabled(current.is_some(), egui::Button::new(tr("ca.clear")))
                .clicked()
            {
                clear = true;
            }
        });
        if apply {
            let path = self
                .net
                .proxies
                .ca_path
                .clone()
                .unwrap_or_default()
                .trim()
                .to_owned();
            // A file that cannot be read as authorities is never saved: a
            // setting that silently trusts nothing would look like a fault
            // of the BMCs.
            match load_bundle(&path) {
                Ok(_) => {
                    self.config.settings.ca_bundle = Some(path);
                    self.save_config();
                    self.shared.net.changed(None);
                    self.net.proxies.ca_error = None;
                    self.net.proxies.ca_listed = None;
                }
                Err(e) => self.net.proxies.ca_error = Some(e),
            }
        }
        if clear {
            self.config.settings.ca_bundle = None;
            self.save_config();
            self.shared.net.changed(None);
            self.net.proxies.ca_path = Some(String::new());
            self.net.proxies.ca_error = None;
            self.net.proxies.ca_listed = None;
        }
        if let Some(e) = &self.net.proxies.ca_error {
            ui.colored_label(
                ui.visuals().error_fg_color,
                tr_args("ca.unreadable", &[("error", e)]),
            );
        }
        match &self.config.settings.ca_bundle {
            None => {
                ui.label(RichText::new(tr("ca.none")).weak());
            }
            Some(path) => {
                let listed = self
                    .net
                    .proxies
                    .ca_listed
                    .get_or_insert_with(|| load_bundle(path));
                match listed {
                    Ok(fingerprints) => {
                        ui.label(tr_args(
                            "ca.in-use",
                            &[("count", &fingerprints.len().to_string()), ("path", path)],
                        ));
                        for fingerprint in fingerprints.iter() {
                            ui.label(RichText::new(fingerprint).monospace().small());
                        }
                    }
                    Err(e) => {
                        ui.colored_label(
                            ui.visuals().error_fg_color,
                            tr_args("ca.unreadable", &[("error", e)]),
                        );
                    }
                }
            }
        }
    }

    fn proxy_section(&mut self, ui: &mut egui::Ui) {
        ui.label(RichText::new(tr("proxies.title")).strong());
        ui.label(RichText::new(tr("proxies.about")).weak());
        ui.add_space(4.0);
        if ui.button(tr("proxies.add")).clicked() {
            self.net.proxies.message = None;
            self.net.proxies.form = Some(ProxyForm::new(None, false));
        }
        if let Some(message) = self.net.proxies.message.clone() {
            ui.add_space(4.0);
            ui.colored_label(ui.visuals().error_fg_color, message);
        }
        ui.add_space(6.0);
        let listed = self.inv.merged.as_config().proxies.clone();
        if listed.is_empty() {
            ui.label(tr("proxies.none"));
            return;
        }
        let mut edit = None;
        let mut remove = None;
        egui::Grid::new("proxies")
            .num_columns(5)
            .spacing([16.0, 6.0])
            .striped(true)
            .show(ui, |ui| {
                for key in [
                    "proxies.name",
                    "proxies.kind",
                    "proxies.address",
                    "proxies.used-for",
                ] {
                    ui.label(RichText::new(tr(key)).small().weak());
                }
                ui.end_row();
                for p in &listed {
                    let own = self.config.proxy(&p.name).is_some();
                    ui.label(RichText::new(&p.name).strong());
                    ui.label(kind_text(p.kind));
                    ui.label(bmcview_core::tofu::endpoint(&p.host, p.port));
                    let mut rules = Vec::new();
                    if p.default {
                        rules.push(tr("proxies.rule-default"));
                    }
                    if !p.tags.is_empty() {
                        rules.push(tr_args(
                            "proxies.rule-tags",
                            &[("tags", &p.tags.join(", "))],
                        ));
                    }
                    if !p.sites.is_empty() {
                        rules.push(tr_args(
                            "proxies.rule-sites",
                            &[("sites", &p.sites.join(", "))],
                        ));
                    }
                    let users = self.inv.merged.as_config().proxy_users(&p.name).len();
                    if users > 0 {
                        rules.push(tr_args(
                            "proxies.rule-entries",
                            &[("count", &users.to_string())],
                        ));
                    }
                    ui.label(rules.join("; "));
                    ui.horizontal(|ui| {
                        if own {
                            let label = tr_args("proxies.edit", &[("name", &p.name)]);
                            if ui.small_button(label).clicked() {
                                edit = Some(p.clone());
                            }
                            let label = tr_args("proxies.remove", &[("name", &p.name)]);
                            if ui.small_button(label).clicked() {
                                remove = Some(p.name.clone());
                            }
                        } else {
                            ui.label(RichText::new(tr("list.shared")).weak())
                                .on_hover_text(tr("list.shared-hover"));
                        }
                    });
                    ui.end_row();
                }
            });
        if let Some(def) = edit {
            self.net.proxies.message = None;
            let stored = self.proxy_password_stored(&def.name);
            self.net.proxies.form = Some(ProxyForm::new(Some(def), stored));
        }
        if let Some(name) = remove {
            self.ask_remove_proxy(&name);
        }
    }

    fn ask_remove_proxy(&mut self, name: &str) {
        let users = self.inv.merged.as_config().proxy_users(name);
        if users.is_empty() {
            self.net.proxies.message = None;
            self.net.proxies.remove = Some(name.to_owned());
        } else {
            self.net.proxies.message = Some(tr_args(
                "proxies.in-use",
                &[("name", name), ("users", &users.join(", "))],
            ));
        }
    }

    fn remove_proxy(&mut self, name: &str) {
        match self.config.remove_proxy(name) {
            Ok(old) => {
                self.save_config();
                self.shared.net.changed(Some(&old));
                if let Err(e) = proxies::forget_password(self.deps.secrets.as_ref(), name) {
                    self.net.proxies.message = Some(e.to_string());
                }
            }
            Err(e) => self.net.proxies.message = Some(e.to_string()),
        }
    }

    /// Checks the form and stores what it says. The config file is written
    /// only when everything, the password included, is in place.
    fn submit_proxy(&mut self, form: &ProxyForm) -> Result<(), String> {
        let def = form.definition()?;
        if form.original.is_none() && self.inv.merged.as_config().proxy(&def.name).is_some() {
            return Err(tr_args("proxies.name-taken", &[("name", &def.name)]));
        }
        if def.default
            && let Some(other) = self
                .inv
                .merged
                .as_config()
                .proxies
                .iter()
                .find(|p| p.default && p.name != def.name)
        {
            return Err(tr_args("proxies.second-default", &[("name", &other.name)]));
        }
        if let Some(path) = &def.ca_bundle {
            load_bundle(path)?;
        }
        let mut next = self.config.clone();
        next.upsert_proxy(def.clone()).map_err(|e| e.to_string())?;
        let secrets = self.deps.secrets.as_ref();
        if form.takes_password() && !form.password.is_empty() {
            let secret = Secret::new(form.password.clone());
            proxies::set_password(secrets, &def.name, &secret).map_err(|e| e.to_string())?;
            // A keychain that says yes and keeps nothing is found here, not
            // at the first connection.
            let kept = proxies::password(secrets, &def.name).map_err(|e| e.to_string())?;
            if kept.as_ref().map(Secret::expose) != Some(form.password.as_str()) {
                return Err(tr("proxies.password-not-kept"));
            }
        } else if form.remove_password || (!form.takes_password() && form.stored) {
            proxies::forget_password(secrets, &def.name).map_err(|e| e.to_string())?;
        }
        self.config = next;
        self.save_config();
        self.shared.net.changed(form.original.as_ref());
        Ok(())
    }

    /// The form of a proxy and the question before one is removed.
    pub(super) fn proxy_dialog_pending(&self) -> bool {
        self.net.proxies.form.is_some() || self.net.proxies.remove.is_some()
    }

    pub(super) fn proxy_dialogs(&mut self, ctx: &egui::Context) {
        self.proxy_form(ctx);
        let Some(name) = self.net.proxies.remove.take() else {
            return;
        };
        let mut keep = true;
        let mut remove = false;
        let response = egui::Modal::new(egui::Id::unique("proxy-remove")).show(ctx, |ui| {
            ui.set_width(360.0);
            ui.heading(tr_args("proxies.remove-title", &[("name", &name)]));
            ui.add_space(6.0);
            ui.label(tr("proxies.remove-about"));
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button(tr("proxies.remove-confirm")).clicked() {
                    remove = true;
                }
                if ui.button(tr("button.cancel")).clicked() {
                    keep = false;
                }
            });
        });
        if remove {
            self.remove_proxy(&name);
            keep = false;
        }
        if keep && !response.should_close() {
            self.net.proxies.remove = Some(name);
        }
    }

    fn proxy_form(&mut self, ctx: &egui::Context) {
        let Some(mut form) = self.net.proxies.form.take() else {
            return;
        };
        let editing = form.original.is_some();
        let mut keep = true;
        let mut save = false;
        let response = egui::Modal::new(egui::Id::unique("proxy-form")).show(ctx, |ui| {
            ui.set_width(400.0);
            ui.heading(if editing {
                tr("proxies.title-edit")
            } else {
                tr("proxies.title-add")
            });
            ui.add_space(8.0);
            egui::ScrollArea::vertical()
                .max_height(560.0)
                .show(ui, |ui| {
                    text_field(ui, tr("proxies.name"), &mut form.name, "", !editing);
                    let l = ui.label(tr("proxies.kind"));
                    egui::ComboBox::from_id_salt("proxy-kind")
                        .width(380.0)
                        .selected_text(kind_text(form.kind))
                        .show_ui(ui, |ui| {
                            for kind in [
                                ProxyKind::Socks5,
                                ProxyKind::HttpConnect,
                                ProxyKind::SshJump,
                            ] {
                                ui.selectable_value(&mut form.kind, kind, kind_text(kind));
                            }
                        })
                        .response
                        .labelled_by(l.id);
                    let jump = form.kind == ProxyKind::SshJump;
                    text_field(ui, tr("proxies.host"), &mut form.host, "", true);
                    let port_hint = match form.kind {
                        ProxyKind::Socks5 => "1080",
                        ProxyKind::HttpConnect => "3128",
                        ProxyKind::SshJump => "22",
                    };
                    text_field(ui, tr("proxies.port"), &mut form.port, port_hint, true);
                    text_field(ui, tr("proxies.user"), &mut form.username, "", true);
                    if jump {
                        let l = ui.label(tr("proxies.auth"));
                        egui::ComboBox::from_id_salt("proxy-auth")
                            .width(380.0)
                            .selected_text(auth_text(form.auth))
                            .show_ui(ui, |ui| {
                                for auth in [Auth::Agent, Auth::KeyFile, Auth::Password] {
                                    ui.selectable_value(&mut form.auth, auth, auth_text(auth));
                                }
                            })
                            .response
                            .labelled_by(l.id);
                        if form.auth == Auth::KeyFile {
                            text_field(ui, tr("proxies.key-file"), &mut form.key_file, "", true);
                        }
                    }
                    if form.takes_password() {
                        let l = ui.label(tr("proxies.password"));
                        let hint = if form.stored {
                            tr("form.password-keep")
                        } else {
                            tr("form.password-keychain")
                        };
                        ui.add(
                            egui::TextEdit::singleline(&mut form.password)
                                .password(true)
                                .hint_text(hint)
                                .desired_width(380.0),
                        )
                        .labelled_by(l.id);
                        if form.stored {
                            ui.checkbox(&mut form.remove_password, tr("form.remove-password"));
                        }
                    }
                    ui.add_space(6.0);
                    ui.label(RichText::new(tr("proxies.rules")).small().weak());
                    ui.checkbox(&mut form.default, tr("proxies.default"));
                    let hint = tr("proxies.list-hint");
                    text_field(ui, tr("proxies.tags"), &mut form.tags, &hint, true);
                    text_field(ui, tr("proxies.sites"), &mut form.sites, &hint, true);
                    ui.add_space(6.0);
                    text_field(ui, tr("proxies.ca-bundle"), &mut form.ca_bundle, "", true);
                    ui.label(RichText::new(tr("proxies.ca-bundle-note")).small().weak());
                    if jump {
                        text_field(
                            ui,
                            tr("proxies.advertise-host"),
                            &mut form.advertise_host,
                            form.host.clone().as_str(),
                            true,
                        );
                        ui.label(
                            RichText::new(tr("proxies.advertise-host-note"))
                                .small()
                                .weak(),
                        );
                    }
                });
            if let Some(e) = &form.error {
                ui.add_space(4.0);
                ui.colored_label(ui.visuals().error_fg_color, e);
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button(tr("proxies.save")).clicked() {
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
            match self.submit_proxy(&form) {
                Ok(()) => keep = false,
                Err(e) => form.error = Some(e),
            }
        }
        if keep {
            self.net.proxies.form = Some(form);
        }
    }
}
