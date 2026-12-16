//! The dialogs of the main window: the entry form, removing an entry, the
//! certificate, a failed request, and closing with images mounted.

use std::time::Duration;

use bmcview_core::audit::{self, Open};
use bmcview_core::config::{Bmc, DIRECT};
use bmcview_core::credentials::guard_key;
use bmcview_core::guard::Blocked;
use bmcview_core::secrets::Secret;
use bmcview_core::tofu::{self, Checked, Verdict};
use eframe::egui::{self, RichText};

use super::console::Show;
use super::work::{Failure, Msg, Op};
use super::{Cred, MainUi, Quit};
use crate::i18n::{self, tr, tr_args};

/// The add/edit form. The password text lives only here, while the dialog is
/// open.
pub(super) struct Form {
    /// `Some` = editing that entry.
    editing: Option<Bmc>,
    name: String,
    host: String,
    port: String,
    /// Driver id; empty = find out when connecting.
    driver: String,
    username: String,
    password: String,
    remove_password: bool,
    /// Separated by commas.
    tags: String,
    site: String,
    rack: String,
    unit: String,
    notes: String,
    asset_tag: String,
    /// The credential profile, when the entry logs in with one.
    profile: Option<String>,
    /// `None` = the default route, [`DIRECT`] = never through a proxy.
    proxy: Option<String>,
    view_only: bool,
    keyboard_layout: Option<String>,
    /// The entry comes from the shared catalog: saving makes a personal
    /// copy of it.
    copy: bool,
    error: Option<String>,
}

impl Form {
    fn of(b: Option<Bmc>, driver: String, copy: bool) -> Self {
        let e = b.clone().unwrap_or_else(|| Bmc::new("", "", "", ""));
        Self {
            name: e.name,
            host: e.host,
            port: e.port.map(|p| p.to_string()).unwrap_or_default(),
            driver,
            username: e.username,
            password: String::new(),
            remove_password: false,
            tags: e.tags.join(", "),
            site: e.site,
            rack: e.rack,
            unit: e.unit,
            notes: e.notes,
            asset_tag: e.asset_tag,
            profile: e.profile,
            proxy: e.proxy,
            view_only: e.view_only,
            keyboard_layout: e.keyboard_layout,
            copy,
            error: None,
            editing: b,
        }
    }
}

enum CertState {
    Checking,
    Done(Checked),
    Failed(String),
}

pub(super) struct CertDialog {
    bmc_id: String,
    title: String,
    endpoint: String,
    state: CertState,
    /// What to do once the certificate is trusted.
    resume: Option<Op>,
}

impl CertDialog {
    /// A request stopped at a certificate that needs a decision.
    pub fn decide(bmc: &Bmc, endpoint: String, checked: Checked, op: Op) -> Self {
        Self {
            bmc_id: bmc.id.clone(),
            title: bmc.title().to_owned(),
            endpoint,
            state: CertState::Done(checked),
            resume: Some(op),
        }
    }
}

/// A request that did not happen or did not work.
pub(super) struct Problem {
    pub bmc: Bmc,
    pub failure: Failure,
}

impl MainUi {
    pub(super) fn open_add(&mut self) {
        // No type: it is detected when connecting.
        self.form = Some(Form::of(None, String::new(), false));
    }

    /// Opens the form for an entry. One of the shared catalog cannot be
    /// changed; its form saves a personal copy that takes its place.
    pub(super) fn open_edit(&mut self, id: &str) {
        let Some(b) = self.entry(id).cloned() else {
            return;
        };
        let copy = self.inv.merged.is_shared(id);
        self.form = Some(Form::of(Some(b.clone()), b.driver, copy));
    }

    /// Applies the form. Returns the error to show in the dialog, if any.
    fn submit(&mut self, form: &Form) -> Result<(), String> {
        let port = match form.port.trim() {
            "" => None,
            text => match text.parse::<u16>() {
                Ok(p) if p > 0 => Some(p),
                _ => return Err(tr("form.error.port")),
            },
        };
        let mut bmc = match &form.editing {
            Some(old) => old.clone(),
            None => Bmc::new("", "", "", ""),
        };
        bmc.name = form.name.trim().to_owned();
        bmc.host = form.host.trim().to_owned();
        bmc.port = port;
        bmc.driver = form.driver.clone();
        bmc.username = form.username.trim().to_owned();
        bmc.tags = form
            .tags
            .split(',')
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_owned)
            .collect();
        bmc.site = form.site.trim().to_owned();
        bmc.rack = form.rack.trim().to_owned();
        bmc.unit = form.unit.trim().to_owned();
        bmc.notes = form.notes.trim().to_owned();
        bmc.asset_tag = form.asset_tag.trim().to_owned();
        bmc.profile = form.profile.clone();
        bmc.proxy = form.proxy.clone();
        bmc.view_only = form.view_only;
        bmc.keyboard_layout = form.keyboard_layout.clone();
        bmc.validate_entry().map_err(|e| e.to_string())?;

        // A pin belongs to an address: when the address changes, the old pin
        // must not linger.
        if let Some(old) = &form.editing {
            let before = self.endpoint_of(old);
            if before != self.endpoint_of(&bmc)
                && let Err(e) = self.deps.pins.forget(&before)
            {
                self.notice = Some(e.to_string());
            }
        }
        let id = bmc.id.clone();
        let user_changed = form
            .editing
            .as_ref()
            .is_some_and(|old| old.username != bmc.username);
        let profile_changed = form
            .editing
            .as_ref()
            .is_some_and(|old| old.profile != bmc.profile);
        let own_credential = bmc.profile.is_none();
        let key = guard_key(&bmc);
        self.config
            .upsert_without_driver(bmc)
            .map_err(|e| e.to_string())?;
        self.save_config();
        self.shared.forget_probe(&id);
        tracing::info!(bmc = %id, "saved BMC entry");

        let mut credential_changed = user_changed;
        if form.remove_password {
            credential_changed = true;
            if let Err(e) = self.deps.secrets.delete(&id) {
                self.notice = Some(tr_args(
                    "form.error.password-not-removed",
                    &[("error", &e.to_string())],
                ));
            }
        } else if !form.password.is_empty() {
            credential_changed = true;
            let secret = Secret::new(form.password.as_str());
            // Believe the store only after reading the value back.
            let stored = self
                .deps
                .secrets
                .set(&id, &secret)
                .and_then(|()| self.deps.secrets.get(&id));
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
        // The user gave a new credential: a login may be tried again.
        if profile_changed || (credential_changed && own_credential) {
            self.shared.guard.rearm(&key);
        }
        self.refresh_cred(&id);
        Ok(())
    }

    fn delete(&mut self, id: &str) {
        let Some(bmc) = self.config.remove(id) else {
            return;
        };
        self.save_config();
        if let Err(e) = self.deps.secrets.delete(id) {
            self.notice = Some(tr_args(
                "delete.error.password-left",
                &[("error", &e.to_string())],
            ));
        }
        if let Err(e) = self.deps.pins.forget(&self.endpoint_of(&bmc)) {
            self.notice = Some(e.to_string());
        }
        let _ = std::fs::remove_file(self.deps.paths.thumbnail_dir().join(format!("{id}.png")));
        self.creds.remove(id);
        self.forget_info(id);
        self.shared.forget_probe(id);
        if self.manage.as_ref().is_some_and(|m| m.bmc_id == id) {
            self.manage = None;
        }
        tracing::info!(bmc = %id, "removed BMC entry");
    }

    pub(super) fn check_certificate(&mut self, id: &str) {
        let Some(bmc) = self.entry(id).cloned() else {
            return;
        };
        let port = self.shared.port_of(&bmc);
        let endpoint = tofu::endpoint(&bmc.host, port);
        self.cert = Some(CertDialog {
            bmc_id: bmc.id.clone(),
            title: bmc.title().to_owned(),
            endpoint: endpoint.clone(),
            state: CertState::Checking,
            resume: None,
        });
        let shared = self.shared.clone();
        let config = self.inv.merged.as_config().clone();
        self.deps.runtime.spawn(async move {
            // On the way this BMC is normally reached by: its proxy and the
            // authorities that apply to it.
            let result = match shared.net.routed(&config, &bmc).await {
                Ok(routed) => tofu::check_route(
                    shared.pins.clone(),
                    &bmc.host,
                    port,
                    &routed.route,
                    Duration::from_secs(10),
                )
                .await
                .map_err(|e| e.to_string()),
                Err(failure) => Err(failure.to_error().detail),
            };
            shared.send(Msg::Cert {
                bmc_id: bmc.id,
                endpoint,
                result,
            });
        });
    }

    pub(super) fn cert_checked(
        &mut self,
        bmc_id: &str,
        endpoint: &str,
        result: Result<Checked, String>,
    ) {
        // Only the answer to the question that is still open.
        if let Some(d) = &mut self.cert
            && d.bmc_id == bmc_id
            && d.endpoint == endpoint
        {
            d.state = match result {
                Ok(v) => CertState::Done(v),
                Err(e) => CertState::Failed(e),
            };
        }
    }

    /// Runs a request again after the user removed what stopped it.
    pub(super) fn rerun(&mut self, bmc: &Bmc, op: Op, ctx: &egui::Context) {
        match op {
            Op::Connect => {
                let show = self
                    .cx
                    .shown
                    .get(&bmc.id)
                    .copied()
                    .unwrap_or(Show::InWindow);
                self.connect(bmc, show, ctx);
            }
            Op::Mount { image, bind } => self.mount(bmc, image, bind),
            op => self.start(bmc, op),
        }
    }

    pub(super) fn form_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut form) = self.form.take() else {
            return;
        };
        let mut keep = true;
        let mut save = false;
        let stored = form
            .editing
            .as_ref()
            .is_some_and(|b| self.creds.get(&b.id) == Some(&Cred::Stored));
        let response = egui::Modal::new(egui::Id::unique("bmc-form")).show(ctx, |ui| {
            ui.set_width(700.0);
            ui.heading(if form.copy {
                tr("form.title-copy")
            } else if form.editing.is_some() {
                tr("form.title-edit")
            } else {
                tr("form.title-add")
            });
            if form.copy {
                ui.label(RichText::new(tr("form.copy-note")).weak());
            }
            ui.add_space(8.0);
            ui.columns(2, |columns| {
                let ui = &mut columns[0];
                field(
                    ui,
                    &tr("field.name"),
                    &mut form.name,
                    &tr("form.optional"),
                    false,
                );
                field(
                    ui,
                    &tr("field.host"),
                    &mut form.host,
                    &tr("form.host-hint"),
                    false,
                );
                let combo_label = ui.label(tr("field.type"));
                let selected = match self.deps.registry.get(&form.driver) {
                    Some(d) => d.descriptor().name.to_owned(),
                    None if form.driver.is_empty() => tr("form.type-detect"),
                    None => tr_args("card.driver-missing", &[("id", &form.driver)]),
                };
                egui::ComboBox::from_id_salt("form-type")
                    .width(ui.available_width())
                    .selected_text(selected)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(
                            &mut form.driver,
                            String::new(),
                            tr("form.type-detect"),
                        );
                        for d in self.deps.registry.iter() {
                            let desc = d.descriptor();
                            ui.selectable_value(&mut form.driver, desc.id.to_owned(), desc.name);
                        }
                    })
                    .response
                    .labelled_by(combo_label.id);
                let default_port = self
                    .deps
                    .registry
                    .get(&form.driver)
                    .map(|d| d.descriptor().default_port)
                    .unwrap_or(443);
                field(
                    ui,
                    &tr("field.port"),
                    &mut form.port,
                    &tr_args("form.port-hint", &[("port", &default_port.to_string())]),
                    false,
                );
                field(ui, &tr("field.user"), &mut form.username, "", false);
                let hint = if stored {
                    tr("form.password-keep")
                } else {
                    tr("form.password-keychain")
                };
                field(ui, &tr("field.password"), &mut form.password, &hint, true);
                if stored {
                    ui.checkbox(&mut form.remove_password, tr("form.remove-password"));
                }
                let ui = &mut columns[1];
                self.more_fields(ui, &mut form);
            });
            if let Some(e) = &form.error {
                ui.add_space(4.0);
                ui.colored_label(ui.visuals().error_fg_color, e);
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button(tr("button.save")).clicked() {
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
            match self.submit(&form) {
                Ok(()) => keep = false,
                Err(e) => form.error = Some(e),
            }
        }
        if keep {
            self.form = Some(form);
        }
        // Otherwise `form` (and the typed password) is dropped here.
    }

    pub(super) fn delete_dialog(&mut self, ctx: &egui::Context) {
        let Some(id) = self.confirm_delete.clone() else {
            return;
        };
        let Some(title) = self.config.get(&id).map(|b| b.title().to_owned()) else {
            self.confirm_delete = None;
            return;
        };
        let mut close = false;
        let mut remove = false;
        let response = egui::Modal::new(egui::Id::unique("confirm-delete")).show(ctx, |ui| {
            ui.set_width(320.0);
            ui.heading(tr("delete.title"));
            ui.label(tr_args("delete.text", &[("title", &title)]));
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button(tr("delete.title")).clicked() {
                    remove = true;
                }
                if ui.button(tr("button.cancel")).clicked() {
                    close = true;
                }
            });
        });
        if remove {
            self.delete(&id);
            close = true;
        }
        if close || response.should_close() {
            self.confirm_delete = None;
        }
    }

    pub(super) fn cert_dialog(&mut self, ctx: &egui::Context) {
        let Some(dialog) = self.cert.take() else {
            return;
        };
        let mut close = false;
        // The fingerprint to trust, and whether it replaces another one.
        let mut trust: Option<(String, bool)> = None;
        let response = egui::Modal::new(egui::Id::unique("cert")).show(ctx, |ui| {
            ui.set_width(420.0);
            ui.heading(tr_args("cert.title", &[("title", &dialog.title)]));
            ui.label(RichText::new(&dialog.endpoint).weak());
            ui.add_space(8.0);
            match &dialog.state {
                CertState::Checking => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label(tr("cert.connecting"));
                    });
                }
                CertState::Failed(e) => {
                    ui.colored_label(ui.visuals().error_fg_color, e);
                }
                CertState::Done(checked) => {
                    match &checked.verdict {
                        Verdict::Trusted { fingerprint } => {
                            ui.label(tr("cert.trusted-earlier"));
                            fingerprint_label(ui, &tr("cert.sha256"), fingerprint);
                        }
                        Verdict::NewCertificate { fingerprint } => {
                            ui.label(tr("cert.first"));
                            fingerprint_label(ui, &tr("cert.sha256"), fingerprint);
                        }
                        Verdict::CertificateChanged { pinned, presented } => {
                            ui.colored_label(ui.visuals().error_fg_color, tr("cert.changed"));
                            ui.label(tr("cert.changed-why"));
                            fingerprint_label(ui, &tr("cert.pinned"), pinned);
                            fingerprint_label(ui, &tr("cert.presented"), presented);
                        }
                    }
                    if checked.trusted_by_ca {
                        ui.add_space(6.0);
                        ui.label(tr("cert.ca-trusted"));
                    }
                    if let Some(bits) = checked.weak_rsa_bits {
                        ui.add_space(6.0);
                        ui.colored_label(
                            ui.visuals().warn_fg_color,
                            tr_args("cert.weak-key", &[("bits", &bits.to_string())]),
                        );
                    }
                    ui.add_space(8.0);
                    match &checked.verdict {
                        // An authority vouches for it: there is nothing to pin.
                        _ if checked.trusted_by_ca => {}
                        Verdict::Trusted { .. } => {}
                        Verdict::NewCertificate { fingerprint } => {
                            if ui.button(tr("cert.trust")).clicked() {
                                trust = Some((fingerprint.clone(), false));
                            }
                        }
                        Verdict::CertificateChanged { presented, .. } => {
                            if ui.button(tr("cert.trust-new")).clicked() {
                                trust = Some((presented.clone(), true));
                            }
                        }
                    }
                }
            }
            ui.add_space(8.0);
            if ui.button(tr("button.close")).clicked() {
                close = true;
            }
        });
        if let Some((fp, replaces)) = trust {
            let bmc = self.entry(&dialog.bmc_id).cloned();
            match self.deps.pins.trust(&dialog.endpoint, &fp) {
                Ok(()) => {
                    tracing::info!(endpoint = %dialog.endpoint, fingerprint = %fp, "certificate trusted");
                    if replaces {
                        self.shared
                            .audit(audit::Event::of(Open::Repin, bmc.as_ref()).ok());
                    }
                    if let (Some(op), Some(bmc)) = (dialog.resume.clone(), bmc) {
                        self.rerun(&bmc, op, ctx);
                    }
                }
                Err(e) => self.notice = Some(e.to_string()),
            }
            close = true;
        }
        if !(close || response.should_close()) {
            self.cert = Some(dialog);
        }
    }

    pub(super) fn problem_dialog(&mut self, ctx: &egui::Context) {
        let Some(problem) = self.problem.take() else {
            return;
        };
        let mut close = false;
        let mut edit = false;
        let mut rearm = false;
        let response = egui::Modal::new(egui::Id::unique("problem")).show(ctx, |ui| {
            ui.set_width(420.0);
            ui.heading(tr_args(
                "problem.heading",
                &[("title", problem.bmc.title())],
            ));
            ui.add_space(6.0);
            let mut can_rearm = false;
            match &problem.failure {
                Failure::Error(e) => {
                    ui.label(RichText::new(i18n::error_title(e.kind)).strong());
                    if !e.detail.is_empty() {
                        ui.label(RichText::new(&e.detail).weak());
                    }
                    ui.add_space(6.0);
                    ui.label(i18n::what_now(e.kind));
                    if e.kind.is_auth_failure() {
                        ui.add_space(6.0);
                        ui.label(tr("problem.stopped"));
                        can_rearm = true;
                    }
                }
                Failure::Blocked(Blocked::CredentialStopped { kind, .. }) => {
                    ui.label(RichText::new(tr("problem.not-attempted")).strong());
                    ui.label(tr_args(
                        "problem.stopped-earlier",
                        &[("reason", &i18n::error_title(*kind))],
                    ));
                    ui.add_space(6.0);
                    ui.label(i18n::what_now(*kind));
                    can_rearm = true;
                }
                Failure::Blocked(Blocked::Countdown { remaining, .. }) => {
                    ui.label(RichText::new(tr("problem.not-attempted")).strong());
                    ui.label(tr_args(
                        "problem.countdown",
                        &[("seconds", &remaining.as_secs().max(1).to_string())],
                    ));
                }
                Failure::Trust { .. } | Failure::HostKey { .. } => {
                    ui.label(i18n::what_now(bmcview_driver_api::ErrorKind::Certificate));
                }
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if can_rearm && ui.button(tr("problem.rearm")).clicked() {
                    rearm = true;
                }
                if ui.button(tr("form.title-edit")).clicked() {
                    edit = true;
                }
                if ui.button(tr("button.close")).clicked() {
                    close = true;
                }
            });
        });
        if rearm {
            // A person asked for it: only then may the same credential be
            // tried once more.
            self.shared.guard.rearm(&guard_key(&problem.bmc));
            // A typed password that was refused is asked for again.
            if let Some(profile) = &problem.bmc.profile {
                self.shared.resolver.forget_prompted(profile);
            }
            close = true;
        }
        if edit {
            self.open_edit(&problem.bmc.id);
            close = true;
        }
        if !(close || response.should_close()) {
            self.problem = Some(problem);
        }
    }

    pub(super) fn quit_dialog(&mut self, ctx: &egui::Context) {
        if !matches!(self.quit, Quit::Asking | Quit::Ejecting) {
            return;
        }
        let mut eject = false;
        let mut cancel = false;
        let pending = self.mounts.values().any(|m| m.is_pending());
        let count = self.mounts.len().to_string();
        egui::Modal::new(egui::Id::unique("quit")).show(ctx, |ui| {
            ui.set_width(380.0);
            ui.heading(tr("quit.title"));
            ui.label(tr_args("quit.text", &[("count", &count)]));
            ui.add_space(10.0);
            if self.quit == Quit::Ejecting {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(tr("quit.ejecting"));
                });
                return;
            }
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(!pending, egui::Button::new(tr("quit.eject")))
                    .clicked()
                {
                    eject = true;
                }
                if ui.button(tr("button.cancel")).clicked() {
                    cancel = true;
                }
            });
        });
        if eject {
            self.quit = Quit::Ejecting;
            let ids: Vec<String> = self.mounts.keys().cloned().collect();
            for id in ids {
                self.eject(&id);
            }
        }
        if cancel {
            self.quit = Quit::No;
        }
    }
}

impl MainUi {
    /// The fields that place and describe an entry, and how it logs in.
    fn more_fields(&self, ui: &mut egui::Ui, form: &mut Form) {
        let label = ui.label(tr("form.profile"));
        let own = tr("form.profile-none");
        let selected = form.profile.clone().unwrap_or_else(|| own.clone());
        egui::ComboBox::from_id_salt("form-profile")
            .width(ui.available_width())
            .selected_text(selected)
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut form.profile, None, own);
                for profile in &self.config.profiles {
                    ui.selectable_value(
                        &mut form.profile,
                        Some(profile.name.clone()),
                        profile.name.as_str(),
                    );
                }
            })
            .response
            .labelled_by(label.id);
        if form.profile.is_some() {
            ui.label(RichText::new(tr("form.profile-note")).small().weak());
        }
        let hint = tr("form.optional");
        field(
            ui,
            &tr("form.tags"),
            &mut form.tags,
            &tr("form.tags-hint"),
            false,
        );
        field(ui, &tr("form.site"), &mut form.site, &hint, false);
        field(ui, &tr("form.rack"), &mut form.rack, &hint, false);
        field(ui, &tr("form.unit"), &mut form.unit, &hint, false);
        field(ui, &tr("form.asset-tag"), &mut form.asset_tag, &hint, false);
        field(ui, &tr("form.notes"), &mut form.notes, &hint, false);
        let label = ui.label(tr("form.proxy"));
        let default_route = tr("form.proxy-default");
        let direct = tr("form.proxy-direct");
        let selected = match form.proxy.as_deref() {
            None => default_route.clone(),
            Some(DIRECT) => direct.clone(),
            Some(name) => name.to_owned(),
        };
        egui::ComboBox::from_id_salt("form-proxy")
            .width(ui.available_width())
            .selected_text(selected)
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut form.proxy, None, default_route);
                ui.selectable_value(&mut form.proxy, Some(DIRECT.to_owned()), direct);
                for proxy in &self.config.proxies {
                    ui.selectable_value(
                        &mut form.proxy,
                        Some(proxy.name.clone()),
                        proxy.name.as_str(),
                    );
                }
            })
            .response
            .labelled_by(label.id);
        ui.label(
            RichText::new(super::net::effective_proxy(
                self.inv.merged.as_config(),
                form.proxy.as_deref(),
                &form.tags,
                &form.site,
            ))
            .small()
            .weak(),
        );
        let label = ui.label(tr("form.keyboard"));
        let default_layout = tr("form.keyboard-default");
        let selected = form
            .keyboard_layout
            .clone()
            .unwrap_or_else(|| default_layout.clone());
        egui::ComboBox::from_id_salt("form-keyboard")
            .width(ui.available_width())
            .selected_text(selected)
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut form.keyboard_layout, None, default_layout);
                for layout in &bmcview_kit::layouts::LAYOUTS {
                    ui.selectable_value(
                        &mut form.keyboard_layout,
                        Some(layout.id.to_owned()),
                        layout.id,
                    );
                }
            })
            .response
            .labelled_by(label.id);
        ui.checkbox(&mut form.view_only, tr("form.view-only"));
    }
}

fn field(ui: &mut egui::Ui, label: &str, text: &mut String, hint: &str, password: bool) {
    let l = ui.label(label);
    ui.add(
        egui::TextEdit::singleline(text)
            .password(password)
            .hint_text(hint.to_owned())
            .desired_width(340.0),
    )
    .labelled_by(l.id);
}

fn fingerprint_label(ui: &mut egui::Ui, title: &str, fingerprint: &str) {
    ui.add_space(4.0);
    ui.label(RichText::new(title).small().weak());
    // Two lines of 16 bytes read better than one long one.
    let (a, b) = fingerprint.split_at(fingerprint.len().min(48));
    ui.label(RichText::new(a.trim_end_matches(':')).monospace());
    if !b.is_empty() {
        ui.label(RichText::new(b).monospace());
    }
}
