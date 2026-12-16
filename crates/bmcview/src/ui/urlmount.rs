//! Mounting an image the BMC fetches by itself from a URL.
//!
//! Offered only where the driver says its BMC fetches media. The URL is
//! checked before anything is sent; what the logs get is the URL without
//! its query (a query can carry a token).

use std::path::PathBuf;

use bmcview_core::audit::{self, Open};
use bmcview_core::config::Bmc;
use bmcview_driver_api::{Error, Media, MediaRequest, RemoteUrl};
use eframe::egui::{self, RichText};

use super::dialogs::Problem;
use super::fx::FxMsg;
use super::media::Mount;
use super::work::Failure;
use super::{MainUi, Section};
use crate::i18n::{tr, tr_args};

pub(super) struct Form {
    bmc: Bmc,
    url: String,
    error: Option<String>,
}

pub(super) struct Msg {
    bmc: Bmc,
    result: Result<Media, Failure>,
}

/// Why a URL is not taken, in the words of the catalogue. The reason never
/// repeats the URL.
pub(super) fn refusal(e: &Error) -> String {
    tr_args("urlmount.refused", &[("why", &e.detail)])
}

impl MainUi {
    pub(super) fn open_url_mount(&mut self, bmc: &Bmc) {
        self.fx.url_form = Some(Form {
            bmc: bmc.clone(),
            url: String::new(),
            error: None,
        });
    }

    /// Asks the BMC to fetch and mount `url`.
    fn mount_url(&mut self, bmc: &Bmc, url: RemoteUrl) {
        if self.mounts.contains_key(&bmc.id) {
            return;
        }
        let shown = PathBuf::from(url.without_query());
        self.mounts
            .insert(bmc.id.clone(), Mount::held(bmc, shown, None, None, None));
        self.section = Section::Media;
        self.manage = None;
        let shared = self.shared.clone();
        let tell = self.fx.tell.clone();
        let config = self.inv.merged.as_config().clone();
        let bmc = bmc.clone();
        self.deps.runtime.spawn(async move {
            let event =
                audit::Event::of(Open::Mount, Some(&bmc)).param("image", url.without_query());
            let result = shared
                .login(&config, &bmc, |r| async move {
                    let variant = r.variant.as_deref();
                    // The probe may have learnt since the menu was drawn
                    // that this BMC does not fetch.
                    if !r.driver.accepts_media_url(variant) {
                        return Err(Error::unsupported("mounting from a URL"));
                    }
                    r.driver
                        .mount_iso(&r.target, &r.creds, variant, MediaRequest::Url(url))
                        .await
                })
                .await;
            let outcome = match &result {
                Ok(_) => Ok(()),
                Err(f) => Err(f.to_error()),
            };
            shared.audit(event.result(&outcome));
            tell.send(FxMsg::Url(Msg { bmc, result }));
        });
    }

    pub(super) fn url_mount_answer(&mut self, msg: Msg) {
        let Msg { bmc, result } = msg;
        let waiting = self.mounts.get(&bmc.id).is_some_and(Mount::is_pending);
        match result {
            Ok(media) if waiting => {
                if let Some(mount) = self.mounts.get_mut(&bmc.id) {
                    mount.attach(media);
                }
            }
            // Nobody waits for it any more: take it out again.
            Ok(media) => {
                self.deps.runtime.spawn(async move {
                    let _ = media.eject().await;
                });
            }
            Err(failure) => {
                if waiting {
                    self.mounts.remove(&bmc.id);
                }
                self.problem = Some(Problem { bmc, failure });
            }
        }
    }

    pub(super) fn url_mount_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut form) = self.fx.url_form.take() else {
            return;
        };
        let mut keep = true;
        let mut go = false;
        let response = egui::Modal::new(egui::Id::unique("mount-url")).show(ctx, |ui| {
            ui.set_width(460.0);
            ui.heading(tr_args("urlmount.title", &[("title", form.bmc.title())]));
            ui.add_space(8.0);
            let l = ui.label(tr("urlmount.url"));
            ui.add(
                egui::TextEdit::singleline(&mut form.url)
                    .hint_text(tr("urlmount.url-hint"))
                    .desired_width(460.0),
            )
            .labelled_by(l.id);
            ui.label(RichText::new(tr("urlmount.help")).weak());
            if let Some(e) = &form.error {
                ui.add_space(4.0);
                ui.colored_label(ui.visuals().error_fg_color, e);
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button(tr("urlmount.go")).clicked() {
                    go = true;
                }
                if ui.button(tr("button.cancel")).clicked() {
                    keep = false;
                }
            });
        });
        if response.should_close() {
            keep = false;
        }
        if go {
            // Refused here means: nothing was sent to anyone.
            match RemoteUrl::parse(&form.url) {
                Err(e) => form.error = Some(refusal(&e)),
                Ok(url) => {
                    let bmc = form.bmc.clone();
                    self.mount_url(&bmc, url);
                    keep = false;
                }
            }
        }
        if keep {
            self.fx.url_form = Some(form);
        }
    }
}
