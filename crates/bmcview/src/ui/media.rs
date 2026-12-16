//! Virtual media: mounting an ISO image on a BMC and watching it.
//!
//! The image is served by this application itself (the kit's HTTP server
//! for ISO files); the driver gets it as a `Publisher` and never learns
//! where the file lives.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use bmcview_core::audit::{self, Open};
use bmcview_core::config::Bmc;
use bmcview_driver_api::{Error, Media, MediaState, Publisher};
use eframe::egui::{self, RichText};
use tokio::task::JoinHandle;

use super::dialogs::Problem;
use super::pick::PathField;
use super::work::{Failure, Msg, Op};
use super::{MainUi, Quit, Section};
use crate::i18n::{self, tr, tr_args};

/// Every interface, any free port.
const DEFAULT_BIND: &str = "0.0.0.0:0";

pub(super) struct MountForm {
    bmc: Bmc,
    path: String,
    field: PathField,
    bind: String,
    error: Option<String>,
}

pub(super) struct Mount {
    pub bmc: Bmc,
    image: PathBuf,
    /// `None` while the BMC is asked, and again once eject has begun.
    media: Option<Media>,
    addr: Option<SocketAddr>,
    /// Keeps the server alive as long as the image is mounted.
    server: Option<Arc<dyn Publisher>>,
    ejecting: bool,
}

impl Mount {
    /// An entry made outside this file: an image the BMC fetches itself
    /// (no server of ours), or one a flow has mounted already.
    pub fn held(
        bmc: &Bmc,
        image: PathBuf,
        media: Option<Media>,
        addr: Option<SocketAddr>,
        server: Option<Arc<dyn Publisher>>,
    ) -> Self {
        Self {
            bmc: bmc.clone(),
            image,
            media,
            addr,
            server,
            ejecting: false,
        }
    }

    /// The BMC has accepted what a pending entry asked for.
    pub fn attach(&mut self, media: Media) {
        self.media = Some(media);
    }

    /// Asked for, not there yet.
    pub fn is_pending(&self) -> bool {
        self.media.is_none() && !self.ejecting
    }
}

impl MainUi {
    pub(super) fn open_mount(&mut self, bmc: &Bmc) {
        self.mount_form = Some(MountForm {
            bmc: bmc.clone(),
            path: String::new(),
            field: PathField::default(),
            bind: DEFAULT_BIND.to_owned(),
            error: None,
        });
    }

    pub(super) fn mount(&mut self, bmc: &Bmc, image: PathBuf, bind: SocketAddr) {
        if self.mounts.contains_key(&bmc.id) {
            return;
        }
        self.mounts.insert(
            bmc.id.clone(),
            Mount {
                bmc: bmc.clone(),
                image: image.clone(),
                media: None,
                addr: None,
                server: None,
                ejecting: false,
            },
        );
        self.section = Section::Media;
        self.manage = None;
        self.start(bmc, Op::Mount { image, bind });
    }

    pub(super) fn mounted(
        &mut self,
        bmc_id: &str,
        media: Media,
        addr: SocketAddr,
        server: Arc<dyn Publisher>,
    ) {
        match self.mounts.get_mut(bmc_id) {
            Some(mount) if mount.is_pending() => {
                mount.media = Some(media);
                mount.addr = Some(addr);
                mount.server = Some(server);
            }
            // Nobody waits for it any more: take it out again.
            _ => {
                self.deps.runtime.spawn(async move {
                    let _ = media.eject().await;
                    drop(server);
                });
            }
        }
    }

    /// Ejects the image of a BMC. The entry stays until the BMC confirmed.
    pub(super) fn eject(&mut self, bmc_id: &str) -> Option<JoinHandle<()>> {
        let mount = self.mounts.get_mut(bmc_id)?;
        let media = mount.media.take()?;
        mount.ejecting = true;
        let server = mount.server.clone();
        let bmc = mount.bmc.clone();
        let shared = self.shared.clone();
        Some(self.deps.runtime.spawn(async move {
            let result = media.eject().await;
            drop(server);
            shared.audit(audit::Event::of(Open::Eject, Some(&bmc)).result(&result));
            shared.send(Msg::Ejected { bmc, result });
        }))
    }

    pub(super) fn ejected(&mut self, bmc: &Bmc, result: Result<(), Error>) {
        self.mounts.remove(&bmc.id);
        if let Err(e) = result {
            // Not confirmed: the BMC may still hold the image. Say so, and
            // do not quit as if all were well.
            if self.quit == Quit::Ejecting {
                self.quit = Quit::No;
            }
            self.notice = Some(tr_args("media.eject-failed", &[("title", bmc.title())]));
            self.problem = Some(Problem {
                bmc: bmc.clone(),
                failure: Failure::Error(e),
            });
        }
    }

    pub(super) fn mount_dialog(&mut self, ctx: &egui::Context) {
        let Some(mut form) = self.mount_form.take() else {
            return;
        };
        let mut keep = true;
        let mut go = false;
        let picker = self.cx.picker.clone();
        let runtime = self.deps.runtime.clone();
        let response = egui::Modal::new(egui::Id::unique("mount")).show(ctx, |ui| {
            ui.set_width(420.0);
            ui.heading(tr_args("mount.title", &[("title", form.bmc.title())]));
            ui.add_space(8.0);
            let l = ui.label(tr("mount.path"));
            form.field
                .show(ui, &picker, &runtime, &l, &mut form.path, 420.0);
            ui.add_space(4.0);
            let l = ui.label(tr("mount.bind"));
            ui.add(egui::TextEdit::singleline(&mut form.bind).desired_width(420.0))
                .labelled_by(l.id);
            ui.label(RichText::new(tr("mount.bind-help")).weak());
            if let Some(e) = &form.error {
                ui.add_space(4.0);
                ui.colored_label(ui.visuals().error_fg_color, e);
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button(tr("mount.go")).clicked() {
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
            let path = PathBuf::from(form.path.trim());
            match form.bind.trim().parse::<SocketAddr>() {
                Err(_) => form.error = Some(tr("mount.error.bind")),
                Ok(_) if !path.is_file() => form.error = Some(tr("mount.error.path")),
                Ok(bind) => {
                    let bmc = form.bmc.clone();
                    self.mount(&bmc, path, bind);
                    keep = false;
                }
            }
        }
        if keep {
            self.mount_form = Some(form);
        }
    }

    pub(super) fn media_view(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        ui.label(RichText::new(tr("media.title")).strong());
        ui.label(RichText::new(tr("media.how")).weak());
        ui.add_space(8.0);
        if self.mounts.is_empty() {
            ui.label(tr("media.empty"));
            return;
        }
        let mut eject = None;
        for (id, mount) in &self.mounts {
            ui.group(|ui| {
                ui.label(RichText::new(mount.bmc.title()).strong());
                ui.label(mount.image.display().to_string());
                match &mount.media {
                    None if mount.ejecting => {
                        ui.label(tr("media.ejecting"));
                    }
                    None => {
                        ui.label(i18n::media_state(MediaState::Connecting));
                    }
                    Some(media) => {
                        let status = media.status.borrow().clone();
                        ui.label(i18n::media_state(status.state));
                        ui.label(tr_args(
                            "media.counters",
                            &[
                                ("reads", &status.reads.to_string()),
                                ("bytes", &bytes_text(status.bytes)),
                            ],
                        ));
                        if let Some(addr) = mount.addr {
                            ui.label(
                                RichText::new(tr_args(
                                    "media.served-from",
                                    &[("address", &addr.to_string())],
                                ))
                                .weak(),
                            );
                        }
                        if let Some(e) = &status.error {
                            ui.colored_label(
                                ui.visuals().error_fg_color,
                                format!("{} {}", i18n::error_title(e.kind), e.detail),
                            );
                            ui.label(i18n::what_now(e.kind));
                        }
                        if ui.button(tr("media.eject")).clicked() {
                            eject = Some(id.clone());
                        }
                    }
                }
            });
            ui.add_space(6.0);
        }
        if let Some(id) = eject {
            self.eject(&id);
        }
    }
}

fn bytes_text(bytes: u64) -> String {
    const MIB: f64 = 1024.0 * 1024.0;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if (bytes as f64) < MIB {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1} MiB", bytes as f64 / MIB)
    }
}
