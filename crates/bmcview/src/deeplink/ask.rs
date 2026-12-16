//! What the window does with a `bmcview://` link, and with `bmcview open`
//! (module `ui::link`).
//!
//! A link is a remote trigger: anybody can put one on a web page or in a
//! mail. It therefore does exactly one thing: it selects a BMC of the
//! user's own list and ASKS. Until the user answers "Connect", nothing is
//! sent anywhere; the answer then takes the same path as a click on
//! "Connect" in the list. `bmcview open <bmc>` was typed by the user at this
//! machine and connects without the question.

use bmcview_core::config::Bmc;
use eframe::egui;

use super::MainUi;
use crate::deeplink;
use crate::i18n::{tr, tr_args};
use crate::ui::console::Show;

/// What was handed over at start and is not dealt with yet.
pub(super) enum Pending {
    /// A link, as it came in. Looked up once the list is loaded.
    Link(String),
    /// The link named this BMC: the question is on screen.
    Ask(Box<Bmc>),
    /// `bmcview open`: connect on the first frame.
    Connect(String),
}

impl MainUi {
    /// Hands a `bmcview://` link to the window. Nothing happens here but
    /// remembering it.
    pub fn deep_link(&mut self, url: &str) {
        self.pending = Some(Pending::Link(url.to_owned()));
    }

    /// Opens the console of a BMC of the list once the window is up.
    pub fn connect_on_start(&mut self, bmc_id: &str) {
        self.pending = Some(Pending::Connect(bmc_id.to_owned()));
    }

    /// The BMC a link is asking about right now.
    #[doc(hidden)]
    pub fn link_question(&self) -> Option<&str> {
        match &self.pending {
            Some(Pending::Ask(bmc)) => Some(&bmc.id),
            _ => None,
        }
    }

    pub(super) fn link_dialog(&mut self, ctx: &egui::Context) {
        match self.pending.take() {
            None => {}
            Some(Pending::Connect(id)) => {
                if let Some(bmc) = self.entry(&id).cloned() {
                    self.connect(&bmc, Show::InWindow, ctx);
                }
            }
            Some(Pending::Link(url)) => {
                let found =
                    deeplink::target(self.inv.merged.as_config(), &self.inv.info, &url).cloned();
                match found {
                    Ok(bmc) => self.pending = Some(Pending::Ask(Box::new(bmc))),
                    Err(e) => {
                        self.notice = Some(match e {
                            deeplink::LinkError::Unknown(name) => {
                                tr_args("link.unknown", &[("name", &name)])
                            }
                            deeplink::LinkError::Ambiguous(name) => {
                                tr_args("link.ambiguous", &[("name", &name)])
                            }
                            deeplink::LinkError::NotALink | deeplink::LinkError::Rejected => {
                                tr("link.rejected")
                            }
                        });
                    }
                }
                ctx.request_repaint();
            }
            Some(Pending::Ask(bmc)) => {
                let mut connect = false;
                let mut close = false;
                let response = egui::Modal::new(egui::Id::unique("link-ask")).show(ctx, |ui| {
                    ui.set_width(380.0);
                    ui.heading(tr("link.title"));
                    ui.label(tr_args(
                        "link.text",
                        &[("title", bmc.title()), ("host", &bmc.host)],
                    ));
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        if ui.button(tr("menu.connect")).clicked() {
                            connect = true;
                        }
                        if ui.button(tr("button.cancel")).clicked() {
                            close = true;
                        }
                    });
                });
                if connect {
                    self.connect(&bmc, Show::InWindow, ctx);
                } else if !(close || response.should_close()) {
                    self.pending = Some(Pending::Ask(bmc));
                }
            }
        }
    }
}
