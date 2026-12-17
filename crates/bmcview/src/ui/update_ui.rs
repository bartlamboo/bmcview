//! The update check in the window: asks once when the program starts and
//! once a day after that, and puts a line above the list when a newer
//! version is published. Nothing is downloaded or installed. Switched off
//! in the settings, nothing is asked at all.

use std::sync::Arc;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use bmcview_core::guard::Clock;
use bmcview_core::update::{Source, Version};
use eframe::egui;

use super::MainUi;
use crate::i18n::{tr, tr_args};

/// Between two questions that got an answer.
const DAILY: Duration = Duration::from_secs(24 * 60 * 60);
/// After a question that got none (no network yet, a refusal).
const AFTER_FAILURE: Duration = Duration::from_secs(60 * 60);

/// `None` = nothing newer.
type Answer = Result<Option<Version>, ()>;

pub(super) struct UpdateUi {
    clock: Arc<dyn Clock>,
    /// Whom to ask. `None` until the program arms it: a window built
    /// without one (every test but the ones of this check) asks nobody.
    source: Option<Source>,
    waiting: Option<mpsc::Receiver<Answer>>,
    /// When to ask again. `None` = now.
    next: Option<Instant>,
    /// The newer version that was found.
    found: Option<Version>,
    /// The version whose line the user sent away; a still newer one shows
    /// again. Not kept: the next start says it once more.
    dismissed: Option<Version>,
}

impl UpdateUi {
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            source: None,
            waiting: None,
            next: None,
            found: None,
            dismissed: None,
        }
    }
}

impl MainUi {
    /// Says whom the update check asks. Without this call it asks nobody.
    pub fn check_for_updates(&mut self, source: Source) {
        self.update.source = Some(source);
    }

    /// The newer version the window offers at this moment, and its page.
    #[doc(hidden)]
    pub fn update_offer(&self) -> Option<(String, String)> {
        self.offered().map(|v| (v.to_string(), v.page()))
    }

    fn offered(&self) -> Option<Version> {
        let off = self.config.settings.update_check_off;
        self.update
            .found
            .filter(|v| !off && self.update.dismissed != Some(*v))
    }

    pub(super) fn update_tick(&mut self, ctx: &egui::Context) {
        let now = self.update.clock.now();
        if let Some(rx) = &self.update.waiting {
            match rx.try_recv() {
                Ok(answer) => {
                    self.update.waiting = None;
                    self.update.next = Some(now + answer.map_or(AFTER_FAILURE, |_| DAILY));
                    if let Ok(newer) = answer {
                        self.update.found = newer;
                    }
                }
                Err(mpsc::TryRecvError::Empty) => return,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.update.waiting = None;
                    self.update.next = Some(now + AFTER_FAILURE);
                }
            }
        }
        if self.config.settings.update_check_off {
            // Switched on again, the question is asked at once.
            self.update.next = None;
            self.update.found = None;
            return;
        }
        let Some(source) = self.update.source.clone() else {
            return;
        };
        if self.update.next.is_some_and(|at| now < at) {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.update.waiting = Some(rx);
        let ctx = ctx.clone();
        self.deps.runtime.spawn(async move {
            let answer = source.newer_than(Version::current()).await;
            if let Err(e) = &answer {
                // Never shown: a failed check is nobody's problem.
                tracing::debug!(error = %e, "update check");
            }
            let _ = tx.send(answer.map_err(|_| ()));
            ctx.request_repaint();
        });
    }

    /// The line above the list.
    pub(super) fn update_line(&mut self, ui: &mut egui::Ui) {
        let Some(version) = self.offered() else {
            return;
        };
        ui.horizontal_wrapped(|ui| {
            ui.label(tr_args(
                "update.available",
                &[
                    ("new", &version.to_string()),
                    ("current", &Version::current().to_string()),
                ],
            ));
            ui.hyperlink_to(tr("update.open"), version.page());
            if ui.small_button(tr("notice.dismiss")).clicked() {
                self.update.dismissed = Some(version);
            }
        });
        ui.separator();
    }
}
