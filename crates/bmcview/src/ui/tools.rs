//! The console window's "Tools" menu: screenshots, recording, text copy,
//! typed secrets, the BMC's password on the clipboard.

use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime};

use bmcview_core::audit;
use bmcview_core::clipboard::Copied;
use bmcview_core::config::{Bmc, Source};
use bmcview_core::consoleprefs::typed_name_ok;
use bmcview_core::credentials::SourceKind;
use bmcview_core::record::{self, Recorder};
use bmcview_driver_api::ErrorKind;
use bmcview_kit::textscreen;
use eframe::egui::{self, RichText};

use super::MainUi;
use super::console::{Ask, Env, Session};
use super::shot;
use crate::i18n::{tr, tr_args};

/// How an unreadable cell shows in the review box. The screen's own
/// character set does not have this sign.
const UNREAD: char = '×';

/// A running recording.
pub(super) struct Rec {
    recorder: Recorder,
    begun: Instant,
    /// The picture generation written last.
    seen: Option<u64>,
}

impl Rec {
    pub fn records(&self) -> u64 {
        self.recorder.records()
    }
}

/// Text read from the screen, for the user to check before it goes
/// anywhere.
pub(super) struct Review {
    text: String,
    unmatched: usize,
}

/// The sign that a recording runs: red, and a word for who sees no colour.
pub(super) fn recording_mark(ui: &mut egui::Ui) {
    let red = egui::Color32::from_rgb(220, 40, 40);
    let (rect, _) = ui.allocate_exact_size(egui::vec2(12.0, 12.0), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), 5.0, red);
    ui.label(RichText::new(tr("record.indicator")).color(red).strong());
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

impl Session {
    /// The line of this console in the "Active" list.
    pub(super) fn sidebar_label(&self) -> String {
        let key = if self.recording.is_some() {
            "sidebar.console-recording"
        } else {
            "sidebar.console"
        };
        tr_args(key, &[("title", self.bmc.title())])
    }

    pub(super) fn is_recording(&self) -> bool {
        self.recording.is_some()
    }

    /// The picture at its own size as `<name>-<UTC>.png` in the folder from
    /// the settings.
    pub(super) fn screenshot_to_file(&mut self, env: &Env) {
        let Some(dir) = env
            .prefs
            .screenshot_dir
            .as_deref()
            .filter(|d| !d.is_empty())
        else {
            self.note = Some(tr("tools.no-screenshot-folder"));
            self.asks.push(Ask::Settings);
            return;
        };
        let Some((width, height, rgba)) = self.snapshot() else {
            self.note = Some(tr("tools.no-picture"));
            return;
        };
        let saved = shot::save_png(
            Path::new(dir),
            self.bmc.title(),
            SystemTime::now(),
            width,
            height,
            &rgba,
        );
        self.note = Some(match saved {
            Ok(path) => tr_args(
                "tools.screenshot-saved",
                &[("path", &path.display().to_string())],
            ),
            Err(error) => tr_args("tools.screenshot-failed", &[("error", &error)]),
        });
    }

    fn screenshot_to_clipboard(&mut self, env: &Env) {
        let Some((width, height, rgba)) = self.snapshot() else {
            self.note = Some(tr("tools.no-picture"));
            return;
        };
        self.note = Some(match env.clipboard.set_image(width, height, &rgba) {
            Ok(()) => tr("tools.screenshot-copied"),
            Err(error) => tr_args("tools.clipboard-failed", &[("error", &error)]),
        });
    }

    fn start_recording(&mut self, env: &Env) {
        if self.recording.is_some() {
            return;
        }
        let Some(dir) = env.prefs.recording_dir.as_deref().filter(|d| !d.is_empty()) else {
            self.note = Some(tr("record.no-folder"));
            self.asks.push(Ask::Settings);
            return;
        };
        if self.snapshot().is_none() {
            self.note = Some(tr("tools.no-picture"));
            return;
        }
        let mut stem = shot::safe_name(self.bmc.title());
        stem.push('-');
        stem.push_str(&shot::stamp(SystemTime::now()));
        let path = shot::unused_path(Path::new(dir), &stem, record::EXTENSION);
        match Recorder::create(&path) {
            Ok(recorder) => {
                self.recording = Some(Rec {
                    recorder,
                    begun: Instant::now(),
                    seen: None,
                });
                self.last_recording = None;
                self.note = None;
                // The first picture is the one on screen now.
                self.record_tick();
            }
            Err(error) => {
                self.note = Some(tr_args("record.failed", &[("error", &error.to_string())]));
            }
        }
    }

    /// Ends the recording; the file is complete as it stands.
    pub(super) fn stop_recording(&mut self) {
        if let Some(rec) = self.recording.take() {
            self.last_recording = Some(rec.recorder.path().to_owned());
        }
    }

    /// Writes the picture to the recording when it changed.
    pub(super) fn record_tick(&mut self) {
        let Some(rec) = &self.recording else {
            return;
        };
        let generation = self.picture_generation();
        if generation.is_some() && generation != rec.seen {
            let picture = self.snapshot();
            if let (Some(rec), Some((width, height, rgba))) = (&mut self.recording, picture) {
                rec.seen = generation;
                if let Err(error) = rec
                    .recorder
                    .frame(rec.begun.elapsed(), width, height, &rgba)
                {
                    self.note = Some(tr_args("record.failed", &[("error", &error.to_string())]));
                    self.stop_recording();
                    return;
                }
            }
        }
        if self.has_ended() {
            self.stop_recording();
        }
    }

    /// Reads a text-mode screen into the review box.
    fn copy_text(&mut self) {
        let Some((width, height, rgba)) = self.snapshot() else {
            self.note = Some(tr("tools.no-picture"));
            return;
        };
        match textscreen::read(width, height, &rgba) {
            Some(screen) => {
                self.review = Some(Review {
                    text: screen
                        .text()
                        .replace(textscreen::UNMATCHED_MARK, &UNREAD.to_string()),
                    unmatched: screen.unmatched(),
                });
            }
            None => {
                self.review = None;
                self.note = Some(tr("tools.no-text-screen"));
            }
        }
    }

    pub(super) fn tools_menu(&mut self, ui: &mut egui::Ui, env: &Env, window_focused: bool) {
        if ui
            .button(tr("tools.screenshot-file"))
            .on_hover_text(tr("tools.screenshot-shortcut"))
            .clicked()
        {
            self.screenshot_to_file(env);
        }
        if ui.button(tr("tools.screenshot-clipboard")).clicked() {
            self.screenshot_to_clipboard(env);
        }
        ui.separator();
        if self.recording.is_some() {
            if ui.button(tr("record.stop")).clicked() {
                self.stop_recording();
            }
        } else if ui
            .add_enabled(!self.has_ended(), egui::Button::new(tr("record.start")))
            .clicked()
        {
            self.start_recording(env);
        }
        if ui.button(tr("tools.copy-text")).clicked() {
            self.copy_text();
        }
        ui.separator();
        // Only here, in the window that has the keyboard, can a stored
        // secret be typed.
        let mut picked = None;
        ui.menu_button(tr("tools.type-secret"), |ui| {
            let names: Vec<&String> = env
                .prefs
                .secrets
                .iter()
                .filter(|n| typed_name_ok(n))
                .collect();
            for name in &names {
                if ui.button(name.as_str()).clicked() {
                    picked = Some((*name).clone());
                }
            }
            if names.is_empty() {
                ui.label(RichText::new(tr("tools.no-secrets")).weak());
            }
        });
        if let Some(name) = picked {
            self.offer_secret(&name, window_focused, env);
        }
        if ui.button(tr("tools.copy-password")).clicked() {
            self.asks.push(Ask::CopyPassword);
        }
        ui.separator();
        if ui.button(tr("tools.settings")).clicked() {
            self.asks.push(Ask::Settings);
        }
    }

    pub(super) fn recording_ui(&mut self, ui: &mut egui::Ui) {
        if let Some(rec) = &self.recording {
            let name = file_name(rec.recorder.path());
            let mut stop = false;
            ui.horizontal_wrapped(|ui| {
                ui.label(tr_args("record.running", &[("file", &name)]));
                stop = ui.button(tr("record.stop")).clicked();
            });
            if stop {
                self.stop_recording();
            }
        } else if let Some(path) = self.last_recording.clone() {
            ui.horizontal_wrapped(|ui| {
                ui.label(tr_args(
                    "record.saved",
                    &[("path", &path.display().to_string())],
                ));
                if ui.button(tr("record.play")).clicked() {
                    self.asks.push(Ask::Play(path.clone()));
                }
                if ui.small_button(tr("notice.dismiss")).clicked() {
                    self.last_recording = None;
                }
            });
        }
    }

    pub(super) fn review_ui(&mut self, ui: &mut egui::Ui, env: &Env) {
        let Some(review) = &mut self.review else {
            return;
        };
        let mut copy = false;
        let mut close = false;
        ui.group(|ui| {
            let title = ui.label(RichText::new(tr("review.title")).strong());
            if review.unmatched > 0 {
                ui.colored_label(
                    ui.visuals().warn_fg_color,
                    tr_args(
                        "review.unmatched",
                        &[
                            ("count", &review.unmatched.to_string()),
                            ("mark", &UNREAD.to_string()),
                        ],
                    ),
                );
            }
            egui::ScrollArea::vertical()
                .id_salt("text-review")
                .max_height(220.0)
                .show(ui, |ui| {
                    ui.add(
                        egui::TextEdit::multiline(&mut review.text)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(f32::INFINITY),
                    )
                    .labelled_by(title.id);
                });
            ui.horizontal(|ui| {
                copy = ui.button(tr("review.copy")).clicked();
                close = ui.button(tr("button.close")).clicked();
            });
        });
        if copy {
            self.note = Some(match env.clipboard.set_text(&review.text, false) {
                Ok(()) => tr("review.copied"),
                Err(error) => tr_args("tools.clipboard-failed", &[("error", &error)]),
            });
        }
        if close {
            self.review = None;
        }
    }
}

impl MainUi {
    /// What a console window asked for during its frame.
    pub(super) fn handle_asks(&mut self, session: &mut Session, ctx: &egui::Context) {
        for ask in std::mem::take(&mut session.asks) {
            match ask {
                Ask::Settings => self.open_console_settings(),
                Ask::Play(path) => self.open_player(&path),
                Ask::ShowSentKeys(show) => {
                    self.config.console.sent_keys_off = !show;
                    self.save_config();
                }
                Ask::CopyPassword => {
                    if let Some(text) = self.copy_password(&session.bmc, ctx) {
                        session.note = Some(text);
                    }
                }
            }
        }
    }

    /// Looks the password up, off the window's thread. Returns a refusal.
    pub(super) fn copy_password(&mut self, bmc: &Bmc, ctx: &egui::Context) -> Option<String> {
        let config = self.inv.merged.as_config().clone();
        let bmc = config.get(&bmc.id).cloned().unwrap_or_else(|| bmc.clone());
        let from_command = bmc
            .profile
            .as_deref()
            .and_then(|name| config.profile(name))
            .is_some_and(|p| matches!(p.source, Source::Command { .. }));
        if from_command {
            // A helper program is not run to fill the clipboard.
            self.shared
                .audit(audit::Event::password_copy(&bmc).failed(ErrorKind::Local));
            return Some(tr("copy.refused-command"));
        }
        let resolver = self.shared.resolver.clone();
        let slot = self.cx.copy_slot.clone();
        let ctx = ctx.clone();
        self.deps.runtime.spawn_blocking(move || {
            let result = resolver.resolve(&config, &bmc).map_err(|e| e.to_error());
            slot.lock()
                .unwrap_or_else(|e| e.into_inner())
                .push((bmc, result));
            ctx.request_repaint();
        });
        None
    }

    /// Puts looked-up passwords on the clipboard.
    pub(super) fn copy_results(&mut self, now: Instant) {
        let results =
            std::mem::take(&mut *self.cx.copy_slot.lock().unwrap_or_else(|e| e.into_inner()));
        for (bmc, result) in results {
            let event = audit::Event::password_copy(&bmc);
            let (text, event) = match result {
                Ok(resolved) if resolved.source == SourceKind::Command => {
                    (tr("copy.refused-command"), event.failed(ErrorKind::Local))
                }
                Ok(resolved) => {
                    // One password at a time: the one before leaves first.
                    if let Some(old) = self.cx.copied.take() {
                        old.clear(self.cx.clipboard.as_ref());
                    }
                    match Copied::put(self.cx.clipboard.as_ref(), resolved.secret, now) {
                        Ok(copied) => {
                            self.cx.copied = Some(copied);
                            let seconds = bmcview_core::clipboard::PASSWORD_CLEAR_AFTER.as_secs();
                            (
                                tr_args("copy.done", &[("seconds", &seconds.to_string())]),
                                event.ok(),
                            )
                        }
                        Err(error) => (
                            tr_args("tools.clipboard-failed", &[("error", &error)]),
                            event.failed(ErrorKind::Local),
                        ),
                    }
                }
                Err(error) => (
                    tr_args("copy.failed", &[("error", &error.detail)]),
                    event.failed(error.kind),
                ),
            };
            self.shared.audit(event);
            match self.sessions.get_mut(&bmc.id) {
                Some(session) => session.note = Some(text),
                None => self.notice = Some(text),
            }
        }
    }

    /// Takes a copied password off the clipboard when its time is up.
    pub(super) fn clipboard_tick(&mut self, ctx: &egui::Context, now: Instant) {
        let Some(copied) = &self.cx.copied else {
            return;
        };
        if copied.is_due(now) {
            if let Some(copied) = self.cx.copied.take() {
                copied.clear(self.cx.clipboard.as_ref());
            }
        } else {
            ctx.request_repaint_after(copied.left(now));
        }
    }

    /// What the clipboard is still to be cleared of, for tests.
    #[doc(hidden)]
    pub fn password_on_clipboard(&self) -> bool {
        self.cx.copied.is_some()
    }
}

/// The recordings in a folder, newest name first.
pub(super) fn recordings_in(dir: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|e| e == record::EXTENSION))
        .collect();
    found.sort();
    found.reverse();
    found.truncate(50);
    found
}
