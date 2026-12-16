//! Keys this program types into a console by itself: a pasted text, a
//! stored secret, a macro. One at a time per console.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use bmcview_core::audit;
use bmcview_core::consoleprefs::typed_entry;
use bmcview_core::macros::{self, Sent};
use bmcview_driver_api::{Error, ErrorKind, Input, Macro};
use bmcview_kit::layouts::{self, Layout, Press};
use eframe::egui::{self, RichText};

use super::MainUi;
use super::console::{Env, Session};
use super::work::Msg;
use crate::i18n::{tr, tr_args};

/// A longer text is shown first; a short single line is typed at once.
const CONFIRM_ABOVE: usize = 40;
/// How much of the text the confirmation shows.
const PREVIEW: usize = 80;

/// What is being typed. The texts on screen and the audit entry differ.
#[derive(Clone)]
pub(super) enum Job {
    Paste,
    /// A stored secret, by its name.
    Secret(String),
    Macro(String),
}

pub(super) enum Work {
    /// Characters, each a row of key presses.
    Text(Vec<Vec<Press>>),
    /// Key events at their times.
    Keys(Vec<(Duration, Input)>),
}

impl Work {
    /// Characters, or steps of a macro.
    fn total(&self) -> usize {
        match self {
            Work::Text(characters) => characters.len(),
            Work::Keys(timeline) => {
                let mut times: Vec<Duration> = timeline.iter().map(|(at, _)| *at).collect();
                times.dedup();
                times.len()
            }
        }
    }
}

pub(super) enum State {
    Idle,
    /// The user is asked before anything is typed.
    Confirm {
        job: Job,
        work: Work,
        question: String,
        /// The start of a pasted text; a secret is never shown.
        preview: Option<String>,
        lines: usize,
        layout: &'static str,
    },
    Running {
        job: Job,
        stop: Arc<AtomicBool>,
        done: Arc<AtomicUsize>,
        total: usize,
    },
    /// What the last job did, until dismissed.
    Report(String),
}

impl State {
    /// Is the keyboard taken (asked or running)?
    pub fn busy(&self) -> bool {
        matches!(self, State::Confirm { .. } | State::Running { .. })
    }

    /// Stops a running job after the character or step it is at.
    pub fn stop(&mut self) {
        match self {
            State::Running { stop, .. } => stop.store(true, Ordering::SeqCst),
            State::Confirm { .. } => *self = State::Idle,
            _ => {}
        }
    }

    fn types_a_secret(&self) -> bool {
        matches!(
            self,
            State::Confirm {
                job: Job::Secret(_),
                ..
            } | State::Running {
                job: Job::Secret(_),
                ..
            }
        )
    }
}

/// The name a layout goes by on screen.
pub(super) fn layout_name(id: &str) -> String {
    id.to_uppercase()
}

fn layout_note(layout: &str) -> String {
    tr_args("paste.layout-note", &[("layout", &layout_name(layout))])
}

/// Characters as a list for the screen; a control character by its number.
fn listed(characters: &[char]) -> String {
    let mut list: Vec<String> = Vec::new();
    for c in characters {
        let shown = if c.is_control() {
            format!("U+{:04X}", *c as u32)
        } else {
            c.to_string()
        };
        if !list.contains(&shown) {
            list.push(shown);
        }
    }
    list.join(" ")
}

impl Session {
    /// The layout of the machine's keyboard, as the entry says. `None` when
    /// the entry names one this version does not have.
    pub(super) fn layout(&self) -> Option<&'static Layout> {
        layouts::for_setting(self.bmc.keyboard_layout.as_deref())
    }

    fn layout_or_report(&mut self) -> Option<&'static Layout> {
        let layout = self.layout();
        if layout.is_none() {
            let id = self.bmc.keyboard_layout.clone().unwrap_or_default();
            self.paste = State::Report(tr_args("paste.unknown-layout", &[("layout", &id)]));
        }
        layout
    }

    /// The hover text of the paste button.
    pub(super) fn paste_note(&self) -> String {
        layout_note(self.layout().map_or(layouts::DEFAULT, |l| l.id))
    }

    /// A clipboard text arrived for this console.
    pub(super) fn offer_paste(&mut self, text: &str, env: &Env) {
        if !self.can_type() || !env.caps.keyboard || text.is_empty() {
            return;
        }
        let Some(layout) = self.layout_or_report() else {
            return;
        };
        let plan = layouts::plan(text, layout);
        if !plan.is_typable() {
            // All or nothing: a text with holes in it is not what was meant.
            self.paste = State::Report(tr_args(
                "paste.untypable",
                &[
                    ("count", &plan.untypable.len().to_string()),
                    ("layout", &layout_name(layout.id)),
                    ("characters", &listed(&plan.untypable)),
                ],
            ));
            return;
        }
        if plan.characters.is_empty() {
            self.paste = State::Report(tr("paste.nothing"));
            return;
        }
        let count = plan.characters.len();
        let lines = text.lines().count();
        let multiline = text.contains(['\n', '\r']);
        let work = Work::Text(plan.characters);
        if text.chars().count() > CONFIRM_ABOVE || multiline {
            let mut preview: String = text.chars().take(PREVIEW).collect();
            if text.chars().count() > PREVIEW {
                preview.push('…');
            }
            // The keyboard is ours from now on: what was held is forgotten
            // here and released by the job, or stays as it was on cancel.
            self.paste = State::Confirm {
                job: Job::Paste,
                work,
                question: tr_args("paste.confirm", &[("count", &count.to_string())]),
                preview: Some(preview),
                lines: if multiline { lines.max(2) } else { 1 },
                layout: layout.id,
            };
            self.hand_over_keyboard();
        } else {
            self.begin(Job::Paste, work, env);
        }
    }

    /// The menu entry of a stored secret was used. Every refusal types
    /// nothing at all.
    pub(super) fn offer_secret(&mut self, name: &str, focused: bool, env: &Env) {
        let args = [("name", name)];
        let refusal = if self.view_only {
            Some("secret.refused-view-only")
        } else if self.read_only() {
            Some("secret.refused-read-only")
        } else if !focused {
            Some("secret.refused-focus")
        } else if !self.can_type() || !env.caps.keyboard {
            Some("secret.refused-busy")
        } else {
            None
        };
        if let Some(key) = refusal {
            self.note = Some(tr_args(key, &args));
            return;
        }
        let Some(layout) = self.layout_or_report() else {
            return;
        };
        let value = match env.secrets.get(&typed_entry(name)) {
            Ok(Some(value)) if !value.is_empty() => value,
            Ok(_) => {
                self.note = Some(tr_args("secret.missing", &args));
                return;
            }
            Err(e) => {
                self.note = Some(tr_args(
                    "secret.unavailable",
                    &[("name", name), ("error", &e.to_string())],
                ));
                return;
            }
        };
        let plan = layouts::plan(value.expose(), layout);
        if !plan.is_typable() {
            // How many, never which: that would show part of the secret.
            self.note = Some(tr_args(
                "secret.untypable",
                &[
                    ("name", name),
                    ("layout", &layout_name(layout.id)),
                    ("count", &plan.untypable.len().to_string()),
                ],
            ));
            return;
        }
        self.paste = State::Confirm {
            job: Job::Secret(name.to_owned()),
            question: tr_args(
                "secret.confirm",
                &[
                    ("name", name),
                    ("bmc", self.bmc.title()),
                    ("layout", &layout_name(layout.id)),
                    ("count", &plan.characters.len().to_string()),
                ],
            ),
            work: Work::Text(plan.characters),
            preview: None,
            lines: 1,
            layout: layout.id,
        };
        self.hand_over_keyboard();
    }

    /// A secret is typed only while its window has the keyboard.
    pub(super) fn window_lost_focus(&mut self) {
        if self.paste.types_a_secret() {
            let asked = matches!(self.paste, State::Confirm { .. });
            self.paste.stop();
            if asked {
                self.note = Some(tr("secret.cancelled-focus"));
            }
        }
    }

    /// A macro from the menu: key positions at their times.
    pub(super) fn run_macro(&mut self, m: &Macro, env: &Env) {
        if !self.can_type() || !env.caps.keyboard {
            return;
        }
        if let Err(e) = macros::check(m) {
            self.paste = State::Report(tr_args(
                "macro.invalid",
                &[("name", &m.name), ("error", &e)],
            ));
            return;
        }
        let timeline = macros::timeline(m);
        if timeline.is_empty() {
            return;
        }
        self.begin(Job::Macro(m.name.clone()), Work::Keys(timeline), env);
    }

    /// Typed keys stop following this machine's keyboard without a release
    /// of their own: the job starts with one.
    fn hand_over_keyboard(&mut self) {
        self.pending.clear();
        // What is typed from here on is not this window's own typing.
        self.unconfirmed.clear();
        self.keys.clear();
        self.active = false;
    }

    fn begin(&mut self, job: Job, work: Work, env: &Env) {
        let Some(console) = &self.console else {
            self.paste = State::Idle;
            return;
        };
        if !self.may_send() {
            self.paste = State::Idle;
            return;
        }
        let tx = console.input.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let done = Arc::new(AtomicUsize::new(0));
        let total = work.total();
        self.paste = State::Running {
            job: job.clone(),
            stop: stop.clone(),
            done: done.clone(),
            total,
        };
        self.hand_over_keyboard();
        let shared = env.shared.clone();
        let bmc = self.bmc.clone();
        let pace = env.prefs.pace();
        env.runtime.spawn(async move {
            let sent = match &work {
                Work::Text(characters) => {
                    macros::type_out(characters, pace, &tx, &stop, &done).await
                }
                Work::Keys(timeline) => {
                    if tx.send(Input::ReleaseAll).await.is_ok() {
                        macros::play(timeline, &tx, &stop, &done).await
                    } else {
                        Sent {
                            done: 0,
                            complete: false,
                            alive: false,
                        }
                    }
                }
            };
            // The log gets the length, never the text.
            let event = match &job {
                Job::Paste => Some(audit::Event::paste(&bmc, sent.done)),
                Job::Secret(name) => Some(audit::Event::typed_secret(&bmc, name, sent.done)),
                Job::Macro(_) => None,
            };
            let error = if sent.alive {
                if let Some(event) = event {
                    shared.audit(event.ok());
                }
                None
            } else {
                if let Some(event) = event {
                    shared.audit(event.failed(ErrorKind::Disconnected));
                }
                Some(Error::new(
                    ErrorKind::Disconnected,
                    "the console ended while typing",
                ))
            };
            shared.send(Msg::Pasted {
                bmc_id: bmc.id,
                typed: sent.done,
                total,
                error,
            });
        });
    }

    pub(super) fn paste_ui(&mut self, ui: &mut egui::Ui, env: &Env) {
        let mut start = false;
        let mut clear = false;
        let mut cancel = false;
        match &self.paste {
            State::Idle => {}
            State::Confirm {
                question,
                preview,
                lines,
                layout,
                ..
            } => {
                ui.group(|ui| {
                    ui.label(RichText::new(question).strong());
                    if let Some(preview) = preview {
                        ui.label(RichText::new(preview).monospace());
                    }
                    if *lines > 1 {
                        ui.label(tr_args("paste.lines", &[("lines", &lines.to_string())]));
                    }
                    ui.label(RichText::new(layout_note(layout)).weak());
                    ui.horizontal(|ui| {
                        if ui.button(tr("paste.type-it")).clicked() {
                            start = true;
                        }
                        if ui.button(tr("button.cancel")).clicked() {
                            cancel = true;
                        }
                    });
                });
            }
            State::Running {
                job,
                stop,
                done,
                total,
                ..
            } => {
                ui.horizontal(|ui| {
                    let args = [
                        ("done", done.load(Ordering::SeqCst).to_string()),
                        ("total", total.to_string()),
                    ];
                    let args: Vec<(&str, &str)> =
                        args.iter().map(|(k, v)| (*k, v.as_str())).collect();
                    ui.label(match job {
                        Job::Macro(name) => tr_args(
                            "macro.progress",
                            &[("name", name.as_str()), args[0], args[1]],
                        ),
                        _ => tr_args("paste.progress", &args),
                    });
                    if ui.button(tr("paste.stop")).clicked() {
                        stop.store(true, Ordering::SeqCst);
                    }
                });
            }
            State::Report(text) => {
                ui.horizontal_wrapped(|ui| {
                    ui.label(text);
                    if ui.small_button(tr("notice.dismiss")).clicked() {
                        clear = true;
                    }
                });
            }
        }
        if clear || cancel {
            self.paste = State::Idle;
        }
        if cancel && self.can_type() {
            // Whatever was held when the question came up is let go.
            self.pending.push_back(Input::ReleaseAll);
        }
        if start
            && let State::Confirm { job, work, .. } =
                std::mem::replace(&mut self.paste, State::Idle)
        {
            self.begin(job, work, env);
        }
    }
}

impl MainUi {
    /// The typing task has ended.
    pub(super) fn pasted(
        &mut self,
        bmc_id: &str,
        typed: usize,
        total: usize,
        error: Option<Error>,
    ) {
        let Some(session) = self.sessions.get_mut(bmc_id) else {
            return;
        };
        let State::Running { job, .. } = &session.paste else {
            return;
        };
        let (keys, name) = match job {
            Job::Paste => (["paste.ended", "paste.stopped", "paste.done"], ""),
            Job::Secret(name) => (
                ["secret.ended", "secret.stopped", "secret.done"],
                name.as_str(),
            ),
            Job::Macro(name) => (
                ["macro.ended", "macro.stopped", "macro.done"],
                name.as_str(),
            ),
        };
        let key = if error.is_some() {
            keys[0]
        } else if typed < total {
            keys[1]
        } else {
            keys[2]
        };
        let (typed, total) = (typed.to_string(), total.to_string());
        let mut args = vec![("typed", typed.as_str()), ("total", total.as_str())];
        if !name.is_empty() {
            args.push(("name", name));
        }
        let text = tr_args(key, &args);
        session.paste = State::Report(text);
    }
}
