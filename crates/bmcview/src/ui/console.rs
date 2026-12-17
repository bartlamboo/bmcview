//! Console windows: one per open session, each in its own viewport.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bmcview_core::audit::{self, Open};
use bmcview_core::clipboard::{Clipboard, Copied};
use bmcview_core::config::{Bmc, Layout};
use bmcview_core::consoleprefs::{ConsolePrefs, Geometry, GeometryStore};
use bmcview_core::credentials::Resolved;
use bmcview_core::guard::Clock;
use bmcview_core::paths::Paths;
use bmcview_core::secrets::SecretStore;
use bmcview_core::sessions::{self, Idle, Reconnect};
use bmcview_driver_api::{
    Access, Capabilities, Console, EndReason, Error, ErrorKind, Event, Input, Macro, Phase,
    ShareAnswer, buttons,
};
use bmcview_kit::keys::usage;
use eframe::egui::{self, RichText, Sense, vec2};
use tokio::sync::mpsc::error::{TryRecvError, TrySendError};
use tokio::task::JoinHandle;

use super::keys::{KeyState, combo};
use super::paste;
use super::work::{Failure, Op, Shared};
use super::{ConsoleFacts, MainUi};
use super::{aspect, clip, prefs_ui, record_ui, tools};
use crate::i18n::{self, tr, tr_args};

/// Key combinations this machine keeps for itself; the menu sends them.
/// Room kept free behind the bar's buttons, for the start of the state.
const BAR_SPARE: f32 = 60.0;
/// What the whole bar needs before it was measured.
const BAR_GUESS: f32 = 1090.0;
/// No console window smaller than this: the short bar still fits in it.
const SMALLEST_WINDOW: [f32; 2] = [380.0, 320.0];
const COMBOS: [(&str, &[u8]); 6] = [
    (
        "console.keys.ctrl-alt-del",
        &[usage::LEFT_CTRL, usage::LEFT_ALT, usage::DELETE],
    ),
    ("console.keys.alt-tab", &[usage::LEFT_ALT, usage::TAB]),
    ("console.keys.alt-f4", &[usage::LEFT_ALT, usage::F1 + 3]),
    ("console.keys.win", &[usage::LEFT_GUI]),
    ("console.keys.print-screen", &[usage::PRINT_SCREEN]),
    ("console.keys.ctrl-esc", &[usage::LEFT_CTRL, usage::ESCAPE]),
];

/// How long a key that was sent stays on the picture.
const SENT_KEY_SHOWN: Duration = Duration::from_millis(1600);
/// No more than this many sent keys are on the picture at once.
const SENT_KEYS_MAX: usize = 20;
/// Key presses of this window the driver has not confirmed yet, at most.
const UNCONFIRMED_MAX: usize = 64;

/// HID usages of the letters egui reports as clipboard events, not as keys.
const KEY_C: u8 = usage::A + 2;
const KEY_X: u8 = usage::A + 23;

pub(super) fn viewport_id(bmc_id: &str) -> egui::ViewportId {
    egui::ViewportId::from_hash_of(("console", bmc_id))
}

/// What a console window asks the main window to do.
pub(super) enum Ask {
    /// Open the console settings.
    Settings,
    /// Put the BMC's password on the clipboard.
    CopyPassword,
    /// Open a recording in the player.
    Play(PathBuf),
    /// Show the keys that were sent, in every console, from now on.
    ShowSentKeys(bool),
}

/// The answer of the credential lookup for "copy password".
pub(super) type CopySlot = Arc<Mutex<Vec<(Bmc, Result<Resolved, Error>)>>>;

/// What the console features keep beside the sessions.
pub(super) struct Extras {
    /// The clock waiting times are counted on; tests move it.
    pub clock: Arc<dyn Clock>,
    pub clipboard: Arc<dyn Clipboard>,
    /// The file window of the system.
    pub picker: Arc<dyn super::pick::FilePicker>,
    /// Where each console window was when it was last open.
    pub geometry: GeometryStore,
    /// The wall of consoles fills the main window.
    pub wall: bool,
    /// A password on the clipboard that has to leave it again.
    pub copied: Option<Copied>,
    pub settings: Option<prefs_ui::Settings>,
    pub player: Option<record_ui::PlayerWindow>,
    /// The settings / the player were just asked for: bring them forward.
    pub settings_front: bool,
    /// The settings window had the keyboard when it was last drawn.
    pub settings_focused: bool,
    /// The dialogs of the settings pages are drawn in the settings window
    /// (they were asked for there), not in the main window.
    pub settings_dialogs: bool,
    pub settings_dialog_was_pending: bool,
    pub player_front: bool,
    /// Console windows the wall brought forward, in order.
    pub focus_requests: Vec<String>,
    /// The console whose tab is chosen; `None` is the tab of the list.
    pub tab: Option<String>,
    /// Where the console of an entry was asked for last: a connect that
    /// runs again after a question keeps its place.
    pub shown: BTreeMap<String, Show>,
    /// Consoles whose window counts as hidden (set by tests; a real window
    /// reports it by itself).
    pub hidden: BTreeSet<String>,
    pub copy_slot: CopySlot,
}

impl Extras {
    pub fn new(paths: &Paths, clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            clipboard: Arc::new(clip::SystemClipboard::default()),
            picker: Arc::new(super::pick::SystemPicker),
            geometry: GeometryStore::load(&GeometryStore::file_beside(&paths.config_file())),
            wall: false,
            copied: None,
            settings: None,
            player: None,
            settings_front: false,
            settings_focused: false,
            settings_dialogs: false,
            settings_dialog_was_pending: false,
            player_front: false,
            focus_requests: Vec::new(),
            tab: None,
            shown: BTreeMap::new(),
            hidden: BTreeSet::new(),
            copy_slot: Arc::default(),
        }
    }
}

impl Drop for Extras {
    /// A copied password does not outlive the program on the clipboard.
    fn drop(&mut self) {
        if let Some(copied) = self.copied.take() {
            copied.clear(self.clipboard.as_ref());
        }
    }
}

/// What a console window needs from the main window for one frame.
pub(super) struct Env<'a> {
    pub caps: Capabilities,
    pub runtime: &'a tokio::runtime::Handle,
    pub shared: &'a Arc<Shared>,
    pub prefs: &'a ConsolePrefs,
    /// The driver's macros, then the user's.
    pub macros: &'a [Macro],
    pub secrets: &'a Arc<dyn SecretStore>,
    pub clipboard: &'a Arc<dyn Clipboard>,
    /// The window is not on screen: no picture is handed to the graphics
    /// card.
    pub hidden: bool,
}

struct Share {
    request: u32,
    user: String,
    address: String,
}

/// One console: from the click on Connect until its window is gone.
pub(super) struct Session {
    pub bmc: Bmc,
    started: Instant,
    /// `None` while the login runs.
    pub(super) console: Option<Console>,
    phase: Option<Phase>,
    access: Option<Access>,
    /// Full access is kept for a session that lost its connection.
    reserved: bool,
    shares: Vec<Share>,
    ended: Option<EndReason>,
    texture: Option<egui::TextureHandle>,
    /// Generation of the picture in `texture`.
    generation: u64,
    uploads: u64,
    first_frame: Option<Duration>,
    picture: Option<egui::Rect>,
    fit: bool,
    pub(super) keys: KeyState,
    /// The picture had the keyboard in the last frame.
    pub(super) active: bool,
    /// Inputs the driver has not taken yet.
    pub(super) pending: VecDeque<Input>,
    /// Key presses this window handed to the driver, oldest first, until
    /// the driver says each was written to the BMC. Typing done for a paste
    /// or a secret is never in here.
    pub(super) unconfirmed: VecDeque<u8>,
    /// Keys the driver wrote to the BMC, with the moment it said so.
    pub(super) sent_keys: VecDeque<(String, Instant)>,
    /// What the remote pointer was told last.
    pointer: Option<(u32, u32, u8)>,
    pub(super) paste: paste::State,
    /// The paste button was used: the next clipboard text is for us.
    want_paste: bool,
    /// Nothing goes to the machine's keyboard and pointer. A guard against
    /// slips of the person at this window, not access control.
    pub(super) view_only: bool,
    /// A line about what just happened or was refused.
    pub(super) note: Option<String>,
    pub(super) asks: Vec<Ask>,
    /// "Now" on the application's clock, set once per frame.
    pub(super) now: Instant,
    /// When the user last did something in this console.
    last_input: Instant,
    /// Seconds until the idle console is left, while the countdown shows.
    idle_left: Option<u64>,
    /// The console was left because nobody used it.
    left_idle: bool,
    /// A console was open at least once: only then is a break retried.
    established: bool,
    /// The attempts after a break, while they run.
    reconnect: Option<Reconnect>,
    /// When the next attempt starts.
    retry_at: Option<Instant>,
    /// No more attempts: the last one failed for good, or all were made.
    gave_up: bool,
    /// Ask for a whole picture as soon as the console is there.
    want_full: bool,
    pub(super) recording: Option<tools::Rec>,
    /// The recording that was stopped last.
    pub(super) last_recording: Option<PathBuf>,
    pub(super) review: Option<tools::Review>,
    /// The window's place when the session began: what its builder says.
    opened_at: Option<Geometry>,
    /// The place measured last, since when, and whether it is on disk.
    place: Option<(Geometry, Instant, bool)>,
    /// The window is closed and the session goes on: its picture shows on
    /// the entry in the main window.
    pub(super) docked: bool,
    /// The window is drawn inside the main window, not by the system.
    embedded: bool,
    /// Drawn as a tab of the main window.
    tabbed: bool,
    aspect: aspect::Aspect,
    /// What the bar needs to show everything in one row: a guess until it
    /// was shown so and measured.
    bar_width: f32,
}

/// Where a console shows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Show {
    /// As a live picture on its entry in the main window, where the
    /// entries are drawn with a picture; in a window of its own otherwise.
    OnEntry,
    /// In a window of its own.
    InWindow,
}

/// What a console has to tell or ask is a popup over its window, not a
/// line above the picture that is read past. A console in a tab shares its
/// window with the list and the other tabs, which a popup would lock: there
/// it is a panel above the picture.
fn popup<R>(
    ui: &mut egui::Ui,
    tabbed: bool,
    id: (&str, &str, u32),
    add: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    if tabbed {
        ui.group(add).inner
    } else {
        let frame = egui::Frame::popup(ui.style()).inner_margin(14.0);
        egui::Modal::new(egui::Id::unique(id))
            .frame(frame)
            .show(ui.ctx(), |ui| {
                ui.set_max_width(420.0);
                ui.spacing_mut().item_spacing.y = 8.0;
                add(ui)
            })
            .inner
    }
}

/// What closing the window of a console does. A running session stays, on
/// its entry in the list, unless the user chose that closing disconnects;
/// one that has ended has nothing to keep.
fn on_window_closed(close_disconnects: bool, ended: bool) -> After {
    if close_disconnects || ended {
        After::Close
    } else {
        After::Dock
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum After {
    Keep,
    Close,
    /// Close the window, keep the session.
    Dock,
    Reconnect,
}

/// The screenshot shortcut. Its modifier keys still reach the machine as
/// they go down; the letter does not.
const SHOT_MODIFIERS: egui::Modifiers = egui::Modifiers {
    alt: true,
    ctrl: true,
    shift: true,
    mac_cmd: false,
    command: false,
};

impl Session {
    fn new(bmc: &Bmc, now: Instant) -> Self {
        Self {
            view_only: bmc.view_only,
            note: None,
            asks: Vec::new(),
            now,
            last_input: now,
            idle_left: None,
            left_idle: false,
            established: false,
            reconnect: None,
            retry_at: None,
            gave_up: false,
            want_full: false,
            recording: None,
            last_recording: None,
            review: None,
            opened_at: None,
            place: None,
            docked: false,
            embedded: false,
            tabbed: false,
            aspect: aspect::Aspect::default(),
            bar_width: BAR_GUESS,
            bmc: bmc.clone(),
            started: Instant::now(),
            console: None,
            phase: None,
            access: None,
            reserved: false,
            shares: Vec::new(),
            ended: None,
            texture: None,
            generation: 0,
            uploads: 0,
            first_frame: None,
            picture: None,
            fit: true,
            keys: KeyState::default(),
            active: false,
            pending: VecDeque::new(),
            unconfirmed: VecDeque::new(),
            sent_keys: VecDeque::new(),
            pointer: None,
            paste: paste::State::Idle,
            want_paste: false,
        }
    }

    pub fn is_connecting(&self) -> bool {
        self.console.is_none() && self.ended.is_none()
    }

    /// The connection to the BMC stands: there is a console, it has not
    /// ended and the driver is not busy getting it back.
    pub(super) fn is_live(&self) -> bool {
        self.console.is_some() && self.ended.is_none() && self.phase != Some(Phase::Reconnecting)
    }

    pub fn facts(&self) -> ConsoleFacts {
        ConsoleFacts {
            uploads: self.uploads,
            texture: self.texture.as_ref().map(egui::TextureHandle::size),
            picture: self.picture,
            first_frame: self.first_frame,
            in_window: !self.docked,
        }
    }

    /// What the entry says in place of the picture while the console shows
    /// there and has none yet.
    pub(super) fn waiting_text(&self) -> Option<String> {
        if !self.docked || self.ended.is_some() {
            return None;
        }
        Some(if self.console.is_none() {
            tr("console.connecting")
        } else {
            i18n::phase(self.phase.unwrap_or(Phase::NoSignal))
        })
    }

    /// May keys and pointer events go to the host right now? Unknown access
    /// counts as allowed: not every BMC says which it is.
    pub(super) fn can_type(&self) -> bool {
        self.may_send() && !self.paste.busy()
    }

    /// May anything at all be sent to the host's keyboard and pointer?
    pub(super) fn may_send(&self) -> bool {
        self.console.is_some()
            && self.ended.is_none()
            && self.access != Some(Access::ReadOnly)
            && !self.view_only
    }

    /// The BMC lets this session watch only.
    pub(super) fn read_only(&self) -> bool {
        self.access == Some(Access::ReadOnly)
    }

    pub(super) fn has_ended(&self) -> bool {
        self.ended.is_some()
    }

    /// The picture as the driver has it now.
    pub(super) fn snapshot(&self) -> Option<(u32, u32, Vec<u8>)> {
        let (width, height, rgba) = self.console.as_ref()?.framebuffer.snapshot();
        let complete = rgba.len() == width as usize * height as usize * 4;
        (width > 0 && height > 0 && complete).then_some((width, height, rgba))
    }

    /// The generation of the driver's picture; `None` without a picture.
    pub(super) fn picture_generation(&self) -> Option<u64> {
        let (width, height, generation) = self.console.as_ref()?.framebuffer.status();
        (width > 0 && height > 0).then_some(generation)
    }

    pub(super) fn texture(&self) -> Option<(egui::TextureId, [usize; 2])> {
        self.texture.as_ref().map(|t| (t.id(), t.size()))
    }

    /// The view-only switch was used.
    fn view_only_switched(&mut self) {
        if !self.view_only {
            return;
        }
        // What this window held down is let go; after that nothing is sent.
        let could_send = self.console.is_some() && self.ended.is_none() && !self.read_only();
        self.paste.stop();
        self.pending.clear();
        self.keys.clear();
        self.pointer = None;
        self.active = false;
        if could_send {
            self.pending.push_back(Input::ReleaseAll);
        }
    }

    /// Takes what the driver reported since the last frame.
    fn poll(&mut self) {
        let Some(console) = &mut self.console else {
            return;
        };
        let mut sent = Vec::new();
        loop {
            match console.events.try_recv() {
                Ok(Event::Phase(phase)) => self.phase = Some(phase),
                Ok(Event::Access(access)) => {
                    if access == Access::ReadOnly {
                        // Nothing more goes out, not even a release.
                        self.pending.clear();
                        self.unconfirmed.clear();
                        self.keys.clear();
                        self.pointer = None;
                    }
                    self.access = Some(access);
                    self.reserved = false;
                }
                Ok(Event::AccessReserved) => self.reserved = true,
                Ok(Event::ShareRequest {
                    request,
                    user,
                    address,
                }) => {
                    self.shares.retain(|s| s.request != request);
                    self.shares.push(Share {
                        request,
                        user,
                        address,
                    });
                }
                Ok(Event::ShareRequestGone { request }) => {
                    self.shares.retain(|s| s.request != request);
                }
                Ok(Event::KeySent { usage }) => sent.push(usage),
                Ok(Event::Ended(reason)) => {
                    self.ended = Some(reason);
                    break;
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    // The task is gone without a last word.
                    self.ended.get_or_insert(EndReason::ClosedByBmc);
                    break;
                }
            }
        }
        for usage in sent {
            self.key_sent(usage);
        }
        if self.ended.is_some() {
            self.pending.clear();
            self.unconfirmed.clear();
            self.keys.clear();
            self.shares.clear();
            self.paste.stop();
        }
    }

    /// The driver wrote a key press to the BMC. It is shown when it is one
    /// this window handed over: the driver confirms in the order it was
    /// given, so a press that is not waiting here was typed for a paste or
    /// a secret, and those stay off the screen.
    fn key_sent(&mut self, usage: u8) {
        let Some(at) = self.unconfirmed.iter().position(|u| *u == usage) else {
            return;
        };
        // What waited before it was left out by the driver.
        self.unconfirmed.drain(..=at);
        self.sent_keys
            .push_back((super::keys::label(usage), self.now));
        while self.sent_keys.len() > SENT_KEYS_MAX {
            self.sent_keys.pop_front();
        }
    }

    /// The sent keys that are still to be shown, and how long the oldest
    /// of them has left.
    fn sent_keys_now(&mut self) -> Option<Duration> {
        let now = self.now;
        self.sent_keys
            .retain(|(_, at)| now.saturating_duration_since(*at) < SENT_KEY_SHOWN);
        let (_, oldest) = self.sent_keys.front()?;
        Some(SENT_KEY_SHOWN.saturating_sub(now.saturating_duration_since(*oldest)))
    }

    /// The keys that were sent, over the top left of the picture.
    fn sent_keys_ui(&mut self, ui: &mut egui::Ui, picture: egui::Rect) {
        let Some(left) = self.sent_keys_now() else {
            return;
        };
        ui.ctx().request_repaint_after(left);
        let area = picture.intersect(ui.clip_rect()).shrink(4.0);
        if !area.is_positive() {
            return;
        }
        // Painted by hand: a chip is as large as its text, wherever the
        // picture's own size would let a laid-out widget stretch.
        let (gap, pad) = (4.0, vec2(6.0, 2.0));
        let font = egui::FontId::monospace(13.0);
        let mut at = area.min;
        for (n, (key, _)) in self.sent_keys.iter().enumerate() {
            let text = ui
                .painter()
                .layout_no_wrap(key.clone(), font.clone(), egui::Color32::WHITE);
            let size = text.size() + 2.0 * pad;
            if at.x > area.min.x && at.x + size.x > area.max.x {
                at = egui::pos2(area.min.x, at.y + size.y + gap);
            }
            let chip = egui::Rect::from_min_size(at, size);
            if chip.max.y > area.max.y {
                break;
            }
            at.x = chip.max.x + gap;
            let said = tr_args("console.sent-key", &[("key", key)]);
            ui.interact(chip, ui.scope_id().with(("sent-key", n)), Sense::hover())
                .widget_info(|| egui::WidgetInfo::labeled(egui::Role::Label, true, &said));
            let painter = ui.painter();
            painter.rect_filled(chip, 3.0, egui::Color32::from_rgb(0, 96, 168));
            painter.galley(chip.min + pad, text, egui::Color32::WHITE);
        }
    }

    fn push(&mut self, input: Input) {
        // Letting go of the keys is what losing the keyboard does, to a
        // popup of the console itself among others: it is not somebody
        // using the console.
        if input != Input::ReleaseAll {
            self.last_input = self.now;
        }
        // A pointer that only moved replaces the move before it.
        if let Input::Pointer {
            buttons, wheel: 0, ..
        } = &input
            && let Some(Input::Pointer {
                buttons: last,
                wheel: 0,
                ..
            }) = self.pending.back()
            && last == buttons
        {
            self.pending.pop_back();
        }
        self.pending.push_back(input);
    }

    fn flush(&mut self) {
        let Some(console) = &self.console else {
            self.pending.clear();
            return;
        };
        while let Some(input) = self.pending.pop_front() {
            let pressed = match &input {
                Input::Key { usage, down: true } => Some(*usage),
                _ => None,
            };
            match console.input.try_send(input) {
                Ok(()) => {
                    if let Some(usage) = pressed {
                        self.unconfirmed.push_back(usage);
                        if self.unconfirmed.len() > UNCONFIRMED_MAX {
                            self.unconfirmed.pop_front();
                        }
                    }
                }
                Err(TrySendError::Full(input)) => {
                    self.pending.push_front(input);
                    break;
                }
                Err(TrySendError::Closed(_)) => {
                    self.pending.clear();
                    break;
                }
            }
        }
    }

    /// Hands a changed picture to the graphics card; an unchanged one stays.
    pub(super) fn upload(&mut self, ctx: &egui::Context) {
        let Some(console) = &self.console else {
            return;
        };
        let (width, height, generation) = console.framebuffer.status();
        if width == 0 || height == 0 || (self.texture.is_some() && generation == self.generation) {
            return;
        }
        let (width, height, rgba) = console.framebuffer.snapshot();
        let size = [width as usize, height as usize];
        if size[0] == 0 || rgba.len() != size[0] * size[1] * 4 {
            return;
        }
        let image = egui::ColorImage::from_rgba_unmultiplied(size, &rgba);
        match &mut self.texture {
            Some(texture) => texture.set(image, egui::TextureOptions::LINEAR),
            None => {
                self.texture = Some(ctx.load_texture(
                    format!("console-{}", self.bmc.id),
                    image,
                    egui::TextureOptions::LINEAR,
                ));
            }
        }
        self.generation = generation;
        self.uploads += 1;
        self.first_frame.get_or_insert(self.started.elapsed());
    }

    fn status_text(&self) -> String {
        let mut parts = Vec::new();
        if self.console.is_none() && self.ended.is_none() {
            parts.push(tr("console.connecting"));
        }
        if self.ended.is_none() {
            if let Some(phase) = self.phase {
                parts.push(i18n::phase(phase));
            }
            if let Some(access) = self.access {
                parts.push(i18n::access(access));
            }
        }
        if let Some(t) = self.first_frame {
            parts.push(tr_args(
                "console.first-frame",
                &[("seconds", &format!("{:.1}", t.as_secs_f32()))],
            ));
        }
        if let Some(texture) = &self.texture {
            let [w, h] = texture.size();
            parts.push(format!("{w}×{h}"));
        }
        parts.join(" · ")
    }

    fn ui(&mut self, ui: &mut egui::Ui, env: &Env) -> After {
        let mut after = After::Keep;
        let minimized = ui.input(|i| i.viewport().minimized == Some(true));
        if !(env.hidden || minimized) {
            self.upload(ui.ctx());
        }
        let window_focused = ui.input(|i| i.focused);
        if !window_focused {
            self.window_lost_focus();
        }
        if ui.input_mut(|i| i.consume_key(SHOT_MODIFIERS, egui::Key::S)) {
            self.screenshot_to_file(env);
        }
        if let Some(asked) = self.bar_ui(ui, env, window_focused) {
            after = asked;
        }

        if self.view_only {
            ui.horizontal_wrapped(|ui| {
                ui.label(tr("console.view-only"));
                ui.label(RichText::new(tr("console.view-only-note")).weak());
            });
        } else if self.access == Some(Access::ReadOnly) && self.ended.is_none() {
            let key = if self.reserved {
                "console.reserved-banner"
            } else {
                "console.read-only-banner"
            };
            ui.colored_label(ui.visuals().warn_fg_color, tr(key));
        }
        let mut answered = None;
        let tabbed = self.tabbed;
        for share in &self.shares {
            popup(
                ui,
                tabbed,
                ("console-share", &self.bmc.id, share.request),
                |ui| {
                    ui.colored_label(
                        ui.visuals().warn_fg_color,
                        tr_args(
                            "console.share.request",
                            &[("user", &share.user), ("address", &share.address)],
                        ),
                    );
                    ui.horizontal_wrapped(|ui| {
                        for (key, answer) in [
                            ("console.share.full", ShareAnswer::FullAccess),
                            ("console.share.read-only", ShareAnswer::ReadOnly),
                            ("console.share.deny", ShareAnswer::Deny),
                        ] {
                            if ui.button(tr(key)).clicked() {
                                answered = Some((share.request, answer));
                            }
                        }
                    });
                },
            );
        }
        if let Some((request, answer)) = answered {
            self.shares.retain(|s| s.request != request);
            self.push(Input::AnswerShare { request, answer });
        }
        if let Some(reason) = &self.ended {
            popup(ui, tabbed, ("console-ended", &self.bmc.id, 0), |ui| {
                ui.colored_label(ui.visuals().error_fg_color, i18n::end_reason(reason));
                if let EndReason::Failed(e) = reason {
                    ui.label(RichText::new(i18n::error_title(e.kind)).strong());
                    if !e.detail.is_empty() {
                        ui.label(RichText::new(&e.detail).weak());
                    }
                }
                ui.label(i18n::end_what_now(reason));
                if self.left_idle {
                    ui.label(tr_args(
                        "console.idle.left",
                        &[("minutes", &env.prefs.idle_minutes.to_string())],
                    ));
                }
                if let Some(at) = self.retry_at {
                    let left = at.saturating_duration_since(self.now);
                    let attempt = self.reconnect.as_ref().map_or(0, Reconnect::attempts);
                    ui.label(tr_args(
                        "console.retry.waiting",
                        &[
                            ("seconds", &left.as_millis().div_ceil(1000).to_string()),
                            ("n", &attempt.to_string()),
                            ("max", &sessions::RECONNECT_WAITS.len().to_string()),
                        ],
                    ));
                } else if self.gave_up {
                    ui.label(tr("console.retry.gave-up"));
                }
                ui.horizontal(|ui| {
                    if ui.button(tr("console.reconnect")).clicked() {
                        after = After::Reconnect;
                    }
                    if ui.button(tr("console.close")).clicked() {
                        after = After::Close;
                    }
                });
            });
        }
        if let Some(seconds) = self.idle_left {
            let stay = popup(ui, tabbed, ("console-idle", &self.bmc.id, 0), |ui| {
                ui.colored_label(
                    ui.visuals().warn_fg_color,
                    tr_args("console.idle.closing", &[("seconds", &seconds.to_string())]),
                );
                ui.button(tr("console.idle.stay")).clicked()
            });
            if stay {
                self.last_input = self.now;
                self.idle_left = None;
            }
        }
        if let Some(text) = self.note.clone() {
            ui.horizontal_wrapped(|ui| {
                ui.label(text);
                if ui.small_button(tr("notice.dismiss")).clicked() {
                    self.note = None;
                }
            });
        }
        self.recording_ui(ui);
        self.review_ui(ui, env);
        self.paste_ui(ui, env);

        self.picture_ui(ui, env, window_focused);
        self.flush();
        after
    }

    /// The bar over the picture: always one row, so that the picture keeps
    /// its room at every width. What does not fit is in a menu.
    fn bar_ui(&mut self, ui: &mut egui::Ui, env: &Env, window_focused: bool) -> Option<After> {
        let mut after = None;
        let typing = self.can_type() && env.caps.keyboard;
        let wide = if self.embedded {
            // Drawn inside the main window, a console is as wide as its
            // bar makes it: the width it was opened with decides.
            self.opened_at.is_none_or(|g| g.width >= BAR_GUESS)
        } else {
            ui.available_width() >= self.bar_width
        };
        ui.horizontal(|ui| {
            if ui.button(tr("console.disconnect")).clicked() {
                after = Some(After::Close);
            }
            if wide {
                if self.dock_button(ui) {
                    after = Some(After::Dock);
                }
                ui.add_enabled_ui(typing, |ui| {
                    self.send_keys_menu(ui);
                    self.macros_menu(ui, env);
                    self.paste_button(ui);
                });
                ui.menu_button(tr("console.tools"), |ui| {
                    self.tools_menu(ui, env, window_focused);
                });
                ui.separator();
                self.view_ui(ui, env);
            } else {
                ui.add_enabled_ui(typing, |ui| self.send_keys_menu(ui));
                ui.menu_button(tr("console.more"), |ui| {
                    if self.dock_button(ui) {
                        after = Some(After::Dock);
                    }
                    ui.add_enabled_ui(typing, |ui| {
                        self.macros_menu(ui, env);
                        self.paste_button(ui);
                    });
                    ui.menu_button(tr("console.tools"), |ui| {
                        self.tools_menu(ui, env, window_focused);
                    });
                    ui.separator();
                    self.view_ui(ui, env);
                });
            }
            if self.recording.is_some() {
                tools::recording_mark(ui);
            }
            if wide {
                // What the whole row needs; the state after it is cut short.
                self.bar_width = ui.min_rect().width() + BAR_SPARE;
            }
            ui.separator();
            // Cut short where the row ends; whole when pointed at.
            let state = self.status_text();
            ui.add(egui::Label::new(RichText::new(&state).weak()).truncate())
                .on_hover_text(state);
        });
        after
    }

    fn dock_button(&mut self, ui: &mut egui::Ui) -> bool {
        self.ended.is_none()
            && ui
                .button(tr(if self.tabbed {
                    "console.dock-tab"
                } else {
                    "console.dock"
                }))
                .on_hover_text(tr("console.dock-note"))
                .clicked()
    }

    fn send_keys_menu(&mut self, ui: &mut egui::Ui) {
        ui.menu_button(tr("console.send-keys"), |ui| {
            for (key, usages) in COMBOS {
                if ui.button(tr(key)).clicked() {
                    self.send_combo(usages);
                }
            }
            ui.menu_button(tr("console.keys.ctrl-alt-fn"), |ui| {
                for n in 1..=12u8 {
                    let label = tr_args("console.keys.ctrl-alt-f", &[("n", &n.to_string())]);
                    if ui.button(label).clicked() {
                        self.send_combo(&[usage::LEFT_CTRL, usage::LEFT_ALT, usage::F1 + n - 1]);
                    }
                }
            });
            if ui.button(tr("console.keys.release-all")).clicked() {
                self.keys.clear();
                self.push(Input::ReleaseAll);
            }
        });
    }

    fn macros_menu(&mut self, ui: &mut egui::Ui, env: &Env) {
        let mut picked = None;
        ui.menu_button(tr("console.macros"), |ui| {
            for m in env.macros {
                if ui.button(&m.name).clicked() {
                    picked = Some(m);
                }
            }
            if env.macros.is_empty() {
                ui.label(RichText::new(tr("console.macros-none")).weak());
            }
        });
        if let Some(m) = picked {
            self.run_macro(m, env);
        }
    }

    fn paste_button(&mut self, ui: &mut egui::Ui) {
        if ui
            .button(tr("console.paste"))
            .on_hover_text(self.paste_note())
            .clicked()
        {
            self.want_paste = true;
            ui.ctx()
                .send_viewport_cmd(egui::ViewportCommand::RequestPaste);
        }
    }

    /// How the picture is shown and what is sent to the host.
    fn view_ui(&mut self, ui: &mut egui::Ui, env: &Env) {
        ui.selectable_value(&mut self.fit, true, tr("console.fit"));
        ui.selectable_value(&mut self.fit, false, tr("console.actual-size"));
        if self.access == Some(Access::ReadOnly)
            && self.ended.is_none()
            && !self.view_only
            && ui.button(tr("console.request-full")).clicked()
        {
            self.push(Input::RequestFullAccess);
        }
        ui.separator();
        let before = self.view_only;
        ui.checkbox(&mut self.view_only, tr("console.view-only-toggle"))
            .on_hover_text(tr("console.view-only-note"));
        if self.view_only != before {
            self.view_only_switched();
        }
        let mut show_sent = !env.prefs.sent_keys_off;
        if ui
            .checkbox(&mut show_sent, tr("console.sent-keys-toggle"))
            .on_hover_text(tr("console.sent-keys-note"))
            .changed()
        {
            self.asks.push(Ask::ShowSentKeys(show_sent));
        }
    }

    /// Gives the window the shape of the picture, also while it is resized.
    fn keep_shape(&mut self, ui: &egui::Ui, room: egui::Vec2, picture: egui::Vec2) {
        let inner = ui.input(|i| {
            let v = i.viewport();
            let free = v.maximized != Some(true)
                && v.fullscreen != Some(true)
                && v.minimized != Some(true);
            v.inner_rect.filter(|_| free).map(|r| r.size())
        });
        let Some(inner) = inner else {
            return;
        };
        match self.aspect.step(Instant::now(), inner, room, picture) {
            aspect::Step::Rest => {}
            aspect::Step::Wait(time) => ui.ctx().request_repaint_after(time),
            aspect::Step::Ask(size) => {
                ui.ctx()
                    .send_viewport_cmd(egui::ViewportCommand::InnerSize(size));
                ui.ctx().request_repaint_after(aspect::AGAIN);
            }
        }
    }

    fn send_combo(&mut self, usages: &[u8]) {
        if !self.can_type() {
            return;
        }
        for input in combo(usages) {
            self.push(input);
        }
    }

    /// Says over the picture that it is not what the host shows now: no
    /// signal (the picture is black then), or a connection being restored
    /// (the last picture, dimmed).
    fn veil_ui(&self, ui: &mut egui::Ui, rect: egui::Rect) {
        if self.ended.is_some() {
            return;
        }
        let dim = match self.phase {
            Some(Phase::NoSignal) => 0,
            Some(Phase::Reconnecting) => 170,
            _ => return,
        };
        let painter = ui.painter_at(rect);
        painter.rect_filled(rect, 0, egui::Color32::from_black_alpha(dim));
        // A real label, not painted text: a screen reader reads it too.
        let text = RichText::new(i18n::phase(self.phase.unwrap_or(Phase::NoSignal)))
            .size(16.0)
            .color(egui::Color32::from_gray(200));
        let line = egui::Rect::from_center_size(rect.center(), vec2(rect.width(), 24.0));
        ui.put(line, egui::Label::new(text).selectable(false));
    }

    fn picture_ui(&mut self, ui: &mut egui::Ui, env: &Env, window_focused: bool) {
        let caps = env.caps;
        let room = ui.available_size();
        let available = room.max(vec2(320.0, 200.0));
        let Some((texture, pixels)) = self.texture.as_ref().map(|t| (t.id(), t.size())) else {
            let (rect, _) = ui.allocate_exact_size(available, Sense::hover());
            ui.painter()
                .rect_filled(rect, 0, egui::Color32::from_gray(16));
            ui.painter().text(
                rect.center(),
                egui::Align2::CENTER_CENTER,
                tr("console.no-picture"),
                egui::FontId::proportional(14.0),
                egui::Color32::from_gray(140),
            );
            self.picture = None;
            self.release_focus(false);
            return;
        };
        let frame = vec2(pixels[0] as f32, pixels[1] as f32);
        let fit = self.fit;
        if fit && !self.embedded && !self.tabbed {
            self.keep_shape(ui, room, frame);
        }
        let size = if fit {
            // The whole picture, as large as it fits, never distorted.
            frame * (available.x / frame.x).min(available.y / frame.y)
        } else {
            // One pixel of the host is one pixel of this screen.
            frame / ui.ctx().pixels_per_point()
        };
        // An id of its own: the keyboard focus must stay on the picture when
        // a line above it (a banner, a request to join) comes or goes.
        let id = egui::Id::unique(("console-picture", &self.bmc.id));
        let draw = |ui: &mut egui::Ui| {
            let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
            let response = ui.interact(rect, id, Sense::click_and_drag());
            response.widget_info(|| {
                egui::WidgetInfo::labeled(egui::Role::Canvas, true, tr("console.picture"))
            });
            ui.painter().image(
                texture,
                rect,
                egui::Rect::from_min_max(egui::pos2(0.0, 0.0), egui::pos2(1.0, 1.0)),
                egui::Color32::WHITE,
            );
            (rect, response)
        };
        let (rect, response) = if fit {
            ui.vertical_centered(|ui| draw(ui)).inner
        } else {
            egui::ScrollArea::both().show(ui, |ui| draw(ui)).inner
        };
        self.picture = Some(rect);
        self.veil_ui(ui, rect);
        if env.prefs.sent_keys_off {
            self.sent_keys.clear();
        } else {
            self.sent_keys_ui(ui, rect);
        }

        if response.clicked() || response.drag_started() {
            response.request_focus();
        }
        let has_focus = response.has_focus();
        if has_focus {
            // Tab, arrows and Escape belong to the host while it has the
            // keyboard.
            ui.memory_mut(|m| {
                m.set_focus_lock_filter(
                    response.id,
                    egui::EventFilter {
                        tab: true,
                        horizontal_arrows: true,
                        vertical_arrows: true,
                        escape: true,
                    },
                );
            });
        }
        let (events, modifiers) = ui.input(|i| (i.events.clone(), i.modifiers));
        let focused = has_focus && window_focused;

        // The clipboard text arrives as an event, with or without a key.
        for event in &events {
            if let egui::Event::Paste(text) = event
                && (focused || self.want_paste)
            {
                self.want_paste = false;
                self.offer_paste(text, env);
            }
        }

        let active = focused && self.can_type();
        let mut out = Vec::new();
        if active && caps.keyboard {
            for event in &events {
                match event {
                    egui::Event::Key {
                        key,
                        physical_key,
                        pressed,
                        repeat,
                        modifiers,
                    } => {
                        // The host repeats a held key by itself.
                        if !*repeat {
                            let key = physical_key.unwrap_or(*key);
                            self.keys.key(key, *pressed, *modifiers, &mut out);
                        }
                    }
                    // Ctrl+C and Ctrl+X reach us as these, without a key.
                    egui::Event::Copy => self.tap(KEY_C, modifiers, &mut out),
                    egui::Event::Cut => self.tap(KEY_X, modifiers, &mut out),
                    _ => {}
                }
            }
            self.keys.sync(modifiers, &mut out);
        }
        if active && caps.mouse {
            self.pointer_input(ui, &response, rect, pixels, &events, &mut out);
        }
        for input in out {
            self.push(input);
        }
        self.release_focus(active);
    }

    /// A key pressed and released at once.
    fn tap(&mut self, usage: u8, modifiers: egui::Modifiers, out: &mut Vec<Input>) {
        self.keys.sync(modifiers, out);
        self.keys.set(usage, true, out);
        self.keys.set(usage, false, out);
    }

    /// Notices that the picture lost the keyboard: the host must not keep a
    /// key or button held that this machine no longer reports.
    fn release_focus(&mut self, active: bool) {
        if self.active && !active {
            self.keys.clear();
            self.pointer = None;
            if self.can_type() {
                self.push(Input::ReleaseAll);
            }
        }
        self.active = active;
    }

    fn pointer_input(
        &mut self,
        ui: &egui::Ui,
        response: &egui::Response,
        rect: egui::Rect,
        pixels: [usize; 2],
        events: &[egui::Event],
        out: &mut Vec<Input>,
    ) {
        let down_here = response.is_pointer_button_down_on();
        let position = if down_here {
            response.interact_pointer_pos()
        } else {
            response.hover_pos()
        };
        let Some(position) = position else {
            // The pointer left: let go of what was held.
            if let Some((x, y, held)) = self.pointer
                && held != 0
            {
                self.pointer = Some((x, y, 0));
                out.push(Input::Pointer {
                    x,
                    y,
                    buttons: 0,
                    wheel: 0,
                });
            }
            return;
        };
        let scale = |at: f32, from: f32, length: f32, pixels: usize| -> u32 {
            let last = pixels.saturating_sub(1) as f32;
            (((at - from) / length.max(1.0)) * pixels as f32).clamp(0.0, last) as u32
        };
        let x = scale(position.x, rect.left(), rect.width(), pixels[0]);
        let y = scale(position.y, rect.top(), rect.height(), pixels[1]);
        // A button pressed and released within one frame (a tap on a
        // touchpad) is not in the state at the end of the frame: follow the
        // button events themselves.
        let mut mask = self.pointer.map_or(0, |(_, _, held)| held);
        for event in events {
            let egui::Event::PointerButton {
                pos,
                button,
                pressed,
                ..
            } = event
            else {
                continue;
            };
            let bit = match button {
                egui::PointerButton::Primary => buttons::LEFT,
                egui::PointerButton::Secondary => buttons::RIGHT,
                egui::PointerButton::Middle => buttons::MIDDLE,
                _ => continue,
            };
            let before = mask;
            if !*pressed {
                mask &= !bit;
            } else if rect.contains(*pos) && (down_here || response.contains_pointer()) {
                mask |= bit;
            }
            if mask != before {
                let x = scale(pos.x, rect.left(), rect.width(), pixels[0]);
                let y = scale(pos.y, rect.top(), rect.height(), pixels[1]);
                self.pointer = Some((x, y, mask));
                out.push(Input::Pointer {
                    x,
                    y,
                    buttons: mask,
                    wheel: 0,
                });
            }
        }
        let held = if down_here {
            ui.input(|i| {
                let mut mask = 0;
                for (button, bit) in [
                    (egui::PointerButton::Primary, buttons::LEFT),
                    (egui::PointerButton::Secondary, buttons::RIGHT),
                    (egui::PointerButton::Middle, buttons::MIDDLE),
                ] {
                    if i.pointer.button_down(button) {
                        mask |= bit;
                    }
                }
                mask
            })
        } else {
            0
        };
        let mut wheel = 0i8;
        if response.contains_pointer() {
            for event in events {
                if let egui::Event::MouseWheel { delta, .. } = event {
                    if delta.y > 0.0 {
                        wheel = wheel.saturating_add(1);
                    } else if delta.y < 0.0 {
                        wheel = wheel.saturating_sub(1);
                    }
                }
            }
        }
        if wheel != 0 || self.pointer != Some((x, y, held)) {
            self.pointer = Some((x, y, held));
            out.push(Input::Pointer {
                x,
                y,
                buttons: held,
                wheel,
            });
        }
    }
}

impl MainUi {
    /// Opens the console of a BMC where `show` says. A console that runs
    /// already stays one session: asked for in a window it gets its window
    /// (back) and comes forward, asked for on the entry it stays where it
    /// is.
    pub(crate) fn connect(&mut self, bmc: &Bmc, show: Show, ctx: &egui::Context) {
        self.cx.shown.insert(bmc.id.clone(), show);
        if let Some(session) = self.sessions.get_mut(&bmc.id)
            && session.ended.is_none()
        {
            if show == Show::InWindow {
                session.docked = false;
            }
            if !session.docked {
                self.bring_forward(&bmc.id, ctx);
            }
            return;
        }
        if let Some(old) = self.sessions.remove(&bmc.id) {
            self.leave_session(old);
        }
        let mut session = Session::new(bmc, self.cx.clock.now());
        session.opened_at = self.cx.geometry.get(&bmc.id);
        // Only an entry drawn as a card has room for the picture.
        session.docked = show == Show::OnEntry && self.layout() == Layout::Grid;
        if !session.docked {
            self.cx.tab = Some(bmc.id.clone());
        }
        self.sessions.insert(bmc.id.clone(), session);
        self.start(bmc, Op::Connect);
    }

    /// The driver has a console for a session that was waiting for it.
    pub(super) fn attach_console(&mut self, bmc_id: &str, console: Console, ctx: &egui::Context) {
        let now = self.cx.clock.now();
        match self.sessions.get_mut(bmc_id) {
            Some(session) if session.is_connecting() => {
                let ctx = ctx.clone();
                console.framebuffer.set_waker(move || ctx.request_repaint());
                session.console = Some(console);
                // After a break the BMC may send only what changes: ask for
                // the whole picture.
                if session.reconnect.take().is_some() || session.want_full {
                    session.pending.push_back(Input::RequestFullFrame);
                }
                session.want_full = false;
                session.established = true;
                session.last_input = now;
            }
            // Its window was closed meanwhile: leave, do not just drop it.
            _ => {
                let shared = self.shared.clone();
                let bmc = self.entry(bmc_id).cloned();
                self.deps.runtime.spawn(async move {
                    let clean = console.leave().await;
                    shared.audit(leave_event(bmc.as_ref(), clean));
                });
            }
        }
    }

    /// Ends a session the way the BMC expects: release, goodbye, logout.
    /// Returns the task that does it.
    pub(super) fn leave_session(&self, mut session: Session) -> Option<JoinHandle<()>> {
        session.paste.stop();
        session.stop_recording();
        let release = session.may_send();
        let ended = session.ended.is_some();
        let console = session.console.take()?;
        let shared = self.shared.clone();
        let bmc = session.bmc.clone();
        Some(self.deps.runtime.spawn(async move {
            if release && !ended {
                let _ = console.input.send(Input::ReleaseAll).await;
            }
            let clean = console.leave().await;
            if !ended {
                shared.audit(leave_event(Some(&bmc), clean));
            }
        }))
    }

    /// A connect failed. True when it was an attempt to get a broken
    /// session back: then the console window says so, no dialog.
    pub(super) fn reconnect_failed(&mut self, bmc_id: &str, failure: &Failure) -> bool {
        let now = self.cx.clock.now();
        let Some(session) = self.sessions.get_mut(bmc_id) else {
            return false;
        };
        if !session.is_connecting() || session.reconnect.is_none() {
            return false;
        }
        // A certificate question or a login that is held back needs the
        // user: the usual dialog takes over.
        let Failure::Error(error) = failure else {
            return false;
        };
        session.ended = Some(EndReason::Failed(error.clone()));
        let wait = if sessions::worth_retrying(error.kind) {
            session.reconnect.as_mut().and_then(Reconnect::next_wait)
        } else {
            None
        };
        match wait {
            Some(wait) => session.retry_at = Some(now + wait),
            None => {
                session.gave_up = true;
                session.reconnect = None;
            }
        }
        true
    }

    /// Plans and starts the attempts after an open console broke.
    fn reconnect_tick(&mut self, session: &mut Session, now: Instant) {
        if let Some(reason) = &session.ended
            && session.console.is_some()
            && session.established
            && !session.gave_up
            && !session.left_idle
            && session.retry_at.is_none()
            && sessions::broke(reason)
        {
            let plan = session.reconnect.get_or_insert_with(Reconnect::default);
            match plan.next_wait() {
                Some(wait) => session.retry_at = Some(now + wait),
                None => {
                    session.gave_up = true;
                    session.reconnect = None;
                }
            }
        }
        if let Some(at) = session.retry_at
            && now >= at
        {
            session.retry_at = None;
            if let Some(console) = session.console.take() {
                // What is left of the broken session is tidied up.
                self.deps.runtime.spawn(async move {
                    console.leave().await;
                });
            }
            session.ended = None;
            session.phase = None;
            session.access = None;
            session.reserved = false;
            let bmc = self
                .config
                .get(&session.bmc.id)
                .cloned()
                .unwrap_or_else(|| session.bmc.clone());
            // One login per attempt, through the same path as a click on
            // Connect: certificate check, login guard, audit.
            self.start(&bmc, Op::Connect);
        }
    }

    /// Leaves a console nobody has used for the time the settings allow.
    fn idle_tick(&mut self, session: &mut Session, now: Instant) {
        session.idle_left = None;
        if session.console.is_none() || session.ended.is_some() {
            return;
        }
        if matches!(session.paste, paste::State::Running { .. }) {
            session.last_input = now;
        }
        let quiet = now.saturating_duration_since(session.last_input);
        match sessions::idle(self.config.console.idle_limit(), quiet) {
            Idle::Active => {}
            Idle::Closing(seconds) => session.idle_left = Some(seconds),
            Idle::Expired => {
                session.paste.stop();
                session.stop_recording();
                let release = session.may_send();
                session.pending.clear();
                session.keys.clear();
                session.shares.clear();
                session.ended = Some(EndReason::Left);
                session.left_idle = true;
                let Some(console) = session.console.take() else {
                    return;
                };
                let shared = self.shared.clone();
                let bmc = session.bmc.clone();
                self.deps.runtime.spawn(async move {
                    if release {
                        let _ = console.input.send(Input::ReleaseAll).await;
                    }
                    let clean = console.leave().await;
                    shared.audit(leave_event(Some(&bmc), clean));
                });
            }
        }
    }

    /// The driver's macros for this entry, then the user's own.
    fn macros_of(&self, bmc: &Bmc) -> Vec<Macro> {
        let mut all = self
            .deps
            .registry
            .get(&bmc.driver)
            .map(|d| d.macros())
            .unwrap_or_default();
        for m in &self.config.console.macros {
            if let Ok(m) = bmcview_core::macros::parse(&m.name, &m.steps) {
                all.push(m);
            }
        }
        all
    }

    pub(super) fn console_windows(&mut self, ctx: &egui::Context) {
        let now = self.cx.clock.now();
        self.clipboard_tick(ctx, now);
        self.copy_results(now);
        let ids: Vec<String> = self.sessions.keys().cloned().collect();
        for id in ids {
            let Some(mut session) = self.sessions.remove(&id) else {
                continue;
            };
            session.now = now;
            session.poll();
            // A hidden window keeps taking pictures for a recording.
            session.record_tick();
            self.idle_tick(&mut session, now);
            self.reconnect_tick(&mut session, now);
            // The entry may have learnt its type since the session began.
            let entry = self.entry(&id).unwrap_or(&session.bmc);
            let caps = self.caps_of(entry);
            let macros = self.macros_of(entry);
            let mut builder = egui::ViewportBuilder::default().with_title(tr_args(
                "console.window-title",
                &[("title", session.bmc.title())],
            ));
            // The place is the one from when the session began: a builder
            // that follows the window would fight the user's own resizing.
            builder = match session.opened_at {
                Some(g) => builder
                    .with_inner_size([g.width, g.height])
                    .with_position([g.x, g.y]),
                None => builder.with_inner_size([1120.0, 900.0]),
            }
            .with_min_inner_size(SMALLEST_WINDOW)
            .with_icon(super::app_icon());
            // A session that ended has something to say, and somebody who
            // asks for the console needs an answer in time: the window
            // comes back.
            if session.docked && (session.ended.is_some() || !session.shares.is_empty()) {
                session.docked = false;
                // Somebody who asks for the console needs an answer in time.
                if !session.shares.is_empty() {
                    self.cx.tab = Some(id.clone());
                }
            }
            let tabs = self.config.settings.console_tabs;
            if session.docked || tabs {
                // On its card or in its tab: drawn with the main window.
                session.tabbed = tabs && !session.docked;
                if session.tabbed && self.cx.tab.as_deref() != Some(id.as_str()) {
                    // Behind another tab: nobody is at its keyboard.
                    session.window_lost_focus();
                }
                session.flush();
                self.handle_asks(&mut session, ctx);
                self.sessions.insert(id, session);
                continue;
            }
            session.tabbed = false;
            let env = Env {
                caps,
                runtime: &self.deps.runtime,
                shared: &self.shared,
                prefs: &self.config.console,
                macros: &macros,
                secrets: &self.deps.secrets,
                clipboard: &self.cx.clipboard,
                hidden: self.cx.hidden.contains(&id),
            };
            let viewport = viewport_id(&id);
            let close_disconnects = self.config.settings.close_disconnects;
            let (after, place) = ctx.show_viewport_immediate(viewport, builder, |ui, class| {
                let place = super::wall::measure(ui, class, viewport);
                session.embedded = class == egui::ViewportClass::EmbeddedWindow;
                if !session.embedded {
                    super::side::backdrop(ui);
                }
                let mut after = session.ui(ui, &env);
                if class != egui::ViewportClass::EmbeddedWindow
                    && ui.input(|i| i.viewport().close_requested())
                {
                    after = on_window_closed(close_disconnects, session.ended.is_some());
                }
                (after, place)
            });
            self.remember_place(&mut session, place);
            self.handle_asks(&mut session, ctx);
            self.after_console(id, session, after, ctx);
        }
        self.settings_window(ctx);
        self.player_window(ctx);
    }

    /// What the console asked for while it was drawn.
    fn after_console(
        &mut self,
        id: String,
        mut session: Session,
        after: After,
        ctx: &egui::Context,
    ) {
        match after {
            After::Keep => {
                self.sessions.insert(id, session);
            }
            After::Close => {
                self.leave_session(session);
            }
            After::Dock => {
                // Nobody is at its keyboard any more. (Held keys were
                // released when the button took the keyboard from the
                // picture.)
                session.window_lost_focus();
                session.active = false;
                // Its window comes back where it was.
                if let Some((place, _, _)) = session.place {
                    session.opened_at = Some(place);
                }
                session.docked = true;
                self.sessions.insert(id, session);
            }
            After::Reconnect => {
                let bmc = self
                    .config
                    .get(&id)
                    .cloned()
                    .unwrap_or_else(|| session.bmc.clone());
                let view_only = session.view_only;
                self.leave_session(session);
                self.connect(&bmc, Show::InWindow, ctx);
                if let Some(session) = self.sessions.get_mut(&id) {
                    session.view_only = view_only;
                    session.want_full = true;
                }
            }
        }
    }

    /// Brings the console of a BMC before the user: its window forward, or
    /// its tab chosen.
    pub(super) fn bring_forward(&mut self, bmc_id: &str, ctx: &egui::Context) {
        if self.config.settings.console_tabs {
            self.cx.tab = Some(bmc_id.to_owned());
        } else {
            ctx.send_viewport_cmd_to(viewport_id(bmc_id), egui::ViewportCommand::Focus);
        }
    }

    /// The consoles that have a tab, in the order of their names.
    pub(super) fn tabbed(&self) -> Vec<(String, String)> {
        if !self.config.settings.console_tabs {
            return Vec::new();
        }
        let mut tabs: Vec<(String, String)> = self
            .sessions
            .iter()
            .filter(|(_, s)| !s.docked)
            .map(|(id, s)| (id.clone(), s.bmc.title().to_owned()))
            .collect();
        tabs.sort_by_key(|(_, title)| title.to_lowercase());
        tabs
    }

    /// The console whose tab is chosen, if it has one.
    pub(super) fn chosen_tab(&self) -> Option<String> {
        let id = self.cx.tab.as_ref()?;
        let session = self.sessions.get(id)?;
        (self.config.settings.console_tabs && !session.docked).then(|| id.clone())
    }

    /// One row with a tab for the list and one for each console.
    pub(super) fn tab_bar(&mut self, ui: &mut egui::Ui) {
        let chosen = self.chosen_tab();
        ui.horizontal(|ui| {
            if ui
                .selectable_label(chosen.is_none(), tr("tabs.main"))
                .clicked()
            {
                self.cx.tab = None;
            }
            for (id, title) in self.tabbed() {
                let here = chosen.as_deref() == Some(id.as_str());
                if ui
                    .selectable_label(here, tr_args("tabs.console", &[("title", &title)]))
                    .clicked()
                {
                    self.cx.tab = Some(id);
                }
            }
        });
    }

    /// The console of the chosen tab, in the room of the main window.
    pub(super) fn tab_view(&mut self, ui: &mut egui::Ui, id: String) {
        let Some(mut session) = self.sessions.remove(&id) else {
            return;
        };
        let entry = self.entry(&id).unwrap_or(&session.bmc);
        let caps = self.caps_of(entry);
        let macros = self.macros_of(entry);
        let env = Env {
            caps,
            runtime: &self.deps.runtime,
            shared: &self.shared,
            prefs: &self.config.console,
            macros: &macros,
            secrets: &self.deps.secrets,
            clipboard: &self.cx.clipboard,
            hidden: self.cx.hidden.contains(&id),
        };
        session.embedded = false;
        session.tabbed = true;
        let after = session.ui(ui, &env);
        let ctx = ui.ctx().clone();
        self.after_console(id, session, after, &ctx);
    }

    /// Writes a window's place to disk once it has stood still for a moment.
    fn remember_place(&mut self, session: &mut Session, measured: Option<Geometry>) {
        let Some(measured) = measured else {
            return;
        };
        match &mut session.place {
            Some((place, since, saved)) if *place == measured => {
                if !*saved && since.elapsed() >= Duration::from_millis(500) {
                    *saved = true;
                    if let Err(e) = self.cx.geometry.set(&session.bmc.id, measured) {
                        tracing::warn!(error = %e, "saving a window's place failed");
                    }
                }
            }
            _ => session.place = Some((measured, Instant::now(), false)),
        }
    }

    /// Tests put a clipboard of their own in place of the system's.
    #[doc(hidden)]
    pub fn set_clipboard(&mut self, clipboard: Arc<dyn Clipboard>) {
        self.cx.clipboard = clipboard;
    }

    /// Tests answer for the file window of the system.
    #[doc(hidden)]
    pub fn set_file_picker(&mut self, picker: Arc<dyn super::pick::FilePicker>) {
        self.cx.picker = picker;
    }

    /// How many pictures the running recording of a console holds.
    #[doc(hidden)]
    pub fn recorded_frames(&self, bmc_id: &str) -> Option<u64> {
        let session = self.sessions.get(bmc_id)?;
        session.recording.as_ref().map(tools::Rec::records)
    }

    /// Treats a console window as hidden (minimised), for tests: a real
    /// window reports that by itself.
    #[doc(hidden)]
    pub fn set_console_hidden(&mut self, bmc_id: &str, hidden: bool) {
        if hidden {
            self.cx.hidden.insert(bmc_id.to_owned());
        } else {
            self.cx.hidden.remove(bmc_id);
        }
    }

    /// The console windows the wall asked the system to bring forward.
    #[doc(hidden)]
    pub fn focus_requests(&self) -> &[String] {
        &self.cx.focus_requests
    }
}

fn leave_event(bmc: Option<&Bmc>, clean: bool) -> audit::Event {
    let event = audit::Event::of(Open::Leave, bmc);
    if clean {
        event.ok()
    } else {
        event.failed_with(
            ErrorKind::Timeout,
            "the BMC did not confirm that the session ended",
        )
    }
}

#[cfg(test)]
mod close_tests {
    use super::{After, on_window_closed};

    #[test]
    fn closing_the_window_keeps_a_running_session_by_default() {
        assert_eq!(on_window_closed(false, false), After::Dock);
    }

    #[test]
    fn closing_disconnects_when_the_user_chose_that() {
        assert_eq!(on_window_closed(true, false), After::Close);
    }

    #[test]
    fn an_ended_console_is_closed_for_good() {
        assert_eq!(on_window_closed(false, true), After::Close);
        assert_eq!(on_window_closed(true, true), After::Close);
    }
}
