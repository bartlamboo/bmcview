//! The remote-console contract.
//!
//! A driver's `open_console` spawns a task and returns a [`Console`]: a shared
//! picture, a channel for input and a channel for events. The task owns the
//! connection and is the only one that talks to the BMC.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::Error;

/// A rectangle in framebuffer pixels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

impl Rect {
    pub fn union(self, other: Rect) -> Rect {
        let x = self.x.min(other.x);
        let y = self.y.min(other.y);
        let r = (self.x + self.w).max(other.x + other.w);
        let b = (self.y + self.h).max(other.y + other.h);
        Rect {
            x,
            y,
            w: r - x,
            h: b - y,
        }
    }
}

/// The picture: RGBA, 8 bits per channel, row-major, alpha always 255.
#[derive(Debug, Default)]
pub struct Screen {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
    /// Counts every change. 0 = nothing was ever drawn.
    pub generation: u64,
    /// Counts size changes; the viewer re-creates its texture when it moves.
    pub size_generation: u64,
    dirty: Option<Rect>,
    /// Pixels were drawn since the last size change. A size change alone
    /// leaves a black picture that is not the host's.
    painted: bool,
}

type Waker = Box<dyn Fn() + Send + Sync>;

/// The picture shared between the driver task (writes) and the viewer (reads).
#[derive(Clone, Default)]
pub struct Framebuffer {
    screen: Arc<Mutex<Screen>>,
    waker: Arc<Mutex<Option<Waker>>>,
}

impl Framebuffer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Viewer side: called (from the driver task) after every change, to
    /// request a repaint. Must be cheap and must not block.
    pub fn set_waker(&self, waker: impl Fn() + Send + Sync + 'static) {
        *self.waker.lock().unwrap() = Some(Box::new(waker));
    }

    fn wake(&self) {
        if let Some(w) = self.waker.lock().unwrap().as_ref() {
            w();
        }
    }

    /// Driver side: change the size. Contents become opaque black.
    pub fn resize(&self, width: u32, height: u32) {
        {
            let mut s = self.screen.lock().unwrap();
            if s.width == width && s.height == height {
                return;
            }
            s.width = width;
            s.height = height;
            s.rgba = [0, 0, 0, 255].repeat((width * height) as usize);
            s.generation += 1;
            s.size_generation += 1;
            s.dirty = None;
            s.painted = false;
        }
        self.wake();
    }

    /// Driver side: the host shows nothing any more. The picture becomes
    /// opaque black at the same size and no longer counts as the host's.
    pub fn blank(&self) {
        {
            let mut s = self.screen.lock().unwrap();
            if s.width == 0 || s.height == 0 {
                return;
            }
            let (width, height) = (s.width, s.height);
            s.rgba = [0, 0, 0, 255].repeat((width * height) as usize);
            s.generation += 1;
            s.painted = false;
            s.dirty = Some(Rect {
                x: 0,
                y: 0,
                w: width,
                h: height,
            });
        }
        self.wake();
    }

    /// Driver side: replace the whole picture (resizes when needed).
    /// `rgba.len()` must be `width * height * 4`.
    pub fn put_frame(&self, width: u32, height: u32, rgba: &[u8]) {
        assert_eq!(rgba.len(), (width * height * 4) as usize, "frame size");
        {
            let mut s = self.screen.lock().unwrap();
            if s.width != width || s.height != height {
                s.width = width;
                s.height = height;
                s.size_generation += 1;
                s.rgba = rgba.to_vec();
            } else {
                s.rgba.copy_from_slice(rgba);
            }
            s.generation += 1;
            s.painted = true;
            let all = Rect {
                x: 0,
                y: 0,
                w: width,
                h: height,
            };
            s.dirty = Some(all);
        }
        self.wake();
    }

    /// Driver side: edit pixels in place and say which area changed.
    /// Returning `None` from `edit` means "nothing changed".
    pub fn update(&self, edit: impl FnOnce(&mut Screen) -> Option<Rect>) {
        let changed = {
            let mut s = self.screen.lock().unwrap();
            let changed = edit(&mut s);
            if let Some(r) = changed {
                s.generation += 1;
                s.painted = true;
                s.dirty = Some(match s.dirty {
                    Some(d) => d.union(r),
                    None => r,
                });
            }
            changed.is_some()
        };
        if changed {
            self.wake();
        }
    }

    /// Driver side: copy a rectangle of RGBA pixels in. Parts outside the
    /// screen are clipped.
    pub fn blit(&self, rect: Rect, rgba: &[u8]) {
        assert_eq!(rgba.len(), (rect.w * rect.h * 4) as usize, "rect size");
        self.update(|s| {
            if rect.x >= s.width || rect.y >= s.height {
                return None;
            }
            let w = rect.w.min(s.width - rect.x);
            let h = rect.h.min(s.height - rect.y);
            let stride = s.width as usize * 4;
            for row in 0..h as usize {
                let src = row * rect.w as usize * 4;
                let dst = (rect.y as usize + row) * stride + rect.x as usize * 4;
                let n = w as usize * 4;
                s.rgba[dst..dst + n].copy_from_slice(&rgba[src..src + n]);
            }
            Some(Rect {
                x: rect.x,
                y: rect.y,
                w,
                h,
            })
        });
    }

    /// Viewer side: look at the picture and collect the area that changed
    /// since the previous call (`None` = unchanged).
    pub fn read<R>(&self, f: impl FnOnce(&Screen, Option<Rect>) -> R) -> R {
        let mut s = self.screen.lock().unwrap();
        let dirty = s.dirty.take();
        f(&s, dirty)
    }

    /// Size and generation without touching the dirty state.
    pub fn status(&self) -> (u32, u32, u64) {
        let s = self.screen.lock().unwrap();
        (s.width, s.height, s.generation)
    }

    /// Whether the picture holds anything the driver drew. False for the
    /// black picture a size change leaves behind.
    pub fn has_picture(&self) -> bool {
        let s = self.screen.lock().unwrap();
        s.painted && s.width > 0 && s.height > 0
    }

    /// A copy of the picture (tests, screenshots).
    pub fn snapshot(&self) -> (u32, u32, Vec<u8>) {
        let s = self.screen.lock().unwrap();
        (s.width, s.height, s.rgba.clone())
    }
}

/// Pointer button bits for [`Input::Pointer`].
pub mod buttons {
    pub const LEFT: u8 = 1;
    pub const RIGHT: u8 = 2;
    pub const MIDDLE: u8 = 4;
}

/// How to answer another user who asks for the console.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShareAnswer {
    FullAccess,
    ReadOnly,
    Deny,
}

/// What the viewer sends to the driver task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    /// A key by USB HID usage (keyboard page 0x07; modifiers are 0xE0..=0xE7).
    /// Position-based: the remote OS decides which character it is.
    Key { usage: u8, down: bool },
    /// Absolute pointer position in framebuffer pixels, with the buttons held
    /// ([`buttons`]) and wheel steps (positive = away from the user).
    Pointer {
        x: u32,
        y: u32,
        buttons: u8,
        wheel: i8,
    },
    /// Release every key and button (focus lost).
    ReleaseAll,
    /// Answer to [`Event::ShareRequest`].
    AnswerShare { request: u32, answer: ShareAnswer },
    /// Ask whoever holds the console for full access.
    RequestFullAccess,
    /// Ask the BMC for a complete picture.
    RequestFullFrame,
    /// Leave: send the vendor's goodbye, log out, end the task.
    Leave,
}

/// Whether we may type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Full,
    ReadOnly,
}

/// Stages of getting a console, for the status line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    LoggingIn,
    OpeningConsole,
    /// Another user holds the console and has been asked.
    WaitingForApproval,
    WaitingForVideo,
    Live,
    /// The host produces no picture (powered off, no signal). The picture
    /// shown before is no longer what the host shows.
    NoSignal,
    /// The connection broke and the driver is taking up the same session
    /// again. Input is not passed on meanwhile.
    Reconnecting,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndReason {
    /// We left.
    Left,
    /// The BMC ended the session without saying why.
    ClosedByBmc,
    /// Another user took the console or an administrator ended the session.
    TakenOver,
    /// The user holding the console refused us.
    Denied,
    Failed(Error),
}

/// What the driver task tells the viewer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Phase(Phase),
    Access(Access),
    /// Follows `Access(ReadOnly)`: the BMC keeps full access for a session
    /// that lost its connection, and hands it out only once it has given up
    /// on that session. The driver asks again by itself when that happens.
    AccessReserved,
    /// Another user asks for the console; answer with [`Input::AnswerShare`].
    ShareRequest {
        request: u32,
        user: String,
        address: String,
    },
    /// The request went away (answered elsewhere or timed out).
    ShareRequestGone {
        request: u32,
    },
    /// A key press ([`Input::Key`] going down) was written to the BMC. Not
    /// emitted for a key the driver left out: no access, or a key the BMC
    /// has no code for.
    KeySent {
        usage: u8,
    },
    /// The session is over. Always the last event.
    Ended(EndReason),
}

/// The viewer's handle on a running console.
pub struct Console {
    pub framebuffer: Framebuffer,
    pub input: mpsc::Sender<Input>,
    pub events: mpsc::UnboundedReceiver<Event>,
    task: JoinHandle<()>,
}

impl Console {
    /// How long [`Console::leave`] waits for the driver to say goodbye.
    pub const LEAVE_TIMEOUT: Duration = Duration::from_secs(8);

    /// Asks the driver to leave cleanly and waits for it. Returns false when
    /// the task had to be aborted (the BMC may then keep the session for a
    /// while).
    pub async fn leave(self) -> bool {
        let Console {
            input, mut task, ..
        } = self;
        let _ = input.send(Input::Leave).await;
        match tokio::time::timeout(Self::LEAVE_TIMEOUT, &mut task).await {
            Ok(_) => true,
            Err(_) => {
                task.abort();
                false
            }
        }
    }

    pub fn is_finished(&self) -> bool {
        self.task.is_finished()
    }
}

/// The driver's side of a console. Create one, spawn the session with it,
/// hand the [`Console`] back.
pub struct ConsoleBackend {
    pub framebuffer: Framebuffer,
    pub input: mpsc::Receiver<Input>,
    events: mpsc::UnboundedSender<Event>,
}

/// Sends events; cloneable so helper tasks can report too.
#[derive(Clone)]
pub struct EventSink(mpsc::UnboundedSender<Event>);

impl EventSink {
    pub fn send(&self, event: Event) {
        let _ = self.0.send(event);
    }
}

impl ConsoleBackend {
    /// `run` is the session: it must return only after the vendor leave and
    /// logout. Its result becomes the final [`Event::Ended`].
    pub fn spawn<F, Fut>(run: F) -> Console
    where
        F: FnOnce(ConsoleBackend) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = EndReason> + Send + 'static,
    {
        let framebuffer = Framebuffer::new();
        let (input_tx, input_rx) = mpsc::channel(256);
        let (event_tx, event_rx) = mpsc::unbounded_channel();
        let backend = ConsoleBackend {
            framebuffer: framebuffer.clone(),
            input: input_rx,
            events: event_tx.clone(),
        };
        let task = tokio::spawn(async move {
            let reason = run(backend).await;
            let _ = event_tx.send(Event::Ended(reason));
        });
        Console {
            framebuffer,
            input: input_tx,
            events: event_rx,
            task,
        }
    }

    pub fn events(&self) -> EventSink {
        EventSink(self.events.clone())
    }

    pub fn emit(&self, event: Event) {
        let _ = self.events.send(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blit_clips_and_tracks_dirty() {
        let fb = Framebuffer::new();
        fb.resize(4, 4);
        fb.read(|_, d| assert_eq!(d, None));
        fb.blit(
            Rect {
                x: 3,
                y: 3,
                w: 2,
                h: 2,
            },
            &[9; 16],
        );
        fb.blit(
            Rect {
                x: 0,
                y: 0,
                w: 1,
                h: 1,
            },
            &[7; 4],
        );
        fb.read(|s, d| {
            assert_eq!(
                d,
                Some(Rect {
                    x: 0,
                    y: 0,
                    w: 4,
                    h: 4
                })
            );
            assert_eq!(&s.rgba[0..4], &[7; 4]);
            assert_eq!(&s.rgba[15 * 4..], &[9; 4]);
            assert_eq!(&s.rgba[14 * 4..15 * 4], &[0, 0, 0, 255]);
        });
        fb.read(|_, d| assert_eq!(d, None));
    }

    #[tokio::test]
    async fn leave_reaches_the_session_and_ended_is_last() {
        let mut console = ConsoleBackend::spawn(|mut b| async move {
            b.emit(Event::Phase(Phase::Live));
            while let Some(i) = b.input.recv().await {
                if i == Input::Leave {
                    return EndReason::Left;
                }
            }
            EndReason::ClosedByBmc
        });
        assert_eq!(console.events.recv().await, Some(Event::Phase(Phase::Live)));
        let mut events = std::mem::replace(&mut console.events, mpsc::unbounded_channel().1);
        assert!(console.leave().await);
        assert_eq!(events.recv().await, Some(Event::Ended(EndReason::Left)));
        assert_eq!(events.recv().await, None);
    }
}
