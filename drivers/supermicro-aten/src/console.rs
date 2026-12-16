//! The console session: handshake, then one task that owns the websocket
//! until it is closed and the web session logged out.
//! `docs/spec/supermicro-aten.md` §3–§5.

use std::time::Duration;

use bmcview_driver_api::{
    Access, Console, ConsoleBackend, Credentials, EndReason, Error, ErrorKind, Event, Input, Phase,
    Rect, Target, buttons,
};
use bmcview_kit::ws;
use futures_util::{SinkExt, StreamExt};
use tokio::time::{Instant, sleep_until, timeout_at};

use crate::rfb::{self, Engine, Fault, Note};
use crate::session::WebSession;
use crate::video::{Decoder, RectHeader};

const HANDSHAKE: Duration = Duration::from_secs(20);
/// The BMC must have answered a picture request by then, with a picture or
/// with "nothing to show".
const FIRST_ANSWER: Duration = Duration::from_secs(20);
/// How often to ask again after the BMC had nothing new.
const IDLE_POLL: Duration = Duration::from_millis(125);

pub async fn open(target: &Target, creds: &Credentials) -> Result<Console, Error> {
    let session = WebSession::login(target, creds).await?;
    match establish(target, creds, &session).await {
        Ok((socket, engine, early)) => Ok(ConsoleBackend::spawn(move |backend| {
            Live::new(backend, socket, engine, session).run(early)
        })),
        Err(e) => {
            session.logout().await;
            Err(e)
        }
    }
}

/// Websocket and handshake up to and including ServerInit. Bytes that
/// arrived behind ServerInit come back as notes.
async fn establish(
    target: &Target,
    creds: &Credentials,
    session: &WebSession,
) -> Result<(ws::Socket, Engine, Vec<Note>), Error> {
    let cookie = session.cookie();
    // No subprotocol is offered: this BMC never names one in its answer
    // (its own viewer offers "binary"), which a strict websocket client
    // takes for a failed upgrade. Without the offer it speaks binary all
    // the same.
    let options = ws::Options {
        subprotocol: None,
        cookie: Some(&cookie),
        ..Default::default()
    };
    let mut socket = ws::connect(target, "/", options).await.map_err(|mut e| {
        if e.kind == ErrorKind::Busy {
            e = Error::new(
                ErrorKind::Busy,
                "the BMC has no free console session (HTTP 503)",
            );
        }
        e
    })?;
    let mut engine = Engine::new(rfb::auth_block(&creds.username, creds.password()));
    let mut notes = Vec::new();
    let deadline = Instant::now() + HANDSHAKE;
    let result = async {
        while !engine.ready() {
            let message = timeout_at(deadline, socket.next())
                .await
                .map_err(|_| Error::new(ErrorKind::Timeout, "console handshake timed out"))?;
            let Some(bytes) = payload(message)? else {
                continue;
            };
            let mut out = Vec::new();
            let fed = engine.feed(&bytes, &mut out, &mut notes);
            for reply in out {
                send(&mut socket, reply).await?;
            }
            fed.map_err(fault)?;
        }
        if !engine.video_enabled() {
            return Err(Error::new(
                ErrorKind::DisabledOnBmc,
                "the BMC reports that console video is switched off",
            ));
        }
        Ok(())
    }
    .await;
    match result {
        Ok(()) => Ok((socket, engine, notes)),
        Err(e) => {
            close(&mut socket).await;
            Err(e)
        }
    }
}

fn fault(fault: Fault) -> Error {
    match fault {
        Fault::Protocol(what) => Error::protocol(format!("console: {what}")),
        Fault::Refused(1) => Error::new(
            ErrorKind::AuthFailed,
            "the console did not accept the user name and password",
        ),
        Fault::Refused(2) => Error::new(
            ErrorKind::LockedOut,
            "the console refuses logins after too many failed attempts",
        ),
        Fault::Refused(other) => Error::protocol(format!("console: authentication result {other}")),
    }
}

type WsItem = <ws::Socket as futures_util::Stream>::Item;

/// The bytes of a websocket message; `None` for control frames.
fn payload(message: Option<WsItem>) -> Result<Option<Vec<u8>>, Error> {
    match message {
        None | Some(Ok(ws::Message::Close(_))) => Err(Error::new(
            ErrorKind::Disconnected,
            "the BMC closed the console connection",
        )),
        Some(Err(e)) => Err(ws::error("console", &e)),
        Some(Ok(ws::Message::Binary(b))) => Ok(Some(b.to_vec())),
        Some(Ok(ws::Message::Text(t))) => Ok(Some(t.as_bytes().to_vec())),
        Some(Ok(_)) => Ok(None),
    }
}

async fn send(socket: &mut ws::Socket, bytes: Vec<u8>) -> Result<(), Error> {
    socket
        .send(ws::Message::Binary(bytes.into()))
        .await
        .map_err(|e| ws::error("console send", &e))
}

/// This protocol has no goodbye message; the websocket close is the leave.
async fn close(socket: &mut ws::Socket) {
    let _ = tokio::time::timeout(Duration::from_secs(2), socket.close(None)).await;
}

/// Viewer mask (left 1, right 2, middle 4) to the wire's (left 1, middle 2,
/// right 4).
fn wire_mask(viewer: u8) -> u8 {
    let mut m = 0;
    if viewer & buttons::LEFT != 0 {
        m |= 1;
    }
    if viewer & buttons::MIDDLE != 0 {
        m |= 2;
    }
    if viewer & buttons::RIGHT != 0 {
        m |= 4;
    }
    m
}

struct Live {
    backend: ConsoleBackend,
    socket: ws::Socket,
    engine: Engine,
    session: WebSession,
    decoder: Decoder,
    live: bool,
    no_signal: bool,
    /// The picture was made black; the next one replaces it whole.
    blanked: bool,
    /// The BMC answered a picture request at least once.
    answered: bool,
    /// The next picture request asks for the whole screen.
    want_full: bool,
    /// When the next picture request goes out; `None` = one is in flight.
    request_at: Option<Instant>,
    /// HID usages held down, in press order.
    held: Vec<u8>,
    mask: u8,
    pointer: (u16, u16),
}

impl Live {
    fn new(
        backend: ConsoleBackend,
        socket: ws::Socket,
        engine: Engine,
        session: WebSession,
    ) -> Self {
        Self {
            backend,
            socket,
            engine,
            session,
            decoder: Decoder::new(),
            live: false,
            no_signal: false,
            blanked: false,
            answered: false,
            // The first request of a session asks for everything.
            want_full: true,
            request_at: Some(Instant::now()),
            held: Vec::new(),
            mask: 0,
            pointer: (0, 0),
        }
    }

    async fn run(mut self, early: Vec<Note>) -> EndReason {
        // No sharing or read-only mode on this BMC.
        self.backend.emit(Event::Access(Access::Full));
        self.backend.emit(Event::Phase(Phase::WaitingForVideo));
        self.notes(early);
        let reason = self.serve().await;
        // A broken connection cannot carry anything more.
        let broken = matches!(
            &reason,
            EndReason::Failed(e) if e.kind == ErrorKind::Disconnected
        ) || matches!(reason, EndReason::ClosedByBmc);
        if !broken {
            let _ = self.release().await;
        }
        close(&mut self.socket).await;
        self.session.logout().await;
        reason
    }

    async fn serve(&mut self) -> EndReason {
        let first_answer = Instant::now() + FIRST_ANSWER;
        loop {
            let step = tokio::select! {
                message = self.socket.next() => match payload(message) {
                    Ok(Some(bytes)) => self.received(&bytes).await,
                    Ok(None) => Ok(None),
                    Err(e) if e.kind == ErrorKind::Disconnected => Ok(Some(EndReason::ClosedByBmc)),
                    Err(e) => Err(e),
                },
                input = self.backend.input.recv() => match input {
                    // A dropped handle is a leave too.
                    None | Some(Input::Leave) => Ok(Some(EndReason::Left)),
                    Some(input) => self.input(input).await.map(|()| None),
                },
                _ = sleep_until(self.request_at.unwrap_or(first_answer)), if self.request_at.is_some() => {
                    self.request_at = None;
                    let full = std::mem::take(&mut self.want_full);
                    let request = self.engine.update_request(!full);
                    send(&mut self.socket, request.to_vec()).await.map(|()| None)
                }
                _ = sleep_until(first_answer), if !self.answered => {
                    Err(Error::new(ErrorKind::Timeout, "the console sent no picture"))
                }
            };
            match step {
                Ok(None) => {}
                Ok(Some(reason)) => return reason,
                Err(e) => return EndReason::Failed(e),
            }
        }
    }

    async fn received(&mut self, bytes: &[u8]) -> Result<Option<EndReason>, Error> {
        let (mut out, mut notes) = (Vec::new(), Vec::new());
        let fed = self.engine.feed(bytes, &mut out, &mut notes);
        for reply in out {
            send(&mut self.socket, reply).await?;
        }
        self.notes(notes);
        fed.map_err(fault)?;
        Ok(None)
    }

    fn notes(&mut self, notes: Vec<Note>) {
        for note in notes {
            match note {
                Note::Ready => {}
                Note::Picture {
                    width,
                    height,
                    payload,
                } => self.picture(width, height, &payload),
                // The host stopped showing a picture: what is on screen is
                // not the host's any more.
                Note::Lost => {
                    if self.live {
                        self.live = false;
                        self.no_signal = true;
                        self.blanked = true;
                        self.want_full = true;
                        self.backend.framebuffer.blank();
                        self.backend.emit(Event::Phase(Phase::NoSignal));
                    }
                }
                Note::UpdateDone { pictures } => {
                    self.answered = true;
                    if pictures > 0 {
                        // Ask for the changes right away.
                        self.request_at = Some(Instant::now());
                    } else {
                        self.request_at = Some(Instant::now() + IDLE_POLL);
                        // Asked for the whole screen and got nothing: the
                        // host shows no picture.
                        if !self.live && !self.no_signal {
                            self.no_signal = true;
                            self.backend.emit(Event::Phase(Phase::NoSignal));
                        }
                    }
                }
                Note::Message { code, text } => {
                    tracing::debug!(code, text, "console message from the BMC");
                }
            }
        }
    }

    fn picture(&mut self, width: u16, height: u16, payload: &[u8]) {
        let header = RectHeader { width, height };
        let framebuffer = &self.backend.framebuffer;
        match self.decoder.decode(&header, payload) {
            Ok(frame) => {
                let (w, h) = (frame.width, frame.height);
                let (fw, fh, _) = framebuffer.status();
                if frame.resized || (fw, fh) != (w, h) || std::mem::take(&mut self.blanked) {
                    framebuffer.put_frame(w, h, self.decoder.rgba());
                } else if let Some(dirty) = frame.dirty {
                    let stride = w as usize * 4;
                    let rgba = self.decoder.rgba();
                    let mut part =
                        Vec::with_capacity(dirty.width as usize * dirty.height as usize * 4);
                    for row in dirty.y..dirty.y + dirty.height {
                        let from = row as usize * stride + dirty.x as usize * 4;
                        part.extend_from_slice(&rgba[from..from + dirty.width as usize * 4]);
                    }
                    framebuffer.blit(
                        Rect {
                            x: dirty.x,
                            y: dirty.y,
                            w: dirty.width,
                            h: dirty.height,
                        },
                        &part,
                    );
                }
            }
            Err(e) => {
                // The picture may be partly updated; show what there is and
                // get a clean one.
                tracing::debug!(error = %e, "console picture did not decode");
                let (w, h) = (self.decoder.width(), self.decoder.height());
                if w > 0 && h > 0 && self.decoder.rgba().len() == (w * h * 4) as usize {
                    framebuffer.put_frame(w, h, self.decoder.rgba());
                }
                self.want_full = true;
                return;
            }
        }
        if !self.live {
            self.live = true;
            self.no_signal = false;
            self.backend.emit(Event::Phase(Phase::Live));
        }
    }

    async fn input(&mut self, input: Input) -> Result<(), Error> {
        match input {
            Input::Key { usage, down } => {
                let was_held = self.held.contains(&usage);
                if down && !was_held {
                    self.held.push(usage);
                } else if !down {
                    self.held.retain(|k| *k != usage);
                }
                send(&mut self.socket, rfb::key_event(usage, down).to_vec()).await?;
                if down {
                    self.backend.emit(Event::KeySent { usage });
                }
                Ok(())
            }
            Input::Pointer { x, y, buttons, .. } => {
                // Positions are in pixels of the picture; without one there
                // is nothing to point at. This protocol has no wheel.
                let (w, h) = (self.decoder.width(), self.decoder.height());
                if w == 0 || h == 0 {
                    return Ok(());
                }
                let x = x.min(w - 1).min(u32::from(u16::MAX)) as u16;
                let y = y.min(h - 1).min(u32::from(u16::MAX)) as u16;
                self.mask = wire_mask(buttons);
                self.pointer = (x, y);
                send(
                    &mut self.socket,
                    rfb::pointer_event(self.mask, x, y).to_vec(),
                )
                .await
            }
            Input::ReleaseAll => self.release().await,
            Input::RequestFullFrame => {
                self.want_full = true;
                Ok(())
            }
            Input::AnswerShare { .. } | Input::RequestFullAccess | Input::Leave => Ok(()),
        }
    }

    /// Lets go of every key and button.
    async fn release(&mut self) -> Result<(), Error> {
        for usage in std::mem::take(&mut self.held).into_iter().rev() {
            send(&mut self.socket, rfb::key_event(usage, false).to_vec()).await?;
        }
        if std::mem::take(&mut self.mask) != 0 {
            let (x, y) = self.pointer;
            send(&mut self.socket, rfb::pointer_event(0, x, y).to_vec()).await?;
        }
        Ok(())
    }
}
