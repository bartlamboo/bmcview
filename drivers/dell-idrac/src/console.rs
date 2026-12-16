//! The console session: handshake, then one task that owns the websocket
//! until it has said goodbye. `docs/spec/dell-idrac.md` §2.2, §3.7–§3.9, §5.

use std::collections::BTreeMap;
use std::time::Duration;

use bmcview_driver_api::{
    Access, Console, ConsoleBackend, Credentials, EndReason, Error, ErrorKind, Event, Framebuffer,
    Input, Phase, ShareAnswer, Target, buttons,
};
use bmcview_kit::{keys, ws};
use futures_util::{SinkExt, StreamExt};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until, timeout_at};

use crate::rfb::{self, Engine, Note};
use crate::session::WebSession;

const HANDSHAKE: Duration = Duration::from_secs(20);
/// First picture, including another user's time to answer a sharing request.
const FIRST_PICTURE: Duration = Duration::from_secs(40);
const HEARTBEAT_EVERY: Duration = Duration::from_secs(20);
/// The BMC needs this between the goodbye and the close, or it keeps the
/// console as an active session for minutes.
const LEAVE_GRACE: Duration = Duration::from_millis(300);
/// At most this many picture requests per second.
const REQUEST_GAP: Duration = Duration::from_millis(16);
const MAX_WHEEL_STEPS: u8 = 8;
/// How long a lost connection is tried again before the session is given
/// up. The BMC keeps a console without a connection for minutes.
const RESUME_WINDOW: Duration = Duration::from_secs(30);
const RESUME_PAUSE: Duration = Duration::from_secs(2);
const RESUME_HANDSHAKE: Duration = Duration::from_secs(8);
/// A leave while the connection is gone: this long to get one back, only
/// to say goodbye on it.
const GOODBYE_REJOIN: Duration = Duration::from_secs(8);

/// What names one console on the BMC, whatever connection carries it.
#[derive(Clone)]
struct Seat {
    target: Target,
    key1: String,
    port: u16,
}

enum Resumed {
    Yes(Vec<Note>),
    /// The user left while the connection was gone.
    Left,
    No,
}

pub async fn open(
    target: &Target,
    creds: &Credentials,
    variant: Option<&str>,
) -> Result<Console, Error> {
    let session = WebSession::login(target, creds, variant).await?;
    match establish(target, &session).await {
        Ok((seat, socket, engine, notes)) => Ok(ConsoleBackend::spawn(move |backend| {
            Live::new(backend, seat, socket, engine, session).run(notes)
        })),
        Err(e) => {
            session.logout().await;
            Err(e)
        }
    }
}

/// Console keys, then the console itself.
async fn establish(
    target: &Target,
    session: &WebSession,
) -> Result<(Seat, ws::Socket, Engine, Vec<Note>), Error> {
    let keys = session.console_keys().await?;
    let seat = Seat {
        target: target.clone(),
        key1: keys.key1,
        port: keys.port,
    };
    let (socket, engine, notes) =
        join(&seat, keys.key2, Framebuffer::new(), HANDSHAKE, true).await?;
    Ok((seat, socket, engine, notes))
}

/// Websocket and handshake up to and including ServerInit. The same keys
/// on a new connection take a console up again whose connection was lost;
/// `leave_on_failure` is for a console that is new, where a failed
/// handshake must not leave a session behind.
async fn join(
    seat: &Seat,
    key2: String,
    fb: Framebuffer,
    within: Duration,
    leave_on_failure: bool,
) -> Result<(ws::Socket, Engine, Vec<Note>), Error> {
    let path = format!("/vnc/vconsole?vck={}", seat.key1);
    let options = ws::Options {
        port: Some(seat.port),
        ..Default::default()
    };
    let deadline = Instant::now() + within;
    let mut socket = timeout_at(deadline, ws::connect(&seat.target, &path, options))
        .await
        .map_err(|_| Error::new(ErrorKind::Timeout, "console connection timed out"))??;
    let mut engine = Engine::new(key2, fb);
    let mut notes = Vec::new();
    let result = async {
        while !engine.ready() {
            let message = timeout_at(deadline, socket.next())
                .await
                .map_err(|_| Error::new(ErrorKind::Timeout, "console handshake timed out"))?;
            let Some(bytes) = payload(message)? else {
                continue;
            };
            let mut out = Vec::new();
            engine
                .feed(&bytes, &mut out, &mut notes)
                .map_err(Error::protocol)?;
            for reply in out {
                send(&mut socket, reply).await?;
            }
            for note in &notes {
                match note {
                    Note::Shutdown(reason) => return Err(shutdown_error(*reason)),
                    Note::Denied => {
                        return Err(Error::new(
                            ErrorKind::AccessDenied,
                            "the user holding the console refused the request",
                        ));
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }
    .await;
    match result {
        Ok(()) => Ok((socket, engine, notes)),
        Err(e) => {
            if leave_on_failure {
                goodbye(&mut socket).await;
            }
            Err(e)
        }
    }
}

/// The bytes of a websocket message; `None` for control frames.
fn payload(message: Option<WsItem>) -> Result<Option<Vec<u8>>, Error> {
    match message {
        None | Some(Ok(ws::Message::Close(_))) => Err(Error::new(
            ErrorKind::Disconnected,
            "the BMC closed the console connection",
        )),
        Some(Err(e)) => Err(ws::error("console", &e)),
        Some(Ok(ws::Message::Binary(b))) => Ok(Some(b.to_vec())),
        // The BMC's web server may send text frames; same bytes.
        Some(Ok(ws::Message::Text(t))) => Ok(Some(t.as_bytes().to_vec())),
        Some(Ok(_)) => Ok(None),
    }
}

type WsItem = <ws::Socket as futures_util::Stream>::Item;

async fn send(socket: &mut ws::Socket, bytes: Vec<u8>) -> Result<(), Error> {
    socket
        .send(ws::Message::Binary(bytes.into()))
        .await
        .map_err(|e| ws::error("console send", &e))
}

/// The vendor's leave: goodbye message, a pause, then the close.
async fn goodbye(socket: &mut ws::Socket) {
    if send(socket, rfb::WINDOW_CLOSE.to_vec()).await.is_ok() {
        tokio::time::sleep(LEAVE_GRACE).await;
    }
    let _ = tokio::time::timeout(Duration::from_secs(1), socket.close(None)).await;
}

fn shutdown_error(reason: u8) -> Error {
    let kind = match reason {
        9 => ErrorKind::SessionLimit,
        2 | 8 | 22 => ErrorKind::AccessDenied,
        7 => ErrorKind::LicenceRequired,
        10 | 13 | 18 => ErrorKind::Busy,
        _ => ErrorKind::Protocol,
    };
    Error::new(
        kind,
        format!("the BMC ended the console: {}", rfb::shutdown_text(reason)),
    )
}

fn shutdown_reason(reason: u8) -> EndReason {
    match reason {
        1 | 11 => EndReason::ClosedByBmc,
        3 | 5 | 6 => EndReason::TakenOver,
        other => EndReason::Failed(shutdown_error(other)),
    }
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
    seat: Seat,
    /// The connection is gone; nothing can be sent.
    lost: bool,
    /// Since when, while no picture has come over a new connection.
    lost_at: Option<Instant>,
    /// The console has shown a picture at some point.
    shown: bool,
    picture_by: Instant,
    socket: ws::Socket,
    engine: Engine,
    /// Logged out once the console shows a picture, or at the end.
    session: Option<WebSession>,
    logout: Option<JoinHandle<()>>,
    announced: Option<Access>,
    live: bool,
    /// Keysyms held down, in press order.
    held: Vec<u32>,
    mask: u8,
    pointer: (u32, u32),
    /// Sharing requests waiting for the user's answer.
    requests: BTreeMap<u32, [u8; 64]>,
    next_request: u32,
    /// When the next picture request may go out; `None` = one is in flight.
    request_at: Option<Instant>,
}

impl Live {
    fn new(
        backend: ConsoleBackend,
        seat: Seat,
        socket: ws::Socket,
        engine: Engine,
        session: WebSession,
    ) -> Self {
        Self {
            backend,
            seat,
            lost: false,
            lost_at: None,
            shown: false,
            picture_by: Instant::now() + FIRST_PICTURE,
            socket,
            engine,
            session: Some(session),
            logout: None,
            announced: None,
            live: false,
            held: Vec::new(),
            mask: 0,
            pointer: (0, 0),
            requests: BTreeMap::new(),
            next_request: 1,
            request_at: None,
        }
    }

    async fn run(mut self, early: Vec<Note>) -> EndReason {
        self.engine.attach(self.backend.framebuffer.clone());
        self.backend.emit(Event::Phase(Phase::WaitingForVideo));
        let mut early = early;
        let reason = loop {
            let ended = match self.notes(std::mem::take(&mut early)).await {
                Ok(None) => self.serve().await,
                Ok(Some(reason)) => Ok(reason),
                Err(e) => Err(e),
            };
            if let Err(e) = &ended
                && e.kind == ErrorKind::Disconnected
            {
                self.lost = true;
            }
            // A console that showed a picture is still there on the BMC,
            // and stays in the way of a new one for minutes.
            if self.lost && self.shown {
                match self.resume().await {
                    Resumed::Yes(notes) => {
                        early = notes;
                        continue;
                    }
                    Resumed::Left => break EndReason::Left,
                    Resumed::No => {}
                }
            }
            break match ended {
                Ok(reason) => reason,
                Err(e) => EndReason::Failed(e),
            };
        };
        // A broken connection cannot carry a goodbye.
        if !self.lost {
            let _ = self.release().await;
            goodbye(&mut self.socket).await;
        }
        if let Some(session) = self.session.take() {
            session.logout().await;
        }
        if let Some(task) = self.logout.take() {
            let _ = task.await;
        }
        reason
    }

    /// Takes the console up again over a new connection.
    async fn resume(&mut self) -> Resumed {
        let mut next = Instant::now();
        let lost_at = match self.lost_at {
            // Taken up before and lost again without a picture in between.
            Some(at) => {
                next += RESUME_PAUSE;
                at
            }
            None => next,
        };
        self.lost_at = Some(lost_at);
        self.backend.emit(Event::Phase(Phase::Reconnecting));
        self.live = false;
        self.held.clear();
        self.mask = 0;
        for (request, _) in std::mem::take(&mut self.requests) {
            self.backend.emit(Event::ShareRequestGone { request });
        }
        let _ = tokio::time::timeout(Duration::from_secs(1), self.socket.close(None)).await;
        loop {
            if next >= lost_at + RESUME_WINDOW {
                return Resumed::No;
            }
            let at = next;
            let rejoin = self.rejoin();
            let attempt = async {
                sleep_until(at).await;
                rejoin.await
            };
            let joined = {
                tokio::pin!(attempt);
                loop {
                    tokio::select! {
                        joined = &mut attempt => break Some(joined),
                        input = self.backend.input.recv() => {
                            if matches!(input, None | Some(Input::Leave)) {
                                break None;
                            }
                            // Nothing can be passed on now.
                        }
                    }
                }
            };
            let Some(joined) = joined else {
                // Without a connection there is no goodbye, and the BMC
                // would keep the console, and refuse the next one, for
                // minutes. One short try to take it up, only to end it.
                if let Ok(Ok((socket, engine, _))) =
                    tokio::time::timeout(GOODBYE_REJOIN, self.rejoin()).await
                {
                    self.socket = socket;
                    self.engine = engine;
                    self.lost = false;
                }
                return Resumed::Left;
            };
            match joined {
                Ok((socket, engine, notes)) => {
                    self.socket = socket;
                    self.engine = engine;
                    self.lost = false;
                    self.request_at = None;
                    self.picture_by = Instant::now() + FIRST_PICTURE;
                    return Resumed::Yes(notes);
                }
                // The BMC answered, and not with the console.
                Err(e)
                    if !matches!(
                        e.kind,
                        ErrorKind::Disconnected | ErrorKind::Unreachable | ErrorKind::Timeout
                    ) =>
                {
                    tracing::debug!("console: not taken back: {}", e.detail);
                    return Resumed::No;
                }
                Err(e) => {
                    tracing::debug!("console: taking up the session again: {}", e.detail);
                    next = Instant::now() + RESUME_PAUSE;
                }
            }
        }
    }

    /// A new connection for this console, with the key the BMC gave last.
    fn rejoin(
        &self,
    ) -> impl Future<Output = Result<(ws::Socket, Engine, Vec<Note>), Error>> + use<> {
        let seat = self.seat.clone();
        let key2 = self.engine.key2().to_owned();
        let fb = self.backend.framebuffer.clone();
        async move { join(&seat, key2, fb, RESUME_HANDSHAKE, false).await }
    }

    async fn serve(&mut self) -> Result<EndReason, Error> {
        let first_picture = self.picture_by;
        let mut heartbeat =
            tokio::time::interval_at(Instant::now() + HEARTBEAT_EVERY, HEARTBEAT_EVERY);
        loop {
            let step = tokio::select! {
                message = self.socket.next() => match payload(message) {
                    Ok(Some(bytes)) => self.received(&bytes).await,
                    Ok(None) => Ok(None),
                    // A close without a reason given first, or a
                    // connection that broke.
                    Err(_) => {
                        self.lost = true;
                        Ok(Some(EndReason::ClosedByBmc))
                    }
                },
                input = self.backend.input.recv() => match input {
                    // A dropped handle is a leave too.
                    None | Some(Input::Leave) => Ok(Some(EndReason::Left)),
                    Some(input) => self.input(input).await.map(|()| None),
                },
                _ = heartbeat.tick() => {
                    send(&mut self.socket, rfb::HEARTBEAT.to_vec()).await.map(|()| None)
                }
                _ = sleep_until(self.request_at.unwrap_or(first_picture)), if self.request_at.is_some() => {
                    self.request_at = None;
                    let request = self.engine.next_request();
                    send(&mut self.socket, request.to_vec()).await.map(|()| None)
                }
                _ = sleep_until(first_picture), if !self.live => {
                    Err(if self.engine.waiting() {
                        Error::new(
                            ErrorKind::Busy,
                            "another session holds the console and did not answer the sharing request",
                        )
                    } else {
                        Error::new(ErrorKind::Timeout, "the console sent no picture")
                    })
                }
            };
            match step {
                Ok(None) => {}
                Ok(Some(reason)) => return Ok(reason),
                Err(e) => return Err(e),
            }
        }
    }

    async fn received(&mut self, bytes: &[u8]) -> Result<Option<EndReason>, Error> {
        let (mut out, mut notes) = (Vec::new(), Vec::new());
        let fed = self.engine.feed(bytes, &mut out, &mut notes);
        for reply in out {
            send(&mut self.socket, reply).await?;
        }
        fed.map_err(Error::protocol)?;
        self.notes(notes).await
    }

    async fn notes(&mut self, notes: Vec<Note>) -> Result<Option<EndReason>, Error> {
        for note in notes {
            match note {
                Note::Ready { .. } | Note::Granted(_) => {}
                Note::FrameDone => {
                    self.request_at = Some(Instant::now() + REQUEST_GAP);
                }
                Note::Waiting { .. } => {
                    self.backend.emit(Event::Phase(Phase::WaitingForApproval));
                }
                Note::Denied => return Ok(Some(EndReason::Denied)),
                Note::Shutdown(reason) => return Ok(Some(shutdown_reason(reason))),
                Note::ShareRequest { user, address, id } => {
                    let request = self.next_request;
                    self.next_request = self.next_request.wrapping_add(1);
                    self.requests.insert(request, id);
                    self.backend.emit(Event::ShareRequest {
                        request,
                        user,
                        address,
                    });
                }
                Note::PeerLeft => {
                    for (request, _) in std::mem::take(&mut self.requests) {
                        self.backend.emit(Event::ShareRequestGone { request });
                    }
                }
            }
        }
        if self.engine.access() != self.announced
            && let Some(access) = self.engine.access()
        {
            self.announced = Some(access);
            self.backend.emit(Event::Access(access));
        }
        if !self.live && self.engine.access().is_some() && self.engine.frames() > 0 {
            self.live = true;
            self.shown = true;
            self.lost_at = None;
            self.backend.emit(Event::Phase(Phase::Live));
            // Only now: a console whose web session is logged out before it
            // shows a picture gets killed by the BMC; a running one survives.
            if let Some(session) = self.session.take() {
                self.logout = Some(tokio::spawn(session.logout()));
            }
        }
        Ok(None)
    }

    async fn input(&mut self, input: Input) -> Result<(), Error> {
        let full = self.engine.access() == Some(Access::Full);
        match input {
            Input::Key { usage, down } if full => {
                // The unshifted symbol; Shift travels as its own key.
                let Some(keysym) = keys::keysym(usage, false) else {
                    return Ok(());
                };
                let was_held = self.held.contains(&keysym);
                if down && !was_held {
                    self.held.push(keysym);
                } else if !down {
                    self.held.retain(|k| *k != keysym);
                }
                send(&mut self.socket, rfb::key_event(keysym, down).to_vec()).await?;
                if down {
                    self.backend.emit(Event::KeySent { usage });
                }
                Ok(())
            }
            Input::Pointer {
                x,
                y,
                buttons,
                wheel,
            } if full => {
                let (w, h) = self.engine.size();
                let (x, y) = (x.min(w.saturating_sub(1)), y.min(h.saturating_sub(1)));
                let mask = wire_mask(buttons);
                let notch = if wheel > 0 { 8 } else { 16 };
                for _ in 0..wheel.unsigned_abs().min(MAX_WHEEL_STEPS) {
                    send(
                        &mut self.socket,
                        rfb::pointer_event(mask | notch, x, y).to_vec(),
                    )
                    .await?;
                    send(&mut self.socket, rfb::pointer_event(mask, x, y).to_vec()).await?;
                }
                self.mask = mask;
                self.pointer = (x, y);
                if wheel == 0 {
                    send(&mut self.socket, rfb::pointer_event(mask, x, y).to_vec()).await?;
                }
                Ok(())
            }
            Input::ReleaseAll => self.release().await,
            Input::AnswerShare { request, answer } => {
                let Some(id) = self.requests.remove(&request) else {
                    return Ok(());
                };
                let mode = match answer {
                    ShareAnswer::FullAccess => 0,
                    ShareAnswer::ReadOnly => 1,
                    ShareAnswer::Deny => 2,
                };
                send(&mut self.socket, rfb::share_answer(mode, &id)).await
            }
            Input::RequestFullFrame => {
                // Rides on the next picture request; one is always pending.
                self.engine.ask_full();
                Ok(())
            }
            // This BMC has no way to ask for full access afterwards; input
            // in a read-only session is dropped.
            Input::RequestFullAccess | Input::Key { .. } | Input::Pointer { .. } => Ok(()),
            Input::Leave => Ok(()),
        }
    }

    /// Lets go of every key and button.
    async fn release(&mut self) -> Result<(), Error> {
        for keysym in std::mem::take(&mut self.held).into_iter().rev() {
            send(&mut self.socket, rfb::key_event(keysym, false).to_vec()).await?;
        }
        if std::mem::take(&mut self.mask) != 0 {
            let (x, y) = self.pointer;
            send(&mut self.socket, rfb::pointer_event(0, x, y).to_vec()).await?;
        }
        Ok(())
    }
}
