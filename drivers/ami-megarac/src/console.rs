//! The console session: handshake, then one task that owns the websocket
//! until it has said goodbye. `docs/spec/ami-megarac.md` §3–§5.

use std::collections::BTreeMap;
use std::time::Duration;

use bmcview_driver_api::{
    Access, Console, ConsoleBackend, Credentials, EndReason, Error, ErrorKind, Event, Input, Phase,
    Rect, ShareAnswer, Target,
};
use bmcview_kit::{keys, ws};
use futures_util::{SinkExt, StreamExt};
use tokio::time::{Instant, sleep_until, timeout, timeout_at};

use crate::ivtp::{self, Assembler, Message, Reader, answer, cmd, step};
use crate::session::{self, ViewerConfig, WebSession};
use crate::video::Decoder;

/// How long the BMC may take to greet a new connection.
const GREETING: Duration = Duration::from_secs(3);
/// Pause before the one second attempt. Knocking faster while an earlier
/// session is torn down jams the BMC's redirection service.
const RETRY_PAUSE: Duration = Duration::from_secs(4);
const VALIDATION: Duration = Duration::from_secs(6);
/// The BMC gives the user who holds the console 30 s to answer.
const APPROVAL: Duration = Duration::from_secs(40);
/// Without a picture for this long the viewer is told there is no signal.
const NO_SIGNAL_AFTER: Duration = Duration::from_secs(8);
/// The BMC pings every ~4 s; this long without a single message and the
/// session is dead.
const SILENCE: Duration = Duration::from_secs(20);
/// The viewer reports its backlog this often; without it the BMC slows the
/// video to a trickle.
const PACE_EVERY: Duration = Duration::from_millis(500);
/// The BMC needs this between the goodbye and the close to free the
/// console; closing at once leaves a ghost session holding it.
const LEAVE_GRACE: Duration = Duration::from_millis(500);
/// Frames that fail to decode in a row before the session gives up.
const MAX_BAD_FRAMES: u32 = 5;
/// How long the BMC keeps a session whose connection broke; after that it
/// cannot be taken up again.
const RESUME_WINDOW: Duration = Duration::from_secs(45);
/// Between two attempts to take a session up again.
const RESUME_PAUSE: Duration = Duration::from_secs(5);
/// How long leaving may wait for a connection to say goodbye over.
const GOODBYE_REJOIN: Duration = Duration::from_secs(3);
/// How long the BMC may take to answer a session taken up only to end it.
const GOODBYE_ANSWER: Duration = Duration::from_secs(1);

pub async fn open(target: &Target, creds: &Credentials) -> Result<Console, Error> {
    let session = WebSession::login(target, creds).await?;
    match establish(target, &session).await {
        Ok((link, early, config)) => {
            let target = target.clone();
            Ok(ConsoleBackend::spawn(move |backend| {
                Live::new(backend, link, session, target, config).run(early)
            }))
        }
        Err(e) => {
            session.logout().await;
            Err(e)
        }
    }
}

/// Token, websocket, greeting, session request. Returns once the BMC has
/// accepted the session, or has asked the user holding the console.
async fn establish(
    target: &Target,
    session: &WebSession,
) -> Result<(Link, Vec<Act>, ViewerConfig), Error> {
    let config = session.viewer_config().await?;
    let mut link = connect(target, session, &config).await?;
    let mut acts = Vec::new();
    match validate(&mut link, &config, &mut acts).await {
        Ok(()) => Ok((link, acts, config)),
        Err(e) => {
            // The BMC let us in, so we hold (or claim) its console.
            link.leave().await;
            Err(e)
        }
    }
}

/// Opens the websocket and waits for the BMC's greeting. A console that is
/// still being freed withholds it; the token is not used up before the
/// session request, so one more attempt may reuse it.
async fn connect(
    target: &Target,
    session: &WebSession,
    config: &ViewerConfig,
) -> Result<Link, Error> {
    for attempt in 0..2 {
        if attempt > 0 {
            tokio::time::sleep(RETRY_PAUSE).await;
        }
        let options = ws::Options {
            subprotocol: Some("binary"),
            cookie: Some(session.cookie()),
            ..Default::default()
        };
        let socket = match ws::connect(target, "/kvm", options).await {
            Ok(socket) => socket,
            Err(e) => return Err(explain(session, e).await),
        };
        let mut link = Link::new(socket, config.session.clone());
        match timeout(GREETING, link.next_message()).await {
            Ok(Ok(m)) if m.cmd == cmd::CONNECTION_ALLOWED => return Ok(link),
            Ok(Ok(m)) if matches!(m.cmd, cmd::MAX_SESSION_CLOSE | cmd::STOP_SESSION_IMMEDIATE) => {
                // Refused before the session began: there is nothing to say
                // goodbye to, only the reason to read.
                link.stopped = true;
                let refused = match link.handle(m, &mut Vec::new()).await {
                    Err(reason) => error_of(reason),
                    Ok(()) => Error::protocol("the BMC refused the console"),
                };
                link.close().await;
                return Err(refused);
            }
            // Silence, a closed socket or something unexpected: the console
            // is not free (yet).
            _ => link.close().await,
        }
    }
    Err(Error::new(
        ErrorKind::Busy,
        "the BMC does not open its console: another session holds it, or an earlier one is \
         still being closed (that can take about 30 s)",
    ))
}

/// One attempt to take the session up again on a new connection. The BMC
/// answers with who may type, like at the start.
async fn rejoin(
    target: &Target,
    session: &WebSession,
    config: &ViewerConfig,
    index: u8,
) -> Result<Link, Error> {
    let options = ws::Options {
        subprotocol: Some("binary"),
        cookie: Some(session.cookie()),
        ..Default::default()
    };
    let socket = ws::connect(target, "/kvm", options).await?;
    let mut link = Link::new(socket, config.session.clone());
    match timeout(GREETING, link.next_message()).await {
        Ok(Ok(m)) if m.cmd == cmd::CONNECTION_ALLOWED => {}
        _ => {
            link.close().await;
            return Err(Error::new(
                ErrorKind::Busy,
                "the BMC did not greet the new connection",
            ));
        }
    }
    link.send(ivtp::resume(&config.token, &config.client_ip, index))
        .await?;
    link.valid = true;
    link.index = Some(index);
    link.rejoined = true;
    Ok(link)
}

/// Why the console channel cannot be reached, when the BMC's settings say
/// so. Reads only.
async fn explain(session: &WebSession, e: Error) -> Error {
    if matches!(e.kind, ErrorKind::AuthFailed | ErrorKind::Certificate) {
        return e;
    }
    if let Ok(settings) = session.remote_settings().await
        && settings.single_port == Some(false)
    {
        return session::disabled(
            "the BMC's \"single port\" setting is off, so its console is not on the web port; \
             switch it on in the BMC's own interface (this program does not change BMC settings)",
        );
    }
    if let Ok(Some(false)) = session.service_enabled("kvm").await {
        return session::disabled("the KVM service is switched off on the BMC");
    }
    e
}

async fn validate(
    link: &mut Link,
    config: &ViewerConfig,
    acts: &mut Vec<Act>,
) -> Result<(), Error> {
    link.send(ivtp::hello(
        &config.token,
        &config.client_ip,
        &config.server_ip,
    ))
    .await?;
    let deadline = Instant::now() + VALIDATION;
    while !link.valid && link.mode != Mode::Waiting {
        let message = timeout_at(deadline, link.next_message())
            .await
            .map_err(|_| {
                Error::new(
                    ErrorKind::Timeout,
                    "the BMC accepted the connection but did not answer the session request; \
                     its redirection service may be stuck, which only a BMC reset clears",
                )
            })??;
        link.handle(message, acts).await.map_err(error_of)?;
    }
    Ok(())
}

/// An ending during the handshake, as the error `open` returns.
fn error_of(reason: EndReason) -> Error {
    match reason {
        EndReason::Failed(e) => e,
        EndReason::Denied => Error::new(
            ErrorKind::AccessDenied,
            "the user holding the console refused the request",
        ),
        EndReason::TakenOver => Error::new(ErrorKind::Busy, "another session took the console"),
        EndReason::ClosedByBmc | EndReason::Left => {
            Error::new(ErrorKind::Disconnected, "the BMC ended the console session")
        }
    }
}

/// Why the BMC says it ends the session.
fn stop_reason(code: u16) -> EndReason {
    let text = match code {
        2 => "the KVM service was restarted",
        5 => "the KVM configuration was changed",
        7 => "the web session was logged out",
        8 => "the KVM licence expired",
        9 => "the session timed out",
        10 => return EndReason::ClosedByBmc,
        11 => "the web server was restarted",
        12 => "the BMC is restarting",
        13 => "the BMC was restored to defaults",
        14 => "another kind of KVM client was selected",
        _ => "",
    };
    let detail = if text.is_empty() {
        format!("the BMC ended the console session (reason {code})")
    } else {
        format!("the BMC ended the console session: {text}")
    };
    EndReason::Failed(Error::new(ErrorKind::Disconnected, detail))
}

fn validation_error(status: Option<u8>) -> Error {
    let detail = match status {
        Some(0) => "the BMC rejected the console session token".to_owned(),
        Some(3) => "the BMC rejected the console session information".to_owned(),
        Some(other) => format!("the BMC rejected the console session (status {other})"),
        None => "the BMC answered the session request without a status".to_owned(),
    };
    Error::protocol(detail)
}

/// Who may type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// The BMC has not said yet; it grants read-write unasked when nobody
    /// else holds it.
    Unknown,
    /// The user holding the console is being asked.
    Waiting,
    Full,
    ReadOnly,
}

/// What a received message asks the session task to do.
enum Act {
    Event(Event),
    /// A complete video frame: header plus compressed data.
    Frame(Vec<u8>),
    /// The session was accepted (possibly late, after an approval).
    Validated,
    /// Video data was unusable; the picture needs a full refresh.
    Resync,
    /// The host shows nothing (any more).
    Blank,
}

/// Another user's request, kept for the answer.
struct Request {
    /// The request's body, echoed in the answer.
    raw: Vec<u8>,
    /// An existing viewer asking for read-write (not a newcomer).
    wants_full: bool,
}

/// The websocket and the protocol state that does not need a viewer.
struct Link {
    socket: ws::Socket,
    reader: Reader,
    /// The goodbye went out (ours, or echoing the BMC's). Nothing may follow
    /// it: the BMC would see a client that is still talking.
    stopped: bool,
    /// The connection cannot carry a goodbye any more.
    broken: bool,
    web_session: String,
    licensed: bool,
    valid: bool,
    mode: Mode,
    requests: BTreeMap<u32, Request>,
    next_request: u32,
    assembler: Assembler,
    /// The number the BMC gave this session; needed to take it up again.
    index: Option<u8>,
    /// The BMC keeps read-write for a session that lost its connection.
    reserved: bool,
    /// How many sessions the BMC listed last.
    clients: Option<usize>,
    /// Taken up again and not yet told what as.
    rejoined: bool,
}

impl Link {
    fn new(socket: ws::Socket, web_session: String) -> Self {
        Self {
            socket,
            reader: Reader::default(),
            stopped: false,
            broken: false,
            web_session,
            licensed: false,
            valid: false,
            mode: Mode::Unknown,
            requests: BTreeMap::new(),
            next_request: 1,
            assembler: Assembler::default(),
            index: None,
            reserved: false,
            clients: None,
            rejoined: false,
        }
    }

    async fn send(&mut self, bytes: Vec<u8>) -> Result<(), Error> {
        if self.stopped || self.broken {
            return Ok(());
        }
        let sent = self.socket.send(ws::Message::Binary(bytes.into())).await;
        sent.map_err(|e| {
            self.broken = true;
            ws::error("console send", &e)
        })
    }

    /// The goodbye, once.
    async fn stop(&mut self) {
        let _ = self
            .send(ivtp::message(cmd::STOP_SESSION_IMMEDIATE, 0, &[]))
            .await;
        self.stopped = true;
    }

    /// Bytes of a websocket item into the reader; `false` for a closed
    /// socket.
    fn take(&mut self, item: Option<WsItem>) -> Result<bool, Error> {
        match item {
            None | Some(Ok(ws::Message::Close(_))) => {
                self.broken = true;
                Ok(false)
            }
            Some(Err(e)) => {
                self.broken = true;
                Err(ws::error("console", &e))
            }
            Some(Ok(ws::Message::Binary(b))) => {
                self.reader.push(&b);
                Ok(true)
            }
            Some(Ok(_)) => Ok(true),
        }
    }

    fn parsed(&mut self) -> Result<Option<Message>, Error> {
        self.reader.next().map_err(Error::protocol)
    }

    /// The next message; an error when the socket closes first.
    async fn next_message(&mut self) -> Result<Message, Error> {
        loop {
            if let Some(message) = self.parsed()? {
                return Ok(message);
            }
            let item = self.socket.next().await;
            if !self.take(item)? {
                return Err(Error::new(
                    ErrorKind::Disconnected,
                    "the BMC closed the console connection",
                ));
            }
        }
    }

    fn set_mode(&mut self, mode: Mode, acts: &mut Vec<Act>) {
        if self.mode == mode {
            return;
        }
        self.mode = mode;
        if mode == Mode::Full {
            self.reserved = false;
        }
        match mode {
            Mode::Full => acts.push(Act::Event(Event::Access(Access::Full))),
            Mode::ReadOnly => acts.push(Act::Event(Event::Access(Access::ReadOnly))),
            Mode::Waiting | Mode::Unknown => {}
        }
    }

    fn forget_requests(&mut self, acts: &mut Vec<Act>) {
        for (request, _) in std::mem::take(&mut self.requests) {
            acts.push(Act::Event(Event::ShareRequestGone { request }));
        }
    }

    /// One received message. `Err` ends the session with that reason.
    async fn handle(&mut self, m: Message, acts: &mut Vec<Act>) -> Result<(), EndReason> {
        match m.cmd {
            cmd::VALIDATE_RESPONSE => {
                let status = m.body.first().copied();
                if status != Some(ivtp::VALID) {
                    self.stop().await;
                    return Err(EndReason::Failed(validation_error(status)));
                }
                if let Some(&index) = m.body.get(1) {
                    self.index = Some(index);
                }
                if !self.valid {
                    self.valid = true;
                    acts.push(Act::Validated);
                }
            }
            cmd::PAINT_BLANK_SCREEN => acts.push(Act::Blank),
            cmd::POWER_STATUS if m.extra == 0 => acts.push(Act::Blank),
            cmd::ACTIVE_CLIENTS => {
                let count = m.body.len() / ivtp::CLIENT_LEN;
                if self.index.is_none() && count > 0 {
                    // Firmware that does not number the session in its
                    // acceptance: ours is the newest in the list.
                    self.index = m.body.get((count - 1) * ivtp::CLIENT_LEN + 129).copied();
                }
                let fewer = self.clients.is_some_and(|before| count < before);
                self.clients = Some(count);
                if fewer && self.reserved && self.mode == Mode::ReadOnly {
                    // The session read-write was kept for is gone, and the
                    // BMC does not hand it on unasked.
                    self.send(ivtp::message(cmd::SET_NEXT_MASTER, 0, &[]))
                        .await
                        .map_err(EndReason::Failed)?;
                }
            }
            cmd::STOP_SESSION_IMMEDIATE => {
                // Echo it, like the vendor's viewer, so the console goes to
                // whoever is next instead of lingering with us.
                self.stop().await;
                return Err(stop_reason(m.extra));
            }
            cmd::MAX_SESSION_CLOSE => {
                self.stop().await;
                let e = if m.extra == 1 {
                    Error::new(
                        ErrorKind::Busy,
                        "this user already has a console session on the BMC",
                    )
                } else {
                    Error::new(
                        ErrorKind::SessionLimit,
                        "all console sessions of the BMC are in use",
                    )
                };
                return Err(EndReason::Failed(e));
            }
            cmd::KVM_SHARING | cmd::SET_NEXT_MASTER => return self.privilege(m, acts).await,
            cmd::KEEP_ALIVE => {
                self.send(ivtp::message(cmd::KEEP_ALIVE, 0, &[]))
                    .await
                    .map_err(EndReason::Failed)?;
            }
            cmd::MEDIA_LICENSE_STATUS if !self.licensed => {
                self.licensed = true;
                self.send(ivtp::licence_answer(&self.web_session))
                    .await
                    .map_err(EndReason::Failed)?;
            }
            cmd::VIDEO_PACKETS => match self.assembler.feed(&m.body) {
                Ok(Some(frame)) => acts.push(Act::Frame(frame)),
                Ok(None) => {}
                Err(e) => {
                    tracing::warn!("console video: {e}");
                    self.assembler.reset();
                    acts.push(Act::Resync);
                }
            },
            _ => {}
        }
        Ok(())
    }

    /// The read-write negotiation: one session may type, the others watch.
    async fn privilege(&mut self, m: Message, acts: &mut Vec<Act>) -> Result<(), EndReason> {
        let [step, answer] = m.extra.to_le_bytes();
        let via_master = m.cmd == cmd::SET_NEXT_MASTER;
        match step {
            step::REQUEST_TO_MASTER => {
                let peer = ivtp::peer(&m.body);
                let request = self.next_request;
                self.next_request = self.next_request.wrapping_add(1);
                self.requests.insert(
                    request,
                    Request {
                        raw: m.body,
                        wants_full: via_master,
                    },
                );
                acts.push(Act::Event(Event::ShareRequest {
                    request,
                    user: peer.user,
                    address: peer.address,
                }));
            }
            step::WAIT => {
                self.set_mode(Mode::Waiting, acts);
                if !self.valid {
                    acts.push(Act::Event(Event::Phase(Phase::WaitingForApproval)));
                }
            }
            step::TIMEOUT_TO_MASTER => {
                // We did not answer in time: the other session got the
                // console and we may only watch.
                self.forget_requests(acts);
                self.set_mode(Mode::ReadOnly, acts);
            }
            step::RESPONSE => match answer {
                answer::ALLOWED | answer::TIMEOUT => self.set_mode(Mode::Full, acts),
                answer::PARTIAL | answer::BLOCKED_PARTIAL => {
                    self.set_mode(Mode::ReadOnly, acts);
                }
                answer::MASTER_RECONNECTING => {
                    self.set_mode(Mode::ReadOnly, acts);
                    self.reserved = true;
                    acts.push(Act::Event(Event::AccessReserved));
                }
                answer::DENIED | answer::BLOCKED_DENIED => {
                    self.stop().await;
                    return Err(EndReason::Denied);
                }
                // The read-write session changed or ended meanwhile; the
                // request is void and nothing changed for us.
                _ => {}
            },
            step::SWITCH_MASTER => {
                // To a session that was just taken up again this says what
                // it came back as; otherwise read-write moved, to us only
                // when it comes as the master command.
                let rejoined = std::mem::take(&mut self.rejoined) && !via_master;
                let mode = match (rejoined, answer) {
                    (true, answer::ALLOWED | answer::PARTIAL) => {
                        // Only now does the BMC send this session a picture.
                        acts.push(Act::Resync);
                        if answer == answer::ALLOWED {
                            Mode::Full
                        } else {
                            Mode::ReadOnly
                        }
                    }
                    (true, _) => return Ok(()),
                    (false, _) if via_master => Mode::Full,
                    (false, _) => Mode::ReadOnly,
                };
                self.set_mode(mode, acts);
            }
            step::CANCEL => self.forget_requests(acts),
            _ => {}
        }
        Ok(())
    }

    /// The vendor's leave: goodbye, a pause, then the close.
    async fn leave(&mut self) {
        if !self.broken {
            self.stop().await;
            tokio::time::sleep(LEAVE_GRACE).await;
        }
        self.close().await;
    }

    /// The websocket close handshake, bounded.
    async fn close(&mut self) {
        let _ = timeout(Duration::from_secs(1), async {
            if self.socket.close(None).await.is_ok() {
                while let Some(Ok(_)) = self.socket.next().await {}
            }
        })
        .await;
        self.broken = true;
    }
}

type WsItem = <ws::Socket as futures_util::Stream>::Item;

struct Live {
    backend: ConsoleBackend,
    link: Link,
    /// Logged out at the end: this BMC ends the console of a web session
    /// that logs out.
    session: Option<WebSession>,
    decoder: Decoder,
    live: bool,
    no_signal: bool,
    bad_frames: u32,
    last_heard: Instant,
    /// Until when the BMC should have sent a picture or the approval.
    waiting_until: Instant,
    modifiers: u8,
    key_held: bool,
    buttons: u8,
    pointer: (u32, u32),
    keyboard_sequence: u32,
    mouse_sequence: u32,
    target: Target,
    /// What the session was opened with; the same takes it up again.
    config: ViewerConfig,
    /// Since when the connection is gone, until a picture arrives again.
    lost_at: Option<Instant>,
    /// The picture was blanked; the next frame must be put back whole.
    blanked: bool,
}

/// How an attempt to take the session up again ended.
enum Resumed {
    Yes,
    /// The user left meanwhile.
    Left,
    No,
}

impl Live {
    fn new(
        backend: ConsoleBackend,
        link: Link,
        session: WebSession,
        target: Target,
        config: ViewerConfig,
    ) -> Self {
        let now = Instant::now();
        Self {
            backend,
            link,
            session: Some(session),
            decoder: Decoder::new(),
            live: false,
            no_signal: false,
            bad_frames: 0,
            last_heard: now,
            waiting_until: now + APPROVAL,
            modifiers: 0,
            key_held: false,
            buttons: 0,
            pointer: (0, 0),
            keyboard_sequence: 0,
            mouse_sequence: 0,
            target,
            config,
            lost_at: None,
            blanked: false,
        }
    }

    /// The connection is gone while the session, as far as the BMC said,
    /// is not: it keeps such a session for a while, with its right to type.
    fn lost(&self) -> bool {
        self.link.broken && self.link.valid && !self.link.stopped && self.link.index.is_some()
    }

    /// Takes the session up again on a new connection, like the vendor's
    /// viewer. A new session instead would only watch: the BMC keeps
    /// read-write for the one that broke.
    async fn resume(&mut self) -> Resumed {
        let (Some(session), Some(index)) = (&self.session, self.link.index) else {
            return Resumed::No;
        };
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
        self.no_signal = false;
        self.modifiers = 0;
        self.key_held = false;
        self.buttons = 0;
        self.link.close().await;
        loop {
            if next >= lost_at + RESUME_WINDOW {
                return Resumed::No;
            }
            let at = next;
            let attempt = async {
                sleep_until(at).await;
                rejoin(&self.target, session, &self.config, index).await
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
                // would keep the console for this session for most of a
                // minute. One short try to take it up, only to end it.
                let goodbye = async {
                    let mut link = rejoin(&self.target, session, &self.config, index).await?;
                    // A goodbye sent before the BMC has taken the session
                    // back is lost on it; its answer says it has.
                    let taken = async {
                        while let Ok(m) = link.next_message().await {
                            if matches!(m.cmd, cmd::KVM_SHARING | cmd::SET_NEXT_MASTER) {
                                break;
                            }
                        }
                    };
                    let _ = timeout(GOODBYE_ANSWER, taken).await;
                    Ok::<_, Error>(link)
                };
                let joined = timeout(GOODBYE_REJOIN, goodbye).await;
                if let Ok(Ok(link)) = joined {
                    self.link = link;
                }
                return Resumed::Left;
            };
            match joined {
                Ok(link) => {
                    self.link = link;
                    self.last_heard = Instant::now();
                    return Resumed::Yes;
                }
                Err(e) => {
                    tracing::debug!("console: taking up the session again: {}", e.detail);
                    next = Instant::now() + RESUME_PAUSE;
                }
            }
        }
    }

    async fn run(mut self, early: Vec<Act>) -> EndReason {
        let mut early = early;
        let reason = loop {
            let ended = self.serve(std::mem::take(&mut early)).await;
            if self.lost() {
                match self.resume().await {
                    Resumed::Yes => continue,
                    Resumed::Left => break EndReason::Left,
                    Resumed::No => {}
                }
            }
            break match ended {
                Ok(reason) => reason,
                Err(e) => EndReason::Failed(e),
            };
        };
        // Let go of the keys while we still may type, then the goodbye. A
        // broken connection cannot carry either.
        let _ = self.release().await;
        self.link.leave().await;
        if let Some(session) = self.session.take() {
            session.logout().await;
        }
        reason
    }

    async fn serve(&mut self, early: Vec<Act>) -> Result<EndReason, Error> {
        self.link.send(ivtp::priming()).await?;
        if self.link.valid {
            self.started().await?;
        }
        // What arrived before this task existed; the acceptance itself was
        // acted on just above.
        let early = early
            .into_iter()
            .filter(|act| !matches!(act, Act::Validated))
            .collect();
        self.act(early).await?;
        let mut pace = tokio::time::interval_at(Instant::now() + PACE_EVERY, PACE_EVERY);
        loop {
            tokio::select! {
                item = self.link.socket.next() => {
                    if !self.link.take(item)? {
                        // A close without a reason given first.
                        return Ok(EndReason::ClosedByBmc);
                    }
                    self.last_heard = Instant::now();
                    while let Some(message) = self.link.parsed()? {
                        let mut acts = Vec::new();
                        let handled = self.link.handle(message, &mut acts).await;
                        self.act(acts).await?;
                        if let Err(reason) = handled {
                            return Ok(reason);
                        }
                    }
                }
                input = self.backend.input.recv() => match input {
                    // A dropped handle is a leave too.
                    None | Some(Input::Leave) => return Ok(EndReason::Left),
                    Some(input) => self.input(input).await?,
                },
                _ = pace.tick() => {
                    if self.last_heard.elapsed() > SILENCE {
                        self.link.broken = true;
                        return Err(Error::new(
                            ErrorKind::Disconnected,
                            "the BMC stopped answering on the console connection",
                        ));
                    }
                    // Frames are decoded as they arrive, so nothing waits.
                    self.link.send(ivtp::message(cmd::FPS_DIFF, 0, &[])).await?;
                }
                _ = sleep_until(self.waiting_until), if !self.live && !self.no_signal => {
                    if !self.link.valid {
                        return Err(Error::new(
                            ErrorKind::Busy,
                            "another session holds the console and did not answer the request",
                        ));
                    }
                    // The session lives (the BMC keeps pinging) but there is
                    // no picture: a host that is off, or a stuck video
                    // service. The two look the same from here.
                    self.no_signal = true;
                    self.backend.emit(Event::Phase(Phase::NoSignal));
                }
            }
        }
    }

    /// The session was accepted: ask for a complete picture. The stream only
    /// carries changes otherwise.
    async fn started(&mut self) -> Result<(), Error> {
        self.waiting_until = Instant::now() + NO_SIGNAL_AFTER;
        self.backend.emit(Event::Phase(Phase::WaitingForVideo));
        self.full_screen().await
    }

    async fn full_screen(&mut self) -> Result<(), Error> {
        self.link
            .send(ivtp::message(cmd::GET_FULL_SCREEN, 0, &[]))
            .await
    }

    async fn act(&mut self, acts: Vec<Act>) -> Result<(), Error> {
        for act in acts {
            match act {
                Act::Event(event) => {
                    if matches!(event, Event::Access(Access::ReadOnly)) {
                        // Whatever was held is no longer ours to release.
                        self.forget_held();
                    }
                    self.backend.emit(event);
                }
                Act::Validated => self.started().await?,
                Act::Resync => self.full_screen().await?,
                Act::Blank => {
                    // What was shown is not what the host shows now.
                    if self.live || !self.no_signal {
                        self.live = false;
                        self.no_signal = true;
                        self.blanked = true;
                        self.backend.framebuffer.blank();
                        self.backend.emit(Event::Phase(Phase::NoSignal));
                    }
                }
                Act::Frame(frame) => self.picture(&frame).await?,
            }
        }
        Ok(())
    }

    /// Frames are decoded in arrival order and none is skipped: each one
    /// only carries what changed since the one before.
    async fn picture(&mut self, frame: &[u8]) -> Result<(), Error> {
        let decoded = match self.decoder.decode(frame) {
            Ok(decoded) => decoded,
            Err(e) => {
                self.bad_frames += 1;
                if self.bad_frames > MAX_BAD_FRAMES {
                    return Err(Error::protocol(format!("console video: {e}")));
                }
                tracing::warn!("console video: {e}");
                return self.full_screen().await;
            }
        };
        self.bad_frames = 0;
        let (width, height) = (self.decoder.width(), self.decoder.height());
        let rgba = self.decoder.rgba();
        if width == 0 || height == 0 || rgba.len() != (width as usize) * (height as usize) * 4 {
            return Ok(());
        }
        let framebuffer = &self.backend.framebuffer;
        let (shown_width, shown_height, _) = framebuffer.status();
        if decoded.resized || self.blanked || (shown_width, shown_height) != (width, height) {
            // After a blank the whole picture is put back, not only what
            // this frame changed.
            let blanked = std::mem::take(&mut self.blanked);
            framebuffer.put_frame(width, height, rgba);
            if blanked {
                // The frames that follow a blank need not be whole ones.
                self.full_screen().await?;
            }
        } else if let Some(dirty) = decoded.dirty {
            framebuffer.update(|screen| {
                let stride = width as usize * 4;
                let x = dirty.x.min(width) as usize * 4;
                let n = dirty.width.min(width - dirty.x.min(width)) as usize * 4;
                let last = (dirty.y + dirty.height).min(height);
                for row in dirty.y.min(height)..last {
                    let at = row as usize * stride + x;
                    screen.rgba[at..at + n].copy_from_slice(&rgba[at..at + n]);
                }
                Some(Rect {
                    x: dirty.x,
                    y: dirty.y,
                    w: dirty.width,
                    h: dirty.height,
                })
            });
        } else {
            return Ok(());
        }
        if !self.live {
            self.live = true;
            self.no_signal = false;
            self.lost_at = None;
            self.backend.emit(Event::Phase(Phase::Live));
        }
        Ok(())
    }

    /// Keyboard and mouse reach the BMC only while this session may type:
    /// the BMC ignores a watcher's input, and sending it would look like
    /// working input here.
    fn may_type(&self) -> bool {
        matches!(self.link.mode, Mode::Full | Mode::Unknown)
    }

    fn forget_held(&mut self) {
        self.modifiers = 0;
        self.key_held = false;
        self.buttons = 0;
    }

    async fn keyboard(&mut self, key: u8) -> Result<(), Error> {
        let packet = ivtp::keyboard(self.keyboard_sequence, self.modifiers, key);
        self.keyboard_sequence = self.keyboard_sequence.wrapping_add(1);
        self.key_held = key != 0;
        self.link.send(packet.to_vec()).await
    }

    async fn mouse(&mut self, wheel: i8) -> Result<(), Error> {
        let size = (self.decoder.width(), self.decoder.height());
        let packet = ivtp::mouse(self.mouse_sequence, self.buttons, self.pointer, size, wheel);
        self.mouse_sequence = self.mouse_sequence.wrapping_add(1);
        self.link.send(packet.to_vec()).await
    }

    async fn input(&mut self, input: Input) -> Result<(), Error> {
        match input {
            Input::Key { usage, down } => {
                if !self.may_type() || usage == 0 {
                    return Ok(());
                }
                if keys::is_modifier(usage) {
                    let bit = keys::modifier_bit(usage);
                    if down {
                        self.modifiers |= bit;
                    } else {
                        self.modifiers &= !bit;
                    }
                    self.keyboard(0).await?;
                } else {
                    self.keyboard(if down { usage } else { 0 }).await?;
                }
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
            } => {
                let (width, height) = (self.decoder.width(), self.decoder.height());
                if !self.may_type() || width == 0 || height == 0 {
                    return Ok(());
                }
                self.pointer = (x.min(width - 1), y.min(height - 1));
                self.buttons = buttons & 0x07;
                self.mouse(wheel).await
            }
            Input::ReleaseAll => self.release().await,
            Input::AnswerShare { request, answer } => self.answer(request, answer).await,
            Input::RequestFullAccess => {
                if self.link.mode != Mode::ReadOnly {
                    return Ok(());
                }
                self.link
                    .send(ivtp::message(cmd::SET_NEXT_MASTER, 0, &[]))
                    .await
            }
            Input::RequestFullFrame => self.full_screen().await,
            Input::Leave => Ok(()),
        }
    }

    /// Lets go of every key and button.
    async fn release(&mut self) -> Result<(), Error> {
        if !self.may_type() {
            self.forget_held();
            return Ok(());
        }
        if self.modifiers != 0 || self.key_held {
            self.modifiers = 0;
            self.keyboard(0).await?;
        }
        if self.buttons != 0 {
            self.buttons = 0;
            self.mouse(0).await?;
        }
        Ok(())
    }

    async fn answer(&mut self, request: u32, choice: ShareAnswer) -> Result<(), Error> {
        let Some(asked) = self.link.requests.remove(&request) else {
            return Ok(());
        };
        let code = match choice {
            ShareAnswer::FullAccess => answer::ALLOWED,
            ShareAnswer::ReadOnly => answer::PARTIAL,
            // Someone who already watches cannot be thrown out by refusing
            // read-write; they keep watching.
            ShareAnswer::Deny if asked.wants_full => answer::PARTIAL,
            ShareAnswer::Deny => answer::DENIED,
        };
        let extra = u16::from_le_bytes([step::REQUEST_TO_MASTER, code]);
        if code == answer::ALLOWED {
            // The keys go with the console.
            self.release().await?;
        }
        self.link
            .send(ivtp::message(cmd::KVM_SHARING, extra, &asked.raw))
            .await?;
        if code == answer::ALLOWED {
            self.link
                .send(ivtp::message(cmd::SET_NEXT_MASTER, extra, &asked.raw))
                .await?;
            let mut acts = Vec::new();
            self.link.set_mode(Mode::ReadOnly, &mut acts);
            self.act(acts).await?;
        }
        Ok(())
    }
}
