//! The console session: two websockets (control and video), the handshake,
//! then one task that owns both until it has said goodbye.
//!
//! The whole sequence is carlo's client for iDRAC8 2.86.06
//! (`server/app/core/bmc_kvm/dell_capture.py:105-303`). bmcview never ran it
//! against an iDRAC8.

use std::collections::VecDeque;
use std::time::Duration;

use bmcview_driver_api::{
    Access, Console, ConsoleBackend, Credentials, EndReason, Error, ErrorKind, Event, Input, Phase,
    Rect, Target,
};
use bmcview_kit::ws;
use futures_util::{SinkExt, StreamExt};
use tokio::time::{Instant, sleep_until, timeout_at};

use crate::session::{ConsoleKeys, WebSession};
use crate::video::{DecodeError, Decoder, Frame};
use crate::wire::{self, Packets, apcp_kind, avsp_kind};

const SUBPROTOCOL: &str = "lws-dvc-protocol";
/// Each answer of the handshake.
const STEP: Duration = Duration::from_secs(8);
const FIRST_PICTURE: Duration = Duration::from_secs(20);
/// The BMC answers no websocket pings; this is the session's keep-alive.
const HEARTBEAT_EVERY: Duration = Duration::from_secs(5);
/// The BMC stops sending video unless packets are acknowledged. As the
/// vendor's viewer: after this many packets, or after this long.
const ACK_AFTER_PACKETS: u32 = 10;
const ACK_AFTER: Duration = Duration::from_secs(15);
/// At most one self-initiated request for a full picture per this.
const REFRESH_GAP: Duration = Duration::from_secs(1);
/// Login answers that mean "someone else has the console".
const BUSY_STATUS: [u8; 6] = [4, 5, 7, 8, 12, 13];

pub async fn open(target: &Target, creds: &Credentials) -> Result<Console, Error> {
    let session = WebSession::login(target, creds).await?;
    let link = match session.console_keys().await {
        Ok(keys) => establish(target, keys).await,
        Err(e) => Err(e),
    };
    match link {
        Ok(link) => Ok(ConsoleBackend::spawn(move |backend| {
            Live::new(backend, link, session).run()
        })),
        Err(e) => {
            session.logout().await;
            Err(e)
        }
    }
}

type WsItem = <ws::Socket as futures_util::Stream>::Item;

/// One of the two sockets, read packet by packet.
struct Channel {
    socket: ws::Socket,
    parser: Packets,
    ready: VecDeque<Vec<u8>>,
    name: &'static str,
}

impl Channel {
    async fn open(target: &Target, port: u16, name: &'static str) -> Result<Self, Error> {
        let options = ws::Options {
            port: Some(port),
            subprotocol: Some(SUBPROTOCOL),
            ..Default::default()
        };
        Ok(Self {
            socket: ws::connect(target, "/", options).await?,
            parser: Packets::default(),
            ready: VecDeque::new(),
            name,
        })
    }

    /// The next packet. Safe to drop while waiting.
    async fn next(&mut self) -> Result<Vec<u8>, Error> {
        loop {
            if let Some(packet) = self.ready.pop_front() {
                return Ok(packet);
            }
            let message: Option<WsItem> = self.socket.next().await;
            let bytes = match message {
                None | Some(Ok(ws::Message::Close(_))) => {
                    return Err(Error::new(
                        ErrorKind::Disconnected,
                        format!("the BMC closed the console's {} connection", self.name),
                    ));
                }
                Some(Err(e)) => return Err(ws::error(self.name, &e)),
                Some(Ok(ws::Message::Binary(b))) => b,
                Some(Ok(ws::Message::Text(_))) => {
                    return Err(Error::protocol(format!(
                        "unexpected text on the console's {} connection",
                        self.name
                    )));
                }
                Some(Ok(_)) => continue,
            };
            let packets = self
                .parser
                .feed(&bytes)
                .map_err(|e| Error::protocol(format!("{}: {e}", self.name)))?;
            self.ready.extend(packets);
        }
    }

    async fn next_by(&mut self, deadline: Instant, what: &str) -> Result<Vec<u8>, Error> {
        timeout_at(deadline, self.next())
            .await
            .map_err(|_| Error::new(ErrorKind::Timeout, format!("{what} timed out")))?
    }

    async fn send(&mut self, packet: Vec<u8>) -> Result<(), Error> {
        self.socket
            .send(ws::Message::Binary(packet.into()))
            .await
            .map_err(|e| ws::error(self.name, &e))
    }

    async fn close(mut self) {
        let _ = tokio::time::timeout(Duration::from_secs(1), self.socket.close(None)).await;
    }
}

/// The session on the wire.
struct Link {
    control: Channel,
    video: Option<Channel>,
    /// What the session close must name; the BMC sends it after the start.
    session_id: Option<u32>,
}

impl Link {
    fn note_control(&mut self, packet: &[u8]) {
        if wire::apcp_kind_of(packet) == Some(apcp_kind::SESSION_STARTED) && packet.len() >= 16 {
            self.session_id = Some(u32::from_be_bytes([
                packet[12], packet[13], packet[14], packet[15],
            ]));
        }
    }

    /// The session close when the BMC told us its number, then both sockets.
    async fn leave(mut self, control_alive: bool) {
        if control_alive && let Some(id) = self.session_id.filter(|id| *id != 0) {
            let _ = self.control.send(wire::session_close(id)).await;
        }
        if let Some(video) = self.video.take() {
            video.close().await;
        }
        self.control.close().await;
    }
}

async fn establish(target: &Target, keys: ConsoleKeys) -> Result<Link, Error> {
    let control = Channel::open(target, keys.port, "control").await?;
    let mut link = Link {
        control,
        video: None,
        session_id: None,
    };
    match handshake(target, &keys, &mut link).await {
        Ok(()) => Ok(link),
        Err(e) => {
            let alive = e.kind != ErrorKind::Disconnected;
            link.leave(alive).await;
            Err(e)
        }
    }
}

async fn handshake(target: &Target, keys: &ConsoleKeys, link: &mut Link) -> Result<(), Error> {
    link.control.send(wire::setup(false)).await?;
    let reply = link
        .control
        .next_by(Instant::now() + STEP, "console setup")
        .await?;
    if wire::magic(&reply) != wire::APCP || reply.len() < 20 {
        return Err(Error::protocol("console setup: unexpected answer"));
    }
    let version = (reply[12], reply[13]);
    let nonce = u32::from_be_bytes(
        uuid::Uuid::new_v4().as_bytes()[..4]
            .try_into()
            .expect("four bytes"),
    );
    let login = wire::login(&keys.user, &keys.password, nonce, version)
        .map_err(|_| Error::protocol("console credentials too long for the login"))?;
    link.control.send(login).await?;

    let deadline = Instant::now() + STEP;
    let bmc_nonce = loop {
        let packet = link.control.next_by(deadline, "console login").await?;
        link.note_control(&packet);
        if !wire::avsp_kind_of(&packet).is_some_and(|k| avsp_kind::LOGIN_REPLY.contains(&k)) {
            continue;
        }
        if packet.len() < 16 {
            return Err(Error::protocol("console login: answer cut short"));
        }
        match packet[8] {
            0 => {}
            status if BUSY_STATUS.contains(&status) => {
                return Err(Error::new(
                    ErrorKind::Busy,
                    format!("another session holds the console (status {status})"),
                ));
            }
            status => {
                return Err(Error::protocol(format!(
                    "the console refused the session (status {status})"
                )));
            }
        }
        break u32::from_be_bytes([packet[12], packet[13], packet[14], packet[15]]);
    };
    link.control
        .send(wire::apcp(apcp_kind::SESSION_START, 0, &[0; 4]))
        .await?;
    link.control.send(wire::avsp_short(0x208, &[1])).await?;

    let mut video = Channel::open(target, keys.port, "video").await?;
    let attached = async {
        video.send(wire::setup(true)).await?;
        let reply = video.next_by(Instant::now() + STEP, "video setup").await?;
        if wire::magic(&reply) != wire::APCP {
            return Err(Error::protocol("video setup: unexpected answer"));
        }
        video.send(wire::video_attach(nonce, bmc_nonce)).await
    }
    .await;
    // Kept either way, so that a failure closes it too.
    link.video = Some(video);
    attached?;

    for packet in [
        wire::avsp_short(0x30e, &[1, 1]),
        wire::avsp_short(0x304, &[]),
        wire::avsp_short(avsp_kind::REFRESH, &[]),
        wire::avsp_short(0x202, &[]),
        wire::avsp_short(0x403, &[1]),
    ] {
        link.control.send(packet).await?;
    }
    Ok(())
}

enum Step {
    Continue,
    End(EndReason),
}

struct Live {
    backend: ConsoleBackend,
    link: Link,
    session: WebSession,
    decoder: Decoder,
    live: bool,
    /// Video packets read and not yet acknowledged.
    outstanding: u32,
    last_ack: Instant,
    last_refresh: Option<Instant>,
    /// Usages held down, in press order.
    held: Vec<u8>,
    /// Where the pointer was last sent, with the picture size then.
    pointer: Option<(u32, u32, u32, u32)>,
}

impl Live {
    fn new(backend: ConsoleBackend, link: Link, session: WebSession) -> Self {
        Self {
            backend,
            link,
            session,
            decoder: Decoder::new(),
            live: false,
            outstanding: 0,
            last_ack: Instant::now(),
            last_refresh: None,
            held: Vec::new(),
            pointer: None,
        }
    }

    async fn run(mut self) -> EndReason {
        // The protocol as known has no read-only mode: a console that opens
        // is ours; a held one refuses the login.
        self.backend.emit(Event::Access(Access::Full));
        self.backend.emit(Event::Phase(Phase::WaitingForVideo));
        // A broken connection cannot carry a goodbye.
        let (reason, alive) = match self.serve().await {
            Ok(reason) => (reason, true),
            Err(e) if e.kind == ErrorKind::Disconnected => (EndReason::ClosedByBmc, false),
            Err(e) => (EndReason::Failed(e), true),
        };
        if alive {
            let _ = self.release().await;
        }
        self.link.leave(alive).await;
        self.session.logout().await;
        reason
    }

    async fn serve(&mut self) -> Result<EndReason, Error> {
        let start = Instant::now();
        let mut heartbeat = tokio::time::interval_at(start + HEARTBEAT_EVERY, HEARTBEAT_EVERY);
        let first_picture = start + FIRST_PICTURE;
        loop {
            let ack_due = self.last_ack + ACK_AFTER;
            let wake = {
                let Link { control, video, .. } = &mut self.link;
                let video = video.as_mut().expect("an established link has video");
                tokio::select! {
                    packet = control.next() => Wake::Packet(packet?),
                    packet = video.next() => Wake::Packet(packet?),
                    input = self.backend.input.recv() => Wake::Input(input),
                    _ = heartbeat.tick() => Wake::Heartbeat,
                    () = sleep_until(ack_due), if self.outstanding > 0 => Wake::AckDue,
                    () = sleep_until(first_picture), if !self.live => Wake::NoPicture,
                }
            };
            let step = match wake {
                Wake::Packet(packet) => self.on_packet(&packet).await?,
                Wake::Input(input) => self.on_input(input).await?,
                Wake::Heartbeat => {
                    self.link.control.send(wire::heartbeat()).await?;
                    Step::Continue
                }
                Wake::AckDue => {
                    self.ack().await?;
                    Step::Continue
                }
                Wake::NoPicture => {
                    return Err(Error::new(
                        ErrorKind::Timeout,
                        "the console sent no picture",
                    ));
                }
            };
            if let Step::End(reason) = step {
                return Ok(reason);
            }
        }
    }

    /// A packet from either socket; the BMC is not held to which one.
    async fn on_packet(&mut self, packet: &[u8]) -> Result<Step, Error> {
        self.link.note_control(packet);
        if wire::is_video(packet) {
            // Every video packet read is acknowledged, decodable or not.
            self.outstanding += 1;
            self.decode(packet).await?;
            if self.outstanding >= ACK_AFTER_PACKETS {
                self.ack().await?;
            }
        } else {
            match wire::avsp_kind_of(packet) {
                Some(avsp_kind::DISCONNECTED) => return Ok(Step::End(EndReason::ClosedByBmc)),
                // The colour depth of the pictures that follow.
                Some(avsp_kind::COLOUR_DEPTH) => self.decode(packet).await?,
                _ => {}
            }
        }
        Ok(Step::Continue)
    }

    async fn decode(&mut self, packet: &[u8]) -> Result<(), Error> {
        match self.decoder.feed(packet) {
            Ok(Some(frame)) => self.show(frame),
            Ok(None) => {}
            // The picture was dropped: only a complete one brings it back.
            Err(DecodeError::InvalidResolution { .. } | DecodeError::TooExpensive) => {
                let now = Instant::now();
                if self
                    .last_refresh
                    .is_none_or(|at| now.duration_since(at) >= REFRESH_GAP)
                {
                    self.last_refresh = Some(now);
                    self.refresh().await?;
                }
            }
            Err(e) => tracing::debug!("console video packet not decoded: {e:?}"),
        }
        Ok(())
    }

    fn show(&mut self, frame: Frame) {
        let (width, height) = (frame.width, frame.height);
        if width == 0 || height == 0 {
            return;
        }
        let rgba = self.decoder.rgba();
        let (shown_w, shown_h, _) = self.backend.framebuffer.status();
        if frame.resized || (shown_w, shown_h) != (width, height) {
            let mut all = rgba.to_vec();
            opaque(&mut all);
            self.backend.framebuffer.put_frame(width, height, &all);
        } else if let Some(Rect { x, y, w, h }) = frame.dirty {
            let stride = width as usize * 4;
            let mut part = Vec::with_capacity(w as usize * h as usize * 4);
            for row in y as usize..(y + h) as usize {
                let from = row * stride + x as usize * 4;
                part.extend_from_slice(&rgba[from..from + w as usize * 4]);
            }
            opaque(&mut part);
            self.backend.framebuffer.blit(Rect { x, y, w, h }, &part);
        }
        if frame.dirty.is_some() && !self.live {
            self.live = true;
            self.backend.emit(Event::Phase(Phase::Live));
        }
    }

    async fn ack(&mut self) -> Result<(), Error> {
        let video = self
            .link
            .video
            .as_mut()
            .expect("an established link has video");
        while self.outstanding > 0 {
            let count = self.outstanding.min(255);
            video.send(wire::video_ack(count as u8)).await?;
            self.outstanding -= count;
        }
        self.last_ack = Instant::now();
        Ok(())
    }

    /// Asks for a complete picture.
    async fn refresh(&mut self) -> Result<(), Error> {
        self.ack().await?;
        self.link
            .control
            .send(wire::avsp_short(avsp_kind::REFRESH, &[]))
            .await
    }

    async fn on_input(&mut self, input: Option<Input>) -> Result<Step, Error> {
        match input {
            None | Some(Input::Leave) => return Ok(Step::End(EndReason::Left)),
            Some(Input::Key { usage, down }) => {
                if wire::key_supported(usage) {
                    self.held.retain(|held| *held != usage);
                    if down {
                        self.held.push(usage);
                    }
                    self.link.control.send(wire::key(usage, down)).await?;
                    if down {
                        self.backend.emit(Event::KeySent { usage });
                    }
                }
            }
            Some(Input::Pointer {
                x,
                y,
                buttons,
                wheel,
            }) => {
                // The BMC scales by the picture size; without one there is
                // nowhere to point.
                let (w, h) = (self.decoder.width(), self.decoder.height());
                if w != 0 && h != 0 {
                    self.pointer = Some((x, y, w, h));
                    self.link
                        .control
                        .send(wire::pointer(buttons, x, y, w, h, i16::from(wheel)))
                        .await?;
                }
            }
            Some(Input::ReleaseAll) => self.release().await?,
            Some(Input::RequestFullFrame) => self.refresh().await?,
            // The protocol as known has no sharing.
            Some(Input::AnswerShare { .. } | Input::RequestFullAccess) => {}
        }
        Ok(Step::Continue)
    }

    /// Every held key up, every button up.
    async fn release(&mut self) -> Result<(), Error> {
        for usage in std::mem::take(&mut self.held) {
            self.link.control.send(wire::key(usage, false)).await?;
        }
        if let Some((x, y, w, h)) = self.pointer {
            self.link
                .control
                .send(wire::pointer(0, x, y, w, h, 0))
                .await?;
        }
        Ok(())
    }
}

enum Wake {
    Packet(Vec<u8>),
    Input(Option<Input>),
    Heartbeat,
    AckDue,
    NoPicture,
}

/// The decoder leaves never-drawn pixels transparent; the screen has none.
fn opaque(rgba: &mut [u8]) {
    for pixel in rgba.as_chunks_mut::<4>().0 {
        pixel[3] = 255;
    }
}

#[cfg(test)]
mod tests {
    use super::opaque;

    #[test]
    fn never_drawn_pixels_become_opaque() {
        let mut rgba = [0, 0, 0, 0, 10, 20, 30, 0, 1, 2, 3, 255];
        opaque(&mut rgba);
        assert_eq!(rgba, [0, 0, 0, 255, 10, 20, 30, 255, 1, 2, 3, 255]);
    }
}
