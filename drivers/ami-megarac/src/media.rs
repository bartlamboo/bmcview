//! Virtual media: this program is the CD drive. The BMC forwards the host's
//! SCSI commands over a websocket and gets the image's sectors back.
//! `docs/spec/ami-megarac.md` §6.

use std::time::Duration;

use bmcview_driver_api::{
    Credentials, Error, ErrorKind, Media, MediaBackend, MediaRequest, MediaState, Target,
};
use bmcview_kit::iso::IsoImage;
use bmcview_kit::scsi::{Quirks, ScsiCd, Status};
use bmcview_kit::ws;
use futures_util::{SinkExt, StreamExt};
use tokio::time::{Instant, timeout, timeout_at};

use crate::session::{self, WebSession};

/// How long the BMC may take to accept the redirection and open the medium.
const ACCEPT: Duration = Duration::from_secs(15);

/// The packet format of the media channel.
pub(crate) mod wire {
    pub const HEADER: usize = 32;
    /// Where the command code (and the host's SCSI command) starts.
    pub const COMMAND: usize = 41;
    pub const COMMAND_LEN: usize = 12;
    const STATUS: usize = 53;
    const SENSE: usize = 54;
    const DATA_LEN: usize = 57;
    /// Where the data of a SCSI answer starts.
    pub const DATA: usize = 61;
    /// Where the first byte after the SCSI part is.
    const EXTRA: usize = 62;
    /// Size of the two opening packets.
    pub const OPENING_LEN: usize = 193;

    pub const ACK: u8 = 0xF1;
    pub const AUTH: u8 = 0xF2;
    pub const KEEP_ALIVE: u8 = 0xF3;
    pub const KILL: u8 = 0xF6;
    pub const DISCONNECT: u8 = 0xF7;
    pub const DEVICE_INFO: u8 = 0xF8;
    /// SCSI START STOP UNIT, which carries the host's eject.
    pub const START_STOP: u8 = 0x1B;
    const EJECTED: u32 = 0x0002_0000;
    /// Device type "browser viewer".
    const VIEWER: u32 = 3;

    pub const ACCEPTED: u8 = 1;

    /// Header fields and checksum. The length field is what the BMC cuts
    /// messages out of the stream with: everything after the header.
    fn seal(packet: &mut [u8]) {
        packet[..8].copy_from_slice(b"IUSB    ");
        packet[8] = 1;
        packet[9] = 0;
        packet[10] = HEADER as u8;
        let payload = (packet.len() - HEADER) as u32;
        packet[12..16].copy_from_slice(&payload.to_le_bytes());
        packet[19] = 0x80;
        packet[11] = 0;
        let sum = packet.iter().fold(0u8, |a, b| a.wrapping_add(*b));
        packet[11] = sum.wrapping_neg();
    }

    fn packet(len: usize, command: u8) -> Vec<u8> {
        let mut p = vec![0u8; len];
        p[17] = 0x05;
        p[18] = 0x01;
        p[COMMAND] = command;
        p
    }

    /// Presents the single-use token.
    pub fn auth(token: &str) -> Vec<u8> {
        let mut p = packet(OPENING_LEN, AUTH);
        let room = OPENING_LEN - EXTRA - 1;
        let token = &token.as_bytes()[..token.len().min(room)];
        p[EXTRA + 1..EXTRA + 1 + token.len()].copy_from_slice(token);
        seal(&mut p);
        p
    }

    /// Registers the medium; without it the BMC creates no drive.
    pub fn device_info(name: &str) -> Vec<u8> {
        let mut p = packet(OPENING_LEN, DEVICE_INFO);
        p[EXTRA..EXTRA + 4].copy_from_slice(&VIEWER.to_le_bytes());
        let room = OPENING_LEN - (EXTRA + 4) - 1;
        let name = &name.as_bytes()[..name.len().min(room)];
        p[EXTRA + 4..EXTRA + 4 + name.len()].copy_from_slice(name);
        seal(&mut p);
        p
    }

    pub fn control(command: u8) -> Vec<u8> {
        let mut p = packet(DATA, command);
        seal(&mut p);
        p
    }

    /// The answer to a forwarded SCSI command: the request's first 61 bytes
    /// with status and sense filled in, then the data.
    pub fn reply(request: &[u8], data: &[u8], good: bool, sense: (u8, u8, u8)) -> Vec<u8> {
        let mut p = vec![0u8; DATA];
        let n = request.len().min(DATA);
        p[..n].copy_from_slice(&request[..n]);
        p.extend_from_slice(data);
        p[DATA_LEN..DATA_LEN + 4].copy_from_slice(&(data.len() as u32).to_le_bytes());
        p[STATUS] = u8::from(!good);
        p[SENSE] = sense.0;
        p[SENSE + 1] = sense.1;
        p[SENSE + 2] = sense.2;
        seal(&mut p);
        p
    }

    /// The status of an acknowledgement.
    pub fn ack_status(message: &[u8]) -> Option<u8> {
        message.get(EXTRA).copied()
    }

    /// The host asked to eject the disc.
    pub fn is_eject(message: &[u8]) -> bool {
        message[COMMAND] == START_STOP
            && message
                .get(43..47)
                .is_some_and(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) == EJECTED)
    }
}

pub async fn mount(
    target: &Target,
    creds: &Credentials,
    request: MediaRequest,
) -> Result<Media, Error> {
    // The image first: a file that cannot be opened needs no login.
    // Before anything is sent: this BMC cannot fetch a URL.
    let path = request.local_image()?;
    let image = IsoImage::open(path)
        .map_err(|e| Error::new(ErrorKind::Local, format!("cannot open the image: {e}")))?;
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "image.iso".to_owned());
    let session = WebSession::login(target, creds).await?;
    match open(target, &session, image, &name).await {
        Ok(drive) => Ok(MediaBackend::spawn(move |backend| {
            drive.run(backend, session)
        })),
        Err(e) => {
            session.logout().await;
            Err(e)
        }
    }
}

/// The attach mode decides whether the drive exists while the host powers
/// on. Seen live: in "auto attach" a host restarted with a mounted image
/// and a CD boot override went on to its network boot; in "attach" the same
/// steps reached the image's boot menu.
pub async fn present_at_power_on(target: &Target, creds: &Credentials) -> Result<(), Error> {
    let session = WebSession::login(target, creds).await?;
    let settings = session.remote_settings().await;
    session.logout().await;
    match settings {
        Ok(s) if s.auto_attach == Some(true) => Err(session::disabled(AUTO_ATTACH)),
        // An unreadable setting is not a known obstacle.
        _ => Ok(()),
    }
}

const AUTO_ATTACH: &str = "the BMC's virtual media attach mode is \"auto attach\": the disc \
     appears in a running system, but the drive is absent while the host powers on, so the \
     host cannot boot from it; set it to \"attach\" in the BMC's media settings (this program \
     does not change BMC settings)";

/// Settings check, token, websocket, the two opening packets, and the wait
/// until the BMC has accepted and opened the medium.
async fn open(
    target: &Target,
    session: &WebSession,
    image: IsoImage,
    name: &str,
) -> Result<Drive, Error> {
    let settings = session.remote_settings().await.unwrap_or_default();
    if settings.single_port == Some(false) {
        return Err(session::disabled(
            "the BMC's \"single port\" setting is off, so its media channel is not on the web \
             port; switch it on in the BMC's own interface (this program does not change BMC \
             settings)",
        ));
    }
    if let Ok(Some(false)) = session.service_enabled("cd-media").await {
        return Err(session::disabled(
            "the CD/DVD media service is switched off on the BMC",
        ));
    }
    if settings.auto_attach == Some(true) {
        tracing::warn!("{AUTO_ATTACH}");
    }
    let config = session.viewer_config().await?;
    let options = ws::Options {
        subprotocol: Some("binary"),
        cookie: Some(session.cookie()),
        ..Default::default()
    };
    let socket = ws::connect(target, "/cd-server", options).await?;
    let mut drive = Drive {
        socket,
        cd: ScsiCd::new(image, Quirks::LENIENT),
        accepted: false,
        served: 0,
        broken: false,
        refused: false,
    };
    match drive.start(&config.token, name).await {
        Ok(()) => Ok(drive),
        Err(e) => {
            let _ = drive.leave().await;
            Err(e)
        }
    }
}

/// How a received message changes the session.
enum Flow {
    Continue,
    /// The host ejected the disc.
    Ejected,
    /// The BMC ended the redirection.
    Ended,
}

struct Drive {
    socket: ws::Socket,
    cd: ScsiCd,
    accepted: bool,
    /// SCSI commands answered.
    served: u64,
    broken: bool,
    /// The BMC turned the session down; there is nothing to disconnect.
    refused: bool,
}

impl Drive {
    async fn send(&mut self, bytes: Vec<u8>) -> Result<(), Error> {
        let sent = self.socket.send(ws::Message::Binary(bytes.into())).await;
        sent.map_err(|e| {
            self.broken = true;
            ws::error("media send", &e)
        })
    }

    async fn start(&mut self, token: &str, name: &str) -> Result<(), Error> {
        // Two messages: the BMC reads them one by one.
        self.send(wire::auth(token)).await?;
        self.send(wire::device_info(name)).await?;
        let deadline = Instant::now() + ACCEPT;
        // An acknowledgement alone is not a mounted disc: the BMC also
        // acknowledges a session whose medium it never registered. It asks
        // for the disc's size once it has.
        while !(self.accepted && self.served > 0) {
            let item = timeout_at(deadline, self.socket.next())
                .await
                .map_err(|_| {
                    let detail = if self.accepted {
                        "the BMC accepted the media session but never opened the medium"
                    } else {
                        "the BMC did not answer on the media channel"
                    };
                    Error::new(ErrorKind::Timeout, detail)
                })?;
            match self.take(item).await? {
                Flow::Continue => {}
                Flow::Ejected | Flow::Ended => {
                    return Err(Error::new(
                        ErrorKind::Disconnected,
                        "the BMC ended the media redirection while it was being set up",
                    ));
                }
            }
        }
        Ok(())
    }

    async fn take(&mut self, item: Option<WsItem>) -> Result<Flow, Error> {
        match item {
            None | Some(Ok(ws::Message::Close(_))) => {
                self.broken = true;
                Err(Error::new(
                    ErrorKind::Disconnected,
                    "the BMC closed the media connection",
                ))
            }
            Some(Err(e)) => {
                self.broken = true;
                Err(ws::error("media", &e))
            }
            Some(Ok(ws::Message::Binary(message))) => self.handle(&message).await,
            Some(Ok(_)) => Ok(Flow::Continue),
        }
    }

    async fn handle(&mut self, message: &[u8]) -> Result<Flow, Error> {
        if message.len() <= wire::COMMAND {
            return Ok(Flow::Continue);
        }
        match message[wire::COMMAND] {
            wire::ACK => {
                match wire::ack_status(message) {
                    Some(wire::ACCEPTED) => self.accepted = true,
                    // A refusal counts while nothing was served; later ones
                    // are about something else than this session's start.
                    Some(status @ 2..=9) if self.served == 0 => {
                        self.refused = true;
                        return Err(refusal(status));
                    }
                    status => tracing::info!("media: acknowledgement with status {status:?}"),
                }
                Ok(Flow::Continue)
            }
            wire::KEEP_ALIVE => {
                self.send(wire::control(wire::KEEP_ALIVE)).await?;
                Ok(Flow::Continue)
            }
            wire::KILL | wire::DISCONNECT => Ok(Flow::Ended),
            _ => {
                let end = (wire::COMMAND + wire::COMMAND_LEN).min(message.len());
                let answer = self.cd.handle(&message[wire::COMMAND..end]);
                let good = answer.status == Status::Good;
                tracing::debug!(
                    "media: command {:02x?} answered {} with {} bytes",
                    &message[wire::COMMAND..end],
                    if good { "good" } else { "check condition" },
                    answer.data.len()
                );
                let sense = if good {
                    (0, 0, 0)
                } else {
                    let s = self.cd.sense();
                    (s.key, s.asc, s.ascq)
                };
                self.send(wire::reply(message, &answer.data, good, sense))
                    .await?;
                self.served += 1;
                if wire::is_eject(message) {
                    Ok(Flow::Ejected)
                } else {
                    Ok(Flow::Continue)
                }
            }
        }
    }

    /// Holds the mount until an eject, then leaves and logs out.
    async fn run(mut self, mut backend: MediaBackend, session: WebSession) -> Result<(), Error> {
        let mut seen = bmcview_kit::scsi::Stats::default();
        self.report(&backend, &mut seen);
        backend.set_state(MediaState::Mounted);
        let result = loop {
            tokio::select! {
                // An eject, or a dropped handle.
                _ = &mut backend.stop => break Ok(()),
                item = self.socket.next() => {
                    let flow = self.take(item).await;
                    self.report(&backend, &mut seen);
                    match flow {
                        Ok(Flow::Continue) => {}
                        Ok(Flow::Ejected) => break Ok(()),
                        Ok(Flow::Ended) => break Err(Error::new(
                            ErrorKind::Disconnected,
                            "the BMC ended the media redirection",
                        )),
                        Err(e) => break Err(e),
                    }
                }
            }
        };
        let left = self.leave().await;
        session.logout().await;
        let stats = self.cd.stats();
        tracing::info!(
            "media: {} SCSI commands answered, {} reads, {} bytes",
            stats.commands,
            stats.reads,
            stats.bytes_read
        );
        // An eject is confirmed only when the goodbye went out.
        result.and(left)
    }

    fn report(&self, backend: &MediaBackend, seen: &mut bmcview_kit::scsi::Stats) {
        let now = self.cd.stats();
        if now.reads == seen.reads + 1 {
            backend.count_read(now.bytes_read - seen.bytes_read);
        } else if now.reads != seen.reads {
            backend.status.send_modify(|s| {
                s.reads = now.reads;
                s.bytes = now.bytes_read;
            });
        }
        *seen = now;
    }

    /// The clean disconnect: without it the BMC keeps its one CD slot
    /// occupied.
    async fn leave(&mut self) -> Result<(), Error> {
        let said = if self.refused {
            Ok(())
        } else if self.broken {
            Err(Error::new(
                ErrorKind::Disconnected,
                "the media connection broke before the disconnect could be sent; the BMC may \
                 still hold the disc",
            ))
        } else {
            self.send(wire::control(wire::DISCONNECT)).await
        };
        let _ = timeout(Duration::from_secs(2), async {
            if self.socket.close(None).await.is_ok() {
                while let Some(Ok(_)) = self.socket.next().await {}
            }
        })
        .await;
        self.broken = true;
        said
    }
}

type WsItem = <ws::Socket as futures_util::Stream>::Item;

fn refusal(status: u8) -> Error {
    match status {
        2 => Error::new(
            ErrorKind::AccessDenied,
            "the BMC refused the media connection",
        ),
        3 => Error::protocol("the BMC rejected the media session token"),
        4 => Error::new(
            ErrorKind::Busy,
            "another session holds the BMC's CD drive (after a session ends it can take up to \
             three minutes to be free)",
        ),
        5 => Error::new(
            ErrorKind::AccessDenied,
            "this user may not use virtual media",
        ),
        7 => session::disabled(
            "virtual media is detached on the BMC; its attach mode has to be \"attach\" or \
             \"auto attach\" (this program does not change BMC settings)",
        ),
        8 => Error::new(
            ErrorKind::SessionLimit,
            "all media sessions of the BMC are in use",
        ),
        9 => Error::new(
            ErrorKind::Busy,
            "the BMC could not connect the medium to the host",
        ),
        other => Error::protocol(format!(
            "the BMC refused the media session (status {other})"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::wire;

    fn sums_to_zero(p: &[u8]) -> bool {
        p.iter().fold(0u8, |a, b| a.wrapping_add(*b)) == 0
    }

    #[test]
    fn opening_packets_declare_what_follows_the_header() {
        for p in [wire::auth("tok"), wire::device_info("a.iso")] {
            assert_eq!(p.len(), 193);
            assert_eq!(&p[..8], b"IUSB    ");
            assert_eq!(u32::from_le_bytes([p[12], p[13], p[14], p[15]]), 161);
            assert_eq!((p[8], p[10], p[17], p[18], p[19]), (1, 32, 5, 1, 0x80));
            assert!(sums_to_zero(&p));
        }
        let auth = wire::auth("tok");
        assert_eq!((auth[41], auth[62]), (0xF2, 0));
        assert_eq!(&auth[63..67], b"tok\0");
        let info = wire::device_info("a.iso");
        assert_eq!(info[41], 0xF8);
        assert_eq!(&info[62..66], &[3, 0, 0, 0]);
        assert_eq!(&info[66..72], b"a.iso\0");
        // Over-long values are cut, with the terminator kept.
        let long = "x".repeat(400);
        assert_eq!(wire::auth(&long).len(), 193);
        let info = wire::device_info(&long);
        assert_eq!((info.len(), info[191], info[192]), (193, b'x', 0));
    }

    #[test]
    fn control_packet_is_61_bytes() {
        let p = wire::control(wire::DISCONNECT);
        assert_eq!((p.len(), p[41], p[12]), (61, 0xF7, 29));
        assert!(sums_to_zero(&p));
    }

    #[test]
    fn reply_echoes_the_request_and_appends_the_data() {
        let mut request = vec![0xAAu8; 70];
        request[41] = 0x28;
        let p = wire::reply(&request, &[1, 2, 3, 4, 5], true, (0, 0, 0));
        assert_eq!(p.len(), 66);
        assert_eq!(&p[61..], &[1, 2, 3, 4, 5]);
        assert_eq!(&p[57..61], &[5, 0, 0, 0]);
        assert_eq!(u32::from_le_bytes([p[12], p[13], p[14], p[15]]), 34);
        assert_eq!((p[53], p[54], p[55], p[56]), (0, 0, 0, 0));
        // Request bytes outside the fields we own are kept.
        assert_eq!((p[20], p[41], p[42], p[60 - 8]), (0xAA, 0x28, 0xAA, 0xAA));
        assert!(sums_to_zero(&p));

        let failed = wire::reply(&request[..50], &[], false, (5, 0x20, 0));
        assert_eq!(failed.len(), 61);
        assert_eq!(
            (failed[53], failed[54], failed[55], failed[56]),
            (1, 5, 0x20, 0)
        );
        assert!(sums_to_zero(&failed));
    }

    #[test]
    fn eject_needs_the_command_and_the_marker() {
        let mut m = vec![0u8; 61];
        m[41] = 0x1B;
        assert!(!wire::is_eject(&m));
        m[43..47].copy_from_slice(&0x0002_0000u32.to_le_bytes());
        assert!(wire::is_eject(&m));
        m[41] = 0x28;
        assert!(!wire::is_eject(&m));
    }
}
