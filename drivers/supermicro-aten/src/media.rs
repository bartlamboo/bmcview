//! Virtual media: the BMC's own media channel, a USB mass-storage gadget
//! whose bulk transfers travel over a plain TCP connection.
//! `docs/spec/supermicro-aten.md` §6.
//!
//! The BMC sends the host's SCSI commands as USB Bulk-Only command blocks;
//! this side answers each with the data and a status block. Leaving without
//! the unmount message keeps the BMC's single CD slot occupied until the BMC
//! is reset, so every way out of here sends it.

use std::hash::{BuildHasher, Hasher};
use std::time::Duration;

use bmcview_driver_api::{
    Credentials, Error, ErrorKind, Media, MediaBackend, MediaRequest, MediaState, Target,
};
use bmcview_kit::iso::IsoImage;
use bmcview_kit::net;
use bmcview_kit::scsi::{Quirks, ScsiCd, Status};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::session::WebSession;

/// The page that carries the media channel's one-time credentials and port.
const LAUNCH_FILE: &str = "/cgi/url_redirect.cgi?url_name=ikvm&url_type=jwsk";
/// The key of the plug-in message's cipher: a constant of the protocol, the
/// same for every BMC of this family.
const PLUGIN_KEY: &[u8] = b"BX80570E3110Q814A447";
const PLUGIN_HEADER: [u8; 8] = [0x00, 0x80, 0x00, 0x01, 0x2c, 0x00, 0x00, 0x00];
const TAG_ACK: [u8; 4] = [0, 0, 0, 2];
const TAG_ENDPOINTS: [u8; 4] = [0, 0, 0, 7];
const TAG_UNMOUNT: [u8; 4] = [0, 0, 0, 5];
const TAG_DATA: [u8; 4] = [0x22, 0x00, 0x01, 0x00];
const TAG_STATUS: [u8; 4] = [0x22, 0x00, 0x01, 0xff];
const ENDPOINTS: [u8; 8] = [0x06, 0x03, 0x01, 0x10, 0x02, 0x20, 0x03, 0x30];
const ACK_TIMEOUT: Duration = Duration::from_secs(15);
const WRITE_TIMEOUT: Duration = Duration::from_secs(20);
/// Nothing the BMC sends here is large; a command block is 31 bytes.
const MAX_PDU: usize = 1 << 20;

const USER_FIELD: std::ops::Range<usize> = 0x00..0x10;
const PASSWORD_FIELD: std::ops::Range<usize> = 0x10..0x24;
const NONCE_FIELD: std::ops::Range<usize> = 0x24..0x28;

/// The plug-in message's body: the three fields above (filled in per
/// session), then the USB descriptors of the gadget the BMC is to create
/// (device, configuration with one bulk-only mass-storage interface, the
/// strings, device qualifier).
const PLUGIN_BODY: [u8; 218] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x83, 0x03, 0x00, 0x00, 0x12, 0x12, 0x01, 0x00,
    0x02, 0x00, 0x00, 0x00, 0x40, 0xa0, 0x0e, 0x11, 0x11, 0x00, 0x02, 0x00, 0x00, 0x00, 0x01, 0x27,
    0x09, 0x02, 0x27, 0x00, 0x01, 0x01, 0x00, 0x80, 0x64, 0x09, 0x04, 0x00, 0x00, 0x03, 0x08, 0x06,
    0x50, 0x00, 0x07, 0x05, 0x01, 0x02, 0x00, 0x02, 0xff, 0x07, 0x05, 0x82, 0x02, 0x00, 0x02, 0xff,
    0x07, 0x05, 0x83, 0x03, 0x02, 0x00, 0x01, 0x04, 0x04, 0x03, 0x09, 0x04, 0x22, 0x22, 0x03, 0x46,
    0x00, 0x6c, 0x00, 0x61, 0x00, 0x73, 0x00, 0x68, 0x00, 0x20, 0x00, 0x44, 0x00, 0x69, 0x00, 0x73,
    0x00, 0x6b, 0x00, 0x20, 0x00, 0x20, 0x00, 0x20, 0x00, 0x20, 0x00, 0x20, 0x00, 0x20, 0x00, 0x22,
    0x22, 0x03, 0x34, 0x00, 0x45, 0x00, 0x38, 0x00, 0x46, 0x00, 0x30, 0x00, 0x39, 0x00, 0x32, 0x00,
    0x43, 0x00, 0x33, 0x00, 0x46, 0x00, 0x44, 0x00, 0x37, 0x00, 0x46, 0x00, 0x38, 0x00, 0x46, 0x00,
    0x37, 0x00, 0x1a, 0x1a, 0x03, 0x53, 0x00, 0x4e, 0x00, 0x30, 0x00, 0x30, 0x00, 0x30, 0x00, 0x50,
    0x00, 0x51, 0x00, 0x49, 0x00, 0x30, 0x00, 0x30, 0x00, 0x39, 0x00, 0x20, 0x00, 0x01, 0x00, 0x0a,
    0x0a, 0x06, 0x00, 0x02, 0x00, 0x00, 0x00, 0x40, 0x01, 0x00,
];

/// The SCSI behaviour carlo's live-validated mount on this BMC family had
/// (reads capped at 64 sectors, unit attention on the first readiness test,
/// a new-media event on the first poll), except for READ(12): there the
/// command block is the host's own, so its length is big-endian as the
/// standard says.
const QUIRKS: Quirks = Quirks {
    read12_length_little_endian: false,
    ..Quirks::LENIENT
};

/// Mounts the image and returns once the BMC has accepted the device.
pub async fn mount(
    target: &Target,
    creds: &Credentials,
    request: MediaRequest,
) -> Result<Media, Error> {
    // Before anything is sent: this BMC cannot fetch a URL.
    let path = request.local_image()?;
    let image = IsoImage::open(path)
        .map_err(|e| Error::new(ErrorKind::Local, format!("{}: {e}", path.display())))?;
    let cd = ScsiCd::new(image, QUIRKS);
    let session = WebSession::login(target, creds).await?;
    match plug_in(target, &session).await {
        Ok(channel) => Ok(MediaBackend::spawn(move |backend| {
            serve(backend, channel, cd, session)
        })),
        Err(e) => {
            session.logout().await;
            Err(e)
        }
    }
}

/// One-time credentials, connection, plug-in, the BMC's acknowledgement.
async fn plug_in(target: &Target, session: &WebSession) -> Result<Channel, Error> {
    let launch = session.page("media credentials", LAUNCH_FILE).await?;
    let arguments = arguments(&launch);
    // Address, media user, media password, unused, console port, media port.
    let [_, user, password, _, _, port, ..] = arguments.as_slice() else {
        return Err(Error::protocol(
            "the BMC's launch file does not carry the media channel's parameters",
        ));
    };
    let port: u16 = port
        .trim()
        .parse()
        .ok()
        .filter(|p| *p != 0)
        .ok_or_else(|| Error::protocol("the BMC's launch file names no usable media port"))?;
    let mut channel = Channel::new(net::dial(target, port).await?);
    let result = async {
        channel.send_raw(&plugin(user, password, nonce())).await?;
        let (tag, _) = tokio::time::timeout(ACK_TIMEOUT, channel.receive())
            .await
            .map_err(|_| {
                Error::new(
                    ErrorKind::Timeout,
                    "the BMC did not acknowledge the virtual media device",
                )
            })??;
        if tag != TAG_ACK {
            return Err(Error::protocol(format!(
                "the BMC answered the virtual media device with message {tag:02x?}"
            )));
        }
        channel.send(TAG_ENDPOINTS, &ENDPOINTS).await
    }
    .await;
    match result {
        Ok(()) => Ok(channel),
        Err(e) => {
            channel.unmount().await;
            Err(e)
        }
    }
}

/// Answers the host's commands until asked to stop, then unmounts and logs
/// out. Every path through here does both.
async fn serve(
    mut backend: MediaBackend,
    mut channel: Channel,
    mut cd: ScsiCd,
    session: WebSession,
) -> Result<(), Error> {
    backend.set_state(MediaState::Mounted);
    let result = loop {
        let (_, payload) = tokio::select! {
            // An eject, or the handle was dropped.
            _ = &mut backend.stop => break Ok(()),
            pdu = channel.receive() => match pdu {
                Ok(pdu) => pdu,
                Err(e) => break Err(e),
            },
        };
        let Some(command) = Command::parse(&payload) else {
            continue;
        };
        let before = cd.stats();
        let reply = cd.handle(command.cdb);
        let after = cd.stats();
        if let Err(e) = channel.answer(&command, &reply.data, reply.status).await {
            break Err(e);
        }
        if after.reads > before.reads {
            backend.count_read(after.bytes_read - before.bytes_read);
        }
    };
    let unmounted = channel.unmount().await;
    session.logout().await;
    tracing::debug!(commands = cd.stats().commands, "virtual media ended");
    result?;
    if unmounted {
        Ok(())
    } else {
        Err(Error::new(
            ErrorKind::Disconnected,
            "the unmount message could not be sent; the BMC may still hold the device",
        ))
    }
}

/// A Bulk-Only command block as the BMC forwards it.
struct Command<'a> {
    tag: [u8; 4],
    /// How many bytes the host expects.
    length: u32,
    data_in: bool,
    cdb: &'a [u8],
}

impl<'a> Command<'a> {
    /// `None` for anything that is not a command block.
    fn parse(payload: &'a [u8]) -> Option<Self> {
        if payload.len() < 15 || &payload[..4] != b"USBC" {
            return None;
        }
        let cdb_length = usize::from(payload[14]);
        Some(Self {
            tag: [payload[4], payload[5], payload[6], payload[7]],
            length: u32::from_le_bytes([payload[8], payload[9], payload[10], payload[11]]),
            data_in: payload[12] & 0x80 != 0,
            cdb: payload.get(15..15 + cdb_length).unwrap_or(&payload[15..]),
        })
    }
}

/// The framed connection: tag (4), length (4, little-endian), payload.
struct Channel {
    stream: TcpStream,
    buffer: Vec<u8>,
}

impl Channel {
    fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            buffer: Vec::new(),
        }
    }

    async fn send_raw(&mut self, bytes: &[u8]) -> Result<(), Error> {
        match tokio::time::timeout(WRITE_TIMEOUT, self.stream.write_all(bytes)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(net::io_error("virtual media", &e)),
            Err(_) => Err(Error::new(
                ErrorKind::Timeout,
                "the BMC stopped taking virtual media data",
            )),
        }
    }

    async fn send(&mut self, tag: [u8; 4], payload: &[u8]) -> Result<(), Error> {
        let mut pdu = Vec::with_capacity(8 + payload.len());
        pdu.extend_from_slice(&tag);
        pdu.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        pdu.extend_from_slice(payload);
        self.send_raw(&pdu).await
    }

    /// The next message. Safe to drop half-way: what was read stays in the
    /// buffer.
    async fn receive(&mut self) -> Result<([u8; 4], Vec<u8>), Error> {
        loop {
            if let Some(header) = self.buffer.first_chunk::<8>() {
                let tag = [header[0], header[1], header[2], header[3]];
                let length =
                    u32::from_le_bytes([header[4], header[5], header[6], header[7]]) as usize;
                if length > MAX_PDU {
                    return Err(Error::protocol(
                        "virtual media: unreasonable message length",
                    ));
                }
                if self.buffer.len() >= 8 + length {
                    let payload = self.buffer[8..8 + length].to_vec();
                    self.buffer.drain(..8 + length);
                    return Ok((tag, payload));
                }
            }
            match self.stream.read_buf(&mut self.buffer).await {
                Ok(0) => {
                    return Err(Error::new(
                        ErrorKind::Disconnected,
                        "the BMC closed the virtual media connection",
                    ));
                }
                Ok(_) => {}
                Err(e) => return Err(net::io_error("virtual media", &e)),
            }
        }
    }

    /// Data (when the command reads and there is any), then the status
    /// block with what is missing from the expected length.
    async fn answer(
        &mut self,
        command: &Command<'_>,
        data: &[u8],
        status: Status,
    ) -> Result<(), Error> {
        let mut residue = 0;
        if command.data_in {
            let wanted = usize::try_from(command.length).unwrap_or(usize::MAX);
            let data = &data[..data.len().min(wanted)];
            if !data.is_empty() {
                self.send(TAG_DATA, data).await?;
            }
            residue = command.length - data.len() as u32;
        }
        let mut block = [0u8; 13];
        block[..4].copy_from_slice(b"USBS");
        block[4..8].copy_from_slice(&command.tag);
        block[8..12].copy_from_slice(&residue.to_le_bytes());
        block[12] = u8::from(status != Status::Good);
        self.send(TAG_STATUS, &block).await
    }

    /// The clean detach, then the close. `false` = the message did not go
    /// out.
    async fn unmount(mut self) -> bool {
        let sent = tokio::time::timeout(Duration::from_secs(5), async {
            self.send(TAG_UNMOUNT, &[]).await?;
            self.stream
                .shutdown()
                .await
                .map_err(|e| net::io_error("virtual media", &e))
        })
        .await;
        matches!(sent, Ok(Ok(())))
    }
}

/// Every `<argument>` of the launch file, in order.
fn arguments(launch: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut rest = launch;
    while let Some(start) = rest.find("<argument>") {
        rest = &rest[start + "<argument>".len()..];
        let Some(end) = rest.find('<') else {
            break;
        };
        found.push(&rest[..end]);
        rest = &rest[end..];
    }
    found
}

/// The plug-in message: clear header, enciphered body.
fn plugin(user: &str, password: &str, nonce: [u8; 4]) -> Vec<u8> {
    let mut body = PLUGIN_BODY;
    for (field, text) in [(USER_FIELD, user), (PASSWORD_FIELD, password)] {
        let n = text.len().min(field.len());
        body[field][..n].copy_from_slice(&text.as_bytes()[..n]);
    }
    body[NONCE_FIELD].copy_from_slice(&nonce);
    rc4(PLUGIN_KEY, &mut body);
    let mut message = PLUGIN_HEADER.to_vec();
    message.extend_from_slice(&body);
    message
}

/// Any four bytes that differ per session; the BMC only needs them to.
fn nonce() -> [u8; 4] {
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos()),
    );
    (hasher.finish() as u32).to_le_bytes()
}

fn rc4(key: &[u8], data: &mut [u8]) {
    let mut s: [u8; 256] = std::array::from_fn(|i| i as u8);
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, usize::from(j));
    }
    let (mut i, mut j) = (0u8, 0u8);
    for byte in data {
        i = i.wrapping_add(1);
        j = j.wrapping_add(s[usize::from(i)]);
        s.swap(usize::from(i), usize::from(j));
        *byte ^= s[usize::from(s[usize::from(i)].wrapping_add(s[usize::from(j)]))];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rc4_matches_the_published_test_vectors() {
        let mut data = *b"Plaintext";
        rc4(b"Key", &mut data);
        assert_eq!(data, [0xBB, 0xF3, 0x16, 0xE8, 0xD9, 0x40, 0xAF, 0x0A, 0xD3]);
        let mut data = *b"Attack at dawn";
        rc4(b"Secret", &mut data);
        assert_eq!(
            data,
            [
                0x45, 0xA0, 0x1F, 0x64, 0x5F, 0xC3, 0x5B, 0x38, 0x35, 0x52, 0x54, 0x4B, 0x9B, 0xF5
            ]
        );
    }

    #[test]
    fn plugin_carries_the_credentials_and_descriptors_enciphered() {
        let message = plugin("media-user-longer-than-16", "media-pass", [1, 2, 3, 4]);
        assert_eq!(message.len(), 8 + 218);
        assert_eq!(message[..8], PLUGIN_HEADER);
        let mut body = message[8..].to_vec();
        rc4(PLUGIN_KEY, &mut body);
        assert_eq!(&body[..0x10], b"media-user-longe");
        assert_eq!(&body[0x10..0x1a], b"media-pass");
        assert!(body[0x1a..0x24].iter().all(|b| *b == 0));
        assert_eq!(body[0x24..0x28], [1, 2, 3, 4]);
        assert_eq!(body[0x28..], PLUGIN_BODY[0x28..]);
        // The device descriptor: length prefix, bLength 18, type 1.
        assert_eq!(body[0x2c..0x2f], [0x12, 0x12, 0x01]);
    }

    #[test]
    fn arguments_come_out_in_order() {
        let launch = "<jnlp><application-desc>\n<argument>10.0.0.1</argument>\n\
                      <argument>u</argument><argument></argument> <argument>623</argument>";
        assert_eq!(arguments(launch), ["10.0.0.1", "u", "", "623"]);
        assert!(arguments("<html>login</html>").is_empty());
    }

    #[test]
    fn command_blocks_are_told_from_other_messages() {
        let mut block = b"USBC".to_vec();
        block.extend_from_slice(&[9, 8, 7, 6]);
        block.extend_from_slice(&4096u32.to_le_bytes());
        block.extend_from_slice(&[0x80, 0, 10]);
        block.extend_from_slice(&[0x28, 0, 0, 0, 0, 16, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]);
        let command = Command::parse(&block).unwrap();
        assert_eq!(command.tag, [9, 8, 7, 6]);
        assert_eq!(command.length, 4096);
        assert!(command.data_in);
        assert_eq!(command.cdb, [0x28, 0, 0, 0, 0, 16, 0, 0, 2, 0]);
        assert!(Command::parse(b"USBS0123456789abcdef").is_none());
        assert!(Command::parse(b"USBC0123").is_none());
    }
}
