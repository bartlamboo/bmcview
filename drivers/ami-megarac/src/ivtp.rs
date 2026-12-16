//! The console's wire format: message framing, the session handshake, the
//! video packet assembly and the keyboard/mouse packets. Pure byte work, no
//! I/O. `docs/spec/ami-megarac.md` §3–§5.

use crate::video::HEADER_LEN as FRAME_HEADER;

/// Bytes of a message header: command (u16), body length (u32), extra
/// (u16), all little-endian.
pub const HEADER: usize = 8;
/// Larger than any message the BMC sends; a longer announcement means the
/// stream is out of step.
const MAX_BODY: usize = 16 << 20;
/// The vendor viewer's own bound for one compressed frame.
const MAX_FRAME: usize = 8_000_000;

pub mod cmd {
    pub const SEND_HID: u16 = 0x01;
    pub const SET_BANDWIDTH: u16 = 0x02;
    pub const RESUME_REDIRECTION: u16 = 0x06;
    pub const STOP_SESSION_IMMEDIATE: u16 = 0x08;
    pub const PAINT_BLANK_SCREEN: u16 = 0x09;
    pub const GET_FULL_SCREEN: u16 = 0x0B;
    pub const VALIDATE_SESSION: u16 = 0x12;
    pub const VALIDATE_RESPONSE: u16 = 0x13;
    pub const GET_WEB_TOKEN: u16 = 0x15;
    pub const MAX_SESSION_CLOSE: u16 = 0x16;
    pub const CONNECTION_ALLOWED: u16 = 0x17;
    pub const VIDEO_PACKETS: u16 = 0x19;
    pub const SET_MOUSE_MODE: u16 = 0x1C;
    pub const KVM_SHARING: u16 = 0x20;
    pub const POWER_STATUS: u16 = 0x22;
    pub const ACTIVE_CLIENTS: u16 = 0x27;
    pub const GET_USER_MACRO: u16 = 0x28;
    pub const SET_NEXT_MASTER: u16 = 0x32;
    pub const DISPLAY_LOCK_SET: u16 = 0x33;
    pub const MEDIA_LICENSE_STATUS: u16 = 0x35;
    pub const KEEP_ALIVE: u16 = 0x39;
    pub const CONNECTION_COMPLETE: u16 = 0x3A;
    pub const FPS_DIFF: u16 = 0x3C;
}

/// `VALIDATE_RESPONSE` body\[0\]: the session is accepted.
pub const VALID: u8 = 1;
/// `SET_MOUSE_MODE` extra: absolute pointer.
pub const MOUSE_ABSOLUTE: u16 = 2;
/// `SET_BANDWIDTH` body: the top tier (100 Mbit/s in bytes per second).
pub const BANDWIDTH_TOP: u32 = 13_107_200;
/// Bytes of the validate body.
pub const VALIDATE_LEN: usize = 438;
/// Bytes of the body that takes up a session again.
pub const RESUME_LEN: usize = 374;
/// Bytes of one entry in the list of sessions: name, address, index, level.
pub const CLIENT_LEN: usize = 134;
/// Bytes of the peer description in a sharing message: name, address.
pub const PEER_LEN: usize = 64 + 65;

/// Steps of the read-write negotiation (low byte of `extra`).
pub mod step {
    pub const CANCEL: u8 = 0;
    pub const REQUEST_TO_MASTER: u8 = 1;
    pub const WAIT: u8 = 2;
    pub const TIMEOUT_TO_MASTER: u8 = 3;
    pub const RESPONSE: u8 = 4;
    pub const SWITCH_MASTER: u8 = 6;
}

/// Answers of the read-write negotiation (high byte of `extra`).
pub mod answer {
    pub const ALLOWED: u8 = 0;
    pub const DENIED: u8 = 1;
    pub const PARTIAL: u8 = 2;
    pub const TIMEOUT: u8 = 3;
    pub const BLOCKED_PARTIAL: u8 = 6;
    pub const MASTER_RECONNECTING: u8 = 7;
    pub const BLOCKED_DENIED: u8 = 8;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub cmd: u16,
    pub extra: u16,
    pub body: Vec<u8>,
}

/// One message as wire bytes.
pub fn message(cmd: u16, extra: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(HEADER + body.len());
    out.extend_from_slice(&cmd.to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&extra.to_le_bytes());
    out.extend_from_slice(body);
    out
}

/// Cuts messages out of the byte stream. A websocket frame may hold several
/// messages, and a message may span frames.
#[derive(Default)]
pub struct Reader {
    buffer: Vec<u8>,
}

impl Reader {
    pub fn push(&mut self, bytes: &[u8]) {
        self.buffer.extend_from_slice(bytes);
    }

    pub fn next(&mut self) -> Result<Option<Message>, String> {
        let Some((header, rest)) = self.buffer.split_first_chunk::<HEADER>() else {
            return Ok(None);
        };
        let cmd = u16::from_le_bytes([header[0], header[1]]);
        let len = u32::from_le_bytes([header[2], header[3], header[4], header[5]]) as usize;
        let extra = u16::from_le_bytes([header[6], header[7]]);
        if len > MAX_BODY {
            return Err(format!(
                "console message 0x{cmd:02x} announces {len} bytes; the stream is out of step"
            ));
        }
        if rest.len() < len {
            return Ok(None);
        }
        let body = rest[..len].to_vec();
        self.buffer.drain(..HEADER + len);
        Ok(Some(Message { cmd, extra, body }))
    }
}

/// `text` in a fixed field of `width` bytes, zero-filled.
fn field(out: &mut Vec<u8>, text: &str, width: usize) {
    let bytes = text.as_bytes();
    let n = bytes.len().min(width);
    out.extend_from_slice(&bytes[..n]);
    out.resize(out.len() + width - n, 0);
}

/// The three messages that open a session, to be sent as one websocket
/// frame: connection complete, validate, resume. The widths of the validate
/// fields are exact: one byte off shifts the session information and the
/// BMC rejects it.
pub fn hello(token: &str, client_ip: &str, server_ip: &str) -> Vec<u8> {
    let mut body = Vec::with_capacity(VALIDATE_LEN);
    body.push(0);
    field(&mut body, token, 129);
    field(&mut body, client_ip, 65);
    field(&mut body, "domain/username", 129);
    field(&mut body, "00-00-00-00-00-00", 49);
    field(&mut body, server_ip, 65);
    debug_assert_eq!(body.len(), VALIDATE_LEN);
    let mut out = message(cmd::CONNECTION_COMPLETE, 1, &[]);
    out.extend(message(cmd::VALIDATE_SESSION, 1, &body));
    out.extend(message(cmd::RESUME_REDIRECTION, 0, &[]));
    out
}

/// What takes up a session whose connection broke, on a new connection
/// after the BMC's greeting: the token the session was opened with and the
/// index the BMC gave it. One byte off and the BMC does not know the session.
pub fn resume(token: &str, client_ip: &str, index: u8) -> Vec<u8> {
    let mut body = Vec::with_capacity(RESUME_LEN);
    field(&mut body, token, 130);
    field(&mut body, client_ip, 65);
    field(&mut body, "domain/username", 129);
    field(&mut body, "00-00-00-00-00-00", 49);
    body.push(index);
    debug_assert_eq!(body.len(), RESUME_LEN);
    message(cmd::CONNECTION_COMPLETE, 1, &body)
}

/// The answer to the BMC's licence status, one websocket frame. The web
/// session id in it is what makes the BMC pass keyboard and mouse on to the
/// host.
pub fn licence_answer(web_session: &str) -> Vec<u8> {
    let mut id = Vec::with_capacity(35);
    field(&mut id, web_session, 35);
    let mut out = message(cmd::DISPLAY_LOCK_SET, 0, &[2]);
    out.extend(message(cmd::GET_USER_MACRO, 0, &[]));
    out.extend(message(cmd::GET_WEB_TOKEN, 0, &id));
    out
}

/// What is sent once at the start of the stream: absolute pointer and the
/// top bandwidth tier (the BMC paces the video to the declared bandwidth).
pub fn priming() -> Vec<u8> {
    let mut out = message(cmd::SET_MOUSE_MODE, MOUSE_ABSOLUTE, &[]);
    out.extend(message(cmd::SET_BANDWIDTH, 0, &BANDWIDTH_TOP.to_le_bytes()));
    out
}

/// The other party of a sharing message.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Peer {
    pub user: String,
    pub address: String,
}

pub fn peer(body: &[u8]) -> Peer {
    let text = |bytes: &[u8]| {
        let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
        String::from_utf8_lossy(&bytes[..end]).into_owned()
    };
    Peer {
        user: text(&body[..body.len().min(64)]),
        address: text(body.get(64..body.len().min(PEER_LEN)).unwrap_or(&[])),
    }
}

/// Puts the packets of one video frame together.
///
/// Every video message starts with two bytes that are not picture data. A
/// frame's first message then holds the frame header, which says how much
/// compressed data the frame has; further messages continue the data.
#[derive(Default)]
pub struct Assembler {
    /// Header plus the data so far, and the data length the header announces.
    frame: Option<(Vec<u8>, usize)>,
}

impl Assembler {
    /// A complete frame (header + compressed data), when this message
    /// finishes one.
    pub fn feed(&mut self, body: &[u8]) -> Result<Option<Vec<u8>>, String> {
        let data = body.get(2..).unwrap_or(&[]);
        if let Some((frame, _)) = &mut self.frame {
            frame.extend_from_slice(data);
        } else {
            if data.len() < FRAME_HEADER {
                return Err(format!(
                    "video packet of {} bytes cannot hold a frame header",
                    data.len()
                ));
            }
            let size = u32::from_le_bytes([data[69], data[70], data[71], data[72]]) as usize;
            if size > MAX_FRAME {
                return Err(format!("video frame announces {size} bytes of data"));
            }
            self.frame = Some((data.to_vec(), size));
        }
        let complete =
            matches!(&self.frame, Some((frame, size)) if frame.len() - FRAME_HEADER >= *size);
        if !complete {
            return Ok(None);
        }
        let (mut frame, size) = self.frame.take().expect("checked above");
        frame.truncate(FRAME_HEADER + size);
        Ok(Some(frame))
    }

    /// Forget a frame in progress (after an error).
    pub fn reset(&mut self) {
        self.frame = None;
    }
}

const KEYBOARD: (u8, u8, u8) = (0x30, 0x10, 0);
const MOUSE: (u8, u8, u8) = (0x31, 0x20, 1);
/// Bytes of a keyboard packet, message header included.
pub const KEYBOARD_LEN: usize = 49;
/// Bytes of a mouse packet, message header included.
pub const MOUSE_LEN: usize = 47;
const POINTER_MAX: i64 = 0x7FFF;

/// The message header and the 32-byte device header in front of a HID
/// report; `packet` is the whole message.
fn device_header(packet: &mut [u8], (device, protocol, interface): (u8, u8, u8), sequence: u32) {
    let total = packet.len();
    packet[..HEADER].copy_from_slice(&message(cmd::SEND_HID, 0, &[])[..HEADER]);
    packet[2..6].copy_from_slice(&((total - HEADER) as u32).to_le_bytes());
    packet[8..16].copy_from_slice(b"IUSB    ");
    packet[16] = 1;
    packet[17] = 0;
    packet[18] = 32;
    packet[20..24].copy_from_slice(&((total - HEADER - 32) as u32).to_le_bytes());
    packet[24] = 0;
    packet[25] = device;
    packet[26] = protocol;
    packet[27] = 0x80;
    packet[28] = 2;
    packet[29] = interface;
    packet[32..36].copy_from_slice(&sequence.to_le_bytes());
    // The device header sums to zero.
    packet[19] = 0;
    let sum = packet[8..40].iter().fold(0u8, |a, b| a.wrapping_add(*b));
    packet[19] = sum.wrapping_neg();
}

/// One keyboard report: the modifier bits and at most one key (0 = none).
pub fn keyboard(sequence: u32, modifiers: u8, key: u8) -> [u8; KEYBOARD_LEN] {
    let mut packet = [0u8; KEYBOARD_LEN];
    device_header(&mut packet, KEYBOARD, sequence);
    packet[40] = 8;
    packet[41] = modifiers;
    packet[42] = u8::from(key != 0);
    packet[43] = key;
    packet
}

/// One absolute pointer report. `x`, `y` are pixels of a `width` × `height`
/// picture; `buttons` has left 1, right 2, middle 4.
pub fn mouse(
    sequence: u32,
    buttons: u8,
    (x, y): (u32, u32),
    (width, height): (u32, u32),
    wheel: i8,
) -> [u8; MOUSE_LEN] {
    let scale = |at: u32, size: u32| -> i16 {
        if size == 0 {
            return 0;
        }
        // Rounded to nearest.
        let v = (i64::from(at) * POINTER_MAX * 2 + i64::from(size)) / (i64::from(size) * 2);
        v.min(POINTER_MAX) as i16
    };
    let mut packet = [0u8; MOUSE_LEN];
    device_header(&mut packet, MOUSE, sequence);
    packet[40] = 6;
    packet[41] = buttons;
    packet[42..44].copy_from_slice(&scale(x, width).to_le_bytes());
    packet[44..46].copy_from_slice(&scale(y, height).to_le_bytes());
    packet[46] = wheel as u8;
    packet
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reader_cuts_messages_across_and_within_chunks() {
        let mut wire = message(0x39, 0, &[]);
        wire.extend(message(0x19, 7, &[1, 2, 3, 4, 5]));
        wire.extend(message(0x13, 0, &[1]));
        for split in 0..=wire.len() {
            let mut reader = Reader::default();
            let mut got = Vec::new();
            for part in [&wire[..split], &wire[split..]] {
                reader.push(part);
                while let Some(m) = reader.next().unwrap() {
                    got.push((m.cmd, m.extra, m.body));
                }
            }
            assert_eq!(
                got,
                vec![
                    (0x39, 0, vec![]),
                    (0x19, 7, vec![1, 2, 3, 4, 5]),
                    (0x13, 0, vec![1])
                ],
                "split at {split}"
            );
        }
    }

    #[test]
    fn reader_refuses_an_absurd_length() {
        let mut reader = Reader::default();
        reader.push(&[0x19, 0, 0xFF, 0xFF, 0xFF, 0x7F, 0, 0]);
        assert!(reader.next().is_err());
    }

    #[test]
    fn hello_has_the_exact_layout() {
        let wire = hello("TOKEN", "192.0.2.7", "192.0.2.1");
        assert_eq!(wire.len(), 8 + 8 + VALIDATE_LEN + 8);
        assert_eq!(wire[..8], [0x3A, 0, 0, 0, 0, 0, 1, 0]);
        assert_eq!(wire[8..16], [0x12, 0, 0xB6, 0x01, 0, 0, 1, 0]);
        let body = &wire[16..16 + VALIDATE_LEN];
        assert_eq!(body[0], 0);
        assert_eq!(&body[1..6], b"TOKEN");
        assert!(body[6..130].iter().all(|b| *b == 0));
        assert_eq!(&body[130..139], b"192.0.2.7");
        assert_eq!(&body[195..210], b"domain/username");
        assert_eq!(&body[324..341], b"00-00-00-00-00-00");
        assert_eq!(&body[373..382], b"192.0.2.1");
        assert_eq!(wire[16 + VALIDATE_LEN..], [0x06, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn keyboard_packet_matches_the_reference_bytes() {
        // Left Shift held, "a" pressed, third keyboard packet.
        let p = keyboard(2, 0x02, 0x04);
        let expected: [u8; 49] = [
            0x01, 0x00, 41, 0, 0, 0, 0, 0, // message header
            b'I', b'U', b'S', b'B', b' ', b' ', b' ', b' ', 1, 0, 32, 0x5F, 9, 0, 0, 0, 0, 0x30,
            0x10, 0x80, 2, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, // device header
            8, 0x02, 1, 0x04, 0, 0, 0, 0, 0,
        ];
        assert_eq!(p, expected);
        assert_eq!(p[8..40].iter().fold(0u8, |a, b| a.wrapping_add(*b)), 0);
        // A release: no key, no auto-break flag.
        let r = keyboard(3, 0, 0);
        assert_eq!(r[41..44], [0, 0, 0]);
        assert_eq!(r[8..40].iter().fold(0u8, |a, b| a.wrapping_add(*b)), 0);
    }

    #[test]
    fn mouse_packet_scales_to_the_absolute_range() {
        let p = mouse(5, 1, (512, 384), (1024, 768), -1);
        assert_eq!(p.len(), 47);
        assert_eq!(p[..8], [0x01, 0x00, 39, 0, 0, 0, 0, 0]);
        assert_eq!(p[20..24], [7, 0, 0, 0]);
        assert_eq!(
            (p[25], p[26], p[27], p[28], p[29]),
            (0x31, 0x20, 0x80, 2, 1)
        );
        assert_eq!(p[32..36], [5, 0, 0, 0]);
        assert_eq!(p[40], 6);
        assert_eq!(p[41], 1);
        // round(512 * 32767 / 1024) = 16384 (16383.5 rounds up).
        assert_eq!(i16::from_le_bytes([p[42], p[43]]), 16384);
        assert_eq!(i16::from_le_bytes([p[44], p[45]]), 16384);
        assert_eq!(p[46], 0xFF);
        assert_eq!(p[19], 76);
        assert_eq!(p[8..40].iter().fold(0u8, |a, b| a.wrapping_add(*b)), 0);
        let corner = mouse(0, 0, (5000, 767), (1024, 768), 0);
        assert_eq!(i16::from_le_bytes([corner[42], corner[43]]), 0x7FFF);
        assert_eq!(i16::from_le_bytes([corner[44], corner[45]]), 32724);
        let unknown = mouse(0, 0, (10, 10), (0, 0), 0);
        assert_eq!(unknown[42..46], [0, 0, 0, 0]);
    }

    fn video(prefix: [u8; 2], data: &[u8]) -> Vec<u8> {
        let mut body = prefix.to_vec();
        body.extend_from_slice(data);
        body
    }

    fn frame(size: u32, fill: u8) -> Vec<u8> {
        let mut f = vec![0u8; FRAME_HEADER];
        f[69..73].copy_from_slice(&size.to_le_bytes());
        f.extend(std::iter::repeat_n(fill, size as usize));
        f
    }

    #[test]
    fn assembler_skips_two_bytes_on_every_packet() {
        let whole = frame(10, 0xAB);
        let mut a = Assembler::default();
        // In one packet, with trailing bytes that are not part of the frame.
        let mut padded = whole.clone();
        padded.extend_from_slice(&[9, 9, 9]);
        assert_eq!(
            a.feed(&video([7, 7], &padded)).unwrap(),
            Some(whole.clone())
        );
        // Split over three packets, each with its own two bytes.
        assert_eq!(
            a.feed(&video([1, 0], &whole[..FRAME_HEADER + 3])).unwrap(),
            None
        );
        assert_eq!(
            a.feed(&video([2, 0], &whole[FRAME_HEADER + 3..FRAME_HEADER + 6]))
                .unwrap(),
            None
        );
        assert_eq!(
            a.feed(&video([3, 0], &whole[FRAME_HEADER + 6..])).unwrap(),
            Some(whole)
        );
        // A frame without data is complete at once.
        assert_eq!(
            a.feed(&video([0, 0], &frame(0, 0))).unwrap(),
            Some(frame(0, 0))
        );
    }

    #[test]
    fn assembler_refuses_nonsense() {
        let mut a = Assembler::default();
        assert!(a.feed(&[0, 0, 1, 2, 3]).is_err());
        assert!(
            a.feed(&video([0, 0], &frame(0, 0)[..FRAME_HEADER - 1]))
                .is_err()
        );
        let mut huge = frame(0, 0);
        huge[69..73].copy_from_slice(&9_000_000u32.to_le_bytes());
        assert!(a.feed(&video([0, 0], &huge)).is_err());
    }

    #[test]
    fn peer_reads_name_and_address() {
        let mut body = vec![0u8; PEER_LEN];
        body[..5].copy_from_slice(b"admin");
        body[64..73].copy_from_slice(b"192.0.2.9");
        assert_eq!(
            peer(&body),
            Peer {
                user: "admin".into(),
                address: "192.0.2.9".into()
            }
        );
        assert_eq!(peer(&[]), Peer::default());
        assert_eq!(peer(b"x").user, "x");
    }
}
