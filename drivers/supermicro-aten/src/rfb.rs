//! The console protocol, without I/O: bytes in, replies and notes out.
//! `docs/spec/supermicro-aten.md` §3 and §5.
//!
//! It is RFB with the vendor's own version string, security type, rectangle
//! header and input messages. The server's messages have no length field, so
//! each type's body length must be known; the lengths here are the ones the
//! BMC's own viewer reads.

/// Both sides send this.
pub const VERSION: &[u8; 12] = b"RFB 055.008\n";
/// The vendor's security type.
const SECURITY: u8 = 16;
const CHALLENGE_LEN: usize = 24;
const AUTH_FIELD: usize = 24;
/// Fixed part of ServerInit; the desktop name and `EXTENSION_LEN` more bytes
/// follow.
const SERVER_INIT_LEN: usize = 24;
const EXTENSION_LEN: usize = 12;
/// Rectangle header: x, y, width, height (u16), encoding, mode, payload
/// length (i32), all big-endian.
const RECT_HEADER_LEN: usize = 20;
/// The two encodings the picture decoder takes.
const ENCODINGS: [i32; 2] = [87, 88];
/// Bounds what a broken or hostile peer can make us buffer.
const MAX_PAYLOAD: usize = 32 << 20;
const MAX_NAME: usize = 4096;
const MAX_CURSOR_SIDE: u32 = 512;

/// Sent once after ServerInit; the BMC's viewer does the same. No body.
pub const CURSOR_REQUEST: [u8; 1] = [25];

/// Why the engine gave up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fault {
    /// The stream is not what this driver understands.
    Protocol(String),
    /// The BMC answered the authentication with this non-zero result.
    Refused(u32),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Note {
    /// The handshake is over; picture requests may be sent.
    Ready,
    /// A picture rectangle for the decoder.
    Picture {
        width: u16,
        height: u16,
        payload: Vec<u8>,
    },
    /// The BMC's mark for a host without a picture: a rectangle with no
    /// data and a negative size.
    Lost,
    /// A framebuffer update ended. `pictures` counts its rectangles that
    /// carried picture data; 0 is the BMC's "nothing to show".
    UpdateDone { pictures: usize },
    /// The BMC's text message to the viewer (message type 57).
    Message { code: u32, text: String },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Version,
    Security,
    Challenge,
    Result,
    ServerInit,
    Normal,
}

pub struct Engine {
    stage: Stage,
    buffer: Vec<u8>,
    /// User name and password, until they are sent.
    auth: Option<[u8; AUTH_FIELD * 2]>,
    /// The size ServerInit names. A placeholder, not the console's size, but
    /// what picture requests must carry.
    announced: (u16, u16),
    video_enabled: bool,
}

/// The 48-byte authentication block: user name and password, 24 bytes each,
/// NUL-padded, cut at 24.
pub fn auth_block(username: &str, password: &str) -> [u8; AUTH_FIELD * 2] {
    let mut block = [0u8; AUTH_FIELD * 2];
    for (field, text) in block.chunks_mut(AUTH_FIELD).zip([username, password]) {
        let n = text.len().min(AUTH_FIELD);
        field[..n].copy_from_slice(&text.as_bytes()[..n]);
    }
    block
}

/// A key by USB HID usage. The BMC drops the session on the standard RFB
/// key message; this is the vendor's.
pub fn key_event(usage: u8, down: bool) -> [u8; 18] {
    let mut m = [0u8; 18];
    m[0] = 4;
    m[2] = u8::from(down);
    m[5..9].copy_from_slice(&u32::from(usage).to_be_bytes());
    m
}

/// Absolute pointer position with the buttons held: bit 0 left, bit 1
/// middle, bit 2 right.
pub fn pointer_event(mask: u8, x: u16, y: u16) -> [u8; 18] {
    let mut m = [0u8; 18];
    m[0] = 5;
    m[2] = mask;
    m[3..5].copy_from_slice(&x.to_be_bytes());
    m[5..7].copy_from_slice(&y.to_be_bytes());
    m
}

impl Engine {
    pub fn new(auth: [u8; AUTH_FIELD * 2]) -> Self {
        Self {
            stage: Stage::Version,
            buffer: Vec::new(),
            auth: Some(auth),
            announced: (0, 0),
            video_enabled: true,
        }
    }

    /// The handshake is over.
    pub fn ready(&self) -> bool {
        self.stage == Stage::Normal
    }

    /// ServerInit's "video enabled" flag.
    pub fn video_enabled(&self) -> bool {
        self.video_enabled
    }

    /// A picture request: the whole screen, or only what changed.
    pub fn update_request(&self, incremental: bool) -> [u8; 10] {
        let mut m = [0u8; 10];
        m[0] = 3;
        m[1] = u8::from(incremental);
        m[6..8].copy_from_slice(&self.announced.0.to_be_bytes());
        m[8..10].copy_from_slice(&self.announced.1.to_be_bytes());
        m
    }

    /// Takes bytes from the BMC in whatever pieces they arrive. Replies go
    /// to `out` (one websocket message each), what happened to `notes`.
    /// After an error the engine must not be fed again.
    pub fn feed(
        &mut self,
        bytes: &[u8],
        out: &mut Vec<Vec<u8>>,
        notes: &mut Vec<Note>,
    ) -> Result<(), Fault> {
        let mut buffer = std::mem::take(&mut self.buffer);
        buffer.extend_from_slice(bytes);
        let mut at = 0;
        let result = loop {
            match self.step(&buffer[at..], out, notes) {
                Ok(0) => break Ok(()),
                Ok(used) => at += used,
                Err(e) => break Err(e),
            }
        };
        buffer.drain(..at);
        self.buffer = buffer;
        result
    }

    /// Handles one complete unit at the start of `data` and returns its
    /// length; 0 = more bytes are needed.
    fn step(
        &mut self,
        data: &[u8],
        out: &mut Vec<Vec<u8>>,
        notes: &mut Vec<Note>,
    ) -> Result<usize, Fault> {
        match self.stage {
            Stage::Version => {
                let Some(version) = data.get(..VERSION.len()) else {
                    return Ok(0);
                };
                if version != VERSION {
                    return Err(protocol("not this console protocol's version string"));
                }
                out.push(VERSION.to_vec());
                self.stage = Stage::Security;
                Ok(VERSION.len())
            }
            Stage::Security => {
                let Some(&count) = data.first() else {
                    return Ok(0);
                };
                let Some(types) = data.get(1..1 + usize::from(count)) else {
                    return Ok(0);
                };
                if !types.contains(&SECURITY) {
                    return Err(protocol(
                        "the BMC does not offer the expected security type",
                    ));
                }
                out.push(vec![SECURITY]);
                self.stage = Stage::Challenge;
                Ok(1 + types.len())
            }
            Stage::Challenge => {
                // The challenge is not used: the answer is the plain block.
                if data.len() < CHALLENGE_LEN {
                    return Ok(0);
                }
                let auth = self
                    .auth
                    .take()
                    .ok_or_else(|| protocol("authentication asked twice"))?;
                out.push(auth.to_vec());
                self.stage = Stage::Result;
                Ok(CHALLENGE_LEN)
            }
            Stage::Result => {
                let Some(result) = be32(data, 0) else {
                    return Ok(0);
                };
                if result != 0 {
                    return Err(Fault::Refused(result));
                }
                // ClientInit: shared.
                out.push(vec![1]);
                self.stage = Stage::ServerInit;
                Ok(4)
            }
            Stage::ServerInit => {
                let Some(name_len) = be32(data, 20) else {
                    return Ok(0);
                };
                let name_len = name_len as usize;
                if name_len > MAX_NAME {
                    return Err(protocol("unreasonable desktop name length"));
                }
                // The extension must be consumed here: left in the stream it
                // reads as an empty framebuffer update.
                let total = SERVER_INIT_LEN + name_len + EXTENSION_LEN;
                let Some(init) = data.get(..total) else {
                    return Ok(0);
                };
                self.announced = (
                    u16::from_be_bytes([init[0], init[1]]),
                    u16::from_be_bytes([init[2], init[3]]),
                );
                // Extension: 4 unknown bytes, session id (4), then the
                // flags video, keyboard/mouse, kick user, virtual media.
                self.video_enabled = init[SERVER_INIT_LEN + name_len + 8] != 0;
                out.push(CURSOR_REQUEST.to_vec());
                notes.push(Note::Ready);
                self.stage = Stage::Normal;
                Ok(total)
            }
            Stage::Normal => self.message(data, notes),
        }
    }

    fn message(&mut self, data: &[u8], notes: &mut Vec<Note>) -> Result<usize, Fault> {
        let Some(&kind) = data.first() else {
            return Ok(0);
        };
        let fixed = |len: usize| if data.len() >= len { len } else { 0 };
        match kind {
            0 => update(data, notes),
            // Bell.
            2 => Ok(1),
            // Cursor position, and its shape when the flag says so.
            4 => {
                let (Some(w), Some(h), Some(valid)) =
                    (be32(data, 9), be32(data, 13), be32(data, 17))
                else {
                    return Ok(0);
                };
                if valid != 1 {
                    return Ok(21);
                }
                if w > MAX_CURSOR_SIDE || h > MAX_CURSOR_SIDE {
                    return Err(protocol("unreasonable cursor size"));
                }
                Ok(fixed(21 + 4 + (w * h * 2) as usize))
            }
            22 => Ok(fixed(2)),
            // Mouse mode: three bytes (encryption, mode, status). The BMC's
            // viewer reads exactly three; reading one loses the stream.
            55 => Ok(fixed(4)),
            // Count (4), code as four decimal digits (4), text (256).
            57 => {
                let Some(body) = data.get(1..265) else {
                    return Ok(0);
                };
                let code = body[4..8]
                    .iter()
                    .fold(0u32, |code, digit| code * 10 + u32::from(*digit));
                let text = &body[8..];
                let end = text.iter().position(|b| *b == 0).unwrap_or(text.len());
                notes.push(Note::Message {
                    code,
                    text: String::from_utf8_lossy(&text[..end]).into_owned(),
                });
                Ok(265)
            }
            // Its length is unknown, so the stream cannot be followed
            // beyond it.
            other => Err(protocol(&format!("unknown message type {other}"))),
        }
    }
}

/// One framebuffer update: padding byte, rectangle count, rectangles.
fn update(data: &[u8], notes: &mut Vec<Note>) -> Result<usize, Fault> {
    let Some(count) = data.get(2..4) else {
        return Ok(0);
    };
    let count = u16::from_be_bytes([count[0], count[1]]);
    let mut at = 4;
    let mut found = Vec::new();
    for _ in 0..count {
        let Some(header) = data.get(at..at + RECT_HEADER_LEN) else {
            return Ok(0);
        };
        let width = u16::from_be_bytes([header[4], header[5]]);
        let height = u16::from_be_bytes([header[6], header[7]]);
        let encoding = be32(header, 8).unwrap_or(0) as i32;
        let length = be32(header, 16).unwrap_or(0) as usize;
        if length > MAX_PAYLOAD {
            return Err(protocol("unreasonable rectangle length"));
        }
        at += RECT_HEADER_LEN;
        let Some(payload) = data.get(at..at + length) else {
            return Ok(0);
        };
        at += length;
        // Anything else is skipped: its length is known.
        if length == 0 && width >= 0x8000 && height >= 0x8000 {
            found.push(Note::Lost);
        } else if length > 0 && ENCODINGS.contains(&encoding) {
            found.push(Note::Picture {
                width,
                height,
                payload: payload.to_vec(),
            });
        }
    }
    let pictures = found
        .iter()
        .filter(|n| matches!(n, Note::Picture { .. }))
        .count();
    notes.append(&mut found);
    notes.push(Note::UpdateDone { pictures });
    Ok(at)
}

fn be32(data: &[u8], at: usize) -> Option<u32> {
    let bytes = data.get(at..at + 4)?;
    Some(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn protocol(what: &str) -> Fault {
    Fault::Protocol(what.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server_init(width: u16, height: u16, video: u8) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&width.to_be_bytes());
        m.extend_from_slice(&height.to_be_bytes());
        m.extend_from_slice(&[0; 16]);
        m.extend_from_slice(&4u32.to_be_bytes());
        m.extend_from_slice(b"name");
        m.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 7, video, 1, 1, 1]);
        m
    }

    fn handshake() -> Vec<u8> {
        let mut m = VERSION.to_vec();
        m.extend_from_slice(&[1, 16]);
        m.extend_from_slice(&[0xAA; 24]);
        m.extend_from_slice(&[0, 0, 0, 0]);
        m.extend_from_slice(&server_init(480, 640, 1));
        m
    }

    fn rect(width: u16, height: u16, encoding: i32, payload: &[u8]) -> Vec<u8> {
        let mut m = vec![0, 0, 0, 0];
        m.extend_from_slice(&width.to_be_bytes());
        m.extend_from_slice(&height.to_be_bytes());
        m.extend_from_slice(&encoding.to_be_bytes());
        m.extend_from_slice(&0i32.to_be_bytes());
        m.extend_from_slice(&(payload.len() as i32).to_be_bytes());
        m.extend_from_slice(payload);
        m
    }

    fn ready() -> Engine {
        let mut engine = Engine::new(auth_block("u", "p"));
        engine
            .feed(&handshake(), &mut Vec::new(), &mut Vec::new())
            .unwrap();
        assert!(engine.ready());
        engine
    }

    #[test]
    fn handshake_replies_in_order_whatever_the_chunking() {
        let auth = auth_block("operator", "made-up");
        for chunk in [1, 5, 1000] {
            let mut engine = Engine::new(auth);
            let (mut out, mut notes) = (Vec::new(), Vec::new());
            for piece in handshake().chunks(chunk) {
                engine.feed(piece, &mut out, &mut notes).unwrap();
            }
            assert_eq!(
                out,
                vec![VERSION.to_vec(), vec![16], auth.to_vec(), vec![1], vec![25]],
                "chunks of {chunk}"
            );
            assert_eq!(notes, vec![Note::Ready]);
            assert!(engine.video_enabled());
            // The request carries ServerInit's size.
            assert_eq!(
                engine.update_request(false),
                [3, 0, 0, 0, 0, 0, 0x01, 0xE0, 0x02, 0x80]
            );
            assert_eq!(engine.update_request(true)[1], 1);
        }
    }

    #[test]
    fn auth_block_is_two_padded_fields_cut_at_24() {
        let block = auth_block("admin", "0123456789abcdefghijklmnopqrstuvwxyz");
        assert_eq!(&block[..5], b"admin");
        assert!(block[5..24].iter().all(|b| *b == 0));
        assert_eq!(&block[24..], b"0123456789abcdefghijklmn");
    }

    #[test]
    fn refused_authentication_and_foreign_peers_stop_the_handshake() {
        let mut bytes = VERSION.to_vec();
        bytes.extend_from_slice(&[1, 16]);
        bytes.extend_from_slice(&[0; 24]);
        bytes.extend_from_slice(&[0, 0, 0, 1]);
        let mut engine = Engine::new(auth_block("u", "p"));
        assert_eq!(
            engine.feed(&bytes, &mut Vec::new(), &mut Vec::new()),
            Err(Fault::Refused(1))
        );

        let mut engine = Engine::new(auth_block("u", "p"));
        let fault = engine.feed(b"RFB 003.008\n", &mut Vec::new(), &mut Vec::new());
        assert!(matches!(fault, Err(Fault::Protocol(_))));

        // Only standard security types on offer: nothing is sent.
        let mut bytes = VERSION.to_vec();
        bytes.extend_from_slice(&[2, 1, 2]);
        let mut engine = Engine::new(auth_block("u", "p"));
        let mut out = Vec::new();
        let fault = engine.feed(&bytes, &mut out, &mut Vec::new());
        assert!(matches!(fault, Err(Fault::Protocol(_))));
        assert_eq!(out, vec![VERSION.to_vec()]);
    }

    #[test]
    fn video_disabled_flag_is_read_from_the_extension() {
        let mut bytes = handshake();
        let at = bytes.len() - 4;
        bytes[at] = 0;
        let mut engine = Engine::new(auth_block("u", "p"));
        engine
            .feed(&bytes, &mut Vec::new(), &mut Vec::new())
            .unwrap();
        assert!(engine.ready() && !engine.video_enabled());
    }

    /// Every server message, each followed by a marker update: a wrong body
    /// length would swallow or misread the marker.
    #[test]
    fn every_server_message_is_consumed_to_its_exact_length() {
        let marker = {
            let mut m = vec![0, 0, 0, 1];
            m.extend_from_slice(&rect(8, 8, 87, b"xy"));
            m
        };
        let marker_notes = vec![
            Note::Picture {
                width: 8,
                height: 8,
                payload: b"xy".to_vec(),
            },
            Note::UpdateDone { pictures: 1 },
        ];
        let mut cursor_with_shape = vec![4];
        for value in [1u32, 2, 3, 2, 1] {
            cursor_with_shape.extend_from_slice(&value.to_be_bytes());
        }
        cursor_with_shape.extend_from_slice(&[9; 4 + 3 * 2 * 2]);
        let mut cursor_plain = vec![4];
        cursor_plain.extend_from_slice(&[0; 20]);
        let mut text = vec![57, 0, 0, 0, 1, 0, 0, 1, 2];
        let mut message = b"hello".to_vec();
        message.resize(256, 0);
        text.extend_from_slice(&message);
        let cases: Vec<(&str, Vec<u8>, Vec<Note>)> = vec![
            ("bell", vec![2], vec![]),
            ("cursor", cursor_plain, vec![]),
            ("cursor with shape", cursor_with_shape, vec![]),
            ("type 22", vec![22, 7], vec![]),
            ("mouse mode", vec![55, 0, 1, 2], vec![]),
            (
                "text",
                text,
                vec![Note::Message {
                    code: 12,
                    text: "hello".to_owned(),
                }],
            ),
        ];
        for (name, bytes, expected) in cases {
            for chunk in [1, 7, 4096] {
                let mut engine = ready();
                let mut stream = bytes.clone();
                stream.extend_from_slice(&marker);
                let mut notes = Vec::new();
                for piece in stream.chunks(chunk) {
                    engine.feed(piece, &mut Vec::new(), &mut notes).unwrap();
                }
                let mut want = expected.clone();
                want.extend(marker_notes.clone());
                assert_eq!(notes, want, "{name}, chunks of {chunk}");
            }
        }
    }

    #[test]
    fn updates_tell_pictures_from_nothing_to_show() {
        let mut engine = ready();
        let mut stream = vec![0, 0, 0, 3];
        stream.extend_from_slice(&rect(1024, 768, 87, &[]));
        // Not for the picture decoder: skipped by its length.
        stream.extend_from_slice(&rect(16, 16, 0, &[1, 2, 3]));
        stream.extend_from_slice(&rect(1024, 768, 88, &[5, 6]));
        stream.extend_from_slice(&[0, 0, 0, 1]);
        stream.extend_from_slice(&rect(1024, 768, 87, &[]));
        let mut notes = Vec::new();
        engine.feed(&stream, &mut Vec::new(), &mut notes).unwrap();
        assert_eq!(
            notes,
            vec![
                Note::Picture {
                    width: 1024,
                    height: 768,
                    payload: vec![5, 6]
                },
                Note::UpdateDone { pictures: 1 },
                Note::UpdateDone { pictures: 0 },
            ]
        );
    }

    #[test]
    fn unknown_message_and_absurd_lengths_are_faults() {
        let mut engine = ready();
        let fault = engine.feed(&[99, 1, 2, 3], &mut Vec::new(), &mut Vec::new());
        assert_eq!(
            fault,
            Err(Fault::Protocol("unknown message type 99".to_owned()))
        );

        let mut engine = ready();
        let mut stream = vec![0, 0, 0, 1];
        stream.extend_from_slice(&[0; 16]);
        stream.extend_from_slice(&(-1i32).to_be_bytes());
        let fault = engine.feed(&stream, &mut Vec::new(), &mut Vec::new());
        assert!(matches!(fault, Err(Fault::Protocol(_))));
    }

    #[test]
    fn input_messages_are_the_vendor_layout() {
        assert_eq!(
            key_event(0x04, true),
            [4, 0, 1, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            key_event(0xE0, false),
            [4, 0, 0, 0, 0, 0, 0, 0, 0xE0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            pointer_event(5, 0x0123, 0x02FF),
            [
                5, 0, 5, 0x01, 0x23, 0x02, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
            ]
        );
    }
}
