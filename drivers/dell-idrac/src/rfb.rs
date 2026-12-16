//! The console protocol, without any I/O: bytes in, picture + replies +
//! notes out. `docs/spec/dell-idrac.md` §3–§5.
//!
//! The stream is RFB 3.8 with one twist: a message that starts with `0xF7`
//! (at a position where a message type is expected) has no length and runs
//! to the end of the websocket message it arrived in. So the engine has to
//! be fed whole websocket messages and remembers where each one ended.

use std::collections::VecDeque;

use bmcview_driver_api::{Access, Framebuffer, Rect};

/// Largest framebuffer edge accepted. A bigger one is a protocol error, not
/// an allocation.
pub const MAX_EDGE: u32 = 4096;
/// Largest text the server may make us skip (cut text, failure reasons).
const MAX_TEXT: usize = 1 << 20;

pub const HEARTBEAT: [u8; 3] = [0xF7, 0x00, 0xF6];
pub const WINDOW_CLOSE: [u8; 3] = [0xF7, 0x00, 0xF9];
const SHARING_REQUEST: [u8; 3] = [0xF7, 0x00, 0xF4];

/// 32 bits per pixel, depth 24, little-endian, true colour, shifts 16/8/0:
/// a pixel on the wire is B, G, R, X.
const SET_PIXEL_FORMAT: [u8; 20] = [
    0, 0, 0, 0, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0,
];
/// CopyRect, Raw, DesktopSize, LastRect.
const SET_ENCODINGS: [u8; 20] = [
    2, 0, 0, 4, 0, 0, 0, 1, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0x21, 0xFF, 0xFF, 0xFF, 0x20,
];

const ENC_RAW: i32 = 0;
const ENC_COPY_RECT: i32 = 1;
const ENC_DESKTOP_SIZE: i32 = -223;
const ENC_LAST_RECT: i32 = -224;
const ENC_EXT_DESKTOP_SIZE: i32 = -308;

/// Why the BMC shut the console (`f7 a9 <reason>`), as the vendor's viewer
/// words it.
pub fn shutdown_text(reason: u8) -> String {
    let text = match reason {
        1 => "idle timeout",
        2 => "access denied",
        3 => "the session was killed",
        5 => "the last read-write console exited",
        6 => "an administrator disconnected it or the configuration changed",
        7 => "the licence expired",
        8 => "login denied",
        9 => "the maximum number of console sessions is in use",
        10 => "the console holding the session did not answer the sharing request",
        11 => "the BMC got no client data",
        12 => "writing the lifecycle log failed",
        13 => "a VNC server session is active",
        18 => "a legacy console plugin is active",
        19 => "attaching the virtual keyboard/mouse failed",
        20 => "setting the boot device failed",
        21 => "internal BMC error",
        22 => "insufficient privileges",
        other => return format!("reason {other}"),
    };
    text.to_owned()
}

/// Something the session task has to know about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Note {
    /// ServerInit was read; the picture has this size.
    Ready {
        width: u32,
        height: u32,
    },
    /// A framebuffer update is complete.
    FrameDone,
    /// Another console holds the session; it has been asked.
    Waiting {
        holder: Option<Peer>,
    },
    /// The holder answered.
    Granted(Access),
    Denied,
    /// We hold the console and somebody asks for it.
    ShareRequest {
        user: String,
        address: String,
        id: [u8; 64],
    },
    /// A client left; a pending request is void.
    PeerLeft,
    /// The BMC ended the console.
    Shutdown(u8),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub user: String,
    pub address: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Version,
    Security,
    SecurityResult,
    ServerInit,
    Idle,
    Rects(u16),
}

/// Bytes received, with the offsets at which websocket messages ended.
#[derive(Default)]
struct Stream {
    buf: Vec<u8>,
    pos: usize,
    ends: VecDeque<usize>,
}

impl Stream {
    fn push(&mut self, message: &[u8]) {
        if message.is_empty() {
            return;
        }
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
            self.ends.clear();
        } else if self.pos > (1 << 20) && self.pos > self.buf.len() / 2 {
            self.buf.drain(..self.pos);
            for e in &mut self.ends {
                *e -= self.pos;
            }
            self.pos = 0;
        }
        self.buf.extend_from_slice(message);
        self.ends.push_back(self.buf.len());
    }

    fn avail(&self) -> &[u8] {
        &self.buf[self.pos..]
    }

    fn consume(&mut self, n: usize) {
        self.pos += n;
        while self.ends.front().is_some_and(|e| *e <= self.pos) {
            self.ends.pop_front();
        }
    }

    /// Everything up to the end of the websocket message the read position
    /// is in.
    fn take_message(&mut self) -> Vec<u8> {
        let end = self.ends.pop_front().unwrap_or(self.buf.len());
        let message = self.buf[self.pos..end].to_vec();
        self.pos = end;
        message
    }
}

fn be16(b: &[u8]) -> u32 {
    u16::from_be_bytes([b[0], b[1]]) as u32
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// A NUL-terminated string in a fixed field. Never fails; bytes that are not
/// printable ASCII become `?`.
fn cstr(field: &[u8]) -> String {
    field
        .iter()
        .take_while(|b| **b != 0)
        .map(|b| {
            if b.is_ascii_graphic() || *b == b' ' {
                *b as char
            } else {
                '?'
            }
        })
        .collect()
}

pub fn update_request(incremental: bool, width: u32, height: u32) -> [u8; 10] {
    let (w, h) = (width as u16, height as u16);
    [
        3,
        incremental as u8,
        0,
        0,
        0,
        0,
        (w >> 8) as u8,
        w as u8,
        (h >> 8) as u8,
        h as u8,
    ]
}

/// `f6 down 0 32 <keysym BE>` — not the RFB key event.
pub fn key_event(keysym: u32, down: bool) -> [u8; 8] {
    let k = keysym.to_be_bytes();
    [0xF6, down as u8, 0, 32, k[0], k[1], k[2], k[3]]
}

/// RFB pointer event. `mask`: bit 0 left, 1 middle, 2 right, 3 wheel up,
/// 4 wheel down.
pub fn pointer_event(mask: u8, x: u32, y: u32) -> [u8; 6] {
    let (x, y) = (x.min(0xFFFF) as u16, y.min(0xFFFF) as u16);
    [5, mask, (x >> 8) as u8, x as u8, (y >> 8) as u8, y as u8]
}

/// Answer to a sharing request: mode 0 full, 1 read-only, 2 deny.
pub fn share_answer(mode: u8, id: &[u8; 64]) -> Vec<u8> {
    let mut m = vec![0xF7, 0x00, 0xF5, mode];
    m.extend_from_slice(id);
    m
}

pub struct Engine {
    stream: Stream,
    state: State,
    key2: String,
    fb: Framebuffer,
    width: u32,
    height: u32,
    /// `None` until the BMC has shown whether somebody else holds the
    /// console.
    access: Option<Access>,
    waiting: bool,
    /// The next update request must ask for the whole picture.
    want_full: bool,
    frames: u64,
    peers: Vec<Peer>,
}

impl Engine {
    pub fn new(key2: String, fb: Framebuffer) -> Self {
        Self {
            stream: Stream::default(),
            state: State::Version,
            key2,
            fb,
            width: 0,
            height: 0,
            access: None,
            waiting: false,
            want_full: true,
            frames: 0,
            peers: Vec::new(),
        }
    }

    /// Moves the picture to another framebuffer (the handshake runs before
    /// the viewer's one exists).
    pub fn attach(&mut self, fb: Framebuffer) {
        let (w, h, px) = self.fb.snapshot();
        if w > 0 && h > 0 {
            fb.put_frame(w, h, &px);
        }
        self.fb = fb;
    }

    /// The second session key as the BMC last gave it: the one that takes
    /// this console up again on a new connection.
    pub fn key2(&self) -> &str {
        &self.key2
    }

    pub fn ready(&self) -> bool {
        matches!(self.state, State::Idle | State::Rects(_))
    }

    pub fn access(&self) -> Option<Access> {
        self.access
    }

    pub fn waiting(&self) -> bool {
        self.waiting
    }

    /// Complete framebuffer updates since the last grant of access.
    pub fn frames(&self) -> u64 {
        self.frames
    }

    pub fn size(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    /// The next update request: incremental unless the picture was resized
    /// or a full one was asked for.
    pub fn next_request(&mut self) -> [u8; 10] {
        let full = std::mem::take(&mut self.want_full);
        update_request(!full, self.width, self.height)
    }

    pub fn ask_full(&mut self) {
        self.want_full = true;
    }

    /// Feeds one websocket message. Replies to send go to `out`, in order;
    /// notes to `notes`. An error is fatal for the session.
    pub fn feed(
        &mut self,
        message: &[u8],
        out: &mut Vec<Vec<u8>>,
        notes: &mut Vec<Note>,
    ) -> Result<(), String> {
        self.stream.push(message);
        while self.step(out, notes)? {}
        Ok(())
    }

    /// One parsing step. `Ok(false)` = needs more bytes.
    fn step(&mut self, out: &mut Vec<Vec<u8>>, notes: &mut Vec<Note>) -> Result<bool, String> {
        let avail = self.stream.avail();
        if avail.is_empty() {
            return Ok(false);
        }
        // A vendor message is only looked for where a message starts, never
        // inside a framebuffer update.
        if !matches!(self.state, State::Rects(_)) && avail[0] == 0xF7 {
            let message = self.stream.take_message();
            self.vendor(&message, out, notes);
            return Ok(true);
        }
        match self.state {
            State::Version => {
                if avail.len() < 12 {
                    return Ok(false);
                }
                if !avail.starts_with(b"RFB 003.") {
                    return Err("not an RFB 3.x server".into());
                }
                self.stream.consume(12);
                out.push(b"RFB 003.008\n".to_vec());
                self.state = State::Security;
            }
            State::Security => {
                let n = avail[0] as usize;
                if n == 0 {
                    return self.failure(1, "the console refused the connection");
                }
                if avail.len() < 1 + n {
                    return Ok(false);
                }
                if !avail[1..1 + n].contains(&1) {
                    return Err("the console offers no security type we speak".into());
                }
                self.stream.consume(1 + n);
                out.push(vec![1]);
                self.state = State::SecurityResult;
            }
            State::SecurityResult => {
                if avail.len() < 4 {
                    return Ok(false);
                }
                if be32(avail) != 0 {
                    return self.failure(4, "the console refused the handshake");
                }
                self.stream.consume(4);
                // ClientInit, shared.
                out.push(vec![1]);
                self.state = State::ServerInit;
            }
            State::ServerInit => {
                if avail.len() < 24 {
                    return Ok(false);
                }
                let (w, h) = (be16(avail), be16(&avail[2..]));
                let name = be32(&avail[20..]) as usize;
                if name > MAX_TEXT {
                    return Err("server name too long".into());
                }
                if avail.len() < 24 + name {
                    return Ok(false);
                }
                self.stream.consume(24 + name);
                self.resize(w, h)?;
                out.push(SET_PIXEL_FORMAT.to_vec());
                out.push(SET_ENCODINGS.to_vec());
                self.want_full = true;
                out.push(self.next_request().to_vec());
                self.state = State::Idle;
                notes.push(Note::Ready {
                    width: w,
                    height: h,
                });
            }
            State::Idle => match avail[0] {
                0 => {
                    if avail.len() < 4 {
                        return Ok(false);
                    }
                    let n = be16(&avail[2..]) as u16;
                    self.stream.consume(4);
                    if n == 0 {
                        self.frame_done(notes);
                    } else {
                        self.state = State::Rects(n);
                    }
                }
                1 => {
                    if avail.len() < 6 {
                        return Ok(false);
                    }
                    let total = 6 + 6 * be16(&avail[4..]) as usize;
                    if avail.len() < total {
                        return Ok(false);
                    }
                    self.stream.consume(total);
                }
                2 => self.stream.consume(1),
                3 => {
                    if avail.len() < 8 {
                        return Ok(false);
                    }
                    let len = be32(&avail[4..]) as usize;
                    if len > MAX_TEXT {
                        return Err("cut text too long".into());
                    }
                    if avail.len() < 8 + len {
                        return Ok(false);
                    }
                    self.stream.consume(8 + len);
                }
                other => return Err(format!("unexpected console message type {other}")),
            },
            State::Rects(left) => {
                if avail.len() < 12 {
                    return Ok(false);
                }
                let (x, y) = (be16(avail), be16(&avail[2..]));
                let (w, h) = (be16(&avail[4..]), be16(&avail[6..]));
                let encoding = be32(&avail[8..]) as i32;
                let mut last = false;
                match encoding {
                    ENC_RAW => {
                        self.inside(x, y, w, h)?;
                        let bytes = (w * h * 4) as usize;
                        if avail.len() < 12 + bytes {
                            return Ok(false);
                        }
                        self.raw(x, y, w, h, &self.stream.avail()[12..12 + bytes]);
                        self.stream.consume(12 + bytes);
                    }
                    ENC_COPY_RECT => {
                        if avail.len() < 16 {
                            return Ok(false);
                        }
                        let (sx, sy) = (be16(&avail[12..]), be16(&avail[14..]));
                        self.inside(x, y, w, h)?;
                        self.inside(sx, sy, w, h)?;
                        self.stream.consume(16);
                        self.copy(sx, sy, x, y, w, h);
                    }
                    ENC_DESKTOP_SIZE => {
                        self.stream.consume(12);
                        self.resize(w, h)?;
                    }
                    ENC_LAST_RECT => {
                        self.stream.consume(12);
                        last = true;
                    }
                    ENC_EXT_DESKTOP_SIZE => {
                        if avail.len() < 16 {
                            return Ok(false);
                        }
                        let total = 16 + 16 * avail[12] as usize;
                        if avail.len() < total {
                            return Ok(false);
                        }
                        self.stream.consume(total);
                        // The y field carries the status; 0 = the size changed.
                        if y == 0 {
                            self.resize(w, h)?;
                        }
                    }
                    other => return Err(format!("unrequested encoding {other}")),
                }
                if last || left <= 1 {
                    self.state = State::Idle;
                    self.frame_done(notes);
                } else {
                    self.state = State::Rects(left - 1);
                }
            }
        }
        Ok(true)
    }

    /// `<skip bytes><len:u32><reason>`: wait for the text, then fail with it.
    fn failure(&mut self, skip: usize, what: &str) -> Result<bool, String> {
        let avail = self.stream.avail();
        if avail.len() < skip + 4 {
            return Ok(false);
        }
        let len = be32(&avail[skip..]) as usize;
        if len > MAX_TEXT {
            return Err(what.into());
        }
        if avail.len() < skip + 4 + len {
            return Ok(false);
        }
        let reason = cstr(&avail[skip + 4..skip + 4 + len]);
        Err(format!("{what}: {reason}"))
    }

    fn frame_done(&mut self, notes: &mut Vec<Note>) {
        // A picture although nobody was announced as holder: the console is
        // ours.
        if self.access.is_none() && !self.waiting {
            self.access = Some(Access::Full);
        }
        if self.access.is_some() {
            self.frames += 1;
        }
        notes.push(Note::FrameDone);
    }

    fn resize(&mut self, w: u32, h: u32) -> Result<(), String> {
        if w == 0 || h == 0 || w > MAX_EDGE || h > MAX_EDGE {
            return Err(format!("unusable picture size {w}x{h}"));
        }
        self.width = w;
        self.height = h;
        self.fb.resize(w, h);
        self.want_full = true;
        Ok(())
    }

    fn inside(&self, x: u32, y: u32, w: u32, h: u32) -> Result<(), String> {
        if x + w > self.width || y + h > self.height {
            return Err(format!(
                "rectangle {w}x{h}+{x}+{y} outside the {}x{} picture",
                self.width, self.height
            ));
        }
        Ok(())
    }

    fn raw(&self, x: u32, y: u32, w: u32, h: u32, bgrx: &[u8]) {
        if w == 0 || h == 0 {
            return;
        }
        self.fb.update(|s| {
            let stride = s.width as usize * 4;
            for row in 0..h as usize {
                let src = &bgrx[row * w as usize * 4..(row + 1) * w as usize * 4];
                let at = (y as usize + row) * stride + x as usize * 4;
                let dst = &mut s.rgba[at..at + w as usize * 4];
                for (d, p) in dst
                    .as_chunks_mut::<4>()
                    .0
                    .iter_mut()
                    .zip(src.as_chunks::<4>().0)
                {
                    d[0] = p[2];
                    d[1] = p[1];
                    d[2] = p[0];
                    d[3] = 255;
                }
            }
            Some(Rect { x, y, w, h })
        });
    }

    fn copy(&self, sx: u32, sy: u32, x: u32, y: u32, w: u32, h: u32) {
        if w == 0 || h == 0 {
            return;
        }
        self.fb.update(|s| {
            let stride = s.width as usize * 4;
            let n = w as usize * 4;
            // Source and destination may overlap: take the block out first.
            let mut block = Vec::with_capacity(n * h as usize);
            for row in 0..h as usize {
                let at = (sy as usize + row) * stride + sx as usize * 4;
                block.extend_from_slice(&s.rgba[at..at + n]);
            }
            for row in 0..h as usize {
                let at = (y as usize + row) * stride + x as usize * 4;
                s.rgba[at..at + n].copy_from_slice(&block[row * n..(row + 1) * n]);
            }
            Some(Rect { x, y, w, h })
        });
    }

    fn vendor(&mut self, m: &[u8], out: &mut Vec<Vec<u8>>, notes: &mut Vec<Note>) {
        if m.len() < 2 {
            return;
        }
        match m[1] {
            // The BMC wants the second session key.
            0xB3 => {
                let mut reply = vec![0xF7, 0xB3];
                reply.extend_from_slice(self.key2.as_bytes());
                reply.extend_from_slice(&[0; 8]);
                out.push(reply);
            }
            // Client list; carries a fresh key. The BMC sends it one byte
            // short of its fixed layout.
            0xAC => {
                if m.len() >= 38 {
                    let key = cstr(&m[6..38]);
                    if !key.is_empty() {
                        self.key2 = key;
                    }
                }
                self.peers.clear();
                if m.len() >= 306 {
                    let count = le32(&m[302..]).min(16) as usize;
                    for i in 0..count {
                        let at = 434 + 388 * i;
                        if m.len() < at + 324 {
                            break;
                        }
                        self.peers.push(Peer {
                            user: cstr(&m[at + 4..at + 260]),
                            address: cstr(&m[at + 260..at + 324]),
                        });
                    }
                }
            }
            0xA9 if m.len() >= 3 => {
                if m[2] == 15 {
                    // "No response from the client" is a prompt, not the end.
                    out.push(HEARTBEAT.to_vec());
                } else {
                    notes.push(Note::Shutdown(m[2]));
                }
            }
            0xA4 => {
                self.waiting = true;
                self.access = None;
                out.push(SHARING_REQUEST.to_vec());
                notes.push(Note::Waiting {
                    holder: self.peers.first().cloned(),
                });
            }
            0xA6 if m.len() >= 3 => {
                self.waiting = false;
                let access = match m[2] {
                    0 => Access::Full,
                    1 => Access::ReadOnly,
                    _ => {
                        notes.push(Note::Denied);
                        return;
                    }
                };
                self.access = Some(access);
                self.frames = 0;
                if self.ready() {
                    out.push(update_request(false, self.width, self.height).to_vec());
                }
                notes.push(Note::Granted(access));
            }
            0xA5 if m.len() >= 258 => {
                let user = cstr(&m[2..258]);
                let mut id = [0u8; 64];
                let tail = &m[258..m.len().min(322)];
                id[..tail.len()].copy_from_slice(tail);
                let address = self
                    .peers
                    .iter()
                    .find(|p| p.user == user)
                    .map(|p| p.address.clone())
                    .unwrap_or_default();
                notes.push(Note::ShareRequest { user, address, id });
            }
            0xAD => notes.push(Note::PeerLeft),
            // The framebuffer changed under us: ask for all of it.
            0xAE if self.ready() => {
                out.push(update_request(false, self.width, self.height).to_vec());
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server_init(w: u16, h: u16) -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&w.to_be_bytes());
        m.extend_from_slice(&h.to_be_bytes());
        m.extend_from_slice(&[0; 16]);
        m.extend_from_slice(&7u32.to_be_bytes());
        m.extend_from_slice(b"OpenVNC");
        m
    }

    fn rect(x: u16, y: u16, w: u16, h: u16, enc: i32) -> Vec<u8> {
        let mut m = Vec::new();
        for v in [x, y, w, h] {
            m.extend_from_slice(&v.to_be_bytes());
        }
        m.extend_from_slice(&enc.to_be_bytes());
        m
    }

    struct Rig {
        engine: Engine,
        fb: Framebuffer,
        out: Vec<Vec<u8>>,
        notes: Vec<Note>,
    }

    impl Rig {
        fn new() -> Self {
            let fb = Framebuffer::new();
            Self {
                engine: Engine::new("KEY2".into(), fb.clone()),
                fb,
                out: Vec::new(),
                notes: Vec::new(),
            }
        }

        fn feed(&mut self, m: &[u8]) -> Result<(), String> {
            self.engine.feed(m, &mut self.out, &mut self.notes)
        }

        /// Through the handshake, 4x2 picture.
        fn ready() -> Self {
            let mut r = Self::new();
            for m in [
                &[0xF7, 0xB3][..],
                b"RFB 003.008\n",
                &[1, 1],
                &[0, 0, 0, 0],
                &server_init(4, 2),
            ] {
                r.feed(m).unwrap();
            }
            r.out.clear();
            r.notes.clear();
            r
        }
    }

    #[test]
    fn handshake_sends_exactly_the_documented_bytes() {
        let mut r = Rig::new();
        r.feed(&[0xF7, 0xB3]).unwrap();
        r.feed(&[0xF7, 0xB2, 0]).unwrap();
        r.feed(b"RFB 003.008\n").unwrap();
        r.feed(&[1, 1]).unwrap();
        r.feed(&[0, 0, 0, 0]).unwrap();
        r.feed(&server_init(1920, 1200)).unwrap();
        let mut key2 = vec![0xF7, 0xB3];
        key2.extend_from_slice(b"KEY2");
        key2.extend_from_slice(&[0; 8]);
        assert_eq!(
            r.out,
            vec![
                key2,
                b"RFB 003.008\n".to_vec(),
                vec![1],
                vec![1],
                SET_PIXEL_FORMAT.to_vec(),
                SET_ENCODINGS.to_vec(),
                vec![3, 0, 0, 0, 0, 0, 0x07, 0x80, 0x04, 0xB0],
            ]
        );
        assert_eq!(
            r.notes,
            vec![Note::Ready {
                width: 1920,
                height: 1200
            }]
        );
        assert_eq!(r.fb.status().0, 1920);
    }

    #[test]
    fn handshake_survives_any_split_of_the_byte_stream() {
        // RFB bytes may be cut anywhere; only vendor messages are bound to a
        // websocket message.
        let mut all = b"RFB 003.008\n".to_vec();
        all.extend_from_slice(&[1, 1, 0, 0, 0, 0]);
        all.extend_from_slice(&server_init(4, 2));
        for cut in 1..all.len() {
            let mut r = Rig::new();
            r.feed(&all[..cut]).unwrap();
            r.feed(&all[cut..]).unwrap();
            assert!(r.engine.ready(), "cut at {cut}");
            assert_eq!(r.out.len(), 6, "cut at {cut}");
        }
    }

    #[test]
    fn raw_pixels_are_bgrx_and_land_where_the_rectangle_says() {
        let mut r = Rig::ready();
        let mut m = vec![0, 0, 0, 1];
        m.extend_from_slice(&rect(1, 1, 2, 1, ENC_RAW));
        m.extend_from_slice(&[10, 20, 30, 99, 40, 50, 60, 99]);
        r.feed(&m).unwrap();
        assert_eq!(r.notes, vec![Note::FrameDone]);
        let (_, _, px) = r.fb.snapshot();
        let black = [0, 0, 0, 255];
        let mut want = Vec::new();
        for p in [black; 5] {
            want.extend_from_slice(&p);
        }
        want.extend_from_slice(&[30, 20, 10, 255, 60, 50, 40, 255]);
        want.extend_from_slice(&black);
        assert_eq!(px, want);
        assert_eq!(r.engine.access(), Some(Access::Full));
    }

    #[test]
    fn a_raw_rectangle_split_over_messages_is_drawn_once_complete() {
        let mut r = Rig::ready();
        let mut m = vec![0, 0, 0, 1];
        m.extend_from_slice(&rect(0, 0, 2, 1, ENC_RAW));
        m.extend_from_slice(&[1, 2, 3, 0, 4, 5, 6, 0]);
        // 0xF7 inside pixel data must not be taken for a vendor message.
        m[16] = 0xF7;
        r.feed(&m[..17]).unwrap();
        assert!(r.notes.is_empty());
        assert_eq!(r.fb.status().2, 1, "nothing drawn yet");
        r.feed(&m[17..]).unwrap();
        assert_eq!(r.notes, vec![Note::FrameDone]);
        assert_eq!(&r.fb.snapshot().2[..8], &[3, 2, 0xF7, 255, 6, 5, 4, 255]);
    }

    #[test]
    fn copy_rect_copies_from_the_current_picture_even_when_overlapping() {
        let mut r = Rig::ready();
        let mut m = vec![0, 0, 0, 2];
        m.extend_from_slice(&rect(0, 0, 3, 1, ENC_RAW));
        m.extend_from_slice(&[1, 1, 1, 0, 2, 2, 2, 0, 3, 3, 3, 0]);
        m.extend_from_slice(&rect(1, 0, 3, 1, ENC_COPY_RECT));
        m.extend_from_slice(&[0, 0, 0, 0]);
        r.feed(&m).unwrap();
        let px = r.fb.snapshot().2;
        let reds: Vec<u8> = px[..16].chunks(4).map(|p| p[0]).collect();
        assert_eq!(reds, [1, 1, 2, 3]);
    }

    #[test]
    fn rectangles_outside_the_picture_are_refused() {
        for bad in [rect(3, 0, 2, 1, ENC_RAW), rect(0, 1, 1, 2, ENC_RAW)] {
            let mut r = Rig::ready();
            let mut m = vec![0, 0, 0, 1];
            m.extend_from_slice(&bad);
            assert!(r.feed(&m).unwrap_err().contains("outside"));
        }
        let mut r = Rig::ready();
        let mut m = vec![0, 0, 0, 1];
        m.extend_from_slice(&rect(0, 0, 2, 2, ENC_COPY_RECT));
        m.extend_from_slice(&[0, 3, 0, 0]);
        assert!(r.feed(&m).unwrap_err().contains("outside"));
    }

    #[test]
    fn unknown_encodings_and_message_types_end_the_session() {
        let mut r = Rig::ready();
        let mut m = vec![0, 0, 0, 1];
        m.extend_from_slice(&rect(0, 0, 1, 1, 7));
        assert!(r.feed(&m).unwrap_err().contains("encoding 7"));
        let mut r = Rig::ready();
        assert!(r.feed(&[9]).unwrap_err().contains("type 9"));
    }

    #[test]
    fn resize_makes_the_next_request_a_full_one() {
        let mut r = Rig::ready();
        assert_eq!(r.engine.next_request()[1], 1, "incremental by default");
        let mut m = vec![0, 0, 0, 1];
        m.extend_from_slice(&rect(0, 0, 8, 6, ENC_DESKTOP_SIZE));
        r.feed(&m).unwrap();
        assert_eq!(r.fb.status().0, 8);
        assert_eq!(r.engine.next_request(), [3, 0, 0, 0, 0, 0, 0, 8, 0, 6]);
        assert_eq!(r.engine.next_request()[1], 1);
        // Extended desktop size: only status 0 resizes.
        let mut m = vec![0, 0, 0, 1];
        m.extend_from_slice(&rect(0, 1, 2, 2, ENC_EXT_DESKTOP_SIZE));
        m.extend_from_slice(&[1, 0, 0, 0]);
        m.extend_from_slice(&[0; 16]);
        r.feed(&m).unwrap();
        assert_eq!(r.fb.status().0, 8);
        let mut m = vec![0, 0, 0, 1];
        m.extend_from_slice(&rect(0, 0, 2, 2, ENC_EXT_DESKTOP_SIZE));
        m.extend_from_slice(&[0, 0, 0, 0]);
        r.feed(&m).unwrap();
        assert_eq!(r.fb.status().0, 2);
        let mut m = vec![0, 0, 0, 1];
        m.extend_from_slice(&rect(0, 0, 9000, 2, ENC_DESKTOP_SIZE));
        assert!(r.feed(&m).is_err());
    }

    #[test]
    fn last_rect_ends_an_update_early_and_other_server_messages_are_skipped() {
        let mut r = Rig::ready();
        let mut m = vec![0, 0, 0xFF, 0xFF];
        m.extend_from_slice(&rect(0, 0, 0, 0, ENC_LAST_RECT));
        // Bell, colour map with one entry, cut text "hi".
        m.extend_from_slice(&[2, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        m.extend_from_slice(&[3, 0, 0, 0, 0, 0, 0, 2, b'h', b'i']);
        m.extend_from_slice(&[0, 0, 0, 0]);
        r.feed(&m).unwrap();
        assert_eq!(r.notes, vec![Note::FrameDone, Note::FrameDone]);
    }

    #[test]
    fn a_vendor_message_runs_to_the_end_of_its_websocket_message() {
        let mut r = Rig::ready();
        // "FPS" message whose payload looks like RFB; then a real update.
        r.feed(&[0xF7, 0xAB, 0, 0, 0, 1]).unwrap();
        r.feed(&[0, 0, 0, 0]).unwrap();
        assert_eq!(r.notes, vec![Note::FrameDone]);
    }

    fn client_list(peers: &[(&str, &str)]) -> Vec<u8> {
        let mut m = vec![0u8; 434 + 388 * peers.len()];
        m[0] = 0xF7;
        m[1] = 0xAC;
        m[6..14].copy_from_slice(b"FRESHKEY");
        m[302..306].copy_from_slice(&(peers.len() as u32).to_le_bytes());
        for (i, (user, ip)) in peers.iter().enumerate() {
            let at = 434 + 388 * i;
            m[at + 4..at + 4 + user.len()].copy_from_slice(user.as_bytes());
            m[at + 260..at + 260 + ip.len()].copy_from_slice(ip.as_bytes());
        }
        // The BMC drops the last byte.
        m.pop();
        m
    }

    #[test]
    fn client_list_refreshes_the_key_and_names_the_holder() {
        let mut r = Rig::new();
        r.feed(&client_list(&[("alice", "192.0.2.7")])).unwrap();
        assert_eq!(client_list(&[]).len(), 433);
        assert_eq!(client_list(&[("a", "b")]).len(), 821);
        r.feed(&[0xF7, 0xB3]).unwrap();
        assert_eq!(&r.out[0][2..10], b"FRESHKEY");
        r.feed(&[0xF7, 0xA4]).unwrap();
        assert_eq!(r.out[1], SHARING_REQUEST);
        assert_eq!(
            r.notes,
            vec![Note::Waiting {
                holder: Some(Peer {
                    user: "alice".into(),
                    address: "192.0.2.7".into()
                })
            }]
        );
        assert!(r.engine.waiting());
    }

    #[test]
    fn a_picture_while_waiting_does_not_grant_access() {
        let mut r = Rig::ready();
        r.feed(&[0xF7, 0xA4]).unwrap();
        r.feed(&[0, 0, 0, 0]).unwrap();
        assert_eq!(r.engine.access(), None);
        assert_eq!(r.engine.frames(), 0);
        r.out.clear();
        r.feed(&[0xF7, 0xA6, 1]).unwrap();
        assert_eq!(r.engine.access(), Some(Access::ReadOnly));
        assert_eq!(r.out, vec![vec![3, 0, 0, 0, 0, 0, 0, 4, 0, 2]]);
        r.feed(&[0, 0, 0, 0]).unwrap();
        assert_eq!(r.engine.frames(), 1);
        let mut r = Rig::ready();
        r.feed(&[0xF7, 0xA4]).unwrap();
        r.feed(&[0xF7, 0xA6, 2]).unwrap();
        assert_eq!(r.notes.last(), Some(&Note::Denied));
        assert_eq!(r.engine.access(), None);
    }

    #[test]
    fn shutdown_reasons_and_the_heartbeat_prompt() {
        let mut r = Rig::ready();
        r.feed(&[0xF7, 0xA9, 15]).unwrap();
        assert_eq!(r.out, vec![HEARTBEAT.to_vec()]);
        assert!(r.notes.is_empty());
        r.feed(&[0xF7, 0xA9, 9]).unwrap();
        assert_eq!(r.notes, vec![Note::Shutdown(9)]);
        assert!(shutdown_text(9).contains("maximum number"));
        assert_eq!(shutdown_text(99), "reason 99");
    }

    #[test]
    fn sharing_request_carries_the_id_to_echo() {
        let mut r = Rig::ready();
        r.feed(&client_list(&[("bob", "192.0.2.9")])).unwrap();
        let mut m = vec![0u8; 322];
        m[0] = 0xF7;
        m[1] = 0xA5;
        m[2..5].copy_from_slice(b"bob");
        m[258..262].copy_from_slice(b"ID42");
        r.feed(&m).unwrap();
        let Note::ShareRequest { user, address, id } = &r.notes[0] else {
            panic!("{:?}", r.notes);
        };
        assert_eq!((user.as_str(), address.as_str()), ("bob", "192.0.2.9"));
        let answer = share_answer(1, id);
        assert_eq!(answer.len(), 68);
        assert_eq!(&answer[..8], &[0xF7, 0, 0xF5, 1, b'I', b'D', b'4', b'2']);
        r.feed(&[0xF7, 0xAD]).unwrap();
        assert_eq!(r.notes.last(), Some(&Note::PeerLeft));
    }

    #[test]
    fn input_messages_have_the_documented_layout() {
        assert_eq!(
            key_event(0xFFE1, true),
            [0xF6, 1, 0, 0x20, 0, 0, 0xFF, 0xE1]
        );
        assert_eq!(key_event(0x61, false), [0xF6, 0, 0, 0x20, 0, 0, 0, 0x61]);
        assert_eq!(pointer_event(5, 0x0102, 0x0304), [5, 5, 1, 2, 3, 4]);
    }

    #[test]
    fn a_refused_connection_reports_the_servers_reason() {
        let mut r = Rig::new();
        r.feed(b"RFB 003.008\n").unwrap();
        let mut m = vec![0, 0, 0, 0, 4];
        m.extend_from_slice(b"full");
        assert!(r.feed(&m).unwrap_err().ends_with(": full"));
    }

    #[test]
    fn hostile_input_never_panics() {
        // Deterministic pseudo-random streams, in every state.
        let mut seed = 0x2545F491u32;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed
        };
        for round in 0..400 {
            let mut r = if round % 2 == 0 {
                Rig::new()
            } else {
                Rig::ready()
            };
            for _ in 0..20 {
                let len = (next() % 600) as usize;
                let m: Vec<u8> = (0..len)
                    .map(|_| {
                        let v = next();
                        // Bias towards small values so that lengths parse.
                        if v % 3 == 0 {
                            (v >> 8) as u8
                        } else {
                            (v % 4) as u8
                        }
                    })
                    .collect();
                if r.feed(&m).is_err() {
                    break;
                }
            }
        }
    }
}
