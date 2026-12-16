//! The console's two packet families and the stream reassembler.
//! `docs/spec/dell-idrac8.md`; every layout here is carlo's
//! (`server/app/core/bmc_kvm/dell_capture.py`), none was seen on a wire by
//! bmcview.
//!
//! * `APCP`: magic(4) length(u32) kind(u16) version(u16) payload — session
//!   setup, heartbeat, session close.
//! * `BEEF` (AVSP): magic(4) kind(u16) length(u16) payload — login, input,
//!   video control. Video data uses the same framing with magic `VIDS`/`VID `.
//!
//! All integers big-endian; a length counts the whole packet.

use std::fmt;

pub const APCP: &[u8; 4] = b"APCP";
pub const AVSP: &[u8; 4] = b"BEEF";

/// APCP kinds.
pub mod apcp_kind {
    pub const SETUP: u16 = 0x100;
    pub const SESSION_START: u16 = 0x102;
    pub const SESSION_CLOSE: u16 = 0x1ff;
    pub const HEARTBEAT: u16 = 0x400;
    /// From the BMC: carries the session id the close needs.
    pub const SESSION_STARTED: u16 = 0x8102;
}

/// AVSP kinds.
pub mod avsp_kind {
    pub const VIDEO_ACK: u16 = 0x0000;
    pub const VIDEO_ATTACH: u16 = 0x0001;
    pub const LOGIN_LEGACY: u16 = 0x0102;
    pub const LOGIN: u16 = 0x0104;
    pub const KEYBOARD: u16 = 0x0200;
    pub const MOUSE: u16 = 0x0201;
    pub const REFRESH: u16 = 0x0301;
    /// From the BMC: the colour depth of the video that follows.
    pub const COLOUR_DEPTH: u16 = 0x8204;
    /// From the BMC: the session is over.
    pub const DISCONNECTED: u16 = 0x8301;
    /// From the BMC: answers to the login.
    pub const LOGIN_REPLY: [u16; 2] = [0x8300, 0x8305];
}

/// Largest application packet accepted.
pub const MAX_PACKET: usize = 8 * 1024 * 1024;
/// Longest user name / password of the current login packet, in bytes.
pub const MAX_CREDENTIAL: usize = 512;
/// The same for the pre-2.41 login packet (fixed fields).
pub const MAX_LEGACY_CREDENTIAL: usize = 96;

pub fn apcp(kind: u16, version: u16, payload: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(12 + payload.len());
    p.extend_from_slice(APCP);
    p.extend_from_slice(&(12 + payload.len() as u32).to_be_bytes());
    p.extend_from_slice(&kind.to_be_bytes());
    p.extend_from_slice(&version.to_be_bytes());
    p.extend_from_slice(payload);
    p
}

/// `payload` must fit the 16-bit length (callers pass fixed or bounded sizes).
pub fn avsp(kind: u16, payload: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(8 + payload.len());
    p.extend_from_slice(AVSP);
    p.extend_from_slice(&kind.to_be_bytes());
    p.extend_from_slice(&(8 + payload.len() as u16).to_be_bytes());
    p.extend_from_slice(payload);
    p
}

/// An AVSP packet whose payload is eight bytes, the first few given.
pub fn avsp_short(kind: u16, head: &[u8]) -> Vec<u8> {
    let mut payload = [0u8; 8];
    payload[..head.len()].copy_from_slice(head);
    avsp(kind, &payload)
}

/// First packet on either socket. Announces protocol 2.41.
pub fn setup(video: bool) -> Vec<u8> {
    let mut body = [0u8; 56];
    body[0] = if video { 4 } else { 3 };
    body[1] = 2;
    body[2] = 41;
    body[4..8].copy_from_slice(&0x605u32.to_be_bytes());
    body[8] = 32;
    body[41..43].copy_from_slice(&20u16.to_be_bytes());
    body[44..46].copy_from_slice(&180u16.to_be_bytes());
    body[46..48].copy_from_slice(&30u16.to_be_bytes());
    apcp(apcp_kind::SETUP, 0x104, &body)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialTooLong;

/// The console login, in the layout the BMC's protocol version wants.
/// `version` is (major, minor) from the BMC's setup reply. The result holds
/// credentials: never log it.
pub fn login(
    user: &str,
    password: &str,
    nonce: u32,
    version: (u8, u8),
) -> Result<Vec<u8>, CredentialTooLong> {
    let (u, p) = (user.as_bytes(), password.as_bytes());
    if u.len() > MAX_CREDENTIAL || p.len() > MAX_CREDENTIAL {
        return Err(CredentialTooLong);
    }
    if version >= (2, 41) {
        // Offsets count from the start of the packet, header included.
        let mut body = Vec::with_capacity(23 + u.len() + p.len());
        body.extend_from_slice(&(u.len() as u16).to_be_bytes());
        body.extend_from_slice(&31u16.to_be_bytes());
        body.extend_from_slice(&(p.len() as u16).to_be_bytes());
        body.extend_from_slice(&(31 + u.len() as u16).to_be_bytes());
        body.extend_from_slice(&[0; 10]);
        body.extend_from_slice(&nonce.to_be_bytes());
        body.push(0);
        body.extend_from_slice(u);
        body.extend_from_slice(p);
        return Ok(avsp(avsp_kind::LOGIN, &body));
    }
    if u.len() > MAX_LEGACY_CREDENTIAL || p.len() > MAX_LEGACY_CREDENTIAL {
        return Err(CredentialTooLong);
    }
    let mut body = [0u8; 209];
    body[0] = u.len() as u8;
    body[1..1 + u.len()].copy_from_slice(u);
    body[97] = p.len() as u8;
    body[98..98 + p.len()].copy_from_slice(p);
    body[204..208].copy_from_slice(&nonce.to_be_bytes());
    Ok(avsp(avsp_kind::LOGIN_LEGACY, &body))
}

/// Ties the video socket to the logged-in control socket.
pub fn video_attach(nonce: u32, bmc_nonce: u32) -> Vec<u8> {
    let mut payload = [0u8; 8];
    payload[..4].copy_from_slice(&nonce.to_be_bytes());
    payload[4..].copy_from_slice(&bmc_nonce.to_be_bytes());
    avsp(avsp_kind::VIDEO_ATTACH, &payload)
}

/// Can this HID usage (keyboard page) travel? Letters to the keypad block and
/// the eight modifiers; the rest is dropped, as carlo does.
pub fn key_supported(usage: u8) -> bool {
    matches!(usage, 4..=115 | 224..=231)
}

/// A key by USB HID usage; the protocol carries the usage itself.
pub fn key(usage: u8, down: bool) -> Vec<u8> {
    avsp_short(avsp_kind::KEYBOARD, &[0, u8::from(!down), 0, usage])
}

/// Absolute pointer in picture pixels (the BMC scales), clamped to the
/// picture. Buttons: left 1, right 2, middle 4. `wheel` positive = away from
/// the user.
pub fn pointer(buttons: u8, x: u32, y: u32, width: u32, height: u32, wheel: i16) -> Vec<u8> {
    let clamp = |v: u32, size: u32| v.min(size.saturating_sub(1)).min(65535) as u16;
    let mut payload = [0u8; 8];
    payload[1] = buttons & 7;
    payload[2..4].copy_from_slice(&clamp(x, width).to_be_bytes());
    payload[4..6].copy_from_slice(&clamp(y, height).to_be_bytes());
    payload[6..8].copy_from_slice(&wheel.to_be_bytes());
    avsp(avsp_kind::MOUSE, &payload)
}

/// Acknowledges `count` video packets (sent on the video socket).
pub fn video_ack(count: u8) -> Vec<u8> {
    avsp_short(avsp_kind::VIDEO_ACK, &[count])
}

pub fn heartbeat() -> Vec<u8> {
    apcp(apcp_kind::HEARTBEAT, 0, &[0; 8])
}

pub fn session_close(session_id: u32) -> Vec<u8> {
    apcp(apcp_kind::SESSION_CLOSE, 0, &session_id.to_be_bytes())
}

/// The four magic bytes of a packet.
pub fn magic(packet: &[u8]) -> &[u8] {
    &packet[..4.min(packet.len())]
}

pub fn is_video(packet: &[u8]) -> bool {
    matches!(magic(packet), b"VIDS" | b"VID ")
}

/// Kind of an APCP packet.
pub fn apcp_kind_of(packet: &[u8]) -> Option<u16> {
    (magic(packet) == APCP && packet.len() >= 12)
        .then(|| u16::from_be_bytes([packet[8], packet[9]]))
}

/// Kind of an AVSP control packet.
pub fn avsp_kind_of(packet: &[u8]) -> Option<u16> {
    (magic(packet) == AVSP && packet.len() >= 8).then(|| u16::from_be_bytes([packet[4], packet[5]]))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BadLength(pub usize);

impl fmt::Display for BadLength {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "console packet with impossible length {}", self.0)
    }
}

/// Cuts application packets out of a socket's byte stream; a packet may span
/// websocket messages and a message may hold several packets.
#[derive(Default)]
pub struct Packets {
    buffer: Vec<u8>,
}

impl Packets {
    /// Adds received bytes and returns the packets now complete. After an
    /// error the stream cannot be resynchronised.
    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>, BadLength> {
        self.buffer.extend_from_slice(data);
        let mut out = Vec::new();
        let mut at = 0;
        while self.buffer.len() - at >= 8 {
            let b = &self.buffer[at..];
            let size = if &b[..4] == APCP {
                u32::from_be_bytes([b[4], b[5], b[6], b[7]]) as usize
            } else {
                usize::from(u16::from_be_bytes([b[6], b[7]]))
            };
            if !(8..=MAX_PACKET).contains(&size) {
                return Err(BadLength(size));
            }
            if b.len() < size {
                break;
            }
            out.push(b[..size].to_vec());
            at += size;
        }
        self.buffer.drain(..at);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    // The expected strings are carlo's own vectors
    // (tests/unit/test_bmc_kvm_dell.py:14-22), not derived from this code.
    #[test]
    fn carlo_wire_vectors() {
        assert_eq!(hex(&key(40, true)), "42454546020000100000002800000000");
        assert_eq!(hex(&key(40, false)), "42454546020000100001002800000000");
        assert_eq!(
            hex(&pointer(1, 561, 327, 1680, 1050, 0)),
            "42454546020100100001023101470000"
        );
        assert_eq!(
            hex(&pointer(0, 561, 326, 1680, 1050, -1)),
            "4245454602010010000002310146ffff"
        );
        assert_eq!(
            hex(&pointer(255, 9999, 9999, 1680, 1050, 0)[9..]),
            "07068f04190000"
        );
        let s = setup(false);
        assert_eq!(s.len(), 68);
        assert_eq!(s[12..15], [3, 2, 41]);
        assert_eq!(setup(true)[12], 4);
    }

    // test_bmc_kvm_dell.py:25-36.
    #[test]
    fn carlo_login_vectors() {
        let p = login("temp-user", "temp-pass", 0x1234_5678, (2, 41)).unwrap();
        assert_eq!(&p[..4], b"BEEF");
        assert_eq!(p[8..16], [0, 9, 0, 31, 0, 9, 0, 40]);
        assert_eq!(p[26..30], [0x12, 0x34, 0x56, 0x78]);
        assert_eq!(&p[31..40], b"temp-user");
        assert_eq!(&p[40..], b"temp-pass");
        assert_eq!(usize::from(u16::from_be_bytes([p[6], p[7]])), p.len());
        let old = login("u", "p", 1, (2, 40)).unwrap();
        assert_eq!(old.len(), 217);
        assert_eq!((&old[9..10], &old[106..107]), (&b"u"[..], &b"p"[..]));
        assert_eq!(old[4..6], [0x01, 0x02]);
        assert_eq!(old[8], 1);
        assert_eq!(old[105], 1);
        assert_eq!(old[212..216], [0, 0, 0, 1]);
        assert!(login(&"u".repeat(513), "p", 0, (2, 41)).is_err());
        assert!(login(&"u".repeat(97), "p", 0, (2, 40)).is_err());
        assert!(login(&"u".repeat(96), "p", 0, (2, 40)).is_ok());
        // A later major version is "at least 2.41" too.
        assert_eq!(login("u", "p", 0, (3, 0)).unwrap()[4..6], [0x01, 0x04]);
    }

    // test_bmc_kvm_dell.py:39-46.
    #[test]
    fn reassembly_and_limits() {
        let mut parser = Packets::default();
        let one = avsp_short(0x8204, &[]);
        let two = apcp(0x8400, 0, &[0; 4]);
        assert_eq!(one.len(), 16);
        assert_eq!(two.len(), 16);
        assert!(parser.feed(&one[..5]).unwrap().is_empty());
        let mut mid = one[5..].to_vec();
        mid.extend_from_slice(&two[..4]);
        assert_eq!(parser.feed(&mid).unwrap(), vec![one.clone()]);
        assert_eq!(parser.feed(&two[4..]).unwrap(), vec![two.clone()]);
        // Two in one message, the second incomplete by a byte.
        let mut both = one.clone();
        both.extend_from_slice(&two[..15]);
        assert_eq!(parser.feed(&both).unwrap(), vec![one]);
        assert_eq!(parser.feed(&two[15..]).unwrap(), vec![two]);
        assert_eq!(Packets::default().feed(b"BEEF\0\0\0\0"), Err(BadLength(0)));
        let mut huge = b"APCP".to_vec();
        huge.extend_from_slice(&(MAX_PACKET as u32 + 1).to_be_bytes());
        assert!(Packets::default().feed(&huge).is_err());
    }

    #[test]
    fn small_packets() {
        assert_eq!(hex(&video_ack(10)), "42454546000000100a00000000000000");
        assert_eq!(
            hex(&heartbeat()),
            "41504350000000140400000000000000".to_owned() + "00000000"
        );
        assert_eq!(
            hex(&session_close(36)),
            "41504350000000100".to_owned() + "1ff000000000024"
        );
        assert_eq!(
            hex(&video_attach(0x0102_0304, 0x0a0b_0c0d)),
            "4245454600010010010203040a0b0c0d"
        );
        assert!(key_supported(4) && key_supported(115) && key_supported(224) && key_supported(231));
        assert!(
            !key_supported(3) && !key_supported(116) && !key_supported(223) && !key_supported(232)
        );
    }
}
