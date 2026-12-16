//! TLS 1.2 with RSA key exchange, for a peer that has nothing else.
//!
//! Some BMC firmware serves its console on a port whose TLS has neither
//! ECDHE nor DHE: the client must encrypt the secret of the connection
//! with the key of the server's certificate. The TLS library has no such
//! key exchange and no hook to add one, so the handshake of this one case
//! is written out here. It is used only after the peer refused the
//! library's own handshake ([`crate::net::dial_tls`]).
//!
//! What is here and what is not:
//!
//! * one suite, `TLS_RSA_WITH_AES_256_GCM_SHA384`, TLS 1.2 only. No CBC, no
//!   SHA-1, no older version, no renegotiation, no resumption, no client
//!   certificate;
//! * the record protection (AES-GCM) and the PRF are the library's own
//!   parts, the same ones its ECDHE suite of that name uses;
//! * the certificate goes through the application's verifier, exactly as in
//!   a library handshake. The server proves it owns the key by its Finished
//!   message, which it can only compute after decrypting the secret;
//! * a key under 2048 bits is refused: the whole secrecy of the connection
//!   rests on it.
//!
//! What this key exchange cannot give is forward secrecy: whoever records
//! the traffic and later gets the server's private key can read it. That is
//! a property of the firmware's choice, not of this code.

use std::io;
use std::sync::Arc;

use rsa::pkcs8::DecodePublicKey;
use rsa::traits::PublicKeyParts;
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::cipher::{
    AeadKey, InboundOpaqueMessage, MessageDecrypter, MessageEncrypter, OutboundChunks,
    OutboundPlainMessage,
};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{AlertDescription, ContentType, ProtocolVersion, SupportedCipherSuite};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::TcpStream;
use zeroize::Zeroize;

/// `TLS_RSA_WITH_AES_256_GCM_SHA384`.
const SUITE: [u8; 2] = [0x00, 0x9d];
const TLS12: [u8; 2] = [3, 3];
const MIN_KEY_BITS: usize = 2048;
/// The most a record may carry after encryption (RFC 5246 §6.2.3).
const MAX_RECORD: usize = 16384 + 2048;
const MAX_PLAIN: usize = 16384;
/// The most the handshake messages of a server may add up to. A chain of
/// certificates is a few thousand bytes.
const MAX_HANDSHAKE: usize = 256 * 1024;

const RECORD_CCS: u8 = 20;
const RECORD_ALERT: u8 = 21;
const RECORD_HANDSHAKE: u8 = 22;
const RECORD_DATA: u8 = 23;

const HELLO_REQUEST: u8 = 0;
const CLIENT_HELLO: u8 = 1;
const SERVER_HELLO: u8 = 2;
const CERTIFICATE: u8 = 11;
const SERVER_HELLO_DONE: u8 = 14;
const CLIENT_KEY_EXCHANGE: u8 = 16;
const FINISHED: u8 = 20;

const EXT_SERVER_NAME: u16 = 0;
const EXT_SIGNATURE_ALGORITHMS: u16 = 13;
const EXT_EXTENDED_MASTER_SECRET: u16 = 23;
const EXT_RENEGOTIATION_INFO: u16 = 0xff01;

fn bad(what: impl Into<String>) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        rustls::Error::General(what.into()),
    )
}

fn tls(e: rustls::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

/// The parts of the library's suite with the same cipher and hash.
fn parts() -> &'static rustls::Tls12CipherSuite {
    match rustls::crypto::ring::cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 {
        SupportedCipherSuite::Tls12(suite) => suite,
        SupportedCipherSuite::Tls13(_) => unreachable!("a TLS 1.2 suite"),
    }
}

fn random(out: &mut [u8]) -> io::Result<()> {
    rustls::crypto::ring::default_provider()
        .secure_random
        .fill(out)
        .map_err(|_| io::Error::other("no random numbers"))
}

async fn read_record(from: &mut (impl AsyncRead + Unpin)) -> io::Result<(u8, Vec<u8>)> {
    let mut head = [0u8; 5];
    from.read_exact(&mut head).await?;
    let len = usize::from(u16::from_be_bytes([head[3], head[4]]));
    if head[1] != 3 || len > MAX_RECORD {
        return Err(bad("the peer sent something that is not a TLS record"));
    }
    let mut body = vec![0u8; len];
    from.read_exact(&mut body).await?;
    Ok((head[0], body))
}

fn record(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind, TLS12[0], TLS12[1]];
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn alert(body: &[u8]) -> io::Error {
    match body {
        [_, code] => tls(rustls::Error::AlertReceived(AlertDescription::from(*code))),
        _ => bad("the peer sent a malformed alert"),
    }
}

/// Handshake messages out of the records they arrive in: several in one
/// record, or one over several.
struct Messages {
    pending: Vec<u8>,
    /// Every handshake message of both sides, in order: what the two
    /// Finished messages vouch for.
    transcript: Vec<u8>,
}

impl Messages {
    async fn next(&mut self, from: &mut (impl AsyncRead + Unpin)) -> io::Result<(u8, Vec<u8>)> {
        loop {
            if self.pending.len() >= 4 {
                let len = usize::from(self.pending[1]) << 16
                    | usize::from(self.pending[2]) << 8
                    | usize::from(self.pending[3]);
                if len > MAX_HANDSHAKE {
                    return Err(bad("the peer's handshake message is too long"));
                }
                if self.pending.len() >= 4 + len {
                    let message: Vec<u8> = self.pending.drain(..4 + len).collect();
                    self.transcript.extend_from_slice(&message);
                    return Ok((message[0], message[4..].to_vec()));
                }
            }
            match read_record(from).await? {
                (RECORD_HANDSHAKE, body) if !body.is_empty() => {
                    self.pending.extend_from_slice(&body);
                }
                (RECORD_ALERT, body) => return Err(alert(&body)),
                _ => return Err(bad("the peer sent an unexpected record in the handshake")),
            }
        }
    }
}

fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = vec![kind, (len >> 16) as u8, (len >> 8) as u8, len as u8];
    out.extend_from_slice(body);
    out
}

/// Walks a byte string field by field; a field that is not there is a
/// malformed message.
struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        if self.0.len() < n {
            return Err(bad("the peer sent a malformed handshake message"));
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn number(&mut self, bytes: usize) -> io::Result<usize> {
        Ok(self
            .take(bytes)?
            .iter()
            .fold(0usize, |n, b| n << 8 | usize::from(*b)))
    }

    /// A field with its length in front, `bytes` wide.
    fn prefixed(&mut self, bytes: usize) -> io::Result<&'a [u8]> {
        let n = self.number(bytes)?;
        self.take(n)
    }

    fn done(&self) -> io::Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(bad("the peer sent a malformed handshake message"))
        }
    }
}

fn client_hello(client_random: &[u8; 32], name: &ServerName<'_>) -> Vec<u8> {
    let mut extensions = Vec::new();
    let mut extension = |kind: u16, body: &[u8]| {
        extensions.extend_from_slice(&kind.to_be_bytes());
        extensions.extend_from_slice(&(body.len() as u16).to_be_bytes());
        extensions.extend_from_slice(body);
    };
    // "This is a first handshake": the secure form of having no
    // renegotiation (RFC 5746).
    extension(EXT_RENEGOTIATION_INFO, &[0]);
    extension(EXT_EXTENDED_MASTER_SECRET, &[]);
    // No signature is checked in this key exchange; some servers still
    // want to see the list.
    extension(EXT_SIGNATURE_ALGORITHMS, &[0, 8, 4, 1, 5, 1, 6, 1, 2, 1]);
    if let ServerName::DnsName(dns) = name {
        let host = dns.as_ref().as_bytes();
        let mut body = ((host.len() + 3) as u16).to_be_bytes().to_vec();
        body.push(0);
        body.extend_from_slice(&(host.len() as u16).to_be_bytes());
        body.extend_from_slice(host);
        extension(EXT_SERVER_NAME, &body);
    }
    let mut body = TLS12.to_vec();
    body.extend_from_slice(client_random);
    body.push(0); // no session to resume
    body.extend_from_slice(&[0, 2]);
    body.extend_from_slice(&SUITE);
    body.extend_from_slice(&[1, 0]); // no compression
    body.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
    body.extend_from_slice(&extensions);
    message(CLIENT_HELLO, &body)
}

struct ServerHello {
    random: [u8; 32],
    extended_master_secret: bool,
}

fn server_hello(body: &[u8]) -> io::Result<ServerHello> {
    let mut f = Fields(body);
    if f.take(2)? != TLS12 {
        return Err(tls(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        )));
    }
    let random: [u8; 32] = f.take(32)?.try_into().expect("32 bytes were taken");
    f.prefixed(1)?; // a session id; nothing is resumed
    if f.take(2)? != SUITE {
        return Err(bad(
            "the peer chose an encryption method that was not offered",
        ));
    }
    if f.take(1)? != [0] {
        return Err(bad("the peer chose compression"));
    }
    let mut extended_master_secret = false;
    if !f.0.is_empty() {
        let mut ext = Fields(f.prefixed(2)?);
        f.done()?;
        while !ext.0.is_empty() {
            let kind = ext.number(2)? as u16;
            let value = ext.prefixed(2)?;
            match kind {
                EXT_EXTENDED_MASTER_SECRET if value.is_empty() => extended_master_secret = true,
                EXT_RENEGOTIATION_INFO if value == [0] => {}
                EXT_SERVER_NAME => {}
                _ => {
                    return Err(bad(
                        "the peer answered with an extension that was not offered",
                    ));
                }
            }
        }
    }
    Ok(ServerHello {
        random,
        extended_master_secret,
    })
}

fn certificates(body: &[u8]) -> io::Result<Vec<CertificateDer<'static>>> {
    let mut f = Fields(body);
    let mut list = Fields(f.prefixed(3)?);
    f.done()?;
    let mut out = Vec::new();
    while !list.0.is_empty() {
        out.push(CertificateDer::from(list.prefixed(3)?.to_vec()));
    }
    if out.is_empty() {
        return Err(bad("the peer presented no certificate"));
    }
    Ok(out)
}

/// The 48-byte secret, encrypted for the key of `cert` (RSAES-PKCS1-v1_5,
/// which is what this key exchange prescribes).
fn encrypt_for(cert: &CertificateDer<'_>, secret: &[u8; 48]) -> io::Result<Vec<u8>> {
    let spki = rustls::server::ParsedCertificate::try_from(cert)
        .map_err(tls)?
        .subject_public_key_info();
    let key = rsa::PublicKey::from_public_key_der(spki.as_ref())
        .map_err(|_| bad("the peer's certificate has no RSA key, which this key exchange needs"))?;
    let k = key.size();
    if k * 8 < MIN_KEY_BITS {
        return Err(bad(format!(
            "the peer's key has {} bits; under {MIN_KEY_BITS} this key exchange protects nothing",
            k * 8
        )));
    }
    // EM = 00 02 PS 00 M, PS random and without a zero byte.
    let mut em = vec![0u8; k];
    em[1] = 2;
    let pad = 2..k - secret.len() - 1;
    random(&mut em[pad.clone()])?;
    for i in pad {
        while em[i] == 0 {
            let mut one = [0u8; 1];
            random(&mut one)?;
            em[i] = one[0];
        }
    }
    em[k - secret.len()..].copy_from_slice(secret);
    let mut m = rsa::BoxedUint::from_be_slice(&em, key.n_bits_precision())
        .map_err(|_| bad("the peer's key cannot be used"))?;
    em.zeroize();
    let c = rsa::hazmat::rsa_encrypt(&key, &m).map_err(|_| bad("the peer's key cannot be used"))?;
    m.zeroize();
    let bytes = c.to_be_bytes();
    // As wide as the modulus, whatever the storage width is.
    let mut out = vec![0u8; k];
    let n = bytes.len().min(k);
    out[k - n..].copy_from_slice(&bytes[bytes.len() - n..]);
    Ok(out)
}

fn equal(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

struct Keys {
    master: [u8; 48],
    encrypter: Box<dyn MessageEncrypter>,
    decrypter: Box<dyn MessageDecrypter>,
}

fn keys(
    secret: &mut [u8; 48],
    hello: &ServerHello,
    client_random: &[u8; 32],
    transcript: &[u8],
) -> Keys {
    let suite = parts();
    let mut master = [0u8; 48];
    if hello.extended_master_secret {
        let hash = suite.common.hash_provider.hash(transcript);
        suite.prf_provider.for_secret(
            &mut master,
            secret,
            b"extended master secret",
            hash.as_ref(),
        );
    } else {
        let seed = [&client_random[..], &hello.random[..]].concat();
        suite
            .prf_provider
            .for_secret(&mut master, secret, b"master secret", &seed);
    }
    secret.zeroize();
    let shape = suite.aead_alg.key_block_shape();
    let (key, iv) = (shape.enc_key_len, shape.fixed_iv_len);
    let mut block = vec![0u8; 2 * key + 2 * iv + shape.explicit_nonce_len];
    let seed = [&hello.random[..], &client_random[..]].concat();
    suite
        .prf_provider
        .for_secret(&mut block, &master, b"key expansion", &seed);
    let aead_key = |bytes: &[u8]| {
        let mut k = [0u8; 32];
        k.copy_from_slice(bytes);
        AeadKey::from(k)
    };
    let (client_key, rest) = block.split_at(key);
    let (server_key, rest) = rest.split_at(key);
    let (client_iv, rest) = rest.split_at(iv);
    let (server_iv, extra) = rest.split_at(iv);
    let out = Keys {
        master,
        encrypter: suite
            .aead_alg
            .encrypter(aead_key(client_key), client_iv, extra),
        decrypter: suite.aead_alg.decrypter(aead_key(server_key), server_iv),
    };
    block.zeroize();
    out
}

fn verify_data(master: &[u8; 48], label: &[u8], transcript: &[u8]) -> [u8; 12] {
    let suite = parts();
    let hash = suite.common.hash_provider.hash(transcript);
    let mut out = [0u8; 12];
    suite
        .prf_provider
        .for_secret(&mut out, master, label, hash.as_ref());
    out
}

fn seal(
    encrypter: &mut dyn MessageEncrypter,
    seq: u64,
    kind: ContentType,
    data: &[u8],
) -> io::Result<Vec<u8>> {
    encrypter
        .encrypt(
            OutboundPlainMessage {
                typ: kind,
                version: ProtocolVersion::TLSv1_2,
                payload: OutboundChunks::Single(data),
            },
            seq,
        )
        .map(|m| m.encode())
        .map_err(tls)
}

fn open(
    decrypter: &mut dyn MessageDecrypter,
    seq: u64,
    kind: u8,
    body: &mut [u8],
) -> io::Result<Vec<u8>> {
    let plain = decrypter
        .decrypt(
            InboundOpaqueMessage::new(ContentType::from(kind), ProtocolVersion::TLSv1_2, body),
            seq,
        )
        .map_err(tls)?;
    if plain.payload.len() > MAX_PLAIN {
        return Err(bad("the peer sent a record that is too long"));
    }
    Ok(plain.payload.to_vec())
}

/// Does the handshake on `tcp` and returns the stream of the connection's
/// plain data. Dropping (or shutting down) the stream closes the
/// connection, with the notice TLS asks for.
pub async fn connect(
    mut tcp: TcpStream,
    name: ServerName<'static>,
    verifier: Arc<dyn ServerCertVerifier>,
) -> io::Result<DuplexStream> {
    let mut client_random = [0u8; 32];
    random(&mut client_random)?;
    let mut messages = Messages {
        pending: Vec::new(),
        transcript: Vec::new(),
    };
    let hello = client_hello(&client_random, &name);
    messages.transcript.extend_from_slice(&hello);
    tcp.write_all(&record(RECORD_HANDSHAKE, &hello)).await?;

    let hello = match messages.next(&mut tcp).await? {
        (SERVER_HELLO, body) => server_hello(&body)?,
        _ => return Err(bad("the peer did not answer the handshake with its hello")),
    };
    let chain = match messages.next(&mut tcp).await? {
        (CERTIFICATE, body) => certificates(&body)?,
        // A key exchange message here means another method than the one
        // offered.
        _ => return Err(bad("the peer did not present its certificate")),
    };
    match messages.next(&mut tcp).await? {
        (SERVER_HELLO_DONE, body) if body.is_empty() => {}
        _ => {
            return Err(bad(
                "the peer asked for something this connection does not do \
                 (a client certificate, or another key exchange)",
            ));
        }
    }
    if !messages.pending.is_empty() {
        return Err(bad("the peer sent more than its part of the handshake"));
    }
    // Is this the server the user trusts? Asked before it is sent anything.
    verifier
        .verify_server_cert(&chain[0], &chain[1..], &name, &[], UnixTime::now())
        .map_err(tls)?;

    let mut secret = [0u8; 48];
    random(&mut secret)?;
    secret[..2].copy_from_slice(&TLS12);
    let encrypted = encrypt_for(&chain[0], &secret)?;
    let mut body = (encrypted.len() as u16).to_be_bytes().to_vec();
    body.extend_from_slice(&encrypted);
    let exchange = message(CLIENT_KEY_EXCHANGE, &body);
    messages.transcript.extend_from_slice(&exchange);
    let mut keys = keys(&mut secret, &hello, &client_random, &messages.transcript);

    let finished = message(
        FINISHED,
        &verify_data(&keys.master, b"client finished", &messages.transcript),
    );
    messages.transcript.extend_from_slice(&finished);
    let mut out = record(RECORD_HANDSHAKE, &exchange);
    out.extend_from_slice(&record(RECORD_CCS, &[1]));
    out.extend_from_slice(&seal(
        keys.encrypter.as_mut(),
        0,
        ContentType::Handshake,
        &finished,
    )?);
    tcp.write_all(&out).await?;

    match read_record(&mut tcp).await? {
        (RECORD_CCS, body) if body == [1] => {}
        (RECORD_ALERT, body) => return Err(alert(&body)),
        _ => return Err(bad("the peer did not switch to the keys of the connection")),
    }
    let expected = message(
        FINISHED,
        &verify_data(&keys.master, b"server finished", &messages.transcript),
    );
    let theirs = match read_record(&mut tcp).await? {
        (RECORD_HANDSHAKE, mut body) => {
            open(keys.decrypter.as_mut(), 0, RECORD_HANDSHAKE, &mut body)?
        }
        (RECORD_ALERT, body) => return Err(alert(&body)),
        _ => return Err(bad("the peer did not finish the handshake")),
    };
    // Only the owner of the certificate's key could compute this.
    if !equal(&theirs, &expected) {
        return Err(tls(rustls::Error::DecryptError));
    }
    keys.master.zeroize();
    Ok(carry(tcp, keys.encrypter, keys.decrypter))
}

/// Carries the plain data of an established connection between the socket
/// and the stream the caller gets.
fn carry(
    tcp: TcpStream,
    mut encrypter: Box<dyn MessageEncrypter>,
    mut decrypter: Box<dyn MessageDecrypter>,
) -> DuplexStream {
    let (ours, theirs) = tokio::io::duplex(4 * MAX_PLAIN);
    let (mut plain_in, mut plain_out) = tokio::io::split(theirs);
    let (mut from_peer, mut to_peer) = tcp.into_split();
    let (left, mut leaving) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_PLAIN];
        let mut seq = 1u64;
        loop {
            let n = match plain_in.read(&mut buf).await {
                Ok(n) if n > 0 => n,
                _ => break,
            };
            let Ok(sealed) = seal(
                encrypter.as_mut(),
                seq,
                ContentType::ApplicationData,
                &buf[..n],
            ) else {
                break;
            };
            seq += 1;
            if to_peer.write_all(&sealed).await.is_err() {
                break;
            }
        }
        // "This side is done": a warning-level close notice.
        if let Ok(bye) = seal(encrypter.as_mut(), seq, ContentType::Alert, &[1, 0]) {
            let _ = to_peer.write_all(&bye).await;
        }
        let _ = to_peer.shutdown().await;
        let _ = left.send(());
    });
    tokio::spawn(async move {
        let mut seq = 1u64;
        loop {
            let read = tokio::select! {
                r = read_record(&mut from_peer) => r,
                _ = &mut leaving => break,
            };
            let Ok((kind, mut body)) = read else { break };
            let plain = match open(decrypter.as_mut(), seq, kind, &mut body) {
                Ok(plain) => plain,
                Err(e) => {
                    tracing::warn!(error = %e, "TLS with RSA key exchange: a record of the peer was refused; connection closed");
                    break;
                }
            };
            seq += 1;
            match kind {
                RECORD_DATA => {
                    if plain_out.write_all(&plain).await.is_err() {
                        break;
                    }
                }
                // A request to negotiate again is not followed; the peer
                // may go on or leave.
                RECORD_HANDSHAKE if plain.first() == Some(&HELLO_REQUEST) => {}
                // A close notice, or an error: either way the end.
                _ => break,
            }
        }
        let _ = plain_out.shutdown().await;
    });
    ours
}
