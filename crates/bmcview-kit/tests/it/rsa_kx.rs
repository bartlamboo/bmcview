//! TLS 1.2 with RSA key exchange against the reference implementation:
//! every test here talks to `openssl s_server`, told to offer nothing but
//! that key exchange. Linux only, where the program is part of the system;
//! without it these tests fail, they do not pass by skipping.

use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use bmcview_driver_api::{ErrorKind, Target, Trust};
use bmcview_kit::net;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

/// Accepts the one certificate with this SHA-256, like a pin.
#[derive(Debug)]
struct OneCertificate(Vec<u8>);

impl ServerCertVerifier for OneCertificate {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if Sha256::digest(end_entity.as_ref()).as_slice() == self.0 {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

struct Pinned(Arc<OneCertificate>);

impl Trust for Pinned {
    fn tls_config(&self, _: &str, _: u16) -> Arc<rustls::ClientConfig> {
        Arc::new(
            rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(self.0.clone())
            .with_no_client_auth(),
        )
    }

    fn verifier(&self, _: &str, _: u16) -> Option<Arc<dyn ServerCertVerifier>> {
        Some(self.0.clone())
    }
}

/// `openssl s_server` on a port of its own, echoing every line reversed.
struct Server {
    port: u16,
    /// SHA-256 of its certificate.
    fingerprint: Vec<u8>,
    child: std::process::Child,
    _dir: tempfile::TempDir,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Server {
    /// `ciphers` in OpenSSL's notation; `extra` are more arguments.
    async fn start(key_bits: u32, ciphers: &str, extra: &[&str]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = |name: &str| dir.path().join(name).to_str().unwrap().to_owned();
        let made = std::process::Command::new("openssl")
            .args(["req", "-x509", "-newkey", &format!("rsa:{key_bits}")])
            .args(["-nodes", "-days", "2", "-subj", "/CN=localhost"])
            .args(["-keyout", &path("key.pem"), "-out", &path("cert.pem")])
            .stderr(Stdio::null())
            .status()
            .expect("these tests need the openssl program");
        assert!(made.success(), "openssl req");
        let der = std::process::Command::new("openssl")
            .args(["x509", "-in", &path("cert.pem"), "-outform", "DER"])
            .output()
            .unwrap()
            .stdout;
        assert!(!der.is_empty());
        let port = {
            let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            free.local_addr().unwrap().port()
        };
        let child = std::process::Command::new("openssl")
            .args(["s_server", "-accept", &format!("127.0.0.1:{port}")])
            .args(["-key", &path("key.pem"), "-cert", &path("cert.pem")])
            .args(["-tls1_2", "-cipher", &format!("{ciphers}:@SECLEVEL=0")])
            .args(["-rev", "-quiet"])
            .args(extra)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let server = Self {
            port,
            fingerprint: Sha256::digest(&der).to_vec(),
            child,
            _dir: dir,
        };
        for _ in 0..200 {
            if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                return server;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!("openssl s_server did not start listening");
    }

    fn target(&self) -> Target {
        self.target_at(self.port)
    }

    fn target_at(&self, port: u16) -> Target {
        Target::new(
            "127.0.0.1",
            port,
            Arc::new(Pinned(Arc::new(OneCertificate(self.fingerprint.clone())))),
        )
    }
}

const RSA_ONLY: &str = "AES256-GCM-SHA384";

/// Sends a line and expects it back reversed.
async fn echo(stream: net::Secure, lines: &[String]) {
    let (read, mut write) = tokio::io::split(stream);
    let mut read = BufReader::new(read);
    for line in lines {
        write
            .write_all(format!("{line}\n").as_bytes())
            .await
            .unwrap();
        // A long line comes back in the pieces the server read it in.
        let mut back = String::new();
        while back.len() < line.len() {
            let mut piece = String::new();
            let n = tokio::time::timeout(Duration::from_secs(10), read.read_line(&mut piece))
                .await
                .expect("an answer")
                .unwrap();
            assert!(n > 0, "the server hung up");
            back.push_str(piece.trim_end_matches('\n'));
        }
        let expected: String = line.chars().rev().collect();
        assert!(
            back == expected,
            "{} bytes back for {}",
            back.len(),
            line.len()
        );
    }
}

fn lines() -> Vec<String> {
    vec![
        "hello".to_owned(),
        // More than one record's worth in each direction. One letter:
        // the server reverses what it reads piece by piece.
        "x".repeat(40_000),
        "bye".to_owned(),
    ]
}

#[tokio::test]
async fn a_server_with_only_rsa_key_exchange_is_reached_and_data_flows_both_ways() {
    let server = Server::start(2048, RSA_ONLY, &[]).await;
    let stream = net::dial_tls(&server.target(), server.port).await.unwrap();
    assert!(
        matches!(stream, net::Secure::RsaKeyExchange(_)),
        "the library cannot have made this connection"
    );
    echo(stream, &lines()).await;
}

/// The firmware this exists for has no extended master secret: the other
/// way to derive the keys.
#[tokio::test]
async fn a_server_without_extended_master_secret_is_reached_too() {
    let server = Server::start(2048, RSA_ONLY, &["-no_ems", "-no_ticket"]).await;
    let stream = net::dial_tls(&server.target(), server.port).await.unwrap();
    assert!(matches!(stream, net::Secure::RsaKeyExchange(_)));
    echo(stream, &lines()).await;
}

#[tokio::test]
async fn a_server_with_a_better_key_exchange_gets_the_library() {
    let server = Server::start(2048, "ECDHE-RSA-AES256-GCM-SHA384:AES256-GCM-SHA384", &[]).await;
    let stream = net::dial_tls(&server.target(), server.port).await.unwrap();
    assert!(matches!(stream, net::Secure::Tls(_)));
    echo(stream, &lines()).await;
}

#[tokio::test]
async fn another_certificate_than_the_trusted_one_is_refused() {
    let server = Server::start(2048, RSA_ONLY, &[]).await;
    let mut target = server.target();
    target.trust = Arc::new(Pinned(Arc::new(OneCertificate(vec![0; 32]))));
    let err = net::dial_tls(&target, server.port).await.err().unwrap();
    assert_eq!(err.kind, ErrorKind::Certificate, "{err}");
}

#[tokio::test]
async fn a_trust_source_without_a_check_of_its_own_does_not_get_this_handshake() {
    struct LibraryOnly(Pinned);
    impl Trust for LibraryOnly {
        fn tls_config(&self, host: &str, port: u16) -> Arc<rustls::ClientConfig> {
            self.0.tls_config(host, port)
        }
    }
    let server = Server::start(2048, RSA_ONLY, &[]).await;
    let mut target = server.target();
    target.trust = Arc::new(LibraryOnly(Pinned(Arc::new(OneCertificate(
        server.fingerprint.clone(),
    )))));
    let err = net::dial_tls(&target, server.port).await.err().unwrap();
    assert_eq!(err.kind, ErrorKind::Unsupported, "{err}");
}

#[tokio::test]
async fn a_key_under_2048_bits_is_refused() {
    let server = Server::start(1024, RSA_ONLY, &[]).await;
    let err = net::dial_tls(&server.target(), server.port)
        .await
        .err()
        .unwrap();
    assert!(err.to_string().contains("1024 bits"), "{err}");
}

/// CBC with SHA-1 and nothing else: still no connection, and the message
/// of the first refusal.
#[tokio::test]
async fn a_server_with_only_cbc_is_not_reached() {
    let server = Server::start(2048, "AES128-SHA", &[]).await;
    let err = net::dial_tls(&server.target(), server.port)
        .await
        .err()
        .unwrap();
    assert_eq!(err.kind, ErrorKind::Unsupported, "{err}");
    assert!(err.to_string().contains(net::NO_COMMON_ENCRYPTION), "{err}");
}

/// What to change in the bytes from the server on their way to the client.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Tamper {
    /// A byte of the server's random number, in its hello.
    ServerRandom,
    /// The server's Finished message: the first record after its change
    /// of keys.
    Finished,
    /// The first record of application data.
    Data,
}

/// A relay in front of `port` that flips one bit, once.
async fn tampering(port: u16, what: Tamper) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let front = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        // The connection the library tries first passes untouched (it ends
        // in the hello); every connection gets the same treatment.
        while let Ok((client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let server = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                let (mut from_client, mut to_client) = client.into_split();
                let (mut from_server, mut to_server) = server.into_split();
                tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut from_client, &mut to_server).await;
                    let _ = to_server.shutdown().await;
                });
                let mut done = false;
                let mut after_ccs = false;
                let mut first = true;
                loop {
                    let mut head = [0u8; 5];
                    if from_server.read_exact(&mut head).await.is_err() {
                        break;
                    }
                    let mut body = vec![0u8; usize::from(u16::from_be_bytes([head[3], head[4]]))];
                    if from_server.read_exact(&mut body).await.is_err() {
                        break;
                    }
                    let hit = !done
                        && match what {
                            Tamper::ServerRandom => first && head[0] == 22 && body[0] == 2,
                            Tamper::Finished => after_ccs && head[0] == 22,
                            Tamper::Data => head[0] == 23,
                        };
                    if hit {
                        // In the hello: the 10th byte of the random. In an
                        // encrypted record: a byte of the ciphertext.
                        body[16] ^= 0x01;
                        done = true;
                    }
                    first = false;
                    after_ccs |= head[0] == 20;
                    if to_client.write_all(&head).await.is_err()
                        || to_client.write_all(&body).await.is_err()
                    {
                        break;
                    }
                }
                let _ = to_client.shutdown().await;
            });
        }
    });
    front
}

/// A changed handshake is noticed before any data is exchanged: the two
/// sides do not arrive at the same keys, or the Finished does not match.
#[tokio::test]
async fn a_changed_handshake_is_refused() {
    let server = Server::start(2048, RSA_ONLY, &[]).await;
    for what in [Tamper::ServerRandom, Tamper::Finished] {
        let front = tampering(server.port, what).await;
        let err = net::dial_tls(&server.target_at(front), front)
            .await
            .err()
            .unwrap_or_else(|| panic!("{what:?}: connected"));
        assert_eq!(err.kind, ErrorKind::Protocol, "{what:?}: {err}");
    }
}

/// A changed record of data never reaches the reader: the stream ends.
#[tokio::test]
async fn changed_data_is_not_delivered() {
    let server = Server::start(2048, RSA_ONLY, &[]).await;
    let front = tampering(server.port, Tamper::Data).await;
    let mut stream = net::dial_tls(&server.target_at(front), front)
        .await
        .unwrap();
    stream.write_all(b"hello\n").await.unwrap();
    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut got))
        .await
        .expect("the stream ends")
        .unwrap();
    assert!(got.is_empty(), "{got:?}");
}
