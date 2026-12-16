//! TOFU against a real TLS server on localhost: the verdicts must come from an
//! actual handshake, not from calling the verifier by hand.

use std::sync::Arc;
use std::time::Duration;

use bmcview_core::tofu::{self, PinStore, Verdict};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct Identity {
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
}

fn identity() -> Identity {
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    Identity {
        cert: ck.cert.der().clone(),
        key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der())),
    }
}

/// Serves TLS with `id`; answers every completed handshake with "ok".
async fn serve(id: &Identity) -> u16 {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![id.cert.clone()], id.key.clone_key())
        .unwrap();
    serve_config(config).await
}

async fn serve_config(config: rustls::ServerConfig) -> u16 {
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let _ = tls.write_all(b"ok").await;
                    let _ = tls.shutdown().await;
                }
            });
        }
    });
    port
}

const T: Duration = Duration::from_secs(5);

#[tokio::test]
async fn first_contact_is_refused_then_trusted_after_pinning() {
    let id = identity();
    let port = serve(&id).await;
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("known_hosts.toml");
    let pins = Arc::new(PinStore::load(&file).unwrap());
    let expected = tofu::fingerprint(id.cert.as_ref());

    let v = tofu::check(pins.clone(), "localhost", port, T)
        .await
        .unwrap();
    assert_eq!(
        v,
        Verdict::NewCertificate {
            fingerprint: expected.clone()
        }
    );
    // Nothing is pinned by merely looking.
    assert_eq!(pins.get(&tofu::endpoint("localhost", port)), None);

    pins.trust(&tofu::endpoint("localhost", port), &expected)
        .unwrap();
    let v = tofu::check(pins.clone(), "localhost", port, T)
        .await
        .unwrap();
    assert_eq!(
        v,
        Verdict::Trusted {
            fingerprint: expected.clone()
        }
    );

    // The pin survives a restart.
    let reloaded = Arc::new(PinStore::load(&file).unwrap());
    let v = tofu::check(reloaded, "localhost", port, T).await.unwrap();
    assert!(matches!(v, Verdict::Trusted { .. }));
}

#[tokio::test]
async fn a_different_certificate_on_a_pinned_endpoint_is_refused() {
    let old = identity();
    let new = identity();
    let port = serve(&new).await;
    let pins = Arc::new(PinStore::in_memory());
    let ep = tofu::endpoint("localhost", port);
    pins.trust(&ep, &tofu::fingerprint(old.cert.as_ref()))
        .unwrap();

    let v = tofu::check(pins.clone(), "localhost", port, T)
        .await
        .unwrap();
    assert_eq!(
        v,
        Verdict::CertificateChanged {
            pinned: tofu::fingerprint(old.cert.as_ref()),
            presented: tofu::fingerprint(new.cert.as_ref()),
        }
    );

    // "Trust again" replaces the pin.
    pins.trust(&ep, &tofu::fingerprint(new.cert.as_ref()))
        .unwrap();
    let v = tofu::check(pins, "localhost", port, T).await.unwrap();
    assert!(matches!(v, Verdict::Trusted { .. }));
}

/// The refusal must really stop the connection: with an unpinned certificate
/// no application byte may be exchanged.
#[tokio::test]
async fn refused_handshake_carries_no_application_data() {
    let id = identity();
    let port = serve(&id).await;
    let pins = Arc::new(PinStore::in_memory());
    let ep = tofu::endpoint("localhost", port);
    let (config, cell) = tofu::client_config(pins.clone(), &ep);
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let result = tokio_rustls::TlsConnector::from(config)
        .connect(name, tcp)
        .await;
    assert!(result.is_err());
    assert!(matches!(cell.get(), Some(Verdict::NewCertificate { .. })));

    // Same server, now pinned: data flows.
    pins.trust(&ep, &tofu::fingerprint(id.cert.as_ref()))
        .unwrap();
    let (config, _) = tofu::client_config(pins, &ep);
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
    let mut tls = tokio_rustls::TlsConnector::from(config)
        .connect(name, tcp)
        .await
        .unwrap();
    let mut buf = Vec::new();
    tls.read_to_end(&mut buf).await.unwrap();
    assert_eq!(buf, b"ok");
}

/// A pin for one endpoint must not vouch for another endpoint that presents
/// the same certificate.
#[tokio::test]
async fn pins_are_per_endpoint() {
    let id = identity();
    let a = serve(&id).await;
    let b = serve(&id).await;
    let pins = Arc::new(PinStore::in_memory());
    pins.trust(
        &tofu::endpoint("localhost", a),
        &tofu::fingerprint(id.cert.as_ref()),
    )
    .unwrap();
    let v = tofu::check(pins, "localhost", b, T).await.unwrap();
    assert!(matches!(v, Verdict::NewCertificate { .. }));
}

#[tokio::test]
async fn unreachable_endpoint_is_an_error_not_a_verdict() {
    let port = bmcview_kit::testkit::vacant_port();
    let err = tofu::check(Arc::new(PinStore::in_memory()), "127.0.0.1", port, T)
        .await
        .unwrap_err();
    assert!(matches!(err, tofu::TofuError::Connect { .. }), "{err}");
}

#[test]
fn fingerprint_format() {
    let fp = tofu::fingerprint(b"abc");
    assert_eq!(
        fp,
        "BA:78:16:BF:8F:01:CF:EA:41:41:40:DE:5D:AE:22:23:B0:03:61:A3:96:17:7A:9C:B4:10:FF:61:F2:00:15:AD"
    );
}

// ---- RSA keys below 2048 bits (old BMCs) ---------------------------------

mod small_rsa {
    use super::*;
    use rsa::pkcs1::EncodeRsaPublicKey;
    use rsa::sha2::Sha256;
    use rustls::SignatureScheme;

    /// An RSA key the TLS library itself can neither sign nor verify with.
    #[derive(Debug, Clone)]
    pub struct Key {
        key: rsa::PrivateKey,
        public_der: Vec<u8>,
        /// Signs something else than asked: a server without the private key.
        forge: bool,
    }

    impl Key {
        pub fn new(bits: usize) -> Self {
            let key = rsa::PrivateKey::new(&mut getrandom::SysRng, bits).unwrap();
            let public_der = key
                .to_public_key()
                .to_pkcs1_der()
                .unwrap()
                .as_bytes()
                .to_vec();
            Self {
                key,
                public_der,
                forge: false,
            }
        }
        pub fn forging(mut self) -> Self {
            self.forge = true;
            self
        }
        pub fn self_signed(&self) -> CertificateDer<'static> {
            rcgen::CertificateParams::new(vec!["localhost".to_owned()])
                .unwrap()
                .self_signed(self)
                .unwrap()
                .der()
                .clone()
        }
    }

    impl rcgen::PublicKeyData for Key {
        fn der_bytes(&self) -> &[u8] {
            &self.public_der
        }
        fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
            &rcgen::PKCS_RSA_SHA256
        }
    }

    impl rcgen::SigningKey for Key {
        fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
            Ok(self.key.pkcs1v15_sign::<Sha256>(msg).unwrap())
        }
    }

    #[derive(Debug)]
    struct Signer(Key, SignatureScheme);

    impl rustls::sign::Signer for Signer {
        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
            let message = if self.0.forge {
                b"something else".as_slice()
            } else {
                message
            };
            Ok(match self.1 {
                SignatureScheme::RSA_PSS_SHA256 => self.0.key.pss_sign::<Sha256>(message).unwrap(),
                _ => self.0.key.pkcs1v15_sign::<Sha256>(message).unwrap(),
            })
        }
        fn scheme(&self) -> SignatureScheme {
            self.1
        }
    }

    impl rustls::sign::SigningKey for Key {
        fn choose_scheme(
            &self,
            offered: &[SignatureScheme],
        ) -> Option<Box<dyn rustls::sign::Signer>> {
            [
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PKCS1_SHA256,
            ]
            .into_iter()
            .find(|s| offered.contains(s))
            .map(|s| Box::new(Signer(self.clone(), s)) as Box<dyn rustls::sign::Signer>)
        }
        fn algorithm(&self) -> rustls::SignatureAlgorithm {
            rustls::SignatureAlgorithm::RSA
        }
    }

    pub async fn serve(
        key: &Key,
        cert: CertificateDer<'static>,
        version: &'static rustls::SupportedProtocolVersion,
    ) -> u16 {
        serve_with(key, cert, version, rustls::crypto::ring::default_provider()).await
    }

    pub async fn serve_with(
        key: &Key,
        cert: CertificateDer<'static>,
        version: &'static rustls::SupportedProtocolVersion,
        provider: rustls::crypto::CryptoProvider,
    ) -> u16 {
        let certified = rustls::sign::CertifiedKey::new(vec![cert], Arc::new(key.clone()));
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[version])
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(certified)));
        super::serve_config(config).await
    }
}

/// Some old BMCs have an RSA 1024 key: the handshake must complete,
/// in both TLS versions, and only for the holder of the private key.
#[tokio::test]
async fn rsa_1024_key_is_accepted_but_its_signature_is_still_checked() {
    for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
        let key = small_rsa::Key::new(1024);
        let cert = key.self_signed();
        let fp = tofu::fingerprint(cert.as_ref());

        let port = small_rsa::serve(&key, cert.clone(), version).await;
        let pins = Arc::new(PinStore::in_memory());
        let v = tofu::check(pins.clone(), "localhost", port, T)
            .await
            .unwrap();
        assert_eq!(
            v,
            Verdict::NewCertificate {
                fingerprint: fp.clone()
            }
        );
        pins.trust(&tofu::endpoint("localhost", port), &fp).unwrap();
        let v = tofu::check(pins, "localhost", port, T).await.unwrap();
        assert_eq!(
            v,
            Verdict::Trusted {
                fingerprint: fp.clone()
            },
            "{version:?}"
        );

        // Same pinned certificate, but the server cannot sign with its key.
        let port = small_rsa::serve(&key.clone().forging(), cert, version).await;
        let pins = Arc::new(PinStore::in_memory());
        pins.trust(&tofu::endpoint("localhost", port), &fp).unwrap();
        let err = tofu::check(pins, "localhost", port, T).await.unwrap_err();
        assert!(
            err.to_string().contains("BadSignature"),
            "{version:?}: {err}"
        );
    }
}

/// A forged signature is refused for ordinary keys too (the library's path).
#[tokio::test]
async fn forged_signature_with_a_2048_bit_key_is_refused() {
    let key = small_rsa::Key::new(2048);
    let cert = key.self_signed();
    let fp = tofu::fingerprint(cert.as_ref());
    let port = small_rsa::serve(
        &key.clone().forging(),
        cert.clone(),
        &rustls::version::TLS12,
    )
    .await;
    let pins = Arc::new(PinStore::in_memory());
    pins.trust(&tofu::endpoint("localhost", port), &fp).unwrap();
    assert!(
        tofu::check(pins.clone(), "localhost", port, T)
            .await
            .is_err()
    );
    // …and the honest one is accepted, so the refusal above is about the signature.
    let port = small_rsa::serve(&key, cert, &rustls::version::TLS12).await;
    pins.trust(&tofu::endpoint("localhost", port), &fp).unwrap();
    assert!(matches!(
        tofu::check(pins, "localhost", port, T).await.unwrap(),
        Verdict::Trusted { .. }
    ));
}

/// The certificate dialog warns about a weak key: the check must say so for
/// a 1024-bit key (new and trusted alike) and stay silent for 2048 bits.
#[tokio::test]
async fn weak_rsa_key_is_reported_with_the_verdict() {
    for (bits, expected) in [(1024, Some(1024)), (2048, None)] {
        let key = small_rsa::Key::new(bits);
        let cert = key.self_signed();
        let fp = tofu::fingerprint(cert.as_ref());
        let port = small_rsa::serve(&key, cert, &rustls::version::TLS12).await;
        let pins = Arc::new(PinStore::in_memory());

        let new = tofu::check_details(pins.clone(), "localhost", port, T)
            .await
            .unwrap();
        assert!(matches!(new.verdict, Verdict::NewCertificate { .. }));
        assert_eq!(new.weak_rsa_bits, expected, "{bits}-bit key, unpinned");

        pins.trust(&tofu::endpoint("localhost", port), &fp).unwrap();
        let trusted = tofu::check_details(pins, "localhost", port, T)
            .await
            .unwrap();
        assert!(matches!(trusted.verdict, Verdict::Trusted { .. }));
        assert_eq!(trusted.weak_rsa_bits, expected, "{bits}-bit key, pinned");
    }
}

// ---- TLS 1.2 without elliptic curves (older BMCs) -------------------------

mod without_curves {
    use super::*;
    use bmcview_core::dhe;
    use rustls::crypto::{CryptoProvider, SupportedKxGroup};
    use rustls::pki_types::ServerName;
    use rustls::{CipherSuite, ClientConfig};

    /// A provider that can do nothing but one DHE suite in one group: what
    /// a server without elliptic curves offers.
    fn dhe_only(suite: usize, group: &'static dyn SupportedKxGroup) -> CryptoProvider {
        let mut provider = rustls::crypto::ring::default_provider();
        provider.cipher_suites = vec![dhe::suites()[suite]];
        provider.kx_groups = vec![group];
        provider
    }

    /// The client of bmcview 0.1.7: the stock provider, same verifier.
    fn stock_client(pins: Arc<PinStore>, endpoint: &str) -> Arc<ClientConfig> {
        let (ours, _) = tofu::client_config(pins, endpoint);
        let mut config =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(NoCheck::new())
                .with_no_client_auth();
        config.alpn_protocols = ours.alpn_protocols.clone();
        Arc::new(config)
    }

    /// Accepts any certificate: for the twin that must fail before the
    /// certificate is even looked at.
    #[derive(Debug)]
    struct NoCheck(Arc<CryptoProvider>);

    impl NoCheck {
        fn new() -> Arc<Self> {
            Arc::new(Self(Arc::new(rustls::crypto::ring::default_provider())))
        }
    }

    impl rustls::client::danger::ServerCertVerifier for NoCheck {
        fn verify_server_cert(
            &self,
            _: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                m,
                c,
                d,
                &self.0.signature_verification_algorithms,
            )
        }
        fn verify_tls13_signature(
            &self,
            m: &[u8],
            c: &CertificateDer<'_>,
            d: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                m,
                c,
                d,
                &self.0.signature_verification_algorithms,
            )
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }

    /// Handshake, optionally a request, and everything the server says.
    async fn talk(
        config: Arc<ClientConfig>,
        port: u16,
        request: &[u8],
    ) -> std::io::Result<(CipherSuite, String)> {
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
        let name = ServerName::try_from("localhost").unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(config)
            .connect(name, tcp)
            .await?;
        let suite = tls.get_ref().1.negotiated_cipher_suite().unwrap().suite();
        tls.write_all(request).await?;
        let mut said = Vec::new();
        // A server that closes without a close_notify still said it all.
        let _ = tls.read_to_end(&mut said).await;
        Ok((suite, String::from_utf8_lossy(&said).into_owned()))
    }

    fn alert(e: &std::io::Error) -> Option<rustls::AlertDescription> {
        match e.get_ref()?.downcast_ref::<rustls::Error>()? {
            rustls::Error::AlertReceived(a) => Some(*a),
            _ => None,
        }
    }

    const SUITES: [CipherSuite; 2] = [
        CipherSuite::TLS_DHE_RSA_WITH_AES_256_GCM_SHA384,
        CipherSuite::TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
    ];

    /// Every group and both suites, against a server that has nothing
    /// else; and the client of 0.1.7 is turned away by that same server,
    /// with the alert seen in the field.
    #[tokio::test]
    async fn a_server_with_only_dhe_is_reached_in_every_group() {
        let key = small_rsa::Key::new(2048);
        let cert = key.self_signed();
        let fp = tofu::fingerprint(cert.as_ref());
        for (n, group) in dhe::groups().enumerate() {
            let suite = n % 2;
            let port = small_rsa::serve_with(
                &key,
                cert.clone(),
                &rustls::version::TLS12,
                dhe_only(suite, group),
            )
            .await;
            let ep = tofu::endpoint("localhost", port);
            let pins = Arc::new(PinStore::in_memory());
            pins.trust(&ep, &fp).unwrap();

            let (config, _) = tofu::client_config(pins.clone(), &ep);
            let (got, said) = talk(config, port, b"").await.expect("the handshake");
            assert_eq!(got, SUITES[suite], "{:?}", group.name());
            assert_eq!(said, "ok", "{:?}: data arrives intact", group.name());

            let before = talk(stock_client(pins, &ep), port, b"").await.unwrap_err();
            assert_eq!(
                alert(&before),
                Some(rustls::AlertDescription::HandshakeFailure),
                "{:?}: {before}",
                group.name()
            );
        }
    }

    /// The certificate rules are the same as with elliptic curves: unknown
    /// is refused, pinned is trusted, another certificate is a change, and
    /// parameters signed by someone without the key are refused.
    #[tokio::test]
    async fn the_pin_check_holds_with_dhe() {
        let group = dhe::groups().next().unwrap();
        let key = small_rsa::Key::new(2048);
        let cert = key.self_signed();
        let fp = tofu::fingerprint(cert.as_ref());
        let tls12 = &rustls::version::TLS12;
        let port = small_rsa::serve_with(&key, cert.clone(), tls12, dhe_only(1, group)).await;
        let ep = tofu::endpoint("localhost", port);
        let pins = Arc::new(PinStore::in_memory());

        let new = tofu::check(pins.clone(), "localhost", port, T)
            .await
            .unwrap();
        assert_eq!(
            new,
            Verdict::NewCertificate {
                fingerprint: fp.clone()
            }
        );
        let (config, _) = tofu::client_config(pins.clone(), &ep);
        assert!(talk(config, port, b"").await.is_err(), "unknown: no data");

        pins.trust(&ep, &fp).unwrap();
        assert!(matches!(
            tofu::check(pins.clone(), "localhost", port, T)
                .await
                .unwrap(),
            Verdict::Trusted { .. }
        ));

        let other = small_rsa::Key::new(2048);
        let port2 =
            small_rsa::serve_with(&other, other.self_signed(), tls12, dhe_only(1, group)).await;
        pins.trust(&tofu::endpoint("localhost", port2), &fp)
            .unwrap();
        assert!(matches!(
            tofu::check(pins.clone(), "localhost", port2, T)
                .await
                .unwrap(),
            Verdict::CertificateChanged { .. }
        ));

        let forged =
            small_rsa::serve_with(&key.clone().forging(), cert, tls12, dhe_only(1, group)).await;
        pins.trust(&tofu::endpoint("localhost", forged), &fp)
            .unwrap();
        assert!(
            tofu::check(pins, "localhost", forged, T).await.is_err(),
            "parameters not signed by the certificate's key"
        );
    }

    /// The 1024-bit group of RFC 2409 (Oakley group 2): a safe prime, but
    /// too small and not in the list.
    static OAKLEY_2: [u8; 128] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xc9, 0x0f, 0xda, 0xa2, 0x21, 0x68, 0xc2,
        0x34, 0xc4, 0xc6, 0x62, 0x8b, 0x80, 0xdc, 0x1c, 0xd1, 0x29, 0x02, 0x4e, 0x08, 0x8a, 0x67,
        0xcc, 0x74, 0x02, 0x0b, 0xbe, 0xa6, 0x3b, 0x13, 0x9b, 0x22, 0x51, 0x4a, 0x08, 0x79, 0x8e,
        0x34, 0x04, 0xdd, 0xef, 0x95, 0x19, 0xb3, 0xcd, 0x3a, 0x43, 0x1b, 0x30, 0x2b, 0x0a, 0x6d,
        0xf2, 0x5f, 0x14, 0x37, 0x4f, 0xe1, 0x35, 0x6d, 0x6d, 0x51, 0xc2, 0x45, 0xe4, 0x85, 0xb5,
        0x76, 0x62, 0x5e, 0x7e, 0xc6, 0xf4, 0x4c, 0x42, 0xe9, 0xa6, 0x37, 0xed, 0x6b, 0x0b, 0xff,
        0x5c, 0xb6, 0xf4, 0x06, 0xb7, 0xed, 0xee, 0x38, 0x6b, 0xfb, 0x5a, 0x89, 0x9f, 0xa5, 0xae,
        0x9f, 0x24, 0x11, 0x7c, 0x4b, 0x1f, 0xe6, 0x49, 0x28, 0x66, 0x51, 0xec, 0xe6, 0x53, 0x81,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    ];

    /// A server answers with a group that is not in the list. It carries
    /// the code of a listed group, so it is the parameters the client must
    /// go by, not the name. The same server is reachable for a client that
    /// does have the group: the refusal is the client's choice.
    #[tokio::test]
    async fn a_group_outside_the_list_is_refused() {
        static SMALL: dhe::Group = dhe::Group::new(0x01fc, &OAKLEY_2);
        let key = small_rsa::Key::new(2048);
        let cert = key.self_signed();
        let fp = tofu::fingerprint(cert.as_ref());
        let port =
            small_rsa::serve_with(&key, cert, &rustls::version::TLS12, dhe_only(1, &SMALL)).await;
        let ep = tofu::endpoint("localhost", port);
        let pins = Arc::new(PinStore::in_memory());
        pins.trust(&ep, &fp).unwrap();

        let (config, _) = tofu::client_config(pins.clone(), &ep);
        let refused = talk(config, port, b"").await.unwrap_err();
        assert!(
            refused.to_string().contains("SelectedUnofferedKxGroup"),
            "{refused}"
        );
        assert!(tofu::check(pins, "localhost", port, T).await.is_err());

        let mut provider = dhe::provider();
        provider.kx_groups.push(&SMALL);
        let config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(NoCheck::new())
            .with_no_client_auth();
        let (suite, said) = talk(Arc::new(config), port, b"").await.unwrap();
        assert_eq!((suite, said.as_str()), (SUITES[1], "ok"));
    }

    /// A server that offers elliptic curves as well is still served with
    /// them: DHE is the last resort.
    #[tokio::test]
    async fn a_server_with_curves_still_gets_curves() {
        let key = small_rsa::Key::new(2048);
        let cert = key.self_signed();
        let fp = tofu::fingerprint(cert.as_ref());
        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            // The server prefers DHE if the client lets it: DHE comes first.
            let mut provider = dhe::provider();
            provider.cipher_suites.rotate_right(2);
            let port = small_rsa::serve_with(&key, cert.clone(), version, provider).await;
            let ep = tofu::endpoint("localhost", port);
            let pins = Arc::new(PinStore::in_memory());
            pins.trust(&ep, &fp).unwrap();
            let (config, _) = tofu::client_config(pins, &ep);
            let (suite, said) = talk(config, port, b"").await.unwrap();
            assert!(!SUITES.contains(&suite), "{suite:?}");
            assert_eq!(said, "ok");
        }
    }

    /// A peer that ends the handshake with "nothing you offer suits me" is
    /// reported as that, not as something to try again.
    #[tokio::test]
    async fn a_refused_handshake_is_reported_as_no_common_encryption() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut tcp, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut hello = [0u8; 4096];
                    let _ = tcp.read(&mut hello).await;
                    // Alert record, TLS 1.2: fatal, handshake_failure.
                    let _ = tcp.write_all(&[0x15, 3, 3, 0, 2, 2, 40]).await;
                    let _ = tcp.shutdown().await;
                });
            }
        });
        let pins = Arc::new(PinStore::in_memory());
        let e = tofu::check(pins, "localhost", port, T).await.unwrap_err();
        assert!(
            matches!(e, tofu::TofuError::NoCommonEncryption { .. }),
            "{e:?}"
        );
        let text = e.to_string();
        assert!(text.contains("HandshakeFailure"), "{text}");
        assert!(
            text.contains("accepts none of the encryption methods"),
            "{text}"
        );
    }

    /// The same against another TLS implementation, set up like the BMC
    /// this was built for: TLS 1.2, one DHE suite, no extended master
    /// secret, the group from a parameter file.
    #[cfg(target_os = "linux")]
    mod against_openssl {
        use super::*;
        use std::path::Path;
        use std::process::{Child, Command, Stdio};

        struct Server(Child);

        impl Drop for Server {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }

        fn openssl(dir: &Path, args: &[&str]) {
            let out = Command::new("openssl")
                .args(args)
                .current_dir(dir)
                .stdin(Stdio::null())
                .output()
                .expect("this test needs the openssl program");
            assert!(
                out.status.success(),
                "openssl {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }

        async fn start(dir: &Path, group: &str, cipher: &str) -> (Server, u16) {
            let port = {
                let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
                l.local_addr().unwrap().port()
            };
            let params = format!("{group}.pem");
            let accept = format!("127.0.0.1:{port}");
            let child = Command::new("openssl")
                .args([
                    "s_server", "-accept", &accept, "-cert", "cert.pem", "-key", "key.pem",
                    "-dhparam", &params, "-tls1_2", "-no_ems", "-cipher", cipher, "-www",
                ])
                .current_dir(dir)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("this test needs the openssl program");
            let server = Server(child);
            for _ in 0..200 {
                if tokio::net::TcpStream::connect(("127.0.0.1", port))
                    .await
                    .is_ok()
                {
                    return (server, port);
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            panic!("openssl s_server did not start listening");
        }

        #[tokio::test]
        async fn openssl_with_only_dhe_is_reached_in_every_group() {
            let dir = tempfile::tempdir().unwrap();
            let d = dir.path();
            openssl(
                d,
                &[
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-keyout",
                    "key.pem",
                    "-out",
                    "cert.pem",
                    "-subj",
                    "/CN=localhost",
                    "-days",
                    "2",
                ],
            );
            openssl(
                d,
                &[
                    "x509", "-in", "cert.pem", "-outform", "DER", "-out", "cert.der",
                ],
            );
            let fp = tofu::fingerprint(&std::fs::read(d.join("cert.der")).unwrap());
            let request = b"GET / HTTP/1.0\r\n\r\n";
            let groups = [
                "modp_2048",
                "ffdhe2048",
                "modp_3072",
                "ffdhe3072",
                "modp_4096",
                "ffdhe4096",
            ];
            for (n, group) in groups.into_iter().enumerate() {
                let out = format!("{group}.pem");
                let named = format!("group:{group}");
                openssl(
                    d,
                    &[
                        "genpkey",
                        "-genparam",
                        "-algorithm",
                        "DH",
                        "-pkeyopt",
                        &named,
                        "-out",
                        &out,
                    ],
                );
                let (cipher, suite) = [
                    ("DHE-RSA-AES256-GCM-SHA384", SUITES[0]),
                    ("DHE-RSA-AES128-GCM-SHA256", SUITES[1]),
                ][n % 2];
                let (_server, port) = start(d, group, cipher).await;
                let ep = tofu::endpoint("localhost", port);
                let pins = Arc::new(PinStore::in_memory());
                pins.trust(&ep, &fp).unwrap();

                let (config, _) = tofu::client_config(pins.clone(), &ep);
                let (got, page) = talk(config, port, request)
                    .await
                    .unwrap_or_else(|e| panic!("{group}: {e}"));
                assert_eq!(got, suite, "{group}");
                // The server's own account of the connection, decrypted.
                assert!(
                    page.contains(&format!("Cipher is {cipher}")),
                    "{group}: {page}"
                );
                assert!(
                    page.contains("Extended master secret: no"),
                    "{group}: {page}"
                );

                let before = talk(stock_client(pins, &ep), port, request)
                    .await
                    .unwrap_err();
                assert_eq!(
                    alert(&before),
                    Some(rustls::AlertDescription::HandshakeFailure),
                    "{group}: {before}"
                );
            }
        }
    }
}
