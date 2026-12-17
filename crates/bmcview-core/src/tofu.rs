//! Certificate trust on first use (DECISIONS D-003).
//!
//! BMCs present self-signed certificates, so the usual chain and host name
//! checks cannot pass. Instead the SHA-256 of the certificate is pinned per
//! `host:port`:
//!
//! * no pin yet → the handshake is refused and the caller gets
//!   [`Verdict::NewCertificate`] with the fingerprint to show the user;
//! * pin matches → the connection proceeds;
//! * pin differs → refused with [`Verdict::CertificateChanged`].
//!
//! The handshake signature is still verified, so the peer must hold the
//! private key of the pinned certificate.
//!
//! A user may also supply certificate authorities ([`CaBundle`]). That is
//! stricter than a pin, not weaker: a certificate whose chain validates to
//! one of those anchors *and* whose name matches the host is trusted without
//! a pin; anything else falls back to the pin rules above, so it is never
//! trusted silently.
//!
//! Old BMCs carry RSA keys below 2048 bits (1024 has been seen), which
//! the TLS library's own verifier rejects outright. For those the signature is
//! verified here instead (DECISIONS D-012); it is never skipped.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bmcview_driver_api::{ErrorKind, Proxy, Target};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::paths::write_atomic;

/// `AB:CD:…` (32 bytes), the form shown to the user and stored on disk.
pub fn fingerprint(cert_der: &[u8]) -> String {
    let digest = Sha256::digest(cert_der);
    let hex = hex::encode_upper(digest);
    hex.as_bytes()
        .chunks(2)
        .map(|pair| std::str::from_utf8(pair).unwrap())
        .collect::<Vec<_>>()
        .join(":")
}

/// The key a pin is stored under.
pub fn endpoint(host: &str, port: u16) -> String {
    format!("{}:{port}", host.to_ascii_lowercase())
}

#[derive(Debug, thiserror::Error)]
pub enum TofuError {
    #[error("cannot read {path}: {message}")]
    Load { path: String, message: String },
    #[error("cannot save {path}: {source}")]
    Save {
        path: String,
        source: std::io::Error,
    },
    #[error("{0:?} is not a valid host name or IP address")]
    BadHost(String),
    #[error("cannot connect to {endpoint}: {source}")]
    Connect {
        endpoint: String,
        source: std::io::Error,
    },
    #[error("no answer from {endpoint} within {seconds} s")]
    Timeout { endpoint: String, seconds: u64 },
    #[error("TLS handshake with {endpoint} failed: {message}")]
    Tls { endpoint: String, message: String },
    /// The peer ended the handshake because nothing offered suits it (see
    /// `bmcview_kit::net::is_refused_handshake`). Not worth a retry.
    #[error(
        "TLS handshake with {endpoint} failed: {message}. {}",
        bmcview_kit::net::NO_COMMON_ENCRYPTION
    )]
    NoCommonEncryption { endpoint: String, message: String },
    /// The proxy on the way refused or misbehaved. The message never
    /// contains the proxy password.
    #[error("cannot reach {endpoint}: {message}")]
    Proxy {
        endpoint: String,
        kind: ErrorKind,
        message: String,
    },
    #[error("CA bundle {path}: {message}")]
    CaBundle { path: String, message: String },
}

/// Certificate authorities the user supplied (PEM). See the module text for
/// what they mean.
#[derive(Debug)]
pub struct CaBundle {
    anchors: Vec<CertificateDer<'static>>,
    verifier: Arc<WebPkiServerVerifier>,
}

impl CaBundle {
    /// Parses every certificate in a PEM text. `origin` names it in errors.
    /// A text without a certificate, or with one that cannot be an anchor,
    /// is an error: a bundle that silently holds less than the file is worse
    /// than none.
    pub fn from_pem(pem: &[u8], origin: &str) -> Result<Self, TofuError> {
        use rustls::pki_types::pem::PemObject;
        let bad = |message: String| TofuError::CaBundle {
            path: origin.to_owned(),
            message,
        };
        let anchors = CertificateDer::pem_slice_iter(pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| bad(format!("not valid PEM: {e}")))?;
        Self::from_anchors(anchors).map_err(bad)
    }

    /// Reads a PEM file.
    pub fn load(path: &Path) -> Result<Self, TofuError> {
        let origin = path.display().to_string();
        let pem = std::fs::read(path).map_err(|e| TofuError::CaBundle {
            path: origin.clone(),
            message: e.to_string(),
        })?;
        Self::from_pem(&pem, &origin)
    }

    /// One bundle holding the anchors of all of `bundles`.
    pub fn merged<'a>(bundles: impl IntoIterator<Item = &'a CaBundle>) -> Result<Self, TofuError> {
        let anchors = bundles
            .into_iter()
            .flat_map(|b| b.anchors.iter().cloned())
            .collect();
        Self::from_anchors(anchors).map_err(|message| TofuError::CaBundle {
            path: "(merged)".into(),
            message,
        })
    }

    /// The certificates of an operating system's trust store. Unlike a file
    /// the user wrote, such a store routinely holds a few certificates that
    /// cannot be anchors; they are left out, and `None` is the answer when
    /// nothing usable remains.
    pub fn from_system(certs: impl IntoIterator<Item = Vec<u8>>) -> Option<Self> {
        let usable = certs
            .into_iter()
            .map(CertificateDer::from)
            .filter(|c| rustls::RootCertStore::empty().add(c.clone()).is_ok())
            .collect();
        Self::from_anchors(usable).ok()
    }

    /// The operating system's certificate authorities, or `None` when its
    /// store holds nothing usable. Reads files (or asks the platform's
    /// store): call it off the runtime.
    pub fn system() -> Option<Arc<Self>> {
        let found = rustls_native_certs::load_native_certs();
        for e in &found.errors {
            tracing::debug!(error = %e, "reading the system trust store");
        }
        let bundle = Self::from_system(found.certs.into_iter().map(|c| c.as_ref().to_vec()));
        if bundle.is_none() {
            tracing::warn!("no usable certificate authority in the system trust store");
        }
        bundle.map(Arc::new)
    }

    fn from_anchors(mut anchors: Vec<CertificateDer<'static>>) -> Result<Self, String> {
        anchors.sort_by(|a, b| a.as_ref().cmp(b.as_ref()));
        anchors.dedup();
        if anchors.is_empty() {
            return Err("contains no certificate".into());
        }
        let mut roots = rustls::RootCertStore::empty();
        for (n, anchor) in anchors.iter().enumerate() {
            roots
                .add(anchor.clone())
                .map_err(|e| format!("certificate {} is not usable as an authority: {e}", n + 1))?;
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self { anchors, verifier })
    }

    /// Number of authorities.
    pub fn len(&self) -> usize {
        self.anchors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.anchors.is_empty()
    }

    /// Fingerprints of the authorities, for showing to the user.
    pub fn fingerprints(&self) -> Vec<String> {
        self.anchors
            .iter()
            .map(|a| fingerprint(a.as_ref()))
            .collect()
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PinFile {
    #[serde(default)]
    pins: BTreeMap<String, String>,
}

/// The pinned fingerprints, persisted as `known_hosts.toml`.
#[derive(Debug)]
pub struct PinStore {
    path: Option<PathBuf>,
    pins: Mutex<BTreeMap<String, String>>,
}

impl PinStore {
    pub fn in_memory() -> Self {
        Self {
            path: None,
            pins: Mutex::new(BTreeMap::new()),
        }
    }

    /// Loads the file; a missing file is an empty store.
    pub fn load(path: &Path) -> Result<Self, TofuError> {
        let pins = match std::fs::read_to_string(path) {
            Ok(text) => {
                toml::from_str::<PinFile>(&text)
                    .map_err(|e| TofuError::Load {
                        path: path.display().to_string(),
                        message: e.to_string(),
                    })?
                    .pins
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => {
                return Err(TofuError::Load {
                    path: path.display().to_string(),
                    message: e.to_string(),
                });
            }
        };
        Ok(Self {
            path: Some(path.to_path_buf()),
            pins: Mutex::new(pins),
        })
    }

    pub fn get(&self, endpoint: &str) -> Option<String> {
        self.pins.lock().unwrap().get(endpoint).cloned()
    }

    /// Pins `fingerprint` for `endpoint`, replacing any earlier pin.
    pub fn trust(&self, endpoint: &str, fingerprint: &str) -> Result<(), TofuError> {
        let mut pins = self.pins.lock().unwrap();
        pins.insert(endpoint.to_owned(), fingerprint.to_owned());
        self.save(&pins)
    }

    pub fn forget(&self, endpoint: &str) -> Result<(), TofuError> {
        let mut pins = self.pins.lock().unwrap();
        pins.remove(endpoint);
        self.save(&pins)
    }

    fn save(&self, pins: &BTreeMap<String, String>) -> Result<(), TofuError> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let text = toml::to_string_pretty(&PinFile { pins: pins.clone() })
            .expect("pin file always serialises");
        write_atomic(path, text.as_bytes()).map_err(|source| TofuError::Save {
            path: path.display().to_string(),
            source,
        })
    }
}

/// What the verifier decided about the certificate a server presented.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The certificate matches the pin.
    Trusted { fingerprint: String },
    /// First contact: nothing pinned yet. Refused until the user accepts.
    NewCertificate { fingerprint: String },
    /// The certificate is not the pinned one. Refused.
    CertificateChanged { pinned: String, presented: String },
}

#[derive(Debug, Default)]
struct Seen {
    verdict: Option<Verdict>,
    weak_rsa_bits: Option<usize>,
    by_ca: bool,
}

/// Reads the verdict of the handshake a [`client_config`] was used for.
#[derive(Debug, Clone, Default)]
pub struct VerdictCell(Arc<Mutex<Seen>>);

impl VerdictCell {
    pub fn get(&self) -> Option<Verdict> {
        self.0.lock().unwrap().verdict.clone()
    }

    /// True when the certificate was trusted because it chains to a
    /// user-supplied authority and carries the right name, not by a pin.
    pub fn trusted_by_ca(&self) -> bool {
        self.0.lock().unwrap().by_ca
    }

    /// Size of the presented certificate's RSA key when it is below 2048
    /// bits: such a key is accepted (old BMCs have nothing else) but the user
    /// should be told. `None` = not RSA, or large enough.
    pub fn weak_rsa_bits(&self) -> Option<usize> {
        self.0.lock().unwrap().weak_rsa_bits
    }
}

/// Bits of the certificate's RSA key, if it has one this code can read.
fn rsa_key_bits(cert: &CertificateDer<'_>) -> Option<usize> {
    use rsa::pkcs8::DecodePublicKey;
    use rsa::traits::PublicKeyParts;

    let parsed = rustls::server::ParsedCertificate::try_from(cert).ok()?;
    let key =
        rsa::PublicKey::from_public_key_der(parsed.subject_public_key_info().as_ref()).ok()?;
    Some(key.size() * 8)
}

/// Keys from this size up are the TLS library's business.
const LIBRARY_MIN_RSA_BITS: usize = 2048;

/// Verifies a handshake signature made with an RSA key of 1024..2048 bits.
///
/// `None` when this is not such a key (not RSA, unparsable, or large enough for
/// the library), so the library's own verdict stands.
fn verify_small_rsa(
    message: &[u8],
    cert: &CertificateDer<'_>,
    dss: &DigitallySignedStruct,
    endpoint: &str,
) -> Option<Result<HandshakeSignatureValid, rustls::Error>> {
    use rsa::pkcs8::DecodePublicKey;
    use rsa::sha2::{Sha256, Sha384, Sha512};
    use rsa::traits::PublicKeyParts;

    let spki = rustls::server::ParsedCertificate::try_from(cert)
        .ok()?
        .subject_public_key_info();
    // Refuses anything below `rsa::PublicKey::MIN_SIZE` (1024 bits).
    let key = rsa::PublicKey::from_public_key_der(spki.as_ref()).ok()?;
    let bits = key.size() * 8;
    if bits >= LIBRARY_MIN_RSA_BITS {
        return None;
    }
    let sig = dss.signature();
    let ok = match dss.scheme {
        SignatureScheme::RSA_PKCS1_SHA256 => key.pkcs1v15_verify::<Sha256>(message, sig),
        SignatureScheme::RSA_PKCS1_SHA384 => key.pkcs1v15_verify::<Sha384>(message, sig),
        SignatureScheme::RSA_PKCS1_SHA512 => key.pkcs1v15_verify::<Sha512>(message, sig),
        SignatureScheme::RSA_PSS_SHA256 => key.pss_verify::<Sha256>(message, sig),
        SignatureScheme::RSA_PSS_SHA384 => key.pss_verify::<Sha384>(message, sig),
        SignatureScheme::RSA_PSS_SHA512 => key.pss_verify::<Sha512>(message, sig),
        _ => return None,
    };
    Some(match ok {
        Ok(()) => {
            tracing::warn!(endpoint, bits, "BMC uses a weak RSA key");
            Ok(HandshakeSignatureValid::assertion())
        }
        Err(_) => Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::BadSignature,
        )),
    })
}

#[derive(Debug)]
struct TofuVerifier {
    pins: Arc<PinStore>,
    endpoint: String,
    provider: Arc<CryptoProvider>,
    verdict: VerdictCell,
    anchors: Option<Arc<CaBundle>>,
    other_port: Option<OtherPort>,
}

/// The ports of one BMC, besides its web port, that refused a certificate
/// since the last look.
#[derive(Debug, Clone, Default)]
pub struct Refused(Arc<Mutex<Vec<u16>>>);

impl Refused {
    /// The ports, each once, and forgets them.
    pub fn take(&self) -> Vec<u16> {
        let mut ports = std::mem::take(&mut *self.0.lock().unwrap());
        ports.sort_unstable();
        ports.dedup();
        ports
    }
}

/// What a connection to another port of a BMC than its web port leans on
/// (a console port may show the certificate of the web port or its own).
#[derive(Debug, Clone)]
struct OtherPort {
    /// The endpoint of the web port.
    web: String,
    port: u16,
    /// A first certificate on this port is pinned without asking.
    accept_first: bool,
    refused: Refused,
}

impl ServerCertVerifier for TofuVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let presented = fingerprint(end_entity.as_ref());
        // Chain to a user-supplied authority, validity and name: all three
        // or the authorities say nothing about this certificate.
        let by_ca = self.anchors.as_ref().is_some_and(|ca| {
            ca.verifier
                .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
                .is_ok()
        });
        let verdict = match self.pins.get(&self.endpoint) {
            _ if by_ca => Verdict::Trusted {
                fingerprint: presented,
            },
            Some(pinned) if pinned == presented => Verdict::Trusted {
                fingerprint: presented,
            },
            Some(pinned) => Verdict::CertificateChanged { pinned, presented },
            None => match &self.other_port {
                // The certificate the user trusted for the web port of this
                // very BMC: the same answer on its other ports.
                Some(other) if self.pins.get(&other.web).as_deref() == Some(&presented) => {
                    Verdict::Trusted {
                        fingerprint: presented,
                    }
                }
                Some(other)
                    if other.accept_first
                        && self.pins.trust(&self.endpoint, &presented).is_ok() =>
                {
                    tracing::info!(endpoint = %self.endpoint, fingerprint = %presented, "first certificate trusted without asking, as the setting says");
                    Verdict::Trusted {
                        fingerprint: presented,
                    }
                }
                _ => Verdict::NewCertificate {
                    fingerprint: presented,
                },
            },
        };
        let trusted = matches!(verdict, Verdict::Trusted { .. });
        if !trusted && let Some(other) = &self.other_port {
            other.refused.0.lock().unwrap().push(other.port);
        }
        *self.verdict.0.lock().unwrap() = Seen {
            verdict: Some(verdict),
            weak_rsa_bits: rsa_key_bits(end_entity).filter(|bits| *bits < LIBRARY_MIN_RSA_BITS),
            by_ca,
        };
        if trusted {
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
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
        .or_else(|e| verify_small_rsa(message, cert, dss, &self.endpoint).unwrap_or(Err(e)))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
        .or_else(|e| verify_small_rsa(message, cert, dss, &self.endpoint).unwrap_or(Err(e)))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// A TLS client configuration that trusts exactly the certificate pinned for
/// `endpoint`. Use one per connection attempt; the cell tells why a handshake
/// was refused.
pub fn client_config(pins: Arc<PinStore>, endpoint: &str) -> (Arc<ClientConfig>, VerdictCell) {
    client_config_with(pins, endpoint, None)
}

/// Like [`client_config`], and a certificate that validates against
/// `anchors` for the host's name is trusted without a pin.
pub fn client_config_with(
    pins: Arc<PinStore>,
    endpoint: &str,
    anchors: Option<Arc<CaBundle>>,
) -> (Arc<ClientConfig>, VerdictCell) {
    config_for(pins, endpoint, anchors, None)
}

fn config_for(
    pins: Arc<PinStore>,
    endpoint: &str,
    anchors: Option<Arc<CaBundle>>,
    other_port: Option<OtherPort>,
) -> (Arc<ClientConfig>, VerdictCell) {
    let (verifier, verdict) = verifier_for(pins, endpoint, anchors, other_port);
    let config = ClientConfig::builder_with_provider(verifier.provider.clone())
        .with_safe_default_protocol_versions()
        .expect("the provider supports the default TLS versions")
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    (Arc::new(config), verdict)
}

/// The certificate check of a connection to `endpoint`, and where it
/// leaves its verdict.
fn verifier_for(
    pins: Arc<PinStore>,
    endpoint: &str,
    anchors: Option<Arc<CaBundle>>,
    other_port: Option<OtherPort>,
) -> (Arc<TofuVerifier>, VerdictCell) {
    // With DHE behind the stock choices, for BMCs without elliptic curves.
    let provider = Arc::new(crate::dhe::provider());
    let verdict = VerdictCell::default();
    let verifier = TofuVerifier {
        pins,
        endpoint: endpoint.to_owned(),
        provider,
        verdict: verdict.clone(),
        anchors,
        other_port,
    };
    (Arc::new(verifier), verdict)
}

/// What [`check_details`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checked {
    pub verdict: Verdict,
    /// See [`VerdictCell::weak_rsa_bits`].
    pub weak_rsa_bits: Option<usize>,
    /// See [`VerdictCell::trusted_by_ca`].
    pub trusted_by_ca: bool,
}

/// How to get to a BMC and what else to trust besides pins.
#[derive(Debug, Clone, Default)]
pub struct Route {
    /// The proxy every connection goes through, if any.
    pub proxy: Option<Proxy>,
    /// The authorities that apply to this BMC, if any.
    pub anchors: Option<Arc<CaBundle>>,
}

/// Connects to `host:port`, performs a TLS handshake and reports what the
/// pin store thinks of the certificate. Sends no application data.
pub async fn check(
    pins: Arc<PinStore>,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<Verdict, TofuError> {
    check_details(pins, host, port, timeout)
        .await
        .map(|c| c.verdict)
}

/// Like [`check`], and also tells whether the certificate's key is weak.
pub async fn check_details(
    pins: Arc<PinStore>,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<Checked, TofuError> {
    check_route(pins, host, port, &Route::default(), timeout).await
}

/// Like [`check_details`] for a BMC behind a proxy or covered by a CA
/// bundle. A handshake and nothing else: no application data is sent, so it
/// needs no credentials and changes nothing on the BMC.
pub async fn check_route(
    pins: Arc<PinStore>,
    host: &str,
    port: u16,
    route: &Route,
    timeout: Duration,
) -> Result<Checked, TofuError> {
    let ep = endpoint(host, port);
    let bare = host.trim_matches(['[', ']']);
    let name =
        ServerName::try_from(bare.to_owned()).map_err(|_| TofuError::BadHost(host.to_owned()))?;
    let (verifier, cell) = verifier_for(pins.clone(), &ep, route.anchors.clone(), None);
    let config = ClientConfig::builder_with_provider(verifier.provider.clone())
        .with_safe_default_protocol_versions()
        .expect("the provider supports the default TLS versions")
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    let target = Target::new(bare, port, Arc::new(PinTrust(pins))).with_proxy(route.proxy.clone());
    let dial = || async {
        bmcview_kit::net::dial(&target, port)
            .await
            .map_err(|e| match e.kind {
                ErrorKind::Timeout => TofuError::Timeout {
                    endpoint: ep.clone(),
                    seconds: bmcview_kit::net::CONNECT_TIMEOUT.as_secs(),
                },
                ErrorKind::Unreachable | ErrorKind::Disconnected if route.proxy.is_none() => {
                    TofuError::Connect {
                        endpoint: ep.clone(),
                        source: std::io::Error::other(e.detail),
                    }
                }
                kind => TofuError::Proxy {
                    endpoint: ep.clone(),
                    kind,
                    message: e.detail,
                },
            })
    };
    let handshake = async {
        use tokio::io::AsyncWriteExt;
        let tcp = dial().await?;
        let refused = match tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name.clone(), tcp)
            .await
        {
            Ok(mut tls) => {
                let _ = tls.shutdown().await;
                return Ok(());
            }
            Err(e) if bmcview_kit::net::is_refused_handshake(&e) => e,
            Err(e) => {
                return Err(TofuError::Tls {
                    endpoint: ep.clone(),
                    message: e.to_string(),
                });
            }
        };
        // The one key exchange left to try (see `bmcview_kit::rsa_kx`).
        let tcp = dial().await?;
        match bmcview_kit::rsa_kx::connect(tcp, name, verifier).await {
            Ok(mut stream) => {
                let _ = stream.shutdown().await;
                Ok(())
            }
            Err(e) if bmcview_kit::net::is_refused_handshake(&e) => {
                Err(TofuError::NoCommonEncryption {
                    endpoint: ep.clone(),
                    message: refused.to_string(),
                })
            }
            Err(e) => Err(TofuError::Tls {
                endpoint: ep.clone(),
                message: e.to_string(),
            }),
        }
    };
    let result = tokio::time::timeout(timeout, handshake)
        .await
        .map_err(|_| TofuError::Timeout {
            endpoint: ep.clone(),
            seconds: timeout.as_secs(),
        })?;
    let checked = |verdict| Checked {
        verdict,
        weak_rsa_bits: cell.weak_rsa_bits(),
        trusted_by_ca: cell.trusted_by_ca(),
    };
    match (result, cell.get()) {
        (Ok(()), Some(v)) => Ok(checked(v)),
        // Refused by the verifier: the verdict is the answer, not an error.
        (Err(_), Some(v)) if !matches!(v, Verdict::Trusted { .. }) => Ok(checked(v)),
        (Err(e), _) => Err(e),
        (Ok(()), None) => Err(TofuError::Tls {
            endpoint: ep,
            message: "handshake finished without presenting a certificate".into(),
        }),
    }
}

/// The pin store as the trust source drivers connect with: every connection
/// accepts exactly the certificate pinned for its own host and port.
pub struct PinTrust(pub Arc<PinStore>);

impl bmcview_driver_api::Trust for PinTrust {
    fn tls_config(&self, host: &str, port: u16) -> Arc<ClientConfig> {
        client_config(self.0.clone(), &endpoint(host, port)).0
    }

    fn verifier(&self, host: &str, port: u16) -> Option<Arc<dyn ServerCertVerifier>> {
        Some(verifier_for(self.0.clone(), &endpoint(host, port), None, None).0)
    }
}

/// Pins plus the authorities that apply to one BMC: the trust source for a
/// BMC covered by a [`CaBundle`]. Build one per target (which authorities
/// apply depends on the BMC, see `proxies::ca_files_for`).
pub struct CaPinTrust {
    pub pins: Arc<PinStore>,
    pub anchors: Option<Arc<CaBundle>>,
}

/// The trust source for the requests to one BMC entry. Its web port is
/// held to its pin (or an authority). Another port of the same BMC, such
/// as a console port, is held to a pin of its own; without one it may show
/// the certificate pinned for the web port, and anything else is refused
/// and noted in `refused`, so the user can be asked about that port.
pub struct BmcTrust {
    pub pins: Arc<PinStore>,
    pub anchors: Option<Arc<CaBundle>>,
    /// The web port of the entry.
    pub port: u16,
    /// A first certificate on another port is pinned without asking.
    pub accept_first: bool,
    pub refused: Refused,
}

impl BmcTrust {
    fn other_port(&self, host: &str, port: u16) -> Option<OtherPort> {
        (port != self.port).then(|| OtherPort {
            web: endpoint(host, self.port),
            port,
            accept_first: self.accept_first,
            refused: self.refused.clone(),
        })
    }
}

impl bmcview_driver_api::Trust for BmcTrust {
    fn tls_config(&self, host: &str, port: u16) -> Arc<ClientConfig> {
        config_for(
            self.pins.clone(),
            &endpoint(host, port),
            self.anchors.clone(),
            self.other_port(host, port),
        )
        .0
    }

    fn verifier(&self, host: &str, port: u16) -> Option<Arc<dyn ServerCertVerifier>> {
        Some(
            verifier_for(
                self.pins.clone(),
                &endpoint(host, port),
                self.anchors.clone(),
                self.other_port(host, port),
            )
            .0,
        )
    }
}

impl bmcview_driver_api::Trust for CaPinTrust {
    fn tls_config(&self, host: &str, port: u16) -> Arc<ClientConfig> {
        client_config_with(
            self.pins.clone(),
            &endpoint(host, port),
            self.anchors.clone(),
        )
        .0
    }

    fn verifier(&self, host: &str, port: u16) -> Option<Arc<dyn ServerCertVerifier>> {
        Some(
            verifier_for(
                self.pins.clone(),
                &endpoint(host, port),
                self.anchors.clone(),
                None,
            )
            .0,
        )
    }
}
