//! F35 (ruling R15): a certificate that chains to a user-supplied authority
//! and carries the right name is trusted without a pin. Anything else falls
//! back to the pin rules and is never trusted silently. Real TLS servers on
//! localhost; the assertions on "not trusted" are what the server recorded.

use std::sync::Arc;
use std::time::Duration;

use bmcview_core::config::{Bmc, Config, ProxyDef, ProxyKind};
use bmcview_core::proxies;
use bmcview_core::tofu::{self, CaBundle, CaPinTrust, PinStore, Route, TofuError, Verdict};
use bmcview_driver_api::Target;
use bmcview_kit::http;
use bmcview_kit::testkit::{FakeTls, TestCa, TlsIdentity};

const TIMEOUT: Duration = Duration::from_secs(10);

fn bundle(ca: &TestCa) -> Option<Arc<CaBundle>> {
    Some(Arc::new(
        CaBundle::from_pem(ca.pem().as_bytes(), "test").unwrap(),
    ))
}

fn with(anchors: Option<Arc<CaBundle>>) -> Route {
    Route {
        proxy: None,
        anchors,
    }
}

/// A pin store on disk, so that "no pin stored" is a statement about a file.
fn pin_file() -> (tempfile::TempDir, std::path::PathBuf, Arc<PinStore>) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("known_hosts.toml");
    let pins = Arc::new(PinStore::load(&path).unwrap());
    (dir, path, pins)
}

async fn get(server: &FakeTls, host: &str, trust: CaPinTrust) -> Result<String, String> {
    let target = Target::new(host, server.port, Arc::new(trust));
    http::client(&target)
        .unwrap()
        .get(format!("{}/", target.base_url()))
        .send()
        .await
        .map_err(|e| format!("{e:?}"))?
        .text()
        .await
        .map_err(|e| format!("{e:?}"))
}

#[tokio::test]
async fn chain_to_the_anchor_with_the_right_name_needs_no_pin() {
    let ca = TestCa::new("bmcview test CA");
    for host in ["localhost", "127.0.0.1"] {
        let server = FakeTls::start(ca.issue(&[host])).await;
        let (_dir, path, pins) = pin_file();
        let fingerprint = tofu::fingerprint(&server.leaf_der());

        let seen = tofu::check_route(pins.clone(), host, server.port, &with(bundle(&ca)), TIMEOUT)
            .await
            .unwrap();
        assert_eq!(seen.verdict, Verdict::Trusted { fingerprint });
        assert!(seen.trusted_by_ca);

        // A real request works with nothing pinned...
        let trust = CaPinTrust {
            pins: pins.clone(),
            anchors: bundle(&ca),
        };
        assert_eq!(get(&server, host, trust).await.unwrap(), FakeTls::BODY);
        server.settled(2).await;
        assert_eq!(server.handshakes(), 2);
        assert_eq!(server.requests(), vec!["GET / HTTP/1.1"]);
        // ...and nothing was pinned by it.
        assert_eq!(pins.get(&tofu::endpoint(host, server.port)), None);
        assert!(!path.exists(), "the pin file was written");
    }
}

/// Without the bundle the very same server is an unknown certificate: the
/// trust above came from the authority and nothing else.
#[tokio::test]
async fn the_same_server_without_the_bundle_is_plain_tofu() {
    let ca = TestCa::new("bmcview test CA");
    let server = FakeTls::start(ca.issue(&["localhost"])).await;
    let (_dir, path, pins) = pin_file();
    let seen = tofu::check_route(pins.clone(), "localhost", server.port, &with(None), TIMEOUT)
        .await
        .unwrap();
    assert!(matches!(seen.verdict, Verdict::NewCertificate { .. }));
    assert!(!seen.trusted_by_ca);
    assert!(!path.exists());
}

#[tokio::test]
async fn wrong_name_falls_back_to_the_prompt_and_is_not_trusted() {
    let ca = TestCa::new("bmcview test CA");
    // A valid certificate of our CA, for another machine.
    let server = FakeTls::start(ca.issue(&["other.example", "192.0.2.7"])).await;
    let (_dir, path, pins) = pin_file();
    let fingerprint = tofu::fingerprint(&server.leaf_der());

    for host in ["localhost", "127.0.0.1"] {
        let seen = tofu::check_route(pins.clone(), host, server.port, &with(bundle(&ca)), TIMEOUT)
            .await
            .unwrap();
        assert_eq!(
            seen.verdict,
            Verdict::NewCertificate {
                fingerprint: fingerprint.clone()
            },
            "{host}"
        );
        assert!(!seen.trusted_by_ca);

        let trust = CaPinTrust {
            pins: pins.clone(),
            anchors: bundle(&ca),
        };
        assert!(get(&server, host, trust).await.is_err());
    }
    // Server side: four connections, not one handshake completed, not one
    // byte of a request.
    server.settled(4).await;
    assert_eq!(server.connections(), 4);
    assert_eq!(server.handshakes(), 0);
    assert_eq!(server.app_bytes(), 0);
    assert!(server.requests().is_empty());
    assert!(!path.exists());

    // The user can still pin it by hand, as for any BMC.
    pins.trust(&tofu::endpoint("localhost", server.port), &fingerprint)
        .unwrap();
    let seen = tofu::check_route(
        pins.clone(),
        "localhost",
        server.port,
        &with(bundle(&ca)),
        TIMEOUT,
    )
    .await
    .unwrap();
    assert_eq!(seen.verdict, Verdict::Trusted { fingerprint });
    assert!(!seen.trusted_by_ca, "trusted by the pin, not by the CA");
}

#[tokio::test]
async fn another_ca_falls_back_to_the_prompt_and_is_not_trusted() {
    let ours = TestCa::new("bmcview test CA");
    // Same name, other key: what an interceptor with its own CA has.
    let theirs = TestCa::new("bmcview test CA");
    let server = FakeTls::start(theirs.issue(&["localhost"])).await;
    let (_dir, path, pins) = pin_file();

    let seen = tofu::check_route(
        pins.clone(),
        "localhost",
        server.port,
        &with(bundle(&ours)),
        TIMEOUT,
    )
    .await
    .unwrap();
    assert!(matches!(seen.verdict, Verdict::NewCertificate { .. }));
    assert!(!seen.trusted_by_ca);
    let trust = CaPinTrust {
        pins: pins.clone(),
        anchors: bundle(&ours),
    };
    assert!(get(&server, "localhost", trust).await.is_err());

    // A self-signed BMC certificate with a bundle configured: TOFU as today.
    let plain = FakeTls::start(TlsIdentity::self_signed(&["localhost"])).await;
    let seen = tofu::check_route(
        pins.clone(),
        "localhost",
        plain.port,
        &with(bundle(&ours)),
        TIMEOUT,
    )
    .await
    .unwrap();
    assert!(matches!(seen.verdict, Verdict::NewCertificate { .. }));
    assert!(!seen.trusted_by_ca);

    server.settled(2).await;
    plain.settled(1).await;
    assert_eq!(server.handshakes() + plain.handshakes(), 0);
    assert!(server.requests().is_empty());
    assert!(!path.exists());
}

/// A pinned BMC whose certificate changes to one that is neither pinned nor
/// CA-valid is still the loud case, bundle or not.
#[tokio::test]
async fn a_bundle_does_not_soften_a_changed_certificate() {
    let ca = TestCa::new("bmcview test CA");
    let server = FakeTls::start(TlsIdentity::self_signed(&["localhost"])).await;
    let (_dir, _path, pins) = pin_file();
    let ep = tofu::endpoint("localhost", server.port);
    let old = tofu::fingerprint(&server.leaf_der());
    pins.trust(&ep, &old).unwrap();

    let other = TestCa::new("someone else");
    server.set_identity(other.issue(&["localhost"]));
    let new = tofu::fingerprint(&server.leaf_der());
    let seen = tofu::check_route(
        pins.clone(),
        "localhost",
        server.port,
        &with(bundle(&ca)),
        TIMEOUT,
    )
    .await
    .unwrap();
    assert_eq!(
        seen.verdict,
        Verdict::CertificateChanged {
            pinned: old.clone(),
            presented: new
        }
    );

    // Replaced by a certificate of the user's own CA: trusted, and the old
    // pin is left alone (nothing is written on the user's behalf).
    server.set_identity(ca.issue(&["localhost"]));
    let seen = tofu::check_route(
        pins.clone(),
        "localhost",
        server.port,
        &with(bundle(&ca)),
        TIMEOUT,
    )
    .await
    .unwrap();
    assert!(seen.trusted_by_ca);
    assert_eq!(pins.get(&ep), Some(old));
}

#[test]
fn a_bundle_that_is_not_one_is_refused() {
    let a = TestCa::new("a");
    let b = TestCa::new("b");
    let both = format!("{}\n# a comment between\n{}", a.pem(), b.pem());
    let bundle = CaBundle::from_pem(both.as_bytes(), "two").unwrap();
    assert_eq!(bundle.len(), 2);
    assert_eq!(bundle.fingerprints().len(), 2);
    // The same authority twice is one.
    let twice = format!("{}{}", a.pem(), a.pem());
    assert_eq!(
        CaBundle::from_pem(twice.as_bytes(), "twice").unwrap().len(),
        1
    );

    for bad in [
        "",
        "not a certificate",
        "-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n",
    ] {
        let e = CaBundle::from_pem(bad.as_bytes(), "bad.pem").unwrap_err();
        assert!(matches!(e, TofuError::CaBundle { .. }), "{bad:?}: {e}");
        assert!(e.to_string().contains("bad.pem"));
    }
    let dir = tempfile::tempdir().unwrap();
    let e = CaBundle::load(&dir.path().join("missing.pem")).unwrap_err();
    assert!(matches!(e, TofuError::CaBundle { .. }), "{e}");
}

/// Global bundle and the bundle of the BMC's proxy group, from files.
#[tokio::test]
async fn bundles_apply_globally_or_per_proxy_group() {
    let global = TestCa::new("global CA");
    let site = TestCa::new("site CA");
    let dir = tempfile::tempdir().unwrap();
    let global_pem = dir.path().join("global.pem");
    let site_pem = dir.path().join("site.pem");
    std::fs::write(&global_pem, global.pem()).unwrap();
    std::fs::write(&site_pem, site.pem()).unwrap();

    let mut config = Config::default();
    let mut gw = ProxyDef::new("ams-gw", ProxyKind::Socks5, "127.0.0.1", 1080);
    gw.sites = vec!["ams".into()];
    gw.ca_bundle = Some(site_pem.display().to_string());
    config.upsert_proxy(gw).unwrap();
    let mut in_group = Bmc::new("in", "localhost", "generic", "");
    in_group.site = "ams".into();
    let outside = Bmc::new("out", "localhost", "generic", "");

    // No global bundle yet: only the group has authorities.
    assert!(proxies::anchors_for(&config, &outside).unwrap().is_none());
    let server = FakeTls::start(site.issue(&["localhost"])).await;
    let pins = Arc::new(PinStore::in_memory());
    let check = async |bmc: &Bmc, config: &Config| {
        let route = with(proxies::anchors_for(config, bmc).unwrap());
        tofu::check_route(pins.clone(), "localhost", server.port, &route, TIMEOUT)
            .await
            .unwrap()
    };
    assert!(check(&in_group, &config).await.trusted_by_ca);
    let seen = check(&outside, &config).await;
    assert!(matches!(seen.verdict, Verdict::NewCertificate { .. }));

    // With the global bundle the group has both.
    config.settings.ca_bundle = Some(global_pem.display().to_string());
    assert_eq!(
        proxies::anchors_for(&config, &in_group)
            .unwrap()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        proxies::anchors_for(&config, &outside)
            .unwrap()
            .unwrap()
            .len(),
        1
    );
    assert!(check(&in_group, &config).await.trusted_by_ca);
    assert!(!check(&outside, &config).await.trusted_by_ca);
    server.set_identity(global.issue(&["localhost"]));
    assert!(check(&outside, &config).await.trusted_by_ca);

    // A configured file that is gone is an error, not "no authorities".
    std::fs::remove_file(&site_pem).unwrap();
    assert!(proxies::anchors_for(&config, &in_group).is_err());
    assert!(proxies::anchors_for(&config, &outside).is_ok());
}
