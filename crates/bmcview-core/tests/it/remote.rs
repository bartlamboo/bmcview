//! Remote inventory sources: what the config accepts, what a lent login is
//! worth, and what a system trust store may contain.

use std::sync::Arc;

use bmcview_core::config::{Bmc, Config};
use bmcview_core::credentials::{CredentialError, NoPrompt, Resolver, SourceKind};
use bmcview_core::remote::{self, Reach, RemoteDef, RemoteHost};
use bmcview_core::secrets::{MemoryStore, Secret, SecretStore};
use bmcview_core::tofu::CaBundle;

fn def(url: &str) -> RemoteDef {
    RemoteDef {
        name: "lab".into(),
        kind: "any".into(),
        url: url.into(),
        username: "alice".into(),
        browser_sign_in: false,
        proxy: None,
    }
}

#[test]
fn an_https_address_is_taken_apart() {
    let at = |url: &str| def(url).https().unwrap();
    let a = at("https://inventory.example");
    assert_eq!(
        (a.host.as_str(), a.port, a.base.as_str()),
        ("inventory.example", 443, "")
    );
    let a = at("HTTPS://inventory.example:8443/");
    assert_eq!(
        (a.host.as_str(), a.port, a.base.as_str()),
        ("inventory.example", 8443, "")
    );
    let a = at("https://inventory.example/tools/inv/");
    assert_eq!(a.base, "/tools/inv");
    let a = at("https://[::1]:9443/x");
    assert_eq!(
        (a.host.as_str(), a.port, a.base.as_str()),
        ("::1", 9443, "/x")
    );
    let a = at("https://[fd00::2]");
    assert_eq!((a.host.as_str(), a.port), ("fd00::2", 443));
}

#[test]
fn anything_but_plain_https_is_refused() {
    for url in [
        "http://inventory.example",
        "inventory.example",
        "ftp://inventory.example",
        "https://",
        "https://user:secret@inventory.example",
        "https://inventory.example/?token=1",
        "https://inventory.example:0",
        "https://inventory.example:99999",
        "https://[::1",
        "https://::1",
        "",
    ] {
        assert!(def(url).https().is_err(), "{url:?} was accepted");
        assert!(def(url).validate().is_err(), "{url:?} was accepted");
    }
    assert!(def("https://inventory.example").validate().is_ok());
}

#[test]
fn a_name_must_be_usable_as_part_of_an_id() {
    for name in ["", "two words", "a/b", "a:b", ".hidden"] {
        let mut d = def("https://inventory.example");
        d.name = name.into();
        assert!(d.validate().is_err(), "{name:?} was accepted");
    }
    let mut d = def("https://inventory.example");
    d.username = " ".into();
    assert!(d.validate().is_err());
}

#[test]
fn the_config_keeps_a_server_and_never_a_password() {
    let mut config = Config::default();
    let mut d = def("https://inventory.example:8443");
    d.proxy = Some("bastion".into());
    config.remotes.push(d.clone());
    let text = config.to_toml();
    assert!(text.contains("[[remote]]"), "{text}");
    assert!(!text.to_lowercase().contains("password"), "{text}");
    let back = Config::from_toml(&text).unwrap();
    assert_eq!(back.remotes, vec![d]);
    // A config without one writes nothing about it.
    assert!(!Config::default().to_toml().contains("remote"));
}

#[test]
fn a_config_with_a_bad_or_a_double_server_does_not_load() {
    let one = "[[remote]]\nname = \"lab\"\nkind = \"any\"\nurl = \"http://inventory.example\"\nusername = \"alice\"\n";
    let err = Config::from_toml(one).unwrap_err();
    assert!(err.contains("https://"), "{err}");
    let good = one.replace("http://", "https://");
    assert!(Config::from_toml(&good).is_ok());
    let twice = format!("{good}\n{good}");
    let err = Config::from_toml(&twice).unwrap_err();
    assert!(err.contains("duplicate remote"), "{err}");
    let with_secret = format!("{good}password = \"x\"\n");
    assert!(Config::from_toml(&with_secret).is_err());
}

#[test]
fn an_entry_is_keyed_by_the_mac_address_and_takes_the_servers_proxy() {
    let mut d = def("https://inventory.example");
    d.proxy = Some("bastion".into());
    let host = RemoteHost {
        key: "aa:bb:cc:dd:ee:0f".into(),
        handle: "7".into(),
        name: "node7".into(),
        address: "10.0.0.7".into(),
        model: "Model X".into(),
        driver: None,
        reach: Reach::Reachable,
        status: "on".into(),
    };
    let bmc = remote::entry(&d, &host, "");
    assert_eq!(bmc.id, "remote.lab.aabbccddee0f");
    assert_eq!(d.entry_id("AA-BB-CC-DD-EE-0F"), bmc.id);
    assert_eq!(
        (bmc.name.as_str(), bmc.host.as_str()),
        ("node7", "10.0.0.7")
    );
    assert_eq!(bmc.proxy.as_deref(), Some("bastion"));
    assert_eq!(bmc.driver, "");
    assert!(bmc.validate_entry().is_ok());
    // The id is one the config accepts.
    let mut config = Config::default();
    config.bmcs.push(Bmc { proxy: None, ..bmc });
    assert!(config.check().is_ok());
}

#[test]
fn a_lent_login_is_what_resolves_until_it_is_taken_back() {
    let store = Arc::new(MemoryStore::new());
    let resolver = Resolver::new(store.clone(), Arc::new(NoPrompt));
    let config = Config::default();
    let bmc = Bmc::new("node7", "10.0.0.7", "", "");

    // Twin: without a lent login there is nothing to log in with.
    assert!(matches!(
        resolver.resolve(&config, &bmc),
        Err(CredentialError::NoSecret(_))
    ));
    assert_eq!(resolver.lent_unused(&bmc.id), None);

    resolver.lend(&bmc.id, "ADMIN", Secret::new("lent-pass"));
    assert_eq!(resolver.lent_unused(&bmc.id), Some(true));
    let got = resolver.resolve(&config, &bmc).unwrap();
    assert_eq!(got.username, "ADMIN");
    assert_eq!(got.secret.expose(), "lent-pass");
    assert_eq!(got.source, SourceKind::Lent);
    assert_eq!(resolver.lent_unused(&bmc.id), Some(false));
    // It went to no store.
    assert!(store.get(&bmc.id).unwrap().is_none());
    // Another BMC gets nothing from it.
    let other = Bmc::new("node8", "10.0.0.8", "", "");
    assert!(resolver.resolve(&config, &other).is_err());

    resolver.take_back(&bmc.id);
    assert!(resolver.resolve(&config, &bmc).is_err());
}

#[test]
fn a_system_store_may_hold_certificates_that_are_no_authorities() {
    let ca = bmcview_kit::testkit::TestCa::new("Test Root");
    let der = pem_to_der(ca.pem());
    let bundle = CaBundle::from_system(vec![b"not a certificate".to_vec(), der.clone()]).unwrap();
    assert_eq!(bundle.len(), 1);
    assert!(CaBundle::from_system(vec![b"junk".to_vec()]).is_none());
    assert!(CaBundle::from_system(Vec::new()).is_none());
}

fn pem_to_der(pem: &str) -> Vec<u8> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    CertificateDer::from_pem_slice(pem.as_bytes())
        .unwrap()
        .as_ref()
        .to_vec()
}
