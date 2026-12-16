//! F06a: which proxy a BMC uses (per BMC, per tag, per site, default), the
//! proxy password from the secret store, and the proof on the wire: the
//! proxy fake records what it was asked for and with which credentials.

use std::sync::Arc;
use std::time::Duration;

use bmcview_core::config::{Bmc, Config, DIRECT, JumpAuth, ProxyDef, ProxyKind};
use bmcview_core::credentials::proxy_entry;
use bmcview_core::proxies::{self, ProxyError, Route, Why};
use bmcview_core::secrets::{MemoryStore, Secret, SecretStore};
use bmcview_core::tofu::{self, PinStore, TofuError, Verdict};
use bmcview_driver_api::ErrorKind;
use bmcview_kit::testkit::{FakeHttpProxy, FakeSocks, FakeTls, TlsIdentity};

const PASSWORD: &str = "pr0xy-s3cret-value";

fn proxy(name: &str) -> ProxyDef {
    ProxyDef::new(name, ProxyKind::Socks5, "gw.example", 1080)
}

fn bmc(name: &str) -> Bmc {
    Bmc::new(name, "192.0.2.10", "generic", "")
}

fn chosen<'a>(config: &'a Config, bmc: &Bmc) -> Option<(&'a str, Why)> {
    proxies::choose(config, bmc)
        .unwrap()
        .map(|c| (c.proxy.name.as_str(), c.why))
}

fn vacant_port() -> u16 {
    bmcview_kit::testkit::vacant_port()
}

#[test]
fn most_specific_rule_wins() {
    let mut config = Config::default();
    let mut own = proxy("own");
    own.tags = vec!["never-matches".into()];
    let mut by_tag = proxy("by-tag");
    by_tag.tags = vec!["lab".into(), "edge".into()];
    let mut by_site = proxy("by-site");
    by_site.sites = vec!["ams".into()];
    let mut fallback = proxy("fallback");
    fallback.default = true;
    for p in [own, by_tag, by_site, fallback] {
        config.upsert_proxy(p).unwrap();
    }

    let mut b = bmc("all rules apply");
    b.proxy = Some("own".into());
    b.tags = vec!["edge".into()];
    b.site = "ams".into();
    assert_eq!(chosen(&config, &b), Some(("own", Why::Bmc)));

    b.proxy = None;
    assert_eq!(
        chosen(&config, &b),
        Some(("by-tag", Why::Tag("edge".into())))
    );

    b.tags = vec!["something-else".into()];
    assert_eq!(
        chosen(&config, &b),
        Some(("by-site", Why::Site("ams".into())))
    );

    b.site = "fra".into();
    assert_eq!(chosen(&config, &b), Some(("fallback", Why::Default)));

    // "direct" on the BMC beats every rule, the default included.
    b.tags = vec!["edge".into()];
    b.site = "ams".into();
    b.proxy = Some(DIRECT.into());
    assert_eq!(chosen(&config, &b), None);
    assert!(matches!(
        proxies::route(&config, &b, &MemoryStore::new()).unwrap(),
        Route::Direct
    ));

    // Without a default, a BMC no rule covers goes direct.
    config.remove_proxy("fallback").unwrap();
    let plain = bmc("no rule");
    assert_eq!(chosen(&config, &plain), None);
    // An empty site never matches a proxy that (wrongly) lists "".
    let mut odd = proxy("odd");
    odd.sites = vec![String::new()];
    config.upsert_proxy(odd).unwrap();
    assert_eq!(chosen(&config, &plain), None);
}

#[test]
fn two_claims_on_one_level_are_an_error_not_a_guess() {
    let mut config = Config::default();
    let mut a = proxy("a");
    a.tags = vec!["lab".into(), "edge".into()];
    a.sites = vec!["ams".into()];
    a.default = true;
    let mut b = proxy("b");
    b.tags = vec!["edge".into()];
    b.sites = vec!["ams".into()];
    b.default = true;
    config.upsert_proxy(a).unwrap();
    config.upsert_proxy(b).unwrap();
    let store = MemoryStore::new();

    let ambiguous = |bmc: &Bmc, level: &str| {
        let e = proxies::route(&config, bmc, &store).unwrap_err();
        match &e {
            ProxyError::Ambiguous {
                level: l, proxies, ..
            } => {
                assert_eq!(*l, level);
                assert_eq!(proxies, &["a".to_owned(), "b".to_owned()]);
            }
            other => panic!("{other}"),
        }
        assert_eq!(e.to_error().kind, ErrorKind::Local);
    };

    let mut x = bmc("x");
    x.tags = vec!["edge".into()];
    ambiguous(&x, "by tag");
    // One proxy claiming through two tags is one claim.
    x.tags = vec!["lab".into()];
    assert_eq!(chosen(&config, &x), Some(("a", Why::Tag("lab".into()))));

    x.tags.clear();
    x.site = "ams".into();
    ambiguous(&x, "by site");
    x.site.clear();
    ambiguous(&x, "as the default");

    // The BMC's own choice settles it.
    x.proxy = Some("b".into());
    assert_eq!(chosen(&config, &x), Some(("b", Why::Bmc)));
}

#[test]
fn a_named_proxy_that_does_not_exist_is_an_error() {
    let config = Config::default();
    let mut b = bmc("x");
    b.proxy = Some("gone".into());
    let e = proxies::route(&config, &b, &MemoryStore::new()).unwrap_err();
    assert!(matches!(e, ProxyError::Unknown { .. }), "{e}");
}

#[test]
fn rules_and_direct_survive_the_config_file() {
    let mut config = Config::default();
    let mut p = ProxyDef::new("web", ProxyKind::HttpConnect, "proxy.example", 3128);
    p.username = "me".into();
    p.default = true;
    p.tags = vec!["lab".into()];
    p.sites = vec!["ams".into()];
    p.ca_bundle = Some("/etc/bmcview/site-ca.pem".into());
    config.upsert_proxy(p.clone()).unwrap();
    config.settings.ca_bundle = Some("/etc/bmcview/ca.pem".into());
    let mut direct = bmc("direct one");
    direct.proxy = Some(DIRECT.into());
    config.upsert(direct.clone()).unwrap();

    let text = config.to_toml();
    let back = Config::from_toml(&text).unwrap();
    assert_eq!(back.proxy("web"), Some(&p));
    assert_eq!(
        back.settings.ca_bundle.as_deref(),
        Some("/etc/bmcview/ca.pem")
    );
    assert_eq!(back.get(&direct.id).unwrap().proxy.as_deref(), Some(DIRECT));
    assert_eq!(
        proxies::ca_files_for(&back, &bmc("covered by the default")).unwrap(),
        vec!["/etc/bmcview/ca.pem", "/etc/bmcview/site-ca.pem"]
    );
    assert_eq!(
        proxies::ca_files_for(&back, &direct).unwrap(),
        vec!["/etc/bmcview/ca.pem"]
    );

    // A config written before these fields existed still loads.
    let old = "version = 2\n\n[[proxy]]\nname = \"p\"\nkind = \"socks5\"\nhost = \"h\"\nport = 1\n";
    let old = Config::from_toml(old).unwrap();
    assert_eq!(
        old.proxy("p"),
        Some(&ProxyDef::new("p", ProxyKind::Socks5, "h", 1))
    );

    // "direct" is the BMC's word; a proxy cannot take it.
    let e = config.upsert_proxy(proxy(DIRECT)).unwrap_err();
    assert!(e.to_string().contains("direct"), "{e}");
}

#[test]
fn password_comes_from_the_secret_store_and_never_from_the_config() {
    let mut config = Config::default();
    let mut p = ProxyDef::new("web", ProxyKind::HttpConnect, "127.0.0.1", 3128);
    p.username = "jump".into();
    config.upsert_proxy(p).unwrap();
    let mut b = bmc("x");
    b.proxy = Some("web".into());
    let store = MemoryStore::new();

    // A user name without a stored password: an error, not an anonymous try
    // and not a direct connection.
    let e = proxies::route(&config, &b, &store).unwrap_err();
    assert!(matches!(e, ProxyError::NoPassword { .. }), "{e}");

    proxies::set_password(&store, "web", &Secret::new(PASSWORD)).unwrap();
    assert_eq!(
        store.get(&proxy_entry("web")).unwrap().unwrap().expose(),
        PASSWORD
    );
    let route = proxies::route(&config, &b, &store).unwrap();
    let Route::Proxy { name, proxy } = &route else {
        panic!("{route:?}")
    };
    assert_eq!(*name, "web");
    assert_eq!(proxy.kind, bmcview_driver_api::ProxyKind::HttpConnect);
    assert_eq!(proxy.auth, Some(("jump".to_owned(), PASSWORD.to_owned())));
    assert!(!format!("{route:?}").contains(PASSWORD));
    assert!(!config.to_toml().contains(PASSWORD));

    proxies::forget_password(&store, "web").unwrap();
    assert!(store.get(&proxy_entry("web")).unwrap().is_none());
    assert!(proxies::route(&config, &b, &store).is_err());
}

#[test]
fn a_jump_host_is_never_mistaken_for_no_proxy() {
    let mut config = Config::default();
    let mut jump = ProxyDef::new("jump", ProxyKind::SshJump, "jump.example", 22);
    jump.username = "me".into();
    jump.auth = Some(JumpAuth::Agent);
    jump.default = true;
    config.upsert_proxy(jump).unwrap();
    let route = proxies::route(&config, &bmc("x"), &MemoryStore::new()).unwrap();
    assert!(matches!(route, Route::Jump(def) if def.name == "jump"));
    assert_eq!(route.proxy().unwrap_err().kind, ErrorKind::Local);
}

/// Config → resolver → secret store → wire, for both kinds. The BMC fake has
/// no listener where the config says it is: only the proxy fake leads there.
#[tokio::test]
async fn resolved_proxy_is_the_one_on_the_wire() {
    let tls = FakeTls::start(TlsIdentity::self_signed(&["localhost"])).await;
    let http = FakeHttpProxy::start(Some(("jump", PASSWORD))).await;
    let socks = FakeSocks::start(Some(("jump", PASSWORD))).await;
    let port = vacant_port();
    http.route("127.0.0.1", port, tls.port);
    socks.route("127.0.0.1", port, tls.port);

    let mut config = Config::default();
    let mut web = ProxyDef::new("web", ProxyKind::HttpConnect, "127.0.0.1", http.port);
    web.username = "jump".into();
    web.tags = vec!["behind-http".into()];
    let mut sock = ProxyDef::new("sock", ProxyKind::Socks5, "127.0.0.1", socks.port);
    sock.username = "jump".into();
    sock.sites = vec!["behind-socks".into()];
    config.upsert_proxy(web).unwrap();
    config.upsert_proxy(sock).unwrap();
    let store = MemoryStore::new();
    proxies::set_password(&store, "web", &Secret::new(PASSWORD)).unwrap();
    proxies::set_password(&store, "sock", &Secret::new(PASSWORD)).unwrap();

    let mut a = Bmc::new("a", "127.0.0.1", "generic", "");
    a.port = Some(port);
    a.tags = vec!["behind-http".into()];
    let mut b = a.clone();
    b.tags.clear();
    b.site = "behind-socks".into();
    let mut c = a.clone();
    c.proxy = Some(DIRECT.into());

    let pins = Arc::new(PinStore::in_memory());
    let expected = tofu::fingerprint(&tls.leaf_der());
    let check = async |bmc: &Bmc| {
        let route = tofu::Route {
            proxy: proxies::route(&config, bmc, &store)
                .unwrap()
                .proxy()
                .unwrap(),
            anchors: None,
        };
        tofu::check_route(
            pins.clone(),
            &bmc.host,
            port,
            &route,
            Duration::from_secs(10),
        )
        .await
    };

    // Direct: nothing listens there, and neither proxy hears of it.
    let e = check(&c).await.unwrap_err();
    assert!(matches!(e, TofuError::Connect { .. }), "{e}");
    assert_eq!(tls.connections(), 0);

    let seen = check(&a).await.unwrap();
    assert_eq!(
        seen.verdict,
        Verdict::NewCertificate {
            fingerprint: expected.clone()
        }
    );
    let requests = http.requests();
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert_eq!(requests[0].target, format!("127.0.0.1:{port}"));
    assert_eq!(requests[0].status, 200);
    assert_eq!(
        requests[0].credentials.as_deref(),
        Some(format!("jump:{PASSWORD}").as_str())
    );
    assert!(socks.connects().is_empty());

    let seen = check(&b).await.unwrap();
    assert_eq!(
        seen.verdict,
        Verdict::NewCertificate {
            fingerprint: expected
        }
    );
    assert_eq!(socks.connects(), vec![format!("127.0.0.1:{port}")]);
    assert_eq!(http.requests().len(), 1);
    tls.settled(2).await;
    assert_eq!(tls.connections(), 2);
}

/// A wrong stored proxy password: sent once, reported as the proxy's
/// refusal, never retried, never bypassed, never printed.
#[tokio::test]
async fn wrong_proxy_password_is_tried_once_and_stays_secret() {
    let tls = FakeTls::start(TlsIdentity::self_signed(&["localhost"])).await;
    let http = FakeHttpProxy::start(Some(("jump", "the-right-one"))).await;
    let mut config = Config::default();
    let mut web = ProxyDef::new("web", ProxyKind::HttpConnect, "127.0.0.1", http.port);
    web.username = "jump".into();
    web.default = true;
    config.upsert_proxy(web).unwrap();
    let store = MemoryStore::new();
    proxies::set_password(&store, "web", &Secret::new(PASSWORD)).unwrap();
    // The BMC is directly reachable; it must still not be used directly.
    let mut bmc = Bmc::new("a", "127.0.0.1", "generic", "");
    bmc.port = Some(tls.port);

    let route = tofu::Route {
        proxy: proxies::route(&config, &bmc, &store)
            .unwrap()
            .proxy()
            .unwrap(),
        anchors: None,
    };
    let pins = Arc::new(PinStore::in_memory());
    let e = tofu::check_route(pins, "127.0.0.1", tls.port, &route, Duration::from_secs(10))
        .await
        .unwrap_err();
    match &e {
        TofuError::Proxy { kind, .. } => assert_eq!(*kind, ErrorKind::AccessDenied),
        other => panic!("{other}"),
    }
    assert!(!e.to_string().contains(PASSWORD), "{e}");
    assert!(!format!("{e:?}").contains(PASSWORD), "{e:?}");
    let requests = http.requests();
    assert_eq!(requests.len(), 1, "{requests:?}");
    assert_eq!(requests[0].status, 407);
    // Give a wrongly made direct connection the time to arrive.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(tls.connections(), 0);
}
