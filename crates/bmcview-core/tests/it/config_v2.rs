//! Config version 2: migration from a version 1 file, the new fields on
//! disk, and the things a config file must never hold or name.

use bmcview_core::config::{
    Bmc, CONFIG_VERSION, Config, ConfigError, JumpAuth, Layout, Profile, ProxyDef, ProxyKind,
    SavedFilter, Source, Theme,
};

/// A file as version 1 of the app wrote it: no version key, three settings,
/// seven keys per BMC.
const V1: &str = r#"[settings]
theme = "dark"
layout = "list"
thumbnails = false

[[bmc]]
id = "a1"
name = "rack 1 top"
host = "192.0.2.10"
driver = "generic"
username = "admin"
favourite = true

[[bmc]]
id = "b2"
name = ""
host = "bmc-b2.example"
port = 8443
driver = "other"
username = "operator"
favourite = false
"#;

// A helper command must be an absolute path, and what counts as one differs
// per platform.
const TRUE: &str = if cfg!(windows) {
    "C:/bin/true"
} else {
    "/bin/true"
};
const FETCH: &str = if cfg!(windows) {
    "C:/tools/fetch-secret"
} else {
    "/usr/local/bin/fetch-secret"
};

fn config_file() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config").join("config.toml");
    (dir, path)
}

#[test]
fn a_version_1_file_loads_and_is_saved_as_version_2() {
    let (_dir, path) = config_file();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, V1).unwrap();

    let cfg = Config::load(&path).unwrap();
    assert_eq!(cfg.version, CONFIG_VERSION);
    assert_eq!(CONFIG_VERSION, 2);
    assert_eq!(cfg.settings.theme, Theme::Dark);
    assert_eq!(cfg.settings.layout, Layout::List);
    assert!(!cfg.settings.thumbnails);
    assert_eq!(cfg.settings.catalog, None);

    let mut a = Bmc::new("rack 1 top", "192.0.2.10", "generic", "admin");
    a.id = "a1".into();
    a.favourite = true;
    let mut b = Bmc::new("", "bmc-b2.example", "other", "operator");
    b.id = "b2".into();
    b.port = Some(8443);
    // Every version 2 field is at its default: Bmc::new sets none of them.
    assert_eq!(cfg.bmcs, [a, b]);
    assert!(cfg.profiles.is_empty() && cfg.proxies.is_empty() && cfg.filters.is_empty());

    // Loading alone leaves the file as it was.
    assert_eq!(std::fs::read_to_string(&path).unwrap(), V1);

    cfg.save(&path).unwrap();
    let saved = std::fs::read_to_string(&path).unwrap();
    let as_toml: toml::Table = saved.parse().unwrap();
    assert_eq!(as_toml["version"].as_integer(), Some(2));
    assert_eq!(as_toml["bmc"].as_array().unwrap().len(), 2);
    assert_eq!(as_toml["bmc"][1]["port"].as_integer(), Some(8443));
    assert_eq!(as_toml["settings"]["theme"].as_str(), Some("dark"));
    // Nothing was invented for the old entries.
    for key in ["tags", "site", "profile", "proxy", "view_only", "notes"] {
        assert!(as_toml["bmc"][0].get(key).is_none(), "{key} in {saved}");
    }
    assert_eq!(Config::load(&path).unwrap(), cfg);
}

#[test]
fn a_newer_file_is_refused_not_guessed_at() {
    let err = Config::from_toml("version = 3\n").unwrap_err();
    assert!(err.contains("version 3"), "{err}");
    let err = Config::from_toml("version = 0\n").unwrap_err();
    assert!(err.contains("version 0"), "{err}");
}

fn full() -> Config {
    let mut cfg = Config::default();
    cfg.settings.catalog = Some("/srv/share/bmcs.toml".into());
    cfg.upsert_profile(Profile {
        name: "lab".into(),
        username: "labadmin".into(),
        source: Source::Keychain,
    })
    .unwrap();
    cfg.upsert_profile(Profile {
        name: "asked".into(),
        username: String::new(),
        source: Source::Prompt,
    })
    .unwrap();
    cfg.upsert_profile(Profile {
        name: "vault".into(),
        username: "svc".into(),
        source: Source::Command {
            argv: vec![
                FETCH.into(),
                "--for".into(),
                "{profile} at {host}; echo \"quoted\"".into(),
            ],
            timeout_secs: 25,
        },
    })
    .unwrap();
    cfg.upsert_proxy(ProxyDef {
        name: "socks".into(),
        kind: ProxyKind::Socks5,
        host: "127.0.0.1".into(),
        port: 1080,
        username: String::new(),
        auth: None,
        default: false,
        tags: Vec::new(),
        sites: Vec::new(),
        ca_bundle: None,
        advertise_host: None,
    })
    .unwrap();
    cfg.upsert_proxy(ProxyDef {
        name: "web".into(),
        kind: ProxyKind::HttpConnect,
        host: "proxy.example".into(),
        port: 3128,
        username: "me".into(),
        auth: None,
        default: false,
        tags: Vec::new(),
        sites: Vec::new(),
        ca_bundle: None,
        advertise_host: None,
    })
    .unwrap();
    for (name, auth) in [
        ("jump-agent", JumpAuth::Agent),
        (
            "jump-key",
            JumpAuth::KeyFile {
                path: "/home/me/.ssh/id_ed25519".into(),
            },
        ),
        ("jump-password", JumpAuth::Password),
    ] {
        cfg.upsert_proxy(ProxyDef {
            name: name.into(),
            kind: ProxyKind::SshJump,
            host: "jump.example".into(),
            port: 22,
            username: "me".into(),
            auth: Some(auth),
            default: false,
            tags: Vec::new(),
            sites: Vec::new(),
            ca_bundle: None,
            advertise_host: None,
        })
        .unwrap();
    }
    let mut bmc = Bmc::new("node 12", "192.0.2.12", "generic", "");
    bmc.id = "n12".into();
    bmc.port = Some(8443);
    bmc.favourite = true;
    bmc.tags = vec!["gpu".into(), "row b".into()];
    bmc.site = "AMS-1".into();
    bmc.rack = "B07".into();
    bmc.unit = "U21-22".into();
    bmc.notes = "left PSU replaced\nsecond line, \"quoted\"".into();
    bmc.asset_tag = "AT-00412".into();
    bmc.profile = Some("lab".into());
    bmc.proxy = Some("jump-key".into());
    bmc.view_only = true;
    bmc.keyboard_layout = Some("de".into());
    cfg.upsert(bmc).unwrap();
    let mut plain = Bmc::new("node 13", "192.0.2.13", "generic", "admin");
    plain.id = "n13".into();
    cfg.upsert(plain).unwrap();
    cfg.upsert_filter(SavedFilter {
        name: "old gpu nodes".into(),
        text: "node".into(),
        tags: vec!["gpu".into()],
        site: Some("AMS-1".into()),
        rack: Some("B07".into()),
        firmware_below: Some("1.30".into()),
    })
    .unwrap();
    cfg.upsert_filter(SavedFilter {
        name: "everything".into(),
        text: String::new(),
        tags: Vec::new(),
        site: None,
        rack: None,
        firmware_below: None,
    })
    .unwrap();
    cfg
}

#[test]
fn every_new_field_survives_the_file() {
    let (_dir, path) = config_file();
    let cfg = full();
    cfg.save(&path).unwrap();

    // The file itself, read as plain TOML, has each value under its key.
    let text = std::fs::read_to_string(&path).unwrap();
    let t: toml::Table = text.parse().unwrap();
    assert_eq!(t["version"].as_integer(), Some(2));
    assert_eq!(
        t["settings"]["catalog"].as_str(),
        Some("/srv/share/bmcs.toml")
    );
    let b = &t["bmc"][0];
    assert_eq!(b["id"].as_str(), Some("n12"));
    assert_eq!(b["port"].as_integer(), Some(8443));
    assert_eq!(b["tags"].as_array().unwrap().len(), 2);
    assert_eq!(b["tags"][1].as_str(), Some("row b"));
    assert_eq!(b["site"].as_str(), Some("AMS-1"));
    assert_eq!(b["rack"].as_str(), Some("B07"));
    assert_eq!(b["unit"].as_str(), Some("U21-22"));
    assert_eq!(
        b["notes"].as_str(),
        Some("left PSU replaced\nsecond line, \"quoted\"")
    );
    assert_eq!(b["asset_tag"].as_str(), Some("AT-00412"));
    assert_eq!(b["profile"].as_str(), Some("lab"));
    assert_eq!(b["proxy"].as_str(), Some("jump-key"));
    assert_eq!(b["view_only"].as_bool(), Some(true));
    assert_eq!(b["keyboard_layout"].as_str(), Some("de"));
    assert!(t["bmc"][1].get("view_only").is_none());

    let p = t["profile"].as_array().unwrap();
    assert_eq!(p.len(), 3);
    assert_eq!(p[0]["name"].as_str(), Some("lab"));
    assert_eq!(p[0]["username"].as_str(), Some("labadmin"));
    assert_eq!(p[0]["source"].as_str(), Some("keychain"));
    assert_eq!(p[1]["source"].as_str(), Some("prompt"));
    let command = &p[2]["source"]["command"];
    assert_eq!(command["timeout_secs"].as_integer(), Some(25));
    assert_eq!(command["argv"].as_array().unwrap().len(), 3);
    assert_eq!(
        command["argv"][2].as_str(),
        Some("{profile} at {host}; echo \"quoted\"")
    );

    let x = t["proxy"].as_array().unwrap();
    assert_eq!(x.len(), 5);
    assert_eq!(x[0]["kind"].as_str(), Some("socks5"));
    assert_eq!(x[0]["port"].as_integer(), Some(1080));
    assert_eq!(x[1]["kind"].as_str(), Some("http-connect"));
    assert_eq!(x[1]["username"].as_str(), Some("me"));
    assert_eq!(x[2]["kind"].as_str(), Some("ssh-jump"));
    assert_eq!(x[2]["auth"].as_str(), Some("agent"));
    assert_eq!(
        x[3]["auth"]["key-file"]["path"].as_str(),
        Some("/home/me/.ssh/id_ed25519")
    );
    assert_eq!(x[4]["auth"].as_str(), Some("password"));

    let f = t["filter"].as_array().unwrap();
    assert_eq!(f[0]["name"].as_str(), Some("old gpu nodes"));
    assert_eq!(f[0]["text"].as_str(), Some("node"));
    assert_eq!(f[0]["tags"][0].as_str(), Some("gpu"));
    assert_eq!(f[0]["site"].as_str(), Some("AMS-1"));
    assert_eq!(f[0]["rack"].as_str(), Some("B07"));
    assert_eq!(f[0]["firmware_below"].as_str(), Some("1.30"));
    assert_eq!(
        f[1].as_table().unwrap().len(),
        1,
        "an empty filter is only its name"
    );

    // And reading it back gives the same config, twice over.
    let back = Config::load(&path).unwrap();
    assert_eq!(back, cfg);
    back.save(&path).unwrap();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
}

#[test]
fn a_command_without_a_timeout_gets_the_default() {
    let cfg = Config::from_toml(&format!(
        "version = 2\n[[profile]]\nname = \"v\"\n[profile.source.command]\nargv = [\"{TRUE}\"]\n"
    ))
    .unwrap();
    assert_eq!(
        cfg.profiles[0].source,
        Source::Command {
            argv: vec![TRUE.into()],
            timeout_secs: 10
        }
    );
    // A profile without a source is a keychain profile.
    let cfg = Config::from_toml("version = 2\n[[profile]]\nname = \"v\"\n").unwrap();
    assert_eq!(cfg.profiles[0].source, Source::Keychain);
}

/// A valid file with one line added to one table.
fn with_extra(table: &str, line: &str) -> String {
    let mut out = String::from("version = 2\n");
    for (name, body) in [
        (
            "bmc",
            "id = \"a\"\nname = \"a\"\nhost = \"192.0.2.1\"\ndriver = \"generic\"\n",
        ),
        ("profile", "name = \"p\"\nusername = \"u\"\n"),
        (
            "proxy",
            "name = \"x\"\nkind = \"socks5\"\nhost = \"127.0.0.1\"\nport = 1080\n",
        ),
        ("filter", "name = \"f\"\n"),
    ] {
        out.push_str(&format!("[[{name}]]\n{body}"));
        if name == table {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

#[test]
fn a_password_key_is_refused_in_every_table() {
    // The file without the extra line is fine: what is refused below is
    // the key, not the rest of the file.
    Config::from_toml(&with_extra("none", "")).unwrap();

    for table in ["bmc", "profile", "proxy", "filter"] {
        for key in ["password", "secret", "token", "passphrase"] {
            let text = with_extra(table, &format!("{key} = \"NEEDLE-not-a-real-one\""));
            let err = Config::from_toml(&text).unwrap_err();
            assert!(err.contains(key), "[[{table}]] {key}: {err}");
            assert!(err.contains("unknown field"), "[[{table}]] {key}: {err}");
        }
    }
    // Also in settings, and at the top.
    assert!(Config::from_toml("[settings]\npassword = \"x\"\n").is_err());
    assert!(Config::from_toml("password = \"x\"\n").is_err());
    // And inside a command source and a key-file auth.
    assert!(
        Config::from_toml(
            "[[profile]]\nname = \"v\"\n[profile.source.command]\nargv = [\"/bin/true\"]\npassword = \"x\"\n"
        )
        .is_err()
    );
    assert!(
        Config::from_toml(
            "[[proxy]]\nname = \"j\"\nkind = \"ssh-jump\"\nhost = \"h\"\nport = 22\n[proxy.auth.key-file]\npath = \"/k\"\npassphrase = \"x\"\n"
        )
        .is_err()
    );
}

#[test]
fn a_file_with_a_password_is_refused_by_load_and_left_alone() {
    let (_dir, path) = config_file();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let text = with_extra("profile", "password = \"NEEDLE-not-a-real-one\"");
    std::fs::write(&path, &text).unwrap();
    match Config::load(&path) {
        Err(ConfigError::Parse { message, .. }) => {
            assert!(message.contains("password"), "{message}")
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
}

#[test]
fn a_dangling_profile_or_proxy_is_refused() {
    let base = "version = 2\n[[bmc]]\nid = \"a\"\nname = \"a\"\nhost = \"192.0.2.1\"\ndriver = \"generic\"\n";

    let err = Config::from_toml(&format!("{base}profile = \"gone\"\n")).unwrap_err();
    assert!(err.contains("gone") && err.contains("profile"), "{err}");
    let err = Config::from_toml(&format!("{base}proxy = \"nowhere\"\n")).unwrap_err();
    assert!(err.contains("nowhere") && err.contains("proxy"), "{err}");
    // With the tables present the same lines are fine.
    Config::from_toml(&format!(
        "{base}profile = \"gone\"\nproxy = \"nowhere\"\n[[profile]]\nname = \"gone\"\n[[proxy]]\nname = \"nowhere\"\nkind = \"socks5\"\nhost = \"127.0.0.1\"\nport = 1080\n"
    ))
    .unwrap();

    // The same through the editing calls: the config is not changed.
    let mut cfg = full();
    let before = cfg.clone();
    let mut bmc = Bmc::new("new", "192.0.2.50", "generic", "");
    bmc.profile = Some("gone".into());
    assert!(matches!(cfg.upsert(bmc.clone()), Err(ConfigError::Invalid(m)) if m.contains("gone")));
    assert!(matches!(
        cfg.upsert_without_driver(bmc),
        Err(ConfigError::Invalid(_))
    ));
    let mut bmc = Bmc::new("new", "192.0.2.50", "generic", "admin");
    bmc.proxy = Some("nowhere".into());
    assert!(matches!(cfg.upsert(bmc), Err(ConfigError::Invalid(m)) if m.contains("nowhere")));
    assert_eq!(cfg, before);
}

#[test]
fn a_profile_or_proxy_in_use_cannot_be_removed() {
    let (_dir, path) = config_file();
    let mut cfg = full();
    let before = cfg.clone();

    match cfg.remove_profile("lab") {
        Err(ConfigError::InUse { what, name, users }) => {
            assert_eq!((what, name.as_str()), ("profile", "lab"));
            assert_eq!(users, ["node 12"]);
        }
        other => panic!("{other:?}"),
    }
    match cfg.remove_proxy("jump-key") {
        Err(ConfigError::InUse { what, name, users }) => {
            assert_eq!((what, name.as_str()), ("proxy", "jump-key"));
            assert_eq!(users, ["node 12"]);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(cfg, before);
    assert_eq!(cfg.profile_users("lab"), ["node 12"]);
    assert_eq!(cfg.proxy_users("socks"), Vec::<String>::new());

    // Unused ones go, and so do the others once nothing names them.
    assert_eq!(cfg.remove_profile("asked").unwrap().name, "asked");
    assert_eq!(cfg.remove_proxy("socks").unwrap().port, 1080);
    assert!(matches!(
        cfg.remove_profile("asked"),
        Err(ConfigError::Invalid(_))
    ));
    cfg.remove("n12").unwrap();
    cfg.remove_profile("lab").unwrap();
    cfg.remove_proxy("jump-key").unwrap();

    // What is left can be saved and loaded: nothing dangles.
    cfg.save(&path).unwrap();
    let back = Config::load(&path).unwrap();
    assert_eq!(back, cfg);
    assert_eq!(
        back.profiles
            .iter()
            .map(|p| p.name.as_str())
            .collect::<Vec<_>>(),
        ["vault"]
    );
    assert!(back.profile("lab").is_none() && back.proxy("jump-key").is_none());
}

#[test]
fn profiles_proxies_and_filters_are_checked_when_set() {
    let mut cfg = Config::default();
    let command = |argv: &[&str], timeout_secs| Profile {
        name: "v".into(),
        username: String::new(),
        source: Source::Command {
            argv: argv.iter().map(|s| s.to_string()).collect(),
            timeout_secs,
        },
    };
    assert!(cfg.upsert_profile(command(&[], 10)).is_err());
    assert!(
        cfg.upsert_profile(command(&["fetch-secret"], 10)).is_err(),
        "not an absolute path"
    );
    assert!(cfg.upsert_profile(command(&[TRUE], 0)).is_err());
    assert!(cfg.upsert_profile(command(&[TRUE], 301)).is_err());
    cfg.upsert_profile(command(&[TRUE], 300)).unwrap();
    assert!(cfg.profiles.len() == 1);

    let proxy = |kind, host: &str, port, auth| ProxyDef {
        name: "x".into(),
        kind,
        host: host.into(),
        port,
        username: String::new(),
        auth,
        default: false,
        tags: Vec::new(),
        sites: Vec::new(),
        ca_bundle: None,
        advertise_host: None,
    };
    assert!(
        cfg.upsert_proxy(proxy(ProxyKind::Socks5, "", 1080, None))
            .is_err()
    );
    assert!(
        cfg.upsert_proxy(proxy(ProxyKind::Socks5, "http://p", 1080, None))
            .is_err()
    );
    assert!(
        cfg.upsert_proxy(proxy(ProxyKind::Socks5, "p", 0, None))
            .is_err()
    );
    assert!(
        cfg.upsert_proxy(proxy(ProxyKind::Socks5, "p", 1080, Some(JumpAuth::Agent)))
            .is_err()
    );
    assert!(cfg.proxies.is_empty());

    // A second entry with the same name replaces the first.
    cfg.upsert_filter(SavedFilter {
        name: "f".into(),
        text: "one".into(),
        ..empty_filter()
    })
    .unwrap();
    cfg.upsert_filter(SavedFilter {
        name: "f".into(),
        text: "two".into(),
        ..empty_filter()
    })
    .unwrap();
    assert_eq!(cfg.filters.len(), 1);
    assert_eq!(cfg.filter("f").unwrap().text, "two");
    assert!(cfg.upsert_filter(empty_filter()).is_err(), "no name");
    assert_eq!(cfg.remove_filter("f").unwrap().text, "two");
    assert!(cfg.remove_filter("f").is_none());

    // Duplicates in a file are refused.
    for table in ["profile", "filter"] {
        let text = format!("[[{table}]]\nname = \"same\"\n[[{table}]]\nname = \"same\"\n");
        let err = Config::from_toml(&text).unwrap_err();
        assert!(err.contains("duplicate") && err.contains("same"), "{err}");
    }
}

fn empty_filter() -> SavedFilter {
    SavedFilter {
        name: String::new(),
        text: String::new(),
        tags: Vec::new(),
        site: None,
        rack: None,
        firmware_below: None,
    }
}
