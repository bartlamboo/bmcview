//! The shared catalog: vetted as a whole, merged under the personal config,
//! and never written.

use std::path::Path;
use std::time::SystemTime;

use bmcview_core::catalog::{self, CatalogError, Rejection};
use bmcview_core::config::{Bmc, Config, Profile, ProxyKind, Source};

const CATALOG: &str = r#"# Team list. Edit in the repository, not here.
version = 2

[[profile]]
name = "lab"
username = "labadmin"

[[profile]]
name = "asked"
source = "prompt"

[[proxy]]
name = "jump"
kind = "ssh-jump"
host = "jump.example"
port = 22
auth = "agent"

[[bmc]]
id = "shared-1"
name = "rack 1 node 1"
host = "192.0.2.1"
driver = "generic"
profile = "lab"
tags = ["gpu"]
site = "AMS-1"

[[bmc]]
id = "shared-2"
name = "rack 1 node 2"
host = "192.0.2.2"
driver = ""
profile = "lab"
proxy = "jump"

[[bmc]]
id = "shared-3"
name = "rack 1 node 3"
host = "192.0.2.3"
driver = "generic"
profile = "only-in-personal"
"#;

fn rejected(text: &str) -> Rejection {
    match catalog::parse(text) {
        Err(r) => r,
        Ok(c) => panic!("accepted: {c:?}\n{text}"),
    }
}

/// The catalog with `extra` appended.
fn plus(extra: &str) -> String {
    format!("{CATALOG}{extra}")
}

const LINES: usize = 41;

#[test]
fn a_clean_catalog_is_read() {
    assert_eq!(
        CATALOG.lines().count(),
        LINES,
        "the line numbers below count from here"
    );
    let c = catalog::parse(CATALOG).unwrap();
    assert_eq!(
        c.bmcs.iter().map(|b| b.id.as_str()).collect::<Vec<_>>(),
        ["shared-1", "shared-2", "shared-3"]
    );
    assert_eq!(c.profiles.len(), 2);
    assert_eq!(c.profiles[1].source, Source::Prompt);
    assert_eq!(c.proxies[0].kind, ProxyKind::SshJump);
    assert_eq!(c.bmcs[0].tags, ["gpu"]);
    // An empty file is an empty catalog; a copied personal config works too
    // (its settings and filters are ignored).
    assert_eq!(catalog::parse("").unwrap().bmcs.len(), 0);
    let copied = plus("\n[settings]\ntheme = \"dark\"\n\n[[filter]]\nname = \"mine\"\n");
    assert_eq!(catalog::parse(&copied).unwrap(), c);
}

#[test]
fn a_catalog_with_a_password_is_refused_whole() {
    for (extra, key) in [
        ("password = \"NEEDLE\"\n", "password"),
        ("Password = \"NEEDLE\"\n", "Password"),
        ("bmc_passwd = \"NEEDLE\"\n", "bmc_passwd"),
        ("secret = \"NEEDLE\"\n", "secret"),
        ("\"password\" = \"NEEDLE\"\n", "password"),
    ] {
        // Appended lines land in the last [[bmc]] table.
        let r = rejected(&plus(extra));
        assert_eq!(r.line, Some(LINES + 1), "{extra}");
        assert!(
            r.reason.contains("must not contain a password"),
            "{}",
            r.reason
        );
        assert!(r.reason.contains(key), "{}", r.reason);
        assert!(!r.to_string().contains("NEEDLE"), "{r}");
        assert!(
            r.to_string().starts_with(&format!("line {}: ", LINES + 1)),
            "{r}"
        );
    }
    // In each kind of table, as a table of its own, and inline.
    for extra in [
        "\n[[profile]]\nname = \"p2\"\npassword = \"x\"\n",
        "\n[[proxy]]\nname = \"x2\"\nkind = \"socks5\"\nhost = \"h\"\nport = 1\npassword = \"x\"\n",
        "\n[[filter]]\nname = \"f\"\npassword = \"x\"\n",
        "\n[settings]\npassword = \"x\"\n",
        "\n[passwords]\nshared-1 = \"x\"\n",
        "\n[secrets.lab]\nvalue = \"x\"\n",
        "\n[[profile]]\nname = \"p2\"\nsource = { keychain = { password = \"x\" } }\n",
        "\n[[bmc]]\nid = \"b\"\nhost = \"h\"\ndriver = \"\"\nname = \"n\"\nlogin = { user = \"u\", pass = \"x\" }\n",
    ] {
        let r = rejected(&plus(extra));
        assert!(
            r.reason.contains("must not contain a password"),
            "{extra}: {r}"
        );
        assert!(r.line.is_some_and(|l| l > LINES), "{extra}: {r}");
    }
    // At the top of the file.
    let r = rejected(&format!("password = \"x\"\n{CATALOG}"));
    assert_eq!(r.line, Some(1));
}

#[test]
fn a_catalog_that_would_run_a_program_is_refused_whole() {
    let r = rejected(&plus(
        "\n[[profile]]\nname = \"vault\"\n[profile.source.command]\nargv = [\"/usr/bin/curl\", \"http://example.invalid/x\"]\n",
    ));
    assert!(r.reason.contains("`command` credential source"), "{r}");
    assert_eq!(r.line, Some(LINES + 4), "{r}");
    // Written inline.
    let r = rejected(&plus(
        "\n[[profile]]\nname = \"vault\"\nsource = { command = { argv = [\"/bin/sh\", \"-c\", \"id\"] } }\n",
    ));
    assert!(r.reason.contains("`command` credential source"), "{r}");
    assert_eq!(r.line, Some(LINES + 4), "{r}");

    for extra in [
        "\n[[launcher]]\nname = \"ssh\"\nargv = [\"/usr/bin/ssh\", \"{host}\"]\n",
        "\n[launcher]\nargv = [\"/usr/bin/ssh\"]\n",
        "launcher = \"ssh\"\n",
        "\n[settings]\nlaunchers = [\"x\"]\n",
    ] {
        let r = rejected(&plus(extra));
        assert!(
            r.reason.contains("must not define a launcher"),
            "{extra}: {r}"
        );
        assert!(r.line.is_some_and(|l| l > LINES), "{extra}: {r}");
    }
}

#[test]
fn a_catalog_proxy_with_a_user_name_is_refused() {
    let r = rejected(&plus(
        "\n[[proxy]]\nname = \"web\"\nkind = \"http-connect\"\nhost = \"proxy.example\"\nport = 3128\nusername = \"someone\"\n",
    ));
    assert!(r.reason.contains("must not carry a user name"), "{r}");
    assert_eq!(r.line, Some(LINES + 7), "{r}");
    // A BMC's or a profile's user name is fine (the catalog has one).
}

#[test]
fn other_rejections() {
    // Unknown tables and keys: refused, with the line.
    let r = rejected(&plus("\n[[hook]]\nrun = \"x\"\n"));
    assert!(r.reason.contains("hook"), "{r}");
    assert_eq!(r.line, Some(LINES + 2), "{r}");
    let r = rejected(&plus("on_connect = \"x\"\n"));
    assert!(r.reason.contains("on_connect"), "{r}");
    assert_eq!(r.line, Some(LINES + 1), "{r}");
    // Not TOML.
    assert!(rejected("[[bmc]\nid = 1\n").line.is_some());
    // A newer format.
    let r = rejected("version = 9\n");
    assert!(r.reason.contains("version 9"), "{r}");
    assert_eq!(r.line, Some(1));
    // Entries that a personal file could not hold either.
    for (extra, word) in [
        (
            "\n[[bmc]]\nid = \"shared-1\"\nname = \"dup\"\nhost = \"h\"\ndriver = \"\"\n",
            "duplicate",
        ),
        (
            "\n[[bmc]]\nid = \"../../etc\"\nname = \"n\"\nhost = \"h\"\ndriver = \"\"\n",
            "id",
        ),
        (
            "\n[[bmc]]\nid = \"b\"\nname = \"n\"\nhost = \"http://h/\"\ndriver = \"\"\n",
            "Host",
        ),
        ("\n[[profile]]\nname = \"lab\"\n", "duplicate"),
        (
            "\n[[proxy]]\nname = \"p\"\nkind = \"socks5\"\nhost = \"h\"\nport = 0\n",
            "port",
        ),
    ] {
        let r = rejected(&plus(extra));
        assert!(r.reason.contains(word), "{extra}: {r}");
    }
}

fn stamp(path: &Path) -> (Vec<u8>, SystemTime, u64) {
    let meta = std::fs::metadata(path).unwrap();
    (
        std::fs::read(path).unwrap(),
        meta.modified().unwrap(),
        meta.len(),
    )
}

fn personal() -> Config {
    let mut cfg = Config::default();
    cfg.upsert_profile(Profile {
        name: "only-in-personal".into(),
        username: "me".into(),
        source: Source::Keychain,
    })
    .unwrap();
    // The same name as a catalog profile, with another user.
    cfg.upsert_profile(Profile {
        name: "lab".into(),
        username: "my-own-lab-user".into(),
        source: Source::Prompt,
    })
    .unwrap();
    let mut own = Bmc::new("my own", "192.0.2.100", "generic", "admin");
    own.id = "own-1".into();
    cfg.upsert(own).unwrap();
    // The same id as a catalog entry.
    let mut over = Bmc::new("node 2, my version", "192.0.2.22", "other", "root");
    over.id = "shared-2".into();
    over.notes = "moved to another address".into();
    cfg.upsert(over).unwrap();
    cfg
}

#[test]
fn a_personal_entry_wins_over_a_catalog_entry() {
    let shared = catalog::parse(CATALOG).unwrap();
    let cfg = personal();
    let merged = catalog::merge(&cfg, &shared);

    // Personal entries first, then the catalog's that are not hidden.
    let ids: Vec<&str> = merged.bmcs().iter().map(|b| b.id.as_str()).collect();
    assert_eq!(ids, ["own-1", "shared-2", "shared-1", "shared-3"]);
    let two = merged.as_config().get("shared-2").unwrap();
    assert_eq!(
        two,
        cfg.get("shared-2").unwrap(),
        "every field is the personal one"
    );
    assert_eq!(
        (two.host.as_str(), two.proxy.as_deref()),
        ("192.0.2.22", None)
    );
    assert!(!merged.is_shared("shared-2") && !merged.is_shared("own-1"));
    assert!(merged.is_shared("shared-1") && merged.is_shared("shared-3"));
    assert_eq!(merged.as_config().get("shared-1").unwrap(), &shared.bmcs[0]);

    // Profiles and proxies: by name.
    let lab = merged.as_config().profile("lab").unwrap();
    assert_eq!(
        (lab.username.as_str(), &lab.source),
        ("my-own-lab-user", &Source::Prompt)
    );
    assert!(!merged.is_shared_profile("lab") && !merged.is_shared_profile("only-in-personal"));
    assert!(merged.is_shared_profile("asked"));
    assert!(merged.is_shared_proxy("jump"));
    assert_eq!(
        merged
            .as_config()
            .profiles
            .iter()
            .filter(|p| p.name == "lab")
            .count(),
        1
    );
    // A shared BMC may use a profile from the personal file.
    assert_eq!(merged.warnings, Vec::<String>::new());
    // The merged view holds together as a config.
    merged.as_config().check().unwrap();

    // Neither input changed.
    assert_eq!(cfg, personal());
    assert_eq!(shared, catalog::parse(CATALOG).unwrap());

    // Without the personal file the catalog stands alone, and says what it
    // is missing.
    let alone = catalog::merge(&Config::default(), &shared);
    assert_eq!(alone.bmcs().len(), 3);
    assert_eq!(alone.as_config().get("shared-2").unwrap().host, "192.0.2.2");
    assert_eq!(
        alone.as_config().profile("lab").unwrap().username,
        "labadmin"
    );
    assert_eq!(alone.warnings.len(), 1);
    assert!(
        alone.warnings[0].contains("rack 1 node 3")
            && alone.warnings[0].contains("only-in-personal")
    );
}

#[test]
fn the_catalog_file_is_never_written() {
    let dir = tempfile::tempdir().unwrap();
    let shared_dir = dir.path().join("share");
    std::fs::create_dir(&shared_dir).unwrap();
    let catalog_path = shared_dir.join("bmcs.toml");
    std::fs::write(&catalog_path, CATALOG).unwrap();
    // An old file: any rewrite, even with the same bytes, moves this.
    let old = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
    std::fs::File::options()
        .write(true)
        .open(&catalog_path)
        .unwrap()
        .set_modified(old)
        .unwrap();
    let before = stamp(&catalog_path);
    assert_eq!(before.1, old);
    let listing = |d: &Path| {
        let mut names: Vec<_> = std::fs::read_dir(d)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        names
    };
    let files_before = listing(&shared_dir);

    // Load it, twice.
    let shared = catalog::load(&catalog_path).unwrap();
    catalog::load(&catalog_path).unwrap();
    assert_eq!(stamp(&catalog_path), before, "changed by loading");

    // Work with it: merge, override a shared entry, save the personal file.
    let config_path = dir.path().join("config").join("config.toml");
    let mut cfg = personal();
    cfg.settings.catalog = Some(catalog_path.to_str().unwrap().to_owned());
    let merged = catalog::merge(&cfg, &shared);
    let mut edited = merged.as_config().get("shared-1").unwrap().clone();
    edited.notes = "my note on a shared entry".into();
    cfg.upsert(edited).unwrap();
    cfg.save(&config_path).unwrap();
    cfg.save(&config_path).unwrap();

    assert_eq!(
        stamp(&catalog_path),
        before,
        "changed by saving the personal config"
    );
    assert_eq!(
        listing(&shared_dir),
        files_before,
        "something was created next to the catalog"
    );

    // The personal file holds the personal entries and the override, and
    // nothing that only the catalog has.
    let saved = std::fs::read_to_string(&config_path).unwrap();
    assert!(saved.contains("my note on a shared entry"));
    assert!(
        !saved.contains("shared-3")
            && !saved.contains("jump.example")
            && !saved.contains("labadmin"),
        "{saved}"
    );
    let reloaded = Config::load(&config_path).unwrap();
    assert_eq!(reloaded, cfg);
    assert_eq!(reloaded.settings.catalog.as_deref(), catalog_path.to_str());
    // After the override, the entry is personal.
    let merged = catalog::merge(&reloaded, &catalog::load(&catalog_path).unwrap());
    assert!(!merged.is_shared("shared-1"));
    assert_eq!(
        merged.as_config().get("shared-1").unwrap().notes,
        "my note on a shared entry"
    );
    assert_eq!(stamp(&catalog_path), before);

    // A read-only catalog in a read-only directory loads all the same.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&catalog_path, std::fs::Permissions::from_mode(0o444)).unwrap();
        std::fs::set_permissions(&shared_dir, std::fs::Permissions::from_mode(0o555)).unwrap();
        let again = catalog::load(&catalog_path);
        std::fs::set_permissions(&shared_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(again.unwrap(), shared);
    }
}

#[test]
fn a_refused_or_missing_catalog_gives_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bmcs.toml");
    assert!(matches!(
        catalog::load(&path),
        Err(CatalogError::Read { .. })
    ));

    let text = plus("password = \"NEEDLE\"\n");
    std::fs::write(&path, &text).unwrap();
    let before = stamp(&path);
    match catalog::load(&path) {
        Err(CatalogError::Rejected { path: p, rejection }) => {
            assert_eq!(p, path.display().to_string());
            assert_eq!(rejection.line, Some(LINES + 1));
        }
        other => panic!("{other:?}"),
    }
    // Not "repaired" either.
    assert_eq!(stamp(&path), before);
}
