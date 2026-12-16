//! Import and export of the BMC list. A file with a password column
//! imports nothing at all.

use std::collections::HashMap;

use bmcview_core::config::{Bmc, Config, Profile, Source};
use bmcview_core::import::{
    self, COLUMNS, INVENTORY_COLUMNS, ImportError, Mapping, Preview, RowError,
};
use bmcview_core::inventory::InfoRecord;

fn with_profile(name: &str) -> Config {
    let mut cfg = Config::default();
    cfg.upsert_profile(Profile {
        name: name.into(),
        username: "labadmin".into(),
        source: Source::Keychain,
    })
    .unwrap();
    cfg
}

/// An entry as the importer should build it; the id is random, so it is
/// taken from `actual`.
#[allow(clippy::too_many_arguments)]
fn entry(
    actual: &Bmc,
    name: &str,
    host: &str,
    port: Option<u16>,
    driver: &str,
    username: &str,
    profile: Option<&str>,
    tags: &[&str],
    place: [&str; 3],
    notes: &str,
    asset_tag: &str,
) -> Bmc {
    Bmc {
        id: actual.id.clone(),
        name: name.into(),
        host: host.into(),
        port,
        driver: driver.into(),
        username: username.into(),
        favourite: false,
        tags: tags.iter().map(|t| t.to_string()).collect(),
        site: place[0].into(),
        rack: place[1].into(),
        unit: place[2].into(),
        notes: notes.into(),
        asset_tag: asset_tag.into(),
        profile: profile.map(str::to_owned),
        proxy: None,
        view_only: false,
        keyboard_layout: None,
    }
}

const OWN_CSV: &str = "\
name,host,port,driver,username,profile,tags,site,rack,unit,notes,asset_tag
node 1,192.0.2.1,,generic,admin,,gpu;row a,AMS-1,A01,U10,first node,AT-1
 node 2 , bmc-2.example ,8443,,,lab,\"gpu, spare\",AMS-1,A01,U12-13,\"two lines
of notes, with a comma and a \"\"quote\"\"\",
,192.0.2.3,,,,,,,,,,
";

#[test]
fn a_csv_file_becomes_config_entries_field_by_field() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let mut cfg = with_profile("lab");

    let preview = import::preview_csv(OWN_CSV, &Mapping::standard(), &cfg).unwrap();
    assert_eq!(preview.errors, []);
    assert_eq!(
        preview.rows.iter().map(|r| r.line).collect::<Vec<_>>(),
        [2, 3, 5]
    );
    // A preview changes nothing.
    assert!(cfg.bmcs.is_empty());

    assert_eq!(import::apply(&preview, &mut cfg).unwrap(), 3);
    cfg.save(&path).unwrap();

    // Compare what the saved file holds, not the preview.
    let saved = Config::load(&path).unwrap();
    assert_eq!(saved.bmcs.len(), 3);
    let b = &saved.bmcs;
    assert_eq!(
        b[0],
        entry(
            &b[0],
            "node 1",
            "192.0.2.1",
            None,
            "generic",
            "admin",
            None,
            &["gpu", "row a"],
            ["AMS-1", "A01", "U10"],
            "first node",
            "AT-1"
        )
    );
    assert_eq!(
        b[1],
        entry(
            &b[1],
            "node 2",
            "bmc-2.example",
            Some(8443),
            "",
            "",
            Some("lab"),
            &["gpu", "spare"],
            ["AMS-1", "A01", "U12-13"],
            "two lines\nof notes, with a comma and a \"quote\"",
            ""
        )
    );
    assert_eq!(
        b[2],
        entry(
            &b[2],
            "",
            "192.0.2.3",
            None,
            "",
            "",
            None,
            &[],
            ["", "", ""],
            "",
            ""
        )
    );
    // Each got an id of its own.
    assert!(b[0].id != b[1].id && b[1].id != b[2].id && b[0].id.len() >= 16);
}

#[test]
fn a_password_column_imports_nothing_and_leaves_the_config_file_alone() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let mut existing = Bmc::new("already here", "192.0.2.200", "generic", "admin");
    existing.id = "existing".into();
    let mut cfg = Config::default();
    cfg.upsert(existing).unwrap();
    cfg.save(&path).unwrap();
    let bytes_before = std::fs::read(&path).unwrap();
    let in_memory_before = cfg.clone();

    let good_rows = "node 1,192.0.2.1,NEEDLE-a-password\nnode 2,192.0.2.2,\n";
    for header in [
        "name,host,password",
        "name,host,Password",
        "name,host, IPMI Password ",
        "name,host,bmc_passwd",
        "name,host,pass",
        "name,host,BMC pass",
        "name,host,root_pwd",
        "name,host,Secret",
        "name,host,ssh passphrase",
    ] {
        let text = format!("{header}\n{good_rows}");
        // What a caller does: preview, and only apply and save a preview.
        match import::preview_csv(&text, &Mapping::standard(), &cfg) {
            Err(ImportError::Secret { line: 1, column }) => {
                assert_eq!(column, header.split(',').nth(2).unwrap().trim());
            }
            Ok(preview) => {
                import::apply(&preview, &mut cfg).unwrap();
                cfg.save(&path).unwrap();
                panic!("{header:?} was imported");
            }
            Err(other) => panic!("{header:?}: {other:?}"),
        }
        assert_eq!(cfg, in_memory_before);
        assert_eq!(std::fs::read(&path).unwrap(), bytes_before, "{header:?}");
    }
    // The same rows without that column do import: the column was the reason.
    let preview = import::preview_csv(
        "name,host,comment\nnode 1,192.0.2.1,x\nnode 2,192.0.2.2,\n",
        &Mapping::standard(),
        &cfg,
    )
    .unwrap();
    assert_eq!(preview.rows.len(), 2);

    // The message tells the user what to do, and repeats no cell.
    let err = import::preview_csv(
        &format!("name,host,password\n{good_rows}"),
        &Mapping::standard(),
        &cfg,
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("line 1") && err.contains("\"password\"") && err.contains("keychain"),
        "{err}"
    );
    assert!(!err.contains("NEEDLE"), "{err}");

    // JSON: a secret-like key anywhere, in any entry.
    for text in [
        r#"[{"host": "192.0.2.1"}, {"host": "192.0.2.2", "password": "NEEDLE"}]"#,
        r#"[{"host": "192.0.2.1", "extra": {"deep": [{"Passwd": "NEEDLE"}]}}]"#,
    ] {
        assert!(
            matches!(
                import::preview_json(text, &cfg),
                Err(ImportError::Secret { .. })
            ),
            "{text}"
        );
    }
    assert_eq!(std::fs::read(&path).unwrap(), bytes_before);
}

#[test]
fn which_names_look_like_a_secret() {
    for name in [
        "password",
        "PASSWORD",
        "Pass",
        "bmc-pass",
        "pass_bmc",
        "passwd",
        "pwd",
        "client_secret",
        "Passphrase",
    ] {
        assert!(import::looks_like_secret(name), "{name}");
    }
    for name in [
        "name",
        "host",
        "Position",
        "Asset tag",
        "passenger",
        "compass point",
        "Description",
        "Tags",
    ] {
        assert!(!import::looks_like_secret(name), "{name}");
    }
}

fn errors(preview: &Preview) -> Vec<(usize, &str)> {
    preview
        .errors
        .iter()
        .map(|e| (e.line, e.message.as_str()))
        .collect()
}

#[test]
fn bad_rows_are_reported_with_their_line_numbers() {
    let mut cfg = with_profile("lab");
    let mut existing = Bmc::new("already here", "BMC-9.example", "generic", "admin");
    existing.port = Some(8443);
    cfg.upsert(existing).unwrap();

    let text = "\
name,host,port,profile,tags
ok 1,192.0.2.1,,,
no host,,,,
bad port,192.0.2.3,https,,
port zero,192.0.2.4,0,,
big port,192.0.2.5,70000,,
no such profile,192.0.2.6,,nowhere,
\"quoted
over two lines\",192.0.2.7,,lab,
a url,https://192.0.2.8/,,,
has space,192.0 .2.9,,,
twice,192.0.2.1,,,
twice other case,BMC-X.example,,,
twice other case 2,bmc-x.EXAMPLE,,,
known,bmc-9.example,8443,,
same host other port,bmc-9.example,,,
too,many,fields,here,and,more
ok last,192.0.2.20,443,lab,a;b
";
    let preview = import::preview_csv(text, &Mapping::standard(), &cfg).unwrap();
    assert_eq!(
        errors(&preview),
        [
            (3, "no host"),
            (4, "\"https\" is not a port number"),
            (5, "\"0\" is not a port number"),
            (6, "\"70000\" is not a port number"),
            (7, "the profile \"nowhere\" does not exist; create it first"),
            (
                10,
                "Host must be a name or IP address, without spaces or a path."
            ),
            (
                11,
                "Host must be a name or IP address, without spaces or a path."
            ),
            (12, "same address as line 2"),
            (14, "same address as line 13"),
            (15, "bmc-9.example is already in bmcview"),
            (17, "6 fields, but the header has 5"),
        ]
    );
    let good: Vec<(usize, &str)> = preview
        .rows
        .iter()
        .map(|r| (r.line, r.bmc.title()))
        .collect();
    assert_eq!(
        good,
        [
            (2, "ok 1"),
            (8, "quoted\nover two lines"),
            (13, "twice other case"),
            (16, "same host other port"),
            (18, "ok last"),
        ]
    );
    // The good rows can still be applied; the bad ones are not in the config.
    assert_eq!(import::apply(&preview, &mut cfg).unwrap(), 5);
    assert_eq!(cfg.bmcs.len(), 6);
    assert!(cfg.bmcs.iter().all(|b| !b.host.contains("192.0.2.3")));

    // Importing the same file again adds nothing.
    let again = import::preview_csv(text, &Mapping::standard(), &cfg).unwrap();
    assert_eq!(again.rows.len(), 0);
    assert_eq!(again.errors.len(), 16);
}

#[test]
fn files_that_are_not_a_list_are_refused_whole() {
    let cfg = Config::default();
    let m = Mapping::standard();
    assert_eq!(import::preview_csv("", &m, &cfg), Err(ImportError::Empty));
    assert_eq!(
        import::preview_csv("name,address\na,192.0.2.1\n", &m, &cfg),
        Err(ImportError::NoHostColumn("host".into()))
    );
    assert!(matches!(
        import::preview_csv(
            "name,host\nok,192.0.2.1\n\"never closed,192.0.2.2\nmore\n",
            &m,
            &cfg
        ),
        Err(ImportError::Syntax { line: 3, .. })
    ));
    assert!(matches!(
        import::preview_json("[{\"host\": \"192.0.2.1\"},\n{\"host\": }]", &cfg),
        Err(ImportError::Syntax { line: 2, .. })
    ));
    assert!(matches!(
        import::preview_json("{\"host\": \"192.0.2.1\"}", &cfg),
        Err(ImportError::Syntax { line: 1, .. })
    ));
    // A header alone is a valid, empty list.
    assert_eq!(
        import::preview_csv("name,host\n", &m, &cfg).unwrap(),
        Preview::default()
    );
}

/// Entries using every field the format carries.
fn sample() -> Config {
    let mut cfg = with_profile("lab");
    let mut a = Bmc::new("node, with a comma", "192.0.2.1", "generic", "admin");
    a.port = Some(8443);
    a.tags = vec!["gpu".into(), "row a".into()];
    a.site = "AMS-1".into();
    a.rack = "A01".into();
    a.unit = "U10".into();
    a.notes = "line one\nline two; \"quoted\", done".into();
    a.asset_tag = "AT-1".into();
    let mut b = Bmc::new("", "bmc-2.example", "", "");
    b.profile = Some("lab".into());
    let mut c = Bmc::new("ünïcode näme", "2001:db8::17", "other", "root");
    c.tags = vec!["one".into()];
    for bmc in [a, b, c] {
        cfg.upsert_without_driver(bmc).unwrap();
    }
    cfg
}

/// The fields the file format carries (not the id, favourite, proxy,
/// view-only or keyboard layout).
fn carried(cfg: &Config) -> Vec<Bmc> {
    cfg.bmcs
        .iter()
        .map(|b| Bmc {
            id: String::new(),
            ..b.clone()
        })
        .collect()
}

#[test]
fn export_then_import_gives_the_same_entries() {
    let source = sample();
    let csv = import::export_csv(&source.bmcs);
    let json = import::export_json(&source.bmcs);

    // The CSV starts with the documented header.
    assert_eq!(csv.lines().next().unwrap(), COLUMNS.join(","));
    assert!(!import::looks_like_secret(&COLUMNS.join(" ")));

    for (format, preview) in [
        (
            "csv",
            import::preview_csv(&csv, &Mapping::standard(), &with_profile("lab")).unwrap(),
        ),
        (
            "json",
            import::preview_json(&json, &with_profile("lab")).unwrap(),
        ),
    ] {
        assert_eq!(preview.errors, [], "{format}");
        let mut target = with_profile("lab");
        assert_eq!(import::apply(&preview, &mut target).unwrap(), 3, "{format}");
        assert_eq!(carried(&target), carried(&source), "{format}");
        // Fresh ids: importing a colleague's export never replaces an entry.
        for (new, old) in target.bmcs.iter().zip(&source.bmcs) {
            assert_ne!(new.id, old.id, "{format}");
        }
        // A second generation is byte-identical.
        match format {
            "csv" => assert_eq!(import::export_csv(&target.bmcs), csv),
            _ => assert_eq!(import::export_json(&target.bmcs), json),
        }
    }

    // What an export never contains.
    let mut private = sample();
    private.bmcs[0].favourite = true;
    private.bmcs[0].view_only = true;
    private.bmcs[0].keyboard_layout = Some("de".into());
    assert_eq!(import::export_csv(&private.bmcs), csv);
    assert_eq!(import::export_json(&private.bmcs), json);
    assert!(!csv.contains(&source.bmcs[0].id) && !json.contains(&source.bmcs[0].id));
}

#[test]
fn a_json_list_with_both_spellings_of_tags_and_port() {
    let cfg = Config::default();
    let text = r#"[
  {"name": "a", "host": "192.0.2.1", "port": 8443, "tags": ["x", "y z"], "site": "S", "unknown": [1, 2]},
  {"host": "192.0.2.2", "port": "623", "tags": "x; y", "rack": null},
  "just text",
  {"name": "no host"},
  {"host": "192.0.2.5", "tags": [1]},
  {"host": "192.0.2.6", "name": {"first": "x"}},
  {"host": "192.0.2.1", "port": 8443}
]"#;
    let preview = import::preview_json(text, &cfg).unwrap();
    assert_eq!(
        errors(&preview),
        [
            (4, "not an object"),
            (5, "no host"),
            (6, "\"tags\" must be a list of text"),
            (7, "\"name\" must be text"),
            (8, "same address as line 2"),
        ]
    );
    assert_eq!(preview.rows.len(), 2);
    let a = &preview.rows[0].bmc;
    assert_eq!(
        (a.name.as_str(), a.host.as_str(), a.port, a.site.as_str()),
        ("a", "192.0.2.1", Some(8443), "S")
    );
    assert_eq!(a.tags, ["x", "y z"]);
    let b = &preview.rows[1].bmc;
    assert_eq!(
        (b.host.as_str(), b.port, b.rack.as_str()),
        ("192.0.2.2", Some(623), "")
    );
    assert_eq!(b.tags, ["x", "y"]);
    assert_eq!((preview.rows[0].line, preview.rows[1].line), (2, 3));
}

/// A device export with every column switched on, in the layout the
/// inventory tool writes: addresses with a prefix length, tags in one
/// quoted cell, position as a decimal.
const NETBOX: &str = "\
Name,Status,Tenant,Site,Location,Rack,Position,Role,Manufacturer,Type,Serial number,Asset tag,IP Address,IPv4 Address,IPv6 Address,OOB IP,Platform,Description,Tags,Comments
ams1-gpu-017,Active,Research,AMS-1,Hall 2,B07,21.0,Server,Example Corp,EX-2200,SN0000417,AT-00417,10.20.0.17/24,10.20.0.17/24,,10.30.0.17/24,Linux,GPU node,\"gpu,row-b\",
ams1-gpu-018,Active,Research,AMS-1,Hall 2,B07,23.0,Server,Example Corp,EX-2200,SN0000418,,10.20.0.18/24,10.20.0.18/24,,10.30.0.18/24,Linux,,gpu,\"racked 2026, see ticket\"
ams1-sw-001,Active,,AMS-1,Hall 2,B01,42.0,Switch,Example Corp,SW-48,SN0000900,AT-00900,10.20.0.2/24,10.20.0.2/24,,,,Top of rack,,
ams1-db-003,Planned,Research,AMS-1,,,,Server,Example Corp,EX-1100,SN0000503,,,,,2001:db8:30::3/64,,,,
";

#[test]
fn the_netbox_preset_reads_a_device_export() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let mut cfg = Config::default();

    let preview = import::preview_csv(NETBOX, &Mapping::netbox(), &cfg).unwrap();
    // The switch has no out-of-band address: reported, not guessed from
    // its primary address.
    assert_eq!(
        preview.errors,
        [RowError {
            line: 4,
            message: "no host".into()
        }]
    );
    import::apply(&preview, &mut cfg).unwrap();
    cfg.save(&path).unwrap();

    let saved = Config::load(&path).unwrap();
    let b = &saved.bmcs;
    assert_eq!(b.len(), 3);
    assert_eq!(
        b[0],
        entry(
            &b[0],
            "ams1-gpu-017",
            "10.30.0.17",
            None,
            "",
            "",
            None,
            &["gpu", "row-b"],
            ["AMS-1", "B07", "21.0"],
            "GPU node",
            "AT-00417"
        )
    );
    assert_eq!(
        b[1],
        entry(
            &b[1],
            "ams1-gpu-018",
            "10.30.0.18",
            None,
            "",
            "",
            None,
            &["gpu"],
            ["AMS-1", "B07", "23.0"],
            "",
            ""
        )
    );
    assert_eq!(
        b[2],
        entry(
            &b[2],
            "ams1-db-003",
            "2001:db8:30::3",
            None,
            "",
            "",
            None,
            &[],
            ["AMS-1", "", ""],
            "",
            ""
        )
    );
    // The host's own address was not taken for the BMC's.
    assert!(!std::fs::read_to_string(&path).unwrap().contains("10.20.0."));

    // The same file through the standard mapping has no "host" column.
    assert_eq!(
        import::preview_csv(NETBOX, &Mapping::standard(), &cfg),
        Err(ImportError::NoHostColumn("host".into()))
    );
}

#[test]
fn a_custom_mapping_and_a_semicolon_file() {
    let cfg = Config::default();
    let mapping = Mapping {
        name: Some("Hostname".into()),
        host: "mgmt address".into(),
        tags: Some("labels".into()),
        notes: None,
        ..Mapping::standard()
    };
    let text = "\u{feff}Hostname;Mgmt Address;Labels;Notes\r\nn1;192.0.2.1/24;a,b;ignored\r\n";
    let preview = import::preview_csv(text, &mapping, &cfg).unwrap();
    // Without the prefix-length setting a slash is not stripped.
    assert_eq!(
        errors(&preview),
        [(
            2,
            "Host must be a name or IP address, without spaces or a path."
        )]
    );
    let mapping = Mapping {
        host_has_prefix_length: true,
        ..mapping
    };
    let preview = import::preview_csv(text, &mapping, &cfg).unwrap();
    assert_eq!(preview.errors, []);
    let b = &preview.rows[0].bmc;
    assert_eq!(
        (b.name.as_str(), b.host.as_str(), b.notes.as_str()),
        ("n1", "192.0.2.1", "")
    );
    assert_eq!(b.tags, ["a", "b"]);
}

#[test]
fn the_inventory_export_joins_entries_with_what_was_last_read() {
    let cfg = sample();
    let mut info = HashMap::new();
    info.insert(
        cfg.bmcs[0].id.clone(),
        InfoRecord {
            as_of: "2026-01-02T03:04:05.678Z".into(),
            manufacturer: Some("Example Corp".into()),
            model: Some("EX-2200".into()),
            serial: Some("SN0000417".into()),
            board_serial: Some("BS17".into()),
            chassis_serial: Some("CS17".into()),
            asset_tag: Some("reported-tag".into()),
            hostname: Some("gpu-017".into()),
            bmc_mac: Some("02:00:00:00:00:17".into()),
            nic_macs: vec!["02:00:00:00:01:17".into(), "02:00:00:00:02:17".into()],
            bios_version: Some("2.4".into()),
            bmc_firmware: Some("1.30.05".into()),
            ..InfoRecord::default()
        },
    );
    let csv = import::export_inventory_csv(&cfg.bmcs, &info);
    let mut lines = csv.split("\r\n");
    assert_eq!(lines.next().unwrap(), INVENTORY_COLUMNS.join(","));
    // The first entry's notes hold a line break, so take the whole text.
    // A cell with a semicolon is quoted: spreadsheets in many locales
    // split on it.
    let body: Vec<&str> = lines.collect();
    assert_eq!(
        body.join("\r\n"),
        "\"node, with a comma\",192.0.2.1,8443,generic,admin,\"gpu;row a\",AMS-1,A01,U10,AT-1,\"line one\nline two; \"\"quoted\"\", done\",\
Example Corp,EX-2200,SN0000417,BS17,CS17,reported-tag,gpu-017,02:00:00:00:00:17,\"02:00:00:00:01:17;02:00:00:00:02:17\",2.4,1.30.05,2026-01-02T03:04:05.678Z\r\n\
,bmc-2.example,,,,,,,,,,,,,,,,,,,,,\r\n\
ünïcode näme,2001:db8::17,,other,root,one,,,,,,,,,,,,,,,,,\r\n"
    );
    assert!(!import::looks_like_secret(&INVENTORY_COLUMNS.join(" ")));
}
