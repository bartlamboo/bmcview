//! The cache of what each BMC last reported, and the search over the saved
//! entries plus that cache.

#![allow(clippy::manual_is_multiple_of)] // the remainders read as one family here

use std::cmp::Ordering;
use std::collections::HashMap;
use std::time::{Duration, Instant, SystemTime};

use bmcview_core::config::{Bmc, SavedFilter};
use bmcview_core::inventory::{
    self, Found, Index, InfoCache, InfoRecord, InventoryError, Query, compare_versions,
};
use bmcview_core::paths::Paths;
use bmcview_driver_api::{PowerState, SystemInfo};

const COUNT: usize = 5_000;

/// Entry `n` of a generated fleet: 5 sites, 40 units per rack, every 7th
/// machine has a GPU tag, firmware in a handful of versions.
fn machine(n: usize) -> (Bmc, Option<InfoRecord>) {
    let mut bmc = Bmc::new(
        &format!("node-{n:05}"),
        &format!("10.{}.{}.{}", 30 + n / 65_000, (n / 250) % 256, n % 250 + 1),
        "generic",
        "admin",
    );
    bmc.id = format!("id{n:05}");
    bmc.site = format!("SITE-{}", n % 5);
    bmc.rack = format!("R{:03}", n / 40);
    bmc.unit = format!("U{}", n % 40 + 1);
    bmc.asset_tag = format!("AT-{n:06}");
    bmc.tags = if n % 7 == 0 {
        vec!["GPU".into(), "row b".into()]
    } else {
        vec!["cpu".into()]
    };
    if n % 500 == 3 {
        bmc.notes = "Left fan replaced".into();
    }
    // Every 10th machine has never been read.
    if n % 10 == 9 {
        return (bmc, None);
    }
    let firmware = match n % 6 {
        0 => Some("1.9.2".to_owned()),
        1 => Some("1.10".to_owned()),
        2 => Some("1.30.05".to_owned()),
        3 => Some("2.0".to_owned()),
        4 => Some("v1.2 (build 7)".to_owned()),
        _ => None,
    };
    let record = InfoRecord {
        as_of: "2026-01-02T03:04:05.678Z".into(),
        manufacturer: Some("Example Corp".into()),
        model: Some(format!("EX-{}", 1000 + (n % 4) * 100)),
        serial: Some(format!("SN{n:07}X")),
        board_serial: Some(format!("BRD{n:07}")),
        chassis_serial: Some(format!("CHS{n:07}")),
        asset_tag: None,
        hostname: Some(format!("host-{n:05}.example")),
        bmc_mac: Some(format!(
            "02:00:5E:{:02X}:{:02X}:{:02X}",
            n >> 16,
            (n >> 8) & 0xff,
            n & 0xff
        )),
        nic_macs: vec![format!(
            "02:AA:5E:{:02X}:{:02X}:{:02X}",
            n >> 16,
            (n >> 8) & 0xff,
            n & 0xff
        )],
        bios_version: Some("3.1".into()),
        bmc_firmware: firmware,
        variant: None,
        source: "test".into(),
    };
    (bmc, Some(record))
}

fn fleet() -> (Vec<Bmc>, HashMap<String, InfoRecord>) {
    let mut bmcs = Vec::with_capacity(COUNT);
    let mut info = HashMap::new();
    for n in 0..COUNT {
        let (bmc, record) = machine(n);
        if let Some(r) = record {
            info.insert(bmc.id.clone(), r);
        }
        bmcs.push(bmc);
    }
    (bmcs, info)
}

fn ids(ns: &[usize]) -> Vec<String> {
    ns.iter().map(|n| format!("id{n:05}")).collect()
}

/// The slow, obvious answer to compare the index against.
fn by_hand(bmcs: &[Bmc], keep: impl Fn(usize, &Bmc) -> bool) -> Vec<String> {
    bmcs.iter()
        .enumerate()
        .filter(|(n, b)| keep(*n, b))
        .map(|(_, b)| b.id.clone())
        .collect()
}

#[test]
fn a_serial_finds_exactly_its_machine_among_five_thousand() {
    let (bmcs, info) = fleet();
    let built = Instant::now();
    let index = Index::build(&bmcs, &info);
    let build_time = built.elapsed();
    assert_eq!(index.len(), COUNT);
    assert!(!index.is_empty());

    for n in [0, 1, 417, 2_048, 4_998] {
        let serial = format!("SN{n:07}X");
        assert_eq!(
            index.search(&Query::text(&serial)).matches,
            ids(&[n]),
            "{serial}"
        );
        // Any letter case, and with spaces around.
        assert_eq!(
            index.search(&Query::text(&format!("  sn{n:07}x "))).matches,
            ids(&[n])
        );
        // The other serials too.
        assert_eq!(
            index.search(&Query::text(&format!("BRD{n:07}"))).matches,
            ids(&[n])
        );
        assert_eq!(
            index.search(&Query::text(&format!("chs{n:07}"))).matches,
            ids(&[n])
        );
    }
    // A machine that was never read has no serial to find; a serial nobody
    // has finds nothing.
    assert_eq!(index.search(&Query::text("SN0000009X")), Found::default());
    assert_eq!(index.search(&Query::text("SN9999999X")), Found::default());
    // Part of a serial finds every machine it is part of.
    let part = index.search(&Query::text("SN000041")).matches;
    assert_eq!(
        part,
        by_hand(&bmcs, |n, _| (410..420).contains(&n) && n % 10 != 9)
    );
    assert_eq!(part.len(), 9);

    // Measured: the slowest of many searches, in whatever profile this
    // test was built with.
    let queries: Vec<Query> = (0..200)
        .map(|i| Query::text(&format!("SN{:07}X", (i * 37) % COUNT)))
        .chain([
            Query::text("no-such-text-anywhere"),
            Query::text("example corp node gpu"),
            Query {
                text: "node".into(),
                tags: vec!["gpu".into()],
                site: Some("SITE-0".into()),
                rack: None,
                firmware_below: Some("1.30".into()),
            },
        ])
        .collect();
    let mut slowest = Duration::ZERO;
    let mut total = Duration::ZERO;
    for q in &queries {
        let started = Instant::now();
        let found = index.search(q);
        let took = started.elapsed();
        std::hint::black_box(found);
        slowest = slowest.max(took);
        total += took;
    }
    println!(
        "search over {COUNT} entries: mean {:?}, slowest {:?} of {} queries; index built in {:?}",
        total / queries.len() as u32,
        slowest,
        queries.len(),
        build_time
    );
    assert!(
        slowest < Duration::from_millis(50),
        "slowest search took {slowest:?}"
    );
    assert!(
        build_time < Duration::from_millis(500),
        "building the index took {build_time:?}"
    );
}

#[test]
fn every_identifying_field_is_searchable() {
    let (bmcs, info) = fleet();
    let index = Index::build(&bmcs, &info);
    let one = |text: &str| index.search(&Query::text(text)).matches;

    assert_eq!(one("node-00417"), ids(&[417]));
    assert_eq!(one("AT-000417"), ids(&[417]));
    assert_eq!(one("host-00417.example"), ids(&[417]));
    assert_eq!(one("10.30.1.168"), ids(&[417]));
    // MAC addresses: as written, in another case, with other separators,
    // and with none. 417 = 0x01A1.
    for mac in [
        "02:00:5E:00:01:A1",
        "02:00:5e:00:01:a1",
        "02-00-5E-00-01-A1",
        "0200.5e00.01a1",
        "02005e0001a1",
    ] {
        assert_eq!(one(mac), ids(&[417]), "{mac}");
    }
    assert_eq!(one("02:AA:5E:00:01:A1"), ids(&[417]), "a host NIC address");
    assert_eq!(one("5e-00-01-a1"), ids(&[417]), "the tail of an address");
    // A bare number is not looked up as part of an address: "0001" is in
    // nearly every MAC here, but in no name, serial or tag.
    assert_eq!(one("5e0001a1"), Vec::<String>::new());
    assert_eq!(
        one("00:01:a1"),
        ids(&[417]),
        "with separators a part is enough"
    );
    // Notes, model, tags, site, rack.
    assert_eq!(one("fan replaced"), by_hand(&bmcs, |n, _| n % 500 == 3));
    assert_eq!(
        one("EX-1300").len(),
        by_hand(&bmcs, |n, _| n % 4 == 3 && n % 10 != 9).len()
    );
    assert_eq!(one("row").len(), by_hand(&bmcs, |n, _| n % 7 == 0).len());
    assert_eq!(one("r010"), by_hand(&bmcs, |n, _| n / 40 == 10));
    // Every word must match, in any order; no word at all matches everything.
    assert_eq!(
        one("site-2 gpu R010"),
        by_hand(&bmcs, |n, _| n / 40 == 10 && n % 5 == 2 && n % 7 == 0)
    );
    assert_eq!(one("R010 GPU site-2"), one("site-2 gpu R010"));
    assert_eq!(one("node-00417 SN0000418X"), Vec::<String>::new());
    assert_eq!(one("").len(), COUNT);
    assert_eq!(one("   ").len(), COUNT);
    // The results come in the order of the list.
    assert_eq!(one("")[..3], ids(&[0, 1, 2])[..]);
    // What is not searched: user names, drivers, the unit.
    assert_eq!(one("admin"), Vec::<String>::new());
    assert_eq!(one("generic"), Vec::<String>::new());
}

#[test]
fn tags_site_and_rack_filter_exactly() {
    let (bmcs, info) = fleet();
    let index = Index::build(&bmcs, &info);
    let q = |tags: &[&str], site: Option<&str>, rack: Option<&str>| {
        index
            .search(&Query {
                text: String::new(),
                tags: tags.iter().map(|t| t.to_string()).collect(),
                site: site.map(str::to_owned),
                rack: rack.map(str::to_owned),
                firmware_below: None,
            })
            .matches
    };
    assert_eq!(q(&["gpu"], None, None), by_hand(&bmcs, |n, _| n % 7 == 0));
    assert_eq!(
        q(&["GPU", "Row B"], None, None),
        by_hand(&bmcs, |n, _| n % 7 == 0)
    );
    assert_eq!(
        q(&["gpu", "cpu"], None, None),
        Vec::<String>::new(),
        "every tag must be there"
    );
    // A tag is a whole tag, a site a whole site: "row" is not "row b",
    // "SITE" is not "SITE-1".
    assert_eq!(q(&["row"], None, None), Vec::<String>::new());
    assert_eq!(q(&[], Some("SITE"), None), Vec::<String>::new());
    assert_eq!(
        q(&[], Some("site-1"), None),
        by_hand(&bmcs, |n, _| n % 5 == 1)
    );
    assert_eq!(
        q(&[], None, Some("R003")),
        ids(&(120..160).collect::<Vec<_>>())
    );
    assert_eq!(q(&[], None, Some("R00")), Vec::<String>::new());
    assert_eq!(
        q(&["cpu"], Some("SITE-4"), Some("r003")),
        by_hand(&bmcs, |n, _| n / 40 == 3 && n % 5 == 4 && n % 7 != 0)
    );
    assert_eq!(q(&[], None, None).len(), COUNT);
}

#[test]
fn versions_compare_by_number_and_unknown_stays_unknown() {
    use Ordering::{Equal, Greater, Less};
    for (a, b, expected) in [
        ("1.9", "1.10", Some(Less)),
        ("1.10", "1.9", Some(Greater)),
        ("1.30.05", "1.30.5", Some(Equal)),
        ("2", "2.0.0", Some(Equal)),
        ("1.30", "1.30.1", Some(Less)),
        ("10.0", "9.99", Some(Greater)),
        (" 1.2 ", "1.2", Some(Equal)),
        ("0.9", "1", Some(Less)),
        // Anything that is not plain dotted numbers has no order.
        ("v1.2", "1.2", None),
        ("1.2", "1.2b", None),
        ("1.2-rc1", "1.2", None),
        ("R22_F15", "R23_F16", None),
        ("1..2", "1.2", None),
        ("1.2.", "1.2", None),
        ("", "1.2", None),
        ("1.2", "", None),
        ("-1.2", "1.2", None),
        ("+1", "1", None),
        ("1.2 (build 7)", "1.3", None),
        ("99999999999999999999999", "1", None),
    ] {
        assert_eq!(compare_versions(a, b), expected, "{a:?} against {b:?}");
        assert_eq!(
            compare_versions(b, a),
            expected.map(Ordering::reverse),
            "{b:?} against {a:?}"
        );
    }
    assert_eq!(inventory::firmware_below(Some("1.9.2"), "1.10"), Some(true));
    assert_eq!(inventory::firmware_below(Some("1.10"), "1.10"), Some(false));
    assert_eq!(inventory::firmware_below(Some("2.0"), "1.10"), Some(false));
    assert_eq!(inventory::firmware_below(None, "1.10"), None);
    assert_eq!(
        inventory::firmware_below(Some("v1.2 (build 7)"), "1.10"),
        None
    );
    assert_eq!(inventory::firmware_below(Some("1.2"), "latest"), None);
}

#[test]
fn firmware_below_keeps_the_unknown_apart() {
    let (bmcs, info) = fleet();
    let index = Index::build(&bmcs, &info);
    let read = |n: usize| n % 10 != 9;
    let query = |limit: &str| {
        index.search(&Query {
            firmware_below: Some(limit.into()),
            ..Query::default()
        })
    };

    // Below 1.30: 1.9.2 (n%6 == 0) and 1.10 (n%6 == 1), and only those.
    let found = query("1.30");
    assert_eq!(found.matches, by_hand(&bmcs, |n, _| read(n) && n % 6 <= 1));
    // Unknown: never read, read without a version, or a version that is
    // not dotted numbers. None of them is called old, none is called fine.
    assert_eq!(found.unknown, by_hand(&bmcs, |n, _| !read(n) || n % 6 >= 4));
    assert!(found.matches.iter().all(|id| !found.unknown.contains(id)));
    let neither = COUNT - found.matches.len() - found.unknown.len();
    assert_eq!(
        neither,
        by_hand(&bmcs, |n, _| read(n) && (n % 6 == 2 || n % 6 == 3)).len()
    );
    assert!(!found.matches.is_empty() && !found.unknown.is_empty() && neither > 0);

    // "1.10" is not below "1.9"; a string comparison would say it is.
    assert_eq!(
        query("1.9.3").matches,
        by_hand(&bmcs, |n, _| read(n) && n % 6 == 0)
    );
    assert_eq!(query("1.0").matches, Vec::<String>::new());
    assert_eq!(
        query("99").matches.len(),
        by_hand(&bmcs, |n, _| read(n) && n % 6 <= 3).len()
    );
    // A limit that is not a version makes everything unknown, not a match.
    let odd = query("newest");
    assert_eq!((odd.matches.len(), odd.unknown.len()), (0, COUNT));

    // The other parts of the query still narrow both lists.
    let narrowed = index.search(&Query {
        text: "node".into(),
        tags: vec!["gpu".into()],
        site: Some("SITE-0".into()),
        rack: None,
        firmware_below: Some("1.30".into()),
    });
    assert_eq!(
        narrowed.matches,
        by_hand(&bmcs, |n, _| read(n) && n % 6 <= 1 && n % 35 == 0)
    );
    assert_eq!(
        narrowed.unknown,
        by_hand(&bmcs, |n, _| (!read(n) || n % 6 >= 4) && n % 35 == 0)
    );
}

#[test]
fn a_saved_filter_is_a_query() {
    let (bmcs, info) = fleet();
    let index = Index::build(&bmcs, &info);
    let filter = SavedFilter {
        name: "old gpu nodes at site 0".into(),
        text: "example corp".into(),
        tags: vec!["gpu".into()],
        site: Some("SITE-0".into()),
        rack: Some("R000".into()),
        firmware_below: Some("2".into()),
    };
    let query = Query::from(&filter);
    assert_eq!(
        query,
        Query {
            text: "example corp".into(),
            tags: vec!["gpu".into()],
            site: Some("SITE-0".into()),
            rack: Some("R000".into()),
            firmware_below: Some("2".into()),
        }
    );
    // Rack R000 = machines 0..40; site 0 and gpu = multiples of 35.
    let found = index.search(&query);
    assert_eq!(found.matches, ids(&[0]), "machine 0 runs 1.9.2");
    assert_eq!(found.unknown, ids(&[35]), "machine 35 reported no version");
}

fn system_info() -> SystemInfo {
    SystemInfo {
        manufacturer: Some("Example Corp".into()),
        model: Some("EX-2200".into()),
        serial: Some("SN0000417X".into()),
        board_serial: Some("BRD0000417".into()),
        chassis_serial: Some("CHS0000417".into()),
        asset_tag: Some("AT-000417".into()),
        hostname: Some("host-00417.example".into()),
        bmc_mac: Some("02:00:5E:00:01:A1".into()),
        nic_macs: vec!["02:AA:5E:00:01:A1".into(), "02:AA:5E:00:01:A2".into()],
        bios_version: Some("3.1".into()),
        bmc_firmware: Some("1.30.05".into()),
        power: PowerState::On,
        variant: Some("model-b".into()),
        source: "redfish",
        ..SystemInfo::default()
    }
}

#[test]
fn the_cache_keeps_a_record_per_bmc_with_its_age() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::under(dir.path());
    let cache = InfoCache::new(&paths.inventory_dir());
    let read_at = SystemTime::UNIX_EPOCH + Duration::from_millis(1_767_323_045_678);

    // Nothing yet, and no directory needed for that.
    assert_eq!(cache.load("id00417").unwrap(), None);
    assert_eq!(cache.load_all().0.len(), 0);
    assert!(!paths.inventory_dir().exists());

    let record = InfoRecord::at(&system_info(), read_at);
    cache.save("id00417", &record).unwrap();

    // The file itself: one JSON object, with every field and the time.
    let file = paths.inventory_dir().join("id00417.json");
    let on_disk: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    assert_eq!(
        on_disk,
        serde_json::json!({
            "as_of": "2026-01-02T03:04:05.678Z",
            "manufacturer": "Example Corp",
            "model": "EX-2200",
            "serial": "SN0000417X",
            "board_serial": "BRD0000417",
            "chassis_serial": "CHS0000417",
            "asset_tag": "AT-000417",
            "hostname": "host-00417.example",
            "bmc_mac": "02:00:5E:00:01:A1",
            "nic_macs": ["02:AA:5E:00:01:A1", "02:AA:5E:00:01:A2"],
            "bios_version": "3.1",
            "bmc_firmware": "1.30.05",
            "variant": "model-b",
            "source": "redfish",
        }),
        "no power state: it would be stale"
    );
    // Under the cache directory, not the config directory.
    assert!(file.starts_with(&paths.cache_dir) && !file.starts_with(&paths.config_dir));

    // A second cache object (a restart) reads the same record back.
    let reopened = InfoCache::new(&paths.inventory_dir());
    let loaded = reopened.load("id00417").unwrap().unwrap();
    assert_eq!(loaded, record);
    assert_eq!(loaded.as_of_time(), Some(read_at));

    // A newer read replaces it; a record made "now" is dated now.
    let before = SystemTime::now();
    let mut newer_info = system_info();
    newer_info.bmc_firmware = Some("1.31".into());
    let newer = InfoRecord::from(&newer_info);
    cache.save("id00417", &newer).unwrap();
    let loaded = cache.load("id00417").unwrap().unwrap();
    assert_eq!(loaded.bmc_firmware.as_deref(), Some("1.31"));
    let as_of = loaded.as_of_time().unwrap();
    assert!(as_of + Duration::from_millis(1) >= before && as_of <= SystemTime::now());

    // Several, one damaged: the good ones load, the bad one is named.
    cache
        .save(
            "other.bmc_2",
            &InfoRecord {
                as_of: "2026-01-02T03:04:05.678Z".into(),
                ..InfoRecord::default()
            },
        )
        .unwrap();
    std::fs::write(paths.inventory_dir().join("broken.json"), "{ not json").unwrap();
    std::fs::write(paths.inventory_dir().join("notes.txt"), "ignored").unwrap();
    let (all, errors) = cache.load_all();
    let mut keys: Vec<&str> = all.keys().map(String::as_str).collect();
    keys.sort();
    assert_eq!(keys, ["id00417", "other.bmc_2"]);
    assert_eq!(errors.len(), 1);
    assert!(
        matches!(&errors[0], InventoryError::Parse { path, .. } if path.ends_with("broken.json")),
        "{errors:?}"
    );

    // The loaded cache feeds the index.
    let mut bmc = Bmc::new("node", "192.0.2.1", "generic", "admin");
    bmc.id = "id00417".into();
    let index = Index::build([&bmc], &all);
    assert_eq!(
        index.search(&Query::text("SN0000417X")).matches,
        ["id00417"]
    );

    // Removing a BMC removes its file; removing it twice is fine.
    cache.remove("id00417").unwrap();
    assert!(!file.exists());
    cache.remove("id00417").unwrap();
    assert_eq!(cache.load("id00417").unwrap(), None);
    assert_eq!(
        index.search(&Query::text("SN0000417X")).matches,
        ["id00417"],
        "an index is a snapshot"
    );
    let (all, _) = cache.load_all();
    assert_eq!(
        Index::build([&bmc], &all)
            .search(&Query::text("SN0000417X"))
            .matches,
        Vec::<String>::new()
    );
}

#[test]
fn an_id_cannot_leave_the_cache_directory() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::under(dir.path());
    let cache = InfoCache::new(&paths.inventory_dir());
    let record = InfoRecord::default();
    for id in ["../escaped", "a/b", "..", ".hidden", "", "a\\b", "x y"] {
        assert!(
            matches!(cache.save(id, &record), Err(InventoryError::BadId(_))),
            "{id:?}"
        );
        assert!(
            matches!(cache.load(id), Err(InventoryError::BadId(_))),
            "{id:?}"
        );
        assert!(
            matches!(cache.remove(id), Err(InventoryError::BadId(_))),
            "{id:?}"
        );
    }
    // Nothing was written anywhere under the root.
    fn count(dir: &std::path::Path) -> usize {
        std::fs::read_dir(dir)
            .map(|d| {
                d.map(|e| e.unwrap().path())
                    .map(|p| if p.is_dir() { count(&p) } else { 1 })
                    .sum()
            })
            .unwrap_or(0)
    }
    assert_eq!(count(dir.path()), 0);
}
