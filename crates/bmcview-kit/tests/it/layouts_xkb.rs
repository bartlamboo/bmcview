//! The hand-written layout tables against an independent source.
//!
//! `tests/fixtures/xkb/*.txt` were extracted from xkeyboard-config 2.33
//! (`/usr/share/X11/xkb/symbols`, see `extract.py` next to them): for each of
//! the 48 character keys, what the four levels give. Two things are checked:
//!
//! 1. every cell a table of `layouts.rs` fills in says what xkeyboard-config
//!    says for that key and level;
//! 2. the round trip: every character a layout claims to type, pressed as
//!    planned and read back through the xkeyboard-config table (not through
//!    our own), gives that character.

use std::collections::HashMap;

use bmcview_kit::layouts::{Dead, KEYS, LAYOUTS, Layout, Press, Sym};

const NAMES: [&str; 48] = [
    "TLDE", "AE01", "AE02", "AE03", "AE04", "AE05", "AE06", "AE07", "AE08", "AE09", "AE10", "AE11",
    "AE12", "AD01", "AD02", "AD03", "AD04", "AD05", "AD06", "AD07", "AD08", "AD09", "AD10", "AD11",
    "AD12", "AC01", "AC02", "AC03", "AC04", "AC05", "AC06", "AC07", "AC08", "AC09", "AC10", "AC11",
    "BKSL", "LSGT", "AB01", "AB02", "AB03", "AB04", "AB05", "AB06", "AB07", "AB08", "AB09", "AB10",
];

/// One cell of a fixture.
#[derive(Debug, Clone, PartialEq)]
enum Xkb {
    Nothing,
    Char(char),
    Dead(String),
    Unknown(String),
}

fn fixture(id: &str) -> HashMap<usize, [Xkb; 4]> {
    let text = match id {
        "us" => include_str!("../fixtures/xkb/us.txt"),
        "uk" => include_str!("../fixtures/xkb/uk.txt"),
        "de" => include_str!("../fixtures/xkb/de.txt"),
        "fr" => include_str!("../fixtures/xkb/fr.txt"),
        "es" => include_str!("../fixtures/xkb/es.txt"),
        "it" => include_str!("../fixtures/xkb/it.txt"),
        "be" => include_str!("../fixtures/xkb/be.txt"),
        "ch-de" => include_str!("../fixtures/xkb/ch-de.txt"),
        "ch-fr" => include_str!("../fixtures/xkb/ch-fr.txt"),
        "dk" => include_str!("../fixtures/xkb/dk.txt"),
        "no" => include_str!("../fixtures/xkb/no.txt"),
        "se" => include_str!("../fixtures/xkb/se.txt"),
        "fi" => include_str!("../fixtures/xkb/fi.txt"),
        other => panic!("no xkeyboard-config fixture for layout {other}"),
    };
    let mut out = HashMap::new();
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let mut parts = line.split('\t');
        let name = parts.next().unwrap();
        let index = NAMES.iter().position(|n| *n == name).unwrap();
        let cells: Vec<Xkb> = parts
            .map(|cell| {
                if cell == "-" {
                    Xkb::Nothing
                } else if let Some(hex) = cell.strip_prefix("U+") {
                    Xkb::Char(char::from_u32(u32::from_str_radix(hex, 16).unwrap()).unwrap())
                } else if let Some(dead) = cell.strip_prefix("dead:") {
                    Xkb::Dead(dead.to_owned())
                } else {
                    Xkb::Unknown(cell.to_owned())
                }
            })
            .collect();
        out.insert(index, <[Xkb; 4]>::try_from(cells).unwrap());
    }
    assert_eq!(out.len(), 48, "{id}: the fixture is incomplete");
    out
}

fn as_xkb(sym: Sym) -> Xkb {
    match sym {
        Sym::Char(c) => Xkb::Char(c),
        Sym::Dead(d) => Xkb::Dead(d.name().to_owned()),
    }
}

#[test]
fn every_filled_cell_agrees_with_xkeyboard_config() {
    let mut compared = 0;
    let mut wrong = Vec::new();
    for layout in &LAYOUTS {
        let xkb = fixture(layout.id);
        for (index, level, sym) in layout.cells() {
            compared += 1;
            let theirs = &xkb[&index][level];
            if *theirs != as_xkb(sym) {
                wrong.push(format!(
                    "{} {} level {level}: ours {sym:?}, xkb {theirs:?}",
                    layout.id, NAMES[index]
                ));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    // 13 layouts with at least their two plain levels.
    assert!(compared > 13 * 95, "only {compared} cells were compared");
}

/// Reads presses through the xkeyboard-config table.
fn read_back(presses: &[Press], xkb: &HashMap<usize, [Xkb; 4]>) -> Option<String> {
    let mut out = String::new();
    let mut dead: Option<Dead> = None;
    for press in presses {
        let cell = match press.usage {
            0x28 => Xkb::Char('\n'),
            0x2B => Xkb::Char('\t'),
            0x2C => Xkb::Char(' '),
            usage => {
                let usage = if usage == 0x31 { 0x32 } else { usage };
                let index = KEYS.iter().position(|k| *k == usage)?;
                xkb[&index][press.level()].clone()
            }
        };
        match (cell, dead.take()) {
            (Xkb::Char(c), None) => out.push(c),
            (Xkb::Char(c), Some(d)) => out.push(d.compose(c)?),
            (Xkb::Dead(name), None) => {
                dead = Some(
                    [
                        Dead::Grave,
                        Dead::Acute,
                        Dead::Circumflex,
                        Dead::Tilde,
                        Dead::Diaeresis,
                    ]
                    .into_iter()
                    .find(|d| d.name() == name)?,
                );
            }
            _ => return None,
        }
    }
    dead.is_none().then_some(out)
}

fn typable(layout: &Layout) -> Vec<char> {
    (0x09u32..0x2200)
        .filter_map(char::from_u32)
        .filter(|c| layout.presses(*c).is_some())
        .collect()
}

#[test]
fn every_typable_character_round_trips_through_xkeyboard_config() {
    let mut total = 0;
    for layout in &LAYOUTS {
        let xkb = fixture(layout.id);
        for c in typable(layout) {
            let presses = layout.presses(c).unwrap();
            assert_eq!(
                read_back(&presses, &xkb),
                Some(c.to_string()),
                "{}: {c:?} is typed as {presses:?}",
                layout.id
            );
            total += 1;
        }
    }
    assert!(total > 13 * 97, "only {total} characters went round");
}

/// The check can fail: a table with one wrong key does not pass it.
#[test]
fn a_wrong_key_is_found_by_the_round_trip() {
    let de = LAYOUTS.iter().find(|l| l.id == "de").unwrap();
    // German typed through the French table: `a` and `q` are swapped there.
    let fr = fixture("fr");
    let wrong: Vec<char> = typable(de)
        .into_iter()
        .filter(|c| read_back(&de.presses(*c).unwrap(), &fr) != Some(c.to_string()))
        .collect();
    assert!(
        wrong.contains(&'a') && wrong.contains(&'z') && wrong.contains(&'@'),
        "{wrong:?}"
    );
}
