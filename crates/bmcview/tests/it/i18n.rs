//! The text catalogue against the source: every key the code names has a
//! text, every text is used, no widget carries a text of its own, and a
//! change of language changes the window.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use bmcview::i18n::{self, Locale};
use bmcview::{Deps, MainUi};
use bmcview_core::paths::Paths;
use bmcview_core::secrets::MemoryStore;
use bmcview_core::tofu::PinStore;
use bmcview_driver_api::{EndReason, Error, ErrorKind, Registry};
use eframe::egui;
use egui_kittest::Harness;
use egui_kittest::kittest::Queryable;

fn source_files() -> Vec<(PathBuf, String)> {
    fn walk(dir: &Path, out: &mut Vec<(PathBuf, String)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                out.push((path, text));
            }
        }
    }
    let mut out = Vec::new();
    walk(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut out);
    assert!(out.len() >= 8, "the source tree was not found");
    out
}

/// The source without its comments and without the unit tests at the end of
/// a file.
fn code(text: &str) -> String {
    let text = text.split("#[cfg(test)]").next().unwrap();
    text.lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Every string literal in a piece of code, with the text just before it
/// on the same line.
fn literals(code: &str) -> Vec<(String, String)> {
    let chars: Vec<char> = code.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    let mut line_start = 0;
    while i < chars.len() {
        match chars[i] {
            '\n' => line_start = i + 1,
            // A character literal such as '"' is not the start of a string.
            '\'' if chars.get(i + 2) == Some(&'\'') => i += 2,
            '\'' if chars.get(i + 1) == Some(&'\\') && chars.get(i + 3) == Some(&'\'') => i += 3,
            '"' => {
                let before: String = chars[line_start..i].iter().collect();
                let mut value = String::new();
                i += 1;
                while i < chars.len() && chars[i] != '"' {
                    if chars[i] == '\\' {
                        value.push(chars[i]);
                        i += 1;
                    }
                    value.push(chars[i]);
                    i += 1;
                }
                out.push((before, value));
            }
            _ => {}
        }
        i += 1;
    }
    out
}

/// Does this literal look like a catalogue key (`group.some-name`)?
fn key_shaped(text: &str) -> bool {
    let part = |p: &str| {
        !p.is_empty()
            && p.starts_with(|c: char| c.is_ascii_lowercase())
            && p.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    };
    text.contains('.') && text.split('.').all(part)
}

fn keys_in_source() -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    for (_, text) in source_files() {
        for (_, literal) in literals(&code(&text)) {
            if key_shaped(&literal) {
                found.insert(literal);
            }
        }
    }
    found
}

#[test]
fn the_scanner_finds_literals_and_tells_keys_from_other_text() {
    let found = literals("let a = tr(\"menu.connect\"); let q = '\"'; f(\"x \\\" y\", \"z\")");
    let values: Vec<&str> = found.iter().map(|(_, v)| v.as_str()).collect();
    assert_eq!(values, vec!["menu.connect", "x \\\" y", "z"]);
    assert_eq!(found[0].0, "let a = tr(");
    assert!(key_shaped("menu.connect"));
    assert!(key_shaped("error.what-now.auth-failed"));
    for other in [
        "Connect", "menu", "0.0.0.0", "a b.c", "en.TOML", "x..y", ".x", "",
    ] {
        assert!(!key_shaped(other), "{other}");
    }
    assert_eq!(
        code("a\n  // \"not.code\"\nb\n#[cfg(test)]\n\"x.y\""),
        "a\nb"
    );
}

#[test]
fn every_key_in_the_source_has_a_text_and_every_text_is_used() {
    let catalogue: BTreeSet<String> = i18n::keys().map(str::to_owned).collect();
    let used = keys_in_source();
    assert!(catalogue.len() > 200, "the catalogue was not loaded");

    // Literals that have the shape of a key and are something else.
    let not_keys = BTreeSet::from(["en.toml".to_owned()]);
    let missing: Vec<&String> = used
        .difference(&catalogue)
        .filter(|k| !not_keys.contains(*k))
        .collect();
    assert!(
        missing.is_empty(),
        "used in the source, not in en.toml: {missing:?}"
    );

    let unused: Vec<&String> = catalogue.difference(&used).collect();
    assert!(unused.is_empty(), "in en.toml, used nowhere: {unused:?}");
}

#[test]
fn every_text_is_there_and_its_placeholders_are_well_formed() {
    for key in i18n::keys() {
        let text = i18n::english_text(key).unwrap();
        assert!(!text.trim().is_empty(), "{key} has no text");
        assert_eq!(text, text.trim(), "{key} has blanks around it");
        // `{name}` only: an unbalanced brace would be shown to the user.
        let mut rest = text;
        while let Some(open) = rest.find('{') {
            let close = rest[open..]
                .find('}')
                .unwrap_or_else(|| panic!("{key}: unclosed {{"));
            let name = &rest[open + 1..open + close];
            assert!(
                !name.is_empty() && name.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "{key}: placeholder {name:?}"
            );
            rest = &rest[open + close + 1..];
        }
        assert!(!rest.contains('}'), "{key}: stray }}");
        assert_eq!(i18n::tr(key), text);
    }
    // A key that does not exist is visible as such, not as an empty label.
    assert_eq!(i18n::tr("no.such-key"), "!no.such-key!");
}

#[test]
fn no_widget_carries_a_text_of_its_own() {
    // Calls that put text on the screen. A literal right after one of them
    // must not contain a word.
    let calls = [
        "label(",
        "button(",
        "heading(",
        "hover_text(",
        "hint_text(",
        "RichText::new(",
        "with_title(",
        "small_button(",
        "checkbox(",
        "radio_value(",
        "selectable_value(",
        "selectable_label(",
        "menu_button(",
        "colored_label(",
        "monospace(",
        "weak(",
        "strong(",
        "small(",
        "on_hover_text(",
        "on_disabled_hover_text(",
        "labeled(",
        "Window::new(",
        "CollapsingHeader::new(",
        "text(",
    ];
    let scan = |name: &str, text: &str| -> Vec<String> {
        let mut offenders = Vec::new();
        for (before, literal) in literals(&code(text)) {
            let before = before.trim_end();
            let Some(call) = calls.iter().find(|c| before.ends_with(**c)) else {
                continue;
            };
            // Two letters in a row make a word; a sign or a format of
            // numbers does not.
            let letters: Vec<bool> = strip_placeholders(&literal)
                .chars()
                .map(char::is_alphabetic)
                .collect();
            if letters.windows(2).any(|w| w[0] && w[1]) {
                offenders.push(format!("{name}: {call}\"{literal}\""));
            }
        }
        offenders
    };
    // The scan finds what it is for, or it proves nothing.
    let sample =
        "ui.label(\"Hello there\");\nui.button(\n\"Go\");\nui.label(\"-\"); ui.label(tr(\"a.b\"));";
    assert_eq!(
        scan("sample", sample).len(),
        1,
        "{:?}",
        scan("sample", sample)
    );
    let mut offenders = Vec::new();
    for (path, text) in source_files() {
        offenders.extend(scan(&path.display().to_string(), &text));
    }
    assert!(
        offenders.is_empty(),
        "text outside the catalogue: {offenders:#?}"
    );

    // The same rule for `format!`: its literal may hold signs and
    // placeholders, the words come from the catalogue. The texts that are
    // not for the user (errors for the log, ids) are listed by what
    // surrounds them.
    let mut offenders = Vec::new();
    for (path, text) in source_files() {
        if path.ends_with("i18n.rs") {
            continue;
        }
        for (before, literal) in literals(&code(&text)) {
            if !before.trim_end().ends_with("format!(") {
                continue;
            }
            let letters: Vec<bool> = strip_placeholders(&literal)
                .chars()
                .map(char::is_alphabetic)
                .collect();
            // Not words for the user: units, names of files and widgets,
            // and the technical detail of an error (shown small under the
            // translated title and advice, as the detail from a driver is).
            let allowed = [
                "{:.1} KiB",
                "{:.1} MiB",
                "{id}.png",
                "console-{}",
                "unknown argument {other:?}",
                "not attempted: {b}",
                "proxy {name:?} is not defined",
                "proxy {name:?}: only SOCKS5 proxies can be used for now",
                "proxy {name:?} has no saved password",
            ];
            let words = letters.windows(2).any(|w| w[0] && w[1]);
            if words && !allowed.contains(&literal.as_str()) {
                offenders.push(format!("{}: format!(\"{literal}\")", path.display()));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "words in a format string: {offenders:#?}"
    );
}

/// A format string without its `{…}` parts.
fn strip_placeholders(text: &str) -> String {
    let mut out = String::new();
    let mut depth = 0;
    for c in text.chars() {
        match c {
            '{' => depth += 1,
            '}' if depth > 0 => depth -= 1,
            c if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

#[test]
fn every_error_kind_has_its_own_title_and_its_own_what_now() {
    let mut titles = BTreeSet::new();
    let mut advice = BTreeSet::new();
    assert_eq!(ErrorKind::ALL.len(), 14);
    for kind in ErrorKind::ALL {
        let title = i18n::error_title(kind);
        let what_now = i18n::what_now(kind);
        for text in [&title, &what_now] {
            assert!(!text.contains('!'), "{kind:?}: {text}");
            assert!(!text.trim().is_empty(), "{kind:?}");
        }
        // Advice is a sentence that says what to do, not the title again.
        assert!(what_now.len() >= 30, "{kind:?}: {what_now}");
        assert!(what_now.ends_with('.'), "{kind:?}: {what_now}");
        assert_ne!(title, what_now, "{kind:?}");
        assert!(titles.insert(title), "{kind:?} shares its title");
        assert!(advice.insert(what_now), "{kind:?} shares its advice");
    }
    // The advice for a refused login says that nothing is tried again.
    let refused = i18n::what_now(ErrorKind::AuthFailed).to_lowercase();
    assert!(refused.contains("password"), "{refused}");

    // The ways a console ends each have a text and advice as well.
    let ends = [
        EndReason::Left,
        EndReason::ClosedByBmc,
        EndReason::TakenOver,
        EndReason::Denied,
        EndReason::Failed(Error::new(ErrorKind::Protocol, "made up")),
    ];
    let mut texts = BTreeSet::new();
    for end in &ends {
        let reason = i18n::end_reason(end);
        assert!(!reason.contains('!') && !reason.is_empty(), "{end:?}");
        assert!(!i18n::end_what_now(end).contains('!'), "{end:?}");
        assert!(texts.insert(reason), "{end:?} shares its text");
    }
}

fn window() -> (
    tempfile::TempDir,
    tokio::runtime::Runtime,
    Harness<'static, MainUi>,
) {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::under(dir.path());
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let ui = MainUi::new(Deps {
        pins: Arc::new(PinStore::load(&paths.known_hosts_file()).unwrap()),
        paths,
        secrets: Arc::new(MemoryStore::new()),
        registry: Registry::new(),
        runtime: runtime.handle().clone(),
    });
    let harness = Harness::builder()
        .with_size([1000.0, 700.0])
        .build_ui_state(|ui, state: &mut MainUi| state.show(ui), ui);
    (dir, runtime, harness)
}

fn labels(h: &Harness<'static, MainUi>) -> Vec<String> {
    use egui_kittest::kittest::NodeT;
    h.query_all(egui_kittest::kittest::By::new())
        .filter_map(|n| {
            let node = n.accesskit_node();
            node.label().or_else(|| node.value())
        })
        .filter(|text| text.chars().any(char::is_alphabetic))
        .collect()
}

#[test]
fn another_language_changes_every_text_in_the_window() {
    // The locale belongs to this thread; the other tests keep English.
    assert_eq!(i18n::locale(), Locale::English);
    let (_dir, _runtime, mut h) = window();
    h.step();
    h.step();
    let english = labels(&h);
    assert!(english.len() >= 6, "{english:?}");
    assert!(english.iter().any(|t| t == "File"), "{english:?}");
    assert!(english.iter().all(|t| !t.contains('«')), "{english:?}");

    i18n::set_locale(Locale::Pseudo);
    h.step();
    h.step();
    let pseudo = labels(&h);
    i18n::set_locale(Locale::English);

    assert_eq!(pseudo.len(), english.len());
    assert!(pseudo.iter().any(|t| t == "«Fílé»"), "{pseudo:?}");
    // Everything with words in it went through the catalogue, except the
    // name of the application.
    let untranslated: Vec<&String> = pseudo
        .iter()
        .filter(|t| !t.contains('«') && t.as_str() != "bmcview")
        .collect();
    assert!(
        untranslated.is_empty(),
        "not from the catalogue: {untranslated:?}"
    );

    h.step();
    h.step();
    assert_eq!(labels(&h), english, "and back again");
}

#[test]
fn the_built_in_font_can_draw_every_text() {
    // Every sign the application can put on the screen: the catalogue and
    // the signs in the source. The harness panics on a sign the font lacks
    // (the real window would show an empty box instead).
    let mut texts: Vec<String> = i18n::keys()
        .map(|k| i18n::english_text(k).unwrap().to_owned())
        .collect();
    let mut signs = BTreeSet::new();
    for (_, text) in source_files() {
        for (_, literal) in literals(&code(&text)) {
            signs.extend(literal.chars().filter(|c| !c.is_ascii()));
        }
    }
    assert!(signs.contains(&'×'), "the scan found no signs: {signs:?}");
    texts.push(signs.iter().collect());
    let count = texts.len();
    let mut h = Harness::builder()
        .with_size([800.0, 600.0])
        .build_ui(move |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                for text in &texts {
                    ui.label(text);
                    // Painted directly as well: text that is scrolled out of
                    // sight is not laid out by a label.
                    ui.painter().text(
                        egui::pos2(0.0, 0.0),
                        egui::Align2::LEFT_TOP,
                        text,
                        egui::FontId::proportional(14.0),
                        egui::Color32::TRANSPARENT,
                    );
                }
            });
        });
    h.step();
    assert!(count > 200);
}
