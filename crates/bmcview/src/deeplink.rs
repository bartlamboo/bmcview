//! `bmcview://open/<id|name|serial>` links.
//!
//! A link is a remote trigger: whoever can make the user click one (a wiki
//! page, a ticket, a mail) chooses its text. So a link can do exactly one
//! thing, which is to point at a BMC of the user's own list. The window then
//! asks "Connect?"; nothing is sent to any BMC before the user answers. There
//! is no link that powers, mounts, pastes, records or changes anything, and
//! every path other than `open/<one name>` is refused rather than guessed at.
//!
//! This file is the part without a window: reading a link, finding the BMC
//! it names, and the texts an operating system needs to hand such links to
//! bmcview. Registering is the user's step; nothing here changes the system.

use std::collections::HashMap;
use std::path::Path;

use bmcview_core::config::{Bmc, Config};
use bmcview_core::inventory::InfoRecord;

pub const SCHEME: &str = "bmcview";
const OPEN: &str = "//open/";
/// Longer than any id, name or serial; a link beyond it is not one of ours.
const MAX_SELECTOR: usize = 200;

/// Why a link is not followed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkError {
    /// Not a `bmcview:` link at all.
    NotALink,
    /// A `bmcview:` link that asks for something a link may not ask for, or
    /// is not written as `bmcview://open/<name>`.
    Rejected,
    /// No BMC of the list has this id, name or serial.
    Unknown(String),
    /// More than one BMC answers to it.
    Ambiguous(String),
}

/// Is this argument meant as a link (whether or not it is a valid one)?
pub fn is_link(text: &str) -> bool {
    text.get(..SCHEME.len() + 1)
        .is_some_and(|p| p.eq_ignore_ascii_case("bmcview:"))
}

fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = text.get(i + 1..i + 3)?;
            if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Reads a link and returns what it names: an id, a name or a serial. The
/// only accepted form is `bmcview://open/<one path segment>`, with nothing
/// after it.
pub fn parse(url: &str) -> Result<String, LinkError> {
    if !is_link(url) {
        return Err(LinkError::NotALink);
    }
    let rest = &url[SCHEME.len() + 1..];
    let Some(raw) = rest.strip_prefix(OPEN) else {
        return Err(LinkError::Rejected);
    };
    // A second segment, a query or a fragment would be a parameter: there
    // are none.
    if raw.is_empty() || raw.len() > MAX_SELECTOR || raw.contains(['/', '?', '#', '&', '\\']) {
        return Err(LinkError::Rejected);
    }
    let selector = percent_decode(raw).ok_or(LinkError::Rejected)?;
    if selector.trim().is_empty() || selector.chars().any(char::is_control) {
        return Err(LinkError::Rejected);
    }
    Ok(selector)
}

/// Finds the one BMC a selector names: by id, else by name, else by a
/// serial number read from that BMC earlier. Two matches at the level that
/// matched are an error; nothing is picked at random.
pub fn find<'a>(
    config: &'a Config,
    known: &HashMap<String, InfoRecord>,
    selector: &str,
) -> Result<&'a Bmc, LinkError> {
    if let Some(bmc) = config.get(selector) {
        return Ok(bmc);
    }
    let one = |found: Vec<&'a Bmc>| match found.len() {
        0 => Ok(None),
        1 => Ok(Some(found[0])),
        _ => Err(LinkError::Ambiguous(selector.to_owned())),
    };
    let by_name = config
        .bmcs
        .iter()
        .filter(|b| b.title() == selector)
        .collect();
    if let Some(bmc) = one(by_name)? {
        return Ok(bmc);
    }
    let is_serial = |value: &Option<String>| {
        value
            .as_deref()
            .is_some_and(|v| !v.is_empty() && v.eq_ignore_ascii_case(selector))
    };
    let by_serial = config
        .bmcs
        .iter()
        .filter(|b| {
            known.get(&b.id).is_some_and(|r| {
                is_serial(&r.serial) || is_serial(&r.board_serial) || is_serial(&r.chassis_serial)
            })
        })
        .collect();
    one(by_serial)?.ok_or_else(|| LinkError::Unknown(selector.to_owned()))
}

/// [`parse`] and [`find`] in one step.
pub fn target<'a>(
    config: &'a Config,
    known: &HashMap<String, InfoRecord>,
    url: &str,
) -> Result<&'a Bmc, LinkError> {
    find(config, known, &parse(url)?)
}

// ---- telling the operating system ---------------------------------------
//
// Off by default: bmcview registers nothing by itself, not at install and
// not at first start. These functions only produce the text a user (or a
// packager) puts in place.

/// The systems links can be registered on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Os {
    Linux,
    Windows,
    Macos,
}

impl Os {
    pub fn current() -> Option<Os> {
        if cfg!(target_os = "linux") {
            Some(Os::Linux)
        } else if cfg!(windows) {
            Some(Os::Windows)
        } else if cfg!(target_os = "macos") {
            Some(Os::Macos)
        } else {
            None
        }
    }

    pub fn named(name: &str) -> Option<Os> {
        match name {
            "linux" => Some(Os::Linux),
            "windows" => Some(Os::Windows),
            "macos" => Some(Os::Macos),
            _ => None,
        }
    }
}

/// A freedesktop desktop entry that handles the scheme. `%u` hands the link
/// over as ONE argument.
pub fn desktop_entry(exe: &Path) -> String {
    // Quoting per the Desktop Entry Specification: the path in double
    // quotes, with `"`, `` ` ``, `$` and `\` escaped.
    let mut quoted = String::new();
    for c in exe.to_string_lossy().chars() {
        if matches!(c, '"' | '`' | '$' | '\\') {
            quoted.push('\\');
        }
        quoted.push(c);
    }
    format!(
        "[Desktop Entry]\nType=Application\nName=bmcview\nExec=\"{quoted}\" %u\nTerminal=false\n\
         NoDisplay=true\nMimeType=x-scheme-handler/{SCHEME};\n"
    )
}

/// A registry file for the current user (no administrator rights needed).
pub fn registry_file(exe: &Path) -> String {
    let path = exe.to_string_lossy().replace('\\', "\\\\");
    // A registry key, not a text for the user.
    let root = ["HKEY_CURRENT_USER", "Software", "Classes", SCHEME].join("\\");
    format!(
        "Windows Registry Editor Version 5.00\r\n\r\n[{root}]\r\n@=\"URL:bmcview\"\r\n\
         \"URL Protocol\"=\"\"\r\n\r\n[{root}\\shell\\open\\command]\r\n\
         @=\"\\\"{path}\\\" \\\"%1\\\"\"\r\n"
    )
}

/// The part of an application bundle's `Info.plist` that claims the scheme.
pub fn plist_fragment() -> String {
    format!(
        "<key>CFBundleURLTypes</key>\n<array>\n  <dict>\n    <key>CFBundleURLName</key>\n    \
         <string>bmcview link</string>\n    <key>CFBundleURLSchemes</key>\n    <array>\n      \
         <string>{SCHEME}</string>\n    </array>\n  </dict>\n</array>\n"
    )
}

/// The text for one system.
pub fn registration(os: Os, exe: &Path) -> String {
    match os {
        Os::Linux => desktop_entry(exe),
        Os::Windows => registry_file(exe),
        Os::Macos => plist_fragment(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_open_with_one_name_is_a_link() {
        assert_eq!(parse("bmcview://open/rack-1").unwrap(), "rack-1");
        assert_eq!(parse("BMCVIEW://open/rack-1").unwrap(), "rack-1");
        assert_eq!(parse("bmcview://open/rack%201").unwrap(), "rack 1");
        assert_eq!(parse("bmcview://open/SN%2F42").unwrap(), "SN/42");
        assert_eq!(parse("https://open/rack-1"), Err(LinkError::NotALink));
        assert_eq!(parse("rack-1"), Err(LinkError::NotALink));
    }

    #[test]
    fn every_verb_like_or_decorated_path_is_rejected() {
        let verbs = [
            "power",
            "mount",
            "eject",
            "boot-once",
            "led",
            "paste",
            "record",
            "reset",
            "screenshot",
            "logs",
            "info",
            "export",
            "list",
            "connect",
            "login",
            "delete",
            "trust",
            "import",
            "scan",
            "launch",
            "run",
            "bulk",
            "Open",
            "OPEN",
            "open2",
        ];
        for verb in verbs {
            for tail in ["", "/", "/rack-1", "/rack-1/on", "?bmc=rack-1"] {
                let url = format!("bmcview://{verb}{tail}");
                assert_eq!(parse(&url), Err(LinkError::Rejected), "{url}");
            }
        }
        for url in [
            "bmcview:",
            "bmcview://",
            "bmcview://open",
            "bmcview://open/",
            "bmcview:open/rack-1",
            "bmcview:/open/rack-1",
            "bmcview:///open/rack-1",
            "bmcview://open//rack-1",
            "bmcview://open/rack-1/power",
            "bmcview://open/rack-1/",
            "bmcview://open/rack-1?action=power",
            "bmcview://open/rack-1?connect=1",
            "bmcview://open/rack-1#power",
            "bmcview://open/rack-1&power=off",
            "bmcview://open/rack-1\\power",
            "bmcview://open/%",
            "bmcview://open/%zz",
            "bmcview://open/%ff",
            "bmcview://open/%20",
            "bmcview://open/a%0ab",
            "bmcview://open/a%00",
            "bmcview://user@open/rack-1",
            "bmcview://open:80/rack-1",
            "bmcview://open/../power/rack-1",
        ] {
            assert_eq!(parse(url), Err(LinkError::Rejected), "{url}");
        }
        let long = format!("bmcview://open/{}", "a".repeat(MAX_SELECTOR + 1));
        assert_eq!(parse(&long), Err(LinkError::Rejected));
    }

    fn config() -> Config {
        let mut config = Config::default();
        for (id, name, host) in [
            ("id-1", "rack-1", "10.0.0.1"),
            ("id-2", "rack-2", "10.0.0.2"),
            ("id-3", "twin", "10.0.0.3"),
            ("id-4", "twin", "10.0.0.4"),
            ("id-5", "", "10.0.0.5"),
        ] {
            let mut bmc = Bmc::new(name, host, "d", "u");
            bmc.id = id.into();
            config.bmcs.push(bmc);
        }
        config
    }

    fn known() -> HashMap<String, InfoRecord> {
        let record = |serial: &str, board: &str| InfoRecord {
            serial: Some(serial.into()),
            board_serial: Some(board.into()),
            ..InfoRecord::default()
        };
        HashMap::from([
            ("id-1".to_owned(), record("SN-AAA", "B-1")),
            ("id-2".to_owned(), record("SN-BBB", "B-SAME")),
            ("id-3".to_owned(), record("SN-CCC", "B-SAME")),
            ("gone".to_owned(), record("SN-GONE", "")),
        ])
    }

    #[test]
    fn a_selector_is_an_id_then_a_name_then_a_serial_and_never_a_guess() {
        let (config, known) = (config(), known());
        let id = |sel: &str| find(&config, &known, sel).map(|b| b.id.clone());
        assert_eq!(id("id-2").unwrap(), "id-2");
        assert_eq!(id("rack-1").unwrap(), "id-1");
        // An entry without a name is known by its host.
        assert_eq!(id("10.0.0.5").unwrap(), "id-5");
        assert_eq!(id("sn-bbb").unwrap(), "id-2");
        assert_eq!(id("B-1").unwrap(), "id-1");
        assert_eq!(id("twin"), Err(LinkError::Ambiguous("twin".into())));
        assert_eq!(id("B-SAME"), Err(LinkError::Ambiguous("B-SAME".into())));
        // A serial of a BMC that is no longer in the list finds nothing.
        assert_eq!(id("SN-GONE"), Err(LinkError::Unknown("SN-GONE".into())));
        assert_eq!(id("Rack-1"), Err(LinkError::Unknown("Rack-1".into())));
        assert_eq!(id(""), Err(LinkError::Unknown(String::new())));
        assert_eq!(
            target(&config, &known, "bmcview://open/rack-2").map(|b| b.id.as_str()),
            Ok("id-2")
        );
        assert_eq!(
            target(&config, &known, "bmcview://power/rack-2"),
            Err(LinkError::Rejected)
        );
    }

    #[test]
    fn the_registration_texts_hand_the_link_over_as_one_argument() {
        let entry = desktop_entry(Path::new("/opt/my apps/bmc$view"));
        assert!(
            entry.contains("Exec=\"/opt/my apps/bmc\\$view\" %u\n"),
            "{entry}"
        );
        assert!(entry.contains("MimeType=x-scheme-handler/bmcview;\n"));
        let reg = registry_file(Path::new("C:\\Program Files\\bmcview\\bmcview.exe"));
        assert!(
            reg.contains("@=\"\\\"C:\\\\Program Files\\\\bmcview\\\\bmcview.exe\\\" \\\"%1\\\"\""),
            "{reg}"
        );
        assert!(reg.contains("[HKEY_CURRENT_USER\\Software\\Classes\\bmcview]"));
        assert!(reg.contains("\"URL Protocol\"=\"\""));
        assert!(plist_fragment().contains("<string>bmcview</string>"));
        assert_eq!(Os::named("linux"), Some(Os::Linux));
        assert_eq!(Os::named("beos"), None);
    }
}
