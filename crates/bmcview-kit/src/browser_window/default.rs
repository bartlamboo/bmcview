//! Which browser the user made the default of this computer: the program
//! that opens an `https` address.

use std::path::PathBuf;

/// The program of the default browser. `None`: none is set, it could not
/// be found out, or its program could not be located. Says nothing about
/// whether it is a browser this application can drive.
pub fn default_browser() -> Option<PathBuf> {
    system::default_browser().filter(|p| p.is_file())
}

#[cfg(target_os = "macos")]
mod system {
    use std::path::PathBuf;

    use core_foundation::base::{TCFType, kCFAllocatorDefault};
    use core_foundation::error::CFErrorRef;
    use core_foundation::string::CFString;
    use core_foundation::url::{CFURL, CFURLCreateWithString, CFURLRef};

    #[link(name = "CoreServices", kind = "framework")]
    unsafe extern "C" {
        fn LSCopyDefaultApplicationURLForURL(
            url: CFURLRef,
            roles: u32,
            error: *mut CFErrorRef,
        ) -> CFURLRef;
    }

    /// `kLSRolesAll`.
    const ALL_ROLES: u32 = 0xFFFF_FFFF;

    pub fn default_browser() -> Option<PathBuf> {
        let text = CFString::from_static_string("https://example.com/");
        // SAFETY: both calls get valid, live references (`text` and `url`
        // are owned here until after the calls) and null where the API
        // allows it; both return an object the caller owns ("Create" and
        // "Copy"), which `wrap_under_create_rule` takes over, or null,
        // which is checked first.
        let bundle = unsafe {
            let url = CFURLCreateWithString(
                kCFAllocatorDefault,
                text.as_concrete_TypeRef(),
                std::ptr::null(),
            );
            if url.is_null() {
                return None;
            }
            let url = CFURL::wrap_under_create_rule(url);
            let app = LSCopyDefaultApplicationURLForURL(
                url.as_concrete_TypeRef(),
                ALL_ROLES,
                std::ptr::null_mut(),
            );
            if app.is_null() {
                return None;
            }
            CFURL::wrap_under_create_rule(app).to_path()?
        };
        super::bundle_program(&bundle)
    }
}

/// The program inside an application bundle (`…/Name.app`): the file in
/// `Contents/MacOS` that is called like the bundle, or `firefox` (every
/// edition of it has that name).
#[cfg(any(target_os = "macos", test))]
fn bundle_program(bundle: &std::path::Path) -> Option<PathBuf> {
    let stem = bundle.file_stem()?.to_string_lossy().to_lowercase();
    let dir = bundle.join("Contents").join("MacOS");
    let names: Vec<String> = std::fs::read_dir(&dir)
        .ok()?
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    [stem.as_str(), "firefox"]
        .iter()
        .find_map(|want| names.iter().find(|n| n.to_lowercase() == *want))
        .map(|name| dir.join(name))
}

#[cfg(target_os = "windows")]
mod system {
    use std::path::PathBuf;

    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CLASSES_ROOT, HKEY_CURRENT_USER, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ,
        RegGetValueW,
    };

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// A text value from the registry; `value` empty: the key's default.
    fn text(root: HKEY, key: &str, value: &str) -> Option<String> {
        let (key, value) = (wide(key), wide(value));
        let mut buffer = [0u16; 2048];
        let mut bytes = u32::try_from(std::mem::size_of_val(&buffer)).ok()?;
        // SAFETY: `key` and `value` are zero-terminated and live across the
        // call; `buffer` is writable for `bytes` bytes, which is what the
        // call is told; it writes at most that and sets `bytes` to what it
        // wrote.
        let status = unsafe {
            RegGetValueW(
                root,
                key.as_ptr(),
                value.as_ptr(),
                RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
                std::ptr::null_mut(),
                buffer.as_mut_ptr().cast(),
                &raw mut bytes,
            )
        };
        if status != 0 {
            return None;
        }
        let units = (bytes as usize / 2).min(buffer.len());
        let text = String::from_utf16_lossy(&buffer[..units]);
        Some(text.trim_end_matches('\0').to_owned())
    }

    pub fn default_browser() -> Option<PathBuf> {
        let prog_id = text(
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice",
            "ProgId",
        )?;
        let command = text(
            HKEY_CLASSES_ROOT,
            &format!(r"{prog_id}\shell\open\command"),
            "",
        )?;
        super::command_program(&command).map(PathBuf::from)
    }
}

/// The program in a command line as the registry holds it:
/// `"C:\…\firefox.exe" -osint -url "%1"` or `C:\…\x.exe --arg`.
#[cfg(any(target_os = "windows", test))]
fn command_program(command: &str) -> Option<&str> {
    let command = command.trim_start();
    if let Some(rest) = command.strip_prefix('"') {
        return rest.split('"').next().filter(|p| !p.is_empty());
    }
    let lower = command.to_ascii_lowercase();
    if let Some(at) = lower.find(".exe") {
        return Some(&command[..at + 4]);
    }
    command.split_whitespace().next()
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
mod system {
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    pub fn default_browser() -> Option<PathBuf> {
        let home = std::env::var_os("HOME").map(PathBuf::from);
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| home.as_ref().map(|h| h.join(".config")));
        let mut data: Vec<PathBuf> = std::env::var_os("XDG_DATA_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| home.as_ref().map(|h| h.join(".local/share")))
            .into_iter()
            .collect();
        match std::env::var_os("XDG_DATA_DIRS").filter(|v| !v.is_empty()) {
            Some(dirs) => data.extend(std::env::split_paths(&dirs)),
            None => data.extend(["/usr/local/share".into(), "/usr/share".into()]),
        }
        let mut lists: Vec<PathBuf> = config.into_iter().collect();
        lists.push("/etc/xdg".into());
        lists.extend(data.iter().map(|d| d.join("applications")));

        let id = asked().or_else(|| {
            lists.iter().find_map(|dir| {
                let text = std::fs::read_to_string(dir.join("mimeapps.list")).ok()?;
                super::handler_in_list(&text)
            })
        })?;
        let entry = data
            .iter()
            .find_map(|d| std::fs::read_to_string(d.join("applications").join(&id)).ok())?;
        let program = PathBuf::from(super::entry_program(&entry)?);
        if program.is_absolute() {
            return Some(program);
        }
        std::env::split_paths(&std::env::var_os("PATH")?)
            .map(|dir| dir.join(&program))
            .find(|p| p.is_file())
    }

    /// What the desktop's own tool says, when it is there.
    fn asked() -> Option<String> {
        let out = Command::new("xdg-settings")
            .args(["get", "default-web-browser"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        let id = String::from_utf8(out.stdout).ok()?.trim().to_owned();
        (out.status.success() && id.ends_with(".desktop") && !id.contains('/')).then_some(id)
    }
}

/// The desktop entry that opens `https` addresses according to one
/// `mimeapps.list`.
#[cfg(any(not(any(target_os = "windows", target_os = "macos")), test))]
fn handler_in_list(text: &str) -> Option<String> {
    let mut wanted = false;
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            wanted = line == "[Default Applications]";
        } else if wanted && let Some(value) = line.strip_prefix("x-scheme-handler/https=") {
            let id = value.split(';').next().unwrap_or("").trim();
            if id.ends_with(".desktop") && !id.contains('/') {
                return Some(id.to_owned());
            }
        }
    }
    None
}

/// The program a desktop entry starts. `None` for an entry that starts its
/// program through another one (`env`, a sandbox runner): that one cannot
/// be handed a profile and a control channel.
#[cfg(any(not(any(target_os = "windows", target_os = "macos")), test))]
fn entry_program(entry: &str) -> Option<String> {
    let mut main = false;
    for line in entry.lines().map(str::trim) {
        if line.starts_with('[') {
            main = line == "[Desktop Entry]";
        } else if main && let Some(value) = line.strip_prefix("Exec") {
            let Some(value) = value.trim_start().strip_prefix('=') else {
                continue;
            };
            let value = value.trim_start();
            let program = match value.strip_prefix('"') {
                Some(rest) => rest.split('"').next()?,
                None => value.split_whitespace().next()?,
            };
            let name = std::path::Path::new(program).file_name()?.to_str()?;
            if matches!(name, "env" | "flatpak" | "snap" | "sh" | "bash") {
                return None;
            }
            return Some(program.to_owned());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_handler_comes_from_the_default_applications() {
        let list = "[Added Associations]\n\
                    x-scheme-handler/https=other.desktop;\n\
                    [Default Applications]\n\
                    text/html=firefox.desktop\n\
                    x-scheme-handler/https=firefox.desktop;chromium.desktop;\n";
        assert_eq!(handler_in_list(list).as_deref(), Some("firefox.desktop"));
        assert_eq!(handler_in_list("[Default Applications]\n"), None);
        assert_eq!(
            handler_in_list("[Default Applications]\nx-scheme-handler/https=../x.desktop\n"),
            None
        );
    }

    #[test]
    fn the_program_of_a_desktop_entry() {
        let entry = "[Desktop Entry]\nName=Firefox\nExec=firefox %u\n\
                     [Desktop Action new-window]\nExec=other --new-window\n";
        assert_eq!(entry_program(entry).as_deref(), Some("firefox"));
        assert_eq!(
            entry_program("[Desktop Entry]\nExec=\"/opt/my browser/chrome\" %U\n").as_deref(),
            Some("/opt/my browser/chrome")
        );
        assert_eq!(
            entry_program("[Desktop Entry]\nExec = /usr/bin/google-chrome-stable %U\n").as_deref(),
            Some("/usr/bin/google-chrome-stable")
        );
        for wrapped in [
            "[Desktop Entry]\nExec=env MOZ_X=1 /snap/bin/firefox %u\n",
            "[Desktop Entry]\nExec=/usr/bin/flatpak run org.mozilla.firefox @@u %u @@\n",
        ] {
            assert_eq!(entry_program(wrapped), None, "{wrapped}");
        }
        assert_eq!(entry_program("[Other]\nExec=firefox\n"), None);
    }

    #[test]
    fn the_program_in_a_registry_command() {
        assert_eq!(
            command_program(r#""C:\Program Files\Mozilla Firefox\firefox.exe" -osint -url "%1""#),
            Some(r"C:\Program Files\Mozilla Firefox\firefox.exe")
        );
        assert_eq!(
            command_program(r"C:\Program Files\X Y\msedge.EXE --single-argument %1"),
            Some(r"C:\Program Files\X Y\msedge.EXE")
        );
        assert_eq!(command_program("browser %1"), Some("browser"));
        assert_eq!(command_program(""), None);
    }

    #[test]
    fn the_program_of_an_application_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let make = |bundle: &str, files: &[&str]| {
            let macos = dir.path().join(bundle).join("Contents/MacOS");
            std::fs::create_dir_all(&macos).unwrap();
            for f in files {
                std::fs::write(macos.join(f), "").unwrap();
            }
            dir.path().join(bundle)
        };
        let chrome = make("Google Chrome.app", &["Google Chrome", "helper"]);
        assert_eq!(
            bundle_program(&chrome),
            Some(chrome.join("Contents/MacOS/Google Chrome"))
        );
        let firefox = make("Firefox.app", &["firefox", "plugin-container"]);
        assert_eq!(
            bundle_program(&firefox),
            Some(firefox.join("Contents/MacOS/firefox"))
        );
        let edition = make("Firefox Developer Edition.app", &["firefox", "updater"]);
        assert_eq!(
            bundle_program(&edition),
            Some(edition.join("Contents/MacOS/firefox"))
        );
        let other = make("Other.app", &["something"]);
        assert_eq!(bundle_program(&other), None);
        assert_eq!(bundle_program(&dir.path().join("Missing.app")), None);
    }

    /// Whatever this computer has set: asking must not fail, and an answer
    /// is a program that exists.
    #[test]
    fn asking_this_computer_gives_a_program_or_nothing() {
        if let Some(program) = default_browser() {
            assert!(program.is_file(), "{}", program.display());
        }
    }
}
