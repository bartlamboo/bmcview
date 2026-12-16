//! The clipboard of this computer, behind the trait the rest of the window
//! uses (tests put a recording one in its place).

use std::borrow::Cow;
use std::sync::Mutex;

use bmcview_core::clipboard::Clipboard;

/// Opened at first use and then kept: on some systems the content lives
/// only as long as the program that owns it holds the clipboard open.
#[derive(Default)]
pub(super) struct SystemClipboard {
    inner: Mutex<Option<arboard::Clipboard>>,
}

impl SystemClipboard {
    fn with<T>(
        &self,
        f: impl FnOnce(&mut arboard::Clipboard) -> Result<T, arboard::Error>,
    ) -> Result<T, String> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.is_none() {
            *inner = Some(arboard::Clipboard::new().map_err(|e| e.to_string())?);
        }
        let Some(clipboard) = inner.as_mut() else {
            return Err(String::new());
        };
        f(clipboard).map_err(|e| e.to_string())
    }
}

/// Keeps a password out of clipboard managers where the system has a way
/// to ask for that.
fn set_sensitive(clipboard: &mut arboard::Clipboard, text: &str) -> Result<(), arboard::Error> {
    let set = clipboard.set();
    #[cfg(all(
        unix,
        not(any(target_os = "macos", target_os = "android", target_os = "emscripten"))
    ))]
    let set = {
        use arboard::SetExtLinux;
        set.exclude_from_history()
    };
    #[cfg(windows)]
    let set = {
        use arboard::SetExtWindows;
        set.exclude_from_monitoring()
            .exclude_from_cloud()
            .exclude_from_history()
    };
    #[cfg(target_os = "macos")]
    let set = {
        use arboard::SetExtApple;
        set.exclude_from_history()
    };
    set.text(text)
}

impl Clipboard for SystemClipboard {
    fn set_text(&self, text: &str, sensitive: bool) -> Result<(), String> {
        self.with(|c| {
            if sensitive {
                set_sensitive(c, text)
            } else {
                c.set_text(text)
            }
        })
    }

    fn get_text(&self) -> Option<String> {
        self.with(|c| c.get_text()).ok()
    }

    fn set_image(&self, width: u32, height: u32, rgba: &[u8]) -> Result<(), String> {
        self.with(|c| {
            c.set_image(arboard::ImageData {
                width: width as usize,
                height: height as usize,
                bytes: Cow::Borrowed(rgba),
            })
        })
    }

    fn clear(&self) -> Result<(), String> {
        self.with(|c| c.clear())
    }
}
