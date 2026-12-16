//! The clipboard of this machine behind a trait, and the rule for a
//! password that was copied to it.
//!
//! The window owns the real clipboard; tests pass one that records.

use std::time::{Duration, Instant};

use crate::secrets::Secret;

/// A copied password leaves the clipboard after this long.
pub const PASSWORD_CLEAR_AFTER: Duration = Duration::from_secs(20);

/// What the application does with the clipboard.
pub trait Clipboard: Send + Sync {
    /// Puts text on the clipboard. `sensitive` asks the system to keep it
    /// out of clipboard histories, where the system can.
    fn set_text(&self, text: &str, sensitive: bool) -> Result<(), String>;
    /// The text on the clipboard now; `None` when it holds none or cannot
    /// be read.
    fn get_text(&self) -> Option<String>;
    /// Puts a picture (RGBA, 8 bit) on the clipboard.
    fn set_image(&self, width: u32, height: u32, rgba: &[u8]) -> Result<(), String>;
    fn clear(&self) -> Result<(), String>;
}

/// A password that was put on the clipboard and has to leave it again.
pub struct Copied {
    value: Secret,
    due: Instant,
}

impl Copied {
    /// Puts `value` on the clipboard, marked sensitive.
    pub fn put(clipboard: &dyn Clipboard, value: Secret, now: Instant) -> Result<Self, String> {
        clipboard.set_text(value.expose(), true)?;
        Ok(Self {
            value,
            due: now + PASSWORD_CLEAR_AFTER,
        })
    }

    pub fn is_due(&self, now: Instant) -> bool {
        now >= self.due
    }

    /// Time left until the clipboard is cleared.
    pub fn left(&self, now: Instant) -> Duration {
        self.due.saturating_duration_since(now)
    }

    /// Clears the clipboard if it still holds the password. What the user
    /// copied since is not ours to remove. Returns whether it cleared.
    pub fn clear(self, clipboard: &dyn Clipboard) -> bool {
        if clipboard.get_text().as_deref() == Some(self.value.expose()) {
            clipboard.clear().is_ok()
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    #[derive(Default)]
    struct Fake {
        text: Mutex<Option<String>>,
        sets: Mutex<Vec<(String, bool)>>,
        clears: Mutex<u32>,
        refuse: bool,
    }

    impl Clipboard for Fake {
        fn set_text(&self, text: &str, sensitive: bool) -> Result<(), String> {
            if self.refuse {
                return Err("no clipboard".to_owned());
            }
            self.sets.lock().unwrap().push((text.to_owned(), sensitive));
            *self.text.lock().unwrap() = Some(text.to_owned());
            Ok(())
        }
        fn get_text(&self) -> Option<String> {
            self.text.lock().unwrap().clone()
        }
        fn set_image(&self, _: u32, _: u32, _: &[u8]) -> Result<(), String> {
            Ok(())
        }
        fn clear(&self) -> Result<(), String> {
            *self.clears.lock().unwrap() += 1;
            *self.text.lock().unwrap() = None;
            Ok(())
        }
    }

    const VALUE: &str = "made-up-clip-pw-5512";

    #[test]
    fn a_copied_password_is_marked_sensitive_and_cleared_when_due() {
        let fake = Fake::default();
        let start = Instant::now();
        let copied = Copied::put(&fake, Secret::new(VALUE), start).unwrap();
        assert_eq!(*fake.sets.lock().unwrap(), [(VALUE.to_owned(), true)]);
        assert!(!copied.is_due(start + Duration::from_millis(19_999)));
        assert!(copied.is_due(start + Duration::from_secs(20)));
        assert_eq!(copied.left(start + Duration::from_secs(5)).as_secs(), 15);
        assert!(copied.clear(&fake));
        assert_eq!(*fake.clears.lock().unwrap(), 1);
        assert_eq!(fake.get_text(), None);
    }

    #[test]
    fn what_the_user_copied_since_is_left_alone() {
        let fake = Fake::default();
        let copied = Copied::put(&fake, Secret::new(VALUE), Instant::now()).unwrap();
        fake.set_text("something else", false).unwrap();
        assert!(!copied.clear(&fake));
        assert_eq!(*fake.clears.lock().unwrap(), 0);
        assert_eq!(fake.get_text().as_deref(), Some("something else"));
    }

    #[test]
    fn a_clipboard_that_refuses_is_reported_and_nothing_is_tracked() {
        let fake = Fake {
            refuse: true,
            ..Fake::default()
        };
        assert!(Copied::put(&fake, Secret::new(VALUE), Instant::now()).is_err());
        assert_eq!(fake.get_text(), None);
    }
}
