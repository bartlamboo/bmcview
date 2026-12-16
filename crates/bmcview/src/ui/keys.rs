//! From the keys of this machine to USB HID usages for the remote one.

use std::collections::BTreeSet;

use bmcview_core::macros::key_name;
use bmcview_driver_api::Input;
use bmcview_kit::keys::{is_modifier, usage};
use eframe::egui::{Key, Modifiers};

/// What a key is called where the keys that were sent are shown: the
/// legend of the key at that position of a US keyboard.
pub(super) fn label(usage: u8) -> String {
    let name = key_name(usage);
    let symbol = match name.as_str() {
        "minus" => "-",
        "equals" => "=",
        "comma" => ",",
        "period" => ".",
        "slash" => "/",
        "backslash" => "\\",
        "semicolon" => ";",
        "quote" => "'",
        "altgr" => "AltGr",
        "rctrl" => "Right Ctrl",
        "rshift" => "Right Shift",
        "rwin" => "Right Win",
        _ => "",
    };
    if !symbol.is_empty() {
        return symbol.to_owned();
    }
    // A position without a name of its own stays a number.
    if name.starts_with("0x") {
        return name;
    }
    let mut letters = name.chars();
    match letters.next() {
        Some(first) => first.to_uppercase().chain(letters).collect(),
        None => name,
    }
}

/// The usage of a key by its position on a US keyboard. `None` for keys that
/// have no place on the remote keyboard (media keys, browser keys).
pub(super) fn usage_of(key: Key) -> Option<u8> {
    use Key::*;
    const LETTERS: [Key; 26] = [
        A, B, C, D, E, F, G, H, I, J, K, L, M, N, O, P, Q, R, S, T, U, V, W, X, Y, Z,
    ];
    const DIGITS: [Key; 9] = [Num1, Num2, Num3, Num4, Num5, Num6, Num7, Num8, Num9];
    const F_LOW: [Key; 12] = [F1, F2, F3, F4, F5, F6, F7, F8, F9, F10, F11, F12];
    const F_HIGH: [Key; 12] = [F13, F14, F15, F16, F17, F18, F19, F20, F21, F22, F23, F24];
    let at = |keys: &[Key], base: u8| keys.iter().position(|k| *k == key).map(|i| base + i as u8);
    if let Some(u) = at(&LETTERS, usage::A)
        .or_else(|| at(&DIGITS, 0x1E))
        .or_else(|| at(&F_LOW, usage::F1))
        .or_else(|| at(&F_HIGH, 0x68))
    {
        return Some(u);
    }
    Some(match key {
        Num0 => 0x27,
        Exclamationmark => 0x1E,
        Enter => usage::ENTER,
        Escape => usage::ESCAPE,
        Backspace => usage::BACKSPACE,
        Tab => usage::TAB,
        Space => usage::SPACE,
        Minus => 0x2D,
        Equals | Plus => 0x2E,
        OpenBracket | OpenCurlyBracket => 0x2F,
        CloseBracket | CloseCurlyBracket => 0x30,
        Backslash | Pipe => 0x31,
        Semicolon | Colon => 0x33,
        Quote => 0x34,
        Backtick => 0x35,
        Comma => 0x36,
        Period => 0x37,
        Slash | Questionmark => 0x38,
        CapsLock => usage::CAPS_LOCK,
        PrintScreen => usage::PRINT_SCREEN,
        ScrollLock => usage::SCROLL_LOCK,
        Pause => usage::PAUSE,
        Insert => usage::INSERT,
        Home => usage::HOME,
        PageUp => usage::PAGE_UP,
        Delete => usage::DELETE,
        End => usage::END,
        PageDown => usage::PAGE_DOWN,
        ArrowRight => usage::RIGHT,
        ArrowLeft => usage::LEFT,
        ArrowDown => usage::DOWN,
        ArrowUp => usage::UP,
        NumLock => usage::NUM_LOCK,
        IntlBackslash => 0x64,
        Menu => usage::MENU,
        ControlLeft => usage::LEFT_CTRL,
        ShiftLeft => usage::LEFT_SHIFT,
        AltLeft => usage::LEFT_ALT,
        SuperLeft => usage::LEFT_GUI,
        ControlRight => usage::RIGHT_CTRL,
        ShiftRight => usage::RIGHT_SHIFT,
        AltRight => usage::RIGHT_ALT,
        SuperRight => usage::RIGHT_GUI,
        _ => return None,
    })
}

/// Which keys the remote keyboard holds down, as far as we sent them.
#[derive(Default)]
pub(super) struct KeyState {
    held: BTreeSet<u8>,
    /// The modifier flags seen last, to notice a change.
    seen: Modifiers,
}

impl KeyState {
    /// A key went down or up. Sends nothing when the remote side already is
    /// in that state.
    pub fn set(&mut self, usage: u8, down: bool, out: &mut Vec<Input>) {
        let changed = if down {
            self.held.insert(usage)
        } else {
            self.held.remove(&usage)
        };
        if changed {
            out.push(Input::Key { usage, down });
        }
    }

    /// Follows the modifier flags. Not every platform reports Shift, Ctrl and
    /// Alt as keys of their own; the flags are always there. A flag that
    /// turns on without its key is sent as the left one.
    pub fn sync(&mut self, now: Modifiers, out: &mut Vec<Input>) {
        let pairs = [
            (
                now.ctrl,
                self.seen.ctrl,
                usage::LEFT_CTRL,
                usage::RIGHT_CTRL,
            ),
            (
                now.shift,
                self.seen.shift,
                usage::LEFT_SHIFT,
                usage::RIGHT_SHIFT,
            ),
            (now.alt, self.seen.alt, usage::LEFT_ALT, usage::RIGHT_ALT),
            (
                now.mac_cmd,
                self.seen.mac_cmd,
                usage::LEFT_GUI,
                usage::RIGHT_GUI,
            ),
        ];
        for (on, was, left, right) in pairs {
            if on && !was && !self.held.contains(&left) && !self.held.contains(&right) {
                self.set(left, true, out);
            } else if !on && was {
                self.set(left, false, out);
                self.set(right, false, out);
            }
        }
        self.seen = now;
    }

    /// One key event of this machine.
    pub fn key(&mut self, key: Key, down: bool, modifiers: Modifiers, out: &mut Vec<Input>) {
        let Some(usage) = usage_of(key) else {
            return;
        };
        if !is_modifier(usage) {
            self.sync(modifiers, out);
        }
        self.set(usage, down, out);
    }

    /// Forgets what is held without sending anything: for when the remote
    /// side was told to release everything, or may not be told anything.
    pub fn clear(&mut self) {
        self.held.clear();
    }
}

/// The inputs of one key combination: all down in order, up in reverse.
pub(super) fn combo(usages: &[u8]) -> Vec<Input> {
    let down = usages.iter().map(|&usage| Input::Key { usage, down: true });
    let up = usages
        .iter()
        .rev()
        .map(|&usage| Input::Key { usage, down: false });
    down.chain(up).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_are_the_legends_of_a_us_keyboard() {
        let cases: [(u8, &str); 12] = [
            (0x04, "A"),
            (0x1D, "Z"),
            (0x1E, "1"),
            (0x27, "0"),
            (0x28, "Enter"),
            (0x29, "Esc"),
            (0x3B, "F2"),
            (0x45, "F12"),
            (0x36, ","),
            (0xE0, "Ctrl"),
            (0xE4, "Right Ctrl"),
            (0xE6, "AltGr"),
        ];
        for (usage, text) in cases {
            assert_eq!(label(usage), text, "usage {usage:#04x}");
        }
        // A position without a name is not shown as something it is not.
        assert_eq!(label(0x64), "0x64");
    }

    fn key(usage: u8, down: bool) -> Input {
        Input::Key { usage, down }
    }

    #[test]
    fn letters_digits_and_function_keys_map_to_their_usages() {
        assert_eq!(usage_of(Key::A), Some(0x04));
        assert_eq!(usage_of(Key::Z), Some(0x1D));
        assert_eq!(usage_of(Key::Num1), Some(0x1E));
        assert_eq!(usage_of(Key::Num9), Some(0x26));
        assert_eq!(usage_of(Key::Num0), Some(0x27));
        assert_eq!(usage_of(Key::F1), Some(0x3A));
        assert_eq!(usage_of(Key::F12), Some(0x45));
        assert_eq!(usage_of(Key::F13), Some(0x68));
        assert_eq!(usage_of(Key::Delete), Some(0x4C));
        assert_eq!(usage_of(Key::ShiftRight), Some(0xE5));
        assert_eq!(usage_of(Key::Copy), None);
    }

    #[test]
    fn a_shift_flag_without_a_shift_key_presses_left_shift_once() {
        let mut state = KeyState::default();
        let mut out = Vec::new();
        state.key(Key::A, true, Modifiers::SHIFT, &mut out);
        state.key(Key::A, false, Modifiers::SHIFT, &mut out);
        state.sync(Modifiers::SHIFT, &mut out);
        state.sync(Modifiers::NONE, &mut out);
        assert_eq!(
            out,
            vec![
                key(0xE1, true),
                key(0x04, true),
                key(0x04, false),
                key(0xE1, false)
            ]
        );
    }

    #[test]
    fn a_reported_modifier_key_is_not_sent_twice() {
        let mut state = KeyState::default();
        let mut out = Vec::new();
        state.key(Key::ShiftRight, true, Modifiers::SHIFT, &mut out);
        state.sync(Modifiers::SHIFT, &mut out);
        state.key(Key::A, true, Modifiers::SHIFT, &mut out);
        state.key(Key::A, true, Modifiers::SHIFT, &mut out);
        state.key(Key::ShiftRight, false, Modifiers::NONE, &mut out);
        state.sync(Modifiers::NONE, &mut out);
        assert_eq!(
            out,
            vec![key(0xE5, true), key(0x04, true), key(0xE5, false)]
        );
    }

    #[test]
    fn a_combination_releases_in_reverse_order() {
        assert_eq!(
            combo(&[0xE0, 0xE2, 0x4C]),
            vec![
                key(0xE0, true),
                key(0xE2, true),
                key(0x4C, true),
                key(0x4C, false),
                key(0xE2, false),
                key(0xE0, false)
            ]
        );
    }
}
