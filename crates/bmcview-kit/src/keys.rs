//! Keyboard tables: USB HID usages (page 7), the US layout, X11 keysyms.
//!
//! The app speaks HID usages to every driver ([`Input::Key`]); a driver whose
//! wire protocol wants keysyms converts with [`keysym`].
//!
//! [`Input::Key`]: bmcview_driver_api::Input::Key

/// HID usages used by name.
pub mod usage {
    pub const A: u8 = 0x04;
    pub const ENTER: u8 = 0x28;
    pub const ESCAPE: u8 = 0x29;
    pub const BACKSPACE: u8 = 0x2A;
    pub const TAB: u8 = 0x2B;
    pub const SPACE: u8 = 0x2C;
    pub const CAPS_LOCK: u8 = 0x39;
    pub const F1: u8 = 0x3A;
    pub const F12: u8 = 0x45;
    pub const PRINT_SCREEN: u8 = 0x46;
    pub const SCROLL_LOCK: u8 = 0x47;
    pub const PAUSE: u8 = 0x48;
    pub const INSERT: u8 = 0x49;
    pub const HOME: u8 = 0x4A;
    pub const PAGE_UP: u8 = 0x4B;
    pub const DELETE: u8 = 0x4C;
    pub const END: u8 = 0x4D;
    pub const PAGE_DOWN: u8 = 0x4E;
    pub const RIGHT: u8 = 0x4F;
    pub const LEFT: u8 = 0x50;
    pub const DOWN: u8 = 0x51;
    pub const UP: u8 = 0x52;
    pub const NUM_LOCK: u8 = 0x53;
    pub const MENU: u8 = 0x65;
    pub const LEFT_CTRL: u8 = 0xE0;
    pub const LEFT_SHIFT: u8 = 0xE1;
    pub const LEFT_ALT: u8 = 0xE2;
    pub const LEFT_GUI: u8 = 0xE3;
    pub const RIGHT_CTRL: u8 = 0xE4;
    pub const RIGHT_SHIFT: u8 = 0xE5;
    pub const RIGHT_ALT: u8 = 0xE6;
    pub const RIGHT_GUI: u8 = 0xE7;
}

/// Is this usage a modifier key (0xE0..=0xE7)?
pub fn is_modifier(usage: u8) -> bool {
    (0xE0..=0xE7).contains(&usage)
}

/// The bit a modifier has in a HID boot-keyboard report's first byte.
pub fn modifier_bit(usage: u8) -> u8 {
    if is_modifier(usage) {
        1 << (usage - 0xE0)
    } else {
        0
    }
}

/// One key press of a layout: the key, and whether Shift is held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stroke {
    pub usage: u8,
    pub shift: bool,
}

/// Keyboard layout the REMOTE machine uses; decides which keys produce a
/// character. Only US exists today (D-017); the type is the extension point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Layout {
    #[default]
    Us,
}

const US_UNSHIFTED: &[(char, u8)] = &[
    ('1', 0x1E),
    ('2', 0x1F),
    ('3', 0x20),
    ('4', 0x21),
    ('5', 0x22),
    ('6', 0x23),
    ('7', 0x24),
    ('8', 0x25),
    ('9', 0x26),
    ('0', 0x27),
    ('\n', 0x28),
    ('\t', 0x2B),
    (' ', 0x2C),
    ('-', 0x2D),
    ('=', 0x2E),
    ('[', 0x2F),
    (']', 0x30),
    ('\\', 0x31),
    (';', 0x33),
    ('\'', 0x34),
    ('`', 0x35),
    (',', 0x36),
    ('.', 0x37),
    ('/', 0x38),
];

const US_SHIFTED: &[(char, u8)] = &[
    ('!', 0x1E),
    ('@', 0x1F),
    ('#', 0x20),
    ('$', 0x21),
    ('%', 0x22),
    ('^', 0x23),
    ('&', 0x24),
    ('*', 0x25),
    ('(', 0x26),
    (')', 0x27),
    ('_', 0x2D),
    ('+', 0x2E),
    ('{', 0x2F),
    ('}', 0x30),
    ('|', 0x31),
    (':', 0x33),
    ('"', 0x34),
    ('~', 0x35),
    ('<', 0x36),
    ('>', 0x37),
    ('?', 0x38),
];

impl Layout {
    /// The key press that types `c`, if this layout has one.
    pub fn stroke(self, c: char) -> Option<Stroke> {
        match self {
            Layout::Us => {
                if c.is_ascii_lowercase() {
                    return Some(Stroke {
                        usage: usage::A + (c as u8 - b'a'),
                        shift: false,
                    });
                }
                if c.is_ascii_uppercase() {
                    return Some(Stroke {
                        usage: usage::A + (c as u8 - b'A'),
                        shift: true,
                    });
                }
                if let Some((_, u)) = US_UNSHIFTED.iter().find(|(k, _)| *k == c) {
                    return Some(Stroke {
                        usage: *u,
                        shift: false,
                    });
                }
                US_SHIFTED
                    .iter()
                    .find(|(k, _)| *k == c)
                    .map(|(_, u)| Stroke {
                        usage: *u,
                        shift: true,
                    })
            }
        }
    }

    /// The character an unmodified/shifted key produces (inverse of
    /// [`stroke`](Self::stroke)).
    pub fn character(self, usage: u8, shift: bool) -> Option<char> {
        match self {
            Layout::Us => {
                if (usage::A..usage::A + 26).contains(&usage) {
                    let c = (b'a' + usage - usage::A) as char;
                    return Some(if shift { c.to_ascii_uppercase() } else { c });
                }
                let table = if shift { US_SHIFTED } else { US_UNSHIFTED };
                table.iter().find(|(_, u)| *u == usage).map(|(c, _)| *c)
            }
        }
    }
}

/// Text turned into key presses.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Typed {
    pub strokes: Vec<Stroke>,
    /// Characters the layout cannot type, in order of first appearance. When
    /// this is not empty the text must not be sent silently incomplete.
    pub untypable: Vec<char>,
}

/// Plans typing `text` on a machine with `layout`. `\r\n` and `\r` count as
/// one Enter.
pub fn type_text(text: &str, layout: Layout) -> Typed {
    let mut out = Typed::default();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let c = if c == '\r' {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            '\n'
        } else {
            c
        };
        match layout.stroke(c) {
            Some(s) => out.strokes.push(s),
            None => {
                if !out.untypable.contains(&c) {
                    out.untypable.push(c);
                }
            }
        }
    }
    out
}

/// X11 keysym for a key, given whether Shift is held (protocols that carry
/// keysyms want the SHIFTED symbol for a shifted key). US layout.
pub fn keysym(usage_code: u8, shift: bool) -> Option<u32> {
    use usage::*;
    if let Some(c) = Layout::Us.character(usage_code, shift) {
        return Some(match c {
            '\n' => 0xFF0D,
            '\t' => 0xFF09,
            c => c as u32,
        });
    }
    Some(match usage_code {
        ESCAPE => 0xFF1B,
        BACKSPACE => 0xFF08,
        CAPS_LOCK => 0xFFE5,
        F1..=F12 => 0xFFBE + (usage_code - F1) as u32,
        PRINT_SCREEN => 0xFF61,
        SCROLL_LOCK => 0xFF14,
        PAUSE => 0xFF13,
        INSERT => 0xFF63,
        HOME => 0xFF50,
        PAGE_UP => 0xFF55,
        DELETE => 0xFFFF,
        END => 0xFF57,
        PAGE_DOWN => 0xFF56,
        RIGHT => 0xFF53,
        LEFT => 0xFF51,
        DOWN => 0xFF54,
        UP => 0xFF52,
        NUM_LOCK => 0xFF7F,
        // Keypad: / * - + Enter 1..9 0 .
        0x54 => 0xFFAF,
        0x55 => 0xFFAA,
        0x56 => 0xFFAD,
        0x57 => 0xFFAB,
        0x58 => 0xFF8D,
        0x59..=0x61 => 0xFFB1 + (usage_code - 0x59) as u32,
        0x62 => 0xFFB0,
        0x63 => 0xFFAE,
        MENU => 0xFF67,
        LEFT_CTRL => 0xFFE3,
        LEFT_SHIFT => 0xFFE1,
        LEFT_ALT => 0xFFE9,
        LEFT_GUI => 0xFFEB,
        RIGHT_CTRL => 0xFFE4,
        RIGHT_SHIFT => 0xFFE2,
        RIGHT_ALT => 0xFFEA,
        RIGHT_GUI => 0xFFEC,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_printable_ascii_character_round_trips() {
        for b in 0x20u8..0x7F {
            let c = b as char;
            let s = Layout::Us
                .stroke(c)
                .unwrap_or_else(|| panic!("no key for {c:?}"));
            assert_eq!(Layout::Us.character(s.usage, s.shift), Some(c));
            assert_eq!(keysym(s.usage, s.shift), Some(b as u32), "{c:?}");
        }
    }

    #[test]
    fn known_keys() {
        assert_eq!(
            Layout::Us.stroke('a'),
            Some(Stroke {
                usage: 0x04,
                shift: false
            })
        );
        assert_eq!(
            Layout::Us.stroke('Z'),
            Some(Stroke {
                usage: 0x1D,
                shift: true
            })
        );
        assert_eq!(
            Layout::Us.stroke('@'),
            Some(Stroke {
                usage: 0x1F,
                shift: true
            })
        );
        assert_eq!(
            Layout::Us.stroke('\n'),
            Some(Stroke {
                usage: 0x28,
                shift: false
            })
        );
        assert_eq!(keysym(usage::F12, false), Some(0xFFC9));
        assert_eq!(keysym(usage::DELETE, false), Some(0xFFFF));
        assert_eq!(keysym(usage::ENTER, false), Some(0xFF0D));
        assert_eq!(modifier_bit(usage::LEFT_CTRL), 0x01);
        assert_eq!(modifier_bit(usage::RIGHT_GUI), 0x80);
        assert_eq!(modifier_bit(usage::A), 0);
    }

    #[test]
    fn text_reports_what_it_cannot_type() {
        let t = type_text("pw: é€é\r\nok\r", Layout::Us);
        assert_eq!(t.untypable, vec!['é', '€']);
        // p w : space  + Enter + o k + Enter
        assert_eq!(t.strokes.len(), 4 + 1 + 2 + 1);
        assert_eq!(t.strokes[4].usage, usage::ENTER);
        assert_eq!(
            t.strokes[2],
            Stroke {
                usage: 0x33,
                shift: true
            }
        );
    }
}
