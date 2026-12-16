//! Keyboard layouts of the REMOTE machine, as data.
//!
//! A BMC console carries key positions (HID usages), not characters: which
//! character a key types is decided by the layout the remote operating
//! system uses. To type a text the application must therefore know that
//! layout and press the keys that produce each character there.
//!
//! Each layout is four strings per level (plain, Shift, AltGr, Shift+AltGr)
//! over the 48 character keys of an ISO keyboard, in the order of [`KEYS`].
//! A blank cell means "nothing we rely on"; a combining character marks a
//! dead key. A cell is only filled in where Windows and Linux agree on what
//! the key types: where they differ (for instance AltGr+2 on a French
//! keyboard: `~` at once on Linux, a dead tilde on Windows) the character
//! is left out and reported as untypable rather than typed wrong on one of
//! the two.
//!
//! The same holds for dead keys: an accent followed by a letter gives the
//! accented letter everywhere; an accent followed by Space gives `^`, `` ` ``
//! and `~` everywhere, but the acute and the diaeresis give different
//! characters on Windows and Linux, so those two are never typed that way.
//!
//! Firmware screens (setup, boot menus) know no layouts at all: they read
//! every keyboard as US.

use bmcview_driver_api::Input;

use crate::keys::usage;

/// The 48 character keys in table order: the number row from the key left of
/// `1`, the three letter rows, the last one starting with the extra ISO key
/// next to the left Shift.
pub const KEYS: [u8; 48] = [
    0x35, 0x1E, 0x1F, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x2D,
    0x2E, // number row
    0x14, 0x1A, 0x08, 0x15, 0x17, 0x1C, 0x18, 0x0C, 0x12, 0x13, 0x2F, 0x30, // upper row
    0x04, 0x16, 0x07, 0x09, 0x0A, 0x0B, 0x0D, 0x0E, 0x0F, 0x33, 0x34, 0x32, // home row
    0x64, 0x1D, 0x1B, 0x06, 0x19, 0x05, 0x11, 0x10, 0x36, 0x37, 0x38, // lower row
];

/// Index in [`KEYS`] of the key next to Enter. A US (ANSI) keyboard reports
/// it as usage 0x31, an ISO keyboard as 0x32.
const KEY_NEXT_TO_ENTER: usize = 36;

/// A dead key: pressing it types nothing, it changes the next character.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Dead {
    Grave,
    Acute,
    Circumflex,
    Tilde,
    Diaeresis,
}

impl Dead {
    const ALL: [Dead; 5] = [
        Dead::Grave,
        Dead::Acute,
        Dead::Circumflex,
        Dead::Tilde,
        Dead::Diaeresis,
    ];

    /// The mark a table uses for this dead key (a combining character).
    const fn mark(self) -> char {
        match self {
            Dead::Grave => '\u{300}',
            Dead::Acute => '\u{301}',
            Dead::Circumflex => '\u{302}',
            Dead::Tilde => '\u{303}',
            Dead::Diaeresis => '\u{308}',
        }
    }

    /// The name xkeyboard-config gives it (`dead_<name>`).
    pub fn name(self) -> &'static str {
        match self {
            Dead::Grave => "grave",
            Dead::Acute => "acute",
            Dead::Circumflex => "circumflex",
            Dead::Tilde => "tilde",
            Dead::Diaeresis => "diaeresis",
        }
    }

    /// (base, result) pairs every operating system composes the same way.
    /// Space gives the accent itself only where all of them agree.
    fn pairs(self) -> &'static str {
        match self {
            Dead::Grave => "aàeèiìoòuùAÀEÈIÌOÒUÙ `",
            Dead::Acute => "aáeéiíoóuúyýAÁEÉIÍOÓUÚYÝ",
            Dead::Circumflex => "aâeêiîoôuûAÂEÊIÎOÔUÛ ^",
            Dead::Tilde => "aãnñoõAÃNÑOÕ ~",
            Dead::Diaeresis => "aäeëiïoöuüyÿAÄEËIÏOÖUÜ",
        }
    }

    /// What this dead key followed by `base` types, if all agree on it.
    pub fn compose(self, base: char) -> Option<char> {
        let mut chars = self.pairs().chars();
        while let (Some(b), Some(result)) = (chars.next(), chars.next()) {
            if b == base {
                return Some(result);
            }
        }
        None
    }

    fn decompose(self, wanted: char) -> Option<char> {
        let mut chars = self.pairs().chars();
        while let (Some(base), Some(result)) = (chars.next(), chars.next()) {
            if result == wanted {
                return Some(base);
            }
        }
        None
    }
}

/// What one key gives at one level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sym {
    Char(char),
    Dead(Dead),
}

/// One key press with the modifiers held for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Press {
    pub usage: u8,
    pub shift: bool,
    pub altgr: bool,
}

impl Press {
    const fn plain(usage: u8) -> Self {
        Self {
            usage,
            shift: false,
            altgr: false,
        }
    }

    /// The level (0..4) of the layout this press reads.
    pub fn level(self) -> usize {
        usize::from(self.shift) + 2 * usize::from(self.altgr)
    }

    /// The key events of this press: modifiers down, key down and up,
    /// modifiers up. AltGr is the right Alt key.
    pub fn inputs(self) -> Vec<Input> {
        let key = |usage, down| Input::Key { usage, down };
        let mut out = Vec::with_capacity(6);
        if self.altgr {
            out.push(key(usage::RIGHT_ALT, true));
        }
        if self.shift {
            out.push(key(usage::LEFT_SHIFT, true));
        }
        out.push(key(self.usage, true));
        out.push(key(self.usage, false));
        if self.shift {
            out.push(key(usage::LEFT_SHIFT, false));
        }
        if self.altgr {
            out.push(key(usage::RIGHT_ALT, false));
        }
        out
    }
}

/// A keyboard layout. `rows[level]` holds the four rows of [`KEYS`].
#[derive(Debug)]
pub struct Layout {
    /// Stable identifier stored in the config (`Bmc::keyboard_layout`).
    pub id: &'static str,
    /// The key next to Enter reports as 0x31 (ANSI) instead of 0x32 (ISO).
    ansi: bool,
    rows: [[&'static str; 4]; 4],
}

const NONE: [&str; 4] = ["", "", "", ""];

/// The layout used when a BMC names none: firmware reads every keyboard so.
pub const DEFAULT: &str = "us";

pub static LAYOUTS: [Layout; 13] = [
    Layout {
        id: "us",
        ansi: true,
        rows: [
            [
                "`1234567890-=",
                "qwertyuiop[]",
                "asdfghjkl;'\\",
                " zxcvbnm,./",
            ],
            [
                "~!@#$%^&*()_+",
                "QWERTYUIOP{}",
                "ASDFGHJKL:\"|",
                " ZXCVBNM<>?",
            ],
            NONE,
            NONE,
        ],
    },
    Layout {
        id: "uk",
        ansi: false,
        rows: [
            [
                "`1234567890-=",
                "qwertyuiop[]",
                "asdfghjkl;'#",
                "\\zxcvbnm,./",
            ],
            [
                "¬!\"£$%^&*()_+",
                "QWERTYUIOP{}",
                "ASDFGHJKL:@~",
                "|ZXCVBNM<>?",
            ],
            ["    €", "", "", ""],
            NONE,
        ],
    },
    Layout {
        id: "de",
        ansi: false,
        rows: [
            [
                "\u{302}1234567890ß\u{301}",
                "qwertzuiopü+",
                "asdfghjklöä#",
                "<yxcvbnm,.-",
            ],
            [
                "°!\"§$%&/()=?\u{300}",
                "QWERTZUIOPÜ*",
                "ASDFGHJKLÖÄ'",
                ">YXCVBNM;:_",
            ],
            ["  ²³   {[]}\\", "@ €        ~", "", "|      µ"],
            NONE,
        ],
    },
    Layout {
        id: "fr",
        ansi: false,
        rows: [
            [
                "²&é\"'(-è_çà)=",
                "azertyuiop\u{302}$",
                "qsdfghjklmù*",
                "<wxcvbn,;:!",
            ],
            [
                " 1234567890°+",
                "AZERTYUIOP\u{308}£",
                "QSDFGHJKLM%µ",
                ">WXCVBN?./§",
            ],
            ["   #{[| \\^@]}", "  €        ¤", "", ""],
            NONE,
        ],
    },
    Layout {
        id: "es",
        ansi: false,
        rows: [
            [
                "º1234567890'¡",
                "qwertyuiop\u{300}+",
                "asdfghjklñ\u{301}ç",
                "<zxcvbnm,.-",
            ],
            [
                "ª!\"·$%&/()=?¿",
                "QWERTYUIOP\u{302}*",
                "ASDFGHJKLÑ\u{308}Ç",
                ">ZXCVBNM;:_",
            ],
            ["\\|@#  ¬", "  €       []", "          {}", ""],
            NONE,
        ],
    },
    Layout {
        id: "it",
        ansi: false,
        rows: [
            [
                "\\1234567890'ì",
                "qwertyuiopè+",
                "asdfghjklòàù",
                "<zxcvbnm,.-",
            ],
            [
                "|!\"£$%&/()=?^",
                "QWERTYUIOPé*",
                "ASDFGHJKLç°§",
                ">ZXCVBNM;:_",
            ],
            ["", "  €       []", "         @#", ""],
            ["", "          {}", "", ""],
        ],
    },
    Layout {
        id: "be",
        ansi: false,
        rows: [
            [
                "²&é\"'(§è!çà)-",
                "azertyuiop\u{302}$",
                "qsdfghjklmùµ",
                "<wxcvbn,;:=",
            ],
            [
                "³1234567890°_",
                "AZERTYUIOP\u{308}*",
                "QSDFGHJKLM%£",
                ">WXCVBN?./+",
            ],
            [
                " |@#  ^  {}",
                "  €       []",
                "          \u{301}\u{300}",
                "\\         \u{303}",
            ],
            NONE,
        ],
    },
    Layout {
        id: "ch-de",
        ansi: false,
        rows: [
            [
                "§1234567890'\u{302}",
                "qwertzuiopü\u{308}",
                "asdfghjklöä$",
                "<yxcvbnm,.-",
            ],
            [
                "°+\"*ç%&/()=?\u{300}",
                "QWERTZUIOPè!",
                "ASDFGHJKLéà£",
                ">YXCVBNM;:_",
            ],
            [
                "  @#  ¬|¢  \u{301}\u{303}",
                "  €       []",
                "          {}",
                "\\",
            ],
            NONE,
        ],
    },
    Layout {
        id: "ch-fr",
        ansi: false,
        rows: [
            [
                "§1234567890'\u{302}",
                "qwertzuiopè\u{308}",
                "asdfghjkléà$",
                "<yxcvbnm,.-",
            ],
            [
                "°+\"*ç%&/()=?\u{300}",
                "QWERTZUIOPü!",
                "ASDFGHJKLöä£",
                ">YXCVBNM;:_",
            ],
            [
                "  @#  ¬|¢  \u{301}\u{303}",
                "  €       []",
                "          {}",
                "\\",
            ],
            NONE,
        ],
    },
    Layout {
        id: "dk",
        ansi: false,
        rows: [
            [
                "½1234567890+\u{301}",
                "qwertyuiopå\u{308}",
                "asdfghjklæø'",
                "<zxcvbnm,.-",
            ],
            [
                "§!\"#¤%&/()=?\u{300}",
                "QWERTYUIOPÅ\u{302}",
                "ASDFGHJKLÆØ*",
                ">ZXCVBNM;:_",
            ],
            ["  @£$  {[]} |", "  €        \u{303}", "", "\\      µ"],
            NONE,
        ],
    },
    Layout {
        id: "no",
        ansi: false,
        rows: [
            [
                "|1234567890+\\",
                "qwertyuiopå\u{308}",
                "asdfghjkløæ'",
                "<zxcvbnm,.-",
            ],
            [
                "§!\"#¤%&/()=?\u{300}",
                "QWERTYUIOPÅ\u{302}",
                "ASDFGHJKLØÆ*",
                ">ZXCVBNM;:_",
            ],
            ["  @£$  {[]} \u{301}", "  €        \u{303}", "", "       µ"],
            NONE,
        ],
    },
    Layout {
        id: "se",
        ansi: false,
        rows: [
            [
                "§1234567890+\u{301}",
                "qwertyuiopå\u{308}",
                "asdfghjklöä'",
                "<zxcvbnm,.-",
            ],
            [
                "½!\"#¤%&/()=?\u{300}",
                "QWERTYUIOPÅ\u{302}",
                "ASDFGHJKLÖÄ*",
                ">ZXCVBNM;:_",
            ],
            ["  @£$  {[]}\\", "  €        \u{303}", "", "|      µ"],
            NONE,
        ],
    },
    Layout {
        id: "fi",
        ansi: false,
        rows: [
            [
                "§1234567890+\u{301}",
                "qwertyuiopå\u{308}",
                "asdfghjklöä'",
                "<zxcvbnm,.-",
            ],
            [
                "½!\"#¤%&/()=?\u{300}",
                "QWERTYUIOPÅ\u{302}",
                "ASDFGHJKLÖÄ*",
                ">ZXCVBNM;:_",
            ],
            ["  @£$  {[]}\\", "  €        \u{303}", "", "|      µ"],
            NONE,
        ],
    },
];

/// Row lengths of [`KEYS`].
const ROW_LENGTHS: [usize; 4] = [13, 12, 12, 11];

/// The layout with this id.
pub fn by_id(id: &str) -> Option<&'static Layout> {
    LAYOUTS.iter().find(|l| l.id == id)
}

/// The layout for a stored setting: the named one, or the default when none
/// is named. An unknown name is `None`: typing on a guessed layout would
/// type wrong characters.
pub fn for_setting(setting: Option<&str>) -> Option<&'static Layout> {
    by_id(setting.unwrap_or(DEFAULT))
}

impl Layout {
    /// The usage the key at table position `index` reports on this keyboard.
    fn usage_at(&self, index: usize) -> u8 {
        if self.ansi && index == KEY_NEXT_TO_ENTER {
            0x31
        } else {
            KEYS[index]
        }
    }

    fn index_of(&self, usage: u8) -> Option<usize> {
        // Operating systems read 0x31 and 0x32 as the same key.
        let usage = if usage == 0x31 { 0x32 } else { usage };
        KEYS.iter().position(|k| *k == usage)
    }

    /// Every filled cell: (table position, level, symbol).
    pub fn cells(&self) -> Vec<(usize, usize, Sym)> {
        let mut out = Vec::new();
        for (level, rows) in self.rows.iter().enumerate() {
            let mut start = 0;
            for (row, length) in rows.iter().zip(ROW_LENGTHS) {
                for (column, c) in row.chars().enumerate() {
                    if c == ' ' {
                        continue;
                    }
                    let sym = Dead::ALL
                        .into_iter()
                        .find(|d| d.mark() == c)
                        .map_or(Sym::Char(c), Sym::Dead);
                    out.push((start + column, level, sym));
                }
                start += length;
            }
        }
        out
    }

    /// What a key gives at a level (0 plain, 1 Shift, 2 AltGr, 3 both).
    pub fn symbol(&self, usage: u8, level: usize) -> Option<Sym> {
        match usage {
            usage::ENTER if level == 0 => return Some(Sym::Char('\n')),
            usage::TAB if level == 0 => return Some(Sym::Char('\t')),
            usage::SPACE if level < 2 => return Some(Sym::Char(' ')),
            _ => {}
        }
        let index = self.index_of(usage)?;
        self.cells()
            .into_iter()
            .find(|(i, l, _)| *i == index && *l == level)
            .map(|(_, _, sym)| sym)
    }

    fn press_of(&self, wanted: Sym) -> Option<Press> {
        // The lowest level wins: fewer modifiers, fewer ways to go wrong.
        self.cells()
            .into_iter()
            .filter(|(_, _, sym)| *sym == wanted)
            .min_by_key(|(index, level, _)| (*level, *index))
            .map(|(index, level, _)| Press {
                usage: self.usage_at(index),
                shift: level & 1 == 1,
                altgr: level & 2 == 2,
            })
    }

    /// The key presses that type `c`: one, or a dead key and its base.
    /// `None` when this layout cannot type it.
    pub fn presses(&self, c: char) -> Option<Vec<Press>> {
        match c {
            '\n' => return Some(vec![Press::plain(usage::ENTER)]),
            '\t' => return Some(vec![Press::plain(usage::TAB)]),
            ' ' => return Some(vec![Press::plain(usage::SPACE)]),
            _ => {}
        }
        // A blank is the "empty cell" of the tables and marks are dead keys.
        if c.is_control() || Dead::ALL.iter().any(|d| d.mark() == c) {
            return None;
        }
        if let Some(press) = self.press_of(Sym::Char(c)) {
            return Some(vec![press]);
        }
        for dead in Dead::ALL {
            let Some(base) = dead.decompose(c) else {
                continue;
            };
            let Some(first) = self.press_of(Sym::Dead(dead)) else {
                continue;
            };
            let second = if base == ' ' {
                Some(Press::plain(usage::SPACE))
            } else {
                self.press_of(Sym::Char(base))
            };
            if let Some(second) = second {
                return Some(vec![first, second]);
            }
        }
        None
    }
}

/// A text turned into key presses.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Plan {
    /// One entry per character, each one or two presses.
    pub characters: Vec<Vec<Press>>,
    /// Characters the layout cannot type, each once, in order of first
    /// appearance. When this is not empty nothing may be sent.
    pub untypable: Vec<char>,
}

impl Plan {
    pub fn is_typable(&self) -> bool {
        self.untypable.is_empty()
    }
}

/// Plans typing `text` on a machine with `layout`. `\r\n` and `\r` count as
/// one Enter.
pub fn plan(text: &str, layout: &Layout) -> Plan {
    let mut out = Plan::default();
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
        match layout.presses(c) {
            Some(presses) => out.characters.push(presses),
            None => {
                if !out.untypable.contains(&c) {
                    out.untypable.push(c);
                }
            }
        }
    }
    out
}

/// What the presses type on a machine with `layout`: the inverse of
/// [`plan`], for tests and previews. `None` when a press reads an empty
/// cell or a dead key is followed by something it does not compose with.
pub fn interpret(presses: &[Press], layout: &Layout) -> Option<String> {
    let mut out = String::new();
    let mut dead: Option<Dead> = None;
    for press in presses {
        match (layout.symbol(press.usage, press.level())?, dead.take()) {
            (Sym::Char(c), None) => out.push(c),
            (Sym::Char(c), Some(d)) => out.push(d.compose(c)?),
            (Sym::Dead(d), None) => dead = Some(d),
            (Sym::Dead(_), Some(_)) => return None,
        }
    }
    dead.is_none().then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn press(usage: u8, shift: bool, altgr: bool) -> Press {
        Press {
            usage,
            shift,
            altgr,
        }
    }

    fn one(layout: &str, c: char) -> Vec<Press> {
        by_id(layout)
            .unwrap()
            .presses(c)
            .unwrap_or_else(|| panic!("{layout} cannot type {c:?}"))
    }

    #[test]
    fn every_table_has_the_shape_of_the_keyboard() {
        for layout in &LAYOUTS {
            for (level, rows) in layout.rows.iter().enumerate() {
                for (row, length) in rows.iter().zip(ROW_LENGTHS) {
                    assert!(
                        row.chars().count() <= length,
                        "{} level {level}: row {row:?} is longer than {length} keys",
                        layout.id
                    );
                }
            }
            // The two plain levels are complete (the ISO key of the US
            // keyboard aside).
            for level in 0..2 {
                let filled = layout.cells().iter().filter(|c| c.1 == level).count();
                let expected = if layout.ansi { 47 } else { 48 };
                let known_gaps = usize::from(layout.id == "fr" && level == 1);
                assert_eq!(filled + known_gaps, expected, "{} level {level}", layout.id);
            }
        }
        assert_eq!(ROW_LENGTHS.iter().sum::<usize>(), KEYS.len());
        let mut ids: Vec<&str> = LAYOUTS.iter().map(|l| l.id).collect();
        ids.dedup();
        assert_eq!(ids.len(), LAYOUTS.len());
        assert!(by_id(DEFAULT).is_some());
        assert!(for_setting(None).is_some());
        assert!(for_setting(Some("klingon")).is_none());
    }

    /// Character → key and modifiers, written out by hand per layout from
    /// the printed keyboards, including AltGr and dead keys.
    #[test]
    fn characters_map_to_the_keys_printed_on_each_keyboard() {
        let cases: &[(&str, char, &[Press])] = &[
            ("us", 'a', &[press(0x04, false, false)]),
            ("us", 'A', &[press(0x04, true, false)]),
            ("us", '@', &[press(0x1F, true, false)]),
            ("us", '\\', &[press(0x31, false, false)]),
            ("us", '|', &[press(0x31, true, false)]),
            ("uk", '"', &[press(0x1F, true, false)]),
            ("uk", '@', &[press(0x34, true, false)]),
            ("uk", '#', &[press(0x32, false, false)]),
            ("uk", '~', &[press(0x32, true, false)]),
            ("uk", '\\', &[press(0x64, false, false)]),
            ("uk", '£', &[press(0x20, true, false)]),
            ("uk", '€', &[press(0x21, false, true)]),
            ("de", 'z', &[press(0x1C, false, false)]),
            ("de", 'y', &[press(0x1D, false, false)]),
            ("de", '@', &[press(0x14, false, true)]),
            ("de", '{', &[press(0x24, false, true)]),
            ("de", '\\', &[press(0x2D, false, true)]),
            ("de", '~', &[press(0x30, false, true)]),
            ("de", '|', &[press(0x64, false, true)]),
            ("de", 'ß', &[press(0x2D, false, false)]),
            ("de", '/', &[press(0x24, true, false)]),
            (
                "de",
                '^',
                &[press(0x35, false, false), press(0x2C, false, false)],
            ),
            (
                "de",
                'é',
                &[press(0x2E, false, false), press(0x08, false, false)],
            ),
            (
                "de",
                'È',
                &[press(0x2E, true, false), press(0x08, true, false)],
            ),
            (
                "de",
                '`',
                &[press(0x2E, true, false), press(0x2C, false, false)],
            ),
            ("fr", 'a', &[press(0x14, false, false)]),
            ("fr", 'q', &[press(0x04, false, false)]),
            ("fr", 'm', &[press(0x33, false, false)]),
            ("fr", '1', &[press(0x1E, true, false)]),
            ("fr", '.', &[press(0x36, true, false)]),
            ("fr", '@', &[press(0x27, false, true)]),
            ("fr", '#', &[press(0x20, false, true)]),
            ("fr", '\\', &[press(0x25, false, true)]),
            ("fr", 'é', &[press(0x1F, false, false)]),
            (
                "fr",
                'ê',
                &[press(0x2F, false, false), press(0x08, false, false)],
            ),
            (
                "fr",
                'ï',
                &[press(0x2F, true, false), press(0x0C, false, false)],
            ),
            ("es", 'ñ', &[press(0x33, false, false)]),
            ("es", '@', &[press(0x1F, false, true)]),
            ("es", '{', &[press(0x34, false, true)]),
            ("es", '[', &[press(0x2F, false, true)]),
            (
                "es",
                'á',
                &[press(0x34, false, false), press(0x04, false, false)],
            ),
            (
                "es",
                'ü',
                &[press(0x34, true, false), press(0x18, false, false)],
            ),
            (
                "es",
                '^',
                &[press(0x2F, true, false), press(0x2C, false, false)],
            ),
            ("it", '@', &[press(0x33, false, true)]),
            ("it", '#', &[press(0x34, false, true)]),
            ("it", '[', &[press(0x2F, false, true)]),
            ("it", '{', &[press(0x2F, true, true)]),
            ("it", '}', &[press(0x30, true, true)]),
            ("it", 'è', &[press(0x2F, false, false)]),
            ("be", '@', &[press(0x1F, false, true)]),
            ("be", '1', &[press(0x1E, true, false)]),
            ("be", '\\', &[press(0x64, false, true)]),
            (
                "be",
                '~',
                &[press(0x38, false, true), press(0x2C, false, false)],
            ),
            (
                "be",
                '`',
                &[press(0x32, false, true), press(0x2C, false, false)],
            ),
            ("ch-de", 'ü', &[press(0x2F, false, false)]),
            ("ch-de", 'è', &[press(0x2F, true, false)]),
            ("ch-fr", 'è', &[press(0x2F, false, false)]),
            ("ch-fr", 'ü', &[press(0x2F, true, false)]),
            ("ch-de", '@', &[press(0x1F, false, true)]),
            ("ch-de", '{', &[press(0x34, false, true)]),
            (
                "ch-de",
                '~',
                &[press(0x2E, false, true), press(0x2C, false, false)],
            ),
            ("ch-de", '\\', &[press(0x64, false, true)]),
            ("dk", 'æ', &[press(0x33, false, false)]),
            ("dk", 'ø', &[press(0x34, false, false)]),
            ("no", 'ø', &[press(0x33, false, false)]),
            ("no", 'æ', &[press(0x34, false, false)]),
            ("dk", '|', &[press(0x2E, false, true)]),
            ("dk", '\\', &[press(0x64, false, true)]),
            ("no", '\\', &[press(0x2E, false, false)]),
            ("se", '\\', &[press(0x2D, false, true)]),
            ("se", '|', &[press(0x64, false, true)]),
            ("se", '@', &[press(0x1F, false, true)]),
            ("fi", '$', &[press(0x21, false, true)]),
            (
                "se",
                '~',
                &[press(0x30, false, true), press(0x2C, false, false)],
            ),
            ("no", 'å', &[press(0x2F, false, false)]),
            ("dk", 'Å', &[press(0x2F, true, false)]),
        ];
        for (layout, c, expected) in cases {
            assert_eq!(&one(layout, *c), expected, "{layout}: {c:?}");
        }
    }

    #[test]
    fn what_differs_between_operating_systems_is_not_typed() {
        // AltGr+2 / AltGr+7 on a French keyboard and AltGr+4 on a Spanish
        // one are dead keys on Windows and plain characters on Linux.
        for (layout, c) in [
            ("fr", '~'),
            ("fr", '`'),
            ("es", '~'),
            ("it", '~'),
            ("it", '`'),
        ] {
            assert_eq!(by_id(layout).unwrap().presses(c), None, "{layout} {c:?}");
        }
        // Accent + Space: only where every system gives the same character.
        assert_eq!(Dead::Acute.compose(' '), None);
        assert_eq!(Dead::Diaeresis.compose(' '), None);
        assert_eq!(by_id("de").unwrap().presses('´'), None);
        // No layout types a control character, a mark or an emoji.
        for layout in &LAYOUTS {
            for c in ['\u{7}', '\u{301}', '😀', '\u{0}', '漢'] {
                assert_eq!(layout.presses(c), None, "{} {c:?}", layout.id);
            }
        }
    }

    #[test]
    fn every_typable_character_comes_back_through_its_own_layout() {
        for layout in &LAYOUTS {
            let mut count = 0;
            for code in 0x20u32..0x2100 {
                let Some(c) = char::from_u32(code) else {
                    continue;
                };
                if let Some(presses) = layout.presses(c) {
                    assert!(presses.len() <= 2);
                    assert_eq!(
                        interpret(&presses, layout),
                        Some(c.to_string()),
                        "{}: {c:?} via {presses:?}",
                        layout.id
                    );
                    count += 1;
                }
            }
            assert!(count >= 94, "{} types only {count} characters", layout.id);
        }
        // Every printable ASCII character on US; the others miss at most
        // what the module text explains.
        let us = by_id("us").unwrap();
        assert!((' '..='~').all(|c| us.presses(c).is_some()));
        for (id, missing) in [
            ("uk", ""),
            ("de", ""),
            ("fr", "`~"),
            ("es", "~"),
            ("it", "`~"),
            ("be", ""),
            ("ch-de", ""),
            ("ch-fr", ""),
            ("dk", ""),
            ("no", ""),
            ("se", ""),
            ("fi", ""),
        ] {
            let layout = by_id(id).unwrap();
            let lacking: String = (' '..='~')
                .filter(|c| layout.presses(*c).is_none())
                .collect();
            assert_eq!(lacking, missing, "{id}");
        }
    }

    #[test]
    fn a_plan_lists_what_cannot_be_typed_and_joins_line_ends() {
        let de = by_id("de").unwrap();
        let p = plan("a\r\nb\rc\n", de);
        assert_eq!(p.characters.len(), 6);
        assert!(p.is_typable());
        let flat: Vec<Press> = p.characters.concat();
        assert_eq!(interpret(&flat, de).unwrap(), "a\nb\nc\n");
        let p = plan("x😀y😀\u{7}", de);
        assert_eq!(p.untypable, vec!['😀', '\u{7}']);
        assert!(!p.is_typable());
        assert_eq!(p.characters.len(), 2);
    }

    #[test]
    fn a_press_holds_its_modifiers_around_the_key() {
        let key = |usage, down| Input::Key { usage, down };
        assert_eq!(
            press(0x14, false, true).inputs(),
            vec![
                key(0xE6, true),
                key(0x14, true),
                key(0x14, false),
                key(0xE6, false)
            ]
        );
        assert_eq!(
            press(0x2F, true, true).inputs(),
            vec![
                key(0xE6, true),
                key(0xE1, true),
                key(0x2F, true),
                key(0x2F, false),
                key(0xE1, false),
                key(0xE6, false)
            ]
        );
        assert_eq!(press(0x04, false, false).inputs().len(), 2);
    }
}
