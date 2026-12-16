//! Reads the text of a text-mode screen out of a console picture.
//!
//! Firmware setup screens, boot loaders and the Linux console draw
//! characters from a fixed font into a fixed grid. This module finds that
//! grid and compares every cell with the 256 glyphs of the standard PC font
//! (code page 437) in its 8×16 and 8×14 sizes, and their 9-pixel-wide VGA
//! variants. It is a glyph matcher, not character recognition: a cell is
//! either one of the known glyphs within a small tolerance (console codecs
//! are lossy) or it is reported as [`Cell::Unmatched`]. It never guesses.
//!
//! Limits, by construction: a different font (a vendor's own setup font, a
//! large framebuffer console font) or a grid that does not start at the top
//! left corner is not read; such a picture is "not a text-mode screen".
//! Glyphs that differ in a single pixel in this font (`I`/`l`, `-`/`─`)
//! cannot be told apart once the codec has damaged exactly that pixel.
//!
//! The glyph tables (`textscreen/vga8x16.bin`, `vga8x14.bin`: 256 glyphs,
//! one byte per pixel row, most significant bit left) are the public-domain
//! VGA BIOS fonts `vgafont16` and `vgafont14` as shipped in SeaBIOS
//! (`vgasrc/vgafonts.c`: "The individual fonts are public domain").
//! The Linux console draws a dozen characters differently; `console8x16.bin`
//! is the 8×16 table with those glyphs as our own console captures show
//! them (`tools/observe-console-font.py`). A character that never occurred
//! in a capture keeps the BIOS glyph there, so on a Linux console it may be
//! reported unmatched; it is never read as another character.

/// Shown in place of a cell that matched no glyph.
pub const UNMATCHED_MARK: char = '\u{FFFD}';

const FONT_16: &[u8; 256 * 16] = include_bytes!("textscreen/vga8x16.bin");
const FONT_CONSOLE_16: &[u8; 256 * 16] = include_bytes!("textscreen/console8x16.bin");
const FONT_14: &[u8; 256 * 14] = include_bytes!("textscreen/vga8x14.bin");
/// The character of each glyph, in glyph order.
const CP437: &str = include_str!("textscreen/cp437.txt");

/// Colours closer than this (squared distance in RGB) are one colour.
const SAME_COLOUR: u32 = 48 * 48;
/// A cell may differ from its glyph in at most one pixel in this many.
const TOLERANCE_DIVISOR: u32 = 16;
/// Glyphs of different characters this few pixels apart are twins.
const TWIN_PIXELS: u32 = 3;
/// A cell that is no glyph and whose two colours are this many times closer
/// (squared distance: 8 is a third of the contrast) than those of its
/// strongest neighbour is codec smear.
const FAINT_DIVISOR: u64 = 8;
/// Below this share of matched cells among the non-blank ones a picture is
/// not a text-mode screen.
const TEXT_SHARE_PERCENT: usize = 80;
/// Fewer non-blank cells than this say nothing about the mode.
const MIN_CELLS: usize = 4;

/// One character cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cell {
    Char(char),
    /// Something is drawn here that is none of the known glyphs.
    Unmatched,
}

/// The text of a text-mode screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextScreen {
    pub columns: usize,
    pub rows: usize,
    /// Width and height of one cell in pixels.
    pub cell: (usize, usize),
    cells: Vec<Cell>,
}

impl TextScreen {
    pub fn cell_at(&self, column: usize, row: usize) -> Cell {
        self.cells[row * self.columns + column]
    }

    /// How many cells matched no glyph.
    pub fn unmatched(&self) -> usize {
        self.cells.iter().filter(|c| **c == Cell::Unmatched).count()
    }

    /// The lines of the screen, blanks at the end of each line and empty
    /// lines at the bottom removed, unmatched cells as [`UNMATCHED_MARK`].
    pub fn lines(&self) -> Vec<String> {
        let mut lines: Vec<String> = self
            .cells
            .chunks(self.columns)
            .map(|row| {
                let line: String = row
                    .iter()
                    .map(|cell| match cell {
                        Cell::Char(c) => *c,
                        Cell::Unmatched => UNMATCHED_MARK,
                    })
                    .collect();
                line.trim_end_matches(' ').to_owned()
            })
            .collect();
        while lines.last().is_some_and(String::is_empty) {
            lines.pop();
        }
        lines
    }

    pub fn text(&self) -> String {
        let mut text = self.lines().join("\n");
        if !text.is_empty() {
            text.push('\n');
        }
        text
    }
}

struct Font {
    height: usize,
    /// 256 glyphs of `height` rows, bit 15 the leftmost pixel.
    rows: Vec<u16>,
    width: usize,
}

impl Font {
    fn new(data: &[u8], height: usize, width: usize) -> Self {
        let mut rows = Vec::with_capacity(data.len());
        for (index, byte) in data.iter().enumerate() {
            let glyph = index / height;
            let mut row = u16::from(*byte) << 8;
            // The VGA repeats the eighth column in the ninth for the line
            // graphics characters and leaves it empty for all others.
            if width == 9 && (0xC0..=0xDF).contains(&glyph) && byte & 1 == 1 {
                row |= 0x80;
            }
            rows.push(row);
        }
        Self {
            height,
            rows,
            width,
        }
    }

    fn glyph(&self, index: usize) -> &[u16] {
        &self.rows[index * self.height..(index + 1) * self.height]
    }
}

fn distance(a: &[u16], b: &[u16], invert: u16) -> u32 {
    a.iter()
        .zip(b)
        .map(|(x, y)| ((x ^ invert) ^ y).count_ones())
        .sum()
}

fn rgb(rgba: &[u8], width: usize, x: usize, y: usize) -> [i32; 3] {
    let at = (y * width + x) * 4;
    [
        i32::from(rgba[at]),
        i32::from(rgba[at + 1]),
        i32::from(rgba[at + 2]),
    ]
}

fn apart(a: [i32; 3], b: [i32; 3]) -> u32 {
    a.iter()
        .zip(b)
        .map(|(x, y)| (x - y).unsigned_abs().pow(2))
        .sum()
}

/// A two-colour pattern found in one cell.
struct Drawn {
    /// The lighter colour as set bits.
    bits: Vec<u16>,
    /// The pixels whose colour is clearly one of the two (within a third of
    /// the way to the other); a codec leaves others in between.
    clear: Vec<u16>,
    /// How far apart the two colours are (squared).
    contrast: u32,
}

/// What is drawn in one cell: nothing, or a two-colour pattern with the
/// darker colour as background.
fn pattern(rgba: &[u8], width: usize, x0: usize, y0: usize, font: &Font) -> Option<Drawn> {
    let pixels = (0..font.height)
        .flat_map(|y| (0..font.width).map(move |x| (x, y)))
        .map(|(x, y)| rgb(rgba, width, x0 + x, y0 + y));
    let sum = |p: [i32; 3]| p[0] + p[1] + p[2];
    let mut dark = [255; 3];
    let mut light = [0; 3];
    for p in pixels.clone() {
        if sum(p) < sum(dark) {
            dark = p;
        }
        if sum(p) > sum(light) {
            light = p;
        }
    }
    if apart(dark, light) < SAME_COLOUR {
        return None;
    }
    // One refinement: the means of the two groups stand for their colours,
    // so that a single ringing pixel does not decide the threshold.
    let mut means = [[0i32; 3]; 2];
    let mut counts = [0i32; 2];
    for p in pixels.clone() {
        let group = usize::from(apart(p, light) < apart(p, dark));
        for (m, v) in means[group].iter_mut().zip(p) {
            *m += v;
        }
        counts[group] += 1;
    }
    for (mean, count) in means.iter_mut().zip(counts) {
        for m in mean.iter_mut() {
            *m /= count.max(1);
        }
    }
    let [dark, light] = means;
    let contrast = apart(dark, light);
    let mut bits = vec![0u16; font.height];
    let mut clear = vec![0u16; font.height];
    for (index, p) in pixels.enumerate() {
        let (to_light, to_dark) = (apart(p, light), apart(p, dark));
        let bit = 0x8000 >> (index % font.width);
        if to_light < to_dark {
            bits[index / font.width] |= bit;
        }
        if to_light.min(to_dark) * 9 <= contrast {
            clear[index / font.width] |= bit;
        }
    }
    Some(Drawn {
        bits,
        clear,
        contrast,
    })
}

fn match_cell(cell: &Drawn, font: &Font, chars: &[char]) -> Cell {
    let drawn = &cell.bits[..];
    let tolerance = (font.width * font.height) as u32 / TOLERANCE_DIVISOR;
    let mask = !(0xFFFFu16 >> font.width);
    // (distance, character) of the best glyph, and the best distance of any
    // glyph that is a different character.
    let mut best: Option<(u32, char)> = None;
    let mut best_glyph = 0;
    let mut other = u32::MAX;
    for (index, c) in chars.iter().enumerate() {
        let glyph = font.glyph(index);
        // Dark on light (inverse video) is the same glyph with the colours
        // swapped; the dark background wins a tie.
        let d = distance(drawn, glyph, 0).min(distance(drawn, glyph, mask));
        match best {
            Some((b, bc)) if d < b => {
                if bc != *c {
                    other = b;
                }
                best = Some((d, *c));
                best_glyph = index;
            }
            Some((_, bc)) if bc != *c => other = other.min(d),
            Some(_) => {}
            None => best = Some((d, *c)),
        }
    }
    match best {
        // Exactly one character at the smallest distance, and the next one
        // clearly further away unless the match is exact.
        Some((d, c)) if d <= tolerance && other > d && (d == 0 || other >= 2 * d + 2) => {
            // Some glyphs differ from another character in one to three
            // pixels (`I`/`l`, `-`/`─`). Those pixels decide, so they must
            // be clearly one colour, or a codec could turn one into the
            // other unseen.
            let glyph = font.glyph(best_glyph);
            let decided = chars.iter().enumerate().all(|(index, k)| {
                let twin = font.glyph(index);
                *k == c
                    || distance(glyph, twin, 0) > TWIN_PIXELS
                    || glyph
                        .iter()
                        .zip(twin)
                        .zip(&cell.clear)
                        .all(|((g, t), clear)| (g ^ t) & !clear == 0)
            });
            if decided {
                Cell::Char(c)
            } else {
                Cell::Unmatched
            }
        }
        _ => Cell::Unmatched,
    }
}

fn read_with(rgba: &[u8], width: usize, height: usize, font: &Font) -> Option<(TextScreen, usize)> {
    if !width.is_multiple_of(font.width) || !height.is_multiple_of(font.height) {
        return None;
    }
    let chars: Vec<char> = CP437.chars().collect();
    let (columns, rows) = (width / font.width, height / font.height);
    let patterns: Vec<Option<Drawn>> = (0..rows * columns)
        .map(|i| {
            let (row, column) = (i / columns, i % columns);
            pattern(rgba, width, column * font.width, row * font.height, font)
        })
        .collect();
    let mut cells = Vec::with_capacity(columns * rows);
    let (mut drawn, mut matched) = (0, 0);
    for (i, pattern) in patterns.iter().enumerate() {
        let Some(drawn_cell) = pattern else {
            cells.push(Cell::Char(' '));
            continue;
        };
        let cell = match_cell(drawn_cell, font, &chars);
        if cell == Cell::Unmatched {
            // A lossy codec smears a little of a character into the empty
            // cells around it. Such a cell is no glyph and far fainter than
            // a neighbour: it is empty, not something unreadable.
            let (row, column) = (i / columns, i % columns);
            let strongest = (row.saturating_sub(1)..(row + 2).min(rows))
                .flat_map(|r| {
                    (column.saturating_sub(1)..(column + 2).min(columns)).map(move |c| (r, c))
                })
                .filter_map(|(r, c)| patterns[r * columns + c].as_ref().map(|p| p.contrast))
                .max()
                .unwrap_or(0);
            if u64::from(drawn_cell.contrast) * FAINT_DIVISOR < u64::from(strongest) {
                cells.push(Cell::Char(' '));
                continue;
            }
        }
        drawn += 1;
        matched += usize::from(cell != Cell::Unmatched);
        cells.push(cell);
    }
    if drawn < MIN_CELLS || matched * 100 < drawn * TEXT_SHARE_PERCENT {
        return None;
    }
    Some((
        TextScreen {
            columns,
            rows,
            cell: (font.width, font.height),
            cells,
        },
        matched,
    ))
}

/// Reads a picture (`width` × `height`, four bytes per pixel, red first) as
/// a text-mode screen. `None`: no text-mode screen was detected.
pub fn read(width: u32, height: u32, rgba: &[u8]) -> Option<TextScreen> {
    let (width, height) = (width as usize, height as usize);
    if width == 0 || height == 0 || rgba.len() != width * height * 4 {
        return None;
    }
    let fonts = [
        Font::new(FONT_16, 16, 8),
        Font::new(FONT_CONSOLE_16, 16, 8),
        Font::new(FONT_16, 16, 9),
        Font::new(FONT_14, 14, 8),
        Font::new(FONT_14, 14, 9),
    ];
    fonts
        .iter()
        .filter_map(|font| read_with(rgba, width, height, font))
        // The grid that explains the most cells; the earlier one on a tie.
        .rev()
        .max_by_key(|(_, matched)| *matched)
        .map(|(screen, _)| screen)
}

/// Draws text the way a VGA does, for tests: `cell` is 8 or 9 wide and 16 or
/// 14 high. Characters outside code page 437 are drawn as `?`.
#[doc(hidden)]
pub fn render(
    lines: &[&str],
    columns: usize,
    rows: usize,
    cell: (usize, usize),
    ink: [u8; 3],
    paper: [u8; 3],
) -> (u32, u32, Vec<u8>) {
    let font = match cell.1 {
        16 => Font::new(FONT_16, 16, cell.0),
        _ => Font::new(FONT_14, 14, cell.0),
    };
    let chars: Vec<char> = CP437.chars().collect();
    let (width, height) = (columns * cell.0, rows * cell.1);
    let mut rgba = vec![0u8; width * height * 4];
    for px in rgba.as_chunks_mut::<4>().0 {
        *px = [paper[0], paper[1], paper[2], 255];
    }
    for (row, line) in lines.iter().enumerate().take(rows) {
        for (column, c) in line.chars().enumerate().take(columns) {
            // Glyphs 0 and 255 are blank like the space; skip the control
            // range's own blank so a space is found at 0x20.
            let index = if c == ' ' {
                0x20
            } else {
                chars
                    .iter()
                    .position(|k| *k == c)
                    .unwrap_or(usize::from(b'?'))
            };
            for (y, bits) in font.glyph(index).iter().enumerate() {
                for x in 0..cell.0 {
                    if bits & (0x8000 >> x) != 0 {
                        let at = ((row * cell.1 + y) * width + column * cell.0 + x) * 4;
                        rgba[at..at + 3].copy_from_slice(&ink);
                    }
                }
            }
        }
    }
    (width as u32, height as u32, rgba)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GREY: [u8; 3] = [170, 170, 170];
    const BLACK: [u8; 3] = [0, 0, 0];

    #[test]
    fn the_tables_hold_256_glyphs_and_their_characters() {
        assert_eq!(CP437.chars().count(), 256);
        let chars: Vec<char> = CP437.chars().collect();
        assert_eq!(chars[0x41], 'A');
        assert_eq!(chars[0xC4], '─');
        assert_eq!(chars[0xDB], '█');
        // 'A' in the 8×16 font: the well-known rows.
        assert_eq!(
            &FONT_16[0x41 * 16..0x42 * 16],
            &[
                0, 0, 0x10, 0x38, 0x6C, 0xC6, 0xC6, 0xFE, 0xC6, 0xC6, 0xC6, 0xC6, 0, 0, 0, 0
            ]
        );
    }

    #[test]
    fn every_grid_reads_back_what_was_drawn() {
        let lines = [
            "Aptio Setup Utility - Copyright (C) 2026",
            "┌──────────┬─────┐  ╔═════╗",
            "│ Boot  [Enabled]│  ║ é ü ║  0123456789",
            "└──────────┴─────┘  ╚═════╝  !\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~",
            "",
            "the quick brown fox JUMPS OVER THE LAZY DOG",
        ];
        for (columns, rows, cell) in [
            (80, 25, (8, 16)),
            (80, 25, (9, 16)),
            (80, 25, (8, 14)),
            (80, 30, (8, 16)),
            (128, 48, (8, 16)),
        ] {
            for (ink, paper) in [(GREY, BLACK), ([255, 255, 255], [0, 0, 170]), (BLACK, GREY)] {
                let (w, h, rgba) = render(&lines, columns, rows, cell, ink, paper);
                let screen = read(w, h, &rgba).unwrap_or_else(|| panic!("{cell:?} not read"));
                assert_eq!((screen.columns, screen.rows), (columns, rows), "{cell:?}");
                assert_eq!(screen.cell, cell);
                assert_eq!(screen.unmatched(), 0, "{cell:?} {ink:?}");
                assert_eq!(screen.lines(), lines, "{cell:?} {ink:?} on {paper:?}");
            }
        }
    }

    #[test]
    fn a_cell_that_is_no_glyph_is_marked_and_not_guessed() {
        let lines = ["Password: hunter2", "second line"];
        let (w, h, mut rgba) = render(&lines, 80, 25, (8, 16), GREY, BLACK);
        // A diagonal cross over the cell of the `h` (column 10, row 0).
        for i in 0..16usize {
            for x in [i / 2, 7 - i / 2] {
                let at = (i * w as usize + 80 + x) * 4;
                rgba[at..at + 3].copy_from_slice(&GREY);
            }
        }
        let screen = read(w, h, &rgba).unwrap();
        assert_eq!(screen.cell_at(10, 0), Cell::Unmatched);
        assert_eq!(screen.unmatched(), 1);
        assert_eq!(screen.lines()[0], "Password: \u{FFFD}unter2");
        assert_eq!(screen.lines()[1], "second line");
    }

    #[test]
    fn pictures_that_are_not_text_are_refused() {
        // Wrong size for any grid.
        assert_eq!(read(641, 480, &vec![0; 641 * 480 * 4]), None);
        // Wrong buffer length.
        assert_eq!(read(640, 480, &[0; 16]), None);
        // An empty screen says nothing.
        assert_eq!(read(640, 480, &vec![0; 640 * 480 * 4]), None);
        // A gradient with diagonal stripes: two colours per cell at most
        // places, but no glyphs.
        let mut rgba = vec![255u8; 640 * 480 * 4];
        for y in 0..480usize {
            for x in 0..640usize {
                let at = (y * 640 + x) * 4;
                let v = if (x + 2 * y) % 11 < 4 {
                    220
                } else {
                    (x / 4) as u8
                };
                rgba[at..at + 3].copy_from_slice(&[v, v / 2, 255 - v]);
            }
        }
        assert_eq!(read(640, 480, &rgba), None);
    }
}
