//! The terminal screen model of the serial console: bytes in, a grid of
//! cells with scrollback out. The view only draws what this holds.

use std::num::NonZeroU16;

pub use vt100::{Cell, Color};

/// A place in the history: `line` counts from the oldest line kept (0),
/// `col` in cells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Match {
    pub line: usize,
    pub col: usize,
    /// Length of the match in characters.
    pub len: usize,
}

pub struct Terminal {
    parser: vt100::Parser,
}

fn size(rows: u16, cols: u16) -> (NonZeroU16, NonZeroU16) {
    (
        NonZeroU16::new(rows).unwrap_or(NonZeroU16::MIN),
        NonZeroU16::new(cols).unwrap_or(NonZeroU16::MIN),
    )
}

impl Terminal {
    /// `scrollback` = how many lines that scrolled off the top are kept.
    pub fn new(rows: u16, cols: u16, scrollback: usize) -> Self {
        let (rows, cols) = size(rows, cols);
        Self {
            parser: vt100::Parser::new(rows, cols, scrollback),
        }
    }

    /// Bytes from the BMC.
    pub fn feed(&mut self, bytes: &[u8]) {
        self.parser.process(bytes);
    }

    pub fn resize(&mut self, rows: u16, cols: u16) {
        let (rows, cols) = size(rows, cols);
        self.parser.screen_mut().set_size(rows, cols);
    }

    /// (rows, columns).
    pub fn size(&self) -> (u16, u16) {
        let (rows, cols) = self.parser.screen().size();
        (rows.get(), cols.get())
    }

    /// The rows now shown (the live screen, or history when scrolled back),
    /// as text. Cells nothing was written to are left off the end; blanks
    /// that were written are kept.
    pub fn rows(&self) -> Vec<String> {
        let (_, cols) = self.size();
        self.parser.screen().rows(0, cols).collect()
    }

    /// One cell of the rows now shown.
    pub fn cell(&self, row: u16, col: u16) -> Option<&Cell> {
        self.parser.screen().cell(row, col)
    }

    /// (row, column) of the cursor on the live screen.
    pub fn cursor(&self) -> (u16, u16) {
        self.parser.screen().cursor_position()
    }

    pub fn cursor_hidden(&self) -> bool {
        self.parser.screen().hide_cursor()
    }

    /// Lines kept above the live screen.
    pub fn history_len(&mut self) -> usize {
        let screen = self.parser.screen_mut();
        let at = screen.scrollback();
        screen.set_scrollback(usize::MAX);
        let len = screen.scrollback();
        screen.set_scrollback(at);
        len
    }

    /// How many lines the view is scrolled back (0 = live).
    pub fn scroll_offset(&self) -> usize {
        self.parser.screen().scrollback()
    }

    /// Scrolls the view; clamped to the history there is.
    pub fn set_scroll_offset(&mut self, lines: usize) {
        self.parser.screen_mut().set_scrollback(lines);
    }

    /// Every line kept, oldest first: the history, then the live screen.
    pub fn all_lines(&mut self) -> Vec<String> {
        let (rows, cols) = self.size();
        let rows = usize::from(rows);
        let at = self.scroll_offset();
        let history = self.history_len();
        let mut lines = Vec::with_capacity(history + rows);
        // Walk down from the top in whole pages; the last page may overlap
        // the one before it.
        let mut top = 0usize; // index of the first line of the page
        loop {
            let offset = history - top.min(history);
            let screen = self.parser.screen_mut();
            screen.set_scrollback(offset);
            let page: Vec<String> = screen.rows(0, cols).collect();
            let first = history - offset;
            for (i, line) in page.into_iter().enumerate() {
                if first + i == lines.len() {
                    lines.push(line);
                }
            }
            if offset == 0 {
                break;
            }
            top += rows;
        }
        self.parser.screen_mut().set_scrollback(at);
        lines
    }

    /// Every place `needle` occurs in the history and the live screen,
    /// oldest first. A match does not span lines.
    pub fn search(&mut self, needle: &str, case_sensitive: bool) -> Vec<Match> {
        if needle.is_empty() {
            return Vec::new();
        }
        let fold = |s: &str| -> Vec<char> {
            if case_sensitive {
                s.chars().collect()
            } else {
                s.chars()
                    .map(|c| c.to_lowercase().next().unwrap_or(c))
                    .collect()
            }
        };
        let needle = fold(needle);
        let mut found = Vec::new();
        for (line, text) in self.all_lines().iter().enumerate() {
            let hay = fold(text);
            if hay.len() < needle.len() {
                continue;
            }
            for col in 0..=hay.len() - needle.len() {
                if hay[col..col + needle.len()] == needle[..] {
                    found.push(Match {
                        line,
                        col,
                        len: needle.len(),
                    });
                }
            }
        }
        found
    }

    /// Scrolls so that history line `line` (as in [`Match::line`]) is shown.
    pub fn scroll_to_line(&mut self, line: usize) {
        let history = self.history_len();
        self.set_scroll_offset(history.saturating_sub(line));
    }
}
