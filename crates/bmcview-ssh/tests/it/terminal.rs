//! The terminal model: byte streams in, the expected screen out. The
//! streams are hand-written in the style of firmware setup screens and a
//! Linux console; none was captured from a real machine.

use bmcview_ssh::terminal::{Color, Match, Terminal};

/// A firmware-style screen: clear, absolute cursor moves, colours, a box
/// from the line-drawing-free ASCII set, text overwritten in place.
const SETUP_SCREEN: &[u8] = b"\x1b[2J\x1b[H\x1b[1;37;44m  Setup Utility  \x1b[0m\
\x1b[3;1H+----------+\x1b[4;1H|          |\x1b[5;1H+----------+\
\x1b[4;3HBoot: \x1b[1;33mPXE\x1b[0m\
\x1b[7;1HPress F2 xxxx\x1b[7;10H\x1b[Kto continue\
\x1b[2;1Hgarbage\x1b[2K\
\x1b[9;5H";

fn blank_padded(rows: &[&str], total: usize) -> Vec<String> {
    let mut v: Vec<String> = rows.iter().map(|r| (*r).to_owned()).collect();
    v.resize(total, String::new());
    v
}

#[test]
fn setup_screen_matches_the_expected_cells() {
    let mut t = Terminal::new(10, 40, 100);
    t.feed(SETUP_SCREEN);
    assert_eq!(
        t.rows(),
        blank_padded(
            &[
                "  Setup Utility  ",
                "",
                "+----------+",
                "| Boot: PXE|",
                "+----------+",
                "",
                "Press F2 to continue",
            ],
            10
        )
    );
    assert_eq!(t.cursor(), (8, 4));
    // Attributes survive: the title is bold white on blue, "PXE" bold yellow.
    let title = t.cell(0, 2).unwrap();
    assert_eq!(title.contents(), "S");
    assert!(title.bold());
    assert_eq!(title.fgcolor(), Color::Idx(7));
    assert_eq!(title.bgcolor(), Color::Idx(4));
    let pxe = t.cell(3, 8).unwrap();
    assert_eq!(pxe.contents(), "P");
    assert_eq!(pxe.fgcolor(), Color::Idx(3));
    let plain = t.cell(3, 2).unwrap();
    assert_eq!(plain.contents(), "B");
    assert!(!plain.bold());
    assert_eq!(plain.fgcolor(), Color::Default);
    assert_eq!(t.history_len(), 0);
}

#[test]
fn screen_does_not_depend_on_how_the_stream_was_cut_into_packets() {
    let mut whole = Terminal::new(10, 40, 100);
    whole.feed(SETUP_SCREEN);
    for chunk in [1usize, 2, 3, 7] {
        let mut cut = Terminal::new(10, 40, 100);
        for piece in SETUP_SCREEN.chunks(chunk) {
            cut.feed(piece);
        }
        assert_eq!(cut.rows(), whole.rows(), "chunks of {chunk}");
        assert_eq!(cut.cursor(), whole.cursor());
        for row in 0..10 {
            for col in 0..40 {
                assert_eq!(cut.cell(row, col), whole.cell(row, col));
            }
        }
    }
}

fn boot_log(t: &mut Terminal, lines: usize) {
    for n in 1..=lines {
        t.feed(format!("[{n:4}] unit-{n}.service started\r\n").as_bytes());
    }
    t.feed(b"host login: ");
}

#[test]
fn lines_that_scroll_off_are_kept_up_to_the_limit() {
    let mut t = Terminal::new(5, 40, 20);
    boot_log(&mut t, 30);
    // Live screen: the last four lines and the prompt.
    assert_eq!(
        t.rows(),
        vec![
            "[  27] unit-27.service started",
            "[  28] unit-28.service started",
            "[  29] unit-29.service started",
            "[  30] unit-30.service started",
            "host login: ",
        ]
    );
    assert_eq!(t.cursor(), (4, 12));
    // 31 lines were written, 5 are on screen, 26 scrolled off, 20 are kept.
    assert_eq!(t.history_len(), 20);
    let all = t.all_lines();
    assert_eq!(all.len(), 25);
    assert_eq!(all[0], "[   7] unit-7.service started");
    assert_eq!(all[23], "[  30] unit-30.service started");
    assert_eq!(all[24], "host login: ");
    // Reading the history did not move the view.
    assert_eq!(t.scroll_offset(), 0);

    // Scrolled back three lines: the view shows history, input keeps
    // arriving underneath without tearing the model.
    t.set_scroll_offset(3);
    assert_eq!(t.rows()[0], "[  24] unit-24.service started");
    assert_eq!(t.rows()[4], "[  28] unit-28.service started");
    t.set_scroll_offset(1000);
    assert_eq!(t.scroll_offset(), 20);
    assert_eq!(t.rows()[0], "[   7] unit-7.service started");
    t.set_scroll_offset(0);
    assert_eq!(t.rows()[4], "host login: ");
}

#[test]
fn history_of_a_page_that_is_not_a_multiple_of_the_screen() {
    // 7 history lines on a 5-row screen: the paging must neither skip nor
    // repeat a line.
    let mut t = Terminal::new(5, 20, 100);
    for n in 0..11 {
        t.feed(format!("l{n}\r\n").as_bytes());
    }
    assert_eq!(t.history_len(), 7);
    let expected: Vec<String> = (0..11)
        .map(|n| format!("l{n}"))
        .chain([String::new()])
        .collect();
    assert_eq!(t.all_lines(), expected);
}

#[test]
fn search_finds_matches_in_history_and_on_screen() {
    let mut t = Terminal::new(5, 40, 20);
    boot_log(&mut t, 30);
    // "unit-2" is in unit-2 (gone), 20..29 (kept).
    let found = t.search("unit-2", true);
    assert_eq!(found.len(), 10);
    assert_eq!(
        found[0],
        Match {
            line: 13,
            col: 7,
            len: 6
        }
    );
    assert_eq!(t.all_lines()[13], "[  20] unit-20.service started");
    assert_eq!(found[9].line, 22);
    // Nothing that was dropped from the history is found.
    assert!(t.search("unit-6.service", true).is_empty());
    // Case, and more than one match in a line.
    assert!(t.search("HOST LOGIN", true).is_empty());
    assert_eq!(
        t.search("HOST LOGIN", false),
        vec![Match {
            line: 24,
            col: 0,
            len: 10
        }]
    );
    assert_eq!(
        t.search("t", true).iter().filter(|m| m.line == 23).count(),
        3
    );
    assert!(t.search("", true).is_empty());

    // Jumping to a match brings its line into view.
    t.scroll_to_line(found[0].line);
    assert_eq!(t.rows()[0], "[  20] unit-20.service started");
}

#[test]
fn full_screen_program_does_not_spill_into_the_history() {
    let mut t = Terminal::new(5, 20, 50);
    t.feed(b"one\r\ntwo\r\n");
    // An editor: alternate screen, draws, leaves.
    t.feed(b"\x1b[?1049h\x1b[2J\x1b[Hedit me\x1b[5;1H-- INSERT --");
    assert_eq!(t.rows()[0], "edit me");
    assert_eq!(t.rows()[4], "-- INSERT --");
    t.feed(b"\x1b[?1049l");
    assert_eq!(t.rows(), blank_padded(&["one", "two"], 5));
    assert!(t.search("INSERT", true).is_empty());
}

#[test]
fn resize_keeps_the_text_and_changes_the_grid() {
    let mut t = Terminal::new(5, 20, 50);
    t.feed(b"abc\r\ndef");
    t.resize(8, 30);
    assert_eq!(t.size(), (8, 30));
    assert_eq!(t.rows(), blank_padded(&["abc", "def"], 8));
    // The new width is real: a 25-character line no longer wraps.
    t.feed(b"\r\n1234567890123456789012345");
    assert_eq!(t.rows()[2], "1234567890123456789012345");
    // A size of zero is not a size.
    t.resize(0, 0);
    assert_eq!(t.size(), (1, 1));
}
