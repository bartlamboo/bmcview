//! Key macros and typing: turning a macro or a planned text into timed key
//! events, and sending them at their pace.
//!
//! A user macro is written as lines of text in the config:
//!
//! ```text
//! ctrl+alt+f2            keys down in this order, up in the reverse one
//! wait 500               nothing for 500 ms
//! f2 every 500 for 20000 tap F2 every 500 ms for 20 s
//! ```
//!
//! Key names are positions on a US keyboard (`a`, `1`, `f2`, `del`, …). A
//! macro cannot hold text or a secret: there is no step that takes one.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use bmcview_driver_api::{Input, Macro, MacroStep};
use bmcview_kit::keys::usage;
use bmcview_kit::layouts::Press;
use tokio::sync::mpsc::Sender;

/// Limits that keep a slip in the config from holding a keyboard for hours.
pub const MAX_STEPS: usize = 64;
pub const MAX_KEYS: usize = 6;
pub const MIN_EVERY: Duration = Duration::from_millis(20);
pub const MAX_TOTAL: Duration = Duration::from_secs(600);
/// A stop is noticed at least this often while a macro or a text waits.
const STOP_CHECK: Duration = Duration::from_millis(20);

const NAMED: [(&str, u8); 37] = [
    ("enter", usage::ENTER),
    ("esc", usage::ESCAPE),
    ("backspace", usage::BACKSPACE),
    ("tab", usage::TAB),
    ("space", usage::SPACE),
    ("minus", 0x2D),
    ("equals", 0x2E),
    ("capslock", usage::CAPS_LOCK),
    ("prtsc", usage::PRINT_SCREEN),
    ("scrolllock", usage::SCROLL_LOCK),
    ("pause", usage::PAUSE),
    ("ins", usage::INSERT),
    ("home", usage::HOME),
    ("pgup", usage::PAGE_UP),
    ("del", usage::DELETE),
    ("end", usage::END),
    ("pgdn", usage::PAGE_DOWN),
    ("right", usage::RIGHT),
    ("left", usage::LEFT),
    ("down", usage::DOWN),
    ("up", usage::UP),
    ("numlock", usage::NUM_LOCK),
    ("menu", usage::MENU),
    ("ctrl", usage::LEFT_CTRL),
    ("shift", usage::LEFT_SHIFT),
    ("alt", usage::LEFT_ALT),
    ("win", usage::LEFT_GUI),
    ("rctrl", usage::RIGHT_CTRL),
    ("rshift", usage::RIGHT_SHIFT),
    ("altgr", usage::RIGHT_ALT),
    ("rwin", usage::RIGHT_GUI),
    ("comma", 0x36),
    ("period", 0x37),
    ("slash", 0x38),
    ("backslash", 0x31),
    ("semicolon", 0x33),
    ("quote", 0x34),
];

/// The position a key name stands for.
pub fn key_usage(name: &str) -> Option<u8> {
    let name = name.trim().to_ascii_lowercase();
    if let Some((_, u)) = NAMED.iter().find(|(n, _)| *n == name) {
        return Some(*u);
    }
    let bytes = name.as_bytes();
    match bytes {
        [c @ b'a'..=b'z'] => Some(usage::A + (c - b'a')),
        [c @ b'1'..=b'9'] => Some(0x1E + (c - b'1')),
        [b'0'] => Some(0x27),
        [b'f', digits @ ..] => match std::str::from_utf8(digits).ok()?.parse::<u8>().ok()? {
            n @ 1..=12 => Some(usage::F1 + n - 1),
            _ => None,
        },
        _ => None,
    }
}

/// The name of a position, for showing a macro.
pub fn key_name(code: u8) -> String {
    if let Some((n, _)) = NAMED.iter().find(|(_, u)| *u == code) {
        return (*n).to_owned();
    }
    match code {
        c if (usage::A..usage::A + 26).contains(&c) => ((b'a' + c - usage::A) as char).to_string(),
        c if (0x1E..0x27).contains(&c) => ((b'1' + c - 0x1E) as char).to_string(),
        0x27 => "0".to_owned(),
        c if (usage::F1..=usage::F12).contains(&c) => format!("f{}", c - usage::F1 + 1),
        c => format!("0x{c:02x}"),
    }
}

fn keys(text: &str) -> Result<Vec<u8>, String> {
    let keys: Vec<u8> = text
        .split('+')
        .map(|name| key_usage(name).ok_or_else(|| format!("unknown key {:?}", name.trim())))
        .collect::<Result<_, _>>()?;
    if keys.is_empty() || keys.len() > MAX_KEYS {
        return Err(format!("1 to {MAX_KEYS} keys at once, not {}", keys.len()));
    }
    Ok(keys)
}

fn millis(text: &str) -> Result<Duration, String> {
    text.trim()
        .parse::<u64>()
        .map(Duration::from_millis)
        .map_err(|_| format!("{:?} is not a number of milliseconds", text.trim()))
}

/// Reads one line of a macro.
pub fn parse_step(line: &str) -> Result<MacroStep, String> {
    let line = line.trim();
    if let Some(rest) = line.strip_prefix("wait ") {
        return Ok(MacroStep::Wait(millis(rest)?));
    }
    if let Some((combo, rest)) = line.split_once(" every ") {
        let (every, total) = rest
            .split_once(" for ")
            .ok_or_else(|| "\"every\" needs \"for\"".to_owned())?;
        return Ok(MacroStep::Repeat {
            keys: keys(combo)?,
            every: millis(every)?,
            total: millis(total)?,
        });
    }
    Ok(MacroStep::Keys(keys(line)?))
}

/// The line [`parse_step`] reads back as this step.
pub fn step_text(step: &MacroStep) -> String {
    let combo = |keys: &[u8]| {
        let names: Vec<String> = keys.iter().map(|k| key_name(*k)).collect();
        names.join("+")
    };
    match step {
        MacroStep::Keys(keys) => combo(keys),
        MacroStep::Wait(d) => format!("wait {}", d.as_millis()),
        MacroStep::Repeat { keys, every, total } => format!(
            "{} every {} for {}",
            combo(keys),
            every.as_millis(),
            total.as_millis()
        ),
    }
}

/// Reads a whole macro and checks it against the limits.
pub fn parse(name: &str, lines: &[String]) -> Result<Macro, String> {
    if name.trim().is_empty() {
        return Err("a macro needs a name".to_owned());
    }
    let mut steps = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        steps.push(parse_step(line).map_err(|e| format!("step {}: {e}", index + 1))?);
    }
    let m = Macro::new(name.trim(), steps);
    check(&m)?;
    Ok(m)
}

/// The limits every macro must keep, also one a driver supplies.
pub fn check(m: &Macro) -> Result<(), String> {
    if m.steps.is_empty() || m.steps.len() > MAX_STEPS {
        return Err(format!("1 to {MAX_STEPS} steps, not {}", m.steps.len()));
    }
    let mut total = Duration::ZERO;
    for (index, step) in m.steps.iter().enumerate() {
        let n = index + 1;
        match step {
            MacroStep::Keys(keys) => {
                if keys.is_empty() || keys.len() > MAX_KEYS {
                    return Err(format!("step {n}: 1 to {MAX_KEYS} keys at once"));
                }
            }
            MacroStep::Wait(d) => total += *d,
            MacroStep::Repeat {
                keys,
                every,
                total: t,
            } => {
                if keys.is_empty() || keys.len() > MAX_KEYS {
                    return Err(format!("step {n}: 1 to {MAX_KEYS} keys at once"));
                }
                if *every < MIN_EVERY {
                    return Err(format!(
                        "step {n}: not faster than every {} ms",
                        MIN_EVERY.as_millis()
                    ));
                }
                total += *t;
            }
        }
    }
    if total > MAX_TOTAL {
        return Err(format!("longer than {} s in all", MAX_TOTAL.as_secs()));
    }
    Ok(())
}

fn tap(at: Duration, keys: &[u8], out: &mut Vec<(Duration, Input)>) {
    for usage in keys {
        out.push((
            at,
            Input::Key {
                usage: *usage,
                down: true,
            },
        ));
    }
    for usage in keys.iter().rev() {
        out.push((
            at,
            Input::Key {
                usage: *usage,
                down: false,
            },
        ));
    }
}

/// Every key event of a macro with the time it is due, counted from the
/// start. Events with the same time are one step.
pub fn timeline(m: &Macro) -> Vec<(Duration, Input)> {
    let mut out = Vec::new();
    let mut at = Duration::ZERO;
    for step in &m.steps {
        match step {
            MacroStep::Keys(keys) => tap(at, keys, &mut out),
            MacroStep::Wait(d) => at += *d,
            MacroStep::Repeat { keys, every, total } => {
                let mut offset = Duration::ZERO;
                while offset < *total {
                    tap(at + offset, keys, &mut out);
                    offset += (*every).max(MIN_EVERY);
                }
                at += *total;
            }
        }
    }
    out
}

/// How a run of key events ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sent {
    /// Steps (macro) or characters (text) that went out whole.
    pub done: usize,
    /// Everything went out.
    pub complete: bool,
    /// The console still took input at the end.
    pub alive: bool,
}

/// Sleeps until `stop` is set or the time is over; true = stopped.
async fn wait(duration: Duration, stop: &AtomicBool) -> bool {
    let until = tokio::time::Instant::now() + duration;
    loop {
        if stop.load(Ordering::SeqCst) {
            return true;
        }
        let now = tokio::time::Instant::now();
        if now >= until {
            return false;
        }
        tokio::time::sleep((until - now).min(STOP_CHECK)).await;
    }
}

/// Sends a timeline at its times. A step is never cut in half: what goes
/// down in it comes up in it. After `stop` is set no further step starts.
pub async fn play(
    timeline: &[(Duration, Input)],
    tx: &Sender<Input>,
    stop: &AtomicBool,
    done: &AtomicUsize,
) -> Sent {
    let start = tokio::time::Instant::now();
    let mut steps = 0;
    let mut rest = timeline;
    while let Some((at, _)) = rest.first() {
        let passed = start.elapsed();
        if wait(at.saturating_sub(passed), stop).await {
            return Sent {
                done: steps,
                complete: false,
                alive: true,
            };
        }
        let count = rest.iter().take_while(|(t, _)| t == at).count();
        for (_, input) in &rest[..count] {
            if tx.send(input.clone()).await.is_err() {
                return Sent {
                    done: steps,
                    complete: false,
                    alive: false,
                };
            }
        }
        steps += 1;
        done.store(steps, Ordering::SeqCst);
        rest = &rest[count..];
    }
    Sent {
        done: steps,
        complete: true,
        alive: true,
    }
}

/// Types planned characters, pausing `pace` after every key press. A
/// character is never cut in half. Starts with a release of everything, so
/// that a key held on this machine does not change what is typed.
pub async fn type_out(
    characters: &[Vec<Press>],
    pace: Duration,
    tx: &Sender<Input>,
    stop: &AtomicBool,
    done: &AtomicUsize,
) -> Sent {
    let gone = |count| Sent {
        done: count,
        complete: false,
        alive: false,
    };
    if tx.send(Input::ReleaseAll).await.is_err() {
        return gone(0);
    }
    let mut count = 0;
    for presses in characters {
        if stop.load(Ordering::SeqCst) {
            return Sent {
                done: count,
                complete: false,
                alive: true,
            };
        }
        for press in presses {
            for input in press.inputs() {
                if tx.send(input).await.is_err() {
                    return gone(count);
                }
            }
            tokio::time::sleep(pace).await;
        }
        count += 1;
        done.store(count, Ordering::SeqCst);
    }
    Sent {
        done: count,
        complete: true,
        alive: true,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use bmcview_kit::layouts;

    use super::*;

    fn key(usage: u8, down: bool) -> Input {
        Input::Key { usage, down }
    }

    fn lines(text: &[&str]) -> Vec<String> {
        text.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn the_two_examples_of_the_plan_become_exactly_these_events() {
        let m = parse("to tty2", &lines(&["ctrl+alt+f2"])).unwrap();
        assert_eq!(
            timeline(&m),
            [
                (Duration::ZERO, key(0xE0, true)),
                (Duration::ZERO, key(0xE2, true)),
                (Duration::ZERO, key(0x3B, true)),
                (Duration::ZERO, key(0x3B, false)),
                (Duration::ZERO, key(0xE2, false)),
                (Duration::ZERO, key(0xE0, false)),
            ]
        );

        let m = parse(
            "setup",
            &lines(&["f2 every 500 for 20000", "wait 250", "enter"]),
        )
        .unwrap();
        let t = timeline(&m);
        // 40 taps of F2, half a second apart, then Enter at 20.25 s.
        assert_eq!(t.len(), 40 * 2 + 2);
        for n in 0..40u64 {
            let at = Duration::from_millis(n * 500);
            assert_eq!(t[n as usize * 2], (at, key(0x3B, true)));
            assert_eq!(t[n as usize * 2 + 1], (at, key(0x3B, false)));
        }
        let end = Duration::from_millis(20_250);
        assert_eq!(t[80..], [(end, key(0x28, true)), (end, key(0x28, false))]);
    }

    #[test]
    fn every_step_reads_back_from_its_own_text() {
        for line in [
            "ctrl+alt+del",
            "wait 1500",
            "f12 every 200 for 3000",
            "shift+a",
            "altgr+q",
            "0",
            "9",
            "z",
            "pgdn",
        ] {
            let step = parse_step(line).unwrap();
            assert_eq!(step_text(&step), line);
        }
        for code in 0x04..=0x65u8 {
            let name = key_name(code);
            if !name.starts_with("0x") {
                assert_eq!(key_usage(&name), Some(code), "{name}");
            }
        }
    }

    #[test]
    fn what_is_not_a_key_or_breaks_a_limit_is_refused() {
        for (bad, why) in [
            ("ctrl+hello", "unknown key"),
            ("f13", "unknown key"),
            ("", "unknown key"),
            ("wait soon", "not a number"),
            ("f2 every 500", "needs \"for\""),
            ("f2 every 5 for 100", "not faster"),
            ("a+b+c+d+e+f+g", "keys at once"),
            ("wait 700000", "longer than"),
        ] {
            let e = parse("m", &lines(&[bad])).unwrap_err();
            assert!(e.contains(why), "{bad:?}: {e}");
        }
        assert!(parse("", &lines(&["a"])).is_err());
        assert!(parse("m", &[]).is_err());
        assert!(parse("m", &vec!["a".to_owned(); MAX_STEPS + 1]).is_err());
    }

    /// Plays on the paused clock of the test runtime and notes when each
    /// event arrived.
    async fn played(m: &Macro, stop_at: Option<Duration>) -> (Vec<(Duration, Input)>, Sent) {
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let stop = Arc::new(AtomicBool::new(false));
        let done = AtomicUsize::new(0);
        let start = tokio::time::Instant::now();
        let reader = tokio::spawn(async move {
            let mut got = Vec::new();
            while let Some(input) = rx.recv().await {
                got.push((start.elapsed(), input));
            }
            got
        });
        if let Some(at) = stop_at {
            let stop = stop.clone();
            tokio::spawn(async move {
                tokio::time::sleep(at).await;
                stop.store(true, Ordering::SeqCst);
            });
        }
        let t = timeline(m);
        let sent = play(&t, &tx, &stop, &done).await;
        assert_eq!(done.load(Ordering::SeqCst), sent.done);
        drop(tx);
        (reader.await.unwrap(), sent)
    }

    #[tokio::test(start_paused = true)]
    async fn a_macro_is_sent_at_its_times() {
        let m = parse(
            "m",
            &lines(&["f2 every 500 for 2000", "wait 300", "ctrl+alt+f2"]),
        )
        .unwrap();
        let (got, sent) = played(&m, None).await;
        assert_eq!(
            sent,
            Sent {
                done: 5,
                complete: true,
                alive: true
            }
        );
        // The same events in the same order, none early and none more than
        // one stop check late.
        let want = timeline(&m);
        assert_eq!(got.len(), want.len());
        for ((got_at, got_input), (due, input)) in got.iter().zip(&want) {
            assert_eq!(got_input, input);
            assert!(got_at >= due, "{got_input:?} at {got_at:?}, due {due:?}");
            assert!(*got_at <= *due + STOP_CHECK, "{got_input:?} at {got_at:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_ends_a_macro_before_its_next_step() {
        let m = parse("m", &lines(&["f2 every 500 for 20000", "enter"])).unwrap();
        // Stopped between the third tap (1.0 s) and the fourth (1.5 s).
        let (got, sent) = played(&m, Some(Duration::from_millis(1200))).await;
        assert_eq!(
            sent,
            Sent {
                done: 3,
                complete: false,
                alive: true
            }
        );
        let inputs: Vec<Input> = got.iter().map(|(_, i)| i.clone()).collect();
        assert_eq!(
            inputs,
            [
                key(0x3B, true),
                key(0x3B, false),
                key(0x3B, true),
                key(0x3B, false),
                key(0x3B, true),
                key(0x3B, false),
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_console_that_is_gone_ends_the_macro() {
        let m = parse("m", &lines(&["a", "wait 100", "b"])).unwrap();
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        drop(rx);
        let sent = play(
            &timeline(&m),
            &tx,
            &AtomicBool::new(false),
            &AtomicUsize::new(0),
        )
        .await;
        assert_eq!(
            sent,
            Sent {
                done: 0,
                complete: false,
                alive: false
            }
        );
    }

    #[tokio::test(start_paused = true)]
    async fn text_is_typed_at_the_pace_and_stops_between_characters() {
        let layout = layouts::by_id("de").unwrap();
        let plan = layouts::plan("a@é", layout);
        assert!(plan.is_typable());
        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        let start = tokio::time::Instant::now();
        let sent = type_out(
            &plan.characters,
            Duration::from_millis(50),
            &tx,
            &AtomicBool::new(false),
            &AtomicUsize::new(0),
        )
        .await;
        assert_eq!(sent.done, 3);
        assert!(sent.complete);
        // a, AltGr+q, dead acute, e: four presses of 50 ms each.
        assert_eq!(start.elapsed(), Duration::from_millis(200));
        drop(tx);
        let mut got = Vec::new();
        while let Some(input) = rx.recv().await {
            got.push(input);
        }
        assert_eq!(
            got,
            [
                Input::ReleaseAll,
                key(0x04, true),
                key(0x04, false),
                key(0xE6, true),
                key(0x14, true),
                key(0x14, false),
                key(0xE6, false),
                key(0x2E, true),
                key(0x2E, false),
                key(0x08, true),
                key(0x08, false),
            ]
        );

        // Stopped before it began: the release and nothing else.
        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        let sent = type_out(
            &plan.characters,
            Duration::from_millis(50),
            &tx,
            &AtomicBool::new(true),
            &AtomicUsize::new(0),
        )
        .await;
        assert_eq!(sent.done, 0);
        assert!(!sent.complete);
        drop(tx);
        assert_eq!(rx.recv().await, Some(Input::ReleaseAll));
        assert_eq!(rx.recv().await, None);
    }
}
