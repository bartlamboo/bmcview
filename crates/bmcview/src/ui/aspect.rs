//! Keeps a console window in the shape of its picture, so that the picture
//! fills the room it has and no bars stand beside or under it.
//!
//! The window system offers no lock on a window's proportions on every
//! platform, so the window is corrected at every size it is given, also
//! while its edge is being dragged: the side that was dragged stays, the
//! other follows. A size that was asked for and not given (some window
//! systems take none while an edge is held) is asked for again: a few
//! times shortly after, then once a second for a minute, so that an edge
//! held for long still ends in the right shape.

use std::time::{Duration, Instant};

use eframe::egui::{Vec2, vec2};

/// How long after a size that was not given it is asked for again.
pub(super) const AGAIN: Duration = Duration::from_millis(200);
/// How often at that pace.
const TIMES: u8 = 5;
/// The pace after that.
pub(super) const SLOWLY: Duration = Duration::from_secs(1);
/// How often in all.
const AT_MOST: u8 = 65;

/// A picture this close to its room counts as fitting, in points.
const CLOSE: f32 = 1.0;
/// No picture room smaller than this is asked for.
const SMALLEST: f32 = 120.0;

/// What to do with the window now.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Step {
    /// Nothing: it fits, or the window system did not give what was asked.
    Rest,
    /// Give the window this inner size.
    Ask(Vec2),
    /// Look again after this long.
    Wait(Duration),
}

#[derive(Default)]
pub(super) struct Aspect {
    /// What was judged last: window, picture room, picture.
    judged: Option<(Vec2, Vec2, Vec2)>,
    /// The size at which the picture last fitted.
    fitted: Option<Vec2>,
    /// Sizes asked for since it last fitted: 0, 1 (one side), 2 (the other
    /// side too), 3 (neither was given: wait for a new size).
    asked: u8,
    /// The first try followed the width.
    by_width: bool,
    /// The size asked for last, when, and how often it was repeated.
    open: Option<(Vec2, Instant, u8)>,
}

impl Aspect {
    /// `inner` is the window's inner size, `room` the part of it the
    /// picture may fill, `picture` the picture in pixels.
    pub(super) fn step(&mut self, now: Instant, inner: Vec2, room: Vec2, picture: Vec2) -> Step {
        if picture.x < 1.0 || picture.y < 1.0 || room.x < 1.0 || room.y < 1.0 {
            return Step::Rest;
        }
        let case = (inner, room, picture);
        if self.judged == Some(case) {
            // Nothing changed. If a size is still asked for, it was not
            // given: ask again.
            let Some((size, since, times)) = &mut self.open else {
                return Step::Rest;
            };
            let waited = now.saturating_duration_since(*since);
            let pace = if *times < TIMES { AGAIN } else { SLOWLY };
            if waited < pace {
                return Step::Wait(pace - waited);
            }
            let size = *size;
            if *times >= AT_MOST {
                self.open = None;
                return Step::Rest;
            }
            *times += 1;
            *since = now;
            return Step::Ask(size);
        }
        self.judged = Some(case);
        self.open = None;
        let high = room.x * picture.y / picture.x;
        if (high - room.y).abs() <= CLOSE {
            self.fitted = Some(inner);
            self.asked = 0;
            return Step::Rest;
        }
        // What the window has around the picture: bars, lines, margins.
        let around = inner - room;
        let from_width = vec2(inner.x, around.y + high.max(SMALLEST));
        let from_height = vec2(
            around.x + (room.y * picture.x / picture.y).max(SMALLEST),
            inner.y,
        );
        let by_width = match self.asked {
            0 | 3 => {
                // Only the height was dragged: the width follows. In every
                // other case the height follows the width.
                let only_height = self.fitted.is_some_and(|was| {
                    (was.x - inner.x).abs() < 0.5 && (was.y - inner.y).abs() >= 0.5
                });
                self.by_width = !only_height;
                self.asked = 1;
                self.by_width
            }
            // The window system did not give that (the screen is not that
            // large, say): try the other side once.
            1 => {
                self.asked = 2;
                !self.by_width
            }
            _ => {
                self.asked = 3;
                return Step::Rest;
            }
        };
        let size = if by_width { from_width } else { from_height };
        let size = vec2(size.x.round(), size.y.round());
        self.open = Some((size, now, 0));
        Step::Ask(size)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BAR: f32 = 60.0;
    const PICTURE: Vec2 = vec2(1024.0, 768.0);

    /// A window whose picture room is everything under a bar.
    fn at(a: &mut Aspect, inner: Vec2, picture: Vec2) -> Step {
        after(a, Duration::ZERO, inner, picture)
    }

    /// The same, this long after the test started.
    fn after(a: &mut Aspect, time: Duration, inner: Vec2, picture: Vec2) -> Step {
        static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        let now = *START.get_or_init(Instant::now) + time;
        a.step(now, inner, vec2(inner.x, inner.y - BAR), picture)
    }

    #[test]
    fn a_window_follows_the_side_that_was_dragged() {
        let mut a = Aspect::default();
        // A new window: the height follows the width.
        assert_eq!(
            at(&mut a, vec2(1040.0, 860.0), PICTURE),
            Step::Ask(vec2(1040.0, 840.0))
        );
        assert_eq!(at(&mut a, vec2(1040.0, 840.0), PICTURE), Step::Rest);
        // Dragged wider: the height follows.
        assert_eq!(
            at(&mut a, vec2(1200.0, 840.0), PICTURE),
            Step::Ask(vec2(1200.0, 960.0))
        );
        assert_eq!(at(&mut a, vec2(1200.0, 960.0), PICTURE), Step::Rest);
        // Dragged lower only: the width follows.
        assert_eq!(
            at(&mut a, vec2(1200.0, 660.0), PICTURE),
            Step::Ask(vec2(800.0, 660.0))
        );
        assert_eq!(at(&mut a, vec2(800.0, 660.0), PICTURE), Step::Rest);
    }

    #[test]
    fn every_size_of_a_drag_is_corrected_at_once() {
        let mut a = Aspect::default();
        assert_eq!(at(&mut a, vec2(800.0, 660.0), PICTURE), Step::Rest);
        for width in [820.0, 840.0, 860.0f32] {
            // The edge moves on from the size that was given last.
            let high = (width - 20.0) * 0.75 + BAR;
            assert_eq!(
                at(&mut a, vec2(width, high), PICTURE),
                Step::Ask(vec2(width, width * 0.75 + BAR))
            );
            assert_eq!(
                at(&mut a, vec2(width, width * 0.75 + BAR), PICTURE),
                Step::Rest
            );
        }
    }

    #[test]
    fn a_new_picture_shape_moves_the_window_without_a_drag() {
        let mut a = Aspect::default();
        let inner = vec2(800.0, 660.0);
        assert_eq!(at(&mut a, inner, PICTURE), Step::Rest);
        assert_eq!(
            at(&mut a, inner, vec2(1280.0, 720.0)),
            Step::Ask(vec2(800.0, 510.0))
        );
    }

    #[test]
    fn a_size_the_screen_does_not_give_is_not_asked_for_ever() {
        let mut a = Aspect::default();
        assert_eq!(at(&mut a, vec2(800.0, 660.0), PICTURE), Step::Rest);
        // Dragged wider; the screen is 900 high and gives no more.
        assert_eq!(
            at(&mut a, vec2(1400.0, 660.0), PICTURE),
            Step::Ask(vec2(1400.0, 1110.0))
        );
        // Then the width follows the height that was given.
        assert_eq!(
            at(&mut a, vec2(1400.0, 900.0), PICTURE),
            Step::Ask(vec2(1120.0, 900.0))
        );
        // Not given either: the next size is left alone.
        assert_eq!(at(&mut a, vec2(1399.0, 900.0), PICTURE), Step::Rest);
        assert_eq!(at(&mut a, vec2(1399.0, 900.0), PICTURE), Step::Rest);
        // A new size from the user is tried again.
        assert_eq!(
            at(&mut a, vec2(1000.0, 900.0), PICTURE),
            Step::Ask(vec2(1000.0, 810.0))
        );
    }

    #[test]
    fn a_size_that_was_not_given_is_asked_for_again_for_a_minute() {
        let ms = Duration::from_millis;
        let mut a = Aspect::default();
        assert_eq!(at(&mut a, vec2(800.0, 660.0), PICTURE), Step::Rest);
        // The edge is held and the window system keeps its own size.
        let held = vec2(900.0, 660.0);
        let wanted = Step::Ask(vec2(900.0, 735.0));
        assert_eq!(after(&mut a, ms(0), held, PICTURE), wanted);
        assert_eq!(after(&mut a, ms(50), held, PICTURE), Step::Wait(ms(150)));
        for round in 1..=5 {
            assert_eq!(after(&mut a, ms(200 * round), held, PICTURE), wanted);
        }
        // An edge held for longer: once a second from here.
        assert_eq!(after(&mut a, ms(1200), held, PICTURE), Step::Wait(ms(800)));
        for round in 1..=60 {
            assert_eq!(
                after(&mut a, ms(1000 + 1000 * round), held, PICTURE),
                wanted
            );
        }
        // Then it is left: nothing is asked for ever.
        assert_eq!(after(&mut a, ms(62_000), held, PICTURE), Step::Rest);
        assert_eq!(after(&mut a, ms(90_000), held, PICTURE), Step::Rest);
        // Given at last: it fits and nothing is open.
        let mut a = Aspect::default();
        assert_eq!(at(&mut a, vec2(800.0, 660.0), PICTURE), Step::Rest);
        assert_eq!(after(&mut a, ms(0), held, PICTURE), wanted);
        assert_eq!(after(&mut a, ms(200), held, PICTURE), wanted);
        assert_eq!(
            after(&mut a, ms(210), vec2(900.0, 735.0), PICTURE),
            Step::Rest
        );
        assert_eq!(
            after(&mut a, ms(900), vec2(900.0, 735.0), PICTURE),
            Step::Rest
        );
    }
}
