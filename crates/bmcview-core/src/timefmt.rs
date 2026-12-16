//! UTC timestamps as RFC 3339 text (`2026-11-24T09:30:00.123Z`), without a
//! date library. Always UTC, always milliseconds, so the text sorts by time.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Milliseconds since the Unix epoch; times before it count as the epoch.
pub fn unix_millis(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn to_rfc3339(t: SystemTime) -> String {
    let ms = unix_millis(t);
    let secs = ms / 1000;
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Civil date from a day count (H. Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        ms % 1000
    )
}

/// Parses what [`to_rfc3339`] writes (the fraction is optional, any length).
/// Other offsets than `Z` are not accepted.
pub fn from_rfc3339(text: &str) -> Option<SystemTime> {
    let b = text.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' {
        return None;
    }
    if b[16] != b':' || *b.last()? != b'Z' {
        return None;
    }
    let num = |range: std::ops::Range<usize>| -> Option<i64> {
        let s = text.get(range)?;
        s.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| s.parse().ok())?
    };
    let (year, month, day) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (hour, minute, second) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    if hour > 23 || minute > 59 || second > 59 || year < 1970 {
        return None;
    }
    let mut millis = 0u64;
    let fraction = &text[19..text.len() - 1];
    if !fraction.is_empty() {
        let digits = fraction.strip_prefix('.')?;
        if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let padded = format!("{digits:0<3}");
        millis = padded[..3].parse().ok()?;
    }
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = days * 86_400 + hour * 3600 + minute * 60 + second;
    let t =
        UNIX_EPOCH + Duration::from_secs(u64::try_from(secs).ok()?) + Duration::from_millis(millis);
    // A date that does not exist (31 February) does not survive the round trip.
    (to_rfc3339(t)[..19] == text[..19]).then_some(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_instants() {
        let at = |s: u64, ms: u64| UNIX_EPOCH + Duration::from_secs(s) + Duration::from_millis(ms);
        assert_eq!(to_rfc3339(at(0, 0)), "1970-01-01T00:00:00.000Z");
        // 2000-02-29 (leap day in a century year divisible by 400).
        assert_eq!(to_rfc3339(at(951_782_400, 7)), "2000-02-29T00:00:00.007Z");
        assert_eq!(
            to_rfc3339(at(1_795_512_600, 123)),
            "2026-11-24T09:30:00.123Z"
        );
        assert_eq!(
            to_rfc3339(at(4_102_444_799, 999)),
            "2099-12-31T23:59:59.999Z"
        );
    }

    #[test]
    fn round_trip_over_many_days() {
        // Every 37 hours and 1 ms for ~170 years: crosses every month length.
        let mut ms = 0u64;
        while ms < 170 * 365 * 86_400_000 {
            let t = UNIX_EPOCH + Duration::from_millis(ms);
            assert_eq!(from_rfc3339(&to_rfc3339(t)), Some(t));
            ms += 37 * 3_600_000 + 1;
        }
    }

    #[test]
    fn rejects_what_it_does_not_write() {
        for bad in [
            "",
            "2026-11-24",
            "2026-11-24T09:30:00+01:00",
            "2026-02-30T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-11-24T24:00:00Z",
            "2026-11-24T09:30:00.Z",
            "2026-11-24 09:30:00Z",
            "2026-11-24T09:30:0xZ",
        ] {
            assert_eq!(from_rfc3339(bad), None, "{bad}");
        }
        assert!(from_rfc3339("2026-11-24T09:30:00Z").is_some());
        assert_eq!(
            from_rfc3339("2026-11-24T09:30:00.5Z"),
            from_rfc3339("2026-11-24T09:30:00.500Z")
        );
    }
}
