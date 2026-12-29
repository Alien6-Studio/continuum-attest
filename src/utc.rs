//! A UTC instant with a frozen text form.
//!
//! `UtcTime` replaces `chrono::DateTime<Utc>` (chrono is flagged
//! unmaintained, RUSTSEC-2026-0543; tracked with the 1.0 format freeze, #32).
//! The calendar arithmetic is the `time` crate's. The text form is ours,
//! because it is part of the signed bytes of a receipt
//! (`docs/specifications/attest-receipt-v3.md`, section 4) and must not drift
//! with a dependency.
//!
//! # Wire format
//!
//! Serialization is RFC 3339 in UTC with a `Z` suffix and a fractional second
//! in groups of 0, 3, 6 or 9 digits: no fraction when the nanosecond field is
//! zero, three digits when it is a whole number of milliseconds, six when it
//! is a whole number of microseconds, nine otherwise. This is byte for byte
//! what chrono's `SecondsFormat::AutoSi` wrote, which is what every receipt
//! and verdict written so far contains. `time`'s own `Rfc3339` formatter trims
//! trailing zeros instead, so it is deliberately not used.
//!
//! # Parsing
//!
//! Accepted: RFC 3339 with any numeric offset or `Z`, normalised to UTC; a
//! fraction of one or more digits (digits beyond the ninth are truncated, as
//! chrono did). Decisions on the places where chrono was more lenient than
//! RFC 3339, or where the grammar and the representation disagree:
//!
//! - lowercase `t` and `z`: accepted (RFC 3339 section 5.6 allows them).
//! - a space instead of `T`: accepted (RFC 3339 section 5.6 allows it).
//! - leap second (`:60`): REJECTED. A leap second names no Unix instant;
//!   chrono kept it as a non-instant that serialized back as `:60`. This type
//!   is an instant, so it cannot hold one, and mapping it to `:59` or to the
//!   next second would silently change signed bytes. Failing closed is the
//!   only answer that cannot make a verdict lie.
//! - years outside `0000..=9999`, including chrono's `+10000` and `-0001`
//!   extended forms, and any offset that normalises outside that range:
//!   REJECTED. RFC 3339 has four-digit years. `MIN` and `MAX` are the
//!   bounds.
//! - offsets without a colon (`+0100`), hour-only offsets, single-digit
//!   fields, surrounding whitespace, a space before the offset, a literal
//!   `UTC` suffix, a missing offset: REJECTED. None is RFC 3339, and chrono's
//!   `FromStr`/serde accepted them only through a looser parser than its own
//!   `parse_from_rfc3339`.
//!
//! The behaviour is pinned, case by case, in the tests at the bottom.

use std::fmt;
use std::str::FromStr;

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use time::{Date, Month, PrimitiveDateTime, Time};

/// A span of time, for adding to or subtracting from a [`UtcTime`].
pub use time::Duration;

const NANOS_PER_SEC: i128 = 1_000_000_000;

/// An instant in UTC, between `0000-01-01T00:00:00Z` and
/// `9999-12-31T23:59:59.999999999Z`, with nanosecond precision.
///
/// Orders by instant. Serializes as an RFC 3339 string; see the module
/// documentation for the exact form.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtcTime(PrimitiveDateTime);

/// Why a string is not a [`UtcTime`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseError(&'static str);

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid RFC 3339 UTC timestamp: {}", self.0)
    }
}

impl std::error::Error for ParseError {}

impl UtcTime {
    /// `0000-01-01T00:00:00Z`, the earliest representable instant.
    pub const MIN: UtcTime = UtcTime(PrimitiveDateTime::new(
        match Date::from_calendar_date(0, Month::January, 1) {
            Ok(d) => d,
            Err(_) => panic!("0000-01-01 is a valid date"),
        },
        Time::MIDNIGHT,
    ));

    /// `9999-12-31T23:59:59.999999999Z`, the latest representable instant.
    pub const MAX: UtcTime = UtcTime(PrimitiveDateTime::new(
        match Date::from_calendar_date(9999, Month::December, 31) {
            Ok(d) => d,
            Err(_) => panic!("9999-12-31 is a valid date"),
        },
        match Time::from_hms_nano(23, 59, 59, 999_999_999) {
            Ok(t) => t,
            Err(_) => panic!("23:59:59.999999999 is a valid time"),
        },
    ));

    /// `1970-01-01T00:00:00Z`.
    pub const UNIX_EPOCH: UtcTime = UtcTime(PrimitiveDateTime::new(
        match Date::from_calendar_date(1970, Month::January, 1) {
            Ok(d) => d,
            Err(_) => panic!("1970-01-01 is a valid date"),
        },
        Time::MIDNIGHT,
    ));

    fn from_primitive(p: PrimitiveDateTime) -> Option<Self> {
        (0..=9999).contains(&p.year()).then_some(Self(p))
    }

    /// The system clock, at the platform's native resolution.
    ///
    /// # Panics
    ///
    /// If the clock reads outside years 0000 to 9999.
    pub fn now() -> Self {
        let now = time::OffsetDateTime::now_utc();
        Self::from_primitive(PrimitiveDateTime::new(now.date(), now.time()))
            .expect("system clock is within years 0000 to 9999")
    }

    /// The instant `secs` seconds and `nanos` nanoseconds after the Unix
    /// epoch (`secs` may be negative, `nanos` always counts forwards).
    /// `None` if `nanos >= 1_000_000_000` or the result is out of range.
    pub fn from_unix(secs: i64, nanos: u32) -> Option<Self> {
        if nanos >= 1_000_000_000 {
            return None;
        }
        Self::from_unix_nanos(i128::from(secs) * NANOS_PER_SEC + i128::from(nanos))
    }

    /// The instant `nanos` nanoseconds after the Unix epoch. `None` if out
    /// of range.
    pub fn from_unix_nanos(nanos: i128) -> Option<Self> {
        let odt = time::OffsetDateTime::from_unix_timestamp_nanos(nanos).ok()?;
        Self::from_primitive(PrimitiveDateTime::new(odt.date(), odt.time()))
    }

    /// A calendar date and time of day in UTC. `None` if any field is out of
    /// range (second 60 included; see the module documentation).
    pub fn from_ymd_hms(
        year: i32,
        month: u8,
        day: u8,
        hour: u8,
        minute: u8,
        second: u8,
    ) -> Option<Self> {
        let date = Date::from_calendar_date(year, Month::try_from(month).ok()?, day).ok()?;
        let time = Time::from_hms(hour, minute, second).ok()?;
        Self::from_primitive(PrimitiveDateTime::new(date, time))
    }

    /// Nanoseconds since the Unix epoch (negative before it).
    fn unix_nanos_i128(self) -> i128 {
        self.0.assume_utc().unix_timestamp_nanos()
    }

    /// Whole seconds since the Unix epoch, rounded towards the past.
    pub fn unix_seconds(self) -> i64 {
        i64::try_from(self.unix_nanos_i128().div_euclid(NANOS_PER_SEC))
            .expect("years 0000 to 9999 fit in i64 seconds")
    }

    /// Whole milliseconds since the Unix epoch, rounded towards the past.
    pub fn unix_millis(self) -> i64 {
        i64::try_from(self.unix_nanos_i128().div_euclid(1_000_000))
            .expect("years 0000 to 9999 fit in i64 milliseconds")
    }

    /// Nanoseconds since the Unix epoch, or `None` when that does not fit in
    /// an `i64` (outside roughly years 1677 to 2262).
    pub fn unix_nanos_checked(self) -> Option<i64> {
        i64::try_from(self.unix_nanos_i128()).ok()
    }

    /// The nanosecond within the current second, `0..1_000_000_000`.
    pub fn subsec_nanos(self) -> u32 {
        self.0.nanosecond()
    }

    /// Calendar year, `0..=9999`.
    pub fn year(self) -> i32 {
        self.0.year()
    }

    /// Calendar month, `1..=12`.
    pub fn month(self) -> u8 {
        u8::from(self.0.month())
    }

    /// Day of the month, `1..=31`.
    pub fn day(self) -> u8 {
        self.0.day()
    }

    /// Hour, `0..=23`.
    pub fn hour(self) -> u8 {
        self.0.hour()
    }

    /// Minute, `0..=59`.
    pub fn minute(self) -> u8 {
        self.0.minute()
    }

    /// Second, `0..=59`.
    pub fn second(self) -> u8 {
        self.0.second()
    }

    /// `self + d`, or `None` if the result leaves `MIN..=MAX`.
    pub fn checked_add(self, d: Duration) -> Option<Self> {
        Self::from_primitive(self.0.checked_add(d)?)
    }

    /// `self - d`, or `None` if the result leaves `MIN..=MAX`.
    pub fn checked_sub(self, d: Duration) -> Option<Self> {
        Self::from_primitive(self.0.checked_sub(d)?)
    }

    /// Parse RFC 3339 (see the module documentation for what is accepted).
    pub fn parse_rfc3339(s: &str) -> Result<Self, ParseError> {
        parse(s.as_bytes())
    }

    fn write_fraction(self, out: &mut String) {
        let n = self.0.nanosecond();
        if n == 0 {
            return;
        }
        // `is_multiple_of` is newer than the MSRV, hence the remainders.
        match (n % 1_000_000, n % 1_000) {
            (0, _) => out.push_str(&format!(".{:03}", n / 1_000_000)),
            (_, 0) => out.push_str(&format!(".{:06}", n / 1_000)),
            _ => out.push_str(&format!(".{n:09}")),
        }
    }

    fn rfc3339_with(self, fraction: bool, suffix: &str) -> String {
        let mut out = format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            self.year(),
            self.month(),
            self.day(),
            self.hour(),
            self.minute(),
            self.second()
        );
        if fraction {
            self.write_fraction(&mut out);
        }
        out.push_str(suffix);
        out
    }

    /// The wire form: `2026-01-02T03:04:05Z`, with a 3, 6 or 9 digit
    /// fraction when the nanosecond field is not zero.
    pub fn to_rfc3339(self) -> String {
        self.rfc3339_with(true, "Z")
    }

    /// Whole seconds only, `Z` suffix: `2026-01-02T03:04:05Z`. The sub-second
    /// part is dropped, not rounded.
    pub fn to_rfc3339_secs(self) -> String {
        self.rfc3339_with(false, "Z")
    }

    /// Like [`to_rfc3339`](Self::to_rfc3339) but with a numeric `+00:00`
    /// offset in place of `Z`. This is the form chrono's `to_rfc3339()` wrote,
    /// kept for the few human-facing records that carry it; use
    /// [`to_rfc3339`](Self::to_rfc3339) for anything new.
    pub fn to_rfc3339_plus00(self) -> String {
        self.rfc3339_with(true, "+00:00")
    }

    /// `20260102T030405Z`, for file names. Whole seconds.
    pub fn format_compact(self) -> String {
        format!(
            "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
            self.year(),
            self.month(),
            self.day(),
            self.hour(),
            self.minute(),
            self.second()
        )
    }

    /// `20260102_030405_123`, for receipt file names: compact date and time,
    /// then the sub-second part truncated to three digits of milliseconds.
    pub fn format_filename(self) -> String {
        format!(
            "{:04}{:02}{:02}_{:02}{:02}{:02}_{:03}",
            self.year(),
            self.month(),
            self.day(),
            self.hour(),
            self.minute(),
            self.second(),
            self.subsec_nanos() / 1_000_000
        )
    }

    /// `2026-01-02`.
    pub fn format_date(self) -> String {
        format!("{:04}-{:02}-{:02}", self.year(), self.month(), self.day())
    }

    /// `03:04:05`.
    pub fn format_time(self) -> String {
        format!(
            "{:02}:{:02}:{:02}",
            self.hour(),
            self.minute(),
            self.second()
        )
    }
}

impl std::ops::Add<Duration> for UtcTime {
    type Output = UtcTime;

    /// # Panics
    ///
    /// If the result leaves `MIN..=MAX`. Use [`UtcTime::checked_add`] for
    /// durations that come from outside.
    fn add(self, d: Duration) -> UtcTime {
        self.checked_add(d).expect("UtcTime + Duration overflowed")
    }
}

impl std::ops::Sub<Duration> for UtcTime {
    type Output = UtcTime;

    /// # Panics
    ///
    /// If the result leaves `MIN..=MAX`. Use [`UtcTime::checked_sub`] for
    /// durations that come from outside.
    fn sub(self, d: Duration) -> UtcTime {
        self.checked_sub(d).expect("UtcTime - Duration overflowed")
    }
}

impl std::ops::Sub<UtcTime> for UtcTime {
    type Output = Duration;

    fn sub(self, other: UtcTime) -> Duration {
        self.0 - other.0
    }
}

/// The wire form, the same as [`UtcTime::to_rfc3339`].
impl fmt::Debug for UtcTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_rfc3339())
    }
}

/// `2026-01-02 03:04:05 UTC`, with the same 0, 3, 6 or 9 digit fraction as
/// the wire form. This is what chrono's `Display` wrote. Not a wire format;
/// use [`UtcTime::to_rfc3339`] for anything that is stored or signed.
impl fmt::Display for UtcTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = format!("{} {}", self.format_date(), self.format_time());
        self.write_fraction(&mut s);
        s.push_str(" UTC");
        f.write_str(&s)
    }
}

impl FromStr for UtcTime {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, ParseError> {
        Self::parse_rfc3339(s)
    }
}

impl Serialize for UtcTime {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_rfc3339())
    }
}

impl<'de> Deserialize<'de> for UtcTime {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = UtcTime;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an RFC 3339 timestamp string")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<UtcTime, E> {
                UtcTime::parse_rfc3339(v).map_err(E::custom)
            }
        }
        deserializer.deserialize_str(V)
    }
}

/// Two ASCII digits at `b[at..at + 2]` as a number.
fn two(b: &[u8], at: usize) -> Option<u8> {
    match (b.get(at)?, b.get(at + 1)?) {
        (x @ b'0'..=b'9', y @ b'0'..=b'9') => Some((x - b'0') * 10 + (y - b'0')),
        _ => None,
    }
}

const BAD: ParseError = ParseError("not RFC 3339 date-time with an offset");

/// The optional fraction of a second at `b[pos]`, in nanoseconds, and the
/// position after it.
fn parse_fraction(b: &[u8], pos: usize) -> Result<(u32, usize), ParseError> {
    if b.get(pos) != Some(&b'.') {
        return Ok((0, pos));
    }
    let start = pos + 1;
    let digits = b[start..].iter().take_while(|c| c.is_ascii_digit()).count();
    if digits == 0 {
        return Err(BAD);
    }
    // Digits past the ninth are dropped, not rounded.
    let nanos = (0..9).fold(0, |nanos, i| {
        let digit = if i < digits { b[start + i] - b'0' } else { 0 };
        nanos * 10 + u32::from(digit)
    });
    Ok((nanos, start + digits))
}

/// `Z`, `z`, or `+HH:MM` / `-HH:MM` at `b[pos]`, and nothing after it, as
/// seconds east of UTC.
fn parse_offset(b: &[u8], pos: usize) -> Result<i64, ParseError> {
    match b.get(pos) {
        Some(b'Z' | b'z') if pos + 1 == b.len() => Ok(0),
        Some(&sign @ (b'+' | b'-')) if pos + 6 == b.len() && b[pos + 3] == b':' => {
            let (oh, om) = (two(b, pos + 1).ok_or(BAD)?, two(b, pos + 4).ok_or(BAD)?);
            if oh > 23 || om > 59 {
                return Err(ParseError("offset out of range"));
            }
            let secs = i64::from(oh) * 3600 + i64::from(om) * 60;
            Ok(if sign == b'+' { secs } else { -secs })
        }
        _ => Err(BAD),
    }
}

fn parse(b: &[u8]) -> Result<UtcTime, ParseError> {
    // YYYY-MM-DDTHH:MM:SS
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || !matches!(b[10], b'T' | b't' | b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return Err(BAD);
    }
    let year = match (two(b, 0), two(b, 2)) {
        (Some(hi), Some(lo)) => i32::from(hi) * 100 + i32::from(lo),
        _ => return Err(BAD),
    };
    let (month, day) = (two(b, 5).ok_or(BAD)?, two(b, 8).ok_or(BAD)?);
    let (hour, minute, second) = (
        two(b, 11).ok_or(BAD)?,
        two(b, 14).ok_or(BAD)?,
        two(b, 17).ok_or(BAD)?,
    );
    if second == 60 {
        return Err(ParseError("leap seconds are not representable"));
    }

    let (nanos, pos) = parse_fraction(b, 19)?;
    let offset_secs = parse_offset(b, pos)?;

    let date = Date::from_calendar_date(
        year,
        Month::try_from(month).map_err(|_| ParseError("month out of range"))?,
        day,
    )
    .map_err(|_| ParseError("no such calendar date"))?;
    let tod = Time::from_hms_nano(hour, minute, second, nanos)
        .map_err(|_| ParseError("time of day out of range"))?;
    let local = PrimitiveDateTime::new(date, tod);
    let utc = local
        .checked_sub(Duration::seconds(offset_secs))
        .ok_or(ParseError("instant out of range"))?;
    UtcTime::from_primitive(utc).ok_or(ParseError("instant outside years 0000 to 9999"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(secs: i64, nanos: u32) -> UtcTime {
        UtcTime::from_unix(secs, nanos).expect("in range")
    }

    // 2026-01-02T03:04:05Z
    const S: i64 = 1_767_323_045;

    /// (instant, exact wire form). The strings are written by hand from the
    /// documented chrono `AutoSi` rule, not produced by this code.
    fn pinned() -> Vec<(UtcTime, &'static str)> {
        vec![
            (t(S, 0), "2026-01-02T03:04:05Z"),
            (t(S, 120_000_000), "2026-01-02T03:04:05.120Z"),
            (t(S, 1_000), "2026-01-02T03:04:05.000001Z"),
            (t(S, 1), "2026-01-02T03:04:05.000000001Z"),
            (t(S, 999_999_999), "2026-01-02T03:04:05.999999999Z"),
            (t(S, 1_000_000), "2026-01-02T03:04:05.001Z"),
            (t(S, 500_000_000), "2026-01-02T03:04:05.500Z"),
            (t(S, 120_000), "2026-01-02T03:04:05.000120Z"),
            (t(S, 120_001_000), "2026-01-02T03:04:05.120001Z"),
            (t(S, 120_000_001), "2026-01-02T03:04:05.120000001Z"),
            (t(0, 0), "1970-01-01T00:00:00Z"),
            (t(-1, 500_000_000), "1969-12-31T23:59:59.500Z"),
            (t(-1, 0), "1969-12-31T23:59:59Z"),
            (t(-86_400, 1), "1969-12-31T00:00:00.000000001Z"),
            // leap day, and the day after it
            (t(1_709_164_800, 0), "2024-02-29T00:00:00Z"),
            (t(1_709_251_199, 999_000_000), "2024-02-29T23:59:59.999Z"),
            (t(1_709_251_200, 0), "2024-03-01T00:00:00Z"),
            // 2000 is a leap year (divisible by 400); 1900 is not
            (t(951_782_400, 0), "2000-02-29T00:00:00Z"),
            (t(-2_203_891_200, 0), "1900-03-01T00:00:00Z"),
            // the extremes
            (UtcTime::MIN, "0000-01-01T00:00:00Z"),
            (
                UtcTime::from_ymd_hms(1, 1, 1, 0, 0, 0).unwrap(),
                "0001-01-01T00:00:00Z",
            ),
            (
                UtcTime::from_ymd_hms(9999, 12, 31, 23, 59, 59).unwrap(),
                "9999-12-31T23:59:59Z",
            ),
            (UtcTime::MAX, "9999-12-31T23:59:59.999999999Z"),
        ]
    }

    #[test]
    fn serializes_to_the_pinned_bytes() {
        for (instant, expected) in pinned() {
            assert_eq!(instant.to_rfc3339(), expected);
            assert_eq!(
                serde_json::to_string(&instant).unwrap(),
                format!("\"{expected}\"")
            );
            assert_eq!(format!("{instant:?}"), expected);
        }
    }

    #[test]
    fn every_pinned_instant_round_trips() {
        for (instant, expected) in pinned() {
            assert_eq!(UtcTime::parse_rfc3339(expected).unwrap(), instant);
            let json = serde_json::to_string(&instant).unwrap();
            assert_eq!(serde_json::from_str::<UtcTime>(&json).unwrap(), instant);
            assert_eq!(expected.parse::<UtcTime>().unwrap(), instant);
        }
    }

    #[test]
    fn parsing_does_not_canonicalise_a_non_canonical_fraction() {
        // Parses to the same instant; re-serialising gives the canonical
        // group size, which is what chrono did too.
        let p = |s: &str| UtcTime::parse_rfc3339(s).unwrap().to_rfc3339();
        assert_eq!(p("2026-01-02T03:04:05.1Z"), "2026-01-02T03:04:05.100Z");
        assert_eq!(p("2026-01-02T03:04:05.000Z"), "2026-01-02T03:04:05Z");
        assert_eq!(p("2026-01-02T03:04:05.0000000000Z"), "2026-01-02T03:04:05Z");
        assert_eq!(
            p("2026-01-02T03:04:05.1234567899Z"),
            "2026-01-02T03:04:05.123456789Z",
            "digits past the ninth are truncated, not rounded"
        );
        assert_eq!(
            p("2026-01-02T03:04:05.123456Z"),
            "2026-01-02T03:04:05.123456Z"
        );
    }

    #[test]
    fn offsets_normalise_to_utc() {
        let p = |s: &str| UtcTime::parse_rfc3339(s).unwrap().to_rfc3339();
        assert_eq!(p("2026-01-02T03:04:05+01:00"), "2026-01-02T02:04:05Z");
        assert_eq!(p("2026-01-02T03:04:05-01:30"), "2026-01-02T04:34:05Z");
        assert_eq!(p("2026-01-02T03:04:05+23:59"), "2026-01-01T03:05:05Z");
        assert_eq!(p("2026-01-02T03:04:05-00:00"), "2026-01-02T03:04:05Z");
        assert_eq!(p("2026-01-02T03:04:05+00:00"), "2026-01-02T03:04:05Z");
        assert_eq!(p("2026-01-02T03:04:05.5+01:00"), "2026-01-02T02:04:05.500Z");
        // across a day, month and year boundary
        assert_eq!(p("2026-01-01T00:30:00+01:00"), "2025-12-31T23:30:00Z");
        assert_eq!(p("2024-02-29T23:30:00-01:00"), "2024-03-01T00:30:00Z");
        // across the epoch
        assert_eq!(p("1970-01-01T00:00:00+00:01"), "1969-12-31T23:59:00Z");
    }

    #[test]
    fn lenient_forms_that_rfc3339_permits_are_accepted() {
        let want = t(S, 0);
        for s in [
            "2026-01-02t03:04:05z",
            "2026-01-02T03:04:05z",
            "2026-01-02t03:04:05Z",
            "2026-01-02 03:04:05Z",
        ] {
            assert_eq!(UtcTime::parse_rfc3339(s), Ok(want), "{s}");
        }
    }

    #[test]
    fn leap_second_is_rejected() {
        for s in [
            "2026-12-31T23:59:60Z",
            "2026-01-02T03:04:60Z",
            "2026-01-02T03:04:60.5Z",
        ] {
            assert!(UtcTime::parse_rfc3339(s).is_err(), "{s}");
        }
        assert!(UtcTime::from_ymd_hms(2026, 12, 31, 23, 59, 60).is_none());
    }

    #[test]
    fn malformed_input_is_rejected() {
        for s in [
            "",
            "2026",
            "2026-01-02",
            "2026-01-02T03:04:05",          // no offset
            "2026-01-02T03:04Z",            // no seconds
            "2026-01-02T03:04:05.Z",        // empty fraction
            "2026-01-02T03:04:05,5Z",       // comma fraction
            "2026-01-02T03:04:05+0100",     // offset without colon
            "2026-01-02T03:04:05+01",       // hour-only offset
            "2026-01-02T03:04:05+1:00",     // short offset
            "2026-01-02T03:04:05+01:00:30", // seconds in offset
            "2026-01-02T03:04:05+24:00",    // offset hour out of range
            "2026-01-02T03:04:05+01:60",    // offset minute out of range
            "2026-01-02T03:04:05 Z",        // space before offset
            "2026-01-02T03:04:05 +01:00",   // space before offset
            "2026-01-02T03:04:05UTC",       // not an RFC 3339 offset
            "2026-01-02T03:04:05Zjunk",     // trailing input
            "2026-01-02T03:04:05Z ",        // trailing whitespace
            " 2026-01-02T03:04:05Z",        // leading whitespace
            "2026-1-2T3:4:5Z",              // unpadded fields
            "2026-01-02  03:04:05Z",        // two separators
            "2026-01-02T 03:04:05Z",        // two separators
            "2026-02-29T00:00:00Z",         // not a leap year
            "2026-13-01T00:00:00Z",         // month 13
            "2026-00-01T00:00:00Z",         // month 0
            "2026-01-00T00:00:00Z",         // day 0
            "2026-04-31T00:00:00Z",         // 30-day month
            "2026-01-02T24:00:00Z",         // hour 24
            "2026-01-02T03:60:00Z",         // minute 60
            "2026-01-02T03:04:61Z",         // second 61
            "+2026-01-02T03:04:05Z",        // signed year
            "-0001-01-01T00:00:00Z",        // negative year
            "10000-01-02T03:04:05Z",        // five-digit year
            "+10000-01-02T03:04:05Z",       // chrono extended year
            "٢٠٢٦-01-02T03:04:05Z",         // non-ASCII digits
            "2026-01-02T03:04:05\u{00e9}",  // non-ASCII tail, must not panic
            "2026-01-02T03:04:05.1\u{00e9}Z",
        ] {
            assert!(UtcTime::parse_rfc3339(s).is_err(), "should reject {s:?}");
            assert!(
                serde_json::from_str::<UtcTime>(&serde_json::to_string(s).unwrap()).is_err(),
                "serde should reject {s:?}"
            );
        }
        // not a string at all
        assert!(serde_json::from_str::<UtcTime>("1767323045").is_err());
        assert!(serde_json::from_str::<UtcTime>("null").is_err());
    }

    #[test]
    fn offsets_that_leave_the_supported_years_are_rejected() {
        // chrono accepted these (as year -1 and year 10000); an instant that
        // cannot be written back as four-digit-year RFC 3339 is refused.
        assert!(UtcTime::parse_rfc3339("0000-01-01T00:00:00+01:00").is_err());
        assert!(UtcTime::parse_rfc3339("9999-12-31T23:59:59-01:00").is_err());
        assert!(UtcTime::parse_rfc3339("0000-01-01T00:00:00-01:00").is_ok());
        assert!(UtcTime::parse_rfc3339("9999-12-31T23:59:59+01:00").is_ok());
    }

    #[test]
    fn unix_accessors_floor_toward_the_past() {
        let x = t(-1, 500_000_000); // 1969-12-31T23:59:59.5Z
        assert_eq!(x.unix_seconds(), -1);
        assert_eq!(x.unix_millis(), -500);
        assert_eq!(x.subsec_nanos(), 500_000_000);
        assert_eq!(x.unix_nanos_checked(), Some(-500_000_000));
        let y = t(S, 123_456_789);
        assert_eq!(y.unix_seconds(), S);
        assert_eq!(y.unix_millis(), S * 1000 + 123);
        assert_eq!(
            y.unix_nanos_checked(),
            Some(S * 1_000_000_000 + 123_456_789)
        );
    }

    #[test]
    fn nanosecond_count_is_none_outside_the_i64_range() {
        assert!(UtcTime::MAX.unix_nanos_checked().is_none());
        assert!(UtcTime::MIN.unix_nanos_checked().is_none());
        // the trust-bundle sequence is Unix nanoseconds of `issued_at`
        let issued = UtcTime::parse_rfc3339("2026-08-27T10:00:30.000000007Z").unwrap();
        assert_eq!(issued.unix_nanos_checked(), Some(1_787_824_830_000_000_007));
    }

    #[test]
    fn from_unix_rejects_what_it_cannot_hold() {
        assert!(UtcTime::from_unix(0, 1_000_000_000).is_none());
        assert!(UtcTime::from_unix(i64::MAX, 0).is_none());
        assert!(UtcTime::from_unix(253_402_300_800, 0).is_none()); // 10000-01-01
        assert_eq!(
            UtcTime::from_unix(253_402_300_799, 999_999_999),
            Some(UtcTime::MAX)
        );
        assert_eq!(UtcTime::from_unix(-62_167_219_200, 0), Some(UtcTime::MIN));
        assert!(UtcTime::from_unix(-62_167_219_201, 0).is_none());
    }

    #[test]
    fn arithmetic_is_exact_and_bounded() {
        let a = t(S, 0);
        assert_eq!(
            (a + Duration::days(30)).to_rfc3339(),
            "2026-02-01T03:04:05Z"
        );
        assert_eq!((a - Duration::days(2)).to_rfc3339(), "2025-12-31T03:04:05Z");
        assert_eq!(
            (a + Duration::milliseconds(10)).to_rfc3339(),
            "2026-01-02T03:04:05.010Z"
        );
        assert_eq!((a + Duration::days(1)) - a, Duration::days(1));
        assert!(UtcTime::MAX.checked_add(Duration::nanoseconds(1)).is_none());
        assert!(UtcTime::MIN.checked_sub(Duration::nanoseconds(1)).is_none());
        assert!(a.checked_add(Duration::MAX).is_none());
        assert!(UtcTime::MIN < UtcTime::UNIX_EPOCH && UtcTime::UNIX_EPOCH < UtcTime::MAX);
    }

    #[test]
    fn ordering_follows_the_instant() {
        let mut v = vec![
            t(S, 1),
            t(-1, 0),
            t(S, 0),
            UtcTime::MAX,
            UtcTime::MIN,
            t(0, 0),
        ];
        v.sort();
        assert_eq!(
            v,
            vec![
                UtcTime::MIN,
                t(-1, 0),
                t(0, 0),
                t(S, 0),
                t(S, 1),
                UtcTime::MAX
            ]
        );
    }

    #[test]
    fn other_text_forms() {
        let x = t(S, 123_456_789);
        assert_eq!(x.to_rfc3339_secs(), "2026-01-02T03:04:05Z");
        assert_eq!(x.to_rfc3339_plus00(), "2026-01-02T03:04:05.123456789+00:00");
        assert_eq!(t(S, 0).to_rfc3339_plus00(), "2026-01-02T03:04:05+00:00");
        assert_eq!(x.format_compact(), "20260102T030405Z");
        assert_eq!(x.format_filename(), "20260102_030405_123");
        assert_eq!(t(S, 999_999_999).format_filename(), "20260102_030405_999");
        assert_eq!(t(S, 0).format_filename(), "20260102_030405_000");
        assert_eq!(x.format_date(), "2026-01-02");
        assert_eq!(x.format_time(), "03:04:05");
        assert_eq!(x.to_string(), "2026-01-02 03:04:05.123456789 UTC");
        assert_eq!(t(S, 0).to_string(), "2026-01-02 03:04:05 UTC");
        assert_eq!(
            UtcTime::from_ymd_hms(5, 1, 2, 3, 4, 5)
                .unwrap()
                .format_compact(),
            "00050102T030405Z"
        );
    }

    #[test]
    fn calendar_accessors() {
        let x = UtcTime::from_ymd_hms(2024, 2, 29, 23, 59, 58).unwrap();
        assert_eq!(
            (
                x.year(),
                x.month(),
                x.day(),
                x.hour(),
                x.minute(),
                x.second()
            ),
            (2024, 2, 29, 23, 59, 58)
        );
        assert!(UtcTime::from_ymd_hms(2026, 2, 29, 0, 0, 0).is_none());
        assert!(UtcTime::from_ymd_hms(2026, 13, 1, 0, 0, 0).is_none());
        assert!(UtcTime::from_ymd_hms(2026, 1, 1, 24, 0, 0).is_none());
        assert!(UtcTime::from_ymd_hms(10_000, 1, 1, 0, 0, 0).is_none());
        assert!(UtcTime::from_ymd_hms(-1, 1, 1, 0, 0, 0).is_none());
    }

    #[test]
    fn now_is_after_2025_and_round_trips() {
        let n = UtcTime::now();
        assert!(n > UtcTime::from_ymd_hms(2025, 1, 1, 0, 0, 0).unwrap());
        assert_eq!(UtcTime::parse_rfc3339(&n.to_rfc3339()).unwrap(), n);
    }
}
