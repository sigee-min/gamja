//! Canonical hexagonal [`Clock`] port, UNIX wall-clock helpers, and proleptic
//! Gregorian UTC calendar conversions.

use crate::{Error, Result};
use std::time::{SystemTime, UNIX_EPOCH};

/// Number of seconds in a standard UTC calendar day.
pub const SECONDS_PER_DAY: u64 = 86_400;

/// Number of microseconds in a second.
const MICROS_PER_SEC: i64 = 1_000_000;

/// Unix epoch milliseconds at the RFC 3339 four-digit year limit (`9999-12-31T23:59:59.999Z`).
pub(crate) const RFC3339_MAX_UNIX_MS: u64 = 253_402_300_799_999;

/// Convert a [`SystemTime`] to seconds since `UNIX_EPOCH`, saturating pre-epoch timestamps to `0`.
pub fn to_unix_secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// Convert a [`SystemTime`] to milliseconds since `UNIX_EPOCH`, saturating pre-epoch timestamps
/// to `0` and values exceeding `u64::MAX` to `u64::MAX`.
pub fn to_unix_ms(t: SystemTime) -> u64 {
    u64::try_from(t.duration_since(UNIX_EPOCH).unwrap_or_default().as_millis()).unwrap_or(u64::MAX)
}

/// Convert a [`SystemTime`] to `(seconds, subsec_nanos)` since `UNIX_EPOCH`,
/// saturating pre-epoch timestamps to `(0, 0)`.
pub fn to_unix_parts(t: SystemTime) -> (u64, u32) {
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    (d.as_secs(), d.subsec_nanos())
}

/// Current UNIX timestamp in milliseconds.
#[allow(clippy::disallowed_methods)] // Canonical wall-clock SSOT implementation.
pub fn now_ms() -> u64 {
    to_unix_ms(SystemTime::now())
}

/// Current UNIX timestamp in seconds.
#[allow(clippy::disallowed_methods)] // Canonical wall-clock SSOT implementation.
pub fn now_secs() -> u64 {
    to_unix_secs(SystemTime::now())
}

/// Current UNIX timestamp as `(seconds, subsec_nanos)`.
#[allow(clippy::disallowed_methods)] // Canonical wall-clock SSOT implementation.
pub fn now_parts() -> (u64, u32) {
    to_unix_parts(SystemTime::now())
}

/// Returns `true` when `year` is a leap year in the proleptic Gregorian calendar.
pub const fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// Returns the number of calendar days in `(year, month)` (`1..=12`), or `0` for invalid months.
pub const fn days_in_month(year: i64, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Convert days since Unix epoch (`1970-01-01 = 0`) to a proleptic Gregorian `(year, month, day)`.
///
/// Uses Howard Hinnant's civil-from-days algorithm in `i128` intermediate arithmetic so every
/// `i64` day offset converts without overflow.
pub const fn civil_from_days(days_since_epoch: i64) -> (i64, u8, u8) {
    let z = (days_since_epoch as i128) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i128) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u8;
    let year = (y + if month <= 2 { 1 } else { 0 }) as i64;
    (year, month, day)
}

/// Convert a validated proleptic Gregorian `(year, month, day)` to days since `1970-01-01`.
///
/// Returns `None` if `month` or `day` is out of range for `year` (including non-leap Feb 29)
/// or if the day offset does not fit in `i64`.
pub const fn days_from_civil(year: i64, month: u8, day: u8) -> Option<i64> {
    if month < 1 || month > 12 || day < 1 || day > days_in_month(year, month) {
        return None;
    }
    let y = (year as i128) - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i128) - 719_468;
    if days < i64::MIN as i128 || days > i64::MAX as i128 {
        return None;
    }
    Some(days as i64)
}

/// Broken-down UTC calendar timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UtcDateTime {
    pub year: i64,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

impl UtcDateTime {
    /// Decompose Unix epoch seconds into a [`UtcDateTime`].
    pub const fn from_unix_secs(unix_secs: u64) -> Self {
        let days = (unix_secs / SECONDS_PER_DAY) as i64;
        let (year, month, day) = civil_from_days(days);
        let secs = unix_secs % SECONDS_PER_DAY;
        Self {
            year,
            month,
            day,
            hour: (secs / 3_600) as u8,
            minute: ((secs / 60) % 60) as u8,
            second: (secs % 60) as u8,
        }
    }

    /// Convert a validated [`UtcDateTime`] on or after `1970-01-01T00:00:00Z` to Unix seconds.
    pub const fn to_unix_secs(self) -> Option<u64> {
        if self.hour > 23 || self.minute > 59 || self.second > 59 {
            return None;
        }
        let Some(days) = days_from_civil(self.year, self.month, self.day) else {
            return None;
        };
        if days < 0 {
            return None;
        }
        let day_secs = match (days as u64).checked_mul(SECONDS_PER_DAY) {
            Some(v) => v,
            None => return None,
        };
        let time_secs =
            (self.hour as u64) * 3_600 + (self.minute as u64) * 60 + (self.second as u64);
        day_secs.checked_add(time_secs)
    }

    /// Decompose signed Unix epoch seconds into a [`UtcDateTime`].
    pub const fn from_unix_secs_signed(unix_secs: i64) -> Self {
        let days = unix_secs.div_euclid(SECONDS_PER_DAY as i64);
        let secs = unix_secs.rem_euclid(SECONDS_PER_DAY as i64) as u64;
        let (year, month, day) = civil_from_days(days);
        Self {
            year,
            month,
            day,
            hour: (secs / 3_600) as u8,
            minute: ((secs / 60) % 60) as u8,
            second: (secs % 60) as u8,
        }
    }

    /// Convert a validated [`UtcDateTime`] (including pre-1970 dates) to signed Unix seconds.
    pub const fn to_unix_secs_signed(self) -> Option<i64> {
        if self.hour > 23 || self.minute > 59 || self.second > 59 {
            return None;
        }
        let Some(days) = days_from_civil(self.year, self.month, self.day) else {
            return None;
        };
        let day_secs = match (days as i128).checked_mul(SECONDS_PER_DAY as i128) {
            Some(v) => v,
            None => return None,
        };
        let time_secs =
            (self.hour as i128) * 3_600 + (self.minute as i128) * 60 + (self.second as i128);
        let secs = match day_secs.checked_add(time_secs) {
            Some(v) => v,
            None => return None,
        };
        if secs < i64::MIN as i128 || secs > i64::MAX as i128 {
            return None;
        }
        Some(secs as i64)
    }
}

/// Format Unix epoch seconds as an RFC 3339 / ISO 8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_rfc3339_utc(unix_secs: u64) -> String {
    let dt = UtcDateTime::from_unix_secs(unix_secs);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second
    )
}

/// Format signed Unix epoch microseconds as an RFC 3339 / ISO 8601 UTC timestamp.
///
/// Whole seconds omit the fractional suffix (`YYYY-MM-DDTHH:MM:SSZ`); sub-second values render
/// six fractional digits (`YYYY-MM-DDTHH:MM:SS.ffffffZ`).
pub fn format_rfc3339_utc_us(unix_us: i64) -> String {
    let secs = unix_us.div_euclid(MICROS_PER_SEC);
    let micros = unix_us.rem_euclid(MICROS_PER_SEC) as u32;
    let dt = UtcDateTime::from_unix_secs_signed(secs);
    let year = if dt.year < 0 {
        format!("-{:04}", dt.year.unsigned_abs())
    } else {
        format!("{:04}", dt.year)
    };
    if micros == 0 {
        format!(
            "{year}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            dt.month, dt.day, dt.hour, dt.minute, dt.second
        )
    } else {
        format!(
            "{year}-{:02}-{:02}T{:02}:{:02}:{:02}.{micros:06}Z",
            dt.month, dt.day, dt.hour, dt.minute, dt.second
        )
    }
}

/// Format Unix epoch seconds as an AWS SigV4 UTC timestamp (`YYYYMMDDTHHMMSSZ`).
pub fn format_amz_date_utc(unix_secs: u64) -> String {
    let dt = UtcDateTime::from_unix_secs(unix_secs);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second
    )
}

/// Format Unix epoch seconds as an AWS SigV4 timestamp (`YYYYMMDDTHHMMSSZ`).
pub fn format_amz_date(unix_secs: u64) -> String {
    format_amz_date_utc(unix_secs)
}

fn parse_two_digits(raw: &[u8], err: &'static str) -> Result<u8> {
    match raw {
        [tens @ b'0'..=b'9', ones @ b'0'..=b'9'] => Ok((tens - b'0') * 10 + (ones - b'0')),
        _ => Err(Error::InvalidArgument(err.into())),
    }
}

fn parse_four_digit_year(raw: &[u8], err: &'static str) -> Result<i64> {
    let century = parse_two_digits(&raw[..2], err)?;
    let year = parse_two_digits(&raw[2..], err)?;
    Ok(i64::from(century) * 100 + i64::from(year))
}

fn parse_mmdd_hhmmss(year: i64, mmdd: &[u8], hhmmss: &[u8], err: &'static str) -> Result<u64> {
    let dt = UtcDateTime {
        year,
        month: parse_two_digits(&mmdd[0..2], err)?,
        day: parse_two_digits(&mmdd[2..4], err)?,
        hour: parse_two_digits(&hhmmss[0..2], err)?,
        minute: parse_two_digits(&hhmmss[2..4], err)?,
        second: parse_two_digits(&hhmmss[4..6], err)?,
    };
    dt.to_unix_secs().ok_or(Error::InvalidArgument(err.into()))
}

/// Parse a strict proleptic Gregorian calendar date (`YYYY-MM-DD`) into `(year, month, day)`.
///
/// Rejects out-of-range months/days including invalid leap days (e.g. `2025-02-29`),
/// `2025-02-31`, `2025-04-31`, month `0`/`13`, and day `0`/`32`.
pub fn parse_civil_date(raw: &str) -> Result<(i64, u8, u8)> {
    parse_civil_date_bytes(raw.as_bytes(), "invalid civil calendar date")
}

fn parse_civil_date_bytes(b: &[u8], err: &'static str) -> Result<(i64, u8, u8)> {
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return Err(Error::InvalidArgument(err.into()));
    }
    let year = parse_four_digit_year(&b[..4], err)?;
    let month = parse_two_digits(&b[5..7], err)?;
    let day = parse_two_digits(&b[8..10], err)?;
    if days_from_civil(year, month, day).is_none() {
        return Err(Error::InvalidArgument(err.into()));
    }
    Ok((year, month, day))
}

/// Parse an AWS SigV4 UTC timestamp (`YYYYMMDDTHHMMSSZ`) into Unix epoch seconds.
pub fn parse_amz_date_utc(raw: &str) -> Result<u64> {
    const ERR: &str = "invalid SigV4 UTC timestamp";
    let b = raw.as_bytes();
    if b.len() != 16 || b[8] != b'T' || b[15] != b'Z' {
        return Err(Error::InvalidArgument(ERR.into()));
    }
    let year = parse_four_digit_year(&b[..4], ERR)?;
    parse_mmdd_hhmmss(year, &b[4..8], &b[9..15], ERR)
}

/// Parse an X.509 ASN.1 `UTCTime` (`YYMMDDHHMMSSZ`, RFC 5280 §4.1.2.5.1) into Unix epoch seconds.
pub fn parse_asn1_utctime(raw: &str) -> Result<u64> {
    const ERR: &str = "invalid ASN.1 UTCTime timestamp";
    let b = raw.as_bytes();
    if b.len() != 13 || b[12] != b'Z' {
        return Err(Error::InvalidArgument(ERR.into()));
    }
    let yy = i64::from(parse_two_digits(&b[..2], ERR)?);
    let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
    parse_mmdd_hhmmss(year, &b[2..6], &b[6..12], ERR)
}

/// Parse an X.509 ASN.1 `GeneralizedTime` (`YYYYMMDDHHMMSSZ`, RFC 5280 §4.1.2.5.2) into Unix epoch seconds.
pub fn parse_asn1_generalized_time(raw: &str) -> Result<u64> {
    const ERR: &str = "invalid ASN.1 GeneralizedTime timestamp";
    let b = raw.as_bytes();
    if b.len() != 15 || b[14] != b'Z' {
        return Err(Error::InvalidArgument(ERR.into()));
    }
    let year = parse_four_digit_year(&b[..4], ERR)?;
    parse_mmdd_hhmmss(year, &b[4..8], &b[8..14], ERR)
}

/// Parse an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.fff...]Z`) into Unix epoch seconds.
pub fn parse_rfc3339_utc(raw: &str) -> Result<u64> {
    const ERR: &str = "invalid RFC 3339 UTC timestamp";
    let Some(stem) = raw.strip_suffix('Z') else {
        return Err(Error::InvalidArgument(ERR.into()));
    };
    let core = match stem.split_once('.') {
        Some((head, frac)) => {
            if frac.is_empty() || frac.len() > 9 || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::InvalidArgument(ERR.into()));
            }
            head
        }
        None => stem,
    };
    let b = core.as_bytes();
    if b.len() != 19 || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return Err(Error::InvalidArgument(ERR.into()));
    }
    let (year, month, day) = parse_civil_date_bytes(&b[..10], ERR)?;
    let dt = UtcDateTime {
        year,
        month,
        day,
        hour: parse_two_digits(&b[11..13], ERR)?,
        minute: parse_two_digits(&b[14..16], ERR)?,
        second: parse_two_digits(&b[17..19], ERR)?,
    };
    dt.to_unix_secs().ok_or(Error::InvalidArgument(ERR.into()))
}

fn parse_frac_micros(frac: &str, err: &'static str) -> Result<u32> {
    let bytes = frac.as_bytes();
    if bytes.is_empty() || bytes.len() > 9 || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(Error::InvalidArgument(err.into()));
    }
    let mut nanos: u32 = 0;
    for &b in bytes {
        nanos = nanos * 10 + u32::from(b - b'0');
    }
    for _ in bytes.len()..9 {
        nanos *= 10;
    }
    Ok((nanos + 500) / 1_000)
}

fn parse_signed_year(raw: &[u8], err: &'static str) -> Result<i64> {
    let (neg, digits) = match raw.strip_prefix(b"-") {
        Some(rest) => (true, rest),
        None => (false, raw),
    };
    if digits.len() < 4 || digits.len() > 9 || !digits.iter().all(u8::is_ascii_digit) {
        return Err(Error::InvalidArgument(err.into()));
    }
    let mut year: i64 = 0;
    for &b in digits {
        year = year * 10 + i64::from(b - b'0');
    }
    if neg {
        if year == 0 {
            return Err(Error::InvalidArgument(err.into()));
        }
        Ok(-year)
    } else {
        Ok(year)
    }
}

/// Parse an RFC 3339 / ISO 8601 UTC timestamp (`[-]YYYY-MM-DDTHH:MM:SS[.fff...]Z`) into signed
/// Unix epoch microseconds, rounding 7–9 fractional digits half-up to the nearest microsecond.
pub fn parse_rfc3339_utc_us(raw: &str) -> Result<i64> {
    const ERR: &str = "invalid RFC 3339 UTC microsecond timestamp";
    let Some(stem) = raw.strip_suffix('Z') else {
        return Err(Error::InvalidArgument(ERR.into()));
    };
    let (core, micros) = match stem.split_once('.') {
        Some((head, frac)) => (head, parse_frac_micros(frac, ERR)?),
        None => (stem, 0),
    };
    let Some((date_str, time_str)) = core.split_once('T') else {
        return Err(Error::InvalidArgument(ERR.into()));
    };
    let tb = time_str.as_bytes();
    if tb.len() != 8 || tb[2] != b':' || tb[5] != b':' {
        return Err(Error::InvalidArgument(ERR.into()));
    }
    let db = date_str.as_bytes();
    if db.len() < 10 || db[db.len() - 6] != b'-' || db[db.len() - 3] != b'-' {
        return Err(Error::InvalidArgument(ERR.into()));
    }
    let year = parse_signed_year(&db[..db.len() - 6], ERR)?;
    let month = parse_two_digits(&db[db.len() - 5..db.len() - 3], ERR)?;
    let day = parse_two_digits(&db[db.len() - 2..], ERR)?;
    let dt = UtcDateTime {
        year,
        month,
        day,
        hour: parse_two_digits(&tb[0..2], ERR)?,
        minute: parse_two_digits(&tb[3..5], ERR)?,
        second: parse_two_digits(&tb[6..8], ERR)?,
    };
    let secs = dt
        .to_unix_secs_signed()
        .ok_or_else(|| Error::InvalidArgument(ERR.into()))?;
    let total_us = i128::from(secs)
        .checked_mul(i128::from(MICROS_PER_SEC))
        .and_then(|s| s.checked_add(i128::from(micros)))
        .ok_or_else(|| Error::InvalidArgument(ERR.into()))?;
    i64::try_from(total_us).map_err(|_| Error::InvalidArgument(ERR.into()))
}

/// Hexagonal time port enabling deterministic unit tests without wall-clock sleeps.
pub trait Clock: Send + Sync {
    /// Returns the current timestamp in milliseconds.
    fn now_ms(&self) -> u64;

    /// Returns the current timestamp in seconds.
    fn now_secs(&self) -> u64 {
        self.now_ms() / 1_000
    }
}

/// Production [`Clock`] backed by [`SystemTime::now`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        now_ms()
    }
}

/// Deterministic test [`Clock`] backed by an `AtomicU64` millisecond counter.
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug, Default)]
pub struct ManualClock(std::sync::atomic::AtomicU64);

#[cfg(any(test, feature = "test-support"))]
impl ManualClock {
    pub fn new(start_ms: u64) -> Self {
        Self(std::sync::atomic::AtomicU64::new(start_ms))
    }

    pub fn arc(start_ms: u64) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self::new(start_ms))
    }

    pub fn set_ms(&self, ms: u64) {
        self.0.store(ms, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn advance_ms(&self, delta_ms: u64) {
        self.0
            .fetch_add(delta_ms, std::sync::atomic::Ordering::SeqCst);
    }

    pub fn advance_secs(&self, secs: u64) {
        self.advance_ms(secs.saturating_mul(1_000));
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FixedClock(u64);

    impl Clock for FixedClock {
        fn now_ms(&self) -> u64 {
            self.0
        }
    }

    #[test]
    fn unix_now_helpers_return_consistent_epoch_timestamps() {
        let secs_before = now_secs();
        let ms = now_ms();
        let secs_after = now_secs();

        assert!(ms > 0);
        assert!(secs_before > 0);
        let ms_secs = ms / 1_000;
        assert!(ms_secs >= secs_before && ms_secs <= secs_after + 1);
    }

    #[test]
    fn system_time_conversions_handle_epoch_pre_epoch_and_parts() {
        use std::time::Duration;

        assert_eq!(to_unix_secs(UNIX_EPOCH), 0);
        assert_eq!(to_unix_ms(UNIX_EPOCH), 0);
        assert_eq!(to_unix_parts(UNIX_EPOCH), (0, 0));

        let ts = UNIX_EPOCH + Duration::new(1_700_000_123, 456_789_000);
        assert_eq!(to_unix_secs(ts), 1_700_000_123);
        assert_eq!(to_unix_ms(ts), 1_700_000_123_456);
        assert_eq!(to_unix_parts(ts), (1_700_000_123, 456_789_000));

        if let Some(pre) = UNIX_EPOCH.checked_sub(Duration::from_secs(10)) {
            assert_eq!(to_unix_secs(pre), 0);
            assert_eq!(to_unix_ms(pre), 0);
            assert_eq!(to_unix_parts(pre), (0, 0));
        }

        let (now_s, now_ns) = now_parts();
        assert!(now_s > 0);
        assert!(now_ns < 1_000_000_000);
    }

    #[test]
    fn system_clock_implements_clock_port() {
        let clock = SystemClock;
        let dyn_clock: &dyn Clock = &clock;

        let ms = dyn_clock.now_ms();
        let secs = dyn_clock.now_secs();
        assert!(ms > 0);
        assert!(secs >= ms / 1_000 - 1 && secs <= ms / 1_000 + 1);
    }

    #[test]
    fn clock_default_now_secs_divides_milliseconds() {
        let clock = FixedClock(1_700_000_123_999);
        assert_eq!(clock.now_ms(), 1_700_000_123_999);
        assert_eq!(clock.now_secs(), 1_700_000_123);
    }

    #[test]
    fn leap_year_and_days_in_month_cover_century_boundaries() {
        assert!(is_leap_year(2000));
        assert!(is_leap_year(2024));
        assert!(is_leap_year(2400));
        assert!(!is_leap_year(1900));
        assert!(!is_leap_year(2100));
        assert!(!is_leap_year(2023));

        assert_eq!(days_in_month(2000, 2), 29);
        assert_eq!(days_in_month(2024, 2), 29);
        assert_eq!(days_in_month(1900, 2), 28);
        assert_eq!(days_in_month(2100, 2), 28);
        assert_eq!(days_in_month(2024, 4), 30);
        assert_eq!(days_in_month(2024, 12), 31);
        assert_eq!(days_in_month(2024, 0), 0);
        assert_eq!(days_in_month(2024, 13), 0);
    }

    #[test]
    fn civil_and_days_roundtrip_across_epoch_and_leap_boundaries() {
        let cases = [
            (-719_528_i64, (0, 1, 1)),
            (-25_567, (1900, 1, 1)),
            (-1, (1969, 12, 31)),
            (0, (1970, 1, 1)),
            (1, (1970, 1, 2)),
            (789, (1972, 2, 29)),
            (11_016, (2000, 2, 29)),
            (11_017, (2000, 3, 1)),
            (19_782, (2024, 2, 29)),
            (19_783, (2024, 3, 1)),
            (47_540, (2100, 2, 28)),
            (47_541, (2100, 3, 1)),
            (2_932_896, (9999, 12, 31)),
        ];
        for (days, (y, m, d)) in cases {
            assert_eq!(civil_from_days(days), (y, m, d), "days={days}");
            assert_eq!(days_from_civil(y, m, d), Some(days), "date={y}-{m}-{d}");
        }

        // Invalid dates must be rejected.
        assert_eq!(days_from_civil(2023, 2, 29), None);
        assert_eq!(days_from_civil(1900, 2, 29), None);
        assert_eq!(days_from_civil(2100, 2, 29), None);
        assert_eq!(days_from_civil(2024, 0, 1), None);
        assert_eq!(days_from_civil(2024, 13, 1), None);
        assert_eq!(days_from_civil(2024, 4, 31), None);
        assert_eq!(days_from_civil(2024, 1, 0), None);
    }

    #[test]
    fn format_and_parse_utc_timestamps_roundtrip_and_reject_invalid() {
        let samples = [
            (0_u64, "1970-01-01T00:00:00Z", "19700101T000000Z"),
            (86_399, "1970-01-01T23:59:59Z", "19700101T235959Z"),
            (951_782_400, "2000-02-29T00:00:00Z", "20000229T000000Z"),
            (1_709_164_800, "2024-02-29T00:00:00Z", "20240229T000000Z"),
            (1_709_251_199, "2024-02-29T23:59:59Z", "20240229T235959Z"),
            (4_102_444_799, "2099-12-31T23:59:59Z", "20991231T235959Z"),
        ];
        for (ts, rfc, amz) in samples {
            assert_eq!(format_rfc3339_utc(ts), rfc);
            assert_eq!(format_amz_date(ts), amz);
            assert_eq!(format_amz_date_utc(ts), amz);
            assert_eq!(parse_rfc3339_utc(rfc).unwrap(), ts);
            assert_eq!(parse_amz_date_utc(amz).unwrap(), ts);
        }

        // Fractional seconds in RFC 3339 are accepted up to 9 digits.
        assert_eq!(
            parse_rfc3339_utc("2024-02-29T00:00:00.123456Z").unwrap(),
            1_709_164_800
        );

        for bad_rfc in [
            "",
            "1969-12-31T23:59:59Z",
            "2023-02-29T00:00:00Z",
            "2025-02-29T00:00:00Z",
            "2025-02-31T00:00:00Z",
            "2025-04-31T00:00:00Z",
            "2025-00-01T00:00:00Z",
            "2025-13-01T00:00:00Z",
            "2025-01-00T00:00:00Z",
            "2025-01-32T00:00:00Z",
            "2100-02-29T00:00:00Z",
            "2024-02-29T24:00:00Z",
            "2024-02-29T00:60:00Z",
            "2024-02-29T00:00:60Z",
            "2024-02-29T00:00:00",
            "2024-02-29T00:00:00.Z",
            "2024-02-29T00:00:00.1234567890Z",
            "2024/02/29T00:00:00Z",
        ] {
            assert!(parse_rfc3339_utc(bad_rfc).is_err(), "bad_rfc={bad_rfc}");
        }

        assert_eq!(parse_civil_date("2024-02-29").unwrap(), (2024, 2, 29));
        for bad_date in [
            "",
            "2025-02-29",
            "2025-02-31",
            "2025-04-31",
            "2025-00-10",
            "2025-13-10",
            "2025-01-00",
            "2025-01-32",
            "2024/02/29",
        ] {
            assert!(parse_civil_date(bad_date).is_err(), "bad_date={bad_date}");
        }

        assert_eq!(parse_asn1_utctime("240229000000Z").unwrap(), 1_709_164_800);
        assert_eq!(
            parse_asn1_generalized_time("20240229000000Z").unwrap(),
            1_709_164_800
        );
        for bad_utc in [
            "250229000000Z",
            "250231000000Z",
            "250431000000Z",
            "250001000000Z",
            "251301000000Z",
            "250100000000Z",
            "250132000000Z",
            "+40229000000Z",
            "240229000000",
        ] {
            assert!(parse_asn1_utctime(bad_utc).is_err(), "bad_utc={bad_utc}");
        }
        for bad_gen in [
            "20250229000000Z",
            "20250231000000Z",
            "20250431000000Z",
            "20250001000000Z",
            "20251301000000Z",
            "20250100000000Z",
            "20250132000000Z",
            "20240229000000",
        ] {
            assert!(
                parse_asn1_generalized_time(bad_gen).is_err(),
                "bad_gen={bad_gen}"
            );
        }

        for bad_amz in [
            "",
            "19691231T235959Z",
            "20230229T000000Z",
            "21000229T000000Z",
            "20240229T240000Z",
            "20240229T006000Z",
            "20240229T000060Z",
            "20240229X000000Z",
            "20240229T000000+",
        ] {
            assert!(parse_amz_date_utc(bad_amz).is_err(), "bad_amz={bad_amz}");
        }
    }

    #[test]
    fn timestamp_parsers_reject_reported_utf8_inputs() {
        for (parse, raw) in [
            (
                parse_asn1_utctime as fn(&str) -> Result<u64>,
                "1é123456789Z",
            ),
            (parse_asn1_generalized_time, "123é123456789Z"),
            (parse_amz_date_utc, "123é456T010101Z"),
        ] {
            assert!(
                matches!(parse(raw), Err(Error::InvalidArgument(_))),
                "{raw:?}"
            );
        }
    }

    #[test]
    fn timestamp_parsers_reject_multibyte_characters_at_byte_boundaries() {
        fn assert_rejected<T>(parse: impl Fn(&str) -> Result<T>, valid: &str) {
            for boundary in 1..valid.len() {
                // A two-byte character straddles the boundary without changing the byte length.
                let raw = format!("{}é{}", &valid[..boundary - 1], &valid[boundary + 1..]);
                assert!(
                    matches!(parse(&raw), Err(Error::InvalidArgument(_))),
                    "{raw:?} straddles byte boundary {boundary} in {valid:?}",
                );
            }
        }

        assert_rejected(parse_asn1_utctime, "240229010203Z");
        assert_rejected(parse_asn1_generalized_time, "20240229010203Z");
        assert_rejected(parse_amz_date_utc, "20240229T010203Z");
        assert_rejected(parse_rfc3339_utc, "2024-02-29T01:02:03.123Z");
        assert_rejected(parse_rfc3339_utc_us, "2024-02-29T01:02:03.123Z");
        assert_rejected(parse_civil_date, "2024-02-29");
    }

    #[test]
    fn signed_microsecond_rfc3339_roundtrips_pre_epoch_fractional_and_boundaries() {
        let cases = [
            (i64::MIN, "-290308-12-21T19:59:05.224192Z"),
            (-62_167_219_200_000_000, "0000-01-01T00:00:00Z"),
            (-1_000_001, "1969-12-31T23:59:58.999999Z"),
            (-1_000_000, "1969-12-31T23:59:59Z"),
            (-999_999, "1969-12-31T23:59:59.000001Z"),
            (-1, "1969-12-31T23:59:59.999999Z"),
            (0, "1970-01-01T00:00:00Z"),
            (1, "1970-01-01T00:00:00.000001Z"),
            (123_456, "1970-01-01T00:00:00.123456Z"),
            (1_709_164_800_000_000, "2024-02-29T00:00:00Z"),
            (1_709_164_800_123_456, "2024-02-29T00:00:00.123456Z"),
            (i64::MAX, "294247-01-10T04:00:54.775807Z"),
        ];
        for (us, text) in cases {
            assert_eq!(format_rfc3339_utc_us(us), text, "us={us}");
            assert_eq!(parse_rfc3339_utc_us(text).unwrap(), us, "text={text}");
        }

        // Variable fractional precision and half-up nanosecond rounding across second boundaries.
        assert_eq!(
            parse_rfc3339_utc_us("1970-01-01T00:00:00.5Z").unwrap(),
            500_000
        );
        assert_eq!(
            parse_rfc3339_utc_us("1969-12-31T23:59:59.9999994Z").unwrap(),
            -1
        );
        assert_eq!(
            parse_rfc3339_utc_us("1969-12-31T23:59:59.9999995Z").unwrap(),
            0
        );
        assert_eq!(
            parse_rfc3339_utc_us("1969-12-31T23:59:59.0000004Z").unwrap(),
            -1_000_000
        );
        assert_eq!(
            parse_rfc3339_utc_us("1969-12-31T23:59:59.0000005Z").unwrap(),
            -999_999
        );

        // Out-of-range and malformed inputs must be explicitly rejected.
        for bad in [
            "",
            "294247-01-10T04:00:54.775808Z",
            "294247-01-10T04:00:54.7758075Z",
            "-290308-12-21T19:59:05.224191Z",
            "300000-01-01T00:00:00Z",
            "-300000-01-01T00:00:00Z",
            "-0000-01-01T00:00:00Z",
            "+1970-01-01T00:00:00Z",
            "999-01-01T00:00:00Z",
            "2025-02-29T00:00:00Z",
            "1970-01-01T00:00:00",
            "1970-01-01T00:00:00.Z",
            "1970-01-01T00:00:00.1234567890Z",
        ] {
            assert!(parse_rfc3339_utc_us(bad).is_err(), "bad={bad}");
        }
    }
}
