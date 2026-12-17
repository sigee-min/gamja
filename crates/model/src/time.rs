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

