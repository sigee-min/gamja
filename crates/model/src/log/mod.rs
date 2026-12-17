//! Lightweight, zero-dependency structured stderr logger for Gamja daemons.
//!
//! Configuration via environment variables (read once on first log emission):
//! - `GAMJA_LOG_FORMAT`: `text` (default) or `json` (RFC 8259 single-line JSONL).
//! - `GAMJA_LOG_LEVEL`: `debug`, `info` (default), `warn`, or `error`.
#![forbid(unsafe_code)]

mod format;
mod sink;

#[cfg(test)]
pub use format::format_record;
pub use format::{escape_json_str, format_timestamp_ms};
#[cfg(test)]
pub use sink::log_to;
pub use sink::{
    LogCapture, LogEntry, current_request_id, debug, error, info, log, warn, with_request_id,
};

use crate::env::{LOG_FORMAT, LOG_LEVEL};
use std::{fmt, sync::OnceLock};

/// Output encoding for structured daemon logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogFormat {
    /// Human-readable single-line text with `key=value` fields.
    Text,
    /// Machine-parseable single-line JSON (JSONL).
    Json,
}

impl LogFormat {
    /// Parse a `GAMJA_LOG_FORMAT` value (`"text"` or `"json"`, case-insensitive).
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("json") {
            Some(Self::Json)
        } else if trimmed.eq_ignore_ascii_case("text") {
            Some(Self::Text)
        } else {
            None
        }
    }

    /// Process-wide format configured by `GAMJA_LOG_FORMAT` (default: [`Self::Text`]).
    pub fn current() -> Self {
        static FORMAT: OnceLock<LogFormat> = OnceLock::new();
        *FORMAT.get_or_init(|| {
            std::env::var(LOG_FORMAT)
                .ok()
                .and_then(|raw| Self::parse(&raw))
                .unwrap_or(Self::Text)
        })
    }
}

/// Severity level for structured log records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LogLevel {
    Debug = 1,
    Info = 2,
    Warn = 3,
    Error = 4,
}

impl LogLevel {
    /// Lowercase level token used in JSON output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }

    /// Uppercase level token used in text output.
    pub const fn as_upper_str(self) -> &'static str {
        match self {
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }

    /// Parse a `GAMJA_LOG_LEVEL` value (`debug`, `info`, `warn`/`warning`, `error`).
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("debug") {
            Some(Self::Debug)
        } else if trimmed.eq_ignore_ascii_case("info") {
            Some(Self::Info)
        } else if trimmed.eq_ignore_ascii_case("warn") || trimmed.eq_ignore_ascii_case("warning") {
            Some(Self::Warn)
        } else if trimmed.eq_ignore_ascii_case("error") {
            Some(Self::Error)
        } else {
            None
        }
    }

    /// Process-wide minimum level configured by `GAMJA_LOG_LEVEL` (default: [`Self::Info`]).
    pub fn min_level() -> Self {
        static LEVEL: OnceLock<LogLevel> = OnceLock::new();
        *LEVEL.get_or_init(|| {
            std::env::var(LOG_LEVEL)
                .ok()
                .and_then(|raw| Self::parse(&raw))
                .unwrap_or(Self::Info)
        })
    }

    /// Returns `true` when a record at `self` passes the `min_level` threshold.
    pub const fn is_enabled(self, min_level: Self) -> bool {
        (self as u8) >= (min_level as u8)
    }
}

/// Borrowed typed value for a structured log [`Field`].
#[derive(Clone, Copy)]
pub enum FieldValue<'a> {
    Str(&'a str),
    Display(&'a dyn fmt::Display),
    Debug(&'a dyn fmt::Debug),
    I64(i64),
    U64(u64),
    U128(u128),
    Usize(usize),
    Bool(bool),
}

impl fmt::Debug for FieldValue<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Str(v) => f.debug_tuple("Str").field(v).finish(),
            Self::Display(v) => write!(f, "Display({v})"),
            Self::Debug(v) => write!(f, "Debug({v:?})"),
            Self::I64(v) => f.debug_tuple("I64").field(v).finish(),
            Self::U64(v) => f.debug_tuple("U64").field(v).finish(),
            Self::U128(v) => f.debug_tuple("U128").field(v).finish(),
            Self::Usize(v) => f.debug_tuple("Usize").field(v).finish(),
            Self::Bool(v) => f.debug_tuple("Bool").field(v).finish(),
        }
    }
}

/// Key/value structured attribute attached to a log record.
#[derive(Debug, Clone, Copy)]
pub struct Field<'a> {
    pub key: &'a str,
    pub value: FieldValue<'a>,
}

impl<'a> Field<'a> {
    /// Construct a string-slice field.
    pub const fn str(key: &'a str, value: &'a str) -> Self {
        Self {
            key,
            value: FieldValue::Str(value),
        }
    }

    /// Construct a field formatted via [`fmt::Display`].
    pub fn display(key: &'a str, value: &'a dyn fmt::Display) -> Self {
        Self {
            key,
            value: FieldValue::Display(value),
        }
    }

    /// Construct a field formatted via [`fmt::Debug`].
    pub fn debug(key: &'a str, value: &'a dyn fmt::Debug) -> Self {
        Self {
            key,
            value: FieldValue::Debug(value),
        }
    }

    /// Construct a signed 64-bit integer field.
    pub const fn i64(key: &'a str, value: i64) -> Self {
        Self {
            key,
            value: FieldValue::I64(value),
        }
    }

    /// Construct an unsigned 64-bit integer field.
    pub const fn u64(key: &'a str, value: u64) -> Self {
        Self {
            key,
            value: FieldValue::U64(value),
        }
    }

    /// Construct an unsigned 128-bit integer field.
    pub const fn u128(key: &'a str, value: u128) -> Self {
        Self {
            key,
            value: FieldValue::U128(value),
        }
    }

    /// Construct a `usize` integer field.
    pub const fn usize(key: &'a str, value: usize) -> Self {
        Self {
            key,
            value: FieldValue::Usize(value),
        }
    }

    /// Construct a boolean field.
    pub const fn bool(key: &'a str, value: bool) -> Self {
        Self {
            key,
            value: FieldValue::Bool(value),
        }
    }
}
