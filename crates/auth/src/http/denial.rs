//! Status and client-safe text for requests denied on external HTTP gateways.
//!
//! The ransomware-shield quarantine travels as the `Conflict` sentinel built by
//! [`contracts::QuarantineSet::denied_error`], whose kind alone would answer
//! `409`. This module is the single place that recognizes the sentinel and
//! answers it as `403 Forbidden` with [`contracts::QUARANTINED_MSG`]; every
//! gateway branch (management, STS, WebDAV, transfers, console) goes through it.

use model::Error;

/// Status served for a quarantined principal.
pub const QUARANTINE_STATUS: u16 = 403;

/// `Some((403, QUARANTINED_MSG))` when `error` is the quarantine sentinel.
///
/// Gateways whose protocol has its own status table call this first and fall
/// back to that table for every other error.
pub fn quarantine_denial(error: &Error) -> Option<(u16, &'static str)> {
    contracts::QuarantineSet::is_quarantine_error(error)
        .then_some((QUARANTINE_STATUS, contracts::QUARANTINED_MSG))
}

/// Status and plain-text body for an error answered by a generic HTTP gateway:
/// the quarantine override, then [`model::ErrorKind::gateway_status`] with the
/// shared [`transport::http_json::gateway_error_message`] text.
pub fn gateway_denial(error: &Error) -> (u16, &'static str) {
    quarantine_denial(error).unwrap_or_else(|| {
        let status = error.http_status();
        (status, transport::http_json::gateway_error_message(status))
    })
}

