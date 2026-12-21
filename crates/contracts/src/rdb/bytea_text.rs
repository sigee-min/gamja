//! Scalar PostgreSQL `bytea` text parsing shared across `rdb` and gateways.

use super::{RdbError, RdbResult};

/// Decode a PostgreSQL `bytea` text value, treating `\x`/`\X`-prefixed strings as even-length
/// hex via `model::hex::decode_vec` and all other strings as raw UTF-8 bytes.
pub fn parse_bytea_text(raw: &str, err_msg: &'static str) -> RdbResult<Vec<u8>> {
    if let Some(hex) = raw.strip_prefix("\\x").or_else(|| raw.strip_prefix("\\X")) {
        model::hex::decode_vec(hex).map_err(|_| RdbError::invalid_text_rep(err_msg))
    } else {
        Ok(raw.as_bytes().to_vec())
    }
}
