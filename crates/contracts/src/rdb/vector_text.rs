//! Canonical `pgvector` bracket-delimited text literal parser (`[0.1, 0.2, 0.3]`).

use super::{RdbError, RdbResult};

/// Parse a PostgreSQL `pgvector` text representation (`[f1, f2, ...]`) into a finite `Vec<f32>`.
///
/// Rejects malformed brackets, empty vectors (`[]`), non-numeric components, and non-finite
/// values (`NaN`, `inf`, `-inf`) fail-closed with SQLSTATE `22P02` (`invalid_text_rep`).
pub fn parse_vector_text(raw: &str) -> RdbResult<Vec<f32>> {
    let trimmed = raw.trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| {
            RdbError::invalid_text_rep(format!(
                "vector must start with '[' and end with ']': {raw}"
            ))
        })?;
    if inner.trim().is_empty() {
        return Err(RdbError::invalid_text_rep(
            "vector must have at least 1 dimension",
        ));
    }
    let mut out = Vec::new();
    for part in inner.split(',') {
        let f = part.trim().parse::<f32>().map_err(|_| {
            RdbError::invalid_text_rep(format!("invalid vector component '{part}'"))
        })?;
        if !f.is_finite() {
            return Err(RdbError::invalid_text_rep(
                "vector components must be finite",
            ));
        }
        out.push(f);
    }
    Ok(out)
}

