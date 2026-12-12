//! Canonical JSON serialization and SHA-256 digest helpers for the reconcile engine.

use crate::engine::error::EngineError;
use crate::engine::types::Digest;
use serde::Serialize;

/// Serializes any `Serialize` value into canonical compact JSON bytes with recursively sorted keys.
pub fn canonical_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, EngineError> {
    crate::canonical::normalized(value)
        .and_then(|normalized| serde_json::to_vec(&normalized))
        .map_err(|e| EngineError::Serialization(e.to_string()))
}

/// Computes the lowercase hex SHA-256 digest of a value's canonical JSON representation.
pub fn canonical_json_digest<T: Serialize>(value: &T) -> Result<Digest, EngineError> {
    let hash =
        crate::canonical::digest(value).map_err(|e| EngineError::Serialization(e.to_string()))?;
    Ok(Digest(model::hex::encode(&hash)))
}
