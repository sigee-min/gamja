//! Pure safe-Rust secret wrapper without external dependencies or `unsafe` code.
//!
//! Provides a workspace-wide single source of truth for redacted secret strings
//! (`SecretString`) backed by `model::crypto::ct_eq` constant-time equality.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{
    fmt,
    hint::black_box,
    sync::atomic::{Ordering, compiler_fence},
};

/// Placeholder emitted whenever a [`SecretString`] is formatted or serialized.
pub const REDACTED: &str = "[REDACTED]";

/// Mask a secret string for safe display and API responses without leaking key material.
pub fn mask_secret(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let char_count = raw.chars().count();
    if char_count <= 4 {
        return "****".to_owned();
    }
    let suffix: String = raw
        .chars()
        .rev()
        .take(4)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("****{suffix}")
}

/// Heap-backed secret string with best-effort pure safe-Rust buffer zeroization on `Drop`,
/// constant-time equality, and redacted `Debug`, `Display`, and `Serialize` output.
#[derive(Clone, Default)]
pub struct SecretString(String);

impl SecretString {
    /// Wrap a raw secret string value.
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Explicitly expose the underlying secret string slice.
    pub fn expose_secret(&self) -> &str {
        self.0.as_str()
    }

    /// Return the byte length of the wrapped secret.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Return `true` if the secret is empty or contains only whitespace.
    pub fn is_empty(&self) -> bool {
        self.0.trim().is_empty()
    }

    /// Best-effort overwrite of the active heap buffer with zeroes in pure safe Rust.
    pub fn zeroize(&mut self) {
        let mut bytes = std::mem::take(&mut self.0).into_bytes();
        bytes.fill(0);
        black_box(&mut bytes);
        compiler_fence(Ordering::SeqCst);
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl PartialEq for SecretString {
    fn eq(&self, other: &Self) -> bool {
        model::crypto::ct_eq(self.0.as_bytes(), other.0.as_bytes())
    }
}

impl Eq for SecretString {}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self::new(value)
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self::new(value)
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Ok(Self::new(raw))
    }
}

impl Serialize for SecretString {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(REDACTED)
    }
}

/// Serialize a [`SecretString`] with its raw secret value preserved for explicit wire/persistence schemas.
pub fn serialize_exposed<S>(secret: &SecretString, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(secret.expose_secret())
}

/// Serialize an `Option<SecretString>` with its raw secret value preserved for explicit wire/persistence schemas.
pub fn serialize_option_exposed<S>(
    secret: &Option<SecretString>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    match secret {
        Some(value) => serializer.serialize_some(value.expose_secret()),
        None => serializer.serialize_none(),
    }
}

