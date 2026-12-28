//! Single-source-of-truth validation helpers for identifiers, bucket names,
//! object keys, POSIX shared paths, OCI repositories, and bounded UTF-8 strings.

use model::{Error, Result, is_valid_object_key_len};
pub use model::{MAX_OBJECT_KEY_BYTES, validate_object_key_len};
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};

/// Reserved canonical name for the default trunk branch.
pub const MAIN_BRANCH: &str = "main";

/// Validated branch identifier (`1..=128` ASCII `[a-zA-Z0-9._/-]`).
///
/// Rejects leading/trailing `/`, empty path segments (`//`), `.` / `..` segments,
/// and non-ASCII or control characters.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct BranchId(String);

impl BranchId {
    /// Construct the reserved `"main"` branch identifier.
    pub fn main() -> Self {
        Self(MAIN_BRANCH.to_owned())
    }

    /// Parse and validate a branch identifier string.
    pub fn parse(input: impl AsRef<str>) -> Result<Self> {
        let s = input.as_ref();
        Self::validate_str(s)?;
        Ok(Self(s.to_owned()))
    }

    /// Validate a candidate branch identifier without allocating.
    pub fn validate_str(s: &str) -> Result<()> {
        crate::validation::validate_branch_id(s)
    }

    /// Borrow the raw branch identifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Borrow the raw UTF-8 bytes of this branch identifier.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Returns `true` if this identifier names the reserved `"main"` branch.
    pub fn is_main(&self) -> bool {
        self.0 == MAIN_BRANCH
    }
}

impl Default for BranchId {
    fn default() -> Self {
        Self::main()
    }
}

impl AsRef<str> for BranchId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for BranchId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for BranchId {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl TryFrom<String> for BranchId {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        Self::validate_str(&value)?;
        Ok(Self(value))
    }
}

impl From<BranchId> for String {
    fn from(value: BranchId) -> Self {
        value.0
    }
}

/// Maximum UTF-8 byte length of a TOML/JSON configuration file read by daemons, gateways, or CLI.
pub const MAX_CONFIG_BYTES: usize = 256 * 1024;

/// Maximum byte length of a PEM-encoded TLS certificate, CA bundle, or private key file.
pub const MAX_PEM_BYTES: usize = 128 * 1024;

/// Maximum UTF-8 byte length of a single POSIX path component.
pub const MAX_POSIX_COMPONENT_BYTES: usize = 255;

/// Maximum ASCII byte length of a standard bucket label.
pub const MAX_BUCKET_NAME_BYTES: usize = 63;

/// Maximum ASCII byte length of a standard resource or URL path segment identifier.
pub const MAX_IDENTIFIER_BYTES: usize = 128;

/// Maximum ASCII byte length of an OCI repository name.
pub const MAX_REPO_NAME_BYTES: usize = 255;

/// Maximum ASCII byte length of a validated branch identifier.
pub const MAX_BRANCH_ID_BYTES: usize = 128;

/// Reject retired proxy address trust settings: edge-fronted listeners trust only
/// the verified Edge peer, not configured IPs or CIDRs.
pub fn reject_trusted_proxies(
    trusted_proxy_ips: &[std::net::IpAddr],
    trusted_proxy_cidrs: &[String],
    env_override_present: bool,
) -> Result<()> {
    if env_override_present || !trusted_proxy_ips.is_empty() || !trusted_proxy_cidrs.is_empty() {
        return Err(Error::InvalidArgument(
            "trusted proxy IPs/CIDRs are not supported on edge-fronted gateways; \
             forwarded headers are trusted only from PeerRole::Edge mTLS peers"
                .into(),
        ));
    }
    Ok(())
}

/// Trim surrounding whitespace and return `Some(trimmed)` when non-empty and within `max_bytes`.
pub fn trim_non_empty_max_len(raw: &str, max_bytes: usize) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > max_bytes {
        None
    } else {
        Some(trimmed)
    }
}

/// Validate that `value` is non-empty and has byte length `<= max_bytes`.
pub fn validate_non_empty_len(value: &str, max_bytes: usize, err: &'static str) -> Result<()> {
    if value.is_empty() || value.len() > max_bytes {
        return Err(Error::InvalidArgument(err.into()));
    }
    Ok(())
}

/// Validate that `value` has byte length `<= max_bytes` and contains no Unicode control characters.
pub fn validate_no_control_chars(value: &str, max_bytes: usize, err: &'static str) -> Result<()> {
    if value.len() > max_bytes || value.chars().any(char::is_control) {
        return Err(Error::InvalidArgument(err.into()));
    }
    Ok(())
}

/// Validate that `value` is non-empty, `<= max_bytes`, and contains no Unicode control characters.
pub fn non_empty_text(value: &str, max_bytes: usize, err: &'static str) -> Result<()> {
    if value.is_empty() {
        return Err(Error::InvalidArgument(err.into()));
    }
    validate_no_control_chars(value, max_bytes, err)
}

/// Validate that `value` has non-whitespace content, byte length `<= max_bytes`, and no control characters.
pub fn non_empty_trimmed_text(value: &str, max_bytes: usize, err: &'static str) -> Result<()> {
    if value.trim().is_empty() {
        return Err(Error::InvalidArgument(err.into()));
    }
    validate_no_control_chars(value, max_bytes, err)
}

/// Validate an ASCII identifier (`min_bytes..=max_bytes`, `[A-Za-z0-9._-]` plus `extra_allowed`
/// ASCII bytes, neither `"."` nor `".."`).
pub fn validate_identifier_with(
    id: &str,
    min_bytes: usize,
    max_bytes: usize,
    extra_allowed: &[u8],
    err: &'static str,
) -> Result<()> {
    if id.len() < min_bytes
        || id.len() > max_bytes
        || id == "."
        || id == ".."
        || !id.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'.' | b'_' | b'-')
                || extra_allowed.contains(&b)
        })
    {
        return Err(Error::InvalidArgument(err.into()));
    }
    Ok(())
}

/// Validate an ASCII identifier (`1..=max_bytes`, `[A-Za-z0-9._-]`, neither `"."` nor `".."`).
pub fn validate_identifier(id: &str, max_bytes: usize, err: &'static str) -> Result<()> {
    validate_identifier_with(id, 1, max_bytes, b"", err)
}

/// Validate a standard `1..=128`-byte URL path segment or resource identifier.
pub fn validate_segment_id(id: &str) -> Result<()> {
    validate_identifier(id, MAX_IDENTIFIER_BYTES, "invalid resource identifier")
}

/// Validate an object key has a valid byte length, is NUL-free, and has no `".."` path traversal segment.
pub fn object_key(key: &str, err: &'static str) -> Result<()> {
    if !is_valid_object_key_len(key.len())
        || key.contains('\0')
        || key.split('/').any(|seg| seg == "..")
    {
        return Err(Error::InvalidArgument(err.into()));
    }
    Ok(())
}

/// Validate a canonical object key with a valid byte length, no control characters, and no `".."` segment.
pub fn validate_object_key(key: &str) -> Result<()> {
    object_key(key, "invalid object key")?;
    if key.chars().any(char::is_control) {
        return Err(Error::InvalidArgument("invalid object key".into()));
    }
    Ok(())
}

/// Validate a shared POSIX-backed object key (bounded total byte length, each `/`-separated
/// component non-empty, `<= 255` bytes, NUL-free, and neither `"."` nor `".."`).
pub fn validate_posix_object_key(key: &str) -> Result<()> {
    if !is_valid_object_key_len(key.len())
        || key.split('/').any(|component| {
            component.is_empty()
                || component.len() > MAX_POSIX_COMPONENT_BYTES
                || matches!(component, "." | "..")
                || component.contains('\0')
        })
    {
        return Err(invalid_posix_object_key());
    }
    Ok(())
}

fn invalid_posix_object_key() -> Error {
    Error::InvalidArgument(
        format!(
            "shared keys require nonempty POSIX components, each <={MAX_POSIX_COMPONENT_BYTES} bytes, total <={MAX_OBJECT_KEY_BYTES}"
        )
        .into(),
    )
}

/// Validate a relative POSIX path (bounded total byte length, each `/`-separated component non-empty,
/// `<= 255` bytes, free of control characters, and neither `"."` nor `".."`).
pub fn validate_posix_rel_path(path: &str) -> Result<()> {
    validate_posix_object_key(path)?;
    if path.chars().any(char::is_control) {
        return Err(invalid_posix_object_key());
    }
    Ok(())
}

/// Validate a bucket label (`1..=63` ASCII `[a-z0-9.-]`).
pub fn validate_bucket_label(bucket: &str, err: &'static str) -> Result<()> {
    if bucket.is_empty()
        || bucket.len() > MAX_BUCKET_NAME_BYTES
        || !bucket
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
    {
        return Err(Error::InvalidArgument(err.into()));
    }
    Ok(())
}

/// Validate a canonical S3-compatible bucket name (`1..=63` ASCII `[a-z0-9.-]`).
pub fn validate_bucket_name(bucket: &str) -> Result<()> {
    validate_bucket_label(bucket, "invalid bucket name")
}

/// Validate an OCI repository name (`1..=255` ASCII `[a-z0-9._-/]`, no leading/trailing/empty
/// or dot-traversal segments).
pub fn oci_repo(repo: &str) -> Result<()> {
    if repo.is_empty()
        || repo.len() > MAX_REPO_NAME_BYTES
        || repo.starts_with('/')
        || repo.ends_with('/')
        || repo.contains("//")
        || repo
            .split('/')
            .any(|s| s.is_empty() || s == "." || s == "..")
        || !repo.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.' | b'/')
        })
    {
        return Err(Error::InvalidArgument("invalid OCI repository name".into()));
    }
    Ok(())
}

/// Validate a branch identifier (`1..=128` ASCII `[a-zA-Z0-9._/-]`, no leading/trailing/empty
/// or `.`/`..` path segments).
pub fn validate_branch_id(s: &str) -> Result<()> {
    if s.is_empty() || s.len() > MAX_BRANCH_ID_BYTES {
        return Err(Error::InvalidArgument(
            "branch_id must be 1..=128 ASCII bytes".into(),
        ));
    }
    if s.starts_with('/') || s.ends_with('/') || s.contains("//") {
        return Err(Error::InvalidArgument(
            "branch_id must not have leading, trailing, or consecutive '/'".into(),
        ));
    }
    if !s
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
    {
        return Err(Error::InvalidArgument(
            "branch_id must contain only ASCII [a-zA-Z0-9._/-]".into(),
        ));
    }
    for segment in s.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(Error::InvalidArgument(
                "branch_id must not contain empty, '.', or '..' segments".into(),
            ));
        }
    }
    Ok(())
}

fn ensure_finite_f32(value: f32) -> Result<f32> {
    if !value.is_finite() {
        return Err(Error::InvalidArgument(
            "vector elements must be finite f32 numbers".into(),
        ));
    }
    Ok(value)
}

/// Parse a JSON array slice into a dense `Vec<f32>`, rejecting non-numeric or non-finite values
/// (including `f64` values that overflow `f32`, such as `1e39`).
pub fn parse_f32_json_array(arr: &[serde_json::Value]) -> Result<Vec<f32>> {
    arr.iter()
        .map(|x| {
            let f = x.as_f64().ok_or(Error::InvalidArgument(
                "vector elements must be numbers".into(),
            ))?;
            ensure_finite_f32(f as f32)
        })
        .collect()
}

/// Parse a dense `Vec<f32>` from either a JSON array (`"[1.0, 2.0]"`) or a comma-separated list
/// (`"1.0,2.0"`), rejecting non-finite `f32` values (`NaN`, `inf`, `1e39`, etc.).
pub fn parse_f32_vec(raw: &str) -> Result<Vec<f32>> {
    let trimmed = raw.trim();
    if trimmed.starts_with('[') {
        let arr: Vec<serde_json::Value> = serde_json::from_str(trimmed)
            .map_err(|e| Error::invalid_input("invalid JSON dense vector", e))?;
        return parse_f32_json_array(&arr);
    }
    trimmed
        .split(',')
        .map(|s| {
            let v = s
                .trim()
                .parse::<f32>()
                .map_err(|e| Error::invalid_input("invalid float in dense vector", e))?;
            ensure_finite_f32(v)
        })
        .collect()
}

/// Zero-allocation serde marker that rejects any unconsumed keys after `#[serde(flatten)]`.
///
/// Serde forbids combining `#[serde(deny_unknown_fields)]` directly with `#[serde(flatten)]`
/// and ignores `deny_unknown_fields` on flattened sub-structs. Placing a `#[serde(flatten)]`
/// field of this type as the final field of a private deserialization wrapper restores strict
/// unknown-field rejection for JSON, TOML, and other serde formats.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RejectUnknownFields;

impl<'de> serde::Deserialize<'de> for RejectUnknownFields {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = RejectUnknownFields;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("no unknown fields")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                if let Some(key) = map.next_key::<String>()? {
                    return Err(serde::de::Error::custom(format!("unknown field `{key}`")));
                }
                Ok(RejectUnknownFields)
            }
        }
        deserializer.deserialize_map(Visitor)
    }
}

/// Declare a public `Serialize + Deserialize` struct that combines `#[serde(flatten)]`
/// with strict unknown-field rejection via [`RejectUnknownFields`].
#[macro_export]
macro_rules! deny_unknown_flattened {
    (
        $(#[$meta:meta])*
        $vis:vis struct $name:ident ($wire:ident, $wire_str:literal) {
            $(
                $(#[$sattr:meta])*
                @field $(#[$wattr:meta])*
                $fvis:vis $field:ident : $fty:ty
            ),* $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
        #[serde(from = $wire_str)]
        $vis struct $name {
            $(
                $(#[$sattr])*
                $fvis $field : $fty,
            )*
        }

        #[derive(serde::Deserialize)]
        struct $wire {
            $(
                $(#[$wattr])*
                $field : $fty,
            )*
            #[serde(flatten)]
            _deny_unknown: $crate::validation::RejectUnknownFields,
        }

        impl From<$wire> for $name {
            fn from(w: $wire) -> Self {
                Self {
                    $( $field: w.$field, )*
                }
            }
        }
    };
}
