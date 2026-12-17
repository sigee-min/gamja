#![forbid(unsafe_code)]
//! Canonical AWS-standard 20-character access-key formatting and grammar validation.

use model::{Error, Result};

pub(crate) const ACCESS_KEY_PREFIX_LEN: usize = 4;
pub(crate) const ACCESS_KEY_RANDOM_BYTES: usize = 8;
pub(crate) const ACCESS_KEY_LEN: usize = ACCESS_KEY_PREFIX_LEN + ACCESS_KEY_RANDOM_BYTES * 2;

/// Access-key kind distinguishing static IAM keys (`AKIA`) and temporary STS keys (`ASIA`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AccessKeyKind {
    Static,
    Sts,
}

impl AccessKeyKind {
    pub(crate) const fn prefix(self) -> &'static str {
        match self {
            Self::Static => "AKIA",
            Self::Sts => "ASIA",
        }
    }
}

const _: () = {
    assert!(AccessKeyKind::Static.prefix().len() == ACCESS_KEY_PREFIX_LEN);
    assert!(AccessKeyKind::Sts.prefix().len() == ACCESS_KEY_PREFIX_LEN);
};

/// Validated AWS-standard 20-character access key (`<4-char prefix>` + 16 uppercase hex chars).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AccessKey<'a>(&'a str);

impl<'a> AccessKey<'a> {
    /// Parses `raw` if and only if it matches `kind.prefix()` followed by 16 uppercase ASCII hex
    /// characters (total length `20`).
    pub(crate) fn parse(kind: AccessKeyKind, raw: &'a str) -> Option<Self> {
        let suffix = raw.strip_prefix(kind.prefix())?;
        if raw.len() == ACCESS_KEY_LEN
            && suffix
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase())
        {
            Some(Self(raw))
        } else {
            None
        }
    }

    /// Formats the storage record key by prepending `namespace_prefix` to the validated access key.
    pub(crate) fn storage_key(self, namespace_prefix: &str) -> String {
        format!("{namespace_prefix}{}", self.0)
    }

    /// Formats a deterministic access key from `kind` and 8 random bytes as uppercase hex.
    pub(crate) fn format(kind: AccessKeyKind, random: &[u8; ACCESS_KEY_RANDOM_BYTES]) -> String {
        let hex = model::hex::encode(random).to_ascii_uppercase();
        format!("{}{hex}", kind.prefix())
    }

    /// Generates a new random access key for `kind` using the OS CSPRNG.
    pub(crate) fn generate(kind: AccessKeyKind) -> Result<String> {
        let mut random = [0u8; ACCESS_KEY_RANDOM_BYTES];
        getrandom::fill(&mut random).map_err(Error::backend)?;
        Ok(Self::format(kind, &random))
    }
}

