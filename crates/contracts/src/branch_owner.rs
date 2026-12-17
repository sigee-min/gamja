//! Canonical branch ownership identity.

use crate::authz::Principal;
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};

/// Maximum UTF-8 byte length of a validated [`BranchOwner`] canonical principal string.
pub const MAX_BRANCH_OWNER_BYTES: usize = 512;

/// A qualified owner has two bounded identity tokens, an IAM namespace,
/// a subject discriminator and a version.
pub const MAX_QUALIFIED_OWNER_BYTES: usize = MAX_BRANCH_OWNER_BYTES * 2 + 63 + 24;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum SubjectKind {
    Subject,
    Session,
    User,
    LocalAdmin,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BranchOwner {
    issuer: String,
    account_id: String,
    subject_kind: SubjectKind,
    subject_id: String,
}

impl BranchOwner {
    fn qualified(issuer: &str, account: &str, kind: SubjectKind, id: &str) -> Result<Self> {
        Self::validate_str(issuer)?;
        crate::authz::validate_namespace(account)?;
        Self::validate_str(id)?;
        Ok(Self {
            issuer: issuer.into(),
            account_id: account.into(),
            subject_kind: kind,
            subject_id: id.into(),
        })
    }

    /// Only the checked local administrator session has this identity.
    pub fn local_admin() -> Self {
        Self {
            issuer: "local".into(),
            account_id: "root".into(),
            subject_kind: SubjectKind::LocalAdmin,
            subject_id: "admin".into(),
        }
    }

    pub fn subject_id(&self) -> &str {
        &self.subject_id
    }
    pub fn account_id(&self) -> &str {
        &self.account_id
    }
    pub fn owns(&self, actor: &Self) -> bool {
        self == actor
    }

    pub fn parse(input: impl AsRef<str>) -> Result<Self> {
        let invalid = || Error::InvalidArgument("invalid qualified branch owner".into());
        let mut fields = input.as_ref().split(' ');
        let (Some("v1"), Some(issuer), Some(account), Some(kind), Some(id), None) = (
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
            fields.next(),
        ) else {
            return Err(invalid());
        };
        let kind = match kind {
            "sub" => SubjectKind::Subject,
            "session" => SubjectKind::Session,
            "user" => SubjectKind::User,
            "admin" if (issuer, account, id) == ("local", "root", "admin") => {
                SubjectKind::LocalAdmin
            }
            _ => return Err(invalid()),
        };
        Self::qualified(issuer, account, kind, id)
    }

    pub fn encode(&self) -> String {
        let kind = match self.subject_kind {
            SubjectKind::Subject => "sub",
            SubjectKind::Session => "session",
            SubjectKind::User => "user",
            SubjectKind::LocalAdmin => "admin",
        };
        format!(
            "v1 {} {} {kind} {}",
            self.issuer, self.account_id, self.subject_id
        )
    }

    /// Validate a candidate canonical branch owner string without allocating.
    pub fn validate_str(s: &str) -> Result<()> {
        if s.is_empty() {
            return Err(Error::InvalidArgument(
                "branch owner must not be empty".into(),
            ));
        }
        if s.len() > MAX_BRANCH_OWNER_BYTES {
            return Err(Error::InvalidArgument(
                format!("branch owner exceeds {MAX_BRANCH_OWNER_BYTES} bytes").into(),
            ));
        }
        if s.eq_ignore_ascii_case("anonymous") {
            return Err(Error::InvalidArgument(
                "branch owner must not be anonymous".into(),
            ));
        }
        if s.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(Error::InvalidArgument(
                "branch owner must not contain control or whitespace characters".into(),
            ));
        }
        Ok(())
    }
}

impl Serialize for BranchOwner {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.encode())
    }
}

impl<'de> Deserialize<'de> for BranchOwner {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(serde::de::Error::custom)
    }
}

impl TryFrom<&Principal> for BranchOwner {
    type Error = Error;
    fn try_from(principal: &Principal) -> Result<Self> {
        if !principal.is_authenticated() {
            return Err(Error::Unauthorized);
        }
        let issuer = principal.issuer().ok_or(Error::Unauthorized)?;
        let (kind, id) = if let Some(sub) = principal.sub() {
            (SubjectKind::Subject, sub)
        } else if let Some(name) = principal.role_session_name() {
            (SubjectKind::Session, name)
        } else {
            (SubjectKind::User, principal.userid())
        };
        Self::qualified(issuer, principal.namespace(), kind, id)
    }
}

impl FromStr for BranchOwner {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl fmt::Display for BranchOwner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode())
    }
}

