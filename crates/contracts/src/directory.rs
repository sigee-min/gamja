//! Shared storage contract for SCIM and the IdP directory.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

use model::{Error, Result};

/// Parse and canonicalize an email address (`local@domain`).
///
/// Rejects whitespace, control chars, CRLF, missing/multiple `@`, non-ASCII domains,
/// trailing dots, and invalid DNS labels.
pub fn canonicalize_email(raw: &str) -> Result<(String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 320 || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err(Error::InvalidArgument(
            "email address contains invalid length or control characters".into(),
        ));
    }
    let (local, domain) = trimmed
        .split_once('@')
        .ok_or_else(|| Error::InvalidArgument("email address must contain '@'".into()))?;
    if local.is_empty() || local.len() > 64 || domain.contains('@') {
        return Err(Error::InvalidArgument(
            "invalid email local part or multiple '@' characters".into(),
        ));
    }
    let canon_domain = canonicalize_domain(domain)?;
    let canon_email = format!("{local}@{canon_domain}");
    Ok((canon_email, canon_domain))
}

fn validate_domain_label(label: &str) -> Result<()> {
    let bytes = label.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 63
        || bytes[0] == b'-'
        || bytes[bytes.len() - 1] == b'-'
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    {
        return Err(Error::InvalidArgument("invalid email domain label".into()));
    }
    Ok(())
}

/// Canonicalize a concrete DNS domain (lowercase ASCII, no punycode `xn--`, no trailing dot).
pub fn canonicalize_domain(raw: &str) -> Result<String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower.is_empty()
        || lower.len() > 253
        || lower.starts_with('.')
        || lower.ends_with('.')
        || !lower.is_ascii()
        || !lower.contains('.')
    {
        return Err(Error::InvalidArgument("invalid email domain".into()));
    }
    for label in lower.split('.') {
        if label.starts_with("xn--") {
            return Err(Error::InvalidArgument(
                "punycode email domains are disallowed".into(),
            ));
        }
        validate_domain_label(label)?;
    }
    Ok(lower)
}

/// Mutable view of the email fields committed together in a directory USER row.
pub struct DirectoryEmail<'a> {
    pub address: &'a mut String,
    pub verified: &'a mut bool,
    pub verified_at_ms: &'a mut Option<u64>,
    pub pending: &'a mut Option<String>,
    pub challenge: &'a mut Option<[u8; 16]>,
}

impl DirectoryEmail<'_> {
    /// An empty address denotes removal. Only the domain is case insensitive.
    pub fn replace(&mut self, next: &str) -> Result<()> {
        let canonical = if next.is_empty() {
            String::new()
        } else {
            canonicalize_email(next)?.0
        };
        if !canonical.is_empty()
            && (*self.address == canonical
                || canonicalize_email(self.address).is_ok_and(|(old, _)| old == canonical))
        {
            *self.address = canonical;
            return Ok(());
        }
        *self.address = canonical;
        *self.verified = false;
        *self.verified_at_ms = None;
        *self.pending = None;
        *self.challenge = None;
        Ok(())
    }

    /// Bind the existing token salt in the USER row, so even an A -> B -> A
    /// change cannot revive an unexpired token in the separate tokens table.
    pub fn issue(&mut self, target: &str, salt: [u8; 16]) {
        *self.pending = (target != self.address).then(|| target.to_owned());
        *self.challenge = Some(salt);
    }

    pub fn confirm(&mut self, target: &str, salt: [u8; 16], at_ms: u64) -> Result<()> {
        if *self.challenge != Some(salt)
            || target.is_empty()
            || self.pending.as_deref().unwrap_or(self.address) != target
        {
            return Err(Error::Unauthorized);
        }
        *self.address = target.to_owned();
        *self.verified = true;
        *self.verified_at_ms = Some(at_ms);
        *self.pending = None;
        *self.challenge = None;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UserStatus {
    Active,
    Suspended,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyCredential {
    pub credential_id_b64: String,
    pub alg: String,
    pub pubkey_b64: String,
    pub sign_count: u32,
    pub rp_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserRow<S = UserStatus> {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub membership_id: Option<[u8; 16]>,
    pub tenant: String,
    pub user_id: String,
    pub email: String,
    pub email_verified: bool,
    #[serde(deserialize_with = "Option::deserialize")]
    pub email_verified_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_challenge: Option<[u8; 16]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub totp_sealed_b64: Option<String>,
    pub passkeys: Vec<PasskeyCredential>,
    pub principal_tags: BTreeMap<String, String>,
    pub transitive_tag_keys: Vec<String>,
    pub status: S,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scim_groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scim_roles: Vec<String>,
    pub revocation_gen: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupRow {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub membership_id: Option<[u8; 16]>,
    pub tenant: String,
    pub group_name: String,
    pub principal_tags: BTreeMap<String, String>,
    pub created_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<String>,
    pub updated_at_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scim_members: Vec<GroupMember>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupMember {
    pub value: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub display: Option<String>,
}

impl<S> UserRow<S> {
    pub fn directory_email(&mut self) -> DirectoryEmail<'_> {
        DirectoryEmail {
            address: &mut self.email,
            verified: &mut self.email_verified,
            verified_at_ms: &mut self.email_verified_at_ms,
            pending: &mut self.pending_email,
            challenge: &mut self.email_challenge,
        }
    }
}

pub fn primary_key(kind: &str, tenant: &str, id: &str) -> String {
    format!("{kind}#{tenant}#{id}")
}

pub fn index_key(tenant: &str, value: &str) -> String {
    format!("{tenant}#{value}")
}

pub fn lookup_external(value: &str) -> String {
    format!("SCIM_LOOKUP#EXT#{value}")
}
pub fn lookup_name(value: &str) -> String {
    format!("SCIM_LOOKUP#UNAME#{value}")
}
pub fn lookup_email(value: &str) -> String {
    format!("SCIM_LOOKUP#EMAIL#{value}")
}

/// Canonical `SCIM_LOOKUP#*` partition keys for a `_gamja.idp.directory` user row.
///
/// Shared by both `crates/auth` (`IdpDirectoryStore`) and `crates/id-vault` (`DirectoryService`)
/// so every writer maintains the exact same strongly consistent base-table lookup index.
pub fn scim_lookup_pks_for(
    tenant: &str,
    user_id: &str,
    external_id: Option<&str>,
    user_name: Option<&str>,
    email: &str,
) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    if tenant != "root" {
        return keys;
    }
    if let Some(ext) = external_id.filter(|s| !s.is_empty()) {
        keys.insert(lookup_external(ext));
    }
    let effective_user_name = user_name
        .filter(|s| !s.is_empty())
        .or_else(|| (!email.is_empty()).then_some(email))
        .unwrap_or(user_id);
    if !effective_user_name.is_empty() {
        keys.insert(lookup_name(effective_user_name));
    }
    if !email.is_empty() {
        keys.insert(lookup_email(email));
    }
    keys
}

#[test]
fn group_member_requires_nullable_display() {
    crate::test_support::assert_required_keys(
        &GroupMember {
            value: "member".into(),
            display: Some("Member".into()),
        },
        &[],
        &["display"],
    );
}

#[test]
fn directory_rows_reject_unknown_fields() {
    let user = UserRow {
        membership_id: None,
        tenant: "root".into(),
        user_id: "alice".into(),
        email: "alice@example.test".into(),
        email_verified: true,
        email_verified_at_ms: Some(1),
        pending_email: None,
        email_challenge: None,
        password_hash: Some("hash".into()),
        totp_sealed_b64: None,
        passkeys: Vec::new(),
        principal_tags: BTreeMap::new(),
        transitive_tag_keys: Vec::new(),
        status: UserStatus::Active,
        created_at_ms: 1,
        updated_at_ms: 1,
        external_id: None,
        user_name: Some("alice".into()),
        display_name: None,
        scim_groups: Vec::new(),
        scim_roles: Vec::new(),
        revocation_gen: 0,
    };
    let mut bad_user = serde_json::to_value(&user).unwrap();
    bad_user["future_private"] = serde_json::json!("opaque");
    assert!(serde_json::from_value::<UserRow>(bad_user).is_err());

    let group = GroupRow {
        membership_id: None,
        tenant: "root".into(),
        group_name: "ops".into(),
        principal_tags: BTreeMap::new(),
        created_at_ms: 1,
        group_id: Some("grp_1".into()),
        external_id: None,
        updated_at_ms: 1,
        scim_members: Vec::new(),
    };
    let mut bad_group = serde_json::to_value(&group).unwrap();
    bad_group["future_private"] = serde_json::json!("opaque");
    assert!(serde_json::from_value::<GroupRow>(bad_group).is_err());
}
