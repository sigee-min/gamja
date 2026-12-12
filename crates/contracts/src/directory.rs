//! Email identity shared by SCIM and the IdP directory.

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
