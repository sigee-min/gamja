//! Canonical email validation and `allowed_email_domains` allowlist matching.
//!
//! Empty allowlist = allow all valid email domains (`*`). Non-empty allowlists enforce exact
//! domain (`company.com`) or wildcard subdomain (`*.corp.kr`) matching on the canonicalized
//! ASCII domain after the single `@`, rejecting punycode tricks, CRLF/NUL, and multi-`@`.

pub use contracts::directory::{canonicalize_domain, canonicalize_email};
use model::Result;

/// Canonicalize an allowlist domain pattern (`company.com` or `*.corp.kr`).
pub fn canonicalize_domain_pattern(raw: &str) -> Result<String> {
    let lower = raw.trim().to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("*.") {
        let canon = canonicalize_domain(rest)?;
        Ok(format!("*.{canon}"))
    } else {
        canonicalize_domain(&lower)
    }
}

/// Check whether `email` is permitted by `allowed_domains`.
///
/// Empty `allowed_domains` allows all syntactically valid emails (`*`).
pub fn is_email_allowed(email: &str, allowed_domains: &[String]) -> Result<bool> {
    let (_canon, domain) = canonicalize_email(email)?;
    if allowed_domains.is_empty() {
        return Ok(true);
    }
    for pat in allowed_domains {
        let canon_pat = canonicalize_domain_pattern(pat)?;
        if let Some(suffix) = canon_pat.strip_prefix("*.") {
            if domain.len() > suffix.len()
                && domain.ends_with(suffix)
                && domain.as_bytes()[domain.len() - suffix.len() - 1] == b'.'
            {
                return Ok(true);
            }
        } else if domain == canon_pat {
            return Ok(true);
        }
    }
    Ok(false)
}

