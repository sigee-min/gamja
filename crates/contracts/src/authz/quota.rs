//! SaaS-scale authz quotas and namespace/entity name validators.

use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// Default SaaS-scale maximum tenant namespaces (`0` = unlimited).
pub const DEFAULT_MAX_NAMESPACES: u64 = 65_536;
/// Default maximum managed policies per namespace.
pub const DEFAULT_MAX_POLICIES_PER_NAMESPACE: u64 = 4_096;
/// Default maximum roles per namespace.
pub const DEFAULT_MAX_ROLES_PER_NAMESPACE: u64 = 4_096;
/// Default and maximum cursor-paginated list page size.
pub const MAX_AUTHZ_LIST_PAGE_SIZE: usize = 1_000;

/// Zero leaves entity counts unlimited, including during paged discovery.
pub const fn reached(limit: u64, count: u64) -> bool {
    limit != 0 && count >= limit
}

/// Configurable storage quotas for cluster/tenant authz entities.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthzQuotas {
    /// Maximum namespaces (`0` = unlimited, default `65_536`).
    pub max_namespaces: u64,
    /// Maximum managed policies per namespace (`0` = unlimited, default `4_096`).
    pub max_policies_per_namespace: u64,
    /// Maximum roles per namespace (`0` = unlimited, default `4_096`).
    pub max_roles_per_namespace: u64,
    /// Maximum page size for cursor-paginated list endpoints (`1..=1_000`).
    pub max_list_page_size: usize,
}

impl Default for AuthzQuotas {
    fn default() -> Self {
        Self {
            max_namespaces: DEFAULT_MAX_NAMESPACES,
            max_policies_per_namespace: DEFAULT_MAX_POLICIES_PER_NAMESPACE,
            max_roles_per_namespace: DEFAULT_MAX_ROLES_PER_NAMESPACE,
            max_list_page_size: MAX_AUTHZ_LIST_PAGE_SIZE,
        }
    }
}

impl AuthzQuotas {
    /// Validate quota bounds.
    pub fn validate(&self) -> Result<()> {
        if self.max_list_page_size == 0 || self.max_list_page_size > MAX_AUTHZ_LIST_PAGE_SIZE {
            return Err(Error::InvalidArgument(
                "authz max_list_page_size must be within 1..=1000".into(),
            ));
        }
        Ok(())
    }
}

/// Validate a Gamja authz namespace (`"root"` or `[a-z0-9-]{1,63}`).
pub fn validate_namespace(ns: &str) -> Result<()> {
    if ns == "root" {
        return Ok(());
    }
    if ns.is_empty()
        || ns.len() > 63
        || !ns
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(Error::InvalidArgument(
            "namespace must be 'root' or match [a-z0-9-]{1,63}".into(),
        ));
    }
    Ok(())
}

/// Validate an IAM policy or role entity name (`1..=128` `[a-zA-Z0-9+=,.@_-]`, non-`.`/`..`).
pub fn validate_entity_name(name: &str, kind: &'static str) -> Result<()> {
    if name.is_empty()
        || name.len() > 128
        || name == "."
        || name == ".."
        || !name.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'+' | b'=' | b',' | b'.' | b'@' | b'_' | b'-')
        })
    {
        return Err(Error::InvalidArgument(
            format!("invalid authz {kind} name").into(),
        ));
    }
    Ok(())
}

/// Validate an authz managed policy name.
pub fn validate_policy_name(name: &str) -> Result<()> {
    validate_entity_name(name, "policy")
}

/// Validate an authz role name.
pub fn validate_role_name(name: &str) -> Result<()> {
    validate_entity_name(name, "role")
}
