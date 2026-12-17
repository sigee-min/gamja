use crate::idp::types::{UserRecord, UserStatus};
use serde::Serialize;
use std::collections::BTreeMap;

// Keep the creation response independent of credentials added to the durable record.
#[derive(Serialize)]
pub(super) struct CreatedUser<'a> {
    tenant: &'a str,
    user_id: &'a str,
    email: &'a str,
    email_verified: bool,
    email_verified_at_ms: Option<u64>,
    principal_tags: &'a BTreeMap<String, String>,
    transitive_tag_keys: &'a [String],
    status: UserStatus,
    created_at_ms: u64,
    updated_at_ms: u64,
}

pub(super) fn public_view(user: &UserRecord) -> CreatedUser<'_> {
    CreatedUser {
        tenant: &user.tenant,
        user_id: &user.user_id,
        email: &user.email,
        email_verified: user.email_verified,
        email_verified_at_ms: user.email_verified_at_ms,
        principal_tags: &user.principal_tags,
        transitive_tag_keys: &user.transitive_tag_keys,
        status: user.status,
        created_at_ms: user.created_at_ms,
        updated_at_ms: user.updated_at_ms,
    }
}

