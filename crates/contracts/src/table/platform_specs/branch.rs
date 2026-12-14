//! Canonical `_gamja.branch.*` platform table names, keys, and specifications.

use super::{
    AttributeType, EnsurePlatformTableSpec, GlobalSecondaryIndex, KeySchema, PlatformService,
    Projection, key_attr, spec,
};

pub const BRANCH_RESTORE_POINTS_TABLE: &str = "_gamja.branch.restore_points";

/// Canonical stack branch registry table (`_gamja.branch.stacks`).
pub const BRANCH_STACKS_TABLE: &str = "_gamja.branch.stacks";

/// Synchronous GSI indexing stack rows by `(account, stack_name)` for `O(log N + K)` listing.
pub const BRANCH_STACKS_BY_ACCOUNT_INDEX: &str = "by_account";

/// Synchronous GSI indexing stack rows by `(state, updated_at_ms)` for `O(log N + K)` reconcile.
pub const BRANCH_STACKS_BY_STATE_INDEX: &str = "by_state";

/// Canonical attribute names for `_gamja.branch.stacks`.
pub mod attrs {
    pub const PK: &str = "pk";
    pub const ACCOUNT: &str = "account";
    pub const STACK_NAME: &str = "stack_name";
    pub const STACK_ID: &str = "stack_id";
    pub const AS_OF_MS: &str = "as_of_ms";
    pub const STATE: &str = "state";
    pub const ANCHORED_COUNT: &str = "anchored_count";
    pub const CUTS_PUBLISHED: &str = "cuts_published";
    pub const STEP: &str = "step";
    pub const UPDATED_AT_MS: &str = "updated_at_ms";
    pub const CREATED_AT_MS: &str = "created_at_ms";
    pub const ROW_ETAG: &str = "row_etag";
    pub const LEASE_EPOCH: &str = "lease_epoch";
    pub const OWNER_PRINCIPAL: &str = "owner_principal";
    pub const REGION: &str = "region";
    pub const MEMBERS_JSON: &str = "members_json";
    pub const SHARD_CUTS_JSON: &str = "shard_cuts_json";
    pub const ERROR: &str = "error";
}

/// Immutable stack records omit both GSI keys. Their slash-free keys cannot
/// collide with a named checkpoint, even across stack reincarnations.
#[derive(Clone, Copy)]
pub enum StackPlanPart {
    Members,
    Cuts,
}

impl StackPlanPart {
    pub fn pk(self, stack_id: &str) -> String {
        format!("{}:{stack_id}", self.attribute())
    }

    pub fn attribute(self) -> &'static str {
        match self {
            Self::Members => attrs::MEMBERS_JSON,
            Self::Cuts => attrs::SHARD_CUTS_JSON,
        }
    }
}

/// Canonical primary key for `_gamja.branch.stacks`: `{account}/{stack_name}`.
#[inline]
pub fn branch_stack_pk(account: &str, stack_name: &str) -> String {
    format!("{account}/{stack_name}")
}

/// Canonical `_gamja.branch.stacks` platform table specification.
///
/// The checkpoint is keyed by `pk = "{account}/{stack_name}"` (`S`).
/// Two synchronous GSIs provide `O(log N + K)` access without full-table scans:
/// - `by_account`: `pk = account (S)`, `sk = stack_name (S)` -> `list(prefix, page)`
/// - `by_state`: `pk = state (S)`, `sk = updated_at_ms (N)` -> reconcile stuck `Creating`/`Deleting`
pub fn branch_stacks_spec() -> EnsurePlatformTableSpec {
    spec(
        PlatformService::Branch,
        BRANCH_STACKS_TABLE,
        (attrs::PK, AttributeType::String),
        None,
        vec![
            GlobalSecondaryIndex {
                name: BRANCH_STACKS_BY_ACCOUNT_INDEX.to_owned(),
                key_schema: KeySchema {
                    partition_key: key_attr(attrs::ACCOUNT, AttributeType::String),
                    sort_key: Some(key_attr(attrs::STACK_NAME, AttributeType::String)),
                },
                projection: Projection::All,
            },
            GlobalSecondaryIndex {
                name: BRANCH_STACKS_BY_STATE_INDEX.to_owned(),
                key_schema: KeySchema {
                    partition_key: key_attr(attrs::STATE, AttributeType::String),
                    sort_key: Some(key_attr(attrs::UPDATED_AT_MS, AttributeType::Number)),
                },
                projection: Projection::All,
            },
        ],
        None,
    )
}

/// Complete ordered set of `_gamja.branch.*` platform table specifications.
pub fn branch_platform_table_specs() -> Vec<EnsurePlatformTableSpec> {
    vec![
        branch_stacks_spec(),
        spec(
            PlatformService::Branch,
            BRANCH_RESTORE_POINTS_TABLE,
            (attrs::PK, AttributeType::String),
            Some(("name", AttributeType::String)),
            vec![],
            Some("expires_at"),
        ),
    ]
}
