//! Stack branch keys and attributes.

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
    pub(super) const MEMBERS_JSON: &str = "members_json";
    pub(super) const SHARD_CUTS_JSON: &str = "shard_cuts_json";
    pub const CREATION_TOKEN: &str = "creation_token";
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
