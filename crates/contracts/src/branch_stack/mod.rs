//! Stack Branch Registry contracts, saga DTOs, typed errors, IAM requirements, and ULID helpers.
//!
//! Single Source of Truth for Phase A1 multi-resource stack branches (`_gamja.branch.stacks`).

use crate::{
    Ulid,
    authz::Arn,
    branch::{AsOfPoint, BranchId, BranchOwner},
    iam_actions::{branch as branch_act, dynamodb, gamjavector, kvstore, rds_data, s3},
};
use model::Error;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fmt, future::Future};

mod operations;
mod request;
pub use operations::*;

const MAX_RESOURCE_BYTES: usize = 255;

/// Maximum byte length for a user-supplied stack branch name.
pub const MAX_STACK_NAME_LEN: usize = 128;

/// Maximum byte length for a caller-supplied creation idempotency token.
pub const MAX_CREATION_TOKEN_LEN: usize = 128;

/// Maximum number of resource members in a single stack branch.
pub const MAX_STACK_MEMBERS: usize = 64;

/// Default page size for `StackBranchPort::list`.
pub const DEFAULT_STACK_PAGE_LIMIT: u32 = 100;

/// Maximum page size for `StackBranchPort::list`.
pub const MAX_STACK_PAGE_LIMIT: u32 = 500;

/// Lease duration (ms) after which a stuck `Creating` or `Deleting` stack saga is resumable.
pub const STACK_SAGA_LEASE_MS: u64 = 15_000;

macro_rules! string_enum {
    ($(#[$meta:meta])* pub enum $name:ident ($err:ident, $msg:literal) {
        $($variant:ident => $text:literal,)+
    }) => {
        $(#[$meta])*
        pub enum $name {
            $(#[serde(rename = $text)] $variant,)+
        }
        impl $name {
            /// Canonical string representation matching the Serde name.
            #[inline]
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $text,)+ }
            }
            /// Parses a canonical string representation (case-sensitive).
            pub fn parse(raw: &str) -> StackBranchResult<Self> {
                match raw {
                    $($text => Ok(Self::$variant),)+
                    _ => Err(StackBranchError::$err(format!(concat!($msg, " '{0}'"), raw))),
                }
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(self.as_str())
            }
        }
    };
}

string_enum! {
    /// Resource service kind participating in a stack branch.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
    pub enum MemberService(InvalidArgument, "unknown stack member service") {
        S3 => "s3",
        Table => "table",
        Vector => "vector",
        Rdb => "rdb",
        Kv => "kv",
    }
}

string_enum! {
    /// Lifecycle state of a stack branch row in `_gamja.branch.stacks`.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
    pub enum StackState(Internal, "corrupt stack state") {
        Creating => "Creating",
        Merging => "Merging",
        RollingBack => "RollingBack",
        Ready => "Ready",
        Compensating => "Compensating",
        Deleting => "Deleting",
        Failed => "Failed",
    }
}

/// Caller specification for a single resource member to include in a stack branch.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemberSpec {
    #[serde(deserialize_with = "request::service")]
    pub service: MemberService,
    #[serde(deserialize_with = "request::string::<_, MAX_RESOURCE_BYTES>")]
    pub resource: String,
}

impl MemberSpec {
    pub fn new(service: MemberService, resource: impl Into<String>) -> Self {
        Self {
            service,
            resource: resource.into(),
        }
    }

    /// Validates syntax and rejects reserved `_gamja.` platform resources.
    pub fn validate(&self) -> StackBranchResult<()> {
        if self.resource.is_empty()
            || self.resource.len() > MAX_RESOURCE_BYTES
            || self.resource.chars().any(char::is_control)
            || self.resource.contains('/')
            || matches!(self.resource.as_str(), "." | "..")
        {
            return Err(StackBranchError::InvalidArgument(
                "invalid stack member resource name".into(),
            ));
        }
        if matches!(self.service, MemberService::Table | MemberService::Vector)
            && self.resource.starts_with("_gamja.")
        {
            return Err(StackBranchError::InvalidArgument(
                "platform tables cannot be included in a user stack branch".into(),
            ));
        }
        Ok(())
    }
}

/// Evidence committed on the owning shard before a latest-cut vector becomes visible.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackCutProof {
    pub sampling_epoch: u64,
    pub leadership_term: u64,
    pub approval_order: u64,
    pub approval_sequences: [u64; 2],
    pub store_generation: u64,
}

/// Durable per-shard snapshot cut persisted during stack anchoring so recovery never
/// substitutes a later generation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackShardCut {
    /// Timestamp cuts resolve through the timestamp index. Latest cuts require a proof.
    pub latest: bool,
    pub proof: Option<StackCutProof>,
    pub shard_id: u32,
    pub anchored: bool,
    pub base_generation: u64,
    pub base_timestamp_ms: u64,
}

/// Materialized member branch entry stored inside a stack branch row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackMember {
    pub service: MemberService,
    pub resource: String,
    pub shard_id: u32,
    pub resource_id: String,
    pub branch_id: BranchId,
    pub base_timestamp_ms: u64,
    pub base_generation: u64,
}

/// Canonical stack branch record returned by [`StackBranchPort`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackRef {
    pub stack_id: String,
    pub name: String,
    pub account: String,
    pub region: String,
    pub arn: String,
    pub as_of_ms: u64,
    pub state: StackState,
    pub step: u32,
    pub members: Vec<StackMember>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    /// Audit label only. Legacy checkpoints have no qualified owner.
    pub owner_principal: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<BranchOwner>,
    pub error: Option<String>,
}

impl StackRef {
    pub fn qualified_owner(&self) -> StackBranchResult<&BranchOwner> {
        self.owner
            .as_ref()
            .filter(|owner| owner.account_id() == self.account)
            .ok_or_else(|| StackBranchError::Unauthorized("unresolved stack owner".into()))
    }
}

/// Caller identity for audit metadata and account and region for IAM and registry scoping.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackAuthContext {
    pub owner: BranchOwner,
    pub principal: String,
    pub account: String,
    pub region: String,
}

impl StackAuthContext {
    pub fn new(
        principal: impl Into<String>,
        owner: BranchOwner,
        region: impl Into<String>,
    ) -> Self {
        Self {
            principal: principal.into(),
            account: owner.account_id().to_owned(),
            owner,
            region: region.into(),
        }
    }

    pub fn validate(&self) -> StackBranchResult<()> {
        if self.principal.is_empty() || self.owner.account_id() != self.account {
            return Err(StackBranchError::Unauthorized(
                "invalid caller identity or account".into(),
            ));
        }
        if self.account.contains('/') || self.account.chars().any(char::is_control) {
            return Err(StackBranchError::InvalidArgument(
                "invalid caller account".into(),
            ));
        }
        Ok(())
    }
}

/// Request to create a point-in-time stack branch across multiple resources.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateStackReq {
    #[serde(deserialize_with = "request::string::<_, MAX_STACK_NAME_LEN>")]
    pub name: String,
    #[serde(deserialize_with = "request::members")]
    pub members: Vec<MemberSpec>,
    #[serde(deserialize_with = "request::as_of")]
    pub as_of: AsOfPoint,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "request::opt_string::<_, MAX_CREATION_TOKEN_LEN>"
    )]
    pub creation_token: Option<String>,
}

/// Request to delete a stack branch, optionally conditional on its server-minted `stack_id`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteStackReq {
    #[serde(deserialize_with = "request::string::<_, MAX_STACK_NAME_LEN>")]
    pub name: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "request::opt_string::<_, MAX_STACK_NAME_LEN>"
    )]
    pub expected_stack_id: Option<String>,
}

impl DeleteStackReq {
    pub fn by_name(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            expected_stack_id: None,
        }
    }

    pub fn expected(name: impl Into<String>, stack_id: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            expected_stack_id: Some(stack_id.into()),
        }
    }

    pub fn validate(&self) -> StackBranchResult<()> {
        validate_stack_name(&self.name)?;
        if let Some(expected) = &self.expected_stack_id {
            validate_token_id(expected, "expected stack_id")?;
        }
        Ok(())
    }
}

/// Convert a public stack selector to its optional historical timestamp.
/// Persisted per-shard generations are internal replay coordinates.
pub fn stack_timestamp(point: AsOfPoint) -> StackBranchResult<Option<u64>> {
    match point {
        AsOfPoint::Latest => Ok(None),
        AsOfPoint::TimestampMs(ms) => Ok(Some(ms)),
        AsOfPoint::Generation(_) => Err(StackBranchError::InvalidArgument(
            "stack branch requires AsOfPoint::Latest or AsOfPoint::TimestampMs".into(),
        )),
    }
}

impl CreateStackReq {
    /// Validates request name, timestamp anchor, optional creation token, and deduplicated member list.
    pub fn validate(&self) -> StackBranchResult<()> {
        validate_stack_name(&self.name)?;
        stack_timestamp(self.as_of)?;
        if let Some(token) = &self.creation_token {
            validate_creation_token(token)?;
        }
        validate_members(&self.members)
    }
}

fn validate_members(members: &[MemberSpec]) -> StackBranchResult<()> {
    if members.is_empty() {
        return Err(StackBranchError::InvalidArgument(
            "stack branch requires at least one member".into(),
        ));
    }
    if members.len() > MAX_STACK_MEMBERS {
        return Err(StackBranchError::InvalidArgument(format!(
            "stack branch exceeds maximum of {MAX_STACK_MEMBERS} members"
        )));
    }
    let mut seen = BTreeSet::new();
    for member in members {
        member.validate()?;
        if !seen.insert((member.service, member.resource.as_str())) {
            return Err(StackBranchError::InvalidArgument(format!(
                "duplicate stack member '{}:{}'",
                member.service, member.resource
            )));
        }
    }
    Ok(())
}

/// Pagination request parameters.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageReq {
    pub limit: Option<u32>,
    pub cursor: Option<String>,
}

impl PageReq {
    pub fn effective_limit(&self) -> usize {
        self.limit
            .unwrap_or(DEFAULT_STACK_PAGE_LIMIT)
            .clamp(1, MAX_STACK_PAGE_LIMIT) as usize
    }
}

/// Paginated response envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<String>,
}

/// Request to list stack branches for the caller's account.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListStackReq {
    pub prefix: Option<String>,
    pub page: PageReq,
}

/// Typed error domain for [`StackBranchPort`] operations.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum StackBranchError {
    StaleCut,
    MergeConflict {
        service: MemberService,
        resource: String,
        keys: Vec<crate::branch::DiffKey>,
    },
    StackExists(String),
    StackNotFound(String),
    StackIdMismatch {
        name: String,
        expected: String,
        actual: String,
    },
    MemberNotFound {
        service: MemberService,
        resource: String,
    },
    MemberCreateFailed {
        member: String,
        message: String,
    },
    StackBusy {
        state: StackState,
    },
    Unauthorized(String),
    InvalidArgument(String),
    UnsupportedService(MemberService),
    Internal(String),
}

impl fmt::Display for StackBranchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StaleCut => f.write_str("stack changed during read"),
            Self::MergeConflict {
                service, resource, ..
            } => write!(f, "merge conflict on {service}:{resource}"),
            Self::StackExists(name) => write!(f, "stack branch '{name}' already exists"),
            Self::StackNotFound(name) => write!(f, "stack branch '{name}' not found"),
            Self::StackIdMismatch {
                name,
                expected,
                actual,
            } => write!(
                f,
                "stack branch '{name}' has stack_id '{actual}', expected '{expected}'"
            ),
            Self::MemberNotFound { service, resource } => {
                write!(f, "stack member '{service}:{resource}' not found")
            }
            Self::MemberCreateFailed { member, message } => {
                write!(f, "failed to branch stack member '{member}': {message}")
            }
            Self::StackBusy { state } => {
                write!(f, "stack branch is busy in state '{state}'")
            }
            Self::Unauthorized(msg) => write!(f, "unauthorized: {msg}"),
            Self::InvalidArgument(msg) => write!(f, "invalid argument: {msg}"),
            Self::UnsupportedService(svc) => {
                write!(f, "stack branch service '{svc}' is not supported yet")
            }
            Self::Internal(msg) => write!(f, "internal stack branch error: {msg}"),
        }
    }
}

impl std::error::Error for StackBranchError {}

impl From<StackBranchError> for Error {
    fn from(err: StackBranchError) -> Self {
        match err {
            StackBranchError::StaleCut => Error::conflict("stack changed during read"),
            conflict @ StackBranchError::MergeConflict { .. } => {
                Error::conflict(conflict.to_string())
            }
            StackBranchError::StackExists(name) => {
                Error::conflict(format!("stack branch '{name}' already exists"))
            }
            StackBranchError::StackNotFound(_) => Error::NotFound,
            StackBranchError::StackIdMismatch {
                name,
                expected,
                actual,
            } => Error::conflict(format!(
                "stack branch '{name}' has stack_id '{actual}', expected '{expected}'"
            )),
            StackBranchError::MemberNotFound { service, resource } => Error::InvalidArgument(
                format!("stack member '{service}:{resource}' not found").into(),
            ),
            StackBranchError::MemberCreateFailed { member, message } => {
                Error::backend_message(format!("member '{member}' create failed: {message}"))
            }
            StackBranchError::StackBusy { state } => {
                Error::conflict(format!("stack branch is busy in state '{state}'"))
            }
            StackBranchError::Unauthorized(_) => Error::Unauthorized,
            StackBranchError::InvalidArgument(msg) => Error::InvalidArgument(msg.into()),
            StackBranchError::UnsupportedService(svc) => Error::InvalidArgument(
                format!("stack branch service '{svc}' is not supported").into(),
            ),
            StackBranchError::Internal(msg) => Error::backend_message(msg),
        }
    }
}

/// Convenience result alias for stack branch operations.
pub type StackBranchResult<T> = std::result::Result<T, StackBranchError>;

/// Canonical port for creating, inspecting, listing, and deleting multi-resource stack branches.
pub trait StackBranchPort: Send + Sync {
    fn preview(&self, req: Admitted<PreviewReq>) -> StackBranchResult<MergePreview>;
    fn diff(&self, req: Admitted<StackDiffReq>) -> StackBranchResult<StackDiffPage>;
    fn merge(&self, req: Admitted<MergeReq>) -> StackBranchResult<StackRef>;
    fn promote(&self, req: Admitted<Promote>) -> StackBranchResult<()>;
    fn create_restore_point(
        &self,
        req: Admitted<CreateRestorePoint>,
    ) -> StackBranchResult<RestorePoint>;
    fn list_restore_points(
        &self,
        req: Admitted<ListRestorePoints>,
    ) -> StackBranchResult<Page<RestorePoint>>;
    fn delete_restore_point(&self, req: Admitted<DeleteRestorePoint>) -> StackBranchResult<()>;
    fn fork_restore_point(&self, req: Admitted<ForkRestorePoint>) -> StackBranchResult<StackRef>;
    fn rollback(&self, req: Admitted<RollbackReq>) -> StackBranchResult<RollbackReport>;
    fn create(&self, ctx: &StackAuthContext, req: CreateStackReq) -> StackBranchResult<StackRef>;
    fn get(&self, ctx: &StackAuthContext, name: &str) -> StackBranchResult<StackRef>;
    fn list(&self, ctx: &StackAuthContext, req: ListStackReq) -> StackBranchResult<Page<StackRef>>;
    fn delete(&self, ctx: &StackAuthContext, req: DeleteStackReq) -> StackBranchResult<()>;
}

/// Single IAM `(action, resource_arn)` requirement evaluated before any mutation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequiredPermission {
    pub action: &'static str,
    pub resource_arn: String,
}

/// Single Source of Truth helper producing `arn:gamja:branch:{region}:{account}:stack/{name}`.
#[inline]
pub fn stack_arn(region: &str, account: &str, name: &str) -> String {
    Arn::branch_stack(region, account, name).to_gamja_arn()
}

/// Canonical read-access IAM requirement for a stack member resource.
pub fn member_read_permission(ctx: &StackAuthContext, member: &MemberSpec) -> RequiredPermission {
    match member.service {
        MemberService::S3 => RequiredPermission {
            action: s3::GET_OBJECT,
            resource_arn: Arn::s3_object(&member.resource, "*").to_gamja_arn(),
        },
        MemberService::Table => RequiredPermission {
            action: dynamodb::GET_ITEM,
            resource_arn: Arn::table(&ctx.region, &ctx.account, &member.resource).to_gamja_arn(),
        },
        MemberService::Vector => RequiredPermission {
            action: gamjavector::QUERY,
            resource_arn: Arn::table(&ctx.region, &ctx.account, &member.resource).to_gamja_arn(),
        },
        MemberService::Rdb => RequiredPermission {
            action: rds_data::EXECUTE_STATEMENT,
            resource_arn: Arn::rdb_cluster(&ctx.region, &ctx.account, &member.resource)
                .to_gamja_arn(),
        },
        MemberService::Kv => RequiredPermission {
            action: kvstore::CONNECT,
            resource_arn: Arn::kvstore_cluster(&ctx.region, &ctx.account, &member.resource)
                .to_gamja_arn(),
        },
    }
}

/// All IAM permissions required for `StackBranchPort::create`:
/// `branch:CreateBranch` on the stack ARN plus read access on every included member resource.
pub fn required_create_permissions(
    ctx: &StackAuthContext,
    req: &CreateStackReq,
) -> Vec<RequiredPermission> {
    let mut perms = Vec::with_capacity(1 + req.members.len());
    perms.push(RequiredPermission {
        action: branch_act::CREATE_BRANCH,
        resource_arn: stack_arn(&ctx.region, &ctx.account, &req.name),
    });
    for member in &req.members {
        perms.push(member_read_permission(ctx, member));
    }
    perms
}

/// IAM permission required for `StackBranchPort::get`.
pub fn required_get_permission(ctx: &StackAuthContext, name: &str) -> RequiredPermission {
    RequiredPermission {
        action: branch_act::GET_BRANCH,
        resource_arn: stack_arn(&ctx.region, &ctx.account, name),
    }
}

/// IAM permission required for `StackBranchPort::list`.
pub fn required_list_permission(ctx: &StackAuthContext) -> RequiredPermission {
    RequiredPermission {
        action: branch_act::LIST_BRANCHES,
        resource_arn: stack_arn(&ctx.region, &ctx.account, "*"),
    }
}

/// IAM permission required for `StackBranchPort::delete`.
pub fn required_delete_permission(ctx: &StackAuthContext, name: &str) -> RequiredPermission {
    RequiredPermission {
        action: branch_act::DELETE_BRANCH,
        resource_arn: stack_arn(&ctx.region, &ctx.account, name),
    }
}

/// Authorizes a stack operation for the authenticated caller before dispatching it.
pub trait StackBranchAuthorizer: Send + Sync {
    type Error;

    fn authorize(
        &self,
        permissions: &[RequiredPermission],
    ) -> impl Future<Output = std::result::Result<(), Self::Error>> + Send;
}

/// Validates a stack name (`1..=128` ASCII `[A-Za-z0-9._-]`, excluding `.`, `..`, and `main`).
pub fn validate_stack_name(name: &str) -> StackBranchResult<()> {
    if name.is_empty() || name.len() > MAX_STACK_NAME_LEN {
        return Err(StackBranchError::InvalidArgument(format!(
            "stack name must be 1..={MAX_STACK_NAME_LEN} bytes"
        )));
    }
    if matches!(name, "." | ".." | "main") || name.contains("..") {
        return Err(StackBranchError::InvalidArgument(format!(
            "reserved or unsafe stack name '{name}'"
        )));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(StackBranchError::InvalidArgument(format!(
            "stack name '{name}' contains disallowed characters"
        )));
    }
    Ok(())
}

/// Validates a caller-supplied creation token (`1..=128` ASCII `[A-Za-z0-9._-]`).
pub fn validate_creation_token(token: &str) -> StackBranchResult<()> {
    validate_token_id(token, "creation token")
}

fn validate_token_id(value: &str, label: &str) -> StackBranchResult<()> {
    if value.is_empty() || value.len() > MAX_CREATION_TOKEN_LEN {
        return Err(StackBranchError::InvalidArgument(format!(
            "{label} must be 1..={MAX_CREATION_TOKEN_LEN} bytes"
        )));
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(StackBranchError::InvalidArgument(format!(
            "{label} contains disallowed characters"
        )));
    }
    Ok(())
}

/// Generates a fresh 256-bit cryptographically random creation token (64 lowercase hex chars).
pub fn generate_creation_token() -> StackBranchResult<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes)
        .map_err(|_| StackBranchError::Internal("creation token csprng failure".into()))?;
    Ok(model::hex::encode(&bytes))
}

/// Generates a 26-character Crockford Base32 ULID encoding `timestamp_ms` (48 bits) and
/// 80 bits of cryptographic randomness.
pub fn generate_stack_ulid(timestamp_ms: u64) -> StackBranchResult<String> {
    Ulid::mint(timestamp_ms, getrandom::fill)
        .map(|id| id.to_string())
        .map_err(|_| StackBranchError::Internal("ulid csprng failure".into()))
}

/// Encodes a 48-bit timestamp + 80-bit random payload into a 26-char Crockford Base32 ULID.
pub fn encode_ulid_bytes(timestamp_ms: u64, rand_bytes: &[u8; 10]) -> String {
    Ulid::from_entropy(timestamp_ms, *rand_bytes).to_string()
}

/// Derives the deterministic per-member `BranchId`: `stk/{stack_id}/{service}/{idx:02}`.
pub fn stack_member_branch_id(
    stack_id: &str,
    service: MemberService,
    index: usize,
) -> StackBranchResult<BranchId> {
    let raw = format!("stk/{stack_id}/{}/{index:02}", service.as_str());
    BranchId::try_from(raw)
        .map_err(|e| StackBranchError::Internal(format!("member branch id: {e}")))
}

/// Derives the deterministic per-stack shard snapshot anchor pin ID: `stk/{stack_id}/_anchor`.
pub fn stack_anchor_branch_id(stack_id: &str) -> StackBranchResult<BranchId> {
    let raw = format!("stk/{stack_id}/_anchor");
    BranchId::try_from(raw)
        .map_err(|e| StackBranchError::Internal(format!("anchor branch id: {e}")))
}

#[cfg(test)]
mod tests {
    use super::{MemberService as S, StackBranchError as E, StackState as T};

    const SVCS: &str = "s3,table,vector,rdb,kv";
    const STATES: &str = "Creating,Merging,RollingBack,Ready,Compensating,Deleting,Failed";

    #[test]
    fn vocab_oracle() {
        let svcs = [S::S3, S::Table, S::Vector, S::Rdb, S::Kv];
        for (i, s) in SVCS.split(',').enumerate() {
            let (v, j) = (S::parse(s).unwrap(), format!("\"{s}\""));
            assert_eq!((v, v as usize, v.as_str()), (svcs[i], i, s));
            assert_eq!(v.to_string(), s);
            assert_eq!(serde_json::to_string(&v).unwrap(), j);
            assert_eq!(serde_json::from_str::<S>(&j).unwrap(), v);
        }
        for (i, s) in STATES.split(',').enumerate() {
            let (v, j) = (T::parse(s).unwrap(), format!("\"{s}\""));
            assert_eq!((v as usize, v.as_str(), v.to_string()), (i, s, s.into()));
            assert_eq!(serde_json::to_string(&v).unwrap(), j);
            assert_eq!(serde_json::from_str::<T>(&j).unwrap(), v);
        }
        let m = "unknown stack member service";
        for b in ["S3", " s3", "s3 ", ""] {
            assert_eq!(S::parse(b), Err(E::InvalidArgument(format!("{m} '{b}'"))));
        }
        let m = "corrupt stack state";
        for b in ["creating", " ready", "Ready ", ""] {
            assert_eq!(T::parse(b), Err(E::Internal(format!("{m} '{b}'"))));
        }
    }
}
