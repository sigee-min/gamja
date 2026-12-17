//! Admission binds the exact resource set checked at the trusted peer to
//! the immutable member plan consumed by the agent.
use super::*;
use crate::branch::{DiffPage, MergeStrategy, validate_merge_id};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StackScope {
    pub name: String,
    #[serde(deserialize_with = "request::members")]
    pub members: Vec<MemberSpec>,
}

impl StackScope {
    pub fn from_stack(stack: &StackRef) -> Self {
        Self {
            name: stack.name.clone(),
            members: stack
                .members
                .iter()
                .map(|m| MemberSpec::new(m.service, &m.resource))
                .collect(),
        }
    }
    pub fn validate(&self) -> StackBranchResult<()> {
        CreateStackReq {
            name: self.name.clone(),
            members: self.members.clone(),
            as_of: AsOfPoint::Latest,
            creation_token: None,
        }
        .validate()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StackDiffReq {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub detail: bool,
    pub member: u32,
    pub cursor: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StackDiffPage {
    pub member: StackMember,
    pub page: DiffPage,
    /// In entry order, resolved on the same owner snapshot as the keys.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<Vec<crate::branch::DiffImages>>,
    pub next: Option<StackDiffReq>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeReq {
    pub strategy: MergeStrategy,
    pub merge_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Promote;

impl Promote {
    pub fn request() -> MergeReq {
        MergeReq {
            merge_id: "promote".into(),
            strategy: MergeStrategy::FailOnConflict,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum PreviewReq {
    Merge(MergeReq),
    Promote,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MemberConflicts {
    pub service: MemberService,
    pub resource: String,
    pub count: u64,
    pub keys: Vec<crate::branch::DiffKey>,
    pub truncated: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MergePreview {
    pub stack_id: String,
    pub strategy: MergeStrategy,
    pub eligible: bool,
    pub conflict_count: u64,
    pub conflicts: Vec<MemberConflicts>,
}

/// Public protocol. Authority, main scope and operation admission never cross
/// this boundary from the caller.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum BranchRequest {
    CreateBranch(CreateStackReq),
    CreateBranchFromPoint {
        #[serde(deserialize_with = "request::members")]
        members: Vec<MemberSpec>,
        request: ForkRestorePoint,
    },
    GetBranch(String),
    ListBranches(ListStackReq),
    DeleteBranch(DeleteStackReq),
    DiffBranch(StackScope, StackDiffReq),
    MergeBranch(StackScope, MergeReq),
    PromoteBranch(StackScope),
    PreviewBranch(StackScope, PreviewReq),
    RollbackBranch {
        #[serde(deserialize_with = "request::members")]
        members: Vec<MemberSpec>,
        request: RollbackReq,
    },
    CreateRestorePoint {
        #[serde(deserialize_with = "request::members")]
        members: Vec<MemberSpec>,
        request: CreateRestorePoint,
    },
    ListRestorePoints {
        #[serde(deserialize_with = "request::members")]
        members: Vec<MemberSpec>,
        request: ListRestorePoints,
    },
    DeleteRestorePoint {
        #[serde(deserialize_with = "request::members")]
        members: Vec<MemberSpec>,
        request: DeleteRestorePoint,
    },
}

/// Constructed by trusted ingress from member-only operations. No wire
/// deserializer accepts this scope from a public request.
pub struct MainScope(Vec<MemberSpec>);
impl MainScope {
    pub fn new(members: Vec<MemberSpec>) -> StackBranchResult<Self> {
        validate_members(&members)?;
        Ok(Self(members))
    }
}

impl StackScope {
    pub fn validate_restore(&self) -> StackBranchResult<()> {
        if self.name == "main" {
            validate_members(&self.members)
        } else {
            self.validate()
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteRestorePoint {
    pub name: String,
    pub stack_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListRestorePoints {
    pub page: PageReq,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForkRestorePoint {
    pub destination: String,
    pub point: String,
    pub stack_id: String,
}

impl ForkRestorePoint {
    pub async fn authorize_main(
        self,
        caller: StackAuthContext,
        scope: MainScope,
        auth: &impl StackBranchAuthorizer,
    ) -> StackBranchResult<Admitted<Self>> {
        validate_stack_name(&self.point)?;
        validate_stack_name(&self.destination)?;
        caller.validate()?;
        auth.authorize(&[RequiredPermission {
            action: branch_act::CREATE_BRANCH,
            resource_arn: stack_arn(&caller.region, &caller.account, &self.destination),
        }])
        .await
        .map_err(|_| StackBranchError::Unauthorized("destination denied".into()))?;
        Admitted::admit(
            caller,
            StackScope {
                name: "main".into(),
                members: scope.0,
            },
            self,
            branch_act::CREATE_BRANCH,
            auth,
        )
        .await
    }
}

pub type RestorePointName = String;
pub const DEFAULT_RESTORE_TTL_SECS: u64 = 30 * 24 * 60 * 60;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateRestorePoint {
    pub name: RestorePointName,
    pub ttl_secs: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestorePoint {
    pub name: RestorePointName,
    pub as_of_ms: u64,
    pub expires_at: u64,
    pub stack: String,
    pub stack_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RollbackReq {
    RestorePoint(RestorePointName),
    AsOfMs(u64),
    SafetyStack(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackReport {
    pub safety_stack: String,
}

/// Only the authenticated ingress constructs an admission. Like A1, the
/// sealed stack RPC conveys its decision between trusted peers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Admitted<T> {
    caller: StackAuthContext,
    scope: StackScope,
    operation: T,
}

impl<T> Admitted<T> {
    pub fn into_parts(self) -> (StackAuthContext, StackScope, T) {
        (self.caller, self.scope, self.operation)
    }
    async fn admit(
        caller: StackAuthContext,
        mut scope: StackScope,
        operation: T,
        action: &'static str,
        auth: &impl StackBranchAuthorizer,
    ) -> StackBranchResult<Self> {
        caller.validate()?;
        scope.members.sort();
        let mut permissions = vec![RequiredPermission {
            action,
            resource_arn: stack_arn(&caller.region, &caller.account, &scope.name),
        }];
        for m in &scope.members {
            let read = member_read_permission(&caller, m);
            let writes: &[&'static str] = match m.service {
                MemberService::S3 => &[s3::PUT_OBJECT, s3::DELETE_OBJECT],
                MemberService::Table => &[dynamodb::PUT_ITEM, dynamodb::DELETE_ITEM],
                MemberService::Vector => &[gamjavector::PUT_VECTORS, gamjavector::DELETE_VECTORS],
                MemberService::Rdb => &[rds_data::EXECUTE_STATEMENT],
                MemberService::Kv => &[kvstore::CONNECT],
            };
            if matches!(
                action,
                branch_act::MERGE_BRANCH | branch_act::ROLLBACK_BRANCH
            ) {
                permissions.extend(writes.iter().map(|&action| RequiredPermission {
                    action,
                    resource_arn: read.resource_arn.clone(),
                }));
            } else {
                permissions.push(read)
            }
        }
        auth.authorize(&permissions)
            .await
            .map_err(|_| StackBranchError::Unauthorized("stack operation denied".into()))?;
        Ok(Self {
            caller,
            scope,
            operation,
        })
    }
}

impl MergeReq {
    pub fn validate(&self) -> StackBranchResult<()> {
        validate_merge_id(&self.merge_id)
            .map_err(|e| StackBranchError::InvalidArgument(e.to_string()))
    }
}

macro_rules! admission {
    ($ty:ty,$action:ident) => {
        impl $ty {
            pub async fn authorize(
                self,
                caller: StackAuthContext,
                scope: StackScope,
                auth: &impl StackBranchAuthorizer,
            ) -> StackBranchResult<Admitted<Self>> {
                scope.validate()?;
                Admitted::admit(caller, scope, self, branch_act::$action, auth).await
            }
        }
    };
}
admission!(StackDiffReq, DIFF_BRANCH);
admission!(MergeReq, MERGE_BRANCH);
admission!(PreviewReq, MERGE_BRANCH);
admission!(Promote, MERGE_BRANCH);
admission!(CreateRestorePoint, CREATE_BRANCH);
admission!(RollbackReq, ROLLBACK_BRANCH);

admission!(DeleteRestorePoint, DELETE_RESTORE_POINT);
admission!(ListRestorePoints, LIST_RESTORE_POINTS);

macro_rules! main_admission {
    ($ty:ty,$action:ident) => {
        impl $ty {
            pub async fn authorize_main(
                self,
                caller: StackAuthContext,
                scope: MainScope,
                auth: &impl StackBranchAuthorizer,
            ) -> StackBranchResult<Admitted<Self>> {
                Admitted::admit(
                    caller,
                    StackScope {
                        name: "main".into(),
                        members: scope.0,
                    },
                    self,
                    branch_act::$action,
                    auth,
                )
                .await
            }
        }
    };
}
main_admission!(CreateRestorePoint, CREATE_BRANCH);
main_admission!(DeleteRestorePoint, DELETE_RESTORE_POINT);
main_admission!(ListRestorePoints, LIST_RESTORE_POINTS);
main_admission!(RollbackReq, ROLLBACK_BRANCH);
