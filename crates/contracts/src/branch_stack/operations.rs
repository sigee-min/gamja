//! Admission binds the exact resource set checked at the trusted peer to
//! the immutable member plan consumed by the agent.
use super::*;
use crate::branch::{DiffPage, MergeStrategy, validate_merge_id};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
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
        }
        .validate()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackDiffReq {
    pub member: u32,
    pub cursor: Option<String>,
    pub limit: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StackDiffPage {
    pub member: StackMember,
    pub page: DiffPage,
    pub next: Option<StackDiffReq>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeReq {
    pub strategy: MergeStrategy,
    pub merge_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Promote;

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
        scope.validate()?;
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
                MemberService::Kv => return Err(StackBranchError::UnsupportedService(m.service)),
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
                Admitted::admit(caller, scope, self, branch_act::$action, auth).await
            }
        }
    };
}
admission!(StackDiffReq, DIFF_BRANCH);
admission!(MergeReq, MERGE_BRANCH);
admission!(Promote, MERGE_BRANCH);
admission!(CreateRestorePoint, CREATE_BRANCH);
admission!(RollbackReq, ROLLBACK_BRANCH);
