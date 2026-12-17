//! Canonical `gamja:BranchId` condition key and shared CoW member-branch supported-action contract.
//!
//! Single Source of Truth shared by gateway enforcement (`crates/s3` / `apps/gw-s3`,
//! `apps/gw-table`) and branch deploy policy planning so supported actions cannot drift.

#[cfg(feature = "object")]
use crate::branch_stack::MemberService;
use crate::iam_actions::{dynamodb, gamjavector, s3};

/// Canonical IAM condition key binding an authorized request to an exact resolved CoW member
/// branch identifier (`BranchId`).
pub const CONDITION_KEY_BRANCH_ID: &str = "gamja:BranchId";

/// Reserved trunk branch identifier that never carries a `gamja:BranchId` condition value.
pub(crate) const MAIN_BRANCH_NAME: &str = "main";

/// Returns `true` when `raw` is a valid non-`main` canonical `BranchId`.
pub(crate) fn is_valid_non_main_branch_id(raw: &str) -> bool {
    raw != MAIN_BRANCH_NAME && crate::validation::validate_branch_id(raw).is_ok()
}

/// S3 gateway operations guaranteed to isolate every affected resource to one validated
/// bucket member branch (excluding multi-resource copy, historical `x-gamja-as-of` reads,
/// cross-branch multipart upload listing, and bucket control/configuration operations).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum S3BranchOp {
    GetObject,
    HeadObject,
    PutObject,
    DeleteObject,
    DeleteObjects,
    ListObjects,
    ListObjectsV2,
    CreateMultipartUpload,
    UploadPart,
    CompleteMultipartUpload,
    AbortMultipartUpload,
    ListParts,
}

impl S3BranchOp {
    /// Every S3 gateway operation eligible for `gamja:BranchId` authorization.
    pub const ALL: &[Self] = &[
        Self::GetObject,
        Self::HeadObject,
        Self::PutObject,
        Self::DeleteObject,
        Self::DeleteObjects,
        Self::ListObjects,
        Self::ListObjectsV2,
        Self::CreateMultipartUpload,
        Self::UploadPart,
        Self::CompleteMultipartUpload,
        Self::AbortMultipartUpload,
        Self::ListParts,
    ];

    /// Resolve a concrete S3 operation name (`s3s` `S3Operation::name()`) to a branch-supported op.
    ///
    /// Returns `None` for unsupported operations even when they share an IAM action string with a
    /// supported one (for example `HeadBucket` vs `ListObjectsV2` on `s3:ListBucket`, and
    /// `CopyObject`/`UploadPartCopy` vs `PutObject` on `s3:PutObject`).
    pub fn from_s3_op_name(op: &str) -> Option<Self> {
        match op {
            "GetObject" => Some(Self::GetObject),
            "HeadObject" => Some(Self::HeadObject),
            "PutObject" => Some(Self::PutObject),
            "DeleteObject" => Some(Self::DeleteObject),
            "DeleteObjects" => Some(Self::DeleteObjects),
            "ListObjects" => Some(Self::ListObjects),
            "ListObjectsV2" => Some(Self::ListObjectsV2),
            "CreateMultipartUpload" => Some(Self::CreateMultipartUpload),
            "UploadPart" => Some(Self::UploadPart),
            "CompleteMultipartUpload" => Some(Self::CompleteMultipartUpload),
            "AbortMultipartUpload" => Some(Self::AbortMultipartUpload),
            "ListParts" => Some(Self::ListParts),
            _ => None,
        }
    }

    /// Canonical IAM action checked by the S3 gateway for this operation.
    pub const fn iam_action(self) -> &'static str {
        match self {
            Self::GetObject | Self::HeadObject => s3::GET_OBJECT,
            Self::PutObject
            | Self::CreateMultipartUpload
            | Self::UploadPart
            | Self::CompleteMultipartUpload => s3::PUT_OBJECT,
            Self::DeleteObject => s3::DELETE_OBJECT,
            Self::DeleteObjects => s3::DELETE_OBJECTS,
            Self::ListObjects | Self::ListObjectsV2 => s3::LIST_BUCKET,
            Self::AbortMultipartUpload => s3::ABORT_MULTIPART_UPLOAD,
            Self::ListParts => s3::LIST_MULTIPART_UPLOAD_PARTS,
        }
    }
}

/// Table and Vector gateway operations guaranteed to isolate every affected resource to one
/// validated table member branch (excluding multi-table batch/transaction calls, historical
/// `AsOfMs` reads, DDL/control operations, compaction, and streams).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TableBranchOp {
    PutItem,
    GetItem,
    UpdateItem,
    DeleteItem,
    Query,
    Scan,
    QueryVectors,
    HybridSearch,
    MultiVectorSearch,
}

impl TableBranchOp {
    /// Every Table / Vector gateway operation eligible for `gamja:BranchId` authorization.
    pub const ALL: &[Self] = &[
        Self::PutItem,
        Self::GetItem,
        Self::UpdateItem,
        Self::DeleteItem,
        Self::Query,
        Self::Scan,
        Self::QueryVectors,
        Self::HybridSearch,
        Self::MultiVectorSearch,
    ];

    /// Resolve a canonical Table / Vector IAM action to its branch-supported operation.
    ///
    /// Every `gw-table` operation has a unique 1:1 IAM action in `TABLE_OP_SPECS`.
    pub fn from_iam_action(action: &str) -> Option<Self> {
        match action {
            dynamodb::PUT_ITEM => Some(Self::PutItem),
            dynamodb::GET_ITEM => Some(Self::GetItem),
            dynamodb::UPDATE_ITEM => Some(Self::UpdateItem),
            dynamodb::DELETE_ITEM => Some(Self::DeleteItem),
            dynamodb::QUERY => Some(Self::Query),
            dynamodb::SCAN => Some(Self::Scan),
            gamjavector::QUERY_VECTORS => Some(Self::QueryVectors),
            gamjavector::HYBRID_SEARCH => Some(Self::HybridSearch),
            gamjavector::MULTI_VECTOR_SEARCH => Some(Self::MultiVectorSearch),
            _ => None,
        }
    }

    /// Canonical IAM action checked by `gw-table` for this operation.
    pub const fn iam_action(self) -> &'static str {
        match self {
            Self::PutItem => dynamodb::PUT_ITEM,
            Self::GetItem => dynamodb::GET_ITEM,
            Self::UpdateItem => dynamodb::UPDATE_ITEM,
            Self::DeleteItem => dynamodb::DELETE_ITEM,
            Self::Query => dynamodb::QUERY,
            Self::Scan => dynamodb::SCAN,
            Self::QueryVectors => gamjavector::QUERY_VECTORS,
            Self::HybridSearch => gamjavector::HYBRID_SEARCH,
            Self::MultiVectorSearch => gamjavector::MULTI_VECTOR_SEARCH,
        }
    }
}

/// Canonical S3 IAM actions supported under exact `gamja:BranchId` authorization.
pub const S3_BRANCH_SUPPORTED_ACTIONS: &[&str] = &[
    s3::GET_OBJECT,
    s3::PUT_OBJECT,
    s3::DELETE_OBJECT,
    s3::DELETE_OBJECTS,
    s3::LIST_BUCKET,
    s3::ABORT_MULTIPART_UPLOAD,
    s3::LIST_MULTIPART_UPLOAD_PARTS,
];

/// Canonical DynamoDB Table IAM actions supported under exact `gamja:BranchId` authorization.
pub const TABLE_BRANCH_SUPPORTED_ACTIONS: &[&str] = &[
    dynamodb::PUT_ITEM,
    dynamodb::GET_ITEM,
    dynamodb::UPDATE_ITEM,
    dynamodb::DELETE_ITEM,
    dynamodb::QUERY,
    dynamodb::SCAN,
];

/// Canonical Vector IAM actions supported under exact `gamja:BranchId` authorization.
pub const VECTOR_BRANCH_SUPPORTED_ACTIONS: &[&str] = &[
    gamjavector::QUERY_VECTORS,
    gamjavector::HYBRID_SEARCH,
    gamjavector::MULTI_VECTOR_SEARCH,
];

/// Return the canonical IAM actions enforced with exact `gamja:BranchId` isolation for `service`.
///
/// Services without gateway-enforced CoW member branch authorization return an empty slice.
#[cfg(feature = "object")]
pub const fn supported_branch_member_actions(service: MemberService) -> &'static [&'static str] {
    match service {
        MemberService::S3 => S3_BRANCH_SUPPORTED_ACTIONS,
        MemberService::Table => TABLE_BRANCH_SUPPORTED_ACTIONS,
        MemberService::Vector => VECTOR_BRANCH_SUPPORTED_ACTIONS,
        MemberService::Rdb | MemberService::Kv => &[],
    }
}

/// Returns `true` when `action` is in the canonical `gamja:BranchId`-supported action list for
/// `service` (ASCII case-insensitive).
#[cfg(feature = "object")]
pub fn is_supported_branch_member_action(service: MemberService, action: &str) -> bool {
    supported_branch_member_actions(service)
        .iter()
        .any(|supported| supported.eq_ignore_ascii_case(action))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        authz::{
            AuthMethod, AuthenticatedPrincipalSpec, AuthzDoc, ConditionKey, Decision, EffectiveSet,
            EffectiveSetInput, NoTrace, PolicyKind, Principal, PrincipalKind, RequestContext,
            compile_policy, evaluate, format_condition_key,
        },
        iam_actions::{ACTION_CATALOG, lookup_action},
    };
    use serde_json::json;
    use std::{collections::BTreeMap, sync::Arc};

    fn branch_role_effective(policy_json: &str) -> EffectiveSet {
        let compiled =
            Arc::new(compile_policy(policy_json, PolicyKind::Inline).expect("valid branch policy"));
        EffectiveSet::build(EffectiveSetInput {
            identity_docs: vec![AuthzDoc {
                doc_id: "inline".to_owned(),
                authoring_namespace: "root".to_owned(),
                kind: PolicyKind::Inline,
                policy: compiled,
            }],
            permission_boundary: None,
            namespace_boundaries: BTreeMap::new(),
            session_policy: None,
            resource_policy: None,
        })
        .expect("effective set")
    }

    fn role_principal() -> Principal {
        Principal::authenticated(AuthenticatedPrincipalSpec {
            kind: PrincipalKind::RoleSession,
            arn: "arn:gamja:sts::root:assumed-role/branch-app/session-1".to_owned(),
            namespace: "root".to_owned(),
            userid: "branch-app:session-1".to_owned(),
            role_name: Some("branch-app".to_owned()),
            role_session_name: Some("session-1".to_owned()),
            source_identity: None,
            issuer: None,
            sub: None,
            aud: Vec::new(),
            tags: BTreeMap::new(),
            transitive_tag_keys: Vec::new(),
            claims: BTreeMap::new(),
            auth_method: AuthMethod::SigV4,
            expires_at: Some(2_000_000_000),
            revocation_epoch: Some(1),
            scim_active: true,
            access_key_id: None,
            service_account_id: None,
            peer_node_id: None,
        })
        .unwrap()
    }

    #[test]
    fn condition_key_parses_case_insensitively_and_formats_canonically() {
        for raw in ["gamja:BranchId", "gamja:branchid", "GAMJA:BRANCHID"] {
            let parsed = ConditionKey::parse(raw).expect("parse gamja:BranchId");
            assert_eq!(parsed, ConditionKey::GamjaBranchId);
            assert_eq!(format_condition_key(&parsed), CONDITION_KEY_BRANCH_ID);
        }
    }

    #[test]
    fn policy_validation_allows_only_exact_string_equals_with_non_main_branch_ids() {
        let single = json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject"],
                "Resource": "arn:gamja:s3:::orders/*",
                "Condition": {
                    "StringEquals": {
                        "gamja:BranchId": "stk/01JABCDEF/s3/00"
                    }
                }
            }]
        })
        .to_string();
        compile_policy(&single, PolicyKind::Inline).expect("exact StringEquals must compile");

        let multi = json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": "arn:gamja:s3:::orders/*",
                "Condition": {
                    "StringEquals": {
                        "gamja:BranchId": ["stk/01JABCDEF/s3/00", "stk/01JABCDEF/s3/01"]
                    }
                }
            }]
        })
        .to_string();
        compile_policy(&multi, PolicyKind::Inline)
            .expect("multi-value exact StringEquals must compile");

        let branch_policy = |kind: PolicyKind, effect: &str, with_branch: bool| {
            let mut stmt = match kind {
                PolicyKind::RoleTrust => json!({
                    "Effect": effect,
                    "Principal": { "Gamja": "root" },
                    "Action": "sts:AssumeRole",
                }),
                PolicyKind::Resource => json!({
                    "Effect": effect,
                    "Principal": { "Gamja": "root" },
                    "Action": "s3:GetObject",
                    "Resource": "arn:gamja:s3:::orders/*",
                }),
                PolicyKind::Managed
                | PolicyKind::Inline
                | PolicyKind::Boundary
                | PolicyKind::Session => json!({
                    "Effect": effect,
                    "Action": "s3:GetObject",
                    "Resource": "arn:gamja:s3:::orders/*",
                }),
            };
            if with_branch {
                stmt["Condition"] = json!({
                    "StringEquals": { "gamja:BranchId": "stk/01JABCDEF/s3/00" }
                });
            }
            json!({
                "Version": "2012-10-17",
                "Statement": [stmt]
            })
            .to_string()
        };

        for (kind, allow_supported) in [
            (PolicyKind::Managed, true),
            (PolicyKind::Inline, true),
            (PolicyKind::Boundary, true),
            (PolicyKind::Session, true),
            (PolicyKind::Resource, true),
            (PolicyKind::RoleTrust, false),
        ] {
            compile_policy(&branch_policy(kind, "Allow", false), kind)
                .expect("baseline Allow must compile");
            compile_policy(&branch_policy(kind, "Deny", false), kind)
                .expect("baseline Deny must compile");

            let allow_res = compile_policy(&branch_policy(kind, "Allow", true), kind);
            if allow_supported {
                allow_res.unwrap_or_else(|e| {
                    panic!("Allow with gamja:BranchId must compile for {kind:?}: {e}")
                });
            } else {
                let err = allow_res.expect_err(&format!(
                    "Allow with gamja:BranchId must be rejected for {kind:?}"
                ));
                assert!(
                    err.to_string().contains(CONDITION_KEY_BRANCH_ID),
                    "expected gamja:BranchId error for Allow in {kind:?}, got: {err}"
                );
            }

            let deny_err = compile_policy(&branch_policy(kind, "Deny", true), kind).expect_err(
                &format!("Deny with gamja:BranchId must be rejected for {kind:?}"),
            );
            assert!(
                deny_err.to_string().contains(CONDITION_KEY_BRANCH_ID),
                "expected gamja:BranchId error for Deny in {kind:?}, got: {deny_err}"
            );
        }

        for op in [
            "StringLike",
            "StringNotLike",
            "StringNotEquals",
            "StringEqualsIgnoreCase",
            "StringNotEqualsIgnoreCase",
            "StringEqualsIfExists",
            "StringNotEqualsIfExists",
            "StringLikeIfExists",
            "ForAnyValue:StringEquals",
            "ForAllValues:StringEquals",
            "ForAllValues:StringEqualsIfExists",
            "ArnEquals",
            "ArnLike",
        ] {
            let doc = json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "Resource": "arn:gamja:s3:::orders/*",
                    "Condition": {
                        op: { "gamja:BranchId": "stk/01JABCDEF/s3/00" }
                    }
                }]
            })
            .to_string();
            assert!(
                compile_policy(&doc, PolicyKind::Inline).is_err(),
                "operator {op} must be rejected for gamja:BranchId"
            );
        }

        let null_doc = json!({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": "arn:gamja:s3:::orders/*",
                "Condition": {
                    "Null": { "gamja:BranchId": "true" }
                }
            }]
        })
        .to_string();
        assert!(compile_policy(&null_doc, PolicyKind::Inline).is_err());

        for bad_val in [
            "",
            "main",
            "stk/01JABCDEF/s3/*",
            "stk/01JABCDEF/s3/0?",
            "${gamja:claim/branch}",
            "stk/bad branch/s3/00",
            "stk/../s3/00",
            "/leading-slash",
        ] {
            let doc = json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "Resource": "arn:gamja:s3:::orders/*",
                    "Condition": {
                        "StringEquals": { "gamja:BranchId": bad_val }
                    }
                }]
            })
            .to_string();
            assert!(
                compile_policy(&doc, PolicyKind::Inline).is_err(),
                "value '{bad_val}' must be rejected for gamja:BranchId"
            );
        }
    }

    #[test]
    fn evaluation_requires_exact_non_main_branch_id() {
        let target = "stk/01JABCDEF/s3/00";
        let sibling = "stk/01JABCDEF/s3/01";

        let effective = branch_role_effective(
            &json!({
                "Version": "2012-10-17",
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "Resource": "arn:gamja:s3:::orders/*",
                    "Condition": {
                        "StringEquals": { "gamja:BranchId": target }
                    }
                }]
            })
            .to_string(),
        );
        let principal = role_principal();

        let matching = RequestContext::new(
            &principal,
            s3::GET_OBJECT,
            "arn:gamja:s3:::orders/item.json",
            1_700_000_000,
        )
        .with_branch_id(Some(target));
        assert_eq!(
            evaluate(&effective, &matching, &mut NoTrace),
            Decision::Allow
        );

        let absent = RequestContext::new(
            &principal,
            s3::GET_OBJECT,
            "arn:gamja:s3:::orders/item.json",
            1_700_000_000,
        );
        assert!(!evaluate(&effective, &absent, &mut NoTrace).is_allow());

        let with_main = RequestContext::new(
            &principal,
            s3::GET_OBJECT,
            "arn:gamja:s3:::orders/item.json",
            1_700_000_000,
        )
        .with_branch_id(Some("main"));
        assert!(!evaluate(&effective, &with_main, &mut NoTrace).is_allow());

        let with_malformed = RequestContext::new(
            &principal,
            s3::GET_OBJECT,
            "arn:gamja:s3:::orders/item.json",
            1_700_000_000,
        )
        .with_branch_id(Some("bad branch"));
        assert!(!evaluate(&effective, &with_malformed, &mut NoTrace).is_allow());

        let with_sibling = RequestContext::new(
            &principal,
            s3::GET_OBJECT,
            "arn:gamja:s3:::orders/item.json",
            1_700_000_000,
        )
        .with_branch_id(Some(sibling));
        assert!(!evaluate(&effective, &with_sibling, &mut NoTrace).is_allow());
    }

    #[test]
    fn supported_action_contract_matches_ops_and_action_catalog() {
        for &op in S3BranchOp::ALL {
            assert!(
                S3_BRANCH_SUPPORTED_ACTIONS.contains(&op.iam_action()),
                "S3BranchOp::{op:?} action {} missing from S3_BRANCH_SUPPORTED_ACTIONS",
                op.iam_action()
            );
        }
        for &action in S3_BRANCH_SUPPORTED_ACTIONS {
            assert!(
                S3BranchOp::ALL.iter().any(|op| op.iam_action() == action),
                "S3_BRANCH_SUPPORTED_ACTIONS entry {action} has no S3BranchOp"
            );
            let spec = lookup_action(action).expect("catalog action");
            assert!(
                spec.context_keys.contains(&CONDITION_KEY_BRANCH_ID),
                "{action} missing gamja:BranchId in ACTION_CATALOG"
            );
        }

        for &op in TableBranchOp::ALL {
            assert_eq!(TableBranchOp::from_iam_action(op.iam_action()), Some(op));
            assert!(
                TABLE_BRANCH_SUPPORTED_ACTIONS.contains(&op.iam_action())
                    || VECTOR_BRANCH_SUPPORTED_ACTIONS.contains(&op.iam_action()),
                "TableBranchOp::{op:?} action {} missing from supported list",
                op.iam_action()
            );
        }
        for &action in TABLE_BRANCH_SUPPORTED_ACTIONS
            .iter()
            .chain(VECTOR_BRANCH_SUPPORTED_ACTIONS)
        {
            assert!(
                TableBranchOp::from_iam_action(action).is_some(),
                "supported action {action} missing from TableBranchOp"
            );
            let spec = lookup_action(action).expect("catalog action");
            assert!(
                spec.context_keys.contains(&CONDITION_KEY_BRANCH_ID),
                "{action} missing gamja:BranchId in ACTION_CATALOG"
            );
        }

        #[cfg(feature = "object")]
        {
            assert_eq!(
                supported_branch_member_actions(MemberService::S3),
                S3_BRANCH_SUPPORTED_ACTIONS
            );
            assert_eq!(
                supported_branch_member_actions(MemberService::Table),
                TABLE_BRANCH_SUPPORTED_ACTIONS
            );
            assert_eq!(
                supported_branch_member_actions(MemberService::Vector),
                VECTOR_BRANCH_SUPPORTED_ACTIONS
            );
            assert!(supported_branch_member_actions(MemberService::Rdb).is_empty());
            assert!(supported_branch_member_actions(MemberService::Kv).is_empty());
            assert!(is_supported_branch_member_action(
                MemberService::S3,
                s3::GET_OBJECT
            ));
            assert!(!is_supported_branch_member_action(
                MemberService::S3,
                s3::DELETE_BUCKET
            ));
        }

        // Verify unsupported operations are strictly excluded.
        for op_name in [
            "CopyObject",
            "UploadPartCopy",
            "HeadBucket",
            "CreateBucket",
            "DeleteBucket",
            "GetBucketLocation",
            "ListBuckets",
            "GetBucketPolicy",
            "PutBucketPolicy",
            "DeleteBucketPolicy",
            "GetBucketNotificationConfiguration",
            "PutBucketNotificationConfiguration",
            "ListMultipartUploads",
            "ListObjectVersions",
            "GetObjectTagging",
            "PutObjectTagging",
            "DeleteObjectTagging",
            "GetObjectAttributes",
        ] {
            assert!(
                S3BranchOp::from_s3_op_name(op_name).is_none(),
                "{op_name} must not be branch-supported"
            );
        }
        for action in [
            dynamodb::BATCH_GET_ITEM,
            dynamodb::BATCH_WRITE_ITEM,
            dynamodb::TRANSACT_GET_ITEMS,
            dynamodb::TRANSACT_WRITE_ITEMS,
            dynamodb::CREATE_TABLE,
            dynamodb::DESCRIBE_TABLE,
            dynamodb::LIST_TABLES,
            dynamodb::UPDATE_TABLE,
            dynamodb::DELETE_TABLE,
            dynamodb::LIST_STREAMS,
            dynamodb::DESCRIBE_STREAM,
            dynamodb::GET_SHARD_ITERATOR,
            dynamodb::GET_RECORDS,
            gamjavector::COMPACT_VECTORS,
        ] {
            assert!(
                TableBranchOp::from_iam_action(action).is_none(),
                "{action} must not be branch-supported"
            );
        }

        // Every catalog action advertising gamja:BranchId must belong to the supported contract.
        for spec in ACTION_CATALOG {
            if spec.context_keys.contains(&CONDITION_KEY_BRANCH_ID) {
                assert!(
                    S3_BRANCH_SUPPORTED_ACTIONS.contains(&spec.name)
                        || TABLE_BRANCH_SUPPORTED_ACTIONS.contains(&spec.name)
                        || VECTOR_BRANCH_SUPPORTED_ACTIONS.contains(&spec.name),
                    "ACTION_CATALOG entry {} advertises gamja:BranchId outside supported contract",
                    spec.name
                );
            }
        }
    }
}
