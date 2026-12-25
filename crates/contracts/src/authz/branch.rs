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
