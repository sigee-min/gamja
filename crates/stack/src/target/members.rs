use crate::{
    engine::{PlanError, ResourceAddr, ResourceKind, ResourceKind as K},
    spec::StackSpec,
};
use contracts::branch_stack::MemberService;

/// Single-source descriptor for a data resource kind supported as a CoW stack-branch member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BranchMemberKind {
    pub kind: ResourceKind,
    pub service: MemberService,
    pub selector_hint: &'static str,
}

/// Supported CoW stack-branch member kinds.
///
/// RDB (#1483) and KV (#1486) add their kinds here in one place.
pub const SUPPORTED_BRANCH_MEMBER_KINDS: &[BranchMemberKind] = &[
    BranchMemberKind {
        kind: K::Bucket,
        service: MemberService::S3,
        selector_hint: "x-gamja-branch: ",
    },
    BranchMemberKind {
        kind: K::Table,
        service: MemberService::Table,
        selector_hint: "BranchName=",
    },
    BranchMemberKind {
        kind: K::Table,
        service: MemberService::Vector,
        selector_hint: "BranchName=",
    },
];

/// Returns the data-plane branch selector prefix for `service` from [`SUPPORTED_BRANCH_MEMBER_KINDS`].
pub(crate) fn member_selector_hint(service: MemberService) -> &'static str {
    SUPPORTED_BRANCH_MEMBER_KINDS
        .iter()
        .find(|entry| entry.service == service)
        .map_or("", |entry| entry.selector_hint)
}

fn table_has_vector_indexes(spec: &StackSpec, logical: &str) -> bool {
    spec.tables.get(logical).is_some_and(|table| {
        !table.vector_indexes.is_empty()
            || !table.sparse_indexes.is_empty()
            || !table.multi_vector_indexes.is_empty()
    })
}

pub(super) fn member_service_for(
    spec: &StackSpec,
    addr: &ResourceAddr,
    errors: &mut Vec<PlanError>,
) -> Option<MemberService> {
    let prefer_vector = addr.kind == K::Table && table_has_vector_indexes(spec, &addr.logical);
    let service = SUPPORTED_BRANCH_MEMBER_KINDS
        .iter()
        .filter(|entry| entry.kind == addr.kind)
        .min_by_key(|entry| prefer_vector && entry.service != MemberService::Vector)
        .map(|entry| entry.service);
    if service.is_none() {
        errors.push(PlanError::BranchMemberUnsupported {
            addr: addr.clone(),
            kind: addr.kind,
        });
    }
    service
}

/// Returns `true` if `service` is one of the declared member services for `kind`.
pub(crate) fn kind_matches_service(kind: ResourceKind, service: MemberService) -> bool {
    SUPPORTED_BRANCH_MEMBER_KINDS
        .iter()
        .any(|e| e.kind == kind && e.service == service)
}
