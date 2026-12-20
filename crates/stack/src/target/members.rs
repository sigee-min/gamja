use crate::{
    engine::{ResourceAddr, ResourceKind, ResourceKind as K},
    spec::StackSpec,
};
use contracts::branch_stack::{MemberService, MemberSpec};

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

/// Returns `true` if `kind` is declared as a supported stack-branch member kind.
pub fn is_supported_branch_member_kind(kind: ResourceKind) -> bool {
    SUPPORTED_BRANCH_MEMBER_KINDS
        .iter()
        .any(|entry| entry.kind == kind)
}

/// Returns the data-plane branch selector prefix for `service` from [`SUPPORTED_BRANCH_MEMBER_KINDS`].
pub fn member_selector_hint(service: MemberService) -> &'static str {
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

/// Resolves the [`MemberSpec`] for a data resource in `main`'s inventory using
/// [`SUPPORTED_BRANCH_MEMBER_KINDS`]. Returns `None` if the kind is not yet supported.
pub fn member_spec_for(
    spec: &StackSpec,
    addr: &ResourceAddr,
    physical: &str,
) -> Option<MemberSpec> {
    let prefer_vector = addr.kind == K::Table && table_has_vector_indexes(spec, &addr.logical);
    let mut fallback = None;
    for entry in SUPPORTED_BRANCH_MEMBER_KINDS
        .iter()
        .filter(|e| e.kind == addr.kind)
    {
        if prefer_vector && entry.service == MemberService::Vector {
            return Some(MemberSpec::new(entry.service, physical));
        }
        fallback.get_or_insert(entry);
    }
    fallback.map(|entry| MemberSpec::new(entry.service, physical))
}

/// Returns `true` if `service` is one of the declared member services for `kind`.
pub(crate) fn kind_matches_service(kind: ResourceKind, service: MemberService) -> bool {
    SUPPORTED_BRANCH_MEMBER_KINDS
        .iter()
        .any(|e| e.kind == kind && e.service == service)
}
