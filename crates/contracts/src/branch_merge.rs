//! Typed branch merge execution contracts: [`BranchMergeApplier`], [`TypedChange`],
//! [`MergeCtx`], and [`ApplyReport`].

use crate::{
    branch::{BranchDiffEntry, BranchId, MemberService, MergeStrategy},
    table::{Item, TableId, TableKey},
};
use model::{DatasetId, ObjectVersion, PreparedReceipt, Result};

/// Internal phase selected by the trusted stack coordinator. A preflight
/// executes the same candidate and conflict checks without claiming a source.
pub enum MergePass<'a> {
    Check(&'a mut dyn FnMut(&crate::branch::DiffKey) -> Result<()>),
    Apply,
    Restore { safety_generation: u64 },
}

impl MergePass<'_> {
    pub fn checking(&self) -> bool {
        matches!(self, Self::Check(_))
    }

    pub fn restore_cut(&self) -> Option<u64> {
        match self {
            Self::Restore { safety_generation } => Some(*safety_generation),
            _ => None,
        }
    }
}

/// Decoded primary table row key and optional decoded item from a branch overlay snapshot.
#[derive(Clone, Debug)]
pub struct DecodedTableRow {
    pub table_id: TableId,
    pub table_name: String,
    pub key: TableKey,
    pub pk: Item,
    pub item: Option<Item>,
}

/// Typed payload carried by a [`TypedChange`] for per-service write-path application.
#[derive(Clone, Debug, PartialEq)]
pub enum TypedChangePayload {
    /// Table row upsert (`Some(item)`) or delete (`None`).
    TableItem {
        table_id: TableId,
        key: TableKey,
        item: Option<Item>,
    },
    /// S3 object upsert (`Some(receipt)`) or delete (`None`).
    S3Object {
        dataset_id: DatasetId,
        bucket: String,
        key: String,
        receipt: Option<PreparedReceipt>,
        application_metadata: Vec<u8>,
        /// Version observed on main while scanning this candidate, if present.
        main_version: Option<ObjectVersion>,
    },
}

/// One typed entity change produced by branch diff and consumed by [`BranchMergeApplier`].
#[derive(Clone, Debug, PartialEq)]
pub struct TypedChange {
    pub detail: Option<crate::branch::DiffImages>,
    pub entry: BranchDiffEntry,
    pub payload: TypedChangePayload,
}

/// Internal, conditional native publication under a frozen source branch.
#[derive(Clone, Copy)]
pub struct ObjectMerge<'a> {
    pub dataset: DatasetId,
    pub key: &'a str,
    pub condition: model::ObjectCondition,
    pub receipt: Option<&'a PreparedReceipt>,
    pub metadata: &'a [u8],
    pub ctx: &'a MergeCtx,
}

/// Execution context passed to [`BranchMergeApplier::apply`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeCtx {
    pub merge_id: String,
    pub source_branch: BranchId,
    pub target_branch: BranchId,
    pub strategy: MergeStrategy,
    pub now_ms: u64,
    /// Raw row/overlay cursor committed with the service effect.
    pub cursor: Vec<u8>,
}

/// Exactly one checkpoint step for a non-conflicting change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyReport {
    Applied,
    Skipped,
}

/// Service outcome for an ordered merge effect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApplyOutcome {
    Advanced(ApplyReport),
    Conflict {
        main_etag: Option<String>,
        main_version: Option<ObjectVersion>,
    },
}

/// Table-only internal merge capability. The row transition, CDC and merge cursor must
/// commit together under the owning table writer; a conflict leaves all three unchanged.
pub trait TableMergePort: Send + Sync {
    fn apply_merge_item(
        &self,
        table_id: TableId,
        key: &TableKey,
        item: Option<Item>,
        base_etag: Option<&str>,
        ctx: &MergeCtx,
    ) -> Result<ApplyOutcome>;
}

/// Service-owned write-path applier invoked during typed branch merge.
pub trait BranchMergeApplier: Send + Sync {
    fn service(&self) -> MemberService;
    /// One call advances at most one cursor position. Empty and multi-change
    /// slices cannot cross this boundary.
    ///
    /// ```compile_fail
    /// use contracts::branch::{BranchMergeApplier, MergeCtx, TypedChange};
    /// fn batch(port: &dyn BranchMergeApplier, changes: &[TypedChange], ctx: &MergeCtx) {
    ///     port.apply(&changes[0].entry, changes, ctx).unwrap();
    /// }
    /// ```
    fn apply(
        &self,
        entry: &BranchDiffEntry,
        payload: TypedChangePayload,
        ctx: &MergeCtx,
    ) -> Result<ApplyOutcome>;
}
