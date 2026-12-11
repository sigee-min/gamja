//! Typed branch merge execution contracts: [`BranchMergeApplier`], [`TypedChange`],
//! [`MergeCtx`], [`ApplyReport`], and [`S3MergeNotifier`].

use crate::{
    branch::{BranchDiffEntry, BranchId, MemberService, MergeStrategy},
    table::{Item, TableId, TableKey},
};
use model::{DatasetId, PreparedReceipt, Result};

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
    },
}

/// One typed entity change produced by branch diff and consumed by [`BranchMergeApplier`].
#[derive(Clone, Debug, PartialEq)]
pub struct TypedChange {
    pub entry: BranchDiffEntry,
    pub payload: TypedChangePayload,
}

/// Execution context passed to [`BranchMergeApplier::apply`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeCtx {
    pub merge_id: String,
    pub source_branch: BranchId,
    pub target_branch: BranchId,
    pub strategy: MergeStrategy,
    pub now_ms: u64,
}

/// Per-batch application counts returned by [`BranchMergeApplier::apply`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ApplyReport {
    pub applied: u64,
    pub skipped: u64,
}

/// Service-owned write-path applier invoked during typed branch merge.
pub trait BranchMergeApplier: Send + Sync {
    fn service(&self) -> MemberService;
    fn apply(&self, batch: &[TypedChange], ctx: &MergeCtx) -> Result<ApplyReport>;
}

/// Event emitted once per object applied by the S3 branch merge applier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct S3MergeEvent {
    pub event_name: &'static str,
    pub bucket: String,
    pub key: String,
    pub size: u64,
    pub etag: Option<String>,
    pub version_id: Option<String>,
}

/// Notification sink invoked by the S3 branch merge applier after each committed object change.
pub trait S3MergeNotifier: Send + Sync {
    fn on_object_event(&self, event: S3MergeEvent) -> Result<()>;
}
