#![forbid(unsafe_code)]
//! Single registry of per-service [`BranchMergeApplier`]s and typed diff decoders.

use contracts::{
    ObjectService,
    branch::{BranchMergeApplier, MemberService},
};
use model::{Error, Result};
use std::{collections::BTreeMap, sync::Arc};
use volume::Snapshot;

pub use contracts::branch_merge::DecodedTableRow;

/// Service-owned decoder turning raw `\x82tbl/<tid>/row/...` overlay entries into typed table keys/items.
pub trait TableBranchDecoder: Send + Sync {
    /// Resolve a named table's row key prefix from the scan snapshot.
    fn row_prefix(&self, snap: &Snapshot, table: &str) -> Result<Vec<u8>>;

    /// Decode a raw table row key and optional raw encoded row value from `snap`.
    /// Returns `Ok(None)` for derived non-row table keys (e.g. `/lsi/` index entries).
    fn decode_row(
        &self,
        snap: &Snapshot,
        raw_key: &[u8],
        raw_value: Option<&[u8]>,
    ) -> Result<Option<DecodedTableRow>>;
}

/// Single registry mapping each [`MemberService`] to its write-path [`BranchMergeApplier`]
/// and typed diff decoders.
#[derive(Clone, Default)]
pub struct MergeApplierRegistry {
    pub(super) history: Arc<super::diff_history::CandidateCache>,
    appliers: BTreeMap<MemberService, Arc<dyn BranchMergeApplier>>,
    table_decoder: Option<Arc<dyn TableBranchDecoder>>,
    s3_objects: Option<Arc<dyn ObjectService>>,
}

impl MergeApplierRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register (or replace) the canonical [`BranchMergeApplier`] for its [`MemberService`].
    pub fn register(&mut self, applier: Arc<dyn BranchMergeApplier>) -> &mut Self {
        self.appliers.insert(applier.service(), applier);
        self
    }

    /// Builder-style applier registration.
    pub fn with_applier(mut self, applier: Arc<dyn BranchMergeApplier>) -> Self {
        self.register(applier);
        self
    }

    /// Attach the table row key/item decoder used by typed diff and merge.
    pub fn with_table_decoder(mut self, decoder: Arc<dyn TableBranchDecoder>) -> Self {
        self.table_decoder = Some(decoder);
        self
    }

    /// Attach the `main` [`ObjectService`] used to resolve current S3 ETags and versions.
    pub fn with_s3_objects(mut self, objects: Arc<dyn ObjectService>) -> Self {
        self.s3_objects = Some(objects);
        self
    }

    pub fn applier(&self, service: MemberService) -> Option<&Arc<dyn BranchMergeApplier>> {
        self.appliers.get(&service)
    }

    pub fn table_decoder(&self) -> Option<&Arc<dyn TableBranchDecoder>> {
        self.table_decoder.as_ref()
    }

    pub fn s3_objects(&self) -> Option<&Arc<dyn ObjectService>> {
        self.s3_objects.as_ref()
    }

    pub(super) fn s3_reader(&self, merging: bool) -> Result<&dyn ObjectService> {
        if merging && self.applier(MemberService::S3).is_none() {
            return Err(Error::InvalidArgument(
                "no registered S3 merge applier".into(),
            ));
        }
        self.s3_objects()
            .map(Arc::as_ref)
            .ok_or_else(|| Error::InvalidArgument("no registered S3 object reader".into()))
    }
}
