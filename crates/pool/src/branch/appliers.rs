#![forbid(unsafe_code)]
//! Per-service [`BranchMergeApplier`] implementations for Table and S3 write paths.

use contracts::{
    ObjectService,
    branch::{
        ApplyOutcome, ApplyReport, BranchMergeApplier, MemberService, MergeCtx, MergeStrategy,
        TableMergePort, TypedChange, TypedChangePayload,
    },
};
use model::{DatasetId, Error, ObjectCondition, ObjectInfo, Result};
use std::sync::Arc;

/// Applies merged table rows through the owning [`TableMergePort`], ensuring
/// GSI, LSI, CDC, and vector index maintenance execute identically to client writes.
pub struct TableMergeApplier {
    table: Arc<dyn TableMergePort>,
}

impl TableMergeApplier {
    pub fn new(table: Arc<dyn TableMergePort>) -> Self {
        Self { table }
    }
}

impl BranchMergeApplier for TableMergeApplier {
    fn service(&self) -> MemberService {
        MemberService::Table
    }

    fn apply(&self, batch: &[TypedChange], ctx: &MergeCtx) -> Result<ApplyOutcome> {
        let [change] = batch else {
            return Err(Error::InvalidArgument(
                "table merge requires one ordered mutation".into(),
            ));
        };
        let TypedChangePayload::TableItem {
            table_id,
            key,
            item,
        } = &change.payload
        else {
            return Err(Error::InvalidArgument(
                "TableMergeApplier received non-table payload".into(),
            ));
        };
        self.table.apply_merge_item(
            *table_id,
            key,
            item.as_ref(),
            change.entry.base_etag.as_deref(),
            ctx,
        )
    }
}

pub struct S3MergeApplier {
    objects: Arc<dyn ObjectService>,
}

impl S3MergeApplier {
    pub fn new(objects: Arc<dyn ObjectService>) -> Self {
        Self { objects }
    }
}

impl BranchMergeApplier for S3MergeApplier {
    fn service(&self) -> MemberService {
        MemberService::S3
    }

    fn apply(&self, batch: &[TypedChange], ctx: &MergeCtx) -> Result<ApplyOutcome> {
        let [change] = batch else {
            return Err(Error::InvalidArgument(
                "S3 merge requires one ordered mutation".into(),
            ));
        };
        let TypedChangePayload::S3Object {
            dataset_id,
            key,
            receipt,
            application_metadata,
            main_version,
            ..
        } = &change.payload
        else {
            return Err(Error::InvalidArgument(
                "S3MergeApplier received non-S3 TypedChangePayload".into(),
            ));
        };
        let condition = match ctx.strategy {
            MergeStrategy::PreferBranch => ObjectCondition::Any,
            _ => main_version.map_or(ObjectCondition::Missing, ObjectCondition::Version),
        };
        let result = self
            .objects
            .merge_object(contracts::branch_merge::ObjectMerge {
                dataset: *dataset_id,
                key,
                condition,
                receipt: receipt.as_ref(),
                metadata: application_metadata,
                ctx,
            });
        match result {
            Ok(()) => {}

            Err(err @ (Error::Conflict(_) | Error::NotFound))
                if condition != ObjectCondition::Any =>
            {
                let main = head_main_object(self.objects.as_ref(), *dataset_id, key)?;
                if main.as_ref().map(|info| info.version) == *main_version {
                    return Err(err);
                }
                return Ok(match ctx.strategy {
                    MergeStrategy::PreferMain => ApplyOutcome::Advanced(ApplyReport {
                        applied: 0,
                        skipped: 1,
                    }),
                    _ => ApplyOutcome::Conflict {
                        main_etag: main.as_ref().map(object_info_etag),
                        main_version: main.map(|info| info.version),
                    },
                });
            }
            Err(err) => return Err(err),
        }
        Ok(ApplyOutcome::Advanced(ApplyReport {
            applied: 1,
            skipped: 0,
        }))
    }
}

pub(super) fn head_main_object(
    objects: &dyn ObjectService,
    dataset: DatasetId,
    key: &str,
) -> Result<Option<ObjectInfo>> {
    match objects.head_object(dataset, key) {
        Ok(info) => Ok(Some(info)),
        Err(Error::NotFound) => Ok(None),
        Err(err) => Err(err),
    }
}

/// Compute the canonical ETag string for an [`ObjectInfo`].
pub(crate) fn object_info_etag(info: &ObjectInfo) -> String {
    info.content_hash
        .map(|h| model::hex::encode(&h.0))
        .unwrap_or_else(|| model::hex::encode(&info.version.0))
}
