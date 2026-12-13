#![forbid(unsafe_code)]
//! Per-service [`BranchMergeApplier`] implementations for Table and S3 write paths.

use crate::approval::Runtime;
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

/// Resolve the approval owner of a bucket before taking the object barrier.
pub type MergeRuntimeResolver = Arc<dyn Fn(DatasetId) -> Result<Arc<Runtime>> + Send + Sync>;

pub struct S3MergeApplier {
    runtime: MergeRuntimeResolver,
}

impl S3MergeApplier {
    pub fn new(runtime: MergeRuntimeResolver) -> Self {
        Self { runtime }
    }
}

fn checkpoint(raw: &mut dyn kv::RawKv, ctx: &MergeCtx) -> Result<()> {
    let key = branch::keys::branch_merge_key(&ctx.merge_id)?;
    let bytes = raw.get(&key)?.ok_or(Error::NotFound)?;
    let mut progress = branch::codec::decode_merge_progress(&bytes)?;
    if raw
        .get(&branch::keys::branch_merge_binding_key(&ctx.source_branch))?
        .as_deref()
        != Some(ctx.merge_id.as_bytes())
    {
        return Err(Error::conflict("merge source binding changed"));
    }
    progress.advance(
        ctx,
        ApplyReport {
            applied: 1,
            skipped: 0,
        },
    )?;
    raw.put(&key, &branch::codec::encode_merge_progress(&progress)?)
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
        if *dataset_id == DatasetId::SYSTEM
            || receipt
                .as_ref()
                .is_some_and(|r| r.dataset_id != *dataset_id)
            || ctx.cursor != contracts::branch_cow::branch_obj_key(*dataset_id, key)?
        {
            return Err(Error::InvalidArgument(
                "invalid merge object identity".into(),
            ));
        }
        let runtime = (self.runtime)(*dataset_id)?;
        runtime.require_writable()?;
        let _barrier = runtime.enter_barrier(runtime.object_footprint(*dataset_id, key)?)?;
        runtime.settle_pending(|| {
            runtime
                .bound
                .shared
                .objects
                .has_pending_key(*dataset_id, key)
        })?;
        let pool = &runtime.bound.pool;
        let result = match receipt {
            Some(rcpt) => pool
                .metadata
                .commit_native_object(
                    pool.store.id(),
                    *dataset_id,
                    key,
                    condition,
                    application_metadata,
                    |tx| {
                        tx.with_raw_kv(|raw| {
                            checkpoint(raw, ctx)?;
                            pool.blob.clone_receipt_kv(raw, rcpt)
                        })
                    },
                )
                .and_then(|result| match result {
                    metadata::NativeCommit::Published(_) => Ok(()),
                    metadata::NativeCommit::OperationCollision(_) => {
                        Err(Error::conflict("merge operation collision"))
                    }
                }),
            None => pool
                .metadata
                .delete_object_with(*dataset_id, key, condition, |tx| {
                    tx.with_raw_kv(|raw| checkpoint(raw, ctx))
                }),
        };
        drop(_barrier);
        match result {
            Ok(()) => {}

            Err(err @ (Error::Conflict(_) | Error::NotFound))
                if condition != ObjectCondition::Any =>
            {
                let main = head_main_object(runtime.user_objects().as_ref(), *dataset_id, key)?;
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
