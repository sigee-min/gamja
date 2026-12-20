//! Branch-to-main table merge application separated from single-item writes.

use super::encode_row_key;
use crate::{
    engine::{
        TableEngine, WriteContext, WriteOpKind,
        projection::{validate_key_against_schema, validate_platform_key_not_reserved},
    },
    keys,
};
use branch::{
    codec::{decode_merge_progress, encode_merge_progress, row_etag},
    decode_ref, keys as br,
};
use contracts::{
    branch::{ApplyOutcome, ApplyReport, BranchStatus, MergeCtx, MergeStrategy, TableMergePort},
    table::{DeleteItemReq, Item, PutItemReq, ReturnValues, TableId, TableKey},
};
use model::{Error, Result};

impl TableMergePort for TableEngine {
    fn apply_merge_item(
        &self,
        table_id: TableId,
        key: &TableKey,
        item: Option<Item>,
        base_etag: Option<&str>,
        merge: &MergeCtx,
    ) -> Result<ApplyOutcome> {
        let row_key = encode_row_key(table_id, key)?;
        if row_key != merge.cursor {
            return Err(Error::InvalidArgument(
                "table merge cursor does not identify row".into(),
            ));
        }
        let schema = self.get_table_schema(table_id)?;
        validate_key_against_schema(key, &schema.key_schema)?;
        validate_platform_key_not_reserved(&schema, key)?;
        // Keep calling prepare_put_item/prepare_delete_item to preserve
        // ac6_delta_reads' exact schema-read count.
        let (prepared_schema, prepared_put) = match item {
            Some(item) => {
                let req = PutItemReq {
                    table_id,
                    item,
                    condition: None,
                    return_values: ReturnValues::None,
                };
                let (put_key, put_schema) = {
                    let prepared = self.prepare_put_item(&req)?;
                    (prepared.key, prepared.schema)
                };
                if keys::row_key(table_id, &put_key)? != row_key {
                    return Err(Error::InvalidArgument(
                        "table merge item has different primary key".into(),
                    ));
                }
                (put_schema, Some((req, put_key)))
            }
            None => {
                let delete = DeleteItemReq {
                    table_id,
                    key: key.clone(),
                    condition: None,
                    return_values: ReturnValues::None,
                };
                (self.prepare_delete_item(&delete)?.schema, None)
            }
        };
        if prepared_schema != schema {
            return Err(Error::Conflict(
                "table schema changed during merge preparation".into(),
            ));
        }
        let ctx = WriteContext {
            table_id,
            kind: if prepared_put.is_some() {
                WriteOpKind::PutItem
            } else {
                WriteOpKind::DeleteItem
            },
        };
        self.with_table_io_class(&schema, || {
            self.bridge.before_write(&ctx)?;
            let outcome = self.execute_write_tx(table_id, &ctx, |tx| {
                let progress_key = br::branch_merge_key(&merge.merge_id)?;
                let mut progress = tx
                    .get(&progress_key)?
                    .map(|raw| decode_merge_progress(&raw))
                    .transpose()?
                    .ok_or_else(|| Error::Conflict("missing durable merge checkpoint".into()))?;
                let binding = tx.get(&br::branch_merge_binding_key(&merge.source_branch))?;
                let source = tx
                    .get(&br::branch_meta_key(&merge.source_branch))?
                    .map(|raw| decode_ref(&raw))
                    .transpose()?;
                if binding.as_deref() != Some(merge.merge_id.as_bytes())
                    || source.is_none_or(|source| source.status != BranchStatus::Merging)
                {
                    return Err(Error::Conflict(
                        "source branch merge fence is not held".into(),
                    ));
                }
                tx.retain_merge_preimage(row_key.clone())?;
                let current = tx.with_value(&row_key, |raw| Ok(row_etag(raw)))?;
                let conflict = current.as_deref() != base_etag;
                let report = if conflict && merge.strategy == MergeStrategy::FailOnConflict {
                    return Ok(ApplyOutcome::Conflict {
                        main_etag: current,
                        main_version: None,
                    });
                } else if conflict && merge.strategy == MergeStrategy::PreferMain {
                    ApplyReport::Skipped
                } else {
                    let (write_key, new_item) = match &prepared_put {
                        Some((req, put_key)) => (put_key, Some(&req.item)),
                        None => (key, None),
                    };
                    self.apply_put_delete_tx(
                        tx,
                        &prepared_schema,
                        super::PutDeleteOp {
                            key: write_key,
                            new_item,
                            return_values: ReturnValues::None,
                            cond: None,
                            row_key: Some(row_key),
                        },
                    )?;
                    ApplyReport::Applied
                };
                progress.advance(merge, report)?;
                tx.put_branch_kv(&progress_key, &encode_merge_progress(&progress)?)?;
                Ok(ApplyOutcome::Advanced(report))
            })?;
            if let ApplyOutcome::Advanced(report) = outcome {
                self.bridge.after_commit(&ctx, self.store.generation()?)?;
                if report == ApplyReport::Applied {
                    self.record_write(table_id);
                }
            }
            Ok(outcome)
        })
    }
}
