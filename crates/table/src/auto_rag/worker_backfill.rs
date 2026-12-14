//! Backfill shares the live event publication protocol, including ownership
//! checks and recovery. Parallelism is across objects only.
use super::{
    PolicyRevisionSuperseded,
    store::load_idx_snap_for_generation,
    worker::{AutoRagWorker, ExecutedOutcome},
};
use contracts::{
    auto_rag::{AutoRagObjectEvent, AutoRagPolicy, DocChunkIndexRecord},
    table::TableId,
};
use model::{Result, io};

pub struct StagedBackfillChunk {
    committed: Vec<ExecutedOutcome>,
    pub failed: u64,
}

impl AutoRagWorker {
    /// Resolve the target schema once per page for the same derivation check as indexing.
    pub fn backfill_can_skip<'a>(
        &self,
        policy: &'a AutoRagPolicy,
        target_table_id: TableId,
        preserve_existing: bool,
    ) -> Result<impl Fn(&DocChunkIndexRecord, Option<&str>, &str, &str, u64) -> bool + 'a> {
        let schema = self.table_target.get_table_schema_by_id(target_table_id)?;
        let cdc = self.fastcdc;
        Ok(
            move |record: &DocChunkIndexRecord,
                  content_type: Option<&str>,
                  key: &str,
                  etag: &str,
                  size: u64| {
                let format = super::chunker::ContentFormat::detect(content_type, key);
                let derivation = contracts::auto_rag::DerivationFingerprint::new(
                    policy,
                    &schema,
                    format as u8,
                    Some(cdc),
                );
                record.permits_reuse(&policy.policy_id, &policy.source_bucket, key, derivation)
                    && (preserve_existing
                        || (size <= policy.max_object_bytes
                            && record.source_etag.as_deref() == Some(etag)))
            },
        )
    }

    /// Look up persisted [`DocChunkIndexRecord`]s for a batch of keys using a single snapshot.
    pub fn get_index_records_for_generation(
        &self,
        policy_id: &str,
        generation: u64,
        bucket: &str,
        object_keys: &[&str],
    ) -> Result<Vec<Option<DocChunkIndexRecord>>> {
        let snap = self.engine.store().snapshot()?;
        let slab = self.engine.slab_port();
        let mut out = Vec::with_capacity(object_keys.len());
        for &key in object_keys {
            out.push(load_idx_snap_for_generation(
                &snap,
                slab.as_ref(),
                policy_id,
                generation,
                bucket,
                key,
            )?);
        }
        Ok(out)
    }

    pub fn stage_backfill_chunk_for_generation(
        &self,
        policy: &AutoRagPolicy,
        items: Vec<(AutoRagObjectEvent, Option<DocChunkIndexRecord>)>,
        target_table_id: TableId,
        generation: u64,
        record_dlq_on_error: bool,
    ) -> Result<StagedBackfillChunk> {
        io::with_class(io::Class::Background, || {
            let mut result = StagedBackfillChunk {
                committed: Vec::with_capacity(items.len()),
                failed: 0,
            };
            for (event, _) in items {
                event.validate()?;
                match self.execute_policy_event_for_generation(
                    policy,
                    &event,
                    Some(target_table_id),
                    generation,
                    super::publication::Completion::Normal,
                ) {
                    Ok(success) => result.committed.push(success),
                    Err(err) if PolicyRevisionSuperseded::is_err(&err) => return Err(err),
                    Err(err) => {
                        if record_dlq_on_error {
                            self.record_policy_failure(policy, &event, &err)?;
                        }
                        result.failed += 1;
                    }
                }
            }
            Ok(result)
        })
    }
    pub fn commit_backfill_meta_for_generation(
        &self,
        policy: &AutoRagPolicy,
        chunks: Vec<StagedBackfillChunk>,
        generation: u64,
    ) -> Result<u64> {
        let mut committed = 0;
        for result in chunks.into_iter().flat_map(|c| c.committed) {
            if result.intent.policy != policy.policy_id || result.intent.generation != generation {
                return Err(model::Error::conflict(
                    "Auto-RAG backfill generation changed",
                ));
            }
            if !self.finish_publication(&result.intent)? {
                return Err(model::Error::conflict(
                    "Auto-RAG source changed during backfill",
                ));
            }
            committed += 1;
        }
        Ok(committed)
    }
}
