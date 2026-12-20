//! Bulk construction and statement-deadline checks for durable `pgvector` indexes.

use super::{
    CachedPostingStorage, LiveVectorIndex, VectorIndexRegistry, check_dim, new_directory,
    persist::{DurableBuildBatch, RecordMapping, persist_full_index},
    pk_hash64,
};
use crate::{
    catalog::{IndexMeta, VectorOpClass},
    exec::check_statement_deadline,
};
use contracts::{rdb::RdbResult, slab::SlabPort};
use std::{collections::BTreeMap, time::Instant};
use vector::spfresh::{VectorUpsert, lire::apply_mutations_checked};
use volume::Store;

impl VectorIndexRegistry {
    /// Create or replace an index entry, persisting metadata, postings, record mappings, and
    /// `SlabFabric` centroid directory durably while releasing any replaced extent.
    ///
    /// In-memory preparation honors `deadline` at row, posting-list, and pre-publication boundaries.
    /// Once durable persistence starts, publication completes non-interruptibly.
    pub fn build_index(
        &self,
        meta: &IndexMeta,
        dim: usize,
        initial: &[(Vec<u8>, Vec<f32>)],
        deadline: Option<Instant>,
        store: &Store,
        slab: &dyn SlabPort,
    ) -> RdbResult<()> {
        check_statement_deadline(deadline)?;
        let key = (meta.db_id, meta.index_oid);
        let metric = meta
            .vector_op_class
            .unwrap_or(VectorOpClass::L2)
            .to_distance_metric();
        let effective_dim = dim.max(initial.first().map_or(0, |(_, v)| v.len())).max(1);
        let mut live = LiveVectorIndex {
            method: meta.method,
            metric,
            dim: effective_dim,
            directory: new_directory(effective_dim, metric)?,
            storage: CachedPostingStorage::default(),
            id_to_pk: BTreeMap::new(),
            pk_to_meta: BTreeMap::new(),
            next_id: 1,
            generation: 1,
        };
        if !initial.is_empty() {
            let mut upserts = Vec::with_capacity(initial.len());
            for (pk, vec) in initial {
                check_statement_deadline(deadline)?;
                check_dim("vector", vec.len(), live.dim)?;
                let rec_id = live.next_id;
                live.next_id = live.next_id.saturating_add(1);
                live.id_to_pk.insert(rec_id, pk.clone());
                live.pk_to_meta.insert(pk.clone(), (rec_id, None, 1));
                upserts.push(VectorUpsert {
                    id: rec_id,
                    version: 1,
                    pk_hash: pk_hash64(pk),
                    old_list_id: None,
                    vector: vec.as_slice(),
                });
            }
            // Keep one logical mutation group: the initial centroids, posting
            // assignments and directory version all depend on the full input.
            let outcome =
                apply_mutations_checked(&live.directory, &mut live.storage, &upserts, &[], |_| {
                    check_statement_deadline(deadline)
                })?;
            check_statement_deadline(deadline)?;
            live.storage
                .apply(&outcome.deleted_list_ids, outcome.updated_lists);
            live.directory = outcome.directory;
            for (rec_id, list_id, ver) in outcome.moved_records {
                check_statement_deadline(deadline)?;
                if let Some(pk) = live.id_to_pk.get(&rec_id) {
                    live.pk_to_meta
                        .insert(pk.clone(), (rec_id, Some(list_id), ver));
                }
            }
        }

        let mut records = Vec::with_capacity(live.pk_to_meta.len());
        for (pk, &(rec_id, list_id, version)) in &live.pk_to_meta {
            check_statement_deadline(deadline)?;
            records.push((
                rec_id,
                RecordMapping {
                    list_id,
                    version,
                    pk: pk.clone(),
                },
            ));
        }
        let durability = self.durability_for(store)?;
        // Final cancellation boundary before the non-interruptible durable
        // persistence and in-memory publication section.
        let mut indexes = self.indexes.write();
        check_statement_deadline(deadline)?;
        persist_full_index(
            &DurableBuildBatch {
                key,
                meta: live.meta(),
                directory: &live.directory,
                lists: &live.storage.lists,
                records: &records,
            },
            store,
            durability.as_ref(),
            slab,
        )
        .inspect_err(|_| {
            indexes.remove(&key);
        })?;

        indexes.insert(key, live);
        Ok(())
    }
}
