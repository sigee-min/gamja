//! Incremental upsert, delete, moved-record projection, and delta publication for vector indexes.

use super::{
    LiveVectorIndex, VectorIndexKey, VectorIndexRegistry, check_dim, new_directory,
    persist::{DurableDeltaBatch, RecordMapping, VectorIndexMeta, persist_delta},
    pk_hash64,
};
use contracts::{
    rdb::{RdbError, RdbResult},
    slab::SlabPort,
};
use std::collections::{
    BTreeMap,
    btree_map::{Entry, OccupiedEntry},
};
use vector::spfresh::{LireOutcome, PostingListId, VectorDelete, VectorUpsert, apply_mutations};
use volume::Store;

type PutRecords = Vec<(u64, RecordMapping)>;

struct PendingDelta<'a> {
    dim: usize,
    next_id: u64,
    outcome: Option<LireOutcome>,
    put_records: PutRecords,
    delete_record_ids: &'a [u64],
}

fn project_moved_records(
    id_to_pk: &BTreeMap<u64, Vec<u8>>,
    moved_records: &[(u64, PostingListId, u64)],
    target_id: u64,
    allow_target: bool,
) -> RdbResult<(Option<PostingListId>, PutRecords)> {
    let mut target_list = None;
    let mut put_records = Vec::with_capacity(moved_records.len() + usize::from(allow_target));
    for &(moved_id, list_id, moved_ver) in moved_records {
        if moved_id == target_id {
            if !allow_target {
                return Err(RdbError::from_model_error(model::Error::corruption(
                    format!("deleted vector record {target_id} reported as moved"),
                )));
            }
            target_list = Some(list_id);
        } else {
            let pk = id_to_pk.get(&moved_id).ok_or_else(|| {
                RdbError::from_model_error(model::Error::corruption(format!(
                    "missing vector record mapping for moved id {moved_id}"
                )))
            })?;
            put_records.push((
                moved_id,
                RecordMapping {
                    list_id: Some(list_id),
                    version: moved_ver,
                    pk: pk.clone(),
                },
            ));
        }
    }
    Ok((target_list, put_records))
}

impl VectorIndexRegistry {
    /// Hydrate `key` before locking, then run `op` while holding its exclusive occupied entry.
    fn with_hydrated_entry(
        &self,
        key: VectorIndexKey,
        store: &Store,
        slab: &dyn SlabPort,
        op: impl FnOnce(OccupiedEntry<'_, VectorIndexKey, LiveVectorIndex>) -> RdbResult<()>,
    ) -> RdbResult<()> {
        if !self.hydrate_index(key, store, slab)? {
            return Ok(());
        }
        match self.indexes.write().entry(key) {
            Entry::Occupied(entry) => op(entry),
            Entry::Vacant(_) => Ok(()),
        }
    }

    /// Persist and publish an incremental delta under the caller's write guard.
    fn publish_delta(
        &self,
        mut entry: OccupiedEntry<'_, VectorIndexKey, LiveVectorIndex>,
        store: &Store,
        slab: &dyn SlabPort,
        delta: PendingDelta<'_>,
        apply_keys: impl FnOnce(&mut LiveVectorIndex),
    ) -> RdbResult<()> {
        let key = *entry.key();
        let live = entry.get();
        let meta = VectorIndexMeta {
            dim: delta.dim,
            next_id: delta.next_id,
            generation: live.generation.saturating_add(1),
            ..live.meta()
        };
        let (directory, updated_lists, deleted_list_ids) = delta
            .outcome
            .as_ref()
            .map_or((&live.directory, &[][..], &[][..]), |o| {
                (&o.directory, &o.updated_lists[..], &o.deleted_list_ids[..])
            });
        let durability = self.durability_for(store)?;
        if let Err(e) = persist_delta(
            &DurableDeltaBatch {
                key,
                meta,
                directory,
                updated_lists,
                deleted_list_ids,
                put_records: &delta.put_records,
                delete_record_ids: delta.delete_record_ids,
            },
            store,
            durability.as_ref(),
            slab,
        ) {
            entry.remove();
            return Err(e);
        }
        let live = entry.get_mut();
        live.dim = meta.dim;
        live.next_id = meta.next_id;
        live.generation = meta.generation;
        if let Some(o) = delta.outcome {
            live.directory = o.directory;
            live.storage.apply(&o.deleted_list_ids, o.updated_lists);
        }
        for (id, rec) in delta.put_records {
            live.pk_to_meta
                .insert(rec.pk, (id, rec.list_id, rec.version));
        }
        apply_keys(live);
        Ok(())
    }

    /// Incrementally upsert a vector for `pk` into an existing index and commit durably.
    pub(crate) fn upsert(
        &self,
        key: VectorIndexKey,
        pk: Vec<u8>,
        vec: Vec<f32>,
        store: &Store,
        slab: &dyn SlabPort,
    ) -> RdbResult<()> {
        self.with_hydrated_entry(key, store, slab, |mut entry| {
            let live = entry.get_mut();
            let replacement_dir = if live.id_to_pk.is_empty() && live.dim != vec.len() {
                Some(new_directory(vec.len(), live.metric)?)
            } else {
                check_dim("vector", vec.len(), live.dim)?;
                None
            };

            let (rec_id, old_list_id, version, allocated_new) =
                if let Some(&(id, list_id, ver)) = live.pk_to_meta.get(&pk) {
                    (id, list_id, ver.saturating_add(1), false)
                } else {
                    (live.next_id, None, 1, true)
                };
            let outcome = apply_mutations(
                replacement_dir.as_ref().unwrap_or(&live.directory),
                &mut live.storage,
                &[VectorUpsert {
                    id: rec_id,
                    version,
                    pk_hash: pk_hash64(&pk),
                    old_list_id,
                    vector: vec.as_slice(),
                }],
                &[],
            )
            .map_err(RdbError::from_model_error)?;

            let (moved_list, mut put_records) =
                project_moved_records(&live.id_to_pk, &outcome.moved_records, rec_id, true)?;
            put_records.push((
                rec_id,
                RecordMapping {
                    list_id: moved_list.or(old_list_id),
                    version,
                    pk: pk.clone(),
                },
            ));
            let delta = PendingDelta {
                dim: vec.len(),
                next_id: live.next_id.saturating_add(u64::from(allocated_new)),
                outcome: Some(outcome),
                put_records,
                delete_record_ids: &[],
            };
            self.publish_delta(entry, store, slab, delta, |live| {
                if allocated_new {
                    live.id_to_pk.insert(rec_id, pk);
                }
            })
        })
    }

    /// Incrementally delete a vector for `pk` from an existing index and commit durably.
    pub fn delete(
        &self,
        key: VectorIndexKey,
        pk: &[u8],
        store: &Store,
        slab: &dyn SlabPort,
    ) -> RdbResult<()> {
        self.with_hydrated_entry(key, store, slab, |mut entry| {
            let live = entry.get_mut();
            let Some(&(rec_id, list_id, _)) = live.pk_to_meta.get(pk) else {
                return Ok(());
            };
            let (outcome, put_records) = if let Some(list_id) = list_id {
                let delete = VectorDelete {
                    id: rec_id,
                    list_id,
                };
                let o = apply_mutations(&live.directory, &mut live.storage, &[], &[delete])
                    .map_err(RdbError::from_model_error)?;
                let (_, puts) =
                    project_moved_records(&live.id_to_pk, &o.moved_records, rec_id, false)?;
                (Some(o), puts)
            } else {
                (None, Vec::new())
            };
            let delta = PendingDelta {
                dim: live.dim,
                next_id: live.next_id,
                outcome,
                put_records,
                delete_record_ids: &[rec_id],
            };
            self.publish_delta(entry, store, slab, delta, |live| {
                live.pk_to_meta.remove(pk);
                live.id_to_pk.remove(&rec_id);
            })
        })
    }
}
