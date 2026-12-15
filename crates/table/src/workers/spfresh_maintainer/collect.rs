use super::{
    IndexTarget,
    persist::{RetainedLogicalInventory, load_inventory},
};
use crate::{
    engine::{
        TableEngine,
        codec::{SpfreshMapEntry, VecIndexManifest, decode_vec_delta, pk_hash_u64},
        store_io,
        vector_tiering::{
            ColdVectorManifest, load_cold_manifest_snap, load_full_cold_posting_list,
        },
    },
    keys,
};
use contracts::{
    slab::{ExtentPtr, SlabPort},
    table::{TableId, TableKey},
};
use model::{Error, Result};
use std::ops::{Bound, ControlFlow};
use vector::spfresh::{
    CentroidDirectory, DirEntry, LireOutcome, PostingList, PostingListId, PostingStorage,
    SpfreshConfig, VectorDelete, VectorRecordId, VectorUpsert, apply_mutations,
};
use volume::{PageCursorIter, Snapshot};

struct SnapshotPostingStorage<'a> {
    snap: &'a Snapshot,
    config: &'a SpfreshConfig,
    entries: model::IntHashMap<PostingListId, &'a DirEntry>,
    slab: &'a dyn SlabPort,
    table_id: TableId,
    vidx_id: u32,
    cold_manifest: Option<&'a ColdVectorManifest>,
}

impl PostingStorage for SnapshotPostingStorage<'_> {
    fn load_list(&mut self, list_id: PostingListId) -> Result<PostingList> {
        let list = match store_io::load_posting_list(
            self.snap,
            self.slab,
            self.table_id,
            self.vidx_id,
            list_id,
        ) {
            Ok(list) => Ok(list),
            Err(Error::NotFound) => {
                if let Some(manifest) = self.cold_manifest
                    && manifest.lists.contains_key(&list_id)
                {
                    load_full_cold_posting_list(self.slab, manifest, list_id)
                } else {
                    Err(Error::NotFound)
                }
            }
            Err(err) => Err(err),
        }?;
        let entry = self
            .entries
            .get(&list_id)
            .ok_or_else(|| Error::corruption("posting missing from directory"))?;
        list.check_generation(entry, self.config)?;
        Ok(list)
    }
}

pub(super) struct PendingUpsert {
    pub(super) record_id: VectorRecordId,
    pub(super) version: u64,
    pub(super) pk_hash: u64,
    pub(super) old_list_id: Option<PostingListId>,
    delta_index: usize,
    pub(super) key: TableKey,
    pub(super) comp_key: Vec<u8>,
    pub(super) is_new: bool,
}

/// The decoded vector is shared by mutation and compare-before-clear. Never
/// retain a second copy of the raw vector for the lifetime of a window.
pub(super) struct Delta {
    pub(super) key: Vec<u8>,
    pub(super) vector: Option<Vec<f32>>,
}

pub(super) struct DeltaCursor {
    after: Vec<u8>,
    through: Vec<u8>,
}

pub(super) struct CollectedDeltaBatch {
    pub(super) resume: Option<DeltaCursor>,
    pub(super) pending_upserts: Vec<PendingUpsert>,
    pub(super) deletes: Vec<VectorDelete>,
    pub(super) deleted_records: Vec<(VectorRecordId, Vec<u8>)>,
    pub(super) delta_keys_to_clear: Vec<Delta>,
    pub(super) next_record_id: u64,
    pub(super) next_record_version: u64,
}

pub(super) struct LoadedIndexState {
    pub(super) old_manifest: VecIndexManifest,
    pub(super) needs_reconcile: bool,
    pub(super) dir: CentroidDirectory,
    pub(super) manifest_key: Vec<u8>,
    pub(super) cold_manifest: Option<ColdVectorManifest>,
    pub(super) retained_inventory: RetainedLogicalInventory,
}

pub(super) fn load_index_state(
    snap: &Snapshot,
    slab: &dyn SlabPort,
    target: &IndexTarget,
    config: SpfreshConfig,
) -> Result<LoadedIndexState> {
    let manifest_key = VecIndexManifest::meta_key(target.table_id, target.vidx_id)?;
    let (old_manifest, manifest_present) = match snap.get(&manifest_key)? {
        Some(raw) => (VecIndexManifest::decode(&raw)?, true),
        None => (VecIndexManifest::default(), false),
    };
    let dir = match store_io::load_centroid_directory(snap, slab, target.table_id, target.vidx_id)?
    {
        Some(d) if d.config.nlist_target != config.nlist_target => {
            return Err(Error::corruption(
                "SPFresh directory nlist disagrees with table schema",
            ));
        }
        Some(d) => d,
        None => CentroidDirectory::new(config)?,
    };
    let cold_manifest = load_cold_manifest_snap(snap, slab, target.table_id, target.vidx_id)?;
    let (retained_inventory, dirty) =
        load_inventory(snap, target, cold_manifest.as_ref(), &old_manifest)?;
    Ok(LoadedIndexState {
        old_manifest,
        needs_reconcile: manifest_present && dirty,
        dir,
        manifest_key,
        cold_manifest,
        retained_inventory,
    })
}

pub(super) fn collect_delta_batch(
    snap: &Snapshot,
    target: &IndexTarget,
    old_manifest: &VecIndexManifest,
    resume: Option<DeltaCursor>,
    budget: usize,
) -> Result<CollectedDeltaBatch> {
    let mut batch = CollectedDeltaBatch {
        resume: None,
        pending_upserts: Vec::new(),
        deletes: Vec::new(),
        deleted_records: Vec::new(),
        delta_keys_to_clear: Vec::new(),
        next_record_id: old_manifest.next_record_id,
        next_record_version: old_manifest.next_record_version,
    };

    let delta_prefix = keys::vec_delta_index_prefix(target.table_id, target.vidx_id)?;
    // Bound both the cursor page and retained decoded payload. Always take
    // one row, even when a single high-dimensional vector exceeds the budget.
    if !snap.may_contain_prefix(&delta_prefix) {
        return Ok(batch);
    }
    // Reserve a quarter for the current scan page, including worst-case keys.
    let page_budget = budget / 4;
    let page_size = page_budget / (volume::tree::MAX_KEY_BYTES + target.dim * size_of::<f32>() + 5);
    let after = resume.as_ref().map(|r| r.after.as_slice());
    let upper = resume
        .as_ref()
        .map_or(Bound::Unbounded, |r| Bound::Included(r.through.as_slice()));
    let mut cursor =
        PageCursorIter::from_fetcher(&delta_prefix, page_size, |cursor: Option<&[u8]>, limit| {
            snap.scan_prefix_bounded(&delta_prefix, cursor.or(after), upper, false, limit)
        });
    let mut remaining = budget - page_budget;
    let next = cursor.visit_until(|k, v| {
        let charge = k.len() * 3 + v.len() + size_of::<PendingUpsert>() + size_of::<Delta>();
        if charge > remaining
            && let Some(last) = batch.delta_keys_to_clear.last()
        {
            return Ok(ControlFlow::Break(last.key.clone()));
        }
        remaining = remaining.saturating_sub(charge);
        let key = keys::decode_vec_delta_key(target.table_id, target.vidx_id, k)?;
        let comp_key = key.encode_composite_key()?;
        let map_key = keys::spfresh_map_key(target.table_id, target.vidx_id, &comp_key)?;
        let existing = snap
            .get(&map_key)?
            .map(|raw| SpfreshMapEntry::decode(&raw))
            .transpose()?;
        let vector = decode_vec_delta(v, target.dim)?;
        match &vector {
            Some(_) => {
                let (record_id, old_list_id, is_new) = match existing {
                    Some(entry) => (entry.record_id, Some(entry.list_id), false),
                    None => {
                        let id = batch.next_record_id;
                        batch.next_record_id =
                            batch.next_record_id.checked_add(1).ok_or_else(|| {
                                Error::ResourceExhausted("SPFresh record id overflow".into())
                            })?;
                        (id, None, true)
                    }
                };
                let version = batch.next_record_version;
                batch.next_record_version =
                    batch.next_record_version.checked_add(1).ok_or_else(|| {
                        Error::ResourceExhausted("SPFresh record version overflow".into())
                    })?;
                let pk_hash = pk_hash_u64(&key.pk)?;
                batch.pending_upserts.push(PendingUpsert {
                    record_id,
                    version,
                    pk_hash,
                    old_list_id,
                    delta_index: batch.delta_keys_to_clear.len(),
                    key,
                    comp_key,
                    is_new,
                });
            }
            None => {
                if let Some(entry) = existing {
                    batch.deletes.push(VectorDelete {
                        id: entry.record_id,
                        list_id: entry.list_id,
                    });
                    batch.deleted_records.push((entry.record_id, comp_key));
                }
            }
        }
        batch.delta_keys_to_clear.push(Delta {
            key: k.to_vec(),
            vector,
        });
        Ok(ControlFlow::Continue(()))
    })?;

    drop(cursor); // Release the forward page before probing the tail.
    if let Some(after) = next {
        // Only a multi-window drain needs a reverse seek. Freeze the tail on
        // its first snapshot so increasing keys cannot extend the lock hold.
        let through = match resume {
            Some(cursor) => cursor.through,
            None => snap
                .scan_prefix_bounded(&delta_prefix, None, Bound::Unbounded, true, 1)?
                .entries
                .first()
                .ok_or_else(|| Error::corruption("missing SPFresh delta tail"))?
                .0
                .clone(),
        };
        batch.resume = Some(DeltaCursor { after, through });
    }
    Ok(batch)
}

pub(super) fn apply_delta_mutations(
    engine: &TableEngine,
    snap: &Snapshot,
    target: &IndexTarget,
    dir: &CentroidDirectory,
    cold_manifest: Option<ColdVectorManifest>,
    batch: &CollectedDeltaBatch,
) -> Result<(LireOutcome, Option<ColdVectorManifest>, Vec<ExtentPtr>)> {
    let upsert_refs: Vec<VectorUpsert<'_>> = batch
        .pending_upserts
        .iter()
        .map(|u| {
            Ok(VectorUpsert {
                id: u.record_id,
                version: u.version,
                pk_hash: u.pk_hash,
                old_list_id: u.old_list_id,
                vector: batch.delta_keys_to_clear[u.delta_index]
                    .vector
                    .as_deref()
                    .ok_or_else(|| Error::corruption("missing SPFresh upsert vector"))?,
            })
        })
        .collect::<Result<_>>()?;

    let slab = engine.slab_port().as_ref();
    let mut storage = SnapshotPostingStorage {
        snap,
        slab,
        table_id: target.table_id,
        vidx_id: target.vidx_id,
        config: &dir.config,
        // Validate loads against the original generation without rescanning
        // the snapshot directory for every touched posting.
        entries: dir.entries.iter().map(|e| (e.list_id, e)).collect(),
        cold_manifest: cold_manifest.as_ref(),
    };
    let outcome = apply_mutations(dir, &mut storage, &upsert_refs, &batch.deletes)?;
    let (updated_cold_manifest, removed_ptrs) = prune_cold_manifest(cold_manifest, &outcome);
    Ok((outcome, updated_cold_manifest, removed_ptrs))
}

fn prune_cold_manifest(
    cold_manifest: Option<ColdVectorManifest>,
    outcome: &LireOutcome,
) -> (Option<ColdVectorManifest>, Vec<ExtentPtr>) {
    let mut removed_ptrs = Vec::new();
    let updated = cold_manifest.and_then(|mut m| {
        let mut changed = false;
        let mut collect = |ext: crate::engine::vector_tiering::ColdListExtent| {
            changed = true;
            removed_ptrs.push(ext.posting_ptr);
            removed_ptrs.extend(ext.raw_ptrs);
        };
        for list in &outcome.updated_lists {
            if let Some(ext) = m.lists.remove(&list.list_id) {
                collect(ext);
            }
        }
        for id in &outcome.deleted_list_ids {
            if let Some(ext) = m.lists.remove(id) {
                collect(ext);
            }
        }
        changed.then_some(m)
    });
    (updated, removed_ptrs)
}
