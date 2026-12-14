//! SPFresh LIRE state container, initial seeding, centroid math, and invariant verification.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use model::IntHashSet;

use super::{LireOutcome, LirePhase, PostingStorage, VectorUpsert};
use crate::{
    DistanceMetric, Error, KmeansConfig, Result,
    kmeans::train_kmeans_checked,
    spfresh::{
        CentroidDirectory, DirEntry, PostingListId, VectorRecordId,
        list::{PostingList, PostingListAppendScratch},
    },
};

// Bound the flattened input to 16 MiB and the distance work per Lloyd iteration.
const MAX_SEED_SAMPLE_COMPONENTS: usize = 4 * 1024 * 1024;
const MAX_SEED_DISTANCE_COMPONENTS: usize = 32 * 1024 * 1024;

fn seed_training_shape(upserts: usize, dim: usize, nlist: usize) -> (usize, usize) {
    let samples = upserts.min((MAX_SEED_SAMPLE_COMPONENTS / dim).max(1));
    let list_budget = MAX_SEED_DISTANCE_COMPONENTS / (samples * dim);
    (samples, nlist.min(samples).min(list_budget.max(1)))
}

pub(super) struct LireState {
    pub(super) dir: CentroidDirectory,
    pub(super) lists: BTreeMap<PostingListId, PostingList>,
    pub(super) touched: BTreeSet<PostingListId>,
    pub(super) dirty: BTreeSet<PostingListId>,
    pub(super) moved: BTreeMap<VectorRecordId, (PostingListId, u64)>,
    pub(super) append_scratch: PostingListAppendScratch,
    pub(super) splits: u64,
    pub(super) merges: u64,
    pub(super) reassigned_vectors: u64,
}

impl LireState {
    pub(super) fn new(dir: CentroidDirectory) -> Self {
        Self {
            dir,
            lists: BTreeMap::new(),
            touched: BTreeSet::new(),
            dirty: BTreeSet::new(),
            moved: BTreeMap::new(),
            append_scratch: PostingListAppendScratch::default(),
            splits: 0,
            merges: 0,
            reassigned_vectors: 0,
        }
    }

    pub(super) fn allocate_list_id(&mut self) -> Result<PostingListId> {
        let id = self.dir.next_list_id;
        self.dir.next_list_id =
            self.dir.next_list_id.checked_add(1).ok_or_else(|| {
                Error::ResourceExhausted("SPFresh posting list id exhausted".into())
            })?;
        Ok(id)
    }

    pub(super) fn apply_removals<S: PostingStorage, E: From<Error>>(
        &mut self,
        storage: &mut S,
        removals: &BTreeMap<PostingListId, Vec<VectorRecordId>>,
        check: &mut impl FnMut() -> std::result::Result<(), E>,
    ) -> std::result::Result<(), E> {
        if removals.is_empty() {
            return Ok(());
        }
        // Walk the directory once. Missing list IDs are stale tombstones.
        // This stage precedes all appends, so there are no moves to undo.
        for entry in &mut self.dir.entries {
            check()?;
            #[cfg(test)]
            super::tests::STAGING_VISITS.update(|n| n + 1);
            let id = entry.list_id;
            let Some(records) = removals.get(&id) else {
                continue;
            };
            let list = load_list_mut(&mut self.lists, storage, id)?;
            if list.remove_records_batch(records) > 0 {
                entry.count = model::binary::checked_u32_len(list.len(), "posting list count")?;
                entry.version = list.version;
                self.touched.insert(id);
                self.dirty.insert(id);
            }
        }
        Ok(())
    }

    pub(super) fn append_to_list<S: PostingStorage>(
        &mut self,
        storage: &mut S,
        list_id: PostingListId,
        id: VectorRecordId,
        version: u64,
        pk_hash: u64,
        vec: &[f32],
    ) -> Result<()> {
        let (new_count, new_ver) = {
            let list = load_list_mut(&mut self.lists, storage, list_id)?;
            list.append_vector_with_scratch(id, version, pk_hash, vec, &mut self.append_scratch)?;
            (
                model::binary::checked_u32_len(list.len(), "posting list count")?,
                list.version,
            )
        };
        self.sync_dir_entry(list_id, new_count, new_ver);
        self.touched.insert(list_id);
        self.dirty.insert(list_id);
        self.moved.insert(id, (list_id, version));
        Ok(())
    }

    pub(super) fn sync_dir_entry(&mut self, list_id: PostingListId, count: u32, version: u64) {
        if let Some(entry) = self.dir.entry_mut(list_id) {
            entry.count = count;
            entry.version = version;
        }
    }

    pub(super) fn seed_initial_lists<E: From<Error>>(
        &mut self,
        upserts: &[&VectorUpsert<'_>],
        check: &mut impl FnMut(LirePhase) -> std::result::Result<(), E>,
    ) -> std::result::Result<(), E> {
        check(LirePhase::Prepare)?;
        let dim = self.dir.config.dim;
        let (sample_count, seed_nlist) = seed_training_shape(
            upserts.len(),
            dim,
            self.dir
                .config
                .nlist_target
                .for_seeding(upserts.len(), self.dir.config.max_list_size),
        );
        let samples = upserts.iter().step_by(upserts.len().div_ceil(sample_count));
        let sample_count = samples.len();

        let centroids = if seed_nlist == 1 {
            let mut mean = vec![0.0f64; dim];
            for u in samples {
                check(LirePhase::SeedTraining)?;
                for (acc, &val) in mean.iter_mut().zip(u.vector.iter()) {
                    *acc += val as f64;
                }
            }
            let inv = 1.0 / (sample_count as f64);
            let mut c: Vec<f32> = mean.into_iter().map(|s| (s * inv) as f32).collect();
            if self.dir.config.metric == DistanceMetric::Cosine {
                crate::normalize_l2_in_place(&mut c);
            }
            c
        } else {
            let mut flat = Vec::with_capacity(sample_count * dim);
            for u in samples {
                check(LirePhase::Prepare)?;
                flat.extend_from_slice(u.vector);
            }
            let km_cfg = KmeansConfig {
                nlist: seed_nlist,
                max_iters: 20,
                seed: self.dir.config.rotation_seed,
                max_train_samples: 65_536,
                tolerance: 1e-5,
                metric: self.dir.config.metric,
            };
            train_kmeans_checked(&flat, dim, &km_cfg, &mut || check(LirePhase::SeedTraining))?
                .centroids
        };

        for idx in 0..seed_nlist {
            check(LirePhase::Prepare)?;
            let centroid = centroids[idx * dim..(idx + 1) * dim].to_vec();
            let list_id = self.allocate_list_id()?;
            let list = PostingList::new(&self.dir.config, list_id, 1, centroid.clone());
            self.dir.entries.push(DirEntry {
                list_id,
                version: 1,
                count: 0,
                centroid,
            });
            self.lists.insert(list_id, list);
            self.touched.insert(list_id);
            self.dirty.insert(list_id);
        }
        Ok(())
    }

    pub(super) fn find_touched_list<E>(
        &self,
        matches: impl Fn(usize) -> bool,
        check: &mut impl FnMut() -> std::result::Result<(), E>,
    ) -> std::result::Result<Option<PostingListId>, E> {
        for &id in &self.touched {
            check()?;
            if self.lists.get(&id).is_some_and(|list| matches(list.len())) {
                return Ok(Some(id));
            }
        }
        Ok(None)
    }

    pub(super) fn finish<E: From<Error>>(
        mut self,
        original_list_ids: &BTreeSet<PostingListId>,
        check: &mut impl FnMut() -> std::result::Result<(), E>,
    ) -> std::result::Result<LireOutcome, E> {
        self.dir.entries.sort_by_key(|e| e.list_id);
        if !self.dirty.is_empty()
            || self.splits > 0
            || self.merges > 0
            || self.dir.entries.len() != original_list_ids.len()
        {
            self.dir.global_version = self.dir.global_version.saturating_add(1);
        }

        verify_no_duplicate_live_ids(&self.lists, check)?;

        let live_dir_ids: BTreeSet<PostingListId> =
            self.dir.entries.iter().map(|e| e.list_id).collect();
        let deleted_list_ids: Vec<PostingListId> = original_list_ids
            .difference(&live_dir_ids)
            .copied()
            .collect();
        let mut updated_lists = Vec::with_capacity(self.dirty.len());
        for id in &self.dirty {
            check()?;
            updated_lists.extend(self.lists.remove(id));
        }
        let mut moved_records = Vec::with_capacity(self.moved.len());
        for (id, (list_id, ver)) in self.moved {
            check()?;
            moved_records.push((id, list_id, ver));
        }

        Ok(LireOutcome {
            directory: self.dir,
            updated_lists,
            deleted_list_ids,
            moved_records,
            splits: self.splits,
            merges: self.merges,
            reassigned_vectors: self.reassigned_vectors,
        })
    }
}

pub(super) fn load_list_mut<'a, S: PostingStorage>(
    lists: &'a mut BTreeMap<PostingListId, PostingList>,
    storage: &mut S,
    list_id: PostingListId,
) -> Result<&'a mut PostingList> {
    match lists.entry(list_id) {
        std::collections::btree_map::Entry::Occupied(e) => Ok(e.into_mut()),
        std::collections::btree_map::Entry::Vacant(e) => {
            let loaded = storage.load_list(list_id)?;
            Ok(e.insert(loaded))
        }
    }
}

pub(super) fn mean_centroid<E>(
    raw_flat: &[f32],
    dim: usize,
    slots: &[usize],
    metric: DistanceMetric,
    check: &mut impl FnMut() -> std::result::Result<(), E>,
) -> std::result::Result<Vec<f32>, E> {
    let mut acc = vec![0.0f64; dim];
    for &slot in slots {
        check()?;
        let v = &raw_flat[slot * dim..(slot + 1) * dim];
        for (sum, &val) in acc.iter_mut().zip(v.iter()) {
            *sum += val as f64;
        }
    }
    let inv = if slots.is_empty() {
        1.0
    } else {
        1.0 / (slots.len() as f64)
    };
    let mut out: Vec<f32> = acc.into_iter().map(|s| (s * inv) as f32).collect();
    if metric == DistanceMetric::Cosine {
        crate::normalize_l2_in_place(&mut out);
    }
    Ok(out)
}

pub(super) fn verify_no_duplicate_live_ids<E: From<Error>>(
    lists: &BTreeMap<PostingListId, PostingList>,
    check: &mut impl FnMut() -> std::result::Result<(), E>,
) -> std::result::Result<(), E> {
    let mut seen = IntHashSet::default();
    for list in lists.values() {
        for &id in &list.record_ids {
            check()?;
            if !seen.insert(id) {
                return Err(Error::Corruption(
                    format!("duplicate live VectorRecordId {id} across SPFresh posting lists")
                        .into(),
                )
                .into());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod seed_training_tests {
    use super::seed_training_shape;

    #[test]
    fn initial_training_caps_max_schema_work_without_allocating_vectors() {
        assert_eq!(seed_training_shape(16_384, 16_384, 16_384), (256, 8));
        assert_eq!(seed_training_shape(100, 32, 13), (100, 13));
        assert_eq!(seed_training_shape(3, 32, 13), (3, 3));
    }
}
