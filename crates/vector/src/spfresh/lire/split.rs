//! SPFresh LIRE split and `k_neighbors` boundary reassignment pass.

#![forbid(unsafe_code)]

use super::{
    PostingStorage,
    rebalance::{LireState, load_list_mut, mean_centroid},
};
use crate::{
    DistanceMetricExt, Error, KmeansConfig,
    kmeans::train_kmeans_checked,
    spfresh::{DirEntry, PostingListId, VectorRecordId, list::PostingList},
};

struct TwoMeansPartition {
    c1: Vec<f32>,
    c2: Vec<f32>,
    bucket1: Vec<usize>,
    bucket2: Vec<usize>,
}

impl LireState {
    pub(super) fn run_splits<S: PostingStorage, E: From<Error>>(
        &mut self,
        storage: &mut S,
        check: &mut impl FnMut() -> std::result::Result<(), E>,
    ) -> std::result::Result<bool, E> {
        let mut any_split = false;
        let mut guard = 0usize;

        loop {
            check()?;
            let Some(parent_id) = self.oversized.first().copied() else {
                break;
            };
            guard += 1;
            if guard > 4096 {
                break;
            }
            self.split_single_list(storage, parent_id, check)?;
            any_split = true;
        }
        Ok(any_split)
    }

    fn split_single_list<S: PostingStorage, E: From<Error>>(
        &mut self,
        storage: &mut S,
        parent_id: PostingListId,
        check: &mut impl FnMut() -> std::result::Result<(), E>,
    ) -> std::result::Result<(), E> {
        let parent = self.lists.remove(&parent_id).ok_or(Error::NotFound)?;
        self.remove_list(parent_id);
        self.dir.entries.retain(|e| e.list_id != parent_id);

        let dim = self.dir.config.dim;
        let raw_flat = extract_raw_flat(&parent, dim, check)?;
        let TwoMeansPartition {
            c1,
            c2,
            bucket1,
            bucket2,
        } = self.partition_parent_two_means(parent_id, &raw_flat, check)?;

        let id1 = self.allocate_list_id()?;
        let id2 = self.allocate_list_id()?;
        let child_base_ver = parent.version.saturating_add(1);
        let mut list1 = PostingList::new(&self.dir.config, id1, child_base_ver, c1.clone());
        let mut list2 = PostingList::new(&self.dir.config, id2, child_base_ver, c2.clone());

        self.populate_child_list(&parent, &raw_flat, &bucket1, &mut list1, check)?;
        self.populate_child_list(&parent, &raw_flat, &bucket2, &mut list2, check)?;

        // Find up to k_neighbors nearest neighbor lists before adding c1/c2.
        let neighbor_dists = self.find_k_nearest_neighbors(&c1, &c2, check)?;
        self.reassign_neighbor_boundaries(storage, &neighbor_dists, &mut list1, &mut list2, check)?;

        let list1_count = model::binary::checked_u32_len(list1.len(), "posting list count")?;
        let list2_count = model::binary::checked_u32_len(list2.len(), "posting list count")?;
        self.dir.entries.push(DirEntry {
            list_id: id1,
            version: list1.version,
            count: list1_count,
            centroid: c1,
        });
        self.dir.entries.push(DirEntry {
            list_id: id2,
            version: list2.version,
            count: list2_count,
            centroid: c2,
        });
        self.lists.insert(id1, list1);
        self.lists.insert(id2, list2);
        self.mark_dirty(id1, list1_count as usize);
        self.mark_dirty(id2, list2_count as usize);
        self.splits += 1;
        Ok(())
    }

    fn partition_parent_two_means<E: From<Error>>(
        &self,
        parent_id: PostingListId,
        raw_flat: &[f32],
        check: &mut impl FnMut() -> std::result::Result<(), E>,
    ) -> std::result::Result<TwoMeansPartition, E> {
        let dim = self.dir.config.dim;
        let metric = self.dir.config.metric;
        let m = raw_flat.len() / dim;

        let km_cfg = KmeansConfig {
            nlist: 2,
            max_iters: 20,
            seed: self.dir.config.rotation_seed ^ (parent_id as u64).wrapping_mul(0x9E37_79B9),
            max_train_samples: 65_536,
            tolerance: 1e-5,
            metric,
        };
        let model = train_kmeans_checked(raw_flat, dim, &km_cfg, check)?;
        let mut c1 = model.centroid(0).to_vec();
        let mut c2 = model.centroid(1).to_vec();

        let mut bucket1 = Vec::new();
        let mut bucket2 = Vec::new();
        for slot in 0..m {
            check()?;
            let v = &raw_flat[slot * dim..(slot + 1) * dim];
            let d1 = metric.distance(v, &c1);
            let d2 = metric.distance(v, &c2);
            if d1 <= d2 {
                bucket1.push(slot);
            } else {
                bucket2.push(slot);
            }
        }

        if bucket1.is_empty() || bucket2.is_empty() {
            let mid = m / 2;
            bucket1.clear();
            bucket2.clear();
            for slot in 0..mid {
                check()?;
                bucket1.push(slot);
            }
            for slot in mid..m {
                check()?;
                bucket2.push(slot);
            }
            c1 = mean_centroid(raw_flat, dim, &bucket1, metric, check)?;
            c2 = mean_centroid(raw_flat, dim, &bucket2, metric, check)?;
        }
        Ok(TwoMeansPartition {
            c1,
            c2,
            bucket1,
            bucket2,
        })
    }

    fn populate_child_list<E: From<Error>>(
        &mut self,
        parent: &PostingList,
        raw_flat: &[f32],
        slots: &[usize],
        child: &mut PostingList,
        check: &mut impl FnMut() -> std::result::Result<(), E>,
    ) -> std::result::Result<(), E> {
        let dim = self.dir.config.dim;
        for &slot in slots {
            check()?;
            let rec_id = parent.record_ids[slot];
            let new_ver = parent.slot_meta.record_versions[slot].saturating_add(1);
            let pk_hash = parent.slot_meta.pk_hashes[slot];
            let vec = &raw_flat[slot * dim..(slot + 1) * dim];
            child.append_vector_with_scratch(
                rec_id,
                new_ver,
                pk_hash,
                vec,
                &mut self.append_scratch,
            )?;
            self.moved.insert(rec_id, (child.list_id, new_ver));
        }
        Ok(())
    }

    fn find_k_nearest_neighbors<E>(
        &self,
        c1: &[f32],
        c2: &[f32],
        check: &mut impl FnMut() -> std::result::Result<(), E>,
    ) -> std::result::Result<Vec<(f32, PostingListId)>, E> {
        let k_neighbors = self.dir.config.k_neighbors;
        let metric = self.dir.config.metric;
        let mut neighbor_dists = Vec::with_capacity(self.dir.entries.len());
        for entry in &self.dir.entries {
            check()?;
            let distance = metric
                .distance(&entry.centroid, c1)
                .min(metric.distance(&entry.centroid, c2));
            neighbor_dists.push((distance, entry.list_id));
        }
        if neighbor_dists.len() > k_neighbors && k_neighbors > 0 {
            neighbor_dists.select_nth_unstable_by(k_neighbors - 1, |a, b| {
                a.0.total_cmp(&b.0).then(a.1.cmp(&b.1))
            });
            neighbor_dists.truncate(k_neighbors);
        } else if k_neighbors == 0 {
            neighbor_dists.clear();
        }
        neighbor_dists.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.cmp(&b.1)));
        Ok(neighbor_dists)
    }

    fn reassign_neighbor_boundaries<S: PostingStorage, E: From<Error>>(
        &mut self,
        storage: &mut S,
        neighbor_dists: &[(f32, PostingListId)],
        left: &mut PostingList,
        right: &mut PostingList,
        check: &mut impl FnMut() -> std::result::Result<(), E>,
    ) -> std::result::Result<(), E> {
        if neighbor_dists.is_empty() {
            return Ok(());
        }
        let metric = self.dir.config.metric;
        self.raw_buf.resize(self.dir.config.dim, 0.0);
        let mut moved_ids = Vec::<VectorRecordId>::new();

        for &(_, neighbor_id) in neighbor_dists {
            check()?;
            moved_ids.clear();
            let neighbor = load_list_mut(&mut self.lists, storage, neighbor_id)?;

            // Append from the decode used for distance scoring. Keep only IDs for
            // compaction so scratch is bounded by one raw vector and one neighbor.
            for slot in 0..neighbor.len() {
                check()?;
                neighbor.extract_raw_f32(slot, &mut self.raw_buf)?;
                let current_distance = metric.distance(&self.raw_buf, &neighbor.centroid);
                let left_distance = metric.distance(&self.raw_buf, &left.centroid);
                let right_distance = metric.distance(&self.raw_buf, &right.centroid);
                if left_distance < current_distance || right_distance < current_distance {
                    let child = if left_distance <= right_distance {
                        &mut *left
                    } else {
                        &mut *right
                    };
                    let id = neighbor.record_ids[slot];
                    let version = neighbor.slot_meta.record_versions[slot].saturating_add(1);
                    child.append_vector_with_scratch(
                        id,
                        version,
                        neighbor.slot_meta.pk_hashes[slot],
                        &self.raw_buf,
                        &mut self.append_scratch,
                    )?;
                    self.moved.insert(id, (child.list_id, version));
                    moved_ids.push(id);
                }
            }
            if moved_ids.is_empty() {
                continue;
            }

            check()?;
            let previous_version = neighbor.version;
            let removed = neighbor.remove_records_batch(&moved_ids);
            if removed != moved_ids.len() {
                return Err(Error::corruption("duplicate record IDs in SPFresh neighbor").into());
            }
            // Reassignment has historically advanced the list version once per move.
            let version = previous_version.saturating_add(removed as u64);
            neighbor.version = version;
            let count = model::binary::checked_u32_len(neighbor.len(), "posting list count")?;
            if let Some(entry) = self.dir.entry_mut(neighbor_id) {
                entry.count = count;
                entry.version = version;
            }
            self.mark_dirty(neighbor_id, count as usize);
            self.reassigned_vectors += removed as u64;
        }
        Ok(())
    }
}

fn extract_raw_flat<E: From<Error>>(
    parent: &PostingList,
    dim: usize,
    check: &mut impl FnMut() -> std::result::Result<(), E>,
) -> std::result::Result<Vec<f32>, E> {
    let m = parent.len();
    let mut raw_flat = vec![0.0f32; m * dim];
    for slot in 0..m {
        check()?;
        parent.extract_raw_f32(slot, &mut raw_flat[slot * dim..(slot + 1) * dim])?;
    }
    Ok(raw_flat)
}
