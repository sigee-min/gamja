//! SPFresh LIRE underfilled posting-list merge pass.

#![forbid(unsafe_code)]

use super::{
    PostingStorage,
    rebalance::{LireState, load_list_mut},
};
use crate::{DistanceMetricExt, Error, spfresh::PostingListId};

impl LireState {
    pub(super) fn prune_empty_lists<E>(
        &mut self,
        check: &mut impl FnMut() -> std::result::Result<(), E>,
    ) -> std::result::Result<(), E> {
        if self.dir.config.min_list_size == 0 || self.dir.entries.len() <= 1 {
            return Ok(());
        }
        check()?;
        let prune_count = self.empty.len().min(self.dir.entries.len() - 1);
        if prune_count == 0 {
            return Ok(());
        }
        // Ascending IDs preserve the highest ID if all lists empty.
        let mut single = None;
        let mut empty = model::IntHashSet::default();
        if prune_count > 1 {
            empty.reserve(prune_count);
        }
        for _ in 0..prune_count {
            check()?;
            let Some(id) = self.empty.pop_first() else {
                break;
            };
            self.lists.remove(&id);
            self.dirty.remove(&id);
            self.merges += 1;
            if prune_count == 1 {
                single = Some(id);
            } else {
                empty.insert(id);
            }
        }
        self.dir.entries.retain(|entry| {
            single != Some(entry.list_id) && (single.is_some() || !empty.contains(&entry.list_id))
        });
        Ok(())
    }

    pub(super) fn merge_next<S: PostingStorage, E: From<Error>>(
        &mut self,
        storage: &mut S,
        check: &mut impl FnMut() -> std::result::Result<(), E>,
    ) -> std::result::Result<bool, E> {
        let min_size = self.dir.config.min_list_size;
        if self.dir.entries.len() <= 1 || min_size <= 1 {
            return Ok(false);
        }
        check()?;
        let Some(small_id) = self.underfilled.first().copied() else {
            return Ok(false);
        };
        self.merge_single_list(storage, small_id, check)?;
        Ok(true)
    }

    fn merge_single_list<S: PostingStorage, E: From<Error>>(
        &mut self,
        storage: &mut S,
        small_id: PostingListId,
        check: &mut impl FnMut() -> std::result::Result<(), E>,
    ) -> std::result::Result<(), E> {
        let small = self.lists.remove(&small_id).ok_or(Error::NotFound)?;
        self.remove_list(small_id);
        self.dir.entries.retain(|e| e.list_id != small_id);

        let metric = self.dir.config.metric;
        let mut sibling = None;
        for (index, entry) in self.dir.entries.iter().enumerate() {
            check()?;
            let distance = metric.distance(&small.centroid, &entry.centroid);
            if sibling.is_none_or(|(best, id, _)| {
                distance
                    .total_cmp(&best)
                    .then(entry.list_id.cmp(&id))
                    .is_lt()
            }) {
                sibling = Some((distance, entry.list_id, index));
            }
        }
        let (_, sibling_id, index) = sibling.ok_or(Error::InvalidArgument(
            "cannot merge when no sibling posting list exists".into(),
        ))?;

        self.raw_buf.resize(small.spec.dim, 0.0);
        let sibling = load_list_mut(&mut self.lists, storage, sibling_id)?;
        for slot in 0..small.len() {
            check()?;
            let rec_id = small.record_ids[slot];
            let new_ver = small.slot_meta.record_versions[slot].saturating_add(1);
            let pk_hash = small.slot_meta.pk_hashes[slot];
            small.extract_raw_f32(slot, &mut self.raw_buf)?;
            sibling.append_vector_with_scratch(
                rec_id,
                new_ver,
                pk_hash,
                &self.raw_buf,
                &mut self.append_scratch,
            )?;
            self.moved.insert(rec_id, (sibling_id, new_ver));
            self.reassigned_vectors += 1;
        }
        let new_count = model::binary::checked_u32_len(sibling.len(), "posting list count")?;
        let new_ver = sibling.version;

        let entry = &mut self.dir.entries[index];
        entry.count = new_count;
        entry.version = new_ver;
        self.mark_dirty(sibling_id, new_count as usize);
        self.merges += 1;
        Ok(())
    }
}
