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
        // Ascending touched IDs preserve the highest ID if all lists empty.
        let mut empty = model::IntHashSet::default();
        for &id in &self.touched {
            check()?;
            if self.lists.get(&id).is_some_and(|list| list.is_empty()) {
                empty.insert(id);
                if empty.len() == self.dir.entries.len() - 1 {
                    break;
                }
            }
        }
        if !empty.is_empty() {
            self.dir.entries.retain(|entry| {
                #[cfg(test)]
                super::tests::MERGE_VISITS.update(|n| n + 1);
                !empty.contains(&entry.list_id)
            });
            for id in empty {
                check()?;
                self.lists.remove(&id);
                self.touched.remove(&id);
                self.dirty.remove(&id);
                self.merges += 1;
            }
        }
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
        let Some(small_id) = self.find_touched_list(|len| (1..min_size).contains(&len), check)?
        else {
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
        self.touched.remove(&small_id);
        self.dirty.remove(&small_id);
        self.dir.entries.retain(|e| {
            #[cfg(test)]
            super::tests::MERGE_VISITS.update(|n| n + 1);
            e.list_id != small_id
        });

        let metric = self.dir.config.metric;
        let mut sibling = None;
        for (index, entry) in self.dir.entries.iter().enumerate() {
            #[cfg(test)]
            super::tests::MERGE_VISITS.update(|n| n + 1);
            check()?;
            #[cfg(test)]
            super::tests::DISTANCES.update(|n| n + 1);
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

        let mut vec_buf = vec![0.0f32; small.spec.dim];
        let mut merged_records = Vec::with_capacity(small.len());
        let (new_count, new_ver) = {
            let sibling = load_list_mut(&mut self.lists, storage, sibling_id)?;
            for slot in 0..small.len() {
                check()?;
                let rec_id = small.record_ids[slot];
                let new_ver = small.slot_meta.record_versions[slot].saturating_add(1);
                let pk_hash = small.slot_meta.pk_hashes[slot];
                small.extract_raw_f32(slot, &mut vec_buf)?;
                sibling.append_vector_with_scratch(
                    rec_id,
                    new_ver,
                    pk_hash,
                    &vec_buf,
                    &mut self.append_scratch,
                )?;
                merged_records.push((rec_id, new_ver));
            }
            (
                model::binary::checked_u32_len(sibling.len(), "posting list count")?,
                sibling.version,
            )
        };
        for (rec_id, new_ver) in merged_records {
            check()?;
            self.moved.insert(rec_id, (sibling_id, new_ver));
            self.reassigned_vectors += 1;
        }

        let entry = &mut self.dir.entries[index];
        entry.count = new_count;
        entry.version = new_ver;
        self.touched.insert(sibling_id);
        self.dirty.insert(sibling_id);
        self.merges += 1;
        Ok(())
    }
}
