//! 16-shard thread-safe stripe directory mapping `(SlabRef, logical_offset)` -> `Arc<StripeRecord>`.
#![forbid(unsafe_code)]

use super::{
    cas::CasIndex,
    format::{SlabBinding, StripeHeader},
};
use contracts::slab::{SlabLoc, SlabRef};
use model::{CachePadded, ChunkId, Error, Result};
use parking_lot::RwLock;
use std::{
    collections::{BTreeMap, BinaryHeap},
    ops::Bound::{Excluded, Included, Unbounded},
    sync::Arc,
};

const DIR_SHARDS: usize = 16;
const DIR_SHARD_MASK: usize = DIR_SHARDS - 1;

/// Directory metadata for one committed stripe inside a `64 MiB` slab segment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StripeRecord {
    pub header: StripeHeader,
    pub location: Arc<SlabLoc>,
    pub binding: Arc<SlabBinding>,
    /// Exact on-disk byte offset in each shard file (`None` if shard missed straggler quorum).
    pub shard_disk_offsets: Vec<Option<u64>>,
    /// BLAKE3 digest of each full shard slice (`0..total_shards`) for fail-closed verification/repair.
    pub shard_digests: Vec<ChunkId>,
}

impl StripeRecord {
    /// Stable directory position of this stripe.
    pub fn cursor(&self) -> (SlabRef, u32) {
        (self.header.slab_id, self.header.logical_offset)
    }
}

struct SlabDirEntry {
    location: Arc<SlabLoc>,
    binding: Arc<SlabBinding>,
    stripes: Vec<Arc<StripeRecord>>,
    /// Offsets a read brought, whose sizes are not counted.
    discovered: std::collections::BTreeSet<u32>,
}

#[inline]
fn dir_shard(slab_id: SlabRef) -> usize {
    (slab_id.slot.0 as usize) & DIR_SHARD_MASK
}

/// 16-shard thread-safe stripe directory mapping `(SlabRef, logical_offset)` -> `Arc<StripeRecord>`.
#[derive(Default)]
pub struct StripeDir {
    shards: [CachePadded<RwLock<BTreeMap<SlabRef, SlabDirEntry>>>; DIR_SHARDS],
}

impl StripeDir {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, record: StripeRecord) -> Arc<StripeRecord> {
        self.insert_arc(Arc::new(record))
    }

    pub fn insert_arc(&self, record: Arc<StripeRecord>) -> Arc<StripeRecord> {
        self.place(record).0
    }

    /// A record a read found on the holders it could reach. It says where the
    /// bytes lie, never how large the slab is.
    pub(super) fn discover(&self, record: StripeRecord) {
        let slab_id = record.header.slab_id;
        let offset = record.header.logical_offset;
        if self.place(Arc::new(record)).1 {
            let mut guard = self.shards[dir_shard(slab_id)].write();
            if let Some(entry) = guard.get_mut(&slab_id) {
                entry.discovered.insert(offset);
            }
        }
    }

    /// A stripe a write, the log or a complete weighing brings enters with its
    /// size, once: the slab's size is what those brought.
    pub(super) fn enter(&self, record: Arc<StripeRecord>, cas: &CasIndex) -> Arc<StripeRecord> {
        let (record, fresh) = self.place(record);
        let slab = record.header.slab_id;
        let discovered = {
            let mut guard = self.shards[dir_shard(slab)].write();
            let entry = guard.get_mut(&slab);
            entry.is_some_and(|e| e.discovered.remove(&record.header.logical_offset))
        };
        if fresh || discovered {
            let bytes = u64::from(record.header.payload_bytes);
            cas.register_slab_bytes(record.header.slab_id, bytes);
        }
        record
    }

    /// The record as held, and whether its offset is new here.
    fn place(&self, record: Arc<StripeRecord>) -> (Arc<StripeRecord>, bool) {
        let slab_id = record.header.slab_id;
        let logical_offset = record.header.logical_offset;
        let mut guard = self.shards[dir_shard(slab_id)].write();
        let entry = guard.entry(slab_id).or_insert_with(|| SlabDirEntry {
            location: Arc::clone(&record.location),
            binding: Arc::clone(&record.binding),
            stripes: Vec::new(),
            discovered: Default::default(),
        });
        let arc_rec = if entry.location != record.location {
            entry.location = Arc::clone(&record.location);
            for existing in &mut entry.stripes {
                let mut cloned = (**existing).clone();
                cloned.location = Arc::clone(&entry.location);
                *existing = Arc::new(cloned);
            }
            record
        } else if Arc::ptr_eq(&entry.location, &record.location) {
            record
        } else {
            let mut owned = Arc::unwrap_or_clone(record);
            owned.location = Arc::clone(&entry.location);
            Arc::new(owned)
        };
        let mut fresh = true;
        if entry
            .stripes
            .last()
            .is_none_or(|last| last.header.logical_offset < logical_offset)
        {
            entry.stripes.push(Arc::clone(&arc_rec));
        } else {
            let pos = entry
                .stripes
                .partition_point(|s| s.header.logical_offset < logical_offset);
            if entry
                .stripes
                .get(pos)
                .is_some_and(|existing| existing.header.logical_offset == logical_offset)
            {
                entry.stripes[pos] = Arc::clone(&arc_rec);
                fresh = false;
            } else {
                entry.stripes.insert(pos, Arc::clone(&arc_rec));
            }
        }
        (arc_rec, fresh)
    }

    pub fn lookup_stripe(&self, slab_id: SlabRef, byte_offset: u32) -> Result<Arc<StripeRecord>> {
        let guard = self.shards[dir_shard(slab_id)].read();
        let entry = guard.get(&slab_id).ok_or(Error::NotFound)?;
        let idx = entry
            .stripes
            .partition_point(|s| s.header.logical_offset <= byte_offset);
        if idx == 0 {
            return Err(Error::NotFound);
        }
        let rec = &entry.stripes[idx - 1];
        let end = rec
            .header
            .logical_offset
            .saturating_add(rec.header.padded_stripe_bytes);
        if byte_offset >= end {
            return Err(Error::NotFound);
        }
        Ok(Arc::clone(rec))
    }

    pub fn locate(&self, slab_id: SlabRef) -> Option<SlabLoc> {
        self.shards[dir_shard(slab_id)]
            .read()
            .get(&slab_id)
            .map(|e| (*e.location).clone())
    }

    pub fn locate_arc(&self, slab_id: SlabRef) -> Option<Arc<SlabLoc>> {
        self.shards[dir_shard(slab_id)]
            .read()
            .get(&slab_id)
            .map(|e| Arc::clone(&e.location))
    }

    /// What `slab_id` was opened for; `None` while no record of it is held here.
    pub fn binding(&self, slab_id: SlabRef) -> Option<Arc<SlabBinding>> {
        let shard = self.shards[dir_shard(slab_id)].read();
        shard.get(&slab_id).map(|entry| Arc::clone(&entry.binding))
    }

    pub fn remove_slab(&self, slab_id: SlabRef) -> Option<Arc<SlabLoc>> {
        self.shards[dir_shard(slab_id)]
            .write()
            .remove(&slab_id)
            .map(|e| e.location)
    }

    pub fn slab_count(&self) -> usize {
        self.shards.iter().map(|s| s.read().len()).sum()
    }

    /// Return at most `limit` active slab IDs strictly greater than `after` in ascending order.
    pub fn list_slab_ids(&self, after: Option<SlabRef>, limit: usize) -> Vec<SlabRef> {
        if limit == 0 {
            return Vec::new();
        }
        let start = after.map_or(Unbounded, Excluded);
        let mut ids = BinaryHeap::new();
        for shard in &self.shards {
            let guard = shard.read();
            for (&id, _) in guard.range((start, Unbounded)).take(limit) {
                if ids.len() < limit {
                    ids.push(id);
                } else if let Some(mut largest) = ids.peek_mut() {
                    // The rest of this shard is ordered after this candidate.
                    if id >= *largest {
                        break;
                    }
                    *largest = id;
                }
            }
        }
        ids.into_sorted_vec()
    }

    /// Return at most `limit` records after the exclusive `(SlabRef, logical_offset)`
    /// cursor, in directory order, skipping the active slab. The boolean indicates
    /// whether another eligible record was observed, even when the page is full.
    pub fn page_stripes(
        &self,
        after: Option<(SlabRef, u32)>,
        active_slab: SlabRef,
        limit: usize,
    ) -> (Vec<Arc<StripeRecord>>, bool) {
        let start = after.map_or(Unbounded, |(slab_id, _)| Included(slab_id));
        let mut page = BTreeMap::new();
        let mut has_more = false;
        for shard in &self.shards {
            let guard = shard.read();
            let stripes = guard
                .range((start, Unbounded))
                .filter(|&(&id, _)| id != active_slab)
                .flat_map(|(&id, entry)| {
                    let first = match after {
                        Some((slab_id, offset)) if id == slab_id => entry
                            .stripes
                            .partition_point(|record| record.header.logical_offset <= offset),
                        _ => 0,
                    };
                    &entry.stripes[first..]
                });
            for record in stripes {
                let key = record.cursor();
                if page.len() == limit {
                    has_more = true;
                    // Later records in this shard cannot displace an earlier page entry.
                    if page.last_key_value().is_none_or(|(&last, _)| key >= last) {
                        break;
                    }
                    page.pop_last();
                }
                page.insert(key, Arc::clone(record));
            }
        }
        (page.into_values().collect(), has_more)
    }

    /// Snapshot committed stripe records belonging to `slab_id` in offset order.
    pub fn slab_stripes(&self, slab_id: SlabRef) -> Vec<Arc<StripeRecord>> {
        self.shards[dir_shard(slab_id)]
            .read()
            .get(&slab_id)
            .map(|e| e.stripes.clone())
            .unwrap_or_default()
    }

    /// Atomically replace `slab_id`'s placement and stripe records after healing/relocation.
    pub fn replace_slab_records(
        &self,
        slab_id: SlabRef,
        new_location: Arc<SlabLoc>,
        new_stripes: Vec<Arc<StripeRecord>>,
    ) -> bool {
        let mut guard = self.shards[dir_shard(slab_id)].write();
        let Some(entry) = guard.get_mut(&slab_id) else {
            return false;
        };
        entry.location = new_location;
        entry.stripes = new_stripes;
        true
    }

    /// Snapshot all active stripe records in deterministic `(SlabRef, logical_offset)` order.
    pub(super) fn snapshot_all_stripes(&self) -> Vec<Arc<StripeRecord>> {
        let mut by_slab: Vec<(SlabRef, Vec<Arc<StripeRecord>>)> = Vec::new();
        for shard in &self.shards {
            let guard = shard.read();
            for (&id, entry) in guard.iter() {
                by_slab.push((id, entry.stripes.clone()));
            }
        }
        by_slab.sort_unstable_by_key(|(id, _)| *id);
        let mut out = Vec::new();
        for (_, stripes) in by_slab {
            out.extend(stripes);
        }
        out
    }
}
