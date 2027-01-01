//! Region 4 slab shard slot allocator and dual-slot BLAKE3-sealed `SlabSlotIndex` (`GJBIDX01`).
#![forbid(unsafe_code)]

use super::layout::{RegionBounds, SLAB_INDEX_SLOT_BYTES};
pub use super::slab_index::{MAX_SLAB_INDEX_ENTRIES, SlabSlotEntry, SlabSlotIndex};
use crate::{Error, Result, device::IoFile};
use contracts::slab::SlabRef;
use model::binary::checked_u32_len;
use model::time::now_ms;
use parking_lot::{Mutex, RwLock};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, btree_map::Entry},
    sync::Arc,
};

/// Maximum temporary coalescing scratch window for [`BlockSlabRegion::append_batch`].
///
/// Keeps temporary payload copy memory strictly `O(1)` independently of total batch
/// payload bytes while coalescing small headers/payloads and preserving 4 KiB alignment
/// on `O_DIRECT` devices.
const SLAB_BATCH_WRITE_WINDOW_BYTES: usize = 64 * 1024;

/// One append request for [`BlockSlabRegion::append_batch`].
#[derive(Clone, Copy, Debug)]
pub struct BlockSlabAppendItem<'a> {
    pub slab_id: SlabRef,
    pub shard_index: u8,
    pub segment_header: &'a [u8],
    pub stripe_header: &'a [u8],
    pub data: &'a [u8],
}

#[derive(Clone, Copy)]
struct PlannedAppend {
    item_index: usize,
    slot_index: u32,
    slot_offset: u64,
    seg_len: u32,
    stripe_len: u32,
    write_seg: bool,
}

struct BoundedSlotWriter<'a> {
    file: &'a IoFile,
    scratch: Vec<u8>,
    base_phys: u64,
    next_phys: u64,
}

impl<'a> BoundedSlotWriter<'a> {
    fn new(file: &'a IoFile, initial_cap: usize) -> Self {
        let cap = initial_cap.min(SLAB_BATCH_WRITE_WINDOW_BYTES);
        Self {
            file,
            scratch: Vec::with_capacity(cap),
            base_phys: 0,
            next_phys: 0,
        }
    }

    fn flush(&mut self) -> Result<()> {
        if !self.scratch.is_empty() {
            self.file.write_all_at(&self.scratch, self.base_phys)?;
            self.scratch.clear();
            self.base_phys = self.next_phys;
        }
        Ok(())
    }

    fn seek(&mut self, phys: u64) -> Result<()> {
        if !self.scratch.is_empty() && self.next_phys != phys {
            self.flush()?;
        }
        if self.scratch.is_empty() {
            self.base_phys = phys;
            self.next_phys = phys;
        }
        Ok(())
    }

    fn write_slice(&mut self, mut bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        let space = SLAB_BATCH_WRITE_WINDOW_BYTES - self.scratch.len();
        if bytes.len() <= space {
            self.scratch.extend_from_slice(bytes);
            self.next_phys += bytes.len() as u64;
            return Ok(());
        }
        if !self.scratch.is_empty() {
            if space > 0 {
                self.scratch.extend_from_slice(&bytes[..space]);
                self.next_phys += space as u64;
                bytes = &bytes[space..];
            }
            self.flush()?;
        }
        if bytes.len() >= SLAB_BATCH_WRITE_WINDOW_BYTES {
            self.file.write_all_at(bytes, self.next_phys)?;
            self.next_phys += bytes.len() as u64;
            self.base_phys = self.next_phys;
        } else if !bytes.is_empty() {
            self.scratch.extend_from_slice(bytes);
            self.next_phys += bytes.len() as u64;
        }
        Ok(())
    }
}

struct SlotAllocator {
    slot_count: usize,
    bits: Vec<u64>,
    used_count: usize,
    used_end: usize,
    first_free: usize,
}

impl SlotAllocator {
    fn new(slot_count: usize) -> Self {
        Self {
            slot_count,
            bits: vec![0u64; slot_count.div_ceil(64)],
            used_count: 0,
            used_end: 0,
            first_free: 0,
        }
    }

    fn set_used(&mut self, slot: usize) {
        self.bits[slot / 64] |= 1u64 << (slot % 64);
    }

    fn mark_used(&mut self, slot: usize) -> bool {
        let mask = 1u64 << (slot % 64);
        let word = &mut self.bits[slot / 64];
        if (*word & mask) != 0 {
            return false;
        }
        *word |= mask;
        self.used_count += 1;
        self.used_end = self.used_end.max(slot + 1);
        true
    }

    fn refresh_first_free(&mut self) {
        self.first_free = self.find_free(0).unwrap_or(self.slot_count);
    }

    fn find_free(&self, from: usize) -> Option<usize> {
        if from >= self.slot_count {
            return None;
        }
        let mut word_idx = from / 64;
        let mut mask = !self.bits[word_idx] & (!0u64 << (from % 64));
        loop {
            if mask != 0 {
                let slot = word_idx * 64 + mask.trailing_zeros() as usize;
                return (slot < self.slot_count).then_some(slot);
            }
            word_idx += 1;
            if word_idx >= self.bits.len() {
                return None;
            }
            mask = !self.bits[word_idx];
        }
    }

    fn free(&mut self, slot: usize) {
        if slot >= self.slot_count {
            return;
        }
        let mask = 1u64 << (slot % 64);
        let word = &mut self.bits[slot / 64];
        if (*word & mask) == 0 {
            return;
        }
        *word &= !mask;
        self.used_count -= 1;
        self.first_free = self.first_free.min(slot);
        if slot + 1 == self.used_end {
            if self.used_count == 0 {
                self.used_end = 0;
                self.first_free = 0;
            } else {
                let mut w = slot / 64;
                loop {
                    if self.bits[w] != 0 {
                        self.used_end = w * 64 + (64 - self.bits[w].leading_zeros() as usize);
                        break;
                    }
                    w -= 1;
                }
            }
        }
    }
}

fn merge_entries<'a>(
    base: &'a BTreeMap<(SlabRef, u8), SlabSlotEntry>,
    staged: &'a BTreeMap<(SlabRef, u8), SlabSlotEntry>,
) -> impl Iterator<Item = ((SlabRef, u8), SlabSlotEntry)> + 'a {
    let mut b = base.iter().peekable();
    let mut s = staged.iter().peekable();
    std::iter::from_fn(move || match (b.peek(), s.peek()) {
        (Some(&(bk, bv)), Some(&(sk, sv))) => match bk.cmp(sk) {
            Ordering::Less => {
                b.next();
                Some((*bk, *bv))
            }
            Ordering::Greater => {
                s.next();
                Some((*sk, *sv))
            }
            Ordering::Equal => {
                b.next();
                s.next();
                Some((*sk, *sv))
            }
        },
        (Some(&(bk, bv)), None) => {
            b.next();
            Some((*bk, *bv))
        }
        (None, Some(&(sk, sv))) => {
            s.next();
            Some((*sk, *sv))
        }
        (None, None) => None,
    })
}

struct IndexState {
    generation: u64,
    entries: BTreeMap<(SlabRef, u8), SlabSlotEntry>,
}

/// Region 4 slab shard store backed by preallocated `slab_slot_bytes` slots and dual-slot `SlabSlotIndex`.
pub struct BlockSlabRegion {
    file: Arc<IoFile>,
    slab_region: RegionBounds,
    slab_index_region: RegionBounds,
    slab_slot_bytes: u64,
    slot_count: usize,
    write_lock: Mutex<SlotAllocator>,
    index: RwLock<IndexState>,
}

impl BlockSlabRegion {
    pub(crate) fn format_region(
        file: Arc<IoFile>,
        slab_region: RegionBounds,
        slab_index_region: RegionBounds,
        slab_slot_bytes: u64,
    ) -> Result<Self> {
        let slot_count = validate_geometry(slab_region, slab_index_region, slab_slot_bytes)?;
        let encoded = SlabSlotIndex::encode_entries(1, 0, std::iter::empty())?;
        let zero_slot = vec![0u8; SLAB_INDEX_SLOT_BYTES as usize];
        file.write_all_at(&encoded, slab_index_region.offset)?;
        file.write_all_at(&zero_slot, slab_index_region.offset + SLAB_INDEX_SLOT_BYTES)?;
        file.sync_data()?;
        Ok(Self {
            file,
            slab_region,
            slab_index_region,
            slab_slot_bytes,
            slot_count,
            write_lock: Mutex::new(SlotAllocator::new(slot_count)),
            index: RwLock::new(IndexState {
                generation: 1,
                entries: BTreeMap::new(),
            }),
        })
    }

    pub(crate) fn open_region(
        file: Arc<IoFile>,
        slab_region: RegionBounds,
        slab_index_region: RegionBounds,
        slab_slot_bytes: u64,
    ) -> Result<Self> {
        let slot_count = validate_geometry(slab_region, slab_index_region, slab_slot_bytes)?;
        let slot_len = SLAB_INDEX_SLOT_BYTES as usize;
        let mut s0 = vec![0u8; slot_len];
        let mut s1 = vec![0u8; slot_len];
        file.read_exact_at(&mut s0, slab_index_region.offset)?;
        file.read_exact_at(&mut s1, slab_index_region.offset + SLAB_INDEX_SLOT_BYTES)?;
        let best = [SlabSlotIndex::decode(&s0), SlabSlotIndex::decode(&s1)]
            .into_iter()
            .flatten()
            .max_by_key(|idx| idx.generation)
            .ok_or_else(|| Error::Corruption("no valid slab slot index found".into()))?;
        let mut alloc = SlotAllocator::new(slot_count);
        for entry in best.entries.values() {
            let slot = entry.slot_index as usize;
            if slot >= slot_count || entry.written_bytes > slab_slot_bytes || !alloc.mark_used(slot)
            {
                return Err(Error::Corruption(
                    "corrupt slot index entry in block container".into(),
                ));
            }
        }
        alloc.refresh_first_free();
        Ok(Self {
            file,
            slab_region,
            slab_index_region,
            slab_slot_bytes,
            slot_count,
            write_lock: Mutex::new(alloc),
            index: RwLock::new(IndexState {
                generation: best.generation,
                entries: best.entries,
            }),
        })
    }

    pub fn slot_bytes(&self) -> u64 {
        self.slab_slot_bytes
    }

    pub fn slot_count(&self) -> usize {
        self.slot_count
    }

    pub fn slot_written_bytes(&self, slab_id: SlabRef, shard_index: u8) -> Option<u64> {
        self.index
            .read()
            .entries
            .get(&(slab_id, shard_index))
            .map(|e| e.written_bytes)
    }

    /// Physical byte offset of `(slab_id, shard_index)`'s slot inside the backing container.
    pub fn slot_physical_offset(&self, slab_id: SlabRef, shard_index: u8) -> Option<u64> {
        self.index
            .read()
            .entries
            .get(&(slab_id, shard_index))
            .map(|e| self.slot_phys_offset(e.slot_index))
    }

    pub fn append_stripe(
        &self,
        slab_id: SlabRef,
        shard_index: u8,
        segment_header: &[u8],
        stripe_header: &[u8],
        data: &[u8],
    ) -> Result<u64> {
        let item = BlockSlabAppendItem {
            slab_id,
            shard_index,
            segment_header,
            stripe_header,
            data,
        };
        Ok(self.append_batch(std::slice::from_ref(&item))?[0])
    }

    pub fn append_batch(&self, items: &[BlockSlabAppendItem<'_>]) -> Result<Vec<u64>> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let mut alloc = self.write_lock.lock();
        let mut staged = BTreeMap::<(SlabRef, u8), SlabSlotEntry>::new();
        let mut data_offsets = vec![0u64; items.len()];
        let mut planned = Vec::with_capacity(items.len());
        let mut total_write_bytes = 0usize;
        let mut next_free = alloc.first_free;
        let mut used_count = alloc.used_count;
        let mut used_end = alloc.used_end;
        let modified_ms = now_ms();

        // Phase 1: Validate all items and stage only changed/new keys before any disk write.
        let (next_gen, next_entry_count) = {
            let idx = self.index.read();
            let mut new_keys = 0usize;
            for (i, item) in items.iter().enumerate() {
                let key = (item.slab_id, item.shard_index);
                let seg_len = checked_u32_len(item.segment_header.len(), "segment_header")?;
                let stripe_len = checked_u32_len(item.stripe_header.len(), "stripe_header")?;

                let entry = match staged.entry(key) {
                    Entry::Occupied(occ) => occ.into_mut(),
                    Entry::Vacant(vac) => {
                        if let Some(&existing) = idx.entries.get(&key) {
                            vac.insert(existing)
                        } else {
                            let free_slot = if used_count == used_end {
                                (used_end < self.slot_count).then_some(used_end)
                            } else {
                                alloc.find_free(next_free)
                            }
                            .ok_or_else(|| {
                                Error::ResourceExhausted(
                                    "block slab region has no free slots".into(),
                                )
                            })?;
                            if idx.entries.len() + new_keys >= MAX_SLAB_INDEX_ENTRIES {
                                return Err(Error::ResourceExhausted(
                                    "block slab slot index limit reached".into(),
                                ));
                            }
                            next_free = free_slot + 1;
                            used_count += 1;
                            used_end = used_end.max(free_slot + 1);
                            new_keys += 1;
                            vac.insert(SlabSlotEntry {
                                slot_index: free_slot as u32,
                                written_bytes: 0,
                                modified_ms,
                            })
                        }
                    }
                };

                let cur_len = entry.written_bytes;
                let write_seg = cur_len == 0 && !item.segment_header.is_empty();
                let mut prefix_len = 4u64 + item.stripe_header.len() as u64;
                if write_seg {
                    prefix_len += 4u64 + item.segment_header.len() as u64;
                }
                let data_offset = cur_len
                    .checked_add(prefix_len)
                    .ok_or_else(|| Error::InvalidArgument("slab shard offset overflow".into()))?;
                let new_end = data_offset
                    .checked_add(item.data.len() as u64)
                    .ok_or_else(|| Error::InvalidArgument("slab shard length overflow".into()))?;
                if new_end > self.slab_slot_bytes {
                    return Err(Error::ResourceExhausted(
                        "slab shard append exceeds slot capacity".into(),
                    ));
                }

                let item_bytes = usize::try_from(new_end - cur_len).unwrap_or(usize::MAX);
                total_write_bytes = total_write_bytes.saturating_add(item_bytes);
                planned.push(PlannedAppend {
                    item_index: i,
                    slot_index: entry.slot_index,
                    slot_offset: cur_len,
                    seg_len,
                    stripe_len,
                    write_seg,
                });
                entry.written_bytes = new_end;
                entry.modified_ms = modified_ms;
                data_offsets[i] = data_offset;
            }
            (idx.generation + 1, idx.entries.len() + new_keys)
        };

        // Phase 2: Sort lightweight descriptors by `(slot_index, slot_offset)` so consecutive
        // appends to the same slot stream sequentially through a single bounded scratch window.
        planned.sort_unstable_by_key(|p| (p.slot_index, p.slot_offset));
        let mut writer = BoundedSlotWriter::new(&self.file, total_write_bytes);
        for plan in &planned {
            let item = &items[plan.item_index];
            let phys = self.slot_phys_offset(plan.slot_index) + plan.slot_offset;
            writer.seek(phys)?;
            if plan.write_seg {
                writer.write_slice(&plan.seg_len.to_be_bytes())?;
                writer.write_slice(item.segment_header)?;
            }
            writer.write_slice(&plan.stripe_len.to_be_bytes())?;
            writer.write_slice(item.stripe_header)?;
            writer.write_slice(item.data)?;
        }
        writer.flush()?;

        // Data-before-index durability ordering: sync all slot writes before publishing index.
        self.file.sync_data()?;
        let encoded = {
            let idx = self.index.read();
            SlabSlotIndex::encode_entries(
                next_gen,
                next_entry_count,
                merge_entries(&idx.entries, &staged),
            )?
        };
        self.write_index_frame(next_gen, &encoded)?;
        for plan in &planned {
            alloc.set_used(plan.slot_index as usize);
        }
        alloc.used_count = used_count;
        alloc.used_end = used_end;
        alloc.first_free = next_free;
        let mut idx = self.index.write();
        idx.generation = next_gen;
        idx.entries.extend(staged);
        Ok(data_offsets)
    }

    pub fn read_range(
        &self,
        slab_id: SlabRef,
        shard_index: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        let entry = {
            let idx = self.index.read();
            *idx.entries
                .get(&(slab_id, shard_index))
                .ok_or(Error::NotFound)?
        };
        let end = offset
            .checked_add(len as u64)
            .ok_or_else(|| Error::InvalidArgument("slab read offset overflow".into()))?;
        if end > entry.written_bytes {
            return Err(Error::Corruption(
                "block slab read range exceeds written slot bytes".into(),
            ));
        }
        let mut out = vec![0u8; len];
        if len > 0 {
            self.file
                .read_exact_at(&mut out, self.slot_phys_offset(entry.slot_index) + offset)?;
        }
        Ok(out)
    }

    pub fn read_slot_bytes(
        &self,
        slab_id: SlabRef,
        shard_index: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        self.read_range(slab_id, shard_index, offset, len)
    }

    pub fn repair_range(
        &self,
        slab_id: SlabRef,
        shard_index: u8,
        offset: u64,
        data: &[u8],
    ) -> Result<()> {
        let _write_guard = self.write_lock.lock();
        let entry = {
            let idx = self.index.read();
            *idx.entries
                .get(&(slab_id, shard_index))
                .ok_or(Error::NotFound)?
        };
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| Error::InvalidArgument("slab repair offset overflow".into()))?;
        if end > entry.written_bytes {
            return Err(Error::Corruption(
                "block slab repair range exceeds written slot bytes".into(),
            ));
        }
        if !data.is_empty() {
            self.file
                .write_all_at(data, self.slot_phys_offset(entry.slot_index) + offset)?;
            self.file.sync_data()?;
        }
        Ok(())
    }

    pub fn delete_shard(&self, slab_id: SlabRef, shard_index: u8) -> Result<u64> {
        let mut alloc = self.write_lock.lock();
        let target = (slab_id, shard_index);
        let (next_gen, removed, encoded) = {
            let idx = self.index.read();
            let Some(&removed) = idx.entries.get(&target) else {
                return Ok(0);
            };
            let next_gen = idx.generation + 1;
            let entries = idx
                .entries
                .iter()
                .filter(|&(&k, _)| k != target)
                .map(|(&k, &e)| (k, e));
            let encoded = SlabSlotIndex::encode_entries(next_gen, idx.entries.len() - 1, entries)?;
            (next_gen, removed, encoded)
        };
        self.write_index_frame(next_gen, &encoded)?;
        alloc.free(removed.slot_index as usize);
        let mut idx = self.index.write();
        idx.generation = next_gen;
        idx.entries.remove(&target);
        Ok(removed.written_bytes)
    }

    pub fn list_shards(&self) -> Vec<(SlabRef, u8, SlabSlotEntry)> {
        self.index
            .read()
            .entries
            .iter()
            .map(|(&(slab_id, shard_index), &entry)| (slab_id, shard_index, entry))
            .collect()
    }

    fn slot_phys_offset(&self, slot_index: u32) -> u64 {
        self.slab_region.offset + u64::from(slot_index) * self.slab_slot_bytes
    }

    fn write_index_frame(&self, generation: u64, encoded: &[u8]) -> Result<()> {
        let slot = (generation % 2) * SLAB_INDEX_SLOT_BYTES;
        self.file
            .write_all_at(encoded, self.slab_index_region.offset + slot)?;
        self.file.sync_data()?;
        Ok(())
    }
}

fn validate_geometry(
    slab_region: RegionBounds,
    slab_index_region: RegionBounds,
    slab_slot_bytes: u64,
) -> Result<usize> {
    if !slab_region.is_page_aligned()
        || slab_index_region.len < 2 * SLAB_INDEX_SLOT_BYTES
        || slab_slot_bytes == 0
    {
        return Err(Error::InvalidArgument(
            "invalid block slab region geometry".into(),
        ));
    }
    let count = slab_region.len / slab_slot_bytes;
    usize::try_from(count)
        .ok()
        .filter(|&n| n > 0 && n <= u32::MAX as usize)
        .ok_or_else(|| Error::InvalidArgument("invalid block slab slot count".into()))
}
