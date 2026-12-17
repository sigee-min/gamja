//! Region 4 slab shard slot allocator and dual-slot BLAKE3-sealed `SlabSlotIndex` (`GJBIDX01`).
#![forbid(unsafe_code)]

use super::layout::{RegionBounds, SLAB_INDEX_SLOT_BYTES};
pub use super::slab_index::{MAX_SLAB_INDEX_ENTRIES, SlabSlotEntry, SlabSlotIndex};
use crate::{Error, Result, device::IoFile};
use model::binary::checked_u32_len;
use model::time::now_ms;
use parking_lot::{Mutex, RwLock};
use std::{collections::BTreeMap, sync::Arc};

/// Maximum temporary coalescing scratch window for [`BlockSlabRegion::append_batch`].
///
/// Keeps temporary payload copy memory strictly `O(1)` independently of total batch
/// payload bytes while coalescing small headers/payloads and preserving 4 KiB alignment
/// on `O_DIRECT` devices.
const SLAB_BATCH_WRITE_WINDOW_BYTES: usize = 64 * 1024;

/// One append request for [`BlockSlabRegion::append_batch`].
#[derive(Clone, Copy, Debug)]
pub struct BlockSlabAppendItem<'a> {
    pub slab_id: u64,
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
    window_bytes: usize,
    scratch: Vec<u8>,
    base_phys: u64,
    next_phys: u64,
    #[cfg(test)]
    peak_scratch_cap: usize,
}

impl<'a> BoundedSlotWriter<'a> {
    fn new(file: &'a IoFile, initial_cap: usize) -> Self {
        let cap = initial_cap.min(SLAB_BATCH_WRITE_WINDOW_BYTES);
        Self {
            file,
            window_bytes: SLAB_BATCH_WRITE_WINDOW_BYTES,
            scratch: Vec::with_capacity(cap),
            base_phys: 0,
            next_phys: 0,
            #[cfg(test)]
            peak_scratch_cap: cap,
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
        let space = self.window_bytes - self.scratch.len();
        if bytes.len() <= space {
            self.scratch.extend_from_slice(bytes);
            self.next_phys += bytes.len() as u64;
            #[cfg(test)]
            {
                self.peak_scratch_cap = self.peak_scratch_cap.max(self.scratch.capacity());
            }
            return Ok(());
        }
        if !self.scratch.is_empty() {
            if space > 0 {
                self.scratch.extend_from_slice(&bytes[..space]);
                self.next_phys += space as u64;
                bytes = &bytes[space..];
            }
            #[cfg(test)]
            {
                self.peak_scratch_cap = self.peak_scratch_cap.max(self.scratch.capacity());
            }
            self.flush()?;
        }
        if bytes.len() >= self.window_bytes {
            self.file.write_all_at(bytes, self.next_phys)?;
            self.next_phys += bytes.len() as u64;
            self.base_phys = self.next_phys;
        } else if !bytes.is_empty() {
            self.scratch.extend_from_slice(bytes);
            self.next_phys += bytes.len() as u64;
            #[cfg(test)]
            {
                self.peak_scratch_cap = self.peak_scratch_cap.max(self.scratch.capacity());
            }
        }
        Ok(())
    }
}

struct IndexState {
    generation: u64,
    entries: BTreeMap<(u64, u8), SlabSlotEntry>,
    used_slots: Vec<bool>,
}

/// Region 4 slab shard store backed by preallocated `slab_slot_bytes` slots and dual-slot `SlabSlotIndex`.
pub struct BlockSlabRegion {
    file: Arc<IoFile>,
    slab_region: RegionBounds,
    slab_index_region: RegionBounds,
    slab_slot_bytes: u64,
    slot_count: usize,
    write_lock: Mutex<()>,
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
        let idx = SlabSlotIndex {
            generation: 1,
            entries: BTreeMap::new(),
        };
        let encoded = idx.encode()?;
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
            write_lock: Mutex::new(()),
            index: RwLock::new(IndexState {
                generation: 1,
                entries: BTreeMap::new(),
                used_slots: vec![false; slot_count],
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
        let mut used_slots = vec![false; slot_count];
        for entry in best.entries.values() {
            let slot = entry.slot_index as usize;
            if slot >= slot_count || entry.written_bytes > slab_slot_bytes || used_slots[slot] {
                return Err(Error::Corruption(
                    "corrupt slot index entry in block container".into(),
                ));
            }
            used_slots[slot] = true;
        }
        Ok(Self {
            file,
            slab_region,
            slab_index_region,
            slab_slot_bytes,
            slot_count,
            write_lock: Mutex::new(()),
            index: RwLock::new(IndexState {
                generation: best.generation,
                entries: best.entries,
                used_slots,
            }),
        })
    }

    pub fn slot_bytes(&self) -> u64 {
        self.slab_slot_bytes
    }

    pub fn slot_count(&self) -> usize {
        self.slot_count
    }

    pub fn slot_written_bytes(&self, slab_id: u64, shard_index: u8) -> Option<u64> {
        self.index
            .read()
            .entries
            .get(&(slab_id, shard_index))
            .map(|e| e.written_bytes)
    }

    /// Physical byte offset of `(slab_id, shard_index)`'s slot inside the backing container.
    pub fn slot_physical_offset(&self, slab_id: u64, shard_index: u8) -> Option<u64> {
        self.index
            .read()
            .entries
            .get(&(slab_id, shard_index))
            .map(|e| self.slab_region.offset + u64::from(e.slot_index) * self.slab_slot_bytes)
    }

    pub fn append_stripe(
        &self,
        slab_id: u64,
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
        let (offsets, _peak_scratch) = self.append_batch_inner(items)?;
        Ok(offsets)
    }

    fn append_batch_inner(&self, items: &[BlockSlabAppendItem<'_>]) -> Result<(Vec<u64>, usize)> {
        if items.is_empty() {
            return Ok((Vec::new(), 0));
        }
        let _write_guard = self.write_lock.lock();
        let (mut staged_entries, mut staged_used, next_gen) = {
            let idx = self.index.read();
            (
                idx.entries.clone(),
                idx.used_slots.clone(),
                idx.generation + 1,
            )
        };

        let mut data_offsets = vec![0u64; items.len()];
        let mut planned = Vec::with_capacity(items.len());
        let mut total_write_bytes = 0usize;
        let modified_ms = now_ms();

        // Phase 1: Validate all items and compute slot assignments/offsets before any disk write.
        for (i, item) in items.iter().enumerate() {
            let key = (item.slab_id, item.shard_index);
            let seg_len = checked_u32_len(item.segment_header.len(), "segment_header")?;
            let stripe_len = checked_u32_len(item.stripe_header.len(), "stripe_header")?;

            let entry = if let Some(existing) = staged_entries.get_mut(&key) {
                existing
            } else {
                let free_slot = staged_used.iter().position(|&used| !used).ok_or_else(|| {
                    Error::ResourceExhausted("block slab region has no free slots".into())
                })?;
                if staged_entries.len() >= MAX_SLAB_INDEX_ENTRIES {
                    return Err(Error::ResourceExhausted(
                        "block slab slot index limit reached".into(),
                    ));
                }
                staged_used[free_slot] = true;
                staged_entries.entry(key).or_insert(SlabSlotEntry {
                    slot_index: free_slot as u32,
                    written_bytes: 0,
                    modified_ms,
                })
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

        // Phase 2: Sort lightweight descriptors by `(slot_index, slot_offset)` so consecutive
        // appends to the same slot stream sequentially through a single bounded scratch window.
        planned.sort_unstable_by_key(|p| (p.slot_index, p.slot_offset));
        let mut writer = BoundedSlotWriter::new(&self.file, total_write_bytes);
        for plan in planned {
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
        #[cfg(test)]
        let peak_scratch_cap = writer.peak_scratch_cap;
        #[cfg(not(test))]
        let peak_scratch_cap = 0;

        // Data-before-index durability ordering: sync all slot writes before publishing index.
        self.file.sync_data()?;
        self.persist_index(next_gen, &staged_entries)?;
        let mut idx = self.index.write();
        idx.generation = next_gen;
        idx.entries = staged_entries;
        idx.used_slots = staged_used;
        Ok((data_offsets, peak_scratch_cap))
    }

    pub fn read_range(
        &self,
        slab_id: u64,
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
        slab_id: u64,
        shard_index: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        self.read_range(slab_id, shard_index, offset, len)
    }

    pub fn repair_range(
        &self,
        slab_id: u64,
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

    pub fn delete_shard(&self, slab_id: u64, shard_index: u8) -> Result<()> {
        let _write_guard = self.write_lock.lock();
        let (mut entries, mut used_slots, next_gen) = {
            let idx = self.index.read();
            if !idx.entries.contains_key(&(slab_id, shard_index)) {
                return Ok(());
            }
            (
                idx.entries.clone(),
                idx.used_slots.clone(),
                idx.generation + 1,
            )
        };
        if let Some(removed) = entries.remove(&(slab_id, shard_index))
            && let Some(flag) = used_slots.get_mut(removed.slot_index as usize)
        {
            *flag = false;
        }
        self.persist_index(next_gen, &entries)?;
        let mut idx = self.index.write();
        idx.generation = next_gen;
        idx.entries = entries;
        idx.used_slots = used_slots;
        Ok(())
    }

    pub fn list_shards(&self) -> Vec<(u64, u8, SlabSlotEntry)> {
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

    fn persist_index(
        &self,
        generation: u64,
        entries: &BTreeMap<(u64, u8), SlabSlotEntry>,
    ) -> Result<()> {
        let encoded = SlabSlotIndex {
            generation,
            entries: entries.clone(),
        }
        .encode()?;
        let slot = (generation % 2) * SLAB_INDEX_SLOT_BYTES;
        self.file
            .write_all_at(&encoded, self.slab_index_region.offset + slot)?;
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

