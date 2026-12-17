//! Compact, allocation-bounded split-block Bloom filter for point keys and byte prefixes.
//!
//! Guarantees zero false negatives across mutations, deletes, compaction, and reopen:
//! - Point keys (`<= 256` B inline via FNV-1a+SplitMix64; `> 256` B external via BLAKE3 digest)
//!   match `Key` representations without reading overflow value pages.
//! - Prefixes up to `MAX_INDEXED_PREFIX_LEN` (64 bytes) are indexed per distinct key prefix via
//!   longest-common-prefix deduplication in O(L) rolling hash time; longer query prefixes probe
//!   their 64-byte necessary prefix.

use super::{Mutation, Tree, codec, node::KeyData, overflow};
use crate::{Limits, Result, page::PageRead};

pub(crate) const MAX_INDEXED_PREFIX_LEN: usize = 64;
const MIN_BLOCKS: usize = 128; // 128 * 32 B = 4 KiB
const TARGET_ITEMS_PER_BLOCK: usize = 24;

const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

const BLOCK_SALTS: [u64; 8] = [
    0x47b6_137b_a2b7_289d,
    0x4497_4d91_7054_95c7,
    0x8824_ad5b_2df1_424b,
    0xa2b7_289d_9efc_4947,
    0x7054_95c7_5c6b_fb31,
    0x2df1_424b_47b6_137b,
    0x9efc_4947_4497_4d91,
    0x5c6b_fb31_8824_ad5b,
];

use model::splitmix64;

#[inline]
fn point_hash(key: &[u8]) -> u64 {
    if key.len() <= super::node::INLINE {
        let mut h = FNV_OFFSET_BASIS;
        for &b in key {
            h ^= u64::from(b);
            h = h.wrapping_mul(FNV_PRIME);
        }
        splitmix64(h ^ ((key.len() as u64) << 48))
    } else {
        let digest = blake3::hash(key);
        point_hash_external(key.len(), digest.as_bytes())
    }
}

#[inline]
fn point_hash_external(length: usize, digest: &[u8; 32]) -> u64 {
    let lo = u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    let hi = u64::from_le_bytes([
        digest[8], digest[9], digest[10], digest[11], digest[12], digest[13], digest[14],
        digest[15],
    ]);
    splitmix64(lo ^ hi.rotate_left(17) ^ ((length as u64) << 40))
}

#[inline]
fn prefix_probe_hash(prefix: &[u8]) -> u64 {
    let limit = prefix.len().min(MAX_INDEXED_PREFIX_LEN);
    let mut state = FNV_OFFSET_BASIS;
    for &byte in &prefix[..limit] {
        state ^= u64::from(byte);
        state = state.wrapping_mul(FNV_PRIME);
    }
    splitmix64(state ^ ((limit as u64) << 48))
}

#[inline]
fn common_prefix_len(a: &[u8], b: &[u8], max_len: usize) -> usize {
    let limit = a.len().min(b.len()).min(max_len);
    let mut i = 0usize;
    while i < limit && a[i] == b[i] {
        i += 1;
    }
    i
}

fn prev_power_of_two(n: usize) -> usize {
    if n == 0 {
        0
    } else {
        1usize << (usize::BITS - 1 - n.leading_zeros())
    }
}

#[derive(Clone)]
struct SplitBlockFilter {
    blocks: Vec<[u32; 8]>,
    mask: usize,
    items: usize,
    max_items: usize,
    max_blocks: usize,
    saturated: bool,
}

impl SplitBlockFilter {
    fn empty(max_blocks: usize) -> Self {
        Self {
            blocks: Vec::new(),
            mask: 0,
            items: 0,
            max_items: 0,
            max_blocks: prev_power_of_two(max_blocks).max(MIN_BLOCKS),
            saturated: false,
        }
    }

    fn all_present() -> Self {
        Self {
            blocks: Vec::new(),
            mask: 0,
            items: 0,
            max_items: 0,
            max_blocks: MIN_BLOCKS,
            saturated: true,
        }
    }

    fn with_blocks(blocks_hint: usize, max_blocks: usize) -> Self {
        let cap = prev_power_of_two(max_blocks).max(MIN_BLOCKS);
        let n = blocks_hint.max(MIN_BLOCKS).next_power_of_two().min(cap);
        Self {
            blocks: vec![[0u32; 8]; n],
            mask: n - 1,
            items: 0,
            max_items: n.saturating_mul(TARGET_ITEMS_PER_BLOCK),
            max_blocks: cap,
            saturated: false,
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        !self.saturated && self.items == 0
    }

    fn blocks_for_items(&self) -> usize {
        self.items
            .div_ceil(TARGET_ITEMS_PER_BLOCK)
            .clamp(MIN_BLOCKS, self.max_blocks)
            .next_power_of_two()
    }

    /// Returns `false` if inserting pushed past capacity and the filter can still grow.
    #[inline]
    fn insert_hash(&mut self, h: u64) -> bool {
        if self.saturated {
            return true;
        }
        if self.blocks.is_empty() {
            let n = MIN_BLOCKS.min(self.max_blocks);
            self.blocks = vec![[0u32; 8]; n];
            self.mask = n - 1;
            self.max_items = n.saturating_mul(TARGET_ITEMS_PER_BLOCK);
        }
        let block_idx = ((h >> 32) as usize) & self.mask;
        let block = &mut self.blocks[block_idx];
        for (word, &salt) in block.iter_mut().zip(&BLOCK_SALTS) {
            let bit = (h.wrapping_mul(salt) >> 59) as u32;
            *word |= 1u32 << bit;
        }
        self.items = self.items.saturating_add(1);
        if self.items > self.max_items {
            if self.blocks.len() >= self.max_blocks {
                self.saturated = true;
                true
            } else {
                false
            }
        } else {
            true
        }
    }

    #[inline]
    fn may_contain_hash(&self, h: u64) -> bool {
        if self.saturated {
            return true;
        }
        if self.blocks.is_empty() || self.items == 0 {
            return false;
        }
        let block_idx = ((h >> 32) as usize) & self.mask;
        let block = &self.blocks[block_idx];
        block.iter().zip(&BLOCK_SALTS).all(|(&word, &salt)| {
            let bit = (h.wrapping_mul(salt) >> 59) as u32;
            (word & (1u32 << bit)) != 0
        })
    }
}

pub(crate) fn max_filter_bytes_for_limits(limits: &Limits) -> usize {
    (limits.memory_bytes / 64).clamp(16 * 1024, 512 * 1024)
}

#[derive(Clone)]
pub(crate) struct PrefixFilter {
    points: SplitBlockFilter,
    prefixes: SplitBlockFilter,
    approx_keys: usize,
    deletes_since_rebuild: usize,
    max_blocks_each: usize,
}

impl PrefixFilter {
    pub(crate) fn empty(max_bytes: usize) -> Self {
        let blocks_each = prev_power_of_two((max_bytes / 2) / 32).max(MIN_BLOCKS);
        Self {
            points: SplitBlockFilter::empty(blocks_each),
            prefixes: SplitBlockFilter::empty(blocks_each),
            approx_keys: 0,
            deletes_since_rebuild: 0,
            max_blocks_each: blocks_each,
        }
    }

    pub(crate) fn all_present() -> Self {
        Self {
            points: SplitBlockFilter::all_present(),
            prefixes: SplitBlockFilter::all_present(),
            approx_keys: 0,
            deletes_since_rebuild: 0,
            max_blocks_each: MIN_BLOCKS,
        }
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.points.is_empty() && self.prefixes.is_empty()
    }

    #[inline]
    pub(crate) fn deletes_since_rebuild(&self) -> usize {
        self.deletes_since_rebuild
    }

    #[inline]
    pub(crate) fn may_contain_key(&self, key: &[u8]) -> bool {
        self.points.may_contain_hash(point_hash(key))
    }

    #[inline]
    pub(crate) fn may_contain_prefix(&self, prefix: &[u8]) -> bool {
        if prefix.is_empty() {
            return !self.is_empty();
        }
        self.prefixes.may_contain_hash(prefix_probe_hash(prefix))
    }

    fn insert_prefixes_lcp(&mut self, prefix_bytes: &[u8], prev_prefix: &[u8]) -> bool {
        if self.prefixes.saturated {
            return true;
        }
        let limit = prefix_bytes.len().min(MAX_INDEXED_PREFIX_LEN);
        if limit == 0 {
            return true;
        }
        let lcp = common_prefix_len(prefix_bytes, prev_prefix, limit);
        let mut state = FNV_OFFSET_BASIS;
        let mut ok = true;
        for (idx, &byte) in prefix_bytes[..limit].iter().enumerate() {
            state ^= u64::from(byte);
            state = state.wrapping_mul(FNV_PRIME);
            let len = idx + 1;
            if len > lcp {
                let h = splitmix64(state ^ ((len as u64) << 48));
                if !self.prefixes.insert_hash(h) {
                    ok = false;
                }
            }
        }
        ok
    }

    pub(crate) fn build_from_tree<R: PageRead + ?Sized>(
        reader: &R,
        tree: &Tree,
        max_bytes: usize,
    ) -> Result<Self> {
        let blocks_each = prev_power_of_two((max_bytes / 2) / 32).max(MIN_BLOCKS);
        Self::build_from_tree_blocks(reader, tree, blocks_each, MIN_BLOCKS, MIN_BLOCKS)
    }

    fn build_from_tree_blocks<R: PageRead + ?Sized>(
        reader: &R,
        tree: &Tree,
        max_blocks_each: usize,
        mut point_blocks: usize,
        mut prefix_blocks: usize,
    ) -> Result<Self> {
        if tree.root().is_none() {
            return Ok(Self {
                points: SplitBlockFilter::empty(max_blocks_each),
                prefixes: SplitBlockFilter::empty(max_blocks_each),
                approx_keys: 0,
                deletes_since_rebuild: 0,
                max_blocks_each,
            });
        }
        loop {
            let mut filter = Self {
                points: SplitBlockFilter::with_blocks(point_blocks, max_blocks_each),
                prefixes: SplitBlockFilter::with_blocks(prefix_blocks, max_blocks_each),
                approx_keys: 0,
                deletes_since_rebuild: 0,
                max_blocks_each,
            };
            let mut prev_prefix = [0u8; MAX_INDEXED_PREFIX_LEN];
            let mut external_prefix = [0u8; MAX_INDEXED_PREFIX_LEN];
            let mut prev_len = 0usize;
            let mut grow_points = false;
            let mut grow_prefixes = false;

            tree.visit_keys_sorted(reader, |key| {
                filter.approx_keys = filter.approx_keys.saturating_add(1);
                let prefix = match key {
                    KeyData::Inline(bytes) => {
                        let slice = bytes.as_slice();
                        if !filter.points.insert_hash(point_hash(slice)) {
                            grow_points = true;
                        }
                        &slice[..slice.len().min(MAX_INDEXED_PREFIX_LEN)]
                    }
                    KeyData::External {
                        length,
                        digest,
                        first,
                    } => {
                        if !filter
                            .points
                            .insert_hash(point_hash_external(*length, digest))
                        {
                            grow_points = true;
                        }
                        overflow::read_prefix_into(
                            reader,
                            *first,
                            *length,
                            codec::KEY_BLOB,
                            &mut external_prefix,
                        )?
                    }
                };
                if !filter.insert_prefixes_lcp(prefix, &prev_prefix[..prev_len]) {
                    grow_prefixes = true;
                }
                prev_len = prefix.len();
                prev_prefix[..prev_len].copy_from_slice(prefix);
                Ok(())
            })?;

            if !grow_points && !grow_prefixes {
                return Ok(filter);
            }
            // A filter that can grow counts every insertion, even after exceeding
            // its current capacity. Size both overflowing filters from the complete
            // pass so the next pass either fits or saturates at the cap.
            if grow_points {
                point_blocks = filter.points.blocks_for_items();
            }
            if grow_prefixes {
                prefix_blocks = filter.prefixes.blocks_for_items();
            }
        }
    }

    pub(crate) fn rebuild_if_dirty_deletes<R: PageRead + ?Sized>(
        &mut self,
        reader: &R,
        tree: &Tree,
    ) -> Result<()> {
        if self.deletes_since_rebuild == 0 {
            return Ok(());
        }
        *self = Self::build_from_tree_blocks(
            reader,
            tree,
            self.max_blocks_each,
            self.points.blocks.len().max(MIN_BLOCKS),
            self.prefixes.blocks.len().max(MIN_BLOCKS),
        )?;
        Ok(())
    }

    pub(crate) fn apply_mutations<R: PageRead + ?Sized>(
        &mut self,
        reader: &R,
        tree: &Tree,
        mutations: &[Mutation<'_>],
    ) -> Result<()> {
        if tree.root().is_none() {
            *self = Self {
                points: SplitBlockFilter::empty(self.max_blocks_each),
                prefixes: SplitBlockFilter::empty(self.max_blocks_each),
                approx_keys: 0,
                deletes_since_rebuild: 0,
                max_blocks_each: self.max_blocks_each,
            };
            return Ok(());
        }

        let deletes = mutations.iter().filter(|m| m.value.is_none()).count();
        if deletes > 0 {
            self.deletes_since_rebuild = self.deletes_since_rebuild.saturating_add(deletes);
            let rebuild_threshold = (self.approx_keys / 8).clamp(1, 128);
            if self.deletes_since_rebuild >= rebuild_threshold {
                *self = Self::build_from_tree_blocks(
                    reader,
                    tree,
                    self.max_blocks_each,
                    self.points.blocks.len().max(MIN_BLOCKS),
                    self.prefixes.blocks.len().max(MIN_BLOCKS),
                )?;
                return Ok(());
            }
        }

        let mut prev_put: &[u8] = &[];
        let mut grow_points = false;
        let mut grow_prefixes = false;
        for mutation in mutations {
            if mutation.value.is_some() {
                self.approx_keys = self.approx_keys.saturating_add(1);
                if !self.points.insert_hash(point_hash(mutation.key)) {
                    grow_points = true;
                }
                if !self.insert_prefixes_lcp(mutation.key, prev_put) {
                    grow_prefixes = true;
                }
                prev_put = mutation.key;
            }
        }
        if grow_points || grow_prefixes {
            let next_points = if grow_points {
                (self.points.blocks.len() * 2).min(self.max_blocks_each)
            } else {
                self.points.blocks.len().max(MIN_BLOCKS)
            };
            let next_prefixes = if grow_prefixes {
                (self.prefixes.blocks.len() * 2).min(self.max_blocks_each)
            } else {
                self.prefixes.blocks.len().max(MIN_BLOCKS)
            };
            *self = Self::build_from_tree_blocks(
                reader,
                tree,
                self.max_blocks_each,
                next_points,
                next_prefixes,
            )?;
        }
        Ok(())
    }
}

