//! Non-PK payload inverted index types, compact `u32` doc-id sets, dense bitsets,
//! and cost-based query plan optimizer.

#![forbid(unsafe_code)]

pub mod index;
pub mod optimizer;

use std::{
    borrow::Cow,
    cmp::Ordering,
    collections::{BTreeMap, BinaryHeap, binary_heap::PeekMut},
};

pub use contracts::table::{PayloadFieldType, PayloadPredicate, PayloadValue};
pub use index::{PayloadIndex, PayloadIndexLimits};
pub use optimizer::{FilterExecutionPlan, OptimizerConfig, PlannedFilter, plan_filter};

const DENSE_BITSET_CAP_BITS: usize = 16_777_216;
const DENSE_BITSET_CAP_WORDS: usize = DENSE_BITSET_CAP_BITS / 64;

/// Compact dense bitset over `u32` document IDs backed by `u64` words with a bounded
/// dense slice (`<= 2 MiB`) and sparse overflow map for high/sparse document IDs.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DocBitset {
    words: Vec<u64>,
    overflow: BTreeMap<u32, u64>,
    count: usize,
}

impl DocBitset {
    /// Creates an empty [`DocBitset`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`DocBitset`] pre-sized for `num_bits` documents (capped at dense limit).
    pub fn with_capacity_bits(num_bits: usize) -> Self {
        let words = num_bits.div_ceil(64).min(DENSE_BITSET_CAP_WORDS);
        Self {
            words: Vec::with_capacity(words),
            overflow: BTreeMap::new(),
            count: 0,
        }
    }

    /// Builds a [`DocBitset`] from a slice of `u32` document IDs.
    pub fn from_sorted_ids(ids: &[u32]) -> Self {
        let max_dense_word = ids
            .iter()
            .map(|&id| (id as usize) / 64)
            .filter(|&w| w < DENSE_BITSET_CAP_WORDS)
            .max();
        let mut bs = Self {
            words: match max_dense_word {
                Some(w) => vec![0u64; w + 1],
                None => Vec::new(),
            },
            overflow: BTreeMap::new(),
            count: 0,
        };
        for &id in ids {
            bs.insert(id);
        }
        bs.trim_trailing_zeros();
        bs
    }

    fn trim_trailing_zeros(&mut self) {
        while self.words.last() == Some(&0) {
            self.words.pop();
        }
        if self.words.capacity() > 64 && self.words.len().saturating_mul(4) <= self.words.capacity()
        {
            self.words.shrink_to_fit();
        }
    }

    /// Number of set document IDs.
    #[inline]
    pub fn len(&self) -> usize {
        self.count
    }

    /// Returns `true` if no document IDs are set.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Sets bit `doc_id`, returning `true` if it was newly inserted.
    #[inline]
    pub fn insert(&mut self, doc_id: u32) -> bool {
        let word_idx = (doc_id as usize) / 64;
        let bit = 1u64 << ((doc_id as usize) % 64);
        if word_idx < DENSE_BITSET_CAP_WORDS {
            if word_idx >= self.words.len() {
                self.words.resize(word_idx + 1, 0);
            }
            let w = &mut self.words[word_idx];
            let existed = (*w & bit) != 0;
            if !existed {
                *w |= bit;
                self.count += 1;
            }
            return !existed;
        }
        let w = self.overflow.entry(word_idx as u32).or_insert(0);
        let existed = (*w & bit) != 0;
        if !existed {
            *w |= bit;
            self.count += 1;
        }
        !existed
    }

    /// Clears bit `doc_id`, returning `true` if it was previously set.
    #[inline]
    pub fn remove(&mut self, doc_id: u32) -> bool {
        let word_idx = (doc_id as usize) / 64;
        let bit = 1u64 << ((doc_id as usize) % 64);
        if word_idx < DENSE_BITSET_CAP_WORDS {
            let words_len = self.words.len();
            let Some(w) = self.words.get_mut(word_idx) else {
                return false;
            };
            let existed = (*w & bit) != 0;
            if existed {
                *w &= !bit;
                let became_zero = *w == 0;
                self.count -= 1;
                if word_idx + 1 == words_len && became_zero {
                    self.trim_trailing_zeros();
                }
            }
            return existed;
        }
        let key = word_idx as u32;
        let Some(w) = self.overflow.get_mut(&key) else {
            return false;
        };
        let existed = (*w & bit) != 0;
        if existed {
            *w &= !bit;
            self.count -= 1;
            if *w == 0 {
                self.overflow.remove(&key);
            }
        }
        existed
    }

    /// Returns `true` if `doc_id` is set in O(1) (O(log S) for sparse overflow IDs).
    #[inline]
    pub fn contains(&self, doc_id: u32) -> bool {
        let word_idx = (doc_id as usize) / 64;
        let bit = 1u64 << ((doc_id as usize) % 64);
        if word_idx < DENSE_BITSET_CAP_WORDS {
            let Some(&w) = self.words.get(word_idx) else {
                return false;
            };
            return (w & bit) != 0;
        }
        self.overflow
            .get(&(word_idx as u32))
            .is_some_and(|&w| (w & bit) != 0)
    }

    /// Computes word-wise intersection `self & other`.
    pub fn intersect(&self, other: &Self) -> Self {
        let min_words = self.words.len().min(other.words.len());
        let mut words = Vec::with_capacity(min_words);
        let mut count = 0usize;
        for (&a, &b) in self.words[..min_words]
            .iter()
            .zip(&other.words[..min_words])
        {
            let w = a & b;
            count += w.count_ones() as usize;
            words.push(w);
        }
        let mut overflow = BTreeMap::new();
        for (&word_idx, &a) in &self.overflow {
            if let Some(&b) = other.overflow.get(&word_idx) {
                let w = a & b;
                if w != 0 {
                    count += w.count_ones() as usize;
                    overflow.insert(word_idx, w);
                }
            }
        }
        let mut out = Self {
            words,
            overflow,
            count,
        };
        out.trim_trailing_zeros();
        out
    }

    /// Computes word-wise union `self | other`.
    pub fn union(&self, other: &Self) -> Self {
        let mut out = self.clone();
        out.union_with(other);
        out
    }

    /// Merges another bitmap into this one without cloning the accumulated words.
    fn union_with(&mut self, other: &Self) {
        if self.words.len() < other.words.len() {
            self.words.resize(other.words.len(), 0);
        }
        for (a, &b) in self.words.iter_mut().zip(&other.words) {
            let added = b & !*a;
            *a |= b;
            self.count += added.count_ones() as usize;
        }
        for (&word_idx, &b) in &other.overflow {
            let a = self.overflow.entry(word_idx).or_insert(0);
            let added = b & !*a;
            *a |= b;
            self.count += added.count_ones() as usize;
        }
    }

    /// Collects all set document IDs in ascending order.
    pub fn to_sorted_vec(&self) -> Vec<u32> {
        let mut out = Vec::with_capacity(self.count);
        for (word_idx, &word_val) in self.words.iter().enumerate() {
            push_word_bits(word_idx as u32, word_val, &mut out);
        }
        for (&word_idx, &word_val) in &self.overflow {
            push_word_bits(word_idx, word_val, &mut out);
        }
        out
    }
}

fn push_word_bits(word_idx: u32, mut w: u64, out: &mut Vec<u32>) {
    let Some(base) = word_idx.checked_mul(64) else {
        return;
    };
    while w != 0 {
        let tz = w.trailing_zeros();
        if let Some(doc_id) = base.checked_add(tz) {
            out.push(doc_id);
        }
        w &= w - 1;
    }
}

/// Hybrid representation of matching `u32` document IDs as either a sorted slice or dense bitset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocIdSet {
    Sorted(Vec<u32>),
    Bitset(DocBitset),
}

impl Default for DocIdSet {
    fn default() -> Self {
        Self::empty()
    }
}

impl DocIdSet {
    /// Creates an empty [`DocIdSet`].
    pub const fn empty() -> Self {
        Self::Sorted(Vec::new())
    }

    /// Wraps already-sorted unique `u32` doc IDs.
    pub fn from_sorted(ids: Vec<u32>) -> Self {
        Self::Sorted(ids)
    }

    /// Wraps a [`DocBitset`].
    pub fn from_bitset(bs: DocBitset) -> Self {
        Self::Bitset(bs)
    }

    /// Number of matching document IDs.
    #[inline]
    pub fn len(&self) -> usize {
        match self {
            Self::Sorted(v) => v.len(),
            Self::Bitset(b) => b.len(),
        }
    }

    /// Returns `true` if the set is empty.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns `true` if `doc_id` is present in the set.
    #[inline]
    pub fn contains(&self, doc_id: u32) -> bool {
        match self {
            Self::Sorted(v) => v.binary_search(&doc_id).is_ok(),
            Self::Bitset(b) => b.contains(doc_id),
        }
    }

    /// Computes the set intersection `self ∩ other`.
    pub fn intersect(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::Sorted(a), _) => other.intersect_sorted_slice(a),
            (_, Self::Sorted(b)) => self.intersect_sorted_slice(b),
            (Self::Bitset(a), Self::Bitset(b)) => Self::Bitset(a.intersect(b)),
        }
    }

    /// Computes the set intersection `self ∩ sorted` directly against a sorted `u32` slice
    /// without cloning `sorted` into an intermediate `Vec<u32>`.
    pub fn intersect_sorted_slice(&self, sorted: &[u32]) -> Self {
        if sorted.is_empty() || self.is_empty() {
            return Self::empty();
        }
        match self {
            Self::Sorted(a) => Self::Sorted(intersect_sorted(a, sorted)),
            Self::Bitset(b) => {
                let ids: Vec<u32> = sorted
                    .iter()
                    .copied()
                    .filter(|&id| b.contains(id))
                    .collect();
                Self::Sorted(ids)
            }
        }
    }

    /// Computes the set union `self ∪ other`.
    pub fn union(&self, other: &Self) -> Self {
        let mut union = PostingUnion::default();
        union.push_set(self);
        union.push_set(other);
        union.finish()
    }

    /// Materializes all document IDs as a sorted `Vec<u32>`.
    pub fn to_sorted_vec(&self) -> Vec<u32> {
        match self {
            Self::Sorted(v) => v.clone(),
            Self::Bitset(b) => b.to_sorted_vec(),
        }
    }

    /// Consumes `self` into a sorted `Vec<u32>`, reusing an owned sorted buffer.
    pub fn into_sorted_vec(self) -> Vec<u32> {
        match self {
            Self::Sorted(v) => v,
            Self::Bitset(b) => b.to_sorted_vec(),
        }
    }

    /// Consumes `self` into a dense [`DocBitset`].
    pub fn into_bitset(self) -> DocBitset {
        match self {
            Self::Sorted(v) => DocBitset::from_sorted_ids(&v),
            Self::Bitset(b) => b,
        }
    }
}

pub(crate) fn intersect_sorted(a: &[u32], b: &[u32]) -> Vec<u32> {
    if a.is_empty() || b.is_empty() {
        return Vec::new();
    }
    let (small, large) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    let mut out = Vec::with_capacity(small.len());
    if small.len().saturating_mul(16) < large.len() {
        let mut lo = 0usize;
        for &x in small {
            let rel = large[lo..].partition_point(|&y| y < x);
            lo += rel;
            if large.get(lo) == Some(&x) {
                out.push(x);
                lo += 1;
            }
        }
    } else {
        let (mut i, mut j) = (0usize, 0usize);
        while i < a.len() && j < b.len() {
            match a[i].cmp(&b[j]) {
                std::cmp::Ordering::Less => i += 1,
                std::cmp::Ordering::Greater => j += 1,
                std::cmp::Ordering::Equal => {
                    out.push(a[i]);
                    i += 1;
                    j += 1;
                }
            }
        }
    }
    out
}

/// One cursor per nonempty sorted posting. Ordering inspects only the current
/// document ID, not the (potentially identical) tails of two postings.
struct PostingCursor<'a> {
    ids: &'a [u32],
    offset: usize,
}

impl PostingCursor<'_> {
    fn head(&self) -> u32 {
        self.ids[self.offset]
    }
}

impl PartialEq for PostingCursor<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.head() == other.head()
    }
}

impl Eq for PostingCursor<'_> {}

impl PartialOrd for PostingCursor<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PostingCursor<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        // BinaryHeap is a max-heap; pop the smallest ID first.
        other.head().cmp(&self.head())
    }
}

/// Bulk union of borrowed postings and computed child sets. Borrowed inputs
/// use a k-way merge (one visit per posting, O(log k) heap work). Computed
/// sorted children are consolidated eagerly: only their distinct union and
/// the current child/merge output can occupy owned ID buffers concurrently.
/// A bitmap child absorbs computed IDs and subsequent computed sets in place.
#[derive(Default)]
struct PostingUnion<'a> {
    cursors: Vec<PostingCursor<'a>>,
    computed: Vec<u32>,
    bitmap: Option<DocBitset>,
    #[cfg(test)]
    stats: PostingUnionStats,
}

#[cfg(test)]
#[derive(Debug, Default)]
pub(crate) struct PostingUnionStats {
    /// Cumulative requested bytes for cursor and output buffer allocations
    /// (including reallocations), not allocator overhead or timing.
    pub(crate) requested_bytes: usize,
    pub(crate) element_visits: usize,
    pub(crate) owned_postings: usize,
    /// Peak concurrent capacity (in u32 slots) of the computed accumulator,
    /// incoming computed child and sorted merge output. Excludes borrowed
    /// postings and temporary buffers internal to child evaluation.
    pub(crate) peak_live_owned_ids: usize,
}

#[cfg(test)]
impl PostingUnionStats {
    fn record_growth<T>(&mut self, before: usize, after: usize) {
        if after > before {
            self.requested_bytes += after * std::mem::size_of::<T>();
        }
    }

    fn record_live_owned(&mut self, capacity: usize) {
        self.peak_live_owned_ids = self.peak_live_owned_ids.max(capacity);
    }

    fn record_output_growth(&mut self, before: usize, after: usize, live_owned: usize) {
        self.record_growth::<u32>(before, after);
        self.record_live_owned(live_owned + after);
    }
}

impl<'a> PostingUnion<'a> {
    fn push_borrowed(&mut self, ids: &'a [u32]) {
        if ids.is_empty() {
            return;
        }
        #[cfg(test)]
        let before = self.cursors.capacity();
        self.cursors.push(PostingCursor { ids, offset: 0 });
        #[cfg(test)]
        self.stats
            .record_growth::<PostingCursor<'_>>(before, self.cursors.capacity());
    }

    fn push_bitmap(&mut self, bitmap: Cow<'_, DocBitset>) {
        let out = match &mut self.bitmap {
            Some(out) => {
                out.union_with(&bitmap);
                out
            }
            slot @ None => slot.insert(bitmap.into_owned()),
        };
        for id in std::mem::take(&mut self.computed) {
            out.insert(id);
        }
    }

    fn push_set(&mut self, set: &'a DocIdSet) {
        match set {
            DocIdSet::Sorted(ids) => self.push_borrowed(ids),
            DocIdSet::Bitset(bits) => self.push_bitmap(Cow::Borrowed(bits)),
        }
    }

    fn push_owned(&mut self, set: DocIdSet) {
        if set.is_empty() {
            return;
        }
        match set {
            DocIdSet::Sorted(ids) => {
                #[cfg(test)]
                let live_owned = self.computed.capacity() + ids.capacity();
                #[cfg(test)]
                {
                    self.stats.owned_postings += ids.len();
                    self.stats.record_live_owned(live_owned);
                }
                if let Some(bits) = &mut self.bitmap {
                    for id in ids {
                        bits.insert(id);
                    }
                } else if self.computed.is_empty() {
                    self.computed = ids;
                } else {
                    let cursors = vec![
                        PostingCursor {
                            ids: &self.computed,
                            offset: 0,
                        },
                        PostingCursor {
                            ids: &ids,
                            offset: 0,
                        },
                    ];
                    #[cfg(test)]
                    self.stats
                        .record_growth::<PostingCursor<'_>>(0, cursors.capacity());
                    self.computed = merge_sorted_postings(
                        cursors,
                        #[cfg(test)]
                        &mut self.stats,
                        #[cfg(test)]
                        live_owned,
                    );
                }
            }
            DocIdSet::Bitset(bits) => self.push_bitmap(Cow::Owned(bits)),
        }
    }

    fn finish(mut self) -> DocIdSet {
        self.merge()
    }

    #[cfg(test)]
    fn finish_measured(mut self) -> (DocIdSet, PostingUnionStats) {
        // The deterministic allocation/visit benchmark covers sorted posting
        // merges; peak live ID capacity also accounts for computed children
        // as they are consumed by this union.
        assert!(self.bitmap.is_none());
        let result = self.merge();
        (result, self.stats)
    }

    fn merge(&mut self) -> DocIdSet {
        if let Some(mut bits) = self.bitmap.take() {
            for cursor in self.cursors.drain(..) {
                for &id in cursor.ids {
                    bits.insert(id);
                }
            }
            return DocIdSet::Bitset(bits);
        }
        let computed = std::mem::take(&mut self.computed);
        if self.cursors.is_empty() {
            return DocIdSet::Sorted(computed);
        }

        let mut cursors = std::mem::take(&mut self.cursors);
        if !computed.is_empty() {
            #[cfg(test)]
            let before = cursors.capacity();
            cursors.push(PostingCursor {
                ids: &computed,
                offset: 0,
            });
            #[cfg(test)]
            self.stats
                .record_growth::<PostingCursor<'_>>(before, cursors.capacity());
        }
        DocIdSet::Sorted(merge_sorted_postings(
            cursors,
            #[cfg(test)]
            &mut self.stats,
            #[cfg(test)]
            computed.capacity(),
        ))
    }
}

/// The canonical sorted merge for both eager computed-set consolidation and
/// the final bulk merge. All cursors borrow their posting buffers.
fn merge_sorted_postings(
    mut cursors: Vec<PostingCursor<'_>>,
    #[cfg(test)] stats: &mut PostingUnionStats,
    #[cfg(test)] live_owned: usize,
) -> Vec<u32> {
    if cursors.len() == 1
        && let Some(cursor) = cursors.pop()
    {
        let out = cursor.ids.to_vec();
        #[cfg(test)]
        {
            stats.element_visits += cursor.ids.len();
            stats.record_output_growth(0, out.capacity(), live_owned);
        }
        return out;
    }

    let mut heap = BinaryHeap::from(cursors);
    let mut out = Vec::with_capacity(heap.iter().map(|c| c.ids.len()).max().unwrap_or(0));
    #[cfg(test)]
    stats.record_output_growth(0, out.capacity(), live_owned);
    while let Some(mut cursor) = heap.peek_mut() {
        let id = cursor.head();
        #[cfg(test)]
        {
            stats.element_visits += 1;
        }
        if out.last() != Some(&id) {
            #[cfg(test)]
            let before = out.capacity();
            out.push(id);
            #[cfg(test)]
            stats.record_output_growth(before, out.capacity(), live_owned);
        }
        if cursor.offset + 1 == cursor.ids.len() {
            PeekMut::pop(cursor);
        } else {
            cursor.offset += 1;
        }
    }
    out
}
